//! Caches des navigateurs : ce qui a été téléchargé pour afficher les pages
//! (pages, images, scripts…), avec l'adresse de chaque objet et les en-têtes
//! de la réponse du serveur.
//!
//!  - Chromium, cache « par blocs » (Windows) : `index`, `data_0` à `data_3`,
//!    fichiers `f_xxxxxx`. Les entrées sont dans `data_1` (blocs de 256
//!    octets) ; celles que l'index ne désigne plus mais encore lisibles sont
//!    rendues aussi, signalées « libérées ».
//!  - Chromium, cache « simple » (Linux, macOS, Android, et Code Cache,
//!    caches des service workers partout) : un fichier `<empreinte>_0` par
//!    objet, avec sa clé, son contenu, puis les en-têtes de la réponse.
//!  - Firefox, `cache2/entries` (et `doomed`, entrées en attente d'effacement) :
//!    un fichier par objet, le contenu puis les métadonnées.
//!  - WebKit, `Cache.db` (Safari, applications de macOS et d'iOS).
//!
//! Le contenu des objets n'est pas extrait ici : le fichier qui le porte est
//! nommé, pour qu'on l'ouvre.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::plist::{self, Plist};
use super::{absorb, note, webkit_time, Entry, Extract, Kind, Store, MAX_ENTRIES};
use crate::catalog::{be32, days_from_civil, fmt_size, le32, le64, Volume};
use crate::container::sqlite::with_db;

/// Lit au plus `len` octets à la position `off` d'un fichier (moins en fin de fichier).
fn read_at(vol: &Volume, id: u32, off: u64, len: usize) -> Vec<u8> {
    let total = vol.data_len(id);
    if off >= total {
        return Vec::new();
    }
    let len = len.min((total - off).min(usize::MAX as u64) as usize);
    let mut v = vec![0u8; len];
    let mut done = 0;
    while done < len {
        match vol.read_node(id, off + done as u64, &mut v[done..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => done += n,
        }
    }
    v.truncate(done);
    v
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

const BLOCKFILE_INDEX: u32 = 0xC103_CAC3;
const BLOCKFILE_DATA: u32 = 0xC104_CAC3;
const SIMPLE_INITIAL: u64 = 0xfcfb_6d1b_a772_5c30;
const SIMPLE_FINAL: u64 = 0xf4fa_6f45_970d_41d8;
const SIMPLE_FAKE_INDEX: u64 = 0x656e_7465_7220_796f;
/// Les caches du processeur graphique (shaders) ont le format des caches web, mais aucune adresse.
const GPU_CACHES: [&str; 6] = ["gpucache", "grshadercache", "shadercache", "dawncache", "graphitedawncache", "dawngraphitecache"];

fn hex_name(n: &str, len: usize) -> bool {
    n.len() == len && n.bytes().all(|b| b.is_ascii_hexdigit())
}

/// « 0123456789abcdef_0 » : entrée du cache simple de Chromium.
fn simple_name(n: &str) -> bool {
    n.len() == 18 && n.is_ascii() && hex_name(&n[..16], 16) && n.ends_with("_0")
}

/// Le dossier `dir` est-il un cache de navigateur, et lequel ?
pub(super) fn dir_store(vol: &Volume, dir: u32) -> Option<Store> {
    let node = vol.node(dir);
    if !node.is_dir {
        return None;
    }
    let name = node.name.to_ascii_lowercase();
    if GPU_CACHES.contains(&name.as_str()) {
        return None;
    }
    let kids = vol.catalog.children(dir);
    let file = |c: &&u32| !vol.node(**c).is_dir;
    // Firefox : cache2, avec entries/ ou doomed/ ; ou une copie du seul dossier entries/.
    if name == "cache2" && kids.iter().any(|&c| vol.node(c).is_dir && matches!(vol.node(c).name.to_ascii_lowercase().as_str(), "entries" | "doomed")) {
        return Some(Store::FirefoxCache);
    }
    if name == "entries" || name == "doomed" {
        if let Some(&f) = kids.iter().filter(file).find(|&&c| hex_name(&vol.node(c).name, 40)) {
            if gecko_entry(vol, f).is_some() {
                return Some(Store::FirefoxCache);
            }
        }
    }
    // Chromium : index du cache par blocs, faux index du cache simple, ou une entrée du cache simple.
    for &c in kids.iter().filter(file) {
        let n = vol.node(c).name.to_ascii_lowercase();
        if n == "index" {
            let head = read_at(vol, c, 0, 8);
            if le32(&head, 0) == BLOCKFILE_INDEX || le64(&head, 0) == SIMPLE_FAKE_INDEX {
                return Some(Store::ChromiumCache);
            }
        }
    }
    if let Some(&c) = kids.iter().filter(file).find(|&&c| simple_name(&vol.node(c).name)) {
        if le64(&read_at(vol, c, 0, 8), 0) == SIMPLE_INITIAL {
            return Some(Store::ChromiumCache);
        }
    }
    None
}

/// Nature d'un cache de Chromium, d'après son dossier.
fn chromium_kind(lower: &str) -> &'static str {
    if lower.contains("/code cache/") || lower.ends_with("/code cache") {
        tr!("cache de code (scripts JavaScript et WebAssembly compilés)", "code cache (compiled JavaScript and WebAssembly scripts)")
    } else if lower.contains("/service worker/") {
        tr!("cache d'un service worker (contenu gardé par un site pour fonctionner hors ligne)", "service worker cache (content kept by a site to work offline)")
    } else if lower.contains("media cache") {
        tr!("cache des médias", "media cache")
    } else if lower.contains("application cache") {
        "cache d'application (AppCache)"
    } else {
        tr!("cache HTTP (pages, images, scripts téléchargés)", "HTTP cache (downloaded pages, images, scripts)")
    }
}

/// Clé d'une entrée de Chromium → (adresse, site de premier niveau).
/// « 1/0/_dk_https://site.example https://site.example https://cdn.example/a.png »
/// (cache partitionné par site) ; « _keyhttps://… \nhttps://site » (cache de code) ; ou l'adresse seule.
fn chromium_key(key: &str) -> Option<(String, String)> {
    let key = key.trim_end_matches('\0');
    let (url, site) = if let Some(i) = key.find("_dk_") {
        let rest = &key[i + 4..];
        let parts: Vec<&str> = rest.split_whitespace().collect();
        let url = parts.last()?.to_string();
        (url, parts.first().filter(|_| parts.len() > 1).map(|s| s.to_string()).unwrap_or_default())
    } else if let Some(rest) = key.strip_prefix("_key") {
        let mut it = rest.split_whitespace();
        (it.next()?.to_string(), it.next().unwrap_or("").to_string())
    } else {
        (key.split_whitespace().last()?.to_string(), String::new())
    };
    url.contains("://").then_some((url, site))
}

/// En-têtes d'une réponse HTTP gardée par Chromium (HttpResponseInfo) :
/// dates de la requête et de la réponse, puis les en-têtes bruts, séparés par des zéros.
struct Response {
    request: Option<i64>,
    response: Option<i64>,
    status: String,
    headers: Vec<(String, String)>,
}

impl Response {
    fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map_or("", |h| h.1.as_str())
    }
}

fn chromium_response(b: &[u8]) -> Option<Response> {
    if b.len() < 24 {
        return None;
    }
    let time = |at: usize| webkit_time(le64(b, at) as i64);
    let start = find(b, b"HTTP/")?;
    let raw = &b[start..];
    let end = raw.windows(2).position(|w| w == [0, 0]).unwrap_or(raw.len());
    let mut lines = raw[..end].split(|&c| c == 0).map(|l| String::from_utf8_lossy(l).into_owned());
    let status = lines.next().unwrap_or_default();
    let headers = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    Some(Response { request: time(8), response: time(16), status, headers })
}

/// Champs communs d'un objet en cache : réponse du serveur.
fn response_fields(e: &mut Entry, status: &str, header: &dyn Fn(&str) -> String) {
    e.field(tr!("Code HTTP", "HTTP code"), status.to_string());
    e.field(tr!("Type de contenu", "Content type"), header("content-type"));
    e.field(tr!("Date (serveur)", "Date (server)"), header("date"));
    e.field(tr!("Dernière modification (serveur)", "Last modification (server)"), header("last-modified"));
    e.field(tr!("Redirigée vers", "Redirected to"), header("location"));
    e.field(tr!("Serveur", "Server"), header("server"));
}

// ------------------------------------------------- Chromium, par blocs

#[derive(Debug, PartialEq)]
enum Addr {
    /// Fichier « f_xxxxxx ».
    External(u32),
    /// Fichier « data_n », position, premier bloc.
    Block { file: u32, offset: u64, start: u32 },
}

fn addr(a: u32) -> Option<Addr> {
    if a & 0x8000_0000 == 0 {
        return None;
    }
    let size: usize = match (a >> 28) & 7 {
        0 => return Some(Addr::External(a & 0x0FFF_FFFF)),
        1 => 36,
        2 => 256,
        3 => 1024,
        4 => 4096,
        _ => return None,
    };
    let start = a & 0xFFFF;
    Some(Addr::Block { file: (a >> 16) & 0xFF, offset: 8192 + start as u64 * size as u64, start })
}

struct BlockCache<'v> {
    vol: &'v Volume,
    files: HashMap<String, u32>,
}

impl BlockCache<'_> {
    fn read(&self, a: &Addr, n: usize) -> Vec<u8> {
        match *a {
            Addr::External(f) => self.files.get(&format!("f_{f:06x}")).map(|&id| read_at(self.vol, id, 0, n)).unwrap_or_default(),
            // Une clé longue peut déborder du bloc désigné sur les suivants : `n` octets sont lus.
            Addr::Block { file, offset, .. } => self.files.get(&format!("data_{file}")).map(|&id| read_at(self.vol, id, offset, n)).unwrap_or_default(),
        }
    }

    fn place(&self, a: &Addr) -> String {
        match *a {
            Addr::External(f) => format!("f_{f:06x}"),
            Addr::Block { file, start, .. } => format!("data_{file}, bloc {start}"),
        }
    }
}

fn blockfile(vol: &Volume, files: &HashMap<String, u32>, kind: &str, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let bc = BlockCache { vol, files: files.clone() };
    let (mut live, mut freed) = (0usize, 0usize);
    let mut names: Vec<(&String, &u32)> = files.iter().filter(|(n, _)| n.starts_with("data_")).collect();
    names.sort();
    for (fname, &fid) in names {
        let len = vol.data_len(fid);
        if !(8192..=512 << 20).contains(&len) {
            continue;
        }
        let data = read_at(vol, fid, 0, len as usize);
        if le32(&data, 0) != BLOCKFILE_DATA || le32(&data, 12) != 256 {
            continue;
        }
        let blocks = (data.len() - 8192) / 256;
        let mut b = 0usize;
        while b < blocks {
            if b.is_multiple_of(4096) && cancel.load(Ordering::Relaxed) {
                return Err(tr!("interrompu", "interrupted").into());
            }
            let off = 8192 + b * 256;
            let e = &data[off..off + 256];
            // Carte d'allocation de l'en-tête : 2 028 mots de 32 bits.
            let in_use = b / 32 >= 2028 || (le32(&data, 80 + (b / 32) * 4) >> (b % 32)) & 1 == 1;
            let key_len = le32(e, 32) as usize;
            let state = le32(e, 20);
            let created = webkit_time(le64(e, 24) as i64).filter(|&t| super::plausible(t));
            let long_key = le32(e, 36);
            let mut used = 1usize;
            if key_len == 0 || key_len > 1 << 16 || state > 2 || created.is_none() {
                b += 1;
                continue;
            }
            let key_bytes = if long_key == 0 {
                used = (96 + key_len + 1).div_ceil(256).clamp(1, 4);
                data.get(off + 96..(off + 96 + key_len).min(data.len())).unwrap_or(&[]).to_vec()
            } else {
                addr(long_key).map(|a| bc.read(&a, key_len)).unwrap_or_default()
            };
            let key = String::from_utf8_lossy(&key_bytes).into_owned();
            let Some((url, site)) = chromium_key(&key) else {
                b += used;
                continue;
            };
            let sizes: Vec<u32> = (0..4).map(|i| le32(e, 40 + 4 * i)).collect();
            let addrs: Vec<Option<Addr>> = (0..4).map(|i| addr(le32(e, 56 + 4 * i))).collect();
            let resp = addrs[0].as_ref().map(|a| bc.read(a, (sizes[0] as usize).min(1 << 16))).and_then(|h| chromium_response(&h));
            let body = addrs[1].as_ref().map(|a| bc.place(a)).unwrap_or_default();
            let mut x = Entry::new(Kind::Cache, url, body.clone(), created);
            if let Some(r) = &resp {
                response_fields(&mut x, &r.status, &|h| r.header(h).to_string());
                x.date(tr!("Requête envoyée", "Request sent"), r.request);
                x.date(tr!("Réponse reçue", "Response received"), r.response);
            }
            if sizes[1] > 0 {
                x.field(tr!("Taille du contenu", "Content size"), fmt_size(sizes[1] as u64));
            }
            x.field(tr!("Fichier du contenu", "Content file"), body);
            x.field(tr!("Site de premier niveau", "Top-level site"), site);
            x.field(
                tr!("État", "Status"),
                match state {
                    1 => tr!("évincée du cache", "evicted from the cache"),
                    2 => tr!("condamnée (en cours de suppression)", "doomed (being deleted)"),
                    _ => "",
                },
            );
            let reuse = le32(e, 12);
            if reuse > 0 {
                x.field(tr!("Réutilisations", "Reuses"), reuse.to_string());
            }
            if !in_use {
                freed += 1;
                x.field(tr!("Supprimé", "Deleted"), tr!("oui : entrée libérée dans le cache, encore lisible", "yes: entry freed in the cache, still readable"));
            } else {
                live += 1;
            }
            x.field(tr!("Nature du cache", "Cache kind"), kind);
            x.field(tr!("Entrée", "Entry"), trf!("{fname}, bloc {b}", "{fname}, block {b}"));
            out.entries.push(x);
            if out.entries.len() >= MAX_ENTRIES {
                return Ok(());
            }
            b += used;
        }
    }
    note(out, trf!("Cache par blocs : {live} entrée(s) en service, {freed} libérée(s) mais encore lisible(s).", "Block cache: {live} entry(ies) in use, {freed} freed but still readable."));
    Ok(())
}

// ------------------------------------------------- Chromium, « simple »

/// Une entrée du cache simple : clé, en-têtes de la réponse, taille du contenu.
fn simple_entry(vol: &Volume, id: u32) -> Option<(String, Option<Response>, Option<u64>)> {
    let len = vol.data_len(id);
    let head = read_at(vol, id, 0, 24);
    if le64(&head, 0) != SIMPLE_INITIAL {
        return None;
    }
    let key_len = le32(&head, 12) as usize;
    if key_len == 0 || key_len > 1 << 16 || 24 + key_len as u64 > len {
        return None;
    }
    let key = String::from_utf8_lossy(&read_at(vol, id, 24, key_len)).into_owned();
    // Fin du fichier : en-têtes de la réponse (flux 0), puis leur marque de fin.
    let tail_len = len.min(256 << 10);
    let tail_start = len - tail_len;
    let tail = read_at(vol, id, tail_start, tail_len as usize);
    let magic = SIMPLE_FINAL.to_le_bytes();
    let mut resp = None;
    let mut body = None;
    if let Some(q) = rfind(&tail, &magic) {
        let flags = le32(&tail, q + 8);
        let size = le32(&tail, q + 16) as usize;
        let end = q.saturating_sub(if flags & 2 != 0 { 32 } else { 0 });
        if let Some(start) = end.checked_sub(size) {
            resp = chromium_response(&tail[start..end]);
            // Marque de fin du contenu (flux 1), juste avant les en-têtes.
            let abs = tail_start + start as u64;
            if abs >= 24 {
                let eof1 = read_at(vol, id, abs - 24, 24);
                if eof1.get(..8) == Some(&magic[..]) {
                    body = Some(le32(&eof1, 16) as u64);
                }
            }
        }
    }
    Some((key, resp, body))
}

fn simple(vol: &Volume, files: &HashMap<String, u32>, kind: &str, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let mut names: Vec<(&String, &u32)> = files.iter().filter(|(n, _)| simple_name(n)).collect();
    names.sort();
    let mut n = 0usize;
    for (i, (fname, &fid)) in names.into_iter().enumerate() {
        if i.is_multiple_of(256) && cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let Some((key, resp, body)) = simple_entry(vol, fid) else { continue };
        let Some((url, site)) = chromium_key(&key) else { continue };
        let node = vol.node(fid);
        let time = resp.as_ref().and_then(|r| r.response).or(node.modified);
        let mut x = Entry::new(Kind::Cache, url, fname.clone(), time);
        if let Some(r) = &resp {
            response_fields(&mut x, &r.status, &|h| r.header(h).to_string());
            x.date(tr!("Requête envoyée", "Request sent"), r.request);
            x.date(tr!("Réponse reçue", "Response received"), r.response);
        }
        if let Some(b) = body {
            x.field(tr!("Taille du contenu", "Content size"), fmt_size(b));
        }
        x.field(tr!("Fichier du contenu", "Content file"), fname.clone());
        x.field(tr!("Site de premier niveau", "Top-level site"), site);
        x.date(tr!("Fichier modifié", "File modified"), node.modified);
        x.field(tr!("Nature du cache", "Cache kind"), kind);
        if node.is_deleted() {
            x.field(tr!("Supprimé", "Deleted"), tr!("oui : fichier de l'entrée effacé, encore lisible", "yes: entry file deleted, still readable"));
        }
        out.entries.push(x);
        n += 1;
        if out.entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    if n > 0 {
        note(out, trf!("Cache simple : {n} entrée(s) (un fichier « …_0 » par objet).", "Simple cache: {n} entry(ies) (one “…_0” file per object)."));
    }
    Ok(())
}

pub(super) fn chromium(vol: &Arc<Volume>, dir: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let lower = vol.catalog.path(dir).replace('\\', "/").to_ascii_lowercase();
    let kind = chromium_kind(&lower);
    let files: HashMap<String, u32> =
        vol.catalog.children(dir).iter().filter(|&&c| !vol.node(c).is_dir).map(|&c| (vol.node(c).name.to_ascii_lowercase(), c)).collect();
    let index = files.get("index").map(|&i| read_at(vol, i, 0, 8)).unwrap_or_default();
    note(out, trf!("Cache Chromium : {kind}.", "Chromium cache: {kind}."));
    if le32(&index, 0) == BLOCKFILE_INDEX || files.contains_key("data_1") {
        blockfile(vol, &files, kind, cancel, out)?;
    }
    simple(vol, &files, kind, cancel, out)?;
    Ok(())
}

// ------------------------------------------------------ Firefox, cache2

struct GeckoEntry {
    key: String,
    fetches: u32,
    last_fetched: u32,
    modified: u32,
    expires: u32,
    size: u64,
    elements: Vec<(String, String)>,
}

/// Métadonnées d'une entrée de cache2 : à la fin du fichier, après le
/// contenu ; les 4 derniers octets (gros-boutiste) en donnent la position.
fn gecko_entry(vol: &Volume, id: u32) -> Option<GeckoEntry> {
    let len = vol.data_len(id);
    if len < 36 {
        return None;
    }
    let off = be32(&read_at(vol, id, len - 4, 4), 0) as u64;
    if off >= len - 4 {
        return None;
    }
    let meta = read_at(vol, id, off, (len - off).min(1 << 20) as usize);
    let chunks = if off == 0 { 0 } else { ((off - 1) / (256 << 10) + 1) as usize };
    let p = 4usize.checked_add(chunks.checked_mul(2)?)?;
    let version = be32(&meta, p);
    if !(1..=3).contains(&version) {
        return None;
    }
    let key_size = be32(&meta, p + 24) as usize;
    let hdr = if version >= 2 { 32 } else { 28 };
    let k0 = p + hdr;
    if key_size == 0 || key_size > 1 << 16 || k0 + key_size > meta.len() {
        return None;
    }
    let key = String::from_utf8_lossy(&meta[k0..k0 + key_size]).into_owned();
    let rest = meta.get(k0 + key_size + 1..meta.len().saturating_sub(4)).unwrap_or(&[]);
    let mut parts = rest.split(|&c| c == 0).map(|s| String::from_utf8_lossy(s).into_owned());
    let mut elements = Vec::new();
    while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
        if k.is_empty() {
            break;
        }
        elements.push((k, v));
    }
    Some(GeckoEntry { key, fetches: be32(&meta, p + 4), last_fetched: be32(&meta, p + 8), modified: be32(&meta, p + 12), expires: be32(&meta, p + 20), size: off, elements })
}

/// Clé d'une entrée de cache2 → (adresse, attributs) : « a,:https://… »,
/// « O^partitionKey=%28https%2Cexemple.fr%29,a,:https://… ».
fn gecko_key(key: &str) -> Option<(String, String)> {
    let i = key.find("://")?;
    // Début du schéma : juste après le dernier caractère qui ne peut pas en faire partie (peut-être multi-octet).
    let start = key[..i].char_indices().rev().find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))).map_or(0, |(p, c)| p + c.len_utf8());
    if start == i {
        return None;
    }
    Some((key[start..].to_string(), key[..start].trim_end_matches(':').to_string()))
}

/// Site d'une clé partitionnée : « partitionKey=%28https%2Cexemple.fr%29 » → « https://exemple.fr ».
fn gecko_partition(attrs: &str) -> String {
    let Some(i) = attrs.find("partitionKey=") else { return String::new() };
    let raw = attrs[i + 13..].split([',', '&']).next().unwrap_or("");
    let dec = raw.replace("%28", "(").replace("%29", ")").replace("%2C", ",").replace("%2c", ",").replace("%3A", ":");
    let inner = dec.trim_start_matches('(').trim_end_matches(')');
    let mut p = inner.split(',');
    match (p.next(), p.next()) {
        (Some(scheme), Some(host)) => format!("{scheme}://{host}"),
        _ => dec,
    }
}

pub(super) fn firefox(vol: &Arc<Volume>, dir: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let node = vol.node(dir);
    let mut dirs: Vec<(u32, bool)> = Vec::new();
    if node.name.eq_ignore_ascii_case("cache2") {
        for &c in vol.catalog.children(dir) {
            let n = vol.node(c).name.to_ascii_lowercase();
            if vol.node(c).is_dir && (n == "entries" || n == "doomed") {
                dirs.push((c, n == "doomed"));
            }
        }
    } else {
        dirs.push((dir, node.name.eq_ignore_ascii_case("doomed")));
    }
    let (mut n, mut doomed_n) = (0usize, 0usize);
    for (d, doomed) in dirs {
        for (i, &f) in vol.catalog.children(d).iter().enumerate() {
            if i.is_multiple_of(256) && cancel.load(Ordering::Relaxed) {
                return Err(tr!("interrompu", "interrupted").into());
            }
            let fnode = vol.node(f);
            if fnode.is_dir || !hex_name(&fnode.name, 40) {
                continue;
            }
            let Some(g) = gecko_entry(vol, f) else { continue };
            let Some((url, attrs)) = gecko_key(&g.key) else { continue };
            let el = |k: &str| g.elements.iter().find(|e| e.0 == k).map_or("", |e| e.1.as_str());
            let time = |t: u32| (t != 0 && t != u32::MAX).then_some(t as i64);
            let mut x = Entry::new(Kind::Cache, url, fnode.name.clone(), time(g.last_fetched));
            let head = el("response-head");
            let mut lines = head.split("\r\n").filter(|l| !l.is_empty());
            let status = lines.next().unwrap_or("").to_string();
            let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))).collect();
            response_fields(&mut x, &status, &|h| headers.iter().find(|x| x.0 == h).map(|x| x.1.clone()).unwrap_or_default());
            x.field(tr!("Méthode", "Method"), el("request-method"));
            x.field(tr!("Taille du contenu", "Content size"), fmt_size(g.size));
            if g.fetches > 0 {
                x.field(tr!("Récupérations", "Fetches"), g.fetches.to_string());
            }
            x.date(tr!("Modifiée dans le cache", "Modified in the cache"), time(g.modified));
            x.date("Expire", time(g.expires));
            x.field(tr!("Site de premier niveau", "Top-level site"), gecko_partition(&attrs));
            x.field(tr!("Attributs de la clé", "Key attributes"), attrs.clone());
            if attrs.contains("p,") || attrs.contains("privateBrowsingId=1") {
                x.field(tr!("Navigation privée", "Private browsing"), tr!("oui", "yes"));
            }
            x.field(tr!("Fichier du contenu", "Content file"), format!("{}/{}", vol.node(d).name, fnode.name));
            if doomed {
                doomed_n += 1;
                x.field(tr!("Supprimé", "Deleted"), tr!("oui : entrée condamnée (dossier « doomed »), en attente d'effacement", "yes: doomed entry (“doomed” folder), waiting to be erased"));
            } else if fnode.is_deleted() {
                x.field(tr!("Supprimé", "Deleted"), tr!("oui : fichier de l'entrée effacé, encore lisible", "yes: entry file deleted, still readable"));
            }
            out.entries.push(x);
            n += 1;
            if out.entries.len() >= MAX_ENTRIES {
                break;
            }
        }
    }
    note(out, trf!("Cache Firefox (cache2) : {n} entrée(s), dont {doomed_n} condamnée(s) en attente d'effacement.", "Firefox cache (cache2): {n} entry(ies), of which {doomed_n} doomed waiting to be erased."));
    Ok(())
}

// ------------------------------------------------------- WebKit, Cache.db

/// « 2023-05-01 12:34:56 » (UTC) → secondes Unix.
fn sql_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let days = days_from_civil(n(0..4)?, n(5..7)?, n(8..10)?);
    Some(days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?)
}

/// Premier dictionnaire d'une liste de propriétés qui contient la clé `key` (sans casse).
fn dict_with<'p>(p: &'p Plist, key: &str, depth: usize) -> Option<&'p Plist> {
    if depth > 16 {
        return None;
    }
    match p {
        Plist::Dict(d) => {
            if d.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
                return Some(p);
            }
            d.iter().find_map(|(_, v)| dict_with(v, key, depth + 1))
        }
        Plist::Array(a) => a.iter().find_map(|v| dict_with(v, key, depth + 1)),
        _ => None,
    }
}

pub(super) fn webkit(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let mut data: HashMap<i64, (bool, String, usize)> = HashMap::new();
        db.rows("cfurl_cache_receiver_data", &["entry_ID", "isDataOnFS", "receiver_data"], &mut |v| {
            let on_fs = v[1].int().unwrap_or(0) != 0;
            let (name, size) = match v[2].blob() {
                Some(b) if on_fs => (String::from_utf8_lossy(b).trim_end_matches('\0').to_string(), 0),
                Some(b) => (String::new(), b.len()),
                None => (v[2].text(), 0),
            };
            data.insert(v[0].int().unwrap_or(-1), (on_fs, name, size));
            true
        })?;
        let mut heads: HashMap<i64, (String, String)> = HashMap::new();
        db.rows("cfurl_cache_blob_data", &["entry_ID", "response_object"], &mut |v| {
            if let Some(p) = v[1].blob().and_then(|b| plist::parse(b).ok()) {
                if let Some(d) = dict_with(&p, "content-type", 0) {
                    let get = |k: &str| match d {
                        Plist::Dict(items) => items.iter().find(|(x, _)| x.eq_ignore_ascii_case(k)).and_then(|(_, v)| v.str()).unwrap_or("").to_string(),
                        _ => String::new(),
                    };
                    heads.insert(v[0].int().unwrap_or(-1), (get("content-type"), get("last-modified")));
                }
            }
            true
        })?;
        db.rows("cfurl_cache_response", &["entry_ID", "request_key", "time_stamp", "partition", "storage_policy"], &mut |v| {
            let entry = v[0].int().unwrap_or(-1);
            let mut x = Entry::new(Kind::Cache, v[1].text(), "", sql_time(&v[2].text()));
            if let Some((ct, lm)) = heads.get(&entry) {
                x.field(tr!("Type de contenu", "Content type"), ct.clone());
                x.field(tr!("Dernière modification (serveur)", "Last modification (server)"), lm.clone());
            }
            match data.get(&entry) {
                Some((true, name, _)) => {
                    x.title = name.clone();
                    x.field(tr!("Fichier du contenu", "Content file"), format!("fsCachedData/{name}"));
                }
                Some((false, _, size)) if *size > 0 => {
                    x.field(tr!("Contenu", "Content"), trf!("dans la base ({})", "in the database ({})", fmt_size(*size as u64)));
                }
                _ => {}
            }
            x.field("Partition", v[3].text());
            out.entries.push(x);
            out.entries.len() < MAX_ENTRIES
        })?;
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses_des_entrees() {
        assert_eq!(addr(0xA001_0002), Some(Addr::Block { file: 1, offset: 8192 + 2 * 256, start: 2 }));
        assert_eq!(addr(0x8000_012A), Some(Addr::External(0x12A)));
        assert_eq!(addr(0x0000_0001), None);
        assert_eq!(
            chromium_key("1/0/_dk_https://site.example https://site.example https://cdn.example/a.png").unwrap(),
            ("https://cdn.example/a.png".to_string(), "https://site.example".to_string())
        );
        assert_eq!(chromium_key("https://exemple.fr/").unwrap().0, "https://exemple.fr/");
        assert_eq!(chromium_key("_keyhttps://s.example/app.js \nhttps://s.example/").unwrap().0, "https://s.example/app.js");
        assert!(chromium_key("0123abcd").is_none());
        assert_eq!(gecko_key("a,:https://exemple.fr/x.png").unwrap(), ("https://exemple.fr/x.png".to_string(), "a,".to_string()));
        let (u, attrs) = gecko_key("O^partitionKey=%28https%2Cexemple.fr%29,a,:http://cdn.example/x").unwrap();
        assert_eq!(u, "http://cdn.example/x");
        assert_eq!(gecko_partition(&attrs), "https://exemple.fr");
        assert_eq!(sql_time("2023-11-14 22:13:20"), Some(1_700_000_000));
        // Caractères multi-octets autour des séparateurs : ni panique, ni adresse inventée.
        assert_eq!(gecko_key("é:https://x.example/").unwrap().0, "https://x.example/");
        assert_eq!(gecko_key("aé,:ftp://x.example/").unwrap().1, "aé,");
        for k in ["é://", "://", "ééé", "_dk_", "_dk_ é", "_key", "1/0/_dk_https://a https://b é"] {
            let _ = (gecko_key(k), chromium_key(k), gecko_partition(k), sql_time(k));
        }
        assert!(sql_time("2023-11-14 22:1é:20").is_none());
        assert!(!simple_name("éééééééé_0") && !simple_name("aéééééééé_0") && simple_name("0123456789abcdef_0"));
    }

    #[test]
    fn reponses_quelconques() {
        let mut x = 0x2545_F491u32;
        for len in [0usize, 1, 23, 24, 25, 64, 300] {
            for _ in 0..200 {
                let mut b: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        x as u8
                    })
                    .collect();
                let _ = chromium_response(&b);
                if len > 30 {
                    b[24..29].copy_from_slice(b"HTTP/");
                    let _ = chromium_response(&b);
                }
            }
        }
    }

    #[test]
    fn reponse_chromium() {
        let mut b = vec![0u8; 4];
        b.extend(0i32.to_le_bytes());
        b.extend(((1_700_000_000i64 + 11_644_473_600) * 1_000_000).to_le_bytes());
        b.extend(((1_700_000_001i64 + 11_644_473_600) * 1_000_000).to_le_bytes());
        b.extend(30u32.to_le_bytes());
        b.extend(b"HTTP/1.1 200\0Content-Type: image/png\0\0");
        let r = chromium_response(&b).unwrap();
        assert_eq!((r.request, r.response, r.status.as_str(), r.header("content-type")), (Some(1_700_000_000), Some(1_700_000_001), "HTTP/1.1 200", "image/png"));
        assert!(chromium_response(&b[..10]).is_none());
    }
}

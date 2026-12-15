//! Adresses relevées dans un contenu quelconque, et formats textuels communs
//! à tous les navigateurs :
//!  - relevé des adresses (http, https, ftp, file) d'un fichier d'aucun format
//!    connu, retrouvé à son nom (« mes favoris.txt », « historique.csv »),
//!    en ASCII, UTF-8 ou UTF-16 ;
//!  - favoris exportés en HTML, au format Netscape (Chrome, Edge, Firefox,
//!    Safari, Opera, Internet Explorer savent tous l'écrire et le relire) ;
//!  - cookies au format Netscape (cookies.txt : extensions d'exportation,
//!    curl, wget, yt-dlp…) ;
//!  - onglets gardés par Internet Explorer pour la restauration (Recovery).

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::{is_image, note, Artifact, Entry, Extract, Kind, Origin, Store, MAX_ENTRIES};
use crate::catalog::{fmt_size, fmt_time, Volume};

/// Au-delà, seul le début d'un fichier est parcouru pour en relever les adresses.
const SCRAPE_MAX: u64 = 64 << 20;
/// Adresses distinctes gardées au plus pour un fichier.
const SCRAPE_URLS: usize = 200_000;
/// Longueur maximale d'une adresse relevée.
const URL_MAX: usize = 8192;

/// Une adresse relevée : position de la première occurrence, nombre d'occurrences.
pub(super) struct Hit {
    pub url: String,
    pub offset: usize,
    pub count: usize,
    pub utf16: bool,
}

fn url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b) || b >= 0x80
}

/// Schéma reconnu qui finit juste avant « :// » (ou « : » pour file) : sa longueur.
fn scheme_before(prev: &[u8]) -> Option<usize> {
    let tail = |s: &[u8]| prev.len() >= s.len() && prev[prev.len() - s.len()..].eq_ignore_ascii_case(s);
    [&b"https"[..], b"http", b"ftp", b"file"].iter().find(|s| tail(s)).map(|s| s.len())
}

/// Adresse plausible : un hôte (avec un point, « localhost » ou un port), ou un chemin pour file://.
fn plausible_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else { return false };
    if scheme.eq_ignore_ascii_case("file") {
        return rest.len() >= 2;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]_".contains(&b) || b >= 0x80)
        && (host.contains('.') || host.starts_with("localhost") || host.starts_with('['))
        && host.bytes().any(|b| b.is_ascii_alphanumeric())
        && !host.starts_with('.')
}

/// Retire la ponctuation qui suit d'ordinaire une adresse dans un texte.
fn trim_url(mut u: String) -> String {
    while let Some(c) = u.chars().last() {
        let unbalanced = |o: char, c: char| u.matches(c).count() > u.matches(o).count();
        let drop = matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"') || (c == ')' && unbalanced('(', ')')) || (c == ']' && unbalanced('[', ']'));
        if !drop {
            break;
        }
        u.pop();
    }
    u
}

/// Relève les adresses d'un contenu, en ASCII ou UTF-8, et en UTF-16
/// petit-boutiste. Rend aussi vrai si la limite d'adresses a été atteinte.
pub(super) fn scrape(data: &[u8]) -> (Vec<Hit>, bool) {
    let mut hits: Vec<Hit> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut full = false;
    let mut add = |url: String, offset: usize, utf16: bool, hits: &mut Vec<Hit>| {
        let url = trim_url(url);
        if !plausible_url(&url) {
            return;
        }
        match index.get(&url) {
            Some(&i) => hits[i].count += 1,
            None if hits.len() < SCRAPE_URLS => {
                index.insert(url.clone(), hits.len());
                hits.push(Hit { url, offset, count: 1, utf16 });
            }
            None => full = true,
        }
    };
    let n = data.len();
    let mut i = 0usize;
    while i + 3 <= n {
        // ASCII, UTF-8 : « :// ».
        if data[i] == b':' && data.get(i + 1) == Some(&b'/') && data.get(i + 2) == Some(&b'/') {
            if let Some(sl) = scheme_before(&data[i.saturating_sub(5)..i]) {
                let start = i - sl;
                let mut k = i + 3;
                while k < n && k - start < URL_MAX && url_byte(data[k]) {
                    k += 1;
                }
                let raw = String::from_utf8_lossy(&data[start..k]);
                let clean: String = raw.split('\u{FFFD}').next().unwrap_or("").to_string();
                add(clean, start, false, &mut hits);
                i = k;
                continue;
            }
        }
        // UTF-16 petit-boutiste : « :\0/\0/\0 ».
        if data[i] == b':' && data.get(i + 1) == Some(&0) && data.get(i + 2) == Some(&b'/') && data.get(i + 3) == Some(&0) && data.get(i + 4) == Some(&b'/') && data.get(i + 5) == Some(&0) {
            // Schéma, en remontant d'une unité de deux octets à la fois.
            let mut s = String::new();
            let mut j = i;
            while j >= 2 && s.len() < 5 && data[j - 1] == 0 && data[j - 2].is_ascii_alphabetic() {
                s.insert(0, data[j - 2] as char);
                j -= 2;
            }
            if let Some(sl) = scheme_before(s.as_bytes()) {
                let start = i - 2 * sl;
                let mut units: Vec<u16> = Vec::new();
                let mut k = start;
                while k + 1 < n && units.len() < URL_MAX {
                    let u = u16::from_le_bytes([data[k], data[k + 1]]);
                    let ok = if u < 0x80 { url_byte(u as u8) } else { char::from_u32(u as u32).is_some_and(|c| c.is_alphanumeric()) };
                    if !ok {
                        break;
                    }
                    units.push(u);
                    k += 2;
                }
                add(String::from_utf16_lossy(&units), start, true, &mut hits);
                i = k.max(i + 6);
                continue;
            }
        }
        i += 1;
    }
    (hits, full)
}

/// Relève les adresses d'un fichier du volume (son début, s'il est très gros)
/// et en fait des éléments de nature `kind`.
pub(super) fn scrape_into(vol: &Arc<Volume>, id: u32, kind: Kind, out: &mut Extract) -> Result<(), String> {
    let len = vol.data_len(id);
    let data = vol.read_head(id, len.min(SCRAPE_MAX) as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    let (hits, full) = scrape(&data);
    let node = vol.node(id);
    note(
        out,
        trf!(
            "Fichier d'aucun format connu, retenu pour son nom (« {} » évoque : {}) : {} adresse(s) distincte(s) relevée(s) dans son contenu. Ni titres ni dates : ce sont les adresses telles qu'écrites dans le fichier{}.", "File of no known format, kept for its name (“{}” suggests: {}): {} distinct address(es) collected in its content. No titles or dates: these are the addresses as written in the file{}.",
            node.name,
            kind.plural(),
            hits.len(),
            node.modified.map(|t| trf!(", modifié le {} UTC", ", modified on {} UTC", fmt_time(t))).unwrap_or_default()
        ),
    );
    if len > SCRAPE_MAX {
        note(out, trf!("Fichier de {} : seuls ses {} premiers octets ont été parcourus.", "{} file: only its first {} bytes were scanned.", fmt_size(len), fmt_size(SCRAPE_MAX)));
    }
    if full {
        note(out, trf!("Plus de {SCRAPE_URLS} adresses distinctes : les suivantes ne sont pas relevées.", "More than {SCRAPE_URLS} distinct addresses: the following ones are not collected."));
    }
    for h in hits {
        let mut e = Entry::new(kind, h.url, "", None);
        e.field(tr!("Position dans le fichier", "Position in the file"), trf!("octet {} (0x{:X})", "byte {} (0x{:X})", h.offset, h.offset));
        if h.count > 1 {
            e.field("Occurrences", h.count.to_string());
        }
        if h.utf16 {
            e.field(tr!("Encodage", "Encoding"), "UTF-16");
        }
        out.entries.push(e);
        if out.entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    Ok(())
}

/// Fichier au nom évocateur, d'aucun format reconnu : une sauvegarde des
/// favoris de Firefox en JSON clair ou des favoris de Safari hors de leur
/// emplacement sont lus comme tels ; sinon, ses adresses sont relevées.
/// `Ok(None)` s'il n'en contient aucune.
pub(super) fn named(vol: &Arc<Volume>, id: u32, head: &[u8], kind: Kind, cancel: &AtomicBool) -> Result<Option<Extract>, String> {
    let path = vol.catalog.path(id);
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let text = String::from_utf8_lossy(&head[..head.len().min(4096)]).to_ascii_lowercase();
    let structured = if text.trim_start().starts_with('{') && text.contains("\"typecode\"") && (text.contains("\"root\"") || text.contains("placesroot")) {
        Some(Store::FirefoxBookmarkBackup)
    } else if (head.starts_with(b"bplist00") || text.contains("<plist")) && text.contains("webbookmarktype") {
        Some(Store::SafariBookmarks)
    } else {
        None
    };
    let store = structured.unwrap_or(Store::NamedFile);
    let mut a = Artifact { browser: super::Browser::Other, store, profile: super::user_of(&path).unwrap_or_default(), origin: Origin::Name };
    if store != Store::NamedFile {
        a.browser = super::browser_of(store, &lower);
    }
    super::settle(vol, id, &mut a, &lower, false);
    a.origin = Origin::Name;
    let mut x = super::read_store(vol, id, a, cancel)?;
    if store != Store::NamedFile {
        x.notes.insert(0, trf!("Retenu pour son nom (« {} » évoque : {}), lu comme {}.", "Kept for its name (“{}” suggests: {}), read as {}.", vol.node(id).name, kind.plural(), store.type_name()));
    }
    Ok((!x.entries.is_empty()).then_some(x))
}

// ---------------------------------------------- favoris HTML (Netscape)

/// Position de `needle` (en ASCII) dans les 64 premiers Kio de `hay`, sans
/// tenir compte de la casse : une balise fermante manquante ne fait pas
/// parcourir tout le reste du fichier à chaque favori.
fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let (h, n) = (&hay.as_bytes()[..hay.len().min(64 << 10)], needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

fn lowered(head: &[u8]) -> String {
    let b = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    String::from_utf8_lossy(&b[..b.len().min(2048)]).to_ascii_lowercase()
}

/// Début d'un fichier de favoris au format Netscape.
pub(super) fn is_netscape_bookmarks(head: &[u8]) -> bool {
    lowered(head).contains("<!doctype netscape-bookmark-file-1>")
}

/// Début d'un fichier de cookies au format Netscape.
pub(super) fn is_cookies_txt(head: &[u8]) -> bool {
    let t = lowered(head);
    let t = t.trim_start();
    t.starts_with("# netscape http cookie file") || t.starts_with("# http cookie file") || t.lines().find(|l| !l.trim().is_empty() && !l.starts_with('#')).is_some_and(|l| l.split('\t').count() == 7)
}

/// Entités HTML courantes.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        // « ; » dans les 12 premiers octets (une entité est courte) : une position d'octet ASCII.
        let Some(end) = rest.as_bytes()[..rest.len().min(12)].iter().position(|&b| b == b';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some('\u{A0}'),
            e if e.starts_with("#x") || e.starts_with("#X") => u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Attributs d'une balise : (nom en minuscules, valeur).
fn attributes(tag: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = tag.as_bytes();
    let mut i = 0;
    // Nom de la balise.
    while i < b.len() && !b[i].is_ascii_whitespace() {
        i += 1;
    }
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' {
            i += 1;
        }
        let name = tag[start..i].to_ascii_lowercase();
        if name.is_empty() {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            let value = match b.get(i) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let s = i + 1;
                    let e = tag[s..].find(q as char).map_or(tag.len(), |e| s + e);
                    i = e + 1;
                    &tag[s..e.min(tag.len())]
                }
                _ => {
                    let s = i;
                    while i < b.len() && !b[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    &tag[s..i]
                }
            };
            out.push((name, unescape(value)));
        } else {
            out.push((name, String::new()));
        }
    }
    out
}

/// Date d'un attribut ADD_DATE : en secondes d'ordinaire, parfois en
/// millisecondes ou en microsecondes.
fn html_date(v: &str) -> Option<i64> {
    let n: i64 = v.trim().parse().ok().filter(|&n: &i64| n > 0)?;
    Some(if n > 100_000_000_000_000 {
        n / 1_000_000
    } else if n > 100_000_000_000 {
        n / 1000
    } else {
        n
    })
}

/// Favoris exportés en HTML (format Netscape) : dossiers (H3) et favoris (A),
/// avec leurs dates, mots-clés, étiquettes et icônes incorporées.
pub(super) fn netscape_bookmarks(data: &[u8], out: &mut Extract) -> Result<(), String> {
    if !is_netscape_bookmarks(data) {
        return Err(tr!("en-tête « NETSCAPE-Bookmark-file-1 » absent", "“NETSCAPE-Bookmark-file-1” header missing").into());
    }
    let text = String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)).into_owned();
    let mut folders: Vec<String> = Vec::new();
    let mut pending: Option<String> = None;
    let mut toolbar = false;
    let mut rest = text.as_str();
    let mut last: Option<usize> = None;
    while let Some(lt) = rest.find('<') {
        let after = &rest[lt + 1..];
        let Some(gt) = after.find('>') else { break };
        let tag = &after[..gt];
        rest = &after[gt + 1..];
        let lower = tag.to_ascii_lowercase();
        let name = lower.split_whitespace().next().unwrap_or("");
        match name {
            "h3" => {
                let attrs = attributes(tag);
                let end = find_ci(rest, "</h3>").unwrap_or(0);
                let title = unescape(rest[..end].trim());
                toolbar = attrs.iter().any(|(k, _)| k == "personal_toolbar_folder");
                pending = Some(title);
                rest = &rest[end..];
                last = None;
            }
            "dl" => {
                let f = pending.take().unwrap_or_default();
                folders.push(if toolbar && !f.is_empty() { trf!("{f} (barre de favoris)", "{f} (bookmarks bar)") } else { f });
                toolbar = false;
            }
            "/dl" => {
                folders.pop();
            }
            "a" => {
                let attrs = attributes(tag);
                let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v.as_str());
                let end = find_ci(rest, "</a>").unwrap_or(0);
                let title = unescape(rest[..end].trim());
                rest = &rest[end..];
                let href = get("href");
                if href.is_empty() {
                    continue;
                }
                let mut e = Entry::new(Kind::Bookmark, href, title, html_date(get("add_date")));
                let path: Vec<&str> = folders.iter().map(String::as_str).filter(|f| !f.is_empty()).collect();
                e.field(tr!("Dossier", "Folder"), path.join(" › "));
                e.date(tr!("Modifié", "Modified"), html_date(get("last_modified")));
                e.date(tr!("Dernière visite", "Last visit"), html_date(get("last_visit")));
                e.field(tr!("Mot-clé", "Keyword"), get("shortcuturl"));
                e.field(tr!("Étiquettes", "Tags"), get("tags"));
                e.field(tr!("Icône", "Icon"), get("icon_uri"));
                if let Some(b64) = get("icon").strip_prefix("data:").and_then(|d| d.split_once(";base64,")).map(|(_, b)| b) {
                    if let Some(img) = crate::luks::base64(b64).filter(|b| !b.is_empty() && is_image(b)) {
                        e.image = Some(img.into());
                    }
                }
                last = Some(out.entries.len());
                out.entries.push(e);
                if out.entries.len() >= MAX_ENTRIES {
                    break;
                }
            }
            "dd" => {
                // Description du favori qui précède.
                if let Some(i) = last {
                    let end = rest.find('<').unwrap_or(rest.len());
                    let d = unescape(rest[..end].trim());
                    if let Some(e) = out.entries.get_mut(i) {
                        e.field("Description", d);
                    }
                }
            }
            _ => {}
        }
    }
    note(out, tr!("Favoris exportés au format HTML (Netscape) : fichier écrit par la fonction « Exporter les favoris » d'un navigateur, ou par un outil de sauvegarde.", "Bookmarks exported in HTML format (Netscape): file written by a browser's “Export bookmarks” function, or by a backup tool."));
    Ok(())
}

// ------------------------------------------------- cookies.txt (Netscape)

pub(super) fn cookies_txt(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let text = String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)).into_owned();
    let mut bad = 0usize;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let (http_only, line) = match line.strip_prefix("#HttpOnly_") {
            Some(l) => (true, l),
            None => (false, line),
        };
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 6 {
            bad += 1;
            continue;
        }
        let (domain, sub, path, secure, expires, name) = (f[0], f[1], f[2], f[3], f[4], f[5]);
        let value = f.get(6..).map(|v| v.join("\t")).unwrap_or_default();
        let mut e = Entry::new(Kind::Cookie, format!("{domain}{path}"), name, None);
        e.field(tr!("Valeur", "Value"), value);
        e.field(tr!("Domaine", "Domain"), domain);
        e.field(tr!("Chemin", "Path"), path);
        match expires.trim().parse::<i64>() {
            Ok(0) => {
                e.field("Expire", tr!("à la fin de la session", "at the end of the session"));
            }
            Ok(t) => {
                e.date("Expire", Some(t));
            }
            Err(_) => {}
        }
        e.field(tr!("Sécurisé (HTTPS)", "Secure (HTTPS)"), super::yes(secure.eq_ignore_ascii_case("true")));
        e.field("HttpOnly", super::yes(http_only));
        e.field(tr!("Sous-domaines inclus", "Subdomains included"), super::yes(sub.eq_ignore_ascii_case("true")));
        out.entries.push(e);
        if out.entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    if bad > 0 {
        note(out, trf!("{bad} ligne(s) qui ne sont pas des cookies (moins de six champs séparés par des tabulations) ont été ignorées.", "{bad} line(s) that are not cookies (fewer than six tab-separated fields) were ignored."));
    }
    note(out, tr!("Cookies au format Netscape (cookies.txt) : exportés par une extension ou écrits par un outil (curl, wget, yt-dlp…). Le format ne garde pas la date de création.", "Cookies in Netscape format (cookies.txt): exported by an extension or written by a tool (curl, wget, yt-dlp…). The format does not keep the creation date."));
    Ok(())
}

// ---------------------------------------- Internet Explorer, Recovery

/// Onglets gardés par Internet Explorer pour restaurer la session
/// (« Recovery/Active » : session en cours ; « Last Active » : la précédente).
/// Fichiers OLE dont les flux portent les adresses en UTF-16 : elles sont relevées.
pub(super) fn ie_recovery(data: &[u8], path: &str, out: &mut Extract) -> Result<(), String> {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let state = if lower.contains("/last active/") {
        tr!("session précédente d'Internet Explorer (Last Active)", "previous Internet Explorer session (Last Active)")
    } else if lower.contains("/active/") {
        tr!("session en cours d'Internet Explorer au moment de la copie (Active)", "Internet Explorer session in progress at the time of the copy (Active)")
    } else {
        tr!("session d'Internet Explorer gardée pour la restauration", "Internet Explorer session kept for restoring")
    };
    let (hits, _) = scrape(data);
    for h in hits {
        let mut e = Entry::new(Kind::Session, h.url, "", None);
        e.field(tr!("État", "Status"), state);
        e.field(tr!("Position dans le fichier", "Position in the file"), trf!("octet {} (0x{:X})", "byte {} (0x{:X})", h.offset, h.offset));
        if h.count > 1 {
            e.field("Occurrences", h.count.to_string());
        }
        out.entries.push(e);
    }
    note(out, tr!("Onglets d'Internet Explorer (dossier Recovery) : les adresses sont relevées dans les flux du fichier OLE ; titres et dates n'en sont pas tirés.", "Internet Explorer tabs (Recovery folder): the addresses are collected in the streams of the OLE file; titles and dates are not taken from it."));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::Browser;

    fn extract(store: Store) -> Extract {
        Extract { artifact: Artifact { browser: Browser::Other, store, profile: String::new(), origin: Origin::Name }, entries: Vec::new(), notes: Vec::new() }
    }

    #[test]
    fn releve_des_adresses() {
        let mut data = b"voir https://exemple.fr/page?a=1&b=2. Et (http://b.example/x) puis https://exemple.fr/page?a=1&b=2 ".to_vec();
        data.extend(b"\x00\x07\x41https://dans.une.base/cellule\x00");
        data.extend(b"ftp://ftp.example.org/pub/ file:///C:/Users/a/x.html https://pasunhote/ http://.x/");
        for u in "https://utf16.example/é".encode_utf16() {
            data.extend(u.to_le_bytes());
        }
        let (hits, full) = scrape(&data);
        let urls: Vec<&str> = hits.iter().map(|h| h.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://exemple.fr/page?a=1&b=2",
                "http://b.example/x",
                "https://dans.une.base/cellule",
                "ftp://ftp.example.org/pub/",
                "file:///C:/Users/a/x.html",
                "https://utf16.example/é"
            ]
        );
        assert_eq!(hits[0].count, 2);
        assert!(hits[5].utf16 && !full);
        // Octets quelconques : ni panique, ni adresse inventée.
        let mut x = 0x9E37_79B9u32;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 3) as u8
            })
            .collect();
        assert!(scrape(&noise).0.is_empty());
        assert!(scrape(b"://").0.is_empty() && scrape(b"http").0.is_empty() && scrape(b":\0/\0/\0").0.is_empty());
    }

    #[test]
    fn favoris_html() {
        let html = br#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3 ADD_DATE="1690000000" PERSONAL_TOOLBAR_FOLDER="true">Barre</H3>
    <DL><p>
        <DT><A HREF="https://oexplore.example/" ADD_DATE="1690000100" ICON="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==">OExplore &amp; co</A>
        <DD>Une description
        <DT><H3>Travail</H3>
        <DL><p>
            <DT><A HREF="https://docs.example/?q=1&amp;r=2" ADD_DATE="1690000200000" SHORTCUTURL="doc" TAGS="a,b">Docs</A>
        </DL><p>
    </DL><p>
    <DT><A HREF="https://hors.example/">Hors</A>
</DL><p>"#;
        assert!(is_netscape_bookmarks(html));
        let mut out = extract(Store::BookmarksHtml);
        netscape_bookmarks(html, &mut out).unwrap();
        let e = &out.entries;
        assert_eq!(e.len(), 3);
        assert_eq!((e[0].url.as_str(), e[0].title.as_str(), e[0].time), ("https://oexplore.example/", "OExplore & co", Some(1_690_000_100)));
        assert_eq!(e[0].get("Dossier"), Some("Barre (barre de favoris)"));
        assert_eq!(e[0].get("Description"), Some("Une description"));
        assert!(e[0].image.is_some());
        assert_eq!((e[1].url.as_str(), e[1].time, e[1].get("Dossier")), ("https://docs.example/?q=1&r=2", Some(1_690_000_200), Some("Barre (barre de favoris) › Travail")));
        assert_eq!((e[1].get("Mot-clé"), e[1].get("Étiquettes")), (Some("doc"), Some("a,b")));
        assert_eq!(e[2].get("Dossier"), None);
        assert!(netscape_bookmarks(b"<html>", &mut extract(Store::BookmarksHtml)).is_err());
        // Coupé n'importe où, ou semé de caractères multi-octets : ni panique ni erreur.
        for cut in 0..html.len() {
            let mut d = html[..cut].to_vec();
            if !is_netscape_bookmarks(&d) {
                continue;
            }
            let _ = netscape_bookmarks(&d, &mut extract(Store::BookmarksHtml));
            d.extend("é&ééééééééé;<a href=é>&#x1F600;&#99999999;&é".as_bytes());
            netscape_bookmarks(&d, &mut extract(Store::BookmarksHtml)).unwrap();
        }
        assert_eq!(unescape("a&amp;b&é&#233;&#xE9;&zz;"), "a&b&ééé&zz;");
        assert_eq!(unescape("&éééééééééé;"), "&éééééééééé;");
        let _ = attributes("a href=\"é é' x=é y= ='");
    }

    #[test]
    fn cookies_netscape() {
        let txt = b"# Netscape HTTP Cookie File\n# commentaire\n.exemple.fr\tTRUE\t/\tTRUE\t1800000000\tsid\tabc\n#HttpOnly_site.example\tFALSE\t/compte\tFALSE\t0\tjeton\t\nmauvaise ligne\n";
        assert!(is_cookies_txt(txt));
        let mut out = extract(Store::CookiesTxt);
        cookies_txt(txt, &mut out).unwrap();
        assert_eq!(out.entries.len(), 2);
        let e = &out.entries[0];
        assert_eq!((e.url.as_str(), e.title.as_str(), e.get("Valeur"), e.get("Sécurisé (HTTPS)")), (".exemple.fr/", "sid", Some("abc"), Some("oui")));
        assert!(e.get("Expire").unwrap().starts_with("2027-01-15"));
        let e = &out.entries[1];
        assert_eq!((e.get("HttpOnly"), e.get("Expire")), (Some("oui"), Some("à la fin de la session")));
        assert!(out.notes.iter().any(|n| n.contains("1 ligne")));
        assert!(!is_cookies_txt(b"bonjour\ntout le monde\n"));
    }
}

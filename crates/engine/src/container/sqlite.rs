//! Bases SQLite : les fichiers rangés dans leurs cellules.
//!
//! Navigateurs (icônes de sites, miniatures), messageries (avatars, aperçus,
//! pièces jointes), applications mobiles, catalogues de photos : bien des
//! bases gardent des images, des PDF ou des archives dans des colonnes BLOB.
//! Chaque valeur reconnue à sa signature devient un objet enfant, rangé sous
//! le nom de sa table : « <rowid>_<colonne>.<ext> » (pour une table WITHOUT
//! ROWID, le rang de la ligne tient lieu de rowid).
//!
//! La lecture suit le format publié (sqlite.org/fileformat2.html), en Rust
//! pur, sans rien écrire et sans la bibliothèque SQLite : en-tête, schéma,
//! arbres B des tables, ordinaires ou WITHOUT ROWID, pages de débordement.
//! Une valeur rangée dans la base est un enfant fait des extraits du fichier
//! qui la portent, sans copie.
//!
//! Sont aussi reconnus :
//!  - un fichier écrit en base64 dans une colonne texte (« data:image/png;base64,… ») ;
//!  - le préfixe de Core Data (macOS, iOS) : un octet 0x01 devant le fichier ;
//!  - le journal WAL voisin (« nom-wal ») : ses pages validées remplacent
//!    celles du fichier, comme le fait SQLite à l'ouverture. Une valeur lue
//!    dans le journal est copiée en mémoire.
//!
//! Les enregistrements effacés ou remplacés sont recherchés (`recover`) :
//! versions antérieures des pages que remplace le journal WAL, pages libres,
//! zones non allouées et blocs libres des feuilles de table. Ils sont rangés,
//! table par table, dans « $Enregistrements effacés », avec leur origine.

mod recover;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::sniff::{base64_decode, base64_start, embedded_type, ext_of, MIN_FILE, PEEK};
use super::{Child, ChildData, Listing, ENTRY_MAX, MAX_CHILDREN};
use crate::catalog::{be16, be32, le32, printable_name, slice, utf16le, NodeSource, Volume, F_RAW_AREA};
use crate::source::{read_vec, ImageSource};

pub(crate) const MAGIC: &[u8] = b"SQLite format 3\x00";

/// Au-delà, les anomalies ne sont plus détaillées, seulement comptées.
const MAX_NOTES: usize = 20;

/// Texte plus long : on ne le décode pas en mémoire pour y chercher du base64.
const TEXT_MAX: u64 = ENTRY_MAX / 3 * 4 + 4096;

/// Où se trouvent des octets : dans la base, ou dans son journal WAL.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Src {
    Main,
    Wal,
}

/// (source, position, longueur).
type Seg = (Src, u64, u64);

// ------------------------------------------------------------------ pages

struct Pager<'a> {
    main: &'a dyn ImageSource,
    wal: Option<&'a dyn ImageSource>,
    /// Page → position de ses octets dans le journal (dernière version validée).
    frames: HashMap<u32, u64>,
    /// Toutes les trames validées du journal, dans l'ordre : (page, position).
    history: Vec<(u32, u64)>,
    size: usize,
    /// Taille de page moins l'espace réservé en fin de page.
    usable: usize,
    pages: u32,
    /// Encodage des textes : 1 UTF-8, 2 UTF-16LE, 3 UTF-16BE.
    encoding: u32,
}

impl<'a> Pager<'a> {
    fn open(main: &'a dyn ImageSource, wal: Option<&'a dyn ImageSource>) -> Result<Pager<'a>, String> {
        let h = read_vec(main, 0, 100).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if h.len() < 100 || !h.starts_with(MAGIC) {
            return Err(tr!("en-tête SQLite absent", "SQLite header missing").into());
        }
        let raw = be16(&h, 16) as usize;
        let size = if raw == 1 { 65536 } else { raw };
        if !(512..=65536).contains(&size) || !size.is_power_of_two() {
            return Err(trf!("taille de page incohérente ({raw})", "inconsistent page size ({raw})"));
        }
        let usable = size - h[20] as usize;
        if usable < 480 {
            return Err(trf!("espace réservé par page incohérent ({})", "inconsistent reserved space per page ({})", h[20]));
        }
        let pages = main.len().div_ceil(size as u64).min(u32::MAX as u64) as u32;
        let mut pg = Pager { main, wal: None, frames: HashMap::new(), history: Vec::new(), size, usable, pages, encoding: be32(&h, 56).clamp(1, 3) };
        if let Some((frames, db, history)) = wal.and_then(|w| wal_frames(w, size)) {
            if !frames.is_empty() {
                pg.pages = pg.pages.max(db).max(frames.keys().copied().max().unwrap_or(0));
                pg.frames = frames;
                pg.history = history;
                pg.wal = wal;
                if let Ok(h1) = pg.read(1, 0, 100) {
                    if h1.starts_with(MAGIC) {
                        pg.encoding = be32(&h1, 56).clamp(1, 3);
                    }
                }
            }
        }
        Ok(pg)
    }

    fn locate(&self, page: u32) -> Option<(Src, u64)> {
        if page == 0 || page > self.pages {
            return None;
        }
        Some(match self.frames.get(&page) {
            Some(&o) => (Src::Wal, o),
            None => (Src::Main, (page as u64 - 1) * self.size as u64),
        })
    }

    fn source(&self, s: Src) -> &'a dyn ImageSource {
        match (s, self.wal) {
            (Src::Wal, Some(w)) => w,
            _ => self.main,
        }
    }

    fn read(&self, page: u32, off: usize, len: usize) -> Result<Vec<u8>, String> {
        let (s, base) = self.locate(page).ok_or_else(|| trf!("page {page} hors de la base", "page {page} outside the database"))?;
        let v = read_vec(self.source(s), base + off as u64, len).map_err(|e| trf!("page {page} illisible : {e}", "page {page} unreadable: {e}"))?;
        if v.len() < len {
            return Err(trf!("page {page} tronquée", "page {page} truncated"));
        }
        Ok(v)
    }

    fn read_segs(&self, segs: &[Seg]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(segs.iter().map(|s| s.2 as usize).sum());
        for &(s, o, l) in segs {
            let v = read_vec(self.source(s), o, l as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            if v.len() as u64 != l {
                return Err(tr!("valeur tronquée", "truncated value").into());
            }
            out.extend(v);
        }
        Ok(out)
    }

    /// Octets d'une cellule gardés dans sa page, le reste partant en débordement.
    fn local_size(&self, total: u64, table_leaf: bool) -> usize {
        let u = self.usable as u64;
        let x = if table_leaf { u - 35 } else { (u - 12) * 64 / 255 - 23 };
        if total <= x {
            return total as usize;
        }
        let m = (u - 12) * 32 / 255 - 23;
        let k = m + (total - m) % (u - 4);
        (if k <= x { k } else { m }) as usize
    }
}

/// Pages validées d'un journal WAL : page → position de ses octets, et
/// taille de la base après la dernière validation. `None` si le journal ne
/// va pas avec la base (taille de page) ou si son en-tête est faux. Les
/// trames sont lues jusqu'à la première dont le sel ou la somme de contrôle
/// ne suit pas ; celles d'une transaction non validée sont écartées.
/// Trames d'un journal WAL : dernière version de chaque page, taille de la
/// base, et toutes les trames validées dans l'ordre (page, position).
type WalFrames = (HashMap<u32, u64>, u32, Vec<(u32, u64)>);

fn wal_frames(wal: &dyn ImageSource, size: usize) -> Option<WalFrames> {
    let h = read_vec(wal, 0, 32).ok()?;
    if h.len() < 32 || be32(&h, 0) & !1 != 0x377F_0682 || be32(&h, 8) as usize != size {
        return None;
    }
    let big = be32(&h, 0) & 1 == 1;
    let mut sum = checksum(&h[..24], (0, 0), big);
    if sum != (be32(&h, 24), be32(&h, 28)) {
        return None;
    }
    let salt = (be32(&h, 16), be32(&h, 20));
    let (mut frames, mut pending, mut db) = (HashMap::new(), HashMap::new(), 0u32);
    let (mut history, mut pending_list) = (Vec::new(), Vec::new());
    let frame = 24 + size as u64;
    let mut at = 32u64;
    while at + frame <= wal.len() {
        let Ok(f) = read_vec(wal, at, frame as usize) else { break };
        if f.len() as u64 != frame || (be32(&f, 8), be32(&f, 12)) != salt {
            break;
        }
        let s = checksum(&f[24..], checksum(&f[..8], sum, big), big);
        if s != (be32(&f, 16), be32(&f, 20)) {
            break;
        }
        sum = s;
        pending.insert(be32(&f, 0), at + 24);
        pending_list.push((be32(&f, 0), at + 24));
        let commit = be32(&f, 4);
        if commit != 0 {
            frames.extend(pending.drain());
            history.append(&mut pending_list);
            db = commit;
        }
        at += frame;
    }
    Some((frames, db, history))
}

fn checksum(data: &[u8], (mut s0, mut s1): (u32, u32), big: bool) -> (u32, u32) {
    for w in data.chunks_exact(8) {
        let (x0, x1) = if big { (be32(w, 0), be32(w, 4)) } else { (le32(w, 0), le32(w, 4)) };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

// ------------------------------------------------------- cellules et valeurs

fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let c = *b.get(at + i)?;
        if i == 8 {
            return Some(((v << 8) | c as u64, 9));
        }
        v = (v << 7) | (c & 0x7F) as u64;
        if c & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Longueur d'une valeur d'après son type sériel ; `None` pour les types réservés.
fn serial_len(t: u64) -> Option<u64> {
    Some(match t {
        0 | 8 | 9 => 0,
        1..=4 => t,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => return None,
        n => (n - 12) / 2,
    })
}

fn int_of(b: &[u8], t: u64) -> Option<i64> {
    match t {
        8 => Some(0),
        9 => Some(1),
        1..=6 => {
            let n = serial_len(t)? as usize;
            let b = b.get(..n)?;
            let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
            for &c in b {
                v = (v << 8) | c as i64;
            }
            Some(v)
        }
        _ => None,
    }
}

fn text_of(b: &[u8], encoding: u32) -> String {
    match encoding {
        2 => utf16le(b),
        3 => String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<u16>>()),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

/// Un texte vu comme de l'ASCII (pour le base64), quel que soit l'encodage de la base.
fn ascii_of(b: &[u8], encoding: u32) -> Cow<'_, [u8]> {
    match encoding {
        2 => Cow::Owned(b.chunks_exact(2).map(|c| if c[1] == 0 { c[0] } else { 0xFF }).collect()),
        3 => Cow::Owned(b.chunks_exact(2).map(|c| if c[0] == 0 { c[1] } else { 0xFF }).collect()),
        _ => Cow::Borrowed(b),
    }
}

/// Contenu d'une cellule : sa partie locale, dans la page, puis sa chaîne de
/// pages de débordement, parcourue à la demande.
struct Payload<'p> {
    page: u32,
    local: &'p [u8],
    /// Position de la partie locale dans la page.
    at: usize,
    total: u64,
    /// Prochaine page de débordement à lire (0 : aucune).
    next: u32,
    chain: Vec<u32>,
}

impl Payload<'_> {
    /// Parcourt la chaîne de débordement jusqu'à couvrir `upto` octets.
    fn ensure(&mut self, pg: &Pager, upto: u64) -> Result<(), String> {
        let step = (pg.usable - 4) as u64;
        let local = self.local.len() as u64;
        let max = self.total.saturating_sub(local).div_ceil(step);
        while local + self.chain.len() as u64 * step < upto.min(self.total) {
            if self.next == 0 || self.chain.len() as u64 >= max {
                return Err(trf!("chaîne de débordement interrompue (cellule de la page {})", "overflow chain interrupted (cell of page {})", self.page));
            }
            let b = pg.read(self.next, 0, 4)?;
            self.chain.push(self.next);
            self.next = be32(&b, 0);
        }
        Ok(())
    }

    /// Extraits du fichier qui portent `len` octets du contenu à partir de `start`.
    fn segments(&mut self, pg: &Pager, start: u64, len: u64) -> Result<Vec<Seg>, String> {
        let end = start.checked_add(len).filter(|&e| e <= self.total).ok_or(tr!("valeur au-delà de son enregistrement", "value beyond its record"))?;
        self.ensure(pg, end)?;
        let mut out: Vec<Seg> = Vec::new();
        let mut push = |s: Seg| match out.last_mut() {
            Some(l) if l.0 == s.0 && l.1 + l.2 == s.1 => l.2 += s.2,
            _ => out.push(s),
        };
        let local = self.local.len() as u64;
        let gone = || trf!("page {} hors de la base", "page {} outside the database", self.page);
        if start < local {
            let (src, base) = pg.locate(self.page).ok_or_else(gone)?;
            push((src, base + self.at as u64 + start, end.min(local) - start));
        }
        let step = (pg.usable - 4) as u64;
        let mut pos = start.max(local);
        while pos < end {
            let (i, within) = (((pos - local) / step) as usize, (pos - local) % step);
            let take = (step - within).min(end - pos);
            let page = self.chain[i];
            let (src, base) = pg.locate(page).ok_or_else(|| trf!("page {page} hors de la base", "page {page} outside the database"))?;
            push((src, base + 4 + within, take));
            pos += take;
        }
        Ok(out)
    }

    fn read(&mut self, pg: &Pager, start: u64, len: u64) -> Result<Vec<u8>, String> {
        if start + len <= self.local.len() as u64 {
            return Ok(self.local[start as usize..(start + len) as usize].to_vec());
        }
        let segs = self.segments(pg, start, len)?;
        pg.read_segs(&segs)
    }
}

/// Colonnes d'un enregistrement : (type sériel, position de la valeur dans le contenu).
fn record(pl: &mut Payload, pg: &Pager) -> Result<Vec<(u64, u64)>, String> {
    let first = pl.read(pg, 0, pl.total.min(9))?;
    let (hlen, n) = varint(&first, 0).ok_or(tr!("en-tête d'enregistrement illisible", "unreadable record header"))?;
    if hlen < n as u64 || hlen > pl.total || hlen > 1 << 20 {
        return Err(tr!("en-tête d'enregistrement incohérent", "inconsistent record header").into());
    }
    let hdr = pl.read(pg, 0, hlen)?;
    let (mut cols, mut at, mut off) = (Vec::new(), n, hlen);
    while at < hdr.len() {
        let (t, k) = varint(&hdr, at).ok_or(tr!("en-tête d'enregistrement tronqué", "truncated record header"))?;
        at += k;
        cols.push((t, off));
        off = off.saturating_add(serial_len(t).ok_or(tr!("type de valeur réservé", "reserved value type"))?);
    }
    if off > pl.total {
        return Err(tr!("enregistrement plus long que sa cellule", "record longer than its cell").into());
    }
    Ok(cols)
}

// ------------------------------------------------------------------ arbres

#[derive(Default)]
struct Notes {
    list: Vec<String>,
    more: usize,
}

impl Notes {
    fn add(&mut self, s: String) {
        if self.list.len() < MAX_NOTES {
            self.list.push(s);
        } else {
            self.more += 1;
        }
    }
    fn finish(mut self) -> Vec<String> {
        if self.more > 0 {
            self.list.push(trf!("… et {} autre(s) anomalie(s) dans cette base", "… and {} other anomaly(ies) in this database", self.more));
        }
        self.list
    }
}

/// Reçoit chaque enregistrement : clé de ligne (absente dans un arbre
/// d'index ou une table WITHOUT ROWID), contenu ; rend `false` pour arrêter.
type Each<'e> = dyn FnMut(Option<i64>, &mut Payload, &mut Notes) -> bool + 'e;

/// Parcourt l'arbre B qui part de `root`. Une page déjà lue (boucle, page
/// partagée par deux arbres) ne l'est pas deux fois ; une page illisible est
/// notée et sautée. Rend `false` si l'arrêt a été demandé.
fn walk(pg: &Pager, root: u32, what: &str, seen: &mut HashSet<u32>, cancel: &AtomicBool, notes: &mut Notes, each: &mut Each) -> bool {
    let mut stack = vec![root];
    while let Some(p) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        if !seen.insert(p) {
            notes.add(trf!("{what} : page {p} déjà lue ailleurs, ignorée", "{what}: page {p} already read elsewhere, ignored"));
            continue;
        }
        let buf = match pg.read(p, 0, pg.size) {
            Ok(b) => b,
            Err(e) => {
                notes.add(trf!("{what} : {e}", "{what}: {e}"));
                continue;
            }
        };
        let hdr = if p == 1 { 100 } else { 0 };
        let kind = buf[hdr];
        if !matches!(kind, 0x02 | 0x05 | 0x0A | 0x0D) {
            notes.add(trf!("{what} : page {p} d'un type inconnu ({kind:#04x})", "{what}: page {p} of an unknown type ({kind:#04x})"));
            continue;
        }
        let interior = matches!(kind, 0x02 | 0x05);
        let n = be16(&buf, hdr + 3) as usize;
        let ptrs = hdr + if interior { 12 } else { 8 };
        if ptrs + 2 * n > pg.usable {
            notes.add(trf!("{what} : page {p}, nombre de cellules incohérent ({n})", "{what}: page {p}, inconsistent number of cells ({n})"));
            continue;
        }
        let mut kids = Vec::new();
        for i in 0..n {
            let off = be16(&buf, ptrs + 2 * i) as usize;
            if off < ptrs + 2 * n || off >= pg.usable {
                notes.add(trf!("{what} : page {p}, cellule {i} hors de la page", "{what}: page {p}, cell {i} outside the page"));
                continue;
            }
            let cell = match kind {
                0x05 => {
                    kids.push(be32(&buf, off));
                    None
                }
                0x0D => varint(&buf, off).and_then(|(total, a)| varint(&buf, off + a).map(|(key, b)| (Some(key as i64), off + a + b, total, true))),
                0x0A => varint(&buf, off).map(|(total, a)| (None, off + a, total, false)),
                _ => {
                    kids.push(be32(&buf, off));
                    varint(&buf, off + 4).map(|(total, a)| (None, off + 4 + a, total, false))
                }
            };
            if kind == 0x05 {
                continue;
            }
            let Some((key, start, total, table)) = cell else {
                notes.add(trf!("{what} : page {p}, cellule {i} illisible", "{what}: page {p}, cell {i} unreadable"));
                continue;
            };
            let local = pg.local_size(total, table);
            let spill = (local as u64) < total;
            if start + local + if spill { 4 } else { 0 } > pg.usable {
                notes.add(trf!("{what} : page {p}, cellule {i} déborde de la page", "{what}: page {p}, cell {i} overflows the page"));
                continue;
            }
            let next = if spill { be32(&buf, start + local) } else { 0 };
            let mut pl = Payload { page: p, local: &buf[start..start + local], at: start, total, next, chain: Vec::new() };
            if !each(key, &mut pl, notes) {
                return false;
            }
        }
        if interior {
            kids.push(be32(&buf, hdr + 8));
        }
        // La pile rend le premier enfant d'abord : les lignes sortent dans l'ordre des clés.
        stack.extend(kids.into_iter().rev());
    }
    true
}

// ------------------------------------------------------------------ schéma

struct Table {
    name: String,
    root: u32,
    /// Colonnes dans l'ordre de déclaration (table ordinaire).
    columns: Vec<String>,
    /// Ordre d'une table WITHOUT ROWID : la clé primaire d'abord.
    keyed: Vec<String>,
    /// Table WITHOUT ROWID : ses lignes n'ont pas de clé entière.
    without_rowid: bool,
    /// Colonne « INTEGER PRIMARY KEY » : un alias du rowid, rangé vide dans
    /// l'enregistrement (sa valeur est la clé de la ligne).
    alias: Option<usize>,
    /// Affinité de chaque colonne, d'après son type déclaré.
    affinities: Vec<recover::Affinity>,
}

fn schema(pg: &Pager, seen: &mut HashSet<u32>, cancel: &AtomicBool, notes: &mut Notes) -> Vec<Table> {
    let mut tables = Vec::new();
    walk(pg, 1, tr!("schéma", "schema"), seen, cancel, notes, &mut |_, pl, notes| {
        match schema_row(pl, pg) {
            Ok(Some(t)) => tables.push(t),
            Ok(None) => {}
            Err(e) => notes.add(trf!("schéma : {e}", "schema: {e}")),
        }
        true
    });
    tables
}

/// Une ligne du schéma (type, nom, table, page racine, SQL), si c'est une table.
fn schema_row(pl: &mut Payload, pg: &Pager) -> Result<Option<Table>, String> {
    if pl.total > 4 << 20 {
        return Err(tr!("entrée démesurée", "oversized entry").into());
    }
    let cols = record(pl, pg)?;
    if cols.len() < 5 {
        return Err(tr!("entrée incomplète", "incomplete entry").into());
    }
    let all = pl.read(pg, 0, pl.total)?;
    let val = |i: usize| slice(&all, cols[i].1 as usize, serial_len(cols[i].0).unwrap_or(0) as usize);
    let text = |i: usize| if cols[i].0 >= 13 && cols[i].0 % 2 == 1 { text_of(val(i), pg.encoding) } else { String::new() };
    let root = int_of(val(3), cols[3].0).unwrap_or(0);
    if text(0) != "table" || root <= 1 || root > u32::MAX as i64 {
        return Ok(None);
    }
    let sql = text(4);
    let (columns, keyed) = column_names(&sql);
    let without_rowid = sql.to_ascii_lowercase().split_whitespace().collect::<Vec<_>>().windows(2).any(|w| w == ["without", "rowid"]);
    let alias = if without_rowid { None } else { rowid_alias(&sql, &columns) };
    let affinities = column_types(&sql).iter().map(|t| recover::Affinity::of(t)).collect();
    Ok(Some(Table { name: text(1), root: root as u32, columns, keyed, without_rowid, alias, affinities }))
}

/// Premier élément d'une définition (nom entre guillemets, crochets, accents
/// graves, ou mot nu) et le reste.
fn token(s: &str) -> (&str, &str) {
    let close = match s.chars().next() {
        Some('"') => '"',
        Some('`') => '`',
        Some('\'') => '\'',
        Some('[') => ']',
        _ => {
            let end = s.find(|c: char| c.is_whitespace() || c == '(' || c == ',').unwrap_or(s.len());
            return (&s[..end], &s[end..]);
        }
    };
    let mut chars = s.char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if c == close {
            // Guillemet doublé : échappé, le nom continue.
            if close != ']' && chars.peek().is_some_and(|&(_, n)| n == close) {
                chars.next();
                continue;
            }
            return (&s[..i + 1], &s[i + 1..]);
        }
    }
    (s, "")
}

fn unquote(t: &str) -> String {
    let mut c = t.chars();
    match (c.next(), t.chars().last()) {
        (Some(q @ ('"' | '`' | '\'')), Some(e)) if e == q && t.len() >= 2 => t[1..t.len() - 1].replace(&format!("{q}{q}"), &q.to_string()),
        (Some('['), Some(']')) if t.len() >= 2 => t[1..t.len() - 1].to_string(),
        _ => t.to_string(),
    }
}

/// Noms des colonnes d'après le `CREATE TABLE` : dans l'ordre de déclaration,
/// et dans celui d'une table WITHOUT ROWID (clé primaire d'abord).
/// Définitions de premier niveau du `CREATE TABLE` (colonnes et contraintes).
fn definitions(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else { return Vec::new() };
    let mut items = Vec::new();
    let (mut depth, mut quote, mut cur) = (0usize, None::<char>, String::new());
    for c in sql[open + 1..].chars() {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '[' => quote = Some(']'),
            '(' => depth += 1,
            ')' if depth == 0 => {
                items.push(std::mem::take(&mut cur));
                break;
            }
            ')' => depth -= 1,
            ',' if depth == 0 => {
                items.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    items
}

/// Type déclaré de chaque colonne (texte après le nom, jusqu'à la première contrainte).
fn column_types(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in definitions(sql) {
        let item = item.trim();
        let (first, rest) = token(item);
        if first.is_empty() || matches!(first.to_ascii_lowercase().as_str(), "constraint" | "primary" | "unique" | "check" | "foreign") {
            continue;
        }
        let mut ty = Vec::new();
        for w in rest.split_whitespace() {
            let lw = w.to_ascii_lowercase();
            if matches!(lw.as_str(), "primary" | "not" | "null" | "unique" | "check" | "default" | "collate" | "references" | "generated" | "as" | "constraint") {
                break;
            }
            ty.push(w);
        }
        out.push(ty.join(" "));
    }
    out
}

fn column_names(sql: &str) -> (Vec<String>, Vec<String>) {
    let items = definitions(sql);
    if items.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (mut cols, mut pk) = (Vec::<String>::new(), Vec::<String>::new());
    for item in &items {
        let item = item.trim();
        let (first, rest) = token(item);
        if first.is_empty() {
            continue;
        }
        let lower = item.to_ascii_lowercase();
        if matches!(first.to_ascii_lowercase().as_str(), "constraint" | "primary" | "unique" | "check" | "foreign") {
            // Contrainte de table : seule la clé primaire compte.
            if let Some(i) = lower.find("primary key") {
                if let Some(o) = item[i..].find('(') {
                    let inner = item[i + o + 1..].split(')').next().unwrap_or("");
                    pk.extend(inner.split(',').map(|p| unquote(token(p.trim()).0)));
                }
            }
            continue;
        }
        let name = unquote(first);
        if rest.to_ascii_lowercase().contains("primary key") {
            pk.push(name.clone());
        }
        cols.push(name);
    }
    let mut keyed: Vec<String> = Vec::new();
    for p in &pk {
        if let Some(c) = cols.iter().find(|c| c.eq_ignore_ascii_case(p)) {
            if !keyed.contains(c) {
                keyed.push(c.clone());
            }
        }
    }
    for c in &cols {
        if !keyed.contains(c) {
            keyed.push(c.clone());
        }
    }
    (cols, keyed)
}

/// Colonne déclarée « INTEGER PRIMARY KEY » (type exactement INTEGER) : elle
/// se confond avec le rowid. Une clé primaire de table, `PRIMARY KEY (id)`,
/// compte aussi quand elle porte sur une seule colonne INTEGER.
fn rowid_alias(sql: &str, columns: &[String]) -> Option<usize> {
    let open = sql.find('(')?;
    let body = &sql[open + 1..];
    let lower = body.to_ascii_lowercase();
    for (i, c) in columns.iter().enumerate() {
        // Définition de la colonne : de son nom à la virgule de premier niveau suivante.
        for (at, _) in lower.match_indices(&c.to_ascii_lowercase()) {
            let before = lower[..at].trim_end();
            if !(before.is_empty() || before.ends_with(',') || before.ends_with('"') || before.ends_with('[') || before.ends_with('`')) {
                continue;
            }
            let rest = &lower[at + c.len()..];
            let rest = rest.trim_start_matches(['"', ']', '`']);
            let def: String = rest.chars().take_while(|&ch| ch != ',').collect();
            let mut words = def.split_whitespace();
            if words.next() == Some("integer") && def.contains("primary key") {
                return Some(i);
            }
            break;
        }
    }
    // PRIMARY KEY (x) en contrainte de table, sur une colonne INTEGER.
    let i = lower.find("primary key")?;
    let inner = lower[i..].split_once('(')?.1.split(')').next()?.trim().trim_matches(['"', '[', ']', '`']).to_string();
    if inner.contains(',') {
        return None;
    }
    let idx = columns.iter().position(|c| c.eq_ignore_ascii_case(&inner))?;
    let def_at = lower.find(&format!("{} integer", columns[idx].to_ascii_lowercase()))?;
    (def_at < i).then_some(idx)
}

// ------------------------------------------------------------ lignes

/// Valeur d'une colonne, telle que la base la range.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    /// Nombre entier : un réel est tronqué, un texte décimal converti.
    pub(crate) fn int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Real(r) if r.is_finite() => Some(*r as i64),
            Value::Text(t) => t.trim().parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn real(&self) -> Option<f64> {
        match self {
            Value::Int(i) => Some(*i as f64),
            Value::Real(r) => Some(*r),
            Value::Text(t) => t.trim().parse().ok(),
            _ => None,
        }
    }

    /// Texte : un nombre est écrit en chiffres, un BLOB lu comme de l'UTF-8.
    pub(crate) fn text(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::Int(i) => i.to_string(),
            Value::Real(r) => r.to_string(),
            Value::Text(t) => t.clone(),
            Value::Blob(b) => String::from_utf8_lossy(b).into_owned(),
        }
    }

    pub(crate) fn blob(&self) -> Option<&[u8]> {
        match self {
            Value::Blob(b) if !b.is_empty() => Some(b),
            _ => None,
        }
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// Une base ouverte pour en lire les lignes, table par table.
pub(crate) struct Db<'a> {
    pg: Pager<'a>,
    tables: Vec<Table>,
    cancel: &'a AtomicBool,
    notes: Notes,
}

/// Au-delà, un BLOB n'est pas lu (une image de site en fait rarement plus).
const BLOB_MAX: u64 = 8 << 20;
/// Au-delà, un texte est tronqué.
const VALUE_TEXT_MAX: u64 = 1 << 20;

impl<'a> Db<'a> {
    pub(crate) fn open(main: &'a dyn ImageSource, wal: Option<&'a dyn ImageSource>, cancel: &'a AtomicBool) -> Result<Db<'a>, String> {
        let pg = Pager::open(main, wal)?;
        let mut notes = Notes::default();
        let tables = schema(&pg, &mut HashSet::new(), cancel, &mut notes);
        Ok(Db { pg, tables, cancel, notes })
    }

    fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn has(&self, table: &str) -> bool {
        self.table(table).is_some()
    }

    /// Noms des tables, dans l'ordre du schéma.
    pub(crate) fn table_names(&self) -> Vec<String> {
        self.tables.iter().map(|t| t.name.clone()).collect()
    }

    /// Colonnes d'une table, dans l'ordre de déclaration.
    pub(crate) fn columns(&self, table: &str) -> Vec<String> {
        self.table(table).map(|t| t.columns.clone()).unwrap_or_default()
    }

    /// Passe chaque ligne de `table` à `each`, avec les colonnes demandées
    /// par leur nom (« rowid » : la clé de la ligne ; colonne absente ou
    /// ajoutée après coup : `Null`). `each` rend `false` pour arrêter. Une
    /// table absente n'a pas de ligne.
    pub(crate) fn rows(&mut self, table: &str, want: &[&str], each: &mut dyn FnMut(&[Value]) -> bool) -> Result<(), String> {
        let Some(t) = self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(table)) else { return Ok(()) };
        let order = if t.without_rowid { &t.keyed } else { &t.columns };
        // Pour chaque colonne voulue : rang dans l'enregistrement, ou clé de ligne.
        enum Want {
            Key,
            Col(usize),
            Missing,
        }
        let map: Vec<Want> = want
            .iter()
            .map(|w| match order.iter().position(|c| c.eq_ignore_ascii_case(w)) {
                Some(i) if !t.without_rowid && t.alias == Some(i) => Want::Key,
                Some(i) => Want::Col(i),
                None if w.eq_ignore_ascii_case("rowid") && !t.without_rowid => Want::Key,
                None => Want::Missing,
            })
            .collect();
        let (pg, cancel, what, root) = (&self.pg, self.cancel, trf!("table « {} »", "table “{}”", t.name), t.root);
        let mut values = vec![Value::Null; want.len()];
        let mut seen = HashSet::new();
        let mut stopped = false;
        let go = walk(pg, root, &what, &mut seen, cancel, &mut self.notes, &mut |key, pl, notes| {
            let cols = match record(pl, pg) {
                Ok(c) => c,
                Err(e) => {
                    notes.add(trf!("{what} : {e}", "{what}: {e}"));
                    return true;
                }
            };
            for (slot, w) in values.iter_mut().zip(&map) {
                *slot = match w {
                    Want::Key => key.map_or(Value::Null, Value::Int),
                    Want::Missing => Value::Null,
                    Want::Col(i) => match cols.get(*i) {
                        Some(&(t, off)) => match read_value(pl, pg, t, off) {
                            Ok(v) => v,
                            Err(e) => {
                                notes.add(trf!("{what} : {e}", "{what}: {e}"));
                                Value::Null
                            }
                        },
                        None => Value::Null,
                    },
                };
            }
            if !each(&values) {
                stopped = true;
                return false;
            }
            true
        });
        if !go && !stopped && cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        Ok(())
    }

    /// Anomalies rencontrées pendant la lecture jusqu'ici (elles sont rendues une fois).
    pub(crate) fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes).finish()
    }
}

/// Une valeur d'un enregistrement, d'après son type sériel.
fn read_value(pl: &mut Payload, pg: &Pager, t: u64, off: u64) -> Result<Value, String> {
    let len = serial_len(t).ok_or(tr!("type de valeur réservé", "reserved value type"))?;
    Ok(match t {
        0 => Value::Null,
        7 => {
            let b = pl.read(pg, off, 8)?;
            Value::Real(f64::from_be_bytes(b[..8].try_into().unwrap_or([0; 8])))
        }
        1..=6 | 8 | 9 => {
            let b = if len > 0 { pl.read(pg, off, len)? } else { Vec::new() };
            int_of(&b, t).map_or(Value::Null, Value::Int)
        }
        t if t >= 12 && t % 2 == 0 => {
            if len > BLOB_MAX {
                Value::Null
            } else {
                Value::Blob(pl.read(pg, off, len)?)
            }
        }
        _ => {
            let take = len.min(VALUE_TEXT_MAX);
            let b = pl.read(pg, off, take)?;
            Value::Text(text_of(&b, pg.encoding).trim_end_matches('\0').to_string())
        }
    })
}

/// Ouvre une base du volume, avec son journal WAL voisin s'il y en a un, et
/// la passe à `f`.
pub(crate) fn with_db<R>(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, f: impl FnOnce(&mut Db) -> R) -> Result<R, String> {
    let main = NodeSource { volume: vol.clone(), id };
    let wal = wal_of(vol, id).map(|w| NodeSource { volume: vol.clone(), id: w });
    let mut db = Db::open(&main, wal.as_ref().map(|w| w as &dyn ImageSource), cancel)?;
    Ok(f(&mut db))
}

// ---------------------------------------------------------------- fichiers

/// Nom utilisable comme élément de chemin.
fn clean(s: &str) -> String {
    let s = printable_name(s.trim()).replace(['/', '\\'], "_");
    if s.is_empty() || s == "." || s == ".." {
        "_".into()
    } else {
        s
    }
}

/// Les fichiers d'un enregistrement : BLOB reconnus (Core Data compris) et
/// textes en base64.
fn record_files(pl: &mut Payload, pg: &Pager, names: &[String], dir: &str, label: &str, out: &mut Vec<Child>) -> Result<(), String> {
    if pl.total < MIN_FILE {
        return Ok(());
    }
    let cols = record(pl, pg)?;
    for (i, &(t, off)) in cols.iter().enumerate() {
        let len = serial_len(t).unwrap_or(0);
        let blob = t >= 12 && t % 2 == 0;
        if !(blob && len >= MIN_FILE || !blob && t >= 13 && len >= 64) {
            continue;
        }
        let col = names.get(i).map(|s| clean(s)).unwrap_or_else(|| format!("colonne{}", i + 1));
        let path = |ext: &str| vec![dir.to_string(), format!("{label}_{col}.{ext}")];
        if blob {
            let head = pl.read(pg, off, len.min(PEEK as u64))?;
            // Core Data : un octet 0x01 devant le fichier lui-même.
            let (skip, ft) = match embedded_type(&head, len) {
                Some(ft) => (0, ft),
                None if head[0] == 1 => match embedded_type(&head[1..], len - 1) {
                    Some(ft) => (1, ft),
                    None => continue,
                },
                None => continue,
            };
            let size = len - skip;
            let segs = pl.segments(pg, off + skip, size)?;
            let data = if segs.iter().all(|s| s.0 == Src::Main) {
                ChildData::Slice(segs.iter().map(|s| (s.1, s.2)).collect())
            } else if size <= ENTRY_MAX {
                ChildData::Inline(pg.read_segs(&segs)?.into())
            } else {
                return Err(tr!("valeur du journal WAL trop grosse pour être copiée en mémoire", "WAL journal value too large to be copied in memory").into());
            };
            out.push(Child::file(path(ext_of(Some(ft))), size, data));
        } else {
            let head = pl.read(pg, off, len.min(320))?;
            let Some(start) = base64_start(&ascii_of(&head, pg.encoding)) else { continue };
            if len > TEXT_MAX {
                continue;
            }
            let all = pl.read(pg, off, len)?;
            let Some(bytes) = base64_decode(&ascii_of(&all, pg.encoding)[start..], ENTRY_MAX as usize) else { continue };
            let Some(ft) = embedded_type(&bytes[..bytes.len().min(PEEK)], bytes.len() as u64) else { continue };
            out.push(Child::file(path(ext_of(Some(ft))), bytes.len() as u64, ChildData::Inline(bytes.into())));
        }
    }
    Ok(())
}

/// Espace libre de la base (fichier principal seulement) : pages de la liste
/// libre, puis, dans chaque page d'arbre B, la zone non allouée entre les
/// pointeurs de cellules et les cellules, et les blocs libres chaînés.
/// Rend des extraits (position, longueur) du fichier.
/// Extraits (position, longueur).
type Extents = Vec<(u64, u64)>;

fn free_space(pg: &Pager, cancel: &AtomicBool) -> (Extents, Extents) {
    let size = pg.size as u64;
    let main_pages = pg.main.len() / size;
    let mut free: HashSet<u32> = HashSet::new();
    let mut pages = Vec::new();
    if let Ok(h) = read_vec(pg.main, 0, 100) {
        // Liste libre : pages « tronc » (suivante, nombre, feuilles), et leurs feuilles.
        let mut trunk = be32(&h, 32);
        let total = be32(&h, 36) as u64;
        while trunk != 0 && (trunk as u64) <= main_pages && free.len() as u64 <= total && free.insert(trunk) {
            let Ok(t) = read_vec(pg.main, (trunk as u64 - 1) * size, pg.size) else { break };
            let count = (be32(&t, 4) as usize).min((pg.usable - 8) / 4);
            for i in 0..count {
                let leaf = be32(&t, 8 + 4 * i);
                if leaf != 0 && (leaf as u64) <= main_pages {
                    free.insert(leaf);
                }
            }
            trunk = be32(&t, 0);
        }
    }
    let mut sorted: Vec<u32> = free.iter().copied().filter(|p| !pg.frames.contains_key(p)).collect();
    sorted.sort_unstable();
    for p in sorted {
        let at = (p as u64 - 1) * size;
        match pages.last_mut() {
            Some((o, l)) if *o + *l == at => *l += size,
            _ => pages.push((at, size)),
        }
    }
    let mut blocks = Vec::new();
    for p in 1..=main_pages.min(u32::MAX as u64) as u32 {
        if cancel.load(Ordering::Relaxed) || blocks.len() >= 1 << 20 {
            break;
        }
        if free.contains(&p) || pg.frames.contains_key(&p) {
            continue;
        }
        let base = (p as u64 - 1) * size;
        let Ok(buf) = read_vec(pg.main, base, pg.size) else { continue };
        let hdr = if p == 1 { 100 } else { 0 };
        let kind = buf.get(hdr).copied().unwrap_or(0);
        if !matches!(kind, 0x02 | 0x05 | 0x0A | 0x0D) {
            continue;
        }
        let n = be16(&buf, hdr + 3) as usize;
        let ptrs_end = hdr + if matches!(kind, 0x02 | 0x05) { 12 } else { 8 } + 2 * n;
        let content = match be16(&buf, hdr + 5) as usize {
            0 => 65536,
            c => c,
        }
        .min(pg.usable);
        if ptrs_end < content {
            blocks.push((base + ptrs_end as u64, (content - ptrs_end) as u64));
        }
        // Blocs libres chaînés : (suivant, taille).
        let mut fb = be16(&buf, hdr + 1) as usize;
        let mut guard = 0;
        while fb != 0 && fb + 4 <= pg.usable && guard < 4096 {
            let len = be16(&buf, fb + 2) as usize;
            if len < 4 || fb + len > pg.usable {
                break;
            }
            blocks.push((base + fb as u64, len as u64));
            fb = be16(&buf, fb) as usize;
            guard += 1;
        }
    }
    (pages, blocks)
}

/// Journal WAL voisin de la base : même dossier, nom suivi de « -wal ».
fn wal_of(vol: &Volume, id: u32) -> Option<u32> {
    let node = vol.node(id);
    let want = format!("{}-wal", node.name);
    vol.catalog.children(node.parent).iter().copied().find(|&c| c != id && !vol.node(c).is_dir && vol.node(c).name == want && vol.data_len(c) >= 32)
}

/// Inventorie les fichiers rangés dans une base SQLite du volume (et dans son journal WAL).
pub fn listing(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool) -> Result<Listing, String> {
    let main = NodeSource { volume: vol.clone(), id };
    let wal = wal_of(vol, id).map(|w| NodeSource { volume: vol.clone(), id: w });
    scan(&main, wal.as_ref().map(|w| w as &dyn ImageSource), cancel)
}

/// Texte d'une base du volume (avec son journal WAL), pour l'indexation du
/// contenu : voir `textes`.
pub fn textes_du_fichier(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, max_partie: usize, sortie: &mut dyn FnMut(String, String)) -> Result<Vec<String>, String> {
    let main = NodeSource { volume: vol.clone(), id };
    let wal = wal_of(vol, id).map(|w| NodeSource { volume: vol.clone(), id: w });
    textes(&main, wal.as_ref().map(|w| w as &dyn ImageSource), cancel, max_partie, sortie)
}

/// Texte des cellules d'une base, table par table, pour l'indexation du
/// contenu : une ligne par enregistrement, ses valeurs séparées par des
/// tabulations (textes, nombres, et BLOB lisibles comme du texte UTF-8).
/// Puis les enregistrements effacés ou remplacés retrouvés (`recover`), table
/// par table. Une table dont le texte dépasse `max_partie` octets est rendue
/// en plusieurs parties. Rend les anomalies rencontrées.
pub fn textes(main: &dyn ImageSource, wal: Option<&dyn ImageSource>, cancel: &AtomicBool, max_partie: usize, sortie: &mut dyn FnMut(String, String)) -> Result<Vec<String>, String> {
    let mut db = Db::open(main, wal, cancel)?;
    let max_partie = max_partie.max(1 << 16);
    let valeur = |v: &Value| -> Option<String> {
        match v {
            Value::Null => None,
            Value::Int(i) => Some(i.to_string()),
            Value::Real(r) => Some(r.to_string()),
            Value::Text(t) => Some(t.clone()),
            Value::Blob(b) => std::str::from_utf8(b).ok().filter(|t| !t.is_empty() && t.chars().all(|c| !c.is_control() || c.is_whitespace())).map(str::to_string),
        }
    };
    for name in db.table_names() {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let cols = db.columns(&name);
        let want: Vec<&str> = cols.iter().map(String::as_str).collect();
        let mut buf = String::new();
        let mut n = 0usize;
        let titre = |n: usize| if n == 0 { format!("table « {name} »") } else { format!("table « {name} » (suite {})", n + 1) };
        db.rows(&name, &want, &mut |vals| {
            let ligne: Vec<String> = vals.iter().filter_map(valeur).collect();
            if !ligne.is_empty() {
                buf.push_str(&ligne.join("\t"));
                buf.push('\n');
            }
            if buf.len() >= max_partie {
                sortie(titre(n), std::mem::take(&mut buf));
                n += 1;
            }
            !cancel.load(Ordering::Relaxed)
        })?;
        if !buf.is_empty() {
            sortie(titre(n), buf);
        }
    }
    let affinities: Vec<Vec<recover::Affinity>> = db.tables.iter().map(|t| t.affinities.clone()).collect();
    let (found, more) = recover::recover(&db.pg, &db.tables, &affinities, cancel);
    for r in &found {
        let csv = String::from_utf8_lossy(&recover::to_csv(r)).into_owned();
        if !csv.trim().is_empty() {
            sortie(format!("enregistrements effacés, table « {} »", r.table), csv);
        }
    }
    let mut notes = db.take_notes();
    notes.extend(more);
    Ok(notes)
}

/// Noms des tables du schéma (sans le journal WAL) : ce sur quoi
/// l'identification par signature reconnaît une base d'application.
pub(crate) fn table_names(main: &dyn ImageSource) -> Result<Vec<String>, String> {
    let pg = Pager::open(main, None)?;
    let mut notes = Notes::default();
    let tables = schema(&pg, &mut HashSet::new(), &AtomicBool::new(false), &mut notes);
    Ok(tables.into_iter().map(|t| t.name).collect())
}

/// Inventaire d'une base lue dans `main`, avec son journal WAL s'il y en a un.
pub fn scan(main: &dyn ImageSource, wal: Option<&dyn ImageSource>, cancel: &AtomicBool) -> Result<Listing, String> {
    let pg = Pager::open(main, wal)?;
    let mut notes = Notes::default();
    let mut seen = HashSet::new();
    let tables = schema(&pg, &mut seen, cancel, &mut notes);
    let mut children = Vec::new();
    for t in &tables {
        let dir = clean(&t.name);
        let mut row = 0u64;
        let what = trf!("table « {} »", "table “{}”", t.name);
        let go = walk(&pg, t.root, &what, &mut seen, cancel, &mut notes, &mut |key, pl, notes| {
            row += 1;
            let (names, label) = match key {
                Some(k) => (&t.columns, k.to_string()),
                None => (&t.keyed, row.to_string()),
            };
            if let Err(e) = record_files(pl, &pg, names, &dir, &label, &mut children) {
                notes.add(trf!("{what}, ligne {label} : {e}", "{what}, row {label}: {e}"));
            }
            children.len() < MAX_CHILDREN
        });
        if !go {
            break;
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(tr!("interrompu", "interrupted").into());
    }
    if children.len() >= MAX_CHILDREN {
        notes.add(trf!("plus de {MAX_CHILDREN} fichiers : inventaire arrêté", "more than {MAX_CHILDREN} files: inventory stopped"));
    }
    // Espace libre de la base : pages libres et blocs libres des pages, où
    // subsistent souvent des enregistrements effacés. Rangé sous « $Espace
    // libre » pour la recherche et le carving ; les enregistrements n'y sont
    // pas reconstitués.
    // Enregistrements effacés ou remplacés, table par table, en CSV.
    let affinities: Vec<Vec<recover::Affinity>> = tables.iter().map(|t| t.affinities.clone()).collect();
    let (found, more) = recover::recover(&pg, &tables, &affinities, cancel);
    for n in more {
        notes.add(n);
    }
    for r in &found {
        let csv = recover::to_csv(r);
        let name = format!("{}.csv", clean(&r.table));
        children.push(Child::file(vec!["$Enregistrements effacés".into(), name], csv.len() as u64, ChildData::Inline(Arc::from(csv))));
    }
    let (pages, blocks) = free_space(&pg, cancel);
    let (np, nb): (u64, u64) = (pages.iter().map(|s| s.1).sum(), blocks.iter().map(|s| s.1).sum());
    for (nom, taille, segments) in [("pages_libres.bin", np, pages), ("blocs_libres.bin", nb, blocks)] {
        if taille > 0 {
            let mut zone = Child::file(vec!["$Espace libre".into(), nom.into()], taille, ChildData::Slice(segments));
            zone.flags = F_RAW_AREA;
            children.push(zone);
        }
    }
    let format = if pg.wal.is_some() { tr!("SQLite (avec journal WAL)", "SQLite (with WAL journal)") } else { "SQLite" };
    Ok(Listing { format, children, notes: notes.finish() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_colonnes() {
        let (c, k) = column_names("CREATE TABLE \"t\" (id INTEGER PRIMARY KEY, \"nom\"\"x\" TEXT, [data] BLOB, `w` INT DEFAULT (1, 2), CHECK (id > 0))");
        assert_eq!(c, ["id", "nom\"x", "data", "w"]);
        assert_eq!(k, ["id", "nom\"x", "data", "w"]);
        let (c, k) = column_names("CREATE TABLE m(a TEXT, b BLOB, c INT, PRIMARY KEY (c, a)) WITHOUT ROWID");
        assert_eq!(c, ["a", "b", "c"]);
        assert_eq!(k, ["c", "a", "b"]);
        assert_eq!(column_names("CREATE TABLE x AS SELECT 1").0, Vec::<String>::new());
    }

    #[test]
    fn alias_du_rowid() {
        let sql = "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR)";
        assert_eq!(rowid_alias(sql, &column_names(sql).0), Some(0));
        let sql = "CREATE TABLE moz_places (  id INTEGER PRIMARY KEY, url LONGVARCHAR)";
        assert_eq!(rowid_alias(sql, &column_names(sql).0), Some(0));
        let sql = "CREATE TABLE t (a TEXT, id INTEGER, PRIMARY KEY (id))";
        assert_eq!(rowid_alias(sql, &column_names(sql).0), Some(1));
        let sql = "CREATE TABLE t (id INT PRIMARY KEY, b TEXT)";
        assert_eq!(rowid_alias(sql, &column_names(sql).0), None);
        let sql = "CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) )";
        assert_eq!(rowid_alias(sql, &column_names(sql).0), None);
    }

    #[test]
    fn taille_locale() {
        let src = crate::source::MemSource(Arc::from(Vec::new()));
        let pg = Pager { main: &src, wal: None, frames: HashMap::new(), history: Vec::new(), size: 4096, usable: 4096, pages: 0, encoding: 1 };
        // Valeurs de la documentation : X = U-35 pour une feuille de table, M = ((U-12)*32/255)-23.
        assert_eq!(pg.local_size(4061, true), 4061);
        // K = 489 + 3573 = 4062 > X : seuls M octets restent dans la page.
        assert_eq!(pg.local_size(4062, true), 489);
        assert_eq!(pg.local_size(10_000, true), 489 + (10_000 - 489) % 4092);
        assert_eq!(pg.local_size(1002, false), 1002);
        assert_eq!(pg.local_size(5000, false), 489 + (5000 - 489) % 4092);
    }
}

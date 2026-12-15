//! Bases ESE (« Jet Blue ») : WebCacheV01.dat d'Internet Explorer 10 et 11
//! et d'Edge d'avant Chromium, spartan.edb (favoris de cet Edge), et bien
//! d'autres bases de Windows.
//!
//! Lecture seule, en Rust pur, d'après la description publiée du format
//! (projet libesedb) : en-tête, pages et leurs étiquettes, catalogue
//! (MSysObjects), arbres B des tables, colonnes fixes, variables et
//! étiquetées, valeurs longues rangées à part, compressions 7 bits et
//! LZXPRESS. Les journaux de transactions (.log) ne sont pas rejoués : une
//! base fermée sans soin (« dirty shutdown ») peut ne pas montrer ses
//! dernières écritures.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::source::{read_vec, ImageSource};

pub const MAGIC: [u8; 4] = [0xEF, 0xCD, 0xAB, 0x89];

/// Au-delà, les valeurs longues d'une table ne sont plus chargées en mémoire.
const LV_BUDGET: usize = 256 << 20;

#[derive(Clone, Debug, PartialEq)]
pub enum EseValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Bin(Vec<u8>),
}

impl EseValue {
    pub fn int(&self) -> Option<i64> {
        match self {
            EseValue::Int(i) => Some(*i),
            EseValue::Real(r) => Some(*r as i64),
            EseValue::Text(t) => t.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn text(&self) -> String {
        match self {
            EseValue::Null => String::new(),
            EseValue::Int(i) => i.to_string(),
            EseValue::Real(r) => r.to_string(),
            EseValue::Text(t) => t.clone(),
            EseValue::Bin(b) => String::from_utf8_lossy(b).trim_end_matches('\0').to_string(),
        }
    }

    pub fn bin(&self) -> Option<&[u8]> {
        match self {
            EseValue::Bin(b) => Some(b),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Column {
    pub id: u32,
    pub name: String,
    pub ctype: u32,
    size: u32,
    codepage: u32,
    /// Position dans la partie fixe de l'enregistrement (colonnes fixes).
    offset: usize,
}

#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    fdp: u32,
    lv_fdp: u32,
    pub columns: Vec<Column>,
}

pub struct Ese<'a> {
    src: &'a dyn ImageSource,
    page_size: usize,
    small: bool,
    pages: u64,
    pub tables: Vec<Table>,
    pub dirty: bool,
    notes: Vec<String>,
}

/// Une étiquette de page : sa valeur et ses drapeaux.
struct Tag<'p> {
    data: &'p [u8],
    flags: u8,
}

struct Page {
    buf: Vec<u8>,
    flags: u32,
    tags: usize,
    header: usize,
    small: bool,
}

const FLAG_ROOT: u32 = 0x1;
const FLAG_LEAF: u32 = 0x2;
const FLAG_SPACE: u32 = 0x20;
const FLAG_INDEX: u32 = 0x40;
const TAG_DELETED: u8 = 0x2;
const TAG_COMMON: u8 = 0x4;

impl Page {
    fn tag(&self, i: usize) -> Option<Tag<'_>> {
        let at = self.buf.len().checked_sub(4 * (i + 1))?;
        let cb = u16::from_le_bytes([self.buf[at], self.buf[at + 1]]);
        let ib = u16::from_le_bytes([self.buf[at + 2], self.buf[at + 3]]);
        let mask = if self.small { 0x1FFF } else { 0x7FFF };
        let (size, off) = ((cb & mask) as usize, (ib & mask) as usize);
        let start = self.header + off;
        let data = self.buf.get(start..start + size)?;
        let flags = if self.small { (ib >> 13) as u8 } else { data.get(1).map_or(0, |b| b >> 5) };
        Some(Tag { data, flags })
    }

    fn is_leaf(&self) -> bool {
        self.flags & FLAG_LEAF != 0
    }
}

/// Clé et données d'un nœud ; `prefix` : clé commune de la page.
fn node<'t>(tag: &Tag<'t>, prefix: &[u8]) -> Option<(Vec<u8>, &'t [u8])> {
    let b = tag.data;
    let mut at = 0;
    let mut key = Vec::new();
    if tag.flags & TAG_COMMON != 0 {
        let n = (u16::from_le_bytes([*b.first()?, *b.get(1)?]) & 0x1FFF) as usize;
        key.extend_from_slice(&prefix[..n.min(prefix.len())]);
        key.resize(n, 0);
        at = 2;
    }
    let n = (u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]) & 0x1FFF) as usize;
    at += 2;
    key.extend_from_slice(b.get(at..at + n)?);
    at += n;
    Some((key, &b[at..]))
}

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl<'a> Ese<'a> {
    pub fn open(src: &'a dyn ImageSource, cancel: &AtomicBool) -> Result<Ese<'a>, String> {
        let h = read_vec(src, 0, 668).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if h.len() < 240 || h[4..8] != MAGIC {
            return Err(tr!("en-tête ESE absent", "ESE header missing").into());
        }
        let raw = le32(&h, 236) as usize;
        let page_size = if raw == 0 { 4096 } else { raw };
        if !matches!(page_size, 2048 | 4096 | 8192 | 16384 | 32768) {
            return Err(trf!("taille de page incohérente ({raw})", "inconsistent page size ({raw})"));
        }
        let state = le32(&h, 52);
        let mut db =
            Ese { src, page_size, small: page_size <= 8192, pages: src.len() / page_size as u64, tables: Vec::new(), dirty: state == 2, notes: Vec::new() };
        if db.dirty {
            db.notes.push(
                tr!("base fermée sans soin (« dirty shutdown ») : les dernières écritures, encore dans les journaux .log voisins, ne sont pas rejouées. \
                 Pour les voir, réparez une copie avec « esentutl /r » puis « esentutl /p » sous Windows.", "database closed carelessly (“dirty shutdown”): the last writes, still in the neighboring .log journals, are not replayed. To see them, repair a copy with “esentutl /r” then “esentutl /p” on Windows.")
                    .into(),
            );
        }
        db.catalog(cancel)?;
        Ok(db)
    }

    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn page(&self, n: u32) -> Option<Page> {
        if n == 0 || (n as u64) + 2 > self.pages {
            return None;
        }
        let buf = read_vec(self.src, (n as u64 + 1) * self.page_size as u64, self.page_size).ok()?;
        if buf.len() != self.page_size {
            return None;
        }
        let tags = (le16(&buf, 34) & 0x0FFF) as usize;
        let flags = le32(&buf, 36);
        let header = if self.small { 40 } else { 80 };
        Some(Page { buf, flags, tags, header, small: self.small })
    }

    /// Parcourt les feuilles de l'arbre qui part de `root` : (clé, données,
    /// marqué effacé). Un nœud marqué effacé garde ses données tant que la base
    /// n'a pas été nettoyée. Rend `false` si l'arrêt a été demandé.
    fn walk(&self, root: u32, cancel: &AtomicBool, each: &mut dyn FnMut(&[u8], &[u8], bool) -> bool) -> bool {
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        let mut bad = 0usize;
        while let Some(p) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            if !seen.insert(p) {
                continue;
            }
            let Some(page) = self.page(p) else {
                bad += 1;
                continue;
            };
            if page.flags & (FLAG_SPACE | FLAG_INDEX) != 0 && p != root {
                continue;
            }
            // Étiquette 0 : clé commune (pages qui ne sont pas racines).
            let prefix: Vec<u8> = if page.flags & FLAG_ROOT == 0 { page.tag(0).map(|t| t.data.to_vec()).unwrap_or_default() } else { Vec::new() };
            let mut kids = Vec::new();
            for i in 1..page.tags {
                let Some(tag) = page.tag(i) else { continue };
                let Some((key, data)) = node(&tag, &prefix) else { continue };
                if page.is_leaf() {
                    if !each(&key, data, tag.flags & TAG_DELETED != 0) {
                        return true;
                    }
                } else if data.len() >= 4 {
                    kids.push(le32(data, 0));
                }
            }
            stack.extend(kids.into_iter().rev());
        }
        let _ = bad;
        true
    }

    /// Catalogue (MSysObjects, page 4) : tables, colonnes, valeurs longues.
    fn catalog(&mut self, cancel: &AtomicBool) -> Result<(), String> {
        let mut rows: Vec<(u32, u16, u32, u32, u32, u32, String)> = Vec::new();
        self.walk(4, cancel, &mut |_, d, deleted| {
            if deleted || d.len() < 30 {
                return true;
            }
            let (last_fixed, last_var, var_off) = (d[0], d[1], le16(d, 2) as usize);
            if last_fixed < 7 {
                return true;
            }
            let objid = le32(d, 4);
            let ty = le16(d, 8);
            let id = le32(d, 10);
            let coltyp = le32(d, 14);
            let space = le32(d, 18);
            let pages_or_locale = le32(d, 26);
            // Nom : première colonne variable (128).
            let mut name = String::new();
            if last_var >= 128 {
                let n_var = (last_var - 127) as usize;
                let end = le16(d, var_off);
                let start = var_off + 2 * n_var;
                if end & 0x8000 == 0 {
                    if let Some(b) = d.get(start..start + (end & 0x7FFF) as usize) {
                        name = String::from_utf8_lossy(b).into_owned();
                    }
                }
            }
            rows.push((objid, ty, id, coltyp, space, pages_or_locale, name));
            true
        });
        if rows.is_empty() {
            return Err(tr!("catalogue illisible", "unreadable catalog").into());
        }
        let mut by_obj: HashMap<u32, usize> = HashMap::new();
        for (objid, ty, id, coltyp, space, locale, name) in rows {
            match ty {
                1 => {
                    by_obj.insert(objid, self.tables.len());
                    self.tables.push(Table { name, fdp: coltyp, lv_fdp: 0, columns: Vec::new() });
                }
                2 => {
                    if let Some(&t) = by_obj.get(&objid) {
                        self.tables[t].columns.push(Column { id, name, ctype: coltyp, size: space, codepage: locale, offset: 0 });
                    }
                }
                4 => {
                    if let Some(&t) = by_obj.get(&objid) {
                        self.tables[t].lv_fdp = coltyp;
                    }
                }
                _ => {}
            }
        }
        for t in &mut self.tables {
            t.columns.sort_by_key(|c| c.id);
            let mut off = 0;
            for c in t.columns.iter_mut().filter(|c| c.id < 128) {
                c.offset = off;
                off += fixed_size(c.ctype).unwrap_or(c.size as usize);
            }
        }
        Ok(())
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    /// Passe chaque ligne de `table` à `each`, avec les colonnes demandées
    /// par leur nom (absente : `Null`). `each` rend `false` pour arrêter.
    /// Les lignes marquées effacées sont laissées de côté.
    pub fn rows(&mut self, table: &str, want: &[&str], cancel: &AtomicBool, each: &mut dyn FnMut(&[EseValue]) -> bool) -> Result<(), String> {
        self.rows_all(table, want, cancel, &mut |v, deleted| deleted || each(v))
    }

    /// Comme `rows`, lignes marquées effacées comprises : le second argument
    /// de `each` le dit. Une ligne effacée reste lisible dans la base tant
    /// qu'ESE n'a pas récupéré sa place ; c'est souvent le cas.
    pub fn rows_all(&mut self, table: &str, want: &[&str], cancel: &AtomicBool, each: &mut dyn FnMut(&[EseValue], bool) -> bool) -> Result<(), String> {
        let Some(t) = self.table(table).cloned() else { return Ok(()) };
        let cols: Vec<Option<Column>> = want.iter().map(|w| t.columns.iter().find(|c| c.name.eq_ignore_ascii_case(w)).cloned()).collect();
        let mut lv: Option<LongValues> = None;
        let mut values = vec![EseValue::Null; want.len()];
        let mut records: Vec<(Vec<u8>, bool)> = Vec::new();
        // Les enregistrements sont copiés : les valeurs longues se lisent ensuite dans un autre arbre.
        let go = self.walk(t.fdp, cancel, &mut |_, d, deleted| {
            records.push((d.to_vec(), deleted));
            records.len() < 5_000_000
        });
        if !go {
            return Err(tr!("interrompu", "interrupted").into());
        }
        for (rec, deleted) in &records {
            for (slot, c) in values.iter_mut().zip(&cols) {
                *slot = match c {
                    Some(c) => self.value(rec, c, &t, &mut lv, cancel),
                    None => EseValue::Null,
                };
            }
            if !each(&values, *deleted) {
                break;
            }
        }
        Ok(())
    }

    /// Valeur d'une colonne dans un enregistrement.
    fn value(&self, d: &[u8], c: &Column, t: &Table, lv: &mut Option<LongValues>, cancel: &AtomicBool) -> EseValue {
        if d.len() < 4 {
            return EseValue::Null;
        }
        let (last_fixed, last_var, var_off) = (d[0] as u32, d[1] as u32, le16(d, 2) as usize);
        let raw: Option<Vec<u8>> = if c.id < 128 {
            if c.id > last_fixed {
                return EseValue::Null;
            }
            let bitmap = var_off.saturating_sub(last_fixed.div_ceil(8) as usize);
            let bit = (c.id - 1) as usize;
            if d.get(bitmap + bit / 8).is_some_and(|b| b & (1 << (bit % 8)) != 0) {
                return EseValue::Null;
            }
            let size = fixed_size(c.ctype).unwrap_or(c.size as usize);
            d.get(4 + c.offset..4 + c.offset + size).map(<[u8]>::to_vec)
        } else if c.id < 256 {
            if c.id > last_var || last_var < 128 {
                return EseValue::Null;
            }
            let n_var = (last_var - 127) as usize;
            let idx = (c.id - 128) as usize;
            let data_start = var_off + 2 * n_var;
            let end = le16(d, var_off + 2 * idx);
            if end & 0x8000 != 0 {
                return EseValue::Null;
            }
            let start = if idx == 0 { 0 } else { (le16(d, var_off + 2 * (idx - 1)) & 0x7FFF) as usize };
            d.get(data_start + start..data_start + (end & 0x7FFF) as usize).map(<[u8]>::to_vec)
        } else {
            match self.tagged(d, c.id, last_var, var_off) {
                Some((flags, bytes)) => {
                    if flags & 0x20 != 0 {
                        return EseValue::Null;
                    }
                    let mut v = bytes.to_vec();
                    let mut separated = flags & 0x04 != 0;
                    if flags & 0x08 != 0 {
                        let (first, sep) = first_of_multi(&v, flags);
                        v = first;
                        separated |= sep;
                    }
                    if separated {
                        // Rangée à part : la donnée est l'identifiant de la valeur longue,
                        // sur 4 octets, ou 8 dans les bases récentes (Windows 10 et suivants).
                        if lv.as_ref().is_none_or(|l| l.lid != v.len()) {
                            *lv = Some(LongValues { lid: v.len(), map: self.long_values(t, v.len(), cancel) });
                        }
                        let key: Vec<u8> = v.iter().rev().copied().collect();
                        match lv.as_ref().and_then(|l| l.map.get(&key)) {
                            Some(full) => v = full.clone(),
                            None => return EseValue::Null,
                        }
                    } else if flags & 0x02 != 0 {
                        v = decompress(&v).unwrap_or(v);
                    }
                    Some(v)
                }
                None => None,
            }
        };
        match raw {
            Some(b) => convert(&b, c),
            None => EseValue::Null,
        }
    }

    /// Colonne étiquetée : (drapeaux, octets).
    fn tagged<'d>(&self, d: &'d [u8], id: u32, last_var: u32, var_off: usize) -> Option<(u8, &'d [u8])> {
        let n_var = if last_var >= 128 { (last_var - 127) as usize } else { 0 };
        let mut start = var_off + 2 * n_var;
        if n_var > 0 {
            start += (le16(d, var_off + 2 * (n_var - 1)) & 0x7FFF) as usize;
        }
        let area = d.get(start..)?;
        if area.len() < 4 {
            return None;
        }
        let mask = if self.small { 0x1FFF } else { 0x7FFF };
        let first = (le16(area, 2) & mask) as usize;
        let count = first / 4;
        if count == 0 || first > area.len() {
            return None;
        }
        for i in 0..count {
            let cid = le16(area, 4 * i) as u32;
            if cid != id {
                continue;
            }
            let raw = le16(area, 4 * i + 2);
            let off = (raw & mask) as usize;
            let end = if i + 1 < count { (le16(area, 4 * (i + 1) + 2) & mask) as usize } else { area.len() };
            let (has_flags, null) = if self.small { (raw & 0x4000 != 0, raw & 0x2000 != 0) } else { (true, false) };
            if null {
                return Some((0x20, &[]));
            }
            let body = area.get(off..end.max(off))?;
            return Some(if has_flags { (*body.first()?, &body[1..]) } else { (0, body) });
        }
        None
    }

    /// Toutes les valeurs longues d'une table : identifiant (grand-boutiste) → octets.
    /// `lid` : taille de l'identifiant, 4 octets, ou 8 (« LID64 ») dans les bases
    /// récentes. Chaque valeur a une clé d'en-tête (l'identifiant : référence et
    /// taille totale), puis des morceaux (l'identifiant et leur position).
    fn long_values(&self, t: &Table, lid: usize, cancel: &AtomicBool) -> HashMap<Vec<u8>, Vec<u8>> {
        let mut sizes: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut chunks: HashMap<Vec<u8>, Vec<(u32, Vec<u8>)>> = HashMap::new();
        let mut budget = 0usize;
        if t.lv_fdp != 0 {
            // Morceaux marqués effacés compris : ils servent aux lignes effacées.
            self.walk(t.lv_fdp, cancel, &mut |k, d, _| {
                if k.len() == lid && d.len() >= 8 {
                    sizes.insert(k.to_vec(), le32(d, 4) as usize);
                } else if k.len() == lid + 4 {
                    let off = u32::from_be_bytes([k[lid], k[lid + 1], k[lid + 2], k[lid + 3]]);
                    budget += d.len();
                    chunks.entry(k[..lid].to_vec()).or_default().push((off, d.to_vec()));
                }
                budget < LV_BUDGET
            });
        }
        let mut out = HashMap::new();
        for (id, mut parts) in chunks {
            parts.sort_by_key(|p| p.0);
            let total = sizes.get(&id).copied().unwrap_or(0);
            let mut buf = Vec::new();
            for (i, (off, data)) in parts.iter().enumerate() {
                let next = parts.get(i + 1).map_or(total, |p| p.0 as usize);
                let expect = next.saturating_sub(*off as usize);
                if data.len() != expect && expect > 0 {
                    buf.extend(decompress(data).unwrap_or_else(|| data.clone()));
                } else {
                    buf.extend_from_slice(data);
                }
            }
            out.insert(id, buf);
        }
        out
    }
}

/// Valeurs longues d'une table, chargées à la première qui est demandée.
struct LongValues {
    /// Taille des identifiants : 4 ou 8 octets.
    lid: usize,
    map: HashMap<Vec<u8>, Vec<u8>>,
}

fn fixed_size(ctype: u32) -> Option<usize> {
    Some(match ctype {
        1 | 2 => 1,
        3 | 17 => 2,
        4 | 6 | 14 => 4,
        5 | 7 | 8 | 15 => 8,
        16 => 16,
        _ => return None,
    })
}

/// Premier élément d'une colonne à valeurs multiples, et s'il est rangé à
/// part (valeur longue : la donnée est alors son identifiant).
fn first_of_multi(v: &[u8], flags: u8) -> (Vec<u8>, bool) {
    if flags & 0x10 != 0 {
        // Deux valeurs : la taille de la première, puis les deux.
        let n = *v.first().unwrap_or(&0) as usize;
        return (v.get(1..1 + n).unwrap_or_default().to_vec(), false);
    }
    let raw = le16(v, 0);
    let first = (raw & 0x7FFF) as usize;
    let end = if first >= 4 { (le16(v, 2) & 0x7FFF) as usize } else { v.len() };
    (v.get(first..end.max(first)).unwrap_or_default().to_vec(), raw & 0x8000 != 0)
}

/// Convertit les octets d'une colonne selon son type.
fn convert(b: &[u8], c: &Column) -> EseValue {
    let le = |n: usize| b.get(..n).map(|s| s.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64));
    match c.ctype {
        1 | 2 => le(1).map_or(EseValue::Null, |v| EseValue::Int(v as i64)),
        3 => le(2).map_or(EseValue::Null, |v| EseValue::Int(v as u16 as i16 as i64)),
        17 => le(2).map_or(EseValue::Null, |v| EseValue::Int(v as i64)),
        4 => le(4).map_or(EseValue::Null, |v| EseValue::Int(v as u32 as i32 as i64)),
        14 => le(4).map_or(EseValue::Null, |v| EseValue::Int(v as i64)),
        5 | 8 | 15 => le(8).map_or(EseValue::Null, |v| EseValue::Int(v as i64)),
        6 => le(4).map_or(EseValue::Null, |v| EseValue::Real(f32::from_bits(v as u32) as f64)),
        7 => le(8).map_or(EseValue::Null, |v| EseValue::Real(f64::from_bits(v))),
        10 | 12 => EseValue::Text(text(b, c.codepage)),
        _ => EseValue::Bin(b.to_vec()),
    }
}

fn text(b: &[u8], codepage: u32) -> String {
    let s = if codepage == 1200 || (b.len() >= 4 && b.len().is_multiple_of(2) && b[1] == 0 && b[3] == 0) {
        String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        b.iter().map(|&c| c as char).collect()
    };
    s.trim_end_matches('\0').to_string()
}

/// Décompresse une valeur : 7 bits (ASCII ou UTF-16) ou LZXPRESS. `None` si
/// le schéma est inconnu.
pub fn decompress(b: &[u8]) -> Option<Vec<u8>> {
    let id = *b.first()? >> 3;
    match id {
        1 | 2 => {
            let wide = id == 2;
            let body = &b[1..];
            let total_bits = body.len() * 8;
            // Bits inutilisés du dernier octet : codés dans l'octet de tête.
            let used_last = (b[0] & 7) as usize + 1;
            let bits = total_bits.saturating_sub(8 - used_last.min(8));
            let chars = bits / 7;
            let mut out = Vec::with_capacity(chars * if wide { 2 } else { 1 });
            let (mut acc, mut n) = (0u32, 0u32);
            'all: for &c in body {
                acc |= (c as u32) << n;
                n += 8;
                while n >= 7 {
                    if out.len() / if wide { 2 } else { 1 } >= chars {
                        break 'all;
                    }
                    out.push((acc & 0x7F) as u8);
                    if wide {
                        out.push(0);
                    }
                    acc >>= 7;
                    n -= 7;
                }
            }
            Some(out)
        }
        3 => {
            let size = le16(b, 1) as usize;
            lzxpress(b.get(3..)?, size.max(1) * 2 + 4096)
        }
        _ => None,
    }
}

/// LZXPRESS simple ([MS-XCA] « Plain LZ77 »).
fn lzxpress(src: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let (mut i, mut flags, mut nflags, mut half) = (0usize, 0u32, 0u32, None::<usize>);
    while i < src.len() {
        if nflags == 0 {
            flags = le32(src, i);
            i += 4;
            nflags = 32;
        }
        nflags -= 1;
        if flags & (1 << nflags) == 0 {
            out.push(*src.get(i)?);
            i += 1;
        } else {
            if i >= src.len() {
                break;
            }
            let m = le16(src, i) as usize;
            i += 2;
            let off = (m >> 3) + 1;
            let mut len = m & 7;
            if len == 7 {
                match half.take() {
                    None => {
                        half = Some(i);
                        len = (*src.get(i)? & 0x0F) as usize;
                        i += 1;
                    }
                    Some(h) => len = (src[h] >> 4) as usize,
                }
                if len == 15 {
                    len = *src.get(i)? as usize;
                    i += 1;
                    if len == 255 {
                        len = le16(src, i) as usize;
                        i += 2;
                        if len == 0 {
                            len = le32(src, i) as usize;
                            i += 4;
                        }
                        len = len.checked_sub(22)?;
                    }
                    len += 15;
                }
                len += 7;
            }
            len += 3;
            if off > out.len() || out.len() + len > max {
                return None;
            }
            let start = out.len() - off;
            for k in 0..len {
                let c = out[start + k];
                out.push(c);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sept_bits() {
        // « Hello » compressé en 7 bits : octet de tête 0x08 | (bits utilisés - 1).
        let text = b"Hello";
        let mut body = Vec::new();
        let (mut acc, mut n) = (0u32, 0u32);
        for &c in text {
            acc |= (c as u32) << n;
            n += 7;
            while n >= 8 {
                body.push(acc as u8);
                acc >>= 8;
                n -= 8;
            }
        }
        let used = if n > 0 {
            body.push(acc as u8);
            n
        } else {
            8
        };
        let mut b = vec![0x08 | (used as u8 - 1)];
        b.extend(body);
        assert_eq!(decompress(&b).unwrap(), b"Hello");
    }

    #[test]
    fn lz77() {
        // « abcabcabc » : 3 littéraux, puis une copie de 6 octets à distance 3.
        let mut src = (0b0001u32 << 28).to_le_bytes().to_vec();
        src.extend_from_slice(b"abc");
        src.extend_from_slice(&(((3 - 1) << 3 | (6 - 3)) as u16).to_le_bytes());
        assert_eq!(lzxpress(&src, 100).unwrap(), b"abcabcabc");
    }
}

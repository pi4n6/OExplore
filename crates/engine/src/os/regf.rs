//! Ruches du registre Windows (format « regf ») : SYSTEM, SOFTWARE, SAM,
//! NTUSER.DAT, UsrClass.dat, Amcache.hve…
//!
//! Lecture seule, en mémoire, d'après la spécification publique du format
//! (M. Suhanov, projet libregf) : bloc de base, cellules, clés (nk), listes
//! de sous-clés (lf, lh, li, ri), valeurs (vk) et données longues (db).
//!
//! Une ruche dont les numéros de séquence diffèrent (« sale ») n'a pas reçu
//! ses dernières écritures, restées dans les journaux de transactions voisins
//! (.LOG1, .LOG2). Les journaux au format récent (Windows 8.1 et suivants,
//! entrées « HvLE ») sont rejoués ici, en mémoire seulement : chaque entrée
//! est vérifiée (empreintes Marvin32, numéros de séquence consécutifs)
//! avant d'être appliquée. Le fichier de la preuve n'est jamais modifié.

use super::{filetime, le16, le32, le64};

const BASE: usize = 4096;
/// Au plus tant de sous-clés ou de valeurs par clé (une ruche falsifiée en
/// annoncerait des milliards).
const MAX_ITEMS: usize = 200_000;

pub struct Hive {
    data: Vec<u8>,
    root: u32,
    minor: u32,
    /// Numéros de séquence différents : écritures en attente dans les journaux.
    pub dirty: bool,
    /// Dernière écriture du bloc de base (secondes Unix).
    pub last_written: Option<i64>,
    /// Ce qui a été fait des journaux de transactions, en une phrase.
    pub recovery: Option<String>,
    /// Somme de contrôle du bloc de base fausse.
    pub bad_checksum: bool,
    /// Nom du fichier enregistré dans le bloc de base (« \??\C:\Windows\…\SYSTEM »).
    pub embedded_name: String,
}

#[derive(Clone, Copy)]
pub struct RegKey<'h> {
    h: &'h Hive,
    off: u32,
}

pub struct RegValue<'h> {
    h: &'h Hive,
    off: u32,
    pub name: String,
    pub vtype: u32,
}

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

fn checksum(b: &[u8]) -> u32 {
    let mut x = 0u32;
    for i in 0..127 {
        x ^= le32(b, i * 4);
    }
    match x {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        x => x,
    }
}

impl Hive {
    /// Lit une ruche ; `logs` : contenu des journaux de transactions voisins
    /// (.LOG1, .LOG2), rejoués si la ruche est sale.
    pub fn parse(mut data: Vec<u8>, logs: &[Vec<u8>]) -> Result<Hive, String> {
        if data.len() < BASE + 32 || &data[..4] != b"regf" {
            return Err(tr!("en-tête de ruche (« regf ») absent", "hive header (“regf”) missing").into());
        }
        let primary = le32(&data, 4);
        let secondary = le32(&data, 8);
        let bad_checksum = checksum(&data) != le32(&data, 0x1FC);
        let dirty = primary != secondary;
        let mut recovery = None;
        if dirty {
            recovery = Some(match replay(&mut data, secondary, logs) {
                (0, _) if logs.is_empty() => tr!("ruche « sale » : journaux de transactions (.LOG1, .LOG2) absents, les dernières écritures manquent", "“dirty” hive: transaction logs (.LOG1, .LOG2) missing, the last writes are missing").to_string(),
                (0, why) => trf!("ruche « sale » : aucune entrée des journaux de transactions n'a pu être rejouée ({why}) ; les dernières écritures peuvent manquer", "“dirty” hive: no transaction log entry could be replayed ({why}); the last writes may be missing"),
                (n, _) => trf!("ruche « sale » : {n} entrée(s) des journaux de transactions rejouée(s), en mémoire seulement", "“dirty” hive: {n} transaction log entry(ies) replayed, in memory only"),
            });
        }
        let root = le32(&data, 0x24);
        let minor = le32(&data, 0x18);
        let embedded_name = super::utf16z(data.get(0x30..0x70).unwrap_or_default());
        let last_written = filetime(le64(&data, 0x0C));
        let h = Hive { data, root, minor, dirty, last_written, recovery, bad_checksum, embedded_name };
        if h.key(root).is_none() {
            return Err(tr!("clé racine illisible", "unreadable root key").into());
        }
        Ok(h)
    }

    /// Données d'une cellule (sans son en-tête de taille).
    fn cell(&self, off: u32) -> Option<&[u8]> {
        if off == u32::MAX || off == 0 && self.root != 0 {
            return None;
        }
        let pos = BASE.checked_add(off as usize)?;
        let raw = i32::from_le_bytes(self.data.get(pos..pos + 4)?.try_into().ok()?);
        let size = raw.unsigned_abs() as usize;
        if size < 8 {
            return None;
        }
        self.data.get(pos + 4..pos + size)
    }

    fn key(&self, off: u32) -> Option<RegKey<'_>> {
        let c = self.cell(off)?;
        (c.len() >= 0x4C && &c[..2] == b"nk").then_some(RegKey { h: self, off })
    }

    pub fn root(&self) -> RegKey<'_> {
        RegKey { h: self, off: self.root }
    }

    /// Clé à ce chemin (« Microsoft\Windows NT\CurrentVersion »), à partir de la racine.
    pub fn open(&self, path: &str) -> Option<RegKey<'_>> {
        self.root().open(path)
    }

    /// Format 1.4 ou plus : données longues découpées en segments (db).
    fn big_data(&self) -> bool {
        self.minor >= 4
    }
}

impl<'h> RegKey<'h> {
    fn c(&self) -> &'h [u8] {
        self.h.cell(self.off).unwrap_or_default()
    }

    pub fn name(&self) -> String {
        let c = self.c();
        let len = le16(c, 0x48) as usize;
        let raw = c.get(0x4C..0x4C + len).unwrap_or_default();
        if le16(c, 2) & 0x20 != 0 {
            raw.iter().map(|&b| b as char).collect()
        } else {
            super::utf16z(raw)
        }
    }

    /// Dernière modification de la clé (secondes Unix).
    pub fn last_written(&self) -> Option<i64> {
        filetime(le64(self.c(), 4))
    }

    /// Nom de classe (sert peu, sauf à quelques clés de SAM et SYSTEM).
    pub fn class_name(&self) -> String {
        let c = self.c();
        let (off, len) = (le32(c, 0x30), le16(c, 0x4A) as usize);
        self.h.cell(off).map(|b| super::utf16z(b.get(..len).unwrap_or(b))).unwrap_or_default()
    }

    pub fn subkeys(&self) -> Vec<RegKey<'h>> {
        let c = self.c();
        let count = le32(c, 0x14) as usize;
        let mut out = Vec::new();
        if count > 0 {
            self.list(le32(c, 0x1C), 0, &mut out);
        }
        out
    }

    fn list(&self, off: u32, depth: u32, out: &mut Vec<RegKey<'h>>) {
        let Some(c) = self.h.cell(off) else { return };
        if depth > 4 || c.len() < 4 {
            return;
        }
        let n = le16(c, 2) as usize;
        match &c[..2] {
            b"lf" | b"lh" => {
                for i in 0..n.min((c.len() - 4) / 8) {
                    if out.len() >= MAX_ITEMS {
                        return;
                    }
                    if let Some(k) = self.h.key(le32(c, 4 + 8 * i)) {
                        out.push(k);
                    }
                }
            }
            b"li" => {
                for i in 0..n.min((c.len() - 4) / 4) {
                    if out.len() >= MAX_ITEMS {
                        return;
                    }
                    if let Some(k) = self.h.key(le32(c, 4 + 4 * i)) {
                        out.push(k);
                    }
                }
            }
            b"ri" => {
                for i in 0..n.min((c.len() - 4) / 4) {
                    self.list(le32(c, 4 + 4 * i), depth + 1, out);
                }
            }
            _ => {}
        }
    }

    pub fn subkey(&self, name: &str) -> Option<RegKey<'h>> {
        self.subkeys().into_iter().find(|k| k.name().eq_ignore_ascii_case(name))
    }

    /// Sous-clé à ce chemin, séparé par « \ » ou « / ».
    pub fn open(&self, path: &str) -> Option<RegKey<'h>> {
        let mut cur = *self;
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            cur = cur.subkey(part)?;
        }
        Some(cur)
    }

    pub fn values(&self) -> Vec<RegValue<'h>> {
        let c = self.c();
        let count = (le32(c, 0x24) as usize).min(MAX_ITEMS);
        let Some(list) = self.h.cell(le32(c, 0x28)) else { return Vec::new() };
        let mut out = Vec::new();
        for i in 0..count.min(list.len() / 4) {
            let off = le32(list, 4 * i);
            let Some(v) = self.h.cell(off) else { continue };
            if v.len() < 0x14 || &v[..2] != b"vk" {
                continue;
            }
            let nlen = le16(v, 2) as usize;
            let raw = v.get(0x14..0x14 + nlen).unwrap_or_default();
            let name = if le16(v, 0x10) & 1 != 0 { raw.iter().map(|&b| b as char).collect() } else { super::utf16z(raw) };
            out.push(RegValue { h: self.h, off, name, vtype: le32(v, 0x0C) });
        }
        out
    }

    /// Valeur nommée ; « » : la valeur par défaut.
    pub fn value(&self, name: &str) -> Option<RegValue<'h>> {
        self.values().into_iter().find(|v| v.name.eq_ignore_ascii_case(name))
    }

    pub fn str(&self, name: &str) -> Option<String> {
        self.value(name).and_then(|v| v.string()).filter(|s| !s.is_empty())
    }

    pub fn u32(&self, name: &str) -> Option<u32> {
        self.value(name).and_then(|v| v.u32())
    }

    pub fn u64(&self, name: &str) -> Option<u64> {
        self.value(name).and_then(|v| v.u64())
    }

    pub fn bin(&self, name: &str) -> Option<Vec<u8>> {
        self.value(name).map(|v| v.data())
    }

    /// Sous-clés à toute profondeur (au plus `max`), avec leur chemin relatif.
    pub fn descendants(&self, max: usize) -> Vec<(String, RegKey<'h>)> {
        let mut out = Vec::new();
        let mut stack: Vec<(String, RegKey<'h>, u32)> = vec![(String::new(), *self, 0)];
        while let Some((path, k, depth)) = stack.pop() {
            if depth > 64 {
                continue;
            }
            for s in k.subkeys().into_iter().rev() {
                if out.len() >= max {
                    return out;
                }
                let p = if path.is_empty() { s.name() } else { format!("{path}\\{}", s.name()) };
                out.push((p.clone(), s));
                stack.push((p, s, depth + 1));
            }
        }
        out
    }
}

impl RegValue<'_> {
    /// Données brutes de la valeur.
    pub fn data(&self) -> Vec<u8> {
        let Some(v) = self.h.cell(self.off) else { return Vec::new() };
        let raw_size = le32(v, 4);
        let size = (raw_size & 0x7FFF_FFFF) as usize;
        let off = le32(v, 8);
        if raw_size & 0x8000_0000 != 0 {
            // Au plus 4 octets, rangés à la place du pointeur.
            return v.get(8..8 + size.min(4)).unwrap_or_default().to_vec();
        }
        if size == 0 {
            return Vec::new();
        }
        let Some(cell) = self.h.cell(off) else { return Vec::new() };
        if size > 16_344 && self.h.big_data() && cell.len() >= 8 && &cell[..2] == b"db" {
            let n = le16(cell, 2) as usize;
            let Some(list) = self.h.cell(le32(cell, 4)) else { return Vec::new() };
            let mut out = Vec::with_capacity(size.min(64 << 20));
            for i in 0..n.min(list.len() / 4) {
                let Some(seg) = self.h.cell(le32(list, 4 * i)) else { break };
                let take = (size - out.len()).min(16_344).min(seg.len());
                out.extend_from_slice(&seg[..take]);
                if out.len() >= size {
                    break;
                }
            }
            return out;
        }
        cell.get(..size.min(cell.len())).unwrap_or_default().to_vec()
    }

    /// Texte (REG_SZ, REG_EXPAND_SZ ; aussi un binaire qui en contient).
    pub fn string(&self) -> Option<String> {
        let d = self.data();
        match self.vtype {
            REG_SZ | REG_EXPAND_SZ | REG_BINARY | 0 => Some(super::utf16z(&d)),
            REG_MULTI_SZ => Some(self.multi().join(tr!(" ; ", "; "))),
            REG_DWORD => self.u32().map(|n| n.to_string()),
            REG_QWORD => self.u64().map(|n| n.to_string()),
            _ => None,
        }
    }

    pub fn multi(&self) -> Vec<String> {
        let d = self.data();
        let units: Vec<u16> = d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        units.split(|&u| u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
    }

    pub fn u32(&self) -> Option<u32> {
        let d = self.data();
        match self.vtype {
            REG_SZ | REG_EXPAND_SZ => super::utf16z(&d).trim().parse().ok(),
            5 => (d.len() >= 4).then(|| u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
            _ => (d.len() >= 4).then(|| le32(&d, 0)),
        }
    }

    pub fn u64(&self) -> Option<u64> {
        let d = self.data();
        match d.len() {
            8.. => Some(le64(&d, 0)),
            4..=7 => Some(le32(&d, 0) as u64),
            _ => None,
        }
    }

    /// Valeur lisible, quel que soit son type.
    pub fn display(&self) -> String {
        match self.vtype {
            REG_SZ | REG_EXPAND_SZ => self.string().unwrap_or_default(),
            REG_MULTI_SZ => self.multi().join(tr!(" ; ", "; ")),
            REG_DWORD => self.u32().map(|n| format!("{n} ({n:#x})")).unwrap_or_default(),
            REG_QWORD => self.u64().map(|n| format!("{n} ({n:#x})")).unwrap_or_default(),
            _ => {
                let d = self.data();
                let mut s: String = d.iter().take(64).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                if d.len() > 64 {
                    s.push_str(&trf!(" … ({} octets)", " … ({} bytes)", d.len()));
                }
                s
            }
        }
    }
}

// ------------------------------------------------- journaux de transactions

/// Empreinte Marvin32 (graine des journaux du registre).
fn marvin32(data: &[u8], seed: u64) -> u64 {
    let (mut lo, mut hi) = (seed as u32, (seed >> 32) as u32);
    let block = |lo: &mut u32, hi: &mut u32| {
        *hi ^= *lo;
        *lo = lo.rotate_left(20);
        *lo = lo.wrapping_add(*hi);
        *hi = hi.rotate_left(9);
        *hi ^= *lo;
        *lo = lo.rotate_left(27);
        *lo = lo.wrapping_add(*hi);
        *hi = hi.rotate_left(19);
    };
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        lo = lo.wrapping_add(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        block(&mut lo, &mut hi);
    }
    let r = chunks.remainder();
    let last = match r.len() {
        0 => 0x80,
        1 => 0x8000 | r[0] as u32,
        2 => 0x80_0000 | u16::from_le_bytes([r[0], r[1]]) as u32,
        _ => 0x8000_0000 | (r[2] as u32) << 16 | u16::from_le_bytes([r[0], r[1]]) as u32,
    };
    lo = lo.wrapping_add(last);
    block(&mut lo, &mut hi);
    block(&mut lo, &mut hi);
    (hi as u64) << 32 | lo as u64
}

const MARVIN_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

/// Une entrée « HvLE » vérifiée : (séquence, taille des données de la ruche, pages (position, octets)).
type Entry<'a> = (u32, u32, Vec<(usize, &'a [u8])>);

fn entries(log: &[u8]) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    if log.len() < 512 || &log[..4] != b"regf" {
        return out;
    }
    let mut pos = 512usize;
    while pos + 40 <= log.len() && out.len() < 100_000 {
        let e = &log[pos..];
        if &e[..4] != b"HvLE" {
            break;
        }
        let size = le32(e, 4) as usize;
        if size < 40 || !size.is_multiple_of(512) || size > e.len() {
            break;
        }
        let e = &e[..size];
        let (seq, bins, count) = (le32(e, 12), le32(e, 16), le32(e, 20) as usize);
        if marvin32(&e[..32], MARVIN_SEED) != le64(e, 32) || marvin32(&e[40..], MARVIN_SEED) != le64(e, 24) {
            break;
        }
        let mut pages = Vec::new();
        let mut data_at = 40 + 8 * count;
        let mut ok = data_at <= size;
        for i in 0..count {
            if !ok {
                break;
            }
            let (off, len) = (le32(e, 40 + 8 * i) as usize, le32(e, 44 + 8 * i) as usize);
            match e.get(data_at..data_at + len) {
                Some(d) if off.is_multiple_of(4096) && len.is_multiple_of(4096) => {
                    pages.push((off, d));
                    data_at += len;
                }
                _ => ok = false,
            }
        }
        if !ok {
            break;
        }
        out.push((seq, bins, pages));
        pos += size;
    }
    out
}

/// Rejoue les entrées des journaux à partir du numéro de séquence `from`.
/// Rend le nombre d'entrées appliquées, et la raison s'il n'y en a aucune.
fn replay(data: &mut Vec<u8>, from: u32, logs: &[Vec<u8>]) -> (usize, String) {
    let all: Vec<Entry> = logs.iter().flat_map(|l| entries(l)).collect();
    if all.is_empty() {
        let old = logs.iter().any(|l| l.len() > 520 && &l[512..516] == b"DIRT");
        return (0, if old { tr!("journaux au format ancien (Windows 7 et antérieurs), non rejoués", "logs in the old format (Windows 7 and earlier), not replayed").into() } else { tr!("aucune entrée valide", "no valid entry").into() });
    }
    let mut expected = from;
    let mut applied = 0usize;
    let mut last_seq = None;
    while let Some((seq, bins, pages)) = all.iter().find(|e| e.0 == expected) {
        // Une entrée forgée ne doit pas faire réserver des gigaoctets : la ruche
        // grandit au plus de 256 Mio, et ne dépasse pas 1 Gio.
        let need = BASE + *bins as usize;
        if need > (1 << 30) || need > data.len() + (256 << 20) {
            break;
        }
        if data.len() < need {
            data.resize(need, 0);
        }
        for (off, page) in pages {
            let at = BASE + off;
            if at + page.len() <= data.len() {
                data[at..at + page.len()].copy_from_slice(page);
            }
        }
        data[0x28..0x2C].copy_from_slice(&bins.to_le_bytes());
        applied += 1;
        last_seq = Some(*seq);
        expected = seq.wrapping_add(1);
    }
    if let Some(s) = last_seq {
        data[4..8].copy_from_slice(&s.to_le_bytes());
        data[8..12].copy_from_slice(&s.to_le_bytes());
    }
    (applied, trf!("aucune entrée ne suit la séquence {from}", "no entry follows sequence {from}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruche_minimale() {
        // Bloc de base, puis une cellule nk « ROOT » avec une valeur DWORD.
        let mut d = vec![0u8; BASE + 4096];
        d[..4].copy_from_slice(b"regf");
        d[4..8].copy_from_slice(&1u32.to_le_bytes());
        d[8..12].copy_from_slice(&1u32.to_le_bytes());
        d[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        d[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        let mut put = |at: usize, cell: &[u8]| {
            let size = -((cell.len() + 4).next_multiple_of(8) as i32);
            d[BASE + at..BASE + at + 4].copy_from_slice(&size.to_le_bytes());
            d[BASE + at + 4..BASE + at + 4 + cell.len()].copy_from_slice(cell);
        };
        let mut nk = vec![0u8; 0x4C + 4];
        nk[..2].copy_from_slice(b"nk");
        nk[2] = 0x20;
        nk[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
        nk[0x28..0x2C].copy_from_slice(&0x100u32.to_le_bytes());
        nk[0x48] = 4;
        nk[0x4C..0x50].copy_from_slice(b"ROOT");
        put(0x20, &nk);
        put(0x100, &0x200u32.to_le_bytes());
        let mut vk = vec![0u8; 0x14 + 5];
        vk[..2].copy_from_slice(b"vk");
        vk[2] = 5;
        vk[4..8].copy_from_slice(&0x8000_0004u32.to_le_bytes());
        vk[8..12].copy_from_slice(&42u32.to_le_bytes());
        vk[0x0C] = REG_DWORD as u8;
        vk[0x10] = 1;
        vk[0x14..0x19].copy_from_slice(b"Count");
        put(0x200, &vk);
        let h = Hive::parse(d, &[]).unwrap();
        assert_eq!(h.root().name(), "ROOT");
        assert_eq!(h.root().u32("count"), Some(42));
        assert!(!h.dirty);
    }
}

//! Valideurs des artefacts du système, des exécutables et des fichiers OLE :
//! formats que l'identification par signature reconnaît et qu'un examen
//! cherche aussi dans l'espace libre (journaux d'événements effacés, ruches
//! copiées puis supprimées, raccourcis, vidages de la mémoire d'un processus…).
//!
//! Même règle que pour les autres formats (`formats`) : la fin est établie par
//! la structure, jamais devinée, et « fiable » n'est dit que si les sommes de
//! contrôle du format ont été recalculées (EVTX, PE dont la somme est remplie).

use super::formats::{be32, crc_range, found, found_ext, Found};
use super::inflate::Crc32;
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};

// --------------------------------------------------------------- EVTX

const EVTX_CHUNK: u64 = 65_536;

/// Fragment EVTX à `at` : en-tête (CRC-32 des octets 0–120 et 128–512), puis
/// enregistrements (CRC-32 de 512 jusqu'à la fin des données). `None` : pas un
/// fragment ; sinon, vrai si les enregistrements ont aussi leur somme juste.
fn evtx_chunk_at(r: &mut Reader, at: u64) -> Option<bool> {
    if at + EVTX_CHUNK > r.limit() {
        return None;
    }
    let h = r.get(at, 512)?.to_vec();
    if &h[..8] != b"ElfChnk\0" || le32(&h, 40) != 128 {
        return None;
    }
    let mut c = Crc32::new();
    c.update(&h[..120]);
    c.update(&h[128..512]);
    if c.finish() != le32(&h, 124) {
        return None;
    }
    let free = le32(&h, 48) as u64;
    if !(512..=EVTX_CHUNK).contains(&free) {
        return Some(false);
    }
    let mut d = Crc32::new();
    Some(crc_range(r, &mut d, at + 512, free - 512) && d.finish() == le32(&h, 52))
}

/// Journal EVTX : en-tête de fichier (CRC-32), puis autant de fragments qu'il
/// l'annonce, chacun contrôlé. Un fichier dont les fragments manquent ressort
/// partiel ; un fichier « sale » (sommes non mises à jour), probable.
pub(super) fn evtx(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 128)?.to_vec();
    if le32(&h, 32) != 128 || le16(&h, 38) != 3 || le16(&h, 40) != 4096 {
        return None;
    }
    let mut c = Crc32::new();
    c.update(&h[..120]);
    if c.finish() != le32(&h, 124) {
        return None;
    }
    let declared = (le16(&h, 42) as u64).max(1);
    let (mut n, mut all) = (0u64, true);
    while n < declared {
        match evtx_chunk_at(r, 4096 + n * EVTX_CHUNK) {
            Some(ok) => {
                all &= ok;
                n += 1;
            }
            None => break,
        }
    }
    if n == 0 {
        return None;
    }
    let level = if n < declared {
        Partial
    } else if all {
        Verified
    } else {
        Consistent
    };
    found_ext(4096 + n * EVTX_CHUNK, level, "evtx")
}

/// Fragment EVTX isolé (journal effacé dont l'en-tête manque) : 64 Kio.
pub(super) fn evtx_chunk(r: &mut Reader) -> Option<Found> {
    match evtx_chunk_at(r, 0)? {
        true => found_ext(EVTX_CHUNK, Verified, "elfchnk"),
        false => found_ext(EVTX_CHUNK, Consistent, "elfchnk"),
    }
}

/// Journal d'événements ancien (EVT, Windows XP et 2003) : en-tête, et
/// enregistrement de fin (`11111111 22222222 33333333 44444444`) là où
/// l'en-tête le place. Journal non bouclé : il s'arrête après cet
/// enregistrement ; bouclé : il occupe sa taille maximale.
pub(super) fn evt(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 0x30)?.to_vec();
    if le32(&h, 8) != 1 || le32(&h, 12) != 1 || le32(&h, 0x2C) != 0x30 {
        return None;
    }
    let (start, end, max) = (le32(&h, 16) as u64, le32(&h, 20) as u64, le32(&h, 32) as u64);
    if start < 0x30 || end < 0x30 || (start > end && end + 0x28 > max) {
        return None;
    }
    const EOF: &[u8] = b"\x28\0\0\0\x11\x11\x11\x11\x22\x22\x22\x22\x33\x33\x33\x33\x44\x44\x44\x44";
    if !r.is(end, EOF) {
        // Journal resté ouvert (arrêt brutal, copie à chaud) : l'en-tête date ;
        // l'enregistrement de fin est ailleurs, et le fichier fait sa taille entière.
        let dirty = le32(&h, 36) & 1 != 0;
        let seen = max <= r.limit() && (0x30..max).step_by(4).any(|p| r.is(p, EOF));
        return if dirty && seen && max.is_multiple_of(4096) { found_ext(max, Consistent, "evt") } else { None };
    }
    let len = if start <= end { end + 0x28 } else { max };
    if len > r.limit() {
        return None;
    }
    found_ext(len, Consistent, "evt")
}

// ------------------------------------------------------------- registre

/// Ruche : bloc de base (somme XOR des 508 premiers octets), puis les blocs
/// « hbin » à la suite, chacun à la position qu'il annonce, jusqu'à la taille
/// déclarée. Sans somme de contrôle des données : « probable ».
pub(super) fn hive(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 4096)?.to_vec();
    if le32(&h, 20) != 1 || !(1..=6).contains(&le32(&h, 24)) || le32(&h, 28) != 0 || le32(&h, 32) != 1 {
        return None;
    }
    let mut x = (0..127).fold(0u32, |a, i| a ^ le32(&h, i * 4));
    x = match x {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        v => v,
    };
    if x != le32(&h, 508) {
        return None;
    }
    let size = le32(&h, 40) as u64;
    if size == 0 || !size.is_multiple_of(4096) {
        return None;
    }
    let end = 4096 + size;
    let mut pos = 4096u64;
    while pos < end {
        let Some(b) = r.get(pos, 12) else { break };
        let sz = le32(b, 8) as u64;
        if &b[..4] != b"hbin" || le32(b, 4) as u64 != pos - 4096 || sz == 0 || !sz.is_multiple_of(4096) || pos + sz > end {
            break;
        }
        pos += sz;
    }
    if pos == end {
        found_ext(end, Consistent, "hiv")
    } else if pos > 4096 {
        found_ext(pos, Partial, "hiv")
    } else {
        None
    }
}

// ------------------------------------------------------------- raccourcis

const LNK_CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

/// Raccourci Windows ([MS-SHLLINK]) : en-tête, liste d'identifiants, LinkInfo,
/// chaînes, blocs supplémentaires jusqu'au bloc final. Chaque partie annonce sa
/// taille, et la suivante doit commencer là.
pub(super) fn lnk(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 0x4C)?.to_vec();
    if le32(&h, 0) != 0x4C || h[4..20] != LNK_CLSID || h[0x42..0x4C].iter().any(|&b| b != 0) || le32(&h, 0x3C) > 11 {
        return None;
    }
    let flags = le32(&h, 0x14);
    let mut pos = 0x4Cu64;
    if flags & 0x01 != 0 {
        let end = pos + 2 + le16(r.get(pos, 2)?, 0) as u64;
        let mut p = pos + 2;
        loop {
            let s = le16(r.get(p, 2)?, 0) as u64;
            if s == 0 {
                p += 2;
                break;
            }
            if s < 2 {
                return None;
            }
            p += s;
            if p > end {
                return None;
            }
        }
        if p != end {
            return None;
        }
        pos = end;
    }
    if flags & 0x02 != 0 {
        let li = r.get(pos, 28)?;
        let (size, header) = (le32(li, 0) as u64, le32(li, 4));
        if size < 28 || !(header == 0x1C || header >= 0x24) || header as u64 > size {
            return None;
        }
        pos += size;
    }
    let wide = if flags & 0x80 != 0 { 2 } else { 1 };
    for bit in [0x04u32, 0x08, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            pos += 2 + le16(r.get(pos, 2)?, 0) as u64 * wide;
        }
    }
    for _ in 0..64 {
        let size = le32(r.get(pos, 4)?, 0) as u64;
        if size < 4 {
            return found_ext(pos + 4, Consistent, "lnk");
        }
        if size < 8 || le32(r.get(pos + 4, 4)?, 0) & 0xFFFF_0000 != 0xA000_0000 {
            return None;
        }
        pos += size;
        if pos >= r.limit() {
            return None;
        }
    }
    None
}

// --------------------------------------------------------------- Prefetch

/// Prefetch non compressé (Windows XP à 8.1) : la taille du fichier est dans
/// son en-tête. Compressé (« MAM », Windows 10 et 11) : le flux est
/// décompressé, et doit donner un Prefetch de la taille annoncée ; sa fin est
/// là où la lecture s'arrête.
pub(super) fn prefetch(r: &mut Reader) -> Option<Found> {
    if r.is(0, b"MAM\x04") {
        let plain = r.le32(4)? as usize;
        if !(0x98..=16 << 20).contains(&plain) {
            return None;
        }
        let packed = r.vec(8, (r.limit() - 8).min(plain as u64 + 4096))?;
        let (out, n) = crate::fs::wof::xpress_huffman_longueur(&packed, plain)?;
        return if out.get(4..8) != Some(b"SCCA") { None } else { found_ext(8 + n as u64, Consistent, "pf") };
    }
    let h = r.get(0, 0x6C)?.to_vec();
    if &h[4..8] != b"SCCA" || !matches!(le32(&h, 0), 17 | 23 | 26 | 30 | 31) {
        return None;
    }
    let size = le32(&h, 12) as u64;
    if !(0x98..=16 << 20).contains(&size) || size > r.limit() {
        return None;
    }
    // Nom de l'exécutable : UTF-16 imprimable, terminé par un caractère nul.
    let units: Vec<u16> = h[0x10..0x4C].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let n = units.iter().position(|&u| u == 0)?;
    if n == 0 || units[..n].iter().any(|&u| u < 0x20) {
        return None;
    }
    let (names, names_len) = (le32(&h, 0x64) as u64, le32(&h, 0x68) as u64);
    if names < 0x54 || names + names_len > size {
        return None;
    }
    found_ext(size, Consistent, "pf")
}

// ------------------------------------------------------------- minidump

/// Minividage (MDMP) : la fin est celle des flux de son répertoire et des
/// données qu'ils désignent (mémoire, piles, noms de modules).
pub(super) fn minidump(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let (streams, dir) = (le32(&h, 8) as u64, le32(&h, 12) as u64);
    if le16(&h, 4) != 0xA793 || !(1..=1024).contains(&streams) || dir < 32 {
        return None;
    }
    let mut end = dir + streams * 12;
    let limit = r.limit();
    let seen = |end: &mut u64, at: u64, len: u64| -> Option<()> {
        let e = at.checked_add(len)?;
        if e > limit {
            return None;
        }
        *end = (*end).max(e);
        Some(())
    };
    for i in 0..streams {
        let d = r.get(dir + i * 12, 12)?.to_vec();
        let (kind, size, rva) = (le32(&d, 0), le32(&d, 4) as u64, le32(&d, 8) as u64);
        if kind == 0 || size == 0 {
            continue;
        }
        seen(&mut end, rva, size)?;
        match kind {
            // ThreadListStream : pile et contexte de chaque fil.
            3 => {
                let n = le32(r.get(rva, 4)?, 0) as u64;
                for t in 0..n.min(65_536) {
                    let e = r.get(rva + 4 + t * 48, 48)?.to_vec();
                    seen(&mut end, le32(&e, 36) as u64, le32(&e, 32) as u64)?;
                    seen(&mut end, le32(&e, 44) as u64, le32(&e, 40) as u64)?;
                }
            }
            // ModuleListStream : nom (MINIDUMP_STRING), enregistrements CodeView et divers.
            4 => {
                let n = le32(r.get(rva, 4)?, 0) as u64;
                for m in 0..n.min(65_536) {
                    let e = r.get(rva + 4 + m * 108, 108)?.to_vec();
                    let name = le32(&e, 20) as u64;
                    if name > 0 {
                        let len = le32(r.get(name, 4)?, 0) as u64;
                        seen(&mut end, name, 4 + len + 2)?;
                    }
                    seen(&mut end, le32(&e, 80) as u64, le32(&e, 76) as u64)?;
                    seen(&mut end, le32(&e, 88) as u64, le32(&e, 84) as u64)?;
                }
            }
            // MemoryListStream : chaque plage, à sa position.
            5 => {
                let n = le32(r.get(rva, 4)?, 0) as u64;
                for m in 0..n.min(1 << 20) {
                    let e = r.get(rva + 4 + m * 16, 16)?.to_vec();
                    seen(&mut end, le32(&e, 12) as u64, le32(&e, 8) as u64)?;
                }
            }
            // Memory64ListStream : les plages bout à bout, à partir de BaseRva.
            9 => {
                let head = r.get(rva, 16)?.to_vec();
                let (n, base) = (le64(&head, 0), le64(&head, 8));
                let mut total = 0u64;
                for m in 0..n.min(1 << 22) {
                    total = total.checked_add(le64(r.get(rva + 16 + m * 16 + 8, 8)?, 0))?;
                }
                seen(&mut end, base, total)?;
            }
            _ => {}
        }
    }
    found_ext(end, Consistent, "dmp")
}

// ------------------------------------------------------------------ OLE

/// Fichier composé OLE ([MS-CFB]) : la fin est celle du dernier secteur
/// alloué dans la table d'allocation (FAT) ; l'entrée racine du répertoire
/// doit être à sa place. L'extension vient des flux du répertoire.
pub(super) fn ole(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let (major, shift) = (le16(&h, 0x1A), le16(&h, 0x1E));
    if le16(&h, 0x1C) != 0xFFFE || !((major == 3 && shift == 9) || (major == 4 && shift == 12)) || le16(&h, 0x20) != 6 {
        return None;
    }
    let ssz = 1u64 << shift;
    let per = ssz / 4;
    let nfat = le32(&h, 0x2C) as u64;
    if nfat == 0 || nfat > 1 << 16 {
        return None;
    }
    let mut fat: Vec<u32> = (0..109.min(nfat)).map(|i| le32(&h, 0x4C + 4 * i as usize)).collect();
    let mut difat = le32(&h, 0x44);
    for _ in 0..le32(&h, 0x48).min(1 << 12) {
        if fat.len() as u64 >= nfat || difat >= 0xFFFF_FFFA {
            break;
        }
        let sec = r.get((difat as u64 + 1) * ssz, ssz as usize)?.to_vec();
        for i in 0..per - 1 {
            if (fat.len() as u64) < nfat {
                fat.push(le32(&sec, i as usize * 4));
            }
        }
        difat = le32(&sec, (per as usize - 1) * 4);
    }
    if fat.len() as u64 != nfat || fat.iter().any(|&s| s >= 0xFFFF_FFFA) {
        return None;
    }
    // Dernier secteur alloué : la dernière entrée de la FAT qui n'est pas libre.
    let mut last = None;
    for (k, &s) in fat.iter().enumerate() {
        let sec = r.get((s as u64 + 1) * ssz, ssz as usize)?;
        if let Some(i) = (0..per as usize).rev().find(|&i| le32(sec, i * 4) != 0xFFFF_FFFF) {
            last = Some(k as u64 * per + i as u64);
        }
    }
    let last = last?;
    let len = (last + 2) * ssz;
    if len > r.limit() {
        return None;
    }
    // Entrée racine (type 5) en tête du premier secteur du répertoire.
    let dir = le32(&h, 0x30) as u64;
    if dir > last || r.get((dir + 1) * ssz, 128)?.get(0x42) != Some(&5) {
        return None;
    }
    let ext = ole_ext(r, &fat, ssz, dir as u32);
    found_ext(len, Consistent, ext)
}

/// Extension d'un fichier OLE d'après les noms de ses flux (au plus 32 secteurs de répertoire).
fn ole_ext(r: &mut Reader, fat: &[u32], ssz: u64, first: u32) -> &'static str {
    let per = ssz / 4;
    let mut names: Vec<String> = Vec::new();
    let mut clsid = [0u8; 16];
    let mut cur = first;
    for i in 0..32 {
        if cur >= 0xFFFF_FFFA {
            break;
        }
        let Some(sec) = r.get((cur as u64 + 1) * ssz, ssz as usize).map(<[u8]>::to_vec) else { break };
        for (k, e) in sec.chunks_exact(128).enumerate() {
            if i == 0 && k == 0 {
                clsid.copy_from_slice(&e[0x50..0x60]);
            }
            if e[0x42] != 0 {
                let n = (le16(e, 0x40) as usize).clamp(2, 64);
                names.push(crate::catalog::utf16le(&e[..n - 2]));
            }
        }
        let Some(&f) = fat.get((cur as u64 / per) as usize) else { break };
        let Some(s) = r.get((f as u64 + 1) * ssz + (cur as u64 % per) * 4, 4) else { break };
        cur = le32(s, 0);
    }
    let has = |n: &str| names.iter().any(|x| x.eq_ignore_ascii_case(n));
    if has("WordDocument") {
        "doc"
    } else if has("Workbook") || has("Book") {
        "xls"
    } else if has("PowerPoint Document") {
        "ppt"
    } else if has("__properties_version1.0") || names.iter().any(|x| x.starts_with("__substg1.0_")) {
        "msg"
    } else if has("VisioDocument") {
        "vsd"
    } else if has("Quill") {
        "pub"
    } else if has("DestList") {
        "automaticDestinations-ms"
    } else if has("Catalog") {
        "db"
    } else if matches!(clsid[0], 0x82 | 0x84 | 0x86) && clsid[1..] == *b"\x10\x0C\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46" {
        "msi"
    } else {
        "ole"
    }
}

// ------------------------------------------------------------ exécutables

/// Somme de contrôle PE (celle d'`ImageHlp`) des `len` premiers octets, le
/// champ de la somme (à `at`) compté comme nul.
fn pe_checksum(r: &mut Reader, len: u64, at: u64) -> Option<u32> {
    let mut sum = 0u64;
    let mut pos = 0u64;
    while pos < len {
        let n = (len - pos).min(1 << 16) as usize;
        let b = r.get(pos, n)?;
        for (i, w) in b.chunks(2).enumerate() {
            let o = pos + 2 * i as u64;
            let v = if (at..at + 4).contains(&o) { 0 } else { w[0] as u64 | (*w.get(1).unwrap_or(&0) as u64) << 8 };
            sum += v;
        }
        sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
        pos += n as u64;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    Some((sum as u32).wrapping_add(len as u32))
}

/// Exécutable PE : en-têtes, sections (position et taille brutes), table des
/// certificats (Authenticode, rangée à la fin). Fiable si la somme de contrôle
/// de l'en-tête est remplie et se recalcule à l'identique.
pub(super) fn pe(r: &mut Reader) -> Option<Found> {
    let e = le32(r.get(0, 64)?, 0x3C) as u64;
    if !(0x40..=0x1000).contains(&e) {
        return None;
    }
    let c = r.get(e, 24)?.to_vec();
    let (nsec, opt_size, traits) = (le16(&c, 6) as u64, le16(&c, 20) as u64, le16(&c, 22));
    if &c[..4] != b"PE\0\0" || !(1..=96).contains(&nsec) || opt_size < 96 {
        return None;
    }
    let opt = r.get(e + 24, opt_size as usize)?.to_vec();
    let magic = le16(&opt, 0);
    if !matches!(magic, 0x10B | 0x20B) {
        return None;
    }
    let (align, headers, checksum, subsystem) = (le32(&opt, 36) as u64, le32(&opt, 60) as u64, le32(&opt, 64), le16(&opt, 68));
    if !align.is_power_of_two() || !(0x20..=0x1_0000).contains(&align) || headers == 0 {
        return None;
    }
    let table = e + 24 + opt_size;
    let mut end = headers.max(table + nsec * 40);
    let secs = r.get(table, (nsec * 40) as usize)?.to_vec();
    for s in secs.chunks_exact(40) {
        let (raw, ptr) = (le32(s, 16) as u64, le32(s, 20) as u64);
        if raw > 0 {
            if ptr < table {
                return None;
            }
            end = end.max(ptr + raw);
        }
    }
    // Certificats : position dans le fichier (et non adresse en mémoire), répertoire n° 4.
    let dirs = if magic == 0x20B { 112 } else { 96 };
    if le32(&opt, dirs - 4) > 4 && opt.len() >= dirs + 40 {
        let (off, size) = (le32(&opt, dirs + 32) as u64, le32(&opt, dirs + 36) as u64);
        if off > 0 && size > 0 {
            end = end.max(off + size);
        }
    }
    if end > r.limit() || end > u32::MAX as u64 {
        return None;
    }
    let level = if checksum != 0 && pe_checksum(r, end, e + 24 + 64) == Some(checksum) { Verified } else { Consistent };
    let ext = if traits & 0x2000 != 0 {
        "dll"
    } else if subsystem == 1 {
        "sys"
    } else if (10..=13).contains(&subsystem) {
        "efi"
    } else {
        "exe"
    };
    found_ext(end, level, ext)
}

/// Exécutable ELF : la fin est celle de la table des sections, des segments et
/// des sections qui ont un contenu dans le fichier.
pub(super) fn elf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64)?.to_vec();
    let (class, data) = (h[4], h[5]);
    if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) || h[6] != 1 {
        return None;
    }
    let be = data == 2;
    let u16_ = |b: &[u8], o: usize| (if be { le16(b, o).swap_bytes() } else { le16(b, o) }) as u64;
    let u32_ = |b: &[u8], o: usize| (if be { le32(b, o).swap_bytes() } else { le32(b, o) }) as u64;
    let u64_ = |b: &[u8], o: usize| if be { le64(b, o).swap_bytes() } else { le64(b, o) };
    let wide = class == 2;
    let kind = u16_(&h, 16);
    let (phoff, shoff) = if wide { (u64_(&h, 32), u64_(&h, 40)) } else { (u32_(&h, 28), u32_(&h, 32)) };
    let at = if wide { 54 } else { 42 };
    let (phsz, phnum, shsz, shnum) = (u16_(&h, at), u16_(&h, at + 2), u16_(&h, at + 4), u16_(&h, at + 6));
    if !(1..=4).contains(&kind) || (phnum == 0 && shnum == 0) {
        return None;
    }
    if (phnum > 0 && phsz != if wide { 56 } else { 32 }) || (shnum > 0 && shsz != if wide { 64 } else { 40 }) {
        return None;
    }
    let mut end = if wide { 64 } else { 52 };
    let limit = r.limit();
    for i in 0..phnum {
        let p = r.get(phoff.checked_add(i * phsz)?, phsz as usize)?.to_vec();
        let (off, size) = if wide { (u64_(&p, 8), u64_(&p, 32)) } else { (u32_(&p, 4), u32_(&p, 16)) };
        end = end.max(off.checked_add(size)?);
    }
    end = end.max(phoff + phnum * phsz);
    for i in 0..shnum {
        let s = r.get(shoff.checked_add(i * shsz)?, shsz as usize)?.to_vec();
        let kind = u32_(&s, 4);
        let (off, size) = if wide { (u64_(&s, 24), u64_(&s, 32)) } else { (u32_(&s, 16), u32_(&s, 20)) };
        // SHT_NOBITS (.bss) n'occupe rien dans le fichier.
        if kind != 8 {
            end = end.max(off.checked_add(size)?);
        }
    }
    end = end.max(shoff + shnum * shsz);
    if end > limit {
        return None;
    }
    let ext = match kind {
        1 => "o",
        4 => "core",
        _ => "elf",
    };
    found_ext(end, Consistent, ext)
}

/// Exécutable Mach-O (une seule architecture) : la fin est celle des segments
/// et des données que désignent les commandes de chargement (table des
/// symboles, signature du code…).
pub(super) fn macho(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let (be, wide) = match le32(&h, 0) {
        0xFEED_FACE => (false, false),
        0xFEED_FACF => (false, true),
        0xCEFA_EDFE => (true, false),
        0xCFFA_EDFE => (true, true),
        _ => return None,
    };
    let u32_ = |b: &[u8], o: usize| (if be { be32(b, o) } else { le32(b, o) }) as u64;
    let u64_ = |b: &[u8], o: usize| if be { le64(b, o).swap_bytes() } else { le64(b, o) };
    let (kind, ncmds, cmdsize) = (u32_(&h, 12), u32_(&h, 16), u32_(&h, 20));
    let header = if wide { 32 } else { 28 };
    if !(1..=12).contains(&kind) || !(1..=4096).contains(&ncmds) || cmdsize > 1 << 20 || cmdsize < ncmds * 8 {
        return None;
    }
    let cmds = r.get(header, cmdsize as usize)?.to_vec();
    let mut end = header + cmdsize;
    let mut p = 0usize;
    for _ in 0..ncmds {
        let (cmd, size) = (u32_(&cmds, p) as u32, u32_(&cmds, p + 4) as usize);
        if size < 8 || size % 4 != 0 || p + size > cmds.len() {
            return None;
        }
        let c = &cmds[p..p + size];
        let mut see = |off: u64, len: u64| end = end.max(off.saturating_add(len));
        match cmd & 0x7FFF_FFFF {
            0x01 if size >= 56 => see(u32_(c, 32), u32_(c, 36)),
            0x19 if size >= 72 => see(u64_(c, 40), u64_(c, 48)),
            0x02 if size >= 24 => {
                see(u32_(c, 8), u32_(c, 12) * if wide { 16 } else { 12 });
                see(u32_(c, 16), u32_(c, 20));
            }
            0x22 if size >= 48 => {
                for i in 0..5 {
                    see(u32_(c, 8 + 8 * i), u32_(c, 12 + 8 * i));
                }
            }
            0x1D | 0x1E | 0x26 | 0x29 | 0x2B | 0x2E | 0x33 | 0x34 if size >= 16 => see(u32_(c, 8), u32_(c, 12)),
            _ => {}
        }
        p += size;
    }
    if p != cmds.len() || end > r.limit() {
        return None;
    }
    let ext = match kind {
        6 => "dylib",
        4 => "core",
        8 => "bundle",
        _ => "macho",
    };
    found_ext(end, Consistent, ext)
}

/// Mach-O universel : chaque architecture, à sa position et à sa taille,
/// commence par un en-tête Mach-O. (Une classe Java, même signature, n'a ni
/// l'un ni l'autre.)
pub(super) fn macho_fat(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 8)?.to_vec();
    let n = be32(&h, 4) as u64;
    if !(1..=20).contains(&n) {
        return None;
    }
    let archs = r.get(8, (n * 20) as usize)?.to_vec();
    let mut end = 8 + n * 20;
    for a in archs.chunks_exact(20) {
        let (cpu, off, size, align) = (be32(a, 0) & 0x00FF_FFFF, be32(a, 8) as u64, be32(a, 12) as u64, be32(a, 16));
        if !matches!(cpu, 7 | 12 | 18) || align > 16 || off % (1u64 << align) != 0 || size < 28 {
            return None;
        }
        let m = r.get(off, 4)?;
        if !matches!(le32(m, 0), 0xFEED_FACE | 0xFEED_FACF | 0xCEFA_EDFE | 0xCFFA_EDFE) {
            return None;
        }
        end = end.max(off + size);
    }
    if end > r.limit() {
        return None;
    }
    found(end, Consistent)
}

// ------------------------------------------------- listes de propriétés

/// Nombre d'éléments d'un objet de plist binaire dont le marqueur est à `pos`
/// (valeur courte, ou entier qui suit) : (nombre, octets d'en-tête).
fn bplist_count(r: &mut Reader, pos: u64, low: u64) -> Option<(u64, u64)> {
    if low != 0xF {
        return Some((low, 1));
    }
    let m = r.byte(pos + 1)?;
    if m >> 4 != 1 || m & 0xF > 3 {
        return None;
    }
    let n = 1usize << (m & 0xF);
    let v = r.get(pos + 2, n)?.iter().fold(0u64, |a, &b| a << 8 | b as u64);
    Some((v, 2 + n as u64))
}

/// Longueur de l'objet à `pos` ; `refs` : taille d'une référence à un objet.
fn bplist_object(r: &mut Reader, pos: u64, refs: u64) -> Option<u64> {
    let m = r.byte(pos)?;
    let (hi, lo) = (m >> 4, (m & 0xF) as u64);
    let len = match hi {
        0x0 if matches!(m, 0x00 | 0x08 | 0x09 | 0x0F) => 1,
        0x1 if lo <= 4 => 1 + (1 << lo),
        0x2 if matches!(lo, 2 | 3) => 1 + (1 << lo),
        0x3 if m == 0x33 => 9,
        0x4 | 0x5 => {
            let (n, h) = bplist_count(r, pos, lo)?;
            h + n
        }
        0x6 => {
            let (n, h) = bplist_count(r, pos, lo)?;
            h + 2 * n
        }
        0x8 => 2 + lo,
        0xA | 0xC => {
            let (n, h) = bplist_count(r, pos, lo)?;
            h + n * refs
        }
        0xD => {
            let (n, h) = bplist_count(r, pos, lo)?;
            h + 2 * n * refs
        }
        _ => return None,
    };
    Some(len)
}

/// La table des positions commence-t-elle à `pos`, après `offs.len()` objets ?
/// Elle doit redonner chaque position, et le pied de 32 octets qui la suit
/// annoncer exactement ces tailles, ce nombre d'objets et cette position.
fn bplist_trailer(r: &mut Reader, pos: u64, offs: &[u64], refs: u64) -> Option<u64> {
    let n = offs.len() as u64;
    for size in [1u64, 2, 4, 8] {
        let t = pos + n * size;
        let Some(tr) = r.get(t, 32).map(<[u8]>::to_vec) else { continue };
        let be64 = |o: usize| tr[o..o + 8].iter().fold(0u64, |a, &b| a << 8 | b as u64);
        if tr[..5] != [0; 5] || tr[6] as u64 != size || tr[7] as u64 != refs || be64(8) != n || be64(16) >= n || be64(24) != pos {
            continue;
        }
        let mut ok = true;
        for (i, &o) in offs.iter().enumerate() {
            let e = r.get(pos + i as u64 * size, size as usize)?;
            if e.iter().fold(0u64, |a, &b| a << 8 | b as u64) != o {
                ok = false;
                break;
            }
        }
        if ok {
            return Some(t + 32);
        }
    }
    None
}

/// Liste de propriétés binaire (« bplist00 ») : les objets à la suite, puis la
/// table de leurs positions et le pied, qui doivent concorder en tout.
pub(super) fn bplist(r: &mut Reader) -> Option<Found> {
    if r.get(0, 8)? != b"bplist00" {
        return None;
    }
    // La taille des références n'est connue qu'au pied : chacune est essayée.
    'refs: for refs in [1u64, 2, 4] {
        let mut offs: Vec<u64> = Vec::new();
        let mut pos = 8u64;
        loop {
            if !offs.is_empty() {
                if let Some(end) = bplist_trailer(r, pos, &offs, refs) {
                    return found_ext(end, Consistent, "plist");
                }
            }
            if offs.len() >= 1 << 20 {
                return None;
            }
            let Some(len) = bplist_object(r, pos, refs) else { continue 'refs };
            offs.push(pos);
            pos += len;
            if pos >= r.limit() {
                continue 'refs;
            }
        }
    }
    None
}

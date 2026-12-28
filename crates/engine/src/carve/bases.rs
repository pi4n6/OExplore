//! Valideurs des bases de données, captures réseau et exécutables que
//! `formats` et `systeme` ne couvrent pas.
//!
//! Les journaux de SQLite portent une somme de contrôle par trame, un fichier
//! DEX un Adler-32 de tout son contenu : entiers, ils sont « fiables ».

use super::formats::{be16, be32, found, found_ext, grand, Found};
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};

// ---------------------------------------------------------------- SQLite

/// Somme de contrôle des journaux WAL, sur des mots de 32 bits.
fn wal_sum(s: &mut (u32, u32), b: &[u8], big: bool) {
    for p in b.chunks_exact(8) {
        let (x, y) = if big { (be32(p, 0), be32(p, 4)) } else { (le32(p, 0), le32(p, 4)) };
        s.0 = s.0.wrapping_add(x).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(y).wrapping_add(s.0);
    }
}

/// Journal WAL : en-tête et trames, chacune contrôlée par une somme qui
/// enchaîne sur la précédente. Les trames d'avant la dernière remise à zéro,
/// d'une autre série, restent dans le fichier : elles sont comptées si leur
/// en-tête se tient.
pub(super) fn wal(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let big = h[3] & 1 != 0;
    let page = match be32(&h, 8) { 1 => 65_536, p => p as u64 };
    let mut s = (0u32, 0u32);
    wal_sum(&mut s, &h[..24], big);
    if be32(&h, 4) != 3_007_000 || !page.is_power_of_two() || !(512..=65_536).contains(&page) || s != (be32(&h, 24), be32(&h, 28)) {
        return None;
    }
    let mut pos = 32u64;
    while let Some(f) = r.get(pos, 24).map(<[u8]>::to_vec) {
        if f[8..16] != h[16..24] {
            break;
        }
        let Some(data) = r.get(pos + 24, page as usize) else { break };
        wal_sum(&mut s, &f[..8], big);
        wal_sum(&mut s, data, big);
        if s != (be32(&f, 16), be32(&f, 20)) || be32(&f, 0) == 0 {
            break;
        }
        pos += 24 + page;
    }
    let good = pos;
    // Trames d'une série précédente : même numérotation de sel, un cran plus bas.
    while let Some(f) = r.get(pos, 24) {
        let older = be32(&h, 16).wrapping_sub(be32(f, 8));
        if !(1..=1000).contains(&older) || be32(f, 0) == 0 || be32(f, 0) > 1 << 30 || pos + 24 + page > r.limit() {
            break;
        }
        pos += 24 + page;
    }
    if pos == 32 { None } else { found_ext(pos, if pos == good { Verified } else { Consistent }, "wal") }
}

/// Journal d'annulation : en-tête sur un secteur, puis pages d'origine, chacune
/// suivie d'une somme d'un octet sur deux cents.
pub(super) fn journal(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut pages) = (0u64, 0u64);
    while r.is(pos, b"\xD9\xD5\x05\xF9\x20\xA1\x63\xD7") {
        let h = r.get(pos, 28)?.to_vec();
        let (n, nonce, sector, page) = (be32(&h, 8), be32(&h, 12), be32(&h, 20) as u64, be32(&h, 24) as u64);
        if !sector.is_power_of_two() || !(512..=65_536).contains(&sector) || !page.is_power_of_two() || !(512..=65_536).contains(&page) {
            break;
        }
        let mut p = pos + sector;
        // -1 (ou 0, avant la synchronisation) : autant de pages que leurs sommes sont justes.
        let count = if n == 0 || n == u32::MAX { u32::MAX } else { n };
        let mut k = 0u32;
        while k < count {
            let Some(data) = r.get(p + 4, page as usize) else { break };
            let mut sum = nonce;
            let mut i = page as i64 - 200;
            while i > 0 {
                sum = sum.wrapping_add(data[i as usize] as u32);
                i -= 200;
            }
            if r.be32(p + 4 + page) != Some(sum) {
                break;
            }
            p += page + 8;
            k += 1;
        }
        if k == 0 {
            break;
        }
        pages += k as u64;
        pos = p.next_multiple_of(sector);
        if !r.is(pos, b"\xD9\xD5\x05\xF9") {
            return found_ext(p, Consistent, "journal");
        }
    }
    if pages == 0 { None } else { found_ext(pos, Consistent, "journal") }
}

/// Index d'un journal WAL (-shm) : en-tête en double, puis des blocs de 32 Kio.
pub(super) fn shm(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 136)?.to_vec();
    if h[..48] != h[48..96] || h[12] != 1 {
        return None;
    }
    let frames = le32(&h, 16) as u64;
    let len = 32_768 * (1 + frames.saturating_sub(4062).div_ceil(4096));
    if len > r.limit() { None } else { found_ext(len, Consistent, "shm") }
}

// ------------------------------------------------------ Berkeley DB, ESE, Access, Realm

/// Berkeley DB : la page de tête dit la taille des pages et le numéro de la dernière.
pub(super) fn berkeley(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 72)?.to_vec();
    let big = h[12] == 0;
    let v = |o: usize| if big { be32(&h, o) } else { le32(&h, o) } as u64;
    let (page, last, free) = (v(20), v(32), v(28));
    if v(8) != 0 || last == 0 || last > 1 << 30 || free > last || !matches!(h[25], 8..=10 | 14) {
        return None;
    }
    let end = (last + 1) * page;
    if end > r.limit() { None } else { found_ext(end, Consistent, "bdb") }
}

/// XOR des mots de 32 bits d'une page ESE, à partir de `from`.
fn ese_xor(b: &[u8], from: usize) -> u32 {
    b[from..].chunks_exact(4).fold(0x89AB_CDEF, |a, c| a ^ le32(c, 0))
}

/// Fin de la base d'après la dernière étendue que liste sa page 2, si elle
/// tient dans cette seule page.
fn ese_end(r: &mut Reader, page: usize) -> Option<u64> {
    let b = r.get(3 * page as u64, page)?.to_vec();
    // Racine et feuille à la fois : l'arbre des étendues n'a que cette page.
    if le32(&b, 36) & 0x23 != 0x23 {
        return None;
    }
    let (head, mask) = if page > 8192 { (80usize, 0x7FFF) } else { (40, 0x1FFF) };
    let last = (le16(&b, 34) as usize).checked_sub(1).filter(|&n| n > 0 && 4 * (n + 1) < page)?;
    let at = page - 4 * (last + 1);
    let (len, off) = ((le16(&b, at) & mask) as usize, (le16(&b, at + 2) & mask) as usize);
    let node = b.get(head + off..head + off + len)?;
    let common = if page > 8192 { le16(node, 0) & 0x8000 != 0 } else { le16(&b, at + 2) >> 13 & 4 != 0 };
    let skip = if common { 2 } else { 0 };
    let size = (le16(node, skip) & 0x1FFF) as usize;
    // Clé : le numéro de la dernière page de l'étendue, poids fort en tête.
    let key = node.get(skip + 2..skip + 2 + size).filter(|k| k.len() >= 4)?;
    Some((be32(key, key.len() - 4) as u64 + 2) * page as u64)
}

/// Base ESE : la page de tête est en double ; les suivantes se contrôlent par
/// un XOR (ancien calcul) ou par leur numéro. La base s'arrête à la première
/// page qui ne se tient plus.
pub(super) fn ese(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 668)?.to_vec();
    let page = match le32(&h, 236) as usize { 0 => 4096, p => p };
    if !matches!(page, 2048 | 4096 | 8192 | 16_384 | 32_768) || !(1..=5).contains(&le32(&h, 52)) {
        return None;
    }
    let head = r.get(0, page)?;
    let sum = ese_xor(head, 4);
    if sum != le32(head, 0) || !r.is(page as u64 + 4, b"\xEF\xCD\xAB\x89") {
        return None;
    }
    let sound = |r: &mut Reader, pos: u64| -> Option<Option<bool>> {
        let b = r.get(pos, page)?;
        if b.iter().all(|&x| x == 0) {
            return Some(None);
        }
        let no = (pos / page as u64 - 1) as u32;
        // Page 1 : la première après les deux en-têtes. Ancien calcul : numéro écrit à l'octet 4.
        let old = le32(b, 4) == no && ese_xor(b, 4) == le32(b, 0);
        let new = b[8..].chunks_exact(4).fold(no, |a, c| a ^ le32(c, 0)) == le32(b, 0);
        // Pages de 16 et 32 Kio : une somme par quart ; on s'en tient aux champs de l'en-tête.
        let (tags, flags) = (le16(b, 34) as usize, le32(b, 36));
        let wide = page > 8192 && le64(b, 8) < 1 << 48 && le32(b, 16) < 1 << 30 && le32(b, 20) < 1 << 30 && le16(b, 28) as usize <= page && tags > 0 && 4 * tags < page && flags != 0 && flags < 1 << 20;
        Some(Some(old || new || wide))
    };
    // La base dit jusqu'où elle va : toutes ses pages doivent se tenir, à
    // quelques-unes près (écritures en cours), les vides comprises.
    if let Some(end) = ese_end(r, page).filter(|&e| e <= r.limit()) {
        let (mut good, mut bad) = (0u64, 0u64);
        for pos in (2 * page as u64..end).step_by(page) {
            match sound(r, pos)? {
                Some(true) => good += 1,
                Some(false) => bad += 1,
                None => {}
            }
        }
        if good >= 2 && bad * 50 <= good {
            return found_ext(end, Consistent, "edb");
        }
    }
    let (mut pos, mut n, mut blank) = (2 * page as u64, 0u64, 0u64);
    while let Some(ok) = sound(r, pos) {
        match ok {
            Some(true) => (n, blank) = (n + 1, 0),
            Some(false) => break,
            // Page jamais écrite : admise si une page juste la suit.
            None if (blank + 1) * page as u64 > 16 << 20 => break,
            None => blank += 1,
        }
        pos += page as u64;
    }
    pos -= blank * page as u64;
    if n < 2 { None } else { found_ext(pos, Consistent, "edb") }
}

/// Base Access : pages de 2 ou 4 Kio, ouvertes par leur type. La base s'arrête
/// à la première page d'un autre genre.
pub(super) fn access(r: &mut Reader) -> Option<Found> {
    let page = if r.byte(0x14)? == 0 { 2048u64 } else { 4096 };
    let mut pos = page;
    while let Some(h) = r.get(pos, 4) {
        // Données, définition de table, index (nœud, feuille), usage, cartes ; second octet 1.
        let ok = matches!(h[0], 1..=5) && h[1] == 1 || h[..4] == [0, 0, 0, 0] && r.get(pos, page as usize).is_some_and(|b| b.iter().all(|&x| x == 0)) && matches!(r.get(pos + page, 2), Some([1..=5, 1]));
        if !ok || pos + page > r.limit() {
            break;
        }
        pos += page;
    }
    if pos < 4 * page { None } else { found(pos, Consistent) }
}

/// Realm : l'en-tête désigne le tableau racine, dont le troisième élément est
/// la taille logique du fichier.
pub(super) fn realm(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 24)?.to_vec();
    let top = grand(le64(&h, if h[23] & 1 != 0 { 8 } else { 0 }));
    if top >= 1 << 48 || top == 0 || !top.is_multiple_of(8) || h[20] < 2 {
        return super::estime::depuis(r, 24);
    }
    let n = r.get(top, 8)?.to_vec();
    let (width, count) = (1u64 << (n[4] & 7) >> 1, (n[5] as u64) << 16 | (n[6] as u64) << 8 | n[7] as u64);
    if &n[..4] != b"AAAA" || n[4] & 0x40 == 0 || !(3..=64).contains(&count) || width < 8 {
        return None;
    }
    let b = r.get(top + 8 + 2 * width / 8, 8)?;
    let v = match width { 8 => b[0] as u64, 16 => le16(b, 0) as u64, 32 => le32(b, 0) as u64, _ => le64(b, 0) };
    let len = v >> 1;
    if v & 1 == 0 || len < top || len > r.limit() { None } else { found(len, Consistent) }
}

// ------------------------------------------------------------ captures réseau

/// PCAP : enregistrements précédés de leur date et de leurs longueurs.
pub(super) fn pcap(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 24)?.to_vec();
    let big = h[0] == 0xA1;
    let v = |b: &[u8], o: usize| if big { be32(b, o) } else { le32(b, o) };
    let major = if big { be16(&h, 4) } else { le16(&h, 4) };
    let snap = (v(&h, 16) as u64).clamp(65_535, 1 << 20);
    let nano = matches!(h[0], 0x4D) || h[2] == 0x3C || h[1] == 0x3C;
    if major != 2 {
        return None;
    }
    let (mut pos, mut n) = (24u64, 0u64);
    while let Some(p) = r.get(pos, 16) {
        let (frac, len, orig) = (v(p, 4), v(p, 8) as u64, v(p, 12) as u64);
        if frac >= if nano { 1_000_000_000 } else { 1_000_000 } || len > snap || orig < len || orig > 1 << 24 || (len == 0 && orig == 0) {
            break;
        }
        if pos + 16 + len > r.limit() {
            return if n > 0 { found(pos, Partial) } else { None };
        }
        pos += 16 + len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

/// PCAPNG : blocs dont la longueur est écrite au début et à la fin.
pub(super) fn pcapng(r: &mut Reader) -> Option<Found> {
    let big = r.byte(8)? == 0x1A;
    let (mut pos, mut n) = (0u64, 0u64);
    while let Some(b) = r.get(pos, 8) {
        let (kind, len) = if big { (be32(b, 0), be32(b, 4) as u64) } else { (le32(b, 0), le32(b, 4) as u64) };
        let known = matches!(kind, 1..=10 | 0x0A0D_0D0A | 0xBAD | 0x4000_0BAD) || kind & 0x8000_0000 != 0;
        if !known || len < 12 || !len.is_multiple_of(4) || len > 1 << 26 {
            break;
        }
        let tail = if big { r.be32(pos + len - 4) } else { r.le32(pos + len - 4) };
        let Some(tail) = tail else { return if n > 1 { found(pos, Partial) } else { None } };
        if tail as u64 != len {
            break;
        }
        pos += len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

// ---------------------------------------------------------------- Android, Java

fn adler(r: &mut Reader, mut at: u64, end: u64) -> Option<u32> {
    let (mut a, mut b) = (1u32, 0u32);
    while at < end {
        let c = r.chunk(at, 1);
        if c.is_empty() {
            return None;
        }
        let n = (c.len() as u64).min(end - at) as usize;
        for part in c[..n].chunks(5552) {
            for &x in part {
                a += x as u32;
                b += a;
            }
            a %= 65_521;
            b %= 65_521;
        }
        at += n as u64;
    }
    Some(b << 16 | a)
}

/// DEX : taille écrite, et Adler-32 de tout ce qui suit la somme elle-même.
pub(super) fn dex(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 112)?.to_vec();
    let len = le32(&h, 32) as u64;
    if le32(&h, 36) != 112 || le32(&h, 40) != 0x1234_5678 || len < 112 || len > r.limit() {
        return None;
    }
    let ok = adler(r, 12, len)? == le32(&h, 8);
    found(len, if ok { Verified } else { Consistent })
}

/// ODEX : le DEX optimisé, ses dépendances et ses tables, à leurs positions.
pub(super) fn odex(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 40)?.to_vec();
    let v = |o: usize| le32(&h, o) as u64;
    let end = [(v(8), v(12)), (v(16), v(20)), (v(24), v(28))].iter().map(|&(o, l)| o + l).max()?;
    if v(8) != 40 || !r.is(40, b"dex\n") || end > r.limit() { None } else { found(end, Consistent) }
}

/// VDEX d'Android 12 et suivants : table des sections. Plus ancien : estimée.
pub(super) fn vdex(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 60)?.to_vec();
    if !h[4..7].iter().all(u8::is_ascii_digit) || h[7] != 0 {
        return None;
    }
    if &h[4..7] < b"027" {
        return super::estime::depuis(r, 28);
    }
    let n = le32(&h, 8) as usize;
    if n != 4 {
        return None;
    }
    let mut end = 60u64;
    for s in h[12..60].chunks_exact(12) {
        end = end.max(le32(s, 4) as u64 + le32(s, 8) as u64);
    }
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// Image ART : version en chiffres ; sa longueur dépend de la version, fin estimée.
pub(super) fn art(r: &mut Reader) -> Option<Found> {
    let v = r.get(4, 4)?;
    if v[..3].iter().all(u8::is_ascii_digit) && v[3] == 0 { super::estime::depuis(r, 64) } else { None }
}

/// Classe Java : réserve de constantes, champs, méthodes et attributs, tous de
/// longueur écrite, lus jusqu'au dernier.
pub(super) fn java_class(r: &mut Reader) -> Option<Found> {
    let n = r.be16(8)?;
    let (mut pos, mut i) = (10u64, 1u16);
    if n < 5 {
        return None;
    }
    while i < n {
        let tag = r.byte(pos)?;
        pos += 1 + match tag {
            1 => 2 + r.be16(pos + 1)? as u64,
            3 | 4 | 9..=12 | 17 | 18 => 4,
            5 | 6 => {
                i += 1;
                8
            }
            7 | 8 | 16 | 19 | 20 => 2,
            15 => 3,
            _ => return None,
        };
        i += 1;
    }
    pos += 6;
    pos += 2 + 2 * r.be16(pos)? as u64;
    let attributes = |r: &mut Reader, pos: &mut u64| -> Option<()> {
        let n = r.be16(*pos)?;
        *pos += 2;
        for _ in 0..n {
            if r.be16(*pos)? >= i {
                return None;
            }
            *pos += 6 + r.be32(*pos + 2)? as u64;
        }
        Some(())
    };
    for _ in 0..2 {
        let n = r.be16(pos)?;
        pos += 2;
        for _ in 0..n {
            pos += 6;
            attributes(r, &mut pos)?;
        }
    }
    attributes(r, &mut pos)?;
    if pos > r.limit() { None } else { found(pos, Consistent) }
}

/// Exécutable MS-DOS : taille de l'image dans l'en-tête. Un exécutable de
/// Windows 16 bits (NE) porte au-delà ses segments et ses ressources.
pub(super) fn mz(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64)?.to_vec();
    let (last, pages) = (le16(&h, 2) as u64, le16(&h, 4) as u64);
    let mut end = (pages - 1) * 512 + if last == 0 { 512 } else { last };
    let ne = le32(&h, 0x3C) as u64;
    if ne >= 64 && r.is(ne, b"NE") {
        let n = r.get(ne, 64)?.to_vec();
        let shift = le16(&n, 0x32) as u32;
        if shift > 15 {
            return None;
        }
        // Table des segments : position (en unités), longueur ; puis ressources.
        for s in 0..le16(&n, 0x1C) as u64 {
            let e = r.get(ne + le16(&n, 0x22) as u64 + s * 8, 8)?.to_vec();
            let (off, len, flags) = ((le16(&e, 0) as u64) << shift, le16(&e, 2) as u64, le16(&e, 4));
            if off > 0 {
                let mut stop = off + if len == 0 { 65_536 } else { len };
                if flags & 0x100 != 0 {
                    stop += 2 + 8 * r.le16(stop)? as u64;
                }
                end = end.max(stop);
            }
        }
        let (table, names) = (ne + le16(&n, 0x24) as u64, ne + le16(&n, 0x26) as u64);
        if table < names {
            let shift = r.le16(table)?;
            let mut p = table + 2;
            while p < names && shift < 16 {
                let kind = r.le16(p)?;
                if kind == 0 {
                    break;
                }
                let count = r.le16(p + 2)? as u64;
                for k in 0..count {
                    let e = r.get(p + 8 + k * 12, 4)?;
                    end = end.max((le16(e, 0) as u64 + le16(e, 2) as u64) << shift);
                }
                p += 8 + count * 12;
            }
        }
        let table = le32(&n, 0x2C) as u64;
        end = end.max(table + le16(&n, 0x20) as u64);
    }
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// WebAssembly : sections « numéro, taille », les numéros en ordre.
pub(super) fn wasm(r: &mut Reader) -> Option<Found> {
    let component = r.le32(4)? == 0x0001_000D;
    let (mut pos, mut n, mut last) = (8u64, 0u32, 0u8);
    // Ordre des sections : celle des étiquettes (13) et du compte de données (12) s'y intercalent.
    let rank = |id: u8| match id { 13 => 11, 6 => 12, 7 => 14, 8 => 16, 9 => 18, 12 => 19, 10 => 20, 11 => 22, x => 2 * x };
    while let Some(id) = r.byte(pos) {
        let mut p = pos + 1;
        if id > 13 || (id != 0 && !component && rank(id) <= last) {
            break;
        }
        let Some(len) = super::archives::varint(r, &mut p) else { break };
        // Section vide : des zéros après la fin y ressembleraient.
        if len == 0 || len > 1 << 31 || p + len > r.limit() {
            break;
        }
        if id != 0 {
            last = rank(id);
        }
        pos = p + len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

/// Noyau Linux (bzImage) : secteurs d'amorce et taille du noyau, dans l'en-tête.
pub(super) fn bzimage(r: &mut Reader) -> Option<Found> {
    let h = r.get(0x1F1, 0x20)?.to_vec();
    let (setup, size) = (match h[0] { 0 => 4, n => n as u64 }, le32(&h, 3) as u64 * 16);
    if le16(&h, 0xD) != 0xAA55 || size < 1 << 16 {
        return None;
    }
    let end = (setup + 1) * 512 + size;
    if end > r.limit() { None } else { found_ext(end, Consistent, "bzimage") }
}

/// Cache partagé dyld : plages projetées en mémoire et signature de code.
pub(super) fn dyld(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 56)?.to_vec();
    let (maps, n) = (le32(&h, 16) as u64, le32(&h, 20) as u64);
    if maps < 56 || !(1..=64).contains(&n) {
        return None;
    }
    let mut end = grand(le64(&h, 40)) + grand(le64(&h, 48));
    for m in r.get(maps, n as usize * 32)?.chunks_exact(32) {
        end = end.max(grand(le64(m, 16)) + grand(le64(m, 8)));
    }
    if end == 0 || end > r.limit() { None } else { found_ext(end, Consistent, "dyld") }
}

// ------------------------------------------------------------------- polices

/// TrueType et OpenType : répertoire des tables, à leurs positions ; chacune a
/// une somme de contrôle (la table « head » se calcule à part).
pub(super) fn ttf(r: &mut Reader) -> Option<Found> {
    let (end, ok) = sfnt(r, 0, true)?;
    let ext = if r.is(0, b"OTTO") { "otf" } else { "ttf" };
    found_ext(end, if ok { Verified } else { Consistent }, ext)
}

fn sfnt(r: &mut Reader, at: u64, sums: bool) -> Option<(u64, bool)> {
    let n = r.be16(at + 4)? as usize;
    let dir = r.get(at + 12, n * 16)?.to_vec();
    let (mut end, mut ok) = (at + 12 + 16 * n as u64, true);
    let mut last = [0u8; 4];
    for e in dir.chunks_exact(16) {
        let (sum, off, len) = (be32(e, 4), be32(e, 8) as u64, be32(e, 12) as u64);
        if !e[..4].iter().all(|c| (0x20..0x7F).contains(c)) || e[..4] <= last[..] || off + len > r.limit() {
            return None;
        }
        last.copy_from_slice(&e[..4]);
        end = end.max(off + len);
        if sums && len <= 64 << 20 {
            let data = r.vec(off, len)?;
            let mut s = data.chunks(4).fold(0u32, |a, c| {
                let mut w = [0u8; 4];
                w[..c.len()].copy_from_slice(c);
                a.wrapping_add(u32::from_be_bytes(w))
            });
            if &e[..4] == b"head" && len >= 12 {
                s = s.wrapping_sub(be32(&data, 8));
            }
            ok &= s == sum;
        }
    }
    // Le fichier est complété à un multiple de quatre ; ces zéros en font partie.
    let full = end.next_multiple_of(4);
    let pad = r.get(end, (full - end) as usize).is_some_and(|b| b.iter().all(|&x| x == 0));
    Some((if pad { full } else { end }, ok))
}

/// Collection de polices : plusieurs répertoires de tables.
pub(super) fn ttc(r: &mut Reader) -> Option<Found> {
    let n = r.be32(8)? as u64;
    if !(1..=256).contains(&n) {
        return None;
    }
    let mut end = 0u64;
    for i in 0..n {
        let at = r.be32(12 + 4 * i)? as u64;
        end = end.max(sfnt(r, at, false)?.0);
    }
    found(end, Consistent)
}

/// WOFF et WOFF2 : longueur du fichier dans l'en-tête.
pub(super) fn woff(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 48)?.to_vec();
    let (len, n) = (be32(&h, 8) as u64, be16(&h, 12));
    let two = h[3] == b'2';
    if n == 0 || n > 256 || be16(&h, 14) != 0 || len < 48 || len > r.limit() || (!two && be32(&h, 16) as u64 > 1 << 30) {
        return None;
    }
    found_ext(len, Consistent, if two { "woff2" } else { "woff" })
}

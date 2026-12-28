//! Valideurs des archives et des flux compressés que `formats` et `medias` ne
//! couvrent pas. Un flux compressé est suivi bloc par bloc, sans être
//! décompressé quand le format le permet (XZ, Zstandard, LZ4, bzip2) ; une
//! archive l'est d'entrée en entrée.
//!
//! « Fiable » n'est dit que si une somme de contrôle couvre le contenu et a
//! été recalculée. Une somme qui ne couvre que les en-têtes vaut « probable ».

use super::formats::{be16, be32, be64, crc_range, found, found_ext, grand, zip, Found};
use super::inflate::{inflate, Crc32};
use super::Reader;
use super::Reliability::{Consistent, Partial};
use crate::catalog::{le16, le32, le64};

/// Longueur d'un flux zlib à `at` (en-tête, DEFLATE, Adler-32) dont la taille
/// décompressée est `plain`, ou quelconque si elle est nulle.
pub(super) fn zlib(r: &mut Reader, at: u64, plain: u64) -> Option<u64> {
    let h = r.get(at, 2)?;
    if h[0] & 15 != 8 || h[0] >> 4 > 7 || !be16(h, 0).is_multiple_of(31) || h[1] & 0x20 != 0 {
        return None;
    }
    let i = inflate(r, at + 2, u64::MAX, if plain > 0 { plain } else { 1 << 40 })?;
    if plain > 0 && i.out_len != plain || at + 2 + i.consumed + 4 > r.limit() {
        return None;
    }
    Some(2 + i.consumed + 4)
}

/// Un en-tête, puis un ZIP : extensions Chrome (CRX 2 et 3).
pub(super) fn crx(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 16)?.to_vec();
    let head = match le32(&h, 4) {
        2 => 16 + le32(&h, 8) as u64 + le32(&h, 12) as u64,
        3 => 12 + le32(&h, 8) as u64,
        _ => return None,
    };
    if head > 1 << 20 {
        return None;
    }
    let f = r.within(head, zip)?;
    Some(Found { len: head + f.len, level: f.level, ext: Some("crx") })
}

// ------------------------------------------------------------------- RAR

/// Entier à longueur variable de RAR 5, de LZMA et de Protocol Buffers.
pub(super) fn varint(r: &mut Reader, pos: &mut u64) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let b = r.byte(*pos)?;
        *pos += 1;
        v |= ((b & 0x7F) as u64).checked_shl(7 * i)?;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// RAR : blocs dont l'en-tête est contrôlé par un CRC, jusqu'au bloc de fin.
/// Les anciennes archives s'en passent : elles s'arrêtent à la rupture.
pub(super) fn rar(r: &mut Reader) -> Option<Found> {
    let five = r.byte(6)? == 1;
    let (mut pos, mut files, mut cut) = (if five { 8u64 } else { 7 }, 0u32, false);
    while let Some((head, data, kind, sound)) = if five { rar5(r, pos) } else { rar4(r, pos) } {
        if !sound {
            break;
        }
        let Some(end) = (pos + head).checked_add(data).filter(|&e| e <= r.limit()) else {
            cut = true;
            break;
        };
        pos = end;
        match kind {
            1 => files += 1,
            2 => return if files > 0 { found(pos, Consistent) } else { None },
            _ => {}
        }
    }
    if files == 0 { None } else { found(pos, if cut || five { Partial } else { Consistent }) }
}

/// Bloc RAR 5 : (en-tête, données, 1 fichier / 2 fin / 0 autre, CRC juste).
fn rar5(r: &mut Reader, at: u64) -> Option<(u64, u64, u8, bool)> {
    let crc = r.le32(at)?;
    let mut p = at + 4;
    let size = varint(r, &mut p)?;
    if size == 0 || size > 1 << 21 {
        return None;
    }
    let end = p + size;
    let mut c = Crc32::new();
    if !crc_range(r, &mut c, at + 4, end - at - 4) {
        return None;
    }
    let (kind, flags) = (varint(r, &mut p)?, varint(r, &mut p)?);
    if flags & 1 != 0 {
        varint(r, &mut p)?;
    }
    let data = if flags & 2 != 0 { varint(r, &mut p)? } else { 0 };
    Some((end - at, data, match kind { 2 => 1, 5 => 2, _ => 0 }, c.finish() == crc))
}

fn rar4(r: &mut Reader, at: u64) -> Option<(u64, u64, u8, bool)> {
    let h = r.get(at, 7)?.to_vec();
    let (crc, kind, flags, size) = (le16(&h, 0), h[2], le16(&h, 3), le16(&h, 5) as u64);
    if !(0x72..=0x7B).contains(&kind) || size < 7 {
        return None;
    }
    let data = if flags & 0x8000 != 0 || kind == 0x74 {
        let mut n = r.le32(at + 7)? as u64;
        // Fichier de plus de 4 Gio : poids forts après l'en-tête fixe.
        if kind == 0x74 && flags & 0x100 != 0 {
            n |= (r.le32(at + 32)? as u64) << 32;
        }
        n
    } else {
        0
    };
    // En-tête principal chiffré, ou commentaire interne : CRC partiel, on s'y fie sans le recalculer.
    let mut c = Crc32::new();
    let sound = crc_range(r, &mut c, at + 2, size - 2) && c.finish() as u16 == crc || flags & 2 != 0;
    Some((size, data, match kind { 0x74 => 1, 0x7B => 2, _ => 0 }, sound))
}

// ----------------------------------------------------------- bzip2, XZ, LZMA

/// bzip2 : les blocs ne commencent pas sur un octet ; leur marque de 48 bits
/// est cherchée bit à bit, avec le CRC qui la suit. Celui de la marque de fin
/// combine ceux de tous les blocs : il relie la fin au début.
pub(super) fn bzip2(r: &mut Reader) -> Option<Found> {
    const BLOCK: u64 = 0x3141_5926_5359;
    const END: u64 = 0x1772_4538_5090;
    const MASK: u64 = (1 << 48) - 1;
    let (mut start, mut good) = (0u64, 0u64);
    loop {
        let level = r.get(start, 4).filter(|h| h.starts_with(b"BZh") && (b'1'..=b'9').contains(&h[3])).map(|h| (h[3] - b'0') as u64);
        // Un bloc compressé dépasse à peine sa taille d'origine.
        let Some(level) = level else { break };
        let bound = level * 100_000 * 5 / 4 + 1024;
        let (mut pos, mut bits, mut last, mut crc, mut end) = (start + 4, 0u64, start + 4, 0u32, None);
        'scan: loop {
            let c = r.chunk(pos, 1).to_vec();
            if c.is_empty() || pos - last > bound {
                break;
            }
            for &b in &c {
                pos += 1;
                bits = bits << 8 | b as u64;
                if pos < start + 10 {
                    continue;
                }
                for s in 0..8u32 {
                    let v = bits >> s & MASK;
                    if v != BLOCK && v != END {
                        continue;
                    }
                    // CRC : les 32 bits suivants, dont `s` déjà lus.
                    let next = r.get(pos, 5).map_or([0; 5], |n| [n[0], n[1], n[2], n[3], n[4]]);
                    let wide = (bits & 0xFF) << 40 | next.iter().fold(0u64, |a, &x| a << 8 | x as u64);
                    let sum = (wide >> (8 + s) & 0xFFFF_FFFF) as u32;
                    if v == BLOCK {
                        crc = crc.rotate_left(1) ^ sum;
                        last = pos;
                    } else if sum == crc {
                        // Les 32 bits du CRC finissent `s` bits avant la fin de l'octet pos + 3.
                        end = Some(pos + 4);
                        break 'scan;
                    }
                }
            }
        }
        let Some(e) = end else { break };
        good = e;
        start = e;
    }
    if good == 0 { None } else { found(good, Consistent) }
}

/// XZ : en-tête et pied contrôlés par CRC-32, blocs LZMA2 suivis de morceau en
/// morceau (chacun dit sa longueur), index contrôlé. Plusieurs flux peuvent se
/// suivre.
pub(super) fn xz(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut good) = (0u64, 0u64);
    while r.is(pos, b"\xFD7zXZ\0") {
        let Some(e) = xz_stream(r, pos) else { break };
        good = e;
        // Bourrage de zéros par quatre, entre deux flux seulement.
        pos = e;
        while r.is(pos, &[0; 4]) && pos - e < 1 << 16 {
            pos += 4;
        }
    }
    if good == 0 { None } else { found(good, Consistent) }
}

fn crc_at(r: &mut Reader, at: u64, len: u64) -> Option<u32> {
    let mut c = Crc32::new();
    crc_range(r, &mut c, at, len).then(|| c.finish())
}

fn xz_stream(r: &mut Reader, start: u64) -> Option<u64> {
    let h = r.get(start, 12)?.to_vec();
    if h[6] != 0 || h[7] > 15 || crc_at(r, start + 6, 2)? != le32(&h, 8) {
        return None;
    }
    let check = [0u64, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][h[7] as usize];
    let (mut pos, mut blocks) = (start + 12, 0u64);
    loop {
        let size = r.byte(pos)?;
        if size == 0 {
            break;
        }
        let head = (size as u64 + 1) * 4;
        if crc_at(r, pos, head - 4)? != r.le32(pos + head - 4)? {
            return None;
        }
        let mut p = pos + head;
        loop {
            let c = r.byte(p)?;
            p += match c {
                0 => {
                    p += 1;
                    break;
                }
                1 | 2 => 3 + r.be16(p + 1)? as u64 + 1,
                0x80.. => (if c >= 0xC0 { 6 } else { 5 }) + r.be16(p + 3)? as u64 + 1,
                _ => return None,
            };
        }
        pos += (p - pos).next_multiple_of(4) + check;
        blocks += 1;
    }
    // Index : autant d'enregistrements que de blocs, puis son CRC, puis le pied.
    let index = pos;
    pos += 1;
    if varint(r, &mut pos)? != blocks {
        return None;
    }
    for _ in 0..2 * blocks {
        varint(r, &mut pos)?;
    }
    pos = index + (pos - index).next_multiple_of(4);
    if crc_at(r, index, pos - index)? != r.le32(pos)? {
        return None;
    }
    pos += 4;
    let f = r.get(pos, 12)?.to_vec();
    if &f[10..12] != b"YZ" || f[8..10] != h[6..8] || crc_at(r, pos + 4, 6)? != le32(&f, 0) || (le32(&f, 4) as u64 + 1) * 4 != pos - index {
        return None;
    }
    Some(pos + 12)
}

/// Lecteur compté, pour un décodeur qui prend ce dont il a besoin.
struct Compte<'a, 'b> {
    r: &'a mut Reader<'b>,
    pos: u64,
}

impl std::io::Read for Compte<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let c = self.r.chunk(self.pos, 1);
        let n = c.len().min(buf.len());
        buf[..n].copy_from_slice(&c[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

/// LZMA « alone » : sans signature ; propriétés des outils courants, puis tout
/// le flux décompressé (il n'y a pas d'autre façon d'en trouver la fin).
pub(super) fn lzma(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 14)?.to_vec();
    let (dict, plain) = (le32(&h, 1), le64(&h, 5));
    if h[0] != 0x5D || !(1 << 12..=1 << 28).contains(&dict) || !(dict.is_power_of_two() || (dict / 3).is_power_of_two()) || h[13] != 0 || (plain != u64::MAX && !(1..1 << 34).contains(&plain)) {
        return None;
    }
    let mut src = Compte { r, pos: 0 };
    let mut dec = lzma_rust2::LzmaReader::new_mem_limit(&mut src, 1 << 19, None).ok()?;
    let mut n = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match std::io::Read::read(&mut dec, &mut buf) {
            Ok(0) => break,
            Ok(k) => n += k as u64,
            Err(_) => return None,
        }
        if n > 1 << 34 {
            return None;
        }
    }
    drop(dec);
    if n == 0 || (plain != u64::MAX && n != plain) { None } else { found_ext(src.pos, Consistent, "lzma") }
}

// ---------------------------------------------------- Zstandard, LZ4, lzip, .Z

/// Zstandard : chaque bloc dit sa taille et s'il est le dernier.
pub(super) fn zstd(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut good) = (0u64, 0u64);
    while let Some(magic) = r.le32(pos) {
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 && pos > 0 {
            // Trame à sauter (index de pzstd, par exemple).
            let end = pos + 8 + r.le32(pos + 4)? as u64;
            if end > r.limit() {
                break;
            }
            (pos, good) = (end, end);
            continue;
        }
        if magic != 0xFD2F_B528 {
            break;
        }
        let Some(e) = zstd_frame(r, pos) else { break };
        (pos, good) = (e, e);
    }
    if good == 0 { None } else { found(good, Consistent) }
}

fn zstd_frame(r: &mut Reader, start: u64) -> Option<u64> {
    let d = r.byte(start + 4)?;
    if d & 0x08 != 0 {
        return None;
    }
    let single = d & 0x20 != 0;
    let fcs = match d >> 6 { 0 => u64::from(single), 1 => 2, 2 => 4, _ => 8 };
    let mut pos = start + 5 + u64::from(!single) + [0u64, 1, 2, 4][(d & 3) as usize] + fcs;
    loop {
        let h = r.get(pos, 3)?;
        let v = h[0] as u32 | (h[1] as u32) << 8 | (h[2] as u32) << 16;
        let (last, kind, size) = (v & 1 != 0, v >> 1 & 3, (v >> 3) as u64);
        if kind == 3 || size > 128 << 10 {
            return None;
        }
        pos += 3 + if kind == 1 { 1 } else { size };
        if pos > r.limit() {
            return None;
        }
        if last {
            break;
        }
    }
    let end = pos + if d & 4 != 0 { 4 } else { 0 };
    (end <= r.limit()).then_some(end)
}

/// LZ4 (trames) : blocs de taille écrite, jusqu'à une taille nulle.
pub(super) fn lz4(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut good) = (0u64, 0u64);
    while r.is(pos, b"\x04\x22\x4D\x18") {
        let Some(h) = r.get(pos + 4, 2) else { break };
        let (flg, bd) = (h[0], h[1]);
        if flg >> 6 != 1 || flg & 2 != 0 || bd & 0x8F != 0 || !(4..=7).contains(&(bd >> 4)) {
            break;
        }
        let max = 1u64 << (8 + 2 * (bd >> 4) as u64);
        let mut p = pos + 7 + if flg & 8 != 0 { 8 } else { 0 } + if flg & 1 != 0 { 4 } else { 0 };
        let end = loop {
            let Some(n) = r.le32(p) else { break None };
            p += 4;
            if n == 0 {
                break Some(p + if flg & 4 != 0 { 4 } else { 0 });
            }
            let n = (n & 0x7FFF_FFFF) as u64;
            if n > max {
                break None;
            }
            p += n + if flg & 0x10 != 0 { 4 } else { 0 };
        };
        let Some(e) = end.filter(|&e| e <= r.limit()) else { break };
        (pos, good) = (e, e);
    }
    if good == 0 { None } else { found(good, Consistent) }
}

/// Bloc LZ4 à `pos` qui donne `plain` octets : rend sa fin.
fn lz4_block(r: &mut Reader, mut pos: u64, plain: u64) -> Option<u64> {
    let mut out = 0u64;
    let more = |r: &mut Reader, pos: &mut u64, mut n: u64| -> Option<u64> {
        if n == 15 {
            loop {
                let b = r.byte(*pos)?;
                *pos += 1;
                n += b as u64;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    loop {
        let t = r.byte(pos)?;
        pos += 1;
        let lit = more(r, &mut pos, (t >> 4) as u64)?;
        pos += lit;
        out += lit;
        if out == plain {
            // Le bloc finit toujours par des littéraux.
            return (pos <= r.limit()).then_some(pos);
        }
        let dist = r.le16(pos)? as u64;
        pos += 2;
        if dist == 0 || dist > out {
            return None;
        }
        out += more(r, &mut pos, (t & 15) as u64)? + 4;
        if out > plain {
            return None;
        }
    }
}

/// LZ4 de Mozilla : taille d'origine, puis un seul bloc, suivi jusqu'à elle.
pub(super) fn mozlz4(r: &mut Reader) -> Option<Found> {
    let plain = r.le32(8)? as u64;
    if plain == 0 || plain > 1 << 30 {
        return None;
    }
    found(lz4_block(r, 12, plain)?, Consistent)
}

/// lzip : chaque membre finit par sa propre longueur, qui doit être celle
/// parcourue depuis son en-tête.
pub(super) fn lzip(r: &mut Reader) -> Option<Found> {
    let (mut start, mut good) = (0u64, 0u64);
    while r.is(start, b"LZIP\x01") && (12..=29).contains(&(r.byte(start + 5)? & 31)) {
        let mut p = start + 26;
        let end = 'scan: loop {
            let c = r.chunk(p, 8).to_vec();
            if c.len() < 8 {
                break None;
            }
            for (i, w) in c.windows(8).enumerate() {
                let at = p + i as u64;
                if w[7] == 0 && le64(w, 0) == at + 8 - start {
                    break 'scan Some(at + 8);
                }
            }
            p += c.len() as u64 - 7;
        };
        let Some(e) = end else { break };
        (start, good) = (e, e);
    }
    if good == 0 { None } else { found(good, Consistent) }
}

/// compress (.Z) : codes LZW de largeur croissante, sans marque de fin. Un
/// code qui dépasse le dictionnaire montre que le flux est fini.
pub(super) fn compress(r: &mut Reader) -> Option<Found> {
    let flags = r.byte(2)?;
    let (maxbits, block) = ((flags & 31) as u32, flags & 0x80 != 0);
    if flags & 0x60 != 0 || !(9..=16).contains(&maxbits) {
        return None;
    }
    let first = if block { 257u32 } else { 256 };
    let (mut bits, mut next, mut pos, mut codes, mut prev) = (9u32, first, 3u64, 0u64, false);
    let mut zeros = 0u64;
    // Les codes vont par groupes de huit, donc de `bits` octets.
    loop {
        let n = (bits as u64).min(r.limit().saturating_sub(pos)) as usize;
        let Some(g) = r.get(pos, n).map(<[u8]>::to_vec) else { break };
        let mut used = 0usize;
        let mut bad = n == 0;
        // Un groupe entier de codes nuls : jamais deux de suite dans un flux.
        zeros = if g.iter().all(|&b| b == 0) { zeros + 1 } else { 0 };
        if zeros == 2 {
            pos -= (0..n as u64).take_while(|&k| r.byte(pos - 1 - k) == Some(0)).count() as u64;
            break;
        }
        for k in 0..(n * 8 / bits as usize) {
            let at = k * bits as usize;
            let v = (0..3).fold(0u32, |a, j| a | (*g.get(at / 8 + j).unwrap_or(&0) as u32) << (8 * j)) >> (at % 8) & ((1 << bits) - 1);
            if v > next || (!prev && v > 255) {
                bad = true;
                break;
            }
            used = (at + bits as usize).div_ceil(8);
            codes += 1;
            if block && v == 256 {
                (bits, next, prev) = (9, first, false);
                break;
            }
            if prev && next < 1 << maxbits {
                next += 1;
            }
            prev = true;
            if next > (1 << bits) - 1 && bits < maxbits {
                bits += 1;
                break;
            }
        }
        if bad || n == 0 {
            pos += used as u64;
            break;
        }
        // Un changement de largeur laisse le reste du groupe inutilisé.
        pos += n as u64;
        if codes > 1 << 34 {
            break;
        }
    }
    if codes < 256 {
        return None;
    }
    Some(Found { len: pos.min(r.limit()), level: super::Reliability::Estimated, ext: None })
}

/// LZFSE d'Apple : blocs de taille écrite, jusqu'à « bvx$ ».
pub(super) fn lzfse(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    loop {
        let h = r.get(pos, 4)?.to_vec();
        pos = pos.checked_add(match &h[..] {
            b"bvx$" => return if pos > 0 { found(pos + 4, Consistent) } else { None },
            b"bvx-" => 8 + r.le32(pos + 4)? as u64,
            b"bvxn" => 12 + r.le32(pos + 8)? as u64,
            b"bvx1" => 772 + r.le32(pos + 20)? as u64 + r.le32(pos + 24)? as u64,
            b"bvx2" => {
                let (a, b, c) = (r.le64(pos + 8)?, r.le64(pos + 16)?, r.le64(pos + 24)?);
                (c & 0xFFFF_FFFF) + (a >> 20 & 0xF_FFFF) + (b >> 40 & 0xF_FFFF)
            }
            _ => return None,
        })?;
    }
}

/// Snappy encadré : morceaux de taille écrite ; les types possibles sont peu
/// nombreux, la rupture se voit.
pub(super) fn snappy(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut data) = (10u64, 0u32);
    while let Some(h) = r.get(pos, 4).map(<[u8]>::to_vec) {
        let len = (h[1] as u64) | (h[2] as u64) << 8 | (h[3] as u64) << 16;
        let ok = match h[0] {
            0x00 | 0x01 => (5..=76_490).contains(&len),
            0xFF => len == 6,
            0xFE => true,
            _ => false,
        };
        if !ok || pos + 4 + len > r.limit() {
            break;
        }
        data += u32::from(h[0] < 2);
        pos += 4 + len;
    }
    if data == 0 { None } else { found(pos, Consistent) }
}

// --------------------------------------------------------- LHA, ARJ, ACE, CAB

/// LHA (niveaux 0 à 2) : en-têtes suivis de données de taille écrite, jusqu'à
/// un octet nul.
pub(super) fn lha(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (0u64, 0u32);
    while let Some(h) = r.get(pos, 21).map(<[u8]>::to_vec) {
        if h[2] != b'-' || h[3] != b'l' || !matches!(h[4], b'h' | b'z') || h[6] != b'-' {
            break;
        }
        let packed = le32(&h, 7) as u64;
        let end = match h[20] {
            0 | 1 => {
                let size = h[0] as u64;
                let sum = r.get(pos + 2, size as usize)?.iter().fold(0u8, |a, &b| a.wrapping_add(b));
                if size < 22 || sum != h[1] {
                    break;
                }
                // Niveau 1 : la taille compressée compte les en-têtes ajoutés.
                pos + 2 + size + packed
            }
            2 if le16(&h, 0) >= 26 => pos + le16(&h, 0) as u64 + packed,
            _ => break,
        };
        if end > r.limit() {
            return if n > 0 { found(pos, Partial) } else { None };
        }
        pos = end;
        n += 1;
    }
    if n == 0 {
        return None;
    }
    found(pos + u64::from(r.byte(pos) == Some(0)), Consistent)
}

/// ARJ : en-têtes contrôlés par CRC-32, données de taille écrite, jusqu'à un
/// en-tête de taille nulle.
pub(super) fn arj(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (0u64, 0u32);
    while r.is(pos, b"\x60\xEA") {
        let size = r.le16(pos + 2)? as u64;
        if size == 0 {
            return if n > 1 { found(pos + 4, Consistent) } else { None };
        }
        if !(30..=2600).contains(&size) || crc_at(r, pos + 4, size) != r.le32(pos + 4 + size) {
            break;
        }
        let packed = if n == 0 { 0 } else { r.le32(pos + 4 + 12)? as u64 };
        let mut p = pos + 8 + size;
        // En-têtes ajoutés : taille, contenu, CRC ; taille nulle pour finir.
        loop {
            let x = r.le16(p)? as u64;
            p += 2;
            if x == 0 {
                break;
            }
            p += x + 4;
        }
        if p + packed > r.limit() {
            break;
        }
        pos = p + packed;
        n += 1;
    }
    if n < 2 { None } else { found(pos, Partial) }
}

/// ACE : blocs contrôlés par les seize bits bas d'un CRC-32.
pub(super) fn ace(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut files, mut n) = (0u64, 0u32, 0u32);
    while let Some(h) = r.get(pos, 7).map(<[u8]>::to_vec) {
        let (crc, size, kind, flags) = (le16(&h, 0), le16(&h, 2) as u64, h[4], le16(&h, 5));
        if size < 3 || kind > 5 || (n == 0) != (kind == 0) || crc_at(r, pos + 4, size).map(|c| !c as u16) != Some(crc) {
            break;
        }
        let data = if flags & 1 != 0 { r.le32(pos + 7)? as u64 } else { 0 };
        let end = pos + 4 + size + data;
        if end > r.limit() {
            break;
        }
        files += u32::from(kind == 1);
        pos = end;
        n += 1;
    }
    if files == 0 { None } else { found(pos, Consistent) }
}

/// Cabinet Microsoft : taille écrite, confirmée par les dossiers et leurs
/// blocs de données.
pub(super) fn cab(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 36)?.to_vec();
    let (len, files, folders, flags) = (le32(&h, 8) as u64, le32(&h, 16) as u64, le16(&h, 26) as u64, le16(&h, 30));
    if le32(&h, 12) != 0 || h[24] > 3 || h[25] != 1 || folders == 0 || files < 36 || files >= len || len > r.limit() || flags > 7 {
        return None;
    }
    let mut pos = 36u64;
    let (mut fextra, mut dextra) = (0u64, 0u64);
    if flags & 4 != 0 {
        let x = r.get(pos, 4)?;
        (fextra, dextra) = (x[2] as u64, x[3] as u64);
        pos += 4 + le16(x, 0) as u64;
    }
    for bit in [1u16, 2] {
        if flags & bit != 0 {
            for _ in 0..2 {
                pos += r.cstr(pos, 256)? + 1;
            }
        }
    }
    let mut end = 0u64;
    for f in 0..folders {
        let d = r.get(pos + f * (8 + fextra), 8)?.to_vec();
        let mut p = le32(&d, 0) as u64;
        for _ in 0..le16(&d, 4) {
            let b = r.get(p, 8)?;
            p += 8 + dextra + le16(b, 4) as u64;
            if p > len {
                return None;
            }
        }
        end = end.max(p);
    }
    // Un cabinet signé porte sa signature entre les données et la taille écrite.
    if end <= len { found(len, Consistent) } else { None }
}

/// Compression de MS-DOS (SZDD) : LZSS suivi jusqu'à la taille d'origine.
pub(super) fn szdd(r: &mut Reader) -> Option<Found> {
    let (mode, want) = (r.byte(8)?, r.le32(10)? as u64);
    if mode != b'A' || want == 0 || want > 1 << 28 {
        return None;
    }
    let (mut pos, mut out) = (14u64, 0u64);
    while out < want {
        let ctl = r.byte(pos)?;
        pos += 1;
        for k in 0..8 {
            if out >= want {
                break;
            }
            if ctl >> k & 1 != 0 {
                r.byte(pos)?;
                pos += 1;
                out += 1;
            } else {
                out += (r.get(pos, 2)?[1] & 15) as u64 + 3;
                pos += 2;
            }
        }
    }
    if out == want { found(pos, Consistent) } else { None }
}

/// Image Windows (WIM) : positions de la table, des données XML et du
/// contrôle d'intégrité, qui ferment le fichier.
pub(super) fn wim(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 208)?.to_vec();
    if le32(&h, 8) != 208 {
        return None;
    }
    let res = |o: usize| ((le64(&h, o) & 0xFF_FFFF_FFFF_FFFF), grand(le64(&h, o + 8)));
    let (table, xml) = (res(48), res(72));
    if table.0 == 0 || xml.0 == 0 || table.1 < 208 || !r.is(xml.1, b"\xFF\xFE") {
        return None;
    }
    let end = [table, xml, res(96), res(124)].iter().map(|&(n, o)| if n > 0 { o.saturating_add(n) } else { 0 }).max()?;
    if end > r.limit() { None } else { found(end, Consistent) }
}

// ------------------------------------------------------------ TAR, ar, cpio, RPM

/// Nombre d'un champ TAR : octal, ou binaire (bit de poids fort levé).
fn tar_number(b: &[u8]) -> Option<u64> {
    if b[0] & 0x80 != 0 {
        return Some(b[1..].iter().fold(0u64, |a, &x| a << 8 | x as u64));
    }
    let t: Vec<u8> = b.iter().copied().skip_while(|c| *c == b' ').take_while(|c| *c != 0 && *c != b' ').collect();
    t.iter().try_fold(0u64, |a, &c| (b'0'..=b'7').contains(&c).then(|| a << 3 | (c - b'0') as u64))
}

/// TAR : en-têtes contrôlés par leur somme, données par blocs de 512 octets,
/// et deux blocs vides pour finir.
pub(super) fn tar(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (0u64, 0u64);
    while let Some(h) = r.get(pos, 512).map(<[u8]>::to_vec) {
        if h.iter().all(|&b| b == 0) {
            if n == 0 {
                return None;
            }
            // Deux blocs vides, puis des zéros jusqu'au bout du dernier
            // enregistrement : 20 blocs chez GNU et BSD.
            let mut zero = |to: u64| r.get(pos, (to - pos) as usize).is_some_and(|b| b.iter().all(|&x| x == 0));
            let ends = [pos.next_multiple_of(10_240).max(pos + 1024), pos + 1024, pos + 512];
            return found(ends.into_iter().find(|&e| zero(e))?, Consistent);
        }
        let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u64 }).sum();
        if tar_number(&h[148..156]) != Some(sum) {
            break;
        }
        let size = tar_number(&h[124..136])?;
        // Liens, dossiers et périphériques : pas de données, quoi que dise la taille.
        let data = if matches!(h[156], b'1'..=b'6') { 0 } else { size };
        let mut p = pos + 512;
        // Fichier creux de GNU : en-têtes de suite.
        let mut more = h[156] == b'S' && h[482] != 0;
        while more {
            more = r.byte(p + 504)? != 0;
            p += 512;
        }
        let Some(end) = p.checked_add(data.next_multiple_of(512)).filter(|&e| e <= r.limit()) else { break };
        pos = end;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Partial) }
}

/// Archive ar (paquets Debian, bibliothèques) : membres à en-tête de texte.
pub(super) fn ar(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n, mut ext) = (8u64, 0u32, "a");
    while let Some(h) = r.get(pos, 60).map(<[u8]>::to_vec) {
        let size = std::str::from_utf8(&h[48..58]).ok().and_then(|t| t.trim().parse::<u64>().ok());
        let Some(size) = size.filter(|_| &h[58..60] == b"`\n") else { break };
        if h.starts_with(b"debian-binary") {
            ext = "deb";
        }
        let end = pos + 60 + size;
        if end > r.limit() {
            return if n > 0 { found_ext(pos, Partial, ext) } else { None };
        }
        pos = end + u64::from(size & 1 == 1 && r.byte(end) == Some(b'\n'));
        n += 1;
    }
    if n == 0 { None } else { found_ext(pos, Consistent, ext) }
}

/// cpio (newc, crc, odc) : entrées jusqu'à « TRAILER!!! », puis bourrage.
pub(super) fn cpio(r: &mut Reader) -> Option<Found> {
    let old = r.is(0, b"070707");
    let head = if old { 76u64 } else { 110 };
    let mut pos = 0u64;
    loop {
        let h = r.get(pos, head as usize)?.to_vec();
        if h[..6] != *if old { b"070707" } else if h[5] == b'2' { b"070702" } else { b"070701" } {
            return None;
        }
        let num = |a: usize, b: usize| std::str::from_utf8(&h[a..b]).ok().and_then(|t| u64::from_str_radix(t, if old { 8 } else { 16 }).ok());
        let (name, size) = if old { (num(59, 65)?, num(65, 76)?) } else { (num(94, 102)?, num(54, 62)?) };
        if name == 0 || name > 4096 {
            return None;
        }
        let last = r.is(pos + head, b"TRAILER!!!\0");
        let pad = |v: u64| if old { v } else { v.next_multiple_of(4) };
        let end = pad(pad(pos + head + name) + size);
        if end > r.limit() {
            return if pos > 0 { found(pos, Partial) } else { None };
        }
        pos = end;
        if last {
            // Les outils complètent au bloc de 512 octets.
            let full = pos.next_multiple_of(512);
            let zeros = r.get(pos, (full - pos) as usize).is_some_and(|b| b.iter().all(|&x| x == 0));
            return found(if zeros { full } else { pos }, Consistent);
        }
    }
}

/// Paquet RPM : amorce, en-tête de signature (qui dit la taille de la suite),
/// en-tête et données.
pub(super) fn rpm(r: &mut Reader) -> Option<Found> {
    let h = r.get(96, 16)?.to_vec();
    if h[..4] != [0x8E, 0xAD, 0xE8, 1] {
        return None;
    }
    let (n, store) = (be32(&h, 8) as u64, be32(&h, 12) as u64);
    if n == 0 || n > 1024 {
        return None;
    }
    let idx = r.get(112, n as usize * 16)?.to_vec();
    let base = 112 + n * 16;
    let start = (base + store).next_multiple_of(8);
    if !r.is(start, &[0x8E, 0xAD, 0xE8, 1]) {
        return None;
    }
    for e in idx.chunks_exact(16) {
        let (tag, kind, off) = (be32(e, 0), be32(e, 4), be32(e, 8) as u64);
        let size = match (tag, kind) {
            (1000, 4) => r.be32(base + off)? as u64,
            (270, 5) => grand(r.be64(base + off)?),
            _ => continue,
        };
        let end = start.checked_add(size)?;
        return if size == 0 || end > r.limit() { None } else { found(end, Consistent) };
    }
    None
}

// ----------------------------------------------------- Apple, Android, installateurs

/// XAR (paquets macOS) : table XML compressée, puis un tas dont elle donne
/// chaque position et longueur.
pub(super) fn xar(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 28)?.to_vec();
    let (head, packed, plain) = (be16(&h, 4) as u64, be64(&h, 8), be64(&h, 16));
    if !(28..=4096).contains(&head) || packed == 0 || packed > 64 << 20 || plain > 512 << 20 {
        return None;
    }
    let raw = r.vec(head, packed)?;
    let mut toc = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(flate2::read::ZlibDecoder::new(&raw[..]), 512 << 20), &mut toc).ok()?;
    let text = std::str::from_utf8(&toc).ok().filter(|t| t.contains("<xar"))?;
    let field = |s: &str, k: &str| -> Option<u64> { s.split_once(&format!("<{k}>"))?.1.split_once('<')?.0.trim().parse().ok() };
    let heap = head + packed;
    let mut end = heap;
    // <checksum>, <signature> : offset et size ; <data>, <ea> : offset et length.
    for part in text.split("<offset>").skip(1) {
        let off: u64 = part.split_once('<')?.0.trim().parse().ok()?;
        end = end.max(heap + off);
    }
    for tag in ["data", "ea", "checksum", "signature", "x-signature"] {
        for part in text.split(&format!("<{tag}")).skip(1) {
            let part = part.split(&format!("</{tag}>")).next().unwrap_or(part);
            if let (Some(o), Some(l)) = (field(part, "offset"), field(part, "length").or(field(part, "size"))) {
                end = end.max(heap.checked_add(o)?.checked_add(l)?);
            }
        }
    }
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// Apple Archive non compressée : en-têtes à champs typés, dont ceux qui
/// annoncent des données donnent leur longueur.
pub(super) fn aar(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (0u64, 0u32);
    while r.is(pos, b"AA01") || r.is(pos, b"YAA1") {
        let size = r.le16(pos + 4)? as u64;
        if size < 6 {
            break;
        }
        let h = r.get(pos, size as usize)?.to_vec();
        let (mut p, mut data) = (6usize, 0u64);
        while p < h.len() {
            let kind = *h.get(p + 3)?;
            p += 4;
            let step = match kind {
                b'*' => 0,
                b'1' => 1,
                b'2' => 2,
                b'4' => 4,
                b'8' => 8,
                b'A' => { data += le16(h.get(p..p + 2)?, 0) as u64; 2 }
                b'B' => { data += le32(h.get(p..p + 4)?, 0) as u64; 4 }
                b'C' => { data += grand(le64(h.get(p..p + 8)?, 0)); 8 }
                b'F' => 4,
                b'G' => 20,
                b'H' => 32,
                b'I' => 48,
                b'J' => 64,
                b'S' => 8,
                b'T' => 12,
                b'P' => 2 + le16(h.get(p..p + 2)?, 0) as usize,
                _ => return None,
            };
            p += step;
        }
        let end = (pos + size).checked_add(data)?;
        if end > r.limit() {
            break;
        }
        pos = end;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

/// Sauvegarde Android : quatre lignes de texte, puis un TAR, compressé (zlib)
/// ou non. Chiffrée, elle n'a plus de fin lisible.
pub(super) fn adb(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64.min(r.limit()) as usize)?.to_vec();
    let mut lines = h.split(|&b| b == b'\n');
    let (_, ver, packed, enc) = (lines.next()?, lines.next()?, lines.next()?, lines.next()?);
    if !matches!(ver, b"1" | b"2" | b"3" | b"4" | b"5") || !matches!(packed, b"0" | b"1") {
        return None;
    }
    let head = (15 + ver.len() + 1 + 2 + enc.len() + 1) as u64;
    match enc {
        b"none" if packed == b"1" => found(head + zlib(r, head, 0)?, Consistent),
        b"none" => {
            let f = r.within(head, tar)?;
            Some(Found { len: head + f.len, level: f.level, ext: None })
        }
        _ => super::estime::depuis(r, head),
    }
}

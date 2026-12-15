//! Valideurs des images RAW et TIFF, des sons et des vidéos que la table des
//! signatures reconnaît : Ogg (Opus des messageries, Vorbis), MP3, FLV,
//! Matroska et WebM, ainsi que les archives 7-Zip.
//!
//! Ogg est le seul de ces formats à porter une somme de contrôle par page :
//! un fichier Ogg entier est « fiable ». Les autres sont « probables ».

use std::collections::HashSet;

use super::formats::{be16, be32, crc_range, found, found_ext, Found};
use super::inflate::Crc32;
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};

// ------------------------------------------------------------------- Ogg

/// Table du CRC-32 d'Ogg (polynôme 0x04C11DB7, bits de poids fort d'abord, sans inversion).
fn ogg_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = (i as u32) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
            }
            *e = c;
        }
        t
    })
}

fn ogg_crc(page: &[u8]) -> u32 {
    let t = ogg_table();
    page.iter().enumerate().fold(0u32, |c, (i, &b)| {
        let b = if (22..26).contains(&i) { 0 } else { b };
        (c << 8) ^ t[((c >> 24) as u8 ^ b) as usize]
    })
}

/// Ogg : pages à la suite, chacune contrôlée par son CRC, du début de chaque
/// flux (BOS) jusqu'à sa fin (EOS). Coupé avant la fin : les pages entières et
/// justes restent, « partiel ».
pub(super) fn ogg(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut pages) = (0u64, 0u32);
    let mut live: Vec<u32> = Vec::new();
    let mut ext = "ogg";
    while let Some(h) = r.get(pos, 27).map(<[u8]>::to_vec) {
        if &h[..4] != b"OggS" || h[4] != 0 {
            break;
        }
        let (flags, serial, nseg) = (h[5], le32(&h, 14), h[26] as usize);
        let Some(segs) = r.get(pos + 27, nseg).map(<[u8]>::to_vec) else { break };
        let total = 27 + nseg as u64 + segs.iter().map(|&s| s as u64).sum::<u64>();
        let Some(page) = r.get(pos, total as usize) else { break };
        if ogg_crc(page) != le32(&h, 22) {
            break;
        }
        if pages == 0 {
            if flags & 2 == 0 {
                return None;
            }
            let body = &page[27 + nseg..];
            ext = if body.starts_with(b"OpusHead") {
                "opus"
            } else if body.starts_with(b"\x80theora") {
                "ogv"
            } else if body.starts_with(b"Speex   ") {
                "spx"
            } else if body.starts_with(b"\x7FFLAC") {
                "oga"
            } else {
                "ogg"
            };
        }
        if flags & 2 != 0 {
            if !live.contains(&serial) {
                live.push(serial);
            }
        } else if !live.contains(&serial) {
            break;
        }
        pos += total;
        pages += 1;
        if flags & 4 != 0 {
            live.retain(|&s| s != serial);
            if live.is_empty() {
                return found_ext(pos, Verified, ext);
            }
        }
    }
    // Au moins les en-têtes et une page de données.
    (pages >= 2).then_some(Found { len: pos, level: Partial, ext: Some(ext) })
}

// ------------------------------------------------------------------- MP3

/// (version, couche, fréquence) d'une trame : toutes celles d'un fichier les partagent.
fn mp3_kind(b: &[u8]) -> (u8, u8, u8) {
    ((b[1] >> 3) & 3, (b[1] >> 1) & 3, (b[2] >> 2) & 3)
}

/// MP3 : balise ID3v2 (taille déclarée), trames audio de même nature à la
/// suite, balise ID3v1 finale. Sans balise, au moins quatre trames.
pub(super) fn mp3(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    let tagged = r.get(0, 3)? == b"ID3";
    if tagged {
        let h = r.get(0, 10)?.to_vec();
        if h[3] > 4 || h[6..10].iter().any(|&b| b >= 0x80) {
            return None;
        }
        let size = h[6..10].iter().fold(0u64, |a, &b| a << 7 | b as u64);
        pos = 10 + size + if h[5] & 0x10 != 0 { 10 } else { 0 };
    }
    let (mut frames, mut kind, mut cut) = (0u32, None, false);
    while let Some(b) = r.get(pos, 4).map(<[u8]>::to_vec) {
        let Some(n) = crate::sig::mpeg_frame(&b, 0) else { break };
        if *kind.get_or_insert(mp3_kind(&b)) != mp3_kind(&b) {
            break;
        }
        if pos + n as u64 > r.limit() {
            cut = true;
            break;
        }
        pos += n as u64;
        frames += 1;
    }
    if frames < if tagged { 1 } else { 4 } {
        return None;
    }
    if !cut && r.get(pos, 3) == Some(&b"TAG"[..]) && pos + 128 <= r.limit() {
        pos += 128;
    }
    found(pos, if cut { Partial } else { Consistent })
}

// ------------------------------------------------------------------ TIFF

/// Taille d'une valeur TIFF de ce type.
fn tiff_size(kind: u16) -> Option<u64> {
    Some(match kind {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => return None,
    })
}

/// TIFF et RAW bâtis sur TIFF (DNG, NEF, ARW, CR2, ORF, RW2…) : les IFD et
/// leurs sous-IFD (EXIF, GPS, SubIFD) ; la fin est celle des données qu'ils
/// désignent (bandes, tuiles, aperçu JPEG, valeurs). Faute de marque de fin et
/// de somme de contrôle : « probable ».
pub(super) fn tiff(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 16)?.to_vec();
    let be = &h[..2] == b"MM";
    if !be && &h[..2] != b"II" {
        return None;
    }
    let r16 = |b: &[u8], o: usize| if be { be16(b, o) } else { le16(b, o) };
    let r32 = |b: &[u8], o: usize| if be { be32(b, o) } else { le32(b, o) };
    let mut ext = match r16(&h, 2) {
        42 if &h[8..12] == b"CR\x02\x00" => "cr2",
        42 => "tif",
        0x4F52 | 0x5352 => "orf",
        0x55 => "rw2",
        _ => return None,
    };
    let limit = r.limit();
    let mut end = 8u64;
    let mut image = false;
    let mut todo = vec![r32(&h, 4) as u64];
    let mut seen = HashSet::new();
    let mut first = true;
    while let Some(off) = todo.pop() {
        if off < 8 || off >= limit || !seen.insert(off) || seen.len() > 256 {
            if first {
                return None;
            }
            continue;
        }
        let n = r16(r.get(off, 2)?, 0) as u64;
        if n == 0 || n > 1024 {
            if first {
                return None;
            }
            continue;
        }
        let ents = r.get(off + 2, (n * 12) as usize)?.to_vec();
        end = end.max(off + 2 + n * 12 + 4);
        let next = r32(r.get(off + 2 + n * 12, 4)?, 0) as u64;
        let (mut offsets, mut counts, mut jpeg) = (Vec::new(), Vec::new(), (0u64, 0u64));
        for e in ents.chunks_exact(12) {
            let (tag, kind, count) = (r16(e, 0), r16(e, 2), r32(e, 4) as u64);
            let Some(unit) = tiff_size(kind) else {
                if first {
                    return None;
                }
                continue;
            };
            let size = unit.checked_mul(count)?;
            let at = if size > 4 { r32(e, 8) as u64 } else { 0 };
            if size > 4 {
                if at.checked_add(size)? > limit {
                    return None;
                }
                end = end.max(at + size);
            }
            // Tableau de valeurs entières (positions, longueurs, sous-IFD).
            let wanted = matches!(tag, 273 | 324 | 279 | 325 | 513 | 514 | 330 | 34665 | 34853 | 40965);
            let values: Vec<u64> = if wanted && count <= 1 << 16 && matches!(kind, 3 | 4 | 13) {
                let raw = if size > 4 { r.get(at, size as usize)?.to_vec() } else { e[8..12].to_vec() };
                (0..count as usize).map(|i| if kind == 3 { r16(&raw, 2 * i) as u64 } else { r32(&raw, 4 * i) as u64 }).collect()
            } else {
                Vec::new()
            };
            match tag {
                273 | 324 => offsets = values,
                279 | 325 => counts = values,
                513 => jpeg.0 = values.first().copied().unwrap_or(0),
                514 => jpeg.1 = values.first().copied().unwrap_or(0),
                330 | 34665 | 34853 | 40965 => todo.extend(values),
                50706 => ext = "dng",
                271 if size > 4 => {
                    let make = r.get(at, size.min(32) as usize)?.to_ascii_uppercase();
                    if ext == "tif" {
                        ext = if make.starts_with(b"NIKON") {
                            "nef"
                        } else if make.starts_with(b"SONY") {
                            "arw"
                        } else if make.starts_with(b"PENTAX") {
                            "pef"
                        } else if make.starts_with(b"SAMSUNG") {
                            "srw"
                        } else {
                            ext
                        };
                    }
                }
                _ => {}
            }
        }
        for (o, c) in offsets.iter().zip(&counts) {
            let e = o.checked_add(*c)?;
            if e > limit {
                return None;
            }
            end = end.max(e);
            image |= *c > 0;
        }
        if jpeg.1 > 0 {
            let e = jpeg.0.checked_add(jpeg.1)?;
            if e > limit {
                return None;
            }
            end = end.max(e);
            image = true;
        }
        if next != 0 {
            todo.push(next);
        }
        first = false;
    }
    if !image {
        return None;
    }
    found_ext(end, Consistent, ext)
}

// ------------------------------------------------------------------- FLV

/// Flash Video : en-tête, puis balises audio, vidéo ou de script, chacune
/// suivie de sa taille (qui doit être la sienne).
pub(super) fn flv(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 13)?.to_vec();
    if h[4] & !5 != 0 || be32(&h, 5) != 9 || be32(&h, 9) != 0 {
        return None;
    }
    let (mut pos, mut tags, mut cut) = (13u64, 0u32, false);
    while let Some(t) = r.get(pos, 11).map(<[u8]>::to_vec) {
        let size = (t[1] as u64) << 16 | (t[2] as u64) << 8 | t[3] as u64;
        if !matches!(t[0], 8 | 9 | 18) || t[8..11] != [0, 0, 0] {
            break;
        }
        let end = pos + 11 + size;
        let Some(back) = r.get(end, 4) else {
            cut = true;
            break;
        };
        if be32(back, 0) as u64 != 11 + size {
            break;
        }
        pos = end + 4;
        tags += 1;
    }
    if tags == 0 {
        return None;
    }
    found(pos, if cut { Partial } else { Consistent })
}

// -------------------------------------------------------- Matroska, WebM

/// Entier EBML à longueur variable : (valeur, octets). Identifiant : marqueur
/// gardé ; taille : marqueur ôté, `u64::MAX` pour une taille inconnue.
fn vint(r: &mut Reader, pos: u64, id: bool) -> Option<(u64, u64)> {
    let first = r.byte(pos)?;
    let n = first.leading_zeros() as u64 + 1;
    if n > if id { 4 } else { 8 } {
        return None;
    }
    let b = r.get(pos, n as usize)?;
    let mut v = b.iter().fold(0u64, |a, &x| a << 8 | x as u64);
    if !id {
        let mask = (1u64 << (7 * n)) - 1;
        v &= mask;
        if v == mask {
            v = u64::MAX;
        }
    }
    Some((v, n))
}

/// Matroska et WebM : en-tête EBML, puis le segment, de taille connue, dont
/// les éléments de premier niveau se suivent exactement jusqu'à sa fin.
pub(super) fn matroska(r: &mut Reader) -> Option<Found> {
    let (id, il) = vint(r, 0, true)?;
    let (size, sl) = vint(r, il, false)?;
    if id != 0x1A45_DFA3 || size > 4096 {
        return None;
    }
    let header = r.get(il + sl, size as usize)?.to_vec();
    let ext = if header.windows(4).any(|w| w == b"webm") {
        "webm"
    } else if header.windows(8).any(|w| w == b"matroska") {
        "mkv"
    } else {
        return None;
    };
    let at = il + sl + size;
    let (id, il) = vint(r, at, true)?;
    let (size, sl) = vint(r, at + il, false)?;
    if id != 0x1853_8067 || size == u64::MAX {
        return None;
    }
    let start = at + il + sl;
    let end = start.checked_add(size)?;
    const TOP: [u64; 10] = [0x114D_9B74, 0x1549_A966, 0x1654_AE6B, 0x1F43_B675, 0x1C53_BB6B, 0x1043_A770, 0x1254_C367, 0x1941_A469, 0xEC, 0xBF];
    let mut p = start;
    while p < end {
        let Some((cid, cl)) = vint(r, p, true) else { break };
        let Some((csz, csl)) = vint(r, p + cl, false) else { break };
        if !TOP.contains(&cid) || csz == u64::MAX {
            break;
        }
        let next = p + cl + csl + csz;
        if next > end || next > r.limit() {
            break;
        }
        p = next;
    }
    if p == end {
        found_ext(end, Consistent, ext)
    } else if end > r.limit() && p > start {
        // Le segment dépasse la zone : ses éléments entiers restent.
        Some(Found { len: p, level: Partial, ext: Some(ext) })
    } else {
        None
    }
}

// ----------------------------------------------------------------- 7-Zip

/// 7-Zip : en-tête de signature (CRC-32 de ses 20 derniers octets), qui
/// désigne l'en-tête final, lui aussi contrôlé par son CRC-32. Les données
/// compressées entre les deux ne le sont qu'à la décompression : « probable ».
pub(super) fn sevenz(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    if h[6] != 0 || h[7] > 4 {
        return None;
    }
    let mut c = Crc32::new();
    c.update(&h[12..32]);
    if c.finish() != le32(&h, 8) {
        return None;
    }
    let (off, size, crc) = (le64(&h, 12), le64(&h, 20), le32(&h, 28));
    let end = 32u64.checked_add(off)?.checked_add(size)?;
    if size == 0 || end > r.limit() {
        return None;
    }
    let mut c = Crc32::new();
    if !crc_range(r, &mut c, 32 + off, size) || c.finish() != crc {
        return None;
    }
    found(end, Consistent)
}

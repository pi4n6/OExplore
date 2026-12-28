//! Valideurs des sons et des vidéos que `formats` et `medias` ne couvrent
//! pas. Presque tous sont des suites de trames, de paquets ou de blocs qui
//! disent chacun leur longueur : le fichier s'arrête là où la suite se rompt.
//!
//! FLAC est le seul à porter une somme de contrôle par trame : un fichier
//! entier est « fiable ».

use super::formats::{be16, be32, found, found_ext, grand, Found};
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32};

/// Fin d'une suite d'éléments : « probable » si elle s'est rompue d'elle-même,
/// « partiel » si la zone s'arrête au milieu d'un élément.
fn suite(pos: u64, cut: bool) -> Option<Found> {
    found(pos, if cut { Partial } else { Consistent })
}

// --------------------------------------------------- balises de fin (APE, ID3)

/// Étiquettes qui peuvent suivre un son : APEv2, puis ID3v1.
fn etiquettes(r: &mut Reader, mut pos: u64) -> u64 {
    if let Some(h) = r.get(pos, 32).filter(|h| h.starts_with(b"APETAGEX")) {
        // La taille compte le pied, pas l'en-tête.
        let end = pos + 32 + le32(h, 12) as u64;
        if r.is(end.saturating_sub(32), b"APETAGEX") {
            pos = end;
        }
    }
    if r.is(pos, b"TAG") && pos + 128 <= r.limit() {
        pos += 128;
    }
    pos
}

// ------------------------------------------------------------- Flash (SWF)

pub(super) fn swf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 17)?.to_vec();
    let (ver, len) = (h[3], le32(&h, 4) as u64);
    if !(1..=60).contains(&ver) || !(21..1 << 30).contains(&len) {
        return None;
    }
    let end = match h[0] {
        b'F' => {
            // Balises jusqu'à la dernière (type 0), à la taille écrite.
            let bits = 5 + 4 * (r.byte(8)? >> 3) as u64;
            let mut pos = 8 + bits.div_ceil(8) + 4;
            loop {
                let t = r.le16(pos)?;
                let (kind, mut n) = (t >> 6, (t & 0x3F) as u64);
                pos += 2;
                if n == 0x3F {
                    n = r.le32(pos)? as u64;
                    pos += 4;
                }
                pos += n;
                if pos > len {
                    return None;
                }
                if kind == 0 {
                    break;
                }
            }
            len
        }
        b'C' => 8 + super::archives::zlib(r, 8, len - 8)?,
        // LZMA : longueur compressée écrite, après cinq octets de propriétés.
        _ => 17 + le32(&h, 8) as u64,
    };
    if end > r.limit() { None } else { found(end, Consistent) }
}

// ------------------------------------------------- Windows Media, RealMedia

/// ASF : objets « GUID, taille » à la suite : en-tête, données, index.
pub(super) fn asf(r: &mut Reader) -> Option<Found> {
    const DATA: &[u8] = b"\x36\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C";
    const INDEX: [&[u8]; 4] = [
        b"\x90\x08\x00\x33\xB1\xE5\xCF\x11\x89\xF4\x00\xA0\xC9\x03\x49\xCB",
        b"\xD3\x29\xE2\xD6\xDA\x35\xD1\x11\x90\x34\x00\xA0\xC9\x03\x49\xBE",
        b"\xF8\x03\xB1\xFE\xAD\x12\x64\x4C\x84\x0F\x2A\x1D\x2F\x7A\xD4\x8C",
        b"\xD0\x3F\xB7\x3C\x4A\x0C\x03\x48\x95\x3D\xED\xF7\xB6\x22\x8F\x0C",
    ];
    let head = grand(r.le64(16)?);
    if head < 30 || !r.is(head, DATA) {
        return None;
    }
    let size = grand(r.le64(head + 16)?);
    if size < 50 {
        // Diffusion en direct : la longueur n'a jamais été écrite.
        return super::estime::depuis(r, head + 50);
    }
    let mut pos = head.checked_add(size)?;
    if pos > r.limit() {
        return None;
    }
    while let Some(h) = r.get(pos, 24).map(<[u8]>::to_vec) {
        let n = grand(crate::catalog::le64(&h, 16));
        if !INDEX.contains(&&h[..16]) || n < 24 || pos + n > r.limit() {
            break;
        }
        pos += n;
    }
    // Sans flux vidéo déclaré dans l'en-tête : un son.
    const VIDEO: &[u8] = b"\xC0\xEF\x19\xBC\x4D\x5B\xCF\x11\xA8\xFD\x00\x80\x5F\x5C\x44\x2B";
    let video = r.get(0, head.min(65_536) as usize)?.windows(16).any(|w| w == VIDEO);
    found_ext(pos, Consistent, if video { "wmv" } else { "wma" })
}

/// RealMedia : blocs « nom, taille » (PROP, MDPR, CONT, DATA, INDX…).
pub(super) fn realmedia(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut data) = (0u64, false);
    while let Some(h) = r.get(pos, 10).map(<[u8]>::to_vec) {
        let len = be32(&h, 4) as u64;
        let known = matches!(&h[..4], b".RMF" | b"PROP" | b"MDPR" | b"CONT" | b"DATA" | b"INDX" | b"RMMD" | b"RMJE" | b"RMJD");
        if !known || len < 10 {
            break;
        }
        if pos + len > r.limit() {
            return if data { suite(pos, true) } else { None };
        }
        data |= &h[..4] == b"DATA";
        pos += len;
    }
    if !data {
        return None;
    }
    // Étiquette de fin : « RMJE » suivi de sa longueur, puis ID3v1.
    if r.is(pos, b"TAG") && pos + 128 <= r.limit() {
        pos += 128;
    }
    found(pos, Consistent)
}

// ------------------------------------------------------- MPEG (programme, transport)

/// Flux de programme MPEG (PS, VOB) : paquets d'en-tête, système et PES, à la
/// suite, jusqu'au code de fin ou à la rupture. Rend la fin.
fn programme(r: &mut Reader, start: u64) -> Option<(u64, bool)> {
    let (mut pos, mut packs, mut pes) = (start, 0u32, 0u32);
    while let Some(h) = r.get(pos, 4).map(<[u8]>::to_vec) {
        if h[..3] != [0, 0, 1] {
            // Vidéo CD : chaque secteur est complété par des zéros.
            let zeros = r.get(pos, 2324).map_or(0, |b| b.iter().take_while(|&&b| b == 0).count() as u64);
            if packs > 0 && (4..2324).contains(&zeros) && r.is(pos + zeros - 2, &[0, 0, 1, 0xBA]) {
                pos += zeros - 2;
                continue;
            }
            break;
        }
        match h[3] {
            0xB9 => {
                pos += 4;
                break;
            }
            0xBA => {
                let Some(b) = r.get(pos, 14) else { break };
                // MPEG-2 : 14 octets et du bourrage ; MPEG-1 : 12.
                pos += if b[4] >> 6 == 1 { 14 + (b[13] & 7) as u64 } else if b[4] >> 4 == 2 { 12 } else { break };
                packs += 1;
            }
            0xBB..=0xFF => {
                let Some(len) = r.be16(pos + 4) else { return (pes > 0).then_some((pos, true)) };
                if len == 0 {
                    break;
                }
                let end = pos + 6 + len as u64;
                if end > r.limit() {
                    return (pes > 0).then_some((pos, true));
                }
                pos = end;
                pes += 1;
            }
            _ => break,
        }
    }
    (packs > 0 && pes > 0).then_some((pos, false))
}

/// MPEG : flux de programme, ou vidéo élémentaire (codes de début sans
/// longueur : la fin est le code de fin de séquence, sinon estimée).
pub(super) fn mpeg(r: &mut Reader) -> Option<Found> {
    if r.byte(3)? == 0xBA {
        let (end, cut) = programme(r, 0)?;
        return suite(end, cut);
    }
    let h = r.get(4, 8)?;
    let (w, hgt, aspect, rate) = (be16(h, 0) >> 4, be16(h, 1) & 0x0FFF, h[3] >> 4, h[3] & 15);
    if w == 0 || hgt == 0 || !(1..=14).contains(&aspect) || !(1..=8).contains(&rate) {
        return None;
    }
    super::estime::annexe_b(r, 3, |c| c != 0xB7 && (c <= 0xAF || matches!(c, 0xB2 | 0xB3 | 0xB5 | 0xB8)), 0xB7, "m2v")
}

/// Vidéosurveillance Hikvision : 40 octets d'en-tête, puis un flux de programme.
pub(super) fn hikvision(r: &mut Reader) -> Option<Found> {
    match programme(r, 40) {
        Some((end, cut)) => suite(end, cut),
        None => super::estime::depuis(r, 40),
    }
}

/// Vidéosurveillance Dahua : trames « DHAV », dont l'en-tête dit la longueur,
/// répétée après « dhav » à la fin de chacune.
pub(super) fn dahua(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    if r.is(0, b"DAHUA") {
        // En-tête de fichier : la première trame est un peu plus loin.
        let h = r.get(0, 4096.min(r.limit()) as usize)?;
        pos = h.windows(4).position(|w| w == b"DHAV")? as u64;
    }
    let (mut frames, mut cut) = (0u32, false);
    while let Some(h) = r.get(pos, 24).map(<[u8]>::to_vec) {
        let len = le32(&h, 12) as u64;
        if !h.starts_with(b"DHAV") || !(32..1 << 24).contains(&len) {
            break;
        }
        if pos + len > r.limit() {
            cut = true;
            break;
        }
        if !r.is(pos + len - 8, b"dhav") {
            break;
        }
        pos += len;
        frames += 1;
    }
    if frames == 0 { None } else { suite(pos, cut) }
}

/// MPEG-TS : paquets de 188 octets (192 avec l'horodatage des caméscopes),
/// chacun ouvert par l'octet de synchronisation.
pub(super) fn mpegts(r: &mut Reader) -> Option<Found> {
    let (step, first) = if r.byte(0)? == 0x47 && r.byte(188)? == 0x47 { (188u64, 0u64) } else { (192, 4) };
    let (mut pos, mut n) = (0u64, 0u64);
    while let Some(h) = r.get(pos + first, 4) {
        // Synchronisation, et un champ d'adaptation ou des données.
        if h[0] != 0x47 || h[3] >> 4 & 3 == 0 && h[3] != 0 && n < 8 {
            break;
        }
        if pos + step > r.limit() {
            return if n >= 16 { suite(pos, true) } else { None };
        }
        pos += step;
        n += 1;
    }
    // Un octet se rencontre par hasard ; seize paquets de suite, non.
    if n >= 16 { found_ext(pos, Consistent, if step == 192 { "m2ts" } else { "ts" }) } else { None }
}

// ------------------------------------------------------------ MXF, DV, IVF

/// MXF : triplets clé SMPTE, longueur BER, valeur, jusqu'à la rupture.
pub(super) fn mxf(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n, mut cut) = (0u64, 0u64, false);
    while let Some(h) = r.get(pos, 17).map(<[u8]>::to_vec) {
        if h[..4] != [0x06, 0x0E, 0x2B, 0x34] {
            break;
        }
        let (len, extra) = match h[16] {
            b if b < 0x80 => (b as u64, 0u64),
            b @ 0x81..=0x88 => {
                let k = (b & 0x7F) as usize;
                let Some(v) = r.get(pos + 17, k) else { break };
                (v.iter().fold(0u64, |a, &x| a << 8 | x as u64), k as u64)
            }
            _ => break,
        };
        let Some(end) = (pos + 17 + extra).checked_add(len).filter(|&e| e <= r.limit()) else {
            cut = true;
            break;
        };
        pos = end;
        n += 1;
    }
    if n < 3 { None } else { suite(pos, cut) }
}

/// DV : images de 120 000 (60 Hz) ou 144 000 octets (50 Hz), le double ou le
/// quadruple en DVCPRO 50 et HD, chacune ouverte par le même en-tête.
pub(super) fn dv(r: &mut Reader) -> Option<Found> {
    let base = if r.byte(3)? & 0x80 != 0 { 144_000u64 } else { 120_000 };
    // Chaque bloc de 12 000 octets (séquence DIF) porte son rang.
    let sound = |r: &mut Reader, at: u64| r.get(at, 4).is_some_and(|h| h[..2] == [0x1F, 0x07] && h[3] & 0x7F == 0x3F);
    let size = [1u64, 2, 4].into_iter().map(|k| base * k).find(|&s| sound(r, s) && r.is(s, b"\x1F\x07\x00"));
    let Some(size) = size else {
        // Une seule image, ou la zone s'arrête.
        return if base <= r.limit() && (1..base / 12_000).all(|k| sound(r, k * 12_000)) { found(base, Partial) } else { None };
    };
    let mut pos = 0u64;
    while r.is(pos, b"\x1F\x07\x00") && sound(r, pos) {
        if pos + size > r.limit() {
            return suite(pos, true);
        }
        pos += size;
    }
    suite(pos, false)
}

/// IVF : images précédées de leur longueur et de leur date, croissante.
pub(super) fn ivf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let codec = &h[8..12];
    if !matches!(codec, b"VP80" | b"VP90" | b"AV01" | b"VP10" | b"H264" | b"HEVC") {
        return None;
    }
    let declared = le32(&h, 24) as u64;
    let (mut pos, mut n, mut last) = (32u64, 0u64, 0u64);
    while let Some(f) = r.get(pos, 12) {
        let (len, pts) = (le32(f, 0) as u64, crate::catalog::le64(f, 4));
        if len == 0 || len > 1 << 27 || (n > 0 && (pts <= last || pts - last > 1 << 32)) || (declared > 0 && n == declared && len > 1 << 24) {
            break;
        }
        if pos + 12 + len > r.limit() {
            return if n > 0 { suite(pos, true) } else { None };
        }
        last = pts;
        pos += 12 + len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

// ----------------------------------------------------------------- AAC, AMR, SILK

/// AAC en trames ADTS, toutes du même profil et de la même fréquence.
pub(super) fn adts(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n, mut kind, mut cut) = (0u64, 0u32, None, false);
    while let Some(b) = r.get(pos, 7) {
        let len = ((b[3] & 3) as u64) << 11 | (b[4] as u64) << 3 | (b[5] >> 5) as u64;
        let k = (b[1], b[2], b[3] & 0xF0);
        if b[0] != 0xFF || b[1] & 0xF6 != 0xF0 || len < 7 || *kind.get_or_insert(k) != k {
            break;
        }
        if pos + len > r.limit() {
            cut = true;
            break;
        }
        pos += len;
        n += 1;
    }
    if n < 4 { None } else { suite(etiquettes(r, pos), cut) }
}

/// AMR (bande étroite ou large) : trames dont le premier octet dit le débit,
/// donc la longueur ; ses bits de bourrage sont nuls.
pub(super) fn amr(r: &mut Reader) -> Option<Found> {
    let (sizes, mut pos): ([u64; 16], u64) = if r.is(0, b"#!AMR\n") {
        ([13, 14, 16, 18, 20, 21, 27, 32, 6, 0, 0, 0, 0, 0, 0, 1], 6)
    } else if r.is(0, b"#!AMR-WB\n") {
        ([18, 24, 33, 37, 41, 47, 51, 59, 61, 6, 0, 0, 0, 0, 1, 1], 9)
    } else {
        return super::estime::depuis(r, 6);
    };
    let (mut n, mut cut) = (0u32, false);
    while let Some(b) = r.byte(pos) {
        let size = sizes[(b >> 3 & 15) as usize];
        // Un octet nul serait une trame de 13 octets, mauvaise : l'espace vide, plutôt.
        if b & 0x83 != 0 || size == 0 || b == 0 {
            break;
        }
        if pos + size > r.limit() {
            cut = true;
            break;
        }
        pos += size;
        n += 1;
    }
    if n < 3 { None } else { suite(pos, cut) }
}

/// SILK (Skype, WeChat) : blocs précédés de leur longueur ; -1 clôt le flux
/// chez Skype, WeChat s'arrête sans rien dire.
pub(super) fn silk(r: &mut Reader) -> Option<Found> {
    let mut pos = if r.byte(0)? == b'#' { 9u64 } else { 10 };
    let mut n = 0u32;
    while let Some(len) = r.le16(pos) {
        if len == 0xFFFF {
            return if n > 0 { found(pos + 2, Consistent) } else { None };
        }
        if len == 0 || len > 1250 || pos + 2 + len as u64 > r.limit() {
            break;
        }
        pos += 2 + len as u64;
        n += 1;
    }
    if n < 3 { None } else { found(pos, Consistent) }
}

// ------------------------------------------------------------------- FLAC

fn crc8(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |c, &x| (0..8).fold(c ^ x, |c, _| if c & 0x80 != 0 { c << 1 ^ 0x07 } else { c << 1 }))
}

fn crc16_table() -> &'static [u16; 256] {
    static T: std::sync::OnceLock<[u16; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| std::array::from_fn(|i| (0..8).fold((i as u16) << 8, |c, _| if c & 0x8000 != 0 { c << 1 ^ 0x8005 } else { c << 1 })))
}

/// En-tête de trame FLAC, contrôlé par son CRC-8 : (longueur de l'en-tête,
/// échantillons de la trame).
fn flac_header(b: &[u8]) -> Option<(usize, u64)> {
    if b.len() < 6 || b[0] != 0xFF || b[1] & 0xFE != 0xF8 || b[3] & 1 != 0 {
        return None;
    }
    let (bs, sr) = (b[2] >> 4, b[2] & 15);
    if bs == 0 || sr == 15 || b[3] >> 4 > 10 {
        return None;
    }
    // Numéro de trame ou d'échantillon, codé comme de l'UTF-8 (1 à 7 octets).
    let n = match b[4] { 0..=0x7F => 1, 0xC0..=0xDF => 2, 0xE0..=0xEF => 3, 0xF0..=0xF7 => 4, 0xF8..=0xFB => 5, 0xFC | 0xFD => 6, 0xFE => 7, _ => return None };
    let mut p = 4 + n;
    let samples = match bs {
        1 => 192,
        2..=5 => 576 << (bs - 2),
        6 => {
            p += 1;
            *b.get(p - 1)? as u64 + 1
        }
        7 => {
            p += 2;
            be16(b.get(p - 2..p)?, 0) as u64 + 1
        }
        _ => 256 << (bs - 8),
    };
    p += match sr { 12 => 1, 13 | 14 => 2, _ => 0 };
    (crc8(b.get(..p)?) == *b.get(p)?).then_some((p + 1, samples))
}

/// FLAC : blocs de métadonnées, puis trames. La longueur d'une trame n'est pas
/// écrite : elle finit là où son CRC-16 tombe juste, devant une autre trame ou
/// au dernier échantillon annoncé.
pub(super) fn flac(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut total, mut max) = (4u64, 0u64, 0u64);
    loop {
        let h = r.get(pos, 4)?.to_vec();
        let (kind, len) = (h[0] & 0x7F, be32(&h, 0) as u64 & 0xFF_FFFF);
        if pos == 4 {
            if kind != 0 || len != 34 {
                return None;
            }
            let s = r.get(pos + 4, 34)?;
            max = be32(s, 6) as u64 & 0xFF_FFFF;
            total = (s[13] as u64 & 15) << 32 | be32(s, 14) as u64;
        } else if kind > 6 && kind != 0x7E {
            return None;
        }
        pos += 4 + len;
        if pos > r.limit() {
            return None;
        }
        if h[0] & 0x80 != 0 {
            break;
        }
    }
    let table = crc16_table();
    let (mut seen, mut frames) = (0u64, 0u64);
    loop {
        if total > 0 && seen >= total {
            return found(etiquettes(r, pos), Verified);
        }
        let n = 16.min(r.limit().saturating_sub(pos)) as usize;
        let Some((head, samples)) = r.get(pos, n).and_then(flac_header) else {
            return match frames {
                0 => None,
                _ if total == 0 => found(etiquettes(r, pos), Verified),
                _ => found(pos, Partial),
            };
        };
        // Avance jusqu'à un CRC juste. `max` (si écrit) borne la recherche.
        let bound = if max > 0 { max + 2 } else { 1 << 24 };
        let (mut crc, mut p, mut end) = (0u16, pos, None);
        let last = total > 0 && seen + samples >= total;
        'frame: while p < pos + bound {
            let c = r.chunk(p, 1).to_vec();
            if c.is_empty() {
                break;
            }
            for &b in &c {
                crc = crc << 8 ^ table[(crc >> 8) as usize ^ b as usize];
                p += 1;
                // Le CRC d'une trame suivie de son propre CRC est nul.
                if crc == 0 && p - pos > head as u64 + 2 {
                    let n = 16.min(r.limit().saturating_sub(p)) as usize;
                    if last || r.get(p, n).and_then(flac_header).is_some() {
                        end = Some(p);
                        break 'frame;
                    }
                    if r.byte(p).is_none() || total == 0 {
                        end = Some(p);
                    }
                }
                if p >= pos + bound {
                    break;
                }
            }
            if end.is_some() {
                break;
            }
        }
        let Some(e) = end else { return if frames > 0 { found(pos, Partial) } else { None } };
        pos = e;
        seen += samples;
        frames += 1;
    }
}

// ------------------------------------------------------------ autres sons

/// MIDI : l'en-tête dit le nombre de pistes, chacune sa longueur.
pub(super) fn midi(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 14)?.to_vec();
    let (len, format, tracks) = (be32(&h, 4) as u64, be16(&h, 8), be16(&h, 10));
    if !(6..=64).contains(&len) || format > 2 || tracks == 0 {
        return None;
    }
    let (mut pos, mut n) = (8 + len, 0u16);
    while n < tracks {
        let Some(t) = r.get(pos, 8) else { break };
        let len = be32(t, 4) as u64;
        if !t.starts_with(b"MTrk") || pos + 8 + len > r.limit() {
            break;
        }
        pos += 8 + len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, if n < tracks { Partial } else { Consistent }) }
}

/// AIFF et AIFF-C : comme RIFF, en gros-boutiste.
pub(super) fn aiff(r: &mut Reader) -> Option<Found> {
    let end = 8 + r.be32(4)? as u64;
    if end < 20 || end > r.limit() {
        return None;
    }
    let (mut pos, mut comm) = (12u64, false);
    while pos + 8 <= end {
        let h = r.get(pos, 8)?;
        if !h[..4].iter().all(|c| (0x20..0x7F).contains(c)) {
            return None;
        }
        comm |= h.starts_with(b"COMM");
        let len = be32(h, 4) as u64;
        pos += 8 + len + (len & 1);
    }
    if !comm || pos < end || pos > end + 1 { None } else { found(end, Consistent) }
}

/// Core Audio : blocs « type, taille sur 64 bits » ; des données de taille -1
/// vont jusqu'à la fin du fichier, qui reste alors à estimer.
pub(super) fn caf(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut data) = (8u64, false);
    while let Some(h) = r.get(pos, 12).map(<[u8]>::to_vec) {
        let len = grand(super::formats::be64(&h, 4));
        if !matches!(&h[..4], b"desc" | b"chan" | b"data" | b"free" | b"info" | b"kuki" | b"pakt" | b"peak" | b"strg" | b"mark" | b"regn" | b"umid" | b"ovvw" | b"midi" | b"edct" | b"uuid" | b"inst") {
            break;
        }
        if len == u64::MAX {
            return super::estime::depuis(r, pos + 16);
        }
        let end = (pos + 12).checked_add(len)?;
        if end > r.limit() {
            return None;
        }
        data |= h.starts_with(b"data");
        pos = end;
    }
    if data { found(pos, Consistent) } else { None }
}

/// Sun AU : position et longueur des données dans l'en-tête.
pub(super) fn au(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 24)?.to_vec();
    let (off, len, enc, rate, ch) = (be32(&h, 4) as u64, be32(&h, 8), be32(&h, 12), be32(&h, 16), be32(&h, 20));
    if !(24..=65_536).contains(&off) || !(1..=27).contains(&enc) || !(1000..=400_000).contains(&rate) || !(1..=16).contains(&ch) {
        return None;
    }
    if len == u32::MAX {
        return super::estime::depuis(r, off);
    }
    let end = off + len as u64;
    if len == 0 || end > r.limit() { None } else { found(end, Consistent) }
}

/// Monkey's Audio 3.98 et suivants : le descripteur dit la longueur de chaque
/// partie. Plus ancien : la fin reste à estimer.
pub(super) fn ape(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 52)?.to_vec();
    let ver = le16(&h, 4);
    if !(3000..=4200).contains(&ver) {
        return None;
    }
    if ver < 3980 {
        return super::estime::depuis(r, 32);
    }
    let v = |i: usize| le32(&h, i) as u64;
    if v(8) != 52 || v(12) < 24 {
        return None;
    }
    let end = v(8) + v(12) + v(16) + v(20) + grand(v(28) << 32 | v(24)) + v(32);
    if end > r.limit() { None } else { found(etiquettes(r, end), Consistent) }
}

/// WavPack : blocs « wvpk », de taille écrite.
pub(super) fn wavpack(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n, mut cut) = (0u64, 0u32, false);
    while let Some(h) = r.get(pos, 32) {
        let len = 8 + le32(h, 4) as u64;
        if !h.starts_with(b"wvpk") || !(32..=1 << 24).contains(&len) || !(0x402..=0x410).contains(&le16(h, 8)) {
            break;
        }
        if pos + len > r.limit() {
            cut = true;
            break;
        }
        pos += len;
        n += 1;
    }
    if n == 0 { None } else { suite(etiquettes(r, pos), cut) }
}

/// Flux H.264, H.265 et MPEG-4 sans conteneur : unités séparées par un code de
/// début, sans longueur ; la dernière n'a pas de fin (estimée).
pub(super) fn h264(r: &mut Reader) -> Option<Found> {
    // Bit interdit nul, type 1 à 23.
    super::estime::annexe_b(r, 3, |c| c & 0x80 == 0 && matches!(c & 31, 1..=23), 0xFF, "h264")
}
pub(super) fn h265(r: &mut Reader) -> Option<Found> {
    super::estime::annexe_b(r, 3, |c| c & 0x81 == 0 && matches!(c >> 1, 0..=9 | 16..=21 | 32..=40), 0xFF, "h265")
}
pub(super) fn mpeg4(r: &mut Reader) -> Option<Found> {
    super::estime::annexe_b(r, 3, |c| c <= 0x2F || matches!(c, 0xB0 | 0xB2..=0xB6), 0xB1, "m4v")
}

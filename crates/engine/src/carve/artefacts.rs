//! Valideurs des documents, des courriels et des artefacts des systèmes
//! (Windows, Linux, macOS, iOS, Android) et des clients pair à pair que
//! `systeme` ne couvre pas.

use super::formats::{be32, be64, found, found_ext, grand, Found};
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};

/// Date Windows entre 1980 et 2100 (centaines de nanosecondes depuis 1601).
fn filetime(v: u64) -> bool {
    (119_600_064_000_000_000..157_469_184_000_000_000).contains(&v)
}

// -------------------------------------------------------------- documents

/// RTF : les accolades se referment ; les données binaires (\bin) sont sautées.
pub(super) fn rtf(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut depth) = (0u64, 0u32);
    loop {
        let c = r.chunk(pos, 32).to_vec();
        if c.is_empty() {
            return None;
        }
        let mut i = 0;
        while i < c.len() {
            match c[i] {
                b'\\' => {
                    if c.len() - i < 24 && pos + (c.len() as u64) < r.limit() {
                        break;
                    }
                    if c[i..].starts_with(b"\\bin") {
                        let d: Vec<u8> = c[i + 4..].iter().copied().take(10).take_while(u8::is_ascii_digit).collect();
                        if let Some(n) = std::str::from_utf8(&d).ok().and_then(|t| t.parse::<u64>().ok()) {
                            pos += (i + 4 + d.len()) as u64 + 1 + n;
                            i = usize::MAX;
                            break;
                        }
                    }
                    i += 2;
                }
                b'{' => {
                    depth += 1;
                    i += 1;
                }
                b'}' => {
                    depth = depth.checked_sub(1)?;
                    i += 1;
                    if depth == 0 {
                        // Fins de ligne et octet nul que les éditeurs ajoutent.
                        let mut end = pos + i as u64;
                        while r.byte(end).is_some_and(|b| b == b'\r' || b == b'\n') {
                            end += 1;
                        }
                        return found(end, Consistent);
                    }
                }
                0 => return None,
                _ => i += 1,
            }
        }
        if i != usize::MAX {
            if i == 0 {
                return None;
            }
            pos += i as u64;
        }
    }
}

/// PostScript : du texte, jusqu'à « %%EOF » (les documents imbriqués ont le leur).
pub(super) fn postscript(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut nested) = (0u64, 0i32);
    let font = r.is(0, b"%!PS-AdobeFont") || r.is(0, b"%!FontType1");
    loop {
        let c = r.chunk(pos, 64).to_vec();
        if c.is_empty() {
            return None;
        }
        // Lignes entières du morceau ; une ligne démesurée est coupée.
        let stop = c.iter().rposition(|&b| b == b'\n' || b == b'\r').map_or(c.len(), |i| i + 1);
        let mut at = 0usize;
        for line in c[..stop].split_inclusive(|&b| b == b'\n' || b == b'\r') {
            if line.starts_with(b"%%BeginDocument") {
                nested += 1;
            } else if line.starts_with(b"%%EndDocument") {
                nested -= 1;
            } else if line.starts_with(b"%%EOF") && nested <= 0 {
                let mut end = pos + (at + line.len()) as u64;
                while r.byte(end).is_some_and(|b| b == b'\r' || b == b'\n' || b == 4) {
                    end += 1;
                }
                let eps = r.get(0, 64)?.split(|&b| b == b'\n' || b == b'\r').next().is_some_and(|l| l.windows(4).any(|w| w == b"EPSF"));
                return found_ext(end, Consistent, if eps { "eps" } else { "ps" });
            }
            at += line.len();
        }
        // Police Type 1 : une partie chiffrée, 512 zéros en chiffres, puis « cleartomark ».
        if font {
            if let Some(i) = c.windows(11).position(|w| w == b"cleartomark") {
                let mut end = pos + i as u64 + 11;
                while r.byte(end).is_some_and(|b| b == b'\r' || b == b'\n') {
                    end += 1;
                }
                return found(end, Consistent);
            }
            pos += c.len() as u64 - 10;
            if c.len() < 64 || pos > 8 << 20 {
                return None;
            }
            continue;
        }
        if c[..stop].contains(&0) {
            // Fin sans %%EOF : celle du texte.
            return super::textes::tout(r);
        }
        if stop == c.len() && c.ends_with(b"%%EOF") {
            return found(pos + stop as u64, Consistent);
        }
        pos += stop as u64;
        if pos >= r.limit() {
            return None;
        }
    }
}

/// EPS binaire : positions et longueurs du PostScript et de ses aperçus.
pub(super) fn eps(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 30)?.to_vec();
    let v = |o: usize| le32(&h, o) as u64;
    if v(4) < 28 || !r.is(v(4), b"%!PS") {
        return None;
    }
    let end = [4usize, 12, 20].iter().map(|&o| v(o) + v(o + 4)).max()?;
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// OneNote : l'en-tête porte la longueur attendue du fichier.
pub(super) fn onenote(r: &mut Reader) -> Option<Found> {
    let len = r.le64(0xC4)?;
    if len < 1024 || len > r.limit() || !r.is(48, b"\x3F\xDD\x9A\x10\x1B\x91\xF5\x49") {
        // Section non fermée, ou enregistrée par un service en ligne.
        return super::estime::depuis(r, 1024);
    }
    found(len, Consistent)
}

/// WordPerfect 6 et suivants : longueur dans l'en-tête.
pub(super) fn wordperfect(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let (doc, len) = (le32(&h, 4) as u64, le32(&h, 20) as u64);
    if h[8] != 1 || !(16..=1 << 24).contains(&doc) {
        return None;
    }
    if h[10] >= 2 && len >= doc && len <= r.limit() { found(len, Consistent) } else { super::estime::depuis(r, doc) }
}

/// Aide compilée (CHM) : la section 0 donne la longueur du fichier.
pub(super) fn chm(r: &mut Reader) -> Option<Found> {
    let (off, len) = (grand(r.le64(0x38)?), r.le64(0x40)?);
    if len < 0x18 || !r.is(off, b"\xFE\x01\x00\x00") {
        return None;
    }
    let end = r.le64(off + 8)?;
    if end < 0x100 || end > r.limit() { None } else { found(end, Consistent) }
}

/// Aide Windows (HLP) : longueur dans l'en-tête, répertoire à sa place.
pub(super) fn hlp(r: &mut Reader) -> Option<Found> {
    let (dir, len) = (r.le32(4)? as u64, r.le32(12)? as u64);
    // Répertoire : en-tête de fichier interne (9 octets), puis un arbre B+.
    if dir < 16 || len <= dir || len > r.limit() || !r.is(dir + 9, b"\x3B\x29") { None } else { found(len, Consistent) }
}

/// Mobipocket (base Palm) : positions des enregistrements ; le dernier est la
/// marque de fin, de quatre octets.
pub(super) fn mobi(r: &mut Reader) -> Option<Found> {
    let n = r.be16(76)? as u64;
    if n < 2 {
        return None;
    }
    let (mut last, mut prev) = (0u64, 78 + 8 * n - 1);
    for i in 0..n {
        last = r.be32(78 + 8 * i)? as u64;
        if last <= prev {
            return None;
        }
        prev = last;
    }
    if last + 4 > r.limit() {
        return None;
    }
    if r.is(last, b"\xE9\x8E\x0D\x0A") { found(last + 4, Consistent) } else { super::estime::depuis(r, last) }
}

/// DjVu : forme IFF, dont les morceaux remplissent la taille écrite.
pub(super) fn djvu(r: &mut Reader) -> Option<Found> {
    let end = 12 + r.be32(8)? as u64;
    if end > r.limit() {
        return None;
    }
    let mut pos = 16u64;
    while pos + 8 <= end {
        let h = r.get(pos, 8)?;
        if !h[..4].iter().all(|c| (0x20..0x7F).contains(c)) {
            return None;
        }
        let len = be32(h, 4) as u64;
        pos += 8 + len + (len & 1);
    }
    if pos < end || pos > end + 1 { None } else { found(end, Consistent) }
}

/// En-tête chiffré des DWG 2004 et suivants : masqué par un générateur fixe.
fn dwg_header(b: &[u8]) -> Vec<u8> {
    let mut seed = 1u32;
    b.iter()
        .map(|&x| {
            seed = seed.wrapping_mul(0x343FD).wrapping_add(0x269EC3);
            x ^ (seed >> 16) as u8
        })
        .collect()
}

/// AutoCAD : R13 à 2002, table des sections ; 2004 et suivants (hors 2007),
/// copie de l'en-tête à la fin du fichier. Sinon, fin estimée.
pub(super) fn dwg(r: &mut Reader) -> Option<Found> {
    let ver = r.get(0, 6)?.to_vec();
    if matches!(&ver[..], b"AC1012" | b"AC1013" | b"AC1014" | b"AC1015") {
        let n = r.le32(0x15)? as u64;
        if (3..=6).contains(&n) {
            let mut end = 0u64;
            for i in 0..n {
                let s = r.get(0x19 + 9 * i, 9)?;
                end = end.max(le32(s, 1) as u64 + le32(s, 5) as u64);
            }
            // La dernière section (unités de mesure) ferme le fichier.
            if end > 0x100 && end <= r.limit() {
                return found(end, Consistent);
            }
        }
    } else if matches!(&ver[..], b"AC1018" | b"AC1024" | b"AC1027" | b"AC1032") {
        let raw = r.get(0x80, 0x6C)?.to_vec();
        let h = dwg_header(&raw);
        if h.starts_with(b"AcFssFcAJMB") {
            let copy = grand(le64(&h, 0x34));
            if copy > 0x100 && r.get(copy, 0x6C).is_some_and(|c| c == raw) {
                return found(copy + 0x6C, Consistent);
            }
        }
    }
    super::estime::depuis(r, 128)
}

// --------------------------------------------------------------- courriels

/// PST et OST : longueur du fichier dans la racine de l'en-tête, que contrôle
/// un CRC-32 (sans complément final).
pub(super) fn pst(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 564)?.to_vec();
    if crc_zero(&h[8..8 + 471]) != le32(&h, 4) {
        return None;
    }
    let len = match le16(&h, 10) {
        14 | 15 => le32(&h, 0xA8) as u64,
        23.. => le64(&h, 0xB8),
        _ => return None,
    };
    if len < 564 || len > r.limit() { None } else { found(len, Consistent) }
}

/// CRC-32 sans valeur initiale ni complément final (Outlook).
fn crc_zero(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |c, &x| (0..8).fold(c ^ x as u32, |c, _| if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 }))
}

/// Saisie semi-automatique d'Outlook : lignes de propriétés, toutes de longueur
/// écrite, puis des données et une date.
pub(super) fn nk2(r: &mut Reader) -> Option<Found> {
    let rows = r.le32(12)?;
    let mut pos = 16u64;
    if rows == 0 || rows > 100_000 {
        return None;
    }
    for _ in 0..rows {
        let n = r.le32(pos)?;
        pos += 4;
        if n > 1000 {
            return None;
        }
        for _ in 0..n {
            let kind = r.le16(pos)?;
            pos += 16;
            match kind {
                0x001E | 0x001F | 0x0102 => pos += 4 + r.le32(pos)? as u64,
                0x0048 => pos += 16,
                0x101E | 0x101F | 0x1102 => {
                    let k = r.le32(pos)?;
                    pos += 4;
                    for _ in 0..k.min(10_000) {
                        pos += 4 + r.le32(pos)? as u64;
                    }
                }
                _ => {}
            }
        }
    }
    let end = pos + 4 + r.le32(pos)? as u64 + 8;
    if end > r.limit() { None } else { found(end, Consistent) }
}

// ----------------------------------------------------------- navigation web

/// index.dat d'Internet Explorer : longueur dans l'en-tête.
pub(super) fn index_dat(r: &mut Reader) -> Option<Found> {
    let len = r.le32(0x1C)? as u64;
    if !(0x4000..=1 << 31).contains(&len) || !len.is_multiple_of(0x4000) || len > r.limit() { None } else { found_ext(len, Consistent, "dat") }
}

/// Cookies WebKit : pages de longueur écrite, contrôlées par une somme, puis
/// un pied qui peut porter une liste de propriétés.
pub(super) fn binarycookies(r: &mut Reader) -> Option<Found> {
    let n = r.be32(4)? as u64;
    if !(1..=100_000).contains(&n) {
        return None;
    }
    let sizes = r.vec(8, 4 * n)?;
    let (mut pos, mut sum) = (8 + 4 * n, 0u32);
    for s in sizes.chunks_exact(4) {
        let len = be32(s, 0) as u64;
        if !r.is(pos, b"\0\0\x01\0") {
            return None;
        }
        let page = r.vec(pos, len)?;
        sum = page.iter().step_by(4).fold(sum, |a, &b| a.wrapping_add(b as u32));
        pos += len;
    }
    let ok = r.be32(pos)? == sum;
    if !r.is(pos + 4, b"\x07\x17\x20\x05") {
        return None;
    }
    // Versions récentes : la politique des cookies suit, en liste de propriétés.
    let end = if r.is(pos + 12, b"bplist") { pos + 12 + r.be32(pos + 8)? as u64 } else { pos + 8 };
    if end > r.limit() { None } else { found(end, if ok { Verified } else { Consistent }) }
}

/// Session de Chromium : commandes « longueur, contenu », jusqu'à une longueur nulle.
pub(super) fn snss(r: &mut Reader) -> Option<Found> {
    if !(1..=6).contains(&r.le32(4)?) {
        return None;
    }
    let (mut pos, mut n) = (8u64, 0u32);
    while let Some(len) = r.le16(pos) {
        if len == 0 || pos + 2 + len as u64 > r.limit() {
            break;
        }
        pos += 2 + len as u64;
        n += 1;
    }
    if n < 2 { None } else { found_ext(pos, Consistent, "snss") }
}

// ----------------------------------------------------------------- Windows

/// Liste de raccourcis personnalisée : elle finit par une marque fixe.
pub(super) fn custom_destinations(r: &mut Reader) -> Option<Found> {
    // Autant de catégories qu'en annonce l'en-tête, chacune fermée par la marque.
    let mut left = r.le32(4)?;
    if !(1..=64).contains(&left) {
        return None;
    }
    let mut pos = 12u64;
    loop {
        let c = r.chunk(pos, 4);
        if c.len() < 4 || pos > 16 << 20 {
            return None;
        }
        if let Some(i) = c.windows(4).position(|w| w == b"\xAB\xFB\xBF\xBA") {
            pos += i as u64 + 4;
            left -= 1;
            if left == 0 {
                return found(pos, Consistent);
            }
            continue;
        }
        pos += c.len() as u64 - 3;
    }
}

/// Corbeille : fichier $I, de 544 octets (Vista à 8), ou selon la longueur du
/// chemin (10 et 11).
pub(super) fn recycle_i(r: &mut Reader) -> Option<Found> {
    let (ver, size, date) = (r.le64(0)?, r.le64(8)?, r.le64(16)?);
    if !filetime(date) || size > 1 << 48 {
        return None;
    }
    let (at, len) = match ver {
        1 => (24, 544),
        2 => {
            let n = r.le32(24)? as u64;
            if !(4..=32_767).contains(&n) || r.le16(28 + 2 * n - 2)? != 0 {
                return None;
            }
            (28, 28 + 2 * n)
        }
        _ => return None,
    };
    // Le chemin d'origine : « C:\… », ou un partage « \\… ».
    let p = r.get(at, 6)?;
    if !(p[0].is_ascii_alphabetic() && p[1..5] == [0, b':', 0, b'\\'] || p[..4] == [b'\\', 0, b'\\', 0]) || len > r.limit() {
        return None;
    }
    found_ext(len, Consistent, "recycle")
}

/// Corbeille de Windows 98 à XP : enregistrements de 280 ou 800 octets, avec le
/// chemin d'origine et la date de l'effacement.
pub(super) fn info2(r: &mut Reader) -> Option<Found> {
    let size = r.le32(12)? as u64;
    let (mut pos, mut n) = (20u64, 0u32);
    while let Some(h) = r.get(pos, 280) {
        // Fichier restauré : la première lettre du chemin est effacée.
        if h[1..3] != *b":\\" || !(h[0] == 0 || h[0].is_ascii_alphabetic()) || le32(h, 264) > 26 || !filetime(le64(h, 268)) || pos + size > r.limit() {
            break;
        }
        pos += size;
        n += 1;
    }
    if n == 0 { None } else { found_ext(pos, Consistent, "info2") }
}

/// Programmes récents de Windows 7 : chemins en UTF-16, précédés de leur longueur.
pub(super) fn recent_file_cache(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (20u64, 0u32);
    while let Some(len) = r.le32(pos).map(u64::from).filter(|l| (4..1024).contains(l)) {
        let end = pos + 4 + 2 * len + 2;
        if r.le16(end - 2) != Some(0) || r.byte(pos + 5) != Some(0) {
            break;
        }
        pos = end;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

/// Caches de miniatures : en-tête, puis des entrées de longueur écrite.
pub(super) fn thumbcache(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    if le32(&h, 4) > 0x40 {
        return None;
    }
    let first = [le32(&h, 12) as u64, le32(&h, 16) as u64, 24, 28, 32].into_iter().find(|&o| (24..=4096).contains(&o) && r.is(o, b"CMMM"))?;
    let (mut pos, mut n) = (first, 0u32);
    while let Some(e) = r.get(pos, 8) {
        let len = le32(e, 4) as u64;
        if !e.starts_with(b"CMMM") || len < 32 {
            break;
        }
        if pos + len > r.limit() {
            return if n > 0 { found_ext(pos, Partial, "db") } else { None };
        }
        pos += len;
        n += 1;
    }
    if n == 0 { None } else { found_ext(pos, Consistent, "db") }
}

/// Enregistrements de la MFT, à la suite : taille dans chacun.
pub(super) fn mft(r: &mut Reader) -> Option<Found> {
    let size = r.le32(0x1C)? as u64;
    let (mut pos, mut n) = (0u64, 0u64);
    while let Some(h) = r.get(pos, 0x30).map(<[u8]>::to_vec) {
        // Des enregistrements réservés, jamais écrits, entre deux qui le sont.
        let zero = h.iter().all(|&b| b == 0) && n > 0 && (1..=16).any(|k| r.is(pos + k * size, b"FILE"));
        let ok = (h.starts_with(b"FILE") || h.starts_with(b"BAAD")) && le32(&h, 0x1C) as u64 == size && matches!(le16(&h, 4), 0x2A | 0x30);
        if !ok && !zero || pos + size > r.limit() {
            break;
        }
        pos += size;
        n += 1;
    }
    if n == 0 { None } else { found_ext(pos, Consistent, "mft") }
}

/// $LogFile : pages de reprise (RSTR), puis pages d'enregistrements (RCRD).
pub(super) fn logfile(r: &mut Reader) -> Option<Found> {
    let page = r.le32(0x14)? as u64;
    let (mut pos, mut n) = (0u64, 0u64);
    while let Some(h) = r.get(pos, 4) {
        if !matches!(h, b"RSTR" | b"RCRD" | b"CHKD" | [0xFF, 0xFF, 0xFF, 0xFF]) || pos + page > r.limit() {
            break;
        }
        pos += page;
        n += 1;
    }
    if n < 3 { None } else { found_ext(pos, Consistent, "logfile") }
}

/// Index de dossier NTFS : enregistrements INDX à la suite.
pub(super) fn i30(r: &mut Reader) -> Option<Found> {
    let size = r.le32(0x20)? as u64 + 0x18;
    if !size.is_power_of_two() || !(1024..=65_536).contains(&size) {
        return None;
    }
    let (mut pos, mut n, mut vcn) = (0u64, 0u64, None);
    while let Some(h) = r.get(pos, 0x28) {
        // Les blocs d'un même index se numérotent à la suite.
        let v = le64(h, 0x10);
        if !h.starts_with(b"INDX") || le32(h, 0x20) as u64 + 0x18 != size || vcn.is_some_and(|p| v <= p) || pos + size > r.limit() {
            break;
        }
        vcn = Some(v);
        pos += size;
        n += 1;
    }
    if n == 0 { None } else { found_ext(pos, Consistent, "i30") }
}

/// Journal des modifications : enregistrements datés, par pages de 4 Kio dont
/// la fin est vide.
pub(super) fn usnjrnl(r: &mut Reader) -> Option<Found> {
    let sound = |r: &mut Reader, at: u64| -> Option<u64> {
        let h = r.get(at, 60)?;
        let (len, name, off) = (le32(h, 0) as u64, le16(h, 56) as u64, le16(h, 58) as u64);
        (h[4..8] == [2, 0, 0, 0] && off == 60 && name >= 2 && name.is_multiple_of(2) && len == (60 + name).next_multiple_of(8) && filetime(le64(h, 32)) && at + len <= r.limit()).then_some(len)
    };
    let (mut pos, mut n) = (0u64, 0u64);
    loop {
        if let Some(len) = sound(r, pos) {
            pos += len;
            n += 1;
            continue;
        }
        // Fin de page : la suite est au début de la suivante.
        let next = (pos + 1).next_multiple_of(4096);
        let gap = (next - pos) as usize;
        if n > 0 && r.get(pos, gap).is_some_and(|b| b.iter().all(|&x| x == 0)) && sound(r, next).is_some() {
            pos = next;
            continue;
        }
        return if n < 2 { None } else { found_ext(pos, Consistent, "usnjrnl") };
    }
}

/// Cache d'images du Bureau à distance : tuiles « clé, largeur, hauteur, pixels ».
pub(super) fn rdp_cache(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (12u64, 0u32);
    while let Some(h) = r.get(pos, 12) {
        let (w, hgt) = (le16(h, 8) as u64, le16(h, 10) as u64);
        let len = 12 + 4 * w * hgt;
        if !(1..=64).contains(&w) || !(1..=64).contains(&hgt) || pos + len > r.limit() {
            break;
        }
        pos += len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

/// Journal OneDrive : en-tête de 256 octets, puis des blocs, ou un gzip.
pub(super) fn odl(r: &mut Reader) -> Option<Found> {
    if r.is(256, b"\x1F\x8B\x08") {
        let f = r.within(256, super::formats::gzip)?;
        return Some(Found { len: 256 + f.len, level: f.level, ext: None });
    }
    let ver = r.le32(8)?;
    let (mut pos, mut n) = (256u64, 0u32);
    while let Some(h) = r.get(pos, 32) {
        if h[..4] != [0xFF, 0xEE, 0xDD, 0xCC] && h[..4] != [0xCC, 0xDD, 0xEE, 0xFF] {
            break;
        }
        let (at, head) = if ver >= 3 { (24, 32) } else { (48, 56) };
        let len = r.le32(pos + at)? as u64;
        if len > 1 << 24 || pos + head + len > r.limit() {
            break;
        }
        pos += head + len;
        n += 1;
    }
    if n == 0 { super::estime::depuis(r, 256) } else { found(pos, Consistent) }
}

// ----------------------------------------------------------- Linux et Unix

/// Journal de systemd : tailles de l'en-tête et de la suite.
pub(super) fn journald(r: &mut Reader) -> Option<Found> {
    let (head, arena) = (r.le64(88)?, grand(r.le64(96)?));
    if !(208..=4096).contains(&head) || arena == 0 {
        return None;
    }
    let end = head.checked_add(arena)?;
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// utmp, wtmp, btmp : enregistrements de 384 octets, datés, aux champs
/// complétés de zéros.
pub(super) fn utmp(r: &mut Reader) -> Option<Found> {
    let text = |b: &[u8]| {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        b[..n].iter().all(|c| (0x20..0x7F).contains(c))
    };
    let (mut pos, mut n, mut good) = (0u64, 0u64, 0u64);
    while let Some(h) = r.get(pos, 384) {
        // Enregistrement vide : admis entre deux autres.
        if n > 0 && h.iter().all(|&b| b == 0) && pos - good < 16 * 384 {
            pos += 384;
            continue;
        }
        let (kind, date) = (le16(h, 0), le32(h, 340));
        let ok = (1..=9).contains(&kind) && h[2..4] == [0, 0] && text(&h[8..40]) && text(&h[44..76]) && text(&h[76..332]) && h[364..384].iter().all(|&b| b == 0) && (631_152_000..4_102_444_800).contains(&date) && le32(h, 344) < 1_000_000;
        if !ok {
            break;
        }
        pos += 384;
        good = pos;
        n += 1;
    }
    if n == 0 { None } else { found_ext(good, Consistent, "utmp") }
}

// ------------------------------------------------------------ macOS et iOS

/// .DS_Store : le bloc racine liste la position et la taille de tous les autres.
pub(super) fn ds_store(r: &mut Reader) -> Option<Found> {
    let h = r.get(4, 16)?.to_vec();
    let (root, size) = (be32(&h, 4) as u64, be32(&h, 8) as u64);
    if be32(&h, 12) as u64 != root || size == 0 {
        return None;
    }
    let n = r.be32(4 + root)? as u64;
    if !(1..=4096).contains(&n) {
        return None;
    }
    let mut end = 4 + root + size;
    for a in r.get(4 + root + 8, 4 * n as usize)?.chunks_exact(4) {
        let v = be32(a, 0);
        if v != 0 {
            end = end.max(4 + (v & !31) as u64 + (1u64 << (v & 31)));
        }
    }
    if end > r.limit() { None } else { found_ext(end, Consistent, "ds_store") }
}

/// Journal FSEvents décompressé : pages dont l'en-tête dit la taille.
pub(super) fn fsevents(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    while let Some(h) = r.get(pos, 12) {
        let len = le32(h, 8) as u64;
        if !matches!(h[0], b'1'..=b'3') || &h[1..4] != b"SLD" || !(12..=1 << 24).contains(&len) || pos + len > r.limit() {
            break;
        }
        pos += len;
    }
    found_ext(pos, Consistent, "fsevents")
}

/// Journal unifié (tracev3) : morceaux « type, sous-type, longueur », alignés
/// sur huit octets.
pub(super) fn tracev3(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n, mut end) = (0u64, 0u32, 0u64);
    while let Some(h) = r.get(pos, 16) {
        let (kind, len) = (le32(h, 0), le64(h, 8));
        if !matches!(kind, 0x1000 | 0x600B | 0x600D | 0x600E | 0x6001) || len == 0 || len > 1 << 26 || pos + 16 + len > r.limit() {
            break;
        }
        end = pos + 16 + len;
        pos = end.next_multiple_of(8);
        n += 1;
    }
    if n < 2 {
        return None;
    }
    // Zéros d'alignement du dernier morceau.
    let pad = r.get(end, (pos - end) as usize).is_some_and(|b| b.iter().all(|&x| x == 0));
    found(if pad { pos } else { end }, Consistent)
}

/// Chaînes du journal unifié (uuidtext) : entrées « position, taille », leurs
/// données à la suite, puis le chemin du programme.
pub(super) fn uuidtext(r: &mut Reader) -> Option<Found> {
    let n = r.le32(12)? as u64;
    if r.le32(4)? != 2 || n > 1 << 16 {
        return None;
    }
    let sum: u64 = r.vec(16, 8 * n)?.chunks_exact(8).map(|e| le32(e, 4) as u64).sum();
    let at = 16 + 8 * n + sum;
    let path = r.cstr(at, 4096)?;
    if path == 0 || r.byte(at)? != b'/' { None } else { found_ext(at + path + 1, Consistent, "uuidtext") }
}

/// Cache de chaînes partagé (dsc) : plages et bibliothèques, avec la position
/// de leurs chaînes.
pub(super) fn dsc(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 16)?.to_vec();
    let (major, ranges, uuids) = (le16(&h, 4), le32(&h, 8) as u64, le32(&h, 12) as u64);
    if !matches!(major, 1 | 2) || ranges == 0 || uuids == 0 || ranges > 1 << 20 || uuids > 1 << 20 {
        return None;
    }
    let (rsize, usize_) = if major == 1 { (16u64, 28u64) } else { (24, 32) };
    let mut end = 16 + ranges * rsize + uuids * usize_;
    for e in r.vec(16, ranges * rsize)?.chunks_exact(rsize as usize) {
        // Position des données, puis leur taille.
        end = end.max(le32(e, 8) as u64 + le32(e, 12) as u64);
    }
    for e in r.vec(16 + ranges * rsize, uuids * usize_)?.chunks_exact(usize_ as usize) {
        let at = le32(e, usize_ as usize - 4) as u64;
        end = end.max(at + r.cstr(at, 4096)? + 1);
    }
    if end > r.limit() { None } else { found_ext(end, Consistent, "dsc") }
}

/// Journal ASL : enregistrements chaînés, jusqu'au dernier que désigne l'en-tête.
pub(super) fn asl(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 80)?.to_vec();
    let first = be64(&h, 16);
    if be32(&h, 12) != 2 || first < 80 {
        return None;
    }
    // Position du dernier enregistrement ; décalée d'un octet depuis macOS 10.13.
    for last in [grand(be64(&h, 36)), grand(be64(&h, 37))].into_iter().filter(|&l| l >= first) {
        // Enregistrement : type sur deux octets, puis sa longueur sans ces six octets.
        let Some(len) = r.be32(last + 2).map(u64::from).filter(|&n| (114..1 << 24).contains(&n)) else { continue };
        if !r.is(last, &[0, 0]) || last + 6 + len > r.limit() {
            continue;
        }
        return found(last + 6 + len, Consistent);
    }
    None
}

/// Index Spotlight : blocs à la suite, dont l'en-tête dit la taille.
pub(super) fn spotlight(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64)?.to_vec();
    let (head, map, block) = (le32(&h, 36) as u64, le32(&h, 40) as u64, le32(&h, 44) as u64);
    if !(4096..=1 << 26).contains(&head) || block == 0 || block > 1 << 20 || !block.is_multiple_of(4096) {
        return super::estime::depuis(r, 512);
    }
    // Carte des blocs, puis blocs « 2pbd » dont la taille est écrite deux fois.
    let mut pos = head + map;
    let start = pos;
    while let Some(b) = r.get(pos, 12) {
        let len = le32(b, 4) as u64;
        if !b.starts_with(b"2pbd") || len == 0 || !len.is_multiple_of(4096) || pos + len > r.limit() {
            break;
        }
        pos += len;
    }
    if pos == start { super::estime::depuis(r, 512) } else { found_ext(pos, Consistent, "db") }
}

/// Flux Biome (SEGB) : version 1, position de la fin des données en tête ;
/// version 2, table des enregistrements en fin de fichier (fin estimée).
pub(super) fn segb(r: &mut Reader) -> Option<Found> {
    if r.is(0, b"SEGB") {
        return super::estime::depuis(r, 32);
    }
    let end = r.le32(0)? as u64;
    if end < 56 || end > r.limit() { None } else { found(end, Consistent) }
}

/// Inventaire des sauvegardes d'iOS jusqu'à la version 9 : enregistrements de
/// chaînes et de nombres, jusqu'à la rupture.
pub(super) fn mbdb(r: &mut Reader) -> Option<Found> {
    let text = |r: &mut Reader, pos: &mut u64| -> Option<bool> {
        let n = r.be16(*pos)?;
        *pos += 2;
        if n != 0xFFFF {
            *pos += n as u64;
        }
        Some(n == 0xFFFF || n < 4096)
    };
    let record = |r: &mut Reader, mut p: u64| -> Option<u64> {
        // Le domaine n'est jamais vide.
        if matches!(r.be16(p)?, 0 | 0xFFFF) {
            return None;
        }
        for _ in 0..5 {
            if !text(r, &mut p)? {
                return None;
            }
        }
        let mode = r.be16(p)?;
        if !matches!(mode >> 12, 0x4 | 0x8 | 0xA) {
            return None;
        }
        let props = r.byte(p + 39)?;
        p += 40;
        for _ in 0..2 * props as u32 {
            text(r, &mut p)?;
        }
        (p <= r.limit()).then_some(p)
    };
    let (mut pos, mut n) = (6u64, 0u32);
    while let Some(p) = record(r, pos) {
        pos = p;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

// ----------------------------------------------------------------- Android

/// Ressources et XML compilés d'Android : un bloc qui dit sa longueur, rempli
/// par des blocs qui disent la leur.
pub(super) fn chunked(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 8)?.to_vec();
    let end = le32(&h, 4) as u64;
    let mut pos = le16(&h, 2) as u64;
    if end > r.limit() || end < 32 {
        return None;
    }
    while pos < end {
        let len = r.le32(pos + 4)? as u64;
        if len < 8 || pos + len > end {
            return None;
        }
        pos += len;
    }
    found(end, Consistent)
}

/// XML binaire d'Android (ABX) : jetons, jusqu'à la fin du document.
pub(super) fn abx(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut depth, mut n) = (4u64, 0i32, 0u32);
    let interned = |r: &mut Reader, pos: &mut u64| -> Option<()> {
        let i = r.be16(*pos)?;
        *pos += 2;
        if i == 0xFFFF {
            *pos += 2 + r.be16(*pos)? as u64;
        }
        Some(())
    };
    loop {
        let t = r.byte(pos)?;
        pos += 1;
        n += 1;
        let (event, kind) = (t & 15, t >> 4);
        if event == 15 {
            interned(r, &mut pos)?;
        }
        match kind {
            1 | 12 | 13 => {}
            2 | 4 | 5 => pos += 2 + r.be16(pos)? as u64,
            3 => interned(r, &mut pos)?,
            6 | 7 | 10 => pos += 4,
            8 | 9 | 11 => pos += 8,
            _ => return None,
        }
        match event {
            0 | 4..=10 | 15 => {}
            1 => return if depth == 0 && n > 2 { found(pos, Consistent) } else { None },
            2 => depth += 1,
            3 => depth -= 1,
            _ => return None,
        }
    }
}

// ------------------------------------------------------------ pair à pair

/// Dictionnaire bencodé (torrents, reprises) : suivi valeur par valeur jusqu'à
/// ce qu'il se referme.
pub(super) fn bencode(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut depth, mut n) = (0u64, 0u32, 0u64);
    // Dans un dictionnaire, une clé (une chaîne) précède chaque valeur.
    loop {
        match r.byte(pos)? {
            b'd' | b'l' => {
                depth += 1;
                pos += 1;
                if depth > 100 {
                    return None;
                }
            }
            b'e' => {
                pos += 1;
                depth -= 1;
                if depth == 0 {
                    return if n >= 2 { found(pos, Consistent) } else { None };
                }
            }
            b'i' => {
                pos += 1;
                let start = pos;
                while r.byte(pos)? != b'e' {
                    if !matches!(r.byte(pos)?, b'0'..=b'9' | b'-') || pos - start > 20 {
                        return None;
                    }
                    pos += 1;
                }
                pos += 1;
                n += 1;
            }
            b'0'..=b'9' => {
                let (mut len, start) = (0u64, pos);
                while let c @ b'0'..=b'9' = r.byte(pos)? {
                    len = len * 10 + (c - b'0') as u64;
                    pos += 1;
                    if pos - start > 12 {
                        return None;
                    }
                }
                if r.byte(pos)? != b':' {
                    return None;
                }
                pos += 1 + len;
                n += 1;
            }
            _ => return None,
        }
        if depth == 0 || pos > r.limit() {
            return None;
        }
    }
}

/// Fichiers .met d'eMule et collections : relus par le lecteur du moteur, qui
/// dit où leur dernier enregistrement s'arrête.
pub(super) fn emule(r: &mut Reader) -> Option<Found> {
    let n = r.limit().min(64 << 20);
    let mut size = 1u64 << 16;
    // Une fenêtre de plus en plus grande : ces fichiers sont petits d'ordinaire.
    loop {
        let data = r.vec(0, size.min(n))?;
        match crate::p2p::emule::etendue(&data) {
            Ok(len) => {
                // known2 : aucune marque ; les empreintes sont des octets au
                // hasard, les zéros y sont rares.
                let hashes = data[0] != 0x02 || data[1..4] == [0; 3] || {
                    let h = &data[25..len.clamp(26, 4096)];
                    h.iter().filter(|&&b| b == 0).count() * 32 <= h.len()
                };
                return if hashes && super::textes::net(r, len as u64) { found(len as u64, Consistent) } else { None };
            }
            Err(short) if !short || size >= n => return None,
            Err(_) => {}
        }
        size *= 16;
    }
}

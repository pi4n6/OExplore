//! Valideurs des images que `formats` et `medias` ne couvrent pas : JPEG 2000,
//! JPEG XL, JPEG XR, BigTIFF, RAW de Fujifilm, Photoshop, icônes et curseurs,
//! OpenEXR, DDS, QOI, métafichiers Windows, Netpbm.
//!
//! La fin vient toujours de la structure : boîtes, tables de positions, ou
//! taille calculée d'après les dimensions. Aucun de ces formats ne porte de
//! somme de contrôle du contenu : « probable », au mieux.

use super::formats::{be16, be32, be64, found, found_ext, grand, Found};
use super::Reader;
use super::Reliability::Consistent;
use crate::catalog::{le16, le32, le64};

// ------------------------------------------------------------- JPEG 2000

/// Flux JPEG 2000 à `at` : en-tête principal, puis tuiles (SOT, dont la
/// longueur est écrite), jusqu'à EOC. Rend la fin.
fn codestream(r: &mut Reader, at: u64) -> Option<u64> {
    if !r.is(at, b"\xFF\x4F\xFF\x51") {
        return None;
    }
    let mut pos = at + 2;
    // Marqueurs de l'en-tête principal : tous ont une longueur.
    while !r.is(pos, b"\xFF\x90") {
        let h = r.get(pos, 4)?;
        let len = be16(h, 2) as u64;
        if h[0] != 0xFF || h[1] < 0x50 || len < 2 {
            return None;
        }
        pos += 2 + len;
    }
    // Tuiles.
    loop {
        if r.is(pos, b"\xFF\xD9") {
            return Some(pos + 2);
        }
        let h = r.get(pos, 12)?;
        if h[..4] != [0xFF, 0x90, 0, 10] {
            return None;
        }
        let len = be32(h, 6) as u64;
        if len == 0 {
            // Dernière tuile, « jusqu'à la fin » : EOC est le premier FF D9
            // (dans les données, FF n'est jamais suivi d'un octet au-delà de 8F).
            let mut p = pos + 12;
            loop {
                let c = r.chunk(p, 2);
                if c.len() < 2 {
                    return None;
                }
                if let Some(i) = c.windows(2).position(|w| w == b"\xFF\xD9") {
                    return Some(p + i as u64 + 2);
                }
                p += c.len() as u64 - 1;
            }
        }
        if len < 14 {
            return None;
        }
        pos += len;
    }
}

/// JPEG 2000 : flux nu, ou boîtes jusqu'au flux.
pub(super) fn jpeg2000(r: &mut Reader) -> Option<Found> {
    if r.is(0, b"\xFF\x4F") {
        return found_ext(codestream(r, 0)?, Consistent, "j2k");
    }
    let (mut pos, mut image) = (0u64, false);
    while let Some(h) = r.get(pos, 8) {
        let (size, kind) = (be32(h, 0) as u64, [h[4], h[5], h[6], h[7]]);
        if !matches!(&kind, b"jP  " | b"ftyp" | b"jp2h" | b"jp2i" | b"jp2c" | b"xml " | b"uuid" | b"uinf" | b"res " | b"rreq" | b"asoc" | b"jpch" | b"jplh" | b"free" | b"dtbl" | b"ftbl" | b"lbl " | b"nlst" | b"mhdr" | b"mdat" | b"comp" | b"copt" | b"inst" | b"cgrp" | b"page" | b"pcol" | b"cref" | b"bfil" | b"drep" | b"gtso" | b"chck") {
            break;
        }
        image |= &kind == b"jp2c";
        let (size, head) = if size == 1 { (grand(r.be64(pos + 8)?), 16) } else { (size, 8) };
        if size == 0 {
            // Boîte « jusqu'à la fin du fichier » : le flux dit la sienne.
            return if &kind == b"jp2c" { found_ext(codestream(r, pos + head)?, Consistent, "jp2") } else { None };
        }
        if size < head || pos.checked_add(size)? > r.limit() {
            return None;
        }
        pos += size;
    }
    if image { found_ext(pos, Consistent, "jp2") } else { None }
}

/// JPEG XL en boîtes. Le flux nu (deux octets de signature) n'est pas cherché.
pub(super) fn jpegxl(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut image) = (0u64, false);
    while let Some(h) = r.get(pos, 8) {
        let (size, kind) = (be32(h, 0) as u64, [h[4], h[5], h[6], h[7]]);
        if !matches!(&kind, b"JXL " | b"ftyp" | b"jxlc" | b"jxlp" | b"jxll" | b"jxli" | b"jbrd" | b"brob" | b"Exif" | b"xml " | b"jumb" | b"jhgm") {
            break;
        }
        let (size, head) = if size == 1 { (grand(r.be64(pos + 8)?), 16) } else { (size, 8) };
        if size == 0 {
            // Dernière boîte, sans longueur : la fin reste à estimer.
            return super::estime::depuis(r, pos + head);
        }
        if size < head || pos.checked_add(size)? > r.limit() {
            return None;
        }
        image |= matches!(&kind, b"jxlc" | b"jxlp");
        pos += size;
    }
    if image { found(pos, Consistent) } else { None }
}

// ----------------------------------------------------- JPEG XR, BigTIFF

/// JPEG XR : un répertoire à la TIFF ; l'image et son canal de transparence y
/// ont chacun leur position et leur longueur.
pub(super) fn jpegxr(r: &mut Reader) -> Option<Found> {
    let mut ifd = r.le32(4)? as u64;
    let (mut end, mut image) = (0u64, false);
    for _ in 0..16 {
        if ifd < 8 {
            break;
        }
        let n = r.le16(ifd)? as u64;
        if !(1..=256).contains(&n) {
            return None;
        }
        let ents = r.get(ifd + 2, n as usize * 12)?.to_vec();
        end = end.max(ifd + 2 + n * 12 + 4);
        let mut v = [0u64; 4];
        for e in ents.chunks_exact(12) {
            let (tag, kind, count, val) = (le16(e, 0), le16(e, 2), le32(e, 4) as u64, le32(e, 8) as u64);
            let unit = [0u64, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8].get(kind as usize).copied().filter(|&u| u > 0)?;
            if unit.checked_mul(count)? > 4 {
                end = end.max(val + unit * count);
            }
            if let Some(i) = [0xBCC0u16, 0xBCC1, 0xBCC2, 0xBCC3].iter().position(|&t| t == tag) {
                v[i] = if kind == 3 { val & 0xFFFF } else { val };
            }
        }
        for (off, len) in [(v[0], v[1]), (v[2], v[3])] {
            if len > 0 {
                end = end.max(off + len);
                image |= off == v[0] && r.is(off, b"WMPHOTO");
            }
        }
        ifd = r.le32(ifd + 2 + n * 12)? as u64;
    }
    if image && end <= r.limit() { found(end, Consistent) } else { None }
}

/// BigTIFF : mêmes répertoires que TIFF, positions et comptes sur 64 bits.
pub(super) fn bigtiff(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 16)?.to_vec();
    let be = h[0] == b'M';
    let r16 = |b: &[u8], o: usize| if be { be16(b, o) } else { le16(b, o) };
    let r32 = |b: &[u8], o: usize| if be { be32(b, o) } else { le32(b, o) };
    let r64 = |b: &[u8], o: usize| grand(if be { be64(b, o) } else { le64(b, o) });
    if r16(&h, 4) != 8 || r16(&h, 6) != 0 {
        return None;
    }
    let limit = r.limit();
    let (mut end, mut image, mut ifd, mut seen) = (16u64, false, r64(&h, 8), 0);
    while ifd != 0 {
        seen += 1;
        if ifd < 16 || ifd >= limit || seen > 4096 {
            return None;
        }
        let n = r64(r.get(ifd, 8)?, 0);
        if !(1..=4096).contains(&n) {
            return None;
        }
        let ents = r.get(ifd + 8, n as usize * 20)?.to_vec();
        end = end.max(ifd + 16 + n * 20);
        let (mut offs, mut lens) = (Vec::new(), Vec::new());
        for e in ents.chunks_exact(20) {
            let (tag, kind, count) = (r16(e, 0), r16(e, 2), r64(e, 4));
            let unit = [0u64, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 0, 0, 8, 8, 8].get(kind as usize).copied().filter(|&u| u > 0)?;
            let size = unit.checked_mul(count)?;
            let at = r64(e, 12);
            if size > 8 {
                if at.checked_add(size)? > limit {
                    return None;
                }
                end = end.max(at + size);
            }
            if matches!(tag, 273 | 279 | 324 | 325) && count <= 1 << 20 {
                let raw = if size > 8 { r.vec(at, size)? } else { e[12..20].to_vec() };
                let v: Vec<u64> = (0..count as usize).map(|i| match unit { 2 => r16(&raw, 2 * i) as u64, 4 => r32(&raw, 4 * i) as u64, _ => r64(&raw, 8 * i) }).collect();
                if matches!(tag, 273 | 324) { offs = v } else { lens = v }
            }
        }
        for (o, l) in offs.iter().zip(&lens) {
            let e = o.checked_add(*l)?;
            if e > limit {
                return None;
            }
            end = end.max(e);
            image |= *l > 0;
        }
        ifd = r64(r.get(ifd + 8 + n * 20, 8)?, 0);
    }
    if image { found(end, Consistent) } else { None }
}

/// Fujifilm RAF : positions et longueurs de l'aperçu JPEG, de l'en-tête et
/// des données du capteur, écrites dans l'en-tête.
pub(super) fn raf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 128)?.to_vec();
    let (jpeg, jlen) = (be32(&h, 84) as u64, be32(&h, 88) as u64);
    if !r.is(jpeg, b"\xFF\xD8\xFF") || jlen == 0 {
        return None;
    }
    // Deux capteurs (HDR) : un second jeu de positions suit le premier.
    let end = [84usize, 92, 100, 108, 116].iter().map(|&o| (be32(&h, o) as u64, be32(&h, o + 4) as u64)).take_while(|&(o, l)| o >= 128 && l > 0).map(|(o, l)| o + l).max()?;
    if end > r.limit() { None } else { found(end, Consistent) }
}

// ----------------------------------------------------------- Photoshop

/// Photoshop : trois sections de longueur écrite, puis l'image aplatie, brute
/// (taille calculée) ou en RLE (longueur de chaque ligne écrite avant elles).
pub(super) fn psd(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 26)?.to_vec();
    let big = be16(&h, 4) == 2;
    let (ch, rows, cols, depth) = (be16(&h, 12) as u64, be32(&h, 14) as u64, be32(&h, 18) as u64, be16(&h, 22) as u64);
    if h[6..12] != [0; 6] || !(1..=56).contains(&ch) || !(1..=300_000).contains(&rows) || !(1..=300_000).contains(&cols) || !matches!(depth, 1 | 8 | 16 | 32) || be16(&h, 24) > 9 {
        return None;
    }
    let mut pos = 26u64;
    for wide in [false, false, big] {
        let len = if wide { grand(r.be64(pos)?) } else { r.be32(pos)? as u64 };
        pos = pos.checked_add(if wide { 8 } else { 4 })?.checked_add(len)?;
        if pos > r.limit() {
            return None;
        }
    }
    let comp = r.be16(pos)?;
    pos += 2;
    let raw = (cols * depth).div_ceil(8) * rows * ch;
    let end = match comp {
        0 => pos + raw,
        1 => {
            let unit = if big { 4 } else { 2 };
            let table = r.vec(pos, rows * ch * unit)?;
            let sum: u64 = if big { table.chunks_exact(4).map(|c| be32(c, 0) as u64).sum() } else { table.chunks_exact(2).map(|c| be16(c, 0) as u64).sum() };
            pos + table.len() as u64 + sum
        }
        // ZIP, avec ou sans prédiction : le flux zlib dit sa fin.
        2 | 3 => pos + super::archives::zlib(r, pos, raw)?,
        _ => return None,
    };
    if end > r.limit() { None } else { found_ext(end, Consistent, if big { "psb" } else { "psd" }) }
}

// ------------------------------------------------- icônes et curseurs

/// Icône ou curseur Windows : répertoire d'images, chacune une DIB ou un PNG,
/// les unes derrière les autres.
pub(super) fn icone(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 6)?.to_vec();
    let n = le16(&h, 4) as u64;
    if !(1..=256).contains(&n) {
        return None;
    }
    let dir = r.get(6, n as usize * 16)?.to_vec();
    let mut end = 6 + 16 * n;
    for e in dir.chunks_exact(16) {
        let (len, off) = (le32(e, 8) as u64, le32(e, 12) as u64);
        if e[3] != 0 || len < 40 || off < 6 + 16 * n || off + len > r.limit() || len > 16 << 20 {
            return None;
        }
        let i = r.get(off, 16)?;
        let png = i.starts_with(b"\x89PNG\r\n\x1a\n");
        let dib = le32(i, 0) == 40 && le16(i, 12) == 1 && matches!(le16(i, 14), 1 | 4 | 8 | 16 | 24 | 32);
        if !png && !dib {
            return None;
        }
        end = end.max(off + len);
    }
    found(end, Consistent)
}

/// Icônes Apple : taille écrite, et blocs « type, taille » qui la remplissent.
pub(super) fn icns(r: &mut Reader) -> Option<Found> {
    let end = r.be32(4)? as u64;
    if end < 16 || end > r.limit() {
        return None;
    }
    let mut pos = 8u64;
    while pos < end {
        let h = r.get(pos, 8)?;
        let len = be32(h, 4) as u64;
        if !h[..4].iter().all(|c| (0x20..0x7F).contains(c) || *c == 0) || len < 8 || pos + len > end {
            return None;
        }
        pos += len;
    }
    found(end, Consistent)
}

/// Curseur X11 : table des blocs (images, commentaires), chacun à sa position.
pub(super) fn xcursor(r: &mut Reader) -> Option<Found> {
    let (head, n) = (r.le32(4)? as u64, r.le32(12)? as u64);
    if head != 16 || !(1..=1024).contains(&n) {
        return None;
    }
    let toc = r.get(16, n as usize * 12)?.to_vec();
    let mut end = 16 + n * 12;
    for e in toc.chunks_exact(12) {
        let (kind, at) = (le32(e, 0), le32(e, 8) as u64);
        let b = r.get(at, 24)?;
        if le32(b, 4) != kind {
            return None;
        }
        let len = match kind {
            0xFFFD_0002 if le32(b, 0) == 36 && le32(b, 16) <= 0x7FFF && le32(b, 20) <= 0x7FFF => 36 + 4 * le32(b, 16) as u64 * le32(b, 20) as u64,
            0xFFFE_0001 => 20 + le32(b, 16) as u64,
            _ => return None,
        };
        end = end.max(at + len);
    }
    if end > r.limit() { None } else { found_ext(end, Consistent, "xcur") }
}

// ------------------------------------------- OpenEXR, DDS, QOI, Netpbm

/// OpenEXR en une seule partie : la table des positions suit l'en-tête ; elle
/// s'arrête au premier bloc qu'elle désigne, et chaque bloc dit sa taille.
pub(super) fn openexr(r: &mut Reader) -> Option<Found> {
    let flags = r.le32(4)?;
    if flags & 0xFF != 2 {
        return None;
    }
    if flags & 0x1800 != 0 {
        // Plusieurs parties, ou données profondes : autre table.
        return super::estime::depuis(r, 8);
    }
    let mut pos = 8u64;
    for _ in 0..4096 {
        // Attribut : nom, type, taille, valeur. Un nom vide clôt l'en-tête.
        let name = r.cstr(pos, 256)?;
        if name == 0 {
            let table = pos + 1;
            let first = grand(r.le64(table)?);
            let n = first.checked_sub(table)? / 8;
            if n == 0 || n > 1 << 20 || table + n * 8 != first {
                return None;
            }
            let offs = r.vec(table, n * 8)?;
            let tiled = flags & 0x200 != 0;
            let mut end = 0u64;
            for o in offs.chunks_exact(8).map(|c| grand(le64(c, 0))) {
                let head = if tiled { 20 } else { 8 };
                let size = r.le32(o.checked_add(head - 4)?)? as u64;
                end = end.max(o + head + size);
            }
            return if end > r.limit() { None } else { found(end, Consistent) };
        }
        let kind = r.cstr(pos + name + 1, 256)?;
        let size = r.le32(pos + name + 1 + kind + 1)? as u64;
        pos += name + 1 + kind + 1 + 4 + size;
    }
    None
}

/// DDS : taille calculée d'après le format des pixels, les dimensions, les
/// niveaux de réduction, les faces et les tranches.
pub(super) fn dds(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 148.min(r.limit()) as usize)?.to_vec();
    let (hgt, w, depth, mips) = (le32(&h, 12) as u64, le32(&h, 16) as u64, (le32(&h, 24) as u64).max(1), (le32(&h, 28) as u64).max(1));
    if le32(&h, 76) != 32 || !(1..=65_536).contains(&hgt) || !(1..=65_536).contains(&w) || mips > 17 || depth > 4096 {
        return None;
    }
    let (pf, four, bits, caps2) = (le32(&h, 80), [h[84], h[85], h[86], h[87]], le32(&h, 88) as u64, le32(&h, 112));
    // Octets par bloc de 4 × 4, ou bits par pixel.
    let (mut block, mut bpp, mut head, mut layers) = (0u64, 0u64, 128u64, 1u64);
    if pf & 4 != 0 {
        match &four {
            b"DXT1" | b"ATI1" | b"BC4U" | b"BC4S" => block = 8,
            b"DXT2" | b"DXT3" | b"DXT4" | b"DXT5" | b"ATI2" | b"BC5U" | b"BC5S" => block = 16,
            b"DX10" if h.len() == 148 => {
                head = 148;
                layers = (le32(&h, 140) as u64).max(1);
                match le32(&h, 128) {
                    70..=72 | 79..=81 => block = 8,
                    73..=78 | 82..=84 | 94..=99 => block = 16,
                    1..=4 => bpp = 128,
                    5..=8 => bpp = 96,
                    9..=22 => bpp = 64,
                    23..=47 | 87..=93 => bpp = 32,
                    48..=59 | 85 | 86 => bpp = 16,
                    60..=65 => bpp = 8,
                    _ => return super::estime::depuis(r, 148),
                }
            }
            _ => return super::estime::depuis(r, 128),
        }
    } else {
        bpp = bits;
        if !matches!(bpp, 8 | 16 | 24 | 32) {
            return None;
        }
    }
    let faces = if caps2 & 0x200 != 0 { (caps2 >> 10 & 0x3F).count_ones().max(1) as u64 } else { 1 };
    let volume = caps2 & 0x20_0000 != 0;
    let mut total = 0u64;
    for m in 0..mips {
        let (w, hgt, d) = ((w >> m).max(1), (hgt >> m).max(1), if volume { (depth >> m).max(1) } else { 1 });
        total += d * if block > 0 { w.div_ceil(4) * hgt.div_ceil(4) * block } else { (w * bpp).div_ceil(8) * hgt };
    }
    let end = head + total * faces * layers;
    if end > r.limit() { None } else { found(end, Consistent) }
}

/// QOI : le flux est suivi pixel par pixel, jusqu'à la marque de fin.
pub(super) fn qoi(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 14)?.to_vec();
    let want = be32(&h, 4) as u64 * be32(&h, 8) as u64;
    if want == 0 || want > 400_000_000 || !matches!(h[12], 3 | 4) || h[13] > 1 {
        return None;
    }
    let (mut pos, mut n) = (14u64, 0u64);
    while n < want {
        let b = r.byte(pos)?;
        let (len, run) = match b {
            0xFE => (4, 1),
            0xFF => (5, 1),
            0xC0.. => (1, (b & 0x3F) as u64 + 1),
            0x80.. => (2, 1),
            _ => (1, 1),
        };
        pos += len;
        n += run;
    }
    if n == want && r.is(pos, b"\0\0\0\0\0\0\0\x01") { found(pos + 8, Consistent) } else { None }
}

/// Netpbm : en-tête en texte, puis des pixels bruts (taille calculée) ou
/// écrits en nombres (comptés).
pub(super) fn netpbm(r: &mut Reader) -> Option<Found> {
    let kind = r.byte(1)?;
    let ext = [b"pbm", b"pgm", b"ppm", b"pbm", b"pgm", b"ppm", b"pam"].get((kind as usize).checked_sub(b'1' as usize)?).map(|e| std::str::from_utf8(*e).unwrap_or("pnm"))?;
    let mut pos = 2u64;
    if kind == b'7' {
        // PAM : « WIDTH n », … jusqu'à « ENDHDR ».
        let h = r.get(0, 1024.min(r.limit()) as usize)?;
        let stop = h.windows(7).position(|w| w == b"ENDHDR\n")? + 7;
        let text = std::str::from_utf8(&h[..stop]).ok()?;
        let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.trim().parse::<u64>().ok());
        let (w, hgt, d, max) = (field("WIDTH ")?, field("HEIGHT ")?, field("DEPTH ")?, field("MAXVAL ")?);
        let len = w.checked_mul(hgt)?.checked_mul(d)?.checked_mul(if max > 255 { 2 } else { 1 })?;
        let end = stop as u64 + len;
        return if len == 0 || end > r.limit() { None } else { found_ext(end, Consistent, ext) };
    }
    // Entier suivant, commentaires sautés.
    let number = |r: &mut Reader, pos: &mut u64| -> Option<u64> {
        loop {
            match r.byte(*pos)? {
                b'#' => while r.byte(*pos)? != b'\n' { *pos += 1 },
                c if c.is_ascii_whitespace() => *pos += 1,
                c if c.is_ascii_digit() => break,
                _ => return None,
            }
        }
        let (mut v, start) = (0u64, *pos);
        while let Some(c) = r.byte(*pos).filter(u8::is_ascii_digit) {
            v = v * 10 + (c - b'0') as u64;
            *pos += 1;
            if *pos - start > 9 {
                return None;
            }
        }
        Some(v)
    };
    let (w, hgt) = (number(r, &mut pos)?, number(r, &mut pos)?);
    let max = if matches!(kind, b'1' | b'4') { 1 } else { number(r, &mut pos)? };
    if !(1..=200_000).contains(&w) || !(1..=200_000).contains(&hgt) || !(1..=65_535).contains(&max) {
        return None;
    }
    let ch = if matches!(kind, b'3' | b'6') { 3 } else { 1 };
    if kind <= b'3' {
        // En nombres : autant que de composantes. Un PBM peut coller ses 0 et 1.
        for _ in 0..w * hgt * ch {
            if kind == b'1' {
                while r.byte(pos)?.is_ascii_whitespace() {
                    pos += 1;
                }
                if !matches!(r.byte(pos)?, b'0' | b'1') {
                    return None;
                }
                pos += 1;
            } else if number(r, &mut pos)? > max {
                return None;
            }
        }
        while r.byte(pos).is_some_and(|c| c == b' ' || c == b'\r' || c == b'\n') {
            pos += 1;
        }
        return found_ext(pos, Consistent, ext);
    }
    if !r.byte(pos)?.is_ascii_whitespace() {
        return None;
    }
    let row = if kind == b'4' { w.div_ceil(8) } else { w * ch * if max > 255 { 2 } else { 1 } };
    let end = pos + 1 + row * hgt;
    if end > r.limit() { None } else { found_ext(end, Consistent, ext) }
}

// ------------------------------------------------ métafichiers Windows

/// WMF précédé de son en-tête « Placeable » (contrôlé par un XOR) : taille en
/// mots de 16 bits, et enregistrements jusqu'au dernier.
pub(super) fn wmf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 40)?.to_vec();
    if (0..10).fold(0u16, |a, i| a ^ le16(&h, 2 * i)) != le16(&h, 20) || !matches!(le16(&h, 22), 1 | 2) || le16(&h, 24) != 9 {
        return None;
    }
    let end = 22 + 2 * le32(&h, 28) as u64;
    let mut pos = 40u64;
    loop {
        let b = r.get(pos, 6)?;
        let (len, func) = (le32(b, 0) as u64 * 2, le16(b, 4));
        if len < 6 || pos + len > r.limit() {
            return None;
        }
        pos += len;
        if func == 0 {
            // La taille écrite est parfois fausse d'un mot : les enregistrements font foi.
            return if pos.abs_diff(end) <= 2 || end == 22 { found(pos, Consistent) } else { None };
        }
    }
}

/// EMF : enregistrements « type, taille » jusqu'à EMR_EOF, à la taille écrite.
pub(super) fn emf(r: &mut Reader) -> Option<Found> {
    // Le nombre d'enregistrements n'est pas toujours juste : seule la taille compte.
    let end = r.le32(48)? as u64;
    let mut pos = 0u64;
    while pos < end {
        let h = r.get(pos, 8)?;
        let (kind, len) = (le32(h, 0), le32(h, 4) as u64);
        if !(1..=122).contains(&kind) || len < 8 || !len.is_multiple_of(4) || pos + len > r.limit() {
            return None;
        }
        pos += len;
        if kind == 14 {
            return if pos == end { found(end, Consistent) } else { None };
        }
    }
    None
}

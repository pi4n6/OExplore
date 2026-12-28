//! Valideurs des images de disque, des volumes et des vidages de mémoire.
//!
//! La taille vient de la structure : super-bloc d'un système de fichiers,
//! table des blocs d'un disque virtuel, sections d'une image de preuve. Un
//! super-bloc de secours a la même signature que le premier : chaque valideur
//! vérifie que ce que le super-bloc désigne se trouve bien à sa place.

use super::formats::{be16, be32, be64, found, found_ext, grand, Found};
use super::Reader;
use super::Reliability::{Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};

/// « Probable », si la fin tient dans la zone.
fn whole(r: &Reader, end: u64) -> Option<Found> {
    if end == 0 || end > r.limit() { None } else { found(end, Consistent) }
}

fn adler(b: &[u8]) -> u32 {
    let (x, y) = b.iter().fold((1u32, 0u32), |(x, y), &c| {
        let x = (x + c as u32) % 65_521;
        (x, (y + x) % 65_521)
    });
    y << 16 | x
}

// -------------------------------------------------------- images de preuve

/// EnCase (E01, L01) : sections chaînées, chacune contrôlée par un Adler-32,
/// jusqu'à « done » (dernier segment) ou « next » (il y en a un autre).
/// Version 2 (Ex01, Lx01) : les sections se suivent à l'envers ; fin estimée.
pub(super) fn ewf(r: &mut Reader) -> Option<Found> {
    let logical = r.byte(0)? == b'L';
    if r.byte(3)? == b'2' {
        return super::estime::depuis(r, 32).map(|f| Found { ext: Some(if logical { "lx01" } else { "ex01" }), ..f });
    }
    let ext = if logical { "l01" } else { "e01" };
    let mut pos = 13u64;
    let mut n = 0u32;
    while let Some(s) = r.get(pos, 76).map(<[u8]>::to_vec) {
        let (next, size) = (le64(&s, 16), grand(le64(&s, 24)));
        if adler(&s[..72]) != le32(&s, 72) {
            break;
        }
        n += 1;
        if s.starts_with(b"done\0") || s.starts_with(b"next\0") {
            return found_ext(pos + size.max(76), Consistent, ext);
        }
        if next <= pos || next > r.limit() {
            break;
        }
        pos = next;
    }
    if n < 2 { None } else { found_ext(pos, Partial, ext) }
}

/// AFF : segments « AFF », nom, données, « ATT » et longueur totale.
pub(super) fn aff(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut n) = (8u64, 0u32);
    while let Some(h) = r.get(pos, 16) {
        if !h.starts_with(b"AFF\0") {
            break;
        }
        let len = 16 + be32(h, 4) as u64 + be32(h, 8) as u64 + 8;
        if !r.is(pos + len - 8, b"ATT\0") || r.be32(pos + len - 4) != Some(len as u32) {
            break;
        }
        pos += len;
        n += 1;
    }
    if n == 0 { None } else { found(pos, Consistent) }
}

// --------------------------------------------------------- disques virtuels

/// VHD dynamique ou de différence : copie du pied en tête, table des blocs, et
/// le pied lui-même après le dernier bloc.
pub(super) fn vhd(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    if !matches!(be32(&h, 60), 3 | 4) {
        return None;
    }
    let at = grand(be64(&h, 16));
    let d = r.get(at, 1024)?.to_vec();
    if !d.starts_with(b"cxsparse") {
        return None;
    }
    let (table, n, block) = (grand(be64(&d, 16)), be32(&d, 28) as u64, be32(&d, 32) as u64);
    if !block.is_power_of_two() || n > 1 << 28 {
        return None;
    }
    let bitmap = (block / 512).div_ceil(8).next_multiple_of(512);
    let mut end = (at + 1024).max((table + 4 * n).next_multiple_of(512));
    for i in 0..n {
        let s = r.be32(table + 4 * i)?;
        if s != u32::MAX {
            end = end.max(s as u64 * 512 + bitmap + block);
        }
    }
    // Localisateurs du parent, pour un disque de différence.
    for l in d[576..768].chunks_exact(24) {
        if be32(l, 0) != 0 {
            end = end.max(grand(be64(l, 16)) + be32(l, 8) as u64);
        }
    }
    if r.is(end, b"conectix") { found_ext(end + 512, Consistent, "vhd") } else { whole(r, end).map(|f| Found { level: Partial, ext: Some("vhd"), ..f }) }
}

/// VHDX : régions (métadonnées, table des blocs), journal, et le dernier bloc
/// que la table désigne.
pub(super) fn vhdx(r: &mut Reader) -> Option<Found> {
    const MIO: u64 = 1 << 20;
    let t = [192u64 << 10, 256 << 10].into_iter().find(|&t| r.is(t, b"regi"))?;
    let n = r.le32(t + 8)? as usize;
    let regions = r.get(t + 16, n.min(2047) * 32)?.to_vec();
    let (mut end, mut bat, mut meta) = (MIO, (0u64, 0u64), 0u64);
    for e in regions.chunks_exact(32) {
        let (off, len) = (grand(le64(e, 16)), le32(e, 24) as u64);
        end = end.max(off.checked_add(len)?);
        if e.starts_with(b"\x66\x77\xC2\x2D") {
            bat = (off, len);
        } else if e.starts_with(b"\x06\xA2\x7C\x8B") {
            meta = off;
        }
    }
    for h in [64u64 << 10, 128 << 10] {
        if r.is(h, b"head") {
            end = end.max(r.le64(h + 72)?.checked_add(r.le32(h + 68)? as u64)?);
        }
    }
    if !r.is(meta, b"metadata") || bat.1 == 0 {
        return None;
    }
    let mut block = 0u64;
    for i in 0..r.le16(meta + 10)? as u64 {
        // Paramètres du fichier : taille des blocs.
        if r.is(meta + 32 + 32 * i, b"\x37\x67\xA1\xCA") {
            let off = r.le32(meta + 32 + 32 * i + 16)? as u64;
            block = r.le32(meta + off)? as u64;
        }
    }
    if !block.is_power_of_two() || block < MIO {
        return None;
    }
    for i in 0..bat.1 / 8 {
        let e = r.le64(bat.0 + 8 * i)?;
        let at = (e >> 20).min(1 << 28) * MIO;
        if at > 0 {
            // Présent (6, 7) : un bloc de données ; bloc de cartes de secteurs : 1 Mio au moins.
            end = end.max(at + if e & 6 == 6 { MIO } else { 0 });
            if e & 7 == 6 && r.limit() >= at + block && !sector_bitmap(i, block, r, meta) {
                end = end.max(at + block);
            }
        }
    }
    whole(r, end)
}

/// Une entrée de table sur « ratio + 1 » décrit une carte de secteurs, pas des données.
fn sector_bitmap(i: u64, block: u64, r: &mut Reader, meta: u64) -> bool {
    let mut sector = 512u64;
    for k in 0..r.le16(meta + 10).unwrap_or(0) as u64 {
        if r.is(meta + 32 + 32 * k, b"\x1D\xBF\x41\x81") {
            let off = r.le32(meta + 32 + 32 * k + 16).unwrap_or(0) as u64;
            sector = r.le32(meta + off).unwrap_or(512) as u64;
        }
    }
    let ratio = (1u64 << 23) * sector / block;
    i % (ratio + 1) == ratio
}

/// VMDK : disque clairsemé (tables de grains), flux compressé (marqueurs
/// jusqu'à la fin de flux), ancien format COWD, ou descripteur en texte.
pub(super) fn vmdk(r: &mut Reader) -> Option<Found> {
    if r.is(0, b"#") {
        return super::textes::tout(r).map(|f| Found { ext: Some("vmdk"), ..f });
    }
    let h = r.get(0, 512)?.to_vec();
    if h.starts_with(b"COWD") {
        let free = le32(&h, 28) as u64;
        return if le32(&h, 4) != 1 || free < 4 { None } else { whole(r, free * 512) };
    }
    let (flags, grain) = (le32(&h, 8), le64(&h, 20));
    let (desc, desc_len, per_table) = (grand(le64(&h, 28)), grand(le64(&h, 36)), le32(&h, 44) as u64);
    let (dir, overhead) = (grand(le64(&h, 56)), grand(le64(&h, 64)));
    if !(1..=3).contains(&le32(&h, 4)) || !grain.is_power_of_two() || grain > 1 << 20 || !(1..=4096).contains(&per_table) {
        return None;
    }
    if flags & 0x2_0000 != 0 {
        // Flux : grains compressés et marqueurs, à la suite.
        let mut pos = overhead * 512;
        loop {
            let m = r.get(pos, 512)?.to_vec();
            let (value, size) = (le64(&m, 0), le32(&m, 8) as u64);
            pos += if size > 0 {
                (12 + size).next_multiple_of(512)
            } else {
                match le32(&m, 12) {
                    0 => return whole(r, pos + 512),
                    1..=3 => 512 + value.min(1 << 24) * 512,
                    _ => return None,
                }
            };
        }
    }
    let sectors = le64(&h, 12);
    let mut end = overhead.max(desc + desc_len) * 512;
    let tables = sectors.div_ceil(grain * per_table).min(1 << 24);
    for i in 0..tables {
        let t = r.le32(dir * 512 + 4 * i)? as u64;
        if t == 0 {
            continue;
        }
        end = end.max((t * 512 + 4 * per_table).next_multiple_of(512));
        for k in 0..per_table {
            let g = r.le32(t * 512 + 4 * k)? as u64;
            if g > 1 {
                end = end.max((g + grain) * 512);
            }
        }
    }
    whole(r, end)
}

/// QCOW2 : le dernier cluster que comptent les blocs de références. QCOW 1
/// n'en a pas : fin estimée.
pub(super) fn qcow(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 104)?.to_vec();
    let (ver, bits) = (be32(&h, 4), be32(&h, 20));
    if ver == 1 {
        return super::estime::depuis(r, 48).map(|f| Found { ext: Some("qcow"), ..f });
    }
    if !(2..=3).contains(&ver) || !(9..=21).contains(&bits) {
        return None;
    }
    let cluster = 1u64 << bits;
    let (table, n) = (grand(be64(&h, 48)), be32(&h, 56) as u64 * cluster / 8);
    let width = if ver == 3 { 1u64 << be32(&h, 96).min(6) } else { 16 };
    if n > 1 << 24 {
        return None;
    }
    let mut last = 0u64;
    let per = cluster * 8 / width;
    for i in 0..n {
        let b = r.be64(table + 8 * i)?;
        if b == 0 {
            continue;
        }
        let block = r.vec(b, cluster)?;
        if let Some(k) = block.iter().rposition(|&x| x != 0) {
            last = i * per + (k as u64 * 8 / width).min(per - 1);
        }
    }
    let mut end = (last + 1) * cluster;
    // Clusters compressés : le dernier s'arrête avec ses données, au secteur près.
    let (l1, l1_size) = (grand(be64(&h, 40)), be32(&h, 36) as u64);
    let shift = 62 - (bits - 8);
    let (mut packed, mut plain) = (0u64, false);
    for i in 0..l1_size.min(1 << 20) {
        let t = r.be64(l1 + 8 * i)? & 0x00FF_FFFF_FFFF_FE00;
        if t == 0 {
            continue;
        }
        plain |= t / cluster == last;
        for k in 0..cluster / 8 {
            let e = r.be64(t + 8 * k)?;
            if e >> 62 & 1 != 0 {
                let at = e & ((1 << shift) - 1);
                let sectors = (e >> shift & ((1 << (bits - 8)) - 1)) + 1;
                packed = packed.max((at & !511) + sectors * 512);
            } else {
                plain |= e & 0x00FF_FFFF_FFFF_FE00 != 0 && (e & 0x00FF_FFFF_FFFF_FE00) / cluster == last;
            }
        }
    }
    if !plain && packed > last * cluster {
        end = end.min(packed);
    }
    // Le dernier cluster n'est pas toujours écrit jusqu'au bout.
    if last == 0 || end > r.limit() + cluster { None } else { found_ext(end.min(r.limit()), Consistent, "qcow2") }
}

pub(super) fn vdi(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 0x188)?.to_vec();
    let (data, block, extra, n) = (le32(&h, 0x158) as u64, le32(&h, 0x178) as u64, le32(&h, 0x17C) as u64, le32(&h, 0x184) as u64);
    if data < 512 || !block.is_power_of_two() { None } else { whole(r, data + n * (block + extra)) }
}

pub(super) fn parallels(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64)?.to_vec();
    let (block, n) = (le32(&h, 28) as u64, le32(&h, 32) as u64);
    if block == 0 || block > 1 << 16 || n > 1 << 26 {
        return None;
    }
    // Ancien format : positions en secteurs ; étendu : en blocs.
    let unit = if h.starts_with(b"WithoutFreeSpace") { 1 } else { block };
    let mut end = (64 + 4 * n).next_multiple_of(512).max(le32(&h, 48) as u64 * 512);
    for i in 0..n {
        let e = r.le32(64 + 4 * i)? as u64;
        if e > 0 {
            end = end.max((e * unit + block) * 512);
        }
    }
    whole(r, end)
}

/// Image clairsemée d'Apple : la table dit quelle bande occupe chaque place.
pub(super) fn sparseimage(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 4096)?.to_vec();
    let band = be32(&h, 8) as u64 * 512;
    if band == 0 || band > 1 << 30 {
        return None;
    }
    let n = h[64..].chunks_exact(4).take_while(|c| be32(c, 0) != 0).count() as u64;
    if n == 1008 {
        // La table continue plus loin dans le fichier.
        return super::estime::depuis(r, 4096 + n * band);
    }
    whole(r, 4096 + n * band)
}

/// Image chiffrée d'Apple, version 2 : taille et position des données.
pub(super) fn encrcdsa(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 76)?.to_vec();
    let (block, size, at) = (be32(&h, 52) as u64, be64(&h, 56), be64(&h, 64));
    if be32(&h, 8) != 2 || !block.is_power_of_two() || size == 0 {
        return None;
    }
    whole(r, at.checked_add(size.checked_next_multiple_of(block)?)?).map(|f| Found { ext: Some("dmg"), ..f })
}

// ----------------------------------------------- pieds : début du fichier

/// Début d'une image disque Apple dont le pied « koly » est à `at` : le pied
/// donne la place de ce qui le précède.
pub(super) fn koly(foot: &[u8], at: u64) -> Option<u64> {
    if be32(foot, 4) != 4 || be32(foot, 8) != 512 {
        return None;
    }
    let end = |o: usize| be64(foot, o).checked_add(be64(foot, o + 8));
    // Données, ressources, table XML, signature de code.
    let before = [24usize, 40, 216, 296].into_iter().map(end).collect::<Option<Vec<_>>>()?.into_iter().max()?;
    if before == 0 { None } else { at.checked_sub(before) }
}

/// Début d'un VHD de taille fixe dont le pied est à `at`.
pub(super) fn vhd_fixe(foot: &[u8], at: u64) -> Option<u64> {
    let sum = foot[..512].iter().enumerate().filter(|(i, _)| !(64..68).contains(i)).fold(0u32, |a, (_, &b)| a + b as u32);
    if be32(foot, 60) != 2 || !sum != be32(foot, 64) { None } else { at.checked_sub(be64(foot, 48)).filter(|_| be64(foot, 48) > 0) }
}

// ----------------------------------------------------- tables de partitions

pub(super) fn gpt(r: &mut Reader) -> Option<Found> {
    let h = r.get(512, 92)?.to_vec();
    let mut c = super::inflate::Crc32::new();
    c.update(&h[..16]);
    c.update(&[0; 4]);
    c.update(&h[20..]);
    if le64(&h, 24) != 1 || le32(&h, 12) != 92 || c.finish() != le32(&h, 16) {
        return None;
    }
    let backup = le64(&h, 32);
    let end = (backup.checked_add(1)?).checked_mul(512)?;
    if backup > 34 && r.is(backup * 512, b"EFI PART") { whole(r, end) } else { None }
}

pub(super) fn apm(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 8)?;
    let (block, n) = (be16(h, 2) as u64, be32(h, 4) as u64);
    if !matches!(block, 512 | 1024 | 2048 | 4096) { None } else { whole(r, n * block) }
}

/// Table de partitions seule : la fin de la dernière partition.
pub(super) fn mbr(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let (mut end, mut first) = (0u64, u64::MAX);
    for e in h[446..510].chunks_exact(16).filter(|e| e[4] != 0) {
        let (start, len) = (le32(e, 8) as u64, le32(e, 12) as u64);
        end = end.max((start + len) * 512);
        first = first.min(start * 512);
    }
    // Une partition vierge est admise si les autres repères tiennent : début
    // aligné comme le font les outils, aucun chevauchement.
    let mut parts: Vec<(u64, u64)> = h[446..510].chunks_exact(16).filter(|e| e[4] != 0).map(|e| (le32(e, 8) as u64, le32(e, 12) as u64)).collect();
    parts.sort_unstable();
    let sound = parts.iter().all(|p| p.0.is_multiple_of(2048) || p.0.is_multiple_of(63)) && parts.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0);
    let blank = r.get(first, 2048).is_none_or(|b| b.iter().all(|&x| x == 0));
    if blank && !sound { None } else { whole(r, end) }
}

/// Volume physique LVM : l'étiquette dit la taille du support.
pub(super) fn lvm(r: &mut Reader) -> Option<Found> {
    let at = 512 + r.le32(512 + 20)? as u64;
    let end = r.le64(at + 32)?;
    if r.le64(520)? != 1 { None } else { whole(r, end) }
}

/// Membre d'un RAID logiciel, super-bloc 1.1 (en tête) ou 1.2 (à 4 Kio).
pub(super) fn md(r: &mut Reader) -> Option<Found> {
    let at = if r.is(0, b"\xFC\x4E\x2B\xA9") { 0 } else { 4096 };
    let h = r.get(at, 256)?.to_vec();
    if le32(&h, 4) != 1 || le64(&h, 0x90) != at / 512 {
        return None;
    }
    whole(r, le64(&h, 0x80).checked_add(le64(&h, 0x88))?.checked_mul(512)?)
}

// --------------------------------------------------------------- volumes

pub(super) fn ntfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let bps = le16(&h, 11) as u64;
    let spc = if h[13] > 0x80 { 1u64 << (256 - h[13] as u32).min(31) } else { h[13] as u64 };
    let sectors = le64(&h, 40);
    let mft = le64(&h, 48).checked_mul(spc * bps)?;
    if sectors == 0 || !r.is(mft, b"FILE") {
        return None;
    }
    // Le secteur d'amorce de secours suit le dernier secteur compté.
    whole(r, sectors.checked_add(1)?.checked_mul(bps)?)
}

pub(super) fn exfat(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let shift = h[108] as u32;
    if !(9..=12).contains(&shift) || !r.is((le32(&h, 80) as u64) << shift, b"\xF8\xFF\xFF\xFF\xFF\xFF\xFF\xFF") {
        return None;
    }
    whole(r, le64(&h, 72).checked_mul(1 << shift)?)
}

pub(super) fn refs(r: &mut Reader) -> Option<Found> {
    let (sectors, bps) = (r.le64(24)?, r.le32(32)? as u64);
    if !bps.is_power_of_two() || !(512..=4096).contains(&bps) { None } else { whole(r, sectors.checked_mul(bps)?) }
}

pub(super) fn fat(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let bps = le16(&h, 11) as u64;
    let sectors = match le16(&h, 19) { 0 => le32(&h, 32) as u64, n => n as u64 };
    // La première table commence par l'octet de support, puis des bits à un.
    let f = r.get(le16(&h, 14) as u64 * bps, 3)?;
    if f[0] != h[21] || f[1..3] != [0xFF, 0xFF] || h[16] == 0 { None } else { whole(r, sectors * bps) }
}

pub(super) fn hfsplus(r: &mut Reader) -> Option<Found> {
    let h = r.get(1024, 512)?.to_vec();
    let (block, n) = (be32(&h, 40) as u64, be32(&h, 44) as u64);
    // Premier nœud du catalogue : un nœud d'en-tête, à trois enregistrements.
    let node = r.get(be32(&h, 272 + 16) as u64 * block, 14)?;
    if !block.is_power_of_two() || node[8] != 1 || be16(node, 10) != 3 { None } else { whole(r, n * block) }
}

/// Conteneur APFS : le super-bloc en désigne un autre objet, qui porte sa
/// propre adresse ; une copie du super-bloc, décalée, ne le retrouve pas.
pub(super) fn apfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 176)?.to_vec();
    let (block, n, omap) = (le32(&h, 36) as u64, le64(&h, 40), le64(&h, 160));
    if !block.is_power_of_two() || !(4096..=65_536).contains(&block) || r.le64(omap.checked_mul(block)?.checked_add(8)?)? != omap {
        return None;
    }
    whole(r, n.checked_mul(block)?)
}

pub(super) fn ext(r: &mut Reader) -> Option<Found> {
    let h = r.get(1024, 1024)?.to_vec();
    let block = 1024u64 << le32(&h, 0x18).min(6);
    let blocks = le32(&h, 4) as u64 | if le32(&h, 0x60) & 0x80 != 0 { (le32(&h, 0x150) as u64) << 32 } else { 0 };
    // Super-bloc de secours : il porte le numéro de son groupe. Puis les
    // descripteurs de groupes : la carte des blocs du premier est dans le volume.
    let first = le32(&h, 0x14) as u64;
    let map = r.le32((first + 1) * block)? as u64;
    if le16(&h, 0x5A) != 0 || map <= first || map >= blocks { None } else { whole(r, blocks * block) }
}

pub(super) fn xfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    let (block, blocks, root) = (be32(&h, 4) as u64, be64(&h, 8), be64(&h, 56));
    let (per_block, inode) = (h[123] as u32, h[122] as u32);
    if per_block > 8 || !(8..=11).contains(&inode) {
        return None;
    }
    // Dossier racine : à sa place dans le premier groupe, avec son numéro (v3).
    let at = (root >> per_block).checked_mul(block)?.checked_add((root & ((1 << per_block) - 1)) << inode)?;
    let i = r.get(at, 176)?;
    if !i.starts_with(b"IN") || be16(i, 2) >> 12 != 4 || (i[4] == 3 && be64(i, 152) != root) {
        return None;
    }
    whole(r, blocks.checked_mul(block)?)
}

pub(super) fn btrfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0x1_0000, 512)?.to_vec();
    if le64(&h, 0x30) != 0x1_0000 { None } else { whole(r, le64(&h, 0xD1)) }
}

pub(super) fn f2fs(r: &mut Reader) -> Option<Found> {
    let h = r.get(1024, 64)?.to_vec();
    if le32(&h, 16) != 12 { None } else { whole(r, le64(&h, 36).checked_mul(4096)?) }
}

pub(super) fn erofs(r: &mut Reader) -> Option<Found> {
    let h = r.get(1024, 64)?.to_vec();
    if !(9..=16).contains(&h[12]) { None } else { whole(r, (le32(&h, 36) as u64) << h[12]) }
}

pub(super) fn squashfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 96)?.to_vec();
    if le16(&h, 28) != 4 || !h.starts_with(b"hsqs") {
        return super::estime::depuis(r, 96);
    }
    let used = le64(&h, 40);
    // Table des identifiants : juste avant la fin.
    if used < 96 || used > r.limit() || le64(&h, 48) >= used {
        return None;
    }
    // Complété de zéros à 4 Kio par mksquashfs.
    let full = used.next_multiple_of(4096);
    let zeros = r.get(used, (full - used) as usize).is_some_and(|b| b.iter().all(|&x| x == 0));
    whole(r, if zeros { full } else { used })
}

/// cramfs : la taille, et un CRC-32 de toute l'image.
pub(super) fn cramfs(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 64)?.to_vec();
    let big = h[0] == 0x28;
    let v = |o: usize| if big { be32(&h, o) } else { le32(&h, o) };
    let size = v(4) as u64;
    if &h[16..32] != b"Compressed ROMFS" || size < 76 || size > r.limit() {
        return None;
    }
    let mut c = super::inflate::Crc32::new();
    c.update(&h[..32]);
    c.update(&[0; 4]);
    let ok = super::formats::crc_range(r, &mut c, 36, size - 36) && c.finish() == v(32);
    found(size, if ok { Verified } else { Consistent })
}

/// UBI : des blocs physiques de même taille, chacun ouvert par « UBI# ».
/// UBIFS seul : taille et nombre des blocs dans son super-bloc.
pub(super) fn ubi(r: &mut Reader) -> Option<Found> {
    if !r.is(0, b"UBI#") {
        let h = r.get(0, 64)?.to_vec();
        return if h[20] != 6 { None } else { whole(r, le32(&h, 36) as u64 * le32(&h, 40) as u64) };
    }
    let block = (12..=22).map(|s| 1u64 << s).find(|&b| r.is(b, b"UBI#"))?;
    let mut pos = 0u64;
    while r.is(pos, b"UBI#") && pos + block <= r.limit() {
        pos += block;
    }
    whole(r, pos)
}

pub(super) fn swap(r: &mut Reader) -> Option<Found> {
    let page = [4096u64, 16_384, 65_536].into_iter().find(|&p| r.is(p - 10, b"SWAPSPACE2") || r.is(p - 10, b"SWAP-SPACE"))?;
    let end = (r.le32(1028)? as u64 + 1) * page;
    if r.le32(1024)? != 1 { None } else { whole(r, end) }
}

// ---------------------------------------------------------- disques optiques

/// ISO 9660 : taille du volume dans son descripteur ; image brute (secteurs de
/// 2352 octets) comprise.
pub(super) fn iso(r: &mut Reader) -> Option<Found> {
    let (at, sector) = [(0x8000u64, 2048u64), (0x9310, 2352), (0x9318, 2352)].into_iter().find(|&(at, _)| r.is(at + 1, b"CD001"))?;
    let d = r.get(at, 136)?.to_vec();
    let n = le32(&d, 80) as u64;
    if d[0] != 1 || n != be32(&d, 84) as u64 || le16(&d, 128) != 2048 || n < 17 { None } else { whole(r, n * sector) }
}

/// UDF : descripteurs du volume (partition, volume logique) et leur copie.
pub(super) fn udf(r: &mut Reader) -> Option<Found> {
    let a = r.get(256 * 2048, 32)?.to_vec();
    if le16(&a, 0) != 2 {
        return None;
    }
    let (len, start) = (le32(&a, 16) as u64, le32(&a, 20) as u64);
    let mut end = 257u64.max(le32(&a, 28) as u64 + (le32(&a, 24) as u64).div_ceil(2048));
    for i in 0..(len / 2048).min(64) {
        let d = r.get((start + i) * 2048, 200)?;
        match le16(d, 0) {
            5 => end = end.max(le32(d, 188) as u64 + le32(d, 192) as u64),
            8 => break,
            _ => {}
        }
    }
    // Des repères (étiquette 2, avec leur propre numéro de secteur) ferment le volume.
    let repere = (end..end + 1024).rfind(|&s| r.get(s * 2048, 16).is_some_and(|t| le16(t, 0) == 2 && le32(t, 12) as u64 == s));
    whole(r, repere.map_or(end, |s| s + 1) * 2048)
}

// --------------------------------------------------------------- Android

/// Image clairsemée : morceaux de taille écrite, en nombre connu.
pub(super) fn sparse(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 28)?.to_vec();
    let (head, chunk, block, blocks, n) = (le16(&h, 8) as u64, le16(&h, 10) as u64, le32(&h, 12), le32(&h, 16) as u64, le32(&h, 20));
    if le16(&h, 4) != 1 || head < 28 || chunk < 12 || !block.is_multiple_of(4) || block == 0 {
        return None;
    }
    let (mut pos, mut out) = (head, 0u64);
    for _ in 0..n {
        let c = r.get(pos, 12)?;
        let total = le32(c, 8) as u64;
        if !(0xCAC1..=0xCAC4).contains(&le16(c, 0)) || total < chunk {
            return None;
        }
        out += le32(c, 4) as u64;
        pos += total;
    }
    if out != blocks { None } else { whole(r, pos) }
}

/// boot.img et vendor_boot.img : tailles des parties, chacune complétée à la page.
pub(super) fn boot(r: &mut Reader) -> Option<Found> {
    let v = |r: &mut Reader, o: u64| r.le32(o).map(u64::from);
    let (page, parts) = if r.is(0, b"VNDRBOOT") {
        let ver = v(r, 8)?;
        let mut p = vec![v(r, 2096)?, v(r, 24)?, v(r, 2100)?];
        if ver >= 4 {
            p.push(v(r, 2112)?);
            p.push(v(r, 2124)?);
        }
        (v(r, 12)?, p)
    } else {
        match v(r, 40)? {
            ver @ 3..=4 => (4096, vec![4096, v(r, 8)?, v(r, 12)?, if ver == 4 { v(r, 1580)? } else { 0 }]),
            ver => {
                let page = v(r, 36)?;
                let mut p = vec![page, v(r, 8)?, v(r, 16)?, v(r, 24)?];
                match ver {
                    1 | 2 => {
                        p.push(v(r, 1632)?);
                        if ver == 2 {
                            p.push(v(r, 1648)?);
                        }
                    }
                    // Version 0 : ce champ est la taille d'un dt.img, ou zéro.
                    n => p.push(n),
                }
                (page, p)
            }
        }
    };
    if !page.is_power_of_two() || !(2048..=65_536).contains(&page) || parts[1] == 0 {
        return None;
    }
    whole(r, parts.iter().map(|p| p.next_multiple_of(page)).sum())
}

pub(super) fn vbmeta(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let (auth, aux) = (be64(&h, 12), be64(&h, 20));
    if be32(&h, 4) != 1 || !auth.is_multiple_of(64) || !aux.is_multiple_of(64) || auth > 1 << 24 || aux > 1 << 24 { None } else { whole(r, 256 + auth + aux) }
}

pub(super) fn dtbo(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 32)?.to_vec();
    let end = be32(&h, 4) as u64;
    if be32(&h, 8) != 32 || be32(&h, 12) != 32 || end < 64 { None } else { whole(r, end) }
}

pub(super) fn dtb(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 40)?.to_vec();
    let end = be32(&h, 4) as u64;
    if be32(&h, 20) > 17 || be32(&h, 8) as u64 >= end || be32(&h, 12) as u64 > end || !r.is(be32(&h, 8) as u64, &[0, 0, 0, 1]) { None } else { whole(r, end) }
}

/// payload.bin : le manifeste (Protocol Buffers) dit où sont les signatures,
/// qui ferment le fichier.
pub(super) fn payload(r: &mut Reader) -> Option<Found> {
    let (ver, len, sig) = (r.be64(4)?, r.be64(12)?, r.be32(20)? as u64);
    if ver != 2 || len > 1 << 28 {
        return None;
    }
    let (mut p, stop, mut at, mut size) = (24u64, 24 + len, None, 0u64);
    while p < stop {
        let key = super::archives::varint(r, &mut p)?;
        match key & 7 {
            0 => {
                let v = super::archives::varint(r, &mut p)?;
                match key >> 3 {
                    4 => at = Some(v),
                    5 => size = v,
                    _ => {}
                }
            }
            1 => p += 8,
            2 => p += super::archives::varint(r, &mut p)?,
            5 => p += 4,
            _ => return None,
        }
    }
    match at {
        Some(at) => whole(r, stop.checked_add(sig)?.checked_add(at)?.checked_add(size)?),
        None => super::estime::depuis(r, stop + sig),
    }
}

/// Partition dynamique : la table des supports donne la taille de l'ensemble.
pub(super) fn super_img(r: &mut Reader) -> Option<Found> {
    const META: u64 = 4096 + 2 * 4096;
    if !r.is(META, b"0PLA") {
        return None;
    }
    let (head, at) = (r.le32(META + 8)? as u64, r.le32(META + 116)? as u64);
    let size = r.le64(META + head + at + 16)?;
    whole(r, size)
}

// ------------------------------------------------------- vidages de mémoire

/// LiME : plages de mémoire précédées de leurs adresses.
pub(super) fn lime(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    while let Some(h) = r.get(pos, 32) {
        let (start, end) = (grand(le64(h, 8)), grand(le64(h, 16)));
        if !h.starts_with(b"EMiL") || end < start {
            break;
        }
        let next = pos + 32 + (end - start) + 1;
        if next > r.limit() {
            break;
        }
        pos = next;
    }
    if pos == 0 { None } else { found(pos, Consistent) }
}

/// Vidage complet ou du noyau : taille requise, écrite dans l'en-tête.
pub(super) fn pagedump(r: &mut Reader) -> Option<Found> {
    let size = r.le64(0xFA0)?;
    if size < 0x2000 { None } else { whole(r, size) }
}

/// Clichés de Windows (VSS) : blocs de 16 Kio, ouverts par le même identifiant.
pub(super) fn vss(r: &mut Reader) -> Option<Found> {
    let guid = r.get(0, 16)?.to_vec();
    if r.le32(16)? != 1 || !(1..=6).contains(&r.le32(20)?) {
        return None;
    }
    let mut pos = 0u64;
    while r.is(pos, &guid) && r.le32(pos + 16) == Some(1) && pos + 0x4000 <= r.limit() {
        pos += 0x4000;
    }
    whole(r, pos)
}

/// BitLocker : les métadonnées, en trois exemplaires, portent la taille du
/// volume chiffré.
pub(super) fn bitlocker(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 512)?.to_vec();
    for o in [176usize, 440] {
        let at = grand(le64(&h, o));
        if at >= 512 && r.is(at, b"-FVE-FS-") {
            let size = r.le64(at + 16)?;
            return whole(r, size);
        }
    }
    None
}

/// LUKS : l'en-tête ne dit pas la taille du volume ; il va jusqu'au bout de
/// la zone balayée. Rien ne marque la fin de données chiffrées.
pub(super) fn luks(r: &mut Reader) -> Option<Found> {
    if !matches!(r.be16(6)?, 1 | 2) {
        return None;
    }
    Some(Found { len: r.limit(), level: super::Reliability::Estimated, ext: None })
}

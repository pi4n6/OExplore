//! Seconde génération du format Expert Witness (Ex01) : ce qui la distingue de
//! la première. Le descripteur d'une section la suit au lieu de la précéder, et
//! mène à la section d'avant : un segment se lit depuis sa fin. Les tables
//! donnent la taille et la forme de chaque bloc, et le rang du premier.

use anyhow::{bail, Result};

use super::{checked, header_fields, name_of, set_hash, End, Form, Found, Group, Segments, Stored, SECTIONS_MAX, SECTION_BYTES_MAX};
use crate::catalog::{le32, le64};
use crate::geometry::EwfVolume;

/// Taille d'une entrée de table : position (8), taille (4), forme (4).
pub(super) const ENTRY: usize = 16;
/// Signature, version, compression (2), rang (4), identifiant de la série.
const FILE_HEADER: u64 = 32;
const DESCRIPTOR: u64 = 64;
/// En-tête d'une table : rang du premier bloc, nombre de blocs, somme.
const TABLE_HEADER: u64 = 32;

const DEVICE: u32 = 0x01;
const CASE: u32 = 0x02;
const TABLE: u32 = 0x04;
const ERRORS: u32 = 0x05;
const MD5: u32 = 0x08;
const SHA1: u32 = 0x09;
const KEYS: u32 = 0x0B;
const NEXT: u32 = 0x0D;
const DONE: u32 = 0x0F;

/// Une entrée de table.
pub(super) fn entry(e: &[u8], bzip2: bool) -> Stored {
    let (at, len, flags) = (le64(e, 0), le32(e, 8) as u64, le32(e, 12));
    let form = match (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0) {
        // La position est alors le motif lui-même.
        (true, _, true) => Form::Pattern(at.to_le_bytes()),
        (true, _, false) if bzip2 => Form::Bzip2,
        (true, _, false) => Form::Zlib,
        (false, true, _) => Form::Summed,
        (false, false, _) => Form::Bare,
    };
    Stored { at, len, form }
}

/// Décompresse un bloc bzip2 dans `out` : le nombre d'octets produits, si le
/// flux va à son terme et que ses sommes de contrôle sont justes.
pub(super) fn bunzip2(stored: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut d = bzip2::Decompress::new(false);
    match d.decompress(stored, out) {
        Ok(bzip2::Status::StreamEnd) => Some(d.total_out() as usize),
        _ => None,
    }
}

/// Parcourt les sections du segment `i`, de la dernière à la première. Une
/// image chiffrée est refusée.
pub(super) fn walk(segments: &Segments, i: usize, found: &mut Found) -> Result<End> {
    let (path, len) = &segments.files[i];
    let method = segments.read(i, 10, 2).map_or(0, |m| m[0]);
    found.bzip2 = method == 2;
    let mut end = None;
    let mut pos = len.saturating_sub(DESCRIPTOR);
    for _ in 0..SECTIONS_MAX {
        let d = match segments.read(i, pos, DESCRIPTOR as usize) {
            Ok(d) if checked(&d, 60) => d,
            _ => return Ok(End::Broken(trf!("descripteur de section absent ou abîmé dans {}, à l'octet {pos}", "missing or damaged section descriptor in {}, at byte {pos}", name_of(path)))),
        };
        let (kind, flags, previous, size) = (le32(&d, 0), le32(&d, 4), le64(&d, 8), le64(&d, 16));
        if kind == KEYS || flags & 2 != 0 {
            trm!(bail!("cette image Ex01 est chiffrée, ce qu'OExplore ne sait pas ouvrir", "this Ex01 image is encrypted, which OExplore cannot open"));
        }
        // La dernière section du segment dit si un autre le suit.
        end.get_or_insert(match kind {
            NEXT => End::Next,
            DONE => End::Done,
            _ => End::Broken(trf!("{} finit au milieu de ses sections", "{} ends in the middle of its sections", name_of(path))),
        });
        if size > pos - FILE_HEADER.min(pos) {
            return Ok(End::Broken(trf!("section plus grande que {}, à l'octet {pos}", "section larger than {}, at byte {pos}", name_of(path))));
        }
        section(segments, i, kind, pos - size, size, found);
        if previous == 0 {
            return Ok(end.unwrap_or(End::Done));
        }
        if previous >= pos {
            return Ok(End::Broken(trf!("les sections de {} tournent en rond à l'octet {pos}", "the sections of {} go in circles at byte {pos}", name_of(path))));
        }
        pos = previous;
    }
    Ok(End::Broken(trf!("{} a trop de sections", "{} has too many sections", name_of(path))))
}

fn section(segments: &Segments, i: usize, kind: u32, at: u64, size: u64, found: &mut Found) {
    let read = || segments.read_up_to(i, at, size.min(SECTION_BYTES_MAX) as usize).unwrap_or_default();
    let damaged = |found: &mut Found, what: &str| {
        found.warnings.push(trf!("Section « {what} » de {} abîmée : ce qu'elle porte est laissé de côté.", "Damaged “{what}” section of {}: what it holds is set aside.", name_of(&segments.files[i].0)));
    };
    match kind {
        TABLE => {
            let h = segments.read_up_to(i, at, TABLE_HEADER as usize).unwrap_or_default();
            let count = le32(&h, 8);
            let first = le64(&h, 0);
            if !checked(&h, 16) || count as u64 * ENTRY as u64 > size.saturating_sub(TABLE_HEADER) || first.checked_add(count as u64).is_none() {
                return found.hole(trf!("table abîmée dans {}, à l'octet {at}", "damaged table in {}, at byte {at}", name_of(&segments.files[i].0)));
            }
            found.groups.push(Group { first, count, segment: i, base: 0, section: at..at + size, entries: at + TABLE_HEADER, mirror: None });
            found.chunks += count as u64;
        }
        // Répétées dans chaque segment : la première lue suffit.
        DEVICE if found.device.is_empty() => match text(&read(), found.bzip2) {
            Some(t) => found.device = header_fields(&t),
            None => damaged(found, "device information"),
        },
        CASE if found.case.is_empty() => match text(&read(), found.bzip2) {
            Some(t) => found.case = header_fields(&t),
            None => damaged(found, "case data"),
        },
        MD5 => {
            let d = read();
            if !checked(&d, 16) {
                return damaged(found, "MD5");
            }
            set_hash(&mut found.md5, &d[..16], "MD5", &mut found.warnings);
        }
        SHA1 => {
            let d = read();
            if !checked(&d, 20) {
                return damaged(found, "SHA-1");
            }
            set_hash(&mut found.sha1, &d[..20], "SHA-1", &mut found.warnings);
        }
        ERRORS => {
            let d = read();
            let bytes = (le32(&d, 0) as usize).saturating_mul(16);
            let entries = d.get(32..).unwrap_or_default();
            if !checked(&d, 16) || !checked(entries, bytes) {
                found.warnings.push(trf!("Liste des erreurs d'acquisition de {} abîmée (somme de contrôle fausse) : les secteurs que l'outil d'acquisition n'a pas pu lire sont inconnus.", "Damaged acquisition error list of {} (wrong checksum): the sectors the acquisition tool could not read are unknown.", name_of(&segments.files[i].0)));
                return;
            }
            found.errors.extend(entries[..bytes].chunks_exact(16).map(|e| (le64(e, 0), le32(e, 8) as u64)));
        }
        _ => {}
    }
}

/// Texte d'une section : compressé, en UTF-16.
fn text(d: &[u8], bzip2: bool) -> Option<String> {
    use std::io::Read;
    let mut out = Vec::new();
    let done = if bzip2 {
        bzip2::read::BzDecoder::new(d).take(SECTION_BYTES_MAX).read_to_end(&mut out)
    } else {
        flate2::read::ZlibDecoder::new(d).take(SECTION_BYTES_MAX).read_to_end(&mut out)
    };
    done.ok()?;
    Some(crate::texte::decoder(&out))
}

/// Ce que les sections « device information » et « case data » disent du
/// disque, et, par les codes de la première génération, de l'acquisition.
pub(super) fn describe(found: &mut Found) {
    let field = |list: &[(String, String)], code: &str| list.iter().find(|f| f.0 == code).map(|f| f.1.clone());
    let number = |list: &[(String, String)], code: &str| field(list, code).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let (device, case) = (std::mem::take(&mut found.device), std::mem::take(&mut found.case));
    if device.is_empty() || case.is_empty() {
        return;
    }
    let letter = |code: &str| field(&device, code).and_then(|v| v.chars().next()).unwrap_or(' ');
    let blocker = match number(&case, "wb") {
        1 => 4,
        2 => 8,
        _ => 0,
    };
    found.volume = Some((
        EwfVolume {
            second: true,
            media_type: match letter("dt") {
                'r' => 0x00,
                'f' => 0x01,
                'c' => 0x03,
                'm' => 0x10,
                _ => 0xFF,
            },
            chunk_count: number(&case, "tb") as u32,
            sectors_per_chunk: number(&case, "sb") as u32,
            bytes_per_sector: number(&device, "bp") as u32,
            sector_count: number(&device, "ts"),
            chs: None,
            media_flags: blocker | if letter("ph") == '1' { 2 } else { 0 },
            compression: 0xFF,
            error_granularity: number(&case, "gr") as u32,
            guid: [0; 16],
        },
        true,
    ));
    // Mêmes champs que la première génération, sous d'autres codes.
    for (from, to) in [("nm", "a"), ("cn", "c"), ("en", "n"), ("ex", "e"), ("nt", "t"), ("av", "av"), ("os", "ov"), ("at", "m")] {
        found.fields.extend(field(&case, from).map(|v| (to.to_string(), v)));
    }
    for code in ["md", "sn"] {
        found.fields.extend(field(&device, code).map(|v| (code.to_string(), v)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn formes_des_blocs() {
        let e = |at: u64, len: u32, flags: u32| [&at.to_le_bytes()[..], &len.to_le_bytes(), &flags.to_le_bytes()].concat();
        assert_eq!(entry(&e(448, 32_772, 2), false), Stored { at: 448, len: 32_772, form: Form::Summed });
        assert_eq!(entry(&e(448, 900, 1), false).form, Form::Zlib);
        assert_eq!(entry(&e(448, 900, 1), true).form, Form::Bzip2);
        assert_eq!(entry(&e(u64::from_le_bytes(*b"\x01\x02\x03\x04\x05\x06\x07\x08"), 8, 5), true).form, Form::Pattern([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(entry(&e(448, 32_768, 0), false).form, Form::Bare);
    }

    #[test]
    fn bloc_bzip2() {
        let data: Vec<u8> = (0..32_768u32).map(|i| (i / 7) as u8).collect();
        let mut z = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        z.write_all(&data).unwrap();
        let mut z = z.finish().unwrap();
        let mut out = vec![0; data.len()];
        assert_eq!(bunzip2(&z, &mut out), Some(data.len()));
        assert_eq!(out, data);
        assert_eq!(bunzip2(&z[..z.len() - 1], &mut out), None, "flux coupé");
        let mid = z.len() / 2;
        z[mid] ^= 4;
        assert_eq!(bunzip2(&z, &mut out), None, "flux altéré");
    }
}

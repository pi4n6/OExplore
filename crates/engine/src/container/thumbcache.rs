//! Caches de miniatures et d'icônes de Windows Vista et suivants
//! (thumbcache_*.db, iconcache_*.db, dans
//! `AppData\Local\Microsoft\Windows\Explorer`) : une suite d'entrées « CMMM »,
//! chacune portant une image (JPEG, PNG ou BMP) sous l'empreinte du fichier
//! dont elle est la miniature. Elles y restent souvent après la suppression
//! du fichier d'origine.
//!
//! Disposition d'une entrée, selon la version de Windows : signature, taille
//! de l'entrée, empreinte (8 octets), puis tailles de l'identifiant, du
//! bourrage et des données ; l'en-tête fait 56 octets (Vista, Windows 8 et
//! suivants) ou 48 (Windows 7). Plutôt que de se fier au numéro de version,
//! on retient la disposition dont les tailles s'additionnent exactement.

use std::sync::atomic::{AtomicBool, Ordering};

use super::sniff::{embedded_type, ext_of, PEEK};
use super::{Child, ChildData, Listing, MAX_CHILDREN};
use crate::catalog::{le32, utf16le};
use crate::source::{read_vec, ImageSource};

const MAGIC: &[u8] = b"CMMM";

/// (position de la taille de l'identifiant, taille de l'en-tête) ; le
/// bourrage puis les données suivent la taille de l'identifiant.
const LAYOUTS: [(usize, u64); 3] = [(16, 48), (16, 56), (24, 56)];

/// Prochaine signature « CMMM » à partir de `from`.
fn find_magic(src: &dyn ImageSource, from: u64) -> Option<u64> {
    const CHUNK: usize = 1 << 20;
    let mut at = from;
    while at < src.len() {
        let buf = read_vec(src, at, CHUNK + 3).ok()?;
        if buf.len() < 4 {
            return None;
        }
        if let Some(i) = buf.windows(4).position(|w| w == MAGIC) {
            return Some(at + i as u64);
        }
        at += CHUNK as u64;
    }
    None
}

/// Au-delà, la taille annoncée d'une entrée coupée par la fin du fichier n'est plus crédible.
const MAX_TRUNCATED: u64 = 64 << 20;

/// Octets d'une entrée explorés pour y retrouver une image quand aucune disposition ne tient.
const SCAN_MAX: u64 = 8 << 20;

/// Position (dans `body`) de la première image reconnue à sa signature : JPEG, PNG, BMP, GIF, WebP…
fn find_image(body: &[u8], total: u64) -> Option<usize> {
    (0..body.len().saturating_sub(8)).find(|&i| {
        matches!(body[i], 0xFF | 0x89 | b'B' | b'G' | b'R' | b'I' | b'M') && {
            let head = &body[i..body.len().min(i + PEEK)];
            embedded_type(head, total.saturating_sub(i as u64)).is_some()
        }
    })
}

/// Inventorie les miniatures d'un cache Windows.
///
/// Les entrées sont lues avec la disposition dont les tailles s'additionnent
/// exactement. Quand aucune ne convient (version de Windows inconnue, tailles
/// arrondies, entrée coupée par la fin du fichier), l'image est cherchée à sa
/// signature dans l'entrée plutôt que d'être perdue. Les octets entre deux
/// entrées (restes d'entrées écrasées, espace non utilisé) ne sont pas des
/// entrées : ils sont sautés sans bruit.
pub fn listing(src: &dyn ImageSource, cancel: &AtomicBool) -> Result<Listing, String> {
    let len = src.len();
    let h = read_vec(src, 0, 32).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    if !h.starts_with(MAGIC) {
        return Err(tr!("en-tête de cache de miniatures absent", "thumbnail cache header missing").into());
    }
    // Première entrée : annoncée par l'en-tête (12 ou 16 selon la version), sinon cherchée.
    let announced = [le32(&h, 12) as u64, le32(&h, 16) as u64, 24, 28, 32].into_iter().find(|&o| {
        o >= 24 && o + 48 <= len && read_vec(src, o, 4).is_ok_and(|b| b == MAGIC)
    });
    let mut at = match announced.or_else(|| find_magic(src, 4)) {
        Some(a) => a,
        None => return Ok(Listing { format: "Cache de miniatures Windows", children: Vec::new(), notes: Vec::new() }),
    };
    let mut children = Vec::new();
    // Compteurs : entrées à la taille impossible, sans image reconnue, images retrouvées à la signature, entrée finale coupée.
    let (mut damaged, mut unknown, mut by_scan, mut truncated_lost) = (0usize, 0usize, 0usize, 0usize);
    while at + 48 <= len && children.len() < MAX_CHILDREN {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let e = read_vec(src, at, 64).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if !e.starts_with(MAGIC) {
            // Octets sans entrée (restes d'entrées écrasées, espace libre) : on reprend à la signature suivante.
            match find_magic(src, at + 4) {
                Some(next) => {
                    at = next;
                    continue;
                }
                None => break,
            }
        }
        let size = le32(&e, 4) as u64;
        let cut = at.saturating_add(size) > len;
        if size < 48 || (cut && size > MAX_TRUNCATED) {
            // Taille impossible : l'entrée est abîmée, on reprend à la signature suivante.
            damaged += 1;
            match find_magic(src, at + 4) {
                Some(next) => {
                    at = next;
                    continue;
                }
                None => break,
            }
        }
        // Une entrée coupée par la fin du fichier ne va pas plus loin que lui.
        let end = if cut { len } else { at + size };
        let room = end - at;
        let fields = |&(id_at, header): &(usize, u64)| (header, le32(&e, id_at) as u64, le32(&e, id_at + 4) as u64, le32(&e, id_at + 8) as u64);
        let image_at = |header: u64, id: u64, pad: u64, data: u64| -> Option<(u64, u64)> {
            let pos = at.checked_add(header)?.checked_add(id)?.checked_add(pad)?;
            let data = data.min(end.saturating_sub(pos));
            let head = read_vec(src, pos, PEEK.min(data as usize)).unwrap_or_default();
            embedded_type(&head, data).map(|_| (pos, data))
        };
        // 1. Une disposition dont les tailles s'additionnent exactement à la taille de l'entrée.
        let exact = if cut { None } else { LAYOUTS.iter().map(fields).find(|&(h, id, pad, d)| h + id + pad + d == size) };
        let mut located: Option<(u64, u64, String)> = None; // (position, taille des données, identifiant)
        let mut empty = false;
        let ident_of = |header: u64, id: u64| -> String {
            let raw = read_vec(src, at + header, id.min(512) as usize).map(|b| utf16le(&b)).unwrap_or_default();
            raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).collect()
        };
        if let Some((header, id, pad, data)) = exact {
            if data == 0 {
                empty = true;
            } else {
                located = Some((at + header + id + pad, data, ident_of(header, id)));
            }
        }
        // 2. Tailles qui ne s'additionnent pas (arrondi, bourrage de fin) : la disposition dont les données
        //    commencent bien par une image, pourvu qu'elles tiennent dans l'entrée.
        if located.is_none() && !empty {
            located = LAYOUTS.iter().map(fields).find_map(|(header, id, pad, data)| {
                let fits = data > 0 && header + id + pad <= room && (cut || header + id + pad + data <= size);
                fits.then(|| image_at(header, id, pad, data).map(|(pos, d)| (pos, d, ident_of(header, id)))).flatten()
            });
        }
        // 3. Disposition inconnue : l'image est cherchée à sa signature dans le corps de l'entrée.
        if located.is_none() && !empty {
            let body = read_vec(src, at + 48, (room - 48).min(SCAN_MAX) as usize).unwrap_or_default();
            if body.iter().all(|&b| b == 0) {
                // Entrée vide ou effacée : rien à en tirer, rien à signaler.
            } else if let Some(i) = find_image(&body, room - 48) {
                let pos = at + 48 + i as u64;
                located = Some((pos, end - pos, String::new()));
                by_scan += 1;
            } else if cut {
                truncated_lost += 1;
            } else {
                unknown += 1;
            }
        }
        if let Some((pos, data, ident)) = located {
            let head = read_vec(src, pos, PEEK.min(data as usize)).unwrap_or_default();
            let ext = ext_of(embedded_type(&head, data));
            let name = if ident.is_empty() { format!("{at:#x}") } else { ident };
            children.push(Child::file(vec![format!("{name}.{ext}")], data, ChildData::Slice(vec![(pos, data)])));
        }
        at = end;
    }
    let mut notes = Vec::new();
    if by_scan > 0 {
        notes.push(trf!("{by_scan} miniature(s) à la disposition inhabituelle, retrouvée(s) à la signature de leur image (l'identifiant du fichier d'origine n'est pas lu)", "{by_scan} thumbnail(s) with an unusual layout, found by the signature of their image (the identifier of the original file is not read)"));
    }
    if damaged > 0 {
        notes.push(trf!("{damaged} entrée(s) abîmée(s) (taille annoncée impossible), ignorée(s)", "{damaged} damaged entry(ies) (impossible announced size), ignored"));
    }
    if unknown > 0 {
        notes.push(trf!("{unknown} entrée(s) sans image reconnue, ignorée(s)", "{unknown} entry(ies) without a recognized image, ignored"));
    }
    if truncated_lost > 0 {
        notes.push(tr!("dernière entrée coupée par la fin du fichier, sans image exploitable", "last entry cut off by the end of the file, without a usable image").to_string());
    }
    if children.len() >= MAX_CHILDREN {
        notes.push(trf!("plus de {MAX_CHILDREN} miniatures : inventaire arrêté", "more than {MAX_CHILDREN} thumbnails: inventory stopped"));
    }
    Ok(Listing { format: "Cache de miniatures Windows", children, notes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::MemSource;
    use std::sync::Arc;

    /// Entrée au format Windows 7 (en-tête de 48 octets).
    fn entry7(ident: &str, data: &[u8]) -> Vec<u8> {
        let id: Vec<u8> = ident.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let pad = 4u32;
        let size = 48 + id.len() as u32 + pad + data.len() as u32;
        let mut e = MAGIC.to_vec();
        e.extend(size.to_le_bytes());
        e.extend(0x1122_3344_5566_7788u64.to_le_bytes());
        e.extend((id.len() as u32).to_le_bytes());
        e.extend(pad.to_le_bytes());
        e.extend((data.len() as u32).to_le_bytes());
        e.extend([0u8; 20]);
        e.extend(&id);
        e.extend(vec![0u8; pad as usize]);
        e.extend(data);
        e
    }

    #[test]
    fn miniatures_windows7() {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpeg.resize(300, 0x11);
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.resize(200, 0x22);
        let mut file = MAGIC.to_vec();
        file.extend(21u32.to_le_bytes()); // Windows 7
        file.extend(0u32.to_le_bytes());
        file.extend(24u32.to_le_bytes()); // première entrée
        file.extend([0u8; 8]);
        let first = entry7("8d2a4b3c5e6f7a8b", &jpeg);
        let empty = entry7("", &[]);
        let second = entry7("00ff00ff00ff00ff", &png);
        file.extend(&first);
        file.extend(&empty);
        file.extend(b"bruit au milieu");
        file.extend(&second);
        let src = MemSource(Arc::from(file.clone()));
        let l = listing(&src, &AtomicBool::new(false)).unwrap();
        let names: Vec<String> = l.children.iter().map(|c| c.path.join("/")).collect();
        assert_eq!(names, ["8d2a4b3c5e6f7a8b.jpg", "00ff00ff00ff00ff.png"]);
        let ChildData::Slice(s) = &l.children[0].data else { panic!() };
        assert_eq!(&file[s[0].0 as usize..(s[0].0 + s[0].1) as usize], &jpeg[..]);
        // Les octets entre deux entrées ne sont pas des entrées : aucune anomalie.
        assert!(l.notes.is_empty(), "{:?}", l.notes);
    }

    fn jpeg(n: usize, fill: u8) -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0];
        j.resize(n, fill);
        j
    }

    /// Entrée au format Windows 8 et suivants (en-tête de 56 octets : largeur et hauteur en plus).
    fn entry10(ident: &str, data: &[u8], slack: u32) -> Vec<u8> {
        let id: Vec<u8> = ident.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let size = 56 + id.len() as u32 + data.len() as u32 + slack;
        let mut e = MAGIC.to_vec();
        e.extend(size.to_le_bytes());
        e.extend(0xAABB_CCDD_0011_2233u64.to_le_bytes());
        e.extend((id.len() as u32).to_le_bytes());
        e.extend((slack).to_le_bytes()); // bourrage
        e.extend((data.len() as u32).to_le_bytes());
        e.extend([0u8; 28]);
        e.extend(&id);
        e.extend(vec![0u8; slack as usize]);
        e.extend(data);
        e
    }

    fn header(version: u32, first: u32) -> Vec<u8> {
        let mut f = MAGIC.to_vec();
        f.extend(version.to_le_bytes());
        f.extend(0u32.to_le_bytes());
        f.extend(first.to_le_bytes());
        f.extend([0u8; 8]);
        f
    }

    fn list(file: Vec<u8>) -> Listing {
        listing(&MemSource(Arc::from(file)), &AtomicBool::new(false)).unwrap()
    }

    fn names(l: &Listing) -> Vec<String> {
        l.children.iter().map(|c| c.path.join("/")).collect()
    }

    #[test]
    fn miniatures_windows10_sans_anomalie() {
        let mut file = header(32, 24);
        file.extend(entry10("aaaa1111bbbb2222", &jpeg(300, 1), 0));
        file.extend(entry10("cccc3333dddd4444", &jpeg(120, 2), 8));
        // Espace non utilisé après la dernière entrée : zéros, puis un reste d'ancienne entrée.
        file.extend(vec![0u8; 5000]);
        file.extend(b"fin d'une entree ecrasee");
        let l = list(file);
        assert_eq!(names(&l), ["aaaa1111bbbb2222.jpg", "cccc3333dddd4444.jpg"]);
        assert!(l.notes.is_empty(), "{:?}", l.notes);
    }

    #[test]
    fn taille_arrondie_ou_bourrage_final() {
        // Taille de l'entrée plus grande que la somme des champs : l'image est lue, à son identifiant.
        let mut file = header(32, 24);
        let mut e = entry10("eeee5555ffff6666", &jpeg(200, 3), 0);
        let size = e.len() as u32 + 12;
        e[4..8].copy_from_slice(&size.to_le_bytes());
        e.extend([0u8; 12]);
        file.extend(&e);
        file.extend(entry10("0000111122223333", &jpeg(90, 4), 0));
        let l = list(file);
        assert_eq!(names(&l), ["eeee5555ffff6666.jpg", "0000111122223333.jpg"]);
        assert!(l.notes.is_empty(), "{:?}", l.notes);
        assert_eq!(l.children[0].size, 200);
    }

    #[test]
    fn disposition_inconnue_retrouvee_a_la_signature() {
        // En-tête de 72 octets : aucune disposition connue ne s'y retrouve.
        let mut file = header(99, 24);
        let j = jpeg(150, 5);
        let mut e = MAGIC.to_vec();
        e.extend((72u32 + j.len() as u32).to_le_bytes());
        e.extend([0x5Au8; 64]);
        e.extend(&j);
        file.extend(&e);
        file.extend(entry10("7777888899990000", &jpeg(80, 6), 0));
        let l = list(file);
        assert_eq!(l.children.len(), 2, "{:?}", names(&l));
        assert_eq!(l.children[0].size, 150);
        assert_eq!(l.children[1].path, ["7777888899990000.jpg"]);
        assert!(l.notes.iter().any(|n| n.contains("retrouvée(s) à la signature")), "{:?}", l.notes);
    }

    #[test]
    fn entree_finale_coupee_garde_son_image_partielle() {
        let mut file = header(32, 24);
        file.extend(entry10("1212121212121212", &jpeg(100, 7), 0));
        let mut cut = entry10("3434343434343434", &jpeg(400, 8), 0);
        cut.truncate(cut.len() - 150);
        file.extend(&cut);
        let l = list(file);
        assert_eq!(l.children.len(), 2, "{:?}", names(&l));
        assert!(l.children[1].size > 0 && l.children[1].size < 400);
    }

    #[test]
    fn entree_abimee_et_entree_sans_image_signalees_sans_perdre_les_suivantes() {
        let mut file = header(32, 24);
        // Taille impossible (10 < 48).
        let mut bad = entry10("5656565656565656", &jpeg(60, 9), 0);
        bad[4..8].copy_from_slice(&10u32.to_le_bytes());
        file.extend(&bad);
        // Entrée dont le corps n'est pas une image.
        let mut noise = MAGIC.to_vec();
        noise.extend(100u32.to_le_bytes());
        noise.extend((0..92u32).map(|i| (i * 7 + 3) as u8 | 1));
        file.extend(&noise);
        file.extend(entry10("9898989898989898", &jpeg(70, 10), 0));
        let l = list(file);
        assert!(names(&l).contains(&"9898989898989898.jpg".to_string()), "{:?}", names(&l));
        assert!(l.notes.iter().any(|n| n.contains("abîmée(s)")), "{:?}", l.notes);
        assert!(l.notes.iter().any(|n| n.contains("sans image reconnue")), "{:?}", l.notes);
    }
}

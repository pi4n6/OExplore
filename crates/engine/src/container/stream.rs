//! Flux compressés d'un seul fichier : gzip, bzip2, XZ, LZMA, Zstandard.
//! Leur unique objet enfant est le fichier décompressé, décodé à la lecture.
//!
//! Sa taille doit être connue d'avance. XZ (index), Zstandard (taille de
//! trame) et LZMA (en-tête) la donnent souvent ; sinon le flux est décodé une
//! fois jusqu'au bout pour la mesurer, sans rien garder.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::{decoded_len, Child, ChildData, Codec, Format, Listing, NodeRead};
use crate::catalog::{le32, le64, Volume};
use crate::source::read_vec;

/// Nom du fichier décompressé : celui que porte l'en-tête gzip, sinon le nom
/// du parent sans son extension (« .tgz » donne « .tar »).
fn child_name(parent: &str, format: Format, gzip_name: Option<String>) -> String {
    if let Some(n) = gzip_name.filter(|n| !n.trim().is_empty()) {
        // Un nom d'origine peut porter un chemin : on n'en garde que la fin.
        return n.rsplit(['/', '\\']).next().unwrap_or(&n).to_string();
    }
    let lower = parent.to_ascii_lowercase();
    for (ext, repl) in [(".tgz", ".tar"), (".tbz2", ".tar"), (".tbz", ".tar"), (".txz", ".tar"), (".tlz", ".tar"), (".tzst", ".tar")] {
        if lower.ends_with(ext) {
            return format!("{}{repl}", &parent[..parent.len() - ext.len()]);
        }
    }
    let exts: &[&str] = match format {
        Format::Gzip => &[".gz", ".gzip", ".z"],
        Format::Bzip2 => &[".bz2", ".bzip2"],
        Format::Xz => &[".xz"],
        Format::Lzma => &[".lzma"],
        Format::Zstd => &[".zst", ".zstd"],
        _ => &[],
    };
    for ext in exts {
        if lower.ends_with(ext) && parent.len() > ext.len() {
            return parent[..parent.len() - ext.len()].to_string();
        }
    }
    format!("{parent} (décompressé)")
}

/// En-tête gzip : nom et date d'origine, s'ils y sont.
fn gzip_header(h: &[u8]) -> (Option<String>, Option<i64>) {
    if h.len() < 10 {
        return (None, None);
    }
    let flags = h[3];
    let mtime = le32(h, 4) as i64;
    let mut p = 10usize;
    if flags & 4 != 0 {
        p += 2 + crate::catalog::le16(h, 10) as usize;
    }
    let name = (flags & 8 != 0).then(|| {
        let rest = h.get(p..).unwrap_or(&[]);
        let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        // ISO-8859-1 selon la norme.
        rest[..end].iter().map(|&c| c as char).collect::<String>()
    });
    (name, (mtime > 0).then_some(mtime))
}

/// Entier XZ à longueur variable.
fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let c = *b.get(*p)?;
        *p += 1;
        v |= ((c & 0x7F) as u64) << (7 * i);
        if c & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Taille décompressée d'un flux XZ d'après son index (dernier flux seulement
/// si plusieurs sont concaténés : on renonce alors).
fn xz_size(vol: &Volume, id: u32, len: u64) -> Option<u64> {
    if len < 24 {
        return None;
    }
    let footer = read_footer(vol, id, len - 12, 12)?;
    if &footer[10..12] != b"YZ" {
        return None;
    }
    let backward = (le32(&footer, 4) as u64 + 1) * 4;
    let index_at = (len - 12).checked_sub(backward)?;
    let index = read_footer(vol, id, index_at, backward.min(1 << 24) as usize)?;
    if index.first() != Some(&0) {
        return None;
    }
    let mut p = 1;
    let count = varint(&index, &mut p)?;
    let mut total = 0u64;
    let mut compressed = 0u64;
    for _ in 0..count.min(1 << 20) {
        let unpadded = varint(&index, &mut p)?;
        total += varint(&index, &mut p)?;
        compressed += unpadded.div_ceil(4) * 4;
    }
    // Un seul flux : en-tête (12) + blocs + index + pied (12) = toute la longueur.
    (12 + compressed + backward + 12 == len).then_some(total)
}

fn read_footer(vol: &Volume, id: u32, at: u64, n: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; n];
    let mut done = 0;
    while done < n {
        let k = vol.read_node(id, at + done as u64, &mut v[done..]).ok()?;
        if k == 0 {
            return None;
        }
        done += k;
    }
    Some(v)
}

/// Taille annoncée par une trame Zstandard unique (champ facultatif).
fn zstd_size(h: &[u8], len: u64) -> Option<u64> {
    let fhd = *h.get(4)?;
    let fcs_flag = fhd >> 6;
    let single = fhd & 0x20 != 0;
    let did = [0usize, 1, 2, 4][(fhd & 3) as usize];
    let p = 5 + usize::from(!single) + did;
    let size = match (fcs_flag, single) {
        (0, true) => *h.get(p)? as u64,
        (0, false) => return None,
        (1, _) => crate::catalog::le16(h, p) as u64 + 256,
        (2, _) => le32(h, p) as u64,
        _ => le64(h, p),
    };
    // Plusieurs trames bout à bout : la taille d'une seule ne dit rien du total.
    (len < 1 << 32 && size > 0).then_some(size)
}

pub fn listing(vol: &Arc<Volume>, id: u32, format: Format, cancel: &AtomicBool) -> Result<Listing, String> {
    let len = vol.data_len(id);
    let src = crate::catalog::NodeSource { volume: vol.clone(), id };
    let head = read_vec(&src, 0, 1024).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    let codec = match format {
        Format::Gzip => Codec::Gzip,
        Format::Bzip2 => Codec::Bzip2,
        Format::Xz => Codec::Xz,
        Format::Lzma => Codec::Lzma,
        Format::Zstd => Codec::Zstd,
        _ => return Err(tr!("format inattendu", "unexpected format").into()),
    };
    let (gzip_name, gzip_time) = if format == Format::Gzip { gzip_header(&head) } else { (None, None) };
    let known = match format {
        Format::Xz => xz_size(vol, id, len),
        Format::Zstd => zstd_size(&head, len),
        Format::Lzma => Some(le64(&head, 5)).filter(|&s| s != u64::MAX),
        _ => None,
    };
    let mut notes = Vec::new();
    let size = match known {
        Some(s) => s,
        None => match decoded_len(codec, NodeRead { vol: vol.clone(), id, pos: 0, end: len }, cancel) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Err(tr!("mesure interrompue", "measurement interrupted").into()),
            Err(e) => {
                notes.push(trf!("flux endommagé ({e}) : seul le début décodable est lisible", "damaged stream ({e}): only the decodable beginning is readable"));
                // On mesure ce qui se décode avant l'erreur.
                let mut dec = super::decoder(codec, NodeRead { vol: vol.clone(), id, pos: 0, end: len }).map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; 1 << 16];
                let mut n = 0u64;
                while let Ok(k) = std::io::Read::read(&mut dec, &mut buf) {
                    if k == 0 {
                        break;
                    }
                    n += k as u64;
                }
                n
            }
        },
    };
    let name = child_name(&vol.node(id).name, format, gzip_name);
    let mut child = Child::file(vec![name], size, ChildData::Decode { codec, offset: 0, len });
    child.modified = gzip_time;
    Ok(Listing { format: format.label(), children: vec![child], notes })
}

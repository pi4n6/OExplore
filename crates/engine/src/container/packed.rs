//! Flux compressés que la table des signatures reconnaît et qu'OExplore sait
//! décoder sans rien écrire : lzip, trame LZ4, Snappy encadré, LZFSE et LZVN
//! d'Apple, bloc LZ4 de Firefox (jsonlz4), et sauvegardes Android (`adb
//! backup`), dont le contenu est une archive TAR.
//!
//! Comme pour gzip ou XZ (`stream`), l'objet enfant unique est le contenu
//! décompressé, décodé à la lecture. Une sauvegarde Android chiffrée garde ses
//! octets tels quels (`F_EMBED_RAW`) : rien n'est déchiffré ni deviné.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::{decoded_len, Child, ChildData, ChildSource, Codec, Format, Listing, NodeRead};
use crate::catalog::{le32, le64, Volume, F_EMBED_RAW};
use crate::source::read_vec;

/// Au plus autant d'octets compressés lus d'un coup (LZFSE, jsonlz4 : décodés en mémoire).
const WHOLE_MAX: u64 = 256 << 20;
/// Au plus autant d'octets décodés gardés en mémoire.
const DECODED_MAX: u64 = 1 << 30;

/// Nom du fichier décompressé : le nom du parent sans son extension, sinon suivi de « (décompressé) ».
fn stem(parent: &str, exts: &[(&str, &str)]) -> String {
    let lower = parent.to_ascii_lowercase();
    for (ext, repl) in exts {
        if lower.ends_with(ext) && parent.len() > ext.len() {
            return format!("{}{repl}", &parent[..parent.len() - ext.len()]);
        }
    }
    format!("{parent} (décompressé)")
}

/// Taille décodée d'un fichier lzip d'un seul membre, d'après son pied : CRC-32,
/// taille des données, taille du membre (qui doit être celle du fichier).
fn lzip_size(vol: &Arc<Volume>, id: u32, len: u64) -> Option<u64> {
    if len < 26 {
        return None;
    }
    let src = crate::catalog::NodeSource { volume: vol.clone(), id };
    let tail = read_vec(&src, len - 16, 16).ok()?;
    (tail.len() == 16 && le64(&tail, 8) == len).then(|| le64(&tail, 0))
}

/// Taille annoncée par l'en-tête d'une trame LZ4 (champ facultatif) ; une seule trame seulement.
fn lz4_size(head: &[u8], len: u64) -> Option<u64> {
    let flg = *head.get(4)?;
    if flg >> 6 != 1 || flg & 0x08 == 0 {
        return None;
    }
    let size = le64(head, 6);
    // Plusieurs trames bout à bout : la taille d'une seule ne dit rien du total.
    (size > 0 && len < 1 << 32 && size < 1 << 40).then_some(size)
}

/// Écrit dans un tampon, sans dépasser une limite (flux piégé).
struct Capped {
    out: Vec<u8>,
    max: u64,
    count_only: bool,
    seen: u64,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.seen += buf.len() as u64;
        if self.seen > self.max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, tr!("contenu décodé au-delà de la limite fixée", "decoded content beyond the set limit")));
        }
        if !self.count_only {
            self.out.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Décode un flux LZFSE ou LZVN (blocs `bvx2`, `bvx1`, `bvxn`, `bvx-`, jusqu'à `bvx$`).
fn lzfse(data: &[u8], max: u64, count_only: bool) -> io::Result<(Vec<u8>, u64)> {
    let mut w = Capped { out: Vec::new(), max, count_only, seen: 0 };
    let mut r = data;
    lzfse_rust::LzfseRingDecoder::default().decode(&mut r, &mut w).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let n = w.seen;
    Ok((w.out, n))
}

/// Contenu décodé d'un flux qui ne se lit qu'en entier (LZFSE, jsonlz4).
struct Whole {
    kind: Format,
    size: u64,
}

impl ChildSource for Whole {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        let len = parent.data_len(node);
        if len > WHOLE_MAX {
            return Err(io::Error::other(tr!("flux trop gros pour être décodé en mémoire", "stream too large to be decoded in memory")));
        }
        let data = super::sniff::read_parent(parent, node, &[(0, len)], len)?;
        let out = match self.kind {
            Format::Lzfse => lzfse(&data, self.size, false)?.0,
            _ => {
                let body = data.get(12..).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, tr!("en-tête jsonlz4 tronqué", "truncated jsonlz4 header")))?;
                lz4_flex::block::decompress(body, self.size as usize).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            }
        };
        Ok(out)
    }
}

/// Sauvegarde Android : en-tête texte de quatre lignes (« ANDROID BACKUP »,
/// version, compression, chiffrement), puis cinq lignes de plus quand la
/// sauvegarde est chiffrée (sels, itérations, vecteur, clé maîtresse).
/// Rend (position des données, compressée, chiffrement).
pub(crate) fn adb_header(head: &[u8]) -> Option<(u64, bool, String)> {
    let mut lines = Vec::new();
    let mut p = 0usize;
    while lines.len() < 9 {
        let rest = head.get(p..)?;
        let n = rest.iter().take(4096).position(|&c| c == b'\n')?;
        lines.push(String::from_utf8_lossy(&rest[..n]).into_owned());
        p += n + 1;
        if lines.len() == 4 && lines[3] == "none" {
            break;
        }
    }
    if lines[0] != "ANDROID BACKUP" || !lines[1].bytes().all(|c| c.is_ascii_digit()) || !matches!(lines[2].as_str(), "0" | "1") {
        return None;
    }
    Some((p as u64, lines[2] == "1", lines[3].clone()))
}

/// Inventorie un flux compressé ou une sauvegarde Android.
pub fn listing(vol: &Arc<Volume>, id: u32, format: Format, cancel: &AtomicBool) -> Result<Listing, String> {
    let len = vol.data_len(id);
    let src = crate::catalog::NodeSource { volume: vol.clone(), id };
    let head = read_vec(&src, 0, 4096).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    let parent = vol.node(id).name.clone();
    let mut notes = Vec::new();
    let measure = |codec: Codec, offset: u64, notes: &mut Vec<String>| -> Result<u64, String> {
        match decoded_len(codec, NodeRead { vol: vol.clone(), id, pos: offset, end: len }, cancel) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(tr!("mesure interrompue", "measurement interrupted").into()),
            Err(e) => {
                notes.push(trf!("flux endommagé ({e}) : seul le début décodable est lisible", "damaged stream ({e}): only the decodable beginning is readable"));
                let mut dec = super::decoder(codec, NodeRead { vol: vol.clone(), id, pos: offset, end: len }).map_err(|e| e.to_string())?;
                let (mut buf, mut n) = (vec![0u8; 1 << 16], 0u64);
                while let Ok(k) = dec.read(&mut buf) {
                    if k == 0 || cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    n += k as u64;
                }
                Ok(n)
            }
        }
    };
    let child = match format {
        Format::Lzip | Format::Lz4 | Format::Snappy => {
            let (codec, exts): (Codec, &[(&str, &str)]) = match format {
                Format::Lzip => (Codec::Lzip, &[(".tlz", ".tar"), (".lz", "")]),
                Format::Lz4 => (Codec::Lz4, &[(".tlz4", ".tar"), (".lz4", "")]),
                _ => (Codec::Snappy, &[(".sz", ""), (".snappy", "")]),
            };
            let known = match format {
                Format::Lzip => lzip_size(vol, id, len),
                Format::Lz4 => lz4_size(&head, len),
                _ => None,
            };
            let size = match known {
                Some(s) => s,
                None => measure(codec, 0, &mut notes)?,
            };
            Child::file(vec![stem(&parent, exts)], size, ChildData::Decode { codec, offset: 0, len })
        }
        Format::MozLz4 => {
            if head.len() < 12 {
                return Err(tr!("en-tête jsonlz4 tronqué", "truncated jsonlz4 header").into());
            }
            let size = le32(&head, 8) as u64;
            // Un bloc LZ4 ne décompresse pas au-delà de 255 fois sa taille : un en-tête qui annonce plus ment.
            if size > WHOLE_MAX || size > len.saturating_sub(12).saturating_mul(255) + 64 {
                return Err(trf!("taille décodée annoncée démesurée ({size} octets pour {len} octets compressés)", "oversized announced decoded size ({size} bytes for {len} compressed bytes)"));
            }
            let name = stem(&parent, &[(".jsonlz4", ".json"), (".baklz4", ".json"), (".mozlz4", ""), (".lz4", "")]);
            Child::file(vec![name], size, ChildData::Custom(Arc::new(Whole { kind: Format::MozLz4, size })))
        }
        Format::Lzfse => {
            if len > WHOLE_MAX {
                return Err(tr!("flux LZFSE trop gros pour être décodé en mémoire", "LZFSE stream too large to be decoded in memory").into());
            }
            let data = read_vec(&src, 0, len as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            let size = match lzfse(&data, DECODED_MAX, true) {
                Ok((_, n)) => n,
                Err(e) => return Err(trf!("flux LZFSE illisible : {e}", "unreadable LZFSE stream: {e}")),
            };
            Child::file(vec![stem(&parent, &[(".lzfse", ""), (".lzvn", "")])], size, ChildData::Custom(Arc::new(Whole { kind: Format::Lzfse, size: size.max(1) })))
        }
        Format::AndroidBackup => {
            let (start, compressed, crypt) = adb_header(&head).ok_or(tr!("en-tête de sauvegarde Android incohérent", "inconsistent Android backup header"))?;
            let lower = parent.to_ascii_lowercase();
            let name = if lower.ends_with(".ab") || lower.ends_with(".adb") { stem(&parent, &[(".ab", ".tar"), (".adb", ".tar")]) } else { format!("{parent}.tar") };
            if crypt != "none" {
                notes.push(trf!("sauvegarde chiffrée ({crypt}) : son contenu n'est pas déchiffré, il est gardé tel quel", "encrypted backup ({crypt}): its content is not decrypted, it is kept as is"));
                let mut c = Child::file(vec![format!("{name} (chiffré)")], len.saturating_sub(start), ChildData::Slice(vec![(start, len.saturating_sub(start))]));
                c.flags = F_EMBED_RAW;
                c
            } else if compressed {
                let size = measure(Codec::Zlib, start, &mut notes)?;
                Child::file(vec![name], size, ChildData::Decode { codec: Codec::Zlib, offset: start, len: len - start })
            } else {
                Child::file(vec![name], len - start, ChildData::Slice(vec![(start, len - start)]))
            }
        }
        _ => return Err(tr!("format inattendu", "unexpected format").into()),
    };
    Ok(Listing { format: format.label(), children: vec![child], notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn en_tete_adb() {
        assert_eq!(adb_header(b"ANDROID BACKUP\n5\n1\nnone\nxyz"), Some((24, true, "none".into())));
        let enc = b"ANDROID BACKUP\n5\n1\nAES-256\naa\nbb\n10000\ncc\ndd\nDATA";
        let (start, _, crypt) = adb_header(enc).unwrap();
        assert_eq!((crypt.as_str(), &enc[start as usize..]), ("AES-256", &b"DATA"[..]));
        assert!(adb_header(b"ANDROID BACKUP\nx\n1\nnone\n").is_none());
        assert!(adb_header(b"ANDROID BACKUP\n5\n").is_none());
    }

    #[test]
    fn noms() {
        assert_eq!(stem("sauvegarde.ab", &[(".ab", ".tar")]), "sauvegarde.tar");
        assert_eq!(stem("recovery.jsonlz4", &[(".jsonlz4", ".json")]), "recovery.json");
        assert_eq!(stem("x", &[(".lz", "")]), "x (décompressé)");
    }
}

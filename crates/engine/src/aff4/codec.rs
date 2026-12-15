//! Décompression des blocs (« chunks ») d'un flux d'image AFF4.
//!
//! Chaque outil d'acquisition a ses habitudes, relevées dans son code :
//! - zlib (RFC 1950) : pyaff4, c-aff4 (par défaut) ;
//! - « deflate » (URN RFC 1951) : c-aff4 l'écrit en réalité avec l'en-tête
//!   zlib (`deflateInit`) ; un flux deflate brut est accepté aussi ;
//! - snappy : Evimetry, pyaff4 ; un bloc dont la taille stockée égale la
//!   taille de bloc a été rangé tel quel, la compression n'ayant rien gagné ;
//! - snappy « scudette » (ancien c-aff4) : toujours compressé ;
//! - LZ4 : bloc brut chez c-aff4 (`LZ4_compress_default`), bloc précédé de
//!   sa taille chez pyaff4 (`lz4.block.compress`), trame LZ4 ailleurs ;
//! - stocké, sans compression.
//!
//! Une méthode inconnue est refusée : rendre les octets compressés comme si
//! c'était le contenu du disque fabriquerait de fausses données.

use std::io::Read;

use super::vocab::{AFF4, LEGACY};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Stored,
    Zlib,
    /// URN RFC 1951 : en-tête zlib (c-aff4) ou deflate brut.
    Deflate,
    /// Snappy ; un bloc de la taille d'un bloc entier est stocké tel quel.
    Snappy,
    /// Snappy de l'ancien c-aff4 : tous les blocs sont compressés.
    SnappyAlways,
    Lz4,
}

impl Codec {
    /// Méthode désignée par l'URN de `aff4:compressionMethod`. Absente :
    /// zlib, valeur par défaut de pyaff4 et de c-aff4.
    pub fn from_iri(iri: Option<&str>) -> Result<Codec, String> {
        let Some(iri) = iri else { return Ok(Codec::Zlib) };
        let i = iri.trim();
        let lower = i.to_ascii_lowercase();
        let c = match lower.trim_end_matches('/') {
            "https://www.ietf.org/rfc/rfc1950.txt" | "http://www.ietf.org/rfc/rfc1950.txt" => Codec::Zlib,
            "https://tools.ietf.org/html/rfc1951" | "http://tools.ietf.org/html/rfc1951" => Codec::Deflate,
            "http://code.google.com/p/snappy" | "https://code.google.com/p/snappy" => Codec::Snappy,
            "https://github.com/google/snappy" | "http://github.com/google/snappy" => Codec::SnappyAlways,
            "https://code.google.com/p/lz4" | "http://code.google.com/p/lz4" | "https://github.com/lz4/lz4" | "http://github.com/lz4/lz4" => Codec::Lz4,
            _ => {
                let local = i.strip_prefix(AFF4).or_else(|| i.strip_prefix(LEGACY));
                match local {
                    Some("NullCompressor") | Some("compression/stored") | Some("Stored") | Some("stored") => Codec::Stored,
                    Some("DeflateCompressor") => Codec::Deflate,
                    Some("ZlibCompressor") => Codec::Zlib,
                    Some("SnappyCompressor") => Codec::Snappy,
                    Some("Lz4Compressor") | Some("LZ4Compressor") => Codec::Lz4,
                    _ => return Err(trf!("méthode de compression inconnue « {i} » : lecture refusée plutôt que de présenter des données fausses", "unknown compression method “{i}”: reading refused rather than presenting false data")),
                }
            }
        };
        Ok(c)
    }

    pub fn label(self) -> &'static str {
        match self {
            Codec::Stored => tr!("aucune (stocké)", "none (stored)"),
            Codec::Zlib => "zlib",
            Codec::Deflate => "deflate",
            Codec::Snappy => "snappy",
            Codec::SnappyAlways => tr!("snappy (ancien c-aff4)", "snappy (old c-aff4)"),
            Codec::Lz4 => "LZ4",
        }
    }
}

/// En-tête zlib valide (RFC 1950 § 2.2) : méthode 8, fenêtre ≤ 32 Kio, contrôle.
fn zlib_header(raw: &[u8]) -> bool {
    raw.len() >= 2 && raw[0] & 0x0F == 8 && raw[0] >> 4 <= 7 && (u16::from(raw[0]) << 8 | u16::from(raw[1])) % 31 == 0
}

fn bounded(mut r: impl Read, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(max.min(1 << 20));
    (&mut r).take(max as u64 + 1).read_to_end(&mut out).map_err(|e| e.to_string())?;
    if out.len() > max {
        return Err(trf!("contenu décompressé plus grand que la taille de bloc ({max} octets)", "decompressed content larger than the chunk size ({max} bytes)"));
    }
    Ok(out)
}

fn lz4(raw: &[u8], chunk_size: usize, needed: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; chunk_size];
    // Trame LZ4 : signature 0x184D2204.
    if raw.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        if let Ok(v) = bounded(lz4_flex::frame::FrameDecoder::new(raw), chunk_size) {
            return Ok(v);
        }
    }
    // Bloc précédé de sa taille (pyaff4) : la taille annoncée est celle du bloc.
    if raw.len() > 4 {
        let n = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if n <= chunk_size && n >= needed && n > 0 {
            if let Ok(m) = lz4_flex::block::decompress_into(&raw[4..], &mut out[..n]) {
                if m == n {
                    out.truncate(n);
                    return Ok(out);
                }
            }
        }
    }
    // Bloc brut (c-aff4).
    match lz4_flex::block::decompress_into(raw, &mut out) {
        Ok(n) => {
            out.truncate(n);
            Ok(out)
        }
        Err(e) => Err(trf!("LZ4 : {e}", "LZ4: {e}")),
    }
}

/// Décode un bloc. `chunk_size` : taille d'un bloc ; `needed` : octets que ce
/// bloc doit fournir (la taille de bloc, ou ce qui reste du flux pour le
/// dernier). Le résultat contient au moins `needed` octets et au plus
/// `chunk_size` ; sinon c'est une erreur, jamais un contenu inventé.
pub fn decode(codec: Codec, raw: &[u8], chunk_size: usize, needed: usize) -> Result<Vec<u8>, String> {
    let stored_as_is = !matches!(codec, Codec::SnappyAlways | Codec::Stored) && raw.len() == chunk_size;
    let out = if stored_as_is || codec == Codec::Stored {
        if raw.len() > chunk_size {
            return Err(trf!("bloc stocké de {} octets, plus grand que la taille de bloc", "stored chunk of {} bytes, larger than the chunk size", raw.len()));
        }
        raw.to_vec()
    } else {
        match codec {
            Codec::Zlib => bounded(flate2::read::ZlibDecoder::new(raw), chunk_size).map_err(|e| trf!("zlib : {e}", "zlib: {e}"))?,
            Codec::Deflate => {
                if zlib_header(raw) {
                    match bounded(flate2::read::ZlibDecoder::new(raw), chunk_size) {
                        Ok(v) => v,
                        Err(_) => bounded(flate2::read::DeflateDecoder::new(raw), chunk_size).map_err(|e| trf!("deflate : {e}", "deflate: {e}"))?,
                    }
                } else {
                    bounded(flate2::read::DeflateDecoder::new(raw), chunk_size).map_err(|e| trf!("deflate : {e}", "deflate: {e}"))?
                }
            }
            Codec::Snappy | Codec::SnappyAlways => {
                let n = snap::raw::decompress_len(raw).map_err(|e| trf!("snappy : {e}", "snappy: {e}"))?;
                if n > chunk_size {
                    return Err(trf!("snappy : contenu annoncé de {n} octets, plus grand que la taille de bloc", "snappy: announced content of {n} bytes, larger than the chunk size"));
                }
                snap::raw::Decoder::new().decompress_vec(raw).map_err(|e| trf!("snappy : {e}", "snappy: {e}"))?
            }
            Codec::Lz4 => lz4(raw, chunk_size, needed)?,
            Codec::Stored => unreachable!("traité plus haut"),
        }
    };
    if out.len() < needed {
        return Err(trf!("bloc de {} octets une fois décompressé, {needed} attendus", "chunk of {} bytes once decompressed, {needed} expected", out.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8 ^ (i / 300) as u8).collect()
    }

    #[test]
    fn urn_connues_et_inconnues() {
        assert_eq!(Codec::from_iri(Some("http://code.google.com/p/snappy/")).unwrap(), Codec::Snappy);
        assert_eq!(Codec::from_iri(Some("https://tools.ietf.org/html/rfc1951")).unwrap(), Codec::Deflate);
        assert_eq!(Codec::from_iri(Some("https://code.google.com/p/lz4/")).unwrap(), Codec::Lz4);
        assert_eq!(Codec::from_iri(Some("http://aff4.org/Schema#NullCompressor")).unwrap(), Codec::Stored);
        assert_eq!(Codec::from_iri(Some("http://aff4.org/Schema#compression/stored")).unwrap(), Codec::Stored);
        assert_eq!(Codec::from_iri(None).unwrap(), Codec::Zlib);
        assert!(Codec::from_iri(Some("https://example.org/lzma")).is_err());
    }

    #[test]
    fn deflate_de_c_aff4_avec_en_tete_zlib_et_brut() {
        let d = data(32768);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&d).unwrap();
        let zl = z.finish().unwrap();
        assert_eq!(decode(Codec::Deflate, &zl, 32768, 32768).unwrap(), d);
        let mut r = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        r.write_all(&d).unwrap();
        assert_eq!(decode(Codec::Deflate, &r.finish().unwrap(), 32768, 32768).unwrap(), d);
        assert_eq!(decode(Codec::Zlib, &zl, 32768, 32768).unwrap(), d);
    }

    #[test]
    fn lz4_trois_formes() {
        let d = data(32768);
        let brut = lz4_flex::block::compress(&d);
        assert_eq!(decode(Codec::Lz4, &brut, 32768, 32768).unwrap(), d);
        let prefixe = lz4_flex::block::compress_prepend_size(&d);
        assert_eq!(decode(Codec::Lz4, &prefixe, 32768, 32768).unwrap(), d);
        let mut f = lz4_flex::frame::FrameEncoder::new(Vec::new());
        f.write_all(&d).unwrap();
        assert_eq!(decode(Codec::Lz4, &f.finish().unwrap(), 32768, 32768).unwrap(), d);
        // Dernier bloc partiel, compressé seul.
        let fin = &d[..1000];
        assert_eq!(decode(Codec::Lz4, &lz4_flex::block::compress(fin), 32768, 1000).unwrap(), fin);
        assert_eq!(decode(Codec::Lz4, &lz4_flex::block::compress_prepend_size(fin), 32768, 1000).unwrap(), fin);
    }

    #[test]
    fn bloc_entier_stocke_tel_quel_et_controles() {
        let d = data(4096);
        assert_eq!(decode(Codec::Snappy, &d, 4096, 4096).unwrap(), d);
        let s = snap::raw::Encoder::new().compress_vec(&d).unwrap();
        assert_eq!(decode(Codec::Snappy, &s, 4096, 4096).unwrap(), d);
        // Trop court : erreur, pas de zéros inventés.
        let court = snap::raw::Encoder::new().compress_vec(&d[..100]).unwrap();
        assert!(decode(Codec::Snappy, &court, 4096, 4096).is_err());
        // Plus grand que la taille de bloc : erreur.
        let grand = snap::raw::Encoder::new().compress_vec(&data(8192)).unwrap();
        assert!(decode(Codec::Snappy, &grand, 4096, 4096).is_err());
        assert!(decode(Codec::Zlib, b"pas du zlib", 4096, 4096).is_err());
    }
}

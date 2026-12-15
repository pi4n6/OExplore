//! Fichiers rangés à l'intérieur d'une autre structure (cellule d'une base de
//! données, flux OLE, objet PDF ou RTF, entrée d'un cache de miniatures) :
//! reconnus à leur seule signature, puisqu'ils n'ont ni nom ni extension.
//!
//! La reconnaissance suit la table des signatures (`sig::TYPES`), variantes
//! comprises (un DOCX, une liste NSKeyedArchiver, un PNG d'iPhone), avec deux
//! garde-fous propres aux valeurs rangées dans une structure :
//!  - **ce qu'une application y range** (`embeddable`) : images, sons, vidéos,
//!    documents, courriels, archives, exécutables, certificats et clés, bases,
//!    listes de propriétés, raccourcis. Pas ce qui n'existe que dans un système
//!    de fichiers ou un journal (MFT, ruche, EVTX, Prefetch…), ni un disque, un
//!    volume ou une mémoire : une valeur qui en imite l'en-tête n'en est pas un ;
//!  - **les signatures trop courtes** (« MZ », « BM », synchronisation MP3, 0x47
//!    d'un flux MPEG-TS) ne sont retenues que si leur en-tête se tient, compte
//!    tenu de la taille exacte de la valeur.
//!
//! Les textes ne sont pas retenus, sauf le SVG.

use std::io::{self, Read};

use super::ChildSource;
use crate::catalog::{be32, le16, le32, Volume};
use crate::sig::{self, Category, FileType};

/// Octets lus pour reconnaître un fichier rangé dans une structure.
pub(crate) const PEEK: usize = 512;

/// Taille minimale d'un fichier reconnu : en deçà, une signature n'est qu'une coïncidence.
pub(crate) const MIN_FILE: u64 = 24;

/// Formats qu'une application range dans une cellule, un flux ou un objet.
/// Les artefacts du système ne s'y trouvent pas, sauf les deux qu'une
/// application garde elle-même : listes de propriétés binaires (bases d'Apple)
/// et raccourcis (listes de raccourcis de Windows).
fn embeddable(t: &'static FileType) -> bool {
    // Volumes chiffrés et images disque, même rangés parmi les clés (LUKS, BitLocker, DMG chiffré).
    if t.name.starts_with("Volume ") || t.name.starts_with("Image disque") {
        return false;
    }
    match t.category {
        Category::Disk | Category::Text => false,
        // Une base ou une session de navigateur rangée dans une cellule reste une base, un flux jsonlz4.
        Category::Browser => matches!(t.root().category, Category::Database | Category::Archive),
        Category::System => matches!(t.root().name, "Liste de propriétés binaire (bplist)" | "Raccourci Windows"),
        // Journaux et index d'une base, base ESE : jamais une valeur rangée ailleurs.
        Category::Database => !matches!(t.name, "Journal WAL SQLite (-wal)" | "Journal d'annulation SQLite (-journal)" | "Index WAL SQLite (-shm)" | "Base ESE"),
        _ => true,
    }
}

/// Type d'un fichier rangé dans une structure, d'après ses premiers octets
/// (`PEEK` suffisent) et sa taille. `None` : rien de sûr.
pub(crate) fn embedded_type(head: &[u8], len: u64) -> Option<&'static FileType> {
    if len < MIN_FILE || head.len() < 8 {
        return None;
    }
    let head = &head[..head.len().min(len.min(usize::MAX as u64) as usize)];
    let svg = head.starts_with(b"<svg") || (head.starts_with(b"<?xml") && head.windows(4).any(|w| w == b"<svg"));
    let Some(t) = sig::identify_head(head, len) else {
        return svg.then(|| sig::by_name("SVG")).flatten();
    };
    if !embeddable(t) {
        return None;
    }
    let ok = match t.root().name {
        "MP3" => head.starts_with(b"ID3"),
        // Signatures d'un octet ou deux, sans structure vérifiable dans un en-tête ;
        // ou type de repli, quand ni la classe Java ni le Mach-O universel ne se confirment.
        "AAC"
        | "MPEG-TS"
        | "Flux vidéo H.264 brut"
        | "Flux vidéo H.265 brut"
        | "Flux vidéo MPEG-4 Part 2 brut"
        | "Netpbm (PBM, PGM, PPM)"
        | "Conteneur RIFF"
        | "Exécutable MS-DOS ou Windows 16 bits (MZ)"
        | "Classe Java / Mach-O universel"
        | "compress (.Z)"
        | "ARJ" => false,
        "Exécutable Windows (PE)" => {
            let e = le32(head, 0x3C) as usize;
            head.get(e..e.saturating_add(4)).is_some_and(|s| s == b"PE\x00\x00")
        }
        "BMP" => {
            let size = le32(head, 2) as u64;
            matches!(le32(head, 14), 12 | 40 | 52 | 56 | 108 | 124) && (26..=len).contains(&size)
        }
        "Icône" | "Curseur Windows" => {
            let n = le16(head, 4) as u64;
            let first = le32(head, 18) as u64;
            (1..=256).contains(&n) && first >= 6 + 16 * n && first < len
        }
        "bzip2" => head.get(3).is_some_and(|c| (b'1'..=b'9').contains(c)) && head.get(4..10).is_some_and(|s| s == b"\x31\x41\x59\x26\x53\x59"),
        // Boîtes ISO (MP4, QuickTime, HEIF…) : la première a une taille plausible.
        "MP4" | "QuickTime" | "M4A" | "3GP" | "HEIF / AVIF" | "Canon RAW 3 (CR3)" => {
            let b = be32(head, 0) as u64;
            b == 1 || (8..=len.max(8)).contains(&b)
        }
        // Le flux nu (deux octets) n'est sûr qu'avec son extension, qu'une valeur n'a pas.
        "JPEG XL" => head.starts_with(b"\x00\x00\x00\x0CJXL "),
        _ => true,
    };
    ok.then_some(t)
}

/// Extension à donner à un fichier de ce type : la sienne, sinon celle de son
/// format commun (un PNG d'iPhone est un « .png »). Une liste NSKeyedArchiver
/// rangée dans une base est une liste de propriétés, pas un fichier « .sfl ».
pub(crate) fn ext_of(t: Option<&'static FileType>) -> &'static str {
    let mut t = t;
    for _ in 0..6 {
        match t {
            Some(x) if x.name == "Bibliothèque Windows (DLL)" => return "dll",
            Some(x) if x.name == "Archive NSKeyedArchiver (plist)" => t = x.parent(),
            Some(x) if !x.exts.is_empty() => return x.exts[0],
            Some(x) => t = x.parent(),
            None => break,
        }
    }
    "bin"
}

/// Début de l'encodage d'un fichier écrit en base64 dans un texte :
/// « data:image/png;base64,… » ou base64 nu d'une image, d'un PDF.
/// La position rendue suit le préfixe ; le fichier décodé reste à vérifier.
pub(crate) fn base64_start(text: &[u8]) -> Option<usize> {
    let lead = text.iter().take_while(|c| c.is_ascii_whitespace() || **c == b'"').count();
    let t = &text[lead..];
    if t.len() >= 5 && t[..5].eq_ignore_ascii_case(b"data:") {
        let within = &t[..t.len().min(160)];
        let at = within.windows(8).position(|w| w.eq_ignore_ascii_case(b";base64,"))?;
        return Some(lead + at + 8);
    }
    const BARE: &[&[u8]] = &[b"/9j/", b"iVBORw0KGgo", b"R0lGOD", b"JVBERi0", b"UklGR", b"SUkqA", b"TU0AK", b"AAAAGGZ0eXA", b"AAAAHGZ0eXA", b"AAAAIGZ0eXA"];
    BARE.iter().any(|p| t.starts_with(p)).then_some(lead)
}

/// Décode du base64 (standard ou « URL »), blancs ignorés, jusqu'au premier
/// caractère étranger (guillemet, fin de balise). `None` au-delà de `limit` octets.
pub(crate) fn base64_decode(text: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((text.len() / 4 * 3).min(limit));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => break,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() > limit {
                return None;
            }
        }
        acc &= (1 << bits) - 1;
    }
    Some(out)
}

/// Extraits `(position, longueur)` qui portent `len` octets à partir de
/// `skip`, dans un contenu fait des extraits `segs` mis bout à bout.
pub(crate) fn sub_segments(segs: &[(u64, u64)], skip: u64, len: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let (mut skip, mut left) = (skip, len);
    for &(o, l) in segs {
        if left == 0 {
            break;
        }
        if skip >= l {
            skip -= l;
            continue;
        }
        let take = (l - skip).min(left);
        out.push((o + skip, take));
        left -= take;
        skip = 0;
    }
    out
}

/// Lit des extraits du parent (au plus `limit` octets), bout à bout.
pub(crate) fn read_parent(parent: &Volume, node: u32, segs: &[(u64, u64)], limit: u64) -> io::Result<Vec<u8>> {
    let total: u64 = segs.iter().map(|s| s.1).sum::<u64>().min(limit);
    let mut out = vec![0u8; total as usize];
    let mut done = 0usize;
    for &(o, l) in segs {
        if done >= out.len() {
            break;
        }
        let want = (l as usize).min(out.len() - done);
        let mut got = 0;
        while got < want {
            let n = parent.read_node(node, o + got as u64, &mut out[done + got..done + want])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        done += got;
        if got < want {
            break;
        }
    }
    out.truncate(done);
    Ok(out)
}

/// Contenu fabriqué autour d'extraits du parent : un en-tête qui en fait un
/// fichier autonome (BMP pour une image DIB, TIFF pour des pixels bruts,
/// 512 octets nuls pour un PICT), puis les extraits, éventuellement
/// décompressés (zlib). Les octets des extraits ne sont pas modifiés ; la
/// taille annoncée est tenue exactement (complétée de zéros, ou coupée).
pub(crate) struct Assembled {
    pub prefix: Vec<u8>,
    pub segs: Vec<(u64, u64)>,
    pub inflate: bool,
    pub size: u64,
}

impl ChildSource for Assembled {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        let body = self.size.saturating_sub(self.prefix.len() as u64);
        let mut data = read_parent(parent, node, &self.segs, if self.inflate { u64::MAX } else { body })?;
        if self.inflate {
            let mut out = Vec::new();
            // Un flux tronqué rend ce qu'il a pu décoder.
            let _ = flate2::read::ZlibDecoder::new(&data[..]).take(body).read_to_end(&mut out);
            data = out;
        }
        let mut out = Vec::with_capacity(self.size as usize);
        out.extend_from_slice(&self.prefix);
        out.extend(data);
        out.resize(self.size as usize, 0);
        Ok(out)
    }

    fn read_head(&self, parent: &Volume, node: u32, max: usize) -> Option<io::Result<Vec<u8>>> {
        // Fichier entier demandé, ou à décompresser : tout est lu, à la taille exacte.
        if self.inflate || self.size <= max as u64 {
            return Some(self.read_all(parent, node).map(|mut d| {
                d.truncate(max);
                d
            }));
        }
        let want = (max.saturating_sub(self.prefix.len()) as u64).min(self.size.saturating_sub(self.prefix.len() as u64));
        Some(read_parent(parent, node, &self.segs, want).map(|d| {
            let mut out = self.prefix.clone();
            out.extend(d);
            out.truncate(max);
            out
        }))
    }
}

/// En-tête de fichier BMP (14 octets) pour une image DIB, d'après son en-tête
/// DIB : taille totale et position des pixels (après la palette et les masques).
pub(crate) fn bmp_header(dib: &[u8], dib_len: u64) -> Option<Vec<u8>> {
    let hsize = le32(dib, 0) as u64;
    if !matches!(hsize, 12 | 40 | 52 | 56 | 64 | 108 | 124) || dib.len() < 16 {
        return None;
    }
    let (bits, used, compression) = if hsize == 12 { (le16(dib, 10) as u64, 0, 0) } else { (le16(dib, 14) as u64, le32(dib, 32) as u64, le32(dib, 16)) };
    let colors = if used > 0 { used } else if bits <= 8 { 1 << bits } else { 0 };
    let entry = if hsize == 12 { 3 } else { 4 };
    // BI_BITFIELDS avec un en-tête de 40 octets : trois masques après l'en-tête.
    let masks = if hsize == 40 && matches!(compression, 3 | 6) { if compression == 6 { 16 } else { 12 } } else { 0 };
    let offset = 14 + hsize + masks + colors * entry;
    let total = 14 + dib_len;
    if offset > total {
        return None;
    }
    let mut h = b"BM".to_vec();
    h.extend((total.min(u32::MAX as u64) as u32).to_le_bytes());
    h.extend([0u8; 4]);
    h.extend((offset as u32).to_le_bytes());
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_courtes_verifiees() {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpeg.resize(100, 0);
        assert_eq!(embedded_type(&jpeg, 100).map(|t| t.name), Some("JPEG"));
        assert!(embedded_type(&jpeg, 10).is_none(), "trop petit");
        // « MZ » sans en-tête PE, synchronisation MP3, « BM » sans en-tête DIB : rien.
        let mut mz = b"MZ".to_vec();
        mz.resize(200, 7);
        assert!(embedded_type(&mz, 200).is_none());
        let mut mp3 = vec![0xFF, 0xFB, 0x90, 0x00];
        mp3.resize(200, 1);
        assert!(embedded_type(&mp3, 200).is_none());
        let mut bm = b"BM\x40\x00\x00\x00\x00\x00\x00\x00".to_vec();
        bm.resize(200, 3);
        assert!(embedded_type(&bm, 200).is_none());
        let mut pe = b"MZ".to_vec();
        pe.resize(0x80, 0);
        pe[0x3C] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\x00\x00");
        assert_eq!(embedded_type(&pe, 0x80).map(|t| t.name), Some("Exécutable Windows (PE)"));
        // Texte : seulement le SVG.
        assert!(embedded_type(b"bonjour tout le monde, ceci est du texte", 40).is_none());
        assert_eq!(embedded_type(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>", 47).map(|t| t.name), Some("SVG"));
    }

    fn padded(start: &[u8], len: usize) -> Vec<u8> {
        let mut v = start.to_vec();
        v.resize(len, 0);
        v
    }

    /// Ce qu'une application range dans une cellule est reconnu d'après la table,
    /// variantes comprises ; ce qui n'existe que dans un système de fichiers, un
    /// journal ou un disque ne l'est pas, même quand l'en-tête l'imite.
    #[test]
    fn politique_d_incorporation() {
        let kind = |b: &[u8]| embedded_type(&b[..b.len().min(PEEK)], b.len() as u64).map(|t| t.name);
        // Liste de propriétés binaire (bases d'Apple) et sa variante NSKeyedArchiver : « .plist ».
        let bp = padded(b"bplist00\xD1\x01\x02", 64);
        assert_eq!(kind(&bp), Some("Liste de propriétés binaire (bplist)"));
        let mut nska = b"bplist00\xD4\x01\x02\x03\x04".to_vec();
        nska.extend_from_slice(b"X$versionY$archiverT$topX$objects_\x10\x0FNSKeyedArchiver");
        nska.resize(120, 0);
        let t = embedded_type(&nska, 120).unwrap();
        assert_eq!(t.name, "Archive NSKeyedArchiver (plist)");
        assert_eq!(ext_of(Some(t)), "plist");
        // Raccourci (flux d'une liste de raccourcis), PNG d'iPhone : leur extension.
        let lnk = padded(b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46", 200);
        assert_eq!(ext_of(embedded_type(&lnk, 200)), "lnk");
        let mut cgbi = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04CgBI".to_vec();
        cgbi.resize(100, 1);
        let t = embedded_type(&cgbi, 100).unwrap();
        assert_eq!((t.name, ext_of(Some(t))), ("PNG Apple (CgBI)", "png"));
        // Messages vocaux : Opus (Ogg), AMR, SILK, Core Audio.
        assert_eq!(kind(&padded(b"OggS\x00\x02", 80)), Some("Ogg"));
        assert_eq!(kind(&padded(b"#!AMR\n", 80)), Some("AMR"));
        assert_eq!(kind(&padded(b"\x02#!SILK_V3", 80)), Some("Audio SILK"));
        assert_eq!(kind(&padded(b"caff\x00\x01\x00\x00", 80)), Some("Core Audio (CAF)"));
        // Certificat X.509 en DER (trousseaux, magasins de certificats).
        let cert = padded(b"\x30\x82\x01\x0A\x30\x82\x00\xF0\xA0\x03\x02\x01\x02", 270);
        assert_eq!(kind(&cert), Some("Certificat X.509 (DER)"));
        // Artefacts du système, disques et volumes : jamais dans une cellule.
        let regf = {
            let mut r = padded(b"regf", 4096);
            r[0x14] = 1;
            r[0x18] = 5;
            r
        };
        assert!(kind(&regf).is_none(), "ruche");
        assert!(kind(&padded(b"ElfChnk\x00", 4096)).is_none(), "fragment EVTX");
        assert!(kind(&padded(b"\x11\x00\x00\x00SCCA", 600)).is_none(), "Prefetch");
        let mut mbr = vec![0u8; 512];
        mbr[446 + 4] = 7;
        mbr[446 + 8] = 1;
        mbr[446 + 12] = 1;
        mbr[510..].copy_from_slice(b"\x55\xAA");
        assert!(kind(&mbr).is_none(), "table de partitions");
        assert!(kind(&padded(b"LUKS\xBA\xBE\x00\x01", 4096)).is_none(), "volume chiffré");
        assert!(kind(&padded(b"PAGEDU64", 4096)).is_none(), "vidage mémoire");
        assert!(kind(&padded(b"SQLite format 3\x00", 600)).is_some(), "une base dans une base, oui");
        assert!(kind(&padded(b"\x37\x7F\x06\x82", 600)).is_none(), "journal WAL");
        // Signatures courtes non confirmées : rien.
        assert!(kind(&padded(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x00", 64)).is_none(), "ni classe Java ni Mach-O universel");
        assert!(kind(&padded(b"\x1F\x9D\x90", 64)).is_none(), "compress (.Z)");
        assert!(kind(&padded(b"\xFF\x0A", 64)).is_none(), "JPEG XL nu");
    }

    /// Des valeurs quelconques ne passent pas pour des fichiers.
    #[test]
    fn peu_de_faux_positifs() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut hits = Vec::new();
        for i in 0..20_000 {
            let len = 24 + (i % 700);
            let b: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 24) as u8
                })
                .collect();
            if let Some(t) = embedded_type(&b[..b.len().min(PEEK)], len as u64) {
                hits.push(t.name);
            }
        }
        assert!(hits.len() <= 2, "faux positifs : {hits:?}");
        assert!(embedded_type(&[0u8; 512], 512).is_none());
        assert!(embedded_type(&[0xFFu8; 512], 512).is_none());
    }

    #[test]
    fn base64() {
        assert_eq!(base64_decode(b"aGVs\nbG8=", 100).unwrap(), b"hello");
        assert_eq!(base64_decode(b"aGVsbG8\"reste", 100).unwrap(), b"hello");
        assert!(base64_decode(b"aGVsbG8=", 3).is_none());
        assert_eq!(base64_start(b"data:image/png;base64,iVBOR"), Some(22));
        assert_eq!(base64_start(b"  /9j/4AAQ"), Some(2));
        assert_eq!(base64_start(b"du texte ordinaire"), None);
    }

    #[test]
    fn extraits() {
        let segs = [(100, 10), (500, 10), (900, 10)];
        assert_eq!(sub_segments(&segs, 5, 10), vec![(105, 5), (500, 5)]);
        assert_eq!(sub_segments(&segs, 12, 30), vec![(502, 8), (900, 10)]);
    }
}

//! Vérifications de structure : elles confirment les signatures trop courtes
//! pour être sûres, reconnaissent les formats sans signature fixe et
//! distinguent les sous-types d'un format commun.
//!
//! Chaque vérification lit peu (l'en-tête, ou quelques blocs ciblés par
//! `Sample::read`) et ne panique jamais sur des octets incohérents : les
//! lecteurs `le32`… rendent 0 hors limites.

use super::{text, FileType, Sample};
use crate::catalog::{be16, be32, le16, le32, le64, utf16le};

pub(crate) fn find(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w == needle)
}

fn at(s: &Sample, off: usize, bytes: &[u8]) -> bool {
    s.head.get(off..).is_some_and(|h| h.starts_with(bytes))
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|&c| c == 0 || (0x20..0x7F).contains(&c))
}

/// Date FILETIME plausible : entre 1990 et 2100.
fn filetime_ok(v: u64) -> bool {
    (0x01B4_1E2A_18D6_4000..0x022F_7163_7764_0000).contains(&v)
}

// ------------------------------------------------------------- inventaires

/// Ce qu'un conteneur commun contient : noms des entrées d'une archive ZIP,
/// des flux d'un fichier OLE, des tables d'une base SQLite.
#[derive(Default, Debug)]
pub(super) struct Listing {
    pub names: Vec<String>,
    /// Inventaire entier (répertoire lu jusqu'au bout) : l'absence d'une
    /// entrée y prouve quelque chose, et l'extension ne supplée plus.
    pub complete: bool,
    /// Classe COM de l'entrée racine d'un fichier OLE.
    pub clsid: Option<[u8; 16]>,
}

impl Listing {
    /// Motif : nom exact, ou préfixe s'il finit par « / » ou « * » ; casse ignorée.
    fn hit(&self, pattern: &str) -> bool {
        let p = pattern.to_ascii_lowercase();
        let (prefix, exact) = match p.strip_suffix('*') {
            Some(pre) => (pre.to_string(), false),
            None if p.ends_with('/') => (p.clone(), false),
            None => (p.clone(), true),
        };
        self.names.iter().any(|n| {
            let n = n.to_ascii_lowercase();
            if exact {
                n == prefix
            } else {
                n.starts_with(&prefix)
            }
        })
    }
    pub fn has_any(&self, patterns: &[&str]) -> bool {
        patterns.iter().any(|p| self.hit(p))
    }
    pub fn has_all(&self, patterns: &[&str]) -> bool {
        patterns.iter().all(|p| self.hit(p))
    }
}

/// Faut-il en croire l'inventaire du format commun `parent` pour écarter une
/// variante ? Pour les formats sans inventaire, le contenu suffit toujours.
/// Format commun dont les variantes se distinguent par un inventaire.
pub(super) fn has_listing(parent: &FileType) -> bool {
    matches!(parent.name, "ZIP" | "Office 97-2003 (OLE)" | "SQLite")
}

pub(super) fn listing_complete(parent: &FileType, s: &Sample) -> bool {
    match parent.name {
        "ZIP" => s.zip().complete,
        "Office 97-2003 (OLE)" => s.ole().complete,
        "SQLite" => s.sqlite().complete,
        _ => true,
    }
}

/// Entrées d'une archive ZIP : en-têtes locaux visibles dans l'en-tête, puis
/// répertoire central (fin de fichier) quand on peut le lire.
pub(super) fn zip_listing(s: &Sample) -> Listing {
    let mut l = Listing::default();
    let h = s.head;
    let mut p = 0;
    while let Some(i) = h.get(p..).and_then(|r| r.windows(4).position(|w| w == b"PK\x03\x04")) {
        let q = p + i;
        let nlen = le16(h, q + 26) as usize;
        if let Some(name) = h.get(q + 30..q + 30 + nlen) {
            l.names.push(String::from_utf8_lossy(name).into_owned());
        }
        p = q + 4;
        if l.names.len() >= 64 {
            break;
        }
    }
    if let Some((names, whole)) = zip_central(s) {
        l.names.extend(names);
        l.complete = whole;
    }
    l
}

fn zip_central(s: &Sample) -> Option<(Vec<String>, bool)> {
    let len = s.known_len()?;
    // Sans lecture hors de l'en-tête, seulement si le fichier entier y tient.
    if len < 22 || (!s.deep() && len > s.head.len() as u64) {
        return None;
    }
    // La fin du répertoire central est presque toujours dans les 22 derniers
    // octets ; un commentaire peut la reculer de 64 Kio.
    for window in [len.min(4096), len.min(65_557 + 22)] {
        let start = len - window;
        let tail = s.read(start, window as usize)?;
        let Some(i) = (0..=tail.len().saturating_sub(22)).rev().find(|&i| &tail[i..i + 4] == b"PK\x05\x06") else {
            if window == len.min(65_557 + 22) {
                return None;
            }
            continue;
        };
        let eocd = &tail[i..];
        let eocd_pos = start + i as u64;
        let (mut cd_size, mut cd_off, mut cd_end) = (le32(eocd, 12) as u64, le32(eocd, 16) as u64, eocd_pos);
        if eocd_pos >= 20 {
            if let Some(loc) = s.read(eocd_pos - 20, 20).filter(|l| l.starts_with(b"PK\x06\x07")) {
                let z = le64(&loc, 8);
                if let Some(rec) = s.read(z, 56).filter(|r| r.starts_with(b"PK\x06\x06")) {
                    cd_size = le64(&rec, 40);
                    cd_off = le64(&rec, 48);
                    cd_end = z;
                }
            }
        }
        let shift = cd_end.saturating_sub(cd_size).saturating_sub(cd_off);
        let take = cd_size.min(super::READ_MAX as u64) as usize;
        let cd = s.read(cd_off.checked_add(shift)?, take)?;
        let mut names = Vec::new();
        let mut p = 0usize;
        while p + 46 <= cd.len() && &cd[p..p + 4] == b"PK\x01\x02" && names.len() < 50_000 {
            let (nlen, xlen, clen) = (le16(&cd, p + 28) as usize, le16(&cd, p + 30) as usize, le16(&cd, p + 32) as usize);
            names.push(String::from_utf8_lossy(cd.get(p + 46..p + 46 + nlen).unwrap_or(&[])).into_owned());
            p += 46 + nlen + xlen + clen;
        }
        let whole = (cd.len() as u64) == cd_size && p >= cd.len();
        return Some((names, whole));
    }
    None
}

/// Flux et stockages d'un fichier OLE : la chaîne de secteurs du répertoire,
/// suivie dans la table d'allocation (au plus 64 secteurs).
pub(super) fn ole_listing(s: &Sample) -> Listing {
    let mut l = Listing::default();
    let h = s.head;
    if h.len() < 512 || !h.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return l;
    }
    let shift = le16(h, 0x1E) as u32;
    if !(9..=12).contains(&shift) {
        return l;
    }
    let ssz = 1usize << shift;
    let per = (ssz / 4) as u32;
    let sector = |n: u32| -> Option<Vec<u8>> {
        let off = (n as u64 + 1) << shift;
        if !s.deep() && off + ssz as u64 > h.len() as u64 {
            return None;
        }
        s.read(off, ssz).filter(|b| b.len() == ssz)
    };
    let next = |n: u32| -> Option<u32> {
        let fat = le32(h, 0x4C + (n / per) as usize * 4);
        if n / per >= 109 || fat >= 0xFFFF_FFFA {
            return None;
        }
        sector(fat).map(|b| le32(&b, (n % per) as usize * 4))
    };
    let mut cur = le32(h, 0x30);
    for i in 0..64 {
        if cur == 0xFFFF_FFFE {
            l.complete = i > 0;
            break;
        }
        if cur >= 0xFFFF_FFFA {
            break;
        }
        let Some(b) = sector(cur) else { break };
        for (k, e) in b.chunks_exact(128).enumerate() {
            if e[0x42] == 0 {
                continue;
            }
            if i == 0 && k == 0 && e[0x42] == 5 {
                l.clsid = e[0x50..0x60].try_into().ok();
            }
            let nlen = (le16(e, 0x40) as usize).min(64);
            l.names.push(utf16le(&e[..nlen.saturating_sub(2)]));
        }
        match next(cur) {
            Some(n) => cur = n,
            None => break,
        }
    }
    l
}

/// Tables d'une base SQLite : celles de la page 1 quand elle porte tout le
/// schéma, sinon le schéma entier, parcouru dans le fichier.
pub(super) fn sqlite_listing(s: &Sample) -> Listing {
    let mut l = Listing { names: create_table_names(s.head), ..Default::default() };
    let page = match be16(s.head, 16) {
        1 => 65_536,
        n => n as usize,
    };
    if s.head.get(100) == Some(&0x0D) && page >= 512 && page <= s.head.len() {
        l.complete = true;
        return l;
    }
    if let Some(src) = s.src.filter(|_| s.deep()) {
        if let Ok(names) = crate::container::sqlite::table_names(src) {
            l.names = names;
            l.complete = true;
        }
    }
    l
}

/// Noms des tables créées par les instructions « CREATE TABLE » d'un extrait.
fn create_table_names(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 12 < b.len() {
        let Some(i) = b[p..].windows(12).position(|w| w.eq_ignore_ascii_case(b"CREATE TABLE")) else { break };
        let mut q = p + i + 12;
        let skip = |q: &mut usize| {
            while *q < b.len() && b[*q].is_ascii_whitespace() {
                *q += 1;
            }
        };
        skip(&mut q);
        if b.len() > q + 13 && b[q..q + 13].eq_ignore_ascii_case(b"IF NOT EXISTS") {
            q += 13;
            skip(&mut q);
        }
        let name: Vec<u8> = match b.get(q) {
            Some(&c @ (b'"' | b'`' | b'\'')) => b[q + 1..].iter().take_while(|&&x| x != c).copied().collect(),
            Some(b'[') => b[q + 1..].iter().take_while(|&&x| x != b']').copied().collect(),
            _ => b[q..].iter().take_while(|x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'$' | b'.')).copied().collect(),
        };
        if !name.is_empty() && name.len() < 128 {
            let n = String::from_utf8_lossy(&name).into_owned();
            out.push(n.rsplit('.').next().unwrap_or(&n).to_string());
        }
        p = q.max(p + i + 12);
    }
    out
}

// --------------------------------------------------------- exécutables

/// En-tête PE (signature, en-tête COFF, en-tête optionnel), désigné par e_lfanew.
fn pe_header(s: &Sample) -> Option<Vec<u8>> {
    let e = le32(s.head, 0x3C) as u64;
    if !(4..=0x10_0000).contains(&e) {
        return None;
    }
    // En-tête entier si possible ; à défaut, ce que l'en-tête lu en contient.
    let b = s.read(e, 264).or_else(|| s.head.get(e as usize..).map(<[u8]>::to_vec))?;
    b.starts_with(b"PE\0\0").then_some(b)
}

pub(super) fn pe(s: &Sample) -> bool {
    pe_header(s).is_some()
}

/// Exécutable MZ sans en-tête PE (MS-DOS, Windows 16 bits) : en-tête DOS
/// cohérent (taille de l'image, de l'en-tête, table de relocation, mémoire
/// minimale et maximale), image contenue dans le fichier.
pub(super) fn mz_dos(s: &Sample) -> bool {
    let h = s.head;
    let (last, pages, header, reloc) = (le16(h, 2) as u64, le16(h, 4) as u64, le16(h, 8) as u64, le16(h, 0x18) as u64);
    let image = pages.saturating_sub(1) * 512 + if last == 0 { 512 } else { last };
    h.len() >= 64
        && last < 512
        && (1..0x8000).contains(&pages)
        && header >= 2
        && header * 16 <= image
        && (0x1C..0x400).contains(&reloc)
        && le16(h, 0x0A) <= le16(h, 0x0C)
        && s.known_len().is_none_or(|l| image <= l)
        && !pe(s)
}

/// (caractéristiques, sous-système, présence d'un en-tête .NET).
fn pe_fields(s: &Sample) -> Option<(u16, u16, bool)> {
    let b = pe_header(s)?;
    let magic = le16(&b, 24);
    if !matches!(magic, 0x10B | 0x20B) {
        return None;
    }
    let (count, dirs) = if magic == 0x20B { (24 + 108, 24 + 112) } else { (24 + 92, 24 + 96) };
    let clr = le32(&b, count) >= 15 && le32(&b, dirs + 14 * 8) != 0;
    Some((le16(&b, 22), le16(&b, 24 + 68), clr))
}

pub(super) fn pe_efi(s: &Sample) -> bool {
    pe_fields(s).is_some_and(|(_, sub, _)| (10..=13).contains(&sub))
}
pub(super) fn pe_dotnet(s: &Sample) -> bool {
    pe_fields(s).is_some_and(|(_, _, clr)| clr)
}
pub(super) fn pe_dll(s: &Sample) -> bool {
    pe_fields(s).is_some_and(|(c, _, _)| c & 0x2000 != 0)
}
pub(super) fn pe_driver(s: &Sample) -> bool {
    pe_fields(s).is_some_and(|(_, sub, _)| sub == 1)
}

fn elf_type(s: &Sample) -> u16 {
    if s.head.get(5) == Some(&2) {
        be16(s.head, 16)
    } else {
        le16(s.head, 16)
    }
}
pub(super) fn elf_core(s: &Sample) -> bool {
    elf_type(s) == 4
}
pub(super) fn elf_relocatable(s: &Sample) -> bool {
    elf_type(s) == 1
}
pub(super) fn appimage(s: &Sample) -> bool {
    at(s, 8, b"AI\x01") || at(s, 8, b"AI\x02")
}

fn macho_filetype(s: &Sample) -> u32 {
    if s.head.first() == Some(&0xFE) {
        be32(s.head, 12)
    } else {
        le32(s.head, 12)
    }
}
pub(super) fn macho_core(s: &Sample) -> bool {
    macho_filetype(s) == 4
}
pub(super) fn macho_dylib(s: &Sample) -> bool {
    macho_filetype(s) == 6
}

/// CA FE BA BE : binaire Mach-O universel (nombre d'architectures, processeur connu)…
pub(super) fn macho_fat(s: &Sample) -> bool {
    (1..=20).contains(&be32(s.head, 4)) && matches!(be32(s.head, 8) & 0x00FF_FFFF, 7 | 12 | 18)
}
/// … ou classe Java (version de format 45 à 80).
pub(super) fn java_class(s: &Sample) -> bool {
    (45..=80).contains(&be16(s.head, 6))
}

pub(super) fn dex(s: &Sample) -> bool {
    s.head.get(4..7).is_some_and(|v| v.iter().all(u8::is_ascii_digit)) && at(s, 7, b"\0")
}

/// IMG4 / IM4P / IM4M (micrologiciels Apple) : SÉQUENCE DER, puis une IA5String de 4 caractères.
pub(super) fn img4(s: &Sample) -> bool {
    let h = s.head;
    let p = match h.get(1) {
        Some(&n) if n < 0x80 => 2,
        Some(&n) if (0x81..=0x84).contains(&n) => 2 + (n - 0x80) as usize,
        _ => return false,
    };
    h.get(p..p + 2) == Some(b"\x16\x04") && matches!(h.get(p + 2..p + 6), Some(b"IMG4" | b"IM4P" | b"IM4M" | b"IM4R"))
}

pub(super) fn wasm(s: &Sample) -> bool {
    matches!(le32(s.head, 4), 1 | 0x0D)
}

// ----------------------------------------------------------- multimédia

pub(super) fn bmp(s: &Sample) -> bool {
    let size = le32(s.head, 2) as u64;
    matches!(le32(s.head, 14), 12 | 40 | 52 | 56 | 64 | 108 | 124) && size >= 26 && s.known_len().is_none_or(|l| size <= l.saturating_mul(2) + 4096)
}

/// Icône ou curseur : nombre d'images, octet réservé nul, première image après le répertoire.
pub(super) fn ico(s: &Sample) -> bool {
    let n = le16(s.head, 4) as u64;
    let first = le32(s.head, 18) as u64;
    (1..=256).contains(&n) && s.head.get(9) == Some(&0) && first >= 6 + 16 * n && s.known_len().is_none_or(|l| first < l)
}

/// Longueur d'une trame audio MPEG (couches I à III) commençant en `p`.
pub(crate) fn mpeg_frame(h: &[u8], p: usize) -> Option<usize> {
    const BR: [[u32; 15]; 5] = [
        [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
        [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
        [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
        [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ];
    let b = h.get(p..p + 4)?;
    if b[0] != 0xFF || b[1] & 0xE0 != 0xE0 {
        return None;
    }
    let (ver, layer, bri, sri) = ((b[1] >> 3) & 3, (b[1] >> 1) & 3, (b[2] >> 4) as usize, ((b[2] >> 2) & 3) as usize);
    if ver == 1 || layer == 0 || bri == 0 || bri == 15 || sri == 3 {
        return None;
    }
    let pad = ((b[2] >> 1) & 1) as u32;
    let v1 = ver == 3;
    let rate = [[44_100, 48_000, 32_000], [22_050, 24_000, 16_000], [11_025, 12_000, 8_000]][if v1 {
        0
    } else if ver == 2 {
        1
    } else {
        2
    }][sri];
    let row = match (v1, layer) {
        (true, 3) => 0,
        (true, 2) => 1,
        (true, _) => 2,
        (false, 3) => 3,
        (false, _) => 4,
    };
    let br = BR[row][bri] * 1000;
    let len = match layer {
        3 => (12 * br / rate + pad) * 4,
        1 if !v1 => 72 * br / rate + pad,
        _ => 144 * br / rate + pad,
    };
    (len >= 24).then_some(len as usize)
}

/// Trame MP3 cohérente, et la suivante aussi quand l'en-tête lu la contient.
pub(super) fn mp3_frames(s: &Sample) -> bool {
    let Some(n) = mpeg_frame(s.head, 0) else { return false };
    if n + 4 <= s.head.len() {
        mpeg_frame(s.head, n).is_some()
    } else {
        // La trame suivante est hors de l'en-tête : il faut au moins que la première tienne dans le fichier.
        s.known_len().is_none_or(|l| n as u64 <= l)
    }
}

/// Trame AAC ADTS cohérente, et la suivante quand elle est lisible.
pub(super) fn adts(s: &Sample) -> bool {
    let frame = |p: usize| -> Option<usize> {
        let b = s.head.get(p..p + 7)?;
        if b[0] != 0xFF || b[1] & 0xF6 != 0xF0 || (b[2] >> 2) & 0xF >= 13 {
            return None;
        }
        let len = (((b[3] & 3) as usize) << 11) | ((b[4] as usize) << 3) | ((b[5] >> 5) as usize);
        (len >= 7).then_some(len)
    };
    let Some(n) = frame(0) else { return false };
    n + 7 > s.head.len() || frame(n).is_some()
}

/// Flux H.264 brut (Annex B) : jeu de paramètres de séquence d'un profil connu,
/// ou délimiteur d'unité d'accès, puis un autre code de début.
pub(super) fn h264(s: &Sample) -> bool {
    let h = s.head;
    let (Some(&nal), Some(&next)) = (h.get(4), h.get(5)) else { return false };
    let sps = nal & 0x9F == 0x07 && matches!(next, 44 | 66 | 77 | 83 | 86 | 88 | 100 | 110 | 118 | 122 | 128 | 134 | 135 | 138 | 139 | 144 | 244);
    let aud = nal & 0x9F == 0x09 && next & 0x1F == 0x10;
    // Certains encodeurs commencent par leurs réglages (SEI) ; les paramètres de séquence suivent.
    let sei = nal == 0x06 && next <= 5 && h.get(6..h.len().min(2048)).is_some_and(|r| find(r, b"\x00\x00\x01\x67") || find(r, b"\x00\x00\x01\x27"));
    sei || (sps || aud) && h.get(5..h.len().min(256)).is_some_and(|r| find(r, b"\x00\x00\x01"))
}

/// Flux MPEG-4 Part 2 sans conteneur : VOS (B0) suivi d'un objet visuel
/// (B5), ou objet vidéo (00 à 1F) aussitôt suivi d'une couche (VOL, 20 à 2F).
pub(super) fn mpeg4_brut(s: &Sample) -> bool {
    let h = s.head;
    if h.starts_with(b"\x00\x00\x01\xB0") {
        return h.get(5..h.len().min(32)).is_some_and(|r| find(r, b"\x00\x00\x01\xB5"));
    }
    h.len() >= 8 && h[..3] == [0, 0, 1] && h[3] <= 0x1F && h[4..7] == [0, 0, 1] && (0x20..=0x2F).contains(&h[7])
}

/// Image DV : en-tête de section (1F 07 00), quatrième octet 3F ou BF
/// (drapeau 50/60 Hz), et un bloc d'en-tête de sous-code 80 octets plus loin.
pub(super) fn dv(s: &Sample) -> bool {
    let h = s.head;
    h.get(3).is_some_and(|b| b & 0x7F == 0x3F) && h.get(80..83).is_none_or(|b| b[0] >> 5 == 1 && b[1] & 0x0F == 7)
}

pub(super) fn ogg_theora(s: &Sample) -> bool {
    at(s, 28, b"\x80theora")
}

/// Premier paquet d'un flux VP8 en Ogg (« OggVP8 », en-tête de flux).
pub(super) fn ogg_vp8(s: &Sample) -> bool {
    at(s, 28, b"OVP80\x01")
}

pub(super) fn ttf(s: &Sample) -> bool {
    let n = be16(s.head, 4);
    if !(1..=64).contains(&n) {
        return false;
    }
    let sel = 15 - n.leading_zeros() as u16;
    be16(s.head, 6) == 16 << sel && be16(s.head, 8) == sel
}

pub(super) fn netpbm(s: &Sample) -> bool {
    let h = s.head;
    h.len() > 4 && (b'1'..=b'7').contains(&h[1]) && h[2].is_ascii_whitespace() && (h[3].is_ascii_digit() || h[3] == b'#' || h[3].is_ascii_whitespace() || h[1] == b'7' && h[3].is_ascii_uppercase())
}

pub(super) fn dds(s: &Sample) -> bool {
    le32(s.head, 4) == 124
}

pub(super) fn dwg(s: &Sample) -> bool {
    s.head.get(4..6).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
}

pub(super) fn vmware_state(s: &Sample) -> bool {
    matches!(le32(s.head, 0), 0xBED2_BED0 | 0xBAD1_BAD1 | 0xBED2_BED2 | 0xBED3_BED3)
}

// -------------------------------------------------- disques et volumes

/// Table de partitions MBR : quatre entrées cohérentes, dont une au moins utilisée.
pub(super) fn mbr(s: &Sample) -> bool {
    let h = s.head;
    if h.len() < 512 {
        return false;
    }
    let mut used = 0;
    for i in 0..4 {
        let e = &h[446 + i * 16..462 + i * 16];
        if !matches!(e[0], 0x00 | 0x80) {
            return false;
        }
        if e[4] != 0 {
            if le32(e, 8) == 0 || le32(e, 12) == 0 {
                return false;
            }
            used += 1;
        }
    }
    used > 0
}

pub(super) fn boot_sector(s: &Sample) -> bool {
    matches!(le16(s.head, 11), 512 | 1024 | 2048 | 4096) && s.head.get(13).is_some_and(|c| c.is_power_of_two() || *c >= 0xF0) && at(s, 510, b"\x55\xAA")
}

pub(super) fn ext_superblock(s: &Sample) -> bool {
    le32(s.head, 0x400) > 0 && le32(s.head, 0x418) <= 6 && le32(s.head, 0x420) > 0 && le32(s.head, 0x44C) <= 1
}

pub(super) fn xfs(s: &Sample) -> bool {
    let b = be32(s.head, 4);
    b.is_power_of_two() && (512..=65_536).contains(&b)
}

pub(super) fn apfs(s: &Sample) -> bool {
    le32(s.head, 24) & 0xFFFF == 1
}

/// Super-bloc md 1.1 (en tête) : version majeure 1. Le 1.2 (à 4 Kio) n'a que sa signature.
pub(super) fn md_raid(s: &Sample) -> bool {
    !s.head.starts_with(b"\xFC\x4E\x2B\xA9") || le32(s.head, 4) == 1
}

/// Page de reprise du journal $LogFile (NTFS) : tableau de correction et tailles de page cohérents.
pub(super) fn ntfs_logfile(s: &Sample) -> bool {
    let (sys, log) = (le32(s.head, 0x10), le32(s.head, 0x14));
    matches!(le16(s.head, 4), 0x1E | 0x28) && sys.is_power_of_two() && (512..=65_536).contains(&sys) && log.is_power_of_two() && (512..=65_536).contains(&log)
}

/// Enregistrement de la MFT (NTFS) : tableau de correction et tailles cohérents.
pub(super) fn ntfs_mft(s: &Sample) -> bool {
    let (used, alloc) = (le32(s.head, 0x18), le32(s.head, 0x1C));
    matches!(le16(s.head, 4), 0x2A | 0x30) && matches!(le16(s.head, 6), 3 | 9) && matches!(alloc, 1024 | 4096) && used <= alloc && used >= 0x38
}

pub(super) fn ntfs_index(s: &Sample) -> bool {
    le16(s.head, 4) == 0x28 && matches!(le16(s.head, 6), 9 | 3)
}

/// Fichier d'hibernation : le mot-clé est suivi de champs binaires, pas de texte.
pub(super) fn hiberfil(s: &Sample) -> bool {
    s.head.len() >= 16 && s.head[4..16].iter().any(|&c| c == 0 || c >= 0x80)
}

pub(super) fn lime(s: &Sample) -> bool {
    matches!(le32(s.head, 4), 1 | 2)
}

pub(super) fn vss_store(s: &Sample) -> bool {
    s.head.len() >= 32
}

// ------------------------------------------------------ artefacts Windows

/// Fichier $I de la corbeille (Vista et suivants) : date d'effacement
/// plausible, et taille cohérente avec la version quand elle est connue.
pub(super) fn recycle_i(s: &Sample) -> bool {
    let v = le64(s.head, 0);
    if !filetime_ok(le64(s.head, 16)) {
        return false;
    }
    match (v, s.known_len()) {
        (1, Some(l)) => l == 544,
        (2, Some(l)) => {
            let n = le32(s.head, 24) as u64;
            (1..=32_767).contains(&n) && l == 28 + 2 * n
        }
        (1 | 2, None) => true,
        _ => false,
    }
}

/// Liste de raccourcis personnalisée : version 2, et un raccourci LNK dans l'en-tête.
pub(super) fn custom_destinations(s: &Sample) -> bool {
    find(s.head, b"\x4C\x00\x00\x00\x01\x14\x02\x00")
}

/// Nom interne d'une ruche (fin du chemin du fichier d'origine, à l'octet 0x30).
fn hive_tail(s: &Sample) -> String {
    let raw = s.head.get(0x30..0x70).unwrap_or(&[]);
    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    let name = String::from_utf16_lossy(&units).to_lowercase();
    name.rsplit(['\\', '/']).next().unwrap_or("").to_string()
}

macro_rules! hive {
    ($($f:ident => [$($n:expr),*]),* $(,)?) => {
        $(pub(super) fn $f(s: &Sample) -> bool {
            // Nom interne, sinon nom du fichier (copie de ruche sous son nom d'origine).
            let names = [$($n),*];
            names.contains(&hive_tail(s).as_str()) || names.contains(&s.name.to_lowercase().as_str())
        })*
    };
}
hive! {
    hive_sam => ["sam"],
    hive_system => ["system"],
    hive_software => ["software"],
    hive_security => ["security"],
    hive_default => ["default"],
    hive_ntuser => ["ntuser.dat"],
    hive_usrclass => ["usrclass.dat"],
    hive_amcache => ["amcache.hve"],
    hive_bcd => ["bcd", "bcd-template"],
    hive_components => ["components"],
    hive_drivers => ["drivers"],
    hive_syscache => ["syscache.hve"],
}

/// Journal de transactions d'une ruche (.LOG1, .LOG2) : type de fichier non nul.
pub(super) fn hive_log(s: &Sample) -> bool {
    le32(s.head, 0x1C) != 0
}

/// Objet chiffré par DPAPI : version 1, puis le fournisseur DPAPI, au début
/// ou après un court en-tête (fichiers Credentials, Vault).
pub(super) fn dpapi_blob(s: &Sample) -> bool {
    const GUID: &[u8] = b"\x01\x00\x00\x00\xD0\x8C\x9D\xDF\x01\x15\xD1\x11\x8C\x7A\x00\xC0\x4F\xC2\x97\xEB";
    find(&s.head[..s.head.len().min(160)], GUID)
}

/// Clé maîtresse DPAPI : version 2, puis son GUID en UTF-16.
pub(super) fn dpapi_masterkey(s: &Sample) -> bool {
    let Some(g) = s.head.get(12..84) else { return false };
    let text = utf16le(g);
    let b = text.as_bytes();
    le32(s.head, 0) == 2 && b.len() == 36 && b.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

// -------------------------------------------------------------- Unix

/// Journal de connexions utmp / wtmp / btmp (glibc, enregistrements de 384 octets).
pub(super) fn utmp(s: &Sample) -> bool {
    let h = s.head;
    h.len() >= 384 && (0..=9).contains(&le16(h, 0)) && le16(h, 2) == 0 && printable(&h[8..40]) && printable(&h[44..76]) && s.known_len().is_none_or(|l| l % 384 == 0)
}

/// Fichier de comptes Unix, sous son nom habituel : des lignes « nom:champ:… »
/// d'au moins quatre champs (une configuration « APT::… » n'en est pas une).
pub(super) fn unix_accounts(s: &Sample) -> bool {
    const NAMES: &[&str] = &["passwd", "shadow", "group", "gshadow", "master.passwd", "passwd-", "shadow-", "group-", "gshadow-"];
    if !NAMES.contains(&s.name.to_lowercase().as_str()) {
        return false;
    }
    let t = text::lowered(s.head, 512);
    let first = t.lines().next().unwrap_or("");
    first.split(':').count() >= 4 && first.split(':').next().is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || "_-.$+".contains(c)))
}

pub(super) fn tar_v7(s: &Sample) -> bool {
    crate::container::tar::is_header(s.head)
}

/// LZMA « alone » : aucune signature, seulement des propriétés plausibles.
pub(super) fn lzma_alone(s: &Sample) -> bool {
    matches!(s.ext, "lzma" | "tlz") && s.head.len() >= 13 && s.head[0] < 225 && le32(s.head, 1).is_power_of_two()
}

pub(super) fn bzip2(s: &Sample) -> bool {
    s.head.get(3).is_some_and(|c| (b'1'..=b'9').contains(c)) && at(s, 4, b"\x31\x41\x59\x26\x53\x59")
}

pub(super) fn berkeley_db(s: &Sample) -> bool {
    let (v, p) = if at(s, 12, b"\x00") { (be32(s.head, 16), be32(s.head, 20)) } else { (le32(s.head, 16), le32(s.head, 20)) };
    (2..=12).contains(&v) && p.is_power_of_two() && (512..=65_536).contains(&p)
}

pub(super) fn java_keystore(s: &Sample) -> bool {
    matches!(be32(s.head, 4), 1 | 2)
}

// ------------------------------------------------------------ Android

/// XML binaire Android (manifeste et ressources compilés) : suivi d'un bloc de chaînes.
pub(super) fn android_xml(s: &Sample) -> bool {
    at(s, 8, b"\x01\x00\x1C\x00")
}
pub(super) fn android_arsc(s: &Sample) -> bool {
    at(s, 12, b"\x01\x00\x1C\x00")
}

// ------------------------------------------------------ Apple

pub(super) fn ns_keyed_archive(s: &Sample) -> bool {
    find(s.head, b"NSKeyedArchiver") || find(s.head, b"$archiver")
}

// ------------------------------------------------------- DER et clés

/// Longueur DER à la position `p` : (longueur, octets de l'en-tête de longueur).
fn der_len(h: &[u8], p: usize) -> Option<(usize, usize)> {
    let b = *h.get(p)?;
    if b < 0x80 {
        return Some((b as usize, 1));
    }
    let n = (b & 0x7F) as usize;
    if !(1..=4).contains(&n) {
        return None;
    }
    let mut v = 0usize;
    for i in 0..n {
        v = (v << 8) | *h.get(p + 1 + i)? as usize;
    }
    Some((v, 1 + n))
}

/// Début du contenu de la SÉQUENCE DER de tête.
fn der_body(h: &[u8]) -> Option<usize> {
    if h.first() != Some(&0x30) {
        return None;
    }
    let (len, n) = der_len(h, 1)?;
    (len >= 8).then_some(1 + n)
}

const OID_PKCS7_DATA: &[u8] = b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01";
const OID_PKCS7_SIGNED: &[u8] = b"\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x02";

/// PKCS#12 (.pfx, .p12) : version 3, puis un contenu PKCS#7 « data ».
pub(super) fn pkcs12(s: &Sample) -> bool {
    let Some(p) = der_body(s.head) else { return false };
    s.head.get(p..p + 3) == Some(b"\x02\x01\x03") && s.head.get(p + 3) == Some(&0x30) && find(&s.head[p..s.head.len().min(p + 40)], OID_PKCS7_DATA)
}

/// PKCS#7 signé (catalogues .cat, signatures .p7s, Authenticode) : OID signedData d'emblée.
pub(super) fn pkcs7(s: &Sample) -> bool {
    der_body(s.head).is_some_and(|p| s.head.get(p..p + OID_PKCS7_SIGNED.len()) == Some(OID_PKCS7_SIGNED))
}

/// Certificat X.509 en DER : SÉQUENCE, SÉQUENCE tbsCertificate, version explicite.
pub(super) fn x509_der(s: &Sample) -> bool {
    let Some(p) = der_body(s.head) else { return false };
    if s.head.get(p) != Some(&0x30) {
        return false;
    }
    let Some((_, n)) = der_len(s.head, p + 1) else { return false };
    let q = p + 1 + n;
    matches!(s.head.get(q..q + 5), Some([0xA0, 0x03, 0x02, 0x01, 0..=2]))
}

/// Message OpenPGP binaire : paquet de clé de session (chiffrement à clé
/// publique ou symétrique), à l'ancien ou au nouveau format.
pub(super) fn openpgp(s: &Sample) -> bool {
    let h = s.head;
    let Some(&tag) = h.first() else { return false };
    let (kind, body) = if tag & 0xC0 == 0x80 {
        let lt = tag & 3;
        ((tag >> 2) & 0xF, 1 + [1usize, 2, 4, 0][lt as usize])
    } else if tag & 0xC0 == 0xC0 {
        let b = h.get(1).copied().unwrap_or(0xFF);
        (
            tag & 0x3F,
            if b < 192 {
                2
            } else if b < 224 {
                3
            } else if b == 255 {
                6
            } else {
                return false;
            },
        )
    } else {
        return false;
    };
    match kind {
        // Clé de session chiffrée par clé publique : version 3, identifiant de clé, algorithme RSA, Elgamal, ECDH.
        1 => h.get(body) == Some(&3) && matches!(h.get(body + 9), Some(1 | 2 | 16 | 18)),
        // Clé de session chiffrée par mot de passe : version 4 ou 5, algorithme symétrique, S2K.
        3 => matches!(h.get(body), Some(4 | 5)) && h.get(body + 1).is_some_and(|a| (1..=13).contains(a)) && matches!(h.get(body + 2), Some(0 | 1 | 3)),
        _ => false,
    }
}

/// Clé OpenPGP binaire (trousseau `trusted.gpg`, `pubring.gpg`, clé exportée) :
/// paquet de clé publique ou secrète, version 3 à 6, date de création plausible,
/// algorithme connu.
pub(super) fn openpgp_key(s: &Sample) -> bool {
    let h = s.head;
    let Some(&tag) = h.first() else { return false };
    let (kind, body) = if tag & 0xC0 == 0x80 {
        ((tag >> 2) & 0xF, 1 + [1usize, 2, 4, 0][(tag & 3) as usize])
    } else if tag & 0xC0 == 0xC0 {
        let b = h.get(1).copied().unwrap_or(0xFF);
        (
            tag & 0x3F,
            if b < 192 {
                2
            } else if b < 224 {
                3
            } else if b == 255 {
                6
            } else {
                return false;
            },
        )
    } else {
        return false;
    };
    if !matches!(kind, 5 | 6) || !matches!(h.get(body), Some(3..=6)) {
        return false;
    }
    let created = be32(h, body + 1);
    let algo = if h.get(body) == Some(&3) { h.get(body + 7) } else { h.get(body + 5) };
    (631_152_000..4_102_444_800).contains(&created) && matches!(algo, Some(1 | 2 | 3 | 16 | 17 | 18 | 19 | 22 | 25 | 27 | 28))
}

// --------------------------------------------------- variantes ZIP / OLE

macro_rules! listing {
    ($($f:ident : $which:ident => [$($n:expr),*]),* $(,)?) => {
        $(pub(super) fn $f(s: &Sample) -> bool { s.$which().has_any(&[$($n),*]) })*
    };
}
listing! {
    zip_docx: zip => ["word/"],
    zip_xlsx: zip => ["xl/"],
    zip_pptx: zip => ["ppt/"],
    zip_vsdx: zip => ["visio/"],
    zip_xps: zip => ["FixedDocSeq.fdseq", "FixedDocumentSequence.fdseq"],
    zip_apk: zip => ["AndroidManifest.xml", "classes.dex"],
    zip_aab: zip => ["BundleConfig.pb"],
    zip_jar: zip => ["META-INF/MANIFEST.MF"],
    zip_ipa: zip => ["Payload/"],
    zip_appx: zip => ["AppxManifest.xml", "AppxBlockMap.xml", "AppxMetadata/"],
    zip_iwork: zip => ["Index/Document.iwa", "Index.zip"],
    zip_aff4: zip => ["information.turtle"],
    zip_kmz: zip => ["doc.kml"],
    zip_pkpass: zip => ["pass.json"],
    ole_word: ole => ["WordDocument"],
    ole_excel: ole => ["Workbook", "Book"],
    ole_ppt: ole => ["PowerPoint Document"],
    ole_visio: ole => ["VisioDocument"],
    ole_publisher: ole => ["Quill"],
    ole_thumbs: ole => ["Catalog"],
    ole_jumplist: ole => ["DestList"],
    ole_encrypted: ole => ["EncryptedPackage", "EncryptionInfo"],
}

/// Fichier OpenDocument ou EPUB : l'entrée « mimetype », stockée en premier,
/// et son contenu juste après.
pub(super) fn zip_odf(s: &Sample) -> bool {
    find(s.head, b"mimetypeapplication/vnd.oasis.opendocument")
}
pub(super) fn zip_epub(s: &Sample) -> bool {
    find(s.head, b"mimetypeapplication/epub+zip")
}

pub(super) fn ole_msg(s: &Sample) -> bool {
    let utf16 = |x: &str| -> Vec<u8> { x.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
    find(s.head, &utf16("__substg1.0_")) || find(s.head, &utf16("__properties_version1.0")) || s.ole().has_any(&["__substg1.0_*", "__properties_version1.0"])
}

/// Installateur Windows (MSI, MSP, MST) : classe COM de l'entrée racine.
pub(super) fn ole_msi(s: &Sample) -> bool {
    s.ole().clsid.is_some_and(|c| c[0] == 0x84 || c[0] == 0x86 || c[0] == 0x82)
        && s.ole().clsid.is_some_and(|c| c[1..] == *b"\x10\x0C\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46")
}

// ------------------------------------------------- bases d'applications

macro_rules! tables {
    ($($f:ident => [$($n:expr),*]),* $(,)?) => {
        $(pub(super) fn $f(s: &Sample) -> bool { s.sqlite().has_all(&[$($n),*]) })*
    };
}
tables! {
    db_apple_messages => ["chat_message_join", "handle", "message"],
    db_ios_calls => ["ZCALLRECORD"],
    db_ios_contacts => ["ABPerson", "ABMultiValue"],
    db_apple_knowledge => ["ZOBJECT", "ZSTRUCTUREDMETADATA"],
    db_apple_interactions => ["ZINTERACTIONS", "ZCONTACTS"],
    db_apple_notes => ["ZICCLOUDSYNCINGOBJECT"],
    db_ios_whatsapp => ["ZWAMESSAGE", "ZWACHATSESSION"],
    db_ios_backup => ["Files", "Properties"],
    db_mac_quarantine => ["LSQuarantineEvent"],
    db_mac_tcc => ["access", "admin"],
    db_android_sms => ["sms", "pdu", "threads"],
    db_android_contacts => ["raw_contacts", "contacts", "data"],
    db_android_calls => ["calls"],
    db_whatsapp_contacts => ["wa_contacts"],
    db_telegram => ["users", "dialogs", "messages_v2"],
    db_win_timeline => ["Activity", "ActivityOperation"],
    db_win_notifications => ["Notification", "NotificationHandler"],
}

// Bases des navigateurs : leurs tables, d'une version à l'autre.
tables! {
    db_chromium_favicons => ["favicons", "favicon_bitmaps", "icon_mapping"],
    db_chromium_cookies => ["cookies", "meta"],
    db_chromium_shortcuts => ["omni_box_shortcuts"],
    db_firefox_places => ["moz_places", "moz_historyvisits"],
    db_firefox_favicons => ["moz_icons", "moz_pages_w_icons"],
    db_firefox_cookies => ["moz_cookies"],
    db_firefox_downloads => ["moz_downloads"],
    db_safari_history => ["history_items", "history_visits"],
    db_safari_favicons => ["icon_info", "page_url"],
    db_webkit_cache => ["cfurl_cache_response"],
}

/// Onglets de Safari : onglets iCloud (CloudTabs.db), ou onglets de Safari sous iOS (BrowserState.db).
pub(super) fn db_safari_tabs(s: &Sample) -> bool {
    let l = s.sqlite();
    l.has_all(&["cloud_tabs", "cloud_tab_devices"]) || l.has_all(&["tabs", "tab_sessions"])
}

/// Session de Chromium (SNSS) : version 1 à 4 du format.
pub(super) fn snss(s: &Sample) -> bool {
    matches!(le32(s.head, 4), 1..=4)
}

/// Favoris de Chromium (Bookmarks, Bookmarks.bak) : racines des favoris dans le JSON.
pub(super) fn chromium_bookmarks(s: &Sample) -> bool {
    text::contains_any(s.head, &["\"roots\""]) && text::contains_any(s.head, &["\"bookmark_bar\"", "\"checksum\""])
}

/// History de Chromium : adresses et visites, et l'une des tables propres à cette base.
pub(super) fn db_chromium_history(s: &Sample) -> bool {
    let l = s.sqlite();
    l.has_all(&["urls", "visits"]) && l.has_any(&["keyword_search_terms", "visit_source", "segments", "downloads"])
}

/// Top Sites de Chromium : table `top_sites` (ou `thumbnails` des anciennes versions) et `meta`.
pub(super) fn db_chromium_top_sites(s: &Sample) -> bool {
    let l = s.sqlite();
    l.has_all(&["meta"]) && l.has_any(&["top_sites", "thumbnails"])
}

/// Début du JSON qu'un fichier jsonlz4 de Firefox compresse : « mozLz40 »,
/// taille décompressée, puis un bloc LZ4 décodé tant que l'en-tête lu suffit.
fn mozlz4_prefix(s: &Sample) -> Vec<u8> {
    let Some(body) = s.head.get(12..) else { return Vec::new() };
    let mut out: Vec<u8> = Vec::with_capacity(8192);
    let mut p = 0usize;
    let ext = |p: &mut usize, mut n: usize| -> Option<usize> {
        if n == 15 {
            loop {
                let b = *body.get(*p)?;
                *p += 1;
                n += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    while out.len() < 8192 {
        let Some(&token) = body.get(p) else { break };
        p += 1;
        let Some(lit) = ext(&mut p, (token >> 4) as usize) else { break };
        let take = lit.min(body.len().saturating_sub(p));
        out.extend_from_slice(&body[p..p + take]);
        p += take;
        if take < lit || p + 2 > body.len() {
            break;
        }
        let off = le16(body, p) as usize;
        p += 2;
        let Some(m) = ext(&mut p, (token & 15) as usize) else { break };
        if off == 0 || off > out.len() {
            break;
        }
        for _ in 0..m + 4 {
            let c = out[out.len() - off];
            out.push(c);
        }
    }
    out
}

/// Session de Firefox (sessionstore, recovery, previous, upgrade).
pub(super) fn mozlz4_session(s: &Sample) -> bool {
    let t = mozlz4_prefix(s);
    find(&t, b"\"sessionrestore\"") || (t.starts_with(b"{") && find(&t, b"\"windows\":["))
}

/// Sauvegarde des favoris de Firefox (bookmarkbackups) : la racine des favoris.
pub(super) fn mozlz4_bookmarks(s: &Sample) -> bool {
    let t = mozlz4_prefix(s);
    find(&t, b"\"root________\"") || find(&t, b"\"placesRoot\"")
}

pub(super) fn db_apple_photos(s: &Sample) -> bool {
    let l = s.sqlite();
    l.has_any(&["ZASSET", "ZGENERICASSET"]) && l.has_any(&["ZADDITIONALASSETATTRIBUTES"])
}

/// msgstore.db de WhatsApp (Android) : ancien schéma (messages, chat_list) ou nouveau (message, chat, jid).
pub(super) fn db_android_whatsapp(s: &Sample) -> bool {
    let l = s.sqlite();
    l.has_all(&["messages", "chat_list"]) || l.has_all(&["message", "chat", "jid"])
}

// ------------------------------------------------------- textes

macro_rules! text_starts {
    ($($f:ident => [$($n:expr),*]),* $(,)?) => {
        $(pub(super) fn $f(s: &Sample) -> bool { text::starts_any(s.head, &[$($n),*]) })*
    };
}
macro_rules! text_contains {
    ($($f:ident => [$($n:expr),*]),* $(,)?) => {
        $(pub(super) fn $f(s: &Sample) -> bool { text::contains_any(s.head, &[$($n),*]) })*
    };
}
text_starts! {
    reg_export => ["windows registry editor version", "regedit4"],
    vcard => ["begin:vcard"],
    icalendar => ["begin:vcalendar"],
    zone_identifier => ["[zonetransfer]"],
    netscape_cookies => ["# netscape http cookie file", "# http cookie file"],
}
text_contains! {
    plist_xml => ["<!doctype plist", "<plist"],
    task_xml => ["schemas.microsoft.com/windows/2004/02/mit/task"],
    wlan_profile => ["<wlanprofile"],
    unattend_xml => ["urn:schemas-microsoft-com:unattend"],
    android_prefs => ["<map>", "<map />", "<map/>"],
    kml => ["<kml"],
    xbel => ["<xbel"],
    netscape_bookmarks => ["<!doctype netscape-bookmark-file-1>"],
    rdp_file => ["full address:s:"],
    setupapi_log => ["[device install", "[boot session", ">>>  ["],
}

// ------------------------------------------------------------- pair à pair

/// Dictionnaire bencodé (BitTorrent) : syntaxe tenue jusqu'au bout de
/// l'en-tête. S'il s'y termine, le fichier s'arrête là (fin de ligne admise).
pub(super) fn bencode(s: &Sample) -> bool {
    let Some(a) = crate::p2p::bencode::examiner(s.head) else { return false };
    if !a.complet {
        return true;
    }
    let apres = &s.head[s.head.len() - a.reste..];
    apres.len() <= 2 && apres.iter().all(u8::is_ascii_whitespace) && s.known_len().is_none_or(|l| l == s.head.len() as u64)
}

fn apercu(s: &Sample) -> crate::p2p::bencode::Apercu {
    crate::p2p::bencode::examiner(s.head).unwrap_or_default()
}

/// Torrent : les clés de ses métadonnées (BEP 3, 12, 5) ; un début coupé
/// avant elles, par celles qui les précèdent dans l'ordre des clés.
pub(super) fn torrent(s: &Sample) -> bool {
    let a = apercu(s);
    a.a("info") || a.a("announce") || a.a("announce-list") || (!a.complet && ["created by", "creation date", "comment", "encoding"].iter().any(|k| a.a(k)))
}

/// Reprise de libtorrent : `file-format` le dit.
pub(super) fn fastresume(s: &Sample) -> bool {
    s.ext == "fastresume" || apercu(s).courte("file-format").is_some_and(|v| v.starts_with(b"libtorrent resume file"))
}

/// Reprises de Deluge : des empreintes d'info (40 caractères hexadécimaux) pour clés.
pub(super) fn deluge_fastresume(s: &Sample) -> bool {
    let a = apercu(s);
    !a.cles.is_empty() && a.cles.iter().all(|k| k.len() == 40 && k.iter().all(u8::is_ascii_hexdigit))
}

/// Reprises de uTorrent : une clé par fichier .torrent.
pub(super) fn utorrent_resume(s: &Sample) -> bool {
    apercu(s).cles.iter().any(|k| k.len() > 8 && k.to_ascii_lowercase().ends_with(b".torrent"))
}

/// Reprise de Transmission : ses dates et son dossier.
pub(super) fn transmission_resume(s: &Sample) -> bool {
    let a = apercu(s);
    s.ext == "resume" || (a.a("added-date") && ["activity-date", "corrupt", "destination", "bandwidth-priority", "done-date"].iter().any(|k| a.a(k)))
}

pub(super) fn emule_known(s: &Sample) -> bool {
    crate::p2p::emule::verif::known(s.head)
}
pub(super) fn emule_part(s: &Sample) -> bool {
    crate::p2p::emule::verif::part_met(s.head)
}
pub(super) fn emule_server(s: &Sample) -> bool {
    crate::p2p::emule::verif::server(s.head)
}
pub(super) fn emule_clients(s: &Sample) -> bool {
    crate::p2p::emule::verif::clients(s.head, s.len)
}
pub(super) fn emule_amis(s: &Sample) -> bool {
    crate::p2p::emule::verif::amis(s.head)
}
pub(super) fn emule_annules(s: &Sample) -> bool {
    crate::p2p::emule::verif::annules(s.head, s.len)
}
pub(super) fn emule_recherches(s: &Sample) -> bool {
    crate::p2p::emule::verif::recherches(s.head)
}
pub(super) fn emule_aich(s: &Sample) -> bool {
    crate::p2p::emule::verif::aich(s.head, s.len)
}

/// Un `.met` d'eMule : l'un des formats ci-dessus.
pub(super) fn emule_met(s: &Sample) -> bool {
    emule_known(s) || emule_part(s) || emule_server(s) || emule_clients(s) || emule_amis(s) || emule_annules(s) || emule_recherches(s) || emule_aich(s)
}

/// `preferences.dat` d'eMule : courte, et l'empreinte de l'utilisateur porte
/// les deux octets qu'eMule y fixe (14 au rang 5, 111 au rang 14).
pub(super) fn emule_preferences(s: &Sample) -> bool {
    (17..=128).contains(&s.len) && s.head.len() >= 17 && s.head[6] == 14 && s.head[15] == 111
}

pub(super) fn emule_collection(s: &Sample) -> bool {
    crate::p2p::emule::verif::collection(s.head)
}

pub(super) fn kad_noeuds(s: &Sample) -> bool {
    crate::p2p::emule::verif::kad_noeuds(s.head, s.len)
}

/// `preferencesKad.dat` : adresse, deux octets, identifiant, et parfois un octet nul.
pub(super) fn kad_prefs(s: &Sample) -> bool {
    (22..=23).contains(&s.len) && s.head.get(22).is_none_or(|&b| b == 0)
}

/// Téléchargement de Shareaza : « SDL », puis une version plausible.
pub(super) fn shareaza_sd(s: &Sample) -> bool {
    (1..=1000).contains(&le32(s.head, 3))
}

/// Objets Java sérialisés (LimeWire, FrostWire).
pub(super) fn java_serialise(s: &Sample) -> bool {
    s.head.starts_with(b"\xAC\xED\x00\x05")
}

/// Objets Python sérialisés (pickle) : protocole 2 et suivants, ou texte (0).
pub(super) fn pickle(s: &Sample) -> bool {
    (s.head.first() == Some(&0x80) && s.head.get(1).is_some_and(|v| (2..=5).contains(v))) || s.head.starts_with(b"(dp") || s.head.starts_with(b"(lp")
}

/// Texte fait de liens eD2k ou magnet.
pub(super) fn liens_p2p(s: &Sample) -> bool {
    crate::p2p::liens::est_liste_de_liens(&text::lowered(s.head, 4096))
}

/// Réglages d'eMule ou d'aMule : leur section « [eMule] ».
pub(super) fn emule_ini(s: &Sample) -> bool {
    text::lowered(s.head, 4096).lines().any(|l| l.trim() == "[emule]")
}

/// File d'attente de DC++ (et de ses dérivés).
pub(super) fn dcpp_queue(s: &Sample) -> bool {
    text::contains_any(s.head, &["<downloads"]) && text::contains_any(s.head, &["<download target="])
}

/// Liste de fichiers partagés de DC++.
pub(super) fn dcpp_filelist(s: &Sample) -> bool {
    text::contains_any(s.head, &["<filelisting"])
}

/// Réglages de Transmission.
pub(super) fn transmission_json(s: &Sample) -> bool {
    text::contains_any(s.head, &["\"download-dir\""]) && text::contains_any(s.head, &["\"peer-port\""])
}

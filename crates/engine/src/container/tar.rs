//! Archives sans compression propre : TAR (ustar, GNU, pax), ar (paquets
//! .deb, bibliothèques statiques), cpio (newc, odc) et l'enveloppe des
//! paquets RPM. Chaque fichier y est stocké d'un seul tenant : l'objet enfant
//! est un extrait du parent, sans copie.

use std::collections::HashMap;
use std::sync::Arc;

use super::{split_path, Child, ChildData, Listing, MAX_CHILDREN};
use crate::catalog::{be32, F_EMBED_RAW, F_SYMLINK};
use crate::source::{read_vec, ImageSource};

// --------------------------------------------------------------------- TAR

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Nombre octal ASCII, ou binaire « base 256 » si le premier octet a son bit fort.
fn number(b: &[u8]) -> u64 {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        return b[1..].iter().fold(0u64, |v, &c| v.wrapping_shl(8) | c as u64);
    }
    let s = cstr(b);
    u64::from_str_radix(s.trim_matches(|c: char| c == ' ' || c == '\0'), 8).unwrap_or(0)
}

/// En-tête TAR valide : somme de contrôle exacte (le champ compté en espaces).
pub fn is_header(h: &[u8]) -> bool {
    if h.len() < 512 || h[..512].iter().all(|&c| c == 0) {
        return false;
    }
    let stored = number(&h[148..156]);
    let sum: u64 = h[..512].iter().enumerate().map(|(i, &c)| if (148..156).contains(&i) { 32 } else { c as u64 }).sum();
    stored == sum
}

/// Enregistrements pax : « longueur clé=valeur\n ».
fn pax(data: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut p = 0;
    while p < data.len() {
        let Some(sp) = data[p..].iter().position(|&c| c == b' ') else { break };
        let Ok(n) = std::str::from_utf8(&data[p..p + sp]).unwrap_or("").parse::<usize>() else { break };
        if n == 0 || p + n > data.len() {
            break;
        }
        let rec = String::from_utf8_lossy(&data[p + sp + 1..p + n]).trim_end_matches('\n').to_string();
        if let Some((k, v)) = rec.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        }
        p += n;
    }
    out
}

fn pax_time(v: Option<&String>) -> Option<i64> {
    v.and_then(|s| s.split('.').next()).and_then(|s| s.parse().ok())
}

pub fn tar_listing(src: &dyn ImageSource) -> Result<Listing, String> {
    let len = src.len();
    let mut pos = 0u64;
    let mut children = Vec::new();
    let mut notes = Vec::new();
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut ext: HashMap<String, String> = HashMap::new();
    let mut global: HashMap<String, String> = HashMap::new();
    // Fichiers déjà vus, pour les liens physiques : chemin → (position, taille).
    let mut seen: HashMap<String, (u64, u64)> = HashMap::new();
    while pos + 512 <= len {
        if children.len() >= MAX_CHILDREN {
            notes.push(trf!("plus de {MAX_CHILDREN} entrées : la suite est ignorée", "more than {MAX_CHILDREN} entries: the rest is ignored"));
            break;
        }
        let h = read_vec(src, pos, 512).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if h.iter().all(|&c| c == 0) {
            break; // fin d'archive
        }
        if !is_header(&h) {
            notes.push(trf!("en-tête invalide à l'octet {pos} : lecture arrêtée", "invalid header at byte {pos}: reading stopped"));
            break;
        }
        let kind = h[156];
        let mut size = number(&h[124..136]);
        let data = pos + 512;
        let padded = size.div_ceil(512) * 512;
        let take_data = |n: u64| read_vec(src, data, n.min(1 << 20) as usize).unwrap_or_default();
        match kind {
            b'L' => {
                long_name = Some(cstr(&take_data(size)));
                pos = data + padded;
                continue;
            }
            b'K' => {
                long_link = Some(cstr(&take_data(size)));
                pos = data + padded;
                continue;
            }
            b'x' | b'X' => {
                ext = pax(&take_data(size));
                pos = data + padded;
                continue;
            }
            b'g' => {
                global.extend(pax(&take_data(size)));
                pos = data + padded;
                continue;
            }
            _ => {}
        }
        let get = |k: &str| ext.get(k).or_else(|| global.get(k));
        let ustar = &h[257..262] == b"ustar";
        let prefix = if ustar && &h[257..263] == b"ustar\0" { cstr(&h[345..500]) } else { String::new() };
        let mut name = cstr(&h[0..100]);
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        let name = get("path").cloned().or(long_name.take()).unwrap_or(name);
        let link = get("linkpath").cloned().or(long_link.take()).unwrap_or_else(|| cstr(&h[157..257]));
        if let Some(s) = get("size").and_then(|s| s.parse().ok()) {
            size = s;
        }
        let padded = size.div_ceil(512) * 512;
        let mut modified = Some(number(&h[136..148]) as i64);
        modified = pax_time(get("mtime")).or(modified);
        // Ancien format GNU : dates d'accès et de changement à la place du préfixe.
        let gnu = &h[257..265] == b"ustar  \0";
        let accessed = pax_time(get("atime")).or_else(|| gnu.then(|| number(&h[345..357]) as i64).filter(|&t| t > 0));
        let created = pax_time(get("ctime")).or_else(|| gnu.then(|| number(&h[357..369]) as i64).filter(|&t| t > 0));
        ext.clear();
        let path = split_path(&name);
        if !path.is_empty() {
            let mut child = match kind {
                b'5' => Child::dir(path),
                b'2' => {
                    let mut c = Child::file(path, link.len() as u64, ChildData::Inline(Arc::from(link.clone().into_bytes())));
                    c.flags = F_SYMLINK;
                    c
                }
                b'1' => match seen.get(&link) {
                    Some(&(o, l)) => Child::file(path, l, ChildData::Slice(vec![(o, l)])),
                    None => {
                        let mut c = Child::file(path, link.len() as u64, ChildData::Inline(Arc::from(link.clone().into_bytes())));
                        c.flags = F_SYMLINK;
                        c
                    }
                },
                b'0' | 0 | b'7' => {
                    seen.insert(name.clone(), (data, size));
                    Child::file(path, size, ChildData::Slice(vec![(data, size)]))
                }
                b'S' => {
                    // Fichier creux GNU : la carte des zones n'est pas interprétée.
                    let mut c = Child::file(path, size, ChildData::Slice(vec![(data, size)]));
                    c.flags = F_EMBED_RAW;
                    c
                }
                // Périphériques, tubes, étiquettes de volume : rien à lire.
                _ => Child::file(path, 0, ChildData::None),
            };
            (child.modified, child.accessed, child.created) = (modified, accessed, created);
            children.push(child);
        }
        pos = data + if matches!(kind, b'1' | b'2' | b'3' | b'4' | b'5' | b'6') { 0 } else { padded };
    }
    if pos > len {
        notes.push(tr!("archive tronquée : le dernier fichier est incomplet", "truncated archive: the last file is incomplete").into());
    }
    Ok(Listing { format: "TAR", children, notes })
}

// ---------------------------------------------------------------------- ar

pub fn ar_listing(src: &dyn ImageSource) -> Result<Listing, String> {
    let len = src.len();
    let mut pos = 8u64;
    let mut children = Vec::new();
    let mut notes = Vec::new();
    let mut names: Vec<u8> = Vec::new();
    while pos + 60 <= len && children.len() < MAX_CHILDREN {
        let h = read_vec(src, pos, 60).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if &h[58..60] != b"`\n" {
            notes.push(trf!("en-tête invalide à l'octet {pos} : lecture arrêtée", "invalid header at byte {pos}: reading stopped"));
            break;
        }
        let field = |a: usize, b: usize| String::from_utf8_lossy(&h[a..b]).trim().to_string();
        let raw = field(0, 16);
        let size: u64 = field(48, 58).parse().unwrap_or(0);
        let mtime: Option<i64> = field(16, 28).parse().ok();
        let mut data = pos + 60;
        let mut dsize = size;
        let name = if raw == "//" {
            // Table des noms longs (GNU).
            names = read_vec(src, data, size.min(1 << 24) as usize).unwrap_or_default();
            None
        } else if raw == "/" || raw == "/SYM64/" || raw.starts_with("__.SYMDEF") {
            Some("(table des symboles)".to_string())
        } else if let Some(n) = raw.strip_prefix("#1/") {
            // BSD : le nom suit l'en-tête, compté dans la taille.
            let n: u64 = n.parse().unwrap_or(0).min(size);
            let s = cstr(&read_vec(src, data, n as usize).unwrap_or_default());
            data += n;
            dsize -= n;
            Some(s)
        } else if let Some(off) = raw.strip_prefix('/').and_then(|o| o.parse::<usize>().ok()) {
            let rest = names.get(off..).unwrap_or(&[]);
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            Some(String::from_utf8_lossy(&rest[..end]).trim_end_matches('/').to_string())
        } else {
            Some(raw.trim_end_matches('/').to_string())
        };
        if let Some(name) = name {
            let path = split_path(&name);
            if !path.is_empty() {
                let mut c = Child::file(path, dsize, ChildData::Slice(vec![(data, dsize)]));
                c.modified = mtime;
                children.push(c);
            }
        }
        pos = pos + 60 + size + (size & 1);
    }
    Ok(Listing { format: "ar", children, notes })
}

// -------------------------------------------------------------------- cpio

pub fn cpio_listing(src: &dyn ImageSource) -> Result<Listing, String> {
    let len = src.len();
    let mut pos = 0u64;
    let mut children = Vec::new();
    let mut notes = Vec::new();
    while pos + 76 <= len && children.len() < MAX_CHILDREN {
        let magic = read_vec(src, pos, 6).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        let (newc, hlen) = match magic.as_slice() {
            b"070701" | b"070702" => (true, 110u64),
            b"070707" => (false, 76u64),
            _ => {
                notes.push(trf!("en-tête invalide à l'octet {pos} : lecture arrêtée", "invalid header at byte {pos}: reading stopped"));
                break;
            }
        };
        let h = read_vec(src, pos, hlen as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        let num = |a: usize, n: usize, radix: u32| u64::from_str_radix(std::str::from_utf8(&h[a..a + n]).unwrap_or("0"), radix).unwrap_or(0);
        let (mode, mtime, fsize, nsize) = if newc {
            (num(14, 8, 16), num(46, 8, 16), num(54, 8, 16), num(94, 8, 16))
        } else {
            (num(18, 6, 8), num(48, 11, 8), num(65, 11, 8), num(59, 6, 8))
        };
        let name = cstr(&read_vec(src, pos + hlen, nsize.min(4096) as usize).unwrap_or_default());
        let align = |v: u64| if newc { v.div_ceil(4) * 4 } else { v };
        let data = align(pos + hlen + nsize);
        if name == "TRAILER!!!" {
            break;
        }
        let path = split_path(&name);
        if !path.is_empty() {
            let mut c = match mode & 0o170000 {
                0o040000 => Child::dir(path),
                0o120000 => {
                    let target = read_vec(src, data, fsize.min(4096) as usize).unwrap_or_default();
                    let mut c = Child::file(path, target.len() as u64, ChildData::Inline(Arc::from(target)));
                    c.flags = F_SYMLINK;
                    c
                }
                0o100000 | 0 => Child::file(path, fsize, ChildData::Slice(vec![(data, fsize)])),
                _ => Child::file(path, 0, ChildData::None),
            };
            c.modified = Some(mtime as i64);
            children.push(c);
        }
        pos = align(data + fsize);
    }
    Ok(Listing { format: "cpio", children, notes })
}

// --------------------------------------------------------------------- RPM

/// Taille d'une structure d'en-tête RPM (magie, index, données).
fn rpm_header(src: &dyn ImageSource, at: u64) -> Option<u64> {
    let h = read_vec(src, at, 16).ok()?;
    if !h.starts_with(b"\x8E\xAD\xE8\x01") {
        return None;
    }
    Some(16 + be32(&h, 8) as u64 * 16 + be32(&h, 12) as u64)
}

/// Paquet RPM : l'enfant est la charge utile, une archive cpio compressée.
pub fn rpm_listing(src: &dyn ImageSource, name: &str) -> Result<Listing, String> {
    let sig = rpm_header(src, 96).ok_or(tr!("en-tête de signature RPM introuvable", "RPM signature header not found"))?;
    let main = (96 + sig).div_ceil(8) * 8;
    let hdr = rpm_header(src, main).ok_or(tr!("en-tête principal RPM introuvable", "RPM main header not found"))?;
    let payload = main + hdr;
    let len = src.len().saturating_sub(payload);
    let head = read_vec(src, payload, 16).unwrap_or_default();
    let ext = match super::detect(&head, "") {
        Some(super::Format::Gzip) => "cpio.gz",
        Some(super::Format::Xz) => "cpio.xz",
        Some(super::Format::Zstd) => "cpio.zst",
        Some(super::Format::Bzip2) => "cpio.bz2",
        Some(super::Format::Cpio) => "cpio",
        _ => "cpio.lzma",
    };
    let stem = name.strip_suffix(".rpm").unwrap_or(name);
    let child = Child::file(vec![format!("{stem}.{ext}")], len, ChildData::Slice(vec![(payload, len)]));
    Ok(Listing { format: "RPM", children: vec![child], notes: Vec::new() })
}

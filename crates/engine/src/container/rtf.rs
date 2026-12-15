//! Documents RTF : les images (`\pict`) et les objets incorporés
//! (`\objdata`) qu'ils portent, écrits en hexadécimal au fil du texte, ou en
//! binaire après `\binN`.
//!
//! Chaque image devient un objet enfant sous « Images » : PNG, JPEG, EMF,
//! WMF tels quels ; une image DIB reçoit l'en-tête qui en fait un BMP, un
//! PICT les 512 octets nuls d'un fichier .pct. Les doublons que Word écrit
//! pour les anciens lecteurs (`\nonshppict`) sont ignorés.
//!
//! Un objet incorporé (format OLE1) devient son contenu natif : le fichier
//! d'origine, sous son nom, pour un « Package » ; sinon le document lui-même
//! (souvent un fichier OLE, ouvert à la passe suivante), sous
//! « Objets incorporés ». Les objets liés (simple chemin) sont ignorés.
//!
//! Rien n'est copié : un enfant est décodé à la lecture, à partir des octets
//! hexadécimaux du document.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::sniff::{bmp_header, embedded_type, ext_of, read_parent, Assembled, PEEK};
use super::{Child, ChildData, ChildSource, Listing, MAX_CHILDREN};
use crate::catalog::{le16, le32, Volume};
use crate::source::{read_vec, ImageSource};

/// Au-delà, le document n'est pas lu en entier pour y chercher des images.
const RTF_MAX: u64 = 1 << 30;

/// Octets décodés lus pour reconnaître une image ou analyser un objet.
const PEEK_OBJ: usize = 16 << 10;

/// Décode les chiffres hexadécimaux d'un extrait de RTF, au niveau de groupe
/// où il commence : les groupes imbriqués et les mots de contrôle sont
/// sautés, les blancs ignorés. Au plus `limit` octets.
fn hex_decode(raw: &[u8], limit: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity((raw.len() / 2).min(limit as usize));
    let (mut depth, mut high, mut i) = (0i32, None::<u8>, 0usize);
    while i < raw.len() && (out.len() as u64) < limit {
        let c = raw[i];
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            b'\\' => {
                i = skip_control(raw, i);
                continue;
            }
            _ if depth == 0 => {
                if let Some(v) = (c as char).to_digit(16) {
                    match high.take() {
                        Some(h) => out.push(h << 4 | v as u8),
                        None => high = Some(v as u8),
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Position qui suit le mot ou le symbole de contrôle commençant en `i` (sur la barre oblique).
fn skip_control(raw: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    match raw.get(j) {
        Some(c) if c.is_ascii_alphabetic() => {
            while raw.get(j).is_some_and(u8::is_ascii_alphabetic) {
                j += 1;
            }
            if raw.get(j) == Some(&b'-') {
                j += 1;
            }
            while raw.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
            if raw.get(j) == Some(&b' ') {
                j += 1;
            }
            j
        }
        Some(b'\'') => j + 3,
        Some(_) => j + 1,
        None => j,
    }
}

/// Enfant décodé à la lecture depuis l'hexadécimal du document : les octets
/// `skip..skip + size - préfixe` du décodage de `start..end`, précédés de `prefix`.
struct RtfHex {
    start: u64,
    end: u64,
    skip: u64,
    size: u64,
    prefix: Vec<u8>,
}

impl RtfHex {
    fn decoded(&self, parent: &Volume, node: u32, want: u64) -> io::Result<Vec<u8>> {
        let len = self.end - self.start;
        // Deux chiffres par octet, plus les blancs : on lit d'abord large, puis tout s'il le faut.
        let guess = ((self.skip + want) * 2 + (self.skip + want) / 8 + 4096).min(len);
        let mut raw = read_parent(parent, node, &[(self.start, guess)], u64::MAX)?;
        let mut dec = hex_decode(&raw, self.skip + want);
        if (dec.len() as u64) < self.skip + want && guess < len {
            raw = read_parent(parent, node, &[(self.start, len)], u64::MAX)?;
            dec = hex_decode(&raw, self.skip + want);
        }
        Ok(dec.get(self.skip as usize..).map(<[u8]>::to_vec).unwrap_or_default())
    }
}

impl ChildSource for RtfHex {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        let body = self.size - self.prefix.len() as u64;
        let mut out = self.prefix.clone();
        out.extend(self.decoded(parent, node, body)?);
        out.resize(self.size as usize, 0);
        Ok(out)
    }

    fn read_head(&self, parent: &Volume, node: u32, max: usize) -> Option<io::Result<Vec<u8>>> {
        if self.size <= max as u64 {
            return Some(self.read_all(parent, node).map(|mut d| {
                d.truncate(max);
                d
            }));
        }
        let body = (self.size - self.prefix.len() as u64).min(max as u64);
        Some(self.decoded(parent, node, body).map(|d| {
            let mut out = self.prefix.clone();
            out.extend(d);
            out.truncate(max);
            out
        }))
    }
}

/// Image ou objet en cours de lecture.
struct Found {
    depth: i32,
    object: bool,
    kind: &'static str,
    start: Option<usize>,
    end: usize,
    digits: u64,
    bin: Vec<(u64, u64)>,
}

/// Chaîne terminée par un octet nul, à partir de `*p`.
fn cstr(b: &[u8], p: &mut usize) -> Option<String> {
    let rest = b.get(*p..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    *p += end + 1;
    Some(rest[..end].iter().map(|&c| c as char).collect())
}

/// Chaîne précédée de sa longueur (4 octets, nul final compris), à partir de `*p`.
fn lp_str(b: &[u8], p: &mut usize) -> Option<String> {
    let n = le32(b, *p) as usize;
    let s = b.get(*p + 4..*p + 4 + n)?;
    *p += 4 + n;
    Some(s.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect())
}

fn file_name(n: &str) -> String {
    let n = n.rsplit(['\\', '/']).next().unwrap_or(n);
    let n: String = n.chars().map(|c| if c.is_control() { '_' } else { c }).collect();
    if n.trim().is_empty() {
        "(sans nom)".into()
    } else {
        n.trim().to_string()
    }
}

/// Inventorie les images et objets incorporés d'un document RTF.
pub fn listing(src: &dyn ImageSource, cancel: &AtomicBool) -> Result<Listing, String> {
    let len = src.len();
    if len > RTF_MAX {
        return Err(trf!("document de plus de {} Gio : images non recherchées", "document larger than {} GiB: images not searched", RTF_MAX >> 30));
    }
    let raw = read_vec(src, 0, len as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    if !raw.starts_with(b"{\\rtf") {
        return Err(tr!("en-tête RTF absent", "RTF header missing").into());
    }
    let mut found: Vec<Found> = Vec::new();
    // Par groupe ouvert : vrai si l'on est dans un doublon pour anciens lecteurs.
    let mut skip_stack: Vec<bool> = vec![false];
    let mut open: Vec<Found> = Vec::new();
    let (mut depth, mut i) = (0i32, 0usize);
    while i < raw.len() {
        if i % (1 << 20) == 0 && cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        match raw[i] {
            b'{' => {
                depth += 1;
                let inherited = *skip_stack.last().unwrap_or(&false);
                skip_stack.push(inherited);
                i += 1;
            }
            b'}' => {
                if open.last().is_some_and(|f| f.depth == depth) {
                    found.extend(open.pop());
                }
                depth -= 1;
                skip_stack.pop();
                if skip_stack.is_empty() {
                    skip_stack.push(false);
                }
                i += 1;
            }
            b'\\' => {
                let next = skip_control(&raw, i);
                let word: String = raw[i + 1..next].iter().take_while(|c| c.is_ascii_alphabetic()).map(|&c| c as char).collect();
                let param: Option<i64> = std::str::from_utf8(&raw[i + 1 + word.len()..next]).ok().and_then(|p| p.trim().parse().ok());
                let skipping = *skip_stack.last().unwrap_or(&false);
                match word.as_str() {
                    "nonshppict" => {
                        if let Some(s) = skip_stack.last_mut() {
                            *s = true;
                        }
                    }
                    "pict" if !skipping => open.push(Found { depth, object: false, kind: "", start: None, end: 0, digits: 0, bin: Vec::new() }),
                    "objdata" if !skipping => open.push(Found { depth, object: true, kind: "", start: None, end: 0, digits: 0, bin: Vec::new() }),
                    "bin" => {
                        let n = param.unwrap_or(0).max(0) as usize;
                        if let Some(f) = open.last_mut().filter(|f| f.depth == depth) {
                            f.bin.push((next as u64, n.min(raw.len() - next) as u64));
                        }
                        i = next.saturating_add(n);
                        continue;
                    }
                    w => {
                        if let Some(f) = open.last_mut().filter(|f| f.depth == depth && !f.object) {
                            f.kind = match w {
                                "pngblip" => "png",
                                "jpegblip" => "jpg",
                                "emfblip" => "emf",
                                "wmetafile" => "wmf",
                                "macpict" => "pct",
                                "dibitmap" => "dib",
                                "wbitmap" => "ddb",
                                "pmmetafile" => "met",
                                _ => f.kind,
                            };
                        }
                    }
                }
                i = next;
            }
            c => {
                if c.is_ascii_hexdigit() {
                    if let Some(f) = open.last_mut().filter(|f| f.depth == depth) {
                        f.start.get_or_insert(i);
                        f.end = i + 1;
                        f.digits += 1;
                    }
                }
                i += 1;
            }
        }
    }
    found.append(&mut open);

    let mut children = Vec::new();
    let mut notes = Vec::new();
    let (mut images, mut objects, mut skipped) = (0usize, 0usize, 0usize);
    for f in found {
        if children.len() >= MAX_CHILDREN {
            notes.push(trf!("plus de {MAX_CHILDREN} images ou objets : inventaire arrêté", "more than {MAX_CHILDREN} images or objects: inventory stopped"));
            break;
        }
        // Données : en binaire (\bin) ou en hexadécimal.
        let (hex, size) = match (f.start, f.bin.is_empty()) {
            (_, false) => (None, f.bin.iter().map(|s| s.1).sum::<u64>()),
            (Some(s), true) if f.digits >= 2 => (Some((s as u64, f.end as u64)), f.digits / 2),
            _ => continue,
        };
        let head: Vec<u8> = match hex {
            Some((s, e)) => hex_decode(&raw[s as usize..e as usize], PEEK_OBJ as u64),
            None => f.bin.iter().flat_map(|&(o, l)| raw[o as usize..(o + l) as usize].iter().copied()).take(PEEK_OBJ).collect(),
        };
        // Enfant fait des octets décodés [skip, skip + body), précédés de `prefix`.
        let make = |skip: u64, body: u64, prefix: Vec<u8>| -> ChildData {
            let size = prefix.len() as u64 + body;
            match hex {
                Some((start, end)) => ChildData::Custom(Arc::new(RtfHex { start, end, skip, size, prefix })),
                None => {
                    let segs = super::sniff::sub_segments(&f.bin, skip, body);
                    if prefix.is_empty() {
                        ChildData::Slice(segs)
                    } else {
                        ChildData::Custom(Arc::new(Assembled { prefix, segs, inflate: false, size }))
                    }
                }
            }
        };
        if f.object {
            // En-tête OLE1 : version, format (2 : incorporé), classe, sujet, élément, taille des données natives.
            let mut p = 8;
            let format = le32(&head, 4);
            let parsed = (|| {
                let class = lp_str(&head, &mut p)?;
                lp_str(&head, &mut p)?;
                lp_str(&head, &mut p)?;
                let native = le32(&head, p) as u64;
                p += 4;
                Some((class, native))
            })();
            let Some((class, native)) = parsed.filter(|_| format == 2) else {
                skipped += 1;
                continue;
            };
            let native = native.min(size.saturating_sub(p as u64));
            let data = &head[p.min(head.len())..];
            objects += 1;
            // « Package » : le fichier d'origine, son nom, puis ses octets.
            let package = class.starts_with("Package") && le16(data, 0) == 2;
            let pkg = package
                .then(|| {
                    let mut q = 2;
                    let label = cstr(data, &mut q)?;
                    cstr(data, &mut q)?;
                    q += 4;
                    q += 4 + le32(data, q) as usize;
                    let n = le32(data, q) as u64;
                    q += 4;
                    (q as u64 + n <= native).then_some((label, q as u64, n))
                })
                .flatten();
            let child = match pkg {
                Some((label, q, n)) => Child::file(vec!["Objets incorporés".into(), file_name(&label)], n, make(p as u64 + q, n, Vec::new())),
                None => {
                    let ext = ext_of(embedded_type(&data[..data.len().min(PEEK)], native));
                    let class = file_name(&class);
                    Child::file(vec!["Objets incorporés".into(), format!("objet {objects} ({class}).{ext}")], native, make(p as u64, native, Vec::new()))
                }
            };
            children.push(child);
            continue;
        }
        let sniffed = embedded_type(&head[..head.len().min(PEEK)], size);
        let (ext, prefix) = match f.kind {
            "dib" => match bmp_header(&head, size) {
                Some(h) => ("bmp", h),
                None => {
                    skipped += 1;
                    continue;
                }
            },
            "pct" => ("pct", vec![0u8; 512]),
            // Bitmap dépendant du périphérique : pas un fichier, seulement des pixels.
            "ddb" => {
                skipped += 1;
                continue;
            }
            k if sniffed.is_some() && k != "emf" && k != "wmf" => (ext_of(sniffed), Vec::new()),
            "" => (ext_of(sniffed), Vec::new()),
            k => (k, Vec::new()),
        };
        images += 1;
        children.push(Child::file(vec!["Images".into(), format!("image {images}.{ext}")], prefix.len() as u64 + size, make(0, size, prefix)));
    }
    if skipped > 0 {
        notes.push(trf!("{skipped} image(s) ou objet(s) non extrait(s) : bitmap de périphérique, objet lié ou en-tête illisible", "{skipped} image(s) or object(s) not extracted: device-dependent bitmap, linked object or unreadable header"));
    }
    Ok(Listing { format: "RTF", children, notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodage_hexadecimal() {
        assert_eq!(hex_decode(b"89 50\r\n4e{\\*\\blipuid 0011}47\\bliptag5 0d", 100), b"\x89PNG\x0d");
        assert_eq!(hex_decode(b"4142}4344", 100), b"AB");
        assert_eq!(hex_decode(b"414243", 2), b"AB");
        assert_eq!(skip_control(b"\\picw1234 ff", 0), 10);
        assert_eq!(skip_control(b"\\'e9x", 0), 4);
    }
}

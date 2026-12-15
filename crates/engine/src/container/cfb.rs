//! Fichiers composés OLE (Compound File Binary) : documents Office 97-2003,
//! messages Outlook (.msg), paquets MSI, Thumbs.db, notes repositionnables…
//!
//! Un tel fichier est un petit système de fichiers : des « stockages »
//! (dossiers) et des « flux » (fichiers), dont les secteurs sont chaînés par
//! une table d'allocation. Chaque flux devient un objet enfant fait des
//! extraits du parent qui le portent, sans copie.
//!
//! Quatre cas reçoivent un traitement propre, parce que leurs flux bruts ne
//! diraient rien à l'enquêteur :
//!  - un message Outlook : ses pièces jointes, sous leur nom, et ses corps ;
//!  - un objet OLE incorporé (« \u{1}Ole10Native ») : le fichier d'origine, sous son nom ;
//!  - un Thumbs.db : ses miniatures, en images, au nom du fichier d'origine ;
//!  - un document Word, Excel ou PowerPoint 97-2003 : ses images, sous « Images ».

use std::collections::{HashMap, HashSet};

use std::sync::Arc;

use super::sniff::{bmp_header, embedded_type, ext_of, sub_segments, Assembled, PEEK};
use super::{Child, ChildData, Listing, MAX_CHILDREN};
use crate::catalog::{filetime_to_unix, le16, le32, le64, printable_name, utf16le};
use crate::source::{read_vec, ImageSource};

const FREE: u32 = 0xFFFF_FFFF;
const END: u32 = 0xFFFF_FFFE;
const NOSTREAM: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    /// 1 : stockage, 2 : flux, 5 : racine.
    pub kind: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    pub size: u64,
    pub created: Option<i64>,
    pub modified: Option<i64>,
}

pub struct Cfb {
    shift: u32,
    mini_cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    pub entries: Vec<DirEntry>,
    /// Secteurs du mini-flux (porté par la racine).
    mini_chain: Vec<u32>,
}

impl Cfb {
    fn sector_offset(&self, s: u32) -> u64 {
        (s as u64 + 1) << self.shift
    }

    fn chain(&self, table: &[u32], start: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = start;
        let mut seen = HashSet::new();
        while cur != END && cur != FREE && (cur as usize) < table.len() && out.len() <= table.len() && seen.insert(cur) {
            out.push(cur);
            cur = table[cur as usize];
        }
        out
    }

    /// Ouvre le fichier : en-tête, table d'allocation, répertoire.
    pub fn open(src: &dyn ImageSource) -> Result<Cfb, String> {
        let err = |e: std::io::Error| trf!("lecture impossible : {e}", "cannot read: {e}");
        let h = read_vec(src, 0, 512).map_err(err)?;
        if h.len() < 512 || !h.starts_with(super::OLE_MAGIC) {
            return Err(tr!("en-tête OLE absent", "OLE header missing").into());
        }
        let shift = le16(&h, 0x1E) as u32;
        if !(7..=16).contains(&shift) {
            return Err(trf!("taille de secteur incohérente (2^{shift})", "inconsistent sector size (2^{shift})"));
        }
        let ssz = 1usize << shift;
        let sectors = src.len() >> shift;
        let mut cfb = Cfb { shift, mini_cutoff: le32(&h, 0x38) as u64, fat: Vec::new(), minifat: Vec::new(), entries: Vec::new(), mini_chain: Vec::new() };
        // DIFAT : 109 entrées dans l'en-tête, puis une chaîne de secteurs.
        let mut difat: Vec<u32> = (0..109).map(|i| le32(&h, 0x4C + i * 4)).filter(|&s| s != FREE && s != END).collect();
        let mut next = le32(&h, 0x44);
        let mut guard = 0;
        while next != END && next != FREE && guard < 1 << 16 && (next as u64) < sectors {
            let s = read_vec(src, cfb.sector_offset(next), ssz).map_err(err)?;
            let per = ssz / 4 - 1;
            difat.extend((0..per).map(|i| le32(&s, i * 4)).filter(|&s| s != FREE && s != END));
            next = le32(&s, per * 4);
            guard += 1;
        }
        for &s in difat.iter().take(sectors as usize + 1) {
            if (s as u64) > sectors {
                continue;
            }
            let b = read_vec(src, cfb.sector_offset(s), ssz).map_err(err)?;
            cfb.fat.extend(b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
        }
        if cfb.fat.is_empty() {
            return Err(tr!("table d'allocation vide", "empty allocation table").into());
        }
        // Mini-table d'allocation.
        let fat = cfb.fat.clone();
        for s in cfb.chain(&fat, le32(&h, 0x3C)) {
            let b = read_vec(src, cfb.sector_offset(s), ssz).map_err(err)?;
            cfb.minifat.extend(b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
        }
        // Répertoire : entrées de 128 octets.
        for s in cfb.chain(&fat, le32(&h, 0x30)) {
            let b = read_vec(src, cfb.sector_offset(s), ssz).map_err(err)?;
            for e in b.chunks_exact(128) {
                let nlen = (le16(e, 0x40) as usize).min(64);
                let name = utf16le(&e[..nlen.saturating_sub(2)]);
                cfb.entries.push(DirEntry {
                    name,
                    kind: e[0x42],
                    left: le32(e, 0x44),
                    right: le32(e, 0x48),
                    child: le32(e, 0x4C),
                    created: filetime_to_unix(le64(e, 0x64)),
                    modified: filetime_to_unix(le64(e, 0x6C)),
                    start: le32(e, 0x74),
                    // Version 3 (secteurs de 512) : seuls les 32 bits bas comptent.
                    size: if shift == 9 { le32(e, 0x78) as u64 } else { le64(e, 0x78) },
                });
                if cfb.entries.len() > 4 * MAX_CHILDREN {
                    break;
                }
            }
        }
        if cfb.entries.first().is_none_or(|r| r.kind != 5) {
            return Err(tr!("entrée racine absente", "root entry missing").into());
        }
        cfb.mini_chain = cfb.chain(&fat, cfb.entries[0].start);
        Ok(cfb)
    }

    /// Extraits du fichier qui portent le flux `idx`, dans l'ordre.
    pub fn segments(&self, idx: usize) -> Vec<(u64, u64)> {
        let Some(e) = self.entries.get(idx) else { return Vec::new() };
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut left = e.size;
        let push = |off: u64, len: u64, out: &mut Vec<(u64, u64)>| match out.last_mut() {
            Some(last) if last.0 + last.1 == off => last.1 += len,
            _ => out.push((off, len)),
        };
        if e.size < self.mini_cutoff && idx != 0 {
            let ssz = 1u64 << self.shift;
            for m in self.chain(&self.minifat, e.start) {
                if left == 0 {
                    break;
                }
                let at = m as u64 * 64;
                let Some(&big) = self.mini_chain.get((at / ssz) as usize) else { break };
                let take = left.min(64);
                push(self.sector_offset(big) + at % ssz, take, &mut out);
                left -= take;
            }
        } else {
            let ssz = 1u64 << self.shift;
            for s in self.chain(&self.fat, e.start) {
                if left == 0 {
                    break;
                }
                let take = left.min(ssz);
                push(self.sector_offset(s), take, &mut out);
                left -= take;
            }
        }
        out
    }

    /// Contenu du flux `idx`, au plus `limit` octets.
    pub fn read(&self, src: &dyn ImageSource, idx: usize, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for (o, l) in self.segments(idx) {
            if out.len() >= limit {
                break;
            }
            let want = (l as usize).min(limit - out.len());
            out.extend(read_vec(src, o, want).unwrap_or_default());
        }
        out
    }

    /// Enfants directs d'un stockage, en parcourant son arbre de frères.
    pub fn children(&self, storage: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let Some(root) = self.entries.get(storage).map(|e| e.child) else { return out };
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        while let Some(i) = stack.pop() {
            if i == NOSTREAM || (i as usize) >= self.entries.len() || !seen.insert(i) {
                continue;
            }
            let e = &self.entries[i as usize];
            out.push(i as usize);
            stack.push(e.left);
            stack.push(e.right);
        }
        out.sort_by(|&a, &b| self.entries[a].name.cmp(&self.entries[b].name));
        out
    }

    /// Flux ou stockage à ce chemin (« Racine/Sous/flux » sans la racine), casse ignorée.
    pub fn find(&self, path: &str) -> Option<usize> {
        let mut cur = 0usize;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur = self.children(cur).into_iter().find(|&c| self.entries[c].name.eq_ignore_ascii_case(part))?;
        }
        Some(cur)
    }

    /// Tous les éléments, en profondeur : (chemin, indice).
    pub fn walk(&self) -> Vec<(Vec<String>, usize)> {
        let mut out = Vec::new();
        let mut stack = vec![(Vec::new(), 0usize)];
        let mut seen = HashSet::new();
        while let Some((path, s)) = stack.pop() {
            if !seen.insert(s) || out.len() > MAX_CHILDREN {
                continue;
            }
            for c in self.children(s) {
                let mut p = path.clone();
                p.push(self.entries[c].name.clone());
                if self.entries[c].kind == 1 {
                    stack.push((p.clone(), c));
                }
                if matches!(self.entries[c].kind, 1 | 2) {
                    out.push((p, c));
                }
            }
        }
        out
    }
}

// -------------------------------------------------------------- inventaire

/// Nom affichable d'un élément OLE : les caractères de contrôle de tête
/// (« \u{5}SummaryInformation ») deviennent visibles.
fn shown(name: &str) -> String {
    printable_name(name)
}

/// Chaîne MAPI d'un message : en UTF-16 (001F) ou dans la page de code (001E).
fn mapi_string(cfb: &Cfb, src: &dyn ImageSource, storage: &str, id: u16) -> Option<String> {
    if let Some(i) = cfb.find(&format!("{storage}/__substg1.0_{id:04X}001F")) {
        let s = utf16le(&cfb.read(src, i, 1 << 16));
        return Some(s.trim_end_matches('\0').to_string());
    }
    let i = cfb.find(&format!("{storage}/__substg1.0_{id:04X}001E"))?;
    let b = cfb.read(src, i, 1 << 16);
    Some(String::from_utf8_lossy(&b).trim_end_matches('\0').to_string())
}

fn clean_name(n: &str) -> String {
    let n: String = n.chars().map(|c| if c.is_control() || c == '/' || c == '\\' { '_' } else { c }).collect();
    let n = n.trim();
    if n.is_empty() {
        "(sans nom)".to_string()
    } else {
        n.to_string()
    }
}

/// Message Outlook : pièces jointes sous leur nom, corps du message, puis la
/// structure OLE brute dans un sous-dossier, pour qui veut tout voir.
fn msg_children(cfb: &Cfb, src: &dyn ImageSource, out: &mut Vec<Child>, notes: &mut Vec<String>) {
    let attach: Vec<usize> = cfb.children(0).into_iter().filter(|&c| cfb.entries[c].name.starts_with("__attach_version1.0_")).collect();
    for (n, &a) in attach.iter().enumerate() {
        let storage = cfb.entries[a].name.clone();
        let name =
            mapi_string(cfb, src, &storage, 0x3707).or_else(|| mapi_string(cfb, src, &storage, 0x3704)).or_else(|| mapi_string(cfb, src, &storage, 0x3001));
        let name = clean_name(&name.unwrap_or_else(|| format!("pièce jointe {}", n + 1)));
        match cfb.find(&format!("{storage}/__substg1.0_37010102")) {
            Some(d) => {
                let e = &cfb.entries[d];
                let mut c = Child::file(vec!["Pièces jointes".into(), name], e.size, ChildData::Slice(cfb.segments(d)));
                (c.created, c.modified) = (cfb.entries[a].created, cfb.entries[a].modified);
                out.push(c);
            }
            None if cfb.find(&format!("{storage}/__substg1.0_3701000D")).is_some() => {
                notes.push(trf!("« {name} » est un message Outlook joint : ses flux restent dans la structure OLE", "“{name}” is an attached Outlook message: its streams remain in the OLE structure"));
            }
            None => notes.push(trf!("« {name} » : pièce jointe sans contenu (lien ou objet OLE)", "“{name}”: attachment without content (link or OLE object)")),
        }
    }
    for (id, name) in [
        ("1000001F", "Corps du message.txt"),
        ("1000001E", "Corps du message.txt"),
        ("10130102", "Corps du message.html"),
        ("10090102", "Corps RTF compressé.bin"),
    ] {
        if let Some(i) = cfb.find(&format!("__substg1.0_{id}")) {
            if out.iter().any(|c| c.path.last().is_some_and(|n| n == name)) {
                continue;
            }
            let e = &cfb.entries[i];
            out.push(Child::file(vec![name.into()], e.size, ChildData::Slice(cfb.segments(i))));
        }
    }
}

/// Objet OLE incorporé (« Package ») : le fichier d'origine et son nom.
fn ole10_native(cfb: &Cfb, src: &dyn ImageSource, idx: usize, at: &[String]) -> Option<Child> {
    let segs = cfb.segments(idx);
    let head = cfb.read(src, idx, 4096);
    // Taille totale (4), marque 0x0002, nom d'affichage, chemin d'origine, 4 octets, chemin temporaire, taille, données.
    if head.len() < 12 || le16(&head, 4) != 2 {
        return None;
    }
    let cstr = |p: &mut usize| -> Option<String> {
        let rest = head.get(*p..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        *p += end + 1;
        Some(rest[..end].iter().map(|&c| c as char).collect())
    };
    let mut p = 6;
    let label = cstr(&mut p)?;
    let _origin = cstr(&mut p)?;
    p += 4;
    let tmp_len = le32(&head, p) as usize;
    p += 4 + tmp_len;
    let size = le32(&head, p) as u64;
    p += 4;
    if p >= head.len() || p as u64 + size > cfb.entries[idx].size {
        return None;
    }
    // Les données commencent à `p` dans le flux : on retrouve leurs extraits.
    let out = sub_segments(&segs, p as u64, size);
    let mut path = at.to_vec();
    path.push(clean_name(label.rsplit(['\\', '/']).next().unwrap_or(&label)));
    Some(Child::file(path, size, ChildData::Slice(out)))
}

/// Thumbs.db (Windows XP à 7) : chaque flux numéroté porte une miniature
/// derrière un court en-tête, et le flux « Catalog » donne le nom et la date
/// du fichier d'origine (le flux de l'entrée n porte n écrit à l'envers).
/// Les miniatures deviennent des images sous « Miniatures », au nom du
/// fichier d'origine suivi de l'extension de l'image.
fn thumbs(cfb: &Cfb, src: &dyn ImageSource, out: &mut Vec<Child>) -> usize {
    let Some(cat) = cfb.find("Catalog") else { return 0 };
    let catalog = cfb.read(src, cat, 8 << 20);
    let mut names: HashMap<String, (String, Option<i64>)> = HashMap::new();
    // En-tête : sa taille (2 octets), version, nombre d'entrées, largeur, hauteur.
    let mut at = (le16(&catalog, 0) as usize).clamp(8, 64);
    while at + 16 <= catalog.len() {
        let len = le32(&catalog, at) as usize;
        if len < 16 || at + len > catalog.len() {
            break;
        }
        let raw = &catalog[at + 16..at + len];
        let end = raw.chunks_exact(2).position(|c| c == [0, 0]).map_or(raw.len() & !1, |p| p * 2);
        let stream: String = le32(&catalog, at + 4).to_string().chars().rev().collect();
        names.insert(stream, (utf16le(&raw[..end]), filetime_to_unix(le64(&catalog, at + 8))));
        at += len;
    }
    let mut found = 0;
    for idx in cfb.children(0) {
        let e = &cfb.entries[idx];
        if e.kind != 2 || e.name.eq_ignore_ascii_case("Catalog") || e.size < 32 {
            continue;
        }
        let head = cfb.read(src, idx, 64 + PEEK);
        // En-tête de 12 octets (XP) ou 24 (Vista, 7), sa taille en tête ; sinon on cherche l'image.
        let declared = le32(&head, 0) as usize;
        let starts = std::iter::once(declared).filter(|d| (8..=64).contains(d)).chain(0..64.min(head.len()));
        let Some((skip, ft)) = starts.filter_map(|o| Some((o, embedded_type(head.get(o..)?, e.size.checked_sub(o as u64)?)?))).find(|(_, t)| t.category == crate::sig::Category::Image)
        else {
            continue;
        };
        let (name, modified) = match names.get(&e.name) {
            Some((n, m)) if !n.is_empty() => (clean_name(n.rsplit(['\\', '/']).next().unwrap_or(n)), *m),
            _ => (shown(&e.name), None),
        };
        let size = e.size - skip as u64;
        let mut c = Child::file(vec!["Miniatures".into(), format!("{name}.{}", ext_of(Some(ft)))], size, ChildData::Slice(sub_segments(&cfb.segments(idx), skip as u64, size)));
        c.modified = modified.or(e.modified);
        out.push(c);
        found += 1;
    }
    found
}

/// Flux où les documents Office 97-2003 rangent leurs images.
const IMAGE_STREAMS: &[&str] = &["Data", "WordDocument", "Pictures", "PowerPoint Document", "Workbook", "Book"];

/// Au-delà, un flux n'est pas lu en entier pour y chercher des images.
const IMAGE_STREAM_MAX: u64 = 512 << 20;

/// Comment une image trouvée devient un fichier.
enum BlipData {
    /// JPEG, PNG, TIFF, métafichier non compressé : tels quels.
    Raw,
    /// Image DIB : l'en-tête d'un BMP devant.
    Dib,
    /// Métafichier compressé (zlib) : décompressé, à sa taille d'origine.
    Inflate(u64),
}

struct Blip {
    ext: &'static str,
    data: usize,
    len: usize,
    how: BlipData,
}

/// Enregistrements BLIP (images OfficeArt) d'un contenu : en-tête (version 0,
/// instance propre au format), identifiant(s), puis l'image. Chacun n'est
/// retenu que si l'image commence par la signature de son format.
fn blips(b: &[u8]) -> Vec<Blip> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= b.len() {
        if b[i + 3] != 0xF0 {
            i += 1;
            continue;
        }
        // Type d'enregistrement : (extension, instances possibles, bitmap ?).
        let (ext, bases, bitmap): (&str, &[u16], bool) = match le16(b, i + 2) {
            0xF01A => ("emf", &[0x3D4], false),
            0xF01B => ("wmf", &[0x216], false),
            0xF01C => ("pct", &[0x542], false),
            0xF01D | 0xF02A => ("jpg", &[0x46A, 0x6E2], true),
            0xF01E => ("png", &[0x6E0], true),
            0xF01F => ("bmp", &[0x7A8], true),
            0xF029 => ("tif", &[0x6E4], true),
            _ => {
                i += 1;
                continue;
            }
        };
        let vi = le16(b, i);
        let inst = vi >> 4;
        let Some(&base) = bases.iter().find(|&&base| inst == base || inst == base + 1) else {
            i += 1;
            continue;
        };
        let len = le32(b, i + 4) as usize;
        let body = i + 8;
        if vi & 0xF != 0 || len < 17 || body + len > b.len() {
            i += 1;
            continue;
        }
        let uid_end = body + 16 * (1 + (inst - base) as usize);
        let end = body + len;
        let found = if bitmap {
            let data = uid_end + 1;
            let h = &b[data.min(end)..end];
            let ok = match ext {
                "jpg" => h.starts_with(b"\xFF\xD8\xFF"),
                "png" => h.starts_with(b"\x89PNG\r\n\x1a\n"),
                "tif" => h.starts_with(b"II*\x00") || h.starts_with(b"MM\x00*"),
                _ => h.len() >= 16 && matches!(le32(h, 0), 12 | 40 | 52 | 56 | 64 | 108 | 124),
            };
            ok.then(|| Blip { ext, data, len: end - data, how: if ext == "bmp" { BlipData::Dib } else { BlipData::Raw } })
        } else {
            // En-tête de métafichier (34 octets) : taille d'origine, ..., compression (0 : zlib, 0xFE : aucune).
            let h = uid_end;
            let data = h + 34;
            (data < end)
                .then(|| match b[h + 32] {
                    0 if b[data] & 0x0F == 8 && (u16::from(b[data]) << 8 | u16::from(b[data + 1])) % 31 == 0 => {
                        Some(Blip { ext, data, len: end - data, how: BlipData::Inflate(le32(b, h) as u64) })
                    }
                    0xFE => Some(Blip { ext, data, len: end - data, how: BlipData::Raw }),
                    _ => None,
                })
                .flatten()
        };
        match found {
            Some(blip) => {
                out.push(blip);
                i = end;
            }
            None => i += 1,
        }
    }
    out
}

/// Groupe de dessin d'un classeur Excel : contenu des enregistrements BIFF
/// MSODRAWINGGROUP et de leurs CONTINUE, mis bout à bout, et les positions
/// correspondantes dans le flux.
fn drawing_group(stream: &[u8]) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut data, mut segs, mut p, mut open) = (Vec::new(), Vec::new(), 0usize, false);
    while p + 4 <= stream.len() {
        let (kind, len, body) = (le16(stream, p), le16(stream, p + 2) as usize, p + 4);
        if body + len > stream.len() {
            break;
        }
        open = kind == 0x00EB || (kind == 0x003C && open);
        if open {
            data.extend_from_slice(&stream[body..body + len]);
            segs.push((body as u64, len as u64));
        }
        p = body + len;
    }
    (data, segs)
}

/// Images des documents Word, Excel et PowerPoint 97-2003 : des
/// enregistrements BLIP de dessin OfficeArt, rangés dans les flux « Data »
/// et « WordDocument » (Word), « Pictures » (PowerPoint), ou dans le groupe
/// de dessin du classeur (Excel). JPEG, PNG et TIFF restent des extraits du
/// fichier, sans copie ; une image DIB reçoit l'en-tête d'un BMP, un
/// métafichier compressé est décompressé à la lecture.
fn office_images(cfb: &Cfb, src: &dyn ImageSource, out: &mut Vec<Child>, notes: &mut Vec<String>) -> usize {
    let mut n = 0;
    for (_, idx) in cfb.walk() {
        let e = &cfb.entries[idx];
        if e.kind != 2 || e.size < 64 || !IMAGE_STREAMS.iter().any(|s| e.name.eq_ignore_ascii_case(s)) {
            continue;
        }
        if e.size > IMAGE_STREAM_MAX {
            notes.push(trf!("flux « {} » de plus de {} Mio : images non recherchées", "stream “{}” larger than {} MiB: images not searched", shown(&e.name), IMAGE_STREAM_MAX >> 20));
            continue;
        }
        let segs = cfb.segments(idx);
        let bytes = cfb.read(src, idx, e.size as usize);
        // Classeur : le groupe de dessin, découpé en enregistrements ; ailleurs, le flux entier.
        let (content, map) = if matches!(e.name.as_str(), "Workbook" | "Book") {
            let (data, parts) = drawing_group(&bytes);
            let map: Vec<(u64, u64)> = parts.iter().flat_map(|&(o, l)| sub_segments(&segs, o, l)).collect();
            (data, map)
        } else {
            (bytes, segs)
        };
        for b in blips(&content) {
            if out.len() >= MAX_CHILDREN {
                return n;
            }
            let pieces = sub_segments(&map, b.data as u64, b.len as u64);
            let pict = if b.ext == "pct" { vec![0u8; 512] } else { Vec::new() };
            let (size, data) = match b.how {
                BlipData::Raw if pict.is_empty() => (b.len as u64, ChildData::Slice(pieces)),
                BlipData::Raw => {
                    let size = 512 + b.len as u64;
                    (size, ChildData::Custom(Arc::new(Assembled { prefix: pict, segs: pieces, inflate: false, size })))
                }
                BlipData::Dib => {
                    let Some(prefix) = bmp_header(&content[b.data..(b.data + 64).min(content.len())], b.len as u64) else { continue };
                    let size = prefix.len() as u64 + b.len as u64;
                    (size, ChildData::Custom(Arc::new(Assembled { prefix, segs: pieces, inflate: false, size })))
                }
                BlipData::Inflate(original) => {
                    let size = pict.len() as u64 + original;
                    (size, ChildData::Custom(Arc::new(Assembled { prefix: pict, segs: pieces, inflate: true, size })))
                }
            };
            n += 1;
            out.push(Child::file(vec!["Images".into(), format!("image {n}.{}", b.ext)], size, data));
        }
    }
    n
}

pub fn listing(src: &dyn ImageSource) -> Result<Listing, String> {
    let cfb = Cfb::open(src)?;
    let mut children = Vec::new();
    let mut notes = Vec::new();
    let is_msg = cfb.find("__properties_version1.0").is_some();
    let mut raw_root: Vec<String> = Vec::new();
    if is_msg {
        msg_children(&cfb, src, &mut children, &mut notes);
        raw_root.push("Structure OLE".into());
    }
    let is_thumbs = !is_msg && thumbs(&cfb, src, &mut children) > 0;
    if is_thumbs {
        raw_root.push("Structure OLE".into());
    }
    office_images(&cfb, src, &mut children, &mut notes);
    for (path, idx) in cfb.walk() {
        let e = &cfb.entries[idx];
        let mut p = raw_root.clone();
        p.extend(path.iter().map(|s| shown(s)));
        if e.kind == 1 {
            let mut c = Child::dir(p);
            (c.created, c.modified) = (e.created, e.modified);
            children.push(c);
            continue;
        }
        if e.name == "\u{1}Ole10Native" {
            if let Some(c) = ole10_native(&cfb, src, idx, &p[..p.len() - 1]) {
                children.push(c);
            }
        }
        let mut c = Child::file(p, e.size, ChildData::Slice(cfb.segments(idx)));
        (c.created, c.modified) = (e.created, e.modified);
        children.push(c);
    }
    let format = if is_msg {
        "Message Outlook (MSG)"
    } else if is_thumbs {
        "Thumbs.db"
    } else {
        "OLE"
    };
    Ok(Listing { format, children, notes })
}

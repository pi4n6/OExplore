//! Conteneurs logiques (AFF4-L) : des fichiers acquis un par un, avec leur
//! chemin d'origine, leurs dates et leurs empreintes. Leur contenu est un
//! segment ZIP (petits fichiers) ou un flux d'image compressé (grands).
//!
//! Prédicats relevés dans pyaff4 : `originalFileName` (1.1), `originalPathName`
//! (version intermédiaire), `original_filename` (ancien pmem) ; dates
//! `birthTime`, `lastWritten`, `lastAccessed`, `recordChanged` (xsd:dateTime).

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use super::stream::StreamRef;
use super::vocab::{self, get_iri, get_text, get_u64, has_type, Algo};
use super::{Aff4Source, Container};
use crate::catalog::{days_from_civil, Catalog, DataLoc, ExternalData, Node, Stamp, Status, TimeBasis, Volume as CatVolume, ROOT};
use crate::volume::FsKind;

/// Un fichier ou dossier du conteneur.
pub struct Entry {
    pub urn: String,
    pub path: String,
    pub folder: bool,
    pub size: u64,
    pub hashes: Vec<(Algo, String)>,
    /// Contenu, s'il est présent dans le conteneur.
    pub stream: Option<StreamRef>,
    /// Pourquoi le contenu manque, s'il manque.
    pub missing: Option<String>,
}

const NAMES: &[&str] = &["originalFileName", "originalPathName", "original_filename", "pathName", "fileName"];

/// Lit les fichiers et dossiers désignés.
pub fn entries(c: &Container, items: &[String]) -> Vec<Entry> {
    let g = &c.graph;
    items
        .iter()
        .map(|urn| {
            let folder = has_type(g, urn, &["FolderImage", "Folder"]);
            let path = get_text(g, urn, NAMES).map(str::to_string).unwrap_or_else(|| super::volume::percent_decode(urn.rsplit('/').next().unwrap_or(urn)));
            let declared = get_u64(g, urn, &["size"]);
            let hashes = vocab::hashes(g, urn, &["hash"]);
            let present = !folder
                && (c.volume_with(urn).is_some() || c.bevy_volume(urn).is_some() || get_iri(g, urn, &["dataStream"]).is_some() || has_type(g, urn, &["Map", "map", "EncryptedStream"]));
            let (stream, missing) = if folder {
                (None, None)
            } else if !present {
                // Fichier vide déclaré sans empreinte : rien ne manque.
                let empty = declared.unwrap_or(0) == 0 && hashes.is_empty();
                (None, (!empty).then(|| tr!("contenu absent du conteneur", "content missing from the container").to_string()))
            } else {
                match c.stream(urn) {
                    Ok((s, _)) => (Some(s), None),
                    Err(e) => (None, Some(e)),
                }
            };
            let size = declared.or_else(|| stream.as_ref().map(|s| s.len())).unwrap_or(0);
            Entry { urn: urn.clone(), path, folder, size, hashes, stream, missing }
        })
        .collect()
}

/// Découpe un chemin d'origine (Windows ou Unix) en composants.
fn components(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            p => out.push(p.to_string()),
        }
    }
    out
}

/// xsd:dateTime → instant UTC, chiffres après la virgule, fuseau connu.
pub fn parse_datetime(s: &str) -> Option<(Stamp, u8, bool)> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut i = 19;
    let mut nanos = 0u32;
    let mut digits = 0u8;
    if b.get(i) == Some(&b'.') {
        i += 1;
        while let Some(c) = b.get(i).filter(|c| c.is_ascii_digit()) {
            if digits < 9 {
                nanos = nanos * 10 + (c - b'0') as u32;
                digits += 1;
            }
            i += 1;
        }
        nanos *= 10u32.pow(9 - digits as u32);
    }
    let (offset, tz) = match b.get(i) {
        None => (0, false),
        Some(b'Z') | Some(b'z') => (0, true),
        Some(&c) if c == b'+' || c == b'-' => {
            let hh = s.get(i + 1..i + 3)?.parse::<i64>().ok()?;
            let mm = s.get(i + 4..i + 6).and_then(|x| x.parse::<i64>().ok()).or_else(|| s.get(i + 3..i + 5).and_then(|x| x.parse().ok())).unwrap_or(0);
            let sign = if c == b'-' { -1 } else { 1 };
            (sign * (hh * 3600 + mm * 60), true)
        }
        _ => return None,
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset;
    Some((Stamp { secs, nanos }, digits, tz))
}

/// Contenu des fichiers, lu dans le conteneur : clé = n° du fichier.
pub struct Aff4Files {
    streams: Vec<Option<StreamRef>>,
    missing: Vec<Option<String>>,
    /// Conteneur gardé ouvert tant que ses fichiers sont lisibles.
    _container: Option<Arc<Container>>,
}

impl ExternalData for Aff4Files {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let i: usize = key.parse().map_err(|_| io::Error::other(tr!("clé de fichier invalide", "invalid file key")))?;
        match self.streams.get(i) {
            Some(Some(s)) => s.read_at(offset, buf),
            _ => Err(io::Error::other(self.missing.get(i).cloned().flatten().unwrap_or_else(|| tr!("contenu absent du conteneur", "content missing from the container").into()))),
        }
    }
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64 {
        match key.parse::<usize>().ok().and_then(|i| self.streams.get(i)) {
            Some(Some(s)) => s.missing(offset, len),
            // Contenu absent du conteneur : rien ne se lit.
            _ => len,
        }
    }
}

/// Arborescence des fichiers d'un conteneur logique.
pub fn catalog(c: &Arc<Container>, items: &[String]) -> (Catalog, Aff4Files, Vec<String>, String) {
    let list = entries(c, items);
    let mut cat = Catalog::new();
    let mut dirs: HashMap<String, u32> = HashMap::new();
    let mut taken: HashMap<(u32, String), usize> = HashMap::new();
    let mut streams = Vec::new();
    let mut missing = Vec::new();
    let (mut files, mut folders, mut absent, mut hashed, mut local_times) = (0usize, 0usize, Vec::new(), 0usize, false);
    // Dossiers d'abord, pour que leurs dates soient celles du dossier acquis.
    let mut order: Vec<&Entry> = list.iter().collect();
    order.sort_by_key(|e| !e.folder);
    for e in order {
        let mut parts = components(&e.path);
        if parts.is_empty() {
            parts.push(tr!("(sans nom)", "(no name)").into());
        }
        let name = parts.pop().unwrap_or_default();
        let mut parent = ROOT;
        let mut key = String::new();
        for p in parts {
            key.push('/');
            key.push_str(&p);
            parent = *dirs.entry(key.clone()).or_insert_with(|| cat.add(Node::dir(parent, p.clone(), Status::Allocated)));
        }
        key.push('/');
        key.push_str(&name);
        if e.folder {
            if let Some(&id) = dirs.get(&key) {
                set_times(&mut cat.nodes[id as usize], c, &e.urn, &mut local_times);
                continue;
            }
        }
        // Deux éléments au même chemin : le second est renommé, rien n'est écrasé.
        let n = taken.entry((parent, name.clone())).or_insert(0);
        *n += 1;
        let shown = if *n > 1 { format!("{name} ({n})") } else { name.clone() };
        let mut node = Node::dir(parent, shown, Status::Allocated);
        node.is_dir = e.folder;
        set_times(&mut node, c, &e.urn, &mut local_times);
        if e.folder {
            folders += 1;
            let id = cat.add(node);
            dirs.insert(key, id);
            continue;
        }
        files += 1;
        if !e.hashes.is_empty() {
            hashed += 1;
        }
        node.size = e.size;
        node.data = DataLoc::External(Arc::from(streams.len().to_string()));
        if let Some(m) = &e.missing {
            absent.push(format!("{} ({m})", e.path));
        }
        streams.push(e.stream.clone());
        missing.push(e.missing.clone());
        cat.add(node);
    }
    cat.finish();
    let mut notes = vec![trf!(
        "Conteneur logique AFF4 : {files} fichier(s) et {folders} dossier(s), tels que l'outil d'acquisition les a copiés. \
         Ni fichiers effacés, ni espace non alloué, ni carving : seul ce qui a été acquis est là.", "AFF4 logical container: {files} file(s) and {folders} folder(s), as the acquisition tool copied them. No deleted files, no unallocated space, no carving: only what was acquired is there."
    )];
    if hashed > 0 {
        notes.push(trf!("{hashed} fichier(s) portent les empreintes calculées à l'acquisition : « Empreintes de l'image entière » les vérifie (vérification AFF4).", "{hashed} file(s) carry the hashes computed at acquisition: “Whole image hashes” verifies them (AFF4 verification)."));
    }
    if !absent.is_empty() {
        notes.push(trf!(
            "{} fichier(s) sans contenu lisible dans le conteneur : {}{}", "{} file(s) without readable content in the container: {}{}",
            absent.len(),
            absent.iter().take(10).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; ")),
            if absent.len() > 10 { " …" } else { "" }
        ));
    }
    if local_times {
        notes.push(tr!("Certaines dates n'indiquent pas de fuseau : elles sont à l'heure locale du poste d'origine.", "Some dates do not indicate a time zone: they are in the local time of the original computer.").into());
    }
    let label = c.volumes[0].path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (cat, Aff4Files { streams, missing, _container: Some(c.clone()) }, notes, label)
}

fn set_times(node: &mut Node, c: &Container, urn: &str, local_times: &mut bool) {
    let g = &c.graph;
    let mut precision = 0u8;
    let mut any_local = false;
    let mut get = |names: &[&str]| {
        let (st, digits, tz) = get_text(g, urn, names).and_then(parse_datetime)?;
        precision = precision.max(digits);
        any_local |= !tz;
        Some(st)
    };
    let created = get(&["birthTime"]);
    let modified = get(&["lastWritten"]);
    let accessed = get(&["lastAccessed"]);
    let changed = get(&["recordChanged"]);
    node.set_times(created, modified, accessed);
    if let Some(ch) = changed {
        node.extra_mut().changed = Some(ch);
    }
    node.precision = precision;
    if any_local {
        node.basis = TimeBasis::Local;
        *local_times = true;
    }
}

/// Volume des fichiers logiques, prêt à joindre à la preuve.
pub fn volume(c: &Arc<Container>, items: &[String], kind: &str) -> (CatVolume, usize) {
    let (catalog, files, notes, label) = catalog(c, items);
    let n = files.streams.len();
    let vol = CatVolume {
        index: 0,
        naming: Default::default(),
        offset: 0,
        len: 0,
        part_type: kind.to_string(),
        part_name: String::new(),
        fs: FsKind::Aff4Logical,
        label,
        cluster_size: 0,
        source: Arc::new(Aff4Source(Arc::new(super::stream::Empty))),
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes,
        external: Some(Arc::new(files)),
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    };
    (vol, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_xsd() {
        let (s, p, tz) = parse_datetime("2018-09-17T13:42:20+10:00").unwrap();
        assert_eq!((s.secs, p, tz), (1_537_155_740, 0, true));
        let (s, p, _) = parse_datetime("2016-12-07T03:40:14.127Z").unwrap();
        assert_eq!((s.secs, s.nanos, p), (1_481_082_014, 127_000_000, 3));
        let (_, _, tz) = parse_datetime("2016-12-07T03:40:14").unwrap();
        assert!(!tz);
        assert!(parse_datetime("hier").is_none());
    }

    #[test]
    fn chemins_windows_et_unix() {
        assert_eq!(components("./test_images/AFF4-L/dream.txt"), vec!["test_images", "AFF4-L", "dream.txt"]);
        assert_eq!(components("C:\\Users\\Ève\\a b.txt"), vec!["C:", "Users", "Ève", "a b.txt"]);
        assert_eq!(components("/"), Vec::<String>::new());
    }
}

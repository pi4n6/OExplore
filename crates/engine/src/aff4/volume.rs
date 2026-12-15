//! Volumes AFF4 : une archive ZIP (cas courant), ou un dossier (« AFF4
//! Directory » de c-aff4), vus comme un ensemble de segments nommés.
//!
//! Le nom d'un segment désigne un objet AFF4 (URN). Les règles de passage
//! d'un nom à l'autre viennent de pyaff4 (`escaping.py`) : jusqu'à la
//! version 1.0 du conteneur, les caractères spéciaux sont échappés en %XX
//! (« aff4%3A%2F%2F… ») ; à partir de 1.1, seuls les espaces le sont, et
//! l'URN reprend « %20 ». Un nom qui n'est pas une URN est relatif à celle
//! du volume.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::catalog::le16;
use crate::container::zip;
use crate::source::{read_full, RawSource, Source};

/// Au-delà, le conteneur est refusé plutôt que d'épuiser la mémoire.
const MAX_SEGMENTS: usize = 4_000_000;
/// Segment compressé (deflate) décompressé en entier et gardé en mémoire
/// jusqu'à cette taille (quatre au plus) ; au-delà, il est lu au fil de l'eau.
const INFLATE_WHOLE_MAX: u64 = 16 << 20;
/// Métadonnées (Turtle, index, cartes) : taille maximale acceptée.
pub const META_MAX: u64 = 1 << 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub tool: String,
}

impl Version {
    fn parse(text: &str) -> Option<Version> {
        let (mut major, mut minor, mut tool) = (None, None, String::new());
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            match k.trim() {
                "major" => major = v.trim().parse().ok(),
                "minor" => minor = v.trim().parse().ok(),
                "tool" => tool = v.trim().to_string(),
                _ => {}
            }
        }
        Some(Version { major: major?, minor: minor.unwrap_or(0), tool })
    }
    pub fn at_least(&self, major: u32, minor: u32) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    /// Taille du contenu.
    pub size: u64,
    /// Taille stockée (compressée), et méthode ZIP (0 : stocké, 8 : deflate).
    pub csize: u64,
    method: u16,
    pub crc: Option<u32>,
    local: u64,
    encrypted: bool,
}

enum Backing {
    Zip { src: Source, data_off: Vec<OnceLock<u64>> },
    Dir { files: Vec<PathBuf> },
}

/// Lecture au fil de l'eau d'un grand segment compressé.
struct Streaming {
    index: usize,
    pos: u64,
    decoder: flate2::read::DeflateDecoder<SrcReader>,
}

struct SrcReader {
    src: Source,
    pos: u64,
    end: u64,
}

impl Read for SrcReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let want = buf.len().min((self.end - self.pos) as usize);
        let n = self.src.read_at(self.pos, &mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("segment tronqué : le conteneur s'arrête avant sa fin", "truncated segment: the container stops before its end")));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

pub struct Volume {
    pub urn: String,
    /// Fichier (ou dossier) du volume, tel qu'il a été ouvert.
    pub path: PathBuf,
    pub version: Option<Version>,
    pub turtle: String,
    pub segments: Vec<Segment>,
    backing: Backing,
    by_urn: HashMap<String, usize>,
    by_norm: HashMap<String, usize>,
    by_name: HashMap<String, usize>,
    inflated: Mutex<Vec<(usize, Arc<Vec<u8>>)>>,
    streaming: Mutex<Option<Streaming>>,
    files: Mutex<Vec<(usize, Arc<File>)>>,
    /// Anomalies relevées à l'ouverture (segments tronqués, doublons…).
    pub notes: Vec<String>,
}

/// Décode les %XX d'une chaîne ; les séquences invalides restent telles quelles.
pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// URN d'un segment d'après son nom.
fn member_urn(name: &str, vol_urn: &str, v11: bool) -> String {
    let decoded = if v11 { name.replace(' ', "%20") } else { percent_decode(name) };
    if decoded.starts_with("aff4:") {
        decoded
    } else {
        format!("{vol_urn}/{decoded}")
    }
}

impl Volume {
    /// Ouvre un volume. `Ok(None)` : ce n'est pas un conteneur AFF4 (pas
    /// d'archive ZIP, ou pas de `information.turtle`).
    pub fn open(path: &Path) -> Result<Option<Volume>, String> {
        if path.is_dir() {
            return Volume::open_dir(path);
        }
        let mut head = [0u8; 4];
        let n = File::open(path).and_then(|mut f| f.read(&mut head)).map_err(|e| trf!("ouverture de {} : {e}", "opening {}: {e}", path.display()))?;
        if n < 4 || !(head == *b"PK\x03\x04" || head == *b"PK\x05\x06") {
            return Ok(None);
        }
        let (raw, _) = RawSource::open(path).map_err(|e| format!("{e:#}"))?;
        Volume::open_zip(Arc::new(raw), path)
    }

    /// Volume porté par une source quelconque (fichier, flux déchiffré).
    pub fn open_zip(src: Source, path: &Path) -> Result<Option<Volume>, String> {
        let Some(central) = zip::read_central(src.as_ref(), MAX_SEGMENTS)? else { return Ok(None) };
        if central.truncated {
            return Err(trf!("conteneur de plus de {MAX_SEGMENTS} segments : non pris en charge", "container of more than {MAX_SEGMENTS} segments: not supported"));
        }
        let len = src.len();
        let mut notes = Vec::new();
        let mut truncated = Vec::new();
        let segments: Vec<Segment> = central
            .entries
            .into_iter()
            .filter(|e| !e.is_dir)
            .map(|e| {
                if e.local.saturating_add(30).saturating_add(e.csize) > len {
                    truncated.push(e.name.clone());
                }
                Segment { name: e.name, size: e.size, csize: e.csize, method: e.method, crc: Some(e.crc), local: e.local, encrypted: e.encrypted }
            })
            .collect();
        if (segments.len() as u64) < central.announced.min(MAX_SEGMENTS as u64) && central.announced != 0xFFFF {
            notes.push(trf!("{} segment(s) annoncé(s), {} lu(s) : répertoire central incomplet", "{} segment(s) announced, {} read: incomplete central directory", central.announced, segments.len()));
        }
        if !truncated.is_empty() {
            notes.push(trf!(
                "{} segment(s) s'étendent au-delà de la fin du fichier (copie incomplète ?) : {}{}", "{} segment(s) extend beyond the end of the file (incomplete copy?): {}{}",
                truncated.len(),
                truncated.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                if truncated.len() > 5 { "…" } else { "" }
            ));
        }
        let comment = String::from_utf8_lossy(&central.comment).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
        let data_off = (0..segments.len()).map(|_| OnceLock::new()).collect();
        let vol = Volume::assemble(path, segments, Backing::Zip { src, data_off }, Some(comment), notes)?;
        Ok(vol)
    }

    fn open_dir(root: &Path) -> Result<Option<Volume>, String> {
        if !root.join("information.turtle").is_file() {
            return Ok(None);
        }
        let mut segments = Vec::new();
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir).map_err(|e| trf!("{} : {e}", "{}: {e}", dir.display()))?;
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
                if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    let rel = p.strip_prefix(root).unwrap_or(&p);
                    let name = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                    segments.push(Segment { name, size: meta.len(), csize: meta.len(), method: 0, crc: None, local: 0, encrypted: false });
                    files.push(p);
                    if segments.len() > MAX_SEGMENTS {
                        return Err(trf!("conteneur de plus de {MAX_SEGMENTS} segments : non pris en charge", "container of more than {MAX_SEGMENTS} segments: not supported"));
                    }
                }
            }
        }
        Volume::assemble(root, segments, Backing::Dir { files }, None, Vec::new())
    }

    fn assemble(path: &Path, segments: Vec<Segment>, backing: Backing, comment: Option<String>, mut notes: Vec<String>) -> Result<Option<Volume>, String> {
        let mut by_name = HashMap::new();
        let mut dups = 0usize;
        for (i, s) in segments.iter().enumerate() {
            // Un nom répété (ajout à un conteneur existant) : le dernier fait foi.
            if by_name.insert(s.name.clone(), i).is_some() {
                dups += 1;
            }
        }
        if dups > 0 {
            notes.push(trf!("{dups} segment(s) en double : le dernier de chaque nom fait foi", "{dups} duplicate segment(s): the last of each name is authoritative"));
        }
        if !by_name.contains_key("information.turtle") {
            return Ok(None);
        }
        let mut vol = Volume {
            urn: String::new(),
            path: path.to_path_buf(),
            version: None,
            turtle: String::new(),
            segments,
            backing,
            by_urn: HashMap::new(),
            by_norm: HashMap::new(),
            by_name,
            inflated: Mutex::new(Vec::new()),
            streaming: Mutex::new(None),
            files: Mutex::new(Vec::new()),
            notes,
        };
        let turtle = vol.read_named("information.turtle")?.ok_or(tr!("information.turtle illisible", "information.turtle unreadable"))?;
        vol.turtle = String::from_utf8_lossy(&turtle).into_owned();
        if let Some(v) = vol.read_named("version.txt")? {
            vol.version = Version::parse(&String::from_utf8_lossy(&v));
        }
        let description = vol.read_named("container.description")?.map(|d| String::from_utf8_lossy(&d).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string());
        vol.urn = [comment, description]
            .into_iter()
            .flatten()
            .find(|u| u.starts_with("aff4:") && !u.contains(char::is_whitespace))
            .or_else(|| volume_urn_from_turtle(&vol.turtle))
            .unwrap_or_else(|| format!("aff4://volume/{}", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
        let v11 = vol.version.as_ref().is_some_and(|v| v.at_least(1, 1));
        for (name, &i) in &vol.by_name {
            for urn in [member_urn(name, &vol.urn, v11), member_urn(name, &vol.urn, !v11)] {
                vol.by_norm.entry(percent_decode(&urn)).or_insert(i);
                vol.by_urn.entry(urn).or_insert(i);
            }
        }
        // Le décodage propre à la version l'emporte sur l'autre.
        for (name, &i) in &vol.by_name {
            let urn = member_urn(name, &vol.urn, v11);
            vol.by_norm.insert(percent_decode(&urn), i);
            vol.by_urn.insert(urn, i);
        }
        Ok(Some(vol))
    }

    fn read_named(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(&i) = self.by_name.get(name) else { return Ok(None) };
        self.read_all(i, META_MAX).map(Some).map_err(|e| trf!("{name} : {e}", "{name}: {e}"))
    }

    /// Segment qui porte l'objet `urn`.
    pub fn find(&self, urn: &str) -> Option<usize> {
        self.by_urn.get(urn).or_else(|| self.by_norm.get(&percent_decode(urn))).copied()
    }

    pub fn find_name(&self, name: &str) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    /// Fichier de la source, pour un volume porté par un fichier.
    pub fn file_len(&self) -> Option<u64> {
        match &self.backing {
            Backing::Zip { src, .. } => Some(src.len()),
            Backing::Dir { .. } => None,
        }
    }

    fn data_offset(&self, i: usize) -> io::Result<u64> {
        let Backing::Zip { src, data_off } = &self.backing else { return Ok(0) };
        if let Some(&o) = data_off[i].get() {
            return Ok(o);
        }
        let seg = &self.segments[i];
        let mut h = [0u8; 30];
        if read_full(src.as_ref(), seg.local, &mut h)? < 30 || &h[..4] != b"PK\x03\x04" {
            return Err(io::Error::other(trf!("segment « {} » : en-tête local introuvable (conteneur tronqué ou altéré)", "segment “{}”: local header not found (truncated or altered container)", seg.name)));
        }
        let off = seg.local + 30 + le16(&h, 26) as u64 + le16(&h, 28) as u64;
        let _ = data_off[i].set(off);
        Ok(off)
    }

    /// Lit le contenu du segment `i` à partir de `offset`. Rend 0 en fin de
    /// segment ; une lecture qui s'arrête avant (fichier tronqué) est une erreur.
    pub fn read_at(&self, i: usize, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let seg = &self.segments[i];
        if offset >= seg.size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((seg.size - offset) as usize);
        let buf = &mut buf[..want];
        if seg.encrypted {
            return Err(io::Error::other(trf!("segment « {} » chiffré par ZIP : non pris en charge", "segment “{}” encrypted by ZIP: not supported", seg.name)));
        }
        match &self.backing {
            Backing::Dir { files } => {
                // Le verrou ne sert qu'à retrouver le fichier ouvert : la lecture se
                // fait à une position donnée, hors verrou, plusieurs fils à la fois.
                let cached = self.files.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(j, _)| *j == i).map(|(_, f)| f.clone());
                let f = match cached {
                    Some(f) => f,
                    None => {
                        let f = Arc::new(File::open(&files[i])?);
                        let mut cache = self.files.lock().unwrap_or_else(|e| e.into_inner());
                        if cache.len() >= 8 {
                            cache.remove(0);
                        }
                        cache.push((i, f.clone()));
                        f
                    }
                };
                let mut done = 0;
                while done < want {
                    let n = crate::source::read_file_at(&f, offset + done as u64, &mut buf[done..])?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, trf!("segment « {} » plus court que prévu", "segment “{}” shorter than expected", seg.name)));
                    }
                    done += n;
                }
                Ok(done)
            }
            Backing::Zip { src, .. } => match seg.method {
                0 => {
                    let start = self.data_offset(i)?;
                    let n = read_full(src.as_ref(), start + offset, buf)?;
                    if n < want {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, trf!("segment « {} » tronqué : le conteneur s'arrête avant sa fin", "segment “{}” truncated: the container stops before its end", seg.name)));
                    }
                    Ok(n)
                }
                8 if seg.size <= INFLATE_WHOLE_MAX => {
                    let data = self.inflated(i)?;
                    let o = offset as usize;
                    buf.copy_from_slice(&data[o..o + want]);
                    Ok(want)
                }
                8 => self.read_streaming(i, offset, buf),
                m => Err(io::Error::other(trf!("segment « {} » : méthode de compression ZIP {m} non prise en charge", "segment “{}”: ZIP compression method {m} not supported", seg.name))),
            },
        }
    }

    fn deflate_reader(&self, i: usize) -> io::Result<flate2::read::DeflateDecoder<SrcReader>> {
        let Backing::Zip { src, .. } = &self.backing else { return Err(io::Error::other(tr!("pas une archive", "not an archive"))) };
        let start = self.data_offset(i)?;
        let seg = &self.segments[i];
        Ok(flate2::read::DeflateDecoder::new(SrcReader { src: src.clone(), pos: start, end: start + seg.csize }))
    }

    fn inflated(&self, i: usize) -> io::Result<Arc<Vec<u8>>> {
        {
            let cache = self.inflated.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, d)) = cache.iter().find(|(j, _)| *j == i) {
                return Ok(d.clone());
            }
        }
        let seg = &self.segments[i];
        let mut out = Vec::with_capacity(seg.size as usize);
        self.deflate_reader(i)?.take(seg.size + 1).read_to_end(&mut out)?;
        if out.len() as u64 != seg.size {
            return Err(io::Error::other(trf!("segment « {} » : {} octets une fois décompressé, {} annoncés", "segment “{}”: {} bytes once decompressed, {} announced", seg.name, out.len(), seg.size)));
        }
        let data = Arc::new(out);
        let mut cache = self.inflated.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 4 {
            cache.remove(0);
        }
        cache.push((i, data.clone()));
        Ok(data)
    }

    fn read_streaming(&self, i: usize, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self.streaming.lock().unwrap_or_else(|e| e.into_inner());
        let reuse = guard.as_ref().is_some_and(|s| s.index == i && s.pos <= offset);
        if !reuse {
            *guard = Some(Streaming { index: i, pos: 0, decoder: self.deflate_reader(i)? });
        }
        let st = guard.as_mut().expect("créé juste au-dessus");
        let mut skip = offset - st.pos;
        let mut scratch = vec![0u8; 1 << 16];
        while skip > 0 {
            let n = st.decoder.read(&mut scratch[..skip.min(1 << 16) as usize])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("segment compressé plus court que prévu", "compressed segment shorter than expected")));
            }
            skip -= n as u64;
            st.pos += n as u64;
        }
        let mut done = 0;
        while done < buf.len() {
            let n = st.decoder.read(&mut buf[done..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("segment compressé plus court que prévu", "compressed segment shorter than expected")));
            }
            done += n;
            st.pos += n as u64;
        }
        Ok(done)
    }

    /// Contenu entier d'un segment (métadonnées), au plus `limit` octets.
    pub fn read_all(&self, i: usize, limit: u64) -> io::Result<Vec<u8>> {
        let size = self.segments[i].size;
        if size > limit {
            return Err(io::Error::other(trf!("segment « {} » démesuré ({size} octets)", "oversized segment “{}” ({size} bytes)", self.segments[i].name)));
        }
        let mut out = vec![0u8; size as usize];
        let mut done = 0;
        while done < out.len() {
            let n = self.read_at(i, done as u64, &mut out[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        out.truncate(done);
        Ok(out)
    }

    /// Vérifie le CRC-32 d'un segment ZIP. `None` : pas de CRC (dossier).
    /// `progress` reçoit les octets lus au fur et à mesure.
    pub fn check_crc(&self, i: usize, cancel: &std::sync::atomic::AtomicBool, progress: &mut dyn FnMut(u64)) -> io::Result<Option<bool>> {
        let seg = &self.segments[i];
        let (Some(expected), Backing::Zip { src, .. }) = (seg.crc, &self.backing) else { return Ok(None) };
        let mut crc = flate2::Crc::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        let mut reader: Box<dyn Read> = match seg.method {
            0 => {
                let start = self.data_offset(i)?;
                Box::new(SrcReader { src: src.clone(), pos: start, end: start + seg.size })
            }
            8 => Box::new(self.deflate_reader(i)?),
            _ => return Ok(None),
        };
        loop {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(io::Error::other(tr!("vérification interrompue", "verification interrupted")));
            }
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            crc.update(&buf[..n]);
            total += n as u64;
            progress(n as u64);
        }
        Ok(Some(total == seg.size && crc.sum() == expected))
    }
}

/// URN du volume déclarée dans ses métadonnées (sujet de type ZipVolume).
fn volume_urn_from_turtle(turtle: &str) -> Option<String> {
    let triples = super::turtle::parse(turtle, 0).ok()?;
    triples
        .iter()
        .find(|t| {
            t.p == super::turtle::RDF_TYPE
                && t.o.iri().and_then(super::vocab::local).is_some_and(|l| matches!(l, "ZipVolume" | "zip_volume" | "Volume" | "volume" | "directory" | "DirectoryVolume"))
        })
        .and_then(|t| t.s.iri().map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_segments_vers_urn() {
        assert_eq!(member_urn("aff4%3A%2F%2Fc215/00000000", "aff4://v", false), "aff4://c215/00000000");
        assert_eq!(member_urn("information.turtle", "aff4://v", false), "aff4://v/information.turtle");
        // pyaff4 1.1 : chemin relatif au volume, espaces non échappés.
        assert_eq!(member_urn("/test_images/a b.txt", "aff4://v", true), "aff4://v//test_images/a%20b.txt");
        // 1.0 : « % » lui-même échappé en %25.
        assert_eq!(member_urn("my%2520file", "aff4://v", false), "aff4://v/my%20file");
        assert_eq!(percent_decode("a%2Fb%zz%4"), "a/b%zz%4");
    }

    #[test]
    fn fichier_de_version() {
        let v = Version::parse("major=1\r\nminor=1\r\ntool=pyaff4\r\n").unwrap();
        assert!(v.at_least(1, 1) && !v.at_least(1, 2));
        assert_eq!(v.tool, "pyaff4");
        assert!(Version::parse("rien").is_none());
    }
}

//! AFF4 (Advanced Forensic Format 4), en lecture seule.
//!
//! Un conteneur AFF4 est un ou plusieurs volumes (archives ZIP, ou dossiers)
//! dont les métadonnées RDF (`information.turtle`) décrivent les objets :
//! images de disque (`aff4:Image`), cartes (`aff4:Map`), flux d'image
//! compressés par blocs (`aff4:ImageStream`), fichiers logiques (AFF4-L,
//! `aff4:FileImage`), flux chiffrés (`aff4:EncryptedStream`).
//!
//! Pris en charge, d'après le standard 1.0, pyaff4 et c-aff4, et vérifié sur
//! les images de référence du standard :
//! - le standard (Evimetry 3.x, pyaff4, c-aff4), les images antérieures au
//!   standard (Evimetry 1.x-2.1, `http://afflib.org/2009/aff4#`) et l'ancien
//!   format de pyaff4 et c-aff4 ;
//! - les images réparties sur plusieurs fichiers (cherchés dans le dossier
//!   du premier) : un volume manquant est une erreur, pas des zéros ;
//! - les compressions zlib, deflate, snappy, LZ4 et l'absence de compression ;
//!   toute autre méthode est refusée ;
//! - les zones illisibles (`aff4:UnreadableData`) et non acquises
//!   (`aff4:UnknownData`), signalées comme erreurs d'acquisition ;
//! - les conteneurs logiques (AFF4-L) et ceux chiffrés par mot de passe ;
//! - la vérification de l'intégrité par l'arbre d'empreintes du standard
//!   (empreintes par bloc, carte, image), les empreintes du contenu des flux
//!   et des fichiers, et les CRC-32 des segments ZIP (`verify`).

pub mod codec;
pub mod logical;
pub mod stream;
pub mod turtle;
pub mod verify;
pub mod vocab;
pub mod volume;

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use crate::catalog::{Catalog, FsScan, Unlock, Unlocked, Volume as CatVolume};
use crate::cipher::{aes_unwrap, pbkdf2_sha256_cancellable, Xts128};
use crate::crypto::{EncKind, Encryption};
use crate::source::{ImageFormat, ImageSource, Opened, Source, Verify};
use crate::volume::FsKind;

use codec::Codec;
use stream::{ByteRange, Empty, ImageStream, MapStream, SegmentStream, StreamRef, SymKind};
use turtle::{Graph, Term};
use vocab::{get, get_all, get_iri, get_text, get_u64, has_type, of_type, types, AFF4, LEGACY};
use volume::{Volume, META_MAX};

/// Dialecte des métadonnées, pour le dire à l'examinateur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// Standard 1.0 (Evimetry 3.x, c-aff4, pyaff4).
    Standard,
    /// Standard 1.1 et suivants : conteneurs logiques (AFF4-L), chiffrement.
    Standard11,
    /// Antérieur au standard (Evimetry 1.x-2.1).
    PreStandard,
    /// Ancien format de pyaff4 et c-aff4, sans `version.txt`.
    Ancien,
}

impl Dialect {
    pub fn label(self) -> &'static str {
        match self {
            Dialect::Standard => "AFF4 standard 1.0",
            Dialect::Standard11 => tr!("AFF4 standard 1.1 et suivants (AFF4-L)", "AFF4 standard 1.1 and later (AFF4-L)"),
            Dialect::PreStandard => tr!("AFF4 antérieur au standard (Evimetry 1.x-2.1)", "Pre-standard AFF4 (Evimetry 1.x-2.1)"),
            Dialect::Ancien => tr!("AFF4 ancien format (pyaff4 ou c-aff4 d'avant le standard)", "Old-format AFF4 (pyaff4 or c-aff4 from before the standard)"),
        }
    }
}

/// Un conteneur ouvert : ses volumes et leur graphe de métadonnées réuni.
pub struct Container {
    pub volumes: Vec<Arc<Volume>>,
    pub graph: Graph,
    pub dialect: Dialect,
    streams: Mutex<HashMap<String, (StreamRef, Option<SymKind>)>>,
    images: Mutex<HashMap<String, Arc<ImageStream>>>,
    maps: Mutex<HashMap<String, Arc<MapStream>>>,
    keys: Mutex<HashMap<String, Xts128>>,
    /// Volumes attendus mais introuvables : URN.
    pub missing_volumes: Vec<String>,
}

/// Vérification du contenu d'un conteneur chiffré, remplie au déverrouillage.
pub type VerifySlot = Arc<Mutex<Option<Arc<dyn Verify>>>>;

/// Profondeur de références entre flux (carte vers carte…) au-delà de laquelle
/// le conteneur est jugé incohérent.
const MAX_DEPTH: usize = 16;

impl Container {
    /// Ouvre le conteneur dont `path` est un volume, avec les autres volumes
    /// qu'il désigne, cherchés dans le même dossier. `Ok(None)` : pas AFF4.
    pub fn open(path: &Path) -> Result<Option<Container>, String> {
        let Some(first) = Volume::open(path)? else { return Ok(None) };
        let mut c = Container::from_volume(first)?;
        c.discover(path)?;
        Ok(Some(c))
    }

    fn from_volume(first: Volume) -> Result<Container, String> {
        let mut graph = Graph::default();
        graph.extend(turtle::parse(&first.turtle, 0)?);
        let dialect = match &first.version {
            Some(v) if v.at_least(1, 1) => Dialect::Standard11,
            Some(_) => Dialect::Standard,
            None if graph.triples.iter().any(|t| t.p.starts_with(LEGACY)) => Dialect::PreStandard,
            None => Dialect::Ancien,
        };
        Ok(Container {
            volumes: vec![Arc::new(first)],
            graph,
            dialect,
            streams: Mutex::new(HashMap::new()),
            images: Mutex::new(HashMap::new()),
            maps: Mutex::new(HashMap::new()),
            keys: Mutex::new(HashMap::new()),
            missing_volumes: Vec::new(),
        })
    }

    fn loaded(&self, urn: &str) -> bool {
        self.volumes.iter().any(|v| v.urn == urn)
    }

    /// Volumes désignés par `aff4:stored` (l'objet est rangé dans ce volume)
    /// et pas encore chargés.
    fn wanted(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in &self.graph.triples {
            if vocab::local(&t.p) != Some("stored") {
                continue;
            }
            if let Some(v) = t.o.iri().filter(|v| v.starts_with("aff4:") && !self.loaded(v)) {
                if !out.iter().any(|o| o == v) {
                    out.push(v.to_string());
                }
            }
        }
        out
    }

    /// Cherche dans le dossier de `path` les autres volumes du conteneur.
    fn discover(&mut self, path: &Path) -> Result<(), String> {
        let mut wanted = self.wanted();
        if wanted.is_empty() {
            return Ok(());
        }
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let me = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut candidates: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("aff4") || e.eq_ignore_ascii_case("af4")))
                    .filter(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()) != me)
                    .collect()
            })
            .unwrap_or_default();
        candidates.sort();
        let mut opened: Vec<Volume> = Vec::new();
        for p in candidates {
            // Un fichier illisible ou qui n'est pas AFF4 est ignoré : il n'appartient pas au conteneur.
            if let Ok(Some(v)) = Volume::open(&p) {
                opened.push(v);
            }
        }
        while let Some(pos) = opened.iter().position(|v| wanted.contains(&v.urn)) {
            let v = opened.remove(pos);
            let doc = self.volumes.len();
            self.graph.extend(turtle::parse(&v.turtle, doc).map_err(|e| trf!("{} : {e}", "{}: {e}", v.path.display()))?);
            self.volumes.push(Arc::new(v));
            wanted = self.wanted();
        }
        self.missing_volumes = wanted;
        Ok(())
    }

    fn missing_hint(&self, what: &str, urn: &str) -> String {
        let stored = get_iri(&self.graph, urn, &["stored"]).filter(|v| !self.loaded(v));
        let dir = self.volumes[0].path.parent().map(|p| p.display().to_string()).unwrap_or_default();
        match stored {
            Some(v) => trf!(
                "{what} {urn} est rangé dans le volume {v}, introuvable dans le dossier {dir} : l'image est répartie sur plusieurs fichiers, placez-les tous dans le même dossier", "{what} {urn} is stored in volume {v}, not found in folder {dir}: the image is spread over several files, place them all in the same folder"
            ),
            None => trf!("{what} {urn} introuvable dans le conteneur", "{what} {urn} not found in the container"),
        }
    }

    /// Volumes manquants dont un objet, au moins, n'est pas lisible ailleurs.
    /// (Un volume sans URN déclarée peut être désigné sous un autre nom que
    /// celui qu'on lui a donné : ses objets se trouvent quand même.)
    fn unreadable_volumes(&self) -> Vec<String> {
        self.missing_volumes
            .iter()
            .filter(|v| {
                self.graph.triples.iter().filter(|t| vocab::local(&t.p) == Some("stored") && t.o.iri() == Some(v.as_str())).filter_map(|t| t.s.key()).any(|s| {
                    !self.volumes.iter().any(|v| v.urn == s) && self.volume_with(s).is_none() && self.bevy_volume(s).is_none() && self.volume_with(&format!("{s}/map")).is_none()
                })
            })
            .cloned()
            .collect()
    }

    /// Volume qui porte le segment `name`.
    fn volume_with(&self, name: &str) -> Option<(Arc<Volume>, usize)> {
        self.volumes.iter().find_map(|v| v.find(name).map(|i| (v.clone(), i)))
    }

    /// Flux désigné par `urn`, et sa nature s'il est symbolique.
    pub fn stream(&self, urn: &str) -> Result<(StreamRef, Option<SymKind>), String> {
        self.stream_at(urn, 0)
    }

    fn stream_at(&self, urn: &str, depth: usize) -> Result<(StreamRef, Option<SymKind>), String> {
        if depth > MAX_DEPTH {
            return Err(trf!("références entre flux trop profondes ou circulaires ({urn})", "references between streams too deep or circular ({urn})"));
        }
        if let Some((s, k)) = stream::symbolic(urn) {
            return Ok((s, Some(k)));
        }
        if let Some(x) = self.streams.lock().unwrap_or_else(|e| e.into_inner()).get(urn) {
            return Ok(x.clone());
        }
        let made: (StreamRef, Option<SymKind>) = self.make_stream(urn, depth)?;
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(urn.to_string(), made.clone());
        Ok(made)
    }

    fn make_stream(&self, urn: &str, depth: usize) -> Result<(StreamRef, Option<SymKind>), String> {
        let g = &self.graph;
        if let Some((target, off, len)) = stream::byte_range(urn) {
            let (inner, _) = self.stream_at(target, depth + 1)?;
            return Ok((Arc::new(ByteRange { inner, offset: off, len }), None));
        }
        let t = types(g, urn);
        let is = |names: &[&str]| t.iter().any(|x| names.contains(x));
        if is(&["EncryptedStream"]) {
            return Ok((self.encrypted_stream(urn)?, None));
        }
        if is(&["Map", "map"]) {
            return Ok((self.map(urn, depth)?, None));
        }
        if is(&["ImageStream", "image", "stream"]) {
            if get_u64(g, urn, &["size"]) == Some(0) && self.bevy_volume(urn).is_none() {
                return Ok((Arc::new(Empty), None));
            }
            return Ok((self.image_stream(urn)?, None));
        }
        // Flux à adressage par empreinte (conteneurs dédupliqués de pyaff4).
        if let Some(ds) = get_iri(g, urn, &["dataStream"]) {
            if ds != urn {
                return self.stream_at(ds, depth + 1);
            }
        }
        if let Some((vol, index)) = self.volume_with(urn) {
            return Ok((Arc::new(SegmentStream { vol, index }), None));
        }
        if get_u64(g, urn, &["size"]) == Some(0) {
            return Ok((Arc::new(Empty), None));
        }
        Err(self.missing_hint(tr!("l'objet", "the object"), urn))
    }

    fn bevy_volume(&self, urn: &str) -> Option<Arc<Volume>> {
        self.bevy_bases(urn).iter().find_map(|base| {
            let first = format!("{base}{:08}", 0);
            [first.clone(), format!("{first}.index"), format!("{first}/index")].iter().find_map(|n| self.volume_with(n).map(|(v, _)| v))
        })
    }

    /// Préfixes des noms de segments d'un flux d'image. Magnet AXIOM les
    /// nomme d'après le chemin d'origine du fichier (« C%3A\\…\\00000000 »,
    /// relevé dans pyaff4). Ce second nom n'est essayé qu'à défaut du nom
    /// standard, quel que soit l'outil déclaré : un contenu présent dans le
    /// conteneur n'est jamais déclaré absent pour une question de nommage.
    fn bevy_bases(&self, urn: &str) -> Vec<String> {
        let mut bases = vec![format!("{urn}/")];
        if let Some(orig) = get_text(&self.graph, urn, &["originalPathName", "originalFileName", "original_filename"]) {
            let prefix: String = urn.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
            bases.push(format!("{prefix}/{orig}\\"));
        }
        bases
    }

    /// Flux d'image (`aff4:ImageStream`).
    pub fn image_stream(&self, urn: &str) -> Result<Arc<ImageStream>, String> {
        if let Some(s) = self.images.lock().unwrap_or_else(|e| e.into_inner()).get(urn) {
            return Ok(s.clone());
        }
        let g = &self.graph;
        let vol = self.bevy_volume(urn).ok_or_else(|| self.missing_hint(tr!("le flux d'image", "the image stream"), urn))?;
        let size = get_u64(g, urn, &["size"]).unwrap_or(0);
        let chunk = get_u64(g, urn, &["chunkSize", "chunk_size"]).unwrap_or(32 * 1024);
        let per = get_u64(g, urn, &["chunksInSegment", "chunks_in_segment", "chunks_per_segment", "chunksPerSegment"]).unwrap_or(1024);
        let method = get(g, urn, &["compressionMethod", "CompressionMethod", "compression"]).map(|t| match t {
            Term::Iri(s) => s.clone(),
            Term::Literal { value, .. } => value.clone(),
            Term::Blank(s) => s.clone(),
        });
        let codec = Codec::from_iri(method.as_deref()).map_err(|e| trf!("flux {urn} : {e}", "stream {urn}: {e}"))?;
        let s = Arc::new(ImageStream::with_bases(urn, self.bevy_bases(urn), vol, size, chunk, per, codec, None)?);
        self.images.lock().unwrap_or_else(|e| e.into_inner()).insert(urn.to_string(), s.clone());
        Ok(s)
    }

    fn encrypted_stream(&self, urn: &str) -> Result<Arc<ImageStream>, String> {
        let key = self.keys.lock().unwrap_or_else(|e| e.into_inner()).get(urn).cloned().ok_or_else(|| trf!("flux chiffré {urn} : mot de passe nécessaire", "encrypted stream {urn}: password required"))?;
        let g = &self.graph;
        let vol = self.bevy_volume(urn).ok_or_else(|| self.missing_hint(tr!("le flux chiffré", "the encrypted stream"), urn))?;
        let size = get_u64(g, urn, &["size"]).unwrap_or(0);
        let chunk = get_u64(g, urn, &["chunkSize"]).unwrap_or(512);
        let per = get_u64(g, urn, &["chunksInSegment"]).unwrap_or(1024);
        Ok(Arc::new(ImageStream::new(urn, vol, size, chunk, per, Codec::Stored, Some(key))?))
    }

    /// Carte (`aff4:Map`) : ses cibles sont ouvertes ici, et une cible
    /// introuvable est une erreur dès l'ouverture.
    pub fn map(&self, urn: &str, depth: usize) -> Result<Arc<MapStream>, String> {
        if let Some(m) = self.maps.lock().unwrap_or_else(|e| e.into_inner()).get(urn) {
            return Ok(m.clone());
        }
        let g = &self.graph;
        let (vol, map_i) = self.volume_with(&format!("{urn}/map")).ok_or_else(|| self.missing_hint(tr!("la carte", "the map"), urn))?;
        let idx_i = vol.find(&format!("{urn}/idx")).ok_or_else(|| trf!("carte {urn} : index des cibles (idx) introuvable", "map {urn}: target index (idx) not found"))?;
        let raw = vol.read_all(map_i, META_MAX).map_err(|e| trf!("carte {urn} : {e}", "map {urn}: {e}"))?;
        let idx = stream::parse_idx(&vol.read_all(idx_i, META_MAX).map_err(|e| trf!("carte {urn} : {e}", "map {urn}: {e}"))?);
        // Ancien c-aff4 : type « map » de l'espace standard, champs inversés.
        let declared_swapped = g.objects(urn, turtle::RDF_TYPE).any(|t| t.iri() == Some(&format!("{AFF4}map")));
        // Le n° de cible est au même endroit dans les deux ordres : les cibles sont les mêmes.
        let used: HashSet<u32> = stream::parse_ranges(&raw, false).iter().chain(stream::parse_ranges(&raw, true).iter()).map(|r| r.target).collect();
        // Les motifs des zones illisibles ou non acquises repartent à chaque
        // bloc du flux de données de la carte.
        let period = idx
            .iter()
            .filter(|t| has_type(g, t, &["ImageStream", "image", "stream"]))
            .find_map(|t| get_u64(g, t, &["chunkSize", "chunk_size"]))
            .filter(|&p| p > 0)
            .unwrap_or(stream::TILE_PERIOD);
        let mut targets = Vec::with_capacity(idx.len());
        let mut kinds = Vec::with_capacity(idx.len());
        for (i, t) in idx.iter().enumerate() {
            if !used.contains(&(i as u32)) {
                targets.push(None);
                kinds.push(None);
                continue;
            }
            let (s, k) = match stream::symbolic_with(t, period) {
                Some((s, k)) => (s, Some(k)),
                None => self.stream_at(t, depth + 1).map_err(|e| trf!("carte {urn}, cible « {t} » : {e}", "map {urn}, target “{t}”: {e}"))?,
            };
            targets.push(Some(s));
            kinds.push(k);
        }
        if let Some(bad) = used.iter().find(|&&t| t as usize >= idx.len()) {
            return Err(trf!("carte {urn} : cible n° {bad} absente de l'index des cibles", "map {urn}: target no. {bad} missing from the target index"));
        }
        // L'ordre des champs se vérifie : dans le bon, chaque entrée a une
        // longueur et tombe dans sa cible. Une carte dont le type annonce un
        // ordre et dont les entrées suivent l'autre se lit dans l'autre, en le
        // disant : sinon chaque zone du disque serait lue au mauvais endroit
        // de son flux, avec des données réelles mais déplacées.
        let entries = raw.len() / 28;
        let coherent = |swapped: bool| {
            let r = stream::parse_ranges(&raw, swapped);
            r.len() == entries
                && r.iter().all(|x| {
                    let target = targets.get(x.target as usize).and_then(Option::as_ref);
                    kinds.get(x.target as usize).copied().flatten().is_some() || target.is_some_and(|t| x.target_offset.checked_add(x.length).is_some_and(|e| e <= t.len()))
                })
        };
        let mut note = None;
        let swapped = if !coherent(declared_swapped) && coherent(!declared_swapped) {
            note = Some(trf!(
                "Carte {urn} : ses entrées suivent l'ordre {} et non celui que son type annonce ; elle est lue dans cet ordre, le seul où chaque zone tombe dans son flux.", "Map {urn}: its entries follow the order {} and not the one its type announces; it is read in that order, the only one in which each area falls in its stream.",
                if declared_swapped { tr!("du standard", "of the standard") } else { tr!("de l'ancien c-aff4", "of the old c-aff4") }
            ));
            !declared_swapped
        } else {
            declared_swapped
        };
        let ranges = stream::normalize(stream::parse_ranges(&raw, swapped));
        let end = ranges.last().map_or(0, |r| r.map_offset + r.length);
        let size = get_u64(g, urn, &["size"]).unwrap_or(end);
        let gap_urn = get_iri(g, urn, &["mapGapDefaultStream"]).map(str::to_string).unwrap_or_else(|| format!("{AFF4}Zero"));
        let (gap, gap_kind) = stream::symbolic_with(&gap_urn, period).ok_or_else(|| trf!("carte {urn} : flux par défaut inconnu « {gap_urn} »", "map {urn}: unknown default stream “{gap_urn}”"))?;
        let m = Arc::new(MapStream { urn: urn.to_string(), size, ranges, targets, target_urns: idx, target_kinds: kinds, gap, gap_kind: Some(gap_kind), note });
        self.maps.lock().unwrap_or_else(|e| e.into_inner()).insert(urn.to_string(), m.clone());
        Ok(m)
    }

    /// Images de disque (ou de mémoire) que le conteneur décrit, avec leurs
    /// flux de données possibles.
    pub fn disk_images(&self) -> Vec<(String, Vec<String>)> {
        let g = &self.graph;
        let logical = |s: &str| has_type(g, s, &["FileImage", "FolderImage", "Folder"]);
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for s in of_type(g, &["DiskImage", "ContiguousImage", "VolumeImage", "MemoryImage", "Image"]) {
            if logical(s) || out.iter().any(|(u, _)| u == s) {
                continue;
            }
            let ds: Vec<String> = get_all(g, s, &["dataStream"]).into_iter().filter_map(Term::iri).map(str::to_string).collect();
            if !ds.is_empty() {
                out.push((s.to_string(), ds));
            } else if has_type(g, s, &["Map", "map", "ImageStream", "image", "stream"]) && get_text(g, s, &["originalFileName", "originalPathName", "original_filename"]).is_none() {
                // Image antérieure au standard : la carte est l'image elle-même.
                out.push((s.to_string(), vec![s.to_string()]));
            }
        }
        if !out.is_empty() {
            return out;
        }
        // Sans nœud d'image : les cartes qu'aucune autre ne désigne, puis les flux seuls.
        let targeted: HashSet<String> = self
            .graph
            .triples
            .iter()
            .filter(|t| matches!(vocab::local(&t.p), Some("dependentStream") | Some("dataStream") | Some("contains")))
            .filter_map(|t| t.o.iri().map(str::to_string))
            .collect();
        for s in of_type(g, &["Map", "map"]) {
            if !targeted.contains(s) && !logical(s) {
                out.push((s.to_string(), vec![s.to_string()]));
            }
        }
        if out.is_empty() {
            for s in of_type(g, &["ImageStream", "image", "stream"]) {
                if !targeted.contains(s) && !logical(s) && get_text(g, s, &["originalFileName", "originalPathName", "original_filename"]).is_none() {
                    out.push((s.to_string(), vec![s.to_string()]));
                }
            }
        }
        out
    }

    /// Fichiers et dossiers d'un conteneur logique (AFF4-L).
    pub fn logical_items(&self) -> Vec<String> {
        let g = &self.graph;
        let mut out: Vec<String> = of_type(g, &["FileImage", "FolderImage", "Folder"]).into_iter().map(str::to_string).collect();
        // Ancien pmem et AFF4-L sans `FileImage` : une image qui porte un nom de fichier d'origine.
        for s in of_type(g, &["Image"]) {
            if !out.iter().any(|o| o == s) && get_all(g, s, &["dataStream"]).is_empty() && get_text(g, s, &["originalFileName", "originalPathName", "original_filename"]).is_some() {
                out.push(s.to_string());
            }
        }
        out
    }

    /// Volume qui déclare porter l'objet (`aff4:stored`), s'il est chargé.
    pub fn stored_in(&self, urn: &str) -> Option<&Arc<Volume>> {
        let v = get_iri(&self.graph, urn, &["stored"])?;
        self.volumes.iter().find(|x| x.urn == v)
    }

    pub fn files(&self) -> Vec<PathBuf> {
        self.volumes.iter().map(|v| v.path.clone()).collect()
    }
}

/// Flux AFF4 vu comme une source du moteur.
pub struct Aff4Source(pub StreamRef);

impl ImageSource for Aff4Source {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        self.0.missing(offset, len)
    }
}

// ------------------------------------------------------------ ouverture

/// Vrai si `path` est un volume AFF4 (archive ZIP avec `information.turtle`,
/// ou dossier AFF4).
pub fn is_aff4(path: &Path) -> bool {
    matches!(Volume::open(path), Ok(Some(_)))
}

/// Ouvre un conteneur AFF4. `Ok(None)` : ce n'est pas un conteneur AFF4.
/// `secrets` : mots de passe essayés sur un conteneur chiffré.
pub fn open(path: &Path, secrets: &[String]) -> Result<Option<Opened>, String> {
    let Some(c) = Container::open(path)? else { return Ok(None) };
    let c = Arc::new(c);
    let mut meta = container_meta(&c);
    let mut warnings: Vec<String> = c.volumes.iter().flat_map(|v| v.notes.iter().map(move |n| trf!("{} : {n}", "{}: {n}", v.path.display()))).collect();
    let missing = c.unreadable_volumes();
    if !missing.is_empty() {
        warnings.push(trf!(
            "Le conteneur désigne {} volume(s) introuvable(s) dans le dossier ({}) : ce qui y est rangé ne peut pas être lu.", "The container designates {} volume(s) not found in the folder ({}): what is stored there cannot be read.",
            missing.len(),
            missing.join(", ")
        ));
    }

    let images = c.disk_images();
    let logical = c.logical_items();
    if let Some(choice) = choose_image(&c, &images)? {
        let (image, stream_urn, data, size_warning) = choice;
        warnings.extend(size_warning);
        meta.extend(image_meta(&c, &image, &stream_urn));
        if images.len() > 1 {
            let others: Vec<String> = images.iter().filter(|(u, _)| *u != image).map(|(u, _)| u.clone()).collect();
            warnings.push(trf!(
                "Ce conteneur AFF4 contient {} images : seule {image} est ouverte. Autre(s) : {}.", "This AFF4 container contains {} images: only {image} is opened. Other(s): {}.",
                images.len(),
                others.join(", ")
            ));
        }
        let mut acquisition_errors = Vec::new();
        let block = get_u64(&c.graph, &image, &["blockSize"]).filter(|&b| b > 0 && b <= 1 << 16).unwrap_or(512);
        // Taille de secteur déclarée par l'image : seulement si elle l'est.
        let mut disk = crate::geometry::Disk::default();
        if let Some(b) = get_u64(&c.graph, &image, &["blockSize"]) {
            disk.set_sector(b, tr!("métadonnées de l'AFF4 (aff4:blockSize)", "AFF4 metadata (aff4:blockSize)"));
        }
        if let Ok(m) = c.map(&stream_urn, 0) {
            warnings.extend(m.note.clone());
            let regions = m.special_regions();
            let (bad, unknown): (Vec<&stream::Region>, Vec<&stream::Region>) = regions.iter().partition(|r| r.2 == SymKind::Unreadable);
            if !bad.is_empty() {
                let total: u64 = bad.iter().map(|r| r.1).sum();
                for r in &bad {
                    acquisition_errors.push((r.0 / block, r.1.div_ceil(block)));
                }
                let list: Vec<String> = acquisition_errors.iter().take(20).map(|(s, n)| if *n == 1 { format!("{s}") } else { format!("{s}–{}", s + n - 1) }).collect();
                let more = if acquisition_errors.len() > 20 { trf!(" et {} autre(s) plage(s)", " and {} other range(s)", acquisition_errors.len() - 20) } else { String::new() };
                meta.push((tr!("Erreurs d'acquisition", "Acquisition errors").into(), trf!("{} secteur(s) de {block} octets illisible(s) à l'acquisition : {}{more}", "{} sector(s) of {block} bytes unreadable at acquisition: {}{more}", total.div_ceil(block), list.join(", "))));
                warnings.push(trf!(
                    "L'outil d'acquisition n'a pas pu lire {} ({} plage(s)) : ces zones se lisent comme le motif « UNREADABLEDATA » prévu par le standard, pas comme la donnée d'origine.", "The acquisition tool could not read {} ({} range(s)): these areas read as the “UNREADABLEDATA” pattern provided by the standard, not as the original data.",
                    crate::catalog::fmt_size(total),
                    bad.len()
                ));
            }
            if !unknown.is_empty() {
                let total: u64 = unknown.iter().map(|r| r.1).sum();
                meta.push((tr!("Zones non acquises", "Unacquired areas").into(), trf!("{} en {} plage(s) (acquisition partielle)", "{} in {} range(s) (partial acquisition)", crate::catalog::fmt_size(total), unknown.len())));
                warnings.push(trf!(
                    "Acquisition partielle : {} du disque n'ont pas été acquis ({} plage(s), par exemple de l'espace non alloué laissé de côté) ; ces zones se lisent comme le motif « UNKNOWN » prévu par le standard.", "Partial acquisition: {} of the disk were not acquired ({} range(s), for example unallocated space left aside); these areas read as the “UNKNOWN” pattern provided by the standard.",
                    crate::catalog::fmt_size(total),
                    unknown.len()
                ));
            }
        }
        let mut extra_volumes = Vec::new();
        if !logical.is_empty() {
            let (vol, n) = logical::volume(&c, &logical, tr!("fichiers logiques du conteneur AFF4", "logical files of the AFF4 container"));
            warnings.push(trf!("Le conteneur porte aussi {n} fichier(s) logique(s) : ils sont rangés dans un volume à part.", "The container also carries {n} logical file(s): they are placed in a separate volume."));
            extra_volumes.push(vol);
        }
        let verifier: Arc<dyn Verify> = Arc::new(verify::Aff4Verifier::new(c.clone(), Some((image, stream_urn)), logical));
        return Ok(Some(Opened {
            source: Arc::new(Aff4Source(data)),
            format: ImageFormat::Aff4,
            meta,
            stored_hashes: Vec::new(),
            acquisition_errors,
            warnings,
            verifier: Some(verifier),
            extra_volumes,
            disk,
        }));
    }

    if !logical.is_empty() {
        let (vol, _) = logical::volume(&c, &logical, tr!("fichiers logiques (AFF4-L)", "logical files (AFF4-L)"));
        let verifier: Arc<dyn Verify> = Arc::new(verify::Aff4Verifier::new(c.clone(), None, logical));
        return Ok(Some(Opened {
            source: Arc::new(Aff4Source(Arc::new(Empty))),
            format: ImageFormat::Aff4Logical,
            meta,
            stored_hashes: Vec::new(),
            acquisition_errors: Vec::new(),
            warnings,
            verifier: Some(verifier),
            extra_volumes: vec![vol],
            disk: Default::default(),
        }));
    }

    let encrypted: Vec<String> = of_type(&c.graph, &["EncryptedStream"]).into_iter().map(str::to_string).collect();
    if let Some(e) = encrypted.first() {
        let opener = Aff4Unlock::new(c.clone(), e.clone())?;
        meta.push((tr!("Chiffrement", "Encryption").into(), opener.describe()));
        let slot = opener.slot.clone();
        let mut vol = empty_volume(tr!("conteneur AFF4 chiffré", "encrypted AFF4 container"));
        vol.encryption = Some(opener.encryption());
        let opener = Arc::new(opener);
        let unlocked = secrets.iter().find_map(|s| opener.unlock(s, &AtomicBool::new(false), &|_, _| {}).ok());
        match unlocked {
            Some(u) => {
                let crate::catalog::Unlocked { scan, source, fs } = u;
                if let Some(s) = source {
                    vol.source = s.clone();
                    vol.len = s.len();
                }
                vol.fs = fs.unwrap_or(FsKind::Aff4Logical);
                vol.catalog = scan.catalog;
                vol.label = scan.label;
                vol.notes = scan.notes;
                vol.external = scan.external;
                vol.encryption = scan.encryption;
            }
            None => {
                vol.notes.push(tr!("Contenu chiffré : déverrouillez le conteneur avec son mot de passe (clic droit sur le volume, ou menu Traitements).", "Encrypted content: unlock the container with its password (right-click on the volume, or Processing menu).").into());
                vol.unlock = Some(opener);
            }
        }
        vol.catalog.finish();
        let verifier: Arc<dyn Verify> = Arc::new(verify::Aff4Verifier::encrypted(c.clone(), slot));
        return Ok(Some(Opened {
            source: Arc::new(Aff4Source(Arc::new(Empty))),
            format: ImageFormat::Aff4Logical,
            meta,
            stored_hashes: Vec::new(),
            acquisition_errors: Vec::new(),
            warnings,
            verifier: Some(verifier),
            extra_volumes: vec![vol],
            disk: Default::default(),
        }));
    }
    Err(tr!("conteneur AFF4 sans image de disque, sans fichier logique et sans flux chiffré : rien à lire", "AFF4 container without a disk image, without logical files and without an encrypted stream: nothing to read").into())
}

/// Image retenue : son URN, celui du flux qui la reconstitue, ce flux, et un
/// avertissement éventuel sur sa taille.
type Chosen = (String, String, StreamRef, Option<String>);

/// Choisit l'image à ouvrir : disque avant tout, puis la plus grande. Pour une
/// image répartie (une carte par volume), la carte du volume ouvert.
///
/// Le flux qui reconstitue le disque est la carte quand il y en a une : le flux
/// compressé sur lequel elle s'appuie range les données acquises bout à bout,
/// sans les zones vides ni les zones non acquises, et chaque partition y est
/// décalée. Ouvert à la place de la carte, il montre une table de partitions
/// juste et des partitions où aucun système de fichiers n'est à sa place (et
/// qui passaient pour chiffrées), alors que le carving y retrouve tous les
/// fichiers. Certains outils ne désignent que ce flux comme données de l'image,
/// ou le citent avant la carte : la carte qui s'appuie sur lui, ou qui désigne
/// l'image, passe donc devant, et un flux de la taille déclarée de l'image
/// devant un flux d'une autre taille. Rend aussi un avertissement si le flux
/// retenu n'a pas la taille déclarée de l'image.
fn choose_image(c: &Container, images: &[(String, Vec<String>)]) -> Result<Option<Chosen>, String> {
    if images.is_empty() {
        return Ok(None);
    }
    let g = &c.graph;
    let mut ranked: Vec<&(String, Vec<String>)> = images.iter().collect();
    ranked.sort_by_key(|(u, _)| {
        let disk = has_type(g, u, &["DiskImage"]);
        let size = get_u64(g, u, &["size"]).unwrap_or(0);
        (std::cmp::Reverse(disk), std::cmp::Reverse(size))
    });
    let (image, streams) = ranked[0];
    let is_map = |s: &str| has_type(g, s, &["Map", "map"]);
    let maps = of_type(g, &["Map", "map"]);
    let mut candidates: Vec<String> = Vec::new();
    let add = |s: &str, out: &mut Vec<String>| {
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    };
    for s in streams {
        if !is_map(s) {
            // Cartes qui s'appuient sur ce flux (`dependentStream`), ou qu'il désigne (`target`).
            for &m in &maps {
                let depends = get_all(g, m, &["dependentStream"]).iter().any(|t| t.iri() == Some(s.as_str()));
                if depends || get_iri(g, s, &["target"]) == Some(m) {
                    add(m, &mut candidates);
                }
            }
        }
        add(s, &mut candidates);
    }
    // Cartes qui désignent l'image sans en être les données déclarées.
    for &m in &maps {
        if get_iri(g, m, &["target"]) == Some(image.as_str()) {
            add(m, &mut candidates);
        }
    }
    let declared = get_u64(g, image, &["size"]).filter(|&n| n > 0).or_else(|| {
        let count = get_u64(g, image, &["sectorCount", "blockCount"])?;
        let block = get_u64(g, image, &["blockSize"]).filter(|&b| b > 0 && b <= 1 << 16).unwrap_or(512);
        count.checked_mul(block)
    });
    let first_vol = &c.volumes[0].urn;
    let mut opened = Vec::new();
    let mut last_err = String::new();
    for (rank, s) in candidates.iter().enumerate() {
        match c.stream(s) {
            Ok((st, _)) => opened.push((rank, s.as_str(), st)),
            Err(e) => last_err = e,
        }
    }
    opened.sort_by_key(|(rank, s, st)| (declared.is_some_and(|d| st.len() != d), !is_map(s), get_iri(g, s, &["stored"]) != Some(first_vol.as_str()), *rank));
    let Some((_, s, st)) = opened.into_iter().next() else {
        return Err(trf!("image {image} illisible : {last_err}", "image {image} unreadable: {last_err}"));
    };
    let warning = declared.filter(|&d| st.len() != d).map(|d| {
        trf!(
            "Le flux de l'image {image} ({s}) fait {} octets, alors que l'image en déclare {d} : le disque reconstitué ne correspond pas à ce que l'outil d'acquisition annonce, partitions et fichiers peuvent ne pas être à leur place.", "The stream of image {image} ({s}) is {} bytes, while the image declares {d}: the rebuilt disk does not match what the acquisition tool announces, partitions and files may not be in their place.",
            st.len()
        )
    });
    Ok(Some((image.clone(), s.to_string(), st, warning)))
}

fn empty_volume(kind: &str) -> CatVolume {
    let mut catalog = Catalog::new();
    catalog.finish();
    CatVolume {
        index: 0,
        offset: 0,
        len: 0,
        part_type: kind.to_string(),
        part_name: String::new(),
        fs: FsKind::Aff4Logical,
        label: String::new(),
        cluster_size: 0,
        source: Arc::new(Aff4Source(Arc::new(Empty))),
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    }
}

// ------------------------------------------------------------ métadonnées

/// Libellés des propriétés d'acquisition, par nom local.
fn labels() -> Vec<(&'static str, &'static str)> {
    vec![
    ("caseName", tr!("Nom du dossier", "Case name")),
    ("caseDescription", tr!("Description du dossier", "Case description")),
    ("caseNumber", tr!("Numéro de dossier", "Case number")),
    ("evidenceNumber", tr!("Numéro de scellé", "Evidence number")),
    ("examiner", tr!("Examinateur", "Examiner")),
    ("notes", "Notes"),
    ("timestamp", tr!("Date de la note", "Note date")),
    ("startTime", tr!("Début de l'acquisition", "Acquisition start")),
    ("StartTime", tr!("Début de l'acquisition", "Acquisition start")),
    ("endTime", tr!("Fin de l'acquisition", "Acquisition end")),
    ("EndTime", tr!("Fin de l'acquisition", "Acquisition end")),
    ("operation", tr!("Opération", "Operation")),
    ("Operation", tr!("Opération", "Operation")),
    ("timeSource", tr!("Source de l'heure", "Time source")),
    ("TimeSource", tr!("Source de l'heure", "Time source")),
    ("acquisitionCompletionState", tr!("État de l'acquisition", "Acquisition state")),
    ("acquisitionTool", tr!("Outil d'acquisition", "Acquisition tool")),
    ("diskMake", tr!("Fabricant du disque", "Disk manufacturer")),
    ("make", tr!("Fabricant du disque", "Disk manufacturer")),
    ("diskModel", tr!("Modèle du disque", "Disk model")),
    ("model", tr!("Modèle du disque", "Disk model")),
    ("diskSerial", tr!("Numéro de série du disque", "Disk serial number")),
    ("serial", tr!("Numéro de série du disque", "Disk serial number")),
    ("diskFirmware", tr!("Micrologiciel du disque", "Disk firmware")),
    ("firmwareString", tr!("Micrologiciel du disque", "Disk firmware")),
    ("diskInterfaceType", tr!("Interface du disque", "Disk interface")),
    ("diskInterfaceType_", tr!("Interface du disque", "Disk interface")),
    ("diskDeviceName", tr!("Périphérique source", "Source device")),
    ("deviceName", tr!("Périphérique source", "Source device")),
    ("diskDeviceType", tr!("Type de périphérique", "Device type")),
    ("DeviceType", tr!("Type de périphérique", "Device type")),
    ("diskDeviceRole", tr!("Rôle du périphérique", "Device role")),
    ("deviceRole", tr!("Rôle du périphérique", "Device role")),
    ("diskPartitionTableType", tr!("Table de partitions déclarée", "Declared partition table")),
    ("partitionTableType", tr!("Table de partitions déclarée", "Declared partition table")),
    ("diskNumberOfPartitions", tr!("Nombre de partitions déclaré", "Declared number of partitions")),
    ("numberOfPartitions", tr!("Nombre de partitions déclaré", "Declared number of partitions")),
    ("blockSize", tr!("Taille de secteur", "Sector size")),
    ("sectorCount", tr!("Nombre de secteurs", "Number of sectors")),
    ("blockCount", tr!("Nombre de secteurs", "Number of sectors")),
    ("creationTime", tr!("Création du conteneur", "Container creation")),
    ("CreationTime", tr!("Création du conteneur", "Container creation")),
    ("ClientName", tr!("Agent d'acquisition", "Acquisition agent")),
    ("ClientVersion", tr!("Version de l'agent", "Agent version")),
    ("ClientBuildInformation", tr!("Compilation de l'agent", "Agent build")),
    ("vendor", tr!("Fabricant de la machine", "Machine manufacturer")),
    ("productName", tr!("Modèle de la machine", "Machine model")),
    ("biosVendor", "BIOS"),
    ("biosVersion", tr!("Version du BIOS", "BIOS version")),
]
}

/// Propriétés techniques, déjà exploitées ailleurs ou sans intérêt pour l'examinateur.
fn technical(local: &str) -> bool {
    matches!(
        local,
        "stored" | "contains" | "target" | "dataStream" | "dependentStream" | "size" | "chunkSize" | "chunk_size" | "chunksInSegment" | "chunks_in_segment" | "chunks_per_segment"
            | "compressionMethod" | "CompressionMethod" | "compression" | "version" | "interface" | "mapGapDefaultStream" | "mapVersion" | "Queries" | "keyBag"
    ) || local.to_ascii_lowercase().contains("hash")
}

fn label_of(local: &str) -> String {
    labels().iter().find(|(k, _)| *k == local).map(|(_, v)| v.to_string()).unwrap_or_else(|| format!("AFF4 {local}"))
}

/// Propriétés littérales d'un nœud, en (libellé, valeur), sans doublon.
fn literal_props(g: &Graph, s: &str, out: &mut Vec<(String, String)>) {
    for (p, o) in g.properties(s) {
        let Some(local) = vocab::local(p) else { continue };
        if technical(local) {
            continue;
        }
        let Some(v) = o.literal() else { continue };
        if v.trim().is_empty() {
            continue;
        }
        let entry = (label_of(local), v.trim().to_string());
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
}

fn container_meta(c: &Container) -> Vec<(String, String)> {
    let mut meta = Vec::new();
    let v0 = &c.volumes[0];
    let tool = v0.version.as_ref().map(|v| trf!(", version {}.{}, écrit par {}", ", version {}.{}, written by {}", v.major, v.minor, if v.tool.is_empty() { tr!("un outil non nommé", "an unnamed tool") } else { &v.tool })).unwrap_or_default();
    meta.push((tr!("Conteneur AFF4", "AFF4 container").to_string(), format!("{}{tool}", c.dialect.label())));
    if c.volumes.len() > 1 {
        meta.push((tr!("Volumes du conteneur", "Container volumes").into(), c.volumes.iter().map(|v| v.path.display().to_string()).collect::<Vec<_>>().join(", ")));
    }
    for v in &c.volumes {
        literal_props(&c.graph, &v.urn, &mut meta);
    }
    meta
}

/// Métadonnées d'acquisition de l'image : son nœud, ses cartes et flux, et
/// les notes de dossier, horodatages et outils qui les désignent.
fn image_meta(c: &Container, image: &str, stream_urn: &str) -> Vec<(String, String)> {
    let g = &c.graph;
    let mut meta = vec![(tr!("Image AFF4", "AFF4 image").to_string(), image.to_string())];
    let kinds: Vec<&str> = types(g, image);
    if !kinds.is_empty() {
        meta.push((tr!("Nature de l'image", "Image kind").into(), kinds.join(", ")));
    }
    let mut related: Vec<String> = vec![image.to_string(), stream_urn.to_string()];
    for s in get_all(g, image, &["dataStream"]).into_iter().filter_map(Term::iri) {
        if !related.iter().any(|r| r == s) {
            related.push(s.to_string());
        }
    }
    let mut props = Vec::new();
    literal_props(g, image, &mut props);
    let mut annexes: Vec<&str> = Vec::new();
    for r in &related {
        for pred in ["target", "contains"] {
            for ns in [AFF4, LEGACY] {
                for s in g.subjects(&format!("{ns}{pred}"), r) {
                    if !annexes.contains(&s) && !c.volumes.iter().any(|v| v.urn == s) {
                        annexes.push(s);
                    }
                }
            }
        }
    }
    for s in annexes {
        if has_type(g, s, &["ImageStream", "image", "stream", "Map", "map"]) {
            continue;
        }
        literal_props(g, s, &mut props);
    }
    meta.extend(props);
    // Compression du ou des flux de données.
    if let Ok(m) = c.map(stream_urn, 0) {
        // Ce qui reconstitue le disque : la carte, pas le flux où les données sont rangées bout à bout.
        meta.push((
            tr!("Disque reconstitué par", "Disk rebuilt by").into(),
            trf!("la carte {stream_urn} ({}, {} zone(s) remise(s) à leur place)", "the map {stream_urn} ({}, {} area(s) put back in their place)", crate::catalog::fmt_size(m.size), m.ranges.len()),
        ));
        let mut seen = Vec::new();
        for t in m.target_urns.iter() {
            if let Ok(s) = c.image_stream(t) {
                if !seen.contains(t) {
                    seen.push(t.clone());
                    meta.push((
                        tr!("Flux de données", "Data stream").into(),
                        trf!("{t} : {}, compression {}, blocs de {} octets, {} par segment", "{t}: {}, compression {}, chunks of {} bytes, {} per segment", crate::catalog::fmt_size(s.size), s.codec.label(), s.chunk_size, s.chunks_per_segment),
                    ));
                }
            }
        }
    } else if let Ok(s) = c.image_stream(stream_urn) {
        meta.push((tr!("Flux de données", "Data stream").into(), trf!("{stream_urn} : compression {}, blocs de {} octets, {} par segment", "{stream_urn}: compression {}, chunks of {} bytes, {} per segment", s.codec.label(), s.chunk_size, s.chunks_per_segment)));
    }
    meta.push((
        tr!("Empreintes AFF4", "AFF4 hashes").into(),
        tr!("celles que l'outil d'acquisition a stockées portent sur les flux internes et sur l'arbre d'empreintes du conteneur, pas sur le disque reconstitué : \
         elles se vérifient par « Empreintes de l'image entière » (vérification AFF4).", "those stored by the acquisition tool cover the internal streams and the container's hash tree, not the rebuilt disk: they are verified by “Whole image hashes” (AFF4 verification).")
            .into(),
    ));
    for (algo, v) in vocab::hashes(g, image, &["hash"]) {
        meta.push((trf!("Empreinte stockée de l'image ({})", "Stored image hash ({})", algo.label()), v));
    }
    meta
}

// ------------------------------------------------------------ chiffrement

/// Enveloppe de clé par mot de passe (`aff4:PasswordWrappedKeyBag`).
#[derive(Clone)]
struct KeyBag {
    salt: Vec<u8>,
    iterations: u32,
    key_size: usize,
    wrapped: Vec<u8>,
}

/// Déverrouillage d'un conteneur AFF4 chiffré par mot de passe.
pub struct Aff4Unlock {
    outer: Arc<Container>,
    stream: String,
    bags: Vec<KeyBag>,
    others: Vec<String>,
    /// Vérification du contenu déchiffré, une fois le conteneur ouvert.
    pub slot: VerifySlot,
}

impl Aff4Unlock {
    fn new(outer: Arc<Container>, stream: String) -> Result<Aff4Unlock, String> {
        let g = &outer.graph;
        let mut bags = Vec::new();
        let mut others = Vec::new();
        for kb in get_all(g, &stream, &["keyBag"]).into_iter().filter_map(Term::key) {
            if has_type(g, kb, &["PasswordWrappedKeyBag"]) {
                let hexv = |n: &str| get_text(g, kb, &[n]).and_then(vocab::unhex);
                let (Some(salt), Some(wrapped)) = (hexv("salt"), hexv("wrappedKey")) else { continue };
                let iterations = get_u64(g, kb, &["iterations"]).unwrap_or(0).min(u32::MAX as u64) as u32;
                let key_size = get_u64(g, kb, &["keySizeInBytes"]).unwrap_or(32) as usize;
                if iterations == 0 || !(16..=64).contains(&key_size) {
                    continue;
                }
                bags.push(KeyBag { salt, iterations, key_size, wrapped });
            } else {
                others.push(types(g, kb).join(", "));
            }
        }
        if bags.is_empty() && others.is_empty() {
            return Err(trf!("flux chiffré {stream} sans enveloppe de clé lisible", "encrypted stream {stream} without a readable key wrapper"));
        }
        Ok(Aff4Unlock { outer, stream, bags, others, slot: Arc::new(Mutex::new(None)) })
    }

    fn describe(&self) -> String {
        let mut s = trf!("AES-XTS, {} enveloppe(s) par mot de passe (PBKDF2-HMAC-SHA256", "AES-XTS, {} password key wrapper(s) (PBKDF2-HMAC-SHA256", self.bags.len());
        if let Some(b) = self.bags.first() {
            s.push_str(&trf!(", {} itérations", ", {} iterations", b.iterations));
        }
        s.push(')');
        if !self.others.is_empty() {
            s.push_str(&trf!(" ; {} enveloppe(s) par certificat (clé privée RSA), non prises en charge", "; {} certificate key wrapper(s) (RSA private key), not supported", self.others.len()));
        }
        s
    }

    fn encryption(&self) -> Encryption {
        let mut e = Encryption::new(EncKind::Aff4, true, tr!("Conteneur AFF4 chiffré : son contenu se lit avec le mot de passe choisi à l'acquisition.", "Encrypted AFF4 container: its content can be read with the password chosen at acquisition."));
        e.add(tr!("Méthode", "Method"), self.describe());
        e.add(tr!("Flux chiffré", "Encrypted stream"), self.stream.clone());
        e
    }
}

impl Unlock for Aff4Unlock {
    fn prompt(&self) -> String {
        tr!("Mot de passe du conteneur AFF4 chiffré", "Password of the encrypted AFF4 container").into()
    }

    fn unlock(&self, secret: &str, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> anyhow::Result<Unlocked> {
        if self.bags.is_empty() {
            trm!(anyhow::bail!("ce conteneur n'a que des enveloppes de clé par certificat (clé privée RSA) : non pris en charge", "this container only has certificate key wrappers (RSA private key): not supported"));
        }
        let mut vek = None;
        for (i, b) in self.bags.iter().enumerate() {
            progress(i as u64, self.bags.len() as u64);
            let kek = pbkdf2_sha256_cancellable(secret.as_bytes(), &b.salt, b.iterations, b.key_size, cancel).ok_or_else(|| trm!(anyhow::anyhow!("déverrouillage interrompu", "unlocking interrupted")))?;
            if let Some(k) = aes_unwrap(&kek, &b.wrapped) {
                vek = Some(k);
                break;
            }
        }
        let vek = vek.ok_or_else(|| trm!(anyhow::anyhow!("mot de passe refusé : l'enveloppe de clé ne s'ouvre pas", "password refused: the key wrapper does not open")))?;
        let xts = Xts128::new(&vek).ok_or_else(|| trm!(anyhow::anyhow!("clé de {} octets : AES-XTS 128 attendu (32 octets)", "key of {} bytes: AES-XTS 128 expected (32 bytes)", vek.len())))?;
        self.outer.keys.lock().unwrap_or_else(|e| e.into_inner()).insert(self.stream.clone(), xts);
        self.outer.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.stream);
        let (plain, _) = self.outer.stream(&self.stream).map_err(anyhow::Error::msg)?;
        let src: Source = Arc::new(Aff4Source(plain));
        let path = self.outer.volumes[0].path.join("(contenu déchiffré)");
        let inner = Volume::open_zip(src.clone(), &path).map_err(anyhow::Error::msg)?.ok_or_else(|| trm!(anyhow::anyhow!("contenu déchiffré illisible : ce n'est pas un conteneur AFF4 (mauvais mot de passe ?)", "unreadable decrypted content: this is not an AFF4 container (wrong password?)")))?;
        let inner = Arc::new(Container::from_volume(inner).map_err(anyhow::Error::msg)?);
        let mut enc = self.encryption();
        enc.unlocked = Some(tr!("mot de passe", "password").into());
        enc.summary = tr!("Conteneur AFF4 déverrouillé (mot de passe) : son contenu est déchiffré à la lecture, en mémoire ; la preuve n'est pas modifiée.", "AFF4 container unlocked (password): its content is decrypted when read, in memory; the evidence is not modified.").into();
        enc.add(tr!("Déverrouillé avec", "Unlocked with"), tr!("mot de passe", "password"));
        let logical = inner.logical_items();
        let images = inner.disk_images();
        if let Some((image, stream_urn, data, _)) = choose_image(&inner, &images).map_err(anyhow::Error::msg)? {
            let disk: Source = Arc::new(Aff4Source(data));
            let fs = crate::volume::detect_fs(disk.as_ref());
            let mut scan = if fs.is_parsed() {
                crate::fs::scan(fs, &disk, progress)?
            } else {
                let mut cat = Catalog::new();
                cat.finish();
                FsScan { catalog: cat, label: String::new(), cluster_size: 0, free_runs: Vec::new(), notes: vec![tr!("Aucun système de fichiers reconnu dans l'image déchiffrée : elle reste consultable en hexadécimal.", "No file system recognized in the decrypted image: it remains viewable in hexadecimal.").into()], external: None, encryption: None }
            };
            scan.notes.insert(0, trf!("Image {image} du conteneur déchiffré.", "Image {image} of the decrypted container."));
            scan.encryption = Some(enc);
            *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(verify::Aff4Verifier::new(inner.clone(), Some((image, stream_urn)), logical)));
            return Ok(Unlocked { scan, source: Some(disk), fs: Some(fs) });
        }
        let (catalog, external, notes, label) = logical::catalog(&inner, &logical);
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(verify::Aff4Verifier::new(inner.clone(), None, logical)));
        Ok(Unlocked {
            scan: FsScan { catalog, label, cluster_size: 0, free_runs: Vec::new(), notes, external: Some(Box::new(external)), encryption: Some(enc) },
            source: None,
            fs: Some(FsKind::Aff4Logical),
        })
    }
}

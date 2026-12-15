//! Index du contenu : le texte extrait des fichiers (voir `texte`), rangé
//! pour être cherché sans relire la preuve.
//!
//! Un index est fait de segments (`segment`), chacun écrit d'un coup puis
//! jamais modifié : une nouvelle indexation (fichiers carvés, objets enfants
//! extraits depuis) ajoute des segments, sans toucher aux anciens. Les
//! documents sont numérotés de 0 en suivant, d'un segment à l'autre ; un même
//! fichier peut en avoir plusieurs (pages d'un PDF, messages d'une boîte,
//! tranches d'un gros texte). Ce qui relie un document aux éléments de la
//! preuve n'est pas ici : l'application le tient, et l'affaire l'enregistre.
//!
//! Un index se range dans un dossier, avec son manifeste (`index.json`) : la
//! liste des segments, leur taille et leur SHA-256, vérifiés à l'ouverture.

pub mod mots;
pub mod requete;
pub mod segment;

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use requete::{Atome, Motif, Place, Requete};
pub use segment::{DocEntry, Ecrivain, Entree, Prepare, Segment};

/// Nom du manifeste dans le dossier d'un index.
pub const MANIFESTE: &str = "index.json";
/// Version du format du manifeste.
pub const FORMAT: u64 = 1;
/// Mots différents de l'index au plus pour un même texte cherché, tous
/// segments confondus : au-delà, la recherche est refusée (elle reviendrait à
/// lire presque tout l'index) et l'examinateur est invité à la préciser.
pub const MAX_MOTS: usize = 1_000_000;

/// Un index ouvert : ses segments, dans l'ordre des numéros de documents.
#[derive(Clone, Default)]
pub struct Index {
    pub segments: Vec<Arc<Segment>>,
}

/// Documents trouvés : pour chacun, le nombre d'occurrences des mots cherchés.
pub type Trouves = HashMap<u32, u32>;

impl Index {
    /// Nombre de documents.
    pub fn documents(&self) -> u32 {
        self.segments.last().map_or(0, |s| s.premier + s.docs.len() as u32)
    }

    /// Octets des segments, sur le disque.
    pub fn octets(&self) -> u64 {
        self.segments.iter().map(|s| s.octets).sum()
    }

    /// Le même index, avec un segment de plus (ses documents suivent ceux de l'index).
    pub fn avec(&self, s: Arc<Segment>) -> Index {
        let mut segments = self.segments.clone();
        segments.push(s);
        Index { segments }
    }

    fn segment_de(&self, id: u32) -> Option<&Arc<Segment>> {
        let i = self.segments.partition_point(|s| s.premier <= id).checked_sub(1)?;
        self.segments.get(i).filter(|s| s.contient(id))
    }

    pub fn doc(&self, id: u32) -> Option<&DocEntry> {
        self.segment_de(id)?.doc(id)
    }

    /// Texte d'un document.
    pub fn texte(&self, id: u32) -> io::Result<String> {
        self.segment_de(id).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, trf!("document {id} absent de l'index", "document {id} missing from the index")))?.texte(id)
    }

    /// Documents de l'index par empreinte de ce qui a été lu : un fichier au
    /// même contenu qu'un fichier déjà indexé reçoit les mêmes documents.
    pub fn par_source(&self) -> HashMap<[u8; 32], Vec<u32>> {
        let mut out: HashMap<[u8; 32], Vec<u32>> = HashMap::new();
        for s in &self.segments {
            for d in s.docs.iter().filter(|d| d.source != [0; 32]) {
                out.entry(d.source).or_default().push(d.id);
            }
        }
        out
    }

    /// Pour chaque texte cherché de la requête, les mots de l'index qui
    /// répondent : leurs listes, segment par segment. Le dictionnaire de
    /// chaque segment n'est parcouru en entier qu'une fois, pour tous les
    /// textes cherchés au milieu ou à la fin des mots.
    fn mots_de(&self, q: &Requete, cancel: &AtomicBool) -> Result<HashMap<Motif, Vec<Vec<Entree>>>, String> {
        let io = |e: io::Error| if e.kind() == io::ErrorKind::Interrupted { tr!("recherche interrompue", "search interrupted").to_string() } else { trf!("lecture de l'index impossible : {e}", "cannot read the index: {e}") };
        let mut motifs: Vec<&Motif> = Vec::new();
        let mut vus: HashSet<&Motif> = HashSet::new();
        for m in q.groupes.iter().flatten().chain(&q.exclus).flat_map(|a| a.motifs()) {
            if vus.insert(m) {
                motifs.push(m);
            }
        }
        let (parcourus, directs): (Vec<&Motif>, Vec<&Motif>) = motifs.into_iter().partition(|m| matches!(m.place, Place::Fin | Place::Dedans));
        let fermetures: Vec<_> = parcourus.iter().map(|&m| move |t: &[u8]| m.accepte(t)).collect();
        let gardes: Vec<segment::Garde<'_>> = fermetures.iter().map(|f| f as segment::Garde<'_>).collect();
        // Beaucoup de textes à chercher dans les mots (liste de termes) : un mot
        // du dictionnaire qu'aucun n'accepte est écarté en un seul passage.
        let pre = requete::prefiltre(parcourus.iter().copied());
        let avant = pre.as_ref().map(|p| move |t: &[u8]| p.is_match(t));
        let avant: Option<segment::Garde<'_>> = avant.as_ref().map(|f| f as segment::Garde<'_>);
        let mut out: HashMap<Motif, Vec<Vec<Entree>>> = HashMap::new();
        for s in &self.segments {
            if cancel.load(Ordering::Relaxed) {
                return Err(tr!("recherche interrompue", "search interrupted").into());
            }
            for &m in &directs {
                let v = match m.place {
                    Place::Exact => s.chercher(&m.forme).map_err(io)?.into_iter().collect(),
                    _ => s.prefixe(&m.forme).map_err(io)?,
                };
                out.entry(m.clone()).or_default().push(v);
            }
            if !gardes.is_empty() {
                for (&m, v) in parcourus.iter().zip(s.filtrer_si(avant, &gardes, cancel).map_err(io)?) {
                    out.entry(m.clone()).or_default().push(v);
                }
            }
        }
        for (m, v) in &out {
            if v.iter().map(Vec::len).sum::<usize>() > MAX_MOTS {
                return Err(trf!(
                    "« {} » se trouve dans plus de {MAX_MOTS} mots différents de l'index : la recherche reviendrait à le lire presque en entier. Précisez-la (texte plus long, mot entier entre guillemets).", "“{}” is found in more than {MAX_MOTS} different words of the index: the search would amount to reading it almost entirely. Make it more precise (longer text, whole word between quotes).",
                    m.decrire()
                ));
            }
        }
        Ok(out)
    }

    /// Occurrences des mots `listes` (segment par segment), document par document.
    fn compter(&self, listes: &[Vec<Entree>], cancel: &AtomicBool) -> Result<Trouves, String> {
        let io = |e: io::Error| trf!("lecture de l'index impossible : {e}", "cannot read the index: {e}");
        let mut out: Trouves = HashMap::new();
        for (s, l) in self.segments.iter().zip(listes) {
            for &e in l {
                if cancel.load(Ordering::Relaxed) {
                    return Err(tr!("recherche interrompue", "search interrupted").into());
                }
                for (id, n) in s.comptes(e).map_err(io)? {
                    *out.entry(id).or_default() += n;
                }
            }
        }
        Ok(out)
    }

    /// Positions des mots `listes`, document par document (dans l'ordre),
    /// pour les documents de `parmi` seulement s'il est donné.
    fn positions(&self, listes: &[Vec<Entree>], parmi: Option<&HashSet<u32>>, cancel: &AtomicBool) -> Result<HashMap<u32, Vec<u32>>, String> {
        let io = |e: io::Error| trf!("lecture de l'index impossible : {e}", "cannot read the index: {e}");
        let mut out: HashMap<u32, Vec<u32>> = HashMap::new();
        for (s, l) in self.segments.iter().zip(listes) {
            // Aucun document retenu dans ce segment : rien à lire.
            if parmi.is_some_and(|p| !p.iter().any(|&id| s.contient(id))) {
                continue;
            }
            for &e in l {
                if cancel.load(Ordering::Relaxed) {
                    return Err(tr!("recherche interrompue", "search interrupted").into());
                }
                for (id, pos) in s.liste(e).map_err(io)? {
                    if parmi.is_none_or(|p| p.contains(&id)) {
                        out.entry(id).or_default().extend(pos);
                    }
                }
            }
        }
        for v in out.values_mut() {
            v.sort_unstable();
        }
        Ok(out)
    }

    /// Documents où se trouve un atome, avec le nombre d'occurrences.
    fn atome(&self, a: &Atome, mots: &HashMap<Motif, Vec<Vec<Entree>>>, cancel: &AtomicBool) -> Result<Trouves, String> {
        let listes = |m: &Motif| mots.get(m).map(Vec::as_slice).unwrap_or(&[]);
        let v = match a {
            Atome::Mot(m) => return self.compter(listes(m), cancel),
            Atome::Expression(v) => v,
        };
        // Textes distincts, du plus rare au plus courant (d'après le nombre de
        // documents de leurs mots) : les positions des suivants ne sont lues
        // que pour les documents qui ont déjà tous les précédents.
        let mut distincts: Vec<&Motif> = Vec::new();
        for m in v {
            if !distincts.contains(&m) {
                distincts.push(m);
            }
        }
        let poids = |m: &Motif| listes(m).iter().flatten().map(|e| e.docs as u64).sum::<u64>();
        let mut ordre: Vec<usize> = (0..distincts.len()).collect();
        ordre.sort_by_key(|&k| poids(distincts[k]));
        let mut pos: Vec<HashMap<u32, Vec<u32>>> = vec![HashMap::new(); distincts.len()];
        let mut parmi: Option<HashSet<u32>> = None;
        for k in ordre {
            let l = self.positions(listes(distincts[k]), parmi.as_ref(), cancel)?;
            if l.is_empty() {
                return Ok(HashMap::new());
            }
            parmi = Some(l.keys().copied().collect());
            pos[k] = l;
        }
        let rang: Vec<usize> = v.iter().map(|m| distincts.iter().position(|d| *d == m).unwrap_or(0)).collect();
        let mut out: Trouves = HashMap::new();
        for id in parmi.unwrap_or_default() {
            let (Some(premiers), true) = (pos[rang[0]].get(&id), rang.iter().all(|&r| pos[r].contains_key(&id))) else { continue };
            let n = premiers
                .iter()
                .filter(|&&p| rang.iter().enumerate().skip(1).all(|(k, &r)| p.checked_add(k as u32).is_some_and(|q| pos[r][&id].binary_search(&q).is_ok())))
                .count();
            if n > 0 {
                out.insert(id, n as u32);
            }
        }
        Ok(out)
    }

    /// Octets de texte indexé (décompressé), tous documents confondus.
    pub fn octets_de_texte(&self) -> u64 {
        self.segments.iter().flat_map(|s| &s.docs).map(|d| d.texte_len).sum()
    }

    /// Documents qui répondent à une recherche, par mots ou par expression
    /// régulière. `fait` compte les octets de texte relus (expression régulière).
    pub fn rechercher(&self, r: &requete::Recherche, cancel: &AtomicBool, fait: &AtomicU64) -> Result<Trouves, String> {
        match r {
            requete::Recherche::Mots(q) => self.chercher(q, cancel),
            requete::Recherche::Regex(re) => self.chercher_regex(re, cancel, fait),
        }
    }

    /// Documents dont le texte répond à l'expression régulière, avec le nombre
    /// d'occurrences. L'index ne sert pas ici : tout le texte indexé est relu
    /// (décompressé), sur plusieurs fils. `fait` compte les octets relus.
    pub fn chercher_regex(&self, re: &regex::Regex, cancel: &AtomicBool, fait: &AtomicU64) -> Result<Trouves, String> {
        let docs: Vec<(u32, u64)> = self.segments.iter().flat_map(|s| &s.docs).map(|d| (d.id, d.texte_len)).collect();
        let suivant = AtomicUsize::new(0);
        let arret = AtomicBool::new(false);
        let fils = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 8).min(docs.len().max(1));
        let parts: Vec<Result<Vec<(u32, u32)>, String>> = std::thread::scope(|sc| {
            let mains: Vec<_> = (0..fils)
                .map(|_| {
                    sc.spawn(|| {
                        crate::limits::background_thread();
                        let mut out = Vec::new();
                        loop {
                            if cancel.load(Ordering::Relaxed) {
                                return Err(tr!("recherche interrompue", "search interrupted").to_string());
                            }
                            if arret.load(Ordering::Relaxed) {
                                return Ok(out);
                            }
                            let Some(&(id, n)) = docs.get(suivant.fetch_add(1, Ordering::Relaxed)) else { return Ok(out) };
                            let t = match self.texte(id) {
                                Ok(t) => t,
                                Err(e) => {
                                    arret.store(true, Ordering::Relaxed);
                                    return Err(trf!("lecture de l'index impossible (document {id}) : {e}", "cannot read the index (document {id}): {e}"));
                                }
                            };
                            let k = requete::occurrences_regex(re, &t).count();
                            if k > 0 {
                                out.push((id, u32::try_from(k).unwrap_or(u32::MAX)));
                            }
                            fait.fetch_add(n, Ordering::Relaxed);
                        }
                    })
                })
                .collect();
            mains.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(tr!("structure incohérente dans l'index : la recherche a été interrompue", "inconsistent structure in the index: the search was interrupted").into()))).collect()
        });
        let mut out: Trouves = HashMap::new();
        for p in parts {
            out.extend(p?);
        }
        Ok(out)
    }

    /// Documents qui répondent à la requête, avec le nombre d'occurrences.
    pub fn chercher(&self, q: &Requete, cancel: &AtomicBool) -> Result<Trouves, String> {
        let mots = self.mots_de(q, cancel)?;
        let mut groupes: Vec<Trouves> = Vec::with_capacity(q.groupes.len());
        for g in &q.groupes {
            let mut union: Trouves = HashMap::new();
            for a in g {
                if cancel.load(Ordering::Relaxed) {
                    return Err(tr!("recherche interrompue", "search interrupted").into());
                }
                for (id, n) in self.atome(a, &mots, cancel)? {
                    *union.entry(id).or_default() += n;
                }
            }
            if union.is_empty() {
                return Ok(HashMap::new());
            }
            groupes.push(union);
        }
        groupes.sort_by_key(|g| g.len());
        let mut iter = groupes.into_iter();
        let mut out = iter.next().unwrap_or_default();
        for g in iter {
            out.retain(|id, n| match g.get(id) {
                Some(m) => {
                    *n += m;
                    true
                }
                None => false,
            });
        }
        if !out.is_empty() {
            let mut exclus: HashSet<u32> = HashSet::new();
            for a in &q.exclus {
                exclus.extend(self.atome(a, &mots, cancel)?.into_keys());
            }
            out.retain(|id, _| !exclus.contains(id));
        }
        Ok(out)
    }
}

// ------------------------------------------------------------ dossier et manifeste

/// Un segment tel que le manifeste le décrit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decrit {
    pub fichier: String,
    pub sha256: String,
    pub octets: u64,
    pub premier: u32,
    pub documents: u32,
}

/// Manifeste d'un index rangé dans un dossier.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Manifeste {
    pub format: u64,
    pub oexplore: String,
    pub segments: Vec<Decrit>,
}

impl Manifeste {
    pub fn json(&self) -> String {
        let segs: Vec<serde_json::Value> = self
            .segments
            .iter()
            .map(|s| serde_json::json!({"fichier": s.fichier, "sha256": s.sha256, "octets": s.octets, "premier_document": s.premier, "documents": s.documents}))
            .collect();
        let v = serde_json::json!({
            "format": self.format,
            "oexplore": self.oexplore,
            "documents": self.segments.last().map_or(0, |s| s.premier as u64 + s.documents as u64),
            "segments": segs,
        });
        let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
        s.push('\n');
        s
    }

    pub fn parse(bytes: &[u8]) -> Result<Manifeste, String> {
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| trf!("manifeste illisible ({e})", "unreadable manifest ({e})"))?;
        let format = v["format"].as_u64().unwrap_or(0);
        if format != FORMAT {
            return Err(if format > FORMAT { trf!("index au format {format}, écrit par une version plus récente d'OExplore", "index in format {format}, written by a more recent version of OExplore") } else { tr!("ce n'est pas un manifeste d'index d'OExplore", "this is not an OExplore index manifest").into() });
        }
        let mut segments = Vec::new();
        for s in v["segments"].as_array().map(Vec::as_slice).unwrap_or_default() {
            let txt = |k: &str| s[k].as_str().map(str::to_string).ok_or_else(|| trf!("manifeste incomplet (champ {k})", "incomplete manifest (field {k})"));
            let num = |k: &str| s[k].as_u64().ok_or_else(|| trf!("manifeste incomplet (champ {k})", "incomplete manifest (field {k})"));
            let fichier = txt("fichier")?;
            // Un nom de fichier seul : rien hors du dossier de l'index.
            if fichier.contains(['/', '\\']) || fichier.starts_with('.') || !fichier.ends_with(".seg") {
                return Err(trf!("manifeste : nom de segment refusé « {fichier} »", "manifest: segment name refused “{fichier}”"));
            }
            let premier = u32::try_from(num("premier_document")?).map_err(|_| tr!("manifeste : numéro de document invalide", "manifest: invalid document number").to_string())?;
            let documents = u32::try_from(num("documents")?).map_err(|_| tr!("manifeste : nombre de documents invalide", "manifest: invalid number of documents").to_string())?;
            segments.push(Decrit { fichier, sha256: txt("sha256")?.to_ascii_lowercase(), octets: num("octets")?, premier, documents });
        }
        // Les segments se suivent, sans trou ni chevauchement.
        let mut attendu = 0u64;
        for s in &segments {
            if s.premier as u64 != attendu {
                return Err(tr!("manifeste : les segments ne se suivent pas", "manifest: the segments do not follow each other").into());
            }
            attendu += s.documents as u64;
        }
        // Clé « vestige » : manifestes écrits avant le changement de nom.
        let version = v["oexplore"].as_str().or_else(|| v["vestige"].as_str()).unwrap_or_default().to_string();
        Ok(Manifeste { format, oexplore: version, segments })
    }
}

/// SHA-256 d'un fichier, lu par blocs ; `cancel` l'interrompt.
pub fn sha256_fichier(path: &Path, cancel: &AtomicBool, avance: &mut dyn FnMut(u64)) -> io::Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(crate::hash::long_path(path))?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, tr!("interrompu", "interrupted")));
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        avance(n as u64);
    }
    Ok(segment::hex(&h.finalize()))
}

/// Copie `src` vers `dest`, fichier neuf : un provisoire laissé par une
/// session interrompue, ou un lien posé à son nom, est retiré d'abord ; il
/// n'est jamais suivi ni écrasé.
fn copier_neuf(src: &Path, dest: &Path) -> io::Result<()> {
    let long = crate::hash::long_path;
    let _ = std::fs::remove_file(long(dest));
    let mut r = std::fs::File::open(long(src))?;
    let mut w = crate::hash::create_new(dest)?;
    io::copy(&mut r, &mut w)?;
    w.sync_all()
}

impl Index {
    /// Manifeste de l'index tel qu'il serait rangé : segments sous leur nom,
    /// empreintes (calculées à l'écriture, ou relues).
    fn manifeste(&self, shas: &HashMap<PathBuf, String>) -> Manifeste {
        Manifeste {
            format: FORMAT,
            oexplore: crate::version(),
            segments: self
                .segments
                .iter()
                .map(|s| Decrit {
                    fichier: s.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    sha256: shas.get(&s.path).cloned().unwrap_or_default(),
                    octets: s.octets,
                    premier: s.premier,
                    documents: s.docs.len() as u32,
                })
                .collect(),
        }
    }

    /// Range l'index dans `dossier` : les segments qui n'y sont pas encore y
    /// sont copiés (un segment porte son empreinte dans son nom : déjà là, il
    /// n'est pas recopié), puis le manifeste est écrit (d'abord à côté, puis
    /// renommé). Les segments qui n'appartiennent plus à l'index sont retirés
    /// du dossier. `shas` : SHA-256 de chaque segment, par chemin. Rend le
    /// SHA-256 du manifeste écrit.
    pub fn ranger(&self, dossier: &Path, shas: &HashMap<PathBuf, String>, cancel: &AtomicBool) -> Result<String, String> {
        let long = crate::hash::long_path;
        std::fs::create_dir_all(long(dossier)).map_err(|e| trf!("dossier {} impossible à créer ({e})", "cannot create folder {} ({e})", dossier.display()))?;
        let m = self.manifeste(shas);
        for (s, d) in self.segments.iter().zip(&m.segments) {
            if d.sha256.is_empty() {
                return Err(trf!("empreinte du segment {} inconnue", "hash of segment {} unknown", s.path.display()));
            }
            let cible = dossier.join(&d.fichier);
            // Un lien posé au nom du segment ne compte pas : il est remplacé par le fichier.
            let deja = std::fs::symlink_metadata(long(&cible)).is_ok_and(|x| x.is_file() && x.len() == s.octets);
            if deja {
                continue;
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(tr!("arrêté à la demande", "stopped on request").into());
            }
            let provisoire = dossier.join(format!("{}.tmp", d.fichier));
            copier_neuf(&s.path, &provisoire).map_err(|e| {
                let _ = std::fs::remove_file(long(&provisoire));
                trf!("copie de {} impossible ({e})", "cannot copy {} ({e})", s.path.display())
            })?;
            std::fs::rename(long(&provisoire), long(&cible)).map_err(|e| {
                let _ = std::fs::remove_file(long(&provisoire));
                trf!("renommage de {} impossible ({e})", "cannot rename {} ({e})", provisoire.display())
            })?;
        }
        let texte = m.json();
        let provisoire = dossier.join(format!("{MANIFESTE}.tmp"));
        let ecrit = (|| -> io::Result<()> {
            use std::io::Write;
            // Un provisoire laissé par une session interrompue, ou un lien posé à
            // son nom, est retiré : jamais suivi ni écrasé.
            let _ = std::fs::remove_file(long(&provisoire));
            let mut f = crate::hash::create_new(&provisoire)?;
            f.write_all(texte.as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(long(&provisoire), long(&dossier.join(MANIFESTE)))
        })();
        if let Err(e) = ecrit {
            let _ = std::fs::remove_file(long(&provisoire));
            return Err(trf!("manifeste de l'index non écrit ({e})", "index manifest not written ({e})"));
        }
        // Ce que l'index ne référence plus : segments d'une indexation remplacée.
        let gardes: HashSet<&str> = m.segments.iter().map(|s| s.fichier.as_str()).collect();
        if let Ok(rd) = std::fs::read_dir(long(dossier)) {
            for e in rd.flatten() {
                let nom = e.file_name().to_string_lossy().into_owned();
                if nom.starts_with("segment-") && (nom.ends_with(".seg") || nom.ends_with(".tmp")) && !gardes.contains(nom.as_str()) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Ok(crate::hash::sha256_hex(texte.as_bytes()))
    }

    /// Ouvre l'index rangé dans `dossier`, segments vérifiés (taille et
    /// SHA-256) contre le manifeste. Rend aussi les empreintes des segments,
    /// par chemin, et le SHA-256 du manifeste.
    #[allow(clippy::type_complexity)]
    pub fn ouvrir(dossier: &Path, cancel: &AtomicBool, avance: &dyn Fn(u64, u64)) -> Result<(Index, HashMap<PathBuf, String>, String), String> {
        let long = crate::hash::long_path;
        let brut = std::fs::read(long(&dossier.join(MANIFESTE))).map_err(|e| trf!("manifeste {} illisible ({e})", "manifest {} unreadable ({e})", dossier.join(MANIFESTE).display()))?;
        let sha_manifeste = crate::hash::sha256_hex(&brut);
        let m = Manifeste::parse(&brut)?;
        let total: u64 = m.segments.iter().map(|s| s.octets).sum();
        let mut fait = 0u64;
        let mut index = Index::default();
        let mut shas = HashMap::new();
        for d in &m.segments {
            let path = dossier.join(&d.fichier);
            let octets = std::fs::metadata(long(&path)).map_err(|e| trf!("segment {} absent ({e})", "segment {} missing ({e})", d.fichier))?.len();
            if octets != d.octets {
                return Err(trf!("segment {} : {octets} octets au lieu de {} d'après le manifeste", "segment {}: {octets} bytes instead of {} according to the manifest", d.fichier, d.octets));
            }
            let sha = sha256_fichier(&path, cancel, &mut |n| {
                fait += n;
                avance(fait, total);
            })
            .map_err(|e| trf!("segment {} illisible ({e})", "segment {} unreadable ({e})", d.fichier))?;
            if sha != d.sha256 {
                return Err(trf!("segment {} ALTÉRÉ : SHA-256 {sha} au lieu de {} d'après le manifeste", "segment {} ALTERED: SHA-256 {sha} instead of {} according to the manifest", d.fichier, d.sha256));
            }
            let s = Segment::open(&path).map_err(|e| trf!("segment {} : {e}", "segment {}: {e}", d.fichier))?;
            if s.premier != d.premier || s.docs.len() as u32 != d.documents {
                return Err(trf!("segment {} : documents {}+{} au lieu de {}+{} d'après le manifeste", "segment {}: documents {}+{} instead of {}+{} according to the manifest", d.fichier, s.premier, s.docs.len(), d.premier, d.documents));
            }
            shas.insert(path, sha);
            index = index.avec(Arc::new(s));
        }
        Ok((index, shas, sha_manifeste))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oexplore-index-{}-{nom}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn index(d: &Path, lots: &[&[&str]]) -> (Index, HashMap<PathBuf, String>) {
        let mut idx = Index::default();
        let mut shas = HashMap::new();
        for lot in lots {
            let mut w = Ecrivain::new(idx.documents());
            for (i, t) in lot.iter().enumerate() {
                w.ajouter(Prepare::new(String::new(), [i as u8; 32], t.to_string()));
            }
            let (s, sha) = w.ecrire(d).unwrap();
            shas.insert(s.path.clone(), sha);
            idx = idx.avec(Arc::new(s));
        }
        (idx, shas)
    }

    fn trouve(idx: &Index, q: &str) -> Vec<(u32, u32)> {
        let mut v: Vec<(u32, u32)> = idx.chercher(&requete::lire(q).unwrap(), &AtomicBool::new(false)).unwrap().into_iter().collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn requetes_sur_plusieurs_segments() {
        let d = dossier("requetes");
        let (idx, _) = index(
            &d,
            &[
                &["Virement de 3 000 € à Jean-Pierre Dupont le 12 mars.", "Rendez-vous à la gare avec Durand.", "Brouillon : virement à Dupont."],
                &["Le virement est parti. VIREMENT confirmé.", "Mot de passe : soleil. Dupont"],
            ],
        );
        assert_eq!(idx.documents(), 5);
        assert_eq!(trouve(&idx, "virement"), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(trouve(&idx, "virement dupont"), vec![(0, 2), (2, 2)]);
        assert_eq!(trouve(&idx, "virement dupont -brouillon"), vec![(0, 2)]);
        assert_eq!(trouve(&idx, "dupont OU durand"), vec![(0, 1), (1, 1), (2, 1), (4, 1)]);
        assert_eq!(trouve(&idx, "\"jean-pierre dupont\""), vec![(0, 1)]);
        assert_eq!(trouve(&idx, "\"dupont jean\""), vec![]);
        assert_eq!(trouve(&idx, "\"à la gare\""), vec![(1, 1)]);
        assert_eq!(trouve(&idx, "virem*"), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(trouve(&idx, "\"mot de passe\" soleil"), vec![(4, 2)]);
        assert_eq!(trouve(&idx, "absent"), vec![]);
        // Le texte saisi est trouvé partout, même au milieu d'un mot.
        assert_eq!(trouve(&idx, "ire"), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(trouve(&idx, "pon"), vec![(0, 1), (2, 1), (4, 1)]);
        assert_eq!(trouve(&idx, "*ment"), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(trouve(&idx, "*vire"), vec![]);
        assert_eq!(trouve(&idx, "\"vire\""), vec![]);
        assert_eq!(trouve(&idx, "\"virement\""), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(trouve(&idx, "dupont -roui"), vec![(0, 1), (4, 1)]);
        // Plusieurs mots sans guillemets : comme dans le texte affiché.
        assert_eq!(trouve(&idx, "an-pie"), vec![(0, 1)]);
        assert_eq!(trouve(&idx, "ierre dup"), vec![(0, 2)]);
        assert_eq!(trouve(&idx, "pierre-dup"), vec![(0, 1)]);
        assert_eq!(trouve(&idx, "pierre-du-pont"), vec![]);
        assert_eq!(trouve(&idx, "dez-vous"), vec![(1, 1)]);
        assert_eq!(trouve(&idx, "vous-à-la-g"), vec![(1, 1)]);
        assert_eq!(trouve(&idx, "\"vous à la g\""), vec![]);
        assert_eq!(trouve(&idx, "\"vous à la gare\""), vec![(1, 1)]);
        // Expression régulière : tout le texte relu, sur tous les segments.
        let non = AtomicBool::new(false);
        let regex = |p: &str| -> Result<Vec<(u32, u32)>, String> {
            let fait = AtomicU64::new(0);
            let mut v: Vec<_> = idx.chercher_regex(&requete::lire_regex(p).unwrap(), &non, &fait)?.into_iter().collect();
            v.sort_unstable();
            assert_eq!(fait.load(Ordering::Relaxed), idx.octets_de_texte());
            Ok(v)
        };
        assert_eq!(regex(r"vire\w+").unwrap(), vec![(0, 1), (2, 1), (3, 2)]);
        assert_eq!(regex(r"(?-i)VIREMENT").unwrap(), vec![(3, 1)]);
        assert_eq!(regex(r"\d+ \d{3} €").unwrap(), vec![(0, 1)]);
        assert_eq!(regex(r"jean-pierre\s+dupont").unwrap(), vec![(0, 1)]);
        assert_eq!(regex(r"rendez-vous à").unwrap(), vec![(1, 1)]);
        assert_eq!(regex(r"^le ").unwrap(), vec![(3, 1)]);
        assert_eq!(regex(r"introuvable\d").unwrap(), vec![]);
        assert!(idx.chercher_regex(&requete::lire_regex("vire").unwrap(), &AtomicBool::new(true), &AtomicU64::new(0)).is_err());
        let r = requete::Recherche::Regex(requete::lire_regex("parti").unwrap());
        assert_eq!(idx.rechercher(&r, &non, &AtomicU64::new(0)).unwrap().len(), 1);
        assert_eq!(idx.texte(3).unwrap(), "Le virement est parti. VIREMENT confirmé.");
        // Liste de termes : l'un ou l'autre, comme des « OU » ; au-delà de 16
        // textes cherchés dans les mots, le préfiltre écarte d'un coup les mots
        // qu'aucun n'accepte, sans rien changer au résultat.
        let liste = |l: &[&str]| -> Vec<(u32, u32)> {
            let mut v: Vec<_> = idx.chercher(&requete::lire_liste(l).unwrap(), &non).unwrap().into_iter().collect();
            v.sort_unstable();
            v
        };
        assert_eq!(liste(&["dupont", "durand"]), trouve(&idx, "dupont OU durand"));
        assert_eq!(liste(&["\"mot de passe\"", "*ment", "gare"]), trouve(&idx, "\"mot de passe\" OU *ment OU gare"));
        let mut longue: Vec<String> = (0..50).map(|i| format!("introuvable{i}")).collect();
        longue.extend(["pon".to_string(), "*ment".into(), "\"gare\"".into(), "soleil".into()]);
        let longue: Vec<&str> = longue.iter().map(String::as_str).collect();
        assert_eq!(liste(&longue), trouve(&idx, "pon OU *ment OU \"gare\" OU soleil"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn manifeste_d_avant_le_changement_de_nom() {
        // Écrit sous l'ancien nom du logiciel : clé « vestige ».
        let m = Manifeste::parse(br#"{"format":1,"vestige":"0.2.0","segments":[]}"#).unwrap();
        assert_eq!(m.oexplore, "0.2.0");
        assert!(Manifeste { format: FORMAT, oexplore: "0.2.0".into(), segments: Vec::new() }.json().contains("\"oexplore\": \"0.2.0\""));
    }

    #[test]
    fn rangement_et_reouverture() {
        let d = dossier("rangement");
        let travail = d.join("travail");
        let (idx, shas) = index(&travail, &[&["premier lot"], &["second lot", "encore"]]);
        let range = d.join("affaire (texte indexé)");
        let sha = idx.ranger(&range, &shas, &AtomicBool::new(false)).unwrap();
        // Rangé une seconde fois : rien n'est recopié, même manifeste.
        assert_eq!(idx.ranger(&range, &shas, &AtomicBool::new(false)).unwrap(), sha);
        let (relu, shas2, sha2) = Index::ouvrir(&range, &AtomicBool::new(false), &|_, _| {}).unwrap();
        assert_eq!(sha2, sha);
        assert_eq!(relu.documents(), 3);
        assert_eq!(shas2.len(), 2);
        assert_eq!(trouve(&relu, "lot"), vec![(0, 1), (1, 1)]);
        // Un index réduit à son premier segment : le second est retiré du dossier.
        let seul = Index { segments: vec![idx.segments[0].clone()] };
        seul.ranger(&range, &shas, &AtomicBool::new(false)).unwrap();
        let segs = std::fs::read_dir(&range).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".seg")).count();
        assert_eq!(segs, 1);
        // Segment altéré : refusé à l'ouverture.
        let (relu, _, _) = Index::ouvrir(&range, &AtomicBool::new(false), &|_, _| {}).unwrap();
        let p = relu.segments[0].path.clone();
        drop(relu);
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[20] ^= 1;
        std::fs::write(&p, &bytes).unwrap();
        let e = Index::ouvrir(&range, &AtomicBool::new(false), &|_, _| {}).err().unwrap();
        assert!(e.contains("ALTÉRÉ"), "{e}");
        // Manifeste qui désigne un fichier hors du dossier : refusé.
        let m = std::fs::read_to_string(range.join(MANIFESTE)).unwrap();
        let nom = p.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(range.join(MANIFESTE), m.replace(&nom, "../x.seg")).unwrap();
        assert!(Index::ouvrir(&range, &AtomicBool::new(false), &|_, _| {}).err().unwrap().contains("refusé"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! Carving : récupération de fichiers que le système de fichiers ne référence
//! plus, à partir de leur seule structure.
//!
//! Principes :
//!  - **rien n'est écrit ni copié**. Un fichier retrouvé est un nœud dont le
//!    contenu est un extent de la source en lecture seule (`DataLoc::Runs`).
//!    Les octets ne quittent la preuve qu'à l'export, vers un autre support ;
//!  - **rien n'est inventé**. Un en-tête ne suffit pas : chaque format a un
//!    valideur (`formats`) qui relit le fichier comme le ferait un décodeur et
//!    s'arrête au premier octet incohérent. Aucun octet n'est ajouté, réparé
//!    ou deviné, et un fichier n'est jamais recollé par-dessus un trou ;
//!  - **chaque fichier dit ce qu'il vaut** : voir `Reliability`.
//!
//! Limites assumées : seuls les fichiers contigus sont retrouvés entiers (un
//! fichier fragmenté ressort « partiel », ou pas du tout), et seuls les formats
//! de `supported()` sont cherchés : ceux de la table des signatures qui ont un
//! valideur (images, sons, vidéos, documents, archives, bases, mais aussi
//! journaux d'événements, ruches, raccourcis, Prefetch, exécutables, listes de
//! propriétés, vidages de processus).

mod formats;
mod inflate;
mod medias;
mod systeme;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::catalog::{fmt_size, Catalog, DataLoc, ExternalData, Node, Run, Status, Volume, ROOT};
use crate::sig::{FileType, Sig, TYPES};
use crate::source::{read_full, ImageSource};
use crate::volume::FsKind;
use crate::Evidence;

pub const CARVED_DIR: &str = "$Carving";

/// Drapeaux de `Node::flags` propres aux fichiers carvés (bits 9 à 11, à la
/// suite de ceux de `catalog`). Sans `VERIFIED` ni `PARTIAL` : « probable ».
pub const F_CARVE_VERIFIED: u32 = 1 << 9;
pub const F_CARVE_PARTIAL: u32 = 1 << 10;
/// Des secteurs illisibles, lus comme des zéros, se trouvent dans le fichier.
pub const F_CARVE_UNREADABLE: u32 = 1 << 11;

/// Ce que vaut un fichier carvé, du plus sûr au moins sûr.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reliability {
    /// Complet, et les sommes de contrôle du format ont été recalculées.
    Verified,
    /// Complet d'après sa structure, mais le format ne permet aucun contrôle du contenu.
    Consistent,
    /// Seul le début a été retrouvé ; il s'arrête au dernier élément validé.
    Partial,
}

impl Reliability {
    pub const ALL: [Reliability; 3] = [Reliability::Verified, Reliability::Consistent, Reliability::Partial];

    pub fn is_reliable(self) -> bool {
        self == Reliability::Verified
    }

    pub fn label(self) -> &'static str {
        match self {
            Reliability::Verified => tr!("fiable", "reliable"),
            Reliability::Consistent => "probable",
            Reliability::Partial => tr!("partiel, non fiable", "partial, unreliable"),
        }
    }

    /// Sous-dossier de `$Carving` où le fichier est rangé.
    pub fn folder(self) -> &'static str {
        match self {
            Reliability::Verified => "Fiables",
            Reliability::Consistent => "Probables",
            Reliability::Partial => "Partiels (non fiables)",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Reliability::Verified => {
                tr!("Fiable : le fichier est complet, et les sommes de contrôle qu'il contient ont été recalculées et correspondent : \
                 ses données sont celles qui ont été écrites.", "Reliable: the file is complete, and the checksums it contains have been recomputed and match: its data are those that were written.")
            }
            Reliability::Consistent => {
                tr!("Probable, non garanti : la structure est complète et cohérente de l'en-tête à la fin, mais ce format ne contient \
                 aucune somme de contrôle. Si le fichier était fragmenté, des octets étrangers peuvent s'y trouver sans que cela se voie.", "Probable, not guaranteed: the structure is complete and consistent from the header to the end, but this format contains no checksum. If the file was fragmented, foreign bytes may be in it without it being visible.")
            }
            Reliability::Partial => {
                tr!("Non fiable comme fichier entier : seul le début a été retrouvé. Il s'arrête au dernier élément validé ; la suite manque, \
                 et rien n'a été ajouté ni réparé. Pour un JPEG, la fin exacte ne peut pas être établie sans décoder l'image : \
                 ses derniers octets peuvent être étrangers au fichier.", "Unreliable as a whole file: only the beginning was found. It stops at the last validated element; the rest is missing, and nothing has been added or repaired. For a JPEG, the exact end cannot be established without decoding the image: its last bytes may be foreign to the file.")
            }
        }
    }

    fn flags(self) -> u32 {
        match self {
            Reliability::Verified => F_CARVE_VERIFIED,
            Reliability::Consistent => 0,
            Reliability::Partial => F_CARVE_PARTIAL,
        }
    }
}

/// Fiabilité d'un fichier carvé ; `None` pour tout autre nœud.
pub fn reliability(node: &Node) -> Option<Reliability> {
    if node.status != Status::Carved || node.is_dir {
        return None;
    }
    Some(if node.flags & F_CARVE_PARTIAL != 0 {
        Reliability::Partial
    } else if node.flags & F_CARVE_VERIFIED != 0 {
        Reliability::Verified
    } else {
        Reliability::Consistent
    })
}

pub struct CarveOptions {
    /// Types à rechercher ; vide = tous ceux de `supported()`.
    pub types: Vec<&'static FileType>,
    /// Alignement des en-têtes. 512 retrouve aussi les fichiers d'un ancien
    /// formatage, dont les clusters n'étaient pas ceux d'aujourd'hui.
    pub align: u32,
    /// Balayer aussi l'espace alloué (fichiers imbriqués dans d'autres).
    pub include_allocated: bool,
}

impl Default for CarveOptions {
    fn default() -> CarveOptions {
        CarveOptions { types: Vec::new(), align: 512, include_allocated: false }
    }
}

#[derive(Debug)]
pub enum CarveError {
    /// Volume chiffré : il n'y a que du chiffré à balayer.
    Encrypted,
    /// Dossier en mode logique : pas de support brut, donc rien à balayer.
    Logical,
    Cancelled,
    Io(io::Error),
}

impl std::fmt::Display for CarveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CarveError::Encrypted => trm!(write!(f, "volume chiffré : le carving n'y trouverait rien", "encrypted volume: carving would find nothing in it")),
            CarveError::Logical => trm!(write!(f, "mode logique : ni espace non alloué ni support brut à fouiller ; ouvrez une image ou le disque pour le carving", "logical mode: neither unallocated space nor raw medium to search; open an image or the disk for carving")),
            CarveError::Cancelled => trm!(write!(f, "carving annulé", "carving canceled")),
            CarveError::Io(e) => trm!(write!(f, "erreur de lecture : {e}", "read error: {e}")),
        }
    }
}

/// Bilan d'un balayage, pour le journal et le rapport.
#[derive(Clone, Debug, Default)]
pub struct CarveReport {
    /// Octets balayés.
    pub scanned: u64,
    /// Faute de carte d'allocation (ou sur demande), tout le volume a été balayé.
    pub whole_volume: bool,
    pub verified: u32,
    pub consistent: u32,
    pub partial: u32,
    /// En-têtes reconnus mais écartés : aucune structure valide derrière.
    pub rejected: u64,
    /// En-têtes au début d'un fichier que le catalogue connaît déjà.
    pub known: u64,
    /// La zone balayée ne contient que des zéros.
    pub blank: bool,
}

impl CarveReport {
    pub fn found(&self) -> u32 {
        self.verified + self.consistent + self.partial
    }

    pub fn summary(&self) -> String {
        let mut s = trf!(
            "{} balayés ({}) : {} fichier(s) retrouvé(s), dont {} fiable(s), {} probable(s) et {} partiel(s) non fiable(s). \
             {} en-tête(s) écarté(s) faute de structure valide, {} déjà référencé(s) par le système de fichiers.", "{} scanned ({}): {} file(s) found, of which {} reliable, {} probable and {} partial unreliable. {} header(s) set aside for lack of a valid structure, {} already referenced by the file system.",
            fmt_size(self.scanned),
            if self.whole_volume { tr!("volume entier", "whole volume") } else { tr!("espace non alloué", "unallocated space") },
            self.found(),
            self.verified,
            self.consistent,
            self.partial,
            self.rejected,
            self.known
        );
        if self.blank && self.scanned > 0 {
            s.push_str(tr!(" La zone ne contient que des zéros (support vierge, effacé, ou SSD avec TRIM) : il n'y a rien à retrouver.", " The area contains only zeros (blank or erased medium, or SSD with TRIM): there is nothing to find."));
        }
        s
    }
}

pub struct Carved {
    /// Nœuds `Status::Carved`, dans l'ordre du support ; `graft` les range.
    pub nodes: Vec<Node>,
    pub report: CarveReport,
}

/// Types que le carving sait valider, donc retrouver.
pub fn supported() -> Vec<&'static FileType> {
    TYPES.iter().filter(|t| !t.sigs.is_empty() && formats::carver_for(t).is_some()).collect()
}

/// Vrai si l'espace libre du volume est connu.
fn has_allocation_map(vol: &Volume) -> bool {
    vol.fs.is_parsed() && vol.catalog.nodes.len() > 1
}

/// Zones à balayer : l'espace non alloué quand il est connu, sinon tout le volume.
pub fn scan_ranges(vol: &Volume, opts: &CarveOptions) -> Vec<Run> {
    let end = vol.len.min(vol.source.len());
    if opts.include_allocated || !has_allocation_map(vol) {
        return vec![Run { offset: 0, len: end, sparse: false }];
    }
    // Les extents contigus sont réunis : un fichier peut en chevaucher plusieurs.
    let mut runs: Vec<Run> = vol.free_runs.iter().filter(|r| !r.sparse && r.offset < end).copied().collect();
    runs.sort_by_key(|r| r.offset);
    let mut out: Vec<Run> = Vec::new();
    for mut r in runs {
        r.len = r.len.min(end - r.offset);
        match out.last_mut() {
            Some(last) if r.offset <= last.offset + last.len => last.len = last.len.max(r.offset + r.len - last.offset),
            _ => out.push(r),
        }
    }
    out
}

/// Fenêtre de lecture d'un valideur : un candidat, de son en-tête à la limite
/// au-delà de laquelle il ne peut plus s'étendre (fin de la zone libre, taille
/// maximale du type). Les positions sont relatives au début du candidat.
pub(crate) struct Reader<'a> {
    src: &'a dyn ImageSource,
    base: u64,
    limit: u64,
    buf: Vec<u8>,
    buf_off: u64,
    cancel: &'a AtomicBool,
    cancelled: bool,
    error: Option<io::Error>,
}

const WINDOW: usize = 256 << 10;

impl<'a> Reader<'a> {
    fn new(src: &'a dyn ImageSource, base: u64, limit: u64, cancel: &'a AtomicBool) -> Reader<'a> {
        Reader { src, base, limit, buf: Vec::new(), buf_off: 0, cancel, cancelled: false, error: None }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    fn load(&mut self, off: u64) -> bool {
        if self.cancelled || self.error.is_some() || off >= self.limit {
            return false;
        }
        if self.cancel.load(Ordering::Relaxed) {
            self.cancelled = true;
            return false;
        }
        let want = (self.limit - off).min(WINDOW as u64) as usize;
        self.buf.resize(want, 0);
        match read_full(self.src, self.base + off, &mut self.buf) {
            Ok(n) => {
                self.buf.truncate(n);
                self.buf_off = off;
                n > 0
            }
            Err(e) => {
                self.buf.clear();
                self.error = Some(e);
                false
            }
        }
    }

    fn index(&self, off: u64) -> Option<usize> {
        usize::try_from(off.checked_sub(self.buf_off)?).ok()
    }

    pub fn byte(&mut self, off: u64) -> Option<u8> {
        if let Some(&b) = self.index(off).and_then(|i| self.buf.get(i)) {
            return Some(b);
        }
        if !self.load(off) {
            return None;
        }
        self.buf.first().copied()
    }

    /// Exactement `n` octets à `off` ; `None` s'ils dépassent la limite.
    pub fn get(&mut self, off: u64, n: usize) -> Option<&[u8]> {
        let end = off.checked_add(n as u64)?;
        if end > self.limit || n > WINDOW {
            return None;
        }
        let inside = off >= self.buf_off && end <= self.buf_off + self.buf.len() as u64;
        if !inside && !self.load(off) {
            return None;
        }
        let i = self.index(off)?;
        self.buf.get(i..i.checked_add(n)?)
    }

    /// Les octets disponibles d'un seul tenant à partir de `off`, au moins
    /// `min` si la limite le permet. Vide à la limite.
    pub fn chunk(&mut self, off: u64, min: usize) -> &[u8] {
        let have = self.index(off).map_or(0, |i| self.buf.len().saturating_sub(i));
        if have < min.max(1) && !self.load(off) {
            return &[];
        }
        match self.index(off) {
            Some(i) => self.buf.get(i..).unwrap_or(&[]),
            None => &[],
        }
    }
}

fn sig_matches(head: &[u8], sig: Sig) -> bool {
    !sig.is_empty() && sig.iter().all(|(off, bytes)| head.get(*off..).is_some_and(|h| h.starts_with(bytes)))
}

/// Le type dont une signature correspond à `head`, la plus longue l'emportant.
fn best_match<'c>(carvers: &'c [(&'static FileType, formats::Carver)], head: &[u8]) -> Option<&'c (&'static FileType, formats::Carver)> {
    let mut best: Option<(&(&'static FileType, formats::Carver), usize)> = None;
    for c in carvers {
        let len = c.0.sigs.iter().filter(|s| sig_matches(head, s)).map(|s| s.iter().map(|(_, b)| b.len()).sum::<usize>()).max();
        if let Some(len) = len {
            if best.is_none_or(|(_, l)| len > l) {
                best = Some((c, len));
            }
        }
    }
    best.map(|(c, _)| c)
}

/// Début et longueur du premier extent des fichiers déjà catalogués : un
/// en-tête qui s'y trouve n'est pas une découverte.
fn known_extents(vol: &Volume, with_allocated: bool) -> HashMap<u64, u64> {
    let mut known = HashMap::new();
    for n in &vol.catalog.nodes {
        if n.is_dir || n.status == Status::Virtual || (n.status == Status::Allocated && !with_allocated) {
            continue;
        }
        if let DataLoc::Runs(runs) = &n.data {
            if let Some(first) = runs.first().filter(|r| !r.sparse && r.len > 0) {
                let len = first.len.min(n.size.max(1));
                let e = known.entry(first.offset).or_insert(0);
                *e = (*e).max(len);
            }
        }
    }
    known
}

const CHUNK: usize = 4 << 20;
const HEAD: usize = 64;
/// Taille maximale d'un type qui n'en déclare pas dans `sig::TYPES`.
const DEFAULT_MAX: u64 = 4 << 30;

/// Balaye le volume et retourne les fichiers retrouvés, sans rien modifier :
/// ni la source, ni le catalogue (voir `graft` et `with_carved`).
pub fn run(vol: &Volume, opts: &CarveOptions, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<Carved, CarveError> {
    if matches!(vol.fs, FsKind::Logical | FsKind::Aff4Logical) {
        return Err(CarveError::Logical);
    }
    if vol.encryption.as_ref().is_some_and(|e| e.certain) {
        return Err(CarveError::Encrypted);
    }
    let carvers: Vec<(&'static FileType, formats::Carver)> = supported()
        .into_iter()
        .filter(|t| opts.types.is_empty() || opts.types.iter().any(|o| std::ptr::eq(*o, *t)))
        .filter_map(|t| Some((t, formats::carver_for(t)?)))
        .collect();
    // Tri rapide sur le premier octet de signature, en position 0 ou 4.
    let (mut at0, mut at4, mut elsewhere) = ([false; 256], [false; 256], false);
    for (t, _) in &carvers {
        for sig in t.sigs {
            match sig.first() {
                Some((0, b)) if !b.is_empty() => at0[b[0] as usize] = true,
                Some((4, b)) if !b.is_empty() => at4[b[0] as usize] = true,
                _ => elsewhere = true,
            }
        }
    }
    let align = opts.align.max(1) as u64;
    let src = vol.source.as_ref();
    let whole = opts.include_allocated || !has_allocation_map(vol);
    let ranges = scan_ranges(vol, opts);
    let total: u64 = ranges.iter().map(|r| r.len).sum();
    let known = known_extents(vol, whole);
    let mut report = CarveReport { scanned: total, whole_volume: whole, blank: true, ..Default::default() };
    let mut nodes = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;

    for range in &ranges {
        let end = range.offset + range.len;
        let mut pos = range.offset.next_multiple_of(align);
        let (mut buf_pos, mut buf_len) = (0u64, 0usize);
        while pos < end {
            let need = (end - pos).min(HEAD as u64);
            if pos < buf_pos || pos + need > buf_pos + buf_len as u64 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CarveError::Cancelled);
                }
                let want = (end - pos).min(CHUNK as u64) as usize;
                let n = read_full(src, pos, &mut buf[..want]).map_err(CarveError::Io)?;
                if n == 0 {
                    break;
                }
                (buf_pos, buf_len) = (pos, n);
                report.blank &= buf[..n].iter().all(|&b| b == 0);
                progress(done + (pos - range.offset), total);
            }
            let i = (pos - buf_pos) as usize;
            let head = &buf[i..(i + HEAD).min(buf_len)];
            let maybe = elsewhere || head.first().is_some_and(|&b| at0[b as usize]) || head.get(4).is_some_and(|&b| at4[b as usize]);
            // Plusieurs types peuvent convenir (un CR3 est aussi un MP4, un CR2 un TIFF) :
            // le plus précis, celui dont la signature est la plus longue ; à égalité, le premier de la table.
            let hit = if maybe { best_match(&carvers, head) } else { None };
            let Some(&(ftype, carver)) = hit else {
                pos += align;
                continue;
            };
            if let Some(&len) = known.get(&pos) {
                // Déjà dans le catalogue (fichier effacé dont l'entrée subsiste) :
                // on passe par-dessus plutôt que d'en faire un doublon.
                report.known += 1;
                pos = (pos + len).next_multiple_of(align).max(pos + align);
                continue;
            }
            let max = if ftype.max_size > 0 { ftype.max_size } else { DEFAULT_MAX };
            let errors_before = src.read_errors();
            let mut reader = Reader::new(src, pos, (end - pos).min(max), cancel);
            let found = carver(&mut reader);
            if reader.cancelled {
                return Err(CarveError::Cancelled);
            }
            if let Some(e) = reader.error.take() {
                return Err(CarveError::Io(e));
            }
            let Some(f) = found.filter(|f| f.len > 0 && f.len <= end - pos) else {
                report.rejected += 1;
                pos += align;
                continue;
            };
            let mut flags = f.level.flags();
            if src.read_errors() != errors_before && f.level != Reliability::Verified {
                flags |= F_CARVE_UNREADABLE;
            }
            match f.level {
                Reliability::Verified => report.verified += 1,
                Reliability::Consistent => report.consistent += 1,
                Reliability::Partial => report.partial += 1,
            }
            let ext = f.ext.or(ftype.exts.first().copied()).unwrap_or("bin");
            let suffix = if f.level == Reliability::Partial { "_partiel" } else { "" };
            // Nommé d'après sa position dans le volume : reproductible d'une analyse à l'autre.
            let mut node = Node::dir(ROOT, format!("f{pos:012X}{suffix}.{ext}"), Status::Carved);
            node.is_dir = false;
            node.size = f.len;
            node.flags = flags;
            node.data = DataLoc::Runs(Arc::from(vec![Run { offset: pos, len: f.len, sparse: false }]));
            nodes.push(node);
            pos = (pos + f.len).next_multiple_of(align);
        }
        done += range.len;
    }
    progress(total, total);
    Ok(Carved { nodes, report })
}

/// Dossier `$Carving` d'un volume, s'il existe.
pub fn carved_dir(vol: &Volume) -> Option<u32> {
    vol.catalog.nodes.iter().position(|n| n.parent == ROOT && n.is_dir && n.status == Status::Virtual && n.name == CARVED_DIR).map(|i| i as u32)
}

/// Lecture déléguée au volume d'origine (fichiers compressés ou chiffrés
/// d'APFS et de HFS+, mode logique) : son lecteur n'est pas clonable.
struct Delegate(Arc<Volume>);

impl ExternalData for Delegate {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.0.external {
            Some(ext) => ext.read_at(key, offset, buf),
            None => Ok(0),
        }
    }
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64 {
        self.0.external.as_ref().map_or(len, |ext| ext.missing(key, offset, len))
    }
}

/// Copie du volume où les fichiers carvés sont rangés sous `$Carving`, dans un
/// sous-dossier par niveau de fiabilité. Les nœuds existants gardent leur
/// numéro ; la source, en lecture seule, est partagée et n'est pas relue.
pub fn graft(vol: &Arc<Volume>, nodes: Vec<Node>) -> Volume {
    let mut catalog = Catalog { nodes: vol.catalog.nodes.clone(), children: Vec::new() };
    let root = catalog.virtual_dir(CARVED_DIR);
    for mut node in nodes {
        node.status = Status::Carved;
        let folder = reliability(&node).map_or("", Reliability::folder);
        let dir = match catalog.nodes.iter().position(|n| n.parent == root && n.is_dir && n.name == folder) {
            Some(i) => i as u32,
            None => catalog.add(Node::dir(root, folder, Status::Virtual)),
        };
        node.parent = dir;
        catalog.add(node);
    }
    catalog.finish();
    Volume {
        index: vol.index,
        offset: vol.offset,
        len: vol.len,
        part_type: vol.part_type.clone(),
        part_name: vol.part_name.clone(),
        fs: vol.fs,
        label: vol.label.clone(),
        cluster_size: vol.cluster_size,
        source: vol.source.clone(),
        catalog,
        free_runs: vol.free_runs.clone(),
        notes: vol.notes.clone(),
        external: vol.external.as_ref().map(|_| Box::new(Delegate(vol.clone())) as Box<dyn ExternalData>),
        encryption: vol.encryption.clone(),
        container: vol.container.clone(),
        unlock: vol.unlock.clone(),
        params: vol.params.clone(),
    }
}

/// Copie de la preuve où le volume `index` porte en plus les fichiers carvés.
/// Les clés (volume, nœud) déjà distribuées restent valables.
pub fn with_carved(ev: &Evidence, index: usize, nodes: Vec<Node>) -> Evidence {
    let mut volumes = ev.volumes.clone();
    if let Some(slot) = volumes.get_mut(index) {
        let grafted = graft(slot, nodes);
        *slot = Arc::new(grafted);
    }
    ev.with_volumes(volumes)
}

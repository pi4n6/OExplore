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
//!  - **chaque fichier dit ce qu'il vaut** : voir `Reliability`. Les formats qui
//!    n'écrivent nulle part leur longueur (contenu chiffré, flux nus, texte)
//!    sont récupérés à part, « fin estimée » (`estime`).
//!
//! Tous les formats de la table des signatures que leur contenu distingue sont
//! cherchés (`supported`), variantes comprises : un DOCX, un APK ou une base de
//! WhatsApp ressort sous son propre type. Ceux que seul leur nom ou leur
//! emplacement fait reconnaître (`unsupported`) ne peuvent pas l'être : le
//! carving n'a que des octets.
//!
//! Limite assumée : seuls les fichiers contigus sont retrouvés entiers (un
//! fichier fragmenté ressort « partiel », ou pas du tout).

mod archives;
mod artefacts;
mod bases;
mod cles;
mod disques;
mod estime;
mod flux;
mod formats;
mod images;
mod inflate;
mod medias;
mod reperes;
mod systeme;
mod textes;
mod zones;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use crate::catalog::{fmt_size, le16, le32, le64, Catalog, DataLoc, Node, Run, Status, Volume, ROOT};
use crate::p2p::noms as p2p;
use crate::sig::{by_name, Category, FileType, TYPES};
use crate::source::{count_filled, read_full, ImageSource};
use crate::volume::FsKind;
use crate::Evidence;

pub const CARVED_DIR: &str = "$Carving";

/// Drapeaux de `Node::flags` propres aux fichiers carvés (bits 9 à 11, à la
/// suite de ceux de `catalog`, et 24). Sans `VERIFIED`, `PARTIAL` ni
/// `ESTIMATED` : « probable ».
pub const F_CARVE_VERIFIED: u32 = 1 << 9;
pub const F_CARVE_PARTIAL: u32 = 1 << 10;
/// Des secteurs illisibles, lus comme des zéros, se trouvent dans le fichier.
pub const F_CARVE_UNREADABLE: u32 = 1 << 11;
/// Le format ne dit pas où il s'arrête : la fin est estimée.
pub const F_CARVE_ESTIMATED: u32 = 1 << 24;

/// Ce que vaut un fichier carvé, du plus sûr au moins sûr.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reliability {
    /// Complet, et les sommes de contrôle du format ont été recalculées.
    Verified,
    /// Complet d'après sa structure, mais le format ne permet aucun contrôle du contenu.
    Consistent,
    /// Le début est reconnu, mais rien dans ce format ne dit où il s'arrête.
    Estimated,
    /// Seul le début a été retrouvé ; il s'arrête au dernier élément validé.
    Partial,
}

impl Reliability {
    pub const ALL: [Reliability; 4] = [Reliability::Verified, Reliability::Consistent, Reliability::Estimated, Reliability::Partial];

    pub fn is_reliable(self) -> bool {
        self == Reliability::Verified
    }

    pub fn label(self) -> &'static str {
        match self {
            Reliability::Verified => tr!("fiable", "reliable"),
            Reliability::Consistent => "probable",
            Reliability::Estimated => tr!("fin estimée", "estimated end"),
            Reliability::Partial => tr!("partiel, non fiable", "partial, unreliable"),
        }
    }

    /// Sous-dossier de `$Carving` où le fichier est rangé.
    pub fn folder(self) -> &'static str {
        match self {
            Reliability::Verified => "Fiables",
            Reliability::Consistent => "Probables",
            Reliability::Estimated => "Fin estimée",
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
            Reliability::Estimated => {
                tr!("Fin estimée : le début est bien celui de ce format, mais ce format n'écrit nulle part sa longueur (texte, contenu chiffré, \
                 flux vidéo nu, format propriétaire). Le fichier va jusqu'au début reconnu d'un autre fichier, à une étendue vide ou à la fin \
                 de la zone : il peut manquer des octets à la fin, ou s'en trouver d'étrangers.", "Estimated end: the beginning is indeed that of this format, but this format writes its length nowhere (text, encrypted content, bare video stream, proprietary format). The file goes up to the recognized beginning of another file, an empty stretch or the end of the area: bytes may be missing at the end, or foreign ones may be in it.")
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
            Reliability::Estimated => F_CARVE_ESTIMATED,
            Reliability::Partial => F_CARVE_PARTIAL,
        }
    }

    /// Ajout au nom des fichiers qu'il ne faut pas prendre pour des fichiers entiers.
    fn suffix(self) -> &'static str {
        match self {
            Reliability::Verified | Reliability::Consistent => "",
            Reliability::Estimated => "_estime",
            Reliability::Partial => "_partiel",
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
    } else if node.flags & F_CARVE_ESTIMATED != 0 {
        Reliability::Estimated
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
    pub estimated: u32,
    pub partial: u32,
    /// En-têtes reconnus mais écartés : aucune structure valide derrière.
    pub rejected: u64,
    /// En-têtes au début d'un fichier que le catalogue connaît déjà.
    pub known: u64,
    /// La zone balayée ne contient que des zéros.
    pub blank: bool,
    /// Balayage arrêté en route : `scanned` dit ce qui l'a été.
    pub stopped: Option<Stop>,
}

/// Pourquoi un balayage s'est arrêté avant la fin.
#[derive(Clone, Debug)]
pub struct Stop {
    /// Octets qu'il fallait balayer.
    pub total: u64,
    /// L'erreur de lecture ; `None` : arrêté à la demande.
    pub cause: Option<String>,
}

impl CarveReport {
    pub fn found(&self) -> u32 {
        self.verified + self.consistent + self.estimated + self.partial
    }

    pub fn summary(&self) -> String {
        let mut s = trf!(
            "{} balayés ({}) : {} fichier(s) retrouvé(s), dont {} fiable(s), {} probable(s), {} dont la fin est estimée et {} partiel(s) non fiable(s). \
             {} en-tête(s) écarté(s) faute de structure valide, {} déjà référencé(s) par le système de fichiers.", "{} scanned ({}): {} file(s) found, of which {} reliable, {} probable, {} whose end is estimated and {} partial unreliable. {} header(s) set aside for lack of a valid structure, {} already referenced by the file system.",
            fmt_size(self.scanned),
            if self.whole_volume { tr!("volume entier", "whole volume") } else { tr!("espace non alloué", "unallocated space") },
            self.found(),
            self.verified,
            self.consistent,
            self.estimated,
            self.partial,
            self.rejected,
            self.known
        );
        if let Some(stop) = &self.stopped {
            let why = stop.cause.as_ref().map_or_else(|| tr!("à la demande", "on request").to_string(), |e| format!("({e})"));
            s.push_str(&trf!(" Balayage ARRÊTÉ {why} après {} sur {} : résultat INCOMPLET, le reste n'a pas été fouillé.", " Scan STOPPED {why} after {} of {}: INCOMPLETE result, the rest was not searched.", fmt_size(self.scanned), fmt_size(stop.total)));
        } else if self.blank && self.scanned > 0 {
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

/// Familles de texte, reconnues au contenu et non à une signature.
const TEXTES: &[&str] = &["HTML", "JSON", "XML", "SVG", "Script", "Texte", "Message EML", "Message Apple Mail (EMLX)", "Boîte mbox", "Raccourci Internet (.url)"];

/// Types que le carving cherche et sait reconnaître : ceux qui ont un
/// valideur, et leurs variantes que le contenu distingue.
pub fn supported() -> &'static [&'static FileType] {
    static LISTE: OnceLock<Vec<&'static FileType>> = OnceLock::new();
    LISTE.get_or_init(|| TYPES.iter().filter(|t| cherchable(t)).collect())
}

fn cherchable(t: &'static FileType) -> bool {
    if t.base.is_empty() {
        return TEXTES.contains(&t.name) || formats::carver_for(t).is_some() && (!t.sigs.is_empty() || !t.deep.is_empty() || reperes::sans_signature(t));
    }
    (t.check.is_some() || !t.sigs.is_empty()) && t.parent().is_some_and(cherchable)
}

/// Types qu'OExplore reconnaît mais que le carving ne peut pas chercher : rien
/// dans leur contenu ne les distingue. Avec le format sous lequel un tel
/// fichier ressort, s'il en a un.
pub fn unsupported() -> Vec<(&'static FileType, Option<&'static FileType>)> {
    TYPES.iter().filter(|t| !cherchable(t)).map(|t| (t, t.parent().or_else(|| sous_un_autre(t)).filter(|p| cherchable(p)))).collect()
}

/// Format commun d'un type que la table ne lui rattache pas : elle le reconnaît
/// à son emplacement.
fn sous_un_autre(t: &FileType) -> Option<&'static FileType> {
    by_name(match t.name {
        "Historique Safari (plist)" | "Favoris Safari" | "Téléchargements Safari" | "Session Safari (plist)" => "Liste de propriétés binaire (bplist)",
        "Base DuckDuckGo (macOS)" => "SQLite",
        "WebCache IE / Edge (ESE)" | "Favoris Edge ancien (spartan.edb)" => "Base ESE",
        "Cookie Internet Explorer" => "Texte",
        "Onglets Internet Explorer (Recovery)" => "Office 97-2003 (OLE)",
        "Classe Java / Mach-O universel" => "Classe Java",
        _ => return None,
    })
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
    arret: Arret<'a>,
    cancelled: bool,
    error: Option<io::Error>,
    /// Fenêtres lues où se trouvent des octets de remplacement : début, longueur.
    remplis: Vec<(u64, u64)>,
    /// Position la plus lointaine demandée, et demandes faites depuis sans la dépasser.
    loin: u64,
    sur_place: u32,
}

/// Ce qui arrête une lecture en route : l'utilisateur, ou le balayage lui-même
/// quand un examen fait d'avance ne servira pas (voir `zones`).
#[derive(Clone, Copy)]
struct Arret<'a> {
    cancel: &'a AtomicBool,
    abandon: Option<&'a AtomicBool>,
}

impl Arret<'_> {
    fn leve(self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.abandon.is_some_and(|a| a.load(Ordering::Relaxed))
    }
}

/// Lectures en deçà du point le plus lointain avant de renoncer : largement plus
/// que n'en demandent les tables d'un disque virtuel de plusieurs téraoctets.
/// Garde-fou contre une structure abîmée qui se désignerait elle-même.
const SUR_PLACE_MAX: u32 = 1 << 28;

const WINDOW: usize = 256 << 10;

impl<'a> Reader<'a> {
    fn new(src: &'a dyn ImageSource, base: u64, limit: u64, arret: Arret<'a>) -> Reader<'a> {
        Reader { src, base, limit, buf: Vec::new(), buf_off: 0, arret, cancelled: false, error: None, remplis: Vec::new(), loin: 0, sur_place: 0 }
    }

    /// Compte les lectures qui n'avancent pas ; faux quand il y en a trop.
    fn avance(&mut self, off: u64) -> bool {
        if off > self.loin {
            (self.loin, self.sur_place) = (off, 0);
        } else {
            self.sur_place = self.sur_place.saturating_add(1);
        }
        self.sur_place < SUR_PLACE_MAX
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// `f` sur ce qui commence à `off` : un format rangé derrière un en-tête.
    fn within<T>(&mut self, off: u64, f: impl FnOnce(&mut Reader) -> Option<T>) -> Option<T> {
        let rest = self.limit.checked_sub(off).filter(|&n| n > 0)?;
        let mut inner = Reader::new(self.src, self.base + off, rest, self.arret);
        let out = f(&mut inner);
        self.remplis.extend(inner.remplis.iter().map(|&(a, n)| (off + a, n)));
        self.cancelled |= inner.cancelled;
        self.error = self.error.take().or(inner.error);
        out
    }

    /// Vrai si `bytes` se trouve à `off`.
    fn is(&mut self, off: u64, bytes: &[u8]) -> bool {
        self.get(off, bytes.len()) == Some(bytes)
    }
    fn le16(&mut self, off: u64) -> Option<u16> {
        self.get(off, 2).map(|b| le16(b, 0))
    }
    fn le32(&mut self, off: u64) -> Option<u32> {
        self.get(off, 4).map(|b| le32(b, 0))
    }
    fn le64(&mut self, off: u64) -> Option<u64> {
        self.get(off, 8).map(|b| le64(b, 0))
    }
    fn be16(&mut self, off: u64) -> Option<u16> {
        self.le16(off).map(u16::swap_bytes)
    }
    fn be32(&mut self, off: u64) -> Option<u32> {
        self.le32(off).map(u32::swap_bytes)
    }
    fn be64(&mut self, off: u64) -> Option<u64> {
        self.le64(off).map(u64::swap_bytes)
    }

    /// Longueur de la chaîne qui commence à `off`, avant son octet nul.
    fn cstr(&mut self, off: u64, max: usize) -> Option<u64> {
        let n = max.min(usize::try_from(self.limit.checked_sub(off)?).unwrap_or(max));
        self.get(off, n)?.iter().position(|&b| b == 0).map(|i| i as u64)
    }

    /// `n` octets d'un seul tenant, au-delà de la fenêtre s'il le faut.
    fn vec(&mut self, off: u64, n: u64) -> Option<Vec<u8>> {
        if n > 64 << 20 || off.checked_add(n)? > self.limit {
            return None;
        }
        let mut out = Vec::with_capacity(n as usize);
        while (out.len() as u64) < n {
            let left = n as usize - out.len();
            let c = self.chunk(off + out.len() as u64, 1);
            if c.is_empty() {
                return None;
            }
            out.extend_from_slice(&c[..c.len().min(left)]);
        }
        Some(out)
    }

    fn load(&mut self, off: u64) -> bool {
        if self.cancelled || self.error.is_some() || off >= self.limit {
            return false;
        }
        if self.arret.leve() {
            self.cancelled = true;
            return false;
        }
        let want = (self.limit - off).min(WINDOW as u64) as usize;
        self.buf.resize(want, 0);
        let (lu, remplis) = count_filled(|| read_full(self.src, self.base + off, &mut self.buf));
        match lu {
            Ok(n) => {
                if remplis > 0 && self.remplis.last() != Some(&(off, n as u64)) {
                    self.remplis.push((off, n as u64));
                }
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
        if !self.avance(off) {
            return None;
        }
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
        if end > self.limit || n > WINDOW || !self.avance(off) {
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
        if !self.avance(off) {
            return &[];
        }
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

/// Le contenu d'un fichier retrouvé, pour en préciser le type.
struct Tranche<'a> {
    src: &'a dyn ImageSource,
    base: u64,
    len: u64,
}

impl ImageSource for Tranche<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
        if n == 0 { Ok(0) } else { self.src.read_at(self.base + offset, &mut buf[..n]) }
    }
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

/// Taille maximale d'un type qui n'en déclare pas dans `sig::TYPES`.
const DEFAULT_MAX: u64 = 4 << 30;

/// Taille au-delà de laquelle un fichier de ce type n'est plus crédible.
fn max_len(t: &FileType) -> u64 {
    match t.category {
        _ if t.max_size > 0 => t.max_size,
        // Un disque, un volume, une image de mémoire ont la taille du support.
        Category::Disk => u64::MAX,
        Category::Crypto if volume(t) => u64::MAX,
        Category::Mail | Category::Database | Category::Archive | Category::Video => 256 << 30,
        _ => DEFAULT_MAX,
    }
}

/// Ce type contient-il un support entier, dont les fichiers sont à chercher aussi ?
fn volume(t: &FileType) -> bool {
    t.category == Category::Disk || matches!(t.name, "Volume LUKS" | "Volume BitLocker" | "Image disque Apple chiffrée")
}

/// Un fichier retrouvé, avant d'en faire un nœud.
struct Trouve {
    start: u64,
    found: formats::Found,
    ftype: &'static FileType,
}

/// Balaye le volume et retourne les fichiers retrouvés, sans rien modifier :
/// ni la source, ni le catalogue (voir `graft` et `with_carved`). Arrêté en
/// route, il rend ce qu'il a déjà retrouvé, et `CarveReport::stopped` le dit.
pub fn run(vol: &Volume, opts: &CarveOptions, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<Carved, CarveError> {
    if matches!(vol.fs, FsKind::Logical | FsKind::Aff4Logical) {
        return Err(CarveError::Logical);
    }
    // Un volume déverrouillé dont la source rend le contenu déchiffré se balaie comme un autre.
    if vol.encryption.as_ref().is_some_and(|e| e.certain && !e.clear_source) {
        return Err(CarveError::Encrypted);
    }
    // Arrêté avant d'avoir commencé : aucun résultat, même vide, à donner.
    if cancel.load(Ordering::Relaxed) {
        return Err(CarveError::Cancelled);
    }
    let whole = opts.include_allocated || !has_allocation_map(vol);
    let ranges = scan_ranges(vol, opts);
    let total: u64 = ranges.iter().map(|r| r.len).sum();
    let b = zones::Balayage::new(vol.source.as_ref(), cancel, &opts.types, opts.align.max(1) as u64, &ranges, known_extents(vol, whole));
    let mut suivi = zones::Suivi { report: CarveReport { scanned: total, whole_volume: whole, blank: true, ..Default::default() }, ..Default::default() };

    // Arrêté en route (à la demande, ou par une erreur de lecture) : ce qui est
    // déjà retrouvé est rendu, et le bilan dit jusqu'où le balayage est allé.
    let mut balayes = 0u64;
    let fin = b.balayer(crate::limits::threads(), &mut suivi, &mut |done| {
        balayes = done;
        progress(done, total);
    });
    let zones::Suivi { mut report, mut nodes, .. } = suivi;
    match fin {
        Ok(()) => progress(total, total),
        Err(e) => {
            report.scanned = balayes;
            report.stopped = Some(Stop { total, cause: if matches!(e, CarveError::Cancelled) { None } else { Some(e.to_string()) } });
        }
    }
    // Ceux que leur pied a fait retrouver commencent avant les précédents.
    nodes.sort_by_key(debut);
    Ok(Carved { nodes, report })
}

fn debut(n: &Node) -> u64 {
    match &n.data {
        DataLoc::Runs(r) => r.first().map_or(0, |r| r.offset),
        _ => 0,
    }
}

/// Le nœud d'un fichier retrouvé, nommé d'après sa position dans le volume :
/// reproductible d'une analyse à l'autre.
fn noeud(t: &Trouve, flags: u32) -> Node {
    let level = t.found.level;
    let fin = match NOMS_PROPRES.iter().find(|(nom, _)| *nom == t.ftype.name) {
        Some((_, nom)) => nom.to_string(),
        None => format!(".{}", extension(t)),
    };
    let mut node = Node::dir(ROOT, format!("f{:012X}{}{fin}", t.start, level.suffix()), Status::Carved);
    node.is_dir = false;
    node.size = t.found.len;
    node.flags = flags | level.flags();
    node.data = DataLoc::Runs(Arc::from(vec![Run { offset: t.start, len: t.found.len, sparse: false }]));
    node
}

/// Formats sans signature, dont le type ne se relit pas dans l'en-tête : le
/// fichier retrouvé porte, après sa position, le nom que ces fichiers ont
/// d'ordinaire, et c'est lui qui le rappelle (voir `sans_signature`).
const NOMS_PROPRES: &[(&str, &str)] = &[
    ("Journal de connexions (utmp, wtmp, btmp)", "_wtmp"),
    ("Corbeille Windows XP (INFO2)", "_INFO2"),
    ("Journal des modifications ($UsnJrnl)", "_UsnJrnl"),
    (p2p::KAD_NOEUDS, "_nodes.dat"),
    (p2p::PREFERENCES, "_preferences.dat"),
    (p2p::LIMEWIRE, "_downloads.dat"),
    (p2p::DELUGE_ETAT, "_torrents.state"),
];

/// Type d'un fichier carvé que son contenu seul ne redonnerait pas.
pub(crate) fn sans_signature(node: &Node) -> Option<&'static FileType> {
    if node.status != Status::Carved || node.is_dir {
        return None;
    }
    NOMS_PROPRES.iter().find(|(_, fin)| node.name.ends_with(fin)).and_then(|(nom, _)| by_name(nom))
}

/// Extension d'un fichier retrouvé : celle que sa structure désigne, celle de
/// sa variante, sinon celle de son format.
fn extension(t: &Trouve) -> &'static str {
    let own = |t: &'static FileType| t.exts.first().copied();
    if t.ftype.name.starts_with("Volume ") && !t.ftype.exts.contains(&"luks") {
        return "img";
    }
    t.found
        .ext
        .filter(|_| t.ftype.base.is_empty() || t.ftype.exts.is_empty() || t.found.ext.is_some_and(|e| t.ftype.exts.contains(&e)))
        .or_else(|| own(t.ftype))
        .or_else(|| t.ftype.parent().and_then(own))
        .unwrap_or(match t.ftype.category {
            Category::Disk => "img",
            Category::Text => "txt",
            _ => "bin",
        })
}

/// Dossier `$Carving` d'un volume, s'il existe.
pub fn carved_dir(vol: &Volume) -> Option<u32> {
    vol.catalog.nodes.iter().position(|n| n.parent == ROOT && n.is_dir && n.status == Status::Virtual && n.name == CARVED_DIR).map(|i| i as u32)
}

/// Copie du volume où les fichiers carvés sont rangés sous `$Carving`, dans un
/// sous-dossier par niveau de fiabilité. Les nœuds existants gardent leur
/// numéro ; la source, en lecture seule, est partagée et n'est pas relue.
pub fn graft(vol: &Arc<Volume>, nodes: Vec<Node>) -> Volume {
    let mut catalog = Catalog { nodes: vol.catalog.nodes.clone(), children: Vec::new() };
    let root = catalog.virtual_dir(CARVED_DIR);
    // Dossiers déjà là (un carving précédent) ou créés au besoin, cherchés une
    // seule fois : il peut y avoir des dizaines de milliers de fichiers.
    let mut dirs: HashMap<&'static str, u32> = HashMap::new();
    for mut node in nodes {
        node.status = Status::Carved;
        let folder = reliability(&node).map_or("", Reliability::folder);
        let dir = match dirs.get(folder) {
            Some(&d) => d,
            None => {
                let there = catalog.nodes.iter().position(|n| n.parent == root && n.is_dir && n.name == folder);
                let d = there.map_or_else(|| catalog.add(Node::dir(root, folder, Status::Virtual)), |i| i as u32);
                dirs.insert(folder, d);
                d
            }
        };
        node.parent = dir;
        catalog.add(node);
    }
    catalog.finish();
    Volume {
        index: vol.index,
        naming: vol.naming,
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
        external: vol.external.clone(),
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

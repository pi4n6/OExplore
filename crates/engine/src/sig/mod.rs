//! Identification des fichiers par signature (« magic bytes »).
//!
//! Le type d'un fichier se lit dans son contenu, jamais dans son seul nom :
//!  1. **en-tête** : les signatures de la table (`TYPES`), dans l'ordre, les
//!     plus spécifiques d'abord. Une signature trop courte pour être sûre
//!     (« MZ », « BM », synchronisation MP3, 0x30 du DER…) n'est retenue que
//!     si la structure qui la suit se tient (`FileType::check`) ;
//!  2. **signatures lointaines** : quand l'en-tête ne dit rien, ou seulement
//!     « secteur d'amorce » ou « flux compressé », les marques placées plus
//!     loin (ISO 9660 au secteur 16, Btrfs à 64 Kio) ou en fin de fichier
//!     (pied « koly » d'un DMG, « conectix » d'un VHD fixe) ;
//!  3. **sous-types** : un conteneur commun (ZIP, OLE, SQLite, ruche de
//!     registre, ESE, PE, ELF…) est précisé par ce qu'il contient : noms des
//!     entrées du répertoire central, flux du répertoire OLE, tables du schéma
//!     SQLite, nom interne de la ruche, en-tête PE ;
//!  4. **texte** : courriels, HTML, XML, JSON, scripts, puis leurs variantes
//!     (plist XML, export de registre, vCard…).
//!
//! Le nom du fichier n'intervient qu'en dernier : pour préciser un sous-type
//! que le contenu ne distingue pas (SRUDB.dat parmi les bases ESE), pour les
//! artefacts qui n'ont aucune signature (pagefile.sys, wtmp), et pour
//! signaler une extension qui contredit le contenu.
//!
//! La même table sert au carving : chaque type porte son pied de fichier et sa
//! taille maximale plausible. La liste commentée des formats, par plateforme,
//! est dans `SIGNATURES.md` ; un essai vérifie qu'elle cite tous les types de
//! la table, et rien d'autre.

mod catalogue;
mod check;
mod noms_en;
mod table;
mod text;

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{OnceLock, RwLock};

use crate::catalog::Volume;
use crate::source::{read_vec, ImageSource};

pub(crate) use check::mpeg_frame;
pub use catalogue::catalogue_markdown;
pub use table::TYPES;
pub use text::looks_utf16le;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Category {
    Image,
    Video,
    Audio,
    Document,
    Mail,
    /// Historique, favoris, favicons, téléchargements, cookies des navigateurs.
    Browser,
    /// Partage pair à pair : torrents, reprises des clients BitTorrent,
    /// fichiers d'eMule et de Kademlia, téléchargements incomplets…
    PeerToPeer,
    /// Artefacts du système d'exploitation : registre, journaux d'événements,
    /// Prefetch, raccourcis, corbeille, MFT, journaux de connexion…
    System,
    Archive,
    Executable,
    Database,
    /// Images de disques, de volumes et de systèmes de fichiers, mémoire vive.
    Disk,
    Text,
    Crypto,
    #[default]
    Other,
}

impl Category {
    pub const ALL: [Category; 15] = [
        Category::Image,
        Category::Video,
        Category::Audio,
        Category::Document,
        Category::Mail,
        Category::Browser,
        Category::PeerToPeer,
        Category::System,
        Category::Archive,
        Category::Executable,
        Category::Database,
        Category::Disk,
        Category::Text,
        Category::Crypto,
        Category::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Image => "Images",
            Category::Video => tr!("Vidéos", "Videos"),
            Category::Audio => "Audio",
            Category::Document => "Documents",
            Category::Mail => tr!("Courriels", "Emails"),
            Category::Browser => tr!("Éléments de navigation web", "Web browsing artifacts"),
            Category::PeerToPeer => tr!("Pair à pair (P2P)", "Peer-to-peer (P2P)"),
            Category::System => tr!("Artefacts système", "System artifacts"),
            Category::Archive => "Archives",
            Category::Executable => tr!("Exécutables", "Executables"),
            Category::Database => tr!("Bases et journaux", "Databases and logs"),
            Category::Disk => tr!("Disques, volumes et mémoire", "Disks, volumes and memory"),
            Category::Text => tr!("Texte et code", "Text and code"),
            Category::Crypto => tr!("Chiffrement et clés", "Encryption and keys"),
            Category::Other => tr!("Autres", "Other"),
        }
    }
}

/// Systèmes dont un format est propre (aucun : toutes plateformes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Os(pub u8);

impl Os {
    pub const ANY: Os = Os(0);
    pub const WINDOWS: Os = Os(1);
    pub const LINUX: Os = Os(2);
    pub const MACOS: Os = Os(4);
    pub const ANDROID: Os = Os(8);
    pub const IOS: Os = Os(16);
    pub const ALL: [(Os, &'static str); 5] = [(Os::WINDOWS, "Windows"), (Os::LINUX, "Linux"), (Os::MACOS, "macOS"), (Os::ANDROID, "Android"), (Os::IOS, "iOS")];

    pub const fn with(self, other: Os) -> Os {
        Os(self.0 | other.0)
    }
    pub fn contains(self, other: Os) -> bool {
        other.0 != 0 && self.0 & other.0 == other.0
    }
}

/// Nom à montrer d'un type de la table, désigné par son identifiant (`FileType::name`).
pub fn type_label(name: &'static str) -> &'static str {
    if crate::langue::anglais() {
        noms_en::en(name).unwrap_or(name)
    } else {
        name
    }
}

/// Une signature : toutes les paires (position, octets) doivent correspondre.
pub type Sig = &'static [(usize, &'static [u8])];

/// Vérification de structure : confirme une signature courte, reconnaît un
/// format sans signature fixe, ou distingue un sous-type.
pub type Check = fn(&Sample) -> bool;

/// Signature lue hors de l'en-tête : position depuis le début, ou depuis la
/// fin si elle est négative (-512 : 512 octets avant la fin).
#[derive(Debug, Clone, Copy)]
pub struct Deep {
    pub at: i64,
    pub bytes: &'static [u8],
}

#[derive(Debug)]
pub struct FileType {
    pub name: &'static str,
    pub category: Category,
    pub exts: &'static [&'static str],
    /// Signatures alternatives ; vide pour les types reconnus autrement (texte, sous-types, nom).
    pub sigs: &'static [Sig],
    /// Format naturellement compressé : une entropie élevée y est normale.
    pub compressed: bool,
    /// Conteneur chiffré reconnaissable à sa seule signature.
    pub encrypted: bool,
    /// Réservé au carving : marque de fin et taille maximale plausible (0 = inconnue).
    pub footer: Option<&'static [u8]>,
    pub max_size: u64,
    /// Format commun dont celui-ci est une variante (« ZIP » pour un DOCX,
    /// « SQLite » pour une base d'application) ; vide pour un format racine.
    /// Une variante n'est essayée qu'une fois son format commun reconnu.
    pub base: &'static str,
    /// Vérification de structure (voir `Check`).
    pub check: Option<Check>,
    /// Noms de fichiers typiques, en minuscules ; « * » remplace une suite de caractères.
    pub names: &'static [&'static str],
    /// Système d'origine.
    pub os: Os,
    /// Signatures hors de l'en-tête (ISO 9660, pied de DMG…).
    pub deep: &'static [Deep],
    /// La première signature peut être précédée d'au plus autant d'octets (PDF : 1 Kio).
    pub lead: usize,
    /// Format textuel : l'aperçu l'affiche comme du texte.
    pub text: bool,
    /// Variante qui tient à un usage ou à un état particulier d'un format
    /// courant (cookies écrits en texte, favoris exportés en HTML, document
    /// Office chiffré) : seul le contenu la montre. Elle n'est jamais retenue
    /// d'après la seule extension, qui désigne d'abord le format courant
    /// (« notes.txt » est du texte, « rapport.docx » un document Word, tant
    /// que le contenu n'a pas été lu) ; un nom typique, si elle en a, suffit.
    pub content_only: bool,
    /// L'extension n'annonce aucun format de contenu : fichier en cours de
    /// téléchargement (`.!ut`, `.part`…), dont le contenu est celui du
    /// fichier attendu. Un contenu reconnu (vidéo, archive…) n'y est donc
    /// jamais « incohérent » avec l'extension.
    pub any_content: bool,
    /// Ses noms typiques ne désignent le type qu'avec le contenu : son format
    /// commun reconnu, ou sa structure vérifiée. Ils sont trop répandus
    /// (« settings.dat », « nodes.dat », « downloads.dat »…) pour le désigner
    /// seuls, fichier pas encore lu ou contenu d'un autre format.
    pub names_with_content: bool,
}

impl FileType {
    /// Nom du type à montrer, dans la langue de l'interface ; `name` reste
    /// son identifiant.
    pub fn label(&self) -> &'static str {
        type_label(self.name)
    }

    pub(crate) const fn new(name: &'static str, category: Category, exts: &'static [&'static str], sigs: &'static [Sig]) -> FileType {
        FileType {
            name,
            category,
            exts,
            sigs,
            compressed: false,
            encrypted: false,
            footer: None,
            max_size: 0,
            base: "",
            check: None,
            names: &[],
            os: Os::ANY,
            deep: &[],
            lead: 0,
            text: false,
            content_only: false,
            any_content: false,
            names_with_content: false,
        }
    }
    pub(crate) const fn z(mut self) -> Self {
        self.compressed = true;
        self
    }
    pub(crate) const fn enc(mut self) -> Self {
        self.encrypted = true;
        self
    }
    pub(crate) const fn carve(mut self, footer: Option<&'static [u8]>, max_size: u64) -> Self {
        self.footer = footer;
        self.max_size = max_size;
        self
    }
    pub(crate) const fn base(mut self, base: &'static str) -> Self {
        self.base = base;
        self
    }
    pub(crate) const fn check(mut self, f: Check) -> Self {
        self.check = Some(f);
        self
    }
    pub(crate) const fn names(mut self, names: &'static [&'static str]) -> Self {
        self.names = names;
        self
    }
    pub(crate) const fn os(mut self, os: Os) -> Self {
        self.os = os;
        self
    }
    pub(crate) const fn deep(mut self, deep: &'static [Deep]) -> Self {
        self.deep = deep;
        self
    }
    pub(crate) const fn lead(mut self, lead: usize) -> Self {
        self.lead = lead;
        self
    }
    pub(crate) const fn content_only(mut self) -> Self {
        self.content_only = true;
        self
    }
    pub(crate) const fn txt(mut self) -> Self {
        self.text = true;
        self
    }
    pub(crate) const fn any_content(mut self) -> Self {
        self.any_content = true;
        self
    }
    pub(crate) const fn names_with_content(mut self) -> Self {
        self.names_with_content = true;
        self
    }

    /// Format commun dont celui-ci est une variante.
    pub fn parent(&self) -> Option<&'static FileType> {
        if self.base.is_empty() {
            None
        } else {
            by_name(self.base)
        }
    }

    /// Vrai si ce type est `name` ou l'une de ses variantes (un DOCX « est » un ZIP).
    pub fn is_a(&self, name: &str) -> bool {
        let mut t = Some(self);
        for _ in 0..6 {
            match t {
                Some(x) if x.name == name => return true,
                Some(x) => t = x.parent(),
                None => return false,
            }
        }
        false
    }

    /// Format racine (lui-même s'il n'est la variante d'aucun autre).
    pub fn root(&'static self) -> &'static FileType {
        let mut t = self;
        for _ in 0..6 {
            match t.parent() {
                Some(p) => t = p,
                None => break,
            }
        }
        t
    }

    /// Type annoncé par la seule extension, sans structure propre (« Image
    /// disque » pour un .img) : tout disque ou volume lui convient.
    fn is_generic(&self) -> bool {
        self.sigs.is_empty() && self.check.is_none() && self.deep.is_empty() && self.base.is_empty() && self.names.is_empty() && self.category != Category::Browser
    }

    /// Format affiché comme du texte.
    pub fn is_text(&self) -> bool {
        self.text || self.category == Category::Text
    }

    /// Le contenu de ce format commence par une signature connue (la sienne,
    /// ou celle du format commun dont il est une variante).
    fn expects_signature(&'static self) -> bool {
        let r = self.root();
        !r.sigs.is_empty() || !r.deep.is_empty() || !self.deep.is_empty()
    }

    /// Le nom de fichier `name` est l'un des noms typiques de ce format.
    pub fn matches_name(&self, name: &str) -> bool {
        if self.names.is_empty() || name.is_empty() {
            return false;
        }
        let lower = name.to_lowercase();
        self.names.iter().any(|p| name_matches(p, &lower))
    }
}

/// Motif de nom : « * » remplace une suite quelconque (une fois au plus).
fn name_matches(pattern: &str, lower: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == lower,
        Some((pre, post)) => lower.len() >= pre.len() + post.len() && lower.starts_with(pre) && lower.ends_with(post),
    }
}

pub fn by_name(name: &str) -> Option<&'static FileType> {
    TYPES.iter().find(|t| t.name == name)
}

fn matches(head: &[u8], sig: Sig) -> bool {
    !sig.is_empty() && sig.iter().all(|(off, bytes)| head.get(*off..).is_some_and(|h| h.starts_with(bytes)))
}

/// Signature précédée de quelques octets (au plus `lead`) : toutes les paires
/// sont décalées d'autant.
fn matches_lead(head: &[u8], sig: Sig, lead: usize) -> bool {
    let Some(&(first_off, first)) = sig.first() else { return false };
    if first.is_empty() {
        return false;
    }
    let window = head.len().min(lead + first_off + first.len());
    (1..=lead)
        .filter(|d| first_off + d + first.len() <= window)
        .any(|d| head[first_off + d..].starts_with(first) && sig.iter().all(|(off, bytes)| head.get(off + d..).is_some_and(|h| h.starts_with(bytes))))
}

/// Extensions partageant un conteneur ZIP ou OLE : y trouver ce conteneur est normal.
const ZIP_FAMILY: &[&str] = &[
    "docx",
    "docm",
    "dotx",
    "xlsx",
    "xlsm",
    "xltx",
    "pptx",
    "pptm",
    "ppsx",
    "odt",
    "ods",
    "odp",
    "odg",
    "epub",
    "jar",
    "war",
    "apk",
    "xpi",
    "kmz",
    "ipa",
    "vsix",
    "nupkg",
    "whl",
    "zip",
    "appx",
    "msix",
    "appxbundle",
    "msixbundle",
    "xps",
    "oxps",
    "vsdx",
    "pages",
    "numbers",
    "key",
    "aff4",
    "pkpass",
    "olm",
    "aab",
    "apks",
    "xapk",
    "ear",
    "aar",
    "cbz",
    "crx",
];
const OLE_FAMILY: &[&str] = &["doc", "dot", "xls", "xlt", "ppt", "pps", "pot", "msg", "oft", "msi", "msp", "mst", "pub", "vsd", "db", "snt", "automaticdestinations-ms"];

/// Octets lus en tête de fichier pour l'identifier.
pub const HEAD: usize = 4096;

/// Bloc de lecture (et de cache) au-delà de l'en-tête.
const BLOCK: u64 = 4096;

/// Au plus autant d'octets lus d'un coup au-delà de l'en-tête (répertoire
/// central d'un ZIP, répertoire OLE…) : l'identification reste légère.
const READ_MAX: usize = 1 << 20;

/// Ce que l'on sait d'un fichier pour l'identifier : son en-tête, son nom, sa
/// taille, et, quand on l'a, de quoi lire ailleurs dans son contenu.
pub struct Sample<'a> {
    pub head: &'a [u8],
    /// Extension, en minuscules (sans le point).
    pub ext: &'a str,
    /// Nom du fichier (sans le dossier) ; vide s'il n'est pas connu.
    pub name: &'a str,
    /// Taille du contenu ; à défaut, celle de l'en-tête.
    pub len: u64,
    len_known: bool,
    src: Option<&'a dyn ImageSource>,
    cache: RefCell<Vec<(u64, Vec<u8>)>>,
    /// Inventaires des conteneurs communs : d'après l'en-tête seul [0], puis,
    /// si cela ne suffit pas à trancher, d'après le contenu entier [1].
    zip: [OnceCell<check::Listing>; 2],
    ole: [OnceCell<check::Listing>; 2],
    sqlite: [OnceCell<check::Listing>; 2],
    deep: Cell<bool>,
}

impl<'a> Sample<'a> {
    pub fn new(head: &'a [u8], ext: &'a str) -> Sample<'a> {
        Sample {
            head,
            ext,
            name: "",
            len: head.len() as u64,
            len_known: false,
            src: None,
            cache: RefCell::new(Vec::new()),
            zip: Default::default(),
            ole: Default::default(),
            sqlite: Default::default(),
            deep: Cell::new(false),
        }
    }

    pub fn with_name(mut self, name: &'a str) -> Self {
        self.name = name;
        self
    }

    pub fn with_len(mut self, len: u64) -> Self {
        self.len = len.max(self.head.len() as u64);
        self.len_known = true;
        self
    }

    /// Contenu complet, pour les lectures au-delà de l'en-tête.
    pub fn with_source(mut self, src: &'a dyn ImageSource) -> Self {
        self.len = src.len().max(self.head.len() as u64);
        self.len_known = true;
        self.src = Some(src);
        self
    }

    /// Taille exacte du contenu, si elle est connue.
    pub fn known_len(&self) -> Option<u64> {
        self.len_known.then_some(self.len)
    }

    /// Vrai si l'on peut lire au-delà de l'en-tête.
    pub fn can_read(&self) -> bool {
        self.src.is_some()
    }

    /// `n` octets à la position `off` : de l'en-tête s'il les contient, sinon
    /// du contenu. Les petites lectures passent par des blocs de 4 Kio gardés
    /// en cache (plusieurs signatures lointaines tombent dans le même bloc).
    /// `None` si l'on ne peut pas lire ; moins de `n` octets en fin de contenu.
    pub fn read(&self, off: u64, n: usize) -> Option<Vec<u8>> {
        let n = n.min(READ_MAX);
        let end = off.checked_add(n as u64)?;
        if end <= self.head.len() as u64 {
            return Some(self.head[off as usize..end as usize].to_vec());
        }
        let src = self.src?;
        if n > 4 * BLOCK as usize {
            return read_vec(src, off, n).ok();
        }
        let (first, last) = (off / BLOCK, end.saturating_sub(1) / BLOCK);
        let mut out = Vec::with_capacity(n);
        for b in first..=last {
            let block = self.block(src, b)?;
            let from = if b == first { (off - b * BLOCK) as usize } else { 0 };
            let to = if b == last { (end - b * BLOCK) as usize } else { BLOCK as usize };
            if block.len() <= from {
                break;
            }
            out.extend_from_slice(&block[from..to.min(block.len())]);
            if block.len() < BLOCK as usize {
                break;
            }
        }
        Some(out)
    }

    fn block(&self, src: &dyn ImageSource, b: u64) -> Option<Vec<u8>> {
        if let Some((_, data)) = self.cache.borrow().iter().find(|(k, _)| *k == b) {
            return Some(data.clone());
        }
        let data = read_vec(src, b * BLOCK, BLOCK as usize).ok()?;
        let mut cache = self.cache.borrow_mut();
        if cache.len() >= 16 {
            cache.remove(0);
        }
        cache.push((b, data.clone()));
        Some(data)
    }

    /// Octets `bytes` à la position `at` (négative : depuis la fin).
    fn deep_at(&self, d: &Deep) -> bool {
        let off = if d.at < 0 {
            let back = d.at.unsigned_abs();
            if self.len < back.max(1024) {
                return false;
            }
            self.len - back
        } else {
            d.at as u64
        };
        if off + d.bytes.len() as u64 > self.len {
            return false;
        }
        self.read(off, d.bytes.len()).is_some_and(|b| b == d.bytes)
    }

    /// Vrai une fois l'inventaire étendu au contenu entier (lectures hors de l'en-tête permises).
    fn deep(&self) -> bool {
        self.deep.get()
    }
    fn zip(&self) -> &check::Listing {
        self.zip[self.deep() as usize].get_or_init(|| check::zip_listing(self))
    }
    fn ole(&self) -> &check::Listing {
        self.ole[self.deep() as usize].get_or_init(|| check::ole_listing(self))
    }
    fn sqlite(&self) -> &check::Listing {
        self.sqlite[self.deep() as usize].get_or_init(|| check::sqlite_listing(self))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Ident {
    pub ftype: Option<&'static FileType>,
    pub category: Category,
    /// Le type vient du contenu, et non de la seule extension.
    pub by_content: bool,
    /// L'extension annonce un autre format que celui trouvé dans le contenu.
    pub mismatch: bool,
    /// Indice de chiffrement lu dans l'en-tête (ZIP protégé, Office chiffré…).
    pub encrypted_hint: bool,
}

impl Ident {
    pub fn type_name(&self) -> &'static str {
        self.ftype.map_or("", |t| t.name)
    }
    /// Nom du type à montrer, dans la langue de l'interface. `type_name`
    /// reste l'identifiant du type (comparaisons, affaires).
    pub fn type_label(&self) -> &'static str {
        self.ftype.map_or("", |t| t.label())
    }
    /// Vrai si le type est `name` ou l'une de ses variantes.
    pub fn is_a(&self, name: &str) -> bool {
        self.ftype.is_some_and(|t| t.is_a(name))
    }
}

/// Le type se reconnaît-il à l'en-tête de `s` ?
fn head_hit(t: &FileType, s: &Sample) -> bool {
    let sig = t.sigs.iter().any(|g| matches(s.head, g)) || (t.lead > 0 && t.sigs.iter().any(|g| matches_lead(s.head, g, t.lead)));
    if t.sigs.is_empty() {
        // Format sans signature fixe : sa vérification seule ; s'il a des noms
        // typiques, il faut aussi l'un d'eux (utmp, wtmp : structure trop simple).
        return t.deep.is_empty() && t.check.is_some_and(|f| (t.names.is_empty() || t.matches_name(s.name)) && f(s));
    }
    sig && t.check.is_none_or(|f| f(s))
}

/// Premier format racine dont l'en-tête correspond.
fn head_match(s: &Sample) -> Option<&'static FileType> {
    TYPES.iter().find(|t| t.base.is_empty() && head_hit(t, s))
}

/// Un en-tête qui n'est qu'un secteur d'amorce ou un flux compressé peut
/// cacher un format qui ne se reconnaît que plus loin (ISO hybride, VHD
/// fixe, DMG dont les données commencent par un bloc compressé).
fn hides_deeper(t: &FileType) -> bool {
    matches!(
        t.name,
        "Disque partitionné (MBR)"
            | "Disque partitionné (GPT)"
            | "Carte de partitions Apple (APM)"
            | "Volume NTFS"
            | "Volume FAT"
            | "Volume exFAT"
            | "Volume HFS+"
            | "gzip"
            | "bzip2"
            | "XZ"
            | "Zstandard"
            | "LZFSE (Apple)"
    )
}

/// Premier format racine reconnu à une signature lointaine.
fn deep_match(s: &Sample) -> Option<&'static FileType> {
    if !s.can_read() && s.head.len() < 0x8000 {
        return None;
    }
    TYPES.iter().find(|t| t.base.is_empty() && !t.deep.is_empty() && t.deep.iter().any(|d| s.deep_at(d)) && t.check.is_none_or(|f| f(s)))
}

/// Variante `c` reconnue dans `s` (son format commun l'est déjà).
fn child_hit(c: &FileType, s: &Sample) -> bool {
    let sig = c.sigs.is_empty() || c.sigs.iter().any(|g| matches(s.head, g));
    // Pour une variante textuelle, la vérification décide (un fichier nommé
    // « passwd » n'est pas toujours une liste de comptes) ; pour une variante
    // binaire, le nom supplée (ruche copiée sous un autre nom interne).
    sig && match c.check {
        Some(f) => f(s) || (!c.is_text() && c.matches_name(s.name)),
        None if !c.sigs.is_empty() => true,
        None => c.matches_name(s.name),
    }
}

/// Précise un format commun : la première variante reconnue au contenu (ou
/// au nom), sinon celle qu'annonce l'extension quand le contenu ne permet
/// pas de trancher (répertoire d'une archive hors de portée).
fn refine(mut t: &'static FileType, s: &Sample, declared: &[&'static FileType]) -> &'static FileType {
    for _ in 0..4 {
        let mut kids = TYPES.iter().filter(|c| c.base == t.name).peekable();
        if kids.peek().is_none() {
            break;
        }
        // Inventaire d'un conteneur commun (répertoire central, répertoire OLE,
        // schéma SQLite) : si l'en-tête n'en montre qu'une partie, il est lu en
        // entier, pour que l'ordre de la table décide et non le hasard de ce
        // que l'en-tête contient.
        if s.can_read() && !s.deep() && check::has_listing(t) && !check::listing_complete(t, s) {
            s.deep.set(true);
        }
        let hit = kids.find(|c| child_hit(c, s)).or_else(|| {
            let complete = check::listing_complete(t, s);
            declared.iter().copied().find(|d| d.base == t.name && (d.check.is_none() || !complete))
        });
        match hit {
            Some(c) => t = c,
            None => break,
        }
    }
    t
}

/// Type précis d'un contenu dont le format commun `t` est déjà établi : la
/// variante que montre le contenu seul, sans nom ni extension (carving).
pub(crate) fn variante(t: &'static FileType, src: &dyn ImageSource) -> &'static FileType {
    if !TYPES.iter().any(|c| c.base == t.name) {
        return t;
    }
    let Ok(head) = read_vec(src, 0, 4096) else { return t };
    // Une liste de comptes ne se vérifie que sous son nom ; la sienne commence
    // toujours par le compte root.
    let name = if head.starts_with(b"root:") { "passwd" } else { "" };
    refine(t, &Sample::new(&head, "").with_name(name).with_source(src), &[])
}

/// Famille d'un contenu en texte (HTML, XML, courriel, texte brut…).
pub(crate) fn texte(head: &[u8]) -> Option<&'static FileType> {
    let lower = text::lowered(head, 128);
    let start = lower.trim_start();
    if start.starts_with("[internetshortcut]") || start.starts_with("[{000214a0-0000-0000-c000-000000000046}") {
        return by_name("Raccourci Internet (.url)");
    }
    // Un texte s'arrête au premier octet nul (fin de son dernier secteur).
    let n = if text::looks_utf16le(head) || head.starts_with(b"\xFF\xFE") { head.len() } else { head.iter().position(|&b| b == 0).unwrap_or(head.len()) };
    let known = |h: &[u8]| text::sniff_mail(h).or_else(|| text::sniff_text(h));
    // Écrit dans une page de codes : seuls les accents ne se lisent pas.
    known(&head[..n]).or_else(|| known(&head[..n].iter().map(|&b| if b < 0x80 { b } else { b'?' }).collect::<Vec<u8>>()))
}

/// Indices de chiffrement lus dans le contenu d'un format qui ne l'est pas toujours.
fn encrypted_hint(t: &FileType, s: &Sample) -> bool {
    let utf16 = |x: &str| -> Vec<u8> { x.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
    if t.is_a("ZIP") {
        return s.head.len() > 7 && s.head.starts_with(b"PK\x03\x04") && s.head[6] & 1 != 0;
    }
    if t.is_a("Office 97-2003 (OLE)") {
        return check::find(s.head, &utf16("EncryptedPackage")) || s.ole().has_any(&["EncryptedPackage", "EncryptionInfo"]);
    }
    if t.name == "PDF" {
        return check::find(s.head, b"/Encrypt");
    }
    if t.name == "7-Zip" {
        return s.can_read() && crate::container::sevenz_chiffree(&|at, n| s.read(at, n), s.len);
    }
    false
}

/// Types qu'annoncent le nom (d'abord) et l'extension du fichier.
fn declared_types(s: &Sample) -> Vec<&'static FileType> {
    let lower = s.name.to_lowercase();
    let mut out: Vec<&'static FileType> = Vec::new();
    if !lower.is_empty() {
        out.extend(TYPES.iter().filter(|t| !t.names_with_content && t.names.iter().any(|p| name_matches(p, &lower))));
    }
    if !s.ext.is_empty() {
        for t in TYPES.iter().filter(|t| t.exts.contains(&s.ext)) {
            if !out.iter().any(|o| std::ptr::eq(*o, t)) {
                out.push(t);
            }
        }
    }
    out
}

/// Contenu brut d'un disque ou d'un volume (table de partitions, système de
/// fichiers, volume chiffré) : ce que contient une image « .img », un extent
/// VMDK plat (`-flat.vmdk`), un VHD fixe.
fn raw_layout(t: &FileType) -> bool {
    const RAW: [&str; 10] = [
        "Volume ",
        "Disque partitionné",
        "Carte de partitions",
        "Conteneur APFS",
        "Système de fichiers",
        "Image ISO",
        "Image UDF",
        "Membre de grappe",
        "Espace d'échange",
        "Image clairsemée Android",
    ];
    RAW.iter().any(|p| t.name.starts_with(p))
}

/// Une extension d'image disque générique (« .img ») admet tout disque, volume
/// ou image ; celle d'un VMDK ou d'un VHD, le contenu brut d'un disque (extent
/// plat, VHD fixe sans son pied).
fn disk_compatible(declared: &FileType, found: &FileType) -> bool {
    let generic = declared.is_generic() && declared.category == Category::Disk;
    let volume = found.category == Category::Disk || matches!(found.name, "Volume LUKS" | "Volume BitLocker");
    (generic && volume) || (raw_layout(found) && matches!(declared.name, "Disque virtuel VMDK" | "Disque virtuel VHD"))
}

/// Deux types sont « les mêmes » pour l'extension si l'un est une variante de l'autre.
fn related(declared: &FileType, found: &FileType) -> bool {
    std::ptr::eq(declared, found) || found.is_a(declared.name) || declared.is_a(found.name)
}

/// Type d'un fichier rangé dans une autre structure (cellule d'une base, flux
/// OLE, objet PDF, entrée d'un cache), d'après ses premiers octets et sa taille
/// exacte : une signature de la table, et la structure qui la confirme, puis la
/// variante que ces octets désignent. Ni texte, ni nom, ni lecture au-delà, ni
/// format reconnu à sa seule structure (TAR ancien, DPAPI…) : `None` si rien
/// de sûr. La politique d'incorporation (quels formats une cellule porte) est
/// celle de l'appelant.
pub fn identify_head(head: &[u8], len: u64) -> Option<&'static FileType> {
    let s = Sample::new(head, "").with_len(len);
    let t = TYPES.iter().find(|t| t.base.is_empty() && !t.sigs.is_empty() && head_hit(t, &s))?;
    Some(refine(t, &s, &[]))
}

/// Identifie un fichier à partir de ses premiers octets (4 Kio suffisent) et de son extension.
pub fn identify(head: &[u8], ext: &str) -> Ident {
    identify_sample(&Sample::new(head, ext))
}

/// Comme `identify`, avec le nom du fichier (artefacts sans signature, sous-types reconnus au nom).
pub fn identify_named(head: &[u8], name: &str, ext: &str) -> Ident {
    identify_sample(&Sample::new(head, ext).with_name(name))
}

/// Type déduit du seul nom et de l'extension (`ext` en minuscules), sans rien
/// lire : le résultat de `identify_named(&[], name, ext)`, en bien plus rapide.
/// L'affichage le demande pour chaque fichier pas encore identifié, des
/// centaines de milliers de fois quand une grande liste se trie ou se filtre ;
/// la table entière parcourue à chaque fois figeait l'interface.
///
/// Un nom qui ne désigne aucun type par lui-même (« NTUSER.DAT », « $MFT »…)
/// ne change rien au résultat : celui-ci est gardé par extension, et sert à
/// tous les fichiers qui la portent.
pub fn identify_by_name(name: &str, ext: &str) -> Ident {
    if names_a_type(name) {
        return identify_named(&[], name, ext);
    }
    // Assez pour toutes les extensions d'un disque ; une image piégée qui en
    // inventerait des millions ne fait pas grossir le cache au-delà.
    const MAX: usize = 1 << 16;
    static BY_EXT: OnceLock<RwLock<HashMap<String, Ident>>> = OnceLock::new();
    let cache = BY_EXT.get_or_init(Default::default);
    if let Some(i) = cache.read().unwrap_or_else(|e| e.into_inner()).get(ext) {
        return *i;
    }
    let ident = identify_named(&[], "", ext);
    let mut cache = cache.write().unwrap_or_else(|e| e.into_inner());
    if cache.len() < MAX {
        cache.insert(ext.to_string(), ident);
    }
    ident
}

/// Le nom désigne-t-il un type par lui-même (motifs `names` de la table) ?
fn names_a_type(name: &str) -> bool {
    struct Patterns {
        exact: HashSet<&'static str>,
        /// « début*fin »
        wild: Vec<(&'static str, &'static str)>,
    }
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    let p = PATTERNS.get_or_init(|| {
        let mut p = Patterns { exact: HashSet::new(), wild: Vec::new() };
        for pattern in TYPES.iter().filter(|t| !t.names_with_content).flat_map(|t| t.names.iter()) {
            match pattern.split_once('*') {
                None => {
                    p.exact.insert(pattern);
                }
                Some(parts) => p.wild.push(parts),
            }
        }
        p
    });
    if name.is_empty() {
        return false;
    }
    let lower: std::borrow::Cow<str> = if name.bytes().any(|b| b.is_ascii_uppercase() || !b.is_ascii()) { name.to_lowercase().into() } else { name.into() };
    p.exact.contains(lower.as_ref()) || p.wild.iter().any(|(pre, post)| lower.len() >= pre.len() + post.len() && lower.starts_with(pre) && lower.ends_with(post))
}

/// Identifie un fichier d'un volume : en-tête, nom, taille, et lectures
/// ciblées au-delà de l'en-tête quand le format l'exige (répertoire central
/// d'un ZIP, répertoire OLE, schéma SQLite, secteur 16 d'une image ISO, pied
/// d'un DMG). Rend aussi l'erreur de lecture de l'en-tête s'il y en a eu une :
/// le type n'est alors déduit que du nom et de l'extension.
pub fn identify_in(vol: &Volume, id: u32) -> (Ident, Option<io::Error>) {
    let node = vol.node(id);
    if node.is_dir || node.is_raw_area() || node.is_symlink() {
        return (Ident::default(), None);
    }
    match vol.read_head(id, HEAD) {
        Ok(head) => (identify_head_in(vol, id, &head), None),
        Err(e) => (identify_sample(&Sample::new(&[], &node.ext()).with_name(&node.name)), Some(e)),
    }
}

/// Fichier d'un volume lu comme une source d'octets, sans copie.
struct NodeRef<'v>(&'v Volume, u32);

impl ImageSource for NodeRef<'_> {
    fn len(&self) -> u64 {
        self.0.data_len(self.1)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_node(self.1, offset, buf)
    }
}

/// Comme `identify_in`, quand l'en-tête est déjà lu (`head`, 4 Kio au plus) :
/// les lectures ciblées au-delà se font dans le fichier lui-même. Une zone
/// brute (espace non alloué…) n'a pas de type : ses premiers octets, restes
/// d'un fichier effacé, feraient passer le tout pour une photo ou une archive.
/// Un lien symbolique non plus : il ne contient qu'un chemin (`ls.1.gz`, lien
/// vers une page de manuel, n'est pas un gzip abîmé).
pub fn identify_head_in(vol: &Volume, id: u32, head: &[u8]) -> Ident {
    if vol.node(id).is_raw_area() || vol.node(id).is_symlink() {
        return Ident::default();
    }
    identify_start_in(vol, id, head)
}

/// Ce que désignent les premiers octets, zone brute comprise : l'extraction
/// des objets enfants ouvre ce qui commence là, quoi qu'il y ait après.
pub(crate) fn identify_start_in(vol: &Volume, id: u32, head: &[u8]) -> Ident {
    let node = vol.node(id);
    if node.is_dir {
        return Ident::default();
    }
    let ext = node.ext();
    let src = NodeRef(vol, id);
    let ident = identify_sample(&Sample::new(&head[..head.len().min(HEAD)], &ext).with_name(&node.name).with_source(&src));
    // Un format sans signature, que le carving a reconnu à sa structure entière :
    // l'en-tête seul ne le dirait pas.
    match crate::carve::sans_signature(node) {
        Some(t) if ident.ftype.is_none_or(|x| x.name == "Texte" || !ident.by_content) => Ident { ftype: Some(t), category: t.category, by_content: true, ..Ident::default() },
        _ => ident,
    }
}

/// Identification complète d'un échantillon (voir l'en-tête du module).
pub fn identify_sample(s: &Sample) -> Ident {
    let declared = declared_types(s);
    let mut id = Ident::default();
    let mut by_text = false;
    let mut found = head_match(s);
    if found.is_none_or(hides_deeper) {
        if let Some(d) = deep_match(s) {
            found = Some(d);
        }
    }
    if let Some(t) = found {
        id.encrypted_hint = encrypted_hint(t, s);
        let t = refine(t, s, &declared);
        id.encrypted_hint |= t.encrypted;
        found = Some(t);
    } else if let Some(t) = text::sniff_mail(s.head).or_else(|| text::sniff_text(s.head)) {
        by_text = true;
        let mut t = refine(t, s, &declared);
        // Un texte porte le type de son extension quand elle est textuelle (CSV, code…).
        if t.name == "Texte" {
            if let Some(d) = declared
                .iter()
                .find(|d| d.sigs.is_empty() && d.check.is_none() && d.deep.is_empty() && d.base.is_empty() && d.names.is_empty() && (d.is_text() || d.category == Category::Mail))
            {
                t = d;
            }
        }
        found = Some(t);
    }

    // Sans lecture au-delà de l'en-tête, un format qui ne se reconnaît que plus
    // loin (VHD fixe, ISO, DMG) ne peut être ni confirmé ni démenti.
    let undecidable = !s.can_read() && s.head.len() < 0x8000 && declared.iter().any(|d| !d.deep.is_empty());
    let ext = s.ext;
    match found {
        Some(t) => {
            id.ftype = Some(t);
            id.category = t.category;
            id.by_content = true;
            // Seule l'extension peut être « incohérente » : un nom typique
            // (« default », « system ») se rencontre aussi hors de son système.
            let by_ext: Vec<&FileType> = declared.iter().copied().filter(|e| !ext.is_empty() && e.exts.contains(&ext)).collect();
            // Du texte convient à une extension qui annonce un format textuel
            // (PEM, PostScript, RTF…), même s'il ne commence pas par sa marque.
            let binary_ext = by_ext.iter().any(|e| e.expects_signature()) && !by_ext.iter().any(|e| e.is_text());
            let same = declared.iter().any(|e| related(e, t) || disk_compatible(e, t))
                || by_ext.iter().any(|e| e.any_content)
                || (ZIP_FAMILY.contains(&ext) && t.name == "ZIP")
                || (OLE_FAMILY.contains(&ext) && t.name == "Office 97-2003 (OLE)")
                || (by_text && !binary_ext)
                || undecidable;
            id.mismatch = !by_ext.is_empty() && !same;
        }
        None => {
            // Contenu non reconnu (ou pas lu : type d'après le nom) : on retient le
            // type annoncé par le nom ou l'extension, et on signale l'absence d'une
            // signature qui aurait dû être là. Une variante que seul le contenu
            // établit ne l'est pas par l'extension : le format courant passe avant.
            let annonce = declared.iter().find(|t| !t.content_only || t.matches_name(s.name)).or(declared.first());
            if let Some(t) = annonce {
                id.ftype = Some(t);
                id.category = t.category;
                id.mismatch = s.head.len() >= 16 && !undecidable && (declared.iter().all(|e| e.expects_signature()) || ZIP_FAMILY.contains(&ext) || OLE_FAMILY.contains(&ext));
            }
        }
    }
    id
}

#[cfg(test)]
mod tests;

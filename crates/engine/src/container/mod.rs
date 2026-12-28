//! Conteneurs : fichiers qui en portent d'autres. Archives (ZIP et ses
//! dérivés, extensions Chrome comprises, 7-Zip, TAR, ar, cpio, RPM,
//! sauvegardes Android), flux compressés (gzip, bzip2, XZ, LZMA, lzip,
//! Zstandard, LZ4, Snappy, LZFSE, jsonlz4 de Firefox), fichiers OLE (Office
//! 97-2003, messages Outlook, Thumbs.db), bases de données (SQLite, caches de
//! miniatures Windows), dont les cellules gardent souvent des images, images
//! de disques et de volumes.
//!
//! Un conteneur se reconnaît à son contenu, comme le fait l'identification par
//! signature (`sig`) : une image disque renommée, un TAR ancien sans extension,
//! une extension Chrome s'ouvrent comme les autres. L'extension ne décide que
//! là où le contenu ne dit rien (LZMA « alone », disque brut).
//!
//! Leur contenu devient des **objets enfants** : des nœuds virtuels rangés
//! sous le fichier parent, dans le catalogue de son volume. Un conteneur
//! extrait s'ouvre alors comme un dossier, et ses enfants se traitent comme
//! n'importe quel fichier (type, empreintes, entropie, recherche, export).
//!
//! Principes, les mêmes que pour le carving :
//!  - **rien n'est écrit**. Un enfant stocké sans compression est un extent
//!    de la preuve, comme un fichier carvé ; un enfant compressé est décodé à
//!    la lecture, en mémoire. Les octets ne quittent la preuve qu'à l'export ;
//!  - **rien n'est inventé**. Un enfant qu'OExplore ne sait pas décoder
//!    (chiffré, méthode inconnue) garde ses octets bruts et le dit
//!    (`F_EMBED_RAW`). Une structure incohérente arrête la lecture du
//!    conteneur, et la raison est notée ;
//!  - **les clés (volume, nœud) restent valables**. L'extraction produit une
//!    nouvelle `Evidence` dont les catalogues ont des nœuds en plus, à la fin.
//!
//! Les conteneurs imbriqués (un ZIP dans un TAR dans un gzip…) sont extraits
//! par passes successives : chaque passe greffe une couche, et son lecteur
//! s'appuie sur le volume de la passe précédente, où se trouvent les parents.

pub(crate) mod cfb;
mod packed;
mod pdf;
mod rtf;
mod sevenz;
pub(crate) use sevenz::chiffree as sevenz_chiffree;
mod sniff;
pub mod sqlite;
mod stream;
pub(crate) mod tar;
mod diskimage;
mod thumbcache;
pub mod zip;
mod zipcrypt;

pub use cfb::Cfb;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufReader, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use crate::avance;
use crate::catalog::{printable_name, Catalog, DataLoc, ExternalData, Node, Run, Status, Volume, F_EMBEDDED};
use crate::sig::Ident;
use crate::source::ImageSource;
use crate::{Evidence, Progress};

// ------------------------------------------------------------------ formats

/// Formats de conteneur qu'OExplore sait ouvrir.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    Zip,
    SevenZip,
    Tar,
    Ar,
    Cpio,
    Rpm,
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
    /// lzip (LZMA, membres successifs).
    Lzip,
    /// Trame LZ4 (`04 22 4D 18`).
    Lz4,
    /// Flux Snappy encadré (`sNaPpY`).
    Snappy,
    /// LZFSE ou LZVN d'Apple (`bvx2`, `bvxn`…).
    Lzfse,
    /// Bloc LZ4 de Firefox (sessions, sauvegardes de favoris : `mozLz40`).
    MozLz4,
    /// Sauvegarde Android (`adb backup`) : une archive TAR, compressée (zlib) ou non, chiffrée ou non.
    AndroidBackup,
    /// Fichier composé OLE : Office 97-2003, MSI, Thumbs.db… et messages Outlook.
    Cfb,
    /// Base SQLite : les fichiers rangés dans ses cellules (BLOB, base64).
    Sqlite,
    /// Cache de miniatures de Windows Vista et suivants (thumbcache_*.db).
    ThumbCache,
    /// Document RTF : ses images et objets incorporés.
    Rtf,
    /// Document PDF : ses images et ses pièces jointes.
    Pdf,
    /// Image ISO 9660 : l'arborescence du disque optique.
    Iso,
    /// Image disque Apple (UDIF) : l'arborescence des volumes qu'elle porte.
    Dmg,
    /// Disque virtuel Virtual PC / Hyper-V (fixe ou dynamique) : l'arborescence des volumes du disque.
    Vhd,
    /// Disque virtuel Hyper-V (VHDX).
    Vhdx,
    /// Disque virtuel VMware (VMDK, clairsemé ou décrit par un descripteur).
    Vmdk,
    /// Disque virtuel QEMU (QCOW2).
    Qcow2,
    /// Disque virtuel VirtualBox (VDI, dynamique ou fixe).
    Vdi,
    /// Disque ou volume brut (dd, raw, img…) : sa table de partitions ou son système de fichiers.
    RawDisk,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Zip => "ZIP",
            Format::SevenZip => "7-Zip",
            Format::Tar => "TAR",
            Format::Ar => "ar",
            Format::Cpio => "cpio",
            Format::Rpm => "RPM",
            Format::Gzip => "gzip",
            Format::Bzip2 => "bzip2",
            Format::Xz => "XZ",
            Format::Lzma => "LZMA",
            Format::Zstd => "Zstandard",
            Format::Lzip => "lzip",
            Format::Lz4 => "LZ4",
            Format::Snappy => "Snappy",
            Format::Lzfse => "LZFSE",
            Format::MozLz4 => "LZ4 Mozilla (jsonlz4)",
            Format::AndroidBackup => tr!("sauvegarde Android", "Android backup"),
            Format::Cfb => tr!("OLE (fichier composé)", "OLE (compound file)"),
            Format::Sqlite => "SQLite",
            Format::ThumbCache => tr!("cache de miniatures Windows", "Windows thumbnail cache"),
            Format::Rtf => "RTF",
            Format::Pdf => "PDF",
            Format::Iso => "ISO 9660",
            Format::Dmg => "DMG",
            Format::Vhd => "VHD",
            Format::Vhdx => "VHDX",
            Format::Vmdk => "VMDK",
            Format::Qcow2 => "QCOW2",
            Format::Vdi => "VDI",
            Format::RawDisk => tr!("disque brut", "raw disk"),
        }
    }
}

const OLE_MAGIC: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// Format de conteneur d'un fichier, d'après ses premiers octets (512 au
/// moins pour TAR) et son extension. `None` : pas un conteneur connu.
pub fn detect(head: &[u8], ext: &str) -> Option<Format> {
    let at = |o: usize, s: &[u8]| head.get(o..).is_some_and(|h| h.starts_with(s));
    if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") || at(0, b"PK\x07\x08PK\x03\x04") {
        return Some(Format::Zip);
    }
    // Extension Chrome : en-tête « Cr24 » (version 2 ou 3), puis une archive ZIP
    // dont les positions ne comptent pas cet en-tête (le lecteur ZIP le saute).
    if at(0, b"Cr24") && matches!(crate::catalog::le32(head, 4), 2 | 3) {
        return Some(Format::Zip);
    }
    if at(0, b"7z\xBC\xAF\x27\x1C") {
        return Some(Format::SevenZip);
    }
    if at(0, OLE_MAGIC) {
        return Some(Format::Cfb);
    }
    if at(0, sqlite::MAGIC) {
        return Some(Format::Sqlite);
    }
    if at(0, b"CMMM") {
        return Some(Format::ThumbCache);
    }
    if at(0, b"{\\rtf") {
        return Some(Format::Rtf);
    }
    // Un PDF peut être précédé de quelques octets (jusqu'à 1 Kio selon la norme).
    if head.iter().take(1024).position(|&c| c == b'%').is_some_and(|p| at(p, b"%PDF-")) {
        return Some(Format::Pdf);
    }
    if at(0, b"\x1F\x8B\x08") {
        return Some(Format::Gzip);
    }
    if at(0, b"BZh") && head.get(3).is_some_and(|c| (b'1'..=b'9').contains(c)) && at(4, b"\x31\x41\x59\x26\x53\x59") {
        return Some(Format::Bzip2);
    }
    if at(0, b"\xFD7zXZ\x00") {
        return Some(Format::Xz);
    }
    if at(0, b"\x28\xB5\x2F\xFD") {
        return Some(Format::Zstd);
    }
    if at(0, b"LZIP") && head.get(4) == Some(&1) {
        return Some(Format::Lzip);
    }
    if at(0, b"\x04\x22\x4D\x18") {
        return Some(Format::Lz4);
    }
    if at(0, b"\xFF\x06\x00\x00sNaPpY") {
        return Some(Format::Snappy);
    }
    if at(0, b"mozLz40\x00") {
        return Some(Format::MozLz4);
    }
    if at(0, b"bvx2") || at(0, b"bvx1") || at(0, b"bvxn") || at(0, b"bvx-") {
        return Some(Format::Lzfse);
    }
    if at(0, b"ANDROID BACKUP\n") && packed::adb_header(head).is_some() {
        return Some(Format::AndroidBackup);
    }
    if at(0, b"!<arch>\n") {
        return Some(Format::Ar);
    }
    if at(0, b"\xED\xAB\xEE\xDB") {
        return Some(Format::Rpm);
    }
    if at(0, b"070701") || at(0, b"070702") || at(0, b"070707") {
        return Some(Format::Cpio);
    }
    // TAR : « ustar », ou ancien format (v7) reconnu à la somme de contrôle de
    // son premier en-tête, quelle que soit l'extension.
    if tar::is_header(head) {
        return Some(Format::Tar);
    }
    // LZMA « alone » : aucune signature, seulement des propriétés plausibles.
    if matches!(ext, "lzma" | "tlz") && head.len() >= 13 && head[0] < 225 && crate::catalog::le32(head, 1).is_power_of_two() {
        return Some(Format::Lzma);
    }
    None
}

/// Comme `detect`, en regardant aussi là où l'en-tête ne suffit pas : le
/// descripteur ISO 9660 est au secteur 16, le pied « koly » d'un DMG ou le pied « conectix » d'un VHD fixe en fin de fichier,
/// la table de partitions ou le système de fichiers d'un disque brut au début.
pub fn detect_node(vol: &Volume, id: u32, head: &[u8], ext: &str) -> Option<Format> {
    detect(head, ext).or_else(|| diskimage::sniff(vol, id, ext))
}

/// Image de disque reconnue à son contenu par l'identification (`sig`), quelle
/// que soit son extension : un VHDX renommé, une ISO sans extension, une image
/// rangée dans une archive sous un autre nom.
fn disk_format(vol: &Volume, id: u32, ident: &Ident) -> Option<Format> {
    if !ident.by_content {
        return None;
    }
    Some(match ident.type_name() {
        // Extent numéroté d'un VMDK dont le descripteur est à côté : il fait partie de ce disque.
        "Disque virtuel VMDK" if diskimage::is_vmdk_extent(vol, id) => return None,
        "Image ISO 9660" => Format::Iso,
        "Image disque Apple (DMG)" => Format::Dmg,
        "Disque virtuel VHD" => Format::Vhd,
        "Disque virtuel VHDX" => Format::Vhdx,
        "Disque virtuel VMDK" => Format::Vmdk,
        "Disque virtuel QCOW" => Format::Qcow2,
        "Disque virtuel VDI" => Format::Vdi,
        _ => return None,
    })
}

/// Format de conteneur d'après le type identifié et l'extension, sans relire
/// le fichier : pour l'interface, qui décide ainsi ce qu'ouvre un double-clic.
/// Les documents bureautiques et les messages ne sont pas des « archives » :
/// ils s'ouvrent dans leur lecteur, leurs enfants s'extraient à la demande.
pub fn archive_kind(ident: &Ident, ext: &str) -> Option<Format> {
    let zip_like = ident.ftype.is_some_and(|t| t.is_a("ZIP") && t.category != crate::sig::Category::Document);
    Some(match ident.type_name() {
        "7-Zip" => Format::SevenZip,
        "gzip" => Format::Gzip,
        "bzip2" => Format::Bzip2,
        "XZ" => Format::Xz,
        "LZMA" => Format::Lzma,
        "Zstandard" => Format::Zstd,
        "lzip" => Format::Lzip,
        "LZ4" => Format::Lz4,
        "Snappy (flux encadré)" => Format::Snappy,
        "LZFSE (Apple)" => Format::Lzfse,
        // Fichier jsonlz4 quelconque ; une session ou une sauvegarde de favoris de
        // Firefox reconnue garde son lecteur (éléments de navigation web).
        "LZ4 Mozilla (jsonlz4)" => Format::MozLz4,
        "Sauvegarde Android (adb backup)" => Format::AndroidBackup,
        "Extension Chrome (CRX)" => Format::Zip,
        "TAR" | "TAR (ancien format)" => Format::Tar,
        "Archive ar (paquet Debian)" => Format::Ar,
        "Paquet RPM" => Format::Rpm,
        "Archive cpio" => Format::Cpio,
        "Image ISO 9660" => Format::Iso,
        "Image disque Apple (DMG)" => Format::Dmg,
        "Disque virtuel VHD" => Format::Vhd,
        "Disque virtuel VHDX" => Format::Vhdx,
        "Disque virtuel VMDK" => Format::Vmdk,
        "Disque virtuel QCOW" => Format::Qcow2,
        "Disque virtuel VDI" => Format::Vdi,
        // ZIP et ses variantes qui ne sont pas des documents (JAR, APK, IPA, APPX, AFF4…).
        _ if zip_like => Format::Zip,
        // Disques et volumes sans format de conteneur propre : l'extension décide (disque brut).
        _ if ident.by_content && ident.ftype.is_some() && ident.category != crate::sig::Category::Disk => return None,
        _ => match ext {
            "zip" | "jar" | "war" | "apk" | "ipa" | "xpi" | "nupkg" | "whl" | "cbz" | "vsix" => Format::Zip,
            "7z" => Format::SevenZip,
            "tar" => Format::Tar,
            "gz" | "tgz" => Format::Gzip,
            "bz2" | "tbz2" | "tbz" => Format::Bzip2,
            "xz" | "txz" => Format::Xz,
            "lzma" | "tlz" => Format::Lzma,
            "zst" => Format::Zstd,
            "lz" => Format::Lzip,
            "lz4" => Format::Lz4,
            "ab" => Format::AndroidBackup,
            "crx" => Format::Zip,
            "deb" | "a" | "ar" => Format::Ar,
            "cpio" => Format::Cpio,
            "rpm" => Format::Rpm,
            "iso" => Format::Iso,
            "dmg" => Format::Dmg,
            "vhd" | "avhd" => Format::Vhd,
            "vhdx" | "avhdx" => Format::Vhdx,
            "vmdk" => Format::Vmdk,
            "qcow2" | "qcow" => Format::Qcow2,
            "vdi" => Format::Vdi,
            // Disques bruts : le contenu tranche à l'extraction ; un fichier qui n'en est pas un reste ouvert dans son lecteur.
            "dd" | "raw" => Format::RawDisk,
            // Premier segment d'un disque brut découpé (`.001`, `.aa`) : la série se réassemble.
            "001" | "aa" => Format::RawDisk,
            _ => return None,
        },
    })
}

/// Vrai pour un type de document bureautique ou de message bâti sur un
/// conteneur : ses enfants (images, parties XML, pièces jointes) s'extraient
/// sur demande explicite ou si l'option correspondante est cochée.
pub fn is_document_container(ident: &Ident) -> bool {
    let Some(t) = ident.ftype else { return false };
    match t.root().name {
        // Documents bâtis sur le ZIP : DOCX, XLSX, PPTX, OpenDocument, EPUB, XPS, iWork…
        "ZIP" => t.category == crate::sig::Category::Document,
        // Fichiers OLE : documents Office 97-2003, mais aussi MSI, listes de
        // raccourcis… Les messages Outlook et Thumbs.db ont leur propre règle.
        "Office 97-2003 (OLE)" => !matches!(t.name, "Message Outlook (MSG)" | "Miniatures Windows (Thumbs.db)"),
        "RTF" | "PDF" => true,
        _ => false,
    }
}

/// Décode du base64 (espaces ignorés) ; vide si le texte n'en est pas.
pub(crate) fn base64(text: &[u8]) -> Vec<u8> {
    sniff::base64_decode(text, 64 << 20).unwrap_or_default()
}

/// Vrai pour une base de données dont les cellules peuvent porter des
/// fichiers : SQLite, cache de miniatures Windows, Thumbs.db (un fichier OLE
/// en « .db »). Elle s'ouvre dans son lecteur, mais la recherche des objets
/// enfants la fouille toujours, comme une archive.
pub fn is_database_container(ident: &Ident, ext: &str) -> bool {
    // Bases SQLite des navigateurs (historique, favicons…) : reconnues comme
    // éléments de navigation web, elles restent des bases à fouiller.
    if crate::browser::store_of(ident).is_some_and(|s| s.is_sqlite()) {
        return true;
    }
    if ident.is_a("SQLite") {
        return true;
    }
    match ident.type_name() {
        "Cache de miniatures Windows" | "Miniatures Windows (Thumbs.db)" => true,
        "Office 97-2003 (OLE)" => ext == "db",
        // Type encore inconnu (pas d'identification par signature) : l'extension suffit à le proposer.
        "" => !ident.by_content && ext == "db",
        _ => false,
    }
}

// ---------------------------------------------------------------- inventaire

/// Méthodes de compression décodées à la lecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// Deflate brut (ZIP, méthode 8).
    Deflate,
    /// gzip, membres successifs compris.
    Gzip,
    Bzip2,
    Xz,
    /// LZMA « alone » (.lzma), avec son en-tête de 13 octets.
    Lzma,
    /// LZMA tel que l'écrit ZIP (méthode 14) : en-tête de 4 octets, puis propriétés.
    ZipLzma {
        size: u64,
    },
    Zstd,
    /// zlib (en-tête de deux octets, Adler-32) : sauvegardes Android.
    Zlib,
    /// Trames LZ4, successives comprises.
    Lz4,
    /// Flux Snappy encadré.
    Snappy,
    /// lzip, membres successifs compris (CRC-32 de chacun vérifié).
    Lzip,
}

/// Octets lus en tête de chaque fichier pour reconnaître son format.
pub const HEAD: usize = 4096;

/// Lecteur d'un enfant que seul l'appelant sait décoder (pièce jointe d'un
/// courriel, entrée d'une archive 7-Zip) : il rend tout le contenu d'un coup,
/// à partir du fichier parent. Le résultat est gardé en mémoire un moment.
pub trait ChildSource: Send + Sync {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>>;

    /// Les `max` premiers octets, sans tout décoder, quand la source sait le
    /// faire : c'est ce que lit la reconnaissance des formats, pour chaque enfant.
    fn read_head(&self, _parent: &Volume, _node: u32, _max: usize) -> Option<io::Result<Vec<u8>>> {
        None
    }

    /// Lecture en flux depuis le début, pour un enfant trop gros pour la
    /// mémoire, quand la source sait le faire (voir `streams`).
    fn open(&self, _parent: &Arc<Volume>, _node: u32) -> Option<io::Result<Box<dyn Read + Send>>> {
        None
    }

    /// Vrai si `open` sait lire en flux.
    fn streams(&self) -> bool {
        false
    }
}

pub enum ChildData {
    /// Rien à lire (dossier, entrée vide).
    None,
    /// Octets du parent, bout à bout : (position, longueur) dans son contenu.
    Slice(Vec<(u64, u64)>),
    /// Flux compressé : `len` octets du parent à partir de `offset`.
    Decode {
        codec: Codec,
        offset: u64,
        len: u64,
    },
    /// Octets déjà en mémoire (cible d'un lien symbolique, petite donnée).
    Inline(Arc<[u8]>),
    Custom(Arc<dyn ChildSource>),
    /// Fichier d'un système de fichiers que le conteneur porte (image ISO, DMG) :
    /// le volume lu à travers le conteneur, et le nœud dans ce volume. Lu en place.
    Inner(Arc<Volume>, u32),
}

/// Un objet enfant trouvé dans un conteneur.
pub struct Child {
    /// Chemin dans le conteneur, élément par élément (« docs », « a.txt »).
    pub path: Vec<String>,
    pub is_dir: bool,
    /// Taille du contenu décodé.
    pub size: u64,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    /// Drapeaux de `catalog` à ajouter (`F_EMBED_RAW`, `F_SYMLINK`…).
    pub flags: u32,
    pub data: ChildData,
    /// Dates à l'heure locale du poste d'origine, sans fuseau (dates MS-DOS d'un ZIP).
    pub local_time: bool,
    /// Somme de contrôle que l'inventaire n'a pas recalculée (voir `CrcPolicy`) : elle peut l'être ensuite, à la demande.
    pub crc_pending: Option<CrcPending>,
}

/// Pourquoi le CRC-32 d'une entrée n'a pas été recalculé pendant l'inventaire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrcSkip {
    /// La vérification automatique est désactivée (réglage).
    Off,
    /// L'entrée dépasse le seuil de taille choisi.
    Size,
    /// Le volume décodé pour vérifier les CRC de l'archive est atteint.
    Budget,
    /// Lecture ou décodage impossible pendant l'inventaire (ou arrêt demandé).
    Unreadable,
}

/// CRC-32 attendu d'une entrée, et pourquoi il n'a pas été recalculé.
#[derive(Clone, Copy, Debug)]
pub struct CrcPending {
    pub crc: u32,
    pub why: CrcSkip,
}

/// Quelles entrées voient leur CRC-32 recalculé pendant l'inventaire d'une archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrcPolicy {
    /// Aucune : toutes restent à vérifier à la demande.
    Off,
    /// Celles d'au plus cette taille (octets décodés), dans la limite d'un volume total par archive.
    Max(u64),
    /// Toutes, sans limite de taille ni de volume.
    All,
}

impl CrcPolicy {
    /// Seuil par défaut : 64 Mio par entrée.
    pub const DEFAULT_MAX: u64 = 64 << 20;
}

impl Child {
    pub fn file(path: Vec<String>, size: u64, data: ChildData) -> Child {
        Child { path, is_dir: false, size, created: None, modified: None, accessed: None, flags: 0, data, local_time: false, crc_pending: None }
    }
    pub fn dir(path: Vec<String>) -> Child {
        Child { path, is_dir: true, size: 0, created: None, modified: None, accessed: None, flags: 0, data: ChildData::None, local_time: false, crc_pending: None }
    }
}

/// Inventaire d'un conteneur.
pub struct Listing {
    pub format: &'static str,
    pub children: Vec<Child>,
    /// Anomalies : structure tronquée, entrées chiffrées, méthodes inconnues…
    pub notes: Vec<String>,
}

/// Découpe un chemin d'archive en éléments affichables : séparateurs `/` et
/// `\`, éléments vides et « . » ignorés, « .. » gardé visible mais inoffensif.
pub fn split_path(raw: &str) -> Vec<String> {
    raw.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".").map(|p| if p == ".." { "(..)".to_string() } else { printable_name(p) }).collect()
}

/// Au-delà, l'inventaire d'un conteneur s'arrête (archives piégées), et une
/// anomalie le dit. Un disque de système (image .vmdk, .dd) tient dessous.
pub const MAX_CHILDREN: usize = 2_000_000;

/// Inventorie un fichier conteneur du volume. Une panique d'un analyseur sur
/// un fichier piégé devient une erreur.
pub fn list(vol: &Arc<Volume>, id: u32, format: Format, crc: CrcPolicy, passwords: &Passwords, cancel: &AtomicBool) -> Result<Listing, String> {
    let src = crate::catalog::NodeSource { volume: vol.clone(), id };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match format {
        Format::Zip => zip::listing(&src, crc, passwords, cancel),
        Format::SevenZip => sevenz::listing(vol, id, passwords),
        Format::Tar => tar::tar_listing(&src),
        Format::Ar => tar::ar_listing(&src),
        Format::Cpio => tar::cpio_listing(&src),
        Format::Rpm => tar::rpm_listing(&src, &vol.node(id).name),
        Format::Cfb => cfb::listing(&src),
        Format::Sqlite => sqlite::listing(vol, id, cancel),
        Format::ThumbCache => thumbcache::listing(&src, cancel),
        Format::Rtf => rtf::listing(&src, cancel),
        Format::Pdf => pdf::listing(&src, cancel),
        Format::Iso | Format::Dmg | Format::Vhd | Format::Vhdx | Format::Vmdk | Format::Qcow2 | Format::Vdi | Format::RawDisk => diskimage::listing(vol, id, format, cancel),
        Format::Lzip | Format::Lz4 | Format::Snappy | Format::Lzfse | Format::MozLz4 | Format::AndroidBackup => packed::listing(vol, id, format, cancel),
        f => stream::listing(vol, id, f, cancel),
    }))
    .unwrap_or_else(|_| Err(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into()))
}

// ------------------------------------------------------------ décodage

/// Lecture séquentielle d'un fichier du volume, pour les décodeurs.
pub(crate) struct NodeRead {
    pub vol: Arc<Volume>,
    pub id: u32,
    pub pos: u64,
    pub end: u64,
}

impl Read for NodeRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let want = buf.len().min((self.end - self.pos).min(usize::MAX as u64) as usize);
        let n = self.vol.read_node(self.id, self.pos, &mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl io::Seek for NodeRead {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        let next = match to {
            io::SeekFrom::Start(p) => Some(p),
            io::SeekFrom::End(d) => self.end.checked_add_signed(d),
            io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = next.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr!("position négative", "negative position")))?;
        Ok(self.pos)
    }
}

/// Octets d'une source quelconque, en lecture séquentielle bornée.
pub(crate) struct SrcRead<'a> {
    pub src: &'a dyn ImageSource,
    pub pos: u64,
    pub end: u64,
}

impl Read for SrcRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let want = buf.len().min((self.end - self.pos).min(usize::MAX as u64) as usize);
        let n = self.src.read_at(self.pos, &mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Mémoire au plus réservée par un décodeur LZMA, en Kio (512 Mio).
const LZMA_MEM_LIMIT_KIB: u32 = 512 << 10;

/// Décodeur en flux pour `codec`, sur des octets compressés.
pub(crate) fn decoder<'a, R: Read + Send + 'a>(codec: Codec, input: R) -> io::Result<Box<dyn Read + Send + 'a>> {
    let input = BufReader::with_capacity(1 << 16, input);
    Ok(match codec {
        Codec::Deflate => Box::new(flate2::read::DeflateDecoder::new(input)),
        Codec::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(input)),
        Codec::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(input)),
        Codec::Xz => Box::new(lzma_rust2::XzReader::new(input, true)),
        // Limite en Kio : un dictionnaire démesuré, déclaré par un fichier piégé, est refusé.
        Codec::Lzma => Box::new(lzma_rust2::LzmaReader::new_mem_limit(input, LZMA_MEM_LIMIT_KIB, None).map_err(bad)?),
        Codec::ZipLzma { size } => {
            let mut input = input;
            // Version de l'outil (2 octets), taille des propriétés (2), puis les propriétés.
            let mut head = [0u8; 4];
            input.read_exact(&mut head)?;
            let props_len = u16::from_le_bytes([head[2], head[3]]) as usize;
            let mut props = vec![0u8; props_len.clamp(5, 64)];
            input.read_exact(&mut props)?;
            let dict = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
            if dict as u64 > (LZMA_MEM_LIMIT_KIB as u64) << 10 {
                return Err(bad(trf!("dictionnaire LZMA de {dict} octets : au-delà de la limite fixée", "LZMA dictionary of {dict} bytes: beyond the set limit")));
            }
            Box::new(lzma_rust2::LzmaReader::new_with_props(input, size, props[0], dict, None).map_err(bad)?)
        }
        Codec::Zstd => Box::new(ruzstd::decoding::StreamingDecoder::new(input).map_err(bad)?),
        Codec::Zlib => Box::new(flate2::bufread::ZlibDecoder::new(input)),
        Codec::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(input)),
        Codec::Snappy => Box::new(snap::read::FrameDecoder::new(input)),
        Codec::Lzip => Box::new(lzma_rust2::LzipReader::new(input)),
    })
}

/// Décode tout un flux, sans dépasser `limit` octets décodés.
pub(crate) fn decode_all(codec: Codec, input: impl Read + Send, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    decoder(codec, input)?.take(limit).read_to_end(&mut out)?;
    Ok(out)
}

/// Taille décodée d'un flux, en le décodant jusqu'au bout (interruptible).
pub(crate) fn decoded_len(codec: Codec, input: impl Read + Send, cancel: &AtomicBool) -> io::Result<u64> {
    let mut dec = decoder(codec, input)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, tr!("interrompu", "interrupted")));
        }
        match dec.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => total += n as u64,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

// ------------------------------------------------------------- lecteur greffé

/// Au plus cette taille, un enfant décodé est gardé entier en mémoire ; au-delà
/// il est relu en flux (séquentiel : rapide ; en arrière : redécodé depuis le début).
const ENTRY_MAX: u64 = 64 << 20;
/// Mémoire totale des enfants décodés gardés.
const CACHE_BUDGET: usize = 384 << 20;
/// Lectures en flux suivies en même temps (empreintes, export, recherche).
const CURSORS: usize = 4;

enum How {
    Slice(Arc<[(u64, u64)]>),
    Decode { codec: Codec, offset: u64, len: u64 },
    Custom(Arc<dyn ChildSource>),
    Inner(Arc<Volume>, u32),
}

struct Entry {
    parent: u32,
    size: u64,
    how: How,
}

struct Cursor {
    idx: usize,
    pos: u64,
    reader: Box<dyn Read + Send>,
}

/// Un enfant greffé : le numéro de sa passe, et son rang dans la passe.
type ChildKey = (u64, usize);

/// Enfants décodés gardés en mémoire, toutes passes confondues : une grosse
/// extraction en fait plusieurs, qui se partagent un seul budget.
#[derive(Default)]
struct Cache {
    /// Le contenu, et son dernier usage.
    items: HashMap<ChildKey, (Arc<Vec<u8>>, u64)>,
    /// Du moins récent au plus récent : (dernier usage, enfant).
    order: BTreeMap<u64, ChildKey>,
    clock: u64,
    bytes: usize,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Mutex::default);

impl Cache {
    fn get(&mut self, key: ChildKey) -> Option<Arc<Vec<u8>>> {
        let (data, used) = self.items.get_mut(&key)?;
        self.order.remove(used);
        self.clock += 1;
        *used = self.clock;
        self.order.insert(self.clock, key);
        Some(data.clone())
    }

    fn put(&mut self, key: ChildKey, data: Arc<Vec<u8>>) {
        self.remove(key);
        self.clock += 1;
        self.bytes += data.len();
        self.items.insert(key, (data, self.clock));
        self.order.insert(self.clock, key);
        while self.bytes > CACHE_BUDGET && self.items.len() > 1 {
            let Some((_, &old)) = self.order.first_key_value() else { break };
            self.remove(old);
        }
    }

    fn remove(&mut self, key: ChildKey) {
        if let Some((data, used)) = self.items.remove(&key) {
            self.bytes -= data.len();
            self.order.remove(&used);
        }
    }
}

/// Lecteur des enfants greffés lors d'une passe. Les autres clés sont celles
/// du volume d'avant (système de fichiers, passes précédentes) : elles lui sont
/// transmises.
struct Embedded {
    round: u64,
    prefix: String,
    /// Le volume d'avant, réduit aux conteneurs dont les enfants se lisent :
    /// garder tout son catalogue, passe après passe, multiplierait la mémoire
    /// occupée par le nombre de passes.
    base: Arc<Volume>,
    /// `parent` : numéro du conteneur dans `base`.
    entries: Vec<Entry>,
    cursors: Mutex<Vec<Cursor>>,
}

impl Drop for Embedded {
    fn drop(&mut self) {
        if let Ok(mut c) = CACHE.lock() {
            let mine: Vec<ChildKey> = c.items.keys().filter(|k| k.0 == self.round).copied().collect();
            for k in mine {
                c.remove(k);
            }
        }
    }
}

static NEXT_ROUND: AtomicU64 = AtomicU64::new(1);

/// Début des clés des enfants greffés (suivi du numéro de passe et du rang).
const EMBED_KEY: &str = "\u{1F}c";

impl Embedded {
    fn whole(&self, idx: usize) -> io::Result<Arc<Vec<u8>>> {
        if let Some(data) = CACHE.lock().ok().and_then(|mut c| c.get((self.round, idx))) {
            return Ok(data);
        }
        let e = &self.entries[idx];
        let data = match &e.how {
            How::Custom(s) => s.read_all(&self.base, e.parent)?,
            How::Inner(v, n) => {
                let mut out = vec![0u8; e.size.min(ENTRY_MAX) as usize];
                let got = crate::source::read_full(&crate::catalog::NodeSource { volume: v.clone(), id: *n }, 0, &mut out)?;
                out.truncate(got);
                out
            }
            How::Decode { codec, offset, len } => {
                let input = NodeRead { vol: self.base.clone(), id: e.parent, pos: *offset, end: offset + len };
                decode_all(*codec, input, e.size)?
            }
            How::Slice(segs) => {
                let mut out = Vec::with_capacity(e.size.min(ENTRY_MAX) as usize);
                for &(o, l) in segs.iter() {
                    let start = out.len();
                    out.resize(start + l as usize, 0);
                    let n = crate::source::read_full(&crate::catalog::NodeSource { volume: self.base.clone(), id: e.parent }, o, &mut out[start..])?;
                    out.truncate(start + n);
                }
                out
            }
        };
        let data = Arc::new(data);
        if let Ok(mut c) = CACHE.lock() {
            c.put((self.round, idx), data.clone());
        }
        Ok(data)
    }

    /// Lecteur en flux d'un grand enfant, depuis son début ; `None` si la
    /// source ne sait pas lire en flux.
    fn open_stream(&self, idx: usize) -> Option<io::Result<Box<dyn Read + Send>>> {
        let e = &self.entries[idx];
        match &e.how {
            How::Decode { codec, offset, len } => {
                let input = NodeRead { vol: self.base.clone(), id: e.parent, pos: *offset, end: offset + len };
                Some(decoder(*codec, input))
            }
            How::Custom(s) => s.open(&self.base, e.parent),
            How::Slice(_) | How::Inner(..) => None,
        }
    }

    /// Enfant pris dans des octets du parent, bout à bout : lu en place, sans
    /// copie ni mémoire, quelle que soit sa taille.
    fn sliced(&self, idx: usize, segs: &[(u64, u64)], offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let parent = self.entries[idx].parent;
        let (mut pos, mut done) = (0u64, 0usize);
        for &(o, l) in segs {
            if done == buf.len() {
                break;
            }
            let at = offset + done as u64;
            if at < pos + l {
                let rel = at - pos;
                let want = ((l - rel) as usize).min(buf.len() - done);
                let got = crate::source::read_full(&crate::catalog::NodeSource { volume: self.base.clone(), id: parent }, o + rel, &mut buf[done..done + want])?;
                done += got;
                if got < want {
                    break; // parent plus court que prévu
                }
            }
            pos += l;
        }
        Ok(done)
    }

    /// Lecture en flux d'un grand enfant compressé.
    /// Le curseur est sorti de la réserve le temps de la lecture : le verrou
    /// n'est pas tenu pendant la décompression, et d'autres fils (l'aperçu,
    /// la vue hexadécimale) lisent d'autres enfants sans attendre.
    fn streamed(&self, idx: usize, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let taken = {
            let mut cursors = self.cursors.lock().unwrap_or_else(|p| p.into_inner());
            cursors.iter().position(|c| c.idx == idx && c.pos <= offset).map(|p| cursors.remove(p))
        };
        let mut cur = match taken {
            Some(c) => c,
            None => match self.open_stream(idx) {
                Some(reader) => Cursor { idx, pos: 0, reader: reader? },
                None => return Ok(0),
            },
        };
        // Avance jusqu'à la position voulue, en jetant ce qui précède.
        let mut skip = vec![0u8; 1 << 16];
        while cur.pos < offset {
            let want = ((offset - cur.pos) as usize).min(skip.len());
            let n = cur.reader.read(&mut skip[..want])?;
            if n == 0 {
                return Ok(0);
            }
            cur.pos += n as u64;
        }
        let mut done = 0;
        while done < buf.len() {
            let n = cur.reader.read(&mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        cur.pos += done as u64;
        let mut cursors = self.cursors.lock().unwrap_or_else(|p| p.into_inner());
        cursors.push(cur);
        if cursors.len() > CURSORS {
            cursors.remove(0);
        }
        Ok(done)
    }
}

impl ExternalData for Embedded {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Some(idx) = key.strip_prefix(self.prefix.as_str()).and_then(|i| i.parse::<usize>().ok()) else {
            return match &self.base.external {
                Some(ext) => ext.read_at(key, offset, buf),
                None => Ok(0),
            };
        };
        let Some(e) = self.entries.get(idx) else { return Ok(0) };
        if offset >= e.size {
            return Ok(0);
        }
        let want = buf.len().min((e.size - offset).min(usize::MAX as u64) as usize);
        let buf = &mut buf[..want];
        // Un décodeur qui panique sur des données piégées ne doit faire tomber
        // ni le traitement en cours, ni l'affichage : la lecture échoue, c'est tout.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.read_entry(idx, offset, buf)))
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::InvalidData, tr!("décodage interrompu : données incohérentes", "decoding interrupted: inconsistent data"))))
    }

    /// Lacunes d'un objet enfant : celles du parent là où l'objet est pris
    /// tel quel ; pour un objet décodé (décompressé, extrait par un format
    /// propre), tout l'objet si les données du parent dont il est tiré ont
    /// une lacune, car on ne sait pas ce qu'elle emporte.
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64 {
        let Some(idx) = key.strip_prefix(self.prefix.as_str()).and_then(|i| i.parse::<usize>().ok()) else {
            return self.base.external.as_ref().map_or(len, |ext| ext.missing(key, offset, len));
        };
        let Some(e) = self.entries.get(idx) else { return len };
        let end = offset.saturating_add(len).min(e.size);
        if offset >= end {
            return 0;
        }
        let parent_missing = |o: u64, l: u64| self.base.missing_range(e.parent, o, l);
        let n = end - offset;
        match &e.how {
            How::Slice(segs) => {
                let (mut pos, mut total) = (0u64, 0u64);
                for &(o, l) in segs.iter() {
                    let (a, b) = (offset.max(pos), end.min(pos + l));
                    if a < b {
                        total += parent_missing(o + (a - pos), b - a);
                    }
                    pos += l;
                }
                // Segments plus courts que l'objet : sa fin n'est nulle part.
                total + end.saturating_sub(pos.max(offset))
            }
            How::Inner(v, id) => v.missing_range(*id, offset, n),
            How::Decode { offset: o, len: l, .. } => {
                if parent_missing(*o, *l) > 0 {
                    n
                } else {
                    0
                }
            }
            How::Custom(_) => {
                let p = self.base.node(e.parent);
                if parent_missing(0, p.size) > 0 {
                    n
                } else {
                    0
                }
            }
        }
    }
}

impl Embedded {
    fn read_entry(&self, idx: usize, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let e = &self.entries[idx];
        match &e.how {
            // Enfant pris dans le parent : lu en place, sans copie. Seul le petit
            // enfant d'un parent lui-même décodé est gardé entier en mémoire :
            // relu dans le désordre (vignettes, tri), il ne fait pas redécoder ce
            // parent depuis son début. Lire en place un fichier ordinaire (une
            // base et ses milliers d'images) ne coûte rien.
            How::Slice(segs) if e.size > ENTRY_MAX || !self.decoded(e.parent) => return self.sliced(idx, segs, offset, buf),
            // Fichier d'un volume que l'image porte : lu en place par ce volume, quelle que soit sa taille.
            How::Inner(v, n) => return v.read_node(*n, offset, buf),
            // Début d'une entrée 7-Zip ou d'une pièce jointe : la source le
            // donne sans tout décoder, s'il n'est pas déjà en mémoire.
            How::Custom(s) if offset as usize + buf.len() <= HEAD && !self.cached(idx) => {
                if let Some(head) = s.read_head(&self.base, e.parent, HEAD) {
                    let head = head?;
                    let Some(rest) = head.get(offset as usize..) else { return Ok(0) };
                    let n = rest.len().min(buf.len());
                    buf[..n].copy_from_slice(&rest[..n]);
                    return Ok(n);
                }
            }
            _ => {}
        }
        // Gros enfant : lu en flux plutôt que copié en entier en mémoire.
        let streams = match &e.how {
            How::Decode { .. } => true,
            How::Custom(s) => s.streams(),
            How::Slice(_) | How::Inner(..) => false,
        };
        if e.size > ENTRY_MAX && streams {
            return self.streamed(idx, offset, buf);
        }
        let data = self.whole(idx)?;
        let Some(rest) = data.get(offset as usize..) else { return Ok(0) };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    /// Vrai si le parent est lui-même un enfant greffé, peut-être décodé à la lecture.
    fn decoded(&self, parent: u32) -> bool {
        matches!(&self.base.node(parent).data, DataLoc::External(k) if k.starts_with(EMBED_KEY))
    }

    fn cached(&self, idx: usize) -> bool {
        CACHE.lock().is_ok_and(|c| c.items.contains_key(&(self.round, idx)))
    }
}

/// Extents du volume qui portent les octets [`offset`, `offset + len`) d'un fichier fait de `runs`.
fn sub_runs(runs: &[Run], mut offset: u64, mut len: u64, out: &mut Vec<Run>) {
    for r in runs {
        if len == 0 {
            break;
        }
        if offset >= r.len {
            offset -= r.len;
            continue;
        }
        let take = (r.len - offset).min(len);
        // Un emplacement perdu le reste dans l'objet enfant : ses octets manquent aussi.
        let piece = if r.is_lost() { Run::lost(take) } else { Run { offset: if r.sparse { 0 } else { r.offset + offset }, len: take, sparse: r.sparse } };
        match out.last_mut() {
            Some(last) if !last.sparse && !piece.sparse && last.offset + last.len == piece.offset => last.len += take,
            Some(last) if last.sparse && piece.sparse && last.is_lost() == piece.is_lost() => last.len += take,
            _ => out.push(piece),
        }
        len -= take;
        offset = 0;
    }
}

/// Les nœuds que donnent des inventaires, prêts à être ajoutés au volume.
struct Greffe {
    nodes: Vec<Node>,
    /// Par inventaire, dans l'ordre : numéros des nœuds ajoutés, `début..fin`.
    bornes: Vec<(u32, u32)>,
    pending: Vec<(u32, u64, CrcPending)>,
    /// Lecteur de ces enfants ; `None` : aucun n'en a besoin.
    external: Option<Arc<dyn ExternalData>>,
}

/// Prépare la greffe des inventaires : chaque enfant devient un nœud virtuel
/// sous son conteneur. Le volume n'est pas touché.
fn prepare(base: &Volume, listings: Vec<(u32, Listing)>) -> Greffe {
    let first = base.catalog.nodes.len() as u32;
    let mut nodes: Vec<Node> = Vec::new();
    let mut bornes = Vec::with_capacity(listings.len());
    let round = NEXT_ROUND.fetch_add(1, Ordering::Relaxed);
    let prefix = format!("{EMBED_KEY}{round}:");
    let mut entries: Vec<Entry> = Vec::new();
    let mut pending: Vec<(u32, u64, CrcPending)> = Vec::new();
    fn add(nodes: &mut Vec<Node>, first: u32, n: Node) -> u32 {
        nodes.push(n);
        first + nodes.len() as u32 - 1
    }
    for (parent, listing) in listings {
        let debut = first + nodes.len() as u32;
        let parent_len = base.data_len(parent);
        let parent_data = base.node(parent).data.clone();
        let mut dirs: HashMap<(u32, String), u32> = HashMap::new();
        for (rank, child) in listing.children.into_iter().enumerate() {
            if child.path.is_empty() {
                continue;
            }
            // Dossiers intermédiaires : créés à la première mention.
            let mut at = parent;
            let last = child.path.len() - 1;
            for (i, part) in child.path.iter().enumerate() {
                if i == last && !child.is_dir {
                    break;
                }
                at = match dirs.get(&(at, part.clone())) {
                    Some(&d) => d,
                    None => {
                        let mut n = Node::dir(at, part.clone(), Status::Virtual);
                        n.flags = F_EMBEDDED;
                        let d = add(&mut nodes, first, n);
                        dirs.insert((at, part.clone()), d);
                        d
                    }
                };
            }
            if child.is_dir {
                // Entrée « dossier » explicite : ses dates.
                // Un dossier créé par cette greffe : le chemin a au moins un élément.
                let n = &mut nodes[(at - first) as usize];
                n.created = child.created.or(n.created);
                n.modified = child.modified.or(n.modified);
                n.accessed = child.accessed.or(n.accessed);
                n.flags |= child.flags;
                continue;
            }
            let mut size = child.size;
            let data = match child.data {
                ChildData::None => DataLoc::None,
                ChildData::Inline(b) => {
                    size = size.min(b.len() as u64);
                    DataLoc::Inline(b)
                }
                ChildData::Slice(segs) => {
                    // Bornée au contenu réel du parent : jamais rien au-delà.
                    let segs: Vec<(u64, u64)> =
                        segs.into_iter().filter(|s| s.0 < parent_len).map(|(o, l)| (o, l.min(parent_len - o))).filter(|s| s.1 > 0).collect();
                    size = size.min(segs.iter().map(|s| s.1).sum());
                    match &parent_data {
                        DataLoc::Runs(runs) => {
                            let mut out = Vec::new();
                            for &(o, l) in &segs {
                                sub_runs(runs, o, l, &mut out);
                            }
                            DataLoc::Runs(Arc::from(out))
                        }
                        DataLoc::Inline(b) => {
                            let mut v = Vec::with_capacity(size as usize);
                            for &(o, l) in &segs {
                                v.extend_from_slice(b.get(o as usize..(o + l) as usize).unwrap_or(&[]));
                            }
                            DataLoc::Inline(Arc::from(v))
                        }
                        _ => {
                            entries.push(Entry { parent, size, how: How::Slice(Arc::from(segs)) });
                            DataLoc::External(Arc::from(format!("{prefix}{}", entries.len() - 1)))
                        }
                    }
                }
                ChildData::Decode { codec, offset, len } => {
                    let len = len.min(parent_len.saturating_sub(offset));
                    entries.push(Entry { parent, size, how: How::Decode { codec, offset, len } });
                    DataLoc::External(Arc::from(format!("{prefix}{}", entries.len() - 1)))
                }
                ChildData::Custom(s) => {
                    entries.push(Entry { parent, size, how: How::Custom(s) });
                    DataLoc::External(Arc::from(format!("{prefix}{}", entries.len() - 1)))
                }
                ChildData::Inner(inner, node) => {
                    size = size.min(inner.data_len(node));
                    entries.push(Entry { parent, size, how: How::Inner(inner, node) });
                    DataLoc::External(Arc::from(format!("{prefix}{}", entries.len() - 1)))
                }
            };
            let mut node = Node::dir(at, child.path[last].clone(), Status::Virtual);
            node.is_dir = false;
            node.size = size;
            node.flags = F_EMBEDDED | child.flags;
            (node.created, node.modified, node.accessed) = (child.created, child.modified, child.accessed);
            if child.local_time {
                node.basis = crate::catalog::TimeBasis::Local;
            }
            // Rang de l'entrée dans le conteneur, à partir de 1.
            node.fs_ref = rank as u64 + 1;
            node.data = data;
            let id = add(&mut nodes, first, node);
            if let Some(p) = child.crc_pending {
                pending.push((id, size, p));
            }
        }
        bornes.push((debut, first + nodes.len() as u32));
    }
    // Aucun lecteur propre à cette passe : celui d'avant suffit.
    let external: Option<Arc<dyn ExternalData>> = (!entries.is_empty()).then(|| {
        let mut parents: Vec<u32> = entries.iter().map(|e| e.parent).collect();
        parents.sort_unstable();
        parents.dedup();
        for e in &mut entries {
            // Toujours trouvé : la liste vient d'eux. Rang + 1, le numéro dans le volume réduit.
            e.parent = parents.partition_point(|&p| p < e.parent) as u32 + 1;
        }
        Arc::new(Embedded { round, prefix, base: base.reduced(&parents), entries, cursors: Mutex::default() }) as Arc<dyn ExternalData>
    });
    Greffe { nodes, bornes, pending, external }
}

/// Le volume, augmenté des nœuds préparés. Les numéros des nœuds existants ne
/// changent pas. Un volume que personne d'autre ne tient (celui d'une greffe
/// précédente) est repris sans être recopié.
fn graft(base: Arc<Volume>, added: Vec<Node>, external: Option<Arc<dyn ExternalData>>) -> Volume {
    let external = external.or_else(|| base.external.clone());
    let (mut nodes, shell) = match Arc::try_unwrap(base) {
        Ok(mut v) => (std::mem::take(&mut v.catalog.nodes), v),
        Err(b) => (b.catalog.nodes.clone(), b.derive(Catalog::default(), None)),
    };
    nodes.extend(added);
    let mut catalog = Catalog { nodes, children: Vec::new() };
    catalog.finish();
    Volume { catalog, external, ..shell }
}

// --------------------------------------------------------------- extraction

/// Ce que l'appelant sait inventorier en plus des formats du moteur (courriels…),
/// d'après l'en-tête du fichier ; il s'interrompt quand le drapeau passe à vrai.
/// Rend `None` quand le fichier ne le concerne pas.
pub type Extra<'a> = &'a (dyn Fn(&Arc<Volume>, u32, &[u8], &AtomicBool) -> Option<Result<Listing, String>> + Sync);

/// Prévenu de chaque fichier examiné, avant son examen : (volume, nœud).
pub type Current<'a> = &'a (dyn Fn(&Volume, u32) + Sync);

/// Mots de passe que l'examinateur a donnés pour les archives chiffrées
/// (7-Zip, ZIP), numérotés dans l'ordre où il les a donnés. Partagés :
/// les entrées d'une archive déjà inventoriée se lisent dès qu'un mot de passe
/// qui convient est ajouté. Gardés en mémoire seulement, jamais montrés par
/// `Debug`.
#[derive(Clone, Default)]
pub struct Passwords(Arc<RwLock<PasswordList>>);

#[derive(Default)]
struct PasswordList {
    /// Numéro du prochain : jamais réattribué, même après un retrait.
    next: u32,
    items: Vec<(u32, Arc<str>)>,
}

impl std::fmt::Debug for Passwords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        trm!(write!(f, "Passwords({} mot(s) de passe)", "Passwords({} password(s))", self.len()))
    }
}

impl Passwords {
    /// Ajoute un mot de passe ; rend son numéro (à partir de 1), ou `None`
    /// s'il est vide ou déjà connu.
    pub fn add(&self, password: &str) -> Option<u32> {
        let mut l = self.0.write().unwrap_or_else(|p| p.into_inner());
        if password.is_empty() || l.items.iter().any(|(_, p)| &**p == password) {
            return None;
        }
        l.next += 1;
        let n = l.next;
        l.items.push((n, Arc::from(password)));
        Some(n)
    }

    /// Retire le mot de passe numéro `n`.
    pub fn remove(&self, n: u32) -> bool {
        let mut l = self.0.write().unwrap_or_else(|p| p.into_inner());
        let before = l.items.len();
        l.items.retain(|(k, _)| *k != n);
        l.items.len() != before
    }

    /// Les mots de passe, dans l'ordre où ils ont été donnés : (numéro, mot de passe).
    pub fn list(&self) -> Vec<(u32, Arc<str>)> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).items.clone()
    }

    pub fn len(&self) -> usize {
        self.0.read().unwrap_or_else(|p| p.into_inner()).items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Début du message d'une archive dont la liste des fichiers est chiffrée et
/// qu'aucun mot de passe connu n'ouvre : elle n'a pas d'objets enfants.
pub fn locked() -> &'static str {
    tr!("archive chiffrée (AES-256), liste des fichiers comprise", "encrypted archive (AES-256), file list included")
}

/// Début de la note d'une archive inventoriée dont le contenu est chiffré et
/// qu'aucun mot de passe connu n'ouvre : noms, tailles et dates seulement.
/// Le procédé suit, entre parenthèses (« (AES-256) », « (ZipCrypto : 3 entrée(s)) »).
pub fn sealed() -> &'static str {
    tr!("contenu chiffré qu'aucun mot de passe connu n'ouvre", "encrypted content that no known password opens")
}

#[derive(Clone)]
pub struct Options {
    /// Extraire aussi les conteneurs trouvés parmi les enfants, à toute profondeur.
    pub recursive: bool,
    /// Profondeur maximale d'imbrication.
    pub max_depth: usize,
    /// Ouvrir aussi les documents (bureautique, RTF, PDF) : images, pièces
    /// jointes, objets incorporés, parties internes. Vrai par défaut.
    pub documents: bool,
    /// Objets enfants qu'un même fichier de départ peut donner, à toute
    /// profondeur, avant d'être tenu pour une archive piégée (« bombe ») : les
    /// conteneurs qu'il contient encore ne sont alors plus ouverts, et les
    /// autres fichiers continuent d'être extraits. Un gros fichier a droit à
    /// davantage : un objet pour `BYTES_PER_CHILD` octets. Il n'y a pas de
    /// limite au nombre total d'objets enfants d'une extraction.
    pub max_per_target: usize,
    /// Objets inventoriés mis en attente avant d'être rangés dans
    /// l'arborescence : au moins autant, et au moins un quart du catalogue
    /// (chaque rangement le parcourt en entier). Ne change pas le résultat.
    pub batch: usize,
    /// Entrées d'archive dont le CRC-32 est recalculé pendant l'inventaire.
    pub crc: CrcPolicy,
    /// Mots de passe essayés sur les archives chiffrées.
    pub passwords: Passwords,
}

impl Default for Options {
    fn default() -> Options {
        Options { recursive: true, max_depth: 8, documents: true, max_per_target: 2_000_000, batch: 500_000, crc: CrcPolicy::Max(CrcPolicy::DEFAULT_MAX), passwords: Passwords::default() }
    }
}

#[derive(Default, Clone)]
pub struct Report {
    /// Conteneurs extraits.
    pub containers: usize,
    /// Objets enfants ajoutés (fichiers et dossiers).
    pub children: usize,
    /// Par format : nombre de conteneurs.
    pub formats: Vec<(&'static str, usize)>,
    /// Conteneurs illisibles ou anomalies, avec leur chemin.
    pub problems: Vec<String>,
    pub interrupted: bool,
    /// Extraction arrêtée avant la fin parce que la mémoire du poste était
    /// presque pleine : (occupée par OExplore, mémoire vive du poste).
    pub memory_full: Option<(u64, u64)>,
    /// Entrées dont le CRC-32 n'a pas été recalculé : à vérifier à la demande.
    pub unverified: Vec<Unverified>,
    /// Chaque conteneur extrait : où il est, son format et le nombre d'objets enfants.
    pub extracted: Vec<Extracted>,
    /// Archives dont la liste des fichiers est chiffrée, qu'aucun mot de passe
    /// connu n'ouvre : (volume, nœud). À rouvrir avec un mot de passe.
    pub locked: Vec<(usize, u32)>,
    /// Archives inventoriées dont le contenu est chiffré, qu'aucun mot de passe
    /// connu n'ouvre : (volume, nœud). Leurs entrées se lisent dès qu'un mot de
    /// passe qui convient est ajouté.
    pub sealed: Vec<(usize, u32)>,
}

/// Un conteneur extrait.
#[derive(Clone, Debug)]
pub struct Extracted {
    pub vol: usize,
    pub node: u32,
    pub format: &'static str,
    pub children: usize,
}

/// Une entrée d'archive rangée dans l'arborescence, dont le CRC-32 reste à vérifier.
#[derive(Clone, Debug)]
pub struct Unverified {
    /// Volume et nœud de l'objet enfant.
    pub vol: usize,
    pub node: u32,
    pub size: u64,
    pub pending: CrcPending,
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = trf!("{} conteneur(s) extrait(s), {} objet(s) enfant(s) ajouté(s)", "{} container(s) extracted, {} child object(s) added", self.containers, self.children);
        if !self.formats.is_empty() {
            let f: Vec<String> = self.formats.iter().map(|(n, c)| trf!("{n} : {c}", "{n}: {c}")).collect();
            s.push_str(&format!(" ({})", f.join(", ")));
        }
        if !self.problems.is_empty() {
            s.push_str(&trf!(" ; {} anomalie(s)", "; {} anomaly(ies)", self.problems.len()));
        }
        if self.memory_full.is_some() {
            s.push_str(tr!(" ; arrêtée avant la fin, mémoire du poste presque pleine", "; stopped before the end, this computer's memory almost full"));
        }
        if self.interrupted {
            s.push_str(tr!(" ; interrompue", "; interrupted"));
        }
        s
    }
}

pub struct Expanded {
    /// Nouvelle preuve ; `None` si rien n'a été ajouté.
    pub ev: Option<Evidence>,
    /// Nœuds ajoutés, fichiers seulement : (volume, nœud).
    pub fresh: Vec<(usize, u32)>,
    pub report: Report,
}

/// Lit l'en-tête d'un fichier et décide s'il faut l'ouvrir.
fn wanted(vol: &Volume, id: u32, opts: &Options) -> Option<(Option<Format>, Vec<u8>)> {
    let node = vol.node(id);
    if node.is_dir || vol.data_len(id) == 0 || !vol.catalog.children(id).is_empty() {
        return None;
    }
    let head = vol.read_head(id, HEAD).ok()?;
    let ext = node.ext();
    // L'identification complète, celle du traitement « Identifier les types » :
    // répertoire d'un ZIP ou d'un fichier OLE lu au besoin (un DOCX dont `word/`
    // est loin reste un document), signatures lointaines (ISO, VHD fixe, DMG).
    let ident = crate::sig::identify_start_in(vol, id, &head);
    let format = detect_node(vol, id, &head, &ext).or_else(|| disk_format(vol, id, &ident));
    // Thumbs.db est un fichier OLE, mais une base de miniatures, pas un document.
    let document = is_document_container(&ident) && !is_database_container(&ident, &ext);
    match format {
        // Un document bureautique ne s'ouvre que si l'option le demande.
        Some(_) if document && !opts.documents => None,
        Some(f) => Some((Some(f), head)),
        // Formats de l'appelant (courriels) : il dira lui-même s'il les prend.
        None => Some((None, head)),
    }
}

/// Examine un fichier et, s'il est un conteneur, l'inventorie. Une panique,
/// où qu'elle survienne (lecture de l'en-tête, analyseur, décodeur), devient
/// une erreur : un fichier piégé n'interrompt jamais l'extraction.
fn examine(vol: &Arc<Volume>, id: u32, opts: &Options, extra: Extra, cancel: &AtomicBool) -> Option<Result<Listing, String>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (format, head) = wanted(vol, id, opts)?;
        match format {
            Some(f) => Some(list(vol, id, f, opts.crc, &opts.passwords, cancel)),
            None => extra(vol, id, &head, cancel),
        }
    }))
    .unwrap_or_else(|_| Some(Err(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into())))
}

/// Octets du fichier de départ pour un objet enfant : au-dessous de ce rapport
/// (et passé `Options::max_per_target`), il donne plus d'objets que sa taille
/// n'en explique. Une entrée d'archive coûte au moins une centaine d'octets.
const BYTES_PER_CHILD: u64 = 64;

/// Un fichier à examiner : volume, nœud, et rang du fichier de départ dont il est tiré.
type Cible = (usize, u32, usize);

/// Extraction en cours : la preuve augmentée au fur et à mesure.
struct Extraction {
    volumes: Vec<Arc<Volume>>,
    changed: bool,
    report: Report,
    fresh: Vec<(usize, u32)>,
    /// Par volume : inventaires pas encore rangés, avec leur fichier de départ.
    waiting: BTreeMap<usize, Vec<(u32, usize, Listing)>>,
    /// Objets de `waiting`.
    count: usize,
}

impl Extraction {
    /// Range les inventaires en attente dans l'arborescence ; les fichiers
    /// ajoutés sont à examiner à leur tour (`next`).
    fn settle(&mut self, next: &mut Vec<Cible>, progress: Progress) {
        self.count = 0;
        for (v, list) in std::mem::take(&mut self.waiting) {
            progress(tr!("Rangement des objets enfants dans l'arborescence", "Placing child objects in the tree"), 0, 0);
            let mut origins = Vec::with_capacity(list.len());
            let mut listings = Vec::with_capacity(list.len());
            for (id, origin, l) in list {
                origins.push((id, origin));
                listings.push((id, l));
            }
            let base = self.volumes[v].clone();
            // Les nœuds sont numérotés sur 32 bits : chaque objet en crée un, et au plus un dossier par élément de son chemin.
            let most: usize = listings.iter().flat_map(|(_, l)| &l.children).map(|c| c.path.len()).sum();
            let fits = base.catalog.nodes.len().saturating_add(most) < u32::MAX as usize;
            let ready = fits.then(|| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepare(&base, listings))).ok()).flatten();
            let Some(g) = ready else {
                // Ne devrait jamais arriver ; le volume reste tel qu'il était.
                for (id, _) in origins {
                    self.report.problems.push(trf!("{}{} : rangement des objets enfants impossible", "{}{}: cannot place the child objects", base.place(), base.catalog.path(id)));
                }
                continue;
            };
            self.report.unverified.extend(g.pending.into_iter().map(|(node, size, pending)| Unverified { vol: v, node, size, pending }));
            let first = base.catalog.nodes.len() as u32;
            for (&(_, origin), &(a, b)) in origins.iter().zip(&g.bornes) {
                for id in (a..b).filter(|&id| !g.nodes[(id - first) as usize].is_dir) {
                    self.fresh.push((v, id));
                    next.push((v, id, origin));
                }
            }
            // La référence de la liste est rendue : le volume d'une greffe
            // précédente, que rien d'autre ne tient, est repris sans copie.
            let slot = std::mem::replace(&mut self.volumes[v], Arc::new(base.derive(Catalog::default(), None)));
            drop(base);
            self.volumes[v] = Arc::new(graft(slot, g.nodes, g.external));
            self.changed = true;
        }
    }
}

/// Extrait les objets enfants des fichiers `targets` (et, si demandé, des
/// conteneurs qu'ils contiennent). La preuve n'est pas modifiée : le résultat
/// est une nouvelle `Evidence` où chaque conteneur porte ses enfants. Un
/// conteneur déjà extrait ne l'est pas deux fois. `current` est prévenu de
/// chaque fichier avant son examen, `progress` de l'avancement.
///
/// Le nombre d'objets extraits n'est pas limité : seuls le sont ceux d'une
/// archive piégée (`Options::max_per_target`), et l'extraction s'arrête, en
/// gardant ce qu'elle a fait, quand la mémoire du poste est presque pleine.
///
/// Les fichiers sont examinés sur plusieurs fils, si le réglage le permet ;
/// leurs résultats sont rangés dans l'ordre, un par un (voir `avance`) : les
/// objets portent les mêmes numéros que sur un seul fil.
pub fn expand(ev: &Evidence, targets: &[(usize, u32)], opts: &Options, extra: Extra, cancel: &AtomicBool, progress: Progress, current: Current) -> Expanded {
    let mut x = Extraction { volumes: ev.volumes.clone(), changed: false, report: Report::default(), fresh: Vec::new(), waiting: BTreeMap::new(), count: 0 };
    let mut todo: Vec<Cible> = targets.iter().enumerate().map(|(i, &(v, id))| (v, id, i)).collect();
    // Objets enfants déjà tirés de chaque fichier de départ, à toute profondeur.
    let mut drawn: Vec<usize> = vec![0; targets.len()];
    let trapped = |n: usize, origin: usize| n > opts.max_per_target && n as u64 > ev.volumes[targets[origin].0].data_len(targets[origin].1) / BYTES_PER_CHILD;
    let mut traps: BTreeSet<usize> = BTreeSet::new();
    let mut formats: HashMap<&'static str, usize> = HashMap::new();
    for depth in 0..opts.max_depth.max(1) {
        if todo.is_empty() || cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut next: Vec<Cible> = Vec::new();
        let total = todo.len() as u64;
        let label = if depth == 0 { tr!("Extraction des objets enfants", "Child object extraction").to_string() } else { trf!("Extraction des objets enfants, niveau {}", "Child object extraction, level {}", depth + 1) };
        // Ce que les examens lisent : les volumes tels qu'ils sont rangés à cet instant.
        let volumes = RwLock::new(x.volumes.clone());
        let examiner = |i: usize| {
            let (v, id, _) = todo[i];
            let vol = volumes.read().unwrap_or_else(|e| e.into_inner())[v].clone();
            current(&vol, id);
            examine(&vol, id, opts, extra, cancel)
        };
        avance::avec(crate::limits::threads(), todo.len(), &examiner, |examens| {
            for (i, &(v, id, origin)) in todo.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    x.report.interrupted = true;
                    break;
                }
                if trapped(drawn[origin], origin) {
                    traps.insert(origin);
                    continue;
                }
                progress(&label, i as u64, total);
                let result = examens.prendre(i);
                let vol = &x.volumes[v];
                // Désigné deux fois, et rangé entre-temps : ses objets y sont déjà.
                if !vol.catalog.children(id).is_empty() {
                    continue;
                }
                let place = || format!("{}{}", vol.place(), vol.catalog.path(id));
                match result {
                    None => {}
                    // Arrêt demandé pendant l'inventaire : ce n'est pas une anomalie du fichier.
                    Some(Err(_)) if cancel.load(Ordering::Relaxed) => {
                        x.report.interrupted = true;
                        break;
                    }
                    Some(Err(e)) => {
                        if e.starts_with(locked()) {
                            x.report.locked.push((v, id));
                        }
                        x.report.problems.push(trf!("{} : {e}", "{}: {e}", place()));
                    }
                    Some(Ok(mut l)) => {
                        for n in l.notes.drain(..) {
                            if n.starts_with(sealed()) {
                                x.report.sealed.push((v, id));
                            }
                            x.report.problems.push(trf!("{} : {n}", "{}: {n}", place()));
                        }
                        if l.children.is_empty() {
                            continue;
                        }
                        let n = l.children.len();
                        drawn[origin] += n;
                        x.report.containers += 1;
                        x.report.children += n;
                        x.report.extracted.push(Extracted { vol: v, node: id, format: l.format, children: n });
                        *formats.entry(l.format).or_default() += 1;
                        x.count += n;
                        x.waiting.entry(v).or_default().push((id, origin, l));
                        if x.count >= opts.batch.max(x.volumes.iter().map(|v| v.catalog.nodes.len()).sum::<usize>() / 4) {
                            // Le rangement reprend les volumes sans les copier si rien d'autre ne les tient.
                            let _repos = examens.repos();
                            let mut volumes = volumes.write().unwrap_or_else(|e| e.into_inner());
                            volumes.clear();
                            x.settle(&mut next, progress);
                            volumes.clone_from(&x.volumes);
                        }
                        if let Some(full) = crate::limits::almost_full() {
                            x.report.memory_full = Some(full);
                            break;
                        }
                    }
                }
            }
        });
        drop(volumes);
        progress(&label, total, total);
        x.settle(&mut next, progress);
        if x.report.memory_full.is_some() || x.report.interrupted || !opts.recursive {
            break;
        }
        todo = next;
    }
    for origin in traps {
        let (v, id) = targets[origin];
        let vol = &ev.volumes[v];
        x.report.problems.push(trf!(
            "{}{} : {} objets enfants tirés de ce seul fichier ({}), bien plus que sa taille ne l'explique : archive piégée ? Les conteneurs qu'il contient encore n'ont pas été ouverts ; pour les ouvrir, lancez l'extraction sur eux.", "{}{}: {} child objects drawn from this single file ({}), far more than its size explains: booby-trapped archive? The containers it still holds were not opened; to open them, run the extraction on them.",
            vol.place(),
            vol.catalog.path(id),
            drawn[origin],
            crate::catalog::fmt_size(vol.data_len(id))
        ));
    }
    let Extraction { volumes, changed, mut report, fresh, .. } = x;
    report.formats = formats.into_iter().collect();
    report.formats.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let ev = changed.then(|| ev.with_volumes(volumes));
    Expanded { ev, fresh, report }
}

/// Recalcule le CRC-32 du contenu décodé d'un objet enfant et le compare à celui
/// que l'archive annonce. `None` : lecture impossible, ou arrêt demandé.
pub fn verify_crc(vol: &Volume, node: u32, expected: u32, cancel: &AtomicBool) -> Option<bool> {
    let len = vol.data_len(node);
    let mut crc = flate2::Crc::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    while pos < len {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let want = buf.len().min((len - pos).min(usize::MAX as u64) as usize);
        let n = vol.read_node(node, pos, &mut buf[..want]).ok()?;
        if n == 0 {
            return None;
        }
        crc.update(&buf[..n]);
        pos += n as u64;
    }
    Some(crc.sum() == expected)
}

/// Pose `flag` sur les nœuds désignés (volume, nœud) : nouvelle preuve, la
/// première n'est pas modifiée ; `None` si rien ne change. Les numéros de nœud restent valables.
pub fn flag_nodes(ev: &Evidence, items: &[(usize, u32)], flag: u32) -> Option<Evidence> {
    let mut volumes: Vec<Arc<Volume>> = ev.volumes.clone();
    let mut changed = false;
    for (v, slot) in volumes.iter_mut().enumerate() {
        let ids: Vec<u32> = items.iter().filter(|i| i.0 == v).map(|i| i.1).collect();
        if ids.iter().all(|&id| slot.catalog.nodes.get(id as usize).is_none_or(|n| n.flags & flag != 0)) {
            continue;
        }
        let base = slot.clone();
        let mut catalog = Catalog { nodes: base.catalog.nodes.clone(), children: Vec::new() };
        for id in ids {
            if let Some(n) = catalog.nodes.get_mut(id as usize) {
                n.flags |= flag;
            }
        }
        catalog.finish();
        *slot = Arc::new(base.derive(catalog, base.external.clone()));
        changed = true;
    }
    changed.then(|| ev.with_volumes(volumes))
}

/// Vrai si le fichier est un conteneur qu'OExplore sait ouvrir (d'après son
/// en-tête), sans rien extraire.
pub fn is_container(vol: &Volume, id: u32) -> bool {
    let node = vol.node(id);
    !node.is_dir && vol.read_head(id, HEAD).ok().is_some_and(|h| detect_node(vol, id, &h, &node.ext()).is_some() || disk_format(vol, id, &crate::sig::identify_start_in(vol, id, &h)).is_some())
}

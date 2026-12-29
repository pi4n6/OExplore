//! Modèle commun à tous les systèmes de fichiers.
//!
//! Chaque analyseur produit un `Catalog` : une liste plate de nœuds dont le
//! contenu est décrit par des extents exprimés en octets depuis le début du
//! volume. Tout le reste (vue hexadécimale, empreintes, entropie, export, et
//! plus tard le carving) lit les fichiers par ce seul chemin.

use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::source::{ImageSource, Source};
use crate::volume::FsKind;

// ------------------------------------------------- lecture binaire tolérante
// Une image peut être corrompue ou piégée : ces lecteurs ne paniquent jamais.

fn at(b: &[u8], o: usize, n: usize) -> Option<&[u8]> {
    b.get(o..)?.get(..n)
}
pub fn le16(b: &[u8], o: usize) -> u16 {
    at(b, o, 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    at(b, o, 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    at(b, o, 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])))
}
pub fn be16(b: &[u8], o: usize) -> u16 {
    at(b, o, 2).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    at(b, o, 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn be64(b: &[u8], o: usize) -> u64 {
    at(b, o, 8).map_or(0, |s| u64::from_be_bytes(s.try_into().unwrap_or([0; 8])))
}
/// Sous-tranche bornée : vide si elle dépasse du tampon.
pub fn slice(b: &[u8], o: usize, n: usize) -> &[u8] {
    at(b, o, n).unwrap_or(&[])
}
pub fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}
/// Nom affichable d'un système de fichiers Apple : les caractères de contrôle
/// (les quatre zéros et le retour chariot des dossiers privés de HFS+)
/// deviennent leurs symboles visibles, et « / », permis dans un nom, devient
/// « : » comme sous macOS.
pub fn printable_name(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '/' => ':',
            c if (c as u32) < 0x20 => char::from_u32(0x2400 + c as u32).unwrap_or('?'),
            c => c,
        })
        .collect()
}

pub fn utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

// ------------------------------------------------------------------- nœuds

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Fichier référencé normalement par le système de fichiers.
    Allocated,
    /// Effacé, mais son entrée de métadonnées existe encore.
    Deleted,
    /// Effacé et son dossier parent a disparu ou a été réutilisé.
    Orphan,
    /// Retrouvé par carving (`carve`).
    Carved,
    /// Élément ajouté par OExplore (espace non alloué, dossier des orphelins…).
    Virtual,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Allocated => tr!("Présent", "Present"),
            Status::Deleted => tr!("Effacé", "Deleted"),
            Status::Orphan => tr!("Orphelin", "Orphan"),
            Status::Carved => "Carving",
            Status::Virtual => tr!("Virtuel", "Virtual"),
        }
    }
}

/// Les clusters d'un fichier effacé ont été réattribués : contenu douteux.
pub const F_OVERWRITTEN: u32 = 1 << 0;
/// Compressé par le système de fichiers ; les octets lus sont bruts.
pub const F_FS_COMPRESSED: u32 = 1 << 1;
/// Chiffré par le système de fichiers (EFS).
pub const F_FS_ENCRYPTED: u32 = 1 << 2;
/// Flux de données alternatif NTFS, fourche de ressources HFS+, attribut étendu ext.
pub const F_ADS: u32 = 1 << 3;
/// Fichier de métadonnées du système de fichiers ($MFT, $Bitmap…).
pub const F_SYSTEM: u32 = 1 << 4;
pub const F_SYMLINK: u32 = 1 << 5;
/// Métadonnées retrouvées mais plus aucun pointeur vers les données.
pub const F_NO_DATA: u32 = 1 << 6;
/// Caché : attribut « caché » sous NTFS et FAT, nom en « .xxx » sous ext et APFS.
pub const F_HIDDEN: u32 = 1 << 7;
/// Attribut « système » de NTFS et FAT : fichier du système d'exploitation
/// (pagefile.sys, $Recycle.Bin…). À ne pas confondre avec `F_SYSTEM`, qui
/// désigne les métadonnées du système de fichiers lui-même.
pub const F_OS_SYSTEM: u32 = 1 << 8;
// Les bits 9 à 11 sont ceux des fichiers carvés (`carve`).
/// Élément effacé connu seulement par le journal du système de fichiers
/// (HFS+) : son entrée vient d'une copie ancienne des métadonnées.
pub const F_JOURNAL: u32 = 1 << 12;
/// Élément d'un instantané (APFS) que le volume actuel n'a plus : effacé
/// depuis l'instantané, mais son contenu y est conservé intact.
pub const F_SNAPSHOT_ONLY: u32 = 1 << 13;
/// Objet enfant : tiré d'un fichier conteneur (archive, document, fichier OLE,
/// courriel), et rangé sous lui dans l'arborescence (`container`).
pub const F_EMBEDDED: u32 = 1 << 14;
/// Objet enfant qu'OExplore ne sait pas décoder (chiffré, méthode de
/// compression non prise en charge) : son contenu est fait des octets bruts
/// tels qu'ils sont stockés dans le conteneur.
pub const F_EMBED_RAW: u32 = 1 << 15;
/// Autre nom d'un fichier déjà listé (lien physique NTFS) : même contenu,
/// mêmes dates, rangé dans un autre dossier ou sous un autre nom.
pub const F_HARDLINK: u32 = 1 << 16;
/// Point d'analyse NTFS (lien symbolique, jonction, fichier OneDrive…).
pub const F_REPARSE: u32 = 1 << 17;
/// Métadonnée incohérente : enregistrement NTFS dont l'écriture a été
/// interrompue (valeurs de correction fausses), somme de contrôle fausse.
pub const F_TORN: u32 = 1 << 18;
/// Entrée retrouvée dans l'espace libre d'un index de dossier (`$I30`) :
/// seuls le nom, la taille et les dates de `$FILE_NAME` sont connus.
pub const F_INDEX_SLACK: u32 = 1 << 19;
/// Compressé par Windows (WOF / CompactOS) : le contenu est décompressé à la
/// lecture depuis le flux `WofCompressedData` (XPRESS, LZX), lui aussi listé.
/// Pour WIMBoot (données dans un fichier WIM externe), le contenu reste vide
/// et l'élément est aussi marqué `F_NO_DATA`.
pub const F_WOF: u32 = 1 << 20;
/// Objet enfant dont la somme de contrôle (CRC-32 d'un ZIP) ne correspond pas
/// au contenu décodé : altéré ou mal reconstitué.
pub const F_CRC_BAD: u32 = 1 << 21;
/// Objet enfant chiffré dans son conteneur (entrée d'une archive ZIP ou 7-Zip
/// protégée par un mot de passe) : son contenu ne se lit qu'avec le bon mot de
/// passe, donné pour la session (voir `container::Passwords`).
pub const F_ARCHIVE_ENCRYPTED: u32 = 1 << 22;
/// Zone brute, qu'OExplore présente comme un fichier : espace non alloué d'un
/// volume, slack de la MFT, espace libre d'une base SQLite. Des octets mis bout
/// à bout, sans début de fichier : les premiers, restes d'un fichier effacé,
/// ne disent rien du tout, et n'en donnent pas le type.
pub const F_RAW_AREA: u32 = 1 << 23;
/// Mode logique : fichier ou dossier dont le contenu est resté en ligne
/// (OneDrive, iCloud…). Il est listé, jamais lu : le lire le ferait télécharger
/// sur le support examiné. (Le rang 24 est pris par `carve`.)
pub const F_ONLINE: u32 = 1 << 25;

/// Attributs DOS (octet d'attributs FAT, champ de $STANDARD_INFORMATION NTFS)
/// vers drapeaux : 0x02 « caché », 0x04 « système ».
pub fn dos_attr_flags(attrs: u32) -> u32 {
    let mut flags = 0;
    if attrs & 0x02 != 0 {
        flags |= F_HIDDEN;
    }
    if attrs & 0x04 != 0 {
        flags |= F_OS_SYSTEM;
    }
    flags
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// Position en octets depuis le début du volume.
    pub offset: u64,
    pub len: u64,
    /// Zone lue comme des zéros. Avec `offset == 0` : zone creuse, sans
    /// emplacement sur le disque. Avec `offset == LOST` : partie du contenu
    /// dont l'emplacement n'a pas pu être lu (métadonnées hors de l'image ou
    /// illisibles) ; ses zéros sont des octets de remplacement, comptés comme
    /// manquants. Avec un autre `offset` : zone allouée mais que le système de
    /// fichiers déclare non écrite (au-delà de la taille initialisée NTFS,
    /// extent ext4 non initialisé) ; ses octets physiques sont des restes
    /// d'anciennes données, visibles seulement par `Volume::read_node_alloc`.
    pub sparse: bool,
}

/// `Run::offset` d'une partie du contenu dont l'emplacement est perdu.
pub const LOST: u64 = u64::MAX;

impl Run {
    /// Partie du contenu, de `len` octets, dont l'emplacement est perdu.
    pub fn lost(len: u64) -> Run {
        Run { offset: LOST, len, sparse: true }
    }

    /// Vrai pour une partie du contenu dont l'emplacement est perdu.
    pub fn is_lost(&self) -> bool {
        self.sparse && self.offset == LOST
    }

    /// Zone creuse : des zéros voulus par le système de fichiers.
    pub fn is_hole(&self) -> bool {
        self.sparse && self.offset == 0
    }

    /// Zone allouée mais déclarée non écrite : lue comme des zéros, avec des
    /// octets résiduels à `offset`.
    pub fn is_unwritten(&self) -> bool {
        self.sparse && self.offset != 0 && self.offset != LOST
    }
}

#[derive(Clone, Debug)]
pub enum DataLoc {
    None,
    /// Contenu stocké dans les métadonnées (résident NTFS, inline ext4).
    Inline(Arc<[u8]>),
    Runs(Arc<[Run]>),
    /// Lu par un lecteur propre au système de fichiers (fichier compressé ou
    /// chiffré) ; la clé identifie le fichier.
    External(Arc<str>),
}

/// Comment lire une date : en UTC, ou à l'heure locale du poste qui l'a
/// écrite, sans fuseau connu (FAT, ZIP, certaines dates exFAT).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TimeBasis {
    #[default]
    Utc,
    /// Heure locale du poste d'origine, fuseau inconnu : ce n'est pas de l'UTC.
    Local,
}

/// Instant à la nanoseconde : secondes Unix et fraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Stamp {
    pub fn secs(secs: i64) -> Stamp {
        Stamp { secs, nanos: 0 }
    }
    /// FILETIME Windows (pas de 100 ns depuis 1601), précision conservée.
    pub fn from_filetime(ft: u64) -> Option<Stamp> {
        if ft == 0 {
            return None;
        }
        let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
        Some(Stamp { secs, nanos: (ft % 10_000_000) as u32 * 100 })
    }
    /// Nanosecondes depuis 1970 (APFS), signées.
    pub fn from_unix_nanos(ns: i64) -> Stamp {
        Stamp { secs: ns.div_euclid(1_000_000_000), nanos: ns.rem_euclid(1_000_000_000) as u32 }
    }
}

/// Dates d'un élément au-delà de la création, de la modification et de
/// l'accès. Rangées à part : la plupart des systèmes n'en ont qu'une partie.
#[derive(Clone, Debug, Default)]
pub struct ExtraTimes {
    /// Dernier changement des métadonnées : ctime (ext, APFS), date de
    /// modification des attributs (HFS+), modification de l'enregistrement MFT
    /// (NTFS, `$STANDARD_INFORMATION`).
    pub changed: Option<Stamp>,
    /// Effacement (ext : `dtime`).
    pub deleted: Option<Stamp>,
    /// Ajout dans son dossier (APFS).
    pub added: Option<Stamp>,
    /// Dernière sauvegarde (HFS+).
    pub backup: Option<Stamp>,
    /// Les quatre dates de l'attribut `$FILE_NAME` (NTFS) : création,
    /// modification, modification de l'enregistrement MFT, accès. Le système
    /// les met à jour bien plus rarement que celles de `$STANDARD_INFORMATION` :
    /// leur comparaison révèle les dates falsifiées.
    pub fn_times: Option<[Option<Stamp>; 4]>,
    /// Propriétaire : SID Windows (NTFS, d'après `$Secure` ou le descripteur de
    /// sécurité du fichier), ou « uid N, gid M » (ext). Partagé entre éléments.
    pub owner: Option<Arc<str>>,
}

impl ExtraTimes {
    pub fn is_empty(&self) -> bool {
        self.changed.is_none() && self.deleted.is_none() && self.added.is_none() && self.backup.is_none() && self.fn_times.is_none() && self.owner.is_none()
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    pub parent: u32,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub status: Status,
    pub flags: u32,
    /// Création, modification et accès, en secondes Unix (voir `basis`).
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    /// Fractions de seconde de `created`, `modified` et `accessed`, en nanosecondes.
    pub nanos: [u32; 3],
    /// Chiffres significatifs après la virgule dans les dates de cet élément,
    /// selon le système qui les a écrites : 7 pour NTFS (100 ns), 9 pour ext4
    /// et APFS, 2 pour exFAT, 0 pour FAT et HFS+.
    pub precision: u8,
    /// UTC, ou heure locale du poste d'origine.
    pub basis: TimeBasis,
    /// Dates supplémentaires (changement, effacement, `$FILE_NAME`…).
    pub extra: Option<Box<ExtraTimes>>,
    /// Numéro d'enregistrement MFT, d'inode, ou premier cluster.
    pub fs_ref: u64,
    pub data: DataLoc,
}

impl Node {
    /// Lien symbolique : son contenu est le chemin de sa cible, pas un fichier
    /// de l'extension que son nom porte.
    pub fn is_symlink(&self) -> bool {
        self.flags & F_SYMLINK != 0 && !self.is_dir
    }

    /// Zone brute et non fichier (voir `F_RAW_AREA`) : elle n'a pas de type.
    pub fn is_raw_area(&self) -> bool {
        self.flags & F_RAW_AREA != 0
    }

    pub fn dir(parent: u32, name: impl Into<String>, status: Status) -> Node {
        Node {
            parent,
            name: name.into(),
            is_dir: true,
            size: 0,
            status,
            flags: 0,
            created: None,
            modified: None,
            accessed: None,
            nanos: [0; 3],
            precision: 0,
            basis: TimeBasis::Utc,
            extra: None,
            fs_ref: 0,
            data: DataLoc::None,
        }
    }

    /// Fixe les trois dates principales, fractions comprises.
    pub fn set_times(&mut self, created: Option<Stamp>, modified: Option<Stamp>, accessed: Option<Stamp>) {
        for (i, s) in [created, modified, accessed].into_iter().enumerate() {
            let slot = match i {
                0 => &mut self.created,
                1 => &mut self.modified,
                _ => &mut self.accessed,
            };
            *slot = s.map(|s| s.secs);
            self.nanos[i] = s.map_or(0, |s| s.nanos);
        }
    }

    /// Date principale n° `which` (0 création, 1 modification, 2 accès), fraction comprise.
    pub fn stamp(&self, which: usize) -> Option<Stamp> {
        let secs = [self.created, self.modified, self.accessed].get(which).copied().flatten()?;
        Some(Stamp { secs, nanos: self.nanos[which] })
    }

    /// Dates supplémentaires, créées à la demande.
    pub fn extra_mut(&mut self) -> &mut ExtraTimes {
        self.extra.get_or_insert_with(Default::default)
    }

    /// Dernier changement des métadonnées, s'il est connu.
    pub fn changed(&self) -> Option<Stamp> {
        self.extra.as_ref().and_then(|e| e.changed)
    }

    pub fn ext(&self) -> String {
        if self.is_dir {
            return String::new();
        }
        let base = self.name.split(':').next().unwrap_or(&self.name);
        match base.rfind('.') {
            Some(i) if i > 0 && i + 1 < base.len() && base.len() - i <= 12 => base[i + 1..].to_ascii_lowercase(),
            _ => String::new(),
        }
    }

    pub fn is_deleted(&self) -> bool {
        matches!(self.status, Status::Deleted | Status::Orphan)
    }
}

pub const ROOT: u32 = 0;
pub const NO_PARENT: u32 = u32::MAX;

#[derive(Default)]
pub struct Catalog {
    pub nodes: Vec<Node>,
    pub children: Vec<Vec<u32>>,
}

impl Catalog {
    pub fn new() -> Catalog {
        let mut root = Node::dir(NO_PARENT, "", Status::Allocated);
        root.name = String::new();
        Catalog { nodes: vec![root], children: Vec::new() }
    }

    pub fn add(&mut self, node: Node) -> u32 {
        self.nodes.push(node);
        (self.nodes.len() - 1) as u32
    }

    /// Trouve ou crée un dossier virtuel à la racine.
    pub fn virtual_dir(&mut self, name: &str) -> u32 {
        if let Some(i) = self.nodes.iter().position(|n| n.parent == ROOT && n.status == Status::Virtual && n.name == name) {
            return i as u32;
        }
        self.add(Node::dir(ROOT, name, Status::Virtual))
    }

    /// Construit l'index des enfants. Les chaînes de parents qui n'atteignent
    /// pas la racine (cycles laissés par des dossiers effacés puis réutilisés)
    /// sont rattachées à la racine.
    pub fn finish(&mut self) {
        let n = self.nodes.len();
        // Profondeur de chaque élément, mémorisée : chaque chaîne de parents n'est
        // parcourue qu'une fois. Un parent inexistant, une boucle (structure
        // falsifiée ou abîmée) ou une profondeur extravagante rattachent
        // l'élément à la racine.
        const MAX_DEPTH: u32 = 512;
        const UNKNOWN: u32 = u32::MAX;
        const VISITING: u32 = u32::MAX - 1;
        let mut depth = vec![UNKNOWN; n];
        if n > 0 {
            depth[ROOT as usize] = 0;
        }
        let mut chain: Vec<usize> = Vec::new();
        for start in 1..n {
            if depth[start] != UNKNOWN {
                continue;
            }
            chain.clear();
            let mut cur = start;
            // Remontée jusqu'à un élément dont la profondeur est connue.
            let base = loop {
                match depth[cur] {
                    UNKNOWN => {
                        depth[cur] = VISITING;
                        chain.push(cur);
                        let p = self.nodes[cur].parent as usize;
                        if p >= n {
                            break None;
                        }
                        cur = p;
                    }
                    VISITING => break None, // boucle
                    d => break Some(d),
                }
            };
            let mut d = match base {
                Some(d) => d,
                None => {
                    // Le plus haut élément de la chaîne est rattaché à la racine.
                    let top = *chain.last().unwrap_or(&start);
                    self.nodes[top].parent = ROOT;
                    0
                }
            };
            for &i in chain.iter().rev() {
                d += 1;
                if d > MAX_DEPTH {
                    self.nodes[i].parent = ROOT;
                    d = 1;
                }
                depth[i] = d;
            }
        }
        let mut children = vec![Vec::new(); n];
        for i in 1..n {
            children[self.nodes[i].parent as usize].push(i as u32);
        }
        // Clés de tri calculées une fois par élément, pas à chaque comparaison.
        let keys: Vec<String> = self.nodes.iter().map(|x| x.name.to_lowercase()).collect();
        for list in &mut children {
            list.sort_by(|&a, &b| {
                let (na, nb) = (&self.nodes[a as usize], &self.nodes[b as usize]);
                nb.is_dir.cmp(&na.is_dir).then_with(|| keys[a as usize].cmp(&keys[b as usize]))
            });
        }
        self.children = children;
    }

    pub fn children(&self, id: u32) -> &[u32] {
        self.children.get(id as usize).map_or(&[], |v| v.as_slice())
    }

    pub fn path(&self, id: u32) -> String {
        let mut parts = Vec::new();
        let mut cur = id;
        while cur != ROOT && (cur as usize) < self.nodes.len() && parts.len() < 512 {
            parts.push(self.nodes[cur as usize].name.as_str());
            cur = self.nodes[cur as usize].parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    /// Retrouve un élément par son chemin (« /Users/alice/Documents »), une
    /// fois l'index construit par `finish`. À nom égal, l'élément présent
    /// l'emporte sur un effacé ; la casse n'est ignorée qu'en second recours
    /// (NTFS et FAT ne la distinguent pas, ext si).
    pub fn find_path(&self, path: &str) -> Option<u32> {
        self.find_from(ROOT, path)
    }

    /// Comme `find_path`, à partir du dossier `start` plutôt que de la racine
    /// (un instantané APFS rangé sous « $Instantanés », par exemple).
    pub fn find_from(&self, start: u32, path: &str) -> Option<u32> {
        let mut cur = start;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let pick = |same: &dyn Fn(&str) -> bool| {
                let mut fallback = None;
                for &c in self.children(cur) {
                    let n = &self.nodes[c as usize];
                    if n.status == Status::Virtual || !same(&n.name) {
                        continue;
                    }
                    if n.status == Status::Allocated {
                        return Some(c);
                    }
                    fallback.get_or_insert(c);
                }
                fallback
            };
            let lower = part.to_lowercase();
            cur = pick(&|name| name == part).or_else(|| pick(&|name| name.to_lowercase() == lower))?;
        }
        Some(cur)
    }

    /// Tous les descendants d'un nœud (fichiers et dossiers), en profondeur.
    /// Un fichier conteneur dont les objets enfants ont été extraits se
    /// parcourt comme un dossier. Chaque élément suit son parent dans la liste.
    pub fn descendants(&self, id: u32, out: &mut Vec<u32>) {
        let mut stack = vec![id];
        while let Some(cur) = stack.pop() {
            for &c in self.children(cur) {
                out.push(c);
                if !self.children(c).is_empty() {
                    stack.push(c);
                }
            }
        }
    }

    /// Vrai pour un élément qu'on ouvre comme un dossier : un dossier, ou un
    /// fichier conteneur qui porte des objets enfants.
    pub fn is_branch(&self, id: u32) -> bool {
        self.nodes.get(id as usize).is_some_and(|n| n.is_dir) || !self.children(id).is_empty()
    }

    /// Conteneur dont l'objet enfant `id` a été tiré : le plus proche ancêtre
    /// qui n'est ni un dossier ni lui-même un dossier virtuel d'archive.
    pub fn container_of(&self, id: u32) -> Option<u32> {
        let node = self.nodes.get(id as usize)?;
        if node.flags & F_EMBEDDED == 0 {
            return None;
        }
        let mut cur = node.parent;
        for _ in 0..512 {
            let n = self.nodes.get(cur as usize)?;
            if !n.is_dir {
                return Some(cur);
            }
            cur = n.parent;
        }
        None
    }
}

// ---------------------------------------------------- lecture par extents

pub fn runs_len(runs: &[Run]) -> u64 {
    runs.iter().map(|r| r.len).sum()
}

/// Lit le contenu décrit par `runs` à partir de `offset`. Ce qui ne peut pas
/// être lu (extent au-delà de la fin du support, emplacement perdu) est
/// remplacé par des zéros et signalé comme octets de remplacement (voir
/// `source::note_filled`). Les zones creuses et non écrites, lues comme des
/// zéros par le système de fichiers lui-même, n'en sont pas.
pub fn read_runs(src: &dyn ImageSource, runs: &[Run], offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    read_runs_as(src, runs, offset, buf, false)
}

/// Comme `read_runs` ; `residual` : les zones non écrites rendent leurs octets
/// résiduels, tels qu'ils sont sur le support, au lieu de zéros.
fn read_runs_as(src: &dyn ImageSource, runs: &[Run], offset: u64, buf: &mut [u8], residual: bool) -> io::Result<usize> {
    let mut pos = 0u64; // position logique du début du run courant
    let mut done = 0usize;
    for r in runs {
        if done == buf.len() {
            break;
        }
        let end = pos + r.len;
        let cur = offset + done as u64;
        if cur < end {
            let rel = cur - pos;
            let want = (buf.len() - done).min((r.len - rel) as usize);
            if r.sparse && !(residual && r.is_unwritten()) {
                buf[done..done + want].fill(0);
                if r.is_lost() {
                    crate::source::note_filled(want as u64);
                }
            } else {
                crate::source::read_or_fill(src, r.offset + rel, &mut buf[done..done + want])?;
            }
            done += want;
        }
        pos = end;
    }
    Ok(done)
}

/// Extents d'un fichier, avec le début de chacun dans le contenu : l'extent d'une
/// position s'y trouve par dichotomie. Sans cela, chaque lecture reparcourt la
/// liste depuis son début, ce qui rend un fichier de centaines de milliers de
/// fragments (base, disque virtuel, espace non alloué) très lent à lire par
/// petits morceaux.
struct Layout {
    runs: Arc<[Run]>,
    starts: Vec<u64>,
    len: u64,
}

impl Layout {
    /// Au-dessous de ce nombre d'extents, parcourir la liste coûte moins que chercher.
    const MIN: usize = 64;
    /// Listes gardées par fil : un fichier, et ceux dont il dépend (archive dans une archive).
    const KEPT: usize = 4;

    /// Celle de `runs`, établie une fois par fil et par liste. `None` : liste
    /// courte. La liste est tenue par ce qui est gardé : son adresse ne peut pas
    /// servir entre-temps à une autre.
    fn of(runs: &Arc<[Run]>) -> Option<Rc<Layout>> {
        thread_local! {
            static RECENT: RefCell<Vec<Rc<Layout>>> = const { RefCell::new(Vec::new()) };
        }
        if runs.len() < Layout::MIN {
            return None;
        }
        RECENT.with(|recent| {
            let mut recent = recent.borrow_mut();
            if let Some(i) = recent.iter().rposition(|l| Arc::ptr_eq(&l.runs, runs)) {
                let found = recent.remove(i);
                recent.push(found.clone());
                return Some(found);
            }
            let mut pos = 0u64;
            let starts = runs
                .iter()
                .map(|r| {
                    let start = pos;
                    pos = pos.saturating_add(r.len);
                    start
                })
                .collect();
            let made = Rc::new(Layout { runs: runs.clone(), starts, len: runs_len(runs) });
            if recent.len() >= Layout::KEPT {
                recent.remove(0);
            }
            recent.push(made.clone());
            Some(made)
        })
    }

    /// Premier extent utile à la position `offset`, et la position dans ce qui
    /// reste de la liste à partir de lui.
    fn seek(&self, offset: u64) -> (usize, u64) {
        let i = self.starts.partition_point(|&s| s <= offset).saturating_sub(1);
        (i, offset - self.starts[i])
    }
}

/// Ce qu'il reste de `runs` à partir de l'extent qui porte `offset`, et `offset` compté depuis lui.
fn from_offset(runs: &Arc<[Run]>, offset: u64) -> (&[Run], u64) {
    match Layout::of(runs) {
        Some(l) => {
            let (i, rel) = l.seek(offset);
            (&runs[i..], rel)
        }
        None => (runs, offset),
    }
}

/// Longueur totale des extents d'un nœud.
fn total_len(runs: &Arc<[Run]>) -> u64 {
    Layout::of(runs).map_or_else(|| runs_len(runs), |l| l.len)
}

/// Comme `read_runs`, en ajoutant à `missing` les octets de remplacement rendus.
pub fn read_runs_counted(src: &dyn ImageSource, runs: &[Run], offset: u64, buf: &mut [u8], missing: &mut u64) -> io::Result<usize> {
    let (r, filled) = crate::source::count_filled(|| read_runs(src, runs, offset, buf));
    *missing += filled;
    r
}

/// Extents d'un contenu dont seuls les `valid` premiers octets ont été écrits
/// (taille initialisée NTFS, longueur valide exFAT) : la suite se lit comme
/// des zéros, son emplacement physique gardé pour l'examen de l'espace résiduel.
pub fn unwritten_after(runs: &[Run], valid: u64) -> Vec<Run> {
    let mut out = Vec::with_capacity(runs.len() + 1);
    let mut pos = 0u64;
    for r in runs {
        let end = pos + r.len;
        if end <= valid || r.sparse {
            out.push(*r);
        } else if pos >= valid {
            out.push(Run { offset: r.offset, len: r.len, sparse: true });
        } else {
            let k = valid - pos;
            out.push(Run { offset: r.offset, len: k, sparse: false });
            out.push(Run { offset: r.offset + k, len: r.len - k, sparse: true });
        }
        pos = end;
    }
    out
}

/// Convertit une table d'allocation (1 bit par unité, 1 = occupé) en extents libres.
pub fn bitmap_free_runs(bits: &[u8], nbits: u64, unit: u64, base: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let mut start: Option<u64> = None;
    let mut i = 0u64;
    while i < nbits {
        let byte = bits.get((i / 8) as usize).copied().unwrap_or(0xFF);
        // Octets entièrement libres ou entièrement occupés : on avance par 8.
        if i.is_multiple_of(8) && i + 8 <= nbits && (byte == 0 || byte == 0xFF) {
            if byte == 0 {
                start.get_or_insert(i);
            } else if let Some(s) = start.take() {
                out.push(Run { offset: base + s * unit, len: (i - s) * unit, sparse: false });
            }
            i += 8;
            continue;
        }
        let used = byte >> (i % 8) & 1 == 1;
        if !used {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            out.push(Run { offset: base + s * unit, len: (i - s) * unit, sparse: false });
        }
        i += 1;
    }
    if let Some(s) = start {
        out.push(Run { offset: base + s * unit, len: (nbits - s) * unit, sparse: false });
    }
    out
}

pub fn bit_set(bits: &[u8], i: u64) -> bool {
    bits.get((i / 8) as usize).is_some_and(|b| b >> (i % 8) & 1 == 1)
}

// ------------------------------------------------------------------ volume

/// Lecture de contenu par un lecteur propre au système de fichiers : fichiers
/// compressés ou chiffrés (APFS, HFS+), fichiers lus par le système (mode logique).
pub trait ExternalData: Send + Sync {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    /// Octets de [`offset`, `offset + len`) du contenu `key` dont on sait, sans
    /// le lire, qu'ils manquent ou seraient remplacés : voir
    /// `Volume::missing_range`. Un contenu compressé dont une partie des
    /// données compressées manque est compté manquant sur ce qu'elle sert à
    /// produire (une unité de compression, ou tout le fichier).
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64;
}

/// Lacunes connues d'un contenu décrit par des extents, sur [`offset`,
/// `offset + len`) : parties dont l'emplacement est perdu, et lacunes de la
/// source sous les autres (voir `ImageSource::missing`). Les zones creuses et
/// non écrites, des zéros voulus par le système de fichiers, n'en sont pas.
pub fn runs_missing(src: &dyn ImageSource, runs: &[Run], offset: u64, len: u64) -> u64 {
    runs_missing_as(src, runs, offset, len, false)
}

/// Comme `runs_missing` ; `residual` : voir `read_runs_as`.
fn runs_missing_as(src: &dyn ImageSource, runs: &[Run], offset: u64, len: u64, residual: bool) -> u64 {
    let end = offset.saturating_add(len);
    let mut pos = 0u64;
    let mut total = 0u64;
    for r in runs {
        let r_end = pos.saturating_add(r.len);
        if r_end > offset && pos < end {
            let (a, b) = (offset.max(pos), end.min(r_end));
            total += if r.is_lost() {
                b - a
            } else if r.sparse && !(residual && r.is_unwritten()) {
                0
            } else {
                src.missing(r.offset + (a - pos), b - a)
            };
        }
        if r_end >= end {
            return total;
        }
        pos = r_end;
    }
    // Au-delà des extents : rien ne dit où est le contenu.
    total + end - pos.max(offset)
}

/// Intégrité d'un contenu, établie sans le lire : d'après les métadonnées
/// (taille déclarée, emplacements) et les lacunes connues de l'image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Completeness {
    /// Octets du contenu manquants ou remplacés par des zéros : au-delà de ce
    /// que décrivent les métadonnées, emplacement perdu, hors de l'image
    /// (image tronquée), zones non acquises (E01, AFF4), extents absents d'un
    /// disque virtuel, secteurs illisibles et blocs abîmés déjà rencontrés.
    pub missing: u64,
    /// Fichier reconstitué par carving dont seul le début a été retrouvé :
    /// tronqué, d'une longueur inconnue.
    pub truncated: bool,
    /// Fichier reconstitué par carving dont le format n'écrit pas la longueur :
    /// sa fin est estimée, rien ne dit qu'il est entier.
    pub estimated: bool,
}

impl Completeness {
    pub fn is_complete(&self) -> bool {
        self.missing == 0 && !self.truncated && !self.estimated
    }
}

/// Résultat d'un analyseur de système de fichiers.
pub struct FsScan {
    pub catalog: Catalog,
    pub label: String,
    pub cluster_size: u32,
    /// Espace non alloué : la matière première du futur carving.
    pub free_runs: Vec<Run>,
    pub notes: Vec<String>,
    pub external: Option<Arc<dyn ExternalData>>,
    /// Chiffrement constaté par l'analyseur lui-même (volumes APFS).
    pub encryption: Option<crate::crypto::Encryption>,
}

/// Appartenance d'un volume à un conteneur : les volumes d'un conteneur APFS
/// partagent une même partition et son espace libre.
#[derive(Clone, Debug)]
pub struct ContainerInfo {
    /// Type de conteneur : « APFS ».
    pub kind: &'static str,
    /// Position du volume dans le conteneur, à partir de 0. `None` : l'entrée
    /// représente le conteneur lui-même (espace libre commun, métadonnées).
    pub member: Option<usize>,
    /// Nombre de volumes du conteneur.
    pub count: usize,
    /// Rôle déclaré du volume (« données », « système », « Preboot »…), ou vide.
    pub role: String,
}

/// Déverrouillage d'un volume chiffré par un secret que fournit l'utilisateur
/// (mot de passe, clé de secours). Le volume d'origine n'est pas modifié :
/// le résultat est une nouvelle analyse, à substituer à l'ancienne.
pub trait Unlock: Send + Sync {
    /// Ce que l'utilisateur peut saisir, en une phrase.
    fn prompt(&self) -> String;
    /// Essaie le secret ; une erreur dit pourquoi il n'ouvre pas le volume.
    /// `cancel` interrompt la dérivation de clé, dont le coût vient de la preuve.
    fn unlock(&self, secret: &str, cancel: &std::sync::atomic::AtomicBool, progress: &dyn Fn(u64, u64)) -> anyhow::Result<Unlocked>;
}

/// Ce que donne un déverrouillage.
pub struct Unlocked {
    pub scan: FsScan,
    /// Contenu déchiffré du volume, qui remplace sa source (LUKS) : les extents
    /// du catalogue s'y rapportent. `None` : le volume garde sa source, et le
    /// contenu des fichiers se lit par `scan.external` (APFS).
    pub source: Option<Source>,
    /// Système de fichiers trouvé dans le contenu déchiffré, s'il remplace celui du volume.
    pub fs: Option<FsKind>,
}

/// Comment nommer un volume, selon ce qui est analysé. Un dossier lu en mode
/// logique se nomme par son nom, quel que soit ce champ (`FsKind::Logical`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Naming {
    /// Partition d'un disque, ou image d'une partition : « Partition 2 ».
    #[default]
    Partition,
    /// Volume lu seul, sans table de partitions : lu en direct (`\\.\D:`, clé
    /// USB), porteur d'un dossier ouvert en bas niveau, fichiers logiques d'un
    /// conteneur AFF4. « Volume ».
    Volume,
    /// L'un des volumes ainsi lus ensemble : « Volume 2 ».
    Numbered,
}

impl Naming {
    /// Nom de l'élément de rang `index` (à partir de 0) : « Partition 1 », « Volume ».
    pub fn lead(self, index: usize) -> String {
        match self {
            Naming::Partition => format!("Partition {}", index + 1),
            Naming::Volume => "Volume".into(),
            Naming::Numbered => format!("Volume {}", index + 1),
        }
    }
}

pub struct Volume {
    /// Rang de la partition dans l'image. Les volumes d'un même conteneur le partagent.
    pub index: usize,
    /// Ce qu'est le volume dans ce qui est analysé, donc comment le nommer.
    pub naming: Naming,
    /// Position et taille dans l'image, en octets.
    pub offset: u64,
    pub len: u64,
    pub part_type: String,
    pub part_name: String,
    pub fs: FsKind,
    pub label: String,
    pub cluster_size: u32,
    pub source: Source,
    pub catalog: Catalog,
    pub free_runs: Arc<[Run]>,
    pub notes: Vec<String>,
    pub external: Option<Arc<dyn ExternalData>>,
    /// Chiffrement détecté sur ce volume, s'il y en a un.
    pub encryption: Option<crate::crypto::Encryption>,
    /// Volume membre d'un conteneur (APFS), ou entrée du conteneur lui-même.
    pub container: Option<ContainerInfo>,
    /// Volume chiffré encore verrouillé, qu'un secret peut ouvrir.
    pub unlock: Option<Arc<dyn Unlock>>,
    /// Paramètres du système de fichiers relevés dans son secteur d'amorçage
    /// ou son superbloc (taille de secteur et de cluster, numéro de série…),
    /// ou, en mode logique, ce que le système du poste en dit.
    pub params: Vec<(String, String)>,
}

impl Volume {
    /// Copie du volume avec un autre catalogue et un autre lecteur de contenu :
    /// tout le reste (source en lecture seule, espace libre, chiffrement…) est
    /// partagé. Sert à greffer des nœuds sans toucher au volume d'origine.
    pub fn derive(&self, catalog: Catalog, external: Option<Arc<dyn ExternalData>>) -> Volume {
        Volume {
            index: self.index,
            naming: self.naming,
            offset: self.offset,
            len: self.len,
            part_type: self.part_type.clone(),
            part_name: self.part_name.clone(),
            fs: self.fs,
            label: self.label.clone(),
            cluster_size: self.cluster_size,
            source: self.source.clone(),
            catalog,
            free_runs: self.free_runs.clone(),
            notes: self.notes.clone(),
            external,
            encryption: self.encryption.clone(),
            container: self.container.clone(),
            unlock: self.unlock.clone(),
            params: self.params.clone(),
        }
    }

    /// Volume réduit aux fichiers `ids` : les mêmes octets, lus de la même
    /// façon, sans le reste du catalogue. Le fichier `ids[i]` y porte le numéro
    /// `i + 1`. Pour qui doit relire plus tard quelques fichiers sans retenir en
    /// mémoire les millions d'éléments de leur volume.
    pub fn reduced(&self, ids: &[u32]) -> Arc<Volume> {
        let mut catalog = Catalog::new();
        for &id in ids {
            let mut n = self.node(id).clone();
            (n.parent, n.extra) = (ROOT, None);
            catalog.add(n);
        }
        catalog.finish();
        let mut v = self.derive(catalog, self.external.clone());
        (v.notes, v.params, v.free_runs) = (Vec::new(), Vec::new(), Arc::from(Vec::new()));
        Arc::new(v)
    }

    /// « Partition 2 « Data » — NTFS » ; « Volume « Data » — NTFS » pour un
    /// volume lu seul ; « Dossier « Documents » — mode logique (lu par le
    /// système) » pour un dossier lu en mode logique.
    pub fn title(&self) -> String {
        match self.fs {
            FsKind::Logical if self.label.is_empty() => trf!("Dossier — {}", "Folder — {}", self.fs.label()),
            FsKind::Logical => trf!("Dossier « {} » — {}", "Folder “{}” — {}", self.folder_name(), self.fs.label()),
            _ => self.title_from(self.naming.lead(self.index)),
        }
    }

    /// Nom du dossier lu en mode logique (le chemin complet est celui de la
    /// preuve) ; son chemin quand il n'a pas de nom (`D:\`), sans le préfixe
    /// `\\?\` que Windows ajoute aux chemins qu'il a résolus.
    pub fn folder_name(&self) -> String {
        if let Some(n) = std::path::Path::new(&self.label).file_name() {
            let n = n.to_string_lossy();
            if !n.starts_with(r"\\?\") {
                return n.into_owned();
            }
        }
        match self.label.strip_prefix(r"\\?\UNC\") {
            Some(partage) => format!(r"\\{partage}"),
            None => self.label.strip_prefix(r"\\?\").unwrap_or(&self.label).to_string(),
        }
    }

    fn title_from(&self, lead: String) -> String {
        let mut s = lead;
        if let Some(c) = &self.container {
            match c.member {
                Some(i) => s.push_str(&format!(" · volume {}/{}", i + 1, c.count)),
                None => {
                    s.push_str(&trf!(" · conteneur {} ({} volume{})", " · {} container ({} volume{})", c.kind, c.count, if c.count > 1 { "s" } else { "" }));
                    return s;
                }
            }
        }
        let name = if !self.label.is_empty() || self.container.is_some() {
            &self.label
        } else if self.part_name.is_empty() && crate::volume::is_space(&self.part_type) {
            &self.part_type
        } else {
            &self.part_name
        };
        if !name.is_empty() {
            s.push_str(&trf!(" « {name} »", " “{name}”"));
        }
        s.push_str(&format!(" — {}", self.fs.label()));
        if let Some(c) = self.container.as_ref().filter(|c| !c.role.is_empty()) {
            s.push_str(&format!(" ({})", c.role));
        }
        // Chiffrement que le nom du système de fichiers ne dit pas déjà.
        if let Some(e) = self.encryption.as_ref().filter(|_| !matches!(self.fs, FsKind::Luks | FsKind::BitLocker)) {
            s.push_str(match (e.certain, e.unlocked.is_some()) {
                (_, true) => tr!(" · chiffré, déverrouillé", " · encrypted, unlocked"),
                (true, false) => tr!(" · chiffré", " · encrypted"),
                (false, false) => tr!(" · chiffrement présumé", " · presumed encryption"),
            });
        }
        s
    }

    /// Où se trouve le volume, devant un chemin : « Partition 2 », « Volume »,
    /// « Dossier « Documents » », ou « Partition 2 · Macintosh HD - Data » pour un
    /// volume de conteneur APFS (plusieurs volumes partagent alors la partition).
    pub fn place(&self) -> String {
        if self.fs == FsKind::Logical && self.label.is_empty() {
            return tr!("Dossier", "Folder").into();
        }
        if self.fs == FsKind::Logical {
            return trf!("Dossier « {} »", "Folder “{}”", self.folder_name());
        }
        let mut s = self.naming.lead(self.index);
        match &self.container {
            Some(c) if c.member.is_none() => s.push_str(&trf!(" · conteneur {}", " · {} container", c.kind)),
            Some(c) => match (self.label.is_empty(), c.member) {
                (false, _) => s.push_str(&format!(" · {}", self.label)),
                (true, Some(i)) => s.push_str(&format!(" · volume {}", i + 1)),
                _ => {}
            },
            None => {}
        }
        s
    }

    /// Forme courte de `place`, devant un chemin dans une colonne, une liste ou
    /// le journal : « P2 », « P2·Data », « Volume », « V2 », « Documents ».
    pub fn short_place(&self) -> String {
        if self.fs == FsKind::Logical {
            // « D:\ » donne « D: », et « / » rien : le chemin qui suit commence par « / ».
            return self.folder_name().trim_end_matches(['/', '\\']).to_string();
        }
        let place = self.place().replacen(" · ", "·", 1);
        match self.naming {
            Naming::Partition => place.replacen("Partition ", "P", 1),
            Naming::Volume => place,
            Naming::Numbered => place.replacen("Volume ", "V", 1),
        }
    }

    /// Nom du dossier où ranger les éléments du volume, à l'export : comme
    /// `place`, « Dossier « D » » pour le lecteur `D:\`. Jamais le seul nom du
    /// dossier examiné : exporté à côté de lui, « Documents » serait le dossier
    /// examiné lui-même, et la copie irait dans la preuve.
    pub fn export_name(&self) -> String {
        if self.fs != FsKind::Logical {
            return self.place();
        }
        match self.short_place().trim_end_matches(':') {
            "" => tr!("Dossier", "Folder").into(),
            nom => trf!("Dossier « {nom} »", "Folder “{nom}”"),
        }
    }

    /// Vrai pour un volume chiffré qu'un mot de passe ou une clé peut ouvrir.
    pub fn is_locked(&self) -> bool {
        self.unlock.is_some()
    }

    pub fn node(&self, id: u32) -> &Node {
        &self.catalog.nodes[id as usize]
    }

    /// Octets de [`offset`, `offset + len`) du contenu de `id` dont on sait,
    /// sans le lire, qu'ils manquent ou seraient remplacés par des zéros :
    /// la part de la taille déclarée que rien ne décrit, les parties dont
    /// l'emplacement est perdu, et ce que la source sait de ses propres
    /// lacunes (`ImageSource::missing`). Une lecture ne peut en révéler
    /// d'autres que pour un disque lu en direct (secteur illisible pas encore
    /// lu) ou une donnée compressée abîmée.
    pub fn missing_range(&self, id: u32, offset: u64, len: u64) -> u64 {
        let n = self.node(id);
        let end = offset.saturating_add(len).min(n.size);
        if offset >= end {
            return 0;
        }
        let avail = self.data_len(id).min(end);
        let beyond = end - avail.max(offset);
        let within = if offset < avail {
            let want = avail - offset;
            match &n.data {
                DataLoc::Runs(r) => {
                    let (runs, from) = from_offset(r, offset);
                    runs_missing(self.source.as_ref(), runs, from, want)
                }
                DataLoc::External(key) => match &self.external {
                    Some(ext) => ext.missing(key, offset, want),
                    None => want,
                },
                DataLoc::Inline(_) | DataLoc::None => 0,
            }
        } else {
            0
        };
        beyond + within
    }

    /// Intégrité du contenu de `id`, sans le lire (voir `Completeness`).
    pub fn completeness(&self, id: u32) -> Completeness {
        let n = self.node(id);
        let carved = |flag: u32| n.status == Status::Carved && n.flags & flag != 0;
        Completeness { missing: self.missing_range(id, 0, n.size), truncated: carved(crate::carve::F_CARVE_PARTIAL), estimated: carved(crate::carve::F_CARVE_ESTIMATED) }
    }

    /// Nombre d'octets réellement lisibles pour ce nœud.
    pub fn data_len(&self, id: u32) -> u64 {
        let n = self.node(id);
        match &n.data {
            DataLoc::None => 0,
            DataLoc::Inline(b) => n.size.min(b.len() as u64),
            DataLoc::Runs(r) => n.size.min(total_len(r)),
            DataLoc::External(_) => n.size,
        }
    }

    /// Comme `read_node`, en ajoutant à `missing` les octets de remplacement
    /// rendus (voir `source::note_filled`) : secteurs illisibles, extents
    /// au-delà de la fin du support, emplacements perdus, zones non acquises.
    pub fn read_node_counted(&self, id: u32, offset: u64, buf: &mut [u8], missing: &mut u64) -> io::Result<usize> {
        let (r, filled) = crate::source::count_filled(|| self.read_node(id, offset, buf));
        *missing += filled;
        r
    }

    /// Lit le contenu du fichier. Les octets de remplacement sont signalés
    /// (`source::note_filled`) : `read_node_counted` les compte.
    pub fn read_node(&self, id: u32, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.data_len(id);
        if offset >= len {
            return Ok(0);
        }
        let want = buf.len().min((len - offset) as usize);
        let buf = &mut buf[..want];
        match &self.node(id).data {
            DataLoc::None => Ok(0),
            DataLoc::Inline(b) => {
                buf.copy_from_slice(&b[offset as usize..offset as usize + want]);
                Ok(want)
            }
            DataLoc::Runs(r) => {
                let (runs, from) = from_offset(r, offset);
                read_runs(self.source.as_ref(), runs, from, buf)
            }
            DataLoc::External(key) => match &self.external {
                Some(ext) => ext.read_at(key, offset, buf),
                None => Ok(0),
            },
        }
    }

    /// Octets alloués au fichier : son contenu, puis le reste de son dernier
    /// cluster (slack) et les zones non écrites. Égal à `data_len` pour un
    /// contenu qui n'est pas décrit par des extents.
    pub fn alloc_len(&self, id: u32) -> u64 {
        match &self.node(id).data {
            DataLoc::Runs(r) => total_len(r).max(self.data_len(id)),
            _ => self.data_len(id),
        }
    }

    /// Lit les octets alloués au fichier tels qu'ils sont sur le support, au-delà
    /// de sa taille (slack) et dans les zones déclarées non écrites (restes
    /// d'anciennes données). Pour l'examen seulement : ce n'est pas le contenu
    /// du fichier, qui se lit par `read_node`.
    pub fn read_node_alloc(&self, id: u32, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let DataLoc::Runs(runs) = &self.node(id).data else {
            return self.read_node(id, offset, buf);
        };
        let len = total_len(runs);
        if offset >= len {
            return Ok(0);
        }
        let want = buf.len().min((len - offset) as usize);
        let (runs, from) = from_offset(runs, offset);
        read_runs_as(self.source.as_ref(), runs, from, &mut buf[..want], true)
    }
    pub fn read_head(&self, id: u32, max: usize) -> io::Result<Vec<u8>> {
        let len = (self.data_len(id) as usize).min(max);
        // Un fichier entier lu d'un coup doit tenir sous la mémoire maximale réglée.
        crate::limits::reserve(len as u64)?;
        let mut v = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let n = self.read_node(id, done as u64, &mut v[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        v.truncate(done);
        Ok(v)
    }
}

/// Un fichier d'un volume vu comme une source d'octets (vue hexadécimale, lecteur vidéo).
pub struct NodeSource {
    pub volume: Arc<Volume>,
    pub id: u32,
}

impl ImageSource for NodeSource {
    fn len(&self) -> u64 {
        self.volume.data_len(self.id)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.volume.read_node(self.id, offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        self.volume.missing_range(self.id, offset, crate::source::inside(self.len(), offset, len)) + crate::source::past_end(self.len(), offset, len)
    }
}

/// Les octets alloués à un fichier (contenu, slack, zones non écrites), vus
/// comme une source : vue hexadécimale de l'espace résiduel.
pub struct AllocatedSource {
    pub volume: Arc<Volume>,
    pub id: u32,
}

impl ImageSource for AllocatedSource {
    fn len(&self) -> u64 {
        self.volume.alloc_len(self.id)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.volume.read_node_alloc(self.id, offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = crate::source::inside(self.len(), offset, len);
        let within = match &self.volume.node(self.id).data {
            DataLoc::Runs(runs) => {
                let (runs, from) = from_offset(runs, offset);
                runs_missing_as(self.volume.source.as_ref(), runs, from, n, true)
            }
            _ => self.volume.missing_range(self.id, offset, n),
        };
        within + crate::source::past_end(self.len(), offset, len)
    }
}

// ------------------------------------------------------------------- dates

/// FILETIME Windows (pas de 100 ns depuis 1601) vers secondes Unix.
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    Some((ft / 10_000_000) as i64 - 11_644_473_600)
}

/// Date civile vers jours depuis 1970 (algorithme de Howard Hinnant).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Instant à montrer, au format des dates réglé (`format_dates`) : par défaut
/// « AAAA-MM-JJ HH:MM:SS,fffffff », avec `precision` chiffres après la virgule
/// (ceux que le système d'origine enregistre vraiment).
pub fn fmt_stamp(s: Stamp, precision: u8) -> String {
    crate::format_dates::avec(|f| match f {
        Some(f) => f.ecrire_stamp(s, precision),
        None => fmt_stamp_iso(s, precision),
    })
}

/// Instant vers « AAAA-MM-JJ HH:MM:SS,fffffff », quel que soit le format réglé.
pub fn fmt_stamp_iso(s: Stamp, precision: u8) -> String {
    let base = fmt_time_iso(s.secs);
    let p = precision.min(9) as usize;
    if p == 0 {
        return base;
    }
    let frac = format!("{:09}", s.nanos);
    format!("{base},{}", &frac[..p])
}

/// Date affichable avec sa base : « … UTC », ou « … (heure locale, fuseau inconnu) ».
pub fn fmt_stamp_basis(s: Stamp, precision: u8, basis: TimeBasis) -> String {
    match basis {
        TimeBasis::Utc => format!("{} UTC", fmt_stamp(s, precision)),
        TimeBasis::Local => trf!("{} (heure locale, fuseau inconnu)", "{} (local time, time zone unknown)", fmt_stamp(s, precision)),
    }
}

/// Secondes Unix à montrer, au format des dates réglé (`format_dates`) ; par
/// défaut « AAAA-MM-JJ HH:MM:SS ». Ce qu'un programme relit, trie comme du
/// texte ou découpe s'écrit avec `fmt_time_iso`.
pub fn fmt_time(t: i64) -> String {
    crate::format_dates::avec(|f| match f {
        Some(f) => f.ecrire(t),
        None => fmt_time_iso(t),
    })
}

/// Secondes Unix vers « AAAA-MM-JJ HH:MM:SS », quel que soit le format réglé.
pub fn fmt_time_iso(t: i64) -> String {
    let (y, m, d, h, mi, s) = crate::format_dates::civil(t);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

pub fn fmt_size(n: u64) -> String {
    // En anglais : B, KiB… et le point décimal ; en français : o, Kio… et la virgule.
    let anglais = crate::langue::anglais();
    let u: [&str; 5] = if anglais { ["B", "KiB", "MiB", "GiB", "TiB"] } else { ["o", "Kio", "Mio", "Gio", "Tio"] };
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < u.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} {}", u[0])
    } else if anglais {
        format!("{v:.1} {}", u[i])
    } else {
        format!("{v:.1} {}", u[i]).replace('.', ",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lecture d'un fichier très fragmenté (P3 de la revue du 27 décembre) : la
    /// recherche par dichotomie rend, à toute position, ce que rend le parcours
    /// de la liste depuis son début : contenu, octets de remplacement, lacunes
    /// connues, octets résiduels.
    #[test]
    fn extents_cherches_par_dichotomie() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut hasard = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let support: Vec<u8> = (0..200_000).map(|_| hasard(256) as u8).collect();
        let src: Source = Arc::new(crate::source::MemSource(Arc::from(support)));
        // Extents pleins, vides, creux, non écrits, perdus, et au-delà de la fin du support.
        let runs: Vec<Run> = (0..700)
            .map(|_| match hasard(10) {
                0 => Run { offset: 0, len: hasard(900), sparse: true },
                1 => Run { offset: 1 + hasard(190_000), len: hasard(900), sparse: true },
                2 => Run { offset: LOST, len: hasard(900), sparse: true },
                3 => Run { offset: 199_800, len: hasard(900), sparse: false },
                4 => Run { offset: 5, len: 0, sparse: false },
                _ => Run { offset: hasard(190_000), len: hasard(900), sparse: false },
            })
            .collect();
        let physiques: Vec<Run> = runs.iter().map(|r| Run { sparse: r.sparse && !r.is_unwritten(), ..*r }).collect();
        let total = runs_len(&runs);
        let mut cat = Catalog::new();
        let mut n = Node::dir(ROOT, "f", Status::Allocated);
        (n.is_dir, n.size, n.data) = (false, total + 1000, DataLoc::Runs(runs.clone().into()));
        let id = cat.add(n);
        cat.finish();
        let vol = Arc::new(Volume {
            index: 0, naming: Default::default(), offset: 0, len: src.len(), part_type: String::new(), part_name: String::new(), fs: FsKind::Ntfs, label: String::new(), cluster_size: 512, source: src.clone(), catalog: cat,
            free_runs: Arc::from(vec![]), notes: Vec::new(), external: None, encryption: None, container: None, unlock: None, params: Vec::new(),
        });
        assert_eq!((vol.data_len(id), vol.alloc_len(id)), (total, total));
        let alloues = AllocatedSource { volume: vol.clone(), id };
        for i in 0..3000 {
            let at = if i == 0 { 0 } else { hasard(total + 50) };
            let want = 1 + hasard(5000) as usize;
            let n = want.min(total.saturating_sub(at) as usize);
            for (liste, residuel) in [(&runs, false), (&physiques, true)] {
                let (mut a, mut b) = (vec![0xAAu8; want], vec![0xAAu8; want]);
                let (lu, manque) = crate::source::count_filled(|| if residuel { vol.read_node_alloc(id, at, &mut a) } else { vol.read_node(id, at, &mut a) }.unwrap());
                let (attendu, manque2) = crate::source::count_filled(|| read_runs(src.as_ref(), liste, at, &mut b[..n]).unwrap());
                assert_eq!((lu, manque), (attendu, manque2), "{at} {want} {residuel}");
                assert!(a == b, "{at} {want} {residuel}");
            }
            let (n, au_dela) = (n as u64, (at + want as u64).min(total + 1000).saturating_sub(at.max(total)));
            assert_eq!(vol.missing_range(id, at, want as u64), runs_missing(src.as_ref(), &runs, at, n) + au_dela);
            if at < total {
                assert_eq!(alloues.missing(at, n), runs_missing(src.as_ref(), &physiques, at, n));
            }
        }
    }

    #[test]
    fn boucles_et_parents_inexistants_rattaches_a_la_racine() {
        let mut cat = Catalog::new();
        let a = cat.add(Node::dir(ROOT, "a", Status::Allocated));
        let b = cat.add(Node::dir(a, "b", Status::Allocated));
        // c et d se désignent l'un l'autre (dossiers effacés puis réutilisés).
        let c = cat.add(Node::dir(0, "c", Status::Deleted));
        let d = cat.add(Node::dir(c, "d", Status::Deleted));
        cat.nodes[c as usize].parent = d;
        let lost = cat.add(Node::dir(9999, "perdu", Status::Deleted));
        let me = cat.add(Node::dir(0, "moi", Status::Deleted));
        cat.nodes[me as usize].parent = me;
        cat.finish();
        assert_eq!(cat.path(b), "/a/b");
        assert_eq!(cat.nodes[lost as usize].parent, ROOT);
        assert_eq!(cat.nodes[me as usize].parent, ROOT);
        // Un seul maillon de la boucle est rattaché : l'autre reste sous lui.
        let (pc, pd) = (cat.path(c), cat.path(d));
        assert!(pc == "/d/c" && pd == "/d" || pc == "/c" && pd == "/c/d", "{pc} {pd}");
        // Chaque élément figure une fois et une seule dans l'index des enfants.
        let mut seen: Vec<u32> = cat.children.iter().flatten().copied().collect();
        seen.sort();
        assert_eq!(seen, (1..cat.nodes.len() as u32).collect::<Vec<_>>());
    }

    #[test]
    fn profondeur_extravagante_bornee() {
        let mut cat = Catalog::new();
        let mut parent = ROOT;
        for i in 0..2000 {
            parent = cat.add(Node::dir(parent, format!("n{i}"), Status::Allocated));
        }
        cat.finish();
        // Le chemin reste calculable et borné.
        assert!(cat.path(parent).matches('/').count() <= 512);
    }

    #[test]
    fn tri_dossiers_puis_noms_sans_casse() {
        let mut cat = Catalog::new();
        let mut f = Node::dir(ROOT, "b.txt", Status::Allocated);
        f.is_dir = false;
        cat.add(f);
        cat.add(Node::dir(ROOT, "Zeta", Status::Allocated));
        let mut g = Node::dir(ROOT, "A.txt", Status::Allocated);
        g.is_dir = false;
        cat.add(g);
        cat.add(Node::dir(ROOT, "alpha", Status::Allocated));
        cat.finish();
        let names: Vec<&str> = cat.children(ROOT).iter().map(|&i| cat.nodes[i as usize].name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zeta", "A.txt", "b.txt"]);
    }
}

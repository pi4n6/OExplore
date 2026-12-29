//! Moteur d'OExplore : tout ce qui ne dépend pas de l'interface.
//!
//! Couches, de bas en haut : `source` (images dd, E01, AFF4) et `device`
//! (disque, volume ou dossier du poste, lus en direct) → `volume` (MBR, GPT,
//! APM, signatures de systèmes de fichiers) → `fs` (NTFS, FAT, exFAT, ext,
//! HFS+, APFS et ses conteneurs) → `catalog` (modèle commun) → `sig`,
//! `entropy`, `hash`, `carve`. `cipher` déchiffre ce qu'un secret fourni par
//! l'utilisateur permet d'ouvrir (FileVault sur APFS). `container` extrait
//! les objets enfants des fichiers conteneurs (archives, fichiers OLE, flux
//! compressés) ; `office` lit le texte des documents bureautiques ;
//! `browser` reconnaît les fichiers des navigateurs et en tire l'historique,
//! les favoris, les favicons, les téléchargements et les cookies. `os`
//! reconnaît le système installé (Windows, Linux, macOS) et en analyse les
//! artefacts : comptes, exécution de programmes, fichiers récents, réseau,
//! périphériques, persistance, journaux. `p2p` lit les fichiers des
//! logiciels de partage pair à pair (torrents, reprises des clients
//! BitTorrent, fichiers d'eMule et de Kademlia).
//! À part, `logical` lit un dossier à travers le système d'exploitation,
//! sans rien en dessous : c'est la voie pour un volume chiffré déverrouillé.
//! `texte` tire le texte des fichiers, et `index` le range pour la recherche
//! dans le contenu sans relire la preuve.
//! `langue` : textes montrés en français ou en anglais (macros `tr!`, `trf!`,
//! `trm!`, déclarées en premier pour servir à tous les modules).

#[macro_use]
pub mod langue;
pub mod aff4;
pub mod browser;
mod avance;
pub mod carve;
pub mod catalog;
pub mod cipher;
pub mod container;
pub mod crypto;
pub mod csv;
pub mod device;
mod e01;
pub mod ecriture;
pub mod entropy;
pub mod export;
pub mod format_dates;
pub mod fs;
pub mod fsinfo;
pub mod garde;
pub mod geometry;
pub mod hash;
pub mod index;
mod ldm;
pub mod limits;
pub mod logical;
pub mod luks;
pub mod office;
pub mod os;
pub mod p2p;
pub mod search;
pub mod sig;
pub mod source;
pub mod texte;
pub mod vdisk;
pub mod volume;

pub use logical::open_logical;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};

use catalog::{Catalog, ContainerInfo, DataLoc, FsScan, Naming, Node, Status, Volume, F_HIDDEN, F_RAW_AREA, ROOT};
use source::{Cancellable, ImageFormat, Source, StoredHash, SubSource, Verify};
use volume::{FsKind, Scheme};

pub const UNALLOCATED_NAME: &str = "$Non alloué";

/// Version du moteur et commit dont il est issu : « 0.2.0 (a1b2c3d4e5f6) ».
pub fn version() -> String {
    let commit = match env!("OEXPLORE_COMMIT") {
        "commit inconnu" => tr!("commit inconnu", "unknown commit"),
        c => c,
    };
    format!("{} ({commit})", env!("CARGO_PKG_VERSION"))
}

/// Conseil donné quand la lecture en bas niveau d'un dossier échoue.
fn logical_hint() -> &'static str {
    tr!("pour lire ses fichiers malgré tout, ouvrez le dossier en mode logique : le système les lit et les déchiffre, \
     mais sans fichiers effacés ni espace non alloué", "to read its files anyway, open the folder in logical mode: the system reads and decrypts them, but without deleted files or unallocated space")
}

/// Une image ouverte : la preuve et tout ce qu'on y a reconnu.
pub struct Evidence {
    /// Fichier image, ou périphérique lu en direct (`/dev/sdb`, `\\.\C:`).
    pub path: PathBuf,
    pub format: ImageFormat,
    pub source: Source,
    pub scheme: Scheme,
    pub volumes: Vec<Arc<Volume>>,
    pub meta: Vec<(String, String)>,
    /// Chiffrement constaté au niveau du disque (chargeur TrueCrypt ou VeraCrypt).
    pub disk_encryption: Option<crypto::Encryption>,
    /// Dossier du poste demandé à l'ouverture, retrouvé dans le catalogue.
    pub focus: Option<Focus>,
    /// Empreintes de la preuve enregistrées par l'outil d'acquisition (E01, AFF4).
    pub stored_hashes: Vec<StoredHash>,
    /// Secteurs que l'outil d'acquisition n'a pas pu lire : (premier, nombre).
    pub acquisition_errors: Vec<(u64, u64)>,
    /// Anomalies à signaler dès l'ouverture : image tronquée, série de segments
    /// incomplète, erreurs d'acquisition…
    pub warnings: Vec<String>,
    /// Vérification d'intégrité propre au format (AFF4 : empreintes stockées
    /// des flux, des blocs, de la carte et de l'image), en plus de la
    /// comparaison des empreintes de l'image entière.
    pub verifier: Option<Arc<dyn Verify>>,
    /// Ce que la preuve ou le support dit du disque : taille de secteur,
    /// géométrie CHS, type de support… Chaque valeur avec sa source.
    pub disk: geometry::Disk,
}

/// Le dossier que l'utilisateur a demandé à lire en bas niveau.
#[derive(Clone)]
pub struct Focus {
    /// Chemin du dossier tel que le système d'exploitation le présente.
    pub path: PathBuf,
    /// Volume et nœud correspondants dans ce qui a été lu sur le périphérique.
    pub volume: usize,
    pub node: u32,
}

impl Evidence {
    /// Vrai pour un périphérique lu en direct ou un dossier en mode logique :
    /// contrairement à une image, leur contenu peut changer pendant l'analyse.
    pub fn is_live(&self) -> bool {
        matches!(self.format, ImageFormat::Device | ImageFormat::Logical)
    }

    /// Fichiers qui forment la preuve : segments, extents… (`path` compris).
    /// Aucun ne doit être écrasé (voir `garde`).
    pub fn files(&self) -> Vec<PathBuf> {
        source::evidence_files(&self.path, self.format)
    }

    /// Vrai pour un dossier lu en mode logique : pas de support brut derrière.
    pub fn is_logical(&self) -> bool {
        self.format == ImageFormat::Logical
    }

    /// Vrai quand c'est un dossier du poste qui est ouvert : en mode logique, ou
    /// en bas niveau quand le volume qui le porte est lu seul (sans table de
    /// partitions). Il n'y a alors pas de partition à nommer.
    pub fn is_folder(&self) -> bool {
        self.is_logical() || (self.focus.is_some() && self.scheme == Scheme::None)
    }

    /// Vrai s'il y a un support brut à hacher ou à parcourir pour le carving :
    /// ni dossier en mode logique, ni conteneur de fichiers logiques (AFF4-L).
    pub fn has_raw_image(&self) -> bool {
        !matches!(self.format, ImageFormat::Logical | ImageFormat::Aff4Logical)
    }

    /// Nom court pour un titre : nom du fichier image, ou chemin du périphérique
    /// (qui n'a pas de « nom de fichier » sous Windows).
    pub fn title(&self) -> String {
        match self.path.file_name() {
            Some(name) if !self.is_live() => name.to_string_lossy().into_owned(),
            _ => self.path.display().to_string(),
        }
    }

    /// Copie de la preuve avec d'autres volumes (même nombre, même ordre) :
    /// les clés (volume, nœud) déjà distribuées gardent leur sens tant que les
    /// nouveaux catalogues prolongent les anciens.
    pub fn with_volumes(&self, volumes: Vec<Arc<Volume>>) -> Evidence {
        Evidence {
            path: self.path.clone(),
            format: self.format,
            source: self.source.clone(),
            scheme: self.scheme,
            volumes,
            meta: self.meta.clone(),
            disk_encryption: self.disk_encryption.clone(),
            focus: self.focus.clone(),
            stored_hashes: self.stored_hashes.clone(),
            acquisition_errors: self.acquisition_errors.clone(),
            warnings: self.warnings.clone(),
            verifier: self.verifier.clone(),
            disk: self.disk.clone(),
        }
    }

    /// Ouvre un volume chiffré avec un mot de passe ou une clé de secours.
    /// Rend une nouvelle preuve où ce volume est remplacé par son contenu
    /// déchiffré ; la preuve elle-même n'est pas modifiée, et les clés
    /// (volume, nœud) des autres volumes restent valables.
    pub fn unlock(&self, index: usize, secret: &str, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<Evidence> {
        let vol = self.volumes.get(index).ok_or_else(|| trm!(anyhow!("volume inexistant", "nonexistent volume")))?;
        let opener = vol.unlock.as_ref().ok_or_else(|| trm!(anyhow!("ce volume n'est pas verrouillé", "this volume is not locked")))?;
        let unlocked = catch_unwind(AssertUnwindSafe(|| opener.unlock(secret, cancel, progress))).map_err(|_| trm!(anyhow!("analyse interrompue : structure incohérente", "analysis interrupted: inconsistent structure")))??;
        let mut fresh = unlocked_volume(vol, unlocked);
        finish_volume(&mut fresh);
        let mut volumes = self.volumes.clone();
        volumes[index] = Arc::new(fresh);
        Ok(self.with_volumes(volumes))
    }
}

/// Volume déverrouillé : même place dans l'image, nouveau contenu (reste à
/// le compléter par `finish_volume`).
fn unlocked_volume(vol: &Volume, unlocked: catalog::Unlocked) -> Volume {
    let catalog::Unlocked { scan, source, fs } = unlocked;
    let mut fresh = Volume {
            index: vol.index,
            naming: vol.naming,
            offset: vol.offset,
            len: vol.len,
            part_type: vol.part_type.clone(),
            part_name: vol.part_name.clone(),
            fs: fs.unwrap_or(vol.fs),
            label: String::new(),
            cluster_size: 0,
            source: source.unwrap_or_else(|| vol.source.clone()),
            catalog: Catalog::new(),
            free_runs: Arc::from(Vec::new()),
            notes: Vec::new(),
            external: None,
            encryption: vol.encryption.clone(),
            container: vol.container.clone(),
            unlock: None,
            params: Vec::new(),
        };
    apply_scan(&mut fresh, scan);
    // Le contenu déchiffré a son propre système de fichiers (LUKS) : ses paramètres.
    let (fs, source) = (fresh.fs, fresh.source.clone());
    fresh.params = shielded(params_unreadable(), &mut fresh.notes, Vec::new(), || fsinfo::describe(fs, source.as_ref()));
    fresh
}

/// Lecture annexe faite pendant l'ouverture, hors de l'analyse du système de
/// fichiers (qui a sa propre protection) : table de partitions, paramètres
/// d'un secteur d'amorçage, taille déclarée, présomption de chiffrement. Une
/// structure piégée qui la ferait paniquer ne fait pas échouer l'ouverture de
/// toute la preuve : la lecture rend `fallback`, et `message` est ajouté à
/// `notes` (notes du volume, ou avertissements de la preuve).
fn shielded<T>(message: &str, notes: &mut Vec<String>, fallback: T, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            notes.push(message.to_string());
            fallback
        }
    }
}

fn encryption_unreadable() -> &'static str {

    tr!("Recherche d'un chiffrement du volume : structure incohérente, lecture abandonnée.", "Search for a volume encryption: inconsistent structure, reading abandoned.")

}

fn params_unreadable() -> &'static str {

    tr!("Paramètres du système de fichiers (secteur d'amorçage ou superbloc) : structure incohérente, lecture abandonnée.", "File system parameters (boot sector or superblock): inconsistent structure, reading abandoned.")

}

/// Étape en cours, pour l'affichage : (libellé, fait, total).
pub type Progress<'a> = &'a (dyn Fn(&str, u64, u64) + Sync);

fn open_folder_with(folder: &Path, progress: Progress, cancel: &Arc<AtomicBool>) -> Result<Evidence> {
    progress(tr!("Recherche du volume qui porte le dossier", "Searching for the volume holding the folder"), 0, 0);
    let place = device::locate(folder)?;
    let mut ev = open_evidence_cancellable(&place.device, &[], progress, cancel.clone())
        .with_context(|| trf!("lecture du volume {} qui porte {} ({LOGICAL_HINT})", "reading of volume {} holding {} ({LOGICAL_HINT})", place.device.display(), folder.display(), LOGICAL_HINT = logical_hint()))?;
    let found = ev.volumes.iter().enumerate().find_map(|(i, v)| {
        let node = v.catalog.find_path(&place.inner)?;
        v.node(node).is_dir.then_some((i, node))
    });
    ev.meta.push((tr!("Dossier demandé", "Requested folder").into(), trf!("{} (volume monté sur {})", "{} (volume mounted on {})", folder.display(), place.mount)));
    match found {
        Some((volume, node)) => ev.focus = Some(Focus { path: folder.to_path_buf(), volume, node }),
        // Rien de parcouru : inutile d'ouvrir un volume où le dossier ne peut pas apparaître.
        None if ev.volumes.iter().all(|v| v.catalog.nodes.len() <= 1) => {
            let what = match ev.volumes.first() {
                Some(v) if v.encryption.is_some() => tr!("est chiffré", "is encrypted").to_string(),
                Some(v) if !v.fs.is_parsed() => trf!("est en {}, qu'OExplore ne sait pas encore parcourir", "is in {}, which OExplore cannot browse yet", v.fs.label()),
                Some(v) => v.notes.first().cloned().unwrap_or_else(|| tr!("n'a pas pu être analysé", "could not be analyzed").into()),
                None => tr!("est vide", "is empty").to_string(),
            };
            trm!(bail!("le volume {} qui porte {} {what}. {LOGICAL_HINT}", "the volume {} holding {} {what}. {LOGICAL_HINT}", place.device.display(), folder.display(), LOGICAL_HINT = logical_hint()));
        }
        // Dossier créé à l'instant et pas encore écrit sur le disque, par exemple.
        None => ev.meta.push((tr!("Attention", "Warning").into(), trf!("{} n'a pas été retrouvé dans l'arborescence lue sur le disque", "{} was not found in the tree read on the disk", place.inner))),
    }
    Ok(ev)
}

/// Ouvre une preuve : fichier image, périphérique du poste (`/dev/sdb`,
/// `\\.\PhysicalDrive1`, `\\.\C:`), ou dossier à lire en bas niveau.
pub fn open_evidence(path: &Path, progress: Progress) -> Result<Evidence> {
    open_evidence_with(path, &[], progress)
}

/// Complète un volume avec ce que son analyseur a produit.
fn apply_scan(vol: &mut Volume, mut scan: FsScan) {
    // ext, APFS et HFS+ n'ont pas (ou pas seulement) d'attribut « caché » : la
    // convention est le nom en « .xxx ». NTFS et FAT ont leur propre attribut.
    if matches!(vol.fs, FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 | FsKind::Apfs | FsKind::HfsPlus) {
        for n in scan.catalog.nodes.iter_mut().filter(|n| n.status != Status::Virtual && n.name.starts_with('.')) {
            n.flags |= F_HIDDEN;
        }
    }
    vol.catalog = scan.catalog;
    vol.label = scan.label;
    vol.cluster_size = scan.cluster_size;
    vol.free_runs = scan.free_runs.into();
    vol.notes.append(&mut scan.notes);
    vol.external = scan.external;
    if scan.encryption.is_some() {
        vol.encryption = scan.encryption;
    }
}

/// Espace non alloué exposé comme un fichier : consultable en hexadécimal,
/// mesurable en entropie, et point de départ du carving.
fn finish_volume(vol: &mut Volume) {
    if !vol.free_runs.is_empty() {
        let mut node = Node::dir(ROOT, UNALLOCATED_NAME, Status::Virtual);
        node.is_dir = false;
        node.flags = F_RAW_AREA;
        node.size = catalog::runs_len(&vol.free_runs);
        node.data = DataLoc::Runs(vol.free_runs.clone());
        vol.catalog.add(node);
    }
    vol.catalog.finish();
}

/// Comme `open_evidence`, en essayant `secrets` (mots de passe, clés de
/// secours) sur les volumes chiffrés qui peuvent s'ouvrir ainsi.
pub fn open_evidence_with(path: &Path, secrets: &[String], progress: Progress) -> Result<Evidence> {
    open_evidence_cancellable(path, secrets, progress, Arc::new(AtomicBool::new(false)))
}

/// Comme `open_evidence_with`, interruptible : dès que `cancel` est levé, toute
/// lecture de la preuve échoue, les analyseurs s'arrêtent et l'ouverture
/// rend une erreur. Une panique hors des analyseurs (table de partitions,
/// détection du chiffrement) devient elle aussi une erreur.
pub fn open_evidence_cancellable(path: &Path, secrets: &[String], progress: Progress, cancel: Arc<AtomicBool>) -> Result<Evidence> {
    let result = catch_unwind(AssertUnwindSafe(|| open_inner(path, secrets, progress, &cancel)))
        .unwrap_or_else(|_| Err(trm!(anyhow!("structure incohérente : l'ouverture a été interrompue", "inconsistent structure: the opening was interrupted"))));
    if cancel.load(Ordering::Relaxed) {
        trm!(bail!("ouverture annulée par l'utilisateur", "opening canceled by the user"));
    }
    result
}

fn open_inner(path: &Path, secrets: &[String], progress: Progress, cancel: &Arc<AtomicBool>) -> Result<Evidence> {
    // Un dossier est lu en bas niveau, sauf s'il est un volume AFF4 (« AFF4 Directory »).
    if !device::is_device(path) && path.is_dir() && !aff4::is_aff4(path) {
        return open_folder_with(path, progress, cancel);
    }
    progress(tr!("Ouverture de l'image", "Opening the image"), 0, 0);
    let opened = source::open_image_with(path, secrets)?;
    evidence_from_opened(path, opened, secrets, progress, cancel)
}

/// Preuve formée à partir d'une source déjà ouverte : disque ou volume lu à travers `source`
/// (un fichier image rangé dans une autre preuve, par exemple). `label` ne sert qu'à nommer la preuve.
pub fn evidence_from_source(label: &Path, source: Source, format: ImageFormat, meta: Vec<(String, String)>, warnings: Vec<String>, progress: Progress, cancel: &Arc<AtomicBool>) -> Result<Evidence> {
    let opened = source::Opened { source, format, meta, stored_hashes: Vec::new(), acquisition_errors: Vec::new(), warnings, verifier: None, extra_volumes: Vec::new(), disk: Default::default() };
    catch_unwind(AssertUnwindSafe(|| evidence_from_opened(label, opened, &[], progress, cancel))).unwrap_or_else(|_| Err(trm!(anyhow!("structure incohérente : l'ouverture a été interrompue", "inconsistent structure: the opening was interrupted"))))
}

fn evidence_from_opened(path: &Path, mut opened: source::Opened, secrets: &[String], progress: Progress, cancel: &Arc<AtomicBool>) -> Result<Evidence> {
    let src: Source = Arc::new(Cancellable { inner: opened.source, cancel: cancel.clone() });
    let mut meta = opened.meta;
    let mut warnings = opened.warnings;
    if opened.format == ImageFormat::Device {
        meta.push((
            tr!("Lecture directe", "Direct reading").into(),
            tr!("support du poste, ouvert en lecture seule. S'il est monté, son contenu peut changer pendant l'analyse : pour une preuve, travaillez sur une image.", "medium of this computer, opened read-only. If it is mounted, its content may change during the analysis: for evidence, work on an image.").into(),
        ));
    }
    // Disque virtuel dont les tables sont lues à la demande (VMDK, QCOW2) : ses
    // lacunes sont cherchées une fois, ici, pendant l'ouverture plutôt qu'au
    // premier affichage de la colonne « Intégrité ».
    shielded(tr!("Tables du disque virtuel : structure incohérente, lecture abandonnée.", "Virtual disk tables: inconsistent structure, reading abandoned."), &mut warnings, 0, || src.missing(0, 1));
    progress(tr!("Lecture de la table de partitions", "Reading the partition table"), 0, 0);
    // Conteneur de fichiers logiques : pas de disque, ses volumes sont déjà formés.
    // Table illisible au point de faire paniquer sa lecture : l'image est lue comme un seul volume.
    // La taille de secteur que le format ou le support a dite : une table MBR compte en cette unité.
    let known_sector = opened.disk.sector.as_ref().map(|s| s.0 as u64);
    let whole = || volume::Partitions {
        scheme: Scheme::None,
        parts: vec![volume::PartEntry { offset: 0, len: src.len(), type_desc: tr!("image entière", "whole image").into(), name: String::new() }],
        unit: known_sector.unwrap_or(512),
        notes: Vec::new(),
    };
    let table = if opened.format == ImageFormat::Aff4Logical {
        volume::Partitions { scheme: Scheme::None, parts: Vec::new(), unit: 512, notes: Vec::new() }
    } else {
        shielded(
            tr!("Table de partitions : structure incohérente, lecture abandonnée. L'image est lue comme un seul volume ; elle reste consultable en hexadécimal et par le carving.", "Partition table: inconsistent structure, reading abandoned. The image is read as a single volume; it remains viewable in hexadecimal and by carving."),
            &mut warnings,
            whole(),
            || volume::read_partitions(src.as_ref(), known_sector),
        )
    };
    let volume::Partitions { scheme, parts, unit, notes } = table;
    warnings.extend(notes);
    // Ce que la table de partitions dit du disque, quand le format n'en a rien dit.
    let mut disk = std::mem::take(&mut opened.disk);
    shielded(tr!("Géométrie de la table de partitions : structure incohérente, lecture abandonnée.", "Partition table geometry: inconsistent structure, reading abandoned."), &mut warnings, (), || {
        volume::table_geometry(src.as_ref(), scheme, unit, &mut disk)
    });

    // Support du poste lu en direct sans table de partitions (une clé USB `\\.\D:`, le
    // volume qui porte un dossier) : c'est un volume, pas une partition.
    let naming = if opened.format == ImageFormat::Device && scheme == Scheme::None { Naming::Volume } else { Naming::Partition };
    let mut volumes: Vec<Arc<Volume>> = Vec::new();
    // Étendues des partitions sur le disque : ce que l'une ne couvre pas peut être montré par une autre.
    let extents: Vec<(u64, u64)> = parts.iter().map(|p| (p.offset, p.offset.saturating_add(p.len))).collect();
    // Espaces laissés par un système de fichiers plus petit que sa partition :
    // ajoutés après tous les volumes, dont les rangs (affaires enregistrées) ne changent pas.
    let mut parts = std::collections::VecDeque::from(parts);
    let mut rank = 0usize;
    while let Some(p) = parts.pop_front() {
        let index = rank;
        rank += 1;
        if cancel.load(Ordering::Relaxed) {
            trm!(bail!("ouverture annulée par l'utilisateur", "opening canceled by the user"));
        }
        // Partition déclarée au-delà de la fin de l'image : acquisition incomplète.
        let end = p.offset.saturating_add(p.len);
        if end > src.len() {
            let missing = end - src.len().max(p.offset);
            warnings.push(trf!(
                "Partition {} : déclarée jusqu'à l'octet {end}, mais l'image s'arrête à l'octet {} ({} manquants). Image tronquée ? \
                 Ce qui se trouverait au-delà est illisible ; les fichiers concernés sont signalés « incomplets » (colonne Intégrité), à l'export et aux empreintes.", "Partition {}: declared up to byte {end}, but the image stops at byte {} ({} missing). Truncated image? What would lie beyond is unreadable; the files concerned are reported “incomplete” (Integrity column), on export and in hashes.",
                index + 1,
                src.len(),
                catalog::fmt_size(missing)
            ));
        }
        let vsrc: Source = Arc::new(SubSource::new(src.clone(), p.offset, p.len));
        // Ce que les lectures annexes du volume n'ont pas pu lire : notes du volume.
        let mut early: Vec<String> = Vec::new();
        let fs_kind = shielded(tr!("Reconnaissance du système de fichiers : structure incohérente, lecture abandonnée.", "File system recognition: inconsistent structure, reading abandoned."), &mut early, FsKind::Unknown, || {
            if scheme == Scheme::None {
                volume::detect_fs(vsrc.as_ref())
            } else {
                volume::detect_fs_partition(vsrc.as_ref())
            }
        });
        // Système de fichiers plus grand que ce qui reste du volume : même anomalie.
        let declared = shielded(tr!("Taille déclarée par le système de fichiers : structure incohérente, lecture abandonnée.", "Size declared by the file system: inconsistent structure, reading abandoned."), &mut early, None, || {
            volume::declared_fs_len(fs_kind, vsrc.as_ref())
        });
        if let Some(declared) = declared {
            if declared > vsrc.len() && end <= src.len() {
                warnings.push(trf!(
                    "{} : le système de fichiers {} déclare {} octets, mais le volume n'en contient que {} ({} manquants). Volume tronqué ?", "{}: the {} file system declares {} bytes, but the volume only contains {} ({} missing). Truncated volume?",
                    naming.lead(index),
                    fs_kind.label(),
                    declared,
                    vsrc.len(),
                    catalog::fmt_size(declared - vsrc.len())
                ));
            }
        }
        if let Some(own) = extents.get(index) {
            let others: Vec<(u64, u64)> = extents.iter().enumerate().filter(|&(i, e)| i != index && e != own).map(|(_, e)| *e).collect();
            let found = shielded(tr!("Recherche d'un espace après le système de fichiers : structure incohérente, lecture abandonnée.", "Search for a space after the file system: inconsistent structure, reading abandoned."), &mut early, Vec::new(), || {
                volume::uncovered(fs_kind, vsrc.as_ref(), index + 1, p.offset, &others)
            });
            for zone in found {
                // La même zone, vue par une partition et par le support entier : une fois suffit.
                if !parts.iter().any(|q| q.offset == zone.offset && q.len == zone.len) {
                    parts.push_back(zone);
                }
            }
        }
        // « image entière » ne convient pas à un périphérique sans table de partitions.
        let part_type = if opened.format == ImageFormat::Device && scheme == Scheme::None { tr!("support entier", "whole medium").to_string() } else { p.type_desc };
        // Paramètres du secteur d'amorçage ou du superbloc, pour l'affichage.
        let params = shielded(params_unreadable(), &mut early, Vec::new(), || fsinfo::describe(fs_kind, vsrc.as_ref()));
        let make = || Volume {
            index,
            naming,
            offset: p.offset,
            len: p.len,
            part_type: part_type.clone(),
            part_name: p.name.clone(),
            fs: fs_kind,
            label: String::new(),
            cluster_size: 0,
            source: vsrc.clone(),
            catalog: Catalog::new(),
            free_runs: Arc::from(Vec::new()),
            notes: early.clone(),
            external: None,
            encryption: None,
            container: None,
            unlock: None,
            params: params.clone(),
        };

        // ---- conteneur APFS : un volume par membre, plus le conteneur lui-même
        if fs_kind == FsKind::Apfs {
            let step = |s: &str, d: u64, t: u64| progress(&trf!("{} : {s}", "{}: {s}", naming.lead(index)), d, t);
            match catch_unwind(AssertUnwindSafe(|| fs::apfs::scan_container(&vsrc, secrets, &step))) {
                Ok(Ok(c)) => {
                    let count = c.members.len();
                    for (i, m) in c.members.into_iter().enumerate() {
                        let mut vol = make();
                        vol.container = Some(ContainerInfo { kind: "APFS", member: Some(i), count, role: m.role });
                        vol.unlock = m.unlock;
                        vol.notes.push(tr!("Volume d'un conteneur APFS : l'espace libre, commun à tous ses volumes, est rattaché à l'entrée du conteneur (c'est là que se lance le carving).", "Volume of an APFS container: the free space, shared by all its volumes, is attached to the container entry (this is where carving is started).").into());
                        apply_scan(&mut vol, m.scan);
                        finish_volume(&mut vol);
                        volumes.push(Arc::new(vol));
                    }
                    let mut whole = make();
                    whole.container = Some(ContainerInfo { kind: "APFS", member: None, count, role: String::new() });
                    whole.cluster_size = c.block_size;
                    whole.free_runs = c.free_runs.into();
                    whole.notes = c.notes;
                    finish_volume(&mut whole);
                    volumes.push(Arc::new(whole));
                }
                Ok(Err(e)) => {
                    let mut vol = make();
                    vol.notes.push(trf!("Analyse APFS impossible : {e:#}", "APFS analysis impossible: {e:#}"));
                    finish_volume(&mut vol);
                    volumes.push(Arc::new(vol));
                }
                Err(_) => {
                    let mut vol = make();
                    vol.notes.push(tr!("Analyse APFS interrompue : structure incohérente.", "APFS analysis interrupted: inconsistent structure.").into());
                    finish_volume(&mut vol);
                    volumes.push(Arc::new(vol));
                }
            }
            continue;
        }

        let mut vol = make();
        vol.encryption = shielded(encryption_unreadable(), &mut vol.notes, None, || crypto::inspect_volume(vsrc.as_ref()));
        if fs_kind.is_parsed() {
            let step = trf!("{} : analyse {}", "{}: {} analysis", naming.lead(index), fs_kind.label());
            let report = |done: u64, total: u64| progress(&step, done, total);
            report(0, 0);
            // Un analyseur qui panique sur une image corrompue ne doit pas
            // faire tomber l'application : le volume reste consultable en brut.
            match catch_unwind(AssertUnwindSafe(|| fs::scan(fs_kind, &vsrc, &report))) {
                Ok(Ok(scan)) => apply_scan(&mut vol, scan),
                Ok(Err(e)) => vol.notes.push(trf!("Analyse {} impossible : {e:#}", "{} analysis impossible: {e:#}", fs_kind.label())),
                Err(_) => vol.notes.push(trf!("Analyse {} interrompue : structure incohérente.", "{} analysis interrupted: inconsistent structure.", fs_kind.label())),
            }
        } else {
            match fs_kind {
                FsKind::Unknown => {
                    vol.encryption = shielded(encryption_unreadable(), &mut vol.notes, None, || crypto::inspect_unknown(vsrc.as_ref()));
                    // Une présomption n'empêche rien : le volume se lit en hexadécimal et se fouille par carving.
                    vol.notes.push(if vol.encryption.is_none() {
                        tr!("Aucun système de fichiers reconnu. Le volume reste consultable en hexadécimal.", "No file system recognized. The volume remains viewable in hexadecimal.").into()
                    } else {
                        tr!("Aucun système de fichiers reconnu. Le volume reste consultable en hexadécimal, et le carving y reste possible.", "No file system recognized. The volume remains viewable in hexadecimal, and carving remains possible on it.").into()
                    });
                }
                FsKind::Luks => match luks::LuksUnlock::new(&vsrc, vol.encryption.clone()) {
                    Ok(opener) => {
                        let opener: Arc<dyn catalog::Unlock> = Arc::new(opener);
                        // Phrases de passe fournies à l'ouverture (`--mdp` de oexplore-cli) : essayées tout de suite.
                        let opened = secrets.iter().find_map(|s| catch_unwind(AssertUnwindSafe(|| opener.unlock(s, cancel.as_ref(), &|_, _| {}))).ok()?.ok());
                        match opened {
                            Some(unlocked) => vol = unlocked_volume(&vol, unlocked),
                            None => vol.unlock = Some(opener),
                        }
                    }
                    Err(e) => vol.notes.push(trf!("En-tête LUKS inexploitable : {e:#}. Le volume reste consultable en hexadécimal.", "Unusable LUKS header: {e:#}. The volume remains viewable in hexadecimal.")),
                },
                FsKind::BitLocker | FsKind::CoreStorage => {}
                other => vol.notes.push(trf!("{} est reconnu mais son arborescence n'est pas encore parcourue.", "{} is recognized but its tree is not browsed yet.", other.label())),
            }
        }
        finish_volume(&mut vol);
        volumes.push(Arc::new(vol));
    }
    // Volumes formés par le format (fichiers logiques d'un conteneur AFF4).
    for mut v in std::mem::take(&mut opened.extra_volumes) {
        (v.index, v.naming) = (volumes.len(), Naming::Volume);
        if v.catalog.children.is_empty() {
            v.catalog.finish();
        }
        volumes.push(Arc::new(v));
    }
    // Plusieurs volumes sans table de partitions (espace laissé après le système de
    // fichiers, plusieurs jeux de fichiers logiques) : un numéro les distingue.
    if volumes.iter().any(|v| v.index > 0) {
        for v in volumes.iter_mut().filter(|v| v.naming == Naming::Volume) {
            if let Some(v) = Arc::get_mut(v) {
                v.naming = Naming::Numbered;
            }
        }
    }
    // Disque système chiffré par TrueCrypt ou VeraCrypt : chargeur dans les premiers
    // secteurs (BIOS) ou dossier sur la partition EFI (UEFI).
    let disk_encryption = shielded(
        tr!("Recherche d'un chiffrement du disque (TrueCrypt, VeraCrypt) : structure incohérente, lecture abandonnée.", "Search for a disk encryption (TrueCrypt, VeraCrypt): inconsistent structure, reading abandoned."),
        &mut warnings,
        None,
        || {
            crypto::inspect_disk(src.as_ref()).or_else(|| {
                volumes.iter().find_map(|v: &Arc<Volume>| {
                    let cat = &v.catalog;
                    crypto::efi_veracrypt((1..cat.nodes.len() as u32).filter(|&i| cat.nodes[i as usize].is_dir).map(|i| cat.path(i)))
                })
            })
        },
    );
    for w in &warnings {
        meta.push((tr!("Attention", "Warning").into(), w.clone()));
    }
    Ok(Evidence {
        path: path.to_path_buf(),
        format: opened.format,
        source: src,
        scheme,
        volumes,
        meta,
        disk_encryption,
        focus: None,
        stored_hashes: opened.stored_hashes,
        acquisition_errors: opened.acquisition_errors,
        warnings,
        verifier: opened.verifier,
        disk,
    })
}

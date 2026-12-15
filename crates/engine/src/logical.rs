//! Mode logique : un dossier lu à travers le système d'exploitation, fichier
//! par fichier, comme le ferait n'importe quel programme.
//!
//! C'est le seul moyen de lire un volume chiffré (FileVault, BitLocker, LUKS)
//! sur une machine déverrouillée : le système déchiffre à la volée. Le prix :
//! on ne voit que ce que le système montre. Ni fichiers effacés, ni espace non
//! alloué, ni carving, ni métadonnées internes du système de fichiers.
//!
//! Rien n'est écrit. Les fichiers sont ouverts en lecture seule et, sous Linux,
//! sans mise à jour de leur date de dernier accès quand le système l'autorise.
//! Les dossiers, eux, sont parcourus comme le fait tout programme : sur un
//! volume monté en écriture, leur date de dernier accès peut changer (aucun
//! système ne permet de l'éviter à la lecture d'un dossier). Les dates sont
//! relevées pendant le parcours, avant toute lecture du contenu.
//! Les liens symboliques ne sont pas suivis et les autres volumes montés sous
//! le dossier ne sont pas parcourus : ils sont signalés dans les notes.

use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::catalog::{Catalog, DataLoc, ExternalData, Node, Stamp, Status, Volume, F_SYMLINK, ROOT};
#[cfg(windows)]
use crate::catalog::F_ADS;
use crate::source::{ImageFormat, ImageSource, Source};
use crate::volume::{FsKind, Scheme};
use crate::{Evidence, Progress};

/// En mode logique, il n'y a pas de support brut : cette source est vide.
struct NoRaw;

impl ImageSource for NoRaw {
    fn len(&self) -> u64 {
        0
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

/// Lecture des fichiers par le système. La clé d'un nœud est l'indice de son
/// chemin dans `paths` : un nom qui n'est pas de l'UTF-8 valide est conservé tel quel.
struct Files {
    paths: Vec<PathBuf>,
    /// Derniers fichiers ouverts : la vue hexadécimale et les empreintes lisent
    /// par morceaux. Le verrou ne sert qu'à les retrouver : la lecture se fait
    /// à une position donnée, hors verrou, et plusieurs fils lisent en même temps.
    open: Mutex<Vec<(usize, Arc<File>)>>,
}

/// Fichiers gardés ouverts, au plus (un par fil de traitement, et l'affichage).
const OPEN_FILES: usize = 16;

fn open_read_only(path: &Path) -> io::Result<File> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOATIME : la lecture ne change pas la date de dernier accès. Refusé
        // pour un fichier dont on n'est pas propriétaire, sauf en administrateur.
        const O_NOATIME: i32 = 0o1_000_000;
        if let Ok(f) = fs::OpenOptions::new().read(true).custom_flags(O_NOATIME).open(path) {
            return Ok(f);
        }
    }
    File::open(path)
}

impl ExternalData for Files {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let index: usize = key.parse().map_err(|_| io::Error::other(tr!("clé de fichier invalide", "invalid file key")))?;
        let path = self.paths.get(index).ok_or_else(|| io::Error::other(tr!("fichier inconnu", "unknown file")))?;
        let cached = {
            let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            open.iter().find(|(i, _)| *i == index).map(|(_, f)| f.clone())
        };
        let file = match cached {
            Some(f) => f,
            None => {
                let f = Arc::new(open_read_only(path)?);
                let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
                if open.len() >= OPEN_FILES {
                    open.remove(0);
                }
                open.push((index, f.clone()));
                f
            }
        };
        crate::source::read_file_at(&file, offset, buf)
    }
    /// Lu par le système du poste, en entier : rien ne manque d'avance.
    fn missing(&self, _key: &str, _offset: u64, _len: u64) -> u64 {
        0
    }
}

/// Date du système vers un instant, à la nanoseconde.
fn stamp(t: io::Result<SystemTime>) -> Option<Stamp> {
    let t = t.ok()?;
    Some(match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Stamp { secs: d.as_secs() as i64, nanos: d.subsec_nanos() },
        Err(e) => {
            let d = e.duration();
            let ns = -(d.as_secs() as i128 * 1_000_000_000 + d.subsec_nanos() as i128);
            Stamp::from_unix_nanos(ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
        }
    })
}

/// Dernier changement des métadonnées (ctime), là où le système le donne.
fn changed_of(meta: &Metadata) -> Option<Stamp> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.ctime() != 0).then(|| Stamp { secs: meta.ctime(), nanos: meta.ctime_nsec().clamp(0, 999_999_999) as u32 })
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Fixe les dates d'un nœud depuis les métadonnées du système.
fn set_times(node: &mut Node, meta: &Metadata) {
    node.set_times(stamp(meta.created()), stamp(meta.modified()), stamp(meta.accessed()));
    // Windows compte par 100 ns, les systèmes Unix à la nanoseconde.
    node.precision = if cfg!(windows) { 7 } else { 9 };
    if let Some(c) = changed_of(meta) {
        node.extra_mut().changed = Some(c);
    }
}

/// Flux de données alternatifs NTFS, que Windows énumère (`FindFirstStreamW`)
/// et laisse lire par le chemin « fichier:flux:$DATA ».
#[cfg(windows)]
mod streams {
    use std::os::raw::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    /// `WIN32_FIND_STREAM_DATA` : taille, puis nom (MAX_PATH + 36 caractères).
    #[repr(C)]
    struct FindStreamData {
        size: i64,
        name: [u16; 296],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstStreamW(file: *const u16, level: i32, data: *mut FindStreamData, flags: u32) -> *mut c_void;
        fn FindNextStreamW(find: *mut c_void, data: *mut FindStreamData) -> i32;
        fn FindClose(find: *mut c_void) -> i32;
    }

    /// Flux nommés de l'élément : (nom, taille). Le flux principal n'en fait pas partie.
    pub fn list(path: &Path) -> Vec<(String, u64)> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut out = Vec::new();
        let mut data = FindStreamData { size: 0, name: [0; 296] };
        // SAFETY : chemin terminé par un zéro, structure locale de la taille attendue,
        // poignée fermée avant de sortir.
        unsafe {
            let find = FindFirstStreamW(wide.as_ptr(), 0, &mut data, 0);
            if find.is_null() || find as isize == -1 {
                return out;
            }
            loop {
                let len = data.name.iter().position(|&c| c == 0).unwrap_or(data.name.len());
                let raw = String::from_utf16_lossy(&data.name[..len]);
                // « :nom:$DATA » ; le flux principal est « ::$DATA ».
                let name = raw.strip_prefix(':').and_then(|r| r.strip_suffix(":$DATA")).unwrap_or("");
                if !name.is_empty() && out.len() < 4096 {
                    out.push((name.to_string(), data.size.max(0) as u64));
                }
                if FindNextStreamW(find, &mut data) == 0 {
                    break;
                }
            }
            FindClose(find);
        }
        out
    }
}

/// Identifiant du volume qui porte l'élément ; 0 là où il n'est pas connu.
fn device_of(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.dev()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn inode_of(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Attributs « caché » et « système » : nom en « .xxx » sous Unix, attributs DOS sous Windows.
fn attr_flags(name: &str, meta: &Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let _ = name;
        crate::catalog::dos_attr_flags(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        if name.starts_with('.') {
            crate::catalog::F_HIDDEN
        } else {
            0
        }
    }
}

/// Volumes que le parcours peut traverser depuis `root`. Sous macOS, le volume
/// système et le volume « Data » ne font qu'un pour l'utilisateur (/Users, /Applications…).
fn same_volume_set(root: &Path, root_dev: u64) -> Vec<u64> {
    let mut devs = vec![root_dev];
    if cfg!(target_os = "macos") {
        let pair: Vec<u64> = ["/", "/System/Volumes/Data"].iter().filter_map(|p| fs::symlink_metadata(p).ok()).map(|m| device_of(&m)).collect();
        if pair.contains(&root_dev) {
            devs.extend(pair);
        }
    }
    let _ = root;
    devs
}

/// Ouvre un dossier en mode logique : son contenu tel que le système le présente.
/// Ce que le système du poste dit du système de fichiers qui porte le
/// dossier : en mode logique, il est interrogé, jamais lu en dessous.
fn host_params(root: &Path) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let real = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mounts = crate::device::parse_mountinfo(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
        if let Some((m, _)) = crate::device::resolve_mount(&mounts, &real.to_string_lossy()) {
            rows.push((tr!("Système de fichiers du poste", "File system of this computer").to_string(), m.fstype.clone()));
            rows.push((tr!("Point de montage", "Mount point").to_string(), m.point.clone()));
            if !m.source.is_empty() {
                rows.push((tr!("Source du montage", "Mount source").to_string(), m.source.clone()));
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = fs::metadata(root) {
            rows.push((
                tr!("Taille de bloc annoncée par le système", "Block size announced by the system").to_string(),
                trf!("{} octets (taille d'entrée-sortie conseillée ; d'ordinaire celle des blocs ou des clusters)", "{} bytes (advised input/output size; usually that of the blocks or clusters)", crate::geometry::group(m.blksize())),
            ));
        }
    }
    #[cfg(windows)]
    rows.extend(windows_volume(root));
    rows
}

/// Volume Windows qui porte le dossier : clusters (`GetDiskFreeSpaceW`), système
/// de fichiers, nom et numéro de série (`GetVolumeInformationW`).
#[cfg(windows)]
fn windows_volume(root: &Path) -> Vec<(String, String)> {
    use std::os::windows::ffi::OsStrExt;

    use crate::catalog::fmt_size;
    use crate::geometry::group;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumePathNameW(file: *const u16, path: *mut u16, len: u32) -> i32;
        fn GetDiskFreeSpaceW(root: *const u16, per_cluster: *mut u32, per_sector: *mut u32, free: *mut u32, total: *mut u32) -> i32;
        fn GetDiskFreeSpaceExW(root: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> i32;
        fn GetVolumeInformationW(root: *const u16, name: *mut u16, name_len: u32, serial: *mut u32, max_component: *mut u32, flags: *mut u32, fs: *mut u16, fs_len: u32) -> i32;
    }
    let wide = |b: &[u16]| String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]);
    let mut rows = Vec::new();
    let path: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut volume = [0u16; 261];
    // SAFETY : chaque tampon est valide pour la longueur annoncée, et `path` finit par un zéro.
    if unsafe { GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) } == 0 {
        return rows;
    }
    rows.push((tr!("Volume du poste", "Volume of this computer").to_string(), wide(&volume)));
    let (mut per_cluster, mut per_sector, mut free, mut total) = (0u32, 0u32, 0u32, 0u32);
    // SAFETY : `volume` finit par un zéro ; les quatre sorties sont des u32 valides.
    if unsafe { GetDiskFreeSpaceW(volume.as_ptr(), &mut per_cluster, &mut per_sector, &mut free, &mut total) } != 0 && per_cluster > 0 && per_sector > 0 {
        rows.push((tr!("Octets par secteur", "Bytes per sector").to_string(), group(per_sector as u64)));
        rows.push((tr!("Secteurs par cluster", "Sectors per cluster").to_string(), group(per_cluster as u64)));
        rows.push((tr!("Taille de cluster", "Cluster size").to_string(), trf!("{} octets", "{} bytes", group(per_cluster as u64 * per_sector as u64))));
        // Les clusters libres de GetDiskFreeSpaceW sont ceux que le quota laisse à
        // l'utilisateur d'OExplore. Le total libre du volume, quota ignoré, vient de
        // GetDiskFreeSpaceExW (troisième sortie).
        let cluster = per_cluster as u64 * per_sector as u64;
        let (mut available, mut size, mut volume_free) = (0u64, 0u64, 0u64);
        // SAFETY : `volume` finit par un zéro ; les trois sorties sont des u64 valides.
        let whole = unsafe { GetDiskFreeSpaceExW(volume.as_ptr(), &mut available, &mut size, &mut volume_free) } != 0;
        let free_text = if whole {
            let quota = if available < volume_free { trf!(" ; {} à la disposition du compte qui lance OExplore (quota)", "; {} available to the account that launches OExplore (quota)", fmt_size(available)) } else { String::new() };
            trf!("dont {} libres{quota}", "of which {} free{quota}", group(volume_free / cluster))
        } else {
            trf!("dont {} libres pour le compte qui lance OExplore (quota compris)", "of which {} free for the account that launches OExplore (quota included)", group(free as u64))
        };
        rows.push(("Clusters".to_string(), format!("{}, {free_text}", group(total as u64))));
    }
    let (mut name, mut fs_name) = ([0u16; 261], [0u16; 261]);
    let (mut serial, mut max_component, mut flags) = (0u32, 0u32, 0u32);
    // SAFETY : tampons de 261 caractères annoncés comme tels ; sorties u32 valides.
    if unsafe { GetVolumeInformationW(volume.as_ptr(), name.as_mut_ptr(), 261, &mut serial, &mut max_component, &mut flags, fs_name.as_mut_ptr(), 261) } != 0 {
        rows.push((tr!("Système de fichiers du poste", "File system of this computer").to_string(), wide(&fs_name)));
        let label = wide(&name);
        if !label.is_empty() {
            rows.push((tr!("Nom du volume", "Volume name").to_string(), label));
        }
        rows.push((tr!("Numéro de série", "Serial number").to_string(), format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF)));
    }
    rows
}

pub fn open_logical(folder: &Path, progress: Progress) -> Result<Evidence> {
    let root = fs::canonicalize(folder).with_context(|| trf!("dossier {} inaccessible", "folder {} inaccessible", folder.display()))?;
    let root_meta = fs::metadata(&root).with_context(|| trf!("dossier {} inaccessible", "folder {} inaccessible", root.display()))?;
    if !root_meta.is_dir() {
        trm!(bail!("{} n'est pas un dossier", "{} is not a folder", root.display()));
    }
    progress(tr!("Parcours du dossier", "Browsing the folder"), 0, 0);
    let devs = same_volume_set(&root, device_of(&root_meta));
    // Sous macOS, « / » montre déjà le volume Data par ses liens fermes : on ne le parcourt pas deux fois.
    let skip_twice = cfg!(target_os = "macos") && root == Path::new("/");

    let mut catalog = Catalog::new();
    set_times(&mut catalog.nodes[ROOT as usize], &root_meta);
    let mut paths: Vec<PathBuf> = Vec::new();
    let (mut denied, mut special, mut count) = (Vec::<PathBuf>::new(), 0u64, 0u64);
    #[allow(unused_mut)]
    let mut ads_count = 0u64;
    let mut other_volumes: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, u32)> = vec![(root.clone(), ROOT)];

    while let Some((dir, parent)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                denied.push(dir);
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                denied.push(dir.clone());
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                denied.push(path);
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = meta.file_type();
            let mut node = Node::dir(parent, name.as_str(), Status::Allocated);
            node.is_dir = kind.is_dir();
            node.flags = attr_flags(&name, &meta);
            set_times(&mut node, &meta);
            node.fs_ref = inode_of(&meta);
            if kind.is_symlink() {
                // Pas suivi : son contenu est la cible, telle qu'elle est écrite.
                node.flags |= F_SYMLINK;
                if let Ok(target) = fs::read_link(&path) {
                    let bytes = target.to_string_lossy().into_owned().into_bytes();
                    node.size = bytes.len() as u64;
                    node.data = DataLoc::Inline(Arc::from(bytes));
                }
            } else if kind.is_file() {
                node.size = meta.len();
                node.data = DataLoc::External(Arc::from(paths.len().to_string()));
                paths.push(path.clone());
            } else if !kind.is_dir() {
                special += 1; // tube, socket, périphérique : rien à lire
            }
            // Flux alternatifs NTFS (Windows) : « nom:flux », lus par le système.
            #[cfg(windows)]
            if !kind.is_symlink() {
                for (stream, size) in streams::list(&path) {
                    let mut a = node.clone();
                    a.name = format!("{name}:{stream}");
                    a.is_dir = false;
                    a.flags |= F_ADS;
                    a.size = size;
                    a.data = DataLoc::External(Arc::from(paths.len().to_string()));
                    let mut p = path.clone().into_os_string();
                    p.push(format!(":{stream}:$DATA"));
                    paths.push(PathBuf::from(p));
                    catalog.add(a);
                    ads_count += 1;
                }
            }
            let id = catalog.add(node);
            if kind.is_dir() {
                let crosses = !devs.contains(&device_of(&meta)) || (skip_twice && path == Path::new("/System/Volumes/Data"));
                if crosses {
                    other_volumes.push(path);
                } else {
                    stack.push((path, id));
                }
            }
            count += 1;
            if count % 2000 == 0 {
                progress(tr!("Parcours du dossier", "Browsing the folder"), count, 0);
            }
        }
    }
    catalog.finish();

    let list = |v: &[PathBuf]| {
        let mut s: Vec<String> = v.iter().take(10).map(|p| p.display().to_string()).collect();
        if v.len() > 10 {
            s.push(trf!("et {} autre(s)", "and {} other(s)", v.len() - 10));
        }
        s.join(", ")
    };
    let mut notes = vec![
        tr!("Mode logique : fichiers lus par le système d'exploitation, déchiffrés s'il y a lieu. \
         Les fichiers effacés, l'espace non alloué et les métadonnées internes du système de fichiers ne sont pas accessibles.", "Logical mode: files read by the operating system, decrypted where applicable. Deleted files, unallocated space and the internal metadata of the file system are not accessible.")
            .to_string(),
    ];
    // Seul Linux permet d'ouvrir un fichier sans mettre à jour sa date d'accès ;
    // aucun système ne le permet pour un dossier qu'on parcourt.
    notes.push(
        if cfg!(target_os = "linux") {
            tr!("Parcourir un dossier peut mettre à jour sa date de dernier accès sur le support (sauf volume monté en lecture seule \
             ou en noatime) ; les fichiers, eux, sont lus sans la changer quand le système le permet. Les dates affichées ici \
             ont été relevées avant toute lecture, mais le support, lui, peut changer. Pour une preuve, travaillez sur une image.", "Browsing a folder may update its last-access date on the medium (except for a volume mounted read-only or with noatime); the files themselves are read without changing it when the system allows. The dates shown here were read before any reading, but the medium itself may change. For evidence, work on an image.")
        } else {
            tr!("Parcourir un dossier et lire le contenu d'un fichier peuvent mettre à jour leur date de dernier accès sur le support : \
             les dates affichées ici ont été relevées avant toute lecture, mais le support, lui, peut changer. \
             Pour une preuve, travaillez sur une image.", "Browsing a folder and reading a file's content may update their last-access date on the medium: the dates shown here were read before any reading, but the medium itself may change. For evidence, work on an image.")
        }
        .to_string(),
    );
    if cfg!(windows) {
        notes.push(trf!(
            "{ads_count} flux de données alternatif(s) NTFS, listé(s) comme « nom:flux » et lu(s) par le système. \
             Ceux d'un fichier effacé, et les autres attributs internes, ne se voient qu'en ouvrant le volume en bas niveau.", "{ads_count} NTFS alternate data stream(s), listed as “name:stream” and read by the system. Those of a deleted file, and the other internal attributes, are only seen by opening the volume at low level."
        ));
    }
    if !denied.is_empty() {
        notes.push(trf!(
            "{} élément(s) refusé(s) par le système, donc absents : {}. {}", "{} item(s) refused by the system, hence missing: {}. {}",
            denied.len(),
            list(&denied),
            if cfg!(target_os = "macos") {
                tr!("Sous macOS, donnez l'« Accès complet au disque » à l'application qui lance OExplore (Réglages Système → Confidentialité et sécurité).", "On macOS, give “Full Disk Access” to the application that launches OExplore (System Settings → Privacy & Security).")
            } else {
                tr!("Relancez OExplore avec des droits d'administrateur pour les inclure.", "Restart OExplore with administrator rights to include them.")
            }
        ));
    }
    if !other_volumes.is_empty() {
        notes.push(trf!("Autres volumes montés dans le dossier, non parcourus (ouvrez-les séparément) : {}.", "Other volumes mounted in the folder, not browsed (open them separately): {}.", list(&other_volumes)));
    }
    if special > 0 {
        notes.push(trf!("{special} élément(s) spéciaux (tubes, sockets, périphériques) listés sans contenu.", "{special} special item(s) (pipes, sockets, devices) listed without content."));
    }

    let raw: Source = Arc::new(NoRaw);
    let label = root.display().to_string();
    let mut meta = vec![
        ("Mode".to_string(), tr!("logique : fichiers lus par le système d'exploitation, en lecture seule", "logical: files read by the operating system, read-only").to_string()),
        (tr!("Dossier", "Folder").to_string(), label.clone()),
        (tr!("Éléments", "Items").to_string(), count.to_string()),
    ];
    if !denied.is_empty() {
        meta.push((tr!("Refusés par le système", "Refused by the system").to_string(), denied.len().to_string()));
    }
    let volume = Volume {
        index: 0,
        offset: 0,
        len: 0,
        part_type: tr!("dossier (mode logique)", "folder (logical mode)").into(),
        part_name: String::new(),
        fs: FsKind::Logical,
        label,
        cluster_size: 0,
        source: raw.clone(),
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes,
        external: Some(Box::new(Files { paths, open: Mutex::new(Vec::new()) })),
        encryption: None,
        container: None,
        unlock: None,
        params: host_params(&root),
    };
    progress(tr!("Parcours du dossier", "Browsing the folder"), count, count);
    Ok(Evidence {
        path: root,
        format: ImageFormat::Logical,
        source: raw,
        scheme: Scheme::None,
        volumes: vec![Arc::new(volume)],
        meta,
        disk_encryption: None,
        focus: None,
        stored_hashes: Vec::new(),
        acquisition_errors: Vec::new(),
        warnings: Vec::new(),
        verifier: None,
        disk: Default::default(),
    })
}

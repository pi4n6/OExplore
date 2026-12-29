//! Lecture directe d'un support du poste : disque entier, volume, ou volume
//! qui porte un dossier donné.
//!
//! Le périphérique est lu secteur par secteur, sous le système de fichiers du
//! système d'exploitation. Ni les droits d'accès, ni les attributs « caché »
//! et « système », ni les verrous des fichiers ouverts ne s'appliquent, et les
//! entrées effacées restent visibles : ce sont les analyseurs de `fs` qui
//! reconstruisent l'arborescence, comme pour une image.
//!
//! Rien n'est jamais ouvert en écriture. Mais un volume monté continue de
//! vivre pendant qu'on le lit : ce qu'on voit n'est pas figé comme une image,
//! et ses empreintes ne sont pas reproductibles.
//!
//! Le code propre à chaque système est isolé dans un sous-module ; tout ce qui
//! n'est que de l'analyse de texte (points de montage, chemins) est commun, et
//! testé sur toutes les plateformes.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};

use crate::catalog::fmt_size;
use crate::geometry::Disk;
use crate::source::ImageSource;
use crate::volume::Listed;

/// Taille des blocs lus et gardés en mémoire. C'est un multiple de toutes les
/// tailles de secteur (512, 4096) : chaque lecture est donc alignée, ce
/// qu'exigent les périphériques bruts de Windows et de macOS.
const BLOCK: u64 = 256 << 10;
/// Blocs conservés : 8 Mio, assez pour ne pas relire sans cesse les mêmes
/// tables (inodes, dossiers) quand le système ne met pas le périphérique en cache.
const CACHE_BLOCKS: usize = 32;

// ------------------------------------------------------------------- source

/// Ce que donne l'ouverture d'un périphérique : la source, ce que le système
/// en dit pour l'affichage (modèle, montage), et ce qu'il dit du disque.
pub type Opened = (DeviceSource, Vec<(String, String)>, Disk);

/// Un périphérique du poste vu comme une source d'octets en lecture seule.
pub struct DeviceSource {
    inner: Mutex<Inner>,
    len: u64,
    sector: u64,
    errors: AtomicU64,
    /// Numéros des secteurs illisibles, dans l'ordre de leur rencontre.
    bad: Mutex<BadList>,
    /// Position d'un secteur lu sans erreur, le dernier en date (`u64::MAX` :
    /// aucun encore) : relu pour savoir si le support répond encore quand
    /// tout un bloc est illisible (`repond_encore`).
    sain: AtomicU64,
}

/// Secteurs illisibles distincts. Au-delà de `BAD_SECTORS_MAX`, ils ne sont
/// plus que comptés (`overflow`), éventuellement deux fois si leur bloc est relu.
#[derive(Default)]
struct BadList {
    order: Vec<u64>,
    /// Les mêmes, triés : ce qu'un fichier en contient se retrouve sans tout parcourir.
    seen: std::collections::BTreeSet<u64>,
    overflow: u64,
}

struct Inner {
    file: File,
    blocks: HashMap<u64, Block>,
    /// Ordre d'arrivée des blocs : le plus ancien est écarté le premier.
    order: VecDeque<u64>,
}

/// Un bloc lu, et les secteurs illisibles qu'il contient (rang dans le bloc),
/// remplacés par des zéros : signalés à chaque lecture qui les rend, même
/// servie par le cache.
struct Block {
    data: Vec<u8>,
    bad: Vec<u32>,
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

impl DeviceSource {
    /// Ouvre un périphérique en lecture seule. Retourne aussi ce que le
    /// système en dit (modèle, points de montage), pour l'affichage, et ce
    /// qu'il dit du disque (secteurs logique et physique, géométrie).
    pub fn open(path: &Path) -> Result<Opened> {
        let mut file = File::open(path).map_err(|e| open_error(path, e))?;
        let (len, sector) = geometry(&mut file).with_context(|| trf!("taille de {} illisible", "size of {} unreadable", path.display()))?;
        if len == 0 {
            trm!(bail!("{} : taille nulle ou inconnue (lecteur vide ?)", "{}: zero or unknown size (empty drive?)", path.display()));
        }
        let disk = disk_info(path, &file, len, sector);
        // Linux ne donne la taille de secteur que par le noyau (`/sys`) : elle fait foi.
        let sector = disk.sector.as_ref().map_or(sector, |s| s.0 as u64);
        let mut meta = vec![(tr!("Périphérique", "Device").to_string(), path.display().to_string()), (tr!("Secteur", "Sector").to_string(), trf!("{sector} octets", "{sector} bytes"))];
        meta.extend(describe(path, &file));
        Ok((DeviceSource::with_file(file, len, sector), meta, disk))
    }

    /// Construit la source sur un fichier déjà ouvert, de taille et de secteur
    /// connus. `open` passe par ici ; les tests aussi, avec un fichier ordinaire.
    pub fn with_file(file: File, len: u64, sector: u64) -> DeviceSource {
        let sector = if sector.is_power_of_two() && (512..=BLOCK).contains(&sector) { sector } else { 512 };
        DeviceSource {
            inner: Mutex::new(Inner { file, blocks: HashMap::new(), order: VecDeque::new() }),
            len,
            sector,
            errors: AtomicU64::new(0),
            bad: Mutex::new(BadList::default()),
            sain: AtomicU64::new(u64::MAX),
        }
    }

    /// Lit un bloc entier. Si la lecture d'un trait échoue, elle est reprise
    /// secteur par secteur : un secteur défectueux est remplacé par des zéros
    /// et compté, au lieu de faire perdre les 256 Kio qui l'entourent. Un bloc
    /// entièrement illisible l'est aussi, si le support répond encore ailleurs
    /// (zone abîmée d'un disque qui flanche) ; sinon (support retiré, accès
    /// refusé), la lecture échoue.
    fn load(&self, file: &mut File, index: u64) -> io::Result<Block> {
        let start = index * BLOCK;
        let mut data = vec![0u8; BLOCK.min(self.len - start) as usize];
        let Err(first) = read_exact_at(file, start, &mut data) else {
            self.sain.store(start, Ordering::Relaxed);
            return Ok(Block { data, bad: Vec::new() });
        };
        let (mut bad, mut rel, mut total, mut last) = (Vec::new(), Vec::new(), 0u64, None);
        for (i, chunk) in data.chunks_mut(self.sector as usize).enumerate() {
            total += 1;
            let at = start + i as u64 * self.sector;
            match read_exact_at(file, at, chunk) {
                Ok(()) => self.sain.store(at, Ordering::Relaxed),
                Err(e) => {
                    chunk.fill(0);
                    bad.push(at / self.sector);
                    rel.push(i as u32);
                    last = Some(e);
                }
            }
        }
        if bad.len() as u64 == total && !self.repond_encore(file, start, last.as_ref().unwrap_or(&first)) {
            // Plus rien ne répond : périphérique retiré, ou accès refusé.
            return Err(first);
        }
        self.errors.fetch_add(bad.len() as u64, Ordering::Relaxed);
        let mut list = self.bad.lock().unwrap_or_else(|e| e.into_inner());
        // Un bloc écarté du cache puis relu ne doit pas compter deux fois ses secteurs.
        for s in bad {
            if list.seen.contains(&s) {
                continue;
            }
            if list.order.len() < crate::source::BAD_SECTORS_MAX {
                list.seen.insert(s);
                list.order.push(s);
            } else {
                list.overflow += 1;
            }
        }
        Ok(Block { data, bad: rel })
    }

    /// Tout le bloc qui commence à `start` est illisible : zone abîmée du
    /// support, ou support qui ne répond plus ? Une erreur qui dit le
    /// périphérique absent ou l'accès refusé tranche. Sinon, un secteur hors
    /// de ce bloc est relu : le dernier lu sans erreur, à défaut le premier
    /// après le bloc, puis le premier du disque. S'il se lit, le support
    /// répond : la zone est abîmée, ses secteurs sont comptés et lus comme
    /// des zéros, et la lecture continue au-delà.
    fn repond_encore(&self, file: &mut File, start: u64, e: &io::Error) -> bool {
        if peripherique_absent(e) {
            return false;
        }
        let end = start + BLOCK.min(self.len - start);
        let sain = self.sain.load(Ordering::Relaxed);
        let candidats = [(sain != u64::MAX).then_some(sain), (end < self.len).then_some(end), (start > 0).then_some(0)];
        let mut secteur = vec![0u8; self.sector.min(self.len) as usize];
        candidats.into_iter().flatten().filter(|&at| at < start || at >= end).any(|at| {
            let n = secteur.len().min((self.len - at) as usize);
            read_exact_at(file, at, &mut secteur[..n]).is_ok()
        })
    }
}

/// Erreur de lecture qui dit le support absent (retiré, éteint, vide) ou
/// l'accès refusé, plutôt qu'un secteur abîmé.
pub fn peripherique_absent(e: &io::Error) -> bool {
    if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound) {
        return true;
    }
    // Windows : ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_NOT_READY,
    // ERROR_DEV_NOT_EXIST, ERROR_NO_SUCH_DEVICE, ERROR_NO_MEDIA_IN_DRIVE,
    // ERROR_DEVICE_NOT_CONNECTED.
    #[cfg(windows)]
    const ABSENT: &[i32] = &[5, 6, 21, 55, 433, 1112, 1167];
    // Linux : EPERM, ENXIO, EBADF, EACCES, ENODEV, ENOMEDIUM.
    #[cfg(target_os = "linux")]
    const ABSENT: &[i32] = &[1, 6, 9, 13, 19, 123];
    // macOS et autres Unix : EPERM, ENXIO, EBADF, EACCES, ENODEV.
    #[cfg(all(unix, not(target_os = "linux")))]
    const ABSENT: &[i32] = &[1, 6, 9, 13, 19];
    #[cfg(not(any(windows, unix)))]
    const ABSENT: &[i32] = &[];
    e.raw_os_error().is_some_and(|c| ABSENT.contains(&c))
}

impl ImageSource for DeviceSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / BLOCK;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner = &mut *guard;
        if !inner.blocks.contains_key(&index) {
            let data = self.load(&mut inner.file, index)?;
            if inner.order.len() >= CACHE_BLOCKS {
                if let Some(old) = inner.order.pop_front() {
                    inner.blocks.remove(&old);
                }
            }
            inner.order.push_back(index);
            inner.blocks.insert(index, data);
        }
        // Un appel sert au plus la fin du bloc courant : l'appelant boucle (`read_full`).
        let block = &inner.blocks[&index];
        let rel = (offset - index * BLOCK) as usize;
        let n = buf.len().min(block.data.len().saturating_sub(rel));
        buf[..n].copy_from_slice(&block.data[rel..rel + n]);
        let (lo, hi) = (rel as u64, (rel + n) as u64);
        let filled: u64 = block.bad.iter().map(|&i| (i as u64 * self.sector, (i as u64 + 1) * self.sector)).map(|(a, b)| b.min(hi).saturating_sub(a.max(lo))).sum();
        crate::source::note_filled(filled);
        Ok(n)
    }

    fn read_errors(&self) -> u64 {
        match self.bad.lock() {
            Ok(l) => l.order.len() as u64 + l.overflow,
            Err(_) => self.errors.load(Ordering::Relaxed),
        }
    }

    fn bad_sectors(&self) -> Vec<u64> {
        self.bad.lock().map(|l| l.order.clone()).unwrap_or_default()
    }

    /// Secteurs illisibles déjà rencontrés : un secteur pas encore lu ne peut
    /// pas être dit illisible d'avance.
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = crate::source::inside(self.len, offset, len);
        let past = crate::source::past_end(self.len, offset, len);
        if n == 0 {
            return past;
        }
        let (lo, hi) = (offset, offset + n);
        let list = self.bad.lock().unwrap_or_else(|e| e.into_inner());
        let bad: u64 = list.seen.range(lo / self.sector..hi.div_ceil(self.sector)).map(|&s| (hi.min((s + 1) * self.sector)).saturating_sub(lo.max(s * self.sector))).sum();
        bad + past
    }
}

fn open_error(path: &Path, e: io::Error) -> anyhow::Error {
    match e.kind() {
        io::ErrorKind::PermissionDenied => trm!(anyhow!("accès refusé à {} : la lecture directe d'un disque demande des droits élevés ({})", "access denied to {}: direct reading of a disk requires elevated rights ({})", path.display(), admin_hint())),
        io::ErrorKind::NotFound => trm!(anyhow!("périphérique {} introuvable", "device {} not found", path.display())),
        _ => trm!(anyhow!("ouverture de {} impossible : {e}", "cannot open {}: {e}", path.display())),
    }
}

/// Comment obtenir les droits nécessaires, selon le système.
pub fn admin_hint() -> &'static str {
    if cfg!(windows) {
        tr!("lancez OExplore par « Exécuter en tant qu'administrateur »", "launch OExplore with “Run as administrator”")
    } else if cfg!(target_os = "macos") {
        tr!("lancez OExplore avec sudo, depuis une application (Terminal…) qui a l'« Accès complet au disque » dans Réglages Système → Confidentialité et sécurité", "launch OExplore with sudo, from an application (Terminal…) that has “Full Disk Access” in System Settings → Privacy & Security")
    } else {
        tr!("lancez OExplore avec sudo (il ouvre le disque en lecture seule, et les outils externes qu'il lance perdent ces droits), \
         ou donnez à votre compte la seule lecture de ce disque : sudo setfacl -m u:$USER:r /dev/sdX. \
         Évitez le groupe « disk » : il donne aussi l'écriture sur tous les disques, à tous vos programmes. \
         Pour que le noyau refuse toute écriture sur le disque examiné : sudo blockdev --setro /dev/sdX", "launch OExplore with sudo (it opens the disk read-only, and the external tools it launches lose these rights), or give your account read-only access to this disk: sudo setfacl -m u:$USER:r /dev/sdX. Avoid the “disk” group: it also gives write access to all disks, to all your programs. For the kernel to refuse any write to the examined disk: sudo blockdev --setro /dev/sdX")
    }
}

// ------------------------------------------------------- liste et description

/// Un disque ou un volume du poste, tel que le système le présente.
#[derive(Clone, Debug, Default)]
pub struct DeviceInfo {
    /// Chemin à ouvrir : `/dev/sdb`, `\\.\PhysicalDrive1`, `\\.\E:`…
    pub path: PathBuf,
    /// Disque entier ; sinon, l'une de ses partitions ou un volume.
    pub whole: bool,
    /// Taille en octets ; 0 si le système ne l'a pas donnée.
    pub size: u64,
    /// Modèle du disque, quand le système le connaît.
    pub model: String,
    pub removable: bool,
    /// Points de montage (Linux) ou lettre de lecteur (Windows).
    pub mounts: Vec<String>,
    /// Le système a refusé l'ouverture : droits insuffisants.
    pub denied: bool,
    /// Pour une partition ou un volume : le disque qui le porte, s'il est connu.
    pub disk: Option<PathBuf>,
    /// Position sur ce disque, en octets, si le système la donne.
    pub start: Option<u64>,
    /// Ce qu'on y a lu (`with_tables`) : système de fichiers d'une partition,
    /// table de partitions d'un disque.
    pub content: String,
    /// Partition lue dans la table du disque, que le système du poste ne
    /// présente pas : sans lettre sous Windows (EFI, récupération, ext4 d'une
    /// carte…), ou table qu'il ne sait pas lire. `path` est alors celui du
    /// disque, à ouvrir en entier ; ici, le numéro de la partition dans
    /// l'arborescence du disque ouvert.
    pub table_only: Option<usize>,
}

impl DeviceInfo {
    /// Une ligne pour une liste : chemin, taille, modèle, montage.
    pub fn title(&self) -> String {
        let mut s = match self.table_only {
            Some(n) => format!("Partition {n}"),
            None => self.path.display().to_string(),
        };
        if self.size > 0 {
            s.push_str(&format!(" — {}", fmt_size(self.size)));
        }
        if !self.content.is_empty() {
            s.push_str(&format!(" — {}", self.content));
        }
        if !self.model.is_empty() {
            s.push_str(&format!(" — {}", self.model));
        }
        if self.removable && self.whole {
            s.push_str(tr!(" — amovible", " — removable"));
        }
        if !self.mounts.is_empty() {
            s.push_str(&trf!(" — monté : {}", " — mounted: {}", self.mounts.join(", ")));
        }
        s
    }
}

/// Liste du système (`list`) complétée par la table de partitions lue sur
/// chaque disque, par OExplore lui-même : le contenu de chaque partition, et
/// les partitions que le système du poste ne présente pas. Un disque qui ne
/// se laisse pas ouvrir ou lire reste tel que le système le donne. Chaque
/// disque est lu : à faire dans un fil à part, un disque abîmé peut être lent.
pub fn with_tables(list: Vec<DeviceInfo>) -> Vec<DeviceInfo> {
    let (disks, mut volumes): (Vec<DeviceInfo>, Vec<DeviceInfo>) = list.into_iter().partition(|d| d.whole);
    let mut out = Vec::new();
    for mut disk in disks {
        let (own, others): (Vec<_>, Vec<_>) = volumes.into_iter().partition(|v| v.disk.as_ref() == Some(&disk.path));
        volumes = others;
        let read = || -> Option<(String, Vec<Listed>)> {
            let (src, _, info) = DeviceSource::open(&disk.path).ok()?;
            Some(crate::volume::list_partitions(&src, info.sector.as_ref().map(|s| s.0 as u64)))
        };
        // Une table piégée qui ferait paniquer sa lecture ne prive que de ce complément.
        let found = if disk.denied { None } else { std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).ok().flatten() };
        let (what, parts) = found.unwrap_or_default();
        disk.content = what;
        let own = merge_table(&disk, own, parts);
        out.push(disk);
        out.extend(own);
    }
    out.extend(volumes);
    out
}

/// Les partitions d'un disque : celles que le système présente (`own`),
/// reconnues à leur position (à défaut, sous macOS, à leur taille, dans
/// l'ordre), et celles que seule la table donne.
fn merge_table(disk: &DeviceInfo, own: Vec<DeviceInfo>, parts: Vec<Listed>) -> Vec<DeviceInfo> {
    let mut own: Vec<Option<DeviceInfo>> = own.into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(own.len().max(parts.len()));
    for p in parts {
        let same = |f: &dyn Fn(&DeviceInfo) -> bool| own.iter().position(|v| v.as_ref().is_some_and(f));
        let i = same(&|v| v.start == Some(p.offset)).or_else(|| same(&|v| v.start.is_none() && v.size == p.len));
        match i.and_then(|i| own[i].take()) {
            Some(mut v) => {
                (v.start, v.content) = (Some(p.offset), p.content);
                out.push(v);
            }
            None => out.push(DeviceInfo {
                path: disk.path.clone(),
                size: p.len,
                removable: disk.removable,
                disk: Some(disk.path.clone()),
                start: Some(p.offset),
                content: p.content,
                table_only: Some(p.number),
                ..Default::default()
            }),
        }
    }
    out.extend(own.into_iter().flatten());
    out.sort_by_key(|v| v.start.unwrap_or(u64::MAX));
    out
}

/// Disques et volumes du poste, tels que le système les présente, chaque
/// disque suivi de ses partitions (voir `with_tables`).
pub fn list() -> Vec<DeviceInfo> {
    #[cfg(target_os = "linux")]
    return linux::list();
    #[cfg(windows)]
    return windows::list();
    #[cfg(target_os = "macos")]
    return macos::list();
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    Vec::new()
}

/// Vrai si le chemin désigne un périphérique plutôt qu'un fichier image.
pub fn is_device(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device() || m.file_type().is_char_device())
    }
    #[cfg(not(unix))]
    {
        is_windows_device(&path.to_string_lossy())
    }
}

/// `\\.\PhysicalDrive0`, `\\.\C:` : espace de noms des périphériques de Windows.
pub fn is_windows_device(path: &str) -> bool {
    path.starts_with(r"\\.\") || path.starts_with("//./")
}

/// Forme normalisée d'un périphérique Windows que la garde sait comparer :
/// `\\.\C:` (volume par sa lettre) ou `\\.\PHYSICALDRIVE1` (disque), en
/// majuscules, barres inverses. `//./e:` et `\\?\E:` donnent `\\.\E:`.
/// `None` pour toute autre forme (`\\.\HarddiskVolume3`, `\\?\Volume{…}`) :
/// la garde ne peut alors rien affirmer.
pub fn windows_device_key(path: &str) -> Option<String> {
    let p = path.replace('/', "\\").to_ascii_uppercase();
    let rest = p.strip_prefix(r"\\.\").or_else(|| p.strip_prefix(r"\\?\"))?.trim_end_matches('\\');
    let b = rest.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Some(format!(r"\\.\{rest}"));
    }
    let n = rest.strip_prefix("PHYSICALDRIVE")?;
    (!n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())).then(|| format!(r"\\.\PHYSICALDRIVE{}", n.trim_start_matches('0').parse::<u32>().unwrap_or(0)))
}

/// Taille du périphérique et taille de son secteur, en octets.
fn geometry(file: &mut File) -> io::Result<(u64, u64)> {
    #[cfg(windows)]
    return windows::geometry(file);
    #[cfg(target_os = "macos")]
    if let Some(g) = macos::geometry(file) {
        return Ok(g);
    }
    // Linux : la taille d'un périphérique bloc se lit en se plaçant à sa fin,
    // et le noyau accepte des lectures de toute taille (cache de blocs).
    #[cfg(not(windows))]
    Ok((file.seek(SeekFrom::End(0))?, 512))
}

/// Ce que le système dit du disque : secteurs logique et physique, géométrie
/// que présente le pilote. `sector` : taille de secteur déjà lue (`geometry`).
fn disk_info(path: &Path, file: &File, len: u64, sector: u64) -> Disk {
    #[cfg(target_os = "linux")]
    {
        let _ = sector;
        linux::disk_info(path, file, len)
    }
    #[cfg(windows)]
    {
        let _ = (path, len, sector);
        windows::disk_info(file)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (path, len);
        macos::disk_info(file, sector)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = (path, file, len);
        let mut disk = Disk::default();
        disk.set_sector(sector, tr!("système du poste", "this computer's system"));
        disk
    }
}

/// Libellé, dans les informations d'un périphérique lu en direct, du numéro de
/// série que donne le matériel (celui du boîtier pour certains adaptateurs USB).
pub fn hardware_serial_label() -> &'static str {
    tr!("Numéro de série du matériel", "Hardware serial number")
}

/// Ce que le système sait du périphérique ouvert : modèle, numéro de série, montage.
fn describe(path: &Path, file: &File) -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    return linux::describe(path, file);
    #[cfg(windows)]
    return windows::describe(path, file);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (path, file);
        Vec::new()
    }
}

// ------------------------------------------------------- dossier → volume

/// Où se trouve un dossier, vu de sous le système de fichiers.
#[derive(Clone, Debug)]
pub struct Located {
    /// Périphérique du volume qui porte le dossier.
    pub device: PathBuf,
    /// Chemin du dossier à l'intérieur de ce volume, séparé par des `/`.
    pub inner: String,
    /// Point de montage du volume (ou lettre de lecteur).
    pub mount: String,
}

/// Retrouve le volume qui porte un dossier, et le chemin du dossier dans ce volume.
pub fn locate(folder: &Path) -> Result<Located> {
    #[cfg(target_os = "linux")]
    return linux::locate(folder);
    #[cfg(windows)]
    return windows::locate(folder);
    #[cfg(target_os = "macos")]
    return macos::locate(folder);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    trm!(bail!("la lecture bas niveau d'un dossier n'est pas prise en charge sur ce système ({})", "low-level reading of a folder is not supported on this system ({})", folder.display()))
}

/// Vrai si le dossier existant `dir` se trouve sur le périphérique `device`
/// (disque entier, partition ou volume) : sur lui, sur l'une de ses
/// partitions, ou sur un volume qui repose sur lui (LVM, LUKS, conteneur APFS,
/// volume réparti sur plusieurs disques). Sert à refuser d'écrire sur un
/// support qu'on examine. Un dossier qui n'est sur aucun périphérique local
/// (partage réseau, disque en mémoire) n'est pas sur `device`.
///
/// `None` : on ne peut pas le savoir. Dossier inaccessible, droits
/// insuffisants, système non pris en charge, mais aussi périphérique désigné
/// sous une forme inconnue, ou système de fichiers dont le périphérique ne se
/// retrouve pas (ZFS, montage superposé). « Non » n'est rendu que s'il est
/// établi : le doute ne doit pas laisser écrire sur la preuve.
pub fn carries(device: &Path, dir: &Path) -> Option<bool> {
    std::fs::canonicalize(dir).ok()?;
    #[cfg(target_os = "linux")]
    return linux::carries(device, dir);
    #[cfg(windows)]
    return windows::carries(device, dir);
    #[cfg(target_os = "macos")]
    return macos::carries(device, dir);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = device;
        None
    }
}

/// Vrai si `dir` est sur le disque physique qui porte `device` : sur `device`
/// lui-même, mais aussi sur une autre partition de ce disque, ou sur un
/// volume posé sur lui (LVM, conteneur APFS, volume réparti). Examiner la
/// partition `/dev/sdb1` laisse intactes les données de `/dev/sdb2`, mais le
/// support saisi est le disque entier : y écrire le modifie.
///
/// `None` : on ne peut pas le savoir (le doute ne doit pas laisser écrire).
pub fn shares_disk(device: &Path, dir: &Path) -> Option<bool> {
    std::fs::canonicalize(dir).ok()?;
    #[cfg(target_os = "linux")]
    return linux::shares_disk(device, dir);
    #[cfg(windows)]
    return windows::shares_disk(device, dir);
    #[cfg(target_os = "macos")]
    return macos::shares_disk(device, dir);
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = device;
        None
    }
}

/// Disque entier d'une tranche macOS : `disk2s1` → `disk2` ; `disk2` → lui-même.
pub fn mac_whole_disk(name: &str) -> Option<String> {
    let n: String = name.strip_prefix("disk")?.chars().take_while(char::is_ascii_digit).collect();
    (!n.is_empty()).then(|| format!("disk{n}"))
}

/// Numéros des disques qui portent un volume Windows, lus dans la réponse à
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` : un compte sur 4 octets, 4 octets
/// d'alignement, puis des extents de 24 octets dont le numéro de disque ouvre.
pub fn disk_numbers(extents: &[u8]) -> Vec<u32> {
    let count = extents.get(..4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap_or_default())) as usize;
    (0..count.min(64)).filter_map(|i| extents.get(8 + i * 24..12 + i * 24)).map(|b| u32::from_le_bytes(b.try_into().unwrap_or_default())).collect()
}

/// Étendues d'un volume Windows, lues dans la même réponse : (disque, position,
/// longueur), en octets.
pub fn disk_extents(extents: &[u8]) -> Vec<(u32, u64, u64)> {
    let word = |at: usize| extents.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default()));
    disk_numbers(extents).into_iter().enumerate().filter_map(|(i, d)| Some((d, word(16 + i * 24)?, word(24 + i * 24)?))).collect()
}

/// Sorte et numéro du périphérique qui porte un volume Windows, lus dans la
/// réponse à `IOCTL_STORAGE_GET_DEVICE_NUMBER` : (sorte, numéro), puis le rang
/// de la partition, sans intérêt ici. Un disque et un lecteur optique peuvent
/// porter le même numéro : la sorte les distingue.
#[cfg_attr(not(windows), allow(dead_code))]
fn storage_number(answer: &[u8]) -> Option<(u32, u32)> {
    let word = |at: usize| answer.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap_or_default()));
    answer.get(..12)?;
    Some((word(0)?, word(4)?))
}

/// Range chaque volume (Windows) sous le disque qui le porte, dans l'ordre de
/// leurs positions ; ceux dont le disque n'est pas connu viennent à la fin.
#[cfg_attr(not(windows), allow(dead_code))]
fn under_disks(disks: Vec<DeviceInfo>, mut volumes: Vec<DeviceInfo>) -> Vec<DeviceInfo> {
    volumes.sort_by_key(|v| v.start.unwrap_or(u64::MAX));
    let mut out = Vec::with_capacity(disks.len() + volumes.len());
    for d in disks {
        let (own, others): (Vec<_>, Vec<_>) = volumes.into_iter().partition(|v| v.disk.as_ref() == Some(&d.path));
        volumes = others;
        out.push(d);
        out.extend(own);
    }
    out.extend(volumes);
    out
}

/// Nom d'un disque macOS sans `/dev/` ni le `r` du périphérique brut :
/// `/dev/rdisk2s1` donne `disk2s1`.
pub fn mac_disk_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let name = name.strip_prefix('r').filter(|n| n.starts_with("disk")).unwrap_or(name);
    name.starts_with("disk").then(|| name.to_string())
}

/// Vrai si le disque macOS `name` est `target` ou l'une de ses tranches
/// (`disk2s1` sous `disk2`, mais pas `disk21`).
pub fn mac_within(name: &str, target: &str) -> bool {
    name == target || name.strip_prefix(target).is_some_and(|rest| rest.starts_with('s'))
}

/// Tranches physiques qui portent un volume APFS, lues dans `diskutil info`
/// (lignes « APFS Physical Store: disk0s2 »).
pub fn parse_physical_stores(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("APFS Physical Store"))
        .filter_map(|rest| rest.rsplit(':').next())
        .map(|d| d.trim().trim_start_matches("/dev/").to_string())
        .filter(|d| d.starts_with("disk"))
        .collect()
}

/// Une ligne de `/proc/self/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Numéro du périphérique, « majeur:mineur ».
    pub dev: String,
    /// Racine du montage à l'intérieur du système de fichiers (montage partiel, sous-volume).
    pub root: String,
    pub point: String,
    pub fstype: String,
    pub source: String,
}

/// Les noms de `mountinfo` codent l'espace, la tabulation, le saut de ligne et
/// la barre oblique inverse en octal : `\040`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c));
        if octal {
            out.push((b[i + 1] - b'0') << 6 | (b[i + 2] - b'0') << 3 | (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            // identifiant, parent, majeur:mineur, racine, point de montage, options… - type, source, options
            let (left, right) = line.split_once(" - ")?;
            let l: Vec<&str> = left.split(' ').collect();
            let mut r = right.split(' ');
            Some(Mount {
                dev: l.get(2)?.to_string(),
                root: unescape(l.get(3)?),
                point: unescape(l.get(4)?),
                fstype: r.next()?.to_string(),
                source: unescape(r.next().unwrap_or("")),
            })
        })
        .collect()
}

/// Montage qui porte `path` (le plus profond ; à égalité, le plus récent, qui
/// masque les autres), et chemin de `path` dans le système de fichiers monté.
pub fn resolve_mount<'a>(mounts: &'a [Mount], path: &str) -> Option<(&'a Mount, String)> {
    let mut best: Option<(&Mount, &str)> = None;
    for m in mounts {
        let rest = if m.point == "/" { Some(path) } else { path.strip_prefix(m.point.as_str()).filter(|r| r.is_empty() || r.starts_with('/')) };
        if let Some(rest) = rest {
            if best.is_none_or(|(b, _)| m.point.len() >= b.point.len()) {
                best = Some((m, rest));
            }
        }
    }
    let (m, rest) = best?;
    Some((m, format!("{}/{}", m.root.trim_end_matches('/'), rest.trim_start_matches('/'))))
}

/// Sépare un chemin Windows absolu en volume à ouvrir et chemin interne :
/// `\\?\C:\Users\alice` donne (`\\.\C:`, `/Users/alice`). `None` pour un
/// partage réseau, qui n'a pas de volume local.
pub fn split_windows_path(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix(r"\\?\").unwrap_or(path);
    let mut chars = rest.chars();
    let (letter, colon) = (chars.next()?, chars.next()?);
    if !letter.is_ascii_alphabetic() || colon != ':' {
        return None;
    }
    let inner = chars.as_str().replace('\\', "/");
    Some((format!(r"\\.\{}:", letter.to_ascii_uppercase()), if inner.is_empty() { "/".to_string() } else { inner }))
}

/// Lit la réponse de `df -P <dossier>` (macOS) : périphérique et point de montage.
pub fn parse_df(output: &str) -> Option<(String, String)> {
    let fields: Vec<&str> = output.lines().nth(1)?.split_whitespace().collect();
    // Le point de montage suit la colonne « Capacité » ; il peut contenir des espaces.
    let cap = fields.iter().position(|f| f.ends_with('%'))?;
    (cap + 1 < fields.len() && fields[0].starts_with("/dev/")).then(|| (fields[0].to_string(), fields[cap + 1..].join(" ")))
}

// -------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;

    use super::*;

    fn read_trim(path: impl AsRef<Path>) -> String {
        fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
    }

    fn mounts() -> Vec<Mount> {
        parse_mountinfo(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default())
    }

    fn names(dir: &Path) -> Vec<(String, PathBuf)> {
        fs::read_dir(dir).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).collect()
    }

    /// Décrit un disque ou une partition d'après son dossier dans `/sys/block`.
    /// `probe` : essayer de l'ouvrir pour savoir si l'accès est refusé (liste
    /// des périphériques). Ouvrir un lecteur optique peut le faire tourner ou
    /// refermer son tiroir : la description du seul périphérique ouvert s'en passe.
    fn entry(sys: &Path, name: &str, whole: bool, mounts: &[Mount], probe: bool) -> Option<DeviceInfo> {
        // `size` compte toujours des unités de 512 octets, quel que soit le secteur.
        let size = read_trim(sys.join("size")).parse::<u64>().ok()?.checked_mul(512)?;
        if size == 0 {
            return None; // lecteur vide, boucle non attachée
        }
        let mut path = PathBuf::from("/dev").join(name.replace('!', "/"));
        let mut model = format!("{} {}", read_trim(sys.join("device/vendor")), read_trim(sys.join("device/model"))).trim().to_string();
        let mapped = read_trim(sys.join("dm/name"));
        if !mapped.is_empty() {
            // Volume logique LVM, ou volume LUKS une fois déverrouillé : lu ici, il est en clair.
            model = trf!("volume logique « {mapped} »", "logical volume “{mapped}”");
            let by_name = PathBuf::from("/dev/mapper").join(&mapped);
            if by_name.exists() {
                path = by_name;
            }
        }
        let backing = read_trim(sys.join("loop/backing_file"));
        if !backing.is_empty() {
            model = trf!("boucle sur {backing}", "loop on {backing}");
        }
        let dev = read_trim(sys.join("dev"));
        let mut points: Vec<String> = mounts.iter().filter(|m| m.dev == dev).map(|m| m.point.clone()).collect();
        points.dedup();
        let denied = probe && matches!(File::open(&path), Err(e) if e.kind() == io::ErrorKind::PermissionDenied);
        // `start` compte lui aussi des unités de 512 octets ; un disque entier n'en a pas.
        let start = read_trim(sys.join("start")).parse::<u64>().ok().and_then(|s| s.checked_mul(512));
        Some(DeviceInfo { path, whole, size, model, removable: read_trim(sys.join("removable")) == "1", mounts: points, denied, start, ..Default::default() })
    }

    pub fn list() -> Vec<DeviceInfo> {
        let mounts = mounts();
        let mut disks = names(Path::new("/sys/block"));
        disks.retain(|(n, _)| !n.starts_with("ram") && !n.starts_with("zram"));
        disks.sort();
        let mut out = Vec::new();
        for (name, sys) in disks {
            // Chemin interne d'un disque NVMe à plusieurs chemins : sans fichier dans /dev, le disque lui-même est listé.
            if read_trim(sys.join("hidden")) == "1" {
                continue;
            }
            let Some(disk) = entry(&sys, &name, true, &mounts, true) else { continue };
            let (removable, whole) = (disk.removable, disk.path.clone());
            out.push(disk);
            // Les partitions sont les sous-dossiers qui portent un fichier `partition`.
            let mut parts: Vec<(u32, String, PathBuf)> =
                names(&sys).into_iter().filter_map(|(n, p)| Some((read_trim(p.join("partition")).parse().ok()?, n, p))).collect();
            parts.sort();
            for (_, pname, psys) in parts {
                if let Some(mut part) = entry(&psys, &pname, false, &mounts, true) {
                    part.removable = removable;
                    part.disk = Some(whole.clone());
                    out.push(part);
                }
            }
        }
        out
    }

    /// Secteurs logique et physique (`/sys/class/block/…/queue`), nature du
    /// support, début d'une partition, et géométrie de compatibilité BIOS que
    /// présente le pilote (`HDIO_GETGEO`).
    pub fn disk_info(path: &Path, file: &File, len: u64) -> Disk {
        use crate::geometry::{group, Chs};
        use std::ffi::{c_int, c_ulong};
        use std::os::unix::io::AsRawFd;

        let mut disk = Disk::default();
        let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(name) = real.file_name().and_then(|n| n.to_str()) {
            let class = Path::new("/sys/class/block").join(name);
            let sys = fs::canonicalize(&class).unwrap_or(class);
            // Une partition n'a pas de file d'attente : c'est celle de son disque.
            let queue = if sys.join("queue").is_dir() { sys.join("queue") } else { sys.parent().map(|p| p.join("queue")).unwrap_or_default() };
            let num = |p: PathBuf| read_trim(p).parse::<u64>().unwrap_or(0);
            disk.set_sector(num(queue.join("logical_block_size")), tr!("noyau Linux (taille de bloc logique)", "Linux kernel (logical block size)"));
            let physical = num(queue.join("physical_block_size"));
            disk.physical_sector = Disk::valid_sector(physical).then_some(physical as u32);
            match read_trim(queue.join("rotational")).as_str() {
                "1" => disk.params.push((tr!("Type de support", "Media type").into(), tr!("disque rotatif", "rotating disk").into())),
                "0" => disk.params.push((tr!("Type de support", "Media type").into(), tr!("sans pièce mobile (SSD, mémoire flash) ou virtuel", "without moving parts (SSD, flash memory) or virtual").into())),
                _ => {}
            }
            if let Ok(start) = read_trim(sys.join("start")).parse::<u64>() {
                disk.params.push((tr!("Début sur le disque", "Start on the disk").into(), trf!("secteur {} (unités de 512 octets)", "sector {} (512-byte units)", group(start))));
            }
        }
        // struct hd_geometry de <linux/hdreg.h>.
        #[repr(C)]
        struct HdGeometry {
            heads: u8,
            sectors: u8,
            cylinders: u16,
            start: c_ulong,
        }
        extern "C" {
            fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        }
        const HDIO_GETGEO: c_ulong = 0x0301;
        let mut g = HdGeometry { heads: 0, sectors: 0, cylinders: 0, start: 0 };
        // SAFETY : la requête écrit une struct hd_geometry, vers laquelle pointe l'argument.
        let ok = unsafe { ioctl(file.as_raw_fd(), HDIO_GETGEO, &mut g as *mut HdGeometry) == 0 };
        if ok && g.heads > 0 && g.sectors > 0 {
            // Les cylindres tiennent sur 16 bits : recalculés d'après la taille (en unités de 512 octets).
            let per_cylinder = g.heads as u64 * g.sectors as u64;
            disk.set_chs(
                Chs::new(len / 512 / per_cylinder, g.heads as u32, g.sectors as u32),
                tr!("pilote Linux (HDIO_GETGEO, géométrie de compatibilité BIOS ; cylindres recalculés d'après la taille)", "Linux driver (HDIO_GETGEO, BIOS compatibility geometry; cylinders recomputed from the size)"),
            );
        }
        disk
    }

    /// Nom du périphérique dans `/sys/class/block` : `/dev/sdb1` donne `sdb1`,
    /// `/dev/cciss/c0d0` donne `cciss!c0d0`, un lien (`/dev/mapper/vg-lv`) son nœud (`dm-3`).
    fn sys_name(path: &Path) -> Option<String> {
        let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let rel = real.strip_prefix("/dev").ok()?.to_str()?.to_string();
        (!rel.is_empty()).then(|| rel.replace('/', "!"))
    }

    /// Numéro de série du matériel, d'après le dossier d'un disque dans `/sys`
    /// (celui de son disque pour une partition) : attribut `serial` (NVMe, MMC,
    /// virtio), page 0x80 d'un disque SCSI ou SATA, sinon celui du périphérique
    /// USB qui le porte. Vide si le noyau ne le donne pas. Rien n'est demandé au
    /// support : le noyau l'a lu au branchement.
    pub fn hardware_serial(sys: &Path) -> String {
        let disk = if sys.join("partition").exists() { sys.parent().unwrap_or(sys) } else { sys };
        let plain = |p: PathBuf| Some(read_trim(p)).filter(|s| !s.is_empty());
        // Page 0x80 : quatre octets d'en-tête, dont la longueur, puis le numéro en ASCII.
        let page = || {
            let b = fs::read(disk.join("device/vpd_pg80")).ok()?;
            let n = *b.get(3)? as usize;
            let s: String = b.get(4..(4 + n).min(b.len()))?.iter().filter(|c| c.is_ascii_graphic() || **c == b' ').map(|&c| c as char).collect();
            Some(s.trim().to_string()).filter(|s| !s.is_empty())
        };
        let usb = || disk.ancestors().find(|d| d.join("idVendor").exists()).and_then(|d| plain(d.join("serial")));
        plain(disk.join("serial")).or_else(|| plain(disk.join("device/serial"))).or_else(page).or_else(usb).unwrap_or_default()
    }

    /// Ce que le système dit du périphérique ouvert, et de lui seul : modèle,
    /// montages (ceux de ses partitions pour un disque entier), et marque de
    /// lecture seule du noyau. Aucun autre périphérique n'est ouvert pour cela.
    pub fn describe(path: &Path, file: &File) -> Vec<(String, String)> {
        let mut meta = Vec::new();
        let Some(name) = sys_name(path) else { return meta };
        let Ok(sys) = fs::canonicalize(Path::new("/sys/class/block").join(&name)) else { return meta };
        let mounts = mounts();
        let whole = !sys.join("partition").exists();
        if let Some(dev) = entry(&sys, &name, whole, &mounts, false) {
            if !dev.model.is_empty() {
                meta.push((tr!("Modèle", "Model").to_string(), dev.model.clone()));
            }
            let mut points = dev.mounts.clone();
            if whole {
                for (pname, psys) in names(&sys).into_iter().filter(|(_, p)| p.join("partition").exists()) {
                    if let Some(part) = entry(&psys, &pname, false, &mounts, false) {
                        points.extend(part.mounts);
                    }
                }
            }
            if !points.is_empty() {
                meta.push((tr!("Monté sur", "Mounted on").to_string(), points.join(", ")));
            }
        }
        let serial = hardware_serial(&sys);
        if !serial.is_empty() {
            meta.push((super::hardware_serial_label().to_string(), serial));
        }
        meta.push((tr!("Protection en écriture (noyau)", "Write protection (kernel)").to_string(), read_only_text(&sys, file)));
        meta
    }

    /// Marque de lecture seule que le noyau pose sur le périphérique (`blockdev
    /// --setro`, verrou matériel, `/sys/…/ro`) : elle refuse toute écriture,
    /// d'OExplore comme de n'importe quel autre programme.
    fn read_only_text(sys: &Path, file: &File) -> String {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn ioctl(fd: std::ffi::c_int, request: std::ffi::c_ulong, ...) -> std::ffi::c_int;
        }
        // <linux/fs.h> : _IO(0x12, 94).
        const BLKROGET: std::ffi::c_ulong = 0x125E;
        let mut ro: std::ffi::c_int = 0;
        // SAFETY : la requête écrit un int, vers lequel pointe l'argument.
        let by_ioctl = (unsafe { ioctl(file.as_raw_fd(), BLKROGET, &mut ro as *mut std::ffi::c_int) } == 0).then_some(ro != 0);
        let by_sys = match read_trim(sys.join("ro")).as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        match by_ioctl.or(by_sys) {
            Some(true) => tr!("oui : le noyau refuse toute écriture sur ce périphérique", "yes: the kernel refuses any write to this device").into(),
            Some(false) => tr!("non : le noyau accepterait une écriture d'un autre programme ; pour la refuser, `blockdev --setro` sur le périphérique, ou un bloqueur d'écriture", "no: the kernel would accept a write from another program; to refuse it, `blockdev --setro` on the device, or a write blocker").into(),
            None => tr!("inconnue", "unknown").into(),
        }
    }

    pub fn locate(folder: &Path) -> Result<Located> {
        let real = fs::canonicalize(folder).with_context(|| trf!("dossier {} inaccessible", "folder {} inaccessible", folder.display()))?;
        let all = mounts();
        let (m, inner) = resolve_mount(&all, &real.to_string_lossy()).ok_or_else(|| trm!(anyhow!("aucun point de montage ne correspond à {}", "no mount point matches {}", real.display())))?;
        // Le numéro majeur:mineur mène au périphérique bloc, s'il y en a un.
        let uevent = fs::read_to_string(format!("/sys/dev/block/{}/uevent", m.dev)).unwrap_or_default();
        let Some(name) = uevent.lines().find_map(|l| l.strip_prefix("DEVNAME=")) else {
            trm!(bail!(
                "{} se trouve sur un montage « {} » ({}) qui ne repose pas sur un périphérique bloc local : il n'y a rien à lire sous ce système de fichiers", "{} is on a “{}” mount ({}) that does not rest on a local block device: there is nothing to read below this file system",
                real.display(),
                m.fstype,
                m.source
            ));
        };
        Ok(Located { device: PathBuf::from("/dev").join(name), inner, mount: m.point.clone() })
    }

    /// Systèmes de fichiers sans support local : rien de ce qu'on y écrit ne
    /// va sur un disque du poste.
    const NOT_LOCAL: [&str; 17] = [
        "tmpfs", "ramfs", "devtmpfs", "proc", "sysfs", "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "virtiofs", "afs", "ceph", "glusterfs", "fuse.sshfs", "fuse.rclone",
    ];

    /// Le périphérique bloc qui porte `dir` : `Some(Some(nom))` ; `Some(None)`
    /// s'il n'est sur aucun disque du poste (mémoire, réseau) ; `None` si on
    /// ne peut pas le savoir (ZFS, montage superposé…).
    fn holder(dir: &Path) -> Option<Option<String>> {
        let real = fs::canonicalize(dir).ok()?;
        let all = mounts();
        let (m, _) = resolve_mount(&all, &real.to_string_lossy())?;
        // Le numéro majeur:mineur du montage mène au périphérique bloc.
        let uevent = fs::read_to_string(format!("/sys/dev/block/{}/uevent", m.dev)).unwrap_or_default();
        if let Some(name) = uevent.lines().find_map(|l| l.strip_prefix("DEVNAME=")) {
            return Some(Some(Path::new(name).file_name()?.to_str()?.to_string()));
        }
        // Numéro anonyme (btrfs, bcachefs) : la source du montage désigne le périphérique.
        if m.source.starts_with("/dev/") {
            return Some(Some(fs::canonicalize(&m.source).ok()?.file_name()?.to_str()?.to_string()));
        }
        // Mémoire, réseau : sur aucun disque du poste. Le reste : invérifiable.
        NOT_LOCAL.contains(&m.fstype.as_str()).then_some(None)
    }

    /// Nom du nœud examiné : /dev/mapper/vg-lv, /dev/disk/by-id/… sont des liens vers le vrai (dm-3, sdb).
    fn node_name(device: &Path) -> Option<String> {
        Some(fs::canonicalize(device).ok()?.file_name()?.to_str()?.to_string())
    }

    pub fn carries(device: &Path, dir: &Path) -> Option<bool> {
        let target = node_name(device)?;
        Some(holder(dir)?.is_some_and(|name| stacked_on(&name, &target, 0)))
    }

    pub fn shares_disk(device: &Path, dir: &Path) -> Option<bool> {
        let target = node_name(device)?;
        let Some(name) = holder(dir)? else { return Some(false) };
        let disks = physical_disks(Path::new("/sys/class/block"), &target, 0);
        if disks.is_empty() {
            return None;
        }
        Some(disks.iter().any(|d| stacked_on(&name, d, 0)))
    }

    /// Disques sur lesquels repose le périphérique bloc `name`, d'après
    /// `class` (`/sys/class/block`) : lui-même pour un disque, le disque d'une
    /// partition, ceux des couches (dm, md) dont il est fait. Vide : inconnu.
    pub(super) fn physical_disks(class: &Path, name: &str, depth: u32) -> Vec<String> {
        let sys = class.join(name);
        if depth > 8 || !sys.exists() {
            return Vec::new();
        }
        let slaves = names(&sys.join("slaves"));
        if !slaves.is_empty() {
            let mut out: Vec<String> = slaves.iter().flat_map(|(n, _)| physical_disks(class, n, depth + 1)).collect();
            out.sort();
            out.dedup();
            return out;
        }
        if sys.join("partition").exists() {
            // /sys/class/block/sdb1 → /sys/devices/…/block/sdb/sdb1 : le disque est le dossier parent.
            let parent = fs::canonicalize(&sys).ok().and_then(|p| p.parent()?.file_name()?.to_str().map(str::to_string));
            return parent.map_or_else(Vec::new, |p| physical_disks(class, &p, depth + 1));
        }
        vec![name.to_string()]
    }

    /// Vrai si le périphérique bloc `name` est `target`, l'une de ses
    /// partitions, ou repose sur lui à travers des couches (dm, md).
    fn stacked_on(name: &str, target: &str, depth: u32) -> bool {
        let class = Path::new("/sys/class/block");
        if name == target {
            return true;
        }
        // Une partition est rangée sous son disque dans /sys/devices.
        if let (Ok(a), Ok(b)) = (fs::canonicalize(class.join(name)), fs::canonicalize(class.join(target))) {
            if a.starts_with(&b) {
                return true;
            }
        }
        depth < 8 && names(&class.join(name).join("slaves")).iter().any(|(n, _)| stacked_on(n, target, depth + 1))
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;

    use super::*;
    use crate::catalog::{le32, le64};
    use crate::geometry::Chs;

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            device: *mut c_void,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetVolumePathNameW(file: *const u16, root: *mut u16, len: u32) -> i32;
        fn GetVolumeNameForVolumeMountPointW(mount: *const u16, name: *mut u16, len: u32) -> i32;
    }

    const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    /// Sorte de périphérique « disque » (`FILE_DEVICE_DISK`).
    const DISK: u32 = 7;
    const FSCTL_ALLOW_EXTENDED_DASD_IO: u32 = 0x0009_0083;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    /// Interroge le pilote ; retourne le nombre d'octets écrits dans `output`.
    fn ioctl(file: &File, code: u32, input: &[u8], output: &mut [u8]) -> Option<usize> {
        let mut returned = 0u32;
        let inp = if input.is_empty() { ptr::null() } else { input.as_ptr().cast::<c_void>() };
        let out = if output.is_empty() { ptr::null_mut() } else { output.as_mut_ptr().cast::<c_void>() };
        // SAFETY : les tampons sont valides pour les longueurs annoncées, et le
        // descripteur appartient à `file`, vivant pendant tout l'appel.
        let ok = unsafe { DeviceIoControl(file.as_raw_handle().cast(), code, inp, input.len() as u32, out, output.len() as u32, &mut returned, ptr::null_mut()) };
        (ok != 0).then_some(returned as usize)
    }

    pub fn geometry(file: &mut File) -> io::Result<(u64, u64)> {
        // Sur un volume, autorise la lecture des derniers secteurs, situés après
        // le système de fichiers (copie du secteur d'amorçage NTFS). Sans effet
        // sur un disque physique, et sans conséquence si le pilote refuse.
        let _ = ioctl(file, FSCTL_ALLOW_EXTENDED_DASD_IO, &[], &mut []);
        let mut length = [0u8; 8];
        match ioctl(file, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut length) {
            Some(n) if n >= 8 => {}
            _ => return Err(io::Error::last_os_error()),
        }
        // DISK_GEOMETRY : la taille de secteur est le dernier champ, à l'octet 20.
        let mut geo = [0u8; 24];
        let sector = match ioctl(file, IOCTL_DISK_GET_DRIVE_GEOMETRY, &[], &mut geo) {
            Some(n) if n >= 24 => le32(&geo, 20) as u64,
            _ => 512,
        };
        Ok((u64::from_le_bytes(length), sector))
    }

    /// Géométrie et secteur logique (DISK_GEOMETRY), secteur physique
    /// (STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR).
    pub fn disk_info(file: &File) -> Disk {
        let mut disk = Disk::default();
        let source = tr!("pilote Windows (IOCTL_DISK_GET_DRIVE_GEOMETRY)", "Windows driver (IOCTL_DISK_GET_DRIVE_GEOMETRY)");
        // DISK_GEOMETRY : cylindres (8 octets), type de média, pistes par cylindre, secteurs par piste, octets par secteur.
        let mut geo = [0u8; 24];
        if ioctl(file, IOCTL_DISK_GET_DRIVE_GEOMETRY, &[], &mut geo).is_some_and(|n| n >= 24) {
            disk.set_sector(le32(&geo, 20) as u64, source);
            disk.set_chs(Chs::new(le64(&geo, 0), le32(&geo, 12), le32(&geo, 16)), source);
            match le32(&geo, 8) {
                11 => disk.params.push((tr!("Type de support", "Media type").into(), tr!("support amovible", "removable medium").into())),
                12 => disk.params.push((tr!("Type de support", "Media type").into(), tr!("disque fixe", "fixed disk").into())),
                _ => {}
            }
        }
        // STORAGE_PROPERTY_QUERY : propriété 6 (alignement d'accès), requête standard.
        let mut query = [0u8; 12];
        query[0] = 6;
        let mut out = [0u8; 28];
        if ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out).is_some_and(|n| n >= 24) {
            let physical = le32(&out, 20) as u64;
            disk.physical_sector = Disk::valid_sector(physical).then_some(physical as u32);
        }
        disk
    }

    /// Modèle du disque, caractère amovible et numéro de série du matériel
    /// (STORAGE_DEVICE_DESCRIPTOR).
    pub fn model(file: &File) -> (String, bool, String) {
        let mut out = [0u8; 1024];
        // STORAGE_PROPERTY_QUERY à zéro : propriété « périphérique », requête standard.
        let Some(n) = ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &[0u8; 12], &mut out) else {
            return (String::new(), false, String::new());
        };
        let out = &out[..n.min(out.len())];
        // Les textes sont désignés par leur position dans le tampon ; 0 : absent.
        let text = |field: usize| -> String {
            // Descripteur trop court pour ce champ, texte absent (0) ou sans objet (-1).
            let at = if field + 4 <= out.len() { le32(out, field) as usize } else { 0 };
            if at == 0 || at >= out.len() {
                return String::new();
            }
            String::from_utf8_lossy(out[at..].split(|&c| c == 0).next().unwrap_or(&[])).trim().to_string()
        };
        (format!("{} {}", text(12), text(16)).trim().to_string(), out.get(10).is_some_and(|&b| b != 0), text(24))
    }

    pub fn describe(_path: &Path, file: &File) -> Vec<(String, String)> {
        let (model, _, serial) = model(file);
        [(tr!("Modèle", "Model"), model), (super::hardware_serial_label(), serial)].into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v)).collect()
    }

    /// Ouvre un volume ou un disque sans demander aucun droit : assez pour
    /// savoir où il se trouve, pas pour en lire le contenu. Ouvrir en lecture
    /// le volume du système (`\\.\C:`) demande d'être administrateur ; ceci, non.
    /// Le système de fichiers n'est pas monté non plus : la réponse vient aussi
    /// pour un volume que Windows ne reconnaît pas.
    fn open_unread(path: &str) -> Option<File> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().access_mode(0).open(path).ok()
    }

    /// Où se trouve un volume : (disque, position), s'il tient en un seul
    /// morceau sur un seul disque.
    fn position(volume: &str) -> Option<(u32, u64)> {
        let file = open_unread(volume)?;
        let mut out = [0u8; 8 + 24 * 32];
        let n = ioctl(&file, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out)?;
        match disk_extents(&out[..n])[..] {
            [(disk, start, _)] => Some((disk, start)),
            _ => None,
        }
    }

    fn probe(out: &mut Vec<DeviceInfo>, path: String, whole: bool, mounts: Vec<String>, removable: bool) {
        match File::open(&path) {
            Ok(mut file) => {
                let size = geometry(&mut file).map_or(0, |g| g.0);
                if size == 0 {
                    return; // lecteur sans support
                }
                let (model, rem, _) = model(&file);
                out.push(DeviceInfo { path: path.into(), whole, size, model, removable: removable || rem, mounts, ..Default::default() });
            }
            // Le périphérique existe, mais il faut être administrateur pour le lire.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                out.push(DeviceInfo { path: path.into(), whole, removable, mounts, denied: true, ..Default::default() });
            }
            Err(_) => {}
        }
    }

    pub fn list() -> Vec<DeviceInfo> {
        let (mut disks, mut volumes) = (Vec::new(), Vec::new());
        // Les numéros ne se suivent pas toujours : un lecteur de cartes en prend un par fente.
        for n in 0..64 {
            probe(&mut disks, format!(r"\\.\PhysicalDrive{n}"), true, Vec::new(), false);
        }
        // SAFETY : fonction sans argument, qui retourne un masque de bits.
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u8 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY : `root` est une chaîne UTF-16 terminée par un zéro.
            let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
            if matches!(kind, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK) {
                let path = format!(r"\\.\{letter}:");
                let before = volumes.len();
                probe(&mut volumes, path.clone(), false, vec![format!("{letter}:")], matches!(kind, DRIVE_REMOVABLE | DRIVE_CDROM));
                if let (Some(v), Some((disk, start))) = (volumes.get_mut(before), position(&path)) {
                    (v.disk, v.start) = (Some(format!(r"\\.\PhysicalDrive{disk}").into()), Some(start));
                }
            }
        }
        under_disks(disks, volumes)
    }

    pub fn locate(folder: &Path) -> Result<Located> {
        let real = std::fs::canonicalize(folder).with_context(|| trf!("dossier {} inaccessible", "folder {} inaccessible", folder.display()))?;
        let Some((device, inner)) = split_windows_path(&real.to_string_lossy()) else {
            trm!(bail!("{} n'est pas sur un lecteur local (partage réseau ?) : il n'y a pas de volume à lire sous ce dossier", "{} is not on a local drive (network share?): there is no volume to read below this folder", real.display()));
        };
        let mount = device.trim_start_matches(r"\\.\").to_string();
        Ok(Located { device: PathBuf::from(device), inner, mount })
    }

    /// Où se trouve un dossier du poste.
    enum Place {
        /// Partage réseau : sur aucun disque du poste.
        Network,
        /// Volume local, sous la forme à ouvrir : `\\?\Volume{…}`, sinon `\\.\C:`.
        Volume(String),
    }

    /// Texte UTF-16 terminé par un zéro, tel que Windows le rend.
    fn from_wide(text: &[u16]) -> String {
        String::from_utf16_lossy(text.split(|&c| c == 0).next().unwrap_or_default())
    }

    /// Nom unique (`\\?\Volume{…}`) du volume monté en `mount` (`C:\`, ou un
    /// dossier de montage), quels que soient sa lettre et ses autres montages.
    fn volume_name(mount: &str) -> Option<String> {
        let mount = mount.strip_prefix(r"\\?\").unwrap_or(mount);
        let wide: Vec<u16> = format!("{}\\", mount.trim_end_matches('\\')).encode_utf16().chain([0]).collect();
        let mut name = [0u16; 64];
        // SAFETY : chaîne UTF-16 terminée par un zéro ; tampon valide pour la longueur annoncée.
        let ok = unsafe { GetVolumeNameForVolumeMountPointW(wide.as_ptr(), name.as_mut_ptr(), name.len() as u32) };
        (ok != 0).then(|| from_wide(&name).trim_end_matches('\\').to_string()).filter(|n| !n.is_empty())
    }

    /// Le volume qui porte le dossier existant `dir`. Un volume peut être monté
    /// dans un dossier d'un autre (`C:\montage`), sans lettre à lui : c'est le
    /// point de montage qui le désigne, pas la lettre qui ouvre le chemin.
    fn place(dir: &Path) -> Option<Place> {
        use std::os::windows::ffi::OsStrExt;
        let real = std::fs::canonicalize(dir).ok()?;
        let text = real.to_string_lossy().to_string();
        // Partage réseau (`\\?\UNC\serveur\partage`) : sur aucun volume local.
        if text.starts_with(r"\\?\UNC\") || (text.starts_with(r"\\") && !text.starts_with(r"\\?\") && !text.starts_with(r"\\.\")) {
            return Some(Place::Network);
        }
        let wide: Vec<u16> = real.as_os_str().encode_wide().chain([0]).collect();
        let mut root = vec![0u16; wide.len() + 8];
        // SAFETY : chaîne UTF-16 terminée par un zéro ; tampon valide pour la longueur annoncée.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
        let root = if ok != 0 { from_wide(&root) } else { String::new() };
        if let Some(name) = Some(&root).filter(|r| !r.is_empty()).and_then(|r| volume_name(r)) {
            return Some(Place::Volume(name));
        }
        // Volume sans nom unique : sa lettre, sauf s'il est monté dans un dossier
        // (la lettre serait alors celle d'un autre volume).
        let (volume, _) = split_windows_path(&text)?;
        (root.is_empty() || split_windows_path(&root).is_some_and(|(_, inner)| inner == "/")).then_some(Place::Volume(volume))
    }

    /// Numéro d'un disque entier : 1 pour `\\.\PHYSICALDRIVE1`.
    fn drive_number(key: &str) -> Option<u32> {
        key.strip_prefix(r"\\.\PHYSICALDRIVE")?.parse().ok()
    }

    /// Périphériques physiques qui portent un volume, (sorte, numéro) :
    /// plusieurs disques pour un volume réparti. Un lecteur optique n'a pas
    /// d'étendues sur un disque, mais il a son propre numéro. `None` : inconnu.
    fn carriers(volume: &str) -> Option<Vec<(u32, u32)>> {
        let file = open_unread(volume)?;
        let mut out = [0u8; 8 + 24 * 32];
        let disks = ioctl(&file, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out).map(|n| disk_numbers(&out[..n])).unwrap_or_default();
        if !disks.is_empty() {
            return Some(disks.into_iter().map(|n| (DISK, n)).collect());
        }
        let mut out = [0u8; 12];
        let n = ioctl(&file, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut out)?;
        storage_number(&out[..n.min(out.len())]).map(|d| vec![d])
    }

    pub fn shares_disk(device: &Path, dir: &Path) -> Option<bool> {
        let volume = match place(dir)? {
            Place::Network => return Some(false),
            Place::Volume(v) => v,
        };
        let target = windows_device_key(&device.to_string_lossy())?;
        let examined = match drive_number(&target) {
            Some(n) => vec![(DISK, n)],
            None => carriers(&target)?,
        };
        Some(carriers(&volume)?.iter().any(|d| examined.contains(d)))
    }

    pub fn carries(device: &Path, dir: &Path) -> Option<bool> {
        let volume = match place(dir)? {
            Place::Network => return Some(false),
            Place::Volume(v) => v,
        };
        // Forme inconnue du périphérique examiné : rien n'est affirmé.
        let target = windows_device_key(&device.to_string_lossy())?;
        match drive_number(&target) {
            Some(n) => Some(carriers(&volume)?.contains(&(DISK, n))),
            // Un volume examiné : le même, sous sa lettre ou sous son nom unique.
            None => Some(volume.eq_ignore_ascii_case(&target) || volume_name(target.trim_start_matches(r"\\.\")).is_some_and(|n| n.eq_ignore_ascii_case(&volume))),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Le dossier temporaire est sur son volume et sur son disque, et pas sur
        /// un autre : établi sans droit de lecture sur le volume, donc aussi
        /// sans être administrateur (avant, tout était refusé faute de savoir).
        #[test]
        fn dossier_temporaire_sur_son_volume() {
            let dir = std::env::temp_dir();
            let real = std::fs::canonicalize(&dir).unwrap();
            let Some((letter, _)) = split_windows_path(&real.to_string_lossy()) else { return };
            let Some(Place::Volume(volume)) = place(&dir) else { panic!("volume du dossier temporaire inconnu") };
            let own = Path::new(&letter);
            assert_eq!(carries(own, &dir), Some(true), "{letter} ({volume})");
            let disks = carriers(&volume).expect("disque du volume connu");
            assert_eq!(carriers(&letter), Some(disks.clone()), "par la lettre comme par le nom du volume");
            assert_eq!(shares_disk(own, &dir), Some(true));
            for (kind, n) in disks {
                assert_eq!(kind, DISK);
                let whole = PathBuf::from(format!(r"\\.\PhysicalDrive{n}"));
                assert_eq!((carries(&whole, &dir), shares_disk(&whole, &dir)), (Some(true), Some(true)));
            }
            // Un autre disque : « non » est établi, et l'écriture permise.
            let other = Path::new(r"\\.\PhysicalDrive63");
            assert_eq!((carries(other, &dir), shares_disk(other, &dir)), (Some(false), Some(false)));
        }
    }
}

// -------------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_int, c_ulong};
    use std::os::unix::io::AsRawFd;
    use std::process::Command;

    use super::*;

    extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    // <sys/disk.h> : _IOR('d', 24, uint32_t) et _IOR('d', 25, uint64_t).
    const DKIOCGETBLOCKSIZE: c_ulong = 0x4004_6418;
    const DKIOCGETBLOCKCOUNT: c_ulong = 0x4008_6419;

    // <sys/disk.h> : _IOR('d', 77, uint32_t).
    const DKIOCGETPHYSICALBLOCKSIZE: c_ulong = 0x4004_644D;

    /// Secteurs logique et physique d'un disque.
    pub fn disk_info(file: &File, sector: u64) -> Disk {
        let mut disk = Disk::default();
        disk.set_sector(sector, tr!("pilote macOS (DKIOCGETBLOCKSIZE)", "macOS driver (DKIOCGETBLOCKSIZE)"));
        let mut physical = 0u32;
        // SAFETY : la requête écrit un uint32_t, vers lequel pointe l'argument.
        if unsafe { ioctl(file.as_raw_fd(), DKIOCGETPHYSICALBLOCKSIZE, &mut physical as *mut u32) } == 0 {
            disk.physical_sector = Disk::valid_sector(physical as u64).then_some(physical);
        }
        disk
    }

    /// Taille et secteur d'un disque ; `None` si ce n'est pas un disque.
    pub fn geometry(file: &File) -> Option<(u64, u64)> {
        let (mut size, mut count) = (0u32, 0u64);
        let fd = file.as_raw_fd();
        // SAFETY : chaque requête écrit exactement le type vers lequel pointe son argument.
        let ok = unsafe { ioctl(fd, DKIOCGETBLOCKSIZE, &mut size as *mut u32) == 0 && ioctl(fd, DKIOCGETBLOCKCOUNT, &mut count as *mut u64) == 0 };
        (ok && size > 0).then(|| (count.saturating_mul(size as u64), size as u64))
    }

    pub fn list() -> Vec<DeviceInfo> {
        // /dev/rdisk2 : disque entier ; /dev/rdisk2s1 : l'une de ses tranches.
        let mut found: Vec<(u32, u32, String)> = std::fs::read_dir("/dev")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let mut parts = name.strip_prefix("rdisk")?.splitn(2, 's');
                let disk = parts.next()?.parse().ok()?;
                let slice = match parts.next() {
                    Some(s) => s.parse::<u32>().ok()? + 1,
                    None => 0,
                };
                Some((disk, slice, name))
            })
            .collect();
        found.sort();
        found
            .into_iter()
            .map(|(disk, slice, name)| {
                let path = PathBuf::from("/dev").join(name);
                let opened = File::open(&path);
                let denied = matches!(&opened, Err(e) if e.kind() == io::ErrorKind::PermissionDenied);
                let size = opened.ok().and_then(|f| geometry(&f)).map_or(0, |g| g.0);
                let disk = (slice > 0).then(|| PathBuf::from(format!("/dev/rdisk{disk}")));
                DeviceInfo { path, whole: slice == 0, size, denied, disk, ..Default::default() }
            })
            .filter(|d| d.size > 0 || d.denied)
            .collect()
    }

    pub fn locate(folder: &Path) -> Result<Located> {
        let real = std::fs::canonicalize(folder).with_context(|| trf!("dossier {} inaccessible", "folder {} inaccessible", folder.display()))?;
        let out = Command::new("/bin/df").arg("-P").arg(&real).output().context(tr!("commande df indisponible", "df command unavailable"))?;
        let Some((dev, mount)) = parse_df(&String::from_utf8_lossy(&out.stdout)) else {
            trm!(bail!("{} n'est pas sur un disque local : il n'y a pas de volume à lire sous ce dossier", "{} is not on a local disk: there is no volume to read below this folder", real.display()));
        };
        let inner = format!("/{}", real.strip_prefix(&mount).unwrap_or(&real).to_string_lossy().trim_start_matches('/'));
        // Périphérique « brut », sans le cache du noyau : /dev/disk2s1 → /dev/rdisk2s1.
        Ok(Located { device: PathBuf::from(dev.replacen("/dev/disk", "/dev/rdisk", 1)), inner, mount })
    }

    /// Disques entiers (`disk0`) sur lesquels repose la tranche ou le volume
    /// `name` : pour un volume APFS, ceux des tranches physiques de son
    /// conteneur, que `diskutil` nomme. `None` : inconnu.
    fn physical_disks(name: &str) -> Option<Vec<String>> {
        let out = Command::new("/usr/sbin/diskutil").arg("info").arg(name).output().ok()?;
        let stores = parse_physical_stores(&String::from_utf8_lossy(&out.stdout));
        let slices = if stores.is_empty() { vec![name.to_string()] } else { stores };
        let disks: Vec<String> = slices.iter().filter_map(|s| mac_whole_disk(s)).collect();
        (!disks.is_empty()).then_some(disks)
    }

    pub fn shares_disk(device: &Path, dir: &Path) -> Option<bool> {
        let real = std::fs::canonicalize(dir).ok()?;
        let Ok(located) = locate(dir) else {
            // Comme pour `carries` : un montage qui n'est pas un disque (réseau, devfs) est sur aucun disque du poste.
            let out = Command::new("/bin/df").arg("-P").arg(&real).output().ok()?;
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let first = text.lines().nth(1).and_then(|l| l.split_whitespace().next());
            return first.filter(|f| !f.starts_with("/dev/")).map(|_| false);
        };
        let target = mac_disk_name(device)?;
        let volume = mac_disk_name(&located.device)?;
        let (a, b) = (physical_disks(&target)?, physical_disks(&volume)?);
        Some(a.iter().any(|d| b.contains(d)))
    }

    pub fn carries(device: &Path, dir: &Path) -> Option<bool> {
        let real = std::fs::canonicalize(dir).ok()?;
        let out = Command::new("/bin/df").arg("-P").arg(&real).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let Ok(located) = locate(dir) else {
            // df a répondu, pour un montage qui n'est pas un disque (réseau, devfs, autofs) : sur aucun disque du poste.
            let first = text.lines().nth(1).and_then(|l| l.split_whitespace().next());
            return first.filter(|f| !f.starts_with("/dev/")).map(|_| false);
        };
        let target = mac_disk_name(device)?;
        let volume = mac_disk_name(&located.device)?;
        if mac_within(&volume, &target) {
            return Some(true);
        }
        // Volume APFS : son conteneur (disk3) est un disque synthétique, posé sur
        // une tranche physique (disk0s2) que `diskutil` nomme.
        let out = Command::new("/usr/sbin/diskutil").arg("info").arg(&volume).output().ok()?;
        Some(parse_physical_stores(&String::from_utf8_lossy(&out.stdout)).iter().any(|store| mac_within(store, &target)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeros_de_disque_windows() {
        // Volume réparti sur les disques 1 et 3.
        let mut b = vec![0u8; 8 + 2 * 24];
        b[0] = 2;
        b[8] = 1;
        b[8 + 24] = 3;
        assert_eq!(disk_numbers(&b), vec![1, 3]);
        assert_eq!(disk_numbers(&b[..20]), vec![1], "réponse tronquée : seuls les extents entiers comptent");
        assert!(disk_numbers(&[]).is_empty());
    }

    /// Un volume sans étendues sur un disque (lecteur optique) : sa sorte et son numéro.
    #[test]
    fn numero_de_peripherique_windows() {
        let mut b = [0u8; 12];
        (b[0], b[4]) = (2, 1);
        b[8..].fill(0xFF);
        assert_eq!(storage_number(&b), Some((2, 1)));
        assert_eq!(storage_number(&b[..8]), None, "réponse tronquée : rien n'est affirmé");
    }

    /// Position des volumes, dans la même réponse.
    #[test]
    fn etendues_d_un_volume_windows() {
        let mut b = vec![0u8; 8 + 24];
        (b[0], b[8]) = (1, 2);
        b[16..24].copy_from_slice(&1_048_576u64.to_le_bytes());
        b[24..32].copy_from_slice(&50_000u64.to_le_bytes());
        assert_eq!(disk_extents(&b), vec![(2, 1_048_576, 50_000)]);
        assert!(disk_extents(&b[..20]).is_empty() && disk_extents(&[]).is_empty());
    }

    fn vu(path: &str, disk: Option<&str>, start: Option<u64>, size: u64) -> DeviceInfo {
        DeviceInfo { path: path.into(), whole: disk.is_none(), disk: disk.map(PathBuf::from), start, size, ..Default::default() }
    }

    fn lue(number: usize, offset: u64, len: u64, content: &str) -> Listed {
        Listed { number, offset, len, content: content.into() }
    }

    /// Carte mémoire de Raspberry Pi sous Windows : seule la partition FAT a une
    /// lettre ; les autres, lues dans la table, sont listées avec elle.
    #[test]
    fn partitions_sans_lettre_listees() {
        let (d0, d1) = (r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive1");
        let liste = under_disks(vec![vu(d0, None, None, 500), vu(d1, None, None, 100)], vec![vu(r"\\.\E:", Some(d1), Some(4), 10), vu(r"\\.\C:", Some(d0), Some(30), 400), vu(r"\\.\Z:", Some(r"\\.\PhysicalDrive9"), Some(0), 1)]);
        assert_eq!(liste.iter().map(|d| d.path.to_string_lossy().into_owned()).collect::<Vec<_>>(), [d0, r"\\.\C:", d1, r"\\.\E:", r"\\.\Z:"]);
        let own = merge_table(&liste[2], vec![liste[3].clone()], vec![lue(1, 4, 10, "FAT32"), lue(3, 20, 80, "ext4")]);
        assert_eq!(own.len(), 2);
        assert_eq!((own[0].path.to_str(), own[0].table_only, own[0].content.as_str()), (Some(r"\\.\E:"), None, "FAT32"));
        assert_eq!((own[1].path.to_str(), own[1].table_only, own[1].start), (Some(d1), Some(3), Some(20)), "s'ouvre par son disque");
        assert_eq!(own[1].title(), "Partition 3 — 80 o — ext4");
    }

    /// macOS ne donne pas la position des tranches : reconnues à leur taille, dans l'ordre.
    #[test]
    fn tranches_macos_reconnues_a_leur_taille() {
        let d = vu("/dev/rdisk2", None, None, 100);
        let own = vec![vu("/dev/rdisk2s1", Some("/dev/rdisk2"), None, 10), vu("/dev/rdisk2s2", Some("/dev/rdisk2"), None, 10)];
        let l = merge_table(&d, own, vec![lue(1, 5, 10, "FAT32"), lue(2, 20, 10, "ext4"), lue(3, 40, 7, "XFS")]);
        assert_eq!(l.iter().map(|x| (x.path.to_str().unwrap(), x.content.as_str(), x.table_only)).collect::<Vec<_>>(), [("/dev/rdisk2s1", "FAT32", None), ("/dev/rdisk2s2", "ext4", None), ("/dev/rdisk2", "XFS", Some(3))]);
        // Une partition du système absente de la table (étendue, sous Linux) reste listée.
        assert_eq!(merge_table(&d, vec![vu("/dev/sdb4", Some("/dev/sdb"), Some(3), 1)], Vec::new()).len(), 1);
    }

    /// Formes d'un périphérique Windows que la garde sait comparer (point 4 de
    /// la revue : `//./E:` n'était pas reconnu, et l'écriture était permise).
    #[test]
    fn peripheriques_windows_normalises() {
        assert_eq!(windows_device_key(r"\\.\e:").as_deref(), Some(r"\\.\E:"));
        assert_eq!(windows_device_key("//./E:").as_deref(), Some(r"\\.\E:"));
        assert_eq!(windows_device_key(r"\\?\E:\").as_deref(), Some(r"\\.\E:"));
        assert_eq!(windows_device_key(r"\\.\PhysicalDrive01").as_deref(), Some(r"\\.\PHYSICALDRIVE1"));
        assert_eq!(windows_device_key("//./physicaldrive3").as_deref(), Some(r"\\.\PHYSICALDRIVE3"));
        assert_eq!(windows_device_key(r"\\.\HarddiskVolume3"), None);
        assert_eq!(windows_device_key(r"\\?\Volume{0a1b2c3d-0000-0000-0000-100000000000}"), None);
        assert_eq!(windows_device_key(r"\\.\PhysicalDrive"), None);
        assert_eq!(windows_device_key("C:"), None);
    }

    #[test]
    fn disques_entiers_macos() {
        assert_eq!(mac_whole_disk("disk2s1").as_deref(), Some("disk2"));
        assert_eq!(mac_whole_disk("disk10").as_deref(), Some("disk10"));
        assert_eq!(mac_whole_disk("disk0s2").as_deref(), Some("disk0"));
        assert_eq!(mac_whole_disk("disks1"), None);
        assert_eq!(mac_whole_disk("sda"), None);
    }

    /// Disques sous un périphérique Linux, d'après une copie réduite de
    /// /sys/class/block (audit de la quarante-cinquième passe, M5) : une
    /// partition mène à son disque, un volume dm à ceux de ses couches.
    #[cfg(target_os = "linux")]
    #[test]
    fn disques_physiques_linux() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("oexplore-sys-block-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (dev, class) = (base.join("devices"), base.join("class"));
        for d in ["pci/block/sdb/sdb1", "pci/block/sdb/sdb2", "pci/block/sdc/sdc1", "virtual/block/dm-0/slaves", "virtual/block/md0/slaves", "virtual/block/md0/md0p1"] {
            std::fs::create_dir_all(dev.join(d)).unwrap();
        }
        for p in ["pci/block/sdb/sdb1", "pci/block/sdb/sdb2", "pci/block/sdc/sdc1", "virtual/block/md0/md0p1"] {
            std::fs::write(dev.join(p).join("partition"), "1").unwrap();
        }
        std::fs::create_dir_all(&class).unwrap();
        for (n, p) in [("sdb", "pci/block/sdb"), ("sdb1", "pci/block/sdb/sdb1"), ("sdb2", "pci/block/sdb/sdb2"), ("sdc", "pci/block/sdc"), ("sdc1", "pci/block/sdc/sdc1"), ("dm-0", "virtual/block/dm-0"), ("md0", "virtual/block/md0"), ("md0p1", "virtual/block/md0/md0p1")] {
            symlink(dev.join(p), class.join(n)).unwrap();
        }
        // dm-0 (LVM) sur sdb2 et sdc1 ; md0 sur sdb1 et sdc1.
        symlink(class.join("sdb2"), dev.join("virtual/block/dm-0/slaves/sdb2")).unwrap();
        symlink(class.join("sdc1"), dev.join("virtual/block/dm-0/slaves/sdc1")).unwrap();
        symlink(class.join("sdb1"), dev.join("virtual/block/md0/slaves/sdb1")).unwrap();
        symlink(class.join("sdc1"), dev.join("virtual/block/md0/slaves/sdc1")).unwrap();
        let disks = |n: &str| linux::physical_disks(&class, n, 0);
        assert_eq!(disks("sdb"), vec!["sdb"]);
        assert_eq!(disks("sdb1"), vec!["sdb"]);
        assert_eq!(disks("dm-0"), vec!["sdb", "sdc"]);
        assert_eq!(disks("md0p1"), vec!["sdb", "sdc"]);
        assert!(disks("absent").is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Numéro de série du matériel : page 0x80 d'un disque SATA, attribut d'un
    /// NVMe, descripteur USB d'une clé, et celui du disque pour une partition.
    #[cfg(target_os = "linux")]
    #[test]
    fn numero_de_serie_linux() {
        let base = std::env::temp_dir().join(format!("oexplore-sys-serie-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (sata, nvme, cle) = (base.join("ata1/block/sda"), base.join("nvme0/nvme0n1"), base.join("usb1/1-2/1-2:1.0/host4/block/sdb"));
        for d in [sata.join("device"), sata.join("sda1"), nvme.join("device"), cle.join("device")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(sata.join("sda1/partition"), "1\n").unwrap();
        std::fs::write(sata.join("device/vpd_pg80"), b"\x00\x80\x00\x0a  WD-12AB \0\0").unwrap();
        std::fs::write(nvme.join("device/serial"), "S4EVNX0M123456      \n").unwrap();
        std::fs::write(base.join("usb1/1-2/idVendor"), "0781\n").unwrap();
        std::fs::write(base.join("usb1/1-2/serial"), "4C530001\n").unwrap();
        assert_eq!(linux::hardware_serial(&sata), "WD-12AB");
        assert_eq!(linux::hardware_serial(&sata.join("sda1")), "WD-12AB");
        assert_eq!(linux::hardware_serial(&nvme), "S4EVNX0M123456");
        assert_eq!(linux::hardware_serial(&cle), "4C530001");
        assert_eq!(linux::hardware_serial(&base), "");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn disques_macos() {
        assert_eq!(mac_disk_name(Path::new("/dev/rdisk2s1")).as_deref(), Some("disk2s1"));
        assert_eq!(mac_disk_name(Path::new("/dev/disk4")).as_deref(), Some("disk4"));
        assert_eq!(mac_disk_name(Path::new("/dev/sda")), None);
        assert!(mac_within("disk2s1", "disk2") && mac_within("disk2", "disk2"));
        assert!(!mac_within("disk21s1", "disk2") && !mac_within("disk2", "disk2s1"));
        let info = "   Device Identifier:         disk3s5\n   APFS Container:            disk3\n   APFS Physical Store:       disk0s2\n";
        assert_eq!(parse_physical_stores(info), vec!["disk0s2"]);
    }

    /// Le dossier courant est sur le périphérique que `locate` lui trouve, et
    /// pas sur un autre. Sans périphérique bloc derrière (conteneur, réseau),
    /// rien à vérifier.
    #[cfg(target_os = "linux")]
    #[test]
    fn dossier_sur_son_peripherique() {
        let here = std::env::current_dir().unwrap();
        let Ok(l) = locate(&here) else { return };
        if !l.device.exists() {
            return;
        }
        assert_eq!(carries(&l.device, &here), Some(true));
        assert_eq!(carries(Path::new("/dev/null"), &here), Some(false));
        // Disque en mémoire : sur aucun périphérique.
        if Path::new("/dev/shm").is_dir() {
            assert_eq!(carries(&l.device, Path::new("/dev/shm")), Some(false));
        }
    }
}

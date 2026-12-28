//! Images disque rangées comme fichiers dans une preuve : `.iso` (ISO 9660,
//! Joliet, Rock Ridge), `.dmg` (UDIF compressé ou brut), disques virtuels
//! (VHD, VHDX, VMDK, QCOW2, VDI) et disques bruts (`.dd`, `.raw`, `.img`…).
//! Leur contenu est l'arborescence des systèmes de fichiers qu'elles portent :
//! fichiers et dossiers deviennent des objets enfants, comme ceux d'une archive.
//!
//! L'image est lue à travers le fichier qui la porte (rien n'est copié ni
//! écrit) : un DMG ou un disque virtuel est décodé bloc par bloc à la lecture,
//! un fichier d'un volume HFS+, APFS, NTFS, ext ou ISO se lit en place. Avec
//! plusieurs volumes, chacun a son dossier « Partition N … » ; avec un seul,
//! l'arborescence est directe. Le descripteur d'un VMDK désigne ses extents par
//! leur nom : ils doivent être rangés dans le même dossier que lui. Un disque
//! brut n'a pas de signature propre : il se reconnaît à sa table de partitions
//! (MBR, GPT, APM) ou, sans table, au système de fichiers qui occupe le fichier.
//! Un disque brut découpé en segments (`disque.001`, `disque.002`… ou
//! `disque.aa`, `disque.ab`…) est réassemblé, comme à l'ouverture directe : le
//! premier segment présent porte la série, les autres restent des fichiers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use std::collections::HashMap;
use std::ops::Deref;

use super::{Child, ChildData, Format, Listing, MAX_CHILDREN};
use crate::catalog::{printable_name, NodeSource, Status, Volume, F_HIDDEN, F_SYMLINK, F_SYSTEM, ROOT};
use crate::source::{ImageFormat, ImageSource, Source};
use crate::volume::{FsKind, Scheme};

/// Extensions des fichiers qui peuvent être une image disque : seuls ceux-là
/// paient la lecture du secteur 16 et de la fin du fichier.
const EXTS: [&str; 21] = [
    "iso", "dmg", "img", "bin", "toast", "cdr", "smi", "sparseimage", "vhd", "avhd", "vhdx", "avhdx", "vmdk", "qcow2", "qcow", "vdi", "dd", "raw", "ima", "dsk", "vfd",
];

/// Extensions des fichiers qui peuvent être un disque ou un volume brut : le contenu tranche. Pas celles
/// d'un disque virtuel : le fichier plat d'un VMDK (`-flat.vmdk`) est un disque brut, mais il fait partie
/// du disque que son descripteur décrit, pas un second disque.
const RAW_EXTS: [&str; 7] = ["img", "bin", "dd", "raw", "ima", "dsk", "vfd"];

/// Fichier d'un volume lu comme une source d'octets, sans copie ni compte de références.
struct NodeRef<'a> {
    vol: &'a Volume,
    id: u32,
}

impl ImageSource for NodeRef<'_> {
    fn len(&self) -> u64 {
        self.vol.data_len(self.id)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.vol.read_node(self.id, offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = crate::source::inside(self.len(), offset, len);
        self.vol.missing_range(self.id, offset, n) + crate::source::past_end(self.len(), offset, len)
    }
}

/// Segments d'un disque brut découpé, lus bout à bout à travers les fichiers de la preuve qui les portent.
struct Series<V> {
    vol: V,
    /// (début dans le disque, longueur, fichier du volume).
    parts: Vec<(u64, u64, u32)>,
    len: u64,
}

impl<V: Deref<Target = Volume>> Series<V> {
    fn new(vol: V, ids: &[u32]) -> Series<V> {
        let mut parts = Vec::with_capacity(ids.len());
        let mut pos = 0u64;
        for &id in ids {
            let len = vol.data_len(id);
            parts.push((pos, len, id));
            pos = pos.saturating_add(len);
        }
        Series { vol, parts, len: pos }
    }
}

impl<V: Deref<Target = Volume> + Send + Sync> ImageSource for Series<V> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let i = self.parts.partition_point(|p| p.0 + p.1 <= offset);
        let Some(&(start, len, id)) = self.parts.get(i) else { return Ok(0) };
        let rel = offset - start;
        let want = buf.len().min((len - rel) as usize);
        self.vol.read_node(id, rel, &mut buf[..want])
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let end = offset + crate::source::inside(self.len, offset, len);
        let mut total = crate::source::past_end(self.len, offset, len);
        let mut i = self.parts.partition_point(|p| p.0 + p.1 <= offset);
        let mut pos = offset;
        while pos < end {
            let Some(&(start, plen, id)) = self.parts.get(i) else { break };
            let n = (start + plen).min(end) - pos;
            total += self.vol.missing_range(id, pos - start, n);
            pos += n;
            i += 1;
        }
        total
    }
}

/// Suffixe qui peut être celui d'un segment dont le fichier est le premier : `.001` (n'importe quel rang
/// numérique), ou `.aa`. Les autres suffixes de deux lettres ne sont pas essayés : un dossier de milliers de
/// fichiers `.js` ou `.gz` n'a pas à être parcouru pour chacun.
fn may_open_series(ext: &str) -> bool {
    ext == "aa" || (ext.len() == 3 && ext.bytes().all(|c| c.is_ascii_digit()))
}

/// Segments d'un disque brut découpé dont le fichier `id` est le premier présent : les fichiers de la
/// série dans l'ordre, et ce qu'il faut signaler (un trou dans la série). `None` : `id` n'ouvre pas une
/// série, parce que son nom n'est pas celui d'un segment, ou qu'un segment le précède (la série
/// est alors celle de ce premier segment).
fn raw_series(vol: &Volume, id: u32) -> Option<(Vec<u32>, Vec<String>)> {
    let node = vol.node(id);
    if !may_open_series(&node.ext()) {
        return None;
    }
    let beside: HashMap<&str, u32> = vol
        .catalog
        .children(node.parent)
        .iter()
        .filter_map(|&k| {
            let n = vol.node(k);
            (!n.is_dir && n.status == Status::Allocated).then_some((n.name.as_str(), k))
        })
        .collect();
    let series = crate::source::segment_series(&node.name, &|f| beside.contains_key(f))?;
    if series.names.first().map(String::as_str) != Some(node.name.as_str()) {
        return None;
    }
    let ids: Vec<u32> = series.names.iter().filter_map(|n| beside.get(n.as_str()).copied()).collect();
    let mut warnings = series.warnings;
    // Un segment dont une partie est illisible (taille déclarée plus grande que ce qui se lit) décale ceux qui
    // le suivent : le disque reconstitué n'est plus celui d'origine, ce que l'examinateur doit savoir.
    for (i, &k) in ids.iter().enumerate() {
        let n = vol.node(k);
        let readable = vol.data_len(k);
        if readable < n.size {
            let after = if i + 1 < ids.len() { tr!(" ; les segments suivants sont lus à la suite et se trouvent décalés", "; the following segments are read in sequence and are shifted") } else { tr!(" ; la fin du disque est tronquée", "; the end of the disk is truncated") };
            warnings.push(trf!("Segment {} : {readable} octets lisibles sur {} déclarés{after}.", "Segment {}: {readable} readable bytes out of {} declared{after}.", n.name, n.size));
        }
    }
    Some((ids, warnings))
}

/// Systèmes de fichiers dont un fichier entier est un volume qu'on sait inventorier : un fichier qui
/// n'est que l'un d'eux (image de partition, de disquette) est un disque brut. Pas l'espace d'échange,
/// ni les volumes chiffrés ou à gérer par le système (LUKS, BitLocker, LVM) : ceux-là s'ouvrent comme preuve.
fn is_listable_fs(fs: FsKind) -> bool {
    matches!(fs, FsKind::Ntfs | FsKind::ExFat | FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 | FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 | FsKind::HfsPlus | FsKind::Apfs)
}

/// Disque brut : une table de partitions (MBR, GPT, APM) ou, sans table, un volume entier.
fn looks_like_disk(src: &dyn ImageSource) -> bool {
    // Un disque ou un volume tient au moins dans quelques secteurs ; en deçà, la table serait un hasard.
    if src.len() < 4096 {
        return false;
    }
    let (scheme, _) = crate::volume::detect_partitions(src);
    scheme != Scheme::None || is_listable_fs(crate::volume::detect_fs(src))
}

/// Le fichier `id` est un disque brut : un fichier d'extension `.dd`, `.raw`, `.img`…, ou le premier segment
/// d'une série (le disque est alors la série réassemblée : une table de partitions pointe au-delà du premier segment).
fn is_raw_disk(vol: &Volume, id: u32, ext: &str) -> bool {
    if let Some((ids, _)) = raw_series(vol, id) {
        return looks_like_disk(&Series::new(vol, &ids));
    }
    RAW_EXTS.contains(&ext) && looks_like_disk(&NodeRef { vol, id })
}

/// Extent d'un VMDK à descripteur (`disque-flat.vmdk`, `disque-s001.vmdk`, `disque-f001.vmdk`) dont le
/// descripteur (`disque.vmdk`) est à côté : il fait partie du disque que le descripteur décrit, qui
/// s'extrait une fois, par son descripteur ; le prendre aussi pour un disque dédoublerait le contenu.
pub(crate) fn is_vmdk_extent(vol: &Volume, id: u32) -> bool {
    let name = vol.node(id).name.to_lowercase();
    let Some((base, tail)) = name.strip_suffix(".vmdk").and_then(|stem| stem.rsplit_once('-')) else { return false };
    let numbered = matches!(tail.as_bytes().first(), Some(b's' | b'f')) && tail.len() >= 4 && tail[1..].bytes().all(|b| b.is_ascii_digit());
    if tail != "flat" && !numbered {
        return false;
    }
    let want = format!("{base}.vmdk");
    vol.catalog.children(vol.node(id).parent).iter().any(|&k| {
        let n = vol.node(k);
        !n.is_dir && n.status == Status::Allocated && n.name.to_lowercase() == want
    })
}

/// Image ISO 9660 (descripteur « CD001 » au secteur 16, octet 0x8001), DMG (pied
/// « koly » dans les 512 derniers octets, ou en-tête d'un DMG chiffré), disque
/// virtuel (VHD, VHDX, VMDK, QCOW2, VDI, à leur signature) ou disque brut (table
/// de partitions ou système de fichiers) : le fichier `id` de `vol`, d'après son contenu.
pub(crate) fn sniff(vol: &Volume, id: u32, ext: &str) -> Option<Format> {
    if may_open_series(ext) {
        return is_raw_disk(vol, id, ext).then_some(Format::RawDisk);
    }
    if !EXTS.contains(&ext) || (ext == "vmdk" && is_vmdk_extent(vol, id)) {
        return None;
    }
    let len = vol.data_len(id);
    let mut five = [0u8; 5];
    if len >= 0x8006 && vol.read_node(id, 0x8001, &mut five).ok()? == 5 && &five == b"CD001" {
        return Some(Format::Iso);
    }
    let mut head = [0u8; 512];
    let n = vol.read_node(id, 0, &mut head).ok()?;
    let mut foot = [0u8; 8];
    let m = if len >= 1024 { vol.read_node(id, len - 512, &mut foot).ok()? } else { 0 };
    match crate::vdisk::kind_of(&head[..n], &foot[..m]) {
        Some("VHD") => Some(Format::Vhd),
        Some("VHDX") => Some(Format::Vhdx),
        Some("VMDK") => Some(Format::Vmdk),
        Some("QCOW2") => Some(Format::Qcow2),
        Some("VDI") => Some(Format::Vdi),
        Some("DMG") => Some(Format::Dmg),
        _ => is_raw_disk(vol, id, ext).then_some(Format::RawDisk),
    }
}

/// Nom du dossier d'un volume, quand l'image en porte plusieurs.
fn volume_dir(v: &Volume) -> String {
    let mut s = format!("Partition {}", v.index + 1);
    if let Some(c) = &v.container {
        if let Some(m) = c.member {
            s.push_str(&format!(" · volume {}", m + 1));
        }
    }
    if !v.label.is_empty() {
        s.push_str(&format!(" « {} »", v.label));
    }
    // Un nom de l'arborescence : en français dans les deux langues (données).
    s.push_str(&format!(" — {}", crate::langue::en_francais(|| v.fs.label())));
    printable_name(&s)
}

/// Fichier voisin du fichier `id` (même dossier de la preuve) que son descripteur désigne par son nom :
/// l'extent d'un VMDK. Seuls comptent les fichiers présents.
fn sibling(vol: &Arc<Volume>, id: u32, name: &str) -> anyhow::Result<Source> {
    let base = crate::vdisk::vmdk_extent_name(name).ok_or_else(|| trm!(anyhow::anyhow!("nom d'extent « {name} » inutilisable", "unusable extent name “{name}”")))?;
    let kids = vol.catalog.children(vol.node(id).parent);
    let find = |same_case: bool| {
        kids.iter().copied().find(|&k| {
            let n = vol.node(k);
            !n.is_dir && n.status == Status::Allocated && if same_case { n.name == base } else { n.name.eq_ignore_ascii_case(base) }
        })
    };
    let k = find(true).or_else(|| find(false)).ok_or_else(|| trm!(anyhow::anyhow!("fichier « {base} » absent : le descripteur désigne un extent qui doit être rangé dans le même dossier", "file “{base}” missing: the descriptor designates an extent that must be stored in the same folder")))?;
    Ok(Arc::new(NodeSource { volume: vol.reduced(&[k]), id: 1 }))
}

/// Vrai pour une note de volume qui signale une lecture manquée ou un volume fermé, pas un simple renseignement.
fn is_trouble(note: &str) -> bool {
    // Mots des notes, en français et en anglais (langue de l'interface au moment de l'ouverture).
    const WORDS: [&str; 17] = [
        "impossible",
        "interrompue",
        "incohérent",
        "pas encore parcourue",
        "illisible",
        "tronqué",
        "chiffré",
        "abîmé",
        "cannot",
        "interrupted",
        "inconsistent",
        "not yet browsed",
        "unreadable",
        "truncated",
        "encrypted",
        "damaged",
        "could not",
    ];
    let n = note.to_lowercase();
    WORDS.iter().any(|w| n.contains(w))
}

/// Inventorie l'image disque `id` du volume `vol`.
pub fn listing(vol: &Arc<Volume>, id: u32, format: Format, cancel: &AtomicBool) -> Result<Listing, String> {
    // L'image ouverte garde sa source tant qu'on lit ses fichiers : elle ne
    // retient que le ou les fichiers qui la portent, pas tout leur volume.
    // Un disque brut découpé est lu bout à bout ; son trou éventuel est signalé comme une anomalie.
    let mut series_notes = Vec::new();
    let host: Source = match (format, raw_series(vol, id)) {
        (Format::RawDisk, Some((ids, warnings))) => {
            series_notes = warnings;
            let seuls = vol.reduced(&ids);
            Arc::new(Series::new(seuls, &(1..=ids.len() as u32).collect::<Vec<u32>>()))
        }
        _ => Arc::new(NodeSource { volume: vol.reduced(&[id]), id: 1 }),
    };
    let mut notes = Vec::new();
    // Format de disque virtuel pour `vdisk`, mode de lecture de la preuve et nom du type d'objet.
    let (virtual_kind, kind, label) = match format {
        Format::Dmg => (Some("DMG"), ImageFormat::Dmg, tr!("Image DMG", "DMG image")),
        Format::Vhd => (Some("VHD"), ImageFormat::Vhd, "Disque virtuel VHD"),
        Format::Vhdx => (Some("VHDX"), ImageFormat::Vhdx, "Disque virtuel VHDX"),
        Format::Vmdk => (Some("VMDK"), ImageFormat::Vmdk, "Disque virtuel VMDK"),
        Format::Qcow2 => (Some("QCOW2"), ImageFormat::Qcow2, tr!("Disque virtuel QCOW2", "QCOW2 virtual disk")),
        Format::Vdi => (Some("VDI"), ImageFormat::Vdi, "Disque virtuel VDI"),
        Format::RawDisk => (None, ImageFormat::Raw, tr!("Disque brut", "Raw disk")),
        _ => (None, ImageFormat::Raw, tr!("Image ISO", "ISO image")),
    };
    let (source, meta, warnings) = match virtual_kind {
        Some(name) => {
            let o = crate::vdisk::open_source(name, host, &|n| sibling(vol, id, n)).map_err(|e| format!("{e:#}"))?;
            (o.source, o.meta, o.warnings)
        }
        None => (host, Vec::new(), series_notes),
    };
    if cancel.load(Ordering::Relaxed) {
        return Err(tr!("interrompu", "interrupted").into());
    }
    // L'ouverture est celle d'une preuve : table de partitions, systèmes de fichiers, volumes. Elle peut
    // durer (disque brut de plusieurs Gio) : un guetteur transmet l'interruption demandée par l'utilisateur.
    let stop = Arc::new(AtomicBool::new(false));
    let name = vol.node(id).name.clone();
    let done = AtomicBool::new(false);
    let opened = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) {
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        let r = crate::evidence_from_source(std::path::Path::new(&name), source, kind, meta, warnings, &|_, _, _| {}, &stop);
        done.store(true, Ordering::Relaxed);
        r
    });
    if cancel.load(Ordering::Relaxed) {
        return Err(tr!("interrompu", "interrupted").into());
    }
    let ev = opened.map_err(|e| format!("{e:#}"))?;
    for w in &ev.warnings {
        notes.push(w.clone());
    }
    let readable: Vec<&Arc<Volume>> = ev.volumes.iter().filter(|v| v.catalog.nodes.len() > 1 + v.catalog.children(ROOT).iter().filter(|&&c| v.node(c).status == Status::Virtual).count()).collect();
    let multi = readable.len() > 1;
    let mut children: Vec<Child> = Vec::new();
    'volumes: for v in &readable {
        // Les notes d'un volume sont surtout des renseignements (dates FAT, Rock Ridge…) : seules celles
        // qui disent qu'une partie de l'image n'a pas pu être lue sont des anomalies du conteneur.
        for n in v.notes.iter().filter(|n| is_trouble(n)) {
            notes.push(trf!("{} : {n}", "{}: {n}", volume_dir(v)));
        }
        let top: Vec<String> = if multi { vec![volume_dir(v)] } else { Vec::new() };
        if multi {
            children.push(Child::dir(top.clone()));
        }
        // Parcours en profondeur : un dossier avant son contenu.
        let mut stack: Vec<(u32, Vec<String>)> = vec![(ROOT, top)];
        while let Some((dir, path)) = stack.pop() {
            let kids = v.catalog.children(dir);
            // Pile : les derniers poussés sortent les premiers, d'où l'ordre inverse.
            let mut sub = Vec::new();
            for &k in kids {
                let n = v.node(k);
                // Éléments ajoutés par OExplore (espace non alloué, amorçage…) ou effacés : ce ne sont pas les fichiers de l'image.
                if n.status != Status::Allocated {
                    continue;
                }
                if children.len() % 4096 == 4095 && cancel.load(Ordering::Relaxed) {
                    return Err(tr!("interrompu", "interrupted").into());
                }
                if children.len() >= MAX_CHILDREN {
                    notes.push(trf!("plus de {MAX_CHILDREN} éléments : inventaire arrêté", "more than {MAX_CHILDREN} items: inventory stopped"));
                    break 'volumes;
                }
                let mut p = path.clone();
                p.push(printable_name(&n.name));
                let mut c = if n.is_dir {
                    Child::dir(p.clone())
                } else {
                    let size = v.data_len(k);
                    Child::file(p.clone(), size, ChildData::Inner(Arc::clone(v), k))
                };
                (c.created, c.modified, c.accessed) = (n.created, n.modified, n.accessed);
                c.flags = n.flags & (F_HIDDEN | F_SYMLINK | F_SYSTEM);
                c.local_time = n.basis == crate::catalog::TimeBasis::Local;
                children.push(c);
                if n.is_dir {
                    sub.push((k, p));
                }
            }
            stack.extend(sub.into_iter().rev());
        }
    }
    if children.iter().all(|c| c.is_dir) {
        notes.push(tr!("aucun fichier lisible dans l'image (système de fichiers inconnu, non parcouru ou chiffré)", "no readable file in the image (unknown file system, not browsed or encrypted)").to_string());
    }
    Ok(Listing { format: label, children, notes })
}

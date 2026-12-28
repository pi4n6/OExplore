//! Disques virtuels : VHD (fixe et dynamique), VHDX, VMDK (clairsemé,
//! « streamOptimized », descripteur avec extents plats ou clairsemés),
//! QCOW2 (v2 et v3, grappes compressées comprises), VDI (VirtualBox, dynamique
//! et fixe) et images disque Apple
//! (DMG « UDIF » : blocs zlib, bzip2, ADC, LZFSE, LZMA, bruts ou nuls).
//!
//! Chacun est présenté comme un disque brut en lecture seule : ce que verrait
//! la machine virtuelle. Une zone jamais allouée se lit comme des zéros, ce
//! qu'elle est pour la machine virtuelle. Ce qui ne peut pas être lu fidèlement
//! est refusé avec la raison (disque de différenciation sans son parent,
//! QCOW2 chiffré), ou signalé (journal VHDX non rejoué, VDI tronqué).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, bail, Context, Result};

use crate::catalog::{be16, be32, be64, le16, le32, le64};
use crate::geometry::{Chs, Disk};
use crate::source::{inside, past_end, read_full, read_or_fill, read_vec, ImageSource, Source};

/// Fichier du disque lu à une position donnée (sans curseur partagé).
struct DiskFile {
    file: File,
    len: u64,
}

impl DiskFile {
    fn open(path: &Path) -> Result<DiskFile> {
        let file = File::open(path).with_context(|| trf!("ouverture de {}", "opening {}", path.display()))?;
        let len = file.metadata()?.len();
        Ok(DiskFile { file, len })
    }
}

impl ImageSource for DiskFile {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        crate::source::read_file_at(&self.file, offset, &mut buf[..want])
    }
}

/// Fichier qui porte un disque virtuel : un fichier du disque, ou un fichier
/// rangé dans une autre preuve (lu en place, sans copie).
struct HostFile(Source);

impl ImageSource for HostFile {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        self.0.missing(offset, len)
    }
}

/// Lacunes d'un disque virtuel découpé en blocs de `block` octets : la somme,
/// sur les blocs qui recouvrent [`offset`, `offset + len`), de ce que
/// `f(bloc, position dans le bloc, longueur)` y compte, plus ce qui dépasse la
/// fin du disque (`size`).
fn missing_blocks(size: u64, block: u64, offset: u64, len: u64, mut f: impl FnMut(u64, u64, u64) -> u64) -> u64 {
    let end = offset + inside(size, offset, len);
    let mut total = past_end(size, offset, len);
    let mut pos = offset;
    while pos < end {
        let (index, within) = (pos / block, pos % block);
        let n = (block - within).min(end - pos);
        total += f(index, within, n);
        pos += n;
    }
    total
}

/// Bloc dont l'emplacement est perdu (table des blocs hors du fichier, ou
/// plus courte que le disque annoncé) : des zéros, qui ne sont pas son
/// contenu, et comptés comme tels.
fn lost_block(out: &mut [u8]) {
    out.fill(0);
    crate::source::note_filled(out.len() as u64);
}

/// Vrai si toutes les données qu'un disque virtuel désigne (`data_end` : fin
/// de la plus lointaine, `None` si ses tables ne se lisent pas) sont dans son
/// fichier hôte, sans lacune de celui-ci : ses lacunes se résument alors aux
/// blocs abîmés rencontrés à la lecture.
fn host_whole(host: &HostFile, data_end: Option<u64>) -> bool {
    data_end.is_some_and(|end| end <= host.len()) && host.missing(0, host.len()) == 0
}

/// Un disque virtuel ouvert : la source brute, son nom de format et ce qu'il faut savoir.
pub struct Opened {
    pub source: Source,
    pub format: &'static str,
    pub meta: Vec<(String, String)>,
    pub warnings: Vec<String>,
    /// Ce que le format dit du disque : secteur, géométrie.
    pub disk: Disk,
}

/// Format de disque virtuel d'après les premiers octets d'un fichier, ses
/// derniers (le pied d'un VHD fixe ou d'un DMG n'est qu'en fin de fichier : au
/// moins 8 octets lus 512 avant la fin, vide sous 1 Kio).
pub(crate) fn kind_of(head: &[u8], foot: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"vhdxfile") {
        return Some("VHDX");
    }
    if head.starts_with(b"KDMV") {
        return Some("VMDK");
    }
    if head.starts_with(b"QFI\xfb") {
        return Some("QCOW2");
    }
    if head.starts_with(b"conectix") {
        return Some("VHD");
    }
    // VDI : texte libre sur 64 octets (« <<< Oracle VM VirtualBox Disk Image >>> »), puis la signature.
    if head.len() >= 72 && le32(head, 64) == VDI_SIGNATURE {
        return Some("VDI");
    }
    if head.starts_with(b"# Disk DescriptorFile") {
        return Some("VMDK");
    }
    // DMG chiffré : en-tête « encrcdsa », ou pied « cdsaencr » (ancien format).
    if head.starts_with(b"encrcdsa") {
        return Some("DMG");
    }
    // VHD fixe : le pied « conectix » n'est qu'en fin de fichier ; DMG : le
    // pied « koly » (UDIF) aussi.
    if foot.starts_with(b"conectix") {
        return Some("VHD");
    }
    if foot.starts_with(b"koly") || foot.starts_with(b"cdsaencr") {
        return Some("DMG");
    }
    None
}

/// Format de disque virtuel reconnu à sa signature, s'il y en a un.
pub fn detect(path: &Path) -> Option<&'static str> {
    let mut f = File::open(path).ok()?;
    let mut head = [0u8; 512];
    let n = f.read(&mut head).ok()?;
    let len = f.metadata().ok()?.len();
    let mut foot = [0u8; 8];
    let mut have = 0;
    if len >= 1024 {
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(len - 512)).is_ok() && f.read_exact(&mut foot).is_ok() {
            have = foot.len();
        }
    }
    kind_of(&head[..n], &foot[..have])
}

/// Ouvre un disque virtuel reconnu par `detect`. L'extent d'un descripteur VMDK
/// se cherche à côté du descripteur, sous son seul nom (voir `vmdk_extent_name`).
pub fn open(path: &Path, format: &str) -> Result<Opened> {
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let siblings = move |name: &str| -> Result<Source> {
        let base = vmdk_extent_name(name).ok_or_else(|| trm!(anyhow!("descripteur VMDK : nom d'extent « {name} » inutilisable", "VMDK descriptor: extent name “{name}” unusable")))?;
        Ok(Arc::new(DiskFile::open(&dir.join(base))?))
    };
    open_source(format, Arc::new(DiskFile::open(path)?), &siblings)
}

/// Ouvre un disque virtuel de format `format` (nom rendu par `kind_of`) lu à
/// travers `host`. `siblings` donne les fichiers voisins qu'un descripteur VMDK
/// désigne par leur nom (extents) : à côté du descripteur, sur le disque ou dans
/// la preuve où il est rangé.
pub(crate) fn open_source(format: &str, host: Source, siblings: &dyn Fn(&str) -> Result<Source>) -> Result<Opened> {
    match format {
        "VHD" => open_vhd(HostFile(host)),
        "VHDX" => open_vhdx(HostFile(host)),
        "VMDK" => open_vmdk(HostFile(host), siblings),
        "QCOW2" => open_qcow2(HostFile(host)),
        "VDI" => open_vdi(HostFile(host)),
        "DMG" => open_dmg_source(host),
        other => trm!(bail!("format de disque virtuel inconnu : {other}", "unknown virtual disk format: {other}")),
    }
}

/// Secteurs d'un disque virtuel qui n'ont pas pu être décodés (bloc compressé
/// abîmé) : lus comme des zéros, mais comptés et listés, comme les secteurs
/// illisibles d'une lecture directe ; l'empreinte de l'image le rappelle.
#[derive(Default)]
struct BadBlocks {
    count: std::sync::atomic::AtomicU64,
    /// (premier secteur, nombre), sans doublon.
    seen: Mutex<Vec<(u64, u64)>>,
}

impl BadBlocks {
    fn note(&self, offset: u64, len: u64) {
        let (first, n) = (offset / 512, len.div_ceil(512));
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if !seen.iter().any(|s| s.0 == first) {
            seen.push((first, n));
            self.count.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
    }
    fn count(&self) -> u64 {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn list(&self) -> Vec<u64> {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.iter().flat_map(|&(f, n)| f..f + n).take(crate::source::BAD_SECTORS_MAX).collect()
    }
    /// Octets de [`offset`, `offset + len`) dans un bloc abîmé déjà rencontré.
    fn overlap(&self, offset: u64, len: u64) -> u64 {
        if self.count() == 0 {
            return 0;
        }
        let end = offset.saturating_add(len);
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.iter().map(|&(f, n)| end.min((f + n) * 512).saturating_sub(offset.max(f * 512))).sum()
    }
}

/// Petit cache de tables (BAT, tables de grains, tables L2) lues à la demande.
struct TableCache {
    map: HashMap<u64, Arc<Vec<u8>>>,
    order: VecDeque<u64>,
}

impl TableCache {
    const MAX: usize = 64;
    fn new() -> TableCache {
        TableCache { map: HashMap::new(), order: VecDeque::new() }
    }
    fn get(&mut self, key: u64, load: impl FnOnce() -> io::Result<Vec<u8>>) -> io::Result<Arc<Vec<u8>>> {
        if let Some(v) = self.map.get(&key) {
            return Ok(v.clone());
        }
        let v = Arc::new(load()?);
        if self.order.len() >= Self::MAX {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(key);
        self.map.insert(key, v.clone());
        Ok(v)
    }
}

/// Un bloc décompressé, gardé dans `cache`. Décodé hors du verrou : plusieurs fils
/// en décodent alors plusieurs à la fois (deux qui veulent le même au même
/// instant le décodent tous deux, sans dommage).
fn decoded(cache: &Mutex<TableCache>, key: u64, load: impl FnOnce() -> io::Result<Vec<u8>>) -> io::Result<Arc<Vec<u8>>> {
    let lock = || cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = lock().map.get(&key) {
        return Ok(v.clone());
    }
    let v = load()?;
    lock().get(key, || Ok(v))
}

/// Lecture par blocs de taille fixe : `locate` dit où se trouve chaque bloc
/// dans le fichier hôte (ou qu'il est absent, donc nul).
fn read_blocks(len: u64, block: u64, offset: u64, buf: &mut [u8], mut fetch: impl FnMut(u64, u64, &mut [u8]) -> io::Result<()>) -> io::Result<usize> {
    if offset >= len {
        return Ok(0);
    }
    let want = buf.len().min((len - offset) as usize);
    let mut done = 0usize;
    while done < want {
        let pos = offset + done as u64;
        let (index, within) = (pos / block, pos % block);
        let n = ((block - within) as usize).min(want - done);
        fetch(index, within, &mut buf[done..done + n])?;
        done += n;
    }
    Ok(want)
}

// ---------------------------------------------------------------------- VHD

struct Vhd {
    host: HostFile,
    size: u64,
    /// Disque dynamique : (BAT, taille de bloc, taille du bitmap de secteurs).
    dynamic: Option<(Vec<u32>, u64, u64)>,
}

impl ImageSource for Vhd {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.dynamic {
            None => {
                let want = buf.len().min(self.size.saturating_sub(offset) as usize);
                read_full(&self.host, offset, &mut buf[..want])
            }
            Some((bat, block, bitmap)) => read_blocks(self.size, *block, offset, buf, |index, within, out| {
                match bat.get(index as usize).copied() {
                    Some(sector) if sector != u32::MAX => {
                        let at = sector as u64 * 512 + bitmap + within;
                        read_or_fill(&self.host, at, out)?;
                    }
                    Some(_) => out.fill(0),
                    None => lost_block(out),
                }
                Ok(())
            }),
        }
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        match &self.dynamic {
            None => self.host.missing(offset, inside(self.size, offset, len)) + past_end(self.size, offset, len),
            Some((bat, block, bitmap)) => missing_blocks(self.size, *block, offset, len, |index, within, n| match bat.get(index as usize).copied() {
                Some(sector) if sector != u32::MAX => self.host.missing(sector as u64 * 512 + bitmap + within, n),
                Some(_) => 0,
                None => n,
            }),
        }
    }
}

fn open_vhd(host: HostFile) -> Result<Opened> {
    if host.len() < 512 {
        trm!(bail!("VHD trop court", "VHD too short"));
    }
    let mut footer = read_vec(&host, host.len() - 512, 512)?;
    if !footer.starts_with(b"conectix") {
        // Pied abîmé : sa copie en tête (disques dynamiques).
        footer = read_vec(&host, 0, 512)?;
    }
    if !footer.starts_with(b"conectix") {
        trm!(bail!("pied de VHD introuvable", "VHD footer not found"));
    }
    let size = be64(&footer, 48);
    let kind = be32(&footer, 60);
    let mut meta = vec![(tr!("Disque virtuel", "Virtual disk").into(), "VHD (Virtual PC, Hyper-V)".to_string()), (tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{size} octets", "{size} bytes"))];
    let mut warnings = Vec::new();
    let dynamic = match kind {
        2 => {
            meta.push((tr!("Type de VHD", "VHD type").into(), tr!("fixe", "fixed").into()));
            if size > host.len() - 512 {
                trm!(bail!("VHD fixe tronqué : {size} octets annoncés, {} présents", "truncated fixed VHD: {size} bytes announced, {} present", host.len() - 512));
            }
            None
        }
        3 => {
            meta.push((tr!("Type de VHD", "VHD type").into(), tr!("dynamique", "dynamic").into()));
            let dyn_off = be64(&footer, 16);
            let h = read_vec(&host, dyn_off, 1024)?;
            if !h.starts_with(b"cxsparse") {
                trm!(bail!("en-tête dynamique du VHD introuvable", "VHD dynamic header not found"));
            }
            let (table, entries, block) = (be64(&h, 16), be32(&h, 28) as u64, be32(&h, 32) as u64);
            if !block.is_power_of_two() || !(512..=(256 << 20)).contains(&block) || entries > (host.len() / 4 + 1) {
                trm!(bail!("en-tête dynamique du VHD incohérent", "inconsistent VHD dynamic header"));
            }
            let raw = read_vec(&host, table, (entries * 4) as usize)?;
            let bat: Vec<u32> = raw.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
            let bitmap = (block / 512).div_ceil(8).next_multiple_of(512);
            if (bat.len() as u64) < size.div_ceil(block) {
                warnings.push(trf!(
                    "VHD : table d'allocation incomplète ({} bloc(s) décrit(s) sur {}) : l'emplacement des autres est perdu ; ils se lisent comme des zéros, comptés comme manquants.", "VHD: incomplete allocation table ({} block(s) described out of {}): the location of the others is lost; they read as zeros, counted as missing.",
                    bat.len(),
                    size.div_ceil(block)
                ));
            }
            Some((bat, block, bitmap))
        }
        4 => trm!(bail!("VHD de différenciation : son contenu dépend d'un disque parent, à ouvrir à sa place (ou à fusionner avec qemu-img)", "differencing VHD: its content depends on a parent disk, to be opened in its place (or merged with qemu-img)")),
        other => trm!(bail!("type de VHD inconnu ({other})", "unknown VHD type ({other})")),
    };
    // Géométrie inscrite au pied : cylindres (16 bits), têtes, secteurs par piste.
    let mut disk = Disk::default();
    disk.set_sector(512, tr!("format VHD, en secteurs de 512 octets", "VHD format, in 512-byte sectors"));
    disk.set_chs(Chs::new(be16(&footer, 56) as u64, footer[58] as u32, footer[59] as u32), tr!("pied du VHD", "VHD footer"));
    let creator = String::from_utf8_lossy(&footer[28..32]).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
    if !creator.is_empty() {
        disk.params.push((tr!("Application créatrice", "Creator application").into(), trf!("« {creator} », version {}.{}", "“{creator}”, version {}.{}", be16(&footer, 32), be16(&footer, 34))));
    }
    Ok(Opened { source: Arc::new(Vhd { host, size, dynamic }), format: "VHD", meta, warnings, disk })
}

// --------------------------------------------------------------------- VHDX

const VHDX_BAT: [u8; 16] = guid(0x2DC2_7766, 0xF623, 0x4200, [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08]);
const VHDX_METADATA: [u8; 16] = guid(0x8B7C_A206, 0x4790, 0x4B9A, [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E]);
const VHDX_FILE_PARAMS: [u8; 16] = guid(0xCAA1_6737, 0xFA36, 0x4D43, [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B]);
const VHDX_DISK_SIZE: [u8; 16] = guid(0x2FA5_4224, 0xCD1B, 0x4876, [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8]);
const VHDX_SECTOR_SIZE: [u8; 16] = guid(0x8141_BF1D, 0xA96F, 0x4709, [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F]);
const VHDX_PHYSICAL_SECTOR_SIZE: [u8; 16] = guid(0xCDA3_48C7, 0x445D, 0x4471, [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56]);

/// GUID tel qu'il est stocké (premiers champs en petit-boutiste).
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

struct Vhdx {
    host: HostFile,
    size: u64,
    block: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

impl ImageSource for Vhdx {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_blocks(self.size, self.block, offset, buf, |index, within, out| {
            // Une entrée de bitmap de secteurs suit chaque groupe de `chunk_ratio` blocs.
            let Some(entry) = self.bat.get((index + index / self.chunk_ratio) as usize).copied() else {
                lost_block(out);
                return Ok(());
            };
            let state = entry & 7;
            let at = (entry >> 20) << 20;
            if matches!(state, 6 | 7) && at != 0 {
                read_or_fill(&self.host, at + within, out)?;
            } else {
                out.fill(0); // absent, nul, non alloué
            }
            Ok(())
        })
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        missing_blocks(self.size, self.block, offset, len, |index, within, n| {
            let Some(entry) = self.bat.get((index + index / self.chunk_ratio) as usize).copied() else { return n };
            let at = (entry >> 20) << 20;
            if matches!(entry & 7, 6 | 7) && at != 0 {
                self.host.missing(at + within, n)
            } else {
                0
            }
        })
    }
}

fn open_vhdx(host: HostFile) -> Result<Opened> {
    let mut warnings = Vec::new();
    // Deux en-têtes ; le plus récent (numéro de séquence le plus grand) fait foi.
    let mut best: Option<Vec<u8>> = None;
    for at in [64u64 << 10, 128 << 10] {
        let h = read_vec(&host, at, 4096)?;
        if h.starts_with(b"head") && best.as_ref().is_none_or(|b| le64(&h, 8) > le64(b, 8)) {
            best = Some(h);
        }
    }
    let header = best.ok_or_else(|| trm!(anyhow!("en-têtes VHDX introuvables", "VHDX headers not found")))?;
    if header[48..64].iter().any(|&b| b != 0) {
        warnings.push(
            tr!("VHDX : le journal du disque n'a pas été rejoué (arrêt brutal de la machine virtuelle) : les dernières écritures peuvent manquer. \
             Pour les avoir, faites rejouer le journal sur une copie (Hyper-V, qemu-img check -r).", "VHDX: the disk's log was not replayed (abrupt shutdown of the virtual machine): the latest writes may be missing. To get them, have the log replayed on a copy (Hyper-V, qemu-img check -r).")
                .to_string(),
        );
    }
    // Table des régions : BAT et métadonnées.
    let regions = read_vec(&host, 192 << 10, 64 << 10)?;
    if !regions.starts_with(b"regi") {
        trm!(bail!("table des régions VHDX introuvable", "VHDX region table not found"));
    }
    let count = (le32(&regions, 8) as usize).min(2047);
    let (mut bat_at, mut bat_len, mut meta_at) = (0u64, 0u64, 0u64);
    for i in 0..count {
        let e = &regions[16 + i * 32..48 + i * 32];
        if e[0..16] == VHDX_BAT {
            (bat_at, bat_len) = (le64(e, 16), le32(e, 24) as u64);
        } else if e[0..16] == VHDX_METADATA {
            meta_at = le64(e, 16);
        }
    }
    if bat_at == 0 || meta_at == 0 {
        trm!(bail!("région BAT ou métadonnées absente du VHDX", "BAT or metadata region missing from the VHDX"));
    }
    let md = read_vec(&host, meta_at, 64 << 10)?;
    if !md.starts_with(b"metadata") {
        trm!(bail!("table des métadonnées VHDX introuvable", "VHDX metadata table not found"));
    }
    let (mut block, mut size, mut sector, mut has_parent, mut physical) = (0u64, 0u64, 512u64, false, 0u64);
    for i in 0..(le16(&md, 10) as usize).min(2047) {
        let e = &md[32 + i * 32..64 + i * 32];
        let (off, len) = (le32(e, 16) as u64, le32(e, 20) as usize);
        let item = read_vec(&host, meta_at + off, len.min(4096))?;
        if e[0..16] == VHDX_FILE_PARAMS {
            block = le32(&item, 0) as u64;
            has_parent = le32(&item, 4) & 2 != 0;
        } else if e[0..16] == VHDX_DISK_SIZE {
            size = le64(&item, 0);
        } else if e[0..16] == VHDX_SECTOR_SIZE {
            sector = le32(&item, 0) as u64;
        } else if e[0..16] == VHDX_PHYSICAL_SECTOR_SIZE {
            physical = le32(&item, 0) as u64;
        }
    }
    if has_parent {
        trm!(bail!("VHDX de différenciation : son contenu dépend d'un disque parent, à ouvrir à sa place", "differencing VHDX: its content depends on a parent disk, to be opened in its place"));
    }
    if !block.is_power_of_two() || !((1 << 20)..=(256 << 20)).contains(&block) || !matches!(sector, 512 | 4096) || size == 0 {
        trm!(bail!("paramètres VHDX incohérents (bloc {block}, secteur {sector}, taille {size})", "inconsistent VHDX parameters (block {block}, sector {sector}, size {size})"));
    }
    let chunk_ratio = ((1u64 << 23) * sector / block).max(1);
    let raw = read_vec(&host, bat_at, bat_len.min(host.len()) as usize)?;
    let bat: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8]))).collect();
    let meta = vec![
        (tr!("Disque virtuel", "Virtual disk").into(), "VHDX (Hyper-V)".to_string()),
        (tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{size} octets", "{size} bytes")),
        (tr!("Taille de bloc VHDX", "VHDX block size").into(), trf!("{block} octets", "{block} bytes")),
    ];
    let mut disk = Disk::default();
    disk.set_sector(sector, tr!("métadonnées du VHDX", "VHDX metadata"));
    disk.physical_sector = Disk::valid_sector(physical).then_some(physical as u32);
    Ok(Opened { source: Arc::new(Vhdx { host, size, block, chunk_ratio, bat }), format: "VHDX", meta, warnings, disk })
}

// --------------------------------------------------------------------- VMDK

/// Extent clairsemé VMDK (« KDMV ») : répertoire et tables de grains.
struct VmdkSparse {
    host: HostFile,
    size: u64,
    grain: u64,
    gtes: u64,
    gd: Vec<u32>,
    compressed: bool,
    tables: Mutex<TableCache>,
    grains: Mutex<TableCache>,
    /// Grains compressés qui n'ont pas pu être décodés en entier.
    bad: BadBlocks,
    /// Toutes les données désignées sont dans le fichier hôte (voir `host_whole`).
    whole: OnceLock<bool>,
}

impl VmdkSparse {
    /// Fin de la plus lointaine des données que désignent les tables de
    /// grains (en-tête seul pour un grain compressé), ou `None` si une table ne
    /// se lit pas.
    fn data_end(&self) -> Option<u64> {
        if (self.gd.len() as u64) < self.size.div_ceil(self.grain).div_ceil(self.gtes) {
            return None;
        }
        let mut end = 0u64;
        for &t in self.gd.iter().filter(|&&t| t != 0) {
            let table = read_vec(&self.host, t as u64 * 512, self.gtes as usize * 4).ok().filter(|t| t.len() as u64 == self.gtes * 4)?;
            for e in table.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64).filter(|&e| e > 1) {
                end = end.max(e * 512 + if self.compressed { 12 } else { self.grain });
            }
        }
        Some(end)
    }

    /// Lacunes du grain `index` : hors du fichier hôte, ou grain compressé abîmé.
    fn grain_missing(&self, index: u64, within: u64, n: u64) -> io::Result<u64> {
        let Some(sector) = self.grain_sector(index)? else { return Ok(n) };
        if sector <= 1 {
            return Ok(0);
        }
        if !self.compressed {
            return Ok(self.host.missing(sector * 512 + within, n));
        }
        let head = read_vec(&self.host, sector * 512, 12)?;
        let clen = if head.len() == 12 { le32(&head, 8) as u64 } else { 0 };
        Ok(if self.host.missing(sector * 512, 12 + clen) > 0 { n } else { 0 })
    }
    fn open(host: HostFile) -> Result<VmdkSparse> {
        let mut h = read_vec(&host, 0, 512)?;
        if !h.starts_with(b"KDMV") {
            trm!(bail!("extent VMDK clairsemé attendu", "sparse VMDK extent expected"));
        }
        // Répertoire en fin de fichier (streamOptimized) : l'en-tête valide est le pied.
        if le64(&h, 56) == u64::MAX && host.len() >= 1024 {
            let foot = read_vec(&host, host.len() - 1024, 512)?;
            if foot.starts_with(b"KDMV") {
                h = foot;
            }
        }
        let flags = le32(&h, 8);
        let capacity = le64(&h, 12);
        let grain = le64(&h, 20);
        let gtes = le32(&h, 44) as u64;
        let gd_off = le64(&h, 56);
        let compressed = flags & (1 << 16) != 0 && le16(&h, 77) == 1;
        if !grain.is_power_of_two() || !(1..=2048).contains(&grain) || gtes == 0 || gtes > 65536 || gd_off == u64::MAX {
            trm!(bail!("en-tête VMDK incohérent", "inconsistent VMDK header"));
        }
        let size = capacity.saturating_mul(512);
        let gd_entries = capacity.div_ceil(grain).div_ceil(gtes);
        if gd_entries > host.len() / 4 + 1 {
            trm!(bail!("répertoire de grains VMDK démesuré", "oversized VMDK grain directory"));
        }
        let gd_pos = gd_off.checked_mul(512).ok_or_else(|| trm!(anyhow!("position du répertoire de grains VMDK hors limites", "VMDK grain directory position out of bounds")))?;
        let raw = read_vec(&host, gd_pos, (gd_entries * 4) as usize)?;
        let gd = raw.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        Ok(VmdkSparse {
            host,
            size,
            grain: grain * 512,
            gtes,
            gd,
            compressed,
            tables: Mutex::new(TableCache::new()),
            grains: Mutex::new(TableCache::new()),
            bad: BadBlocks::default(),
            whole: OnceLock::new(),
        })
    }
}

impl VmdkSparse {
    /// Secteur où commence le grain `index` (0 : non alloué, 1 : nul), ou
    /// `None` si son entrée est hors du fichier (répertoire ou table de grains
    /// tronqués) : son emplacement est perdu.
    fn grain_sector(&self, index: u64) -> io::Result<Option<u64>> {
        let (gde, gte) = ((index / self.gtes) as usize, (index % self.gtes) as usize);
        let Some(table_sector) = self.gd.get(gde).copied() else { return Ok(None) };
        if table_sector == 0 {
            return Ok(Some(0));
        }
        let table = self.tables.lock().unwrap_or_else(|e| e.into_inner()).get(table_sector as u64, || read_vec(&self.host, table_sector as u64 * 512, self.gtes as usize * 4))?;
        Ok((table.len() >= gte * 4 + 4).then(|| le32(&table, gte * 4) as u64))
    }
}

impl ImageSource for VmdkSparse {
    fn decode_unit(&self) -> Option<u64> {
        self.compressed.then_some(self.grain)
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_blocks(self.size, self.grain, offset, buf, |index, within, out| {
            let Some(sector) = self.grain_sector(index)? else {
                lost_block(out);
                return Ok(());
            };
            if sector <= 1 {
                out.fill(0); // non alloué (0) ou grain nul (1)
                return Ok(());
            }
            if !self.compressed {
                read_or_fill(&self.host, sector * 512 + within, out)?;
                return Ok(());
            }
            // Grain compressé : LBA (8), taille (4), puis flux zlib.
            let grain = decoded(&self.grains, sector, || {
                let head = read_vec(&self.host, sector * 512, 12)?;
                let clen = le32(&head, 8) as usize;
                let data = read_vec(&self.host, sector * 512 + 12, clen.min(self.grain as usize * 2 + 4096))?;
                let mut out = Vec::with_capacity(self.grain as usize);
                flate2::read::ZlibDecoder::new(&data[..]).take(self.grain).read_to_end(&mut out)?;
                Ok(out)
            })?;
            // Grain décodé plus court qu'un grain : la suite est un remplissage, signalé.
            if (grain.len() as u64) < self.grain {
                self.bad.note(index * self.grain, self.grain);
            }
            let part = grain.get(within as usize..).unwrap_or(&[]);
            let have = part.len().min(out.len());
            out[..have].copy_from_slice(&part[..have]);
            out[have..].fill(0);
            crate::source::note_filled((out.len() - have) as u64);
            Ok(())
        })
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let bad = self.bad.overlap(offset, inside(self.size, offset, len));
        if *self.whole.get_or_init(|| host_whole(&self.host, self.data_end())) {
            return bad + past_end(self.size, offset, len);
        }
        // Grain dont la table ne se lit pas : son contenu ne peut pas l'être non plus.
        bad + missing_blocks(self.size, self.grain, offset, len, |index, within, n| self.grain_missing(index, within, n).unwrap_or(n))
    }
    fn read_errors(&self) -> u64 {
        self.bad.count()
    }
    fn bad_sectors(&self) -> Vec<u64> {
        self.bad.list()
    }
}

/// Plusieurs extents bout à bout (descripteur VMDK).
struct Concat {
    parts: Vec<(u64, u64, Source)>, // (début, longueur, source)
    len: u64,
}

impl ImageSource for Concat {
    fn decode_unit(&self) -> Option<u64> {
        self.parts.iter().filter_map(|p| p.2.decode_unit()).max()
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let i = self.parts.partition_point(|p| p.0 + p.1 <= offset);
        let Some((start, len, src)) = self.parts.get(i) else { return Ok(0) };
        let rel = offset - start;
        let want = buf.len().min((len - rel) as usize);
        // Extent plus court qu'annoncé (copie incomplète) : des zéros, signalés
        // comme octets de remplacement ; l'ouverture l'a aussi dit.
        read_or_fill(src.as_ref(), rel, &mut buf[..want])?;
        Ok(want)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let end = offset + inside(self.len, offset, len);
        let mut total = past_end(self.len, offset, len);
        let mut i = self.parts.partition_point(|p| p.0 + p.1 <= offset);
        let mut pos = offset;
        while pos < end {
            let Some((start, plen, src)) = self.parts.get(i) else { break };
            let n = (start + plen).min(end) - pos;
            total += src.missing(pos - start, n);
            pos += n;
            i += 1;
        }
        total
    }
    fn read_errors(&self) -> u64 {
        self.parts.iter().map(|p| p.2.read_errors()).sum()
    }
}

/// Fenêtre d'un fichier hôte à partir d'un décalage (extent plat avec décalage).
struct Window {
    host: HostFile,
    start: u64,
    len: u64,
}

impl ImageSource for Window {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        self.host.read_at(self.start + offset, &mut buf[..want])
    }
    /// Un fichier d'extent plus court qu'annoncé : sa fin manque.
    fn missing(&self, offset: u64, len: u64) -> u64 {
        self.host.missing(self.start + offset, inside(self.len, offset, len)) + past_end(self.len, offset, len)
    }
}

/// Plus gros descripteur VMDK lu : il tient en quelques lignes, un fichier plus gros qui en porte l'en-tête n'en est pas un.
const VMDK_DESCRIPTOR_MAX: u64 = 1 << 20;

/// Descripteur texte rangé dans un extent clairsemé (champs `descriptorOffset`
/// et `descriptorSize` de l'en-tête, en secteurs) : sa géométrie, son
/// contrôleur, et le disque parent d'un instantané.
fn embedded_descriptor(host: &HostFile) -> Option<String> {
    let h = read_vec(host, 0, 512).ok()?;
    let (at, len) = (le64(&h, 28), le64(&h, 36));
    if at == 0 || len == 0 || len > VMDK_DESCRIPTOR_MAX / 512 {
        return None;
    }
    let raw = read_vec(host, at.checked_mul(512)?, (len * 512) as usize).ok()?;
    Some(String::from_utf8_lossy(raw.split(|&b| b == 0).next().unwrap_or(&[])).into_owned())
}

/// Refuse un VMDK d'instantané : il ne porte que ce qui a changé depuis son
/// disque parent. Lu seul, tout le reste passerait pour des zéros. Le
/// descripteur le dit par le nom du parent, ou par son identifiant
/// (`parentCID`, `ffffffff` pour un disque sans parent).
fn refuse_snapshot(descriptor: &str) -> Result<()> {
    let value = |key: &str| {
        descriptor.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case(key)).map(|(_, v)| v.trim().trim_matches('"'))
    };
    let named = value("parentFileNameHint").filter(|v| !v.is_empty());
    let orphan = value("parentCID").is_none_or(|v| v.eq_ignore_ascii_case("ffffffff"));
    if named.is_none() && orphan {
        return Ok(());
    }
    let parent = named.map(|n| format!(" ({n})")).unwrap_or_default();
    trm!(bail!(
        "VMDK de différenciation (instantané) : son contenu dépend d'un disque parent{parent}, à ouvrir à sa place", "differencing VMDK (snapshot): its content depends on a parent disk{parent}, to be opened in its place"
    ))
}

fn open_vmdk(host: HostFile, siblings: &dyn Fn(&str) -> Result<Source>) -> Result<Opened> {
    let head = read_vec(&host, 0, 4)?;
    let mut meta = vec![(tr!("Disque virtuel", "Virtual disk").into(), "VMDK (VMware)".to_string())];
    if head == b"KDMV" {
        let descriptor = embedded_descriptor(&host);
        if let Some(t) = &descriptor {
            refuse_snapshot(t)?;
        }
        let disk = descriptor.filter(|t| t.contains("ddb.")).map(|t| crate::geometry::vmdk_disk(&t)).unwrap_or_default();
        let s = VmdkSparse::open(host)?;
        meta.push((tr!("Type de VMDK", "VMDK type").into(), if s.compressed { tr!("clairsemé compressé (streamOptimized)", "compressed sparse (streamOptimized)") } else { tr!("clairsemé monolithique", "monolithic sparse") }.to_string()));
        meta.push((tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{} octets", "{} bytes", s.size)));
        return Ok(Opened { source: Arc::new(s), format: "VMDK", meta, warnings: Vec::new(), disk });
    }
    // Descripteur texte : une ligne par extent.
    if host.len() > VMDK_DESCRIPTOR_MAX {
        trm!(bail!("descripteur VMDK démesuré ({} octets)", "oversized VMDK descriptor ({} bytes)", host.len()));
    }
    let text = String::from_utf8_lossy(&read_vec(&host, 0, host.len() as usize)?).into_owned();
    refuse_snapshot(&text)?;
    let mut parts: Vec<(u64, u64, Source)> = Vec::new();
    let mut pos = 0u64;
    let mut names: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    for line in text.lines().map(str::trim) {
        let mut f = line.splitn(4, ' ');
        // Un extent ZERO n'a pas de fichier : sa ligne n'a que trois champs.
        let (Some(access), Some(sectors), Some(kind)) = (f.next(), f.next(), f.next()) else { continue };
        let rest = f.next().unwrap_or("");
        if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        let Ok(sectors) = sectors.parse::<u64>() else { continue };
        let Some(len) = sectors.checked_mul(512) else { trm!(bail!("descripteur VMDK : extent de {sectors} secteurs, hors limites", "VMDK descriptor: extent of {sectors} sectors, out of bounds")) };
        let (file, offset) = match rest.strip_prefix('"').and_then(|r| r.split_once('"')) {
            Some((name, after)) => (name.to_string(), after.trim().parse::<u64>().unwrap_or(0)),
            None => (String::new(), 0),
        };
        // Octets que le fichier de l'extent contient vraiment : une copie
        // incomplète en a moins qu'annoncé, la suite se lit comme des zéros.
        let (src, avail): (Source, u64) = match kind {
            "FLAT" | "VMFS" => {
                let start = offset.checked_mul(512).ok_or_else(|| trm!(anyhow!("descripteur VMDK : position {offset} hors limites", "VMDK descriptor: position {offset} out of bounds")))?;
                let host = HostFile(siblings(&file)?);
                let avail = host.len().saturating_sub(start).min(len);
                (Arc::new(Window { host, start, len }), avail)
            }
            "SPARSE" | "VMFSSPARSE" => {
                let s = VmdkSparse::open(HostFile(siblings(&file)?))?;
                let avail = s.size.min(len);
                (Arc::new(s), avail)
            }
            "ZERO" => (Arc::new(Zeros(len)), len),
            other => trm!(bail!("extent VMDK de type {other} non pris en charge", "VMDK extent of type {other} not supported")),
        };
        if !file.is_empty() && vmdk_extent_name(&file) != Some(file.as_str()) {
            warnings.push(trf!(
                "Extent VMDK « {file} » : désigné par un chemin. Seul son nom, « {} », est cherché, dans le dossier du descripteur : un descripteur ne fait jamais lire un fichier hors de son dossier.", "VMDK extent “{file}”: designated by a path. Only its name, “{}”, is searched for, in the descriptor's folder: a descriptor never makes OExplore read a file outside its folder.",
                vmdk_extent_name(&file).unwrap_or_default()
            ));
        }
        if avail < len {
            warnings.push(trf!(
                "Extent VMDK « {file} » : {len} octets annoncés par le descripteur, {avail} présents (copie incomplète ?). Les {} octets manquants se lisent comme des zéros, comptés comme manquants dans les empreintes.", "VMDK extent “{file}”: {len} bytes announced by the descriptor, {avail} present (incomplete copy?). The {} missing bytes read as zeros, counted as missing in the hashes.",
                len - avail
            ));
        }
        names.push(file);
        parts.push((pos, len, src));
        pos = pos.checked_add(len).ok_or_else(|| trm!(anyhow!("descripteur VMDK : taille totale hors limites", "VMDK descriptor: total size out of bounds")))?;
    }
    if parts.is_empty() {
        trm!(bail!("descripteur VMDK sans extent lisible", "VMDK descriptor without a readable extent"));
    }
    meta.push((tr!("Type de VMDK", "VMDK type").into(), trf!("descripteur, {} extent(s) : {}", "descriptor, {} extent(s): {}", parts.len(), names.join(", "))));
    meta.push((tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{pos} octets", "{pos} bytes")));
    Ok(Opened { source: Arc::new(Concat { parts, len: pos }), format: "VMDK", meta, warnings, disk: crate::geometry::vmdk_disk(&text) })
}

/// Extent VMDK de type ZERO : des zéros par définition, pas un remplissage.
struct Zeros(u64);

impl ImageSource for Zeros {
    fn len(&self) -> u64 {
        self.0
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.0.saturating_sub(offset) as usize);
        buf[..n].fill(0);
        Ok(n)
    }
}

// -------------------------------------------------------------------- QCOW2

struct Qcow2 {
    host: HostFile,
    size: u64,
    cluster_bits: u32,
    l1: Vec<u64>,
    zstd: bool,
    tables: Mutex<TableCache>,
    clusters: Mutex<TableCache>,
    bad: BadBlocks,
    /// Toutes les données désignées sont dans le fichier hôte (voir `host_whole`).
    whole: OnceLock<bool>,
}

const QCOW_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;

impl ImageSource for Qcow2 {
    fn decode_unit(&self) -> Option<u64> {
        Some(1 << self.cluster_bits)
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_errors(&self) -> u64 {
        self.bad.count()
    }
    fn bad_sectors(&self) -> Vec<u64> {
        self.bad.list()
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let bad = self.bad.overlap(offset, inside(self.size, offset, len));
        if *self.whole.get_or_init(|| host_whole(&self.host, self.data_end())) {
            return bad + past_end(self.size, offset, len);
        }
        let cluster = 1u64 << self.cluster_bits;
        bad + missing_blocks(self.size, cluster, offset, len, |index, within, n| match self.cluster_at(index) {
            Ok(QcowCluster::Absent) => 0,
            Ok(QcowCluster::Unknown) => n,
            Ok(QcowCluster::Plain(at)) => self.host.missing(at + within, n),
            Ok(QcowCluster::Compressed(at, clen)) => {
                if self.host.missing(at, clen) > 0 {
                    n
                } else {
                    0
                }
            }
            Err(_) => n,
        })
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let cluster = 1u64 << self.cluster_bits;
        read_blocks(self.size, cluster, offset, buf, |index, within, out| {
            let (at, clen) = match self.cluster_at(index)? {
                QcowCluster::Absent => {
                    out.fill(0); // non alloué, ou grappe nulle (v3)
                    return Ok(());
                }
                QcowCluster::Unknown => {
                    lost_block(out);
                    return Ok(());
                }
                QcowCluster::Plain(at) => {
                    read_or_fill(&self.host, at + within, out)?;
                    return Ok(());
                }
                // Grappe compressée : position et longueur des données dans l'entrée.
                QcowCluster::Compressed(at, clen) => (at, clen),
            };
            let data = decoded(&self.clusters, at, || {
                let raw = read_vec(&self.host, at, clen as usize)?;
                let mut out = Vec::with_capacity(cluster as usize);
                if self.zstd {
                    if let Ok(mut dec) = ruzstd::decoding::StreamingDecoder::new(&raw[..]) {
                        let _ = (&mut dec).take(cluster).read_to_end(&mut out);
                    }
                } else {
                    let _ = flate2::read::DeflateDecoder::new(&raw[..]).take(cluster).read_to_end(&mut out);
                }
                Ok(out)
            })?;
            let w = within as usize;
            if data.len() < cluster as usize {
                // Grappe compressée abîmée : la part décodée, puis des zéros comptés.
                self.bad.note(index * cluster, cluster);
            }
            let part = data.get(w..).unwrap_or(&[]);
            let have = part.len().min(out.len());
            out[..have].copy_from_slice(&part[..have]);
            out[have..].fill(0);
            crate::source::note_filled((out.len() - have) as u64);
            Ok(())
        })
    }
}

/// Où se trouve une grappe QCOW2 dans le fichier hôte.
enum QcowCluster {
    /// Non allouée, ou nulle : des zéros par définition.
    Absent,
    /// Stockée telle quelle à cette position.
    Plain(u64),
    /// Compressée : position et longueur des données compressées.
    Compressed(u64, u64),
    /// Entrée hors du fichier (table L1 ou L2 tronquée) : emplacement perdu.
    Unknown,
}

impl Qcow2 {
    fn decode_entry(&self, e: u64) -> QcowCluster {
        if e & (1 << 62) == 0 {
            let at = e & QCOW_OFFSET_MASK;
            return if at == 0 || e & 1 != 0 { QcowCluster::Absent } else { QcowCluster::Plain(at) };
        }
        let x = 62 - (self.cluster_bits - 8);
        let at = e & ((1u64 << x) - 1);
        let sectors = ((e >> x) & ((1u64 << (self.cluster_bits - 8)) - 1)) + 1;
        QcowCluster::Compressed(at, sectors * 512 - (at & 511))
    }

    fn cluster_at(&self, index: u64) -> io::Result<QcowCluster> {
        let cluster = 1u64 << self.cluster_bits;
        let l2_entries = cluster / 8;
        let Some(l1) = self.l1.get((index / l2_entries) as usize) else { return Ok(QcowCluster::Unknown) };
        let l2_at = l1 & QCOW_OFFSET_MASK;
        if l2_at == 0 {
            return Ok(QcowCluster::Absent);
        }
        let table = self.tables.lock().unwrap_or_else(|e| e.into_inner()).get(l2_at, || read_vec(&self.host, l2_at, cluster as usize))?;
        let at = (index % l2_entries) as usize * 8;
        if table.len() < at + 8 {
            return Ok(QcowCluster::Unknown);
        }
        Ok(self.decode_entry(be64(&table, at)))
    }

    /// Fin de la plus lointaine des grappes désignées, ou `None` si une table L2 ne se lit pas.
    fn data_end(&self) -> Option<u64> {
        let cluster = 1u64 << self.cluster_bits;
        if (self.l1.len() as u64) < self.size.div_ceil(cluster).div_ceil(cluster / 8) {
            return None;
        }
        let mut end = 0u64;
        for &l2 in &self.l1 {
            let l2_at = l2 & QCOW_OFFSET_MASK;
            if l2_at == 0 {
                continue;
            }
            let table = read_vec(&self.host, l2_at, cluster as usize).ok().filter(|t| t.len() as u64 == cluster)?;
            for e in table.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap_or([0; 8]))) {
                end = end.max(match self.decode_entry(e) {
                    QcowCluster::Absent | QcowCluster::Unknown => 0,
                    QcowCluster::Plain(at) => at.saturating_add(cluster),
                    QcowCluster::Compressed(at, clen) => at.saturating_add(clen),
                });
            }
        }
        Some(end)
    }
}

fn open_qcow2(host: HostFile) -> Result<Opened> {
    let h = read_vec(&host, 0, 112)?;
    let version = be32(&h, 4);
    if !matches!(version, 2 | 3) {
        trm!(bail!("QCOW version {version} non prise en charge", "QCOW version {version} not supported"));
    }
    if be64(&h, 8) != 0 {
        trm!(bail!("QCOW2 avec fichier de base (instantané) : son contenu dépend d'un autre disque, à ouvrir à sa place ou à fusionner avec qemu-img", "QCOW2 with a backing file (snapshot): its content depends on another disk, to be opened in its place or merged with qemu-img"));
    }
    if be32(&h, 32) != 0 {
        trm!(bail!("QCOW2 chiffré : non pris en charge", "encrypted QCOW2: not supported"));
    }
    let cluster_bits = be32(&h, 20);
    if !(9..=21).contains(&cluster_bits) {
        trm!(bail!("taille de grappe QCOW2 incohérente", "inconsistent QCOW2 cluster size"));
    }
    let size = be64(&h, 24);
    let (l1_size, l1_at) = (be32(&h, 36) as u64, be64(&h, 40));
    let mut warnings = Vec::new();
    let mut zstd = false;
    if version == 3 {
        let incompatible = be64(&h, 72);
        if incompatible & 4 != 0 {
            trm!(bail!("QCOW2 avec fichier de données externe : non pris en charge", "QCOW2 with an external data file: not supported"));
        }
        // Le format le demande : un trait marqué « incompatible » et inconnu du
        // lecteur interdit l'ouverture. Sans cela, les tables se liraient de
        // travers et le disque montrerait un contenu faux, sans un mot.
        if incompatible & 0x10 != 0 {
            trm!(bail!("QCOW2 à tables L2 étendues (sous-grappes, option extended_l2 de qemu) : non pris en charge ; à convertir avec « qemu-img convert -O raw »", "QCOW2 with extended L2 tables (subclusters, extended_l2 option of qemu): not supported; to be converted with “qemu-img convert -O raw”"));
        }
        // Bits 0 (sale), 1 (corrompu) et 3 (type de compression) : compris.
        let unknown = incompatible & !0b1111;
        if unknown != 0 {
            trm!(bail!("QCOW2 qui demande des fonctions qu'OExplore ne connaît pas (bits {unknown:#x}) : non pris en charge", "QCOW2 requiring features that OExplore does not know (bits {unknown:#x}): not supported"));
        }
        if incompatible & 1 != 0 {
            warnings.push(tr!("QCOW2 marqué « sale » (machine virtuelle arrêtée brutalement) : des métadonnées peuvent être incomplètes.", "QCOW2 marked “dirty” (virtual machine stopped abruptly): some metadata may be incomplete.").to_string());
        }
        if incompatible & 2 != 0 {
            warnings.push(tr!("QCOW2 marqué « corrompu » par qemu : son contenu n'est pas fiable.", "QCOW2 marked “corrupt” by qemu: its content is not reliable.").to_string());
        }
        zstd = be32(&h, 100) > 104 && h.get(104) == Some(&1);
    }
    if l1_size > host.len() / 8 + 1 {
        trm!(bail!("table L1 QCOW2 démesurée", "oversized QCOW2 L1 table"));
    }
    let raw = read_vec(&host, l1_at, (l1_size * 8) as usize)?;
    let l1: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap_or([0; 8]))).collect();
    let cluster = 1u64 << cluster_bits;
    if (l1.len() as u64) < size.div_ceil(cluster).div_ceil(cluster / 8) {
        warnings.push(trf!(
            "QCOW2 : table L1 tronquée ({} entrée(s) lues, fichier incomplet ?) : l'emplacement des grappes qu'elle ne décrit plus est perdu ; elles se lisent comme des zéros, comptés comme manquants.", "QCOW2: truncated L1 table ({} entry(ies) read, incomplete file?): the location of the clusters it no longer describes is lost; they read as zeros, counted as missing.",
            l1.len()
        ));
    }
    let meta = vec![
        (tr!("Disque virtuel", "Virtual disk").into(), format!("QCOW2 v{version} (QEMU)")),
        (tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{size} octets", "{size} bytes")),
        (tr!("Taille de grappe QCOW2", "QCOW2 cluster size").into(), trf!("{} octets", "{} bytes", 1u64 << cluster_bits)),
    ];
    Ok(Opened {
        source: Arc::new(Qcow2 {
            host,
            size,
            cluster_bits,
            l1,
            zstd,
            tables: Mutex::new(TableCache::new()),
            clusters: Mutex::new(TableCache::new()),
            bad: BadBlocks::default(),
            whole: OnceLock::new(),
        }),
        format: "QCOW2",
        meta,
        disk: Disk::default(),
        warnings,
    })
}

// ---------------------------------------------------------------------- VDI

/// Signature du VDI (VirtualBox), à l'octet 64 : 7F 10 DA BE.
const VDI_SIGNATURE: u32 = 0xBEDA_107F;
/// Entrées de la table des blocs à partir de cette valeur : 0xFFFFFFFE, bloc
/// libéré (des zéros), 0xFFFFFFFF, bloc jamais écrit (contenu quelconque pour
/// VirtualBox, lu comme des zéros). Au-dessous, le rang du bloc dans le fichier.
const VDI_DISCARDED: u32 = 0xFFFF_FFFE;

struct Vdi {
    host: HostFile,
    size: u64,
    /// Octets de données d'un bloc, et d'un bloc avec ses métadonnées.
    block: u64,
    stride: u64,
    /// Octets de métadonnées en tête de chaque bloc.
    extra: u64,
    data_at: u64,
    map: Vec<u32>,
}

impl ImageSource for Vdi {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_blocks(self.size, self.block, offset, buf, |index, within, out| {
            match self.map.get(index as usize).copied() {
                Some(e) if e < VDI_DISCARDED => {
                    let at = self.data_at.saturating_add(e as u64 * self.stride).saturating_add(self.extra).saturating_add(within);
                    read_or_fill(&self.host, at, out)?;
                }
                Some(_) => out.fill(0),
                None => lost_block(out),
            }
            Ok(())
        })
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        missing_blocks(self.size, self.block, offset, len, |index, within, n| match self.map.get(index as usize).copied() {
            Some(e) if e < VDI_DISCARDED => self.host.missing(self.data_at.saturating_add(e as u64 * self.stride).saturating_add(self.extra).saturating_add(within), n),
            Some(_) => 0,
            None => n,
        })
    }
}

/// Identifiant IPRT (UUID, premiers champs en petit-boutiste) écrit comme un UUID.
fn uuid_text(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8],
        b[9],
        b[10..16].iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn open_vdi(host: HostFile) -> Result<Opened> {
    let head = read_vec(&host, 0, 512)?;
    if head.len() < 400 || le32(&head, 64) != VDI_SIGNATURE {
        trm!(bail!("signature VDI introuvable", "VDI signature not found"));
    }
    let version = le32(&head, 68);
    let (major, minor) = (version >> 16, version & 0xFFFF);
    if major != 1 {
        trm!(bail!("VDI version {major}.{minor} non prise en charge (seule la version 1 existe en pratique)", "VDI version {major}.{minor} not supported (only version 1 exists in practice)"));
    }
    // Taille de l'en-tête (à l'octet 72) : il faut au moins les champs lus ci-dessous.
    if le32(&head, 72) < 316 {
        trm!(bail!("en-tête VDI trop court", "VDI header too short"));
    }
    let kind = le32(&head, 76);
    let kind_name = match kind {
        1 => tr!("dynamique", "dynamic"),
        2 => tr!("fixe", "fixed"),
        3 | 4 => trm!(bail!("VDI de différenciation ou d'instantané : son contenu dépend d'un disque parent, à ouvrir à sa place (ou à fusionner avec VBoxManage clonemedium)", "differencing or snapshot VDI: its content depends on a parent disk, to be opened in its place (or merged with VBoxManage clonemedium)")),
        other => trm!(bail!("type de VDI inconnu ({other})", "unknown VDI type ({other})")),
    };
    let (map_at, data_at) = (le32(&head, 340) as u64, le32(&head, 344) as u64);
    let size = le64(&head, 368);
    let (block, extra) = (le32(&head, 376) as u64, le32(&head, 380) as u64);
    let (blocks, allocated) = (le32(&head, 384) as u64, le32(&head, 388) as u64);
    if size == 0 || !(512..=(256 << 20)).contains(&block) || extra > (1 << 20) {
        trm!(bail!("paramètres VDI incohérents (disque {size} octets, bloc {block}, métadonnées {extra})", "inconsistent VDI parameters (disk {size} bytes, block {block}, metadata {extra})"));
    }
    if blocks.saturating_mul(4) > host.len() {
        trm!(bail!("table des blocs VDI démesurée ({blocks} blocs pour un fichier de {} octets)", "oversized VDI block table ({blocks} blocks for a file of {} bytes)", host.len()));
    }
    let mut warnings = Vec::new();
    let raw = read_vec(&host, map_at, (blocks * 4) as usize)?;
    if (raw.len() as u64) < blocks * 4 {
        warnings.push(trf!(
            "VDI : table des blocs tronquée ({} entrée(s) sur {blocks}) : l'emplacement des blocs qu'elle ne décrit plus est perdu ; ils se lisent comme des zéros, comptés comme manquants.", "VDI: truncated block table ({} entry(ies) out of {blocks}): the location of the blocks it no longer describes is lost; they read as zeros, counted as missing.",
            raw.len() / 4
        ));
    }
    let map: Vec<u32> = raw.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    // Le disque annoncé doit tenir dans les blocs décrits.
    let needed = size.div_ceil(block);
    if blocks < needed {
        warnings.push(trf!(
            "VDI : {blocks} bloc(s) décrit(s) pour un disque de {size} octets, qui en demande {needed} : la fin du disque se lit comme des zéros, comptés comme manquants.", "VDI: {blocks} block(s) described for a disk of {size} bytes, which requires {needed}: the end of the disk reads as zeros, counted as missing."
        ));
    }
    // Blocs alloués dont les données dépassent la fin du fichier : fichier tronqué.
    let stride = block + extra;
    let missing = map.iter().filter(|&&e| e < VDI_DISCARDED && data_at.saturating_add((e as u64 + 1).saturating_mul(stride)) > host.len()).count();
    if missing > 0 {
        warnings.push(trf!("VDI : {missing} bloc(s) alloué(s) dépassent la fin du fichier (copie incomplète ?) : les octets absents se lisent comme des zéros.", "VDI: {missing} allocated block(s) go beyond the end of the file (incomplete copy?): the absent bytes read as zeros."));
    }
    let used = map.iter().filter(|&&e| e < VDI_DISCARDED).count() as u64;
    if used != allocated {
        warnings.push(trf!("VDI : l'en-tête compte {allocated} bloc(s) alloué(s), la table en désigne {used}.", "VDI: the header counts {allocated} allocated block(s), the table designates {used}."));
    }
    let comment: String = String::from_utf8_lossy(&head[84..340]).split('\0').next().unwrap_or("").trim().to_string();
    let mut meta = vec![
        (tr!("Disque virtuel", "Virtual disk").into(), "VDI (VirtualBox)".to_string()),
        (tr!("Type de VDI", "VDI type").into(), kind_name.to_string()),
        (tr!("Taille du disque virtuel", "Virtual disk size").into(), trf!("{size} octets", "{size} bytes")),
        (tr!("Taille de bloc VDI", "VDI block size").into(), trf!("{block} octets", "{block} bytes")),
        (tr!("UUID du VDI", "VDI UUID").into(), uuid_text(&head[392..408])),
    ];
    if !comment.is_empty() {
        meta.push((tr!("Commentaire du VDI", "VDI comment").into(), comment));
    }
    // Géométrie héritée (octet 348) ; LCHS (octet 456) si l'en-tête la contient.
    let mut disk = Disk::default();
    disk.set_sector(le32(&head, 360) as u64, tr!("en-tête du VDI", "VDI header"));
    if le32(&head, 72) >= 400 {
        disk.set_chs(Chs::new(le32(&head, 456) as u64, le32(&head, 460), le32(&head, 464)), tr!("en-tête du VDI (géométrie LCHS)", "VDI header (LCHS geometry)"));
    }
    disk.set_chs(Chs::new(le32(&head, 348) as u64, le32(&head, 352), le32(&head, 356)), tr!("en-tête du VDI", "VDI header"));
    Ok(Opened { source: Arc::new(Vdi { host, size, block, stride, extra, data_at, map }), format: "VDI", meta, warnings, disk })
}

// --------------------------------------------------------------- DMG (UDIF)

/// Types de blocs d'un tableau « mish ».
const DMG_ZERO: u32 = 0x0000_0000;
const DMG_RAW: u32 = 0x0000_0001;
const DMG_IGNORE: u32 = 0x0000_0002;
const DMG_ADC: u32 = 0x8000_0004;
const DMG_ZLIB: u32 = 0x8000_0005;
const DMG_BZIP2: u32 = 0x8000_0006;
const DMG_LZFSE: u32 = 0x8000_0007;
const DMG_LZMA: u32 = 0x8000_0008;
const DMG_COMMENT: u32 = 0x7FFF_FFFE;
const DMG_END: u32 = 0xFFFF_FFFF;
/// Au plus tant d'octets décompressés par bloc (hdiutil en fait de 1 Mio).
const DMG_CHUNK_MAX: u64 = 64 << 20;
/// Au plus tant de blocs : une image de plusieurs téraoctets en compte quelques millions.
const DMG_CHUNKS_MAX: usize = 16 << 20;

/// Un bloc du disque reconstitué : secteurs couverts, et où sont ses données.
#[derive(Clone, Copy, Debug)]
struct DmgChunk {
    kind: u32,
    /// Position et taille, en octets, dans le disque reconstitué.
    start: u64,
    len: u64,
    /// Position et taille des données dans le fichier DMG.
    at: u64,
    stored: u64,
}

struct Dmg {
    host: Arc<dyn ImageSource>,
    size: u64,
    /// Rangés par position ; sans chevauchement.
    chunks: Vec<DmgChunk>,
    cache: Mutex<TableCache>,
    bad: BadBlocks,
}

/// Décompression ADC (Apple Data Compression) : littéraux et copies.
fn adc_decompress(input: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(max);
    let mut i = 0usize;
    while i < input.len() && out.len() < max {
        let b = input[i];
        let (len, dist, used) = if b & 0x80 != 0 {
            let n = (b & 0x7F) as usize + 1;
            let lit = input.get(i + 1..i + 1 + n)?;
            out.extend_from_slice(lit);
            i += 1 + n;
            continue;
        } else if b & 0x40 != 0 {
            let d = u16::from_be_bytes([*input.get(i + 1)?, *input.get(i + 2)?]) as usize;
            ((b & 0x3F) as usize + 4, d + 1, 3)
        } else {
            let d = ((b & 0x03) as usize) << 8 | *input.get(i + 1)? as usize;
            (((b & 0x3F) >> 2) as usize + 3, d + 1, 2)
        };
        if dist > out.len() {
            return None;
        }
        let from = out.len() - dist;
        for k in 0..len {
            let c = out[from + k];
            out.push(c);
        }
        i += used;
    }
    out.truncate(max);
    Some(out)
}

impl Dmg {
    /// Contenu décompressé d'un bloc.
    fn chunk(&self, c: &DmgChunk) -> io::Result<Arc<Vec<u8>>> {
        decoded(&self.cache, c.at, || {
            let want = c.len as usize;
            let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, trf!("bloc DMG illisible ({what})", "unreadable DMG block ({what})"));
            let raw = read_vec(self.host.as_ref(), c.at, c.stored.min(DMG_CHUNK_MAX * 2) as usize)?;
            let mut out = Vec::with_capacity(want);
            match c.kind {
                DMG_RAW => out = raw,
                DMG_ZLIB => {
                    let _ = flate2::read::ZlibDecoder::new(&raw[..]).take(want as u64).read_to_end(&mut out);
                }
                DMG_BZIP2 => {
                    let _ = bzip2::bufread::MultiBzDecoder::new(&raw[..]).take(want as u64).read_to_end(&mut out);
                }
                DMG_ADC => out = adc_decompress(&raw, want).ok_or_else(|| bad("ADC"))?,
                DMG_LZFSE => {
                    // Flux LZFSE brut, décodé par le même code que la compression
                    // de fichiers de macOS (decmpfs de type 11, en ligne).
                    let mut xattr = Vec::with_capacity(16 + raw.len());
                    xattr.extend_from_slice(&cmpfs::MAGIC.to_le_bytes());
                    xattr.extend_from_slice(&11u32.to_le_bytes());
                    xattr.extend_from_slice(&(want as u64).to_le_bytes());
                    xattr.extend_from_slice(&raw);
                    out = cmpfs::decompress(&xattr, None).map_err(|e| bad(&trf!("LZFSE : {e}", "LZFSE: {e}")))?;
                }
                DMG_LZMA => {
                    // Flux xz (format d'hdiutil), ou à défaut LZMA « alone ».
                    let _ = lzma_rust2::XzReader::new(&raw[..], true).take(want as u64).read_to_end(&mut out);
                    if out.len() < want {
                        out.clear();
                        if let Ok(r) = lzma_rust2::LzmaReader::new_mem_limit(&raw[..], 512 * 1024, None) {
                            let _ = r.take(want as u64).read_to_end(&mut out);
                        }
                    }
                }
                _ => {}
            }
            if out.len() < want {
                return Err(bad(&trf!("type {:#x}, {} octets sur {want}", "type {:#x}, {} bytes out of {want}", c.kind, out.len())));
            }
            out.truncate(want);
            Ok(out)
        })
    }
}

impl ImageSource for Dmg {
    fn decode_unit(&self) -> Option<u64> {
        self.chunks.iter().filter(|c| !matches!(c.kind, DMG_ZERO | DMG_IGNORE | DMG_COMMENT | DMG_RAW)).map(|c| c.len).max()
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let want = buf.len().min((self.size - offset) as usize);
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            // Bloc qui contient `pos` (le dernier dont le début est ≤ pos).
            let i = self.chunks.partition_point(|c| c.start <= pos);
            let c = i.checked_sub(1).map(|i| self.chunks[i]).filter(|c| pos < c.start + c.len);
            let Some(c) = c else {
                // Zone qu'aucun bloc ne décrit : nulle, comme pour hdiutil.
                let next = self.chunks.get(i).map_or(self.size, |c| c.start);
                let n = ((next - pos) as usize).min(want - done);
                buf[done..done + n].fill(0);
                done += n;
                continue;
            };
            let within = (pos - c.start) as usize;
            let n = ((c.len as usize) - within).min(want - done);
            match c.kind {
                DMG_ZERO | DMG_IGNORE | DMG_COMMENT => buf[done..done + n].fill(0),
                DMG_RAW => {
                    read_or_fill(self.host.as_ref(), c.at + within as u64, &mut buf[done..done + n])?;
                }
                _ => match self.chunk(&c) {
                    Ok(data) => buf[done..done + n].copy_from_slice(&data[within..within + n]),
                    // Bloc abîmé : zéros, comptés et listés comme secteurs illisibles.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        self.bad.note(c.start, c.len);
                        buf[done..done + n].fill(0);
                        crate::source::note_filled(n as u64);
                    }
                    Err(e) => return Err(e),
                },
            }
            done += n;
        }
        Ok(want)
    }
    fn read_errors(&self) -> u64 {
        self.bad.count()
    }
    fn bad_sectors(&self) -> Vec<u64> {
        self.bad.list()
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let end = offset + inside(self.size, offset, len);
        let mut total = past_end(self.size, offset, len) + self.bad.overlap(offset, end - offset);
        let first = self.chunks.partition_point(|c| c.start + c.len <= offset);
        for c in self.chunks[first..].iter().take_while(|c| c.start < end) {
            let (a, b) = (offset.max(c.start), end.min(c.start + c.len));
            total += match c.kind {
                DMG_ZERO | DMG_IGNORE | DMG_COMMENT => 0,
                DMG_RAW => self.host.missing(c.at + (a - c.start), b - a),
                // Bloc compressé dont les données ne sont pas toutes dans le fichier : indécodable.
                _ if self.host.missing(c.at, c.stored) > 0 => b - a,
                _ => 0,
            };
        }
        total
    }
}

/// Décode le base64 des balises `<data>` d'une liste de propriétés XML.
fn plist_data(text: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c)? << (18 - 6 * i);
        }
        let n = chunk.len().checked_sub(1)?;
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + n.min(3)]);
    }
    Some(out)
}

/// Entrées « blkx » de la liste de propriétés : (nom, tableau mish).
fn dmg_blkx(xml: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let Some(start) = xml.find("<key>blkx</key>") else { return out };
    let rest = &xml[start..];
    let end = rest.find("</array>").unwrap_or(rest.len());
    let array = &rest[..end];
    for entry in array.split("<dict>").skip(1) {
        let data = entry.split("<data>").nth(1).and_then(|d| d.split("</data>").next()).and_then(plist_data);
        let name = entry.split("<key>Name</key>").nth(1).and_then(|n| n.split("<string>").nth(1)).and_then(|n| n.split("</string>").next()).unwrap_or("").to_string();
        if let Some(d) = data {
            out.push((name, d));
        }
    }
    out
}

/// Image DMG lue à travers une source quelconque : un fichier du disque, ou un fichier rangé dans une autre preuve.
pub(crate) fn open_dmg_source(host: Arc<dyn ImageSource>) -> Result<Opened> {
    let host_len = host.len();
    let head = read_vec(host.as_ref(), 0, 8)?;
    let foot = read_vec(host.as_ref(), host_len.saturating_sub(512), 512)?;
    if head.starts_with(b"encrcdsa") || foot.ends_with(b"cdsaencr") || foot.starts_with(b"cdsaencr") {
        trm!(bail!("image DMG chiffrée (AES, FileVault) : non prise en charge ; montez-la sur un Mac avec son mot de passe, puis ouvrez le volume en mode logique", "encrypted DMG image (AES, FileVault): not supported; mount it on a Mac with its password, then open the volume in logical mode"));
    }
    if foot.len() < 512 || &foot[..4] != b"koly" {
        trm!(bail!("pied « koly » de l'image DMG introuvable", "“koly” footer of the DMG image not found"));
    }
    let (data_off, data_len) = (be64(&foot, 24), be64(&foot, 32));
    let (xml_off, xml_len) = (be64(&foot, 216), be64(&foot, 224));
    let sectors = be64(&foot, 492);
    if xml_len == 0 || xml_len > 64 << 20 || xml_off.checked_add(xml_len).is_none_or(|e| e > host_len) {
        trm!(bail!("liste de propriétés de l'image DMG absente ou hors du fichier (DMG brut, non UDIF ?)", "property list of the DMG image missing or outside the file (raw DMG, not UDIF?)"));
    }
    let xml = read_vec(host.as_ref(), xml_off, xml_len as usize)?;
    let xml = String::from_utf8_lossy(&xml);
    let mut chunks = Vec::new();
    let mut names = Vec::new();
    let mut kinds: Vec<&str> = Vec::new();
    let mut warnings = Vec::new();
    for (name, m) in dmg_blkx(&xml) {
        if m.len() < 204 || &m[..4] != b"mish" {
            warnings.push(trf!("Entrée « {name} » de l'image DMG illisible : ignorée, ses secteurs se lisent comme des zéros.", "Unreadable entry “{name}” of the DMG image: ignored, its sectors read as zeros."));
            continue;
        }
        let first = be64(&m, 8);
        let base = data_off.saturating_add(be64(&m, 24));
        let count = be32(&m, 200) as usize;
        names.push(if name.is_empty() { trf!("secteurs {first}…", "sectors {first}…") } else { name.clone() });
        for k in 0..count.min((m.len() - 204) / 40) {
            let e = &m[204 + k * 40..244 + k * 40];
            let kind = be32(e, 0);
            if kind == DMG_END {
                break;
            }
            let (sec, cnt, off, stored) = (be64(e, 8), be64(e, 16), be64(e, 24), be64(e, 32));
            if cnt == 0 || kind == DMG_COMMENT {
                continue;
            }
            let start = first.checked_add(sec).and_then(|s| s.checked_mul(512));
            let len = cnt.checked_mul(512).filter(|&l| l <= DMG_CHUNK_MAX || matches!(kind, DMG_ZERO | DMG_IGNORE | DMG_RAW));
            let (Some(start), Some(len)) = (start, len) else {
                warnings.push(trf!("Bloc incohérent dans « {name} » (secteur {sec}, {cnt} secteurs) : ignoré.", "Inconsistent block in “{name}” (sector {sec}, {cnt} sectors): ignored."));
                continue;
            };
            if !matches!(kind, DMG_ZERO | DMG_RAW | DMG_IGNORE | DMG_ADC | DMG_ZLIB | DMG_BZIP2 | DMG_LZFSE | DMG_LZMA) {
                warnings.push(trf!("Bloc de type {kind:#x} inconnu dans « {name} » (secteur {sec}) : ses {cnt} secteurs se lisent comme des zéros.", "Unknown block type {kind:#x} in “{name}” (sector {sec}): its {cnt} sectors read as zeros."));
                continue;
            }
            let label = match kind {
                DMG_ZERO | DMG_IGNORE => tr!("zéros", "zeros"),
                DMG_RAW => tr!("bruts", "raw"),
                DMG_ADC => "ADC",
                DMG_ZLIB => "zlib",
                DMG_BZIP2 => "bzip2",
                DMG_LZFSE => "LZFSE",
                _ => "LZMA",
            };
            if !kinds.contains(&label) {
                kinds.push(label);
            }
            chunks.push(DmgChunk { kind, start, len, at: base.saturating_add(off), stored });
            if chunks.len() > DMG_CHUNKS_MAX {
                trm!(bail!("image DMG à plus de {DMG_CHUNKS_MAX} blocs : refusée", "DMG image with more than {DMG_CHUNKS_MAX} blocks: refused"));
            }
        }
    }
    if chunks.is_empty() {
        trm!(bail!("image DMG sans bloc lisible", "DMG image without a readable block"));
    }
    chunks.sort_by_key(|c| c.start);
    // Chevauchements (image falsifiée) : le bloc suivant est raccourci, ou écarté.
    let mut clean: Vec<DmgChunk> = Vec::with_capacity(chunks.len());
    for c in chunks {
        let end_prev = clean.last().map_or(0, |p| p.start + p.len);
        if c.start < end_prev {
            warnings.push(trf!("Blocs DMG qui se chevauchent à l'octet {} : le second est écarté.", "DMG blocks overlapping at byte {}: the second one is set aside.", c.start));
            continue;
        }
        clean.push(c);
    }
    let described = clean.last().map_or(0, |c| c.start + c.len);
    let size = sectors.checked_mul(512).unwrap_or(0).max(described);
    let _ = data_len;
    let meta = vec![
        (tr!("Type de DMG", "DMG type").to_string(), trf!("UDIF, {} entrée(s) : {}", "UDIF, {} entry(ies): {}", names.len(), names.join(", "))),
        ("Compression".to_string(), kinds.join(", ")),
        (tr!("Taille du disque", "Disk size").to_string(), trf!("{size} octets ({} secteurs)", "{size} bytes ({} sectors)", size / 512)),
    ];
    Ok(Opened { source: Arc::new(Dmg { host, size, chunks: clean, cache: Mutex::new(TableCache::new()), bad: BadBlocks::default() }), format: "DMG", meta, warnings, disk: Disk::default() })
}

/// Fichiers dont dépend un disque virtuel, pour le journal (extents d'un descripteur).
pub fn related_files(path: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(path) else { return vec![path.to_path_buf()] };
    if !text.starts_with("# Disk DescriptorFile") {
        return vec![path.to_path_buf()];
    }
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut out = vec![path.to_path_buf()];
    out.extend(vmdk_extent_files(&text).iter().filter_map(|n| vmdk_extent_name(n)).map(|n| dir.join(n)));
    out
}

/// Nom sous lequel l'extent `name` d'un descripteur VMDK est cherché : son
/// seul nom de fichier, dans le dossier du descripteur. Un chemin absolu, un
/// `..`, un autre dossier, un lecteur (`C:`) ou un partage (`\\serveur\…`)
/// ne sont jamais suivis : un descripteur piégé ferait sinon lire un fichier
/// du poste comme contenu de la preuve, ou, sous Windows, joindre un serveur
/// (connexion SMB qui livre l'adresse et l'empreinte NTLM de l'examinateur).
/// `None` : aucun nom utilisable (vide, `.`, `..`, deux-points).
pub fn vmdk_extent_name(name: &str) -> Option<&str> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    (!base.is_empty() && base != "." && base != ".." && !base.contains(':')).then_some(base)
}

/// Fichiers des extents d'un descripteur VMDK : seules les lignes d'extent
/// (`RW`, `RDONLY`, `NOACCESS`) en désignent un, entre guillemets. Les autres
/// valeurs entre guillemets du descripteur (`createType`, `ddb.*`) n'en sont pas.
pub fn vmdk_extent_files(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim) {
        let mut f = line.splitn(4, ' ');
        let (Some(access), Some(_), Some(_), Some(rest)) = (f.next(), f.next(), f.next(), f.next()) else { continue };
        if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        if let Some((name, _)) = rest.strip_prefix('"').and_then(|r| r.split_once('"')) {
            if !name.is_empty() && !out.iter().any(|n| n == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod dmg_tests {
    use super::*;

    /// Un extent n'est cherché que sous son nom, dans le dossier du descripteur
    /// (audit de la quarante-cinquième passe, M1 : un chemin absolu faisait lire
    /// un fichier du poste comme contenu de la preuve).
    #[test]
    fn extents_vmdk_dans_le_dossier_du_descripteur() {
        assert_eq!(vmdk_extent_name("d-flat.vmdk"), Some("d-flat.vmdk"));
        assert_eq!(vmdk_extent_name("/etc/shadow"), Some("shadow"));
        assert_eq!(vmdk_extent_name("../../secret.bin"), Some("secret.bin"));
        assert_eq!(vmdk_extent_name(r"\\serveur\partage\d.vmdk"), Some("d.vmdk"));
        assert_eq!(vmdk_extent_name(r"C:\VMs\d.vmdk"), Some("d.vmdk"));
        for refuse in ["", ".", "..", "dossier/", "C:d.vmdk", "d.vmdk:flux"] {
            assert_eq!(vmdk_extent_name(refuse), None, "{refuse:?}");
        }

        let base = std::env::temp_dir().join(format!("oexplore-vmdk-extent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("preuve");
        std::fs::create_dir_all(&dir).unwrap();
        // Hors du dossier du descripteur : le fichier « du poste ».
        let hote = base.join("hote.bin");
        std::fs::write(&hote, [0xAAu8; 512]).unwrap();
        let desc = dir.join("piege.vmdk");
        std::fs::write(&desc, format!("# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicFlat\"\nRW 1 FLAT \"{}\" 0\n", hote.display())).unwrap();
        // Absent du dossier du descripteur : refusé, et rien n'est lu ailleurs.
        assert!(open(&desc, "VMDK").is_err());
        assert_eq!(related_files(&desc), vec![desc.clone(), dir.join("hote.bin")]);
        // Présent dans le dossier : c'est lui qui est lu, avec un avertissement.
        std::fs::write(dir.join("hote.bin"), [0x55u8; 512]).unwrap();
        let o = open(&desc, "VMDK").expect("extent rangé à côté du descripteur");
        assert_eq!(read_vec(o.source.as_ref(), 0, 512).unwrap(), vec![0x55u8; 512]);
        assert!(o.warnings.iter().any(|w| w.contains("désigné par un chemin")), "{:?}", o.warnings);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Seules les lignes d'extent désignent des fichiers (revue de la vingt et
    /// unième passe, point 12 : `createType`, `ddb.*` étaient pris pour des fichiers).
    #[test]
    fn fichiers_des_extents_vmdk() {
        let text = "# Disk DescriptorFile\nversion=1\ncreateType=\"twoGbMaxExtentFlat\"\n\nRW 4192256 FLAT \"d-f001.vmdk\" 0\nRDONLY 100 SPARSE \"d-s002.vmdk\"\nRW 8 ZERO\nRW 4 FLAT \"d-f001.vmdk\" 9\n\nddb.virtualHWVersion = \"4\"\nddb.geometry.heads = \"16\"\nddb.adapterType = \"ide\"\n";
        assert_eq!(vmdk_extent_files(text), vec!["d-f001.vmdk".to_string(), "d-s002.vmdk".to_string()]);
    }

    #[test]
    fn adc_litteraux_et_copies() {
        // « abcabcabcabc » : 3 littéraux, puis copie de 9 à distance 3 (forme sur 3 octets).
        let data = [0x82, b'a', b'b', b'c', 0x40 | (9 - 4), 0x00, 0x02];
        assert_eq!(adc_decompress(&data, 100).unwrap(), b"abcabcabcabc");
        // Forme sur 2 octets : longueur 3, distance 1.
        let data = [0x80, b'z', 0x00, 0x00];
        assert_eq!(adc_decompress(&data, 100).unwrap(), b"zzzz");
        // Distance au-delà du début : refusée.
        assert!(adc_decompress(&[0x40, 0x00, 0x05], 100).is_none());
    }

    #[test]
    fn plist_base64() {
        // Espaces et retours à la ligne du XML ignorés ; caractère étranger refusé.
        assert_eq!(plist_data("bWlz\n\t aA==").unwrap(), b"mish");
        assert!(plist_data("bW!z").is_none());
    }
}

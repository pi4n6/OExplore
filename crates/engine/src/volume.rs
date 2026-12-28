//! Couche « volumes » : schéma de partition (MBR, GPT, Apple) puis
//! identification du contenu de chaque partition par sa signature, jamais
//! par son type déclaré.

use crate::catalog::{be16, be32, le16, le32, le64, slice, utf16le};
use crate::source::{read_vec, ImageSource};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    None,
    Mbr,
    Gpt,
    /// Table de partitions Apple (APM) : Mac PowerPC, images DMG et ISO hybrides.
    Apm,
}

impl Scheme {
    pub fn label(self) -> &'static str {
        match self {
            Scheme::None => tr!("aucune table de partitions", "no partition table"),
            Scheme::Mbr => "MBR",
            Scheme::Gpt => "GPT",
            Scheme::Apm => tr!("table de partitions Apple (APM)", "Apple partition map (APM)"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    Ntfs,
    Fat12,
    Fat16,
    Fat32,
    ExFat,
    Ext2,
    Ext3,
    Ext4,
    Apfs,
    HfsPlus,
    Xfs,
    Btrfs,
    /// CD, DVD, image .iso (Joliet, Rock Ridge).
    Iso9660,
    /// UDF sans volume ISO 9660 (DVD, Blu-ray, disques optiques réinscriptibles).
    Udf,
    Luks,
    BitLocker,
    CoreStorage,
    Lvm,
    Swap,
    /// Dossier lu en mode logique : pas de système de fichiers lu en bas niveau.
    Logical,
    /// Fichiers d'un conteneur AFF4 logique (AFF4-L) : acquis un par un, sans
    /// système de fichiers autour.
    Aff4Logical,
    Unknown,
}

impl FsKind {
    pub fn label(self) -> &'static str {
        match self {
            FsKind::Ntfs => "NTFS",
            FsKind::Fat12 => "FAT12",
            FsKind::Fat16 => "FAT16",
            FsKind::Fat32 => "FAT32",
            FsKind::ExFat => "exFAT",
            FsKind::Ext2 => "ext2",
            FsKind::Ext3 => "ext3",
            FsKind::Ext4 => "ext4",
            FsKind::Apfs => "APFS",
            FsKind::HfsPlus => "HFS+",
            FsKind::Xfs => "XFS",
            FsKind::Btrfs => "Btrfs",
            FsKind::Iso9660 => "ISO 9660",
            FsKind::Udf => "UDF",
            FsKind::Luks => tr!("LUKS (chiffré)", "LUKS (encrypted)"),
            FsKind::BitLocker => tr!("BitLocker (chiffré)", "BitLocker (encrypted)"),
            FsKind::CoreStorage => "CoreStorage (Apple)",
            FsKind::Lvm => "LVM",
            FsKind::Swap => tr!("swap Linux", "Linux swap"),
            FsKind::Logical => tr!("mode logique (lu par le système)", "logical mode (read by the system)"),
            FsKind::Aff4Logical => tr!("fichiers logiques AFF4", "AFF4 logical files"),
            FsKind::Unknown => tr!("non reconnu", "not recognized"),
        }
    }

    /// Vrai si OExplore sait parcourir l'arborescence de ce système de fichiers.
    pub fn is_parsed(self) -> bool {
        matches!(
            self,
            FsKind::Ntfs
                | FsKind::Fat12
                | FsKind::Fat16
                | FsKind::Fat32
                | FsKind::ExFat
                | FsKind::Ext2
                | FsKind::Ext3
                | FsKind::Ext4
                | FsKind::Apfs
                | FsKind::HfsPlus
                | FsKind::Iso9660
        )
    }
}

#[derive(Clone, Debug)]
pub struct PartEntry {
    pub offset: u64,
    pub len: u64,
    pub type_desc: String,
    pub name: String,
}

fn looks_like_fat(b: &[u8]) -> bool {
    let bps = le16(b, 11);
    let spc = slice(b, 13, 1).first().copied().unwrap_or(0);
    let fats = slice(b, 16, 1).first().copied().unwrap_or(0);
    let jump = b.first().copied().unwrap_or(0);
    (jump == 0xEB || jump == 0xE9)
        && matches!(bps, 512 | 1024 | 2048 | 4096)
        && spc.is_power_of_two()
        && (1..=2).contains(&fats)
        && le16(b, 14) > 0
        && le16(b, 510) == 0xAA55
}

/// Identifie le contenu d'une partition par ses signatures.
pub fn detect_fs(src: &dyn ImageSource) -> FsKind {
    let b = read_vec(src, 0, 0x11000).unwrap_or_default();
    if b.len() < 512 {
        return FsKind::Unknown;
    }
    // BitLocker To Go se déguise en FAT : à tester avant toute autre signature.
    if crate::crypto::bitlocker_header(&b).is_some() {
        return FsKind::BitLocker;
    }
    if crate::crypto::is_core_storage(&b) {
        return FsKind::CoreStorage;
    }
    if slice(&b, 3, 8) == b"NTFS    " {
        return FsKind::Ntfs;
    }
    if slice(&b, 3, 8) == b"EXFAT   " {
        return FsKind::ExFat;
    }
    if b.starts_with(b"LUKS\xba\xbe") {
        return FsKind::Luks;
    }
    if b.starts_with(b"XFSB") {
        return FsKind::Xfs;
    }
    if slice(&b, 32, 4) == b"NXSB" {
        return FsKind::Apfs;
    }
    // ISO 9660 : rien d'imposé avant le secteur 16 (zone système, parfois un MBR
    // « isohybride ») ; à tester avant FAT.
    if crate::fs::iso9660::detect(&b) {
        return FsKind::Iso9660;
    }
    // UDF seul : séquence de reconnaissance « BEA01 », « NSR02 » ou « NSR03 » au secteur 16.
    if slice(&b, 0x8001, 5) == b"BEA01" && (0..4).any(|k| matches!(slice(&b, 0x8801 + k * 0x800, 5), b"NSR02" | b"NSR03")) {
        return FsKind::Udf;
    }
    if le16(&b, 1024 + 56) == 0xEF53 {
        let compat = le32(&b, 1024 + 92);
        let incompat = le32(&b, 1024 + 96);
        // extents, 64 bits ou flex_bg : caractéristiques propres à ext4
        return if incompat & (0x40 | 0x80 | 0x200) != 0 {
            FsKind::Ext4
        } else if compat & 0x4 != 0 {
            FsKind::Ext3
        } else {
            FsKind::Ext2
        };
    }
    if slice(&b, 0x10040, 8) == b"_BHRfS_M" {
        return FsKind::Btrfs;
    }
    // HFS+ ou HFSX, éventuellement enveloppé dans un volume HFS standard (« BD »).
    if matches!(slice(&b, 1024, 2), b"H+" | b"HX") || (slice(&b, 1024, 2) == b"BD" && slice(&b, 1024 + 124, 2) == b"H+") {
        return FsKind::HfsPlus;
    }
    if slice(&b, 512, 8) == b"LABELONE" || slice(&b, 0, 8) == b"LABELONE" {
        return FsKind::Lvm;
    }
    if matches!(slice(&b, 4086, 10), b"SWAPSPACE2" | b"SWAP-SPACE") {
        return FsKind::Swap;
    }
    if looks_like_fat(&b) {
        // Le type de FAT dépend du nombre de clusters ; une taille de FAT 16 bits
        // nulle n'existe qu'en FAT32 et l'emporte (petite FAT32 : même règle que
        // `fat::scan`, qui lit la table).
        if le16(&b, 22) == 0 && le32(&b, 36) != 0 {
            return FsKind::Fat32;
        }
        let bps = le16(&b, 11) as u64;
        let spc = b[13] as u64;
        let fat_size = le16(&b, 22) as u64;
        let total = if le16(&b, 19) != 0 { le16(&b, 19) as u64 } else { le32(&b, 32) as u64 };
        let root_secs = (le16(&b, 17) as u64 * 32).div_ceil(bps);
        let data = total.saturating_sub(le16(&b, 14) as u64 + b[16] as u64 * fat_size + root_secs);
        let clusters = data / spc.max(1);
        return if clusters < 4085 {
            FsKind::Fat12
        } else if clusters < 65525 {
            FsKind::Fat16
        } else {
            FsKind::Fat32
        };
    }
    FsKind::Unknown
}

/// Taille que le système de fichiers déclare pour son volume, en octets, lue
/// dans son secteur d'amorçage ou son superbloc. Sert à reconnaître un volume
/// tronqué (image incomplète, partition coupée). `None` : rien de fiable à lire.
pub fn declared_fs_len(kind: FsKind, src: &dyn ImageSource) -> Option<u64> {
    let b = read_vec(src, 0, 4096).ok()?;
    let len = match kind {
        FsKind::Ntfs => {
            // Le secteur d'amorçage de secours suit les secteurs comptés : il n'est pas exigé.
            le64(&b, 0x28).checked_mul(le16(&b, 0x0B) as u64)?
        }
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => {
            let total = if le16(&b, 19) != 0 { le16(&b, 19) as u64 } else { le32(&b, 32) as u64 };
            total.checked_mul(le16(&b, 11) as u64)?
        }
        FsKind::ExFat => {
            let shift = *b.get(108)? as u32;
            if !(9..=12).contains(&shift) {
                return None;
            }
            le64(&b, 72).checked_mul(1u64 << shift)?
        }
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => {
            let sb = slice(&b, 1024, 1024);
            let log = le32(sb, 24);
            if log > 6 {
                return None;
            }
            let hi = if le32(sb, 96) & 0x80 != 0 { (le32(sb, 336) as u64) << 32 } else { 0 };
            (le32(sb, 4) as u64 | hi).checked_mul(1024u64 << log)?
        }
        FsKind::HfsPlus if matches!(slice(&b, 1024, 2), b"H+" | b"HX") => (be32(&b, 1024 + 40) as u64).checked_mul(be32(&b, 1024 + 44) as u64)?,
        FsKind::Iso9660 => crate::fs::iso9660::declared_len(src)?,
        FsKind::Apfs => {
            let bs = le32(&b, 36) as u64;
            if !(4096..=65536).contains(&bs) {
                return None;
            }
            le64(&b, 40).checked_mul(bs)?
        }
        _ => return None,
    };
    (len > 0).then_some(len)
}

/// Étendue que le système de fichiers couvre par ses unités d'allocation, en
/// octets : au-delà, ni l'arborescence ni l'espace non alloué ne montrent rien.
/// Plus courte que `declared_fs_len` quand les secteurs comptés ne font pas un
/// nombre entier de clusters.
fn covered_fs_len(kind: FsKind, src: &dyn ImageSource) -> Option<u64> {
    let declared = declared_fs_len(kind, src)?;
    let b = read_vec(src, 0, 512).ok()?;
    let covered = match kind {
        FsKind::Ntfs => {
            let cluster = crate::fs::ntfs::cluster_size(&b, src.len())?;
            declared - declared % cluster
        }
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => {
            let bps = le16(&b, 11) as u64;
            let cluster = b[13] as u64 * bps;
            let fat_size = if le16(&b, 22) != 0 { le16(&b, 22) as u64 } else { le32(&b, 36) as u64 };
            let start = (le16(&b, 14) as u64 + b[16] as u64 * fat_size + (le16(&b, 17) as u64 * 32).div_ceil(bps.max(1))) * bps;
            let data = declared.checked_sub(start)?;
            declared - data.checked_rem(cluster)?
        }
        FsKind::ExFat => {
            let (heap, count) = (le32(&b, 88) as u64, le32(&b, 92) as u64);
            let sector = 1u64 << b[108];
            (heap * sector).checked_add(count.checked_mul(sector << b[109].min(25))?)?.min(declared)
        }
        _ => declared,
    };
    (covered > 0).then_some(covered)
}

/// Comme `detect_fs`, pour une partition : un volume NTFS dont le premier
/// secteur est détruit se reconnaît encore à la copie de secours de son secteur
/// d'amorçage, en fin de volume. (Pas pour une image entière : la copie de
/// secours de la dernière partition se trouve souvent en fin de disque.)
pub fn detect_fs_partition(src: &dyn ImageSource) -> FsKind {
    match detect_fs(src) {
        FsKind::Unknown if crate::fs::ntfs::backup_boot_present(src) => FsKind::Ntfs,
        kind => kind,
    }
}

fn mbr_type(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x05 | 0x0F | 0x85 => tr!("étendue", "extended"),
        0x15 | 0x1F | 0x91 | 0x9B | 0xC5 | 0xD5 => tr!("étendue cachée", "hidden extended"),
        0x11 => tr!("FAT12 cachée", "hidden FAT12"),
        0x14 | 0x16 | 0x1E => tr!("FAT16 cachée", "hidden FAT16"),
        0x17 => tr!("NTFS / exFAT cachée", "hidden NTFS / exFAT"),
        0x1B | 0x1C => tr!("FAT32 cachée", "hidden FAT32"),
        0x42 => tr!("disque dynamique Windows", "Windows dynamic disk"),
        0x07 => "NTFS / exFAT",
        0x0B | 0x0C => "FAT32",
        0x27 => tr!("récupération Windows", "Windows recovery"),
        0x82 => tr!("swap Linux", "Linux swap"),
        0x83 => "Linux",
        0x8E => tr!("LVM Linux", "Linux LVM"),
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xA9 => "NetBSD",
        0xBF => "Solaris",
        0xAF => "Apple HFS+ / APFS",
        0xEE => tr!("protection GPT", "GPT protective"),
        0xEF => tr!("système EFI", "EFI system"),
        0xFD => tr!("RAID Linux", "Linux RAID"),
        _ => "",
    }
}

fn guid_string(g: &[u8]) -> String {
    if g.len() < 16 {
        return String::new();
    }
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        le32(g, 0),
        le16(g, 4),
        le16(g, 6),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

fn ldm_metadata() -> &'static str {
    tr!("disque dynamique Windows, métadonnées", "Windows dynamic disk, metadata")
}

fn ldm_data() -> &'static str {
    tr!("disque dynamique Windows, données", "Windows dynamic disk, data")
}

/// Disque dynamique de Windows : sa table ne décrit qu'une zone, ses volumes
/// sont dans une base à part (`ldm`). La zone est remplacée par eux ; si la
/// base ne se lit pas, elle reste, et une note le dit.
fn dynamic_volumes(src: &dyn ImageSource, unit: u64, parts: &mut Vec<PartEntry>, notes: &mut Vec<String>) {
    let zone = |p: &PartEntry| p.type_desc.ends_with("(0x42)") || p.type_desc == ldm_data();
    if !parts.iter().any(zone) {
        return;
    }
    let metadata = parts.iter().find(|p| p.type_desc == ldm_metadata()).map(|p| (p.offset, p.len));
    match crate::ldm::partitions(src, unit, metadata) {
        Some(found) => {
            notes.push(trf!(
                "Disque dynamique Windows : {} partition(s) de volumes lue(s) dans la base de Windows (LDM). Un volume réparti sur plusieurs disques n'est pas reconstitué : seul son morceau posé sur ce disque est montré.", "Windows dynamic disk: {} volume partition(s) read from the Windows database (LDM). A volume spread over several disks is not reassembled: only its piece placed on this disk is shown.",
                found.len()
            ));
            parts.retain(|p| !zone(p));
            parts.extend(found);
        }
        None => notes.push(tr!("Disque dynamique Windows : la base qui décrit ses volumes (LDM) est absente ou illisible ; seule la zone qui les contient est montrée, et des volumes peuvent y manquer.", "Windows dynamic disk: the database that describes its volumes (LDM) is missing or unreadable; only the area that contains them is shown, and volumes may be missing from it.").to_string()),
    }
}

fn gpt_type(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => tr!("système EFI", "EFI system"),
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => tr!("données Microsoft", "Microsoft basic data"),
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => tr!("réservée Microsoft", "Microsoft reserved"),
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => tr!("récupération Windows", "Windows recovery"),
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => tr!("système de fichiers Linux", "Linux file system"),
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" => ldm_metadata(),
        "AF9B60A0-1431-4F62-BC68-3311714A69AD" => ldm_data(),
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => tr!("swap Linux", "Linux swap"),
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => tr!("LVM Linux", "Linux LVM"),
        "CA7D7CCB-63ED-4C53-861C-1742536059CC" => "LUKS",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => tr!("conteneur APFS", "APFS container"),
        "69646961-6700-11AA-AA11-00306543ECAC" => "Apple ISC (Apple Silicon)",
        "52637672-7900-11AA-AA11-00306543ECAC" => tr!("récupération Apple Silicon", "Apple Silicon recovery"),
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        "53746F72-6167-11AA-AA11-00306543ECAC" => "Apple CoreStorage",
        "426F6F74-0000-11AA-AA11-00306543ECAC" => tr!("amorçage Apple", "Apple boot"),
        "21686148-6449-6E6F-744E-656564454649" => tr!("amorçage BIOS", "BIOS boot"),
        _ => "",
    }
}

/// Identifiant qu'une table de partitions donne au disque : GUID d'une GPT,
/// sinon signature d'un MBR (celle que montre Windows). Vide : aucun.
pub fn disk_identifier(src: &dyn ImageSource) -> String {
    for sector in [512u64, 4096] {
        let h = read_vec(src, sector, 92).unwrap_or_default();
        if slice(&h, 0, 8) == b"EFI PART" {
            return guid_string(slice(&h, 56, 16));
        }
    }
    let b = read_vec(src, 0, 512).unwrap_or_default();
    match le32(&b, 440) {
        n if n != 0 && b.len() == 512 && le16(&b, 510) == 0xAA55 && detect_fs(src) == FsKind::Unknown => format!("{n:08X}"),
        _ => String::new(),
    }
}

fn parse_gpt(src: &dyn ImageSource, sector: u64) -> Option<Vec<PartEntry>> {
    gpt_at(src, sector, 1).map(|g| g.parts)
}

/// CRC32 (IEEE), celui des en-têtes et des tableaux d'entrées GPT.
fn crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

/// Un en-tête GPT et son tableau d'entrées, lus au secteur `lba`.
struct Gpt {
    parts: Vec<PartEntry>,
    /// Chaque entrée non vide : (premier LBA, dernier LBA, type, identifiant
    /// unique), pour comparer la table principale et sa copie de secours.
    keys: Vec<(u64, u64, String, String)>,
    /// CRC32 de l'en-tête, et du tableau des entrées, justes.
    header_ok: bool,
    table_ok: bool,
    /// Secteur de l'autre copie, d'après cet en-tête.
    alternate: u64,
    /// Premier octet utilisable par une partition (après le tableau des entrées).
    first_usable: u64,
    /// Premier octet du tableau des entrées.
    table_start: u64,
}

impl Gpt {
    fn valid(&self) -> bool {
        self.header_ok && self.table_ok
    }
}

fn gpt_at(src: &dyn ImageSource, sector: u64, lba: u64) -> Option<Gpt> {
    let h = read_vec(src, lba.checked_mul(sector)?, sector.clamp(92, 4096) as usize).ok()?;
    if h.len() < 92 || slice(&h, 0, 8) != b"EFI PART" {
        return None;
    }
    // CRC32 de l'en-tête : calculé sur sa taille annoncée, son propre champ à zéro.
    let size = (le32(&h, 12) as usize).clamp(92, h.len());
    let mut header = h[..size].to_vec();
    header[16..20].fill(0);
    let header_ok = crc32(&header) == le32(&h, 16);
    let entries_lba = le64(&h, 72);
    let announced = le32(&h, 80) as usize;
    let count = announced.min(1024);
    let esize = le32(&h, 84) as usize;
    if !(128..=4096).contains(&esize) {
        return None;
    }
    let table = read_vec(src, entries_lba.checked_mul(sector)?, count * esize).ok()?;
    let table_ok = announced == count && table.len() == count * esize && crc32(&table) == le32(&h, 88);
    let (mut parts, mut keys) = (Vec::new(), Vec::new());
    for e in table.chunks_exact(esize) {
        let type_guid = guid_string(&e[0..16]);
        if type_guid == "00000000-0000-0000-0000-000000000000" {
            continue;
        }
        let (first, last) = (le64(e, 32), le64(e, 40));
        if last < first {
            continue;
        }
        keys.push((first, last, type_guid.clone(), guid_string(&e[16..32])));
        let name = utf16le(&e[56..128.min(esize)]);
        let known = gpt_type(&type_guid);
        parts.push(PartEntry {
            offset: first.saturating_mul(sector),
            len: (last - first + 1).saturating_mul(sector),
            type_desc: if known.is_empty() { type_guid } else { known.to_string() },
            name: name.trim_end_matches('\0').to_string(),
        });
    }
    Some(Gpt { parts, keys, header_ok, table_ok, alternate: le64(&h, 32), first_usable: le64(&h, 40).saturating_mul(sector), table_start: entries_lba.saturating_mul(sector) })
}

/// Vrai si le MBR `b` est protecteur (une entrée de type 0xEE, posée devant
/// une GPT) ou ne décrit aucune partition.
fn protective_or_empty(b: &[u8]) -> bool {
    if b.len() < 512 || le16(b, 510) != 0xAA55 {
        return true;
    }
    let types: Vec<u8> = (0..4).map(|i| b[446 + i * 16 + 4]).collect();
    types.contains(&0xEE) || types.iter().all(|&t| t == 0)
}

/// Une partition, en peu de mots, pour une note.
fn describe(p: &PartEntry) -> String {
    let name = if p.name.is_empty() { String::new() } else { trf!(" « {} »", " “{}”", p.name) };
    trf!("{}{name}, à l'octet {}, {} octets", "{}{name}, at byte {}, {} bytes", p.type_desc, p.offset, p.len)
}

/// Table GPT d'un disque à secteurs de `sector` octets, contrôlée : CRC32 de
/// l'en-tête et du tableau des entrées, comparaison avec la copie de secours
/// (en fin de disque). Une table principale abîmée ou effacée est remplacée
/// par sa copie de secours valide ; une partition qui ne figure que dans la
/// copie de secours, hors des autres, est ajoutée (une partition retirée de
/// la seule table principale reste ainsi lisible). Rend les partitions, le
/// premier octet utilisable, et les notes. `None` : pas de GPT (le MBR `mbr`,
/// s'il est ordinaire, l'emporte sur une copie de secours restée seule).
fn read_gpt(src: &dyn ImageSource, sector: u64, mbr: &[u8]) -> Option<(Vec<PartEntry>, u64, Vec<String>)> {
    let last = (src.len() / sector).checked_sub(1)?;
    let primary = gpt_at(src, sector, 1);
    let backup_lba = primary.as_ref().map(|p| p.alternate).filter(|&a| a > 1 && a <= last).unwrap_or(last);
    let backup = gpt_at(src, sector, backup_lba).filter(Gpt::valid);
    let mut notes = Vec::new();
    match primary {
        Some(p) if p.valid() => {
            let mut parts = p.parts.clone();
            match &backup {
                None => notes.push(
                    tr!("Copie de secours de la GPT absente ou abîmée (CRC32 faux) en fin de disque : seule la table principale est lue. Image tronquée, ou table réécrite sans sa copie ?", "Backup copy of the GPT missing or damaged (wrong CRC32) at the end of the disk: only the primary table is read. Truncated image, or table rewritten without its copy?").to_string(),
                ),
                Some(b) if b.keys != p.keys => {
                    let only_backup: Vec<&PartEntry> = b.parts.iter().zip(&b.keys).filter(|(_, k)| !p.keys.contains(k)).map(|(e, _)| e).collect();
                    let only_primary: Vec<&PartEntry> = p.parts.iter().zip(&p.keys).filter(|(_, k)| !b.keys.contains(k)).map(|(e, _)| e).collect();
                    let mut note = String::from(tr!("La copie de secours de la GPT, en fin de disque, diffère de la table principale (table modifiée, ou partition effacée de la seule table principale ?).", "The backup copy of the GPT, at the end of the disk, differs from the primary table (table modified, or partition deleted from the primary table only?)."));
                    if !only_backup.is_empty() {
                        note.push_str(&trf!(" Seulement dans la copie de secours : {}.", " Only in the backup copy: {}.", only_backup.iter().map(|e| describe(e)).collect::<Vec<_>>().join(tr!(" ; ", "; "))));
                    }
                    if !only_primary.is_empty() {
                        note.push_str(&trf!(" Seulement dans la table principale : {}.", " Only in the primary table: {}.", only_primary.iter().map(|e| describe(e)).collect::<Vec<_>>().join(tr!(" ; ", "; "))));
                    }
                    // Hors de toute partition de la table principale : ajoutée, pour être lue.
                    for e in only_backup {
                        if !p.parts.iter().any(|q| e.offset < q.offset.saturating_add(q.len) && q.offset < e.offset.saturating_add(e.len)) {
                            parts.push(PartEntry { type_desc: trf!("{} — seulement dans la copie de secours de la GPT", "{} — only in the backup copy of the GPT", e.type_desc), ..e.clone() });
                        }
                    }
                    notes.push(note);
                }
                Some(_) => {}
            }
            Some((parts, p.first_usable, notes))
        }
        Some(p) => {
            let what = match (p.header_ok, p.table_ok) {
                (false, false) => tr!("en-tête et tableau des entrées", "header and entry array"),
                (false, true) => tr!("en-tête", "header"),
                _ => tr!("tableau des entrées", "entry array"),
            };
            match backup {
                Some(b) => {
                    notes.push(trf!("Table GPT principale abîmée ({what} : CRC32 faux) : les partitions sont lues dans sa copie de secours, en fin de disque.", "Primary GPT table damaged ({what}: wrong CRC32): partitions are read from its backup copy, at the end of the disk."));
                    Some((b.parts, b.first_usable, notes))
                }
                None => {
                    notes.push(trf!(
                        "Table GPT principale abîmée ({what} : CRC32 faux), sans copie de secours valide : les partitions sont lues telles qu'elle les décrit, à vérifier.", "Primary GPT table damaged ({what}: wrong CRC32), without a valid backup copy: partitions are read as it describes them, to be checked."
                    ));
                    Some((p.parts, p.first_usable, notes))
                }
            }
        }
        None => {
            let b = backup?;
            if !protective_or_empty(mbr) {
                return None;
            }
            notes.push(tr!("En-tête principal de la GPT absent ou effacé : les partitions sont lues dans sa copie de secours, en fin de disque.", "Primary GPT header missing or erased: partitions are read from its backup copy, at the end of the disk.").to_string());
            Some((b.parts, b.first_usable, notes))
        }
    }
}

/// Copie de secours d'une GPT restée en fin de disque derrière un MBR
/// ordinaire : reste d'une ancienne table, à signaler.
fn gpt_remnant(src: &dyn ImageSource, sector: u64) -> Option<String> {
    let last = (src.len() / sector).checked_sub(1)?;
    let b = gpt_at(src, sector, last).filter(Gpt::valid)?;
    let list = if b.parts.is_empty() { tr!("aucune partition", "no partition").to_string() } else { b.parts.iter().map(describe).collect::<Vec<_>>().join(tr!(" ; ", "; ")) };
    Some(trf!(
        "Copie de secours d'une table GPT en fin de disque, alors que la table lue est un MBR : reste d'une ancienne table ? Elle décrit : {list}. Ces zones restent lisibles comme espace non partitionné.", "Backup copy of a GPT table at the end of the disk, while the table read is an MBR: remains of an old table? It describes: {list}. These areas remain readable as unpartitioned space."
    ))
}

fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[])).trim().to_string()
}

fn apm_type(t: &str) -> String {
    let known = match t {
        "Apple_HFS" => "Apple HFS / HFS+",
        "Apple_HFSX" => "Apple HFSX",
        "Apple_APFS" => tr!("conteneur APFS", "APFS container"),
        "Apple_CoreStorage" => "Apple CoreStorage",
        "Apple_Boot" | "Apple_Bootstrap" => tr!("amorçage Apple", "Apple boot"),
        "Apple_Driver" | "Apple_Driver43" | "Apple_Driver_ATA" | "Apple_Driver_ATAPI" | "Apple_Driver_IOKit" => tr!("pilote Apple", "Apple driver"),
        "Apple_Patches" => tr!("correctifs Apple", "Apple patches"),
        "Apple_UNIX_SVR2" => "Unix (A/UX)",
        "Apple_PRODOS" => "ProDOS",
        "DOS_FAT_32" | "DOS_FAT_16" | "DOS_FAT_12" => "FAT",
        "Linux" => "Linux",
        "ISO9660_data" => "ISO 9660",
        _ => "",
    };
    if known.is_empty() {
        t.to_string()
    } else {
        format!("{known} ({t})")
    }
}

/// Table de partitions Apple : « ER » au bloc 0, puis une entrée « PM » par
/// bloc. Le bloc fait 512 octets sur un disque, 2048 sur un CD hybride.
fn parse_apm(src: &dyn ImageSource) -> Option<Vec<PartEntry>> {
    let b0 = read_vec(src, 0, 8).ok()?;
    if slice(&b0, 0, 2) != b"ER" {
        return None;
    }
    let declared = be16(&b0, 2) as u64;
    let unit = [512u64, declared, 2048, 4096].into_iter().find(|&u| u.is_power_of_two() && u >= 512 && read_vec(src, u, 2).is_ok_and(|p| p == b"PM"))?;
    let first = read_vec(src, unit, 16).ok()?;
    let count = (be32(&first, 4) as u64).clamp(1, 256);
    let mut parts = Vec::new();
    for i in 1..=count {
        let e = read_vec(src, i * unit, 512).ok()?;
        if slice(&e, 0, 2) != b"PM" {
            break;
        }
        let (start, blocks) = (be32(&e, 8) as u64, be32(&e, 12) as u64);
        let (name, kind) = (cstr(slice(&e, 16, 32)), cstr(slice(&e, 48, 32)));
        // La table elle-même et l'espace libre déclaré ne sont pas des volumes.
        if blocks == 0 || matches!(kind.as_str(), "Apple_partition_map" | "Apple_Free" | "Apple_Void") {
            continue;
        }
        parts.push(PartEntry { offset: start.saturating_mul(unit), len: blocks.saturating_mul(unit), type_desc: apm_type(&kind), name });
    }
    Some(parts)
}

/// Table MBR lue, ses partitions logiques comprises.
struct Mbr {
    parts: Vec<PartEntry>,
    /// Toutes ses entrées sont cohérentes : c'est une table de partitions, même
    /// si rien n'est reconnu dans ses partitions.
    sound: bool,
    notes: Vec<String>,
}

/// Types d'une partition étendue, telle que la suivent Windows, Linux et macOS.
fn is_extended(t: u8) -> bool {
    matches!(t, 0x05 | 0x0F | 0x85)
}

/// Types qu'un gestionnaire d'amorçage donne à une partition étendue pour la
/// cacher : aucun système ne la suit alors, mais ses partitions sont là.
fn is_hidden_extended(t: u8) -> bool {
    matches!(t, 0x15 | 0x1F | 0x91 | 0x9B | 0xC5 | 0xD5)
}

/// Partitions logiques d'une partition étendue : une chaîne d'EBR, chacun
/// décrivant d'ordinaire une partition et l'adresse de l'EBR suivant. Les quatre
/// entrées de chaque EBR sont lues, dans n'importe quel ordre, comme le fait le
/// noyau Linux : certains outils n'écrivent pas la partition en premier.
fn logical_parts(src: &dyn ImageSource, start: u64, len: u64, unit: u64, notes: &mut Vec<String>) -> Vec<PartEntry> {
    /// Autant que Linux en suit ; bien au-delà de ce qu'écrivent les outils.
    const EBR_MAX: usize = 256;
    let mut parts = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut ebr = start;
    loop {
        if !seen.insert(ebr) || seen.len() > EBR_MAX {
            notes.push(trf!("Partition étendue : la chaîne de ses partitions logiques revient sur elle-même à l'octet {ebr} ; les {} déjà lues sont gardées.", "Extended partition: the chain of its logical partitions loops back on itself at byte {ebr}; the {} already read are kept.", parts.len()));
            break;
        }
        let s = read_vec(src, ebr, 512).unwrap_or_default();
        if s.len() < 512 || le16(&s, 510) != 0xAA55 {
            notes.push(trf!(
                "Partition étendue : chaîne des partitions logiques interrompue à l'octet {ebr} (pas de table à cet endroit : image tronquée, ou secteur effacé). {} partition(s) logique(s) lue(s) avant ; celles qui suivaient peuvent manquer.", "Extended partition: chain of logical partitions interrupted at byte {ebr} (no table at this place: truncated image, or erased sector). {} logical partition(s) read before; those that followed may be missing.",
                parts.len()
            ));
            break;
        }
        let mut next = None;
        for i in 0..4 {
            let e = &s[446 + i * 16..462 + i * 16];
            let (t, rel, l) = (e[4], le32(e, 8) as u64 * unit, le32(e, 12) as u64 * unit);
            if t == 0 || l == 0 {
                continue;
            }
            if is_extended(t) {
                next = next.or((rel != 0).then_some(rel));
                continue;
            }
            let offset = ebr + rel;
            // Troisième et quatrième entrées : inutilisées, elles portent parfois des restes.
            if i >= 2 && (offset < start || offset + l > start + len) {
                continue;
            }
            parts.push(PartEntry { offset, len: l, type_desc: trf!("{} (0x{t:02X}, logique)", "{} (0x{t:02X}, logical)", mbr_type(t)).trim_start().to_string(), name: String::new() });
        }
        match next {
            Some(rel) => ebr = start + rel,
            None => break,
        }
    }
    parts
}

/// Table MBR et partitions logiques, adresses comptées en secteurs de `unit`
/// octets (512 d'ordinaire ; 4 096 sur un disque 4Kn ou derrière un boîtier USB
/// qui présente des secteurs de 4 Kio).
///
/// Une entrée incohérente (octet d'état inconnu, partition qui commence hors du
/// disque) ne fait pas perdre les autres : la table est alors lue si l'une de
/// ses partitions porte un système de fichiers reconnu, ce que ne peut pas
/// donner un secteur d'amorçage pris pour une table, et l'entrée est signalée.
///
/// `from_zero` : une partition qui commence au secteur 0 est celle qu'écrivent
/// les images ISO amorçables (« isohybrides ») pour se couvrir elles-mêmes ;
/// elle est ignorée. Ailleurs, elle est tenue pour incohérente.
fn parse_mbr(src: &dyn ImageSource, b: &[u8], unit: u64, from_zero: bool) -> Option<Mbr> {
    if b.len() < 512 || le16(b, 510) != 0xAA55 {
        return None;
    }
    let total = src.len();
    let (mut parts, mut notes) = (Vec::new(), Vec::new());
    let (mut plausible, mut sound) = (false, true);
    for i in 0..4 {
        let e = &b[446 + i * 16..462 + i * 16];
        let (status, ptype) = (e[0], e[4]);
        let start = le32(e, 8) as u64 * unit;
        let len = le32(e, 12) as u64 * unit;
        if ptype == 0 || len == 0 || (start == 0 && from_zero) {
            continue;
        }
        let entry = |note: &str| PartEntry { offset: start, len, type_desc: format!("{} (0x{ptype:02X}){note}", mbr_type(ptype)).trim_start().to_string(), name: String::new() };
        let known_status = matches!(status, 0 | 0x80);
        if !known_status || start == 0 || start >= total {
            sound = false;
            let what = entry("");
            if !known_status && start >= total {
                notes.push(trf!("Table MBR : l'entrée {} est incohérente (octet d'état 0x{status:02X}, {}) ; elle est ignorée.", "MBR table: entry {} is inconsistent (status byte 0x{status:02X}, {}); it is ignored.", i + 1, describe(&what)));
            } else if start == 0 {
                notes.push(trf!("Table MBR : l'entrée {} commence au secteur 0, celui de la table elle-même ; elle est ignorée.", "MBR table: entry {} starts at sector 0, that of the table itself; it is ignored.", i + 1));
            } else if start >= total {
                // Après la fin de ce qui est lu (image tronquée) : citée, et signalée à l'ouverture.
                parts.push(what);
            } else if leads_somewhere(src, std::slice::from_ref(&what)) {
                notes.push(trf!("Table MBR : l'entrée {} a un octet d'état inconnu (0x{status:02X}) ; sa partition porte un système de fichiers reconnu, elle est lue.", "MBR table: entry {} has an unknown status byte (0x{status:02X}); its partition carries a recognized file system, it is read.", i + 1));
                parts.push(what);
            } else {
                notes.push(trf!("Table MBR : l'entrée {} est incohérente (octet d'état 0x{status:02X}, {}) ; elle est ignorée.", "MBR table: entry {} is inconsistent (status byte 0x{status:02X}, {}); it is ignored.", i + 1, describe(&what)));
            }
            continue;
        }
        plausible = true;
        if is_extended(ptype) {
            parts.extend(logical_parts(src, start, len, unit, &mut notes));
        } else if is_hidden_extended(ptype) {
            // Suivie seulement si elle mène à des partitions ; sinon, une partition comme une autre.
            let inside = logical_parts(src, start, len, unit, &mut Vec::new());
            if leads_somewhere(src, &inside) {
                notes.push(trf!("Table MBR : l'entrée {} est une partition étendue cachée (type 0x{ptype:02X}), qu'aucun système ne suit ; ses {} partition(s) logique(s) sont lues.", "MBR table: entry {} is a hidden extended partition (type 0x{ptype:02X}), which no system follows; its {} logical partition(s) are read.", i + 1, inside.len()));
                parts.extend(inside);
            } else {
                parts.push(entry(""));
            }
        } else {
            parts.push(entry(""));
        }
    }
    let readable = sound || leads_somewhere(src, &parts);
    (readable && (plausible || !parts.is_empty())).then_some(Mbr { parts, sound, notes })
}

/// Vrai si l'une des entrées du MBR annonce une GPT (type 0xEE).
fn announces_gpt(b: &[u8]) -> bool {
    b.len() >= 512 && le16(b, 510) == 0xAA55 && (0..4).any(|i| b[446 + i * 16 + 4] == 0xEE)
}

/// Table MBR, dans la taille de secteur où ses adresses mènent à quelque chose :
/// celle qui est connue (`known`, sinon 512) d'abord. Un disque partitionné dans
/// un boîtier USB qui présente des secteurs de 4 Kio, puis branché directement
/// (ou l'inverse), a une table comptée dans l'autre unité : le système du poste
/// n'y trouve alors aucune partition.
fn read_mbr(src: &dyn ImageSource, b: &[u8], known: Option<u64>) -> Option<(Mbr, u64)> {
    let first = known.unwrap_or(512);
    let table = parse_mbr(src, b, first, false).filter(|t| !t.parts.is_empty());
    // Un MBR protecteur ne décrit rien : c'est la GPT qui compte.
    if announces_gpt(b) || table.as_ref().is_some_and(|t| leads_somewhere(src, &t.parts)) {
        return table.map(|t| (t, first));
    }
    for other in [512u64, 4096].into_iter().filter(|&u| u != first) {
        if let Some(mut t) = parse_mbr(src, b, other, false).filter(|t| t.sound) {
            let n = recognized(src, &t.parts);
            if n > 0 {
                t.notes.push(trf!(
                    "Table MBR : aucune partition n'est reconnue en comptant ses adresses en secteurs de {first} octets ; en secteurs de {other} octets, {n} sur {} le sont. \
                     Elles sont lues ainsi : disque à secteurs de 4 Kio (4Kn), ou partitionné ou acquis derrière un boîtier USB qui présente une autre taille de secteur que le disque.", "MBR table: no partition is recognized when counting its addresses in {first}-byte sectors; in {other}-byte sectors, {n} out of {} are. They are read that way: disk with 4 KiB sectors (4Kn), or partitioned or acquired behind a USB enclosure that presents a different sector size from the disk's.",
                    t.parts.len()
                ));
                return Some((t, other));
            }
        }
    }
    table.map(|t| (t, first))
}

/// Ajoute à `parts` les partitions de `others` qui ne chevauchent aucune des
/// siennes, avec la mention `tag`. Rend la description de chacune.
fn add_missing(parts: &mut Vec<PartEntry>, others: &[PartEntry], tag: &str) -> Vec<String> {
    let mut added = Vec::new();
    for o in others {
        if !parts.iter().any(|p| o.offset < p.offset.saturating_add(p.len) && p.offset < o.offset.saturating_add(o.len)) {
            added.push(describe(o));
            parts.push(PartEntry { type_desc: format!("{} — {tag}", o.type_desc), ..o.clone() });
        }
    }
    added
}

/// Détecte le schéma de partition. Sans table reconnue, l'image entière est
/// traitée comme un seul volume (clé USB sans partition, image de partition).
/// Table de partitions lue : son schéma, ses partitions (et les zones non
/// partitionnées à couvrir), la taille de secteur que supposent ses adresses,
/// et ce qu'il faut signaler.
#[derive(Clone, Debug)]
pub struct Partitions {
    pub scheme: Scheme,
    pub parts: Vec<PartEntry>,
    /// Taille de secteur des adresses de la table (512 ou 4 096).
    pub unit: u64,
    pub notes: Vec<String>,
}

/// Comme `read_partitions`, sans taille de secteur connue.
pub fn detect_partitions(src: &dyn ImageSource) -> (Scheme, Vec<PartEntry>) {
    let p = read_partitions(src, None);
    (p.scheme, p.parts)
}

/// Fenêtre sur une source empruntée : une partition candidate, le temps d'y
/// chercher un système de fichiers.
struct Window<'a> {
    src: &'a dyn ImageSource,
    offset: u64,
    len: u64,
}

impl ImageSource for Window<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        self.src.read_at(self.offset + offset, &mut buf[..want])
    }
}

/// Partitions qui portent un système de fichiers reconnu.
fn recognized(src: &dyn ImageSource, parts: &[PartEntry]) -> usize {
    parts
        .iter()
        .filter(|p| {
            let len = p.len.min(src.len().saturating_sub(p.offset));
            len > 0 && detect_fs_partition(&Window { src, offset: p.offset, len }) != FsKind::Unknown
        })
        .count()
}

/// Vrai si l'une des partitions porte un système de fichiers reconnu.
fn leads_somewhere(src: &dyn ImageSource, parts: &[PartEntry]) -> bool {
    parts.iter().any(|p| recognized(src, std::slice::from_ref(p)) > 0)
}

/// Entrée du MBR qui ne fait qu'annoncer une GPT.
fn is_protective(p: &PartEntry) -> bool {
    p.type_desc.ends_with("(0xEE)")
}

/// Lit la table de partitions. `sector` : taille de secteur logique que le
/// format ou le support a dite (E01, VHDX, périphérique lu en direct). Une
/// table MBR compte ses adresses dans cette unité : sur un disque 4Kn, ou
/// derrière un boîtier USB qui présente des secteurs de 4 Kio, c'est 4 096.
/// Sans taille connue, 512 ; et si aucune partition n'est reconnue ainsi alors
/// qu'il y en a dans l'autre unité, c'est l'autre, et c'est signalé.
pub fn read_partitions(src: &dyn ImageSource, sector: Option<u64>) -> Partitions {
    let known = sector.filter(|s| matches!(s, 512 | 1024 | 2048 | 4096));
    let whole = || vec![PartEntry { offset: 0, len: src.len(), type_desc: tr!("image entière", "whole image").into(), name: String::new() }];
    let done = |scheme, parts, unit| Partitions { scheme, parts, unit, notes: Vec::new() };
    let b = read_vec(src, 0, 512).unwrap_or_default();
    if b.len() < 512 {
        return done(Scheme::None, whole(), known.unwrap_or(512));
    }
    // ISO 9660 avec une table de partitions (image hybride : APM d'un disque
    // Mac, MBR ou GPT d'une clé « isohybride ») : la table et ses partitions,
    // plus le volume ISO 9660 lui-même s'il n'est pas déjà l'une d'elles.
    let fs = detect_fs(src);
    if fs == FsKind::Iso9660 {
        let mbr = parse_mbr(src, &b, 512, true).map(|mut t| {
            t.parts.retain(|p| !is_protective(p));
            t
        });
        let table = parse_gpt(src, 512)
            .filter(|p| !p.is_empty())
            .map(|p| (Scheme::Gpt, p))
            .or_else(|| parse_apm(src).filter(|p| !p.is_empty()).map(|p| (Scheme::Apm, p)))
            .or_else(|| mbr.as_ref().filter(|t| !t.parts.is_empty()).map(|t| (Scheme::Mbr, t.parts.clone())));
        let Some((scheme, mut parts)) = table else { return done(Scheme::None, whole(), 512) };
        let mut notes = Vec::new();
        if let Some(t) = mbr {
            // Une clé amorçable reçoit souvent une partition de données (« persistance ») dans le seul MBR.
            if scheme != Scheme::Mbr {
                let added = add_missing(&mut parts, &t.parts, tr!("seulement dans le MBR", "only in the MBR"));
                if !added.is_empty() {
                    notes.push(trf!("Image ISO amorçable : partition(s) que seul le MBR décrit : {}.", "Bootable ISO image: partition(s) that only the MBR describes: {}.", added.join(tr!(" ; ", "; "))));
                }
            }
            notes.extend(t.notes);
        }
        if !parts.iter().any(|p| p.offset == 0) {
            parts.push(PartEntry { offset: 0, len: src.len(), type_desc: tr!("volume ISO 9660 (image entière)", "ISO 9660 volume (whole image)").into(), name: String::new() });
        }
        parts.sort_by_key(|p| p.offset);
        return Partitions { scheme, parts, unit: 512, notes };
    }
    let table = read_table(src, &b, known);
    if fs != FsKind::Unknown {
        // Un secteur d'amorçage de volume porte aussi la signature 55AA : d'ordinaire,
        // ce volume occupe tout le support (clé ou carte sans table de partitions).
        // Mais un support formaté ainsi, puis partitionné, garde souvent l'ancien
        // secteur d'amorçage ou l'ancien superbloc, que l'outil n'efface pas (et
        // l'inverse arrive aussi). Quand la table mène à de vraies partitions, tout
        // est montré : elles d'abord, puis le système de fichiers du support entier.
        let Some((mut found, true)) = table else { return done(Scheme::None, whole(), known.unwrap_or(512)) };
        found.notes.push(trf!(
            "Le support porte à la fois une table de partitions {}, qui mène à des partitions reconnues, et la signature d'un système de fichiers {} sur le support entier : l'un des deux est le reste d'un formatage antérieur. Les partitions sont lues, et le support entier est ajouté après elles.", "The medium bears both a {} partition table, which leads to recognized partitions, and the signature of a {} file system on the whole medium: one of the two is left over from an earlier formatting. The partitions are read, and the whole medium is added after them.",
            found.scheme.label(),
            fs.label()
        ));
        found.parts.push(PartEntry { offset: 0, len: src.len(), type_desc: trf!("support entier ({}, reste d'un autre formatage ?)", "whole medium ({}, left over from another formatting?)", fs.label()), name: String::new() });
        return found;
    }
    table.map_or_else(|| done(Scheme::None, whole(), known.unwrap_or(512)), |t| t.0)
}

/// Table de partitions GPT, Apple ou MBR. Le second élément est vrai quand elle
/// est établie, même si le début du support porte aussi un système de fichiers :
/// GPT principale aux CRC32 justes, annoncée par le MBR ; ou MBR dont une
/// partition porte un système de fichiers reconnu. Une GPT dont il ne reste que
/// la copie de secours ne l'est pas : reformater un support entier la laisse.
fn read_table(src: &dyn ImageSource, b: &[u8], known: Option<u64>) -> Option<(Partitions, bool)> {
    let mbr = read_mbr(src, b, known);
    // GPT : l'en-tête est au secteur 1, dans la taille de secteur annoncée d'abord.
    let first = known.unwrap_or(512);
    let order = std::iter::once(first).chain([512u64, 4096].into_iter().filter(|&u| u != first));
    for unit in order {
        let Some((mut parts, first_usable, mut notes)) = read_gpt(src, unit, b) else { continue };
        let real: Vec<PartEntry> = mbr.as_ref().map(|(t, _)| t.parts.iter().filter(|p| !is_protective(p)).cloned().collect()).unwrap_or_default();
        // MBR ordinaire, qui n'annonce pas de GPT, et dont les partitions sont
        // bien là : le support a été repartitionné par un outil qui n'a pas effacé
        // l'ancienne GPT. Windows et Linux lisent alors le MBR ; OExplore aussi.
        let repeated = real.iter().all(|r| parts.iter().any(|p| p.offset == r.offset));
        if !announces_gpt(b) && !repeated && leads_somewhere(src, &real) {
            let (t, mbr_unit) = mbr?;
            let mut mparts = t.parts;
            let added = add_missing(&mut mparts, &parts, tr!("seulement dans l'ancienne table GPT", "only in the old GPT table"));
            let mut note = tr!("Le MBR n'annonce pas de GPT et ses partitions sont reconnues, mais une table GPT est aussi présente : reste d'un partitionnement antérieur. Le MBR est lu, comme le font Windows et Linux.", "The MBR does not announce a GPT and its partitions are recognized, but a GPT table is also present: left over from an earlier partitioning. The MBR is read, as Windows and Linux do.").to_string();
            if !added.is_empty() {
                note.push_str(&trf!(" Partition(s) de l'ancienne table hors de celles du MBR, ajoutée(s) : {}.", " Partition(s) of the old table outside those of the MBR, added: {}.", added.join(tr!(" ; ", "; "))));
            }
            let mut all = t.notes;
            all.push(note);
            return Some((Partitions { scheme: Scheme::Mbr, parts: with_gaps(src, mparts, Some(mbr_unit), mbr_unit), unit: mbr_unit, notes: all }, true));
        }
        // MBR hybride (Boot Camp, cartes amorçables) : ses entrées répètent d'ordinaire
        // celles de la GPT ; une partition qu'il est seul à décrire est ajoutée.
        let extra: Vec<PartEntry> = real.into_iter().filter(|p| leads_somewhere(src, std::slice::from_ref(p))).collect();
        let added = add_missing(&mut parts, &extra, tr!("seulement dans le MBR", "only in the MBR"));
        if !added.is_empty() {
            notes.push(trf!("MBR hybride : partition(s) absente(s) de la GPT, ajoutée(s) : {}.", "Hybrid MBR: partition(s) absent from the GPT, added: {}.", added.join(tr!(" ; ", "; "))));
        }
        dynamic_volumes(src, unit, &mut parts, &mut notes);
        let sure = announces_gpt(b) && !parts.is_empty() && gpt_at(src, unit, 1).is_some_and(|g| g.valid());
        // Zone avant la première partition : après le tableau des entrées (premier LBA utilisable).
        return Some((Partitions { scheme: Scheme::Gpt, parts: with_gaps(src, parts, Some(first_usable), unit), unit, notes }, sure));
    }
    if let Some(parts) = parse_apm(src).filter(|p| !p.is_empty()) {
        return Some((Partitions { scheme: Scheme::Apm, parts: with_gaps(src, parts, None, 512), unit: 512, notes: Vec::new() }, true));
    }
    let (Mbr { mut parts, mut notes, .. }, unit) = mbr?;
    dynamic_volumes(src, unit, &mut parts, &mut notes);
    let sure = leads_somewhere(src, &parts);
    if announces_gpt(b) && !sure {
        notes.push(tr!("Le MBR annonce une table GPT, mais ni la table principale ni sa copie de secours en fin de disque ne sont lisibles : les partitions du disque ne sont pas connues. Image tronquée, ou tables effacées ? La zone entière reste consultable en hexadécimal et par le carving.", "The MBR announces a GPT table, but neither the primary table nor its backup copy at the end of the disk is readable: the disk's partitions are not known. Truncated image, or erased tables? The whole area remains viewable in hexadecimal and by carving.").to_string());
    }
    notes.extend(gpt_remnant(src, unit));
    Some((Partitions { scheme: Scheme::Mbr, parts: with_gaps(src, parts, Some(unit), unit), unit, notes }, sure))
}

/// Complète `disk` d'après la table de partitions : taille de secteur que
/// supposent ses adresses (512 octets pour un MBR, celle où se trouve
/// l'en-tête d'une GPT), et géométrie qu'inscrivent les adresses CHS d'un MBR.
/// Ce que le format a déjà donné (E01, VHD…) n'est pas remplacé.
pub fn table_geometry(src: &dyn ImageSource, scheme: Scheme, unit: u64, disk: &mut crate::geometry::Disk) {
    match scheme {
        Scheme::Mbr => {
            disk.set_sector(unit, &trf!("adresses de la table MBR, en secteurs de {unit} octets", "MBR table addresses, in sectors of {unit} bytes"));
            let unit = disk.sector.as_ref().map_or(512, |s| s.0 as u64);
            if let Ok(b) = read_vec(src, 0, 512) {
                disk.set_chs(crate::geometry::chs_from_mbr(&b, src.len() / unit), tr!("adresses CHS des partitions de la table MBR", "CHS addresses of the MBR table partitions"));
            }
        }
        Scheme::Gpt => {
            if let Some(n) = [512u64, 4096].into_iter().find(|&n| read_vec(src, n, 8).is_ok_and(|h| h == b"EFI PART")) {
                disk.set_sector(n, tr!("position de l'en-tête GPT", "GPT header position"));
            }
        }
        _ => {}
    }
}

fn gap_label() -> &'static str {
    tr!("espace non partitionné", "unpartitioned space")
}

fn lead_label() -> &'static str {
    tr!("espace avant la première partition", "space before the first partition")
}

fn after_label() -> &'static str {
    tr!("espace après le système de fichiers", "space after the file system")
}

/// Vrai si ce type de volume est une zone qu'OExplore montre, et non une
/// partition que décrit la table.
pub fn is_space(type_desc: &str) -> bool {
    type_desc == gap_label() || type_desc == lead_label() || type_desc.starts_with(after_label())
}

/// Une partition que décrit la table d'un disque, pour une liste.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Son numéro dans l'arborescence d'OExplore, quand le disque est ouvert.
    pub number: usize,
    pub offset: u64,
    pub len: u64,
    /// Système de fichiers reconnu, sinon le type que déclare la table.
    pub content: String,
}

/// Ce que porte un support, en quelques mots (« GPT », « FAT32, sans table de
/// partitions »), et les partitions de sa table, sans les zones libres. Ne lit
/// que la table et le début de chaque partition.
pub fn list_partitions(src: &dyn ImageSource, sector: Option<u64>) -> (String, Vec<Listed>) {
    let table = read_partitions(src, sector);
    if table.scheme == Scheme::None {
        let what = match detect_fs(src) {
            FsKind::Unknown => table.scheme.label().to_string(),
            fs => trf!("{}, sans table de partitions", "{}, without a partition table", fs.label()),
        };
        return (what, Vec::new());
    }
    let parts = table
        .parts
        .iter()
        .enumerate()
        .filter(|(_, p)| !is_space(&p.type_desc) && !is_protective(p) && !(p.offset == 0 && p.len == src.len()))
        .map(|(i, p)| {
            let len = p.len.min(src.len().saturating_sub(p.offset));
            let fs = if len == 0 { FsKind::Unknown } else { detect_fs_partition(&Window { src, offset: p.offset, len }) };
            let mut content = if fs == FsKind::Unknown { p.type_desc.clone() } else { fs.label().to_string() };
            if !p.name.is_empty() {
                content.push_str(&trf!(" « {} »", " “{}”", p.name));
            }
            Listed { number: i + 1, offset: p.offset, len: p.len, content }
        })
        .collect();
    (table.scheme.label().to_string(), parts)
}

/// À partir de cette taille, une zone hors des partitions ou après un système de
/// fichiers est montrée sans être lue ; plus petite, seulement si elle porte
/// autre chose que des zéros.
const ALWAYS_SHOWN: u64 = 1 << 20;

/// Secteurs que la table de partitions occupe elle-même dans les zones libres :
/// copie de secours d'une GPT (tableau et en-tête). Une petite zone qui ne porte
/// que cela ne cache rien.
fn own_sectors(src: &dyn ImageSource, unit: u64) -> Option<(u64, u64)> {
    let last = (src.len() / unit).checked_sub(1)?;
    let at = gpt_at(src, unit, 1).map(|p| p.alternate).filter(|&a| a > 1 && a <= last).unwrap_or(last);
    let g = gpt_at(src, unit, at).filter(Gpt::valid)?;
    Some((g.table_start, at.saturating_mul(unit).saturating_add(unit)))
}

/// Vrai si la zone `from..to` (moins de `ALWAYS_SHOWN`) porte autre chose que
/// des zéros et que les secteurs de la table elle-même : ceux de `own`, et les
/// tables d'une partition étendue (EBR : 446 octets nuls, puis quatre entrées et
/// la signature), qui précèdent chaque partition logique. Une zone illisible est
/// montrée : rien ne permet de la dire vide.
fn holds_data(src: &dyn ImageSource, from: u64, to: u64, own: Option<(u64, u64)>) -> bool {
    let Ok(b) = read_vec(src, from, (to - from) as usize) else { return true };
    b.chunks(512).enumerate().any(|(i, s)| {
        let at = from + i as u64 * 512;
        let table = own.is_some_and(|(a, z)| at >= a && at < z) || (s.len() == 512 && s[510..] == [0x55, 0xAA] && s[..446].iter().all(|&x| x == 0));
        !table && s.iter().any(|&x| x != 0)
    })
}

/// Ajoute les zones non partitionnées : on peut y cacher des données, et elles
/// seront à couvrir par le carving. Celles d'au moins 1 Mio sont toujours
/// montrées ; les plus petites, dès qu'elles contiennent autre chose que des
/// zéros.
///
/// `lead` : début de la zone qui précède la première partition, une fois la
/// table elle-même passée (secteur 1 d'un MBR, premier LBA utilisable d'une
/// GPT). Cette zone (entre le MBR et la première partition, d'ordinaire
/// 1 Mio moins un secteur) est une cachette classique : chargeurs, données
/// dissimulées. Elle et les petites zones sont rangées après les autres
/// volumes : les rangs des volumes déjà connus (affaires enregistrées) ne
/// changent pas. `unit` : taille de secteur dans laquelle la table compte.
fn with_gaps(src: &dyn ImageSource, mut parts: Vec<PartEntry>, lead: Option<u64>, unit: u64) -> Vec<PartEntry> {
    let total = src.len();
    parts.sort_by_key(|p| p.offset);
    let own = own_sectors(src, unit);
    let leading = match (lead, parts.first()) {
        (Some(start), Some(first)) if first.offset > start && start < total => {
            let end = first.offset.min(total);
            let shown = end - start >= ALWAYS_SHOWN || holds_data(src, start, end, None);
            shown.then(|| PartEntry { offset: start, len: end - start, type_desc: lead_label().into(), name: String::new() })
        }
        _ => None,
    };
    let (mut out, mut small) = (Vec::new(), Vec::new());
    let mut pos = 0u64;
    let mut gap = |out: &mut Vec<PartEntry>, from: u64, to: u64| {
        let g = PartEntry { offset: from, len: to - from, type_desc: gap_label().into(), name: String::new() };
        if g.len >= ALWAYS_SHOWN {
            out.push(g);
        } else if holds_data(src, from, to, own) {
            small.push(g);
        }
    };
    for p in parts {
        // Une partition peut être déclarée après la fin de l'image (tronquée) : l'espace qui la précède s'arrête à cette fin.
        let until = p.offset.min(total);
        if until > pos && pos > 0 {
            gap(&mut out, pos, until);
        }
        pos = pos.max(p.offset.saturating_add(p.len));
        out.push(p);
    }
    if total > pos {
        gap(&mut out, pos, total);
    }
    out.extend(leading);
    out.extend(small);
    out
}

/// Zones d'une partition que son système de fichiers ne couvre pas, à montrer
/// comme des volumes de plus. `src` : ce qui est lisible de la partition numéro
/// `number`, qui commence à `offset` sur le disque ; `others` : les autres
/// partitions (début et fin sur le disque), dont le contenu est déjà montré.
///
/// Un système de fichiers réduit, ou posé dans une partition plus grande que
/// lui, laisse derrière lui un espace que ni son arborescence ni son espace non
/// alloué ne montrent : restes d'un ancien contenu, ou cachette. Même règle que
/// pour les zones non partitionnées : montré à partir de 1 Mio, ou s'il porte
/// autre chose que des zéros. La copie de secours du secteur d'amorçage NTFS et
/// celle de l'en-tête HFS+, que leur système range là, ne comptent pas.
pub fn uncovered(kind: FsKind, src: &dyn ImageSource, number: usize, offset: u64, others: &[(u64, u64)]) -> Vec<PartEntry> {
    let len = src.len();
    let Some(covered) = covered_fs_len(kind, src).filter(|&c| c < len) else { return Vec::new() };
    let first = read_vec(src, 0, 4096).unwrap_or_default();
    let sector = le16(&first, 11) as u64;
    let declared = declared_fs_len(kind, src).unwrap_or(len);
    // Le secteur que le système de fichiers range lui-même après sa dernière unité d'allocation.
    let own = |at: u64, s: &[u8]| match kind {
        // Juste après les secteurs comptés : la fin de la partition, d'ordinaire.
        FsKind::Ntfs => [declared, len.saturating_sub(sector)].iter().any(|&copy| at >= copy && at - copy < sector && slice(&first, (at - copy) as usize, s.len()) == s),
        FsKind::HfsPlus => at + 1024 == len && matches!(slice(s, 0, 2), b"H+" | b"HX"),
        _ => false,
    };
    let mut zones = vec![(offset + covered, offset + len)];
    for &(a, z) in others {
        // Une partition qui contient toute celle-ci (support entier) ne montre pas cet espace à part.
        if a <= offset && z >= offset + len {
            continue;
        }
        zones = zones.into_iter().flat_map(|(from, to)| [(from, to.min(a)), (from.max(z), to)]).filter(|(from, to)| from < to).collect();
        zones.dedup();
    }
    zones.retain(|&(from, to)| {
        to - from >= ALWAYS_SHOWN
            || read_vec(src, from - offset, (to - from) as usize)
                .map_or(true, |b| b.chunks(512).enumerate().any(|(i, s)| s.iter().any(|&x| x != 0) && !own(from - offset + i as u64 * 512, s)))
    });
    let what = trf!("{} de la partition {number}", "{} of partition {number}", after_label());
    zones.into_iter().map(|(from, to)| PartEntry { offset: from, len: to - from, type_desc: what.clone(), name: String::new() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::MemSource;
    use std::sync::Arc;

    const SECTEURS: u64 = 100;

    /// Entrée GPT : type « données de base Microsoft », identifiant unique `id`, LBA `first..=last`.
    fn entree(id: u8, first: u64, last: u64) -> [u8; 128] {
        let mut e = [0u8; 128];
        e[0..16].copy_from_slice(&[0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]);
        e[16] = id;
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
        e
    }

    /// En-tête GPT au LBA `me`, tableau au LBA `entries`, CRC32 justes.
    fn en_tete(me: u64, alternate: u64, entries: u64, table: &[u8]) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&me.to_le_bytes());
        h[32..40].copy_from_slice(&alternate.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(SECTEURS - 34).to_le_bytes());
        h[72..80].copy_from_slice(&entries.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&crc32(table).to_le_bytes());
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        h
    }

    /// Disque de 100 secteurs : MBR protecteur, GPT principale et copie de
    /// secours, chacune avec ses entrées.
    fn disque(principale: &[[u8; 128]], secours: &[[u8; 128]]) -> Vec<u8> {
        let mut d = vec![0u8; (SECTEURS * 512) as usize];
        d[446 + 4] = 0xEE;
        d[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&((SECTEURS - 1) as u32).to_le_bytes());
        d[510] = 0x55;
        d[511] = 0xAA;
        let table = |entrees: &[[u8; 128]]| {
            let mut t = vec![0u8; 128 * 128];
            for (i, e) in entrees.iter().enumerate() {
                t[i * 128..i * 128 + 128].copy_from_slice(e);
            }
            t
        };
        let (tp, ts) = (table(principale), table(secours));
        let last = SECTEURS - 1;
        d[512..1024].copy_from_slice(&en_tete(1, last, 2, &tp));
        d[1024..1024 + tp.len()].copy_from_slice(&tp);
        let entries = last - 32;
        d[(entries * 512) as usize..(entries * 512) as usize + ts.len()].copy_from_slice(&ts);
        d[(last * 512) as usize..].copy_from_slice(&en_tete(last, 1, entries, &ts));
        d
    }

    fn lire(d: Vec<u8>) -> Partitions {
        read_partitions(&MemSource(Arc::from(d)), Some(512))
    }

    fn donnees(p: &Partitions) -> Vec<(u64, u64)> {
        p.parts.iter().filter(|e| e.type_desc.contains("Microsoft")).map(|e| (e.offset / 512, e.len / 512)).collect()
    }

    /// Audit de la quarante-cinquième passe, F9 : CRC32 contrôlés, copie de secours lue.
    #[test]
    fn gpt_controlee_et_copie_de_secours() {
        let a = entree(1, 40, 49);
        let b = entree(2, 55, 60);
        // Les deux copies concordent : rien à signaler.
        let p = lire(disque(&[a], &[a]));
        assert_eq!(p.scheme, Scheme::Gpt);
        assert_eq!(donnees(&p), vec![(40, 10)]);
        assert!(p.notes.is_empty(), "{:?}", p.notes);

        // En-tête principal abîmé (un octet du GUID du disque) : la copie de secours est lue.
        let mut d = disque(&[a], &[a, b]);
        d[512 + 60] ^= 0xFF;
        let p = lire(d);
        assert_eq!(donnees(&p), vec![(40, 10), (55, 6)]);
        assert!(p.notes.iter().any(|n| n.contains("principale abîmée (en-tête")), "{:?}", p.notes);

        // En-tête principal effacé, MBR protecteur : la copie de secours est lue.
        let mut d = disque(&[a], &[a]);
        d[512..1024].fill(0);
        let p = lire(d);
        assert_eq!(p.scheme, Scheme::Gpt);
        assert_eq!(donnees(&p), vec![(40, 10)]);
        assert!(p.notes.iter().any(|n| n.contains("absent ou effacé")), "{:?}", p.notes);

        // Une partition retirée de la seule table principale : signalée, et ajoutée.
        let p = lire(disque(&[a], &[a, b]));
        assert_eq!(donnees(&p), vec![(40, 10), (55, 6)]);
        assert!(p.parts.iter().any(|e| e.offset == 55 * 512 && e.type_desc.contains("seulement dans la copie de secours")));
        assert!(p.notes.iter().any(|n| n.contains("diffère de la table principale") && n.contains("Seulement dans la copie de secours")), "{:?}", p.notes);

        // Tableau des entrées de la copie de secours abîmé : signalé, la principale est lue.
        let mut d = disque(&[a], &[a]);
        d[((SECTEURS - 33) * 512) as usize + 40] ^= 1;
        let p = lire(d);
        assert_eq!(donnees(&p), vec![(40, 10)]);
        assert!(p.notes.iter().any(|n| n.contains("Copie de secours de la GPT absente ou abîmée")), "{:?}", p.notes);

        // Tableau principal abîmé, sans copie de secours valide : lu tel quel, signalé.
        let mut d = disque(&[a], &[a]);
        d[1024 + 33] ^= 1;
        d[((SECTEURS - 1) * 512) as usize..].fill(0);
        let p = lire(d);
        assert_eq!(p.scheme, Scheme::Gpt);
        assert!(p.notes.iter().any(|n| n.contains("sans copie de secours valide")), "{:?}", p.notes);
    }

    /// Une copie de secours restée seule derrière un MBR ordinaire : le MBR
    /// l'emporte, la copie est signalée.
    #[test]
    fn reste_de_gpt_derriere_un_mbr() {
        let a = entree(1, 40, 49);
        let mut d = disque(&[a], &[a]);
        d[512..1024].fill(0);
        // MBR ordinaire : une partition FAT32 (0x0C) au secteur 40.
        d[446 + 4] = 0x0C;
        d[446 + 8..446 + 12].copy_from_slice(&40u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&10u32.to_le_bytes());
        let p = lire(d);
        assert_eq!(p.scheme, Scheme::Mbr);
        assert!(p.notes.iter().any(|n| n.contains("reste d'une ancienne table")), "{:?}", p.notes);
    }

    // ------------------------------------------------------ MBR, et tables concurrentes

    /// Entrée MBR : (état, type, début, longueur), en secteurs.
    type Entree = (u8, u8, u32, u32);

    fn table_mbr(d: &mut [u8], secteur: usize, entrees: &[Entree]) {
        let b = &mut d[secteur * 512..secteur * 512 + 512];
        for (i, &(etat, t, debut, long)) in entrees.iter().enumerate() {
            let e = &mut b[446 + i * 16..462 + i * 16];
            e.fill(0);
            (e[0], e[4]) = (etat, t);
            e[8..12].copy_from_slice(&debut.to_le_bytes());
            e[12..16].copy_from_slice(&long.to_le_bytes());
        }
        b[510] = 0x55;
        b[511] = 0xAA;
    }

    /// Pose la signature d'un système de fichiers XFS au secteur donné.
    fn xfs(d: &mut [u8], secteur: usize) {
        d[secteur * 512..secteur * 512 + 4].copy_from_slice(b"XFSB");
    }

    /// Partitions déclarées, sans les zones libres : (début, longueur) en secteurs.
    fn declarees(p: &Partitions) -> Vec<(u64, u64)> {
        p.parts.iter().filter(|e| !is_space(&e.type_desc)).map(|e| (e.offset / 512, e.len / 512)).collect()
    }

    #[test]
    fn identifiant_du_disque() {
        let id = |d: Vec<u8>| disk_identifier(&MemSource(Arc::from(d)));
        let mut d = disque(&[entree(1, 40, 44)], &[entree(1, 40, 44)]);
        d[512 + 56..512 + 72].copy_from_slice(&[0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(id(d), "12345678-9ABC-DEF0-0102-030405060708");
        let mut d = vec![0u8; 400 * 512];
        table_mbr(&mut d, 0, &[(0x80, 0x0C, 10, 50)]);
        assert_eq!(id(d.clone()), "", "signature nulle : aucune");
        d[440..444].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(id(d), "DEADBEEF");
        assert_eq!(id(vec![0; 4096]), "");
    }

    /// Point 7 de la revue du 27 décembre : une zone hors des partitions plus
    /// petite qu'un mébioctet est montrée dès qu'elle porte autre chose que des
    /// zéros et que la table elle-même ; elle vient après les autres volumes.
    #[test]
    fn petites_zones_non_partitionnees() {
        let zones = |p: &Partitions| -> Vec<(u64, u64)> { p.parts.iter().filter(|e| e.type_desc == gap_label()).map(|e| (e.offset / 512, e.len / 512)).collect() };
        // GPT : entre deux partitions, et entre la dernière et la copie de secours.
        let sain = disque(&[entree(1, 40, 44), entree(2, 50, 60)], &[entree(1, 40, 44), entree(2, 50, 60)]);
        assert!(zones(&lire(sain.clone())).is_empty(), "la copie de secours de la GPT n'est pas une cachette");
        let mut d = sain.clone();
        d[47 * 512 + 100] = 0x42;
        let p = lire(d.clone());
        assert_eq!(zones(&p), vec![(45, 5)]);
        assert_eq!(p.parts.last().map(|e| e.offset), Some(45 * 512), "après les partitions, dont le rang ne change pas");
        d[63 * 512] = 1;
        assert_eq!(zones(&lire(d)), vec![(45, 5), (61, 39)]);
        // Copie de secours abîmée : ce n'est plus celle de la table, la zone est montrée.
        let mut d = sain;
        d[99 * 512 + 60] ^= 0xFF;
        assert_eq!(zones(&lire(d)), vec![(61, 39)]);
        // MBR : la table d'une partition étendue, seule dans son trou, ne se montre pas.
        let mut d = vec![0u8; 400 * 512];
        table_mbr(&mut d, 0, &[(0x80, 0x83, 10, 50), (0, 0x05, 100, 200)]);
        table_mbr(&mut d, 100, &[(0, 0x83, 10, 40)]);
        xfs(&mut d, 10);
        assert!(zones(&lire(d.clone())).is_empty());
        // Des données dans le code d'amorçage de cette table, ou à côté d'elle.
        d[100 * 512 + 5] = 7;
        assert_eq!(zones(&lire(d.clone())), vec![(60, 50)]);
        d[100 * 512 + 5] = 0;
        d[399 * 512] = 7;
        assert_eq!(zones(&lire(d)), vec![(150, 250)]);
    }

    /// Une entrée abîmée ou hors du disque ne fait plus perdre les autres
    /// partitions ; un secteur d'amorçage pris pour une table n'en crée pas.
    #[test]
    fn mbr_dont_une_entree_est_incoherente() {
        let mut d = vec![0u8; 400 * 512];
        table_mbr(&mut d, 0, &[(0x80, 0x0C, 10, 50), (0, 0x83, 100, 100), (0x13, 7, 0x0403_0201, 0x0807_0605)]);
        // Rien de reconnu : une entrée fausse suffit à douter de toute la table.
        assert_eq!(lire(d.clone()).scheme, Scheme::None);
        xfs(&mut d, 100);
        let p = lire(d.clone());
        assert_eq!((p.scheme, declarees(&p)), (Scheme::Mbr, vec![(10, 50), (100, 100)]));
        assert!(p.notes.iter().any(|n| n.contains("l'entrée 3 est incohérente")), "{:?}", p.notes);
        // État inconnu, mais un système de fichiers est bien là : lue.
        table_mbr(&mut d, 0, &[(0x80, 0x0C, 10, 50), (0, 0x83, 100, 100), (0x13, 7, 300, 50)]);
        xfs(&mut d, 300);
        let p = lire(d.clone());
        assert_eq!(declarees(&p), vec![(10, 50), (100, 100), (300, 50)]);
        // Image tronquée : la partition qui commence après la fin est citée, les autres lues.
        table_mbr(&mut d, 0, &[(0, 0x0C, 10, 50), (0, 0x83, 100, 100), (0, 7, 9000, 50)]);
        let p = lire(d);
        assert_eq!(declarees(&p), vec![(10, 50), (100, 100), (9000, 50)]);
        assert!(p.parts.iter().filter(|e| e.type_desc == gap_label()).all(|e| e.offset + e.len <= 400 * 512), "{:?}", p.parts);
    }

    /// Partitions logiques : entrées de l'EBR dans l'autre ordre, chaîne qui
    /// revient sur elle-même, chaîne rompue, partition étendue cachée.
    #[test]
    fn partitions_logiques() {
        let mut d = vec![0u8; 600 * 512];
        table_mbr(&mut d, 0, &[(0, 0x0C, 10, 50), (0, 0x0F, 100, 400)]);
        table_mbr(&mut d, 100, &[(0, 0x05, 100, 100), (0, 0x07, 2, 60)]);
        table_mbr(&mut d, 200, &[(0, 0x83, 2, 60), (0, 0x05, 200, 100)]);
        table_mbr(&mut d, 300, &[(0, 0x0B, 2, 60)]);
        let toutes = vec![(10, 50), (102, 60), (202, 60), (302, 60)];
        let p = lire(d.clone());
        assert_eq!(declarees(&p), toutes);
        assert!(p.notes.is_empty(), "{:?}", p.notes);
        // Boucle : arrêtée, dite, sans doublon.
        table_mbr(&mut d, 300, &[(0, 0x0B, 2, 60), (0, 0x05, 100, 100)]);
        let p = lire(d.clone());
        assert_eq!(declarees(&p), toutes);
        assert!(p.notes.iter().any(|n| n.contains("revient sur elle-même")), "{:?}", p.notes);
        // Chaîne rompue : les précédentes restent, et c'est dit.
        d[300 * 512 + 510] = 0;
        let p = lire(d.clone());
        assert_eq!(declarees(&p), toutes[..3]);
        assert!(p.notes.iter().any(|n| n.contains("interrompue")), "{:?}", p.notes);
        // Étendue cachée (0x1F) : suivie si elle mène à un système de fichiers.
        table_mbr(&mut d, 0, &[(0, 0x0C, 10, 50), (0, 0x1F, 100, 400)]);
        assert_eq!(declarees(&lire(d.clone())), vec![(10, 50), (100, 400)]);
        xfs(&mut d, 202);
        let p = lire(d);
        assert_eq!(declarees(&p), toutes[..3]);
        assert!(p.notes.iter().any(|n| n.contains("étendue cachée")), "{:?}", p.notes);
    }

    /// Un support formaté d'un seul tenant, puis partitionné par un outil qui
    /// laisse l'ancienne signature : les partitions n'étaient pas vues.
    #[test]
    fn ancien_formatage_puis_partitions() {
        // Superbloc ext4 resté à l'octet 1024, table MBR posée devant.
        let mut d = vec![0u8; 400 * 512];
        d[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        assert_eq!(declarees(&lire(d.clone())), vec![(0, 400)]);
        table_mbr(&mut d, 0, &[(0, 0x83, 100, 100), (0, 7, 200, 100)]);
        // Des partitions où rien n'est reconnu ne l'emportent pas sur le volume.
        assert_eq!(lire(d.clone()).scheme, Scheme::None);
        xfs(&mut d, 200);
        let p = lire(d);
        assert_eq!((p.scheme, declarees(&p)), (Scheme::Mbr, vec![(100, 100), (200, 100), (0, 400)]), "le support entier après elles");
        assert!(p.notes.iter().any(|n| n.contains("à la fois une table de partitions MBR")), "{:?}", p.notes);

        // De même devant une GPT aux CRC justes, annoncée par le MBR.
        let a = entree(1, 40, 49);
        let mut d = disque(&[a], &[a]);
        (d[0], d[1], d[2]) = (0xEB, 0x58, 0x90);
        d[11..13].copy_from_slice(&512u16.to_le_bytes());
        (d[13], d[14], d[16]) = (1, 32, 2);
        assert_eq!(detect_fs(&MemSource(Arc::from(&d[..512]))), FsKind::Fat12);
        // Peu de clusters, mais une table de FAT32 (revue du 27 décembre) :
        // c'est une FAT32, comme la lit `fat::scan`.
        let mut petite = d[..512].to_vec();
        petite[36..40].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(detect_fs(&MemSource(Arc::from(petite))), FsKind::Fat32);
        let p = lire(d.clone());
        assert_eq!((p.scheme, donnees(&p)), (Scheme::Gpt, vec![(40, 10)]));
        // L'inverse : support reformaté en entier, dont il ne reste que la copie de secours de la GPT.
        d[446..510].fill(0);
        d[512..1024].fill(0);
        xfs(&mut d, 40);
        assert_eq!(declarees(&lire(d)), vec![(0, SECTEURS)], "le volume entier, pas l'ancienne table");
    }

    /// GPT et MBR sur le même disque : MBR ordinaire qui a remplacé une GPT,
    /// MBR hybride qui décrit une partition de plus.
    #[test]
    fn mbr_et_gpt_ensemble() {
        let (a, b) = (entree(1, 40, 49), entree(2, 60, 64));
        let mut d = disque(&[a, b], &[a, b]);
        table_mbr(&mut d, 0, &[(0, 7, 36, 20)]);
        // MBR sans type 0xEE, mais rien n'y est reconnu : la GPT reste lue.
        assert_eq!(lire(d.clone()).scheme, Scheme::Gpt);
        xfs(&mut d, 36);
        let p = lire(d.clone());
        assert_eq!((p.scheme, declarees(&p)), (Scheme::Mbr, vec![(36, 20), (60, 5)]), "le MBR, et ce que l'ancienne GPT décrit ailleurs");
        assert!(p.notes.iter().any(|n| n.contains("reste d'un partitionnement antérieur")), "{:?}", p.notes);

        let mut d = disque(&[a], &[a]);
        table_mbr(&mut d, 0, &[(0, 0xEE, 1, 39), (0, 7, 40, 10), (0, 0x83, 52, 6)]);
        xfs(&mut d, 40);
        xfs(&mut d, 52);
        let p = lire(d);
        assert_eq!((p.scheme, declarees(&p)), (Scheme::Gpt, vec![(40, 10), (52, 6)]), "sans doublon de la partition commune");
        assert!(p.notes.iter().any(|n| n.starts_with("MBR hybride")), "{:?}", p.notes);
    }

    /// Clé partitionnée dans un boîtier qui présente des secteurs de 4 Kio,
    /// lue sur un poste qui en annonce 512, et l'inverse.
    #[test]
    fn mbr_dans_l_autre_taille_de_secteur() {
        let mut d = vec![0u8; 800 * 512];
        table_mbr(&mut d, 0, &[(0, 7, 10, 20), (0, 0x83, 50, 20)]);
        let lu = |d: &[u8], secteur| {
            let p = read_partitions(&MemSource(Arc::from(d)), Some(secteur));
            (p.unit, declarees(&p), p.notes)
        };
        assert_eq!(lu(&d, 512).1, vec![(10, 20), (50, 20)]);
        xfs(&mut d, 400);
        let (unit, parts, notes) = lu(&d, 512);
        assert_eq!((unit, parts), (4096, vec![(80, 160), (400, 160)]));
        assert!(notes.iter().any(|n| n.contains("1 sur 2 le sont")), "{notes:?}");
        // Reconnue dans l'unité annoncée : elle l'emporte.
        xfs(&mut d, 50);
        assert_eq!(lu(&d, 512).0, 512);
        assert_eq!(lu(&d, 4096).0, 4096);
    }

    /// Clé amorçable (image ISO « isohybride ») à laquelle une partition de
    /// données a été ajoutée : l'entrée qui couvre l'image commence au secteur 0
    /// et faisait rejeter toute la table.
    #[test]
    fn iso_amorcable_avec_partition_de_donnees() {
        let mut d = vec![0u8; 800 * 512];
        d[0x8000] = 1;
        d[0x8001..0x8006].copy_from_slice(b"CD001");
        d[0x8006] = 1;
        assert_eq!(detect_fs(&MemSource(Arc::from(&d[..]))), FsKind::Iso9660);
        table_mbr(&mut d, 0, &[(0x80, 0x17, 0, 300), (0, 0x83, 400, 200)]);
        xfs(&mut d, 400);
        let p = lire(d);
        assert_eq!((p.scheme, declarees(&p)), (Scheme::Mbr, vec![(0, 800), (400, 200)]));
    }

    /// Disque dynamique de Windows : la base écrite ici suit la disposition
    /// relevée sur des disques de Windows Server 2003 R2 et 2008 R2.
    #[test]
    fn disque_dynamique_windows() {
        let mut d = vec![0u8; 400 * 512];
        table_mbr(&mut d, 0, &[(0, 0x42, 63, 200)]);
        let p = lire(d.clone());
        assert_eq!(declarees(&p), vec![(63, 200)]);
        assert!(p.notes.iter().any(|n| n.contains("absente ou illisible")), "{:?}", p.notes);

        let guid = "d17c2c04-6afc-46c3-84b7-cdc2f3956c5c";
        let (base, toc) = (300usize, 5usize);
        let tete = &mut d[6 * 512..7 * 512];
        tete[..8].copy_from_slice(b"PRIVHEAD");
        tete[0x30..0x30 + guid.len()].copy_from_slice(guid.as_bytes());
        tete[0x11B..0x123].copy_from_slice(&63u64.to_be_bytes());
        tete[0x12B..0x133].copy_from_slice(&(base as u64).to_be_bytes());
        tete[0x133..0x13B].copy_from_slice(&100u64.to_be_bytes());
        // Second exemplaire de la table des matières (le premier est vide, comme sur 2008 R2).
        let t = &mut d[(base + 2) * 512..(base + 3) * 512];
        t[..8].copy_from_slice(b"TOCBLOCK");
        t[0x24..0x2A].copy_from_slice(b"config");
        t[0x2E..0x36].copy_from_slice(&(toc as u64).to_be_bytes());

        let champ = |v: &[u8]| [&[v.len() as u8], v].concat();
        let enr = |genre: u8, id: u8, nom: &str, suite: &[u8]| -> Vec<u8> {
            let mut r = vec![0u8; 8];
            r[3] = genre;
            r.extend(champ(&[id]));
            r.extend(champ(nom.as_bytes()));
            r.extend(suite);
            r
        };
        let volume = |id, nom: &str| enr(0x51, id, nom, &[]);
        let composant = |id, genre: u8, vol: u8| enr(0x32, id, "comp", &[champ(b"ACTIVE"), vec![genre, 0, 0, 0, 0], champ(&[1]), vec![0; 16], champ(&[vol])].concat());
        let partition = |id, debut: u64, dans: u64, long: u8, comp: u8, disque: u8| {
            enr(0x33, id, "Disk1-01", &[vec![0; 12], debut.to_be_bytes().to_vec(), dans.to_be_bytes().to_vec(), champ(&[long]), champ(&[comp]), champ(&[disque])].concat())
        };
        let enregistrements = [
            enr(0x34, 1, "Disk1", &champ(guid.as_bytes())),
            enr(0x34, 2, "Disk2", &champ(b"c85a6ce4-edb3-4dbc-a3b9-7fba4b6e6f75")),
            volume(10, "Donnees"),
            composant(11, 2, 10),
            partition(12, 1, 0, 60, 11, 1),
            volume(20, "Etendu"),
            composant(21, 2, 20),
            partition(22, 0, 0, 90, 21, 2),
            partition(23, 70, 90, 50, 21, 1),
        ];
        // Chaque enregistrement en deux fragments de 128 octets.
        let mut brut = Vec::new();
        for (g, e) in enregistrements.iter().enumerate() {
            let mut e = e.clone();
            e.resize(2 * 112, 0);
            for (rang, morceau) in e.chunks(112).enumerate().rev() {
                brut.extend(b"VBLK");
                brut.extend([0; 4]);
                brut.extend((g as u32 + 1).to_be_bytes());
                brut.extend((rang as u16).to_be_bytes());
                brut.extend(2u16.to_be_bytes());
                brut.extend(morceau);
            }
        }
        let at = (base + toc) * 512;
        d[at..at + 4].copy_from_slice(b"VMDB");
        d[at + 4..at + 8].copy_from_slice(&((brut.len() / 128) as u32).to_be_bytes());
        d[at + 8..at + 12].copy_from_slice(&128u32.to_be_bytes());
        d[at + 12..at + 16].copy_from_slice(&512u32.to_be_bytes());
        d[at + 512..at + 512 + brut.len()].copy_from_slice(&brut);
        let p = lire(d);
        let vues: Vec<(u64, u64, &str, &str)> = p.parts.iter().filter(|e| e.type_desc.starts_with("volume dynamique")).map(|e| (e.offset / 512, e.len / 512, e.name.as_str(), e.type_desc.as_str())).collect();
        assert_eq!(vues, vec![(64, 60, "Donnees", "volume dynamique Windows (simple)"), (133, 50, "Etendu", "volume dynamique Windows (fractionné, morceau 2 sur 2)")]);
        assert!(!p.parts.iter().any(|e| e.type_desc.contains("0x42")), "la zone est remplacée par ses volumes");
    }

    /// La liste des partitions d'un disque : sans les zones libres, numérotées
    /// comme dans l'arborescence.
    #[test]
    fn liste_pour_le_choix_d_un_disque() {
        let mut d = vec![0u8; 8000 * 512];
        table_mbr(&mut d, 0, &[(0, 0x83, 10, 50), (0, 7, 5000, 100)]);
        xfs(&mut d, 5000);
        let (quoi, l) = list_partitions(&MemSource(Arc::from(d)), Some(512));
        assert_eq!(quoi, "MBR");
        assert_eq!(l.iter().map(|x| (x.number, x.offset / 512, x.content.as_str())).collect::<Vec<_>>(), vec![(1, 10, "Linux (0x83)"), (3, 5000, "XFS")]);
        let mut d = vec![0u8; 400 * 512];
        xfs(&mut d, 0);
        assert_eq!(list_partitions(&MemSource(Arc::from(d)), None), ("XFS, sans table de partitions".to_string(), Vec::new()));
    }
}

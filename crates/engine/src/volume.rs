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
        // Le type FAT dépend uniquement du nombre de clusters.
        let bps = le16(&b, 11) as u64;
        let spc = b[13] as u64;
        let fat_size = if le16(&b, 22) != 0 { le16(&b, 22) as u64 } else { le32(&b, 36) as u64 };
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
        0x07 => "NTFS / exFAT",
        0x0B | 0x0C => "FAT32",
        0x27 => tr!("récupération Windows", "Windows recovery"),
        0x82 => tr!("swap Linux", "Linux swap"),
        0x83 => "Linux",
        0x8E => tr!("LVM Linux", "Linux LVM"),
        0xA5 => "FreeBSD",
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

fn gpt_type(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => tr!("système EFI", "EFI system"),
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => tr!("données Microsoft", "Microsoft basic data"),
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => tr!("réservée Microsoft", "Microsoft reserved"),
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => tr!("récupération Windows", "Windows recovery"),
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => tr!("système de fichiers Linux", "Linux file system"),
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
    Some(Gpt { parts, keys, header_ok, table_ok, alternate: le64(&h, 32), first_usable: le64(&h, 40).saturating_mul(sector) })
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

/// Table MBR et chaîne d'EBR, adresses comptées en secteurs de `unit` octets
/// (512 d'ordinaire ; 4 096 sur un disque 4Kn ou derrière un boîtier USB qui
/// présente des secteurs de 4 Kio).
fn parse_mbr(src: &dyn ImageSource, b: &[u8], unit: u64) -> Option<Vec<PartEntry>> {
    if le16(b, 510) != 0xAA55 {
        return None;
    }
    let total = src.len();
    let mut parts = Vec::new();
    let mut plausible = false;
    for i in 0..4 {
        let e = &b[446 + i * 16..462 + i * 16];
        let (status, ptype) = (e[0], e[4]);
        let start = le32(e, 8) as u64 * unit;
        let len = le32(e, 12) as u64 * unit;
        if ptype == 0 || len == 0 {
            continue;
        }
        if (status != 0 && status != 0x80) || start == 0 || start >= total {
            return None; // ce n'est pas une table de partitions
        }
        plausible = true;
        if matches!(ptype, 0x05 | 0x0F | 0x85) {
            // Partition étendue : chaîne d'EBR, chacun décrivant un lecteur logique.
            let mut ebr = start;
            for _ in 0..128 {
                let Ok(s) = read_vec(src, ebr, 512) else { break };
                if s.len() < 512 || le16(&s, 510) != 0xAA55 {
                    break;
                }
                let (lt, ls, ll) = (s[450], le32(&s, 454) as u64 * unit, le32(&s, 458) as u64 * unit);
                if lt != 0 && ll != 0 {
                    parts.push(PartEntry {
                        offset: ebr + ls,
                        len: ll,
                        type_desc: trf!("{} (0x{lt:02X}, logique)", "{} (0x{lt:02X}, logical)", mbr_type(lt)).trim_start().to_string(),
                        name: String::new(),
                    });
                }
                let next = le32(&s, 470) as u64 * unit;
                if s[466] == 0 || next == 0 {
                    break;
                }
                ebr = start + next;
            }
        } else {
            parts.push(PartEntry {
                offset: start,
                len,
                type_desc: format!("{} (0x{ptype:02X})", mbr_type(ptype)).trim_start().to_string(),
                name: String::new(),
            });
        }
    }
    plausible.then_some(parts)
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

/// Lit la table de partitions. `sector` : taille de secteur logique que le
/// format ou le support a dite (E01, VHDX, périphérique lu en direct). Une
/// table MBR compte ses adresses dans cette unité : sur un disque 4Kn, ou
/// derrière un boîtier USB qui présente des secteurs de 4 Kio, c'est 4 096.
/// Sans taille connue, 512 ; et si aucune partition n'est reconnue ainsi
/// alors qu'elles le sont toutes en 4 096, c'est 4 096, et c'est signalé.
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
        let table = parse_gpt(src, 512)
            .map(|p| (Scheme::Gpt, p))
            .or_else(|| parse_apm(src).filter(|p| !p.is_empty()).map(|p| (Scheme::Apm, p)))
            .or_else(|| parse_mbr(src, &b, 512).filter(|p| !p.is_empty()).map(|p| (Scheme::Mbr, p)));
        let Some((scheme, mut parts)) = table else { return done(Scheme::None, whole(), 512) };
        if !parts.iter().any(|p| p.offset == 0) {
            parts.push(PartEntry { offset: 0, len: src.len(), type_desc: tr!("volume ISO 9660 (image entière)", "ISO 9660 volume (whole image)").into(), name: String::new() });
        }
        parts.sort_by_key(|p| p.offset);
        return done(scheme, parts, 512);
    }
    // Un secteur d'amorçage de volume porte aussi la signature 55AA.
    if fs != FsKind::Unknown {
        return done(Scheme::None, whole(), known.unwrap_or(512));
    }
    // GPT : l'en-tête est au secteur 1, dans la taille de secteur annoncée d'abord.
    let order = if known == Some(4096) { [4096u64, 512] } else { [512u64, 4096] };
    for unit in order {
        if let Some((parts, first_usable, notes)) = read_gpt(src, unit, &b) {
            // Zone avant la première partition : après le tableau des entrées (premier LBA utilisable).
            return Partitions { scheme: Scheme::Gpt, parts: with_gaps(src, parts, Some(first_usable)), unit, notes };
        }
    }
    if let Some(parts) = parse_apm(src).filter(|p| !p.is_empty()) {
        return done(Scheme::Apm, with_gaps(src, parts, None), 512);
    }
    let unit = known.unwrap_or(512);
    let Some(parts) = parse_mbr(src, &b, unit).filter(|p| !p.is_empty()) else {
        // Rien de plausible en 512 octets, sans taille connue : peut-être des secteurs de 4 096.
        if known.is_none() {
            if let Some(parts) = parse_mbr(src, &b, 4096).filter(|p| !p.is_empty() && recognized(src, p) > 0) {
                return Partitions { scheme: Scheme::Mbr, parts: with_gaps(src, parts, Some(4096)), unit: 4096, notes: vec![mbr_4096().into()] };
            }
        }
        return done(Scheme::None, whole(), unit);
    };
    // Taille inconnue, rien de reconnu en 512 octets, tout reconnu en 4 096 : c'est 4 096.
    if known.is_none() && recognized(src, &parts) == 0 {
        if let Some(wide) = parse_mbr(src, &b, 4096).filter(|p| !p.is_empty() && recognized(src, p) == p.len()) {
            return Partitions { scheme: Scheme::Mbr, parts: with_gaps(src, wide, Some(4096)), unit: 4096, notes: vec![mbr_4096().into()] };
        }
    }
    let mut found = done(Scheme::Mbr, with_gaps(src, parts, Some(unit)), unit);
    found.notes.extend(gpt_remnant(src, unit));
    found
}

fn mbr_4096() -> &'static str {

    tr!("Table MBR : aucune partition n'est reconnue en comptant ses adresses en secteurs de 512 octets, toutes le sont en secteurs de 4 096. \
     Elles sont lues ainsi : disque à secteurs de 4 Kio (4Kn), ou acquis derrière un boîtier USB qui présente des secteurs de 4 Kio.", "MBR table: no partition is recognized when counting its addresses in 512-byte sectors, all are in 4,096-byte sectors. They are read that way: disk with 4 KiB sectors (4Kn), or acquired behind a USB enclosure that presents 4 KiB sectors.")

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

/// Ajoute les zones non partitionnées d'au moins 1 Mio : on peut y cacher des
/// données, et elles seront à couvrir par le carving.
///
/// `lead` : début de la zone qui précède la première partition, une fois la
/// table elle-même passée (secteur 1 d'un MBR, premier LBA utilisable d'une
/// GPT). Cette zone (entre le MBR et la première partition, d'ordinaire
/// 1 Mio moins un secteur) est une cachette classique : chargeurs, données
/// dissimulées. Elle est exposée dès qu'elle fait 1 Mio, ou qu'elle contient
/// autre chose que des zéros. Elle est rangée après les autres volumes : les
/// rangs des volumes déjà connus (affaires enregistrées) ne changent pas.
fn with_gaps(src: &dyn ImageSource, mut parts: Vec<PartEntry>, lead: Option<u64>) -> Vec<PartEntry> {
    let total = src.len();
    parts.sort_by_key(|p| p.offset);
    let leading = match (lead, parts.first()) {
        (Some(start), Some(first)) if first.offset > start && start < total => {
            let len = first.offset.min(total) - start;
            let shown = len >= 1 << 20 || read_vec(src, start, len as usize).is_ok_and(|b| b.iter().any(|&x| x != 0));
            shown.then(|| PartEntry { offset: start, len, type_desc: tr!("espace avant la première partition", "space before the first partition").into(), name: String::new() })
        }
        _ => None,
    };
    let mut out = Vec::new();
    let mut pos = 0u64;
    let gap = |from: u64, to: u64| PartEntry {
        offset: from,
        len: to - from,
        type_desc: tr!("espace non partitionné", "unpartitioned space").into(),
        name: String::new(),
    };
    for p in parts {
        if p.offset > pos && p.offset - pos >= 1 << 20 && pos > 0 {
            out.push(gap(pos, p.offset));
        }
        pos = pos.max(p.offset.saturating_add(p.len));
        out.push(p);
    }
    if total > pos && total - pos >= 1 << 20 {
        out.push(gap(pos, total));
    }
    out.extend(leading);
    out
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
}

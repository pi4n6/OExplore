//! Paramètres d'un système de fichiers, relus dans son secteur d'amorçage ou
//! son superbloc pour être montrés à l'examinateur : taille de secteur et de
//! cluster, nombre de clusters, numéro de série, dates du superbloc,
//! fonctions activées… Rien n'est calculé qui ne soit écrit sur le volume,
//! sauf les grandeurs qui en découlent directement (taille de cluster =
//! octets par secteur × secteurs par cluster).
//!
//! Chaque lecteur rend une liste vide s'il ne reconnaît pas la structure :
//! l'analyse du volume, elle, est faite ailleurs (`fs`).

use crate::catalog::{be16, be32, be64, fmt_size, fmt_time, le16, le32, le64, slice};
use crate::geometry::group;
use crate::source::{read_vec, ImageSource};
use crate::volume::FsKind;

type Rows = Vec<(String, String)>;

/// Paramètres du système de fichiers `kind` lus sur `src` (le volume).
pub fn describe(kind: FsKind, src: &dyn ImageSource) -> Rows {
    let at = |offset: u64, len: usize| read_vec(src, offset, len).unwrap_or_default();
    match kind {
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => fat(&at(0, 512), |sector, bps| at(sector * bps, 512)),
        FsKind::ExFat => exfat(&at(0, 512)),
        FsKind::Ntfs => ntfs(&at(0, 512)),
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => ext(&at(1024, 1024)),
        FsKind::HfsPlus => hfs_plus(&at(1024, 512)),
        FsKind::Iso9660 => iso9660(|sector| at(sector * 2048, 2048)),
        FsKind::Apfs => apfs(&at(0, 4096)),
        _ => Vec::new(),
    }
}

fn push(rows: &mut Rows, k: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        rows.push((k.to_string(), v));
    }
}

fn octets(n: u64) -> String {
    if n >= 1024 {
        trf!("{} octets ({})", "{} bytes ({})", group(n), fmt_size(n))
    } else {
        trf!("{} octets", "{} bytes", group(n))
    }
}

/// Texte d'un champ à taille fixe : sans espaces ni zéros autour, caractères imprimables seulement.
fn text(b: &[u8]) -> String {
    let s: String = String::from_utf8_lossy(b).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    s.trim_matches(|c: char| c == ' ' || c == '\u{0}').to_string()
}

fn utc(t: i64) -> String {
    if t <= 0 {
        String::new()
    } else {
        format!("{} UTC", fmt_time(t))
    }
}

fn uuid(b: &[u8]) -> String {
    if b.len() < 16 || b.iter().all(|&x| x == 0) {
        return String::new();
    }
    let h: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Numéro de série sur 32 bits, comme le montre Windows : « 1A2B-3C4D ».
fn serial32(n: u32) -> String {
    format!("{:04X}-{:04X}", n >> 16, n & 0xFFFF)
}

fn media(b: u8) -> String {
    let what = match b {
        0xF8 => tr!(" (disque fixe)", " (fixed disk)"),
        0xF0 => tr!(" (support amovible)", " (removable medium)"),
        _ => "",
    };
    format!("0x{b:02X}{what}")
}

/// Géométrie que le formatage a inscrite dans le BPB (FAT, NTFS).
fn bpb_geometry(rows: &mut Rows, b: &[u8]) {
    let (spt, heads, hidden) = (le16(b, 24), le16(b, 26), le32(b, 28));
    if spt > 0 && heads > 0 {
        push(rows, tr!("Géométrie inscrite au formatage", "Geometry recorded at formatting"), trf!("{heads} têtes, {spt} secteurs par piste", "{heads} heads, {spt} sectors per track"));
    }
    push(rows, tr!("Secteurs cachés", "Hidden sectors"), trf!("{} (début du volume sur le disque, d'après le formatage)", "{} (start of the volume on the disk, according to the formatting)", group(hidden as u64)));
}

// ------------------------------------------------------------------ FAT

fn fat(b: &[u8], sector: impl Fn(u64, u64) -> Vec<u8>) -> Rows {
    let mut r = Rows::new();
    if b.len() < 512 {
        return r;
    }
    let (bps, spc) = (le16(b, 11) as u64, b[13] as u64);
    let (reserved, nfats, root_entries) = (le16(b, 14) as u64, b[16] as u64, le16(b, 17) as u64);
    let fat32 = le16(b, 22) == 0;
    let fat_size = if fat32 { le32(b, 36) as u64 } else { le16(b, 22) as u64 };
    let total = if le16(b, 19) != 0 { le16(b, 19) as u64 } else { le32(b, 32) as u64 };
    if bps == 0 || spc == 0 || fat_size == 0 {
        return r;
    }
    push(&mut r, tr!("Nom OEM", "OEM name"), text(slice(b, 3, 8)));
    push(&mut r, tr!("Octets par secteur", "Bytes per sector"), group(bps));
    push(&mut r, tr!("Secteurs par cluster", "Sectors per cluster"), group(spc));
    push(&mut r, tr!("Taille de cluster", "Cluster size"), octets(bps * spc));
    push(&mut r, tr!("Secteurs réservés", "Reserved sectors"), group(reserved));
    push(&mut r, tr!("Tables FAT", "FAT tables"), trf!("{nfats}, de {} secteur(s) chacune", "{nfats}, of {} sector(s) each", group(fat_size)));
    if !fat32 {
        push(&mut r, tr!("Entrées du dossier racine", "Root folder entries"), group(root_entries));
    }
    push(&mut r, tr!("Secteurs du volume", "Volume sectors"), group(total));
    let first_data = reserved + nfats * fat_size + (root_entries * 32).div_ceil(bps);
    push(&mut r, "Clusters", group(total.saturating_sub(first_data) / spc));
    push(&mut r, tr!("Descripteur de média", "Media descriptor"), media(b[21]));
    bpb_geometry(&mut r, b);
    // Champs étendus : à 36 (FAT12/16) ou 64 (FAT32), présents si la signature vaut 0x29.
    let ext = if fat32 { 64 } else { 36 };
    if b[ext + 2] == 0x29 {
        push(&mut r, tr!("Numéro de série", "Serial number"), serial32(le32(b, ext + 3)));
        let label = text(slice(b, ext + 7, 11));
        if label != "NO NAME" {
            push(&mut r, tr!("Nom (secteur d'amorçage)", "Name (boot sector)"), label);
        }
        push(&mut r, tr!("Type déclaré", "Declared type"), text(slice(b, ext + 18, 8)));
    }
    if fat32 {
        push(&mut r, tr!("Cluster du dossier racine", "Root folder cluster"), group(le32(b, 44) as u64));
        let (info, backup) = (le16(b, 48) as u64, le16(b, 50) as u64);
        if backup > 0 && backup < reserved {
            push(&mut r, tr!("Copie du secteur d'amorçage", "Boot sector copy"), trf!("secteur {backup}", "sector {backup}"));
        }
        if info > 0 && info < reserved {
            let s = sector(info, bps);
            if s.len() >= 496 && s.starts_with(b"RRaA") && slice(&s, 484, 4) == b"rrAa" {
                let free = le32(&s, 488);
                if free != u32::MAX {
                    push(&mut r, tr!("Clusters libres (FSInfo)", "Free clusters (FSInfo)"), trf!("{} (indicatif : Windows ne le tient pas toujours à jour)", "{} (indicative: Windows does not always keep it up to date)", group(free as u64)));
                }
            }
        }
    }
    r
}

// ------------------------------------------------------------------ exFAT

fn exfat(b: &[u8]) -> Rows {
    let mut r = Rows::new();
    if b.len() < 512 || slice(b, 3, 8) != b"EXFAT   " || !(9..=12).contains(&b[108]) || b[109] > 25 {
        return r;
    }
    let bps = 1u64 << b[108];
    let spc = 1u64 << b[109];
    push(&mut r, tr!("Octets par secteur", "Bytes per sector"), group(bps));
    push(&mut r, tr!("Secteurs par cluster", "Sectors per cluster"), group(spc));
    push(&mut r, tr!("Taille de cluster", "Cluster size"), octets(bps * spc));
    push(&mut r, "Clusters", group(le32(b, 92) as u64));
    push(&mut r, tr!("Secteurs du volume", "Volume sectors"), group(le64(b, 72)));
    if le64(b, 64) > 0 {
        push(&mut r, tr!("Début du volume sur le disque", "Start of the volume on the disk"), trf!("secteur {} (d'après le formatage)", "sector {} (according to the formatting)", group(le64(b, 64))));
    }
    push(&mut r, tr!("Tables FAT", "FAT tables"), trf!("{}, au secteur {}, de {} secteur(s)", "{}, at sector {}, of {} sector(s)", b[110], group(le32(b, 80) as u64), group(le32(b, 84) as u64)));
    push(&mut r, tr!("Zone des clusters", "Cluster area"), trf!("à partir du secteur {}", "from sector {}", group(le32(b, 88) as u64)));
    push(&mut r, tr!("Cluster du dossier racine", "Root folder cluster"), group(le32(b, 96) as u64));
    push(&mut r, tr!("Numéro de série", "Serial number"), serial32(le32(b, 100)));
    push(&mut r, tr!("Révision", "Revision"), format!("{}.{:02}", b[105], b[104]));
    let flags = le16(b, 106);
    let mut state = vec![if flags & 2 != 0 { tr!("non démonté proprement (drapeau « sale »)", "not unmounted cleanly (“dirty” flag)") } else { tr!("démonté proprement", "unmounted cleanly") }];
    if flags & 4 != 0 {
        state.push(tr!("erreurs de support signalées", "media errors reported"));
    }
    push(&mut r, tr!("État", "Status"), state.join(", "));
    if b[112] <= 100 {
        push(&mut r, tr!("Espace utilisé", "Space used"), format!("{} %", b[112]));
    }
    r
}

// ------------------------------------------------------------------ NTFS

/// Valeur brute d'un champ que la structure ne permet pas d'interpréter :
/// montrée telle quelle, sans en déduire de grandeur.
fn incoherent(raw: u8) -> String {
    trf!("valeur 0x{raw:02X} incohérente", "inconsistent value 0x{raw:02X}")
}

fn ntfs(b: &[u8]) -> Rows {
    use crate::fs::ntfs::{record_size, sectors_per_cluster};
    let mut r = Rows::new();
    if b.len() < 512 || slice(b, 3, 8) != b"NTFS    " {
        return r;
    }
    let bps = le16(b, 11) as u64;
    if bps == 0 {
        return r;
    }
    // Même lecture que l'analyse du volume (`fs::ntfs`) : 0x80 vaut 128 ;
    // au-delà, puissance de deux négative. Au plus 65 535 × 2^31 octets.
    let spc = sectors_per_cluster(b[13]);
    let cluster = spc.map(|s| bps * s);
    let total = le64(b, 40);
    push(&mut r, tr!("Nom OEM", "OEM name"), text(slice(b, 3, 8)));
    push(&mut r, tr!("Octets par secteur", "Bytes per sector"), group(bps));
    push(&mut r, tr!("Secteurs par cluster", "Sectors per cluster"), spc.map_or_else(|| incoherent(b[13]), group));
    if let Some(c) = cluster {
        push(&mut r, tr!("Taille de cluster", "Cluster size"), octets(c));
    }
    push(&mut r, tr!("Secteurs du volume", "Volume sectors"), group(total));
    if let Some(s) = spc {
        push(&mut r, "Clusters", group(total / s));
    }
    push(&mut r, tr!("Cluster de la MFT", "MFT cluster"), group(le64(b, 48)));
    push(&mut r, tr!("Cluster de la copie de la MFT ($MFTMirr)", "MFT copy cluster ($MFTMirr)"), group(le64(b, 56)));
    let size = |raw: u8| match (record_size(raw, cluster.unwrap_or(0)), cluster) {
        (Some(n), _) => octets(n),
        (None, None) if (raw as i8) > 0 => trf!("{raw} cluster(s), de taille inconnue", "{raw} cluster(s), of unknown size"),
        _ => incoherent(raw),
    };
    push(&mut r, tr!("Enregistrement de la MFT", "MFT record"), size(b[64]));
    push(&mut r, tr!("Enregistrement d'index", "Index record"), size(b[68]));
    let serial = le64(b, 72);
    push(&mut r, tr!("Numéro de série", "Serial number"), trf!("{serial:016X} (Windows en montre la fin : {})", "{serial:016X} (Windows shows its end: {})", serial32(serial as u32)));
    push(&mut r, tr!("Descripteur de média", "Media descriptor"), media(b[21]));
    bpb_geometry(&mut r, b);
    r
}

// ------------------------------------------------------------------ ext2/3/4

const EXT_COMPAT: [(u32, &str); 7] =
    [(0x1, "dir_prealloc"), (0x2, "imagic_inodes"), (0x4, "has_journal"), (0x8, "ext_attr"), (0x10, "resize_inode"), (0x20, "dir_index"), (0x200, "sparse_super2")];
const EXT_INCOMPAT: [(u32, &str); 16] = [
    (0x1, "compression"),
    (0x2, "filetype"),
    (0x4, "needs_recovery"),
    (0x8, "journal_dev"),
    (0x10, "meta_bg"),
    (0x40, "extent"),
    (0x80, "64bit"),
    (0x100, "mmp"),
    (0x200, "flex_bg"),
    (0x400, "ea_inode"),
    (0x1000, "dirdata"),
    (0x2000, "metadata_csum_seed"),
    (0x4000, "large_dir"),
    (0x8000, "inline_data"),
    (0x10000, "encrypt"),
    (0x20000, "casefold"),
];
const EXT_RO_COMPAT: [(u32, &str); 13] = [
    (0x1, "sparse_super"),
    (0x2, "large_file"),
    (0x4, "btree_dir"),
    (0x8, "huge_file"),
    (0x10, "uninit_bg"),
    (0x20, "dir_nlink"),
    (0x40, "extra_isize"),
    (0x100, "quota"),
    (0x200, "bigalloc"),
    (0x400, "metadata_csum"),
    (0x1000, "read-only"),
    (0x2000, "project"),
    (0x8000, "verity"),
];

fn names(bits: u32, table: &[(u32, &str)]) -> Vec<String> {
    table.iter().filter(|(b, _)| bits & b != 0).map(|(_, n)| n.to_string()).collect()
}

fn ext(s: &[u8]) -> Rows {
    let mut r = Rows::new();
    if s.len() < 512 || le16(s, 56) != 0xEF53 || le32(s, 24) > 6 {
        return r;
    }
    let block = 1024u64 << le32(s, 24);
    let (compat, incompat, ro) = (le32(s, 92), le32(s, 96), le32(s, 100));
    let wide = incompat & 0x80 != 0;
    let blocks = le32(s, 4) as u64 | if wide { (le32(s, 0x150) as u64) << 32 } else { 0 };
    let free = le32(s, 12) as u64 | if wide { (le32(s, 0x158) as u64) << 32 } else { 0 };
    let per_group = le32(s, 32) as u64;
    push(&mut r, tr!("Taille de bloc", "Block size"), octets(block));
    push(&mut r, tr!("Blocs", "Blocks"), group(blocks));
    push(&mut r, tr!("Blocs libres", "Free blocks"), group(free));
    push(&mut r, "Inodes", group(le32(s, 0) as u64));
    push(&mut r, tr!("Inodes libres", "Free inodes"), group(le32(s, 16) as u64));
    if le32(s, 76) >= 1 {
        push(&mut r, tr!("Taille d'un inode", "Inode size"), octets(le16(s, 88) as u64));
    }
    if per_group > 0 {
        let groups = blocks.saturating_sub(le32(s, 20) as u64).div_ceil(per_group);
        push(&mut r, tr!("Groupes de blocs", "Block groups"), trf!("{} ({} blocs et {} inodes par groupe)", "{} ({} blocks and {} inodes per group)", group(groups), group(per_group), group(le32(s, 40) as u64)));
    }
    push(&mut r, tr!("Nom du volume", "Volume name"), text(slice(s, 120, 16)));
    push(&mut r, "UUID", uuid(slice(s, 104, 16)));
    push(&mut r, tr!("Dernier point de montage", "Last mount point"), text(slice(s, 136, 64)));
    push(&mut r, tr!("Création", "Creation"), utc(le32(s, 0x108) as i64));
    push(&mut r, tr!("Dernier montage", "Last mount"), utc(le32(s, 44) as i64));
    push(&mut r, tr!("Dernière écriture", "Last write"), utc(le32(s, 48) as i64));
    push(&mut r, tr!("Dernière vérification", "Last check"), utc(le32(s, 64) as i64));
    push(&mut r, tr!("Montages depuis la vérification", "Mounts since the check"), group(le16(s, 52) as u64));
    let written = le64(s, 0x178);
    if written > 0 {
        push(&mut r, tr!("Données écrites depuis la création", "Data written since creation"), fmt_size(written.saturating_mul(1024)));
    }
    let state = le16(s, 58);
    let mut st = vec![if state & 1 != 0 { tr!("démonté proprement", "unmounted cleanly") } else { tr!("non démonté proprement", "not unmounted cleanly") }];
    if state & 2 != 0 {
        st.push(tr!("erreurs détectées", "errors detected"));
    }
    if incompat & 0x4 != 0 {
        st.push(tr!("journal à rejouer", "journal to replay"));
    }
    push(&mut r, tr!("État", "Status"), st.join(", "));
    push(&mut r, tr!("Journal", "Log"), if compat & 0x4 != 0 { tr!("oui", "yes") } else { tr!("non", "no") });
    let os = match le32(s, 72) {
        0 => "Linux",
        1 => "GNU Hurd",
        2 => "Masix",
        3 => "FreeBSD",
        4 => "Lites",
        _ => "",
    };
    push(&mut r, tr!("Système créateur", "Creator system"), os);
    let mut f = names(compat, &EXT_COMPAT);
    f.extend(names(incompat, &EXT_INCOMPAT));
    f.extend(names(ro, &EXT_RO_COMPAT));
    push(&mut r, tr!("Fonctions", "Features"), f.join(", "));
    r
}

// ------------------------------------------------------------------ HFS+

/// Secondes depuis le 1er janvier 1904 vers une date.
fn hfs_date(v: u32, local: bool) -> String {
    if v == 0 {
        return String::new();
    }
    let t = fmt_time(v as i64 - 2_082_844_800);
    if local {
        trf!("{t} (heure locale du Mac)", "{t} (local time of the Mac)")
    } else {
        format!("{t} UTC")
    }
}

fn hfs_plus(h: &[u8]) -> Rows {
    let mut r = Rows::new();
    if h.len() < 128 {
        return r;
    }
    let kind = match slice(h, 0, 2) {
        b"H+" => "HFS+",
        b"HX" => tr!("HFSX (noms sensibles à la casse)", "HFSX (case-sensitive names)"),
        _ => return r,
    };
    push(&mut r, "Signature", format!("{kind}, version {}", be16(h, 2)));
    push(&mut r, tr!("Taille de bloc", "Block size"), octets(be32(h, 40) as u64));
    push(&mut r, tr!("Blocs", "Blocks"), group(be32(h, 44) as u64));
    push(&mut r, tr!("Blocs libres", "Free blocks"), group(be32(h, 48) as u64));
    push(&mut r, tr!("Fichiers", "Files"), group(be32(h, 32) as u64));
    push(&mut r, tr!("Dossiers", "Folders"), group(be32(h, 36) as u64));
    push(&mut r, tr!("Création", "Creation"), hfs_date(be32(h, 16), true));
    push(&mut r, tr!("Modification", "Modification"), hfs_date(be32(h, 20), false));
    push(&mut r, tr!("Dernière sauvegarde", "Last backup"), hfs_date(be32(h, 24), false));
    push(&mut r, tr!("Dernière vérification", "Last check"), hfs_date(be32(h, 28), false));
    let by = match slice(h, 8, 4) {
        b"10.0" => "macOS (Mac OS X)".to_string(),
        b"HFSJ" => tr!("macOS, volume journalisé", "macOS, journaled volume").to_string(),
        b"fsck" => "fsck_hfs".to_string(),
        b"8.10" => tr!("Mac OS 8.1 à 9.2.2", "Mac OS 8.1 to 9.2.2").to_string(),
        b"H+Lx" => "Linux".to_string(),
        other => text(other),
    };
    push(&mut r, tr!("Dernier montage par", "Last mounted by"), by);
    let attr = be32(h, 4);
    push(&mut r, tr!("Journal", "Log"), if attr & (1 << 13) != 0 { tr!("oui", "yes") } else { tr!("non", "no") });
    push(&mut r, tr!("État", "Status"), if attr & (1 << 8) != 0 { tr!("démonté proprement", "unmounted cleanly") } else { tr!("non démonté proprement", "not unmounted cleanly") });
    let id = be64(h, 80 + 24);
    if id != 0 {
        push(&mut r, tr!("Identifiant du volume", "Volume identifier"), format!("{id:016X}"));
    }
    r
}

// ------------------------------------------------------------------ ISO 9660

/// Date d'un descripteur de volume : « AAAAMMJJHHMMSScc » et décalage en quarts d'heure.
fn iso_date(d: &[u8]) -> String {
    if d.len() < 17 || !d[..14].iter().all(u8::is_ascii_digit) || d[..4] == *b"0000" {
        return String::new();
    }
    let s = String::from_utf8_lossy(&d[..14]);
    let minutes = d[16] as i8 as i32 * 15;
    format!("{}-{}-{} {}:{}:{} (UTC{}{:02}:{:02})", &s[0..4], &s[4..6], &s[6..8], &s[8..10], &s[10..12], &s[12..14], if minutes < 0 { '-' } else { '+' }, minutes.abs() / 60, minutes.abs() % 60)
}

fn iso9660(sector: impl Fn(u64) -> Vec<u8>) -> Rows {
    let mut r = Rows::new();
    let mut extensions = Vec::new();
    let mut pvd = None;
    for i in 16..48 {
        let d = sector(i);
        if d.len() < 2048 || slice(&d, 1, 5) != b"CD001" {
            break;
        }
        match d[0] {
            0 if slice(&d, 7, 23) == b"EL TORITO SPECIFICATION" => extensions.push(tr!("El Torito (amorçable)", "El Torito (bootable)")),
            1 if pvd.is_none() => pvd = Some(d),
            2 if matches!(slice(&d, 88, 3), b"%/@" | b"%/C" | b"%/E") => extensions.push(tr!("Joliet (noms longs Unicode)", "Joliet (long Unicode names)")),
            255 => break,
            _ => {}
        }
    }
    let Some(p) = pvd else { return r };
    push(&mut r, tr!("Identifiant système", "System identifier"), text(slice(&p, 8, 32)));
    push(&mut r, tr!("Identifiant du volume", "Volume identifier"), text(slice(&p, 40, 32)));
    push(&mut r, tr!("Taille de bloc logique", "Logical block size"), octets(le16(&p, 128) as u64));
    push(&mut r, tr!("Blocs", "Blocks"), group(le32(&p, 80) as u64));
    push(&mut r, tr!("Ensemble de volumes", "Volume set"), text(slice(&p, 190, 128)));
    push(&mut r, tr!("Éditeur", "Publisher"), text(slice(&p, 318, 128)));
    push(&mut r, tr!("Préparateur", "Data preparer"), text(slice(&p, 446, 128)));
    push(&mut r, "Application", text(slice(&p, 574, 128)));
    push(&mut r, tr!("Création", "Creation"), iso_date(slice(&p, 813, 17)));
    push(&mut r, tr!("Modification", "Modification"), iso_date(slice(&p, 830, 17)));
    push(&mut r, "Extensions", extensions.join(", "));
    r
}

// ------------------------------------------------------------------ APFS

fn apfs(b: &[u8]) -> Rows {
    let mut r = Rows::new();
    if b.len() < 4096 || slice(b, 32, 4) != b"NXSB" {
        return r;
    }
    push(&mut r, tr!("Taille de bloc", "Block size"), octets(le32(b, 36) as u64));
    push(&mut r, tr!("Blocs du conteneur", "Container blocks"), group(le64(b, 40)));
    push(&mut r, tr!("UUID du conteneur", "Container UUID"), uuid(slice(b, 72, 16)));
    let max = le32(b, 180).min(100) as usize;
    let declared = (0..max).filter(|&i| le64(b, 184 + i * 8) != 0).count();
    push(&mut r, "Volumes", trf!("{declared} déclaré(s), {max} possible(s)", "{declared} declared, {max} possible"));
    // NX_INCOMPAT_FUSION : conteneur réparti sur un disque SSD et un disque dur.
    if le64(b, 64) & 0x100 != 0 {
        push(&mut r, "Fusion Drive", tr!("oui", "yes"));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(rows: &'a Rows, k: &str) -> Option<&'a str> {
        rows.iter().find(|r| r.0 == k).map(|r| r.1.as_str())
    }

    #[test]
    fn secteur_ntfs_a_cluster_code_en_puissance() {
        let mut b = vec![0u8; 512];
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 0xF4; // 2^12 secteurs par cluster
        b[40..48].copy_from_slice(&(1u64 << 24).to_le_bytes());
        b[64] = 0xF6; // 2^10 octets par enregistrement
        b[68] = 1;
        b[72..80].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
        let r = ntfs(&b);
        assert_eq!(get(&r, "Secteurs par cluster"), Some("4\u{a0}096"));
        assert_eq!(get(&r, "Taille de cluster"), Some("2\u{a0}097\u{a0}152 octets (2,0 Mio)"));
        assert_eq!(get(&r, "Enregistrement de la MFT"), Some("1\u{a0}024 octets (1,0 Kio)"));
        assert_eq!(get(&r, "Enregistrement d'index"), Some("2\u{a0}097\u{a0}152 octets (2,0 Mio)"));
        assert_eq!(get(&r, "Numéro de série"), Some("0123456789ABCDEF (Windows en montre la fin : 89AB-CDEF)"));
        assert!(ntfs(&[0u8; 512]).is_empty());

        // 0x80 : 128 secteurs, clusters de 64 Kio (« format /A:64K »), comme l'analyse du volume.
        b[13] = 0x80;
        let r = ntfs(&b);
        assert_eq!(get(&r, "Secteurs par cluster"), Some("128"));
        assert_eq!(get(&r, "Taille de cluster"), Some("65\u{a0}536 octets (64,0 Kio)"));
        assert_eq!(get(&r, "Clusters"), Some("131\u{a0}072"));
        assert_eq!(get(&r, "Enregistrement d'index"), Some("65\u{a0}536 octets (64,0 Kio)"));
    }

    /// Secteur d'amorçage piégé : aucune panique, la valeur brute est montrée
    /// et rien n'en est déduit. 0xC1 donnait 2^63 secteurs par cluster, et
    /// la multiplication par la taille de secteur débordait.
    #[test]
    fn secteur_ntfs_piege() {
        let mut b = vec![0u8; 512];
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[40..48].copy_from_slice(&2048u64.to_le_bytes());
        b[64] = 0x7F;
        b[68] = 0x80;
        for raw in [0x00u8, 0x81, 0xC1, 0xC9, 0xCA, 0xE0] {
            b[13] = raw;
            let r = ntfs(&b);
            assert_eq!(get(&r, "Secteurs par cluster"), Some(format!("valeur 0x{raw:02X} incohérente").as_str()));
            assert_eq!(get(&r, "Taille de cluster"), None);
            assert_eq!(get(&r, "Clusters"), None);
            assert_eq!(get(&r, "Enregistrement de la MFT"), Some("127 cluster(s), de taille inconnue"));
            assert_eq!(get(&r, "Enregistrement d'index"), Some("valeur 0x80 incohérente"));
            assert_eq!(get(&r, "Secteurs du volume"), Some("2\u{a0}048"));
        }
        // Toutes les valeurs de l'octet, avec la plus grande taille de secteur : jamais de panique.
        b[11..13].copy_from_slice(&u16::MAX.to_le_bytes());
        for raw in 0..=255u8 {
            b[13] = raw;
            for rec in [0x01u8, 0x7F, 0x80, 0xE1, 0xFF] {
                b[64] = rec;
                let _ = ntfs(&b);
            }
        }
    }

    #[test]
    fn dates_et_textes() {
        assert_eq!(hfs_date(2_082_844_800 + 86_400, false), "1970-01-02 00:00:00 UTC");
        assert_eq!(iso_date(b"2024031512304500\x08"), "2024-03-15 12:30:45 (UTC+02:00)");
        assert_eq!(iso_date(b"0000000000000000\x00"), "");
        assert_eq!(text(b"AB\0\0  "), "AB");
        assert_eq!(serial32(0x1A2B_3C4D), "1A2B-3C4D");
        assert_eq!(uuid(&[0u8; 16]), "");
    }
}

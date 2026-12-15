//! Raccourcis Windows (« Shell Link », .lnk), d'après [MS-SHLLINK] : dates
//! de la cible au moment du raccourci, taille, chemin (LinkInfo ou liste
//! d'éléments), volume (type, numéro de série, nom), partage réseau,
//! arguments, et bloc de suivi (nom NetBIOS et adresse MAC de la machine
//! d'origine).

use super::shellitem;
use super::{filetime, le16, le32, le64};

pub const CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];

#[derive(Clone, Debug, Default)]
pub struct Link {
    pub target: String,
    pub created: Option<i64>,
    pub accessed: Option<i64>,
    pub modified: Option<i64>,
    pub size: u32,
    pub attributes: u32,
    pub arguments: String,
    pub working_dir: String,
    pub relative: String,
    pub description: String,
    pub icon: String,
    /// « fixe », « amovible », « réseau »…
    pub drive_type: String,
    pub drive_serial: Option<u32>,
    pub volume_label: String,
    pub network_share: String,
    /// Nom NetBIOS de la machine où la cible a été vue (bloc de suivi).
    pub machine: String,
    /// Adresse MAC tirée de l'identifiant d'objet de la cible (UUID v1).
    pub mac: String,
    /// Référence MFT de la cible, tirée de la liste d'éléments.
    pub mft: Option<(u64, u16)>,
}

fn drive_type(t: u32) -> &'static str {
    match t {
        2 => tr!("amovible", "removable"),
        3 => tr!("fixe", "fixed"),
        4 => tr!("réseau", "network"),
        5 => "CD-ROM",
        6 => tr!("disque virtuel (RAM)", "virtual disk (RAM)"),
        _ => tr!("inconnu", "unknown"),
    }
}

/// Chaîne à cette position : UTF-16 ou octets, arrêtée au premier nul.
fn str_at(b: &[u8], at: usize, wide: bool) -> String {
    let s = b.get(at..).unwrap_or_default();
    if wide {
        super::utf16z(s)
    } else {
        super::ansiz(s)
    }
}

pub fn is_lnk(b: &[u8]) -> bool {
    b.len() >= 0x4C && le32(b, 0) == 0x4C && b[4..20] == CLSID
}

pub fn parse(b: &[u8]) -> Result<Link, String> {
    if !is_lnk(b) {
        return Err(tr!("en-tête de raccourci absent", "shortcut header missing").into());
    }
    let flags = le32(b, 0x14);
    let mut l = Link {
        attributes: le32(b, 0x18),
        created: filetime(le64(b, 0x1C)),
        accessed: filetime(le64(b, 0x24)),
        modified: filetime(le64(b, 0x2C)),
        size: le32(b, 0x34),
        ..Default::default()
    };
    let mut pos = 0x4C;
    let mut idlist_path = String::new();
    if flags & 0x1 != 0 {
        let n = le16(b, pos) as usize;
        let items = shellitem::parse_list(b.get(pos + 2..pos + 2 + n).unwrap_or_default());
        idlist_path = shellitem::path(&items);
        l.mft = items.last().and_then(|i| i.mft);
        pos += 2 + n;
    }
    if flags & 0x2 != 0 {
        let info = b.get(pos..).unwrap_or_default();
        let size = le32(info, 0) as usize;
        let info = info.get(..size.min(info.len())).unwrap_or_default();
        let header = le32(info, 4) as usize;
        let iflags = le32(info, 8);
        let (vol_off, base_off, net_off, suffix_off) = (le32(info, 12) as usize, le32(info, 16) as usize, le32(info, 20) as usize, le32(info, 24) as usize);
        let (base_u, suffix_u) = if header >= 0x24 { (le32(info, 28) as usize, le32(info, 32) as usize) } else { (0, 0) };
        let mut base = String::new();
        if iflags & 1 != 0 {
            if let Some(v) = info.get(vol_off..) {
                l.drive_type = drive_type(le32(v, 4)).into();
                l.drive_serial = Some(le32(v, 8));
                let label_off = le32(v, 12) as usize;
                l.volume_label = if label_off == 0x14 { str_at(v, le32(v, 16) as usize, true) } else { str_at(v, label_off, false) };
            }
            base = if base_u != 0 { str_at(info, base_u, true) } else { str_at(info, base_off, false) };
        }
        if iflags & 2 != 0 {
            if let Some(n) = info.get(net_off..) {
                let net_name_off = le32(n, 8) as usize;
                let unicode = le32(n, 8) > 0x14 && n.len() >= 0x1C;
                l.network_share = if unicode { str_at(n, le32(n, 0x14) as usize, true) } else { str_at(n, net_name_off, false) };
                if l.network_share.is_empty() {
                    l.network_share = str_at(n, net_name_off, false);
                }
            }
        }
        let suffix = if suffix_u != 0 { str_at(info, suffix_u, true) } else { str_at(info, suffix_off, false) };
        l.target = if !base.is_empty() {
            format!("{base}{suffix}")
        } else if !l.network_share.is_empty() {
            if suffix.is_empty() {
                l.network_share.clone()
            } else {
                format!("{}\\{suffix}", l.network_share.trim_end_matches('\\'))
            }
        } else {
            String::new()
        };
        pos += size;
    }
    let wide = flags & 0x80 != 0;
    for (bit, slot) in [(0x4u32, 0usize), (0x8, 1), (0x10, 2), (0x20, 3), (0x40, 4)] {
        if flags & bit == 0 {
            continue;
        }
        let count = le16(b, pos) as usize;
        let bytes = if wide { count * 2 } else { count };
        let raw = b.get(pos + 2..pos + 2 + bytes).unwrap_or_default();
        let s = if wide { String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { raw.iter().map(|&c| c as char).collect() };
        match slot {
            0 => l.description = s,
            1 => l.relative = s,
            2 => l.working_dir = s,
            3 => l.arguments = s,
            _ => l.icon = s,
        }
        pos += 2 + bytes;
    }
    // Blocs de données supplémentaires.
    let mut env = String::new();
    while pos + 8 <= b.len() {
        let size = le32(b, pos) as usize;
        if size < 8 || pos + size > b.len() {
            break;
        }
        let blk = &b[pos..pos + size];
        match le32(blk, 4) {
            0xA000_0003 if size >= 0x60 => {
                l.machine = super::ansiz(&blk[16..32]);
                // Identifiant d'objet de la cible (UUID de version 1) : ses 6 derniers octets sont l'adresse MAC.
                let file_droid = &blk[48..64];
                if file_droid[7] >> 4 == 1 {
                    l.mac = file_droid[10..16].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":");
                }
            }
            0xA000_0001 if size >= 0x314 => {
                env = super::utf16z(&blk[0x10C..0x314]);
                if env.is_empty() {
                    env = super::ansiz(&blk[8..0x10C]);
                }
            }
            _ => {}
        }
        pos += size;
    }
    if l.target.is_empty() {
        l.target = if !idlist_path.is_empty() { idlist_path } else if !env.is_empty() { env } else { l.relative.clone() };
    }
    Ok(l)
}

/// Raccourcis concaténés (listes CustomDestinations-ms) : chacun commence par l'en-tête LNK.
pub fn scan_concatenated(b: &[u8]) -> Vec<Link> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let head = [0x4C, 0, 0, 0];
    while let Some(p) = b[at..].windows(20).position(|w| w[..4] == head && w[4..20] == CLSID) {
        let start = at + p;
        if let Ok(l) = parse(&b[start..]) {
            out.push(l);
        }
        at = start + 0x4C;
        if out.len() > 10_000 {
            break;
        }
    }
    out
}

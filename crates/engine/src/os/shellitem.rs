//! Éléments de l'espace de noms de l'Explorateur Windows (« shell items ») et
//! leurs listes (PIDL) : ShellBags, raccourcis LNK, listes MRU des boîtes de
//! dialogue (ComDlg32), RecentDocs.
//!
//! D'après la description publiée du format (projet libfwsi). Les types
//! courants sont décodés : dossier racine (GUID), lecteur, fichier ou dossier
//! (avec son bloc d'extension 0xBEEF0004 : nom long, dates, référence MFT),
//! emplacement réseau, URI, élément délégué (« CFSF »). Les autres sont
//! nommés par leur type.

use super::{guid, le16, le32, le64};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Item {
    /// « Dossier », « Fichier », « Lecteur », « Dossier spécial »…
    pub kind: &'static str,
    pub name: String,
    pub modified: Option<i64>,
    pub created: Option<i64>,
    pub accessed: Option<i64>,
    /// Référence MFT (numéro d'enregistrement, séquence) du bloc d'extension.
    pub mft: Option<(u64, u16)>,
}

/// Date et heure FAT (date puis heure, en UTC dans les éléments) en secondes Unix.
pub fn fat_datetime(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let (y, m, d) = (1980 + (date >> 9) as i64, ((date >> 5) & 0xF) as i64, (date & 0x1F) as i64);
    let (h, mi, s) = ((time >> 11) as i64, ((time >> 5) & 0x3F) as i64, ((time & 0x1F) * 2) as i64);
    super::civil(y, m, d, h, mi, s)
}

fn fat_at(b: &[u8], o: usize) -> Option<i64> {
    (b.len() >= o + 4).then(|| fat_datetime(le16(b, o), le16(b, o + 2))).flatten()
}

/// Nom des dossiers spéciaux et dossiers connus les plus courants.
pub fn folder_name(g: &str) -> Option<&'static str> {
    Some(match g.to_ascii_uppercase().as_str() {
        "{20D04FE0-3AEA-1069-A2D8-08002B30309D}" => tr!("Poste de travail", "My Computer"),
        "{450D8FBA-AD25-11D0-98A8-0800361B1103}" => tr!("Mes documents", "My Documents"),
        "{59031A47-3F72-44A7-89C5-5595FE6B30EE}" => tr!("Dossier de l'utilisateur", "User folder"),
        "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}" => tr!("Réseau", "Network"),
        "{208D2C60-3AEA-1069-A2D7-08002B30309D}" => tr!("Voisinage réseau", "Network Neighborhood"),
        "{21EC2020-3AEA-1069-A2DD-08002B30309D}" => tr!("Panneau de configuration", "Control Panel"),
        "{26EE0668-A00A-44D7-9371-BEB064C98683}" => tr!("Panneau de configuration", "Control Panel"),
        "{645FF040-5081-101B-9F08-00AA002F954E}" => tr!("Corbeille", "Trash"),
        "{031E4825-7B94-4DC3-B131-E946B44C8DD5}" => tr!("Bibliothèques", "Libraries"),
        "{679F85CB-0220-4080-B29B-5540CC05AAB6}" => tr!("Accès rapide", "Quick access"),
        "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}" => tr!("Bureau", "Desktop"),
        "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}" | "{D3162B92-9365-467A-956B-92703ACA08AF}" => "Documents",
        "{374DE290-123F-4565-9164-39C4925E467B}" | "{088E3905-0323-4B02-9826-5D99428E115F}" => tr!("Téléchargements", "Downloads"),
        "{4BD8D571-6D19-48D3-BE97-422220080E43}" | "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}" | "{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}" => tr!("Musique", "Music"),
        "{33E28130-4E1E-4676-835A-98395C3BC3BB}" | "{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}" | "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}" => "Images",
        "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}" | "{A0953C92-50DC-43BF-BE83-3742FED03C9C}" | "{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}" => tr!("Vidéos", "Videos"),
        "{018D5C66-4533-4307-9B53-224DE2ED1FE6}" => "OneDrive",
        "{5E6C858F-0E22-4760-9AFE-EA3317B67173}" => tr!("Profil de l'utilisateur", "User profile"),
        "{E17D4FC0-5564-11D1-83F2-00A0C90DC849}" | "{9343812E-1C37-4A49-A12E-4B2D810D956B}" => tr!("Résultats de recherche", "Search results"),
        "{871C5380-42A0-1069-A2EA-08002B30309D}" => "Internet Explorer",
        "{ED228FDF-9EA8-4870-83B1-96B02CFE0D52}" => tr!("Jeux", "Games"),
        "{2227A280-3AEA-1069-A2DE-08002B30309D}" => tr!("Imprimantes", "Printers"),
        "{7007ACC7-3202-11D1-AAD2-00805FC1270E}" => tr!("Connexions réseau", "Network connections"),
        "{35786D3C-B075-49B9-88DD-029876E11C01}" => tr!("Appareils portables", "Portable devices"),
        "{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}" => tr!("Documents (bibliothèque)", "Documents (library)"),
        "{F3CE0F7C-4901-4ACC-8648-D5D44B04EF8F}" => tr!("Dossier de l'utilisateur", "User folder"),
        "{4234D49B-0245-4DF3-B780-3893943456E1}" => "Applications",
        "{1F3427C8-5C10-4210-AA03-2EE45287D668}" => tr!("Dossiers de l'utilisateur", "User folders"),
        "{DFFACDC5-679F-4156-8947-C5C76BC0B67F}" => tr!("Fichiers de l'utilisateur", "User files"),
        _ => return None,
    })
}

fn guid_name(b: &[u8]) -> String {
    let g = guid(b);
    folder_name(&g).map(str::to_string).unwrap_or(g)
}

/// Bloc d'extension 0xBEEF0004 : nom long, création, accès, référence MFT.
fn beef0004(it: &mut Item, b: &[u8]) {
    let Some(sig) = b.windows(4).position(|w| w == [0x04, 0x00, 0xEF, 0xBE]) else { return };
    let Some(at) = sig.checked_sub(4) else { return };
    let e = &b[at..];
    let size = le16(e, 0) as usize;
    let version = le16(e, 2);
    if size < 0x14 || size > e.len() || version < 3 {
        return;
    }
    let e = &e[..size];
    it.created = fat_at(e, 8);
    it.accessed = fat_at(e, 12);
    let name_at = match version {
        3..=6 => 0x14,
        7 => 0x26,
        8 => 0x2A,
        _ => 0x2E,
    };
    if version >= 7 && e.len() >= 0x1C {
        let r = le64(e, 0x14);
        let (rec, seq) = (r & 0xFFFF_FFFF_FFFF, (r >> 48) as u16);
        if rec != 0 {
            it.mft = Some((rec, seq));
        }
    }
    if let Some(n) = e.get(name_at..e.len().saturating_sub(2)) {
        let long = super::utf16z(n);
        if !long.is_empty() && long.chars().all(|c| !c.is_control()) {
            it.name = long;
        }
    }
}

/// Un élément, taille comprise (les deux premiers octets).
pub fn parse_item(b: &[u8]) -> Item {
    let mut it = Item::default();
    if b.len() < 3 {
        it.kind = tr!("Élément vide", "Empty item");
        return it;
    }
    let t = b[2];
    match t {
        0x1F => {
            it.kind = tr!("Dossier spécial", "Special folder");
            let drive = b.get(..b.len().min(40)).and_then(|h| h.windows(3).position(|w| w[0].is_ascii_uppercase() && w[1] == b':' && w[2] == b'\\'));
            if b.len() > 20 && le32(b, 6) == 0x23A3_DFD5 {
                // Vue de propriétés (recherche, appareil portable…).
                it.name = tr!("[vue de propriétés]", "[property view]").into();
            } else if let (true, Some(i)) = (b.len() > 20, drive) {
                // Lecteur présenté par un dossier délégué (Windows 10).
                it.kind = tr!("Lecteur", "Drive");
                it.name = format!("{}:", b[i] as char);
            } else {
                it.name = b.get(4..20).map(guid_name).unwrap_or_default();
            }
        }
        0x20..=0x2F => {
            it.kind = tr!("Lecteur", "Drive");
            if t == 0x2E {
                it.name = b.get(4..20).map(guid_name).unwrap_or_default();
                it.kind = tr!("Dossier spécial", "Special folder");
            } else if t & 1 != 0 || b.get(3).is_some_and(|c| c.is_ascii_alphabetic()) {
                it.name = super::ansiz(b.get(3..23).unwrap_or_default()).trim_end_matches('\\').to_string();
            }
        }
        0x30..=0x3F => {
            it.kind = if t & 0x01 != 0 { tr!("Dossier", "Folder") } else if t & 0x02 != 0 { tr!("Fichier", "File") } else { tr!("Fichier ou dossier", "File or folder") };
            it.modified = fat_at(b, 8);
            let unicode = t & 0x04 != 0;
            let rest = b.get(14..).unwrap_or_default();
            it.name = if unicode { super::utf16z(rest) } else { super::ansiz(rest) };
            beef0004(&mut it, b);
        }
        0x40..=0x4F => {
            it.kind = tr!("Emplacement réseau", "Network location");
            it.name = super::ansiz(b.get(5..).unwrap_or_default());
        }
        0x61 => {
            it.kind = tr!("Adresse (URI)", "Address (URI)");
            // L'adresse suit un en-tête de taille variable, en UTF-16 ou en octets.
            let ascii = b.split(|c| !c.is_ascii_graphic()).filter(|r| r.windows(3).any(|w| w == b"://")).max_by_key(|r| r.len()).map(|r| String::from_utf8_lossy(r).into_owned());
            it.name = ascii.or_else(|| longest_utf16(b)).unwrap_or_default();
        }
        0x71 => {
            it.kind = tr!("Panneau de configuration", "Control Panel");
            it.name = b.get(14..30).map(guid_name).unwrap_or_default();
        }
        0x74 => {
            it.kind = tr!("Dossier", "Folder");
            // Élément délégué « CFSF » : un élément de fichier enveloppé.
            if b.get(6..10) == Some(b"CFSF") {
                if let Some(inner) = b.get(10..) {
                    let ty = inner.get(2).copied().unwrap_or(0);
                    it.kind = if ty & 0x02 != 0 && ty & 0x01 == 0 { tr!("Fichier", "File") } else { tr!("Dossier", "Folder") };
                    it.modified = fat_at(inner, 8);
                    it.name = super::ansiz(inner.get(14..).unwrap_or_default());
                }
                beef0004(&mut it, b);
            }
        }
        _ => {
            it.kind = tr!("Élément", "Item");
            // Appareils portables (MTP) et autres : la plus longue chaîne UTF-16 lisible.
            it.name = longest_utf16(b).unwrap_or_else(|| format!("[type {t:#04x}]"));
        }
    }
    it
}

fn longest_utf16(b: &[u8]) -> Option<String> {
    let mut best = String::new();
    for start in [0usize, 1] {
        let units: Vec<u16> = b.get(start..)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        for run in units.split(|&u| u == 0) {
            if run.len() >= 3 && run.iter().all(|&u| (0x20..0xD800).contains(&u)) {
                let s = String::from_utf16_lossy(run);
                if s.chars().count() > best.chars().count() {
                    best = s;
                }
            }
        }
    }
    (!best.is_empty()).then_some(best)
}

/// Liste d'éléments (PIDL), jusqu'à l'élément de taille nulle.
pub fn parse_list(b: &[u8]) -> Vec<Item> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= b.len() && out.len() < 128 {
        let size = le16(b, pos) as usize;
        if size < 3 || pos + size > b.len() {
            break;
        }
        out.push(parse_item(&b[pos..pos + size]));
        pos += size;
    }
    out
}

/// Chemin lisible d'une suite d'éléments : « C:\Users\bob\Documents ».
pub fn path(items: &[Item]) -> String {
    let mut s = String::new();
    for (i, it) in items.iter().enumerate() {
        let next_is_drive = items.get(i + 1).is_some_and(|n| n.kind == tr!("Lecteur", "Drive"));
        if it.kind == tr!("Dossier spécial", "Special folder") && it.name == tr!("Poste de travail", "My Computer") && next_is_drive {
            continue;
        }
        if it.kind == tr!("Lecteur", "Drive") {
            s = it.name.clone();
            continue;
        }
        if !s.is_empty() && !s.ends_with('\\') {
            s.push('\\');
        }
        s.push_str(&it.name);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_fat() {
        // 2019-04-15 09:20:00 : date 0x4E8F, heure 0x4A80.
        assert_eq!(super::super::when(fat_datetime(0x4E8F, 0x4A80)), "2019-04-15 09:20:00");
        assert_eq!(fat_datetime(0, 0), None);
    }

    #[test]
    fn chemin() {
        let mut list = Vec::new();
        let mut root = vec![0x14, 0x00, 0x1F, 0x50];
        root.extend_from_slice(&[0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D]);
        list.extend_from_slice(&root);
        let mut drive = vec![0x19, 0x00, 0x2F];
        drive.extend_from_slice(b"C:\\");
        drive.resize(0x19, 0);
        list.extend_from_slice(&drive);
        let mut dir = vec![0u8; 14];
        dir[2] = 0x31;
        dir.extend_from_slice(b"Users\0");
        let n = dir.len() as u16;
        dir[..2].copy_from_slice(&n.to_le_bytes());
        list.extend_from_slice(&dir);
        list.extend_from_slice(&[0, 0]);
        let items = parse_list(&list);
        assert_eq!(items.len(), 3);
        assert_eq!(path(&items), "C:\\Users");
    }
}

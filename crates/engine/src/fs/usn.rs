//! Journal des modifications NTFS (`$Extend/$UsnJrnl:$J`) : chaque création,
//! renommage, écriture ou effacement de fichier y laisse un enregistrement
//! daté, souvent bien après que le fichier a disparu de la MFT.
//!
//! Le flux est clairsemé : sa partie ancienne est rendue au volume et se lit
//! comme des zéros. Les enregistrements (versions 2 et 3) sont lus à la suite,
//! chacun validé avant d'être retenu.

use std::collections::HashMap;

use crate::catalog::{le16, le32, le64, utf16le, Stamp, Volume};

/// Un enregistrement du journal.
#[derive(Clone, Debug)]
pub struct UsnRecord {
    pub usn: i64,
    pub time: Stamp,
    pub name: String,
    /// Numéro d'enregistrement MFT du fichier, et de son dossier parent.
    pub file: u64,
    pub parent: u64,
    pub reasons: u32,
    pub attributes: u32,
}

/// Motifs d'un enregistrement, en clair.
pub fn reasons_text(r: u32) -> String {
    fn names() -> [(u32, &'static str); 21] {
        [
        (0x0000_0001, tr!("données écrasées", "data overwritten")),
        (0x0000_0002, tr!("données ajoutées", "data extended")),
        (0x0000_0004, tr!("données tronquées", "data truncated")),
        (0x0000_0010, tr!("flux nommé écrasé", "named stream overwritten")),
        (0x0000_0020, tr!("flux nommé étendu", "named stream extended")),
        (0x0000_0040, tr!("flux nommé tronqué", "named stream truncated")),
        (0x0000_0100, tr!("création", "creation")),
        (0x0000_0200, tr!("effacement", "deletion")),
        (0x0000_0400, tr!("attributs étendus modifiés", "extended attributes changed")),
        (0x0000_0800, tr!("sécurité modifiée", "security changed")),
        (0x0000_1000, tr!("renommage (ancien nom)", "rename (old name)")),
        (0x0000_2000, tr!("renommage (nouveau nom)", "rename (new name)")),
        (0x0000_4000, tr!("indexation modifiée", "indexing changed")),
        (0x0000_8000, tr!("attributs modifiés", "attributes changed")),
        (0x0001_0000, tr!("lien physique modifié", "hard link changed")),
        (0x0002_0000, tr!("compression modifiée", "compression changed")),
        (0x0004_0000, tr!("chiffrement modifié", "encryption changed")),
        (0x0008_0000, tr!("identifiant d'objet modifié", "object identifier changed")),
        (0x0010_0000, tr!("point d'analyse modifié", "reparse point changed")),
        (0x0020_0000, tr!("flux nommé modifié", "named stream changed")),
        (0x8000_0000, tr!("fermeture", "close")),
    ]
    }
    let v: Vec<&str> = names().iter().filter(|(b, _)| r & b != 0).map(|(_, n)| *n).collect();
    if v.is_empty() {
        format!("{r:#010x}")
    } else {
        v.join(", ")
    }
}

/// Au plus tant d'enregistrements retenus (un journal en compte souvent des millions).
pub const MAX_RECORDS: usize = 5_000_000;

/// Lit le journal d'un volume NTFS. `None` : pas de journal.
pub fn records(vol: &Volume) -> Option<Vec<UsnRecord>> {
    let id = vol.catalog.find_path("/$Extend/$UsnJrnl:$J")?;
    let len = vol.data_len(id);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    // Tampon glissant : un enregistrement peut chevaucher deux lectures.
    let mut carry: Vec<u8> = Vec::new();
    while pos < len && out.len() < MAX_RECORDS {
        let n = vol.read_node(id, pos, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        pos += n as u64;
        let mut i = 0usize;
        while i + 60 <= carry.len() {
            let rlen = le32(&carry, i) as usize;
            if rlen == 0 {
                // Zone vide (début creux du journal, fin de page) : saut direct au
                // prochain octet non nul, ramené au multiple de 8 qui le précède.
                match carry[i..].iter().position(|&b| b != 0) {
                    Some(k) => i += (k / 8).max(1) * 8,
                    None => i = carry.len() & !7,
                }
                continue;
            }
            let major = le16(&carry, i + 4);
            if !(60..=65536).contains(&rlen) || !rlen.is_multiple_of(8) || !matches!(major, 2 | 3) {
                i += 8;
                continue;
            }
            if i + rlen > carry.len() {
                break; // la suite est dans la lecture suivante
            }
            let r = &carry[i..i + rlen];
            let parsed = match major {
                2 => {
                    let (name_len, name_off) = (le16(r, 56) as usize, le16(r, 58) as usize);
                    (name_off + name_len <= rlen && name_off >= 60).then(|| UsnRecord {
                        file: le64(r, 8) & 0xFFFF_FFFF_FFFF,
                        parent: le64(r, 16) & 0xFFFF_FFFF_FFFF,
                        usn: le64(r, 24) as i64,
                        time: Stamp::from_filetime(le64(r, 32)).unwrap_or(Stamp::secs(0)),
                        reasons: le32(r, 40),
                        attributes: le32(r, 52),
                        name: utf16le(&r[name_off..name_off + name_len]),
                    })
                }
                _ => {
                    // Version 3 : références sur 128 bits ; les 48 premiers bits portent le numéro MFT.
                    let (name_len, name_off) = (le16(r, 72) as usize, le16(r, 74) as usize);
                    (rlen >= 76 && name_off + name_len <= rlen && name_off >= 76).then(|| UsnRecord {
                        file: le64(r, 8) & 0xFFFF_FFFF_FFFF,
                        parent: le64(r, 24) & 0xFFFF_FFFF_FFFF,
                        usn: le64(r, 40) as i64,
                        time: Stamp::from_filetime(le64(r, 48)).unwrap_or(Stamp::secs(0)),
                        reasons: le32(r, 56),
                        attributes: le32(r, 68),
                        name: utf16le(&r[name_off..name_off + name_len]),
                    })
                }
            };
            match parsed {
                // Un enregistrement plausible : USN positif, date entre 1990 et 2100, nom lisible.
                Some(rec) if rec.usn >= 0 && (631_152_000..4_102_444_800).contains(&rec.time.secs) && !rec.name.is_empty() => {
                    out.push(rec);
                    i += rlen;
                }
                _ => i += 8,
            }
        }
        carry.drain(..i.min(carry.len()));
        // Rien d'exploitable gardé indéfiniment.
        if carry.len() > 1 << 21 {
            carry.clear();
        }
    }
    Some(out)
}

/// Chemin du dossier parent d'un enregistrement, d'après la MFT lue : les
/// numéros d'enregistrement sont ceux de `Node::fs_ref`.
pub fn parent_paths(vol: &Volume) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    for (id, n) in vol.catalog.nodes.iter().enumerate().skip(1) {
        if n.is_dir && n.flags & crate::catalog::F_HARDLINK == 0 {
            map.entry(n.fs_ref).or_insert_with(|| vol.catalog.path(id as u32));
        }
    }
    map.insert(5, "/".into());
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enregistrements_lus_apres_une_zone_vide() {
        use crate::catalog::{Catalog, DataLoc, Node, Status, Volume, ROOT};
        use crate::volume::FsKind;
        use std::sync::Arc;
        // Un enregistrement version 2 pour « rapport.docx », créé puis fermé.
        let name: Vec<u8> = "rapport.docx".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let rlen = (60 + name.len()).next_multiple_of(8);
        let mut r = vec![0u8; rlen];
        r[0..4].copy_from_slice(&(rlen as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&(0x0001_0000_0000_0040u64).to_le_bytes()); // séquence 1, enregistrement 64
        r[16..24].copy_from_slice(&5u64.to_le_bytes());
        r[24..32].copy_from_slice(&4096i64.to_le_bytes());
        r[32..40].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes()); // 2022
        r[40..44].copy_from_slice(&0x8000_0100u32.to_le_bytes());
        r[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        r[60..60 + name.len()].copy_from_slice(&name);
        let mut data = vec![0u8; 4096];
        data.extend(&r);
        let mut cat = Catalog::new();
        let ext = cat.add(Node::dir(ROOT, "$Extend", Status::Allocated));
        let mut j = Node::dir(ext, "$UsnJrnl:$J", Status::Allocated);
        j.is_dir = false;
        j.size = data.len() as u64;
        j.data = DataLoc::Inline(Arc::from(data));
        cat.add(j);
        cat.finish();
        let src: crate::source::Source = Arc::new(crate::source::MemSource(Arc::from(Vec::new())));
        let vol = Volume {
            index: 0, naming: Default::default(),
            offset: 0,
            len: 0,
            part_type: String::new(),
            part_name: String::new(),
            fs: FsKind::Ntfs,
            label: String::new(),
            cluster_size: 4096,
            source: src,
            catalog: cat,
            free_runs: Arc::from(Vec::new()),
            notes: Vec::new(),
            external: None,
            encryption: None,
            container: None,
            unlock: None,
            params: Vec::new(),
        };
        let recs = records(&vol).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "rapport.docx");
        assert_eq!((recs[0].file, recs[0].parent, recs[0].usn), (64, 5, 4096));
        assert_eq!(reasons_text(recs[0].reasons), "création, fermeture");
    }

    #[test]
    fn motifs_en_clair() {
        assert_eq!(reasons_text(0x8000_0100), "création, fermeture");
        assert_eq!(reasons_text(0x0000_0200), "effacement");
    }
}

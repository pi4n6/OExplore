//! Ce que la preuve dit du disque : taille de secteur (logique et physique),
//! géométrie CHS (cylindres, têtes, secteurs par piste), et quelques
//! paramètres propres au format (type de support, compression d'un E01…).
//!
//! Rien n'est deviné. Chaque valeur vient de la preuve (section « volume »
//! d'un E01, pied d'un VHD, descripteur d'un VMDK, en-tête d'un VDI,
//! métadonnées d'un VHDX, adresses CHS de la table MBR) ou du support lu en
//! direct (pilote, noyau), et dit d'où elle vient. Une image brute sans table
//! MBR n'a pas de géométrie : rien n'est alors affiché, plutôt qu'une valeur
//! de convention (255 têtes, 63 secteurs par piste) présentée comme relevée.

use crate::catalog::{fmt_size, le32};

/// Géométrie CHS : cylindres, têtes par cylindre, secteurs par piste.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chs {
    pub cylinders: u64,
    pub heads: u32,
    pub sectors_per_track: u32,
}

impl Chs {
    /// `None` si l'une des trois valeurs est nulle : la source n'en dit rien.
    pub fn new(cylinders: u64, heads: u32, sectors_per_track: u32) -> Option<Chs> {
        (cylinders > 0 && heads > 0 && sectors_per_track > 0).then_some(Chs { cylinders, heads, sectors_per_track })
    }

    /// Secteurs que la géométrie décrit.
    pub fn sectors(&self) -> u64 {
        self.cylinders.saturating_mul(self.heads as u64).saturating_mul(self.sectors_per_track as u64)
    }

    /// Vrai si la géométrie reste dans les limites de l'adressage CHS que les
    /// formats emploient : au plus `MAX_HEADS` têtes et `MAX_SECTORS_PER_TRACK`
    /// secteurs par piste. Au-delà (format piégé ou abîmé), les valeurs sont
    /// montrées telles quelles, mais rien n'en est déduit.
    pub fn plausible(&self) -> bool {
        self.heads <= MAX_HEADS && self.sectors_per_track <= MAX_SECTORS_PER_TRACK
    }
}

/// Têtes au plus : 255 pour le BIOS, 256 dans certaines conventions.
pub const MAX_HEADS: u32 = 256;
/// Secteurs par piste au plus : 63 pour le BIOS, 255 dans le pied d'un VHD
/// de plus de 127 Gio (16 têtes, 255 secteurs).
pub const MAX_SECTORS_PER_TRACK: u32 = 255;

/// Ce que l'on sait du disque, chaque valeur avec sa source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Disk {
    /// Taille d'un secteur logique, en octets, et d'où elle vient.
    pub sector: Option<(u32, String)>,
    /// Taille d'un secteur physique, quand le support ou le format la donne.
    pub physical_sector: Option<u32>,
    /// Géométrie CHS, et d'où elle vient.
    pub chs: Option<(Chs, String)>,
    /// Autres paramètres du support : type de média, compression…
    pub params: Vec<(String, String)>,
}

impl Disk {
    /// Taille de secteur acceptable : puissance de deux de 512 à 64 Kio.
    pub fn valid_sector(n: u64) -> bool {
        n.is_power_of_two() && (512..=65536).contains(&n)
    }

    /// Fixe la taille de secteur si elle est plausible et pas encore connue.
    pub fn set_sector(&mut self, n: u64, source: &str) {
        if self.sector.is_none() && Disk::valid_sector(n) {
            self.sector = Some((n as u32, source.to_string()));
        }
    }

    /// Fixe la géométrie si elle est complète et pas encore connue.
    pub fn set_chs(&mut self, chs: Option<Chs>, source: &str) {
        if self.chs.is_none() {
            if let Some(c) = chs {
                self.chs = Some((c, source.to_string()));
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.sector.is_none() && self.physical_sector.is_none() && self.chs.is_none() && self.params.is_empty()
    }

    /// Lignes à afficher ; `len` : taille du disque en octets.
    pub fn rows(&self, len: u64) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some((n, source)) = &self.sector {
            out.push((tr!("Taille de secteur", "Sector size").into(), trf!("{} octets ({source})", "{} bytes ({source})", group(*n as u64))));
        }
        if let Some(p) = self.physical_sector {
            out.push((tr!("Secteur physique", "Physical sector").into(), trf!("{} octets", "{} bytes", group(p as u64))));
        }
        if let Some((n, _)) = &self.sector {
            let n = *n as u64;
            let rest = len % n;
            let tail = if rest > 0 { trf!(", plus {rest} octet(s)", ", plus {rest} byte(s)") } else { String::new() };
            out.push((tr!("Secteurs", "Sectors").into(), format!("{}{tail}", group(len / n))));
        }
        if let Some((c, source)) = &self.chs {
            // Les valeurs relevées, telles quelles : c'est ce que dit la preuve.
            out.push((tr!("Cylindres", "Cylinders").into(), group(c.cylinders)));
            out.push((tr!("Têtes", "Heads").into(), group(c.heads as u64)));
            out.push((tr!("Secteurs par piste", "Sectors per track").into(), group(c.sectors_per_track as u64)));
            let mut text = source.clone();
            if !c.plausible() {
                text.push_str(&trf!(
                    " ; valeurs hors des limites de l'adressage CHS ({MAX_HEADS} têtes et {MAX_SECTORS_PER_TRACK} secteurs par piste au plus) : \
                     géométrie incohérente, rien n'en est déduit", "; values outside the limits of CHS addressing ({MAX_HEADS} heads and {MAX_SECTORS_PER_TRACK} sectors per track at most): inconsistent geometry, nothing is deduced from it"
                ));
            } else {
                // L'adressage CHS plafonne vers 8 Gio : au-delà, la géométrie n'est
                // plus qu'une convention, et le disque s'adresse en LBA. Calcul
                // saturé : les cylindres viennent de la preuve, sans borne.
                let unit = self.sector.as_ref().map_or(512, |s| s.0 as u64);
                let covered = c.sectors().saturating_mul(unit);
                let cylinder = (c.heads as u64).saturating_mul(c.sectors_per_track as u64).saturating_mul(unit);
                if covered.saturating_add(cylinder) < len {
                    text.push_str(&trf!(" ; elle décrit {} sur {} : le reste du disque s'adresse en LBA", "; it describes {} of {}: the rest of the disk is addressed in LBA", fmt_size(covered), fmt_size(len)));
                }
            }
            out.push((tr!("Source de la géométrie", "Geometry source").into(), text));
        }
        out.extend(self.params.iter().cloned());
        out
    }
}

/// Nombre avec des espaces insécables entre les milliers : « 30 401 ».
pub fn group(n: u64) -> String {
    // Espace insécable en français, virgule en anglais.
    let sep = if crate::langue::anglais() { ',' } else { '\u{a0}' };
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// Une adresse CHS de la table MBR : (cylindre, tête, secteur).
fn chs_at(e: &[u8]) -> (u64, u32, u32) {
    let c = (((e[1] as u64) & 0xC0) << 2) | e[2] as u64;
    (c, e[0] as u32, (e[1] & 0x3F) as u32)
}

/// Géométrie qu'inscrit la table MBR (`mbr` : les 512 octets du secteur 0)
/// dans les adresses CHS de ses partitions principales. Chaque adresse CHS
/// vérifiable (cylindre < 1023) doit correspondre à l'adresse LBA de la même
/// entrée : LBA = (C × têtes + H) × secteurs par piste + S − 1. La géométrie
/// retenue est la seule qui satisfait toutes ces égalités ; si plusieurs
/// nombres de têtes conviennent (aucune adresse au-delà du premier
/// cylindre), celui qu'impliquent les fins de partition sur une limite de
/// cylindre (1023/254/63 : 255 têtes) l'emporte, sinon rien n'est retenu.
/// Les cylindres découlent de la taille du disque (`total_sectors`). Une
/// table sans adresses CHS (outils récents, disque GPT) ne donne rien.
pub fn chs_from_mbr(mbr: &[u8], total_sectors: u64) -> Option<Chs> {
    if mbr.len() < 512 || mbr[510] != 0x55 || mbr[511] != 0xAA {
        return None;
    }
    let entries: Vec<&[u8]> = (0..4).map(|i| &mbr[446 + i * 16..462 + i * 16]).filter(|e| e[4] != 0 && e[4] != 0xEE && le32(e, 12) > 0).collect();
    // (cylindre, tête, secteur, LBA) des adresses vérifiables.
    let mut pairs = Vec::new();
    let (mut max_h, mut max_s, mut end_h) = (0u32, 1u32, 0u32);
    for e in &entries {
        let (start, count) = (le32(e, 8) as u64, le32(e, 12) as u64);
        let (begin, end) = (chs_at(&e[1..4]), chs_at(&e[5..8]));
        end_h = end_h.max(end.1);
        for ((c, h, s), lba) in [(begin, start), (end, start + count - 1)] {
            max_h = max_h.max(h);
            max_s = max_s.max(s);
            // Au-delà de 1023 cylindres, l'adresse CHS est plafonnée : rien à vérifier.
            if c < 1023 && s >= 1 {
                pairs.push((c, h as u64, s as u64, lba));
            }
        }
    }
    if pairs.is_empty() || max_s > 63 {
        return None;
    }
    let mut found = Vec::new();
    for spt in max_s as u64..=63 {
        for heads in (max_h as u64 + 1).max(1)..=256 {
            if pairs.iter().all(|&(c, h, s, lba)| (c * heads + h) * spt + s - 1 == lba) {
                found.push((heads, spt));
            }
        }
    }
    let (heads, spt) = match found.as_slice() {
        [] => return None,
        [one] => *one,
        many => *many.iter().find(|&&(h, s)| h == end_h as u64 + 1 && many.iter().all(|m| m.1 == s))?,
    };
    Chs::new(total_sectors / (heads * spt), heads as u32, spt as u32)
}

/// Champs de la section « volume » (ou « disk ») d'un E01, sur 94 octets au
/// moins : type de support, blocs, secteurs, géométrie, compression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EwfVolume {
    /// Seconde génération (Ex01) : les mêmes informations, tirées d'autres sections.
    pub second: bool,
    pub media_type: u8,
    pub chunk_count: u32,
    pub sectors_per_chunk: u32,
    pub bytes_per_sector: u32,
    pub sector_count: u64,
    pub chs: Option<Chs>,
    pub media_flags: u8,
    pub compression: u8,
    pub error_granularity: u32,
    pub guid: [u8; 16],
}

impl EwfVolume {
    /// Lit les données de la section (après son descripteur de 76 octets).
    pub fn parse(d: &[u8]) -> Option<EwfVolume> {
        if d.len() < 80 {
            return None;
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&d[64..80]);
        Some(EwfVolume {
            second: false,
            media_type: d[0],
            chunk_count: le32(d, 4),
            sectors_per_chunk: le32(d, 8),
            bytes_per_sector: le32(d, 12),
            sector_count: crate::catalog::le64(d, 16),
            chs: Chs::new(le32(d, 24) as u64, le32(d, 28), le32(d, 32)),
            media_flags: d[36],
            compression: d[52],
            error_granularity: le32(d, 56),
            guid,
        })
    }

    /// Ce que la section dit du disque.
    pub fn disk(&self) -> Disk {
        let mut disk = Disk::default();
        let source = if self.second { tr!("informations du support de l'Ex01", "device information of the Ex01") } else { tr!("section « volume » de l'E01", "“volume” section of the E01") };
        disk.set_sector(self.bytes_per_sector as u64, source);
        disk.set_chs(self.chs, tr!("relevée par l'outil d'acquisition (section « volume » de l'E01)", "recorded by the acquisition tool (“volume” section of the E01)"));
        let media = match self.media_type {
            0x00 => tr!("support amovible", "removable medium"),
            0x01 => tr!("disque fixe", "fixed disk"),
            0x03 => tr!("disque optique", "optical disc"),
            0x0E => tr!("fichiers logiques (L01)", "logical files (L01)"),
            0x10 => tr!("mémoire vive", "memory"),
            _ => "",
        };
        if !media.is_empty() {
            disk.params.push((tr!("Type de support", "Media type").into(), media.into()));
        }
        let mut how = vec![if self.media_flags & 0x02 != 0 { tr!("support physique entier", "whole physical medium") } else { tr!("volume ou partition", "volume or partition") }];
        if self.media_flags & 0x04 != 0 {
            how.push(tr!("bloqueur d'écriture FastBloc", "FastBloc write blocker"));
        }
        if self.media_flags & 0x08 != 0 {
            how.push(tr!("bloqueur d'écriture Tableau", "Tableau write blocker"));
        }
        disk.params.push(("Acquisition".into(), how.join(", ")));
        if self.sectors_per_chunk > 0 && Disk::valid_sector(self.bytes_per_sector as u64) {
            disk.params.push((
                tr!("Blocs de l'E01", "E01 chunks").into(),
                trf!(
                    "{} bloc(s) de {} secteurs ({})", "{} chunk(s) of {} sectors ({})",
                    group(self.chunk_count as u64),
                    self.sectors_per_chunk,
                    fmt_size(self.sectors_per_chunk as u64 * self.bytes_per_sector as u64)
                ),
            ));
        }
        let compression = match self.compression {
            0 => tr!("aucune", "none"),
            1 => tr!("rapide", "fast"),
            2 => tr!("maximale", "best"),
            _ => "",
        };
        if !compression.is_empty() {
            disk.params.push(("Compression".into(), compression.into()));
        }
        if self.error_granularity > 0 {
            disk.params.push((tr!("Granularité des erreurs", "Error granularity").into(), trf!("{} secteur(s)", "{} sector(s)", self.error_granularity)));
        }
        if self.guid.iter().any(|&b| b != 0) {
            disk.params.push((tr!("Identifiant du jeu de segments", "Segment set identifier").into(), guid_text(&self.guid)));
        }
        disk
    }
}

/// GUID au format Microsoft (trois premiers groupes en petit-boutiste).
pub fn guid_text(g: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10..].iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// Valeur d'une clé `ddb.…` du descripteur d'un VMDK : `ddb.geometry.heads = "16"`.
pub fn vmdk_ddb<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"'))
    })
}

/// Ce que le descripteur d'un VMDK dit du disque.
pub fn vmdk_disk(text: &str) -> Disk {
    let mut disk = Disk::default();
    disk.set_sector(512, tr!("format VMDK, en secteurs de 512 octets", "VMDK format, in 512-byte sectors"));
    // Têtes et secteurs lus sur 32 bits, sans troncature : « 4294967297 » ne
    // devient pas 1. Une valeur illisible est montrée telle quelle.
    let (c, h, s) = (vmdk_ddb(text, "ddb.geometry.cylinders"), vmdk_ddb(text, "ddb.geometry.heads"), vmdk_ddb(text, "ddb.geometry.sectors"));
    let (pc, ph, ps) = (c.map(|v| v.trim().parse::<u64>()), h.map(|v| v.trim().parse::<u32>()), s.map(|v| v.trim().parse::<u32>()));
    if let (Some(Ok(c)), Some(Ok(h)), Some(Ok(s))) = (&pc, &ph, &ps) {
        disk.set_chs(Chs::new(*c, *h, *s), tr!("descripteur du VMDK (ddb.geometry)", "VMDK descriptor (ddb.geometry)"));
    }
    if matches!(pc, Some(Err(_))) || matches!(ph, Some(Err(_))) || matches!(ps, Some(Err(_))) {
        disk.params.push((
            tr!("Géométrie du descripteur (illisible)", "Descriptor geometry (unreadable)").into(),
            trf!("cylindres « {} », têtes « {} », secteurs « {} »", "cylinders “{}”, heads “{}”, sectors “{}”", c.unwrap_or(""), h.unwrap_or(""), s.unwrap_or("")),
        ));
    }
    if let Some(a) = vmdk_ddb(text, "ddb.adapterType").filter(|a| !a.is_empty()) {
        disk.params.push((tr!("Contrôleur virtuel", "Virtual controller").into(), a.to_string()));
    }
    disk
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Une adresse CHS : (cylindre, tête, secteur).
    type Addr = (u64, u32, u32);

    /// Secteur 0 avec des entrées MBR : (type, CHS début, CHS fin, LBA, secteurs).
    fn mbr(entries: &[(u8, Addr, Addr, u32, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        let put = |e: &mut [u8], (c, h, s): Addr| {
            e[0] = h as u8;
            e[1] = (s as u8 & 0x3F) | (((c >> 8) as u8 & 3) << 6);
            e[2] = c as u8;
        };
        for (i, &(t, start, end, lba, count)) in entries.iter().enumerate() {
            let e = &mut b[446 + i * 16..462 + i * 16];
            put(&mut e[1..4], start);
            e[4] = t;
            put(&mut e[5..8], end);
            e[8..12].copy_from_slice(&lba.to_le_bytes());
            e[12..16].copy_from_slice(&count.to_le_bytes());
        }
        b[510] = 0x55;
        b[511] = 0xAA;
        b
    }

    #[test]
    fn geometrie_de_la_table_mbr() {
        // 255 têtes, 63 secteurs : la partition commence au secteur 2048 (0/32/33).
        let b = mbr(&[(0x07, (0, 32, 33), (1023, 254, 63), 2048, 40_000_000)]);
        assert_eq!(chs_from_mbr(&b, 62_914_560), Some(Chs { cylinders: 3916, heads: 255, sectors_per_track: 63 }));
        // Ancienne géométrie 16 têtes, partition de bout en bout vérifiable.
        let b = mbr(&[(0x06, (0, 1, 1), (999, 15, 63), 63, 1000 * 16 * 63 - 63)]);
        assert_eq!(chs_from_mbr(&b, 1000 * 16 * 63), Chs::new(1000, 16, 63));
        // Adresses CHS à zéro (outils récents) ou incohérentes : rien.
        assert_eq!(chs_from_mbr(&mbr(&[(0x0C, (0, 0, 0), (0, 0, 0), 2048, 8192)]), 28672), None);
        assert_eq!(chs_from_mbr(&mbr(&[(0x07, (0, 32, 34), (1023, 254, 63), 2048, 4096)]), 62_914_560), None);
        // Partitions alignées sur 1 Mio (fdisk récent) : les fins ne tombent pas sur une limite
        // de cylindre, mais une adresse du deuxième cylindre fixe les 255 têtes.
        let b = mbr(&[(0x0C, (0, 32, 33), (0, 162, 34), 2048, 8192), (0x83, (0, 162, 35), (1, 167, 38), 10240, 16384)]);
        assert_eq!(chs_from_mbr(&b, 28672), Some(Chs { cylinders: 1, heads: 255, sectors_per_track: 63 }));
        // Seulement des adresses plafonnées : rien à vérifier, rien de retenu.
        assert_eq!(chs_from_mbr(&mbr(&[(0x07, (1023, 254, 63), (1023, 254, 63), 20_000_000, 4096)]), 62_914_560), None);
        // MBR protecteur d'un disque GPT : ignoré.
        assert_eq!(chs_from_mbr(&mbr(&[(0xEE, (0, 0, 2), (1023, 255, 63), 1, 1000)]), 2000), None);
        assert_eq!(chs_from_mbr(&[0u8; 100], 10), None);
    }

    #[test]
    fn section_volume_d_un_e01() {
        let mut d = vec![0u8; 94];
        d[0] = 0x01;
        d[4..8].copy_from_slice(&512u32.to_le_bytes());
        d[8..12].copy_from_slice(&64u32.to_le_bytes());
        d[12..16].copy_from_slice(&512u32.to_le_bytes());
        d[16..24].copy_from_slice(&32768u64.to_le_bytes());
        d[24..28].copy_from_slice(&2u32.to_le_bytes());
        d[28..32].copy_from_slice(&16u32.to_le_bytes());
        d[32..36].copy_from_slice(&63u32.to_le_bytes());
        d[36] = 0x03;
        d[52] = 1;
        d[56..60].copy_from_slice(&64u32.to_le_bytes());
        let v = EwfVolume::parse(&d).unwrap();
        assert_eq!(v.chs, Chs::new(2, 16, 63));
        let disk = v.disk();
        assert_eq!(disk.sector.as_ref().map(|s| s.0), Some(512));
        let rows = disk.rows(32768 * 512);
        let get = |k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.as_str());
        assert_eq!(get("Secteurs"), Some("32\u{a0}768"));
        assert_eq!((get("Cylindres"), get("Têtes"), get("Secteurs par piste")), (Some("2"), Some("16"), Some("63")));
        // 2 × 16 × 63 secteurs ne couvrent pas les 16 Mio : le reste s'adresse en LBA.
        assert!(get("Source de la géométrie").unwrap().contains("le reste du disque s'adresse en LBA"));
        assert_eq!(get("Type de support"), Some("disque fixe"));
        assert_eq!(get("Acquisition"), Some("support physique entier"));
        assert_eq!(get("Blocs de l'E01"), Some("512 bloc(s) de 64 secteurs (32,0 Kio)"));
        assert_eq!(get("Compression"), Some("rapide"));
        // Géométrie à zéro (la plupart des outils) : pas de lignes CHS.
        d[24..36].fill(0);
        assert!(EwfVolume::parse(&d).unwrap().disk().rows(1 << 24).iter().all(|r| r.0 != "Cylindres"));
    }

    #[test]
    fn descripteur_vmdk() {
        let text = "# Disk DescriptorFile\nRW 28672 SPARSE \"a.vmdk\"\nddb.geometry.cylinders = \"28\"\nddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\n";
        let d = vmdk_disk(text);
        assert_eq!(d.chs.as_ref().map(|c| c.0), Chs::new(28, 16, 63));
        assert_eq!(d.params, vec![("Contrôleur virtuel".to_string(), "ide".to_string())]);
        // 28 × 16 × 63 = 28 224 secteurs pour 28 672 : à une piste près, la géométrie couvre le disque.
        assert!(!d.rows(28672 * 512).iter().any(|r| r.1.contains("LBA")));
        assert_eq!(group(1_234_567), "1\u{a0}234\u{a0}567");
        // Au-delà de 32 bits : illisible, montré tel quel, et non tronqué (4294967297 donnait 1).
        let d = vmdk_disk("ddb.geometry.cylinders = \"28\"\nddb.geometry.heads = \"4294967297\"\nddb.geometry.sectors = \"63\"\n");
        assert_eq!(d.chs, None);
        assert_eq!(d.params, vec![("Géométrie du descripteur (illisible)".to_string(), "cylindres « 28 », têtes « 4294967297 », secteurs « 63 »".to_string())]);
    }

    /// Géométrie démesurée (VMDK, E01 ou VDI piégé) : les valeurs sont montrées
    /// telles quelles, déclarées incohérentes, et aucun calcul ne déborde.
    /// Avant, « couverture + têtes × secteurs × taille de secteur » débordait,
    /// et la panique fermait l'application dès l'affichage du disque.
    #[test]
    fn geometrie_demesuree_sans_debordement() {
        let max = u32::MAX;
        for chs in [Chs::new(u64::MAX, max, max), Chs::new(max as u64, max, max), Chs::new(1, 257, 63), Chs::new(1, 16, 256), Chs::new(u64::MAX, 255, 63)] {
            for sector in [512u64, 4096, 65536] {
                let mut disk = Disk::default();
                disk.set_sector(sector, "essai");
                disk.set_chs(chs, "essai");
                for len in [0, 1 << 20, u64::MAX] {
                    let rows = disk.rows(len);
                    let source = rows.iter().find(|r| r.0 == "Source de la géométrie").unwrap();
                    let c = chs.unwrap();
                    assert_eq!(source.1.contains("incohérente"), !c.plausible(), "{c:?}");
                    assert_eq!(rows.iter().find(|r| r.0 == "Têtes").unwrap().1, group(c.heads as u64));
                }
            }
        }
        // Les géométries réelles restent plausibles : BIOS (255/63), VHD au-delà de 127 Gio (16/255).
        assert!(Chs::new(1024, 255, 63).unwrap().plausible());
        assert!(Chs::new(65535, 16, 255).unwrap().plausible());
        assert!(!Chs::new(1, 257, 63).unwrap().plausible());
        // Section « volume » d'un E01 aux champs portés au maximum : lue, affichée, sans panique.
        let mut d = vec![0xFFu8; 94];
        d[12..16].copy_from_slice(&512u32.to_le_bytes());
        let v = EwfVolume::parse(&d).unwrap();
        assert!(v.disk().rows(u64::MAX).iter().any(|r| r.1.contains("incohérente")));
    }
}

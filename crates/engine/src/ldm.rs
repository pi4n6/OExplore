//! Disques dynamiques de Windows (gestionnaire de disques logiques, LDM).
//!
//! La table de partitions d'un disque dynamique ne décrit pas ses volumes :
//! une seule partition MBR de type 0x42 (ou une partition GPT « données »)
//! couvre d'ordinaire tout le disque. Les volumes sont dans une base que
//! Windows range à part : le dernier Mio du disque (MBR), ou une partition
//! réservée (GPT).
//!
//! Chemin suivi : l'en-tête privé (« PRIVHEAD », secteur 6 d'un disque MBR,
//! dernier secteur de la partition de métadonnées d'un disque GPT, avec une
//! copie au dernier secteur de la base) donne la place de la base ; sa table
//! des matières (« TOCBLOCK ») celle des enregistrements ; l'en-tête
//! « VMDB » leur taille et leur nombre ; les enregistrements (« VBLK »),
//! parfois en plusieurs fragments, décrivent disques, volumes, composants et
//! partitions de tout le groupe de disques. Seules les partitions posées sur ce
//! disque-ci sont rendues. Entiers en gros-boutiste, positions en secteurs.
//!
//! Écrit d'après la disposition publique de ces structures, et vérifié sur des
//! disques de Windows Server 2003 R2 et 2008 R2 (volumes simples, fractionnés,
//! agrégés par bandes, en miroir et RAID-5). Un volume réparti sur plusieurs
//! disques n'est pas reconstitué : chacun de ses morceaux est montré.

use std::collections::{BTreeMap, HashMap};

use crate::source::{read_vec, ImageSource};
use crate::volume::PartEntry;

/// Enregistrements lus au plus : une base en compte quelques milliers.
const MAX_RECORDS: u64 = 65_536;

fn be(b: &[u8], at: usize, n: usize) -> Option<u64> {
    Some(b.get(at..at + n)?.iter().fold(0u64, |v, &x| v << 8 | x as u64))
}

/// Champs de longueur variable d'un enregistrement : un octet de longueur, puis la valeur.
struct Fields<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Fields<'a> {
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = *self.b.get(self.at)? as usize;
        let v = self.b.get(self.at + 1..self.at + 1 + n)?;
        self.at += 1 + n;
        Some(v)
    }
    fn number(&mut self) -> Option<u64> {
        let v = self.bytes()?;
        (v.len() <= 8).then(|| v.iter().fold(0u64, |n, &x| n << 8 | x as u64))
    }
    fn text(&mut self) -> Option<String> {
        Some(crate::catalog::printable_name(&String::from_utf8_lossy(self.bytes()?)))
    }
}

/// Une partition d'un volume dynamique.
struct Piece {
    start: u64,
    len: u64,
    /// Position de ce morceau dans son volume : l'ordre des morceaux.
    volume_offset: u64,
    component: u64,
    disk: u64,
}

/// Composant d'un volume : la façon dont ses partitions s'assemblent.
struct Component {
    /// 1 : par bandes ; 2 : bout à bout (volume simple ou fractionné) ; 3 : RAID-5.
    layout: u8,
    volume: u64,
}

#[derive(Default)]
struct Database {
    disks: HashMap<u64, String>,
    volumes: HashMap<u64, String>,
    components: BTreeMap<u64, Component>,
    pieces: Vec<Piece>,
}

/// Un enregistrement entier (fragments réunis) ; `None` : tronqué ou incohérent.
fn record(b: &[u8], db: &mut Database) -> Option<()> {
    // En-tête de 24 octets : le type est au dix-neuvième.
    let kind = *b.get(0x13)?;
    let mut f = Fields { b, at: 0x18 };
    let id = f.number()?;
    let name = f.text()?;
    match kind {
        0x32 => {
            f.text()?; // état : « ACTIVE »…
            let layout = *b.get(f.at)?;
            f.at += 5;
            f.number()?; // nombre de partitions
            f.at += 16;
            db.components.insert(id, Component { layout, volume: f.number()? });
        }
        0x33 => {
            let (start, volume_offset) = (be(b, f.at + 12, 8)?, be(b, f.at + 20, 8)?);
            f.at += 28;
            db.pieces.push(Piece { start, volume_offset, len: f.number()?, component: f.number()?, disk: f.number()? });
        }
        // Disque : son identifiant, en texte (type 0x34) ou en seize octets (type 0x44).
        0x34 => {
            db.disks.insert(id, f.text()?.replace('-', "").to_ascii_lowercase());
        }
        0x44 => {
            db.disks.insert(id, b.get(f.at..f.at + 16)?.iter().map(|x| format!("{x:02x}")).collect());
        }
        0x51 => {
            db.volumes.insert(id, name);
        }
        _ => {}
    }
    Some(())
}

/// En-tête privé : (identifiant du disque, début de sa zone de données, début et longueur de la base).
fn private_head(src: &dyn ImageSource, at: u64) -> Option<(String, u64, u64, u64)> {
    let d = read_vec(src, at, 512).ok()?;
    if d.get(..8)? != b"PRIVHEAD" {
        return None;
    }
    let guid = String::from_utf8_lossy(d.get(0x30..0x70)?.split(|&c| c == 0).next()?).replace('-', "").to_ascii_lowercase();
    Some((guid, be(&d, 0x11B, 8)?, be(&d, 0x12B, 8)?, be(&d, 0x133, 8)?))
}

/// Partitions des volumes dynamiques posées sur ce disque. `metadata` : la
/// partition de métadonnées d'un disque GPT (position et longueur en octets),
/// absente sur un disque MBR. `None` : pas de base lisible.
pub fn partitions(src: &dyn ImageSource, unit: u64, metadata: Option<(u64, u64)>) -> Option<Vec<PartEntry>> {
    let last = |end: u64| end.checked_sub(unit);
    let places = match metadata {
        Some((at, len)) => [last(at.checked_add(len)?), last(src.len() / unit * unit)],
        None => [Some(6 * unit), last(src.len() / unit * unit)],
    };
    let (guid, data_start, config, config_len) = places.into_iter().flatten().find_map(|at| private_head(src, at))?;
    let sector = |n: u64| n.checked_mul(unit);
    // Quatre exemplaires de la table des matières : deux au début de la base, deux à la fin.
    let toc = [1, 2, config_len.saturating_sub(3), config_len.saturating_sub(2)].into_iter().find_map(|n| {
        let t = read_vec(src, sector(config.checked_add(n)?)?, 512).ok()?;
        (t.get(..8)? == b"TOCBLOCK" && t.get(0x24..0x2A)? == b"config").then(|| be(&t, 0x2E, 8))?
    })?;
    let base = sector(config.checked_add(toc)?)?;
    let head = read_vec(src, base, 512).ok()?;
    if head.get(..4)? != b"VMDB" {
        return None;
    }
    let (count, size, first) = (be(&head, 4, 4)?.min(MAX_RECORDS), be(&head, 8, 4)?, be(&head, 12, 4)?);
    if !(32..=4096).contains(&size) {
        return None;
    }
    let raw = read_vec(src, base.checked_add(first)?, (count * size) as usize).ok()?;
    // Fragments d'un même enregistrement : même groupe, rangs 0 à n - 1.
    let mut groups: BTreeMap<u64, (u64, BTreeMap<u64, &[u8]>)> = BTreeMap::new();
    for r in raw.chunks_exact(size as usize).filter(|r| r.starts_with(b"VBLK")) {
        let (group, rank, total) = (be(r, 8, 4)?, be(r, 12, 2)?, be(r, 14, 2)?);
        if total > 0 && rank < total {
            let g = groups.entry(group).or_insert((total, BTreeMap::new()));
            g.1.insert(rank, &r[16..]);
        }
    }
    let mut db = Database::default();
    for (_, (total, parts)) in groups {
        if parts.len() as u64 != total {
            continue; // enregistrement incomplet
        }
        let mut whole = vec![0u8; 16];
        whole.extend(parts.into_values().flatten());
        let _ = record(&whole, &mut db);
    }
    let here = db.disks.iter().find(|(_, g)| **g == guid).map(|(&id, _)| id)?;
    let mut out = Vec::new();
    for p in db.pieces.iter().filter(|p| p.disk == here && p.len > 0) {
        let comp = db.components.get(&p.component);
        let mut kin: Vec<&Piece> = db.pieces.iter().filter(|k| k.component == p.component).collect();
        kin.sort_by_key(|k| (k.volume_offset, k.disk));
        let rank = kin.iter().position(|k| std::ptr::eq(*k, p)).map_or(1, |i| i + 1);
        let of = kin.len();
        let mirrored = comp.is_some_and(|c| db.components.values().filter(|o| o.volume == c.volume).count() > 1);
        let how = match (comp.map(|c| c.layout), of) {
            (Some(1), _) => trf!("agrégé par bandes sur {of} disques, morceau de l'un d'eux", "striped across {of} disks, piece of one of them"),
            (Some(3), _) => trf!("RAID-5 sur {of} disques, morceau de l'un d'eux", "RAID-5 across {of} disks, piece of one of them"),
            (_, 1) if mirrored => tr!("copie d'un miroir", "one copy of a mirror").to_string(),
            (_, 1) => tr!("simple", "simple").to_string(),
            _ => trf!("fractionné, morceau {rank} sur {of}", "spanned, piece {rank} of {of}"),
        };
        out.push(PartEntry {
            offset: sector(data_start.checked_add(p.start)?)?,
            len: sector(p.len)?,
            type_desc: trf!("volume dynamique Windows ({how})", "Windows dynamic volume ({how})"),
            name: comp.and_then(|c| db.volumes.get(&c.volume)).cloned().unwrap_or_default(),
        });
    }
    out.sort_by_key(|p| p.offset);
    (!out.is_empty()).then_some(out)
}

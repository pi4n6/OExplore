//! FAT12 / FAT16 / FAT32.
//!
//! Une entrée effacée garde son nom (premier caractère remplacé par 0xE5), sa
//! taille et son premier cluster, mais sa chaîne dans la FAT est remise à
//! zéro. Le contenu est donc reconstruit en supposant le fichier contigu, ce
//! qui est signalé par `F_OVERWRITTEN` quand l'un de ces clusters a été
//! repris. Dans ce cas, si le premier cluster est libre, une seconde
//! reconstruction est proposée à côté : les clusters libres seulement, en
//! sautant ceux des fichiers présents (fichier fragmenté autour d'eux).

use std::collections::HashSet;

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::source::{read_vec, Source};

struct Fat {
    cluster: u64,
    data_start: u64,
    /// Entrées de la FAT, indexées par numéro de cluster.
    table: Vec<u32>,
    eoc: u32,
    root_cluster: u32,
    /// Zone fixe du dossier racine (FAT12/16) : (offset, longueur).
    root_area: Option<(u64, u64)>,
    vol_len: u64,
}

impl Fat {
    fn offset(&self, cluster: u32) -> u64 {
        self.data_start + (cluster as u64 - 2) * self.cluster
    }
    fn valid(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster as usize) < self.table.len()
    }

    /// Suit la chaîne d'un fichier présent ; fusionne les clusters contigus.
    fn chain(&self, first: u32) -> Vec<Run> {
        let mut runs: Vec<Run> = Vec::new();
        let mut c = first;
        let mut steps = 0usize;
        while self.valid(c) && steps < self.table.len() {
            let off = self.offset(c);
            match runs.last_mut() {
                Some(last) if last.offset + last.len == off => last.len += self.cluster,
                _ => runs.push(Run { offset: off, len: self.cluster, sparse: false }),
            }
            let next = self.table[c as usize];
            if next >= self.eoc || next < 2 {
                break;
            }
            c = next;
            steps += 1;
        }
        runs
    }

    /// Fichier effacé : on suppose `size` octets contigus depuis le premier
    /// cluster. Marqué `F_OVERWRITTEN` si l'un de ces clusters (dans une
    /// limite) est de nouveau alloué : le contenu mêle alors d'autres données.
    fn guess(&self, first: u32, size: u64) -> (DataLoc, u32) {
        if !self.valid(first) || size == 0 {
            return (DataLoc::None, if size > 0 { F_NO_DATA } else { 0 });
        }
        let off = self.offset(first);
        let len = size.div_ceil(self.cluster) * self.cluster;
        let len = len.min(self.vol_len.saturating_sub(off));
        let n = (len / self.cluster).min(1 << 20) as usize;
        let taken = (first as usize..first as usize + n).any(|c| self.table.get(c).is_some_and(|&v| v != 0));
        let flag = if taken { F_OVERWRITTEN } else { 0 };
        (DataLoc::Runs(vec![Run { offset: off, len, sparse: false }].into()), flag)
    }

    /// Autre reconstruction d'un fichier effacé : ses `size` octets pris dans
    /// les seuls clusters libres à partir du premier, en sautant ceux qui sont
    /// alloués à d'autres fichiers. Juste pour un fichier fragmenté autour de
    /// fichiers encore présents ; `None` si elle ne diffère pas de l'hypothèse
    /// contiguë, ou si le premier cluster est repris.
    fn guess_free(&self, first: u32, size: u64) -> Option<Vec<Run>> {
        if !self.valid(first) || size == 0 || self.table[first as usize] != 0 {
            return None;
        }
        let need = size.div_ceil(self.cluster);
        let mut runs: Vec<Run> = Vec::new();
        let (mut got, mut skipped, mut c) = (0u64, false, first as usize);
        // Au plus quatre fois la longueur du fichier parcourue (et 1 Mi de clusters).
        let limit = (first as u64 + need * 4 + 64).min(self.table.len() as u64).min(first as u64 + (1 << 20)) as usize;
        while got < need && c < limit {
            if self.table[c] == 0 {
                let off = self.offset(c as u32);
                match runs.last_mut() {
                    Some(last) if last.offset + last.len == off => last.len += self.cluster,
                    _ => runs.push(Run { offset: off, len: self.cluster, sparse: false }),
                }
                got += 1;
            } else {
                skipped = true;
            }
            c += 1;
        }
        (skipped && got == need).then_some(runs)
    }
}

fn dos_time(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let (y, m, d) = (1980 + (date >> 9) as i64, (date >> 5 & 0xF) as i64, (date & 0x1F) as i64);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let secs = (time >> 11) as i64 * 3600 + (time >> 5 & 0x3F) as i64 * 60 + (time & 0x1F) as i64 * 2;
    Some(days_from_civil(y, m, d) * 86_400 + secs)
}

fn short_name(e: &[u8], deleted: bool) -> String {
    let mut raw = e[0..11].to_vec();
    if deleted {
        raw[0] = b'_'; // premier caractère perdu à l'effacement
    } else if raw[0] == 0x05 {
        raw[0] = 0xE5;
    }
    let clean = |b: &[u8]| -> String {
        b.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '_' }).collect::<String>().trim_end().to_string()
    };
    let (mut base, mut ext) = (clean(&raw[0..8]), clean(&raw[8..11]));
    // Octet 12 (réservé NT) : casse du nom et de l'extension quand il n'y a pas de nom long.
    if e[12] & 0x08 != 0 {
        base = base.to_ascii_lowercase();
    }
    if e[12] & 0x10 != 0 {
        ext = ext.to_ascii_lowercase();
    }
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

struct Entry {
    name: String,
    attr: u8,
    deleted: bool,
    first: u32,
    size: u32,
    created: Option<i64>,
    /// Centièmes de seconde de la création (0 à 199), seule date FAT plus fine que 2 s.
    created_cs: u8,
    modified: Option<i64>,
    accessed: Option<i64>,
}

/// Décode les entrées d'un dossier. Retourne aussi `true` si la marque de fin a été vue.
fn parse_dir(bytes: &[u8], fat32: bool, out: &mut Vec<Entry>) -> bool {
    // Les fragments de nom long précèdent l'entrée courte, du dernier au premier.
    // Ils ne sont décodés qu'une fois assemblés : un caractère de deux unités
    // UTF-16 (emoji, idéogramme rare) peut être à cheval sur deux fragments.
    let mut lfn: Vec<Vec<u16>> = Vec::new();
    let mut lfn_sum = 0u8;
    for e in bytes.chunks_exact(32) {
        if e[0] == 0 {
            return true;
        }
        let deleted = e[0] == 0xE5;
        let attr = e[11];
        if attr & 0x3F == 0x0F {
            let mut units = Vec::with_capacity(13);
            for r in [1..11, 14..26, 28..32] {
                for c in e[r].chunks_exact(2) {
                    units.push(u16::from_le_bytes([c[0], c[1]]));
                }
            }
            // Début d'un autre nom : les fragments d'avant sont ceux d'une entrée disparue.
            if e[13] != lfn_sum || (!deleted && e[0] & 0x40 != 0) {
                lfn.clear();
            }
            let end = units.iter().position(|&u| u == 0 || u == 0xFFFF).unwrap_or(units.len());
            units.truncate(end);
            lfn.insert(0, units);
            lfn_sum = e[13];
            continue;
        }
        let mut long = String::from_utf16_lossy(&std::mem::take(&mut lfn).concat());
        // Somme de contrôle du nom court : écarte un nom long resté d'une autre
        // entrée. Invérifiable pour une entrée effacée (premier octet perdu).
        let sum = e[0..11].iter().fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c));
        if !deleted && sum != lfn_sum {
            long.clear();
        }
        if attr & 0x08 != 0 {
            continue; // nom de volume
        }
        let name = if long.is_empty() { short_name(e, deleted) } else { long };
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let hi = if fat32 { le16(e, 20) as u32 } else { 0 };
        out.push(Entry {
            name,
            attr,
            deleted,
            first: hi << 16 | le16(e, 26) as u32,
            size: le32(e, 28),
            created: dos_time(le16(e, 16), le16(e, 14)),
            created_cs: e[13].min(199),
            modified: dos_time(le16(e, 24), le16(e, 22)),
            accessed: dos_time(le16(e, 18), 0),
        });
    }
    false
}

/// Suffixe du nom d'un fichier effacé reconstruit en sautant les clusters alloués.
pub const FREE_CLUSTERS_SUFFIX: &str = " [clusters libres]";

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let b = read_vec(src.as_ref(), 0, 512)?;
    if b.len() < 512 {
        trm!(bail!("secteur d'amorçage FAT tronqué", "truncated FAT boot sector"));
    }
    let bps = le16(&b, 11) as u64;
    let spc = b[13] as u64;
    let reserved = le16(&b, 14) as u64;
    let nfats = b[16] as u64;
    let root_entries = le16(&b, 17) as u64;
    let fat_size = if le16(&b, 22) != 0 { le16(&b, 22) as u64 } else { le32(&b, 36) as u64 };
    let total = if le16(&b, 19) != 0 { le16(&b, 19) as u64 } else { le32(&b, 32) as u64 };
    if bps == 0 || spc == 0 || fat_size == 0 {
        trm!(bail!("paramètres FAT invalides", "invalid FAT parameters"));
    }
    let root_secs = (root_entries * 32).div_ceil(bps);
    let first_data = reserved + nfats * fat_size + root_secs;
    // Le type de FAT se lit dans le secteur d'amorçage, jamais dans la taille de
    // l'image : une image tronquée garde le type de son volume. Il dépend du
    // nombre de clusters déclaré (règle de Microsoft) ; une taille de FAT 16 bits
    // nulle n'existe qu'en FAT32 et l'emporte.
    let declared = total.saturating_sub(first_data) / spc;
    let bits = if le16(&b, 22) == 0 {
        32
    } else if declared < 4085 {
        12
    } else if declared < 65525 {
        16
    } else {
        32
    };
    // Clusters retenus dans la table : jamais plus que l'image n'en contient
    // (sinon, une table démesurée serait réservée en mémoire).
    let clusters = declared.min(src.len() / (bps * spc) + 1);
    let truncated_note = (clusters < declared).then(|| {
        trf!(
            "Volume FAT{bits} tronqué : {declared} clusters déclarés, {clusters} présents dans l'image. Les fichiers et dossiers situés au-delà sont absents ou incomplets.", "FAT{bits} volume truncated: {declared} clusters declared, {clusters} present in the image. Files and folders located beyond are missing or incomplete."
        )
    });

    // ---- chargement de la FAT en mémoire
    let raw = read_vec(src.as_ref(), reserved * bps, (fat_size * bps).min(1 << 31) as usize)?;
    let n = (clusters + 2) as usize;
    let table: Vec<u32> = (0..n)
        .map(|i| match bits {
            12 => {
                let v = le16(&raw, i * 3 / 2) as u32;
                if i % 2 == 0 {
                    v & 0xFFF
                } else {
                    v >> 4
                }
            }
            16 => le16(&raw, i * 2) as u32,
            _ => le32(&raw, i * 4) & 0x0FFF_FFFF,
        })
        .collect();
    // Copie de la FAT (FAT2) : elle devrait être identique. Un écart trahit une
    // écriture interrompue, une réparation, ou une modification à la main.
    let mut fat_copy_note = None;
    if nfats >= 2 {
        let used = match bits {
            12 => (n * 3).div_ceil(2),
            16 => n * 2,
            _ => n * 4,
        }
        .min(raw.len());
        let copy = read_vec(src.as_ref(), (reserved + fat_size) * bps, used).unwrap_or_default();
        if copy.len() == used {
            let unit = if bits == 32 { 4 } else { 2 };
            let differing = raw[..used].chunks(unit).zip(copy.chunks(unit)).filter(|(a, b)| a != b).count();
            if differing > 0 {
                fat_copy_note = Some(trf!(
                    "Les deux copies de la FAT diffèrent ({differing} entrée(s)) : écriture interrompue, réparation ou modification manuelle. La première copie est utilisée.", "The two copies of the FAT differ ({differing} entry(ies)): interrupted write, repair or manual modification. The first copy is used."
                ));
            }
        }
    }
    let fat = Fat {
        cluster: bps * spc,
        data_start: first_data * bps,
        table,
        eoc: match bits {
            12 => 0xFF8,
            16 => 0xFFF8,
            _ => 0x0FFF_FFF8,
        },
        root_cluster: if bits == 32 { le32(&b, 44) } else { 0 },
        root_area: (bits != 32).then_some(((reserved + nfats * fat_size) * bps, root_entries * 32)),
        vol_len: src.len(),
    };
    let fat32 = bits == 32;

    let read_chain = |runs: &[Run]| -> Vec<u8> {
        let len = runs_len(runs).min(64 << 20) as usize; // garde-fou : dossier de 64 Mio
        let mut v = vec![0u8; len];
        let _ = read_runs(src.as_ref(), runs, 0, &mut v);
        v
    };

    let mut cat = Catalog::new();
    let mut label = String::from_utf8_lossy(slice(&b, if fat32 { 71 } else { 43 }, 11)).trim().to_string();
    if label == "NO NAME" {
        label.clear();
    }
    let mut visited: HashSet<u32> = HashSet::new();
    // (octets du dossier, nœud parent, dossier effacé ?, profondeur)
    let root_bytes = match fat.root_area {
        Some((off, len)) => read_vec(src.as_ref(), off, len as usize)?,
        None => {
            visited.insert(fat.root_cluster);
            read_chain(&fat.chain(fat.root_cluster))
        }
    };
    // Le nom de volume du dossier racine prime sur celui du secteur d'amorçage.
    for e in root_bytes.chunks_exact(32).take_while(|e| e[0] != 0) {
        if e[0] != 0xE5 && e[11] & 0x3F != 0x0F && e[11] & 0x08 != 0 {
            label = String::from_utf8_lossy(&e[0..11]).trim().to_string();
            break;
        }
    }
    let mut stack: Vec<(Vec<u8>, u32, bool, u32)> = vec![(root_bytes, ROOT, false, 0)];
    let mut done = 0u64;
    let mut alternatives: Vec<Node> = Vec::new();
    let mut alt_count = 0usize;
    while let Some((bytes, parent, parent_deleted, depth)) = stack.pop() {
        let mut entries = Vec::new();
        parse_dir(&bytes, fat32, &mut entries);
        for e in entries {
            let is_dir = e.attr & 0x10 != 0;
            let deleted = e.deleted || parent_deleted;
            let mut node = Node::dir(parent, e.name, if deleted { Status::Deleted } else { Status::Allocated });
            node.is_dir = is_dir;
            node.size = if is_dir { 0 } else { e.size as u64 };
            node.flags = dos_attr_flags(e.attr as u32);
            // FAT enregistre l'heure locale du poste, sans fuseau : ce n'est pas de l'UTC.
            node.basis = TimeBasis::Local;
            let created = e.created.map(|t| Stamp { secs: t + (e.created_cs / 100) as i64, nanos: (e.created_cs % 100) as u32 * 10_000_000 });
            node.set_times(created, e.modified.map(Stamp::secs), e.accessed.map(Stamp::secs));
            node.precision = if e.created_cs != 0 { 2 } else { 0 };
            node.fs_ref = e.first as u64;
            let mut child_bytes = None;
            if is_dir {
                if fat.valid(e.first) && depth < 64 && visited.insert(e.first) {
                    if !deleted {
                        child_bytes = Some(read_chain(&fat.chain(e.first)));
                    } else if fat.table[e.first as usize] == 0 {
                        // Dossier effacé : on lit les clusters libres contigus tant
                        // que le contenu ressemble à un dossier (entrée « . » en tête).
                        let mut v = Vec::new();
                        let mut c = e.first;
                        while fat.valid(c) && fat.table[c as usize] == 0 && v.len() < 1 << 20 {
                            let chunk = read_vec(src.as_ref(), fat.offset(c), fat.cluster as usize).unwrap_or_default();
                            if c == e.first && !chunk.starts_with(b".          ") {
                                break;
                            }
                            let ended = chunk.chunks_exact(32).any(|x| x[0] == 0);
                            v.extend_from_slice(&chunk);
                            if ended {
                                break;
                            }
                            c += 1;
                        }
                        child_bytes = Some(v);
                    } else {
                        node.flags |= F_OVERWRITTEN;
                    }
                }
            } else if deleted {
                let (data, flag) = fat.guess(e.first, e.size as u64);
                node.data = data;
                node.flags |= flag;
                // Fichier peut-être fragmenté autour de fichiers présents : la
                // reconstruction qui saute les clusters alloués, à côté.
                if let Some(runs) = fat.guess_free(e.first, e.size as u64) {
                    let mut alt = node.clone();
                    alt.name = format!("{}{FREE_CLUSTERS_SUFFIX}", node.name);
                    alt.flags &= !F_OVERWRITTEN;
                    alt.data = DataLoc::Runs(runs.into());
                    alternatives.push(alt);
                }
            } else if e.size > 0 {
                node.data = DataLoc::Runs(fat.chain(e.first).into());
            }
            let id = cat.add(node);
            for mut alt in alternatives.drain(..) {
                alt.parent = parent;
                cat.add(alt);
                alt_count += 1;
            }
            if let Some(bytes) = child_bytes {
                stack.push((bytes, id, deleted, depth + 1));
            }
        }
        done += 1;
        if done.is_multiple_of(64) {
            progress(done, done + stack.len() as u64);
        }
    }

    // ---- espace non alloué : clusters dont l'entrée FAT vaut 0
    let mut free_runs: Vec<Run> = Vec::new();
    for c in 2..fat.table.len() as u32 {
        if fat.table[c as usize] == 0 {
            let off = fat.offset(c);
            match free_runs.last_mut() {
                Some(last) if last.offset + last.len == off => last.len += fat.cluster,
                _ => free_runs.push(Run { offset: off, len: fat.cluster, sparse: false }),
            }
        }
    }
    let mut notes = vec![
        tr!("Fichiers effacés FAT : contenu reconstruit en supposant des clusters contigus ; un fichier fragmenté sera incomplet.", "FAT deleted files: content rebuilt assuming contiguous clusters; a fragmented file will be incomplete.").to_string(),
        tr!("Dates FAT : heure locale du poste qui les a écrites, sans fuseau (Réglages > Paramètres pour supposer un décalage).", "FAT dates: local time of the computer that wrote them, without a time zone.").to_string(),
    ];
    if alt_count > 0 {
        notes.push(trf!(
            "{alt_count} fichier(s) effacé(s) dont les clusters contigus sont en partie repris : une seconde reconstruction, qui saute les clusters alloués (fichier fragmenté autour d'autres), est proposée sous le nom suivi de « {FREE_CLUSTERS_SUFFIX} ».", "{alt_count} deleted file(s) whose contiguous clusters are partly taken over: a second reconstruction, which skips allocated clusters (file fragmented around others), is offered under the name followed by “{FREE_CLUSTERS_SUFFIX}”."
        ));
    }
    notes.extend(fat_copy_note);
    notes.extend(truncated_note);
    cat.finish();
    Ok(FsScan { catalog: cat, label, cluster_size: fat.cluster as u32, free_runs, notes, external: None, encryption: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entrées de dossier d'un nom long : ses fragments, du dernier au premier, puis l'entrée courte.
    fn entrees(nom: &str, court: &[u8; 11]) -> Vec<u8> {
        let somme = court.iter().fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c));
        let mut units: Vec<u16> = nom.encode_utf16().collect();
        if !units.len().is_multiple_of(13) {
            units.push(0);
            units.resize(units.len().next_multiple_of(13), 0xFFFF);
        }
        let n = units.len() / 13;
        let mut out = Vec::new();
        for i in (0..n).rev() {
            let mut e = [0u8; 32];
            e[0] = (i + 1) as u8 | if i + 1 == n { 0x40 } else { 0 };
            (e[11], e[13]) = (0x0F, somme);
            let places = (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2));
            for (at, u) in places.zip(&units[i * 13..i * 13 + 13]) {
                e[at..at + 2].copy_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&e);
        }
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(court);
        e[11] = 0x20;
        out.extend_from_slice(&e);
        out
    }

    fn noms(b: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        parse_dir(b, true, &mut out);
        out.into_iter().map(|e| e.name).collect()
    }

    /// Point 14 de la revue du 27 décembre : un caractère de deux unités UTF-16 à
    /// cheval sur deux fragments du nom long se lit entier.
    #[test]
    fn nom_long_a_cheval_sur_deux_fragments() {
        for nom in ["douze lettre🙂 et la suite.txt", "treize lettres🙂.txt", "𠀀𠀁𠀂𠀃𠀄𠀅𠀆𠀇𠀈𠀉.txt", "court.txt", "treize_lettre"] {
            assert_eq!(noms(&entrees(nom, b"DOUZEL~1TXT")), [nom]);
        }
    }

    /// Fragments d'une entrée disparue, restés devant un autre nom long : ils ne s'y ajoutent pas.
    #[test]
    fn fragments_orphelins_ecartes() {
        let mut b = entrees("un ancien nom assez long.doc", b"UNANCI~1DOC");
        b.truncate(b.len() - 32);
        b.extend(entrees("un autre nom, long aussi.txt", b"UNAUTR~1TXT"));
        assert_eq!(noms(&b), ["un autre nom, long aussi.txt"]);
        // Même somme de contrôle : la marque de premier fragment les sépare.
        let mut b = entrees("un ancien nom assez long.doc", b"UNAUTR~1TXT");
        b.truncate(b.len() - 32);
        b.extend(entrees("un autre nom, long aussi.txt", b"UNAUTR~1TXT"));
        assert_eq!(noms(&b), ["un autre nom, long aussi.txt"]);
    }
}

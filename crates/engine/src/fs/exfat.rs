//! exFAT.
//!
//! Un fichier est décrit par un « jeu » d'entrées de 32 octets : une entrée
//! Fichier (attributs, dates), une entrée Flux (taille, premier cluster,
//! contiguïté) et une ou plusieurs entrées Nom (15 caractères UTF-16 chacune).
//! Une somme de contrôle couvre tout le jeu.
//!
//! À l'effacement, seul le bit « en usage » du type de chaque entrée est remis
//! à zéro (0x85 devient 0x05…), et les bits du fichier sont libérés dans la
//! table d'allocation. Le nom, la taille, le premier cluster et les dates
//! restent. La somme de contrôle, recalculée avec le bit remis, confirme que le
//! jeu effacé est intact. Le contenu :
//!  - fichier contigu (drapeau « pas de chaîne FAT », le cas courant) : son
//!    emplacement est connu exactement ;
//!  - fichier fragmenté : on suit la chaîne FAT si elle est restée cohérente,
//!    sinon on suppose les clusters contigus, ce qui est signalé.
//!
//! Dans les deux cas, un cluster réattribué depuis vaut `F_OVERWRITTEN`.
//!
//! Certains pilotes (exfat-fuse) rendent au volume la fin d'un dossier qui se
//! vide : les jeux effacés qu'elle contenait ne sont plus reliés à rien. Ils
//! sont recherchés dans l'espace libre, retenus seulement si leur somme de
//! contrôle est exacte, et rangés dans `$Orphelins`.

use std::collections::HashSet;

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::source::{read_vec, Source};

const EOC: u32 = 0xFFFF_FFFF;
const BAD: u32 = 0xFFFF_FFF7;
/// Garde-fou : un dossier exFAT fait au plus 256 Mio, on n'en lit pas plus de 64.
const MAX_DIR: u64 = 64 << 20;
/// Au-delà de cet espace libre, la recherche d'entrées orphelines allongerait trop l'ouverture.
const ORPHAN_SCAN_MAX: u64 = 4 << 30;

struct ExFat {
    cluster: u64,
    heap: u64,
    count: u32,
    fat: Vec<u32>,
    /// Table d'allocation : 1 bit par cluster, à partir du cluster 2.
    bitmap: Vec<u8>,
    vol_len: u64,
}

impl ExFat {
    fn valid(&self, c: u32) -> bool {
        c >= 2 && c - 2 < self.count
    }
    fn offset(&self, c: u32) -> u64 {
        self.heap + (c as u64 - 2) * self.cluster
    }
    fn allocated(&self, c: u32) -> bool {
        bit_set(&self.bitmap, (c - 2) as u64)
    }
    fn clusters_for(&self, len: u64) -> u64 {
        len.div_ceil(self.cluster)
    }

    fn push(runs: &mut Vec<Run>, offset: u64, len: u64) {
        match runs.last_mut() {
            Some(last) if last.offset + last.len == offset && !last.sparse => last.len += len,
            _ => runs.push(Run { offset, len, sparse: false }),
        }
    }

    /// Clusters contigus à partir de `first` : `None` s'ils sortent du volume.
    fn contiguous(&self, first: u32, n: u64) -> Option<Vec<u32>> {
        let last = first as u64 + n.checked_sub(1)?;
        (self.valid(first) && last < self.count as u64 + 2).then(|| (first..=last as u32).collect())
    }

    /// Chaîne FAT de `first`, longue d'exactement `n` clusters et terminée
    /// proprement ; `None` sinon (chaîne effacée, coupée ou bouclée).
    fn chain(&self, first: u32, n: u64) -> Option<Vec<u32>> {
        let mut out = Vec::new();
        let mut c = first;
        let mut seen = HashSet::new();
        loop {
            if !self.valid(c) || !seen.insert(c) || out.len() as u64 >= n {
                return None;
            }
            out.push(c);
            let next = *self.fat.get(c as usize)?;
            if out.len() as u64 == n {
                return (next == EOC).then_some(out);
            }
            if next == EOC || next == BAD {
                return None;
            }
            c = next;
        }
    }

    /// Extents des `len` premiers octets portés par ces clusters.
    fn runs(&self, clusters: &[u32], len: u64) -> Vec<Run> {
        let mut runs = Vec::new();
        let mut left = len;
        for &c in clusters {
            if left == 0 {
                break;
            }
            let n = left.min(self.cluster);
            Self::push(&mut runs, self.offset(c), n);
            left -= n;
        }
        runs
    }
}

/// Date exFAT (heure locale façon DOS, centièmes, décalage UTC) vers un
/// instant. Le booléen dit si le décalage UTC était renseigné : sinon, la date
/// est à l'heure locale du poste, sans fuseau connu.
fn exfat_time(ts: u32, centis: u8, utc: u8) -> Option<(Stamp, bool)> {
    if ts == 0 {
        return None;
    }
    let (y, m, d) = (1980 + (ts >> 25) as i64, (ts >> 21 & 0xF) as i64, (ts >> 16 & 0x1F) as i64);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let centis = centis.min(199);
    let secs = (ts >> 11 & 0x1F) as i64 * 3600 + (ts >> 5 & 0x3F) as i64 * 60 + (ts & 0x1F) as i64 * 2 + (centis / 100) as i64;
    let mut t = days_from_civil(y, m, d) * 86_400 + secs;
    let known = utc & 0x80 != 0;
    if known {
        // Décalage par quarts d'heure, signé sur 7 bits : heure locale − décalage = UTC.
        let q = ((utc << 1) as i8 >> 1) as i64;
        t -= q * 15 * 60;
    }
    Some((Stamp { secs: t, nanos: (centis % 100) as u32 * 10_000_000 }, known))
}

/// Somme de contrôle d'un jeu d'entrées (octets 2 et 3 de la première exclus).
/// `in_use` : calculée comme si les entrées n'avaient pas été effacées.
fn set_checksum(set: &[u8], in_use: bool) -> u16 {
    let mut sum = 0u16;
    for (i, &b) in set.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        let b = if in_use && i % 32 == 0 { b | 0x80 } else { b };
        sum = (sum >> 1 | (sum & 1) << 15).wrapping_add(b as u16);
    }
    sum
}

struct Entry {
    name: String,
    deleted: bool,
    attr: u16,
    first: u32,
    size: u64,
    valid: u64,
    no_chain: bool,
    created: Option<(Stamp, bool)>,
    modified: Option<(Stamp, bool)>,
    accessed: Option<(Stamp, bool)>,
    /// Jeu effacé dont la somme de contrôle ne correspond plus : réutilisé en partie.
    damaged: bool,
    /// Position du jeu dans les octets lus.
    at: usize,
    /// Entrée principale perdue : nom, taille et emplacement sûrs, mais ni dates ni attributs.
    headless: bool,
}

/// Décode les jeux d'entrées d'un dossier, présents et effacés.
/// Nom valide pour exFAT : ni caractère de contrôle ni caractère interdit.
fn plausible_name(units: &[u16]) -> bool {
    !units.is_empty() && units.iter().all(|&u| u >= 0x20 && !matches!(u, 0x22 | 0x2A | 0x2F | 0x3A | 0x3C | 0x3E | 0x3F | 0x5C | 0x7C))
}

/// Entrées Flux et Nom effacées dont l'entrée Fichier a disparu (écrasée, ou
/// dans le cluster précédent réattribué). Sans somme de contrôle, on exige une
/// structure exacte et un nom plausible.
fn headless(bytes: &[u8], i: usize) -> Option<(Entry, usize)> {
    let entry = |k: usize| bytes.get(k * 32..k * 32 + 32);
    let stream = entry(i)?;
    let name_len = stream[3] as usize;
    let names = name_len.div_ceil(15);
    let (valid, size, first) = (le64(stream, 8), le64(stream, 24), le32(stream, 20));
    if stream[0] != 0x40 || stream[1] & 0x01 == 0 || stream[1] & 0xFC != 0 || name_len == 0 || size == 0 || valid > size || first < 2 {
        return None;
    }
    let mut units = Vec::with_capacity(names * 15);
    for k in 0..names {
        let ne = entry(i + 1 + k)?;
        if ne[0] != 0x41 || ne[1] != 0 {
            return None;
        }
        units.extend(ne[2..32].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])));
    }
    // Après le nom, les caractères inutilisés de la dernière entrée sont à zéro.
    if units[name_len..].iter().any(|&u| u != 0) {
        return None;
    }
    units.truncate(name_len);
    if !plausible_name(&units) {
        return None;
    }
    let e = Entry {
        name: String::from_utf16_lossy(&units),
        deleted: true,
        attr: 0,
        first,
        size,
        valid,
        no_chain: stream[1] & 0x02 != 0,
        created: None,
        modified: None,
        accessed: None,
        damaged: false,
        at: i * 32,
        headless: true,
    };
    Some((e, 1 + names))
}

/// Décode les jeux d'entrées d'un dossier, présents et effacés. `loose` :
/// retient aussi les jeux effacés privés de leur entrée principale.
fn parse_dir(bytes: &[u8], label: &mut Option<String>, loose: bool, out: &mut Vec<Entry>) {
    let n = bytes.len() / 32;
    let entry = |i: usize| &bytes[i * 32..i * 32 + 32];
    let mut i = 0;
    let mut ended = false;
    while i < n {
        let e = entry(i);
        let kind = e[0];
        if kind == 0x00 {
            // Fin du dossier. Au-delà, on ne retient que des jeux effacés dont
            // la somme de contrôle est juste : des restes certains, pas du bruit.
            ended = true;
            i += 1;
            continue;
        }
        if kind == 0x83 && label.is_none() {
            let len = (e[1] as usize).min(11);
            *label = Some(utf16le(&e[2..2 + len * 2]));
        }
        if loose && kind == 0x40 {
            if let Some((e, used)) = headless(bytes, i) {
                out.push(e);
                i += used;
                continue;
            }
        }
        if kind & 0x7F != 0x05 || (ended && kind & 0x80 != 0) {
            i += 1;
            continue;
        }
        let deleted = kind & 0x80 == 0;
        let secondary = e[1] as usize;
        if !(2..=18).contains(&secondary) || i + secondary >= n {
            i += 1;
            continue;
        }
        let stream = entry(i + 1);
        // Les entrées secondaires doivent avoir le même état que l'entrée principale.
        let state = |t: u8| if deleted { t & 0x80 == 0 } else { t & 0x80 != 0 };
        if stream[0] & 0x7F != 0x40 || !state(stream[0]) {
            i += 1;
            continue;
        }
        let name_len = stream[3] as usize;
        let names = name_len.div_ceil(15);
        if name_len == 0 || names + 1 > secondary {
            i += 1;
            continue;
        }
        let mut units: Vec<u16> = Vec::with_capacity(names * 15);
        let mut ok = true;
        for k in 0..names {
            let ne = entry(i + 2 + k);
            if ne[0] & 0x7F != 0x41 || !state(ne[0]) {
                ok = false;
                break;
            }
            units.extend(ne[2..32].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])));
        }
        if !ok {
            i += 1;
            continue;
        }
        units.truncate(name_len);
        let set = &bytes[i * 32..(i + 1 + secondary) * 32];
        let checksum_ok = set_checksum(set, deleted) == le16(e, 2);
        if !checksum_ok && (!deleted || ended) {
            // Jeu présent mais incohérent, ou reste douteux après la fin : on ne s'y fie pas.
            i += 1;
            continue;
        }
        out.push(Entry {
            name: String::from_utf16_lossy(&units),
            deleted,
            attr: le16(e, 4),
            first: le32(stream, 20),
            size: le64(stream, 24),
            valid: le64(stream, 8),
            no_chain: stream[1] & 0x02 != 0,
            created: exfat_time(le32(e, 8), e[20], e[22]),
            modified: exfat_time(le32(e, 12), e[21], e[23]),
            accessed: exfat_time(le32(e, 16), 0, e[24]),
            damaged: deleted && !checksum_ok,
            at: i * 32,
            headless: false,
        });
        i += 1 + secondary;
    }
}

/// Nœud d'un jeu d'entrées. Rend aussi les clusters du contenu s'il s'agit
/// d'un dossier, et `false` si ces clusters ont été supposés contigus.
fn build(fs: &ExFat, e: Entry, parent: u32, deleted: bool) -> (Node, Option<Vec<u32>>, bool) {
    let is_dir = e.attr & 0x10 != 0;
    let mut flags = dos_attr_flags(e.attr as u32);
    let n = fs.clusters_for(e.size);
    let (clusters, exact) = if n == 0 || !fs.valid(e.first) {
        (None, true)
    } else if e.no_chain {
        (fs.contiguous(e.first, n), true)
    } else {
        match fs.chain(e.first, n) {
            Some(c) => (Some(c), true),
            None if deleted => (fs.contiguous(e.first, n), false),
            None => (None, true),
        }
    };
    if (deleted && clusters.as_ref().is_some_and(|c| c.iter().any(|&c| fs.allocated(c)))) || e.damaged {
        flags |= F_OVERWRITTEN;
    }
    if e.size > 0 && clusters.is_none() {
        flags |= F_NO_DATA;
    }
    let mut data = DataLoc::None;
    let mut dir = None;
    if let Some(cl) = clusters {
        if is_dir {
            dir = Some(cl);
        } else {
            // Au-delà de la longueur valide, le contenu n'a jamais été écrit : il se lit comme des zéros.
            // Les clusters entiers sont gardés : la fin du dernier (slack) reste examinable.
            let valid = e.valid.min(e.size);
            let mut runs = unwritten_after(&fs.runs(&cl, cl.len() as u64 * fs.cluster), valid);
            for r in runs.iter_mut().filter(|r| r.offset != 0) {
                r.len = r.len.min(fs.vol_len.saturating_sub(r.offset));
            }
            data = DataLoc::Runs(runs.into());
        }
    }
    let mut node = Node::dir(parent, e.name, if deleted { Status::Deleted } else { Status::Allocated });
    node.is_dir = is_dir;
    node.size = if is_dir { 0 } else { e.size };
    node.flags = flags;
    node.set_times(e.created.map(|t| t.0), e.modified.map(|t| t.0), e.accessed.map(|t| t.0));
    // Une date sans décalage UTC renseigné est à l'heure locale du poste d'origine.
    if [e.created, e.modified, e.accessed].iter().flatten().any(|t| !t.1) {
        node.basis = TimeBasis::Local;
    }
    node.precision = 2;
    node.fs_ref = e.first as u64;
    node.data = data;
    (node, dir, exact)
}

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let b = read_vec(src.as_ref(), 0, 512)?;
    if b.len() < 512 || slice(&b, 3, 8) != b"EXFAT   " {
        trm!(bail!("secteur d'amorçage exFAT absent", "exFAT boot sector missing"));
    }
    let (bps_shift, spc_shift) = (b[108] as u32, b[109] as u32);
    if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
        trm!(bail!("paramètres exFAT invalides (secteur 2^{bps_shift}, cluster 2^{})", "invalid exFAT parameters (sector 2^{bps_shift}, cluster 2^{})", bps_shift + spc_shift));
    }
    let bps = 1u64 << bps_shift;
    let cluster = bps << spc_shift;
    let (fat_off, fat_len) = (le32(&b, 80) as u64, le32(&b, 84) as u64);
    let heap = le32(&b, 88) as u64 * bps;
    let count = le32(&b, 92);
    let root = le32(&b, 96);
    // Deux FAT (TexFAT) : le drapeau « FAT active » désigne celle à lire.
    let active = if b[110] == 2 && le16(&b, 106) & 1 != 0 { 1 } else { 0 };
    let fat_bytes = ((count as u64 + 2) * 4).min(fat_len * bps).min(1 << 31) as usize;
    let raw = read_vec(src.as_ref(), (fat_off + active * fat_len) * bps, fat_bytes)?;
    let fat: Vec<u32> = (0..raw.len() / 4).map(|i| le32(&raw, i * 4)).collect();
    let mut fs = ExFat { cluster, heap, count, fat, bitmap: Vec::new(), vol_len: src.len() };
    if !fs.valid(root) {
        trm!(bail!("premier cluster du dossier racine invalide ({root})", "invalid first cluster of the root folder ({root})"));
    }

    // Lit un dossier ou un fichier présent : chaîne FAT, ou clusters contigus.
    let read_clusters = |fs: &ExFat, clusters: &[u32], len: u64| -> Vec<u8> {
        let runs = fs.runs(clusters, len.min(MAX_DIR));
        let mut v = vec![0u8; runs_len(&runs) as usize];
        let n = read_runs(src.as_ref(), &runs, 0, &mut v).unwrap_or(0);
        v.truncate(n);
        v
    };
    // Le dossier racine n'a pas de taille déclarée : il suit toujours la FAT.
    let mut root_clusters = Vec::new();
    let mut c = root;
    let mut seen = HashSet::new();
    while fs.valid(c) && seen.insert(c) && (root_clusters.len() as u64) * cluster < MAX_DIR {
        root_clusters.push(c);
        match fs.fat.get(c as usize) {
            Some(&next) if next != EOC && next != BAD => c = next,
            _ => break,
        }
    }
    let root_bytes = read_clusters(&fs, &root_clusters, root_clusters.len() as u64 * cluster);

    // Table d'allocation, décrite dans le dossier racine.
    for e in root_bytes.chunks_exact(32) {
        if e[0] == 0x81 && e[1] & 1 == active as u8 {
            let (first, len) = (le32(e, 20), le64(e, 24));
            let need = (count as u64).div_ceil(8);
            if len >= need {
                let clusters = fs.contiguous(first, fs.clusters_for(need)).or_else(|| fs.chain(first, fs.clusters_for(need)));
                if let Some(cl) = clusters {
                    fs.bitmap = read_clusters(&fs, &cl, need);
                }
            }
            break;
        }
    }
    let mut notes = vec![tr!("Fichiers effacés exFAT : un fichier contigu est retrouvé exactement ; un fichier fragmenté dont la chaîne FAT a été effacée est reconstruit en supposant des clusters contigus.", "exFAT deleted files: a contiguous file is found exactly; a fragmented file whose FAT chain was erased is rebuilt assuming contiguous clusters.").to_string()];
    let have_bitmap = fs.bitmap.len() as u64 * 8 >= count as u64;
    if !have_bitmap {
        notes.push(tr!("Table d'allocation exFAT illisible : l'espace non alloué et l'état des clusters des fichiers effacés sont inconnus.", "Unreadable exFAT allocation table: the unallocated space and the cluster state of deleted files are unknown.").into());
        fs.bitmap = vec![0xFF; (count as usize).div_ceil(8)];
    }

    let mut cat = Catalog::new();
    let mut label = None;
    let mut visited: HashSet<u32> = HashSet::from([root]);
    // Jeux déjà rangés (premier cluster, nom) : la recherche d'orphelins ne les reprend pas.
    let mut known: HashSet<(u32, String)> = HashSet::new();
    let mut stack: Vec<(Vec<u8>, u32, bool, u32)> = vec![(root_bytes, ROOT, false, 0)];
    let mut done = 0u64;
    let mut guessed = 0u32;
    while let Some((bytes, parent, parent_deleted, depth)) = stack.pop() {
        let mut entries = Vec::new();
        let mut no_label = None;
        parse_dir(&bytes, if parent == ROOT { &mut label } else { &mut no_label }, false, &mut entries);
        for e in entries {
            known.insert((e.first, e.name.clone()));
            let deleted = e.deleted || parent_deleted;
            let (node, dir, exact) = build(&fs, e, parent, deleted);
            guessed += !exact as u32;
            let first = node.fs_ref as u32;
            let id = cat.add(node);
            if let Some(cl) = dir {
                if depth < 64 && visited.insert(first) {
                    stack.push((read_clusters(&fs, &cl, MAX_DIR), id, deleted, depth + 1));
                }
            }
        }
        done += 1;
        if done.is_multiple_of(64) {
            progress(done, done + stack.len() as u64);
        }
    }

    // ---- jeux effacés restés dans des clusters de dossier rendus au volume
    let free_runs = if have_bitmap { bitmap_free_runs(&fs.bitmap, count as u64, cluster, heap) } else { Vec::new() };
    let free_bytes = runs_len(&free_runs);
    if free_bytes <= ORPHAN_SCAN_MAX {
        let mut found: Vec<(u32, Entry)> = Vec::new();
        let mut buf = Vec::new();
        for r in &free_runs {
            let mut pos = 0u64;
            while pos < r.len {
                let n = (r.len - pos).min(4 << 20);
                buf.resize(n as usize, 0);
                let got = read_runs(src.as_ref(), std::slice::from_ref(r), pos, &mut buf).unwrap_or(0);
                buf.truncate(got);
                let mut entries = Vec::new();
                parse_dir(&buf, &mut None, true, &mut entries);
                for e in entries.into_iter().filter(|e| e.deleted && !e.damaged && !known.contains(&(e.first, e.name.clone()))) {
                    let c = ((r.offset + pos + e.at as u64 - heap) / cluster) as u32 + 2;
                    found.push((c, e));
                }
                pos += n.max(1);
            }
        }
        let partial = found.iter().filter(|(_, e)| e.headless).count();
        if partial > 0 {
            notes.push(trf!(
                "{partial} fichier(s) effacé(s) retrouvé(s) sans leur entrée principale : nom, taille et emplacement exacts, \
                 mais dates et attributs perdus, et un dossier y apparaît comme un fichier.", "{partial} deleted file(s) found without their main entry: exact name, size and location, but dates and attributes lost, and a folder appears there as a file."
            ));
        }
        if !found.is_empty() {
            let orphans = cat.virtual_dir("$Orphelins");
            // D'abord tous les nœuds, puis le rattachement : un dossier orphelin
            // accueille les jeux trouvés dans ses propres clusters.
            let mut owner: std::collections::HashMap<u32, u32> = Default::default();
            let mut placed: Vec<(u32, u32)> = Vec::new();
            for (c, e) in found {
                let (mut node, dir, exact) = build(&fs, e, orphans, true);
                guessed += !exact as u32;
                node.status = Status::Orphan;
                let id = cat.add(node);
                for cl in dir.into_iter().flatten() {
                    owner.entry(cl).or_insert(id);
                }
                placed.push((id, c));
            }
            for (id, c) in placed {
                if let Some(&dir) = owner.get(&c).filter(|&&d| d != id) {
                    cat.nodes[id as usize].parent = dir;
                }
            }
            notes.push(tr!("Jeux d'entrées effacés retrouvés dans l'espace libre, hors de tout dossier (le pilote avait rendu ces clusters de dossier au volume) : rangés dans « $Orphelins ».", "Deleted entry sets found in the free space, outside any folder (the driver had given these folder clusters back to the volume): placed in “$Orphelins”.").into());
        }
    } else {
        notes.push(trf!(
            "Espace libre trop grand ({}) : les entrées effacées détachées de leur dossier n'ont pas été recherchées. Le carving reste possible.", "Free space too large ({}): deleted entries detached from their folder were not searched for. Carving remains possible.",
            fmt_size(free_bytes)
        ));
    }
    if guessed > 0 {
        notes.push(trf!("{guessed} fichier(s) effacé(s) fragmenté(s) : contenu supposé contigu, possiblement incomplet ou mêlé à d'autres données.", "{guessed} fragmented deleted file(s): content assumed contiguous, possibly incomplete or mixed with other data."));
    }
    cat.finish();
    Ok(FsScan { catalog: cat, label: label.unwrap_or_default(), cluster_size: cluster as u32, free_runs, notes, external: None, encryption: None })
}

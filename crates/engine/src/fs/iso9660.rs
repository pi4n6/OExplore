//! ISO 9660 (CD, DVD, images .iso), avec les extensions Joliet (noms Unicode
//! de Windows) et Rock Ridge (noms longs, droits, liens et dates POSIX).
//!
//! L'arborescence lue est celle qui porte le plus d'information : Rock Ridge
//! s'il est présent (ses noms et ses dates, sur l'arbre principal), sinon
//! Joliet, sinon les noms ISO 9660 (« NOM.EXT;1 », rendus sans leur numéro
//! de version). Les fichiers en plusieurs extents sont reconstitués, les
//! répertoires déplacés par Rock Ridge (au-delà de huit niveaux) remis à leur
//! place, et l'image d'amorçage El Torito est exposée.
//!
//! Les dates ISO 9660 portent leur décalage par rapport à l'UTC : elles sont
//! converties en UTC. Un disque ISO 9660 n'a pas de table d'allocation : il
//! n'y a ni fichiers effacés ni espace libre à proprement parler.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::source::{read_vec, ImageSource, Source};

/// Au plus tant d'éléments : un disque réel en compte rarement plus de quelques centaines de milliers.
const MAX_NODES: usize = 4_000_000;
/// Profondeur au plus (ISO 9660 en limite à 8, Rock Ridge les relocalise).
const MAX_DEPTH: usize = 64;
/// Taille au plus d'un répertoire lu.
const MAX_DIR: u64 = 64 << 20;

/// Descripteurs de volume utiles.
struct Descriptors {
    block: u64,
    primary: Vec<u8>,
    joliet: Option<Vec<u8>>,
    boot_catalog: Option<u64>,
    space: u64,
}

fn both16(b: &[u8], o: usize) -> u16 {
    le16(b, o)
}
fn both32(b: &[u8], o: usize) -> u32 {
    le32(b, o)
}

/// Vrai si la source porte un volume ISO 9660 (descripteur « CD001 » au secteur 16).
pub fn detect(head: &[u8]) -> bool {
    slice(head, 0x8001, 5) == b"CD001"
}

/// Taille déclarée par le descripteur principal, en octets.
pub fn declared_len(src: &dyn ImageSource) -> Option<u64> {
    let d = read_descriptors(src).ok()?;
    d.space.checked_mul(d.block)
}

fn read_descriptors(src: &dyn ImageSource) -> Result<Descriptors> {
    let mut primary = None;
    let mut joliet = None;
    let mut boot_catalog = None;
    for i in 16..16 + 64u64 {
        let d = read_vec(src, i * 2048, 2048)?;
        if d.len() < 2048 || slice(&d, 1, 5) != b"CD001" {
            break;
        }
        match d[0] {
            0 if slice(&d, 7, 23) == b"EL TORITO SPECIFICATION" => boot_catalog = Some(le32(&d, 0x47) as u64),
            1 if primary.is_none() => primary = Some(d),
            2 if matches!(slice(&d, 88, 3), b"%/@" | b"%/C" | b"%/E") => joliet = Some(d),
            255 => break,
            _ => {}
        }
    }
    let Some(primary) = primary else { trm!(bail!("descripteur de volume principal ISO 9660 introuvable", "ISO 9660 primary volume descriptor not found")) };
    let block = both16(&primary, 128) as u64;
    if !matches!(block, 512 | 1024 | 2048) {
        trm!(bail!("taille de bloc ISO 9660 invalide ({block})", "invalid ISO 9660 block size ({block})"));
    }
    let space = both32(&primary, 80) as u64;
    Ok(Descriptors { block, primary, joliet, boot_catalog, space })
}

/// Date d'un enregistrement de répertoire (7 octets) : années depuis 1900,
/// mois, jour, heure, minute, seconde, décalage en quarts d'heure. En UTC.
fn date7(b: &[u8]) -> Option<Stamp> {
    if b.len() < 7 || b[1] == 0 || b[2] == 0 {
        return None;
    }
    let (y, mo, d, h, mi, s) = (1900 + b[0] as i64, b[1] as i64, b[2] as i64, b[3] as i64, b[4] as i64, b[5] as i64);
    if mo > 12 || d > 31 || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let offset = (b[6] as i8) as i64 * 15 * 60;
    Some(Stamp::secs(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - offset))
}

/// Date en chiffres (17 octets : « AAAAMMJJHHMMSScc » et décalage). En UTC.
fn date17(b: &[u8]) -> Option<Stamp> {
    if b.len() < 17 || !b[..16].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = |o: usize, l: usize| std::str::from_utf8(&b[o..o + l]).ok()?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s, cs) = (n(0, 4)?, n(4, 2)?, n(6, 2)?, n(8, 2)?, n(10, 2)?, n(12, 2)?, n(14, 2)?);
    if y == 0 || mo == 0 || mo > 12 || d == 0 || d > 31 {
        return None;
    }
    let offset = (b[16] as i8) as i64 * 15 * 60;
    Some(Stamp { secs: days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - offset, nanos: cs as u32 * 10_000_000 })
}

/// Ce que Rock Ridge dit d'un enregistrement.
#[derive(Default)]
struct RockRidge {
    name: Option<String>,
    mode: Option<u32>,
    symlink: Option<String>,
    /// Création, modification, accès, changement d'attributs.
    times: [Option<Stamp>; 4],
    /// Répertoire déplacé : sa vraie place est ailleurs (RE), ou il est ici (CL).
    relocated: bool,
    child_link: Option<u64>,
}

/// Parcourt les entrées SUSP d'une zone d'usage système, et leurs suites (CE).
fn parse_susp(src: &dyn ImageSource, area: &[u8], block: u64, rr: &mut RockRidge) {
    let mut zones: Vec<Vec<u8>> = vec![area.to_vec()];
    let mut followed = 0;
    let mut name = String::new();
    let mut link = String::new();
    while let Some(z) = zones.pop() {
        let mut p = 0usize;
        while p + 4 <= z.len() {
            let (sig, len) = (&z[p..p + 2], z[p + 2] as usize);
            if len < 4 || p + len > z.len() {
                break;
            }
            let e = &z[p..p + len];
            match sig {
                b"NM" if len >= 5 => {
                    let flags = e[4];
                    if flags & 0x06 == 0 {
                        name.push_str(&String::from_utf8_lossy(&e[5..]));
                    }
                }
                b"PX" if len >= 36 => rr.mode = Some(le32(e, 4)),
                b"TF" if len >= 5 => {
                    let flags = e[4];
                    let long = flags & 0x80 != 0;
                    let size = if long { 17 } else { 7 };
                    let mut at = 5;
                    // Ordre : création, modification, accès, attributs, sauvegarde, expiration, effet.
                    for bit in 0..7 {
                        if flags >> bit & 1 == 0 {
                            continue;
                        }
                        let v = e.get(at..at + size).and_then(|b| if long { date17(b) } else { date7(b) });
                        at += size;
                        if bit < 4 {
                            rr.times[bit] = v;
                        }
                    }
                }
                b"SL" if len >= 5 => {
                    let mut q = 5;
                    while q + 2 <= e.len() {
                        let (flags, clen) = (e[q], e[q + 1] as usize);
                        let comp = e.get(q + 2..q + 2 + clen).unwrap_or(&[]);
                        if !link.is_empty() && !link.ends_with('/') {
                            link.push('/');
                        }
                        match flags & 0x0E {
                            0x02 => link.push('.'),
                            0x04 => link.push_str(".."),
                            0x08 => link.push('/'),
                            _ => link.push_str(&String::from_utf8_lossy(comp)),
                        }
                        q += 2 + clen;
                    }
                }
                b"RE" => rr.relocated = true,
                b"CL" if len >= 12 => rr.child_link = Some(le32(e, 4) as u64),
                b"CE" if len >= 28 && followed < 16 => {
                    followed += 1;
                    let (blk, off, clen) = (le32(e, 4) as u64, le32(e, 12) as u64, le32(e, 20) as usize);
                    if clen <= 64 * 1024 {
                        if let Ok(more) = read_vec(src, blk * block + off, clen) {
                            zones.push(more);
                        }
                    }
                }
                b"ST" => break,
                _ => {}
            }
            p += len;
        }
    }
    if !name.is_empty() {
        rr.name = Some(name);
    }
    if !link.is_empty() {
        rr.symlink = Some(link);
    }
}

/// Nom affichable d'un enregistrement : Joliet (UCS-2 grand-boutiste) ou
/// ISO 9660, sans le numéro de version « ;1 » ni le point final d'un nom
/// sans extension.
fn record_name(raw: &[u8], joliet: bool) -> String {
    let mut name = if joliet { utf16be(raw) } else { String::from_utf8_lossy(raw).into_owned() };
    if let Some(i) = name.rfind(';') {
        if name[i + 1..].bytes().all(|c| c.is_ascii_digit()) {
            name.truncate(i);
        }
    }
    if name.ends_with('.') && name.len() > 1 {
        name.pop();
    }
    name
}

/// Un enregistrement de répertoire décodé.
struct Record {
    name: Vec<u8>,
    extent: u64,
    size: u64,
    flags: u8,
    date: Option<Stamp>,
    system_use: Vec<u8>,
}

/// Enregistrements d'un répertoire (ses données lues en entier).
fn records(data: &[u8], block: usize) -> Vec<Record> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        let len = data[p] as usize;
        if len == 0 {
            // Fin des enregistrements de ce bloc : ils ne chevauchent jamais deux blocs.
            p = (p / block + 1) * block;
            continue;
        }
        if len < 34 || p + len > data.len() {
            break;
        }
        let r = &data[p..p + len];
        let nlen = r[32] as usize;
        if 33 + nlen > len {
            break;
        }
        let su_start = 33 + nlen + if nlen.is_multiple_of(2) { 1 } else { 0 };
        out.push(Record {
            name: r[33..33 + nlen].to_vec(),
            extent: both32(r, 2) as u64 + r[1] as u64,
            size: both32(r, 10) as u64,
            flags: r[25],
            date: date7(&r[18..25]),
            system_use: r.get(su_start..).unwrap_or(&[]).to_vec(),
        });
        p += len;
    }
    out
}

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let d = read_descriptors(src.as_ref())?;
    let block = d.block;
    let mut notes = Vec::new();
    // Rock Ridge : l'entrée « SP » dans le répertoire racine (enregistrement « . »).
    let root_rec = records(slice(&d.primary, 156, 34), 2048);
    let Some(root) = root_rec.first() else { trm!(bail!("répertoire racine ISO 9660 illisible", "unreadable ISO 9660 root directory")) };
    let root_dir = read_vec(src.as_ref(), root.extent * block, root.size.min(MAX_DIR) as usize)?;
    let has_rr = records(&root_dir, block as usize).first().is_some_and(|dot| dot.system_use.starts_with(b"SP") && slice(&dot.system_use, 4, 2) == [0xBE, 0xEF]);
    let (tree, joliet) = match (&d.joliet, has_rr) {
        (_, true) => (&d.primary, false),
        (Some(j), false) => (j, true),
        (None, false) => (&d.primary, false),
    };
    let label = if joliet { utf16be(slice(tree, 40, 32)) } else { String::from_utf8_lossy(slice(&d.primary, 40, 32)).into_owned() };
    notes.push(match (has_rr, d.joliet.is_some()) {
        (true, true) => tr!("ISO 9660 avec Rock Ridge et Joliet : noms, droits et dates de Rock Ridge.", "ISO 9660 with Rock Ridge and Joliet: Rock Ridge names, permissions and dates.").to_string(),
        (true, false) => tr!("ISO 9660 avec Rock Ridge : noms longs, droits, liens et dates POSIX.", "ISO 9660 with Rock Ridge: long names, permissions, links and POSIX dates.").to_string(),
        (false, true) => tr!("ISO 9660 avec Joliet : noms Unicode.", "ISO 9660 with Joliet: Unicode names.").to_string(),
        (false, false) => tr!("ISO 9660 sans extension : noms courts (8.3).", "ISO 9660 without extension: short names (8.3).").to_string(),
    });
    if let Some(t) = date17(slice(&d.primary, 813, 17)) {
        notes.push(trf!("Volume créé le {} (UTC), selon son descripteur.", "Volume created on {} (UTC), according to its descriptor.", fmt_stamp(t, 2)));
    }

    let mut cat = Catalog::new();
    let root_entry = records(slice(tree, 156, 34), 2048).into_iter().next();
    let Some(root_entry) = root_entry else { trm!(bail!("répertoire racine illisible", "unreadable root directory")) };
    if let Some(t) = root_entry.date {
        cat.nodes[ROOT as usize].set_times(None, Some(t), None);
    }
    let mut seen: HashSet<u64> = HashSet::new();
    seen.insert(root_entry.extent);
    // (répertoire : extent, taille, nœud, profondeur)
    let mut queue = vec![(root_entry.extent, root_entry.size, ROOT, 0usize)];
    let mut loops = 0u64;
    let mut done = 0u64;
    while let Some((extent, size, parent, depth)) = queue.pop() {
        if cat.nodes.len() >= MAX_NODES {
            notes.push(trf!("Arborescence arrêtée à {MAX_NODES} éléments.", "Tree stopped at {MAX_NODES} items."));
            break;
        }
        let data = read_vec(src.as_ref(), extent * block, size.min(MAX_DIR) as usize)?;
        done += 1;
        progress(done, done + queue.len() as u64);
        let recs = records(&data, block as usize);
        let mut i = 0;
        while i < recs.len() {
            let r = &recs[i];
            i += 1;
            if r.name == [0] || r.name == [1] {
                continue;
            }
            let mut rr = RockRidge::default();
            if has_rr && !joliet {
                parse_susp(src.as_ref(), &r.system_use, block, &mut rr);
            }
            if rr.relocated {
                continue;
            }
            let mut is_dir = r.flags & 0x02 != 0;
            let (mut extent_dir, mut dir_size) = (r.extent, r.size);
            if let Some(cl) = rr.child_link {
                // Répertoire relocalisé : son contenu est au bloc indiqué ; sa taille est celle de son « . ».
                let head = read_vec(src.as_ref(), cl * block, block as usize).unwrap_or_default();
                if let Some(dot) = records(&head, block as usize).into_iter().next() {
                    is_dir = true;
                    extent_dir = dot.extent;
                    dir_size = dot.size;
                }
            }
            let name = rr.name.clone().unwrap_or_else(|| record_name(&r.name, joliet));
            let mut node = Node::dir(parent, name, Status::Allocated);
            node.is_dir = is_dir;
            node.fs_ref = extent_dir;
            node.basis = TimeBasis::Utc;
            node.precision = 0;
            if r.flags & 0x01 != 0 {
                node.flags |= F_HIDDEN;
            }
            let modified = rr.times[1].or(r.date);
            node.set_times(rr.times[0], modified, rr.times[2]);
            if rr.times.iter().any(|t| t.is_some_and(|t| t.nanos != 0)) {
                node.precision = 2;
            }
            if let Some(c) = rr.times[3] {
                node.extra_mut().changed = Some(c);
            }
            if let Some(target) = &rr.symlink {
                node.flags |= F_SYMLINK;
                node.size = target.len() as u64;
                node.data = DataLoc::Inline(Arc::from(target.as_bytes()));
            } else if !is_dir {
                // Fichier en plusieurs extents : enregistrements consécutifs, bit 7 levé sauf au dernier.
                let mut runs = vec![Run { offset: r.extent * block, len: r.size, sparse: false }];
                let mut flags = r.flags;
                while flags & 0x80 != 0 && i < recs.len() && recs[i].name == r.name {
                    runs.push(Run { offset: recs[i].extent * block, len: recs[i].size, sparse: false });
                    flags = recs[i].flags;
                    i += 1;
                }
                runs.retain(|run| run.len > 0);
                node.size = runs_len(&runs);
                node.data = if runs.is_empty() { DataLoc::None } else { DataLoc::Runs(runs.into()) };
            }
            let id = cat.add(node);
            if is_dir && rr.symlink.is_none() {
                if depth + 1 >= MAX_DEPTH || !seen.insert(extent_dir) {
                    loops += 1;
                    continue;
                }
                queue.push((extent_dir, dir_size, id, depth + 1));
            }
        }
    }
    if loops > 0 {
        notes.push(trf!("{loops} répertoire(s) non parcouru(s) : déjà vu(s) (boucle) ou trop profond(s).", "{loops} directory(ies) not browsed: already seen (loop) or too deep."));
    }
    // Image d'amorçage El Torito : catalogue d'amorçage, entrée initiale.
    if let Some(lba) = d.boot_catalog {
        let bc = read_vec(src.as_ref(), lba * block, 64).unwrap_or_default();
        if bc.len() >= 64 && bc[0] == 1 && bc[32] == 0x88 {
            let (count, start) = (le16(&bc, 32 + 6) as u64, le32(&bc, 32 + 8) as u64);
            // Le nombre de secteurs virtuels (512 octets) ne dit pas toujours la vraie taille.
            let len = (count.max(4) * 512).min(src.len().saturating_sub(start * block));
            if len > 0 {
                let dir = cat.virtual_dir("$Amorçage (El Torito)");
                let mut node = Node::dir(dir, "image d'amorçage", Status::Virtual);
                node.is_dir = false;
                node.size = len;
                node.fs_ref = start;
                node.data = DataLoc::Runs(Arc::from(vec![Run { offset: start * block, len, sparse: false }]));
                cat.add(node);
                notes.push(trf!(
                    "Disque amorçable (El Torito) : image d'amorçage au bloc {start}, exposée sous « $Amorçage (El Torito) » (taille déclarée : {} secteurs de 512 octets).", "Bootable disk (El Torito): boot image at block {start}, exposed under “$Amorçage (El Torito)” (declared size: {} sectors of 512 bytes).",
                    count
                ));
            }
        }
    }
    cat.finish();
    Ok(FsScan { catalog: cat, label: label.trim().to_string(), cluster_size: block as u32, free_runs: Vec::new(), notes, external: None, encryption: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_avec_decalage() {
        // 2021-03-04 06:06:07 à UTC+1 (4 quarts d'heure) : 05:06:07 UTC.
        let t = date7(&[121, 3, 4, 6, 6, 7, 4]).unwrap();
        assert_eq!(t.secs, 1_614_834_367);
        let t = date17(b"2021030406060750\x04").unwrap();
        assert_eq!((t.secs, t.nanos), (1_614_834_367, 500_000_000));
        assert!(date7(&[0; 7]).is_none());
        assert!(date17(&[b'0'; 17]).is_none());
    }

    #[test]
    fn noms_sans_version() {
        assert_eq!(record_name(b"LISEZ.TXT;1", false), "LISEZ.TXT");
        assert_eq!(record_name(b"SANSEXT.;1", false), "SANSEXT");
        assert_eq!(record_name(&[0, b'a', 0, 0xE9], true), "aé");
    }
}

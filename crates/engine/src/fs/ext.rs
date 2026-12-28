//! ext2 / ext3 / ext4.
//!
//! Deux sources de fichiers effacés :
//!  - les entrées de dossier encore présentes dans l'espace récupéré par
//!    l'entrée précédente (le nom et le numéro d'inode survivent) ;
//!  - les inodes portant une date d'effacement, balayés dans les tables.
//!
//! Sont lus aussi le propriétaire (uid, gid, droits) et les attributs
//! étendus (`user.*`, `security.*`, ACL POSIX…), dans l'inode ou dans leur
//! bloc : chacun devient un élément « fichier:attribut », comme un flux NTFS.
//!
//! Limite connue : ext3 et ext4 remettent à zéro les pointeurs de blocs à
//! l'effacement. On retrouve donc le nom et les dates, rarement le contenu
//! (il faudrait exploiter le journal, ce qui n'est pas encore fait).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::source::{read_vec, ImageSource, Source};

const EXTENTS_FL: u32 = 0x8_0000;
const INLINE_FL: u32 = 0x1000_0000;
/// Attribut étendu qui porte la suite d'un contenu rangé dans l'inode.
const INLINE_ATTR: &str = "system.data";
/// Dossier indexé (htree).
const INDEX_FL: u32 = 0x1000;
const MAX_ORPHANS: usize = 200_000;

struct Ext<'a> {
    src: &'a dyn ImageSource,
    bs: u64,
    inode_size: u64,
    ipg: u64,
    bpg: u64,
    inodes_count: u64,
    blocks_count: u64,
    first_data_block: u64,
    /// Par groupe : (bitmap des blocs, table d'inodes, inodes jamais utilisés, drapeaux)
    groups: Vec<(u64, u64, u64, u16)>,
    /// Graine des sommes de contrôle (metadata_csum) ; `None` : pas de sommes.
    csum_seed: Option<u32>,
}

/// Table du CRC-32C (Castagnoli, réfléchi), celui des sommes de contrôle ext4.
const fn crc32c_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
const CRC32C: [u32; 256] = crc32c_table();

/// CRC-32C sans inversion finale, à la manière du noyau (`ext4_chksum`).
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32C[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Vérifie la somme de contrôle d'un inode (metadata_csum). `None` : rien à vérifier.
fn inode_csum_ok(seed: u32, ino: u64, raw: &[u8]) -> Option<bool> {
    if raw.len() < 128 {
        return None;
    }
    let extra = if raw.len() > 128 { le16(raw, 128) as usize } else { 0 };
    let has_hi = extra >= 4 && raw.len() >= 0x84;
    let stored = le16(raw, 0x7C) as u32 | if has_hi { (le16(raw, 0x82) as u32) << 16 } else { 0 };
    let mut copy = raw.to_vec();
    copy[0x7C..0x7E].fill(0);
    if has_hi {
        copy[0x82..0x84].fill(0);
    }
    let mut crc = crc32c(seed, &(ino as u32).to_le_bytes());
    crc = crc32c(crc, &raw[0x64..0x68]);
    crc = crc32c(crc, &copy);
    let crc = if has_hi { crc } else { crc & 0xFFFF };
    Some(crc == stored)
}

struct Inode {
    mode: u16,
    size: u64,
    atime: Option<Stamp>,
    mtime: Option<Stamp>,
    /// Dernier changement de l'inode (droits, liens, taille…), pas la création.
    ctime: Option<Stamp>,
    dtime: u32,
    /// Création : seulement dans la partie étendue d'un inode ext4 qui la porte.
    crtime: Option<Stamp>,
    /// Les dates ont leur fraction de seconde (champs `*_extra`).
    fine: bool,
    links: u16,
    flags: u32,
    block: [u8; 60],
    /// Somme de contrôle de l'inode : juste, fausse, ou non vérifiable.
    csum_ok: Option<bool>,
    uid: u32,
    gid: u32,
    /// Bloc des attributs étendus (0 : aucun).
    file_acl: u64,
    /// Attributs étendus rangés dans l'inode, après la signature : (entrées et valeurs).
    inline_xattrs: Option<Vec<u8>>,
}

/// Préfixe des noms d'attributs étendus, d'après leur indice.
fn xattr_prefix(index: u8) -> &'static str {
    match index {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        6 => "security.",
        7 => "system.",
        8 => "system.richacl",
        _ => "",
    }
}

/// Entrées d'attributs étendus à partir de `entries` dans `area` ; les
/// positions des valeurs sont relatives à `base` dans `area`. Une valeur
/// rangée dans un inode à part (`ea_inode`) est comptée dans `elsewhere`.
fn parse_xattrs(area: &[u8], entries: usize, base: usize, elsewhere: &mut u32) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut p = entries;
    while p + 16 <= area.len() && le32(area, p) != 0 && out.len() < 1024 {
        let (nlen, index, voff, vinum, vsize) = (area[p] as usize, area[p + 1], le16(area, p + 2) as usize, le32(area, p + 4), le32(area, p + 8) as usize);
        let Some(name) = area.get(p + 16..p + 16 + nlen) else { break };
        let full = format!("{}{}", xattr_prefix(index), String::from_utf8_lossy(name));
        if vinum != 0 {
            *elsewhere += 1;
        } else if let Some(v) = area.get(base + voff..base + voff + vsize) {
            out.push((full, v.to_vec()));
        }
        p += (16 + nlen).next_multiple_of(4);
    }
    out
}

/// Date ext : secondes signées sur 32 bits, prolongées par les deux bits
/// d'époque du champ `extra` (qui porte aussi les nanosecondes, décalées de 2).
fn ext_time(secs: u32, extra: Option<u32>) -> Option<Stamp> {
    if secs == 0 && extra.is_none_or(|x| x == 0) {
        return None;
    }
    let base = secs as i32 as i64;
    Some(match extra {
        Some(x) => Stamp { secs: base + (((x & 3) as i64) << 32), nanos: (x >> 2).min(999_999_999) },
        None => Stamp::secs(base),
    })
}

impl Inode {
    fn parse(b: &[u8]) -> Inode {
        let mut block = [0u8; 60];
        block.copy_from_slice(slice(b, 40, 60).get(..60).unwrap_or(&[0; 60]));
        // Partie étendue (inodes de plus de 128 octets) : sa taille dit quels
        // champs existent. Sans elle, l'octet 144 n'est pas une date de création.
        let extra_isize = if b.len() > 128 { le16(b, 128) as usize } else { 0 };
        let has = |end: usize| b.len() >= 128 + end && extra_isize >= end;
        let extra = |off: usize, end: usize| has(end).then(|| le32(b, off));
        Inode {
            mode: le16(b, 0),
            size: le32(b, 4) as u64 | (le32(b, 108) as u64) << 32,
            atime: ext_time(le32(b, 8), extra(0x8C, 0x10)),
            ctime: ext_time(le32(b, 12), extra(0x84, 0x08)),
            mtime: ext_time(le32(b, 16), extra(0x88, 0x0C)),
            dtime: le32(b, 20),
            crtime: if has(0x18) { ext_time(le32(b, 0x90), extra(0x94, 0x18)) } else { None },
            fine: has(0x10),
            links: le16(b, 26),
            flags: le32(b, 32),
            block,
            csum_ok: None,
            uid: le16(b, 2) as u32 | (le16(b, 120) as u32) << 16,
            gid: le16(b, 24) as u32 | (le16(b, 122) as u32) << 16,
            file_acl: le32(b, 104) as u64 | (le16(b, 118) as u64) << 32,
            inline_xattrs: {
                let at = 128 + extra_isize;
                (extra_isize > 0 && b.len() >= at + 4 && le32(b, at) == 0xEA02_0000).then(|| b[at + 4..].to_vec())
            },
        }
    }
    fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    fn kind_has_data(&self) -> bool {
        matches!(self.mode & 0xF000, 0x8000 | 0x4000 | 0xA000)
    }
    fn live(&self) -> bool {
        self.links > 0 && self.dtime == 0 && self.mode != 0
    }
}

/// Nature d'une pièce de l'arbre d'extents.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Piece {
    Data,
    /// Extent non initialisé : lu comme des zéros.
    Unwritten,
    /// Plage dont le nœud n'a pas pu être lu : emplacement perdu.
    Lost,
}

impl Ext<'_> {
    fn inode(&self, ino: u64) -> Option<Inode> {
        if ino == 0 || ino > self.inodes_count {
            return None;
        }
        let (g, idx) = ((ino - 1) / self.ipg, (ino - 1) % self.ipg);
        let table = self.groups.get(g as usize)?.1;
        let b = read_vec(self.src, table.saturating_mul(self.bs).saturating_add(idx * self.inode_size), self.inode_size as usize).ok()?;
        (b.len() >= 128).then(|| {
            let mut i = Inode::parse(&b);
            i.csum_ok = self.csum_seed.and_then(|seed| inode_csum_ok(seed, ino, &b));
            i
        })
    }

    fn push(&self, runs: &mut Vec<Run>, block: u64, count: u64) {
        // Numéros de blocs lus dans l'image : produits saturés, jamais repliés
        // (un repli désignerait d'autres données, bien réelles, du volume).
        let (off, len) = (block.saturating_mul(self.bs), count.saturating_mul(self.bs));
        let sparse = block == 0;
        match runs.last_mut() {
            Some(l) if sparse && l.sparse && l.offset == 0 => l.len = l.len.saturating_add(len),
            Some(l) if !sparse && !l.sparse && l.offset.checked_add(l.len) == Some(off) => l.len = l.len.saturating_add(len),
            _ => runs.push(Run { offset: if sparse { 0 } else { off }, len, sparse }),
        }
    }

    /// Blocs dont l'emplacement n'a pas pu être lu (bloc d'indirection ou nœud
    /// d'arbre d'extents illisible, ou hors de l'image) : lus comme des zéros
    /// de remplacement, comptés comme manquants. Jamais confondus avec un trou.
    fn push_lost(&self, runs: &mut Vec<Run>, count: u64) {
        let len = count.saturating_mul(self.bs);
        match runs.last_mut() {
            Some(l) if l.is_lost() => l.len = l.len.saturating_add(len),
            _ => runs.push(Run::lost(len)),
        }
    }

    /// Extent alloué mais non initialisé : lu comme des zéros (ce que rend le
    /// noyau), son emplacement gardé pour l'examen de l'espace résiduel.
    fn push_unwritten(&self, runs: &mut Vec<Run>, block: u64, count: u64) {
        let (off, len) = (block.saturating_mul(self.bs), count.saturating_mul(self.bs));
        match runs.last_mut() {
            Some(l) if l.is_unwritten() && l.offset.checked_add(l.len) == Some(off) => l.len = l.len.saturating_add(len),
            _ => runs.push(Run { offset: off, len, sparse: true }),
        }
    }

    /// Arbre d'extents ext4 : collecte (bloc logique, bloc physique, longueur,
    /// nature). Un nœud fils illisible (hors de l'image, en-tête faux, trop
    /// profond) donne une pièce `Lost` sur toute la plage logique qu'il couvre :
    /// jusqu'à l'entrée d'index suivante, ou jusqu'à la fin du fichier.
    fn extents(&self, node: &[u8], depth: u32, out: &mut Vec<(u64, u64, u64, Piece)>) {
        let entries = le16(node, 2) as usize;
        let levels = le16(node, 6);
        for i in 0..entries {
            let e = slice(node, 12 + i * 12, 12);
            if e.len() < 12 {
                break;
            }
            if levels == 0 {
                let raw = le16(e, 4) as u64;
                // Au-delà de 32768 : extent non initialisé, de longueur raw − 32768.
                let (len, piece) = if raw > 32768 { (raw - 32768, Piece::Unwritten) } else { (raw, Piece::Data) };
                out.push((le32(e, 0) as u64, (le16(e, 6) as u64) << 32 | le32(e, 8) as u64, len, piece));
            } else {
                let start = le32(e, 0) as u64;
                let next = slice(node, 12 + (i + 1) * 12, 12);
                let span = if i + 1 < entries && next.len() >= 12 { (le32(next, 0) as u64).saturating_sub(start) } else { u64::MAX };
                let child = (le16(e, 8) as u64) << 32 | le32(e, 4) as u64;
                match read_vec(self.src, child.saturating_mul(self.bs), self.bs as usize) {
                    Ok(b) if b.len() as u64 == self.bs && le16(&b, 0) == 0xF30A && depth < 6 => self.extents(&b, depth + 1, out),
                    _ => out.push((start, 0, span, Piece::Lost)),
                }
            }
        }
    }

    /// Schéma historique : 12 blocs directs puis indirections simple, double,
    /// triple. Un bloc d'indirection illisible ou hors de l'image ne dit pas
    /// où sont les blocs qu'il désigne : ils sont perdus, pas creux, et la
    /// suite du fichier garde sa position.
    fn indirect(&self, block: u64, level: u32, remaining: &mut u64, runs: &mut Vec<Run>) {
        let per = self.bs / 4;
        let span = per.saturating_pow(level).min(*remaining);
        if block == 0 {
            self.push(runs, 0, span);
            *remaining -= span;
            return;
        }
        let b = read_vec(self.src, block.saturating_mul(self.bs), self.bs as usize).unwrap_or_default();
        for i in 0..per as usize {
            if *remaining == 0 {
                break;
            }
            if b.len() < (i + 1) * 4 {
                // Pointeurs absents de l'image : tout ce qu'ils couvrent est perdu.
                let lost = per.saturating_pow(level - 1).saturating_mul(per - i as u64).min(*remaining);
                self.push_lost(runs, lost);
                *remaining -= lost;
                break;
            }
            let p = le32(&b, i * 4) as u64;
            if level == 1 {
                self.push(runs, p, 1);
                *remaining -= 1;
            } else {
                self.indirect(p, level - 1, remaining, runs);
            }
        }
    }

    fn data(&self, ino: &Inode) -> (DataLoc, u32) {
        if !ino.kind_has_data() || ino.size == 0 {
            return (DataLoc::None, 0);
        }
        let symlink = ino.mode & 0xF000 == 0xA000;
        if ino.flags & INLINE_FL != 0 {
            let mut content = self.inline_content(ino);
            // Suite absente ou plus courte que la taille du fichier : inode abîmé.
            let flag = if (content.len() as u64) < ino.size { F_TORN } else { 0 };
            content.truncate(ino.size.min(usize::MAX as u64) as usize);
            return (DataLoc::Inline(content.into()), flag);
        }
        if symlink && ino.size < 60 {
            return (DataLoc::Inline(ino.block[..ino.size as usize].into()), 0);
        }
        let blocks = ino.size.div_ceil(self.bs).min(self.blocks_count);
        let mut runs = Vec::new();
        if ino.flags & EXTENTS_FL != 0 {
            let mut ext = Vec::new();
            if le16(&ino.block, 0) == 0xF30A {
                self.extents(&ino.block, 0, &mut ext);
            } else if ino.live() {
                // Fichier vivant dont l'en-tête de l'arbre est abîmé : on ne sait
                // plus où est son contenu. (Effacé : contenu introuvable, plus bas.)
                ext.push((0, 0, u64::MAX, Piece::Lost));
            }
            ext.sort_by_key(|e| e.0);
            let mut pos = 0u64;
            for (lblock, pblock, len, piece) in ext {
                // Une plage perdue s'arrête à la fin du fichier ; les extents
                // préalloués au-delà restent, pour l'examen de l'espace résiduel.
                let len = if piece == Piece::Lost { len.min(blocks.saturating_sub(lblock)) } else { len };
                if lblock < pos || len == 0 {
                    continue;
                }
                if lblock > pos {
                    self.push(&mut runs, 0, lblock - pos); // trou
                }
                match piece {
                    Piece::Lost => self.push_lost(&mut runs, len),
                    Piece::Unwritten if pblock != 0 => self.push_unwritten(&mut runs, pblock, len),
                    _ => self.push(&mut runs, pblock, len),
                }
                pos = lblock + len;
            }
            // Trou final : un fichier dont la fin n'est pas allouée (disque virtuel, base
            // préallouée) a quand même sa taille, la suite se lit en zéros.
            if blocks > pos {
                self.push(&mut runs, 0, blocks - pos);
            }
        } else {
            let mut remaining = blocks;
            for i in 0..12 {
                if remaining == 0 {
                    break;
                }
                self.push(&mut runs, le32(&ino.block, i * 4) as u64, 1);
                remaining -= 1;
            }
            for (i, level) in [(12, 1), (13, 2), (14, 3)] {
                if remaining > 0 {
                    self.indirect(le32(&ino.block, i * 4) as u64, level, &mut remaining, &mut runs);
                }
            }
        }
        if runs.iter().all(|r| r.sparse && r.offset == 0) {
            // Aucun bloc alloué. Inode effacé : ses pointeurs ont été remis à zéro, le contenu est perdu. Fichier
            // ordinaire vivant : c'est un fichier creux (que des zéros, ce que range `mke2fs -d` ou un disque
            // préalloué), il a sa taille et se lit en zéros.
            let live_hole_file = ino.live() && ino.mode & 0xF000 == 0x8000;
            if !live_hole_file {
                return (DataLoc::None, F_NO_DATA);
            }
        }
        (DataLoc::Runs(runs.into()), 0)
    }

    /// Contenu rangé dans l'inode lui-même (`inline_data`) : les 60 octets des
    /// pointeurs de blocs, puis la valeur de l'attribut étendu « system.data ».
    fn inline_content(&self, ino: &Inode) -> Vec<u8> {
        let mut content = ino.block.to_vec();
        content.extend(self.xattrs(ino, &mut 0).into_iter().find(|(name, _)| name == INLINE_ATTR).map(|(_, v)| v).unwrap_or_default());
        content
    }

    /// Contenu d'un dossier, et nombre d'octets qui n'ont pas pu être lus
    /// (remplacés par des zéros) : un dossier illisible ne doit pas passer
    /// pour un dossier vide.
    fn read_all(&self, data: &DataLoc, size: u64) -> (Vec<u8>, u64) {
        match data {
            DataLoc::Inline(b) => (b.to_vec(), size.saturating_sub(b.len() as u64)),
            DataLoc::Runs(r) => {
                let len = size.min(runs_len(r)).min(256 << 20) as usize;
                let mut v = vec![0u8; len];
                let mut missing = 0u64;
                match crate::catalog::read_runs_counted(self.src, r, 0, &mut v, &mut missing) {
                    Ok(n) => missing += (len - n.min(len)) as u64,
                    Err(_) => missing = len as u64,
                }
                (v, missing)
            }
            _ => (Vec::new(), 0),
        }
    }

    /// Attributs étendus d'un inode : ceux de l'inode, puis ceux de son bloc.
    fn xattrs(&self, ino: &Inode, elsewhere: &mut u32) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        if let Some(area) = &ino.inline_xattrs {
            out.extend(parse_xattrs(area, 0, 0, elsewhere));
        }
        if ino.file_acl != 0 && ino.file_acl < self.blocks_count {
            if let Ok(b) = read_vec(self.src, ino.file_acl.saturating_mul(self.bs), self.bs as usize) {
                if le32(&b, 0) == 0xEA02_0000 {
                    out.extend(parse_xattrs(&b, 32, 0, elsewhere));
                }
            }
        }
        out
    }

    fn block_allocated(&self, bitmaps: &[Vec<u8>], block: u64) -> bool {
        if block < self.first_data_block {
            return true;
        }
        let rel = block - self.first_data_block;
        bitmaps.get((rel / self.bpg) as usize).is_some_and(|b| bit_set(b, rel % self.bpg))
    }
}

fn valid_name(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|&c| c != 0 && c != b'/') && b != b"." && b != b".."
}

/// (inode, nom, type, effacé). `index_root` : premier bloc d'un dossier indexé
/// (htree), dont l'entrée « .. » couvre la racine de l'index et non de
/// l'espace libre ; un bloc interne de l'index (une seule entrée vide qui
/// couvre tout le bloc) n'est pas fouillé non plus : ses couples (empreinte,
/// bloc) passeraient pour des entrées effacées.
fn parse_dir_block(blk: &[u8], inodes_count: u64, index_dir: bool, index_root: bool, out: &mut Vec<(u64, String, u8, bool)>) {
    if index_dir && le32(blk, 0) == 0 && le16(blk, 4) as usize == blk.len() && blk.get(6) == Some(&0) {
        return;
    }
    let mut off = 0usize;
    while off + 8 <= blk.len() {
        let ino = le32(blk, off) as u64;
        let rec_len = le16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        if rec_len < 8 || off + rec_len > blk.len() {
            break;
        }
        let dotdot = slice(blk, off + 8, name_len) == b"..";
        let name = slice(blk, off + 8, name_len);
        let live = ino != 0 && ino <= inodes_count && valid_name(name);
        if live {
            out.push((ino, String::from_utf8_lossy(name).into_owned(), blk[off + 7], false));
        }
        // Espace entre la fin réelle de l'entrée et rec_len : d'anciennes
        // entrées effacées y subsistent.
        let mut s = off + if ino != 0 { (8 + name_len + 3) & !3 } else { 8 };
        let end = off + rec_len;
        if index_root && dotdot {
            s = end; // racine de l'index, pas de l'espace libre
        }
        while s + 8 <= end {
            let (i2, rl2, nl2) = (le32(blk, s) as u64, le16(blk, s + 4) as usize, blk[s + 6] as usize);
            let need = (8 + nl2 + 3) & !3;
            let name2 = slice(blk, s + 8, nl2);
            if i2 != 0 && i2 <= inodes_count && nl2 > 0 && rl2 >= need && s + 8 + nl2 <= end && valid_name(name2) && blk[s + 7] <= 7 {
                out.push((i2, String::from_utf8_lossy(name2).into_owned(), blk[s + 7], true));
                s += need;
            } else {
                s += 4;
            }
        }
        off = end;
    }
}

/// Quand un dossier grandit, le noyau partage ses blocs et déplace des entrées
/// sans effacer les anciennes : même nom et même inode qu'une entrée présente
/// du dossier, ce sont des copies, pas des fichiers effacés. De même, une
/// entrée effacée restée en double n'est gardée qu'une fois.
fn retirer_copies(entries: &mut Vec<(u64, String, u8, bool)>) {
    if !entries.iter().any(|e| e.3) {
        return;
    }
    let mut vues: HashSet<(u64, String)> = entries.iter().filter(|e| !e.3).map(|e| (e.0, e.1.clone())).collect();
    entries.retain(|e| !e.3 || vues.insert((e.0, e.1.clone())));
}

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let sb = read_vec(src.as_ref(), 1024, 1024)?;
    if le16(&sb, 56) != 0xEF53 {
        trm!(bail!("superbloc ext introuvable", "ext superblock not found"));
    }
    let log_bs = le32(&sb, 24);
    if log_bs > 6 {
        trm!(bail!("taille de bloc ext invalide", "invalid ext block size"));
    }
    let bs = 1024u64 << log_bs;
    let incompat = le32(&sb, 96);
    let ro_compat = le32(&sb, 100);
    let is64 = incompat & 0x80 != 0;
    let desc_size = if is64 { (le16(&sb, 254) as u64).max(32) } else { 32 };
    let blocks_count = le32(&sb, 4) as u64 | if is64 { (le32(&sb, 336) as u64) << 32 } else { 0 };
    let bpg = le32(&sb, 32) as u64;
    let ipg = le32(&sb, 40) as u64;
    let first_data_block = le32(&sb, 20) as u64;
    // Champs lus dans l'image : validés avant de s'en servir pour dimensionner
    // quoi que ce soit. Une table d'allocation de groupe tient dans un bloc
    // (8 × taille de bloc bits au plus) ; une table d'inodes aussi, par bloc.
    // bigalloc : les blocs sont comptés par grappes de 2^n blocs.
    let cluster_ratio = if ro_compat & 0x200 != 0 { 1u64 << le32(&sb, 28).saturating_sub(log_bs).min(16) } else { 1 };
    if bpg == 0 || ipg == 0 || bpg > 8 * bs * cluster_ratio || ipg > 8 * bs {
        trm!(bail!("superbloc ext incohérent (blocs ou inodes par groupe : {bpg}, {ipg})", "inconsistent ext superblock (blocks or inodes per group: {bpg}, {ipg})"));
    }
    let raw_inode_size = if le32(&sb, 76) == 0 { 128 } else { le16(&sb, 88) as u64 };
    if !raw_inode_size.is_power_of_two() || !(128..=bs).contains(&raw_inode_size) {
        trm!(bail!("superbloc ext incohérent (taille d'inode : {raw_inode_size})", "inconsistent ext superblock (inode size: {raw_inode_size})"));
    }
    if first_data_block > 1 {
        trm!(bail!("superbloc ext incohérent (premier bloc de données : {first_data_block})", "inconsistent ext superblock (first data block: {first_data_block})"));
    }
    // Pas plus de groupes que le volume ne peut en contenir réellement.
    let max_groups = (src.len() / bs).div_ceil(bpg).max(1);
    let ngroups = (blocks_count.saturating_sub(first_data_block)).div_ceil(bpg).min(max_groups).min(1 << 22);
    let gdt = read_vec(src.as_ref(), (first_data_block + 1) * bs, (ngroups * desc_size) as usize)?;
    let has_csum = ro_compat & (0x10 | 0x400) != 0; // gdt_csum ou metadata_csum
    let groups: Vec<_> = gdt
        .chunks_exact(desc_size as usize)
        .map(|d| {
            let hi = |o: usize| if desc_size >= 64 { (le32(d, o) as u64) << 32 } else { 0 };
            let unused = if has_csum { le16(d, 28) as u64 } else { 0 };
            (le32(d, 0) as u64 | hi(32), le32(d, 8) as u64 | hi(40), unused, le16(d, 18))
        })
        .collect();
    let fs = Ext {
        src: src.as_ref(),
        bs,
        inode_size: raw_inode_size,
        ipg,
        bpg,
        inodes_count: le32(&sb, 0) as u64,
        blocks_count,
        first_data_block,
        groups,
        // metadata_csum : graine tirée de l'UUID du volume, ou enregistrée (csum_seed).
        csum_seed: (ro_compat & 0x400 != 0).then(|| if incompat & 0x2000 != 0 { le32(&sb, 0x270) } else { crc32c(!0, slice(&sb, 104, 16)) }),
    };
    let label = String::from_utf8_lossy(slice(&sb, 120, 16)).trim_end_matches('\0').to_string();

    // ---- bitmaps d'allocation des blocs
    let bitmaps: Vec<Vec<u8>> = fs
        .groups
        .iter()
        .map(|g| {
            if g.3 & 0x2 != 0 {
                vec![0u8; (bpg / 8) as usize] // BLOCK_UNINIT : groupe jamais utilisé
            } else {
                read_vec(fs.src, g.0.saturating_mul(bs), (bpg / 8) as usize).unwrap_or_default()
            }
        })
        .collect();

    let mut cat = Catalog::new();
    let mut notes = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new(); // inodes déjà rattachés à un nom
    let mut visited_dirs: HashSet<u64> = HashSet::from([2]);

    let owners: RefCell<HashMap<(u32, u32, u16), Arc<str>>> = RefCell::default();
    let make_node = |fs: &Ext, parent: u32, name: String, ino_no: u64, ino: Option<&Inode>, deleted: bool, ftype: u8| -> Node {
        let mut node = Node::dir(parent, name, if deleted { Status::Deleted } else { Status::Allocated });
        node.fs_ref = ino_no;
        node.is_dir = ftype == 2;
        let Some(ino) = ino else { return node };
        // Entrée effacée pointant vers un inode de nouveau utilisé : il a été
        // réattribué (ou le fichier a seulement été renommé).
        if deleted && ino.live() {
            node.flags |= F_OVERWRITTEN;
            return node;
        }
        if ino.mode != 0 {
            node.is_dir = ino.is_dir();
        }
        // Inode vivant dont la somme de contrôle est fausse : altéré ou écrit à moitié.
        if ino.csum_ok == Some(false) && ino.live() {
            node.flags |= F_TORN;
        }
        node.size = if node.is_dir { 0 } else { ino.size };
        node.set_times(ino.crtime, ino.mtime, ino.atime);
        node.precision = if ino.fine { 9 } else { 0 };
        if ino.ctime.is_some() || ino.dtime != 0 {
            let extra = node.extra_mut();
            extra.changed = ino.ctime;
            // Date d'effacement : renseignée par le noyau quand l'inode est libéré.
            extra.deleted = (ino.dtime != 0).then(|| Stamp::secs(ino.dtime as i64));
        }
        if ino.mode != 0 {
            let key = (ino.uid, ino.gid, ino.mode & 0o7777);
            let owner = owners.borrow_mut().entry(key).or_insert_with(|| Arc::from(trf!("uid {}, gid {}, droits {:04o}", "uid {}, gid {}, permissions {:04o}", key.0, key.1, key.2))).clone();
            node.extra_mut().owner = Some(owner);
        }
        if ino.mode & 0xF000 == 0xA000 {
            node.flags |= F_SYMLINK;
        }
        let (data, flag) = fs.data(ino);
        node.flags |= flag;
        if deleted {
            if let DataLoc::Runs(r) = &data {
                if r.iter().take(32).any(|r| !r.sparse && fs.block_allocated(&bitmaps, r.offset / fs.bs)) {
                    node.flags |= F_OVERWRITTEN;
                }
            }
        }
        if !node.is_dir {
            node.data = data;
        }
        node
    };

    let (mut xattr_count, mut ea_elsewhere) = (0usize, 0u32);
    // ---- parcours depuis la racine (inode 2)
    let mut stack: Vec<(u64, u32, bool, u32)> = vec![(2, ROOT, false, 0)];
    let mut done = 0u64;
    let mut unreadable_dirs: Vec<u64> = Vec::new();
    while let Some((dir_ino, parent, parent_deleted, depth)) = stack.pop() {
        let Some(ino) = fs.inode(dir_ino) else { continue };
        let (data, _) = fs.data(&ino);
        let (bytes, missing) = fs.read_all(&data, ino.size);
        if missing > 0 {
            unreadable_dirs.push(dir_ino);
        }
        let mut entries = Vec::new();
        let indexed = ino.flags & INDEX_FL != 0;
        let parts: Vec<&[u8]> = if matches!(data, DataLoc::Inline(_)) {
            // Dossier rangé dans l'inode : l'inode du parent (4 octets, sans
            // entrées « . » et « .. »), des entrées jusqu'au 60e octet, et une
            // seconde suite d'entrées dans « system.data ».
            let (first, second) = bytes.split_at(bytes.len().min(60));
            vec![first.get(4..).unwrap_or_default(), second]
        } else {
            bytes.chunks(bs as usize).collect()
        };
        for (i, blk) in parts.into_iter().enumerate() {
            parse_dir_block(blk, fs.inodes_count, indexed, indexed && i == 0, &mut entries);
        }
        retirer_copies(&mut entries);
        for (child, name, ftype, del) in entries {
            let deleted = del || parent_deleted;
            let child_ino = fs.inode(child);
            // Inode vu : entrée vivante, ou entrée effacée dont l'inode n'a pas été réattribué.
            if !deleted || child_ino.as_ref().is_some_and(|i| !i.live()) {
                seen.insert(child);
            }
            let node = make_node(&fs, parent, name, child, child_ino.as_ref(), deleted, ftype);
            let recurse = node.is_dir && node.flags & F_OVERWRITTEN == 0 && depth < 128;
            let xattrs = match &child_ino {
                Some(i) if node.flags & F_OVERWRITTEN == 0 => fs.xattrs(i, &mut ea_elsewhere),
                _ => Vec::new(),
            };
            let inline = child_ino.as_ref().is_some_and(|i| i.flags & INLINE_FL != 0);
            for (attr, value) in xattrs {
                // Déjà lue avec le contenu du fichier, ou les entrées du dossier.
                if inline && attr == INLINE_ATTR {
                    continue;
                }
                let mut a = super::attribut(&node, &attr);
                a.size = value.len() as u64;
                a.data = DataLoc::Inline(Arc::from(value));
                cat.add(a);
                xattr_count += 1;
            }
            let id = cat.add(node);
            if recurse && visited_dirs.insert(child) {
                stack.push((child, id, deleted, depth + 1));
            }
        }
        done += 1;
        if done.is_multiple_of(64) {
            progress(done, done + stack.len() as u64);
        }
    }

    // ---- inodes effacés qu'aucun nom ne référence plus
    let mut orphans = None;
    let mut orphan_count = 0usize;
    'groups: for (g, grp) in fs.groups.iter().enumerate() {
        if grp.3 & 0x1 != 0 {
            continue; // INODE_UNINIT : table jamais initialisée
        }
        let used = ipg.saturating_sub(grp.2);
        let table = read_vec(fs.src, grp.1.saturating_mul(bs), (used * fs.inode_size) as usize).unwrap_or_default();
        for (i, raw) in table.chunks_exact(fs.inode_size as usize).enumerate() {
            if le32(raw, 20) == 0 || le16(raw, 0) == 0 {
                continue;
            }
            let ino_no = g as u64 * ipg + i as u64 + 1;
            if ino_no < 11 || seen.contains(&ino_no) {
                continue;
            }
            let ino = Inode::parse(raw);
            if ino.live() {
                continue;
            }
            let o = *orphans.get_or_insert_with(|| cat.virtual_dir("$Orphelins"));
            let ftype = if ino.is_dir() { 2 } else { 1 };
            let mut node = make_node(&fs, o, format!("inode_{ino_no}"), ino_no, Some(&ino), true, ftype);
            node.status = Status::Orphan;
            cat.add(node);
            orphan_count += 1;
            if orphan_count >= MAX_ORPHANS {
                notes.push(trf!("Plus de {MAX_ORPHANS} inodes effacés orphelins : liste tronquée.", "More than {MAX_ORPHANS} orphan deleted inodes: list truncated."));
                break 'groups;
            }
        }
        if g % 64 == 0 {
            progress(g as u64, fs.groups.len() as u64);
        }
    }
    if orphan_count > 0 {
        notes.push(trf!("{orphan_count} inode(s) effacé(s) sans nom, rangés sous $Orphelins.", "{orphan_count} deleted inode(s) without a name, placed under $Orphelins."));
    }
    if xattr_count > 0 {
        notes.push(trf!("{xattr_count} attribut(s) étendu(s) (user, security, ACL…), listés comme « fichier:attribut ».", "{xattr_count} extended attribute(s) (user, security, ACL…), listed as “file:attribute”."));
    }
    if ea_elsewhere > 0 {
        notes.push(trf!("{ea_elsewhere} attribut(s) étendu(s) rangé(s) dans un inode à part (ea_inode) : non lus.", "{ea_elsewhere} extended attribute(s) stored in a separate inode (ea_inode): not read."));
    }
    if !unreadable_dirs.is_empty() {
        let list: Vec<String> = unreadable_dirs.iter().take(20).map(|i| i.to_string()).collect();
        let more = if unreadable_dirs.len() > 20 { ", …" } else { "" };
        notes.push(trf!(
            "{} dossier(s) en partie illisible(s) (blocs hors de l'image ou secteurs illisibles) : leur contenu peut manquer. Inodes : {}{more}.", "{} folder(s) partly unreadable (blocks outside the image or unreadable sectors): their content may be missing. Inodes: {}{more}.",
            unreadable_dirs.len(),
            list.join(", ")
        ));
    }
    // Ni journal, ni extents, ni 64 bits, ni flex_bg : ext2.
    let ext2 = le32(&sb, 92) & 0x4 == 0 && incompat & (0x40 | 0x80 | 0x200) == 0;
    notes.push(
        if ext2 {
            tr!("Fichiers effacés d'ext2 : l'emplacement du contenu reste dans l'inode, il est relu tel quel (mêlé à d'autres données si sa place a été reprise). Un volume monté par un Linux récent (pilote ext4) le perd pourtant : restent le nom et les dates.", "ext2 deleted files: the location of the content stays in the inode, it is read as is (mixed with other data if its place was taken over). A volume mounted by a recent Linux (ext4 driver) loses it nonetheless: the name and dates remain.")
        } else {
            tr!("ext3/ext4 effacent les pointeurs de blocs à la suppression : le nom et les dates sont retrouvés, le contenu rarement (journal non exploité).", "ext3/ext4 erase block pointers on deletion: the name and dates are found, the content rarely (journal not used).")
        }
        .into(),
    );

    // ---- espace non alloué
    let mut free_runs = Vec::new();
    for (g, bits) in bitmaps.iter().enumerate() {
        let first = first_data_block + g as u64 * bpg;
        let nbits = bpg.min(blocks_count.saturating_sub(first));
        free_runs.extend(bitmap_free_runs(bits, nbits.min(bits.len() as u64 * 8), bs, first.saturating_mul(bs)));
    }
    cat.finish();
    Ok(FsScan { catalog: cat, label, cluster_size: bs as u32, free_runs, notes, external: None, encryption: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contrôle du 27 décembre : une entrée déplacée par le noyau quand le
    /// dossier grandit laisse derrière elle sa copie, qui n'est pas un fichier
    /// effacé ; un fichier renommé, ou remplacé par un autre du même nom, en
    /// laisse bien une.
    #[test]
    fn copies_d_entrees_presentes_ecartees() {
        let e = |i: u64, n: &str, del: bool| (i, n.to_string(), 1u8, del);
        let mut v = vec![e(12, "a", false), e(12, "a", true), e(13, "b", true), e(14, "a", true), e(13, "b", true), e(12, "ancien", true)];
        retirer_copies(&mut v);
        assert_eq!(v, vec![e(12, "a", false), e(13, "b", true), e(14, "a", true), e(12, "ancien", true)]);
    }
}

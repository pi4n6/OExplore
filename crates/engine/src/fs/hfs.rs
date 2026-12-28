//! HFS+ et HFSX (macOS jusqu'à 10.12, disques externes, images DMG et ISO hybrides).
//!
//! Tout est en gros-boutiste, sauf les en-têtes du journal. Trois arbres B
//! sont lus en entier :
//!  - le fichier des extents débordants, pour les fichiers fragmentés en plus de 8 morceaux ;
//!  - le catalogue : dossiers, fichiers et leurs fourches ;
//!  - les attributs étendus : ceux des fichiers compressés (decmpfs), et tous les
//!    autres (provenance d'un téléchargement, quarantaine, étiquettes…), listés
//!    à côté de leur fichier.
//!
//! Journal : un volume journalisé écrit chaque modification de ses
//! métadonnées (catalogue, extents, attributs, carte d'allocation, en-tête du
//! volume) d'abord dans le journal, un tampon circulaire de transactions, puis
//! à sa place sur le volume. Il sert deux fois :
//!  - les transactions encore en attente (disque débranché ou Mac arrêté sans
//!    démontage) sont rejouées en mémoire avant toute lecture, comme macOS le
//!    ferait au montage : l'arborescence est celle que le système aurait
//!    montrée. La preuve n'est jamais modifiée ;
//!  - les transactions déjà recopiées restent dans le tampon tant qu'il n'est
//!    pas réécrit. Elles portent d'anciennes versions des nœuds du catalogue,
//!    où subsistent des fichiers effacés depuis.
//!
//! Fichiers effacés : supprimer un fichier retire son enregistrement du
//! catalogue, mais le nœud qui le portait n'est pas effacé. Quand l'arbre se
//! réorganise, des nœuds entiers sont rendus libres avec leur contenu. Tous
//! les nœuds de l'arbre sont donc relus, y compris les libres, ainsi que les
//! copies anciennes de nœuds que gardent le journal et, quand le journal a été
//! rejoué, le volume lui-même : les enregistrements de fichiers qui n'existent
//! plus ailleurs sont des fichiers effacés, avec leurs huit premiers extents.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::source::{read_full, read_vec, ImageSource, Source};

/// (CNID, type de fourche) → (premier bloc logique, extents) des enregistrements débordants.
type Overflow = HashMap<(u32, u8), Vec<Suite>>;

/// Suite des extents d'une fourche ou d'un attribut : (premier bloc logique, extents).
type Suite = (u32, Vec<(u32, u32)>);

/// Secondes entre le 1er janvier 1904 (origine HFS) et le 1er janvier 1970.
const HFS_EPOCH: i64 = 2_082_844_800;
const UF_COMPRESSED: u8 = 0x20;
const FINDER_INVISIBLE: u16 = 0x4000;
const HARDLINK_TYPE: (u32, u32) = (u32::from_be_bytes(*b"hlnk"), u32::from_be_bytes(*b"hfs+"));
const DIR_LINK_TYPE: (u32, u32) = (u32::from_be_bytes(*b"fdrp"), u32::from_be_bytes(*b"MACS"));
const SYMLINK_TYPE: (u32, u32) = (u32::from_be_bytes(*b"slnk"), u32::from_be_bytes(*b"rhap"));
const PRIVATE_FILES: &str = "\0\0\0\0HFS+ Private Data";
const PRIVATE_DIRS: &str = ".HFS+ Private Directory Data\r";

/// Attributs du volume : démonté proprement, journalisé.
const VOL_UNMOUNTED: u32 = 0x100;
const VOL_JOURNALED: u32 = 0x2000;

fn hfs_time(t: u32) -> Option<i64> {
    (t != 0).then(|| t as i64 - HFS_EPOCH)
}

#[derive(Clone, Default)]
struct Fork {
    size: u64,
    extents: Vec<(u32, u32)>,
}

fn fork_at(b: &[u8], o: usize) -> Fork {
    let mut extents = Vec::new();
    for i in 0..8 {
        let (start, count) = (be32(b, o + 16 + i * 8), be32(b, o + 20 + i * 8));
        if count == 0 {
            break;
        }
        extents.push((start, count));
    }
    Fork { size: be64(b, o), extents }
}

struct Hfs<'a> {
    src: &'a dyn ImageSource,
    /// Début du volume HFS+ dans la partition (non nul derrière une enveloppe HFS).
    base: u64,
    bs: u64,
    total_blocks: u64,
    /// (CNID, type de fourche) → (premier bloc logique, extents) des enregistrements débordants.
    overflow: Overflow,
}

impl Hfs<'_> {
    /// Extents d'une fourche en octets depuis le début de la partition.
    fn runs(&self, cnid: u32, fork_type: u8, fork: &Fork, with_overflow: bool) -> Vec<Run> {
        let mut ext = fork.extents.clone();
        if with_overflow && ext.len() == 8 {
            if let Some(more) = self.overflow.get(&(cnid, fork_type)) {
                let mut more = more.clone();
                more.sort_by_key(|m| m.0);
                for (_, list) in more {
                    ext.extend(list);
                }
            }
        }
        let mut runs: Vec<Run> = Vec::new();
        let mut total = 0u64;
        let need = fork.size.div_ceil(self.bs.max(1));
        for (start, count) in ext {
            if total >= need || start as u64 >= self.total_blocks {
                break;
            }
            let count = (count as u64).min(self.total_blocks - start as u64);
            let (offset, len) = (self.base + start as u64 * self.bs, count * self.bs);
            match runs.last_mut() {
                Some(l) if l.offset + l.len == offset => l.len += len,
                _ => runs.push(Run { offset, len, sparse: false }),
            }
            total += count;
        }
        runs
    }
}

/// Un arbre B de HFS+ : taille des nœuds, extents du fichier qui le porte, nœuds utilisés.
struct BTree {
    node_size: usize,
    total: u32,
    runs: Vec<Run>,
    map: Vec<u8>,
    compare: u8,
}

fn records(node: &[u8]) -> Vec<&[u8]> {
    let ns = node.len();
    let n = be16(node, 10) as usize;
    let off = |i: usize| -> Option<usize> { ns.checked_sub(2 * (i + 1)).map(|o| be16(node, o) as usize) };
    let mut out = Vec::with_capacity(n);
    for i in 0..n.min(ns / 4) {
        let (Some(a), Some(b)) = (off(i), off(i + 1)) else { break };
        // La dernière entrée de la table pointe sur l'espace libre ; un nœud abîmé peut mentir.
        let end = if b > a && b <= ns - 2 * (n + 1) { b } else { break };
        if a < 14 {
            break;
        }
        out.push(&node[a..end]);
    }
    out
}

/// Vrai pour un nœud feuille (type -1, hauteur 1) : ceux qui portent les enregistrements.
fn is_leaf(node: &[u8]) -> bool {
    node.len() >= 14 && node[8] == 0xFF && node[9] == 1
}

impl BTree {
    fn node_from(&self, src: &dyn ImageSource, i: u32) -> Option<Vec<u8>> {
        let mut b = vec![0u8; self.node_size];
        let n = read_runs(src, &self.runs, i as u64 * self.node_size as u64, &mut b).ok()?;
        (n == self.node_size).then_some(b)
    }

    fn in_use(&self, i: u32) -> bool {
        // Bit de poids fort d'abord : le nœud 0 est le bit 7 du premier octet.
        self.map.get(i as usize / 8).is_none_or(|b| b >> (7 - i % 8) & 1 == 1)
    }
}

/// Arbre B ouvert sur sa source : lecture des nœuds.
struct Tree<'a> {
    t: BTree,
    src: &'a dyn ImageSource,
}

impl<'a> Tree<'a> {
    fn open(src: &'a dyn ImageSource, runs: Vec<Run>) -> Option<Tree<'a>> {
        let mut head = vec![0u8; 512];
        read_runs(src, &runs, 0, &mut head).ok()?;
        if head[8] != 1 {
            return None;
        }
        let node_size = be16(&head, 32) as usize;
        if !node_size.is_power_of_two() || !(512..=32768).contains(&node_size) {
            return None;
        }
        let mut tree = Tree { t: BTree { node_size, total: be32(&head, 36), runs, map: Vec::new(), compare: head[51] }, src };
        let h = tree.node(0)?;
        if let Some(m) = records(&h).get(2) {
            tree.t.map.extend_from_slice(m);
        }
        let mut next = be32(&h, 0);
        let mut guard = 0;
        while next != 0 && guard < 4096 {
            let Some(n) = tree.node(next) else { break };
            if n[8] != 2 {
                break;
            }
            if let Some(m) = records(&n).first() {
                tree.t.map.extend_from_slice(m);
            }
            next = be32(&n, 0);
            guard += 1;
        }
        Some(tree)
    }

    fn node(&self, i: u32) -> Option<Vec<u8>> {
        self.t.node_from(self.src, i)
    }

    /// Tous les nœuds feuilles, utilisés ou non : (nœud utilisé ?, enregistrements).
    fn leaves(&self, visit: &mut dyn FnMut(bool, &[&[u8]]), progress: &dyn Fn(u64, u64)) {
        let total = self.t.total.min((runs_len(&self.t.runs) / self.t.node_size as u64) as u32);
        for i in 1..total {
            if let Some(n) = self.node(i) {
                if is_leaf(&n) {
                    visit(self.t.in_use(i), &records(&n));
                }
            }
            if i % 1024 == 0 {
                progress(i as u64, total as u64);
            }
        }
    }
}

/// Un dossier ou un fichier du catalogue.
#[derive(Clone)]
struct Entry {
    parent: u32,
    name: String,
    cnid: u32,
    is_dir: bool,
    created: u32,
    modified: u32,
    accessed: u32,
    attr_mod: u32,
    backup: u32,
    finder_flags: u16,
    owner_flags: u8,
    special: u32,
    kind: (u32, u32),
    data: Fork,
    rsrc: Fork,
    /// Enregistrement connu seulement par une copie ancienne gardée dans le journal.
    journal: bool,
}

fn parse_catalog(rec: &[u8]) -> Option<Entry> {
    let key_len = be16(rec, 0) as usize;
    let parent = be32(rec, 2);
    let name_len = be16(rec, 6) as usize;
    if key_len < 6 || 8 + name_len * 2 > 2 + key_len {
        return None;
    }
    let name = utf16be(slice(rec, 8, name_len * 2));
    let d = rec.get(2 + key_len..)?;
    let rtype = be16(d, 0);
    let is_dir = match rtype {
        1 if d.len() >= 88 => true,
        2 if d.len() >= 248 => false,
        _ => return None, // enregistrements de fil (3, 4) : inutiles ici
    };
    Some(Entry {
        parent,
        name,
        cnid: be32(d, 8),
        is_dir,
        created: be32(d, 12),
        modified: be32(d, 16),
        attr_mod: be32(d, 20),
        accessed: be32(d, 24),
        backup: be32(d, 28),
        owner_flags: slice(d, 41, 1).first().copied().unwrap_or(0),
        special: be32(d, 44),
        kind: if is_dir { (0, 0) } else { (be32(d, 48), be32(d, 52)) },
        finder_flags: be16(d, 56),
        data: if is_dir { Fork::default() } else { fork_at(d, 88) },
        rsrc: if is_dir { Fork::default() } else { fork_at(d, 168) },
        journal: false,
    })
}

/// Enregistrements du catalogue portés par des copies de nœuds (journal, version
/// d'avant le rejeu) : `bytes` est découpé en nœuds, seules les feuilles comptent.
/// Rend le nombre de feuilles qui en portaient.
fn catalog_copies(bytes: &[u8], node_size: usize, journal: bool, found: &mut dyn FnMut(Entry)) -> usize {
    let mut nodes = 0;
    for n in bytes.chunks_exact(node_size.max(512)) {
        if !is_leaf(n) {
            continue;
        }
        let mut any = false;
        for mut e in records(n).into_iter().filter_map(parse_catalog) {
            e.journal = journal;
            any = true;
            found(e);
        }
        nodes += usize::from(any);
    }
    nodes
}

// ---------------------------------------------------------------- journal

const JOURNAL_MAGIC: u32 = 0x4a4e_4c78; // « JNLx »
const JOURNAL_ENDIAN: u32 = 0x1234_5678;
/// Bloc d'information du journal : journal dans le volume, sur un autre support, à initialiser.
const JIB_IN_FS: u32 = 0x1;
const JIB_ON_OTHER_DEVICE: u32 = 0x2;
const JIB_NEED_INIT: u32 = 0x4;
/// Liste de blocs dont chaque bloc porte sa somme de contrôle.
const BLHDR_CHECK_CHECKSUMS: u32 = 0x1;
/// Lecture du tampon libre par morceaux, à la recherche d'anciennes listes de blocs.
const JOURNAL_CHUNK: u64 = 4 << 20;

/// Somme de contrôle des en-têtes du journal, celle de macOS (octet par octet).
fn jnl_checksum(b: &[u8]) -> u32 {
    let mut c: u32 = 0;
    for &x in b {
        c = (c << 8) ^ c.wrapping_add(x as u32);
    }
    !c
}

/// Entiers des en-têtes du journal : écrits dans l'ordre d'octets du Mac qui les
/// a produits (petit-boutiste sur Intel et Apple Silicon, gros sur PowerPC).
fn ju16(b: &[u8], o: usize, little: bool) -> u16 {
    if little {
        le16(b, o)
    } else {
        be16(b, o)
    }
}
fn ju32(b: &[u8], o: usize, little: bool) -> u32 {
    if little {
        le32(b, o)
    } else {
        be32(b, o)
    }
}
fn ju64(b: &[u8], o: usize, little: bool) -> u64 {
    if little {
        le64(b, o)
    } else {
        be64(b, o)
    }
}

/// Une copie de bloc de métadonnées dans le journal.
#[derive(Clone, Copy)]
struct JBlock {
    /// Destination : position en octets dans la partition.
    target: u64,
    /// Position dans le journal, et taille.
    at: u64,
    len: u32,
    /// Ancienneté : plus grand = plus récent.
    rank: u64,
    /// Somme de contrôle du contenu, quand la liste en porte (0 : aucune).
    sum: u32,
}

/// Le journal d'un volume HFS+ : un en-tête, puis un tampon circulaire de
/// listes de blocs. Les transactions en attente vont de `start` à `end` ;
/// le reste du tampon garde les plus anciennes, jusqu'à ce qu'il soit réécrit.
struct Journal {
    /// Position de l'en-tête dans la partition, taille totale du journal.
    offset: u64,
    size: u64,
    /// Taille de l'en-tête, qui est aussi celle des secteurs du support (unité des numéros de bloc).
    jhdr_size: u64,
    blhdr_size: u64,
    start: u64,
    end: u64,
    little: bool,
    /// Blocs des transactions en attente, avec leur contenu, dans l'ordre où les rejouer.
    pending: Vec<(JBlock, Vec<u8>)>,
    /// Blocs de transactions déjà recopiées, encore lisibles.
    old: Vec<JBlock>,
    /// Liste de blocs endommagée sur laquelle le rejeu s'est arrêté.
    broken: Option<u64>,
}

impl Journal {
    fn ring(&self) -> u64 {
        self.size - self.jhdr_size
    }

    /// Position atteinte en avançant de `n` octets dans le tampon circulaire.
    fn advance(&self, at: u64, n: u64) -> u64 {
        let mut p = at + n;
        while p >= self.size {
            p -= self.ring();
        }
        p
    }

    /// Distance de `from` à `to` dans le sens de l'écriture.
    fn dist(&self, from: u64, to: u64) -> u64 {
        (to + self.ring() - from) % self.ring()
    }

    /// `len` octets du tampon à partir de `at` (position dans le journal), en
    /// revenant au début du tampon à sa fin.
    fn read(&self, src: &dyn ImageSource, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        let (mut done, mut p) = (0usize, at);
        while done < len {
            let n = ((self.size - p) as usize).min(len - done);
            if read_full(src, self.offset + p, &mut out[done..done + n]).ok()? < n {
                return None;
            }
            done += n;
            p = self.advance(p, n as u64);
        }
        Some(out)
    }

    /// Liste de blocs à `at` : ses blocs et la place qu'elle occupe, si son
    /// en-tête est intact (somme de contrôle, tailles cohérentes).
    fn block_list(&self, src: &dyn ImageSource, at: u64, little: bool, rank: u64) -> Option<(Vec<JBlock>, u64)> {
        let mut head = self.read(src, at, 32)?;
        let stored = ju32(&head, 8, little);
        head[8..12].fill(0);
        if jnl_checksum(&head) != stored {
            return None;
        }
        let (max, n, used) = (ju16(&head, 0, little) as u64, ju16(&head, 2, little) as u64, ju32(&head, 4, little) as u64);
        // Mêmes contrôles que macOS : l'entrée 0 compte dans `n`, qui ne dépasse pas `max`.
        if max == 0 || max >= self.blhdr_size / 16 || n == 0 || n > max || used < self.blhdr_size || used > self.ring() {
            return None;
        }
        let summed = ju32(&head, 12, little) & BLHDR_CHECK_CHECKSUMS != 0;
        let table = self.read(src, at, 16 + 16 * n as usize)?;
        let (mut data, mut total) = (self.advance(at, self.blhdr_size), self.blhdr_size);
        let mut blocks = Vec::new();
        // L'entrée 0 porte le numéro de la transaction ; les blocs suivent.
        for i in 1..n as usize {
            let (bnum, bsize) = (ju64(&table, 16 + 16 * i, little), ju32(&table, 24 + 16 * i, little) as u64);
            let sum = if summed { ju32(&table, 28 + 16 * i, little) } else { 0 };
            if bsize == 0 || bsize % 512 != 0 || bsize > 1 << 24 {
                return None;
            }
            total += bsize;
            if total > used {
                return None;
            }
            // Numéro -1 : bloc retiré de la transaction, à ignorer.
            if bnum != u64::MAX {
                blocks.push(JBlock { target: bnum.checked_mul(self.jhdr_size)?, at: data, len: bsize as u32, rank, sum });
            }
            data = self.advance(data, bsize);
        }
        Some((blocks, used))
    }

    fn open(src: &dyn ImageSource, base: u64, bs: u64, vh: &[u8]) -> std::result::Result<Journal, String> {
        let jib = read_vec(src, base + be32(vh, 12) as u64 * bs, 512).map_err(|e| trf!("bloc d'information illisible ({e})", "unreadable info block ({e})"))?;
        let flags = be32(&jib, 0);
        if flags & JIB_ON_OTHER_DEVICE != 0 {
            return Err(tr!("il est sur un autre support, absent de cette preuve", "it is on another medium, absent from this evidence").into());
        }
        if flags & JIB_NEED_INIT != 0 {
            return Err(tr!("il est en attente d'initialisation et ne contient rien d'exploitable", "it is awaiting initialization and contains nothing usable").into());
        }
        if flags & JIB_IN_FS == 0 {
            return Err(tr!("son bloc d'information est incohérent", "its info block is inconsistent").into());
        }
        let offset = base + be64(&jib, 36);
        let h = read_vec(src, offset, 512).map_err(|e| trf!("en-tête illisible ({e})", "unreadable header ({e})"))?;
        let little = if le32(&h, 0) == JOURNAL_MAGIC {
            true
        } else if be32(&h, 0) == JOURNAL_MAGIC {
            false
        } else {
            return Err(tr!("en-tête introuvable à l'emplacement annoncé", "header not found at the announced location").into());
        };
        let mut sum = h.get(..44).unwrap_or_default().to_vec();
        sum.resize(44, 0);
        sum[36..40].fill(0);
        if ju32(&h, 4, little) != JOURNAL_ENDIAN || jnl_checksum(&sum) != ju32(&h, 36, little) {
            return Err(tr!("en-tête endommagé (somme de contrôle fausse)", "damaged header (wrong checksum)").into());
        }
        let mut j = Journal {
            offset,
            size: ju64(&h, 24, little),
            jhdr_size: ju32(&h, 40, little) as u64,
            blhdr_size: ju32(&h, 32, little) as u64,
            start: ju64(&h, 8, little),
            end: ju64(&h, 16, little),
            little,
            pending: Vec::new(),
            old: Vec::new(),
            broken: None,
        };
        let declared = be64(&jib, 44);
        if !j.jhdr_size.is_power_of_two()
            || !(512..=65536).contains(&j.jhdr_size)
            || j.size <= j.jhdr_size + j.blhdr_size
            || (declared != 0 && declared != j.size)
            || offset.saturating_add(j.size) > src.len()
            || j.blhdr_size < 512
            || !j.blhdr_size.is_multiple_of(16)
            || !(j.jhdr_size..j.size).contains(&j.start)
            || !(j.jhdr_size..j.size).contains(&j.end)
        {
            return Err(tr!("géométrie incohérente (taille, début ou fin hors du journal)", "inconsistent geometry (size, start or end outside the journal)").into());
        }

        // ---- transactions en attente, de `start` à `end`
        let pending = j.dist(j.start, j.end);
        let (mut at, mut walked) = (j.start, 0u64);
        while walked < pending {
            // Une liste dont un bloc ne correspond pas à sa somme arrête le rejeu, comme sous macOS.
            let list = j.block_list(src, at, little, j.ring() + walked).filter(|(_, used)| walked + used <= pending);
            let data = list.as_ref().and_then(|(blocks, _)| blocks.iter().map(|b| j.data(src, b).map(|d| (*b, d))).collect::<Option<Vec<_>>>());
            match (list, data) {
                (Some((_, used)), Some(blocks)) => {
                    j.pending.extend(blocks);
                    walked += used;
                    at = j.advance(at, used);
                }
                _ => {
                    j.broken = Some(at);
                    break;
                }
            }
        }

        // ---- transactions plus anciennes, dans le reste du tampon : des
        // listes de blocs intactes s'y trouvent tant qu'elles n'ont pas été
        // recouvertes. La plus ancienne suit `end`, la plus récente précède `start`.
        let free = if j.start == j.end { j.ring() } else { j.dist(j.end, j.start) };
        let (mut pos, mut cache) = (0u64, (0u64, Vec::new()));
        while pos + 32 <= free {
            if pos < cache.0 || pos + 32 > cache.0 + cache.1.len() as u64 {
                let len = (free - pos).min(JOURNAL_CHUNK) as usize;
                match j.read(src, j.advance(j.end, pos), len) {
                    Some(b) => cache = (pos, b),
                    None => break,
                }
            }
            let i = (pos - cache.0) as usize;
            let mut head = cache.1[i..i + 32].to_vec();
            let stored = (le32(&head, 8), be32(&head, 8));
            head[8..12].fill(0);
            let c = jnl_checksum(&head);
            // Un Mac d'une autre architecture a pu écrire les plus anciennes.
            let order = match (c == stored.0, c == stored.1) {
                (true, true) => Some(little),
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            };
            let found = order.and_then(|o| j.block_list(src, j.advance(j.end, pos), o, pos)).filter(|(_, used)| pos + used <= free);
            match found {
                Some((blocks, used)) => {
                    j.old.extend(blocks);
                    pos += used.next_multiple_of(512);
                }
                None => pos += 512,
            }
        }
        Ok(j)
    }

    /// Contenu d'une copie de bloc ; `None` s'il ne correspond plus à sa somme
    /// de contrôle (bloc ancien en partie recouvert, écriture interrompue).
    fn data(&self, src: &dyn ImageSource, b: &JBlock) -> Option<Vec<u8>> {
        self.read(src, b.at, b.len as usize).filter(|d| b.sum == 0 || jnl_checksum(d) == b.sum)
    }
}

/// Le volume tel que macOS le verrait après rejeu du journal : les blocs des
/// transactions en attente recouvrent, en mémoire seulement, ceux de la preuve.
struct Replayed<'a> {
    inner: &'a dyn ImageSource,
    /// Début → (ordre de rejeu, contenu). Un bloc réécrit plus tard remplace le précédent.
    blocks: BTreeMap<u64, (usize, Vec<u8>)>,
    longest: u64,
}

impl Replayed<'_> {
    fn bytes(&self) -> u64 {
        self.blocks.values().map(|b| b.1.len() as u64).sum()
    }
}

impl ImageSource for Replayed<'_> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        if self.blocks.is_empty() || n == 0 {
            return Ok(n);
        }
        let end = offset + n as u64;
        let mut hits: Vec<(u64, &(usize, Vec<u8>))> =
            self.blocks.range(offset.saturating_sub(self.longest)..end).filter(|(s, b)| **s + b.1.len() as u64 > offset).map(|(s, b)| (*s, b)).collect();
        hits.sort_by_key(|h| h.1 .0);
        for (s, (_, data)) in hits {
            let (from, to) = (offset.max(s), end.min(s + data.len() as u64));
            buf[(from - offset) as usize..(to - offset) as usize].copy_from_slice(&data[(from - s) as usize..(to - s) as usize]);
        }
        Ok(n)
    }
}

// ------------------------------------------------------- fichiers compressés

#[derive(Clone)]
enum Attr {
    Inline(Vec<u8>),
    Fork(Fork),
}

struct Compressed {
    header: Vec<u8>,
    fork: Option<(Vec<Run>, u64)>,
}

struct HfsData {
    src: Source,
    files: Vec<Compressed>,
    cache: super::Decompressed,
}

impl ExternalData for HfsData {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let index: usize = key.parse().map_err(|_| io::Error::other(tr!("clé de fichier invalide", "invalid file key")))?;
        self.cache.read(index, offset, buf, || {
            let f = self.files.get(index).ok_or_else(|| io::Error::other(tr!("fichier inconnu", "unknown file")))?;
            let rsrc = match &f.fork {
                Some((runs, size)) => {
                    // Taille lue dans l'image : jamais plus que ses extents, ni que le volume.
                    let mut v = vec![0u8; (*size).min(runs_len(runs)).min(self.src.len()).min(4 << 30) as usize];
                    let n = read_runs(self.src.as_ref(), runs, 0, &mut v)?;
                    v.truncate(n);
                    Some(v)
                }
                None => None,
            };
            cmpfs::decompress(&f.header, rsrc.as_deref()).map_err(|e| io::Error::other(trf!("décompression impossible : {e}", "cannot decompress: {e}")))
        })
    }
    /// Fichier compressé : une lacune dans sa fourche de ressources (les
    /// données compressées) le rend indécodable en entier.
    fn missing(&self, key: &str, _offset: u64, len: u64) -> u64 {
        let Some(f) = key.parse::<usize>().ok().and_then(|i| self.files.get(i)) else { return len };
        match &f.fork {
            Some((runs, size)) if runs_missing(self.src.as_ref(), runs, 0, *size) > 0 => len,
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------- analyse

/// Position du volume HFS+ dans la partition : 0, ou derrière une enveloppe HFS standard.
pub fn locate(src: &dyn ImageSource) -> Option<(u64, Vec<u8>)> {
    let h = read_vec(src, 1024, 512).ok()?;
    match slice(&h, 0, 2) {
        b"H+" | b"HX" => Some((0, h)),
        b"BD" if slice(&h, 124, 2) == b"H+" => {
            let alloc = be32(&h, 20) as u64;
            let base = be16(&h, 28) as u64 * 512 + be16(&h, 126) as u64 * alloc;
            let inner = read_vec(src, base + 1024, 512).ok()?;
            matches!(slice(&inner, 0, 2), b"H+" | b"HX").then_some((base, inner))
        }
        _ => None,
    }
}

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let Some((base, raw_vh)) = locate(src.as_ref()) else { trm!(bail!("en-tête de volume HFS+ introuvable", "HFS+ volume header not found")) };
    let bs = be32(&raw_vh, 40) as u64;
    if !bs.is_power_of_two() || !(512..=1 << 20).contains(&bs) {
        trm!(bail!("taille de bloc HFS+ invalide ({bs})", "invalid HFS+ block size ({bs})"));
    }
    let mut notes = Vec::new();
    if base > 0 {
        notes.push(trf!("Volume HFS+ enveloppé dans un volume HFS standard, à l'octet {base} de la partition.", "HFS+ volume wrapped in a standard HFS volume, at byte {base} of the partition."));
    }

    // ---- journal : les transactions en attente sont rejouées en mémoire
    let mut journal = None;
    let mut overlay = Replayed { inner: src.as_ref(), blocks: BTreeMap::new(), longest: 0 };
    if be32(&raw_vh, 4) & VOL_JOURNALED != 0 {
        match Journal::open(src.as_ref(), base, bs, &raw_vh) {
            Ok(j) => {
                let mut ok = true;
                for (seq, (b, data)) in j.pending.iter().enumerate() {
                    if b.target.saturating_add(data.len() as u64) > src.len() {
                        ok = false;
                        continue;
                    }
                    overlay.longest = overlay.longest.max(data.len() as u64);
                    overlay.blocks.insert(b.target, (seq, data.clone()));
                }
                // L'en-tête du volume est journalisé comme le reste : rejoué, il doit rester valide.
                let vh_ok = read_vec(&overlay, base + 1024, 512).is_ok_and(|v| matches!(slice(&v, 0, 2), b"H+" | b"HX") && be32(&v, 40) as u64 == bs);
                if !ok || !vh_ok {
                    overlay.blocks.clear();
                    notes.push(tr!("Journal HFS+ incohérent (blocs hors du volume, ou en-tête de volume invalide une fois rejoué) : il n'a pas été rejoué.", "Inconsistent HFS+ journal (blocks outside the volume, or invalid volume header once replayed): it was not replayed.").into());
                }
                journal = Some(j);
            }
            Err(why) => notes.push(trf!("Journal HFS+ inexploitable : {why}. Le volume est lu tel qu'il est sur le disque.", "Unusable HFS+ journal: {why}. The volume is read as it is on the disk.")),
        }
    }
    let vh = read_vec(&overlay, base + 1024, 512)?;
    let hfsx = slice(&vh, 0, 2) == b"HX";
    let attributes = be32(&vh, 4);
    let mut hfs = Hfs { src: &overlay, base, bs, total_blocks: be32(&vh, 44) as u64, overflow: HashMap::new() };

    // ---- extents débordants
    let ext_fork = fork_at(&vh, 192);
    let ext_runs = hfs.runs(3, 0, &ext_fork, false);
    if let Some(tree) = Tree::open(&overlay, ext_runs) {
        let mut overflow: Overflow = HashMap::new();
        tree.leaves(
            &mut |used, recs| {
                if !used {
                    return;
                }
                for r in recs {
                    let (fork_type, cnid, start) = (r.get(2).copied().unwrap_or(0), be32(r, 4), be32(r, 8));
                    let list: Vec<(u32, u32)> = (0..8).map(|i| (be32(r, 12 + i * 8), be32(r, 16 + i * 8))).filter(|e| e.1 > 0).collect();
                    overflow.entry((cnid, fork_type)).or_default().push((start, list));
                }
            },
            &|_, _| {},
        );
        hfs.overflow = overflow;
    }

    // ---- carte d'allocation (bit de poids fort d'abord : on la retourne pour `bitmap_free_runs`)
    let alloc_fork = fork_at(&vh, 112);
    let alloc_runs = hfs.runs(6, 0, &alloc_fork, true);
    let mut bitmap = vec![0u8; (hfs.total_blocks.div_ceil(8).min(src.len().div_ceil(8 * 512) + 8) as usize).min(1 << 30)];
    let have_bitmap = read_runs(&overlay, &alloc_runs, 0, &mut bitmap).is_ok_and(|n| n == bitmap.len()) && !alloc_runs.is_empty();
    for b in bitmap.iter_mut() {
        *b = b.reverse_bits();
    }
    let allocated = |block: u64| bit_set(&bitmap, block);

    // ---- attributs étendus, par CNID
    let mut attrs: HashMap<u32, Vec<(String, Attr)>> = HashMap::new();
    let attr_fork = fork_at(&vh, 352);
    if attr_fork.size > 0 {
        if let Some(tree) = Tree::open(&overlay, hfs.runs(8, 0, &attr_fork, true)) {
            // Suite des extents d'un grand attribut, par fichier et par nom.
            let mut more: HashMap<(u32, String), Vec<Suite>> = HashMap::new();
            tree.leaves(
                &mut |used, recs| {
                    if !used {
                        return;
                    }
                    for r in recs {
                        let key_len = be16(r, 0) as usize;
                        let name = utf16be(slice(r, 14, be16(r, 12) as usize * 2));
                        let d = slice(r, 2 + key_len, r.len().saturating_sub(2 + key_len));
                        let a = match be32(d, 0) {
                            0x10 => Attr::Inline(slice(d, 16, be32(d, 12) as usize).to_vec()),
                            0x20 => Attr::Fork(fork_at(d, 8)),
                            0x30 => {
                                let list = (0..8).map(|i| (be32(d, 8 + i * 8), be32(d, 12 + i * 8))).filter(|e| e.1 > 0).collect();
                                more.entry((be32(r, 4), name)).or_default().push((be32(r, 8), list));
                                continue;
                            }
                            _ => continue,
                        };
                        attrs.entry(be32(r, 4)).or_default().push((name, a));
                    }
                },
                &|_, _| {},
            );
            for ((cnid, name), mut list) in more {
                list.sort_by_key(|x| x.0);
                if let Some((_, Attr::Fork(f))) = attrs.get_mut(&cnid).and_then(|l| l.iter_mut().find(|(n, _)| *n == name)) {
                    f.extents.extend(list.into_iter().flat_map(|x| x.1));
                }
            }
        }
    }

    // ---- catalogue : nœuds utilisés et nœuds libres
    let cat_fork = fork_at(&vh, 272);
    let Some(tree) = Tree::open(&overlay, hfs.runs(4, 0, &cat_fork, true)) else { trm!(bail!("catalogue HFS+ illisible", "unreadable HFS+ catalog")) };
    if hfsx && tree.t.compare == 0xBC {
        notes.push(tr!("HFSX sensible à la casse.", "Case-sensitive HFSX.").into());
    }
    let mut live: Vec<Entry> = Vec::new();
    let mut stale: HashMap<u32, Entry> = HashMap::new();
    // Plusieurs copies d'un même enregistrement : la plus récente, la première vue à date égale.
    let keep = |stale: &mut HashMap<u32, Entry>, e: Entry| match stale.get(&e.cnid) {
        Some(old) if old.attr_mod.max(old.modified) >= e.attr_mod.max(e.modified) => {}
        _ => {
            stale.insert(e.cnid, e);
        }
    };
    tree.leaves(
        &mut |used, recs| {
            for r in recs {
                let Some(e) = parse_catalog(r) else { continue };
                if used {
                    live.push(e);
                } else {
                    keep(&mut stale, e);
                }
            }
        },
        progress,
    );
    if live.is_empty() {
        trm!(bail!("catalogue HFS+ vide ou illisible", "HFS+ catalog empty or unreadable"));
    }
    let free_node_ids: HashSet<u32> = stale.keys().copied().collect();

    // ---- copies anciennes des nœuds du catalogue : version du disque des
    // blocs rejoués, puis transactions déjà recopiées, de la plus récente à la
    // plus ancienne. Un journal peut en garder des centaines de milliers : elles
    // sont fusionnées au fil de la lecture, et seuls les éléments absents du
    // catalogue actuel sont retenus.
    let live_ids: HashSet<u32> = live.iter().map(|e| e.cnid).collect();
    let node_size = tree.t.node_size;
    let mut journal_nodes = 0usize;
    if let Some(j) = &journal {
        let mut found = |e: Entry| {
            if !live_ids.contains(&e.cnid) {
                keep(&mut stale, e);
            }
        };
        if !overlay.blocks.is_empty() {
            for (b, _) in &j.pending {
                if let Ok(raw) = read_vec(src.as_ref(), b.target, b.len as usize) {
                    catalog_copies(&raw, node_size, false, &mut found);
                }
            }
        }
        let mut old: Vec<&JBlock> = j.old.iter().filter(|b| b.len as usize >= node_size).collect();
        old.sort_by_key(|b| std::cmp::Reverse(b.rank));
        for b in old {
            if let Some(data) = j.data(src.as_ref(), b) {
                journal_nodes += catalog_copies(&data, node_size, true, &mut found);
            }
        }
    }
    stale.retain(|id, _| !live_ids.contains(id));

    let label = live.iter().find(|e| e.is_dir && e.cnid == 2).map(|e| e.name.clone()).unwrap_or_default();
    let private_files = live.iter().find(|e| e.is_dir && e.parent == 2 && e.name == PRIVATE_FILES).map(|e| e.cnid);
    // Fichiers cibles des liens durs : « iNode<n> » dans le dossier privé.
    let inodes: HashMap<u32, usize> = live
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.is_dir && Some(e.parent) == private_files)
        .filter_map(|(i, e)| Some((e.name.strip_prefix("iNode")?.parse().ok()?, i)))
        .collect();

    let mut cat = Catalog::new();
    let mut files: Vec<Compressed> = Vec::new();
    let mut folders: HashMap<u32, u32> = HashMap::from([(2, ROOT)]);
    let mut deleted_folders: HashMap<u32, u32> = HashMap::new();
    // Parent (CNID) de chaque nœud, et s'il vient d'un enregistrement effacé.
    let mut parents: Vec<(u32, bool)> = vec![(0, false)];
    let (mut compressed, mut dir_links, mut hard_links, mut overwritten) = (0usize, 0usize, 0usize, 0usize);
    let mut listed = 0usize;

    let mut add = |e: &Entry, deleted: bool, cat: &mut Catalog, files: &mut Vec<Compressed>, parents: &mut Vec<(u32, bool)>| -> u32 {
        let mut node = Node::dir(ROOT, printable_name(&e.name), if deleted { Status::Deleted } else { Status::Allocated });
        node.is_dir = e.is_dir;
        node.created = hfs_time(e.created);
        node.modified = hfs_time(e.modified);
        node.accessed = hfs_time(e.accessed);
        if e.attr_mod != 0 || e.backup != 0 {
            let extra = node.extra_mut();
            extra.changed = hfs_time(e.attr_mod).map(Stamp::secs);
            extra.backup = hfs_time(e.backup).map(Stamp::secs);
        }
        node.fs_ref = e.cnid as u64;
        if e.finder_flags & FINDER_INVISIBLE != 0 {
            node.flags |= F_HIDDEN;
        }
        if deleted && e.journal {
            node.flags |= F_JOURNAL;
        }
        if e.parent == 2 && (e.name == PRIVATE_FILES || e.name == PRIVATE_DIRS || e.name == ".journal" || e.name == ".journal_info_block") {
            node.flags |= F_SYSTEM | F_HIDDEN;
        }
        // Fourche de ressources et attributs étendus : des flux à part, comme ceux de NTFS.
        let mut streams: Vec<Node> = Vec::new();
        // Fichier compressé dont l'en-tête est lu : cet attribut-là ne se répète pas.
        let mut decoded = false;
        let mut owner = e.cnid;
        if !e.is_dir {
            // Lien dur : le contenu est celui du fichier « iNode<n> » du dossier privé.
            let target = if e.kind == HARDLINK_TYPE && !deleted { inodes.get(&e.special).map(|&i| &live[i]) } else { None };
            if target.is_some() {
                hard_links += 1;
            }
            let src_entry = target.unwrap_or(e);
            if e.kind == DIR_LINK_TYPE {
                dir_links += 1;
                node.flags |= F_SYMLINK;
                let text = format!("/{}/dir_{}", printable_name(PRIVATE_DIRS), e.special).into_bytes();
                node.size = text.len() as u64;
                node.data = DataLoc::Inline(text.into());
            } else {
                if e.kind == SYMLINK_TYPE {
                    node.flags |= F_SYMLINK;
                }
                node.fs_ref = src_entry.cnid as u64;
                owner = src_entry.cnid;
                let attr = attrs.get(&owner).and_then(|l| l.iter().find(|(n, _)| n == "com.apple.decmpfs")).map(|(_, a)| a).filter(|_| src_entry.owner_flags & UF_COMPRESSED != 0);
                let header = match attr {
                    Some(Attr::Inline(b)) => Some(b.clone()),
                    Some(Attr::Fork(f)) => {
                        let runs = hfs.runs(src_entry.cnid, 0, f, false);
                        let mut v = vec![0u8; f.size.min(1 << 20) as usize];
                        read_runs(hfs.src, &runs, 0, &mut v).ok().map(|_| v)
                    }
                    None => None,
                };
                match header.as_ref().and_then(|h| cmpfs::Header::parse(h).ok().map(|p| (h, p))) {
                    Some((h, parsed)) => {
                        compressed += 1;
                        decoded = true;
                        node.size = parsed.uncompressed_size;
                        let fork = (src_entry.rsrc.size > 0).then(|| (hfs.runs(src_entry.cnid, 0xFF, &src_entry.rsrc, true), src_entry.rsrc.size));
                        node.data = DataLoc::External(files.len().to_string().into());
                        files.push(Compressed { header: h.clone(), fork });
                    }
                    None => {
                        if src_entry.owner_flags & UF_COMPRESSED != 0 {
                            node.flags |= F_FS_COMPRESSED;
                        }
                        node.size = src_entry.data.size;
                        let runs = hfs.runs(src_entry.cnid, 0, &src_entry.data, !deleted);
                        if node.size > 0 && runs.is_empty() {
                            node.flags |= F_NO_DATA;
                        }
                        if deleted && have_bitmap && runs.iter().any(|r| (0..r.len / bs).take(4096).any(|k| allocated((r.offset - base) / bs + k))) {
                            node.flags |= F_OVERWRITTEN;
                            overwritten += 1;
                        }
                        if !runs.is_empty() {
                            node.data = DataLoc::Runs(runs.into());
                        }
                        if src_entry.rsrc.size > 0 {
                            let mut r = super::attribut(&node, "rsrc");
                            r.size = src_entry.rsrc.size;
                            r.data = DataLoc::Runs(hfs.runs(src_entry.cnid, 0xFF, &src_entry.rsrc, !deleted).into());
                            streams.push(r);
                        }
                    }
                }
            }
        }
        for (name, a) in attrs.get(&owner).into_iter().flatten().filter(|(n, _)| !(decoded && n == "com.apple.decmpfs")) {
            let mut n = super::attribut(&node, name);
            match a {
                Attr::Inline(b) => {
                    n.size = b.len() as u64;
                    n.data = DataLoc::Inline(b.as_slice().into());
                }
                Attr::Fork(f) => {
                    n.size = f.size;
                    n.data = DataLoc::Runs(hfs.runs(owner, 0, f, false).into());
                }
            }
            streams.push(n);
            listed += 1;
        }
        let id = cat.add(node);
        parents.push((e.parent, deleted));
        for r in streams {
            cat.add(r);
            parents.push((e.parent, deleted));
        }
        id
    };

    for e in live.iter().filter(|e| e.cnid != 2 && e.parent != 1) {
        let id = add(e, false, &mut cat, &mut files, &mut parents);
        if e.is_dir {
            folders.insert(e.cnid, id);
        }
    }
    let mut stale: Vec<Entry> = stale.into_values().filter(|e| e.cnid > 15 && e.parent != 1).collect();
    stale.sort_by_key(|e| e.cnid);
    for e in &stale {
        let id = add(e, true, &mut cat, &mut files, &mut parents);
        if e.is_dir {
            deleted_folders.insert(e.cnid, id);
        }
    }
    let (mut orphans, mut detached) = (0usize, 0usize);
    // Dossiers virtuels cherchés une fois (voir apfs) : pas de parcours quadratique.
    let (mut orphan_dir, mut detached_dir) = (None, None);
    for (id, &(p, deleted)) in parents.iter().enumerate().take(cat.nodes.len()).skip(1) {
        let target = folders.get(&p).or_else(|| deleted_folders.get(&p)).copied();
        match target {
            Some(t) if t as usize != id => cat.nodes[id].parent = t,
            _ if deleted => {
                orphans += 1;
                cat.nodes[id].status = Status::Orphan;
                cat.nodes[id].parent = *orphan_dir.get_or_insert_with(|| cat.virtual_dir("$Orphelins"));
            }
            _ => {
                detached += 1;
                cat.nodes[id].parent = *detached_dir.get_or_insert_with(|| cat.virtual_dir("$Sans dossier parent"));
            }
        }
    }

    // ---- notes
    if listed > 0 {
        notes.push(super::note_attributs(listed));
    }
    if let Some(j) = &journal {
        let order = if j.little { tr!("petit-boutiste, écrit par un Mac Intel ou Apple Silicon", "little-endian, written by an Intel or Apple Silicon Mac") } else { tr!("gros-boutiste, écrit par un Mac PowerPC", "big-endian, written by a PowerPC Mac") };
        notes.push(trf!("Journal HFS+ de {} à l'octet {} de la partition ({order}).", "HFS+ journal of {} at byte {} of the partition ({order}).", fmt_size(j.size), j.offset));
        if !overlay.blocks.is_empty() {
            notes.push(trf!(
                "Volume non démonté proprement : {} bloc(s) de métadonnées ({}) attendaient dans le journal. Ils ont été rejoués en mémoire, \
                 comme macOS le ferait au montage, et l'arborescence affichée en tient compte. La preuve n'est pas modifiée.", "Volume not unmounted cleanly: {} metadata block(s) ({}) were waiting in the journal. They were replayed in memory, as macOS would do on mounting, and the displayed tree takes them into account. The evidence is not modified.",
                overlay.blocks.len(),
                fmt_size(overlay.bytes())
            ));
        } else if j.pending.is_empty() && j.broken.is_none() {
            notes.push(if attributes & VOL_UNMOUNTED == 0 {
                tr!("Volume non démonté proprement, mais aucune transaction n'attendait dans le journal : le disque est à jour.", "Volume not unmounted cleanly, but no transaction was waiting in the journal: the disk is up to date.").into()
            } else {
                tr!("Volume démonté proprement : aucune transaction n'attendait dans le journal.", "Volume unmounted cleanly: no transaction was waiting in the journal.").into()
            });
        }
        if let Some(at) = j.broken {
            notes.push(if overlay.blocks.is_empty() {
                trf!("Liste de blocs endommagée à l'octet {at} du journal : rien n'a été rejoué, le volume est lu tel qu'il est sur le disque.", "Damaged block list at byte {at} of the journal: nothing was replayed, the volume is read as it is on the disk.")
            } else {
                trf!("Liste de blocs endommagée à l'octet {at} du journal : seules les transactions qui la précèdent ont été rejouées, comme le ferait macOS.", "Damaged block list at byte {at} of the journal: only the transactions preceding it were replayed, as macOS would do.")
            });
        }
        if !j.old.is_empty() {
            notes.push(trf!(
                "Le journal garde {} copie(s) ancienne(s) de blocs de métadonnées, transactions déjà recopiées sur le volume ; {journal_nodes} nœud(s) du catalogue y ont été relus pour retrouver des fichiers effacés.", "The journal keeps {} old copy(ies) of metadata blocks, transactions already copied to the volume; {journal_nodes} catalog node(s) were reread there to find deleted files.",
                j.old.len()
            ));
        }
    }
    if !stale.is_empty() {
        let in_free = stale.iter().filter(|e| free_node_ids.contains(&e.cnid) && !e.journal).count();
        let in_journal = stale.iter().filter(|e| e.journal).count();
        let sources: Vec<String> = [
            (in_free, tr!("dans les nœuds libres du catalogue", "in the free nodes of the catalog")),
            (in_journal, tr!("dans les copies anciennes du journal", "in the old copies of the journal")),
            (stale.len() - in_free - in_journal, tr!("dans la version du disque des nœuds rejoués", "in the disk version of the replayed nodes")),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, place)| format!("{n} {place}"))
        .collect();
        notes.push(trf!(
            "{} élément(s) effacé(s) retrouvé(s) : {}{}. Leur contenu est celui de leurs huit premiers extents.", "{} deleted item(s) found: {}{}. Their content is that of their first eight extents.",
            stale.len(),
            sources.join(", "),
            if overwritten > 0 { trf!(" ; les blocs de {overwritten} d'entre eux ont été réattribués depuis", "; the blocks of {overwritten} of them have been reallocated since") } else { String::new() }
        ));
    }
    if orphans > 0 {
        notes.push(trf!("{orphans} élément(s) effacé(s) dont le dossier n'existe plus, rangés sous $Orphelins.", "{orphans} deleted item(s) whose folder no longer exists, placed under $Orphelins."));
    }
    if detached > 0 {
        notes.push(trf!("{detached} élément(s) dont le dossier parent est introuvable, rangés sous « $Sans dossier parent ».", "{detached} item(s) whose parent folder cannot be found, placed under “$Sans dossier parent”."));
    }
    if hard_links > 0 {
        notes.push(trf!("{hard_links} lien(s) dur(s) : leur contenu est lu dans le dossier privé « {} ».", "{hard_links} hard link(s): their content is read in the private folder “{}”.", printable_name(PRIVATE_FILES)));
    }
    if dir_links > 0 {
        notes.push(trf!(
            "{dir_links} lien(s) dur(s) vers des dossiers (sauvegardes Time Machine) : affichés comme des liens, leur contenu est dans « {} ».", "{dir_links} hard link(s) to folders (Time Machine backups): shown as links, their content is in “{}”.",
            printable_name(PRIVATE_DIRS)
        ));
    }
    if compressed > 0 {
        notes.push(trf!("{compressed} fichier(s) compressé(s) par le système (decmpfs) : décompressés à la lecture.", "{compressed} file(s) compressed by the system (decmpfs): decompressed when read."));
    }
    if !have_bitmap {
        notes.push(tr!("Carte d'allocation illisible : l'espace non alloué n'a pas pu être déterminé.", "Unreadable allocation map: the unallocated space could not be determined.").into());
    }
    let free_runs = if have_bitmap { bitmap_free_runs(&bitmap, hfs.total_blocks, bs, base) } else { Vec::new() };
    cat.finish();
    let external: Option<Arc<dyn ExternalData>> = (!files.is_empty()).then(|| Arc::new(HfsData { src: src.clone(), files, cache: super::Decompressed::new() }) as Arc<dyn ExternalData>);
    Ok(FsScan { catalog: cat, label: printable_name(&label), cluster_size: bs as u32, free_runs, notes, external, encryption: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn somme_du_journal() {
        // Somme de 32 octets nuls : jamais nulle, un en-tête vierge ne passe donc pas pour valide.
        assert_ne!(jnl_checksum(&[0u8; 32]), 0);
        assert_eq!(jnl_checksum(&[]), u32::MAX);
        assert_eq!(jnl_checksum(&[1]), !1);
    }
}

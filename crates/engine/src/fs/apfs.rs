//! APFS : le conteneur et tous ses volumes, FileVault et instantanés compris.
//!
//! Un conteneur APFS occupe une partition et en partage l'espace entre
//! plusieurs volumes (sur un Mac récent : « Macintosh HD », « Macintosh HD -
//! Data », Preboot, Recovery, VM…). Chacun devient ici un volume à part, et
//! le conteneur lui-même une entrée qui porte l'espace libre commun.
//!
//! Lecture, de bas en haut :
//!  - superbloc du conteneur : le plus récent des points de contrôle valides
//!    (somme de Fletcher juste, carte des objets lisible) ;
//!  - carte des objets du conteneur → superbloc de chaque volume ;
//!  - carte des objets du volume → nœuds de l'arbre du système de fichiers,
//!    parcouru en entier (inodes, entrées de dossier, extents, attributs) ;
//!  - gestionnaire d'espace (bitmaps) → espace libre du conteneur.
//!
//! Instantanés : un instantané fige l'état d'un volume (sauvegardes locales
//! Time Machine, mises à jour de macOS…). Son entrée dans l'arbre des
//! instantanés donne un superbloc de volume figé ; la carte des objets du
//! volume garde, pour chaque objet, la version en vigueur à la transaction de
//! l'instantané. Chaque instantané est parcouru comme le volume et rangé sous
//! « $Instantanés ». Ce qu'il contient encore et que le volume n'a plus (inode
//! disparu) est marqué « Effacé » : c'est la seule trace d'un fichier effacé
//! qu'APFS garde, et son contenu est intact, les blocs d'un instantané n'étant
//! jamais réutilisés tant qu'il existe.
//!
//! FileVault : le trousseau du conteneur (chiffré par l'UUID du conteneur)
//! donne la clé de volume enveloppée et l'emplacement du trousseau du volume
//! (chiffré par l'UUID du volume), qui contient une clé enveloppée par
//! utilisateur autorisé et pour la clé de secours. Le mot de passe, dérivé
//! par PBKDF2, ouvre l'une d'elles ; elle ouvre la clé de volume, et AES-XTS
//! déchiffre les nœuds de l'arbre et les données. Rien n'est modifié : la clé
//! ne vit qu'en mémoire, le temps de l'analyse. Les instantanés d'un volume
//! chiffré s'ouvrent avec lui.
//!
//! Les fichiers compressés (decmpfs : zlib, LZVN, LZFSE) sont décompressés à
//! la lecture. Hors des instantanés, les fichiers effacés n'ont plus d'entrée :
//! APFS est à copie sur écriture et ne garde pas les anciennes. Ils se
//! cherchent par carving dans l'espace libre du conteneur.

use std::collections::{HashMap, HashSet};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

use crate::catalog::*;
use crate::cipher::{self, Xts128};
use crate::crypto::{EncKind, Encryption};
use crate::source::{read_full, read_vec, Source};

/// Table des objets (identifiant virtuel → (type, adresse)) et clé de
/// déchiffrement du volume, pour résoudre et lire les nœuds d'un arbre.
type OmapCtx<'a> = Option<(&'a HashMap<u64, (u32, u64)>, Option<&'a Xts128>)>;

// ------------------------------------------------------------- constantes

const OBJ_PHYSICAL: u32 = 0x4000_0000;
const OBJ_TYPE_NX_SUPERBLOCK: u32 = 0x01;
const OBJ_TYPE_BTREE: u32 = 0x02;
const OBJ_TYPE_BTREE_NODE: u32 = 0x03;
/// Sous-type des nœuds de l'arborescence d'un volume.
const OBJ_TYPE_FSTREE: u32 = 0x0e;
const OBJ_TYPE_CHECKPOINT_MAP: u32 = 0x0c;
const OBJ_TYPE_CONTAINER_KEYBAG: u32 = 0x6b65_7973; // 'keys'
const OBJ_TYPE_VOLUME_KEYBAG: u32 = 0x7265_6373; // 'recs'

const BTNODE_ROOT: u16 = 0x1;
const BTNODE_LEAF: u16 = 0x2;
const BTNODE_FIXED_KV_SIZE: u16 = 0x4;

const OMAP_VAL_DELETED: u32 = 0x1;

const APFS_FS_UNENCRYPTED: u64 = 0x1;
const APFS_FS_ONEKEY: u64 = 0x8;
const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;

const TYPE_INODE: u8 = 3;
const TYPE_XATTR: u8 = 4;
const TYPE_FILE_EXTENT: u8 = 8;
const TYPE_DIR_REC: u8 = 9;
const TYPE_SNAP_METADATA: u8 = 1;

const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;

const ROOT_DIR_PARENT: u64 = 1;
const ROOT_DIR_INO: u64 = 2;
const PRIV_DIR_INO: u64 = 3;

const XATTR_DATA_STREAM: u16 = 0x1;
const XATTR_DATA_EMBEDDED: u16 = 0x2;
const INO_EXT_TYPE_DSTREAM: u8 = 8;
const UF_COMPRESSED: u32 = 0x20;
const UF_HIDDEN: u32 = 0x8000;

const KB_TAG_VOLUME_KEY: u16 = 2;
const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
const KB_TAG_VOLUME_PASSPHRASE_HINT: u16 = 4;

/// Identifiant des enregistrements « clé de secours personnelle » du trousseau d'un volume.
const PERSONAL_RECOVERY_KEY: [u8; 16] = [0xEB, 0xC6, 0xC0, 0x64, 0x00, 0x00, 0x11, 0xAA, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC];

/// Garde-fou : nœuds d'arbre lus au plus par volume (un volume de 10 millions de fichiers en compte environ 500 000).
const MAX_NODES: usize = 20_000_000;

/// Dossier virtuel où sont rangés les instantanés d'un volume.
pub const SNAPSHOTS_DIR: &str = "$Instantanés";

/// Garde-fou : éléments ajoutés au plus par les instantanés d'un volume. Au-delà,
/// les instantanés suivants sont listés sans être parcourus (mémoire).
const MAX_SNAPSHOT_NODES: usize = 4_000_000;

/// Remarques propres aux instantanés reprises au plus dans les notes du volume.
const MAX_SNAPSHOT_NOTES: usize = 10;

// ------------------------------------------------------- lecture d'objets

/// Somme de contrôle de Fletcher-64 qui ouvre chaque objet APFS.
fn checksum_ok(b: &[u8]) -> bool {
    if b.len() < 64 || !b.len().is_multiple_of(4) {
        return false;
    }
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b[8..].chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % 0xFFFF_FFFF;
        s2 = (s2 + s1) % 0xFFFF_FFFF;
    }
    let c1 = 0xFFFF_FFFF - (s1 + s2) % 0xFFFF_FFFF;
    let c2 = 0xFFFF_FFFF - (s1 + c1) % 0xFFFF_FFFF;
    c2 << 32 | c1 == le64(b, 0)
}

fn obj_type(b: &[u8]) -> u32 {
    le32(b, 24) & 0xFFFF
}

fn uuid_string(u: &[u8]) -> String {
    if u.len() < 16 {
        return String::new();
    }
    let h: String = u[..16].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Dates APFS : nanosecondes depuis 1970.
/// Nanosecondes depuis 1970 vers un instant (0 : pas de date).
fn stamp(t: u64) -> Option<Stamp> {
    (t != 0).then(|| Stamp::from_unix_nanos(t as i64))
}

fn ns(t: u64) -> Option<i64> {
    (t != 0).then(|| (t as i64).div_euclid(1_000_000_000))
}

fn role_label(role: u16) -> &'static str {
    match role {
        0x0001 => tr!("système", "system"),
        0x0002 => tr!("utilisateur", "user"),
        0x0004 => tr!("récupération", "recovery"),
        0x0008 => tr!("mémoire virtuelle", "virtual memory"),
        0x0010 => "Preboot",
        0x0020 => "installation",
        0x0040 => tr!("données", "data"),
        0x0080 => tr!("bande de base", "baseband"),
        0x00C0 => tr!("mise à jour", "update"),
        0x0100 => "xART",
        0x0140 => tr!("matériel", "hardware"),
        0x0180 => tr!("sauvegarde Time Machine", "Time Machine backup"),
        0x0240 => tr!("entreprise", "enterprise"),
        0x02C0 => tr!("pré-connexion", "pre-boot"),
        _ => "",
    }
}

/// Le conteneur : son superbloc retenu et de quoi y lire.
struct Nx {
    src: Source,
    bs: u64,
    sb: Vec<u8>,
    xid: u64,
    uuid: [u8; 16],
    omap_tree: u64,
    /// Objets éphémères (gestionnaire d'espace…) : identifiant → (adresse, taille).
    ephemeral: HashMap<u64, (u64, u32)>,
    /// Points de contrôle plus récents écartés, avec la raison.
    skipped: Vec<String>,
}

impl Nx {
    fn read(&self, paddr: u64, blocks: u64) -> Option<Vec<u8>> {
        let len = (self.bs * blocks) as usize;
        let mut v = vec![0u8; len];
        let n = read_full(self.src.as_ref(), paddr.checked_mul(self.bs)?, &mut v).ok()?;
        (n == len).then_some(v)
    }

    /// Objet physique dont la somme de contrôle est juste.
    fn object(&self, paddr: u64) -> Option<Vec<u8>> {
        self.read(paddr, 1).filter(|b| checksum_ok(b))
    }

    /// Nœud d'arbre, déchiffré au besoin. Un nœud d'un volume chiffré se
    /// reconnaît à sa somme de contrôle fausse avant déchiffrement, juste après.
    fn node(&self, paddr: u64, xts: Option<&Xts128>) -> Option<Vec<u8>> {
        let mut b = self.read(paddr, 1)?;
        if checksum_ok(&b) {
            return Some(b);
        }
        let x = xts?;
        x.decrypt(&mut b, paddr * (self.bs / 512));
        checksum_ok(&b).then_some(b)
    }

    fn open(src: Source) -> Result<Nx> {
        let head = read_vec(src.as_ref(), 0, 4096)?;
        if slice(&head, 32, 4) != b"NXSB" {
            trm!(bail!("superbloc de conteneur APFS absent", "APFS container superblock missing"));
        }
        let bs = le32(&head, 36) as u64;
        if !bs.is_power_of_two() || !(4096..=65536).contains(&bs) {
            trm!(bail!("taille de bloc APFS invalide ({bs})", "invalid APFS block size ({bs})"));
        }
        let mut nx = Nx { src, bs, sb: Vec::new(), xid: 0, uuid: [0; 16], omap_tree: 0, ephemeral: HashMap::new(), skipped: Vec::new() };
        let block0 = nx.read(0, 1).ok_or_else(|| trm!(anyhow!("superbloc APFS illisible", "unreadable APFS superblock")))?;
        // Zone des descripteurs de points de contrôle : superblocs successifs et cartes des objets éphémères.
        let (base, count) = (le64(&block0, 0x70), le32(&block0, 0x68));
        let mut supers: Vec<Vec<u8>> = Vec::new();
        let mut maps: Vec<Vec<u8>> = Vec::new();
        if count & 0x8000_0000 == 0 {
            for p in base..base + (count as u64).min(1 << 16) {
                let Some(b) = nx.object(p) else { continue };
                match obj_type(&b) {
                    OBJ_TYPE_NX_SUPERBLOCK if slice(&b, 32, 4) == b"NXSB" => supers.push(b),
                    OBJ_TYPE_CHECKPOINT_MAP => maps.push(b),
                    _ => {}
                }
            }
        }
        if checksum_ok(&block0) {
            supers.push(block0);
        }
        supers.sort_by_key(|b| std::cmp::Reverse(le64(b, 16)));
        supers.dedup_by_key(|b| le64(b, 16));
        // Le plus récent dont la carte des objets se lit : un point de contrôle
        // interrompu (coupure de courant) peut laisser un superbloc sans suite.
        for sb in supers {
            let xid = le64(&sb, 16);
            let tree = nx.object(le64(&sb, 0xA0)).filter(|o| obj_type(o) == 0x0b).map(|o| le64(&o, 48));
            let root_ok = tree.and_then(|t| nx.object(t)).is_some_and(|n| matches!(obj_type(&n), OBJ_TYPE_BTREE | OBJ_TYPE_BTREE_NODE));
            match (tree, root_ok) {
                (Some(t), true) => {
                    nx.xid = xid;
                    nx.omap_tree = t;
                    nx.uuid.copy_from_slice(slice(&sb, 0x48, 16));
                    nx.sb = sb;
                    break;
                }
                _ => nx.skipped.push(trf!("point de contrôle {xid} écarté : carte des objets illisible", "checkpoint {xid} set aside: unreadable object map")),
            }
        }
        if nx.sb.is_empty() {
            trm!(bail!("aucun point de contrôle APFS lisible", "no readable APFS checkpoint"));
        }
        for m in maps.iter().filter(|m| le64(m, 16) == nx.xid) {
            for i in 0..(le32(m, 36) as usize).min(1000) {
                let e = 40 + i * 40;
                if e + 40 > m.len() {
                    break;
                }
                nx.ephemeral.insert(le64(m, e + 24), (le64(m, e + 32), le32(m, e + 8)));
            }
        }
        Ok(nx)
    }

    /// Carte des objets d'un volume (ou du conteneur), chargée en entier :
    /// identifiant virtuel → (drapeaux, adresse), version la plus récente au plus tard à `xid`.
    fn omap_load(&self, tree: u64, xid: u64) -> HashMap<u64, (u32, u64)> {
        OmapHistory::load(self, tree).at(xid)
    }

    /// Parcourt toutes les feuilles d'un arbre B. `physical` : les enfants sont
    /// des adresses ; sinon des identifiants virtuels résolus par `omap`.
    /// `fixed` : tailles de clé et de valeur des arbres à entrées fixes.
    fn walk(&self, root: u64, physical: bool, ctx: OmapCtx<'_>, fixed: Option<(usize, usize)>, visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<usize> {
        let resolve = |oid: u64| -> Option<u64> {
            if physical {
                Some(oid)
            } else {
                ctx.and_then(|(m, _)| m.get(&oid)).map(|v| v.1)
            }
        };
        let xts = ctx.and_then(|c| c.1);
        let start = resolve(root).ok_or_else(|| trm!(anyhow!("racine d'arbre introuvable (objet {root})", "tree root not found (object {root})")))?;
        let mut stack = vec![start];
        let mut seen: HashSet<u64> = HashSet::new();
        let mut unreadable = 0usize;
        while let Some(paddr) = stack.pop() {
            if !seen.insert(paddr) || seen.len() > MAX_NODES {
                continue;
            }
            let Some(b) = self.node(paddr, xts) else {
                unreadable += 1;
                if paddr == start {
                    trm!(bail!("racine d'arbre illisible (bloc {paddr})", "unreadable tree root (block {paddr})"));
                }
                continue;
            };
            let Some(n) = BNode::parse(&b) else {
                unreadable += 1;
                continue;
            };
            let leaf = n.flags & BTNODE_LEAF != 0;
            let mut children = Vec::new();
            for i in 0..n.nkeys {
                let Some((k, v)) = n.entry(i, fixed) else { continue };
                if leaf {
                    visit(k, v);
                } else if let Some(c) = resolve(le64(v, 0)) {
                    children.push(c);
                }
            }
            // Ordre des clés conservé : le dernier empilé est lu le premier.
            stack.extend(children.into_iter().rev());
        }
        Ok(unreadable)
    }
}

/// Toutes les versions d'une carte des objets. Un objet virtuel garde une
/// version par instantané qui l'a connu : la lire à la transaction d'un
/// instantané redonne l'état figé du volume.
struct OmapHistory {
    /// Identifiant virtuel → (transaction, drapeaux, adresse), par transaction croissante.
    versions: HashMap<u64, Vec<(u64, u32, u64)>>,
}

impl OmapHistory {
    fn load(nx: &Nx, tree: u64) -> OmapHistory {
        let mut versions: HashMap<u64, Vec<(u64, u32, u64)>> = HashMap::new();
        let _ = nx.walk(tree, true, None, Some((16, 16)), &mut |k, v| {
            versions.entry(le64(k, 0)).or_default().push((le64(k, 8), le32(v, 0), le64(v, 8)));
        });
        for list in versions.values_mut() {
            list.sort_by_key(|e| e.0);
        }
        OmapHistory { versions }
    }

    /// Correspondances en vigueur à la transaction `xid` : pour chaque objet, la
    /// dernière version qui ne la dépasse pas, sauf si elle marque sa suppression.
    fn at(&self, xid: u64) -> HashMap<u64, (u32, u64)> {
        self.versions
            .iter()
            .filter_map(|(oid, list)| {
                let &(_, flags, paddr) = list.get(list.partition_point(|e| e.0 <= xid).checked_sub(1)?)?;
                (flags & OMAP_VAL_DELETED == 0 && paddr != 0).then_some((*oid, (flags, paddr)))
            })
            .collect()
    }

    /// Vrai si un objet a changé entre les transactions `after` (exclue) et `until` (incluse).
    fn changed(&self, after: u64, until: u64) -> bool {
        self.versions.values().any(|l| l.iter().any(|e| e.0 > after && e.0 <= until))
    }
}

/// Un nœud d'arbre B : table des entrées, zone des clés, zone des valeurs.
struct BNode<'a> {
    b: &'a [u8],
    flags: u16,
    nkeys: usize,
    toc: usize,
    keys: usize,
    vals_end: usize,
}

impl<'a> BNode<'a> {
    fn parse(b: &'a [u8]) -> Option<BNode<'a>> {
        if !matches!(obj_type(b), OBJ_TYPE_BTREE | OBJ_TYPE_BTREE_NODE) {
            return None;
        }
        let flags = le16(b, 32);
        let toc = 56 + le16(b, 40) as usize;
        let keys = toc + le16(b, 42) as usize;
        let vals_end = b.len().checked_sub(if flags & BTNODE_ROOT != 0 { 40 } else { 0 })?;
        (keys <= vals_end).then_some(BNode { b, flags, nkeys: (le32(b, 36) as usize).min(b.len() / 4), toc, keys, vals_end })
    }

    fn entry(&self, i: usize, fixed: Option<(usize, usize)>) -> Option<(&'a [u8], &'a [u8])> {
        let leaf = self.flags & BTNODE_LEAF != 0;
        let b = self.b;
        let (ko, kl, vo, vl) = if self.flags & BTNODE_FIXED_KV_SIZE != 0 {
            let (ks, vs) = fixed.unwrap_or((16, 16));
            let e = self.toc + i * 4;
            (le16(b, e) as usize, ks, le16(b, e + 2) as usize, if leaf { vs } else { 8 })
        } else {
            let e = self.toc + i * 8;
            (le16(b, e) as usize, le16(b, e + 2) as usize, le16(b, e + 4) as usize, le16(b, e + 6) as usize)
        };
        if vo == 0xFFFF {
            return None; // entrée sans valeur (fantôme)
        }
        let key = b.get(self.keys + ko..self.keys + ko + kl)?;
        let start = self.vals_end.checked_sub(vo)?;
        let val = b.get(start..start + vl)?;
        Some((key, val))
    }
}

// ----------------------------------------------------------------- trousseaux

struct KeyEntry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

/// Lit un trousseau chiffré par `key_uuid` (deux fois, clé de données et clé de tweak).
fn read_keybag(nx: &Nx, start: u64, count: u64, key_uuid: &[u8], expect: u32) -> Option<Vec<KeyEntry>> {
    if start == 0 || count == 0 || count > 16 {
        return None;
    }
    let mut key = key_uuid.to_vec();
    key.extend_from_slice(key_uuid);
    let xts = Xts128::new(&key)?;
    let mut all = Vec::new();
    for i in 0..count {
        let mut b = nx.read(start + i, 1)?;
        xts.decrypt(&mut b, (start + i) * (nx.bs / 512));
        all.extend_from_slice(&b);
    }
    if le32(&all, 24) != expect {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 48;
    for _ in 0..le16(&all, 34) {
        if pos + 24 > all.len() {
            break;
        }
        let len = le16(&all, pos + 18) as usize;
        let Some(data) = all.get(pos + 24..pos + 24 + len) else { break };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&all[pos..pos + 16]);
        out.push(KeyEntry { uuid, tag: le16(&all, pos + 16), data: data.to_vec() });
        pos += (24 + len + 15) & !15;
    }
    Some(out)
}

/// Clé enveloppée d'un blob DER d'Apple : (identifiant, drapeaux, clé enveloppée, itérations, sel).
struct Blob {
    uuid: Vec<u8>,
    flags: u32,
    wrapped: Vec<u8>,
    iterations: u32,
    salt: Vec<u8>,
}

fn parse_blob(der: &[u8]) -> Option<Blob> {
    let outer = cipher::der_items(der);
    let seq = outer.iter().find(|t| t.tag == 0x30)?;
    let fields = cipher::der_items(seq.value);
    let inner = cipher::der_items(cipher::der_get(&fields, 0xA3)?);
    Some(Blob {
        uuid: cipher::der_get(&inner, 0x81).unwrap_or(&[]).to_vec(),
        flags: le32(cipher::der_get(&inner, 0x82).unwrap_or(&[]), 0),
        wrapped: cipher::der_get(&inner, 0x83)?.to_vec(),
        iterations: cipher::der_uint(cipher::der_get(&inner, 0x84).unwrap_or(&[])) as u32,
        salt: cipher::der_get(&inner, 0x85).unwrap_or(&[]).to_vec(),
    })
}

/// Ouvre une clé enveloppée. Drapeau 2 : clé de 128 bits héritée de CoreStorage.
fn unwrap_with(kek: &[u8], blob: &Blob) -> Option<Vec<u8>> {
    if blob.flags & 2 != 0 {
        cipher::aes_unwrap(kek.get(..16)?, blob.wrapped.get(..24)?)
    } else {
        cipher::aes_unwrap(kek, blob.wrapped.get(..40)?)
    }
}

/// Variantes d'un secret saisi : tel quel, sans espaces autour, et, s'il a la
/// forme d'une clé de secours (24 caractères alphanumériques), en majuscules
/// par groupes de quatre comme macOS l'affiche.
fn variants(secret: &str) -> Vec<String> {
    let mut v = vec![secret.to_string()];
    let t = secret.trim();
    if t != secret && !t.is_empty() {
        v.push(t.to_string());
    }
    let alnum: String = t.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if alnum.len() == 24 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ' ') {
        let up = alnum.to_ascii_uppercase();
        let key = up.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-");
        if !v.contains(&key) {
            v.push(key);
        }
    }
    v
}

/// Ce qu'il faut pour ouvrir un volume chiffré.
#[derive(Clone)]
struct Keys {
    volume: [u8; 16],
    /// Clé de volume enveloppée (trousseau du conteneur).
    vek: Vec<u8>,
    /// Enregistrements de déverrouillage : (utilisateur, blob de la clé d'enveloppe).
    keks: Vec<([u8; 16], Vec<u8>)>,
    hint: Option<String>,
}

/// Qui un enregistrement de déverrouillage désigne. Un disque chiffré depuis le
/// Finder ou l'Utilitaire de disque porte un seul mot de passe, rangé sous
/// l'identifiant du volume lui-même ; un volume de démarrage, un enregistrement
/// par compte (identifiant de l'utilisateur dans l'annuaire du Mac).
fn user_label(uuid: &[u8; 16], volume: &[u8; 16]) -> String {
    if *uuid == PERSONAL_RECOVERY_KEY {
        tr!("clé de secours personnelle", "personal recovery key").into()
    } else if uuid == volume {
        tr!("mot de passe du disque", "disk password").into()
    } else {
        trf!("utilisateur {}", "user {}", uuid_string(uuid))
    }
}

impl Keys {
    /// Essaie un secret sur chaque enregistrement ; rend la clé de volume (32 octets) et qui l'a ouverte.
    /// S'arrête dès que `cancel` est levé (la dérivation de clé peut être longue).
    fn open(&self, secret: &str, cancel: &AtomicBool) -> Option<(Vec<u8>, String)> {
        let vek = parse_blob(&self.vek)?;
        for candidate in variants(secret) {
            for (user, der) in &self.keks {
                let Some(kek) = parse_blob(der) else { continue };
                let derived = cipher::pbkdf2_sha256_cancellable(candidate.as_bytes(), &kek.salt, kek.iterations, 32, cancel)?;
                let Some(k) = unwrap_with(&derived, &kek) else { continue };
                let Some(mut v) = unwrap_with(&k, &vek) else { continue };
                if v.len() == 16 {
                    // Clé de 128 bits : la clé de tweak est dérivée de la clé et de son identifiant.
                    let mut h = Sha256::new();
                    h.update(&v);
                    h.update(&vek.uuid);
                    v.extend_from_slice(&h.finalize()[..16]);
                }
                if v.len() == 32 {
                    return Some((v, user_label(user, &self.volume)));
                }
            }
        }
        None
    }
}

// ------------------------------------------------------------------- volumes

/// Superbloc d'un volume (ou d'un instantané), et ce qu'on en tire.
struct VolHead {
    sb: Vec<u8>,
    name: String,
    role: u16,
    uuid: [u8; 16],
    fs_flags: u64,
    incompat: u64,
    /// Carte des objets du volume, telle qu'en vigueur pour ce superbloc.
    omap: HashMap<u64, (u32, u64)>,
    /// Toutes ses versions, pour les instantanés.
    history: Arc<OmapHistory>,
}

impl VolHead {
    fn encrypted(&self) -> bool {
        self.fs_flags & APFS_FS_UNENCRYPTED == 0
    }
    fn sealed(&self) -> bool {
        self.incompat & APFS_INCOMPAT_SEALED_VOLUME != 0
    }
    /// Arbre du système de fichiers : identifiant de sa racine, et s'il est physique.
    fn root_tree(&self) -> (u64, bool) {
        (le64(&self.sb, 136), le32(&self.sb, 116) & OBJ_PHYSICAL != 0)
    }
}

/// La racine de l'arborescence d'un volume se lit-elle en clair ? Sur un volume
/// réellement chiffré, elle l'est aussi (somme de contrôle comprise) : un bloc
/// chiffré n'a ni une somme de Fletcher juste, ni le type d'un nœud de
/// l'arborescence par hasard. Lisible en clair alors que le volume se dit
/// chiffré : l'image a été déchiffrée à l'acquisition. C'est le cas des outils
/// de collecte des Mac à puce T2 ou Apple Silicon, qui lisent le disque à travers
/// la puce : les métadonnées gardent la marque du chiffrement matériel, les
/// blocs arrivent en clair.
fn tree_in_clear(nx: &Nx, vol: &VolHead) -> bool {
    let (root, physical) = vol.root_tree();
    let paddr = if physical {
        root
    } else {
        match vol.omap.get(&root) {
            Some(&(_, p)) => p,
            None => return false,
        }
    };
    nx.read(paddr, 1).is_some_and(|b| checksum_ok(&b) && obj_type(&b) == OBJ_TYPE_BTREE && le32(&b, 28) == OBJ_TYPE_FSTREE)
}

fn read_volume(nx: &Nx, container_omap: &HashMap<u64, (u32, u64)>, oid: u64) -> Option<VolHead> {
    let paddr = container_omap.get(&oid)?.1;
    let sb = nx.object(paddr).filter(|b| slice(b, 32, 4) == b"APSB")?;
    let raw_name = slice(&sb, 704, 256);
    let name = String::from_utf8_lossy(raw_name.split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
    let omap_obj = nx.object(le64(&sb, 128))?;
    let history = Arc::new(OmapHistory::load(nx, le64(&omap_obj, 48)));
    let omap = history.at(nx.xid);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(slice(&sb, 240, 16));
    Some(VolHead { name, role: le16(&sb, 964), uuid, fs_flags: le64(&sb, 264), incompat: le64(&sb, 56), omap, history, sb })
}

#[derive(Default, Clone)]
struct Inode {
    parent: u64,
    private_id: u64,
    create: u64,
    modify: u64,
    change: u64,
    access: u64,
    bsd_flags: u32,
    mode: u16,
    size: u64,
}

#[derive(Clone, Copy)]
struct Ext {
    logical: u64,
    len: u64,
    phys: u64,
    crypto: u64,
}

enum XData {
    Embedded(Arc<[u8]>),
    Stream(u64, u64),
}

#[derive(Default)]
struct Collected {
    inodes: HashMap<u64, Inode>,
    /// (dossier parent, nom, inode, date d'ajout dans le dossier)
    drecs: Vec<(u64, String, u64, u64)>,
    extents: HashMap<u64, Vec<Ext>>,
    /// Attributs étendus de chaque inode, dans l'ordre de l'arbre.
    xattrs: HashMap<u64, Vec<(String, XData)>>,
}

fn parse_inode(v: &[u8]) -> Inode {
    let mut ino = Inode {
        parent: le64(v, 0),
        private_id: le64(v, 8),
        create: le64(v, 16),
        modify: le64(v, 24),
        change: le64(v, 32),
        access: le64(v, 40),
        bsd_flags: le32(v, 68),
        mode: le16(v, 80),
        size: 0,
    };
    // Champs étendus : en-têtes (type, drapeaux, taille), puis valeurs alignées sur 8 octets.
    let n = le16(v, 92) as usize;
    let mut data = 96 + n * 4;
    for i in 0..n {
        let (kind, size) = (slice(v, 96 + i * 4, 1).first().copied().unwrap_or(0), le16(v, 96 + i * 4 + 2) as usize);
        if kind == INO_EXT_TYPE_DSTREAM {
            ino.size = le64(v, data);
        }
        data += (size + 7) & !7;
    }
    ino
}

fn collect(rec: &mut Collected, k: &[u8], v: &[u8]) {
    let hdr = le64(k, 0);
    let oid = hdr & OBJ_ID_MASK;
    match (hdr >> 60) as u8 {
        TYPE_INODE => {
            rec.inodes.insert(oid, parse_inode(v));
        }
        TYPE_DIR_REC => {
            // Clé avec empreinte du nom (volumes formatés par macOS) ou sans (premières versions).
            let hashed = (le32(k, 8) & 0x3FF) as usize;
            let name = if 12 + hashed == k.len() {
                &k[12..]
            } else if 10 + le16(k, 8) as usize == k.len() {
                &k[10..]
            } else {
                return;
            };
            let name = printable_name(&String::from_utf8_lossy(name.split(|&c| c == 0).next().unwrap_or(&[])));
            rec.drecs.push((oid, name, le64(v, 0), le64(v, 8)));
        }
        TYPE_FILE_EXTENT => {
            let e = Ext { logical: le64(k, 8), len: le64(v, 0) & 0x00FF_FFFF_FFFF_FFFF, phys: le64(v, 8), crypto: le64(v, 16) };
            if e.len > 0 {
                rec.extents.entry(oid).or_default().push(e);
            }
        }
        TYPE_XATTR => {
            let len = le16(k, 8) as usize;
            let name = String::from_utf8_lossy(slice(k, 10, len).split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
            let (flags, xlen) = (le16(v, 0), le16(v, 2) as usize);
            let data = slice(v, 4, xlen);
            let x = if flags & XATTR_DATA_EMBEDDED != 0 {
                XData::Embedded(data.into())
            } else if flags & XATTR_DATA_STREAM != 0 {
                XData::Stream(le64(data, 0), le64(data, 8))
            } else {
                return;
            };
            rec.xattrs.entry(oid).or_default().push((name, x));
        }
        _ => {}
    }
}

// --------------------------------------------------------- lecture du contenu

enum Content {
    /// Fichier d'un volume chiffré : extents à déchiffrer.
    Encrypted(Vec<Ext>),
    /// Fichier compressé : en-tête decmpfs, et fourche de ressources s'il y en a une.
    Compressed { header: Bytes, fork: Option<Bytes> },
}

/// Valeur d'un attribut : dans l'arbre, ou dans un flux à part.
#[derive(Clone)]
enum Bytes {
    Inline(Vec<u8>),
    Stream(Vec<Ext>, u64),
}

struct ApfsData {
    src: Source,
    bs: u64,
    xts: Option<Xts128>,
    files: Vec<Content>,
    /// Fichiers décompressés récemment : ils ne peuvent l'être qu'en entier.
    cache: super::Decompressed,
}

impl ApfsData {
    /// Lit un flux décrit par ses extents, déchiffré au besoin. Les trous se lisent comme des zéros.
    fn read_stream(&self, exts: &[Ext], size: u64, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let i = exts.partition_point(|e| e.logical + e.len <= pos);
            let rest = want - done;
            match exts.get(i) {
                Some(e) if e.logical <= pos => {
                    let rel = pos - e.logical;
                    let n = rest.min((e.len - rel) as usize);
                    let out = &mut buf[done..done + n];
                    if e.phys == 0 {
                        out.fill(0);
                    } else if let Some(x) = &self.xts {
                        // Lecture par blocs entiers, puis déchiffrement : le tweak suit le bloc dans l'extent.
                        let first = rel / self.bs;
                        let last = (rel + n as u64 - 1) / self.bs;
                        let count = (last - first + 1).min(64);
                        let mut tmp = vec![0u8; (count * self.bs) as usize];
                        let got = read_full(self.src.as_ref(), (e.phys + first) * self.bs, &mut tmp)?;
                        tmp[got..].fill(0);
                        x.decrypt(&mut tmp, (e.crypto + first) * (self.bs / 512));
                        let skip = (rel - first * self.bs) as usize;
                        let n = n.min(tmp.len() - skip);
                        buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
                        // Blocs au-delà de la fin du support : ce qu'on rend n'est pas leur contenu.
                        crate::source::note_filled((skip + n).saturating_sub(got.max(skip)) as u64);
                        done += n;
                        continue;
                    } else {
                        crate::source::read_or_fill(self.src.as_ref(), e.phys * self.bs + rel, out)?;
                    }
                    done += n;
                }
                next => {
                    // Trou jusqu'au prochain extent.
                    let gap = next.map_or(rest as u64, |e| e.logical - pos).min(rest as u64) as usize;
                    buf[done..done + gap.max(1)].fill(0);
                    done += gap.max(1);
                }
            }
        }
        Ok(done)
    }

    fn read_all(&self, exts: &[Ext], size: u64) -> io::Result<Vec<u8>> {
        if size > 4 << 30 || size > self.src.len() {
            return Err(io::Error::other(tr!("flux trop grand pour être décompressé en mémoire", "stream too large to be decompressed in memory")));
        }
        let mut v = vec![0u8; size as usize];
        let n = self.read_stream(exts, size, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }

    fn bytes(&self, b: &Bytes) -> io::Result<Vec<u8>> {
        match b {
            Bytes::Inline(v) => Ok(v.clone()),
            Bytes::Stream(e, s) => self.read_all(e, *s),
        }
    }

    fn read_decompressed(&self, index: usize, header: &Bytes, fork: &Option<Bytes>, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.cache.read(index, offset, buf, || {
            let head = self.bytes(header)?;
            let rsrc = match fork {
                Some(f) => Some(self.bytes(f)?),
                None => None,
            };
            cmpfs::decompress(&head, rsrc.as_deref()).map_err(|e| io::Error::other(trf!("décompression impossible : {e}", "cannot decompress: {e}")))
        })
    }
}

impl ApfsData {
    /// Lacunes d'un flux décrit par ses extents, sur [`offset`, `offset + len`).
    /// Chiffré, un bloc dont une partie manque ne se déchiffre pas : compté entier.
    fn stream_missing(&self, exts: &[Ext], offset: u64, len: u64) -> u64 {
        let end = offset.saturating_add(len);
        let mut total = 0u64;
        for e in exts.iter().filter(|e| e.phys != 0 && e.logical < end && e.logical + e.len > offset) {
            let (a, b) = (offset.max(e.logical), end.min(e.logical + e.len));
            let at = e.phys * self.bs + (a - e.logical);
            total += match &self.xts {
                None => self.src.missing(at, b - a),
                Some(_) => {
                    let first = (a - e.logical) / self.bs;
                    let last = (b - e.logical).div_ceil(self.bs);
                    if self.src.missing((e.phys + first) * self.bs, (last - first) * self.bs) > 0 {
                        b - a
                    } else {
                        0
                    }
                }
            };
        }
        total
    }
}

impl ExternalData for ApfsData {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let index: usize = key.parse().map_err(|_| io::Error::other(tr!("clé de fichier invalide", "invalid file key")))?;
        match self.files.get(index) {
            Some(Content::Encrypted(exts)) => self.read_stream(exts, u64::MAX, offset, buf),
            Some(Content::Compressed { header, fork }) => {
                self.read_decompressed(index, header, fork, offset, buf)
            }
            None => Err(io::Error::other(tr!("fichier inconnu", "unknown file"))),
        }
    }
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64 {
        let incomplete = |b: &Bytes| matches!(b, Bytes::Stream(e, s) if self.stream_missing(e, 0, *s) > 0);
        match key.parse::<usize>().ok().and_then(|i| self.files.get(i)) {
            Some(Content::Encrypted(exts)) => self.stream_missing(exts, offset, len),
            // Compressé : une lacune dans les données compressées le rend indécodable en entier.
            Some(Content::Compressed { header, fork }) if incomplete(header) || fork.as_ref().is_some_and(incomplete) => len,
            Some(Content::Compressed { .. }) => 0,
            None => len,
        }
    }
}

/// Extents en clair vers extents du volume (en octets depuis le début du conteneur).
fn runs_for(exts: &[Ext], size: u64, bs: u64) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut pos = 0u64;
    let push = |runs: &mut Vec<Run>, r: Run| match runs.last_mut() {
        Some(l) if l.sparse && r.sparse => l.len += r.len,
        Some(l) if !l.sparse && !r.sparse && l.offset + l.len == r.offset => l.len += r.len,
        _ => runs.push(r),
    };
    for e in exts {
        if e.logical < pos {
            continue;
        }
        if e.logical > pos {
            push(&mut runs, Run { offset: 0, len: e.logical - pos, sparse: true });
        }
        let sparse = e.phys == 0;
        push(&mut runs, Run { offset: if sparse { 0 } else { e.phys * bs }, len: e.len, sparse });
        pos = e.logical + e.len;
    }
    if size > pos {
        push(&mut runs, Run { offset: 0, len: size - pos, sparse: true });
    }
    runs
}

// ------------------------------------------------------------ analyse d'un volume

/// Arborescence d'un volume ou d'un instantané, avant d'être rangée dans le
/// catalogue du volume.
struct Tree {
    cat: Catalog,
    /// Anomalies relevées : nœuds illisibles, éléments sans parent…
    notes: Vec<String>,
    /// Numéros d'inode présents.
    inodes: HashSet<u64>,
}

/// Parcourt l'arbre du système de fichiers décrit par `vol` et construit son
/// arborescence. Le contenu des fichiers compressés ou chiffrés est décrit dans
/// `files`, partagé entre le volume et ses instantanés. `xts` : clé du volume
/// s'il est chiffré et qu'on l'a ouverte.
fn build_tree(nx: &Nx, vol: &VolHead, xts: Option<&Xts128>, files: &mut Vec<Content>, progress: &dyn Fn(u64, u64)) -> Result<Tree> {
    let sb = &vol.sb;
    let total = le64(sb, 184) + le64(sb, 192) + le64(sb, 200);
    progress(0, total);
    let mut rec = Collected::default();
    let (root_oid, physical) = vol.root_tree();
    let mut notes = Vec::new();
    let mut seen = 0u64;
    let unreadable = nx.walk(root_oid, physical, Some((&vol.omap, xts)), None, &mut |k, v| {
        collect(&mut rec, k, v);
        if (le64(k, 0) >> 60) as u8 == TYPE_DIR_REC {
            seen += 1;
            if seen.is_multiple_of(4096) {
                progress(seen, total);
            }
        }
    })?;
    if unreadable > 0 {
        notes.push(trf!("{unreadable} nœud(s) de l'arborescence illisible(s) : des fichiers peuvent manquer.", "{unreadable} unreadable tree node(s): files may be missing."));
    }
    // Volume scellé (système de macOS 11 et suivants) : les extents sont dans un arbre à part.
    if vol.sealed() && le64(sb, 1032) != 0 {
        let fext_root = le64(sb, 1032);
        let _ = nx.walk(fext_root, true, None, Some((16, 16)), &mut |k, v| {
            let e = Ext { logical: le64(k, 8), len: le64(v, 0) & 0x00FF_FFFF_FFFF_FFFF, phys: le64(v, 8), crypto: 0 };
            if e.len > 0 {
                rec.extents.entry(le64(k, 0)).or_default().push(e);
            }
        });
    }
    for list in rec.extents.values_mut() {
        list.sort_by_key(|e| e.logical);
    }

    // ---- catalogue
    let bs = nx.bs;
    let mut cat = Catalog::new();
    if let Some(root) = rec.inodes.get(&ROOT_DIR_INO) {
        let r = &mut cat.nodes[ROOT as usize];
        r.set_times(stamp(root.create), stamp(root.modify), stamp(root.access));
        r.precision = 9;
        cat.nodes[ROOT as usize].fs_ref = ROOT_DIR_INO;
    }
    let mut dirs: HashMap<u64, u32> = HashMap::from([(ROOT_DIR_INO, ROOT)]);
    let mut parents: Vec<u64> = vec![0];
    let mut named: HashSet<u64> = HashSet::new();
    let mut undecoded = 0usize;
    let empty = Inode::default();
    let mut drecs = std::mem::take(&mut rec.drecs);
    // Racine et dossier privé : leurs entrées pendent sous l'inode 1.
    drecs.retain(|d| !(d.0 == ROOT_DIR_PARENT && matches!(d.2, ROOT_DIR_INO | PRIV_DIR_INO)));

    // Lecteur provisoire : l'en-tête d'un fichier compressé peut être dans un flux, chiffré.
    let peek = ApfsData { src: nx.src.clone(), bs, xts: xts.cloned(), files: Vec::new(), cache: super::Decompressed::new() };
    let mut dataless = 0usize;
    let mut attributes = 0usize;
    // Attributs étendus d'un élément, et sa fourche de ressources (« :rsrc ») : des
    // flux à part, comme ceux de NTFS. Ceux qui sont déjà lus autrement ne se
    // répètent pas : compression et données compressées, cible d'un lien symbolique.
    let mut attrs_of = |file_id: u64, base: &Node, files: &mut Vec<Content>| -> Vec<Node> {
        let Some(list) = rec.xattrs.get(&file_id) else { return Vec::new() };
        let compressed = rec.inodes.get(&file_id).is_some_and(|i| i.bsd_flags & UF_COMPRESSED != 0) && list.iter().any(|(k, _)| k == "com.apple.decmpfs");
        let mut out = Vec::new();
        for (name, x) in list {
            let rsrc = name == "com.apple.ResourceFork";
            if (compressed && (rsrc || name == "com.apple.decmpfs")) || (base.flags & F_SYMLINK != 0 && name == "com.apple.fs.symlink") {
                continue;
            }
            let mut node = super::attribut(base, if rsrc { "rsrc" } else { name });
            match x {
                XData::Embedded(b) => {
                    node.size = b.len() as u64;
                    node.data = DataLoc::Inline(b.clone());
                }
                XData::Stream(id, size) => {
                    let exts = rec.extents.get(id).cloned().unwrap_or_default();
                    node.size = *size;
                    node.data = if xts.is_some() {
                        files.push(Content::Encrypted(exts));
                        DataLoc::External((files.len() - 1).to_string().into())
                    } else {
                        DataLoc::Runs(runs_for(&exts, *size, bs).into())
                    };
                }
            }
            attributes += usize::from(!rsrc);
            out.push(node);
        }
        out
    };
    let mut make = |file_id: u64, name: String, files: &mut Vec<Content>| -> Node {
        let ino = rec.inodes.get(&file_id).unwrap_or(&empty);
        let kind = ino.mode & 0o170000;
        let is_dir = kind == 0o040000;
        let mut node = Node::dir(ROOT, name, Status::Allocated);
        node.is_dir = is_dir;
        node.set_times(stamp(ino.create), stamp(ino.modify), stamp(ino.access));
        node.precision = 9;
        if ino.change != 0 {
            node.extra_mut().changed = stamp(ino.change);
        }
        node.fs_ref = file_id;
        if ino.bsd_flags & UF_HIDDEN != 0 {
            node.flags |= F_HIDDEN;
        }
        if is_dir {
            return node;
        }
        let xattrs = rec.xattrs.get(&file_id);
        let find = |n: &str| xattrs.and_then(|l| l.iter().find(|(k, _)| k == n)).map(|(_, x)| x);
        let stream = |id: u64| rec.extents.get(&id).cloned().unwrap_or_default();
        if kind == 0o120000 {
            node.flags |= F_SYMLINK;
            if let Some(XData::Embedded(t)) = find("com.apple.fs.symlink") {
                let target: Vec<u8> = t.split(|&c| c == 0).next().unwrap_or(&[]).to_vec();
                node.size = target.len() as u64;
                node.data = DataLoc::Inline(target.into());
            }
            return node;
        }
        if kind != 0o100000 {
            return node; // tube, socket, périphérique : pas de contenu
        }
        let exts = stream(ino.private_id);
        // Fichier compressé : en-tête decmpfs, contenu dans l'attribut ou la fourche de ressources.
        let decmpfs = if ino.bsd_flags & UF_COMPRESSED != 0 { find("com.apple.decmpfs") } else { None };
        let bytes = |x: &XData| match x {
            XData::Embedded(b) => Bytes::Inline(b.to_vec()),
            XData::Stream(id, size) => Bytes::Stream(stream(*id), *size),
        };
        if let Some(x) = decmpfs {
            let header = bytes(x);
            let probe = match &header {
                Bytes::Inline(b) => cmpfs::Header::parse(b).ok(),
                Bytes::Stream(e, _) => {
                    let mut h = [0u8; 16];
                    peek.read_stream(e, 16, 0, &mut h).ok().and_then(|_| cmpfs::Header::parse(&h).ok())
                }
            };
            let Some(h) = probe else {
                // En-tête illisible : on montre les octets bruts du fichier.
                node.flags |= F_FS_COMPRESSED;
                node.size = ino.size;
                if !exts.is_empty() && xts.is_none() {
                    node.data = DataLoc::Runs(runs_for(&exts, node.size, bs).into());
                }
                return node;
            };
            node.size = h.uncompressed_size;
            if h.storage() == cmpfs::Storage::Dataless {
                // Fichier « sans données » : contenu resté dans iCloud, absent du disque.
                dataless += 1;
                node.flags |= F_NO_DATA;
                return node;
            }
            let fork = find("com.apple.ResourceFork").map(bytes);
            node.data = DataLoc::External(files.len().to_string().into());
            files.push(Content::Compressed { header, fork });
            return node;
        }
        node.size = ino.size;
        if node.size == 0 {
            return node;
        }
        if exts.is_empty() {
            node.flags |= F_NO_DATA;
        } else if xts.is_some() {
            node.data = DataLoc::External(files.len().to_string().into());
            files.push(Content::Encrypted(exts));
        } else {
            node.data = DataLoc::Runs(runs_for(&exts, node.size, bs).into());
        }
        node
    };

    let count = drecs.len() as u64;
    for (i, (parent, name, file_id, added)) in drecs.into_iter().enumerate() {
        if !rec.inodes.contains_key(&file_id) {
            undecoded += 1;
        }
        let mut node = make(file_id, name, files);
        if added != 0 {
            node.extra_mut().added = stamp(added);
        }
        let is_dir = node.is_dir;
        let attrs = attrs_of(file_id, &node, files);
        let id = cat.add(node);
        parents.push(parent);
        for a in attrs {
            cat.add(a);
            parents.push(parent);
        }
        named.insert(file_id);
        if is_dir {
            dirs.entry(file_id).or_insert(id);
        }
        if i % 8192 == 0 {
            progress(i as u64, count);
        }
    }
    // Inodes sans aucune entrée de dossier : fichiers supprimés encore ouverts, objets internes.
    let mut nameless: Vec<u64> = rec
        .inodes
        .iter()
        .filter(|(id, ino)| **id > PRIV_DIR_INO && !named.contains(id) && ino.parent != 0 && ino.mode & 0o170000 == 0o100000)
        .map(|(id, _)| *id)
        .collect();
    nameless.sort();
    let mut lost = None;
    for id in &nameless {
        let dir = *lost.get_or_insert_with(|| cat.virtual_dir("$Inodes sans nom"));
        let node = make(*id, format!("inode_{id}"), files);
        let attrs = attrs_of(*id, &node, files);
        for node in std::iter::once(node).chain(attrs) {
            let n = cat.add(node);
            cat.nodes[n as usize].parent = dir;
            parents.push(u64::MAX);
        }
    }
    // Rattachement : le parent d'une entrée est le dossier qui la contient.
    let mut detached = 0usize;
    // Dossiers virtuels cherchés une fois : `virtual_dir` parcourt tout le
    // catalogue, ce qui deviendrait quadratique sur une structure falsifiée.
    let (mut private_dir, mut detached_dir) = (None, None);
    for id in 1..cat.nodes.len() {
        let p = parents.get(id).copied().unwrap_or(u64::MAX);
        if p == u64::MAX || cat.nodes[id].status == Status::Virtual {
            continue;
        }
        match dirs.get(&p) {
            Some(&d) if d as usize != id => cat.nodes[id].parent = d,
            _ if p == PRIV_DIR_INO => cat.nodes[id].parent = *private_dir.get_or_insert_with(|| cat.virtual_dir("$Dossier privé APFS")),
            _ => {
                detached += 1;
                cat.nodes[id].parent = *detached_dir.get_or_insert_with(|| cat.virtual_dir("$Sans dossier parent"));
            }
        }
    }
    if !nameless.is_empty() {
        notes.push(trf!("{} inode(s) de fichier sans nom, rangés sous « $Inodes sans nom » : fichiers supprimés mais encore ouverts au moment de l'acquisition, ou objets internes.", "{} file inode(s) without a name, placed under “$Inodes sans nom”: files deleted but still open at acquisition time, or internal objects.", nameless.len()));
    }
    if detached > 0 {
        notes.push(trf!("{detached} élément(s) dont le dossier parent est introuvable, rangés sous « $Sans dossier parent ».", "{detached} item(s) whose parent folder cannot be found, placed under “$Sans dossier parent”."));
    }
    if attributes > 0 {
        notes.push(super::note_attributs(attributes));
    }
    if undecoded > 0 {
        notes.push(trf!("{undecoded} entrée(s) de dossier sans inode lisible.", "{undecoded} folder entry(ies) without a readable inode."));
    }
    if dataless > 0 {
        notes.push(trf!("{dataless} fichier(s) « sans données » : leur contenu est resté dans iCloud et n'est pas sur ce disque (nom, taille et dates seulement).", "{dataless} “dataless” file(s): their content stayed in iCloud and is not on this disk (name, size and dates only)."));
    }
    progress(total, total);
    Ok(Tree { cat, notes, inodes: rec.inodes.into_keys().collect() })
}

/// Un instantané d'un volume.
struct Snap {
    /// Transaction à laquelle il a été pris.
    xid: u64,
    name: String,
    created: Option<i64>,
    changed: Option<i64>,
    /// Adresse du superbloc du volume figé.
    sblock: u64,
}

/// Instantanés d'un volume, du plus ancien au plus récent.
fn snapshots(nx: &Nx, sb: &[u8], xts: Option<&Xts128>) -> Vec<Snap> {
    let root = le64(sb, 152);
    let mut out = Vec::new();
    if root == 0 {
        return out;
    }
    let none = HashMap::new();
    let _ = nx.walk(root, true, Some((&none, xts)), None, &mut |k, v| {
        if (le64(k, 0) >> 60) as u8 == TYPE_SNAP_METADATA {
            let len = le16(v, 48) as usize;
            let name = String::from_utf8_lossy(slice(v, 50, len).split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
            out.push(Snap { xid: le64(k, 0) & OBJ_ID_MASK, name, created: ns(le64(v, 16)), changed: ns(le64(v, 24)), sblock: le64(v, 8) });
        }
    });
    out.sort_by_key(|s| s.xid);
    out.dedup_by_key(|s| s.xid);
    out
}

/// « nom (date UTC), … » pour les notes.
fn snapshot_list<'a>(snaps: impl Iterator<Item = &'a Snap>) -> String {
    let all: Vec<&Snap> = snaps.collect();
    let list: Vec<String> = all.iter().take(20).map(|s| format!("{}{}", s.name, s.created.map(|t| format!(" ({} UTC)", fmt_time(t))).unwrap_or_default())).collect();
    format!("{}{}", list.join(", "), if all.len() > 20 { ", …" } else { "" })
}

/// Superbloc figé d'un instantané, avec la carte des objets à sa transaction :
/// celle du volume, qui en garde les versions, sinon celle qu'il désigne.
fn snapshot_head(nx: &Nx, vol: &VolHead, s: &Snap) -> Option<VolHead> {
    let sb = nx.object(s.sblock).filter(|b| slice(b, 32, 4) == b"APSB")?;
    let xid = if s.xid != 0 { s.xid } else { le64(&sb, 16) };
    let (root, physical) = (le64(&sb, 136), le32(&sb, 116) & OBJ_PHYSICAL != 0);
    let mut omap = vol.history.at(xid);
    if !physical && !omap.contains_key(&root) {
        if let Some(own) = nx.object(le64(&sb, 128)) {
            let alt = OmapHistory::load(nx, le64(&own, 48)).at(xid);
            if alt.contains_key(&root) {
                omap = alt;
            }
        }
    }
    Some(VolHead { name: s.name.clone(), role: vol.role, uuid: vol.uuid, fs_flags: le64(&sb, 264), incompat: le64(&sb, 56), omap, history: vol.history.clone(), sb })
}

/// Parcourt le volume puis chacun de ses instantanés, rangés sous `$Instantanés`.
fn scan_volume(nx: &Nx, vol: &VolHead, xts: Option<Xts128>, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let mut files: Vec<Content> = Vec::new();
    let live = build_tree(nx, vol, xts.as_ref(), &mut files, progress)?;
    let mut cat = live.cat;
    let mut notes = live.notes;
    if vol.sealed() && le64(&vol.sb, 1032) != 0 {
        notes.push(tr!("Volume système scellé (SSV) : en lecture seule, son contenu est signé par Apple.", "Signed system volume (SSV): read-only, its content is signed by Apple.").into());
    }

    // ---- instantanés
    let snaps = snapshots(nx, &vol.sb, xts.as_ref());
    let (mut browsed, mut same, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
    let (mut unreadable, mut remarks) = (Vec::<String>::new(), Vec::<String>::new());
    let (mut grafted, mut gone) = (0usize, 0usize);
    let mut dir = None;
    let mut taken: HashSet<String> = HashSet::new();
    for (i, s) in snaps.iter().enumerate() {
        progress(i as u64, snaps.len() as u64);
        if grafted >= MAX_SNAPSHOT_NODES {
            skipped.push(s);
            continue;
        }
        let Some(head) = snapshot_head(nx, vol, s) else {
            unreadable.push(trf!("« {} » (superbloc illisible)", "“{}” (unreadable superblock)", s.name));
            continue;
        };
        // Rien n'a changé depuis : l'instantané est le volume lui-même, inutile de le dupliquer.
        let (root, physical) = head.root_tree();
        let identical = (root, physical) == vol.root_tree()
            && le64(&head.sb, 1032) == le64(&vol.sb, 1032)
            && if physical { true } else { !vol.history.changed(head_xid(&head, s), nx.xid) && head.omap.get(&root) == vol.omap.get(&root) };
        if identical {
            same.push(s);
            continue;
        }
        let tree = match catch_unwind(AssertUnwindSafe(|| build_tree(nx, &head, xts.as_ref(), &mut files, &|_, _| {}))) {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                unreadable.push(trf!("« {} » ({e:#})", "“{}” ({e:#})", s.name));
                continue;
            }
            Err(_) => {
                unreadable.push(trf!("« {} » (structure incohérente)", "“{}” (inconsistent structure)", s.name));
                continue;
            }
        };
        let mut sub = tree.cat;
        sub.finish();
        let parent = *dir.get_or_insert_with(|| cat.virtual_dir(SNAPSHOTS_DIR));
        let mut name = if s.name.is_empty() { trf!("instantané {}", "snapshot {}", s.xid) } else { printable_name(&s.name) };
        if !taken.insert(name.clone()) {
            name = format!("{name} (transaction {})", s.xid);
            taken.insert(name.clone());
        }
        let mut folder = Node::dir(parent, name, Status::Allocated);
        folder.created = s.created;
        folder.modified = s.changed;
        folder.fs_ref = ROOT_DIR_INO;
        let top = cat.add(folder);
        let n = sub.nodes.len();
        for mut node in sub.nodes.into_iter().skip(1) {
            node.parent = if node.parent == ROOT || node.parent as usize >= n { top } else { top + node.parent };
            // Inode disparu du volume : effacé depuis l'instantané.
            if node.status == Status::Allocated && !live.inodes.contains(&node.fs_ref) {
                node.status = Status::Deleted;
                node.flags |= F_SNAPSHOT_ONLY;
                gone += 1;
            }
            cat.add(node);
        }
        grafted += n - 1;
        remarks.extend(tree.notes.into_iter().map(|r| trf!("Instantané « {} » : {r}", "Snapshot “{}”: {r}", s.name)));
        browsed.push(s);
    }
    if !snaps.is_empty() {
        let mut text = trf!("{} instantané(s) : {}.", "{} snapshot(s): {}.", snaps.len(), snapshot_list(snaps.iter()));
        if !browsed.is_empty() {
            text.push_str(&trf!(
                " {} parcouru(s), chacun rangé sous « {SNAPSHOTS_DIR} » avec son arborescence complète.", " {} browsed, each one placed under “{SNAPSHOTS_DIR}” with its complete tree.",
                if browsed.len() == snaps.len() { tr!("Tous", "All").to_string() } else { browsed.len().to_string() }
            ));
        }
        notes.push(text);
        if gone > 0 {
            notes.push(trf!(
                "{gone} élément(s) des instantanés n'existent plus dans le volume : marqués « Effacé », ils ont été supprimés depuis. \
                 Leur contenu est intact, les blocs d'un instantané n'étant pas réutilisés.", "{gone} item(s) of the snapshots no longer exist in the volume: marked “Deleted”, they have been deleted since. Their content is intact, a snapshot's blocks not being reused."
            ));
        }
        if !same.is_empty() {
            notes.push(trf!("Identique(s) à l'état actuel du volume, donc non dupliqué(s) : {}.", "Identical to the current state of the volume, hence not duplicated: {}.", snapshot_list(same.into_iter())));
        }
        if !skipped.is_empty() {
            notes.push(trf!(
                "{} instantané(s) non parcouru(s), la limite de {MAX_SNAPSHOT_NODES} éléments ajoutés par les instantanés étant atteinte : {}.", "{} snapshot(s) not browsed, the limit of {MAX_SNAPSHOT_NODES} items added by snapshots being reached: {}.",
                skipped.len(),
                snapshot_list(skipped.into_iter())
            ));
        }
        if !unreadable.is_empty() {
            notes.push(trf!("Instantané(s) illisible(s) : {}.", "Unreadable snapshot(s): {}.", unreadable.join(", ")));
        }
        let extra = remarks.len().saturating_sub(MAX_SNAPSHOT_NOTES);
        notes.extend(remarks.into_iter().take(MAX_SNAPSHOT_NOTES));
        if extra > 0 {
            notes.push(trf!("… et {extra} autre(s) remarque(s) sur les instantanés.", "… and {extra} other remark(s) on the snapshots."));
        }
    }

    if vol.incompat & APFS_INCOMPAT_CASE_INSENSITIVE == 0 {
        notes.push(tr!("Noms sensibles à la casse.", "Case-sensitive names.").into());
    }
    notes.push(if browsed.is_empty() {
        tr!("APFS ne conserve pas les entrées des fichiers effacés : ils se cherchent par carving dans l'espace libre du conteneur.", "APFS does not keep the entries of deleted files: they are searched for by carving in the container's free space.").into()
    } else {
        tr!("Hors des instantanés, APFS ne conserve pas les entrées des fichiers effacés : ils se cherchent par carving dans l'espace libre du conteneur.", "Outside snapshots, APFS does not keep the entries of deleted files: they are searched for by carving in the container's free space.").into()
    });
    if !files.is_empty() && xts.is_none() {
        notes.push(tr!("Fichiers compressés par le système (decmpfs) : décompressés à la lecture.", "Files compressed by the system (decmpfs): decompressed when read.").into());
    }
    cat.finish();
    let external: Option<Arc<dyn ExternalData>> = if files.is_empty() {
        None
    } else {
        Some(Arc::new(ApfsData { src: nx.src.clone(), bs: nx.bs, xts, files, cache: super::Decompressed::new() }))
    };
    Ok(FsScan { catalog: cat, label: vol.name.clone(), cluster_size: nx.bs as u32, free_runs: Vec::new(), notes, external, encryption: None })
}

/// Transaction d'un instantané : celle de son entrée, sinon celle de son superbloc.
fn head_xid(head: &VolHead, s: &Snap) -> u64 {
    if s.xid != 0 {
        s.xid
    } else {
        le64(&head.sb, 16)
    }
}

// --------------------------------------------------------------- déverrouillage

struct ApfsUnlock {
    nx: Arc<Nx>,
    oid: u64,
    keys: Keys,
    encryption: Encryption,
    base_notes: Vec<String>,
}

impl Unlock for ApfsUnlock {
    fn prompt(&self) -> String {
        let mut s = tr!("Mot de passe d'un utilisateur autorisé à démarrer le Mac, ou clé de secours (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).", "Password of a user allowed to start up the Mac, or recovery key (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).").to_string();
        if let Some(h) = &self.keys.hint {
            s.push_str(&trf!(" Indice enregistré : « {h} ».", " Recorded hint: “{h}”."));
        }
        s
    }

    fn unlock(&self, secret: &str, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<Unlocked> {
        let opened = self.keys.open(secret, cancel);
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            trm!(bail!("déverrouillage annulé", "unlocking canceled"));
        }
        let (vek, who) = opened.ok_or_else(|| trm!(anyhow!("ce mot de passe ou cette clé n'ouvre pas le volume", "this password or key does not open the volume")))?;
        let cmap = self.nx.omap_load(self.nx.omap_tree, self.nx.xid);
        let vol = read_volume(&self.nx, &cmap, self.oid).ok_or_else(|| trm!(anyhow!("superbloc du volume illisible", "unreadable volume superblock")))?;
        let xts = Xts128::new(&vek).ok_or_else(|| trm!(anyhow!("clé de volume invalide", "invalid volume key")))?;
        let mut scan = scan_volume(&self.nx, &vol, Some(xts), progress)?;
        let mut enc = self.encryption.clone();
        enc.unlocked = Some(who.clone());
        enc.summary = trf!("Volume APFS chiffré (FileVault), déverrouillé avec : {who}. Les fichiers sont déchiffrés à la lecture, en mémoire ; la preuve n'est pas modifiée.", "Encrypted APFS volume (FileVault), unlocked with: {who}. The files are decrypted when read, in memory; the evidence is not modified.");
        enc.add(tr!("Déverrouillé avec", "Unlocked with"), who);
        scan.encryption = Some(enc);
        let mut notes = self.base_notes.clone();
        notes.append(&mut scan.notes);
        scan.notes = notes;
        Ok(Unlocked { scan, source: None, fs: None })
    }
}

// ------------------------------------------------------------ espace libre

/// Espace libre du conteneur, d'après les bitmaps du gestionnaire d'espace.
/// Les blocs libérés très récemment (files d'attente) comptent encore comme occupés.
fn free_space(nx: &Nx) -> Option<Vec<Run>> {
    let (paddr, size) = *nx.ephemeral.get(&le64(&nx.sb, 0x98))?;
    let blocks = (size as u64).div_ceil(nx.bs).clamp(1, 64);
    let sm = nx.read(paddr, blocks)?;
    if !checksum_ok(&sm) && !checksum_ok(&sm[..nx.bs as usize]) {
        return None;
    }
    let (block_count, cib_count, cab_count, addr_off) = (le64(&sm, 48), le32(&sm, 64), le32(&sm, 68), le32(&sm, 80) as usize);
    let per_chunk = le32(&sm, 36) as u64;
    if per_chunk == 0 {
        return None;
    }
    let mut cibs: Vec<u64> = Vec::new();
    if cab_count == 0 {
        cibs = (0..cib_count as usize).map(|i| le64(&sm, addr_off + i * 8)).collect();
    } else {
        for i in 0..cab_count as usize {
            let cab = nx.object(le64(&sm, addr_off + i * 8))?;
            cibs.extend((0..le32(&cab, 36) as usize).map(|j| le64(&cab, 40 + j * 8)));
        }
    }
    let mut runs: Vec<Run> = Vec::new();
    let push = |runs: &mut Vec<Run>, r: Run| match runs.last_mut() {
        Some(l) if l.offset + l.len == r.offset => l.len += r.len,
        _ => runs.push(r),
    };
    for cib in cibs {
        let c = nx.object(cib)?;
        for i in 0..(le32(&c, 36) as usize).min(4096) {
            let e = 40 + i * 32;
            let (addr, count, free, bitmap) = (le64(&c, e + 8), le32(&c, e + 16) as u64, le32(&c, e + 20) as u64, le64(&c, e + 24));
            let count = count.min(block_count.saturating_sub(addr));
            if free == 0 || count == 0 {
                continue;
            }
            if bitmap == 0 {
                push(&mut runs, Run { offset: addr * nx.bs, len: count * nx.bs, sparse: false });
                continue;
            }
            let Some(bits) = nx.read(bitmap, 1) else { continue };
            for r in bitmap_free_runs(&bits, count.min(bits.len() as u64 * 8), nx.bs, addr * nx.bs) {
                push(&mut runs, r);
            }
        }
    }
    Some(runs)
}

// ---------------------------------------------------------------- interface

/// Un volume du conteneur, analysé ou laissé verrouillé.
pub struct Member {
    pub scan: FsScan,
    /// Rôle déclaré (« données », « système »…), ou vide.
    pub role: String,
    /// Présent si le volume est chiffré et qu'aucun secret fourni ne l'a ouvert.
    pub unlock: Option<Arc<dyn Unlock>>,
}

pub struct ContainerScan {
    pub members: Vec<Member>,
    /// Espace libre commun à tous les volumes.
    pub free_runs: Vec<Run>,
    pub block_size: u32,
    pub notes: Vec<String>,
}

/// Lit le conteneur et chacun de ses volumes. Les volumes chiffrés sont ouverts
/// avec le premier des `secrets` qui convient ; sinon ils restent verrouillés,
/// avec de quoi les ouvrir plus tard.
pub fn scan_container(src: &Source, secrets: &[String], progress: &dyn Fn(&str, u64, u64)) -> Result<ContainerScan> {
    let nx = Arc::new(Nx::open(src.clone())?);
    let cmap = nx.omap_load(nx.omap_tree, nx.xid);
    // Tableau de 100 entrées, quel que soit le maximum déclaré ; les vides valent 0.
    let fs_oids: Vec<u64> = (0..100).map(|i| le64(&nx.sb, 0xB8 + i * 8)).filter(|&o| o != 0).collect();
    let keybag = read_keybag(&nx, le64(&nx.sb, 0x510), le64(&nx.sb, 0x518), &nx.uuid, OBJ_TYPE_CONTAINER_KEYBAG);
    let mut notes = nx.skipped.clone();
    notes.push(trf!(
        "Conteneur APFS {} : {} volume(s), blocs de {} octets, point de contrôle {}.", "APFS container {}: {} volume(s), blocks of {} bytes, checkpoint {}.",
        uuid_string(&nx.uuid),
        fs_oids.len(),
        nx.bs,
        nx.xid
    ));
    let count = fs_oids.len();
    let mut members = Vec::new();
    for (i, &oid) in fs_oids.iter().enumerate() {
        let step = format!("Volume APFS {}/{count}", i + 1);
        let report = |d: u64, t: u64| progress(&step, d, t);
        let Some(vol) = read_volume(&nx, &cmap, oid) else {
            let mut cat = Catalog::new();
            cat.finish();
            members.push(Member {
                scan: FsScan { catalog: cat, label: String::new(), cluster_size: nx.bs as u32, free_runs: Vec::new(), notes: vec![trf!("Superbloc du volume (objet {oid}) illisible.", "Volume superblock (object {oid}) unreadable.")], external: None, encryption: None },
                role: String::new(),
                unlock: None,
            });
            continue;
        };
        progress(&trf!("{step} « {} »", "{step} “{}”", vol.name), 0, 0);
        let mut base_notes = Vec::new();
        let group = slice(&vol.sb, 1008, 16);
        if group.iter().any(|&b| b != 0) {
            base_notes.push(trf!(
                "Membre du groupe de volumes {} : macOS présente le volume système et le volume de données comme un seul disque.", "Member of volume group {}: macOS presents the system volume and the data volume as a single disk.",
                uuid_string(group)
            ));
        }
        let role = role_label(vol.role).to_string();
        let mut member = Member {
            scan: FsScan { catalog: Catalog::new(), label: vol.name.clone(), cluster_size: nx.bs as u32, free_runs: Vec::new(), notes: Vec::new(), external: None, encryption: None },
            role,
            unlock: None,
        };
        // Marqué chiffré mais lisible en clair : parcouru sans clé, comme un volume non chiffré.
        let in_clear = vol.encrypted() && tree_in_clear(&nx, &vol);
        if !vol.encrypted() || in_clear {
            match catch_unwind(AssertUnwindSafe(|| scan_volume(&nx, &vol, None, &report))) {
                Ok(Ok(mut scan)) => {
                    let mut n = base_notes.clone();
                    if in_clear {
                        n.push(
                            tr!("Volume marqué chiffré dans ses métadonnées (FileVault, ou chiffrement matériel des Mac à puce T2 ou Apple Silicon), \
                             mais son arborescence se lit en clair, sommes de contrôle justes : l'image a été déchiffrée à l'acquisition. \
                             Ses fichiers sont lus tels quels, sans clé.", "Volume marked encrypted in its metadata (FileVault, or hardware encryption of Macs with a T2 chip or Apple Silicon), but its tree reads in clear, checksums correct: the image was decrypted at acquisition. Its files are read as they are, without a key.")
                                .into(),
                        );
                    }
                    n.append(&mut scan.notes);
                    scan.notes = n;
                    member.scan = scan;
                }
                Ok(Err(e)) => member.scan.notes.push(trf!("Arborescence illisible : {e:#}", "Unreadable tree: {e:#}")),
                Err(_) => member.scan.notes.push(tr!("Analyse interrompue : structure incohérente.", "Analysis interrupted: inconsistent structure.").into()),
            }
            member.scan.catalog.finish();
            members.push(member);
            continue;
        }

        // ---- volume chiffré
        let mut enc = Encryption::new(EncKind::FileVaultApfs, true, "");
        enc.add(tr!("Identifiant du volume", "Volume identifier"), uuid_string(&vol.uuid));
        enc.add(tr!("Chiffrement", "Encryption"), tr!("AES-XTS, clé de volume de 2 × 128 bits", "AES-XTS, volume key of 2 × 128 bits"));
        let onekey = vol.fs_flags & APFS_FS_ONEKEY != 0;
        enc.add(tr!("Clés", "Keys"), if onekey { tr!("une clé pour tout le volume (FileVault, macOS)", "one key for the whole volume (FileVault, macOS)") } else { tr!("une clé par fichier (iOS, iPadOS)", "one key per file (iOS, iPadOS)") });
        let vek = keybag.as_ref().and_then(|kb| kb.iter().find(|e| e.uuid == vol.uuid && e.tag == KB_TAG_VOLUME_KEY)).map(|e| e.data.clone());
        let records = keybag.as_ref().and_then(|kb| kb.iter().find(|e| e.uuid == vol.uuid && e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS)).map(|e| (le64(&e.data, 0), le64(&e.data, 8)));
        let vkb = records.and_then(|(start, n)| read_keybag(&nx, start, n, &vol.uuid, OBJ_TYPE_VOLUME_KEYBAG)).unwrap_or_default();
        let keks: Vec<([u8; 16], Vec<u8>)> = vkb.iter().filter(|e| e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS).map(|e| (e.uuid, e.data.clone())).collect();
        let hint = vkb.iter().find(|e| e.tag == KB_TAG_VOLUME_PASSPHRASE_HINT).map(|e| String::from_utf8_lossy(&e.data).trim_end_matches('\0').to_string()).filter(|h| !h.is_empty());
        let users: Vec<String> = keks.iter().map(|(u, _)| user_label(u, &vol.uuid)).collect();
        enc.add(tr!("Peut être ouvert par", "Can be opened by"), users.join(", "));
        if let Some(h) = &hint {
            enc.add(tr!("Indice du mot de passe", "Password hint"), h.clone());
        }
        let openable = vek.is_some() && !keks.is_empty() && onekey;
        enc.summary = if openable {
            tr!("Volume APFS chiffré par FileVault : son arborescence et ses fichiers sont illisibles sans le mot de passe d'un utilisateur autorisé \
             ou la clé de secours. Fournissez-en un pour l'ouvrir ; la preuve n'est pas modifiée.", "APFS volume encrypted by FileVault: its tree and files are unreadable without the password of an authorized user or the recovery key. Provide one to open it; the evidence is not modified.")
                .into()
        } else if !onekey {
            tr!("Volume APFS chiffré avec une clé par fichier (iOS, iPadOS) : ces clés dépendent du matériel de l'appareil, il ne peut pas être ouvert ici.", "APFS volume encrypted with one key per file (iOS, iPadOS): these keys depend on the device's hardware, it cannot be opened here.").into()
        } else {
            tr!("Volume APFS chiffré, sans enregistrement de déverrouillage par mot de passe dans son trousseau : sa clé est probablement liée au \
             matériel du Mac (puce T2 ou Apple Silicon) et il ne peut pas être ouvert hors de la machine. Sur le Mac déverrouillé, ouvrez-le en mode logique.", "Encrypted APFS volume, without a password unlock record in its keybag: its key is probably bound to the Mac's hardware (T2 chip or Apple Silicon) and it cannot be opened outside the machine. On the unlocked Mac, open it in logical mode.")
                .into()
        };
        let keys = Keys { volume: vol.uuid, vek: vek.unwrap_or_default(), keks, hint };
        let unlock = ApfsUnlock { nx: nx.clone(), oid, keys, encryption: enc.clone(), base_notes: base_notes.clone() };
        let mut opened = None;
        if openable {
            for s in secrets {
                match catch_unwind(AssertUnwindSafe(|| unlock.unlock(s, &AtomicBool::new(false), &report))) {
                    Ok(Ok(scan)) => {
                        opened = Some(scan);
                        break;
                    }
                    Ok(Err(_)) => {}
                    Err(_) => member.scan.notes.push(tr!("Analyse interrompue : structure incohérente.", "Analysis interrupted: inconsistent structure.").into()),
                }
            }
        }
        match opened {
            Some(unlocked) => member.scan = unlocked.scan,
            None => {
                member.scan.notes = base_notes;
                // L'arbre des instantanés se lit parfois sans la clé ; leur contenu, non.
                let snaps = snapshots(&nx, &vol.sb, None);
                if !snaps.is_empty() {
                    member.scan.notes.push(trf!("{} instantané(s), parcourus une fois le volume déverrouillé : {}.", "{} snapshot(s), browsed once the volume is unlocked: {}.", snaps.len(), snapshot_list(snaps.iter())));
                }
                member.scan.notes.push(if openable {
                    tr!("Volume verrouillé : fournissez le mot de passe d'un utilisateur ou la clé de secours pour lire ses fichiers.", "Locked volume: provide the password of a user or the recovery key to read its files.").into()
                } else {
                    tr!("Volume verrouillé : il ne peut pas être ouvert ici.", "Locked volume: it cannot be opened here.").into()
                });
                member.scan.encryption = Some(enc);
                if openable {
                    member.unlock = Some(Arc::new(unlock));
                }
            }
        }
        member.scan.catalog.finish();
        members.push(member);
    }
    progress(tr!("Espace libre du conteneur", "Free space of the container"), 0, 0);
    let free_runs = match catch_unwind(AssertUnwindSafe(|| free_space(&nx))) {
        Ok(Some(r)) => r,
        _ => {
            notes.push(tr!("Gestionnaire d'espace illisible : l'espace libre du conteneur n'a pas pu être déterminé.", "Unreadable space manager: the container's free space could not be determined.").into());
            Vec::new()
        }
    };
    if keybag.is_some() {
        notes.push(tr!("Trousseau FileVault présent dans le conteneur.", "FileVault keybag present in the container.").into());
    }
    if le64(&nx.sb, 0x40) & 0x100 != 0 {
        notes.push(tr!("Conteneur Fusion (SSD + disque dur) : seule la partie lue ici est analysée.", "Fusion container (SSD + hard disk): only the part read here is analyzed.").into());
    }
    Ok(ContainerScan { members, free_runs, block_size: nx.bs as u32, notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variantes_de_cle_de_secours() {
        let v = variants("abcd-efgh-ijkl-mnop-qrst-uvwx");
        assert!(v.contains(&"ABCD-EFGH-IJKL-MNOP-QRST-UVWX".to_string()));
        assert_eq!(variants("motdepasse"), vec!["motdepasse".to_string()]);
        assert_eq!(variants(" mot "), vec![" mot ".to_string(), "mot".to_string()]);
    }

    #[test]
    fn fletcher() {
        let mut b = vec![0u8; 4096];
        b[32..36].copy_from_slice(b"NXSB");
        assert!(!checksum_ok(&b));
    }

    #[test]
    fn versions_de_la_carte_des_objets() {
        // Objet 10 : bloc 100 à la transaction 5, 200 à la 8, supprimé à la 12.
        let h = OmapHistory { versions: HashMap::from([(10, vec![(5, 0, 100), (8, 0, 200), (12, OMAP_VAL_DELETED, 0)]), (11, vec![(9, 0, 300)])]) };
        assert_eq!(h.at(4).get(&10), None);
        assert_eq!(h.at(5).get(&10), Some(&(0, 100)));
        assert_eq!(h.at(11).get(&10), Some(&(0, 200)));
        assert_eq!(h.at(11).get(&11), Some(&(0, 300)));
        assert_eq!(h.at(12).get(&10), None);
        assert!(h.changed(8, 12) && !h.changed(12, 20) && !h.changed(5, 7));
    }
}

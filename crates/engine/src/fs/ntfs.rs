//! NTFS : lecture directe de la MFT.
//!
//! Tous les enregistrements sont balayés, y compris ceux marqués « libres » :
//! c'est ce qui fait apparaître les fichiers effacés. Un fichier effacé dont
//! le dossier parent a été réutilisé est rangé sous `$Orphelins`.
//!
//! Ce qui est lu, au-delà de l'arborescence :
//!  - les quatre dates de `$STANDARD_INFORMATION` et celles de `$FILE_NAME`,
//!    à 100 ns près : leur comparaison révèle les dates falsifiées ;
//!  - tous les noms d'un fichier (liens physiques), marqués `F_HARDLINK` ;
//!  - la taille initialisée : au-delà, le contenu se lit comme des zéros, ainsi
//!    que le fait Windows, et non comme les restes du disque ;
//!  - les fichiers compressés par NTFS (LZNT1), décompressés à la lecture ;
//!  - les fichiers compressés par Windows (WOF, CompactOS : XPRESS, LZX),
//!    décompressés à la lecture depuis leur flux `WofCompressedData` ;
//!  - les points d'analyse (liens symboliques, jonctions, WOF) ;
//!  - l'espace libre des index de dossiers (`$I30`), où subsistent des noms
//!    de fichiers effacés ;
//!  - les valeurs de correction de chaque enregistrement : un enregistrement
//!    dont l'écriture a été interrompue est marqué `F_TORN` ;
//!  - le propriétaire (SID) de chaque fichier, d'après `$Secure:$SDS` et le
//!    numéro de sécurité de `$STANDARD_INFORMATION`, ou d'après le descripteur
//!    de sécurité propre au fichier (`$SECURITY_DESCRIPTOR`, NTFS ancien) ;
//!  - l'espace libre au bout de chaque enregistrement MFT (« slack de la
//!    MFT »), où subsistent des restes d'attributs, exposé à part.
//!
//! Un fichier très fragmenté décrit son contenu dans plusieurs enregistrements
//! (enregistrement de base et enregistrements d'extension, recensés par sa
//! liste d'attributs `$ATTRIBUTE_LIST`). Un enregistrement d'extension n'est
//! rattaché à son enregistrement de base que s'il lui appartient vraiment :
//! même numéro de séquence, même état (alloué ou effacé), et cité par la liste
//! d'attributs quand elle est lisible. Les fragments sont placés chacun à son
//! numéro de cluster virtuel (VCN) : un fragment manquant devient une partie
//! perdue, lue comme des zéros comptés comme manquants ; un fragment en double
//! est écarté. Le fichier est alors marqué `F_TORN`.
//!
//! Si le secteur d'amorçage ou l'enregistrement de `$MFT` est abîmé, leurs
//! copies (secteur de secours en fin de volume, `$MFTMirr`) prennent le relais.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};

use crate::catalog::*;
use crate::fs::wof::{self, WofAlgo};
use crate::source::{read_vec, ImageSource, Source};

/// Dernière unité de compression décodée : (fichier, unité, octets).
/// Dernier bloc décompressé : (fichier, bloc, contenu, vrai si sa lecture a
/// rendu des octets de remplacement, voir `source::note_filled`).
type LastUnit = Option<(usize, u64, Arc<Vec<u8>>, bool)>;

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
const ATTR_VOLUME_NAME: u32 = 0x60;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_REPARSE_POINT: u32 = 0xC0;

const REPARSE_MOUNT_POINT: u32 = 0xA000_0003;
const REPARSE_SYMLINK: u32 = 0xA000_000C;
const REPARSE_WOF: u32 = 0x8000_0017;

/// Taille au-delà de laquelle une liste d'attributs non résidente n'est pas lue :
/// la plus grande qu'écrit Windows reste bien en deçà.
const ATTR_LIST_MAX: u64 = 4 << 20;

/// Nom du fichier virtuel qui réunit le slack de la MFT.
pub const MFT_SLACK_NAME: &str = "$Slack MFT";
/// Au plus tant d'enregistrements dont le slack est réuni.
const MFT_SLACK_MAX: usize = 4 << 20;
/// Au plus tant d'octets de `$Secure:$SDS` lus.
const SDS_MAX: u64 = 256 << 20;

/// Extents du volume qui portent `len` octets d'un flux à partir de `at`.
fn map_range(runs: &[Run], at: u64, len: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let (mut pos, end) = (0u64, at + len);
    for r in runs {
        let (a, b) = (pos, pos + r.len);
        pos = b;
        if b <= at || a >= end {
            continue;
        }
        if r.sparse {
            continue;
        }
        let from = at.max(a);
        let to = end.min(b);
        out.push(Run { offset: r.offset + (from - a), len: to - from, sparse: false });
    }
    out
}

/// Au plus tant d'octets d'index `$I30` lus pour y chercher des entrées effacées.
const INDEX_SLACK_BUDGET: u64 = 512 << 20;
/// Au plus tant de clusters vérifiés par fichier effacé pour savoir s'ils ont été réattribués.
const OVERWRITE_CHECK_CLUSTERS: u64 = 1 << 20;

struct Geometry {
    cluster: u64,
    rec_size: usize,
    mft_offset: u64,
    mirror_offset: u64,
}

/// Fragment d'un attribut non résident : ses extents couvrent les numéros de
/// cluster virtuels (VCN) `first..=last` de l'attribut.
#[derive(Clone, Debug)]
struct Part {
    first: u64,
    last: u64,
    runs: Vec<Run>,
}

/// Ce que l'assemblage des fragments d'un attribut a dû corriger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Assembly {
    /// Octets dont l'emplacement manque : fragment absent, ou plus court que
    /// les VCN qu'il déclare couvrir.
    lost: u64,
    /// Fragments écartés : en double, chevauchant ce qui était déjà placé, ou
    /// dont les VCN sont incohérents.
    dropped: u32,
    /// Fragments dont les extents ne couvrent pas exactement leurs VCN.
    mismatched: u32,
}

impl Assembly {
    fn clean(&self) -> bool {
        *self == Assembly::default()
    }
}

/// Assemble les fragments d'un attribut à leur place : chacun commence au VCN
/// où finit le précédent. Un trou devient une partie perdue (`Run::lost`) ;
/// un fragment qui chevauche ce qui est déjà placé est écarté, le premier
/// placé est gardé (à VCN égal, celui de l'enregistrement de base, lu en
/// premier). `min_len` : longueur que les extents doivent au moins couvrir
/// (la taille du flux) ; ce qui manque au bout est perdu aussi.
fn assemble(parts: &mut [Part], cluster: u64, min_len: u64) -> (Vec<Run>, Assembly) {
    parts.sort_by_key(|p| p.first);
    let mut out = Vec::new();
    let mut a = Assembly::default();
    let mut next = 0u64; // premier VCN pas encore placé
    fn lose(out: &mut Vec<Run>, len: u64, a: &mut Assembly) {
        if len > 0 {
            out.push(Run::lost(len));
            a.lost = a.lost.saturating_add(len);
        }
    }
    for p in parts.iter() {
        // Attribut vide : VCN 0 à -1, sans extent.
        if p.first == 0 && p.last == u64::MAX && p.runs.is_empty() {
            continue;
        }
        if p.last < p.first || p.first < next || p.last >= VCN_MAX {
            a.dropped += 1;
            continue;
        }
        lose(&mut out, (p.first - next).saturating_mul(cluster), &mut a);
        let want = (p.last - p.first).saturating_add(1).saturating_mul(cluster);
        let have = runs_len(&p.runs);
        if have != want {
            a.mismatched += 1;
        }
        let mut left = want;
        for r in &p.runs {
            if left == 0 {
                break;
            }
            let len = r.len.min(left);
            out.push(Run { len, ..*r });
            left -= len;
        }
        lose(&mut out, left, &mut a);
        next = p.last.saturating_add(1);
    }
    let covered = runs_len(&out);
    let needed = min_len.div_ceil(cluster.max(1)).min(VCN_MAX).saturating_mul(cluster);
    if covered < needed {
        lose(&mut out, needed - covered, &mut a);
    }
    (out, a)
}

/// Borne des numéros de cluster virtuels : au-delà, un fragment est tenu pour
/// incohérent (Windows ne dépasse pas 2^32 clusters par volume).
const VCN_MAX: u64 = 1 << 40;

/// Liste d'attributs (`$ATTRIBUTE_LIST`) : où trouver chaque fragment.
enum AttrList {
    Resident(Vec<u8>),
    /// Liste non résidente : ses extents (jamais fragmentés eux-mêmes) et sa taille.
    NonResident(Vec<Run>, u64),
}

/// Enregistrements (numéro, séquence) cités par une liste d'attributs.
fn listed_records(b: &[u8]) -> HashSet<(u64, u16)> {
    let mut out = HashSet::new();
    let mut p = 0usize;
    while p + 0x1A <= b.len() {
        let len = le16(b, p + 4) as usize;
        let atype = le32(b, p);
        if len < 0x1A || p + len > b.len() || atype == 0 || atype == 0xFFFF_FFFF {
            break;
        }
        let r = le64(b, p + 0x10);
        out.insert((r & 0xFFFF_FFFF_FFFF, (r >> 48) as u16));
        p += len;
    }
    out
}

/// Un enregistrement d'extension (numéro `recno`) qui désigne comme base
/// l'enregistrement `base` avec la séquence `seq` lui appartient-il ?
///
/// Alloué, il appartient à une base allouée de même séquence. Effacé, à une
/// base effacée : NTFS augmente la séquence d'un enregistrement quand il le
/// libère, celle de la base (et de l'extension) peut donc avoir un de plus
/// que la référence. Si la liste d'attributs de la base est lisible, elle
/// doit citer l'extension. Ce qui reste exclu : une extension libérée d'un
/// fichier toujours présent (le fichier a rétréci), une extension d'une vie
/// antérieure de l'enregistrement de base (réutilisé depuis), une extension
/// réutilisée par un autre fichier.
fn belongs(base: &Rec, seq: u16, recno: u64, ext: &Rec, listed: Option<&HashSet<(u64, u16)>>) -> bool {
    let near = |a: u16, b: u16| a == b || a == b.wrapping_sub(1);
    if base.in_use {
        ext.in_use && seq == base.seq && listed.is_none_or(|l| l.contains(&(recno, ext.seq)))
    } else {
        !ext.in_use && near(seq, base.seq) && listed.is_none_or(|l| l.contains(&(recno, ext.seq)) || l.contains(&(recno, ext.seq.wrapping_sub(1))))
    }
}

#[derive(Default)]
struct Stream {
    name: String,
    resident: Option<Vec<u8>>,
    /// Un flux fragmenté s'étale sur plusieurs enregistrements.
    parts: Vec<Part>,
    size: u64,
    /// Taille initialisée : au-delà, le contenu n'a jamais été écrit.
    init: Option<u64>,
    /// Unité de compression, en puissance de 2 de clusters ; 0 : non compressé.
    unit: u32,
    flags: u16,
}

/// Un nom de fichier (`$FILE_NAME`) : espace de noms, parent, nom, dates.
#[derive(Clone)]
struct FileName {
    namespace: u8,
    parent: u64,
    name: String,
    times: [Option<Stamp>; 4],
}

#[derive(Default)]
struct Rec {
    in_use: bool,
    is_dir: bool,
    seq: u16,
    /// Enregistrement de base (numéro, séquence) ; `None` si celui-ci en est un.
    base: Option<(u64, u16)>,
    has_attr_list: bool,
    attr_list: Option<AttrList>,
    names: Vec<FileName>,
    /// $STANDARD_INFORMATION : création, modification, modification MFT, accès.
    si_times: Option<[Option<Stamp>; 4]>,
    /// Attributs DOS : lecture seule, caché, système…
    dos_attrs: u32,
    streams: Vec<Stream>,
    label: Option<String>,
    /// Point d'analyse : étiquette, et cible pour un lien ou une jonction.
    reparse: Option<(u32, Option<String>)>,
    /// Point d'analyse WOF : (fournisseur, algorithme).
    wof: Option<(u32, u32)>,
    /// Index de dossier `$I30` : extents et taille d'un bloc d'index.
    index_runs: Vec<Part>,
    index_block: u32,
    /// Valeurs de correction incohérentes : écriture interrompue.
    torn: bool,
    /// Numéro de sécurité (`$STANDARD_INFORMATION` 3.0 et plus), renvoyant à `$Secure`.
    security_id: u32,
    /// Propriétaire d'après le descripteur de sécurité propre au fichier.
    sd_owner: Option<String>,
}

/// Décode une liste d'extents NTFS (« data runs ») en extents absolus.
fn decode_runs(b: &[u8], cluster: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut lcn: i64 = 0;
    while i < b.len() && b[i] != 0 {
        let (len_sz, off_sz) = ((b[i] & 0x0F) as usize, (b[i] >> 4) as usize);
        i += 1;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || i + len_sz + off_sz > b.len() {
            break;
        }
        let mut count = 0u64;
        for k in 0..len_sz {
            count |= (b[i + k] as u64) << (8 * k);
        }
        i += len_sz;
        let sparse = off_sz == 0;
        if !sparse {
            let mut delta = 0i64;
            for k in 0..off_sz {
                delta |= (b[i + k] as i64) << (8 * k);
            }
            // extension de signe
            let shift = 64 - 8 * off_sz as u32;
            delta = (delta << shift) >> shift;
            lcn = lcn.wrapping_add(delta);
            i += off_sz;
        }
        if count == 0 || count > 1 << 40 || (!sparse && lcn < 0) {
            break;
        }
        out.push(Run { offset: if sparse { 0 } else { (lcn as u64).saturating_mul(cluster) }, len: count.saturating_mul(cluster), sparse });
    }
    out
}

/// Applique la séquence de correction (« fixup ») d'un enregistrement FILE ou
/// d'un bloc INDX. Rend `false` si un secteur ne se termine pas par le numéro
/// attendu : l'écriture a été interrompue (le contenu est quand même rétabli).
fn apply_fixups(raw: &mut [u8]) -> bool {
    let (usa_off, usa_cnt) = (le16(raw, 4) as usize, le16(raw, 6) as usize);
    let Some(usn) = raw.get(usa_off..usa_off + 2).map(|u| [u[0], u[1]]) else { return false };
    let mut ok = true;
    for i in 1..usa_cnt {
        let (pos, src) = (i * 512 - 2, usa_off + i * 2);
        if pos + 2 > raw.len() || src + 2 > raw.len() {
            break;
        }
        if raw[pos..pos + 2] != usn {
            ok = false;
        }
        raw[pos] = raw[src];
        raw[pos + 1] = raw[src + 1];
    }
    ok
}

/// Les quatre dates d'un attribut, à partir de `at` (FILETIME, 100 ns).
fn four_times(b: &[u8], at: usize) -> [Option<Stamp>; 4] {
    [0, 8, 16, 24].map(|o| Stamp::from_filetime(le64(b, at + o)))
}

/// Cible d'un lien symbolique ou d'une jonction : le nom affiché s'il existe,
/// sinon le nom de substitution.
fn reparse_target(tag: u32, b: &[u8]) -> Option<String> {
    let base = match tag {
        REPARSE_MOUNT_POINT => 16,
        REPARSE_SYMLINK => 20,
        _ => return None,
    };
    let (sub_off, sub_len, print_off, print_len) = (le16(b, 8) as usize, le16(b, 10) as usize, le16(b, 12) as usize, le16(b, 14) as usize);
    let print = utf16le(slice(b, base + print_off, print_len));
    let sub = utf16le(slice(b, base + sub_off, sub_len));
    let t = if print.is_empty() { sub } else { print };
    (!t.is_empty()).then_some(t)
}

/// SID en texte : « S-1-5-21-…-1001 », suivi du nom des SID bien connus.
pub fn sid_string(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 {
        return None;
    }
    let n = b[1] as usize;
    if n > 15 || b.len() < 8 + 4 * n {
        return None;
    }
    let auth = b[2..8].iter().fold(0u64, |a, &c| a << 8 | c as u64);
    let mut s = format!("S-1-{auth}");
    for i in 0..n {
        s.push_str(&format!("-{}", le32(b, 8 + 4 * i)));
    }
    let name = match s.as_str() {
        "S-1-1-0" => Some(tr!("Tout le monde", "Everyone")),
        "S-1-5-18" => Some(tr!("Système local", "Local System")),
        "S-1-5-19" => Some(tr!("Service local", "LOCAL SERVICE")),
        "S-1-5-20" => Some(tr!("Service réseau", "Network Service")),
        "S-1-5-32-544" => Some(tr!("Administrateurs", "Administrators")),
        "S-1-5-32-545" => Some(tr!("Utilisateurs", "Users")),
        "S-1-3-0" => Some(tr!("Créateur propriétaire", "Creator Owner")),
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => Some("TrustedInstaller"),
        _ if s.starts_with("S-1-5-21-") && s.ends_with("-500") => Some(tr!("compte Administrateur du domaine ou du poste", "domain or computer Administrator account")),
        _ => None,
    };
    if let Some(name) = name {
        s.push_str(&format!(" ({name})"));
    }
    Some(s)
}

/// Propriétaire d'un descripteur de sécurité autonome (« self-relative »).
fn sd_owner(sd: &[u8]) -> Option<String> {
    if sd.len() < 20 || sd[0] != 1 {
        return None;
    }
    let off = le32(sd, 4) as usize;
    if off == 0 || off >= sd.len() {
        return None;
    }
    sid_string(&sd[off..])
}

/// Propriétaires des descripteurs de `$Secure:$SDS`, par numéro de sécurité.
/// Le flux est fait de blocs de 256 Kio, chacun suivi de sa copie : seules les
/// entrées dont la position annoncée est la leur sont lues.
fn sds_owners(sds: &[u8]) -> HashMap<u32, Arc<str>> {
    const BLOCK: usize = 256 << 10;
    let mut out = HashMap::new();
    let mut base = 0usize;
    while base < sds.len() {
        let end = (base + BLOCK).min(sds.len());
        let mut o = base;
        while o + 20 <= end {
            let (id, at, len) = (le32(sds, o + 4), le64(sds, o + 8), le32(sds, o + 16) as usize);
            if at != o as u64 || !(40..=BLOCK).contains(&len) || o + len > sds.len() {
                break;
            }
            if let Some(owner) = sd_owner(&sds[o + 20..o + len]) {
                out.entry(id).or_insert_with(|| Arc::from(owner));
            }
            o = (o + len).next_multiple_of(16);
        }
        base += 2 * BLOCK;
    }
    out
}

/// Décode un enregistrement après application des corrections.
fn parse_record(raw: &mut [u8], cluster: u64) -> Option<Rec> {
    if raw.len() < 48 || &raw[0..4] != b"FILE" {
        return None;
    }
    let fixups_ok = apply_fixups(raw);
    let raw: &[u8] = raw;
    let flags = le16(raw, 0x16);
    let mut rec = Rec {
        in_use: flags & 1 != 0,
        is_dir: flags & 2 != 0,
        seq: le16(raw, 0x10),
        // La référence complète (séquence comprise) est nulle pour un enregistrement de base.
        base: (le64(raw, 0x20) != 0).then(|| (le64(raw, 0x20) & 0xFFFF_FFFF_FFFF, (le64(raw, 0x20) >> 48) as u16)),
        torn: !fixups_ok,
        ..Default::default()
    };
    let mut off = le16(raw, 0x14) as usize;
    while off + 16 <= raw.len() {
        let atype = le32(raw, off);
        let alen = le32(raw, off + 4) as usize;
        if atype == 0xFFFF_FFFF || alen < 16 || off + alen > raw.len() {
            break;
        }
        let a = &raw[off..off + alen];
        let non_resident = a[8] != 0;
        let name = utf16le(slice(a, le16(a, 10) as usize, a[9] as usize * 2));
        let content = if non_resident { &[][..] } else { slice(a, le16(a, 20) as usize, le32(a, 16) as usize) };
        match atype {
            ATTR_STANDARD_INFO if content.len() >= 36 => {
                rec.si_times = Some(four_times(content, 0));
                rec.dos_attrs = le32(content, 32);
                if content.len() >= 72 {
                    rec.security_id = le32(content, 0x34);
                }
            }
            ATTR_SECURITY_DESCRIPTOR if !non_resident => rec.sd_owner = sd_owner(content),
            ATTR_ATTRIBUTE_LIST => {
                rec.has_attr_list = true;
                rec.attr_list = Some(if non_resident {
                    AttrList::NonResident(decode_runs(a.get(le16(a, 32) as usize..).unwrap_or(&[]), cluster), le64(a, 48))
                } else {
                    AttrList::Resident(content.to_vec())
                });
            }
            ATTR_FILE_NAME if content.len() >= 66 => {
                let n = content[64] as usize;
                let fname = utf16le(slice(content, 66, n * 2));
                if !fname.is_empty() {
                    rec.names.push(FileName { namespace: content[65], parent: le64(content, 0), name: fname, times: four_times(content, 8) });
                }
                if rec.si_times.is_none() {
                    // Sans $STANDARD_INFORMATION, le nom porte une copie des attributs.
                    rec.dos_attrs = le32(content, 56);
                }
            }
            ATTR_VOLUME_NAME => rec.label = Some(utf16le(content)),
            ATTR_DATA => {
                let idx = match rec.streams.iter().position(|s| s.name == name) {
                    Some(i) => i,
                    None => {
                        rec.streams.push(Stream { name, ..Default::default() });
                        rec.streams.len() - 1
                    }
                };
                let s = &mut rec.streams[idx];
                s.flags |= le16(a, 12);
                if non_resident {
                    let start_vcn = le64(a, 16);
                    if start_vcn == 0 {
                        s.size = le64(a, 48);
                        s.init = Some(le64(a, 56));
                        s.unit = le16(a, 34) as u32;
                    }
                    s.parts.push(Part { first: start_vcn, last: le64(a, 24), runs: decode_runs(a.get(le16(a, 32) as usize..).unwrap_or(&[]), cluster) });
                } else {
                    s.size = content.len() as u64;
                    s.resident = Some(content.to_vec());
                }
            }
            ATTR_INDEX_ROOT if name == "$I30" && content.len() >= 16 => rec.index_block = le32(content, 8),
            ATTR_INDEX_ALLOCATION if name == "$I30" && non_resident => {
                rec.index_runs.push(Part { first: le64(a, 16), last: le64(a, 24), runs: decode_runs(a.get(le16(a, 32) as usize..).unwrap_or(&[]), cluster) });
            }
            ATTR_REPARSE_POINT if content.len() >= 8 => {
                let tag = le32(content, 0);
                rec.reparse = Some((tag, reparse_target(tag, content)));
                if tag == REPARSE_WOF {
                    rec.wof = wof::reparse_info(content);
                }
            }
            _ => {}
        }
        off += alen;
    }
    Some(rec)
}

impl Stream {
    /// Extents du flux, fragments assemblés, couvrant au moins sa taille.
    fn runs(&mut self, cluster: u64) -> (Vec<Run>, Assembly) {
        assemble(&mut self.parts, cluster, self.size)
    }
}

// ----------------------------------------------------------------- LZNT1

/// Décompresse un tampon LZNT1 (unité de compression NTFS), au plus `max` octets.
pub fn lznt1(src: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(max.min(1 << 20));
    let mut i = 0;
    while i + 2 <= src.len() && out.len() < max {
        let h = le16(src, i) as usize;
        i += 2;
        if h == 0 {
            break;
        }
        let end = (i + (h & 0x0FFF) + 1).min(src.len());
        if h & 0x8000 == 0 {
            // Bloc stocké tel quel (4 Kio).
            out.extend_from_slice(&src[i..end]);
            i = end;
            continue;
        }
        let chunk_start = out.len();
        while i < end {
            let flags = src[i];
            i += 1;
            for bit in 0..8 {
                if i >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(src[i]);
                    i += 1;
                    continue;
                }
                if i + 2 > end {
                    return None;
                }
                let t = le16(src, i) as usize;
                i += 2;
                let pos = out.len() - chunk_start;
                if pos == 0 {
                    return None;
                }
                let mut offset_bits = 4;
                let mut p = pos - 1;
                while p >= 0x10 {
                    offset_bits += 1;
                    p >>= 1;
                }
                let len = (t & (0xFFFF >> offset_bits)) + 3;
                let disp = (t >> (16 - offset_bits)) + 1;
                if disp > pos {
                    return None;
                }
                let from = out.len() - disp;
                for k in 0..len {
                    let c = out[from + k];
                    out.push(c);
                }
            }
        }
    }
    out.truncate(max);
    Some(out)
}

/// Un flux compressé par NTFS : ses extents (creux compris), sa taille et son unité.
struct Compressed {
    runs: Vec<Run>,
    size: u64,
    unit_bytes: u64,
}

/// Où lire le flux `WofCompressedData` d'un fichier compressé par Windows.
enum WofData {
    Inline(Arc<[u8]>),
    Runs(Arc<[Run]>),
}

/// Un fichier compressé par Windows (WOF) : son flux compressé, sa taille
/// d'origine (celle du flux principal) et l'algorithme.
struct WofFile {
    data: WofData,
    stream_len: u64,
    size: u64,
    algo: WofAlgo,
}

/// Lecture des flux compressés : chaque unité (NTFS) ou bloc (WOF) est
/// décompressé à la demande ; le dernier décompressé est gardé.
struct NtfsExternal {
    src: Source,
    files: Vec<Compressed>,
    last: Mutex<LastUnit>,
    wof: Vec<WofFile>,
    last_wof: Mutex<LastUnit>,
}

impl NtfsExternal {
    fn unit(&self, idx: usize, unit: u64) -> io::Result<(Arc<Vec<u8>>, bool)> {
        if let Ok(g) = self.last.lock() {
            if let Some((i, u, data, tainted)) = g.as_ref() {
                if *i == idx && *u == unit {
                    return Ok((data.clone(), *tainted));
                }
            }
        }
        let (data, filled) = crate::source::take_filled(|| self.decode_unit(idx, unit));
        let data = Arc::new(data?);
        if let Ok(mut g) = self.last.lock() {
            *g = Some((idx, unit, data.clone(), filled > 0));
        }
        Ok((data, filled > 0))
    }

    fn decode_unit(&self, idx: usize, unit: u64) -> io::Result<Vec<u8>> {
        let f = &self.files[idx];
        let start = unit * f.unit_bytes;
        let want = f.unit_bytes as usize;
        // Les extents de l'unité : leur partie non creuse porte les données.
        let mut pieces = Vec::new();
        let mut sparse_seen = false;
        let mut pos = 0u64;
        for r in &f.runs {
            let (a, b) = (pos, pos.saturating_add(r.len));
            pos = b;
            if b <= start || a >= start + f.unit_bytes {
                continue;
            }
            let from = start.max(a);
            let to = (start + f.unit_bytes).min(b);
            if r.is_lost() {
                // Une partie de l'unité n'a pas d'emplacement connu : son
                // contenu compressé est incomplet, l'unité ne peut pas être décodée.
                crate::source::note_filled(want as u64);
                return Ok(vec![0u8; want]);
            }
            if r.sparse {
                sparse_seen = true;
            } else {
                pieces.push(Run { offset: r.offset + (from - a), len: to - from, sparse: false });
            }
        }
        let stored: u64 = pieces.iter().map(|p| p.len).sum();
        let mut raw = vec![0u8; stored.min(f.unit_bytes) as usize];
        read_runs(self.src.as_ref(), &pieces, 0, &mut raw)?;
        let data = if pieces.is_empty() {
            vec![0u8; want]
        } else if !sparse_seen {
            // Unité entière stockée : elle n'a pas été compressée.
            raw
        } else {
            let mut d = lznt1(&raw, want).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, tr!("unité compressée NTFS illisible (LZNT1)", "unreadable NTFS compressed unit (LZNT1)")))?;
            d.resize(want, 0);
            d
        };
        Ok(data)
    }
}

impl NtfsExternal {
    /// Lit `buf.len()` octets du flux `WofCompressedData` à `offset`.
    fn wof_stream(&self, f: &WofFile, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64).filter(|&e| e <= f.stream_len);
        let Some(end) = end else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, tr!("flux WofCompressedData plus court que sa table", "WofCompressedData stream shorter than its table")));
        };
        match &f.data {
            WofData::Inline(b) => {
                let part = b.get(offset as usize..end as usize).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, tr!("flux WofCompressedData tronqué", "truncated WofCompressedData stream")))?;
                buf.copy_from_slice(part);
            }
            WofData::Runs(r) => {
                read_runs(self.src.as_ref(), r, offset, buf)?;
            }
        }
        Ok(())
    }

    /// Bloc `chunk` d'un fichier WOF, décompressé.
    fn wof_chunk(&self, idx: usize, chunk: u64) -> io::Result<(Arc<Vec<u8>>, bool)> {
        if let Ok(g) = self.last_wof.lock() {
            if let Some((i, c, data, tainted)) = g.as_ref() {
                if *i == idx && *c == chunk {
                    return Ok((data.clone(), *tainted));
                }
            }
        }
        let (data, filled) = crate::source::take_filled(|| self.decode_wof_chunk(idx, chunk));
        let data = Arc::new(data?);
        if let Ok(mut g) = self.last_wof.lock() {
            *g = Some((idx, chunk, data.clone(), filled > 0));
        }
        Ok((data, filled > 0))
    }

    fn decode_wof_chunk(&self, idx: usize, chunk: u64) -> io::Result<Vec<u8>> {
        let f = &self.wof[idx];
        let mut entry = |k: u64, width: usize| -> Option<u64> {
            let mut b = [0u8; 8];
            self.wof_stream(f, k.checked_mul(width as u64)?, &mut b[..width]).ok()?;
            Some(u64::from_le_bytes(b))
        };
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, trf!("fichier compressé par Windows (WOF, {}) : {what}", "file compressed by Windows (WOF, {}): {what}", f.algo.label()));
        let (start, end, usize_) = wof::chunk_bounds(f.size, f.stream_len, f.algo, chunk, &mut entry).ok_or_else(|| bad(tr!("table des blocs incohérente", "inconsistent chunk table")))?;
        let stored = (end - start) as usize;
        if stored > usize_ {
            return Err(bad(tr!("bloc plus grand que son contenu", "chunk larger than its content")));
        }
        let mut raw = vec![0u8; stored];
        self.wof_stream(f, start, &mut raw)?;
        if stored == usize_ {
            Ok(raw)
        } else {
            f.algo.decompress(&raw, usize_).ok_or_else(|| bad(tr!("bloc illisible", "unreadable chunk")))
        }
    }
}

impl ExternalData for NtfsExternal {
    fn read_at(&self, key: &str, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(idx) = key.strip_prefix('w').and_then(|k| k.parse::<usize>().ok()) {
            let f = self.wof.get(idx).ok_or_else(|| io::Error::other(tr!("fichier WOF inconnu", "unknown WOF file")))?;
            if offset >= f.size {
                return Ok(0);
            }
            let cs = f.algo.chunk_size() as u64;
            let chunk = offset / cs;
            let (data, tainted) = self.wof_chunk(idx, chunk)?;
            let rel = (offset - chunk * cs) as usize;
            let n = buf.len().min(data.len().saturating_sub(rel)).min((f.size - offset) as usize);
            buf[..n].copy_from_slice(&data[rel..rel + n]);
            if tainted {
                crate::source::note_filled(n as u64);
            }
            return Ok(n);
        }
        let idx: usize = key.strip_prefix('z').and_then(|k| k.parse().ok()).ok_or_else(|| io::Error::other(tr!("clé de flux compressé invalide", "invalid compressed stream key")))?;
        let f = self.files.get(idx).ok_or_else(|| io::Error::other(tr!("flux compressé inconnu", "unknown compressed stream")))?;
        if offset >= f.size || f.unit_bytes == 0 {
            return Ok(0);
        }
        let unit = offset / f.unit_bytes;
        let (data, tainted) = self.unit(idx, unit)?;
        let rel = (offset - unit * f.unit_bytes) as usize;
        let n = buf.len().min(data.len().saturating_sub(rel)).min((f.size - offset) as usize);
        buf[..n].copy_from_slice(&data[rel..rel + n]);
        if tainted {
            crate::source::note_filled(n as u64);
        }
        Ok(n)
    }

    /// Flux compressé : une unité dont une partie des données stockées manque
    /// ne se décode pas, elle est comptée manquante en entier. Fichier WOF :
    /// une lacune dans son flux compressé le rend indécodable en entier.
    fn missing(&self, key: &str, offset: u64, len: u64) -> u64 {
        if let Some(f) = key.strip_prefix('w').and_then(|k| k.parse::<usize>().ok()).and_then(|i| self.wof.get(i)) {
            return match &f.data {
                WofData::Runs(runs) if runs_missing(self.src.as_ref(), runs, 0, f.stream_len) > 0 => len,
                _ => 0,
            };
        }
        let Some(f) = key.strip_prefix('z').and_then(|k| k.parse::<usize>().ok()).and_then(|i| self.files.get(i)) else { return len };
        let end = offset.saturating_add(len).min(f.size);
        if offset >= end || f.unit_bytes == 0 {
            return 0;
        }
        let (first, last) = (offset / f.unit_bytes, end.div_ceil(f.unit_bytes));
        if runs_missing(self.src.as_ref(), &f.runs, first * f.unit_bytes, (last - first) * f.unit_bytes) == 0 {
            return 0;
        }
        (first..last)
            .filter(|u| runs_missing(self.src.as_ref(), &f.runs, u * f.unit_bytes, f.unit_bytes) > 0)
            .map(|u| end.min((u + 1) * f.unit_bytes) - offset.max(u * f.unit_bytes))
            .sum()
    }
}

// --------------------------------------------------------------- géométrie

/// Au-delà, une puissance de deux lue dans le secteur d'amorçage ne désigne
/// aucun volume réel (Windows s'arrête à des clusters de 2 Mio, soit 2^12
/// secteurs de 512 octets) : elle est refusée plutôt que bornée.
const MAX_SHIFT: u32 = 31;

/// Secteurs par cluster, d'après l'octet 0x0D du secteur d'amorçage. De 1 à
/// 0x80, c'est la valeur elle-même : 0x80 vaut 128 (clusters de 64 Kio sur
/// des secteurs de 512 octets, « format /A:64K »). Au-delà de 0x80, l'octet
/// signé code une puissance de deux négative : 0xF4 (−12) vaut 2^12, pour
/// les clusters de plus de 64 Kio. `None` : 0, ou puissance démesurée.
///
/// Seule lecture de ce champ dans OExplore : l'analyse du volume et les
/// paramètres affichés (`fsinfo`) disent donc la même chose.
pub fn sectors_per_cluster(raw: u8) -> Option<u64> {
    match raw {
        0 => None,
        1..=0x80 => Some(raw as u64),
        _ => {
            let shift = 256 - raw as u32;
            (shift <= MAX_SHIFT).then(|| 1u64 << shift)
        }
    }
}

/// Taille d'un enregistrement de la MFT (octet 0x40) ou d'un enregistrement
/// d'index (octet 0x44), en octets. L'octet est signé : positif, c'est un
/// nombre de clusters de `cluster` octets ; négatif, une puissance de deux
/// d'octets (0xF6, −10 : 1 024 octets). `None` : 0, puissance démesurée, ou
/// produit qui déborde.
pub fn record_size(raw: u8, cluster: u64) -> Option<u64> {
    match raw as i8 {
        0 => None,
        v if v > 0 => (v as u64).checked_mul(cluster).filter(|&n| n > 0),
        v => {
            let shift = (-(v as i32)) as u32;
            (shift <= MAX_SHIFT).then(|| 1u64 << shift)
        }
    }
}

fn geometry(boot: &[u8], vol_len: u64) -> Option<Geometry> {
    if boot.len() < 512 || slice(boot, 3, 8) != b"NTFS    " {
        return None;
    }
    let bps = le16(boot, 0x0B) as u64;
    if !matches!(bps, 256..=4096) || !bps.is_power_of_two() {
        return None;
    }
    // Au plus 2^12 × 2^31 octets : le produit ne déborde pas.
    let cluster = bps * sectors_per_cluster(boot[0x0D])?;
    let rec_size = record_size(boot[0x40], cluster).filter(|n| (512..=65536).contains(n))? as usize;
    let mft_offset = le64(boot, 0x30).saturating_mul(cluster);
    (mft_offset < vol_len).then(|| Geometry { cluster, rec_size, mft_offset, mirror_offset: le64(boot, 0x38).saturating_mul(cluster) })
}

/// Taille de cluster que déclare un secteur d'amorçage NTFS cohérent.
pub fn cluster_size(boot: &[u8], vol_len: u64) -> Option<u64> {
    geometry(boot, vol_len).map(|g| g.cluster)
}

/// Secteur d'amorçage, ou sa copie de secours en fin de volume.
fn boot_sector(src: &dyn ImageSource, notes: &mut Vec<String>) -> Result<(Geometry, Vec<u8>)> {
    let boot = read_vec(src, 0, 512)?;
    if let Some(g) = geometry(&boot, src.len()) {
        return Ok((g, boot));
    }
    for back in [512u64, 4096] {
        if src.len() < back * 2 {
            continue;
        }
        let copy = read_vec(src, src.len() - back, 512)?;
        if let Some(g) = geometry(&copy, src.len()) {
            notes.push(tr!("Secteur d'amorçage NTFS abîmé : sa copie de secours, en fin de volume, a été utilisée.", "Damaged NTFS boot sector: its backup copy, at the end of the volume, was used.").into());
            return Ok((g, copy));
        }
    }
    trm!(bail!("secteur d'amorçage NTFS invalide, et sa copie de secours aussi", "invalid NTFS boot sector, and its backup copy too"))
}

/// Vrai si la copie de secours du secteur d'amorçage NTFS se trouve en fin de
/// volume : sert à reconnaître un volume dont le premier secteur est détruit.
pub fn backup_boot_present(src: &dyn ImageSource) -> bool {
    [512u64, 4096].iter().any(|&back| src.len() >= back * 2 && read_vec(src, src.len() - back, 512).is_ok_and(|b| geometry(&b, src.len()).is_some()))
}

/// Extents du fichier $MFT lui-même, y compris lorsqu'il est fragmenté au
/// point de nécessiter une liste d'attributs. Si l'enregistrement 0 est
/// illisible, sa copie dans `$MFTMirr` est utilisée.
fn mft_runs(src: &dyn ImageSource, g: &Geometry, notes: &mut Vec<String>) -> Result<(Vec<Run>, u64)> {
    let mut raw = read_vec(src, g.mft_offset, g.rec_size)?;
    let mut rec0 = parse_record(&mut raw, g.cluster).filter(|r| r.streams.iter().any(|s| s.name.is_empty()));
    if rec0.is_none() {
        let mut mirror = read_vec(src, g.mirror_offset, g.rec_size)?;
        rec0 = parse_record(&mut mirror, g.cluster).filter(|r| r.streams.iter().any(|s| s.name.is_empty()));
        if rec0.is_some() {
            notes.push(tr!("Enregistrement de $MFT abîmé : sa copie dans $MFTMirr a été utilisée.", "Damaged $MFT record: its copy in $MFTMirr was used.").into());
        }
    }
    let Some(mut rec0) = rec0 else {
        trm!(bail!("enregistrement $MFT illisible, et sa copie dans $MFTMirr aussi", "unreadable $MFT record, and its copy in $MFTMirr too"));
    };
    let i = rec0.streams.iter().position(|s| s.name.is_empty()).unwrap_or(0);
    let size = rec0.streams[i].size;
    if rec0.has_attr_list {
        // Les extents suivants sont dans des enregistrements d'extension, tous
        // situés dans la partie de la MFT déjà connue. On les cherche de proche
        // en proche jusqu'à ne plus rien découvrir. Seuls comptent ceux qui
        // appartiennent bien à $MFT (séquence, état, liste d'attributs).
        let listed = match &rec0.attr_list {
            Some(AttrList::Resident(b)) => Some(listed_records(b)).filter(|l| !l.is_empty()),
            _ => None,
        };
        for _ in 0..16 {
            let (known, _) = assemble(&mut rec0.streams[i].parts.clone(), g.cluster, 0);
            let known_recs = (runs_len(&known).min(src.len()) / g.rec_size as u64).min(1 << 16);
            let before = rec0.streams[i].parts.len();
            let mut seen: HashSet<u64> = rec0.streams[i].parts.iter().map(|p| p.first).collect();
            for n in 1..known_recs {
                let mut raw = vec![0u8; g.rec_size];
                read_runs(src, &known, n * g.rec_size as u64, &mut raw)?;
                // en-tête seul d'abord : la plupart des enregistrements ne nous concernent pas
                if &raw[0..4] != b"FILE" || le64(&raw, 0x20) & 0xFFFF_FFFF_FFFF != 0 || le64(&raw, 0x20) == 0 {
                    continue;
                }
                let Some(ext) = parse_record(&mut raw, g.cluster) else { continue };
                if !ext.base.is_some_and(|(_, seq)| belongs(&rec0, seq, n, &ext, listed.as_ref())) {
                    continue;
                }
                for s in ext.streams.into_iter().filter(|s| s.name.is_empty()) {
                    for p in s.parts {
                        if seen.insert(p.first) {
                            rec0.streams[i].parts.push(p);
                        }
                    }
                }
            }
            if rec0.streams[i].parts.len() == before {
                break;
            }
        }
    }
    let (runs, asm) = rec0.streams[i].runs(g.cluster);
    if !asm.clean() {
        notes.push(trf!(
            "$MFT : fragments qui ne se suivent pas ({} manquant(s), {} écarté(s)) ; les enregistrements situés dans les parties manquantes n'ont pas pu être lus.", "$MFT: fragments that do not follow each other ({} missing, {} set aside); the records located in the missing parts could not be read.",
            fmt_size(asm.lost),
            asm.dropped
        ));
    }
    Ok((runs, size))
}

// ------------------------------------------------------------- index $I30

/// Une entrée retrouvée dans l'espace libre d'un index.
struct SlackEntry {
    name: String,
    file_ref: u64,
    size: u64,
    times: [Option<Stamp>; 4],
}

/// Date plausible pour une entrée d'index retrouvée : entre 1990 et 2100.
fn plausible_ft(s: Option<Stamp>) -> bool {
    s.is_some_and(|s| (631_152_000..4_102_444_800).contains(&s.secs))
}

/// Cherche, dans l'espace libre d'un bloc d'index, les clés `$FILE_NAME`
/// d'anciennes entrées : parent égal au dossier, dates plausibles, nom lisible.
fn scan_index_slack(area: &[u8], dir_rec: u64, max_rec: u64, out: &mut Vec<SlackEntry>) {
    let mut p = 0usize;
    while p + 16 + 66 <= area.len() {
        let key = &area[p + 16..];
        let parent = le64(key, 0) & 0xFFFF_FFFF_FFFF;
        let n = key[64] as usize;
        let ns = key[65];
        let file_ref = le64(area, p) & 0xFFFF_FFFF_FFFF;
        let ok = parent == dir_rec
            && n > 0
            && ns <= 3
            && ns != 2
            && 66 + n * 2 <= key.len()
            && file_ref < max_rec
            && file_ref != dir_rec
            && (0..4).all(|i| plausible_ft(Stamp::from_filetime(le64(key, 8 + i * 8))));
        if ok {
            let units: Vec<u16> = key[66..66 + n * 2].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            if units.iter().all(|&u| u >= 0x20 && u != 0xFFFF) {
                out.push(SlackEntry { name: String::from_utf16_lossy(&units), file_ref, size: le64(key, 0x30), times: four_times(key, 8) });
                p += (16 + 66 + n * 2).next_multiple_of(8);
                continue;
            }
        }
        p += 8;
    }
}

/// Parcourt les blocs INDX d'un dossier et rend les entrées de leur espace libre.
fn index_slack(src: &dyn ImageSource, runs: &[Run], block: usize, dir_rec: u64, max_rec: u64, budget: &mut u64) -> Vec<SlackEntry> {
    let mut out = Vec::new();
    let total = runs_len(runs).min(src.len());
    let mut off = 0u64;
    let mut raw = vec![0u8; block];
    while off + block as u64 <= total && *budget >= block as u64 {
        *budget -= block as u64;
        if read_runs(src, runs, off, &mut raw).is_err() {
            break;
        }
        off += block as u64;
        if &raw[0..4] != b"INDX" {
            continue;
        }
        apply_fixups(&mut raw);
        // En-tête de nœud à 0x18 : début des entrées, fin des entrées utilisées, fin allouée.
        let used_end = (0x18 + le32(&raw, 0x1C) as usize).min(block);
        let alloc_end = (0x18 + le32(&raw, 0x20) as usize).min(block);
        if used_end < alloc_end {
            scan_index_slack(&raw[used_end..alloc_end], dir_rec, max_rec, &mut out);
        }
    }
    out
}

// -------------------------------------------------------------- analyse

/// Ce que l'analyse retient de chaque enregistrement, en plus des nœuds.
#[derive(Default)]
struct Tally {
    compressed: Vec<Compressed>,
    /// Fichiers compressés par Windows (WOF) qu'on sait décoder.
    wof_files: Vec<WofFile>,
    /// Dossiers dont l'index sera fouillé : (enregistrement, extents, taille de bloc).
    indexes: Vec<(u64, Vec<Run>, u32)>,
    torn: u64,
    /// Flux dont les fragments ne se suivent pas (voir `assemble`).
    fragmented: u64,
    /// Octets de ces flux dont l'emplacement manque.
    fragment_lost: u64,
    /// (nœud, numéro de sécurité) à résoudre par `$Secure` une fois la MFT lue.
    security: Vec<(u32, u32)>,
    /// Fichiers WOF dont les données ne peuvent pas être lues ici : WIMBoot
    /// (fichier WIM externe), algorithme inconnu, flux compressé absent.
    wof_undecoded: u64,
    hardlinks: u64,
}

/// Ajoute au catalogue les nœuds d'un enregistrement : fichier ou dossier,
/// ses flux alternatifs, et ses autres noms.
fn emit(recno: u64, mut rec: Rec, cluster: u64, cat: &mut Catalog, parent_refs: &mut Vec<u64>, rec_node: &mut [u32], t: &mut Tally) {
    if rec.is_dir && rec.index_block >= 512 && rec.index_block <= 65536 && !rec.index_runs.is_empty() {
        t.indexes.push((recno, assemble(&mut rec.index_runs, cluster, 0).0, rec.index_block));
    }
    if recno == 5 {
        if let Some(slot) = rec_node.get_mut(5) {
            *slot = ROOT;
        }
        let si = rec.si_times.unwrap_or([None; 4]);
        let root = &mut cat.nodes[ROOT as usize];
        root.set_times(si[0], si[1], si[3]);
        root.precision = 7;
        return;
    }
    // Noms à garder : tous sauf les noms courts DOS (espace de noms 2), sans doublon.
    let mut names: Vec<FileName> = Vec::new();
    for n in rec.names.iter().filter(|n| n.namespace != 2) {
        if !names.iter().any(|m| m.parent & 0xFFFF_FFFF_FFFF == n.parent & 0xFFFF_FFFF_FFFF && m.name == n.name) {
            names.push(n.clone());
        }
    }
    if names.is_empty() {
        match rec.names.first() {
            Some(n) => names.push(n.clone()),
            None => return,
        }
    }
    let status = if rec.in_use { Status::Allocated } else { Status::Deleted };
    // Drapeaux communs au fichier et à ses flux : métafichier NTFS, attributs caché et système.
    let mut sys = (if recno < 24 { F_SYSTEM } else { 0 }) | dos_attr_flags(rec.dos_attrs);
    if rec.torn {
        sys |= F_TORN;
        t.torn += 1;
    }
    let first = names[0].clone();
    let mut main = Node::dir(ROOT, first.name.clone(), status);
    main.is_dir = rec.is_dir;
    main.flags = sys;
    main.precision = 7;
    // Sans $STANDARD_INFORMATION, les dates de $FILE_NAME en tiennent lieu.
    let times = rec.si_times.unwrap_or(first.times);
    main.set_times(times[0], times[1], times[3]);
    let extra = main.extra_mut();
    extra.changed = times[2];
    extra.fn_times = Some(first.times);
    main.fs_ref = recno;
    if let Some((tag, target)) = &rec.reparse {
        main.flags |= F_REPARSE;
        if *tag == REPARSE_WOF {
            main.flags |= F_WOF;
        }
        if matches!(*tag, REPARSE_SYMLINK | REPARSE_MOUNT_POINT) {
            main.flags |= F_SYMLINK;
            if let Some(target) = target {
                // Contenu d'un lien sans données propres : sa cible, telle qu'elle est écrite.
                if rec.streams.iter().all(|s| !s.name.is_empty()) {
                    main.size = target.len() as u64;
                    main.data = DataLoc::Inline(Arc::from(target.as_bytes()));
                }
            }
        }
    }
    // Fichier compressé par Windows : fournisseur « fichier » et algorithme connu.
    let wof_algo = match (&rec.reparse, rec.wof) {
        (Some((REPARSE_WOF, _)), Some((2, code))) => WofAlgo::from_code(code),
        _ => None,
    };
    let mut wof_src: Option<(WofData, u64)> = None;
    let mut wof_torn = false;
    let mut ads = Vec::new();
    for mut s in std::mem::take(&mut rec.streams) {
        let mut flags = sys;
        let is_compressed = s.flags & 0x0001 != 0 && s.unit > 0 && s.resident.is_none();
        if s.flags & 0x0001 != 0 {
            flags |= F_FS_COMPRESSED;
        }
        if s.flags & 0x4000 != 0 {
            flags |= F_FS_ENCRYPTED;
        }
        let (runs, asm) = if s.resident.is_some() { (Vec::new(), Assembly::default()) } else { s.runs(cluster) };
        if !asm.clean() {
            // Fragment manquant, en double ou de longueur fausse : la partie
            // perdue se lit comme des zéros, comptés comme manquants.
            flags |= F_TORN;
            t.fragmented += 1;
            t.fragment_lost = t.fragment_lost.saturating_add(asm.lost);
        }
        if wof_algo.is_some() && s.name == "WofCompressedData" && !is_compressed {
            let loc = match &s.resident {
                Some(r) => Some(WofData::Inline(Arc::from(r.as_slice()))),
                None => (!runs.is_empty()).then(|| WofData::Runs(runs.clone().into())),
            };
            wof_src = loc.map(|l| (l, s.size));
            wof_torn = !asm.clean();
        }
        let data = if let Some(r) = s.resident.take() {
            DataLoc::Inline(r.into())
        } else if runs.is_empty() {
            DataLoc::None
        } else if is_compressed {
            // Décompressé à la lecture, par unités de 2^n clusters.
            let unit_bytes = cluster << s.unit.min(16);
            t.compressed.push(Compressed { runs, size: s.size, unit_bytes });
            DataLoc::External(Arc::from(format!("z{}", t.compressed.len() - 1)))
        } else {
            // Au-delà de la taille initialisée, le contenu se lit comme des zéros.
            match s.init {
                Some(init) if init < s.size => DataLoc::Runs(unwritten_after(&runs, init).into()),
                _ => DataLoc::Runs(runs.into()),
            }
        };
        if s.name.is_empty() {
            if !rec.is_dir {
                main.size = s.size;
                main.flags |= flags;
                main.data = data;
            }
        } else {
            let mut a = main.clone();
            a.name = format!("{}:{}", first.name, s.name);
            a.is_dir = false;
            a.size = s.size;
            a.flags = flags | F_ADS;
            a.data = data;
            ads.push(a);
        }
    }
    if main.flags & F_WOF != 0 && !rec.is_dir {
        match (wof_algo, wof_src) {
            // Contenu : le flux compressé décodé, à la taille du flux principal.
            (Some(algo), Some((data, stream_len))) => {
                t.wof_files.push(WofFile { data, stream_len, size: main.size, algo });
                main.data = DataLoc::External(Arc::from(format!("w{}", t.wof_files.len() - 1)));
                if wof_torn {
                    main.flags |= F_TORN;
                }
            }
            _ => {
                t.wof_undecoded += 1;
                main.flags |= F_NO_DATA;
            }
        }
    }
    if let Some(o) = rec.sd_owner.take() {
        main.extra_mut().owner = Some(Arc::from(o));
    }
    let id = cat.add(main.clone());
    if rec.security_id != 0 && main.extra.as_ref().is_none_or(|e| e.owner.is_none()) {
        t.security.push((id, rec.security_id));
    }
    parent_refs.push(first.parent);
    if let Some(slot) = rec_node.get_mut(recno as usize) {
        *slot = id;
    }
    for a in ads {
        cat.add(a);
        parent_refs.push(first.parent);
    }
    // Liens physiques : les autres noms du fichier, dans leur propre dossier.
    for n in names.iter().skip(1) {
        let mut link = main.clone();
        link.name = n.name.clone();
        link.flags |= F_HARDLINK;
        link.extra_mut().fn_times = Some(n.times);
        cat.add(link);
        parent_refs.push(n.parent);
        t.hardlinks += 1;
    }
}

/// Rattache chaque enregistrement d'extension (numéro, contenu) à son
/// enregistrement de base, s'il lui appartient (voir `belongs`). `lists` :
/// enregistrements cités par la liste d'attributs de chaque base, quand elle
/// est lisible. Rend le nombre d'enregistrements écartés.
fn merge_extensions(bases: &mut HashMap<u64, Rec>, exts: Vec<(u64, Rec)>, lists: &HashMap<u64, HashSet<(u64, u16)>>) -> u64 {
    let mut rejected = 0u64;
    for (recno, ext) in exts {
        let Some((base, seq)) = ext.base else { continue };
        let Some(b) = bases.get_mut(&base) else {
            rejected += 1;
            continue;
        };
        if !belongs(b, seq, recno, &ext, lists.get(&base)) {
            rejected += 1;
            continue;
        }
        b.names.extend(ext.names);
        b.index_runs.extend(ext.index_runs);
        b.torn |= ext.torn;
        if b.reparse.is_none() {
            b.reparse = ext.reparse;
            b.wof = ext.wof;
        }
        for s in ext.streams {
            match b.streams.iter_mut().find(|t| t.name == s.name) {
                Some(t) => {
                    t.parts.extend(s.parts);
                    t.size = t.size.max(s.size);
                    t.flags |= s.flags;
                    t.init = t.init.or(s.init);
                    t.unit = t.unit.max(s.unit);
                    if t.resident.is_none() {
                        t.resident = s.resident;
                    }
                }
                None => b.streams.push(s),
            }
        }
    }
    rejected
}

/// Clusters que décrit un secteur de `$Bitmap` (512 octets, un bit par cluster).
const PER_SECTOR: u64 = 4096;

/// Table d'allocation des clusters, et ce qu'on en a vraiment lu.
///
/// Un secteur de `$Bitmap` illisible, effacé ou non acquis se lit comme des
/// zéros : tous les clusters qu'il décrit passeraient pour libres, et le contenu
/// des fichiers présents pour de l'espace non alloué. Ces secteurs sont
/// reconnus, et refaits d'après les fichiers présents (`refaire`).
struct Allocation {
    bits: Vec<u8>,
    /// Nombre de clusters décrits.
    clusters: u64,
    /// Par secteur de la table : son contenu manque.
    lost: Vec<bool>,
    /// Par secteur de la table : un fichier présent occupe l'un de ses clusters.
    held: Vec<bool>,
}

impl Allocation {
    /// Table de `clusters` clusters dont rien n'est encore lu.
    fn new(clusters: u64) -> Allocation {
        let n = clusters.div_ceil(PER_SECTOR) as usize;
        Allocation { bits: vec![0; clusters.div_ceil(8) as usize], clusters, lost: vec![true; n], held: vec![false; n] }
    }

    /// Lit la table dans `$Bitmap`. Ce qui manque reste marqué perdu.
    fn read(&mut self, src: &dyn ImageSource, runs: &[Run], size: u64) {
        let len = size.min(runs_len(runs)).min(self.bits.len() as u64) as usize;
        let (r, filled) = crate::source::count_filled(|| read_runs(src, runs, 0, &mut self.bits[..len]));
        let whole = matches!(r, Ok(n) if n == len) && filled == 0;
        for (i, lost) in self.lost.iter_mut().enumerate() {
            let (a, z) = (i * 512, (i * 512 + 512).min(self.bits.len()));
            *lost = z > len || (!whole && {
                let (r, filled) = crate::source::count_filled(|| read_runs(src, runs, a as u64, &mut self.bits[a..z]));
                !matches!(r, Ok(n) if n == z - a) || filled > 0
            });
        }
    }

    /// Retient où sont les clusters d'un enregistrement en service.
    fn hold(&mut self, runs: &[Run], cluster: u64) {
        for (a, z) in held_clusters(runs, cluster, self.clusters) {
            self.held[(a / PER_SECTOR) as usize..=((z - 1) / PER_SECTOR) as usize].fill(true);
        }
    }

    /// Un secteur entièrement nul, là où des fichiers présents ont des clusters,
    /// n'est pas une table à jour : il a été effacé, ou remplacé par des zéros à
    /// l'acquisition. Rend le nombre de clusters que la table ne décrit pas.
    fn check(&mut self) -> u64 {
        for (i, lost) in self.lost.iter_mut().enumerate() {
            *lost |= self.held[i] && self.bits[i * 512..(i * 512 + 512).min(self.bits.len())].iter().all(|&b| b == 0);
        }
        let last = self.lost.len().saturating_sub(1);
        self.lost.iter().enumerate().filter(|(_, l)| **l).map(|(i, _)| if i == last { self.clusters - i as u64 * PER_SECTOR } else { PER_SECTOR }).sum()
    }

    /// Refait les secteurs perdus d'après les clusters `used` (premier, fin) des fichiers présents.
    fn rebuild(&mut self, mut used: Vec<(u64, u64)>) {
        for (i, _) in self.lost.iter().enumerate().filter(|(_, l)| **l) {
            let z = (i * 512 + 512).min(self.bits.len());
            self.bits[i * 512..z].fill(0);
        }
        used.sort_unstable();
        let mut done = 0u64;
        for (a, z) in used {
            for c in a.max(done)..z {
                if self.lost[(c / PER_SECTOR) as usize] {
                    self.bits[(c / 8) as usize] |= 1 << (c % 8);
                }
            }
            done = done.max(z);
        }
    }
}

/// Clusters (premier, fin) que ces extents occupent dans un volume de `clusters` clusters.
fn held_clusters(runs: &[Run], cluster: u64, clusters: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
    runs.iter().filter(|r| !r.sparse).map(move |r| (r.offset / cluster, (r.offset / cluster).saturating_add(r.len / cluster).min(clusters))).filter(|(a, z)| a < z)
}

/// Extents de tous les attributs non résidents d'un enregistrement en service,
/// quel que soit leur type. `raw` : l'enregistrement, déjà rétabli par `parse_record`.
fn all_runs(raw: &[u8], cluster: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let mut off = le16(raw, 0x14) as usize;
    while le16(raw, 0x16) & 1 != 0 && off + 16 <= raw.len() {
        let len = le32(raw, off + 4) as usize;
        if le32(raw, off) == 0xFFFF_FFFF || len < 16 || off + len > raw.len() {
            break;
        }
        let a = &raw[off..off + len];
        if a[8] != 0 {
            out.extend(decode_runs(a.get(le16(a, 32) as usize..).unwrap_or(&[]), cluster));
        }
        off += len;
    }
    out
}

pub fn scan(src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    let mut notes = Vec::new();
    let (g, boot) = boot_sector(src.as_ref(), &mut notes)?;
    let cluster = g.cluster;
    let rec_size = g.rec_size;
    let spc = (cluster / (le16(&boot, 0x0B).max(1) as u64)).max(1);
    let total_clusters = le64(&boot, 0x28) / spc;

    let (mft, mft_size) = mft_runs(src.as_ref(), &g, &mut notes)?;
    // La taille de $MFT et ses extents viennent de l'image : sans borne, une
    // image piégée ferait réserver des dizaines de gigaoctets (arrêt brutal du
    // processus). La MFT ne peut pas être plus grande que le volume.
    let count = (mft_size.min(runs_len(&mft)).min(src.len()) / rec_size as u64).min(u32::MAX as u64 - 1);

    let mut cat = Catalog::new();
    let mut label = String::new();
    // Par numéro d'enregistrement : nœud correspondant et numéro de séquence.
    let mut rec_node: Vec<u32> = vec![u32::MAX; count as usize];
    let mut rec_seq: Vec<u16> = vec![0; count as usize];
    let mut parent_refs: Vec<u64> = vec![0]; // parallèle à cat.nodes
    let mut bases: HashMap<u64, Rec> = HashMap::new(); // enregistrements avec liste d'attributs
    let mut exts: Vec<(u64, Rec)> = Vec::new(); // enregistrements d'extension, avec leur numéro
    // Jamais plus de clusters que l'image n'en contient (ni une table de plus de 2 Gio).
    let mut allocation = Allocation::new(total_clusters.min(src.len().div_ceil(cluster)).min(1 << 34));
    let mut sds_runs: Option<(Vec<Run>, u64)> = None;
    let mut tally = Tally::default();
    // Slack de la MFT : (position dans la MFT, longueur) de la fin inutilisée de chaque enregistrement.
    let mut slack: Vec<(u64, u64)> = Vec::new();

    // ---- balayage de la MFT par blocs
    const BATCH: u64 = 512;
    let mut buf = vec![0u8; BATCH as usize * rec_size];
    let mut n = 0u64;
    while n < count {
        let batch = BATCH.min(count - n) as usize;
        let chunk = &mut buf[..batch * rec_size];
        read_runs(src.as_ref(), &mft, n * rec_size as u64, chunk)?;
        for (k, raw) in chunk.chunks_exact_mut(rec_size).enumerate() {
            let recno = n + k as u64;
            if &raw[0..4] == b"FILE" && slack.len() < MFT_SLACK_MAX {
                let (used, alloc) = (le32(raw, 0x18) as usize, (le32(raw, 0x1C) as usize).min(rec_size));
                if used >= 0x30 && used < alloc {
                    slack.push((recno * rec_size as u64 + used as u64, (alloc - used) as u64));
                }
            }
            let Some(rec) = parse_record(raw, cluster) else { continue };
            rec_seq[recno as usize] = rec.seq;
            if recno == 3 {
                label = rec.label.clone().unwrap_or_default();
            }
            if recno == 9 {
                // $Secure : flux $SDS, les descripteurs de sécurité.
                if let Some(s) = rec.streams.iter().find(|s| s.name == "$SDS") {
                    sds_runs = Some((assemble(&mut s.parts.clone(), cluster, 0).0, s.size));
                }
            }
            if recno == 6 {
                // $Bitmap : table d'allocation des clusters
                if let Some(s) = rec.streams.iter().find(|s| s.name.is_empty()) {
                    let runs = assemble(&mut s.parts.clone(), cluster, 0).0;
                    allocation.read(src.as_ref(), &runs, s.size);
                }
            }
            if rec.in_use {
                for p in rec.streams.iter().flat_map(|s| &s.parts).chain(&rec.index_runs) {
                    allocation.hold(&p.runs, cluster);
                }
            }
            if rec.base.is_some() {
                exts.push((recno, rec));
            } else if rec.has_attr_list {
                bases.insert(recno, rec);
            } else {
                emit(recno, rec, cluster, &mut cat, &mut parent_refs, &mut rec_node, &mut tally);
            }
        }
        n += batch as u64;
        progress(n, count);
    }

    // ---- fusion des enregistrements d'extension dans leur enregistrement de base
    // Liste d'attributs de chaque base, quand elle est lisible : les
    // enregistrements qu'elle cite sont les seuls qui lui appartiennent.
    let mut lists: HashMap<u64, HashSet<(u64, u16)>> = HashMap::new();
    for (&recno, b) in &bases {
        let bytes = match &b.attr_list {
            Some(AttrList::Resident(v)) => Some(v.clone()),
            Some(AttrList::NonResident(runs, size)) => {
                let mut v = vec![0u8; (*size).min(runs_len(runs)).min(ATTR_LIST_MAX) as usize];
                let (r, filled) = crate::source::count_filled(|| read_runs(src.as_ref(), runs, 0, &mut v));
                (r.is_ok() && filled == 0).then_some(v)
            }
            None => None,
        };
        if let Some(l) = bytes.map(|v| listed_records(&v)).filter(|l| !l.is_empty()) {
            lists.insert(recno, l);
        }
    }
    let ext_rejected = merge_extensions(&mut bases, exts, &lists);
    let mut pending: Vec<_> = bases.into_iter().collect();
    pending.sort_by_key(|p| p.0);
    for (recno, rec) in pending {
        emit(recno, rec, cluster, &mut cat, &mut parent_refs, &mut rec_node, &mut tally);
    }

    if ext_rejected > 0 {
        notes.push(trf!(
            "{ext_rejected} enregistrement(s) d'extension de la MFT écarté(s) : ils n'appartiennent pas (ou plus) à l'enregistrement de base qu'ils désignent \
             (numéro de séquence, état alloué ou effacé, ou absence de la liste d'attributs) ; ce sont des restes d'un fichier dont l'enregistrement a été libéré ou réutilisé. \
             Leur contenu n'est rattaché à aucun fichier.", "{ext_rejected} MFT extension record(s) set aside: they do not (or no longer) belong to the base record they designate (sequence number, allocated or deleted state, or absence from the attribute list); these are remains of a file whose record was freed or reused. Their content is attached to no file."
        ));
    }

    // ---- propriétaires : numéros de sécurité résolus par $Secure:$SDS
    if !tally.security.is_empty() {
        let owners = match &sds_runs {
            Some((runs, size)) => {
                let len = (*size).min(runs_len(runs)).min(SDS_MAX) as usize;
                let mut b = vec![0u8; len];
                match read_runs(src.as_ref(), runs, 0, &mut b) {
                    Ok(_) => sds_owners(&b),
                    Err(_) => HashMap::new(),
                }
            }
            None => HashMap::new(),
        };
        let mut unresolved = 0u64;
        for &(id, sec) in &tally.security {
            match owners.get(&sec) {
                Some(o) => cat.nodes[id as usize].extra_mut().owner = Some(o.clone()),
                None => unresolved += 1,
            }
        }
        if unresolved > 0 {
            notes.push(trf!("{unresolved} élément(s) dont le numéro de sécurité ne figure pas dans $Secure : propriétaire inconnu.", "{unresolved} item(s) whose security number is not in $Secure: unknown owner."));
        }
    }

    // ---- slack de la MFT, exposé comme un fichier virtuel
    if !slack.is_empty() {
        let mut runs = Vec::with_capacity(slack.len());
        for &(at, len) in &slack {
            runs.extend(map_range(&mft, at, len));
        }
        let total = runs_len(&runs);
        if total > 0 {
            let mut node = Node::dir(ROOT, MFT_SLACK_NAME, Status::Virtual);
            node.is_dir = false;
            node.size = total;
            node.flags = F_SYSTEM | F_RAW_AREA;
            node.data = DataLoc::Runs(runs.into());
            cat.add(node);
            parent_refs.push(5);
            notes.push(trf!(
                "Slack de la MFT : fin inutilisée de {} enregistrement(s), {} au total, réunie dans « {MFT_SLACK_NAME} » (restes d'anciens attributs : noms, dates, données résidentes).", "MFT slack: unused end of {} record(s), {} in total, gathered in “{MFT_SLACK_NAME}” (remains of old attributes: names, dates, resident data).",
                slack.len(),
                fmt_size(total)
            ));
        }
    }

    // ---- rattachement aux parents
    let mut orphans = None;
    let mut orphan_count = 0u32;
    for (id, &pref) in parent_refs.iter().enumerate().skip(1) {
        let (prec, pseq) = ((pref & 0xFFFF_FFFF_FFFF) as usize, (pref >> 48) as u16);
        let pnode = rec_node.get(prec).copied().unwrap_or(u32::MAX);
        let deleted = cat.nodes[id].status == Status::Deleted;
        let ok = pnode != u32::MAX && pnode as usize != id && {
            let p = &cat.nodes[pnode as usize];
            let seq = rec_seq[prec];
            // Un dossier effacé voit son numéro de séquence incrémenté d'une unité.
            p.is_dir && (seq == pseq || (p.status == Status::Deleted && seq == pseq.wrapping_add(1)) || !deleted)
        };
        if ok {
            cat.nodes[id].parent = pnode;
        } else {
            let o = *orphans.get_or_insert_with(|| cat.virtual_dir("$Orphelins"));
            if id as u32 != o {
                cat.nodes[id].parent = o;
                cat.nodes[id].status = Status::Orphan;
                orphan_count += 1;
            }
        }
    }

    // ---- entrées effacées retrouvées dans l'espace libre des index $I30
    let mut budget = INDEX_SLACK_BUDGET;
    let mut slack_count = 0usize;
    let mut capped = false;
    let mut existing: HashSet<(u32, String)> = cat.nodes.iter().skip(1).map(|n| (n.parent, n.name.to_lowercase())).collect();
    for (recno, runs, block) in &tally.indexes {
        if budget < *block as u64 {
            capped = true;
            break;
        }
        let dir = rec_node.get(*recno as usize).copied().unwrap_or(u32::MAX);
        if dir == u32::MAX {
            continue;
        }
        for e in index_slack(src.as_ref(), runs, *block as usize, *recno, count, &mut budget) {
            if !existing.insert((dir, e.name.to_lowercase())) {
                continue;
            }
            let mut node = Node::dir(dir, e.name, Status::Deleted);
            node.is_dir = false;
            node.size = e.size;
            node.flags = F_INDEX_SLACK | F_NO_DATA;
            node.precision = 7;
            node.set_times(e.times[0], e.times[1], e.times[3]);
            let extra = node.extra_mut();
            extra.changed = e.times[2];
            extra.fn_times = Some(e.times);
            node.fs_ref = e.file_ref;
            cat.add(node);
            slack_count += 1;
        }
    }

    // ---- table d'allocation : ce qui en manque est refait d'après les fichiers présents
    let undescribed = allocation.check();
    if undescribed > 0 {
        let mut used = Vec::new();
        let mut n = 0u64;
        while n < count {
            let batch = BATCH.min(count - n) as usize;
            let chunk = &mut buf[..batch * rec_size];
            read_runs(src.as_ref(), &mft, n * rec_size as u64, chunk)?;
            for raw in chunk.chunks_exact_mut(rec_size) {
                if parse_record(raw, cluster).is_some_and(|r| r.in_use) {
                    used.extend(held_clusters(&all_runs(raw, cluster), cluster, allocation.clusters));
                }
            }
            n += batch as u64;
        }
        allocation.rebuild(used);
        let part = if undescribed >= allocation.clusters { tr!("pour tout le volume", "for the whole volume").to_string() } else { trf!("pour {} du volume", "for {} of the volume", fmt_size(undescribed * cluster)) };
        notes.push(trf!(
            "Table d'allocation $Bitmap illisible ou effacée {part} : l'espace non alloué y est déduit des fichiers présents (tout cluster qu'aucun d'eux n'occupe). Un fichier dont l'enregistrement est lui aussi perdu y compte donc comme libre.", "Allocation table $Bitmap unreadable or erased {part}: the unallocated space there is deduced from the present files (any cluster that none of them occupies). A file whose record is also lost is therefore counted as free there."
        ));
    }
    let bitmap = &allocation.bits;

    // ---- fichiers effacés dont les clusters ont été réattribués
    for node in cat.nodes.iter_mut().filter(|n| n.status != Status::Allocated) {
        if let DataLoc::Runs(runs) = &node.data {
            let mut checked = 0u64;
            'runs: for r in runs.iter().filter(|r| !r.sparse) {
                let first = r.offset / cluster;
                for c in first..first + r.len.div_ceil(cluster) {
                    if checked >= OVERWRITE_CHECK_CLUSTERS {
                        break 'runs;
                    }
                    checked += 1;
                    if bit_set(bitmap, c) {
                        node.flags |= F_OVERWRITTEN;
                        break 'runs;
                    }
                }
            }
        }
    }
    if orphan_count > 0 {
        notes.push(trf!("{orphan_count} élément(s) effacé(s) sans dossier parent, rangés sous $Orphelins.", "{orphan_count} deleted item(s) without a parent folder, placed under $Orphelins."));
    }
    if tally.hardlinks > 0 {
        notes.push(trf!("{} nom(s) supplémentaire(s) de fichiers (liens physiques), marqués « autre nom ».", "{} additional file name(s) (hard links), marked “other name”.", tally.hardlinks));
    }
    if slack_count > 0 {
        notes.push(trf!(
            "{slack_count} entrée(s) effacée(s) retrouvée(s) dans l'espace libre des index de dossiers ($I30) : nom, taille et dates de $FILE_NAME, sans contenu.", "{slack_count} deleted entry(ies) found in the free space of folder indexes ($I30): $FILE_NAME name, size and dates, without content."
        ));
    }
    if capped {
        notes.push(trf!("Index de dossiers fouillés jusqu'à {} : les suivants ne l'ont pas été.", "Folder indexes searched up to {}: the following ones were not.", fmt_size(INDEX_SLACK_BUDGET)));
    }
    if tally.torn > 0 {
        notes.push(trf!(
            "{} enregistrement(s) MFT dont l'écriture a été interrompue (valeurs de correction incohérentes) : leur contenu peut mêler deux états, ils sont marqués.", "{} MFT record(s) whose write was interrupted (inconsistent fixup values): their content may mix two states, they are marked.",
            tally.torn
        ));
    }
    if tally.fragmented > 0 {
        notes.push(trf!(
            "{} flux dont les fragments ne se suivent pas (fragment manquant, en double ou de longueur fausse, souvent un fichier effacé dont un enregistrement d'extension a été réutilisé) : \
             {} dont l'emplacement manque, lus comme des zéros comptés comme manquants ; ces éléments sont marqués « Métadonnées incohérentes ».", "{} stream(s) whose fragments do not follow each other (missing, duplicate or wrong-length fragment, often a deleted file one of whose extension records was reused): {} whose location is missing, read as zeros counted as missing; these items are marked “Inconsistent metadata”.",
            tally.fragmented,
            fmt_size(tally.fragment_lost)
        ));
    }
    if !tally.compressed.is_empty() {
        notes.push(trf!("{} flux compressé(s) par NTFS : décompressés à la lecture (LZNT1).", "{} stream(s) compressed by NTFS: decompressed when read (LZNT1).", tally.compressed.len()));
    }
    if !tally.wof_files.is_empty() {
        let mut algos: Vec<&str> = tally.wof_files.iter().map(|f| f.algo.label()).collect();
        algos.sort();
        algos.dedup();
        notes.push(trf!(
            "{} fichier(s) compressé(s) par Windows (WOF / CompactOS, {}) : décompressés à la lecture depuis leur flux « WofCompressedData », lui aussi listé.", "{} file(s) compressed by Windows (WOF / CompactOS, {}): decompressed when read from their “WofCompressedData” stream, also listed.",
            tally.wof_files.len(),
            algos.join(", ")
        ));
    }
    if tally.wof_undecoded > 0 {
        notes.push(trf!(
            "{} fichier(s) WOF dont le contenu n'est pas sur ce volume (WIMBoot : fichier WIM externe) ou dont l'algorithme est inconnu : contenu vide, marqués « sans données ».", "{} WOF file(s) whose content is not on this volume (WIMBoot: external WIM file) or whose algorithm is unknown: empty content, marked “without data”.",
            tally.wof_undecoded
        ));
    }
    let free_runs = bitmap_free_runs(bitmap, allocation.clusters, cluster, 0);
    cat.finish();
    let external: Option<Arc<dyn ExternalData>> = (!tally.compressed.is_empty() || !tally.wof_files.is_empty()).then(|| {
        Arc::new(NtfsExternal {
            src: src.clone(),
            files: std::mem::take(&mut tally.compressed),
            last: Mutex::new(None),
            wof: std::mem::take(&mut tally.wof_files),
            last_wof: Mutex::new(None),
        }) as Arc<dyn ExternalData>
    });
    Ok(FsScan { catalog: cat, label, cluster_size: cluster as u32, free_runs, notes, external, encryption: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secteurs_par_cluster_et_enregistrements() {
        // Valeur telle quelle jusqu'à 0x80 compris : 0x80, c'est 128 (64 Kio sur 512 octets).
        assert_eq!(sectors_per_cluster(0x01), Some(1));
        assert_eq!(sectors_per_cluster(0x08), Some(8));
        assert_eq!(sectors_per_cluster(0x80), Some(128));
        // Au-delà : puissance de deux négative (0xF4 : 2^12, clusters de 2 Mio sur 512 octets).
        assert_eq!(sectors_per_cluster(0xF4), Some(4096));
        assert_eq!(sectors_per_cluster(0xFF), Some(2));
        assert_eq!(sectors_per_cluster(0xE1), Some(1 << 31));
        // Zéro, ou puissance démesurée : refusés, et non bornés en silence.
        assert_eq!(sectors_per_cluster(0x00), None);
        assert_eq!(sectors_per_cluster(0xE0), None);
        assert_eq!(sectors_per_cluster(0xC1), None);
        assert_eq!(sectors_per_cluster(0x81), None);
        // Enregistrements : clusters si positif, puissance de deux d'octets si négatif.
        assert_eq!(record_size(0xF6, 65536), Some(1024));
        assert_eq!(record_size(0xF4, 4096), Some(4096));
        assert_eq!(record_size(0x01, 4096), Some(4096));
        assert_eq!(record_size(0x02, 512), Some(1024));
        assert_eq!(record_size(0x00, 4096), None);
        assert_eq!(record_size(0x80, 4096), None, "−128 : puissance démesurée");
        assert_eq!(record_size(0x7F, u64::MAX), None, "produit qui déborde");
        assert_eq!(record_size(0x01, 0), None);
    }

    /// Clusters de 64 Kio : l'octet 0x0D vaut 0x80 (128 secteurs), et non −128.
    #[test]
    fn geometrie_clusters_de_64_kio() {
        let mut b = vec![0u8; 512];
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        b[0x0D] = 0x80;
        b[0x30..0x38].copy_from_slice(&2u64.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&255u64.to_le_bytes());
        b[0x40] = 0xF6;
        let g = geometry(&b, 32 << 20).expect("géométrie lue");
        assert_eq!((g.cluster, g.rec_size, g.mft_offset), (65536, 1024, 2 * 65536));
        // Valeur sans volume réel possible : refusée.
        b[0x0D] = 0xC1;
        assert!(geometry(&b, 32 << 20).is_none());
    }

    #[test]
    fn lznt1_litteraux_et_references() {
        // « abcabcabc » : trois littéraux puis une référence (déplacement 3, longueur 6).
        let mut chunk = vec![0b0000_1000u8, b'a', b'b', b'c'];
        // pos = 3 → 4 bits de déplacement : longueur 6 → 3, déplacement 3 → 2.
        let token: u16 = (2 << 12) | 3;
        chunk.extend(token.to_le_bytes());
        let h: u16 = 0xB000 | (chunk.len() as u16 - 1);
        let mut data = h.to_le_bytes().to_vec();
        data.extend(chunk);
        assert_eq!(lznt1(&data, 4096).unwrap(), b"abcabcabc");
        // Bloc stocké tel quel.
        let mut stored = (0x3000u16 | 4).to_le_bytes().to_vec();
        stored.extend(b"brut!");
        assert_eq!(lznt1(&stored, 4096).unwrap(), b"brut!");
        // Référence avant tout littéral : refusée.
        let bad = [0x02, 0xB0, 0x01, 0x00, 0x00];
        assert!(lznt1(&bad, 4096).is_none());
    }

    #[test]
    fn corrections_verifiees() {
        let mut r = vec![0u8; 1024];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[0x30..0x32].copy_from_slice(&[7, 0]);
        r[510..512].copy_from_slice(&[7, 0]);
        r[1022..1024].copy_from_slice(&[7, 0]);
        assert!(apply_fixups(&mut r.clone()));
        r[1022] = 9; // second secteur écrit d'une autre génération
        assert!(!apply_fixups(&mut r));
    }

    // ---- enregistrements fabriqués : appartenance et continuité des fragments

    const CL: u64 = 4096;

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    /// Enregistrement FILE de 1 Ko : séquence, état, base, attributs.
    fn record(seq: u16, in_use: bool, base: Option<(u64, u16)>, attrs: &[Vec<u8>]) -> Rec {
        let mut r = vec![0u8; 1024];
        put(&mut r, 0, b"FILE");
        put(&mut r, 4, &0x30u16.to_le_bytes());
        put(&mut r, 6, &3u16.to_le_bytes());
        put(&mut r, 0x10, &seq.to_le_bytes());
        put(&mut r, 0x14, &0x38u16.to_le_bytes());
        put(&mut r, 0x16, &(in_use as u16).to_le_bytes());
        put(&mut r, 0x1C, &1024u32.to_le_bytes());
        if let Some((n, s)) = base {
            put(&mut r, 0x20, &(n | (s as u64) << 48).to_le_bytes());
        }
        for at in [0x30, 510, 1022] {
            put(&mut r, at, &[1, 0]);
        }
        let mut off = 0x38;
        for a in attrs {
            put(&mut r, off, a);
            off += a.len();
        }
        put(&mut r, off, &u32::MAX.to_le_bytes());
        put(&mut r, 0x18, &(off as u32 + 8).to_le_bytes());
        parse_record(&mut r, CL).unwrap()
    }

    fn resident(atype: u32, content: &[u8]) -> Vec<u8> {
        let len = (24 + content.len()).next_multiple_of(8);
        let mut a = vec![0u8; len];
        put(&mut a, 0, &atype.to_le_bytes());
        put(&mut a, 4, &(len as u32).to_le_bytes());
        put(&mut a, 16, &(content.len() as u32).to_le_bytes());
        put(&mut a, 20, &24u16.to_le_bytes());
        put(&mut a, 24, content);
        a
    }

    fn file_name(name: &str) -> Vec<u8> {
        let u: Vec<u16> = name.encode_utf16().collect();
        let mut c = vec![0u8; 66 + u.len() * 2];
        put(&mut c, 0, &(5u64 | 5 << 48).to_le_bytes());
        c[64] = u.len() as u8;
        c[65] = 1;
        for (i, x) in u.iter().enumerate() {
            put(&mut c, 66 + 2 * i, &x.to_le_bytes());
        }
        resident(ATTR_FILE_NAME, &c)
    }

    /// Liste d'attributs : (VCN de départ, enregistrement, séquence) de chaque fragment de $DATA.
    fn attr_list(entries: &[(u64, u64, u16)]) -> Vec<u8> {
        let mut c = Vec::new();
        for &(vcn, rec, seq) in entries {
            let mut e = vec![0u8; 32];
            put(&mut e, 0, &ATTR_DATA.to_le_bytes());
            put(&mut e, 4, &32u16.to_le_bytes());
            e[7] = 26;
            put(&mut e, 8, &vcn.to_le_bytes());
            put(&mut e, 16, &(rec | (seq as u64) << 48).to_le_bytes());
            c.extend(e);
        }
        resident(ATTR_ATTRIBUTE_LIST, &c)
    }

    /// Fragment de $DATA non résident : VCN `first..=last`, un extent de
    /// `clusters` clusters au cluster `lcn` ; `size` ne compte que pour le VCN 0.
    fn data(first: u64, last: u64, clusters: u8, lcn: u8, size: u64) -> Vec<u8> {
        let mut a = vec![0u8; 72];
        put(&mut a, 0, &ATTR_DATA.to_le_bytes());
        put(&mut a, 4, &72u32.to_le_bytes());
        a[8] = 1;
        put(&mut a, 16, &first.to_le_bytes());
        put(&mut a, 24, &last.to_le_bytes());
        put(&mut a, 32, &64u16.to_le_bytes());
        for at in [40, 48, 56] {
            put(&mut a, at, &size.to_le_bytes());
        }
        put(&mut a, 64, &[0x11, clusters, lcn, 0]);
        a
    }

    fn list_of(r: &Rec) -> HashSet<(u64, u16)> {
        match &r.attr_list {
            Some(AttrList::Resident(b)) => listed_records(b),
            _ => HashSet::new(),
        }
    }

    /// Fusionne, puis rend les extents du fichier et l'état de l'assemblage.
    fn merged(recno: u64, base: Rec, exts: Vec<(u64, Rec)>, with_list: bool) -> (u64, Node, Tally) {
        let mut lists = HashMap::new();
        if with_list {
            lists.insert(recno, list_of(&base));
        }
        let mut bases = HashMap::from([(recno, base)]);
        let rejected = merge_extensions(&mut bases, exts, &lists);
        let (mut cat, mut parents, mut rec_node, mut t) = (Catalog::new(), vec![0u64], vec![u32::MAX; 128], Tally::default());
        emit(recno, bases.remove(&recno).unwrap(), CL, &mut cat, &mut parents, &mut rec_node, &mut t);
        (rejected, cat.nodes[rec_node[recno as usize] as usize].clone(), t)
    }

    fn runs_of(n: &Node) -> Vec<Run> {
        match &n.data {
            DataLoc::Runs(r) => r.to_vec(),
            _ => panic!("pas d'extents"),
        }
    }

    /// Fichier effacé (enregistrement 30, séquence 5 de son vivant, 6 depuis)
    /// dont la seconde moitié était dans l'enregistrement d'extension 41,
    /// réutilisé depuis par un autre fichier. L'enregistrement 42, extension
    /// d'une vie antérieure de l'enregistrement 30 (séquence 3), décrit les
    /// mêmes VCN. Il ne doit pas fournir la seconde moitié : elle manque, et
    /// le dit.
    #[test]
    fn extension_d_une_autre_vie_ecartee() {
        for with_list in [true, false] {
            let base = record(6, false, None, &[file_name("efface.bin"), attr_list(&[(0, 40, 5), (10, 41, 5)])]);
            let exts = vec![
                (40, record(6, false, Some((30, 5)), &[data(0, 9, 10, 20, 20 * CL)])),
                (41, record(2, true, Some((77, 1)), &[data(10, 19, 10, 50, 0)])),
                (42, record(4, false, Some((30, 3)), &[data(10, 19, 10, 70, 0)])),
            ];
            let (rejected, node, t) = merged(30, base, exts, with_list);
            assert_eq!(rejected, 2);
            assert!(node.is_deleted());
            assert_eq!(runs_of(&node), vec![Run { offset: 20 * CL, len: 10 * CL, sparse: false }, Run::lost(10 * CL)]);
            assert!(node.flags & F_TORN != 0);
            assert_eq!((t.fragmented, t.fragment_lost), (1, 10 * CL));
        }
    }

    /// Fichier présent (enregistrement 50, séquence 2) : l'enregistrement
    /// d'extension 59, libéré quand le fichier a été réécrit, décrit encore
    /// ses premiers VCN. Seul l'enregistrement 60, alloué et cité par la liste
    /// d'attributs, les fournit.
    #[test]
    fn extension_liberee_d_un_fichier_present_ecartee() {
        for with_list in [true, false] {
            let base = record(2, true, None, &[file_name("vivant.bin"), attr_list(&[(0, 60, 1)])]);
            let exts = vec![
                (59, record(3, false, Some((50, 2)), &[data(0, 4, 5, 70, 5 * CL)])),
                (60, record(1, true, Some((50, 2)), &[data(0, 4, 5, 20, 5 * CL)])),
            ];
            let (rejected, node, t) = merged(50, base, exts, with_list);
            assert_eq!(rejected, 1);
            assert_eq!(runs_of(&node), vec![Run { offset: 20 * CL, len: 5 * CL, sparse: false }]);
            assert_eq!(node.flags & F_TORN, 0);
            assert_eq!(t.fragmented, 0);
        }
        // Alloué, de la bonne séquence, mais absent de la liste d'attributs : écarté.
        let base = record(2, true, None, &[file_name("vivant.bin"), attr_list(&[(0, 60, 1)])]);
        let exts = vec![(61, record(1, true, Some((50, 2)), &[data(0, 4, 5, 70, 5 * CL)])), (60, record(1, true, Some((50, 2)), &[data(0, 4, 5, 20, 5 * CL)]))];
        let (rejected, node, _) = merged(50, base, exts, true);
        assert_eq!(rejected, 1);
        assert_eq!(runs_of(&node)[0].offset, 20 * CL);
    }

    #[test]
    fn fragments_places_a_leur_vcn() {
        let part = |first: u64, last: u64, lcn: u64, clusters: u64| Part { first, last, runs: vec![Run { offset: lcn * CL, len: clusters * CL, sparse: false }] };
        // Dans l'ordre ou non : même résultat, sans correction.
        let (runs, a) = assemble(&mut [part(4, 7, 50, 4), part(0, 3, 10, 4)], CL, 8 * CL);
        assert!(a.clean());
        assert_eq!(runs.iter().map(|r| r.offset / CL).collect::<Vec<_>>(), vec![10, 50]);
        // Fragment manquant au milieu : sa place est gardée, perdue.
        let (runs, a) = assemble(&mut [part(0, 3, 10, 4), part(8, 9, 90, 2)], CL, 10 * CL);
        assert_eq!(runs, vec![Run { offset: 10 * CL, len: 4 * CL, sparse: false }, Run::lost(4 * CL), Run { offset: 90 * CL, len: 2 * CL, sparse: false }]);
        assert_eq!(a, Assembly { lost: 4 * CL, dropped: 0, mismatched: 0 });
        // En double, ou chevauchant : écarté, le premier placé est gardé.
        let (runs, a) = assemble(&mut [part(0, 3, 10, 4), part(0, 3, 70, 4), part(2, 5, 80, 4), part(4, 5, 30, 2)], CL, 6 * CL);
        assert_eq!(runs.iter().map(|r| r.offset / CL).collect::<Vec<_>>(), vec![10, 30]);
        assert_eq!(a.dropped, 2);
        // Extents plus courts ou plus longs que les VCN déclarés.
        let (runs, a) = assemble(&mut [part(0, 3, 10, 2), part(4, 5, 30, 9)], CL, 6 * CL);
        assert_eq!(runs, vec![Run { offset: 10 * CL, len: 2 * CL, sparse: false }, Run::lost(2 * CL), Run { offset: 30 * CL, len: 2 * CL, sparse: false }]);
        assert_eq!((a.lost, a.mismatched), (2 * CL, 2));
        // Fin manquante : la taille du flux est couverte, la fin perdue.
        let (runs, a) = assemble(&mut [part(0, 1, 10, 2)], CL, 3 * CL + 1);
        assert_eq!(runs.last(), Some(&Run::lost(2 * CL)));
        assert_eq!(a.lost, 2 * CL);
        // VCN absurdes : écartés, sans longueur démesurée.
        let (runs, a) = assemble(&mut [part(0, u64::MAX - 1, 10, 2)], CL, u64::MAX);
        assert_eq!(a.dropped, 1);
        assert!(runs_len(&runs) <= VCN_MAX * CL);
        // Attribut vide.
        assert_eq!(assemble(&mut [Part { first: 0, last: u64::MAX, runs: vec![] }], CL, 0), (vec![], Assembly::default()));
    }

    /// Unité compressée dont une partie n'a pas d'emplacement connu : rendue
    /// en zéros, comptés comme manquants, au lieu d'être décodée de travers.
    #[test]
    fn unite_compressee_incomplete_signalee() {
        let src: Source = Arc::new(crate::source::MemSource(Arc::from(vec![0x41u8; 64 * CL as usize])));
        let runs = vec![Run { offset: 4 * CL, len: 8 * CL, sparse: false }, Run::lost(8 * CL)];
        let ext = NtfsExternal {
            src,
            files: vec![Compressed { runs, size: 16 * CL, unit_bytes: 16 * CL }],
            last: Mutex::new(None),
            wof: Vec::new(),
            last_wof: Mutex::new(None),
        };
        let mut buf = vec![0xFFu8; 100];
        let (n, filled) = crate::source::count_filled(|| ext.read_at("z0", 0, &mut buf));
        assert_eq!(n.unwrap(), 100);
        assert_eq!(filled, 100);
        assert!(buf.iter().all(|&b| b == 0));
    }
}

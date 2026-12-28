//! Quel format commence à ce secteur ? Toutes les signatures de la table sont
//! essayées d'un coup : chacune est rangée sous un de ses octets (un octet qui
//! n'est ni nul ni FF, pour que les secteurs vides ne coûtent rien) et sa
//! position. Les rares formats sans signature ont leur propre amorce.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::formats::{carver_for, Carver};
use crate::p2p::noms as p2p;
use crate::sig::{by_name, FileType, Sample, TYPES};

/// Octets à relire après le dernier secteur examiné : les signatures les plus
/// lointaines (Btrfs à 64 Kio, ISO 9660 à 32 Kio).
pub(super) const AHEAD: usize = 0x1_0048 + 8;
/// En-tête donné aux vérifications de la table.
const HEAD: usize = 4608;

pub(super) struct Candidat {
    pub ftype: &'static FileType,
    pub carver: Carver,
    /// Octets de la signature reconnue.
    pub poids: usize,
}

struct Entree {
    ftype: &'static FileType,
    carver: Carver,
    parts: Vec<(usize, &'static [u8])>,
    poids: usize,
}

pub(super) struct Reperes {
    entrees: Vec<Entree>,
    /// Par position d'ancre : pour chaque octet, les signatures à essayer.
    ancres: Vec<(usize, Vec<Vec<u16>>)>,
    sans: Vec<(&'static FileType, Carver, Amorce)>,
}

type Amorce = fn(&[u8]) -> bool;

fn contient(b: &[u8], what: &[u8]) -> bool {
    b.len() >= what.len() && b.windows(what.len()).any(|w| w == what)
}

/// Formats sans signature, que leurs premiers octets distinguent pourtant.
const SANS_SIGNATURE: &[(&str, Amorce)] = &[
    ("LZMA", |h| h.starts_with(&[0x5D, 0, 0]) && h.len() > 13 && h[13] == 0),
    ("TAR (ancien format)", |h| h[0] > 0x20 && h.len() >= 512 && matches!(h[156], 0 | b'0'..=b'7') && matches!(h[153], b' ' | b'0'..=b'7') && crate::container::tar::is_header(h)),
    ("Message OpenPGP binaire", |h| matches!(h[0], 0x84 | 0x85 | 0x8C | 0xC1 | 0xC3)),
    ("Clé OpenPGP binaire (trousseau)", |h| matches!(h[0], 0x94 | 0x95 | 0x98 | 0x99 | 0xC5 | 0xC6)),
    ("Objet chiffré DPAPI (Windows)", |h| h.starts_with(b"\x01\x00\x00\x00\xD0\x8C\x9D\xDF")),
    ("Clé maîtresse DPAPI (Windows)", |h| h.starts_with(&[2, 0, 0, 0, 0, 0, 0, 0])),
    ("Journal de connexions (utmp, wtmp, btmp)", |h| matches!(h[0], 1..=9) && h.len() >= 384 && h[1..4] == [0; 3]),
    // Version 4 ou 5, puis la taille des enregistrements ; le premier porte un chemin.
    ("Corbeille Windows XP (INFO2)", |h| h.len() > 24 && matches!(h[0], 4 | 5) && h[1..4] == [0; 3] && matches!(h[12..16], [0x20, 3, 0, 0] | [0x18, 1, 0, 0]) && h[21..23] == *b":\\"),
    // Enregistrement de version 2, dont le nom suit la partie fixe de 60 octets.
    ("Journal des modifications ($UsnJrnl)", |h| h.len() > 64 && h[4..8] == [2, 0, 0, 0] && h[2..4] == [0, 0] && h[58..60] == [60, 0]),
    // Un objet Java ou Python quelconque n'est pas un fichier de ces logiciels :
    // leurs propres noms doivent s'y lire.
    (p2p::LIMEWIRE, |h| h.starts_with(b"\xAC\xED\x00\x05") && (contient(h, b"limegroup") || contient(h, b"limewire") || contient(h, b"frostwire"))),
    (p2p::DELUGE_ETAT, |h| (h[0] == 0x80 && matches!(h.get(1), Some(2..=5)) || h.starts_with(b"(")) && contient(h, b"deluge.core.torrentmanager")),
    (p2p::KAD_NOEUDS, |h| h.starts_with(&[0, 0, 0, 0]) && h.len() > 16 && matches!(h[4], 1..=3) && h[5..8] == [0; 3]),
    // Version, empreinte marquée par eMule, puis la place de la fenêtre (structure de 44 octets).
    (p2p::PREFERENCES, |h| h[0] == 0x14 && h.len() > 21 && h[6] == 14 && h[15] == 111 && h[17..21] == [44, 0, 0, 0]),
];

/// Vérifications de la table qui supposent connue la taille du fichier : ici,
/// une autre, qui s'en passe.
const SANS_TAILLE: &[(&str, Amorce)] = &[
    (p2p::BENCODE, |h| crate::p2p::bencode::examiner(h).is_some()),
    (p2p::MET, crate::p2p::emule::verif::sans_taille),
];

/// Types à signature courte dont la vérification suffit à reconnaître le début.
const COURTS_SURS: &[&str] = &["JPEG", "Exécutable Windows (PE)", "gzip"];

impl Reperes {
    fn new() -> Reperes {
        let mut entrees: Vec<Entree> = Vec::new();
        let mut par: BTreeMap<usize, Vec<Vec<u16>>> = BTreeMap::new();
        for t in TYPES.iter().filter(|t| t.base.is_empty()) {
            let Some(carver) = carver_for(t) else { continue };
            let sigs = t.sigs.iter().map(|s| s.to_vec());
            // Signatures lointaines ; celles comptées depuis la fin sont des pieds (voir `run`).
            let deep = t.deep.iter().filter(|d| d.at >= 0).map(|d| vec![(d.at as usize, d.bytes)]);
            for parts in sigs.chain(deep) {
                let ancre = parts.iter().flat_map(|(o, b)| b.iter().enumerate().map(move |(i, &x)| (o + i, x))).find(|&(_, x)| x != 0 && x != 0xFF);
                let Some((at, byte)) = ancre else { continue };
                let n = entrees.len() as u16;
                par.entry(at).or_insert_with(|| vec![Vec::new(); 256])[byte as usize].push(n);
                let poids = parts.iter().map(|(_, b)| b.len()).sum();
                entrees.push(Entree { ftype: t, carver, parts, poids });
            }
        }
        let sans = SANS_SIGNATURE.iter().filter_map(|&(n, a)| by_name(n).and_then(|t| Some((t, carver_for(t)?, a)))).collect();
        Reperes { entrees, ancres: par.into_iter().collect(), sans }
    }

    /// Formats dont l'en-tête est à `h` : la signature la plus longue d'abord
    /// (un CR3 est aussi un MP4, un CR2 un TIFF) ; à égalité, l'ordre de la table.
    pub fn candidats(&self, h: &[u8], out: &mut Vec<Candidat>) {
        out.clear();
        let mut sample: Option<Sample> = None;
        for (at, table) in &self.ancres {
            let Some(&b) = h.get(*at) else { break };
            for &n in &table[b as usize] {
                let e = &self.entrees[n as usize];
                if !e.parts.iter().all(|(o, b)| h.get(*o..).is_some_and(|x| x.starts_with(b))) {
                    continue;
                }
                let court = &h[..h.len().min(HEAD)];
                let bon = match SANS_TAILLE.iter().find(|(n, _)| *n == e.ftype.name) {
                    Some((_, f)) => f(court),
                    None => e.ftype.check.is_none_or(|f| f(sample.get_or_insert_with(|| Sample::new(court, "")))),
                };
                if !bon {
                    continue;
                }
                match out.iter_mut().find(|c| std::ptr::eq(c.ftype, e.ftype)) {
                    Some(c) => c.poids = c.poids.max(e.poids),
                    None => out.push(Candidat { ftype: e.ftype, carver: e.carver, poids: e.poids }),
                }
            }
        }
        if out.is_empty() && h.len() >= 32 {
            let c = &h[..h.len().min(HEAD)];
            // Leur vérification de la table, sauf si elle exige un nom, une
            // extension ou la taille du fichier.
            let sur = |t: &FileType| !t.names_with_content && !matches!(t.name, "LZMA" | "Journal des modifications ($UsnJrnl)" | p2p::KAD_NOEUDS | p2p::PREFERENCES);
            out.extend(self.sans.iter().filter(|(t, _, a)| a(c) && (!sur(t) || t.check.is_none_or(|f| f(&Sample::new(c, ""))))).map(|&(ftype, carver, _)| Candidat { ftype, carver, poids: 0 }));
        }
        out.sort_by_key(|c| (std::cmp::Reverse(c.poids), rang(c.ftype)));
    }

    /// Un autre fichier commence-t-il sûrement ici ? (Signature d'au moins
    /// quatre octets, ou vérifiée.) `flux` : les flux vidéo nus comptent aussi.
    pub fn debut(&self, h: &[u8], flux: bool) -> bool {
        let mut out = Vec::new();
        self.candidats(h, &mut out);
        out.iter().any(|c| (c.poids >= 4 || COURTS_SURS.contains(&c.ftype.name)) && (flux || !c.ftype.name.starts_with("Flux vidéo") && c.ftype.name != "MPEG"))
    }
}

/// Place d'un type dans la table.
fn rang(t: &'static FileType) -> usize {
    TYPES.iter().position(|x| std::ptr::eq(x, t)).unwrap_or(usize::MAX)
}

pub(super) fn reperes() -> &'static Reperes {
    static R: OnceLock<Reperes> = OnceLock::new();
    R.get_or_init(Reperes::new)
}

/// Vrai si `t` se cherche sans signature.
pub(super) fn sans_signature(t: &FileType) -> bool {
    SANS_SIGNATURE.iter().any(|(n, _)| *n == t.name)
}

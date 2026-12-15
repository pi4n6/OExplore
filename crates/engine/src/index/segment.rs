//! Segment d'index : un fichier, écrit d'un coup et jamais modifié ensuite.
//!
//! Un segment porte une suite de documents consécutifs (numéros `premier` à
//! `premier + n - 1`), leur texte compressé, et pour chaque mot la liste des
//! documents où il paraît, avec ses positions. Disposition du fichier :
//!
//! ```text
//! « VSTGIDX1 », version (u32), réservé (u32)
//! textes       textes compressés (LZ4, taille en tête), bout à bout
//! documents    un enregistrement par document (voir `DocEntry`)
//! listes       pour chaque mot, dans l'ordre des mots : pour chaque document,
//!              écart au précédent, nombre d'occurrences, écarts des positions
//! dictionnaire mots triés par blocs de 32, chaque mot écrit après la partie
//!              commune avec le précédent : nombre de documents, place et
//!              longueur de sa liste
//! sommaire     premier mot de chaque bloc et place du bloc
//! pied         places et longueurs des parties (13 × u64), « VSTGIDX1 »
//! ```
//!
//! Les nombres sont des entiers variables (7 bits par octet, poids faible
//! d'abord), sauf l'en-tête et le pied. Le sommaire et la table des documents
//! sont chargés à l'ouverture ; un bloc du dictionnaire, une liste ou un texte
//! sont lus à la demande, à leur place dans le fichier.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use super::mots::MAX_WORD;

pub const MAGIC: &[u8; 8] = b"VSTGIDX1";
pub const VERSION: u32 = 1;
/// Mots par bloc du dictionnaire.
const BLOC: usize = 32;
/// Octets du dictionnaire lus d'un coup quand il est parcouru en entier.
const PAQUET: u64 = 4 << 20;
/// Place réservée pour un mot du dictionnaire (il peut être plus long).
const MAX_MOT_DICO: usize = 128;
/// Taille du pied : 13 nombres et la signature.
const PIED: usize = 13 * 8 + 8;

// ------------------------------------------------------------ entiers variables

pub(crate) fn put(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Lecture d'entiers variables dans un tampon ; `None` à la fin ou sur un
/// nombre mal formé (fichier abîmé).
pub(crate) struct Lecteur<'a> {
    pub b: &'a [u8],
    pub p: usize,
}

impl<'a> Lecteur<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Lecteur { b, p: 0 }
    }
    pub fn fini(&self) -> bool {
        self.p >= self.b.len()
    }
    pub fn n(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *self.b.get(self.p)?;
            self.p += 1;
            v |= ((c & 0x7F) as u64) << shift;
            if c & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    pub fn octets(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
}

// ------------------------------------------------------------ documents

/// Un document du segment : le texte d'une partie d'un fichier (le fichier
/// entier, une page de PDF, un message d'une boîte…).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocEntry {
    pub id: u32,
    /// Ce que le document est dans son fichier ; vide : le fichier entier.
    pub partie: String,
    /// Empreinte de ce qui a été lu pour le produire (dédoublonnage).
    pub source: [u8; 32],
    /// Place du texte compressé, depuis le début de la partie « textes ».
    pub texte_pos: u64,
    pub texte_comp: u64,
    /// Longueur du texte, en octets UTF-8.
    pub texte_len: u64,
    pub mots: u64,
}

/// Un document prêt à entrer dans un segment : son texte, découpé.
pub struct Prepare {
    pub partie: String,
    pub source: [u8; 32],
    pub texte: String,
    /// Mots indexés, avec leurs positions croissantes.
    pub termes: Vec<(String, Vec<u32>)>,
    pub mots: u64,
}

impl Prepare {
    /// Découpe le texte : mots, positions. Les mots démesurés comptent pour
    /// une position mais ne sont pas indexés.
    pub fn new(partie: String, source: [u8; 32], texte: String) -> Prepare {
        let mut map: HashMap<String, Vec<u32>> = HashMap::new();
        let mut n = 0u64;
        for (pos, m) in super::mots::mots(&texte).enumerate() {
            n = pos as u64 + 1;
            if m.forme.len() > MAX_WORD || pos > u32::MAX as usize {
                continue;
            }
            map.entry(m.forme).or_default().push(pos as u32);
        }
        let termes = map.into_iter().collect();
        Prepare { partie, source, texte, termes, mots: n }
    }

    /// Mémoire occupée, à peu près.
    pub fn taille(&self) -> usize {
        self.texte.len() + self.termes.iter().map(|(t, p)| t.len() + 4 * p.len() + 48).sum::<usize>()
    }
}

// ------------------------------------------------------------ écriture

struct Liste {
    /// Dernier document ajouté, pour l'écart suivant.
    dernier: Option<u32>,
    docs: u32,
    octets: Vec<u8>,
}

/// Segment en cours de remplissage, en mémoire.
pub struct Ecrivain {
    premier: u32,
    docs: Vec<DocEntry>,
    textes: Vec<u8>,
    listes: HashMap<Box<str>, Liste>,
    memoire: usize,
}

impl Ecrivain {
    pub fn new(premier: u32) -> Ecrivain {
        Ecrivain { premier, docs: Vec::new(), textes: Vec::new(), listes: HashMap::new(), memoire: 0 }
    }

    pub fn vide(&self) -> bool {
        self.docs.is_empty()
    }

    /// Numéro que recevra le prochain document.
    pub fn suivant(&self) -> u32 {
        self.premier + self.docs.len() as u32
    }

    /// Mémoire occupée, à peu près.
    pub fn memoire(&self) -> usize {
        self.memoire
    }

    /// Donne `source` aux documents `ids` encore dans ce segment (l'empreinte
    /// d'un fichier lu au fil n'est connue qu'une fois lu en entier).
    pub fn fixer_source(&mut self, ids: &[u32], source: [u8; 32]) {
        for &id in ids {
            if let Some(d) = id.checked_sub(self.premier).and_then(|i| self.docs.get_mut(i as usize)) {
                d.source = source;
            }
        }
    }

    /// Ajoute un document ; rend son numéro.
    pub fn ajouter(&mut self, d: Prepare) -> u32 {
        let id = self.suivant();
        let comp = lz4_flex::block::compress_prepend_size(d.texte.as_bytes());
        let entry = DocEntry {
            id,
            partie: d.partie,
            source: d.source,
            texte_pos: self.textes.len() as u64,
            texte_comp: comp.len() as u64,
            texte_len: d.texte.len() as u64,
            mots: d.mots,
        };
        self.textes.extend_from_slice(&comp);
        self.memoire += comp.len() + entry.partie.len() + 96;
        self.docs.push(entry);
        for (terme, positions) in d.termes {
            if positions.is_empty() {
                continue;
            }
            let neuf = !self.listes.contains_key(terme.as_str());
            if neuf {
                self.memoire += terme.len() + 64;
            }
            let l = self.listes.entry(terme.into_boxed_str()).or_insert_with(|| Liste { dernier: None, docs: 0, octets: Vec::new() });
            let avant = l.octets.len();
            put(&mut l.octets, (id - l.dernier.map_or(self.premier, |p| p + 1)) as u64);
            put(&mut l.octets, positions.len() as u64);
            let mut prec = 0u32;
            for p in positions {
                put(&mut l.octets, (p - prec) as u64);
                prec = p;
            }
            l.dernier = Some(id);
            l.docs += 1;
            self.memoire += l.octets.len() - avant;
        }
        id
    }

    /// Écrit le segment dans `dossier`, sous le nom `segment-<SHA-256>.seg`
    /// (seize premiers chiffres) ; rend le segment ouvert en lecture et le
    /// SHA-256 complet du fichier. Le fichier est d'abord écrit sous un nom
    /// provisoire, puis renommé.
    pub fn ecrire(self, dossier: &Path) -> io::Result<(Segment, String)> {
        std::fs::create_dir_all(crate::hash::long_path(dossier))?;
        // Nom provisoire neuf : un fichier ou un lien déjà là, à ce nom, n'est
        // jamais repris (ni écrasé, ni suivi) ; le numéro suivant est essayé.
        let mut essais = 0;
        let (provisoire, fichier) = loop {
            let p = dossier.join(format!("segment-{}-{}.tmp", std::process::id(), PROVISOIRE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            match crate::hash::create_new(&p) {
                Ok(f) => break (p, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && essais < 64 => essais += 1,
                Err(e) => return Err(e),
            }
        };
        let mut f = Hache { w: BufWriter::with_capacity(1 << 20, fichier), h: Sha256::new(), n: 0 };
        let r = (|| -> io::Result<()> {
            f.write_all(MAGIC)?;
            f.write_all(&VERSION.to_le_bytes())?;
            f.write_all(&0u32.to_le_bytes())?;
            let textes = (f.n, self.textes.len() as u64);
            f.write_all(&self.textes)?;
            let mut docs = Vec::new();
            for d in &self.docs {
                put(&mut docs, d.texte_pos);
                put(&mut docs, d.texte_comp);
                put(&mut docs, d.texte_len);
                put(&mut docs, d.mots);
                docs.extend_from_slice(&d.source);
                put(&mut docs, d.partie.len() as u64);
                docs.extend_from_slice(d.partie.as_bytes());
            }
            let docs_pos = (f.n, docs.len() as u64);
            f.write_all(&docs)?;
            drop(docs);
            // Listes, dans l'ordre des mots.
            let mut termes: Vec<(&str, &Liste)> = self.listes.iter().map(|(t, l)| (&**t, l)).collect();
            termes.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let listes_pos = f.n;
            let mut places = Vec::with_capacity(termes.len());
            for (_, l) in &termes {
                places.push((f.n - listes_pos, l.octets.len() as u64));
                f.write_all(&l.octets)?;
            }
            let listes = (listes_pos, f.n - listes_pos);
            // Dictionnaire et sommaire.
            let mut dico = Vec::new();
            let mut sommaire = Vec::new();
            let mut prec: &[u8] = b"";
            for (i, ((t, l), (pos, len))) in termes.iter().zip(&places).enumerate() {
                let t = t.as_bytes();
                if i % BLOC == 0 {
                    put(&mut sommaire, t.len() as u64);
                    sommaire.extend_from_slice(t);
                    put(&mut sommaire, dico.len() as u64);
                    prec = b"";
                }
                let commun = prec.iter().zip(t).take_while(|(a, b)| a == b).count();
                put(&mut dico, commun as u64);
                put(&mut dico, (t.len() - commun) as u64);
                dico.extend_from_slice(&t[commun..]);
                put(&mut dico, l.docs as u64);
                put(&mut dico, *pos);
                put(&mut dico, *len);
                prec = t;
            }
            let dico_pos = (f.n, dico.len() as u64);
            f.write_all(&dico)?;
            let sommaire_pos = (f.n, sommaire.len() as u64);
            f.write_all(&sommaire)?;
            for v in [textes.0, textes.1, docs_pos.0, docs_pos.1, listes.0, listes.1, dico_pos.0, dico_pos.1, sommaire_pos.0, sommaire_pos.1, self.premier as u64, self.docs.len() as u64, termes.len() as u64] {
                f.write_all(&v.to_le_bytes())?;
            }
            f.write_all(MAGIC)?;
            f.w.flush()?;
            f.w.get_ref().sync_all()
        })();
        if let Err(e) = r {
            let _ = std::fs::remove_file(crate::hash::long_path(&provisoire));
            return Err(e);
        }
        let sha = hex(&f.h.finalize());
        drop(f.w);
        let path = dossier.join(nom(&sha));
        if let Err(e) = std::fs::rename(crate::hash::long_path(&provisoire), crate::hash::long_path(&path)) {
            let _ = std::fs::remove_file(crate::hash::long_path(&provisoire));
            return Err(e);
        }
        Ok((Segment::open(&path)?, sha))
    }
}

static PROVISOIRE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Nom du fichier d'un segment, d'après son SHA-256.
pub fn nom(sha: &str) -> String {
    format!("segment-{}.seg", &sha[..16.min(sha.len())])
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Écriture qui compte et hache ce qui passe.
struct Hache {
    w: BufWriter<File>,
    h: Sha256,
    n: u64,
}

impl Write for Hache {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.w.write(buf)?;
        self.h.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

// ------------------------------------------------------------ lecture

/// Lecture à une position, sans déplacer de curseur partagé.
fn lire_a(f: &File, pos: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(f, &mut buf[done..], pos + done as u64)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(f, &mut buf[done..], pos + done as u64)?;
        #[cfg(not(any(unix, windows)))]
        let n = {
            let _ = (f, pos);
            return Err(io::Error::other(tr!("lecture positionnée indisponible sur ce système", "positioned reading unavailable on this system")));
        };
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("segment d'index tronqué", "truncated index segment")));
        }
        done += n;
    }
    Ok(())
}

fn abime(quoi: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, trf!("segment d'index abîmé ({quoi})", "damaged index segment ({quoi})"))
}

/// Ce qu'un parcours du dictionnaire retient : `vrai` pour un mot (sa forme) à garder.
pub type Garde<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Un mot du dictionnaire : sa liste.
#[derive(Clone, Copy, Debug)]
pub struct Entree {
    pub docs: u32,
    pub pos: u64,
    pub len: u64,
}

/// Un segment ouvert en lecture.
pub struct Segment {
    pub path: PathBuf,
    file: File,
    pub premier: u32,
    pub docs: Vec<DocEntry>,
    pub termes: u64,
    pub octets: u64,
    textes: (u64, u64),
    listes: (u64, u64),
    dico: (u64, u64),
    /// Premier mot de chaque bloc, et place du bloc dans le dictionnaire.
    sommaire: Vec<(Box<[u8]>, u64)>,
}

impl Segment {
    pub fn open(path: &Path) -> io::Result<Segment> {
        let file = File::open(crate::hash::long_path(path))?;
        let octets = file.metadata()?.len();
        if octets < (16 + PIED) as u64 {
            return Err(abime(tr!("trop court", "too short")));
        }
        let mut pied = vec![0u8; PIED];
        lire_a(&file, octets - PIED as u64, &mut pied)?;
        if &pied[PIED - 8..] != MAGIC {
            return Err(abime(tr!("signature de fin absente", "end signature missing")));
        }
        let mut tete = [0u8; 16];
        lire_a(&file, 0, &mut tete)?;
        if &tete[..8] != MAGIC {
            return Err(abime(tr!("signature absente", "signature missing")));
        }
        let version = u32::from_le_bytes([tete[8], tete[9], tete[10], tete[11]]);
        if version != VERSION {
            return Err(io::Error::new(io::ErrorKind::InvalidData, trf!("segment d'index au format {version}, inconnu de cette version d'OExplore", "index segment in format {version}, unknown to this version of OExplore")));
        }
        let v: Vec<u64> = pied[..13 * 8].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8]))).collect();
        let part = |i: usize| -> io::Result<(u64, u64)> {
            let (pos, len) = (v[2 * i], v[2 * i + 1]);
            if pos.checked_add(len).is_none_or(|e| e > octets - PIED as u64) || pos < 16 {
                return Err(abime(tr!("partie hors du fichier", "part outside the file")));
            }
            Ok((pos, len))
        };
        let (textes, docs_pos, listes, dico, sommaire_pos) = (part(0)?, part(1)?, part(2)?, part(3)?, part(4)?);
        let premier = u32::try_from(v[10]).map_err(|_| abime(tr!("premier document", "first document")))?;
        let ndocs = v[11];
        if ndocs > u32::MAX as u64 || premier as u64 + ndocs > u32::MAX as u64 {
            return Err(abime(tr!("nombre de documents", "number of documents")));
        }
        crate::limits::reserve(docs_pos.1 + sommaire_pos.1)?;
        let mut buf = vec![0u8; docs_pos.1 as usize];
        lire_a(&file, docs_pos.0, &mut buf)?;
        let mut r = Lecteur::new(&buf);
        let mut docs = Vec::with_capacity(ndocs.min(1 << 24) as usize);
        for i in 0..ndocs {
            let mut lire = || -> Option<DocEntry> {
                let (texte_pos, texte_comp, texte_len, mots) = (r.n()?, r.n()?, r.n()?, r.n()?);
                let source: [u8; 32] = r.octets(32)?.try_into().ok()?;
                let n = r.n()? as usize;
                let partie = String::from_utf8_lossy(r.octets(n)?).into_owned();
                Some(DocEntry { id: premier + i as u32, partie, source, texte_pos, texte_comp, texte_len, mots })
            };
            let d = lire().ok_or_else(|| abime(tr!("table des documents", "document table")))?;
            if d.texte_pos.checked_add(d.texte_comp).is_none_or(|e| e > textes.1) {
                return Err(abime(tr!("texte hors de sa partie", "text outside its part")));
            }
            docs.push(d);
        }
        let mut buf = vec![0u8; sommaire_pos.1 as usize];
        lire_a(&file, sommaire_pos.0, &mut buf)?;
        let mut r = Lecteur::new(&buf);
        let mut sommaire = Vec::new();
        while !r.fini() {
            let mut lire = || -> Option<(Box<[u8]>, u64)> {
                let n = r.n()? as usize;
                let t: Box<[u8]> = r.octets(n)?.into();
                Some((t, r.n()?))
            };
            let e = lire().ok_or_else(|| abime(tr!("sommaire", "summary")))?;
            if e.1 > dico.1 {
                return Err(abime(tr!("sommaire", "summary")));
            }
            sommaire.push(e);
        }
        Ok(Segment { path: path.to_path_buf(), file, premier, docs, termes: v[12], octets, textes, listes, dico, sommaire })
    }

    pub fn contient(&self, id: u32) -> bool {
        id >= self.premier && ((id - self.premier) as usize) < self.docs.len()
    }

    pub fn doc(&self, id: u32) -> Option<&DocEntry> {
        if self.contient(id) {
            self.docs.get((id - self.premier) as usize)
        } else {
            None
        }
    }

    /// Texte d'un document du segment.
    pub fn texte(&self, id: u32) -> io::Result<String> {
        let d = self.doc(id).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, tr!("document absent du segment", "document missing from the segment")))?;
        crate::limits::reserve(d.texte_comp + d.texte_len)?;
        let mut buf = vec![0u8; d.texte_comp as usize];
        lire_a(&self.file, self.textes.0 + d.texte_pos, &mut buf)?;
        let brut = lz4_flex::block::decompress_size_prepended(&buf).map_err(|_| abime(tr!("texte compressé", "compressed text")))?;
        String::from_utf8(brut).map_err(|_| abime("texte"))
    }

    /// Mots d'un bloc du dictionnaire (ses octets `buf`), dans l'ordre :
    /// `f(mot, liste)`.
    fn decoder_bloc(&self, buf: &[u8], f: &mut dyn FnMut(&[u8], Entree)) -> io::Result<()> {
        let mut r = Lecteur::new(buf);
        let mut t: Vec<u8> = Vec::with_capacity(MAX_MOT_DICO);
        while !r.fini() {
            let mut lire = || -> Option<Entree> {
                let commun = r.n()? as usize;
                let n = r.n()? as usize;
                if commun > t.len() {
                    return None;
                }
                t.truncate(commun);
                t.extend_from_slice(r.octets(n)?);
                Some(Entree { docs: r.n()? as u32, pos: r.n()?, len: r.n()? })
            };
            let e = lire().ok_or_else(|| abime(tr!("dictionnaire", "dictionary")))?;
            if e.pos.checked_add(e.len).is_none_or(|x| x > self.listes.1) {
                return Err(abime(tr!("liste hors de sa partie", "list outside its part")));
            }
            f(&t, e);
        }
        Ok(())
    }

    /// Octets du dictionnaire des blocs `i..j`.
    fn blocs(&self, i: usize, j: usize) -> io::Result<(u64, Vec<u8>)> {
        let Some(&(_, debut)) = self.sommaire.get(i) else { return Ok((0, Vec::new())) };
        let fin = self.sommaire.get(j).map_or(self.dico.1, |b| b.1);
        if fin < debut {
            return Err(abime(tr!("dictionnaire", "dictionary")));
        }
        crate::limits::reserve(fin - debut)?;
        let mut buf = vec![0u8; (fin - debut) as usize];
        lire_a(&self.file, self.dico.0 + debut, &mut buf)?;
        Ok((debut, buf))
    }

    /// Bloc du dictionnaire de rang `i` : ses mots et leurs listes.
    fn bloc(&self, i: usize) -> io::Result<Vec<(Vec<u8>, Entree)>> {
        let (_, buf) = self.blocs(i, i + 1)?;
        let mut out: Vec<(Vec<u8>, Entree)> = Vec::with_capacity(BLOC);
        self.decoder_bloc(&buf, &mut |t, e| out.push((t.to_vec(), e)))?;
        Ok(out)
    }

    /// Rang du bloc où chercher `t` : le dernier dont le premier mot ne le dépasse pas.
    fn bloc_de(&self, t: &[u8]) -> Option<usize> {
        let n = self.sommaire.partition_point(|b| &*b.0 <= t);
        n.checked_sub(1)
    }

    /// Le mot exact.
    pub fn chercher(&self, t: &str) -> io::Result<Option<Entree>> {
        let Some(i) = self.bloc_de(t.as_bytes()) else { return Ok(None) };
        Ok(self.bloc(i)?.into_iter().find(|(m, _)| m == t.as_bytes()).map(|(_, e)| e))
    }

    /// Listes des mots qui commencent par `p`.
    pub fn prefixe(&self, p: &str) -> io::Result<Vec<Entree>> {
        let p = p.as_bytes();
        let mut i = self.bloc_de(p).unwrap_or(0);
        let mut out = Vec::new();
        while i < self.sommaire.len() {
            let mut fini = false;
            for (m, e) in self.bloc(i)? {
                if m.starts_with(p) {
                    out.push(e);
                } else if m.as_slice() > p {
                    fini = true;
                    break;
                }
            }
            if fini {
                break;
            }
            i += 1;
        }
        Ok(out)
    }

    /// Tout le dictionnaire parcouru une fois : pour chaque garde, les listes
    /// des mots qu'elle retient. Lu par paquets de blocs ; `cancel` l'arrête
    /// (erreur `Interrupted`).
    pub fn filtrer(&self, gardes: &[Garde<'_>], cancel: &AtomicBool) -> io::Result<Vec<Vec<Entree>>> {
        self.filtrer_par(None, gardes, cancel, PAQUET)
    }

    /// `filtrer`, où un mot que `avant` refuse est écarté sans passer par les
    /// gardes : `avant` doit accepter tout mot qu'une garde accepte.
    pub fn filtrer_si(&self, avant: Option<Garde<'_>>, gardes: &[Garde<'_>], cancel: &AtomicBool) -> io::Result<Vec<Vec<Entree>>> {
        self.filtrer_par(avant, gardes, cancel, PAQUET)
    }

    /// `filtrer_si`, par paquets d'environ `paquet` octets (un bloc au moins).
    fn filtrer_par(&self, avant: Option<Garde<'_>>, gardes: &[Garde<'_>], cancel: &AtomicBool, paquet: u64) -> io::Result<Vec<Vec<Entree>>> {
        let mut out: Vec<Vec<Entree>> = vec![Vec::new(); gardes.len()];
        let mut i = 0;
        while i < self.sommaire.len() {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, tr!("recherche interrompue", "search interrupted")));
            }
            let debut = self.sommaire[i].1;
            let mut j = i + 1;
            while j < self.sommaire.len() && self.sommaire[j].1.checked_sub(debut).is_some_and(|n| n <= paquet) {
                j += 1;
            }
            let (base, buf) = self.blocs(i, j)?;
            for k in i..j {
                let a = (self.sommaire[k].1 - base) as usize;
                let b = self.sommaire.get(k + 1).filter(|_| k + 1 < j).map_or(buf.len() as u64, |x| x.1.saturating_sub(base)) as usize;
                let bloc = buf.get(a..b).ok_or_else(|| abime(tr!("dictionnaire", "dictionary")))?;
                self.decoder_bloc(bloc, &mut |t, e| {
                    if avant.is_some_and(|a| !a(t)) {
                        return;
                    }
                    for (g, o) in gardes.iter().zip(out.iter_mut()) {
                        if g(t) {
                            o.push(e);
                        }
                    }
                })?;
            }
            i = j;
        }
        Ok(out)
    }

    /// Liste d'un mot : pour chaque document, le nombre d'occurrences, et
    /// leurs positions si `positions`.
    fn lire_liste(&self, e: Entree, positions: bool) -> io::Result<Vec<(u32, u32, Vec<u32>)>> {
        crate::limits::reserve(e.len)?;
        let mut buf = vec![0u8; e.len as usize];
        lire_a(&self.file, self.listes.0 + e.pos, &mut buf)?;
        let mut r = Lecteur::new(&buf);
        let mut out = Vec::with_capacity(e.docs as usize);
        let mut prec: Option<u32> = None;
        while !r.fini() {
            let mut lire = || -> Option<(u32, u32, Vec<u32>)> {
                let ecart = u32::try_from(r.n()?).ok()?;
                let id = prec.map_or(Some(self.premier), |p| p.checked_add(1))?.checked_add(ecart)?;
                let n = r.n()? as usize;
                if n > buf.len() {
                    return None;
                }
                let mut pos = Vec::with_capacity(if positions { n } else { 0 });
                let mut p = 0u32;
                for _ in 0..n {
                    p = p.checked_add(u32::try_from(r.n()?).ok()?)?;
                    if positions {
                        pos.push(p);
                    }
                }
                Some((id, n as u32, pos))
            };
            let x = lire().ok_or_else(|| abime(tr!("liste", "list")))?;
            if !self.contient(x.0) {
                return Err(abime(tr!("document hors du segment", "document outside the segment")));
            }
            prec = Some(x.0);
            out.push(x);
        }
        Ok(out)
    }

    /// Nombre d'occurrences d'un mot, document par document.
    pub fn comptes(&self, e: Entree) -> io::Result<Vec<(u32, u32)>> {
        Ok(self.lire_liste(e, false)?.into_iter().map(|(id, n, _)| (id, n)).collect())
    }

    /// Liste d'un mot : pour chaque document, ses positions.
    pub fn liste(&self, e: Entree) -> io::Result<Vec<(u32, Vec<u32>)>> {
        Ok(self.lire_liste(e, true)?.into_iter().map(|(id, _, pos)| (id, pos)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oexplore-segment-{}-{nom}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Un lien posé au nom provisoire d'un segment n'est jamais suivi : le
    /// fichier qu'il vise reste intact (audit de la quarante-cinquième passe, E3).
    #[cfg(unix)]
    #[test]
    fn lien_au_nom_provisoire_jamais_suivi() {
        let d = dossier("lien-provisoire");
        std::fs::create_dir_all(&d).unwrap();
        let victime = d.with_file_name(format!("oexplore-segment-{}-victime.dd", std::process::id()));
        std::fs::write(&victime, b"CONTENU ORIGINAL").unwrap();
        let depart = PROVISOIRE.load(std::sync::atomic::Ordering::Relaxed);
        for n in depart..depart + 40 {
            std::os::unix::fs::symlink(&victime, d.join(format!("segment-{}-{n}.tmp", std::process::id()))).unwrap();
        }
        let mut w = Ecrivain::new(0);
        w.ajouter(Prepare::new(String::new(), [7; 32], "texte indexé".into()));
        let (seg, _) = w.ecrire(&d).expect("segment écrit sous un nom libre");
        assert_eq!(std::fs::read(&victime).unwrap(), b"CONTENU ORIGINAL");
        assert!(std::fs::symlink_metadata(&seg.path).unwrap().is_file());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_file(&victime);
    }

    #[test]
    fn ecriture_puis_lecture() {
        let d = dossier("aller-retour");
        let mut w = Ecrivain::new(10);
        let a = w.ajouter(Prepare::new(String::new(), [1; 32], "Le virement de Dupont, le virement.".into()));
        let b = w.ajouter(Prepare::new("page 2".into(), [2; 32], "Rien à voir : Durand.".into()));
        // Assez de mots distincts pour plusieurs blocs du dictionnaire.
        let long: String = (0..200).map(|i| format!("mot{i:03} ")).collect();
        let c = w.ajouter(Prepare::new(String::new(), [3; 32], long));
        assert_eq!((a, b, c), (10, 11, 12));
        let (s, sha) = w.ecrire(&d).unwrap();
        assert_eq!(s.path.file_name().unwrap().to_string_lossy(), nom(&sha));
        assert_eq!(s.docs.len(), 3);
        assert_eq!(s.doc(11).unwrap().partie, "page 2");
        assert_eq!(s.texte(10).unwrap(), "Le virement de Dupont, le virement.");
        let e = s.chercher("virement").unwrap().unwrap();
        assert_eq!(s.liste(e).unwrap(), vec![(10, vec![1, 5])]);
        assert!(s.chercher("absent").unwrap().is_none());
        assert_eq!(s.liste(s.chercher("le").unwrap().unwrap()).unwrap(), vec![(10, vec![0, 4])]);
        assert_eq!(s.liste(s.chercher("mot150").unwrap().unwrap()).unwrap(), vec![(12, vec![150])]);
        assert_eq!(s.prefixe("mot1").unwrap().len(), 100);
        assert_eq!(s.prefixe("mot").unwrap().len(), 200);
        assert_eq!(s.prefixe("zzz").unwrap().len(), 0);
        // Tout le dictionnaire parcouru : plusieurs gardes d'un coup.
        let non = AtomicBool::new(false);
        let (dedans, fin): (Garde<'_>, Garde<'_>) = (&|t| t.windows(2).any(|w| w == b"15"), &|t| t.ends_with(b"ment"));
        let v = s.filtrer(&[dedans, fin], &non).unwrap();
        // mot015, mot115, mot150 à mot159 ; virement.
        assert_eq!(v[0].len(), 12);
        assert_eq!(v[1].len(), 1);
        assert_eq!(s.comptes(v[1][0]).unwrap(), vec![(10, 2)]);
        // Par petits paquets (un bloc à la fois) : même chose.
        let w = s.filtrer_par(None, &[dedans, fin], &non, 1).unwrap();
        assert_eq!((w[0].len(), w[1].len()), (12, 1));
        assert_eq!(w[0].iter().map(|e| e.pos).collect::<Vec<_>>(), v[0].iter().map(|e| e.pos).collect::<Vec<_>>());
        assert!(s.sommaire.len() > 2);
        assert!(s.filtrer(&[dedans], &AtomicBool::new(true)).is_err());
        // Relu depuis le disque : même chose.
        let s2 = Segment::open(&s.path).unwrap();
        assert_eq!(s2.docs, s.docs);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fichier_abime_refuse() {
        let d = dossier("abime");
        let mut w = Ecrivain::new(0);
        w.ajouter(Prepare::new(String::new(), [0; 32], "texte".into()));
        let (s, _) = w.ecrire(&d).unwrap();
        let bytes = std::fs::read(&s.path).unwrap();
        let n = bytes.len();
        let p = d.join("abime.seg");
        // Signature de fin, version, place d'une partie, fichier tronqué : refusés.
        for (at, x) in [(n - 1, 0xFF), (8, 0x01), (n - 112, 0x7F)] {
            let mut b = bytes.clone();
            b[at] ^= x;
            std::fs::write(&p, &b).unwrap();
            assert!(Segment::open(&p).is_err(), "octet {at}");
        }
        std::fs::write(&p, &bytes[..40]).unwrap();
        assert!(Segment::open(&p).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}

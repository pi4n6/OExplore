//! Images E01 (Expert Witness), lues par le moteur lui-même, en lecture seule :
//! première génération (E01 : EnCase 1 à 7, SMART, FTK Imager, Guymager,
//! ewfacquire) ici, seconde (Ex01, EnCase 7 et suivants) dans `ex01`, qui n'en
//! diffère que par ses sections et ses tables.
//!
//! Un E01 est une suite de segments (`.E01`, `.E02`… `.E99`, `.EAA`… `.EZZ`,
//! `.FAA`…). Chacun commence par une signature et son rang, puis enchaîne des
//! sections. Le disque y est découpé en blocs (32 Kio d'ordinaire), compressés
//! (zlib) ou non, que des tables situent. Le format contrôle tout par des
//! sommes Adler-32, et ce lecteur les vérifie toutes :
//!  - chaque bloc, à chaque lecture : un bloc altéré n'est jamais rendu pour
//!    intact, la lecture échoue et l'appelant le signale (`source::EwfSource`) ;
//!  - chaque table ; si elle est abîmée, sa copie (`table2`) est employée ;
//!  - les sections qui portent la taille du disque, les empreintes et les
//!    erreurs d'acquisition.
//!
//! Les tables ne disent pas quels blocs elles situent : seul leur ordre le dit.
//! Un segment absent ou coupé au milieu de la série décalerait donc tout ce qui
//! suit, sans que rien ne paraisse. La place du trou est connue, et sa taille
//! aussi (le nombre de blocs du disque, moins ceux qu'on a) : la suite est
//! remise à sa place. S'il y a plusieurs trous, leurs tailles ne se déduisent
//! plus, et l'image est refusée. (Les tables d'un Ex01 disent, elles, le rang de
//! leur premier bloc.)
//!
//! Ni les tables ni les segments ne restent tous en mémoire ou ouverts : une
//! image de plusieurs téraoctets a des centaines de segments, et les systèmes
//! limitent le nombre de fichiers ouverts (256 par défaut sous macOS).

mod ex01;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{bail, Context, Result};
use flate2::{Decompress, FlushDecompress, Status};

use crate::catalog::{le32, le64, Stamp, TimeBasis};
use crate::geometry::EwfVolume;
use crate::source::read_file_at;

/// Début d'un segment d'E01.
pub const SIGNATURE: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\x00";
/// Début d'un segment de la seconde génération.
pub const SIGNATURE_EX01: &[u8; 8] = b"EVF2\r\n\x81\x00";
/// Signature, un octet à 1, rang du segment (2 octets), deux octets nuls.
const FILE_HEADER: u64 = 13;
/// Descripteur de section : nom, position de la suivante, taille, somme.
const DESCRIPTOR: u64 = 76;
/// En-tête d'une table : nombre de blocs, décalage de base, somme.
const TABLE_HEADER: u64 = 24;
/// En-tête de la section error2 : nombre d'entrées, 512 octets, somme.
const ERRORS_HEADER: usize = 520;

/// Segments ouverts en même temps, au plus.
const OPEN_MAX: usize = 32;
/// Tables gardées en mémoire (64 Kio pièce d'ordinaire).
const TABLES_MAX: usize = 32;
/// Blocs décompressés gardés en mémoire, en nombre.
const CHUNKS_MAX: u64 = 512;
/// Blocs décompressés gardés en mémoire, en octets.
const CHUNKS_BYTES: u64 = 16 << 20;
/// Bloc le plus grand admis (ewfacquire : 32 768 secteurs).
const CHUNK_MAX: u64 = 128 << 20;
/// Sections lues au plus dans un segment (une image forgée n'en a pas de fin).
const SECTIONS_MAX: usize = 1 << 20;
/// Section lue en entier au plus (en-têtes, erreurs d'acquisition).
const SECTION_BYTES_MAX: u64 = 64 << 20;

fn adler32(b: &[u8]) -> u32 {
    simd_adler32::adler32(&b)
}

/// Les `n` premiers octets de `d` sont-ils conformes à la somme qui les suit ?
fn checked(d: &[u8], n: usize) -> bool {
    d.len().checked_sub(4).is_some_and(|max| n <= max) && adler32(&d[..n]) == le32(d, n)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn name_of(p: &Path) -> String {
    p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
}

fn bad(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

// ------------------------------------------------------- fichiers de la série

/// Génération de l'image, et rang du segment, écrits dans son en-tête ; `None`
/// si ce n'en est pas un.
fn segment_number(path: &Path) -> Option<(Generation, u32)> {
    let mut h = Vec::new();
    File::open(path).ok()?.take(32).read_to_end(&mut h).ok()?;
    if h.starts_with(SIGNATURE) && h.len() >= FILE_HEADER as usize {
        Some((Generation::First, u16::from_le_bytes([h[9], h[10]]) as u32))
    } else if h.starts_with(SIGNATURE_EX01) && h.len() == 32 {
        Some((Generation::Second, le32(&h, 12)))
    } else {
        None
    }
}

/// Fichiers voisins de `path` qui portent un nom de segment de la même série :
/// `.E01`, `.E02`… (`.E100` et la suite chez FTK Imager et Guymager), `.EAA` à
/// `.EZZ`, puis `.FAA` à `.ZZZ` ; pour un Ex01, `.Ex01` à `.Ex99`, `.ExAA` à
/// `.ExZZ`, puis `.EyAA` à `.EzZZ`. Au-delà de la première lettre, le nom ne
/// suffit plus (`.PDF`, `.TXT`) : le fichier doit être un segment.
pub(crate) fn series(path: &Path) -> Vec<PathBuf> {
    let split = |name: &str| name.rsplit_once('.').map(|(s, e)| (s.to_string(), e.to_ascii_uppercase()));
    let Some((stem, chosen)) = path.file_name().and_then(|n| n.to_str()).and_then(split) else { return Vec::new() };
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut found: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (s, ext) = split(&name)?;
            (s == stem).then(|| (ext, path.with_file_name(&name)))
        })
        .collect();
    // Un Ex01 : sa lettre « x » fixe est mise de côté, la suite se nomme pareil.
    let (chosen, second) = match chosen.strip_prefix("EX").filter(|e| e.len() == 2) {
        Some(end) => (format!("X{end}"), true),
        None => match chosen.strip_prefix('E').filter(|e| e.len() == 3 && e.starts_with(['Y', 'Z'])) {
            Some(end) => (end.to_string(), true),
            None => (chosen, false),
        },
    };
    if second {
        found.retain_mut(|(ext, _)| {
            let end = ext.strip_prefix('E').filter(|e| e.len() == 3).map(str::to_string);
            end.map(|e| *ext = e).is_some()
        });
    }
    let numbered = |ext: &str| ext.len() >= 3 && ext.as_bytes()[0].is_ascii_uppercase() && ext[1..].bytes().all(|c| c.is_ascii_digit());
    let lettered = |ext: &str| ext.len() == 3 && ext.bytes().all(|c| c.is_ascii_uppercase());
    // Lettre de la série : celle du premier segment (`E`, ou `S` pour SMART).
    let base = if numbered(&chosen) {
        chosen.as_bytes()[0]
    } else if lettered(&chosen) {
        let own = chosen.as_bytes()[0];
        let first = |b: &u8| found.iter().any(|(e, _)| e.as_bytes() == [*b, b'0', b'1']);
        [own, b'E', b'S', b'X'].into_iter().filter(|b| *b <= own).find(first).unwrap_or(own)
    } else {
        return Vec::new();
    };
    found.retain(|(ext, p)| {
        let b = ext.as_bytes();
        (numbered(ext) && b[0] == base) || (lettered(ext) && (b[0] == base || (b[0] > base && segment_number(p).is_some())))
    });
    let mut out: Vec<PathBuf> = found.into_iter().map(|f| f.1).collect();
    out.sort();
    out
}

/// Les derniers éléments employés, du plus ancien au plus récent.
struct Recent<V> {
    items: Vec<(u64, V)>,
    max: usize,
}

impl<V: Clone> Recent<V> {
    fn new(max: usize) -> Mutex<Recent<V>> {
        Mutex::new(Recent { items: Vec::new(), max: max.max(1) })
    }
    fn get(&mut self, key: u64) -> Option<V> {
        let i = self.items.iter().rposition(|x| x.0 == key)?;
        let item = self.items.remove(i);
        let v = item.1.clone();
        self.items.push(item);
        Some(v)
    }
    fn put(&mut self, key: u64, v: V) {
        self.items.retain(|x| x.0 != key);
        if self.items.len() >= self.max {
            self.items.remove(0);
        }
        self.items.push((key, v));
    }
}

/// Segments de la série, ouverts à la demande et refermés quand il y en a trop.
struct Segments {
    /// Chemin, et taille relevée à l'ouverture de l'image.
    files: Vec<(PathBuf, u64)>,
    open: Mutex<Recent<Arc<File>>>,
}

impl Segments {
    fn file(&self, i: usize) -> io::Result<Arc<File>> {
        if let Some(f) = lock(&self.open).get(i as u64) {
            return Ok(f);
        }
        let (path, len) = &self.files[i];
        let f = Arc::new(File::open(path)?);
        // Rouvert plus tard, ce doit être le même fichier : un segment qui a
        // changé de taille entre-temps n'est plus celui de la preuve ouverte.
        let now = f.metadata()?.len();
        if now != *len {
            return Err(bad(trf!("{} a changé de taille depuis l'ouverture : {len} octets, puis {now}", "{} changed size since it was opened: {len} bytes, then {now}", path.display())));
        }
        lock(&self.open).put(i as u64, f.clone());
        Ok(f)
    }

    /// Lit `len` octets, ou échoue.
    fn read(&self, i: usize, at: u64, len: usize) -> io::Result<Vec<u8>> {
        let v = self.read_up_to(i, at, len)?;
        if v.len() < len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, trf!("{} : fin du fichier atteinte à l'octet {}", "{}: end of file reached at byte {}", name_of(&self.files[i].0), at + v.len() as u64)));
        }
        Ok(v)
    }

    /// Lit `len` octets, ou moins si le fichier finit avant.
    fn read_up_to(&self, i: usize, at: u64, len: usize) -> io::Result<Vec<u8>> {
        let len = len.min(self.files[i].1.saturating_sub(at).min(usize::MAX as u64) as usize);
        crate::limits::reserve(len as u64)?;
        let f = self.file(i)?;
        let mut v = vec![0u8; len];
        let mut done = 0;
        while done < len {
            match read_file_at(&f, at + done as u64, &mut v[done..]) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        v.truncate(done);
        Ok(v)
    }
}

// --------------------------------------------------------------------- blocs

/// Les deux générations du format.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Generation {
    First,
    Second,
}

/// Une table : les blocs qu'elle situe, et où elle se trouve.
struct Group {
    /// Rang de son premier bloc dans le disque.
    first: u64,
    count: u32,
    segment: usize,
    /// Position du segment à laquelle s'ajoutent les décalages de la table (E01).
    base: u64,
    /// La section « table » elle-même : son dernier bloc finit où elle commence,
    /// ou où elle finit quand elle contient les blocs (SMART).
    section: Range<u64>,
    /// Ses décalages, et ceux de sa copie.
    entries: u64,
    mirror: Option<u64>,
}

/// Où est un bloc dans son segment, et sous quelle forme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stored {
    at: u64,
    /// Octets à lire, au plus : rien ne dit exactement où finit un bloc d'E01.
    len: u64,
    form: Form,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Zlib,
    /// Permis dans un Ex01.
    Bzip2,
    /// Données telles quelles, suivies de leur somme Adler-32.
    Summed,
    /// Données telles quelles, sans somme : rien ne permet de les contrôler (Ex01).
    Bare,
    /// Bloc fait d'un même motif de 8 octets, que la table porte elle-même (Ex01).
    Pattern([u8; 8]),
}

/// Contenu d'une table, tel qu'écrit.
enum Table {
    /// E01 : décalages sur 31 bits, et le bit fort pour un bloc compressé. À
    /// partir de l'entrée `wide`, ils occupent 32 bits et les blocs ne sont pas
    /// compressés : EnCase 6.7 écrit ainsi les segments de plus de 2 Gio.
    First { raw: Vec<u32>, wide: usize },
    /// Ex01 : place, taille et forme de chaque bloc, s'il peut être contrôlé.
    Second(Vec<Option<Stored>>),
}

impl Table {
    fn first(raw: Vec<u32>) -> Table {
        const LOW: u32 = 0x7FFF_FFFF;
        // Le décalage repart de zéro sur 31 bits, mais avance d'un bloc sur 32.
        let next = |w: &[u32]| w[1].checked_sub(w[0] & LOW).is_some_and(|step| step as u64 <= 2 * CHUNK_MAX);
        let wide = raw.windows(2).position(|w| w[1] & LOW < w[0] & LOW && next(w)).map_or(raw.len(), |i| i + 1);
        Table::First { raw, wide }
    }

    /// Place du bloc `i` de la table `group`.
    fn stored(&self, group: &Group, i: usize) -> Option<Stored> {
        let (raw, wide) = match self {
            Table::First { raw, wide } => (raw, *wide),
            Table::Second(entries) => return entries.get(i).copied().flatten(),
        };
        let place = |i: usize| raw.get(i).map(|&v| group.base.saturating_add(if i < wide { v & 0x7FFF_FFFF } else { v } as u64));
        let at = place(i)?;
        let end = match place(i + 1) {
            Some(next) => next,
            // Rien ne dit où finit le dernier bloc d'une table, sinon ce qui le suit.
            None if at < group.section.start => group.section.start,
            None => group.section.end,
        };
        let compressed = i < wide && raw[i] >> 31 == 1;
        Some(Stored { at, len: end.saturating_sub(at), form: if compressed { Form::Zlib } else { Form::Summed } })
    }
}

/// Les blocs d'une image E01.
pub struct Reader {
    segments: Segments,
    groups: Vec<Group>,
    chunk: u64,
    len: u64,
    generation: Generation,
    /// SMART (EWF-S01) ne contrôle pas les décalages de ses tables.
    smart: bool,
    /// Un Ex01 dit dans son en-tête comment ses blocs sont compressés.
    bzip2: bool,
    tables: Mutex<Recent<Arc<Table>>>,
    chunks: Mutex<Recent<Arc<Vec<u8>>>>,
}

thread_local! {
    /// Décompresseur du fil, réemployé d'un bloc à l'autre.
    static INFLATE: std::cell::RefCell<Decompress> = std::cell::RefCell::new(Decompress::new(true));
}

/// Décompresse un bloc zlib dans `out`. Rend le nombre d'octets produits, si
/// le flux va à son terme et que sa somme Adler-32 est juste.
fn inflate(stored: &[u8], out: &mut [u8]) -> Option<usize> {
    INFLATE.with(|d| {
        let mut d = d.borrow_mut();
        d.reset(true);
        // Le tampon a la taille d'un bloc : un flux qui n'est pas fini quand il
        // est plein n'est pas un bloc de cette image.
        match d.decompress(stored, out, FlushDecompress::Finish) {
            Ok(Status::StreamEnd) => Some(d.total_out() as usize),
            _ => None,
        }
    })
}

impl Reader {
    pub fn total_size(&self) -> u64 {
        self.len
    }
    pub fn chunk_size(&self) -> u64 {
        self.chunk
    }

    /// Lit au plus `buf.len()` octets à `offset`. Échoue si l'un des blocs
    /// touchés est absent, illisible, ou ne répond pas à sa somme de contrôle.
    pub fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let want = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
        let mut done = 0;
        while done < want {
            let pos = offset + done as u64;
            let (index, within) = (pos / self.chunk, (pos % self.chunk) as usize);
            let size = self.chunk_len(index);
            let n = (size - within).min(want - done);
            let part = &mut buf[done..done + n];
            if n == size {
                // Bloc demandé en entier (lecture d'un trait) : décodé en place.
                self.decode(index, part)?;
            } else {
                part.copy_from_slice(&self.cached(index)?[within..within + n]);
            }
            done += n;
        }
        Ok(want)
    }

    /// Octets utiles d'un bloc : le dernier est d'ordinaire plus court.
    fn chunk_len(&self, index: u64) -> usize {
        self.chunk.min(self.len.saturating_sub(index * self.chunk)) as usize
    }

    fn cached(&self, index: u64) -> io::Result<Arc<Vec<u8>>> {
        if let Some(c) = lock(&self.chunks).get(index) {
            return Ok(c);
        }
        let mut data = vec![0u8; self.chunk_len(index)];
        self.decode(index, &mut data)?;
        let data = Arc::new(data);
        lock(&self.chunks).put(index, data.clone());
        Ok(data)
    }

    /// Lit et contrôle le bloc `index`, dont `out` a la longueur utile.
    fn decode(&self, index: u64, out: &mut [u8]) -> io::Result<()> {
        let g = self.groups.partition_point(|g| g.first <= index).checked_sub(1);
        let g = g.filter(|&g| index - self.groups[g].first < self.groups[g].count as u64).ok_or_else(|| bad(trf!("bloc {index} absent de l'image", "chunk {index} missing from the image")))?;
        let (table, group) = (self.table(g)?, &self.groups[g]);
        let place = table.stored(group, (index - group.first) as usize).ok_or_else(|| bad(trf!("bloc {index} : table abîmée", "chunk {index}: damaged table")))?;
        // Un bloc tient sur sa taille et sa somme ; compressé, à peine plus au pire.
        let most = self.chunk + self.chunk / 8 + 1024;
        let stored = match place.form {
            Form::Pattern(_) => Vec::new(),
            _ => self.segments.read_up_to(group.segment, place.at, place.len.min(most) as usize)?,
        };
        let size = out.len();
        let ok = match place.form {
            Form::Pattern(p) => {
                out.iter_mut().zip(p.iter().cycle()).for_each(|(o, b)| *o = *b);
                true
            }
            // Données, puis leur somme. Le dernier bloc est écrit à sa longueur
            // utile, complété jusqu'à celle des autres, ou finit au milieu d'un
            // secteur (acquisition d'un fichier de taille quelconque).
            Form::Summed => {
                let written = stored.len().saturating_sub(4);
                let ok = [size, written, self.chunk as usize].into_iter().any(|n| n >= size && checked(&stored, n));
                if ok {
                    out.copy_from_slice(&stored[..size]);
                }
                ok
            }
            Form::Bare => {
                let ok = stored.len() >= size;
                if ok {
                    out.copy_from_slice(&stored[..size]);
                }
                ok
            }
            Form::Zlib if size as u64 == self.chunk => inflate(&stored, out) == Some(size),
            // Le dernier bloc peut avoir été complété jusqu'à la taille des autres.
            Form::Zlib | Form::Bzip2 => {
                let mut whole = vec![0u8; self.chunk as usize];
                let n = if place.form == Form::Zlib { inflate(&stored, &mut whole) } else { ex01::bunzip2(&stored, &mut whole) };
                let ok = n.is_some_and(|n| n >= size);
                if ok {
                    out.copy_from_slice(&whole[..size]);
                }
                ok
            }
        };
        if ok {
            Ok(())
        } else {
            Err(bad(trf!("bloc {index} altéré ({}, octet {}) : somme de contrôle fausse", "chunk {index} altered ({}, byte {}): wrong checksum", name_of(&self.segments.files[group.segment].0), place.at)))
        }
    }

    /// Contenu de la table `g` : le sien, ou celui de sa copie si elle est
    /// abîmée (un Ex01 n'en a pas). Si rien n'est intact, il sert quand même :
    /// chaque bloc a sa propre somme, qui écarte une position fausse. Les blocs
    /// qui n'en ont pas, eux, ne valent que ce que vaut la table : perdus.
    fn table(&self, g: usize) -> io::Result<Arc<Table>> {
        if let Some(t) = lock(&self.tables).get(g as u64) {
            return Ok(t);
        }
        let group = &self.groups[g];
        let entry = if self.generation == Generation::First { 4 } else { ex01::ENTRY };
        let bytes = group.count as usize * entry;
        let load = |at: u64| self.segments.read(group.segment, at, bytes + if self.smart { 0 } else { 4 });
        let good = |d: &io::Result<Vec<u8>>| d.as_ref().is_ok_and(|d| self.smart || checked(d, bytes));
        let mut data = load(group.entries);
        if let Some(at) = group.mirror.filter(|_| !good(&data)) {
            let copy = load(at);
            if good(&copy) || data.is_err() {
                data = copy;
            }
        }
        let sound = good(&data);
        let data = &data?[..bytes];
        let t = Arc::new(match self.generation {
            Generation::First => Table::first(data.chunks_exact(4).map(|c| le32(c, 0)).collect()),
            Generation::Second => Table::Second(data.chunks_exact(ex01::ENTRY).map(|e| Some(ex01::entry(e, self.bzip2)).filter(|s| sound || !matches!(s.form, Form::Bare | Form::Pattern(_)))).collect()),
        });
        lock(&self.tables).put(g as u64, t.clone());
        Ok(t)
    }
}

// ------------------------------------------------------------------ ouverture

/// Une image E01 ouverte, et ce qu'elle dit de son acquisition.
pub struct Image {
    pub reader: Reader,
    pub volume: EwfVolume,
    /// Champs de l'en-tête, par code (`c` : dossier, `e` : examinateur…).
    pub fields: BTreeMap<String, String>,
    pub md5: Option<[u8; 16]>,
    pub sha1: Option<[u8; 20]>,
    /// Secteurs que l'outil d'acquisition n'a pas pu lire : (premier, nombre).
    pub errors: Vec<(u64, u64)>,
    pub warnings: Vec<String>,
    /// Blocs absents de la série (segments manquants ou coupés), dans l'ordre, et pourquoi.
    pub missing: Vec<Range<u64>>,
    pub why_missing: String,
}

/// Ce que les sections d'un ou de plusieurs segments ont donné.
#[derive(Default)]
struct Found {
    groups: Vec<Group>,
    chunks: u64,
    /// La description du disque, et si sa somme de contrôle est juste.
    volume: Option<(EwfVolume, bool)>,
    smart: bool,
    bzip2: bool,
    /// Textes d'en-tête : `header2` (UTF-16), puis `header` (une page de code).
    header2: Vec<String>,
    header: Vec<String>,
    /// Leurs équivalents dans un Ex01, par code de champ.
    device: Vec<(String, String)>,
    case: Vec<(String, String)>,
    fields: BTreeMap<String, String>,
    md5: Option<[u8; 16]>,
    sha1: Option<[u8; 20]>,
    errors: Vec<(u64, u64)>,
    warnings: Vec<String>,
    /// Trous dans la suite des blocs, dans l'ordre.
    holes: Vec<Hole>,
}

impl Found {
    /// Des blocs manquent ici, après ceux déjà trouvés.
    fn hole(&mut self, why: String) {
        match self.holes.last_mut() {
            Some(h) if h.after == self.chunks => h.why = format!("{}, {why}", h.why),
            _ => self.holes.push(Hole { after: self.chunks, group: self.groups.len(), why }),
        }
    }
}

/// Comment finit un segment.
enum End {
    /// Section « next » : un autre segment suit.
    Next,
    /// Section « done » : c'était le dernier.
    Done,
    /// La suite des sections s'interrompt : pourquoi.
    Broken(String),
}

/// La table lue juste avant : une copie la suit d'ordinaire.
enum LastTable {
    None,
    /// Rang de la table, bien lue.
    Read(usize),
    /// En-tête abîmé, tel que lu : sa copie dit peut-être combien de blocs elle situe.
    Damaged(Vec<u8>),
}

/// Un trou dans la suite des blocs : après combien de blocs, de tables, et pourquoi.
struct Hole {
    after: u64,
    group: usize,
    why: String,
}

/// Ouvre l'image à laquelle `path` appartient, à partir de son premier segment,
/// même si `path` en est un autre.
pub fn open(path: &Path) -> Result<Image> {
    let mut found = Found::default();
    // Les segments, dans l'ordre de leur rang écrit et non de leur nom.
    let mut order: BTreeMap<u32, PathBuf> = BTreeMap::new();
    let (generation, own) = segment_number(path).with_context(|| trf!("{} n'est pas un segment d'E01", "{} is not an E01 segment", path.display()))?;
    order.insert(own, path.to_path_buf());
    let mut unreadable = Vec::new();
    for p in series(path).into_iter().filter(|p| p != path) {
        match segment_number(&p).filter(|s| s.0 == generation) {
            None => unreadable.push(name_of(&p)),
            Some((_, n)) => match order.get(&n) {
                Some(kept) => found.warnings.push(trf!("Deux fichiers portent le segment n° {n} de l'image : {} est lu, {} est laissé de côté.", "Two files hold segment no. {n} of the image: {} is read, {} is set aside.", name_of(kept), name_of(&p))),
                None => {
                    order.insert(n, p);
                }
            },
        }
    }
    if order.keys().next() != Some(&own) {
        let first = order.values().next().map(|p| name_of(p)).unwrap_or_default();
        found.warnings.push(trf!("Segment {} choisi : l'image est lue à partir de son premier segment, {first}.", "Segment {} chosen: the image is read from its first segment, {first}.", name_of(path)));
    }
    if !unreadable.is_empty() {
        found.warnings.push(trf!("Fichier(s) nommé(s) comme un segment de l'image, mais sans la signature E01, laissé(s) de côté : {}.", "File(s) named like a segment of the image, but without the E01 signature, set aside: {}.", unreadable.join(", ")));
    }

    let mut files = Vec::new();
    for p in order.values() {
        let len = std::fs::metadata(p).with_context(|| trf!("ouverture de {}", "opening {}", p.display()))?.len();
        files.push((p.clone(), len));
    }
    let segments = Segments { files, open: Recent::new(OPEN_MAX) };

    // Sections de chaque segment, et trous de la série.
    let absent = |a: u32, b: u32| if a == b { trf!("segment n° {a} absent", "segment no. {a} missing") } else { trf!("segments n° {a} à {b} absents", "segments no. {a} to {b} missing") };
    let mut expected = 1;
    for (i, (&number, _)) in order.iter().enumerate() {
        if number > expected {
            found.hole(absent(expected, number - 1));
        }
        expected = number.saturating_add(1);
        let end = match generation {
            Generation::First => walk(&segments, i, &mut found),
            Generation::Second => ex01::walk(&segments, i, &mut found)?,
        };
        match end {
            End::Broken(why) => found.hole(trf!("segment n° {number} interrompu ({why})", "segment no. {number} cut short ({why})")),
            End::Next if i + 1 == order.len() => found.hole(trf!("segments à partir du n° {expected} absents", "segments from no. {expected} on missing")),
            End::Next | End::Done => {}
        }
    }

    if generation == Generation::Second {
        ex01::describe(&mut found);
    }

    let holes = std::mem::take(&mut found.holes);

    // Taille du disque et des blocs.
    let Some((volume, sound)) = found.volume.take() else {
        trm!(bail!("la section qui donne la taille du disque est introuvable", "the section that gives the disk size was not found"))
    };
    if !sound {
        found.warnings.push(tr!("Section « volume » de l'E01 abîmée (somme de contrôle fausse) : la taille du disque et des blocs qu'elle donne est à vérifier.", "Damaged “volume” section of the E01 (wrong checksum): the disk and chunk sizes it gives must be checked.").into());
    }
    let chunk = (volume.sectors_per_chunk as u64).saturating_mul(volume.bytes_per_sector as u64);
    if chunk == 0 || chunk > CHUNK_MAX {
        trm!(bail!("taille de bloc impossible : {} secteurs de {} octets", "impossible chunk size: {} sectors of {} bytes", volume.sectors_per_chunk, volume.bytes_per_sector));
    }
    let mut len = volume.sector_count.saturating_mul(volume.bytes_per_sector as u64);
    if len == 0 {
        len = found.groups.iter().map(|g| g.first + g.count as u64).max().unwrap_or(0).saturating_mul(chunk);
        if generation == Generation::First && holes.iter().any(|h| h.after < found.chunks) {
            trm!(bail!("taille du disque inconnue et série incomplète : {}", "unknown disk size and incomplete series: {}", holes[0].why));
        }
    }
    let total = len.div_ceil(chunk);
    // E01 : ce qui suit le trou de la série est remis à sa place.
    if generation == Generation::First && found.chunks < total {
        if holes.len() > 1 {
            trm!(bail!(
                "la série a plusieurs trous ({}) : la place des blocs qui suivent le premier ne peut pas être établie", "the series has several gaps ({}): the position of the chunks after the first one cannot be determined",
                holes.iter().map(|h| h.why.as_str()).collect::<Vec<_>>().join(" ; ")
            ));
        }
        if let Some(h) = holes.first() {
            let gap = total - found.chunks;
            for g in &mut found.groups[h.group..] {
                g.first += gap;
            }
        }
    }
    found.groups.sort_by_key(|g| g.first);
    let missing = gaps(&found.groups, total);
    let why_missing = holes.iter().map(|h| h.why.as_str()).collect::<Vec<_>>().join(" ; ");
    if missing.is_empty() && !holes.is_empty() {
        // Tous les blocs sont là : ce qui manque ne portait pas de données.
        found.warnings.push(trf!("Série E01 incomplète ({why_missing}), mais tous les blocs du disque sont présents.", "Incomplete E01 series ({why_missing}), but all the chunks of the disk are present."));
    }
    if found.chunks > total {
        found.warnings.push(trf!(
            "Les tables de l'E01 situent {} bloc(s) de plus que la taille annoncée du disque n'en demande : ils ne sont pas montrés.", "The E01 tables locate {} chunk(s) more than the stated disk size requires: they are not shown.",
            found.chunks - total
        ));
    }

    // Champs de l'en-tête : `header2`, en Unicode, d'abord ; `header` pour le reste.
    let mut fields = found.fields;
    for text in found.header2.iter().chain(&found.header) {
        for (k, v) in header_fields(text) {
            fields.entry(k).or_insert(v);
        }
    }
    let reader = Reader {
        segments,
        groups: found.groups,
        chunk,
        len,
        generation,
        smart: found.smart,
        bzip2: found.bzip2,
        tables: Recent::new(TABLES_MAX),
        chunks: Recent::new((CHUNKS_BYTES / chunk).min(CHUNKS_MAX) as usize),
    };
    Ok(Image { reader, volume, fields, md5: found.md5, sha1: found.sha1, errors: found.errors, warnings: found.warnings, missing, why_missing })
}

/// Blocs du disque qu'aucune table ne situe.
fn gaps(groups: &[Group], total: u64) -> Vec<Range<u64>> {
    let mut out = Vec::new();
    let mut at = 0;
    for g in groups {
        if g.first > at && at < total {
            out.push(at..g.first.min(total));
        }
        at = at.max(g.first + g.count as u64);
    }
    if at < total {
        out.push(at..total);
    }
    out
}

/// Parcourt les sections du segment `i` d'un E01.
fn walk(segments: &Segments, i: usize, found: &mut Found) -> End {
    let (path, len) = &segments.files[i];
    let mut pos = FILE_HEADER;
    let mut last_table = LastTable::None;
    for _ in 0..SECTIONS_MAX {
        let d = match segments.read(i, pos, DESCRIPTOR as usize) {
            Ok(d) => d,
            Err(_) if pos.saturating_add(DESCRIPTOR) > *len => return End::Broken(trf!("{} finit à l'octet {len}, au milieu de ses sections", "{} ends at byte {len}, in the middle of its sections", name_of(path))),
            Err(e) => return End::Broken(trf!("{} illisible à l'octet {pos} : {e}", "{} unreadable at byte {pos}: {e}", name_of(path))),
        };
        let kind = d[..16].split(|&b| b == 0).next().unwrap_or_default();
        let (next, size) = (le64(&d, 16), le64(&d, 24));
        let known: &[&[u8]] = &[b"header2", b"header", b"volume", b"disk", b"data", b"sectors", b"table", b"table2", b"next", b"done", b"error2", b"session", b"hash", b"digest"];
        // Descripteur abîmé : suivi si son nom et ses deux façons de dire où
        // commence la section suivante se tiennent, sinon rien n'est sûr après.
        let sound = checked(&d, 72);
        let end_mark = kind == b"next" || kind == b"done";
        if !sound && !(known.contains(&kind) && (end_mark || next == pos.saturating_add(size))) {
            return End::Broken(trf!("descripteur de section abîmé dans {}, à l'octet {pos}", "damaged section descriptor in {}, at byte {pos}", name_of(path)));
        }
        if !sound {
            found.warnings.push(trf!("Descripteur de section abîmé dans {}, à l'octet {pos} (somme de contrôle fausse) : il est suivi, ses valeurs se recoupent.", "Damaged section descriptor in {}, at byte {pos} (wrong checksum): it is followed, its values agree with each other.", name_of(path)));
        }
        let previous = std::mem::replace(&mut last_table, LastTable::None);
        // Une table abîmée que sa copie ne suit pas : combien de blocs ? Rien ne le
        // dit plus. Les tables suivantes, elles, se lisent.
        if matches!(previous, LastTable::Damaged(_)) && kind != b"table2" {
            found.hole(trf!("table abîmée dans {}, avant l'octet {pos}", "damaged table in {}, before byte {pos}", name_of(path)));
        }
        if end_mark {
            return if kind == b"next" { End::Next } else { End::Done };
        }
        if next < pos + DESCRIPTOR {
            return End::Broken(trf!("les sections de {} reviennent en arrière à l'octet {pos}", "the sections of {} go backwards at byte {pos}", name_of(path)));
        }
        let data = pos + DESCRIPTOR..next;
        match (kind, previous) {
            (b"table2", LastTable::Read(g)) => found.groups[g].mirror = Some(data.start + TABLE_HEADER),
            (b"table2", previous) => {
                let first = if let LastTable::Damaged(h) = previous { h } else { Vec::new() };
                if table(segments, i, &(pos..next), &first, found).is_err() {
                    found.hole(trf!("table et copie de la table abîmées dans {}, à l'octet {pos}", "damaged table and table copy in {}, at byte {pos}", name_of(path)));
                }
            }
            (b"table", _) => {
                last_table = match table(segments, i, &(pos..next), &[], found) {
                    Ok(()) => LastTable::Read(found.groups.len() - 1),
                    Err(header) => LastTable::Damaged(header),
                };
            }
            _ => other(segments, i, kind, &data, found),
        }
        pos = next;
    }
    End::Broken(trf!("{} a trop de sections", "{} has too many sections", name_of(path)))
}

/// Ajoute la table de la section `section`. Si son en-tête est abîmé (somme
/// fausse), le rend, à moins que `other`, celui de la table dont elle est la
/// copie, ne dise la même chose : l'outil d'acquisition s'est alors trompé de
/// somme, pas de table.
fn table(segments: &Segments, i: usize, section: &Range<u64>, other: &[u8], found: &mut Found) -> std::result::Result<(), Vec<u8>> {
    let at = section.start + DESCRIPTOR;
    let h = segments.read(i, at, TABLE_HEADER as usize).map_err(|_| Vec::new())?;
    let count = le32(&h, 0);
    let room = section.end.min(segments.files[i].1).saturating_sub(at + TABLE_HEADER);
    let agree = h == other && room == count as u64 * 4 + 4;
    if !(checked(&h, 20) || agree) || count as u64 * 4 > room {
        return Err(h);
    }
    if agree {
        found.warnings.push(trf!("Somme de contrôle fausse dans l'en-tête d'une table de {}, à l'octet {at}, et dans celui de sa copie, qui disent pourtant la même chose : la table est lue.", "Wrong checksum in a table header of {}, at byte {at}, and in that of its copy, which nevertheless say the same thing: the table is read.", name_of(&segments.files[i].0)));
    }
    // Le dernier bloc finit où commence la section « table » : pour une copie
    // employée seule, c'est un peu après, et la longueur du bloc le borne.
    found.groups.push(Group { first: found.chunks, count, segment: i, base: le64(&h, 8), section: section.clone(), entries: at + TABLE_HEADER, mirror: None });
    found.chunks += count as u64;
    Ok(())
}

/// Sections qui décrivent l'image : une section abîmée est signalée, jamais crue.
fn other(segments: &Segments, i: usize, kind: &[u8], data: &Range<u64>, found: &mut Found) {
    let read = || segments.read_up_to(i, data.start, (data.end - data.start).min(SECTION_BYTES_MAX) as usize).unwrap_or_default();
    let name = String::from_utf8_lossy(kind).into_owned();
    let damaged = |found: &mut Found| {
        found.warnings.push(trf!("Section « {name} » de {} abîmée (somme de contrôle fausse) : ce qu'elle porte est laissé de côté.", "Damaged “{name}” section of {} (wrong checksum): what it holds is set aside.", name_of(&segments.files[i].0)));
    };
    match kind {
        b"header" | b"header2" => {
            let mut text = Vec::new();
            // Un en-tête coupé garde ce qui en a été décompressé.
            let whole = flate2::read::ZlibDecoder::new(&read()[..]).take(SECTION_BYTES_MAX).read_to_end(&mut text).is_ok();
            if !whole {
                found.warnings.push(trf!("Section « {name} » de {} abîmée : les informations d'acquisition peuvent être incomplètes.", "Damaged “{name}” section of {}: the acquisition information may be incomplete.", name_of(&segments.files[i].0)));
            }
            let list = if kind == b"header2" { &mut found.header2 } else { &mut found.header };
            list.push(crate::texte::decoder(&text));
        }
        // « data » répète la section « volume » : elle ne sert que si l'autre manque ou est abîmée.
        b"volume" | b"disk" | b"data" => {
            let d = read();
            let smart = d.len() < 1052;
            let sound = checked(&d, if smart { 90 } else { 1048 });
            if found.volume.as_ref().is_none_or(|v| !v.1 && sound) {
                if let Some(v) = EwfVolume::parse(&d) {
                    found.volume = Some((v, sound));
                    found.smart = smart;
                }
            }
        }
        b"hash" => {
            let d = read();
            if !checked(&d, 32) {
                return damaged(found);
            }
            set_hash(&mut found.md5, &d[..16], "MD5", &mut found.warnings);
        }
        b"digest" => {
            let d = read();
            if !checked(&d, 76) {
                return damaged(found);
            }
            set_hash(&mut found.md5, &d[..16], "MD5", &mut found.warnings);
            set_hash(&mut found.sha1, &d[16..36], "SHA-1", &mut found.warnings);
        }
        b"error2" => {
            let d = read();
            let n = le32(&d, 0) as usize;
            let bytes = n.saturating_mul(8);
            if !checked(&d, ERRORS_HEADER - 4) || !checked(d.get(ERRORS_HEADER..).unwrap_or_default(), bytes) {
                found.warnings.push(trf!("Section « error2 » de {} abîmée (somme de contrôle fausse) : la liste des secteurs que l'outil d'acquisition n'a pas pu lire est inconnue.", "Damaged “error2” section of {} (wrong checksum): the list of sectors the acquisition tool could not read is unknown.", name_of(&segments.files[i].0)));
                return;
            }
            found.errors.extend(d[ERRORS_HEADER..ERRORS_HEADER + bytes].chunks_exact(8).map(|e| (le32(e, 0) as u64, le32(e, 4) as u64)));
        }
        _ => {}
    }
}

/// Retient une empreinte stockée. À zéro, elle n'a pas été calculée.
fn set_hash<const N: usize>(slot: &mut Option<[u8; N]>, bytes: &[u8], name: &str, warnings: &mut Vec<String>) {
    let Ok(h) = <[u8; N]>::try_from(bytes) else { return };
    if h.iter().all(|&b| b == 0) {
        return;
    }
    match slot {
        Some(kept) if *kept != h => warnings.push(trf!("L'image E01 porte deux empreintes {name} différentes : la première est retenue.", "The E01 image holds two different {name} hashes: the first one is kept.")),
        _ => *slot = Some(h),
    }
}

/// Champs d'un texte d'en-tête : sous la ligne « main », une ligne de codes et
/// une ligne de valeurs, séparés par des tabulations.
fn header_fields(text: &str) -> Vec<(String, String)> {
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r')).skip_while(|l| *l != "main").skip(1);
    let (Some(codes), Some(values)) = (lines.next(), lines.next()) else { return Vec::new() };
    codes.split('\t').zip(values.split('\t')).map(|(c, v)| (c.trim(), v.trim().trim_matches('\0'))).filter(|(c, v)| !c.is_empty() && !v.is_empty()).map(|(c, v)| (c.to_string(), v.to_string())).collect()
}

/// Date d'acquisition, telle qu'écrite dans l'en-tête : secondes Unix
/// (`header2`), ou « 2026 12 27 13 19 18 » à l'heure du poste (`header`).
pub fn header_date(value: &str) -> String {
    let n: Vec<i64> = value.split_whitespace().map_while(|p| p.parse().ok()).collect();
    match n[..] {
        [t] if t > 0 => crate::catalog::fmt_stamp_basis(Stamp::secs(t), 0, TimeBasis::Utc),
        [y, m, d, h, mi, s] => match crate::os::civil(y, m, d, h, mi, s) {
            Some(t) => crate::catalog::fmt_stamp_basis(Stamp::secs(t), 0, TimeBasis::Local),
            None => value.to_string(),
        },
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decalages_sur_31_puis_32_bits() {
        const C: u32 = 0x8000_0000;
        // Ordinaire : le bit fort dit « compressé ».
        let group = Group { first: 0, count: 4, segment: 0, base: 10, section: 90_000..95_000, entries: 0, mirror: None };
        let entry = |t: &Table, i| t.stored(&group, i).map(|s| (s.at, s.len, s.form == Form::Zlib)).unwrap();
        let t = Table::first(vec![100 | C, 900, 33_672 | C]);
        assert_eq!((entry(&t, 0), entry(&t, 1), entry(&t, 2)), ((110, 800, true), (910, 32_772, false), (33_682, 56_318, true)));
        // EnCase 6.7, segment de plus de 2 Gio : le bit fort fait partie du décalage.
        let t = Table::first(vec![0x7FFF_0000 | C, 0x7FFF_9000, 0x8000_1004, 0x8000_9008]);
        assert_eq!(entry(&t, 0), (0x7FFF_000A, 0x9000, true));
        assert_eq!(entry(&t, 1), (0x7FFF_900A, 0x8004, false));
        assert_eq!(entry(&t, 2), (0x8000_100E, 0x8004, false));
        assert_eq!((entry(&t, 3).0, entry(&t, 3).2), (0x8000_9012, false));
        // Décalage qui recule sans atteindre le précédent : abîmé, pas un passage à 32 bits.
        let t = Table::first(vec![5000 | C, 300 | C, 9000 | C]);
        assert_eq!((entry(&t, 1), entry(&t, 2)), ((310, 8700, true), (9010, 80_990, true)));
    }

    #[test]
    fn en_tetes_et_dates() {
        let f = header_fields("3\nmain\na\tc\te\tt\nClé\tn° 7\tGérard\t\n\nsrce\n");
        assert_eq!(f, vec![("a".into(), "Clé".into()), ("c".into(), "n° 7".into()), ("e".into(), "Gérard".into())]);
        assert!(header_fields("n'importe quoi\n").is_empty());
        assert_eq!(header_date("1798377558"), "2026-12-27 13:19:18 UTC");
        assert_eq!(header_date("2026 12 27 13 19 18"), "2026-12-27 13:19:18 (heure locale, fuseau inconnu)");
        assert_eq!(header_date("hier"), "hier");
        assert_eq!(header_date("2026 27 12 13 19 18"), "2026 27 12 13 19 18");
    }

    #[test]
    fn noms_des_segments() {
        let d = std::env::temp_dir().join(format!("oexplore-e01-noms-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let segment = |n: &str, rank: u16| {
            let mut h = SIGNATURE.to_vec();
            h.push(1);
            h.extend(rank.to_le_bytes());
            h.extend([0, 0]);
            std::fs::write(d.join(n), h).unwrap();
        };
        segment("a.E01", 1);
        segment("a.E99", 99);
        segment("a.E100", 100);
        segment("a.EZZ", 775);
        segment("a.FAA", 776);
        segment("a.D01", 1);
        segment("b.FAB", 777);
        for n in ["a.PDF", "a.TXT", "a.E", "a", "a.Exy1"] {
            std::fs::write(d.join(n), b"rapport").unwrap();
        }
        let names = |n: &str| series(&d.join(n)).iter().map(|p| name_of(p)).collect::<Vec<_>>();
        let all = ["a.E01", "a.E100", "a.E99", "a.EZZ", "a.FAA"];
        assert_eq!(names("a.E01"), all);
        assert_eq!(names("a.FAA"), all, "choisi après le passage à la lettre suivante");
        assert_eq!(names("b.FAB"), ["b.FAB"]);
        assert!(names("a").is_empty());
        // Ex01 : `.ExZZ` est suivi de `.EyAA`.
        for (n, rank) in [("c.Ex01", 1u32), ("c.Ex99", 99), ("c.ExAA", 100), ("c.EyAA", 776)] {
            let mut h = SIGNATURE_EX01.to_vec();
            h.extend([2, 1, 1, 0]);
            h.extend(rank.to_le_bytes());
            h.extend([0; 16]);
            std::fs::write(d.join(n), h).unwrap();
        }
        std::fs::write(d.join("c.Ey99"), b"rapport").unwrap();
        std::fs::write(d.join("c.EXE"), b"MZ").unwrap();
        let all = ["c.Ex01", "c.Ex99", "c.ExAA", "c.EyAA"];
        assert_eq!(names("c.Ex01"), all);
        assert_eq!(names("c.EyAA"), all);
        let _ = std::fs::remove_dir_all(&d);
    }
}

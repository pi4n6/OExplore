//! Archives 7-Zip, lues par `sevenz-rust2` (LZMA, LZMA2, PPMd, BCJ, Deflate, bzip2),
//! chiffrées ou non (AES-256).
//!
//! Chiffrement : la liste des fichiers peut l'être (elle ne se lit alors
//! qu'avec le mot de passe), ou seulement le contenu. Les mots de passe que
//! l'examinateur a donnés (`Passwords`) sont essayés dans l'ordre ; pour le
//! contenu, le bon est reconnu au CRC-32 de la première entrée déchiffrée,
//! puis retenu pour l'archive. Ils sont partagés : une archive déjà
//! inventoriée se lit dès qu'un mot de passe qui convient est ajouté.
//!
//! Le format ne permet pas d'extraire une entrée sans décoder son bloc : dans
//! une archive « solide », lire une entrée décode aussi toutes celles qui la
//! précèdent. Pour que l'examen de milliers d'entrées reste linéaire, le début
//! de chaque entrée (ce que lit la reconnaissance des formats) est capté pour
//! tout un bloc en un seul décodage. Une entrée moyenne est décodée en entier
//! et gardée un moment en mémoire ; une grande est lue en flux, par un fil qui
//! décode le bloc à mesure qu'on la lit.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex};

use sevenz_rust2::{Archive, BlockDecoder, EncoderMethod, Password};

use super::{split_path, Child, ChildData, ChildSource, Listing, NodeRead, Passwords, HEAD, MAX_CHILDREN};
use crate::catalog::{filetime_to_unix, le32, le64, Volume, F_ARCHIVE_ENCRYPTED};

/// Vrai si l'archive est chiffrée (AES-256), liste des fichiers comprise ou
/// contenu seulement : la méthode est écrite dans son en-tête final. `lire` rend
/// les octets demandés (au plus ce que permet l'appelant), `len` est la taille
/// de l'archive. Aucune entrée n'est décodée : l'en-tête final, compressé
/// d'ordinaire, l'est seul, dans la limite d'un mébioctet.
pub(crate) fn chiffree(lire: &dyn Fn(u64, usize) -> Option<Vec<u8>>, len: u64) -> bool {
    /// Assez pour les blocs de l'archive, décrits avant la liste des fichiers.
    const MAX: usize = 1 << 20;
    /// Méthode AES-256 + SHA-256 : sa taille avec ses propriétés, puis son identifiant.
    const AES: [u8; 5] = [0x24, 0x06, 0xF1, 0x07, 0x01];
    let marque = |b: &[u8]| b.windows(AES.len()).any(|w| w == AES);
    let Some(h) = lire(0, 32).filter(|h| h.len() == 32) else { return false };
    let (off, size) = (le64(&h, 12), le64(&h, 20));
    let Some(at) = off.checked_add(32).filter(|a| a.checked_add(size).is_some_and(|z| z <= len)) else { return false };
    let Some(fin) = lire(at, size.min(MAX as u64) as usize) else { return false };
    if marque(&fin) {
        return true;
    }
    // En-tête final compressé : sa place, puis sa méthode (LZMA, ou LZMA2), d'après
    // la description de blocs qui le précède.
    let Some((debut, taille, methode)) = en_tete_compresse(&fin) else { return false };
    let Some(serre) = debut.checked_add(32).and_then(|a| lire(a, taille.min(MAX as u64) as usize)) else { return false };
    let decoder = || -> Vec<u8> {
        let mut out = Vec::new();
        // Une fin prématurée (en-tête plus long que ce qui est lu) garde ce qui est décodé.
        let _ = match methode {
            Methode::Lzma { props, dict } => match lzma_rust2::LzmaReader::new_with_props(&serre[..], u64::MAX, props, dict.min(MAX as u32), None) {
                Ok(d) => d.take(MAX as u64).read_to_end(&mut out),
                Err(_) => Ok(0),
            },
            Methode::Lzma2 => lzma_rust2::Lzma2Reader::new(&serre[..], MAX as u32, None).take(MAX as u64).read_to_end(&mut out),
        };
        out
    };
    catch_unwind(AssertUnwindSafe(decoder)).is_ok_and(|b| marque(&b))
}

enum Methode {
    Lzma { props: u8, dict: u32 },
    Lzma2,
}

/// Lit la description d'un en-tête final compressé (« EncodedHeader ») : place et
/// taille de ses données, après les 32 premiers octets, et méthode. `None` :
/// autre chose, ou une forme que les outils connus n'écrivent pas.
fn en_tete_compresse(b: &[u8]) -> Option<(u64, u64, Methode)> {
    /// Nombre au format 7z : les bits forts du premier octet disent combien d'octets suivent.
    fn nombre(b: &[u8], p: &mut usize) -> Option<u64> {
        let premier = *b.get(*p)?;
        *p += 1;
        let suite = premier.leading_ones() as usize;
        let mut v = 0u64;
        for i in 0..suite {
            v |= (*b.get(*p)? as u64) << (8 * i);
            *p += 1;
        }
        if suite < 7 {
            v |= ((premier & (0x7F >> suite)) as u64) << (8 * suite);
        }
        Some(v)
    }
    let mut p = 0usize;
    let suivi = |p: &mut usize, attendu: &[u8]| -> Option<()> {
        (b.get(*p..*p + attendu.len())? == attendu).then(|| *p += attendu.len())
    };
    suivi(&mut p, &[0x17, 0x06])?;
    let debut = nombre(b, &mut p)?;
    suivi(&mut p, &[0x01, 0x09])?;
    let taille = nombre(b, &mut p)?;
    // Somme de contrôle des données compressées, facultative.
    if suivi(&mut p, &[0x0A, 0x01]).is_some() {
        p += 4;
    }
    suivi(&mut p, &[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01])?;
    let methode = if suivi(&mut p, &[0x23, 0x03, 0x01, 0x01, 0x05]).is_some() {
        let props = b.get(p..p + 5)?;
        Methode::Lzma { props: props[0], dict: le32(props, 1) }
    } else {
        suivi(&mut p, &[0x21, 0x21, 0x01])?;
        Methode::Lzma2
    };
    Some((debut, taille, methode))
}

/// Mémoire des débuts d'entrées captés, pour une archive.
const HEADS_BUDGET: usize = 128 << 20;

/// Ce que partagent toutes les entrées d'une archive : son inventaire, lu une
/// seule fois, les débuts d'entrées déjà captés, et ce qu'il faut pour
/// déchiffrer son contenu.
struct Shared {
    archive: Archive,
    heads: Mutex<Heads>,
    /// Par bloc : chiffré (AES-256).
    encrypted: Vec<bool>,
    /// Mots de passe de la session, essayés tant qu'aucun n'est reconnu.
    passwords: Passwords,
    /// Mot de passe reconnu pour le contenu : (numéro, mot de passe).
    key: Mutex<Option<(u32, Arc<str>)>>,
}

/// Message d'une entrée chiffrée qu'aucun mot de passe connu n'ouvre.
fn no_key() -> &'static str {
    tr!("contenu chiffré (AES-256) : mot de passe inconnu ; ajoutez-le (Traitements > Mots de passe des archives…)", "encrypted content (AES-256): password unknown; add it (Processing > Archive passwords…)")
}

#[derive(Default)]
struct Heads {
    /// Blocs déjà décodés pour en capter les débuts.
    blocks: HashSet<usize>,
    /// Par entrée (rang dans l'archive) : ses premiers octets.
    data: HashMap<usize, Arc<[u8]>>,
    bytes: usize,
}

/// Les `max` premiers octets d'un lecteur.
fn capture(reader: &mut dyn Read, max: usize) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(max);
    Read::take(&mut *reader, max as u64).read_to_end(&mut head)?;
    Ok(head)
}

/// Lit et jette ce qui reste, en s'arrêtant si `stop` passe à vrai.
fn skip(reader: &mut dyn Read, stop: Option<&AtomicBool>) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        if reader.read(&mut buf)? == 0 {
            return Ok(());
        }
    }
}

impl Shared {
    /// Le mot de passe d'un bloc chiffré : celui déjà reconnu, sinon le premier
    /// des mots de passe connus qui déchiffre sa première entrée sans erreur
    /// (CRC-32 compris), retenu dès lors. `None` : aucun ne convient.
    fn key_for<R: Read + Seek>(&self, src: &mut R, block: usize) -> Option<(u32, Arc<str>)> {
        if let Some(k) = self.key.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            return Some(k);
        }
        let found = self.passwords.list().into_iter().find(|(_, p)| self.opens(src, block, p))?;
        *self.key.lock().unwrap_or_else(|p| p.into_inner()) = Some(found.clone());
        Some(found)
    }

    /// Vrai si `password` déchiffre la première entrée du bloc : décodée en
    /// entier, son CRC-32 vérifié par le décodeur.
    fn opens<R: Read + Seek>(&self, src: &mut R, block: usize, password: &str) -> bool {
        let password = Password::new(password);
        let mut ok = false;
        let result = catch_unwind(AssertUnwindSafe(|| {
            BlockDecoder::new(1, block, &self.archive, &password, &mut *src).for_each_entries(&mut |_, reader| {
                ok = io::copy(reader, &mut io::sink()).is_ok();
                Ok(false)
            })
        }));
        matches!(result, Ok(Ok(_))) && ok
    }

    /// Décode le bloc `block` entrée par entrée : `each(rang de l'entrée,
    /// lecteur de son contenu)` rend faux pour arrêter.
    fn walk<R: Read + Seek>(&self, src: &mut R, block: usize, each: &mut dyn FnMut(usize, &mut dyn Read) -> io::Result<bool>) -> io::Result<()> {
        let password = if self.encrypted.get(block).copied().unwrap_or(false) {
            let (_, p) = self.key_for(src, block).ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, no_key()))?;
            Password::new(&p)
        } else {
            Password::empty()
        };
        let mut index = self.archive.stream_map.block_first_file_index.get(block).copied().ok_or_else(|| io::Error::other(tr!("bloc inexistant", "nonexistent block")))?;
        let mut failure = None;
        let result = BlockDecoder::new(1, block, &self.archive, &password, src).for_each_entries(&mut |_, reader| {
            let i = index;
            index += 1;
            match each(i, reader) {
                Ok(go) => Ok(go),
                Err(e) => {
                    failure = Some(e);
                    Ok(false)
                }
            }
        });
        match failure {
            Some(e) => Err(e),
            None => result.map(|_| ()).map_err(io::Error::other),
        }
    }

    fn head(&self, file: usize) -> Option<Arc<[u8]>> {
        self.heads.lock().unwrap_or_else(|p| p.into_inner()).data.get(&file).cloned()
    }

    fn block_done(&self, block: usize) -> bool {
        self.heads.lock().unwrap_or_else(|p| p.into_inner()).blocks.contains(&block)
    }

    /// Garde des débuts d'entrées, dans la limite de la mémoire prévue.
    fn store(&self, found: Vec<(usize, Vec<u8>)>, block: Option<usize>) {
        let mut h = self.heads.lock().unwrap_or_else(|p| p.into_inner());
        for (i, d) in found {
            if h.bytes + d.len() > HEADS_BUDGET {
                break;
            }
            if !h.data.contains_key(&i) {
                h.bytes += d.len();
                h.data.insert(i, Arc::from(d));
            }
        }
        if let Some(b) = block {
            h.blocks.insert(b);
        }
    }
}

/// Une entrée de l'archive, désignée par son rang.
struct Entry {
    file: usize,
    shared: Arc<Shared>,
}

impl Entry {
    fn block(&self) -> Option<usize> {
        self.shared.archive.stream_map.file_block_index.get(self.file).copied().flatten()
    }
}

impl ChildSource for Entry {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        let Some(block) = self.block() else { return Ok(Vec::new()) };
        let size = self.shared.archive.files.get(self.file).map_or(0, |f| f.size);
        let mut src = VolRead { vol: parent, id: node, pos: 0 };
        let (mut out, mut found) = (None, Vec::new());
        self.shared.walk(&mut src, block, &mut |i, reader| {
            if i == self.file {
                let mut data = Vec::with_capacity(size.min(64 << 20) as usize);
                reader.read_to_end(&mut data)?;
                found.push((i, data[..data.len().min(HEAD)].to_vec()));
                out = Some(data);
                return Ok(false);
            }
            // En passant : le début des entrées qui la précèdent.
            found.push((i, capture(reader, HEAD)?));
            skip(reader, None)?;
            Ok(true)
        })?;
        self.shared.store(found, None);
        out.ok_or_else(|| io::Error::other(tr!("entrée introuvable dans son bloc", "entry not found in its block")))
    }

    fn read_head(&self, parent: &Volume, node: u32, max: usize) -> Option<io::Result<Vec<u8>>> {
        if let Some(h) = self.shared.head(self.file) {
            return Some(Ok(h[..h.len().min(max)].to_vec()));
        }
        let Some(block) = self.block() else { return Some(Ok(Vec::new())) };
        if self.shared.block_done(block) {
            // Bloc déjà décodé, mais ce début n'a pas été gardé (mémoire prévue
            // pleine) : lecture ordinaire.
            return None;
        }
        // Un seul décodage du bloc donne le début de toutes ses entrées.
        let mut src = VolRead { vol: parent, id: node, pos: 0 };
        let mut found = Vec::new();
        let walked = self.shared.walk(&mut src, block, &mut |i, reader| {
            found.push((i, capture(reader, HEAD)?));
            skip(reader, None)?;
            Ok(true)
        });
        let mine = found.iter().find(|h| h.0 == self.file).map(|h| h.1.clone());
        // Bloc illisible (contenu chiffré sans mot de passe connu) : il sera
        // redécodé à la prochaine demande, peut-être avec un mot de passe.
        let done = walked.is_ok().then_some(block);
        self.shared.store(found, done);
        Some(match (mine, walked) {
            (Some(h), _) => Ok(h[..h.len().min(max)].to_vec()),
            (None, Err(e)) => Err(e),
            (None, Ok(())) => Ok(Vec::new()),
        })
    }

    fn streams(&self) -> bool {
        true
    }

    /// Un fil décode le bloc et passe le contenu de l'entrée par morceaux ; il
    /// s'arrête dès que le lecteur est abandonné.
    fn open(&self, parent: &Arc<Volume>, node: u32) -> Option<io::Result<Box<dyn Read + Send>>> {
        let Some(block) = self.block() else { return Some(Ok(Box::new(io::empty()))) };
        let (tx, rx) = sync_channel::<io::Result<Vec<u8>>>(4);
        let closed = Arc::new(AtomicBool::new(false));
        let (shared, file, vol, stop) = (self.shared.clone(), self.file, parent.clone(), closed.clone());
        let spawned = std::thread::Builder::new().name("7-zip".into()).spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                let mut src = NodeRead { vol: vol.clone(), id: node, pos: 0, end: vol.data_len(node) };
                shared.walk(&mut src, block, &mut |i, reader| {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(false);
                    }
                    if i < file {
                        skip(reader, Some(&stop))?;
                        return Ok(true);
                    }
                    let mut buf = vec![0u8; 1 << 20];
                    loop {
                        let n = reader.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            return Ok(false); // lecteur abandonné
                        }
                    }
                    let _ = tx.send(Ok(Vec::new())); // fin de l'entrée
                    Ok(false)
                })
            }));
            let failure = match outcome {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some(io::Error::new(io::ErrorKind::InvalidData, tr!("décodage interrompu : données incohérentes", "decoding interrupted: inconsistent data"))),
            };
            if let Some(e) = failure {
                let _ = tx.send(Err(e));
            }
        });
        Some(spawned.map(|_| Box::new(Channel { rx, chunk: Vec::new(), at: 0, done: false, closed }) as Box<dyn Read + Send>))
    }
}

/// Contenu reçu du fil de décodage.
struct Channel {
    rx: Receiver<io::Result<Vec<u8>>>,
    chunk: Vec<u8>,
    at: usize,
    done: bool,
    closed: Arc<AtomicBool>,
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.chunk.len() {
            if self.done {
                return Ok(0);
            }
            match self.rx.recv() {
                Ok(Ok(c)) if c.is_empty() => self.done = true,
                Ok(Ok(c)) => {
                    self.chunk = c;
                    self.at = 0;
                }
                Ok(Err(e)) => {
                    self.done = true;
                    return Err(e);
                }
                // Fil terminé sans marquer la fin : contenu incomplet.
                Err(_) => {
                    self.done = true;
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("décodage interrompu avant la fin de l'entrée", "decoding interrupted before the end of the entry")));
                }
            }
        }
        let n = (self.chunk.len() - self.at).min(buf.len());
        buf[..n].copy_from_slice(&self.chunk[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

/// Lecture `Read + Seek` d'un fichier du volume, par référence.
struct VolRead<'a> {
    vol: &'a Volume,
    id: u32,
    pos: u64,
}

impl io::Read for VolRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.vol.read_node(self.id, self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl io::Seek for VolRead<'_> {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        let end = self.vol.data_len(self.id);
        let next = match to {
            io::SeekFrom::Start(p) => Some(p),
            io::SeekFrom::End(d) => end.checked_add_signed(d),
            io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = next.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr!("position négative", "negative position")))?;
        Ok(self.pos)
    }
}

/// Vrai pour une erreur qui dit qu'il faut un mot de passe, ou que celui donné
/// ne convient pas.
fn wants_password(e: &sevenz_rust2::Error) -> bool {
    matches!(e, sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_))
}

/// Méthodes de l'archive que rien ne décode ici : le contenu des entrées
/// concernées ne se lira pas, autant le dire dès l'inventaire.
fn inconnues(archive: &Archive) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in archive.blocks.iter().flat_map(|b| &b.coders).map(|c| c.encoder_method_id()) {
        let nom = match id {
            EncoderMethod::ID_DEFLATE64 => "Deflate64".to_string(),
            EncoderMethod::ID_ZSTD => "Zstandard".to_string(),
            EncoderMethod::ID_BROTLI => "Brotli".to_string(),
            EncoderMethod::ID_LZ4 => "LZ4".to_string(),
            EncoderMethod::ID_LZS => "LZ5".to_string(),
            EncoderMethod::ID_LIZARD => "Lizard".to_string(),
            EncoderMethod::ID_COPY
            | EncoderMethod::ID_LZMA
            | EncoderMethod::ID_LZMA2
            | EncoderMethod::ID_PPMD
            | EncoderMethod::ID_BZIP2
            | EncoderMethod::ID_DEFLATE
            | EncoderMethod::ID_AES256_SHA256
            | EncoderMethod::ID_DELTA
            | EncoderMethod::ID_BCJ_X86
            | EncoderMethod::ID_BCJ2
            | EncoderMethod::ID_BCJ_PPC
            | EncoderMethod::ID_BCJ_IA64
            | EncoderMethod::ID_BCJ_ARM
            | EncoderMethod::ID_BCJ_ARM64
            | EncoderMethod::ID_BCJ_ARM_THUMB
            | EncoderMethod::ID_BCJ_SPARC
            | EncoderMethod::ID_BCJ_RISCV => continue,
            autre => autre.iter().map(|b| format!("{b:02X}")).collect(),
        };
        if !out.contains(&nom) {
            out.push(nom);
        }
    }
    out
}

pub fn listing(vol: &Arc<Volume>, id: u32, passwords: &Passwords) -> Result<Listing, String> {
    let read = |password: &Password| Archive::read(&mut NodeRead { vol: vol.clone(), id, pos: 0, end: vol.data_len(id) }, password);
    let mut notes = Vec::new();
    // Liste des fichiers chiffrée : chaque mot de passe connu est essayé.
    let (archive, header_key) = match read(&Password::empty()) {
        Ok(a) => (a, None),
        Err(e) if wants_password(&e) => {
            let known = passwords.list();
            let found = known.iter().find_map(|(n, p)| read(&Password::new(p)).ok().map(|a| (a, (*n, p.clone()))));
            match found {
                Some((a, k)) => {
                    notes.push(trf!("archive chiffrée (AES-256), liste des fichiers comprise : ouverte avec le mot de passe n°{} de la session", "encrypted archive (AES-256), file list included: opened with the session's password no. {}", k.0));
                    (a, Some(k))
                }
                None if known.is_empty() => return Err(trf!("{LOCKED} : mot de passe nécessaire (Traitements > Mots de passe des archives…)", "{LOCKED}: password required (Processing > Archive passwords…)", LOCKED = super::locked())),
                None => return Err(trf!("{LOCKED} : aucun des {} mot(s) de passe connus ne l'ouvre (Traitements > Mots de passe des archives…)", "{LOCKED}: none of the {} known password(s) opens it (Processing > Archive passwords…)", known.len(), LOCKED = super::locked())),
            }
        }
        Err(e) => return Err(trf!("archive illisible : {e}", "unreadable archive: {e}")),
    };
    let encrypted: Vec<bool> = archive.blocks.iter().map(|b| b.coders.iter().any(|c| c.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)).collect();
    let inconnues = inconnues(&archive);
    if !inconnues.is_empty() {
        notes.push(trf!("méthode(s) de compression non prise(s) en charge ({}) : noms, tailles et dates seulement", "unsupported compression method(s) ({}): names, sizes and dates only", inconnues.join(", ")));
    }
    let mut children = Vec::new();
    let count = archive.files.len();
    // Le mot de passe de la liste des fichiers est, d'ordinaire, aussi celui du contenu.
    let shared = Arc::new(Shared { archive, heads: Mutex::default(), encrypted, passwords: passwords.clone(), key: Mutex::new(header_key.clone()) });
    // Contenu chiffré : le mot de passe est cherché dès maintenant, pour le dire.
    if let Some(block) = shared.encrypted.iter().position(|&e| e) {
        let mut src = NodeRead { vol: vol.clone(), id, pos: 0, end: vol.data_len(id) };
        match shared.key_for(&mut src, block) {
            Some((n, _)) if header_key.is_none() => notes.push(trf!("contenu chiffré (AES-256) : lu avec le mot de passe n°{n} de la session", "encrypted content (AES-256): read with the session's password no. {n}")),
            Some(_) => {}
            None => notes.push(trf!(
                "{SEALED} (AES-256) ; noms, tailles et dates seulement : le contenu se lira dès qu'un mot de passe qui convient sera ajouté (Traitements > Mots de passe des archives…)", "{SEALED} (AES-256); names, sizes and dates only: the content will be readable as soon as a suitable password is added (Processing > Archive passwords…)", SEALED = super::sealed()
            )),
        }
    }
    for (file, f) in shared.archive.files.iter().enumerate().take(MAX_CHILDREN) {
        let path = split_path(&f.name);
        if path.is_empty() || f.is_anti_item {
            continue;
        }
        let time = |has: bool, t: sevenz_rust2::NtTime| has.then(|| filetime_to_unix(u64::from(t))).flatten();
        let mut c = if f.is_directory {
            Child::dir(path)
        } else if !f.has_stream {
            Child::file(path, 0, ChildData::None)
        } else {
            let mut c = Child::file(path, f.size, ChildData::Custom(Arc::new(Entry { file, shared: shared.clone() })));
            let block = shared.archive.stream_map.file_block_index.get(file).copied().flatten();
            if block.is_some_and(|b| shared.encrypted.get(b).copied().unwrap_or(false)) {
                c.flags |= F_ARCHIVE_ENCRYPTED;
            }
            c
        };
        c.created = time(f.has_creation_date, f.creation_date);
        c.modified = time(f.has_last_modified_date, f.last_modified_date);
        c.accessed = time(f.has_access_date, f.access_date);
        children.push(c);
    }
    if count > MAX_CHILDREN {
        notes.push(trf!("plus de {MAX_CHILDREN} entrées : la suite est ignorée", "more than {MAX_CHILDREN} entries: the rest is ignored"));
    }
    Ok(Listing { format: "7-Zip", children, notes })
}

//! Empreintes cryptographiques et export de fichiers.
//!
//! Une empreinte ou un export ne vaut que s'il porte sur tout le contenu :
//! les octets qui n'ont pas pu être lus sont comptés dans `Hashes::missing`,
//! et l'appelant doit les signaler. Ce sont les octets de remplacement rendus
//! par la lecture (secteur illisible, extent au-delà de la fin d'une image
//! tronquée, emplacement perdu, zone non acquise : voir
//! `source::note_filled`), ceux qu'un lecteur n'a pas rendus, et la part de la
//! taille déclarée du fichier qu'aucun extent ne couvre.

mod parallele;

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::catalog::Volume;
use crate::source::{count_filled_split, read_full, ImageSource};

#[derive(Clone, Debug, Default)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// Octets qui n'ont pas pu être lus : remplacés (secteur illisible, hors
    /// du support, emplacement perdu…) ou absents (lecture arrêtée avant la
    /// fin, taille déclarée plus grande que le contenu). 0 : empreinte complète.
    pub missing: u64,
}

impl Hashes {
    /// Vrai si l'empreinte porte sur tout le contenu annoncé.
    pub fn complete(&self) -> bool {
        self.missing == 0
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 calculé au fil de l'écriture d'un fichier (listes, chronologies).
pub struct Sha256Stream(Sha256);

impl Sha256Stream {
    pub fn new() -> Sha256Stream {
        Sha256Stream(Sha256::new())
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub fn finish(self) -> String {
        hex(&self.0.finalize())
    }
}

impl Default for Sha256Stream {
    fn default() -> Self {
        Sha256Stream::new()
    }
}

/// SHA-256 d'octets en mémoire, en hexadécimal (journal, manifestes).
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Les trois condensats calculés ensemble.
struct Digests(Md5, Sha1, Sha256);

impl Digests {
    fn new() -> Digests {
        Digests(Md5::new(), Sha1::new(), Sha256::new())
    }
    fn update(&mut self, b: &[u8]) {
        self.0.update(b);
        self.1.update(b);
        self.2.update(b);
    }
    fn finish(self, missing: u64) -> Hashes {
        Hashes { md5: hex(&self.0.finalize()), sha1: hex(&self.1.finalize()), sha256: hex(&self.2.finalize()), missing }
    }
}

/// Calcule MD5, SHA-1 et SHA-256 en une seule passe. `None` si annulé. Une
/// lecture qui s'arrête avant la fin annoncée, et les octets de remplacement
/// rendus, sont comptés dans `missing` ; pas le remplissage que l'image porte
/// elle-même (zones non acquises, voir `source::note_unacquired`) : il fait
/// partie de l'image, et de l'empreinte qu'elle stocke. L'appelant le signale
/// à part (erreurs d'acquisition).
///
/// Sur plusieurs fils quand le réglage le permet (voir `parallele`) ; sinon, une
/// lecture à la fois et d'un bout à l'autre.
pub fn hash_source(src: &dyn ImageSource, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Hashes>> {
    match crate::limits::threads() {
        n if n > 1 && src.len() >= 4 << 20 => parallele::hash_source(src, n, cancel, progress),
        _ => hash_in_order(src, cancel, progress),
    }
}

fn hash_in_order(src: &dyn ImageSource, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Hashes>> {
    let mut d = Digests::new();
    let len = src.len();
    let mut buf = vec![0u8; 1 << 20];
    let (mut pos, mut filled) = (0u64, 0u64);
    while pos < len {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let want = buf.len().min((len - pos) as usize);
        let (n, f, unacquired) = count_filled_split(|| read_full(src, pos, &mut buf[..want]));
        let n = n?;
        filled += f - unacquired;
        if n == 0 {
            break;
        }
        d.update(&buf[..n]);
        pos += n as u64;
        progress(pos, len);
    }
    Ok(Some(d.finish(filled + (len - pos))))
}

/// Empreintes d'un fichier du volume, en comptant les octets manquants.
pub fn hash_node(vol: &Volume, id: u32, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Hashes>> {
    let mut d = Digests::new();
    let len = vol.data_len(id);
    let mut buf = vec![0u8; 1 << 20];
    let (mut pos, mut missing) = (0u64, 0u64);
    while pos < len {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let n = vol.read_node_counted(id, pos, &mut buf, &mut missing)?;
        if n == 0 {
            break;
        }
        d.update(&buf[..n]);
        pos += n as u64;
        progress(pos, len);
    }
    Ok(Some(d.finish(missing + (len - pos) + vol.node(id).size.saturating_sub(len))))
}

/// Chemin utilisable pour créer un fichier : sous Windows, un chemin absolu de
/// plus de 247 caractères reçoit le préfixe `\\?\`, sans lequel il serait refusé.
pub fn long_path(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.as_os_str().to_string_lossy();
        if s.len() >= 248 && p.is_absolute() && !s.starts_with(r"\\?\") {
            return match s.strip_prefix(r"\\") {
                Some(unc) => PathBuf::from(format!(r"\\?\UNC\{unc}")),
                None => PathBuf::from(format!(r"\\?\{s}")),
            };
        }
    }
    p.to_path_buf()
}

/// Crée un fichier qui n'existe pas encore : jamais d'écrasement, même si un
/// autre programme l'a créé entre-temps.
pub fn create_new(dest: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(long_path(dest))
}

/// Copie un fichier de l'image vers le disque de travail et retourne ses
/// empreintes. Le fichier de destination ne doit pas exister. Si des octets
/// n'ont pas pu être lus, `missing` le dit : l'export est incomplet.
///
/// Si la copie échoue en route (erreur de lecture de la preuve, disque de
/// travail plein), le fichier commencé est supprimé : il n'est pas la copie
/// du fichier, et il resterait dans le dossier d'export sans figurer au
/// manifeste. L'erreur est rendue ; à l'appelant de la consigner.
pub fn export_node(vol: &Volume, id: u32, dest: &Path) -> io::Result<Hashes> {
    export_node_with(vol, id, dest, true)
}

/// Comme `export_node` ; `empreintes` faux : la copie se fait sans calculer
/// d'empreinte (MD5, SHA-1 et SHA-256 rendus vides), les octets manquants
/// sont comptés de même.
pub fn export_node_with(vol: &Volume, id: u32, dest: &Path, empreintes: bool) -> io::Result<Hashes> {
    let mut out = create_new(dest)?;
    let copied = copy_node(vol, id, &mut out, empreintes);
    if copied.is_err() {
        drop(out);
        let _ = std::fs::remove_file(long_path(dest));
    }
    copied
}

fn copy_node(vol: &Volume, id: u32, out: &mut File, empreintes: bool) -> io::Result<Hashes> {
    let mut d = empreintes.then(Digests::new);
    let len = vol.data_len(id);
    let mut buf = vec![0u8; 1 << 20];
    let (mut pos, mut missing) = (0u64, 0u64);
    while pos < len {
        let n = vol.read_node_counted(id, pos, &mut buf, &mut missing)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        if let Some(d) = d.as_mut() {
            d.update(&buf[..n]);
        }
        pos += n as u64;
    }
    out.flush()?;
    out.sync_all()?;
    let missing = missing + (len - pos) + vol.node(id).size.saturating_sub(len);
    Ok(match d {
        Some(d) => d.finish(missing),
        None => Hashes { missing, ..Hashes::default() },
    })
}

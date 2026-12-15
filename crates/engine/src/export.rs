//! Copie de fichiers de la preuve vers le disque de travail, commune à
//! l'application et aux outils en ligne de commande : rien n'est jamais
//! écrasé, une copie incomplète est dite, un manifeste est horodaté.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::catalog::{fmt_time_iso, Volume};
use crate::hash::{self, Hashes};

/// Homonymes essayés au plus avant d'abandonner (« 1_nom », « 2_nom »…).
pub const MAX_RENAMES: u32 = 10_000;

/// Copie le fichier `id` du volume vers `dest`, sans jamais écraser : si
/// `dest` existe (export précédent, homonyme), le nom reçoit un numéro en
/// tête (« 1_photo.jpg »). Rend le chemin réellement écrit et les empreintes ;
/// `Hashes::missing` dit si la copie est incomplète. En cas d'erreur, rien
/// n'est laissé sur le disque (voir `hash::export_node`).
pub fn export_unique(vol: &Volume, id: u32, dest: &Path) -> io::Result<(PathBuf, Hashes)> {
    export_unique_with(vol, id, dest, true)
}

/// Comme `export_unique` ; `empreintes` faux : sans calcul d'empreinte (voir
/// `hash::export_node_with`).
pub fn export_unique_with(vol: &Volume, id: u32, dest: &Path, empreintes: bool) -> io::Result<(PathBuf, Hashes)> {
    let name = dest.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    let mut target = dest.to_path_buf();
    let mut n = 1;
    loop {
        match hash::export_node_with(vol, id, &target, empreintes) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < MAX_RENAMES => {
                target = dest.with_file_name(format!("{n}_{name}"));
                n += 1;
            }
            Err(e) => return Err(e),
            Ok(h) => return Ok((target, h)),
        }
    }
}

/// Horodatage UTC d'un manifeste : « 20261128T193012 ». Deux exports dans le
/// même dossier ne s'écrasent pas.
pub fn stamp_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    fmt_time_iso(secs).replace(['-', ':'], "").replace(' ', "T")
}

/// Crée `dir/<base>_<horodatage>.<ext>` sans écraser : un numéro est ajouté
/// si le nom existe déjà (deux exports dans la même seconde).
pub fn create_stamped(dir: &Path, base: &str, ext: &str) -> io::Result<(PathBuf, std::fs::File)> {
    let stamp = stamp_now();
    let mut n = 0;
    loop {
        let name = if n == 0 { format!("{base}_{stamp}.{ext}") } else { format!("{base}_{stamp}_{n}.{ext}") };
        let path = dir.join(name);
        match hash::create_new(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < MAX_RENAMES => n += 1,
            Err(e) => return Err(e),
            Ok(f) => return Ok((path, f)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn horodatage() {
        let s = stamp_now();
        assert_eq!(s.len(), 15, "{s}");
        assert_eq!(&s[8..9], "T");
        assert!(s.chars().filter(|c| *c != 'T').all(|c| c.is_ascii_digit()));
        let dir = std::env::temp_dir().join(format!("oexplore-horodate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (a, _) = create_stamped(&dir, "manifeste", "csv").unwrap();
        let (b, _) = create_stamped(&dir, "manifeste", "csv").unwrap();
        assert_ne!(a, b, "jamais écrasé");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

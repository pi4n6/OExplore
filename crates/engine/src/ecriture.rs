//! Écriture d'un fichier que l'examinateur a choisi (liste, export, affaire).
//!
//! Le contenu va d'abord dans un fichier neuf, à côté de la destination, puis
//! prend sa place d'un seul coup. Le fichier qui portait ce nom n'est donc
//! jamais ouvert en écriture ni vidé : si ce nom est aussi celui d'un fichier
//! de la preuve (lien physique, que rien ne distingue d'un fichier ordinaire),
//! son contenu ne change pas. Et une écriture qui échoue en route (disque
//! plein, arrêt) laisse intact ce qui était là.
//!
//! La garde du support examiné (`garde`) reste à consulter avant : elle seule
//! refuse une destination.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::hash::{create_new, long_path};

/// Fichier en cours d'écriture à côté de `dest`. Abandonné sans `terminer`, il
/// est retiré et `dest` ne change pas.
pub struct Ecriture {
    fichier: Option<File>,
    provisoire: PathBuf,
    dest: PathBuf,
    en_place: bool,
}

impl Ecriture {
    /// Crée le fichier provisoire. Un fichier déjà là sous ce nom (reste d'un
    /// arrêt brutal, fichier d'un autre programme, lien) n'est ni suivi, ni
    /// écrasé, ni retiré : un autre nom est pris.
    pub fn new(dest: &Path) -> io::Result<Ecriture> {
        // Un lien symbolique désigne un autre fichier : c'est celui-là qu'il faut remplacer, pas le lien.
        let dest = match std::fs::symlink_metadata(long_path(dest)) {
            Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(dest)?,
            _ => dest.to_path_buf(),
        };
        let mut refus = None;
        for n in 0..100 {
            let mut nom = dest.as_os_str().to_owned();
            nom.push(if n == 0 { ".tmp".to_string() } else { format!(".{n}.tmp") });
            let provisoire = PathBuf::from(nom);
            match create_new(&provisoire) {
                Ok(f) => return Ok(Ecriture { fichier: Some(f), provisoire, dest, en_place: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => refus = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(refus.unwrap_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists)))
    }

    /// Écrit tout sur le disque, puis met le fichier à sa place.
    pub fn terminer(mut self) -> io::Result<()> {
        if let Some(f) = self.fichier.take() {
            f.sync_all()?;
        }
        std::fs::rename(long_path(&self.provisoire), long_path(&self.dest))?;
        self.en_place = true;
        Ok(())
    }
}

impl Write for Ecriture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.fichier {
            Some(f) => f.write(buf),
            None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.fichier.as_mut().map_or(Ok(()), |f| f.flush())
    }
}

impl Drop for Ecriture {
    fn drop(&mut self) {
        drop(self.fichier.take());
        if !self.en_place {
            let _ = std::fs::remove_file(long_path(&self.provisoire));
        }
    }
}

/// Écrit `data` dans `dest`, d'un seul coup : remplace `std::fs::write` pour
/// tout fichier dont l'examinateur choisit la place.
pub fn ecrire(dest: &Path, data: &[u8]) -> io::Result<()> {
    let mut e = Ecriture::new(dest)?;
    e.write_all(data)?;
    e.terminer()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oexplore-ecriture-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn noms(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    /// Point 10 de la revue du 27 décembre : la destination est un lien physique
    /// vers la preuve. Même si la garde ne le voyait pas, la preuve garde son
    /// contenu. Avant, le fichier était vidé puis réécrit.
    #[test]
    fn un_lien_physique_ne_touche_pas_l_autre_nom() {
        let d = dossier("lien");
        std::fs::write(d.join("preuve.dd"), b"PREUVE").unwrap();
        std::fs::hard_link(d.join("preuve.dd"), d.join("liste.csv")).unwrap();
        ecrire(&d.join("liste.csv"), b"a;b").unwrap();
        assert_eq!(std::fs::read(d.join("preuve.dd")).unwrap(), b"PREUVE");
        assert_eq!(std::fs::read(d.join("liste.csv")).unwrap(), b"a;b");
        assert_eq!(noms(&d), ["liste.csv", "preuve.dd"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Écriture abandonnée : ce qui était là reste, et aucun reste à côté. Un
    /// fichier qui porte déjà le nom provisoire n'est pas touché.
    #[test]
    fn abandon_et_nom_provisoire_deja_pris() {
        let d = dossier("abandon");
        let dest = d.join("liste.csv");
        std::fs::write(&dest, b"ancien").unwrap();
        std::fs::write(d.join("liste.csv.tmp"), b"a un autre").unwrap();
        let mut e = Ecriture::new(&dest).unwrap();
        e.write_all(b"nouv").unwrap();
        assert_eq!(noms(&d).len(), 3);
        drop(e);
        assert_eq!(noms(&d), ["liste.csv", "liste.csv.tmp"]);
        assert_eq!(std::fs::read(&dest).unwrap(), b"ancien");
        ecrire(&dest, b"nouveau").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"nouveau");
        assert_eq!(std::fs::read(d.join("liste.csv.tmp")).unwrap(), b"a un autre");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un lien symbolique reste un lien : le fichier qu'il désigne est remplacé.
    #[cfg(unix)]
    #[test]
    fn lien_symbolique_suivi() {
        let d = dossier("symbolique");
        std::fs::create_dir_all(d.join("ailleurs")).unwrap();
        std::fs::write(d.join("ailleurs/vrai.csv"), b"ancien").unwrap();
        std::os::unix::fs::symlink(d.join("ailleurs/vrai.csv"), d.join("lien.csv")).unwrap();
        ecrire(&d.join("lien.csv"), b"nouveau").unwrap();
        assert!(std::fs::symlink_metadata(d.join("lien.csv")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(d.join("ailleurs/vrai.csv")).unwrap(), b"nouveau");
        let _ = std::fs::remove_dir_all(&d);
    }
}

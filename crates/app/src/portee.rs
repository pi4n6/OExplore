//! Où porte un traitement : toute l'image, ou des éléments choisis (dossiers,
//! conteneurs, fichiers), chacun avec tout ce qu'il contient.
//!
//! Chaque traitement du menu Traitements se lance « Sur : » l'onglet actif, la
//! sélection ou toute l'image. La portée est d'abord figée en une `Emprise`
//! (les éléments choisis), puis résolue en fichiers sur la preuve du moment.
//! Les traitements automatiques gardent l'emprise choisie au lancement et la
//! résolvent de nouveau à chaque étape : ils voient ainsi ce que les étapes
//! précédentes ont ajouté (objets enfants rangés sous leur conteneur, fichiers
//! carvés sous la racine d'un volume entier).
//!
//! Règle unique : un dossier, ou un conteneur dont les objets enfants ont été
//! extraits (un dossier dans l'arborescence), compte pour tout ce qu'il
//! contient, à toute profondeur ; un fichier compte pour lui-même.

use std::collections::HashSet;

use oexplore_engine::catalog::ROOT;
use oexplore_engine::Evidence;

use crate::jobs::Key;

/// Les éléments sur lesquels porte un traitement, figés au moment du choix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Emprise {
    /// Toute l'image : tous ses volumes.
    Image,
    /// Ces éléments, chacun avec ce qu'il contient.
    Elements(Vec<Key>),
}

impl Emprise {
    /// Rien n'est choisi.
    pub fn est_vide(&self) -> bool {
        matches!(self, Emprise::Elements(v) if v.is_empty())
    }

    /// Les fichiers de la portée sur la preuve `ev` (dossiers écartés) : un
    /// dossier ou un conteneur y ajoute tout ce qu'il contient, chaque fichier
    /// n'y figurant qu'une fois. Un élément que la preuve n'a pas (preuve
    /// fermée puis rouverte autrement) est ignoré.
    pub fn fichiers(&self, ev: &Evidence) -> Vec<Key> {
        let racines = match self {
            Emprise::Image => return crate::jobs::all_files(ev),
            Emprise::Elements(v) => v,
        };
        // Une seule racine : ses descendants ne se répètent pas.
        let mut vus: Option<HashSet<Key>> = (racines.len() > 1).then(HashSet::new);
        let mut out = Vec::new();
        let mut garder = |k: Key, out: &mut Vec<Key>| {
            if vus.as_mut().is_none_or(|s| s.insert(k)) {
                out.push(k);
            }
        };
        let mut sous = Vec::new();
        for &(v, id) in racines {
            let Some(vol) = ev.volumes.get(v as usize).filter(|vol| (id as usize) < vol.catalog.nodes.len()) else { continue };
            if id != ROOT && !vol.node(id).is_dir {
                garder((v, id), &mut out);
            }
            sous.clear();
            vol.catalog.descendants(id, &mut sous);
            for &c in &sous {
                if !vol.node(c).is_dir {
                    garder((v, c), &mut out);
                }
            }
        }
        out
    }

    /// Volumes que la portée couvre en entier : toute l'image, ou la racine
    /// d'un volume choisie. Ce sont les seuls où un traitement qui porte sur
    /// un volume entier (carving, analyse du système) reste dans la portée.
    pub fn volumes_entiers(&self, ev: &Evidence) -> Vec<usize> {
        match self {
            Emprise::Image => (0..ev.volumes.len()).collect(),
            Emprise::Elements(v) => {
                let mut out: Vec<usize> = v.iter().filter(|k| k.1 == ROOT && (k.0 as usize) < ev.volumes.len()).map(|k| k.0 as usize).collect();
                out.sort_unstable();
                out.dedup();
                out
            }
        }
    }

    /// Volumes où se trouve au moins un élément de la portée.
    pub fn volumes(&self, ev: &Evidence) -> Vec<usize> {
        match self {
            Emprise::Image => (0..ev.volumes.len()).collect(),
            Emprise::Elements(v) => {
                let mut out: Vec<usize> = v.iter().map(|k| k.0 as usize).filter(|&v| v < ev.volumes.len()).collect();
                out.sort_unstable();
                out.dedup();
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn evidence(test: &str) -> (Arc<Evidence>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("oexplore-portee-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (p, data) in [("a/un.txt", "1"), ("a/b/deux.txt", "2"), ("a/b/c/trois.txt", "3"), ("autre/quatre.txt", "4"), ("cinq.txt", "5")] {
            let f = dir.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, data).unwrap();
        }
        (Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap()), dir)
    }

    fn find(ev: &Evidence, path: &str) -> Key {
        let vol = &ev.volumes[0];
        (0, (0..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == path).unwrap_or_else(|| panic!("{path} absent")))
    }

    fn chemins(ev: &Evidence, keys: &[Key]) -> Vec<String> {
        let mut v: Vec<String> = keys.iter().map(|k| ev.volumes[k.0 as usize].catalog.path(k.1)).collect();
        v.sort();
        v
    }

    #[test]
    fn dossiers_et_fichiers_avec_leur_contenu() {
        let (ev, dir) = evidence("contenu");
        let (a, b, cinq) = (find(&ev, "/a"), find(&ev, "/a/b"), find(&ev, "/cinq.txt"));
        // Un dossier : tous ses fichiers, à toute profondeur ; jamais de dossier.
        assert_eq!(chemins(&ev, &Emprise::Elements(vec![a]).fichiers(&ev)), ["/a/b/c/trois.txt", "/a/b/deux.txt", "/a/un.txt"]);
        // Un dossier et un de ses sous-dossiers, et un fichier : chaque fichier une fois.
        let e = Emprise::Elements(vec![a, b, cinq, cinq]);
        assert_eq!(chemins(&ev, &e.fichiers(&ev)), ["/a/b/c/trois.txt", "/a/b/deux.txt", "/a/un.txt", "/cinq.txt"]);
        // La racine du volume : comme toute l'image ici (un seul volume).
        let racine = Emprise::Elements(vec![find(&ev, "/")]);
        assert_eq!(chemins(&ev, &racine.fichiers(&ev)), chemins(&ev, &Emprise::Image.fichiers(&ev)));
        assert_eq!(racine.volumes_entiers(&ev), [0]);
        // Un dossier ne couvre pas son volume en entier ; il s'y trouve.
        assert!(e.volumes_entiers(&ev).is_empty());
        assert_eq!(e.volumes(&ev), [0]);
        assert_eq!(Emprise::Image.volumes_entiers(&ev), [0]);
        // Rien de choisi, ou des éléments que la preuve n'a pas : aucun fichier.
        assert!(Emprise::Elements(Vec::new()).est_vide());
        assert!(!Emprise::Image.est_vide());
        assert!(Emprise::Elements(vec![(0, u32::MAX), (7, 1)]).fichiers(&ev).is_empty());
        assert!(Emprise::Elements(vec![(7, ROOT)]).volumes_entiers(&ev).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

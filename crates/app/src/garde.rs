//! Garde du support examiné, côté application : la preuve ouverte est connue
//! de tous les écrans par `track`, appelé à chaque image de l'interface (les
//! vues qui exportent — navigation web, courriels, analyse du système — n'ont
//! pas accès à l'application), et `allow` dit à l'application ce que la garde
//! du moteur (`oexplore_engine::garde`) pense d'une destination. Le journal de
//! la session, lui, n'est jamais écrit.
//!
//! La règle elle-même est dans le moteur, commune à l'application et aux
//! outils en ligne de commande : voir `oexplore_engine::garde`.

use std::path::Path;
use std::sync::RwLock;

use oexplore_engine::garde::{check, Guarded, Verdict};
use oexplore_engine::source::ImageFormat;

use crate::jobs::{Bus, Msg};

static CURRENT: RwLock<Option<Guarded>> = RwLock::new(None);

/// Retient la preuve ouverte (format et chemin), ou son absence. Appelé à
/// chaque image : ne fait rien si elle n'a pas changé. Les fichiers de la
/// preuve (segments, extents) ne sont cherchés qu'au changement.
pub fn track(current: Option<(ImageFormat, &Path)>) {
    let same = CURRENT.read().is_ok_and(|g| g.as_ref().map(|g| (g.format, g.path.as_path())) == current);
    if !same {
        *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = current.map(|(format, path)| Guarded::new(format, path));
    }
}

/// Le refus de la garde pour `dest`, sans rien afficher : sa raison, ou
/// `None` si l'écriture est permise (même volume et invérifiable compris,
/// comme pour `allow`). Pour ce qu'OExplore écrit de lui-même, à intervalle
/// régulier (réglages) : un refus ne s'y affiche pas à chaque fois.
pub fn refus(dest: &Path) -> Option<String> {
    refus_de(CURRENT.read().map(|g| g.clone()).unwrap_or_else(|e| e.into_inner().clone()), dest)
}

fn refus_de(guarded: Option<Guarded>, dest: &Path) -> Option<String> {
    match check(&guarded?, dest) {
        Verdict::Refused(reason) => Some(reason),
        _ => None,
    }
}

/// Ce qu'il y a à noter d'une destination permise : sur le même volume que le
/// dossier examiné, ou invérifiable.
fn note(verdict: &Verdict, dest: &Path) -> Option<String> {
    match verdict {
        Verdict::Clear | Verdict::Refused(_) => None,
        Verdict::SameVolume => Some(trf!(
            "Écriture sur le volume du dossier examiné, hors de ce dossier : {}. Les fichiers examinés ne sont pas touchés, mais le volume l'est.", "Writing on the volume of the examined folder, outside that folder: {}. The examined files are not touched, but the volume is.",
            dest.display()
        )),
        Verdict::Unchecked(why) => Some(trf!("Destination non vérifiée ({why}) : {}.", "Destination not verified ({why}): {}.", dest.display())),
    }
}

/// La note qu'`allow` ferait de `dest`, avant d'y écrire.
pub fn remarque(dest: &Path) -> Option<String> {
    let current = CURRENT.read().map(|g| g.clone()).unwrap_or_else(|e| e.into_inner().clone())?;
    note(&check(&current, dest), dest)
}

/// Vérifie `dest` (fichier à créer, ou dossier où écrire) contre la preuve
/// ouverte. Refus : le dit à l'application (fenêtre et journal de la session)
/// et rend faux. Destination permise mais à noter (même volume, invérifiable) :
/// le note au journal de la session et rend vrai.
pub fn allow(bus: &Bus, dest: &Path) -> bool {
    let current = CURRENT.read().map(|g| g.clone()).unwrap_or_else(|e| e.into_inner().clone());
    let Some(guarded) = current else { return true };
    let verdict = check(&guarded, dest);
    if let Some(note) = note(&verdict, dest) {
        bus.send(Msg::Notice(note));
    }
    match verdict {
        Verdict::Refused(reason) => {
            bus.send(Msg::Refused { reason });
            false
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Réglages d'OExplore (app.ron) : refusés dans le dossier examiné, permis
    /// ailleurs, et sans preuve ouverte (audit de la quarante-cinquième passe, M6).
    #[test]
    fn refus_sans_rien_afficher() {
        let d = std::env::temp_dir().join(format!("oexplore-garde-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("preuve/.local/share/OExplore")).unwrap();
        std::fs::create_dir_all(d.join("ailleurs")).unwrap();
        let g = || Some(Guarded::new(ImageFormat::Logical, &d.join("preuve")));
        assert!(refus_de(g(), &d.join("preuve/.local/share/OExplore")).is_some());
        assert_eq!(refus_de(g(), &d.join("ailleurs")), None, "même volume, hors du dossier : permis, comme pour allow");
        assert_eq!(refus_de(None, &d.join("preuve")), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}

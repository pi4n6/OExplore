//! Choix du dossier des fichiers temporaires (`prive::Emplacement`), et sa
//! vérification : le même dans l'onglet « Fichiers temporaires » des
//! Paramètres, dans la fenêtre « Indexer le contenu » et dans celle qui
//! précède les traitements automatiques.
//!
//! Un traitement qui écrit des fichiers temporaires n'est lancé qu'une fois
//! l'emplacement vérifié : hors de la preuve ouverte (garde du support
//! examiné), et un dossier de travail peut y être créé. L'emplacement réglé
//! est proposé (à côté d'OExplore par défaut) ; refusé, il se change sur place,
//! avant que quoi que ce soit ne soit lancé.

use std::path::PathBuf;

use eframe::egui::{self, RichText};

use crate::prive::{self, Emplacement, Retenu};
use crate::theme::Palette;

/// Ce qu'a donné l'essai d'un emplacement : le dossier qui servira, et ce
/// qu'il y a à en noter (même volume que le dossier examiné, invérifiable) ;
/// sinon, pourquoi aucun ne servirait.
type Essai = Result<(Retenu, Option<String>), String>;

/// Le choix de l'emplacement, et ce que les essais ont donné.
#[derive(Default)]
pub struct Choix {
    /// Dernier essai de l'emplacement réglé : l'emplacement essayé, et son résultat.
    essai: Option<(Emplacement, Essai)>,
    /// Dernier dossier choisi et non retenu, et pourquoi.
    ecarte: Option<(PathBuf, String)>,
    /// `en_bref_ui` : les emplacements sont montrés (« Changer… »).
    deplie: bool,
}

/// Essaie l'emplacement `e`, sans rien y laisser (voir `prive::verifier`).
fn essai(e: &Emplacement) -> Essai {
    if matches!(e, Emplacement::Dossier(d) if d.to_str().is_none()) {
        // Le chemin est gardé dans les réglages, écrits en texte.
        return Err(tr!("ce chemin contient des caractères qui ne peuvent pas être enregistrés dans les réglages", "this path contains characters that cannot be saved in the settings").to_string());
    }
    let r = prive::verifier(e)?;
    let remarque = crate::garde::remarque(&r.chemin);
    Ok((r, remarque))
}

impl Choix {
    /// Essaie l'emplacement réglé, `e`.
    pub fn essayer(&mut self, e: &Emplacement) {
        self.essai = Some((e.clone(), essai(e)));
    }

    /// L'emplacement `e` a été essayé, et servira.
    pub fn est_bon(&self, e: &Emplacement) -> bool {
        matches!(&self.essai, Some((x, Ok(_))) if x == e)
    }

    /// Les emplacements possibles, celui de `e` coché. Un dossier choisi n'est
    /// retenu que s'il est utilisable. `detail` : avec ce qu'il faut savoir de
    /// chacun (onglet des Paramètres).
    pub fn emplacements_ui(&mut self, ui: &mut egui::Ui, e: &mut Emplacement, pal: &Palette, detail: bool) {
        let weak = |ui: &mut egui::Ui, text: &str| {
            ui.add(egui::Label::new(RichText::new(text).small().color(pal.weak)).wrap());
        };
        let chemin = |ui: &mut egui::Ui, text: String| {
            ui.add(egui::Label::new(RichText::new(text).small().monospace().color(pal.weak)).wrap());
        };
        let mut choisir = false;
        ui.radio_value(e, Emplacement::Executable, tr!("À côté d'OExplore (par défaut)", "Next to OExplore (default)"));
        ui.indent("temporaires_defaut", |ui| {
            chemin(ui, prive::defaut().map_or_else(|| tr!("(dossier d'OExplore inconnu)", "(OExplore folder unknown)").to_string(), |d| d.display().to_string()));
            if detail {
                weak(
                    ui,
                    tr!("Une copie portable d'OExplore, lancée depuis un support d'outils, n'écrit ainsi rien dans le dossier temporaire du poste. \
                     Le dossier est créé à la première utilisation, et retiré à la fermeture s'il est vide. S'il n'est pas utilisable \
                     (support protégé en écriture, OExplore installé dans un dossier réservé, dossier d'un autre compte), le dossier \
                     temporaire du système le remplace, et le journal le dit.", "A portable copy of OExplore, launched from a tools medium, thus writes nothing in the computer's temporary folder. The folder is created on first use, and removed on closing if it is empty. If it is not usable (write-protected medium, OExplore installed in a reserved folder, folder of another account), the system's temporary folder replaces it, and the log says so."),
                );
            }
        });
        ui.radio_value(e, Emplacement::Systeme, tr!("Dossier temporaire du système", "System temporary folder"));
        ui.indent("temporaires_systeme", |ui| {
            chemin(ui, std::env::temp_dir().display().to_string());
        });
        let choisi = match e {
            Emplacement::Dossier(d) => Some(d.clone()),
            _ => None,
        };
        ui.horizontal(|ui| {
            choisir |= ui.radio(choisi.is_some(), tr!("Autre dossier", "Other folder")).clicked() && choisi.is_none();
            choisir |= ui.button(if choisi.is_some() { tr!("Choisir un autre dossier…", "Choose another folder…") } else { tr!("Choisir…", "Choose…") }).clicked();
        });
        if detail || choisi.is_some() {
            ui.indent("temporaires_choisi", |ui| {
                if let Some(d) = &choisi {
                    chemin(ui, d.display().to_string());
                }
                if detail {
                    weak(
                        ui,
                        tr!("Un support d'outils, un disque de travail. Ce dossier n'est jamais remplacé par un autre : s'il est introuvable \
                         (support débranché) ou refusé par la garde, le traitement n'est pas lancé, et le journal dit pourquoi.", "A tools medium, a working disk. This folder is never replaced by another: if it cannot be found (medium unplugged) or is refused by the guard, the task is not started, and the log says why."),
                    );
                }
            });
        }
        if choisir {
            let mut dialog = rfd::FileDialog::new().set_title(tr!("Dossier des fichiers temporaires", "Temporary files folder"));
            if let Some(d) = &choisi {
                dialog = dialog.set_directory(d);
            }
            if let Some(d) = dialog.pick_folder() {
                self.retenir(e, d);
            }
        }
    }

    /// Un dossier vient d'être choisi : essayé, et retenu dans `e` s'il est
    /// utilisable ; sinon `e` reste, et le motif est montré.
    fn retenir(&mut self, e: &mut Emplacement, dossier: PathBuf) {
        let nouveau = Emplacement::Dossier(dossier.clone());
        match essai(&nouveau) {
            Err(pourquoi) if nouveau != *e => self.ecarte = Some((dossier, pourquoi)),
            r => {
                self.ecarte = None;
                *e = nouveau.clone();
                self.essai = Some((nouveau, r));
            }
        }
    }

    /// Ce que le dernier essai de `e` a donné, et pourquoi un dossier choisi
    /// n'a pas été retenu.
    pub fn verdict_ui(&self, ui: &mut egui::Ui, e: &Emplacement, pal: &Palette) {
        let warn = |ui: &mut egui::Ui, text: String| {
            let color = ui.visuals().warn_fg_color;
            ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
        };
        let refus = |ui: &mut egui::Ui, text: String| {
            ui.add(egui::Label::new(RichText::new(text).color(pal.deleted)).wrap());
        };
        if let Some((d, pourquoi)) = &self.ecarte {
            let pourquoi = pourquoi.trim_end_matches('.');
            refus(ui, trf!("✖ {} n'a pas été retenu : {pourquoi}.", "✖ {} was not kept: {pourquoi}.", d.display()));
        }
        match &self.essai {
            Some((x, Ok((r, remarque)))) if x == e => {
                match &r.remplace {
                    None => {
                        ui.add(egui::Label::new(trf!("✔ Utilisable : {}", "✔ Usable: {}", r.chemin.display())).wrap());
                    }
                    Some(pourquoi) => warn(
                        ui,
                        trf!("⚠ Le dossier à côté d'OExplore n'est pas utilisable ({pourquoi}) : le dossier temporaire du système le remplacera, {}.", "⚠ The folder next to OExplore is not usable ({pourquoi}): the system's temporary folder will replace it, {}.", r.chemin.display()),
                    ),
                }
                if let Some(remarque) = remarque {
                    warn(ui, format!("⚠ {remarque}"));
                }
            }
            Some((x, Err(pourquoi))) if x == e => {
                let pourquoi = pourquoi.trim_end_matches('.');
                refus(ui, trf!("✖ Inutilisable : {pourquoi}.", "✖ Unusable: {pourquoi}."));
            }
            _ => {}
        }
    }

    /// Avant un traitement qui écrit des fichiers temporaires : l'emplacement
    /// réglé est proposé et essayé aussitôt, et de nouveau dès qu'il change.
    pub fn avant_traitement_ui(&mut self, ui: &mut egui::Ui, e: &mut Emplacement, pal: &Palette) {
        ui.strong(tr!("Dossier des fichiers temporaires", "Temporary files folder"));
        ui.add(
            egui::Label::new(
                RichText::new(tr!("Le texte extrait par l'indexation y est rangé pendant la session, puis effacé à la fermeture. L'emplacement est vérifié maintenant : il ne doit pas \
                 être sur la preuve. Le choix est gardé (Réglages > Paramètres > Fichiers temporaires).", "The text extracted by indexing is stored there during the session, then erased on closing. The location is checked now: it must not be on the evidence. The choice is kept (Settings > Preferences > Temporary files)."))
                .small()
                .color(pal.weak),
            )
            .wrap(),
        );
        self.emplacements_ui(ui, e, pal, false);
        self.essayer_si_change(e);
        self.verdict_ui(ui, e, pal);
    }

    /// Comme `avant_traitement_ui`, en deux lignes tant que l'emplacement réglé
    /// convient : ce que l'essai a donné, et « Changer… », qui montre les
    /// emplacements possibles. Ils le sont d'eux-mêmes s'il ne convient pas.
    pub fn en_bref_ui(&mut self, ui: &mut egui::Ui, e: &mut Emplacement, pal: &Palette) {
        self.essayer_si_change(e);
        ui.horizontal(|ui| {
            ui.label(tr!("Dossier des fichiers temporaires, vérifié avant l'indexation", "Temporary files folder, checked before indexing"));
            if !self.deplie && self.est_bon(e) {
                self.deplie = ui.button(tr!("Changer…", "Change…")).clicked();
            }
        });
        if self.deplie || !self.est_bon(e) {
            self.deplie = true;
            self.emplacements_ui(ui, e, pal, false);
            self.essayer_si_change(e);
        }
        self.verdict_ui(ui, e, pal);
    }

    fn essayer_si_change(&mut self, e: &Emplacement) {
        if self.essai.as_ref().is_none_or(|(x, _)| x != e) {
            self.essayer(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un dossier choisi n'est retenu que s'il est utilisable ; sinon
    /// l'emplacement réglé reste, et le motif est gardé pour l'affichage.
    #[test]
    fn dossier_choisi_retenu_s_il_est_utilisable() {
        let d = std::env::temp_dir().join(format!("oexplore-choix-temporaires-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut choix = Choix::default();
        let mut e = Emplacement::Dossier(d.clone());
        choix.essayer(&e);
        assert!(choix.est_bon(&e), "{:?}", choix.essai);
        // Introuvable : pas retenu, et l'emplacement réglé reste vérifié.
        choix.retenir(&mut e, d.join("absent"));
        assert_eq!(e, Emplacement::Dossier(d.clone()));
        assert!(choix.est_bon(&e) && choix.ecarte.as_ref().is_some_and(|x| x.1.contains("introuvable")), "{:?}", choix.ecarte);
        std::fs::create_dir_all(d.join("autre")).unwrap();
        choix.retenir(&mut e, d.join("autre"));
        assert_eq!(e, Emplacement::Dossier(d.join("autre")));
        assert!(choix.est_bon(&e) && choix.ecarte.is_none());
        std::fs::remove_dir(d.join("autre")).unwrap();
        assert!(std::fs::read_dir(&d).unwrap().next().is_none(), "l'essai n'y laisse rien");
        // Un autre emplacement n'est pas tenu pour vérifié.
        assert!(!choix.est_bon(&Emplacement::Executable));
        let _ = std::fs::remove_dir_all(&d);
    }
}

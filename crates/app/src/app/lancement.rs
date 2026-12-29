//! Avant les traitements automatiques : le dossier des fichiers temporaires.
//!
//! L'indexation du contenu écrit le texte extrait dans un dossier de travail,
//! et vient tard dans l'enchaînement. Un emplacement que la garde refuse, ou
//! inutilisable, ne se découvrait qu'à cette étape, parfois des heures après
//! le lancement. Il est maintenant proposé et vérifié avant la première, et le
//! dossier de travail créé aussitôt : l'étape l'a déjà quand vient son tour.
//!
//! La fenêtre ne s'ouvre qu'une fois par preuve, et seulement si l'indexation
//! est parmi les étapes : aucun autre traitement n'écrit de fichier temporaire.

use super::*;

/// Des traitements automatiques demandés, en attente de l'emplacement des
/// fichiers temporaires. La portée est figée au clic, comme sans la fenêtre.
pub(super) struct AvantAuto {
    pub(super) steps: Vec<Step>,
    pub(super) emprise: Emprise,
    pub(super) portee: String,
    pub(super) choix: crate::temporaires::Choix,
}

impl App {
    /// Lance l'enchaînement attendu, avec ou sans l'indexation. Le dossier de
    /// travail est créé d'abord ; s'il ne peut pas l'être (support débranché
    /// entre-temps), rien n'est lancé et la fenêtre le dit.
    pub(super) fn confirmer_auto(&mut self, sans_index: bool) {
        let Some(mut a) = self.avant_auto.take() else { return };
        if sans_index {
            a.steps.retain(|s| *s != Step::Index);
        } else {
            crate::prive::regler(&self.settings.temporaires);
            if let Err(e) = self.sh.contenu.travail(&self.sh.bus) {
                if let Some(e) = e {
                    self.log(trf!("ATTENTION : dossier des fichiers temporaires inutilisable : {e}.", "WARNING: temporary files folder unusable: {e}."));
                }
                a.choix.essayer(&self.settings.temporaires);
                self.avant_auto = Some(a);
                return;
            }
        }
        self.lancer_auto(a.steps, a.emprise, a.portee);
    }

    /// Fenêtre « Lancer les traitements automatiques » : l'emplacement des
    /// fichiers temporaires, vérifié avant la première étape.
    pub(super) fn avant_auto_window(&mut self, ctx: &egui::Context) {
        let Some(a) = &mut self.avant_auto else { return };
        let (mut open, mut lancer, mut sans_index, mut annuler) = (true, false, false, false);
        let pal = self.sh.pal;
        let temporaires = &mut self.settings.temporaires;
        egui::Window::new(tr!("Lancer les traitements automatiques", "Run automatic processing")).open(&mut open).collapsible(false).resizable(false).default_width(520.0).show(ctx, |ui| {
            ui.add(egui::Label::new(trf!("Sur : {}", "On: {}", a.portee)).wrap());
            ui.add(egui::Label::new(RichText::new(trf!("Étapes : {}.", "Steps: {}.", auto::order_text(&a.steps))).small().color(pal.weak)).wrap());
            ui.separator();
            a.choix.avant_traitement_ui(ui, temporaires, &pal);
            ui.add_space(6.0);
            let bon = a.choix.est_bon(temporaires);
            ui.horizontal(|ui| {
                lancer = ui
                    .add_enabled(bon, egui::Button::new(tr!("Lancer les traitements", "Run the processing")))
                    .on_disabled_hover_text(tr!("Choisissez d'abord un emplacement utilisable pour les fichiers temporaires", "First choose a usable location for the temporary files"))
                    .clicked();
                if !bon && a.steps.iter().any(|s| *s != Step::Index) {
                    sans_index = ui
                        .button(tr!("Lancer sans l'indexation", "Run without indexing"))
                        .on_hover_text(tr!("Aucune autre étape n'écrit de fichier temporaire. L'indexation pourra être lancée ensuite (Traitements > Indexer le contenu).", "No other step writes temporary files. Indexing can be started later (Processing > Index the content)."))
                        .clicked();
                }
                annuler = ui.button(tr!("Annuler", "Cancel")).clicked();
            });
        });
        if lancer || sans_index {
            self.confirmer_auto(sans_index);
        } else if !open || annuler {
            self.avant_auto = None;
        }
    }
}

//! Menu Balises : « Ajouter une balise… » et « Gérer les balises… ».
//!
//! Une balise est un libellé que l'examinateur pose sur des éléments, fichiers
//! ou dossiers (`case::Tag`), sans commentaire. Un élément peut porter
//! plusieurs balises (`case::Balises`) : en poser une s'ajoute à celles qu'il
//! porte déjà. Baliser un dossier balise le dossier lui-même, pas son contenu.
//! Les balises créées forment un catalogue : une balise reste listée,
//! même quand plus aucun élément ne la porte, jusqu'à ce qu'on la supprime. Le
//! catalogue est enregistré avec l'affaire.
//!
//! Les opérations sur les balises sont ici, sans interface, pour être
//! essayées ; les fenêtres rendent à l'application ce qu'il faut faire.

use std::collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap};

use eframe::egui::{self, RichText};

use crate::app::{Action, Shared};
use crate::case::Balises;
use crate::jobs::Key;
use crate::theme::Palette;

/// Nom de balise tel qu'il est gardé : sans espaces autour ; `None` s'il est vide.
pub fn clean(name: &str) -> Option<String> {
    let t = name.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Les balises d'un élément en une ligne, dans l'ordre du menu Balises :
/// « à verser, photo » (colonne « Balise », exports, infobulles).
pub fn texte(b: &Balises) -> String {
    b.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// Toutes les balises, du catalogue et posées, avec le nombre d'éléments qui
/// portent chacune, triées par nom. Les raccourcis Ctrl+1 à Ctrl+9 suivent cet ordre.
pub fn list(tags: &HashMap<Key, Balises>, names: &BTreeSet<String>) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<&str, usize> = names.iter().map(|n| (n.as_str(), 0)).collect();
    for b in tags.values() {
        for label in b.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
            *counts.entry(label).or_default() += 1;
        }
    }
    counts.into_iter().map(|(l, n)| (l.to_string(), n)).collect()
}

/// Par balise : combien des éléments `keys` la portent.
pub fn dans(tags: &HashMap<Key, Balises>, keys: &[Key]) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = BTreeMap::new();
    for b in keys.iter().filter_map(|k| tags.get(k)) {
        for label in b {
            *out.entry(label.clone()).or_default() += 1;
        }
    }
    out
}

/// Éléments qui portent cette balise, dans l'ordre des volumes et des nœuds.
pub fn items(tags: &HashMap<Key, Balises>, label: &str) -> Vec<Key> {
    let mut out: Vec<Key> = tags.iter().filter(|(_, b)| b.contains(label)).map(|(k, _)| *k).collect();
    out.sort_unstable();
    out
}

/// Pose `label` sur `keys`, à côté des balises qu'ils portent déjà. Rend le
/// nombre d'éléments qui ne la portaient pas encore.
pub fn pose(tags: &mut HashMap<Key, Balises>, keys: &[Key], label: &str) -> usize {
    let mut changed = 0;
    for k in keys {
        if tags.entry(*k).or_default().insert(label.to_string()) {
            changed += 1;
        }
    }
    changed
}

/// Retire la balise `label` de ceux des `keys` qui la portent ; leurs autres
/// balises restent. Un élément qui n'en porte plus aucune n'est plus annoté.
/// Rend le nombre d'éléments dont la balise a été retirée.
pub fn unpose(tags: &mut HashMap<Key, Balises>, keys: &[Key], label: &str) -> usize {
    let mut removed = 0;
    for k in keys {
        if let Entry::Occupied(mut e) = tags.entry(*k) {
            if e.get_mut().remove(label) {
                removed += 1;
                if e.get().is_empty() {
                    e.remove();
                }
            }
        }
    }
    removed
}

/// Renomme une balise sur tous les éléments qui la portent. Vers un nom qui
/// existe déjà, les deux balises sont réunies (un élément qui portait les
/// deux n'en garde qu'une). Rend le nombre d'éléments renommés.
pub fn rename(tags: &mut HashMap<Key, Balises>, names: &mut BTreeSet<String>, from: &str, to: &str) -> usize {
    let mut n = 0;
    for b in tags.values_mut() {
        if b.remove(from) {
            b.insert(to.to_string());
            n += 1;
        }
    }
    names.remove(from);
    names.insert(to.to_string());
    n
}

/// Supprime une balise : retirée de tous les éléments (leurs autres balises
/// restent), puis du catalogue. Rend le nombre d'éléments qui la portaient.
pub fn delete(tags: &mut HashMap<Key, Balises>, names: &mut BTreeSet<String>, label: &str) -> usize {
    let keys = items(tags, label);
    let n = unpose(tags, &keys, label);
    names.remove(label);
    n
}

/// Raccourci clavier de la balise de rang `i` dans `list` : les neuf premières.
pub fn shortcut(i: usize) -> Option<String> {
    (i < 9).then(|| format!("Ctrl+{}", i + 1))
}

/// Contenu du sous-menu « Baliser » d'un menu contextuel (liste, vignettes,
/// arborescence) : une nouvelle balise, l'une des balises existantes, ou la
/// gestion des balises. `keys` : les éléments visés, fichiers ou dossiers.
/// Une balise que portent déjà tous les éléments visés est cochée (✔) : la
/// choisir la leur retire ; une autre s'ajoute à celles qu'ils portent.
pub fn menu(ui: &mut egui::Ui, sh: &mut Shared, keys: &[Key]) {
    if ui
        .button(tr!("Nouvelle balise…", "New tag…"))
        .on_hover_text(tr!("Balise de l'examinateur, reprise dans le rapport et l'affaire ; elle s'ajoute à celles que l'élément porte déjà", "Examiner's tag, included in the report and the case; it is added to those the item already bears"))
        .clicked()
    {
        sh.actions.push(Action::Tag(keys.to_vec()));
        ui.close();
    }
    let balises = sh.balises();
    if !balises.is_empty() {
        let portees = dans(&sh.tags, keys);
        ui.separator();
        ui.weak(tr!("Balises existantes", "Existing tags"));
        for (i, (label, count)) in balises.iter().enumerate() {
            let tous = !keys.is_empty() && portees.get(label).copied().unwrap_or(0) == keys.len();
            let texte = if tous { format!("✔ {label}  ({count})") } else { format!("{label}  ({count})") };
            let btn = egui::Button::new(texte).shortcut_text(shortcut(i).unwrap_or_default());
            let r = ui.add(btn);
            let r = if tous {
                r.on_hover_text(tr!("Déjà posée : la retirer (les autres balises restent)", "Already applied: remove it (the other tags stay)"))
            } else {
                r.on_hover_text(tr!("La poser, à côté des balises déjà portées", "Apply it, next to the tags already borne"))
            };
            if r.clicked() {
                sh.actions.push(if tous { Action::RetireBalise(keys.to_vec(), label.clone()) } else { Action::ApplyBalise(keys.to_vec(), label.clone()) });
                ui.close();
            }
        }
    }
    ui.separator();
    if ui.button(tr!("Gérer les balises…", "Manage tags…")).on_hover_text(tr!("Renommer, supprimer, afficher les éléments d'une balise (menu Balises)", "Rename, delete, show the items of a tag (Tags menu)")).clicked() {
        sh.actions.push(Action::ManageBalises);
        ui.close();
    }
}

/// Titre du sous-menu « Baliser » pour `n` éléments visés.
pub fn menu_title(n: usize) -> String {
    if n > 1 {
        trf!("Baliser ({n} éléments)", "Tag ({n} items)")
    } else {
        tr!("Baliser", "Tag").to_string()
    }
}

// ------------------------------------------------------------ Ajouter une balise

/// Fenêtre « Ajouter une balise ».
#[derive(Default)]
pub struct AddDialog {
    pub open: bool,
    name: String,
    /// La poser aussitôt sur la sélection de l'onglet actif (fichiers et dossiers).
    apply: bool,
    error: Option<String>,
    focus: bool,
}

/// Ce que la fenêtre demande, une fois validée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    pub name: String,
    /// Poser la balise sur la sélection de l'onglet actif.
    pub apply: bool,
}

impl AddDialog {
    /// Ouvre la fenêtre, vide ; la case « poser sur la sélection » est cochée
    /// quand des éléments (fichiers ou dossiers) sont sélectionnés.
    pub fn show(&mut self, selection: usize) {
        *self = AddDialog { open: true, apply: selection > 0, focus: true, ..Default::default() };
    }

    /// `selection` : éléments sélectionnés dans l'onglet actif, fichiers et
    /// dossiers ; `existing` : les balises (`list`).
    pub fn ui(&mut self, ctx: &egui::Context, selection: usize, existing: &[(String, usize)], pal: &Palette) -> Option<Added> {
        if !self.open {
            return None;
        }
        let (mut open, mut submit, mut cancel) = (true, false, false);
        let name = clean(&self.name);
        let known = name.as_deref().and_then(|n| existing.iter().find(|(l, _)| l == n)).map(|(_, c)| *c);
        let apply = self.apply && selection > 0;
        egui::Window::new(tr!("Ajouter une balise", "Add a tag")).open(&mut open).collapsible(false).resizable(false).default_width(440.0).show(ctx, |ui| {
            ui.label(tr!("Nom de la balise", "Tag name"));
            let r = ui.add(egui::TextEdit::singleline(&mut self.name).hint_text(tr!("à verser au dossier, photo suspecte…", "to add to the file, suspicious photo…")).desired_width(f32::INFINITY));
            if std::mem::take(&mut self.focus) {
                r.request_focus();
            }
            if r.changed() {
                self.error = None;
            }
            submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if let Some(n) = known {
                let text = if apply {
                    trf!("Cette balise existe déjà ({n} élément(s)) : elle sera posée sur la sélection.", "This tag already exists ({n} item(s)): it will be applied to the selection.")
                } else {
                    trf!("Cette balise existe déjà ({n} élément(s)).", "This tag already exists ({n} item(s)).")
                };
                ui.label(RichText::new(text).small().color(pal.weak));
            }
            ui.add_space(4.0);
            ui.add_enabled_ui(selection > 0, |ui| {
                ui.checkbox(&mut self.apply, trf!("La poser sur la sélection de l'onglet actif ({selection} élément(s))", "Apply it to the active tab's selection ({selection} item(s))"))
                    .on_disabled_hover_text(tr!("Aucun élément sélectionné dans l'onglet actif.", "No item selected in the active tab."));
            });
            if selection == 0 {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            tr!("Aucun élément sélectionné : la balise est créée, à poser ensuite (clic droit « Baliser », Ctrl+1 à Ctrl+9, \
                             ou Balises > Gérer les balises).", "No item selected: the tag is created, to be applied later (right-click “Tag”, Ctrl+1 to Ctrl+9, or Tags > Manage tags)."),
                        )
                        .small()
                        .color(pal.weak),
                    )
                    .wrap(),
                );
            }
            if let Some(e) = &self.error {
                ui.colored_label(ui.visuals().warn_fg_color, e);
            }
            ui.weak(tr!("Reprise dans le rapport d'examen, la liste des fichiers et l'affaire ; notée au journal de la session.", "Shown in the examination report, the file list and the case; noted in the session log."));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                submit |= ui.add_enabled(name.is_some(), egui::Button::new(tr!("Ajouter", "Add"))).clicked();
                cancel = ui.button(tr!("Annuler", "Cancel")).clicked();
            });
        });
        if cancel || !open {
            self.open = false;
            return None;
        }
        if !submit {
            return None;
        }
        let name = name?;
        if known.is_some() && !apply {
            self.error = Some(trf!("« {name} » existe déjà.", "“{name}” already exists."));
            return None;
        }
        self.open = false;
        Some(Added { name, apply })
    }
}

// ------------------------------------------------------------ Gérer les balises

/// Ce que demande la fenêtre « Gérer les balises ».
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManageAction {
    /// Créer une balise, sans la poser.
    Create(String),
    /// Ouvrir dans un onglet les éléments qui portent cette balise.
    Show(String),
    /// La poser sur la sélection de l'onglet actif.
    Pose(String),
    /// La retirer des éléments sélectionnés qui la portent.
    Unpose(String),
    Rename { from: String, to: String },
    Delete(String),
}

/// Fenêtre « Gérer les balises ».
#[derive(Default)]
pub struct ManageWindow {
    pub open: bool,
    new_name: String,
    /// Balise en cours de renommage, et le nom saisi.
    renaming: Option<(String, String)>,
    /// Balise dont la suppression attend confirmation.
    deleting: Option<String>,
    error: Option<String>,
    /// Le champ du renommage prend le clavier à son ouverture.
    rename_focus: bool,
}

/// Ce que la fenêtre montre : les balises, et la sélection de l'onglet actif.
pub struct ManageInput<'a> {
    /// Les balises (`list`).
    pub balises: &'a [(String, usize)],
    /// Éléments sélectionnés dans l'onglet actif, fichiers et dossiers.
    pub selection: usize,
    /// Par balise : combien des éléments sélectionnés la portent.
    pub in_selection: &'a HashMap<String, usize>,
}

impl ManageWindow {
    pub fn show(&mut self) {
        self.open = true;
        self.error = None;
    }

    pub fn ui(&mut self, ctx: &egui::Context, input: ManageInput, pal: &Palette) -> Option<ManageAction> {
        if !self.open {
            return None;
        }
        let ManageInput { balises, selection, in_selection } = input;
        // Une balise disparue entre-temps (renommée, supprimée) n'est plus en cours d'édition.
        if self.renaming.as_ref().is_some_and(|(from, _)| !balises.iter().any(|(l, _)| l == from)) {
            self.renaming = None;
        }
        if self.deleting.as_ref().is_some_and(|d| !balises.iter().any(|(l, _)| l == d)) {
            self.deleting = None;
        }
        let mut action = None;
        let mut open = true;
        egui::Window::new(tr!("Gérer les balises", "Manage tags")).open(&mut open).collapsible(false).resizable(true).default_width(640.0).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(tr!("Nouvelle balise", "New tag"));
                let r = ui.add(egui::TextEdit::singleline(&mut self.new_name).desired_width(240.0));
                if r.changed() {
                    self.error = None;
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let name = clean(&self.new_name);
                if (ui.add_enabled(name.is_some(), egui::Button::new(tr!("Créer", "Create"))).on_hover_text(tr!("Créée sans être posée : elle s'ajoute à la liste ci-dessous", "Created without being applied: it is added to the list below")).clicked() || enter)
                    && name.is_some()
                {
                    let name = name.unwrap_or_default();
                    if balises.iter().any(|(l, _)| *l == name) {
                        self.error = Some(trf!("« {name} » existe déjà.", "“{name}” already exists."));
                    } else {
                        self.new_name.clear();
                        action = Some(ManageAction::Create(name));
                    }
                }
            });
            if let Some(e) = &self.error {
                ui.colored_label(ui.visuals().warn_fg_color, e);
            }
            ui.separator();
            if balises.is_empty() {
                ui.weak(tr!("Aucune balise. Créez-en une ci-dessus, par Balises > Ajouter une balise, ou d'un clic droit « Baliser » sur des éléments.", "No tag. Create one above, with Tags > Add a tag, or by right-clicking “Tag” on items."));
            } else {
                ui.label(trf!("{} balise(s) ; sélection de l'onglet actif : {selection} élément(s).", "{} tag(s); active tab selection: {selection} item(s).", balises.len()));
                egui::ScrollArea::vertical().max_height(380.0).auto_shrink([false, true]).show(ui, |ui| {
                    egui::Grid::new("gerer_balises").num_columns(3).striped(true).spacing([10.0, 6.0]).show(ui, |ui| {
                        for (i, (label, count)) in balises.iter().enumerate() {
                            let renaming = self.renaming.as_ref().is_some_and(|(f, _)| f == label);
                            let deleting = self.deleting.as_deref() == Some(label.as_str());
                            if renaming {
                                let mut done = None;
                                if let Some((_, draft)) = self.renaming.as_mut() {
                                    let r = ui.add(egui::TextEdit::singleline(draft).desired_width(200.0));
                                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                        done = Some(true);
                                    }
                                    if std::mem::take(&mut self.rename_focus) {
                                        r.request_focus();
                                    }
                                }
                                ui.label(trf!("{count} élément(s)", "{count} item(s)"));
                                let draft = self.renaming.as_ref().and_then(|(_, d)| clean(d));
                                ui.horizontal(|ui| {
                                    if ui.add_enabled(draft.is_some(), egui::Button::new(tr!("Renommer", "Rename"))).clicked() {
                                        done = Some(true);
                                    }
                                    if ui.button(tr!("Annuler", "Cancel")).clicked() {
                                        done = Some(false);
                                    }
                                    match draft.as_deref() {
                                        Some(d) if d != label && balises.iter().any(|(l, _)| l == d) => {
                                            ui.label(RichText::new(trf!("« {d} » existe déjà : les deux balises seront réunies.", "“{d}” already exists: the two tags will be merged.")).small().color(ui.visuals().warn_fg_color));
                                        }
                                        _ => {}
                                    }
                                });
                                match done {
                                    Some(true) => {
                                        if let Some(to) = draft.filter(|d| d != label) {
                                            action = Some(ManageAction::Rename { from: label.clone(), to });
                                        }
                                        self.renaming = None;
                                    }
                                    Some(false) => self.renaming = None,
                                    None => {}
                                }
                                ui.end_row();
                                continue;
                            }
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(label).strong());
                                if let Some(s) = shortcut(i) {
                                    ui.label(RichText::new(s).small().color(pal.weak)).on_hover_text(tr!("Pose cette balise sur la sélection de l'onglet actif", "Applies this tag to the active tab's selection"));
                                }
                            });
                            ui.label(trf!("{count} élément(s)", "{count} item(s)"));
                            ui.horizontal(|ui| {
                                if deleting {
                                    let what = if *count > 0 { trf!("Retirée de {count} élément(s), puis supprimée.", "Removed from {count} item(s), then deleted.") } else { tr!("Supprimée de la liste.", "Deleted from the list.").to_string() };
                                    ui.label(RichText::new(what).small());
                                    if ui.button(tr!("Supprimer", "Delete")).clicked() {
                                        action = Some(ManageAction::Delete(label.clone()));
                                        self.deleting = None;
                                    }
                                    if ui.button(tr!("Annuler", "Cancel")).clicked() {
                                        self.deleting = None;
                                    }
                                    return;
                                }
                                let mine = in_selection.get(label).copied().unwrap_or(0);
                                if ui
                                    .add_enabled(*count > 0, egui::Button::new(tr!("Afficher", "Show")).small())
                                    .on_hover_text(tr!("Ouvre dans un onglet les éléments qui portent cette balise", "Opens the items bearing this tag in a tab"))
                                    .on_disabled_hover_text(tr!("Aucun élément ne porte cette balise.", "No item bears this tag."))
                                    .clicked()
                                {
                                    action = Some(ManageAction::Show(label.clone()));
                                }
                                if ui
                                    .add_enabled(selection > 0, egui::Button::new(tr!("Poser sur la sélection", "Apply to the selection")).small())
                                    .on_hover_text(trf!("Sur les {selection} élément(s) sélectionné(s) de l'onglet actif, fichiers ou dossiers", "On the {selection} selected item(s) of the active tab, files or folders"))
                                    .on_disabled_hover_text(tr!("Aucun élément sélectionné dans l'onglet actif.", "No item selected in the active tab."))
                                    .clicked()
                                {
                                    action = Some(ManageAction::Pose(label.clone()));
                                }
                                if ui
                                    .add_enabled(mine > 0, egui::Button::new(tr!("Retirer de la sélection", "Remove from the selection")).small())
                                    .on_hover_text(trf!("Des {mine} élément(s) sélectionné(s) qui la portent", "From the {mine} selected item(s) that bear it"))
                                    .on_disabled_hover_text(tr!("Aucun des éléments sélectionnés ne porte cette balise.", "None of the selected items bears this tag."))
                                    .clicked()
                                {
                                    action = Some(ManageAction::Unpose(label.clone()));
                                }
                                if ui.add(egui::Button::new(tr!("Renommer…", "Rename…")).small()).on_hover_text(tr!("Sur tous les éléments qui la portent ; vers un nom existant, les deux balises sont réunies", "On all the items that bear it; to an existing name, the two tags are merged")).clicked() {
                                    self.renaming = Some((label.clone(), label.clone()));
                                    self.rename_focus = true;
                                    self.deleting = None;
                                }
                                if ui.add(egui::Button::new(tr!("Supprimer…", "Delete…")).small()).on_hover_text(tr!("La retire de tous les éléments et de la liste", "Removes it from all items and from the list")).clicked() {
                                    self.deleting = Some(label.clone());
                                    self.renaming = None;
                                }
                            });
                            ui.end_row();
                        }
                    });
                });
            }
            ui.separator();
            ui.add(
                egui::Label::new(
                    RichText::new(
                        tr!("Une balise se pose sur des fichiers comme sur des dossiers (le dossier lui-même, pas son contenu). \
                         Un élément peut en porter plusieurs : en poser une s'ajoute à celles qu'il porte déjà. \
                         Elle reste dans la liste, même quand plus aucun élément ne la porte, jusqu'à ce qu'elle soit supprimée. \
                         Ctrl+1 à Ctrl+9 posent les neuf premières sur la sélection ; le filtre « Balise » du panneau de gauche ne garde que les éléments des balises cochées, une ou plusieurs, et écarte ceux des balises à « - ». \
                         Chaque changement est noté au journal de la session ; les balises sont enregistrées avec l'affaire.", "A tag can be applied to files as well as folders (the folder itself, not its content). An item can bear several: applying one adds it to those it already bears. It stays in the list, even when no item bears it any more, until it is deleted. Ctrl+1 to Ctrl+9 apply the first nine to the selection; the left panel's “Tag” filter keeps only the items of the checked tags, one or more, and sets aside those of tags at “-”. Each change is noted in the session log; tags are saved with the case."),
                    )
                    .small()
                    .color(pal.weak),
                )
                .wrap(),
            );
        });
        if !open {
            self.open = false;
            self.renaming = None;
            self.deleting = None;
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(labels: &[&str]) -> Balises {
        labels.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn liste_reunit_catalogue_et_balises_posees() {
        let mut tags = HashMap::new();
        tags.insert((0, 1), tag(&["photo"]));
        tags.insert((0, 2), tag(&["photo", "à verser"]));
        tags.insert((1, 3), tag(&[""]));
        let names: BTreeSet<String> = ["à verser".to_string(), "photo".to_string(), "vide".to_string()].into();
        // Une balise du catalogue sans élément reste listée, avec 0 ; un libellé vide n'est pas une balise.
        // Un élément qui en porte deux compte pour chacune.
        assert_eq!(list(&tags, &names), vec![("photo".to_string(), 2), ("vide".to_string(), 0), ("à verser".to_string(), 1)]);
        assert_eq!(items(&tags, "photo"), vec![(0, 1), (0, 2)]);
        assert_eq!(items(&tags, "à verser"), vec![(0, 2)]);
        assert_eq!(dans(&tags, &[(0, 1), (0, 2), (0, 9)]), BTreeMap::from([("photo".to_string(), 2), ("à verser".to_string(), 1)]));
        assert_eq!(texte(&tags[&(0, 2)]), "photo, à verser");
        assert_eq!((shortcut(0).as_deref(), shortcut(8).as_deref(), shortcut(9)), (Some("Ctrl+1"), Some("Ctrl+9"), None));
        assert_eq!((clean("  x  ").as_deref(), clean("   ")), (Some("x"), None));
    }

    /// Poser une balise l'ajoute à celles que l'élément porte déjà : un
    /// élément peut en porter plusieurs.
    #[test]
    fn poser_ajoute_la_balise() {
        let mut tags = HashMap::new();
        tags.insert((0, 1), tag(&["ancienne"]));
        assert_eq!(pose(&mut tags, &[(0, 1), (0, 2)], "nouvelle"), 2);
        assert_eq!((tags[&(0, 1)].clone(), tags[&(0, 2)].clone()), (tag(&["ancienne", "nouvelle"]), tag(&["nouvelle"])));
        // Déjà posée : rien ne change.
        assert_eq!(pose(&mut tags, &[(0, 1)], "nouvelle"), 0);
        assert_eq!(pose(&mut tags, &[(0, 1)], "troisième"), 1);
        assert_eq!(tags[&(0, 1)], tag(&["ancienne", "nouvelle", "troisième"]));
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn retirer_garde_les_autres_balises() {
        let mut tags = HashMap::new();
        tags.insert((0, 1), tag(&["x"]));
        tags.insert((0, 2), tag(&["x", "z"]));
        tags.insert((0, 3), tag(&["y"]));
        // Seuls les éléments qui portent la balise sont touchés ; leurs autres
        // balises restent, et celui qui n'en porte plus n'est plus annoté du tout.
        assert_eq!(unpose(&mut tags, &[(0, 1), (0, 2), (0, 3), (0, 9)], "x"), 2);
        assert!(!tags.contains_key(&(0, 1)));
        assert_eq!(tags[&(0, 2)], tag(&["z"]));
        assert_eq!(tags[&(0, 3)], tag(&["y"]));
    }

    #[test]
    fn renommer_et_reunir() {
        let mut tags = HashMap::new();
        tags.insert((0, 1), tag(&["a"]));
        tags.insert((0, 2), tag(&["b"]));
        tags.insert((0, 3), tag(&["a", "b"]));
        let mut names: BTreeSet<String> = ["a".to_string(), "b".to_string(), "vide".to_string()].into();
        assert_eq!(rename(&mut tags, &mut names, "a", "c"), 2);
        assert_eq!(tags[&(0, 1)], tag(&["c"]));
        assert_eq!(list(&tags, &names), vec![("b".to_string(), 2), ("c".to_string(), 2), ("vide".to_string(), 0)]);
        // Vers un nom existant : les deux balises n'en font plus qu'une ; un
        // élément qui portait les deux n'en garde qu'une.
        assert_eq!(rename(&mut tags, &mut names, "c", "b"), 2);
        assert_eq!(list(&tags, &names), vec![("b".to_string(), 3), ("vide".to_string(), 0)]);
        assert_eq!(tags[&(0, 3)], tag(&["b"]));
        // Une balise sans élément se renomme aussi.
        assert_eq!(rename(&mut tags, &mut names, "vide", "plus vide"), 0);
        assert!(names.contains("plus vide") && !names.contains("vide"));
    }

    #[test]
    fn supprimer_retire_partout() {
        let mut tags = HashMap::new();
        tags.insert((0, 1), tag(&["x"]));
        tags.insert((1, 1), tag(&["x", "y"]));
        tags.insert((1, 2), tag(&["y"]));
        let mut names: BTreeSet<String> = ["x".to_string(), "y".to_string()].into();
        assert_eq!(delete(&mut tags, &mut names, "x"), 2);
        assert_eq!(list(&tags, &names), vec![("y".to_string(), 2)]);
        assert!(!tags.contains_key(&(0, 1)));
        assert_eq!(tags[&(1, 1)], tag(&["y"]));
    }

    /// La fenêtre « Ajouter une balise » n'a plus de commentaire : elle rend le
    /// nom, et s'il faut la poser sur la sélection.
    #[test]
    fn ajouter_sans_commentaire() {
        let ctx = egui::Context::default();
        let pal = crate::theme::palette(true);
        let mut d = AddDialog::default();
        d.show(2);
        d.name = "  à verser ".into();
        let mut rendu = None;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            rendu = d.ui(ctx, 2, &[], &pal);
        });
        // Rien de validé sans clic ni Entrée ; la fenêtre reste ouverte, cochée pour la sélection.
        assert!(rendu.is_none() && d.open && d.apply);
    }
}

//! Onglet « Objets enfants » : le bilan de la dernière extraction (conteneurs
//! extraits, objets enfants ajoutés, formats, anomalies) et les entrées dont le
//! CRC-32 n'a pas été vérifié. Les objets eux-mêmes se parcourent dans
//! l'arborescence, comme des dossiers.

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::catalog::Volume;
use oexplore_engine::container::Report;
use oexplore_engine::Evidence;

use crate::jobs::Key;
use crate::theme::Palette;

/// Bilan d'une extraction d'objets enfants.
pub struct ChildrenReport {
    /// Sur quoi elle portait.
    pub scope: String,
    /// Début du traitement (ISO 8601, UTC).
    pub debut: String,
    /// Réglages d'extraction, en toutes lettres.
    pub details: String,
    pub report: Report,
}

/// Ce que l'affichage demande à son hôte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ChildAction {
    None,
    /// Parcourir ce conteneur.
    OpenDir(Key),
    /// Ouvrir la fenêtre des entrées dont le CRC-32 n'est pas vérifié.
    OpenUnverified,
}

fn place(vol: &Volume, id: u32) -> String {
    format!("{}{}", vol.short_place(), vol.catalog.path(id))
}

/// Dessine le bilan. `waiting` : entrées encore à vérifier dans toute la preuve.
pub fn show(ui: &mut egui::Ui, r: &ChildrenReport, ev: Option<&Evidence>, waiting: usize, pal: &Palette) -> ChildAction {
    let mut action = ChildAction::None;
    let rep = &r.report;
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(RichText::new(trf!("Objets enfants · {}", "Child objects · {}", r.scope)).strong()).truncate());
    });
    ui.weak(trf!("Extraction lancée le {}. {}", "Extraction started on {}. {}", crate::app::when(&r.debut), r.details));
    ui.separator();
    egui::Grid::new("enfants_bilan").num_columns(2).spacing([14.0, 3.0]).show(ui, |ui| {
        ui.label(tr!("Conteneurs extraits", "Extracted containers"));
        ui.label(rep.containers.to_string());
        ui.end_row();
        ui.label(tr!("Objets enfants ajoutés", "Child objects added"));
        ui.label(rep.children.to_string());
        ui.end_row();
        if !rep.formats.is_empty() {
            ui.label("Formats");
            ui.label(rep.formats.iter().map(|(n, c)| trf!("{} : {c}", "{}: {c}", oexplore_engine::sig::type_label(n))).collect::<Vec<_>>().join(" · "));
            ui.end_row();
        }
        ui.label("Anomalies");
        ui.label(rep.problems.len().to_string());
        ui.end_row();
    });
    if rep.interrupted {
        ui.colored_label(ui.visuals().warn_fg_color, tr!("Extraction interrompue : le bilan est partiel.", "Extraction interrupted: the summary is partial."));
    }
    if let Some((used, physical)) = rep.memory_full {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            trf!(
                "Extraction arrêtée avant la fin : la mémoire du poste était presque pleine ({} occupés par OExplore sur {}). Ce qui est extrait reste. Pour la suite, extrayez par parties (sélection, onglet), ou sur un poste qui a plus de mémoire.", "Extraction stopped before the end: this computer's memory was almost full ({} used by OExplore out of {}). What has been extracted remains. For the rest, extract in parts (selection, tab), or on a computer with more memory.",
                oexplore_engine::catalog::fmt_size(used),
                oexplore_engine::catalog::fmt_size(physical)
            ),
        );
    }
    ui.horizontal(|ui| {
        if waiting > 0 {
            ui.label(trf!("{waiting} entrée(s) d'archive dont le CRC-32 n'est pas vérifié.", "{waiting} archive entry(ies) whose CRC-32 is not verified."));
            if ui.button(tr!("Entrées non traitées…", "Unprocessed entries…")).on_hover_text(tr!("Choisir celles dont le CRC-32 est à recalculer", "Choose those whose CRC-32 is to be recomputed")).clicked() {
                action = ChildAction::OpenUnverified;
            }
        } else {
            ui.weak(tr!("Aucune entrée en attente de vérification de son CRC-32.", "No entry waiting for verification of its CRC-32."));
        }
    });
    if !rep.problems.is_empty() {
        egui::CollapsingHeader::new(format!("Anomalies ({})", rep.problems.len())).id_salt("enfants_anomalies").show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(140.0).id_salt("enfants_anomalies_defil").show(ui, |ui| {
                for p in &rep.problems {
                    ui.add(egui::Label::new(RichText::new(p).small().color(pal.weak)).wrap());
                }
            });
        });
    }
    ui.separator();
    let Some(ev) = ev else { return action };
    if rep.extracted.is_empty() {
        ui.weak(tr!("Aucun conteneur extrait par ce traitement : les conteneurs de la portée avaient déjà leurs objets enfants, ou ne sont pas d'un format qu'OExplore sait ouvrir.", "No container extracted by this task: the containers of the scope already had their child objects, or are not in a format OExplore can open."));
        return action;
    }
    ui.strong(tr!("Conteneurs extraits", "Extracted containers"));
    let mut clicked = None;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .auto_shrink(false)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(160.0).clip(true))
        .column(Column::initial(90.0).at_least(50.0).clip(true))
        .column(Column::initial(110.0).at_least(60.0).clip(true))
        .header(22.0, |mut h| {
            for t in [tr!("Conteneur", "Container"), "Format", tr!("Objets enfants", "Child objects")] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(20.0, rep.extracted.len(), |mut row| {
                let e = &rep.extracted[row.index()];
                let Some(vol) = ev.volumes.get(e.vol) else { return };
                row.col(|ui| {
                    ui.add(egui::Label::new(place(vol, e.node)).truncate().selectable(false));
                });
                row.col(|ui| {
                    ui.label(oexplore_engine::sig::type_label(e.format));
                });
                row.col(|ui| {
                    ui.label(e.children.to_string());
                });
                if row.response().double_clicked() {
                    clicked = Some((e.vol as u16, e.node));
                }
            });
        });
    if let Some(k) = clicked {
        action = ChildAction::OpenDir(k);
    }
    ui.weak(tr!("Double-clic sur une ligne : parcourir le conteneur.", "Double-click on a row: browse the container."));
    action
}

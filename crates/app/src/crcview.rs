//! Fenêtre « Entrées non traitées » : les entrées d'archive dont le CRC-32 n'a
//! pas été recalculé à l'extraction (au-dessus du seuil de taille, volume par
//! archive dépassé, vérification automatique désactivée, lecture interrompue),
//! en tableau, avec le choix de celles à vérifier maintenant.

use std::collections::HashSet;

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::catalog::fmt_size;
use oexplore_engine::container::CrcSkip;
use oexplore_engine::Evidence;

use crate::jobs::Key;
use crate::theme::Palette;

/// Où en est la vérification d'une entrée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrcState {
    /// À vérifier.
    Waiting,
    /// CRC-32 recalculé : conforme.
    Ok,
    /// CRC-32 recalculé : différent de celui de l'archive (contenu altéré).
    Bad,
    /// La lecture a échoué ou a été interrompue : à refaire.
    Failed,
}

/// Une entrée d'archive rangée dans l'arborescence, dont le CRC-32 est (ou était) à vérifier.
#[derive(Clone, Debug)]
pub struct CrcEntry {
    pub key: Key,
    pub size: u64,
    /// CRC-32 que l'archive annonce.
    pub crc: u32,
    pub why: CrcSkip,
    pub state: CrcState,
}

impl CrcEntry {
    pub fn pending(&self) -> bool {
        matches!(self.state, CrcState::Waiting | CrcState::Failed)
    }
}

/// Ce que la fenêtre demande à son hôte.
#[derive(Clone, PartialEq, Eq)]
pub enum CrcAction {
    None,
    /// Vérifier ces entrées (leurs clés).
    Verify(Vec<Key>),
    /// Ouvrir ce fichier dans un onglet.
    Open(Key),
}

#[derive(Default)]
pub struct CrcWindow {
    pub open: bool,
    selected: HashSet<Key>,
    /// Montrer aussi les entrées déjà vérifiées.
    show_done: bool,
    /// Lignes affichées (indices dans les entrées), plus grosses d'abord.
    order: Vec<usize>,
    /// Ce pour quoi `order` a été calculé : (version des entrées, entrées déjà vérifiées montrées).
    built: Option<(u64, bool)>,
}

fn why_label(w: CrcSkip) -> &'static str {
    match w {
        CrcSkip::Off => tr!("automatique désactivé", "automatic disabled"),
        CrcSkip::Size => tr!("au-dessus du seuil", "above the threshold"),
        CrcSkip::Budget => tr!("volume par archive dépassé", "volume per archive exceeded"),
        CrcSkip::Unreadable => tr!("lecture interrompue", "reading interrupted"),
    }
}

/// Ce que la fenêtre affiche.
pub struct CrcInput<'a> {
    pub entries: &'a [CrcEntry],
    /// Change quand `entries` change.
    pub version: u64,
    /// Entrées dont la vérification est en cours.
    pub running: &'a HashSet<Key>,
    pub ev: Option<&'a Evidence>,
    /// Une vérification est déjà en cours.
    pub busy: bool,
}

impl CrcWindow {
    /// Dessine la fenêtre si elle est ouverte.
    pub fn ui(&mut self, ctx: &egui::Context, input: CrcInput, pal: &Palette) -> CrcAction {
        let CrcInput { entries, version, running, ev, busy } = input;
        if !self.open {
            return CrcAction::None;
        }
        let mut action = CrcAction::None;
        let mut open = true;
        // Les entrées disparues (preuve changée) ne restent pas cochées.
        if self.built.is_none() {
            self.selected.retain(|k| entries.iter().any(|e| e.key == *k));
        }
        if self.built != Some((version, self.show_done)) {
            let show_done = self.show_done;
            self.order = (0..entries.len()).filter(|&i| show_done || entries[i].pending()).collect();
            self.order.sort_by(|&a, &b| entries[b].size.cmp(&entries[a].size).then(entries[a].key.cmp(&entries[b].key)));
            self.built = Some((version, show_done));
            let shown: HashSet<Key> = self.order.iter().map(|&i| entries[i].key).collect();
            self.selected.retain(|k| shown.contains(k));
        }
        let waiting = entries.iter().filter(|e| e.pending()).count();
        let (ok, bad) = (entries.iter().filter(|e| e.state == CrcState::Ok).count(), entries.iter().filter(|e| e.state == CrcState::Bad).count());
        egui::Window::new(tr!("Entrées non traitées (CRC-32 des objets enfants)", "Unprocessed entries (CRC-32 of child objects)")).open(&mut open).collapsible(false).default_size([780.0, 480.0]).show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    tr!("Entrées d'archive ZIP dont le CRC-32 n'a pas été recalculé à l'extraction. Vérifier une entrée la décompresse entièrement \
                     et compare le résultat au CRC-32 annoncé par l'archive : un écart la marque « somme de contrôle fausse » (contenu altéré). \
                     Le seuil se règle dans Réglages > Paramètres > Analyse des objets enfants.", "ZIP archive entries whose CRC-32 was not recomputed at extraction. Verifying an entry decompresses it entirely and compares the result with the CRC-32 announced by the archive: a mismatch marks it “wrong checksum” (altered content). The threshold is set in Settings > Preferences > Child object analysis."),
                )
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(trf!("{waiting} à vérifier", "{waiting} to verify"));
                ui.label(trf!("· {ok} conforme(s)", "· {ok} valid"));
                if bad > 0 {
                    ui.label(RichText::new(trf!("· {bad} ALTÉRÉE(S)", "· {bad} ALTERED")).strong().color(pal.deleted));
                } else {
                    ui.label(tr!("· 0 altérée", "· 0 altered"));
                }
                if ui.checkbox(&mut self.show_done, tr!("Montrer aussi les entrées déjà vérifiées", "Also show entries already verified")).changed() {
                    self.built = None;
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr!("Tout cocher", "Check all")).clicked() {
                    self.selected = self.order.iter().map(|&i| &entries[i]).filter(|e| e.pending() && !running.contains(&e.key)).map(|e| e.key).collect();
                }
                if ui.button(tr!("Tout décocher", "Uncheck all")).clicked() {
                    self.selected.clear();
                }
                let chosen: Vec<&CrcEntry> = self.order.iter().map(|&i| &entries[i]).filter(|e| self.selected.contains(&e.key)).collect();
                let bytes: u64 = chosen.iter().map(|e| e.size).sum();
                let label = trf!("Vérifier la sélection ({} entrée(s), {})", "Verify the selection ({} entry(ies), {})", chosen.len(), fmt_size(bytes));
                if ui
                    .add_enabled(!busy && !chosen.is_empty(), egui::Button::new(label))
                    .on_disabled_hover_text(tr!("Rien de coché, ou une vérification est déjà en cours.", "Nothing checked, or a verification is already running."))
                    .clicked()
                {
                    action = CrcAction::Verify(chosen.iter().map(|e| e.key).collect());
                }
                let all: Vec<Key> = entries.iter().filter(|e| e.pending() && !running.contains(&e.key)).map(|e| e.key).collect();
                let all_bytes: u64 = entries.iter().filter(|e| e.pending()).map(|e| e.size).sum();
                if ui.add_enabled(!busy && !all.is_empty(), egui::Button::new(trf!("Vérifier tout ({}, {})", "Verify all ({}, {})", all.len(), fmt_size(all_bytes)))).clicked() {
                    action = CrcAction::Verify(all);
                }
                if busy {
                    ui.spinner();
                    ui.weak(tr!("Vérification en cours (arrêt possible depuis la barre d'état).", "Verification in progress (can be stopped from the status bar)."));
                }
            });
            ui.separator();
            if self.order.is_empty() {
                ui.weak(if entries.is_empty() {
                    tr!("Aucune entrée en attente : toutes celles de l'extraction ont été vérifiées, ou aucune archive ZIP n'a été extraite.", "No pending entry: all those of the extraction have been verified, or no ZIP archive was extracted.")
                } else {
                    tr!("Plus aucune entrée à vérifier.", "No more entries to verify.")
                });
                return;
            }
            let Some(ev) = ev else { return };
            let mut toggled: Option<Key> = None;
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .auto_shrink(false)
                .sense(Sense::click())
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(26.0))
                .column(Column::remainder().at_least(180.0).clip(true))
                .column(Column::initial(90.0).at_least(60.0).clip(true))
                .column(Column::initial(170.0).at_least(80.0).clip(true))
                .column(Column::initial(100.0).at_least(70.0).clip(true))
                .header(22.0, |mut h| {
                    for t in ["", tr!("Entrée (dans l'archive)", "Entry (in the archive)"), tr!("Taille", "Size"), tr!("Pourquoi", "Why"), tr!("État", "Status")] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, self.order.len(), |mut row| {
                        let e = &entries[self.order[row.index()]];
                        let Some(vol) = ev.volumes.get(e.key.0 as usize) else { return };
                        let is_running = running.contains(&e.key);
                        row.col(|ui| {
                            let mut on = self.selected.contains(&e.key);
                            if ui.add_enabled(e.pending() && !is_running, egui::Checkbox::without_text(&mut on)).changed() {
                                toggled = Some(e.key);
                            }
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(format!("{}{}", vol.short_place(), vol.catalog.path(e.key.1))).truncate().selectable(false));
                        });
                        row.col(|ui| {
                            ui.label(fmt_size(e.size));
                        });
                        row.col(|ui| {
                            ui.label(why_label(e.why));
                        });
                        row.col(|ui| {
                            let text = match (e.state, is_running) {
                                (_, true) => RichText::new(tr!("en cours…", "running…")),
                                (CrcState::Waiting, _) => RichText::new(tr!("à vérifier", "to verify")),
                                (CrcState::Ok, _) => RichText::new(tr!("conforme", "valid")),
                                (CrcState::Bad, _) => RichText::new(tr!("ALTÉRÉE", "ALTERED")).strong().color(pal.deleted),
                                (CrcState::Failed, _) => RichText::new(tr!("lecture impossible", "cannot read")).color(ui.visuals().warn_fg_color),
                            };
                            ui.label(text);
                        });
                        let resp = row.response();
                        if resp.double_clicked() {
                            action = CrcAction::Open(e.key);
                        }
                    });
                });
            if let Some(k) = toggled {
                if !self.selected.remove(&k) {
                    self.selected.insert(k);
                }
            }
            ui.weak(tr!("Case à cocher : choisir les entrées à vérifier. Double-clic sur une ligne : ouvrir le fichier.", "Checkbox: choose the entries to verify. Double-click on a row: open the file."));
        });
        if !open {
            self.open = false;
        }
        action
    }
}

//! Onglet « Analyse du système » : le rapport d'une installation de Windows,
//! de Linux ou de macOS, rangé par familles d'artefacts (système,
//! utilisateurs, exécution, fichiers, réseau, périphériques, persistance,
//! journaux), avec une vue d'ensemble, une chronologie qui réunit toutes les
//! lignes datées, des tableaux triables et filtrables, et leurs exports.

use std::sync::Arc;

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::os::{Group, Mark, Report, Row, Section, Table};

use crate::dates::Horloge;
use crate::jobs::{Bus, Key, Msg};
use crate::theme::Palette;
use oexplore_engine::catalog::{Stamp, TimeBasis};

/// Ce que l'affichage demande à son hôte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OsAction {
    None,
    /// Ouvrir le fichier d'où vient une ligne.
    OpenFile(Key),
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum Page {
    #[default]
    Overview,
    Chrono,
    Section(usize),
}

/// Une ligne de la chronologie : date, et la ligne d'origine (section, tableau, ligne).
struct Event {
    time: i64,
    /// L'instant en UTC : une heure locale située dans le fuseau de la preuve, s'il y en a un.
    utc: i64,
    at: (u32, u32, u32),
    /// « Prefetch › Programmes exécutés ».
    artifact: String,
    text: String,
}

/// Ce qui a donné la liste affichée.
#[derive(Clone, PartialEq)]
struct Built {
    report: usize,
    page: Page,
    table: usize,
    filter: String,
    marked: bool,
    sort: Option<(usize, bool)>,
    bulk: bool,
}

#[derive(Default)]
pub struct OsView {
    page: Page,
    table: usize,
    filter: String,
    marked_only: bool,
    /// Colonne de tri et sens ; `None` : l'ordre du rapport (les plus récentes d'abord).
    sort: Option<(usize, bool)>,
    rows: Vec<u32>,
    built: Option<Built>,
    selected: Option<u32>,
    reveal: bool,
    /// Chronologie, construite à la demande : (rapport, journaux compris, lignes).
    chrono: Option<(usize, bool, Arc<Vec<Event>>)>,
    with_bulk: bool,
    /// Fuseau de la preuve et affichage des dates : un changement refait la chronologie.
    horloge: Horloge,
}

/// Base d'une ligne datée : heure locale du poste examiné, ou UTC.
fn basis(row: &Row) -> TimeBasis {
    if row.local {
        TimeBasis::Local
    } else {
        TimeBasis::Utc
    }
}

/// Date d'une ligne pour une colonne, signalée hors de la plage plausible.
fn when_short(h: &Horloge, row: &Row, t: i64) -> String {
    let s = h.short(t, basis(row));
    if oexplore_engine::os::plausible(t).is_some() {
        s
    } else {
        format!("{s} ({})", oexplore_engine::os::out_of_range())
    }
}

fn mark_glyph(m: Mark) -> &'static str {
    match m {
        Mark::Deleted => "✖",
        Mark::Notable => "⚠",
        Mark::None => "",
    }
}

fn mark_color(m: Mark, pal: &Palette) -> Option<egui::Color32> {
    match m {
        Mark::Deleted => Some(pal.deleted),
        Mark::Notable => Some(pal.orphan),
        Mark::None => None,
    }
}

/// Texte d'une ligne pour la chronologie : ses cellules non vides, sauf la
/// date elle-même (que le moteur écrit en ISO 8601), au format des dates.
fn row_text(t: &Table, r: &Row, h: &Horloge) -> String {
    let when = r.time.map(oexplore_engine::catalog::fmt_time_iso).unwrap_or_default();
    r.cells
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.trim().is_empty() && !c.starts_with(&when))
        .map(|(i, c)| trf!("{} : {}", "{}: {}", t.columns.get(i).map(String::as_str).unwrap_or(""), h.cellule(c)))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Cellules d'une ligne telles qu'elles sont montrées : les dates au format choisi.
fn shown_cells(row: &Row, h: &Horloge) -> Vec<String> {
    row.cells.iter().map(|c| h.cellule(c).into_owned()).collect()
}

fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
        (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        _ => a.to_lowercase().cmp(&b.to_lowercase()),
    }
}

impl OsView {
    pub fn reset(&mut self) {
        *self = OsView::default();
    }

    pub fn show(&mut self, ui: &mut egui::Ui, r: &Arc<Report>, bus: &Bus, pal: &Palette, horloge: &Horloge) -> OsAction {
        if self.horloge != *horloge {
            self.horloge = horloge.clone();
            self.chrono = None;
            self.built = None;
        }
        let mut action = OsAction::None;
        ui.add(egui::Label::new(RichText::new(format!("{} · {}", r.install.title, r.title)).strong()).truncate());
        let marked: usize = r.sections.iter().flat_map(|s| &s.tables).flat_map(|t| &t.rows).filter(|x| x.mark == Mark::Notable).count();
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button(tr!("Exporter le rapport (HTML)…", "Export the report (HTML)…"))
                    .on_hover_text(tr!("Toutes les sections, leurs faits, remarques et tableaux, dans un fichier HTML autonome", "All sections, their facts, remarks and tables, in a self-contained HTML file"))
                    .clicked()
                {
                    export_html(r, bus);
                }
                let can_csv = !matches!(self.page, Page::Overview);
                if ui
                    .add_enabled(can_csv, egui::Button::new(tr!("Exporter le tableau (CSV)…", "Export the table (CSV)…")))
                    .on_hover_text(tr!("Les lignes affichées (filtre compris), toutes colonnes, en CSV (UTF-8)", "The displayed rows (filter included), all columns, as CSV (UTF-8)"))
                    .on_disabled_hover_text(tr!("Choisissez d'abord un artefact ou la chronologie", "First choose an artifact or the timeline"))
                    .clicked()
                {
                    self.export_csv(r, bus);
                }
                ui.add(
                    egui::Label::new(
                        RichText::new(trf!(
                            "{} section(s), {} ligne(s), {marked} signalée(s) · lecture seule, rien n'est rejoué ni réparé sur la preuve", "{} section(s), {} row(s), {marked} flagged · read-only, nothing is replayed or repaired on the evidence",
                            r.sections.len(),
                            r.rows()
                        ))
                        .color(pal.weak),
                    )
                    .truncate(),
                );
            });
        });
        if !r.notes.is_empty() {
            egui::CollapsingHeader::new(RichText::new(trf!("⚠ {} remarque(s) sur l'analyse", "⚠ {} remark(s) on the analysis", r.notes.len())).color(pal.mismatch))
                .id_salt("os_notes")
                .show(ui, |ui| {
                    for n in &r.notes {
                        ui.label(n);
                    }
                });
        }
        ui.separator();
        egui::SidePanel::left(egui::Id::new(("os_sections", Arc::as_ptr(r) as usize)))
            .resizable(true)
            .default_width(250.0)
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("os_liste").auto_shrink(false).show(ui, |ui| self.sidebar(ui, r, pal));
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.inner_margin(egui::Margin { left: 8, ..Default::default() }))
            .show_inside(ui, |ui| {
                action = match self.page {
                    Page::Overview => self.overview(ui, r, pal),
                    Page::Chrono => self.chronology(ui, r, pal),
                    Page::Section(i) => match r.sections.get(i) {
                        Some(s) => self.section(ui, r, i, s, pal),
                        None => OsAction::None,
                    },
                };
            });
        action
    }

    fn go(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            self.table = 0;
            self.sort = None;
            self.selected = None;
        }
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, r: &Report, pal: &Palette) {
        if ui.add(egui::Button::selectable(self.page == Page::Overview, tr!("Vue d'ensemble", "Overview"))).clicked() {
            self.go(Page::Overview);
        }
        if ui
            .add(egui::Button::selectable(self.page == Page::Chrono, tr!("Chronologie", "Timeline")))
            .on_hover_text(tr!("Toutes les lignes datées de toutes les sections, de la plus récente à la plus ancienne", "All dated rows of all sections, from the most recent to the oldest"))
            .clicked()
        {
            self.go(Page::Chrono);
        }
        for g in Group::ALL {
            let secs: Vec<(usize, &Section)> = r.sections.iter().enumerate().filter(|(_, s)| s.group == g).collect();
            if secs.is_empty() {
                continue;
            }
            ui.add_space(6.0);
            ui.label(RichText::new(g.label()).small().color(pal.weak));
            for (i, s) in secs {
                let n = s.rows();
                let flagged = s.tables.iter().flat_map(|t| &t.rows).filter(|x| x.mark == Mark::Notable).count();
                let mut text = RichText::new(if n > 0 { format!("{} ({n})", s.title) } else { s.title.clone() });
                if flagged > 0 {
                    text = text.color(pal.orphan);
                }
                let resp = ui.add(egui::Button::selectable(self.page == Page::Section(i), text));
                let resp = if flagged > 0 {
                    resp.on_hover_text(trf!("{flagged} ligne(s) signalée(s)", "{flagged} flagged row(s)"))
                } else {
                    resp
                };
                if resp.clicked() {
                    self.go(Page::Section(i));
                }
            }
        }
    }

    fn overview(&mut self, ui: &mut egui::Ui, r: &Report, pal: &Palette) -> OsAction {
        let mut action = OsAction::None;
        egui::ScrollArea::vertical().id_salt("os_ensemble").auto_shrink(false).show(ui, |ui| {
            ui.heading(&r.title);
            let places: Vec<String> = r.install.volumes.iter().map(|v| format!("volume {}", v + 1)).collect();
            ui.weak(format!("{} — {}", r.install.title, places.join(", ")));
            if r.cancelled {
                ui.colored_label(pal.deleted, tr!("Analyse interrompue : résultats incomplets.", "Analysis interrupted: incomplete results."));
            }
            if let Some(s) = r.sections.iter().find(|s| s.group == Group::System && !s.facts.is_empty()) {
                ui.add_space(8.0);
                if let Some(a) = facts(ui, s, pal, &self.horloge, "os_faits_ensemble") {
                    action = a;
                }
            }
            ui.add_space(10.0);
            ui.label(RichText::new(tr!("Artefacts lus", "Artifacts read")).strong());
            egui::Grid::new("os_bilan").num_columns(5).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in [tr!("Famille", "Family"), tr!("Artefact", "Artifact"), tr!("Lignes", "Rows"), tr!("Signalées", "Flagged"), tr!("Effacées", "Deleted")] {
                    ui.label(RichText::new(h).color(pal.weak));
                }
                ui.end_row();
                for (i, s) in r.sections.iter().enumerate() {
                    let count = |m: Mark| s.tables.iter().flat_map(|t| &t.rows).filter(|x| x.mark == m).count();
                    ui.label(s.group.label());
                    if ui.link(&s.title).clicked() {
                        self.go(Page::Section(i));
                    }
                    ui.label(s.rows().to_string());
                    let n = count(Mark::Notable);
                    ui.label(if n > 0 { RichText::new(n.to_string()).color(pal.orphan) } else { RichText::new("") });
                    let d = count(Mark::Deleted);
                    ui.label(if d > 0 { RichText::new(d.to_string()).color(pal.deleted) } else { RichText::new("") });
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            ui.weak(tr!("Les lignes signalées (⚠) méritent un examen : emplacement inhabituel, échec de connexion, journal effacé, accès à distance, compte privilégié… Elles ne sont pas des preuves en elles-mêmes. Les lignes barrées d'un ✖ viennent d'éléments effacés.", "Flagged rows (⚠) deserve examination: unusual location, logon failure, cleared log, remote access, privileged account… They are not evidence in themselves. Rows struck with a ✖ come from deleted items."));
        });
        action
    }

    fn ensure_chrono(&mut self, r: &Arc<Report>) -> Arc<Vec<Event>> {
        let key = Arc::as_ptr(r) as usize;
        if let Some((k, bulk, c)) = &self.chrono {
            if *k == key && *bulk == self.with_bulk {
                return c.clone();
            }
        }
        let mut v = Vec::new();
        for (si, s) in r.sections.iter().enumerate() {
            for (ti, t) in s.tables.iter().enumerate() {
                if t.bulk && !self.with_bulk {
                    continue;
                }
                for (ri, row) in t.rows.iter().enumerate() {
                    if let Some(time) = row.time {
                        v.push(Event {
                            time,
                            utc: self.horloge.to_utc(time, basis(row)).0,
                            at: (si as u32, ti as u32, ri as u32),
                            artifact: format!("{} › {}", s.title, t.title),
                            text: row_text(t, row, &self.horloge),
                        });
                    }
                }
            }
        }
        v.sort_by_key(|e| std::cmp::Reverse(e.utc));
        let c = Arc::new(v);
        self.chrono = Some((key, self.with_bulk, c.clone()));
        c
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, total: usize, chrono: bool) {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text(tr!("Filtrer : nom, chemin, utilisateur, valeur…", "Filter: name, path, user, value…"))
                    .desired_width(260.0),
            );
            if ui
                .add_enabled(!self.filter.is_empty(), egui::Button::new("✖").small())
                .on_hover_text(tr!("Vider le filtre", "Clear the filter"))
                .clicked()
            {
                self.filter.clear();
            }
            ui.checkbox(&mut self.marked_only, tr!("Lignes signalées seulement", "Flagged rows only"));
            if chrono {
                ui.checkbox(&mut self.with_bulk, tr!("Avec les journaux volumineux", "With bulky logs"))
                    .on_hover_text(tr!("Journal USN, FSEvents… : des centaines de milliers de lignes", "USN journal, FSEvents…: hundreds of thousands of rows"));
            }
            if self.sort.is_some() && ui.small_button(tr!("Ordre d'origine", "Original order")).on_hover_text(tr!("Les plus récentes d'abord", "Most recent first")).clicked() {
                self.sort = None;
            }
            ui.weak(trf!("{} / {total} ligne(s)", "{} / {total} row(s)", self.rows.len()));
        });
    }

    fn chronology(&mut self, ui: &mut egui::Ui, r: &Arc<Report>, pal: &Palette) -> OsAction {
        let c = self.ensure_chrono(r);
        self.toolbar(ui, c.len(), true);
        let c = self.ensure_chrono(r);
        let key = Built {
            report: Arc::as_ptr(r) as usize,
            page: Page::Chrono,
            table: 0,
            filter: self.filter.to_lowercase(),
            marked: self.marked_only,
            sort: self.sort,
            bulk: self.with_bulk,
        };
        if self.built.as_ref() != Some(&key) {
            let row_of = |e: &Event| &r.sections[e.at.0 as usize].tables[e.at.1 as usize].rows[e.at.2 as usize];
            let mut rows: Vec<u32> = (0..c.len() as u32)
                .filter(|&i| {
                    let e = &c[i as usize];
                    (!self.marked_only || row_of(e).mark == Mark::Notable)
                        && (key.filter.is_empty() || e.text.to_lowercase().contains(&key.filter) || e.artifact.to_lowercase().contains(&key.filter))
                })
                .collect();
            if let Some((col, asc)) = self.sort {
                rows.sort_by(|&a, &b| {
                    let (x, y) = (&c[a as usize], &c[b as usize]);
                    let o = match col {
                        0 => x.utc.cmp(&y.utc),
                        1 => x.artifact.cmp(&y.artifact),
                        _ => x.text.cmp(&y.text),
                    };
                    if asc {
                        o
                    } else {
                        o.reverse()
                    }
                });
            }
            self.rows = rows;
            self.built = Some(key);
        }
        ui.separator();
        if c.is_empty() {
            ui.weak(tr!("Aucune ligne datée.", "No dated row."));
            return OsAction::None;
        }
        let h = self.horloge.clone();
        let date = trf!("Date ({} ou locale)", "Date ({} or local)", h.entete());
        let columns = vec![date, tr!("Artefact", "Artifact").to_string(), "Description".to_string()];
        let cells = |i: u32| {
            let e = &c[i as usize];
            let row = &r.sections[e.at.0 as usize].tables[e.at.1 as usize].rows[e.at.2 as usize];
            let when = when_short(&h, row, e.time);
            (
                vec![when, e.artifact.clone(), e.text.clone()],
                row.mark,
            )
        };
        let mut action = OsAction::None;
        let detail = self.selected.map(|s| c[s as usize].at);
        let list_h = if detail.is_some() {
            (ui.available_height() * 0.62).max(120.0)
        } else {
            ui.available_height()
        };
        ui.allocate_ui(egui::vec2(ui.available_width(), list_h), |ui| {
            self.grid(ui, "os_chrono", &columns, &[190.0, 220.0], &cells, pal)
        });
        if let Some((si, ti, ri)) = detail {
            ui.separator();
            let s = &r.sections[si as usize];
            let t = &s.tables[ti as usize];
            let row = &t.rows[ri as usize];
            ui.horizontal(|ui| {
                if ui.small_button(trf!("Aller à « {} »", "Go to “{}”", s.title)).clicked() {
                    self.go(Page::Section(si as usize));
                    self.table = ti as usize;
                    self.selected = Some(ri);
                    self.built = None;
                    self.reveal = true;
                }
            });
            if let Some(a) = row_detail(ui, s, t, row, pal, &self.horloge) {
                action = a;
            }
        }
        action
    }

    fn section(&mut self, ui: &mut egui::Ui, r: &Arc<Report>, i: usize, s: &Section, pal: &Palette) -> OsAction {
        let mut action = OsAction::None;
        ui.label(RichText::new(&s.title).heading());
        ui.add(egui::Label::new(RichText::new(&s.about).color(pal.weak)).wrap());
        let has_table = !s.tables.is_empty();
        // Faits, remarques et fichiers lus : repliables quand un tableau suit.
        let header = |ui: &mut egui::Ui, action: &mut OsAction| {
            if !s.facts.is_empty() {
                if let Some(a) = facts(ui, s, pal, &self.horloge, ("os_faits", i)) {
                    *action = a;
                }
            }
            for n in &s.notes {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(pal.mismatch, "⚠");
                    ui.weak(n);
                });
            }
            if !s.sources.is_empty() {
                egui::CollapsingHeader::new(trf!("Fichiers lus ({})", "Files read ({})", s.sources.len()))
                    .id_salt(("os_sources", i))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt(("os_sources_liste", i)).max_height(160.0).show(ui, |ui| {
                            for (k, shown) in &s.sources {
                                ui.horizontal(|ui| {
                                    if ui.small_button(tr!("Ouvrir", "Open")).clicked() {
                                        *action = OsAction::OpenFile(*k);
                                    }
                                    ui.add(egui::Label::new(shown).truncate());
                                });
                            }
                        });
                    });
            }
        };
        if has_table && s.facts.len() + s.notes.len() > 6 {
            egui::CollapsingHeader::new(trf!("Faits et remarques ({})", "Facts and remarks ({})", s.facts.len() + s.notes.len()))
                .id_salt(("os_entete", i))
                .default_open(false)
                .show(ui, |ui| header(ui, &mut action));
        } else {
            header(ui, &mut action);
        }
        if !has_table {
            return action;
        }
        ui.add_space(4.0);
        if s.tables.len() > 1 {
            ui.horizontal_wrapped(|ui| {
                for (ti, t) in s.tables.iter().enumerate() {
                    let label = format!("{} ({})", t.title, t.rows.len());
                    if ui.add(egui::Button::selectable(self.table == ti, label)).clicked() && self.table != ti {
                        self.table = ti;
                        self.sort = None;
                        self.selected = None;
                    }
                }
            });
        }
        let ti = self.table.min(s.tables.len() - 1);
        let t = &s.tables[ti];
        self.toolbar(ui, t.rows.len(), false);
        if t.dropped > 0 {
            ui.colored_label(pal.mismatch, trf!("{} ligne(s) au-delà de la limite n'ont pas été gardées.", "{} row(s) beyond the limit were not kept.", t.dropped));
        }
        let key = Built {
            report: Arc::as_ptr(r) as usize,
            page: Page::Section(i),
            table: ti,
            filter: self.filter.to_lowercase(),
            marked: self.marked_only,
            sort: self.sort,
            bulk: false,
        };
        if self.built.as_ref() != Some(&key) {
            let mut rows: Vec<u32> = (0..t.rows.len() as u32)
                .filter(|&x| {
                    let row = &t.rows[x as usize];
                    // Le filtre trouve une date écrite comme le moteur l'a relevée, ou comme elle est montrée.
                    (!self.marked_only || row.mark == Mark::Notable)
                        && (key.filter.is_empty()
                            || row.cells.iter().any(|c| c.to_lowercase().contains(&key.filter) || matches!(self.horloge.cellule(c), std::borrow::Cow::Owned(d) if d.to_lowercase().contains(&key.filter))))
                })
                .collect();
            if let Some((col, asc)) = self.sort {
                rows.sort_by(|&a, &b| {
                    let (x, y) = (&t.rows[a as usize], &t.rows[b as usize]);
                    let o = compare(x.cells.get(col).map_or("", String::as_str), y.cells.get(col).map_or("", String::as_str));
                    if asc {
                        o
                    } else {
                        o.reverse()
                    }
                });
            }
            if self.selected.is_some_and(|s| !rows.contains(&s)) {
                self.selected = None;
            }
            self.rows = rows;
            self.built = Some(key);
        }
        ui.separator();
        // Largeurs de départ d'après le contenu des premières lignes.
        let widths: Vec<f32> = (0..t.columns.len())
            .map(|c| {
                let longest = t
                    .rows
                    .iter()
                    .take(200)
                    .map(|x| x.cells.get(c).map_or(0, |s| s.chars().count()))
                    .max()
                    .unwrap_or(0)
                    .max(t.columns[c].chars().count());
                (longest as f32 * 7.0).clamp(60.0, 420.0)
            })
            .collect();
        let h = self.horloge.clone();
        let cells = |x: u32| {
            let row = &t.rows[x as usize];
            (shown_cells(row, &h), row.mark)
        };
        let detail = self.selected.and_then(|x| t.rows.get(x as usize));
        let list_h = if detail.is_some() {
            (ui.available_height() * 0.62).max(120.0)
        } else {
            ui.available_height()
        };
        ui.allocate_ui(egui::vec2(ui.available_width(), list_h), |ui| {
            self.grid(ui, ("os_tableau", i, ti), &t.columns, &widths, &cells, pal)
        });
        if let Some(row) = detail {
            ui.separator();
            if let Some(a) = row_detail(ui, s, t, row, pal, &self.horloge) {
                action = a;
            }
        }
        action
    }

    /// Tableau virtuel : seules les lignes visibles sont dessinées.
    fn grid(&mut self, ui: &mut egui::Ui, salt: impl std::hash::Hash, columns: &[String], widths: &[f32], cells: &dyn Fn(u32) -> (Vec<String>, Mark), pal: &Palette) {
        let hovered = ui.rect_contains_pointer(ui.max_rect()) && !ui.ctx().wants_keyboard_input();
        let pos = self.selected.and_then(|s| self.rows.iter().position(|&x| x == s));
        let mut pick = None;
        if hovered && !self.rows.is_empty() {
            ui.input(|i| {
                if i.key_pressed(egui::Key::ArrowDown) {
                    pick = Some(pos.map_or(0, |p| (p + 1).min(self.rows.len() - 1)));
                } else if i.key_pressed(egui::Key::ArrowUp) {
                    pick = Some(pos.map_or(0, |p| p.saturating_sub(1)));
                }
            });
        }
        ui.push_id(salt, |ui| {
            // Défilement horizontal : un tableau large reste lisible en entier.
            let total: f32 = 18.0 + widths.iter().take(columns.len()).sum::<f32>() + 120.0;
            egui::ScrollArea::horizontal().id_salt("os_defilement").auto_shrink(false).show(ui, |ui| {
                ui.set_min_width(total.max(ui.available_width()));
                let mut table = TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .auto_shrink(false)
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::exact(18.0));
                for (c, _) in columns.iter().enumerate() {
                    let w = widths.get(c).copied().unwrap_or(160.0);
                    table = if c + 1 == columns.len() {
                        table.column(Column::remainder().at_least(80.0).clip(true))
                    } else {
                        table.column(Column::initial(w).at_least(40.0).clip(true))
                    };
                }
                if let Some(p) = pick {
                    self.selected = Some(self.rows[p]);
                    table = table.scroll_to_row(p, None);
                } else if std::mem::take(&mut self.reveal) {
                    if let Some(p) = pos {
                        table = table.scroll_to_row(p, None);
                    }
                }
                let mut clicked = None;
                let mut sort_by = None;
                let rows = std::mem::take(&mut self.rows);
                table
                    .header(22.0, |mut h| {
                        h.col(|_| {});
                        for (c, title) in columns.iter().enumerate() {
                            h.col(|ui| {
                                let arrow = match self.sort {
                                    Some((s, asc)) if s == c => {
                                        if asc {
                                            " ⏶"
                                        } else {
                                            " ⏷"
                                        }
                                    }
                                    _ => "",
                                };
                                if ui
                                    .add(egui::Label::new(RichText::new(format!("{title}{arrow}")).strong()).sense(Sense::click()).selectable(false))
                                    .on_hover_text(tr!("Trier sur cette colonne", "Sort on this column"))
                                    .clicked()
                                {
                                    sort_by = Some(c);
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(20.0, rows.len(), |mut row| {
                            let id = rows[row.index()];
                            let (values, mark) = cells(id);
                            row.set_selected(self.selected == Some(id));
                            let color = mark_color(mark, pal);
                            row.col(|ui| {
                                if let Some(c) = color {
                                    ui.label(RichText::new(mark_glyph(mark)).color(c));
                                }
                            });
                            for v in values.iter().take(columns.len()) {
                                row.col(|ui| {
                                    let text = match color {
                                        Some(c) => RichText::new(v.as_str()).color(c),
                                        None => RichText::new(v.as_str()),
                                    };
                                    ui.add(egui::Label::new(text).selectable(false).truncate());
                                });
                            }
                            if row.response().clicked() {
                                clicked = Some(id);
                            }
                        });
                    });
                self.rows = rows;
                if let Some(id) = clicked {
                    self.selected = if self.selected == Some(id) { None } else { Some(id) };
                }
                if let Some(c) = sort_by {
                    self.sort = match self.sort {
                        Some((s, asc)) if s == c => Some((c, !asc)),
                        _ => Some((c, true)),
                    };
                    self.reveal = true;
                }
            });
        });
    }

    fn export_csv(&mut self, r: &Arc<Report>, bus: &Bus) {
        let (name, header, lines): (String, Vec<String>, Vec<Vec<String>>) = match self.page {
            Page::Overview => return,
            Page::Chrono => {
                let c = self.ensure_chrono(r);
                let lines = self
                    .rows
                    .iter()
                    .map(|&i| {
                        let e = &c[i as usize];
                        let row = &r.sections[e.at.0 as usize].tables[e.at.1 as usize].rows[e.at.2 as usize];
                        let flag = if oexplore_engine::os::plausible(e.time).is_none() { format!(" ({})", oexplore_engine::os::out_of_range()) } else { String::new() };
                        vec![
                            format!("{}{flag}", self.horloge.full(Stamp::secs(e.time), 0, basis(row))),
                            e.artifact.clone(),
                            e.text.clone(),
                            mark_label(row.mark).into(),
                        ]
                    })
                    .collect();
                (
                    tr!("chronologie_systeme", "system_timeline").into(),
                    vec!["Date".into(), tr!("Artefact", "Artifact").into(), "Description".into(), tr!("Signalement", "Flag").into()],
                    lines,
                )
            }
            Page::Section(i) => {
                let Some(s) = r.sections.get(i) else { return };
                let Some(t) = s.tables.get(self.table.min(s.tables.len().saturating_sub(1))) else {
                    return;
                };
                let mut header = t.columns.clone();
                header.push(tr!("Signalement", "Flag").into());
                let lines = self
                    .rows
                    .iter()
                    .map(|&x| {
                        let row = &t.rows[x as usize];
                        let mut l = shown_cells(row, &self.horloge);
                        l.resize(t.columns.len(), String::new());
                        l.push(mark_label(row.mark).into());
                        l
                    })
                    .collect();
                (file_name(&format!("{} {}", s.title, t.title)), header, lines)
            }
        };
        let Some(path) = rfd::FileDialog::new()
            .set_title(tr!("Exporter le tableau", "Export the table"))
            .set_file_name(format!("{name}.csv"))
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };
        let mut out = String::from(crate::csv::BOM);
        out.push_str(&crate::csv::line(&header));
        for l in &lines {
            out.push_str(&crate::csv::line(l));
        }
        write_export(
            bus,
            &path,
            out.as_bytes(),
            &trf!("Analyse du système, tableau exporté : {} ligne(s) vers {} ({}).", "System analysis, table exported: {} row(s) to {} ({}).", lines.len(), path.display(), r.title),
        );
    }
}

fn mark_label(m: Mark) -> &'static str {
    match m {
        Mark::Deleted => tr!("effacé", "deleted"),
        Mark::Notable => tr!("à examiner", "to examine"),
        Mark::None => "",
    }
}

fn file_name(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect();
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out.trim_matches('_').chars().take(80).collect()
}

/// Grille des faits. Chaque valeur dont la source est connue est cliquable :
/// un clic ouvre le fichier d'où l'information vient (et l'infobulle le nomme).
fn facts(ui: &mut egui::Ui, s: &Section, pal: &Palette, h: &Horloge, salt: impl std::hash::Hash) -> Option<OsAction> {
    let mut action = None;
    egui::Grid::new(salt).num_columns(2).spacing([12.0, 3.0]).striped(true).show(ui, |ui| {
        for f in &s.facts {
            let value = h.cellule(&f.value);
            ui.label(RichText::new(&f.key).color(pal.weak));
            match f.source.and_then(|k| s.sources.iter().find(|x| x.0 == k).map(|x| (k, x.1.clone()))) {
                Some((k, path)) => {
                    // Valeur cliquable : dit où l'information a été trouvée.
                    let r = ui.add(egui::Label::new(RichText::new(value.as_ref()).color(pal.accent).underline()).wrap().sense(Sense::click()))
                        .on_hover_text(trf!("Trouvé dans : {path}\n(cliquer pour ouvrir le fichier source)", "Found in: {path}\n(click to open the source file)"));
                    if r.clicked() {
                        action = Some(OsAction::OpenFile(k));
                    }
                    if r.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }
                None => {
                    ui.add(egui::Label::new(value.as_ref()).wrap());
                }
            }
            ui.end_row();
        }
    });
    action
}

/// Toutes les colonnes de la ligne choisie, et son fichier d'origine.
fn row_detail(ui: &mut egui::Ui, section: &Section, t: &Table, row: &Row, pal: &Palette, h: &Horloge) -> Option<OsAction> {
    let mut action = None;
    // Emplacement affiché du fichier d'où vient la ligne (via la liste des fichiers lus de la section).
    let source_path = row.source.and_then(|k| section.sources.iter().find(|s| s.0 == k).map(|s| s.1.clone()));
    egui::ScrollArea::vertical().id_salt("os_detail").auto_shrink(false).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(&t.title).strong());
            if let Some(c) = mark_color(row.mark, pal) {
                ui.colored_label(c, format!("{} {}", mark_glyph(row.mark), mark_label(row.mark)));
            }
            if let Some(k) = row.source {
                if ui.small_button(tr!("Ouvrir le fichier source", "Open the source file")).clicked() {
                    action = Some(OsAction::OpenFile(k));
                }
            }
            if ui.small_button(tr!("Copier la ligne", "Copy the row")).clicked() {
                let text: Vec<String> = t.columns.iter().zip(&row.cells).map(|(c, v)| trf!("{c} : {}", "{c}: {}", h.cellule(v))).collect();
                ui.ctx().copy_text(text.join("\n"));
            }
        });
        egui::Grid::new("os_detail_grille").num_columns(2).spacing([12.0, 4.0]).striped(true).show(ui, |ui| {
            for (c, v) in t.columns.iter().zip(shown_cells(row, h)) {
                if v.trim().is_empty() {
                    continue;
                }
                ui.label(RichText::new(c).color(pal.weak));
                ui.add(egui::Label::new(v).wrap());
                ui.end_row();
            }
            // La date de la ligne, en toutes lettres : une heure locale telle
            // qu'écrite, un instant UTC à l'heure du fuseau affiché.
            if let Some(time) = row.time.filter(|_| row.local || h.entete() != "UTC") {
                ui.label(RichText::new("Date").color(pal.weak));
                ui.add(egui::Label::new(h.full(Stamp::secs(time), 0, basis(row))).wrap());
                ui.end_row();
            }
            // Fichier d'origine, pour la traçabilité : toujours affiché quand il est connu.
            if let Some(p) = &source_path {
                ui.label(RichText::new(tr!("Fichier source", "Source file")).color(pal.weak));
                ui.add(egui::Label::new(p).wrap());
                ui.end_row();
            }
        });
    });
    action
}

/// Écrit un export et le note au journal de la session avec son empreinte.
fn write_export(bus: &Bus, path: &std::path::Path, data: &[u8], message: &str) {
    if !crate::garde::allow(bus, path) {
        return;
    }
    match oexplore_engine::ecriture::ecrire(path, data) {
        Ok(()) => bus.send(Msg::Notice(trf!("{} SHA-256 du fichier : {}.", "{} SHA-256 of the file: {}.", message.trim_end(), oexplore_engine::hash::sha256_hex(data)))),
        Err(e) => bus.send(Msg::Log(trf!("Export impossible vers {} : {e}", "Cannot export to {}: {e}", path.display()))),
    }
}

/// Au-delà, un tableau du rapport HTML est tronqué (l'export CSV le donne en entier).
const HTML_ROWS: usize = 5000;

/// Rapport HTML autonome : sans script ni ressource extérieure.
pub fn html(r: &Report) -> String {
    use crate::report::esc;
    use std::fmt::Write as _;
    // Dates des tableaux au format réglé.
    let h = Horloge::default();
    let mut o = String::new();
    let _ = trm!(write!(
        o,
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>{}</title><style>\
         body{{font-family:sans-serif;margin:24px;color:#1d2329}}h1{{font-size:22px}}h2{{font-size:18px;margin-top:28px;border-bottom:1px solid #ccc}}\
         h3{{font-size:15px;margin-top:16px}}table{{border-collapse:collapse;font-size:12px;margin:6px 0}}td,th{{border:1px solid #d5d9de;padding:3px 6px;vertical-align:top;text-align:left}}\
         th{{background:#eef1f4}}.n{{color:#8f5b0c}}.d{{color:#b23a26}}.about{{color:#5e6873}}.note{{color:#7a5c00}}dl{{display:grid;grid-template-columns:max-content auto;gap:2px 14px}}dt{{color:#5e6873}}dd{{margin:0}}\
         </style></head><body>", "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{}</title><style>body{{font-family:sans-serif;margin:24px;color:#1d2329}}h1{{font-size:22px}}h2{{font-size:18px;margin-top:28px;border-bottom:1px solid #ccc}}h3{{font-size:15px;margin-top:16px}}table{{border-collapse:collapse;font-size:12px;margin:6px 0}}td,th{{border:1px solid #d5d9de;padding:3px 6px;vertical-align:top;text-align:left}}th{{background:#eef1f4}}.n{{color:#8f5b0c}}.d{{color:#b23a26}}.about{{color:#5e6873}}.note{{color:#7a5c00}}dl{{display:grid;grid-template-columns:max-content auto;gap:2px 14px}}dt{{color:#5e6873}}dd{{margin:0}}</style></head><body>",
        esc(&r.title)
    ));
    let _ = trm!(write!(
        o,
        "<h1>Analyse du système : {}</h1><p>{} — OExplore {}</p>", "<h1>System analysis: {}</h1><p>{} — OExplore {}</p>",
        esc(&r.title),
        esc(&r.install.title),
        esc(&oexplore_engine::version())
    ));
    for n in &r.notes {
        let _ = write!(o, "<p class=\"note\">⚠ {}</p>", esc(n));
    }
    for g in Group::ALL {
        let secs: Vec<&Section> = r.sections.iter().filter(|s| s.group == g).collect();
        if secs.is_empty() {
            continue;
        }
        let _ = write!(o, "<h2>{}</h2>", esc(g.label()));
        for s in secs {
            let _ = write!(o, "<h3>{}</h3><p class=\"about\">{}</p>", esc(&s.title), esc(&s.about));
            if !s.facts.is_empty() {
                o.push_str("<dl>");
                for f in &s.facts {
                    let _ = write!(o, "<dt>{}</dt><dd>{}</dd>", esc(&f.key), esc(&h.cellule(&f.value)));
                }
                o.push_str("</dl>");
            }
            for n in &s.notes {
                let _ = write!(o, "<p class=\"note\">⚠ {}</p>", esc(n));
            }
            for t in &s.tables {
                let _ = trm!(write!(o, "<p><b>{}</b> — {} ligne(s)</p><table><tr><th></th>", "<p><b>{}</b> — {} row(s)</p><table><tr><th></th>", esc(&t.title), t.rows.len()));
                for c in &t.columns {
                    let _ = write!(o, "<th>{}</th>", esc(c));
                }
                o.push_str("</tr>");
                for row in t.rows.iter().take(HTML_ROWS) {
                    let class = match row.mark {
                        Mark::Notable => " class=\"n\"",
                        Mark::Deleted => " class=\"d\"",
                        Mark::None => "",
                    };
                    let _ = write!(o, "<tr{class}><td>{}</td>", mark_glyph(row.mark));
                    for v in &row.cells {
                        let _ = write!(o, "<td>{}</td>", esc(&h.cellule(v)));
                    }
                    o.push_str("</tr>");
                }
                o.push_str("</table>");
                if t.rows.len() > HTML_ROWS {
                    let _ = trm!(write!(
                        o,
                        "<p class=\"note\">{} ligne(s) de plus : exportez ce tableau en CSV depuis l'onglet pour l'avoir en entier.</p>", "<p class=\"note\">{} more row(s): export this table as CSV from the tab to have it in full.</p>",
                        t.rows.len() - HTML_ROWS
                    ));
                }
            }
            if !s.sources.is_empty() {
                o.push_str(tr!("<details><summary>Fichiers lus</summary><ul>", "<details><summary>Files read</summary><ul>"));
                for (_, p) in &s.sources {
                    let _ = write!(o, "<li>{}</li>", esc(p));
                }
                o.push_str("</ul></details>");
            }
        }
    }
    o.push_str("</body></html>");
    o
}

fn export_html(r: &Arc<Report>, bus: &Bus) {
    let Some(path) = rfd::FileDialog::new()
        .set_title(tr!("Exporter le rapport d'analyse du système", "Export the system analysis report"))
        .set_file_name(trf!("analyse_{}.html", "analysis_{}.html", file_name(&r.title)))
        .add_filter("HTML", &["html", "htm"])
        .save_file()
    else {
        return;
    };
    let html = html(r);
    write_export(
        bus,
        &path,
        html.as_bytes(),
        &trf!("Analyse du système exportée en HTML : {} vers {}.", "System analysis exported as HTML: {} to {}.", r.title, path.display()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use oexplore_engine::os::{Install, OsKind};

    #[test]
    fn rapport_html_echappe_et_tronque() {
        let mut t = Table::new("Essai", &["Nom", "Valeur"]);
        for i in 0..HTML_ROWS + 3 {
            t.push(Row::new(vec![format!("<script>{i}</script>"), "a & b".into()]).mark(if i == 0 { Mark::Notable } else { Mark::None }));
        }
        let mut s = Section::new(Group::System, "Section <1>", "À propos");
        s.fact("Clé", "valeur \"citée\"");
        s.table(t);
        let r = Report { install: Install { kind: OsKind::Linux, volumes: vec![0], title: "Linux — Partition 1".into() }, title: "Debian".into(), sections: vec![s], notes: vec![], cancelled: false };
        let h = html(&r);
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;0&lt;/script&gt;"));
        assert!(h.contains("Section &lt;1&gt;"));
        assert!(h.contains("3 ligne(s) de plus"));
        assert!(h.contains("class=\"n\""));
        assert_eq!(file_name("Prefetch › Programmes exécutés"), "prefetch_programmes_exécutés");
    }
}

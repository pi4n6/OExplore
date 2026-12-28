//! Éléments de navigation web : un fichier de navigateur (historique, favoris,
//! favicons, téléchargements, cookies…), ou le résultat du traitement qui
//! les rassemble pour toute la preuve. Rien n'est ouvert ni chargé depuis
//! Internet : les adresses sont du texte, les favicons sont les images
//! gardées par le navigateur.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::browser::{self, Browser, Entry, Extract, Kind, Origin};
use crate::dates::Horloge;
use oexplore_engine::Evidence;

use crate::jobs::{Bus, Key, Msg};
use crate::theme::Palette;

/// Fichiers de navigateurs et ce qu'ils contiennent.
pub struct Report {
    pub title: String,
    pub sources: Vec<Source>,
    /// Fichiers reconnus mais illisibles : (fichier, emplacement, raison).
    pub failures: Vec<(Key, String, String)>,
    /// Dossiers de la portée dont le nom désigne un navigateur : là où ses
    /// fichiers ont été cherchés, même hors de son emplacement habituel.
    pub folders: Vec<Folder>,
}

/// Un dossier dont le nom désigne un navigateur (« Chrome », « Sauvegarde Firefox »…).
#[derive(Clone)]
pub struct Folder {
    pub key: Key,
    /// « Partition 2 · /Sauvegardes/Chrome 2023 ».
    pub path: String,
    pub browser: Browser,
    /// Fichiers de la portée dont il est le dossier de navigateur le plus proche.
    pub files: usize,
    /// Fichiers de navigateur lus parmi eux (ou dossiers de cache).
    pub read: usize,
    /// L'un d'eux au moins est à l'emplacement habituel du navigateur.
    pub usual: bool,
}

pub struct Source {
    pub key: Key,
    /// « Partition 2 · /Users/alice/…/History ».
    pub path: String,
    pub extract: Extract,
}

impl Report {
    pub fn entries(&self) -> usize {
        self.sources.iter().map(|s| s.extract.entries.len()).sum()
    }

    /// « 1 204 visites, 37 favoris ».
    pub fn summary(&self) -> String {
        let mut counts: Vec<(Kind, usize)> = Kind::ALL.iter().map(|&k| (k, 0)).collect();
        for s in &self.sources {
            for e in &s.extract.entries {
                if let Some(c) = counts.iter_mut().find(|c| c.0 == e.kind) {
                    c.1 += 1;
                }
            }
        }
        let parts: Vec<String> = counts
            .iter()
            .filter(|c| c.1 > 0)
            .map(|(k, n)| format!("{n} {}", if *n == 1 { k.label().to_lowercase() } else { k.plural().to_string() }))
            .collect();
        if parts.is_empty() {
            tr!("aucun élément", "no item").into()
        } else {
            parts.join(", ")
        }
    }
}

/// Ce que l'affichage demande à son hôte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BrowserAction {
    None,
    /// Passer en vue hexadécimale.
    Hex,
    /// Ouvrir le fichier dans un onglet (depuis le panneau Aperçu).
    OpenTab,
    /// Ouvrir le fichier source d'un élément.
    OpenFile(Key),
}

enum Load {
    Loading,
    Ready(Arc<Report>),
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Sort {
    #[default]
    Date,
    Kind,
    Browser,
    Url,
    Title,
    Origin,
}

/// (source, élément)
type Row = (u32, u32);

/// Ce qui a donné la liste affichée : rapport, filtre, nature, navigateur, provenance, tri, sens.
type Built = (usize, String, Option<Kind>, Option<Browser>, Option<Origin>, Sort, bool);

/// Natures dans l'ordre du bilan par navigateur.
const COVERAGE: [Kind; 8] = [Kind::Visit, Kind::Cookie, Kind::Download, Kind::Cache, Kind::Favicon, Kind::Bookmark, Kind::Session, Kind::Search];

/// En-tête de colonne du bilan.
fn coverage_title(k: Kind) -> &'static str {
    match k {
        Kind::Visit => tr!("Historique", "History"),
        Kind::Cookie => "Cookies",
        Kind::Download => tr!("Téléchargements", "Downloads"),
        Kind::Cache => "Cache",
        Kind::Favicon => "Favicons",
        Kind::Bookmark => tr!("Favoris", "Bookmarks"),
        Kind::Session => tr!("Onglets", "Tabs"),
        Kind::Search => tr!("Recherches", "Searches"),
    }
}

#[derive(Default)]
pub struct BrowserView {
    /// Fichier lu, pour la vue d'un seul fichier.
    key: Option<Key>,
    load: Option<Arc<Mutex<Load>>>,
    cancel: Arc<AtomicBool>,
    filter: String,
    kind: Option<Kind>,
    browser: Option<Browser>,
    origin: Option<Origin>,
    sort: Sort,
    asc: bool,
    rows: Vec<Row>,
    /// Ce qui a donné `rows` : rapport, filtre, tri.
    built: Option<Built>,
    selected: Option<Row>,
    reveal: bool,
    icons: HashMap<Row, Option<egui::TextureHandle>>,
    /// Fuseau de la preuve et affichage des dates, repris à chaque dessin.
    horloge: Horloge,
}

impl Drop for BrowserView {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// « 2024-03-15 10:20:30 » (UTC), « 2024-03-15 11:20:30 +01:00 » à l'heure du fuseau de la preuve, ou rien.
fn when(h: &Horloge, t: Option<i64>) -> String {
    t.map(|t| h.instant(t)).unwrap_or_default()
}

fn kind_glyph(k: Kind) -> &'static str {
    match k {
        Kind::Visit => "🕘",
        Kind::Bookmark => "★",
        Kind::Download => "⬇",
        Kind::Cookie => "🍪",
        Kind::Favicon => "🖼",
        Kind::Search => "🔍",
        Kind::Session => "🗂",
        Kind::Cache => "💾",
    }
}

/// Champ CSV : écriture commune, qui neutralise aussi les formules (voir `crate::csv`).
fn csv(s: &str) -> String {
    crate::csv::field(s)
}

impl BrowserView {
    pub fn reset(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        *self = BrowserView::default();
    }

    /// Lit le fichier `key` en tâche de fond, s'il ne l'est pas déjà.
    fn ensure(&mut self, ev: &Arc<Evidence>, key: Key, ctx: &egui::Context) {
        if self.key == Some(key) && self.load.is_some() {
            return;
        }
        self.reset();
        self.key = Some(key);
        let load = Arc::new(Mutex::new(Load::Loading));
        self.load = Some(load.clone());
        let cancel = self.cancel.clone();
        let vol = ev.volumes[key.0 as usize].clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let path = format!("{}{}", vol.place(), vol.catalog.path(key.1));
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| browser::extract(&vol, key.1, &cancel)))
                .unwrap_or_else(|_| Err(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into()));
            let state = match res {
                Ok(x) => Load::Ready(Arc::new(Report { title: path.clone(), sources: vec![Source { key, path, extract: x }], failures: Vec::new(), folders: Vec::new() })),
                Err(e) => Load::Failed(e),
            };
            if let Ok(mut l) = load.lock() {
                *l = state;
            }
            ctx.request_repaint();
        });
    }

    /// Un fichier de navigateur. `compact` : panneau Aperçu, où le fichier
    /// n'est que résumé.
    #[allow(clippy::too_many_arguments)]
    pub fn show_file(&mut self, ui: &mut egui::Ui, ev: &Arc<Evidence>, bus: &Bus, pal: &Palette, horloge: &Horloge, key: Key, compact: bool) -> BrowserAction {
        self.ensure(ev, key, ui.ctx());
        let Some(load) = self.load.clone() else { return BrowserAction::None };
        let report = match &*load.lock().unwrap_or_else(|e| e.into_inner()) {
            Load::Loading => None,
            Load::Ready(r) => Some(Ok(r.clone())),
            Load::Failed(e) => Some(Err(e.clone())),
        };
        match report {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr!("Lecture des éléments de navigation web…", "Reading web browsing artifacts…"));
                });
                BrowserAction::None
            }
            Some(Err(e)) => {
                let mut action = BrowserAction::None;
                ui.horizontal(|ui| {
                    ui.colored_label(pal.deleted, trf!("Lecture impossible : {e}", "Cannot read: {e}"));
                    if ui.button(tr!("Hexadécimal", "Hexadecimal")).clicked() {
                        action = BrowserAction::Hex;
                    }
                });
                action
            }
            Some(Ok(r)) => self.show_report(ui, &r, bus, pal, horloge, compact, true),
        }
    }

    /// Un ensemble de fichiers de navigateurs (résultat du traitement), ou un seul.
    #[allow(clippy::too_many_arguments)]
    pub fn show_report(&mut self, ui: &mut egui::Ui, r: &Arc<Report>, bus: &Bus, pal: &Palette, horloge: &Horloge, compact: bool, single: bool) -> BrowserAction {
        if self.horloge != *horloge {
            self.horloge = horloge.clone();
        }
        let mut action = BrowserAction::None;
        // -- en-tête ; dans l'Aperçu, étroit, les boutons vont à la ligne
        let head = match r.sources.first() {
            Some(s) if single => {
                let a = &s.extract.artifact;
                let mut head = format!("{} · {}", a.browser.label(), oexplore_engine::sig::type_label(a.store.type_name()));
                if !a.profile.is_empty() {
                    head.push_str(&format!(" · {}", a.profile));
                }
                head
            }
            _ => trf!("{} fichier(s) de navigateurs", "{} browser file(s)", r.sources.len()),
        };
        let mut buttons = |ui: &mut egui::Ui| {
            if single && ui.button(tr!("Hexadécimal", "Hexadecimal")).on_hover_text(tr!("Octets bruts du fichier", "Raw bytes of the file")).clicked() {
                action = BrowserAction::Hex;
            }
            if compact {
                if ui.button(tr!("Ouvrir dans un onglet", "Open in a tab")).on_hover_text(tr!("Liste des éléments, filtres, détail de chacun", "List of items, filters, detail of each")).clicked() {
                    action = BrowserAction::OpenTab;
                }
            } else if ui
                .button(tr!("Exporter la liste (CSV)…", "Export the list (CSV)…"))
                .on_hover_text(tr!("Les éléments affichés, avec tous leurs champs, dans un fichier CSV (UTF-8)", "The displayed items, with all their fields, in a CSV file (UTF-8)"))
                .clicked()
            {
                self.export(r, bus);
            }
        };
        if compact {
            ui.add(egui::Label::new(RichText::new(head).strong()).wrap());
            ui.horizontal(|ui| buttons(ui));
        } else {
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(head).strong()).truncate());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| buttons(ui));
            });
        }
        ui.weak(r.summary());
        // Remarques des fichiers lus. Pour un ensemble de fichiers, elles sont
        // repliées : une par profil et par base, elles prendraient la place de la liste.
        let notes: Vec<String> =
            r.sources.iter().flat_map(|s| s.extract.notes.iter().map(move |n| if single { n.clone() } else { trf!("{} : {n}", "{}: {n}", s.path) })).collect();
        let show_notes = |ui: &mut egui::Ui| {
            for n in &notes {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(pal.mismatch, "⚠");
                    ui.weak(n);
                });
            }
        };
        if single || notes.len() <= 2 {
            show_notes(ui);
        } else {
            egui::CollapsingHeader::new(
                RichText::new(trf!("⚠ {} remarque(s) sur les fichiers lus (valeurs chiffrées, sessions, limites…)", "⚠ {} remark(s) on the files read (encrypted values, sessions, limits…)", notes.len())).color(pal.mismatch),
            )
            .id_salt("nav_remarques")
            .show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("nav_remarques_liste").max_height(220.0).show(ui, show_notes);
            });
        }
        if !r.failures.is_empty() {
            egui::CollapsingHeader::new(RichText::new(trf!("{} fichier(s) reconnu(s) mais illisible(s)", "{} file(s) recognized but unreadable", r.failures.len())).color(pal.deleted))
                .id_salt("echecs")
                .show(ui, |ui| {
                    for (_, path, why) in &r.failures {
                        ui.label(trf!("{path} : {why}", "{path}: {why}"));
                    }
                });
        }
        if !single && !compact {
            if let Some(a) = self.coverage(ui, r, pal) {
                action = a;
            }
        }
        if compact {
            ui.separator();
            for k in Kind::ALL {
                let n = r.sources.iter().flat_map(|s| &s.extract.entries).filter(|e| e.kind == k).count();
                if n > 0 {
                    ui.label(trf!("{} {} : {n}", "{} {}: {n}", kind_glyph(k), k.label()));
                }
            }
            // Les plus récents, pour se faire une idée sans ouvrir d'onglet.
            let mut recent: Vec<&Entry> = r.sources.iter().flat_map(|s| &s.extract.entries).filter(|e| e.time.is_some()).collect();
            recent.sort_by_key(|e| std::cmp::Reverse(e.time));
            if !recent.is_empty() {
                ui.separator();
                ui.weak(tr!("Les plus récents :", "Most recent:"));
                for e in recent.iter().take(8) {
                    ui.add(
                        egui::Label::new(format!("{} {}  {}", kind_glyph(e.kind), when(&self.horloge, e.time), if e.url.is_empty() { &e.title } else { &e.url })).truncate(),
                    );
                }
            }
            return action;
        }
        ui.separator();
        self.filters(ui, r);
        self.rebuild(r);
        if self.rows.is_empty() {
            ui.add_space(8.0);
            ui.weak(if r.entries() == 0 { tr!("Aucun élément dans ce fichier.", "No item in this file.") } else { tr!("Aucun élément ne correspond aux filtres.", "No item matches the filters.") });
            return action;
        }
        // -- liste et détail de l'élément choisi
        let detail_h = if self.selected.is_some() { (ui.available_height() * 0.38).clamp(120.0, 340.0) } else { 0.0 };
        let list_h = (ui.available_height() - detail_h).max(120.0);
        ui.allocate_ui(egui::vec2(ui.available_width(), list_h), |ui| {
            self.table(ui, r, pal, single);
        });
        if let Some(sel) = self.selected {
            ui.separator();
            if let Some(a) = self.detail(ui, r, sel, pal, single) {
                action = a;
            }
        }
        action
    }

    /// Bilan par navigateur (ce qui a été trouvé de chaque nature, et ce qui
    /// manque), puis les dossiers qui portent le nom d'un navigateur.
    fn coverage(&mut self, ui: &mut egui::Ui, r: &Report, pal: &Palette) -> Option<BrowserAction> {
        let mut action = None;
        // (navigateur, fichiers, hors de l'emplacement habituel, éléments par nature)
        let mut rows: Vec<(Browser, usize, usize, [usize; COVERAGE.len()])> = Vec::new();
        for s in &r.sources {
            let a = &s.extract.artifact;
            let i = match rows.iter().position(|x| x.0 == a.browser) {
                Some(i) => i,
                None => {
                    rows.push((a.browser, 0, 0, [0; COVERAGE.len()]));
                    rows.len() - 1
                }
            };
            rows[i].1 += 1;
            rows[i].2 += usize::from(a.origin != Origin::Usual);
            for e in &s.extract.entries {
                if let Some(k) = COVERAGE.iter().position(|&k| k == e.kind) {
                    rows[i].3[k] += 1;
                }
            }
        }
        rows.sort_by_key(|x| x.0);
        if !rows.is_empty() {
            egui::CollapsingHeader::new(RichText::new(trf!("Bilan par navigateur ({})", "Summary by browser ({})", rows.len())).strong()).id_salt("nav_bilan").default_open(true).show(ui, |ui| {
                egui::ScrollArea::horizontal().id_salt("nav_bilan_defil").show(ui, |ui| {
                    egui::Grid::new("nav_bilan_grille").striped(true).spacing([14.0, 3.0]).show(ui, |ui| {
                        ui.label(RichText::new(tr!("Navigateur", "Browser")).strong());
                        ui.label(RichText::new(tr!("Fichiers", "Files")).strong());
                        for k in COVERAGE {
                            ui.label(RichText::new(format!("{} {}", kind_glyph(k), coverage_title(k))).strong());
                        }
                        ui.label(RichText::new(tr!("Hors emplacement habituel", "Outside usual location")).strong()).on_hover_text(tr!("Fichiers lus ailleurs qu'à l'emplacement habituel du navigateur : copies, sauvegardes, fichiers déplacés, renommés, ou retrouvés à leur nom", "Files read elsewhere than the browser's usual location: copies, backups, moved or renamed files, or found by their name"));
                        ui.end_row();
                        for (b, files, outside, counts) in &rows {
                            if ui.link(b.label()).on_hover_text(tr!("Ne montrer que ce navigateur", "Show only this browser")).clicked() {
                                self.browser = Some(*b);
                                self.kind = None;
                            }
                            ui.label(files.to_string());
                            for (i, &n) in counts.iter().enumerate() {
                                if n == 0 {
                                    ui.weak("—").on_hover_text(trf!("Aucun élément de cette nature trouvé pour {}", "No item of this kind found for {}", b.label()));
                                } else if ui.link(n.to_string()).on_hover_text(tr!("Ne montrer que ces éléments", "Show only these items")).clicked() {
                                    self.browser = Some(*b);
                                    self.kind = Some(COVERAGE[i]);
                                }
                            }
                            if *outside > 0 {
                                ui.colored_label(pal.mismatch, outside.to_string());
                            } else {
                                ui.weak("0");
                            }
                            ui.end_row();
                        }
                    });
                });
                ui.weak(tr!("Un clic sur un navigateur ou un nombre filtre la liste ; « — » : rien de cette nature n'a été trouvé pour ce navigateur.", "A click on a browser or a number filters the list; “—”: nothing of this kind was found for this browser."));
            });
        }
        if !r.folders.is_empty() {
            let outside = r.folders.iter().filter(|f| !f.usual).count();
            let mut list: Vec<&Folder> = r.folders.iter().collect();
            list.sort_by_key(|f| (f.usual, std::cmp::Reverse(f.read), f.path.clone()));
            egui::CollapsingHeader::new(trf!("📁 {} dossier(s) portant le nom d'un navigateur, dont {outside} hors de l'emplacement habituel", "📁 {} folder(s) bearing a browser's name, of which {outside} outside the usual location", r.folders.len()))
                .id_salt("nav_dossiers")
                .show(ui, |ui| {
                    ui.weak(tr!("Chaque fichier de ces dossiers a été examiné, où qu'ils soient : copies de profils, sauvegardes, profils portables. Le dossier nomme le navigateur quand le format du fichier ne dit que sa famille.", "Each file of these folders was examined, wherever they are: profile copies, backups, portable profiles. The folder names the browser when the file's format only says its family."));
                    egui::ScrollArea::vertical().id_salt("nav_dossiers_liste").max_height(220.0).show(ui, |ui| {
                        for f in list {
                            ui.horizontal(|ui| {
                                if ui.small_button(tr!("Ouvrir", "Open")).on_hover_text(tr!("Ouvrir ce dossier dans un onglet", "Open this folder in a tab")).clicked() {
                                    action = Some(BrowserAction::OpenFile(f.key));
                                }
                                ui.label(RichText::new(f.browser.label()).strong());
                                if !f.usual {
                                    ui.colored_label(pal.mismatch, tr!("hors emplacement habituel", "outside usual location"));
                                }
                                let what = if f.read > 0 { trf!("{} fichier(s) de navigateur lu(s) sur {}", "{} browser file(s) read out of {}", f.read, f.files) } else { trf!("rien de reconnu parmi {} fichier(s)", "nothing recognized among {} file(s)", f.files) };
                                ui.weak(what);
                                ui.add(egui::Label::new(&f.path).truncate());
                            });
                        }
                    });
                });
        }
        action
    }

    fn filters(&mut self, ui: &mut egui::Ui, r: &Report) {
        ui.horizontal(|ui| {
            let count = |k: Option<Kind>| r.sources.iter().flat_map(|s| &s.extract.entries).filter(|e| k.is_none_or(|k| e.kind == k)).count();
            let label = |k: Option<Kind>| match k {
                None => trf!("Tous les éléments ({})", "All items ({})", count(None)),
                Some(k) => format!("{} {} ({})", kind_glyph(k), k.label(), count(Some(k))),
            };
            egui::ComboBox::from_id_salt("nav_kind").selected_text(label(self.kind)).width(200.0).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.kind, None, label(None));
                for k in Kind::ALL {
                    if count(Some(k)) > 0 {
                        ui.selectable_value(&mut self.kind, Some(k), label(Some(k)));
                    }
                }
            });
            let mut browsers: Vec<Browser> = r.sources.iter().map(|s| s.extract.artifact.browser).collect();
            browsers.sort();
            browsers.dedup();
            if browsers.len() > 1 {
                let text = self.browser.map_or(tr!("Tous les navigateurs", "All browsers").to_string(), |b| b.label().to_string());
                egui::ComboBox::from_id_salt("nav_browser").selected_text(text).width(190.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.browser, None, tr!("Tous les navigateurs", "All browsers"));
                    for b in browsers {
                        ui.selectable_value(&mut self.browser, Some(b), b.label());
                    }
                });
            }
            let mut origins: Vec<Origin> = r.sources.iter().map(|s| s.extract.artifact.origin).collect();
            origins.sort();
            origins.dedup();
            if origins.len() > 1 {
                let count = |o: Origin| r.sources.iter().filter(|s| s.extract.artifact.origin == o).count();
                let text = self.origin.map_or(tr!("Toutes provenances", "All provenances").to_string(), |o| trf!("Trouvé : {}", "Found: {}", o.short()));
                egui::ComboBox::from_id_salt("nav_origin").selected_text(text).width(170.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.origin, None, tr!("Toutes provenances", "All provenances"));
                    for o in origins {
                        ui.selectable_value(&mut self.origin, Some(o), trf!("{} ({} fichier(s))", "{} ({} file(s))", o.label(), count(o)));
                    }
                });
            }
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text(tr!("Filtrer : adresse, titre, valeur…", "Filter: address, title, value…")).desired_width(f32::INFINITY));
        });
    }

    fn rebuild(&mut self, r: &Arc<Report>) {
        let key = (Arc::as_ptr(r) as usize, self.filter.to_lowercase(), self.kind, self.browser, self.origin, self.sort, self.asc);
        if self.built.as_ref() == Some(&key) {
            return;
        }
        let text = key.1.clone();
        let mut rows: Vec<Row> = Vec::new();
        for (si, s) in r.sources.iter().enumerate() {
            if self.browser.is_some_and(|b| b != s.extract.artifact.browser) || self.origin.is_some_and(|o| o != s.extract.artifact.origin) {
                continue;
            }
            for (ei, e) in s.extract.entries.iter().enumerate() {
                if self.kind.is_some_and(|k| k != e.kind) {
                    continue;
                }
                if !text.is_empty() {
                    let hit = e.url.to_lowercase().contains(&text)
                        || e.title.to_lowercase().contains(&text)
                        || e.fields.iter().any(|f| f.1.to_lowercase().contains(&text));
                    if !hit {
                        continue;
                    }
                }
                rows.push((si as u32, ei as u32));
            }
        }
        let entry = |row: &Row| &r.sources[row.0 as usize].extract.entries[row.1 as usize];
        match self.sort {
            // Sans date : en fin de liste, dans les deux sens.
            Sort::Date => rows.sort_by(|a, b| match (entry(a).time, entry(b).time) {
                (Some(x), Some(y)) => {
                    if self.asc {
                        x.cmp(&y)
                    } else {
                        y.cmp(&x)
                    }
                }
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.cmp(b),
            }),
            Sort::Kind => rows.sort_by_key(|x| entry(x).kind),
            Sort::Browser => rows.sort_by_key(|x| r.sources[x.0 as usize].extract.artifact.browser),
            Sort::Origin => rows.sort_by_key(|x| r.sources[x.0 as usize].extract.artifact.origin),
            Sort::Url => rows.sort_by_cached_key(|x| entry(x).url.to_lowercase()),
            Sort::Title => rows.sort_by_cached_key(|x| entry(x).title.to_lowercase()),
        }
        if !self.asc && self.sort != Sort::Date {
            rows.reverse();
        }
        if self.selected.is_some_and(|s| !rows.contains(&s)) {
            self.selected = None;
        }
        self.rows = rows;
        self.built = Some(key);
    }

    /// Image d'un favicon, décodée une fois.
    fn icon(&mut self, ctx: &egui::Context, row: Row, e: &Entry, budget: &mut usize) -> Option<egui::TextureHandle> {
        if let Some(t) = self.icons.get(&row) {
            return t.clone();
        }
        let data = e.image.as_ref()?;
        if *budget == 0 {
            ctx.request_repaint();
            return None;
        }
        *budget -= 1;
        let tex = image::load_from_memory(data).ok().map(|img| {
            let img = if img.width() > 64 || img.height() > 64 { img.thumbnail(64, 64) } else { img };
            let rgba = img.to_rgba8();
            let c = egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw());
            ctx.load_texture(format!("favicon-{row:?}"), c, egui::TextureOptions::LINEAR)
        });
        self.icons.insert(row, tex.clone());
        tex
    }

    fn table(&mut self, ui: &mut egui::Ui, r: &Report, pal: &Palette, single: bool) {
        // ↑ ↓ parcourent la liste quand la souris est dessus.
        let hovered = ui.rect_contains_pointer(ui.max_rect()) && !ui.ctx().wants_keyboard_input();
        let pos = self.selected.and_then(|s| self.rows.iter().position(|&x| x == s));
        let mut pick = None;
        if hovered {
            ui.input(|i| {
                if i.key_pressed(egui::Key::ArrowDown) {
                    pick = Some(pos.map_or(0, |p| (p + 1).min(self.rows.len() - 1)));
                } else if i.key_pressed(egui::Key::ArrowUp) {
                    pick = Some(pos.map_or(0, |p| p.saturating_sub(1)));
                }
            });
        }
        let ctx = ui.ctx().clone();
        // L'adresse prend un peu plus de la moitié de la place laissée par les colonnes fixes.
        let fixed = 22.0 + 140.0 + 120.0 + if single { 0.0 } else { 130.0 + 70.0 };
        let url_w = ((ui.available_width() - fixed) * 0.55).max(160.0);
        let mut table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .auto_shrink(false)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(22.0))
            .column(Column::initial(140.0).at_least(80.0).clip(true))
            .column(Column::initial(120.0).at_least(60.0).clip(true));
        if !single {
            table = table.column(Column::initial(130.0).at_least(60.0).clip(true)).column(Column::initial(70.0).at_least(40.0).clip(true));
        }
        table = table.column(Column::initial(url_w).at_least(120.0).clip(true)).column(Column::remainder().at_least(80.0).clip(true));
        if let Some(p) = pick {
            self.selected = Some(self.rows[p]);
            table = table.scroll_to_row(p, None);
        } else if std::mem::take(&mut self.reveal) {
            if let Some(p) = pos {
                table = table.scroll_to_row(p, None);
            }
        }
        let horloge = self.horloge.clone();
        let date_title = format!("Date ({})", horloge.entete());
        let mut titles: Vec<(&str, Option<Sort>)> = vec![("", None), (date_title.as_str(), Some(Sort::Date)), (tr!("Élément", "Item"), Some(Sort::Kind))];
        if !single {
            titles.push((tr!("Navigateur", "Browser"), Some(Sort::Browser)));
            titles.push((tr!("Trouvé", "Found"), Some(Sort::Origin)));
        }
        titles.extend([(tr!("Adresse", "Address"), Some(Sort::Url)), (tr!("Titre / nom", "Title / name"), Some(Sort::Title))]);
        let mut clicked = None;
        let mut sort_by = None;
        let mut budget = 40usize;
        let rows = std::mem::take(&mut self.rows);
        table
            .header(22.0, |mut h| {
                for (t, s) in &titles {
                    h.col(|ui| {
                        let arrow = match s {
                            Some(s) if *s == self.sort => {
                                if self.asc {
                                    " ⏶"
                                } else {
                                    " ⏷"
                                }
                            }
                            _ => "",
                        };
                        let resp = ui.add(egui::Label::new(RichText::new(format!("{t}{arrow}")).strong()).sense(Sense::click()).selectable(false));
                        if let (Some(s), true) = (s, resp.clicked()) {
                            sort_by = Some(*s);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let id = rows[row.index()];
                    let src = &r.sources[id.0 as usize];
                    let e = &src.extract.entries[id.1 as usize];
                    row.set_selected(self.selected == Some(id));
                    let cell = |ui: &mut egui::Ui, text: RichText| {
                        ui.add(egui::Label::new(text).selectable(false).truncate());
                    };
                    row.col(|ui| match self.icon(&ctx, id, e, &mut budget) {
                        Some(t) => {
                            ui.add(egui::Image::new(&t).fit_to_exact_size(egui::vec2(16.0, 16.0)));
                        }
                        None => cell(ui, RichText::new(kind_glyph(e.kind)).color(pal.weak)),
                    });
                    row.col(|ui| cell(ui, RichText::new(when(&horloge, e.time))));
                    row.col(|ui| cell(ui, RichText::new(e.kind.label())));
                    if !single {
                        row.col(|ui| cell(ui, RichText::new(src.extract.artifact.browser.label())));
                        let o = src.extract.artifact.origin;
                        row.col(|ui| {
                            let t = RichText::new(o.short());
                            cell(ui, if o == Origin::Usual { t.color(pal.weak) } else { t.color(pal.mismatch) });
                        });
                    }
                    let deleted = e.get(tr!("Effacée de l'historique", "Deleted from history")).is_some() || e.get(tr!("Supprimé", "Deleted")).is_some();
                    row.col(|ui| cell(ui, if deleted { RichText::new(&e.url).color(pal.deleted) } else { RichText::new(&e.url) }));
                    row.col(|ui| cell(ui, RichText::new(&e.title)));
                    if row.response().clicked() {
                        clicked = Some(id);
                    }
                });
            });
        self.rows = rows;
        if let Some(id) = clicked {
            self.selected = if self.selected == Some(id) { None } else { Some(id) };
        }
        if let Some(s) = sort_by {
            if self.sort == s {
                self.asc = !self.asc;
            } else {
                self.sort = s;
                self.asc = s != Sort::Date;
            }
            self.reveal = true;
        }
    }

    /// Tous les champs de l'élément choisi.
    fn detail(&mut self, ui: &mut egui::Ui, r: &Report, sel: Row, pal: &Palette, single: bool) -> Option<BrowserAction> {
        let src = r.sources.get(sel.0 as usize)?;
        let e = src.extract.entries.get(sel.1 as usize)?.clone();
        let mut action = None;
        let mut budget = 1;
        let icon = self.icon(ui.ctx(), sel, &e, &mut budget);
        egui::ScrollArea::vertical().id_salt("nav_detail").auto_shrink(false).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(t) = &icon {
                    ui.add(egui::Image::new(t).fit_to_exact_size(egui::vec2(32.0, 32.0)));
                }
                ui.label(RichText::new(format!("{} {}", kind_glyph(e.kind), e.kind.label())).strong());
                ui.add_space(12.0);
                if !e.url.is_empty() && ui.small_button(tr!("Copier l'adresse", "Copy the address")).clicked() {
                    ui.ctx().copy_text(e.url.clone());
                }
                // Source non retrouvée à la réouverture d'une affaire : son lien mène à la racine, rien à ouvrir.
                if !single && src.key.1 != oexplore_engine::catalog::ROOT && ui.small_button(tr!("Ouvrir le fichier source", "Open the source file")).on_hover_text(&src.path).clicked() {
                    action = Some(BrowserAction::OpenFile(src.key));
                }
            });
            let a = &src.extract.artifact;
            egui::Grid::new("nav_champs").num_columns(2).spacing([12.0, 4.0]).striped(true).show(ui, |ui| {
                let mut row = |k: &str, v: &str| {
                    if v.trim().is_empty() {
                        return;
                    }
                    ui.label(RichText::new(k).color(pal.weak));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                };
                row("Date", &e.time.map(|t| self.horloge.instant_full(t)).unwrap_or_default());
                row(tr!("Adresse", "Address"), &e.url);
                let title_label = match e.kind {
                    Kind::Download => tr!("Fichier", "File"),
                    Kind::Cookie => tr!("Nom", "Name"),
                    Kind::Search => tr!("Texte cherché", "Text searched"),
                    Kind::Favicon => tr!("Icône", "Icon"),
                    _ => tr!("Titre", "Title"),
                };
                row(title_label, &e.title);
                for (k, v) in &e.fields {
                    if *k == tr!("Icône", "Icon") && e.kind == Kind::Favicon && v == &e.title {
                        continue;
                    }
                    row(k, v);
                }
                row(tr!("Navigateur", "Browser"), a.browser.label());
                row(tr!("Profil", "Profile"), &a.profile);
                row(tr!("Trouvé", "Found"), a.origin.label());
                row("Source", &format!("{} — {}", oexplore_engine::sig::type_label(a.store.type_name()), src.path));
            });
        });
        action
    }

    /// Exporte les éléments affichés en CSV, et le note au journal.
    fn export(&mut self, r: &Arc<Report>, bus: &Bus) {
        self.rebuild(r);
        let name = format!("{}.csv", if r.sources.len() == 1 { tr!("elements_de_navigation_web", "web_browsing_artifacts") } else { tr!("elements_de_navigation_web_preuve", "web_browsing_artifacts_evidence") });
        let Some(path) = rfd::FileDialog::new().set_title(tr!("Exporter les éléments de navigation web", "Export web browsing artifacts")).set_file_name(name).add_filter("CSV", &["csv"]).save_file()
        else {
            return;
        };
        if !crate::garde::allow(bus, &path) {
            return;
        }
        let mut out = trf!("\u{FEFF}Date ({});Élément;Navigateur;Profil;Provenance;Adresse;Titre / nom;Détails;Fichier source\r\n", "\u{FEFF}Date ({});Item;Browser;Profile;Provenance;Address;Title / name;Details;Source file\r\n", self.horloge.entete());
        for &(s, i) in &self.rows {
            let src = &r.sources[s as usize];
            let e = &src.extract.entries[i as usize];
            let details: Vec<String> = e.fields.iter().map(|(k, v)| trf!("{k} : {v}", "{k}: {v}")).collect();
            let line = [
                when(&self.horloge, e.time),
                e.kind.label().into(),
                src.extract.artifact.browser.label().into(),
                src.extract.artifact.profile.clone(),
                src.extract.artifact.origin.label().into(),
                e.url.clone(),
                e.title.clone(),
                details.join(tr!(" ; ", "; ")),
                src.path.clone(),
            ];
            out.push_str(&line.iter().map(|f| csv(f)).collect::<Vec<_>>().join(";"));
            out.push_str("\r\n");
        }
        match oexplore_engine::ecriture::ecrire(&path, out.as_bytes()) {
            Ok(()) => bus.send(Msg::Notice(trf!(
                "Éléments de navigation web exportés : {} ligne(s) vers {} ({}), SHA-256 {}.", "Web browsing artifacts exported: {} row(s) to {} ({}), SHA-256 {}.",
                self.rows.len(),
                path.display(),
                r.title,
                oexplore_engine::hash::sha256_hex(out.as_bytes())
            ))),
            Err(e) => bus.send(Msg::Log(trf!("Export des éléments de navigation web impossible vers {} : {e}", "Cannot export web browsing artifacts to {}: {e}", path.display()))),
        }
    }
}

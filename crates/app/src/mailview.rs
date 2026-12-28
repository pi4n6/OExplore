//! Affichage des courriels : une boîte (dossiers, liste des messages, message
//! choisi) ou un message seul. Rien n'est interprété : le HTML est montré
//! converti en texte, ou en source ; aucune image distante n'est chargée.

use std::sync::Arc;

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::catalog::fmt_size;

use crate::dates::Horloge;
use oexplore_engine::Evidence;

use crate::jobs::{Bus, Key, Msg};
use crate::mail::{self, Attachment, Kind, Loc, Mail, Phase, Reader, Request, State};
use crate::theme::Palette;

/// Au-delà, un corps de message n'est affiché qu'en partie.
const MAX_SHOWN: usize = 2 << 20;

/// Ce que l'affichage demande à son hôte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MailAction {
    None,
    /// Passer en vue hexadécimale.
    Hex,
    /// Ouvrir le fichier dans un onglet (depuis le panneau Aperçu).
    OpenTab,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Pane {
    #[default]
    Text,
    Html,
    Headers,
}

/// Lignes de la liste après filtrage, gardées tant que rien ne change.
#[derive(Default)]
struct Filtered {
    key: (String, usize, Option<usize>),
    rows: Vec<usize>,
}

#[derive(Default)]
pub struct MailView {
    reader: Option<Reader>,
    folder: Option<usize>,
    selected: Option<Loc>,
    filter: String,
    filtered: Filtered,
    pane: Pane,
    /// Choix fait au clavier : la ligne est amenée en vue.
    reveal: bool,
    /// Fuseau de la preuve et affichage des dates, repris à chaque dessin.
    horloge: Horloge,
}

/// « 2024-09-03 10:14:58 UTC », « 2024-09-03 12:14:58 UTC+02:00 » à l'heure du fuseau, ou rien ; au format des dates réglé.
fn when(h: &Horloge, t: Option<i64>) -> String {
    t.map(|t| h.instant_full(t)).unwrap_or_default()
}

/// Nom de fichier sûr sur tous les systèmes (voir `jobs::safe_name`).
fn safe_name(name: &str) -> String {
    if name.trim().is_empty() {
        tr!("piece_jointe", "attachment").into()
    } else {
        crate::jobs::safe_name(name)
    }
}

fn export(att: &Attachment, mail: &Mail, origin: &str, bus: &Bus) {
    let Some(data) = &att.data else { return };
    let Some(path) = rfd::FileDialog::new().set_title(tr!("Enregistrer la pièce jointe", "Save the attachment")).set_file_name(safe_name(&att.name)).save_file() else { return };
    if !crate::garde::allow(bus, &path) {
        return;
    }
    match oexplore_engine::ecriture::ecrire(&path, data.as_slice()) {
        Ok(()) => {
            let sha256 = oexplore_engine::hash::sha256_hex(data);
            bus.send(Msg::Notice(trf!(
                "Pièce jointe « {} » ({} octets, SHA-256 {sha256}) exportée vers {} : message « {} », {}, dans {origin}.", "Attachment “{}” ({} bytes, SHA-256 {sha256}) exported to {}: message “{}”, {}, in {origin}.",
                att.name,
                data.len(),
                path.display(),
                mail.subject,
                mail.location
            )));
        }
        Err(e) => bus.send(Msg::Log(trf!("Export de la pièce jointe « {} » impossible : {e}", "Cannot export attachment “{}”: {e}", att.name))),
    }
}

/// Message joint, lisible sur place sous sa pièce jointe : champs, pièces
/// jointes et texte ; les messages joints qu'il contient à son tour aussi.
#[allow(clippy::too_many_arguments)]
fn embedded(ui: &mut egui::Ui, m: &Mail, pal: &Palette, h: &Horloge, id: egui::Id, depth: usize, origin: &str, bus: &Bus) {
    let title = if m.subject.is_empty() { tr!("(sans objet)", "(no subject)") } else { &m.subject };
    egui::CollapsingHeader::new(trf!("Lire le message joint « {title} »", "Read the attached message “{title}”")).id_salt(id).show(ui, |ui| {
        egui::Grid::new(id.with("champs")).num_columns(2).spacing([10.0, 3.0]).show(ui, |ui| {
            for (k, v) in [(tr!("De", "From"), m.from.clone()), (tr!("À", "To"), m.to.clone()), ("Cc", m.cc.clone()), (tr!("Envoyé", "Sent"), when(h, m.date)), ("Message-ID", m.message_id.clone())] {
                if !v.is_empty() {
                    ui.weak(k);
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            }
        });
        for n in &m.notes {
            ui.colored_label(pal.mismatch, format!("• {n}"));
        }
        for att in &m.attachments {
            ui.horizontal_wrapped(|ui| {
                ui.label("📎");
                ui.label(&att.name);
                if att.size > 0 {
                    ui.weak(fmt_size(att.size));
                }
                if let Some(note) = &att.note {
                    ui.colored_label(pal.mismatch, note);
                }
                if att.data.is_some() && ui.small_button(tr!("Exporter…", "Export…")).on_hover_text(tr!("Enregistrer une copie sur ce poste ; l'export est noté au journal de la session", "Save a copy on this computer; the export is noted in the session log")).clicked() {
                    export(att, m, origin, bus);
                }
            });
            if let (Some(inner), true) = (&att.embedded, depth < 4) {
                embedded(ui, inner, pal, h, id.with(&att.name), depth + 1, origin, bus);
            }
        }
        ui.separator();
        if m.text_from_html {
            ui.weak(tr!("Texte tiré du corps HTML, sans rien interpréter.", "Text taken from the HTML body, without interpreting anything."));
        }
        let text: String = m.text.chars().take(256 << 10).collect();
        ui.add(egui::Label::new(if text.trim().is_empty() { tr!("(corps vide)", "(empty body)").to_string() } else { text }).wrap());
    });
}

impl MailView {
    pub fn reset(&mut self) {
        *self = MailView::default();
    }

    /// `salt` distingue les vues ouvertes en même temps (onglets, Aperçu) ;
    /// `compact` : panneau Aperçu, une boîte n'y est que résumée.
    #[allow(clippy::too_many_arguments)]
    pub fn show(&mut self, ui: &mut egui::Ui, ev: &Arc<Evidence>, bus: &Bus, pal: &Palette, horloge: &Horloge, key: Key, kind: Kind, salt: u64, compact: bool) -> MailAction {
        if self.reader.as_ref().is_none_or(|r| r.key != key || r.kind != kind) {
            self.reset();
            self.reader = Some(Reader::start(ev, key, kind, bus));
        }
        if self.horloge != *horloge {
            self.horloge = horloge.clone();
        }
        let vol = &ev.volumes[key.0 as usize];
        let origin = format!("{}{}", vol.place(), vol.catalog.path(key.1));
        let Some(state) = self.reader.as_ref().map(|r| r.state.clone()) else { return MailAction::None };
        let Ok(s) = state.lock() else { return MailAction::None };
        let mut action = MailAction::None;
        let mut requests = Vec::new();

        // -- en-tête : format, avancement, boutons
        ui.horizontal(|ui| {
            ui.label(RichText::new(kind.label()).strong());
            match &s.phase {
                Phase::Starting => {
                    ui.spinner();
                }
                Phase::Loading { step, done, total } => {
                    ui.spinner();
                    ui.label(step);
                    if *total > 0 {
                        ui.add(egui::ProgressBar::new(*done as f32 / *total as f32).desired_width(140.0).show_percentage());
                    }
                }
                Phase::Failed(e) => {
                    ui.colored_label(pal.deleted, trf!("Lecture impossible : {e}", "Cannot read: {e}"));
                }
                Phase::Ready if kind.is_mailbox() => {
                    let total: usize = s.folders.iter().map(|f| f.count).sum();
                    let folders = s.folders.len();
                    ui.weak(if kind == Kind::Mbox {
                        format!("{} message(s)", s.items.len().max(total))
                    } else {
                        trf!("{folders} dossier(s), {total} élément(s) annoncés", "{folders} folder(s), {total} item(s) announced")
                    });
                }
                Phase::Ready => {}
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(tr!("Hexadécimal", "Hexadecimal")).on_hover_text(tr!("Octets bruts du fichier", "Raw bytes of the file")).clicked() {
                    action = MailAction::Hex;
                }
                if compact && kind.is_mailbox() && ui.button(tr!("Ouvrir dans un onglet", "Open in a tab")).on_hover_text(tr!("Dossiers, liste des messages et lecture", "Folders, message list and reading")).clicked() {
                    action = MailAction::OpenTab;
                }
            });
        });
        for n in &s.notes {
            ui.weak(n);
        }
        ui.separator();

        if !kind.is_mailbox() {
            match &s.mail {
                Some(m) => self.message(ui, m, &origin, bus, pal, salt),
                None if matches!(s.phase, Phase::Starting | Phase::Loading { .. }) => {
                    ui.spinner();
                }
                None => {}
            }
            return action;
        }
        if !matches!(s.phase, Phase::Ready) {
            return action;
        }
        // Premier dossier montré : le premier qui contient des messages.
        if self.folder.is_none() && !s.folders.is_empty() {
            let i = s.folders.iter().position(|f| f.count > 0).unwrap_or(0);
            self.folder = Some(i);
            if kind == Kind::Pst {
                requests.push(Request::Folder(i));
            }
        }
        if compact {
            self.folder_list(ui, &s, &mut requests, salt);
        } else {
            if s.folders.len() > 1 {
                egui::SidePanel::left(egui::Id::new(("courriels_dossiers", salt)))
                    .resizable(true)
                    .default_width(230.0)
                    .width_range(120.0..=480.0)
                    .show_inside(ui, |ui| self.folder_list(ui, &s, &mut requests, salt));
            }
            let max = (ui.available_height() - 120.0).max(100.0);
            egui::TopBottomPanel::top(egui::Id::new(("courriels_liste", salt)))
                .resizable(true)
                .default_height(260.0)
                .height_range(90.0..=max)
                .show_inside(ui, |ui| self.message_list(ui, &s, kind, &mut requests, pal));
            egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| match (&self.selected, &s.message) {
                (None, _) => {
                    ui.add_space(8.0);
                    ui.weak(tr!("Choisissez un message dans la liste.", "Choose a message in the list."));
                }
                (Some(at), Some((got, result))) if at == got => match result {
                    Ok(m) => self.message(ui, m, &origin, bus, pal, salt),
                    Err(e) => {
                        ui.colored_label(pal.deleted, trf!("Message illisible : {e}", "Unreadable message: {e}"));
                    }
                },
                (Some(_), _) => {
                    ui.spinner();
                }
            });
        }
        drop(s);
        if let Some(r) = &self.reader {
            for q in requests {
                r.request(q);
            }
        }
        action
    }

    fn folder_list(&mut self, ui: &mut egui::Ui, s: &State, requests: &mut Vec<Request>, salt: u64) {
        egui::ScrollArea::vertical().id_salt(("courriels_arbre", salt)).auto_shrink(false).show(ui, |ui| {
            for (i, f) in s.folders.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.add_space(f.depth as f32 * 14.0);
                    let text = if f.count > 0 { RichText::new(format!("{} ({})", f.name, f.count)).strong() } else { RichText::new(&f.name) };
                    if ui.selectable_label(self.folder == Some(i), text).clicked() && self.folder != Some(i) {
                        self.folder = Some(i);
                        self.selected = None;
                        requests.push(Request::Folder(i));
                    }
                });
            }
        });
    }

    fn message_list(&mut self, ui: &mut egui::Ui, s: &State, kind: Kind, requests: &mut Vec<Request>, pal: &Palette) {
        ui.horizontal(|ui| {
            ui.label(tr!("Filtrer", "Filter"));
            ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(220.0).hint_text(tr!("expéditeur ou objet", "sender or subject")));
            if !self.filter.is_empty() && ui.small_button("✖").on_hover_text(tr!("Effacer le filtre", "Clear the filter")).clicked() {
                self.filter.clear();
            }
            let key = (self.filter.trim().to_lowercase(), s.items.len(), s.folder);
            if self.filtered.key != key {
                let needle = &key.0;
                self.filtered.rows = (0..s.items.len()).filter(|&i| needle.is_empty() || s.items[i].from.to_lowercase().contains(needle) || s.items[i].subject.to_lowercase().contains(needle)).collect();
                self.filtered.key = key;
            }
            let shown = self.filtered.rows.len();
            ui.weak(if shown == s.items.len() { format!("{shown} message(s)") } else { trf!("{shown} sur {}", "{shown} of {}", s.items.len()) });
            if !s.complete {
                ui.spinner();
                ui.weak(tr!("lecture en cours", "reading in progress"));
            }
        });
        if let Some(e) = &s.list_error {
            ui.colored_label(pal.deleted, e);
        }
        if s.complete && s.items.is_empty() && s.list_error.is_none() {
            ui.weak(tr!("Dossier vide.", "Empty folder."));
            return;
        }
        let rows = &self.filtered.rows;
        // ↑ ↓ sous la souris : message précédent ou suivant de la liste.
        let mut pick = None;
        if ui.rect_contains_pointer(ui.max_rect()) && !ui.ctx().wants_keyboard_input() {
            let (up, down) = ui.input(|i| (i.key_pressed(egui::Key::ArrowUp), i.key_pressed(egui::Key::ArrowDown)));
            let cur = self.selected.and_then(|at| rows.iter().position(|&i| s.items[i].at == at));
            if down {
                pick = Some(cur.map_or(0, |c| (c + 1).min(rows.len().saturating_sub(1))));
            } else if up {
                pick = Some(cur.map_or(0, |c| c.saturating_sub(1)));
            }
        }
        let pst = kind == Kind::Pst;
        let mut table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .auto_shrink(false)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(150.0).at_least(80.0).clip(true))
            .column(Column::initial(220.0).at_least(80.0).clip(true))
            .column(Column::remainder().at_least(120.0).clip(true));
        if pst {
            table = table.column(Column::initial(110.0).at_least(50.0).clip(true));
        }
        table = table.column(Column::initial(72.0).at_least(50.0).clip(true)).column(Column::initial(30.0).clip(true));
        if let Some(p) = pick.filter(|&p| p < rows.len()) {
            self.selected = Some(s.items[rows[p]].at);
            requests.push(Request::Open(s.items[rows[p]].at));
            table = table.scroll_to_row(p, None);
        } else if std::mem::take(&mut self.reveal) {
            if let Some(p) = self.selected.and_then(|at| rows.iter().position(|&i| s.items[i].at == at)) {
                table = table.scroll_to_row(p, None);
            }
        }
        let mut clicked = None;
        table
            .header(22.0, |mut h| {
                let date_title = format!("Date ({})", self.horloge.entete());
                let mut titles = vec![date_title.as_str(), tr!("De", "From"), tr!("Objet", "Subject")];
                if pst {
                    titles.push("Type");
                }
                titles.extend([tr!("Taille", "Size"), tr!("PJ", "Att.")]);
                for t in titles {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let it = &s.items[rows[row.index()]];
                    row.set_selected(self.selected == Some(it.at));
                    let cell = |ui: &mut egui::Ui, text: RichText| {
                        ui.add(egui::Label::new(text).selectable(false).truncate());
                    };
                    row.col(|ui| cell(ui, RichText::new(it.date.map(|t| self.horloge.instant(t)).unwrap_or_default())));
                    row.col(|ui| cell(ui, RichText::new(&it.from)));
                    row.col(|ui| cell(ui, RichText::new(if it.subject.is_empty() { tr!("(sans objet)", "(no subject)") } else { &it.subject })));
                    if pst {
                        row.col(|ui| {
                            if let Some(label) = mail::class_label(&it.class) {
                                ui.add(egui::Label::new(RichText::new(label).color(pal.weak)).selectable(false).truncate()).on_hover_text(&it.class);
                            }
                        });
                    }
                    row.col(|ui| cell(ui, RichText::new(fmt_size(it.size))));
                    row.col(|ui| {
                        if it.attachments {
                            ui.label("📎").on_hover_text(if pst { tr!("Pièces jointes", "Attachments") } else { tr!("Pièces jointes probables (en-tête multipart/mixed)", "Probable attachments (multipart/mixed header)") });
                        }
                    });
                    if row.response().clicked() {
                        clicked = Some(it.at);
                    }
                });
            });
        if let Some(at) = clicked {
            if self.selected != Some(at) {
                self.selected = Some(at);
                requests.push(Request::Open(at));
            }
        }
    }

    fn message(&mut self, ui: &mut egui::Ui, m: &Mail, origin: &str, bus: &Bus, pal: &Palette, salt: u64) {
        egui::ScrollArea::vertical().id_salt(("courriel", salt)).auto_shrink(false).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(if m.subject.is_empty() { tr!("(sans objet)", "(no subject)") } else { &m.subject }).strong().size(crate::theme::pt(16.0))).wrap());
            ui.add_space(4.0);
            egui::Grid::new(("courriel_champs", salt)).num_columns(2).spacing([10.0, 3.0]).show(ui, |ui| {
                let class = mail::class_label(&m.class).map(|l| format!("{l} ({})", m.class));
                for (k, v) in [
                    (tr!("De", "From"), m.from.clone()),
                    (tr!("À", "To"), m.to.clone()),
                    ("Cc", m.cc.clone()),
                    (tr!("Cci", "Bcc"), m.bcc.clone()),
                    (tr!("Envoyé", "Sent"), when(&self.horloge, m.date)),
                    (tr!("Reçu", "Received"), when(&self.horloge, m.received)),
                    ("Message-ID", m.message_id.clone()),
                    ("Type", class.unwrap_or_default()),
                    (tr!("Emplacement", "Location"), m.location.clone()),
                ] {
                    if !v.is_empty() {
                        ui.weak(k);
                        ui.add(egui::Label::new(v).wrap());
                        ui.end_row();
                    }
                }
            });
            for n in &m.notes {
                ui.colored_label(pal.mismatch, format!("• {n}"));
            }
            if !m.attachments.is_empty() {
                ui.add_space(4.0);
                ui.strong(trf!("Pièces jointes ({})", "Attachments ({})", m.attachments.len()));
                for att in &m.attachments {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("📎");
                        ui.label(&att.name);
                        let mut detail = if att.mime.is_empty() { tr!("type inconnu", "unknown type").to_string() } else { att.mime.clone() };
                        if att.size > 0 || att.data.is_some() {
                            detail.push_str(&format!(" · {}", fmt_size(att.size)));
                        }
                        if att.inline {
                            detail.push_str(tr!(" · intégrée au corps", " · embedded in the body"));
                        }
                        ui.weak(detail);
                        if let Some(note) = &att.note {
                            ui.colored_label(pal.mismatch, note);
                        }
                        if att.data.is_some() && ui.small_button(tr!("Exporter…", "Export…")).on_hover_text(tr!("Enregistrer une copie sur ce poste ; l'export est noté au journal de la session", "Save a copy on this computer; the export is noted in the session log")).clicked() {
                            export(att, m, origin, bus);
                        }
                    });
                    if let Some(inner) = &att.embedded {
                        embedded(ui, inner, pal, &self.horloge, egui::Id::new((salt, &att.name)), 0, origin, bus);
                    }
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.pane, Pane::Text, "Message");
                ui.add_enabled_ui(m.html.is_some(), |ui| {
                    ui.selectable_value(&mut self.pane, Pane::Html, "HTML (source)").on_disabled_hover_text(tr!("Pas de corps HTML dans ce message", "No HTML body in this message"));
                });
                ui.add_enabled_ui(!m.headers.is_empty(), |ui| {
                    ui.selectable_value(&mut self.pane, Pane::Headers, trf!("En-têtes ({})", "Headers ({})", m.headers.len()))
                        .on_disabled_hover_text(tr!("Pas d'en-têtes Internet conservés pour ce message", "No Internet headers kept for this message"));
                });
            });
            if self.pane == Pane::Html && m.html.is_none() || self.pane == Pane::Headers && m.headers.is_empty() {
                self.pane = Pane::Text;
            }
            ui.add_space(4.0);
            let clip = |t: &str| -> (String, bool) {
                if t.len() > MAX_SHOWN {
                    let mut end = MAX_SHOWN;
                    while !t.is_char_boundary(end) {
                        end -= 1;
                    }
                    (t[..end].to_string(), true)
                } else {
                    (t.to_string(), false)
                }
            };
            match self.pane {
                Pane::Text => {
                    if m.text_from_html {
                        ui.weak(tr!("Texte tiré du corps HTML, sans rien interpréter.", "Text taken from the HTML body, without interpreting anything."));
                    }
                    let (text, cut) = clip(&m.text);
                    if text.trim().is_empty() {
                        ui.weak(tr!("Corps vide.", "Empty body."));
                    }
                    ui.add(egui::Label::new(text).wrap());
                    if cut {
                        ui.weak(tr!("… corps tronqué à 2 Mio pour l'affichage.", "… body truncated to 2 MiB for display."));
                    }
                }
                Pane::Html => {
                    ui.weak(tr!("Source HTML, jamais interprétée : ni script, ni image distante.", "HTML source, never interpreted: no script, no remote image."));
                    let (text, cut) = clip(m.html.as_deref().unwrap_or_default());
                    ui.add(egui::Label::new(RichText::new(text).monospace().size(crate::theme::pt(12.0))).wrap());
                    if cut {
                        ui.weak(tr!("… source tronquée à 2 Mio pour l'affichage.", "… source truncated to 2 MiB for display."));
                    }
                }
                Pane::Headers => {
                    egui::Grid::new(("courriel_entetes", salt)).num_columns(2).striped(true).spacing([10.0, 2.0]).show(ui, |ui| {
                        for (k, v) in &m.headers {
                            ui.label(RichText::new(k).monospace().size(crate::theme::pt(12.0)).color(pal.weak));
                            ui.add(egui::Label::new(RichText::new(v).monospace().size(crate::theme::pt(12.0))).wrap());
                            ui.end_row();
                        }
                    });
                }
            }
        });
    }
}

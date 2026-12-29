//! Vue hexadécimale.
//!
//! Le défilement est géré à la main : une image disque compte des milliards
//! de lignes, bien au-delà de ce qu'une zone de défilement classique sait
//! adresser. Seules les lignes visibles sont lues.
//!
//! La recherche tourne dans un fil à part, en partant de la position
//! affichée puis en reprenant au début : la première occurrence signalée est
//! donc la suivante à l'écran, même sur une source de plusieurs centaines de Go.
//!
//! Une ligne d'en-tête nomme les colonnes. Pour un fichier lu dans une
//! partition, l'offset absolu (position dans la partition, d'après les
//! extents du fichier) précède l'offset relatif au fichier.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

use eframe::egui::{self, text::LayoutJob, Color32, FontId, TextFormat};
use oexplore_engine::catalog::{Naming, Run as Extent, Volume};
use oexplore_engine::search::{self, Hit, Mode, Query};
use oexplore_engine::source::{read_full, Source};

use crate::support::Support;
use crate::theme::Palette;

/// Au-delà, la recherche s'arrête : le motif est trop peu sélectif pour être utile.
const MAX_HITS: usize = 50_000;

/// Une colonne d'offset : son libellé dans l'en-tête, et ce qu'elle compte.
#[derive(Clone, Copy)]
pub struct OffsetCol {
    pub label: &'static str,
    pub what: &'static str,
}

pub fn file_offset() -> OffsetCol {

    OffsetCol { label: tr!("Offset fichier", "File offset"), what: tr!("position depuis le début du fichier", "position from the start of the file") }

}
/// Position dans la partition, ou dans le volume quand il est lu seul.
pub fn partition_offset(vol: &Volume) -> OffsetCol {
    if vol.naming != Naming::Partition {
        return OffsetCol { label: tr!("Offset volume", "Volume offset"), what: tr!("position depuis le début du volume", "position from the start of the volume") };
    }
    OffsetCol { label: tr!("Offset partition", "Partition offset"), what: tr!("position depuis le début de la partition", "position from the start of the partition") }
}
/// Volume déverrouillé dont le contenu déchiffré remplace la source (LUKS,
/// AFF4 chiffré) : les positions y sont comptées, en-tête de chiffrement exclu.
pub fn decrypted_offset() -> OffsetCol {
    OffsetCol { label: tr!("Offset déchiffré", "Decrypted offset"), what: tr!("position depuis le début du contenu déchiffré du volume", "position from the start of the volume's decrypted content") }
}
pub fn image_offset(quoi: Support) -> OffsetCol {
    match quoi {
        Support::Disque => OffsetCol { label: tr!("Offset disque", "Disk offset"), what: tr!("position depuis le début du disque", "position from the start of the disk") },
        Support::Volume | Support::DossierDuVolume => OffsetCol { label: tr!("Offset volume", "Volume offset"), what: tr!("position depuis le début du volume", "position from the start of the volume") },
        Support::Image | Support::Dossier => OffsetCol { label: tr!("Offset image", "Image offset"), what: tr!("position depuis le début de l'image", "position from the start of the image") },
    }
}

/// Colonnes d'offset de la vue : celle de la source affichée et, pour un
/// fichier lu dans une partition, celle de sa position dans la partition, devant.
pub struct HexColumns {
    pub rel: OffsetCol,
    pub abs: Option<Absolute>,
}

/// Offset absolu : position, dans le volume, des octets d'un fichier.
pub struct Absolute {
    pub col: OffsetCol,
    /// Taille du volume : fixe la largeur de la colonne.
    pub span: u64,
    pub map: AbsMap,
}

pub enum AbsMap {
    /// Contenu décrit par des extents, comptés depuis le début du volume.
    /// `raw` : octets alloués tels qu'ils sont sur le support (vue de l'espace
    /// résiduel) ; les zones déclarées non écrites y ont donc un emplacement.
    Runs { runs: Arc<[Extent]>, raw: bool },
    /// Contenu sans correspondance octet pour octet avec le volume (résident,
    /// compressé, chiffré, décodé d'un conteneur) : la raison est affichée.
    Unmapped(&'static str),
}

/// Emplacement d'un octet du fichier dans le volume.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phys {
    At(u64),
    /// Zone creuse : aucun emplacement sur le support.
    Hole,
    /// Zone allouée mais déclarée non écrite, lue comme des zéros.
    Unwritten,
    /// Partie du contenu dont l'emplacement est perdu : des zéros de remplacement.
    Lost,
}

impl Phys {
    /// Emplacement `n` octets plus loin dans la même zone.
    fn advance(self, n: u64) -> Phys {
        match self {
            Phys::At(p) => Phys::At(p.saturating_add(n)),
            other => other,
        }
    }
}

/// Extents d'un fichier, avec la position de début de chacun dans le fichier :
/// l'emplacement d'un octet se trouve par dichotomie, même pour un fichier
/// très fragmenté.
struct RunIndex {
    runs: Arc<[Extent]>,
    starts: Vec<u64>,
    raw: bool,
}

impl RunIndex {
    fn new(runs: Arc<[Extent]>, raw: bool) -> RunIndex {
        let mut pos = 0u64;
        let starts = runs
            .iter()
            .map(|r| {
                let s = pos;
                pos = pos.saturating_add(r.len);
                s
            })
            .collect();
        RunIndex { runs, starts, raw }
    }

    /// Emplacement de l'octet `pos` du fichier, et nombre d'octets qui le
    /// suivent dans la même zone, lui compris.
    fn locate(&self, pos: u64) -> Option<(Phys, u64)> {
        let i = self.starts.partition_point(|&s| s <= pos).checked_sub(1)?;
        let r = &self.runs[i];
        let rel = pos - self.starts[i];
        if rel >= r.len {
            return None;
        }
        let phys = if !r.sparse || (self.raw && r.is_unwritten()) {
            Phys::At(r.offset.saturating_add(rel))
        } else if r.is_lost() {
            Phys::Lost
        } else if r.is_hole() {
            Phys::Hole
        } else {
            Phys::Unwritten
        };
        Some((phys, r.len - rel))
    }

    /// Emplacement du premier octet de la ligne [`pos`, `pos + n`), et vrai si
    /// la suite de la ligne n'en est pas la continuation sur le support (la
    /// ligne passe d'un fragment à un autre).
    fn row(&self, pos: u64, n: u64) -> Option<(Phys, bool)> {
        let (first, left) = self.locate(pos)?;
        let end = pos.saturating_add(n);
        let (mut cur, mut expect) = (pos.saturating_add(left), first.advance(left));
        while cur < end {
            let Some((p, l)) = self.locate(cur) else { break };
            if p != expect {
                return Some((first, true));
            }
            (cur, expect) = (cur.saturating_add(l), p.advance(l));
        }
        Some((first, false))
    }
}

/// Chiffres hexadécimaux d'un offset : au moins 10, comme jusqu'ici, plus si
/// la source dépasse 1 Tio.
fn hex_digits(len: u64) -> usize {
    let max = len.saturating_sub(1);
    (((64 - max.leading_zeros()) as usize).div_ceil(4)).max(10)
}

struct Run {
    rx: Receiver<Vec<Hit>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicU64>,
    ended: Arc<AtomicBool>,
    truncated: Arc<AtomicBool>,
    total: u64,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

pub struct HexState {
    /// Première ligne affichée (16 octets par ligne).
    top: u64,
    identity: u64,
    cache_at: u64,
    cache: Vec<u8>,
    cache_valid: bool,
    scroll_acc: f32,
    goto: String,
    goto_error: bool,
    // ---- recherche
    query: Query,
    error: Option<String>,
    run: Option<Run>,
    hits: Vec<Hit>,
    current: Option<u64>, // offset de l'occurrence courante
    searched: bool,
    truncated: bool,
    /// Extents du fichier affiché, indexés pour la colonne d'offset absolu.
    runs: Option<RunIndex>,
}

impl Default for HexState {
    fn default() -> Self {
        HexState {
            top: 0,
            identity: 0,
            cache_at: 0,
            cache: Vec::new(),
            cache_valid: false,
            scroll_acc: 0.0,
            goto: String::new(),
            goto_error: false,
            query: Query { mode: Mode::Text, text: String::new(), ignore_case: true, utf16: true },
            error: None,
            run: None,
            hits: Vec::new(),
            current: None,
            searched: false,
            truncated: false,
            runs: None,
        }
    }
}

fn parse_offset(s: &str) -> Option<u64> {
    let s = s.trim().replace([' ', '_'], "");
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

impl HexState {
    fn jump(&mut self, offset: u64) {
        self.current = Some(offset);
        self.top = (offset / 16).saturating_sub(2); // deux lignes de contexte au-dessus
    }

    fn start_search(&mut self, src: &Source, ctx: &egui::Context) {
        self.run = None;
        self.hits.clear();
        self.current = None;
        self.truncated = false;
        self.searched = false;
        let re = match search::compile(&self.query) {
            Ok(re) => re,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.error = None;
        self.searched = true;
        let (tx, rx) = channel();
        let run = Run { rx, cancel: Arc::default(), done: Arc::default(), ended: Arc::default(), truncated: Arc::default(), total: src.len() };
        let (cancel, done, ended, truncated) = (run.cancel.clone(), run.done.clone(), run.ended.clone(), run.truncated.clone());
        let (src, ctx, from) = (src.clone(), ctx.clone(), self.top * 16);
        std::thread::spawn(move || {
            // Une recherche peut parcourir toute l'image : l'interface passe d'abord.
            oexplore_engine::limits::background_thread();
            let mut found = 0usize;
            // De la position affichée à la fin, puis du début à cette position.
            for (range, base) in [((from, src.len()), 0), ((0, (from + search::MAX_MATCH as u64).min(src.len())), src.len() - from)] {
                let batch: std::cell::RefCell<Vec<Hit>> = Default::default();
                let completed = search::scan(
                    src.as_ref(),
                    &re,
                    range,
                    &cancel,
                    &mut |p| {
                        done.store(base + p, Ordering::Relaxed);
                        let mut b = batch.borrow_mut();
                        if !b.is_empty() {
                            let _ = tx.send(std::mem::take(&mut *b));
                        }
                        ctx.request_repaint();
                    },
                    &mut |h| {
                        // La seconde passe recouvre la première sur quelques Kio : pas de doublon.
                        if range.0 == 0 && from > 0 && h.offset >= from {
                            return true;
                        }
                        batch.borrow_mut().push(h);
                        found += 1;
                        found < MAX_HITS
                    },
                );
                let _ = tx.send(batch.into_inner());
                if found >= MAX_HITS {
                    truncated.store(true, Ordering::Relaxed);
                }
                if !matches!(completed, Ok(true)) || from == 0 {
                    break;
                }
            }
            ended.store(true, Ordering::Relaxed);
            ctx.request_repaint();
        });
        self.run = Some(run);
    }

    fn poll(&mut self) {
        let Some(run) = &self.run else { return };
        // L'état de fin est lu avant de vider le canal : rien n'est perdu.
        let ended = run.ended.load(Ordering::Relaxed);
        let truncated = run.truncated.load(Ordering::Relaxed);
        let mut fresh = Vec::new();
        while let Ok(batch) = run.rx.try_recv() {
            fresh.extend(batch);
        }
        if !fresh.is_empty() {
            self.hits.extend(fresh);
            self.hits.sort_unstable_by_key(|h| h.offset);
            if self.current.is_none() {
                // Première occurrence à partir de la position affichée, sinon la toute première.
                let from = self.top * 16;
                let i = self.hits.partition_point(|h| h.offset < from);
                if let Some(h) = self.hits.get(i).or(self.hits.first()).copied() {
                    self.jump(h.offset);
                }
            }
        }
        if ended {
            self.truncated = truncated;
            self.run = None;
        }
    }

    fn step(&mut self, forward: bool) {
        if self.hits.is_empty() {
            return;
        }
        let n = self.hits.len();
        let i = match self.current {
            Some(cur) => {
                let i = self.hits.partition_point(|h| h.offset < cur);
                if forward {
                    (i + 1) % n
                } else {
                    (i + n - 1) % n
                }
            }
            None => 0,
        };
        self.jump(self.hits[i].offset);
    }

    fn search_bar(&mut self, ui: &mut egui::Ui, src: &Source, pal: &Palette) {
        let mut go = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(tr!("Contenu", "Content")).on_hover_text(tr!("Recherche dans les octets affichés ici : fichier, partition ou image", "Search in the bytes shown here: file, partition or image"));
            let label = |m: Mode| match m {
                Mode::Text => tr!("Texte", "Text"),
                Mode::Bytes => tr!("Octets", "Bytes"),
                Mode::Regex => "Regex",
            };
            egui::ComboBox::from_id_salt("hex-mode").selected_text(label(self.query.mode)).width(70.0).show_ui(ui, |ui| {
                for m in [Mode::Text, Mode::Bytes, Mode::Regex] {
                    ui.selectable_value(&mut self.query.mode, m, label(m));
                }
            });
            let hint = match self.query.mode {
                Mode::Text => tr!("mot de passe", "password"),
                Mode::Bytes => "FF D8 FF ?? 00",
                Mode::Regex => tr!(r"[\w.]+@[\w.]+ ou \xFF\xD8", "[\\w.]+@[\\w.]+ or \\xFF\\xD8"),
            };
            let edit = ui.add(egui::TextEdit::singleline(&mut self.query.text).desired_width(230.0).hint_text(hint));
            go |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self.query.mode != Mode::Bytes {
                ui.checkbox(&mut self.query.ignore_case, tr!("Ignorer la casse", "Ignore case"));
            }
            if self.query.mode == Mode::Text {
                ui.checkbox(&mut self.query.utf16, tr!("UTF-16 aussi", "UTF-16 too")).on_hover_text(tr!("Cherche aussi l'encodage UTF-16, courant dans les fichiers Windows", "Also searches the UTF-16 encoding, common in Windows files"));
            }
            go |= ui.button(tr!("Rechercher", "Search")).clicked();
            if !self.hits.is_empty() {
                if ui.button("◀").on_hover_text(tr!("Occurrence précédente", "Previous match")).clicked() {
                    self.step(false);
                }
                if ui.button("▶").on_hover_text(tr!("Occurrence suivante", "Next match")).clicked() {
                    self.step(true);
                }
                let pos = self.current.map_or(0, |c| self.hits.partition_point(|h| h.offset < c) + 1);
                ui.label(trf!("{pos} sur {}{}", "{pos} of {}{}", self.hits.len(), if self.truncated { tr!(" (limite atteinte)", " (limit reached)") } else { "" }));
                ui.menu_button(tr!("Liste", "List"), |ui| {
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        let mut target = None;
                        for h in self.hits.iter().take(1000) {
                            if ui.button(egui::RichText::new(trf!("{:#012X}  ({} octets)", "{:#012X}  ({} bytes)", h.offset, h.len)).monospace()).clicked() {
                                target = Some(h.offset);
                                ui.close();
                            }
                        }
                        if self.hits.len() > 1000 {
                            ui.weak(tr!("Seules les 1 000 premières sont listées.", "Only the first 1,000 are listed."));
                        }
                        if let Some(o) = target {
                            self.jump(o);
                        }
                    });
                });
            }
            if let Some(run) = &self.run {
                let frac = run.done.load(Ordering::Relaxed) as f32 / run.total.max(1) as f32;
                ui.add(egui::ProgressBar::new(frac.min(1.0)).desired_width(110.0).show_percentage());
                if ui.small_button(tr!("Arrêter", "Stop")).clicked() {
                    self.run = None;
                }
            } else if self.searched && self.hits.is_empty() {
                ui.colored_label(pal.orphan, tr!("Aucune occurrence.", "No match."));
            }
            if let Some(e) = &self.error {
                ui.colored_label(pal.deleted, e);
            }
        });
        if go {
            self.start_search(src, ui.ctx());
        }
    }

    /// `identity` change quand la source change : position et recherche sont
    /// alors remises à zéro. `cols` : colonnes d'offset (voir `HexColumns`).
    /// `initial` : requête à lancer d'office sur une nouvelle source (fichier
    /// issu d'une recherche dans le contenu).
    #[allow(clippy::too_many_arguments)]
    pub fn show(&mut self, ui: &mut egui::Ui, src: &Source, identity: u64, caption: &str, cols: &HexColumns, zoom: f32, pal: &Palette, initial: Option<&Query>) {
        if self.identity != identity {
            let query = initial.cloned().unwrap_or_else(|| Query { text: String::new(), ..self.query.clone() });
            *self = HexState { identity, query, ..Default::default() };
            if initial.is_some() {
                self.start_search(src, ui.ctx());
            }
        }
        // Index des extents, refait seulement s'ils changent.
        match cols.abs.as_ref().map(|a| &a.map) {
            Some(AbsMap::Runs { runs, raw }) => {
                if !self.runs.as_ref().is_some_and(|ix| Arc::ptr_eq(&ix.runs, runs) && ix.raw == *raw) {
                    self.runs = Some(RunIndex::new(runs.clone(), *raw));
                }
            }
            _ => self.runs = None,
        }
        self.poll();
        let len = src.len();
        let total_rows = len.div_ceil(16);
        let font = FontId::monospace(crate::theme::pt(13.5) * zoom);
        let row_h = (font.size * 1.4).round();

        ui.horizontal(|ui| {
            ui.label(tr!("Aller à l'offset", "Go to offset")).on_hover_text(trf!("Colonne « {} » : {}. En hexadécimal (0x…) ou en décimal.", "Column “{}”: {}. In hexadecimal (0x…) or decimal.", cols.rel.label, cols.rel.what));
            let edit = ui.add(egui::TextEdit::singleline(&mut self.goto).desired_width(130.0).hint_text(tr!("0x1F400 ou 128000", "0x1F400 or 128000")));
            if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                match parse_offset(&self.goto).filter(|&o| o < len.max(1)) {
                    Some(o) => {
                        self.top = o / 16;
                        self.goto_error = false;
                    }
                    None => self.goto_error = true,
                }
            }
            if self.goto_error {
                ui.colored_label(pal.deleted, trf!("Offset hors limites : la source fait {len} octets.", "Offset out of bounds: the source is {len} bytes."));
            }
            ui.weak(trf!("{caption} — {len} octets", "{caption} — {len} bytes"));
        });
        if len > 0 {
            self.search_bar(ui, src, pal);
        }
        ui.separator();
        if len == 0 {
            ui.weak(tr!("Aucun octet à afficher.", "No byte to display."));
            return;
        }

        // ---- ligne d'en-tête : ce que contient chaque colonne. Les libellés sont
        // écrits dans la police de l'interface, plus compacte, et posés sur la
        // grille de la police à chasse fixe : une colonne ne s'élargit que si
        // son libellé dépasse la largeur de ses valeurs.
        if let Some(Absolute { col, map: AbsMap::Unmapped(why), .. }) = &cols.abs {
            ui.weak(trf!("{} indisponible : {why}.", "{} unavailable: {why}.", col.label));
        }
        let cw = ui.fonts_mut(|f| f.glyph_width(&font, '0')).max(1.0);
        let head_font = FontId::proportional(crate::theme::pt(12.0) * zoom);
        let painter = ui.painter().clone();
        let label = |text: &str| painter.layout_no_wrap(text.to_string(), head_font.clone(), pal.weak);
        // Largeur en caractères d'une colonne suivie de deux espaces : celle des
        // valeurs, ou celle du libellé, qui peut mordre sur le premier espace.
        let width = |values: usize, label: &Arc<egui::Galley>| values.max(((label.size().x / cw).ceil() as usize).saturating_sub(1));
        let rel_digits = hex_digits(len);
        let rel_label = label(cols.rel.label);
        let rel_w = width(rel_digits, &rel_label);
        let abs_head = cols.abs.as_ref().map(|a| {
            let digits = hex_digits(a.span);
            let g = label(a.col.label);
            // « non écrit » est la plus longue des valeurs sans offset.
            let w = width(digits.max(tr!("non écrit", "unwritten").chars().count()), &g);
            (digits, w, g)
        });
        let (head_rect, head_resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_h), egui::Sense::hover());
        let y = head_rect.center().y;
        let x = |chars: usize| head_rect.left() + chars as f32 * cw;
        let mut start = 0;
        let mut tip = String::new();
        if let Some((_, w, g)) = &abs_head {
            painter.galley(egui::pos2(x(start), y - g.size().y / 2.0), g.clone(), pal.weak);
            start += w + 2;
            if let Some(a) = &cols.abs {
                tip.push_str(&trf!(
                    "« {} » : {}, du premier octet de la ligne. « creux » : zone sans emplacement sur le support ; « non écrit » : zone allouée mais déclarée non écrite, lue comme des zéros ; * : la ligne passe d'un fragment à un autre, l'offset est celui de son premier octet.\n", "“{}”: {}, of the line's first byte. “sparse”: area without a location on the medium; “unwritten”: area allocated but declared unwritten, read as zeros; *: the line passes from one fragment to another, the offset is that of its first byte.\n",
                    a.col.label, a.col.what
                ));
            }
        }
        painter.galley(egui::pos2(x(start), y - rel_label.size().y / 2.0), rel_label, pal.weak);
        start += rel_w + 2;
        // Zone hexadécimale : 48 caractères visibles, puis 2 d'espacement avant l'ASCII.
        let hex_label = label(tr!("Données en hexadécimal", "Data in hexadecimal"));
        painter.galley(egui::pos2(x(start + 24) - hex_label.size().x / 2.0, y - hex_label.size().y / 2.0), hex_label, pal.weak);
        start += 50;
        let ascii_label = label(tr!("Données en ASCII", "Data in ASCII"));
        painter.galley(egui::pos2(x(start), y - ascii_label.size().y / 2.0), ascii_label, pal.weak);
        tip.push_str(&trf!(
            "« {} » : {}.\nOffsets en hexadécimal, 16 octets par ligne. En ASCII, · remplace un octet non imprimable.", "“{}”: {}.\nOffsets in hexadecimal, 16 bytes per line. In ASCII, · replaces a non-printable byte.",
            cols.rel.label, cols.rel.what
        ));
        head_resp.on_hover_text(tip);
        ui.add(egui::Separator::default().spacing(2.0));

        let avail = ui.available_size();
        let rows = ((avail.y / row_h).floor() as u64).max(1);
        let max_top = total_rows.saturating_sub(rows);

        // ---- molette et clavier
        let area = egui::Rect::from_min_size(ui.cursor().min, avail);
        if ui.rect_contains_pointer(area) && !ui.ctx().wants_keyboard_input() {
            let (dy, keys) = ui.input(|i| {
                let k = |key| i.key_pressed(key);
                (i.smooth_scroll_delta.y, [k(egui::Key::PageDown), k(egui::Key::PageUp), k(egui::Key::Home), k(egui::Key::End), k(egui::Key::ArrowDown), k(egui::Key::ArrowUp)])
            });
            self.scroll_acc -= dy;
            let step = (self.scroll_acc / row_h).trunc();
            self.scroll_acc -= step * row_h;
            let mut top = self.top as i128 + step as i128;
            if keys[0] {
                top += rows as i128;
            }
            if keys[1] {
                top -= rows as i128;
            }
            if keys[4] {
                top += 1;
            }
            if keys[5] {
                top -= 1;
            }
            if keys[2] {
                top = 0;
            }
            if keys[3] {
                top = max_top as i128;
            }
            self.top = top.clamp(0, max_top as i128) as u64;
        }
        self.top = self.top.min(max_top);

        // ---- lecture de la fenêtre visible
        let at = self.top * 16;
        let want = (rows * 16).min(len - at) as usize;
        if !self.cache_valid || self.cache_at != at || self.cache.len() != want {
            let mut buf = vec![0u8; want];
            let n = read_full(src.as_ref(), at, &mut buf).unwrap_or(0);
            buf.truncate(n);
            self.cache = buf;
            self.cache_at = at;
            self.cache_valid = true;
        }

        // ---- occurrences visibles : 0 = aucune, 1 = occurrence, 2 = occurrence courante
        let mut marks = vec![0u8; self.cache.len()];
        let first = self.hits.partition_point(|h| h.offset + h.len as u64 <= at);
        for h in self.hits[first..].iter().take_while(|h| h.offset < at + want as u64) {
            let level = if self.current == Some(h.offset) { 2 } else { 1 };
            let (a, b) = (h.offset.max(at) - at, (h.offset + h.len as u64).min(at + want as u64) - at);
            marks[a as usize..b as usize].fill(level);
        }

        let text = ui.visuals().text_color();
        let hit_bg = ui.visuals().selection.bg_fill;
        let fmt = |color: Color32, mark: u8| {
            let (color, background) = match mark {
                2 => (Color32::BLACK, pal.mismatch),
                1 => (color, hit_bg),
                _ => (color, Color32::TRANSPARENT),
            };
            TextFormat { font_id: font.clone(), color, background, ..Default::default() }
        };
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.set_width(avail.x - 28.0);
                for (r, chunk) in self.cache.chunks(16).enumerate() {
                    let m = &marks[r * 16..r * 16 + chunk.len()];
                    let pos = at + r as u64 * 16;
                    let mut job = LayoutJob::default();
                    if let (Some(a), Some((digits, w, _))) = (&cols.abs, &abs_head) {
                        let (text, color) = match (&a.map, &self.runs) {
                            (AbsMap::Runs { .. }, Some(ix)) => match ix.row(pos, chunk.len() as u64) {
                                // L'astérisque prend la place du premier espace.
                                Some((Phys::At(p), broken)) => (format!("{p:0digits$X}{}", if broken { "*" } else { "" }), pal.accent),
                                Some((Phys::Hole, _)) => (tr!("creux", "sparse").to_string(), pal.weak),
                                Some((Phys::Unwritten, _)) => (tr!("non écrit", "unwritten").to_string(), pal.weak),
                                Some((Phys::Lost, _)) => (tr!("perdu", "lost").to_string(), pal.deleted),
                                None => (String::new(), pal.weak),
                            },
                            _ => ("-".to_string(), pal.weak),
                        };
                        let pad = w + 1;
                        job.append(&format!("{text:<pad$} "), 0.0, fmt(color, 0));
                    }
                    job.append(&format!("{:<rel_w$}  ", format!("{pos:0rel_digits$X}")), 0.0, fmt(pal.accent, 0));
                    for (i, b) in chunk.iter().enumerate() {
                        // Les octets nuls sont estompés : la structure ressort mieux.
                        job.append(&format!("{b:02X}"), 0.0, fmt(if *b == 0 { pal.weak } else { text }, m[i]));
                        // L'espace entre deux octets d'une même occurrence est surligné lui aussi.
                        let joined = if m.get(i + 1).is_some_and(|&n| n != 0 && n == m[i]) { m[i] } else { 0 };
                        job.append(if i == 7 { "  " } else { " " }, 0.0, fmt(text, joined));
                    }
                    job.append(&" ".repeat((16 - chunk.len()) * 3 + usize::from(chunk.len() <= 7) + 1), 0.0, fmt(text, 0));
                    for (i, &b) in chunk.iter().enumerate() {
                        let ch = if (0x20..0x7F).contains(&b) { b as char } else { '·' };
                        job.append(ch.encode_utf8(&mut [0; 4]), 0.0, fmt(pal.virt, m[i]));
                    }
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), row_h), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(job).extend());
                    });
                }
            });
            // ---- barre de position
            if max_top > 0 {
                let mut frac = 1.0 - self.top as f64 / max_top as f64;
                ui.spacing_mut().slider_width = (rows as f32 * row_h - 8.0).max(40.0);
                if ui.add(egui::Slider::new(&mut frac, 0.0..=1.0).vertical().show_value(false)).changed() {
                    self.top = ((1.0 - frac) * max_top as f64).round() as u64;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(offset: u64, len: u64, sparse: bool) -> Extent {
        Extent { offset, len, sparse }
    }

    #[test]
    fn offset_absolu_suit_les_fragments() {
        // 0x20 octets à 0x1000, puis 0x20 octets à 0x8000.
        let ix = RunIndex::new(Arc::from(vec![run(0x1000, 0x20, false), run(0x8000, 0x20, false)]), false);
        assert!(matches!(ix.row(0x00, 16), Some((Phys::At(0x1000), false))));
        assert!(matches!(ix.row(0x10, 16), Some((Phys::At(0x1010), false))));
        assert!(matches!(ix.row(0x20, 16), Some((Phys::At(0x8000), false))));
        assert!(matches!(ix.row(0x30, 16), Some((Phys::At(0x8010), false))));
        assert!(ix.row(0x40, 16).is_none());
    }

    #[test]
    fn ligne_a_cheval_sur_deux_fragments() {
        // Objet enfant stocké tel quel à une position quelconque d'un parent fragmenté.
        let ix = RunIndex::new(Arc::from(vec![run(0x1005, 0x0B, false), run(0x9000, 0x40, false)]), false);
        assert!(matches!(ix.row(0, 16), Some((Phys::At(0x1005), true))));
        assert!(matches!(ix.row(0x10, 16), Some((Phys::At(0x9005), false))));
        // Deux extents physiquement contigus (taille initialisée NTFS en vue brute) : pas de rupture.
        let ix = RunIndex::new(Arc::from(vec![run(0x2000, 0x08, false), run(0x2008, 0x18, true)]), true);
        assert!(matches!(ix.row(0, 16), Some((Phys::At(0x2000), false))));
    }

    #[test]
    fn zones_creuses_et_non_ecrites() {
        let runs: Arc<[Extent]> = Arc::from(vec![run(0x1000, 0x10, false), run(0, 0x10, true), run(0x3000, 0x10, true)]);
        let ix = RunIndex::new(runs.clone(), false);
        assert!(matches!(ix.row(0x10, 16), Some((Phys::Hole, false))));
        assert!(matches!(ix.row(0x20, 16), Some((Phys::Unwritten, false))));
        // Vue des octets alloués : la zone non écrite a son emplacement, la zone creuse n'en a pas.
        let raw = RunIndex::new(runs, true);
        assert!(matches!(raw.row(0x10, 16), Some((Phys::Hole, false))));
        assert!(matches!(raw.row(0x20, 16), Some((Phys::At(0x3000), false))));
        // Le secteur 0 du volume est un emplacement comme un autre ($Boot de NTFS).
        let boot = RunIndex::new(Arc::from(vec![run(0, 0x200, false)]), false);
        assert!(matches!(boot.row(0x10, 16), Some((Phys::At(0x10), false))));
    }

    #[test]
    fn extents_extravagants_sans_debordement() {
        let ix = RunIndex::new(Arc::from(vec![run(u64::MAX - 4, 0x20, false), run(0x10, u64::MAX, false)]), false);
        assert!(matches!(ix.row(0, 16), Some((Phys::At(_), _))));
        assert!(ix.row(u64::MAX - 1, 16).is_some());
    }

    #[test]
    fn largeur_des_offsets() {
        assert_eq!(hex_digits(0), 10);
        assert_eq!(hex_digits(1 << 40), 10);
        assert_eq!(hex_digits((1 << 40) + 1), 11);
        assert_eq!(hex_digits(u64::MAX), 16);
    }
}

//! Le journal de la session sert pendant l'utilisation : il est affiché dans
//! le panneau « Journal », gardé en mémoire, et perdu à la fermeture de
//! OExplore. Rien n'en est écrit sur le disque, ni au fil de l'eau, ni à la
//! demande, ni cité dans les rapports, les fiches d'export ou les affaires.
//!
//! Ses heures suivent l'onglet Horodatage des réglages : à l'heure du fuseau
//! choisi, avec leur décalage, au format des dates choisi (`journal_horloge`).
//!
//! Ce module garde aussi ce que les rapports et les fiches datent et signent :
//! l'heure présente et la version d'OExplore.

use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui;
use oexplore_engine::catalog::fmt_time_iso;

use crate::dates::{Fuseau, Horloge};

/// Version d'OExplore et commit dont il est issu (voir `crates/engine/build.rs`).
pub fn version() -> String {
    oexplore_engine::version()
}

/// Horloge du journal : le fuseau choisi dans Réglages > Paramètres >
/// Horodatage, qu'une preuve soit ouverte ou non, et quel que soit celui de la
/// preuve (les heures du journal sont celles des opérations de l'examen, pas
/// des dates de la preuve) ; au format des dates réglé. L'UTC choisi comme
/// fuseau laisse les heures en UTC, sans décalage.
pub fn journal_horloge(fuseau: &Fuseau) -> Horloge {
    Horloge::new(Some(fuseau))
}

/// Ce que dit l'en-tête du panneau : « Heures en UTC », « Heures à l'heure de
/// Europe/Paris, décalage indiqué ».
pub fn entete(h: &Horloge) -> String {
    match h.entete().as_str() {
        "UTC" => tr!("Heures en UTC", "Times in UTC").into(),
        zone => trf!("Heures à l'heure de {zone}, décalage indiqué", "Times in {zone}'s time, offset indicated"),
    }
}

/// Instant présent, à la milliseconde, en UTC : « 2026-11-21T22:04:59,123Z ».
/// Toujours en ISO 8601, quel que soit le format des dates réglé : l'affaire
/// et les fiches le relisent.
pub fn now_iso() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{},{:03}Z", fmt_time_iso(d.as_secs() as i64).replace(' ', "T"), d.subsec_millis())
}

/// Le panneau du journal, dessiné sur sa seule partie visible. Le journal
/// grandit tout au long de la session : le dessiner en entier à chaque image
/// coûtait une douzaine de millisecondes à 3 000 lignes, à chaque image d'un
/// traitement. La hauteur de chaque ligne, à la largeur du panneau, est
/// calculée une fois ; seules les lignes visibles sont mises en page.
#[derive(Default)]
pub struct JournalView {
    width: f32,
    heights: Vec<f32>,
    /// Bas de chaque ligne, depuis le haut du journal (espacement compris).
    bottoms: Vec<f32>,
    /// Lignes réécrites sur place depuis la dernière image (« fichier en cours »).
    touched: Vec<usize>,
    /// Horloge des hauteurs calculées : un autre fuseau ou un autre format
    /// change la largeur de l'heure, donc la hauteur des lignes.
    horloge: Option<Horloge>,
}

impl JournalView {
    /// La ligne `i` a changé : sa hauteur sera recalculée.
    pub fn touch(&mut self, i: usize) {
        self.touched.push(i);
    }

    /// `horloge` : celle du journal (`journal_horloge`).
    pub fn show(&mut self, ui: &mut egui::Ui, log: &[(i64, String)], weak: egui::Color32, horloge: &Horloge) {
        let job = |ui: &egui::Ui, t: i64, m: &str, width: f32| {
            let style = ui.style();
            let mut job = egui::text::LayoutJob::default();
            let mono = egui::TextStyle::Monospace.resolve(style);
            let body = egui::TextStyle::Body.resolve(style);
            job.append(&horloge.instant(t), 0.0, egui::TextFormat { font_id: mono, color: weak, ..Default::default() });
            job.append(m, style.spacing.item_spacing.x, egui::TextFormat { font_id: body, color: style.visuals.text_color(), ..Default::default() });
            job.wrap.max_width = width;
            job
        };
        let gap = ui.spacing().item_spacing.y;
        egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show_viewport(ui, |ui, viewport| {
            let width = ui.available_width().max(1.0);
            // Largeur, fuseau ou format des dates changé : toutes les hauteurs sont à refaire.
            let mut from = if (width - self.width).abs() > 0.5 || self.horloge.as_ref() != Some(horloge) {
                self.width = width;
                self.horloge = Some(horloge.clone());
                self.heights.clear();
                0
            } else {
                self.heights.len().min(log.len())
            };
            self.heights.truncate(log.len());
            for i in std::mem::take(&mut self.touched) {
                if i < self.heights.len() {
                    self.heights[i] = ui.fonts_mut(|f| f.layout_job(job(ui, log[i].0, &log[i].1, width))).size().y;
                    from = from.min(i);
                }
            }
            for (t, m) in &log[self.heights.len()..] {
                let h = ui.fonts_mut(|f| f.layout_job(job(ui, *t, m, width))).size().y;
                self.heights.push(h);
            }
            self.bottoms.truncate(from);
            let mut y = self.bottoms.last().copied().unwrap_or(0.0);
            for h in &self.heights[from..] {
                y += h + gap;
                self.bottoms.push(y);
            }
            ui.set_height(y);
            let origin = ui.max_rect().min;
            // Premières lignes dont le bas dépasse le haut de la partie visible.
            let first = self.bottoms.partition_point(|&b| b <= viewport.min.y);
            for (i, (t, m)) in log.iter().enumerate().skip(first) {
                let top = if i == 0 { 0.0 } else { self.bottoms[i - 1] };
                if top > viewport.max.y {
                    break;
                }
                let rect = egui::Rect::from_min_size(origin + egui::vec2(0.0, top), egui::vec2(width, self.heights[i]));
                // Calée à gauche (`put` centrerait une ligne plus courte que le panneau).
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::top_down(egui::Align::Min)), |ui| {
                    ui.add(egui::Label::new(job(ui, *t, m, width)).wrap());
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seules les lignes visibles sont mises en page et dessinées, et la
    /// dernière ligne, réécrite sur place, garde sa juste hauteur.
    #[test]
    fn journal_dessine_sa_partie_visible() {
        let ctx = egui::Context::default();
        let mut view = JournalView::default();
        let mut log: Vec<(i64, String)> = (0..3000).map(|i| (1_700_000_000 + i, format!("ligne {i}"))).collect();
        let shapes_of = |view: &mut JournalView, log: &[(i64, String)]| {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(600.0, 200.0))), ..Default::default() };
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| view.show(ui, log, egui::Color32::GRAY, &Horloge::default()));
            })
            .shapes
        };
        let frame = |view: &mut JournalView, log: &[(i64, String)]| shapes_of(view, log).len();
        for _ in 0..3 {
            frame(&mut view, &log);
        }
        let shapes = shapes_of(&mut view, &log);
        assert!(shapes.len() < 100, "{} formes dessinées", shapes.len());
        // Les lignes, plus courtes que le panneau, sont calées à gauche, pas centrées.
        let gauches: Vec<f32> = shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.pos.x) } else { None }).collect();
        assert!(!gauches.is_empty() && gauches.iter().all(|&x| x < 20.0), "{gauches:?}");
        assert_eq!(view.heights.len(), 3000);
        let one = view.heights[0];
        // Une ligne réécrite bien plus longue : sa hauteur suit, le bas du journal aussi.
        log[2999].1 = "fichier en cours : ".to_string() + &"dossier/".repeat(60);
        view.touch(2999);
        frame(&mut view, &log);
        assert!(view.heights[2999] > 2.0 * one, "{} contre {one}", view.heights[2999]);
        let gap = ctx.style().spacing.item_spacing.y;
        assert!((view.bottoms[2999] - view.bottoms[2998] - view.heights[2999] - gap).abs() < 0.5);
    }

    /// Les heures du journal suivent le fuseau et le format choisis : à
    /// l'heure du fuseau, décalage indiqué (heure d'été comprise) ; en UTC, sans
    /// décalage. Un changement d'horloge refait les hauteurs des lignes.
    #[test]
    fn journal_a_l_heure_du_fuseau() {
        use oexplore_engine::format_dates::FormatDate;
        let ctx = egui::Context::default();
        let mut view = JournalView::default();
        // 15 mars 2024 à 14:30:07 UTC (heure d'hiver à Paris), 1er juillet 2024 à 09:00:00 UTC (heure d'été).
        let log = vec![(1_710_513_007, "Ouverture".to_string()), (1_719_824_400, "Fermeture".to_string())];
        let textes = |view: &mut JournalView, h: &Horloge| -> Vec<String> {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 300.0))), ..Default::default() };
            let mut out = Vec::new();
            for _ in 0..2 {
                out = ctx
                    .run(input.clone(), |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| view.show(ui, &log, egui::Color32::GRAY, h));
                    })
                    .shapes
                    .iter()
                    .filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None })
                    .collect();
            }
            out
        };
        let iso = FormatDate::default();
        let paris = Fuseau::Iana("Europe/Paris".into());
        let utc = textes(&mut view, &Horloge::avec_format(Some(&Fuseau::default()), iso.clone()));
        assert!(utc.iter().any(|t| t.starts_with("2024-03-15 14:30:07") && t.ends_with("Ouverture")), "{utc:?}");
        assert!(!utc.iter().any(|t| t.contains('+')), "{utc:?}");
        let h_utc = view.heights.clone();
        let fr = textes(&mut view, &Horloge::avec_format(Some(&paris), iso));
        assert!(fr.iter().any(|t| t.starts_with("2024-03-15 15:30:07 +01:00") && t.ends_with("Ouverture")), "{fr:?}");
        assert!(fr.iter().any(|t| t.starts_with("2024-07-01 11:00:00 +02:00") && t.ends_with("Fermeture")), "{fr:?}");
        assert_eq!(view.horloge.as_ref().and_then(|h| h.fuseau()), Some(&paris));
        assert_eq!(view.heights.len(), h_utc.len());
        // Au format JJ/MM/AAAA.
        let jj = textes(&mut view, &Horloge::avec_format(Some(&paris), FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap()));
        assert!(jj.iter().any(|t| t.starts_with("15/03/2024 15:30:07 +01:00")), "{jj:?}");
        // En-tête du panneau.
        assert_eq!(entete(&Horloge::new(Some(&Fuseau::default()))), "Heures en UTC");
        assert_eq!(entete(&Horloge::new(Some(&paris))), "Heures à l'heure de Europe/Paris, décalage indiqué");
        assert_eq!(entete(&journal_horloge(&Fuseau::Fixe(-300))), "Heures à l'heure de UTC−05:00, décalage indiqué");
    }

    #[test]
    fn heure_au_format_attendu() {
        let t = now_iso();
        // « AAAA-MM-JJTHH:MM:SS,mmmZ »
        assert_eq!(t.len(), 24, "{t}");
        assert!(t.as_bytes()[10] == b'T' && t.ends_with('Z') && t.as_bytes()[19] == b',', "{t}");
    }
}

//! Icônes dessinées : dossier, conteneur ouvert, partition.
//!
//! Tracées au pinceau plutôt que tirées d'une police d'émojis, elles
//! s'affichent sur tous les postes, restent nettes à toutes les tailles et
//! prennent la couleur qu'on leur donne : un dossier effacé est estompé, un
//! dossier ajouté par OExplore ($Carving, $Instantanés…) a la teinte des
//! éléments virtuels. L'état reste écrit en toutes lettres ailleurs : la
//! couleur n'est jamais le seul signal.

use eframe::egui::{pos2, vec2, Color32, CornerRadius, Painter, Rect, Stroke};
use oexplore_engine::catalog::Status;

use crate::theme::Palette;

/// Côté d'une icône dans l'arbre et dans la liste, en points.
pub const SIZE: f32 = 16.0;

#[derive(Clone, Copy)]
pub enum Icon {
    Folder(Color32),
    /// Fichier conteneur dont les objets enfants ont été extraits : un colis.
    Container(Color32),
    /// Partition ou volume.
    Drive(Color32),
}

/// Couleur d'un dossier selon son état.
pub fn folder_color(pal: &Palette, status: Status) -> Color32 {
    match status {
        Status::Allocated => pal.folder,
        Status::Deleted | Status::Orphan => pal.folder.gamma_multiply(0.45),
        Status::Virtual | Status::Carved => pal.virt,
    }
}

/// Même teinte, plus sombre : le dos du dossier.
fn darker(c: Color32, f: f32) -> Color32 {
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    let s = |v: u8| (v as f32 * f).round() as u8;
    Color32::from_rgba_unmultiplied(s(r), s(g), s(b), a)
}

impl Icon {
    /// Dessine l'icône centrée dans `rect` (carrée, du côté le plus court).
    pub fn paint(self, painter: &Painter, rect: Rect) {
        let s = rect.width().min(rect.height());
        let r = Rect::from_center_size(rect.center(), vec2(s, s));
        // Coordonnées relatives : (0, 0) en haut à gauche, (1, 1) en bas à droite.
        let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
        let rect_at = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(at(x0, y0), at(x1, y1));
        let k = (s * 0.12).round().clamp(1.0, 255.0) as u8;
        let line = (s / 14.0).max(1.0);
        match self {
            Icon::Folder(c) => {
                let back = darker(c, 0.72);
                // L'onglet, le dos du dossier, puis le rabat de devant.
                painter.rect_filled(rect_at(0.06, 0.16, 0.46, 0.40), CornerRadius { nw: k, ne: k, sw: 0, se: 0 }, back);
                painter.rect_filled(rect_at(0.06, 0.26, 0.94, 0.86), k, back);
                painter.rect_filled(rect_at(0.06, 0.37, 0.94, 0.86), k, c);
            }
            Icon::Container(c) => {
                let back = darker(c, 0.72);
                // Le couvercle, la boîte, puis le ruban qui la ferme.
                painter.rect_filled(rect_at(0.08, 0.20, 0.92, 0.38), k, back);
                painter.rect_filled(rect_at(0.14, 0.36, 0.86, 0.88), k, c);
                painter.rect_filled(rect_at(0.44, 0.20, 0.56, 0.88), 0, back);
            }
            Icon::Drive(c) => {
                painter.rect(rect_at(0.06, 0.28, 0.94, 0.76), k, c.gamma_multiply(0.18), Stroke::new(line, c), eframe::egui::StrokeKind::Inside);
                // Une fente et un voyant, comme sur un disque.
                painter.line_segment([at(0.22, 0.52), at(0.56, 0.52)], Stroke::new(line * 1.2, c));
                painter.circle_filled(at(0.76, 0.52), s * 0.07, c);
            }
        }
    }
}

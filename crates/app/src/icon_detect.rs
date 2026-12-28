//! Détection des icônes et logos, reprise d'OView.
//!
//! IMPORTANT : ce module ne fait que *mesurer*. Rien n'est déplacé, renommé
//! ni modifié : les images reconnues comme icônes sont seulement masquées,
//! ou seules montrées, dans la liste d'un onglet.
//!
//! La taille ne sert jamais de critère à elle seule : elle n'est qu'un
//! garde-fou qui évite de décoder des images qui n'ont aucune chance d'être des
//! icônes. La décision vient de six mesures sur les pixels, et l'utilisateur
//! choisit comment elles décident :
//!   * par seuil : cinq mesures sont combinées en un score, comparé au seuil ;
//!   * affiné    : chaque mesure est un critère qu'il coche ou non, et une
//!     image est une icône dès qu'un critère coché est rempli.

use std::collections::HashMap;

use oexplore_engine::catalog::Volume;
use serde::{Deserialize, Serialize};

/// Au-delà de ce côté, une image n'est jamais considérée comme une icône, et
/// n'est donc jamais décodée pour analyse.
///
/// 800 par défaut : beaucoup de jeux d'icônes sont livrés en 512 ou 720 px.
/// Attention en montant : c'est cette limite qui empêche une planche de BD ou
/// un scan à marges blanches, qui cochent les mêmes critères, d'être pris pour
/// une icône.
pub const DEFAULT_MAX_SIDE: u32 = 800;
/// La même limite en mode affiné, par défaut ; réglable dans l'onglet.
pub const DEFAULT_REFINED_MAX_SIDE: u32 = 1000;

/// « Pas de limite » : aucun côté ne dépasse cette valeur.
pub const NO_LIMIT: u32 = u32::MAX;
/// Bornes du réglage de la limite en mode affiné.
pub const MAX_SIDE_RANGE: std::ops::RangeInclusive<u32> = 32..=16_384;

/// Seuil par défaut, ajustable dans l'interface.
pub const DEFAULT_THRESHOLD: f32 = 0.45;

/// Taille lue au plus pour mesurer une image : au-delà, elle n'est pas analysée.
const MAX_INPUT: u64 = 256 << 20;
/// Tête du fichier lue pour ses dimensions : l'en-tête de la plupart des
/// formats y tient, EXIF compris. Un HEIF est lu en entier.
const HEAD: usize = 512 << 10;

/// Tolérance de couleur, par canal, pour considérer deux pixels identiques.
const COLOR_TOLERANCE: u8 = 10;
/// En dessous de ce niveau d'alpha, un pixel est tenu pour transparent.
const CLEAR_ALPHA: u8 = 24;

// Plage utile de chaque mesure pour le score : en dessous du plancher le
// signal ne veut rien dire, au-dessus du plafond il est franc.
const TRANSPARENCY_RANGE: (f32, f32) = (0.15, 0.80);
const FRAME_RANGE: (f32, f32) = (0.85, 1.00);
const MARGIN_RANGE: (f32, f32) = (0.03, 0.20);
// Planchers abaissés : l'anticrénelage des contours et le bruit de compression
// suffisaient à faire tomber ces deux mesures à zéro sur des icônes pourtant
// évidentes.
const PALETTE_RANGE: (f32, f32) = (0.45, 0.90);
const FLATNESS_RANGE: (f32, f32) = (0.05, 0.60);

// Niveau à partir duquel un critère est rempli, en mode affiné : à peu près le
// milieu de sa plage, là où le signal penche nettement d'un côté.
const TRANSPARENCY_PASS: f32 = 0.50;
const FRAME_PASS: f32 = 0.95;
const MARGIN_PASS: f32 = 0.10;
const PALETTE_PASS: f32 = 0.70;
const FLATNESS_PASS: f32 = 0.35;

#[derive(Clone, Copy, Debug, Default)]
pub struct IconReport {
    /// Score du mode par seuil. Le canal de transparence n'y entre pas.
    pub score: f32,
    /// Moins de 6 pixels de côté : rien n'est mesurable, et à cette taille
    /// c'est une icône, quel que soit le mode.
    pub tiny: bool,
    /// Le format décodé porte-t-il un canal alpha ?
    pub has_alpha: bool,
    /// Part des pixels qui ne sont pas totalement opaques. Un canal alpha
    /// présent mais tout à 255 reste à 0 : GIF, WebP et ICO se décodent
    /// toujours avec un canal alpha, même sans la moindre transparence.
    pub alpha: f32,
    /// Part du pourtour transparente.
    pub transparency: f32,
    /// Le tour complet de l'image est-il d'une seule couleur ? C'est le minimum
    /// des quatre côtés : une photo sur fond clair en a souvent un ou deux,
    /// rarement les quatre.
    pub frame: f32,
    /// Épaisseur de ce cadre uniforme, rapportée au demi-côté.
    pub margin: f32,
    /// Part de l'image couverte par ses 8 couleurs dominantes.
    pub palette: f32,
    /// Part des pixels identiques à leurs voisins de droite et du bas.
    pub flatness: f32,
}

/// Résultat de l'examen d'une image, gardé avec les autres mesures du fichier.
#[derive(Clone, Copy, Debug)]
pub struct IconScan {
    /// Plus grand côté, lu dans l'en-tête ; 0 si l'en-tête est illisible.
    pub side: u32,
    /// Mesures, si l'image a été décodée. `None` : plus grande que la limite
    /// d'alors (donc jamais décodée), ou illisible.
    pub report: Option<IconReport>,
    /// Limite en vigueur lors de l'examen.
    pub limit: u32,
}

impl IconScan {
    /// Le verdict dépend des réglages, il n'est donc pas figé ici. Une image
    /// non analysée, ou écartée d'emblée (trop grande), n'est jamais une icône.
    pub fn is_icon(&self, rule: &IconRule) -> bool {
        self.report.is_some_and(|report| rule.is_icon(&report, self.side))
    }

    /// Une limite montée depuis l'examen rend l'image éligible : il faut alors la décoder.
    pub fn needs(&self, limit: u32) -> bool {
        self.report.is_none() && self.side > self.limit && self.side <= limit
    }
}

/// Un critère du mode affiné. Chacun est un test à lui seul.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Criterion {
    Alpha,
    Transparency,
    Frame,
    Margin,
    Palette,
    Flatness,
}

impl Criterion {
    pub const ALL: [Criterion; 6] = [Criterion::Alpha, Criterion::Transparency, Criterion::Frame, Criterion::Margin, Criterion::Palette, Criterion::Flatness];

    pub fn label(self) -> &'static str {
        match self {
            Criterion::Alpha => tr!("Canal de transparence", "Transparency channel"),
            Criterion::Transparency => tr!("Pourtour transparent", "Transparent border"),
            Criterion::Frame => tr!("Tour d'une seule couleur", "Single-color rim"),
            Criterion::Margin => tr!("Épaisseur de ce cadre", "Thickness of this frame"),
            Criterion::Palette => tr!("Couleurs dominantes", "Dominant colors"),
            Criterion::Flatness => tr!("Aplats", "Flat areas"),
        }
    }

    /// Ce qu'il faut pour que le critère soit rempli, en clair.
    pub fn requirement(self) -> String {
        match self {
            Criterion::Alpha => tr!("au moins un pixel pas totalement opaque", "at least one pixel not fully opaque").to_string(),
            Criterion::Transparency => trf!("au moins {} du bord (2 px) transparent", "at least {} of the border (2 px) transparent", percent(TRANSPARENCY_PASS)),
            Criterion::Frame => trf!("au moins {} de chaque côté de la même couleur", "at least {} of each side of the same color", percent(FRAME_PASS)),
            Criterion::Margin => trf!("cadre uni épais d'au moins {} du demi-côté", "plain frame at least {} of the half-side thick", percent(MARGIN_PASS)),
            Criterion::Palette => trf!("8 couleurs couvrent au moins {} de l'image", "8 colors cover at least {} of the image", percent(PALETTE_PASS)),
            Criterion::Flatness => trf!("au moins {} des pixels identiques à leurs voisins", "at least {} of the pixels identical to their neighbors", percent(FLATNESS_PASS)),
        }
    }

    /// Valeur mesurée sur une image, en clair.
    pub fn measured(self, report: &IconReport) -> String {
        match self {
            Criterion::Alpha if !report.has_alpha => tr!("pas de canal alpha", "no alpha channel").to_string(),
            Criterion::Alpha if report.alpha == 0.0 => tr!("canal alpha, mais tout est opaque", "alpha channel, but everything is opaque").to_string(),
            Criterion::Alpha => trf!("{} des pixels pas opaques", "{} of the pixels not opaque", percent(report.alpha)),
            Criterion::Transparency => percent(report.transparency),
            Criterion::Frame => percent(report.frame),
            Criterion::Margin => percent(report.margin),
            Criterion::Palette => percent(report.palette),
            Criterion::Flatness => percent(report.flatness),
        }
    }

    pub fn passes(self, report: &IconReport) -> bool {
        // Trop petite pour être mesurée : elle remplit tout critère, comme
        // elle passe tout seuil.
        report.tiny
            || match self {
                Criterion::Alpha => report.alpha > 0.0,
                Criterion::Transparency => report.transparency >= TRANSPARENCY_PASS,
                Criterion::Frame => report.frame >= FRAME_PASS,
                Criterion::Margin => report.margin >= MARGIN_PASS,
                Criterion::Palette => report.palette >= PALETTE_PASS,
                Criterion::Flatness => report.flatness >= FLATNESS_PASS,
            }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum IconMode {
    /// Le score global comparé au seuil.
    Threshold,
    /// Les critères cochés, chacun suffisant.
    #[default]
    Refined,
}

/// Critères cochés en mode affiné.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct IconCriteria {
    pub alpha: bool,
    pub transparency: bool,
    pub frame: bool,
    pub margin: bool,
    pub palette: bool,
    pub flatness: bool,
}

impl Default for IconCriteria {
    /// La transparence, qu'une photo ne produit jamais, et le tour d'une seule
    /// couleur des logos sur fond uni. Les autres, pris seuls, se retrouvent
    /// dans une capture d'écran ou un dessin animé.
    fn default() -> Self {
        Self { alpha: true, transparency: true, frame: true, margin: false, palette: false, flatness: false }
    }
}

impl IconCriteria {
    pub fn get(&self, criterion: Criterion) -> bool {
        match criterion {
            Criterion::Alpha => self.alpha,
            Criterion::Transparency => self.transparency,
            Criterion::Frame => self.frame,
            Criterion::Margin => self.margin,
            Criterion::Palette => self.palette,
            Criterion::Flatness => self.flatness,
        }
    }

    pub fn get_mut(&mut self, criterion: Criterion) -> &mut bool {
        match criterion {
            Criterion::Alpha => &mut self.alpha,
            Criterion::Transparency => &mut self.transparency,
            Criterion::Frame => &mut self.frame,
            Criterion::Margin => &mut self.margin,
            Criterion::Palette => &mut self.palette,
            Criterion::Flatness => &mut self.flatness,
        }
    }

    pub fn count(&self) -> usize {
        Criterion::ALL.iter().filter(|c| self.get(**c)).count()
    }
}

/// Réglages de la détection (Réglages > Paramètres > Icônes et logos),
/// gardés d'un lancement à l'autre avec les autres réglages.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IconSettings {
    /// Par seuil, ou par critères cochés (mode affiné).
    pub mode: IconMode,
    /// Seuil de détection : plus bas, plus d'images sont classées icônes.
    pub threshold: f32,
    /// Critères retenus en mode affiné.
    pub criteria: IconCriteria,
    /// Côté maximal d'une image candidate, en mode par seuil (non réglable).
    pub max_side: u32,
    /// Même limite en mode affiné, réglable dans la fenêtre.
    pub refined_max_side: u32,
    /// Mode affiné sans limite de taille : toutes les images sont analysées.
    pub refined_unlimited: bool,
}

impl Default for IconSettings {
    fn default() -> Self {
        Self {
            mode: IconMode::default(),
            threshold: DEFAULT_THRESHOLD,
            criteria: IconCriteria::default(),
            max_side: DEFAULT_MAX_SIDE,
            refined_max_side: DEFAULT_REFINED_MAX_SIDE,
            refined_unlimited: false,
        }
    }
}

/// Réglages par défaut jusqu'au 26 décembre 2026. Ils étaient écrits tels quels
/// dans le fichier de réglages : les y retrouver, c'est n'avoir rien choisi.
const ANCIEN_DEFAUT: IconSettings = IconSettings {
    mode: IconMode::Threshold,
    threshold: DEFAULT_THRESHOLD,
    criteria: IconCriteria { alpha: true, transparency: true, frame: false, margin: false, palette: false, flatness: false },
    max_side: DEFAULT_MAX_SIDE,
    refined_max_side: DEFAULT_MAX_SIDE,
    refined_unlimited: false,
};

/// Bornes du seuil de détection (curseur de l'onglet).
pub const THRESHOLD_RANGE: std::ops::RangeInclusive<f32> = 0.15..=0.85;

impl IconSettings {
    /// Réglages relus du fichier de réglages, ramenés à ce que l'onglet
    /// permet : seuil dans `THRESHOLD_RANGE` (illisible : celui par défaut),
    /// limite du mode affiné dans `MAX_SIDE_RANGE`, limite du mode par seuil
    /// fixe. Un fichier retouché ne fait ainsi jamais décoder plus d'images
    /// que l'onglet ne le permettrait.
    pub fn repaired(mut self) -> IconSettings {
        self.threshold = if self.threshold.is_finite() { self.threshold.clamp(*THRESHOLD_RANGE.start(), *THRESHOLD_RANGE.end()) } else { DEFAULT_THRESHOLD };
        self.max_side = DEFAULT_MAX_SIDE;
        self.refined_max_side = self.refined_max_side.clamp(*MAX_SIDE_RANGE.start(), *MAX_SIDE_RANGE.end());
        self
    }

    /// À la lecture du fichier de réglages : les anciens réglages par défaut
    /// passent à ceux d'aujourd'hui ; des réglages choisis restent.
    pub fn migrer(self) -> IconSettings {
        if self == ANCIEN_DEFAUT {
            IconSettings::default()
        } else {
            self
        }
    }

    /// La règle de classement que les réglages désignent.
    pub fn rule(&self) -> IconRule {
        match self.mode {
            IconMode::Threshold => IconRule::Threshold { threshold: self.threshold, max_side: self.max_side },
            IconMode::Refined => IconRule::Refined { criteria: self.criteria, max_side: self.refined_max_side() },
        }
    }

    /// Limite du mode affiné, `NO_LIMIT` si elle est supprimée.
    pub fn refined_max_side(&self) -> u32 {
        if self.refined_unlimited {
            NO_LIMIT
        } else {
            self.refined_max_side
        }
    }
}

/// Règle de classement en vigueur, tirée des réglages. Chaque mode a sa
/// limite de taille : `max_side` vaut `NO_LIMIT` quand il n'y en a pas.
#[derive(Clone, Copy, Debug)]
pub enum IconRule {
    Threshold { threshold: f32, max_side: u32 },
    Refined { criteria: IconCriteria, max_side: u32 },
}

impl IconRule {
    pub fn max_side(&self) -> u32 {
        match self {
            IconRule::Threshold { max_side, .. } | IconRule::Refined { max_side, .. } => *max_side,
        }
    }

    /// `side` : plus grand côté de l'image. La limite est vérifiée ici et pas
    /// seulement à l'examen : la baisser reclasse aussitôt des images déjà
    /// analysées, sans rien relire.
    pub fn is_icon(&self, report: &IconReport, side: u32) -> bool {
        if side > self.max_side() {
            return false;
        }
        match self {
            IconRule::Threshold { threshold, .. } => report.score >= *threshold,
            // Rien de coché, rien de classé : y compris les toutes petites.
            IconRule::Refined { criteria, .. } => Criterion::ALL.iter().any(|c| criteria.get(*c) && c.passes(report)),
        }
    }
}

/// « 800 px », ou « sans limite ».
pub fn limit_label(max_side: u32) -> String {
    if max_side == NO_LIMIT {
        tr!("sans limite", "no limit").to_string()
    } else {
        format!("{max_side} px")
    }
}

/// Verdict « Icône ? » du panneau Propriétés, et le détail des mesures pour son infobulle.
pub fn verdict(settings: &IconSettings, report: &IconReport, side: u32) -> (String, String) {
    let yes = if settings.rule().is_icon(report, side) { tr!("oui", "yes") } else { tr!("non", "no") };
    let refined = settings.mode == IconMode::Refined;
    let criteria = settings.criteria;
    let verdict = if !refined {
        trf!("{yes} : score {:.2} (seuil {:.2})", "{yes}: score {:.2} (threshold {:.2})", report.score, settings.threshold)
    } else if criteria.count() == 0 {
        trf!("{yes} : aucun critère coché", "{yes}: no criterion checked")
    } else if report.tiny {
        trf!("{yes} : trop petite pour être mesurée", "{yes}: too small to be measured")
    } else {
        let met: Vec<String> = Criterion::ALL.iter().filter(|c| criteria.get(**c) && c.passes(report)).map(|c| c.label().to_lowercase()).collect();
        if met.is_empty() {
            trf!("{yes} : aucun critère coché n'est rempli", "{yes}: no checked criterion is met")
        } else {
            trf!("{yes} : {}", "{yes}: {}", met.join(", "))
        }
    };
    let details = if report.tiny {
        tr!("Moins de 6 pixels de côté : trop petite pour être mesurée, comptée comme une icône.", "Less than 6 pixels per side: too small to be measured, counted as an icon.").to_string()
    } else {
        Criterion::ALL
            .iter()
            .map(|c| {
                let note = match (refined, c.passes(report), criteria.get(*c)) {
                    (false, _, _) if *c == Criterion::Alpha => tr!(" (hors score)", " (outside the score)"),
                    (true, true, true) => tr!(" : rempli", ": met"),
                    (true, true, false) => tr!(" : rempli, non coché", ": met, not checked"),
                    _ => "",
                };
                trf!("{} : {}{note}", "{}: {}{note}", c.label(), c.measured(report))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    (verdict, details)
}

/// Examine un fichier de la preuve. Les images plus grandes que `max_side`
/// ne sont jamais décodées : seul leur en-tête est lu.
pub fn scan(vol: &Volume, id: u32, max_side: u32) -> IconScan {
    let unreadable = IconScan { side: 0, report: None, limit: max_side };
    let len = vol.data_len(id);
    let mut bytes = vol.read_head(id, HEAD).unwrap_or_default();
    let mut whole = bytes.len() as u64 >= len;
    let mut side = crate::images::side(&bytes);
    if side.is_none() && !whole && len <= MAX_INPUT {
        bytes = vol.read_head(id, len as usize).unwrap_or_default();
        whole = true;
        side = crate::images::side(&bytes);
    }
    let Some(side) = side else { return unreadable };
    if side > max_side || (!whole && len > MAX_INPUT) {
        return IconScan { side, report: None, limit: max_side };
    }
    if !whole {
        bytes = vol.read_head(id, len as usize).unwrap_or_default();
    }
    // Conversion par valeur : sans copie si l'image est déjà en RGBA 8 bits.
    let report = crate::images::decode_full(&bytes).ok().map(|image| {
        let has_alpha = image.color().has_alpha();
        analyse_rgba(&image.into_rgba8(), has_alpha)
    });
    IconScan { side, report, limit: max_side }
}

/// Pour les tests : le programme passe par `scan`.
#[cfg(test)]
pub fn analyse(image: &image::DynamicImage) -> IconReport {
    analyse_rgba(&image.to_rgba8(), image.color().has_alpha())
}

/// `has_alpha` : le format d'origine avait-il un canal alpha ? Une fois en
/// RGBA, on ne peut plus le savoir.
fn analyse_rgba(rgba: &image::RgbaImage, has_alpha: bool) -> IconReport {
    let (width, height) = (rgba.width() as usize, rgba.height() as usize);
    let pixels = rgba.as_raw();

    // Sans canal alpha, la conversion a tout mis à 255 : inutile de compter.
    let alpha = if has_alpha {
        let translucent = pixels.chunks_exact(4).filter(|p| p[3] < 255).count();
        ratio(translucent, width * height)
    } else {
        0.0
    };

    if width < 6 || height < 6 {
        // Trop petite pour mesurer quoi que ce soit : à cette taille, c'en est une.
        return IconReport { score: 1.0, tiny: true, has_alpha, alpha, ..IconReport::default() };
    }

    let edge = edge_reference(pixels, width, height);
    let frame = frame_ratio(pixels, width, height, edge);
    let depth = uniform_depth(pixels, width, height, edge);
    let margin = depth as f32 / (width.min(height) as f32 / 2.0);

    let (transparency, palette, flatness) = bulk_measures(pixels, width, height);

    let t = scale(transparency, TRANSPARENCY_RANGE);
    let c = scale(frame, FRAME_RANGE);
    let m = scale(margin, MARGIN_RANGE);
    let p = scale(palette, PALETTE_RANGE);
    let f = scale(flatness, FLATNESS_RANGE);

    // La transparence reste le signal qu'une photo ne produit jamais, mais le
    // cadre complet d'une seule couleur est presque aussi parlant.
    let score = 0.34 * t + 0.26 * c + 0.07 * m + 0.18 * p + 0.15 * f;

    IconReport { score, tiny: false, has_alpha, alpha, transparency, frame, margin, palette, flatness }
}

/// Couleur de référence du bord : soit transparent, soit une couleur unie.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Edge {
    Clear,
    Color([u8; 3]),
}

/// Couleur dominante du pourtour de 1 pixel : transparent, ou la moyenne du
/// groupe de couleurs le plus représenté.
fn edge_reference(pixels: &[u8], width: usize, height: usize) -> Edge {
    let border = ring(width, height, 0);
    let mut clear = 0usize;
    let mut histogram: HashMap<u32, usize> = HashMap::new();

    for &(x, y) in &border {
        let pixel = pixel_at(pixels, width, x, y);
        if pixel[3] < CLEAR_ALPHA {
            clear += 1;
        } else {
            *histogram.entry(quantize(pixel, 4)).or_insert(0) += 1;
        }
    }
    if clear * 2 > border.len() {
        return Edge::Clear;
    }

    let Some(mode) = histogram.iter().max_by_key(|(_, count)| **count).map(|(key, _)| *key) else {
        return Edge::Clear;
    };

    let mut sum = [0u32; 3];
    let mut n = 0u32;
    for &(x, y) in &border {
        let pixel = pixel_at(pixels, width, x, y);
        if pixel[3] >= CLEAR_ALPHA && quantize(pixel, 4) == mode {
            for channel in 0..3 {
                sum[channel] += pixel[channel] as u32;
            }
            n += 1;
        }
    }
    if n == 0 {
        return Edge::Clear;
    }
    Edge::Color([(sum[0] / n) as u8, (sum[1] / n) as u8, (sum[2] / n) as u8])
}

/// « Le tour de l'image peut-il se faire d'une seule couleur ? » Chaque côté est
/// mesuré séparément et c'est le plus faible qui compte : il faut les quatre.
fn frame_ratio(pixels: &[u8], width: usize, height: usize, edge: Edge) -> f32 {
    let top = (0..width).filter(|&x| matches(pixel_at(pixels, width, x, 0), edge)).count();
    let bottom = (0..width).filter(|&x| matches(pixel_at(pixels, width, x, height - 1), edge)).count();
    let left = (0..height).filter(|&y| matches(pixel_at(pixels, width, 0, y), edge)).count();
    let right = (0..height).filter(|&y| matches(pixel_at(pixels, width, width - 1, y), edge)).count();

    let horizontal = ratio(top.min(bottom), width);
    let vertical = ratio(left.min(right), height);
    horizontal.min(vertical)
}

/// Épaisseur du cadre : nombre d'anneaux concentriques encore uniformes.
fn uniform_depth(pixels: &[u8], width: usize, height: usize, edge: Edge) -> usize {
    let limit = width.min(height) / 2;
    let mut depth = 0usize;
    while depth < limit {
        let current = ring(width, height, depth);
        if current.is_empty() {
            break;
        }
        let matching = current.iter().filter(|&&(x, y)| matches(pixel_at(pixels, width, x, y), edge)).count();
        if (matching as f32) < 0.95 * current.len() as f32 {
            break;
        }
        depth += 1;
    }
    depth
}

/// Transparence du pourtour, couverture des couleurs dominantes et platitude,
/// en un seul passage sur l'image.
fn bulk_measures(pixels: &[u8], width: usize, height: usize) -> (f32, f32, f32) {
    const RING: usize = 2;

    let mut ring_total = 0usize;
    let mut ring_clear = 0usize;
    let mut opaque = 0usize;
    let mut palette_counts: HashMap<u32, usize> = HashMap::new();
    let mut comparisons = 0usize;
    let mut flat = 0usize;

    for y in 0..height {
        for x in 0..width {
            let pixel = pixel_at(pixels, width, x, y);

            if x < RING || y < RING || x + RING >= width || y + RING >= height {
                ring_total += 1;
                if pixel[3] < CLEAR_ALPHA {
                    ring_clear += 1;
                }
            }

            if pixel[3] >= 128 {
                opaque += 1;
                *palette_counts.entry(quantize(pixel, 5)).or_insert(0) += 1;

                // Platitude mesurée entre pixels opaques seulement : sinon une
                // grande zone transparente, parfaitement plate, compterait deux
                // fois le même signal que la transparence.
                if x + 1 < width && y + 1 < height {
                    let right = pixel_at(pixels, width, x + 1, y);
                    let below = pixel_at(pixels, width, x, y + 1);
                    if right[3] >= 128 && below[3] >= 128 {
                        comparisons += 1;
                        // Tolérance de 2 et non 1 : un PNG rééchantillonné ou un
                        // JPEG légèrement compressé n'a plus d'aplats parfaits.
                        if channel_gap(pixel, right) <= 2 && channel_gap(pixel, below) <= 2 {
                            flat += 1;
                        }
                    }
                }
            }
        }
    }

    let palette = if opaque == 0 {
        1.0
    } else {
        let mut counts: Vec<usize> = palette_counts.into_values().collect();
        counts.sort_unstable_by(|a, b| b.cmp(a));
        ratio(counts.iter().take(8).sum::<usize>(), opaque)
    };

    (ratio(ring_clear, ring_total), palette, ratio(flat, comparisons))
}

/// Coordonnées de l'anneau situé à `depth` pixels du bord.
fn ring(width: usize, height: usize, depth: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if depth * 2 + 1 > width.min(height) {
        return out;
    }
    let (x0, y0) = (depth, depth);
    let (x1, y1) = (width - 1 - depth, height - 1 - depth);

    for x in x0..=x1 {
        out.push((x, y0));
        if y1 != y0 {
            out.push((x, y1));
        }
    }
    for y in (y0 + 1)..y1 {
        out.push((x0, y));
        if x1 != x0 {
            out.push((x1, y));
        }
    }
    out
}

fn pixel_at(pixels: &[u8], width: usize, x: usize, y: usize) -> [u8; 4] {
    let i = (y * width + x) * 4;
    [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
}

fn matches(pixel: [u8; 4], edge: Edge) -> bool {
    match edge {
        Edge::Clear => pixel[3] < CLEAR_ALPHA,
        Edge::Color(color) => pixel[3] >= CLEAR_ALPHA && (0..3).all(|c| pixel[c].abs_diff(color[c]) <= COLOR_TOLERANCE),
    }
}

fn quantize(pixel: [u8; 4], bits: u32) -> u32 {
    let shift = 8 - bits;
    ((pixel[0] as u32 >> shift) << (2 * bits)) | ((pixel[1] as u32 >> shift) << bits) | (pixel[2] as u32 >> shift)
}

fn channel_gap(a: [u8; 4], b: [u8; 4]) -> u8 {
    let mut gap = 0u8;
    for channel in 0..3 {
        gap = gap.max(a[channel].abs_diff(b[channel]));
    }
    gap
}

fn ratio(part: usize, total: usize) -> f32 {
    if total == 0 {
        0.0
    } else {
        part as f32 / total as f32
    }
}

fn scale(value: f32, (floor, ceiling): (f32, f32)) -> f32 {
    ((value - floor) / (ceiling - floor)).clamp(0.0, 1.0)
}

/// « 37 % ». Une part infime mais non nulle ne doit pas s'afficher 0 % : pour
/// le canal de transparence, un seul pixel suffit à remplir le critère.
fn percent(value: f32) -> String {
    if value > 0.0 && value < 0.005 {
        tr!("moins de 1 %", "less than 1%").to_string()
    } else {
        format!("{:.0} %", value * 100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, Rgba, RgbaImage};

    fn score_of(image: RgbaImage) -> f32 {
        analyse(&DynamicImage::ImageRgba8(image)).score
    }

    #[test]
    fn icone_transparente() {
        let mut image = RgbaImage::from_pixel(64, 64, Rgba([0, 0, 0, 0]));
        for y in 20..44 {
            for x in 20..44 {
                image.put_pixel(x, y, Rgba([30, 90, 200, 255]));
            }
        }
        assert!(score_of(image) >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn logo_opaque_sur_fond_uni() {
        let mut image = RgbaImage::from_pixel(96, 96, Rgba([255, 255, 255, 255]));
        for y in 30..66 {
            for x in 24..72 {
                image.put_pixel(x, y, Rgba([200, 40, 40, 255]));
            }
        }
        let report = analyse(&DynamicImage::ImageRgba8(image));
        assert!((report.frame - 1.0).abs() < 1e-3, "cadre complet attendu");
        assert!(report.score >= DEFAULT_THRESHOLD);
    }

    #[test]
    fn canal_de_transparence() {
        // Une photo de bruit : seule la transparence peut la faire classer.
        let mut image = noisy(64);
        let refined = IconRule::Refined { criteria: IconCriteria { alpha: true, transparency: false, frame: false, ..IconCriteria::default() }, max_side: NO_LIMIT };

        let opaque = analyse(&DynamicImage::ImageRgba8(image.clone()));
        assert!(opaque.has_alpha);
        assert_eq!(opaque.alpha, 0.0, "canal présent mais inutilisé");
        assert!(!refined.is_icon(&opaque, 64));

        // Un seul pixel translucide, au milieu : le pourtour reste opaque.
        image.put_pixel(32, 32, Rgba([10, 10, 10, 200]));
        let translucent = analyse(&DynamicImage::ImageRgba8(image));
        assert!(translucent.alpha > 0.0);
        assert!(translucent.transparency < TRANSPARENCY_PASS);
        assert!(refined.is_icon(&translucent, 64));
        assert_eq!(Criterion::Alpha.measured(&translucent), "moins de 1 % des pixels pas opaques");

        // Pas de canal alpha du tout.
        let rgb = analyse(&DynamicImage::ImageRgb8(image::RgbImage::new(16, 16)));
        assert!(!rgb.has_alpha);
        assert!(!Criterion::Alpha.passes(&rgb));
    }

    #[test]
    fn mode_affine() {
        let mut image = RgbaImage::from_pixel(64, 64, Rgba([0, 0, 0, 0]));
        for y in 20..44 {
            for x in 20..44 {
                image.put_pixel(x, y, Rgba([30, 90, 200, 255]));
            }
        }
        let report = analyse(&DynamicImage::ImageRgba8(image));
        let only = |criterion: Criterion| {
            let mut criteria = IconCriteria { alpha: false, transparency: false, frame: false, ..IconCriteria::default() };
            *criteria.get_mut(criterion) = true;
            IconRule::Refined { criteria, max_side: DEFAULT_MAX_SIDE }
        };
        assert!(only(Criterion::Transparency).is_icon(&report, 64));
        assert!(only(Criterion::Alpha).is_icon(&report, 64));

        // Rien de coché : rien n'est classé, même une image minuscule.
        let none = IconRule::Refined { criteria: IconCriteria { alpha: false, transparency: false, frame: false, ..IconCriteria::default() }, max_side: NO_LIMIT };
        assert_eq!(IconCriteria::default().count(), 3);
        assert!(!none.is_icon(&report, 64));
        let tiny = analyse(&DynamicImage::ImageRgba8(RgbaImage::new(4, 4)));
        assert!(tiny.tiny);
        assert!(!none.is_icon(&tiny, 4));
        assert!(only(Criterion::Flatness).is_icon(&tiny, 4));
    }

    /// Par défaut : affiné, canal de transparence, pourtour transparent et tour
    /// d'une seule couleur, jusqu'à 1000 px. Les anciens réglages par défaut y
    /// passent ; un seul réglage choisi, et rien ne change.
    #[test]
    fn reglages_par_defaut() {
        let d = IconSettings::default();
        assert_eq!((d.mode, d.refined_max_side, d.refined_unlimited), (IconMode::Refined, 1000, false));
        let coches: Vec<Criterion> = Criterion::ALL.into_iter().filter(|c| d.criteria.get(*c)).collect();
        assert_eq!(coches, [Criterion::Alpha, Criterion::Transparency, Criterion::Frame]);
        assert!(matches!(d.rule(), IconRule::Refined { max_side: 1000, .. }));
        assert_eq!(ANCIEN_DEFAUT.migrer(), d);
        assert_eq!(d.migrer(), d);
        for choisi in [IconSettings { threshold: 0.6, ..ANCIEN_DEFAUT }, IconSettings { mode: IconMode::Refined, ..ANCIEN_DEFAUT }, IconSettings { mode: IconMode::Threshold, ..d }] {
            assert_eq!(choisi.migrer(), choisi);
        }
    }

    #[test]
    fn limite_de_taille() {
        let mut image = RgbaImage::from_pixel(64, 64, Rgba([0, 0, 0, 0]));
        image.put_pixel(32, 32, Rgba([255, 0, 0, 255]));
        let report = analyse(&DynamicImage::ImageRgba8(image));
        let rule = |max_side| IconRule::Refined { criteria: IconCriteria::default(), max_side };
        // Le verdict suit la limite sans nouvelle analyse, dans les deux sens.
        assert!(rule(DEFAULT_MAX_SIDE).is_icon(&report, 800));
        assert!(!rule(DEFAULT_MAX_SIDE).is_icon(&report, 801));
        assert!(rule(NO_LIMIT).is_icon(&report, 50_000));
        let threshold = IconRule::Threshold { threshold: 0.0, max_side: 100 };
        assert!(!threshold.is_icon(&report, 101));
        assert_eq!(limit_label(NO_LIMIT), "sans limite");
    }

    #[test]
    fn reexamen_quand_la_limite_monte() {
        // Écartée à 800 px sans être décodée : à revoir si la limite passe à 1200, pas à 900.
        let big = IconScan { side: 1000, report: None, limit: 800 };
        assert!(big.needs(1200) && !big.needs(900));
        // Décodée sans succès sous la limite : on ne réessaie pas.
        let broken = IconScan { side: 500, report: None, limit: 800 };
        assert!(!broken.needs(NO_LIMIT));
        // En-tête illisible : jamais.
        assert!(!IconScan { side: 0, report: None, limit: 800 }.needs(NO_LIMIT));
    }

    fn noisy(side: u32) -> RgbaImage {
        let mut image = RgbaImage::new(side, side);
        let mut seed = 12_345u32;
        for y in 0..side {
            for x in 0..side {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let noise = (seed >> 16) as u8 % 48;
                image.put_pixel(x, y, Rgba([(x as u8).wrapping_add(noise), (y as u8).wrapping_add(noise), noise.wrapping_mul(3), 255]));
            }
        }
        image
    }

    #[test]
    fn degrade_bruite_nest_pas_une_icone() {
        // Imite une photo : aucune zone plate, beaucoup de couleurs, pas d'alpha.
        let image = noisy(128);
        assert!(score_of(image) < DEFAULT_THRESHOLD);
    }
}

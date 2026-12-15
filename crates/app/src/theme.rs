//! Apparence : polices et palette.
//!
//! Atkinson Hyperlegible a été dessinée pour lever les ambiguïtés entre
//! caractères proches (0/O, 1/l/I, 5/S) : exactement ce qu'on veut pour lire
//! des empreintes, des offsets et des noms de fichiers sans se tromper.

use std::sync::Arc;

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, TextStyle};

/// Atkinson Hyperlegible Next : le texte de l'interface, et celui des
/// vignettes des documents (`apercus`).
pub const POLICE_TEXTE: &[u8] = include_bytes!("../assets/AtkinsonHyperlegibleNext.ttf");
/// Atkinson Hyperlegible Mono : les empreintes, le code, le texte brut.
pub const POLICE_CODE: &[u8] = include_bytes!("../assets/AtkinsonHyperlegibleMono.ttf");

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("atkinson".into(), Arc::new(FontData::from_static(POLICE_TEXTE)));
    fonts.font_data.insert("atkinson-mono".into(), Arc::new(FontData::from_static(POLICE_CODE)));
    // En tête de liste ; les polices par défaut restent en secours (symboles, émojis).
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "atkinson".into());
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "atkinson-mono".into());
    ctx.set_fonts(fonts);
}

/// Couleurs du texte et des marques. Les états (effacé, orphelin, chiffré,
/// incohérent, virtuel) gardent leurs couleurs propres, qui portent un sens ;
/// chaque état est aussi écrit en toutes lettres dans la colonne « État » : la
/// couleur n'est jamais le seul signal. Le reste de l'interface est dans une
/// gamme de bruns, sans bleu (passe 67).
#[derive(Clone, Copy)]
pub struct Palette {
    pub deleted: Color32,
    pub orphan: Color32,
    pub encrypted: Color32,
    pub mismatch: Color32,
    pub virt: Color32,
    /// Accent : texte des éléments choisis, liens, curseur de saisie, cadre de
    /// la vignette choisie, résumé des filtres. Un brun, distinct de l'orange
    /// des orphelins et du rouge des effacés.
    pub accent: Color32,
    pub weak: Color32,
    /// Fond d'une case de la vue en vignettes, sur le fond de la zone centrale.
    pub cell: Color32,
    /// Icône des dossiers présents : teinte classique, sans autre signification.
    pub folder: Color32,
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            deleted: Color32::from_rgb(0xF0, 0x8A, 0x76),
            orphan: Color32::from_rgb(0xE6, 0xB0, 0x62),
            encrypted: Color32::from_rgb(0xBE, 0x9C, 0xF5),
            mismatch: Color32::from_rgb(0xF2, 0xD0, 0x6B),
            virt: Color32::from_rgb(0x86, 0xC5, 0xB1),
            // Café au lait.
            accent: Color32::from_rgb(0xE6, 0xC4, 0x9A),
            weak: Color32::from_rgb(0xA8, 0x9D, 0x90),
            cell: Color32::from_rgb(0x3E, 0x36, 0x2E),
            folder: Color32::from_rgb(0xE8, 0xC1, 0x5F),
        }
    } else {
        Palette {
            deleted: Color32::from_rgb(0xB2, 0x3A, 0x26),
            orphan: Color32::from_rgb(0x8F, 0x5B, 0x0C),
            encrypted: Color32::from_rgb(0x6B, 0x3F, 0xC4),
            mismatch: Color32::from_rgb(0x7A, 0x5C, 0x00),
            virt: Color32::from_rgb(0x1F, 0x6E, 0x5A),
            // Terre de Sienne brûlée.
            accent: Color32::from_rgb(0x7A, 0x3E, 0x16),
            weak: Color32::from_rgb(0x6B, 0x61, 0x57),
            cell: Color32::from_rgb(0xED, 0xE6, 0xDC),
            folder: Color32::from_rgb(0xD9, 0xA2, 0x2A),
        }
    }
}

/// Fonds des grandes zones de la fenêtre, trois niveaux de brun. La zone
/// centrale (les onglets : listes, vignettes, contenu des fichiers) est la
/// surface la plus claire. Les panneaux de gauche et de droite et le journal
/// sont du brun le plus soutenu, ce qui les distingue nettement de ce qu'on
/// examine. Les barres des menus, d'état et des onglets sont d'un brun grisé.
/// Même règle dans les deux thèmes ; les traits de séparation sont gardés.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fonds {
    /// Panneaux de gauche et de droite, journal.
    pub panneaux: Color32,
    /// Barres des menus, d'état et des onglets. C'est aussi le fond qu'egui
    /// donne à tout autre panneau (`panel_fill`).
    pub barres: Color32,
    /// Zone centrale : corps des onglets, onglet actif, écran d'accueil.
    pub centre: Color32,
    /// Onglet non actif, entre la barre et le fond central : il reste un onglet
    /// sans se confondre avec l'actif.
    pub onglet: Color32,
    /// Onglet survolé, plus près du fond central.
    pub onglet_survole: Color32,
    /// Champs de saisie des panneaux et du journal.
    pub champ_panneaux: Color32,
    /// Champs de saisie de la zone centrale. Sur un fond blanc, un champ blanc
    /// sans bordure (ce qu'egui dessine) ne se verrait plus : il y est teinté.
    pub champ_centre: Color32,
}

pub fn fonds(dark: bool) -> Fonds {
    if dark {
        Fonds {
            // Chocolat : plus sombre et plus teinté que la zone centrale.
            panneaux: Color32::from_rgb(0x22, 0x18, 0x0D),
            // Brun grisé, presque neutre.
            barres: Color32::from_rgb(0x22, 0x1E, 0x1A),
            // Taupe : le plus clair des trois, pour ce qu'on examine.
            centre: Color32::from_rgb(0x32, 0x2B, 0x25),
            onglet: Color32::from_rgb(0x29, 0x24, 0x1F),
            onglet_survole: Color32::from_rgb(0x2E, 0x28, 0x22),
            champ_panneaux: CHAMP_SOMBRE,
            champ_centre: CHAMP_SOMBRE,
        }
    } else {
        Fonds {
            // Sable : plus foncé, le texte des orphelins (orange brun)
            // passerait sous le niveau AA ; le brun y est porté par la teinte.
            panneaux: Color32::from_rgb(0xF6, 0xEA, 0xD8),
            // Lin : un brun grisé très clair.
            barres: Color32::from_rgb(0xEE, 0xE9, 0xE2),
            centre: Color32::WHITE,
            onglet: Color32::from_rgb(0xF5, 0xF2, 0xEE),
            onglet_survole: Color32::from_rgb(0xFA, 0xF8, 0xF5),
            champ_panneaux: Color32::WHITE,
            champ_centre: Color32::from_rgb(0xF1, 0xEC, 0xE5),
        }
    }
}

/// Champs de saisie du thème sombre, partout : un presque-noir chaud, plus
/// sombre que chacun des trois fonds.
const CHAMP_SOMBRE: Color32 = Color32::from_rgb(0x10, 0x0D, 0x0A);

/// Cadre des panneaux de gauche et de droite et du journal : celui d'egui,
/// au fond des panneaux.
pub fn cadre_panneau(style: &egui::Style) -> egui::Frame {
    egui::Frame::side_top_panel(style).fill(fonds(style.visuals.dark_mode).panneaux)
}

/// À appeler au début du contenu d'un panneau latéral ou du journal : ses
/// champs de saisie restent visibles sur son fond, et un panneau dessiné
/// dedans en prend la couleur.
pub fn panneau(ui: &mut egui::Ui) {
    let f = fonds(ui.visuals().dark_mode);
    let v = ui.visuals_mut();
    v.panel_fill = f.panneaux;
    v.text_edit_bg_color = Some(f.champ_panneaux);
}

/// Couleurs des onglets de la zone centrale (egui_dock) : la barre des onglets
/// au fond des barres, l'onglet actif au fond de la zone centrale, d'un seul
/// tenant avec son contenu.
pub fn onglets(style: &mut egui_dock::Style, dark: bool) {
    let f = fonds(dark);
    style.tab_bar.bg_fill = f.barres;
    style.tab.tab_body.bg_fill = f.centre;
    let tab = &mut style.tab;
    for actif in [&mut tab.active, &mut tab.focused, &mut tab.active_with_kb_focus, &mut tab.focused_with_kb_focus] {
        actif.bg_fill = f.centre;
    }
    tab.inactive.bg_fill = f.onglet;
    tab.inactive_with_kb_focus.bg_fill = f.onglet;
    tab.hovered.bg_fill = f.onglet_survole;
}

/// À appeler au début du contenu d'un onglet : les panneaux qu'il contient
/// (sections d'une analyse du système, dossiers et liste d'une boîte aux
/// lettres) prennent le fond de la zone centrale, pas celui des panneaux de la
/// fenêtre, et ses champs de saisie restent visibles sur ce fond.
pub fn zone_centrale(ui: &mut egui::Ui) {
    let f = fonds(ui.visuals().dark_mode);
    let v = ui.visuals_mut();
    v.panel_fill = f.centre;
    v.text_edit_bg_color = Some(f.champ_centre);
}

/// Échelle de tout le texte de l'interface. À 1,0 le corps du texte faisait
/// 14 points ; réduit à 0,875 (12,25 points) pour une police plus petite.
pub const TEXT_SCALE: f32 = 0.875;

/// Points retirés ensuite à chaque texte de l'interface : le corps passe de
/// 12,25 à 11,25 points, les titres de 17,5 à 16,5.
pub const TEXT_SHRINK: f32 = 1.0;

/// Taille réelle d'un texte dessiné à `size` points à l'échelle 1,0.
pub fn pt(size: f32) -> f32 {
    size * TEXT_SCALE - TEXT_SHRINK
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    let pal = palette(dark);
    let fonds = fonds(dark);
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    // Fond des barres : celui que prend tout panneau d'egui. Les panneaux
    // latéraux, le journal (`cadre_panneau`, `panneau`) et la zone centrale
    // (`app`, `onglets`, `zone_centrale`) reçoivent le leur là où ils sont dessinés.
    v.panel_fill = fonds.barres;
    if dark {
        // Bruns plutôt que noir : confortable sur de longues séances.
        v.window_fill = fonds.centre;
        v.extreme_bg_color = CHAMP_SOMBRE;
        v.widgets.noninteractive.bg_stroke.color = Color32::from_rgb(0x4D, 0x43, 0x3A);
        v.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(0xE3, 0xDC, 0xD3);
        let bouton = Color32::from_rgb(0x42, 0x39, 0x2F);
        let survol = Color32::from_rgb(0x54, 0x49, 0x3D);
        v.widgets.inactive.weak_bg_fill = bouton;
        v.widgets.inactive.bg_fill = bouton;
        v.widgets.hovered.weak_bg_fill = survol;
        v.widgets.hovered.bg_fill = survol;
        // Élément choisi : lignes du tableau, arborescence, boutons à onglets (Arborescence, Liste…).
        v.selection.bg_fill = Color32::from_rgb(0x5C, 0x41, 0x29);
        // Lignes alternées des listes et des tableaux : un voile clair, visible
        // sur chaque fond (panneaux, zone centrale, fenêtres).
        v.faint_bg_color = Color32::from_white_alpha(8);
    } else {
        v.window_fill = Color32::from_rgb(0xFA, 0xF7, 0xF2);
        v.widgets.noninteractive.bg_stroke.color = Color32::from_rgb(0xC9, 0xBC, 0xAC);
        v.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(0x4A, 0x43, 0x3C);
        // Boutons et cases assez soutenus pour se détacher du sable des
        // panneaux. Le survol reste un cran au-dessus.
        let bouton = Color32::from_rgb(0xE2, 0xD8, 0xCB);
        let survol = Color32::from_rgb(0xD6, 0xCA, 0xBA);
        v.widgets.inactive.weak_bg_fill = bouton;
        v.widgets.inactive.bg_fill = bouton;
        v.widgets.hovered.weak_bg_fill = survol;
        v.widgets.hovered.bg_fill = survol;
        // Élément choisi : lignes du tableau, arborescence, boutons à onglets (Arborescence, Liste…).
        v.selection.bg_fill = Color32::from_rgb(0xEB, 0xD5, 0xB5);
        // Le voile d'egui éclaircit : invisible sur le blanc de la zone centrale.
        v.faint_bg_color = Color32::from_black_alpha(8);
    }
    v.selection.stroke.color = pal.accent;
    v.hyperlink_color = pal.accent;
    // Celui d'egui est bleu.
    v.text_cursor.stroke.color = pal.accent;
    // egui suit par défaut le thème du système : sur un système en mode clair,
    // le thème clair s'imposait alors que la case « Thème sombre » était cochée.
    // Le thème choisi est donc fixé explicitement, et ses couleurs lui sont attachées.
    let theme = if dark { egui::Theme::Dark } else { egui::Theme::Light };
    ctx.set_theme(theme);
    ctx.set_visuals_of(theme, v);
    ctx.all_styles_mut(|s| {
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(pt(12.0))),
            (TextStyle::Body, FontId::proportional(pt(14.0))),
            (TextStyle::Button, FontId::proportional(pt(14.0))),
            (TextStyle::Heading, FontId::proportional(pt(20.0))),
            (TextStyle::Monospace, FontId::monospace(pt(13.5))),
        ]
        .into();
        s.spacing.item_spacing = egui::vec2(8.0, 5.0);
        s.spacing.button_padding = egui::vec2(8.0, 3.0);
        // Boutons et cases un peu moins hauts, à la mesure du texte réduit.
        s.spacing.interact_size.y = 22.0;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clarté perçue (CIE L*, de 0 à 100) d'une couleur opaque.
    fn clarte(c: Color32) -> f32 {
        let y = luminance(c);
        let f = if y > 216.0 / 24389.0 { y.cbrt() } else { (24389.0 / 27.0 * y + 16.0) / 116.0 };
        116.0 * f - 16.0
    }

    /// Luminance relative (WCAG), de 0 à 1.
    fn luminance(c: Color32) -> f32 {
        let lin = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    /// Rapport de contraste (WCAG) entre deux couleurs opaques.
    fn contraste(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    fn ecart(a: Color32, b: Color32) -> f32 {
        (clarte(a) - clarte(b)).abs()
    }

    /// Une couleur, translucide ou non, posée sur un fond opaque (couleurs
    /// prémultipliées, mélange comme egui le fait à l'écran).
    fn sur(c: Color32, fond: Color32) -> Color32 {
        let k = 1.0 - c.a() as f32 / 255.0;
        let m = |s: u8, d: u8| (s as f32 + d as f32 * k).round().min(255.0) as u8;
        Color32::from_rgb(m(c.r(), fond.r()), m(c.g(), fond.g()), m(c.b(), fond.b()))
    }

    fn visuels(dark: bool) -> egui::Visuals {
        let ctx = egui::Context::default();
        apply(&ctx, dark);
        ctx.style().visuals.clone()
    }

    /// Coordonnées CIE L*a*b* (blanc D65) d'une couleur opaque.
    fn lab(c: Color32) -> [f32; 3] {
        let lin = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        let (r, g, b) = (lin(c.r()), lin(c.g()), lin(c.b()));
        let x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.950_47;
        let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        let z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.088_83;
        let f = |t: f32| if t > 216.0 / 24389.0 { t.cbrt() } else { (24389.0 / 27.0 * t + 16.0) / 116.0 };
        [116.0 * f(y) - 16.0, 500.0 * (f(x) - f(y)), 200.0 * (f(y) - f(z))]
    }

    /// Différence de couleur perçue (ΔE de 1976) : clarté et teinte ensemble.
    fn difference(a: Color32, b: Color32) -> f32 {
        let (a, b) = (lab(a), lab(b));
        ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2)).sqrt()
    }

    /// Intensité de la teinte (chroma) : 0 pour un gris.
    fn chroma(c: Color32) -> f32 {
        let [_, a, b] = lab(c);
        a.hypot(b)
    }

    /// Trois fonds dans les deux thèmes : les barres un cran sous la zone
    /// centrale ; les panneaux latéraux et le journal d'une autre couleur,
    /// teintée, nettement à part de l'une et des autres. Tout ce qui s'y lit ou
    /// s'y manipule reste lisible sur chacun.
    #[test]
    fn fonds_distincts_et_lisibles() {
        for dark in [true, false] {
            let (f, v, pal) = (fonds(dark), visuels(dark), palette(dark));
            let theme = if dark { "sombre" } else { "clair" };
            assert_eq!(v.dark_mode, dark);
            assert_eq!(v.panel_fill, f.barres, "{theme} : fond des panneaux d'egui, celui des barres");
            let e = ecart(f.barres, f.centre);
            assert!((5.0..=8.0).contains(&e), "{theme} : écart de clarté barres / centre {e:.1}");
            let d = difference(f.panneaux, f.centre);
            assert!(d >= 9.0, "{theme} : panneaux et zone centrale à {d:.1} seulement");
            let d = difference(f.panneaux, f.barres);
            assert!(d >= 4.0, "{theme} : panneaux et barres à {d:.1} seulement");
            let (cp, cb) = (chroma(f.panneaux), chroma(f.barres));
            assert!(cp >= 7.0 && cp >= cb + 3.0, "{theme} : panneaux pas assez teintés ({cp:.1}, barres {cb:.1})");
            assert!(clarte(f.centre) > clarte(f.panneaux).max(clarte(f.barres)), "{theme} : la zone centrale est la plus claire");
            // Onglets : du fond des barres à celui du centre, dans l'ordre.
            let (lb, lo, ls, lc) = (clarte(f.barres), clarte(f.onglet), clarte(f.onglet_survole), clarte(f.centre));
            assert!(lb < lo && lo < ls && ls < lc, "{theme} : onglets entre les deux fonds ({lb:.1} {lo:.1} {ls:.1} {lc:.1})");
            for (nom, fond) in [("panneaux", f.panneaux), ("barres", f.barres), ("centre", f.centre)] {
                // Textes : au moins le niveau AA (4,5:1), le texte courant bien au-delà.
                assert!(contraste(v.text_color(), fond) >= 6.5, "{theme}, {nom} : texte");
                for (couleur, c) in [
                    ("faible", pal.weak),
                    ("effacé", pal.deleted),
                    ("orphelin", pal.orphan),
                    ("chiffré", pal.encrypted),
                    ("incohérent", pal.mismatch),
                    ("virtuel", pal.virt),
                    ("accent", pal.accent),
                ] {
                    let r = contraste(c, fond);
                    assert!(r >= 4.5, "{theme}, {nom} : texte {couleur} à {r:.2}:1");
                }
                // Boutons et cases : détachés du fond.
                let b = ecart(v.widgets.inactive.weak_bg_fill, fond);
                assert!(b >= 3.5, "{theme}, {nom} : boutons à {b:.1}");
                assert!(ecart(v.widgets.hovered.weak_bg_fill, v.widgets.inactive.weak_bg_fill) >= 2.5, "{theme} : survol");
                // Lignes alternées : visibles, sans peser.
                let r = ecart(sur(v.faint_bg_color, fond), fond);
                assert!((2.0..=5.0).contains(&r), "{theme}, {nom} : lignes alternées à {r:.1}");
            }
            // Élément choisi : ligne du tableau central, élément de
            // l'arborescence, bouton à onglets ; son texte est à la couleur
            // d'accent, lisible sur la sélection.
            let s = difference(v.selection.bg_fill, f.centre);
            assert!(s >= 12.0, "{theme} : sélection sur la zone centrale à {s:.1}");
            let s = difference(v.selection.bg_fill, f.panneaux);
            assert!(s >= 6.0, "{theme} : sélection sur les panneaux à {s:.1}");
            for (nom, c) in [("accent", pal.accent), ("texte", v.text_color())] {
                let r = contraste(c, v.selection.bg_fill);
                assert!(r >= 4.5, "{theme} : {nom} sur la sélection à {r:.2}:1");
            }
            // L'accent, brun, ne doit pas passer pour la couleur d'un état.
            for (etat, c) in [("effacé", pal.deleted), ("orphelin", pal.orphan), ("incohérent", pal.mismatch)] {
                let d = difference(pal.accent, c);
                assert!(d >= 15.0, "{theme} : accent trop proche de la couleur « {etat} » ({d:.1})");
            }
            // Champs de saisie : panneaux (`panneau`), barres et fenêtres (egui), zone centrale (`zone_centrale`).
            let c = ecart(f.champ_panneaux, f.panneaux);
            assert!(c >= 4.5, "{theme} : champs des panneaux à {c:.1}");
            let c = ecart(v.text_edit_bg_color(), f.barres);
            assert!(c >= 4.5, "{theme} : champs sur le fond des barres à {c:.1}");
            let c = ecart(f.champ_centre, f.centre);
            assert!(c >= 4.5, "{theme} : champs de la zone centrale à {c:.1}");
            // Cases des vignettes, sur le fond central.
            let c = ecart(pal.cell, f.centre);
            assert!(c >= 3.0, "{theme} : cases des vignettes à {c:.1}");
        }
    }

    /// Plus de bleu dans l'interface : fonds, traits, textes, boutons,
    /// sélection, accent, curseur de saisie, onglets. Seules les couleurs
    /// d'état gardent la leur (le violet des éléments chiffrés), parce
    /// qu'elles portent un sens.
    #[test]
    fn aucun_bleu_dans_l_interface() {
        for dark in [true, false] {
            let theme = if dark { "sombre" } else { "clair" };
            let ctx = egui::Context::default();
            apply(&ctx, dark);
            let style = ctx.style();
            let v = &style.visuals;
            let (f, pal) = (fonds(dark), palette(dark));
            let mut dock = egui_dock::Style::from_egui(&style);
            onglets(&mut dock, dark);
            let mut couleurs = vec![
                ("fond des barres", v.panel_fill),
                ("fond des fenêtres", v.window_fill),
                ("bord des fenêtres", v.window_stroke.color),
                ("champs", v.extreme_bg_color),
                ("lignes alternées", v.faint_bg_color),
                ("code", v.code_bg_color),
                ("sélection", v.selection.bg_fill),
                ("texte choisi", v.selection.stroke.color),
                ("liens", v.hyperlink_color),
                ("curseur de saisie", v.text_cursor.stroke.color),
                ("avertissement", v.warn_fg_color),
                ("erreur", v.error_fg_color),
                ("texte", v.text_color()),
                ("texte faible", v.weak_text_color()),
                ("texte fort", v.strong_text_color()),
                ("panneaux", f.panneaux),
                ("barres", f.barres),
                ("centre", f.centre),
                ("onglet", f.onglet),
                ("onglet survolé", f.onglet_survole),
                ("champs des panneaux", f.champ_panneaux),
                ("champs du centre", f.champ_centre),
                ("accent", pal.accent),
                ("faible", pal.weak),
                ("cases des vignettes", pal.cell),
                ("barre des onglets", dock.tab_bar.bg_fill),
                ("trait sous les onglets", dock.tab_bar.hline_color),
                ("contenu d'un onglet", dock.tab.tab_body.bg_fill),
                ("bord du contenu", dock.tab.tab_body.stroke.color),
                ("séparation", dock.separator.color_idle),
                ("séparation survolée", dock.separator.color_hovered),
                ("séparation tirée", dock.separator.color_dragged),
                ("dépôt d'un onglet", dock.overlay.selection_color),
            ];
            let w = &v.widgets;
            for (etat, x) in [("fixe", &w.noninteractive), ("inactif", &w.inactive), ("survolé", &w.hovered), ("enfoncé", &w.active), ("ouvert", &w.open)] {
                couleurs.extend([(etat, x.bg_fill), (etat, x.weak_bg_fill), (etat, x.bg_stroke.color), (etat, x.fg_stroke.color)]);
            }
            let t = &dock.tab;
            for x in [&t.active, &t.inactive, &t.focused, &t.hovered, &t.active_with_kb_focus, &t.inactive_with_kb_focus, &t.focused_with_kb_focus] {
                couleurs.extend([("onglet", x.bg_fill), ("onglet", x.text_color), ("onglet", x.outline_color)]);
            }
            for (nom, c) in couleurs {
                let [r, g, b, a] = c.to_srgba_unmultiplied();
                if a == 0 {
                    continue;
                }
                let [_, _, bleu] = lab(Color32::from_rgb(r, g, b));
                assert!(bleu >= -1.0, "{theme} : {nom} est bleuté ({c:?}, b* = {bleu:.1})");
            }
        }
    }

    /// Les onglets de la zone centrale : barre au fond des barres, onglet
    /// actif et contenu au fond central.
    #[test]
    fn onglets_aux_couleurs_des_fonds() {
        for dark in [true, false] {
            let f = fonds(dark);
            let ctx = egui::Context::default();
            apply(&ctx, dark);
            let mut s = egui_dock::Style::from_egui(&ctx.style());
            onglets(&mut s, dark);
            assert_eq!(s.tab_bar.bg_fill, f.barres);
            assert_eq!(s.tab.tab_body.bg_fill, f.centre);
            for actif in [&s.tab.active, &s.tab.focused, &s.tab.active_with_kb_focus, &s.tab.focused_with_kb_focus] {
                assert_eq!(actif.bg_fill, f.centre, "onglet actif d'un seul tenant avec son contenu");
            }
            assert_eq!((s.tab.inactive.bg_fill, s.tab.inactive_with_kb_focus.bg_fill), (f.onglet, f.onglet));
            assert_eq!(s.tab.hovered.bg_fill, f.onglet_survole);
        }
    }

    /// Un panneau dessiné dans un onglet (sections d'une analyse du système,
    /// dossiers d'une boîte aux lettres) prend le fond central ; dans un
    /// panneau latéral, celui des panneaux ; ailleurs, celui des barres. Les
    /// champs de saisie suivent.
    #[test]
    fn panneaux_internes_au_fond_de_leur_zone() {
        for dark in [true, false] {
            let ctx = egui::Context::default();
            apply(&ctx, dark);
            let f = fonds(dark);
            let mut champs = (None, None, None);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::SidePanel::left("lateral").frame(cadre_panneau(&ctx.style())).show(ctx, |ui| {
                    panneau(ui);
                    champs.0 = Some(ui.visuals().text_edit_bg_color());
                    egui::TopBottomPanel::top("dans le panneau").show_inside(ui, |ui| ui.label("a"));
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    champs.1 = Some(ui.visuals().text_edit_bg_color());
                    ui.scope(|ui| {
                        zone_centrale(ui);
                        champs.2 = Some(ui.visuals().text_edit_bg_color());
                        egui::SidePanel::left("section").show_inside(ui, |ui| ui.label("a"));
                    });
                });
            });
            let fonds_peints: Vec<Color32> = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Rect(r) => Some(r.fill),
                    _ => None,
                })
                .collect();
            // Dans l'ordre : panneau latéral, panneau qu'il contient, fond d'egui, panneau de l'onglet.
            assert_eq!(fonds_peints, vec![f.panneaux, f.panneaux, f.barres, f.centre], "{dark}");
            assert_eq!(champs, (Some(f.champ_panneaux), Some(ctx.style().visuals.extreme_bg_color), Some(f.champ_centre)));
        }
    }
}

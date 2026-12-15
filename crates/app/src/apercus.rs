//! Vignettes des fichiers dont l'Aperçu n'est pas une image (vues Vignettes et
//! Pages) : texte et code, pages HTML (texte extrait), JSON, documents
//! bureautiques, conteneurs, courriels, éléments de navigation web, et les
//! étiquettes d'un fichier audio sans pochette, fichiers pair à pair (torrent,
//! reprise d'un client, `.met` d'eMule…).
//!
//! La vignette reprend ce que montre le panneau Aperçu, lu par les mêmes
//! fonctions (`viewer`, `mail`, `office`, `container`, `browser`), mais en
//! moins : le début du texte, la première partie d'un document, les premiers
//! éléments d'une liste. Elle est dessinée comme une page, en Rust, sur un fil
//! de travail : rien n'est interprété ni exécuté (ni HTML, ni macro, ni lien),
//! aucun outil externe n'est lancé, rien n'est écrit.
//!
//! Les dates n'y figurent pas : une vignette ne dépend ainsi ni du fuseau
//! appliqué à la preuve ni du format des dates.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use ab_glyph::{point, Font, FontRef, GlyphId, PxScale, ScaleFont};
use eframe::egui;
use image::{Rgba, RgbaImage};
use oexplore_engine::catalog::{NodeSource, Volume};
use oexplore_engine::container::{self, Format};
use oexplore_engine::office::{self, Block, PartKind, Style};
use oexplore_engine::sig::Ident;
use oexplore_engine::source::Source;
use oexplore_engine::{browser, p2p, Evidence};

use crate::jobs::Key;
use crate::mail;

/// Page en hauteur (texte, documents, listes), en pixels : les proportions
/// d'une feuille, à peu près la taille des vignettes d'images (320 px).
pub const PORTRAIT: (u32, u32) = (288, 360);
/// Page en largeur (diapositives), 16:10.
pub const PAYSAGE: (u32, u32) = (360, 225);
/// Au-delà, un document qu'il faut lire en entier (bureautique, base de
/// navigateur, archive sans répertoire central) n'a pas de vignette : il
/// occuperait un fil de travail trop longtemps. L'Aperçu, lui, le montre.
pub const MAX_ENTIER: u64 = 96 << 20;
/// Début d'un fichier texte lu pour sa vignette.
const TEXTE: usize = 24 << 10;
/// Lignes ou éléments gardés au plus : bien plus qu'il n'en tient sur la page.
const MAX_LIGNES: usize = 60;

const MARGE: f32 = 12.0;
const BANDEAU: f32 = 26.0;

const PAPIER: [u8; 3] = [255, 255, 255];
const BORD: [u8; 3] = [168, 176, 186];
const ENCRE: [u8; 3] = [31, 35, 40];
const PALE: [u8; 3] = [106, 114, 125];
const GRILLE: [u8; 3] = [206, 211, 218];
const ENTETE: [u8; 3] = [234, 238, 243];
const DOSSIER: [u8; 3] = [232, 193, 95];
const DOSSIER_BORD: [u8; 3] = [168, 132, 46];

/// Forme de la page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forme {
    Portrait,
    Paysage,
}

/// Famille du fichier : la couleur du bandeau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Famille {
    Texte,
    Document,
    Tableur,
    Presentation,
    Conteneur,
    Courriel,
    Navigation,
    Audio,
    PairAPair,
}

impl Famille {
    fn couleur(self) -> [u8; 3] {
        match self {
            Famille::Texte => [84, 92, 102],
            Famille::Document => [43, 87, 154],
            Famille::Tableur => [30, 112, 68],
            Famille::Presentation => [188, 84, 16],
            Famille::Conteneur => [128, 90, 34],
            Famille::Courriel => [0, 112, 132],
            Famille::Navigation => [104, 66, 156],
            Famille::Audio => [150, 46, 86],
            Famille::PairAPair => [92, 108, 26],
        }
    }
}

/// Une ligne de la page, telle que l'Aperçu la montrerait.
#[derive(Clone, Debug, PartialEq)]
pub enum Ligne {
    /// Titre du document : grand, gras, sur trois lignes au plus.
    Titre(String),
    /// Intertitre, objet d'un message : gras, sur deux lignes au plus.
    Intertitre(String),
    /// Paragraphe, renvoyé à la ligne.
    Texte(String),
    /// Ligne de texte brut ou de code, en chasse fixe, coupée à la largeur de la page.
    Code(String),
    /// Note, nombre d'éléments : petit, estompé.
    Note(String),
    /// Élément de liste, de niveau 0 et plus.
    Puce(u8, String),
    /// Ligne d'un tableau ; `entete` : la première, sur fond gris.
    Rangee { cellules: Vec<String>, entete: bool },
    /// Entrée d'un conteneur ou dossier d'une boîte, avec son icône.
    Entree { dossier: bool, niveau: u8, texte: String },
    /// « De : … » : libellé estompé, valeur sur une ligne.
    Champ(String, String),
    /// Élément d'une liste (message, page visitée) : titre, puis détail estompé.
    Element { titre: String, detail: String },
    /// Filet de séparation.
    Filet,
}

/// La page d'une vignette : sa forme, sa famille, le texte de son bandeau
/// (le format, ce qu'il contient), puis ses lignes.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub forme: Forme,
    pub famille: Famille,
    pub bandeau: String,
    pub lignes: Vec<Ligne>,
}

// ------------------------------------------------------------------ polices

struct Polices {
    texte: FontRef<'static>,
    code: FontRef<'static>,
    /// Secours, pour les caractères absents d'Atkinson Hyperlegible : les
    /// polices par défaut d'egui, comme dans l'interface.
    secours: Vec<FontRef<'static>>,
}

fn polices() -> &'static Polices {
    static P: OnceLock<Polices> = OnceLock::new();
    P.get_or_init(|| {
        let charger = |b: &'static [u8]| FontRef::try_from_slice(b).expect("police intégrée à OExplore");
        Polices {
            texte: charger(crate::theme::POLICE_TEXTE),
            code: charger(crate::theme::POLICE_CODE),
            secours: [epaint_default_fonts::UBUNTU_LIGHT, epaint_default_fonts::NOTO_EMOJI_REGULAR, epaint_default_fonts::EMOJI_ICON]
                .into_iter()
                .filter_map(|b| FontRef::try_from_slice(b).ok())
                .collect(),
        }
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Police {
    Texte,
    Code,
}

/// La police qui a le caractère : celle demandée, sinon une de secours.
fn glyphe(c: char, police: Police) -> Option<(&'static FontRef<'static>, GlyphId)> {
    let p = polices();
    let premiere = if police == Police::Code { &p.code } else { &p.texte };
    std::iter::once(premiere).chain(p.secours.iter()).find_map(|f| {
        let g = f.glyph_id(c);
        (g.0 != 0).then_some((f, g))
    })
}

/// Caractères dessinés : les tabulations deviennent des espaces, les autres
/// caractères de commande disparaissent.
fn visibles(texte: &str) -> String {
    let mut out = String::with_capacity(texte.len());
    for c in texte.chars() {
        match c {
            '\t' => out.push_str("    "),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Largeur d'un texte, en pixels.
fn largeur(texte: &str, px: f32, police: Police) -> f32 {
    texte.chars().filter_map(|c| glyphe(c, police)).map(|(f, g)| f.as_scaled(PxScale::from(px)).h_advance(g)).sum()
}

/// Le texte, raccourci d'une ellipse s'il dépasse `max` pixels.
fn ajuster(texte: &str, px: f32, police: Police, max: f32) -> String {
    if largeur(texte, px, police) <= max {
        return texte.to_string();
    }
    let ellipse = largeur("…", px, police);
    let mut w = 0.0;
    let mut out = String::new();
    for c in texte.chars() {
        let a = glyphe(c, police).map_or(0.0, |(f, g)| f.as_scaled(PxScale::from(px)).h_advance(g));
        if w + a + ellipse > max {
            break;
        }
        w += a;
        out.push(c);
    }
    out.trim_end().to_string() + "…"
}

/// Renvoi à la ligne aux espaces ; un mot plus long que la ligne est coupé.
fn couper(texte: &str, px: f32, police: Police, max: f32) -> Vec<String> {
    let mut lignes = Vec::new();
    let mut ligne = String::new();
    for mot in texte.split(' ').filter(|m| !m.is_empty()) {
        let essai = if ligne.is_empty() { mot.to_string() } else { format!("{ligne} {mot}") };
        if largeur(&essai, px, police) <= max {
            ligne = essai;
            continue;
        }
        if !ligne.is_empty() {
            lignes.push(std::mem::take(&mut ligne));
        }
        if largeur(mot, px, police) <= max {
            ligne = mot.to_string();
        } else {
            // Mot trop long (adresse, empreinte) : coupé où il dépasse.
            for c in mot.chars() {
                ligne.push(c);
                if largeur(&ligne, px, police) > max {
                    let last = ligne.pop().unwrap_or(' ');
                    lignes.push(std::mem::take(&mut ligne));
                    ligne.push(last);
                }
            }
        }
    }
    if !ligne.is_empty() {
        lignes.push(ligne);
    }
    lignes
}

// -------------------------------------------------------------------- toile

struct Toile {
    img: RgbaImage,
}

impl Toile {
    fn melanger(&mut self, x: i32, y: i32, c: [u8; 3], a: f32) {
        if x < 0 || y < 0 || x >= self.img.width() as i32 || y >= self.img.height() as i32 {
            return;
        }
        let a = a.clamp(0.0, 1.0);
        let p = self.img.get_pixel_mut(x as u32, y as u32);
        for i in 0..3 {
            p[i] = (p[i] as f32 * (1.0 - a) + c[i] as f32 * a).round() as u8;
        }
    }

    fn rect(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, c: [u8; 3]) {
        for y in y0.round() as i32..y1.round() as i32 {
            for x in x0.round() as i32..x1.round() as i32 {
                self.melanger(x, y, c, 1.0);
            }
        }
    }

    fn cadre(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, c: [u8; 3]) {
        self.rect(x0, y0, x1, y0 + 1.0, c);
        self.rect(x0, y1 - 1.0, x1, y1, c);
        self.rect(x0, y0, x0 + 1.0, y1, c);
        self.rect(x1 - 1.0, y0, x1, y1, c);
    }

    /// Écrit `texte` (déjà ajusté à la place qu'il a) à partir de `x`, le haut
    /// de la ligne en `haut`. `gras` : faux gras, le tracé redoublé.
    fn ecrire(&mut self, x: f32, haut: f32, texte: &str, c: Corps) {
        let Corps { px, police, couleur, gras, .. } = c;
        let scale = PxScale::from(px);
        let p = polices();
        let base = haut + if police == Police::Code { &p.code } else { &p.texte }.as_scaled(scale).ascent();
        let mut x = x;
        for c in texte.chars() {
            let Some((f, g)) = glyphe(c, police) else { continue };
            let avance = f.as_scaled(scale).h_advance(g);
            let decalages: &[f32] = if gras { &[0.0, px / 22.0] } else { &[0.0] };
            for d in decalages {
                if let Some(o) = f.outline_glyph(g.with_scale_and_position(scale, point(x + d, base))) {
                    let b = o.px_bounds();
                    let (bx, by) = (b.min.x as i32, b.min.y as i32);
                    o.draw(|gx, gy, cov| self.melanger(bx + gx as i32, by + gy as i32, couleur, cov));
                }
            }
            x += avance;
        }
    }
}

/// Ce qu'il faut pour écrire une sorte de texte : taille, interligne, police,
/// couleur, gras.
#[derive(Clone, Copy)]
struct Corps {
    px: f32,
    interligne: f32,
    police: Police,
    couleur: [u8; 3],
    gras: bool,
}

impl Corps {
    const fn de(px: f32, police: Police, couleur: [u8; 3], gras: bool) -> Corps {
        Corps { px, interligne: px * 1.3, police, couleur, gras }
    }
}

// Plus gros que sur une page imprimée : la vignette est montrée réduite, et
// le titre ou l'objet doit encore se lire dès qu'on l'agrandit un peu.
const TITRE: Corps = Corps { px: 21.0, interligne: 25.0, police: Police::Texte, couleur: ENCRE, gras: true };
const INTERTITRE: Corps = Corps { px: 16.5, interligne: 20.5, police: Police::Texte, couleur: ENCRE, gras: true };
const COURANT: Corps = Corps { px: 14.0, interligne: 18.0, police: Police::Texte, couleur: ENCRE, gras: false };
const CODE: Corps = Corps { px: 12.5, interligne: 15.5, police: Police::Code, couleur: ENCRE, gras: false };
const NOTE: Corps = Corps { px: 12.0, interligne: 15.0, police: Police::Texte, couleur: PALE, gras: false };
const CELLULE: Corps = Corps { px: 11.5, interligne: 16.0, police: Police::Texte, couleur: ENCRE, gras: false };
/// Taille du texte du bandeau.
const BANDEAU_PX: f32 = 13.0;

/// Dessine la page : un fond blanc bordé, un bandeau de la couleur de la
/// famille portant le format, puis les lignes tant qu'il y a de la place ;
/// une page qui déborde s'estompe vers le bas.
pub fn dessiner(page: &Page) -> egui::ColorImage {
    let (w, h) = match page.forme {
        Forme::Portrait => PORTRAIT,
        Forme::Paysage => PAYSAGE,
    };
    let mut t = Toile { img: RgbaImage::from_pixel(w, h, Rgba([PAPIER[0], PAPIER[1], PAPIER[2], 255])) };
    let (wf, hf) = (w as f32, h as f32);
    // Bandeau : le format, en blanc sur la couleur de la famille.
    t.rect(0.0, 0.0, wf, BANDEAU, page.famille.couleur());
    let bandeau = ajuster(&visibles(&page.bandeau), BANDEAU_PX, Police::Texte, wf - 2.0 * MARGE);
    t.ecrire(MARGE, 5.5, &bandeau, Corps::de(BANDEAU_PX, Police::Texte, PAPIER, true));
    let gauche = MARGE;
    let droite = wf - MARGE;
    let bas = hf - 6.0;
    let mut y = BANDEAU + 9.0;
    let mut deborde = false;
    // Écrit des lignes renvoyées ; faux si la page est pleine.
    let paragraphe = |t: &mut Toile, y: &mut f32, x: f32, texte: &str, c: Corps, max_lignes: usize| -> bool {
        let lignes = couper(&visibles(texte), c.px, c.police, droite - x);
        let n = lignes.len().min(max_lignes);
        for (i, l) in lignes.iter().take(n).enumerate() {
            if *y + c.interligne > bas {
                return false;
            }
            let l = if i + 1 == n && lignes.len() > n { ajuster(&format!("{l} …"), c.px, c.police, droite - x) } else { l.clone() };
            t.ecrire(x, *y, &l, c);
            *y += c.interligne;
        }
        true
    };
    // Colonnes des tableaux : autant que la ligne la plus large des premières, six au plus.
    let colonnes = page
        .lignes
        .iter()
        .take(40)
        .filter_map(|l| if let Ligne::Rangee { cellules, .. } = l { Some(cellules.len()) } else { None })
        .max()
        .unwrap_or(1)
        .clamp(1, 6);
    let mut precedente_rangee = false;
    for ligne in &page.lignes {
        let suite = match ligne {
            Ligne::Titre(s) => {
                let ok = paragraphe(&mut t, &mut y, gauche, s, TITRE, 3);
                y += 4.0;
                ok
            }
            Ligne::Intertitre(s) => {
                y += 2.0;
                let ok = paragraphe(&mut t, &mut y, gauche, s, INTERTITRE, 2);
                y += 2.0;
                ok
            }
            Ligne::Texte(s) => {
                let ok = paragraphe(&mut t, &mut y, gauche, s, COURANT, usize::MAX);
                y += 4.0;
                ok
            }
            Ligne::Note(s) => {
                let ok = paragraphe(&mut t, &mut y, gauche, s, NOTE, 3);
                y += 2.0;
                ok
            }
            Ligne::Puce(niveau, s) => {
                let x = gauche + 4.0 + 12.0 * f32::from((*niveau).min(4));
                if y + COURANT.interligne > bas {
                    false
                } else {
                    t.ecrire(x, y, "•", COURANT);
                    let ok = paragraphe(&mut t, &mut y, x + 11.0, s, COURANT, usize::MAX);
                    y += 2.0;
                    ok
                }
            }
            Ligne::Code(s) => {
                if y + CODE.interligne > bas {
                    false
                } else {
                    let l = ajuster(&visibles(s), CODE.px, Police::Code, droite - gauche);
                    t.ecrire(gauche, y, &l, CODE);
                    y += CODE.interligne;
                    true
                }
            }
            Ligne::Rangee { cellules, entete } => {
                let hauteur = CELLULE.interligne + 2.0;
                if y + hauteur > bas {
                    false
                } else {
                    let largeur_col = (droite - gauche) / colonnes as f32;
                    if !precedente_rangee {
                        t.rect(gauche, y, droite, y + 1.0, GRILLE);
                    }
                    if *entete {
                        t.rect(gauche, y + 1.0, droite, y + hauteur, ENTETE);
                    }
                    for (i, cellule) in cellules.iter().take(colonnes).enumerate() {
                        let x = gauche + i as f32 * largeur_col;
                        let texte = ajuster(&visibles(cellule.trim()), CELLULE.px, Police::Texte, largeur_col - 6.0);
                        t.ecrire(x + 3.0, y + 2.0, &texte, Corps::de(CELLULE.px, Police::Texte, ENCRE, *entete));
                    }
                    for i in 0..=colonnes {
                        let x = (gauche + i as f32 * largeur_col).min(droite - 1.0);
                        t.rect(x, y, x + 1.0, y + hauteur, GRILLE);
                    }
                    y += hauteur;
                    t.rect(gauche, y, droite, y + 1.0, GRILLE);
                    true
                }
            }
            Ligne::Entree { dossier, niveau, texte } => {
                let interligne = 18.0;
                if y + interligne > bas {
                    false
                } else {
                    let x = gauche + 12.0 * f32::from((*niveau).min(6));
                    // Icône : dossier jaune, ou feuille bordée.
                    let (ix, iy) = (x, y + 3.5);
                    if *dossier {
                        t.rect(ix, iy, ix + 6.0, iy + 2.0, DOSSIER_BORD);
                        t.rect(ix, iy + 2.0, ix + 13.0, iy + 12.0, DOSSIER);
                        t.cadre(ix, iy + 2.0, ix + 13.0, iy + 12.0, DOSSIER_BORD);
                    } else {
                        t.rect(ix + 1.0, iy - 1.0, ix + 11.0, iy + 12.0, PAPIER);
                        t.cadre(ix + 1.0, iy - 1.0, ix + 11.0, iy + 12.0, PALE);
                    }
                    let l = ajuster(&visibles(texte), 13.0, Police::Texte, droite - x - 18.0);
                    t.ecrire(x + 18.0, y + 1.0, &l, Corps::de(13.0, Police::Texte, ENCRE, false));
                    y += interligne;
                    true
                }
            }
            Ligne::Champ(libelle, valeur) => {
                if y + COURANT.interligne > bas {
                    false
                } else {
                    let lib = trf!("{libelle} : ", "{libelle}:");
                    t.ecrire(gauche, y + 1.0, &lib, NOTE);
                    let x = gauche + largeur(&lib, NOTE.px, Police::Texte);
                    let v = ajuster(&visibles(valeur), COURANT.px, Police::Texte, droite - x);
                    t.ecrire(x, y, &v, COURANT);
                    y += COURANT.interligne;
                    true
                }
            }
            Ligne::Element { titre, detail } => {
                let hauteur = 17.5 + if detail.is_empty() { 0.0 } else { 15.0 } + 5.0;
                if y + hauteur - 5.0 > bas {
                    false
                } else {
                    let l = ajuster(&visibles(titre), 13.5, Police::Texte, droite - gauche);
                    t.ecrire(gauche, y, &l, Corps::de(13.5, Police::Texte, ENCRE, false));
                    if !detail.is_empty() {
                        let d = ajuster(&visibles(detail), 11.5, Police::Texte, droite - gauche);
                        t.ecrire(gauche, y + 17.5, &d, Corps::de(11.5, Police::Texte, PALE, false));
                    }
                    y += hauteur;
                    true
                }
            }
            Ligne::Filet => {
                y += 3.0;
                t.rect(gauche, y, droite, y + 1.0, GRILLE);
                y += 5.0;
                true
            }
        };
        precedente_rangee = matches!(ligne, Ligne::Rangee { .. });
        if !suite || y >= bas {
            deborde = true;
            break;
        }
    }
    // Page pleine : le bas s'estompe, signe que le contenu continue.
    if deborde {
        let fondu = 30.0;
        for yy in (hf - 1.0 - fondu) as i32..(hf - 1.0) as i32 {
            let a = ((yy as f32 - (hf - 1.0 - fondu)) / fondu).clamp(0.0, 1.0) * 0.92;
            for xx in 1..(w as i32 - 1) {
                t.melanger(xx, yy, PAPIER, a);
            }
        }
    }
    t.cadre(0.0, 0.0, wf, hf, BORD);
    egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], t.img.as_raw())
}

// ------------------------------------------------------------- les fichiers

/// La page de la vignette d'un fichier, d'après ce que l'Aperçu en montre :
/// éléments de navigation web, courriels, document bureautique, conteneur,
/// texte. `ident` : le type identifié au contenu. `None` : l'Aperçu n'en
/// montre rien (format sans aperçu, fichier illisible ou trop gros pour être
/// lu en entier sur un fil de vignettes).
pub fn page(ev: &Arc<Evidence>, key: Key, ident: &Ident, passwords: &container::Passwords) -> Option<Page> {
    let vol = ev.volumes.get(key.0 as usize)?;
    let len = vol.data_len(key.1);
    if len == 0 {
        return None;
    }
    let ext = vol.node(key.1).ext();
    // Même ordre que le panneau Aperçu : navigation web, courriels, puis le lecteur.
    if browser::store_of(ident).is_some() {
        return navigation(vol, key, len);
    }
    if let Some(kind) = mail::kind(ident, &ext) {
        return courriel(vol, key, len, kind);
    }
    // Pair à pair : la fiche du format, comme l'Aperçu ; un téléchargement incomplet, ce qu'on en sait.
    let type_p2p = ident.type_name();
    if p2p::lisible(type_p2p) {
        if len > MAX_ENTIER {
            return None;
        }
        let bytes = vol.read_head(key.1, len as usize).ok()?;
        return p2p::lire(&bytes, &vol.node(key.1).name, type_p2p).ok().map(|f| page_pair_a_pair(&f));
    }
    if matches!(type_p2p, p2p::noms::INCOMPLET | p2p::noms::PART) {
        let (client, attendu) = p2p::telechargement_incomplet(&vol.node(key.1).name)?;
        return Some(Page { forme: Forme::Portrait, famille: Famille::PairAPair, bandeau: ident.type_label().into(), lignes: vec![Ligne::Intertitre(attendu), Ligne::Note(client.into())] });
    }
    if crate::viewer::is_office(ident, &ext) {
        if len > MAX_ENTIER {
            return None;
        }
        let bytes = vol.read_head(key.1, len as usize).ok()?;
        match office::open(&bytes, &ext) {
            Ok(doc) => return Some(bureautique(&doc)),
            // Fichier OLE sans document Office (MSI, Thumbs.db…) : sa structure, plus bas.
            Err(_) if bytes.starts_with(b"\xD0\xCF\x11\xE0") => {}
            Err(_) => return None,
        }
    }
    let head = vol.read_head(key.1, 4096).ok()?;
    if let Some(format) = container::detect(&head, &ext) {
        return conteneur(vol, key, len, format, passwords);
    }
    if ident.by_content && ident.ftype.is_some_and(|t| t.is_text()) {
        return texte(vol, key, len, ident);
    }
    None
}

/// Texte et code : les premières lignes, en chasse fixe, comme l'Aperçu ;
/// une page HTML, son texte extrait ; un JSON complet, mis en forme.
fn texte(vol: &Arc<Volume>, key: Key, len: u64, ident: &Ident) -> Option<Page> {
    let bytes = vol.read_head(key.1, TEXTE).ok()?;
    let tronque = len > bytes.len() as u64;
    let text = crate::viewer::decode_text(&bytes);
    let nom = ident.type_label();
    let mut lignes = Vec::new();
    let bandeau;
    if ident.is_a("HTML") {
        bandeau = trf!("{nom} · texte extrait", "{nom} · extracted text");
        let plain = crate::viewer::html_to_text(&text);
        for (i, l) in plain.lines().map(str::trim).filter(|l| !l.is_empty()).take(MAX_LIGNES).enumerate() {
            lignes.push(if i == 0 { Ligne::Intertitre(l.to_string()) } else { Ligne::Texte(l.to_string()) });
        }
        if lignes.is_empty() {
            lignes.push(Ligne::Note(tr!("Aucun texte hors des balises.", "No text outside the markup.").into()));
        }
    } else {
        let mis_en_forme = (ident.is_a("JSON") && !tronque).then(|| serde_json::from_str::<serde_json::Value>(&text).ok()).flatten().and_then(|v| serde_json::to_string_pretty(&v).ok());
        bandeau = if mis_en_forme.is_some() { trf!("{nom} · mis en forme", "{nom} · formatted") } else { nom.to_string() };
        let source = mis_en_forme.as_deref().unwrap_or(&text);
        lignes.extend(source.lines().take(MAX_LIGNES).map(|l| Ligne::Code(l.to_string())));
    }
    Some(Page { forme: Forme::Portrait, famille: Famille::Texte, bandeau: if nom.is_empty() { tr!("Texte", "Text").into() } else { bandeau }, lignes })
}

/// Document bureautique : sa première partie non vide (corps du texte,
/// première feuille, première diapositive), comme l'Aperçu l'ouvre.
pub fn bureautique(doc: &office::Document) -> Page {
    let visibles = || doc.parts.iter().filter(|p| !p.hidden);
    let part = visibles().find(|p| !p.is_empty()).or_else(|| visibles().next()).or_else(|| doc.parts.first());
    let Some(part) = part else {
        return Page { forme: Forme::Portrait, famille: Famille::Document, bandeau: doc.kind.clone(), lignes: vec![Ligne::Note(tr!("Document vide.", "Empty document.").into())] };
    };
    let rang = doc.parts.iter().position(|p| std::ptr::eq(p, part)).unwrap_or(0);
    let (forme, famille) = match part.kind {
        PartKind::Text => (Forme::Portrait, Famille::Document),
        PartKind::Sheet { .. } => (Forme::Portrait, Famille::Tableur),
        PartKind::Slide => (Forme::Paysage, Famille::Presentation),
    };
    let bandeau = match part.kind {
        PartKind::Text => doc.kind.clone(),
        PartKind::Sheet { .. } => format!("{} · {}", doc.kind, part.title),
        PartKind::Slide => trf!("{} · {}, {} sur {}", "{} · {}, {} of {}", doc.kind, part.title, rang + 1, doc.parts.iter().filter(|p| p.kind == PartKind::Slide).count().max(1)),
    };
    let mut lignes = Vec::new();
    for (i, b) in part.blocks.iter().enumerate() {
        if lignes.len() >= MAX_LIGNES {
            break;
        }
        match b {
            Block::Para { text, .. } if text.trim().is_empty() => {}
            // Diapositive : son premier paragraphe en est le titre.
            Block::Para { text, style } if part.kind == PartKind::Slide && i == 0 && !matches!(style, Style::List(_)) => lignes.push(Ligne::Titre(text.clone())),
            Block::Para { text, style } => lignes.push(match style {
                Style::Title => Ligne::Titre(text.clone()),
                Style::Heading(_) => Ligne::Intertitre(text.clone()),
                Style::List(n) => Ligne::Puce(*n, text.clone()),
                Style::Note => Ligne::Note(text.clone()),
                Style::Normal => Ligne::Texte(text.clone()),
            }),
            Block::Table(rows) => {
                let rangees = if part.kind == PartKind::Text { 12 } else { 24 };
                for (j, r) in rows.iter().take(rangees).enumerate() {
                    lignes.push(Ligne::Rangee { cellules: r.clone(), entete: j == 0 && rows.len() > 1 });
                }
            }
        }
    }
    if lignes.is_empty() {
        lignes.push(Ligne::Note(if matches!(part.kind, PartKind::Sheet { .. }) { tr!("Feuille vide.", "Empty sheet.") } else { tr!("Aucun texte.", "No text.") }.into()));
    }
    Page { forme, famille, bandeau, lignes }
}

/// Conteneur : les premières entrées de son inventaire, comme l'Aperçu.
fn conteneur(vol: &Arc<Volume>, key: Key, len: u64, format: Format, passwords: &container::Passwords) -> Option<Page> {
    // ZIP, 7-Zip, OLE : un répertoire, vite lu quelle que soit la taille. Les
    // autres se parcourent ou se décompressent : seulement s'ils sont petits.
    if !matches!(format, Format::Zip | Format::SevenZip | Format::Cfb) && len > MAX_ENTIER {
        return None;
    }
    let l = container::list(vol, key.1, format, container::CrcPolicy::Off, passwords, &AtomicBool::new(false)).ok()?;
    let base = matches!(format, Format::Sqlite | Format::ThumbCache) || l.format == "Thumbs.db";
    let n = l.children.len();
    let format_nom = oexplore_engine::sig::type_label(l.format);
    let bandeau = if base { trf!("{} · {n} fichier(s) dans ses cellules", "{} · {n} file(s) in its cells", format_nom) } else { trf!("{} · {n} élément(s)", "{} · {n} item(s)", format_nom) };
    let mut lignes: Vec<Ligne> = l
        .children
        .iter()
        .take(MAX_LIGNES)
        .map(|c| Ligne::Entree { dossier: c.is_dir, niveau: 0, texte: c.path.join("/") })
        .collect();
    if lignes.is_empty() {
        lignes.push(Ligne::Note(if base { tr!("Aucun fichier rangé dans ses cellules.", "No file stored in its cells.") } else { tr!("Aucun objet enfant.", "No child object.") }.into()));
        lignes.extend(l.notes.iter().take(2).map(|n| Ligne::Note(n.clone())));
    }
    Some(Page { forme: Forme::Portrait, famille: Famille::Conteneur, bandeau, lignes })
}

/// Courriels : le message (objet, expéditeur, destinataires, début du texte),
/// les premiers messages d'une boîte mbox, les dossiers d'une boîte Outlook.
fn courriel(vol: &Arc<Volume>, key: Key, len: u64, kind: mail::Kind) -> Option<Page> {
    let src: Source = Arc::new(NodeSource { volume: vol.clone(), id: key.1 });
    let apercu = mail::apercu(src, len, kind).ok()?;
    Some(page_courriel(kind, apercu))
}

pub fn page_courriel(kind: mail::Kind, apercu: mail::Apercu) -> Page {
    let mut lignes = Vec::new();
    let bandeau = match apercu {
        mail::Apercu::Message(m) => {
            let m = *m;
            lignes.push(Ligne::Intertitre(if m.subject.trim().is_empty() { tr!("(sans objet)", "(no subject)").into() } else { m.subject.clone() }));
            for (libelle, valeur) in [(tr!("De", "From"), &m.from), (tr!("À", "To"), &m.to), ("Cc", &m.cc)] {
                if !valeur.trim().is_empty() {
                    lignes.push(Ligne::Champ(libelle.into(), valeur.clone()));
                }
            }
            if !m.attachments.is_empty() {
                let noms: Vec<&str> = m.attachments.iter().map(|a| a.name.as_str()).filter(|n| !n.is_empty()).take(4).collect();
                lignes.push(Ligne::Note(trf!("{} pièce(s) jointe(s){}", "{} attachment(s){}", m.attachments.len(), if noms.is_empty() { String::new() } else { format!(" : {}", noms.join(", ")) })));
            }
            lignes.push(Ligne::Filet);
            let corps = if m.text.trim().is_empty() { m.html.as_deref().map(mail::html_text).unwrap_or_default() } else { m.text.clone() };
            lignes.extend(corps.lines().map(str::trim).filter(|l| !l.is_empty()).take(MAX_LIGNES).map(|l| Ligne::Texte(l.to_string())));
            kind.label().to_string()
        }
        mail::Apercu::Messages { items, plus } => {
            lignes.extend(items.iter().map(|s| Ligne::Element { titre: if s.subject.trim().is_empty() { tr!("(sans objet)", "(no subject)").into() } else { s.subject.clone() }, detail: s.from.clone() }));
            if items.is_empty() {
                lignes.push(Ligne::Note(tr!("Aucun message au début de la boîte.", "No message at the start of the mailbox.").into()));
            }
            format!("{} · {}{} message(s)", kind.label(), if plus { tr!("au moins ", "at least") } else { "" }, items.len())
        }
        mail::Apercu::Dossiers { nom, dossiers } => {
            if !nom.trim().is_empty() {
                lignes.push(Ligne::Intertitre(nom));
            }
            let total: usize = dossiers.iter().map(|d| d.count).sum();
            lignes.extend(dossiers.iter().take(MAX_LIGNES).map(|d| Ligne::Entree { dossier: true, niveau: d.depth.min(6) as u8, texte: format!("{} ({})", d.name, d.count) }));
            format!("{} · {total} message(s)", kind.label())
        }
    };
    Page { forme: Forme::Portrait, famille: Famille::Courriel, bandeau, lignes }
}

/// Son sans pochette : une carte de ses étiquettes (titre, artiste, album,
/// année) et de sa durée. `None` : il n'en porte aucune.
pub fn page_audio(type_name: &str, a: &crate::pochette::Audio) -> Option<Page> {
    if a.sans_etiquettes() {
        return None;
    }
    let mut lignes = Vec::new();
    if let Some(t) = &a.titre {
        lignes.push(Ligne::Titre(t.clone()));
    }
    for (libelle, valeur) in [(tr!("Artiste", "Artist"), &a.artiste), ("Album", &a.album), (tr!("Année", "Year"), &a.annee)] {
        if let Some(v) = valeur {
            lignes.push(Ligne::Champ(libelle.into(), v.clone()));
        }
    }
    if let Some(d) = a.duree {
        lignes.push(Ligne::Champ(tr!("Durée", "Duration").into(), format!("{}{}", if a.approchee { tr!("environ ", "about") } else { "" }, crate::pochette::duree(d))));
    }
    if let Some(s) = &a.signal {
        lignes.push(Ligne::Note(s.clone()));
    }
    let nom = if type_name.is_empty() { String::new() } else { format!(" · {type_name}") };
    Some(Page { forme: Forme::Portrait, famille: Famille::Audio, bandeau: format!("Audio{nom}"), lignes })
}

/// Fichier de navigateur : ses éléments les plus récents (titre, adresse).
fn navigation(vol: &Arc<Volume>, key: Key, len: u64) -> Option<Page> {
    if len > MAX_ENTIER {
        return None;
    }
    let x = browser::extract(vol, key.1, &AtomicBool::new(false)).ok()?;
    Some(page_navigation(&x))
}

pub fn page_navigation(x: &browser::Extract) -> Page {
    let mut entries: Vec<&browser::Entry> = x.entries.iter().collect();
    // Les plus récents d'abord, comme la liste de l'Aperçu ; les éléments sans date à la fin.
    entries.sort_by_key(|e| std::cmp::Reverse(e.time.unwrap_or(i64::MIN)));
    let mut lignes = vec![Ligne::Note(x.summary())];
    lignes.extend(entries.iter().take(MAX_LIGNES).map(|e| {
        let (titre, detail) = if e.title.trim().is_empty() { (e.url.clone(), e.kind.label().to_string()) } else { (e.title.clone(), e.url.clone()) };
        Ligne::Element { titre, detail }
    }));
    let navigateur = if x.artifact.browser == browser::Browser::Other { String::new() } else { format!("{} · ", x.artifact.browser.label()) };
    Page { forme: Forme::Portrait, famille: Famille::Navigation, bandeau: format!("{navigateur}{}", oexplore_engine::sig::type_label(x.artifact.store.type_name())), lignes }
}

/// Fichier pair à pair : les champs du résumé (sans les dates), puis les
/// premières lignes de son premier tableau.
pub fn page_pair_a_pair(f: &p2p::Fiche) -> Page {
    let mut lignes = Vec::new();
    for c in f.resume.iter().filter(|c| !matches!(c.valeur, p2p::Valeur::Date(_))).take(8) {
        lignes.push(Ligne::Champ(c.nom.clone(), c.valeur.texte()));
    }
    if let Some(t) = f.tableaux.first() {
        if !lignes.is_empty() {
            lignes.push(Ligne::Filet);
        }
        lignes.push(Ligne::Note(format!("{} : {}", t.titre, t.lignes.len() + t.omises)));
        for l in t.lignes.iter().take(MAX_LIGNES) {
            let mut textes = l.cellules.iter().filter(|v| !matches!(v, p2p::Valeur::Date(_))).map(p2p::Valeur::texte).filter(|t| !t.is_empty());
            let titre = textes.next().unwrap_or_default();
            lignes.push(Ligne::Element { titre, detail: textes.next().unwrap_or_default() });
        }
    }
    if lignes.is_empty() {
        lignes.push(Ligne::Note(tr!("Aucun champ.", "No field.").into()));
    }
    Page { forme: Forme::Portrait, famille: Famille::PairAPair, bandeau: f.format.clone(), lignes }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vignette d'un fichier pair à pair : le résumé sans ses dates, puis le
    /// premier tableau ; elle se dessine aux dimensions annoncées.
    #[test]
    fn page_d_un_fichier_pair_a_pair() {
        let mut t = p2p::Tableau::new("Fichiers", &["Nom", "Taille", "Date"]);
        t.push(vec![p2p::Valeur::Texte("film.avi".into()), p2p::Valeur::Taille(2048), p2p::Valeur::Date(1_700_000_000)], Vec::new());
        let f = p2p::Fiche {
            format: "Torrent".into(),
            resume: vec![p2p::Champ::new("Nom", p2p::Valeur::Texte("film".into())), p2p::Champ::new("Créé le", p2p::Valeur::Date(1_700_000_000))],
            tableaux: vec![t],
            notes: Vec::new(),
            arbre: None,
        };
        let p = page_pair_a_pair(&f);
        assert_eq!((p.bandeau.as_str(), p.famille), ("Torrent", Famille::PairAPair));
        assert_eq!(
            p.lignes,
            vec![
                Ligne::Champ("Nom".into(), "film".into()),
                Ligne::Filet,
                Ligne::Note("Fichiers : 1".into()),
                Ligne::Element { titre: "film.avi".into(), detail: "2,0 Kio".into() }
            ]
        );
        let img = dessiner(&p);
        assert_eq!(img.size, [PORTRAIT.0 as usize, PORTRAIT.1 as usize]);
    }

    fn encre(img: &egui::ColorImage, zone: (usize, usize, usize, usize)) -> usize {
        let (x0, y0, x1, y1) = zone;
        let mut n = 0;
        for y in y0..y1 {
            for x in x0..x1 {
                let p = img.pixels[y * img.size[0] + x];
                if p.r() < 150 && p.g() < 150 && p.b() < 150 {
                    n += 1;
                }
            }
        }
        n
    }

    /// Une page se dessine : bandeau de la couleur de la famille, texte à
    /// l'encre, bas estompé quand elle déborde, aux dimensions annoncées.
    #[test]
    fn page_dessinee() {
        let page = Page {
            forme: Forme::Portrait,
            famille: Famille::Document,
            bandeau: "Word (DOCX)".into(),
            lignes: vec![Ligne::Titre("Rapport d'expertise".into()), Ligne::Texte("Le support a été remis le 3 mars. ".repeat(60))],
        };
        let img = dessiner(&page);
        assert_eq!(img.size, [PORTRAIT.0 as usize, PORTRAIT.1 as usize]);
        // Bandeau bleu (hors du texte blanc qu'il porte).
        let p = img.pixels[3 * img.size[0] + img.size[0] - 4];
        assert_eq!([p.r(), p.g(), p.b()], Famille::Document.couleur());
        // Du texte sous le bandeau, à l'encre.
        assert!(encre(&img, (MARGE as usize, 30, 200, 60)) > 50);
        // Page pleine : le bas, estompé, est presque blanc.
        let bas = img.pixels[(img.size[1] - 4) * img.size[0] + img.size[0] / 2];
        assert!(bas.r() > 200, "{bas:?}");
        // Une diapositive est en largeur.
        let diapo = dessiner(&Page { forme: Forme::Paysage, famille: Famille::Presentation, bandeau: "PowerPoint".into(), lignes: vec![Ligne::Titre("Plan".into())] });
        assert_eq!(diapo.size, [PAYSAGE.0 as usize, PAYSAGE.1 as usize]);
    }

    /// Toutes les sortes de lignes se dessinent sans sortir de la page, même
    /// avec des caractères hors d'Atkinson Hyperlegible, des tabulations, des
    /// lignes vides ou démesurées.
    #[test]
    fn toutes_les_lignes() {
        let long = "x".repeat(5000);
        let page = Page {
            forme: Forme::Portrait,
            famille: Famille::Conteneur,
            bandeau: format!("ZIP · {long}"),
            lignes: vec![
                Ligne::Titre(String::new()),
                Ligne::Intertitre("Привет, мир · 日本語 · 🙂".into()),
                Ligne::Code("\tfn main() {\u{0}\u{7}".into()),
                Ligne::Code(long.clone()),
                Ligne::Puce(9, long.clone()),
                Ligne::Rangee { cellules: (0..20).map(|i| format!("C{i}")).collect(), entete: true },
                Ligne::Rangee { cellules: vec![], entete: false },
                Ligne::Entree { dossier: true, niveau: 200, texte: long.clone() },
                Ligne::Entree { dossier: false, niveau: 0, texte: "a.txt".into() },
                Ligne::Champ("De".into(), long.clone()),
                Ligne::Element { titre: long.clone(), detail: String::new() },
                Ligne::Filet,
                Ligne::Note(long),
            ],
        };
        let img = dessiner(&page);
        assert_eq!(img.size, [PORTRAIT.0 as usize, PORTRAIT.1 as usize]);
    }

    #[test]
    fn renvoi_a_la_ligne() {
        let max = 120.0;
        let lignes = couper("Un deux trois quatre cinq six sept huit neuf dix onze douze", 12.5, Police::Texte, max);
        assert!(lignes.len() > 2, "{lignes:?}");
        assert!(lignes.iter().all(|l| largeur(l, 12.5, Police::Texte) <= max));
        assert_eq!(lignes.join(" "), "Un deux trois quatre cinq six sept huit neuf dix onze douze");
        // Un mot plus long que la ligne est coupé, sans rien perdre.
        let mot = "abcdefghijklmnopqrstuvwxyz".repeat(3);
        let coupes = couper(&mot, 12.5, Police::Texte, max);
        assert!(coupes.len() > 1 && coupes.concat() == mot, "{coupes:?}");
        assert!(ajuster(&mot, 12.5, Police::Texte, max).ends_with('…'));
        assert_eq!(ajuster("court", 12.5, Police::Texte, max), "court");
    }

    /// La première partie non vide d'un document : le corps d'un texte, la
    /// première feuille d'un classeur (en tableau), la première diapositive
    /// (en largeur, son premier paragraphe en titre).
    #[test]
    fn documents_bureautiques() {
        use office::{Document, Part};
        let para = |t: &str, style| Block::Para { text: t.into(), style };
        let mut texte = Part::text("Corps");
        texte.blocks = vec![para("Rapport", Style::Title), para("", Style::Normal), para("Constat", Style::Heading(1)), para("Point un", Style::List(0)), Block::Table(vec![vec!["A".into(), "B".into()], vec!["1".into(), "2".into()]])];
        let doc = Document { kind: "Word (DOCX)".into(), parts: vec![Part::text("Vide"), texte], ..Default::default() };
        let p = bureautique(&doc);
        assert_eq!((p.forme, p.famille, p.bandeau.as_str()), (Forme::Portrait, Famille::Document, "Word (DOCX)"));
        assert_eq!(p.lignes[0], Ligne::Titre("Rapport".into()));
        assert_eq!(p.lignes[1], Ligne::Intertitre("Constat".into()));
        assert_eq!(p.lignes[2], Ligne::Puce(0, "Point un".into()));
        assert_eq!(p.lignes[3], Ligne::Rangee { cellules: vec!["A".into(), "B".into()], entete: true });

        let mut feuille = Part { title: "Feuil1".into(), kind: PartKind::Sheet { first_row: 0, first_col: 0 }, blocks: vec![Block::Table(vec![vec!["Date".into(), "Montant".into()], vec!["mars".into(), "12".into()]])], hidden: false };
        let classeur = Document { kind: "Excel (XLSX)".into(), parts: vec![feuille.clone()], ..Default::default() };
        let p = bureautique(&classeur);
        assert_eq!((p.famille, p.bandeau.as_str()), (Famille::Tableur, "Excel (XLSX) · Feuil1"));
        assert_eq!(p.lignes.len(), 2);
        feuille.blocks.clear();
        assert_eq!(bureautique(&Document { kind: "Excel (XLSX)".into(), parts: vec![feuille], ..Default::default() }).lignes, vec![Ligne::Note("Feuille vide.".into())]);

        let diapo = |t: &str| Part { title: t.into(), kind: PartKind::Slide, blocks: vec![para("Plan", Style::Normal), para("Contexte", Style::List(0))], hidden: false };
        let pres = Document { kind: "PowerPoint (PPTX)".into(), parts: vec![diapo("Diapositive 1"), diapo("Diapositive 2")], ..Default::default() };
        let p = bureautique(&pres);
        assert_eq!((p.forme, p.famille), (Forme::Paysage, Famille::Presentation));
        assert_eq!(p.bandeau, "PowerPoint (PPTX) · Diapositive 1, 1 sur 2");
        assert_eq!(p.lignes, vec![Ligne::Titre("Plan".into()), Ligne::Puce(0, "Contexte".into())]);
        dessiner(&p);
    }
}


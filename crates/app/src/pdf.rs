//! Écriture d'un PDF simple, pour le rapport d'examen : pages A4, titres,
//! paragraphes renvoyés à la ligne, champs « libellé : valeur », filets, pied
//! de page numéroté, liens qui ouvrent un fichier voisin du PDF.
//!
//! Les polices de l'interface (Atkinson Hyperlegible, texte et chasse fixe)
//! sont intégrées au fichier, et en secours celles d'egui (Ubuntu, Hack, Noto
//! Emoji…) pour les caractères qui leur manquent : le PDF s'affiche partout
//! de même, sans dépendre des polices du poste qui l'ouvre. Chaque police est
//! intégrée entière (TrueType, en CIDFontType2, codage Identity-H), et
//! seulement si elle sert. Une table ToUnicode garde le texte copiable et
//! cherchable. Un caractère qu'aucune police intégrée ne dessine est écrit
//! « [U+XXXX] », et compté (`Pdf::substitutions`) : rien n'est perdu ni
//! remplacé en silence. Les flux sont comprimés (zlib).
//!
//! Un texte peut être un lien vers un fichier, désigné par son chemin relatif
//! au dossier du PDF : chacune de ses lignes devient une annotation « Link »
//! dont l'action « Launch » ouvre ce fichier avec le logiciel associé (celle
//! qu'Acrobat crée pour « Ouvrir un fichier »). Relatif, le lien reste valable
//! si le dossier est déplacé en entier ; le nom est donné en Unicode (`/UF`).
//!
//! Une image (l'aperçu d'un fichier, dans le rapport) est un JPEG intégré tel
//! quel (filtre DCTDecode, couleurs RVB), une seule fois même s'il est placé
//! à plusieurs endroits, dessiné dans un filet gris. Elle se pose dans une
//! colonne à gauche, les champs qui suivent s'écrivant à sa droite
//! (`colonne_champs`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::fmt::Write as _;
use std::io::Write as _;

use ab_glyph::{Font, FontRef};

/// Format A4, en points.
pub const LARGEUR: f32 = 595.28;
pub const HAUTEUR: f32 = 841.89;
const MARGE_G: f32 = 50.0;
const MARGE_D: f32 = 50.0;
const MARGE_H: f32 = 54.0;
/// Bas de la zone de texte : le pied de page est dessous.
const MARGE_B: f32 = 64.0;
/// Largeur de la colonne des libellés d'un champ.
const COLONNE_LIBELLE: f32 = 138.0;
/// Interligne, en multiple de la taille du texte.
const INTERLIGNE: f32 = 1.32;

/// Famille de caractères d'un texte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fonte {
    Texte,
    /// Chasse fixe : empreintes, chemins.
    Code,
}

/// Couleur RVB, composantes de 0 à 1.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Couleur(pub f32, pub f32, pub f32);

impl Couleur {
    pub const NOIR: Couleur = Couleur(0.07, 0.07, 0.07);
    pub const GRIS: Couleur = Couleur(0.36, 0.36, 0.36);
    pub const ALERTE: Couleur = Couleur(0.70, 0.04, 0.04);
    pub const OK: Couleur = Couleur(0.0, 0.40, 0.10);
    pub const TITRE: Couleur = Couleur(0.09, 0.18, 0.36);
    /// Texte d'un lien.
    pub const LIEN: Couleur = Couleur(0.05, 0.27, 0.62);
}

/// Une police intégrable : ses octets, son nom PostScript, et les glyphes
/// employés (avec le caractère que chacun dessine, pour ToUnicode).
struct Police {
    donnees: &'static [u8],
    face: FontRef<'static>,
    nom: &'static str,
    upem: f32,
    /// Police de symboles (pictogrammes) : drapeau « symbolique » du PDF.
    symboles: bool,
    utilises: BTreeMap<u16, char>,
}

/// Polices dans l'ordre où elles sont essayées : les deux de l'interface,
/// puis celles de secours. Indices fixes : 0 texte, 1 chasse fixe.
fn polices() -> Vec<Police> {
    let liste: [(&'static [u8], &'static str, bool); 6] = [
        (crate::theme::POLICE_TEXTE, "AtkinsonHyperlegibleNext-Regular", false),
        (crate::theme::POLICE_CODE, "AtkinsonHyperlegibleMono-Regular", false),
        (epaint_default_fonts::UBUNTU_LIGHT, "Ubuntu-Light", false),
        (epaint_default_fonts::HACK_REGULAR, "Hack-Regular", false),
        (epaint_default_fonts::NOTO_EMOJI_REGULAR, "NotoEmoji-Regular", false),
        (epaint_default_fonts::EMOJI_ICON, "EmojiIconFont", true),
    ];
    liste
        .into_iter()
        .filter_map(|(donnees, nom, symboles)| {
            let face = FontRef::try_from_slice(donnees).ok()?;
            let upem = face.units_per_em().filter(|u| *u > 0.0).unwrap_or(1000.0);
            Some(Police { donnees, face, nom, upem, symboles, utilises: BTreeMap::new() })
        })
        .collect()
}

/// Un caractère placé : sa police, son glyphe, son avance (en em).
#[derive(Clone, Copy, Debug)]
struct Glyphe {
    police: usize,
    gid: u16,
    c: char,
    avance: f32,
}

/// Ce qui est dessiné sur une page ; y : depuis le haut de la page.
enum Trace {
    Texte { x: f32, base: f32, taille: f32, gras: bool, couleur: Couleur, glyphes: Vec<Glyphe> },
    Filet { x1: f32, x2: f32, y: f32, epaisseur: f32, gris: f32 },
    /// Zone cliquable, sans dessin : ouvre `cible`, chemin relatif au dossier
    /// du PDF, composants séparés par « / ».
    Lien { x1: f32, haut: f32, x2: f32, bas: f32, cible: String },
    /// L'image `image` (rang dans `Pdf::images`), dans un filet gris.
    Image { x: f32, haut: f32, largeur: f32, hauteur: f32, image: usize },
}

/// Une image JPEG à intégrer : ses octets et ses dimensions en pixels.
struct ImageJpeg {
    jpeg: Arc<[u8]>,
    largeur: u32,
    hauteur: u32,
}

/// Un document en cours : pages remplies de haut en bas, à la suite.
pub struct Pdf {
    polices: Vec<Police>,
    pages: Vec<Vec<Trace>>,
    /// Images intégrées, chacune une fois.
    images: Vec<ImageJpeg>,
    /// Retrait des champs depuis la marge gauche, et largeur de la colonne de
    /// leurs libellés : toute la largeur par défaut, à droite d'une image
    /// posée à gauche sinon (`colonne_champs`).
    retrait_champs: f32,
    colonne_libelle: f32,
    /// Haut de la prochaine ligne, depuis le haut de la page.
    y: f32,
    /// Caractères écrits « [U+XXXX] », faute de police qui les dessine.
    pub substitutions: usize,
    titre: String,
    pied: String,
}

/// Nombre écrit pour le PDF : deux décimales au plus, sans zéros inutiles.
fn n(x: f32) -> String {
    let s = format!("{x:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.to_string() }
}

/// Octets en chaîne hexadécimale.
fn hex(octets: &[u8]) -> String {
    let mut o = String::with_capacity(2 * octets.len() + 2);
    o.push('<');
    for b in octets {
        let _ = write!(o, "{b:02X}");
    }
    o.push('>');
    o
}

/// Nom de fichier en octets, pour l'entrée `/F` d'une spécification de
/// fichier (lecteurs d'avant PDF 1.7, qui ignorent `/UF`) : en Latin-1, qui
/// coïncide là avec le codage des PDF et celui de Windows, si tous ses
/// caractères y sont ; sinon en UTF-8.
fn octets_de_nom(s: &str) -> Vec<u8> {
    if s.chars().all(|c| (c as u32) < 0x80 || (0xA1..=0xFF).contains(&(c as u32))) {
        s.chars().map(|c| c as u8).collect()
    } else {
        s.as_bytes().to_vec()
    }
}

/// Texte en UTF-16BE, marque d'ordre en tête, en chaîne hexadécimale (dictionnaire Info).
fn utf16_hex(s: &str) -> String {
    let mut o = String::from("<FEFF");
    for u in s.encode_utf16() {
        let _ = write!(o, "{u:04X}");
    }
    o.push('>');
    o
}

/// Une table d'une police TrueType, d'après son répertoire.
fn table<'a>(donnees: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
    let nb = u16::from_be_bytes(donnees.get(4..6)?.try_into().ok()?) as usize;
    for i in 0..nb {
        let e = donnees.get(12 + 16 * i..28 + 16 * i)?;
        if &e[..4] == tag {
            let pos = u32::from_be_bytes(e[8..12].try_into().ok()?) as usize;
            let len = u32::from_be_bytes(e[12..16].try_into().ok()?) as usize;
            return donnees.get(pos..pos.checked_add(len)?);
        }
    }
    None
}

/// Boîte englobante de la police (table « head »), en millièmes d'em.
fn boite(p: &Police) -> [i32; 4] {
    let lire = |h: &[u8], at: usize| h.get(at..at + 2).map_or(0.0, |b| i16::from_be_bytes([b[0], b[1]]) as f32);
    match table(p.donnees, b"head") {
        Some(h) => [36, 38, 40, 42].map(|at| (lire(h, at) * 1000.0 / p.upem).round() as i32),
        None => [-200, -300, 1200, 1000],
    }
}

/// Compression zlib d'un flux (filtre FlateDecode).
fn comprimer(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::with_capacity(data.len() / 2 + 64), flate2::Compression::default());
    // Écriture en mémoire : ne peut pas échouer.
    let _ = z.write_all(data);
    z.finish().unwrap_or_default()
}

/// Caractères coupables en fin de morceau d'un mot trop long (chemins, adresses).
fn coupure(c: char) -> bool {
    matches!(c, '/' | '\\' | '_' | '-' | '.' | ',' | ';' | ':' | '›')
}

impl Pdf {
    /// Document vide ; `titre` : celui des propriétés du fichier ; `pied` :
    /// le texte du pied de chaque page, suivi du numéro de page.
    pub fn nouveau(titre: &str, pied: &str) -> Pdf {
        Pdf {
            polices: polices(),
            pages: vec![Vec::new()],
            images: Vec::new(),
            retrait_champs: 0.0,
            colonne_libelle: COLONNE_LIBELLE,
            y: MARGE_H,
            substitutions: 0,
            titre: titre.to_string(),
            pied: pied.to_string(),
        }
    }

    /// Largeur utile d'une page.
    pub fn largeur_utile() -> f32 {
        LARGEUR - MARGE_G - MARGE_D
    }

    /// Nombre de pages, à ce point.
    #[cfg(test)]
    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    // ------------------------------------------------------------ caractères

    /// Le glyphe d'un caractère : dans la police demandée, sinon dans une de secours.
    fn glyphe(&self, c: char, fonte: Fonte) -> Option<Glyphe> {
        let premiere = if fonte == Fonte::Code { 1 } else { 0 };
        let ordre = std::iter::once(premiere).chain(2..self.polices.len()).chain(std::iter::once(1 - premiere));
        for i in ordre {
            let p = self.polices.get(i)?;
            let g = p.face.glyph_id(c);
            if g.0 != 0 {
                return Some(Glyphe { police: i, gid: g.0, c, avance: p.face.h_advance_unscaled(g) / p.upem });
            }
        }
        None
    }

    /// Les glyphes d'un texte d'une ligne. Tabulation : quatre espaces ;
    /// autres caractères de commande : retirés ; espace d'une autre sorte que
    /// rien ne dessine : espace ordinaire ; autre caractère sans glyphe : « [U+XXXX] ».
    fn glyphes(&mut self, texte: &str, fonte: Fonte) -> Vec<Glyphe> {
        let mut out = Vec::with_capacity(texte.len());
        for c in texte.chars() {
            let c = if c == '\t' { ' ' } else { c };
            if c.is_control() {
                continue;
            }
            if let Some(g) = self.glyphe(c, fonte) {
                out.push(g);
                continue;
            }
            if c.is_whitespace() {
                out.extend(self.glyphe(' ', fonte));
                continue;
            }
            self.substitutions += 1;
            for r in format!("[U+{:04X}]", c as u32).chars() {
                out.extend(self.glyphe(r, fonte));
            }
        }
        out
    }

    /// Lignes d'un paragraphe, à `largeur` points : renvoi à la ligne aux
    /// espaces ; un mot plus long que la ligne est coupé après une barre, un
    /// tiret, un point…, sinon là où il dépasse.
    fn couper(&mut self, texte: &str, fonte: Fonte, taille: f32, largeur: f32) -> Vec<Vec<Glyphe>> {
        let mut lignes = Vec::new();
        for para in texte.split('\n') {
            let gl = self.glyphes(para, fonte);
            let max = largeur / taille;
            let mut ligne: Vec<Glyphe> = Vec::new();
            let mut w = 0.0f32;
            let espace = self.glyphe(' ', fonte);
            let ew = espace.map_or(0.25, |e| e.avance);
            for mot in gl.split(|g| g.c == ' ').filter(|m| !m.is_empty()) {
                let mw: f32 = mot.iter().map(|g| g.avance).sum();
                let sep = if ligne.is_empty() { 0.0 } else { ew };
                if w + sep + mw <= max {
                    if !ligne.is_empty() {
                        ligne.extend(espace);
                    }
                    ligne.extend_from_slice(mot);
                    w += sep + mw;
                    continue;
                }
                if !ligne.is_empty() {
                    lignes.push(std::mem::take(&mut ligne));
                    w = 0.0;
                }
                if mw <= max {
                    ligne.extend_from_slice(mot);
                    w = mw;
                    continue;
                }
                // Mot trop long : en morceaux.
                let mut reste = mot;
                while !reste.is_empty() {
                    let mut acc = 0.0;
                    let mut fin = 0;
                    for g in reste {
                        if acc + g.avance > max && fin > 0 {
                            break;
                        }
                        acc += g.avance;
                        fin += 1;
                    }
                    if fin < reste.len() {
                        // Coupure après le dernier séparateur du morceau, s'il n'est pas trop tôt.
                        if let Some(p) = reste[..fin].iter().rposition(|g| coupure(g.c)).filter(|p| *p + 1 >= fin / 3) {
                            fin = p + 1;
                        }
                        lignes.push(reste[..fin].to_vec());
                        reste = &reste[fin..];
                    } else {
                        ligne = reste.to_vec();
                        w = acc;
                        reste = &[];
                    }
                }
            }
            lignes.push(ligne);
        }
        lignes
    }

    // ------------------------------------------------------------ mise en page

    fn page(&mut self) -> &mut Vec<Trace> {
        if self.pages.is_empty() {
            self.pages.push(Vec::new());
        }
        let last = self.pages.len() - 1;
        &mut self.pages[last]
    }

    /// Page suivante.
    pub fn saut(&mut self) {
        self.pages.push(Vec::new());
        self.y = MARGE_H;
    }

    /// Passe à la page suivante s'il reste moins de `h` points sur celle-ci
    /// (garder un titre avec ce qui le suit).
    pub fn garder(&mut self, h: f32) {
        if self.y + h > HAUTEUR - MARGE_B && self.y > MARGE_H {
            self.saut();
        }
    }

    pub fn espace(&mut self, h: f32) {
        self.y += h;
    }

    /// Une ligne de glyphes à `x`, sur la ligne courante (sans avancer) ;
    /// avec `lien`, la ligne est aussi une zone cliquable qui ouvre ce fichier.
    #[allow(clippy::too_many_arguments)]
    fn poser(&mut self, x: f32, taille: f32, gras: bool, couleur: Couleur, glyphes: Vec<Glyphe>, lien: Option<&str>) {
        if glyphes.is_empty() {
            return;
        }
        let base = self.y + taille * 0.95;
        for g in &glyphes {
            self.polices[g.police].utilises.entry(g.gid).or_insert(g.c);
        }
        if let Some(cible) = lien.filter(|c| !c.is_empty()) {
            // Du haut des capitales au bas des jambages, sur la largeur du texte.
            let largeur: f32 = glyphes.iter().map(|g| g.avance).sum::<f32>() * taille;
            let haut = self.y - 0.5;
            self.page().push(Trace::Lien { x1: x, haut, x2: x + largeur, bas: base + taille * 0.3, cible: cible.to_string() });
        }
        self.page().push(Trace::Texte { x, base, taille, gras, couleur, glyphes });
    }

    /// Paragraphe sur toute la largeur, renvoyé à la ligne et aux pages suivantes.
    pub fn texte(&mut self, texte: &str, fonte: Fonte, taille: f32, gras: bool, couleur: Couleur) {
        self.texte_a(texte, fonte, taille, gras, couleur, 0.0);
    }

    /// Paragraphe en retrait de `retrait` points.
    pub fn texte_a(&mut self, texte: &str, fonte: Fonte, taille: f32, gras: bool, couleur: Couleur, retrait: f32) {
        self.texte_vers(texte, fonte, taille, gras, couleur, retrait, None);
    }

    /// Paragraphe en retrait de `retrait` points ; avec `lien`, chacune de
    /// ses lignes ouvre ce fichier (chemin relatif au dossier du PDF).
    #[allow(clippy::too_many_arguments)]
    fn texte_vers(&mut self, texte: &str, fonte: Fonte, taille: f32, gras: bool, couleur: Couleur, retrait: f32, lien: Option<&str>) {
        let h = taille * INTERLIGNE;
        for l in self.couper(texte, fonte, taille, Self::largeur_utile() - retrait) {
            self.garder(h);
            self.poser(MARGE_G + retrait, taille, gras, couleur, l, lien);
            self.y += h;
        }
    }

    /// Titre du document.
    pub fn titre(&mut self, texte: &str) {
        self.texte(texte, Fonte::Texte, 18.0, true, Couleur::TITRE);
        self.espace(4.0);
    }

    /// Titre de section, souligné d'un filet ; gardé avec ce qui le suit.
    pub fn section(&mut self, texte: &str) {
        self.espace(10.0);
        self.garder(13.0 * INTERLIGNE + 60.0);
        self.texte(texte, Fonte::Texte, 13.0, true, Couleur::TITRE);
        self.filet(0.8, 0.35);
        self.espace(5.0);
    }

    /// Titre d'un élément, gardé avec ses premières lignes ; avec `lien`, un
    /// lien qui ouvre ce fichier (chemin relatif au dossier du PDF), de la
    /// couleur des liens.
    pub fn sous_section_vers(&mut self, texte: &str, lien: Option<&str>) {
        self.espace(7.0);
        self.garder(10.5 * INTERLIGNE + 48.0);
        let couleur = if lien.is_some() { Couleur::LIEN } else { Couleur::NOIR };
        self.texte_vers(texte, Fonte::Texte, 10.5, true, couleur, 0.0, lien);
        self.espace(2.0);
    }

    /// Filet sur toute la largeur, à la hauteur courante.
    pub fn filet(&mut self, epaisseur: f32, gris: f32) {
        let y = self.y + 1.5;
        self.page().push(Trace::Filet { x1: MARGE_G, x2: LARGEUR - MARGE_D, y, epaisseur, gris });
        self.y += 3.0;
    }

    /// Champ : libellé estompé à gauche, valeur renvoyée à la ligne à droite ;
    /// une valeur longue continue sur les pages suivantes.
    pub fn champ(&mut self, libelle: &str, valeur: &str, fonte: Fonte, couleur: Couleur) {
        self.champ_vers(libelle, valeur, fonte, couleur, None);
    }

    /// Champ dont la valeur, avec `lien`, ouvre ce fichier (chemin relatif au
    /// dossier du PDF) : chacune de ses lignes est cliquable.
    pub fn champ_vers(&mut self, libelle: &str, valeur: &str, fonte: Fonte, couleur: Couleur, lien: Option<&str>) {
        let (tl, tv): (f32, f32) = (8.2, if fonte == Fonte::Code { 8.4 } else { 9.0 });
        let h = tv.max(tl) * INTERLIGNE;
        let (x, colonne) = (MARGE_G + self.retrait_champs, self.colonne_libelle);
        let gauche = self.couper(libelle, Fonte::Texte, tl, colonne - 8.0);
        let droite = self.couper(if valeur.is_empty() { "—" } else { valeur }, fonte, tv, Self::largeur_utile() - self.retrait_champs - colonne);
        let nb = gauche.len().max(droite.len());
        let (mut gauche, mut droite) = (gauche.into_iter(), droite.into_iter());
        for _ in 0..nb {
            self.garder(h);
            if let Some(l) = gauche.next() {
                self.poser(x, tl, false, Couleur::GRIS, l, None);
            }
            if let Some(l) = droite.next() {
                self.poser(x + colonne, tv, false, couleur, l, lien);
            }
            self.y += h;
        }
        self.y += 1.5;
    }

    /// Taille où une image de `largeur` × `hauteur` pixels est dessinée, en
    /// points : à 144 pixels par pouce au plus (une petite image n'est pas
    /// agrandie au-delà), dans `max_l` × `max_h` points, proportions gardées.
    pub fn taille_image(largeur: u32, hauteur: u32, max_l: f32, max_h: f32) -> (f32, f32) {
        let (l, h) = (largeur.max(1) as f32 / 2.0, hauteur.max(1) as f32 / 2.0);
        let k = (max_l / l).min(max_h / h).min(1.0);
        (l * k, h * k)
    }

    /// Les champs qui suivent s'écrivent à `retrait` points de la marge
    /// gauche, libellés sur `libelle` points : à droite d'une colonne posée
    /// par `image_a_gauche` ou `note_a_gauche`.
    pub fn colonne_champs(&mut self, retrait: f32, libelle: f32) {
        self.retrait_champs = retrait.clamp(0.0, Self::largeur_utile() / 2.0);
        self.colonne_libelle = libelle.clamp(40.0, Self::largeur_utile() / 2.0);
    }

    /// Les champs reprennent toute la largeur.
    pub fn colonne_pleine(&mut self) {
        self.retrait_champs = 0.0;
        self.colonne_libelle = COLONNE_LIBELLE;
    }

    /// Image JPEG (`largeur` × `hauteur` pixels, couleurs RVB) dans une
    /// colonne à gauche, au plus `max_l` × `max_h` points, en haut de la place
    /// qui reste, sans avancer : les champs qui suivent s'écrivent à sa droite
    /// (`colonne_champs`). Les mêmes octets (`Arc`) placés plusieurs fois ne
    /// sont intégrés qu'une. Rend la page et le bas de l'image, pour
    /// `sous_la_colonne`.
    pub fn image_a_gauche(&mut self, jpeg: Arc<[u8]>, largeur: u32, hauteur: u32, max_l: f32, max_h: f32) -> (usize, f32) {
        let (l, h) = Self::taille_image(largeur, hauteur, max_l, max_h);
        self.garder(h + 4.0);
        let image = match self.images.iter().position(|i| Arc::ptr_eq(&i.jpeg, &jpeg)) {
            Some(i) => i,
            None => {
                self.images.push(ImageJpeg { jpeg, largeur, hauteur });
                self.images.len() - 1
            }
        };
        let haut = self.y + 1.0;
        self.page().push(Trace::Image { x: MARGE_G, haut, largeur: l, hauteur: h, image });
        (self.pages.len() - 1, haut + h + 4.0)
    }

    /// Texte estompé dans la colonne de gauche (un élément sans image), sans
    /// avancer ; rend la page et son bas, comme `image_a_gauche`.
    pub fn note_a_gauche(&mut self, texte: &str, max_l: f32) -> (usize, f32) {
        let taille = 8.2;
        let h = taille * INTERLIGNE;
        let lignes = self.couper(texte, Fonte::Texte, taille, max_l);
        self.garder(h * lignes.len() as f32);
        let debut = self.y;
        for (k, l) in lignes.into_iter().enumerate() {
            self.y = debut + k as f32 * h;
            self.poser(MARGE_G, taille, false, Couleur::GRIS, l, None);
        }
        let bas = self.y + h;
        self.y = debut;
        (self.pages.len() - 1, bas)
    }

    /// Après les champs d'à côté : sous la colonne de gauche si elle descend
    /// plus bas sur la même page, et les champs reprennent toute la largeur.
    pub fn sous_la_colonne(&mut self, (page, bas): (usize, f32)) {
        if self.pages.len() - 1 == page && self.y < bas {
            self.y = bas;
        }
        self.colonne_pleine();
    }

    // ------------------------------------------------------------ écriture

    /// Pied de chaque page : son texte et « page i / n », sous un filet.
    fn pieds(&mut self) {
        let total = self.pages.len();
        for i in 0..total {
            let texte = format!("{} — page {} / {total}", self.pied, i + 1);
            let taille = 7.5;
            let mut lignes = self.couper(&texte, Fonte::Texte, taille, Self::largeur_utile());
            lignes.truncate(2);
            let y0 = HAUTEUR - MARGE_B + 18.0;
            let mut traces = vec![Trace::Filet { x1: MARGE_G, x2: LARGEUR - MARGE_D, y: y0, epaisseur: 0.4, gris: 0.6 }];
            for (k, l) in lignes.into_iter().enumerate() {
                for g in &l {
                    self.polices[g.police].utilises.entry(g.gid).or_insert(g.c);
                }
                traces.push(Trace::Texte { x: MARGE_G, base: y0 + 11.0 + k as f32 * taille * INTERLIGNE, taille, gras: false, couleur: Couleur::GRIS, glyphes: l });
            }
            self.pages[i].extend(traces);
        }
    }

    /// Le contenu d'une page, en opérateurs PDF.
    fn contenu(&self, traces: &[Trace]) -> Vec<u8> {
        let mut o = String::new();
        for t in traces {
            match t {
                Trace::Filet { x1, x2, y, epaisseur, gris } => {
                    let y = HAUTEUR - y;
                    let _ = writeln!(o, "q {g} {g} {g} RG {} w {} {} m {} {} l S Q", n(*epaisseur), n(*x1), n(y), n(*x2), n(y), g = n(*gris));
                }
                Trace::Texte { x, base, taille, gras, couleur, glyphes } => {
                    let Couleur(r, v, b) = *couleur;
                    // Entre q et Q : la graisse (mode de rendu, contour) ne déborde pas sur le texte suivant.
                    let _ = write!(o, "q BT {} {} {} rg ", n(r), n(v), n(b));
                    if *gras {
                        // Graisse simulée : contour du même ton autour du dessin.
                        let _ = write!(o, "{} {} {} RG {} w 2 Tr ", n(r), n(v), n(b), n(taille * 0.035));
                    }
                    let _ = write!(o, "1 0 0 1 {} {} Tm ", n(*x), n(HAUTEUR - base));
                    let mut courante = usize::MAX;
                    let mut hex = String::new();
                    for g in glyphes {
                        if g.police != courante {
                            if !hex.is_empty() {
                                let _ = write!(o, "<{hex}> Tj ");
                                hex.clear();
                            }
                            let _ = write!(o, "/F{} {} Tf ", g.police, n(*taille));
                            courante = g.police;
                        }
                        let _ = write!(hex, "{:04X}", g.gid);
                    }
                    if !hex.is_empty() {
                        let _ = write!(o, "<{hex}> Tj ");
                    }
                    o.push_str("ET Q\n");
                }
                // Une annotation de la page, pas un dessin.
                Trace::Lien { .. } => {}
                Trace::Image { x, haut, largeur, hauteur, image } => {
                    let bas = HAUTEUR - haut - hauteur;
                    let _ = writeln!(o, "q {} 0 0 {} {} {} cm /Im{image} Do Q", n(*largeur), n(*hauteur), n(*x), n(bas));
                    let _ = writeln!(o, "q 0.7 0.7 0.7 RG 0.5 w {} {} {} {} re S Q", n(*x), n(bas), n(*largeur), n(*hauteur));
                }
            }
        }
        o.into_bytes()
    }

    /// Annotation « Link » d'une zone cliquable de la page `page` (numéro
    /// d'objet) : l'action « Launch » ouvre le fichier, désigné par son
    /// chemin relatif au dossier du PDF, dans une nouvelle fenêtre. Pas de
    /// cadre autour du texte.
    fn annotation(page: usize, x1: f32, haut: f32, x2: f32, bas: f32, cible: &str) -> String {
        format!(
            "<< /Type /Annot /Subtype /Link /Rect [{} {} {} {}] /Border [0 0 0] /P {page} 0 R \
             /A << /Type /Action /S /Launch /F << /Type /Filespec /F {} /UF {} >> /NewWindow true >> >>",
            n(x1),
            n(HAUTEUR - bas),
            n(x2),
            n(HAUTEUR - haut),
            hex(&octets_de_nom(cible)),
            utf16_hex(cible)
        )
    }

    /// Table ToUnicode d'une police : glyphe → caractère.
    fn to_unicode(p: &Police) -> Vec<u8> {
        let mut o = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
             /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
        );
        let paires: Vec<(&u16, &char)> = p.utilises.iter().collect();
        for bloc in paires.chunks(100) {
            let _ = writeln!(o, "{} beginbfchar", bloc.len());
            for (gid, c) in bloc {
                let mut u = [0u16; 2];
                let utf16: String = c.encode_utf16(&mut u).iter().map(|x| format!("{x:04X}")).collect();
                let _ = writeln!(o, "<{gid:04X}> <{utf16}>");
            }
            o.push_str("endbfchar\n");
        }
        o.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        o.into_bytes()
    }

    /// Le fichier PDF complet. `cree` : date de création, « AAAAMMJJHHMMSS » en UTC.
    pub fn finir(mut self, cree: &str) -> Vec<u8> {
        self.pieds();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets: Vec<usize> = Vec::new();
        // Numéros des objets : 1 catalogue, 2 arbre des pages, 3 propriétés,
        // puis cinq par police employée, puis un par image, puis deux par
        // page, puis les liens, page après page.
        let employees: Vec<usize> = (0..self.polices.len()).filter(|&i| !self.polices[i].utilises.is_empty()).collect();
        let premiere_police = 4;
        let premiere_image = premiere_police + 5 * employees.len();
        let premiere_page = premiere_image + self.images.len();
        let liens_par_page: Vec<usize> = self.pages.iter().map(|p| p.iter().filter(|t| matches!(t, Trace::Lien { .. })).count()).collect();
        let premier_lien = premiere_page + 2 * self.pages.len();
        let total = premier_lien + liens_par_page.iter().sum::<usize>() - 1;
        let objet = |out: &mut Vec<u8>, offsets: &mut Vec<usize>, num: usize, corps: &[u8]| {
            debug_assert_eq!(offsets.len() + 1, num);
            offsets.push(out.len());
            out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            out.extend_from_slice(corps);
            out.extend_from_slice(b"\nendobj\n");
        };
        let flux = |dict: &str, data: &[u8]| -> Vec<u8> {
            let z = comprimer(data);
            let mut v = format!("<< /Length {} /Filter /FlateDecode{dict} >>\nstream\n", z.len()).into_bytes();
            v.extend_from_slice(&z);
            v.extend_from_slice(b"\nendstream");
            v
        };
        objet(&mut out, &mut offsets, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
        let kids: Vec<String> = (0..self.pages.len()).map(|i| format!("{} 0 R", premiere_page + 2 * i)).collect();
        objet(&mut out, &mut offsets, 2, format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), self.pages.len()).as_bytes());
        let info = format!(
            "<< /Title {} /Producer {} /Creator {} /CreationDate (D:{cree}Z) >>",
            utf16_hex(&self.titre),
            utf16_hex(&format!("OExplore {}", crate::journal::version())),
            utf16_hex("OExplore")
        );
        objet(&mut out, &mut offsets, 3, info.as_bytes());
        let mut polices = String::from("/Font <<");
        for (k, &i) in employees.iter().enumerate() {
            let _ = write!(polices, " /F{i} {} 0 R", premiere_police + 5 * k);
        }
        polices.push_str(" >>");
        // Les ressources d'une page : les polices, et les images qu'elle montre.
        let ressources = |traces: &[Trace]| -> String {
            let mut vues: Vec<usize> = traces.iter().filter_map(|t| if let Trace::Image { image, .. } = t { Some(*image) } else { None }).collect();
            vues.sort_unstable();
            vues.dedup();
            if vues.is_empty() {
                return format!("<< {polices} >>");
            }
            let refs: Vec<String> = vues.iter().map(|i| format!("/Im{i} {} 0 R", premiere_image + i)).collect();
            format!("<< {polices} /XObject << {} >> >>", refs.join(" "))
        };
        for (k, &i) in employees.iter().enumerate() {
            let base = premiere_police + 5 * k;
            let p = &self.polices[i];
            objet(
                &mut out,
                &mut offsets,
                base,
                format!("<< /Type /Font /Subtype /Type0 /BaseFont /{} /Encoding /Identity-H /DescendantFonts [{} 0 R] /ToUnicode {} 0 R >>", p.nom, base + 1, base + 4).as_bytes(),
            );
            let mut w = String::from("[");
            for gid in p.utilises.keys() {
                let a = p.face.h_advance_unscaled(ab_glyph::GlyphId(*gid)) * 1000.0 / p.upem;
                let _ = write!(w, " {gid} [{}]", a.round() as i32);
            }
            w.push_str(" ]");
            objet(
                &mut out,
                &mut offsets,
                base + 1,
                format!(
                    "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
                     /FontDescriptor {} 0 R /DW 1000 /W {w} /CIDToGIDMap /Identity >>",
                    p.nom,
                    base + 2
                )
                .as_bytes(),
            );
            let [x0, y0, x1, y1] = boite(p);
            let asc = (p.face.ascent_unscaled() * 1000.0 / p.upem).round() as i32;
            let desc = (p.face.descent_unscaled() * 1000.0 / p.upem).round() as i32;
            objet(
                &mut out,
                &mut offsets,
                base + 2,
                format!(
                    "<< /Type /FontDescriptor /FontName /{} /Flags {} /FontBBox [{x0} {y0} {x1} {y1}] /ItalicAngle 0 /Ascent {asc} /Descent {desc} \
                     /CapHeight {asc} /StemV 80 /FontFile2 {} 0 R >>",
                    p.nom,
                    if p.symboles { 4 } else { 32 },
                    base + 3
                )
                .as_bytes(),
            );
            objet(&mut out, &mut offsets, base + 3, &flux(&format!(" /Length1 {}", p.donnees.len()), p.donnees));
            objet(&mut out, &mut offsets, base + 4, &flux("", &Self::to_unicode(p)));
        }
        for (k, img) in self.images.iter().enumerate() {
            let mut corps = format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                img.largeur,
                img.hauteur,
                img.jpeg.len()
            )
            .into_bytes();
            corps.extend_from_slice(&img.jpeg);
            corps.extend_from_slice(b"\nendstream");
            objet(&mut out, &mut offsets, premiere_image + k, &corps);
        }
        let mut lien = premier_lien;
        for (i, traces) in self.pages.iter().enumerate() {
            let num = premiere_page + 2 * i;
            let annots = if liens_par_page[i] == 0 {
                String::new()
            } else {
                let refs: Vec<String> = (lien..lien + liens_par_page[i]).map(|a| format!("{a} 0 R")).collect();
                lien += liens_par_page[i];
                format!(" /Annots [{}]", refs.join(" "))
            };
            objet(
                &mut out,
                &mut offsets,
                num,
                format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources {} /Contents {} 0 R{annots} >>", n(LARGEUR), n(HAUTEUR), ressources(traces), num + 1)
                    .as_bytes(),
            );
            objet(&mut out, &mut offsets, num + 1, &flux("", &self.contenu(traces)));
        }
        let mut lien = premier_lien;
        for (i, traces) in self.pages.iter().enumerate() {
            for t in traces {
                if let Trace::Lien { x1, haut, x2, bas, cible } = t {
                    objet(&mut out, &mut offsets, lien, Self::annotation(premiere_page + 2 * i, *x1, *haut, *x2, *bas, cible).as_bytes());
                    lien += 1;
                }
            }
        }
        debug_assert_eq!(offsets.len(), total);
        let empreinte = oexplore_engine::hash::sha256_hex(&out);
        let id = &empreinte[..32];
        let xref = out.len();
        let mut fin = format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1);
        for o in &offsets {
            let _ = writeln!(fin, "{o:010} 00000 n ");
        }
        let _ = write!(fin, "trailer\n<< /Size {} /Root 1 0 R /Info 3 0 R /ID [<{id}> <{id}>] >>\nstartxref\n{xref}\n%%EOF\n", offsets.len() + 1);
        out.extend_from_slice(fin.as_bytes());
        out
    }
}

/// Pour les essais : le fichier qu'ouvre chaque lien d'un PDF écrit ici,
/// d'après le nom Unicode (`/UF`) de son action, dans l'ordre des objets.
#[cfg(test)]
pub fn cibles_des_liens(pdf: &[u8]) -> Vec<String> {
    let texte = String::from_utf8_lossy(pdf);
    texte
        .split("/S /Launch /F << /Type /Filespec /F ")
        .skip(1)
        .map(|x| {
            let uf = x.split("/UF <FEFF").nth(1).and_then(|y| y.split('>').next()).unwrap_or_default();
            let unites: Vec<u16> = (0..uf.len() / 4).map(|i| u16::from_str_radix(&uf[4 * i..4 * i + 4], 16).unwrap()).collect();
            String::from_utf16(&unites).unwrap()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La table de renvois désigne bien le début de chaque objet (positions en octets).
    fn renvois_exacts(pdf: &[u8]) {
        let fin = pdf.windows(10).rposition(|w| w == b"startxref\n").unwrap();
        let xref: usize = std::str::from_utf8(&pdf[fin + 10..]).unwrap().lines().next().unwrap().parse().unwrap();
        assert!(pdf[xref..].starts_with(b"xref\n"));
        let table = std::str::from_utf8(&pdf[xref..]).unwrap();
        let lignes: Vec<&str> = table.lines().collect();
        let nb: usize = lignes[1].split(' ').nth(1).unwrap().parse().unwrap();
        for (i, l) in lignes[3..3 + nb - 1].iter().enumerate() {
            let pos: usize = l[..10].parse().unwrap();
            assert!(pdf[pos..].starts_with(format!("{} 0 obj", i + 1).as_bytes()), "objet {}", i + 1);
        }
    }

    /// Les liens vers des fichiers : une annotation par ligne de texte, sur la
    /// page de cette ligne, dans la zone du texte ; action « Launch » vers le
    /// chemin relatif, en Unicode (`/UF`) et en Latin-1 (`/F`) ; un lien coupé
    /// par un saut de page a une annotation sur chaque page ; la table de
    /// renvois reste exacte.
    #[test]
    fn liens_vers_des_fichiers() {
        let mut d = Pdf::nouveau("t", "p");
        d.sous_section_vers("N° 1 — été.jpg", Some("fichiers/Photos/été.jpg"));
        d.champ_vers("Copie", "fichiers/Photos/été.jpg", Fonte::Code, Couleur::LIEN, Some("fichiers/Photos/été.jpg"));
        d.champ("Sans lien", "texte", Fonte::Texte, Couleur::NOIR);
        // Au bas de la page : un chemin de plusieurs lignes, coupé par le saut de page.
        while d.y < HAUTEUR - MARGE_B - 30.0 {
            d.champ("Remplissage", "x", Fonte::Texte, Couleur::NOIR);
        }
        let long = format!("fichiers/{}/fin (1).txt", ["sous-dossier"; 30].join("/"));
        d.champ_vers("Copie", &long, Fonte::Code, Couleur::LIEN, Some(&long));
        d.sous_section_vers("Dossier", None);
        assert_eq!(d.pages(), 2);
        let traces_lien = |p: &Vec<Trace>| p.iter().filter(|t| matches!(t, Trace::Lien { .. })).count();
        let (p1, p2) = (traces_lien(&d.pages[0]), traces_lien(&d.pages[1]));
        assert!(p1 >= 3 && p2 >= 1, "{p1} lien(s) en page 1, {p2} en page 2");
        for t in d.pages.iter().flatten() {
            if let Trace::Lien { x1, haut, x2, bas, .. } = t {
                assert!(*x1 >= MARGE_G && *x2 <= LARGEUR - MARGE_D + 0.01 && x2 > x1, "{x1} {x2}");
                assert!(*haut >= MARGE_H - 1.0 && *bas <= HAUTEUR - MARGE_B + 10.0 && bas > haut, "{haut} {bas}");
            }
        }
        let pdf = d.finir("20261213172300");
        renvois_exacts(&pdf);
        let texte = String::from_utf8_lossy(&pdf);
        assert_eq!(texte.matches("/Subtype /Link").count(), p1 + p2);
        assert_eq!(texte.matches("/Annots [").count(), 2, "chaque page porte ses liens");
        let cibles = cibles_des_liens(&pdf);
        assert_eq!(cibles.len(), p1 + p2);
        assert_eq!(&cibles[..2], ["fichiers/Photos/été.jpg", "fichiers/Photos/été.jpg"]);
        assert!(cibles[2..].iter().all(|c| *c == long));
        // /F en Latin-1 (« é » = E9) ; parenthèses sans effet dans une chaîne hexadécimale.
        assert!(texte.contains(&format!("/F {}", hex(b"fichiers/Photos/\xE9t\xE9.jpg"))));
        assert!(texte.contains(&format!("/F {}", hex(long.as_bytes()))));
        // Hors du Latin-1 : /F en UTF-8, /UF en UTF-16.
        assert_eq!(octets_de_nom("fichiers/a/Привет.txt"), "fichiers/a/Привет.txt".as_bytes());
        assert_eq!(octets_de_nom("fichiers/a/Œuvre.txt"), "fichiers/a/Œuvre.txt".as_bytes(), "Œ n'est pas en Latin-1");
    }

    /// Une image JPEG dans la colonne de gauche, les champs à sa droite :
    /// intégrée une fois même placée deux fois, sur deux pages ; chaque page ne
    /// cite que les images qu'elle montre ; la table de renvois reste exacte ;
    /// une petite image n'est pas agrandie ; après les champs, la suite passe
    /// sous l'image et reprend toute la largeur.
    #[test]
    fn images_a_gauche_champs_a_droite() {
        let jpeg: Arc<[u8]> = Arc::from(&b"\xFF\xD8 octets d'un JPEG \xFF\xD9"[..]);
        assert_eq!(Pdf::taille_image(100, 50, 400.0, 400.0), (50.0, 25.0), "144 pixels par pouce au plus");
        assert_eq!(Pdf::taille_image(2000, 1000, 300.0, 300.0), (300.0, 150.0));
        let mut d = Pdf::nouveau("t", "p");
        let haut = d.y;
        let colonne = d.image_a_gauche(jpeg.clone(), 640, 480, 160.0, 200.0);
        assert_eq!(d.y, haut, "l'image ne fait pas avancer");
        d.colonne_champs(172.0, 98.0);
        d.champ("État", "Présent", Fonte::Texte, Couleur::NOIR);
        let champs: Vec<f32> = d.pages[0].iter().filter_map(|t| if let Trace::Texte { x, .. } = t { Some(*x) } else { None }).collect();
        assert_eq!(champs, [MARGE_G + 172.0, MARGE_G + 172.0 + 98.0], "libellé et valeur à droite de l'image");
        assert!(matches!(d.pages[0][0], Trace::Image { x, largeur, hauteur, .. } if x == MARGE_G && largeur == 160.0 && hauteur == 120.0));
        d.sous_la_colonne(colonne);
        assert_eq!(d.y, colonne.1, "la suite passe sous l'image");
        d.champ("Pleine largeur", "x", Fonte::Texte, Couleur::NOIR);
        assert!(matches!(d.pages[0].last(), Some(Trace::Texte { x, .. }) if *x == MARGE_G + COLONNE_LIBELLE));
        d.saut();
        let note = d.note_a_gauche("Aucun aperçu", 160.0);
        d.champ("Sans image", "texte", Fonte::Texte, Couleur::NOIR);
        d.sous_la_colonne(note);
        d.saut();
        d.image_a_gauche(jpeg.clone(), 640, 480, 160.0, 200.0);
        assert_eq!(d.pages(), 3);
        let pdf = d.finir("20261216120000");
        renvois_exacts(&pdf);
        let texte = String::from_utf8_lossy(&pdf);
        assert_eq!(texte.matches("/Subtype /Image").count(), 1);
        assert!(texte.contains("/Width 640 /Height 480 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode"));
        assert_eq!(texte.matches("/XObject << /Im0 ").count(), 2, "les deux pages qui la montrent, pas l'autre");
        assert!(pdf.windows(jpeg.len()).any(|w| w == &jpeg[..]));
    }

    /// Flux décomprimés d'un PDF écrit ici, dans l'ordre.
    fn flux(pdf: &[u8]) -> Vec<Vec<u8>> {
        use std::io::Read;
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(p) = pdf[at..].windows(7).position(|w| w == b"stream\n") {
            let debut = at + p + 7;
            let fin = debut + pdf[debut..].windows(10).position(|w| w == b"\nendstream").unwrap();
            let mut d = Vec::new();
            flate2::read::ZlibDecoder::new(&pdf[debut..fin]).read_to_end(&mut d).unwrap();
            out.push(d);
            at = fin + 10;
        }
        out
    }

    #[test]
    fn structure_et_table_de_renvois() {
        let mut d = Pdf::nouveau("Rapport — essai", "Procédure 2026/1");
        d.titre("Rapport d'examen");
        d.section("Preuve");
        d.champ("Chemin", "/mnt/preuves/disque.E01", Fonte::Code, Couleur::NOIR);
        d.texte("Été, cœur, « guillemets » — et l'apostrophe ’.", Fonte::Texte, 9.0, false, Couleur::NOIR);
        let pdf = d.finir("20261213172300");
        assert!(pdf.starts_with(b"%PDF-1.7"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        // Chaque renvoi de la table désigne bien le début de son objet (positions en octets).
        let fin = pdf.windows(10).rposition(|w| w == b"startxref\n").unwrap();
        let xref: usize = std::str::from_utf8(&pdf[fin + 10..]).unwrap().lines().next().unwrap().parse().unwrap();
        assert!(pdf[xref..].starts_with(b"xref\n"));
        let table = std::str::from_utf8(&pdf[xref..]).unwrap();
        let lignes: Vec<&str> = table.lines().collect();
        let nb: usize = lignes[1].split(' ').nth(1).unwrap().parse().unwrap();
        for (i, l) in lignes[3..3 + nb - 1].iter().enumerate() {
            let pos: usize = l[..10].parse().unwrap();
            assert!(pdf[pos..].starts_with(format!("{} 0 obj", i + 1).as_bytes()), "objet {}", i + 1);
        }
        let texte = String::from_utf8_lossy(&pdf);
        // Les deux polices de l'interface sont intégrées ; aucune de secours n'a servi.
        assert!(texte.contains("/BaseFont /AtkinsonHyperlegibleNext-Regular"));
        assert!(texte.contains("/BaseFont /AtkinsonHyperlegibleMono-Regular"));
        assert!(!texte.contains("/BaseFont /NotoEmoji-Regular"));
        // Le texte se retrouve par la table ToUnicode : « œ » (U+0153), « ’ » (U+2019).
        let cmaps: Vec<String> = flux(&pdf).into_iter().map(|f| String::from_utf8_lossy(&f).into_owned()).filter(|f| f.contains("beginbfchar")).collect();
        assert!(cmaps.iter().any(|c| c.contains("<0153>")) && cmaps.iter().any(|c| c.contains("<2019>")), "{cmaps:?}");
    }

    /// La graisse simulée d'un titre ne déborde pas sur le texte qui suit.
    #[test]
    fn graisse_limitee_a_son_texte() {
        let mut d = Pdf::nouveau("t", "p");
        d.titre("Titre");
        d.texte("ordinaire", Fonte::Texte, 9.0, false, Couleur::GRIS);
        let ops = String::from_utf8(d.contenu(&d.pages[0])).unwrap();
        let lignes: Vec<&str> = ops.lines().filter(|l| l.contains(" Tj ")).collect();
        assert_eq!(lignes.len(), 2);
        assert!(lignes[0].starts_with("q BT ") && lignes[0].contains(" 2 Tr ") && lignes[0].ends_with("ET Q"));
        assert!(lignes[1].starts_with("q BT ") && !lignes[1].contains(" Tr ") && lignes[1].ends_with("ET Q"));
    }

    #[test]
    fn caracteres_de_secours_et_substitutions() {
        let mut d = Pdf::nouveau("t", "p");
        // Cyrillique : Ubuntu ; émoji : Noto Emoji ; idéogramme : aucune police, écrit [U+4E2D].
        d.texte("Привет 😀 中", Fonte::Texte, 9.0, false, Couleur::NOIR);
        assert_eq!(d.substitutions, 1);
        let pdf = d.finir("20261213172300");
        let texte = String::from_utf8_lossy(&pdf);
        assert!(texte.contains("/BaseFont /Ubuntu-Light"));
        assert!(texte.contains("/BaseFont /NotoEmoji-Regular"));
        let tout: String = flux(&pdf).into_iter().map(|f| String::from_utf8_lossy(&f).into_owned()).collect();
        assert!(tout.contains("<D83DDE00>"), "émoji en paire de substitution UTF-16");
    }

    #[test]
    fn renvoi_a_la_ligne_et_pages() {
        let mut d = Pdf::nouveau("t", "p");
        // Un chemin sans espace plus long que la ligne : coupé après des barres.
        let chemin = "/".to_string() + &["dossier_assez_long"; 20].join("/");
        let lignes = d.couper(&chemin, Fonte::Code, 9.0, 300.0);
        assert!(lignes.len() > 1);
        for l in &lignes {
            let w: f32 = l.iter().map(|g| g.avance * 9.0).sum();
            assert!(w <= 300.0 + 0.01, "{w}");
        }
        let recompose: String = lignes.iter().flat_map(|l| l.iter().map(|g| g.c)).collect();
        assert_eq!(recompose, chemin, "rien de perdu à la coupure");
        assert!(lignes[..lignes.len() - 1].iter().all(|l| l.last().is_some_and(|g| g.c == '/' || g.c == '_')));
        // Assez de champs pour plusieurs pages ; un saut n'en perd aucun.
        for i in 0..200 {
            d.champ(&format!("Champ {i}"), &format!("valeur {i}"), Fonte::Texte, Couleur::NOIR);
        }
        assert!(d.pages() > 3);
        let pdf = d.finir("20261213172300");
        let tout: String = flux(&pdf).into_iter().map(|f| String::from_utf8_lossy(&f).into_owned()).collect();
        assert!(tout.matches(" Tj ").count() >= 400);
    }
}

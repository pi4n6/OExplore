//! Rapport d'examen : son contenu (`Rapport`) et ses deux formes, une page
//! HTML autonome (sans script ni ressource extérieure, imprimable) et un PDF
//! (`crate::pdf`). Seuls les éléments balisés y figurent, rangés par balise.
//! Le dossier du rapport, la copie des fichiers balisés et la fenêtre qui le
//! demande sont dans `rapport`.
//!
//! Tout texte venu de la preuve (noms, chemins, métadonnées) est échappé dans
//! la page HTML, et écrit tel quel, comme du texte, dans le PDF.
//!
//! Dans les deux formes, le titre de chaque élément copié et le chemin de sa
//! copie sont des liens relatifs vers la copie, dans le dossier du rapport :
//! un clic l'ouvre (lien ordinaire dans la page HTML ; dans le PDF, action
//! « Launch », voir `crate::pdf`).
//!
//! Chaque élément y est présenté sur deux colonnes : à gauche l'image de son
//! aperçu, celle du panneau Aperçu (`Apercu`), ou pourquoi il n'en a pas ; à
//! droite ses informations. L'image est en JPEG, inscrite dans la page HTML
//! elle-même (adresse « data: », la page reste d'un seul tenant) et intégrée
//! au PDF.

use std::fmt::Write as _;
use std::sync::Arc;

use oexplore_engine::catalog::fmt_size;
use oexplore_engine::hash::Hashes;
use oexplore_engine::Evidence;

use crate::pdf::{Couleur, Fonte, Pdf};
use crate::support::Support;

/// Titre de tout rapport.
pub fn titre() -> &'static str {
    tr!("Rapport d'examen", "Examination report")
}

/// Première lettre en majuscule.
pub fn capitale(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// Échappe un texte pour HTML : les noms de fichiers viennent de la preuve.
pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Chemin relatif d'une copie, prêt pour un lien (`href`) : chaque octet hors
/// des caractères sûrs est encodé (%XX), les « / » sont gardés. Un nom tiré de
/// la preuve (« # », « ? », « % », espaces) désigne ainsi toujours son fichier.
pub fn lien(rel: &str) -> String {
    let mut o = String::with_capacity(rel.len());
    for b in rel.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

/// Bilan d'une vérification d'intégrité propre au format, en une phrase.
pub fn integrity_summary(checks: &[oexplore_engine::source::Check]) -> String {
    use oexplore_engine::source::Outcome;
    let ok = checks.iter().filter(|c| c.outcome == Outcome::Conforme).count();
    let bad = checks.iter().filter(|c| c.outcome == Outcome::Differente).count();
    let skipped = checks.len() - ok - bad;
    trf!("{ok} contrôle(s) conforme(s), {bad} DIFFÉRENT(S), {skipped} non vérifié(s)", "{ok} check(s) valid, {bad} DIFFERENT, {skipped} not verified").replace(tr!(", 0 DIFFÉRENT(S)", ", 0 DIFFERENT"), tr!(", aucun écart", ", no discrepancy"))
}

/// Verdict de comparaison entre empreintes calculées et stockées.
pub fn hash_verdicts(ev: &Evidence, h: &Hashes) -> Vec<(String, bool)> {
    ev.stored_hashes
        .iter()
        .filter_map(|s| {
            let computed = match s.algorithm.as_str() {
                "MD5" => &h.md5,
                "SHA1" => &h.sha1,
                "SHA256" => &h.sha256,
                _ => return None,
            };
            Some((s.algorithm.clone(), computed.eq_ignore_ascii_case(&s.hex)))
        })
        .collect()
}

// ------------------------------------------------------------------ contenu

/// Ton d'une valeur : ordinaire, alarme (rouge), vérifiée (vert).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ton {
    Normal,
    Alerte,
    Ok,
}

/// Une ligne « libellé : valeur ».
#[derive(Clone, Debug, PartialEq)]
pub struct Champ {
    pub libelle: String,
    pub valeur: String,
    pub ton: Ton,
    /// En chasse fixe : empreintes, positions.
    pub mono: bool,
    /// La valeur est le chemin d'une copie, relatif au dossier du rapport :
    /// un lien qui l'ouvre, dans la page HTML comme dans le PDF.
    pub lien: bool,
}

impl Champ {
    pub fn new(libelle: impl Into<String>, valeur: impl Into<String>) -> Champ {
        Champ { libelle: libelle.into(), valeur: valeur.into(), ton: Ton::Normal, mono: false, lien: false }
    }

    pub fn mono(libelle: impl Into<String>, valeur: impl Into<String>) -> Champ {
        Champ { mono: true, ..Champ::new(libelle, valeur) }
    }

    pub fn ton(self, ton: Ton) -> Champ {
        Champ { ton, ..self }
    }
}

/// L'image de l'aperçu d'un fichier, tel que le montre le panneau Aperçu :
/// un JPEG (couleurs RVB), et ses dimensions en pixels.
#[derive(Clone)]
pub struct Apercu {
    pub jpeg: Arc<[u8]>,
    pub largeur: u32,
    pub hauteur: u32,
}

impl std::fmt::Debug for Apercu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Apercu({} × {}, {} octets)", self.largeur, self.hauteur, self.jpeg.len())
    }
}

impl Apercu {
    /// L'aperçu en JPEG, posé sur du blanc (une image transparente reste
    /// lisible, à l'écran comme à l'impression) ; `qualite` de 1 à 100.
    pub fn depuis(img: &eframe::egui::ColorImage, qualite: u8) -> Option<Apercu> {
        use image::ImageEncoder;
        let [l, h] = img.size;
        if l == 0 || h == 0 || img.pixels.len() != l * h {
            return None;
        }
        let mut rvb = Vec::with_capacity(l * h * 3);
        for c in &img.pixels {
            // Couleurs prémultipliées : le blanc s'ajoute à proportion de la transparence.
            let fond = 255 - c.a();
            rvb.extend([c.r().saturating_add(fond), c.g().saturating_add(fond), c.b().saturating_add(fond)]);
        }
        let mut jpeg = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, qualite.clamp(1, 100)).write_image(&rvb, l as u32, h as u32, image::ExtendedColorType::Rgb8).ok()?;
        Some(Apercu { jpeg: jpeg.into(), largeur: l as u32, hauteur: h as u32 })
    }
}

/// Base64 (RFC 4648), pour une adresse « data: ».
fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(octets.len().div_ceil(3) * 4);
    for bloc in octets.chunks(3) {
        let b = [bloc[0], *bloc.get(1).unwrap_or(&0), *bloc.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= bloc.len() {
                o.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// Ce que montre la colonne de gauche d'un élément.
#[derive(Clone, Debug)]
pub enum Vignette {
    /// L'image de son aperçu.
    Image(Arc<Apercu>),
    /// Pas d'image : pourquoi, en quelques mots.
    Texte(String),
}

/// Un élément balisé.
#[derive(Clone, Debug)]
pub struct Entree {
    /// Rang dans le rapport, de 1 à N, tous éléments confondus.
    pub numero: usize,
    pub nom: String,
    /// Chemin de sa copie, relatif au dossier du rapport (« / » entre les
    /// noms) : son titre est un lien qui l'ouvre. Aucun pour un dossier ou
    /// une copie impossible.
    pub lien: Option<String>,
    /// La colonne de gauche : l'image de son aperçu, ou pourquoi il n'en a pas.
    pub vignette: Vignette,
    pub champs: Vec<Champ>,
}

impl Entree {
    /// « N° 3 — photo.jpg ».
    pub fn titre(&self) -> String {
        trf!("N° {} — {}", "No. {} — {}", self.numero, self.nom)
    }
}

/// Les éléments d'une balise, dans l'ordre du rapport.
#[derive(Clone, Debug)]
pub struct Groupe {
    pub balise: String,
    pub entrees: Vec<Entree>,
}

/// Tout ce que dit le rapport, avant sa mise en forme.
#[derive(Clone, Debug, Default)]
pub struct Rapport {
    /// Sous le titre : la preuve.
    pub sous_titre: String,
    /// Éléments balisés, chacun compté une fois : un élément qui porte
    /// plusieurs balises a une entrée sous chacune.
    pub distincts: usize,
    /// Procédure, affaire, date, logiciel.
    pub identification: Vec<Champ>,
    pub preuve: Vec<Champ>,
    /// Le dernier traitement de chaque sorte, et ceux qui n'ont pas été faits.
    pub traitements: Vec<Champ>,
    /// Ce qui précède la liste des éléments : nombre, classement, dossier des copies.
    pub presentation: Vec<String>,
    pub groupes: Vec<Groupe>,
    pub notes: Vec<String>,
    /// Pied des pages du PDF.
    pub pied: String,
}

/// Texte de remplacement de l'image d'un aperçu (page HTML).
fn libelle_apercu() -> &'static str {
    tr!("Aperçu", "Preview")
}

fn titre_traitements() -> &'static str {
    tr!("Traitements effectués", "Processing carried out")
}

/// Ce que le rapport dit des traitements : pour chaque sorte, le dernier, avec sa
/// portée, ses dates et la façon dont il a fini (un traitement arrêté ou
/// interrompu n'a que des résultats partiels : dit en alerte) ; puis les sortes
/// de traitements qui n'ont pas été faites, pour que leur absence se voie, à
/// part celles que la preuve ne permet pas (`quoi` : ce qui est analysé).
pub fn champs_traitements(runs: &crate::affaire::Runs, quoi: Support) -> Vec<Champ> {
    use crate::affaire::Kind;
    let nom = |k: Kind| if k == Kind::ImageHash { quoi.empreintes().to_lowercase() } else { k.label().to_string() };
    let mut v = Vec::new();
    for k in Kind::ALL {
        let Some(r) = runs.get(k) else { continue };
        // État écrit dans la langue de l'interface du moment, gardé tel quel dans une affaire.
        let entier = matches!(r.etat.as_str(), "terminé" | "finished");
        let quand = match &r.fin {
            Some(f) => trf!("du {} au {}", "from {} to {}", crate::app::when(&r.debut), crate::app::when(f)),
            None => trf!("lancé le {}", "started on {}", crate::app::when(&r.debut)),
        };
        let mut texte = trf!("{} ; portée : {} ; {quand}", "{}; scope: {}; {quand}", capitale(&r.etat), r.portee);
        if !r.details.is_empty() {
            texte.push_str(&format!("\n{}", r.details));
        }
        v.push(Champ::new(capitale(&nom(k)), texte).ton(if entier { Ton::Normal } else { Ton::Alerte }));
    }
    // Mode logique : ni support brut à hacher, ni espace libre à balayer.
    let sans_objet = |k: Kind| quoi == Support::Dossier && matches!(k, Kind::ImageHash | Kind::Carving);
    let absents = |objet: bool| Kind::ALL.into_iter().filter(|&k| k != Kind::Tags && runs.get(k).is_none() && sans_objet(k) != objet).map(nom).collect::<Vec<_>>().join(", ");
    let (non_faits, impossibles) = (absents(true), absents(false));
    if !non_faits.is_empty() {
        v.push(Champ::new(tr!("Non effectués", "Not carried out"), non_faits));
    }
    if !impossibles.is_empty() {
        v.push(Champ::new(tr!("Sans objet", "Not applicable"), trf!("{impossibles} : le dossier est lu par le système (mode logique), sans support brut", "{impossibles}: the folder is read by the system (logical mode), without a raw medium")));
    }
    v
}

/// Ce que le rapport dit de la preuve : format, taille, disque, empreintes et
/// leur vérification, intégrité du format, secteurs illisibles. Son nom est
/// sous le titre du rapport ; le dossier du poste d'examen où elle se trouve
/// n'apporte rien au lecteur : il n'est dit nulle part, pas même dans les
/// métadonnées qui citent ses fichiers (segments, extents d'un disque virtuel).
pub fn champs_preuve(ev: &Evidence, image_hash: Option<&Hashes>, integrity: Option<&[oexplore_engine::source::Check]>, horloge: &crate::dates::Horloge) -> Vec<Champ> {
    let (libelle, taille) = crate::support::taille(ev);
    let mut v = vec![
        Champ::new("Format", ev.format.label()),
        Champ::new(libelle, trf!("{} ({taille} octets)", "{} ({taille} bytes)", fmt_size(taille))),
    ];
    // Un dossier n'a pas de partitions.
    if !ev.is_folder() {
        v.push(Champ::new(tr!("Partitionnement", "Partitioning"), ev.scheme.label()));
    }
    v.push(Champ::new(tr!("Fuseau horaire", "Time zone"), trf!("{} (base IANA {})", "{} (IANA database {})", capitale(&horloge.resume()), crate::dates::version_base())));
    // Secteur, géométrie CHS, type de support : ce que la preuve dit du disque.
    for (k, val) in ev.disk.rows(ev.source.len()) {
        v.push(Champ::new(k, val));
    }
    let dossiers = dossiers_du_poste(ev);
    for (k, val) in &ev.meta {
        let val = dossiers.iter().fold(val.clone(), |v, d| v.replace(d.as_str(), ""));
        let ton = if k == tr!("Attention", "Warning") || k == tr!("Erreurs d'acquisition", "Acquisition errors") { Ton::Alerte } else { Ton::Normal };
        v.push(Champ::new(k.clone(), val).ton(ton));
    }
    for h in &ev.stored_hashes {
        v.push(Champ::mono(trf!("Empreinte stockée {}", "Stored hash {}", h.algorithm), h.hex.clone()));
    }
    match image_hash {
        Some(h) => {
            v.push(Champ::mono(tr!("MD5 calculé", "MD5 computed"), h.md5.clone()));
            v.push(Champ::mono(tr!("SHA-1 calculé", "SHA-1 computed"), h.sha1.clone()));
            v.push(Champ::mono(tr!("SHA-256 calculé", "SHA-256 computed"), h.sha256.clone()));
            if !h.complete() {
                v.push(Champ::new(tr!("Empreintes", "Hashes"), trf!("INCOMPLÈTES : {} octet(s) non lus", "INCOMPLETE: {} byte(s) not read", h.missing)).ton(Ton::Alerte));
            }
            for (algo, ok) in hash_verdicts(ev, h) {
                let texte = if ok { tr!("conforme à l'empreinte stockée", "matches the stored hash") } else { tr!("DIFFÉRENTE de l'empreinte stockée", "DIFFERENT from the stored hash") };
                v.push(Champ::new(trf!("Vérification {algo}", "{algo} verification"), texte).ton(if ok { Ton::Ok } else { Ton::Alerte }));
            }
        }
        // Mode logique : rien à hacher d'un bloc, le rapport le dit aux traitements « Sans objet ».
        None if ev.is_logical() => {}
        None => v.push(Champ::new(tr!("Empreintes calculées", "Computed hashes"), tr!("non calculées pendant la session", "not computed during the session"))),
    }
    match (integrity, &ev.verifier) {
        (Some(checks), _) => {
            let bad = checks.iter().any(|x| x.outcome == oexplore_engine::source::Outcome::Differente);
            v.push(Champ::new(tr!("Vérification du format", "Format verification"), integrity_summary(checks)).ton(if bad { Ton::Alerte } else { Ton::Ok }));
            for x in checks {
                let (ton, verdict) = match &x.outcome {
                    oexplore_engine::source::Outcome::Conforme => (Ton::Ok, trf!("conforme ({})", "valid ({})", x.computed)),
                    oexplore_engine::source::Outcome::Differente => (Ton::Alerte, trf!("DIFFÉRENT : stocké {}, calculé {}", "DIFFERENT: stored {}, computed {}", x.expected, x.computed)),
                    oexplore_engine::source::Outcome::NonVerifiable(why) => (Ton::Normal, trf!("non vérifié : {why}", "not verified: {why}")),
                };
                v.push(Champ { mono: true, ..Champ::new(format!("{} — {}", x.subject, x.method), verdict).ton(ton) });
            }
        }
        (None, Some(_)) => v.push(Champ::new(tr!("Vérification du format", "Format verification"), tr!("non faite pendant la session (Traitements > Empreintes de l'image entière)", "not done during the session (Processing > Whole image hashes)"))),
        (None, None) => {}
    }
    let errors = ev.source.read_errors();
    if errors > 0 {
        let list: Vec<String> = ev.source.bad_sectors().iter().take(200).map(|s| s.to_string()).collect();
        v.push(Champ::new(tr!("Secteurs illisibles", "Unreadable sectors"), trf!("{errors}, lus comme des zéros : {}", "{errors}, read as zeros: {}", list.join(", "))).ton(Ton::Alerte));
    }
    v
}

/// Dossiers du poste d'examen où sont les fichiers d'une image, séparateur
/// final compris, du plus long au plus court. Aucun pour un disque ou un
/// dossier lu en direct : leur chemin est leur nom.
fn dossiers_du_poste(ev: &Evidence) -> Vec<String> {
    if ev.is_live() {
        return Vec::new();
    }
    let mut d: Vec<String> = ev
        .files()
        .iter()
        .filter_map(|f| f.parent())
        // La racine seule (« / », « C:\ ») n'est pas un dossier à taire.
        .filter(|p| p.components().any(|c| matches!(c, std::path::Component::Normal(_))))
        .map(|p| p.display().to_string())
        .map(|p| if p.ends_with(['/', '\\']) { p } else { format!("{p}{}", std::path::MAIN_SEPARATOR) })
        .collect();
    d.sort_by_key(|p| std::cmp::Reverse(p.len()));
    d.dedup();
    d
}

// ------------------------------------------------------------------ HTML

/// Un élément sur deux colonnes : à gauche son aperçu (ou pourquoi il n'en
/// a pas), à droite ses champs.
fn element_html(o: &mut String, vignette: &Vignette, champs: &[Champ]) {
    o.push_str("<table class=\"disposition\"><tr><td class=\"vignette\">");
    match vignette {
        Vignette::Image(a) => {
            let _ = write!(
                o,
                "<img class=\"apercu\" alt=\"{}\" width=\"{}\" height=\"{}\" src=\"data:image/jpeg;base64,{}\">",
                esc(libelle_apercu()),
                a.largeur,
                a.hauteur,
                base64(&a.jpeg)
            );
        }
        Vignette::Texte(t) => {
            let _ = write!(o, "<span class=\"sans\">{}</span>", esc(t));
        }
    }
    o.push_str("</td><td class=\"infos\">");
    champs_html(o, champs);
    o.push_str("</td></tr></table>");
}

fn champs_html(o: &mut String, champs: &[Champ]) {
    o.push_str("<table>");
    for c in champs {
        let class = match (c.ton, c.mono) {
            (Ton::Alerte, true) => " class=\"alerte mono\"",
            (Ton::Alerte, false) => " class=\"alerte\"",
            (Ton::Ok, true) => " class=\"ok mono\"",
            (Ton::Ok, false) => " class=\"ok\"",
            (Ton::Normal, true) => " class=\"mono\"",
            (Ton::Normal, false) => "",
        };
        let valeur = if c.lien {
            format!("<a href=\"{}\">{}</a>", esc(&lien(&c.valeur)), esc(&c.valeur))
        } else if c.valeur.is_empty() {
            "—".to_string()
        } else {
            esc(&c.valeur).replace('\n', "<br>")
        };
        let _ = write!(o, "<tr><th>{}</th><td{class}>{valeur}</td></tr>", esc(&c.libelle));
    }
    o.push_str("</table>");
}

/// Le rapport en une page HTML autonome. Les copies sont des liens relatifs :
/// la page s'ouvre depuis le dossier du rapport.
pub fn html(r: &Rapport) -> String {
    let mut o = String::new();
    let _ = trm!(write!(
        o,
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>{} — {}</title><style>\
         body{{font-family:system-ui,sans-serif;margin:2em auto;color:#111;max-width:1100px;padding:0 1em}}\
         h1{{font-size:1.6em;color:#17305c;margin-bottom:.1em}}.sous{{color:#555;margin-top:0}}\
         h2{{font-size:1.2em;margin-top:2em;border-bottom:1px solid #999;color:#17305c}}h3{{font-size:1em;margin:1.4em 0 .3em}}\
         table{{border-collapse:collapse;width:100%;font-size:.88em}}th,td{{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}}\
         th{{background:#f0f0f0;width:13em;font-weight:normal;color:#444}}.mono{{font-family:ui-monospace,monospace;word-break:break-all}}\
         .alerte{{color:#a00;font-weight:bold}}.ok{{color:#060}}.element{{margin-bottom:1.2em}}.notes{{font-size:.85em;color:#444}}\
         .disposition{{font-size:inherit}}.disposition>tbody>tr>td{{border:none;padding:0;vertical-align:top}}.disposition>tbody>tr>td.vignette{{width:270px;padding-right:14px}}.apercu{{display:block;width:auto;height:auto;max-width:260px;max-height:340px;border:1px solid #bbb;background:#fff}}.sans{{color:#777;font-size:.85em}}\
         @media print{{.element{{break-inside:avoid}}h2{{break-after:avoid}}a{{color:inherit}}}}</style></head><body>", "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{} — {}</title><style>body{{font-family:system-ui,sans-serif;margin:2em auto;color:#111;max-width:1100px;padding:0 1em}}h1{{font-size:1.6em;color:#17305c;margin-bottom:.1em}}.sous{{color:#555;margin-top:0}}h2{{font-size:1.2em;margin-top:2em;border-bottom:1px solid #999;color:#17305c}}h3{{font-size:1em;margin:1.4em 0 .3em}}table{{border-collapse:collapse;width:100%;font-size:.88em}}th,td{{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}}th{{background:#f0f0f0;width:13em;font-weight:normal;color:#444}}.mono{{font-family:ui-monospace,monospace;word-break:break-all}}.alerte{{color:#a00;font-weight:bold}}.ok{{color:#060}}.element{{margin-bottom:1.2em}}.notes{{font-size:.85em;color:#444}}.disposition{{font-size:inherit}}.disposition>tbody>tr>td{{border:none;padding:0;vertical-align:top}}.disposition>tbody>tr>td.vignette{{width:270px;padding-right:14px}}.apercu{{display:block;width:auto;height:auto;max-width:260px;max-height:340px;border:1px solid #bbb;background:#fff}}.sans{{color:#777;font-size:.85em}}@media print{{.element{{break-inside:avoid}}h2{{break-after:avoid}}a{{color:inherit}}}}</style></head><body>",
        esc(titre()),
        esc(&r.sous_titre)
    ));
    let _ = write!(o, "<h1>{}</h1><p class=\"sous\">{}</p>", esc(titre()), esc(&r.sous_titre));
    champs_html(&mut o, &r.identification);
    o.push_str(tr!("<h2>Preuve examinée</h2>", "<h2>Evidence examined</h2>"));
    champs_html(&mut o, &r.preuve);
    if !r.traitements.is_empty() {
        let _ = write!(o, "<h2>{}</h2>", esc(titre_traitements()));
        champs_html(&mut o, &r.traitements);
    }
    let _ = trm!(write!(o, "<h2>Éléments balisés ({})</h2>", "<h2>Tagged items ({})</h2>", r.distincts));
    for p in &r.presentation {
        let _ = write!(o, "<p>{}</p>", esc(p));
    }
    if !r.groupes.is_empty() {
        o.push_str(tr!("<table><tr><th>Balise</th><td><b>Éléments</b></td></tr>", "<table><tr><th>Tag</th><td><b>Items</b></td></tr>"));
        for (i, g) in r.groupes.iter().enumerate() {
            let _ = write!(o, "<tr><th><a href=\"#balise-{}\">{}</a></th><td>{}</td></tr>", i + 1, esc(&g.balise), g.entrees.len());
        }
        o.push_str("</table>");
    }
    for (i, g) in r.groupes.iter().enumerate() {
        let _ = trm!(write!(o, "<h2 id=\"balise-{}\">Balise « {} » — {} élément(s)</h2>", "<h2 id=\"balise-{}\">Tag “{}” — {} item(s)</h2>", i + 1, esc(&g.balise), g.entrees.len()));
        for e in &g.entrees {
            match &e.lien {
                Some(l) => {
                    let _ = write!(o, "<div class=\"element\"><h3><a href=\"{}\">{}</a></h3>", esc(&lien(l)), esc(&e.titre()));
                }
                None => {
                    let _ = write!(o, "<div class=\"element\"><h3>{}</h3>", esc(&e.titre()));
                }
            }
            element_html(&mut o, &e.vignette, &e.champs);
            o.push_str("</div>");
        }
    }
    o.push_str("<h2>Notes</h2><div class=\"notes\">");
    for n in &r.notes {
        let _ = write!(o, "<p>{}</p>", esc(n));
    }
    o.push_str("</div></body></html>\n");
    o
}

// ------------------------------------------------------------------ PDF

fn champs_pdf(d: &mut Pdf, champs: &[Champ]) {
    for c in champs {
        let couleur = match c.ton {
            Ton::Normal if c.lien => Couleur::LIEN,
            Ton::Normal => Couleur::NOIR,
            Ton::Alerte => Couleur::ALERTE,
            Ton::Ok => Couleur::OK,
        };
        let lien = c.lien.then_some(c.valeur.as_str());
        d.champ_vers(&c.libelle, &c.valeur, if c.mono || c.lien { Fonte::Code } else { Fonte::Texte }, couleur, lien);
    }
}

/// Colonne de l'aperçu dans le PDF : largeur et hauteur au plus, en points ;
/// les champs commencent à `RETRAIT_CHAMPS` de la marge, libellés sur
/// `LIBELLES_A_DROITE`.
const LARGEUR_APERCU: f32 = 160.0;
const HAUTEUR_APERCU: f32 = 220.0;
const RETRAIT_CHAMPS: f32 = 174.0;
const LIBELLES_A_DROITE: f32 = 100.0;

/// Le rapport en PDF ; `cree` : « AAAAMMJJHHMMSS » en UTC. Rend aussi le
/// nombre de caractères écrits « [U+XXXX] » faute de police (dit dans les notes).
pub fn pdf(r: &Rapport, cree: &str) -> (Vec<u8>, usize) {
    let mut d = Pdf::nouveau(&format!("{TITRE} — {}", r.sous_titre, TITRE = titre()), &r.pied);
    d.titre(titre());
    d.texte(&r.sous_titre, Fonte::Texte, 10.5, false, Couleur::GRIS);
    d.espace(8.0);
    champs_pdf(&mut d, &r.identification);
    d.section(tr!("Preuve examinée", "Evidence examined"));
    champs_pdf(&mut d, &r.preuve);
    if !r.traitements.is_empty() {
        d.section(titre_traitements());
        champs_pdf(&mut d, &r.traitements);
    }
    d.section(&trf!("Éléments balisés ({})", "Tagged items ({})", r.distincts));
    for p in &r.presentation {
        d.texte(p, Fonte::Texte, 9.0, false, Couleur::NOIR);
        d.espace(3.0);
    }
    if !r.groupes.is_empty() {
        d.espace(3.0);
        for g in &r.groupes {
            d.champ(&g.balise, &trf!("{} élément(s)", "{} item(s)", g.entrees.len()), Fonte::Texte, Couleur::NOIR);
        }
    }
    for g in &r.groupes {
        d.section(&trf!("Balise « {} » — {} élément(s)", "Tag “{}” — {} item(s)", g.balise, g.entrees.len()));
        for (i, e) in g.entrees.iter().enumerate() {
            if i > 0 {
                d.espace(2.0);
                d.filet(0.3, 0.8);
            }
            // Le titre reste sur la page de l'aperçu qui le suit.
            if let Vignette::Image(a) = &e.vignette {
                let (_, h) = Pdf::taille_image(a.largeur, a.hauteur, LARGEUR_APERCU, HAUTEUR_APERCU);
                d.garder(h + 36.0);
            }
            d.sous_section_vers(&e.titre(), e.lien.as_deref());
            // Deux colonnes : l'aperçu à gauche, les champs à droite.
            let colonne = match &e.vignette {
                Vignette::Image(a) => d.image_a_gauche(a.jpeg.clone(), a.largeur, a.hauteur, LARGEUR_APERCU, HAUTEUR_APERCU),
                Vignette::Texte(t) => d.note_a_gauche(t, LARGEUR_APERCU),
            };
            d.colonne_champs(RETRAIT_CHAMPS, LIBELLES_A_DROITE);
            champs_pdf(&mut d, &e.champs);
            d.sous_la_colonne(colonne);
        }
    }
    d.section("Notes");
    for n in &r.notes {
        d.texte(n, Fonte::Texte, 8.5, false, Couleur::GRIS);
        d.espace(3.0);
    }
    let subs = d.substitutions;
    if subs > 0 {
        d.texte(
            &trf!(
                "{subs} caractère(s) qu'aucune police intégrée à ce PDF ne dessine (écritures non latines, par exemple) y sont écrits sous la forme [U+XXXX], \
                 leur numéro Unicode. La version HTML du rapport les montre tels quels.", "{subs} character(s) that no font embedded in this PDF draws (non-Latin scripts, for example) are written there in the form [U+XXXX], their Unicode number. The HTML version of the report shows them as they are."
            ),
            Fonte::Texte,
            8.5,
            false,
            Couleur::ALERTE,
        );
    }
    (d.finir(cree), subs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Point 15 de la revue du 27 décembre : le rapport dit quels traitements ont
    /// été faits, sur quoi, et s'ils sont allés au bout ; ceux qui manquent aussi.
    #[test]
    fn traitements_effectues_au_rapport() {
        use crate::affaire::{Kind, Run, Runs};
        let mut runs = Runs::default();
        let run = |etat: &str, details: &str| Run { debut: "2026-12-27T10:00:00Z".into(), fin: Some("2026-12-27T10:05:00Z".into()), portee: "toute l'image".into(), details: details.into(), etat: etat.into(), job: 0 };
        *runs.slot(Kind::Hashes) = Some(run("terminé", ""));
        *runs.slot(Kind::Carving) = Some(run(crate::affaire::cancelled(), "alignement de 512 octets"));
        let v = champs_traitements(&runs, Support::Image);
        assert_eq!(v.iter().map(|c| (c.libelle.as_str(), c.ton)).collect::<Vec<_>>(), [("Empreintes des fichiers", Ton::Normal), ("Carving", Ton::Alerte), ("Non effectués", Ton::Normal)]);
        assert!(v[0].valeur.starts_with("Terminé ; portée : toute l'image ; du "), "{}", v[0].valeur);
        assert!(v[1].valeur.starts_with("Arrêté à la demande (résultats partiels)") && v[1].valeur.ends_with("\nalignement de 512 octets"), "{}", v[1].valeur);
        assert!(v[2].valeur.contains("entropie") && !v[2].valeur.contains("carving") && !v[2].valeur.contains("balises"), "{}", v[2].valeur);
        // Un dossier en mode logique : ce qui n'a pas pu être fait n'est pas « non effectué ».
        runs.slot(Kind::Carving).take();
        let d = champs_traitements(&runs, Support::Dossier);
        assert_eq!(d.iter().map(|c| c.libelle.as_str()).collect::<Vec<_>>(), ["Empreintes des fichiers", "Non effectués", "Sans objet"]);
        assert!(!d[1].valeur.contains("carving") && !d[1].valeur.contains("image") && d[2].valeur.starts_with("empreintes de l'image, carving : "), "{d:?}");
        assert!(champs_traitements(&runs, Support::Disque)[1].valeur.contains("empreintes du disque"));
        let r = Rapport { traitements: v, ..Rapport::default() };
        let h = html(&r);
        assert!(h.contains("<h2>Traitements effectués</h2>") && h.contains("<td class=\"alerte\">Arrêté à la demande"), "{h}");
        assert!(!html(&Rapport::default()).contains("Traitements effectués"));
        assert!(pdf(&r, "20261227100000").0.len() > pdf(&Rapport::default(), "20261227100000").0.len());
    }

    #[test]
    fn base64_rfc4648() {
        for (entree, attendu) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(entree.as_bytes()), attendu);
        }
        assert_eq!(base64(&[0xFB, 0xFF, 0xBF]), "+/+/");
    }

    /// L'aperçu d'un élément : un JPEG posé sur du blanc, inscrit dans la page
    /// HTML (adresse « data: ») et intégré une seule fois au PDF, même quand
    /// l'élément figure sous deux balises.
    #[test]
    fn apercu_dans_les_deux_formes() {
        use eframe::egui::{Color32, ColorImage};
        // Moitié rouge opaque, moitié transparente : le blanc paraît dessous.
        let mut img = ColorImage::new([40, 20], vec![Color32::TRANSPARENT; 800]);
        for y in 0..20 {
            for x in 0..20 {
                img.pixels[y * 40 + x] = Color32::from_rgb(200, 0, 0);
            }
        }
        let a = Arc::new(Apercu::depuis(&img, 90).expect("JPEG"));
        assert_eq!((a.largeur, a.hauteur), (40, 20));
        assert!(a.jpeg.starts_with(&[0xFF, 0xD8]) && a.jpeg.ends_with(&[0xFF, 0xD9]));
        let relu = image::load_from_memory(&a.jpeg).unwrap().to_rgb8();
        let (rouge, blanc) = (relu.get_pixel(5, 10).0, relu.get_pixel(35, 10).0);
        assert!(rouge[0] > 150 && rouge[1] < 60, "{rouge:?}");
        assert!(blanc.iter().all(|&c| c > 235), "{blanc:?}");
        let entree = |numero| Entree { numero, nom: "photo.png".into(), lien: None, vignette: Vignette::Image(a.clone()), champs: vec![Champ::new("État", "Alloué")] };
        let r = Rapport {
            distincts: 1,
            groupes: vec![Groupe { balise: "A".into(), entrees: vec![entree(1)] }, Groupe { balise: "B".into(), entrees: vec![entree(2)] }],
            ..Rapport::default()
        };
        let h = html(&r);
        assert_eq!(h.matches("<img class=\"apercu\"").count(), 2, "sous chacune des deux balises");
        // Deux colonnes : l'aperçu à gauche, les champs à droite.
        assert_eq!(h.matches("<table class=\"disposition\"><tr><td class=\"vignette\"><img class=\"apercu\"").count(), 2);
        assert!(h.contains("\"></td><td class=\"infos\"><table><tr><th>État</th><td>Alloué</td></tr></table></td></tr></table>"), "{h}");
        assert!(h.contains(&format!("src=\"data:image/jpeg;base64,{}\"", base64(&a.jpeg))));
        assert!(h.contains("<h2>Éléments balisés (1)</h2>"));
        let (pdf, _) = pdf(&r, "20261216120000");
        let texte = String::from_utf8_lossy(&pdf);
        assert_eq!(texte.matches("/Subtype /Image").count(), 1, "le même aperçu, intégré une fois");
        assert!(texte.contains("/Filter /DCTDecode") && texte.contains("/Width 40 /Height 20"));
        assert_eq!(texte.matches("/Im0 Do").count(), 0, "le contenu des pages est comprimé");
        assert!(pdf.windows(a.jpeg.len()).any(|w| w == &a.jpeg[..]), "le JPEG est intégré tel quel");
    }

    #[test]
    fn noms_pieges_echappes() {
        assert_eq!(esc("<script>alert('x')</script>&"), "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;");
    }

    #[test]
    fn liens_vers_les_copies() {
        assert_eq!(lien("fichiers/Photos/été #1?.jpg"), "fichiers/Photos/%C3%A9t%C3%A9%20%231%3F.jpg");
        assert_eq!(lien("fichiers/a/100%.txt"), "fichiers/a/100%25.txt");
        let r = Rapport {
            sous_titre: "disque.E01".into(),
            groupes: vec![Groupe {
                balise: "<b>".into(),
                entrees: vec![Entree {
                    numero: 1,
                    nom: "x<y>.jpg".into(),
                    lien: Some("fichiers/_b_/x_y_.jpg".into()),
                    vignette: Vignette::Texte("Pas d'aperçu <ici>".into()),
                    champs: vec![Champ { lien: true, ..Champ::new("Copie", "fichiers/_b_/x_y_.jpg") }],
                }],
            }],
            ..Rapport::default()
        };
        let h = html(&r);
        assert!(h.contains("<a href=\"fichiers/_b_/x_y_.jpg\">"));
        // Le titre de l'élément aussi mène à sa copie.
        assert!(h.contains("<h3><a href=\"fichiers/_b_/x_y_.jpg\">N° 1 — x&lt;y&gt;.jpg</a></h3>"), "{h}");
        assert!(h.contains("Balise « &lt;b&gt; »"));
        // Sans image : pourquoi, dans la colonne de gauche, échappé.
        assert!(h.contains("<td class=\"vignette\"><span class=\"sans\">Pas d&#39;aperçu &lt;ici&gt;</span></td>"), "{h}");
        assert!(!h.contains("<script"));
        // Sans copie (dossier, échec), le titre n'est pas un lien.
        let mut r = r;
        r.groupes[0].entrees[0].lien = None;
        assert!(html(&r).contains("<h3>N° 1 — x&lt;y&gt;.jpg</h3>"));
    }
}

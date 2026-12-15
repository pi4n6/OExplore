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

use std::fmt::Write as _;

use oexplore_engine::catalog::fmt_size;
use oexplore_engine::hash::Hashes;
use oexplore_engine::Evidence;

use crate::pdf::{Couleur, Fonte, Pdf};

/// Titre de tout rapport.
pub fn titre() -> &'static str {
    tr!("Rapport d'examen", "Examination report")
}

/// Première lettre en majuscule.
fn capitale(s: &str) -> String {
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
    /// Procédure, affaire, date, logiciel.
    pub identification: Vec<Champ>,
    pub preuve: Vec<Champ>,
    /// Ce qui précède la liste des éléments : nombre, classement, dossier des copies.
    pub presentation: Vec<String>,
    pub groupes: Vec<Groupe>,
    pub notes: Vec<String>,
    /// Pied des pages du PDF.
    pub pied: String,
}

impl Rapport {
    pub fn elements(&self) -> usize {
        self.groupes.iter().map(|g| g.entrees.len()).sum()
    }
}

/// Ce que le rapport dit de la preuve : chemin, format, taille, disque,
/// empreintes et leur vérification, intégrité du format, secteurs illisibles.
pub fn champs_preuve(ev: &Evidence, image_hash: Option<&Hashes>, integrity: Option<&[oexplore_engine::source::Check]>, horloge: &crate::dates::Horloge) -> Vec<Champ> {
    let mut v = vec![
        Champ::mono(tr!("Chemin", "Path"), ev.path.display().to_string()),
        Champ::new("Format", ev.format.label()),
        Champ::new(tr!("Taille", "Size"), trf!("{} ({} octets)", "{} ({} bytes)", fmt_size(ev.source.len()), ev.source.len())),
        Champ::new(tr!("Partitionnement", "Partitioning"), ev.scheme.label()),
        Champ::new(tr!("Fuseau horaire", "Time zone"), trf!("{} (base IANA {})", "{} (IANA database {})", capitale(&horloge.resume()), crate::dates::version_base())),
    ];
    // Secteur, géométrie CHS, type de support : ce que la preuve dit du disque.
    for (k, val) in ev.disk.rows(ev.source.len()) {
        v.push(Champ::new(k, val));
    }
    for (k, val) in &ev.meta {
        let ton = if k == tr!("Attention", "Warning") || k == tr!("Erreurs d'acquisition", "Acquisition errors") { Ton::Alerte } else { Ton::Normal };
        v.push(Champ::new(k.clone(), val.clone()).ton(ton));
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

// ------------------------------------------------------------------ HTML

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
         @media print{{.element{{break-inside:avoid}}h2{{break-after:avoid}}a{{color:inherit}}}}</style></head><body>", "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{} — {}</title><style>body{{font-family:system-ui,sans-serif;margin:2em auto;color:#111;max-width:1100px;padding:0 1em}}h1{{font-size:1.6em;color:#17305c;margin-bottom:.1em}}.sous{{color:#555;margin-top:0}}h2{{font-size:1.2em;margin-top:2em;border-bottom:1px solid #999;color:#17305c}}h3{{font-size:1em;margin:1.4em 0 .3em}}table{{border-collapse:collapse;width:100%;font-size:.88em}}th,td{{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}}th{{background:#f0f0f0;width:13em;font-weight:normal;color:#444}}.mono{{font-family:ui-monospace,monospace;word-break:break-all}}.alerte{{color:#a00;font-weight:bold}}.ok{{color:#060}}.element{{margin-bottom:1.2em}}.notes{{font-size:.85em;color:#444}}@media print{{.element{{break-inside:avoid}}h2{{break-after:avoid}}a{{color:inherit}}}}</style></head><body>",
        esc(titre()),
        esc(&r.sous_titre)
    ));
    let _ = write!(o, "<h1>{}</h1><p class=\"sous\">{}</p>", esc(titre()), esc(&r.sous_titre));
    champs_html(&mut o, &r.identification);
    o.push_str(tr!("<h2>Preuve examinée</h2>", "<h2>Evidence examined</h2>"));
    champs_html(&mut o, &r.preuve);
    let _ = trm!(write!(o, "<h2>Éléments balisés ({})</h2>", "<h2>Tagged items ({})</h2>", r.elements()));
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
            champs_html(&mut o, &e.champs);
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
    d.section(&trf!("Éléments balisés ({})", "Tagged items ({})", r.elements()));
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
            d.sous_section_vers(&e.titre(), e.lien.as_deref());
            champs_pdf(&mut d, &e.champs);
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
        assert!(!h.contains("<script"));
        // Sans copie (dossier, échec), le titre n'est pas un lien.
        let mut r = r;
        r.groupes[0].entrees[0].lien = None;
        assert!(html(&r).contains("<h3>N° 1 — x&lt;y&gt;.jpg</h3>"));
    }
}

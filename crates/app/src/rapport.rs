//! Menu Fichier > « Rapport d'examen… » : la fenêtre qui le demande, et le
//! traitement qui l'écrit.
//!
//! Le rapport est un dossier, créé à l'emplacement choisi sous le nom du
//! rapport. Il réunit le rapport lui-même, en PDF ou en HTML, et le dossier
//! « fichiers » où sont copiés les fichiers balisés, un sous-dossier par
//! balise ; dans le rapport, le titre de chaque fichier et le chemin de sa
//! copie sont des liens qui ouvrent la copie. Seuls les éléments balisés
//! figurent au rapport ; ils y sont rangés
//! par balise (dans l'ordre du menu Balises), puis, dans une même balise, par
//! date de création, à défaut par date de modification, et à défaut par ordre
//! alphabétique du nom. Un élément qui porte plusieurs balises figure sous
//! chacune d'elles (et son fichier est copié dans le sous-dossier de chacune).
//!
//! Chaque fichier qui a un aperçu y est montré par son image, celle du panneau
//! Aperçu (`thumbs::image_apercu`), faite pendant le traitement.
//!
//! Rien n'est jamais écrasé : le dossier du rapport ne doit pas exister, et la
//! garde du support examiné refuse tout emplacement sur la preuve.

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};

use oexplore_engine::catalog::{fmt_size, Node, Status};
use oexplore_engine::container::Passwords;
use oexplore_engine::hash::Hashes;
use oexplore_engine::Evidence;

use crate::jobs::{csv_dates, image_offset, place_of, safe_name, Bus, Finish, Job, Key, Msg};
use crate::media::MediaServer;
use crate::report::{Apercu, Champ, Entree, Groupe, Rapport, Ton, Vignette};
use crate::theme::Palette;
use crate::thumbs::ThumbKind;

/// Plus grand côté de l'image d'un aperçu, en pixels (une page dessinée et
/// une planche de scènes ont leur propre taille).
const COTE_APERCU: u32 = 512;
/// Qualité du JPEG d'un aperçu.
const QUALITE_APERCU: u8 = 85;

/// Dossier des copies, dans le dossier du rapport.
pub fn dossier_fichiers() -> &'static str {
    tr!("fichiers", "files")
}

/// Forme du rapport.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Format {
    #[default]
    Pdf,
    Html,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Format::Pdf => "pdf",
            Format::Html => "html",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Format::Pdf => "PDF",
            Format::Html => "HTML",
        }
    }
}

/// Ce qui est gardé d'un lancement à l'autre : le dernier emplacement et la
/// dernière forme choisis (les numéros de procédure et d'affaire, eux, ne
/// valent que pour la session).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub emplacement: String,
    pub html: bool,
}

/// Ce que la fenêtre demande, une fois tout vérifié.
#[derive(Clone, Debug)]
pub struct Demande {
    pub procedure: String,
    pub affaire: String,
    /// Le dossier du rapport : emplacement choisi / nom.
    pub dossier: PathBuf,
    pub nom: String,
    pub format: Format,
}

impl Demande {
    /// Le fichier du rapport, dans son dossier.
    pub fn fichier(&self) -> PathBuf {
        self.dossier.join(format!("{}.{}", self.nom, self.format.extension()))
    }
}

/// Emplacement tel qu'il est saisi ou collé : sans espaces autour, ni les
/// guillemets que met « Copier en tant que chemin d'accès » de Windows.
pub fn emplacement_saisi(texte: &str) -> PathBuf {
    let t = texte.trim();
    let t = t.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(t).trim();
    PathBuf::from(t)
}

/// Le nom du rapport, s'il peut servir tel quel de nom de dossier et de
/// fichier sur tous les systèmes ; sinon, pourquoi.
pub fn nom_valide(nom: &str) -> Result<(), String> {
    if nom.trim().is_empty() {
        return Err(tr!("Donnez un nom au rapport.", "Give the report a name.").into());
    }
    if nom != nom.trim() {
        return Err(tr!("Le nom ne doit commencer ni finir par une espace.", "The name must neither start nor end with a space.").into());
    }
    if let Some(c) = nom.chars().find(|c| c.is_control() || "/\\:*?\"<>|".contains(*c)) {
        let c = if c.is_control() { tr!("un caractère de commande", "a control character").to_string() } else { trf!("« {c} »", "“{c}”") };
        return Err(trf!("Le nom ne peut pas contenir {c} (ni / \\ : * ? \" < > |).", "The name cannot contain {c} (nor / \\ : * ? \" < > |)."));
    }
    if safe_name(nom) != nom {
        return Err(tr!("Ce nom n'est pas permis par tous les systèmes (nom réservé de Windows, point final, ou trop long).", "This name is not allowed by all systems (Windows reserved name, final period, or too long).").into());
    }
    if nom.len() + 6 > 200 {
        return Err(tr!("Le nom est trop long.", "The name is too long.").into());
    }
    Ok(())
}

/// Vérifie la demande : emplacement existant, nom permis, dossier du rapport
/// pas encore là, emplacement hors de la preuve. Rend le dossier à créer.
pub fn verifier(emplacement: &str, nom: &str) -> Result<PathBuf, String> {
    let lieu = emplacement_saisi(emplacement);
    if lieu.as_os_str().is_empty() {
        return Err(tr!("Choisissez où enregistrer le rapport (bouton « Parcourir… », ou collez un chemin).", "Choose where to save the report (“Browse…” button, or paste a path).").into());
    }
    if !lieu.is_absolute() {
        return Err(tr!("Donnez le chemin complet du dossier où enregistrer le rapport.", "Give the full path of the folder where to save the report.").into());
    }
    if !lieu.is_dir() {
        return Err(trf!("Dossier introuvable : {}.", "Folder not found: {}.", lieu.display()));
    }
    nom_valide(nom)?;
    let dossier = lieu.join(nom);
    if dossier.symlink_metadata().is_ok() {
        return Err(trf!("{} existe déjà : choisissez un autre nom (rien n'est jamais écrasé).", "{} already exists: choose another name (nothing is ever overwritten).", dossier.display()));
    }
    if let Some(refus) = crate::garde::refus(&dossier) {
        return Err(trf!("Emplacement refusé : {refus}", "Location refused: {refus}"));
    }
    Ok(dossier)
}

/// Fenêtre « Rapport d'examen ».
#[derive(Default)]
pub struct Fenetre {
    pub open: bool,
    pub procedure: String,
    pub affaire: String,
    pub emplacement: String,
    pub nom: String,
    pub format: Format,
    /// Dernière vérification : (emplacement, nom) vérifiés, et ce qu'elle a donné.
    verifie: Option<(String, String, Result<PathBuf, String>)>,
}

impl Fenetre {
    /// Ouvre la fenêtre. Les champs déjà remplis pendant la session restent ;
    /// sinon l'emplacement et la forme reprennent ceux du dernier rapport, et
    /// le nom la date du jour.
    pub fn ouvrir(&mut self, prefs: &Preferences) {
        if !self.open {
            if self.emplacement.is_empty() {
                self.emplacement = prefs.emplacement.clone();
                self.format = if prefs.html { Format::Html } else { Format::Pdf };
            }
            if self.nom.is_empty() {
                let jour: String = crate::journal::now_iso().chars().take(10).filter(char::is_ascii_digit).collect();
                self.nom = trf!("rapport_{jour}", "report_{jour}");
            }
        }
        self.verifie = None;
        self.open = true;
    }

    fn verification(&mut self) -> Result<PathBuf, String> {
        let a_jour = self.verifie.as_ref().is_some_and(|(e, n, _)| *e == self.emplacement && *n == self.nom);
        if !a_jour {
            self.verifie = Some((self.emplacement.clone(), self.nom.clone(), verifier(&self.emplacement, &self.nom)));
        }
        self.verifie.as_ref().map_or_else(|| Err(String::new()), |v| v.2.clone())
    }

    /// Dessine la fenêtre ; rend la demande quand « Créer le rapport » est
    /// cliqué et que tout est en ordre. `elements`, `balises` : ce qui est
    /// balisé dans la preuve ouverte ; `multiples` : les éléments qui portent
    /// plusieurs balises ; `occupe` : pourquoi un traitement ne peut pas être
    /// lancé maintenant (un autre est en cours).
    pub fn ui(&mut self, ctx: &egui::Context, elements: usize, balises: usize, multiples: usize, occupe: Option<&str>, pal: &Palette) -> Option<Demande> {
        if !self.open {
            return None;
        }
        let (mut open, mut creer, mut annuler, mut parcourir) = (true, false, false, false);
        let verif = self.verification();
        egui::Window::new(tr!("Rapport d'examen", "Examination report")).open(&mut open).collapsible(false).resizable(false).default_width(560.0).show(ctx, |ui| {
            egui::Grid::new("rapport_champs").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(tr!("N° de procédure", "Procedure no."));
                ui.add(egui::TextEdit::singleline(&mut self.procedure).desired_width(360.0).hint_text(tr!("texte libre", "free text")));
                ui.end_row();
                ui.label(tr!("N° de l'affaire", "Case no."));
                ui.add(egui::TextEdit::singleline(&mut self.affaire).desired_width(360.0).hint_text(tr!("texte libre", "free text")));
                ui.end_row();
                ui.label(tr!("Enregistrer dans", "Save in"));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.emplacement).desired_width(270.0).hint_text(tr!("chemin du dossier", "folder path")))
                        .on_hover_text(tr!("Dossier où le rapport est créé ; un chemin peut être collé ici.", "Folder where the report is created; a path can be pasted here."));
                    parcourir = ui.button(tr!("Parcourir…", "Browse…")).clicked();
                });
                ui.end_row();
                ui.label(tr!("Nom du rapport", "Report name"));
                ui.add(egui::TextEdit::singleline(&mut self.nom).desired_width(360.0))
                    .on_hover_text(tr!("Nom du dossier du rapport, et du rapport qu'il contient.", "Name of the report folder, and of the report it contains."));
                ui.end_row();
                ui.label("Format");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.format, Format::Pdf, "PDF");
                    ui.radio_value(&mut self.format, Format::Html, "HTML");
                });
                ui.end_row();
            });
            ui.add_space(6.0);
            let weak = |ui: &mut egui::Ui, t: String| {
                ui.add(egui::Label::new(RichText::new(t).small().color(pal.weak)).wrap());
            };
            if elements == 0 {
                ui.colored_label(pal.deleted, tr!("Aucun élément balisé : le rapport ne contient que les éléments balisés (clic droit > Baliser, ou menu Balises).", "No tagged item: the report only contains tagged items (right-click > Tag, or Tags menu)."));
            } else {
                ui.label(trf!(
                    "{elements} élément(s) balisé(s), sous {balises} balise(s) : seuls eux figurent au rapport, rangés par balise, puis par date de création, \
                     à défaut de modification, à défaut par nom, chacun avec l'image de son aperçu. Leurs fichiers sont copiés avec le rapport.", "{elements} tagged item(s), under {balises} tag(s): only they appear in the report, grouped by tag, then by creation date, failing that by modification date, failing that by name, each with the image of its preview. Their files are copied with the report."
                ));
                if multiples > 0 {
                    weak(ui, trf!(
                        "{multiples} élément(s) portent plusieurs balises : chacun figure sous chacune d'elles, et son fichier est copié dans le sous-dossier de chacune.", "{multiples} item(s) bear several tags: each appears under each of them, and its file is copied into the subfolder of each."
                    ));
                }
            }
            match &verif {
                Ok(dossier) => {
                    weak(
                        ui,
                        trf!(
                            "Sera créé : {sep}{}{sep}  ├ {}.{}{sep}  └ {DOSSIER_FICHIERS}{}<balise>{}…", "Will be created: {sep}{}{sep}  ├ {}.{}{sep}  └ {DOSSIER_FICHIERS}{}<tag>{}…",
                            dossier.display(),
                            self.nom,
                            self.format.extension(),
                            std::path::MAIN_SEPARATOR,
                            std::path::MAIN_SEPARATOR,
                            sep = "\n", DOSSIER_FICHIERS = dossier_fichiers()
                        ),
                    );
                }
                Err(e) => {
                    ui.colored_label(pal.deleted, e);
                }
            }
            if let Some(raison) = occupe {
                ui.colored_label(ui.visuals().warn_fg_color, raison);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                creer = ui
                    .add_enabled(verif.is_ok() && elements > 0 && occupe.is_none(), egui::Button::new(trf!("Créer le rapport ({})", "Create the report ({})", self.format.label())))
                    .on_disabled_hover_text(if elements == 0 { tr!("Aucun élément balisé", "No tagged item") } else { tr!("Voir le message ci-dessus", "See the message above") })
                    .clicked();
                annuler = ui.button(tr!("Annuler", "Cancel")).clicked();
            });
        });
        if parcourir {
            let mut d = rfd::FileDialog::new().set_title(tr!("Dossier où enregistrer le rapport", "Folder where to save the report"));
            let lieu = emplacement_saisi(&self.emplacement);
            if lieu.is_dir() {
                d = d.set_directory(&lieu);
            }
            if let Some(dir) = d.pick_folder() {
                self.emplacement = dir.display().to_string();
            }
            self.verifie = None;
        }
        if !open || annuler {
            self.open = false;
            return None;
        }
        if !creer {
            return None;
        }
        // Vérifié de nouveau au clic : le dossier a pu apparaître entre-temps.
        self.verifie = None;
        let dossier = self.verification().ok()?;
        self.open = false;
        Some(Demande {
            procedure: self.procedure.trim().to_string(),
            affaire: self.affaire.trim().to_string(),
            dossier,
            nom: self.nom.clone(),
            format: self.format,
        })
    }

    /// Ce qui est gardé d'un lancement à l'autre.
    pub fn preferences(&self) -> Preferences {
        Preferences { emplacement: emplacement_saisi(&self.emplacement).display().to_string(), html: self.format == Format::Html }
    }
}

// ------------------------------------------------------------------ éléments

/// Un élément balisé sous l'une de ses balises, avec ce que l'interface en
/// sait. Un élément qui porte plusieurs balises a un `Element` pour chacune.
#[derive(Clone, Debug)]
pub struct Element {
    pub key: Key,
    pub balise: String,
    /// Toutes les balises que porte l'élément, `balise` comprise, dans
    /// l'ordre du menu Balises : citées au rapport quand il en porte plusieurs.
    pub balises: Vec<String>,
    /// Type reconnu par sa signature.
    pub type_nom: String,
    /// Jeu d'empreintes où il figure : (à signaler ?, texte).
    pub jeu: Option<(bool, String)>,
    /// Sorte d'aperçu attendue d'après son type (`thumbs::kind_for`) ;
    /// `None` : le panneau Aperçu n'en montre pas d'image (dossier,
    /// programme…), le rapport non plus.
    pub apercu: Option<ThumbKind>,
}

/// Lettres sans accents, en minuscules : l'ordre alphabétique d'un nom.
fn cle_alpha(nom: &str) -> String {
    let mut o = String::with_capacity(nom.len());
    for c in nom.chars().flat_map(char::to_lowercase) {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => o.push('a'),
            'ç' | 'ć' | 'č' => o.push('c'),
            'ď' | 'đ' => o.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' | 'ě' => o.push('e'),
            'ì' | 'í' | 'î' | 'ï' | 'ī' | 'į' => o.push('i'),
            'ñ' | 'ń' | 'ň' => o.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => o.push('o'),
            'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'ų' => o.push('u'),
            'ý' | 'ÿ' => o.push('y'),
            'ś' | 'š' | 'ş' => o.push('s'),
            'ź' | 'ż' | 'ž' => o.push('z'),
            'ł' => o.push('l'),
            'ř' => o.push('r'),
            'ť' | 'ţ' => o.push('t'),
            'œ' => o.push_str("oe"),
            'æ' => o.push_str("ae"),
            'ß' => o.push_str("ss"),
            c => o.push(c),
        }
    }
    o
}

/// La date qui range un élément dans sa balise : création, sinon modification.
fn date_de_rang(n: &Node) -> Option<(i64, u32)> {
    n.stamp(0).or_else(|| n.stamp(1)).map(|s| (s.secs, s.nanos))
}

/// Range les éléments : par balise (ordre du menu Balises), puis par date de
/// création, à défaut de modification, de la plus ancienne à la plus
/// récente ; les éléments sans aucune de ces dates viennent ensuite, par ordre
/// alphabétique du nom (sans tenir compte des accents ni des majuscules).
/// Égalités départagées par le nom, puis le chemin. Une date à l'heure locale
/// du poste d'origine (FAT, ZIP) est rangée telle qu'écrite.
pub fn ranger(ev: &Evidence, elements: &mut [Element]) {
    let node = |k: Key| ev.volumes.get(k.0 as usize).and_then(|v| v.catalog.nodes.get(k.1 as usize));
    elements.sort_by_cached_key(|e| {
        let n = node(e.key);
        let date = n.and_then(date_de_rang);
        let nom = n.map(|n| cle_alpha(&n.name)).unwrap_or_default();
        let chemin = ev.volumes.get(e.key.0 as usize).filter(|_| n.is_some()).map(|v| v.catalog.path(e.key.1)).unwrap_or_default();
        (e.balise.clone(), date.is_none(), date, nom, chemin, e.key)
    });
}

/// Ce qu'il faut de la session pour écrire le rapport.
pub struct Contexte {
    pub image_hash: Option<Hashes>,
    pub integrity: Option<Vec<oexplore_engine::source::Check>>,
    /// Le dernier traitement de chaque sorte (ceux d'une affaire rechargée compris).
    pub runs: crate::affaire::Runs,
    pub horloge: crate::dates::Horloge,
    /// Pour l'image des aperçus, comme les vignettes : mots de passe des
    /// archives de la session, service de diffusion (ffmpeg), scènes d'une
    /// planche vidéo (0 : une seule image).
    pub passwords: Passwords,
    pub media: Option<Arc<MediaServer>>,
    pub scenes: u32,
}

/// L'image de l'aperçu d'un fichier, telle que la montre le panneau Aperçu
/// (et sa vignette) ; `None` si rien ne peut en être montré. Un décodeur qui
/// échoue sur un fichier piégé ne fait que priver l'élément de son aperçu.
fn faire_apercu(ev: &Arc<Evidence>, key: Key, kind: ThumbKind, ctx: &Contexte) -> Option<Arc<Apercu>> {
    let img = catch_unwind(AssertUnwindSafe(|| crate::thumbs::image_apercu(ev, key, kind, &ctx.passwords, ctx.media.as_deref(), ctx.scenes, COTE_APERCU))).ok().flatten()?;
    Apercu::depuis(&img, QUALITE_APERCU).map(Arc::new)
}

/// Ce que la copie d'un élément a donné.
enum Copie {
    /// Chemin relatif au dossier du rapport (séparé par « / »), empreintes.
    Faite(String, Hashes),
    Echec(String),
    /// Un dossier : il figure au rapport, son contenu n'est pas copié.
    Dossier,
}

/// Le contenu du rapport, d'après les éléments rangés, leurs copies et les
/// images de leurs aperçus (par élément ; `None` : aperçu impossible).
fn composer(ev: &Evidence, demande: &Demande, ctx: &Contexte, elements: &[Element], copies: &[Copie], apercus: &HashMap<Key, Option<Arc<Apercu>>>, etabli: &str) -> Rapport {
    let identification = vec![
        Champ::new(tr!("N° de procédure", "Procedure no."), demande.procedure.clone()),
        Champ::new(tr!("N° de l'affaire", "Case no."), demande.affaire.clone()),
        Champ::new(tr!("Rapport établi le", "Report drawn up on"), crate::app::when(etabli)),
        Champ::new(tr!("Logiciel", "Software"), format!("OExplore {}", crate::journal::version())),
    ];
    let mut groupes: Vec<Groupe> = Vec::new();
    let (mut faites, mut echecs, mut incompletes) = (0usize, 0usize, 0usize);
    for (i, (e, copie)) in elements.iter().zip(copies).enumerate() {
        let Some(vol) = ev.volumes.get(e.key.0 as usize).filter(|v| (e.key.1 as usize) < v.catalog.nodes.len()) else { continue };
        let n = vol.node(e.key.1);
        let (ou, nom) = crate::support::situation(vol);
        let mut champs = vec![Champ::new(ou, nom), Champ::mono(tr!("Chemin dans la preuve", "Path in the evidence"), vol.catalog.path(e.key.1))];
        if e.balises.len() > 1 {
            champs.push(Champ::new(tr!("Balises", "Tags"), e.balises.join(", ")));
        }
        // La colonne de gauche : l'image de l'aperçu, sinon pourquoi il n'y en a pas.
        let vignette = match apercus.get(&e.key).cloned().flatten() {
            Some(a) => Vignette::Image(a),
            None if n.is_dir => Vignette::Texte(tr!("Dossier : pas d'aperçu", "Folder: no preview").into()),
            // Un aperçu attendu à coup sûr (image, PDF, vidéo) qui n'a pas pu être fait : dit.
            None if e.apercu.is_some_and(ThumbKind::attendue) && apercus.contains_key(&e.key) => {
                Vignette::Texte(tr!("Aperçu impossible : le fichier n'a pas pu être lu ou décodé", "Preview impossible: the file could not be read or decoded").into())
            }
            None => Vignette::Texte(tr!("Pas d'aperçu pour ce fichier", "No preview for this file").into()),
        };
        let flags = crate::tab::particularities_text(n.flags);
        champs.push(Champ::new(tr!("État", "Status"), n.status.label()).ton(if n.is_deleted() { Ton::Alerte } else { Ton::Normal }));
        if !flags.is_empty() {
            champs.push(Champ::new(tr!("Particularités", "Flags"), flags));
        }
        if n.is_dir {
            champs.push(Champ::new("Type", tr!("Dossier", "Folder")));
        } else {
            champs.push(Champ::new("Type (signature)", e.type_nom.clone()));
            champs.push(Champ::new(tr!("Taille", "Size"), trf!("{} ({} octet{})", "{} ({} byte{})", fmt_size(n.size), n.size, if n.size > 1 { "s" } else { "" })));
        }
        let [cr, m, a, ch] = csv_dates(n, &ctx.horloge);
        for (l, v) in [(tr!("Créé", "Created"), cr), (tr!("Modifié", "Modified"), m), (tr!("Accédé", "Accessed"), a), (tr!("Changé (métadonnées)", "Changed (metadata)"), ch)] {
            if !v.is_empty() {
                champs.push(Champ::new(l, v));
            }
        }
        if let Some(d) = n.extra.as_ref().and_then(|x| x.deleted) {
            champs.push(Champ::new(tr!("Effacé", "Deleted"), ctx.horloge.full(d, n.precision, n.basis)));
        }
        if !matches!(n.status, Status::Virtual | Status::Carved) {
            champs.push(Champ::mono(tr!("Référence (MFT, inode)", "Reference (MFT, inode)"), n.fs_ref.to_string()));
        }
        if let Some(o) = image_offset(vol, e.key.1) {
            champs.push(Champ::mono(crate::support::quoi(Some(ev)).position(), format!("{o} (0x{o:X})")));
        }
        if !n.is_dir {
            let c = vol.completeness(e.key.1);
            champs.push(Champ::new(tr!("Intégrité", "Integrity"), crate::tab::integrity_text(c)).ton(if c.is_complete() { Ton::Normal } else { Ton::Alerte }));
        }
        if let Some(r) = oexplore_engine::carve::reliability(n) {
            champs.push(Champ::new(tr!("Fiabilité du carving", "Carving reliability"), r.label()));
        }
        if let Some((signale, jeu)) = &e.jeu {
            champs.push(Champ::new(tr!("Jeu d'empreintes", "Hash set"), jeu.clone()).ton(if *signale { Ton::Alerte } else { Ton::Normal }));
        }
        let mut lien = None;
        match copie {
            Copie::Faite(rel, h) => {
                faites += 1;
                lien = Some(rel.clone());
                champs.push(Champ { lien: true, ..Champ::new(tr!("Copie", "Copy"), rel.clone()) });
                // Un programme, un script ou un document actif serait lancé par le logiciel que le lien appelle.
                if crate::ouvrir::risky(rel.rsplit('/').next().unwrap_or(rel)) {
                    champs.push(
                        Champ::new(tr!("Ouverture", "Aperture"), tr!("programme, script ou document actif : l'ouvrir par son lien peut l'exécuter, avec les droits de l'utilisateur", "program, script or active document: opening it through its link may run it, with the user's rights")).ton(Ton::Alerte),
                    );
                }
                champs.push(Champ::mono("MD5", h.md5.clone()));
                champs.push(Champ::mono("SHA-1", h.sha1.clone()));
                champs.push(Champ::mono("SHA-256", h.sha256.clone()));
                if !h.complete() {
                    incompletes += 1;
                    champs.push(
                        Champ::new(tr!("Copie incomplète", "Incomplete copy"), trf!("{} octet(s) n'ont pas pu être lus dans la preuve : remplacés par des zéros dans la copie et ses empreintes", "{} byte(s) could not be read in the evidence: replaced by zeros in the copy and its hashes", h.missing))
                            .ton(Ton::Alerte),
                    );
                }
            }
            Copie::Echec(err) => {
                echecs += 1;
                champs.push(Champ::new(tr!("Copie", "Copy"), trf!("IMPOSSIBLE : {err}", "IMPOSSIBLE: {err}")).ton(Ton::Alerte));
            }
            Copie::Dossier => champs.push(Champ::new(tr!("Copie", "Copy"), tr!("dossier : son contenu n'est pas copié", "folder: its content is not copied"))),
        }
        let entree = Entree { numero: i + 1, nom: n.name.clone(), lien, vignette, champs };
        match groupes.last_mut().filter(|g| g.balise == e.balise) {
            Some(g) => g.entrees.push(entree),
            None => groupes.push(Groupe { balise: e.balise.clone(), entrees: vec![entree] }),
        }
    }
    let total = elements.len();
    let distincts = elements.iter().map(|e| e.key).collect::<HashSet<Key>>().len();
    let mut presentation = vec![trf!(
        "{distincts} élément(s) balisé(s), sous {} balise(s). Seuls les éléments balisés figurent dans ce rapport. Ils sont rangés par balise, \
         puis, dans une même balise, par date de création, à défaut par date de modification, de la plus ancienne à la plus récente ; \
         les éléments sans aucune de ces deux dates viennent ensuite, par ordre alphabétique du nom.", "{distincts} tagged item(s), under {} tag(s). Only tagged items appear in this report. They are grouped by tag, then, within a tag, by creation date, failing that by modification date, from the oldest to the most recent; items with neither of these two dates come next, in alphabetical order of name.",
        groupes.len()
    )];
    if total > distincts {
        presentation.push(trf!(
            "Un élément qui porte plusieurs balises figure sous chacune d'elles, avec un numéro sous chacune : {total} entrées en tout. Ses autres balises sont citées avec lui.", "An item that bears several tags appears under each of them, with a number under each: {total} entries in all. Its other tags are cited with it."
        ));
    }
    presentation.push(trf!(
        "Les fichiers balisés sont copiés dans le dossier « {DOSSIER_FICHIERS} » du rapport, un sous-dossier par balise : {faites} copie(s){}{}.", "The tagged files are copied into the report's “{DOSSIER_FICHIERS}” folder, one subfolder per tag: {faites} copy(ies){}{}.",
        if incompletes > 0 { trf!(", dont {incompletes} INCOMPLÈTE(S)", ", of which {incompletes} INCOMPLETE") } else { String::new() },
        if echecs > 0 { trf!(" ; {echecs} copie(s) IMPOSSIBLE(S)", "; {echecs} copy(ies) IMPOSSIBLE") } else { String::new() }, DOSSIER_FICHIERS = dossier_fichiers()
    ));
    let dates = match ctx.horloge.entete().as_str() {
        "UTC" => tr!("Les dates sont en UTC sauf mention contraire", "Dates are in UTC unless otherwise stated").to_string(),
        z => trf!("Les dates enregistrées en UTC sont à l'heure du fuseau {z}, avec leur décalage", "Dates recorded in UTC are in the time of time zone {z}, with their offset"),
    };
    let notes = vec![
        tr!("Les traitements cités sont le dernier de chaque sorte, dans cette session ou dans l'affaire rechargée. Un traitement arrêté ou interrompu, ou limité à une partie de la preuve, \
         ne permet pas de conclure à l'absence d'un élément.", "The processing listed is the last one of each kind, in this session or in the reloaded case. Processing that was stopped or interrupted, or limited to a part of the evidence, does not allow concluding that an item is absent.")
            .to_string(),
        tr!("L'aperçu de chaque fichier, à gauche de ses informations, est l'image que montre le panneau Aperçu d'OExplore (l'image elle-même réduite, la première page d'un PDF, une ou \
         plusieurs scènes d'une vidéo, une page dessinée d'après le texte ou le document), enregistrée en JPEG : il illustre l'élément, sa copie seule fait foi.", "The preview of each file, to the left of its information, is the image shown by OExplore's Preview panel (the image itself reduced, the first page of a PDF, one or several scenes of a video, a page drawn from the text or the document), saved as JPEG: it illustrates the item, only its copy is authoritative.")
            .to_string(),
        tr!("La preuve a été lue en lecture seule. Les empreintes MD5, SHA-1 et SHA-256 de chaque copie ont été calculées pendant la copie, sur les octets \
         lus dans la preuve ; un fichier homonyme déjà copié dans la même balise fait précéder le nom de la copie d'un numéro (« 1_nom »).", "The evidence was read read-only. The MD5, SHA-1 and SHA-256 hashes of each copy were computed during the copy, on the bytes read in the evidence; a file of the same name already copied in the same tag has a number prefixed to the copy's name (“1_name”).")
            .to_string(),
        trf!(
            "Le titre de chaque fichier copié et le chemin de sa copie sont des liens qui ouvrent la copie avec le logiciel associé à son extension. \
             Ils sont relatifs au dossier du rapport : ils restent valables tant que ce dossier, avec son dossier « {DOSSIER_FICHIERS} », est déplacé ou \
             copié en entier. Selon le lecteur, une confirmation est demandée avant l'ouverture ; les lecteurs de PDF intégrés à certains navigateurs \
             ne suivent pas les liens vers des fichiers.", "The title of each copied file and the path of its copy are links that open the copy with the application associated with its extension. They are relative to the report folder: they remain valid as long as this folder, with its “{DOSSIER_FICHIERS}” folder, is moved or copied as a whole. Depending on the viewer, a confirmation is asked before opening; the PDF viewers built into some browsers do not follow links to files.", DOSSIER_FICHIERS = dossier_fichiers()
        ),
        trf!(
            "{dates} ; une date « heure locale » vient d'un système qui n'enregistre pas le fuseau (FAT, exFAT, ZIP) : elle est donnée telle qu'écrite, \
             sans conversion. La date du rapport est en UTC (heure du poste d'examen).", "{dates}; a “local time” date comes from a system that does not record the time zone (FAT, exFAT, ZIP): it is given as written, without conversion. The report date is in UTC (time of the examination workstation)."
        ),
    ];
    let pied = [
        Some(crate::report::titre().to_string()),
        (!demande.procedure.is_empty()).then(|| trf!("procédure {}", "procedure {}", demande.procedure)),
        (!demande.affaire.is_empty()).then(|| trf!("affaire {}", "case {}", demande.affaire)),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" — ");
    Rapport {
        sous_titre: trf!("Preuve : {}", "Evidence: {}", ev.title()),
        distincts,
        identification,
        preuve: crate::report::champs_preuve(ev, ctx.image_hash.as_ref(), ctx.integrity.as_deref(), &ctx.horloge),
        traitements: crate::report::champs_traitements(&ctx.runs, crate::support::quoi(Some(ev))),
        presentation,
        groupes,
        notes,
        pied,
    }
}

/// Crée le dossier du rapport, y copie les fichiers balisés, puis écrit le
/// rapport. Interrompu, il laisse les copies déjà faites, sans rapport, et le
/// dit. Le rapport et son empreinte sont notés au journal de la session.
pub fn spawn(bus: Bus, job: Job, ev: Arc<Evidence>, demande: Demande, elements: Vec<Element>, ctx: Contexte) {
    crate::jobs::treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let dossier = demande.dossier.clone();
        if !crate::garde::allow(&bus, &dossier) {
            return;
        }
        let etabli = crate::journal::now_iso();
        // Le dossier du rapport est créé ici, et seulement s'il n'existe pas.
        if let Err(e) = std::fs::create_dir(oexplore_engine::hash::long_path(&dossier)) {
            bus.send(Msg::Notice(trf!("ATTENTION : rapport non créé, le dossier {} n'a pas pu être créé ({e}).", "WARNING: report not created, folder {} could not be created ({e}).", dossier.display())));
            return;
        }
        let fichiers = dossier.join(dossier_fichiers());
        if let Err(e) = std::fs::create_dir(oexplore_engine::hash::long_path(&fichiers)) {
            bus.send(Msg::Notice(trf!("ATTENTION : rapport non créé, le dossier {} n'a pas pu être créé ({e}).", "WARNING: report not created, folder {} could not be created ({e}).", fichiers.display())));
            return;
        }
        let mut copies: Vec<Copie> = Vec::with_capacity(elements.len());
        // Une image par fichier, même s'il figure sous plusieurs balises.
        let mut apercus: HashMap<Key, Option<Arc<Apercu>>> = HashMap::new();
        for (i, e) in elements.iter().enumerate() {
            if job.cancelled() {
                break;
            }
            job.set(i as u64, elements.len() as u64);
            let Some(vol) = ev.volumes.get(e.key.0 as usize).filter(|v| (e.key.1 as usize) < v.catalog.nodes.len()) else {
                copies.push(Copie::Echec(tr!("élément absent de la preuve ouverte", "item absent from the open evidence").into()));
                continue;
            };
            let n = vol.node(e.key.1);
            let place = place_of(vol, e.key.1);
            job.set_item(place.clone());
            if n.is_dir {
                copies.push(Copie::Dossier);
                continue;
            }
            if let Some(kind) = e.apercu {
                apercus.entry(e.key).or_insert_with(|| faire_apercu(&ev, e.key, kind, &ctx));
            }
            let sous = fichiers.join(safe_name(&e.balise));
            if let Err(err) = std::fs::create_dir_all(oexplore_engine::hash::long_path(&sous)) {
                copies.push(Copie::Echec(trf!("dossier {} impossible à créer ({err})", "cannot create folder {} ({err})", sous.display())));
                continue;
            }
            let dest = sous.join(safe_name(&n.name));
            let fait = catch_unwind(AssertUnwindSafe(|| oexplore_engine::export::export_unique(vol, e.key.1, &dest)))
                .unwrap_or_else(|_| Err(std::io::Error::other(tr!("structure incohérente pendant la lecture", "inconsistent structure during reading"))));
            match fait {
                Ok((cible, h)) => {
                    if !h.complete() {
                        bus.send(Msg::Log(trf!("Rapport d'examen : copie INCOMPLÈTE de {place}, {} octet(s) non lus.", "Examination report: INCOMPLETE copy of {place}, {} byte(s) not read.", h.missing)));
                    }
                    let rel: Vec<String> = cible.strip_prefix(&dossier).unwrap_or(&cible).components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                    copies.push(Copie::Faite(rel.join("/"), h));
                }
                Err(err) => {
                    bus.send(Msg::Log(trf!("Rapport d'examen : copie de {place} impossible ({err}).", "Examination report: cannot copy {place} ({err}).")));
                    copies.push(Copie::Echec(err.to_string()));
                }
            }
        }
        if job.cancelled() {
            bus.send(Msg::Notice(trf!(
                "Rapport d'examen interrompu à la demande : {} fichier(s) copié(s) dans {}, aucun rapport écrit. Le dossier reste tel quel.", "Examination report interrupted on request: {} file(s) copied to {}, no report written. The folder stays as it is.",
                copies.iter().filter(|c| matches!(c, Copie::Faite(..))).count(),
                dossier.display()
            )));
            return;
        }
        // Rédigé d'après des octets de la preuve : une structure piégée qui
        // échapperait aux contrôles ne doit pas fermer OExplore.
        let fichier = demande.fichier();
        let ecrit = catch_unwind(AssertUnwindSafe(|| {
            let r = composer(&ev, &demande, &ctx, &elements, &copies, &apercus, &etabli);
            match demande.format {
                Format::Html => (crate::report::html(&r).into_bytes(), 0, r),
                Format::Pdf => {
                    let cree: String = etabli.chars().filter(char::is_ascii_digit).take(14).collect();
                    let (pdf, subs) = crate::report::pdf(&r, &cree);
                    (pdf, subs, r)
                }
            }
        }));
        let Ok((octets, substitutions, rapport)) = ecrit else {
            bus.send(Msg::Notice(trf!(
                "ATTENTION : rapport non écrit dans {} : une structure de la preuve est incohérente, sa rédaction a été interrompue. Les copies restent.", "WARNING: report not written in {}: a structure of the evidence is inconsistent, its writing was interrupted. The copies remain.",
                dossier.display()
            )));
            return;
        };
        let resultat = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = oexplore_engine::hash::create_new(&fichier)?;
            f.write_all(&octets)?;
            f.sync_all()
        })();
        match resultat {
            Ok(()) => {
                let sha = oexplore_engine::hash::sha256_hex(&octets);
                let faites: Vec<&Hashes> = copies.iter().filter_map(|c| if let Copie::Faite(_, h) = c { Some(h) } else { None }).collect();
                let incompletes = faites.iter().filter(|h| !h.complete()).count();
                let echecs = copies.iter().filter(|c| matches!(c, Copie::Echec(_))).count();
                let mut m = trf!(
                    "Rapport d'examen écrit : {} (SHA-256 {sha}) ; {} élément(s) balisé(s) sous {} balise(s), {} fichier(s) copié(s) dans {}", "Examination report written: {} (SHA-256 {sha}); {} tagged item(s) under {} tag(s), {} file(s) copied to {}",
                    fichier.display(),
                    rapport.distincts,
                    rapport.groupes.len(),
                    faites.len(),
                    dossier.join(dossier_fichiers()).display()
                );
                if incompletes > 0 {
                    m.push_str(&trf!(", dont {incompletes} INCOMPLET(S)", ", of which {incompletes} INCOMPLETE"));
                }
                if echecs > 0 {
                    m.push_str(&trf!(" ; {echecs} copie(s) IMPOSSIBLE(S)", "; {echecs} copy(ies) IMPOSSIBLE"));
                }
                m.push('.');
                if substitutions > 0 {
                    m.push_str(&trf!(" {substitutions} caractère(s) sans police intégrée écrits [U+XXXX] dans le PDF (dit dans ses notes).", " {substitutions} character(s) without an embedded font written [U+XXXX] in the PDF (stated in its notes)."));
                }
                bus.send(Msg::Notice(m));
            }
            Err(e) => bus.send(Msg::Notice(trf!("ATTENTION : rapport non écrit dans {} ({e}). Les copies restent.", "WARNING: report not written in {} ({e}). The copies remain.", fichier.display()))),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_rapport() {
        assert!(nom_valide("Rapport PV 2026-118 (scellé 3)").is_ok());
        assert!(nom_valide("").is_err());
        assert!(nom_valide(" rapport").is_err());
        assert!(nom_valide("a/b").is_err());
        assert!(nom_valide("a:b").is_err());
        assert!(nom_valide("CON").is_err());
        assert!(nom_valide("rapport.").is_err());
        assert!(nom_valide(&"x".repeat(250)).is_err());
    }

    #[test]
    fn emplacement_colle_avec_guillemets() {
        assert_eq!(emplacement_saisi("  \"C:\\Rapports\\2026\"  "), PathBuf::from("C:\\Rapports\\2026"));
        assert_eq!(emplacement_saisi("/srv/rapports"), PathBuf::from("/srv/rapports"));
    }

    #[test]
    fn verification_de_la_demande() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-verif-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("deja")).unwrap();
        let lieu = dir.display().to_string();
        assert_eq!(verifier(&lieu, "nouveau"), Ok(dir.join("nouveau")));
        assert_eq!(verifier(&format!("\"{lieu}\""), "nouveau"), Ok(dir.join("nouveau")), "chemin collé entre guillemets");
        assert!(verifier(&lieu, "deja").unwrap_err().contains("existe déjà"));
        assert!(verifier(&dir.join("absent").display().to_string(), "x").unwrap_err().contains("introuvable"));
        assert!(verifier("", "x").is_err());
        assert!(verifier("relatif", "x").unwrap_err().contains("chemin complet"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ordre_alphabetique_sans_accents() {
        let mut noms = vec!["Zèbre.txt", "école.jpg", "Eau.png", "ébauche.doc", "abc"];
        noms.sort_by_key(|n| cle_alpha(n));
        assert_eq!(noms, ["abc", "Eau.png", "ébauche.doc", "école.jpg", "Zèbre.txt"]);
    }

    /// L'image NTFS d'essai du moteur, décomprimée dans `dir`, ouverte.
    fn preuve_ntfs(dir: &std::path::Path) -> Evidence {
        use std::io::Read;
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/ntfs.img.gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
        let img = dir.join("ntfs.img");
        std::fs::write(&img, data).unwrap();
        oexplore_engine::open_evidence(&img, &|_, _, _| {}).unwrap()
    }

    /// Image découpée : le rapport cite ses segments par leur nom, sans le
    /// dossier du poste d'examen où ils se trouvent.
    #[test]
    fn segments_cites_sans_leur_dossier() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-segments-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 1..=3 {
            std::fs::write(dir.join(format!("scelle.00{i}")), vec![i as u8; 4096]).unwrap();
        }
        let ev = oexplore_engine::open_evidence(&dir.join("scelle.001"), &|_, _, _| {}).unwrap();
        assert!(ev.meta.iter().any(|(k, v)| k == "Segments" && v.contains(&dir.display().to_string())), "{:?}", ev.meta);
        let champs = crate::report::champs_preuve(&ev, None, None, &crate::dates::Horloge::default());
        assert_eq!(champs.iter().find(|c| c.libelle == "Segments").map(|c| c.valeur.as_str()), Some("3 (scelle.001 à scelle.003)"));
        assert!(!champs.iter().any(|c| c.libelle == "Chemin" || c.valeur.contains(&dir.display().to_string())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Un dossier examiné : le rapport ne parle ni de partition, ni d'image.
    #[test]
    fn rapport_d_un_dossier_sans_partition() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-dossier-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Documents/Factures")).unwrap();
        std::fs::write(dir.join("Documents/Factures/mars.txt"), b"mars").unwrap();
        let ev = Arc::new(oexplore_engine::open_logical(&dir.join("Documents"), &|_, _, _| {}).unwrap());
        let key = (0, ev.volumes[0].catalog.find_path("/Factures/mars.txt").unwrap());
        let elements = [Element { key, balise: "Vu".into(), balises: vec!["Vu".into()], type_nom: "Texte".into(), jeu: None, apercu: None }];
        let demande = Demande { procedure: String::new(), affaire: String::new(), dossier: dir.join("rapport"), nom: "rapport".into(), format: Format::Html };
        let msgs = lancer(&ev, &demande, &elements);
        assert!(msgs.iter().any(|m| m.starts_with("Rapport d'examen écrit")), "{msgs:?}");
        let h = std::fs::read_to_string(demande.fichier()).unwrap();
        assert!(h.contains("<th>Dossier examiné</th><td>Documents</td>") && h.contains("/Factures/mars.txt"), "{h}");
        assert!(h.contains("<th>Taille des fichiers</th><td>4 o (4 octets)</td>") && !h.contains("Empreintes calculées"), "{h}");
        assert!(!h.contains("Partition") && !h.contains("dans l&#39;image") && !h.contains("dans l'image"), "{h}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lance le rapport et attend sa fin : (messages, notices).
    fn lancer(ev: &Arc<Evidence>, demande: &Demande, elements: &[Element]) -> Vec<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let bus = Bus::new(tx, egui::Context::default());
        let job = Job::new(41, crate::jobs::JobKind::Export, "Rapport d'examen");
        let ctx = Contexte { image_hash: None, integrity: None, runs: Default::default(), horloge: crate::dates::Horloge::default(), passwords: Passwords::default(), media: None, scenes: 0 };
        spawn(bus, job, ev.clone(), demande.clone(), elements.to_vec(), ctx);
        let mut msgs = Vec::new();
        loop {
            match rx.recv_timeout(std::time::Duration::from_secs(60)).expect("fin du rapport") {
                Msg::Log(l) | Msg::Notice(l) => msgs.push(l),
                Msg::JobDone(41) => break,
                _ => {}
            }
        }
        msgs
    }

    /// Le rapport de bout en bout : seuls les éléments balisés, rangés par
    /// balise puis création, à défaut modification, à défaut nom ; dossier
    /// du rapport avec ses copies par balise, empreintes exactes, liens qui
    /// mènent aux copies ; rien d'écrasé ensuite.
    #[test]
    fn rapport_de_bout_en_bout() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ev = preuve_ntfs(&dir);
        let id = |ev: &Evidence, p: &str| ev.volumes[0].catalog.find_path(p).unwrap_or_else(|| panic!("{p}"));
        let ids: Vec<u32> = ["/Index/n000", "/Index/n001", "/Index/n002", "/Index/n003", "/Index/n004", "/Index/n005"].iter().map(|p| id(&ev, p)).collect();
        // Dates retouchées pour l'essai : n003 créé en premier ; n001 sans création
        // mais modifié entre les deux ; n000 créé le dernier ; n002 et n005 sans aucune date.
        {
            let nodes = &mut Arc::get_mut(&mut ev.volumes[0]).expect("volume pas encore partagé").catalog.nodes;
            let (n0, n1, n2, n3, n5) = (ids[0], ids[1], ids[2], ids[3], ids[5]);
            nodes[n3 as usize].created = Some(1_000);
            nodes[n1 as usize].created = None;
            nodes[n1 as usize].modified = Some(2_000);
            nodes[n0 as usize].created = Some(3_000);
            for n in [n2, n5] {
                nodes[n as usize].created = None;
                nodes[n as usize].modified = None;
            }
        }
        let ev = Arc::new(ev);
        let el = |i: usize, balise: &str| Element { key: (0, ids[i]), balise: balise.into(), balises: vec![balise.into()], type_nom: "Texte".into(), jeu: None, apercu: Some(ThumbKind::Document) };
        let mut elements = vec![el(5, "Photos"), el(0, "Photos"), el(2, "Photos"), el(4, "Documents"), el(1, "Photos"), el(3, "Photos")];
        ranger(&ev, &mut elements);
        let noms: Vec<String> = elements.iter().map(|e| ev.volumes[0].node(e.key.1).name.clone()).collect();
        assert_eq!(noms, ["n004", "n003", "n001", "n000", "n002", "n005"], "balise, puis création, sinon modification, sinon nom");

        for format in [Format::Html, Format::Pdf] {
            let nom = format!("Rapport PV-118 {}", format.extension());
            let demande = Demande { procedure: "PV 2026/118".into(), affaire: "Affaire « Martin » <script>alert(1)</script>".into(), dossier: dir.join(&nom), nom: nom.clone(), format };
            let msgs = lancer(&ev, &demande, &elements);
            assert!(msgs.iter().any(|m| m.starts_with("Rapport d'examen écrit") && m.contains("6 élément(s) balisé(s) sous 2 balise(s), 6 fichier(s) copié(s)")), "{msgs:?}");
            let fichier = demande.fichier();
            let octets = std::fs::read(&fichier).unwrap();
            assert!(msgs.iter().any(|m| m.contains(&oexplore_engine::hash::sha256_hex(&octets))), "empreinte du rapport au journal");
            // Les copies, par balise, identiques au contenu de la preuve.
            for (i, balise) in [(0, "Photos"), (3, "Photos"), (4, "Documents")] {
                let copie = demande.dossier.join(dossier_fichiers()).join(balise).join(format!("n00{i}"));
                let attendu = oexplore_engine::hash::hash_node(&ev.volumes[0], ids[i], &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
                assert_eq!(oexplore_engine::hash::sha256_hex(&std::fs::read(&copie).unwrap()), attendu.sha256, "{}", copie.display());
            }
            let dans: Vec<String> = std::fs::read_dir(&demande.dossier).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            assert_eq!(dans.len(), 2, "le rapport et le dossier des fichiers, rien d'autre : {dans:?}");
            match format {
                Format::Html => {
                    let h = String::from_utf8(octets).unwrap();
                    let pos: Vec<usize> = ["N° 1 — n004", "N° 2 — n003", "N° 3 — n001", "N° 4 — n000", "N° 5 — n002", "N° 6 — n005"].iter().map(|t| h.find(t).unwrap_or_else(|| panic!("{t}"))).collect();
                    assert!(pos.windows(2).all(|w| w[0] < w[1]), "ordre du rapport");
                    assert!(h.find("Balise « Documents »").unwrap() < h.find("Balise « Photos »").unwrap());
                    assert!(h.contains("PV 2026/118") && h.contains("Affaire « Martin »"));
                    assert!(h.contains("&lt;script&gt;") && !h.contains("<script>"), "texte saisi échappé");
                    // Ni dossier du rapport, ni emplacement de la preuve sur le poste d'examen.
                    assert!(!h.contains("Dossier du rapport") && !h.contains("<th>Chemin</th>"));
                    assert!(!h.contains(&dir.display().to_string()), "aucun chemin du poste d'examen");
                    assert!(h.contains("Preuve : ntfs.img") && h.contains("<th>Chemin dans la preuve</th>"));
                    // Ni examinateur (onglet « Examen et traçabilité » retiré), ni commentaire de balise.
                    assert!(!h.contains("Examinateur") && !h.contains("Commentaire"));
                    // Chaque lien désigne une copie qui existe : le titre de chaque élément, et sa copie.
                    let liens: Vec<&str> = h.split("<a href=\"").skip(1).map(|x| x.split('"').next().unwrap()).filter(|x| !x.starts_with('#')).collect();
                    assert_eq!(liens.len(), 12);
                    for l in &liens {
                        assert!(demande.dossier.join(l).is_file(), "{l}");
                    }
                    let titres: Vec<&str> = h.split("<h3><a href=\"").skip(1).map(|x| x.split('"').next().unwrap()).collect();
                    assert_eq!(titres.len(), 6, "chaque fichier balisé a son titre en lien");
                    assert!(h.contains("<h3><a href=\"fichiers/Documents/n004\">N° 1 — n004</a></h3>"), "le titre mène à la copie de son fichier");
                    for t in titres {
                        assert_eq!(liens.iter().filter(|l| **l == t).count(), 2, "titre et copie vers le même fichier : {t}");
                    }
                    // Chaque fichier texte a l'image de son aperçu : une page dessinée.
                    assert_eq!(h.matches("<img class=\"apercu\"").count(), 6, "un aperçu par fichier");
                    assert_eq!(h.matches("<td class=\"vignette\"><img class=\"apercu\"").count(), 6, "l'aperçu dans la colonne de gauche, les informations à droite");
                    assert!(h.contains("src=\"data:image/jpeg;base64,/9j/"), "JPEG inscrit dans la page");
                }
                Format::Pdf => {
                    assert!(octets.starts_with(b"%PDF-1.7") && octets.ends_with(b"%%EOF\n"));
                    let texte = String::from_utf8_lossy(&octets);
                    assert!(texte.contains("/Count "));
                    // Chaque fichier balisé est cliquable : son titre et sa copie ouvrent la copie (action Launch, chemin relatif en Unicode).
                    let cibles = crate::pdf::cibles_des_liens(&octets);
                    assert_eq!(cibles.len(), 12, "{cibles:?}");
                    for c in &cibles {
                        assert!(demande.dossier.join(c).is_file(), "{c}");
                    }
                    for i in [0, 1, 2, 3, 4, 5] {
                        let balise = if i == 4 { "Documents" } else { "Photos" };
                        let c = format!("fichiers/{balise}/n00{i}");
                        assert_eq!(cibles.iter().filter(|x| **x == c).count(), 2, "{c} : {cibles:?}");
                    }
                    assert_eq!(texte.matches("/Subtype /Image").count(), 6, "un aperçu par fichier");
                }
            }
            // Le même dossier une seconde fois : refusé, rien n'est écrasé.
            let avant = std::fs::read(&fichier).unwrap();
            let msgs = lancer(&ev, &demande, &elements);
            assert!(msgs.iter().any(|m| m.contains("rapport non créé")), "{msgs:?}");
            assert_eq!(std::fs::read(&fichier).unwrap(), avant);
        }
        // OEXPLORE_GARDER_RAPPORT : les rapports restent, pour les ouvrir (le chemin est affiché).
        if std::env::var_os("OEXPLORE_GARDER_RAPPORT").is_some() {
            eprintln!("rapports gardés dans {}", dir.display());
        } else {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Un élément qui porte deux balises figure sous chacune : une entrée par
    /// balise, qui cite les deux, une copie dans le sous-dossier de chacune, et
    /// une seule image de son aperçu intégrée au PDF. Il compte pour un élément.
    #[test]
    fn element_sous_plusieurs_balises() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ev = Arc::new(preuve_ntfs(&dir));
        let (a, b) = (ev.volumes[0].catalog.find_path("/Index/n000").unwrap(), ev.volumes[0].catalog.find_path("/Index/n001").unwrap());
        let balises = vec!["Photos".to_string(), "À verser".to_string()];
        let el = |k: u32, balise: &str, toutes: &[String]| Element { key: (0, k), balise: balise.into(), balises: toutes.to_vec(), type_nom: "Texte".into(), jeu: None, apercu: Some(ThumbKind::Document) };
        let mut elements = vec![el(a, "Photos", &balises), el(a, "À verser", &balises), el(b, "Photos", &["Photos".to_string()])];
        ranger(&ev, &mut elements);
        for format in [Format::Html, Format::Pdf] {
            let nom = format!("multi {}", format.extension());
            let demande = Demande { procedure: String::new(), affaire: String::new(), dossier: dir.join(&nom), nom: nom.clone(), format };
            let msgs = lancer(&ev, &demande, &elements);
            assert!(msgs.iter().any(|m| m.starts_with("Rapport d'examen écrit") && m.contains("2 élément(s) balisé(s) sous 2 balise(s), 3 fichier(s) copié(s)")), "{msgs:?}");
            for balise in ["Photos", "À verser"] {
                assert!(demande.dossier.join(dossier_fichiers()).join(balise).join("n000").is_file(), "copie sous « {balise} »");
            }
            let octets = std::fs::read(demande.fichier()).unwrap();
            match format {
                Format::Html => {
                    let h = String::from_utf8(octets).unwrap();
                    assert!(h.contains("<h2>Éléments balisés (2)</h2>"), "chaque élément compté une fois");
                    assert!(h.contains("3 entrées en tout"));
                    assert_eq!(h.matches("— n000</a></h3>").count(), 2, "sous chacune de ses deux balises");
                    assert_eq!(h.matches("<th>Balises</th><td>Photos, À verser</td>").count(), 2, "ses balises citées avec lui");
                    assert_eq!(h.matches("<img class=\"apercu\"").count(), 3);
                }
                Format::Pdf => {
                    let texte = String::from_utf8_lossy(&octets);
                    assert_eq!(texte.matches("/Subtype /Image").count(), 2, "un aperçu par fichier, pas par entrée");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Titre en lien vers la copie, pas de lien sans copie (dossier, échec) ;
    /// un programme ou un script copié est signalé : son lien peut le lancer.
    #[test]
    fn liens_des_elements_et_programmes_signales() {
        let dir = std::env::temp_dir().join(format!("oexplore-rapport-liens-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ev = preuve_ntfs(&dir);
        let id = |p: &str| ev.volumes[0].catalog.find_path(p).unwrap();
        let el = |k: u32| Element { key: (0, k), balise: "B".into(), balises: vec!["B".into()], type_nom: "Texte".into(), jeu: None, apercu: None };
        let elements = [el(id("/Index/n000")), el(id("/Index/n001")), el(id("/Index/n002")), el(id("/Index"))];
        let copies = [
            Copie::Faite("fichiers/B/outil.EXE".into(), Hashes::default()),
            Copie::Faite("fichiers/B/n001".into(), Hashes::default()),
            Copie::Echec("lecture impossible".into()),
            Copie::Dossier,
        ];
        let demande = Demande { procedure: String::new(), affaire: String::new(), dossier: dir.join("r"), nom: "r".into(), format: Format::Html };
        let ctx = Contexte { image_hash: None, integrity: None, runs: Default::default(), horloge: crate::dates::Horloge::default(), passwords: Passwords::default(), media: None, scenes: 0 };
        let r = composer(&ev, &demande, &ctx, &elements, &copies, &HashMap::new(), "2026-12-13T19:00:00Z");
        let entrees = &r.groupes[0].entrees;
        let liens: Vec<Option<&str>> = entrees.iter().map(|e| e.lien.as_deref()).collect();
        assert_eq!(liens, [Some("fichiers/B/outil.EXE"), Some("fichiers/B/n001"), None, None]);
        let ouverture = |e: &Entree| e.champs.iter().find(|c| c.libelle == "Ouverture").map(|c| c.ton);
        assert_eq!(ouverture(&entrees[0]), Some(Ton::Alerte), "un programme copié est signalé");
        assert!(entrees[1..].iter().all(|e| ouverture(e).is_none()));
        assert!(r.notes.iter().any(|n| n.contains("liens qui ouvrent la copie")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fenetre_preremplie_et_dessinee() {
        let mut f = Fenetre::default();
        f.ouvrir(&Preferences { emplacement: "/srv/rapports".into(), html: true });
        // Le n° de l'affaire n'est plus prérempli (plus de numéro de dossier dans les réglages).
        assert_eq!((f.affaire.as_str(), f.emplacement.as_str(), f.format), ("", "/srv/rapports", Format::Html));
        assert!(f.nom.starts_with("rapport_20") && nom_valide(&f.nom).is_ok(), "{}", f.nom);
        // Ce qui a été saisi pendant la session reste d'une ouverture à l'autre.
        f.open = false;
        f.affaire = "Affaire Martin".into();
        f.ouvrir(&Preferences::default());
        assert_eq!((f.affaire.as_str(), f.emplacement.as_str()), ("Affaire Martin", "/srv/rapports"));
        let ctx = egui::Context::default();
        let pal = crate::theme::palette(true);
        for occupe in [None, Some("« Empreintes » en cours")] {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(f.ui(ctx, 3, 2, 1, occupe, &pal).is_none());
            });
        }
        assert!(f.open);
        assert_eq!(f.preferences(), Preferences { emplacement: "/srv/rapports".into(), html: true });
    }

    #[test]
    fn ordre_des_formats() {
        assert_eq!(Format::default(), Format::Pdf);
        let d = Demande { procedure: String::new(), affaire: String::new(), dossier: PathBuf::from("/r/x"), nom: "x".into(), format: Format::Html };
        assert_eq!(d.fichier(), PathBuf::from("/r/x/x.html"));
    }
}

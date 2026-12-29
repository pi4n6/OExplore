//! Un onglet : une cible (image, dossier, fichier, résultat de traitement),
//! une recherche, des filtres, et cinq façons de regarder la même liste.
//! Le filtre « Recherche dans le contenu » interroge l'index du contenu
//! (`contenu`) : la réponse arrive en tâche de fond, et la liste est refaite.
//! Recherche et filtres appartiennent à l'onglet, mais se règlent dans
//! l'onglet « Filtres » du panneau de gauche (voir `Tab::filters_ui`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use eframe::egui::{self, collapsing_header::CollapsingState, Align, AtomExt, Color32, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use serde::{Deserialize, Serialize};
use oexplore_engine::browser;
use oexplore_engine::catalog::{self, fmt_size, Catalog, Completeness, DataLoc, Naming, Node, NodeSource, Status, Volume, ROOT};
use oexplore_engine::entropy::Verdict;
use oexplore_engine::format_dates::{FormatDate, OrdreDate};
use oexplore_engine::search::Query;
use oexplore_engine::sig::{Category, Ident};
use oexplore_engine::source::Source;
use oexplore_engine::volume::FsKind;

use crate::app::{nav_keys, Action, IconAsk, KeyZone, Nav, Shared};
use crate::browserview::{BrowserAction, BrowserView, Report};
use crate::hexview::{AbsMap, Absolute, HexColumns, HexState, OffsetCol, decrypted_offset, file_offset, image_offset, partition_offset};
use crate::icons::{self, Icon};
use crate::images;
use crate::jobs::{Key, Meta};
use crate::listes::Liste;
use crate::mail;
use crate::mailview::{MailAction, MailView};
use crate::portee::Emprise;
use crate::thumbs;
use crate::viewer::{ViewAction, ViewCtx, ViewerState};
use oexplore_engine::container;

/// Résultat d'un traitement : une liste de fichiers, avec pour chacun un mot d'explication.
pub struct HitSet {
    pub title: String,
    pub items: Vec<Key>,
    /// Par fichier : « 3 occurrences, première à 0x1F40 », empreinte trouvée…
    pub detail: HashMap<Key, String>,
    /// Requête à relancer dans la vue hexadécimale d'un fichier du résultat.
    pub hex_query: Option<Query>,
}

#[derive(Clone)]
pub enum Target {
    /// L'image entière : table des partitions, ou octets bruts en hexadécimal.
    Image,
    /// Un dossier ; `Dir(v, ROOT)` est la racine d'une partition.
    Dir(u16, u32),
    File(u16, u32),
    Hits(Arc<HitSet>),
    /// Éléments de navigation web rassemblés par le traitement.
    Browser(Arc<Report>),
    /// Analyse du système d'exploitation installé.
    Os(Arc<oexplore_engine::os::Report>),
    /// Bilan de l'extraction des objets enfants.
    Children(Arc<crate::childview::ChildrenReport>),
}

impl PartialEq for Target {
    fn eq(&self, other: &Target) -> bool {
        match (self, other) {
            (Target::Image, Target::Image) => true,
            (Target::Dir(a, b), Target::Dir(c, d)) | (Target::File(a, b), Target::File(c, d)) => a == c && b == d,
            (Target::Hits(a), Target::Hits(b)) => Arc::ptr_eq(a, b),
            (Target::Browser(a), Target::Browser(b)) => Arc::ptr_eq(a, b),
            (Target::Os(a), Target::Os(b)) => Arc::ptr_eq(a, b),
            (Target::Children(a), Target::Children(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    List,
    Grid,
    Paged,
    Single,
    Hex,
}

/// Colonnes de la vue Liste ; chacune sert aussi de critère de tri. Leur nom
/// est écrit tel quel dans les réglages enregistrés : le changer fait revenir
/// les colonnes par défaut.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
enum Col {
    Name,
    Size,
    Type,
    Created,
    Modified,
    Status,
    /// Contenu complet, ou octets manquants (voir `Volume::completeness`).
    Integrity,
    /// Parenté vis-à-vis des conteneurs : aucune, parent ou enfant.
    Kinship,
    Entropy,
    Hash,
    /// Particularités du fichier ; dans un onglet de résultat, ce qui l'y a fait figurer.
    Details,
    /// Emplacement : le dossier du fichier, volume compris.
    Place,
    /// Dernier accès.
    Accessed,
    /// Dernier changement des métadonnées (ctime, modification MFT).
    Changed,
    /// Référence dans le système de fichiers : enregistrement MFT, inode, CNID.
    Reference,
    Sha1,
    Sha256,
    /// Balise posée par l'examinateur.
    Tag,
    /// Jeu d'empreintes où figure le fichier (connu, à signaler).
    Known,
    /// Numéro de l'élément dans la liste : celui que porte sa vignette dans les
    /// vues Vignettes et Pages.
    Rank,
}

impl Col {
    /// Toutes les colonnes, dans l'ordre par défaut.
    const ALL: [Col; 20] = [
        Col::Rank,
        Col::Name,
        Col::Size,
        Col::Type,
        Col::Created,
        Col::Modified,
        Col::Accessed,
        Col::Changed,
        Col::Status,
        Col::Integrity,
        Col::Kinship,
        Col::Tag,
        Col::Known,
        Col::Entropy,
        Col::Hash,
        Col::Sha1,
        Col::Sha256,
        Col::Reference,
        Col::Place,
        Col::Details,
    ];

    /// Le filtre de la colonne dans le panneau des filtres, s'il y en a un.
    fn section(self) -> Option<Section> {
        match self {
            Col::Rank | Col::Accessed | Col::Changed | Col::Reference | Col::Sha1 | Col::Sha256 => None,
            Col::Place => Some(Section::Place),
            c => Some(Section::Col(c)),
        }
    }

    /// Colonnes masquées tant que l'utilisateur ne les affiche pas (menu des colonnes).
    const HIDDEN_BY_DEFAULT: [Col; 6] = [Col::Accessed, Col::Changed, Col::Sha1, Col::Sha256, Col::Reference, Col::Known];

    /// Titre de la colonne, et son nom dans le menu des colonnes.
    fn label(self) -> &'static str {
        match self {
            Col::Rank => tr!("N°", "No."),
            Col::Name => tr!("Nom", "Name"),
            Col::Size => tr!("Taille", "Size"),
            Col::Type => "Type (signature)",
            Col::Created => tr!("Créé", "Created"),
            Col::Modified => tr!("Modifié", "Modified"),
            Col::Accessed => tr!("Accédé", "Accessed"),
            Col::Changed => tr!("Changé (métadonnées)", "Changed (metadata)"),
            Col::Reference => tr!("Référence (MFT, inode)", "Reference (MFT, inode)"),
            Col::Sha1 => "SHA-1",
            Col::Sha256 => "SHA-256",
            Col::Tag => tr!("Balise", "Tag"),
            Col::Known => tr!("Jeu d'empreintes", "Hash set"),
            Col::Status => tr!("État", "Status"),
            Col::Integrity => tr!("Intégrité", "Integrity"),
            Col::Kinship => tr!("Parenté", "Lineage"),
            Col::Entropy => tr!("Entropie", "Entropy"),
            Col::Hash => "MD5",
            // Dans un onglet de résultat, l'en-tête dit « Résultat ».
            Col::Details => tr!("Particularités", "Flags"),
            Col::Place => tr!("Emplacement", "Location"),
        }
    }

    /// Largeur initiale et largeur minimale. La colonne « Nom » prend d'abord
    /// la place que laissent les autres.
    fn widths(self) -> (f32, f32) {
        match self {
            // Assez pour un numéro à sept chiffres.
            Col::Rank => (64.0, 36.0),
            Col::Name => (320.0, 120.0),
            Col::Size => (80.0, 60.0),
            Col::Type => (160.0, 80.0),
            // Assez pour une date suivie de son décalage (« 2024-03-15 14:30:00 +01:00 »).
            Col::Created | Col::Modified | Col::Accessed | Col::Changed => (190.0, 80.0),
            Col::Reference => (90.0, 50.0),
            Col::Sha1 => (300.0, 60.0),
            Col::Sha256 => (420.0, 60.0),
            Col::Tag => (140.0, 60.0),
            Col::Known => (140.0, 60.0),
            Col::Status => (72.0, 60.0),
            Col::Integrity => (190.0, 70.0),
            Col::Kinship => (104.0, 60.0),
            Col::Entropy => (180.0, 70.0),
            Col::Hash => (245.0, 60.0),
            Col::Details => (260.0, 120.0),
            Col::Place => (260.0, 80.0),
        }
    }
}

/// Parenté d'un élément vis-à-vis des conteneurs. Elle se lit dans
/// l'arborescence telle qu'elle est : une archive dont les objets enfants
/// n'ont pas (encore) été extraits n'est pas un parent.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kin {
    /// Ni conteneur extrait, ni objet tiré d'un conteneur.
    Unrelated,
    /// Fichier dont les objets enfants ont été extraits.
    Parent,
    /// Objet tiré d'un conteneur (fichier, ou dossier d'une archive).
    Child,
}

impl Kin {
    const ALL: [Kin; 3] = [Kin::Unrelated, Kin::Parent, Kin::Child];

    pub fn label(self) -> &'static str {
        match self {
            Kin::Unrelated => tr!("Aucune", "None"),
            Kin::Parent => "Parent",
            Kin::Child => tr!("Enfant", "Child"),
        }
    }

    fn tip(self) -> &'static str {
        match self {
            Kin::Unrelated => tr!("Ni conteneur dont les objets enfants ont été extraits, ni objet tiré d'un conteneur", "Neither a container whose child objects have been extracted, nor an object taken from a container"),
            Kin::Parent => tr!("Conteneur (archive, image disque ISO ou DMG, disque virtuel VHD, VHDX, VMDK, QCOW2 ou VDI, disque brut, fichier OLE, courriel, document, base de données) dont les objets enfants ont été extraits", "Container (archive, ISO or DMG disk image, VHD, VHDX, VMDK, QCOW2 or VDI virtual disk, raw disk, OLE file, email, document, database) whose child objects have been extracted"),
            Kin::Child => tr!("Objet tiré d'un conteneur et rangé sous lui", "Object taken from a container and placed under it"),
        }
    }

    /// Parenté de l'élément `id`. Tout objet tiré d'un conteneur est un
    /// enfant, même s'il est lui-même un conteneur déjà extrait (« Enfant ·
    /// parent » à l'affichage, voir `nested`) ; le filtre le retrouve sous les
    /// deux cases (voir `holds`).
    pub fn of(cat: &Catalog, id: u32) -> Kin {
        let node = &cat.nodes[id as usize];
        if node.flags & catalog::F_EMBEDDED != 0 {
            Kin::Child
        } else if !node.is_dir && !cat.children(id).is_empty() {
            Kin::Parent
        } else {
            Kin::Unrelated
        }
    }

    /// Vrai pour un enfant qui est lui-même un conteneur déjà extrait.
    pub fn nested(cat: &Catalog, id: u32) -> bool {
        let node = &cat.nodes[id as usize];
        node.flags & catalog::F_EMBEDDED != 0 && !node.is_dir && !cat.children(id).is_empty()
    }

    /// Libellé de la colonne Parenté.
    pub fn shown(cat: &Catalog, id: u32) -> &'static str {
        if Kin::nested(cat, id) {
            tr!("Enfant · parent", "Child · parent")
        } else {
            Kin::of(cat, id).label()
        }
    }

    /// Vrai si l'élément relève de cette parenté.
    fn holds(self, cat: &Catalog, id: u32) -> bool {
        let node = &cat.nodes[id as usize];
        let parent = !node.is_dir && !cat.children(id).is_empty();
        let child = node.flags & catalog::F_EMBEDDED != 0;
        match self {
            Kin::Unrelated => !parent && !child,
            Kin::Parent => parent,
            Kin::Child => child,
        }
    }
}

/// Colonnes de la vue Liste : lesquelles sont affichées, dans quel ordre, et
/// les largeurs réglées à la souris. Communes à tous les onglets, et gardées
/// d'un lancement à l'autre (voir `App::save`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Columns {
    /// Toutes les colonnes, dans l'ordre d'affichage, chacune affichée ou masquée.
    order: Vec<(Col, bool)>,
    /// Largeurs réglées à la souris ; une colonne absente garde sa largeur initiale.
    widths: Vec<(Col, f32)>,
}

impl Default for Columns {
    fn default() -> Columns {
        Columns { order: Col::ALL.iter().map(|&c| (c, !Col::HIDDEN_BY_DEFAULT.contains(&c))).collect(), widths: Vec::new() }
    }
}

impl Columns {
    /// Réglages relus sur le disque, remis d'aplomb s'ils viennent d'une autre
    /// version : colonne en double retirée, colonne nouvelle insérée à sa place
    /// par défaut (après sa voisine de gauche), nom toujours affiché, largeur
    /// aberrante oubliée.
    pub fn repaired(mut self) -> Columns {
        let mut seen = Vec::new();
        self.order.retain(|e| {
            let first = !seen.contains(&e.0);
            seen.push(e.0);
            first
        });
        for (i, &c) in Col::ALL.iter().enumerate() {
            if !self.order.iter().any(|e| e.0 == c) {
                let at = Col::ALL[..i].iter().rev().find_map(|p| self.order.iter().position(|e| e.0 == *p)).map_or(0, |p| p + 1);
                self.order.insert(at, (c, !Col::HIDDEN_BY_DEFAULT.contains(&c)));
            }
        }
        for e in &mut self.order {
            e.1 |= e.0 == Col::Name;
        }
        let mut seen = Vec::new();
        self.widths.retain(|&(c, w)| {
            let ok = !seen.contains(&c) && w.is_finite() && (c.widths().1..=4000.0).contains(&w);
            seen.push(c);
            ok
        });
        self
    }

    fn visible(&self) -> Vec<Col> {
        self.order.iter().filter(|e| e.1).map(|e| e.0).collect()
    }

    fn width(&self, col: Col) -> Option<f32> {
        self.widths.iter().find(|e| e.0 == col).map(|e| e.1)
    }

    fn set_width(&mut self, col: Col, w: f32) {
        match self.widths.iter_mut().find(|e| e.0 == col) {
            Some(e) => e.1 = w,
            None => self.widths.push((col, w)),
        }
    }

    /// Place `col` juste avant ou juste après `target` : un titre lâché sur un autre.
    fn place(&mut self, col: Col, target: Col, after: bool) {
        if col == target {
            return;
        }
        let Some(from) = self.order.iter().position(|e| e.0 == col) else { return };
        let entry = self.order.remove(from);
        let to = self.order.iter().position(|e| e.0 == target).map_or(from, |t| t + usize::from(after));
        self.order.insert(to, entry);
    }
}

/// Une extension telle que le filtre Type la montre : « .jpg », ou « sans extension ».
fn ext_label(e: &str) -> String {
    if e.is_empty() {
        tr!("sans extension", "no extension").to_string()
    } else {
        format!(".{e}")
    }
}

/// Libellé de la case « Icônes et logos » du filtre Type, sous « Images ».
fn icones_label() -> &'static str {
    tr!("Icônes et logos", "Icons and logos")
}

/// Recherche par nom. La recherche par empreinte est passée au filtre « Empreinte numérique ».
#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchMode {
    Text,
    Glob,
    Regex,
}

impl SearchMode {
    const ALL: [SearchMode; 3] = [SearchMode::Text, SearchMode::Glob, SearchMode::Regex];

    fn label(self) -> &'static str {
        match self {
            SearchMode::Text => tr!("Texte", "Text"),
            SearchMode::Glob => tr!("Jokers", "Wildcards"),
            SearchMode::Regex => "Regex",
        }
    }
    fn hint(self) -> &'static str {
        match self {
            SearchMode::Text => tr!("partie du nom", "part of the name"),
            SearchMode::Glob => tr!("*.jpg, rapport_??.pdf", "*.jpg, report_??.pdf"),
            SearchMode::Regex => r"^IMG_\d{4}\.jpe?g$",
        }
    }
}

#[derive(Clone)]
enum Matcher {
    All,
    Sub(String),
    Re(regex::Regex),
}

/// Le motif d'expression régulière d'un texte à jokers (`*`, `?`), sur tout le nom.
fn glob_regex(text: &str) -> String {
    let mut p = String::from("^");
    for c in text.chars() {
        match c {
            '*' => p.push_str(".*"),
            '?' => p.push('.'),
            c => p.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    p.push('$');
    p
}

/// Message d'une expression refusée par la bibliothèque `regex`.
fn regex_error(e: regex::Error) -> String {
    match e {
        regex::Error::Syntax(s) => trf!("Expression invalide : {}", "Invalid expression: {}", s.lines().last().unwrap_or("").trim_start_matches("error: ")),
        regex::Error::CompiledTooBig(_) => tr!("Expression trop complexe.", "Expression too complex.").to_string(),
        other => trf!("Expression invalide : {other}", "Invalid expression: {other}"),
    }
}

/// Critère du filtre Nom fait d'une liste chargée d'un fichier : chaque terme
/// lu selon le mode (texte, jokers, expression régulière), l'un ou l'autre ;
/// majuscules confondues. Chaque ligne est vérifiée seule (le message dit
/// laquelle), puis toutes sont réunies en une expression. Gardé pour les
/// dernières listes (la liste de l'onglet est refaite souvent) : une liste
/// chargée ne change pas, seul le mode peut changer.
fn matcher_liste(liste: &Liste, mode: SearchMode) -> Result<Matcher, String> {
    type Garde = Vec<(Arc<[String]>, SearchMode, Result<Matcher, String>)>;
    thread_local! {
        static FAITS: std::cell::RefCell<Garde> = const { std::cell::RefCell::new(Vec::new()) };
    }
    if let Some(r) = FAITS.with(|f| f.borrow().iter().find(|(l, m, _)| Arc::ptr_eq(l, &liste.lignes) && *m == mode).map(|x| x.2.clone())) {
        return r;
    }
    let build = |p: &str, limite: usize| regex::RegexBuilder::new(p).case_insensitive(true).size_limit(limite).dfa_size_limit(limite).build();
    let r = (|| {
        let mut motifs = Vec::with_capacity(liste.termes);
        for (n, t) in liste.termes() {
            let t = t.trim();
            let p = match mode {
                SearchMode::Text => regex::escape(t),
                SearchMode::Glob => glob_regex(t),
                SearchMode::Regex => {
                    build(t, 4 << 20).map_err(|e| trf!("Ligne {n} : {}", "Line {n}: {}", regex_error(e)))?;
                    t.to_string()
                }
            };
            motifs.push(format!("(?:{p})"));
        }
        build(&motifs.join("|"), 64 << 20).map(Matcher::Re).map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => trf!("Les {} termes de la liste, réunis, font une expression trop complexe : scindez la liste.", "The {} terms of the list, combined, make an expression too complex: split the list.", liste.termes),
            other => regex_error(other),
        })
    })();
    FAITS.with(|f| {
        let mut f = f.borrow_mut();
        f.retain(|(l, m, _)| !(Arc::ptr_eq(l, &liste.lignes) && *m == mode));
        f.insert(0, (liste.lignes.clone(), mode, r.clone()));
        f.truncate(4);
    });
    r
}

impl Matcher {
    fn accepts(&self, text: &str) -> bool {
        match self {
            Matcher::All => true,
            Matcher::Sub(needle) => text.to_lowercase().contains(needle),
            Matcher::Re(re) => re.is_match(text),
        }
    }
}

/// Unité d'une borne de taille ; binaire, comme la colonne « Taille ».
#[derive(Clone, Copy, PartialEq, Eq)]
enum SizeUnit {
    B,
    K,
    M,
    G,
}

impl SizeUnit {
    const ALL: [SizeUnit; 4] = [SizeUnit::B, SizeUnit::K, SizeUnit::M, SizeUnit::G];

    fn label(self) -> &'static str {
        match self {
            SizeUnit::B => tr!("o", "B"),
            SizeUnit::K => tr!("Kio", "KiB"),
            SizeUnit::M => tr!("Mio", "MiB"),
            SizeUnit::G => tr!("Gio", "GiB"),
        }
    }
    fn factor(self) -> f64 {
        match self {
            SizeUnit::B => 1.0,
            SizeUnit::K => 1024.0,
            SizeUnit::M => 1024.0 * 1024.0,
            SizeUnit::G => 1024.0 * 1024.0 * 1024.0,
        }
    }
}

/// Une borne du filtre « Taille » : cochée ou non, une valeur dans son unité.
/// La valeur est gardée quand la borne est décochée, pour la retrouver.
#[derive(Clone, Copy, PartialEq)]
struct SizeBound {
    on: bool,
    value: f64,
    unit: SizeUnit,
}

impl SizeBound {
    fn bytes(&self) -> Option<u64> {
        self.on.then(|| (self.value.max(0.0) * self.unit.factor()).round() as u64)
    }
    /// « 1,5 Mio » : la valeur telle que saisie, sans zéros inutiles.
    fn text(&self) -> String {
        let v = format!("{:.2}", self.value);
        let v = v.trim_end_matches('0').trim_end_matches('.');
        format!("{} {}", v.replace('.', ","), self.unit.label())
    }
}

/// Plage de dates du filtre « Créé » ou « Modifié », saisie comme la colonne
/// l'affiche : en UTC, ou à l'heure du fuseau de la preuve. Champs vides : pas de borne.
#[derive(Clone, Default)]
struct DateRange {
    from: String,
    to: String,
}

impl DateRange {
    fn is_active(&self) -> bool {
        !self.from.trim().is_empty() || !self.to.trim().is_empty()
    }
    /// Bornes du filtre ; une borne illisible est ignorée (le panneau la
    /// signale). Elles sont saisies comme la colonne montre les dates.
    fn bounds(&self, horloge: &crate::dates::Horloge) -> Bornes {
        let ordre = horloge.format().ordre_date();
        let civil = (parse_date(&self.from, false, ordre).ok().flatten(), parse_date(&self.to, true, ordre).ok().flatten());
        Bornes { civil, utc: (civil.0.map(|c| horloge.civil_vers_utc(c)), civil.1.map(|c| horloge.civil_vers_utc(c))) }
    }
    /// Une date du fichier, selon sa base : une date UTC se compare aux bornes
    /// ramenées en UTC (la colonne la montre à l'heure du fuseau) ; une heure
    /// locale, telle qu'écrite, aux bornes telles que saisies.
    fn accepts_date(b: Bornes, t: Option<i64>, basis: oexplore_engine::catalog::TimeBasis) -> bool {
        DateRange::accepts(if basis == oexplore_engine::catalog::TimeBasis::Local { b.civil } else { b.utc }, t)
    }
    fn accepts(bounds: (Option<i64>, Option<i64>), t: Option<i64>) -> bool {
        match bounds {
            (None, None) => true,
            (lo, hi) => t.is_some_and(|t| lo.is_none_or(|l| t >= l) && hi.is_none_or(|h| t <= h)),
        }
    }
    fn summary(&self) -> String {
        match (self.from.trim(), self.to.trim()) {
            (a, "") => trf!("depuis {a}", "from {a}"),
            ("", b) => trf!("jusqu'au {b}", "until {b}"),
            (a, b) => trf!("{a} à {b}", "{a} to {b}"),
        }
    }
}

/// Bornes d'un filtre de dates : telles que saisies (secondes civiles) et
/// ramenées en UTC depuis l'heure du fuseau de la preuve.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Bornes {
    civil: (Option<i64>, Option<i64>),
    utc: (Option<i64>, Option<i64>),
}

/// Date saisie dans un filtre : « AAAA », « AAAA-MM » ou « AAAA-MM-JJ » (l'année
/// en tête se lit toujours) ; et, quand le format des dates met l'année à la
/// fin (`ordre`), comme il les montre : « MM/AAAA », « JJ/MM/AAAA » ou
/// « MM/JJ/AAAA ». Séparateurs : - / . ou :. Suivie ou non (après une espace
/// ou un T) de « HH », « HH:MM » ou « HH:MM:SS ».
/// Rend des secondes civiles (comptées comme si c'était de l'UTC). Une borne haute (`end`) va jusqu'au bout de
/// ce qui est écrit : « 2024 » s'arrête au 31 décembre 2024 à 23:59:59.
/// `Ok(None)` : champ vide ; `Err` : saisie illisible.
fn parse_date(text: &str, end: bool, ordre: OrdreDate) -> Result<Option<i64>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let num = |s: &str, range: std::ops::RangeInclusive<i64>| -> Result<i64, ()> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 4 {
            return Err(());
        }
        s.parse::<i64>().ok().filter(|v| range.contains(v)).ok_or(())
    };
    let days_in = |y: i64, m: i64| {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        catalog::days_from_civil(ny, nm, 1) - catalog::days_from_civil(y, m, 1)
    };
    let (date, time) = match text.split_once([' ', 'T']) {
        Some((d, t)) => (d, t.trim()),
        None => (text, ""),
    };
    let parts: Vec<&str> = date.split(['-', '/', '.', ':']).collect();
    let annee_en_tete = parts.len() == 1 || parts[0].len() == 4;
    let annee_a_la_fin = matches!(ordre, OrdreDate::JourMoisAnnee | OrdreDate::MoisJourAnnee) && parts.last().is_some_and(|p| p.len() == 4);
    let (y, m, d) = match parts.as_slice() {
        [y] => {
            let y = num(y, 1000..=9999)?;
            (y, if end { 12 } else { 1 }, if end { 31 } else { 1 })
        }
        [y, m] if annee_en_tete => {
            let (y, m) = (num(y, 1000..=9999)?, num(m, 1..=12)?);
            (y, m, if end { days_in(y, m) } else { 1 })
        }
        [y, m, d] if annee_en_tete => {
            let (y, m) = (num(y, 1000..=9999)?, num(m, 1..=12)?);
            (y, m, num(d, 1..=days_in(y, m))?)
        }
        // Année à la fin, comme le format des dates la montre.
        [m, y] if annee_a_la_fin => {
            let (y, m) = (num(y, 1000..=9999)?, num(m, 1..=12)?);
            (y, m, if end { days_in(y, m) } else { 1 })
        }
        [a, b, y] if annee_a_la_fin => {
            let (m, d) = if ordre == OrdreDate::MoisJourAnnee { (a, b) } else { (b, a) };
            let (y, m) = (num(y, 1000..=9999)?, num(m, 1..=12)?);
            (y, m, num(d, 1..=days_in(y, m))?)
        }
        _ => return Err(()),
    };
    // Une heure sans jour précis ne veut rien dire.
    if !time.is_empty() && parts.len() < 3 {
        return Err(());
    }
    let mut hms: [Option<i64>; 3] = [None; 3];
    if !time.is_empty() {
        let fields: Vec<&str> = time.split(':').collect();
        if fields.len() > 3 {
            return Err(());
        }
        for (i, f) in fields.iter().enumerate() {
            hms[i] = Some(num(f, 0..=[23, 59, 59][i])?);
        }
    }
    let fill = |v: Option<i64>, max: i64| v.unwrap_or(if end { max } else { 0 });
    let secs = fill(hms[0], 23) * 3600 + fill(hms[1], 59) * 60 + fill(hms[2], 59);
    Ok(Some(catalog::days_from_civil(y, m, d) * 86_400 + secs))
}

/// Saisies d'exemple d'un filtre de dates, dans l'ordre où le format des dates
/// les montre : (borne basse, borne haute, exemples, un mois).
fn exemples_dates(f: &FormatDate) -> (String, String, String, String) {
    let ordre = f.ordre_date();
    let sep = f.separateur_date().filter(|c| "-/.:".contains(*c));
    match ordre {
        OrdreDate::JourMoisAnnee | OrdreDate::MoisJourAnnee => {
            let s = sep.unwrap_or('/');
            let (jour, fin) = if ordre == OrdreDate::JourMoisAnnee { (format!("15{s}03{s}2024"), format!("31{s}12{s}2024")) } else { (format!("03{s}15{s}2024"), format!("12{s}31{s}2024")) };
            (format!("01{s}01{s}2024"), fin, format!("2024, 03{s}2024, {jour}, {jour} 14:30"), format!("03{s}2024"))
        }
        OrdreDate::AnneeMoisJour | OrdreDate::Autre => {
            let s = if ordre == OrdreDate::AnneeMoisJour { sep.unwrap_or('-') } else { '-' };
            (format!("2024{s}01{s}01"), format!("2024{s}12{s}31"), format!("2024, 2024{s}03, 2024{s}03{s}15, 2024{s}03{s}15 14:30"), format!("2024{s}03"))
        }
    }
}

/// États proposés par le filtre « État », dans l'ordre du panneau.
const N_STATUSES: usize = 5;
fn statuses() -> [(Status, &'static str); N_STATUSES] {
    [
    (Status::Allocated, tr!("Référencé normalement par le système de fichiers", "Referenced normally by the file system")),
    (Status::Deleted, tr!("Effacé, son entrée de métadonnées existe encore", "Deleted, its metadata entry still exists")),
    (Status::Orphan, tr!("Effacé, et son dossier parent a disparu ou a été réutilisé", "Deleted, and its parent folder has disappeared or been reused")),
    (Status::Carved, tr!("Retrouvé par carving, d'après sa signature", "Found by carving, from its signature")),
    (Status::Virtual, tr!("Ajouté par OExplore : objets enfants des conteneurs, espace non alloué, dossiers $Carving, $Instantanés…", "Added by OExplore: containers' child objects, unallocated space, $Carving, $Instantanés folders…")),
]
}

/// Verdicts proposés par le filtre « Entropie », avec leur nom dans le panneau.
const N_VERDICTS: usize = 6;
fn verdicts() -> [(Verdict, &'static str); N_VERDICTS] {
    [
    (Verdict::Low, tr!("Entropie faible", "Low entropy")),
    (Verdict::High, tr!("Entropie élevée", "High entropy")),
    (Verdict::HighExpected, tr!("Élevée, format compressé", "High, compressed format")),
    (Verdict::EncryptedSignature, tr!("Chiffré (structure reconnue)", "Encrypted (structure recognized)")),
    (Verdict::EncryptedProbable, tr!("Chiffrement probable", "Probable encryption")),
    (Verdict::TooSmall, tr!("Trop petit pour être mesuré", "Too small to be measured")),
]
}

/// Particularités proposées par le filtre de la colonne du même nom : les
/// mêmes que celles qu'elle affiche, avec leur explication.
const N_PARTICULARITIES: usize = 20;
fn particularities() -> [(u32, &'static str, &'static str); N_PARTICULARITIES] {
    [
    (catalog::F_HIDDEN, tr!("Caché", "Hidden"), tr!("Attribut « caché » (NTFS, FAT, Finder), ou nom commençant par un point (ext, APFS, HFS+)", "“Hidden” attribute (NTFS, FAT, Finder), or name starting with a period (ext, APFS, HFS+)")),
    (catalog::F_OS_SYSTEM, tr!("Attribut système", "System attribute"), tr!("Attribut « système » de NTFS et FAT : fichier du système d'exploitation (pagefile.sys, $Recycle.Bin…)", "NTFS and FAT “system” attribute: operating system file (pagefile.sys, $Recycle.Bin…)")),
    (catalog::F_SYSTEM, tr!("Métadonnées du système de fichiers", "File system metadata"), tr!("$MFT, $Bitmap, journal… : le système de fichiers lui-même", "$MFT, $Bitmap, journal…: the file system itself")),
    (catalog::F_ADS, tr!("Flux alternatif ou fourche de ressources", "Alternate stream or resource fork"), tr!("Flux de données alternatif NTFS, fourche de ressources HFS+", "NTFS alternate data stream, HFS+ resource fork")),
    (catalog::F_SYMLINK, tr!("Lien symbolique", "Symbolic link"), ""),
    (catalog::F_FS_COMPRESSED, tr!("Compressé par le système de fichiers", "Compressed by the file system"), tr!("Contenu compressé par NTFS ou par macOS, décompressé à la lecture", "Content compressed by NTFS or by macOS, decompressed when read")),
    (catalog::F_FS_ENCRYPTED, tr!("Chiffré par EFS", "Encrypted by EFS"), tr!("Chiffrement de fichiers de NTFS", "NTFS file encryption")),
    (catalog::F_NO_DATA, tr!("Contenu introuvable", "Content not found"), tr!("Métadonnées retrouvées, mais plus aucun pointeur vers les données", "Metadata found, but no pointer to the data any more")),
    (catalog::F_ONLINE, tr!("Contenu en ligne, non lu", "Content online, not read"), tr!("Fichier OneDrive, iCloud… que le poste n'a pas téléchargé : listé en mode logique, jamais ouvert, car le lire l'écrirait sur le support examiné", "OneDrive, iCloud… file the computer has not downloaded: listed in logical mode, never opened, since reading it would write it onto the examined medium")),
    (catalog::F_OVERWRITTEN, tr!("Emplacement réattribué depuis l'effacement", "Location reallocated since deletion"), tr!("Les données d'origine ont pu être écrasées par un autre fichier", "The original data may have been overwritten by another file")),
    (catalog::F_JOURNAL, tr!("Retrouvé dans le journal HFS+", "Found in the HFS+ journal"), tr!("Entrée lue dans une copie ancienne du catalogue", "Entry read in an old copy of the catalog")),
    (catalog::F_SNAPSHOT_ONLY, tr!("Gardé par un instantané APFS", "Kept by an APFS snapshot"), tr!("Effacé du volume depuis l'instantané, contenu intact", "Deleted from the volume since the snapshot, content intact")),
    // L'objet enfant lui-même se repère par la colonne « Parenté ».
    (
        catalog::F_ARCHIVE_ENCRYPTED,
        tr!("Chiffré dans l'archive", "Encrypted in the archive"),
        tr!("Entrée d'une archive ZIP ou 7-Zip protégée par un mot de passe : son contenu se lit avec le bon (Traitements > Mots de passe des archives)", "Entry of a password-protected ZIP or 7-Zip archive: its content can be read with the right one (Processing > Archive passwords)"),
    ),
    (catalog::F_EMBED_RAW, tr!("Contenu brut (non décodé)", "Raw content (not decoded)"), tr!("Objet enfant chiffré par un procédé non pris en charge, ou compressé par une méthode qu'OExplore ne sait pas décoder : octets tels que stockés", "Child object encrypted by an unsupported scheme, or compressed by a method OExplore cannot decode: bytes as stored")),
    (catalog::F_HARDLINK, tr!("Autre nom (lien physique)", "Other name (hard link)"), tr!("Fichier NTFS qui porte plusieurs noms : celui-ci est un nom supplémentaire, même contenu et mêmes dates", "NTFS file bearing several names: this one is an additional name, same content and same dates")),
    (catalog::F_REPARSE, tr!("Point d'analyse", "Reparse point"), tr!("Lien symbolique, jonction, fichier OneDrive ou compressé par Windows (NTFS)", "Symbolic link, junction, OneDrive file or file compressed by Windows (NTFS)")),
    (catalog::F_WOF, tr!("Compressé par Windows (WOF)", "Compressed by Windows (WOF)"), tr!("CompactOS : contenu décompressé à la lecture depuis le flux WofCompressedData (XPRESS ou LZX)", "CompactOS: content decompressed when read from the WofCompressedData stream (XPRESS or LZX)")),
    (catalog::F_INDEX_SLACK, tr!("Retrouvé dans un index ($I30)", "Found in an index ($I30)"), tr!("Nom, taille et dates lus dans l'espace libre de l'index d'un dossier NTFS ; sans contenu", "Name, size and dates read in the free space of an NTFS folder index; without content")),
    (
        catalog::F_TORN,
        tr!("Métadonnées incohérentes", "Inconsistent metadata"),
        tr!("Enregistrement NTFS à l'écriture interrompue, fichier NTFS dont les fragments ne se suivent pas (fragment manquant ou en double : la partie manquante se lit en zéros, comptés comme manquants), ou inode ext4 dont la somme de contrôle est fausse : altéré, ou mêlant deux états", "NTFS record with an interrupted write, NTFS file whose fragments do not follow each other (missing or duplicate fragment: the missing part reads as zeros, counted as missing), or ext4 inode whose checksum is wrong: altered, or mixing two states"),
    ),
    (catalog::F_CRC_BAD, tr!("Somme de contrôle fausse", "Wrong checksum"), tr!("Objet enfant (ZIP) dont le CRC-32 ne correspond pas au contenu décodé", "Child object (ZIP) whose CRC-32 does not match the decoded content")),
]
}

/// Particularités d'un élément en clair, séparées par des virgules (manifestes, listes).
pub fn particularities_text(flags: u32) -> String {
    particularities().iter().filter(|p| flags & p.0 != 0).map(|p| p.1).collect::<Vec<_>>().join(", ")
}

/// Reconnaissance du type, pour le filtre « Type (signature) ».
#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeOrigin {
    Any,
    /// Type lu dans le contenu.
    Content,
    /// Type déduit de la seule extension (estompé dans la liste).
    Extension,
    /// Aucun type reconnu.
    Unknown,
}

impl TypeOrigin {
    const ALL: [TypeOrigin; 4] = [TypeOrigin::Any, TypeOrigin::Content, TypeOrigin::Extension, TypeOrigin::Unknown];

    fn label(self) -> &'static str {
        match self {
            TypeOrigin::Any => tr!("Reconnu ou non", "Recognized or not"),
            TypeOrigin::Content => tr!("Reconnu par la signature", "Recognized by the signature"),
            TypeOrigin::Extension => tr!("D'après l'extension seule", "From the extension only"),
            TypeOrigin::Unknown => tr!("Non reconnu", "Not recognized"),
        }
    }
    fn accepts(self, ident: &Ident) -> bool {
        match self {
            TypeOrigin::Any => true,
            TypeOrigin::Content => ident.by_content,
            TypeOrigin::Extension => !ident.by_content && !ident.type_name().is_empty(),
            TypeOrigin::Unknown => ident.type_name().is_empty(),
        }
    }
}

/// Empreinte calculée ou non, pour le filtre « Empreinte numérique ».
#[derive(Clone, Copy, PartialEq, Eq)]
enum HashState {
    Any,
    Computed,
    Missing,
}

impl HashState {
    const ALL: [HashState; 3] = [HashState::Any, HashState::Computed, HashState::Missing];

    fn label(self) -> &'static str {
        match self {
            HashState::Any => tr!("Calculée ou non", "Computed or not"),
            HashState::Computed => tr!("Empreinte calculée", "Hash computed"),
            HashState::Missing => tr!("Empreinte pas encore calculée", "Hash not yet computed"),
        }
    }
}

/// Filtre de la colonne « Intégrité » : le contenu du fichier est-il là en
/// entier ? Établi sans lire le contenu ni calculer d'empreinte (voir
/// `Volume::completeness`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Integrity {
    /// Filtre sans effet : tous les fichiers.
    Ignored,
    /// Aucun octet du contenu ne manque.
    Complete,
    /// Des octets manquent, ou le fichier est tronqué.
    Incomplete,
}

impl Integrity {
    const ALL: [Integrity; 3] = [Integrity::Ignored, Integrity::Complete, Integrity::Incomplete];

    fn label(self) -> &'static str {
        match self {
            Integrity::Ignored => tr!("Ignoré (tous les fichiers)", "Ignored (all files)"),
            Integrity::Complete => tr!("Complet", "Complete"),
            Integrity::Incomplete => tr!("Incomplet", "Incomplete"),
        }
    }

    fn tip(self) -> &'static str {
        match self {
            Integrity::Ignored => tr!("Le filtre ne retire aucun fichier", "The filter removes no file"),
            Integrity::Complete => tr!("Fichiers dont tout le contenu est présent dans la preuve", "Files whose whole content is present in the evidence"),
            Integrity::Incomplete => {
                tr!("Fichiers dont une partie du contenu manque : taille déclarée plus grande que ce que décrivent les métadonnées, \
                 emplacement perdu, données au-delà de la fin de l'image (image tronquée), zones que l'outil d'acquisition n'a pas eues \
                 (E01, AFF4), extents absents d'un disque virtuel, secteurs illisibles déjà rencontrés, fichier carvé dont la fin \
                 n'a pas été retrouvée ou n'est qu'estimée. Ce qui manque se lit comme des zéros ; l'empreinte d'un tel fichier ne prouve rien du fichier d'origine.", "Files of which part of the content is missing: declared size larger than what the metadata describe, lost location, data beyond the end of the image (truncated image), areas the acquisition tool did not get (E01, AFF4), extents missing from a virtual disk, unreadable sectors already encountered, carved file whose end was not found or is only estimated. What is missing reads as zeros; the hash of such a file proves nothing about the original file.")
            }
        }
    }

    /// Vrai si le fichier relève de ce choix.
    fn accepts(self, c: Completeness) -> bool {
        match self {
            Integrity::Ignored => true,
            Integrity::Complete => c.is_complete(),
            Integrity::Incomplete => !c.is_complete(),
        }
    }
}

/// Ce que montre la colonne « Intégrité » pour un fichier.
pub fn integrity_text(c: Completeness) -> String {
    let plural = |m: u64| if m > 1 { "s" } else { "" };
    let amount = |m: u64| if m < 1024 { trf!("{m} octet{}", "{m} byte{}", plural(m)) } else { fmt_size(m) };
    match (c.missing, c.truncated) {
        (0, false) if c.estimated => tr!("Non établie · fin estimée", "Not established · estimated end").into(),
        (m, false) if c.estimated => trf!("Incomplet · {} manquant{}, fin estimée", "Incomplete · {} missing{}, estimated end", amount(m), plural(m)),
        (0, false) => tr!("Complet", "Complete").into(),
        (0, true) => tr!("Incomplet · fin non retrouvée", "Incomplete · end not found").into(),
        (m, false) => trf!("Incomplet · {} manquant{}", "Incomplete · {} missing{}", amount(m), plural(m)),
        (m, true) => trf!("Incomplet · {} manquant{}, fin non retrouvée", "Incomplete · {} missing{}, end not found", amount(m), plural(m)),
    }
}

/// Ce qu'il faut savoir d'un contenu qui n'est pas complet (bulle d'aide).
pub fn integrity_detail(c: Completeness, size: u64) -> String {
    let mut text = Vec::new();
    if c.missing > 0 {
        text.push(trf!("{} octet(s) du contenu manquent sur {} : ils se lisent comme des zéros.", "{} byte(s) of the content are missing out of {}: they read as zeros.", c.missing, size));
    }
    if c.truncated {
        text.push(tr!("Fichier carvé dont seul le début a été retrouvé : sa longueur réelle est inconnue.", "Carved file of which only the beginning was found: its real length is unknown.").into());
    }
    if c.estimated {
        text.push(tr!("Fichier carvé dont le format n'écrit pas la longueur : des octets peuvent manquer à la fin, ou s'y trouver en trop.", "Carved file whose format does not write its length: bytes may be missing at the end, or there may be extra ones.").into());
    }
    text.push(tr!("L'empreinte de ce fichier ne prouve rien du fichier d'origine.", "This file's hash proves nothing about the original file.").into());
    text.join(" ")
}

/// Ce que les cellules d'un élément prennent ailleurs que dans le catalogue
/// de la preuve : l'horloge, et ce que la session sait de lui (empreintes
/// calculées, balise, jeu d'empreintes). La liste le lit dans `Shared` ; un
/// export l'emporte relevé (`ColonnesExport`), pour écrire hors de l'interface.
trait Connu {
    fn horloge(&self) -> &crate::dates::Horloge;
    fn empreintes(&self, key: Key) -> Option<&oexplore_engine::hash::Hashes>;
    /// Les balises de l'élément en une ligne (« à verser, photo »).
    fn balise(&self, key: Key) -> Option<String>;
    /// « Connu (nom du jeu) », « À signaler (nom du jeu) ».
    fn jeu(&self, key: Key) -> Option<String>;
    /// Numéro de l'élément dans la liste de l'onglet, si on le connaît.
    fn rang(&self, _key: Key) -> Option<usize> {
        None
    }
}

impl Connu for Shared {
    fn horloge(&self) -> &crate::dates::Horloge {
        &self.horloge
    }
    fn empreintes(&self, key: Key) -> Option<&oexplore_engine::hash::Hashes> {
        self.hash(key)
    }
    fn balise(&self, key: Key) -> Option<String> {
        self.tags.get(&key).filter(|b| !b.is_empty()).map(crate::balises::texte)
    }
    fn jeu(&self, key: Key) -> Option<String> {
        self.known(key).map(|(kind, name)| format!("{} ({name})", kind.label()))
    }
}

/// Type montré : celui du contenu ; un lien symbolique n'est que cela, quelle
/// que soit l'extension de son nom.
fn type_text(node: &Node, ident: &Ident) -> &'static str {
    if node.is_symlink() { tr!("Lien symbolique", "Symbolic link") } else { ident.type_label() }
}

/// Texte d'une cellule de la liste, tel qu'il s'affiche, en entier (le
/// tableau le tronque à la largeur de la colonne) ; vide pour une cellule
/// vide. Il est dessiné, et copié par le menu contextuel de la cellule.
/// `details` : ce qui a fait figurer chaque élément dans le résultat que
/// montre l'onglet (colonne « Résultat »).
#[allow(clippy::too_many_arguments)]
fn cell_text<S: Connu + ?Sized>(sh: &S, vol: &Volume, key: Key, node: &Node, ident: &Ident, meta: &Meta, c: Col, details: Option<&HashMap<Key, String>>) -> String {
    let incomplete = |h: &str, complete: bool| if complete { h.to_string() } else { trf!("{h} (incomplète)", "{h} (incomplete)") };
    match c {
        Col::Rank => sh.rang(key).map(|n| n.to_string()).unwrap_or_default(),
        Col::Name => node.name.clone(),
        Col::Size if node.is_dir => String::new(),
        Col::Size => fmt_size(node.size),
        Col::Type if node.is_dir => tr!("Dossier", "Folder").into(),
        Col::Type => type_text(node, ident).to_string(),
        Col::Created | Col::Modified | Col::Accessed => {
            let which = match c {
                Col::Created => 0,
                Col::Modified => 1,
                _ => 2,
            };
            node.stamp(which).map(|st| sh.horloge().short(st.secs, node.basis)).unwrap_or_default()
        }
        Col::Changed => node.changed().map(|st| sh.horloge().short(st.secs, node.basis)).unwrap_or_default(),
        Col::Reference if node.status == Status::Virtual || node.status == Status::Carved => String::new(),
        Col::Reference => node.fs_ref.to_string(),
        Col::Sha1 => sh.empreintes(key).map(|h| incomplete(&h.sha1, h.complete())).unwrap_or_default(),
        Col::Sha256 => sh.empreintes(key).map(|h| incomplete(&h.sha256, h.complete())).unwrap_or_default(),
        Col::Hash => sh.empreintes(key).map(|h| incomplete(&h.md5, h.complete())).unwrap_or_default(),
        Col::Tag => sh.balise(key).unwrap_or_default(),
        Col::Known => sh.jeu(key).unwrap_or_default(),
        Col::Status => node.status.label().to_string(),
        Col::Integrity if node.is_dir => String::new(),
        Col::Integrity => integrity_text(vol.completeness(key.1)),
        Col::Kinship => Kin::shown(&vol.catalog, key.1).to_string(),
        Col::Entropy => match meta.entropy {
            Some(e) => format!("{:.2}  {}{}", e.entropy, e.verdict.label(), if e.container { tr!(" · conteneur possible", " · possible container") } else { "" }),
            None if ident.encrypted_hint => tr!("chiffré (structure reconnue)", "encrypted (structure recognized)").into(),
            None => String::new(),
        },
        Col::Details => match details.and_then(|d| d.get(&key)) {
            Some(d) => d.clone(),
            None => hints(node, ident).join(", "),
        },
        Col::Place => format!("{}{}", vol.short_place(), vol.catalog.path(node.parent)),
    }
}

/// Texte d'une cellule pour le CSV d'un export (fichiers ou liste) : celui de
/// la liste (`cell_text`), sauf les dates, écrites en entier comme dans les
/// Propriétés (fraction de seconde à la précision d'origine, base et
/// décalage), et la taille, en octets.
#[allow(clippy::too_many_arguments)]
fn export_cell_text<S: Connu + ?Sized>(sh: &S, vol: &Volume, key: Key, node: &Node, ident: &Ident, meta: &Meta, c: Col, details: Option<&HashMap<Key, String>>) -> String {
    let full = |st: Option<catalog::Stamp>| st.map(|st| sh.horloge().full(st, node.precision, node.basis)).unwrap_or_default();
    match c {
        Col::Size if node.is_dir => String::new(),
        Col::Size => node.size.to_string(),
        Col::Created => full(node.stamp(0)),
        Col::Modified => full(node.stamp(1)),
        Col::Accessed => full(node.stamp(2)),
        Col::Changed => full(node.changed()),
        _ => cell_text(sh, vol, key, node, ident, meta, c, details),
    }
}

/// Le CSV d'un export de fichiers : les colonnes affichées dans la liste, dans
/// leur ordre et sous leurs titres, et pour chaque élément le texte de ses cellules.
#[derive(Clone, Default, Debug)]
pub struct TableauExport {
    pub titres: Vec<String>,
    pub lignes: HashMap<Key, Vec<String>>,
}

/// Les colonnes affichées, relevées dans l'interface pour écrire un CSV sur
/// le fil d'un traitement, en flux (la liste des éléments sélectionnés peut
/// en compter des millions) : leurs titres, et de chaque élément ce que la
/// session en sait hors du catalogue, pour les seules colonnes affichées qui
/// s'en servent. Le reste (nom, taille, dates, état, emplacement…) est lu
/// dans la preuve au moment d'écrire la ligne : le CSV a les mêmes cellules
/// que celui d'un export de fichiers (`tableau_export`).
#[derive(Default)]
pub struct ColonnesExport {
    colonnes: Vec<Col>,
    pub titres: Vec<String>,
    horloge: crate::dates::Horloge,
    /// Type reconnu (colonnes « Type », « Entropie », « Particularités »).
    idents: HashMap<Key, Ident>,
    entropies: HashMap<Key, oexplore_engine::entropy::EntropyResult>,
    empreintes: HashMap<Key, oexplore_engine::hash::Hashes>,
    balises: HashMap<Key, String>,
    jeux: HashMap<Key, String>,
    /// Ce qui a fait figurer l'élément dans le résultat de l'onglet.
    details: HashMap<Key, String>,
    /// Numéro de l'élément dans la liste de l'onglet, s'il y est (colonne « N° »).
    rangs: HashMap<Key, usize>,
}

impl Connu for ColonnesExport {
    fn horloge(&self) -> &crate::dates::Horloge {
        &self.horloge
    }
    fn empreintes(&self, key: Key) -> Option<&oexplore_engine::hash::Hashes> {
        self.empreintes.get(&key)
    }
    fn balise(&self, key: Key) -> Option<String> {
        self.balises.get(&key).cloned()
    }
    fn jeu(&self, key: Key) -> Option<String> {
        self.jeux.get(&key).cloned()
    }
    fn rang(&self, key: Key) -> Option<usize> {
        self.rangs.get(&key).copied()
    }
}

impl ColonnesExport {
    /// Colonnes affichées (communes à tous les onglets) et ce qu'il faut pour
    /// écrire les cellules de ces éléments ; `hits` : le résultat que montre
    /// l'onglet, dont la dernière colonne dit alors « Résultat ».
    pub fn relever(sh: &Shared, hits: Option<&HitSet>, keys: &[Key]) -> ColonnesExport {
        let colonnes = sh.columns.visible();
        let resultat = hits.is_some_and(|h| !h.detail.is_empty());
        let titres = colonnes
            .iter()
            .map(|&c| match c {
                Col::Details if resultat => tr!("Résultat", "Result").to_string(),
                Col::Size => tr!("Taille (octets)", "Size (bytes)").to_string(),
                c => c.label().to_string(),
            })
            .collect();
        let affichee = |c: Col| colonnes.contains(&c);
        let (type_, entropie, details) = (affichee(Col::Type), affichee(Col::Entropy), affichee(Col::Details));
        let (empreintes, balise, jeu) = ([Col::Hash, Col::Sha1, Col::Sha256].into_iter().any(affichee), affichee(Col::Tag), affichee(Col::Known));
        let mut r = ColonnesExport { horloge: sh.horloge.clone(), titres, ..Default::default() };
        let Some(ev) = &sh.ev else {
            r.colonnes = colonnes;
            return r;
        };
        for &key in keys {
            if !ev.volumes.get(key.0 as usize).is_some_and(|v| (key.1 as usize) < v.catalog.nodes.len()) {
                continue;
            }
            if type_ || entropie || details {
                r.idents.insert(key, sh.ident(key));
            }
            if let Some(e) = sh.meta(key).entropy.filter(|_| entropie) {
                r.entropies.insert(key, e);
            }
            if let Some(h) = sh.hash(key).filter(|_| empreintes) {
                r.empreintes.insert(key, h.clone());
            }
            if let Some(b) = Connu::balise(sh, key).filter(|_| balise) {
                r.balises.insert(key, b);
            }
            if let Some(j) = jeu.then(|| Connu::jeu(sh, key)).flatten() {
                r.jeux.insert(key, j);
            }
            if let Some(d) = hits.and_then(|h| h.detail.get(&key)).filter(|_| details) {
                r.details.insert(key, d.clone());
            }
        }
        r.colonnes = colonnes;
        r
    }

    /// Relève le numéro de ces éléments dans la liste de l'onglet, si la
    /// colonne « N° » est affichée. Un élément qui n'est pas dans la liste (le
    /// contenu d'un dossier exporté) n'en a pas.
    fn numeroter(&mut self, liste: &[Key], keys: &[Key]) {
        if self.colonnes.contains(&Col::Rank) {
            let voulus: HashSet<Key> = keys.iter().copied().collect();
            self.rangs = liste.iter().enumerate().filter(|(_, k)| voulus.contains(k)).map(|(i, &k)| (k, i + 1)).collect();
        }
    }

    /// Les titres et les cellules de ces éléments, pour le CSV d'un export de fichiers.
    fn tableau(self, sh: &Shared, keys: &[Key]) -> TableauExport {
        let Some(ev) = &sh.ev else { return TableauExport::default() };
        let lignes = keys.iter().filter_map(|&k| self.ligne(ev, k).map(|l| (k, l))).collect();
        TableauExport { titres: self.titres, lignes }
    }

    /// Nombre de colonnes.
    pub fn len(&self) -> usize {
        self.colonnes.len()
    }

    /// Les cellules de l'élément, dans l'ordre des titres ; `None` s'il n'est
    /// pas dans la preuve.
    pub fn ligne(&self, ev: &oexplore_engine::Evidence, key: Key) -> Option<Vec<String>> {
        let vol = ev.volumes.get(key.0 as usize).filter(|v| (key.1 as usize) < v.catalog.nodes.len())?;
        let node = vol.node(key.1);
        let ident = self.idents.get(&key).copied().unwrap_or_default();
        let meta = Meta { entropy: self.entropies.get(&key).copied(), ..Meta::default() };
        Some(self.colonnes.iter().map(|&c| export_cell_text(self, vol, key, node, &ident, &meta, c, Some(&self.details))).collect())
    }
}

/// Colonnes affichées (communes à tous les onglets) et cellules de ces
/// éléments ; `hits` : le résultat que montre l'onglet, dont la dernière
/// colonne dit « Résultat ».
pub fn tableau_export(sh: &Shared, hits: Option<&HitSet>, keys: &[Key]) -> TableauExport {
    ColonnesExport::relever(sh, hits, keys).tableau(sh, keys)
}

/// Un filtre du panneau : celui d'une colonne de la liste. Le tri des icônes
/// et logos est une case du filtre Type, sous « Images ».
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Section {
    Col(Col),
    /// Emplacement : le filtre de la colonne du même nom.
    Place,
    /// Recherche dans le contenu indexé : en tête du panneau.
    Contenu,
}

impl Section {
    /// Tous les filtres du panneau, dans l'ordre par défaut des colonnes.
    fn all() -> impl Iterator<Item = Section> {
        std::iter::once(Section::Contenu).chain(Col::ALL.iter().filter_map(|c| c.section()))
    }

    /// Les filtres du panneau : la recherche dans le contenu en tête, puis
    /// ceux des colonnes dans l'ordre de la liste.
    fn ordered(columns: &Columns) -> Vec<Section> {
        let mut v = vec![Section::Contenu];
        v.extend(columns.order.iter().filter_map(|e| e.0.section()));
        v
    }

    /// Le traitement que ce filtre attend, s'il n'a encore rien donné : sans
    /// lui, ses cases ne retiendraient rien. Lu dans ce que la session sait
    /// (résultats des traitements, ou rechargés avec une affaire).
    fn manque(self, sh: &Shared) -> Option<&'static str> {
        let empreintes = !sh.hashes().is_empty();
        match self {
            Section::Contenu if sh.contenu.index.is_none() && sh.contenu.couverture.is_empty() => {
                Some(tr!("Le contenu n'a pas encore été indexé : ce filtre attend l'indexation (menu Traitements > Indexer le contenu…).", "The content has not yet been indexed: this filter is waiting for the indexing (Processing menu > Index the content…)."))
            }
            Section::Col(Col::Entropy) if !sh.entropie_mesuree() => {
                Some(tr!("L'entropie n'a encore été mesurée sur aucun fichier : ce filtre attend la détection des fichiers chiffrés (menu Traitements).", "Entropy has not yet been measured on any file: this filter is waiting for encrypted file detection (Processing menu)."))
            }
            Section::Col(Col::Hash) if !empreintes => Some(tr!("Aucune empreinte calculée : ce filtre attend le calcul des empreintes (menu Traitements).", "No hash computed: this filter is waiting for the hash computation (Processing menu).")),
            Section::Col(Col::Known) if sh.hashsets.lists.is_empty() => {
                Some(tr!("Aucun jeu d'empreintes importé : ce filtre attend un jeu d'empreintes (menu Traitements > Jeux d'empreintes…), puis le calcul des empreintes.", "No hash set imported: this filter is waiting for a hash set (Processing menu > Hash sets…), then for the hash computation."))
            }
            Section::Col(Col::Known) if !empreintes => Some(tr!("Aucune empreinte calculée : ce filtre attend le calcul des empreintes (menu Traitements).", "No hash computed: this filter is waiting for the hash computation (Processing menu).")),
            Section::Col(Col::Kinship) if !sh.objets_enfants() => {
                Some(tr!("Aucun objet enfant extrait : ce filtre attend l'extraction des objets enfants des conteneurs (menu Traitements).", "No child object extracted: this filter is waiting for the extraction of child objects from containers (Processing menu)."))
            }
            _ => None,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Section::Col(Col::Details) => tr!("Particularités", "Flags"),
            // Le filtre de la colonne « MD5 » porte aussi sur SHA-1 et SHA-256.
            Section::Col(Col::Hash) => tr!("Empreinte numérique", "Hash"),
            Section::Col(c) => c.label(),
            Section::Place => tr!("Emplacement", "Location"),
            Section::Contenu => tr!("Recherche dans le contenu", "Content search"),
        }
    }
}

/// Les filtres d'un onglet, un par colonne de la liste. Ils se combinent : un
/// élément doit satisfaire chacun d'eux. Leurs cases ont trois états (voir
/// `Coche`) : dans un même filtre, les cases cochées s'additionnent (il suffit
/// d'en remplir une), et une seule case « sauf » remplie écarte l'élément.
#[derive(Clone)]
struct Filter {
    // Nom
    text: String,
    mode: SearchMode,
    in_path: bool,
    /// Liste de termes chargée d'un fichier, à la place du texte saisi : un
    /// terme par ligne, lu selon `mode`, l'un ou l'autre.
    nom_liste: Option<Liste>,
    // Taille
    size_min: SizeBound,
    size_max: SizeBound,
    // Type (signature) : en tête, la case « Dossiers » (seulement les
    // dossiers, ou sauf eux), puis une case par entrée de `Category::ALL`.
    dossiers: Coche,
    cats: [Coche; Category::ALL.len()],
    /// Sous « Images » cochée, et seulement alors, la case « Icônes et
    /// logos », reconnus à leurs pixels (`icon_detect`) : cochée, les images
    /// retenues ne sont que des icônes ; « sauf », les icônes sont écartées.
    /// Utilisable une fois la détection lancée (`Shared::icones_examinees`).
    /// Aucun fichier n'est touché : les images de la liste pas encore
    /// examinées le sont en tâche de fond, et la liste se met à jour à mesure.
    icones: Coche,
    /// Sous une catégorie cochée, les extensions cochées ou « sauf » ; une
    /// extension absente est vide. Par défaut aucune : toutes les extensions
    /// d'une catégorie cochée sont retenues, y compris celles qui apparaissent
    /// ensuite (types identifiés entre-temps).
    extensions: HashMap<Category, BTreeMap<String, Coche>>,
    origin: TypeOrigin,
    // Créé, Modifié
    created: DateRange,
    modified: DateRange,
    // État : une case par entrée de `STATUSES`.
    status: [Coche; N_STATUSES],
    // Parenté : une case par entrée de `Kin::ALL`.
    kin: [Coche; Kin::ALL.len()],
    // Entropie
    encrypted: Coche,
    verdicts: [Coche; N_VERDICTS],
    container: Coche,
    unmeasured: Coche,
    // Empreinte numérique
    hash: String,
    hash_state: HashState,
    duplicates: Coche,
    // Intégrité
    integrity: Integrity,
    // Particularités
    flags: [Coche; N_PARTICULARITIES],
    mismatch: Coche,
    /// Éléments balisés par l'examinateur ; « sauf » : les éléments sans
    /// aucune balise (ce qui reste à examiner).
    balise: Coche,
    /// Balises (nom exact) cochées ou « sauf » ; une balise absente est vide.
    /// Un élément peut en porter plusieurs : il est gardé s'il porte l'une des
    /// balises cochées, écarté s'il porte l'une de celles à « sauf ».
    balises: BTreeMap<String, Coche>,
    /// Fichiers qu'un jeu d'empreintes signale.
    flagged: Coche,
    // Emplacement
    place: String,
    // Recherche dans le contenu : la requête, telle que saisie.
    contenu: String,
    /// La requête est une expression régulière (cherchée dans tout le texte extrait).
    contenu_regex: bool,
    /// Fichiers que l'indexation n'a pas lus (couverture).
    non_indexes: Coche,
    /// Liste de termes chargée d'un fichier, à la place de la requête saisie :
    /// un terme (ou une expression régulière, case cochée) par ligne, l'un ou l'autre.
    contenu_liste: Option<Liste>,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter {
            text: String::new(),
            mode: SearchMode::Text,
            in_path: false,
            nom_liste: None,
            size_min: SizeBound { on: false, value: 1.0, unit: SizeUnit::M },
            size_max: SizeBound { on: false, value: 10.0, unit: SizeUnit::M },
            dossiers: Coche::Vide,
            cats: [Coche::Vide; Category::ALL.len()],
            icones: Coche::Vide,
            extensions: HashMap::new(),
            origin: TypeOrigin::Any,
            created: DateRange::default(),
            modified: DateRange::default(),
            status: [Coche::Vide; N_STATUSES],
            kin: [Coche::Vide; Kin::ALL.len()],
            encrypted: Coche::Vide,
            verdicts: [Coche::Vide; N_VERDICTS],
            container: Coche::Vide,
            unmeasured: Coche::Vide,
            hash: String::new(),
            hash_state: HashState::Any,
            duplicates: Coche::Vide,
            integrity: Integrity::Ignored,
            flags: [Coche::Vide; N_PARTICULARITIES],
            mismatch: Coche::Vide,
            balise: Coche::Vide,
            balises: BTreeMap::new(),
            flagged: Coche::Vide,
            place: String::new(),
            contenu: String::new(),
            contenu_regex: false,
            non_indexes: Coche::Vide,
            contenu_liste: None,
        }
    }
}

/// Rang d'une catégorie dans `Category::ALL` (et dans `Filter::cats`).
fn rang_categorie(c: Category) -> usize {
    Category::ALL.iter().position(|&x| x == c).unwrap_or(Category::ALL.len() - 1)
}

impl Filter {
    /// La recherche dans le contenu saisie (vide si aucune).
    fn demande_contenu(&self) -> crate::contenu::Demande {
        match &self.contenu_liste {
            Some(l) => crate::contenu::Demande::liste(l.clone(), self.contenu_regex),
            None => crate::contenu::Demande::new(&self.contenu, self.contenu_regex),
        }
    }

    /// Traduit la recherche par nom en critère ; `Err` porte le message à afficher sous le champ.
    fn matcher(&self) -> Result<Matcher, String> {
        if let Some(l) = &self.nom_liste {
            return matcher_liste(l, self.mode);
        }
        let text = self.text.trim();
        if text.is_empty() {
            return Ok(Matcher::All);
        }
        let build = |pattern: &str| regex::RegexBuilder::new(pattern).case_insensitive(true).size_limit(4 << 20).build().map(Matcher::Re).map_err(regex_error);
        match self.mode {
            SearchMode::Text => Ok(Matcher::Sub(text.to_lowercase())),
            SearchMode::Glob => build(&glob_regex(text)),
            SearchMode::Regex => build(text),
        }
    }

    /// Débuts d'empreinte cherchés, en minuscules : un ou plusieurs, séparés
    /// par des espaces, virgules ou points-virgules (une liste collée, une
    /// empreinte par ligne, arrive ainsi). Vide : champ vide.
    fn hash_prefixes(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for t in self.hash.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')).filter(|t| !t.is_empty()) {
            if t.len() < 4 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(trf!("« {t} » : une empreinte s'écrit en hexadécimal, au moins 4 caractères.", "“{t}”: a hash is written in hexadecimal, at least 4 characters."));
            }
            out.push(t.to_ascii_lowercase());
        }
        Ok(out)
    }

    /// Une saisie qui cherche dans tout le dossier : la liste descend alors dans
    /// les sous-dossiers, et la colonne « Emplacement » dit où est chaque élément.
    fn searching(&self) -> bool {
        self.is_active(Section::Col(Col::Name)) || !self.hash.trim().is_empty() || !self.place.trim().is_empty() || self.by_kin() || self.is_active(Section::Contenu)
    }

    /// Filtre « Parent » ou « Enfant » cochés (ou « sauf Aucune », qui ne
    /// garde qu'eux) : les objets enfants sont rangés sous leur conteneur, donc
    /// la liste descend dans tous les sous-dossiers et dans les conteneurs,
    /// comme une recherche.
    fn by_kin(&self) -> bool {
        self.kin[1] == Coche::Oui || self.kin[2] == Coche::Oui || self.kin[0] == Coche::Sauf
    }

    /// Un filtre propre aux fichiers retient ce qu'un dossier n'a pas (une
    /// taille, une entropie, une empreinte, un contenu…) : les dossiers sont
    /// alors écartés. Une case « sauf » ne le fait pas : un dossier n'est ni
    /// chiffré, ni un doublon, il reste donc listé. Le filtre Type, qui a sa
    /// case « Dossiers », est à part (voir `type_garde_les_dossiers`).
    fn fichiers_seulement(&self) -> bool {
        let oui = |c: &Coche| *c == Coche::Oui;
        self.size_min.on
            || self.size_max.on
            || [self.encrypted, self.container, self.unmeasured].iter().any(oui)
            || self.verdicts.iter().any(oui)
            || !self.hash.trim().is_empty()
            || self.hash_state != HashState::Any
            || oui(&self.duplicates)
            || self.integrity != Integrity::Ignored
            || !self.contenu.trim().is_empty()
            || self.contenu_liste.is_some()
            || oui(&self.non_indexes)
    }

    /// Le filtre Type garde-t-il les dossiers ? Sa case « Dossiers » cochée :
    /// oui, même avec des types de fichiers cochés (il suffit d'une case
    /// cochée) ; à « - » : non. Vide : oui, sauf si un type de fichier est
    /// coché ou la reconnaissance choisie, ce qu'un dossier n'a pas. Un type
    /// à « - » seul les garde : un dossier n'est pas une image.
    fn type_garde_les_dossiers(&self) -> bool {
        match self.dossiers {
            Coche::Oui => true,
            Coche::Sauf => false,
            Coche::Vide => !self.cats.contains(&Coche::Oui) && self.origin == TypeOrigin::Any,
        }
    }

    /// La case « Icônes et logos », qui ne vaut que sous « Images » cochée.
    fn icones_effectives(&self) -> Coche {
        if self.cat(Category::Image) == Coche::Oui {
            self.icones
        } else {
            Coche::Vide
        }
    }

    /// Le filtre Type regarde-t-il le type des fichiers (une catégorie
    /// remplie, ou la reconnaissance) ? Sinon, sa seule case « Dossiers »
    /// n'a besoin d'aucun type identifié.
    fn types_de_fichiers(&self) -> bool {
        self.cats.iter().any(|c| !c.est_vide()) || self.origin != TypeOrigin::Any
    }

    /// État de la case d'une catégorie du filtre Type.
    fn cat(&self, c: Category) -> Coche {
        self.cats[rang_categorie(c)]
    }

    /// Change la case d'une catégorie : elle repart sans extension marquée
    /// (toutes retenues si elle est cochée).
    fn set_cat(&mut self, c: Category, etat: Coche) {
        self.cats[rang_categorie(c)] = etat;
        self.extensions.remove(&c);
        // « Images » décochée : la case des icônes, qui n'apparaît que sous elle cochée, est vidée.
        if c == Category::Image && etat != Coche::Oui {
            self.icones = Coche::Vide;
        }
    }

    /// Change la case d'une extension sous une catégorie cochée (vide : retirée).
    fn set_ext(&mut self, c: Category, ext: &str, etat: Coche) {
        let m = self.extensions.entry(c).or_default();
        if etat.est_vide() {
            m.remove(ext);
        } else {
            m.insert(ext.to_string(), etat);
        }
        if m.is_empty() {
            self.extensions.remove(&c);
        }
    }

    /// Change la case d'une balise (vide : retirée).
    fn set_balise(&mut self, label: &str, etat: Coche) {
        if etat.est_vide() {
            self.balises.remove(label);
        } else {
            self.balises.insert(label.to_string(), etat);
        }
    }

    fn is_active(&self, s: Section) -> bool {
        match s {
            Section::Col(Col::Name) => !self.text.trim().is_empty() || self.nom_liste.is_some(),
            Section::Col(Col::Size) => self.size_min.on || self.size_max.on,
            Section::Col(Col::Type) => !self.dossiers.est_vide() || self.types_de_fichiers(),
            Section::Col(Col::Created) => self.created.is_active(),
            Section::Col(Col::Modified) => self.modified.is_active(),
            Section::Col(Col::Status) => self.status.iter().any(|c| !c.est_vide()),
            Section::Col(Col::Kinship) => self.kin.iter().any(|c| !c.est_vide()),
            Section::Col(Col::Entropy) => [self.encrypted, self.container, self.unmeasured].iter().chain(&self.verdicts).any(|c| !c.est_vide()),
            Section::Col(Col::Hash) => !self.hash.trim().is_empty() || self.hash_state != HashState::Any || !self.duplicates.est_vide(),
            Section::Col(Col::Details) => self.flags.iter().any(|c| !c.est_vide()) || !self.mismatch.est_vide(),
            Section::Place => !self.place.trim().is_empty(),
            Section::Col(Col::Tag) => !self.balise.est_vide() || !self.balises.is_empty(),
            Section::Col(Col::Known) => !self.flagged.est_vide(),
            // Pas de filtre ; celui de l'emplacement est `Section::Place`.
            Section::Col(Col::Rank | Col::Accessed | Col::Changed | Col::Reference | Col::Sha1 | Col::Sha256 | Col::Place) => false,
            Section::Col(Col::Integrity) => self.integrity != Integrity::Ignored,
            Section::Contenu => !self.contenu.trim().is_empty() || !self.non_indexes.est_vide() || self.contenu_liste.is_some(),
        }
    }

    /// Ce que retient un filtre actif, en quelques mots, pour son en-tête.
    fn summary(&self, s: Section) -> Option<String> {
        if !self.is_active(s) {
            return None;
        }
        let join = |v: Vec<String>| v.join(", ");
        Some(match s {
            Section::Col(Col::Name) => {
                let quoi = match &self.nom_liste {
                    Some(l) if self.mode == SearchMode::Text => trf!("liste {}", "list {}", l.decrire()),
                    Some(l) => trf!("liste {}, {}", "list {}, {}", l.decrire(), self.mode.label().to_lowercase()),
                    None => trf!("« {} »", "“{}”", self.text.trim()),
                };
                format!("{quoi}{}", if self.in_path { tr!(" (chemin)", " (path)") } else { "" })
            }
            Section::Col(Col::Size) => match (self.size_min.on, self.size_max.on) {
                (true, true) => trf!("{} à {}", "{} to {}", self.size_min.text(), self.size_max.text()),
                (true, false) => format!("≥ {}", self.size_min.text()),
                _ => format!("≤ {}", self.size_max.text()),
            },
            Section::Col(Col::Type) => {
                // Les extensions marquées d'une catégorie cochée : « Images (.jpg) », « Images sauf .png ».
                let exts = |c: Category, etat: Coche| -> Vec<String> {
                    self.extensions.get(&c).map_or_else(Vec::new, |m| m.iter().filter(|e| *e.1 == etat).map(|e| ext_label(e.0)).collect())
                };
                let dire = |v: Vec<String>| if v.len() > 2 { trf!("{} extensions", "{} extensions", v.len()) } else { v.join(", ") };
                let mut oui = Vec::new();
                let mut sauf = Vec::new();
                // « Dossiers » d'abord, comme dans le panneau.
                match self.dossiers {
                    Coche::Vide => {}
                    Coche::Oui => oui.push(tr!("Dossiers", "Folders").to_string()),
                    Coche::Sauf => sauf.push(tr!("Dossiers", "Folders").to_string()),
                }
                let icones = icones_label().to_lowercase();
                for c in Category::ALL {
                    match self.cat(c) {
                        Coche::Vide => {}
                        Coche::Sauf => sauf.push(c.label().to_string()),
                        Coche::Oui => {
                            let (o, x) = (exts(c, Coche::Oui), exts(c, Coche::Sauf));
                            let mut t = c.label().to_string();
                            match self.icones_effectives() {
                                Coche::Oui if c == Category::Image => t = format!("{t} : {icones}"),
                                Coche::Sauf if c == Category::Image => t = trf!("{t} sauf {icones}", "{t} except {icones}"),
                                _ => {}
                            }
                            if !o.is_empty() {
                                t = format!("{t} ({})", dire(o));
                            }
                            if !x.is_empty() {
                                t = trf!("{t} sauf {}", "{t} except {}", dire(x));
                            }
                            oui.push(t);
                        }
                    }
                }
                let mut t = match (oui.is_empty(), sauf.is_empty()) {
                    (_, true) => join(oui),
                    (true, false) => trf!("sauf {}", "except {}", join(sauf)),
                    (false, false) => trf!("{} ; sauf {}", "{}; except {}", join(oui), join(sauf)),
                };
                if self.origin != TypeOrigin::Any {
                    let origine = self.origin.label().to_lowercase();
                    t = if t.is_empty() { origine } else { format!("{t}, {origine}") };
                }
                t
            }
            Section::Col(Col::Created) => self.created.summary(),
            Section::Col(Col::Modified) => self.modified.summary(),
            Section::Col(Col::Status) => resume_cases(self.status.iter().zip(statuses()).map(|(&c, s)| (c, s.0.label())), usize::MAX, ""),
            Section::Col(Col::Kinship) => resume_cases(self.kin.iter().zip(Kin::ALL).map(|(&c, k)| (c, k.label())), usize::MAX, ""),
            Section::Col(Col::Entropy) => resume_cases(
                [(self.encrypted, tr!("chiffrés", "encrypted"))]
                    .into_iter()
                    .chain(self.verdicts.iter().zip(verdicts()).map(|(&c, v)| (c, v.0.label())))
                    .chain([(self.container, tr!("conteneur possible", "possible container")), (self.unmeasured, tr!("non mesurée", "not measured"))]),
                usize::MAX,
                "",
            ),
            Section::Col(Col::Hash) => {
                let mut v = Vec::new();
                match self.hash_prefixes().unwrap_or_default().as_slice() {
                    [] => {}
                    [h] => v.push(format!("{h}…")),
                    hs => v.push(trf!("{} empreintes", "{} hashes", hs.len())),
                }
                match self.hash_state {
                    HashState::Any => {}
                    HashState::Computed => v.push(tr!("calculée", "computed").into()),
                    HashState::Missing => v.push(tr!("non calculée", "not computed").into()),
                }
                match self.duplicates {
                    Coche::Vide => {}
                    Coche::Oui => v.push(tr!("doublons", "duplicates").into()),
                    Coche::Sauf => v.push(tr!("sauf doublons", "except duplicates").into()),
                }
                join(v)
            }
            Section::Col(Col::Details) => {
                let noms: Vec<(Coche, String)> = [(self.mismatch, tr!("extension incohérente", "inconsistent extension").to_string())]
                    .into_iter()
                    .chain(self.flags.iter().zip(particularities()).map(|(&c, p)| (c, p.1.to_lowercase())))
                    .collect();
                resume_cases(noms.iter().map(|(c, l)| (*c, l.as_str())), 1, tr!("particularités", "flags"))
            }
            Section::Place => trf!("« {} »", "“{}”", self.place.trim()),
            Section::Col(Col::Tag) => {
                let noms = |etat: Coche| -> Vec<String> { self.balises.iter().filter(|b| *b.1 == etat).map(|b| trf!("« {} »", "“{}”", b.0)).collect() };
                let (oui, sauf) = (noms(Coche::Oui), noms(Coche::Sauf));
                let mut v = Vec::new();
                match self.balise {
                    // Une balise cochée suffit à dire que l'élément est balisé.
                    Coche::Oui if oui.is_empty() => v.push(tr!("balisés seulement", "tagged only").to_string()),
                    Coche::Sauf => v.push(tr!("sans balise", "without tag").to_string()),
                    _ => {}
                }
                match oui.len() {
                    0 => {}
                    1 => v.push(trf!("balise {}", "tag {}", oui[0])),
                    2 | 3 => v.push(trf!("balises {}", "tags {}", join(oui))),
                    n => v.push(trf!("{n} balises", "{n} tags")),
                }
                match sauf.len() {
                    0 => {}
                    1..=3 => v.push(trf!("sauf {}", "except {}", join(sauf))),
                    n => v.push(trf!("sauf {n} balises", "except {n} tags")),
                }
                join(v)
            }
            Section::Col(Col::Known) => match self.flagged {
                Coche::Sauf => tr!("sauf à signaler", "except notable").to_string(),
                _ => tr!("à signaler seulement", "notable only").to_string(),
            },
            // Pas de filtre ; celui de l'emplacement est `Section::Place`.
            Section::Col(Col::Rank | Col::Accessed | Col::Changed | Col::Reference | Col::Sha1 | Col::Sha256 | Col::Place) => String::new(),
            Section::Col(Col::Integrity) => self.integrity.label().to_lowercase(),
            Section::Contenu => match (self.demande_contenu(), self.non_indexes) {
                (d, Coche::Sauf) if d.est_vide() => tr!("sauf fichiers non indexés", "except unindexed files").to_string(),
                (d, _) if d.est_vide() => tr!("fichiers non indexés", "unindexed files").to_string(),
                (d, Coche::Vide) => d.decrire(),
                (d, Coche::Oui) => trf!("{}, non indexés", "{}, unindexed", d.decrire()),
                (d, Coche::Sauf) => trf!("{}, sauf non indexés", "{}, except unindexed", d.decrire()),
            },
        })
    }

    /// Remet un filtre à zéro. Les valeurs des bornes de taille restent
    /// saisies, décochées ; le mode de recherche par nom aussi.
    fn clear(&mut self, s: Section) {
        let d = Filter::default();
        match s {
            Section::Col(Col::Name) => {
                self.text.clear();
                self.in_path = false;
                self.nom_liste = None;
            }
            Section::Col(Col::Size) => {
                self.size_min.on = false;
                self.size_max.on = false;
            }
            Section::Col(Col::Type) => {
                self.dossiers = Coche::Vide;
                self.cats = d.cats;
                self.icones = Coche::Vide;
                self.extensions.clear();
                self.origin = TypeOrigin::Any;
            }
            Section::Col(Col::Created) => self.created = d.created,
            Section::Col(Col::Modified) => self.modified = d.modified,
            Section::Col(Col::Status) => self.status = d.status,
            Section::Col(Col::Kinship) => self.kin = d.kin,
            Section::Col(Col::Entropy) => {
                self.encrypted = Coche::Vide;
                self.verdicts = d.verdicts;
                self.container = Coche::Vide;
                self.unmeasured = Coche::Vide;
            }
            Section::Col(Col::Hash) => {
                self.hash.clear();
                self.hash_state = HashState::Any;
                self.duplicates = Coche::Vide;
            }
            Section::Col(Col::Details) => {
                self.flags = d.flags;
                self.mismatch = Coche::Vide;
            }
            Section::Place => self.place.clear(),
            Section::Col(Col::Tag) => {
                self.balise = Coche::Vide;
                self.balises.clear();
            }
            Section::Col(Col::Known) => self.flagged = Coche::Vide,
            // Pas de filtre ; celui de l'emplacement est `Section::Place`.
            Section::Col(Col::Rank | Col::Accessed | Col::Changed | Col::Reference | Col::Sha1 | Col::Sha256 | Col::Place) => {}
            Section::Col(Col::Integrity) => self.integrity = Integrity::Ignored,
            Section::Contenu => {
                self.contenu.clear();
                self.contenu_regex = false;
                self.non_indexes = Coche::Vide;
                self.contenu_liste = None;
            }
        }
    }
}

/// Ce que les contrôles du panneau ont changé pendant l'image.
#[derive(Default)]
struct Edits {
    /// Réglage changé : la liste est refaite tout de suite.
    changed: bool,
    /// Saisie au clavier : la liste est refaite après une courte pause.
    typed: bool,
    /// « Chercher dans toute l'image » demandé.
    everywhere: bool,
}

/// Ce que font les cases du panneau des filtres, en tête du panneau.
fn cases_aide() -> &'static str {
    tr!("Une case cochée ne garde que ses éléments ; à « - », elle les écarte. \
                          Clic : cochée, puis « - », puis vide ; clic droit : « - ».", "A checked box keeps only its items; at “-”, it sets them aside. Click: checked, then “-”, then empty; right-click: “-”.")
}

/// État d'une case du panneau des filtres. Chaque case nomme des éléments
/// (un type, un état, une balise…) : vide, elle ne retient rien et tout est
/// affiché ; cochée, seulement ses éléments ; « sauf » (un trait « - » dans la
/// case), tout sauf ses éléments.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) enum Coche {
    #[default]
    Vide,
    Oui,
    Sauf,
}

impl Coche {
    /// Un clic : vide, puis cochée, puis « sauf », puis vide de nouveau.
    fn suivante(self) -> Coche {
        match self {
            Coche::Vide => Coche::Oui,
            Coche::Oui => Coche::Sauf,
            Coche::Sauf => Coche::Vide,
        }
    }

    /// Un clic droit : « sauf » tout de suite, ou vide si elle l'était déjà.
    fn sauf_ou_vide(self) -> Coche {
        if self == Coche::Sauf {
            Coche::Vide
        } else {
            Coche::Sauf
        }
    }

    fn est_vide(self) -> bool {
        self == Coche::Vide
    }
}

/// Les cases d'un même filtre, appliquées à un élément : `cases` donne, pour
/// chacune, son état et si l'élément en relève. Il est retenu s'il relève
/// d'une des cases cochées (aucune cochée : il suffit de n'être écarté par
/// aucune) et d'aucune des cases « sauf ».
fn retenu(cases: impl IntoIterator<Item = (Coche, bool)>) -> bool {
    let (mut cochees, mut dedans) = (false, false);
    for (c, x) in cases {
        match c {
            Coche::Vide => {}
            Coche::Oui => {
                cochees = true;
                dedans |= x;
            }
            Coche::Sauf if x => return false,
            Coche::Sauf => {}
        }
    }
    !cochees || dedans
}

/// Ce que retiennent des cases, pour l'en-tête d'un filtre : les libellés des
/// cases cochées, puis « sauf » et ceux des autres (« Effacé, Orphelin ; sauf
/// Virtuel »). Au-delà de `max` libellés d'un côté, leur nombre seulement,
/// avec `pluriel` (« 4 particularités »).
fn resume_cases<'a>(cases: impl IntoIterator<Item = (Coche, &'a str)>, max: usize, pluriel: &str) -> String {
    let (mut oui, mut sauf) = (Vec::new(), Vec::new());
    for (c, l) in cases {
        match c {
            Coche::Vide => {}
            Coche::Oui => oui.push(l),
            Coche::Sauf => sauf.push(l),
        }
    }
    let dire = |v: &[&str]| if v.len() > max { format!("{} {pluriel}", v.len()) } else { v.join(", ") };
    match (oui.is_empty(), sauf.is_empty()) {
        (_, true) => dire(&oui),
        (true, false) => trf!("sauf {}", "except {}", dire(&sauf)),
        (false, false) => trf!("{} ; sauf {}", "{}; except {}", dire(&oui), dire(&sauf)),
    }
}

/// Case à trois états du panneau des filtres (voir `Coche`), dessinée comme
/// une case d'egui : vide, cochée (✓), ou « sauf » (un trait « - »). Clic, ou
/// Espace quand elle a le clavier : vide → cochée → sauf → vide ; clic droit :
/// « sauf » tout de suite (ou vide si elle l'était). `changed()` quand l'état change.
struct Case<'a> {
    etat: &'a mut Coche,
    texte: egui::WidgetText,
}

impl<'a> Case<'a> {
    fn new(etat: &'a mut Coche, texte: impl Into<egui::WidgetText>) -> Case<'a> {
        Case { etat, texte: texte.into() }
    }
}

impl egui::Widget for Case<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let Case { etat, texte } = self;
        let spacing = ui.spacing();
        let mut min_size = egui::Vec2::splat(spacing.interact_size.y);
        min_size.y = min_size.y.max(spacing.icon_width);
        let mut icon_size = egui::Vec2::splat(spacing.icon_width);
        icon_size.y = icon_size.y.max(min_size.y);
        let rect_id = egui::Id::new("oexplore::case");
        let libelle = texte.text().to_string();
        let mut atoms = egui::Atoms::new(texte);
        atoms.push_left(egui::Atom::custom(rect_id, icon_size));
        let mut prepared = egui::AtomLayout::new(atoms).sense(Sense::click()).min_size(min_size).allocate(ui);
        let avant = *etat;
        if prepared.response.clicked() {
            *etat = etat.suivante();
        } else if prepared.response.secondary_clicked() {
            *etat = etat.sauf_ou_vide();
        }
        if *etat != avant {
            prepared.response.mark_changed();
        }
        let enabled = ui.is_enabled();
        let etat_dit = *etat;
        prepared.response.widget_info(|| match etat_dit {
            // « sauf » n'est ni coché ni décoché : dit en toutes lettres.
            Coche::Sauf => egui::WidgetInfo::labeled(egui::WidgetType::Checkbox, enabled, trf!("sauf {libelle}", "except {libelle}")),
            c => egui::WidgetInfo::selected(egui::WidgetType::Checkbox, enabled, c == Coche::Oui, &libelle),
        });
        if !ui.is_rect_visible(prepared.response.rect) {
            return prepared.response;
        }
        let visuals = *ui.style().interact(&prepared.response);
        prepared.fallback_text_color = visuals.text_color();
        let response = prepared.paint(ui);
        if let Some(rect) = response.rect(rect_id) {
            let (small, big) = ui.spacing().icon_rectangles(rect);
            ui.painter().add(egui::epaint::RectShape::new(big.expand(visuals.expansion), visuals.corner_radius, visuals.bg_fill, visuals.bg_stroke, egui::StrokeKind::Inside));
            match *etat {
                Coche::Vide => {}
                Coche::Oui => {
                    let points = vec![egui::pos2(small.left(), small.center().y), egui::pos2(small.center().x, small.bottom()), egui::pos2(small.right(), small.top())];
                    ui.painter().add(egui::Shape::line(points, visuals.fg_stroke));
                }
                Coche::Sauf => {
                    ui.painter().add(egui::Shape::hline(small.x_range(), small.center().y, visuals.fg_stroke));
                }
            }
        }
        response.response
    }
}

/// Cellule de la liste où le clic droit a eu lieu : son élément, sa colonne et son texte.
#[derive(Clone, Debug, PartialEq)]
pub struct MenuCell {
    pub key: Key,
    /// Titre de la colonne, tel qu'affiché.
    pub column: String,
    /// Texte de la cellule, en entier, tel qu'il s'affiche ; vide pour une cellule vide.
    pub text: String,
}

pub struct Tab {
    pub id: u64,
    pub target: Target,
    pub view: View,
    zoom: f32,
    filter: Filter,
    /// Ctrl+Maj+F : à la prochaine image, dérouler le filtre « Recherche dans
    /// le contenu » et y mettre le curseur.
    focus_contenu: bool,
    search_error: Option<String>,
    /// Instant de la dernière frappe : la liste n'est refaite qu'après une courte pause.
    typed_at: Option<f64>,
    recursive: bool,
    pub items: Vec<Key>,
    built_version: u64,
    /// La liste a été faite sur cette preuve et avec ce décalage horaire : un
    /// carving ou une extraction remplace la preuve, et ses nœuds avec. Une
    /// référence faible garde l'adresse réservée : une autre preuve ne peut
    /// pas y être rangée et passer pour la même.
    built_ev: std::sync::Weak<oexplore_engine::Evidence>,
    built_horloge: crate::dates::Horloge,
    dirty: bool,
    last_build: f64,
    /// Durée de la dernière mise à jour de la liste, en secondes.
    build_cost: f64,
    /// Extensions des fichiers de chaque catégorie cochée dans le filtre Type,
    /// avec leur nombre, comptées à la dernière construction de la liste (avant
    /// que les extensions décochées soient écartées).
    ext_opts: HashMap<Category, Vec<(String, usize)>>,
    /// Sélection multiple ; `cursor` est l'élément actif (vues fichier et hexadécimale).
    sel: HashSet<Key>,
    cursor: Option<usize>,
    anchor: Option<usize>,
    /// Colonne de tri, et son sens.
    sort: Col,
    sort_asc: bool,
    /// Colonnes de la liste à la dernière image, dans leur ordre, avec leur largeur.
    shown: Vec<(Col, f32)>,
    /// Vue Pages : la page montrée, et le nombre de vignettes de chacune, celui
    /// que la fenêtre peut montrer au zoom choisi à la dernière image.
    page: usize,
    per_page: usize,
    /// Vue Pages : élément que garde la page montrée quand ce nombre change.
    repere: usize,
    pub viewer: ViewerState,
    /// Affichage des courriels (boîte ou message), à la place du lecteur.
    mail: MailView,
    /// Éléments de navigation web : un fichier de navigateur, ou le résultat du traitement.
    nav: BrowserView,
    /// Analyse du système : sections, tableaux, chronologie.
    os: crate::osview::OsView,
    hex: HexState,
    /// Vue hexadécimale d'un fichier : aussi les octets alloués au-delà de son
    /// contenu (slack, zones déclarées non écrites).
    hex_alloc: bool,
    /// Élément atteint au clavier, à amener dans la partie visible.
    scroll_to: Option<usize>,
    /// Vue changée : élément sélectionné, à placer au milieu de la nouvelle.
    centrer: Option<usize>,
    /// Vue dessinée à la dernière image : en changer amène à l'élément sélectionné.
    vue_dessinee: Option<View>,
    /// Dossier d'où l'on remonte (Retour arrière) : resélectionné dans son parent.
    reselect: Option<Key>,
    /// Défilement de la liste ou des vignettes à la dernière image : (décalage, hauteur visible).
    scroll_view: (f32, f32),
    /// Hauteur d'une ligne de la liste, ou d'une rangée de vignettes, espacement compris.
    row_h: f32,
    /// Vignettes par rangée à la dernière image.
    cols: usize,
    /// Dernière cellule de la liste où le clic droit a eu lieu : le menu
    /// contextuel, ouvert les images suivantes, propose d'en copier le texte.
    menu_cell: Option<MenuCell>,
    /// Images de la liste pas encore examinées pour le tri des icônes.
    icon_missing: Vec<Key>,
    /// Icônes retirées de la liste par le tri.
    icons_hidden: usize,
    /// Recherche dans le contenu : génération de l'index à la dernière
    /// construction de la liste, réponse attendue, requête refusée, et
    /// fichiers de la liste que l'indexation n'a pas lus.
    content_gen: u64,
    content_wait: bool,
    content_error: Option<String>,
    content_unindexed: usize,
    /// Fichier de liste refusé au chargement, et dans quel filtre (Nom ou
    /// Recherche dans le contenu) : pourquoi.
    liste_erreur: Option<(Section, String)>,
    /// Fichiers retenus par la recherche dans le contenu, avec leurs occurrences.
    content_hits: usize,
}

/// Décalage de défilement qui rend visible la bande [`top`, `top + h`], d'après le
/// défilement actuel ; `None` si elle l'est déjà (ou si la vue n'est pas encore mesurée).
fn reveal(top: f32, h: f32, (offset, view): (f32, f32)) -> Option<f32> {
    if view <= 0.0 {
        None
    } else if top < offset {
        Some(top)
    } else if top + h > offset + view {
        Some(top + h - view)
    } else {
        None
    }
}

/// Une ligne de boutons sur toute la largeur, où dessiner. Trop chargée pour un
/// onglet étroit, elle est coupée au bord ; une ligne ordinaire élargirait la
/// zone de dessin, et la vue placée dessous sortirait de l'onglet.
fn place_de_ligne(ui: &mut egui::Ui, nom: &str) -> egui::Ui {
    let haut = ui.spacing().interact_size.y.max(ui.text_style_height(&egui::TextStyle::Button) + 2.0 * ui.spacing().button_padding.y);
    let (place, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), haut), Sense::hover());
    ui.new_child(egui::UiBuilder::new().id_salt(nom).max_rect(place).layout(Layout::left_to_right(Align::Center)))
}

fn ligne<R>(ui: &mut egui::Ui, nom: &str, contenu: impl FnOnce(&mut egui::Ui) -> R) -> R {
    contenu(&mut place_de_ligne(ui, nom))
}

/// Combien de cases de `taille` points, séparées de `ecart`, tiennent dans
/// `place` ; une au moins.
fn tiennent(place: f32, taille: f32, ecart: f32) -> usize {
    (((place + ecart) / (taille + ecart)).floor() as usize).max(1)
}

/// Décalage de défilement qui place la bande [`top`, `top + h`] au milieu
/// d'une partie visible haute de `view`, sans dépasser la fin du contenu (`total`).
fn milieu(top: f32, h: f32, view: f32, total: f32) -> f32 {
    (top - (view - h) / 2.0).min(total - view).max(0.0)
}

/// Ce que comptent les positions dans un volume, celles de ses extents : la
/// partition, ou son contenu déchiffré quand le déverrouillage en a remplacé
/// la source (LUKS, AFF4 chiffré). `None` : pas de partition (mode logique).
fn volume_offset(vol: &Volume) -> Option<OffsetCol> {
    match vol.fs {
        FsKind::Logical | FsKind::Aff4Logical => None,
        // FileVault : la source reste le conteneur, seul le contenu des fichiers est déchiffré.
        FsKind::Apfs => Some(partition_offset(vol)),
        _ if vol.encryption.as_ref().is_some_and(|e| e.unlocked.is_some()) => Some(decrypted_offset()),
        _ => Some(partition_offset(vol)),
    }
}

fn status_color(sh: &Shared, node: &Node, default: Color32) -> Color32 {
    match node.status {
        Status::Deleted => sh.pal.deleted,
        Status::Orphan => sh.pal.orphan,
        Status::Virtual | Status::Carved => sh.pal.virt,
        Status::Allocated => default,
    }
}

/// Encadré décrivant le chiffrement d'un volume : ce qui est sûr, ce qui est présumé.
pub fn encryption_block(ui: &mut egui::Ui, sh: &Shared, e: &oexplore_engine::crypto::Encryption) {
    if !e.certain && e.unlocked.is_none() {
        // Présomption statistique : avertissement, sans cadenas ni couleur du chiffrement.
        ui.label(RichText::new(trf!("⚠ {} — présomption, non une identification", "⚠ {} — presumption, not an identification", e.kind.label())).strong());
    } else {
        let lock = if e.unlocked.is_some() { "🔓" } else { "🔒" };
        ui.label(RichText::new(format!("{lock} {}", e.kind.label())).strong().color(sh.pal.encrypted));
    }
    ui.label(&e.summary);
    for (k, v) in &e.details {
        ui.horizontal_wrapped(|ui| {
            ui.weak(trf!("{k} :", "{k}:"));
            ui.label(v);
        });
    }
}

/// Bouton d'ouverture d'un volume verrouillé (FileVault, LUKS) : la saisie se fait dans une fenêtre à part.
fn unlock_button(ui: &mut egui::Ui, sh: &mut Shared, v: usize) {
    if ui.button(tr!("🔑 Déverrouiller avec un mot de passe ou la clé de secours…", "🔑 Unlock with a password or the recovery key…")).clicked() {
        sh.actions.push(Action::Unlock(v));
    }
}

/// Particularités d'un fichier, en clair.
pub fn hints(node: &Node, ident: &Ident) -> Vec<&'static str> {
    let mut h = Vec::new();
    for (flag, text) in [
        (catalog::F_OVERWRITTEN, tr!("emplacement réattribué depuis l'effacement", "location reallocated since deletion")),
        (catalog::F_NO_DATA, tr!("contenu introuvable", "content not found")),
        (catalog::F_ONLINE, tr!("contenu en ligne, non lu : le lire le téléchargerait sur le support examiné", "content online, not read: reading it would download it onto the examined medium")),
        (catalog::F_FS_COMPRESSED, tr!("compressé par le système de fichiers (décompressé à la lecture)", "compressed by the file system (decompressed when read)")),
        (catalog::F_WOF, tr!("compressé par Windows (WOF), décompressé à la lecture", "compressed by Windows (WOF), decompressed when read")),
        (catalog::F_HARDLINK, tr!("autre nom d'un fichier déjà listé (lien physique)", "other name of a file already listed (hard link)")),
        (catalog::F_REPARSE, tr!("point d'analyse NTFS", "NTFS reparse point")),
        (catalog::F_INDEX_SLACK, tr!("retrouvé dans l'espace libre d'un index de dossier ($I30)", "found in the free space of a folder index ($I30)")),
        (catalog::F_TORN, tr!("métadonnées incohérentes (écriture interrompue, ou fragments qui ne se suivent pas)", "inconsistent metadata (interrupted write, or fragments that do not follow each other)")),
        (catalog::F_CRC_BAD, tr!("somme de contrôle fausse : contenu altéré", "wrong checksum: altered content")),
        (catalog::F_FS_ENCRYPTED, tr!("chiffré par EFS", "encrypted by EFS")),
        (catalog::F_ADS, tr!("flux alternatif ou fourche de ressources", "alternate stream or resource fork")),
        (catalog::F_SYSTEM, tr!("métadonnées du système de fichiers", "file system metadata")),
        (catalog::F_HIDDEN, tr!("caché", "hidden")),
        (catalog::F_OS_SYSTEM, tr!("attribut système", "system attribute")),
        (catalog::F_SYMLINK, tr!("lien symbolique", "symbolic link")),
        (catalog::F_JOURNAL, tr!("retrouvé dans le journal HFS+ (copie ancienne du catalogue)", "found in the HFS+ journal (old copy of the catalog)")),
        (catalog::F_SNAPSHOT_ONLY, tr!("gardé par l'instantané, effacé du volume depuis", "kept by the snapshot, deleted from the volume since")),
        (catalog::F_ARCHIVE_ENCRYPTED, tr!("chiffré dans l'archive (mot de passe)", "encrypted in the archive (password)")),
        (catalog::F_EMBED_RAW, tr!("contenu brut : chiffrement ou méthode de compression non pris en charge", "raw content: unsupported encryption or compression method")),
    ] {
        if node.flags & flag != 0 {
            h.push(text);
        }
    }
    if let Some(level) = oexplore_engine::carve::reliability(node) {
        h.push(match level {
            oexplore_engine::carve::Reliability::Verified => tr!("carving fiable : sommes de contrôle vérifiées", "reliable carving: checksums verified"),
            oexplore_engine::carve::Reliability::Consistent => tr!("carving probable : complet, contenu non vérifiable", "probable carving: complete, content not verifiable"),
            oexplore_engine::carve::Reliability::Estimated => tr!("carving à la fin estimée : ce format ne dit pas où il s'arrête", "carving with an estimated end: this format does not say where it stops"),
            oexplore_engine::carve::Reliability::Partial => tr!("carving partiel, non fiable : début du fichier seulement", "partial carving, unreliable: beginning of the file only"),
        });
    }
    if ident.mismatch {
        h.push(if ident.by_content { tr!("extension incohérente avec la signature", "extension inconsistent with the signature") } else { tr!("signature attendue absente", "expected signature missing") });
    }
    h
}

fn glyph(node: &Node, cat: Category) -> &'static str {
    if node.is_dir {
        return "📁";
    }
    match cat {
        Category::Image => "🖼",
        Category::Video => "🎞",
        Category::Audio => "🎵",
        Category::Document => "📄",
        Category::Mail => "✉",
        Category::Browser => "🌐",
        Category::PeerToPeer => "🖧",
        Category::System => "🛠",
        Category::Disk => "💽",
        Category::Archive => "📦",
        Category::Executable => "⚙",
        Category::Database => "🗄",
        Category::Text => "📝",
        Category::Crypto => "🔒",
        Category::Other => "▫",
    }
}

/// Icône d'un élément de la liste, dans une case de taille fixe pour que les
/// noms restent alignés : dossier dessiné, ou symbole du type de fichier.
fn item_icon(ui: &mut egui::Ui, sh: &Shared, node: &Node, cat: Category, color: Color32, branch: bool) {
    ui.spacing_mut().item_spacing.x = 6.0;
    let (_, rect) = ui.allocate_space(egui::Vec2::splat(icons::SIZE));
    if !ui.is_rect_visible(rect) {
        return;
    }
    if node.is_dir {
        Icon::Folder(icons::folder_color(&sh.pal, node.status)).paint(ui.painter(), rect);
    } else if branch {
        // Conteneur dont les objets enfants ont été extraits : il s'ouvre comme un dossier.
        Icon::Container(icons::folder_color(&sh.pal, node.status)).paint(ui.painter(), rect);
    } else {
        ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, glyph(node, cat), egui::FontId::proportional(crate::theme::pt(13.0)), color);
    }
}

/// Menu des colonnes de la vue Liste : une case pour afficher ou masquer
/// chacune, des flèches pour changer l'ordre. Il reste ouvert pendant les
/// réglages et se ferme d'un clic ailleurs.
fn columns_menu(ui: &mut egui::Ui, cols: &mut Columns) {
    ui.set_min_width(260.0);
    ui.weak(tr!("De haut en bas : les colonnes de gauche à droite.", "From top to bottom: the columns from left to right."));
    ui.add_space(2.0);
    let n = cols.order.len();
    let mut swap = None;
    for (i, (col, shown)) in cols.order.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            if ui.add_enabled(i > 0, egui::Button::new("⏶").small()).on_hover_text(tr!("Plus à gauche", "Further left")).clicked() {
                swap = Some(i - 1);
            }
            if ui.add_enabled(i + 1 < n, egui::Button::new("⏷").small()).on_hover_text(tr!("Plus à droite", "Further right")).clicked() {
                swap = Some(i);
            }
            // Sans le nom, une ligne ne dirait plus de quel fichier il s'agit.
            ui.add_enabled(*col != Col::Name, egui::Checkbox::new(shown, col.label())).on_disabled_hover_text(tr!("Le nom reste toujours affiché", "The name always stays displayed"));
        });
    }
    if let Some(i) = swap {
        cols.order.swap(i, i + 1);
    }
    ui.separator();
    ui.weak(tr!("Un titre se déplace aussi en le faisant glisser dans l'en-tête de la liste.", "A title can also be moved by dragging it in the list header."));
    if ui
        .add_enabled(*cols != Columns::default(), egui::Button::new(tr!("Rétablir les colonnes par défaut", "Restore the default columns")))
        .on_hover_text(tr!("Toutes les colonnes, dans l'ordre d'origine, avec leur largeur d'origine", "All columns, in the original order, with their original width"))
        .clicked()
    {
        *cols = Columns::default();
    }
}

/// Bouton « Colonnes » de la barre d'outils, en vue Liste.
fn columns_button(ui: &mut egui::Ui, cols: &mut Columns) {
    let config = egui::containers::menu::MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    egui::containers::menu::MenuButton::new(tr!("Colonnes", "Columns"))
        .config(config)
        .ui(ui, |ui| columns_menu(ui, cols))
        .0
        .on_hover_text(tr!("Choisir les colonnes de la liste et leur ordre", "Choose the list columns and their order"));
}

/// Titre de colonne qu'on fait glisser : dessiné sous le pointeur, au-dessus de tout.
fn drag_ghost(ui: &egui::Ui, tab_id: u64, label: &str) {
    let Some(p) = ui.ctx().pointer_interact_pos() else { return };
    let painter = ui.ctx().layer_painter(egui::LayerId::new(egui::Order::Tooltip, egui::Id::new(("titre_glisse", tab_id))));
    let color = ui.visuals().strong_text_color();
    let galley = painter.layout_no_wrap(label.to_string(), egui::FontId::proportional(crate::theme::pt(13.0)), color);
    let rect = egui::Rect::from_min_size(p + egui::vec2(12.0, 6.0), galley.size()).expand(5.0);
    painter.rect(rect, 4.0, ui.visuals().window_fill, ui.visuals().window_stroke, egui::StrokeKind::Inside);
    painter.galley(rect.min + egui::vec2(5.0, 5.0), galley, color);
}

/// Un filtre du panneau : une ligne à son nom, qu'un clic déroule ou enroule,
/// et ses réglages en dessous. Actif, son nom passe en gras et ce qu'il retient
/// s'écrit à droite, en couleur (en entier dans l'infobulle).
///
/// `manque` : le traitement que le filtre attend n'a pas été fait (pourquoi,
/// en clair). Son nom est alors grisé ; déroulé, il montre pourquoi, le bouton
/// qui lance ce traitement, et ses réglages grisés. `ouvrir` : le dérouler.
#[allow(clippy::too_many_arguments)]
fn filter_section(
    ui: &mut egui::Ui,
    salt: Section,
    title: &str,
    summary: Option<String>,
    accent: Color32,
    manque: Option<&str>,
    ouvrir: bool,
    body: impl FnOnce(&mut egui::Ui),
) {
    let mut state = CollapsingState::load_with_default_open(ui.ctx(), ui.make_persistent_id(("filtre", salt)), false);
    if ouvrir {
        state.set_open(true);
    }
    let weak = ui.visuals().weak_text_color();
    let header = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        // Un résumé trop long est tronqué, sans élargir le panneau.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
        state.show_toggle_button(ui, egui::collapsing_header::paint_default_icon);
        let name = match (summary.is_some(), manque.is_some()) {
            (_, true) => RichText::new(title).color(weak),
            (true, false) => RichText::new(title).strong(),
            (false, false) => RichText::new(title),
        };
        // Le résumé, même vide, pousse le nom contre la flèche.
        let right = match (&summary, manque) {
            (Some(s), _) => RichText::new(s.as_str()).color(accent),
            (None, Some(_)) => RichText::new(tr!("traitement à lancer", "task to run")).color(weak).italics(),
            (None, None) => RichText::new(""),
        }
        .atom_shrink(true);
        let r = ui.add(egui::Button::new(name).right_text(right).frame(false).min_size(egui::vec2(ui.available_width(), 0.0)));
        let r = match (&summary, manque) {
            (_, Some(m)) => r.on_hover_text(m),
            (Some(s), None) => r.on_hover_text(s.as_str()),
            (None, None) => r,
        };
        if r.clicked() {
            state.toggle(ui);
        }
    });
    state.show_body_indented(&header.response, ui, |ui| {
        if let Some(m) = manque {
            ui.add(egui::Label::new(RichText::new(m).color(ui.visuals().warn_fg_color)).wrap());
        }
        body(ui)
    });
}

/// Champ de saisie qui prend la largeur restante, suivi d'un bouton qui le
/// vide. Rend vrai si le texte a été tapé ; vider le champ ou valider par
/// Entrée marquent `changed`.
fn text_field(ui: &mut egui::Ui, text: &mut String, hint: &str, changed: &mut bool) -> bool {
    text_field_focus(ui, text, hint, changed, false)
}

/// `text_field`, le curseur mis dans le champ si `focus`.
fn text_field_focus(ui: &mut egui::Ui, text: &mut String, hint: &str, changed: &mut bool, focus: bool) -> bool {
    let mut typed = false;
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.add_enabled(!text.is_empty(), egui::Button::new("✖").small()).on_hover_text(tr!("Vider le champ", "Clear the field")).clicked() {
                text.clear();
                *changed = true;
            }
            let edit = ui.add(egui::TextEdit::singleline(text).desired_width(f32::INFINITY).hint_text(hint));
            if focus {
                edit.request_focus();
            }
            typed = edit.changed();
            *changed |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        });
    });
    typed
}

impl Tab {
    pub fn new(id: u64, target: Target) -> Tab {
        let view = if matches!(target, Target::File(..)) { View::Single } else { View::List };
        Tab {
            id,
            target,
            view,
            zoom: 1.0,
            filter: Filter::default(),
            search_error: None,
            typed_at: None,
            focus_contenu: false,
            recursive: false,
            items: Vec::new(),
            built_version: u64::MAX,
            built_ev: std::sync::Weak::new(),
            built_horloge: Default::default(),
            dirty: true,
            last_build: 0.0,
            build_cost: 0.0,
            ext_opts: HashMap::new(),
            sel: HashSet::new(),
            cursor: None,
            anchor: None,
            sort: Col::Name,
            sort_asc: true,
            shown: Vec::new(),
            page: 0,
            per_page: 24,
            repere: 0,
            viewer: ViewerState::default(),
            mail: MailView::default(),
            nav: BrowserView::default(),
            os: crate::osview::OsView::default(),
            hex: HexState::default(),
            hex_alloc: false,
            scroll_to: None,
            centrer: None,
            vue_dessinee: None,
            reselect: None,
            scroll_view: (0.0, 0.0),
            row_h: 27.0,
            cols: 1,
            menu_cell: None,
            icon_missing: Vec::new(),
            icons_hidden: 0,
            content_gen: 0,
            content_wait: false,
            content_error: None,
            liste_erreur: None,
            content_unindexed: 0,
            content_hits: 0,
        }
    }

    pub fn title(&self, sh: &Shared) -> String {
        let Some(ev) = &sh.ev else { return "—".into() };
        match &self.target {
            Target::Image => ev.title(),
            // Le dossier ouvert (à la place d'une image) : « Dossier « Documents » ».
            Target::Dir(v, n) if crate::tree::opened_folder(ev, *v, *n).is_some() => {
                let nom = crate::tree::opened_folder(ev, *v, *n).unwrap_or_default();
                trf!("Dossier « {nom} »", "Folder “{nom}”")
            }
            Target::Dir(v, ROOT) => {
                let vol = &ev.volumes[*v as usize];
                // Un volume de conteneur porte déjà son nom dans `place`.
                if vol.container.is_some() {
                    vol.place()
                } else {
                    let name = if vol.label.is_empty() { vol.fs.label() } else { &vol.label };
                    format!("{} · {name}", vol.place())
                }
            }
            Target::Dir(v, n) | Target::File(v, n) => ev.volumes[*v as usize].node(*n).name.clone(),
            Target::Hits(h) => h.title.clone(),
            Target::Browser(r) => trf!("Navigation web : {}", "Web browsing: {}", r.title),
            Target::Os(r) => trf!("Système : {}", "System: {}", r.title),
            Target::Children(r) => trf!("Objets enfants : {}", "Child objects: {}", r.scope),
        }
    }

    pub fn navigate(&mut self, target: Target) {
        if matches!(target, Target::File(..)) {
            self.view = View::Single;
        } else if matches!(self.view, View::Single | View::Hex) {
            self.view = View::List;
        }
        self.target = target;
        self.sel.clear();
        self.cursor = None;
        self.anchor = None;
        self.page = 0;
        self.dirty = true;
        self.viewer.reset();
        self.mail.reset();
        self.nav.reset();
        self.os.reset();
    }

    /// Case « Inclure les sous-dossiers », en haut de l'onglet « Arborescence »
    /// du panneau de gauche : la liste de l'onglet descend alors dans tout le
    /// dossier, à toute profondeur. Elle vaut pour l'onglet actif, chaque onglet
    /// gardant son propre réglage.
    /// Dossier de l'onglet dont la liste comprend les sous-dossiers (case
    /// « Inclure les sous-dossiers » cochée, ou recherche en cours) : l'arbre
    /// les sélectionne tous.
    pub fn included_dir(&self) -> Option<Key> {
        match self.target {
            Target::Dir(v, n) if self.recursive || self.filter.searching() => Some((v, n)),
            _ => None,
        }
    }

    /// Case « Inclure les sous-dossiers ». Rend vrai quand elle vient d'être cochée.
    pub fn subfolders_ui(&mut self, ui: &mut egui::Ui) -> bool {
        let applies = matches!(self.target, Target::Dir(..));
        let searching = self.filter.searching();
        let mut shown = applies && (self.recursive || searching);
        let r = ui
            .add_enabled(applies && !searching, egui::Checkbox::new(&mut shown, tr!("Inclure les sous-dossiers", "Include subfolders")))
            .on_hover_text(tr!("L'onglet actif liste tous les fichiers et sous-dossiers du dossier, à toute profondeur ; la colonne « Emplacement » dit alors où est chacun", "The active tab lists all files and subfolders of the folder, at any depth; the “Location” column then says where each one is"))
            .on_disabled_hover_text(if applies {
                tr!("Une recherche descend toujours dans les sous-dossiers", "A search always goes down into subfolders")
            } else {
                tr!("Vaut pour l'onglet actif quand il montre un dossier", "Applies to the active tab when it shows a folder")
            });
        if r.changed() {
            self.recursive = shown;
            self.dirty = true;
        }
        r.changed() && shown
    }

    /// Une balise a été renommée (`to`) ou supprimée (`None`) : le filtre qui
    /// la marquait (cochée ou « sauf ») suit le nouveau nom (réuni à la balise
    /// de ce nom, qui garde son état si elle était aussi marquée), ou ne la
    /// marque plus.
    pub fn balise_renamed(&mut self, from: &str, to: Option<&str>) {
        if let Some(etat) = self.filter.balises.remove(from) {
            if let Some(to) = to {
                // Le nouveau nom déjà marqué garde son état.
                self.filter.balises.entry(to.to_string()).or_insert(etat);
            }
            self.dirty = true;
        }
    }

    /// Vrai si des éléments sont sélectionnés dans la liste : le panneau
    /// Propriétés montre alors l'élément actif, sinon ce qu'affiche l'onglet.
    pub fn has_selection(&self) -> bool {
        !self.sel.is_empty()
    }

    /// Les colonnes affichées et les cellules de ces éléments, pour le CSV d'un export (`tableau_export`).
    pub fn tableau_export(&self, sh: &Shared, keys: &[Key]) -> TableauExport {
        self.colonnes_export(sh, keys).tableau(sh, keys)
    }

    /// Les colonnes affichées et ce qu'il faut pour écrire en flux les
    /// cellules de ces éléments, pour le CSV de la liste des éléments sélectionnés.
    pub fn colonnes_export(&self, sh: &Shared, keys: &[Key]) -> ColonnesExport {
        let mut colonnes = ColonnesExport::relever(sh, self.resultat(), keys);
        colonnes.numeroter(&self.items, keys);
        colonnes
    }

    /// Le résultat de traitement que montre l'onglet, s'il en montre un.
    fn resultat(&self) -> Option<&HitSet> {
        match &self.target {
            Target::Hits(h) => Some(h.as_ref()),
            _ => None,
        }
    }

    pub fn selected_files(&self, sh: &Shared) -> Vec<Key> {
        let Some(ev) = &sh.ev else { return Vec::new() };
        self.items.iter().copied().filter(|k| self.sel.contains(k) && !ev.volumes[k.0 as usize].node(k.1).is_dir).collect()
    }

    /// Éléments sélectionnés, dossiers compris, dans l'ordre de la liste : ce
    /// que les balises visent (un dossier se balise lui-même, pas son contenu).
    pub fn selected_items(&self) -> Vec<Key> {
        self.items.iter().copied().filter(|k| self.sel.contains(k)).collect()
    }

    /// Portée d'un traitement lancé « sur l'onglet » : ce qu'il montre (image,
    /// partition, dossier ou conteneur, fichier affiché, éléments d'un
    /// résultat), chacun avec ce qu'il contient (`portee`).
    pub fn emprise(&self) -> Emprise {
        match &self.target {
            Target::Image => Emprise::Image,
            Target::Dir(v, n) | Target::File(v, n) => Emprise::Elements(vec![(*v, *n)]),
            Target::Hits(h) => Emprise::Elements(h.items.clone()),
            Target::Browser(r) => Emprise::Elements(r.sources.iter().map(|s| s.key).collect()),
            Target::Os(r) => {
                let mut keys: Vec<Key> = r.sections.iter().flat_map(|s| s.sources.iter().map(|x| x.0)).collect();
                keys.sort_unstable();
                keys.dedup();
                Emprise::Elements(keys)
            }
            Target::Children(r) => Emprise::Elements(r.report.extracted.iter().map(|e| (e.vol as u16, e.node)).collect()),
        }
    }

    /// Fichiers de la portée « sur l'onglet » (`emprise`), sur la preuve affichée.
    pub fn fichiers_onglet(&self, sh: &Shared) -> Vec<Key> {
        sh.ev.as_ref().map_or_else(Vec::new, |ev| self.emprise().fichiers(ev))
    }

    /// Portée d'un traitement lancé « sur la sélection » : les éléments
    /// sélectionnés dans la liste (dossiers et conteneurs avec ce qu'ils
    /// contiennent). Rien de sélectionné : ce qui est choisi dans
    /// l'arborescence du panneau de gauche (image, partition, dossier ou
    /// conteneur), ou le fichier affiché ; un onglet de résultat n'y a rien.
    /// Rend aussi la description de la portée (`selection_label`).
    pub fn selection(&self, sh: &Shared) -> (Emprise, String) {
        let label = self.selection_label(sh);
        if !self.sel.is_empty() {
            // Dans l'ordre de la liste.
            return (Emprise::Elements(self.items.iter().copied().filter(|k| self.sel.contains(k)).collect()), label);
        }
        match &self.target {
            Target::Image | Target::Dir(..) | Target::File(..) => (self.emprise(), label),
            _ => (Emprise::Elements(Vec::new()), label),
        }
    }

    /// Essais : ces éléments sont la liste de l'onglet, et sa sélection.
    #[cfg(test)]
    pub fn choisir(&mut self, keys: Vec<Key>) {
        self.sel = keys.iter().copied().collect();
        self.items = keys;
    }

    /// Description de la portée « sur la sélection », pour les menus et le
    /// journal : ce qui est sélectionné dans la liste, sinon ce qui est choisi
    /// dans le panneau de gauche.
    pub fn selection_label(&self, sh: &Shared) -> String {
        if !self.sel.is_empty() {
            return trf!("la sélection ({} élément(s))", "the selection ({} item(s))", self.sel.len());
        }
        let title = || self.title(sh);
        let is_dir = |v: u16, n: u32| sh.ev.as_ref().is_some_and(|ev| ev.volumes.get(v as usize).is_some_and(|vol| (n as usize) < vol.catalog.nodes.len() && vol.node(n).is_dir));
        let dossier = |v: u16, n: u32| sh.ev.as_ref().and_then(|ev| crate::tree::opened_folder(ev, v, n));
        let quoi = crate::support::quoi(sh.ev.as_deref());
        let sans_partition = |v: u16| sh.ev.as_ref().and_then(|ev| ev.volumes.get(v as usize)).is_some_and(|vol| vol.naming != Naming::Partition);
        match &self.target {
            Target::Image if quoi != crate::support::Support::Image => trf!("la sélection : {}, choisi dans le panneau de gauche", "the selection: {}, chosen in the left panel", quoi.toute()),
            Target::Image => tr!("la sélection : l'image entière, choisie dans le panneau de gauche", "the selection: the whole image, chosen in the left panel").to_string(),
            Target::Dir(v, n) if dossier(*v, *n).is_some() => {
                trf!("la sélection : tout le dossier « {} », choisi dans le panneau de gauche", "the selection: the whole folder “{}”, chosen in the left panel", dossier(*v, *n).unwrap_or_default())
            }
            Target::Dir(v, ROOT) if sans_partition(*v) => trf!("la sélection : {} entier, choisi dans le panneau de gauche", "the selection: whole {}, chosen in the left panel", title()),
            Target::Dir(_, ROOT) => trf!("la sélection : {} entière, choisie dans le panneau de gauche", "the selection: whole {}, chosen in the left panel", title()),
            Target::Dir(v, n) if is_dir(*v, *n) => trf!("la sélection : dossier « {} » du panneau de gauche", "the selection: folder “{}” of the left panel", title()),
            Target::Dir(..) => trf!("la sélection : conteneur « {} » du panneau de gauche", "the selection: container “{}” of the left panel", title()),
            Target::File(..) => trf!("la sélection : fichier « {} » affiché", "the selection: file “{}” displayed", title()),
            _ => tr!("la sélection (aucun élément sélectionné)", "the selection (no item selected)").to_string(),
        }
    }

    /// Description courte de la portée, pour les menus.
    pub fn scope_label(&self, sh: &Shared) -> String {
        let dossier = |v: u16, n: u32| sh.ev.as_ref().and_then(|ev| crate::tree::opened_folder(ev, v, n));
        match &self.target {
            Target::Image => crate::support::quoi(sh.ev.as_deref()).toute().into(),
            Target::Dir(v, n) if dossier(*v, *n).is_some() => trf!("tout le dossier « {} »", "the whole folder “{}”", dossier(*v, *n).unwrap_or_default()),
            // « Volume · OS entier », « Partition 2 · Data entière ».
            Target::Dir(v, ROOT) if sh.ev.as_ref().and_then(|ev| ev.volumes.get(*v as usize)).is_some_and(|vol| vol.naming != Naming::Partition) => trf!("{} entier", "whole {}", self.title(sh)),
            Target::Dir(_, ROOT) => trf!("{} entière", "whole {}", self.title(sh)),
            Target::Dir(v, n) if sh.ev.as_ref().is_some_and(|ev| !ev.volumes[*v as usize].node(*n).is_dir) => {
                trf!("conteneur « {} » et ses objets enfants", "container “{}” and its child objects", self.title(sh))
            }
            Target::Dir(..) => trf!("dossier « {} » et ses sous-dossiers", "folder “{}” and its subfolders", self.title(sh)),
            Target::File(..) => trf!("fichier « {} »", "file “{}”", self.title(sh)),
            Target::Hits(h) => trf!("les {} élément(s) de « {} »", "the {} item(s) of “{}”", h.items.len(), h.title),
            Target::Browser(r) => trf!("les {} fichier(s) de navigateurs de « {} »", "the {} browser file(s) of “{}”", r.sources.len(), r.title),
            Target::Os(r) => trf!("les fichiers lus par l'analyse de « {} »", "the files read by the analysis of “{}”", r.title),
            Target::Children(r) => trf!("les {} conteneur(s) extraits de « {} » et leurs objets enfants", "the {} container(s) extracted from “{}” and their child objects", r.report.extracted.len(), r.scope),
        }
    }

    /// Élément à montrer quand on change de vue : l'élément actif s'il est
    /// sélectionné, sinon le premier de la sélection. `None` : rien de sélectionné.
    fn element_actif(&self) -> Option<usize> {
        if self.sel.is_empty() {
            return None;
        }
        let actif = self.cursor.filter(|&i| self.items.get(i).is_some_and(|k| self.sel.contains(k)));
        actif.or_else(|| self.items.iter().position(|k| self.sel.contains(k)))
    }

    /// La vue a changé, par la barre d'outils, une touche ou l'ouverture d'un
    /// fichier : la nouvelle s'ouvre sur l'élément sélectionné, qui le reste.
    fn suivre_la_selection(&mut self, sh: &mut Shared) {
        if self.vue_dessinee.replace(self.view) == Some(self.view) {
            return;
        }
        self.centrer = None;
        let Some(i) = self.element_actif() else { return };
        if self.cursor != Some(i) {
            self.cursor = Some(i);
            sh.inspect = self.items.get(i).copied();
        }
        match self.view {
            View::List | View::Grid | View::Paged => self.centrer = Some(i),
            View::Single | View::Hex => {}
        }
    }

    /// Défilement à donner à la vue : au milieu, l'élément sélectionné quand on
    /// vient d'en changer ; sinon, juste assez pour montrer celui qu'atteint le
    /// clavier. `rangee` : la rangée d'un élément ; `rangees` : leur nombre ;
    /// `view` : la hauteur visible, connue avant de dessiner.
    fn defilement(&mut self, rangee: impl Fn(usize) -> usize, rangees: usize, row_h: f32, view: f32) -> Option<f32> {
        let clavier = self.scroll_to.take();
        match self.centrer.take() {
            Some(i) => Some(milieu(rangee(i) as f32 * row_h, row_h, view, rangees as f32 * row_h)),
            None => clavier.and_then(|i| reveal(rangee(i) as f32 * row_h, row_h, self.scroll_view)),
        }
    }

    /// Vue Pages, avant de dessiner : `n` vignettes tiennent dans la fenêtre.
    /// Montre la page de l'élément qu'on vient d'atteindre (changement de vue,
    /// clavier) ; sinon, quand `n` change (fenêtre, zoom), celle qui garde sous
    /// les yeux l'élément sélectionné s'il y était, ou le premier de la page.
    fn mettre_en_pages(&mut self, n: usize) {
        let clavier = self.scroll_to.take();
        if let Some(i) = self.centrer.take().or(clavier) {
            self.repere = i;
        } else if n != self.per_page {
            // Le repère reste le même tant qu'on ne tourne pas la page : agrandir
            // la fenêtre puis la réduire ramène à la même page.
            let montre = |&i: &usize| i / self.per_page.max(1) == self.page;
            self.repere = self.element_actif().filter(montre).or(Some(self.repere).filter(montre)).unwrap_or(self.page * self.per_page);
        } else {
            return;
        }
        self.per_page = n;
        self.page = self.repere / n;
    }

    fn cursor_key(&self) -> Option<Key> {
        self.cursor.and_then(|i| self.items.get(i).copied())
    }

    /// La liste dépend-elle de ce qu'un traitement apprend des fichiers (type,
    /// entropie, empreintes, icônes, balises) ? Sinon, un traitement qui tourne
    /// n'a aucune raison de la refaire : les colonnes affichées lisent ces
    /// valeurs à chaque image.
    fn uses_meta(&self) -> bool {
        let f = &self.filter;
        f.types_de_fichiers()
            || [Col::Entropy, Col::Hash, Col::Tag, Col::Known].iter().any(|&c| f.is_active(Section::Col(c)))
            || f.is_active(Section::Contenu)
            || !f.mismatch.est_vide()
            || matches!(self.sort, Col::Type | Col::Sha1 | Col::Sha256 | Col::Hash | Col::Known | Col::Tag | Col::Entropy)
    }

    fn rebuild(&mut self, sh: &Shared) {
        let started = std::time::Instant::now();
        self.rebuild_list(sh);
        self.build_cost = started.elapsed().as_secs_f64();
    }

    fn rebuild_list(&mut self, sh: &Shared) {
        self.dirty = false;
        self.built_version = sh.meta_version;
        self.built_ev = sh.ev.as_ref().map_or_else(std::sync::Weak::new, Arc::downgrade);
        self.built_horloge = sh.horloge.clone();
        let cursor_key = self.cursor_key();
        let Some(ev) = &sh.ev else {
            self.items.clear();
            return;
        };
        let matcher = match self.filter.matcher() {
            Ok(m) => {
                self.search_error = None;
                m
            }
            Err(e) => {
                // Saisie invalide : on garde la liste telle qu'elle était.
                self.search_error = Some(e);
                return;
            }
        };
        // Une recherche (nom, empreinte, emplacement) descend toujours dans les sous-dossiers.
        let recursive = self.recursive || self.filter.searching();
        let base: Vec<Key> = match &self.target {
            Target::Image => Vec::new(),
            Target::Dir(v, n) => {
                let cat = &ev.volumes[*v as usize].catalog;
                if recursive {
                    let mut all = Vec::new();
                    cat.descendants(*n, &mut all);
                    all.into_iter().map(|id| (*v, id)).collect()
                } else {
                    cat.children(*n).iter().map(|&id| (*v, id)).collect()
                }
            }
            Target::File(v, n) => vec![(*v, *n)],
            Target::Hits(h) => h.items.clone(),
            Target::Browser(_) | Target::Os(_) | Target::Children(_) => Vec::new(),
        };
        let f = &self.filter;
        // Ce que chaque filtre retient, préparé une fois pour toute la liste.
        let (size_min, size_max) = (f.size_min.bytes(), f.size_max.bytes());
        // Bornes saisies comme la colonne montre les dates.
        let (created, modified) = (f.created.bounds(&sh.horloge), f.modified.bounds(&sh.horloge));
        // Les cases remplies de chaque filtre (cochées ou « sauf »), les vides n'ayant rien à dire.
        let statuses: Vec<(Status, Coche)> = statuses().iter().zip(f.status).filter(|e| !e.1.est_vide()).map(|e| (e.0 .0, e.1)).collect();
        let kins: Vec<(Kin, Coche)> = Kin::ALL.iter().zip(f.kin).filter(|e| !e.1.est_vide()).map(|e| (*e.0, e.1)).collect();
        let verdicts: Vec<(Verdict, Coche)> = verdicts().iter().zip(f.verdicts).filter(|e| !e.1.est_vide()).map(|e| (e.0 .0, e.1)).collect();
        let entropy_on = f.is_active(Section::Col(Col::Entropy));
        let hash_prefixes = f.hash_prefixes().unwrap_or_default();
        // Doublons : contenu (SHA-256) partagé par au moins deux fichiers non vides,
        // parmi les empreintes calculées dans toute l'image.
        let duplicates: Option<HashSet<&str>> = (!f.duplicates.est_vide()).then(|| {
            let mut seen: HashMap<&str, usize> = HashMap::new();
            for (k, h) in sh.hashes() {
                let size = ev.volumes.get(k.0 as usize).filter(|v| (k.1 as usize) < v.catalog.nodes.len()).map_or(0, |v| v.node(k.1).size);
                if let Some(cle) = crate::case::cle_de_contenu(h).filter(|_| size > 0) {
                    *seen.entry(cle).or_default() += 1;
                }
            }
            seen.into_iter().filter(|e| e.1 > 1).map(|e| e.0).collect()
        });
        // Recherche dans le contenu : la réponse de l'index, si elle est arrivée.
        let contenu = f.demande_contenu();
        self.content_gen = sh.contenu.generation;
        self.content_wait = false;
        self.content_error = None;
        let reponse = if contenu.est_vide() {
            None
        } else {
            match sh.contenu.reponse(&contenu) {
                // En attente : liste vide jusqu'à la réponse, puis refaite.
                None => {
                    self.content_wait = true;
                    None
                }
                Some(r) => match &*r {
                    crate::contenu::Reponse::Erreur(e) => {
                        self.content_error = Some(e.clone());
                        None
                    }
                    crate::contenu::Reponse::Trouve { .. } => Some(r),
                },
            }
        };
        let trouves = reponse.as_deref().and_then(|r| match r {
            crate::contenu::Reponse::Trouve { docs, .. } => Some(docs),
            crate::contenu::Reponse::Erreur(_) => None,
        });
        let (mut unindexed, mut content_hits) = (0usize, 0usize);
        // Particularités : un masque des cases cochées, un des cases « sauf ».
        let masque = |etat: Coche| particularities().iter().zip(f.flags).filter(|e| e.1 == etat).fold(0u32, |m, e| m | e.0 .0);
        let (parts_oui, parts_sauf) = (masque(Coche::Oui), masque(Coche::Sauf));
        let parts_on = f.is_active(Section::Col(Col::Details));
        let parts_ok = |flags: u32, mismatch: bool| {
            let oui = if parts_oui == 0 { Coche::Vide } else { Coche::Oui };
            let sauf = if parts_sauf == 0 { Coche::Vide } else { Coche::Sauf };
            retenu([(oui, flags & parts_oui != 0), (sauf, flags & parts_sauf != 0), (f.mismatch, mismatch)])
        };
        let place = f.place.trim().to_lowercase();
        // Filtres propres aux fichiers : tant que l'un d'eux retient ce qu'un
        // dossier n'a pas, les dossiers sont masqués.
        let narrowing = f.fichiers_seulement();
        // Nom, état, dates, emplacement, particularités et balises valent aussi
        // pour les dossiers. « Inclure les sous-dossiers » liste les dossiers
        // comme les fichiers, à toute profondeur : un dossier se retrouve par
        // son nom, et se balise, comme un fichier.
        let dir_filters = f.created.is_active() || f.modified.is_active() || parts_on || f.is_active(Section::Col(Col::Tag)) || f.dossiers == Coche::Oui;
        // Filtre de parenté : les dossiers internes des conteneurs ne sont que
        // des chemins, seuls les fichiers sont listés (sauf un filtre qui vaut
        // pour les dossiers). Filtre Type : sa case « Dossiers », ou un type
        // de fichier coché, en décident.
        let hide_dirs = narrowing || !f.type_garde_les_dossiers() || (f.by_kin() && !dir_filters);
        // Tri des icônes : la règle en vigueur, et sa limite de taille.
        let rule = sh.icons.rule();
        let icon_limit = rule.max_side();
        let mut icon_missing = Vec::new();
        let mut icons_hidden = 0usize;
        // Ce que chaque élément doit fournir : rien de ce qu'aucun filtre ne
        // regarde n'est calculé (le type d'un fichier pas encore identifié se
        // déduit de son nom, et coûte à l'échelle de centaines de milliers).
        let needs_ident = f.types_de_fichiers() || !f.mismatch.est_vide() || entropy_on;
        let hash_on = f.is_active(Section::Col(Col::Hash));
        let (created_on, modified_on) = (f.created.is_active(), f.modified.is_active());
        let common_ok = |key: Key, node: &Node, mismatch: bool| {
            let vol = &ev.volumes[key.0 as usize];
            retenu(statuses.iter().map(|&(s, c)| (c, node.status == s)))
                && retenu(kins.iter().map(|&(k, c)| (c, k.holds(&vol.catalog, key.1))))
                && (!created_on || DateRange::accepts_date(created, node.created, node.basis))
                && (!modified_on || DateRange::accepts_date(modified, node.modified, node.basis))
                && (!parts_on || parts_ok(node.flags, mismatch))
                && (f.balise.est_vide() || retenu([(f.balise, sh.tags.contains_key(&key))]))
                && (f.balises.is_empty() || {
                    let portees = sh.tags.get(&key);
                    retenu(f.balises.iter().map(|(b, &c)| (c, portees.is_some_and(|p| p.contains(b.as_str())))))
                })
                && (f.flagged.est_vide() || retenu([(f.flagged, sh.known(key).is_some_and(|k| k.0 == crate::case::ListKind::Flagged))]))
                && (place.is_empty() || format!("{}{}", vol.short_place(), vol.catalog.path(node.parent)).to_lowercase().contains(&place))
                && match &matcher {
                    Matcher::All => true,
                    _ if f.in_path => matcher.accepts(&vol.catalog.path(key.1)),
                    _ => matcher.accepts(&node.name),
                }
        };
        // Chaque catégorie cochée a sa liste d'extensions, même vide : le panneau
        // distingue « aucun fichier » de « pas encore compté ».
        let mut exts: HashMap<Category, HashMap<String, usize>> = Category::ALL.iter().filter(|&&c| f.cat(c) == Coche::Oui).map(|&c| (c, HashMap::new())).collect();
        // « Icônes et logos » cochée sous « Images » : les images retenues ne sont que des icônes.
        let icones = f.icones_effectives();
        let icones_oui = icones == Coche::Oui;
        let types_on = f.cats.iter().any(|c| !c.est_vide());
        let types_oui = f.cats.contains(&Coche::Oui);
        let p2p_rempli = !f.cat(Category::PeerToPeer).est_vide();
        let mut items = Vec::with_capacity(base.len().min(1 << 16));
        for key in base {
            let node = ev.volumes[key.0 as usize].node(key.1);
            if node.is_dir {
                if !hide_dirs && common_ok(key, node, false) {
                    items.push(key);
                }
                continue;
            }
            // Type : « Dossiers » cochée sans type de fichier coché, seulement les dossiers.
            if f.dossiers == Coche::Oui && !types_oui {
                continue;
            }
            let ident = if needs_ident { sh.ident(key) } else { Ident::default() };
            // Retenu seulement s'il est une icône : par la case « Icônes et logos »,
            // et par aucune autre case cochée.
            let mut icone_requise = false;
            if types_on {
                // Un fichier en cours de téléchargement d'un client pair à pair
                // (« film.avi.!ut ») est aussi du pair à pair, quel que soit le
                // type de son contenu : il répond aux deux cases.
                let aussi_p2p = p2p_rempli && ident.category != Category::PeerToPeer && oexplore_engine::p2p::telechargement_incomplet(&node.name).is_some();
                let cats: &[Category] = if aussi_p2p { &[ident.category, Category::PeerToPeer] } else { std::slice::from_ref(&ident.category) };
                // Une case « sauf » remplie par l'une de ses catégories l'écarte.
                if cats.iter().any(|&c| f.cat(c) == Coche::Sauf) {
                    continue;
                }
                let mut cochee = false;
                // Retenu par une case cochée, sans condition ; ou par les images, à condition d'être une icône.
                let (mut garde, mut garde_si_icone) = (false, false);
                for &c in cats.iter().filter(|&&c| f.cat(c) == Coche::Oui) {
                    cochee = true;
                    // Les extensions sont comptées avant d'écarter celles qui ne
                    // sont pas retenues : chacune reste proposée, pour être changée.
                    let ext = node.ext();
                    let ext_ok = f.extensions.get(&c).is_none_or(|m| retenu(m.iter().map(|(e, &x)| (x, *e == ext))));
                    *exts.entry(c).or_default().entry(ext).or_default() += 1;
                    if c == Category::Image && icones_oui {
                        garde_si_icone |= ext_ok;
                    } else {
                        garde |= ext_ok;
                    }
                }
                if (types_oui && !cochee) || (cochee && !garde && !garde_si_icone) {
                    continue;
                }
                icone_requise = !garde && garde_si_icone;
            }
            let meta = sh.meta(key);
            let hash = if hash_on { sh.hash(key) } else { None };
            // Entropie : il suffit d'une des cases cochées, et d'aucune des cases « sauf ».
            let entropy_ok = !entropy_on
                || retenu(
                    [
                        (f.encrypted, ident.encrypted_hint || meta.entropy.is_some_and(|e| e.verdict.is_encrypted())),
                        (f.container, meta.entropy.is_some_and(|e| e.container)),
                        (f.unmeasured, meta.entropy.is_none()),
                    ]
                    .into_iter()
                    .chain(verdicts.iter().map(|&(v, c)| (c, meta.entropy.is_some_and(|e| e.verdict == v)))),
                );
            let hash_ok = !hash_on
                || (match f.hash_state {
                    HashState::Any => true,
                    HashState::Computed => hash.is_some(),
                    HashState::Missing => hash.is_none(),
                } && (hash_prefixes.is_empty()
                    || hash.is_some_and(|h| hash_prefixes.iter().any(|p| h.md5.starts_with(p) || h.sha1.starts_with(p) || h.sha256.starts_with(p))))
                    && duplicates.as_ref().is_none_or(|d| retenu([(f.duplicates, hash.and_then(crate::case::cle_de_contenu).is_some_and(|c| d.contains(c)))])));
            let integrity_ok = f.integrity == Integrity::Ignored || f.integrity.accepts(ev.volumes[key.0 as usize].completeness(key.1));
            let keep = f.origin.accepts(&ident)
                && size_min.is_none_or(|m| node.size >= m)
                && size_max.is_none_or(|m| node.size <= m)
                && entropy_ok
                && hash_ok
                && integrity_ok
                && common_ok(key, node, ident.mismatch);
            if !keep {
                continue;
            }
            // Recherche dans le contenu : seuls les fichiers dont un document répond ;
            // ceux que l'indexation n'a pas lus sont comptés, pour le dire.
            if f.is_active(Section::Contenu) {
                let lu = sh.contenu.traite(key);
                if !contenu.est_vide() && !lu {
                    unindexed += 1;
                }
                if !retenu([(f.non_indexes, !lu)]) {
                    continue;
                }
                if !contenu.est_vide() {
                    if !trouves.is_some_and(|d| sh.contenu.occurrences(key, d).is_some()) {
                        continue;
                    }
                    content_hits += 1;
                }
            }
            // Seules les images se trient ; une image pas encore examinée n'est pas
            // une icône. L'examen est demandé en dernier : seulement pour les
            // images que les autres filtres ont retenues.
            let icon_ok = if (icone_requise || icones == Coche::Sauf) && ident.category == Category::Image {
                let scan = meta.icon;
                if scan.is_none_or(|s| s.needs(icon_limit)) {
                    icon_missing.push(key);
                }
                let icon = scan.is_some_and(|s| s.is_icon(&rule));
                if icones == Coche::Sauf {
                    icons_hidden += usize::from(icon);
                    !icon
                } else {
                    icon
                }
            } else {
                true
            };
            if icon_ok {
                items.push(key);
            }
        }
        self.icon_missing = icon_missing;
        self.icons_hidden = icons_hidden;
        self.content_unindexed = unindexed;
        self.content_hits = content_hits;
        self.ext_opts = exts
            .into_iter()
            .map(|(c, m)| {
                let mut v: Vec<(String, usize)> = m.into_iter().collect();
                v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                (c, v)
            })
            .collect();
        sort_items(&mut items, ev, sh, self.sort, self.sort_asc);
        self.items = items;
        self.cursor = cursor_key.and_then(|k| self.items.iter().position(|&i| i == k));
        self.anchor = self.cursor;
        if !self.sel.is_empty() {
            // Un élément sorti de la liste ne reste pas sélectionné à l'insu de l'utilisateur.
            let visible: HashSet<Key> = self.items.iter().copied().collect();
            self.sel.retain(|k| visible.contains(k));
        }
        self.page = self.page.min(self.items.len().saturating_sub(1) / self.per_page.max(1));
    }

    /// Clic sur un élément : seul, avec Ctrl (ajouter ou retirer) ou avec Maj (plage).
    fn click(&mut self, sh: &mut Shared, i: usize, mods: egui::Modifiers) {
        let Some(&key) = self.items.get(i) else { return };
        if mods.shift && self.anchor.is_some_and(|a| a < self.items.len()) {
            let a = self.anchor.unwrap_or(i);
            if !mods.command {
                self.sel.clear();
            }
            self.sel.extend(self.items[a.min(i)..=a.max(i)].iter().copied());
        } else if mods.command {
            if !self.sel.remove(&key) {
                self.sel.insert(key);
            }
            self.anchor = Some(i);
        } else {
            self.sel.clear();
            self.sel.insert(key);
            self.anchor = Some(i);
        }
        self.cursor = Some(i);
        sh.inspect = Some(key);
        sh.selection_count = self.sel.len();
    }

    /// Clic droit : garde la sélection si l'élément en fait partie, sinon le sélectionne seul.
    fn secondary(&mut self, sh: &mut Shared, i: usize) {
        if self.items.get(i).is_some_and(|k| !self.sel.contains(k)) {
            self.click(sh, i, egui::Modifiers::NONE);
        }
    }

    fn set_cursor(&mut self, sh: &mut Shared, i: usize) {
        self.click(sh, i, egui::Modifiers::NONE);
    }

    /// Double-clic : entrer dans un dossier ou dans un conteneur déjà extrait ;
    /// extraire puis ouvrir une archive ; sinon ouvrir le fichier en vue individuelle.
    fn open(&mut self, sh: &mut Shared, i: usize) {
        let Some(&key) = self.items.get(i) else { return };
        let Some(ev) = sh.ev.clone() else { return };
        let vol = &ev.volumes[key.0 as usize];
        let node = vol.node(key.1);
        let archive = !node.is_dir && container::archive_kind(&sh.ident(key), &node.ext()).is_some();
        // Une archive s'ouvre comme un dossier ; un document ou un message extrait
        // garde son lecteur (ses objets enfants restent accessibles par l'arbre et
        // le bouton « Ouvrir le contenu »).
        let is_dir = node.is_dir || (archive && vol.catalog.is_branch(key.1));
        if archive && !is_dir {
            self.set_cursor(sh, i);
            sh.actions.push(Action::Expand { keys: vec![key], documents: true, recursive: false, open: Some(key) });
            return;
        }
        if is_dir {
            self.navigate(Target::Dir(key.0, key.1));
            // Une recherche menait ici : le dossier s'ouvre sur son contenu.
            self.filter.text.clear();
            self.filter.hash.clear();
            self.filter.place.clear();
        } else {
            self.set_cursor(sh, i);
            self.view = View::Single;
        }
    }

    /// Ouvre en vue individuelle l'élément sous le curseur : un fichier pris pour un conteneur d'après son
    /// extension (un `.raw` d'appareil photo, un faux `.iso`) qui n'en était pas un.
    pub(crate) fn show_single(&mut self) {
        if self.cursor.is_some() {
            self.view = View::Single;
        }
    }

    /// Touches de déplacement, quand l'onglet a le clavier. Liste : ↑ ↓ ;
    /// vignettes : les quatre flèches. Maj étend la sélection depuis l'élément
    /// d'ancrage ; Début, Fin et les touches de page vont plus loin ; Entrée
    /// ouvre l'élément ; Retour arrière remonte au dossier parent, ou ramène
    /// de la vue Fichier à la liste.
    fn keyboard(&mut self, ctx: &egui::Context, sh: &mut Shared) {
        use Nav::*;
        let wanted: &[Nav] = match self.view {
            View::List => &[Up, Down, Home, End, PageUp, PageDown, Enter, Back],
            View::Grid | View::Paged => &[Up, Down, Left, Right, Home, End, PageUp, PageDown, Enter, Back],
            View::Single => &[Back],
            View::Hex => return,
        };
        let keys = nav_keys(ctx, wanted);
        if keys.is_empty() {
            return;
        }
        // En vignettes, ↑ et ↓ sautent une rangée entière.
        let across = if self.view == View::List { 1 } else { self.cols.max(1) };
        // Touches de page : ce que la fenêtre montre ; en vue Pages, la page entière.
        let page = if self.view == View::Paged { self.per_page.max(1) } else { ((self.scroll_view.1 / self.row_h.max(1.0)).floor() as usize).max(1) * across };
        for (key, shift) in keys {
            let len = self.items.len();
            let cur = self.cursor.filter(|&c| c < len);
            let next = match key {
                Back => {
                    if self.view == View::Single {
                        self.view = View::List;
                        self.scroll_to = cur;
                    } else if let (Target::Dir(v, n), Some(ev)) = (self.target.clone(), sh.ev.clone()) {
                        if n != ROOT {
                            self.navigate(Target::Dir(v, ev.volumes[v as usize].node(n).parent));
                            self.reselect = Some((v, n));
                        }
                    }
                    return; // la liste change : les touches suivantes attendent la prochaine image
                }
                Enter => {
                    if let Some(c) = cur {
                        self.open(sh, c);
                    }
                    return;
                }
                _ if len == 0 => continue,
                Up => cur.map_or(0, |c| c.checked_sub(across).unwrap_or(c)),
                // Rangée suivante plus courte : son dernier élément ; dernière rangée : on reste.
                Down => cur.map_or(0, |c| if c + across < len { c + across } else if c / across < (len - 1) / across { len - 1 } else { c }),
                Left => cur.map_or(0, |c| c.saturating_sub(1)),
                Right => cur.map_or(0, |c| (c + 1).min(len - 1)),
                Home => 0,
                End => len - 1,
                PageUp => cur.map_or(0, |c| c.saturating_sub(page)),
                PageDown => cur.map_or(0, |c| (c + page).min(len - 1)),
            };
            self.click(sh, next, egui::Modifiers { shift, ..Default::default() });
            self.scroll_to = Some(next);
        }
    }

    /// Menu contextuel : agit sur toute la sélection quand l'élément visé en fait partie.
    fn context_menu(&self, ui: &mut egui::Ui, sh: &mut Shared, key: Key, is_dir: bool) {
        self.context_menu_with(ui, sh, key, is_dir, None);
    }

    /// Menu contextuel d'un élément ; `cell` : la cellule de la liste où le clic
    /// droit a eu lieu, dont le texte peut être copié (en tête du menu).
    fn context_menu_with(&self, ui: &mut egui::Ui, sh: &mut Shared, key: Key, is_dir: bool, cell: Option<&MenuCell>) {
        if let Some(cell) = cell {
            let shown: String = if cell.text.chars().count() > 40 { cell.text.chars().take(39).chain(std::iter::once('…')).collect() } else { cell.text.clone() };
            let label = if cell.text.is_empty() { trf!("Copier le texte de la cellule « {} » (vide)", "Copy the text of cell “{}” (empty)", cell.column) } else { trf!("Copier « {} »", "Copy “{}”", shown.replace('\n', " ")) };
            let r = ui
                .add_enabled(!cell.text.is_empty(), egui::Button::new(label))
                .on_hover_text(trf!("Copie dans le presse-papiers le texte de la cellule « {} », en entier, tel qu'il s'affiche.", "Copies to the clipboard the text of cell “{}”, in full, as displayed.", cell.column))
                .on_disabled_hover_text(tr!("Cette cellule est vide : rien à copier.", "This cell is empty: nothing to copy."));
            if r.clicked() {
                ui.ctx().copy_text(cell.text.clone());
                ui.close();
            }
            ui.separator();
        }
        let multiple = self.sel.len() > 1 && self.sel.contains(&key);
        let files = if multiple { self.selected_files(sh) } else if is_dir { Vec::new() } else { vec![key] };
        // Les balises et les exports visent aussi les dossiers : une balise le
        // dossier lui-même, un export le dossier avec tout son contenu.
        let elements = if multiple { self.selected_items() } else { vec![key] };
        let n = files.len();
        let suffix = if n > 1 { trf!(" ({n} fichiers)", " ({n} files)") } else { String::new() };
        let suffix_el = if elements.len() > 1 { trf!(" ({} éléments)", " ({} items)", elements.len()) } else { String::new() };
        let branch = sh.ev.as_ref().is_some_and(|ev| ev.volumes[key.0 as usize].catalog.is_branch(key.1));
        if ui.button(tr!("Ouvrir dans un nouvel onglet", "Open in a new tab")).clicked() {
            sh.actions.push(Action::OpenTab(if is_dir { Target::Dir(key.0, key.1) } else { Target::File(key.0, key.1) }));
            ui.close();
        }
        if !is_dir && ui.button(tr!("Ouvrir avec le logiciel par défaut", "Open with the default application")).on_hover_text(crate::ouvrir::tip()).clicked() {
            sh.actions.push(Action::OpenExternal(key));
            ui.close();
        }
        if branch && !is_dir && ui.button(tr!("Ouvrir le contenu (objets enfants)", "Open the content (child objects)")).clicked() {
            sh.actions.push(Action::Navigate(Target::Dir(key.0, key.1)));
            ui.close();
        }
        ui.separator();
        if ui
            .button(trf!("Exporter{suffix_el}…", "Export{suffix_el}…"))
            .on_hover_text(tr!("Copie les éléments dans un dossier, un dossier avec tout son contenu ; une fenêtre demande où, et s'il faut recréer l'arborescence. CSV des colonnes affichées (Réglages > Paramètres > Export)", "Copies the items into a folder, a folder with all its content; a window asks where, and whether to recreate the tree structure. CSV of the columns shown (Settings > Preferences > Export)"))
            .clicked()
        {
            sh.actions.push(Action::Export { items: elements.clone(), enfants: false });
            ui.close();
        }
        // Un conteneur dont les objets enfants ont été extraits : la même fenêtre, objets enfants cochés.
        if branch && !is_dir && ui.button(tr!("Exporter avec les objets enfants…", "Export with child objects…")).clicked() {
            sh.actions.push(Action::Export { items: elements.clone(), enfants: true });
            ui.close();
        }
        if ui
            .button(trf!("Exporter la liste des éléments sélectionnés{suffix_el}…", "Export the list of selected items{suffix_el}…"))
            .on_hover_text(tr!("CSV des colonnes affichées, un dossier avec tout son contenu, et le SHA-256 de chaque fichier si Réglages > Paramètres > Export le demande ; ou bodyfile (TSK, mactime). Rien n'est copié", "CSV of the columns shown, a folder with all its content, and the SHA-256 of each file if Settings > Preferences > Export asks for it; or bodyfile (TSK, mactime). Nothing is copied"))
            .clicked()
        {
            sh.actions.push(Action::ExportListing(elements.clone()));
            ui.close();
        }
        if n > 0 {
            self.file_actions(ui, sh, &files, &suffix);
        }
        ui.separator();
        ui.menu_button(crate::balises::menu_title(elements.len()), |ui| crate::balises::menu(ui, sh, &elements));
    }

    /// Entrées du menu contextuel qui ne valent que pour des fichiers.
    fn file_actions(&self, ui: &mut egui::Ui, sh: &mut Shared, files: &[Key], suffix: &str) {
        let files = files.to_vec();
        ui.separator();
        if ui
            .button(trf!("Extraire les objets enfants{suffix}", "Extract child objects{suffix}"))
            .on_hover_text(tr!("Archives, fichiers OLE, documents, courriels, bases de données (images et fichiers rangés dans leurs cellules) : leur contenu est rangé sous eux, sans rien écrire (conteneurs imbriqués compris)", "Archives, OLE files, documents, emails, databases (images and files stored in their cells): their content is placed under them, without writing anything (nested containers included)"))
            .clicked()
        {
            sh.actions.push(Action::Expand { keys: files.clone(), documents: true, recursive: true, open: None });
            ui.close();
        }
        if ui.button(trf!("Calculer les empreintes{suffix}", "Compute the hashes{suffix}")).clicked() {
            sh.actions.push(Action::Hash(files.clone()));
            ui.close();
        }
        if ui.button(trf!("Mesurer l'entropie{suffix}", "Measure the entropy{suffix}")).clicked() {
            sh.actions.push(Action::Entropy(files, false));
            ui.close();
        }
    }

    /// Cherche le même critère de nom dans toutes les partitions ; résultat dans un nouvel onglet.
    fn search_everywhere(&self, sh: &mut Shared) {
        let (Some(ev), Ok(matcher)) = (sh.ev.clone(), self.filter.matcher()) else { return };
        let mut items = Vec::new();
        for (v, vol) in ev.volumes.iter().enumerate() {
            for id in 1..vol.catalog.nodes.len() as u32 {
                let ok = if self.filter.in_path { matcher.accepts(&vol.catalog.path(id)) } else { matcher.accepts(&vol.node(id).name) };
                if ok {
                    items.push((v as u16, id));
                }
            }
        }
        let quoi = match &self.filter.nom_liste {
            Some(l) => trf!("liste {}", "list {}", l.decrire()),
            None => trf!("« {} »", "“{}”", self.filter.text.trim()),
        };
        let title = format!("{} {quoi} ({})", self.filter.mode.label(), items.len());
        sh.actions.push(Action::OpenTab(Target::Hits(Arc::new(HitSet { title, items, detail: HashMap::new(), hex_query: None }))));
    }

    /// La recherche dans le contenu, sur toute l'image : un onglet de résultat.
    fn content_everywhere(&self, sh: &mut Shared) {
        let q = self.filter.demande_contenu();
        let Some(r) = sh.contenu.reponse(&q) else {
            sh.contenu.demander(&q, &sh.bus);
            return;
        };
        let crate::contenu::Reponse::Trouve { docs, .. } = &*r else { return };
        let mut found: Vec<(Key, u32)> = sh.contenu.couverture.keys().filter_map(|&k| sh.contenu.occurrences(k, docs).map(|n| (k, n))).collect();
        found.sort_unstable();
        let detail = found.iter().map(|&(k, n)| (k, trf!("{n} occurrence(s)", "{n} match(es)"))).collect();
        let title = trf!("Contenu {} ({})", "Content {} ({})", q.decrire(), found.len());
        let items = found.into_iter().map(|x| x.0).collect();
        sh.actions.push(Action::OpenTab(Target::Hits(Arc::new(HitSet { title, items, detail, hex_query: crate::contenu::requete_hex(&q) }))));
    }

    // ------------------------------------------------------------ barre d'outils

    fn toolbar(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let ev = sh.ev.clone();
        ligne(ui, "outils", |ui| {
            if let (Target::Dir(v, n), Some(ev)) = (&self.target, &ev) {
                if *n != ROOT {
                    let parent = ev.volumes[*v as usize].node(*n).parent;
                    if ui.button("⬆").on_hover_text(tr!("Dossier parent", "Parent folder")).clicked() {
                        self.navigate(Target::Dir(*v, parent));
                        return;
                    }
                }
            }
            let path = match (&self.target, &ev) {
                (Target::Image, Some(ev)) => ev.path.display().to_string(),
                (Target::Dir(v, n) | Target::File(v, n), Some(ev)) => format!("{}{}", ev.volumes[*v as usize].place(), ev.volumes[*v as usize].catalog.path(*n)),
                (Target::Hits(h), _) => h.title.clone(),
                _ => String::new(),
            };
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.view != View::List {
                    ui.spacing_mut().slider_width = 110.0;
                    ui.add(egui::Slider::new(&mut self.zoom, 0.5..=4.0).logarithmic(true).show_value(false)).on_hover_text("Zoom");
                    if ui.small_button("1:1").on_hover_text(tr!("Rétablir le zoom", "Restore the zoom")).clicked() {
                        self.zoom = 1.0;
                    }
                    ui.label("Zoom");
                    ui.separator();
                } else if self.target != Target::Image {
                    // Colonnes affichées et leur ordre, communs à tous les onglets.
                    columns_button(ui, &mut sh.columns);
                    ui.separator();
                }
                let image_tab = self.target == Target::Image;
                for (view, label, tip, enabled) in [
                    (View::Hex, tr!("Hexadécimal", "Hexadecimal"), tr!("Octets bruts du fichier sélectionné, de la partition ou de l'image", "Raw bytes of the selected file, of the partition or of the image"), true),
                    (View::Single, tr!("Fichier", "File"), tr!("Un fichier à la fois, avec le lecteur adapté à son type", "One file at a time, with the viewer suited to its type"), !image_tab),
                    (View::Paged, "Pages", tr!("Vignettes, page par page : autant que la fenêtre peut en montrer au zoom choisi", "Thumbnails, page by page: as many as the window can show at the chosen zoom"), !image_tab),
                    (View::Grid, tr!("Vignettes", "Thumbnails"), tr!("Vignettes en défilement continu", "Thumbnails in continuous scrolling"), !image_tab),
                    (View::List, tr!("Liste", "List"), tr!("Tableau détaillé", "Detailed table"), true),
                ] {
                    if ui.add_enabled(enabled, egui::Button::selectable(self.view == view, label)).on_hover_text(tip).clicked() {
                        self.view = view;
                    }
                }
                ui.separator();
                // Nombre d'éléments listés ; les filtres qui le règlent sont dans
                // l'onglet « Filtres » du panneau de gauche.
                if self.filterable() {
                    let mut count = trf!("{} élément(s)", "{} item(s)", self.items.len());
                    if self.sel.len() > 1 {
                        count.push_str(&trf!(" · {} sélectionné(s)", " · {} selected", self.sel.len()));
                    }
                    if self.filter.icones_effectives() == Coche::Sauf && self.icons_hidden > 0 {
                        count.push_str(&trf!(" · {} icône(s) masquée(s)", " · {} icon(s) hidden", self.icons_hidden));
                    }
                    let active = self.active_filters();
                    if active > 0 {
                        count.push_str(&trf!(" · {active} filtre(s)", " · {active} filter(s)"));
                    }
                    let r = ui.add(egui::Label::new(RichText::new(count).weak()).selectable(false));
                    if active > 0 {
                        r.on_hover_text(tr!("Liste filtrée : réglages dans l'onglet « Filtres » du panneau de gauche", "Filtered list: settings in the left panel's “Filters” tab"));
                    }
                    ui.separator();
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(path).strong()).truncate());
                });
            });
        });
    }

    // ----------------------------------------------------------------- filtres

    /// Vrai si l'onglet montre une liste que les filtres peuvent restreindre :
    /// un dossier ou un résultat de traitement. L'image entière (table des
    /// partitions) et un fichier seul n'en ont pas.
    /// La recherche dans le contenu du filtre, si elle est saisie.
    pub fn content_query(&self) -> Option<crate::contenu::Demande> {
        let q = self.filter.demande_contenu();
        (self.filterable() && !q.est_vide()).then_some(q)
    }

    pub fn filterable(&self) -> bool {
        matches!(self.target, Target::Dir(..) | Target::Hits(_))
    }

    /// Nombre de filtres en vigueur : colonnes filtrées, plus le tri des icônes.
    /// Les filtres n'étant pas sous les yeux quand le panneau de gauche montre
    /// l'arborescence, ce nombre est rappelé sur l'onglet « Filtres » et dans
    /// la barre de l'onglet : une liste raccourcie ne passe pas inaperçue.
    pub fn active_filters(&self) -> usize {
        if !self.filterable() {
            return 0;
        }
        Section::all().filter(|&s| self.filter.is_active(s)).count()
    }

    /// Filtres de l'onglet, dans l'onglet « Filtres » du panneau de gauche : un
    /// par colonne de la liste, dans l'ordre des colonnes, puis le tri des
    /// icônes. Chacun n'est d'abord qu'une ligne à son nom (et, s'il est actif,
    /// ce qu'il retient) ; un clic le déroule et montre ses réglages. Les
    /// filtres restent propres à chaque onglet ; le panneau montre ceux de
    /// l'onglet actif.
    pub fn filters_ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let mut ed = Edits::default();
        let sections = Section::ordered(&sh.columns);
        if ui
            .add_enabled(self.active_filters() > 0, egui::Button::new(tr!("Effacer tous les filtres", "Clear all filters")))
            .on_hover_text(
                tr!("Remet à zéro tous les filtres de cet onglet. Un clic sur le nom d'un filtre le déroule. Les filtres se combinent : \
                 un élément doit les satisfaire tous ; dans un même filtre, il suffit d'une des cases cochées, et une case « - » écarte ses éléments.", "Resets all filters of this tab. A click on a filter's name expands it. Filters combine: an item must satisfy them all; within one filter, one of the checked boxes is enough, and a box at “-” sets its items aside."),
            )
            .on_disabled_hover_text(tr!("Aucun filtre actif dans cet onglet", "No active filter in this tab"))
            .clicked()
        {
            for &s in &sections {
                self.filter.clear(s);
            }
            ed.changed = true;
        }
        ui.add(egui::Label::new(RichText::new(cases_aide()).weak()).wrap());
        ui.add_space(4.0);
        let accent = sh.pal.accent;
        let focus = std::mem::take(&mut self.focus_contenu);
        for &s in &sections {
            let summary = self.filter.summary(s);
            let manque = s.manque(sh);
            let ouvrir = focus && s == Section::Contenu;
            filter_section(ui, s, s.title(), summary, accent, manque, ouvrir, |ui| self.section_ui(ui, sh, s, manque.is_none(), ouvrir, &mut ed));
        }

        if ed.typed {
            self.typed_at = Some(ui.input(|i| i.time));
        }
        if ed.changed {
            self.typed_at = None;
            self.dirty = true;
        }
        if ed.typed || ed.changed {
            // Les titres (« Filtres (n) », résumés) sont déjà dessinés pour cette image : ils seront justes à la suivante.
            ui.ctx().request_repaint();
        }
        if ed.everywhere {
            self.search_everywhere(sh);
        }
    }

    /// Ctrl+Maj+F : le filtre « Recherche dans le contenu » se déroule à la
    /// prochaine image, le curseur dans son champ.
    pub fn focus_content_filter(&mut self) {
        self.focus_contenu = true;
    }

    /// Le traitement qu'attend un filtre, à lancer d'un bouton : sur les
    /// fichiers de l'onglet, ou la fenêtre du traitement.
    fn lancer_ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared, s: Section) {
        let sur = tr!("Ce que montre l'onglet : son dossier ou son conteneur avec tout ce qu'il contient, ou les éléments du résultat", "What the tab shows: its folder or its container with everything it contains, or the items of the result");
        match s {
            Section::Contenu => {
                if ui.button(tr!("Indexer le contenu…", "Index the content…")).on_hover_text(tr!("La fenêtre de l'indexation : portée et options", "The indexing window: scope and options")).clicked() {
                    sh.actions.push(Action::IndexDialog);
                }
            }
            Section::Col(Col::Kinship) => {
                if ui
                    .button(tr!("Extraire les objets enfants des fichiers de l'onglet", "Extract the child objects of the tab's files"))
                    .on_hover_text(tr!("Archives, documents (bureautique, PDF, RTF), fichiers OLE, flux compressés, courriels, bases de données, conteneurs imbriqués compris", "Archives, documents (office, PDF, RTF), OLE files, compressed streams, emails, databases, nested containers included"))
                    .clicked()
                {
                    let fichiers = self.fichiers_onglet(sh);
                    sh.actions.push(Action::Expand { keys: fichiers, documents: true, recursive: true, open: None });
                }
            }
            Section::Col(Col::Entropy) => {
                if ui.button(tr!("Mesurer l'entropie des fichiers de l'onglet", "Measure the entropy of the tab's files")).on_hover_text(sur).clicked() {
                    let fichiers = self.fichiers_onglet(sh);
                    sh.actions.push(Action::Entropy(fichiers, false));
                }
            }
            Section::Col(Col::Hash) => {
                if ui.button(tr!("Calculer les empreintes des fichiers de l'onglet", "Compute the hashes of the tab's files")).on_hover_text(sur).clicked() {
                    let fichiers = self.fichiers_onglet(sh);
                    sh.actions.push(Action::Hash(fichiers));
                }
            }
            Section::Col(Col::Known) => {
                if sh.hashsets.lists.is_empty() {
                    if ui.button(tr!("Jeux d'empreintes…", "Hash sets…")).on_hover_text(tr!("Importer des listes de fichiers connus ou à signaler", "Import lists of known or notable files")).clicked() {
                        sh.actions.push(Action::HashSetsDialog);
                    }
                } else if ui.button(tr!("Calculer les empreintes des fichiers de l'onglet", "Compute the hashes of the tab's files")).on_hover_text(sur).clicked() {
                    let fichiers = self.fichiers_onglet(sh);
                    sh.actions.push(Action::Hash(fichiers));
                }
            }
            _ => {}
        }
    }

    /// Liste de termes d'un filtre (Nom, Recherche dans le contenu) : le
    /// bouton qui la charge d'un fichier texte, ou la liste chargée et le
    /// bouton qui la retire ; le refus du dernier fichier choisi.
    fn liste_ui(&mut self, ui: &mut egui::Ui, s: Section, ed: &mut Edits, error: Color32) {
        let aide = if s == Section::Contenu {
            tr!("Un terme par ligne, comme dans le champ mais sans opérateur : mot (partout, même au milieu d'un mot), \"mot entier\" ou \
             \"mots entiers côte à côte\", début*, *fin, ou plusieurs mots cherchés comme dans le texte affiché. Il suffit d'un : un fichier \
             répond s'il contient l'un des termes. Case « Recherche par regex » cochée : une expression régulière par ligne. \
             Lignes vides ignorées ; fichier en UTF-8, UTF-16 (Bloc-notes « Unicode ») ou Windows-1252.", "One term per line, as in the field but without operators: word (everywhere, even in the middle of a word), \"whole word\" or \"whole words side by side\", start*, *end, or several words searched as in the displayed text. One is enough: a file matches if it contains one of the terms. With the “Regex search” box checked: one regular expression per line. Empty lines ignored; file in UTF-8, UTF-16 (Notepad “Unicode”) or Windows-1252.")
        } else {
            tr!("Un terme par ligne, lu selon le mode choisi (texte, jokers ou regex), comparé au nom ou au chemin complet. Il suffit d'un : \
             un élément répond s'il répond à l'un des termes. Lignes vides ignorées ; fichier en UTF-8, UTF-16 (Bloc-notes « Unicode ») ou Windows-1252.", "One term per line, read according to the chosen mode (text, wildcards or regex), compared with the name or the full path. One is enough: an item matches if it matches one of the terms. Empty lines ignored; file in UTF-8, UTF-16 (Notepad “Unicode”) or Windows-1252.")
        };
        let mut charger = None;
        let liste = if s == Section::Contenu { &mut self.filter.contenu_liste } else { &mut self.filter.nom_liste };
        ui.horizontal(|ui| match liste {
            Some(l) => {
                ui.label(trf!("Liste {}", "List {}", l.decrire())).on_hover_text(format!("{aide}\n\n{}", l.apercu(20)));
                if ui.small_button(tr!("Retirer", "Remove")).on_hover_text(tr!("Revenir au texte saisi dans le champ", "Return to the text entered in the field")).clicked() {
                    *liste = None;
                    ed.changed = true;
                }
            }
            None => {
                if ui.button(tr!("Charger une liste (.txt)…", "Load a list (.txt)…")).on_hover_text(aide).clicked() {
                    charger = rfd::FileDialog::new().set_title(tr!("Liste de termes, un par ligne", "List of terms, one per line")).add_filter(tr!("Texte", "Text"), &["txt"]).add_filter(tr!("Tous les fichiers", "All files"), &["*"]).pick_file();
                }
            }
        });
        if liste.is_some() {
            if let Some((e, _)) = &self.liste_erreur {
                if *e == s {
                    self.liste_erreur = None;
                }
            }
        }
        if let Some(p) = charger {
            self.charger_liste(s, &p);
            ed.changed = true;
        }
        if let Some((e, texte)) = &self.liste_erreur {
            if *e == s {
                ui.colored_label(error, texte);
            }
        }
    }

    /// Charge le fichier `path` comme liste de termes du filtre `s` (Nom, ou
    /// Recherche dans le contenu). Refusé : la raison s'affiche sous le bouton,
    /// et la liste d'avant reste.
    fn charger_liste(&mut self, s: Section, path: &std::path::Path) -> bool {
        match Liste::charger(path) {
            Ok(l) => {
                self.liste_erreur = None;
                if s == Section::Contenu {
                    self.filter.contenu_liste = Some(l);
                } else {
                    self.filter.nom_liste = Some(l);
                }
                self.dirty = true;
                true
            }
            Err(e) => {
                self.liste_erreur = Some((s, e));
                false
            }
        }
    }

    /// Réglages d'un filtre, une fois déroulé. `dispo` : le traitement qu'il
    /// attend a été fait ; sinon, le bouton qui le lance, puis ses réglages
    /// grisés. `focus` : le curseur va dans son champ (Ctrl+Maj+F).
    fn section_ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared, s: Section, dispo: bool, focus: bool, ed: &mut Edits) {
        let id = self.id;
        let error = sh.pal.deleted;
        if !dispo {
            self.lancer_ui(ui, sh, s);
            ui.add_space(2.0);
            ui.disable();
        }
        match s {
            Section::Contenu => {
                let indice = match (&self.filter.contenu_liste, self.filter.contenu_regex) {
                    (Some(_), _) => tr!("remplacé par la liste chargée", "replaced by the loaded list"),
                    (None, true) => tr!(r"expression régulière, ex. \d{2}(\.\d{2}){4}", "regular expression, e.g. \\d{2}(\\.\\d{2}){4}"),
                    (None, false) => tr!("texte, \"mot entier\", début*, *fin", "text, \"whole word\", start*, *end"),
                };
                let saisie = self.filter.contenu_liste.is_none();
                ui.add_enabled_ui(saisie, |ui| {
                    ed.typed |= text_field_focus(ui, &mut self.filter.contenu, indice, &mut ed.changed, focus && dispo && saisie);
                });
                ed.changed |= ui
                    .checkbox(&mut self.filter.contenu_regex, tr!("Recherche par regex", "Regex search"))
                    .on_hover_text(
                        tr!("Le texte saisi (ou chaque ligne de la liste chargée) est une expression régulière, cherchée dans tout le texte extrait, \
                         tel qu'il s'affiche. Plus lente : l'index ne sert pas, tout le texte indexé est relu.", "The text entered (or each line of the loaded list) is a regular expression, searched in all the extracted text, as displayed. Slower: the index is not used, all the indexed text is reread."),
                    )
                    .changed();
                self.liste_ui(ui, Section::Contenu, ed, error);
                let warn = ui.visuals().warn_fg_color;
                let demande = self.filter.demande_contenu();
                let actif = !demande.est_vide();
                if let Some(e) = &self.content_error {
                    ui.colored_label(error, e);
                } else if actif && self.content_wait {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        match sh.contenu.avancement(&demande) {
                            Some(p) => ui.label(trf!("Expression régulière : texte indexé relu à {:.0} %…", "Regular expression: indexed text reread at {:.0}%…", p * 100.0)),
                            None if demande.regex => ui.label(tr!("Expression régulière : lecture du texte indexé…", "Regular expression: reading the indexed text…")),
                            None => ui.label(tr!("Recherche dans l'index…", "Searching the index…")),
                        };
                    });
                } else if actif {
                    ui.label(trf!("{} fichier(s) de la liste répondent.", "{} file(s) of the list match.", self.content_hits));
                }
                match sh.contenu.index.as_deref() {
                    None => {
                        ui.colored_label(warn, tr!("Aucun contenu indexé : menu Traitements > « Indexer le contenu… ». La recherche ne porte que sur ce qui a été indexé.", "No indexed content: Processing menu > “Index the content…”. The search only covers what has been indexed."));
                    }
                    Some(idx) => {
                        ui.weak(trf!("Index : {} document(s), tirés de {} fichier(s).", "Index: {} document(s), taken from {} file(s).", idx.documents(), sh.contenu.couverture.values().filter(|c| !c.docs.is_empty()).count()));
                    }
                }
                if actif && self.content_unindexed > 0 {
                    ui.colored_label(
                        warn,
                        trf!(
                            "{} fichier(s) de la liste n'ont pas été indexés (écartés, en échec, ou pas encore traités) : ils ne peuvent pas répondre. Leur absence de la liste ne prouve rien.", "{} file(s) of the list have not been indexed (set aside, failed, or not yet processed): they cannot match. Their absence from the list proves nothing.",
                            self.content_unindexed
                        ),
                    );
                }
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.non_indexes, tr!("Fichiers non indexés", "Unindexed files")))
                    .on_hover_text(
                        tr!("Les fichiers que l'indexation n'a pas lus : écartés (type, taille, option), en échec, ou indexés depuis. Le panneau Propriétés dit pourquoi. \
                         Cochée : seulement eux ; « - » : sauf eux, les seuls fichiers indexés.", "The files that indexing has not read: set aside (type, size, option), failed, or indexed since. The Properties panel says why. Checked: only them; “-”: except them, only indexed files."),
                    )
                    .changed();
                if self.filter.contenu_regex {
                    ui.weak(
                        tr!("Expression régulière (syntaxe de la bibliothèque Rust regex) cherchée dans tout le texte extrait, tel qu'il s'affiche, y compris les suites de plus de 64 caractères que l'index ne retient pas. \
                         Majuscules confondues ((?-i) pour les distinguer) ; les accents comptent (« ete » ne trouve pas « été » : [eé]t[eé]). ^ et $ : début et fin de ligne. \
                         Ex. : \\d{2}(\\.\\d{2}){4} (téléphone), [\\w.+-]+@[\\w-]+\\.[\\w.]+ (courriel), \\bFR\\d{2}( ?\\d{4}){5} (IBAN). \
                         Une occurrence ne passe pas d'une partie du texte à l'autre (page, message, tranche de 16 Mio). La liste descend dans tous les sous-dossiers.", "Regular expression (syntax of the Rust regex library) searched in all the extracted text, as displayed, including sequences of more than 64 characters that the index does not keep. Case-insensitive ((?-i) to distinguish case); accents count (“ete” does not find “été”: [eé]t[eé]). ^ and $: start and end of line. E.g.: \\d{2}(\\.\\d{2}){4} (phone), [\\w.+-]+@[\\w-]+\\.[\\w.]+ (email), \\bFR\\d{2}( ?\\d{4}){5} (IBAN). A match does not run from one part of the text into another (page, message, 16 MiB slice). The list goes down into all subfolders."),
                    );
                } else {
                    ui.weak(
                        tr!("Le texte saisi est trouvé partout, même au milieu d'un mot : « mat » trouve « matin » et « format ». Plusieurs textes : tous présents. \
                         OU : l'un ou l'autre. -texte : sans lui. \"mat\" : le mot entier, seul. \"mots exacts\" : ces mots entiers, côte à côte. \
                         mat* : au début d'un mot. *mat : à la fin d'un mot. Majuscules et accents ne comptent pas. \
                         Une suite de plus de 64 caractères sans espace (base64, empreinte) n'est pas indexée : cherchez-la par regex. \
                         La liste descend dans tous les sous-dossiers.", "The text entered is found everywhere, even in the middle of a word: “form” finds “format” and “uniform”. Several texts: all present. OR: one or the other. -text: without it. \"form\": the whole word, alone. \"exact words\": these whole words, side by side. form*: at the start of a word. *form: at the end of a word. Case and accents do not matter. A sequence of more than 64 characters without a space (base64, hash) is not indexed: search it by regex. The list goes down into all subfolders."),
                    );
                }
                if ui
                    .add_enabled(actif && sh.contenu.index.is_some(), egui::Button::new(trf!("Chercher dans {}", "Search {}", crate::support::quoi(sh.ev.as_deref()).toute())))
                    .on_hover_text(tr!("Même recherche sur tous les fichiers indexés, résultat dans un nouvel onglet, avec le nombre d'occurrences de chacun", "Same search on all indexed files, result in a new tab, with the number of matches of each"))
                    .clicked()
                {
                    self.content_everywhere(sh);
                }
            }
            Section::Col(Col::Name) => {
                let saisie = self.filter.nom_liste.is_none();
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt(("mode", id)).selected_text(self.filter.mode.label()).width(80.0).show_ui(ui, |ui| {
                        for m in SearchMode::ALL {
                            ed.changed |= ui.selectable_value(&mut self.filter.mode, m, m.label()).changed();
                        }
                    });
                    ui.add_enabled_ui(saisie, |ui| {
                        let indice = if saisie { self.filter.mode.hint() } else { tr!("remplacé par la liste chargée", "replaced by the loaded list") };
                        ed.typed |= text_field(ui, &mut self.filter.text, indice, &mut ed.changed);
                    });
                });
                self.liste_ui(ui, Section::Col(Col::Name), ed, error);
                if let Some(e) = &self.search_error {
                    ui.colored_label(error, e);
                }
                ed.changed |= ui.checkbox(&mut self.filter.in_path, tr!("Chemin complet", "Full path")).on_hover_text(tr!("Compare au chemin entier plutôt qu'au seul nom", "Compares with the whole path rather than the name only")).changed();
                let has_query = self.filter.is_active(Section::Col(Col::Name));
                if ui
                    .add_enabled(has_query, egui::Button::new(trf!("Chercher dans {}", "Search {}", crate::support::quoi(sh.ev.as_deref()).toute())))
                    .on_hover_text(tr!("Même recherche dans toutes les partitions, résultat dans un nouvel onglet", "Same search in all partitions, result in a new tab"))
                    .clicked()
                {
                    ed.everywhere = true;
                }
            }
            Section::Col(Col::Size) => {
                egui::Grid::new(("taille", id)).num_columns(3).show(ui, |ui| {
                    for (label, bound, salt) in [(tr!("Au moins", "At least"), &mut self.filter.size_min, "min"), (tr!("Au plus", "At most"), &mut self.filter.size_max, "max")] {
                        ed.changed |= ui.checkbox(&mut bound.on, label).changed();
                        ui.add_enabled_ui(bound.on, |ui| {
                            ed.typed |= ui.add(egui::DragValue::new(&mut bound.value).range(0.0..=1.0e6).speed(0.5).max_decimals(2)).changed();
                        });
                        ui.add_enabled_ui(bound.on, |ui| {
                            egui::ComboBox::from_id_salt(("unite", salt, id)).selected_text(bound.unit.label()).width(56.0).show_ui(ui, |ui| {
                                for u in SizeUnit::ALL {
                                    ed.changed |= ui.selectable_value(&mut bound.unit, u, u.label()).changed();
                                }
                            });
                        });
                        ui.end_row();
                    }
                });
                if let (Some(lo), Some(hi)) = (self.filter.size_min.bytes(), self.filter.size_max.bytes()) {
                    if lo > hi {
                        ui.colored_label(error, tr!("La borne basse dépasse la borne haute : aucun fichier ne peut convenir.", "The lower bound exceeds the upper bound: no file can match."));
                    }
                }
                ui.weak(tr!("Bornes comprises. Les dossiers sont masqués tant que ce filtre est actif.", "Bounds included. Folders are hidden while this filter is active."));
            }
            Section::Col(Col::Type) => {
                // En tête, les dossiers : un type de plus, celui que la colonne écrit « Dossier ».
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.dossiers, tr!("Dossiers", "Folders")))
                    .on_hover_text(
                        tr!("Cochée : les dossiers (avec les types de fichiers cochés, s'il y en a). « - » : sauf les dossiers, les seuls fichiers. \
                         Avec « Inclure les sous-dossiers » (onglet Arborescence), tous ceux du dossier de l'onglet, à toute profondeur. \
                         Un conteneur (archive, document, courriel…) est un fichier, même extrait ; ses dossiers internes sont des dossiers.", "Checked: folders (with the checked file types, if any). “-”: except folders, only files. With “Include subfolders” (Tree tab), all those of the tab's folder, at any depth. A container (archive, document, email…) is a file, even extracted; its internal folders are folders."),
                    )
                    .changed();
                for cat in Category::ALL {
                    let mut etat = self.filter.cat(cat);
                    let case = ui.add(Case::new(&mut etat, cat.label()));
                    let case = match cat {
                        Category::PeerToPeer => case.on_hover_text(tr!(
                            "Torrents, reprises et réglages des clients BitTorrent (uTorrent, qBittorrent, Transmission, Deluge, Vuze…), fichiers d'eMule, d'aMule et de Kademlia, \
                             collections et liens eD2k ou magnet, fichiers de Shareaza, d'Ares, de LimeWire, de DC++. Aussi les fichiers en cours de téléchargement \
                             (.!ut, .!bt, .!qB, .bc!, .az!, .part…), même quand leur contenu est reconnu comme une vidéo ou une archive : ils répondent alors aux deux cases.",
                            "Torrents, resume data and settings of BitTorrent clients (uTorrent, qBittorrent, Transmission, Deluge, Vuze…), eMule, aMule and Kademlia files, \
                             eD2k or magnet collections and links, Shareaza, Ares, LimeWire, DC++ files. Also files being downloaded (.!ut, .!bt, .!qB, .bc!, .az!, .part…), \
                             even when their content is recognized as a video or an archive: they then answer both boxes."
                        )),
                        _ => case,
                    };
                    if case.changed() {
                        // Quel que soit son nouvel état, une catégorie repart sans extension marquée.
                        self.filter.set_cat(cat, etat);
                        ed.changed = true;
                    }
                    if etat == Coche::Oui {
                        // Sous « Images » cochée, et seulement alors : la case des icônes et logos.
                        if cat == Category::Image {
                            self.icones_ui(ui, sh, ed);
                        }
                        self.type_exts_ui(ui, cat, ed);
                    }
                }
                ui.add_space(4.0);
                egui::ComboBox::from_id_salt(("origine", id))
                    .selected_text(self.filter.origin.label())
                    .width(ui.available_width().min(240.0))
                    .show_ui(ui, |ui| {
                        for o in TypeOrigin::ALL {
                            ed.changed |= ui.selectable_value(&mut self.filter.origin, o, o.label()).changed();
                        }
                    })
                    .response
                    .on_hover_text(tr!("Un type déduit de la seule extension est affiché estompé dans la liste", "A type deduced from the extension only is shown dimmed in the list"));
                ui.weak(
                    tr!("Aucune case remplie : tous les types, dossiers compris. Cochés : il suffit d'un (« Dossiers » et « Images » : les dossiers et les images) ; \
                     « - » : écartés. Un type de fichier coché écarte les dossiers, sauf « Dossiers » cochée aussi ; un type à « - » seul les laisse. \
                     Un type coché montre les extensions de ses fichiers, toutes retenues tant qu'aucune n'est remplie : cochez celles à garder seules, « - » celles à écarter. \
                     « Images » cochée montre aussi « Icônes et logos » : cochée, elle ne garde, des images, que les icônes et logos ; à « - », elle les écarte. \
                     Elle attend la détection des icônes et logos (menu Traitements, ou traitements automatiques).", "No box filled: all types, folders included. Checked: one is enough (“Folders” and “Images”: folders and images); “-”: set aside. A checked file type sets folders aside, unless “Folders” is checked too; a type at “-” alone leaves them. A checked type shows the extensions of its files, all kept as long as none is filled: check those to keep alone, “-” those to set aside. “Images” checked also shows “Icons and logos”: checked, it keeps, of the images, only icons and logos; at “-”, it sets them aside. It waits for icon and logo detection (Processing menu, or automatic processing)."),
                );
            }
            Section::Col(col @ (Col::Created | Col::Modified)) => {
                let horloge_entete = sh.horloge.entete();
                let ordre = sh.horloge.format().ordre_date();
                let (du, au, exemples, mois) = exemples_dates(sh.horloge.format());
                let range = if col == Col::Created { &mut self.filter.created } else { &mut self.filter.modified };
                egui::Grid::new(("dates", col, id)).num_columns(2).show(ui, |ui| {
                    for (label, text, hint) in [(tr!("Du", "From"), &mut range.from, du.as_str()), (tr!("Au", "To"), &mut range.to, au.as_str())] {
                        ui.label(label);
                        let edit = ui.add(egui::TextEdit::singleline(text).desired_width(150.0).hint_text(hint));
                        ed.typed |= edit.changed();
                        ed.changed |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.end_row();
                    }
                });
                if parse_date(&range.from, false, ordre).is_err() || parse_date(&range.to, true, ordre).is_err() {
                    ui.colored_label(error, trf!("Date non reconnue. Exemples : {exemples}.", "Date not recognized. Examples: {exemples}."));
                }
                let zone = match horloge_entete.as_str() {
                    "UTC" => tr!("En UTC", "In UTC").to_string(),
                    z => trf!("À l'heure du fuseau {z}", "In time zone {z}"),
                };
                ui.weak(trf!(
                    "{zone}, comme la colonne ; une heure locale (FAT, exFAT, ZIP), telle qu'écrite. Bornes comprises : « Au {mois} » va jusqu'au 31 mars. Les éléments sans date sont écartés.", "{zone}, like the column; a local time (FAT, exFAT, ZIP), as written. Bounds included: “To {mois}” goes up to March 31. Items without a date are set aside."
                ));
            }
            Section::Col(Col::Status) => {
                for (i, (status, tip)) in statuses().iter().enumerate() {
                    ed.changed |= ui.add(Case::new(&mut self.filter.status[i], status.label())).on_hover_text(*tip).changed();
                }
                ui.weak(tr!("Aucune case remplie : tous les états. Cochés : il suffit d'un ; « - » : écartés.", "No box filled: all statuses. Checked: one is enough; “-”: set aside."));
            }
            Section::Col(Col::Kinship) => {
                for (i, k) in Kin::ALL.iter().enumerate() {
                    ed.changed |= ui.add(Case::new(&mut self.filter.kin[i], k.label())).on_hover_text(k.tip()).changed();
                }
                ui.weak(
                    tr!("Aucune case remplie : toutes. Cochées : il suffit d'une ; « - » : écartées. Avec « Parent » ou « Enfant » cochés \
                     (ou « Aucune » à « - »), la liste descend dans tous les sous-dossiers et dans les conteneurs, où sont rangés les objets \
                     enfants. Un conteneur imbriqué déjà extrait est à la fois enfant et parent : il répond aux deux cases. Une archive pas \
                     encore extraite n'est pas un parent.", "No box filled: all. Checked: one is enough; “-”: set aside. With “Parent” or “Child” checked (or “None” at “-”), the list goes down into all subfolders and into containers, where child objects are placed. A nested container already extracted is both child and parent: it answers both boxes. An archive not yet extracted is not a parent."),
                );
                if dispo {
                    self.lancer_ui(ui, sh, s);
                }
            }
            Section::Col(Col::Entropy) => {
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.encrypted, tr!("Chiffrés", "Encrypted")))
                    .on_hover_text(tr!("Chiffrés d'après la mesure d'entropie, ou d'après leur structure (ZIP protégé, document Office chiffré…), même non mesurés", "Encrypted according to the entropy measurement, or to their structure (protected ZIP, encrypted Office document…), even if not measured"))
                    .changed();
                for (i, (_, label)) in verdicts().iter().enumerate() {
                    ed.changed |= ui.add(Case::new(&mut self.filter.verdicts[i], *label)).changed();
                }
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.container, tr!("Conteneur VeraCrypt ou TrueCrypt possible", "Possible VeraCrypt or TrueCrypt container")))
                    .on_hover_text(tr!("Aléatoire, sans signature, taille multiple de 512 octets : une présomption", "Random, without signature, size a multiple of 512 bytes: a presumption"))
                    .changed();
                ed.changed |= ui.add(Case::new(&mut self.filter.unmeasured, tr!("Pas encore mesurée", "Not yet measured"))).changed();
                ui.weak(tr!("Cochées : il suffit d'une ; « - » : écartées (les dossiers restent listés).", "Checked: one is enough; “-”: set aside (folders stay listed)."));
                if dispo {
                    self.lancer_ui(ui, sh, s);
                }
            }
            Section::Col(Col::Hash) => {
                ui.label(tr!("Empreinte commençant par", "Hash starting with"));
                ed.typed |= text_field(ui, &mut self.filter.hash, tr!("MD5, SHA-1 ou SHA-256 ; plusieurs : espaces", "MD5, SHA-1 or SHA-256; several: spaces"), &mut ed.changed);
                if let Err(e) = self.filter.hash_prefixes() {
                    ui.colored_label(error, e);
                }
                egui::ComboBox::from_id_salt(("empreinte", id)).selected_text(self.filter.hash_state.label()).width(ui.available_width().min(240.0)).show_ui(ui, |ui| {
                    for h in HashState::ALL {
                        ed.changed |= ui.selectable_value(&mut self.filter.hash_state, h, h.label()).changed();
                    }
                });
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.duplicates, tr!("Doublons", "Duplicates")))
                    .on_hover_text(
                        tr!("Fichiers dont le MD5 est aussi celui d'un autre fichier de l'image, parmi les empreintes calculées ; fichiers vides exclus. \
                         Cochée : seulement eux ; « - » : sauf eux.", "Files whose MD5 is also that of another file of the image, among the computed hashes; empty files excluded. Checked: only them; “-”: except them."),
                    )
                    .changed();
                ui.weak(tr!("Plusieurs empreintes (une liste collée, une par ligne) : il suffit d'une. Seules les empreintes déjà calculées comptent.", "Several hashes (a pasted list, one per line): one is enough. Only hashes already computed count."));
                if dispo {
                    self.lancer_ui(ui, sh, s);
                }
            }
            Section::Place => {
                ui.label(tr!("Chemin du dossier contenant", "Path of the containing folder"));
                ed.typed |= text_field(ui, &mut self.filter.place, tr!("partie du chemin du dossier", "part of the folder path"), &mut ed.changed);
                // Un dossier ouvert n'a pas de partition.
                let debut = if sh.ev.as_deref().is_some_and(oexplore_engine::Evidence::is_folder) {
                    tr!("Sans tenir compte des majuscules", "Case-insensitive")
                } else {
                    tr!("Partition comprise, sans tenir compte des majuscules", "Partition included, case-insensitive")
                };
                ui.weak(trf!(
                    "{debut}. La liste descend alors dans tous les sous-dossiers, comme une recherche ; la colonne « Emplacement » dit où est chaque élément.", "{debut}. The list then goes down into all subfolders, like a search; the “Location” column says where each item is."
                ));
            }
            Section::Col(Col::Details) => {
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.mismatch, tr!("Extension incohérente", "Inconsistent extension")))
                    .on_hover_text(tr!("L'extension annonce un autre format que la signature trouvée", "The extension announces a different format from the signature found"))
                    .changed();
                for (i, (_, label, tip)) in particularities().iter().enumerate() {
                    let r = ui.add(Case::new(&mut self.filter.flags[i], *label));
                    ed.changed |= if tip.is_empty() { r } else { r.on_hover_text(*tip) }.changed();
                }
                ui.weak(tr!("Cochées : il suffit d'une ; « - » : écartées. Les dossiers aussi ont des particularités.", "Checked: one is enough; “-”: set aside. Folders also have flags."));
            }
            Section::Col(Col::Tag) => {
                // « - » : les éléments sans balise, que ne peut garder aucune balise
                // cochée ; mettre l'une décoche l'autre.
                if ui
                    .add(Case::new(&mut self.filter.balise, tr!("Éléments balisés", "Tagged items")))
                    .on_hover_text(tr!("Cochée : seulement les éléments qui portent une balise. « - » : seulement ceux qui n'en portent aucune, ce qui reste à examiner.", "Checked: only the items that bear a tag. “-”: only those that bear none, what remains to be examined."))
                    .changed()
                {
                    if self.filter.balise == Coche::Sauf {
                        self.filter.balises.retain(|_, c| *c != Coche::Oui);
                    }
                    ed.changed = true;
                }
                let balises = sh.balises();
                if balises.is_empty() {
                    ui.weak(tr!("Clic droit sur un élément, « Baliser », ou menu Balises > Ajouter une balise, pour créer une balise et la poser.", "Right-click on an item, “Tag”, or Tags menu > Add a tag, to create a tag and apply it."));
                } else {
                    ui.add_space(4.0);
                    ui.weak(tr!("Balises créées — cochées, seulement leurs éléments (il suffit d'une) ; à « - », sauf leurs éléments :", "Created tags — checked, only their items (one is enough); at “-”, except their items:"));
                    // Des cases : plusieurs balises à la fois, il suffit d'en porter une
                    // cochée. Aucune remplie : pas de balise précise (« Éléments
                    // balisés » cochée garde alors toutes les balises).
                    for (i, (label, count)) in balises.iter().enumerate() {
                        let shortcut = if i < 9 { format!("  (Ctrl+{})", i + 1) } else { String::new() };
                        let mut etat = self.filter.balises.get(label).copied().unwrap_or_default();
                        if ui.add(Case::new(&mut etat, format!("{label} — {count}{shortcut}"))).changed() {
                            if etat == Coche::Oui && self.filter.balise == Coche::Sauf {
                                self.filter.balise = Coche::Vide;
                            }
                            self.filter.set_balise(label, etat);
                            ed.changed = true;
                        }
                    }
                    ui.weak(tr!("Ctrl+1 à Ctrl+9 posent ces balises sur la sélection ; menu Balises pour en créer, renommer ou supprimer.", "Ctrl+1 to Ctrl+9 apply these tags to the selection; Tags menu to create, rename or delete them."));
                }
            }
            Section::Col(Col::Known) => {
                ed.changed |= ui
                    .add(Case::new(&mut self.filter.flagged, tr!("Fichiers à signaler", "Notable files")))
                    .on_hover_text(tr!("Fichiers qu'un jeu d'empreintes « à signaler » contient. Cochée : seulement eux ; « - » : sauf eux.", "Files contained in a “notable” hash set. Checked: only them; “-”: except them."))
                    .changed();
                ui.weak(tr!("Menu Traitements > « Jeux d'empreintes… » pour importer des listes et comparer.", "Processing menu > “Hash sets…” to import lists and compare."));
            }
            // Pas de filtre ; celui de l'emplacement est `Section::Place`.
            Section::Col(Col::Rank | Col::Accessed | Col::Changed | Col::Reference | Col::Sha1 | Col::Sha256 | Col::Place) => {}
            Section::Col(Col::Integrity) => {
                for choice in Integrity::ALL {
                    ed.changed |= ui.radio_value(&mut self.filter.integrity, choice, choice.label()).on_hover_text(choice.tip()).changed();
                }
                ui.weak(
                    tr!("Établie sans lire le contenu, d'après les métadonnées du fichier et ce que l'on sait de l'image : rien à calculer. \
                     Sur un disque lu en direct, un secteur illisible n'est connu qu'une fois lu (empreinte de l'image, lecture du fichier).", "Established without reading the content, from the file's metadata and what is known of the image: nothing to compute. On a disk read directly, an unreadable sector is only known once read (image hash, reading of the file)."),
                );
            }
        }
        if self.filter.is_active(s) {
            ui.add_space(2.0);
            if ui.small_button(tr!("Effacer ce filtre", "Clear this filter")).clicked() {
                self.filter.clear(s);
                ed.changed = true;
            }
        }
        ui.add_space(4.0);
    }

    /// Sous « Images » cochée du filtre Type, la case à trois états « Icônes
    /// et logos » : cochée, seulement les icônes parmi les images ; « - »,
    /// sauf elles. Tant que la détection n'a examiné aucune image (menu
    /// Traitements, ou traitements automatiques), elle est grisée, avec
    /// « traitement à lancer ». Ses réglages sont dans Réglages > Paramètres >
    /// Icônes et logos.
    fn icones_ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared, ed: &mut Edits) {
        let id = self.id;
        let dispo = sh.icones_examinees();
        let weak = ui.visuals().weak_text_color();
        ui.indent(("icones", id), |ui| {
            ui.horizontal(|ui| {
                let r = ui
                    .add_enabled(dispo, Case::new(&mut self.filter.icones, icones_label()))
                    .on_hover_text(tr!(
                        "Icônes et logos reconnus à leurs pixels (transparence, cadre uni, aplats…), selon Réglages > Paramètres > Icônes et logos. \
                         Cochée : parmi les images, seulement eux. « - » : les images sauf eux. Les images de la liste pas encore examinées \
                         le sont en tâche de fond ; aucun fichier n'est modifié.",
                        "Icons and logos recognized by their pixels (transparency, plain frame, flat areas…), according to Settings > Preferences > Icons and logos. \
                         Checked: among the images, only them. “-”: the images except them. The list's images not yet examined \
                         are examined in the background; no file is modified."
                    ))
                    .on_disabled_hover_text(tr!(
                        "Ce filtre attend la détection des icônes et logos : menu Traitements > Détecter les icônes et logos, ou une étape des traitements automatiques.",
                        "This filter is waiting for icon and logo detection: Processing menu > Detect icons and logos, or a step of automatic processing."
                    ));
                if !dispo {
                    ui.add_space(8.0);
                    ui.label(RichText::new(tr!("traitement à lancer", "task to run")).color(weak).italics());
                }
                if r.changed() {
                    ed.changed = true;
                    // Un choix de l'utilisateur : l'examen reprend s'il avait été arrêté.
                    if !self.filter.icones.est_vide() {
                        sh.actions.push(Action::DetectIcons(Vec::new(), IconAsk::Explicit));
                    }
                }
            });
        });
    }

    /// Sous une catégorie cochée du filtre Type, les extensions de ses fichiers,
    /// chacune une case à trois états, vides au départ : toutes retenues.
    /// Elles sont comptées en faisant la liste : juste après avoir coché la
    /// catégorie, elles apparaissent à l'image suivante.
    fn type_exts_ui(&mut self, ui: &mut egui::Ui, cat: Category, ed: &mut Edits) {
        let Some(counted) = self.ext_opts.get(&cat) else { return };
        let mut opts = counted.clone();
        // Une extension remplie qu'aucun fichier d'ici ne porte reste proposée, pour être changée.
        if let Some(marquees) = self.filter.extensions.get(&cat) {
            for e in marquees.keys() {
                if !opts.iter().any(|o| &o.0 == e) {
                    opts.push((e.clone(), 0));
                }
            }
        }
        let id = self.id;
        ui.indent(("extensions", cat, id), |ui| {
            if opts.is_empty() {
                ui.weak(tr!("Aucun fichier de ce type ici.", "No file of this type here."));
                return;
            }
            if opts.len() > 1 {
                let marquees = self.filter.extensions.contains_key(&cat);
                if ui
                    .add_enabled(marquees, egui::Button::new(tr!("Toutes", "All")).small())
                    .on_hover_text(tr!("Vider les cases des extensions de ce type : toutes retenues", "Empty the boxes of this type's extensions: all kept"))
                    .on_disabled_hover_text(tr!("Toutes les extensions de ce type sont retenues", "All extensions of this type are kept"))
                    .clicked()
                {
                    self.filter.extensions.remove(&cat);
                    ed.changed = true;
                }
            }
            let mut rows = |ui: &mut egui::Ui| {
                for (e, n) in &opts {
                    let mut etat = self.filter.extensions.get(&cat).and_then(|m| m.get(e)).copied().unwrap_or_default();
                    if ui.add(Case::new(&mut etat, format!("{} ({n})", ext_label(e)))).changed() {
                        self.filter.set_ext(cat, e, etat);
                        ed.changed = true;
                    }
                }
            };
            // Beaucoup d'extensions (« Autres ») : une liste qui défile, pour garder les types suivants en vue.
            if opts.len() > 12 {
                egui::ScrollArea::vertical().id_salt(("extensions-defil", cat, id)).max_height(220.0).auto_shrink([false, true]).show(ui, rows);
            } else {
                rows(ui);
            }
        });
    }

    // ------------------------------------------------------------------- liste

    fn list(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let Some(ev) = sh.ev.clone() else { return };
        let hits = match &self.target {
            Target::Hits(h) => Some(h.clone()),
            _ => None,
        };
        let text_color = ui.visuals().text_color();
        let mods = ui.input(|i| i.modifiers);
        let mut clicked = None;
        let mut right = None;
        let mut opened = None;
        let mut new_sort = None;
        let (sort, asc) = (self.sort, self.sort_asc);
        let last = if hits.as_ref().is_some_and(|h| !h.detail.is_empty()) { tr!("Résultat", "Result") } else { Col::Details.label() };
        // Colonnes affichées, dans l'ordre choisi. Ce qui est réglé ici (menu,
        // titre déplacé, largeur) vaut pour tous les onglets dès l'image suivante.
        let visible = sh.columns.visible();
        let mut layout = sh.columns.clone();
        // Largeur voulue pour chaque colonne : celle réglée à la souris, même si la
        // colonne a été déplacée, sinon l'initiale. La colonne « Nom » sans réglage
        // garde la place prise à l'ouverture de l'onglet, celle que laissaient les
        // autres ; si la fenêtre est trop étroite pour tout montrer, le tableau
        // défile horizontalement plutôt que de masquer des colonnes.
        let fixed: f32 = visible.iter().filter(|c| !matches!(c, Col::Name | Col::Details)).map(|&c| sh.columns.width(c).unwrap_or(c.widths().0)).sum();
        let name_w = sh
            .columns
            .width(Col::Name)
            .or_else(|| self.shown.iter().find(|e| e.0 == Col::Name).map(|e| e.1))
            .unwrap_or_else(|| (ui.available_width() - fixed - 70.0).clamp(200.0, 520.0));
        let wanted: Vec<f32> = visible.iter().map(|&c| if c == Col::Name { name_w } else { sh.columns.width(c).unwrap_or(c.widths().0) }).collect();
        // Le tableau range ses largeurs par position : quand les colonnes changent,
        // ou leurs largeurs réglées (dans un autre onglet, par « Rétablir »), il
        // les oublie et repart de celles voulues.
        let same_cols = self.shown.len() == visible.len() && self.shown.iter().zip(&visible).all(|(e, &c)| e.0 == c);
        let relayout = !same_cols || self.shown.iter().zip(&wanted).any(|(e, &w)| (e.1 - w).abs() > 0.5);
        let tab_id = self.id;
        let accent = sh.pal.accent;
        let mut widths_now: Vec<f32> = Vec::new();
        // Élément atteint au clavier : défilement vertical seulement, pour ne pas
        // ramener à gauche un tableau qu'on a fait défiler de côté.
        // Hauteur de ligne à la mesure du texte (22 points à l'échelle 1,0).
        let line_h = crate::theme::pt(22.0).round().max(18.0);
        let row_h = line_h + ui.spacing().item_spacing.y;
        self.row_h = row_h;
        let header_h = crate::theme::pt(24.0).round();
        let view_h = ui.available_height() - header_h - ui.spacing().item_spacing.y - ui.spacing().scroll.allocated_width();
        let scroll = self.defilement(|i| i, self.items.len(), row_h, view_h);
        let mut new_menu_cell: Option<MenuCell> = None;
        let shown = egui::ScrollArea::horizontal().auto_shrink(false).show(ui, |ui| {
            let mut table = TableBuilder::new(ui).striped(true).resizable(true).sense(Sense::click()).cell_layout(Layout::left_to_right(Align::Center));
            for (&c, &w) in visible.iter().zip(&wanted) {
                table = table.column(Column::initial(w).at_least(c.widths().1).clip(true));
            }
            if relayout {
                table.reset();
            }
            if let Some(y) = scroll {
                table = table.vertical_scroll_offset(y);
            }
            table
                .header(header_h, |mut h| {
                    let mut titles: Option<egui::Response> = None;
                    for &c in &visible {
                        let label = if c == Col::Details { last } else { c.label() };
                        h.col(|ui| {
                            let cell = ui.max_rect();
                            let zone = ui
                                .interact(cell, egui::Id::new(("titre_colonne", tab_id, c)), Sense::click_and_drag())
                                .on_hover_text(match c {
                                    Col::Rank => tr!("Numéro de l'élément dans la liste, le même que dans les vues Vignettes et Pages. Il suit le tri et les filtres du moment. Glisser : déplacer la colonne. Clic droit : choisir les colonnes affichées.", "Number of the item in the list, the same as in the Thumbnails and Pages views. It follows the current sorting and filters. Drag: move the column. Right-click: choose the columns shown."),
                                    _ => tr!("Clic : trier. Glisser : déplacer la colonne. Clic droit : choisir les colonnes affichées.", "Click: sort. Drag: move the column. Right-click: choose the columns shown."),
                                });
                            if zone.hovered() || zone.dragged() {
                                ui.painter().rect_filled(cell, 0.0, ui.visuals().widgets.hovered.weak_bg_fill);
                            }
                            let arrow = if sort == c { if asc { " ⏶" } else { " ⏷" } } else { "" };
                            ui.add(egui::Label::new(RichText::new(format!("{label}{arrow}")).strong()).selectable(false).truncate());
                            // Le numéro découle du tri : il n'y a rien à trier.
                            if zone.clicked() && c != Col::Rank {
                                new_sort = Some(c);
                            }
                            // Un titre qu'on fait glisser suit le pointeur…
                            if zone.drag_started() {
                                egui::DragAndDrop::set_payload(ui.ctx(), c);
                            }
                            if zone.dragged() {
                                drag_ghost(ui, tab_id, label);
                            }
                            // … et se pose avant ou après celui qu'il survole, selon la moitié.
                            if zone.dnd_hover_payload::<Col>().is_some_and(|d| *d != c) {
                                let after = ui.ctx().pointer_interact_pos().is_some_and(|p| p.x > cell.center().x);
                                let x = if after { cell.right() - 1.5 } else { cell.left() + 1.5 };
                                ui.painter().vline(x, cell.y_range(), egui::Stroke::new(3.0_f32, accent));
                                if let Some(d) = zone.dnd_release_payload::<Col>() {
                                    layout.place(*d, c, after);
                                }
                            }
                            titles = Some(match titles.take() {
                                Some(t) => t | zone,
                                None => zone,
                            });
                        });
                    }
                    // Clic droit sur les titres : le menu des colonnes.
                    if let Some(t) = titles {
                        egui::Popup::context_menu(&t)
                            .id(egui::Id::new(("menu_colonnes", tab_id)))
                            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                            .show(|ui| columns_menu(ui, &mut layout));
                    }
                })
                .body(|body| {
                    // Largeurs du moment, gardées ensuite pour chaque colonne.
                    widths_now = body.widths().to_vec();
                    body.rows(line_h, self.items.len(), |mut row| {
                        let i = row.index();
                        let key = self.items[i];
                        let vol = &ev.volumes[key.0 as usize];
                        let node = vol.node(key.1);
                        let (ident, meta): (Ident, Meta) = (sh.ident(key), sh.meta(key));
                        let color = status_color(sh, node, text_color);
                        let cell = |ui: &mut egui::Ui, text: RichText| {
                            ui.add(egui::Label::new(text).selectable(false).truncate());
                        };
                        row.set_selected(self.sel.contains(&key));
                        // Cellule où le clic droit a eu lieu, dans cette ligne : son texte se copie du menu.
                        let mut right_cell = None;
                        for &c in &visible {
                            // Le texte de la cellule, tel qu'il s'affiche (sans troncature) : dessiné, et copié à la demande.
                            let text = if c == Col::Rank { (i + 1).to_string() } else { cell_text(sh, vol, key, node, &ident, &meta, c, hits.as_deref().map(|h| &h.detail)) };
                            let (_, cell_resp) = row.col(|ui| match c {
                                Col::Rank => cell(ui, RichText::new(&text)),
                                Col::Name => {
                                    item_icon(ui, sh, node, ident.category, color, vol.catalog.is_branch(key.1));
                                    cell(ui, RichText::new(&text).color(color));
                                }
                                Col::Type => {
                                    // Un type déduit de la seule extension est affiché estompé.
                                    cell(ui, if ident.by_content || node.is_dir { RichText::new(&text) } else { RichText::new(&text).color(sh.pal.weak) });
                                }
                                Col::Created | Col::Modified | Col::Accessed | Col::Changed => {
                                    let st = match c {
                                        Col::Created => node.stamp(0),
                                        Col::Modified => node.stamp(1),
                                        Col::Accessed => node.stamp(2),
                                        _ => node.changed(),
                                    };
                                    if let Some(st) = st {
                                        let r = ui.add(egui::Label::new(RichText::new(&text)).selectable(false).truncate());
                                        r.on_hover_text(sh.horloge.full(st, node.precision, node.basis));
                                    }
                                }
                                Col::Reference | Col::Sha1 | Col::Sha256 | Col::Hash => {
                                    if !text.is_empty() {
                                        cell(ui, RichText::new(&text).monospace().size(crate::theme::pt(12.0)));
                                    }
                                }
                                Col::Tag => {
                                    if sh.tags.contains_key(&key) {
                                        ui.add(egui::Label::new(RichText::new(&text).strong()).selectable(false).truncate());
                                    }
                                }
                                Col::Known => {
                                    if let Some((kind, _)) = sh.known(key) {
                                        let shown = RichText::new(&text);
                                        cell(ui, if kind == crate::case::ListKind::Flagged { shown.color(sh.pal.deleted).strong() } else { shown.color(sh.pal.weak) });
                                    }
                                }
                                Col::Status => cell(ui, RichText::new(&text).color(color)),
                                Col::Integrity => {
                                    if !node.is_dir {
                                        let c = vol.completeness(key.1);
                                        let shown = RichText::new(&text);
                                        let shown = ui.add(egui::Label::new(if c.is_complete() { shown.color(sh.pal.weak) } else { shown.color(sh.pal.deleted).strong() }).selectable(false).truncate());
                                        if !c.is_complete() {
                                            shown.on_hover_text(integrity_detail(c, node.size));
                                        }
                                    }
                                }
                                Col::Kinship => {
                                    let kin = Kin::of(&vol.catalog, key.1);
                                    let shown = RichText::new(&text);
                                    let shown = ui.add(
                                        egui::Label::new(match kin {
                                            Kin::Unrelated => shown.color(sh.pal.weak),
                                            Kin::Parent => shown,
                                            Kin::Child => shown.color(sh.pal.virt),
                                        })
                                        .selectable(false)
                                        .truncate(),
                                    );
                                    if Kin::nested(&vol.catalog, key.1) {
                                        shown.on_hover_text(tr!("Objet tiré d'un conteneur, et lui-même conteneur dont les objets enfants ont été extraits", "Object taken from a container, and itself a container whose child objects have been extracted"));
                                    }
                                }
                                Col::Entropy => {
                                    let encrypted = match meta.entropy {
                                        Some(e) => e.verdict.is_encrypted(),
                                        None => ident.encrypted_hint,
                                    };
                                    if !text.is_empty() {
                                        cell(ui, if encrypted { RichText::new(&text).color(sh.pal.encrypted) } else { RichText::new(&text) });
                                    }
                                }
                                Col::Details => match hits.as_ref().and_then(|h| h.detail.get(&key)) {
                                    Some(_) => cell(ui, RichText::new(&text)),
                                    None => {
                                        if !text.is_empty() {
                                            cell(ui, RichText::new(&text).color(if ident.mismatch { sh.pal.mismatch } else { sh.pal.weak }));
                                        }
                                    }
                                },
                                Col::Place => cell(ui, RichText::new(&text).color(sh.pal.weak)),
                                Col::Size => {
                                    if !text.is_empty() {
                                        cell(ui, RichText::new(&text));
                                    }
                                }
                            });
                            if cell_resp.secondary_clicked() {
                                let label = if c == Col::Details { last } else { c.label() };
                                right_cell = Some(MenuCell { key, column: label.to_string(), text });
                            }
                        }
                        let r = row.response();
                        if r.double_clicked() {
                            opened = Some(i);
                        } else if r.clicked() {
                            clicked = Some(i);
                        } else if r.secondary_clicked() {
                            right = Some(i);
                        }
                        if right_cell.is_some() {
                            new_menu_cell = right_cell;
                        }
                        // Le menu reste ouvert les images suivantes : la cellule retenue au clic droit y sert encore.
                        let menu_cell = new_menu_cell.as_ref().or(self.menu_cell.as_ref()).filter(|m| m.key == key);
                        r.context_menu(|ui| self.context_menu_with(ui, sh, key, node.is_dir, menu_cell));
                    });
                })
        });
        self.scroll_view = (shown.inner.state.offset.y, shown.inner.inner_rect.height());
        if new_menu_cell.is_some() {
            self.menu_cell = new_menu_cell;
        }
        let measured = if widths_now.len() == visible.len() { widths_now } else { wanted };
        // Largeur changée à la souris dans cet onglet depuis l'image précédente :
        // elle devient celle de la colonne, pour tous les onglets.
        if !relayout {
            for ((&c, &w), before) in visible.iter().zip(&measured).zip(&self.shown) {
                if (w - before.1).abs() > 0.5 {
                    layout.set_width(c, w);
                }
            }
        }
        self.shown = visible.into_iter().zip(measured).collect();
        if layout != sh.columns {
            sh.columns = layout;
        }
        if let Some(s) = new_sort {
            self.sort_asc = if self.sort == s { !self.sort_asc } else { true };
            self.sort = s;
            self.dirty = true;
        }
        if let Some(i) = clicked {
            self.click(sh, i, mods);
        }
        if let Some(i) = right {
            self.secondary(sh, i);
        }
        if let Some(i) = opened {
            self.open(sh, i);
        }
    }

    /// Onglet « image entière » : la table des partitions et les volumes qu'elles portent.
    fn partitions(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let Some(ev) = sh.ev.clone() else { return };
        if ev.is_folder() {
            ui.label(crate::support::resume(&ev, " — "));
        } else {
            ui.label(trf!("{} — {} — table de partitions : {}", "{} — {} — partition table: {}", ev.format.label(), fmt_size(ev.source.len()), ev.scheme.label()));
        }
        // Secteur, géométrie CHS, type de support : ce que la preuve en dit.
        for (k, v) in ev.disk.rows(ev.source.len()) {
            ui.horizontal_wrapped(|ui| {
                ui.weak(trf!("{k} :", "{k}:"));
                ui.label(v);
            });
        }
        if let Some(e) = &ev.disk_encryption {
            encryption_block(ui, sh, e);
        }
        for (k, v) in &ev.meta {
            ui.horizontal(|ui| {
                ui.weak(trf!("{k} :", "{k}:"));
                ui.monospace(v);
            });
        }
        ui.add_space(6.0);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for (i, vol) in ev.volumes.iter().enumerate() {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.strong(vol.title());
                        if ui.button(tr!("Ouvrir", "Open")).clicked() {
                            sh.actions.push(Action::OpenTab(Target::Dir(i as u16, ROOT)));
                        }
                        if vol.is_locked() {
                            unlock_button(ui, sh, i);
                        }
                    });
                    let cluster = if vol.cluster_size > 0 { trf!(" · clusters de {} octets", " · clusters of {} bytes", oexplore_engine::geometry::group(vol.cluster_size as u64)) } else { String::new() };
                    ui.weak(trf!(
                        "Type déclaré : {} · début à l'octet {} · {}{cluster} · {} élément(s), dont {} effacé(s)", "Declared type: {} · starts at byte {} · {}{cluster} · {} item(s), of which {} deleted",
                        vol.part_type,
                        vol.offset,
                        fmt_size(vol.len),
                        vol.catalog.nodes.len() - 1,
                        vol.catalog.nodes.iter().filter(|n| n.is_deleted()).count()
                    ));
                    if let Some(e) = &vol.encryption {
                        encryption_block(ui, sh, e);
                    }
                    for note in &vol.notes {
                        ui.label(note);
                    }
                });
            }
        });
    }

    // --------------------------------------------------------------- vignettes

    fn cell(&mut self, ui: &mut egui::Ui, sh: &mut Shared, i: usize, size: f32) {
        let Some(ev) = sh.ev.clone() else { return };
        let key = self.items[i];
        let node = ev.volumes[key.0 as usize].node(key.1);
        let ident = sh.ident(key);
        let label_h = 20.0;
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size + label_h), Sense::click());
        if !ui.is_rect_visible(rect) {
            return;
        }
        let painter = ui.painter_at(rect);
        let selected = self.sel.contains(&key);
        let bg = if selected { ui.visuals().selection.bg_fill } else { sh.pal.cell };
        painter.rect_filled(rect, 4.0, bg);
        if self.cursor == Some(i) && self.sel.len() > 1 {
            // L'élément actif d'une sélection multiple porte un liseré.
            painter.rect_stroke(rect, 4.0, egui::Stroke::new(1.5_f32, sh.pal.accent), egui::StrokeKind::Inside);
        }
        let text_color = ui.visuals().text_color();
        let color = status_color(sh, node, text_color);
        let picture = egui::Rect::from_min_size(rect.min, egui::vec2(size, size)).shrink(4.0);

        let thumb = (!node.is_dir).then(|| thumbs::kind_for(&ident)).flatten();
        let texture = thumb.and_then(|kind| sh.thumbs.get(&ev, key, kind));
        match texture {
            Some((id, tsize)) => {
                let scale = (picture.width() / tsize.x).min(picture.height() / tsize.y);
                let r = egui::Rect::from_center_size(picture.center(), tsize * scale);
                images::checkerboard(&painter, r, 0.0);
                painter.image(id, r, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), Color32::WHITE);
            }
            None if node.is_dir => {
                let side = (size * 0.42).round();
                Icon::Folder(icons::folder_color(&sh.pal, node.status)).paint(&painter, egui::Rect::from_center_size(picture.center(), egui::Vec2::splat(side)));
            }
            None if ev.volumes[key.0 as usize].catalog.is_branch(key.1) => {
                let side = (size * 0.42).round();
                Icon::Container(icons::folder_color(&sh.pal, node.status)).paint(&painter, egui::Rect::from_center_size(picture.center(), egui::Vec2::splat(side)));
            }
            None => {
                // « … » seulement pour une vignette attendue à coup sûr (image, PDF, vidéo) :
                // un document ou un son sans aperçu garde son icône.
                let pending = thumb.is_some_and(|k| k.attendue()) && sh.thumbs.is_pending(key);
                let g = if pending { "…" } else { glyph(node, ident.category) };
                painter.text(picture.center(), egui::Align2::CENTER_CENTER, g, egui::FontId::proportional(size * 0.36), sh.pal.weak);
                if !node.is_dir && size >= 90.0 {
                    let ext = node.ext();
                    painter.text(picture.center_bottom(), egui::Align2::CENTER_BOTTOM, ext.to_uppercase(), egui::FontId::proportional(crate::theme::pt(11.0)), sh.pal.weak);
                }
            }
        }
        // Numéro de l'élément dans la liste, en haut à gauche : il se poursuit
        // d'une page à l'autre, pour retrouver où l'on s'était arrêté.
        let strong = ui.visuals().strong_text_color();
        let number = painter.layout_no_wrap((i + 1).to_string(), egui::FontId::proportional(crate::theme::pt(12.5)), strong);
        let number_pos = picture.left_top() + egui::vec2(2.0, 2.0);
        let number_rect = egui::Rect::from_min_size(number_pos, number.size()).expand(2.0);
        painter.rect_filled(number_rect, 2.0, ui.visuals().extreme_bg_color);
        painter.galley(number_pos, number, strong);
        // Marques d'état : écrites, pas seulement colorées. Sous le numéro.
        let mut badge = String::new();
        if node.is_deleted() {
            badge.push_str(tr!("effacé ", "deleted "));
        }
        if ident.encrypted_hint || sh.meta(key).entropy.is_some_and(|e| e.verdict.is_encrypted()) {
            badge.push_str(tr!("chiffré ", "encrypted "));
        }
        if !badge.is_empty() && size >= 80.0 {
            let pos = egui::pos2(number_pos.x, number_rect.max.y + 4.0);
            let galley = painter.layout_no_wrap(badge.trim().to_string(), egui::FontId::proportional(crate::theme::pt(11.0)), color);
            painter.rect_filled(egui::Rect::from_min_size(pos, galley.size()).expand(2.0), 2.0, ui.visuals().extreme_bg_color);
            painter.galley(pos, galley, color);
        }
        let max_chars = ((size / 7.2) as usize).max(4);
        let name: String = if node.name.chars().count() > max_chars {
            node.name.chars().take(max_chars - 1).chain(std::iter::once('…')).collect()
        } else {
            node.name.clone()
        };
        painter.text(egui::pos2(rect.center().x, rect.max.y - 3.0), egui::Align2::CENTER_BOTTOM, name, egui::FontId::proportional(crate::theme::pt(12.5)), color);

        let resp = resp.on_hover_text(trf!("n° {} · {}\n{} · {}", "no. {} · {}\n{} · {}", i + 1, node.name, if node.is_dir { tr!("Dossier", "Folder").into() } else { fmt_size(node.size) }, node.status.label()));
        if resp.double_clicked() {
            self.open(sh, i);
        } else if resp.clicked() {
            let mods = ui.input(|i| i.modifiers);
            self.click(sh, i, mods);
        } else if resp.secondary_clicked() {
            self.secondary(sh, i);
        }
        resp.context_menu(|ui| self.context_menu(ui, sh, key, node.is_dir));
    }

    fn grid_rows(&mut self, ui: &mut egui::Ui, sh: &mut Shared, indices: std::ops::Range<usize>, size: f32, cols: usize) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for i in indices.clone().take(cols) {
                self.cell(ui, sh, i, size);
            }
        });
    }

    fn grid(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let size = (112.0 * self.zoom).round();
        let cols = (((ui.available_width() - 12.0) / (size + 8.0)).floor() as usize).max(1);
        let rows = self.items.len().div_ceil(cols);
        ui.spacing_mut().item_spacing.y = 8.0;
        let row_h = size + 20.0 + 8.0;
        (self.cols, self.row_h) = (cols, row_h);
        // Un nom à elle : sans quoi elle partagerait son défilement avec celui, horizontal, de la liste.
        let mut area = egui::ScrollArea::vertical().auto_shrink(false).id_salt("vignettes");
        if let Some(y) = self.defilement(|i| i / cols, rows, row_h, ui.available_height()) {
            area = area.vertical_scroll_offset(y);
        }
        let shown = area.show_rows(ui, size + 20.0, rows, |ui, range| {
            for r in range {
                let start = r * cols;
                self.grid_rows(ui, sh, start..(start + cols).min(self.items.len()), size, cols);
            }
        });
        self.scroll_view = (shown.state.offset.y, shown.inner_rect.height());
    }

    /// Vue Pages : chaque page contient ce que la fenêtre peut montrer au zoom
    /// choisi, en rangées entières ; on tourne les pages, sans défiler.
    fn paged(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        // La place de la barre est prise d'abord : elle affiche le nombre de
        // pages, qui dépend de la hauteur qu'elle laisse aux vignettes.
        let mut barre = place_de_ligne(ui, "pages");
        let size = (112.0 * self.zoom).round();
        let (gap, cell_h, place) = (8.0, size + 20.0, ui.available_size());
        // Une vignette plus haute que la fenêtre défile : sa barre de défilement prend 12 points.
        let marge = if cell_h > place.y { 12.0 } else { 0.0 };
        let cols = tiennent(place.x - marge, size, gap);
        self.mettre_en_pages(cols * tiennent(place.y, cell_h, gap));
        let pages = self.items.len().div_ceil(self.per_page).max(1);
        self.page = self.page.min(pages - 1);

        if barre.add_enabled(self.page > 0, egui::Button::new(tr!("◀ Page précédente", "◀ Previous page"))).clicked() {
            self.page -= 1;
        }
        let mut shown = self.page + 1;
        barre.label("Page");
        if barre.add(egui::DragValue::new(&mut shown).range(1..=pages)).changed() {
            self.page = shown - 1;
        }
        barre.label(trf!("sur {pages}", "of {pages}"));
        if barre.add_enabled(self.page + 1 < pages, egui::Button::new(tr!("Page suivante ▶", "Next page ▶"))).clicked() {
            self.page += 1;
        }
        let start = self.page * self.per_page;
        let end = (start + self.per_page).min(self.items.len());
        // Numéros portés par les vignettes de cette page.
        if start + 1 < end {
            barre.weak(trf!("n° {} à {} sur {}", "no. {} to {} of {}", start + 1, end, self.items.len()));
        } else if start < end {
            barre.weak(trf!("n° {} sur {}", "no. {} of {}", end, self.items.len()));
        }

        ui.spacing_mut().item_spacing.y = gap;
        (self.cols, self.row_h) = (cols, cell_h + gap);
        let shown = egui::ScrollArea::vertical().auto_shrink(false).id_salt(("paged", self.page)).show(ui, |ui| {
            let mut i = start;
            while i < end {
                self.grid_rows(ui, sh, i..(i + cols).min(end), size, cols);
                i += cols;
            }
        });
        self.scroll_view = (shown.state.offset.y, shown.inner_rect.height());
    }

    // ------------------------------------------------- fichier et hexadécimal

    fn single(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let Some(ev) = sh.ev.clone() else { return };
        let is_file = |k: &Key| !ev.volumes[k.0 as usize].node(k.1).is_dir;
        let files: Vec<usize> = (0..self.items.len()).filter(|&i| is_file(&self.items[i])).collect();
        if files.is_empty() {
            ui.add_space(12.0);
            ui.label(tr!("Aucun fichier à afficher ici. Changez de dossier ou assouplissez la recherche.", "No file to show here. Change folder or relax the search."));
            return;
        }
        // Le fichier sélectionné ; un dossier ne s'affiche pas ici : le fichier qui le suit dans la liste.
        let mut pos = self.cursor.map_or(0, |c| files.partition_point(|&i| i < c).min(files.len() - 1));
        // Les flèches agissent sous la souris, ou quand l'onglet a le clavier ; ↑ ↓ comme ← →.
        let keys_here = sh.keys == KeyZone::Tabs && sh.active_tab == Some(self.id);
        let hovered = (ui.rect_contains_pointer(ui.max_rect()) || keys_here) && !ui.ctx().wants_keyboard_input();
        // Dans une boîte de courriels, les flèches parcourent la liste des messages.
        let here = self.items[files[pos]];
        let mailbox = mail::kind(&sh.ident(here), &ev.volumes[here.0 as usize].node(here.1).ext()).is_some_and(|k| k.is_mailbox());
        let (left, right) = if mailbox {
            (false, false)
        } else {
            ui.input(|i| {
                (
                    i.key_pressed(egui::Key::ArrowLeft) || i.key_pressed(egui::Key::ArrowUp),
                    i.key_pressed(egui::Key::ArrowRight) || i.key_pressed(egui::Key::ArrowDown),
                )
            })
        };
        let mut go = None;
        ui.horizontal(|ui| {
            if ui.add_enabled(pos > 0, egui::Button::new(tr!("◀ Précédent", "◀ Previous"))).clicked() || (hovered && left && pos > 0) {
                go = Some(pos - 1);
            }
            if ui.add_enabled(pos + 1 < files.len(), egui::Button::new(tr!("Suivant ▶", "Next ▶"))).clicked() || (hovered && right && pos + 1 < files.len()) {
                go = Some(pos + 1);
            }
            let key = self.items[files[pos]];
            let node = ev.volumes[key.0 as usize].node(key.1);
            let color = status_color(sh, node, ui.visuals().text_color());
            ui.label(RichText::new(&node.name).strong().color(color));
            ui.weak(trf!("{} sur {} · {} · {}", "{} of {} · {} · {}", pos + 1, files.len(), fmt_size(node.size), node.status.label()));
        });
        if let Some(p) = go {
            pos = p;
        }
        if self.cursor != Some(files[pos]) {
            self.set_cursor(sh, files[pos]);
        }
        ui.separator();
        let key = self.items[files[pos]];
        // Fichiers de navigateurs : leurs éléments (historique, favoris, cookies…).
        if browser::store_of(&sh.ident(key)).is_some() {
            self.mail.reset();
            match self.nav.show_file(ui, &ev, &sh.bus, &sh.pal, &sh.horloge, key, false) {
                BrowserAction::Hex => self.view = View::Hex,
                BrowserAction::OpenFile(k) if k != key => sh.actions.push(Action::OpenTab(Target::File(k.0, k.1))),
                _ => {}
            }
            return;
        }
        self.nav.reset();
        // Courriels : la boîte ou le message, avec leur propre affichage.
        if let Some(kind) = mail::kind(&sh.ident(key), &ev.volumes[key.0 as usize].node(key.1).ext()) {
            if self.mail.show(ui, &ev, &sh.bus, &sh.pal, &sh.horloge, key, kind, self.id, false) == MailAction::Hex {
                self.view = View::Hex;
            }
            return;
        }
        self.mail.reset();
        // Vue Fichier : la vidéo telle qu'elle commence ; la vignette est pour le panneau Aperçu.
        let vc = ViewCtx { bus: &sh.bus, ev: &ev, media: &sh.media, ident: sh.meta(key).ident, cover: crate::media::Cover::None, passwords: &sh.passwords, horloge: &sh.horloge };
        match self.viewer.show(ui, &vc, self.id, key, self.zoom) {
            ViewAction::Hex => self.view = View::Hex,
            ViewAction::Expand => sh.actions.push(Action::Expand { keys: vec![key], documents: true, recursive: false, open: Some(key) }),
            ViewAction::OpenChildren => self.navigate(Target::Dir(key.0, key.1)),
            ViewAction::None => {}
        }
    }

    fn hex(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        let Some(ev) = sh.ev.clone() else { return };
        let selected = self.cursor_key().filter(|k| !ev.volumes[k.0 as usize].node(k.1).is_dir);
        let file = selected.or(match self.target {
            Target::File(v, n) => Some((v, n)),
            // Conteneur ouvert comme un dossier : ses propres octets.
            Target::Dir(v, n) if !ev.volumes[v as usize].node(n).is_dir => Some((v, n)),
            _ => None,
        });
        if let Some(key) = file {
            let vol = ev.volumes[key.0 as usize].clone();
            let (size, alloc) = (vol.data_len(key.1), vol.alloc_len(key.1));
            if alloc > size {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.hex_alloc, trf!("Montrer aussi les {} octet(s) alloués au-delà du contenu", "Also show the {} byte(s) allocated beyond the content", alloc - size)).on_hover_text(
                        tr!("Slack (fin du dernier cluster) et zones que le système de fichiers déclare non écrites : des restes d'anciennes données, \
                         qui ne font pas partie du fichier. Le contenu du fichier s'arrête à l'octet indiqué.", "Slack (end of the last cluster) and areas the file system declares unwritten: remains of old data, which are not part of the file. The file's content stops at the byte indicated."),
                    );
                    if self.hex_alloc {
                        ui.weak(trf!("contenu : octets 0 à {}", "content: bytes 0 to {}", size.saturating_sub(1)));
                    }
                });
            }
            let raw = self.hex_alloc && alloc > size;
            let caption = trf!("Fichier {}{}", "File {}{}", vol.node(key.1).name, if raw { tr!(" — octets alloués (contenu, puis slack)", " — allocated bytes (content, then slack)") } else { "" });
            // Offset absolu : la position dans la partition, d'après les extents du fichier.
            let abs = volume_offset(&vol).map(|col| Absolute {
                col,
                span: vol.source.len(),
                map: match &vol.node(key.1).data {
                    DataLoc::Runs(runs) => AbsMap::Runs { runs: runs.clone(), raw },
                    DataLoc::Inline(_) => AbsMap::Unmapped(tr!("contenu rangé dans les métadonnées ou gardé en mémoire, sans emplacement propre", "content stored in the metadata or kept in memory, without its own location")),
                    DataLoc::External(_) => {
                        AbsMap::Unmapped(tr!("contenu décodé à la lecture (compressé, chiffré ou tiré d'un conteneur), absent tel quel de la partition", "content decoded when read (compressed, encrypted or taken from a container), absent as is from the partition"))
                    }
                    DataLoc::None => AbsMap::Unmapped(tr!("aucun contenu", "no content")),
                },
            });
            let cols = HexColumns { rel: file_offset(), abs };
            let src: Source = if raw { Arc::new(catalog::AllocatedSource { volume: vol, id: key.1 }) } else { Arc::new(NodeSource { volume: vol, id: key.1 }) };
            let key_id = 1 << 40 | (key.0 as u64) << 32 | key.1 as u64 | if raw { 1 << 41 } else { 0 };
            // Fichier issu d'une recherche dans le contenu : la même requête est relancée ici.
            let initial = match &self.target {
                Target::Hits(h) => h.hex_query.as_ref(),
                _ => None,
            };
            self.hex.show(ui, &src, key_id, &caption, &cols, self.zoom, &sh.pal, initial);
            return;
        }
        match self.target {
            Target::Image => {
                let quoi = crate::support::quoi(Some(&ev));
                let cols = HexColumns { rel: image_offset(quoi), abs: None };
                self.hex.show(ui, &ev.source, 1, &crate::report::capitale(quoi.entiere()), &cols, self.zoom, &sh.pal, None);
            }
            Target::Dir(v, _) => {
                let vol = &ev.volumes[v as usize];
                // Pour un volume APFS, ce sont les octets du conteneur entier.
                let caption = if vol.naming != Naming::Partition {
                    trf!("{} entier (aucun fichier sélectionné)", "Whole {} (no file selected)", vol.place())
                } else {
                    trf!("{} entière (aucun fichier sélectionné)", "Whole {} (no file selected)", vol.place())
                };
                let cols = HexColumns { rel: volume_offset(vol).unwrap_or(partition_offset(vol)), abs: None };
                self.hex.show(ui, &vol.source, 2 << 40 | v as u64, &caption, &cols, self.zoom, &sh.pal, None);
            }
            _ => {
                ui.add_space(12.0);
                ui.label(tr!("Sélectionnez un fichier dans la liste pour afficher ses octets.", "Select a file in the list to show its bytes."));
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        // Résultat du traitement « analyser l'OS » : sa propre vue.
        if let Target::Os(r) = &self.target {
            let r = r.clone();
            if let crate::osview::OsAction::OpenFile(k) = self.os.show(ui, &r, &sh.bus, &sh.pal, &sh.horloge) {
                sh.actions.push(Action::OpenTab(Target::File(k.0, k.1)));
            }
            return;
        }
        // Bilan de l'extraction des objets enfants : sa propre vue.
        if let Target::Children(r) = &self.target {
            let r = r.clone();
            match crate::childview::show(ui, &r, sh.ev.as_deref(), sh.crc_waiting, &sh.pal) {
                crate::childview::ChildAction::OpenDir(k) => sh.actions.push(Action::OpenTab(Target::Dir(k.0, k.1))),
                crate::childview::ChildAction::OpenUnverified => sh.actions.push(Action::OpenUnverified),
                crate::childview::ChildAction::None => {}
            }
            return;
        }
        // Résultat du traitement « éléments de navigation web » : sa propre vue.
        if let Target::Browser(r) = &self.target {
            let r = r.clone();
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(trf!("Éléments de navigation web · {}", "Web browsing artifacts · {}", r.title)).strong()).truncate());
            });
            ui.separator();
            if let BrowserAction::OpenFile(k) = self.nav.show_report(ui, &r, &sh.bus, &sh.pal, &sh.horloge, false, false) {
                // Un dossier de cache, ou un dossier nommé d'après un navigateur, s'ouvre comme un dossier.
                let dir = sh.ev.as_ref().and_then(|ev| ev.volumes.get(k.0 as usize)).is_some_and(|v| (k.1 as usize) < v.catalog.nodes.len() && v.node(k.1).is_dir);
                sh.actions.push(Action::OpenTab(if dir { Target::Dir(k.0, k.1) } else { Target::File(k.0, k.1) }));
            }
            return;
        }
        let now = ui.input(|i| i.time);
        let error_before = self.search_error.clone();
        // Recherche par nom : on attend une courte pause dans la frappe.
        if let Some(t) = self.typed_at {
            if now - t > 0.25 {
                self.typed_at = None;
                self.dirty = true;
            } else {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(120));
            }
        }
        // Une autre preuve (carving, extraction) ou un autre fuseau horaire :
        // la liste est refaite aussitôt, comme après un changement de filtre.
        let other_ev = sh.ev.as_ref().is_some_and(|ev| !std::ptr::eq(self.built_ev.as_ptr(), Arc::as_ptr(ev)));
        if other_ev || sh.horloge != self.built_horloge {
            self.dirty = true;
        }
        // Recherche dans le contenu : la réponse est demandée à l'index (après une
        // pause dans la frappe), et la liste refaite dès qu'elle arrive ou que l'index change.
        let q = self.filter.demande_contenu();
        if !q.est_vide() && self.filterable() && self.typed_at.is_none() {
            if self.content_gen != sh.contenu.generation {
                self.dirty = true;
            }
            match sh.contenu.reponse(&q) {
                Some(_) if self.content_wait => self.dirty = true,
                Some(_) => {}
                None => {
                    sh.contenu.demander(&q, &sh.bus);
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
                }
            }
        }
        if self.built_version != sh.meta_version && !self.dirty && !self.uses_meta() {
            // Ce qu'un traitement vient d'apprendre ne change ni le contenu ni
            // l'ordre de cette liste : rien à refaire.
            self.built_version = sh.meta_version;
        }
        // Pendant un traitement, la liste est rafraîchie au plus une fois par
        // seconde, et d'autant moins qu'elle est longue à refaire : l'interface
        // n'y passe jamais plus d'un dixième de son temps.
        let interval = (self.build_cost * 10.0).clamp(1.0, 15.0);
        if self.dirty || (self.built_version != sh.meta_version && now - self.last_build > interval) {
            self.rebuild(sh);
            self.last_build = now;
        } else if self.built_version != sh.meta_version {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
        }
        // Ctrl+A : tout sélectionner (hors saisie dans un champ).
        let in_tab = ui.rect_contains_pointer(ui.max_rect()) && !ui.ctx().wants_keyboard_input();
        if in_tab && matches!(self.view, View::List | View::Grid | View::Paged) && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A)) {
            self.sel = self.items.iter().copied().collect();
            sh.selection_count = self.sel.len();
        }
        if sh.active_tab == Some(self.id) {
            sh.selection_count = self.sel.len();
        }
        self.toolbar(ui, sh);
        // Touches de déplacement : pour l'onglet actif, quand c'est la zone des onglets qui a été cliquée en dernier.
        if sh.keys == KeyZone::Tabs && sh.active_tab == Some(self.id) {
            self.keyboard(ui.ctx(), sh);
        }
        if self.dirty {
            self.rebuild(sh);
        }
        // Le message d'une saisie invalide s'affiche sous le champ, dans le panneau
        // de gauche, déjà dessiné pour cette image : il le sera à la suivante.
        if self.search_error != error_before {
            ui.ctx().request_repaint();
        }
        // Remontée au dossier parent : le dossier d'où l'on vient reste sélectionné.
        if let Some(k) = self.reselect.take() {
            if let Some(i) = self.items.iter().position(|&x| x == k) {
                self.click(sh, i, egui::Modifiers::NONE);
                self.scroll_to = Some(i);
            }
        }
        // Tri des icônes : les images pas encore examinées le sont en tâche de fond.
        if !self.icon_missing.is_empty() {
            sh.actions.push(Action::DetectIcons(std::mem::take(&mut self.icon_missing), IconAsk::Auto));
        }
        // Racine d'un volume chiffré : on dit pourquoi il n'y a rien à parcourir,
        // et comment l'ouvrir quand un mot de passe le peut.
        if let (Target::Dir(v, ROOT), Some(ev)) = (&self.target, sh.ev.clone()) {
            let vol = &ev.volumes[*v as usize];
            if let Some(e) = &vol.encryption {
                if self.view != View::Hex {
                    ui.separator();
                    encryption_block(ui, sh, e);
                    if vol.is_locked() {
                        unlock_button(ui, sh, *v as usize);
                    }
                }
            }
        }
        self.suivre_la_selection(sh);
        ui.separator();
        match (self.view, &self.target) {
            (View::List, Target::Image) => self.partitions(ui, sh),
            (View::List, _) => self.list(ui, sh),
            (View::Grid, _) => self.grid(ui, sh),
            (View::Paged, _) => self.paged(ui, sh),
            (View::Single, _) => self.single(ui, sh),
            (View::Hex, _) => self.hex(ui, sh),
        }
    }
}

/// Nom comparé sans tenir compte de la casse, calculé une fois par élément.
fn folded(name: &str) -> std::borrow::Cow<'_, str> {
    if name.bytes().any(|b| b.is_ascii_uppercase() || !b.is_ascii()) {
        name.to_lowercase().into()
    } else {
        name.into()
    }
}

/// Une entropie, rangée comme `f32::total_cmp` la range.
#[derive(PartialEq)]
struct Total(f32);
impl Eq for Total {}
impl PartialOrd for Total {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Total {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// Trie la liste d'un onglet : les dossiers en tête quel que soit le sens,
/// puis la colonne choisie, puis le nom (casse indifférente). Les clés de tri
/// sont calculées une fois par élément, et non à chaque comparaison : une
/// liste de plusieurs centaines de milliers d'éléments se trie sans figer
/// l'interface. Tri stable : à égalité, l'ordre d'origine demeure.
fn sort_items(items: &mut Vec<Key>, ev: &oexplore_engine::Evidence, sh: &Shared, sort: Col, asc: bool) {
    let node = |k: &Key| ev.volumes[k.0 as usize].node(k.1);
    let dirs: Vec<bool> = items.iter().map(|k| node(k).is_dir).collect();
    let names: Vec<std::borrow::Cow<str>> = items.iter().map(|k| folded(&node(k).name)).collect();
    fn by<P: Ord>(items: &mut Vec<Key>, dirs: &[bool], names: &[std::borrow::Cow<str>], primary: &[P], asc: bool) {
        let mut order: Vec<u32> = (0..items.len() as u32).collect();
        // À égalité, le rang d'origine départage : le tri rapide (sans tampon)
        // rend exactement l'ordre d'un tri stable.
        order.sort_unstable_by(|&i, &j| {
            let (a, b) = (i as usize, j as usize);
            let ord = primary[a].cmp(&primary[b]).then_with(|| names[a].cmp(&names[b]));
            dirs[b].cmp(&dirs[a]).then(if asc { ord } else { ord.reverse() }).then(i.cmp(&j))
        });
        *items = order.into_iter().map(|i| items[i as usize]).collect();
    }
    let keys = |f: &dyn Fn(&Key) -> u64| items.iter().map(f).collect::<Vec<u64>>();
    match sort {
        // La colonne « N° » ne se trie pas : ses numéros découlent du tri.
        Col::Name | Col::Rank => {
            let none = vec![(); items.len()];
            by(items, &dirs, &names, &none, asc)
        }
        Col::Size => {
            let k = keys(&|k| node(k).size);
            by(items, &dirs, &names, &k, asc)
        }
        Col::Type => {
            let k: Vec<&str> = items.iter().map(|k| type_text(node(k), &sh.ident(*k))).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Created | Col::Modified | Col::Accessed => {
            let which = match sort {
                Col::Created => 0,
                Col::Modified => 1,
                _ => 2,
            };
            let k: Vec<_> = items.iter().map(|k| node(k).stamp(which)).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Changed => {
            let k: Vec<_> = items.iter().map(|k| node(k).changed()).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Reference => {
            let k = keys(&|k| node(k).fs_ref);
            by(items, &dirs, &names, &k, asc)
        }
        Col::Sha1 => {
            let k: Vec<Option<&str>> = items.iter().map(|k| sh.hash(*k).map(|h| h.sha1.as_str())).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Sha256 => {
            let k: Vec<Option<&str>> = items.iter().map(|k| sh.hash(*k).map(|h| h.sha256.as_str())).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Hash => {
            // Trier par empreinte rapproche les doublons.
            let k: Vec<Option<&str>> = items.iter().map(|k| sh.hash(*k).map(|h| h.md5.as_str())).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Tag => {
            let k: Vec<Option<String>> = items.iter().map(|k| sh.tags.get(k).map(|b| crate::balises::texte(b).to_lowercase())).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Known => {
            let k: Vec<Option<&str>> = items.iter().map(|k| sh.known(*k).map(|k| k.1)).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Status => {
            let k = keys(&|k| node(k).status as u64);
            by(items, &dirs, &names, &k, asc)
        }
        Col::Integrity => {
            // Complets d'abord, puis du moins au plus incomplet ; les dossiers n'en ont pas.
            let k: Vec<_> = items
                .iter()
                .map(|k| (!node(k).is_dir).then(|| ev.volumes[k.0 as usize].completeness(k.1)).map(|c| (!c.is_complete(), c.truncated, c.missing > 0, c.missing)))
                .collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Kinship => {
            let k: Vec<Kin> = items.iter().map(|k| Kin::of(&ev.volumes[k.0 as usize].catalog, k.1)).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Entropy => {
            let k: Vec<Total> = items.iter().map(|k| Total(sh.meta(*k).entropy.map_or(-1.0, |e| e.entropy))).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Place => {
            let k: Vec<(u16, u32)> = items.iter().map(|k| (k.0, node(k).parent)).collect();
            by(items, &dirs, &names, &k, asc)
        }
        Col::Details => {
            let k: Vec<String> = items.iter().map(|k| hints(node(k), &sh.ident(*k)).join(", ")).collect();
            by(items, &dirs, &names, &k, asc)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

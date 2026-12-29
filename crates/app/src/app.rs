//! Fenêtre principale : arbre, onglets, propriétés, aperçu, barre d'état. Les
//! menus, la réception des résultats et le manuel ont leur propre fichier.

mod lancement;
mod manuel;
mod menus;
mod reception;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use egui_dock::{DockArea, DockState, Style};
use oexplore_engine::browser;
use oexplore_engine::catalog::{fmt_size, DataLoc, F_ARCHIVE_ENCRYPTED, F_EMBEDDED, ROOT};
use oexplore_engine::container;
use oexplore_engine::hash::Hashes;
use oexplore_engine::sig::{self, Category, Ident};
use oexplore_engine::Evidence;

use crate::browserview::{BrowserAction, BrowserView};
use crate::affaire::{self, Affaire, Kind as RunKind};
use crate::auto::{self, Chain, Outcome, Step};
use crate::balises::{self, AddDialog, ManageAction, ManageInput, ManageWindow};
use crate::case::{self, Balises, HashSets, ListKind, Tag};
use crate::devices::DeviceDialog;
use crate::icon_detect::{self, Criterion, IconScan, IconSettings};
use crate::icons::{self, Icon};
use crate::jobs::{self, Bus, Job, JobKind, Key, Meta, Msg};
use crate::langue::Langue;
use crate::mailview::{MailAction, MailView};
use crate::ouvrir;
use crate::placeview;
use crate::portee::Emprise;
use crate::media::MediaServer;
use crate::dates::{Fuseau, Horloge};
use crate::settings::{DemandeFuseau, OngletIcones, Origine, PreuveFuseau, Settings, SettingsWindow};
use crate::childview::ChildrenReport;
use crate::crcview::{CrcAction, CrcEntry, CrcInput, CrcState, CrcWindow};
use crate::tab::{hints, Columns, HitSet, Kin, Tab, Target, View};
use crate::theme::{self, Palette};
use crate::thumbs::ThumbCache;
use crate::tree::{self, TreeState};
use crate::viewer::{ViewAction, ViewCtx, ViewerState};

/// Identifiant des chargements du panneau Aperçu : jamais celui d'un onglet,
/// les identifiants d'onglets commençant à 1.
const PREVIEW: u64 = 0;

/// Clé du réglage des colonnes dans le fichier de réglages d'eframe (app.ron).
const COLUMNS_KEY: &str = "colonnes";

/// Clé des paramètres (menu Réglages > Paramètres) dans ce même fichier.
const SETTINGS_KEY: &str = "parametres";

/// Clé de la taille de la fenêtre, dans ce même fichier. OExplore la garde
/// lui-même : eframe ne l'enregistre plus (`persist_window: false`), sans quoi
/// il écrirait app.ron à chaque déplacement de la fenêtre, même quand
/// l'écriture doit être suspendue (voir `App::save`).
const FENETRE_KEY: &str = "fenetre";

/// Clé du dernier emplacement et de la dernière forme du rapport d'examen, dans ce même fichier.
const RAPPORT_KEY: &str = "rapport";
/// Dernier dossier de destination et choix de l'arborescence des exports.
const EXPORT_KEY: &str = "export";

/// Taille de la fenêtre principale, d'un lancement à l'autre.
#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
struct Fenetre {
    largeur: f32,
    hauteur: f32,
    agrandie: bool,
}

/// Panneau qui reçoit les touches de déplacement : le dernier cliqué, de l'arbre ou des onglets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyZone {
    Tree,
    Tabs,
}

/// Onglets du panneau de gauche.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftPane {
    /// Image, partitions, volumes et dossiers.
    Tree,
    /// Recherche et filtres de l'onglet actif.
    Filters,
}

/// Touches de déplacement au clavier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    /// Entrée : ouvrir l'élément.
    Enter,
    /// Retour arrière : remonter au dossier parent, ou revenir à la liste.
    Back,
}

impl Nav {
    fn key(self) -> egui::Key {
        match self {
            Nav::Up => egui::Key::ArrowUp,
            Nav::Down => egui::Key::ArrowDown,
            Nav::Left => egui::Key::ArrowLeft,
            Nav::Right => egui::Key::ArrowRight,
            Nav::Home => egui::Key::Home,
            Nav::End => egui::Key::End,
            Nav::PageUp => egui::Key::PageUp,
            Nav::PageDown => egui::Key::PageDown,
            Nav::Enter => egui::Key::Enter,
            Nav::Back => egui::Key::Backspace,
        }
    }
}

/// Touches de déplacement pressées depuis l'image précédente, parmi `wanted`,
/// chacune avec l'état de la touche Maj. Elles sont consommées : rien d'autre
/// n'y réagit ensuite. Rien n'est pris quand un champ de saisie a le clavier ;
/// Ctrl et Cmd combinés à une flèche sont laissés de côté.
pub fn nav_keys(ctx: &egui::Context, wanted: &[Nav]) -> Vec<(Nav, bool)> {
    if ctx.wants_keyboard_input() {
        return Vec::new();
    }
    ctx.input_mut(|i| {
        let shift = i.modifiers.shift;
        let mut out = Vec::new();
        for &nav in wanted {
            for _ in 0..i.count_and_consume_key(egui::Modifiers::NONE, nav.key()) {
                out.push((nav, shift));
            }
        }
        out
    })
}

/// Qui demande l'examen d'images pour le tri des icônes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IconAsk {
    /// Un onglet qui trie les icônes : ignoré si l'utilisateur a arrêté l'examen.
    Auto,
    /// Un choix de l'utilisateur : l'examen reprend s'il avait été arrêté.
    Explicit,
    /// Le menu Traitements : avec un bilan dans le journal.
    Report,
}

/// Examen des images pour le tri des icônes : une file, un traitement à la fois.
#[derive(Default)]
struct IconWork {
    /// Images en attente du prochain traitement.
    queue: Vec<Key>,
    /// Images en file ou en cours d'examen : jamais demandées deux fois.
    pending: HashSet<Key>,
    /// Traitement en cours, et les images qu'il examine.
    job: Option<u64>,
    running: Vec<Key>,
    /// L'utilisateur a arrêté l'examen : les onglets ne le relancent plus d'eux-mêmes.
    paused: bool,
    /// Images dont le bilan est attendu dans le journal (menu Traitements).
    report: Option<Vec<Key>>,
    /// L'examen en cours a été arrêté pour laisser la place à un traitement :
    /// ses images reviennent en file, et il reprendra ensuite de lui-même.
    yielded: bool,
    /// Pour la fenêtre des réglages : version des mesures, nombre d'images
    /// qui remplissent chaque critère, images mesurées.
    counts: Option<(u64, [usize; 6], usize)>,
}

/// Issue d'un lancement de traitement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Started {
    /// Lancé : le numéro du traitement.
    Job(u64),
    /// Rien à faire : tout était déjà calculé.
    Nothing,
    /// Pas lancé : un autre traitement est en cours, ou la mémoire manque (le journal le dit).
    Refused,
}

/// Issue du lancement d'une étape des traitements automatiques.
enum Launch {
    /// Lancée : le numéro de son traitement.
    Job(u64),
    /// Rien à faire : pourquoi.
    Skipped(String),
    /// Refusée (la mémoire manque) : le journal dit pourquoi.
    Refused,
}

/// Demandes émises par l'interface pendant le dessin, traitées en fin d'image.
pub enum Action {
    /// Examiner ces images pour le tri des icônes (déjà examinées : ignorées).
    DetectIcons(Vec<Key>, IconAsk),
    OpenTab(Target),
    /// Ouvrir la fenêtre des entrées d'archive dont le CRC-32 n'est pas vérifié.
    OpenUnverified,
    /// Afficher la cible dans l'onglet actif.
    Navigate(Target),
    /// Ouvrir un fichier dans un nouvel onglet, en vue hexadécimale.
    OpenHex(Key),
    /// Exporter ces éléments, fichiers ou dossiers (un dossier avec tout son
    /// contenu) : ouvre la fenêtre de l'export. `enfants` : les objets enfants
    /// des conteneurs sont cochés (« Exporter avec les objets enfants… »).
    Export { items: Vec<Key>, enfants: bool },
    /// Exporter la liste de ces éléments (CSV ou bodyfile), un dossier avec son
    /// contenu, sans rien copier.
    ExportListing(Vec<Key>),
    /// Calculer les empreintes de ces fichiers.
    Hash(Vec<Key>),
    /// Mesurer l'entropie ; `true` : ouvrir ensuite un onglet des fichiers signalés.
    Entropy(Vec<Key>, bool),
    /// Demander le mot de passe d'un volume chiffré (FileVault, LUKS).
    Unlock(usize),
    /// Extraire les objets enfants de ces fichiers conteneurs ; `open` : le
    /// conteneur à ouvrir ensuite dans l'onglet actif (double-clic).
    Expand { keys: Vec<Key>, documents: bool, recursive: bool, open: Option<Key> },
    /// Poser une balise sur ces éléments (ouvre la fenêtre).
    Tag(Vec<Key>),
    /// Poser directement une balise existante (sans fenêtre) sur ces éléments,
    /// à côté de celles qu'ils portent déjà.
    ApplyBalise(Vec<Key>, String),
    /// Retirer une balise de ces éléments ; leurs autres balises restent.
    RetireBalise(Vec<Key>, String),
    /// Ouvrir la fenêtre « Gérer les balises ».
    ManageBalises,
    /// Ouvrir ce fichier avec le logiciel que le système associe à son
    /// extension, à partir d'une copie temporaire (voir `ouvrir`).
    OpenExternal(Key),
    /// Fenêtre de l'indexation du contenu (d'un filtre qui l'attend).
    IndexDialog,
    /// Fenêtre des jeux d'empreintes (d'un filtre qui les attend).
    HashSetsDialog,
}

/// Tout ce que les onglets partagent.
pub struct Shared {
    pub bus: Bus,
    pub ev: Option<Arc<Evidence>>,
    meta: Vec<Vec<Meta>>,
    /// Incrémenté à chaque arrivée de résultats : les onglets se reconstruisent.
    pub meta_version: u64,
    pub thumbs: ThumbCache,
    pub media: Option<Arc<MediaServer>>,
    pub pal: Palette,
    pub actions: Vec<Action>,
    /// Entrées d'archive dont le CRC-32 reste à vérifier (pour l'onglet des objets enfants).
    pub crc_waiting: usize,
    /// Fichier dont les panneaux Propriétés et Aperçu affichent le détail.
    pub inspect: Option<Key>,
    /// Dernier onglet créé ou touché : cible des clics dans l'arbre et des traitements.
    pub active_tab: Option<u64>,
    /// Nombre d'éléments sélectionnés dans l'onglet actif.
    pub selection_count: usize,
    /// Panneau qui reçoit les flèches et autres touches de déplacement.
    pub keys: KeyZone,
    /// Réglages de la détection des icônes : ceux de Réglages > Paramètres >
    /// Icônes et logos (`Settings::icones`), recopiés quand ils changent.
    pub icons: IconSettings,
    /// Colonnes de la vue Liste (affichées, ordre, largeurs) : communes à tous
    /// les onglets, et retrouvées au lancement suivant.
    pub columns: Columns,
    hashes: HashMap<Key, Hashes>,
    /// Balises de l'examinateur : celles de chaque élément balisé, une ou
    /// plusieurs (un élément sans balise n'y figure pas).
    pub tags: HashMap<Key, Balises>,
    /// Balises créées, même si plus aucun élément ne les porte (menu Balises).
    pub tag_names: BTreeSet<String>,
    /// Jeux d'empreintes de référence importés (connus, à signaler).
    pub hashsets: HashSets,
    /// Fuseau appliqué à la preuve (Réglages > Paramètres > Horodatage).
    pub horloge: crate::dates::Horloge,
    /// Mots de passe des archives chiffrées, donnés pendant la session
    /// (Traitements > Mots de passe des archives) : en mémoire seulement.
    pub passwords: container::Passwords,
    /// EXIF par photo ; `None` : lu, mais le fichier n'en contient pas.
    exif: HashMap<Key, Option<Vec<(String, String)>>>,
    exif_requested: std::collections::HashSet<Key>,
    /// Contenu indexé : l'index, la couverture de chaque fichier, les réponses aux recherches.
    pub contenu: crate::contenu::Contenu,
    /// Entropie mesurée sur au moins un fichier, objets enfants extraits : lus
    /// dans les résultats, gardés jusqu'à ce que résultats ou preuve changent.
    faits: std::cell::Cell<Option<(CleFaits, Faits)>>,
}

/// Ce qui fait refaire le constat des traitements faits : version des
/// résultats, et preuve affichée (son adresse).
type CleFaits = (u64, usize);

/// Traitements faits : (entropie mesurée, objets enfants extraits, icônes examinées).
type Faits = (bool, bool, bool);

#[cfg(test)]
impl Shared {
    /// Pour les essais de l'interface : une preuve ouverte, rien d'autre.
    pub fn for_tests(ev: Arc<Evidence>, ctx: &egui::Context) -> Shared {
        let (tx, _rx) = channel();
        let bus = Bus::new(tx, ctx.clone());
        let passwords = container::Passwords::default();
        Shared {
            thumbs: ThumbCache::new(bus.clone(), None, passwords.clone()),
            bus,
            ev: Some(ev),
            meta: Vec::new(),
            meta_version: 0,
            media: None,
            pal: theme::palette(true),
            actions: Vec::new(),
            crc_waiting: 0,
            inspect: None,
            active_tab: None,
            selection_count: 0,
            keys: KeyZone::Tabs,
            icons: IconSettings::default(),
            columns: Columns::default(),
            hashes: HashMap::new(),
            tags: HashMap::new(),
            tag_names: BTreeSet::new(),
            hashsets: HashSets::default(),
            horloge: Default::default(),
            passwords,
            exif: HashMap::new(),
            exif_requested: Default::default(),
            contenu: Default::default(),
            faits: Default::default(),
        }
    }

    /// Pour les essais : un résultat de traitement arrivé pour `key`.
    pub fn resultat_pour_essai(&mut self, key: Key, entropy: Option<oexplore_engine::entropy::EntropyResult>, hash: Option<Hashes>) {
        let v = key.0 as usize;
        if self.meta.len() <= v {
            self.meta.resize_with(v + 1, Vec::new);
        }
        if self.meta[v].len() <= key.1 as usize {
            self.meta[v].resize(key.1 as usize + 1, Meta::default());
        }
        if entropy.is_some() {
            self.meta[v][key.1 as usize].entropy = entropy;
        }
        if let Some(h) = hash {
            self.hashes.insert(key, h);
        }
        self.meta_version += 1;
    }

    /// Pour les essais : l'examen d'icône de l'image `key`.
    pub fn icone_pour_essai(&mut self, key: Key, scan: IconScan) {
        let v = key.0 as usize;
        if self.meta.len() <= v {
            self.meta.resize_with(v + 1, Vec::new);
        }
        if self.meta[v].len() <= key.1 as usize {
            self.meta[v].resize(key.1 as usize + 1, Meta::default());
        }
        self.meta[v][key.1 as usize].icon = Some(scan);
        self.meta_version += 1;
    }

    /// Pour les essais : le type identifié au contenu de `key`.
    pub fn ident_pour_essai(&mut self, key: Key, ident: Ident) {
        let v = key.0 as usize;
        if self.meta.len() <= v {
            self.meta.resize_with(v + 1, Vec::new);
        }
        if self.meta[v].len() <= key.1 as usize {
            self.meta[v].resize(key.1 as usize + 1, Meta::default());
        }
        self.meta[v][key.1 as usize].ident = Some(ident);
        self.meta_version += 1;
    }
}

impl Shared {
    pub fn meta(&self, key: Key) -> Meta {
        self.meta.get(key.0 as usize).and_then(|v| v.get(key.1 as usize)).copied().unwrap_or_default()
    }

    pub fn hash(&self, key: Key) -> Option<&Hashes> {
        self.hashes.get(&key)
    }

    /// (entropie mesurée sur au moins un fichier, objets enfants extraits) :
    /// d'après les résultats de la session ou rechargés avec l'affaire.
    fn faits(&self) -> Faits {
        let cle = (self.meta_version, self.ev.as_ref().map_or(0, |e| Arc::as_ptr(e) as usize));
        if let Some((_, f)) = self.faits.get().filter(|(c, _)| *c == cle) {
            return f;
        }
        let entropie = self.meta.iter().flatten().any(|m| m.entropy.is_some());
        let enfants = self.ev.as_ref().is_some_and(|ev| ev.volumes.iter().any(|v| v.catalog.nodes.iter().any(|n| n.flags & F_EMBEDDED != 0)));
        let icones = self.meta.iter().flatten().any(|m| m.icon.is_some());
        self.faits.set(Some((cle, (entropie, enfants, icones))));
        (entropie, enfants, icones)
    }

    /// L'entropie a été mesurée sur au moins un fichier.
    pub fn entropie_mesuree(&self) -> bool {
        self.faits().0
    }

    /// Des objets enfants ont été extraits d'un conteneur.
    pub fn objets_enfants(&self) -> bool {
        self.faits().1
    }

    /// La détection des icônes et logos a examiné au moins une image (menu
    /// Traitements, ou étape des traitements automatiques) : la case « Icônes
    /// et logos » du filtre Type devient utilisable.
    pub fn icones_examinees(&self) -> bool {
        self.faits().2
    }

    /// Toutes les empreintes calculées (filtre des doublons).
    pub fn hashes(&self) -> &HashMap<Key, Hashes> {
        &self.hashes
    }

    /// Jeu d'empreintes où figure le fichier, une fois ses empreintes calculées.
    pub fn known(&self, key: Key) -> Option<(ListKind, &str)> {
        self.hashes.get(&key).and_then(|h| self.hashsets.lookup(h))
    }

    /// Les balises, créées ou posées, avec le nombre d'éléments qui portent
    /// chacune, triées par nom. Sert à les lister dans le filtre et les menus ;
    /// Ctrl+1 à Ctrl+9 suivent cet ordre.
    pub fn balises(&self) -> Vec<(String, usize)> {
        balises::list(&self.tags, &self.tag_names)
    }

    /// Les balises posées, comme l'affaire les garde : une ligne par élément
    /// et par balise (un élément qui en porte plusieurs en a autant).
    pub fn tags_affaire(&self) -> Vec<(Key, Tag)> {
        self.tags.iter().flat_map(|(k, b)| b.iter().map(move |l| (*k, Tag { label: l.clone() }))).collect()
    }

    /// Type du fichier : par signature si l'analyse l'a déjà vu, sinon d'après
    /// l'extension seule, et pour les fichiers des navigateurs, d'après leur
    /// emplacement (un historique Chrome n'a pas d'extension).
    pub fn ident(&self, key: Key) -> Ident {
        if let Some(i) = self.meta(key).ident {
            return i;
        }
        match &self.ev {
            Some(ev) => {
                let vol = &ev.volumes[key.0 as usize];
                let node = vol.node(key.1);
                let ident = if node.is_dir || node.is_raw_area() || node.is_symlink() { Ident::default() } else { sig::identify_by_name(&node.name, &node.ext()) };
                if browser::candidate_name(&node.name) && !node.is_symlink() {
                    browser::refine(ident, &vol.catalog.path(key.1), &[])
                } else {
                    ident
                }
            }
            None => Ident::default(),
        }
    }
}

struct Viewer<'a> {
    sh: &'a mut Shared,
}

impl egui_dock::TabViewer for Viewer<'_> {
    type Tab = Tab;

    fn title(&mut self, tab: &mut Tab) -> egui::WidgetText {
        tab.title(self.sh).into()
    }
    fn id(&mut self, tab: &mut Tab) -> egui::Id {
        egui::Id::new(("onglet", tab.id))
    }
    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Tab) {
        theme::zone_centrale(ui);
        if ui.rect_contains_pointer(ui.max_rect()) && ui.input(|i| i.pointer.any_pressed()) {
            self.sh.active_tab = Some(tab.id);
            self.sh.keys = KeyZone::Tabs;
        }
        tab.ui(ui, self.sh);
    }
    fn on_tab_button(&mut self, tab: &mut Tab, response: &egui::Response) {
        if response.clicked() {
            self.sh.active_tab = Some(tab.id);
            self.sh.keys = KeyZone::Tabs;
        }
    }
    fn scroll_bars(&self, _tab: &Tab) -> [bool; 2] {
        [false, false] // chaque vue gère son propre défilement
    }
}

pub struct App {
    sh: Shared,
    rx: Receiver<Msg>,
    dock: DockState<Tab>,
    tree: TreeState,
    /// Onglet affiché dans le panneau de gauche : arborescence ou filtres.
    left_pane: LeftPane,
    jobs: Vec<Job>,
    next_id: u64,
    log: Vec<(i64, String)>,
    dark: bool,
    show_left: bool,
    show_props: bool,
    show_preview: bool,
    show_log: bool,
    show_about: bool,
    show_manual: bool,
    /// Écriture (ou ouverture) refusée pour protéger le support examiné : pourquoi.
    refused: Option<String>,
    /// Dossier à ouvrir en mode logique, en attente de l'avertissement sur les
    /// dates d'accès, et la case « Ne plus afficher ».
    logical_ask: Option<(PathBuf, bool)>,
    /// Programme ou script à ouvrir avec le logiciel par défaut : confirmation demandée.
    open_ask: Option<Key>,
    error: Option<String>,
    image_hash: Option<Hashes>,
    /// Vérification d'intégrité propre au format (AFF4), si elle a été faite.
    integrity: Option<Vec<oexplore_engine::source::Check>>,
    /// Traitements dont la fin doit ouvrir un onglet de résultats.
    reports: Vec<(u64, Report)>,
    /// Par traitement qui publie son fichier en cours : la ligne du journal qui
    /// le montre, réécrite sur place, et le nom du traitement.
    live: HashMap<u64, (usize, String)>,
    /// Le panneau du journal : seule sa partie visible est dessinée.
    journal_view: crate::journal::JournalView,
    /// Heures du journal : fuseau et format de l'onglet Horodatage (`journal::journal_horloge`).
    journal_horloge: Horloge,
    /// Fenêtre d'extraction des objets enfants.
    expand: ExpandDialog,
    /// Fenêtre de choix d'un disque ou d'un volume du poste.
    devices: DeviceDialog,
    /// Fenêtre de saisie du mot de passe d'un volume chiffré.
    unlock: UnlockDialog,
    /// Fenêtre « Mots de passe des archives ».
    passwords_window: PasswordsWindow,
    /// Archives dont la liste des fichiers est chiffrée, qu'aucun mot de passe
    /// connu n'a ouvertes : à rouvrir quand un mot de passe est donné.
    archives_verrouillees: BTreeSet<Key>,
    /// Archives inventoriées dont le contenu est chiffré, qu'aucun mot de passe
    /// connu n'ouvrait : leurs fichiers se lisent dès qu'il y en a un.
    archives_scellees: BTreeSet<Key>,
    /// Lecteur du panneau Aperçu : le fichier sélectionné, sans ouvrir d'onglet.
    preview: ViewerState,
    /// Courriels dans le panneau Aperçu : un message, ou le résumé d'une boîte.
    mail_preview: MailView,
    /// Fichier de navigateur dans le panneau Aperçu : le résumé de ses éléments.
    nav_preview: BrowserView,
    /// Examen des images pour le tri des icônes.
    icon_work: IconWork,
    /// Paramètres gardés d'un lancement à l'autre (menu Réglages > Paramètres).
    settings: Settings,
    settings_window: SettingsWindow,
    /// Fuseau horaire appliqué à la preuve ouverte, et comment ; `None` : aucun.
    fuseau_preuve: Option<(Fuseau, Origine)>,
    /// Fuseau choisi et case « Appliquer automatiquement » vus à l'image
    /// précédente : un changement s'applique à la preuve ouverte si la case est cochée.
    fuseau_vu: Option<(Fuseau, bool)>,
    /// Format des dates réglé à l'image précédente (onglet Horodatage).
    format_vu: Option<String>,
    /// Fuseau enregistré avec l'affaire en cours de chargement : appliqué si elle l'est.
    affaire_horodatage: Option<affaire::Horodatage>,
    /// Onglet Horodatage : pour la preuve désignée, chaque volume (titre,
    /// fichiers aux dates UTC, fichiers à l'heure locale).
    bases_volumes: Option<(std::sync::Weak<Evidence>, Vec<BasesVolume>)>,
    /// Ouverture en cours ; un résultat d'une autre ouverture (annulée) est écarté.
    opening: Option<u64>,
    /// Génération de preuve pour laquelle le journal a déjà dit que des
    /// résultats d'une preuve fermée ont été écartés (une ligne par fermeture).
    ecartes_dits: Option<u64>,
    /// Fenêtre « Baliser ».
    tag_dialog: TagDialog,
    /// Fenêtre « Rapport d'examen » (menu Fichier).
    rapport: crate::rapport::Fenetre,
    /// Dernier emplacement et dernière forme du rapport, gardés d'un lancement à l'autre.
    rapport_prefs: crate::rapport::Preferences,
    /// Fenêtre « Exporter les éléments sélectionnés » (menu Fichier, clic droit).
    export_fenetre: crate::exporter::Fenetre,
    /// Dernier dossier de destination et choix de l'arborescence, gardés d'un lancement à l'autre.
    export_prefs: crate::exporter::Preferences,
    /// Panneau Propriétés d'un disque, d'un volume ou d'un dossier : calculé une
    /// fois par sélection (preuve, lieu), pas à chaque image.
    place_cache: Option<(Arc<Evidence>, placeview::Place, Arc<placeview::Sheet>)>,
    /// Menu Balises : fenêtres « Ajouter une balise » et « Gérer les balises ».
    balise_add: AddDialog,
    balise_manage: ManageWindow,
    /// Traitements automatiques en cours (menu Traitements).
    auto: Option<Chain>,
    /// Une étape des traitements automatiques est en train d'être lancée :
    /// elle seule passe pendant l'enchaînement.
    auto_launching: bool,
    /// Fenêtre des jeux d'empreintes.
    hashsets_open: bool,
    /// Affaire à appliquer quand la preuve qu'elle désigne sera ouverte.
    pending_affaire: Option<Affaire>,
    /// Dernier traitement de chaque catégorie (empreintes, signatures, entropie,
    /// carving, analyse du système, balises), enregistré avec l'affaire.
    runs: affaire::Runs,
    /// Traitements en cours dont la fin doit être notée dans `runs`.
    run_jobs: HashMap<u64, RunKind>,
    /// Résultats de l'affaire chargée dont l'élément n'est pas (encore) dans la
    /// preuve : objets enfants à extraire de nouveau, volume à déverrouiller.
    /// Rattachés dès qu'ils réapparaissent ; enregistrés avec l'affaire en attendant.
    affaire_pending: affaire::Items,
    /// Rattachement en cours : son traitement, et s'il s'agit du chargement
    /// (sinon d'un nouvel essai des résultats en attente).
    affaire_job: Option<(u64, bool)>,
    /// Numéros de l'affaire enregistrée ou chargée, pour le titre de la fenêtre.
    affaire_numeros: Option<crate::titre::Numeros>,
    /// Ceux de l'affaire en cours de chargement : pris une fois sa preuve reconnue.
    affaire_numeros_lus: Option<crate::titre::Numeros>,
    /// Fenêtre « Enregistrer l'affaire » ouverte ; vrai dedans : vient de l'être (le curseur va au premier champ).
    affaire_fenetre: Option<bool>,
    /// Titre donné à la fenêtre du programme.
    titre: String,
    /// La preuve a encore changé pendant un nouvel essai : en refaire un.
    affaire_retry: bool,
    /// Fichier de l'affaire en cours (chargée ou enregistrée) : proposé à l'enregistrement.
    affaire_path: Option<PathBuf>,
    /// Éléments de navigation web rassemblés pendant la session (menu Analyse, affaire).
    browser_reports: Vec<Arc<crate::browserview::Report>>,
    /// Analyses des systèmes d'exploitation faites pendant la session (menu Analyse, affaire).
    os_reports: Vec<Arc<oexplore_engine::os::Report>>,
    /// Ce que « Analyser l'OS » examine sur la preuve affichée (systèmes
    /// reconnus, puis volumes sans système) : (preuve, analyses). La preuve
    /// est tenue par une référence faible : une preuve remplacée ne peut pas
    /// passer pour la nouvelle, même rangée à la même adresse.
    os_installs: Option<(std::sync::Weak<Evidence>, Vec<oexplore_engine::os::Install>)>,
    /// Lancement (ISO 8601) du traitement dont `os_reports` est le résultat : seul le dernier est gardé.
    os_debut: String,
    /// Même chose pour `browser_reports`.
    nav_debut: String,
    /// Bilan de la dernière extraction d'objets enfants.
    children_last: Option<Arc<ChildrenReport>>,
    /// Entrées d'archive des objets enfants dont le CRC-32 n'avait pas été vérifié à l'extraction.
    unverified: Vec<CrcEntry>,
    /// Change quand `unverified` change (la fenêtre reconstruit alors sa liste).
    unverified_version: u64,
    /// Entrées dont la vérification est en cours.
    crc_running: HashSet<Key>,
    crc_window: CrcWindow,
    /// L'extraction en cours doit ouvrir l'onglet de son bilan (demandée par la fenêtre d'extraction).
    expand_tab: bool,
    /// Dernier traitement d'extraction avant un double-clic : si le fichier n'est pas un conteneur, il reprend sa place.
    expand_previous: Option<Option<affaire::Run>>,
    /// Fenêtre « Indexer le contenu ».
    index_dialog: IndexDialog,
    /// Traitements automatiques demandés, l'emplacement des fichiers temporaires restant à vérifier.
    avant_auto: Option<lancement::AvantAuto>,
    /// Extraits du fichier affiché dans le panneau Propriétés, pour la recherche
    /// dans le contenu de l'onglet actif : (fichier, requête, génération de l'index, extraits).
    extraits: Option<(Key, crate::contenu::Demande, u64, Arc<crate::contenu::Extraits>)>,
    /// Fenêtre du texte extrait d'un fichier.
    texte_fenetre: Option<crate::contenu::TexteFenetre>,
    /// Taille de la fenêtre principale, relevée à chaque image, enregistrée avec les réglages.
    fenetre: Option<Fenetre>,
    /// Preuve pour laquelle l'enregistrement des réglages a été suspendu (et noté au journal).
    reglages_suspendus: Option<PathBuf>,
}

/// Fenêtre « Indexer le contenu » : portée, et réindexation complète.
struct IndexDialog {
    open: bool,
    scope: Scope,
    /// Tout refaire : l'index de la session est remplacé.
    reindex: bool,
    /// Dossier de travail déjà créé pour cette preuve, relevé à l'ouverture de
    /// la fenêtre ; `None` : l'emplacement est proposé et vérifié (`choix`).
    en_service: Option<PathBuf>,
    choix: crate::temporaires::Choix,
}

/// Fenêtre « Baliser » : les balises d'un ou de plusieurs éléments.
#[derive(Default)]
struct TagDialog {
    keys: Vec<Key>,
    /// Nom de la balise à ajouter, tel que saisi.
    nom: String,
    /// Le champ prend le clavier à l'ouverture.
    focus: bool,
}

/// Ce qu'il faut présenter quand un traitement se termine.
enum Report {
    Entropy(Vec<Key>),
    /// Comparaison aux jeux d'empreintes, parmi ces fichiers.
    Known(Vec<Key>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Tab,
    Selection,
    Image,
}

/// Fenêtre « Extraire les objets enfants » : portée et options.
struct ExpandDialog {
    open: bool,
    scope: Scope,
    recursive: bool,
    documents: bool,
}

/// Un volume vu de l'onglet Horodatage : (titre, fichiers aux dates UTC,
/// fichiers à l'heure locale).
type BasesVolume = (String, usize, usize);

/// Fenêtre « Mots de passe des archives » : ce qui est saisi n'est jamais
/// écrit au journal ; le champ est vidé dès l'ajout.
#[derive(Default)]
struct PasswordsWindow {
    open: bool,
    entry: String,
    reveal: bool,
    /// Ce que le dernier essai d'ajout a donné.
    message: Option<String>,
}

/// Fenêtre « Déverrouiller » : le secret saisi n'est ni journalisé ni gardé ;
/// le champ est vidé dès l'envoi.
#[derive(Default)]
struct UnlockDialog {
    /// Volume visé ; `None` : fenêtre fermée.
    volume: Option<usize>,
    secret: String,
    reveal: bool,
    error: Option<String>,
    /// Vérification en cours (dérivation de clé, puis lecture du volume).
    job: Option<u64>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Pourquoi `what` ne peut pas partir faute de mémoire : OExplore occupe déjà
/// plus que le maximum réglé.
fn memory_refusal(what: &str) -> Option<String> {
    let (used, limit) = oexplore_engine::limits::over_limit()?;
    Some(trf!(
        "{what} : non lancé, car OExplore occupe déjà {} de mémoire, au-delà du maximum réglé ({}). Fermez des onglets, ou relevez la limite (Réglages > Paramètres > Ressources).", "{what}: not started, because OExplore already uses {} of memory, beyond the set maximum ({}). Close some tabs, or raise the limit (Settings > Preferences > Resources).",
        fmt_size(used),
        fmt_size(limit)
    ))
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, initial: Option<PathBuf>) -> App {
        let (tx, rx) = channel();
        let bus = Bus::new(tx, cc.egui_ctx.clone());
        let media = MediaServer::start().map(Arc::new);
        let dark = true;
        let settings: Settings = cc.storage.and_then(|s| eframe::get_value::<Settings>(s, SETTINGS_KEY)).map(Settings::repaired).unwrap_or_default();
        crate::media::set_strict(settings.strict_offline);
        crate::media::set_local_dir(settings.ffmpeg_local_dir);
        crate::prive::regler(&settings.temporaires);
        // La langue, avant tout texte produit (pas pendant les essais, qui
        // gardent le français : elle vaudrait pour tous les essais à la fois).
        #[cfg(not(test))]
        crate::langue::appliquer(settings.langue);
        // Le format des dates, avant toute date montrée.
        oexplore_engine::format_dates::regler(oexplore_engine::format_dates::FormatDate::lire(&settings.format_dates).unwrap_or_default());
        theme::apply(&cc.egui_ctx, dark);
        // Mots de passe des archives : les mêmes pour les traitements, l'Aperçu et les vignettes.
        let passwords = container::Passwords::default();
        let mut app = App {
            sh: Shared {
                thumbs: ThumbCache::new(bus.clone(), media.clone(), passwords.clone()),
                bus,
                ev: None,
                meta: Vec::new(),
                meta_version: 0,
                media,
                pal: theme::palette(dark),
                actions: Vec::new(),
                crc_waiting: 0,
                inspect: None,
                active_tab: None,
                selection_count: 0,
                keys: KeyZone::Tabs,
                icons: settings.icones,
                // Réglage du lancement précédent ; illisible ou absent : colonnes par défaut.
                columns: cc.storage.and_then(|s| eframe::get_value::<Columns>(s, COLUMNS_KEY)).map(Columns::repaired).unwrap_or_default(),
                hashes: HashMap::new(),
                tags: HashMap::new(),
                tag_names: BTreeSet::new(),
                hashsets: HashSets::default(),
                horloge: Default::default(),
                passwords,
                exif: HashMap::new(),
                exif_requested: Default::default(),
                faits: Default::default(),
                contenu: Default::default(),
            },
            rx,
            dock: DockState::new(Vec::new()),
            tree: TreeState::new(),
            left_pane: LeftPane::Tree,
            jobs: Vec::new(),
            next_id: 1,
            log: Vec::new(),
            dark,
            show_left: true,
            show_props: true,
            show_preview: true,
            show_log: false,
            show_about: false,
            refused: None,
            logical_ask: None,
            open_ask: None,
            show_manual: false,
            error: None,
            image_hash: None,
            integrity: None,
            reports: Vec::new(),
            live: HashMap::new(),
            journal_view: Default::default(),
            journal_horloge: crate::journal::journal_horloge(&settings.fuseau),
            expand: ExpandDialog { open: false, scope: Scope::Tab, recursive: true, documents: true },
            devices: DeviceDialog::default(),
            unlock: UnlockDialog::default(),
            passwords_window: PasswordsWindow::default(),
            archives_verrouillees: BTreeSet::new(),
            archives_scellees: BTreeSet::new(),
            preview: ViewerState::default(),
            mail_preview: MailView::default(),
            nav_preview: BrowserView::default(),
            icon_work: IconWork::default(),
            // Paramètres du lancement précédent ; illisibles ou absents : valeurs par défaut.
            settings,
            settings_window: SettingsWindow::default(),
            fuseau_preuve: None,
            fuseau_vu: None,
            format_vu: None,
            affaire_horodatage: None,
            bases_volumes: None,
            opening: None,
            ecartes_dits: None,
            tag_dialog: TagDialog::default(),
            rapport: crate::rapport::Fenetre::default(),
            rapport_prefs: cc.storage.and_then(|s| eframe::get_value::<crate::rapport::Preferences>(s, RAPPORT_KEY)).unwrap_or_default(),
            export_fenetre: crate::exporter::Fenetre::default(),
            export_prefs: cc.storage.and_then(|s| eframe::get_value::<crate::exporter::Preferences>(s, EXPORT_KEY)).unwrap_or_default(),
            place_cache: None,
            balise_add: AddDialog::default(),
            balise_manage: ManageWindow::default(),
            auto: None,
            auto_launching: false,
            hashsets_open: false,
            pending_affaire: None,
            runs: affaire::Runs::default(),
            run_jobs: HashMap::new(),
            affaire_pending: affaire::Items::default(),
            affaire_job: None,
            affaire_numeros: None,
            affaire_numeros_lus: None,
            affaire_fenetre: None,
            titre: String::new(),
            affaire_retry: false,
            affaire_path: None,
            browser_reports: Vec::new(),
            os_reports: Vec::new(),
            os_installs: None,
            os_debut: String::new(),
            nav_debut: String::new(),
            children_last: None,
            unverified: Vec::new(),
            unverified_version: 0,
            crc_running: HashSet::new(),
            crc_window: CrcWindow::default(),
            expand_tab: false,
            expand_previous: None,
            index_dialog: IndexDialog { open: false, scope: Scope::Image, reindex: false, en_service: None, choix: Default::default() },
            avant_auto: None,
            extraits: None,
            texte_fenetre: None,
            fenetre: None,
            reglages_suspendus: None,
        };
        // Taille de la fenêtre du lancement précédent.
        if let Some(f) = cc.storage.and_then(|s| eframe::get_value::<Fenetre>(s, FENETRE_KEY)) {
            if f.largeur.is_finite() && f.hauteur.is_finite() && f.largeur >= 960.0 && f.hauteur >= 600.0 {
                cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(f.largeur, f.hauteur)));
            }
            if f.agrandie {
                cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
            }
            app.fenetre = Some(f);
        }
        app.log(trf!("OExplore {}. Le journal sert pendant la session : il n'est pas enregistré, et disparaît à la fermeture.", "OExplore {}. The log lasts for the session: it is not saved, and disappears on closing.", crate::journal::version()));
        app.sh.thumbs.set_video_scenes(app.settings.video_scenes());
        if let Some(p) = initial {
            app.open_image(p);
        }
        app
    }

    /// Note une opération dans le journal de la session : à l'écran, en
    /// mémoire seulement. Rien n'en est écrit sur le disque.
    /// Dossier de app.ron, s'il ne doit pas être écrit maintenant : la garde le
    /// refuse, parce qu'il est sur la preuve vivante ouverte. `None` : permis.
    fn reglages_bloques(&self) -> Option<PathBuf> {
        let ev = self.sh.ev.as_ref()?;
        if !ev.is_live() {
            return None;
        }
        let dir = eframe::storage_dir("OExplore")?;
        crate::garde::refus(&dir).map(|_| dir)
    }

    /// Relève la taille de la fenêtre (hors plein écran agrandi), pour l'enregistrer avec les réglages.
    fn relever_fenetre(&mut self, ctx: &egui::Context) {
        let (agrandie, taille) = ctx.input(|i| (i.viewport().maximized.unwrap_or(false), i.viewport().inner_rect.map(|r| r.size())));
        let f = self.fenetre.get_or_insert(Fenetre { largeur: 1400.0, hauteur: 880.0, agrandie: false });
        f.agrandie = agrandie;
        if let Some(t) = taille.filter(|t| !agrandie && t.x >= 1.0 && t.y >= 1.0) {
            (f.largeur, f.hauteur) = (t.x, t.y);
        }
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.log.push((now(), msg.into()));
    }

    /// Menu Aide > Langue : la langue choisie vaut aussitôt pour toute
    /// l'interface, et au lancement suivant (réglages). Ce qui a déjà été
    /// calculé (analyse du système, rapports, journal) garde sa langue.
    fn changer_langue(&mut self, langue: Langue) {
        if self.settings.langue == langue {
            return;
        }
        self.settings.langue = langue;
        crate::langue::appliquer(langue);
        self.settings_window.langue_changee();
        // La fiche du volume affichée (panneau Propriétés) est refaite dans la nouvelle langue.
        self.place_cache = None;
        self.log(trf!("Langue de l'interface : {}.", "Interface language: {}.", langue.nom()));
    }

    /// Avertissement de responsabilité, au premier lancement (et une fois de
    /// plus si son texte change : `settings::AVERTISSEMENT`). Fenêtre modale :
    /// rien d'autre ne répond tant qu'elle est ouverte. « J'ai compris » la
    /// ferme pour de bon (réglage gardé) ; « Quitter OExplore » ferme
    /// l'application, et l'avertissement revient au lancement suivant ; Échap
    /// et un clic à côté ne font rien. La langue se choisit en tête : c'est la
    /// première fenêtre d'OExplore, l'anglais par défaut.
    fn avertissement_window(&mut self, ctx: &egui::Context) {
        let mut langue = None;
        let mut compris = false;
        let mut quitter = false;
        let actuelle = self.settings.langue;
        egui::Modal::new(egui::Id::new("avertissement_responsabilite")).show(ctx, |ui| {
            ui.set_max_width(520.0);
            // Chaque langue est nommée dans sa propre langue.
            ui.horizontal(|ui| {
                for l in Langue::TOUTES {
                    if ui.radio(actuelle == l, l.nom()).clicked() {
                        langue = Some(l);
                    }
                }
            });
            ui.add_space(10.0);
            ui.heading(tr!("Avertissement", "Disclaimer"));
            ui.add_space(6.0);
            ui.add(egui::Label::new(texte_avertissement()).wrap());
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(tr!(
                        "Ce message ne s'affiche qu'au premier lancement. Vous le retrouverez dans Aide > À propos d'OExplore.",
                        "This message is only shown at first launch. You will find it again in Help > About OExplore."
                    ))
                    .weak(),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                compris = ui.button(tr!("J'ai compris", "I understand")).clicked();
                quitter = ui.button(tr!("Quitter OExplore", "Quit OExplore")).clicked();
            });
        });
        if let Some(l) = langue {
            self.changer_langue(l);
        }
        if compris {
            self.settings.avertissement = crate::settings::AVERTISSEMENT;
        }
        if quitter {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn new_job(&mut self, kind: JobKind, label: &str) -> Job {
        let job = Job::new(self.next_id, kind, label);
        self.next_id += 1;
        self.jobs.push(job.clone());
        job
    }

    fn busy(&self, kind: JobKind) -> bool {
        self.jobs.iter().any(|j| j.kind == kind)
    }

    /// Le traitement en cours, s'il y en a un : un seul à la fois. L'examen des
    /// icônes que les onglets demandent d'eux-mêmes (tri par icônes) n'en est
    /// pas un : il cède la place au traitement qu'on lance.
    fn running_treatment(&self) -> Option<&Job> {
        self.jobs.iter().find(|j| j.kind.exclusive() && !(j.kind == JobKind::Icons && self.icon_work.report.is_none()))
    }

    /// Pourquoi `what` ne peut pas être lancé maintenant : un autre traitement
    /// est en cours, ou la mémoire occupée dépasse déjà le maximum réglé.
    fn start_refusal(&self, what: &str) -> Option<String> {
        // Pendant les traitements automatiques, seules leurs étapes se lancent.
        if let Some(chain) = self.auto.as_ref().filter(|_| !self.auto_launching) {
            return Some(trf!(
                "{what} : non lancé, car les traitements automatiques sont en cours, {}. Un seul traitement à la fois : attendez qu'ils finissent, \
                 ou arrêtez-les (menu Traitements, ou « Arrêter » dans la barre d'état).", "{what}: not started, because automatic processing is running, {}. One task at a time: wait for it to finish, or stop it (Processing menu, or “Stop” in the status bar).",
                chain.status()
            ));
        }
        if let Some(j) = self.running_treatment() {
            return Some(trf!(
                "{what} : non lancé, car « {} » est en cours. Un seul traitement à la fois : attendez qu'il finisse, ou arrêtez-le (« Arrêter », dans la barre d'état).", "{what}: not started, because “{}” is running. One task at a time: wait for it to finish, or stop it (“Stop”, in the status bar).",
                j.label()
            ));
        }
        memory_refusal(what)
    }

    /// Le traitement `what` peut-il partir ? Sinon le journal dit pourquoi.
    /// S'il part, l'examen des icônes en tâche de fond lui cède la place.
    fn may_start(&mut self, what: &str) -> bool {
        if let Some(why) = self.start_refusal(what) {
            self.log(why);
            self.show_log = true;
            return false;
        }
        self.yield_icons();
        true
    }

    /// L'examen des icônes en tâche de fond s'arrête : ses images reviennent
    /// en file, et il reprendra quand le traitement sera fini.
    fn yield_icons(&mut self) {
        if self.icon_work.report.is_some() {
            return;
        }
        if let Some(j) = self.icon_work.job.and_then(|id| self.jobs.iter().find(|j| j.id == id)) {
            j.cancel.store(true, Ordering::Relaxed);
            self.icon_work.yielded = true;
        }
    }

    /// Réglages > Ressources appliqués, et mémoire surveillée : au-delà du
    /// maximum réglé, les traitements en cours sont arrêtés (l'enregistrement
    /// d'une affaire va à son terme), et le journal le dit.
    fn watch_resources(&mut self) {
        oexplore_engine::limits::set_threads(self.settings.threads);
        oexplore_engine::limits::set_memory_limit(self.settings.memory_limit());
        let Some((used, limit)) = oexplore_engine::limits::over_limit() else { return };
        let mut stopped = Vec::new();
        for j in &self.jobs {
            if j.kind != JobKind::AffaireSave && !j.cancel.load(Ordering::Relaxed) {
                j.cancel.store(true, Ordering::Relaxed);
                stopped.push(j.label());
            }
        }
        for label in stopped {
            self.log(trf!(
                "ATTENTION : « {label} » arrêté : OExplore occupe {} de mémoire, au-delà du maximum réglé ({}). \
                 Relevez la limite (Réglages > Paramètres > Ressources) ou fermez des onglets avant de relancer.", "WARNING: “{label}” stopped: OExplore uses {} of memory, beyond the set maximum ({}). Raise the limit (Settings > Preferences > Resources) or close some tabs before restarting.",
                fmt_size(used),
                fmt_size(limit)
            ));
            self.show_log = true;
        }
    }

    /// Titre de la fenêtre : numéros de l'affaire, sinon chemin de la preuve
    /// ouverte (le dossier demandé, pour un dossier lu en bas niveau).
    fn titrer(&mut self, ctx: &egui::Context) {
        let chemin = self.sh.ev.as_ref().map(|ev| ev.focus.as_ref().map_or(&ev.path, |f| &f.path).display().to_string());
        let titre = crate::titre::fenetre(self.affaire_numeros.as_ref(), chemin.as_deref());
        if titre != self.titre {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(titre.clone()));
            self.titre = titre;
        }
    }

    /// Une seule preuve à la fois : tant qu'une image, un disque ou un dossier
    /// est ouvert (ou en cours d'ouverture), rien d'autre ne peut l'être.
    fn can_open(&self) -> bool {
        self.sh.ev.is_none() && !self.busy(JobKind::Open) && !self.busy(JobKind::AffaireLoad)
    }

    /// Applique un fuseau horaire à la preuve ouverte (`None` : le retire), et le
    /// note au journal. Un nom inconnu de la base intégrée n'est pas appliqué.
    fn set_fuseau(&mut self, fuseau: Option<Fuseau>, origine: Origine) {
        let Some(ev) = self.sh.ev.clone() else { return };
        let fuseau = match fuseau {
            Some(f) => match f.verifie() {
                Some(v) => Some(v),
                None => {
                    let garde = self.fuseau_preuve.as_ref().map_or_else(|| tr!("aucun fuseau", "no time zone").to_string(), |x| trf!("le fuseau {}", "the time zone {}", x.0.nom()));
                    self.log(trf!(
                        "ATTENTION : fuseau horaire {} inconnu de la base IANA intégrée à OExplore ({}) : non appliqué ; {} garde {garde}.", "WARNING: time zone {} unknown to the IANA database built into OExplore ({}): not applied; {} keeps {garde}.",
                        f.nom(),
                        crate::dates::version_base(),
                        ev.path.display()
                    ));
                    self.show_log = true;
                    return;
                }
            },
            None => None,
        };
        if self.fuseau_preuve.as_ref().map(|x| &x.0) == fuseau.as_ref() {
            return;
        }
        let avant = self.fuseau_preuve.as_ref().map(|x| x.0.nom());
        self.fuseau_preuve = fuseau.map(|f| (f, origine));
        self.sh.horloge = Horloge::new(self.fuseau_preuve.as_ref().map(|x| &x.0));
        self.place_cache = None;
        let quoi = ev.path.display();
        match (&self.fuseau_preuve, avant) {
            (Some((f, o)), avant) => self.log(trf!(
                "Fuseau horaire de {quoi} : {}, {}{} (base IANA {}). {}", "Time zone of {quoi}: {}, {}{} (IANA database {}). {}",
                f.nom(),
                o.texte(),
                avant.map_or_else(String::new, |a| trf!(", à la place de {a}", ", instead of {a}")),
                crate::dates::version_base(),
                self.sh.horloge.effet()
            )),
            (None, Some(a)) => self.log(trf!("Fuseau horaire {a} retiré de {quoi} : dates en UTC.", "Time zone {a} removed from {quoi}: dates in UTC.")),
            (None, None) => {}
        }
    }

    /// Fuseau horaire enregistré avec l'affaire : rétabli sur la preuve.
    fn restore_fuseau(&mut self, h: affaire::Horodatage) {
        let actuel = self.fuseau_preuve.as_ref().map(|x| x.0.clone());
        if h.fuseau == actuel {
            let quoi = h.fuseau.as_ref().map_or_else(|| tr!("aucun fuseau", "no time zone").to_string(), |f| trf!("fuseau {}", "time zone {}", f.nom()));
            self.log(trf!("Affaire : {quoi}, comme à l'ouverture de la preuve.", "Case: {quoi}, as when the evidence was opened."));
            if let Some(x) = self.fuseau_preuve.as_mut() {
                x.1 = Origine::Affaire;
            }
        } else {
            self.set_fuseau(h.fuseau.clone(), Origine::Affaire);
            if let (Some(avant), true) = (actuel, self.fuseau_preuve.as_ref().map(|x| &x.0) == h.fuseau.as_ref()) {
                self.log(trf!("Affaire : son fuseau remplace {} appliqué à l'ouverture (Réglages > Paramètres > Horodatage).", "Case: its time zone replaces {} applied on opening (Settings > Preferences > Timestamps).", avant.nom()));
            }
        }
        let base = crate::dates::version_base();
        if h.fuseau.as_ref().is_some_and(|f| matches!(f, Fuseau::Iana(_))) && !h.base.is_empty() && h.base != base {
            self.log(trf!(
                "Affaire enregistrée avec la base des fuseaux IANA {}, celle-ci est la {base} : les règles d'un fuseau peuvent y avoir changé, ce qui changerait l'heure montrée de certaines dates.", "Case saved with IANA time zone database {}, this one is {base}: a time zone's rules may have changed in it, which would change the time shown for some dates.",
                h.base
            ));
        }
    }

    /// À chaque image : un changement du fuseau choisi, ou la case « Appliquer
    /// automatiquement » cochée, s'applique à la preuve ouverte quand la case l'est.
    fn sync_fuseau(&mut self) {
        // Format des dates changé (onglet Horodatage) : réglé pour tout ce qui
        // est montré ensuite ; l'horloge refaite, les listes et les vues le sont.
        let mut refaire = false;
        if self.format_vu.as_deref() != Some(self.settings.format_dates.as_str()) {
            let premier = self.format_vu.is_none();
            let f = oexplore_engine::format_dates::FormatDate::lire(&self.settings.format_dates).unwrap_or_default();
            oexplore_engine::format_dates::regler(f.clone());
            self.format_vu = Some(self.settings.format_dates.clone());
            refaire = true;
            if !premier {
                self.log(trf!(
                    "Format des dates : {} (le 15 mars 2024 à 14:30:07 s'écrit {}). Les détails déjà relevés à l'ouverture ou par un traitement (paramètres des volumes, détails des éléments de navigation web, propriétés des documents) gardent l'écriture d'alors jusqu'à leur prochaine lecture.", "Date format: {} (15 March 2024 at 14:30:07 is written {}). Details already read on opening or by a task (volume parameters, web browsing artifact details, document properties) keep the former writing until they are next read.",
                    f.motif_affiche(),
                    f.ecrire(crate::settings::EXEMPLE.secs)
                ));
            }
        }
        let vu = (self.settings.fuseau.clone(), self.settings.fuseau_auto);
        if self.fuseau_vu.as_ref() != Some(&vu) {
            let premier = self.fuseau_vu.is_none();
            let autre_fuseau = self.fuseau_vu.as_ref().is_some_and(|(f, _)| *f != self.settings.fuseau);
            self.fuseau_vu = Some(vu);
            // Les heures du journal suivent le fuseau choisi, preuve ouverte ou non.
            if autre_fuseau {
                refaire = true;
                let h = crate::journal::journal_horloge(&self.settings.fuseau);
                self.log(trf!(
                    "Journal : heures à l'heure du fuseau {} (Réglages > Paramètres > Horodatage), toutes lignes comprises ; {}.", "Log: times in time zone {} (Settings > Preferences > Timestamps), all lines included; {}.",
                    self.settings.fuseau.nom(),
                    if h.entete() == "UTC" { tr!("en UTC, sans décalage", "in UTC, without offset") } else { tr!("chacune suivie de son décalage par rapport à l'UTC", "each followed by its offset from UTC") }
                ));
            }
            if !premier && self.settings.fuseau_auto && self.sh.ev.is_some() {
                self.set_fuseau(Some(self.settings.fuseau.clone()), Origine::Reglage);
            }
        }
        if refaire {
            self.journal_horloge = crate::journal::journal_horloge(&self.settings.fuseau);
        }
        let fuseau = self.fuseau_preuve.as_ref().map(|x| &x.0);
        if refaire || self.sh.horloge.fuseau() != fuseau {
            self.sh.horloge = Horloge::new(fuseau);
            self.place_cache = None;
        }
    }

    /// Libellé du menu de fermeture, selon ce qui est ouvert.
    fn close_label(&self) -> &'static str {
        match &self.sh.ev {
            Some(ev) if ev.is_logical() || ev.focus.is_some() => tr!("Fermer le dossier", "Close folder"),
            Some(ev) if ev.is_live() => tr!("Fermer le disque", "Close disk"),
            _ => tr!("Fermer l'image", "Close image"),
        }
    }

    fn open_image(&mut self, path: PathBuf) {
        self.open_with(path, false);
    }

    /// `logical` : le dossier est lu fichier par fichier à travers le système.
    fn open_with(&mut self, path: PathBuf, logical: bool) {
        if !self.can_open() {
            self.log(trf!("{} ignoré : fermez d'abord ce qui est ouvert.", "{} ignored: first close what is open.", path.display()));
            return;
        }
        if logical && self.settings.warn_logical {
            self.logical_ask = Some((path, false));
            return;
        }
        self.open_now(path, logical);
    }

    /// Ouvre la preuve, une fois les contrôles faits (`open_with`).
    fn open_now(&mut self, path: PathBuf, logical: bool) {
        self.close_image();
        let how = if logical { tr!("en mode logique, lecture seule", "in logical mode, read-only") } else { tr!("lecture seule", "read-only") };
        self.log(trf!("Ouverture de {} ({how}).", "Opening {} ({how}).", path.display()));
        let job = self.new_job(JobKind::Open, tr!("Ouverture de l'image", "Opening the image"));
        self.opening = Some(job.id);
        jobs::spawn_open(self.sh.bus.clone(), job, path, logical);
    }

    /// Ouvre un fichier de la preuve avec le logiciel par défaut du système, à
    /// partir d'une copie temporaire en lecture seule. Un programme, un script
    /// ou un installateur serait lancé : confirmation d'abord (`open_ask_window`).
    fn open_external(&mut self, key: Key, confirmed: bool) {
        let Some(ev) = self.sh.ev.clone() else { return };
        let Some(vol) = ev.volumes.get(key.0 as usize).filter(|v| (key.1 as usize) < v.catalog.nodes.len()) else { return };
        if vol.node(key.1).is_dir {
            return;
        }
        if !confirmed && ouvrir::risky(&ouvrir::copy_name(&vol.node(key.1).name)) {
            self.open_ask = Some(key);
            return;
        }
        if confirmed {
            self.log(trf!(
                "Ouverture avec le logiciel par défaut confirmée malgré l'avertissement (programme, script ou document actif) : {}{}.", "Opening with the default application confirmed despite the warning (program, script or active document): {}{}.",
                vol.short_place(),
                vol.catalog.path(key.1)
            ));
        }
        ouvrir::spawn(self.sh.bus.clone(), ev, key);
    }

    /// Confirmation avant d'ouvrir avec le logiciel par défaut un programme, un
    /// script, un raccourci, un installateur, une image disque ou un document
    /// actif (page web, image SVG, carnet OneNote…).
    fn open_ask_window(&mut self, ctx: &egui::Context) {
        let Some(key) = self.open_ask else { return };
        let Some(ev) = self.sh.ev.clone() else {
            self.open_ask = None;
            return;
        };
        let Some(vol) = ev.volumes.get(key.0 as usize).filter(|v| (key.1 as usize) < v.catalog.nodes.len()) else {
            self.open_ask = None;
            return;
        };
        let place = format!("{}{}", vol.short_place(), vol.catalog.path(key.1));
        let (mut go, mut cancel, mut open) = (false, false, true);
        egui::Window::new(tr!("Ouvrir un fichier qui peut agir sur le poste ?", "Open a file that can act on this computer?"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(500.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(RichText::new(&place).monospace());
                ui.add_space(6.0);
                // Torrent, collection eMule : un logiciel de partage le mettrait en téléchargement et en partage.
                if ouvrir::pair_a_pair(&place) {
                    ui.add(
                        egui::Label::new(tr!(
                            "Ce fichier est un torrent, une collection eMule ou un lien de partage. L'ouvrir avec le logiciel par défaut le confierait à un client \
                             de partage pair à pair (uTorrent, qBittorrent, eMule…), qui se mettrait à télécharger et à partager son contenu : le poste d'examen \
                             rejoindrait les autres pairs, son adresse IP leur serait visible, et des données pourraient être diffusées depuis ce poste. \
                             L'onglet Fichier d'OExplore en montre tout le contenu sans rien contacter.",
                            "This file is a torrent, an eMule collection or a sharing link. Opening it with the default application would hand it to a peer-to-peer \
                             sharing client (uTorrent, qBittorrent, eMule…), which would start downloading and sharing its content: the examination workstation would \
                             join the other peers, its IP address would be visible to them, and data could be distributed from this computer. OExplore's File tab \
                             shows all its content without contacting anything."
                        ))
                        .wrap(),
                    );
                } else {
                ui.add(
                    egui::Label::new(
                        tr!("Ce fichier est un programme, un script, un raccourci, un installateur, une image disque, ou un document actif \
                         (page web, image SVG, carnet OneNote, requête Excel, certificat). L'ouvrir avec le logiciel par défaut le lancerait, \
                         l'installerait, le monterait ou exécuterait le code qu'il contient, sur cet ordinateur, avec vos droits et hors du \
                         confinement d'OExplore : un logiciel malveillant tiré de la preuve agirait sur le poste d'examen. Il peut aussi \
                         joindre Internet et prévenir son auteur que le fichier est examiné.", "This file is a program, a script, a shortcut, an installer, a disk image, or an active document (web page, SVG image, OneNote notebook, Excel query, certificate). Opening it with the default application would run it, install it, mount it or execute the code it contains, on this computer, with your rights and outside OExplore's confinement: malware taken from the evidence would act on the examination workstation. It may also reach the Internet and warn its author that the file is being examined."),
                    )
                    .wrap(),
                );
                }
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(tr!("Pour l'examiner sans risque : vue hexadécimale, ou export vers une machine d'analyse isolée et hors ligne.", "To examine it safely: hexadecimal view, or export to an isolated, offline analysis machine.")).weak()).wrap());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    cancel = ui.button(tr!("Annuler", "Cancel")).clicked();
                    go = ui.button(tr!("Ouvrir quand même", "Open anyway")).clicked();
                });
            });
        if !(go || cancel || !open) {
            return;
        }
        self.open_ask = None;
        if go {
            self.open_external(key, true);
        } else {
            self.log(trf!("Ouverture avec le logiciel par défaut annulée (programme, script ou document actif) : {place}.", "Opening with the default application canceled (program, script or active document): {place}."));
        }
    }

    /// Avertissement avant l'ouverture d'un dossier en mode logique : son
    /// parcours par le système peut mettre à jour des dates d'accès.
    fn logical_window(&mut self, ctx: &egui::Context) {
        let Some((path, hide)) = &mut self.logical_ask else { return };
        let (mut go, mut cancel, mut open) = (false, false, true);
        egui::Window::new(tr!("Mode logique : dates d'accès", "Logical mode: access dates"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(500.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(RichText::new(path.display().to_string()).monospace());
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        tr!("En mode logique, OExplore lit ce dossier à travers le système d'exploitation, comme n'importe quel programme. \
                         Rien n'est écrit, mais le parcours peut mettre à jour des dates de dernier accès sur le support :", "In logical mode, OExplore reads this folder through the operating system, like any other program. Nothing is written, but browsing may update last-access dates on the medium:"),
                    )
                    .wrap(),
                );
                ui.label(tr!("• celles des dossiers parcourus, quel que soit le système ;", "• those of the folders browsed, whatever the system;"));
                ui.label(tr!("• celles des fichiers lus, sous Windows et macOS (sous Linux, OExplore l'évite quand le système le permet).", "• those of the files read, on Windows and macOS (on Linux, OExplore avoids it when the system allows)."));
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        tr!("Les dates affichées par OExplore sont relevées avant toute lecture. Pour une preuve, travaillez sur une image, \
                         ou montez le support en lecture seule (sous Linux : ro,noatime) avant de l'ouvrir ici. \
                         OExplore refuse d'écrire dans le dossier examiné.", "The dates shown by OExplore are read before any reading. For evidence, work on an image, or mount the medium read-only (on Linux: ro,noatime) before opening it here. OExplore refuses to write into the examined folder."),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.checkbox(hide, tr!("Ne plus afficher cet avertissement", "Do not show this warning again")).on_hover_text(tr!("Réglages > Paramètres > Examen pour le rétablir", "Settings > Preferences > Examination to restore it"));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    go = ui.button(tr!("Ouvrir quand même", "Open anyway")).clicked();
                    cancel = ui.button(tr!("Annuler", "Cancel")).clicked();
                });
            });
        if !(go || cancel || !open) {
            return;
        }
        let Some((path, hide)) = self.logical_ask.take() else { return };
        if hide {
            self.settings.warn_logical = false;
            self.log(tr!("Avertissement du mode logique désactivé (Réglages > Paramètres > Examen pour le rétablir).", "Logical mode warning disabled (Settings > Preferences > Examination to restore it)."));
        }
        if go {
            self.log(trf!("Mode logique : ouverture confirmée de {} malgré l'avertissement sur les dates d'accès.", "Logical mode: opening of {} confirmed despite the warning about access dates.", path.display()));
            self.open_now(path, true);
        } else {
            self.log(trf!("Ouverture de {} en mode logique annulée.", "Opening of {} in logical mode canceled.", path.display()));
            self.pending_affaire = None;
            self.affaire_path = None;
        }
    }

    /// Dossier du poste à lire à travers le système : seule voie pour un volume chiffré déverrouillé.
    fn pick_logical(&mut self) {
        if !self.can_open() {
            return;
        }
        if let Some(p) = rfd::FileDialog::new().set_title(tr!("Dossier à lire en mode logique (par le système)", "Folder to read in logical mode (through the system)")).pick_folder() {
            self.open_with(p, true);
        }
    }

    fn close_image(&mut self) {
        for j in &self.jobs {
            j.cancel.store(true, Ordering::Relaxed);
        }
        // Nouvelle génération de preuve : ce que les traitements arrêtés, les
        // aperçus et les vignettes de la preuve fermée enverront encore (ils
        // finissent le fichier en cours, puis rendent ce qu'ils ont) sera
        // écarté à son arrivée (`receive`), au lieu d'être posé sur les
        // éléments de même clé de la preuve suivante.
        self.sh.bus.preuve += 1;
        if let Some(ev) = &self.sh.ev {
            let path = ev.path.display().to_string();
            self.log(trf!("Fermeture de {path}.", "Closing {path}."));
        }
        // Plus rien de la preuve n'est servi au lecteur, même externe.
        if let Some(m) = &self.sh.media {
            m.clear();
        }
        self.sh.tags.clear();
        self.sh.tag_names.clear();
        self.balise_add.open = false;
        self.balise_manage.open = false;
        self.rapport.open = false;
        if let Some(chain) = self.auto.take() {
            self.log(trf!("Traitements automatiques abandonnés à la fermeture de la preuve, {}.", "Automatic processing abandoned when the evidence was closed, {}.", chain.status()));
        }
        self.runs = affaire::Runs::default();
        self.run_jobs.clear();
        self.affaire_pending = affaire::Items::default();
        self.affaire_job = None;
        self.affaire_numeros = None;
        self.affaire_numeros_lus = None;
        self.affaire_fenetre = None;
        self.affaire_retry = false;
        self.affaire_path = None;
        self.browser_reports.clear();
        self.os_reports.clear();
        self.os_debut.clear();
        self.nav_debut.clear();
        self.children_last = None;
        self.unverified.clear();
        self.unverified_version += 1;
        self.crc_running.clear();
        self.crc_window.open = false;
        self.sh.crc_waiting = 0;
        self.os_installs = None;
        self.opening = None;
        self.fuseau_preuve = None;
        self.affaire_horodatage = None;
        self.sh.horloge = Horloge::new(None);
        self.bases_volumes = None;
        self.dock = DockState::new(Vec::new());
        self.sh.ev = None;
        self.sh.meta.clear();
        self.sh.thumbs.clear(self.sh.bus.preuve);
        self.sh.inspect = None;
        self.place_cache = None;
        self.sh.active_tab = None;
        self.sh.hashes.clear();
        self.sh.exif.clear();
        self.sh.exif_requested.clear();
        self.sh.contenu.vider();
        self.extraits = None;
        self.texte_fenetre = None;
        self.index_dialog.open = false;
        self.avant_auto = None;
        self.reports.clear();
        self.image_hash = None;
        self.integrity = None;
        self.error = None;
        self.unlock = UnlockDialog::default();
        // Les mots de passe restent ceux de la session ; les archives qui en attendaient étaient de cette preuve.
        self.archives_verrouillees.clear();
        self.archives_scellees.clear();
        self.preview.reset();
        self.mail_preview.reset();
        self.nav_preview.reset();
        self.icon_work = IconWork::default();
    }

    fn pick_image(&mut self) {
        if !self.can_open() {
            return;
        }
        let picked = rfd::FileDialog::new()
            .set_title(tr!("Ouvrir une image disque", "Open a disk image"))
            .add_filter(tr!("Images disque", "Disk images"), &["dd", "raw", "img", "bin", "001", "aa", "E01", "e01", "Ex01", "aff4", "AFF4", "af4", "iso", "dmg", "vhd", "vhdx", "vmdk", "qcow2", "qcow"])
            .add_filter(tr!("Tous les fichiers", "All files"), &["*"])
            .pick_file();
        if let Some(p) = picked {
            self.open_image(p);
        }
    }

    /// Dossier du poste à lire en bas niveau : le moteur ouvre le volume qui le porte.
    fn pick_folder(&mut self) {
        if !self.can_open() {
            return;
        }
        if let Some(p) = rfd::FileDialog::new().set_title(tr!("Dossier à lire sous le système de fichiers", "Folder to read below the file system")).pick_folder() {
            self.open_image(p);
        }
    }

    /// Ligne du menu Analyse : le dernier traitement de cette sorte, avec l'horodatage de son lancement.
    /// `held` : lancement dont le résultat est gardé (`None` : aucun résultat à ouvrir). Vrai si elle est cliquée.
    fn analysis_item(&self, ui: &mut egui::Ui, name: &str, kind: RunKind, held: Option<&str>) -> bool {
        let run = self.runs.get(kind);
        // Un lancement récent qui n'a rien produit (arrêté, sans résultat) laisse le résultat précédent en place :
        // la ligne porte alors l'horodatage de celui-là, le seul qui s'ouvre.
        let shown = held.or(run.map(|r| r.debut.as_str()));
        let label = match shown {
            Some(d) => trf!("{name} · lancée le {}", "{name} · started on {}", when(d)),
            None => trf!("{name} · aucune analyse lancée", "{name} · no analysis started"),
        };
        let mut tip = String::new();
        if let Some(r) = run {
            tip = format!("{} · {}", r.portee, r.etat);
            if !r.details.is_empty() {
                tip = format!("{tip}\n{}", r.details);
            }
            if let Some(f) = &r.fin {
                tip = trf!("{tip}\nTerminé le {}", "{tip}\nFinished on {}", when(f));
            }
            if held.is_some_and(|h| h != r.debut) {
                tip = trf!("Dernier lancement : {} (sans résultat).\n{tip}\nLe résultat ouvert est celui du lancement précédent.", "Last run: {} (no result).\n{tip}\nThe result opened is that of the previous run.", when(&r.debut));
            }
        }
        let off = match run {
            None => tr!("Rien n'a encore été lancé sur cette preuve (menu Traitements).", "Nothing has been started on this evidence yet (Processing menu).").to_string(),
            Some(r) if r.fin.is_none() => trf!("{tip}\nLe traitement est en cours : son résultat s'ouvrira à son arrivée.", "{tip}\nThe task is running: its result will open when it arrives."),
            Some(_) => trf!("{tip}\nCe traitement n'a produit aucun résultat à afficher.", "{tip}\nThis task produced no result to show."),
        };
        ui.add_enabled(held.is_some(), egui::Button::new(label)).on_hover_text(tip).on_disabled_hover_text(off).clicked()
    }

    /// Retire des onglets ceux dont la cible répond `oui`.
    fn drop_tabs(&mut self, oui: impl Fn(&Target) -> bool) -> usize {
        let mut gone: Vec<u64> = Vec::new();
        self.dock.retain_tabs(|t| {
            if oui(&t.target) {
                gone.push(t.id);
                false
            } else {
                true
            }
        });
        if self.sh.active_tab.is_some_and(|a| gone.contains(&a)) {
            self.sh.active_tab = None;
        }
        gone.len()
    }

    /// Montre l'onglet de cette cible s'il est ouvert, sinon l'ouvre.
    fn focus_or_push(&mut self, target: Target) {
        match self.dock.find_tab_from(|t| t.target == target) {
            Some(path) => {
                self.dock.set_active_tab(path);
                self.dock.set_focused_node_and_surface((path.0, path.1));
                self.sh.active_tab = self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| t.target == target).map(|t| t.id);
            }
            None => self.push_tab(target),
        }
    }

    /// Un nouveau traitement de cette catégorie remplace le précédent : au premier
    /// rapport de ce lancement, les rapports du lancement d'avant et leurs onglets sont retirés.
    fn keep_last_results(&mut self, kind: RunKind) {
        let debut = self.runs.get(kind).map(|r| r.debut.clone()).unwrap_or_default();
        match kind {
            RunKind::Os if self.os_debut != debut => {
                let old = std::mem::take(&mut self.os_reports);
                self.os_debut = debut;
                self.drop_tabs(|t| matches!(t, Target::Os(r) if old.iter().any(|o| Arc::ptr_eq(o, r))));
            }
            RunKind::Browser if self.nav_debut != debut => {
                let old = std::mem::take(&mut self.browser_reports);
                self.nav_debut = debut;
                self.drop_tabs(|t| matches!(t, Target::Browser(r) if old.iter().any(|o| Arc::ptr_eq(o, r))));
            }
            _ => {}
        }
    }

    /// Le bilan de l'extraction remplace le précédent ; son onglet s'ouvre si l'extraction
    /// a été demandée par la fenêtre, ou si le bilan d'avant était affiché.
    fn keep_last_children(&mut self, report: Arc<ChildrenReport>, open: bool) {
        let had = self.drop_tabs(|t| matches!(t, Target::Children(_))) > 0;
        self.children_last = Some(report.clone());
        if open || had {
            self.push_tab(Target::Children(report));
        }
    }

    /// Réglages de l'extraction du dernier lancement, en toutes lettres.
    fn expand_details(&self) -> String {
        let d = self.runs.get(RunKind::Expand).map(|r| r.details.clone()).unwrap_or_default();
        if d.ends_with('.') || d.is_empty() {
            d
        } else {
            format!("{d}.")
        }
    }

    /// Ajoute des entrées d'archive à vérifier ; celles déjà connues gardent leur verdict.
    fn merge_unverified(&mut self, list: &[oexplore_engine::container::Unverified]) {
        if !list.is_empty() {
            let mut known: HashSet<Key> = self.unverified.iter().map(|e| e.key).collect();
            for u in list {
                let key: Key = (u.vol as u16, u.node);
                if known.insert(key) {
                    self.unverified.push(CrcEntry { key, size: u.size, crc: u.pending.crc, why: u.pending.why, state: CrcState::Waiting });
                }
            }
            self.unverified_version += 1;
        }
        self.sh.crc_waiting = self.unverified.iter().filter(|e| e.pending()).count();
    }

    /// Lance la vérification du CRC-32 de ces entrées d'archive.
    fn start_crc(&mut self, keys: Vec<Key>) {
        let Some(ev) = self.sh.ev.clone() else { return };
        if !self.may_start(tr!("Vérification des CRC-32", "CRC-32 verification")) {
            return;
        }
        if let Some(what) = self.replacing() {
            self.log(trf!("Vérification des CRC-32 : attendez la fin de {what}.", "CRC-32 verification: wait for {what} to finish."));
            self.show_log = true;
            return;
        }
        let wanted: HashSet<Key> = keys.into_iter().collect();
        let items: Vec<(Key, u32)> = self.unverified.iter().filter(|e| e.pending() && wanted.contains(&e.key)).map(|e| (e.key, e.crc)).collect();
        if items.is_empty() {
            return;
        }
        let bytes: u64 = self.unverified.iter().filter(|e| wanted.contains(&e.key) && e.pending()).map(|e| e.size).sum();
        self.log(trf!("Vérification du CRC-32 de {} entrée(s) d'archive ({}) : chacune est décodée entièrement, la preuve n'est pas modifiée.", "Verifying the CRC-32 of {} archive entry(ies) ({}): each one is fully decoded, the evidence is not modified.", items.len(), fmt_size(bytes)));
        self.show_log = true;
        let job = self.new_job(JobKind::Crc, tr!("Vérification des CRC-32 des entrées d'archive", "Verification of archive entry CRC-32s"));
        self.crc_running = items.iter().map(|i| i.0).collect();
        jobs::spawn_crc(self.sh.bus.clone(), job, ev, items);
    }

    /// Verdicts des CRC-32 vérifiés : l'état de chaque entrée, et la preuve où les altérées sont marquées.
    fn crc_done(&mut self, base: Arc<Evidence>, ev: Option<Arc<Evidence>>, results: Vec<(Key, Option<bool>)>) {
        self.crc_running.clear();
        if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
            self.log(tr!("Vérification des CRC-32 terminée après un changement de la preuve affichée : résultats écartés, relancez-la.", "CRC-32 verification finished after the displayed evidence changed: results discarded, run it again."));
            return;
        }
        let at: HashMap<Key, usize> = self.unverified.iter().enumerate().map(|(i, e)| (e.key, i)).collect();
        let (mut ok, mut bad, mut failed) = (0usize, Vec::new(), 0usize);
        for (key, verdict) in &results {
            let Some(&i) = at.get(key) else { continue };
            self.unverified[i].state = match verdict {
                Some(true) => {
                    ok += 1;
                    CrcState::Ok
                }
                Some(false) => {
                    bad.push(*key);
                    CrcState::Bad
                }
                None => {
                    failed += 1;
                    CrcState::Failed
                }
            };
        }
        self.unverified_version += 1;
        self.sh.crc_waiting = self.unverified.iter().filter(|e| e.pending()).count();
        if let Some(ev) = ev {
            self.sh.ev = Some(ev);
            self.sh.meta_version += 1;
        }
        let places: Vec<String> = bad
            .iter()
            .filter_map(|k| self.sh.ev.as_ref().and_then(|e| e.volumes.get(k.0 as usize)).map(|v| format!("{}{}", v.short_place(), v.catalog.path(k.1))))
            .collect();
        let text = trf!(
            "Vérification des CRC-32 : {ok} conforme(s), {} ALTÉRÉE(S), {failed} non lue(s) ou interrompue(s) ; {} entrée(s) restent à vérifier.", "CRC-32 verification: {ok} valid, {} ALTERED, {failed} not read or interrupted; {} entry(ies) still to verify.",
            bad.len(),
            self.sh.crc_waiting
        );
        if bad.is_empty() {
            self.log(text);
        } else {
            self.log(trf!("ATTENTION : {text} Marquées « somme de contrôle fausse » : {}.", "WARNING: {text} Marked “wrong checksum”: {}.", places.iter().take(10).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; "))));
        }
        self.show_log = true;
    }

    /// Fenêtre « Entrées non traitées ».
    fn crc_window_ui(&mut self, ctx: &egui::Context) {
        let pal = self.sh.pal;
        let busy = self.busy(JobKind::Crc);
        let input = CrcInput { entries: &self.unverified, version: self.unverified_version, running: &self.crc_running, ev: self.sh.ev.as_deref(), busy };
        let action = self.crc_window.ui(ctx, input, &pal);
        match action {
            CrcAction::Verify(keys) => self.start_crc(keys),
            CrcAction::Open(k) => self.push_tab(Target::File(k.0, k.1)),
            CrcAction::None => {}
        }
    }

    /// Ouvre l'onglet du dernier traitement de cette catégorie.
    fn open_last(&mut self, kind: RunKind) {
        match kind {
            RunKind::Os => {
                for r in self.os_reports.clone() {
                    self.focus_or_push(Target::Os(r));
                }
            }
            RunKind::Browser => {
                for r in self.browser_reports.clone() {
                    self.focus_or_push(Target::Browser(r));
                }
            }
            RunKind::Expand => {
                if let Some(r) = self.children_last.clone() {
                    self.focus_or_push(Target::Children(r));
                }
            }
            _ => {}
        }
    }

    fn push_tab(&mut self, target: Target) {
        let tab = Tab::new(self.next_id, target);
        self.sh.active_tab = Some(tab.id);
        self.next_id += 1;
        self.dock.push_to_focused_leaf(tab);
    }

    /// Note le début d'un traitement : il devient le dernier de sa catégorie.
    fn run_started(&mut self, kind: RunKind, job: u64, portee: String, details: String) {
        *self.runs.slot(kind) = Some(affaire::Run { debut: crate::journal::now_iso(), fin: None, portee, details, etat: affaire::running().into(), job });
        self.run_jobs.insert(job, kind);
    }

    /// Traitement fait sur-le-champ, sans fil d'arrière-plan (balises, empreintes déjà connues).
    fn run_instant(&mut self, kind: RunKind, portee: String, details: String) {
        let now = crate::journal::now_iso();
        *self.runs.slot(kind) = Some(affaire::Run { debut: now.clone(), fin: Some(now), portee, details, etat: affaire::done().into(), job: 0 });
    }

    /// Fin d'un traitement suivi : comment il s'est terminé.
    fn run_ended(&mut self, id: u64) {
        let Some(kind) = self.run_jobs.remove(&id) else { return };
        let Some(job) = self.jobs.iter().find(|j| j.id == id) else { return };
        let etat = if job.failed.load(Ordering::Relaxed) {
            affaire::failed()
        } else if job.cancel.load(Ordering::Relaxed) {
            affaire::cancelled()
        } else {
            affaire::done()
        };
        // Un traitement plus récent de la même catégorie a pu le remplacer entre-temps.
        if let Some(run) = self.runs.slot(kind).as_mut().filter(|r| r.job == id) {
            run.fin = Some(crate::journal::now_iso());
            run.etat = etat.into();
        }
    }

    fn start_idents(&mut self) -> Started {
        let portee = self.scope_label(Scope::Image);
        self.start_idents_on(None, portee)
    }

    /// `only` : ces fichiers seulement, sinon toute l'image. `portee` : sur
    /// quoi porte le traitement, tel qu'il est noté au journal et dans l'affaire.
    fn start_idents_on(&mut self, only: Option<Vec<Key>>, portee: String) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        self.show_log = true;
        if !self.may_start(tr!("Identification des types par signature", "File type identification by signature")) {
            return Started::Refused;
        }
        let details = match &only {
            None => {
                self.log(trf!("Identification des types par signature lancée sur {portee} : lecture des 4 premiers Kio de chaque fichier ; la preuve est lue, jamais modifiée.", "File type identification by signature started on {portee}: reading the first 4 KiB of each file; the evidence is read, never modified."));
                String::new()
            }
            Some(keys) => {
                self.log(trf!(
                    "Identification des types par signature lancée sur {} fichier(s) ({portee}) : lecture des 4 premiers Kio de chacun ; la preuve est lue, jamais modifiée.", "File type identification by signature started on {} file(s) ({portee}): reading the first 4 KiB of each; the evidence is read, never modified.",
                    keys.len()
                ));
                trf!("{} fichier(s)", "{} file(s)", keys.len())
            }
        };
        let job = self.new_job(JobKind::Idents, tr!("Identification des types par signature", "File type identification by signature"));
        let id = job.id;
        self.run_started(RunKind::Signatures, job.id, portee, details);
        jobs::spawn_idents(self.sh.bus.clone(), job, ev, only);
        Started::Job(id)
    }

    /// Menu Traitements > « Identifier les types par signature » > « Sur : … ».
    fn start_idents_scope(&mut self, scope: Scope) {
        if scope == Scope::Image {
            self.start_idents();
            return;
        }
        let (items, label) = self.scope(scope);
        if items.is_empty() {
            self.log(trf!("Identification des types par signature : rien à traiter ({label}).", "File type identification by signature: nothing to process ({label})."));
            self.show_log = true;
        } else {
            self.start_idents_on(Some(items), label);
        }
    }

    /// Traitement en cours qui remplacera la preuve affichée (carving,
    /// extraction des objets enfants, déverrouillage) : un second, lancé sur la
    /// même base, verrait son résultat écarté. On les fait donc attendre.
    fn replacing(&self) -> Option<&'static str> {
        if self.busy(JobKind::Carve) {
            Some(tr!("un carving", "a carving"))
        } else if self.busy(JobKind::Expand) {
            Some(tr!("une extraction d'objets enfants", "a child object extraction"))
        } else if self.busy(JobKind::Crc) {
            Some(tr!("une vérification de CRC-32", "a CRC-32 verification"))
        } else if self.busy(JobKind::Unlock) {
            Some(tr!("un déverrouillage", "an unlocking"))
        } else if self.affaire_job.is_some() {
            Some(tr!("le rattachement des résultats de l'affaire", "the attachment of the case's results"))
        } else {
            None
        }
    }

    /// Options d'extraction communes : contrôle des CRC (Réglages) et mots de
    /// passe des archives chiffrées (session).
    fn expand_base(&self) -> container::Options {
        container::Options { crc: self.settings.crc_policy(), passwords: self.sh.passwords.clone(), ..Default::default() }
    }

    /// Extrait les objets enfants des fichiers conteneurs demandés.
    /// `portee` : sur quoi porte le traitement, tel qu'il est noté dans l'affaire.
    fn start_expand(&mut self, keys: Vec<Key>, documents: bool, recursive: bool, open: Option<Key>, portee: String) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        if !self.may_start(if open.is_some() { tr!("Ouverture du conteneur", "Opening the container") } else { tr!("Extraction des objets enfants", "Child object extraction") }) {
            return Started::Refused;
        }
        if let Some(what) = self.replacing() {
            self.log(trf!("Extraction des objets enfants : attendez la fin de {what}, qui remplacera la preuve affichée.", "Child object extraction: wait for {what} to finish, which will replace the displayed evidence."));
            self.show_log = true;
            return Started::Refused;
        }
        if keys.is_empty() {
            self.log(tr!("Extraction des objets enfants : aucun fichier.", "Child object extraction: no file."));
            self.show_log = true;
            return Started::Nothing;
        }
        if open.is_none() {
            self.log(trf!(
                "Extraction des objets enfants lancée sur {} fichier(s){}{} : la preuve est lue, jamais modifiée.", "Child object extraction started on {} file(s){}{}: the evidence is read, never modified.",
                keys.len(),
                if recursive { tr!(", conteneurs imbriqués compris", ", nested containers included") } else { "" },
                if documents { tr!(", documents compris", ", documents included") } else { tr!(", sans les documents", ", without documents") }
            ));
        }
        let opts = container::Options { recursive, documents, ..self.expand_base() };
        // Le journal montre le fichier en cours, sur une ligne mise à jour.
        self.show_log = true;
        let job = self.new_job(JobKind::Expand, tr!("Extraction des objets enfants", "Child object extraction"));
        self.expand_tab = open.is_none();
        self.expand_previous = open.is_some().then(|| self.runs.get(RunKind::Expand).cloned());
        self.run_started(
            RunKind::Expand,
            job.id,
            portee,
            trf!(
                "{} fichier(s){}{} ; {}", "{} file(s){}{}; {}",
                keys.len(),
                if recursive { tr!(", conteneurs imbriqués compris", ", nested containers included") } else { "" },
                if documents { tr!(", documents compris", ", documents included") } else { tr!(", sans les documents", ", without documents") },
                crc_label(opts.crc)
            ),
        );
        let id = job.id;
        jobs::spawn_expand(self.sh.bus.clone(), job, ev, keys, opts, open);
        Started::Job(id)
    }

    /// Fenêtre « Extraire les objets enfants ».
    fn expand_window(&mut self, ctx: &egui::Context) {
        if !self.expand.open {
            return;
        }
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, self.scope_label(Scope::Image))];
        let (mut open, mut run) = (true, false);
        let d = &mut self.expand;
        egui::Window::new(tr!("Extraire les objets enfants", "Extract child objects")).open(&mut open).collapsible(false).resizable(false).default_width(480.0).show(ctx, |ui| {
            ui.label(
                tr!("Les fichiers conteneurs (archives ZIP, 7-Zip, TAR, gzip, bzip2, XZ, Zstandard, paquets .deb et RPM, images disque ISO et DMG, disques virtuels VHD, VHDX, VMDK, QCOW2 et VDI, disques bruts .dd et .raw (y compris découpés en segments .001, .002…), fichiers OLE, \
                 messages EML et MSG, boîtes mbox) reçoivent leurs objets enfants, rangés sous eux dans l'arborescence. \
                 Les documents sont fouillés aussi, sauf si la case est décochée : images des DOCX, XLSX, PPTX, ODT, DOC, XLS, PPT et RTF, \
                 images et pièces jointes des PDF. \
                 Les bases de données sont fouillées aussi : les fichiers rangés dans les cellules d'une base SQLite (images, PDF, archives…, \
                 journal WAL compris) et les miniatures des caches Windows (thumbcache_*.db, Thumbs.db). \
                 Rien n'est écrit : un objet stocké tel quel pointe sur les octets de la preuve, un objet compressé est décodé à la lecture.", "Container files (ZIP, 7-Zip, TAR, gzip, bzip2, XZ, Zstandard archives, .deb and RPM packages, ISO and DMG disk images, VHD, VHDX, VMDK, QCOW2 and VDI virtual disks, .dd and .raw raw disks (including split into .001, .002… segments), OLE files, EML and MSG messages, mbox mailboxes) receive their child objects, placed under them in the tree. Documents are searched too, unless the box is unchecked: images in DOCX, XLSX, PPTX, ODT, DOC, XLS, PPT and RTF, images and attachments in PDFs. Databases are searched too: files stored in the cells of an SQLite database (images, PDFs, archives…, WAL journal included) and thumbnails from Windows caches (thumbcache_*.db, Thumbs.db). Nothing is written: an object stored as is points to the bytes of the evidence, a compressed object is decoded when read."),
            );
            ui.separator();
            ui.label(tr!("Sur quels fichiers", "On which files"));
            for (scope, label) in &labels {
                ui.radio_value(&mut d.scope, *scope, label);
            }
            ui.separator();
            ui.checkbox(&mut d.recursive, tr!("Conteneurs imbriqués aussi (un ZIP dans un TAR dans un gzip…), à toute profondeur", "Nested containers too (a ZIP in a TAR in a gzip…), at any depth"));
            ui.checkbox(&mut d.documents, tr!("Documents aussi (DOCX, XLSX, PPTX, ODT, DOC, XLS, PPT, RTF, PDF…) : images, pièces jointes, objets incorporés, parties internes, macros", "Documents too (DOCX, XLSX, PPTX, ODT, DOC, XLS, PPT, RTF, PDF…): images, attachments, embedded objects, internal parts, macros"));
            ui.weak(tr!("Ensuite, double-cliquez un conteneur pour le parcourir comme un dossier ; la colonne « Parenté » et son filtre distinguent parents et enfants.", "Then, double-click a container to browse it like a folder; the “Lineage” column and its filter tell parents and children apart."));
            ui.add_space(4.0);
            run = ui.button(tr!("Extraire", "Extract")).clicked();
        });
        if !open {
            self.expand.open = false;
        }
        if run {
            let (items, label) = self.scope(self.expand.scope);
            self.expand.open = false;
            if items.is_empty() {
                self.log(trf!("Extraction des objets enfants : rien à traiter ({label}).", "Child object extraction: nothing to process ({label})."));
                self.show_log = true;
            } else {
                let (documents, recursive) = (self.expand.documents, self.expand.recursive);
                self.start_expand(items, documents, recursive, None, label);
            }
        }
    }

    /// Balaie ces volumes, avec les options de Réglages > Paramètres > Carving.
    fn start_carve(&mut self, volumes: Vec<usize>) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        // Une liste de types vide voudrait dire « tous » pour le moteur.
        if !self.settings.carving.lancable() {
            self.log(tr!("Carving : aucun type n'est coché dans Réglages > Paramètres > Carving.", "Carving: no type is checked in Settings > Preferences > Carving.").to_string());
            self.show_log = true;
            return Started::Refused;
        }
        if !self.may_start("Carving") {
            return Started::Refused;
        }
        if let Some(what) = self.replacing() {
            self.log(trf!("Carving : attendez la fin de {what}, qui remplacera la preuve affichée.", "Carving: wait for {what} to finish, which will replace the displayed evidence."));
            self.show_log = true;
            return Started::Refused;
        }
        // Les volumes d'un conteneur APFS partagent son espace libre : le carving
        // porte sur l'entrée du conteneur, une seule fois.
        let mut targets: Vec<usize> = Vec::new();
        for v in volumes {
            let vol = &ev.volumes[v];
            let target = match &vol.container {
                Some(c) if c.member.is_some() => ev
                    .volumes
                    .iter()
                    .position(|o| o.index == vol.index && o.container.as_ref().is_some_and(|c| c.member.is_none()))
                    .unwrap_or(v),
                _ => v,
            };
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        let (options, detail) = (self.settings.carving.options(), self.settings.carving.detail());
        self.log(trf!("Carving lancé sur {} volume(s) : {detail} ; la preuve est lue, jamais modifiée.", "Carving started on {} volume(s): {detail}; the evidence is read, never modified.", targets.len()));
        let job = self.new_job(JobKind::Carve, "Carving");
        let places: Vec<String> = targets.iter().map(|&v| ev.volumes[v].place()).collect();
        self.run_started(
            RunKind::Carving,
            job.id,
            places.join(", "),
            detail,
        );
        let id = job.id;
        jobs::spawn_carve(self.sh.bus.clone(), job, ev, targets, options);
        Started::Job(id)
    }

    /// Rassemble les éléments de navigation web des fichiers de navigateurs de la portée.
    fn start_browser(&mut self, items: Vec<Key>, label: String) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        if !self.may_start(tr!("Extraction des éléments de navigation web", "Web browsing artifact extraction")) {
            return Started::Refused;
        }
        self.log(trf!(
            "Extraction des éléments de navigation web lancée sur : {label}. Sont examinés : les emplacements habituels des navigateurs, tout dossier qui porte le nom d'un navigateur \
             (copies, sauvegardes, profils portables), les caches, et les fichiers au nom évocateur (« bookmarks », « historique »…), dont les adresses sont relevées. \
             La preuve est lue, jamais modifiée ; rien n'est chargé depuis Internet.", "Web browsing artifact extraction started on: {label}. Examined: the usual browser locations, any folder bearing a browser's name (copies, backups, portable profiles), caches, and files with a telling name (“bookmarks”, “history”…), whose addresses are collected. The evidence is read, never modified; nothing is loaded from the Internet."
        ));
        // Les types déjà identifiés désignent aussi les fichiers de navigateur renommés ou déplacés.
        let typed: std::collections::HashSet<Key> =
            items.iter().copied().filter(|&k| self.sh.meta(k).ident.filter(|i| i.by_content).is_some_and(|i| browser::store_of(&i).is_some())).collect();
        if items.iter().any(|&k| self.sh.meta(k).ident.is_none() && ev.volumes[k.0 as usize].data_len(k.1) > 0) {
            self.log(
                tr!("Hors des dossiers nommés d'après un navigateur, les fichiers renommés ne sont reconnus à leur contenu que si « Identifier les types par signature » \
                 est passé sur eux.", "Outside folders named after a browser, renamed files are only recognized by their content if “Identify file types by signature” has been run on them."),
            );
        }
        self.show_log = true;
        let job = self.new_job(JobKind::Browser, tr!("Éléments de navigation web", "Web browsing artifacts"));
        self.run_started(RunKind::Browser, job.id, label.clone(), trf!("{} élément(s) examiné(s)", "{} item(s) examined", items.len()));
        let id = job.id;
        jobs::spawn_browser(self.sh.bus.clone(), job, ev, items, typed, label);
        Started::Job(id)
    }

    /// Systèmes d'exploitation reconnus sur la preuve affichée (calculé une fois par preuve).
    fn os_installs(&mut self) -> Vec<oexplore_engine::os::Install> {
        let Some(ev) = &self.sh.ev else { return Vec::new() };
        match &self.os_installs {
            Some((k, list)) if std::ptr::eq(k.as_ptr(), Arc::as_ptr(ev)) => list.clone(),
            _ => {
                let list = oexplore_engine::os::plan(ev);
                self.os_installs = Some((Arc::downgrade(ev), list.clone()));
                list
            }
        }
    }

    /// Analyse les systèmes d'exploitation choisis ; chaque rapport s'ouvre dans un onglet.
    fn start_os(&mut self, installs: Vec<oexplore_engine::os::Install>) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        if installs.is_empty() {
            return Started::Nothing;
        }
        if !self.may_start(tr!("Analyse du système", "System analysis")) {
            return Started::Refused;
        }
        let names: Vec<String> = installs.iter().map(|i| i.title.clone()).collect();
        self.log(trf!("Analyse du système lancée : {}. La preuve est lue, jamais modifiée ; rien n'est rejoué ni réparé sur elle (journaux de transactions du registre rejoués en mémoire seulement).", "System analysis started: {}. The evidence is read, never modified; nothing is replayed or repaired on it (registry transaction logs replayed in memory only).", names.join(", ")));
        self.show_log = true;
        // Types déjà reconnus au contenu : l'inventaire des artefacts y trouve les copies renommées.
        let vols: std::collections::HashSet<usize> = installs.iter().flat_map(|i| i.volumes.iter().copied()).collect();
        let mut known = oexplore_engine::os::Known::new();
        for &v in &vols {
            for (id, m) in self.sh.meta.get(v).into_iter().flatten().enumerate() {
                if let Some(t) = m.ident.filter(|i| i.by_content).and_then(|i| i.ftype) {
                    known.insert((v as u16, id as u32), t);
                }
            }
        }
        let job = self.new_job(JobKind::Os, tr!("Analyse du système", "System analysis"));
        self.run_started(RunKind::Os, job.id, names.join(tr!(" ; ", "; ")), String::new());
        let id = job.id;
        jobs::spawn_os(self.sh.bus.clone(), job, ev, installs, known);
        Started::Job(id)
    }

    /// `portee` : sur quoi porte le traitement, tel qu'il est noté dans l'affaire.
    fn start_entropy(&mut self, items: Vec<Key>, report: bool, portee: String) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        if !self.may_start(tr!("Détection de chiffrement", "Encryption detection")) {
            return Started::Refused;
        }
        let count = items.len();
        let with_ident: Vec<_> = items.iter().map(|&k| (k, self.sh.meta(k).ident)).collect();
        let job = self.new_job(JobKind::Entropy, tr!("Détection de chiffrement par entropie", "Encryption detection by entropy"));
        if report {
            self.reports.push((job.id, Report::Entropy(items)));
        }
        self.log(trf!("Détection de chiffrement lancée sur {count} fichier(s).", "Encryption detection started on {count} file(s)."));
        self.run_started(RunKind::Entropy, job.id, portee, trf!("{count} fichier(s)", "{count} file(s)"));
        let id = job.id;
        jobs::spawn_entropy(self.sh.bus.clone(), job, ev, with_ident);
        Started::Job(id)
    }

    /// Indexe le contenu de `items` (les fichiers ; les dossiers sont écartés).
    /// Sans `reindex`, l'index de la session est complété : les fichiers déjà
    /// indexés ou lus sans texte ne sont pas relus ; ceux écartés ou en échec
    /// le sont, les réglages ayant pu changer. Avec, il est refait de zéro.
    fn start_index(&mut self, items: Vec<Key>, portee: String, reindex: bool) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        if !self.may_start(tr!("Indexation du contenu", "Content indexing")) {
            return Started::Refused;
        }
        crate::prive::regler(&self.settings.temporaires);
        // Le dossier de travail va dans le dossier des fichiers temporaires
        // réglé (à côté d'OExplore par défaut) : la garde est consultée avant
        // d'y créer quoi que ce soit, puis il est créé privé (voir `prive`).
        let travail = match self.sh.contenu.travail(&self.sh.bus) {
            Ok(t) => t,
            Err(None) => return Started::Refused,
            Err(Some(e)) => {
                self.log(trf!("ATTENTION : indexation du contenu non lancée : {e}.", "WARNING: content indexing not started: {e}."));
                self.show_log = true;
                return Started::Refused;
            }
        };
        if reindex {
            self.sh.contenu.remplacer(None, HashMap::new());
            self.sh.contenu.couverture.clear();
            self.affaire_pending.contenu.clear();
            self.extraits = None;
            self.sh.meta_version += 1;
        }
        let todo: Vec<crate::contenu::AIndexer> = items
            .into_iter()
            .filter(|k| ev.volumes.get(k.0 as usize).is_some_and(|v| (k.1 as usize) < v.catalog.nodes.len() && !v.node(k.1).is_dir))
            .filter(|k| !self.sh.contenu.traite(*k))
            .map(|k| {
                let m = self.sh.meta(k);
                let chiffre = m.entropy.map(|e| e.verdict.is_encrypted());
                let sha = self.sh.hash(k).filter(|h| h.complete()).and_then(|h| crate::contenu::sha256_octets(&h.sha256));
                (k, m.ident, chiffre, sha)
            })
            .collect();
        if todo.is_empty() {
            self.log(trf!("Indexation du contenu : rien à faire ({portee}) : tous les fichiers sont déjà indexés ou lus sans texte.", "Content indexing: nothing to do ({portee}): all files are already indexed or read without text."));
            self.show_log = true;
            return Started::Nothing;
        }
        let opts = self.settings.index_options();
        self.log(trf!(
            "Indexation du contenu lancée sur {} fichier(s) ({portee}){} : {}. Le texte extrait est rangé dans le dossier de travail de la session, puis avec l'affaire à son enregistrement ; la preuve est lue, jamais modifiée.", "Content indexing started on {} file(s) ({portee}){}: {}. The extracted text is stored in the session's working folder, then with the case when it is saved; the evidence is read, never modified.",
            todo.len(),
            if reindex { tr!(", index refait de zéro", ", index rebuilt from scratch") } else { "" },
            opts.decrire()
        ));
        self.show_log = true;
        let job = self.new_job(JobKind::Index, tr!("Indexation du contenu", "Content indexing"));
        self.run_started(RunKind::Index, job.id, portee, trf!("{} fichier(s) ; {}", "{} file(s); {}", todo.len(), opts.decrire()));
        self.sh.contenu.job = Some(job.id);
        let work = jobs::IndexWork { items: todo, opts, base: self.sh.contenu.index.clone(), travail };
        let id = job.id;
        jobs::spawn_index(self.sh.bus.clone(), job, ev, work);
        Started::Job(id)
    }

    /// Ouvre la fenêtre « Indexer le contenu ». L'emplacement des fichiers
    /// temporaires y est à vérifier, sauf si le dossier de travail de cette
    /// preuve existe déjà.
    fn ouvrir_index(&mut self) {
        self.index_dialog.en_service = self.sh.contenu.travail_en_service().map(PathBuf::from);
        self.index_dialog.choix = Default::default();
        self.index_dialog.open = true;
    }

    /// Fenêtre « Indexer le contenu ».
    fn index_window(&mut self, ctx: &egui::Context) {
        if !self.index_dialog.open {
            return;
        }
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, self.scope_label(Scope::Image))];
        let (mut open, mut run) = (true, false);
        let has_index = self.sh.contenu.index.is_some() || !self.sh.contenu.couverture.is_empty();
        let (d, st, pal) = (&mut self.index_dialog, &mut self.settings, self.sh.pal);
        egui::Window::new(tr!("Indexer le contenu", "Index the content")).open(&mut open).collapsible(false).resizable(false).default_width(520.0).show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    tr!("Le texte de chaque fichier est extrait une fois et rangé dans un index : le filtre « Recherche dans le contenu » des onglets y cherche ensuite \
                     en un instant, sans relire la preuve. Sont lus : textes (UTF-8, UTF-16, Windows-1252), HTML, documents bureautiques (texte, propriétés, \
                     commentaires, texte supprimé), PDF (page par page, texte invisible des numérisations compris), courriels (EML, MSG, mbox, PST et OST : \
                     en-têtes, corps, texte des pièces jointes), bases SQLite (cellules, enregistrements effacés), et les chaînes des fichiers binaires ou inconnus. \
                     Images, sons, vidéos, archives (leurs objets enfants sont indexés à leur place, une fois extraits) et fichiers chiffrés sont écartés, \
                     et la raison est notée pour chacun. Un fichier au contenu identique à un fichier déjà indexé n'est pas relu.", "The text of each file is extracted once and stored in an index: the tabs' “Content search” filter then searches it in an instant, without rereading the evidence. Read: texts (UTF-8, UTF-16, Windows-1252), HTML, office documents (text, properties, comments, deleted text), PDF (page by page, invisible text of scans included), emails (EML, MSG, mbox, PST and OST: headers, body, attachment text), SQLite databases (cells, deleted records), and the strings of binary or unknown files. Images, sounds, videos, archives (their child objects are indexed in their place, once extracted) and encrypted files are set aside, and the reason is noted for each. A file whose content is identical to a file already indexed is not reread."),
                )
                .wrap(),
            );
            ui.separator();
            ui.label(tr!("Sur quels fichiers", "On which files"));
            for (scope, label) in &labels {
                ui.radio_value(&mut d.scope, *scope, label);
            }
            ui.separator();
            ui.checkbox(&mut st.index_programmes, tr!("Programmes et bibliothèques aussi (exe, dll, so…) : leurs chaînes", "Programs and libraries too (exe, dll, so…): their strings"));
            ui.checkbox(&mut st.index_non_alloue, tr!("Espace non alloué de chaque volume : ses chaînes (long : tout l'espace libre est lu)", "Unallocated space of each volume: its strings (long: all free space is read)"));
            ui.checkbox(&mut st.index_slack, tr!("Slack de chaque fichier : les chaînes au-delà de la fin du contenu", "Slack of each file: strings beyond the end of the content"));
            egui::Grid::new("index_tailles").num_columns(2).show(ui, |ui| {
                ui.label(tr!("Document lu en entier (bureautique, PDF, HTML, courriel) jusqu'à", "Document read in full (office, PDF, HTML, email) up to"));
                ui.add(egui::DragValue::new(&mut st.index_max_document_mib).range(1..=4096).suffix(tr!(" Mio", " MiB")));
                ui.end_row();
                ui.label(tr!("Chaînes d'un fichier binaire ou inconnu jusqu'à", "Strings of a binary or unknown file up to"));
                ui.add(egui::DragValue::new(&mut st.index_max_binaire_mib).range(1..=65536).suffix(tr!(" Mio", " MiB")));
                ui.end_row();
                ui.label(tr!("Longueur minimale d'une chaîne", "Minimum string length"));
                ui.add(egui::DragValue::new(&mut st.index_min_chaine).range(3..=64).suffix(tr!(" caractères", " characters")));
                ui.end_row();
            });
            ui.weak(tr!("Les textes bruts sont lus en entier, quelle que soit leur taille, par tranches de 16 Mio. Réglages gardés d'un lancement à l'autre ; les traitements automatiques les reprennent.", "Plain texts are read in full, whatever their size, in 16 MiB slices. Settings kept from one launch to the next; automatic processing reuses them."));
            ui.separator();
            ui.add_enabled_ui(has_index, |ui| {
                ui.checkbox(&mut d.reindex, tr!("Tout refaire : l'index de la session est remplacé", "Redo everything: the session's index is replaced"))
                    .on_hover_text(tr!("Sinon, l'index est complété : les fichiers déjà indexés ou lus sans texte ne sont pas relus ; ceux écartés ou en échec le sont, avec les réglages ci-dessus.", "Otherwise, the index is completed: files already indexed or read without text are not reread; those set aside or failed are, with the settings above."));
            });
            ui.weak(tr!("L'index est enregistré avec l'affaire, dans un dossier à côté de son fichier : « <affaire> (texte indexé) ». Il est rechargé avec elle.", "The index is saved with the case, in a folder next to its file: “<case> (texte indexé)”. It is reloaded with it."));
            ui.separator();
            match &d.en_service {
                Some(dossier) => {
                    ui.weak(trf!("Dossier de travail de la session : {}", "Session working folder: {}", dossier.display()));
                }
                // En bref : la fenêtre est déjà haute, « Indexer » doit rester à l'écran.
                None => d.choix.en_bref_ui(ui, &mut st.temporaires, &pal),
            }
            ui.add_space(4.0);
            run = ui
                .add_enabled(d.en_service.is_some() || d.choix.est_bon(&st.temporaires), egui::Button::new(tr!("Indexer", "Index")))
                .on_disabled_hover_text(tr!("Choisissez d'abord un emplacement utilisable pour les fichiers temporaires", "First choose a usable location for the temporary files"))
                .clicked();
        });
        if !open {
            self.index_dialog.open = false;
        }
        if run {
            let (items, label) = self.scope(self.index_dialog.scope);
            let reindex = std::mem::take(&mut self.index_dialog.reindex);
            self.index_dialog.open = false;
            if items.is_empty() {
                self.log(trf!("Indexation du contenu : rien à traiter ({label}).", "Content indexing: nothing to process ({label})."));
                self.show_log = true;
            } else {
                self.start_index(items, label, reindex);
            }
        }
    }

    // ------------------------------------------------------------ traitements automatiques

    /// Menu Traitements > « Lancer les traitements automatiques » > « Sur : … » :
    /// les étapes réglées (Réglages > Paramètres > Traitements automatiques),
    /// l'une après l'autre, sur la portée choisie (onglet actif, sélection ou
    /// toute l'image), figée maintenant et résolue de nouveau à chaque étape.
    /// Lancé pendant un traitement, l'enchaînement attend qu'il finisse. Si
    /// l'indexation est parmi elles, l'emplacement des fichiers temporaires est
    /// d'abord proposé et vérifié (`lancement`).
    fn start_auto(&mut self, scope: Scope) {
        if self.sh.ev.is_none() || self.auto.is_some() {
            return;
        }
        self.show_log = true;
        let steps = self.settings.auto_steps.clone();
        if steps.is_empty() {
            self.log(tr!("Traitements automatiques : aucune étape n'est réglée (Réglages > Paramètres > Traitements automatiques).", "Automatic processing: no step is set (Settings > Preferences > Automatic processing)."));
            return;
        }
        let (emprise, portee) = self.emprise(scope);
        if emprise.est_vide() {
            self.log(trf!("Traitements automatiques : rien à traiter ({portee}).", "Automatic processing: nothing to process ({portee})."));
            return;
        }
        if let Some(why) = memory_refusal(tr!("Traitements automatiques", "Automatic processing")) {
            self.log(why);
            return;
        }
        if steps.contains(&Step::Index) && self.sh.contenu.travail_en_service().is_none() {
            self.avant_auto = Some(lancement::AvantAuto { steps, emprise, portee, choix: Default::default() });
            return;
        }
        self.lancer_auto(steps, emprise, portee);
    }

    /// Lance ces étapes l'une après l'autre sur la portée donnée.
    fn lancer_auto(&mut self, steps: Vec<Step>, emprise: Emprise, portee: String) {
        if self.sh.ev.is_none() || self.auto.is_some() || steps.is_empty() {
            return;
        }
        self.show_log = true;
        self.log(trf!(
            "Traitements automatiques lancés sur {portee}, {} étape(s) dans l'ordre réglé (Réglages > Paramètres > Traitements automatiques) : {}. \
             Chacune porte sur cette portée, revue à chaque étape pour y compter ce que les précédentes ont ajouté, et démarre dès que la précédente est finie ; \
             la preuve est lue, jamais modifiée.", "Automatic processing started on {portee}, {} step(s) in the set order (Settings > Preferences > Automatic processing): {}. Each one covers this scope, reviewed at each step to count what the previous ones added, and starts as soon as the previous one is finished; the evidence is read, never modified.",
            steps.len(),
            auto::order_text(&steps)
        ));
        if let Some(label) = self.running_treatment().map(|j| j.label()) {
            self.log(trf!("Traitements automatiques : la première étape attend la fin de « {label} ».", "Automatic processing: the first step is waiting for “{label}” to finish."));
        }
        self.auto = Some(Chain::new(steps, crate::journal::now_iso(), emprise, portee));
        self.pump_auto();
    }

    /// Arrête les traitements automatiques : l'étape en cours est interrompue, les suivantes ne sont pas lancées.
    fn stop_auto(&mut self) {
        let Some(chain) = self.auto.take() else { return };
        if let Some((_, id)) = chain.current() {
            if let Some(job) = self.jobs.iter().find(|j| j.id == id) {
                job.cancel.store(true, Ordering::Relaxed);
            }
        }
        let rest = chain.remaining();
        self.log(trf!(
            "Traitements automatiques arrêtés à la demande, {}{}. Lancés le {} : {}.", "Automatic processing stopped on request, {}{}. Started on {}: {}.",
            chain.status(),
            if rest.is_empty() { String::new() } else { trf!(" ; non lancées : {rest}", "; not started: {rest}") },
            when(&chain.debut),
            chain.summary()
        ));
        self.show_log = true;
    }

    /// Lance l'étape suivante des traitements automatiques, dès que plus aucun
    /// traitement ne tourne (l'étape précédente, ou le rattachement des
    /// résultats d'une affaire qu'elle a provoqué). Une étape sans rien à faire
    /// est passée, et la suivante lancée aussitôt.
    fn pump_auto(&mut self) {
        loop {
            let Some(chain) = &self.auto else { return };
            if self.sh.ev.is_none() {
                self.auto = None;
                return;
            }
            let Some((i, step)) = chain.due() else {
                if chain.is_over() {
                    self.auto_over();
                }
                return;
            };
            if self.running_treatment().is_some() || self.replacing().is_some() {
                return;
            }
            // L'examen des icônes que les onglets demandent d'eux-mêmes cède la
            // place à l'étape de détection : elle attend qu'il soit arrêté.
            if step == Step::Icons && self.icon_work.job.is_some() {
                self.yield_icons();
                return;
            }
            let position = chain.position(i);
            self.auto_launching = true;
            let launched = self.launch_step(step, &position);
            self.auto_launching = false;
            let Some(chain) = self.auto.as_mut() else { return };
            match launched {
                Launch::Job(id) => {
                    chain.launched(id);
                    return;
                }
                Launch::Skipped(why) => {
                    chain.skipped();
                    self.log(trf!("Traitements automatiques, {position} : passée, {why}.", "Automatic processing, {position}: skipped, {why}."));
                }
                Launch::Refused => {
                    let rest = chain.remaining();
                    self.auto = None;
                    self.log(trf!("Traitements automatiques interrompus : {position} n'a pas pu être lancée (voir ci-dessus) ; non lancées : {rest}.", "Automatic processing interrupted: {position} could not be started (see above); not started: {rest}."));
                    self.show_log = true;
                    return;
                }
            }
        }
    }

    /// Lance une étape, sur la portée de l'enchaînement, résolue sur la preuve
    /// du moment ; rien à faire : pourquoi.
    fn launch_step(&mut self, step: Step, position: &str) -> Launch {
        let Some(ev) = self.sh.ev.clone() else { return Launch::Refused };
        let (emprise, portee) = self.auto.as_ref().map_or_else(|| (Emprise::Image, self.scope_label(Scope::Image)), |c| (c.emprise.clone(), c.portee.clone()));
        let image = emprise == Emprise::Image;
        let quoi = crate::support::quoi(Some(&ev));
        let entier = quoi.volumes_entiers();
        // « … dans l'image » : seulement si c'en est une.
        let image_entiere = image && quoi == crate::support::Support::Image;
        let note = trf!("Traitements automatiques, {position}.", "Automatic processing, {position}.");
        let sans_fichier = || if image_entiere { tr!("aucun fichier dans l'image", "no file in the image").to_string() } else { trf!("aucun fichier dans la portée ({portee})", "no file in the scope ({portee})") };
        let started = match step {
            Step::Os => {
                // Systèmes reconnus, puis volumes sans système : tout volume qui porte un fichier est analysé.
                let installs = self.os_installs();
                if installs.is_empty() {
                    return Launch::Skipped(tr!("aucun volume dont les fichiers sont lisibles (système de fichiers inconnu, volume chiffré encore verrouillé)", "no volume whose files are readable (unknown file system, encrypted volume still locked)").into());
                }
                // L'analyse lit des volumes entiers : seulement ceux que la portée couvre en entier.
                let installs = os_dans_la_portee(&ev, installs, &emprise.volumes_entiers(&ev));
                if installs.is_empty() {
                    return Launch::Skipped(trf!(
                        "l'analyse du système lit des volumes entiers (registre, comptes, journaux, corbeilles), et la portée ({portee}) n'en couvre aucun en entier : choisissez {entier}", "system analysis reads whole volumes (registry, accounts, logs, recycle bins), and the scope ({portee}) covers none in full: choose {entier}"
                    ));
                }
                self.log(note);
                self.start_os(installs)
            }
            Step::Browser | Step::Expand | Step::Entropy => {
                let items = emprise.fichiers(&ev);
                if items.is_empty() {
                    return Launch::Skipped(sans_fichier());
                }
                self.log(note);
                match step {
                    Step::Browser => self.start_browser(items, portee),
                    Step::Expand => {
                        let (documents, recursive) = (self.expand.documents, self.expand.recursive);
                        self.start_expand(items, documents, recursive, None, portee)
                    }
                    _ => self.start_entropy(items, true, portee),
                }
            }
            // La première identification de l'enchaînement lit toute la portée ; les
            // suivantes, les seuls fichiers apparus depuis (les autres donneraient le même type).
            Step::Signatures if self.auto.as_ref().is_some_and(|c| c.signatures_ran()) => {
                let todo: Vec<Key> = emprise.fichiers(&ev).into_iter().filter(|&k| self.sh.meta(k).ident.is_none()).collect();
                if todo.is_empty() {
                    return Launch::Skipped(
                        tr!("tous les fichiers ont déjà leur type par signature (les fichiers carvés et les objets enfants sont identifiés dès qu'ils sont ajoutés)", "all files already have their type by signature (carved files and child objects are identified as soon as they are added)").into(),
                    );
                }
                self.log(note);
                self.start_idents_on(Some(todo), trf!("{portee}, fichiers pas encore identifiés", "{portee}, files not yet identified"))
            }
            Step::Signatures if image => {
                self.log(note);
                self.start_idents()
            }
            Step::Signatures => {
                let items = emprise.fichiers(&ev);
                if items.is_empty() {
                    return Launch::Skipped(sans_fichier());
                }
                self.log(note);
                self.start_idents_on(Some(items), portee)
            }
            Step::Index => {
                let items = emprise.fichiers(&ev);
                if items.is_empty() {
                    return Launch::Skipped(sans_fichier());
                }
                self.log(note);
                // Dossier de travail perdu depuis le lancement (support débranché, refus de
                // la garde) : l'étape est passée, les suivantes ne dépendent pas d'elle.
                crate::prive::regler(&self.settings.temporaires);
                match self.sh.contenu.travail(&self.sh.bus) {
                    Ok(_) => self.start_index(items, portee, false),
                    Err(Some(e)) => return Launch::Skipped(trf!("ATTENTION, dossier des fichiers temporaires inutilisable : {}", "WARNING, temporary files folder unusable: {}", e.trim_end_matches('.'))),
                    Err(None) => return Launch::Skipped(tr!("ATTENTION, dossier des fichiers temporaires refusé par la garde du support examiné", "WARNING, temporary files folder refused by the examined medium's guard").into()),
                }
            }
            Step::Hashes => {
                let items = emprise.fichiers(&ev);
                if items.is_empty() {
                    return Launch::Skipped(sans_fichier());
                }
                if items.iter().all(|k| self.sh.hashes.contains_key(k)) {
                    return Launch::Skipped(trf!("empreintes des {} fichier(s) déjà calculées", "hashes of the {} file(s) already computed", items.len()));
                }
                self.log(note);
                self.start_hashes(items, &portee)
            }
            Step::Icons => {
                let images: Vec<Key> = emprise.fichiers(&ev).into_iter().filter(|&k| self.sh.ident(k).category == Category::Image).collect();
                if images.is_empty() {
                    return Launch::Skipped(if image_entiere { tr!("aucune image dans l'image", "no image in the image").to_string() } else { trf!("aucune image dans la portée ({portee})", "no image in the scope ({portee})") });
                }
                let limit = self.sh.icons.rule().max_side();
                if images.iter().all(|&k| self.sh.meta(k).icon.is_some_and(|s| !s.needs(limit))) {
                    return Launch::Skipped(trf!("les {} image(s) ont déjà été examinées", "the {} image(s) have already been examined", images.len()));
                }
                self.log(note);
                self.start_icons(images, &portee)
            }
            Step::Carving => {
                if !ev.has_raw_image() {
                    return Launch::Skipped(tr!("pas d'image brute à balayer (mode logique, ou conteneur de fichiers logiques)", "no raw image to scan (logical mode, or logical file container)").into());
                }
                if !self.settings.carving.lancable() {
                    return Launch::Skipped(tr!("aucun type n'est coché dans Réglages > Paramètres > Carving", "no type is checked in Settings > Preferences > Carving").into());
                }
                let volumes = emprise.volumes_entiers(&ev);
                if volumes.is_empty() {
                    return Launch::Skipped(trf!(
                        "le carving balaie l'espace libre de volumes entiers, et la portée ({portee}) n'en couvre aucun en entier : choisissez {entier}", "carving scans the free space of whole volumes, and the scope ({portee}) covers none in full: choose {entier}"
                    ));
                }
                self.log(note);
                self.start_carve(volumes)
            }
        };
        match started {
            Started::Job(id) => Launch::Job(id),
            Started::Nothing => Launch::Skipped(tr!("rien à traiter", "nothing to process").into()),
            Started::Refused => Launch::Refused,
        }
    }

    /// Fin d'un traitement : si c'était l'étape en cours, comment elle s'est
    /// terminée. Arrêtée (à la demande, ou faute de mémoire), l'enchaînement s'arrête.
    fn auto_job_done(&mut self, id: u64) {
        let Some(job) = self.jobs.iter().find(|j| j.id == id) else { return };
        let outcome = if job.failed.load(Ordering::Relaxed) {
            Outcome::Failed
        } else if job.cancel.load(Ordering::Relaxed) {
            Outcome::Cancelled
        } else {
            Outcome::Done
        };
        let Some(chain) = self.auto.as_mut() else { return };
        let Some(i) = chain.finished(id, outcome) else { return };
        let position = chain.position(i);
        match outcome {
            Outcome::Cancelled => {
                let (rest, summary, debut) = (chain.remaining(), chain.summary(), chain.debut.clone());
                self.auto = None;
                self.log(trf!(
                    "Traitements automatiques arrêtés : {position} a été arrêtée (à la demande, ou faute de mémoire){}. Lancés le {} : {summary}.", "Automatic processing stopped: {position} was stopped (on request, or for lack of memory){}. Started on {}: {summary}.",
                    if rest.is_empty() { String::new() } else { trf!(" ; non lancées : {rest}", "; not started: {rest}") },
                    when(&debut)
                ));
                self.show_log = true;
            }
            Outcome::Failed => self.log(trf!("Traitements automatiques, {position} : interrompue par une erreur ; les étapes suivantes sont lancées quand même.", "Automatic processing, {position}: interrupted by an error; the following steps are started anyway.")),
            Outcome::Done | Outcome::Skipped => {}
        }
    }

    /// Toutes les étapes sont passées : le bilan.
    fn auto_over(&mut self) {
        let Some(chain) = self.auto.take() else { return };
        self.log(trf!(
            "Traitements automatiques terminés (lancés le {} sur {}) : {}. Résultats dans les onglets ouverts et le menu Analyse.", "Automatic processing finished (started on {} on {}): {}. Results in the open tabs and the Analysis menu.",
            when(&chain.debut),
            chain.portee,
            chain.summary()
        ));
        self.show_log = true;
    }

    /// Ouvre la fenêtre de l'export sur ces éléments, fichiers ou dossiers.
    fn ouvrir_export(&mut self, items: Vec<Key>, enfants: bool) {
        if self.sh.ev.is_none() {
            return;
        }
        if items.is_empty() {
            self.log(tr!("Export : aucun élément sélectionné.", "Export: no item selected."));
            return;
        }
        self.export_fenetre.ouvrir(items, enfants, &self.export_prefs);
    }

    /// Fenêtre « Exporter les éléments sélectionnés » : à sa demande, l'export est lancé.
    fn export_window(&mut self, ctx: &egui::Context) {
        if !self.export_fenetre.open {
            return;
        }
        let Some(ev) = self.sh.ev.clone() else {
            self.export_fenetre.open = false;
            return;
        };
        let pal = self.sh.pal;
        // Un traitement en cours : la fenêtre le dit et attend, la demande n'est pas perdue.
        let occupe = self.start_refusal(tr!("Export des éléments sélectionnés", "Export of the selected items"));
        if let Some(demande) = self.export_fenetre.ui(ctx, &ev, self.settings.export_empreinte, occupe.as_deref(), &pal) {
            self.export_prefs = self.export_fenetre.preferences();
            self.start_export(demande);
        }
    }

    /// Lance l'export demandé : les éléments sélectionnés et le contenu des
    /// dossiers, à plat ou arborescence recréée.
    fn start_export(&mut self, d: crate::exporter::Demande) {
        let Some(ev) = self.sh.ev.clone() else { return };
        if !self.may_start(tr!("Export des éléments sélectionnés", "Export of the selected items")) {
            return;
        }
        let elements = crate::exporter::elements(&ev, &d.selection, d.enfants);
        let plan = crate::exporter::plan(&ev, &elements, &d.destination, d.arborescence);
        let fichiers = plan.iter().filter(|e| !e.dossier).count();
        let dossiers = plan.len() - fichiers;
        let sel_dossiers = d.selection.iter().filter(|k| ev.volumes[k.0 as usize].node(k.1).is_dir).count();
        let disposition = crate::exporter::disposition(d.arborescence, d.enfants);
        let demande = vec![
            trf!(
                "Éléments sélectionnés : {} ({} fichier(s), {sel_dossiers} dossier(s) exporté(s) avec tout leur contenu)", "Selected items: {} ({} file(s), {sel_dossiers} folder(s) exported with all their content)",
                d.selection.len(),
                d.selection.len() - sel_dossiers
            ),
            trf!("Disposition : {disposition}", "Layout: {disposition}"),
        ];
        let manifeste = self.manifeste(&plan, demande);
        self.log(trf!(
            "Export de {} élément(s) sélectionné(s) ({}) vers {} lancé : {fichiers} fichier(s){} ; {disposition} ; CSV : {} colonne(s) affichée(s){}.", "Export of {} selected item(s) ({}) to {} started: {fichiers} file(s){}; {disposition}; CSV: {} column(s) shown{}.",
            d.selection.len(),
            self.places(&d.selection),
            d.destination.display(),
            if dossiers > 0 { trf!(" et {dossiers} dossier(s) recréé(s)", " and {dossiers} folder(s) recreated") } else { String::new() },
            manifeste.tableau.titres.len(),
            if manifeste.empreinte { tr!(", et le SHA-256 de chaque copie", ", and the SHA-256 of each copy") } else { tr!(", sans empreinte des copies", ", without hash of the copies") }
        ));
        let job = self.new_job(JobKind::Export, tr!("Export des éléments sélectionnés", "Export of the selected items"));
        jobs::spawn_export(self.sh.bus.clone(), job, ev, plan, d.destination, self.export_context(), manifeste, "Export");
    }

    /// Le CSV d'un export : les colonnes affichées dans l'onglet actif (celui
    /// de la sélection), les cellules des éléments du plan (dossiers recréés
    /// compris), et l'empreinte des copies si les réglages la demandent.
    /// `demande` : ce qui a été demandé, pour la fiche d'export.
    fn manifeste(&self, plan: &[crate::exporter::AExporter], demande: Vec<String>) -> jobs::Manifeste {
        let keys: Vec<Key> = plan.iter().map(|p| p.key).collect();
        let tableau = match self.active_tab_ref() {
            Some(t) => t.tableau_export(&self.sh, &keys),
            None => crate::tab::tableau_export(&self.sh, None, &keys),
        };
        jobs::Manifeste { tableau, empreinte: self.settings.export_empreinte, demande }
    }

    /// Ce que les exports inscrivent dans leur fiche : empreintes et vérification de l'image, fuseau.
    fn export_context(&self) -> jobs::ExportContext {
        jobs::ExportContext {
            image_hash: self.image_hash.clone(),
            integrity: self.integrity.clone(),
            horloge: self.sh.horloge.clone(),
        }
    }

    /// `portee` : sur quoi porte le traitement, tel qu'il est noté dans l'affaire.
    fn start_hashes(&mut self, items: Vec<Key>, portee: &str) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
        let total = items.len();
        // Ce qui est déjà calculé n'est pas refait.
        let todo: Vec<Key> = items.into_iter().filter(|k| !self.sh.hashes.contains_key(k)).collect();
        if todo.is_empty() {
            if total > 0 {
                self.run_instant(RunKind::Hashes, portee.to_string(), trf!("{total} fichier(s), empreintes toutes déjà calculées", "{total} file(s), hashes all already computed"));
            }
            return Started::Nothing;
        }
        if !self.may_start(tr!("Calcul des empreintes", "Hash computation")) {
            return Started::Refused;
        }
        self.log(trf!("Calcul des empreintes de {} fichier(s).", "Computing the hashes of {} file(s).", todo.len()));
        let job = self.new_job(JobKind::Hashes, tr!("Empreintes des fichiers", "File hashes"));
        self.run_started(RunKind::Hashes, job.id, portee.to_string(), trf!("{total} fichier(s), dont {} à calculer et {} déjà calculé(s)", "{total} file(s), of which {} to compute and {} already computed", todo.len(), total - todo.len()));
        let id = job.id;
        jobs::spawn_hashes(self.sh.bus.clone(), job, ev, todo);
        Started::Job(id)
    }

    /// Détection des icônes et logos sur ces images, lancée tout de suite,
    /// avec son bilan au journal : une étape des traitements automatiques.
    fn start_icons(&mut self, images: Vec<Key>, portee: &str) -> Started {
        if !self.may_start(tr!("Détection des icônes", "Icon detection")) {
            return Started::Refused;
        }
        self.log(trf!("Détection des icônes lancée sur {} image(s) de : {portee}.", "Icon detection started on {} image(s) of: {portee}.", images.len()));
        self.request_icons(images, IconAsk::Report);
        self.pump_icons();
        match self.icon_work.job {
            Some(id) => Started::Job(id),
            None => Started::Nothing,
        }
    }

    /// Demande l'examen d'images pour le tri des icônes. Celles déjà examinées
    /// avec la limite en vigueur, ou déjà en attente, ne le sont pas deux fois.
    fn request_icons(&mut self, keys: Vec<Key>, ask: IconAsk) {
        match ask {
            IconAsk::Auto if self.icon_work.paused => return,
            IconAsk::Auto => {}
            IconAsk::Explicit => self.icon_work.paused = false,
            IconAsk::Report => {
                self.icon_work.paused = false;
                self.icon_work.report = Some(keys.clone());
            }
        }
        let limit = self.sh.icons.rule().max_side();
        for k in keys {
            if self.sh.meta(k).icon.is_none_or(|s| s.needs(limit)) && self.icon_work.pending.insert(k) {
                self.icon_work.queue.push(k);
            }
        }
        // Tout était déjà examiné : le bilan peut être donné tout de suite.
        if ask == IconAsk::Report && self.icon_work.queue.is_empty() && self.icon_work.job.is_none() {
            self.icon_report();
        }
    }

    /// Lance l'examen des images en attente, une fois le précédent terminé.
    fn pump_icons(&mut self) {
        // Un traitement en cours : l'examen des icônes attend qu'il soit fini.
        if self.icon_work.job.is_some() || self.icon_work.queue.is_empty() || self.running_treatment().is_some() {
            return;
        }
        let Some(ev) = self.sh.ev.clone() else { return };
        let items = std::mem::take(&mut self.icon_work.queue);
        let limit = self.sh.icons.rule().max_side();
        let job = self.new_job(JobKind::Icons, tr!("Détection des icônes et logos", "Icon and logo detection"));
        self.icon_work.job = Some(job.id);
        self.icon_work.running = items.clone();
        jobs::spawn_icons(self.sh.bus.clone(), job, ev, items, limit);
    }

    /// Bilan, dans le journal, des images demandées depuis le menu Traitements.
    fn icon_report(&mut self) {
        let Some(keys) = self.icon_work.report.take() else { return };
        let rule = self.sh.icons.rule();
        let (mut icons, mut big, mut unreadable, mut waiting) = (0usize, 0usize, 0usize, 0usize);
        for &k in &keys {
            match self.sh.meta(k).icon {
                Some(s) if s.is_icon(&rule) => icons += 1,
                Some(s) if s.side > rule.max_side() => big += 1,
                Some(s) if s.report.is_none() && !s.needs(rule.max_side()) => unreadable += 1,
                Some(s) if s.report.is_some() => {}
                _ => waiting += 1,
            }
        }
        let mut text = trf!("Détection des icônes : {} image(s), dont {icons} classée(s) icône(s) avec les réglages actuels", "Icon detection: {} image(s), of which {icons} classified as icon(s) with the current settings", keys.len());
        if big > 0 {
            text.push_str(&trf!(" ; {big} plus grande(s) que la limite de {}, non décodée(s)", "; {big} larger than the {} limit, not decoded", icon_detect::limit_label(rule.max_side())));
        }
        if unreadable > 0 {
            text.push_str(&trf!(" ; {unreadable} illisible(s)", "; {unreadable} unreadable"));
        }
        if waiting > 0 {
            text.push_str(&trf!(" ; {waiting} non examinée(s), l'examen ayant été arrêté", "; {waiting} not examined, the examination having been stopped"));
        }
        self.log(format!("{text}."));
        self.show_log = true;
    }

    /// L'onglet actif, s'il y en a un.
    fn active_tab_ref(&self) -> Option<&Tab> {
        let id = self.sh.active_tab?;
        self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| t.id == id)
    }

    /// Portée choisie pour un traitement, figée : les éléments visés, et leur
    /// description (journal, affaire). Sur la sélection, rien n'étant
    /// sélectionné dans la liste : ce qui est choisi dans le panneau de gauche.
    fn emprise(&self, scope: Scope) -> (Emprise, String) {
        match (scope, self.active_tab_ref()) {
            (Scope::Image, _) => (Emprise::Image, self.scope_label(Scope::Image)),
            (Scope::Tab, Some(tab)) => (tab.emprise(), tab.scope_label(&self.sh)),
            (Scope::Selection, Some(tab)) => tab.selection(&self.sh),
            _ => (Emprise::Elements(Vec::new()), tr!("aucun onglet actif", "no active tab").into()),
        }
    }

    /// Fichiers visés par un traitement, selon la portée choisie : dossiers
    /// et conteneurs comptent pour tout ce qu'ils contiennent (`portee`).
    fn scope(&self, scope: Scope) -> (Vec<Key>, String) {
        let (emprise, label) = self.emprise(scope);
        (self.sh.ev.as_ref().map_or_else(Vec::new, |ev| emprise.fichiers(ev)), label)
    }

    /// Description de la portée, pour les menus (rien n'est résolu).
    fn scope_label(&self, scope: Scope) -> String {
        match (scope, self.active_tab_ref()) {
            (Scope::Tab, Some(tab)) => tab.scope_label(&self.sh),
            (Scope::Selection, Some(tab)) => tab.selection_label(&self.sh),
            (Scope::Image, _) => crate::support::quoi(self.sh.ev.as_deref()).toute().into(),
            _ => tr!("aucun onglet actif", "no active tab").into(),
        }
    }

    /// Fichiers rangés sous des archives, à toute profondeur.
    fn descendants(&self, archives: &BTreeSet<Key>) -> Vec<Key> {
        let Some(ev) = &self.sh.ev else { return Vec::new() };
        let mut out = Vec::new();
        for &(v, id) in archives {
            let Some(vol) = ev.volumes.get(v as usize) else { continue };
            let mut stack: Vec<u32> = vol.catalog.children(id).to_vec();
            while let Some(c) = stack.pop() {
                if vol.node(c).is_dir {
                    stack.extend_from_slice(vol.catalog.children(c));
                } else {
                    out.push((v, c));
                }
            }
        }
        out
    }

    /// Nouvel essai avec les mots de passe de la session : les archives à la
    /// liste chiffrée sont rouvertes (extraction) ; pour celles au contenu
    /// chiffré, un fichier chiffré de chacune est lu en arrière-plan (une archive
    /// ZIP peut mêler entrées en clair et chiffrées), et celles devenues
    /// lisibles ont leurs fichiers identifiés de nouveau (leur type n'avait pu être lu).
    fn retry_encrypted(&mut self) {
        if !self.archives_scellees.is_empty() {
            if let Some(ev) = self.sh.ev.clone() {
                let pairs: Vec<(Key, Key)> = self
                    .archives_scellees
                    .iter()
                    .filter_map(|&a| {
                        let files = self.descendants(&BTreeSet::from([a]));
                        let crypted = files.iter().find(|&&(v, id)| ev.volumes.get(v as usize).is_some_and(|vol| vol.node(id).flags & F_ARCHIVE_ENCRYPTED != 0));
                        crypted.or(files.first()).map(|&f| (a, f))
                    })
                    .collect();
                jobs::spawn_check_sealed(self.sh.bus.clone(), ev, pairs);
            }
        }
        if !self.archives_verrouillees.is_empty() {
            let keys: Vec<Key> = self.archives_verrouillees.iter().copied().collect();
            self.log(trf!("Archives chiffrées : nouvel essai sur {} archive(s) à la liste des fichiers chiffrée, avec les mots de passe de la session.", "Encrypted archives: new attempt on {} archive(s) with an encrypted file list, with the session's passwords.", keys.len()));
            self.start_expand(keys, true, false, None, tr!("archives chiffrées, nouvel essai avec les mots de passe de la session", "encrypted archives, new attempt with the session's passwords").into());
        }
    }

    /// Ajoute un mot de passe pour les archives chiffrées, et l'essaie aussitôt
    /// sur celles qui en attendaient un. Le journal ne dit que son numéro.
    fn add_password(&mut self, entry: &str) {
        match self.sh.passwords.add(entry) {
            Some(n) => {
                self.passwords_window.message = Some(trf!("Mot de passe n°{n} ajouté.", "Password no. {n} added."));
                self.log(trf!("Archives chiffrées : mot de passe n°{n} ajouté (gardé en mémoire le temps de la session ; il n'est écrit nulle part).", "Encrypted archives: password no. {n} added (kept in memory for the session; it is written nowhere)."));
                // L'inventaire d'une archive chiffrée peut changer : vignettes des documents refaites.
                self.sh.thumbs.forget_documents();
                self.retry_encrypted();
            }
            None => self.passwords_window.message = Some(tr!("Déjà dans la liste.", "Already in the list.").into()),
        }
    }

    /// Fenêtre « Mots de passe des archives » : ce qui est saisi n'est ni
    /// enregistré ni écrit au journal, le champ est vidé dès l'ajout.
    fn passwords_window(&mut self, ctx: &egui::Context) {
        if !self.passwords_window.open {
            return;
        }
        let pal = self.sh.pal;
        let list = self.sh.passwords.list();
        let (locked, sealed) = (self.archives_verrouillees.len(), self.archives_scellees.len());
        let places: Vec<String> = self.sh.ev.as_ref().map_or_else(Vec::new, |ev| {
            self.archives_verrouillees.iter().chain(&self.archives_scellees).take(8).map(|&(v, id)| { let vol = &ev.volumes[v as usize]; format!("{}{}", vol.place(), vol.catalog.path(id)) }).collect()
        });
        let (mut open, mut add, mut remove, mut forget, mut retry) = (true, false, None, false, false);
        let w = &mut self.passwords_window;
        egui::Window::new(tr!("Mots de passe des archives", "Archive passwords")).open(&mut open).collapsible(false).resizable(false).default_width(500.0).show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    tr!("Pour les archives 7-Zip (AES-256) et ZIP (ZipCrypto, AES de WinZip) chiffrées. Chaque mot de passe est essayé, dans \
                     l'ordre ; le bon n'est retenu que vérifié sur le contenu déchiffré (CRC-32, ou code d'authentification de l'AES de \
                     WinZip), un mauvais ne donne jamais de fausse lecture. Ils sont gardés en mémoire le temps de la \
                     session : ni enregistrés, ni écrits dans le journal, le rapport ou l'affaire, où ils n'apparaissent que par leur numéro.", "For encrypted 7-Zip (AES-256) and ZIP (ZipCrypto, WinZip AES) archives. Each password is tried, in order; the right one is only kept once verified on the decrypted content (CRC-32, or WinZip AES authentication code), a wrong one never gives a false reading. They are kept in memory for the session: neither saved, nor written to the log, the report or the case, where they only appear by their number."),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            if list.is_empty() {
                ui.weak(tr!("Aucun mot de passe pour l'instant.", "No password yet."));
            } else {
                egui::Grid::new("mots_de_passe").num_columns(3).spacing([12.0, 4.0]).show(ui, |ui| {
                    for (n, p) in &list {
                        ui.label(trf!("n°{n}", "no. {n}"));
                        let shown = if w.reveal { p.to_string() } else { "•".repeat(p.chars().count().clamp(4, 16)) };
                        ui.label(RichText::new(shown).monospace());
                        if ui.small_button(tr!("Retirer", "Remove")).clicked() {
                            remove = Some(*n);
                        }
                        ui.end_row();
                    }
                });
            }
            ui.horizontal(|ui| {
                let edit = ui.add(egui::TextEdit::singleline(&mut w.entry).password(!w.reveal).desired_width(300.0).hint_text(tr!("mot de passe", "password")));
                add |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                add |= ui.add_enabled(!w.entry.is_empty(), egui::Button::new(tr!("Ajouter", "Add"))).clicked();
            });
            ui.checkbox(&mut w.reveal, tr!("Afficher les caractères", "Show characters"));
            if let Some(m) = &w.message {
                ui.colored_label(pal.weak, m);
            }
            if locked + sealed > 0 {
                ui.add_space(8.0);
                ui.strong(tr!("Archives chiffrées de la preuve, qu'aucun mot de passe connu n'a ouvertes", "Encrypted archives in the evidence that no known password has opened"));
                for p in &places {
                    ui.add(egui::Label::new(RichText::new(p).monospace().small()).truncate());
                }
                if locked + sealed > places.len() {
                    ui.weak(trf!("… et {} autre(s).", "… and {} other(s).", locked + sealed - places.len()));
                }
                if locked > 0 {
                    ui.label(trf!("{locked} dont la liste des fichiers est chiffrée : elles se rouvrent avec un nouveau mot de passe.", "{locked} whose file list is encrypted: they reopen with a new password."));
                }
                if sealed > 0 {
                    ui.label(trf!("{sealed} inventoriée(s), au contenu chiffré : leurs fichiers se lisent dès qu'un mot de passe qui convient est donné.", "{sealed} inventoried, with encrypted content: their files can be read as soon as a suitable password is given."));
                }
                retry = ui
                    .add_enabled(!list.is_empty(), egui::Button::new(tr!("Essayer de nouveau les mots de passe", "Try the passwords again")))
                    .on_hover_text(tr!("Rouvre les archives à la liste chiffrée ; sinon, identifie de nouveau les fichiers des archives au contenu chiffré", "Reopens the archives with an encrypted list; otherwise, identifies again the files of archives with encrypted content"))
                    .clicked();
            }
            ui.add_space(6.0);
            ui.weak(tr!("Un mot de passe retiré n'est plus essayé ; une archive qu'il a déjà ouverte reste lisible jusqu'à la fermeture de la preuve.", "A removed password is no longer tried; an archive it has already opened stays readable until the evidence is closed."));
            forget = !list.is_empty() && ui.button(tr!("Oublier tous les mots de passe", "Forget all passwords")).clicked();
        });
        self.passwords_window.open = open;
        if !open {
            self.passwords_window.entry.clear();
            self.passwords_window.message = None;
        }
        if add && !self.passwords_window.entry.is_empty() {
            let entry = std::mem::take(&mut self.passwords_window.entry);
            self.add_password(&entry);
        }
        if let Some(n) = remove {
            if self.sh.passwords.remove(n) {
                self.log(trf!("Archives chiffrées : mot de passe n°{n} retiré.", "Encrypted archives: password no. {n} removed."));
                self.sh.thumbs.forget_documents();
            }
        }
        if forget {
            let all = self.sh.passwords.list();
            for (n, _) in &all {
                self.sh.passwords.remove(*n);
            }
            self.log(trf!("Archives chiffrées : les {} mot(s) de passe de la session oubliés.", "Encrypted archives: the session's {} password(s) forgotten.", all.len()));
            self.sh.thumbs.forget_documents();
        }
        if retry {
            self.retry_encrypted();
        }
    }

    /// Fenêtre de déverrouillage d'un volume chiffré.
    fn unlock_window(&mut self, ctx: &egui::Context) {
        let Some(v) = self.unlock.volume else { return };
        let Some(vol) = self.sh.ev.as_ref().and_then(|ev| ev.volumes.get(v).cloned()) else {
            self.unlock = UnlockDialog::default();
            return;
        };
        let Some(opener) = vol.unlock.clone() else {
            self.unlock = UnlockDialog::default();
            return;
        };
        let pal = self.sh.pal;
        let busy = self.unlock.job.is_some();
        let (mut open, mut submit) = (true, false);
        let d = &mut self.unlock;
        egui::Window::new(tr!("Déverrouiller un volume chiffré", "Unlock an encrypted volume")).open(&mut open).collapsible(false).resizable(false).default_width(460.0).show(ctx, |ui| {
            ui.label(RichText::new(vol.title()).strong());
            ui.add_space(4.0);
            ui.label(opener.prompt());
            ui.add_space(6.0);
            let edit = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut d.secret).password(!d.reveal).desired_width(f32::INFINITY).hint_text(tr!("mot de passe ou clé de secours", "password or recovery key")),
            );
            if !busy && d.job.is_none() && d.error.is_none() && d.secret.is_empty() && !edit.has_focus() {
                edit.request_focus();
            }
            submit |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.checkbox(&mut d.reveal, tr!("Afficher les caractères", "Show characters"));
            ui.weak(tr!("Le secret sert seulement à calculer la clé du volume, en mémoire : il n'est ni enregistré ni écrit dans le journal, et la preuve n'est pas modifiée.", "The secret only serves to compute the volume key, in memory: it is neither saved nor written to the log, and the evidence is not modified."));
            if let Some(e) = &d.error {
                ui.colored_label(pal.deleted, e);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if busy {
                    ui.spinner();
                    ui.label(tr!("Vérification, puis lecture du volume…", "Verifying, then reading the volume…"));
                } else {
                    submit |= ui.add_enabled(!d.secret.is_empty(), egui::Button::new(tr!("Déverrouiller", "Unlock"))).clicked();
                }
            });
        });
        if !open && !busy {
            self.unlock = UnlockDialog::default();
            return;
        }
        if submit && !busy && !self.unlock.secret.is_empty() {
            if let Some(why) = self.start_refusal(tr!("Déverrouillage", "Unlocking")) {
                self.unlock.error = Some(why);
                return;
            }
            if let Some(what) = self.replacing() {
                self.unlock.error = Some(trf!("Attendez la fin de {what}, qui remplacera la preuve affichée.", "Wait for {what} to finish, which will replace the displayed evidence."));
                return;
            }
            let Some(ev) = self.sh.ev.clone() else { return };
            let secret = std::mem::take(&mut self.unlock.secret);
            self.unlock.error = None;
            self.log(trf!("Déverrouillage demandé : {}.", "Unlocking requested: {}.", vol.place()));
            let job = self.new_job(JobKind::Unlock, tr!("Déverrouillage du volume", "Unlocking the volume"));
            self.unlock.job = Some(job.id);
            jobs::spawn_unlock(self.sh.bus.clone(), job, ev, v, secret);
        }
    }

    /// Un traitement est terminé : on présente son résultat.
    fn finish(&mut self, report: Report) {
        let set = match report {
            Report::Entropy(items) => {
                let hits: Vec<Key> = items.into_iter().filter(|&k| self.sh.meta(k).entropy.is_some_and(|e| e.verdict.is_encrypted())).collect();
                if hits.is_empty() {
                    self.log(tr!("Aucun fichier ne présente de profil chiffré.", "No file shows an encrypted profile."));
                    self.show_log = true;
                    return;
                }
                HitSet { title: trf!("Chiffrement probable ({})", "Probable encryption ({})", hits.len()), items: hits, detail: HashMap::new(), hex_query: None }
            }
            Report::Known(items) => {
                let mut flagged = Vec::new();
                let (mut known, mut unhashed, mut incomplets) = (0usize, 0usize, 0usize);
                for k in &items {
                    if self.sh.hashes.get(k).is_some_and(|h| !h.complete()) {
                        incomplets += 1;
                        continue;
                    }
                    match self.sh.hashes.get(k).map(|h| self.sh.hashsets.lookup(h)) {
                        Some(Some((ListKind::Flagged, _))) => flagged.push(*k),
                        Some(Some((ListKind::Known, _))) => known += 1,
                        Some(None) => {}
                        None => unhashed += 1,
                    }
                }
                self.log(trf!(
                    "Jeux d'empreintes : {} fichier(s) À SIGNALER, {known} connu(s){}{}.", "Hash sets: {} file(s) NOTABLE, {known} known{}{}.",
                    flagged.len(),
                    if unhashed > 0 { trf!(", {unhashed} sans empreinte (illisibles)", ", {unhashed} without hash (unreadable)") } else { String::new() },
                    if incomplets > 0 { trf!(", {incomplets} à l'empreinte incomplète (octets non lus), NON COMPARÉ(S)", ", {incomplets} with an incomplete hash (bytes not read), NOT COMPARED") } else { String::new() }
                ));
                self.show_log = true;
                if flagged.is_empty() {
                    return;
                }
                let detail = flagged.iter().filter_map(|k| self.sh.known(*k).map(|(_, n)| (*k, trf!("liste « {n} »", "list “{n}”")))).collect();
                HitSet { title: trf!("À signaler ({})", "Notable ({})", flagged.len()), items: flagged, detail, hex_query: None }
            }
        };
        self.push_tab(Target::Hits(Arc::new(set)));
    }

    /// Ligne du journal qui suit le fichier en cours de chaque traitement qui le
    /// publie : une seule par traitement, réécrite sur place à chaque image.
    fn live_lines(&mut self, ctx: &egui::Context) {
        if self.jobs.is_empty() {
            return;
        }
        // Tant qu'un traitement tourne, l'interface se redessine d'elle-même :
        // barre d'avancement et fichier en cours restent à jour, même quand un
        // seul fichier prend longtemps.
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
        for job in &self.jobs {
            let item = job.item();
            if item.is_empty() {
                continue;
            }
            let text = trf!("{} — fichier en cours : {item}", "{} — current file: {item}", job.label());
            match self.live.get(&job.id) {
                Some(&(i, _)) => {
                    if let Some(line) = self.log.get_mut(i).filter(|l| l.1 != text) {
                        line.1 = text;
                        self.journal_view.touch(i);
                    }
                }
                None => {
                    self.log.push((now(), text));
                    self.live.insert(job.id, (self.log.len() - 1, job.label()));
                }
            }
        }
    }

    /// Fin d'un traitement : sa ligne « fichier en cours » dit comment il s'est terminé.
    fn finish_live(&mut self, id: u64) {
        let Some((i, title)) = self.live.remove(&id) else { return };
        let Some(job) = self.jobs.iter().find(|j| j.id == id) else { return };
        let item = job.item();
        let text = if job.failed.load(Ordering::Relaxed) {
            trf!("{title} — interrompu par une erreur pendant le traitement de : {item}", "{title} — interrupted by an error while processing: {item}")
        } else if job.cancel.load(Ordering::Relaxed) {
            trf!("{title} — arrêté à la demande ; dernier fichier traité : {item}", "{title} — stopped on request; last file processed: {item}")
        } else {
            trf!("{title} — fini ; dernier fichier traité : {item}", "{title} — finished; last file processed: {item}")
        };
        if let Some(line) = self.log.get_mut(i) {
            line.1 = text;
            self.journal_view.touch(i);
        }
    }

    fn active_tab(&mut self) -> Option<&mut Tab> {
        let id = self.sh.active_tab?;
        self.dock.iter_all_tabs_mut().map(|(_, t)| t).find(|t| t.id == id)
    }

    fn run_actions(&mut self) {
        for action in std::mem::take(&mut self.sh.actions) {
            match action {
                Action::OpenTab(t) => self.push_tab(t),
                Action::OpenUnverified => self.crc_window.open = true,
                Action::Navigate(t) => match self.active_tab() {
                    Some(tab) => tab.navigate(t),
                    None => self.push_tab(t),
                },
                Action::DetectIcons(keys, ask) => self.request_icons(keys, ask),
                Action::OpenHex(k) => {
                    self.push_tab(Target::File(k.0, k.1));
                    if let Some(tab) = self.active_tab() {
                        tab.view = View::Hex;
                    }
                }
                Action::Export { items, enfants } => self.ouvrir_export(items, enfants),
                Action::ExportListing(items) => self.export_listing(items),
                Action::Hash(items) => {
                    let portee = trf!("{} élément(s) choisi(s)", "{} item(s) chosen", items.len());
                    self.start_hashes(items, &portee);
                }
                Action::Entropy(items, report) => {
                    let portee = trf!("{} élément(s) choisi(s)", "{} item(s) chosen", items.len());
                    self.start_entropy(items, report, portee);
                }
                Action::Unlock(v) => {
                    if self.unlock.job.is_none() {
                        self.unlock = UnlockDialog { volume: Some(v), ..Default::default() };
                    }
                }
                Action::Expand { keys, documents, recursive, open } => {
                    let portee = if open.is_some() { tr!("conteneur ouvert d'un double-clic", "container opened by double-click").to_string() } else { trf!("{} élément(s) choisi(s)", "{} item(s) chosen", keys.len()) };
                    self.start_expand(keys, documents, recursive, open, portee);
                }
                Action::Tag(keys) => {
                    // Une balise de plus : le champ part vide, celles déjà portées sont listées.
                    self.tag_dialog = TagDialog { keys, nom: String::new(), focus: true };
                }
                Action::ApplyBalise(keys, label) => self.pose_balise(keys, &label),
                Action::RetireBalise(keys, label) => {
                    self.retire_balise(&keys, &label);
                }
                Action::ManageBalises => self.balise_manage.show(),
                Action::IndexDialog => self.ouvrir_index(),
                Action::HashSetsDialog => self.hashsets_open = true,
                Action::OpenExternal(key) => self.open_external(key, false),
            }
        }
    }

    /// Lance le calcul des empreintes de l'image entière (s'il n'est pas déjà en cours).
    fn start_image_hash(&mut self) {
        let quoi = crate::support::quoi(self.sh.ev.as_deref());
        if self.sh.ev.is_none() || !self.may_start(quoi.empreintes()) {
            return;
        }
        if let Some(ev) = self.sh.ev.clone() {
            let job = self.new_job(JobKind::ImageHash, quoi.empreintes());
            let what = if ev.verifier.is_some() { tr!("vérification propre au format, puis MD5, SHA-1 et SHA-256 du flux brut", "format's own verification, then MD5, SHA-1 and SHA-256 of the raw stream") } else { tr!("MD5, SHA-1 et SHA-256 du flux brut", "MD5, SHA-1 and SHA-256 of the raw stream") };
            self.run_started(RunKind::ImageHash, job.id, quoi.entiere().into(), what.into());
            jobs::spawn_image_hash(self.sh.bus.clone(), job, ev);
        }
    }

    /// Éléments sélectionnés dans l'onglet actif, dossiers compris : ce que les
    /// balises et les exports visent (un dossier balisé l'est lui-même, pas son
    /// contenu ; un dossier exporté l'est avec tout son contenu).
    fn active_items(&self) -> Vec<Key> {
        let id = self.sh.active_tab;
        self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| Some(t.id) == id).map(|t| t.selected_items()).unwrap_or_default()
    }

    /// Emplacements des premiers éléments, pour le journal : « P1/a.jpg, P1/b.jpg … ».
    fn places(&self, keys: &[Key]) -> String {
        let Some(ev) = &self.sh.ev else { return String::new() };
        let list: Vec<String> = keys.iter().take(20).map(|k| format!("{}{}", ev.volumes[k.0 as usize].short_place(), ev.volumes[k.0 as usize].catalog.path(k.1))).collect();
        format!("{}{}", list.join(", "), if keys.len() > 20 { " …" } else { "" })
    }

    /// Pose une balise sur ces éléments, sans fenêtre (balise existante, Ctrl+1 à
    /// Ctrl+9, menu Balises).
    fn pose_balise(&mut self, keys: Vec<Key>, label: &str) {
        let Some(label) = balises::clean(label) else { return };
        if keys.is_empty() {
            return;
        }
        let new = !self.sh.balises().iter().any(|(l, _)| *l == label);
        self.sh.tag_names.insert(label.clone());
        balises::pose(&mut self.sh.tags, &keys, &label);
        self.sh.meta_version += 1;
        self.run_instant(RunKind::Tags, trf!("{} élément(s)", "{} item(s)", keys.len()), trf!("balise « {label} » posée", "tag “{label}” applied"));
        self.log(trf!("Balise « {label} »{} posée sur {} élément(s) : {}.", "Tag “{label}”{} applied to {} item(s): {}.", if new { tr!(" (nouvelle)", " (new)") } else { "" }, keys.len(), self.places(&keys)));
    }

    /// Retire une balise de ceux de ces éléments qui la portent ; leurs autres
    /// balises restent. Rend le nombre d'éléments dont elle a été retirée.
    fn retire_balise(&mut self, keys: &[Key], label: &str) -> usize {
        let had: Vec<Key> = keys.iter().copied().filter(|k| self.sh.tags.get(k).is_some_and(|b| b.contains(label))).collect();
        let n = balises::unpose(&mut self.sh.tags, &had, label);
        if n > 0 {
            self.sh.meta_version += 1;
            self.run_instant(RunKind::Tags, trf!("{n} élément(s)", "{n} item(s)"), trf!("balise « {label} » retirée", "tag “{label}” removed"));
            self.log(trf!("Balise « {label} » retirée de {n} élément(s) : {}.", "Tag “{label}” removed from {n} item(s): {}.", self.places(&had)));
        }
        n
    }

    /// Crée une balise sans la poser.
    fn create_balise(&mut self, name: String) {
        self.sh.tag_names.insert(name.clone());
        self.run_instant(RunKind::Tags, tr!("aucun élément", "no item").into(), trf!("balise « {name} » créée", "tag “{name}” created"));
        self.log(trf!("Balise « {name} » créée, posée sur aucun élément.", "Tag “{name}” created, applied to no item."));
    }

    /// Fenêtres du menu Balises : « Ajouter une balise » et « Gérer les balises ».
    fn balise_windows(&mut self, ctx: &egui::Context) {
        if !self.balise_add.open && !self.balise_manage.open {
            return;
        }
        let pal = self.sh.pal;
        let selection = self.active_items();
        let list = self.sh.balises();
        if let Some(added) = self.balise_add.ui(ctx, selection.len(), &list, &pal) {
            if added.apply && !selection.is_empty() {
                self.pose_balise(selection.clone(), &added.name);
            } else {
                self.create_balise(added.name);
            }
        }
        if !self.balise_manage.open {
            return;
        }
        let in_selection: HashMap<String, usize> = balises::dans(&self.sh.tags, &selection).into_iter().collect();
        let list = self.sh.balises();
        if let Some(action) = self.balise_manage.ui(ctx, ManageInput { balises: &list, selection: selection.len(), in_selection: &in_selection }, &pal) {
            self.manage_balise(action, selection);
        }
    }

    /// Ce que demande la fenêtre « Gérer les balises » ; `selection` : les
    /// éléments sélectionnés de l'onglet actif, fichiers et dossiers.
    fn manage_balise(&mut self, action: ManageAction, selection: Vec<Key>) {
        match action {
            ManageAction::Create(name) => self.create_balise(name),
            ManageAction::Show(label) => {
                let items = balises::items(&self.sh.tags, &label);
                self.push_tab(Target::Hits(Arc::new(HitSet { title: trf!("Balise « {label} » ({})", "Tag “{label}” ({})", items.len()), items, detail: HashMap::new(), hex_query: None })));
            }
            ManageAction::Pose(label) => self.pose_balise(selection, &label),
            ManageAction::Unpose(label) => {
                self.retire_balise(&selection, &label);
            }
            ManageAction::Rename { from, to } => {
                let merged = self.sh.balises().iter().any(|(l, _)| *l == to);
                let n = balises::rename(&mut self.sh.tags, &mut self.sh.tag_names, &from, &to);
                for (_, tab) in self.dock.iter_all_tabs_mut() {
                    tab.balise_renamed(&from, Some(&to));
                }
                self.sh.meta_version += 1;
                self.run_instant(RunKind::Tags, trf!("{n} élément(s)", "{n} item(s)"), trf!("balise « {from} » renommée « {to} »", "tag “{from}” renamed “{to}”"));
                self.log(trf!(
                    "Balise « {from} » renommée « {to} » sur {n} élément(s){}.", "Tag “{from}” renamed “{to}” on {n} item(s){}.",
                    if merged { tr!(", réunie à la balise de ce nom qui existait déjà", ", merged with the existing tag of that name") } else { "" }
                ));
            }
            ManageAction::Delete(label) => {
                let n = balises::delete(&mut self.sh.tags, &mut self.sh.tag_names, &label);
                for (_, tab) in self.dock.iter_all_tabs_mut() {
                    tab.balise_renamed(&label, None);
                }
                self.sh.meta_version += 1;
                self.run_instant(RunKind::Tags, trf!("{n} élément(s)", "{n} item(s)"), trf!("balise « {label} » supprimée", "tag “{label}” deleted"));
                self.log(trf!("Balise « {label} » supprimée : retirée de {n} élément(s).", "Tag “{label}” deleted: removed from {n} item(s)."));
            }
        }
    }

    /// Fenêtre « Baliser » : les balises que portent déjà les éléments visés,
    /// chacune avec « Retirer », et le nom d'une balise à leur ajouter (à côté
    /// de celles qu'ils portent : un élément peut en porter plusieurs).
    fn tag_window(&mut self, ctx: &egui::Context) {
        if self.tag_dialog.keys.is_empty() {
            return;
        }
        let n = self.tag_dialog.keys.len();
        let portees = balises::dans(&self.sh.tags, &self.tag_dialog.keys);
        let existantes = self.sh.balises();
        let pal = self.sh.pal;
        let (mut open, mut poser, mut fermer) = (true, false, false);
        let mut retirer: Option<String> = None;
        let d = &mut self.tag_dialog;
        egui::Window::new(tr!("Baliser", "Tag")).open(&mut open).collapsible(false).resizable(false).default_width(420.0).show(ctx, |ui| {
            ui.label(if n == 1 { tr!("Un élément.", "One item.").to_string() } else { trf!("{n} éléments : la balise est ajoutée à chacun.", "{n} items: the tag is added to each.") });
            ui.add_space(2.0);
            if portees.is_empty() {
                ui.weak(if n == 1 { tr!("Il ne porte aucune balise.", "It bears no tag.") } else { tr!("Ils ne portent aucune balise.", "They bear no tag.") });
            } else {
                ui.label(tr!("Balises déjà posées", "Tags already applied"));
                for (label, c) in &portees {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).strong());
                        if n > 1 {
                            ui.label(RichText::new(trf!("({c} sur {n})", "({c} of {n})")).color(pal.weak));
                        }
                        if ui.small_button(tr!("Retirer", "Remove")).on_hover_text(tr!("Retire cette balise ; les autres restent", "Removes this tag; the others stay")).clicked() {
                            retirer = Some(label.clone());
                        }
                    });
                }
            }
            ui.add_space(6.0);
            ui.label(tr!("Ajouter une balise", "Add a tag"));
            let r = ui.add(egui::TextEdit::singleline(&mut d.nom).hint_text(tr!("à verser au dossier, photo suspecte…", "to add to the file, suspicious photo…")).desired_width(f32::INFINITY));
            if std::mem::take(&mut d.focus) {
                r.request_focus();
            }
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let nom = balises::clean(&d.nom);
            if let Some(nom) = nom.as_deref() {
                let note = if portees.get(nom) == Some(&n) {
                    Some(tr!("Déjà posée sur la sélection.", "Already applied to the selection."))
                } else {
                    existantes.iter().any(|(l, _)| l == nom).then_some(tr!("Balise existante : elle s'ajoute à celles déjà posées.", "Existing tag: it is added to those already applied."))
                };
                if let Some(note) = note {
                    ui.label(RichText::new(note).small().color(pal.weak));
                }
            }
            ui.weak(tr!("Reprise dans le rapport d'examen, la liste des fichiers et l'affaire ; notée au journal de la session.", "Shown in the examination report, the file list and the case; noted in the session log."));
            ui.horizontal(|ui| {
                poser = ui.add_enabled(nom.is_some(), egui::Button::new(tr!("Poser", "Apply"))).clicked() || (enter && nom.is_some());
                fermer = ui.button(tr!("Fermer", "Close")).clicked();
            });
        });
        if let Some(label) = retirer {
            let keys = self.tag_dialog.keys.clone();
            self.retire_balise(&keys, &label);
        }
        if poser {
            let keys = std::mem::take(&mut self.tag_dialog.keys);
            let nom = std::mem::take(&mut self.tag_dialog.nom);
            self.pose_balise(keys, &nom);
        } else if fermer || !open {
            self.tag_dialog = TagDialog::default();
        }
    }

    /// Fenêtre des jeux d'empreintes : import des listes, comparaison.
    fn hashsets_window(&mut self, ctx: &egui::Context) {
        if !self.hashsets_open {
            return;
        }
        let (mut open, mut import, mut compare, mut remove) = (true, None, None, None);
        let pal = self.sh.pal;
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, self.scope_label(Scope::Image))];
        egui::Window::new(tr!("Jeux d'empreintes", "Hash sets")).open(&mut open).collapsible(false).resizable(false).default_width(480.0).show(ctx, |ui| {
            ui.label(tr!("Listes d'empreintes MD5, SHA-1 ou SHA-256 : texte, CSV de la NSRL (RDS), sortie de md5sum…", "MD5, SHA-1 or SHA-256 hash lists: text, NSRL CSV (RDS), md5sum output…"));
            if self.sh.hashsets.is_empty() {
                ui.weak(tr!("Aucune liste importée.", "No list imported."));
            }
            for (i, l) in self.sh.hashsets.lists.iter().enumerate() {
                ui.horizontal(|ui| {
                    let text = RichText::new(trf!("{} — {} empreinte(s), {}", "{} — {} hash(es), {}", l.name, l.hashes.len(), l.kind.label()));
                    ui.label(if l.kind == ListKind::Flagged { text.color(pal.deleted) } else { text });
                    if ui.small_button(tr!("Retirer", "Remove")).clicked() {
                        remove = Some(i);
                    }
                });
            }
            ui.horizontal(|ui| {
                if ui.button(tr!("Importer une liste de fichiers connus (à écarter)…", "Import a list of known files (to set aside)…")).clicked() {
                    import = Some(ListKind::Known);
                }
                if ui.button(tr!("Importer une liste à signaler…", "Import a notable list…")).clicked() {
                    import = Some(ListKind::Flagged);
                }
            });
            ui.separator();
            ui.label(tr!("Comparer : les empreintes manquantes sont calculées, puis la colonne « Jeu d'empreintes » est remplie.", "Compare: missing hashes are computed, then the “Hash set” column is filled."));
            for (scope, label) in &labels {
                if ui.add_enabled(!self.sh.hashsets.is_empty(), egui::Button::new(trf!("Comparer : {label}", "Compare: {label}"))).clicked() {
                    compare = Some(*scope);
                }
            }
        });
        if let Some(i) = remove {
            let l = self.sh.hashsets.lists.remove(i);
            self.log(trf!("Jeu d'empreintes retiré : {}.", "Hash set removed: {}.", l.name));
            self.sh.meta_version += 1;
        }
        if let Some(kind) = import {
            if let Some(p) = rfd::FileDialog::new().set_title(tr!("Liste d'empreintes", "Hash list")).pick_file() {
                match std::fs::read(&p) {
                    Ok(bytes) => {
                        let hashes = case::parse_hashes(&String::from_utf8_lossy(&bytes));
                        let name = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
                        self.log(trf!("Jeu d'empreintes importé ({}) : {name}, {} empreinte(s).", "Hash set imported ({}): {name}, {} hash(es).", kind.label(), hashes.len()));
                        self.sh.hashsets.lists.push(case::HashList { name, kind, hashes });
                        self.sh.meta_version += 1;
                    }
                    Err(e) => self.log(trf!("Liste d'empreintes {} illisible : {e}.", "Hash list {} unreadable: {e}.", p.display())),
                }
            }
        }
        if let Some(scope) = compare {
            let (items, label) = self.scope(scope);
            self.log(trf!("Comparaison aux jeux d'empreintes : {label} ({} fichier(s)).", "Comparison with the hash sets: {label} ({} file(s)).", items.len()));
            match self.start_hashes(items.clone(), &label) {
                Started::Job(job) => self.reports.push((job, Report::Known(items))),
                Started::Nothing => self.finish(Report::Known(items)),
                Started::Refused => {}
            }
            self.hashsets_open = false;
        }
        if !open {
            self.hashsets_open = false;
        }
    }

    /// Enregistre l'affaire : le dernier traitement de chaque catégorie et ses
    /// résultats. Une fenêtre demande d'abord ses numéros (`affaire_window`).
    /// Construite et écrite en arrière-plan ; l'interface reste libre.
    fn save_affaire(&mut self) {
        if self.sh.ev.is_none() || self.refuse_save_while_loading() {
            return;
        }
        if self.busy(JobKind::AffaireSave) {
            self.log(tr!("Un enregistrement de l'affaire est déjà en cours.", "A case save is already in progress."));
            self.show_log = true;
            return;
        }
        self.affaire_fenetre = Some(true);
    }

    /// Fenêtre « Enregistrer l'affaire » : n° de procédure et n° d'affaire,
    /// les mêmes que ceux de la fenêtre du rapport, puis le choix du fichier.
    fn affaire_window(&mut self, ctx: &egui::Context) {
        let Some(vient_d_ouvrir) = self.affaire_fenetre else { return };
        self.affaire_fenetre = Some(false);
        let (mut open, mut suite, mut annuler) = (true, false, false);
        let faible = self.sh.pal.weak;
        egui::Window::new(tr!("Enregistrer l'affaire", "Save the case")).open(&mut open).collapsible(false).resizable(false).default_width(460.0).show(ctx, |ui| {
            egui::Grid::new("affaire_numeros").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                let mut champ = |ui: &mut egui::Ui, libelle: &str, valeur: &mut String, premier: bool| {
                    ui.label(libelle);
                    let r = ui.add(egui::TextEdit::singleline(valeur).desired_width(300.0).hint_text(tr!("texte libre", "free text")));
                    if premier && vient_d_ouvrir {
                        r.request_focus();
                    }
                    suite |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.end_row();
                };
                champ(ui, tr!("N° de procédure (PV)", "Procedure no."), &mut self.rapport.procedure, true);
                champ(ui, tr!("N° de l'affaire", "Case no."), &mut self.rapport.affaire, false);
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(tr!("Gardés dans le fichier de l'affaire, montrés dans le titre de la fenêtre et repris par le rapport d'examen. Ils peuvent rester vides.", "Kept in the case file, shown in the window title and reused by the examination report. They may be left empty.")).small().color(faible),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                suite |= ui.button(tr!("Choisir où l'enregistrer…", "Choose where to save it…")).clicked();
                annuler = ui.button(tr!("Annuler", "Cancel")).clicked();
            });
        });
        if suite {
            self.affaire_fenetre = None;
            self.choisir_fichier_affaire();
        } else if !open || annuler {
            self.affaire_fenetre = None;
        }
    }

    /// Demande le fichier de l'affaire, et l'enregistre.
    fn choisir_fichier_affaire(&mut self) {
        let default = tr!("affaire_oexplore.json", "oexplore_case.json").to_string();
        let mut dialog = rfd::FileDialog::new().set_title(tr!("Enregistrer l'affaire", "Save the case")).add_filter(tr!("Affaire OExplore", "OExplore case"), &["json"]);
        match &self.affaire_path {
            Some(p) => {
                if let Some(dir) = p.parent() {
                    dialog = dialog.set_directory(dir);
                }
                dialog = dialog.set_file_name(p.file_name().map_or(default, |f| f.to_string_lossy().into_owned()));
            }
            None => dialog = dialog.set_file_name(default),
        }
        let Some(path) = dialog.save_file() else { return };
        self.save_affaire_to(path);
    }

    /// Chargement d'une affaire en cours (sa preuve rouverte, ses résultats pas
    /// encore rétablis) : enregistrer maintenant écrirait une affaire presque
    /// vide, à la place de celle qui se charge (proposée par défaut). Refusé.
    fn refuse_save_while_loading(&mut self) -> bool {
        if !self.affaire_job.is_some_and(|j| j.1) {
            return false;
        }
        self.log(
            tr!("Enregistrement de l'affaire refusé : son chargement n'est pas fini (preuve contrôlée, fichiers carvés et objets enfants remis en place, \
             résultats rattachés). Enregistrée maintenant, elle n'aurait pas encore ses résultats. Attendez la fin du chargement.", "Case save refused: its loading is not finished (evidence checked, carved files and child objects put back, results attached). Saved now, it would not yet have its results. Wait for the loading to finish."),
        );
        self.show_log = true;
        true
    }

    /// Enregistre l'affaire dans `path` (choisi par l'examinateur).
    fn save_affaire_to(&mut self, path: PathBuf) {
        let Some(ev) = self.sh.ev.clone() else { return };
        if self.refuse_save_while_loading() {
            return;
        }
        // Traitements encore en cours : l'affaire garde ce qu'ils ont déjà produit.
        let mut running: Vec<&str> = self.run_jobs.values().map(|k| k.label()).collect();
        running.sort_unstable();
        running.dedup();
        if !running.is_empty() {
            self.log(trf!(
                "Traitement(s) en cours ({}) : l'affaire garde ce qui est déjà calculé et les note comme inachevés ; la suite n'y sera pas, enregistrez de nouveau une fois qu'ils sont finis.", "Task(s) running ({}): the case keeps what is already computed and notes them as unfinished; what follows will not be in it, save again once they are finished.",
                running.join(", ")
            ));
            self.show_log = true;
        }
        let mut idents = Vec::new();
        let mut entropy = Vec::new();
        for (v, metas) in self.sh.meta.iter().enumerate() {
            for (id, m) in metas.iter().enumerate() {
                let key = (v as u16, id as u32);
                if let Some(i) = m.ident {
                    idents.push((key, i));
                }
                if let Some(e) = m.entropy {
                    entropy.push((key, e));
                }
            }
        }
        let snapshot = affaire::Snapshot {
            ev,
            hashes: self.sh.hashes.iter().map(|(k, h)| (*k, h.clone())).collect(),
            tags: self.sh.tags_affaire(),
            tag_names: self.sh.tag_names.iter().cloned().collect(),
            idents,
            entropy,
            os: self.os_reports.clone(),
            browser: self.browser_reports.clone(),
            image_hash: self.image_hash.clone(),
            integrity: self.integrity.clone(),
            runs: self.runs.clone(),
            pending: self.affaire_pending.clone(),
            contenu: self.sh.contenu.couverture.iter().map(|(k, c)| (*k, c.clone())).collect(),
            index: self.sh.contenu.index.clone().map(|i| (i, self.sh.contenu.shas.clone())),
            fuseau: self.fuseau_preuve.as_ref().map(|x| x.0.clone()),
            numeros: crate::titre::Numeros::new(&self.rapport.procedure, &self.rapport.affaire),
        };
        if self.sh.contenu.job.is_some() {
            self.log(tr!("Indexation du contenu en cours : l'affaire garde les segments déjà écrits ; enregistrez de nouveau une fois l'indexation finie.", "Content indexing running: the case keeps the segments already written; save again once the indexing is finished."));
        }
        self.log(trf!("Enregistrement de l'affaire dans {}…", "Saving the case to {}…", path.display()));
        let job = self.new_job(JobKind::AffaireSave, tr!("Enregistrement de l'affaire", "Saving the case"));
        jobs::spawn_save_affaire(self.sh.bus.clone(), job, snapshot, path);
    }

    /// Charge une affaire : le fichier est lu, puis la preuve qu'il désigne est
    /// ouverte, et ses résultats rétablis (voir `affaire_read`, `start_restore`).
    fn load_affaire(&mut self) {
        if !self.can_open() {
            return;
        }
        let picked = rfd::FileDialog::new().set_title(tr!("Charger une affaire", "Load a case")).add_filter(tr!("Affaire OExplore", "OExplore case"), &["json"]).add_filter(tr!("Tous les fichiers", "All files"), &["*"]).pick_file();
        let Some(p) = picked else { return };
        self.log(trf!("Lecture de l'affaire {}…", "Reading case {}…", p.display()));
        let job = self.new_job(JobKind::AffaireLoad, tr!("Lecture de l'affaire", "Reading the case"));
        jobs::spawn_read_affaire(self.sh.bus.clone(), job, p);
    }

    /// Fichier d'affaire lu : sa preuve est ouverte (cherchée auprès de
    /// l'examinateur si elle n'est plus à sa place).
    fn affaire_read(&mut self, id: u64, path: PathBuf, result: Result<(Box<Affaire>, String), String>) {
        // La lecture est finie : elle n'empêche plus d'ouvrir la preuve.
        self.jobs.retain(|j| j.id != id);
        let (a, sha256) = match result {
            Ok(x) => x,
            Err(e) => {
                self.log(trf!("Affaire {} illisible : {e}.", "Case {} unreadable: {e}.", path.display()));
                self.show_log = true;
                return;
            }
        };
        self.show_log = true;
        if !self.can_open() {
            self.log(trf!("Affaire {} lue, mais une preuve a été ouverte entre-temps : fermez-la, puis chargez l'affaire de nouveau.", "Case {} read, but evidence was opened in the meantime: close it, then load the case again.", path.display()));
            return;
        }
        self.log(trf!(
                "Affaire lue : {} (SHA-256 {sha256}) — enregistrée le {} avec OExplore {} ; preuve {} ; {}.", "Case read: {} (SHA-256 {sha256}) — saved on {} with OExplore {}; evidence {}; {}.",
                path.display(),
                when(&a.enregistree),
                a.oexplore,
                a.preuve.chemin,
                a.summary()
            ));
        // Affaire d'avant la cinquante-huitième passe : examinateur et dossier y
        // étaient inscrits ; ils ne sont plus réglés ni écrits, mais restent dits.
        if !a.examinateur.trim().is_empty() || !a.dossier.trim().is_empty() {
            self.log(trf!("Affaire enregistrée par « {} », dossier « {} ».", "Case saved by “{}”, file “{}”.", a.examinateur.trim(), a.dossier.trim()));
        }
        // De même, les commentaires de balise : ils ne sont pas repris, et c'est dit.
        let commentaires = a.balises.iter().filter(|b| !b.commentaire.trim().is_empty()).count();
        if commentaires > 0 {
            self.log(trf!(
                "{commentaires} commentaire(s) de balise de cette affaire ne sont pas repris : les balises n'ont plus de commentaire. \
                 Ils restent dans le fichier de l'affaire tant qu'il n'est pas remplacé par un nouvel enregistrement.", "{commentaires} tag comment(s) of this case are not carried over: tags no longer have comments. They remain in the case file as long as it is not replaced by a new save."
            ));
            self.show_log = true;
        }
        let mut evidence = PathBuf::from(&a.preuve.chemin);
        if !evidence.exists() && a.preuve.nature != "disque" {
            let title = trf!("Preuve introuvable à l'emplacement enregistré ({}) : où se trouve-t-elle ?", "Evidence not found at the saved location ({}): where is it?", a.preuve.chemin);
            let dialog = rfd::FileDialog::new().set_title(title);
            let picked = if matches!(a.preuve.nature.as_str(), "logique" | "dossier") {
                dialog.pick_folder()
            } else {
                match evidence.file_name() {
                    Some(name) => dialog.set_file_name(name.to_string_lossy()).pick_file(),
                    None => dialog.pick_file(),
                }
            };
            match picked {
                Some(p) => {
                    self.log(trf!(
                        "Preuve désignée : {} (l'affaire indique {}). Son identité est contrôlée avant que quoi que ce soit ne soit rétabli.", "Evidence designated: {} (the case indicates {}). Its identity is checked before anything is restored.",
                        p.display(),
                        a.preuve.chemin
                    ));
                    evidence = p;
                }
                None => {
                    self.log(tr!("Chargement de l'affaire abandonné : preuve introuvable.", "Case loading abandoned: evidence not found."));
                    return;
                }
            }
        }
        let logical = a.preuve.nature == "logique";
        self.pending_affaire = Some(*a);
        self.open_with(evidence, logical);
        self.affaire_path = Some(path);
    }

    /// La preuve de l'affaire vient d'être ouverte : ses résultats sont rétablis en arrière-plan.
    fn start_restore(&mut self) {
        let (Some(a), Some(ev)) = (self.pending_affaire.take(), self.sh.ev.clone()) else { return };
        // Le fuseau de l'affaire attend qu'elle soit reconnue comme celle de la preuve.
        self.affaire_horodatage = a.horodatage.clone();
        self.affaire_numeros_lus = Some(a.numeros());
        self.log(tr!("Affaire : contrôle de la preuve, puis rétablissement des résultats…", "Case: checking the evidence, then restoring the results…"));
        let job = self.new_job(JobKind::AffaireLoad, tr!("Chargement de l'affaire", "Loading the case"));
        self.affaire_job = Some((job.id, true));
        jobs::spawn_restore_affaire(self.sh.bus.clone(), job, ev, a, self.expand_base(), self.affaire_path.clone());
    }

    /// Nouvel essai des résultats en attente, après un changement de la preuve
    /// (objets enfants extraits, volume déverrouillé).
    fn retry_pending(&mut self) {
        if self.affaire_pending.is_empty() {
            return;
        }
        if self.affaire_job.is_some() {
            self.affaire_retry = true;
            return;
        }
        let Some(ev) = self.sh.ev.clone() else { return };
        let job = self.new_job(JobKind::AffaireLoad, tr!("Résultats de l'affaire en attente", "Pending case results"));
        self.affaire_job = Some((job.id, false));
        jobs::spawn_retry_affaire(self.sh.bus.clone(), job, ev, self.affaire_pending.clone(), self.expand_base());
    }

    /// Ajoute les résultats retrouvés, sans remplacer ce que la session a déjà
    /// calculé (plus récent). Retourne le nombre d'empreintes, balises,
    /// signatures et mesures d'entropie ajoutées.
    fn apply_found(&mut self, f: affaire::Found) -> [usize; 4] {
        use std::collections::hash_map::Entry;
        let mut n = [0usize; 4];
        for (k, h) in f.hashes {
            if let Entry::Vacant(e) = self.sh.hashes.entry(k) {
                e.insert(h);
                n[0] += 1;
            }
        }
        // Les balises de l'affaire s'ajoutent à celles que l'élément porte déjà :
        // aucune n'est retirée, une balise déjà posée n'est pas comptée deux fois.
        for (k, t) in f.tags {
            let Some(label) = balises::clean(&t.label) else { continue };
            self.sh.tag_names.insert(label.clone());
            if self.sh.tags.entry(k).or_default().insert(label) {
                n[1] += 1;
            }
        }
        let ev = self.sh.ev.clone();
        for (k, i) in f.idents {
            // Affaire enregistrée quand une zone brute (espace non alloué…) prenait encore le type de ses premiers octets.
            let brute = ev.as_ref().and_then(|e| e.volumes.get(k.0 as usize)?.catalog.nodes.get(k.1 as usize)).is_some_and(|n| n.is_raw_area());
            let i = if brute { Ident::default() } else { i };
            if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)).filter(|m| m.ident.is_none()) {
                m.ident = Some(i);
                n[2] += 1;
            }
        }
        for (k, e) in f.entropy {
            if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)).filter(|m| m.entropy.is_none()) {
                m.entropy = Some(e);
                n[3] += 1;
            }
        }
        self.sh.meta_version += 1;
        n
    }

    /// Compare des empreintes de l'image à celles déjà connues (calculées plus tôt ou rechargées).
    fn compare_image_hash(&mut self, old: &Hashes, new: &Hashes) {
        if affaire::same_hashes(old, new) {
            return;
        }
        let text = if old.complete() && new.complete() {
            trf!(
                "ATTENTION : empreintes de l'image DIFFÉRENTES de celles connues jusqu'ici (calculées plus tôt ou enregistrées dans l'affaire : MD5 {} · SHA-1 {} · SHA-256 {}). La preuve a changé, ou ce n'est pas la même.", "WARNING: image hashes DIFFERENT from those known so far (computed earlier or saved in the case: MD5 {} · SHA-1 {} · SHA-256 {}). The evidence has changed, or it is not the same one.",
                old.md5, old.sha1, old.sha256
            )
        } else {
            trf!(
                "Empreintes de l'image différentes de celles connues jusqu'ici (MD5 {}), mais l'une des deux est incomplète (octets illisibles) : la comparaison ne conclut pas.", "Image hashes different from those known so far (MD5 {}), but one of the two is incomplete (unreadable bytes): the comparison is inconclusive.",
                old.md5
            )
        };
        self.log(text);
        self.show_log = true;
    }

    /// Résultat d'un rattachement : chargement de l'affaire, ou nouvel essai
    /// des résultats en attente.
    fn affaire_restored(&mut self, id: u64, base: Arc<Evidence>, mut r: affaire::Restored) {
        // Preuve fermée entre-temps (le rattachement n'est plus attendu) : écarté.
        let Some((_, initial)) = self.affaire_job.filter(|j| j.0 == id) else { return };
        self.affaire_job = None;
        let horodatage = if initial { self.affaire_horodatage.take() } else { None };
        let numeros = if initial { self.affaire_numeros_lus.take() } else { None };
        let same = self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base));
        if initial {
            self.show_log = true;
            // Rien de l'affaire n'est appliqué : elle n'est pas l'affaire de cette preuve.
            if r.cancelled || !r.refused.is_empty() || !same {
                self.affaire_path = None;
            }
            if r.cancelled {
                self.log(tr!("Chargement de l'affaire arrêté à la demande : rien n'a été rétabli ; la preuve reste ouverte.", "Case loading stopped on request: nothing was restored; the evidence remains open."));
                return;
            }
            if !r.refused.is_empty() {
                self.log(trf!("ATTENTION : affaire NON appliquée, la preuve ouverte n'est pas celle de l'affaire : {}. Rien n'a été rétabli.", "WARNING: case NOT applied, the open evidence is not that of the case: {}. Nothing was restored.", r.refused.join(tr!(" ; ", "; "))));
                for w in &r.warnings {
                    self.log(format!("  · {w}"));
                }
                return;
            }
            if !same {
                self.log(tr!("Affaire : la preuve a changé pendant le chargement, rien n'a été rétabli ; fermez-la et chargez l'affaire de nouveau.", "Case: the evidence changed during loading, nothing was restored; close it and load the case again."));
                return;
            }
        } else if !same {
            // La preuve a changé pendant l'essai : il est refait sur la nouvelle.
            self.retry_pending();
            return;
        } else if r.cancelled {
            // Arrêté (à la demande, ou faute de mémoire) : rien n'a été rattaché, et les
            // résultats en attente restent tels quels, avec l'affaire.
            self.affaire_retry = false;
            self.log(trf!(
                "Rattachement des résultats de l'affaire en attente arrêté : les {} résultat(s) restent en attente (et enregistrés avec l'affaire) ; \
                 ils seront essayés de nouveau au prochain changement de la preuve (extraction, carving, déverrouillage).", "Attachment of the pending case results stopped: the {} result(s) remain pending (and saved with the case); they will be tried again at the next change of the evidence (extraction, carving, unlocking).",
                self.affaire_pending.entries()
            ));
            return;
        }
        if let Some(h) = horodatage {
            self.restore_fuseau(h);
        }
        // Les numéros de l'affaire remplacent ceux de la session, même vides :
        // ceux d'une autre affaire ne doivent pas passer dans celle-ci.
        if let Some(n) = numeros {
            (self.rapport.procedure, self.rapport.affaire) = (n.procedure.clone(), n.affaire.clone());
            self.affaire_numeros = Some(n);
        }
        let (carved, expanded, children) = (r.carved, r.expanded, r.children);
        self.merge_unverified(&r.unverified);
        // Archives chiffrées réextraites sans mot de passe connu : le mot de passe
        // donné ensuite les rouvre (liste chiffrée) ou les fait identifier (contenu chiffré).
        let (locked_before, sealed_before) = (self.archives_verrouillees.len(), self.archives_scellees.len());
        for e in &r.extracted {
            self.archives_verrouillees.remove(&(e.vol as u16, e.node));
        }
        self.archives_verrouillees.extend(r.locked.iter().map(|&(v, id)| (v as u16, id)));
        self.archives_scellees.extend(r.sealed.iter().map(|&(v, id)| (v as u16, id)));
        let new_locked = self.archives_verrouillees.len().saturating_sub(locked_before);
        let new_sealed = self.archives_scellees.len().saturating_sub(sealed_before);
        if initial && expanded > 0 {
            // Le bilan par conteneur n'est pas enregistré avec l'affaire : celui-ci est refait de la réextraction.
            let run = self.runs.get(RunKind::Expand).cloned().unwrap_or_default();
            let mut formats: Vec<(&'static str, usize)> = Vec::new();
            for e in &r.extracted {
                match formats.iter_mut().find(|f| f.0 == e.format) {
                    Some(f) => f.1 += 1,
                    None => formats.push((e.format, 1)),
                }
            }
            formats.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            let report = oexplore_engine::container::Report {
                containers: expanded,
                children,
                formats,
                extracted: r.extracted.clone(),
                problems: r.problems.clone(),
                locked: r.locked.clone(),
                sealed: r.sealed.clone(),
                ..Default::default()
            };
            let details = trf!("{} Réextrait au chargement de l'affaire.", "{} Re-extracted when the case was loaded.", self.expand_details());
            self.keep_last_children(Arc::new(ChildrenReport { scope: run.portee, debut: run.debut, details, report }), false);
        }
        if let Some(ev) = r.ev {
            for (v, vol) in ev.volumes.iter().enumerate() {
                if let Some(m) = self.sh.meta.get_mut(v) {
                    m.resize(vol.catalog.nodes.len(), Meta::default());
                }
            }
            self.sh.ev = Some(Arc::new(ev));
            self.sh.meta_version += 1;
        }
        // Contenu indexé : l'index rangé à côté de l'affaire (segments vérifiés),
        // puis ce que l'indexation avait fait de chaque fichier.
        let mut contenu_note = String::new();
        match r.index.take() {
            Some(Ok((index, shas))) => {
                let dossier = r.index_ref.as_ref().map_or_else(String::new, |x| x.dossier.clone());
                contenu_note = trf!(
                    "Contenu indexé rechargé depuis « {dossier} » : {} document(s), {} segment(s) ({}), tous conformes à leur SHA-256 et au manifeste enregistré avec l'affaire.", "Indexed content reloaded from “{dossier}”: {} document(s), {} segment(s) ({}), all matching their SHA-256 and the manifest saved with the case.",
                    index.documents(),
                    index.segments.len(),
                    fmt_size(index.octets())
                );
                self.sh.contenu.remplacer(Some(index), shas);
            }
            Some(Err(e)) => {
                self.log(trf!(
                    "ATTENTION : contenu indexé NON rechargé ({e}). La recherche dans le contenu ne porte sur rien tant que l'indexation n'est pas refaite (Traitements > Indexer le contenu).", "WARNING: indexed content NOT reloaded ({e}). Content search covers nothing until the indexing is redone (Processing > Index the content)."
                ));
                r.found.contenu.clear();
                r.pending.contenu.clear();
            }
            None => {}
        }
        let docs_max = self.sh.contenu.documents();
        let mut couverts = 0usize;
        for (k, c) in std::mem::take(&mut r.found.contenu) {
            // Un document hors de l'index : référence incohérente.
            if c.docs.iter().any(|&d| d >= docs_max) {
                r.invalid += 1;
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = self.sh.contenu.couverture.entry(k) {
                e.insert(c);
                couverts += 1;
            }
        }
        if couverts > 0 {
            self.sh.meta_version += 1;
        }
        // Balises créées sans élément : le catalogue de l'affaire.
        self.sh.tag_names.extend(r.tag_names.iter().filter_map(|n| balises::clean(n)));
        let [hashes, tags, idents, entropy] = self.apply_found(r.found);
        let before = self.affaire_pending.entries();
        self.affaire_pending = r.pending;
        let waiting = self.affaire_pending.entries();
        // Les traitements de l'affaire d'abord, avant ses rapports : seul le dernier de chaque catégorie est gardé.
        // Un traitement lancé pendant le chargement (empreinte de l'image à l'ouverture) est plus récent.
        if initial {
            for k in RunKind::ALL {
                if self.runs.get(k).is_none() {
                    *self.runs.slot(k) = r.runs.get(k).cloned();
                }
            }
        }
        // Rapports rétablis (au chargement, ou à leur tour après un déverrouillage) : chacun dans son onglet.
        let (os, nav) = (r.os.len(), r.navigation.len());
        let nav_entries: usize = r.navigation.iter().flat_map(|n| &n.sources).map(|s| s.extract.entries.len()).sum();
        if !r.os.is_empty() {
            self.keep_last_results(RunKind::Os);
        }
        if !r.navigation.is_empty() {
            self.keep_last_results(RunKind::Browser);
        }
        for rep in r.os {
            let rep = Arc::new(rep);
            self.os_reports.push(rep.clone());
            self.push_tab(Target::Os(rep));
        }
        for rep in r.navigation {
            let rep = Arc::new(rep);
            self.browser_reports.push(rep.clone());
            self.push_tab(Target::Browser(rep));
        }
        if initial {
            match (self.image_hash.clone(), r.image_hash) {
                (None, Some(h)) => self.image_hash = Some(h),
                (Some(cur), Some(h)) => self.compare_image_hash(&h, &cur),
                _ => {}
            }
            if self.integrity.is_none() {
                self.integrity = r.integrity;
            }
            self.log(trf!(
                    "Affaire chargée : {hashes} empreinte(s) de fichiers, {idents} signature(s), {entropy} mesure(s) d'entropie, {tags} balise(s), \
                     {carved} fichier(s) carvé(s) remis dans « $Carving », {expanded} conteneur(s) réextrait(s) ({children} objet(s) enfant(s)), \
                     {nav_entries} élément(s) de navigation web ({nav} onglet(s)), {os} analyse(s) du système rouverte(s){}.", "Case loaded: {hashes} file hash(es), {idents} signature(s), {entropy} entropy measurement(s), {tags} tag(s), {carved} carved file(s) put back in “$Carving”, {expanded} container(s) re-extracted ({children} child object(s)), {nav_entries} web browsing artifact(s) ({nav} tab(s)), {os} system analysis(es) reopened{}.",
                    if self.image_hash.is_some() { tr!(", empreintes de l'image", ", image hashes") } else { "" }
                ));
            for k in RunKind::ALL {
                if let Some(run) = self.runs.get(k) {
                    let details = if run.details.is_empty() { String::new() } else { format!(" ({})", run.details) };
                    self.log(trf!("  · {} : dernier traitement le {}, sur {}{details} — {}.", "  · {}: last task on {}, on {}{details} — {}.", capitalize(k.label()), when(&run.debut), run.portee, run.etat));
                }
            }
            if !contenu_note.is_empty() || couverts > 0 {
                self.log(trf!("{contenu_note} Couverture de l'indexation rétablie pour {couverts} fichier(s).", "{contenu_note} Indexing coverage restored for {couverts} file(s)."));
            }
            for w in &r.warnings {
                self.log(trf!("ATTENTION : {w}.", "WARNING: {w}."));
            }
            for n in &r.notes {
                self.log(trf!("Objets enfants : {n}.", "Child objects: {n}."));
            }
            if r.links_lost > 0 {
                self.log(trf!(
                    "Analyses du système et éléments de navigation web : {} renvoi(s) vers un fichier non retrouvé dans la preuve rouverte ; les résultats restent, sans lien vers leur fichier.", "System analyses and web browsing artifacts: {} reference(s) to a file not found in the reopened evidence; the results remain, without a link to their file.",
                    r.links_lost
                ));
            }
            if waiting > 0 {
                let locked = if r.pending_locked > 0 { trf!(", dont {} sur un volume encore verrouillé (déverrouillez-le)", ", of which {} on a volume still locked (unlock it)", r.pending_locked) } else { String::new() };
                self.log(trf!(
                    "{waiting} résultat(s) en attente de leur élément, absent de la preuve telle qu'elle vient d'être ouverte{locked}. \
                     Ils seront rattachés dès que leurs éléments réapparaîtront (déverrouillage, carving, extraction), et restent enregistrés avec l'affaire en attendant.", "{waiting} result(s) waiting for their item, absent from the evidence as just opened{locked}. They will be attached as soon as their items reappear (unlocking, carving, extraction), and remain saved with the case in the meantime."
                ));
            }
        } else if hashes + tags + idents + entropy + carved + expanded + os + nav + couverts > 0 {
            self.log(trf!(
                "Affaire : {} résultat(s) en attente rattaché(s) ({hashes} empreinte(s), {idents} signature(s), {entropy} mesure(s) d'entropie, {tags} balise(s), \
                 {carved} fichier(s) carvé(s), {expanded} conteneur(s) réextrait(s), {nav} extraction(s) de navigation web, {os} analyse(s) du système) ; {waiting} encore en attente.", "Case: {} pending result(s) attached ({hashes} hash(es), {idents} signature(s), {entropy} entropy measurement(s), {tags} tag(s), {carved} carved file(s), {expanded} container(s) re-extracted, {nav} web browsing extraction(s), {os} system analysis(es)); {waiting} still pending.",
                before.saturating_sub(waiting)
            ));
            for w in &r.warnings {
                self.log(trf!("ATTENTION : {w}.", "WARNING: {w}."));
            }
        }
        if !initial && new_locked + new_sealed > 0 {
            self.log(trf!(
                "Archives chiffrées qu'aucun mot de passe connu n'ouvre : {new_locked} dont la liste des fichiers est chiffrée, {new_sealed} au contenu chiffré ; Traitements > Mots de passe des archives…", "Encrypted archives that no known password opens: {new_locked} whose file list is encrypted, {new_sealed} with encrypted content; Processing > Archive passwords…"
            ));
        }
        if r.invalid > 0 {
            self.log(trf!("Affaire : {} référence(s) incohérente(s) dans le fichier (élément ou valeur inconnus), ignorée(s).", "Case: {} inconsistent reference(s) in the file (unknown item or value), ignored.", r.invalid));
        }
        if std::mem::take(&mut self.affaire_retry) {
            self.retry_pending();
        }
    }

    /// Recherche dans le contenu de l'onglet actif, si son filtre en a une.
    fn active_content_query(&self) -> Option<crate::contenu::Demande> {
        let id = self.sh.active_tab?;
        self.dock.iter_all_tabs().find(|(_, t)| t.id == id).and_then(|(_, t)| t.content_query())
    }

    /// Panneau Propriétés : ce que l'indexation a fait du fichier, et les
    /// extraits qui répondent à la recherche dans le contenu de l'onglet actif.
    fn contenu_proprietes(&mut self, ui: &mut egui::Ui, key: Key, name: &str) {
        let pal = self.sh.pal;
        let Some(c) = self.sh.contenu.couverture.get(&key).cloned() else {
            if self.sh.contenu.index.is_some() || !self.sh.contenu.couverture.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.weak(tr!("Contenu indexé", "Indexed content"));
                    ui.label(tr!("non : pas encore traité par l'indexation", "no: not yet processed by the indexing"));
                });
            }
            return;
        };
        let texte = match &c.etat {
            oexplore_engine::texte::Etat::Indexe => trf!("oui : {} document(s), {} mot(s)", "yes: {} document(s), {} word(s)", c.docs.len(), self.sh.contenu.mots(key)),
            oexplore_engine::texte::Etat::Ecarte(r) if !c.docs.is_empty() => trf!("contenu écarté ({r}) ; slack indexé", "content set aside ({r}); slack indexed"),
            e => trf!("non, {}", "no, {}", e.libelle()),
        };
        ui.horizontal_wrapped(|ui| {
            ui.weak(tr!("Contenu indexé", "Indexed content"));
            if matches!(c.etat, oexplore_engine::texte::Etat::Echec(_)) {
                ui.colored_label(pal.deleted, texte);
            } else {
                ui.label(texte);
            }
        });
        let q = self.active_content_query();
        if !c.docs.is_empty() && ui.small_button(tr!("Afficher le texte extrait", "Show the extracted text")).on_hover_text(tr!("Le texte tel qu'il a été indexé, partie par partie ; la recherche de l'onglet y est surlignée", "The text as it was indexed, part by part; the tab's search is highlighted in it")).clicked() {
            self.texte_fenetre = Some(crate::contenu::TexteFenetre::new(&self.sh.contenu, key, name.to_string(), q.clone()));
        }
        let Some(q) = q else { return };
        let Some(r) = self.sh.contenu.reponse(&q) else { return };
        let crate::contenu::Reponse::Trouve { recherche, docs } = &*r else { return };
        let gen = self.sh.contenu.generation;
        if !matches!(&self.extraits, Some((k, qq, g, _)) if *k == key && *qq == q && *g == gen) {
            let v = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.sh.contenu.extraits(key, docs, recherche, 6))).unwrap_or_default();
            self.extraits = Some((key, q.clone(), gen, Arc::new(v)));
        }
        let Some((_, _, _, ex)) = &self.extraits else { return };
        if ex.is_empty() {
            return;
        }
        let ex = ex.clone();
        ui.add_space(4.0);
        ui.weak(trf!("Extraits pour {}", "Excerpts for {}", q.decrire()));
        let police = egui::FontId::proportional(crate::theme::pt(12.0));
        for (partie, e) in ex.iter() {
            if !partie.is_empty() {
                ui.label(RichText::new(partie).small().color(pal.weak));
            }
            let texte = format!("{}{}{}", if e.avant { "… " } else { "" }, e.texte, if e.apres { " …" } else { "" });
            let decale = if e.avant { "… ".len() } else { 0 };
            let marques: Vec<std::ops::Range<usize>> = e.marques.iter().map(|m| m.start + decale..m.end + decale).collect();
            let job = crate::contenu::surligne(&texte, &marques, police.clone(), ui.visuals().text_color(), pal.accent.gamma_multiply(0.45));
            ui.add(egui::Label::new(job).wrap());
        }
    }

    /// Fenêtre du texte extrait d'un fichier.
    fn texte_window(&mut self, ctx: &egui::Context) {
        if let Some(w) = &mut self.texte_fenetre {
            if !w.show(ctx, &self.sh.contenu, &self.sh.pal) {
                self.texte_fenetre = None;
            }
        }
    }

    /// Exporte la liste de ces éléments (les éléments sélectionnés dans
    /// l'onglet actif, ou ceux du clic droit), en CSV ou en bodyfile : un
    /// dossier y figure avec tout son contenu (sans les objets enfants des
    /// conteneurs, comme l'export par défaut). Rien n'est copié.
    fn export_listing(&mut self, selection: Vec<Key>) {
        let Some(ev) = self.sh.ev.clone() else { return };
        if selection.is_empty() {
            self.log(tr!("Liste des éléments sélectionnés : aucun élément sélectionné dans l'onglet actif.", "List of selected items: no item selected in the active tab."));
            self.show_log = true;
            return;
        }
        if !self.may_start(tr!("Liste des éléments sélectionnés", "List of selected items")) {
            return;
        }
        let items = crate::exporter::elements(&ev, &selection, false);
        let dialog = rfd::FileDialog::new().set_title(tr!("Liste des éléments sélectionnés", "List of selected items")).set_file_name(tr!("liste_elements.csv", "item_list.csv"));
        let dialog = dialog.add_filter("CSV", &["csv"]).add_filter("bodyfile (TSK, mactime)", &["body", "txt"]);
        let Some(path) = dialog.save_file() else { return };
        let body = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("body") || e.eq_ignore_ascii_case("txt"));
        let kind = if body { jobs::ListingKind::Bodyfile } else { jobs::ListingKind::Csv };
        let mut ctx = jobs::ListingContext { horloge: self.sh.horloge.clone(), ..Default::default() };
        let forme = if body {
            // Le bodyfile a son format, fixé par The Sleuth Kit : il ne suit pas les colonnes.
            ctx.hashes = items.iter().filter_map(|&k| self.sh.hash(k).map(|h| (k, h.clone()))).collect();
            "bodyfile".to_string()
        } else {
            // Le CSV : les colonnes affichées dans l'onglet actif (celui de la sélection), dans leur ordre.
            ctx.colonnes = match self.active_tab_ref() {
                Some(t) => t.colonnes_export(&self.sh, &items),
                None => crate::tab::ColonnesExport::relever(&self.sh, None, &items),
            };
            ctx.empreinte = self.settings.export_empreinte;
            trf!(
                "CSV : {} colonne(s) affichée(s){}", "CSV: {} column(s) shown{}",
                ctx.colonnes.len(),
                if ctx.empreinte { tr!(", et le SHA-256 de chaque fichier, calculé pendant l'écriture", ", and the SHA-256 of each file, computed while writing") } else { tr!(", sans empreinte", ", without hash") }
            )
        };
        let dossiers = items.iter().filter(|k| ev.volumes[k.0 as usize].node(k.1).is_dir).count();
        self.log(trf!(
            "Liste des éléments sélectionnés ({} sélectionné(s) : {} ; {} ligne(s), dont {dossiers} dossier(s), contenu des dossiers compris) vers {} lancée ; {forme}.", "List of selected items ({} selected: {}; {} row(s), of which {dossiers} folder(s), folder contents included) to {} started; {forme}.",
            selection.len(),
            self.places(&selection),
            items.len(),
            path.display()
        ));
        let job = self.new_job(JobKind::Export, tr!("Liste des éléments sélectionnés", "List of selected items"));
        jobs::spawn_listing(self.sh.bus.clone(), job, ev, items, path, kind, ctx);
    }

    /// Fenêtre « Rapport d'examen » : à sa demande, le rapport est lancé.
    fn rapport_window(&mut self, ctx: &egui::Context) {
        if !self.rapport.open {
            return;
        }
        if self.sh.ev.is_none() {
            self.rapport.open = false;
            return;
        }
        let elements = self.sh.tags.values().filter(|b| !b.is_empty()).count();
        let balises = self.sh.tags.values().flatten().collect::<std::collections::BTreeSet<_>>().len();
        let multiples = self.sh.tags.values().filter(|b| b.len() > 1).count();
        let pal = self.sh.pal;
        // Un traitement en cours : la fenêtre le dit et attend, la demande n'est pas perdue.
        let occupe = self.start_refusal(tr!("Rapport d'examen", "Examination report"));
        if let Some(demande) = self.rapport.ui(ctx, elements, balises, multiples, occupe.as_deref(), &pal) {
            self.rapport_prefs = self.rapport.preferences();
            self.start_rapport(demande);
        }
    }

    /// Lance le rapport d'examen : les éléments balisés, rangés, avec ce que
    /// l'interface en sait (type, jeu d'empreintes, sorte d'aperçu). Un
    /// élément qui porte plusieurs balises y figure sous chacune.
    fn start_rapport(&mut self, demande: crate::rapport::Demande) {
        let Some(ev) = self.sh.ev.clone() else { return };
        if !self.may_start(tr!("Rapport d'examen", "Examination report")) {
            return;
        }
        let valide = |k: &Key| ev.volumes.get(k.0 as usize).is_some_and(|v| (k.1 as usize) < v.catalog.nodes.len());
        let mut elements: Vec<crate::rapport::Element> = Vec::new();
        for (k, b) in self.sh.tags.iter().filter(|(k, b)| !b.is_empty() && valide(k)) {
            let ident = self.sh.ident(*k);
            let dossier = ev.volumes[k.0 as usize].node(k.1).is_dir;
            let balises: Vec<String> = b.iter().cloned().collect();
            let jeu = self.sh.known(*k).map(|(kind, name)| (kind == ListKind::Flagged, format!("{} ({name})", kind.label())));
            for label in b {
                elements.push(crate::rapport::Element {
                    key: *k,
                    balise: label.clone(),
                    balises: balises.clone(),
                    type_nom: ident.type_label().to_string(),
                    jeu: jeu.clone(),
                    apercu: if dossier { None } else { crate::thumbs::kind_for(&ident) },
                });
            }
        }
        crate::rapport::ranger(&ev, &mut elements);
        self.log(trf!(
            "Rapport d'examen ({}) de {} élément(s) balisé(s), avec la copie de leurs fichiers et l'image de leur aperçu, vers {} lancé.", "Examination report ({}) of {} tagged item(s), with a copy of their files and the image of their preview, to {} started.",
            demande.format.extension().to_uppercase(),
            elements.iter().map(|e| e.key).collect::<HashSet<Key>>().len(),
            demande.dossier.display()
        ));
        let ctx = crate::rapport::Contexte {
            image_hash: self.image_hash.clone(),
            integrity: self.integrity.clone(),
            runs: self.runs.clone(),
            horloge: self.sh.horloge.clone(),
            passwords: self.sh.passwords.clone(),
            media: self.sh.media.clone(),
            scenes: self.sh.thumbs.video_scenes(),
        };
        let job = self.new_job(JobKind::Export, tr!("Rapport d'examen", "Examination report"));
        crate::rapport::spawn(self.sh.bus.clone(), job, ev, demande, elements, ctx);
    }

    /// Ce que l'onglet actif affiche quand rien n'y est sélectionné : un lieu
    /// (disque, volume, dossier), ou un conteneur ouvert (un fichier). `None`
    /// si des éléments sont sélectionnés, ou pour les autres onglets.
    fn shown_place(&self) -> Option<Result<placeview::Place, Key>> {
        let ev = self.sh.ev.as_ref()?;
        let id = self.sh.active_tab?;
        let tab = self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| t.id == id)?;
        if tab.has_selection() {
            return None;
        }
        match (&tab.target, placeview::place_of(ev, &tab.target)) {
            (_, Some(place)) => Some(Ok(place)),
            (Target::Dir(v, id), None) if ev.volumes.get(*v as usize).is_some_and(|vol| (*id as usize) < vol.catalog.nodes.len()) => Some(Err((*v, *id))),
            _ => None,
        }
    }

    /// Fichier dont les panneaux Propriétés et Aperçu montrent le détail : le
    /// conteneur qu'affiche l'onglet s'il n'y a rien de sélectionné, rien pour
    /// un disque, un volume ou un dossier, sinon l'élément actif.
    fn shown_key(&self) -> Option<Key> {
        match self.shown_place() {
            Some(Err(key)) => Some(key),
            Some(Ok(_)) => None,
            None => self.sh.inspect,
        }
    }

    /// Feuille du panneau Propriétés pour un lieu, gardée tant que la preuve, le
    /// lieu et le fuseau ne changent pas (un changement de fuseau la défait).
    fn place_sheet(&mut self, ev: &Arc<Evidence>, place: placeview::Place) -> Arc<placeview::Sheet> {
        if let Some((e, p, sheet)) = &self.place_cache {
            // Preuve remplacée (carving, objets enfants) : les comptes sont à refaire.
            if Arc::ptr_eq(e, ev) && *p == place {
                return sheet.clone();
            }
        }
        // Calculée sur le fil de l'interface, d'après des octets de la preuve : une
        // structure piégée qui échapperait aux contrôles ne doit pas fermer OExplore.
        let horloge = &self.sh.horloge;
        let sheet = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| placeview::sheet(ev, &place, horloge)))
            .unwrap_or_else(|_| placeview::unavailable(ev, &place));
        let sheet = Arc::new(sheet);
        self.place_cache = Some((ev.clone(), place, sheet.clone()));
        sheet
    }

    fn properties(&mut self, ui: &mut egui::Ui) {
        // Rien de sélectionné dans la liste : le disque, le volume ou le dossier
        // que montre l'onglet, c'est-à-dire ce que désigne l'arborescence.
        if let (Some(ev), Some(Ok(place))) = (self.sh.ev.clone(), self.shown_place()) {
            let sheet = self.place_sheet(&ev, place);
            placeview::show(ui, &sheet, &self.sh.pal);
            return;
        }
        let (Some(ev), Some(key)) = (self.sh.ev.clone(), self.shown_key()) else {
            ui.weak(tr!("Sélectionnez un fichier pour voir ses propriétés.", "Select a file to see its properties."));
            return;
        };
        let vol = &ev.volumes[key.0 as usize];
        let node = vol.node(key.1);
        let (ident, meta) = (self.sh.ident(key), self.sh.meta(key));
        let pal = self.sh.pal;
        // Les photos sont interrogées une fois pour leurs données EXIF.
        let photo = !node.is_dir && ident.by_content && (matches!(ident.type_name(), "JPEG" | "HEIF / AVIF" | "PNG" | "WebP") || ident.is_a("TIFF"));
        if photo && self.sh.exif_requested.insert(key) {
            jobs::spawn_exif(self.sh.bus.clone(), ev.clone(), key);
        }
        if self.sh.selection_count > 1 {
            ui.label(trf!("{} éléments sélectionnés. Détail de l'élément actif :", "{} items selected. Detail of the active item:", self.sh.selection_count));
            ui.add_space(4.0);
        }
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.label(RichText::new(&node.name).strong().size(crate::theme::pt(16.0)));
            ui.add(egui::Label::new(RichText::new(format!("{}{}", vol.place(), vol.catalog.path(key.1))).monospace().color(pal.weak)).wrap());
            ui.add_space(6.0);
            let row = |ui: &mut egui::Ui, k: &str, v: String| {
                ui.horizontal_wrapped(|ui| {
                    ui.weak(k);
                    ui.label(v);
                });
            };
            row(ui, tr!("État", "Status"), node.status.label().to_string());
            match self.sh.tags.get(&key).filter(|b| !b.is_empty()).cloned() {
                Some(b) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(if b.len() > 1 { tr!("Balises", "Tags") } else { tr!("Balise", "Tag") });
                        ui.label(RichText::new(crate::balises::texte(&b)).strong());
                        if ui.small_button(tr!("Modifier…", "Edit…")).on_hover_text(tr!("Ajouter une balise, ou retirer l'une de celles-ci", "Add a tag, or remove one of these")).clicked() {
                            self.sh.actions.push(Action::Tag(vec![key]));
                        }
                    });
                }
                None => {
                    if ui.small_button(tr!("🏷 Baliser…", "🏷 Tag…")).clicked() {
                        self.sh.actions.push(Action::Tag(vec![key]));
                    }
                }
            }
            if let Some((kind, list)) = self.sh.known(key) {
                let text = trf!("Jeu d'empreintes : {} (liste « {list} »)", "Hash set: {} (list “{list}”)", kind.label());
                if kind == ListKind::Flagged {
                    ui.colored_label(pal.deleted, RichText::new(text).strong());
                } else {
                    ui.weak(text);
                }
            }
            if let Some(h) = self.sh.hash(key).filter(|h| !h.complete()) {
                ui.colored_label(pal.deleted, trf!("Empreintes INCOMPLÈTES : {} octet(s) n'ont pas pu être lus (image tronquée ?).", "INCOMPLETE hashes: {} byte(s) could not be read (truncated image?).", h.missing));
            }
            let nested = Kin::nested(&vol.catalog, key.1);
            row(ui, tr!("Parenté", "Lineage"), if nested { tr!("Enfant, et lui-même parent de ses objets enfants", "Child, and itself parent of its child objects").into() } else { Kin::of(&vol.catalog, key.1).label().to_string() });
            if !node.is_dir {
                row(ui, tr!("Taille", "Size"), trf!("{} ({} octets)", "{} ({} bytes)", fmt_size(node.size), node.size));
                let readable = vol.data_len(key.1);
                if readable != node.size {
                    row(ui, tr!("Lisible", "Readable"), trf!("{readable} octets", "{readable} bytes"));
                }
                let c = vol.completeness(key.1);
                if c.is_complete() {
                    row(ui, tr!("Intégrité", "Integrity"), tr!("Complet : tout le contenu est présent dans la preuve", "Complete: all the content is present in the evidence").into());
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(tr!("Intégrité", "Integrity"));
                        ui.colored_label(pal.deleted, RichText::new(crate::tab::integrity_text(c)).strong())
                            .on_hover_text(crate::tab::integrity_detail(c, node.size));
                    });
                }
                self.contenu_proprietes(ui, key, &node.name);
            }
            let reference = match vol.fs {
                oexplore_engine::volume::FsKind::Ntfs => tr!("Enregistrement MFT", "MFT record"),
                oexplore_engine::volume::FsKind::Fat12 | oexplore_engine::volume::FsKind::Fat16 | oexplore_engine::volume::FsKind::Fat32 => tr!("Premier cluster", "First cluster"),
                oexplore_engine::volume::FsKind::HfsPlus => "CNID",
                oexplore_engine::volume::FsKind::Iso9660 => tr!("Bloc de départ", "Starting block"),
                _ => "Inode",
            };
            // Objet enfant : son conteneur, et sa place dedans.
            let parent_container = vol.catalog.container_of(key.1);
            if let Some(c) = parent_container {
                ui.horizontal_wrapped(|ui| {
                    ui.weak(tr!("Conteneur", "Container"));
                    ui.add(egui::Label::new(RichText::new(vol.catalog.path(c)).monospace()).wrap());
                });
                if ui.small_button(tr!("Afficher le conteneur", "Show the container")).on_hover_text(tr!("Ouvre le dossier qui contient le fichier conteneur", "Opens the folder containing the container file")).clicked() {
                    self.sh.actions.push(Action::Navigate(Target::Dir(key.0, vol.node(c).parent)));
                }
            }
            let children = vol.catalog.children(key.1).len();
            if !node.is_dir && children > 0 {
                let mut all = Vec::new();
                vol.catalog.descendants(key.1, &mut all);
                let files = all.iter().filter(|&&i| !vol.node(i).is_dir).count();
                row(ui, tr!("Objets enfants", "Child objects"), trf!("{files} fichier(s) extrait(s), sous-dossiers compris", "{files} file(s) extracted, subfolders included"));
                if ui.small_button(tr!("📂 Ouvrir le contenu", "📂 Open the content")).clicked() {
                    self.sh.actions.push(Action::Navigate(Target::Dir(key.0, key.1)));
                }
            } else if !node.is_dir
                && (container::archive_kind(&ident, &node.ext()).is_some()
                    || container::is_document_container(&ident)
                    || container::is_database_container(&ident, &node.ext())
                    || crate::mail::kind(&ident, &node.ext()).is_some_and(|k| k != crate::mail::Kind::Pst))
                && ui.small_button(tr!("📦 Extraire les objets enfants", "📦 Extract child objects")).clicked()
            {
                self.sh.actions.push(Action::Expand { keys: vec![key], documents: true, recursive: false, open: None });
            }
            let embedded = node.flags & F_EMBEDDED != 0;
            if embedded {
                // Objet enfant : son rang dans le conteneur tient lieu de référence (pas de dossier).
                if !node.is_dir {
                    row(ui, tr!("Rang dans le conteneur", "Rank in the container"), node.fs_ref.to_string());
                }
            } else if let Some(level) = oexplore_engine::carve::reliability(node) {
                let color = if level.is_reliable() { ui.visuals().text_color() } else { pal.mismatch };
                ui.colored_label(color, trf!("Fiabilité : {}", "Reliability: {}", level.label()));
                ui.label(level.explain());
                if node.flags & oexplore_engine::carve::F_CARVE_UNREADABLE != 0 {
                    ui.colored_label(pal.deleted, tr!("Des secteurs illisibles, lus comme des zéros, se trouvent dans ce fichier.", "Unreadable sectors, read as zeros, are in this file."));
                }
            } else {
                row(ui, reference, node.fs_ref.to_string());
            }
            let horloge = self.sh.horloge.clone();
            let full = |st: oexplore_engine::catalog::Stamp| horloge.full(st, node.precision, node.basis);
            for (i, k) in [tr!("Créé", "Created"), tr!("Modifié", "Modified"), tr!("Accédé", "Accessed")].iter().enumerate() {
                if let Some(st) = node.stamp(i) {
                    row(ui, k, full(st));
                }
            }
            if let Some(owner) = node.extra.as_ref().and_then(|e| e.owner.as_ref()) {
                row(ui, tr!("Propriétaire", "Owner"), owner.to_string());
            }
            if let Some(extra) = &node.extra {
                let ntfs = vol.fs == oexplore_engine::volume::FsKind::Ntfs;
                for (k, st) in [
                    (if ntfs { tr!("Enregistrement MFT modifié", "MFT record modified") } else { tr!("Métadonnées changées", "Metadata changed") }, extra.changed),
                    (tr!("Effacé le", "Deleted on"), extra.deleted),
                    (tr!("Ajouté au dossier", "Added to the folder"), extra.added),
                    (tr!("Sauvegardé", "Backed up"), extra.backup),
                ] {
                    if let Some(st) = st {
                        row(ui, k, full(st));
                    }
                }
                if let Some(fnt) = extra.fn_times {
                    egui::CollapsingHeader::new(tr!("Dates de $FILE_NAME", "$FILE_NAME dates")).id_salt(("fn", key)).show(ui, |ui| {
                        for (k, st) in [tr!("Création", "Creation"), tr!("Modification", "Modification"), tr!("Modification MFT", "MFT modification"), tr!("Accès", "Access")].iter().zip(fnt) {
                            if let Some(st) = st {
                                row(ui, k, full(st));
                            }
                        }
                        ui.weak(tr!("Mises à jour par Windows bien plus rarement que celles de $STANDARD_INFORMATION : leur écart révèle souvent une date falsifiée.", "Updated by Windows much more rarely than those of $STANDARD_INFORMATION: their gap often reveals a falsified date."));
                    });
                }
            }
            for h in crate::dates::timestomp_hints(node) {
                ui.colored_label(pal.mismatch, trf!("Indice de date falsifiée : {h}.", "Clue of a falsified date: {h}."));
            }
            if node.precision > 0 || node.created.is_some() || node.modified.is_some() {
                ui.weak(dates_note(node.basis, node.precision, &horloge));
            }
            match &node.data {
                // Objet enfant stocké tel quel : un extrait de la preuve, sans copie.
                DataLoc::Runs(r) if parent_container.is_some() => row(
                    ui,
                    tr!("Emplacement", "Location"),
                    trf!("stocké tel quel dans le conteneur : {} fragment(s), premier à l'octet {} de la partition", "stored as is in the container: {} fragment(s), first at byte {} of the partition", r.len(), r.first().map_or(0, |x| x.offset)),
                ),
                DataLoc::Inline(_) if parent_container.is_some() => row(ui, tr!("Emplacement", "Location"), tr!("dans le conteneur (donnée courte, gardée en mémoire)", "in the container (short data, kept in memory)").into()),
                DataLoc::Runs(r) => {
                    let first = r.iter().find(|x| !x.sparse);
                    row(
                        ui,
                        tr!("Emplacement", "Location"),
                        match first {
                            Some(x) => trf!(
                                "{} fragment(s), premier à l'octet {} de la partition, {} de l'image (secteur {})", "{} fragment(s), first at byte {} of the partition, {} of the image (sector {})",
                                r.len(),
                                x.offset,
                                vol.offset + x.offset,
                                (vol.offset + x.offset) / 512
                            ),
                            None => trf!("{} fragment(s), tous creux", "{} fragment(s), all sparse", r.len()),
                        },
                    );
                    let alloc = vol.alloc_len(key.1);
                    if alloc > node.size {
                        row(ui, tr!("Octets alloués", "Allocated bytes"), trf!("{alloc} (dont {} au-delà du contenu : slack et zones non écrites, visibles en vue hexadécimale)", "{alloc} (of which {} beyond the content: slack and unwritten areas, visible in hexadecimal view)", alloc - node.size));
                    }
                    egui::CollapsingHeader::new(trf!("Fragments ({})", "Fragments ({})", r.len())).id_salt(("runs", key)).show(ui, |ui| {
                        let mut pos = 0u64;
                        for x in r.iter().take(500) {
                            let text = if x.is_hole() {
                                trf!("{pos} : {} octets creux (zéros)", "{pos}: {} sparse bytes (zeros)", x.len)
                            } else if x.is_lost() {
                                trf!("{pos} : {} octets à l'emplacement perdu (métadonnées illisibles), lus comme des zéros de remplacement", "{pos}: {} bytes at the lost location (unreadable metadata), read as replacement zeros", x.len)
                            } else if x.sparse {
                                trf!("{pos} : {} octets non écrits (lus comme des zéros), à l'octet {} de l'image", "{pos}: {} unwritten bytes (read as zeros), at byte {} of the image", x.len, vol.offset + x.offset)
                            } else {
                                trf!("{pos} : {} octets à l'octet {} de l'image (secteur {})", "{pos}: {} bytes at byte {} of the image (sector {})", x.len, vol.offset + x.offset, (vol.offset + x.offset) / 512)
                            };
                            ui.label(RichText::new(text).monospace().size(crate::theme::pt(12.0)));
                            pos += x.len;
                        }
                        if r.len() > 500 {
                            ui.weak(trf!("… et {} autre(s).", "… and {} other(s).", r.len() - 500));
                        }
                    });
                }
                DataLoc::Inline(_) => row(ui, tr!("Emplacement", "Location"), tr!("dans les métadonnées (résident)", "in the metadata (resident)").into()),
                DataLoc::External(k) if k.starts_with('\u{1F}') => row(ui, tr!("Emplacement", "Location"), tr!("dans le conteneur, décodé à la lecture (en mémoire)", "in the container, decoded when read (in memory)").into()),
                DataLoc::External(_) if vol.encryption.as_ref().is_some_and(|e| e.unlocked.is_some()) => {
                    row(ui, tr!("Emplacement", "Location"), tr!("déchiffré à la lecture (FileVault)", "decrypted when read (FileVault)").into())
                }
                DataLoc::External(_) if matches!(vol.fs, oexplore_engine::volume::FsKind::Apfs | oexplore_engine::volume::FsKind::HfsPlus) => {
                    row(ui, tr!("Emplacement", "Location"), tr!("compressé par le système de fichiers, décompressé à la lecture", "compressed by the file system, decompressed when read").into())
                }
                _ => {}
            }
            if !node.is_dir {
                ui.separator();
                let t = ident.type_label();
                let how = if ident.by_content {
                    tr!(" (signature)", " (signature)")
                } else if ident.category == Category::Browser && browser::store_of(&ident).is_some_and(|s| s != browser::Store::InternetShortcut) {
                    tr!(" (d'après l'emplacement)", " (from the location)")
                } else if ident.ftype.is_some_and(|t| t.matches_name(&node.name)) {
                    tr!(" (d'après le nom)", " (from the name)")
                } else {
                    tr!(" (d'après l'extension)", " (from the extension)")
                };
                row(ui, "Type", if node.is_raw_area() { tr!("aucun : des octets réunis par OExplore, pas un fichier", "none: bytes gathered by OExplore, not a file").into() } else if t.is_empty() { tr!("non reconnu", "not recognized").into() } else { format!("{t}{how}") });
                for h in hints(node, &ident) {
                    ui.colored_label(if ident.mismatch { pal.mismatch } else { pal.orphan }, format!("• {h}"));
                }
                if ident.category == Category::Browser {
                    if let Some(a) = browser::recognize_node(vol, key.1, &[]).or_else(|| browser::recognize(&vol.catalog.path(key.1), &[])) {
                        row(ui, tr!("Navigateur", "Browser"), a.browser.label().to_string());
                        if !a.profile.is_empty() {
                            row(ui, tr!("Profil", "Profile"), a.profile);
                        }
                    }
                    if ui.small_button(tr!("🌐 Voir les éléments de navigation web", "🌐 See the web browsing artifacts")).on_hover_text(tr!("Historique, favoris, favicons, téléchargements ou cookies de ce fichier", "History, bookmarks, favicons, downloads or cookies of this file")).clicked() {
                        self.sh.actions.push(Action::OpenTab(Target::File(key.0, key.1)));
                    }
                }
                if ident.category == Category::Image {
                    self.icon_row(ui, key, meta.icon);
                }
                ui.separator();
                match meta.entropy {
                    Some(e) => {
                        row(ui, tr!("Entropie", "Entropy"), trf!("{:.3} bits/octet sur {} échantillonnés", "{:.3} bits/byte over {} sampled", e.entropy, fmt_size(e.sampled)));
                        row(ui, tr!("χ² d'uniformité", "Uniformity χ²"), trf!("{:.0} (aléatoire : environ 255 ± 23)", "{:.0} (random: about 255 ± 23)", e.chi2));
                        ui.colored_label(if e.verdict.is_encrypted() { pal.encrypted } else { ui.visuals().text_color() }, trf!("Verdict : {}", "Verdict: {}", e.verdict.label()));
                        if e.container {
                            ui.colored_label(pal.encrypted, tr!("Profil d'un conteneur VeraCrypt ou TrueCrypt : aucune signature, taille multiple de 512 octets, en-têtes d'apparence chiffrée. C'est une présomption : ces formats ne laissent aucune marque certaine.", "Profile of a VeraCrypt or TrueCrypt container: no signature, size a multiple of 512 bytes, headers of encrypted appearance. This is a presumption: these formats leave no certain mark."));
                        }
                    }
                    None => {
                        if ident.encrypted_hint {
                            ui.colored_label(pal.encrypted, tr!("Chiffré d'après sa structure.", "Encrypted according to its structure."));
                        }
                        if ui.button(tr!("Mesurer l'entropie", "Measure the entropy")).clicked() {
                            self.sh.actions.push(Action::Entropy(vec![key], false));
                        }
                    }
                }
                if photo {
                    ui.separator();
                    match self.sh.exif.get(&key) {
                        Some(Some(fields)) => {
                            ui.strong("EXIF");
                            for (k, v) in fields {
                                row(ui, k, v.clone());
                            }
                        }
                        Some(None) => {
                            ui.weak(tr!("Aucune donnée EXIF dans ce fichier.", "No EXIF data in this file."));
                        }
                        None => {
                            ui.weak(tr!("Lecture des données EXIF…", "Reading EXIF data…"));
                        }
                    }
                }
                ui.separator();
                match self.sh.hashes.get(&key) {
                    Some(h) => {
                        for (k, v) in [("MD5", &h.md5), ("SHA-1", &h.sha1), ("SHA-256", &h.sha256)] {
                            ui.weak(k);
                            ui.add(egui::Label::new(RichText::new(v).monospace()).wrap());
                        }
                    }
                    None => {
                        if ui.button(tr!("Calculer les empreintes", "Compute the hashes")).clicked() {
                            self.sh.actions.push(Action::Hash(vec![key]));
                        }
                    }
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr!("Exporter…", "Export…")).clicked() {
                        self.sh.actions.push(Action::Export { items: vec![key], enfants: false });
                    }
                    if ui.button(tr!("Ouvrir dans un nouvel onglet", "Open in a new tab")).clicked() {
                        self.sh.actions.push(Action::OpenTab(Target::File(key.0, key.1)));
                    }
                    if ui.button(tr!("Ouvrir avec le logiciel par défaut", "Open with the default application")).on_hover_text(ouvrir::tip()).clicked() {
                        self.sh.actions.push(Action::OpenExternal(key));
                    }
                });
            }
        });
    }

    /// Ligne « Icône ? » du panneau Propriétés : le verdict, et le détail des
    /// mesures en infobulle. Sans elle, une image jamais examinée aurait
    /// exactement l'apparence d'une image jugée « pas une icône ».
    fn icon_row(&mut self, ui: &mut egui::Ui, key: Key, scan: Option<IconScan>) {
        let limit = self.sh.icons.rule().max_side();
        let mut examine = false;
        ui.horizontal_wrapped(|ui| {
            ui.weak(tr!("Icône ?", "Icon?"));
            match scan {
                None => {
                    ui.label(tr!("pas encore examinée", "not yet examined"));
                    examine = ui.small_button(tr!("Examiner", "Examine")).clicked();
                }
                Some(s) if s.side == 0 => {
                    ui.label(tr!("en-tête d'image illisible", "unreadable image header"));
                }
                Some(s) if s.side > limit => {
                    ui.label(trf!("non : {} px dépasse la limite de {}", "no: {} px exceeds the {} limit", s.side, icon_detect::limit_label(limit)));
                }
                Some(s) if s.needs(limit) => {
                    ui.label(tr!("à examiner : la limite a été montée", "to examine: the limit has been raised"));
                    examine = ui.small_button(tr!("Examiner", "Examine")).clicked();
                }
                Some(IconScan { report: Some(report), side, .. }) => {
                    let (verdict, details) = icon_detect::verdict(&self.sh.icons, &report, side);
                    ui.label(verdict).on_hover_text(details);
                }
                Some(_) => {
                    ui.label(tr!("non : image illisible", "no: unreadable image"));
                }
            }
        });
        if examine {
            self.sh.actions.push(Action::DetectIcons(vec![key], IconAsk::Explicit));
        }
    }

    /// Ce que montre l'onglet « Icônes et logos » de Réglages > Paramètres :
    /// pour chaque critère, le nombre d'images déjà mesurées qui le
    /// remplissent, coché ou non (on sait ce qu'une case va faire avant de la
    /// cocher), le nombre d'images mesurées, l'examen en cours ou arrêté.
    fn etat_icones(&mut self) -> OngletIcones {
        let version = self.sh.meta_version;
        if self.icon_work.counts.is_none_or(|c| c.0 != version) {
            let limit = self.sh.icons.refined_max_side();
            let (mut counts, mut measured) = ([0usize; Criterion::ALL.len()], 0usize);
            for scan in self.sh.meta.iter().flatten().filter_map(|m| m.icon) {
                let Some(report) = scan.report else { continue };
                measured += 1;
                if scan.side <= limit {
                    for (count, criterion) in counts.iter_mut().zip(Criterion::ALL) {
                        *count += usize::from(criterion.passes(&report));
                    }
                }
            }
            self.icon_work.counts = Some((version, counts, measured));
        }
        let (_, counts, measured) = self.icon_work.counts.unwrap_or_default();
        let progress = self.icon_work.job.and_then(|id| self.jobs.iter().find(|j| j.id == id)).map(|j| (j.done.load(Ordering::Relaxed), j.total.load(Ordering::Relaxed)));
        OngletIcones { comptes: counts, mesurees: measured, progression: progress, arrete: self.icon_work.paused }
    }

    /// Panneau de gauche, à deux onglets : l'arborescence de la preuve, et les
    /// filtres de l'onglet actif.
    fn left_panel(&mut self, ui: &mut egui::Ui, current: &Option<Target>) {
        let id = self.sh.active_tab;
        let active = self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| Some(t.id) == id).map_or(0, |t| t.active_filters());
        let arbre = if self.sh.ev.as_deref().is_some_and(oexplore_engine::Evidence::is_folder) { tr!("Dossier ouvert et ses sous-dossiers", "Opened folder and its subfolders") } else { tr!("Image, partitions, volumes et dossiers", "Image, partitions, volumes and folders") };
        let pane = &mut self.left_pane;
        ui.columns(2, |cols| {
            let filters = if active > 0 { trf!("Filtres ({active})", "Filters ({active})") } else { tr!("Filtres", "Filters").to_string() };
            for (col, (choice, label, tip)) in cols.iter_mut().zip([
                (LeftPane::Tree, tr!("Arborescence", "Tree").to_string(), arbre),
                (LeftPane::Filters, filters, tr!("Recherche par nom et filtres de l'onglet actif", "Name search and filters of the active tab")),
            ]) {
                col.vertical_centered_justified(|ui| {
                    if ui.add(egui::Button::selectable(*pane == choice, label)).on_hover_text(tip).clicked() {
                        *pane = choice;
                    }
                });
            }
        });
        ui.separator();
        match self.left_pane {
            LeftPane::Tree => {
                // En haut de l'arborescence : la liste de l'onglet actif descend-elle dans les sous-dossiers ?
                // Cochée, l'arbre sélectionne tous les sous-dossiers du dossier de l'onglet, et le déplie.
                let id = self.sh.active_tab;
                let mut included = None;
                match self.dock.iter_all_tabs_mut().map(|(_, t)| t).find(|t| Some(t.id) == id) {
                    Some(tab) => {
                        let turned_on = tab.subfolders_ui(ui);
                        included = tab.included_dir();
                        if let (true, Some(k), Some(ev)) = (turned_on, included, self.sh.ev.clone()) {
                            self.tree.open(&ev, k);
                        }
                    }
                    None => {
                        ui.add_enabled(false, egui::Checkbox::new(&mut false, tr!("Inclure les sous-dossiers", "Include subfolders"))).on_disabled_hover_text(tr!("Aucun onglet actif", "No active tab"));
                    }
                }
                ui.separator();
                tree::show(ui, &mut self.sh, &mut self.tree, tree::Focus { current, included });
            }
            LeftPane::Filters => self.filters_pane(ui),
        }
    }

    /// Onglet « Filtres » du panneau de gauche : recherche et filtres de
    /// l'onglet actif. Chaque onglet garde les siens ; en changer change ce qui
    /// est montré ici.
    fn filters_pane(&mut self, ui: &mut egui::Ui) {
        // L'arbre masqué ne peut plus recevoir les touches de déplacement ; elles
        // vont à l'onglet actif, comme quand les filtres étaient dans l'onglet.
        if self.sh.keys == KeyZone::Tree || (ui.rect_contains_pointer(ui.max_rect()) && ui.input(|i| i.pointer.any_pressed())) {
            self.sh.keys = KeyZone::Tabs;
        }
        let id = self.sh.active_tab;
        let Some(tab) = self.dock.iter_all_tabs_mut().map(|(_, t)| t).find(|t| Some(t.id) == id) else {
            ui.weak(tr!("Aucun onglet actif : cliquez dans un onglet pour régler ses filtres.", "No active tab: click in a tab to set its filters."));
            return;
        };
        ui.horizontal(|ui| {
            ui.weak(tr!("Onglet :", "Tab:"));
            ui.add(egui::Label::new(RichText::new(tab.title(&self.sh)).strong()).truncate());
        });
        if !tab.filterable() {
            ui.add_space(6.0);
            ui.weak(tr!("Les filtres s'appliquent à la liste d'un dossier ou d'un résultat de traitement. Ouvrez un dossier dans cet onglet, ou cliquez dans un autre onglet.", "Filters apply to the list of a folder or of a task result. Open a folder in this tab, or click in another tab."));
            return;
        }
        ui.separator();
        egui::ScrollArea::vertical().id_salt("filtres").auto_shrink(false).show(ui, |ui| {
            tab.filters_ui(ui, &mut self.sh);
        });
    }

    /// Panneau Aperçu : le fichier sélectionné, avec le lecteur adapté à son
    /// type (le même que la vue « Fichier » d'un onglet). Pour un dossier, son
    /// contenu en chiffres.
    fn preview_panel(&mut self, ui: &mut egui::Ui) {
        ui.strong(tr!("Aperçu", "Preview"));
        ui.separator();
        let selected = self.sh.ev.clone().zip(self.shown_key());
        // Une clé d'un volume remplacé entre-temps peut ne plus exister : on vérifie avant de lire.
        let Some((ev, key)) = selected.filter(|(ev, k)| ev.volumes.get(k.0 as usize).is_some_and(|v| (k.1 as usize) < v.catalog.nodes.len())) else {
            self.preview.reset();
            self.mail_preview.reset();
            self.nav_preview.reset();
            ui.weak(tr!("Sélectionnez un fichier dans la liste pour en voir l'aperçu.", "Select a file in the list to see its preview."));
            return;
        };
        let vol = &ev.volumes[key.0 as usize];
        let node = vol.node(key.1);
        if node.is_dir {
            self.preview.reset();
            self.mail_preview.reset();
            self.nav_preview.reset();
            let pal = self.sh.pal;
            ui.horizontal(|ui| {
                let (_, rect) = ui.allocate_space(egui::Vec2::splat(32.0));
                Icon::Folder(icons::folder_color(&pal, node.status)).paint(ui.painter(), rect);
                ui.add(egui::Label::new(RichText::new(&node.name).strong()).truncate());
            });
            ui.label(trf!("Dossier : {} élément(s)", "Folder: {} item(s)", vol.catalog.children(key.1).len()));
            if let Some(n) = self.tree.files_in(&ev, key) {
                ui.weak(trf!("{} fichier(s), sous-dossiers compris", "{} file(s), subfolders included", tree::group(n)));
            }
            return;
        }
        if !self.show_props {
            // Sans le panneau Propriétés, le nom du fichier n'apparaît nulle part ailleurs.
            ui.add(egui::Label::new(RichText::new(&node.name).strong()).truncate());
        }
        if browser::store_of(&self.sh.ident(key)).is_some() {
            self.preview.reset();
            self.mail_preview.reset();
            let pal = self.sh.pal;
            match self.nav_preview.show_file(ui, &ev, &self.sh.bus, &pal, &self.sh.horloge, key, true) {
                BrowserAction::Hex => self.sh.actions.push(Action::OpenHex(key)),
                BrowserAction::OpenTab => self.sh.actions.push(Action::OpenTab(Target::File(key.0, key.1))),
                BrowserAction::OpenFile(k) if ev.volumes[k.0 as usize].node(k.1).is_dir => self.sh.actions.push(Action::OpenTab(Target::Dir(k.0, k.1))),
                BrowserAction::OpenFile(k) => self.sh.actions.push(Action::OpenTab(Target::File(k.0, k.1))),
                BrowserAction::None => {}
            }
            return;
        }
        self.nav_preview.reset();
        if let Some(kind) = crate::mail::kind(&self.sh.ident(key), &node.ext()) {
            self.preview.reset();
            let pal = self.sh.pal;
            match self.mail_preview.show(ui, &ev, &self.sh.bus, &pal, &self.sh.horloge, key, kind, PREVIEW, true) {
                MailAction::Hex => self.sh.actions.push(Action::OpenHex(key)),
                MailAction::OpenTab => self.sh.actions.push(Action::OpenTab(Target::File(key.0, key.1))),
                MailAction::None => {}
            }
            return;
        }
        self.mail_preview.reset();
        let cover = self.video_cover(&ev, key);
        let vc = ViewCtx { bus: &self.sh.bus, ev: &ev, media: &self.sh.media, ident: self.sh.meta(key).ident, cover, passwords: &self.sh.passwords, horloge: &self.sh.horloge };
        match self.preview.show(ui, &vc, PREVIEW, key, 1.0) {
            ViewAction::Hex => self.sh.actions.push(Action::OpenHex(key)),
            ViewAction::Expand => self.sh.actions.push(Action::Expand { keys: vec![key], documents: true, recursive: false, open: Some(key) }),
            ViewAction::OpenChildren => self.sh.actions.push(Action::Navigate(Target::Dir(key.0, key.1))),
            ViewAction::None => {}
        }
    }

    /// Vignette d'une vidéo pour le panneau Aperçu, montrée tant qu'elle n'est
    /// pas lancée : la même que dans la vue Icônes, faite à la demande si elle
    /// ne l'est pas encore. Une vignette impossible laisse la première image.
    fn video_cover(&mut self, ev: &Arc<Evidence>, key: Key) -> crate::media::Cover {
        use crate::media::Cover;
        use crate::thumbs::{kind_for, ThumbKind};
        let ident = self.sh.ident(key);
        if kind_for(&ident) != Some(ThumbKind::Video) {
            return Cover::None;
        }
        match self.sh.thumbs.get(ev, key, ThumbKind::Video) {
            Some((tex, size)) => Cover::Ready(tex, size),
            None if self.sh.thumbs.is_pending(key) => Cover::Pending,
            None => Cover::None,
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            match &self.sh.ev {
                Some(ev) => {
                    ui.label(trf!("{} · lecture seule", "{} · read-only", crate::support::resume(ev, " · ")));
                    // Lecture directe d'un disque abîmé : ce qui n'a pas pu être lu est dit.
                    let unreadable = ev.source.read_errors();
                    if unreadable > 0 {
                        ui.colored_label(self.sh.pal.deleted, trf!("{unreadable} secteur(s) illisible(s), lus comme des zéros", "{unreadable} unreadable sector(s), read as zeros"));
                    }
                    if !ev.warnings.is_empty() {
                        ui.colored_label(self.sh.pal.deleted, trf!("⚠ {} anomalie(s) à l'ouverture (journal)", "⚠ {} anomaly(ies) on opening (log)", ev.warnings.len()));
                    }
                    // Le fuseau horaire de la preuve, toujours en vue : les dates en dépendent.
                    ui.separator();
                    let text = match &self.fuseau_preuve {
                        Some((f, _)) => trf!("Fuseau : {}", "Time zone: {}", f.nom()),
                        None => tr!("Aucun fuseau", "No time zone").to_string(),
                    };
                    let r = ui.add(egui::Label::new(RichText::new(text).color(self.sh.pal.weak)).sense(egui::Sense::click()));
                    let mut tip = self.sh.horloge.resume();
                    if let Some(first) = tip.get(..1) {
                        tip = format!("{}{}", first.to_uppercase(), &tip[1..]);
                    }
                    if r.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(trf!("{tip}.\nCliquer : Réglages > Paramètres > Horodatage.", "{tip}.\nClick: Settings > Preferences > Timestamps.")).clicked() {
                        self.settings_window.open_horodatage();
                    }
                }
                None => {
                    ui.weak(tr!("Aucune image ouverte", "No image open"));
                }
            }
            let mut abandon = None;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Mémoire occupée par OExplore, et le maximum réglé (Réglages > Ressources).
                if let Some(used) = oexplore_engine::limits::memory_in_use() {
                    let limit = oexplore_engine::limits::memory_limit();
                    let (text, color) = match limit {
                        Some(limit) if used > limit => (trf!("Mémoire : {} sur {} au plus", "Memory: {} of {} at most", fmt_size(used), fmt_size(limit)), Some(self.sh.pal.deleted)),
                        Some(limit) if used >= limit / 10 * 9 => (trf!("Mémoire : {} sur {} au plus", "Memory: {} of {} at most", fmt_size(used), fmt_size(limit)), Some(ui.visuals().warn_fg_color)),
                        Some(limit) => (trf!("Mémoire : {} sur {} au plus", "Memory: {} of {} at most", fmt_size(used), fmt_size(limit)), None),
                        None => (trf!("Mémoire : {}", "Memory: {}", fmt_size(used)), None),
                    };
                    let shown = match color {
                        Some(c) => ui.colored_label(c, text),
                        None => ui.weak(text),
                    };
                    shown.on_hover_text(match limit {
                        Some(_) => tr!("Mémoire qu'OExplore occupe à l'instant. Au-delà du maximum réglé (Réglages > Paramètres > Ressources), le traitement en cours est arrêté et aucun autre ne se lance.", "Memory OExplore is using right now. Beyond the set maximum (Settings > Preferences > Resources), the current task is stopped and no other starts."),
                        None => tr!("Mémoire qu'OExplore occupe à l'instant. Aucun maximum n'est réglé (Réglages > Paramètres > Ressources).", "Memory OExplore is using right now. No maximum is set (Settings > Preferences > Resources)."),
                    });
                    ui.separator();
                }
                let step = self.auto.as_ref().and_then(|c| c.current().map(|(i, id)| (id, trf!("Traitements automatiques {}/{} — ", "Automatic processing {}/{} —", i + 1, c.steps.len()))));
                for job in &self.jobs {
                    let mine = step.as_ref().filter(|s| s.0 == job.id);
                    let stop = ui.small_button(tr!("Arrêter", "Stop"));
                    let stop = if mine.is_some() { stop.on_hover_text(tr!("Arrête cette étape, et les traitements automatiques qui la suivent", "Stops this step, and the automatic processing that follows it")) } else { stop };
                    if stop.clicked() {
                        job.cancel.store(true, Ordering::Relaxed);
                        // Une ouverture arrêtée est abandonnée aussitôt : une autre peut être lancée.
                        if job.kind == JobKind::Open {
                            abandon = Some(job.id);
                        }
                    }
                    let label = format!("{}{}", mine.map_or("", |s| s.1.as_str()), job.label());
                    match job.fraction() {
                        Some(f) => {
                            ui.add(egui::ProgressBar::new(f).desired_width(140.0).show_percentage());
                        }
                        None => {
                            ui.spinner();
                        }
                    }
                    ui.label(label);
                    ui.separator();
                }
                // Enchaînement en attente d'un traitement qui n'est pas l'une de ses étapes.
                if let Some(c) = self.auto.as_ref().filter(|c| c.current().is_none()) {
                    ui.label(trf!("Traitements automatiques : {}", "Automatic processing: {}", c.status()));
                    ui.separator();
                }
            });
            if let Some(id) = abandon {
                self.jobs.retain(|j| j.id != id);
                self.opening = None;
                self.pending_affaire = None;
                self.log(tr!("Ouverture annulée à la demande.", "Opening canceled on request."));
            }
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.28);
            ui.label(RichText::new("OExplore").size(crate::theme::pt(34.0)).strong());
            ui.add_space(18.0);
            if self.busy(JobKind::Open) {
                ui.spinner();
            } else {
                // Tous les boutons de la même taille : celle du plus long libellé.
                let libelles = [tr!("Ouvrir une image…", "Open image…"), tr!("Ouvrir un disque ou un volume du poste…", "Open a disk or volume of this computer…"), tr!("Ouvrir un dossier en bas niveau…", "Open a folder at low level…"), tr!("Ouvrir un dossier en mode logique…", "Open a folder in logical mode…"), tr!("Charger une affaire…", "Load a case…")];
                let police = egui::TextStyle::Button.resolve(ui.style());
                let large = libelles.iter().map(|l| ui.fonts_mut(|f| f.layout_no_wrap(l.to_string(), police.clone(), egui::Color32::WHITE).size().x)).fold(0.0, f32::max);
                let taille = egui::vec2(large + 2.0 * ui.spacing().button_padding.x, 0.0);
                let bouton = |l: &str| egui::Button::new(l).min_size(taille);
                if ui.add(bouton(libelles[0])).clicked() {
                    self.pick_image();
                }
                ui.add_space(6.0);
                if ui.add(bouton(libelles[1])).clicked() {
                    self.devices.show(ui.ctx());
                }
                if ui.add(bouton(libelles[2])).clicked() {
                    self.pick_folder();
                }
                if ui.add(bouton(libelles[3])).clicked() {
                    self.pick_logical();
                }
                ui.add_space(6.0);
                if ui.add_enabled(self.can_open(), bouton(libelles[4])).on_hover_text(tr!("Rouvre la preuve d'une affaire enregistrée et rétablit ses résultats", "Reopens the evidence of a saved case and restores its results")).clicked() {
                    self.load_affaire();
                }
            }
            // Seuls le titre et les boutons : les formats pris en charge et le
            // reste sont dans Aide > Manuel. Une ouverture qui a échoué le dit
            // encore ici, sous les boutons.
            if let Some(e) = &self.error {
                ui.add_space(14.0);
                ui.colored_label(self.sh.pal.deleted, trf!("Ouverture impossible : {e}", "Cannot open: {e}"));
            }
        });
    }
}

/// « à 100 ns près », « à la seconde »…
fn precision_label(digits: u8) -> &'static str {
    match digits {
        0 => tr!("à la seconde (FAT : 2 s pour la modification)", "to the second (FAT: 2 s for modification)"),
        1..=2 => tr!("au centième de seconde", "to the hundredth of a second"),
        3..=6 => tr!("à la microseconde", "to the microsecond"),
        7..=8 => tr!("à 100 ns près", "to 100 ns"),
        _ => tr!("à la nanoseconde", "to the nanosecond"),
    }
}

/// Note sous les dates d'un fichier : comment le système les a enregistrées,
/// et ce que le fuseau appliqué à la preuve en fait.
fn dates_note(basis: oexplore_engine::catalog::TimeBasis, precision: u8, horloge: &Horloge) -> String {
    use oexplore_engine::catalog::TimeBasis;
    match (basis, horloge.fuseau(), horloge.entete() != "UTC") {
        (TimeBasis::Utc, _, true) => trf!(
            "Dates enregistrées en UTC, précision d'origine : {} ; montrées à l'heure du fuseau {} appliqué à la preuve, avec leur décalage.", "Dates recorded in UTC, original precision: {}; shown in time zone {} applied to the evidence, with their offset.",
            precision_label(precision),
            horloge.entete()
        ),
        (TimeBasis::Utc, _, false) => trf!("Dates en UTC, précision d'origine : {}.", "Dates in UTC, original precision: {}.", precision_label(precision)),
        (TimeBasis::Local, None, _) => tr!("Dates à l'heure locale du poste d'origine : ce système n'enregistre pas le fuseau.", "Dates in the local time of the original computer: this system does not record the time zone.").to_string(),
        (TimeBasis::Local, Some(f), _) => trf!(
            "Dates à l'heure locale du poste d'origine : ce système n'enregistre pas le fuseau. Elles sont montrées telles qu'écrites : le fuseau {} de la preuve ne s'y applique pas.", "Dates in the local time of the original computer: this system does not record the time zone. They are shown as written: the evidence's time zone {} does not apply to them.",
            f.nom()
        ),
    }
}

/// Première lettre en majuscule, pour afficher un message d'erreur du moteur comme une phrase.
/// Réglage du CRC-32 à l'extraction, en toutes lettres.
fn crc_label(p: oexplore_engine::container::CrcPolicy) -> String {
    use oexplore_engine::container::CrcPolicy;
    match p {
        CrcPolicy::Off => tr!("CRC-32 des entrées ZIP non vérifié à l'extraction", "CRC-32 of ZIP entries not verified at extraction").to_string(),
        CrcPolicy::Max(m) => trf!("CRC-32 des entrées ZIP vérifié jusqu'à {} par entrée", "CRC-32 of ZIP entries verified up to {} per entry", fmt_size(m)),
        CrcPolicy::All => tr!("CRC-32 de toutes les entrées ZIP vérifié", "CRC-32 of all ZIP entries verified").to_string(),
    }
}

/// Instant noté dans l'affaire (« 2026-11-21T22:04:59,123Z »), lisible, au
/// format des dates réglé : « 2026-11-21 22:04:59 UTC ».
pub(crate) fn when(iso: &str) -> String {
    let base = iso.split(',').next().unwrap_or(iso).trim_end_matches('Z').replace('T', " ");
    if base.is_empty() {
        return tr!("date inconnue", "unknown date").into();
    }
    match crate::dates::instant_iso(&base) {
        Some(t) => format!("{} UTC", oexplore_engine::catalog::fmt_time(t)),
        None => format!("{base} UTC"),
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

impl eframe::App for App {
    /// Réglages gardés d'un lancement à l'autre, dans le fichier app.ron du
    /// dossier de données d'OExplore : les colonnes de la liste et les
    /// paramètres (menu Réglages). eframe y ajoute la position et la taille de
    /// la fenêtre. Rien de la preuve n'y est écrit.
    ///
    /// Suspendu quand le dossier de données d'OExplore est sur la preuve vivante
    /// ouverte (triage du poste lui-même : lecture directe de son disque, mode
    /// logique de son dossier personnel) : rien n'est alors écrit, ni à
    /// intervalle régulier ni à la fermeture. Les réglages de la session sont
    /// enregistrés une fois la preuve fermée.
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        if let Some(dir) = self.reglages_bloques() {
            let preuve = self.sh.ev.as_ref().map(|ev| ev.path.clone());
            if self.reglages_suspendus != preuve {
                self.reglages_suspendus = preuve;
                self.log(trf!(
                    "Réglages d'OExplore non enregistrés tant que cette preuve est ouverte : leur dossier ({}) est sur elle, et les y écrire la modifierait. \
                     Ils seront enregistrés une fois la preuve fermée ; fermer OExplore avant perd ceux de la session.", "OExplore settings not saved while this evidence is open: their folder ({}) is on it, and writing them there would modify it. They will be saved once the evidence is closed; closing OExplore before loses those of the session.",
                    dir.display()
                ));
            }
            return;
        }
        eframe::set_value(storage, COLUMNS_KEY, &self.sh.columns);
        eframe::set_value(storage, SETTINGS_KEY, &self.settings);
        eframe::set_value(storage, RAPPORT_KEY, &self.rapport_prefs);
        eframe::set_value(storage, EXPORT_KEY, &self.export_prefs);
        if let Some(f) = &self.fenetre {
            eframe::set_value(storage, FENETRE_KEY, f);
        }
    }

    /// Les copies ouvertes avec le logiciel par défaut sont effacées, comme
    /// les dossiers de travail de l'index ; puis le dossier des fichiers
    /// temporaires, s'il a été créé par cette session et qu'il est vide.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        ouvrir::cleanup();
        self.sh.contenu.vider();
        crate::contenu::cleanup();
        crate::prive::nettoyer();
    }

    /// La mémoire d'egui n'est pas enregistrée : elle garde notamment l'état plié
    /// ou déplié des dossiers de l'arbre, repérés par leur numéro dans la preuve,
    /// qui rouvrirait des dossiers au hasard dans une autre.
    fn persist_egui_memory(&self) -> bool {
        false
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Toute écriture, d'où qu'elle vienne, est vérifiée contre la preuve ouverte.
        crate::garde::track(self.sh.ev.as_ref().map(|ev| (ev.format, ev.path.as_path())));
        self.relever_fenetre(ctx);
        self.watch_resources();
        self.receive(ctx);
        self.titrer(ctx);
        // Étape suivante des traitements automatiques, dès que la précédente est finie.
        self.pump_auto();
        self.live_lines(ctx);
        self.sh.thumbs.begin_frame(&self.sh.bus.clone());
        // Dépôt d'un fichier sur la fenêtre : accepté seulement si rien n'est ouvert.
        if let Some(p) = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone())) {
            self.open_image(p);
        }

        egui::TopBottomPanel::top("menus").show(ctx, |ui| self.menus(ui));
        egui::TopBottomPanel::bottom("etat").show(ctx, |ui| self.status_bar(ui));
        // Panneaux latéraux et journal : leur propre couleur, distincte des barres et de la zone centrale.
        let cadre = theme::cadre_panneau(&ctx.style());
        if self.show_log {
            egui::TopBottomPanel::bottom("journal").resizable(true).default_height(140.0).frame(cadre).show(ctx, |ui| {
                theme::panneau(ui);
                ui.strong(tr!("Journal", "Log"));
                self.journal_view.show(ui, &self.log, self.sh.pal.weak, &self.journal_horloge);
            });
        }
        if self.sh.ev.is_some() {
            let id = self.sh.active_tab;
            let current = self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| Some(t.id) == id).map(|t| t.target.clone());
            if self.show_left {
                egui::SidePanel::left("arbre").resizable(true).default_width(290.0).frame(cadre).show(ctx, |ui| {
                    theme::panneau(ui);
                    self.left_panel(ui, &current);
                });
            }
            if self.show_props || self.show_preview {
                egui::SidePanel::right("proprietes").resizable(true).default_width(300.0).frame(cadre).show(ctx, |ui| {
                    theme::panneau(ui);
                    // L'aperçu en haut, les propriétés en dessous ; leur séparation se déplace à la souris.
                    if self.show_props && self.show_preview {
                        let max = (ui.available_height() - 140.0).max(120.0);
                        egui::TopBottomPanel::top("apercu")
                            .resizable(true)
                            .default_height(320.0)
                            .height_range(120.0..=max)
                            .frame(egui::Frame::NONE.inner_margin(egui::Margin { bottom: 6, ..Default::default() }))
                            .show_inside(ui, |ui| {
                                // Sans cela, egui ajuste le panneau à son contenu : un dossier,
                                // ou rien de sélectionné, le réduirait au minimum pour la suite.
                                ui.set_min_height(ui.available_height());
                                self.preview_panel(ui);
                            });
                    }
                    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
                        if self.show_props {
                            if self.show_preview {
                                ui.add_space(6.0); // de l'air sous la séparation avec l'aperçu
                            }
                            ui.strong(tr!("Propriétés", "Properties"));
                            ui.separator();
                            self.properties(ui);
                        } else {
                            self.preview_panel(ui);
                        }
                    });
                });
            }
        }
        if !self.show_preview {
            // Panneau masqué : rien ne reste chargé ni en lecture.
            self.preview.reset();
            self.mail_preview.reset();
            self.nav_preview.reset();
        }
        // Zone centrale : son propre fond, plus clair que celui des panneaux qui l'entourent.
        let centre = egui::Frame::central_panel(&ctx.style()).inner_margin(0.0).fill(theme::fonds(self.dark).centre);
        egui::CentralPanel::default().frame(centre).show(ctx, |ui| {
            if self.sh.ev.is_none() {
                self.welcome(ui);
            } else if self.dock.iter_all_tabs().next().is_none() {
                let quoi = if self.sh.ev.as_deref().is_some_and(oexplore_engine::Evidence::is_folder) { tr!("un dossier", "a folder") } else { tr!("une partition ou un dossier", "a partition or a folder") };
                ui.centered_and_justified(|ui| {
                    ui.weak(trf!("Aucun onglet ouvert. Choisissez {quoi} dans l'arbre à gauche.", "No tab open. Choose {quoi} in the tree on the left."));
                });
            } else {
                let mut style = Style::from_egui(ui.style());
                style.tab_bar.fill_tab_bar = true;
                theme::onglets(&mut style, self.dark);
                DockArea::new(&mut self.dock)
                    .style(style)
                    .show_leaf_close_all_buttons(false)
                    .show_leaf_collapse_buttons(false)
                    .show_inside(ui, &mut Viewer { sh: &mut self.sh });
            }
        });

        // Ctrl+Maj+F : le filtre « Recherche dans le contenu » de l'onglet actif, déroulé, le curseur dans son champ.
        if self.sh.ev.is_some() && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::F)) {
            self.left_pane = LeftPane::Filters;
            let id = self.sh.active_tab;
            if let Some(tab) = self.dock.iter_all_tabs_mut().map(|(_, t)| t).find(|t| Some(t.id) == id) {
                tab.focus_content_filter();
            }
        }
        // Ctrl+1 à Ctrl+9 : poser l'une des neuf premières balises existantes sur
        // la sélection de l'onglet actif, dossiers compris.
        if self.sh.ev.is_some() {
            let digits = [
                egui::Key::Num1, egui::Key::Num2, egui::Key::Num3, egui::Key::Num4, egui::Key::Num5,
                egui::Key::Num6, egui::Key::Num7, egui::Key::Num8, egui::Key::Num9,
            ];
            let balises = self.sh.balises();
            for (n, key) in digits.iter().enumerate() {
                if n >= balises.len() {
                    break;
                }
                if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, *key)) {
                    let items = self.active_items();
                    if !items.is_empty() {
                        self.pose_balise(items, &balises[n].0);
                    }
                }
            }
        }
        crate::media::set_strict(self.settings.strict_offline);
        crate::media::set_local_dir(self.settings.ffmpeg_local_dir);
        crate::prive::regler(&self.settings.temporaires);
        self.sync_fuseau();
        self.affaire_window(ctx);
        self.expand_window(ctx);
        self.index_window(ctx);
        self.avant_auto_window(ctx);
        self.texte_window(ctx);
        self.crc_window_ui(ctx);
        self.unlock_window(ctx);
        self.passwords_window(ctx);
        self.tag_window(ctx);
        self.rapport_window(ctx);
        self.export_window(ctx);
        self.balise_windows(ctx);
        self.hashsets_window(ctx);
        let pal = self.sh.pal;
        if let Some(path) = self.devices.ui(ctx, &pal) {
            self.open_image(path);
        }
        self.manual_window(ctx);
        // Onglet Horodatage : ce que le fuseau fait des dates de chaque volume,
        // compté une fois par état de la preuve (une extraction la remplace).
        if let Some(ev) = self.sh.ev.as_ref().filter(|_| self.settings_window.open) {
            if self.bases_volumes.as_ref().is_none_or(|b| !std::ptr::eq(b.0.as_ptr(), Arc::as_ptr(ev))) {
                let rows = ev.volumes.iter().map(|v| {
                    let (utc, locale) = crate::dates::bases(v);
                    (v.title(), utc, locale)
                });
                self.bases_volumes = Some((Arc::downgrade(ev), rows.collect()));
            }
        }
        let icones = if self.settings_window.open { self.etat_icones() } else { OngletIcones::default() };
        let volumes = self.bases_volumes.as_ref().map_or(&[][..], |b| &b.1[..]);
        let preuve = self.sh.ev.as_ref().map(|ev| PreuveFuseau { chemin: ev.path.display().to_string(), fuseau: self.fuseau_preuve.as_ref(), volumes });
        if let Some(found) = self.settings_window.ui(ctx, &mut self.settings, &pal, preuve, icones) {
            self.log(found);
        }
        // Réglages de la détection des icônes changés (onglet, valeurs par
        // défaut rétablies) : les onglets refont leur liste avec la nouvelle règle.
        let icones = self.settings.icones.repaired();
        if icones != self.sh.icons {
            self.sh.icons = icones;
            self.sh.meta_version += 1;
        }
        match self.settings_window.demande.take() {
            Some(DemandeFuseau::Appliquer(f)) => self.set_fuseau(Some(f), Origine::Manuel),
            Some(DemandeFuseau::Retirer) => self.set_fuseau(None, Origine::Manuel),
            None => {}
        }
        self.sync_fuseau();
        // Nombre de scènes changé, ou case décochée : les vignettes vidéo sont refaites.
        self.sh.thumbs.set_video_scenes(self.settings.video_scenes());
        self.logical_window(ctx);
        self.open_ask_window(ctx);
        if let Some(reason) = self.refused.clone() {
            let mut open = true;
            let mut understood = false;
            egui::Window::new(tr!("Support examiné protégé", "Examined medium protected"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_width(460.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.add(egui::Label::new(reason).wrap());
                    ui.add_space(8.0);
                    understood = ui.button(tr!("Compris", "Understood")).clicked();
                });
            if !open || understood {
                self.refused = None;
            }
        }
        if self.show_about {
            egui::Window::new(tr!("À propos d'OExplore", "About OExplore")).open(&mut self.show_about).resizable(false).collapsible(false).show(ctx, |ui| {
                ui.label(trf!("Logiciel créé en Rust par pi4n6, à l'aide de l'IA Claude.ai, version {}", "Software created in Rust by pi4n6, with the help of the Claude.ai AI, version {}", crate::journal::version()));
                ui.add_space(6.0);
                ui.label(tr!(
                    "Copyright © 2026 pi4n6. Logiciel libre : vous pouvez le redistribuer et le modifier selon les termes de la licence GNU LGPL, version 3 ou ultérieure (fichiers COPYING.LESSER et COPYING joints aux sources). Il est fourni SANS AUCUNE GARANTIE.",
                    "Copyright © 2026 pi4n6. Free software: you can redistribute it and modify it under the terms of the GNU LGPL, version 3 or later (files COPYING.LESSER and COPYING provided with the source code). It comes with ABSOLUTELY NO WARRANTY."
                ));
                ui.add_space(6.0);
                ui.label(texte_avertissement());
                ui.add_space(6.0);
                ui.weak(tr!("Police Atkinson Hyperlegible, licence SIL OFL.", "Atkinson Hyperlegible font, SIL OFL license."));
            });
        }
        if self.settings.avertissement < crate::settings::AVERTISSEMENT {
            self.avertissement_window(ctx);
        }
        self.run_actions();
        self.pump_auto();
        self.pump_icons();
    }
}

/// Avertissement de responsabilité : fenêtre du premier lancement, fenêtre
/// « À propos » et README.
fn texte_avertissement() -> &'static str {
    tr!(
        "Le logiciel OExplore et son créateur ne sont en aucun cas responsables des dommages ou des erreurs pouvant résulter de l'utilisation du logiciel. Malgré le soin apporté à sa réalisation, il appartient à chacun de vérifier le code source avant de l'utiliser.",
        "The OExplore software and its creator shall in no event be held liable for any damage or error that may result from the use of the software. Despite the care taken in making it, it is up to each user to check the source code before using it."
    )
}

/// Les analyses du système qui restent dans une portée faite des volumes
/// `entiers` : un système reconnu dès que l'un de ses volumes y est (il se lit
/// en entier, volume de données compris) ; les volumes sans système, un à un.
fn os_dans_la_portee(ev: &Evidence, installs: Vec<oexplore_engine::os::Install>, entiers: &[usize]) -> Vec<oexplore_engine::os::Install> {
    installs
        .into_iter()
        .filter_map(|i| match i.kind {
            oexplore_engine::os::OsKind::Aucun => oexplore_engine::os::sans_systeme(ev, i.volumes.into_iter().filter(|v| entiers.contains(v)).collect()),
            _ => i.volumes.iter().any(|v| entiers.contains(v)).then_some(i),
        })
        .collect()
}

#[cfg(test)]
mod tests;

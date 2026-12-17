//! Fenêtre principale : menus, arbre, onglets, propriétés, aperçu, barre d'état.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use egui_dock::{DockArea, DockState, Style};
use oexplore_engine::browser;
use oexplore_engine::carve::CarveOptions;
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
                let ident = if node.is_dir { Ident::default() } else { sig::identify_by_name(&node.name, &node.ext()) };
                if browser::candidate_name(&node.name) {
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
    /// Fenêtre des options du carving.
    carve_dialog: CarveDialog,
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

/// Fenêtre des options du carving.
struct CarveDialog {
    open: bool,
    volumes: Vec<usize>,
    /// Types cochés, dans l'ordre de `carve::supported()`.
    types: Vec<bool>,
    align: u32,
    include_allocated: bool,
}

impl Default for CarveDialog {
    fn default() -> CarveDialog {
        let d = CarveOptions::default();
        CarveDialog { open: false, volumes: Vec::new(), types: vec![true; oexplore_engine::carve::supported().len()], align: d.align, include_allocated: d.include_allocated }
    }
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
            carve_dialog: CarveDialog::default(),
            hashsets_open: false,
            pending_affaire: None,
            runs: affaire::Runs::default(),
            run_jobs: HashMap::new(),
            affaire_pending: affaire::Items::default(),
            affaire_job: None,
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
            index_dialog: IndexDialog { open: false, scope: Scope::Image, reindex: false },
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
        self.start_idents_on(None, tr!("toute l'image", "the whole image").into())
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
                self.log(tr!("Identification des types par signature lancée sur toute l'image : lecture des 4 premiers Kio de chaque fichier ; la preuve est lue, jamais modifiée.", "File type identification by signature started on the whole image: reading the first 4 KiB of each file; the evidence is read, never modified."));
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
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, tr!("toute l'image", "the whole image").to_string())];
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

    fn start_carve(&mut self, volumes: Vec<usize>) -> Started {
        let Some(ev) = self.sh.ev.clone() else { return Started::Refused };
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
        let all = oexplore_engine::carve::supported();
        let types: Vec<_> = all.iter().zip(&self.carve_dialog.types).filter(|(_, on)| **on).map(|(t, _)| *t).collect();
        let names: Vec<&str> = if types.len() == all.len() { vec![tr!("tous", "all")] } else { types.iter().map(|t| t.name).collect() };
        let options = CarveOptions { types, align: self.carve_dialog.align, include_allocated: self.carve_dialog.include_allocated };
        self.log(trf!(
                "Carving lancé sur {} volume(s) : types {}, alignement {} octets, espace alloué {} ; la preuve est lue, jamais modifiée.", "Carving started on {} volume(s): types {}, alignment {} bytes, allocated space {}; the evidence is read, never modified.",
                targets.len(),
                names.join(", "),
                options.align,
                if options.include_allocated { tr!("compris", "included") } else { tr!("exclu", "excluded") }
            ));
        let job = self.new_job(JobKind::Carve, "Carving");
        let places: Vec<String> = targets.iter().map(|&v| ev.volumes[v].place()).collect();
        self.run_started(
            RunKind::Carving,
            job.id,
            places.join(", "),
            trf!("types {}, alignement {} octets, espace alloué {}", "types {}, alignment {} bytes, allocated space {}", names.join(", "), options.align, if options.include_allocated { tr!("compris", "included") } else { tr!("exclu", "excluded") }),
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

    /// Fenêtre « Indexer le contenu ».
    fn index_window(&mut self, ctx: &egui::Context) {
        if !self.index_dialog.open {
            return;
        }
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, tr!("toute l'image", "the whole image").to_string())];
        let (mut open, mut run) = (true, false);
        let has_index = self.sh.contenu.index.is_some() || !self.sh.contenu.couverture.is_empty();
        let (d, st) = (&mut self.index_dialog, &mut self.settings);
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
            ui.add_space(4.0);
            run = ui.button(tr!("Indexer", "Index")).clicked();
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
    /// Lancé pendant un traitement, l'enchaînement attend qu'il finisse.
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
        let (emprise, portee) = self.auto.as_ref().map_or_else(|| (Emprise::Image, tr!("toute l'image", "the whole image").to_string()), |c| (c.emprise.clone(), c.portee.clone()));
        let image = emprise == Emprise::Image;
        let note = trf!("Traitements automatiques, {position}.", "Automatic processing, {position}.");
        let sans_fichier = || if image { tr!("aucun fichier dans l'image", "no file in the image").to_string() } else { trf!("aucun fichier dans la portée ({portee})", "no file in the scope ({portee})") };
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
                        "l'analyse du système lit des volumes entiers (registre, comptes, journaux, corbeilles), et la portée ({portee}) n'en couvre aucun en entier : choisissez une partition, ou toute l'image", "system analysis reads whole volumes (registry, accounts, logs, recycle bins), and the scope ({portee}) covers none in full: choose a partition, or the whole image"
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
                self.start_index(items, portee, false)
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
                    return Launch::Skipped(if image { tr!("aucune image dans l'image", "no image in the image").to_string() } else { trf!("aucune image dans la portée ({portee})", "no image in the scope ({portee})") });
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
                if !self.carve_dialog.types.iter().any(|t| *t) {
                    return Launch::Skipped(tr!("aucun type n'est coché dans la fenêtre du carving", "no type is checked in the carving window").into());
                }
                let volumes = emprise.volumes_entiers(&ev);
                if volumes.is_empty() {
                    return Launch::Skipped(trf!(
                        "le carving balaie l'espace libre de volumes entiers, et la portée ({portee}) n'en couvre aucun en entier : choisissez une partition, ou toute l'image", "carving scans the free space of whole volumes, and the scope ({portee}) covers none in full: choose a partition, or the whole image"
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
            (Scope::Image, _) => (Emprise::Image, tr!("toute l'image", "the whole image").into()),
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
            (Scope::Image, _) => tr!("toute l'image", "the whole image").into(),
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
                let (mut known, mut unhashed) = (0usize, 0usize);
                for k in &items {
                    match self.sh.hashes.get(k).map(|h| self.sh.hashsets.lookup(h)) {
                        Some(Some((ListKind::Flagged, _))) => flagged.push(*k),
                        Some(Some((ListKind::Known, _))) => known += 1,
                        Some(None) => {}
                        None => unhashed += 1,
                    }
                }
                self.log(trf!(
                    "Jeux d'empreintes : {} fichier(s) À SIGNALER, {known} connu(s){}.", "Hash sets: {} file(s) NOTABLE, {known} known{}.",
                    flagged.len(),
                    if unhashed > 0 { trf!(", {unhashed} sans empreinte (illisibles)", ", {unhashed} without hash (unreadable)") } else { String::new() }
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

    fn receive(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            // Résultat calculé pour une preuve fermée depuis : écarté.
            let msg = match msg {
                Msg::DeLaPreuve { preuve, msg } if preuve == self.sh.bus.preuve => *msg,
                Msg::DeLaPreuve { msg, .. } => {
                    if msg.est_un_traitement() && self.ecartes_dits != Some(self.sh.bus.preuve) {
                        self.ecartes_dits = Some(self.sh.bus.preuve);
                        self.log(tr!(
                            "Résultats d'un traitement de la preuve fermée, arrivés après sa fermeture : écartés, ils ne valent pas pour la preuve ouverte depuis.",
                            "Results of a task on the closed evidence, received after it was closed: discarded, they do not apply to the evidence opened since."
                        ));
                    }
                    continue;
                }
                msg => msg,
            };
            match msg {
                Msg::Opened(id, _) if self.opening != Some(id) => {
                    // Ouverture annulée entre-temps : son résultat est écarté.
                    self.log(tr!("Résultat d'une ouverture annulée : écarté.", "Result of a canceled opening: discarded."));
                }
                Msg::Opened(_, Ok(ev)) => {
                    self.opening = None;
                    let aff4_logical = ev.format == oexplore_engine::source::ImageFormat::Aff4Logical;
                    let files: usize = ev.volumes.iter().map(|v| v.catalog.nodes.len() - 1).sum();
                    self.log(trf!(
                        "{} : {}, {}, {} ; {} volume(s), {files} élément(s).", "{}: {}, {}, {}; {} volume(s), {files} item(s).",
                        if ev.is_logical() { tr!("Dossier ouvert", "Folder opened") } else if ev.is_live() { tr!("Support ouvert", "Medium opened") } else { tr!("Image ouverte", "Image opened") },
                        ev.format.label(),
                        fmt_size(ev.source.len()),
                        ev.scheme.label(),
                        ev.volumes.len()
                    ));
                    for w in &ev.warnings {
                        self.log(trf!("ATTENTION : {w}", "WARNING: {w}"));
                        self.show_log = true;
                    }
                    if let Some(e) = &ev.disk_encryption {
                        self.log(trf!("Chiffrement détecté sur le disque : {}. {}", "Encryption detected on the disk: {}. {}", e.kind.label(), e.summary));
                    }
                    for v in ev.volumes.iter().filter(|v| v.encryption.is_some()) {
                        let e = v.encryption.as_ref().unwrap();
                        let what = if e.certain { tr!("Chiffrement détecté", "Encryption detected") } else { tr!("Chiffrement présumé (sans signature)", "Presumed encryption (no signature)") };
                        self.log(trf!("{what}, {} : {}. {}", "{what}, {}: {}. {}", v.place(), e.kind.label(), e.summary));
                        if v.is_locked() {
                            self.log(trf!(
                                "{} : déverrouillable ici ({}) : clic droit sur le volume dans l'arbre, ou menu Traitements.", "{}: can be unlocked here ({}): right-click the volume in the tree, or Processing menu.",
                                v.place(),
                                v.unlock.as_ref().map(|u| u.prompt().to_lowercase()).unwrap_or_default()
                            ));
                        }
                        self.show_log = true;
                    }
                    self.sh.meta = ev.volumes.iter().map(|v| vec![Meta::default(); v.catalog.nodes.len()]).collect();
                    self.sh.meta_version += 1;
                    if ev.is_logical() {
                        self.log(
                            tr!("Mode logique : les fichiers sont lus par le système d'exploitation, en lecture seule, et déchiffrés s'il y a lieu. \
                             Ils peuvent changer pendant l'analyse. Les fichiers effacés, l'espace non alloué et le carving ne sont pas disponibles.", "Logical mode: files are read by the operating system, read-only, and decrypted where applicable. They may change during the analysis. Deleted files, unallocated space and carving are not available."),
                        );
                        for note in ev.volumes.iter().flat_map(|v| v.notes.iter().skip(1)) {
                            self.log(note.clone());
                            self.show_log = true;
                        }
                    } else if ev.is_live() {
                        self.log(
                            tr!("Lecture directe d'un support du poste, sous le système de fichiers et en lecture seule. \
                             S'il est monté, son contenu peut changer pendant l'analyse, et ses empreintes ne sont pas reproductibles.", "Direct reading of a medium of this computer, below the file system and read-only. If it is mounted, its content may change during the analysis, and its hashes are not reproducible."),
                        );
                    }
                    if aff4_logical {
                        self.log(
                            tr!("Conteneur AFF4 de fichiers logiques : les fichiers ont été copiés un par un par l'outil d'acquisition. \
                             Ni fichiers effacés, ni espace non alloué, ni carving ; leurs empreintes stockées se vérifient par Traitements > Empreintes de l'image entière.", "AFF4 logical file container: the files were copied one by one by the acquisition tool. No deleted files, no unallocated space, no carving; their stored hashes are verified with Processing > Whole image hashes."),
                        );
                    }
                    // Premier onglet : un volume lisible, sinon un volume à déverrouiller.
                    let not_container = |v: &&Arc<oexplore_engine::catalog::Volume>| !v.container.as_ref().is_some_and(|c| c.member.is_none());
                    let first = ev
                        .volumes
                        .iter()
                        .position(|v| v.catalog.nodes.len() > 1 && not_container(&v))
                        .or_else(|| ev.volumes.iter().position(|v| v.is_locked()))
                        .or_else(|| ev.volumes.iter().position(|v| v.catalog.nodes.len() > 1));
                    // Dossier ouvert en bas niveau : le premier onglet s'ouvre sur lui.
                    let start = match &ev.focus {
                        Some(f) => {
                            let place = ev.volumes[f.volume].catalog.path(f.node);
                            self.log(trf!("Dossier {} retrouvé sur {} : {}, {place}.", "Folder {} found on {}: {}, {place}.", f.path.display(), ev.path.display(), ev.volumes[f.volume].place()));
                            Target::Dir(f.volume as u16, f.node)
                        }
                        None => first.map_or(Target::Image, |v| Target::Dir(v as u16, ROOT)),
                    };
                    // Empreintes au démarrage : image brute qui ne change pas, ou conteneur à vérifier.
                    let raw = (!ev.is_live() && ev.has_raw_image()) || ev.verifier.is_some();
                    self.sh.ev = Some(Arc::new(ev));
                    // Fuseau de la preuve : celui des réglages, si la case « Appliquer automatiquement » est cochée.
                    if self.settings.fuseau_auto {
                        self.set_fuseau(Some(self.settings.fuseau.clone()), Origine::Ouverture);
                    }
                    self.push_tab(start);
                    // Seule l'empreinte de l'image peut démarrer d'elle-même (Réglages) : les autres traitements se lancent du menu.
                    if raw && self.settings.hash_on_open {
                        self.log(tr!("Empreintes de l'image lancées dès l'ouverture (Réglages > Paramètres) : en arrière-plan, interruptibles.", "Image hashes started on opening (Settings > Preferences): in the background, interruptible."));
                        self.start_image_hash();
                    }
                    self.log(
                        tr!("Les types affichés sont déduits des extensions (en estompé) tant que \
                         « Identifier les types par signature » n'a pas été lancé depuis le menu Traitements.", "The types shown are deduced from extensions (dimmed) until “Identify file types by signature” has been run from the Processing menu."),
                    );
                    self.start_restore();
                }
                Msg::Opened(_, Err(e)) => {
                    self.opening = None;
                    self.log(trf!("Ouverture impossible : {e}", "Cannot open: {e}"));
                    self.error = Some(e);
                    if self.pending_affaire.take().is_some() {
                        self.log(tr!("Chargement de l'affaire abandonné : sa preuve n'a pas pu être ouverte.", "Case loading abandoned: its evidence could not be opened."));
                        self.affaire_path = None;
                        self.show_log = true;
                    }
                }
                Msg::Idents(batch) => {
                    for (k, ident) in batch {
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.ident = Some(ident);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::Entropy(batch) => {
                    for (k, r) in batch {
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.entropy = Some(r);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::Icons(batch) => {
                    for (k, scan) in batch {
                        self.icon_work.pending.remove(&k);
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.icon = Some(scan);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::ImageHash(h) => {
                    let Some(ev) = self.sh.ev.clone() else { continue };
                    let mut verdicts = Vec::new();
                    for (algo, ok) in crate::report::hash_verdicts(&ev, &h) {
                        verdicts.push(if ok { trf!("{algo} conforme à l'empreinte stockée", "{algo} matches the stored hash") } else { trf!("ATTENTION : {algo} DIFFÉRENT de l'empreinte stockée", "WARNING: {algo} DIFFERENT from the stored hash") });
                    }
                    if ev.stored_hashes.is_empty() && ev.verifier.is_some() {
                        verdicts.push(tr!("ce format ne stocke pas d'empreinte de l'image entière : son intégrité est établie par la vérification propre au format", "this format does not store a hash of the whole image: its integrity is established by the format's own verification").into());
                    } else if ev.stored_hashes.is_empty() {
                        verdicts.push(tr!("aucune empreinte stockée dans la preuve à comparer", "no hash stored in the evidence to compare").into());
                    }
                    if !ev.acquisition_errors.is_empty() {
                        let n: u64 = ev.acquisition_errors.iter().map(|e| e.1).sum();
                        verdicts.push(trf!("ATTENTION : {n} secteur(s) illisible(s) à l'acquisition, remplacés dans l'image par le motif prévu par son format", "WARNING: {n} sector(s) unreadable at acquisition, replaced in the image by the pattern its format provides"));
                    }
                    if !h.complete() {
                        verdicts.push(trf!("ATTENTION : empreintes INCOMPLÈTES, {} octet(s) n'ont pas pu être lus", "WARNING: INCOMPLETE hashes, {} byte(s) could not be read", h.missing));
                    }
                    let errors = ev.source.read_errors();
                    if errors > 0 {
                        let bad = ev.source.bad_sectors();
                        let list: Vec<String> = bad.iter().take(20).map(|s| s.to_string()).collect();
                        verdicts.push(trf!(
                            "ATTENTION : {errors} secteur(s) illisible(s) remplacés par des zéros dans le calcul (LBA : {}{})", "WARNING: {errors} unreadable sector(s) replaced by zeros in the computation (LBA: {}{})",
                            list.join(", "),
                            if bad.len() > 20 { trf!(" … ; {} au total", " …; {} in total", bad.len()) } else { String::new() }
                        ));
                    }
                    if ev.is_live() {
                        verdicts.push(tr!("support lu en direct : empreinte non reproductible s'il est monté", "medium read directly: hash not reproducible if it is mounted").into());
                    }
                    self.log(trf!("Empreintes de l'image : MD5 {} · SHA-1 {} · SHA-256 {}. {}.", "Image hashes: MD5 {} · SHA-1 {} · SHA-256 {}. {}.", h.md5, h.sha1, h.sha256, verdicts.join(tr!(" ; ", "; "))));
                    // Empreintes déjà connues (calculées plus tôt, ou rechargées avec l'affaire) : comparées.
                    if let Some(old) = self.image_hash.take() {
                        self.compare_image_hash(&old, &h);
                    }
                    self.image_hash = Some(h);
                    self.show_log = true;
                }
                Msg::Integrity(checks) => {
                    let summary = crate::report::integrity_summary(&checks);
                    let alert = checks.iter().any(|c| c.outcome == oexplore_engine::source::Outcome::Differente);
                    self.log(trf!("Vérification d'intégrité du format : {}{summary}.", "Format integrity verification: {}{summary}.", if alert { tr!("ATTENTION, ", "WARNING,") } else { "" }));
                    for c in checks.iter().filter(|c| c.outcome != oexplore_engine::source::Outcome::Conforme) {
                        self.log(c.line());
                    }
                    self.integrity = Some(checks);
                    self.show_log = true;
                }
                Msg::FileHashes(batch) => {
                    self.sh.hashes.extend(batch);
                    self.sh.meta_version += 1;
                }
                Msg::Indexed { job, segment, cover } => {
                    // D'une indexation arrêtée, d'une preuve fermée ou d'un index remplacé depuis : écarté.
                    if self.sh.contenu.job != Some(job) || self.sh.ev.is_none() {
                        continue;
                    }
                    if let Some((seg, sha)) = segment {
                        if seg.premier != self.sh.contenu.documents() {
                            self.log(trf!(
                                "ATTENTION : segment d'index écarté (documents à partir de {}, l'index en a {}) ; relancez l'indexation.", "WARNING: index segment discarded (documents from {}, the index has {}); run the indexing again.",
                                seg.premier,
                                self.sh.contenu.documents()
                            ));
                            self.show_log = true;
                            continue;
                        }
                        self.sh.contenu.ajouter(seg, sha);
                        self.extraits = None;
                    }
                    self.sh.contenu.couverture.extend(cover);
                    self.sh.meta_version += 1;
                }
                Msg::ContentQuery { generation, demande, reponse } => {
                    if self.sh.contenu.recevoir(generation, demande, reponse) {
                        ctx.request_repaint();
                    }
                }
                Msg::Exif(k, data) => {
                    self.sh.exif.insert(k, data);
                }
                Msg::Thumb(k, img) => self.sh.thumbs.store(ctx, k, img),
                Msg::ThumbsDropped(keys) => self.sh.thumbs.forget(&keys),
                Msg::Viewer { tab, serial, loaded } => {
                    let media = self.sh.media.clone();
                    if tab == PREVIEW {
                        self.preview.receive(serial, loaded, ctx, &media);
                    } else if let Some((_, t)) = self.dock.iter_all_tabs_mut().find(|(_, t)| t.id == tab) {
                        t.viewer.receive(serial, loaded, ctx, &media);
                    }
                }
                Msg::JobDone(id) => {
                    self.finish_live(id);
                    self.run_ended(id);
                    if self.sh.contenu.job == Some(id) {
                        self.sh.contenu.job = None;
                    }
                    // Rattachement arrêté sans résultat (fil interrompu) : il n'est plus attendu.
                    if self.affaire_job.is_some_and(|j| j.0 == id) {
                        self.affaire_job = None;
                    }
                    if self.icon_work.job == Some(id) && std::mem::take(&mut self.icon_work.yielded) {
                        // Arrêté pour laisser la place à un traitement : les images pas encore
                        // examinées reviennent en file, et l'examen reprendra ensuite.
                        let limit = self.sh.icons.rule().max_side();
                        for k in std::mem::take(&mut self.icon_work.running) {
                            if self.sh.meta(k).icon.is_none_or(|s| s.needs(limit)) {
                                self.icon_work.queue.push(k);
                            } else {
                                self.icon_work.pending.remove(&k);
                            }
                        }
                        self.icon_work.job = None;
                    } else if self.icon_work.job == Some(id) {
                        // Arrêté par l'utilisateur : les onglets ne le relancent plus d'eux-mêmes.
                        let stopped = self.jobs.iter().any(|j| j.id == id && j.cancel.load(Ordering::Relaxed));
                        self.icon_work.paused |= stopped;
                        // Les images restées sans résultat pourront être redemandées ;
                        // un arrêt vide aussi la file d'attente.
                        let mut dropped = std::mem::take(&mut self.icon_work.running);
                        if stopped {
                            dropped.append(&mut self.icon_work.queue);
                        }
                        for k in dropped {
                            self.icon_work.pending.remove(&k);
                        }
                        self.icon_work.job = None;
                        if self.icon_work.queue.is_empty() || stopped {
                            self.icon_report();
                        }
                    }
                    // Une étape des traitements automatiques : la suivante partira dès que plus rien ne tourne.
                    self.auto_job_done(id);
                    self.jobs.retain(|j| j.id != id);
                    if self.unlock.job == Some(id) {
                        self.unlock.job = None;
                    }
                    if let Some(i) = self.reports.iter().position(|r| r.0 == id) {
                        let (_, report) = self.reports.remove(i);
                        self.finish(report);
                    }
                }
                Msg::Carved { base, ev, open } => {
                    // Résultat d'une image fermée entre-temps : ignoré.
                    if self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        for (v, vol) in ev.volumes.iter().enumerate() {
                            if let Some(m) = self.sh.meta.get_mut(v) {
                                m.resize(vol.catalog.nodes.len(), Meta::default());
                            }
                        }
                        self.sh.ev = Some(Arc::new(ev));
                        self.sh.meta_version += 1;
                        self.show_log = true;
                        if let Some((v, dir)) = open {
                            self.push_tab(Target::Dir(v, dir));
                        }
                        // Des conteneurs de l'affaire attendaient peut-être ces fichiers carvés.
                        self.retry_pending();
                    }
                }
                Msg::Expanded { base, ev, open } => {
                    // Preuve fermée ou remplacée entre-temps : le résultat est écarté.
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        self.log(tr!("Extraction terminée après un changement de la preuve affichée : relancez-la.", "Extraction finished after the displayed evidence changed: run it again."));
                        continue;
                    }
                    for (v, vol) in ev.volumes.iter().enumerate() {
                        if let Some(m) = self.sh.meta.get_mut(v) {
                            m.resize(vol.catalog.nodes.len(), Meta::default());
                        }
                    }
                    self.sh.ev = Some(ev);
                    self.sh.meta_version += 1;
                    if let Some(k) = open {
                        let has = self.sh.ev.as_ref().is_some_and(|e| !e.volumes[k.0 as usize].catalog.children(k.1).is_empty());
                        if has {
                            match self.active_tab() {
                                Some(tab) => tab.navigate(Target::Dir(k.0, k.1)),
                                None => self.push_tab(Target::Dir(k.0, k.1)),
                            }
                        } else if let Some(tab) = self.active_tab() {
                            // Rien à extraire : le double-clic ouvre le fichier lui-même, comme pour un fichier ordinaire.
                            tab.show_single();
                        }
                    }
                    // Des résultats de l'affaire attendaient peut-être ces objets enfants.
                    self.retry_pending();
                }
                Msg::ArchivesOuvertes { base, ouvertes } => {
                    // Une extraction a pu remplacer la preuve entre-temps (elle ne fait qu'ajouter
                    // des objets : les clés restent valables) ; une autre preuve ouverte, non.
                    if !self.sh.ev.as_ref().is_some_and(|cur| cur.path == base.path) {
                        continue;
                    }
                    let opened: BTreeSet<Key> = ouvertes.into_iter().filter(|k| self.archives_scellees.contains(k)).collect();
                    if opened.is_empty() {
                        continue;
                    }
                    self.archives_scellees.retain(|k| !opened.contains(k));
                    let files = self.descendants(&opened);
                    if self.running_treatment().is_none() {
                        self.log(trf!(
                            "Archives chiffrées : {} archive(s) au contenu chiffré désormais lisible(s) ; identification de leurs {} fichier(s).", "Encrypted archives: {} archive(s) with encrypted content now readable; identifying their {} file(s).",
                            opened.len(),
                            files.len()
                        ));
                        self.start_idents_on(Some(files), tr!("fichiers des archives au contenu chiffré désormais lisibles", "files of archives with encrypted content now readable").into());
                    } else {
                        self.log(trf!(
                            "Archives chiffrées : {} archive(s) au contenu chiffré désormais lisible(s) ; leurs fichiers se lisent, leur type se lira par « Identifier les types par signature ».", "Encrypted archives: {} archive(s) with encrypted content now readable; their files can be read, their type will be read by “Identify file types by signature”.",
                            opened.len()
                        ));
                    }
                }
                Msg::NotAContainer(place) => {
                    // Le double-clic n'était pas une extraction : le bilan précédent et son horodatage restent ceux du menu Analyse.
                    if let Some(previous) = self.expand_previous.take() {
                        *self.runs.slot(RunKind::Expand) = previous;
                    }
                    self.log(trf!("{place} : aucun objet enfant, ouvert comme un fichier ordinaire.", "{place}: no child object, opened as an ordinary file."));
                    if let Some(tab) = self.active_tab() {
                        tab.show_single();
                    }
                }
                Msg::ExpandReport { ev, report } => {
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &ev)) {
                        continue;
                    }
                    self.merge_unverified(&report.unverified);
                    let run = self.runs.get(RunKind::Expand).cloned().unwrap_or_default();
                    let (n, bytes) = (report.unverified.len(), report.unverified.iter().map(|u| u.size).sum::<u64>());
                    if n > 0 {
                        self.log(trf!(
                            "Objets enfants : {n} entrée(s) d'archive ({}) dont le CRC-32 n'a pas été vérifié ; menu Analyse > Objets enfants > Entrées non traitées.", "Child objects: {n} archive entry(ies) ({}) whose CRC-32 has not been verified; Analysis menu > Child objects > Unprocessed entries.",
                            fmt_size(bytes)
                        ));
                    }
                    // Archives chiffrées qu'aucun mot de passe connu n'a ouvertes.
                    for e in &report.extracted {
                        self.archives_verrouillees.remove(&(e.vol as u16, e.node));
                    }
                    self.archives_verrouillees.extend(report.locked.iter().map(|&(v, id)| (v as u16, id)));
                    self.archives_scellees.extend(report.sealed.iter().map(|&(v, id)| (v as u16, id)));
                    let double_click = !self.expand_tab;
                    if !report.locked.is_empty() || !report.sealed.is_empty() {
                        self.log(trf!(
                            "Archives chiffrées qu'aucun mot de passe connu n'ouvre : {} dont la liste des fichiers est chiffrée, {} au contenu chiffré ; Traitements > Mots de passe des archives…", "Encrypted archives that no known password opens: {} whose file list is encrypted, {} with encrypted content; Processing > Archive passwords…",
                            report.locked.len(),
                            report.sealed.len()
                        ));
                        // Une archive chiffrée ouverte d'un double-clic : on demande son mot de passe.
                        if double_click {
                            self.passwords_window.open = true;
                        }
                    }
                    let details = self.expand_details();
                    let open = std::mem::take(&mut self.expand_tab);
                    self.keep_last_children(Arc::new(ChildrenReport { scope: run.portee, debut: run.debut, details, report: (*report).clone() }), open);
                }
                Msg::CrcDone { base, ev, results } => self.crc_done(base, ev, results),
                Msg::Unlocked { base, volume, result } => {
                    // Preuve fermée, ou remplacée entre-temps (carving) : on ne mélange pas.
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        if result.is_ok() {
                            self.log(tr!("Déverrouillage terminé après un changement de la preuve affichée : relancez-le.", "Unlocking finished after the displayed evidence changed: run it again."));
                        }
                        continue;
                    }
                    match result {
                        Ok(ev) => {
                            let vol = ev.volumes[volume].clone();
                            // Le volume verrouillé n'avait que sa racine : aucune clé distribuée ne change de sens.
                            if let Some(m) = self.sh.meta.get_mut(volume) {
                                *m = vec![Meta::default(); vol.catalog.nodes.len()];
                            }
                            let who = vol.encryption.as_ref().and_then(|e| e.unlocked.clone()).unwrap_or_default();
                            self.log(trf!("{} déverrouillé ({who}) : {} élément(s). La preuve n'est pas modifiée.", "{} unlocked ({who}): {} item(s). The evidence is not modified.", vol.place(), vol.catalog.nodes.len() - 1));
                            self.sh.ev = Some(Arc::new(ev));
                            self.sh.meta_version += 1;
                            self.unlock = UnlockDialog::default();
                            match self.active_tab() {
                                Some(tab) if tab.target == Target::Dir(volume as u16, ROOT) => tab.navigate(Target::Dir(volume as u16, ROOT)),
                                _ => self.push_tab(Target::Dir(volume as u16, ROOT)),
                            }
                            // Des résultats de l'affaire attendaient peut-être ce volume.
                            self.retry_pending();
                        }
                        Err(e) => {
                            self.log(trf!("Déverrouillage refusé : {e}.", "Unlocking refused: {e}."));
                            self.unlock.error = Some(format!("{}.", capitalize(&e)));
                        }
                    }
                }
                Msg::BrowserReport(report) => {
                    let label = report.title.clone();
                    if report.sources.is_empty() && report.failures.is_empty() {
                        self.log(trf!("Éléments de navigation web : aucun fichier de navigateur dans {label}.", "Web browsing artifacts: no browser file in {label}."));
                        self.show_log = true;
                        continue;
                    }
                    self.log(trf!(
                        "Éléments de navigation web dans {label} : {} fichier(s) de navigateurs, {} ({} élément(s)){}.", "Web browsing artifacts in {label}: {} browser file(s), {} ({} item(s)){}.",
                        report.sources.len(),
                        report.summary(),
                        report.entries(),
                        if report.failures.is_empty() { String::new() } else { trf!(" ; {} fichier(s) illisible(s)", "; {} unreadable file(s)", report.failures.len()) }
                    ));
                    // Bilan par navigateur : fichiers, éléments de chaque nature, et ce qui manque.
                    let mut by_browser: Vec<(browser::Browser, usize, usize, Vec<browser::Kind>)> = Vec::new();
                    for s in &report.sources {
                        let a = &s.extract.artifact;
                        let i = match by_browser.iter().position(|x| x.0 == a.browser) {
                            Some(i) => i,
                            None => {
                                by_browser.push((a.browser, 0, 0, Vec::new()));
                                by_browser.len() - 1
                            }
                        };
                        by_browser[i].1 += 1;
                        by_browser[i].2 += usize::from(a.origin != browser::Origin::Usual);
                        by_browser[i].3.extend(s.extract.entries.iter().map(|e| e.kind));
                    }
                    by_browser.sort_by_key(|x| x.0);
                    for (b, files, outside, kinds) in by_browser {
                        let counts: Vec<String> = [
                            browser::Kind::Visit,
                            browser::Kind::Cookie,
                            browser::Kind::Download,
                            browser::Kind::Cache,
                            browser::Kind::Favicon,
                            browser::Kind::Bookmark,
                            browser::Kind::Session,
                            browser::Kind::Search,
                        ]
                        .iter()
                        .map(|&k| {
                            let n = kinds.iter().filter(|&&x| x == k).count();
                            format!("{} {n}", k.label().to_lowercase())
                        })
                        .collect();
                        let outside = if outside > 0 { trf!(", dont {outside} hors de l'emplacement habituel", ", of which {outside} outside the usual location") } else { String::new() };
                        self.log(trf!("  · {} : {files} fichier(s){outside} ; {} élément(s) : {}.", "  · {}: {files} file(s){outside}; {} item(s): {}.", b.label(), kinds.len(), counts.join(", ")));
                    }
                    let away: Vec<&crate::browserview::Folder> = report.folders.iter().filter(|f| !f.usual).collect();
                    if !report.folders.is_empty() {
                        self.log(trf!(
                            "Dossiers portant le nom d'un navigateur : {}, dont {} hors de l'emplacement habituel{}", "Folders bearing a browser's name: {}, of which {} outside the usual location{}",
                            report.folders.len(),
                            away.len(),
                            if away.is_empty() { "." } else { " :" }
                        ));
                        for f in away.iter().take(20) {
                            self.log(trf!("  · {} ({}) : {} fichier(s) de navigateur lu(s) sur {}.", "  · {} ({}): {} browser file(s) read out of {}.", f.path, f.browser.label(), f.read, f.files));
                        }
                        if away.len() > 20 {
                            self.log(trf!("  · … et {} autre(s), listés dans l'onglet du résultat.", "  · … and {} other(s), listed in the result tab.", away.len() - 20));
                        }
                    }
                    self.keep_last_results(RunKind::Browser);
                    self.browser_reports.push(report.clone());
                    self.push_tab(Target::Browser(report));
                }
                Msg::OsReport(report) => {
                    let flagged = report.sections.iter().flat_map(|s| &s.tables).flat_map(|t| &t.rows).filter(|r| r.mark == oexplore_engine::os::Mark::Notable).count();
                    self.log(trf!(
                            "Analyse du système terminée : {} — {}. {} section(s), {} ligne(s), {flagged} signalée(s){}.", "System analysis finished: {} — {}. {} section(s), {} row(s), {flagged} flagged{}.",
                            report.install.title,
                            report.title,
                            report.sections.len(),
                            report.rows(),
                            if report.cancelled { tr!(" ; interrompue à la demande, donc incomplète", "; interrupted on request, hence incomplete") } else { "" }
                        ));
                    for n in &report.notes {
                        self.log(format!("  · {n}"));
                    }
                    self.keep_last_results(RunKind::Os);
                    self.os_reports.push(report.clone());
                    self.push_tab(Target::Os(report));
                }
                Msg::AffaireRead(id, path, result) => self.affaire_read(id, path, result),
                Msg::AffaireRestored { id, base, restored } => self.affaire_restored(id, base, *restored),
                Msg::AffaireSaved { path, sha256, summary, evidence } => {
                    self.log(trf!("Affaire enregistrée : {} ({summary}). SHA-256 du fichier : {sha256}.", "Case saved: {} ({summary}). SHA-256 of the file: {sha256}.", path.display()));
                    // Proposé au prochain enregistrement, si la même preuve est toujours ouverte.
                    if self.sh.ev.as_ref().is_some_and(|ev| ev.path == evidence) {
                        self.affaire_path = Some(path);
                    }
                    self.show_log = true;
                }
                Msg::Log(m) => self.log(m),
                Msg::Refused { reason } => {
                    self.log(trf!("Écriture refusée : {reason}", "Write refused: {reason}"));
                    self.refused = Some(reason);
                }
                Msg::Notice(message) => {
                    self.log(message);
                    self.show_log = true;
                }
                // Déjà ouverte avant ce `match` : `Bus::send` n'enveloppe qu'une fois.
                Msg::DeLaPreuve { .. } => {}
            }
        }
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
                Action::IndexDialog => self.index_dialog.open = true,
                Action::HashSetsDialog => self.hashsets_open = true,
                Action::OpenExternal(key) => self.open_external(key, false),
            }
        }
    }

    /// Lance le calcul des empreintes de l'image entière (s'il n'est pas déjà en cours).
    fn start_image_hash(&mut self) {
        if self.sh.ev.is_none() || !self.may_start(tr!("Empreintes de l'image", "Image hashes")) {
            return;
        }
        if let Some(ev) = self.sh.ev.clone() {
            let job = self.new_job(JobKind::ImageHash, tr!("Empreintes de l'image", "Image hashes"));
            let what = if ev.verifier.is_some() { tr!("vérification propre au format, puis MD5, SHA-1 et SHA-256 du flux brut", "format's own verification, then MD5, SHA-1 and SHA-256 of the raw stream") } else { tr!("MD5, SHA-1 et SHA-256 du flux brut", "MD5, SHA-1 and SHA-256 of the raw stream") };
            self.run_started(RunKind::ImageHash, job.id, tr!("image entière", "whole image").into(), what.into());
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

    /// Fenêtre des options du carving.
    fn carve_window(&mut self, ctx: &egui::Context) {
        if !self.carve_dialog.open {
            return;
        }
        let (mut open, mut run) = (true, false);
        let all = oexplore_engine::carve::supported();
        let d = &mut self.carve_dialog;
        egui::Window::new(tr!("Récupérer par carving", "Recover by carving")).open(&mut open).collapsible(false).resizable(false).default_width(460.0).show(ctx, |ui| {
            ui.label(trf!("{} volume(s). La preuve est lue, jamais modifiée.", "{} volume(s). The evidence is read, never modified.", d.volumes.len()));
            ui.separator();
            ui.label(tr!("Types recherchés", "Types searched"));
            ui.horizontal(|ui| {
                if ui.small_button(tr!("Tous", "All")).clicked() {
                    d.types.iter_mut().for_each(|t| *t = true);
                }
                if ui.small_button(tr!("Aucun", "None")).clicked() {
                    d.types.iter_mut().for_each(|t| *t = false);
                }
            });
            // Par catégorie, comme la liste des formats reconnus : chacune se coche d'un coup.
            egui::ScrollArea::vertical().max_height(340.0).auto_shrink([false, true]).show(ui, |ui| {
                for cat in Category::ALL {
                    let idx: Vec<usize> = all.iter().enumerate().filter(|(_, t)| t.category == cat).map(|(i, _)| i).collect();
                    if idx.is_empty() {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        ui.strong(cat.label());
                        let on = idx.iter().all(|&i| d.types[i]);
                        if ui.small_button(if on { tr!("aucun", "none") } else { tr!("tous", "all") }).clicked() {
                            idx.iter().for_each(|&i| d.types[i] = !on);
                        }
                    });
                    egui::Grid::new(("types_carving", cat.label())).num_columns(3).show(ui, |ui| {
                        for (k, &i) in idx.iter().enumerate() {
                            ui.checkbox(&mut d.types[i], all[i].name);
                            if k % 3 == 2 {
                                ui.end_row();
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(tr!("Alignement des en-têtes", "Header alignment"));
                for a in [512u32, 4096] {
                    ui.radio_value(&mut d.align, a, trf!("{a} octets", "{a} bytes"));
                }
            });
            ui.weak(tr!("512 retrouve aussi les fichiers d'un ancien formatage ; 4096 est plus rapide sur un volume à clusters de 4 Kio.", "512 also finds files from an old formatting; 4096 is faster on a volume with 4 KiB clusters."));
            ui.checkbox(&mut d.include_allocated, tr!("Balayer aussi l'espace alloué (fichiers imbriqués dans d'autres)", "Also scan allocated space (files nested in others)"));
            ui.weak(tr!("Sans cette case, seul l'espace non alloué est balayé.", "Without this box, only unallocated space is scanned."));
            ui.add_space(4.0);
            run = ui.add_enabled(d.types.iter().any(|t| *t), egui::Button::new(tr!("Lancer le carving", "Start carving"))).clicked();
        });
        if run {
            self.carve_dialog.open = false;
            let volumes = self.carve_dialog.volumes.clone();
            self.start_carve(volumes);
        } else if !open {
            self.carve_dialog.open = false;
        }
    }

    /// Fenêtre des jeux d'empreintes : import des listes, comparaison.
    fn hashsets_window(&mut self, ctx: &egui::Context) {
        if !self.hashsets_open {
            return;
        }
        let (mut open, mut import, mut compare, mut remove) = (true, None, None, None);
        let pal = self.sh.pal;
        let labels = [(Scope::Tab, self.scope_label(Scope::Tab)), (Scope::Selection, self.scope_label(Scope::Selection)), (Scope::Image, tr!("toute l'image", "the whole image").to_string())];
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
    /// résultats. Construite et écrite en arrière-plan ; l'interface reste libre.
    fn save_affaire(&mut self) {
        if self.sh.ev.is_none() || self.refuse_save_while_loading() {
            return;
        }
        if self.busy(JobKind::AffaireSave) {
            self.log(tr!("Un enregistrement de l'affaire est déjà en cours.", "A case save is already in progress."));
            self.show_log = true;
            return;
        }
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
        for (k, i) in f.idents {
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
            horloge: self.sh.horloge.clone(),
            passwords: self.sh.passwords.clone(),
            media: self.sh.media.clone(),
            scenes: self.sh.thumbs.video_scenes(),
        };
        let job = self.new_job(JobKind::Export, tr!("Rapport d'examen", "Examination report"));
        crate::rapport::spawn(self.sh.bus.clone(), job, ev, demande, elements, ctx);
    }

    fn menus(&mut self, ui: &mut egui::Ui) {
        let has_image = self.sh.ev.is_some();
        let can_open = self.can_open();
        let why_not = tr!("Une seule preuve à la fois : fermez d'abord ce qui est ouvert (menu Fichier).", "One evidence at a time: first close what is open (File menu).");
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button(tr!("Fichier", "File"), |ui| {
                if ui.add_enabled(can_open, egui::Button::new(tr!("Ouvrir une image…", "Open image…"))).on_disabled_hover_text(why_not).clicked() {
                    ui.close();
                    self.pick_image();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un disque ou un volume du poste…", "Open a disk or volume of this computer…")))
                    .on_hover_text(tr!("Lit en direct un disque ou un volume, sous le système de fichiers et en lecture seule", "Reads a disk or volume directly, below the file system and read-only"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.devices.show(ui.ctx());
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un dossier en bas niveau…", "Open a folder at low level…")))
                    .on_hover_text(tr!("Lit le volume qui porte le dossier sous le système de fichiers : fichiers cachés, système et effacés compris", "Reads the volume holding the folder below the file system: hidden, system and deleted files included"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.pick_folder();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un dossier en mode logique…", "Open a folder in logical mode…")))
                    .on_hover_text(tr!("Lit les fichiers à travers le système : fonctionne sur un disque chiffré déverrouillé (FileVault, BitLocker), mais sans fichiers effacés ni espace non alloué", "Reads the files through the system: works on an unlocked encrypted disk (FileVault, BitLocker), but without deleted files or unallocated space"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.pick_logical();
                }
                if ui.add_enabled(has_image, egui::Button::new(self.close_label())).clicked() {
                    self.close_image();
                    ui.close();
                }
                ui.separator();
                // Les éléments sélectionnés dans la liste de l'onglet actif, fichiers
                // et dossiers (un dossier avec tout son contenu).
                let selection = has_image && self.active_tab_ref().is_some_and(|t| t.has_selection());
                let rien = tr!("Sélectionnez d'abord des fichiers ou des dossiers dans la liste de l'onglet actif", "First select files or folders in the active tab's list");
                if ui
                    .add_enabled(selection, egui::Button::new(tr!("Exporter les éléments sélectionnés…", "Export selected items…")))
                    .on_hover_text(if self.settings.export_empreinte {
                        tr!("Copie les fichiers et dossiers sélectionnés (un dossier avec tout son contenu) dans le dossier choisi, à plat ou avec l'arborescence, avec un CSV des colonnes affichées dans l'onglet et le SHA-256 de chaque copie (Réglages > Paramètres > Export)", "Copies the selected files and folders (a folder with all its content) into the chosen folder, flat or with the tree structure, with a CSV of the columns shown in the tab and the SHA-256 of each copy (Settings > Preferences > Export)")
                    } else {
                        tr!("Copie les fichiers et dossiers sélectionnés (un dossier avec tout son contenu) dans le dossier choisi, à plat ou avec l'arborescence, avec un CSV des colonnes affichées dans l'onglet (sans empreinte : Réglages > Paramètres > Export)", "Copies the selected files and folders (a folder with all its content) into the chosen folder, flat or with the tree structure, with a CSV of the columns shown in the tab (without hash: Settings > Preferences > Export)")
                    })
                    .on_disabled_hover_text(rien)
                    .clicked()
                {
                    ui.close();
                    let items = self.active_items();
                    self.ouvrir_export(items, false);
                }
                if ui
                    .add_enabled(selection, egui::Button::new(tr!("Exporter la liste des éléments sélectionnés…", "Export the list of selected items…")))
                    .on_hover_text(if self.settings.export_empreinte {
                        tr!("CSV des éléments sélectionnés dans l'onglet actif (un dossier avec tout son contenu) : les colonnes affichées dans l'onglet, et le SHA-256 de chaque fichier (Réglages > Paramètres > Export) ; ou bodyfile (TSK, mactime). Rien n'est copié", "CSV of the items selected in the active tab (a folder with all its content): the columns shown in the tab, and the SHA-256 of each file (Settings > Preferences > Export); or bodyfile (TSK, mactime). Nothing is copied")
                    } else {
                        tr!("CSV des éléments sélectionnés dans l'onglet actif (un dossier avec tout son contenu) : les colonnes affichées dans l'onglet (sans empreinte : Réglages > Paramètres > Export) ; ou bodyfile (TSK, mactime). Rien n'est copié", "CSV of the items selected in the active tab (a folder with all its content): the columns shown in the tab (without hash: Settings > Preferences > Export); or bodyfile (TSK, mactime). Nothing is copied")
                    })
                    .on_disabled_hover_text(rien)
                    .clicked()
                {
                    ui.close();
                    let items = self.active_items();
                    self.export_listing(items);
                }
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Rapport d'examen…", "Examination report…")))
                    .on_hover_text(tr!("Un dossier avec le rapport (PDF ou HTML) des seuls éléments balisés, rangés par balise, et la copie de leurs fichiers", "A folder with the report (PDF or HTML) of the tagged items only, grouped by tag, and a copy of their files"))
                    .clicked()
                {
                    ui.close();
                    self.rapport.ouvrir(&self.rapport_prefs);
                }
                ui.separator();
                let loading = self.affaire_job.is_some_and(|j| j.1);
                if ui
                    .add_enabled(has_image && !loading, egui::Button::new(tr!("Enregistrer l'affaire…", "Save case…")))
                    .on_hover_text(
                        tr!("Le dernier traitement de chaque catégorie et ses résultats : empreintes des fichiers et de l'image, \
                         vérification des signatures, entropie, balises, fichiers carvés, analyses du système. \
                         Pour tout retrouver à la prochaine session sans refaire les traitements", "The last task of each category and its results: file and image hashes, signature verification, entropy, tags, carved files, system analyses. To find everything again at the next session without redoing the tasks"),
                    )
                    .on_disabled_hover_text(if loading { tr!("Chargement de l'affaire en cours : attendez qu'il soit fini", "Case loading in progress: wait for it to finish") } else { tr!("Aucune preuve ouverte", "No evidence open") })
                    .clicked()
                {
                    ui.close();
                    self.save_affaire();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Charger l'affaire…", "Load case…")))
                    .on_hover_text(tr!("Rouvre la preuve de l'affaire, contrôle que c'est bien elle, puis rétablit tous ses résultats. Relit aussi les anciens dossiers d'examen", "Reopens the case's evidence, checks that it is indeed the same, then restores all its results. Also reads old examination folders"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.load_affaire();
                }
                ui.separator();
                if ui.button(tr!("Quitter", "Quit")).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button(tr!("Traitements", "Processing"), |ui| {
                let tab_label = self.scope_label(Scope::Tab);
                let sel_label = self.scope_label(Scope::Selection);
                // Un seul traitement à la fois : tant qu'un traitement tourne,
                // les autres ne se lancent pas (le menu le dit et les grise).
                let running = self.running_treatment().map(|j| j.label());
                let auto_status = self.auto.as_ref().map(|c| c.status());
                let free = running.is_none() && auto_status.is_none();
                if let Some(status) = &auto_status {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        trf!("Traitements automatiques en cours : {status}. Les autres traitements attendent qu'ils finissent.", "Automatic processing running: {status}. The other tasks wait for it to finish."),
                    );
                    if ui.button(tr!("Arrêter les traitements automatiques", "Stop automatic processing")).on_hover_text(tr!("Interrompt l'étape en cours ; les suivantes ne sont pas lancées", "Interrupts the current step; the following ones are not started")).clicked() {
                        self.stop_auto();
                        ui.close();
                    }
                    ui.separator();
                } else if let Some(label) = &running {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        trf!("« {label} » en cours : un seul traitement à la fois. Attendez qu'il finisse, ou arrêtez-le (« Arrêter », dans la barre d'état).", "“{label}” running: one task at a time. Wait for it to finish, or stop it (“Stop”, in the status bar)."),
                    );
                    ui.separator();
                }
                ui.add_enabled_ui(has_image, |ui| {
                    // Toute la chaîne d'un coup, dans l'ordre réglé, sur la portée choisie ; elle attend la fin d'un traitement en cours.
                    let steps = &self.settings.auto_steps;
                    let (can_auto, order) = (self.auto.is_none() && !steps.is_empty(), auto::order_text(steps));
                    let off = if steps.is_empty() {
                        tr!("Aucune étape n'est réglée : Réglages > Paramètres > Traitements automatiques.", "No step is set: Settings > Preferences > Automatic processing.")
                    } else {
                        tr!("Les traitements automatiques sont déjà en cours.", "Automatic processing is already running.")
                    };
                    let mut auto_scope: Option<Scope> = None;
                    ui.add_enabled_ui(can_auto, |ui| {
                        ui.menu_button(tr!("Lancer les traitements automatiques", "Run automatic processing"), |ui| {
                            for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &tr!("toute l'image", "the whole image").to_string())] {
                                if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                    auto_scope = Some(scope);
                                    ui.close();
                                }
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(trf!(
                                        "Chaque étape dès que la précédente est finie, dans l'ordre réglé (Réglages > Paramètres > Traitements automatiques) : {order}. \
                                         Chacune porte sur la portée choisie, revue à chaque étape pour y compter ce que les précédentes ont ajouté ; le carving et \
                                         l'analyse du système, qui portent sur des volumes entiers, ne s'appliquent qu'aux volumes qu'elle couvre en entier. \
                                         Si un traitement tourne, la première étape attend qu'il finisse.", "Each step as soon as the previous one is finished, in the set order (Settings > Preferences > Automatic processing): {order}. Each one covers the chosen scope, reviewed at each step to count what the previous ones added; carving and system analysis, which cover whole volumes, only apply to the volumes it covers in full. If a task is running, the first step waits for it to finish."
                                    ))
                                    .small()
                                    .weak(),
                                )
                                .wrap(),
                            );
                        })
                        .response
                        .on_disabled_hover_text(off);
                    });
                    if let Some(scope) = auto_scope {
                        self.start_auto(scope);
                    }
                    ui.separator();
                    ui.add_enabled_ui(free, |ui| {
                    let mut idents_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Identifier les types par signature", "Identify file types by signature"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &tr!("toute l'image", "the whole image").to_string())] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                idents_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.weak(tr!("Lit l'en-tête de chaque fichier. Rien ne se lance de soi-même : d'ici là, le type affiché est déduit de l'extension.", "Reads the header of each file. Nothing starts by itself: until then, the type shown is deduced from the extension."));
                    });
                    if let Some(scope) = idents_scope {
                        self.start_idents_scope(scope);
                    }
                    if ui
                        .button(tr!("Extraire les objets enfants des conteneurs…", "Extract child objects from containers…"))
                        .on_hover_text(tr!("Archives, images disque, disques virtuels et disques bruts (ISO, DMG, VHD, VHDX, VMDK, QCOW2, VDI, .dd, .raw), fichiers OLE, flux compressés, courriels, bases de données : leur contenu est rangé sous eux dans l'arborescence, sans rien écrire", "Archives, disk images, virtual disks and raw disks (ISO, DMG, VHD, VHDX, VMDK, QCOW2, VDI, .dd, .raw), OLE files, compressed streams, emails, databases: their content is placed under them in the tree, without writing anything"))
                        .clicked()
                    {
                        self.expand.open = true;
                        ui.close();
                    }
                    if ui
                        .button(tr!("Mots de passe des archives…", "Archive passwords…"))
                        .on_hover_text(tr!("Archives 7-Zip et ZIP chiffrées : les mots de passe essayés, gardés en mémoire le temps de la session", "Encrypted 7-Zip and ZIP archives: the passwords tried, kept in memory for the session"))
                        .clicked()
                    {
                        self.passwords_window.open = true;
                        ui.close();
                    }
                    if ui
                        .button(tr!("Indexer le contenu…", "Index the content…"))
                        .on_hover_text(
                            tr!("Extrait une fois le texte des fichiers (textes, documents, PDF, courriels, bases SQLite, chaînes des fichiers binaires) et le range dans un index : \
                             le filtre « Recherche dans le contenu » des onglets y cherche ensuite en un instant. Enregistré avec l'affaire.", "Extracts the text of the files once (texts, documents, PDF, emails, SQLite databases, strings of binary files) and stores it in an index: the tabs' “Content search” filter then searches it in an instant. Saved with the case."),
                        )
                        .clicked()
                    {
                        self.index_dialog.open = true;
                        ui.close();
                    }
                    // Éléments de navigation web : historique, favoris, favicons, téléchargements, cookies.
                    let mut nav_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Extraire les éléments de navigation web", "Extract web browsing artifacts"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &tr!("toute l'image", "the whole image").to_string())] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                nav_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.weak(tr!("Historique, cookies, téléchargements, cache, favicons, favoris, onglets ouverts et recherches : Chrome, Edge, Brave, Opera, Vivaldi, DuckDuckGo, Samsung Internet, Firefox, Tor, Safari, Internet Explorer. Cherchés aux emplacements habituels, dans tout dossier qui porte le nom d'un navigateur (copies, sauvegardes) et parmi les fichiers au nom évocateur. Le résultat s'ouvre dans un onglet, avec un bilan par navigateur.", "History, cookies, downloads, cache, favicons, bookmarks, open tabs and searches: Chrome, Edge, Brave, Opera, Vivaldi, DuckDuckGo, Samsung Internet, Firefox, Tor, Safari, Internet Explorer. Searched in the usual locations, in any folder bearing a browser's name (copies, backups) and among files with a telling name. The result opens in a tab, with a summary per browser."));
                    });
                    // Analyse du système d'exploitation : un onglet par installation reconnue, et un pour
                    // les volumes sans système (disque de données, clé USB…), analysés quand même.
                    let installs = self.os_installs();
                    let mut os_launch: Option<Vec<oexplore_engine::os::Install>> = None;
                    let os_menu = ui.menu_button(tr!("Analyser l'OS", "Analyze the OS"), |ui| {
                        if installs.is_empty() {
                            ui.weak(tr!("Rien à analyser : aucun volume dont les fichiers sont lisibles (système de fichiers inconnu, volume chiffré encore verrouillé).", "Nothing to analyze: no volume whose files are readable (unknown file system, encrypted volume still locked)."));
                        }
                        for inst in &installs {
                            let mut b = ui.button(&inst.title);
                            if inst.kind == oexplore_engine::os::OsKind::Aucun {
                                b = b.on_hover_text(
                                    tr!("Aucun système installé n'est reconnu sur ces volumes : les artefacts qu'un système laisse sur tout volume qu'il utilise y sont cherchés partout, à toute profondeur.", "No installed system is recognized on these volumes: the artifacts a system leaves on any volume it uses are searched for everywhere, at any depth."),
                                );
                            }
                            if b.clicked() {
                                os_launch = Some(vec![inst.clone()]);
                                ui.close();
                            }
                        }
                        if installs.len() > 1 {
                            ui.separator();
                            let label = if installs.iter().any(|i| i.kind == oexplore_engine::os::OsKind::Aucun) {
                                trf!("Tout : systèmes reconnus et volumes sans système ({})", "Everything: recognized systems and volumes without a system ({})", installs.len())
                            } else {
                                trf!("Tous les systèmes reconnus ({})", "All recognized systems ({})", installs.len())
                            };
                            if ui.button(label).clicked() {
                                os_launch = Some(installs.clone());
                                ui.close();
                            }
                        }
                        ui.separator();
                        ui.weak(tr!("Analyse forensique du système installé, dans un onglet : identification, comptes, exécution de programmes, fichiers et dossiers récents, réseau, périphériques, persistance, journaux. Windows : registre (SAM, SYSTEM, SOFTWARE, NTUSER, UsrClass, Amcache), Prefetch, LNK, Jump Lists, ShellBags, SRUM, $LogFile, $J, journaux d'événements, corbeille, tâches planifiées. Linux : comptes, wtmp/btmp, auth.log, historiques, cron, systemd, paquets, SSH. macOS : comptes, KnowledgeC, quarantaine, TCC, LaunchAgents, Wi-Fi, FSEvents.", "Forensic analysis of the installed system, in a tab: identification, accounts, program execution, recent files and folders, network, devices, persistence, logs. Windows: registry (SAM, SYSTEM, SOFTWARE, NTUSER, UsrClass, Amcache), Prefetch, LNK, Jump Lists, ShellBags, SRUM, $LogFile, $J, event logs, recycle bin, scheduled tasks. Linux: accounts, wtmp/btmp, auth.log, histories, cron, systemd, packages, SSH. macOS: accounts, KnowledgeC, quarantine, TCC, LaunchAgents, Wi-Fi, FSEvents."));
                        ui.weak(tr!("« Sans système reconnu » : les volumes qu'aucun système installé n'utilise (disque de données, clé USB, sauvegarde, partition de démarrage). Les traces des systèmes qui s'en sont servis y sont cherchées dans tout le volume : corbeilles, raccourcis et Jump Lists, Prefetch et journaux d'événements copiés, profils (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile et $J, marques de provenance, historiques, SSH, FSEvents ; puis l'inventaire des artefacts de tous les systèmes.", "“No recognized system”: the volumes that no installed system uses (data disk, USB stick, backup, boot partition). Traces of the systems that used them are searched for throughout the volume: recycle bins, shortcuts and Jump Lists, copied Prefetch and event logs, profiles (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile and $J, provenance marks, histories, SSH, FSEvents; then the inventory of the artifacts of all systems."));
                    });
                    if installs.is_empty() {
                        os_menu.response.on_hover_text(tr!("Aucun volume dont les fichiers sont lisibles : rien à analyser", "No volume whose files are readable: nothing to analyze"));
                    }
                    if let Some(list) = os_launch {
                        self.start_os(list);
                    }
                    if let Some(scope) = nav_scope {
                        let (items, label) = self.scope(scope);
                        if items.is_empty() {
                            self.log(trf!("Éléments de navigation web : rien à traiter ({label}).", "Web browsing artifacts: nothing to process ({label})."));
                            self.show_log = true;
                        } else {
                            self.start_browser(items, label);
                        }
                    }
                    // Chaque traitement se lance sur l'onglet actif, la sélection ou toute l'image.
                    let mut launch: Option<(bool, Scope)> = None;
                    for (entropy, title) in [(true, tr!("Détecter les fichiers chiffrés (entropie)", "Detect encrypted files (entropy)")), (false, tr!("Calculer les empreintes des fichiers", "Compute file hashes"))] {
                        ui.menu_button(title, |ui| {
                            for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &tr!("toute l'image", "the whole image").to_string())] {
                                if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                    launch = Some((entropy, scope));
                                    ui.close();
                                }
                            }
                        });
                    }
                    if let Some((entropy, scope)) = launch {
                        let (items, label) = self.scope(scope);
                        if items.is_empty() {
                            self.log(trf!("Rien à traiter ({label}).", "Nothing to process ({label})."));
                            self.show_log = true;
                        } else if entropy {
                            self.start_entropy(items, true, label);
                        } else if self.start_hashes(items, &label) == Started::Nothing {
                            self.log(trf!("Empreintes déjà calculées pour : {label}.", "Hashes already computed for: {label}."));
                            self.show_log = true;
                        }
                    }
                    // Tri des icônes et logos : l'examen des images, sur la portée choisie.
                    let mut icons_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Détecter les icônes et logos", "Detect icons and logos"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &tr!("toute l'image", "the whole image").to_string())] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                icons_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button(tr!("Réglages de la détection…", "Detection settings…")).on_hover_text(tr!("Réglages > Paramètres > Icônes et logos", "Settings > Preferences > Icons and logos")).clicked() {
                            self.settings_window.open_icones();
                            ui.close();
                        }
                        ui.weak(tr!("Ensuite, la case « Icônes et logos » du filtre Type, sous « Images » cochée (panneau de gauche), ne montre qu'elles, ou les écarte à « - ».", "Then the Type filter's “Icons and logos” box, under “Images” when checked (left panel), shows only them, or sets them aside at “-”."));
                    });
                    if let Some(scope) = icons_scope {
                        let (items, label) = self.scope(scope);
                        let images: Vec<Key> = items.into_iter().filter(|&k| self.sh.ident(k).category == Category::Image).collect();
                        if images.is_empty() {
                            self.log(trf!("Détection des icônes : aucune image dans {label}.", "Icon detection: no image in {label}."));
                            self.show_log = true;
                        } else if let Some(why) = self.start_refusal(tr!("Détection des icônes", "Icon detection")) {
                            self.log(why);
                            self.show_log = true;
                        } else {
                            self.log(trf!("Détection des icônes lancée sur {} image(s) de : {label}.", "Icon detection started on {} image(s) of: {label}.", images.len()));
                            self.request_icons(images, IconAsk::Report);
                        }
                    }
                    let raw = self.sh.ev.as_ref().is_some_and(|ev| ev.has_raw_image() || ev.verifier.is_some());
                    if ui.add_enabled(raw, egui::Button::new(tr!("Empreintes de l'image entière", "Whole image hashes"))).on_disabled_hover_text(tr!("Mode logique : pas d'image brute à hacher. Les empreintes des fichiers restent disponibles.", "Logical mode: no raw image to hash. File hashes remain available.")).on_hover_text(tr!("MD5, SHA-1 et SHA-256 du flux brut de l'image, comparés aux empreintes stockées (MD5, SHA-1, SHA-256) s'il y en a. Pour un conteneur AFF4, vérification de l'arbre d'empreintes qu'il stocke (flux, blocs, carte, image), des empreintes de ses fichiers logiques et des CRC de ses segments", "MD5, SHA-1 and SHA-256 of the image's raw stream, compared with the stored hashes (MD5, SHA-1, SHA-256) if any. For an AFF4 container, verification of the hash tree it stores (stream, blocks, map, image), of the hashes of its logical files and of the CRCs of its segments")).clicked() {
                        self.start_image_hash();
                        ui.close();
                    }
                    });
                    if ui.button(tr!("Jeux d'empreintes (connus, à signaler)…", "Hash sets (known, notable)…")).on_hover_text(tr!("Importer des listes d'empreintes (NSRL, fichiers recherchés) et les comparer aux fichiers", "Import hash lists (NSRL, files sought) and compare them with the files")).clicked() {
                        self.hashsets_open = true;
                        ui.close();
                    }
                });
                // Volumes chiffrés qu'un mot de passe peut ouvrir (FileVault, LUKS).
                let locked: Vec<(usize, String)> = self.sh.ev.as_ref().map_or(Vec::new(), |ev| ev.volumes.iter().enumerate().filter(|(_, v)| v.is_locked()).map(|(i, v)| (i, v.title())).collect());
                ui.add_enabled_ui(!locked.is_empty() && free, |ui| {
                    let _ = ui.menu_button(tr!("Déverrouiller un volume chiffré", "Unlock an encrypted volume"), |ui| {
                        for (i, title) in &locked {
                            if ui.button(title).clicked() {
                                self.sh.actions.push(Action::Unlock(*i));
                                ui.close();
                            }
                        }
                    })
                    .response
                    .on_disabled_hover_text(tr!("Aucun volume verrouillé qu'un mot de passe puisse ouvrir (FileVault sur APFS, LUKS).", "No locked volume that a password can open (FileVault on APFS, LUKS)."));
                });
                ui.separator();
                let raw = self.sh.ev.as_ref().is_some_and(|ev| ev.has_raw_image());
                ui.add_enabled_ui(has_image && raw && free, |ui| {
                    ui.menu_button(tr!("Récupérer par carving", "Recover by carving"), |ui| {
                        let active = self.sh.active_tab.and_then(|id| self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| t.id == id));
                        let current = active.and_then(|t| match &t.target {
                            Target::Dir(v, _) | Target::File(v, _) => Some(*v as usize),
                            _ => None,
                        });
                        let count = self.sh.ev.as_ref().map_or(0, |ev| ev.volumes.len());
                        if ui.add_enabled(current.is_some(), egui::Button::new(tr!("Sur : le volume de l'onglet actif…", "On: the active tab's volume…"))).clicked() {
                            self.carve_dialog.volumes = current.into_iter().collect();
                            self.carve_dialog.open = true;
                            ui.close();
                        }
                        // Les volumes où se trouve la sélection (à défaut, ce qui est choisi dans le panneau de gauche).
                        let (selection, sel_label) = self.emprise(Scope::Selection);
                        let sel_vols = self.sh.ev.as_ref().map_or_else(Vec::new, |ev| selection.volumes(ev));
                        let sel_title = match sel_vols.as_slice() {
                            [] => tr!("Sur : les volumes de la sélection…", "On: the volumes of the selection…").to_string(),
                            [v] => trf!("Sur : le volume de la sélection ({})…", "On: the volume of the selection ({})…", self.sh.ev.as_ref().map_or_else(String::new, |ev| ev.volumes[*v].place())),
                            v => trf!("Sur : les {} volumes de la sélection…", "On: the {} volumes of the selection…", v.len()),
                        };
                        if ui
                            .add_enabled(!sel_vols.is_empty(), egui::Button::new(sel_title))
                            .on_hover_text(trf!("Chaque volume où se trouve {sel_label}, en entier : le carving balaie l'espace libre d'un volume", "Each volume where {sel_label} is, in full: carving scans a volume's free space"))
                            .on_disabled_hover_text(tr!("Rien n'est sélectionné, ni dans la liste ni dans le panneau de gauche", "Nothing is selected, neither in the list nor in the left panel"))
                            .clicked()
                        {
                            self.carve_dialog.volumes = sel_vols;
                            self.carve_dialog.open = true;
                            ui.close();
                        }
                        if ui.button(tr!("Sur : tous les volumes…", "On: all volumes…")).clicked() {
                            self.carve_dialog.volumes = (0..count).collect();
                            self.carve_dialog.open = true;
                            ui.close();
                        }
                        ui.weak(tr!("Fichiers rangés dans « $Carving », par fiabilité. Pour APFS, l'espace libre du conteneur.", "Files placed in “$Carving”, by reliability. For APFS, the container's free space."));
                    });
                });
            });
            ui.menu_button(tr!("Analyse", "Analysis"), |ui| {
                ui.weak(tr!("Dernier traitement lancé de chaque sorte : un clic rouvre son résultat, déjà calculé. Un nouveau lancement remplace le précédent.", "Last task started of each kind: a click reopens its result, already computed. A new run replaces the previous one."));
                ui.separator();
                if self.analysis_item(ui, tr!("Analyse de l'OS", "OS analysis"), RunKind::Os, (!self.os_reports.is_empty()).then_some(self.os_debut.as_str())) {
                    self.open_last(RunKind::Os);
                    ui.close();
                }
                if self.analysis_item(ui, tr!("Éléments de navigation web", "Web browsing artifacts"), RunKind::Browser, (!self.browser_reports.is_empty()).then_some(self.nav_debut.as_str())) {
                    self.open_last(RunKind::Browser);
                    ui.close();
                }
                let title = match self.children_last.as_ref().map(|c| c.debut.as_str()).or(self.runs.get(RunKind::Expand).map(|r| r.debut.as_str())) {
                    Some(d) => trf!("Objets enfants · lancée le {}", "Child objects · started on {}", when(d)),
                    None => tr!("Objets enfants · aucune analyse lancée", "Child objects · no analysis started").to_string(),
                };
                ui.menu_button(title, |ui| {
                    if self.analysis_item(ui, tr!("Ouvrir le bilan de l'extraction", "Open the extraction summary"), RunKind::Expand, self.children_last.as_ref().map(|c| c.debut.as_str())) {
                        self.open_last(RunKind::Expand);
                        ui.close();
                    }
                    let waiting = self.sh.crc_waiting;
                    if ui
                        .add_enabled(has_image, egui::Button::new(trf!("Analyse des entrées non traitées ({waiting})…", "Analysis of unprocessed entries ({waiting})…")))
                        .on_hover_text(tr!("Entrées d'archive dont le CRC-32 n'a pas été vérifié à l'extraction : choisir celles à traiter", "Archive entries whose CRC-32 was not verified at extraction: choose those to process"))
                        .on_disabled_hover_text(tr!("Aucune preuve ouverte.", "No evidence open."))
                        .clicked()
                    {
                        self.crc_window.open = true;
                        ui.close();
                    }
                });
            });
            ui.menu_button(tr!("Balises", "Tags"), |ui| {
                let none = tr!("Aucune preuve ouverte.", "No evidence open.");
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Ajouter une balise…", "Add a tag…")))
                    .on_hover_text(tr!("Crée une balise et, si vous le voulez, la pose sur les éléments sélectionnés de l'onglet actif, fichiers ou dossiers", "Creates a tag and, if you wish, applies it to the selected items of the active tab, files or folders"))
                    .on_disabled_hover_text(none)
                    .clicked()
                {
                    let n = self.active_items().len();
                    self.balise_add.show(n);
                    ui.close();
                }
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Gérer les balises…", "Manage tags…")))
                    .on_hover_text(tr!("Toutes les balises, avec leur nombre d'éléments : les afficher, les poser sur la sélection ou l'en retirer, les renommer, les supprimer", "All tags, with their item counts: show them, apply them to the selection or remove them from it, rename them, delete them"))
                    .on_disabled_hover_text(none)
                    .clicked()
                {
                    self.balise_manage.show();
                    ui.close();
                }
                if has_image {
                    let count = self.sh.balises().len();
                    let tagged = self.sh.tags.values().filter(|b| !b.is_empty()).count();
                    ui.separator();
                    ui.weak(trf!("{count} balise(s), {tagged} élément(s) balisé(s)", "{count} tag(s), {tagged} tagged item(s)"))
                        .on_hover_text(tr!("Ctrl+1 à Ctrl+9 posent les neuf premières balises (par ordre alphabétique) sur la sélection de l'onglet actif, fichiers et dossiers.", "Ctrl+1 to Ctrl+9 apply the first nine tags (in alphabetical order) to the active tab's selection, files and folders."));
                }
            });
            ui.menu_button(tr!("Affichage", "View"), |ui| {
                ui.checkbox(&mut self.show_left, tr!("Panneau de gauche (arborescence et filtres)", "Left panel (tree and filters)"));
                ui.checkbox(&mut self.show_props, tr!("Panneau Propriétés", "Properties panel"));
                ui.checkbox(&mut self.show_preview, tr!("Panneau Aperçu", "Preview panel"));
                ui.checkbox(&mut self.show_log, tr!("Journal", "Log"));
                if ui.checkbox(&mut self.dark, tr!("Thème sombre", "Dark theme")).changed() {
                    theme::apply(ui.ctx(), self.dark);
                    self.sh.pal = theme::palette(self.dark);
                }
            });
            ui.menu_button(tr!("Réglages", "Settings"), |ui| {
                if ui
                    .button(tr!("Paramètres…", "Preferences…"))
                    .on_hover_text(tr!("Outils externes (ffmpeg, libmpv), examen, fuseau horaire (Horodatage), vidéos, objets enfants, ressources, traitements automatiques", "External tools (ffmpeg, libmpv), examination, time zone (Timestamps), videos, child objects, resources, automatic processing"))
                    .clicked()
                {
                    self.settings_window.open = true;
                    ui.close();
                }
            });
            ui.menu_button(tr!("Aide", "Help"), |ui| {
                if ui.button(tr!("Manuel", "Manual")).clicked() {
                    self.show_manual = true;
                    ui.close();
                }
                if ui.button(tr!("À propos d'OExplore", "About OExplore")).clicked() {
                    self.show_about = true;
                    ui.close();
                }
                ui.separator();
                // Chaque langue est nommée dans sa propre langue : on la
                // reconnaît quelle que soit celle de l'interface.
                ui.menu_button(tr!("Langue", "Language"), |ui| {
                    for langue in Langue::TOUTES {
                        if ui.radio(self.settings.langue == langue, langue.nom()).clicked() {
                            self.changer_langue(langue);
                            ui.close();
                        }
                    }
                });
            });
        });
    }

    /// Fenêtre Aide > Manuel : ce que le logiciel prend en charge, et comment s'en servir.
    fn manual_window(&mut self, ctx: &egui::Context) {
        if !self.show_manual {
            return;
        }
        let carving = oexplore_engine::carve::supported().iter().map(|t| oexplore_engine::sig::type_label(t.name)).collect::<Vec<_>>().join(", ");
        egui::Window::new(tr!("Manuel d'OExplore", "OExplore manual"))
            .open(&mut self.show_manual)
            .collapsible(false)
            .resizable(true)
            .default_width(620.0)
            .default_height(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    let section = |ui: &mut egui::Ui, title: &str, lines: &[&str]| {
                        ui.add_space(8.0);
                        ui.strong(title);
                        for l in lines {
                            ui.horizontal_wrapped(|ui| {
                                ui.label("•");
                                ui.label(*l);
                            });
                        }
                    };
                    ui.label(
                        tr!("OExplore est une visionneuse forensique : elle ouvre une preuve numérique en lecture seule, \
                         en parcourt les partitions et les fichiers, y compris effacés, et aide à les analyser sans jamais rien modifier.", "OExplore is a forensic viewer: it opens digital evidence read-only, browses its partitions and files, deleted ones included, and helps analyze them without ever modifying anything."),
                    );
                    section(
                        ui,
                        tr!("Ce qui peut être ouvert (menu Fichier)", "What can be opened (File menu)"),
                        &[
                            tr!("Image disque : dd / brut (y compris segmentée en .001, .002…), E01 (EnCase), AFF4, ISO, DMG non compressé.", "Disk image: dd / raw (including split into .001, .002…), E01 (EnCase), AFF4, ISO, uncompressed DMG."),
                            tr!("AFF4 : standard 1.0 et suivants (Evimetry, pyaff4, c-aff4, Magnet, WinPmem…), images antérieures au standard (Evimetry 1.x-2.1, .af4), conteneur en dossier. Une image répartie sur plusieurs fichiers est reconstituée à partir des autres fichiers du même dossier ; s'il en manque un, l'ouverture est refusée plutôt que de montrer des zéros. Compressions zlib, deflate, snappy, LZ4 ou aucune ; toute autre est refusée. Les zones illisibles (UnreadableData) sont des erreurs d'acquisition, les zones non acquises (UnknownData) sont signalées. Les conteneurs de fichiers logiques (AFF4-L) s'ouvrent comme une arborescence ; un conteneur chiffré par mot de passe se déverrouille comme un volume chiffré.", "AFF4: standard 1.0 and later (Evimetry, pyaff4, c-aff4, Magnet, WinPmem…), pre-standard images (Evimetry 1.x-2.1, .af4), folder container. An image spread over several files is rebuilt from the other files in the same folder; if one is missing, opening is refused rather than showing zeros. zlib, deflate, snappy, LZ4 or no compression; any other is refused. Unreadable areas (UnreadableData) are acquisition errors, unacquired areas (UnknownData) are flagged. Logical file containers (AFF4-L) open as a tree; a password-encrypted container is unlocked like an encrypted volume."),
                            tr!("Disques virtuels : VHD (fixe et dynamique), VHDX, VMDK (clairsemé, plat, streamOptimized, en plusieurs fichiers), QCOW2 (versions 2 et 3, grappes compressées zlib ou zstd comprises) et VDI (VirtualBox, dynamique ou fixe), lus tels que la machine virtuelle les voyait. Un disque de différenciation (instantané) dépend de son parent : il est refusé, c'est le parent qu'il faut ouvrir. Une grappe compressée abîmée se lit comme des zéros, comptés comme secteurs illisibles.", "Virtual disks: VHD (fixed and dynamic), VHDX, VMDK (sparse, flat, streamOptimized, in several files), QCOW2 (versions 2 and 3, zlib or zstd compressed clusters included) and VDI (VirtualBox, dynamic or fixed), read as the virtual machine saw them. A differencing disk (snapshot) depends on its parent: it is refused, it is the parent that must be opened. A damaged compressed cluster reads as zeros, counted as unreadable sectors."),
                            tr!("Images disque Apple (DMG compressés, UDIF) : blocs zlib, bzip2, ADC, LZFSE, LZMA, bruts ou nuls, lus comme le disque qu'ils décrivent. Un bloc abîmé se lit comme des zéros, comptés comme secteurs illisibles. Un DMG chiffré est refusé, avec la raison.", "Apple disk images (compressed DMG, UDIF): zlib, bzip2, ADC, LZFSE, LZMA, raw or zero blocks, read as the disk they describe. A damaged block reads as zeros, counted as unreadable sectors. An encrypted DMG is refused, with the reason."),
                            tr!("CD, DVD et images ISO : ISO 9660, avec Joliet (noms Unicode) et Rock Ridge (noms longs, droits, liens, dates POSIX, répertoires profonds relocalisés) ; l'image d'amorçage El Torito est exposée. Une image hybride (ISO et HFS+ ou MBR) montre ses partitions et le volume ISO 9660.", "CDs, DVDs and ISO images: ISO 9660, with Joliet (Unicode names) and Rock Ridge (long names, permissions, links, POSIX dates, relocated deep directories); the El Torito boot image is exposed. A hybrid image (ISO and HFS+ or MBR) shows its partitions and the ISO 9660 volume."),
                            tr!("Dès l'ouverture, les anomalies de l'image sont signalées dans le journal et dans le rapport : image ou partition tronquée (plus courte que ce que déclarent la table de partitions ou le système de fichiers), série de segments incomplète (segment manquant au milieu d'une image brute, segments manquants à la fin d'un E01 : la fin absente est lue comme des zéros, comptés), secteurs que l'outil d'acquisition n'a pas pu lire (E01, AFF4), zones non acquises (AFF4). Une ouverture longue s'interrompt avec le bouton « Arrêter » de la barre d'état.", "From opening, the image's anomalies are reported in the log and in the report: truncated image or partition (shorter than what the partition table or file system declares), incomplete segment series (segment missing in the middle of a raw image, segments missing at the end of an E01: the absent end is read as zeros, counted), sectors the acquisition tool could not read (E01, AFF4), unacquired areas (AFF4). A long opening is interrupted with the status bar's “Stop” button."),
                            tr!("Disque ou volume du poste : lu en direct, sous le système de fichiers et en lecture seule. Un secteur illisible, et même toute une zone abîmée, est lu comme des zéros, compté et situé, tant que le support répond ailleurs ; un support qui ne répond plus (retiré, accès refusé) arrête la lecture.", "Disk or volume of this computer: read directly, below the file system and read-only. An unreadable sector, and even a whole damaged area, is read as zeros, counted and located, as long as the medium responds elsewhere; a medium that no longer responds (removed, access denied) stops the reading."),
                            tr!("Dossier en bas niveau : le volume qui porte le dossier est lu directement ; fichiers cachés, système et effacés compris.", "Folder at low level: the volume holding the folder is read directly; hidden, system and deleted files included."),
                            tr!("Dossier en mode logique : les fichiers sont lus à travers le système d'exploitation. C'est la voie pour un disque chiffré déverrouillé (BitLocker, FileVault sur HFS+), mais sans fichiers effacés, sans espace non alloué et sans carving. Le parcours peut mettre à jour des dates d'accès sur le support : une fenêtre le rappelle avant l'ouverture.", "Folder in logical mode: files are read through the operating system. This is the way for an unlocked encrypted disk (BitLocker, FileVault on HFS+), but without deleted files, unallocated space or carving. Browsing may update access dates on the medium: a window reminds you of this before opening."),
                            tr!("Le support examiné est protégé : OExplore refuse d'écrire (exports, affaire, rapport, listes) dans le dossier lu en mode logique, sur un volume du disque lu en direct ou sur une autre partition du même disque physique (et partout où il ne peut pas vérifier que la destination est ailleurs), ou sur l'un des fichiers de la preuve (segments .002 ou .E02, extents d'un VMDK, volumes d'un AFF4 réparti compris). Un lien symbolique est suivi jusqu'à ce qu'il désigne. Une écriture sur le même volume que le dossier examiné, hors de lui, est permise et notée au journal de la session. Ses propres réglages, OExplore ne les enregistre pas tant que la preuve ouverte porte leur dossier (triage du poste lui-même) : le journal le dit. Ses dossiers de travail (index, copies ouvertes avec le logiciel par défaut) sont créés privés, sous un nom tiré au hasard, dans le dossier des fichiers temporaires (à côté d'OExplore par défaut, voir Paramètres), que la garde vérifie avant chaque création. oexplore-cli et oexplore-carve appliquent la même règle.", "The examined medium is protected: OExplore refuses to write (exports, case, report, lists) into the folder read in logical mode, onto a volume of the disk read directly or onto another partition of the same physical disk (and wherever it cannot verify that the destination is elsewhere), or onto one of the evidence files (.002 or .E02 segments, extents of a VMDK, volumes of a split AFF4 included). A symbolic link is followed to what it points to. A write on the same volume as the examined folder, outside it, is allowed and noted in the session log. OExplore does not save its own settings while the open evidence holds their folder (triage of the computer itself): the log says so. Its working folders (index, copies opened with the default application) are created private, under a random name, in the temporary files folder (next to OExplore by default, see Preferences), which the guard checks before each creation. oexplore-cli and oexplore-carve apply the same rule."),
                            tr!("Une seule preuve à la fois : pour en ouvrir une autre, fermez d'abord celle qui est ouverte.", "One evidence at a time: to open another, first close the one that is open."),
                            tr!("Une image peut aussi être déposée sur la fenêtre, ou passée en argument au lancement.", "An image can also be dropped onto the window, or passed as an argument at launch."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Partitions et systèmes de fichiers", "Partitions and file systems"),
                        &[
                            tr!("Tables de partitions : MBR (avec partitions logiques), GPT et table Apple (APM). Les sommes de contrôle (CRC32) de l'en-tête et du tableau des entrées d'une GPT sont vérifiées, et la table comparée à sa copie de secours, en fin de disque : une table principale abîmée ou effacée est remplacée par sa copie de secours, une partition qui ne figure que dans celle-ci est ajoutée, et tout écart est noté. Une copie de secours restée derrière un MBR (reste d'une ancienne table) est signalée.", "Partition tables: MBR (with logical partitions), GPT and Apple table (APM). The checksums (CRC32) of a GPT's header and entry array are verified, and the table is compared with its backup copy, at the end of the disk: a damaged or erased primary table is replaced by its backup copy, a partition that only appears in the latter is added, and any discrepancy is noted. A backup copy left behind an MBR (remnant of an old table) is reported."),
                            tr!("Systèmes de fichiers parcourus : NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+ et HFSX, APFS.", "File systems browsed: NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+ and HFSX, APFS."),
                            tr!("APFS : tous les volumes d'un conteneur sont lus (Macintosh HD, Data, Preboot, Recovery, VM…), chacun comme un volume à part, sous leur partition. L'espace libre, commun aux volumes, est rattaché à l'entrée « conteneur APFS ».", "APFS: all volumes of a container are read (Macintosh HD, Data, Preboot, Recovery, VM…), each as a separate volume, under their partition. The free space, shared by the volumes, is attached to the “APFS container” entry."),
                            tr!("APFS : les instantanés d'un volume (sauvegardes locales Time Machine, mises à jour de macOS…) sont parcourus chacun en entier, dans le dossier « $Instantanés » du volume. Ce qu'un instantané garde et que le volume n'a plus est marqué « Effacé », avec son contenu intact.", "APFS: a volume's snapshots (local Time Machine backups, macOS updates…) are each browsed in full, in the volume's “$Instantanés” folder (snapshots). What a snapshot keeps and the volume no longer has is marked “Deleted”, with its content intact."),
                            tr!("HFS+ journalisé : un disque débranché ou un Mac arrêté sans démontage laisse des transactions en attente dans le journal. Elles sont rejouées en mémoire, comme macOS le ferait au montage, sans rien écrire sur la preuve ; les notes du volume le signalent.", "Journaled HFS+: a disk unplugged or a Mac shut down without unmounting leaves pending transactions in the journal. They are replayed in memory, as macOS would do on mounting, without writing anything to the evidence; the volume's notes say so."),
                            tr!("Fichiers compressés par macOS (zlib, LZVN, LZFSE) : décompressés à la lecture, sur APFS comme sur HFS+. Fichiers compressés par NTFS (LZNT1) : décompressés à la lecture, comme le ferait Windows. Fichiers compressés par Windows 10 et 11 (WOF, CompactOS : XPRESS, LZX) : décompressés à la lecture ; seuls ceux de WIMBoot, dont les données sont dans un fichier WIM externe, restent vides.", "Files compressed by macOS (zlib, LZVN, LZFSE): decompressed when read, on APFS as on HFS+. Files compressed by NTFS (LZNT1): decompressed when read, as Windows would. Files compressed by Windows 10 and 11 (WOF, CompactOS: XPRESS, LZX): decompressed when read; only WIMBoot ones, whose data is in an external WIM file, remain empty."),
                            tr!("NTFS : flux de données alternatifs, liens physiques (chaque nom supplémentaire, marqué « Autre nom »), taille initialisée (au-delà, la suite se lit en zéros, comme sous Windows), noms retrouvés dans l'espace libre des index de dossiers ($I30, sans contenu), enregistrements MFT à l'écriture interrompue (« Métadonnées incohérentes »). Un fichier très fragmenté s'étale sur plusieurs enregistrements : un enregistrement d'extension ne lui est rattaché que s'il lui appartient (même numéro de séquence, même état alloué ou effacé, cité par la liste d'attributs), et chaque fragment est placé à son rang ; un fragment manquant se lit en zéros comptés comme manquants, et le fichier est marqué « Métadonnées incohérentes ». Le journal des modifications ($UsnJrnl:$J : créations, renommages, effacements, avec leur date) est repris dans la chronologie de l'analyse du système et par la commande « usn » de oexplore-cli.", "NTFS: alternate data streams, hard links (each additional name, marked “Other name”), initialized size (beyond it, the rest reads as zeros, as on Windows), names found in the free space of folder indexes ($I30, without content), MFT records with an interrupted write (“Inconsistent metadata”). A highly fragmented file spreads over several records: an extension record is only attached to it if it belongs to it (same sequence number, same allocated or deleted state, cited by the attribute list), and each fragment is placed at its rank; a missing fragment reads as zeros counted as missing, and the file is marked “Inconsistent metadata”. The change journal ($UsnJrnl:$J: creations, renames, deletions, with their date) is included in the system analysis timeline and by oexplore-cli's “usn” command."),
                            tr!("ext4 : la somme de contrôle de chaque inode est vérifiée quand le volume en porte ; un inode vivant dont la somme est fausse (altéré, ou écrit à moitié) est marqué « Métadonnées incohérentes ». Les extents alloués mais jamais écrits se lisent en zéros, comme le fait Linux ; leurs octets restent visibles en vue hexadécimale. FAT : les copies de la table d'allocation sont comparées, une divergence est notée.", "ext4: the checksum of each inode is verified when the volume has them; a live inode whose checksum is wrong (altered, or half-written) is marked “Inconsistent metadata”. Extents allocated but never written read as zeros, as Linux does; their bytes remain visible in hexadecimal view. FAT: the copies of the allocation table are compared, a divergence is noted."),
                            tr!("Fichiers effacés : NTFS, FAT, exFAT et ext ; HFS+ d'après les nœuds libérés de son catalogue et les copies anciennes que garde son journal ; APFS d'après ses instantanés. Hors instantanés, APFS n'en garde pas d'entrée : le carving sur le conteneur reste la voie.", "Deleted files: NTFS, FAT, exFAT and ext; HFS+ from the freed nodes of its catalog and the old copies its journal keeps; APFS from its snapshots. Outside snapshots, APFS keeps no entry for them: carving on the container remains the way."),
                            tr!("Propriétaire de chaque fichier : SID Windows sur NTFS (d'après $Secure, ou le descripteur propre au fichier), uid, gid et droits sur ext ; dans les propriétés et l'export de la liste. NTFS : le slack de la MFT (fin inutilisée de chaque enregistrement, restes d'anciens attributs) est réuni dans « $Slack MFT ». ext : attributs étendus (user, security, ACL), listés comme « fichier:attribut ».", "Owner of each file: Windows SID on NTFS (from $Secure, or the file's own descriptor), uid, gid and permissions on ext; in the properties and the list export. NTFS: the MFT slack (unused end of each record, remains of old attributes) is gathered in “$Slack MFT”. ext: extended attributes (user, security, ACL), listed as “file:attribute”."),
                            tr!("Reconnus sans être parcourus : UDF, XFS, Btrfs, LVM, BitLocker, CoreStorage.", "Recognized without being browsed: UDF, XFS, Btrfs, LVM, BitLocker, CoreStorage."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Volumes chiffrés", "Encrypted volumes"),
                        &[
                            tr!("FileVault sur APFS : le volume s'ouvre avec le mot de passe d'un utilisateur autorisé, le mot de passe d'un disque externe chiffré, ou la clé de secours (XXXX-XXXX-…). Clic droit sur le volume verrouillé dans l'arbre, bouton « Déverrouiller » à sa racine, ou menu Traitements.", "FileVault on APFS: the volume opens with the password of an authorized user, the password of an encrypted external disk, or the recovery key (XXXX-XXXX-…). Right-click the locked volume in the tree, “Unlock” button at its root, or Processing menu."),
                            tr!("LUKS1 et LUKS2 (Linux) : le volume s'ouvre avec sa phrase de passe (PBKDF2 ou Argon2 ; AES en XTS ou en CBC-ESSIV, secteurs de 512 à 4096 octets). Le contenu déchiffré est ensuite parcouru comme un volume ordinaire : fichiers effacés, espace non alloué et carving compris. oexplore-cli : --mdp.", "LUKS1 and LUKS2 (Linux): the volume opens with its passphrase (PBKDF2 or Argon2; AES in XTS or CBC-ESSIV, sectors of 512 to 4096 bytes). The decrypted content is then browsed like an ordinary volume: deleted files, unallocated space and carving included. oexplore-cli: --mdp."),
                            tr!("Conteneur AFF4 chiffré (pyaff4) : il s'ouvre avec le mot de passe choisi à l'acquisition (PBKDF2-HMAC-SHA256, AES-XTS). Une enveloppe de clé par certificat (clé privée RSA) n'est pas prise en charge.", "Encrypted AFF4 container (pyaff4): it opens with the password chosen at acquisition (PBKDF2-HMAC-SHA256, AES-XTS). A key wrapped by certificate (RSA private key) is not supported."),
                            tr!("L'indice du mot de passe et la liste des comptes autorisés sont affichés quand le volume les contient.", "The password hint and the list of authorized accounts are shown when the volume contains them."),
                            tr!("Le secret ne sert qu'à calculer la clé, en mémoire : il n'est ni enregistré ni journalisé, et la preuve n'est pas modifiée.", "The secret only serves to compute the key, in memory: it is neither saved nor logged, and the evidence is not modified."),
                            tr!("Clé liée au matériel du Mac (puce T2, Apple Silicon sans FileVault), iOS : ne s'ouvre pas hors de l'appareil ; utilisez le mode logique sur la machine déverrouillée.", "Key bound to the Mac's hardware (T2 chip, Apple Silicon without FileVault), iOS: does not open outside the device; use logical mode on the unlocked machine."),
                            tr!("BitLocker, CoreStorage, VeraCrypt : détectés et décrits (algorithme, protecteurs), non déchiffrés.", "BitLocker, CoreStorage, VeraCrypt: detected and described (algorithm, protectors), not decrypted."),
                        ],
                    );
                    section(
                        ui,
                        "Navigation",
                        &[
                            tr!("Le panneau de gauche a deux onglets. « Arborescence » montre partitions, volumes et dossiers ; un clic ouvre l'élément dans l'onglet actif. Tout en haut, « Inclure les sous-dossiers » fait lister à l'onglet actif tout le contenu de son dossier, fichiers et sous-dossiers, à toute profondeur : un dossier s'y retrouve par le filtre « Nom » comme un fichier ; la colonne « Emplacement » dit alors où est chaque élément. La case cochée (ou une recherche en cours), l'arbre sélectionne ce dossier et tous ses sous-dossiers, à toute profondeur : on voit ce que la liste couvre. La cocher déplie le dossier dans l'arbre. Chaque onglet garde son propre réglage.", "The left panel has two tabs. “Tree” shows partitions, volumes and folders; a click opens the item in the active tab. At the very top, “Include subfolders” makes the active tab list all the content of its folder, files and subfolders, at any depth: a folder is found there by the “Name” filter like a file; the “Location” column then says where each item is. With the box checked (or a search running), the tree selects this folder and all its subfolders, at any depth: you see what the list covers. Checking it expands the folder in the tree. Each tab keeps its own setting."),
                            tr!("L'arbre affiche tous les sous-dossiers d'un dossier déplié, sans limite, même par dizaines de milliers ; seules les lignes de la partie visible sont dessinées, ce qui le garde fluide.", "The tree shows all subfolders of an expanded folder, without limit, even by tens of thousands; only the rows of the visible part are drawn, which keeps it smooth."),
                            tr!("« Filtres » règle la liste de l'onglet actif, avec en tête « Recherche dans le contenu » (les mots du texte indexé, voir plus bas), puis un filtre par colonne de la vue Liste, dans l'ordre des colonnes (dont celui de la colonne « Emplacement »), puis le tri des icônes. « Effacer tous les filtres », tout en haut, les remet tous à zéro. Chaque filtre n'est d'abord qu'une ligne à son nom ; un clic le déroule. Un filtre actif s'écrit en gras, avec à droite ce qu'il retient ; « Effacer ce filtre » le remet à zéro.", "“Filters” sets the active tab's list, with “Content search” first (the words of the indexed text, see below), then one filter per column of the List view, in column order (including that of the “Location” column), then the icon sorting. “Clear all filters”, at the very top, resets them all. Each filter is at first only a line bearing its name; a click expands it. An active filter is written in bold, with what it keeps on the right; “Clear this filter” resets it."),
                            tr!("Un filtre qui attend un traitement est grisé, « traitement à lancer » à droite, tant que ce traitement n'a rien donné : Recherche dans le contenu (indexation du contenu), Entropie (détection des fichiers chiffrés), MD5 (calcul des empreintes), Jeu d'empreintes (un jeu importé, et les empreintes), Parenté (extraction des objets enfants). Déroulé, il dit lequel et propose le bouton qui le lance ; ses cases restent grisées. Il s'active dès que le résultat arrive, et au chargement d'une affaire où ce traitement avait été fait.", "A filter waiting for a task is grayed out, “task to run” on the right, as long as that task has produced nothing: Content search (content indexing), Entropy (encrypted file detection), MD5 (hash computation), Hash set (an imported set, and the hashes), Lineage (child object extraction). Expanded, it says which and offers the button that starts it; its boxes stay grayed out. It becomes active as soon as the result arrives, and when a case in which that task had been done is loaded."),
                            tr!("Nom : texte, jokers ou expression régulière, sur le nom ou le chemin complet, et la même recherche dans toute l'image ; « Charger une liste (.txt)… » cherche à la place chaque ligne d'un fichier texte, lue selon le mode choisi (il suffit d'une). Taille : au moins, au plus. Type (signature) : en tête, une case « Dossiers » (le type que la colonne écrit « Dossier »), cochée pour garder les dossiers, à « - » pour ne garder que les fichiers ; avec « Inclure les sous-dossiers », tous ceux du dossier de l'onglet, à toute profondeur (un conteneur, même extrait, est un fichier). Puis une case par catégorie (images, vidéos, audio, documents, courriels, éléments de navigation web, pair à pair…). Comme dans tout filtre, il suffit d'une case cochée : « Dossiers » et « Images » cochées gardent les dossiers et les images ; un type de fichier coché sans « Dossiers » écarte les dossiers. Sous chaque catégorie cochée, une case par extension de ses fichiers, avec leur nombre, toutes vides au départ (toutes retenues) : cocher des extensions ne garde qu'elles, en mettre à « - » les écarte ; « Toutes » les vide de nouveau. Puis type reconnu par la signature, d'après l'extension seule, ou non reconnu. Créé et Modifié : du… au… (2024, 2024-03, 2024-03-15 ou 2024-03-15 14:30), comme la colonne montre les dates : en UTC, ou à l'heure du fuseau appliqué à la preuve (Réglages > Paramètres > Horodatage) ; les dates écrites à l'heure locale (FAT, exFAT, ZIP) sont comparées telles qu'écrites.", "Name: text, wildcards or regular expression, on the name or the full path, and the same search in the whole image; “Load a list (.txt)…” searches instead for each line of a text file, read according to the chosen mode (one is enough). Size: at least, at most. Type (signature): first, a “Folders” box (the type the column writes “Folder”), checked to keep folders, at “-” to keep only files; with “Include subfolders”, all those of the tab's folder, at any depth (a container, even extracted, is a file). Then one box per category (images, videos, audio, documents, emails, web browsing artifacts, peer-to-peer…). As in any filter, one checked box is enough: “Folders” and “Images” checked keep folders and images; a file type checked without “Folders” sets folders aside. Under each checked category, one box per extension of its files, with their count, all empty at first (all kept): checking extensions keeps only them, setting them to “-” sets them aside; “All” empties them again. Then type recognized by signature, from the extension only, or not recognized. Created and Modified: from… to… (2024, 2024-03, 2024-03-15 or 2024-03-15 14:30), as the column shows dates: in UTC, or in the time zone applied to the evidence (Settings > Preferences > Timestamps); dates written in local time (FAT, exFAT, ZIP) are compared as written."),
                            tr!("État : présent, effacé, orphelin, carving, virtuel. Parenté : aucune, parent (conteneur dont les objets enfants ont été extraits) ou enfant (objet tiré d'un conteneur). Entropie : chiffrés, chaque verdict, conteneur possible, pas encore mesurée ; un bouton lance la mesure sur l'onglet. MD5 : début d'une ou plusieurs empreintes MD5, SHA-1 ou SHA-256 (une liste collée, une par ligne, est acceptée : il suffit d'une), empreinte calculée ou non, case « Doublons » ; un bouton calcule les empreintes de l'onglet. Intégrité : ignoré (tous les fichiers), complet ou incomplet. La colonne du même nom dit, pour chaque fichier, si tout son contenu est dans la preuve, ou combien d'octets manquent ; elle s'établit sans lire le contenu ni calculer d'empreinte, d'après les métadonnées du fichier (taille déclarée plus grande que ce qu'elles décrivent, emplacement perdu) et ce que l'on sait de l'image (données au-delà de sa fin, zones que l'outil d'acquisition n'a pas eues dans une E01 ou un AFF4, extents ou tables absents d'un disque virtuel, blocs compressés abîmés et secteurs illisibles déjà rencontrés). Un fichier carvé dont seul le début a été retrouvé est incomplet. Sur un disque lu en direct, un secteur illisible n'est connu qu'une fois lu. Ce qui manque se lit comme des zéros ; l'empreinte d'un fichier incomplet ne prouve rien du fichier d'origine. Emplacement : chemin du dossier contenant un texte, partition comprise ; la liste descend alors dans les sous-dossiers. Particularités : chaque particularité (cachés, attribut système, flux alternatifs, extension incohérente…).", "Status: present, deleted, orphan, carving, virtual. Lineage: none, parent (container whose child objects have been extracted) or child (object taken from a container). Entropy: encrypted, each verdict, possible container, not yet measured; a button starts the measurement on the tab. MD5: start of one or more MD5, SHA-1 or SHA-256 hashes (a pasted list, one per line, is accepted: one is enough), hash computed or not, “Duplicates” box; a button computes the tab's hashes. Integrity: ignored (all files), complete or incomplete. The column of the same name says, for each file, whether all its content is in the evidence, or how many bytes are missing; it is established without reading the content or computing a hash, from the file's metadata (declared size larger than what they describe, lost location) and what is known of the image (data beyond its end, areas the acquisition tool did not get in an E01 or an AFF4, extents or tables missing from a virtual disk, damaged compressed blocks and unreadable sectors already encountered). A carved file of which only the beginning was found is incomplete. On a disk read directly, an unreadable sector is only known once read. What is missing reads as zeros; the hash of an incomplete file proves nothing about the original file. Location: path of the containing folder containing a text, partition included; the list then goes down into subfolders. Flags: each flag (hidden, system attribute, alternate streams, inconsistent extension…)."),
                            tr!("Les cases des filtres ont trois états. Vide : la case ne retient rien, tout est affiché. Cochée : seulement ses éléments (« Effacé » coché : les seuls éléments effacés). « Sauf », dessinée « - » : tout sauf ses éléments (« Effacé » à « - » : tout ce qui n'est pas effacé). Un clic passe de vide à cochée, puis à « - », puis de nouveau à vide (Espace de même, la case ayant le clavier) ; un clic droit la met tout de suite à « - », ou la vide si elle l'était. L'en-tête du filtre dit ce qu'il retient : « Effacé ; sauf Virtuel ». Les cases propres au réglage d'un filtre (« Recherche par regex », « Chemin complet », bornes de taille) n'ont que deux états.", "Filter boxes have three states. Empty: the box keeps nothing, everything is shown. Checked: only its items (“Deleted” checked: only deleted items). “Except”, drawn “-”: everything except its items (“Deleted” at “-”: everything that is not deleted). A click goes from empty to checked, then to “-”, then back to empty (Space likewise, when the box has the keyboard); a right-click sets it to “-” at once, or empties it if it was. The filter's header says what it keeps: “Deleted; except Virtual”. Boxes that only set up a filter (“Regex search”, “Full path”, size bounds) have only two states."),
                            tr!("Les filtres se combinent : un élément doit les satisfaire tous. Dans un même filtre, il suffit d'une des cases cochées, et une seule case à « - » qu'il remplit l'écarte. Un filtre propre aux fichiers (taille, entropie, empreintes, intégrité, contenu, icônes seulement) écarte les dossiers quand il retient quelque chose (une case cochée, une borne, un texte) ; une case à « - » seule les laisse : un dossier n'est ni chiffré, ni un doublon. Dans le filtre Type, c'est la case « Dossiers » qui en décide : cochée, ils restent ; à « - », ils sont écartés ; vide, un type de fichier coché les écarte, un type à « - » seul les laisse. Chaque onglet garde ses propres filtres ; leur nombre est rappelé sur l'onglet « Filtres » et dans la barre de l'onglet.", "Filters combine: an item must satisfy them all. Within one filter, one of the checked boxes is enough, and a single box at “-” that it fills sets it aside. A filter specific to files (size, entropy, hashes, integrity, content, icons only) sets folders aside when it keeps something (a checked box, a bound, a text); a box at “-” alone leaves them: a folder is neither encrypted nor a duplicate. In the Type filter, the “Folders” box decides: checked, they stay; at “-”, they are set aside; empty, a checked file type sets them aside, a type at “-” alone leaves them. Each tab keeps its own filters; their number is shown on the “Filters” tab and in the tab's bar."),
                            tr!("Chaque partition et chaque dossier de l'arbre indique entre parenthèses le nombre de fichiers qu'il contient, sous-dossiers compris (l'espace non alloué n'est pas compté).", "Each partition and each folder of the tree shows in parentheses the number of files it contains, subfolders included (unallocated space is not counted)."),
                            tr!("Au clavier, les touches vont au dernier panneau cliqué, l'arbre ou l'onglet : ↑ ↓ passent d'un élément à l'autre (← → aussi dans les vignettes), Maj+flèche étend la sélection, Début, Fin, Page précédente et Page suivante vont plus loin, Entrée ouvre l'élément, Retour arrière remonte au dossier parent.", "With the keyboard, keys go to the last panel clicked, the tree or the tab: ↑ ↓ move from one item to another (← → also in thumbnails), Shift+arrow extends the selection, Home, End, Page Up and Page Down go further, Enter opens the item, Backspace goes up to the parent folder."),
                            tr!("Dans l'arbre, → déplie un dossier puis descend dans son contenu, ← le replie ou remonte au dossier parent ; chaque ligne atteinte s'ouvre dans l'onglet actif.", "In the tree, → expands a folder then goes down into its content, ← collapses it or goes up to the parent folder; each row reached opens in the active tab."),
                            tr!("Plusieurs onglets peuvent être ouverts côte à côte.", "Several tabs can be open side by side."),
                            tr!("Le panneau Propriétés (à droite) détaille le fichier sélectionné : état, taille, dates, emplacement, type, entropie, EXIF et empreintes.", "The Properties panel (on the right) details the selected file: status, size, dates, location, type, entropy, EXIF and hashes."),
                            tr!("Sans fichier sélectionné dans la liste, le panneau Propriétés décrit ce que désigne l'arborescence de gauche. Le disque (clic sur la première ligne) : format, taille, table de partitions, taille de secteur et nombre de secteurs, géométrie CHS (cylindres, têtes, secteurs par piste), type de support, métadonnées d'acquisition. Un volume : système de fichiers, début et taille (en octets et en secteurs), taille de cluster, espace non alloué, et ce que dit son secteur d'amorçage ou son superbloc (secteurs par cluster, numéro de série, MFT, inodes, groupes de blocs, dates, fonctions activées…). Un dossier : son contenu, direct et complet, ses dates, puis son volume et son disque. Un clic sur un fichier de la liste revient à ses propriétés.", "With no file selected in the list, the Properties panel describes what the left tree designates. The disk (click on the first row): format, size, partition table, sector size and number of sectors, CHS geometry (cylinders, heads, sectors per track), media type, acquisition metadata. A volume: file system, start and size (in bytes and in sectors), cluster size, unallocated space, and what its boot sector or superblock says (sectors per cluster, serial number, MFT, inodes, block groups, dates, enabled features…). A folder: its content, direct and complete, its dates, then its volume and its disk. A click on a file in the list returns to its properties."),
                            tr!("La géométrie CHS n'est donnée que lue : section « volume » d'un E01, pied d'un VHD, descripteur d'un VMDK, en-tête d'un VDI, adresses CHS d'une table MBR, ou pilote d'un support lu en direct ; chaque valeur dit sa source. Une image brute sans table MBR, ou dont la table ne porte pas d'adresses CHS, n'en a pas : rien n'est alors supposé. La vue de l'image entière et le rapport d'examen reprennent ces renseignements.", "CHS geometry is only given when read: “volume” section of an E01, footer of a VHD, descriptor of a VMDK, header of a VDI, CHS addresses of an MBR table, or driver of a medium read directly; each value states its source. A raw image without an MBR table, or whose table carries no CHS addresses, has none: nothing is then assumed. The whole image view and the examination report include this information."),
                            tr!("Le panneau Aperçu, au-dessus des Propriétés, montre le fichier sélectionné avec le lecteur adapté à son type ; une vidéo y apparaît d'abord par sa vignette, celle de la vue Icônes (image ou planche de scènes), jusqu'à « Lire » ; sa hauteur se règle en faisant glisser sa bordure, et le menu Affichage le masque.", "The Preview panel, above the Properties, shows the selected file with the viewer suited to its type; a video first appears there as its thumbnail, that of the Icons view (image or contact sheet of scenes), until “Play”; its height is set by dragging its border, and the View menu hides it."),
                            tr!("Vue Liste : un clic sur le titre d'une colonne trie la liste, un second clic inverse l'ordre ; faire glisser un titre déplace sa colonne. Un clic droit sur les titres, ou le bouton « Colonnes » de la barre d'outils, choisit les colonnes affichées (dont les dates de création et de modification) et leur ordre, pour tous les onglets. « Emplacement » donne le dossier de chaque fichier, volume compris (utile quand la liste mêle plusieurs dossiers : sous-dossiers inclus, recherche, onglet de résultat) ; « Particularités » ses attributs (caché, système, flux alternatif, extension trompeuse…), ou dans un onglet de résultat ce qui l'y a fait figurer. Ces réglages, largeurs comprises, sont retrouvés au lancement suivant.", "List view: a click on a column title sorts the list, a second click reverses the order; dragging a title moves its column. A right-click on the titles, or the toolbar's “Columns” button, chooses the columns shown (including creation and modification dates) and their order, for all tabs. “Location” gives the folder of each file, volume included (useful when the list mixes several folders: subfolders included, search, result tab); “Flags” its attributes (hidden, system, alternate stream, misleading extension…), or in a result tab what made it appear there. These settings, widths included, are restored at the next launch."),
                            tr!("Vue Liste, clic droit sur une cellule : le menu de l'élément propose en tête « Copier « … » », qui met dans le presse-papiers le texte de cette cellule en entier, tel qu'il s'affiche (nom complet même tronqué à l'écran, date au format et au fuseau du moment, empreinte, balise, emplacement…). Grisé pour une cellule vide.", "List view, right-click on a cell: the item's menu offers first “Copy “…””, which puts the whole text of this cell on the clipboard, as displayed (full name even if truncated on screen, date in the current format and time zone, hash, tag, location…). Grayed out for an empty cell."),
                            tr!("Dates : en UTC, à la précision du système de fichiers (jusqu'à 100 ns pour NTFS, la nanoseconde pour ext4 et APFS, 2 s pour FAT), le détail en infobulle. Avec un fuseau appliqué à la preuve (Réglages > Paramètres > Horodatage), les dates enregistrées en UTC sont montrées à son heure, suivies de leur décalage (« 2024-03-15 14:30:00 +01:00 » ; « … UTC+01:00 » dans l'infobulle, les propriétés et les exports). Le format des dates (« JJ/MM/AAAA HH:MM:SS »…) se choisit dans le même onglet, et vaut pour toute l'interface ; les filtres de dates se saisissent dans le même ordre. FAT, certaines dates exFAT et ZIP n'enregistrent pas le fuseau : leurs dates sont dites « heure locale du poste d'origine » et montrées telles qu'écrites, jamais converties, avec ou sans fuseau appliqué. Colonnes masquées par défaut : Accédé, Changé (métadonnées), Référence (MFT, inode), SHA-256, Jeu d'empreintes.", "Dates: in UTC, at the file system's precision (up to 100 ns for NTFS, the nanosecond for ext4 and APFS, 2 s for FAT), the detail in a tooltip. With a time zone applied to the evidence (Settings > Preferences > Timestamps), dates recorded in UTC are shown in its time, followed by their offset (“2024-03-15 14:30:00 +01:00”; “… UTC+01:00” in the tooltip, the properties and the exports). The date format (“DD/MM/YYYY HH:MM:SS”…) is chosen in the same tab, and applies to the whole interface; date filters are entered in the same order. FAT, some exFAT dates and ZIP do not record the time zone: their dates are called “local time of the original computer” and shown as written, never converted, with or without a time zone applied. Columns hidden by default: Accessed, Changed (metadata), Reference (MFT, inode), SHA-256, Hash set."),
                            tr!("Le panneau Propriétés montre aussi, pour NTFS, les quatre dates de $FILE_NAME à côté de celles de $STANDARD_INFORMATION, et signale ce qui évoque une date retouchée (création antérieure à celle de $FILE_NAME, dates sans fraction de seconde). La taille allouée y est donnée : au-delà du contenu, le slack et les zones non écrites se lisent en vue hexadécimale.", "The Properties panel also shows, for NTFS, the four $FILE_NAME dates next to those of $STANDARD_INFORMATION, and flags what suggests a tampered date (creation earlier than that of $FILE_NAME, dates without fractions of a second). The allocated size is given there: beyond the content, the slack and the unwritten areas can be read in hexadecimal view."),
                            tr!("La colonne « État » distingue fichiers présents, effacés, orphelins, virtuels ; la colonne « Parenté » dit si un élément est un conteneur extrait (Parent), un objet tiré d'un conteneur (Enfant), ou ni l'un ni l'autre (Aucune). La couleur n'est jamais le seul signal.", "The “Status” column distinguishes present, deleted, orphan and virtual files; the “Lineage” column says whether an item is an extracted container (Parent), an object taken from a container (Child), or neither (None). Color is never the only signal."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Aperçu des fichiers", "File preview"),
                        &[
                            tr!("Images : JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, HEIF / HEIC (photos d'iPhone et d'appareils récents) et AVIF, avec vignettes. L'AVIF est décodé par OExplore lui-même, pixels identiques à libavif : de 8 à 12 bits, du monochrome au 4:4:4, transparence, grilles, découpe, rotation et miroir compris (pas les images AVIF en couches, rares).", "Images: JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, HEIF / HEIC (photos from iPhones and recent devices) and AVIF, with thumbnails. AVIF is decoded by OExplore itself, pixels identical to libavif: from 8 to 12 bits, from monochrome to 4:4:4, transparency, grids, cropping, rotation and mirroring included (not layered AVIF images, which are rare)."),
                            tr!("L'orientation enregistrée par l'appareil (EXIF) est appliquée : une photo prise en portrait s'affiche droite. Un damier rend la transparence visible.", "The orientation recorded by the device (EXIF) is applied: a photo taken in portrait displays upright. A checkerboard makes transparency visible."),
                            tr!("Une image démesurée (plus de 400 millions de pixels) est refusée d'après son seul en-tête, sans être décodée.", "An oversized image (more than 400 million pixels) is refused from its header alone, without being decoded."),
                            tr!("PDF : rendu page par page.", "PDF: rendered page by page."),
                            tr!("Audio et vidéo : lecteur intégré si libmpv est installé, sinon vidéo muette par ffmpeg. Réglages > Paramètres dit lesquels ont été trouvés sur le poste. ffmpeg, ffprobe et libmpv sont cherchés d'abord à côté de l'exécutable d'OExplore (son dossier, puis ses sous-dossiers ffmpeg, ffmpeg/bin et mpv), puis là où le système les trouve ; un outil trouvé mais inutilisable est signalé avec la raison.", "Audio and video: built-in player if libmpv is installed, otherwise silent video through ffmpeg. Settings > Preferences says which were found on this computer. ffmpeg, ffprobe and libmpv are searched for first next to the OExplore executable (its folder, then its ffmpeg, ffmpeg/bin and mpv subfolders), then where the system finds them; a tool found but unusable is reported with the reason."),
                            tr!("Vidéos dans les vues Vignettes et Pages : une planche de plusieurs scènes réparties sur la durée, 6 par défaut, ou une seule image ; voir Réglages > Paramètres. Pour le H.264 (images clés intra, de 8 à 14 bits, du monochrome au 4:4:4 et au RVB, sans perte compris, progressives ou entrelacées), le HEVC (vidéos d'iPhone), le MPEG-1 et le MPEG-2 (DVD, TNT, caméscopes), le MPEG-4 Part 2 (DivX, XviD, anciens téléphones), le H.263 (3GP des téléphones, visioconférence), le Sorenson Spark (anciens FLV), les MPEG-4 de Microsoft (DivX 3), les WMV 7 et 8, le WMV 9 et le VC-1 (images intra des profils simple, principal et avancé, progressives ou entrelacées ; Blu-ray, HD DVD, anciens enregistrements Windows Media), le DV (caméscopes MiniDV, DVCAM, DVCPRO, DVCPRO HD), l'Apple ProRes (montage, 4444 compris), le VP8 et le VP9 (WebM, YouTube ; de 8 à 12 bits, du 4:2:0 au 4:4:4 et au RVB), le Theora (Ogg ; du 4:2:0 au 4:4:4), les RealVideo 1, G2, 8, 9 et 10 (fichiers RealMedia .rm et .rmvb des années 2000, images intra), l'AV1 (YouTube, Netflix, téléphones récents ; de 8 à 12 bits, du monochrome au 4:4:4, grain de film compris), le VP6 (vidéos Flash des années 2000, transparence comprise), le Cinepak (CD-ROM et vidéos des années 1990, palette comprise) et le MJPEG, en MP4, MOV, 3GP (fragmentés compris), MKV, WebM, AVI, MPEG-TS, M2TS, MPEG-PS (DVD, Vidéo CD, caméscopes, enregistreurs Hikvision), FLV, enregistrements Dahua (.dav), WMV/ASF, RealMedia (.rm, .rmvb), MXF (caméras professionnelles), DV brut (.dv), Ogg (.ogv, Theora et VP8), IVF ou en flux brut (.264, .265, .m2v, .m4v), OExplore décode lui-même des images clés, en Rust et dans un processus confiné, sans ffmpeg et même en mode strict ; les images identiques sont omises. Une image entrelacée dont la seconde trame n'est pas intra est complétée par interpolation. Pour les autres vidéos (RealVideo 11, Indeo, WMV 9 aux images intra « X8 » ou à résolution réduite…), ffmpeg est nécessaire.", "Videos in the Thumbnails and Pages views: a contact sheet of several scenes spread over the duration, 6 by default, or a single image; see Settings > Preferences. For H.264 (intra keyframes, from 8 to 14 bits, from monochrome to 4:4:4 and RGB, lossless included, progressive or interlaced), HEVC (iPhone videos), MPEG-1 and MPEG-2 (DVD, DVB-T, camcorders), MPEG-4 Part 2 (DivX, XviD, old phones), H.263 (phone 3GP, videoconferencing), Sorenson Spark (old FLV), Microsoft MPEG-4 (DivX 3), WMV 7 and 8, WMV 9 and VC-1 (intra frames of the simple, main and advanced profiles, progressive or interlaced; Blu-ray, HD DVD, old Windows Media recordings), DV (MiniDV, DVCAM, DVCPRO, DVCPRO HD camcorders), Apple ProRes (editing, 4444 included), VP8 and VP9 (WebM, YouTube; from 8 to 12 bits, from 4:2:0 to 4:4:4 and RGB), Theora (Ogg; from 4:2:0 to 4:4:4), RealVideo 1, G2, 8, 9 and 10 (RealMedia .rm and .rmvb files from the 2000s, intra frames), AV1 (YouTube, Netflix, recent phones; from 8 to 12 bits, from monochrome to 4:4:4, film grain included), VP6 (Flash videos from the 2000s, transparency included), Cinepak (CD-ROMs and videos from the 1990s, palette included) and MJPEG, in MP4, MOV, 3GP (fragmented included), MKV, WebM, AVI, MPEG-TS, M2TS, MPEG-PS (DVD, Video CD, camcorders, Hikvision recorders), FLV, Dahua recordings (.dav), WMV/ASF, RealMedia (.rm, .rmvb), MXF (professional cameras), raw DV (.dv), Ogg (.ogv, Theora and VP8), IVF or as a raw stream (.264, .265, .m2v, .m4v), OExplore decodes keyframes itself, in Rust and in a confined process, without ffmpeg and even in strict mode; identical images are omitted. An interlaced image whose second field is not intra is completed by interpolation. For other videos (RealVideo 11, Indeo, WMV 9 with “X8” intra frames or reduced resolution…), ffmpeg is required."),
                            tr!("Texte, JSON (mis en forme), HTML (texte extrait ou source, jamais interprété).", "Text, JSON (formatted), HTML (extracted text or source, never interpreted)."),
                            tr!("Documents bureautiques et archives : voir les deux sections suivantes.", "Office documents and archives: see the next two sections."),
                            tr!("Vue hexadécimale pour tout fichier, y compris non reconnu. Une ligne d'en-tête nomme les colonnes : pour un fichier, l'offset dans la partition (d'après ses extents ; « creux », « non écrit », ou * quand la ligne passe d'un fragment à un autre), puis l'offset dans le fichier, les données en hexadécimal et en ASCII.", "Hexadecimal view for any file, including unrecognized ones. A header line names the columns: for a file, the offset in the partition (from its extents; “sparse”, “unwritten”, or * when the line passes from one fragment to another), then the offset in the file, the data in hexadecimal and in ASCII."),
                            tr!("Vues Vignettes et Pages : tout fichier dont le panneau Aperçu montre quelque chose a sa vignette, faite d'après le même contenu. Images (toutes celles que l'Aperçu décode, HEIC compris), PDF (première page) et vidéos ; texte et code (premières lignes, en chasse fixe), HTML (texte extrait, jamais interprété), JSON (mis en forme) ; documents bureautiques (le début du texte avec ses titres, listes et tableaux, la première feuille d'un classeur, la première diapositive d'une présentation) ; conteneurs (premières entrées de l'inventaire ; fichiers rangés dans les cellules d'une base) ; courriels (objet, expéditeur, destinataires et début du message ; premiers messages d'une boîte mbox ; dossiers d'une boîte Outlook) ; éléments de navigation web (les plus récents). Ces vignettes sont des pages dessinées par OExplore, un bandeau de couleur nommant le format ; elles ne portent pas de date. Fichiers audio : la pochette qu'ils portent (MP3, FLAC, M4A, Ogg), sinon une carte de leurs étiquettes (titre, artiste, album, année) et de leur durée, lues sans outil externe ; rien s'ils n'en portent aucune. Le type est vérifié au contenu au moment de faire la vignette : un PNG nommé « .bin » a la sienne, du texte nommé « .jpg » une page de texte. Pas de vignette pour un document lu en entier de plus de 96 Mio (bureautique, base de navigateur, archive sans répertoire central) : l'Aperçu, lui, le montre.", "Thumbnails and Pages views: any file for which the Preview panel shows something has its thumbnail, made from the same content. Images (all those the Preview decodes, HEIC included), PDF (first page) and videos; text and code (first lines, in fixed width), HTML (extracted text, never interpreted), JSON (formatted); office documents (the start of the text with its headings, lists and tables, the first sheet of a workbook, the first slide of a presentation); containers (first entries of the inventory; files stored in the cells of a database); emails (subject, sender, recipients and start of the message; first messages of an mbox mailbox; folders of an Outlook mailbox); web browsing artifacts (the most recent). These thumbnails are pages drawn by OExplore, a colored band naming the format; they bear no date. Audio files: the cover art they carry (MP3, FLAC, M4A, Ogg), otherwise a card of their tags (title, artist, album, year) and their duration, read without an external tool; nothing if they carry none. The type is checked against the content when making the thumbnail: a PNG named “.bin” has its own, text named “.jpg” a page of text. No thumbnail for a document read in full larger than 96 MiB (office, browser database, archive without central directory): the Preview shows it, though."),
                            tr!("Vues Vignettes et Pages : chaque vignette porte en haut à gauche son numéro dans la liste, qui se poursuit d'une page à l'autre, pour retrouver où l'on s'était arrêté (dans l'ordre de tri et avec les filtres du moment).", "Thumbnails and Pages views: each thumbnail bears in its top left corner its number in the list, which continues from one page to the next, to find where you left off (in the current sort order and with the current filters)."),
                            tr!("Rien de ce qui vient de la preuve n'est exécuté ni ne déclenche d'accès réseau. ffmpeg et libmpv ne reçoivent le fichier que par le service local d'OExplore : protocoles et formats sont restreints à une liste fermée, si bien qu'une liste de lecture (HLS, DASH), un fichier SDP ou « concat » déguisés en vidéo ne peuvent ouvrir ni connexion vers l'extérieur ni autre fichier ; un OExplore administrateur les lance comme un autre : sous Linux et macOS ils perdent ces droits (compte de l'utilisateur qui a appelé sudo, ou nobody), sous Windows ils les gardent, ce que le journal et Réglages > Paramètres > Outils rappellent. libmpv, qui décode dans OExplore même, a les droits d'OExplore, y compris sur un disque lu en direct. Les lecteurs externes n'écrivent que dans leurs réglages, les dossiers temporaires, l'affichage et le son (Linux). Le service local ne sert que le compte d'OExplore et celui de ses outils (Linux). Le mode strict (Réglages > Paramètres) ne confie rien de la preuve à un outil externe.", "Nothing that comes from the evidence is executed or triggers network access. ffmpeg and libmpv only receive the file through OExplore's local service: protocols and formats are restricted to a closed list, so that a playlist (HLS, DASH), an SDP or “concat” file disguised as a video can open neither an outside connection nor another file; an OExplore running as administrator launches them like any other: on Linux and macOS they lose these rights (account of the user who called sudo, or nobody), on Windows they keep them, which the log and Settings > Preferences > Tools point out. libmpv, which decodes inside OExplore itself, has OExplore's rights, including on a disk read directly. External players only write to their settings, temporary folders, display and sound (Linux). The local service only serves OExplore's account and that of its tools (Linux). Strict mode (Settings > Preferences) entrusts nothing from the evidence to an external tool."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Documents bureautiques", "Office documents"),
                        &[
                            tr!("Word : DOCX, DOCM, DOTX et DOC (97-2003, et Word 6/95). Excel : XLSX, XLSM et XLS (97-2003, et 5/95). PowerPoint : PPTX, PPSX et PPT (97-2003). LibreOffice et OpenOffice : ODT, ODS, ODP, ODG. RTF.", "Word: DOCX, DOCM, DOTX and DOC (97-2003, and Word 6/95). Excel: XLSX, XLSM and XLS (97-2003, and 5/95). PowerPoint: PPTX, PPSX and PPT (97-2003). LibreOffice and OpenOffice: ODT, ODS, ODP, ODG. RTF."),
                            tr!("Vue Fichier : le texte avec ses titres, listes et tableaux ; chaque feuille de calcul avec ses numéros de ligne et ses lettres de colonne, dates et nombres comme dans le tableur ; chaque diapositive avec ses notes du présentateur. Un document de plusieurs parties (feuilles, diapositives) se parcourt partie par partie.", "File view: the text with its headings, lists and tables; each spreadsheet with its row numbers and column letters, dates and numbers as in the spreadsheet application; each slide with its speaker notes. A document of several parts (sheets, slides) is browsed part by part."),
                            tr!("Propriétés du document : titre, auteur, dernier auteur, dates de création, de modification et d'impression, révision, temps d'édition, application, société, modèle.", "Document properties: title, author, last author, creation, modification and print dates, revision, editing time, application, company, template."),
                            tr!("Ce qui intéresse l'enquête est signalé : feuilles et diapositives masquées (affichées, marquées « masquée »), diapositives retirées de la présentation mais restées dans le fichier, texte supprimé que garde le suivi des modifications (entre ⟦ ⟧), commentaires avec leur auteur et leur date, en-têtes et pieds de page, notes, macros VBA, objets incorporés.", "What matters to the investigation is flagged: hidden sheets and slides (shown, marked “hidden”), slides removed from the presentation but still in the file, deleted text kept by change tracking (between ⟦ ⟧), comments with their author and date, headers and footers, notes, VBA macros, embedded objects."),
                            tr!("Rien n'est exécuté : ni macro, ni champ, ni lien externe, ni objet incorporé. Un document protégé par mot de passe est signalé comme chiffré ; son contenu n'est pas affiché.", "Nothing is executed: no macro, field, external link or embedded object. A password-protected document is reported as encrypted; its content is not shown."),
                            tr!("Les images, parties internes et objets incorporés d'un document sont ses objets enfants : bouton « Extraire les objets enfants » de la vue Fichier.", "A document's images, internal parts and embedded objects are its child objects: “Extract child objects” button of the File view."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Conteneurs et objets enfants", "Containers and child objects"),
                        &[
                            tr!("Un conteneur est un fichier qui en porte d'autres : ZIP et ses dérivés (JAR, APK, IPA, EPUB, extensions Chrome et Firefox, et les documents DOCX, XLSX, PPTX, ODT…), 7-Zip, TAR (ancien format compris), gzip, bzip2, XZ, LZMA, lzip, Zstandard, LZ4, Snappy, LZFSE d'Apple, jsonlz4 de Firefox, sauvegardes Android (adb backup), paquets .deb (ar) et RPM, archives cpio, fichiers OLE (Office 97-2003, MSI), messages Outlook (.msg) et EML, boîtes mbox, images de disques et de volumes, et les bases de données qui gardent des fichiers (ci-dessous). Un conteneur se reconnaît à son contenu, comme pour l'identification des types : une image disque ou une archive renommée s'ouvre aussi. Une sauvegarde Android chiffrée garde ses octets tels quels.", "A container is a file that carries others: ZIP and its derivatives (JAR, APK, IPA, EPUB, Chrome and Firefox extensions, and DOCX, XLSX, PPTX, ODT… documents), 7-Zip, TAR (old format included), gzip, bzip2, XZ, LZMA, lzip, Zstandard, LZ4, Snappy, Apple LZFSE, Firefox jsonlz4, Android backups (adb backup), .deb (ar) and RPM packages, cpio archives, OLE files (Office 97-2003, MSI), Outlook (.msg) and EML messages, mbox mailboxes, disk and volume images, and the databases that keep files (below). A container is recognized by its content, as for type identification: a renamed disk image or archive opens too. An encrypted Android backup keeps its bytes as they are."),
                            tr!("Archives chiffrées, 7-Zip (AES-256) et ZIP (chiffrement traditionnel ZipCrypto, AES de WinZip de 128, 192 ou 256 bits) : leurs mots de passe se donnent dans Traitements > Mots de passe des archives. Chacun est essayé dans l'ordre ; le bon n'est retenu que vérifié sur tout le contenu déchiffré (CRC-32, ou code d'authentification HMAC-SHA1 de l'AES de WinZip), un mauvais ne donne jamais de fausse lecture. Un mot de passe accentué est essayé dans les codages des outils qui chiffrent (UTF-8, pages de code 850 et 437 de l'Explorateur Windows et des outils DOS, Windows-1252). Une archive dont seul le contenu est chiffré est inventoriée sans mot de passe (noms, tailles, dates) ; ses fichiers, marqués « Chiffré dans l'archive » (colonne Particularités), se lisent dès qu'un mot de passe qui convient est donné. Une entrée ZIP altérée après chiffrement ne se lit pas, même avec le bon mot de passe : le message le dit. Une archive 7-Zip dont la liste des fichiers est chiffrée n'a d'objets enfants qu'avec son mot de passe : l'ajouter la rouvre. Les mots de passe sont gardés en mémoire le temps de la session, ni enregistrés ni écrits au journal, où ils n'apparaissent que par leur numéro ; ils servent aussi au chargement d'une affaire, s'ils sont donnés avant. Le chiffrement fort de PKWARE (rare) n'est pas pris en charge : ces entrées gardent leurs octets tels quels.", "Encrypted archives, 7-Zip (AES-256) and ZIP (traditional ZipCrypto encryption, 128, 192 or 256-bit WinZip AES): their passwords are given in Processing > Archive passwords. Each one is tried in order; the right one is only kept once verified on all the decrypted content (CRC-32, or HMAC-SHA1 authentication code of WinZip AES), a wrong one never gives a false reading. A password with accented characters is tried in the encodings of the tools that encrypt (UTF-8, code pages 850 and 437 of Windows Explorer and DOS tools, Windows-1252). An archive whose content alone is encrypted is inventoried without a password (names, sizes, dates); its files, marked “Encrypted in the archive” (Flags column), can be read as soon as a suitable password is given. A ZIP entry altered after encryption cannot be read, even with the right password: the message says so. A 7-Zip archive whose file list is encrypted only has child objects with its password: adding it reopens the archive. Passwords are kept in memory for the session, neither saved nor written to the log, where they only appear by their number; they also serve when loading a case, if given beforehand. PKWARE strong encryption (rare) is not supported: these entries keep their bytes as they are."),
                            tr!("Bases de données : la recherche des objets enfants les fouille toujours, sans option à cocher. Base SQLite (navigateurs, messageries, applications mobiles, catalogues de photos) : chaque valeur BLOB reconnue à sa signature (image, son, vidéo, PDF, archive, document, liste de propriétés d'Apple, raccourci, certificat…) devient un objet enfant rangé sous le nom de sa table, nommé « rowid_colonne.ext » (pour une table WITHOUT ROWID, le rang de la ligne). Sont aussi retrouvés les fichiers écrits en base64 dans une colonne texte (« data:image/png;base64,… ») et ceux de Core Data (macOS, iOS). Le journal WAL voisin (« nom-wal ») est pris en compte comme le ferait SQLite : une image qui n'est que dans le journal est retrouvée. Cache de miniatures Windows (thumbcache_*.db, iconcache_*.db) : chaque miniature, nommée d'après l'empreinte de son fichier d'origine. Thumbs.db : chaque miniature, au nom du fichier d'origine, sous « Miniatures ». Ces miniatures restent souvent après la suppression du fichier d'origine. Une valeur qui imite l'en-tête d'un artefact du système (ruche, journal d'événements, MFT), d'un disque ou d'un volume n'est pas retenue : une application ne range pas cela dans une cellule.", "Databases: the child object search always searches them, without an option to check. SQLite database (browsers, messaging, mobile applications, photo catalogs): each BLOB value recognized by its signature (image, sound, video, PDF, archive, document, Apple property list, shortcut, certificate…) becomes a child object placed under the name of its table, named “rowid_column.ext” (for a WITHOUT ROWID table, the row's rank). Files written in base64 in a text column (“data:image/png;base64,…”) and Core Data ones (macOS, iOS) are found too. The neighboring WAL journal (“name-wal”) is taken into account as SQLite would: an image that is only in the journal is found. Windows thumbnail cache (thumbcache_*.db, iconcache_*.db): each thumbnail, named after the hash of its original file. Thumbs.db: each thumbnail, with the name of the original file, under “Miniatures” (thumbnails). These thumbnails often remain after the original file is deleted. A value that imitates the header of a system artifact (hive, event log, MFT), a disk or a volume is not kept: an application does not store that in a cell."),
                            tr!("SQLite : l'espace libre de la base (pages libres, blocs libres des pages et zone entre pointeurs et cellules) est rangé sous elle en « $Espace libre » : la recherche dans le contenu et le carving le parcourent. Les enregistrements effacés ou remplacés y sont aussi reconstitués, table par table, dans « $Enregistrements effacés » (un CSV par table, avec l'origine de chaque ligne) : versions d'avant le journal WAL (fichier principal et trames anciennes du journal), pages libres, zones non allouées, et blocs libres (dont la clé de ligne est perdue). Ce sont des indices à vérifier.", "SQLite: the database's free space (free pages, free blocks of pages and the area between pointers and cells) is placed under it as “$Espace libre” (free space): content search and carving go through it. Deleted or replaced records are also rebuilt there, table by table, in “$Enregistrements effacés” (deleted records; one CSV per table, with the origin of each row): versions from before the WAL journal (main file and old frames of the journal), free pages, unallocated areas, and free blocks (whose row key is lost). These are clues to be verified."),
                            tr!("Une base s'ouvre dans la vue Fichier sur la liste des fichiers trouvés dans ses cellules (au-delà de 1 Gio, seule l'extraction la parcourt), avec le bouton « Extraire les objets enfants ».", "A database opens in the File view on the list of files found in its cells (beyond 1 GiB, only extraction goes through it), with the “Extract child objects” button."),
                            tr!("Documents : fouillés par défaut (case de la fenêtre d'extraction). DOCX, XLSX, PPTX, ODT… : toutes leurs parties, images comprises (dossiers media ou Pictures). DOC, XLS, PPT (97-2003) : leurs images sous « Images », JPEG, PNG et TIFF tels quels, DIB en BMP, métafichiers (EMF, WMF, PICT) décompressés. RTF : ses images sous « Images » et ses objets incorporés sous « Objets incorporés » (le fichier d'origine, sous son nom, pour un « Package »).", "Documents: searched by default (box in the extraction window). DOCX, XLSX, PPTX, ODT…: all their parts, images included (media or Pictures folders). DOC, XLS, PPT (97-2003): their images under “Images”, JPEG, PNG and TIFF as they are, DIB as BMP, metafiles (EMF, WMF, PICT) decompressed. RTF: its images under “Images” and its embedded objects under “Objets incorporés” (embedded objects; the original file, under its name, for a “Package”)."),
                            tr!("PDF : chaque image sous « Images », nommée d'après son numéro d'objet ; les masques de transparence sont marqués « masque ». JPEG et JPEG 2000 sortent tels quels ; les autres images deviennent des TIFF ou des PNG qui enveloppent les octets d'origine, sans les recompresser. Un PDF modifié par ajouts garde ses anciennes révisions : une image remplacée ou retirée est retrouvée (« révision 1 sur 2 »…). Les pièces jointes sortent sous « Pièces jointes », avec leur nom et leurs dates. Un PDF chiffré sans mot de passe d'ouverture (simples restrictions d'impression ou de copie) est déchiffré ; avec un mot de passe, rien n'est extrait et c'est noté. Non pris en charge : JBIG2, couleurs Lab ou DeviceN. Les images JPEG 2000 n'ont pas d'aperçu dans OExplore ; exportez-les.", "PDF: each image under “Images”, named after its object number; transparency masks are marked “mask”. JPEG and JPEG 2000 come out as they are; other images become TIFFs or PNGs that wrap the original bytes, without recompressing them. A PDF modified by incremental updates keeps its old revisions: a replaced or removed image is found (“revision 1 of 2”…). Attachments come out under “Pièces jointes” (attachments), with their name and dates. An encrypted PDF without an opening password (mere print or copy restrictions) is decrypted; with a password, nothing is extracted and it is noted. Not supported: JBIG2, Lab or DeviceN colors. JPEG 2000 images have no preview in OExplore; export them."),
                            tr!("Ses objets enfants sont rangés sous lui dans l'arborescence, comme dans un dossier, avec l'état « Virtuel » et la parenté « Enfant » ; le conteneur extrait prend la parenté « Parent ». Un conteneur imbriqué déjà extrait est noté « Enfant · parent » et répond aux deux cases du filtre. Cocher « Parent » ou « Enfant » dans le filtre de la colonne (ou y mettre « Aucune » à « - ») fait descendre la liste dans tous les sous-dossiers et dans les conteneurs : tous les objets enfants de l'onglet sont listés. Une archive pas encore extraite a la parenté « Aucune ». Ils se traitent comme tout fichier : type, empreintes, entropie, recherche dans le contenu, aperçu, export.", "Its child objects are placed under it in the tree, as in a folder, with the status “Virtual” and the lineage “Child”; the extracted container takes the lineage “Parent”. A nested container already extracted is noted “Child · parent” and answers both boxes of the filter. Checking “Parent” or “Child” in the column's filter (or setting “None” to “-” there) makes the list go down into all subfolders and into containers: all child objects of the tab are listed. An archive not yet extracted has the lineage “None”. They are handled like any file: type, hashes, entropy, content search, preview, export."),
                            tr!("Double-cliquer une archive extrait ses objets enfants et l'ouvre ; double-cliquer un conteneur déjà extrait l'ouvre comme un dossier. Dans la vue Fichier, une archive montre d'abord la liste de son contenu, avec le bouton « Extraire les objets enfants ».", "Double-clicking an archive extracts its child objects and opens it; double-clicking an already extracted container opens it as a folder. In the File view, an archive first shows the list of its content, with the “Extract child objects” button."),
                            tr!("Menu Traitements > « Extraire les objets enfants des conteneurs… » : sur l'onglet, la sélection ou toute l'image, avec ou sans les conteneurs imbriqués (un ZIP dans un TAR dans un gzip…), avec ou sans les documents bureautiques. Clic droit sur un fichier : la même chose pour la sélection.", "Processing menu > “Extract child objects from containers…”: on the tab, the selection or the whole image, with or without nested containers (a ZIP in a TAR in a gzip…), with or without office documents. Right-click on a file: the same for the selection."),
                            tr!("Messages Outlook : pièces jointes sous leur nom, corps en texte et en HTML, puis la structure OLE brute. Messages EML : pièces jointes. Boîtes mbox : un objet .eml par message, nommé d'après son objet, daté de son envoi, et lui-même extrait si l'option des conteneurs imbriqués est cochée. Les boîtes PST et OST se parcourent dans leur lecteur et ne sont pas extraites.", "Outlook messages: attachments under their name, body as text and as HTML, then the raw OLE structure. EML messages: attachments. mbox mailboxes: one .eml object per message, named after its subject, dated from its sending, and itself extracted if the nested containers option is checked. PST and OST mailboxes are browsed in their viewer and are not extracted."),
                            tr!("Rien n'est écrit : un objet stocké sans compression pointe directement sur les octets de la preuve, comme un fichier carvé ; un objet compressé est décodé à la lecture, en mémoire. Les dates sont celles que donne le conteneur (pour ZIP, souvent l'heure locale du poste qui l'a créé, sans fuseau).", "Nothing is written: an object stored without compression points directly to the bytes of the evidence, like a carved file; a compressed object is decoded when read, in memory. The dates are those given by the container (for ZIP, often the local time of the computer that created it, without a time zone)."),
                            tr!("Un objet chiffré (ZIP protégé par mot de passe) ou compressé par une méthode inconnue garde ses octets bruts et le dit : particularité « contenu brut ». Une structure endommagée arrête la lecture du conteneur ; la raison est notée au journal.", "An encrypted object (password-protected ZIP) or one compressed by an unknown method keeps its raw bytes and says so: flag “raw content”. A damaged structure stops the reading of the container; the reason is noted in the log."),
                            tr!("ZIP : le CRC-32 de chaque entrée est recalculé pendant l'extraction (Réglages > Paramètres > Analyse des objets enfants : traitement automatique, avec un seuil de taille d'entrée modifiable, ou tout traiter) ; un écart est marqué « Somme de contrôle fausse ». Les entrées laissées de côté (au-dessus du seuil, ou traitement automatique décoché) sont listées dans Analyse > Objets enfants > Analyse des entrées non traitées : un tableau où l'on coche celles à vérifier maintenant. Les entrées présentes dans le fichier mais absentes du répertoire central (cachées, ou retirées de l'archive sans être effacées) sont rangées sous « $Hors répertoire central ».", "ZIP: the CRC-32 of each entry is recomputed during extraction (Settings > Preferences > Child object analysis: automatic processing, with an adjustable entry size threshold, or process everything); a mismatch is marked “Wrong checksum”. Entries left aside (above the threshold, or automatic processing unchecked) are listed in Analysis > Child objects > Analysis of unprocessed entries: a table where you check those to verify now. Entries present in the file but absent from the central directory (hidden, or removed from the archive without being erased) are placed under “$Hors répertoire central” (outside the central directory)."),
                            tr!("Images disque, disques virtuels et disques bruts rangés dans la preuve (un .iso, .dmg, .vhd, .vhdx, .vmdk, .qcow2, .vdi, .dd, .raw ou .img trouvé sur un disque) : ce sont des conteneurs comme les archives. L'arborescence de leur système de fichiers (ISO 9660 avec Joliet et Rock Ridge, HFS+, APFS, FAT, NTFS, ext…) devient celle de leurs objets enfants, sous « Partition N … » quand l'image porte plusieurs volumes. Un DMG ou un disque virtuel est décodé à la lecture, un fichier d'une image se lit en place, sans copie. Le contenu est reconnu à l'intérieur du fichier (descripteur ISO 9660, pied UDIF, signature VHD, VHDX, VMDK, QCOW2 ou VDI) : un .iso ou un .vhd qui n'en est pas un reste un fichier ordinaire. Un disque brut (.dd, .raw, .img, .bin…) n'a pas de signature : il est reconnu à sa table de partitions (MBR, GPT, APM) ou, sans table, au système de fichiers qui occupe tout le fichier ; un fichier du même nom qui n'en porte aucun s'ouvre dans son lecteur. Un disque brut découpé en segments (.001, .002… ou .aa, .ab…) est réassemblé : son premier segment devient le disque entier, les autres restent des fichiers ordinaires ; un segment manquant au milieu de la série est signalé et le disque est lu jusqu'au trou. Un VMDK décrit par un descripteur doit avoir ses extents (fichiers -flat ou -s001) dans le même dossier : seul leur nom est cherché, jamais le chemin que donnerait le descripteur (absolu, autre dossier, partage réseau), ce que les avertissements de l'image disent ; ces extents ne sont pas extraits une seconde fois comme des disques. Un DMG chiffré, un QCOW2 chiffré et un disque de différenciation (dont le contenu dépend d'un disque parent) ne sont pas ouverts : la raison est indiquée. Un VDI chiffré par VirtualBox (sa clé est dans la configuration de la machine, pas dans le fichier) n'est pas reconnu comme tel : lu tel quel, il n'a ni table de partitions ni fichiers lisibles. Seuls les fichiers présents sont repris, pas les effacés.", "Disk images, virtual disks and raw disks stored in the evidence (an .iso, .dmg, .vhd, .vhdx, .vmdk, .qcow2, .vdi, .dd, .raw or .img found on a disk): these are containers like archives. The tree of their file system (ISO 9660 with Joliet and Rock Ridge, HFS+, APFS, FAT, NTFS, ext…) becomes that of their child objects, under “Partition N …” when the image holds several volumes. A DMG or a virtual disk is decoded when read, a file of an image is read in place, without a copy. The content is recognized inside the file (ISO 9660 descriptor, UDIF footer, VHD, VHDX, VMDK, QCOW2 or VDI signature): an .iso or a .vhd that is not one remains an ordinary file. A raw disk (.dd, .raw, .img, .bin…) has no signature: it is recognized by its partition table (MBR, GPT, APM) or, without a table, by the file system that occupies the whole file; a file of the same name that carries neither opens in its viewer. A raw disk split into segments (.001, .002… or .aa, .ab…) is reassembled: its first segment becomes the whole disk, the others remain ordinary files; a segment missing in the middle of the series is reported and the disk is read up to the gap. A VMDK described by a descriptor must have its extents (-flat or -s001 files) in the same folder: only their name is searched for, never the path the descriptor would give (absolute, other folder, network share), which the image's warnings say; these extents are not extracted a second time as disks. An encrypted DMG, an encrypted QCOW2 and a differencing disk (whose content depends on a parent disk) are not opened: the reason is given. A VDI encrypted by VirtualBox (its key is in the machine's configuration, not in the file) is not recognized as such: read as is, it has neither a partition table nor readable files. Only present files are included, not deleted ones."),
                            tr!("RAR et Cabinet sont reconnus, pas encore extraits.", "RAR and Cabinet are recognized, not yet extracted."),
                            tr!("Clic droit > « Exporter avec les objets enfants… » copie un conteneur et tout son contenu, ou un dossier, en gardant l'arborescence, avec le manifeste des empreintes.", "Right-click > “Export with child objects…” copies a container and all its content, or a folder, keeping the tree structure, with the hash manifest."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Courriels", "Emails"),
                        &[
                            tr!("Formats lus : messages EML, EMLX (Apple Mail) et MSG (Outlook), boîtes mbox (Thunderbird, Apple Mail, exports Google…), boîtes PST et OST d'Outlook, y compris les OST d'Outlook 2013 et suivants.", "Formats read: EML, EMLX (Apple Mail) and MSG (Outlook) messages, mbox mailboxes (Thunderbird, Apple Mail, Google exports…), Outlook PST and OST mailboxes, including OST from Outlook 2013 and later."),
                            tr!("Reconnus à leur contenu, même sans extension ou sous un autre nom ; la catégorie « Courriels » des filtres les regroupe.", "Recognized by their content, even without an extension or under another name; the filters' “Emails” category groups them."),
                            tr!("Vue Fichier d'une boîte : les dossiers à gauche, avec leur nombre d'éléments, y compris ceux qu'Outlook cache (dossiers de recherche, rappels…) ; la liste des messages, filtrable par expéditeur ou objet ; le message choisi en dessous. ↑ ↓ parcourent la liste.", "File view of a mailbox: the folders on the left, with their item counts, including those Outlook hides (search folders, reminders…); the list of messages, filterable by sender or subject; the chosen message below. ↑ ↓ browse the list."),
                            tr!("Pour chaque message : expéditeur, destinataires, dates en UTC, Message-ID, type Outlook (rendez-vous, contact, tâche…), emplacement dans la boîte, en-têtes Internet complets (Received, DKIM…), corps en texte, et source HTML jamais interprétée : ni script ni image distante.", "For each message: sender, recipients, dates in UTC, Message-ID, Outlook type (appointment, contact, task…), location in the mailbox, complete Internet headers (Received, DKIM…), body as text, and HTML source never interpreted: no script or remote image."),
                            tr!("Pièces jointes : nom, type et taille ; « Exporter… » en enregistre une copie, notée au journal de la session avec son empreinte, le message et la boîte d'origine. Un message joint (transfert, message glissé dans un autre) se lit sur place, sous sa pièce jointe.", "Attachments: name, type and size; “Export…” saves a copy of one, noted in the session log with its hash, the message and the original mailbox. An attached message (forward, message dragged into another) is read in place, under its attachment."),
                            tr!("Les messages d'une boîte ne sont lus qu'à la demande : une boîte de plusieurs gigaoctets s'ouvre sans être chargée en mémoire.", "The messages of a mailbox are only read on demand: a mailbox of several gigabytes opens without being loaded into memory."),
                            tr!("Un PST protégé par mot de passe s'ouvre : ce mot de passe n'est qu'un verrou d'Outlook, le contenu n'est pas chiffré. Les messages effacés encore présents dans l'espace libre d'un PST ne sont pas récupérés.", "A password-protected PST opens: this password is only an Outlook lock, the content is not encrypted. Deleted messages still present in the free space of a PST are not recovered."),
                            tr!("Le panneau Aperçu montre un message, ou le résumé d'une boîte avec un bouton pour l'ouvrir dans un onglet.", "The Preview panel shows a message, or the summary of a mailbox with a button to open it in a tab."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Éléments de navigation web", "Web browsing artifacts"),
                        &[
                            tr!("La catégorie « Éléments de navigation web » du filtre Type regroupe les fichiers où les navigateurs gardent les adresses visitées, les favoris, les favicons, les téléchargements, les cookies, le cache et les onglets. Ils sont reconnus à leur emplacement (un historique Chrome s'appelle « History », sans extension), dès l'ouverture, puis confirmés par leur signature quand « Identifier les types par signature » est lancé. Cette identification les reconnaît aussi à leur contenu (tables des bases SQLite, JSON décompressé des sessions de Firefox, signature « SNSS » des sessions de Chromium, favoris exportés en HTML, cookies.txt) : une copie renommée ou déplacée hors du profil est alors lue comme à sa place, le navigateur et l'utilisateur se déduisant de ce que le chemin en dit encore.", "The Type filter's “Web browsing artifacts” category groups the files where browsers keep visited addresses, bookmarks, favicons, downloads, cookies, cache and tabs. They are recognized by their location (a Chrome history is called “History”, without an extension), from opening, then confirmed by their signature when “Identify file types by signature” is run. This identification also recognizes them by their content (SQLite database tables, decompressed JSON of Firefox sessions, “SNSS” signature of Chromium sessions, bookmarks exported as HTML, cookies.txt): a copy renamed or moved out of the profile is then read as if in its place, the browser and the user being deduced from what the path still says about them."),
                            tr!("Où l'extraction cherche, pour chaque navigateur : (1) ses emplacements habituels ; (2) tout dossier de la portée (onglet, sélection ou toute l'image) qui porte son nom, où qu'il soit — « Chrome », « Google Chrome », « Sauvegarde Firefox », « firefox_ancien », « Opera GX Stable », « BraveSoftware », « com.android.chrome », dérivés compris (Yandex, LibreWolf, Waterfox…) : chaque fichier qu'il contient est examiné et reconnu à son contenu, et le dossier nomme le navigateur quand le format ne dit que la famille (une copie de History dans « Sauvegardes/Vivaldi » est rendue à Vivaldi) ; (3) les fichiers au nom évocateur (« bookmarks », « favoris », « historique », « cookies », « téléchargements », « onglets », « session », « cache »…) : lus selon leur format s'il est connu, sinon leurs adresses (http, https, ftp, file, en ASCII, UTF-8 ou UTF-16) sont relevées, s'il en contient. Sont écartés de cette dernière piste les historiques des interpréteurs (.bash_history…), les caches d'icônes de Windows, les programmes, images, médias, archives et codes sources, et les dossiers de logiciels installés (Program Files, /usr/share, node_modules…).", "Where the extraction searches, for each browser: (1) its usual locations; (2) any folder of the scope (tab, selection or whole image) bearing its name, wherever it is — “Chrome”, “Google Chrome”, “Firefox Backup”, “firefox_old”, “Opera GX Stable”, “BraveSoftware”, “com.android.chrome”, derivatives included (Yandex, LibreWolf, Waterfox…): each file it contains is examined and recognized by its content, and the folder names the browser when the format only says the family (a copy of History in “Backups/Vivaldi” is attributed to Vivaldi); (3) files with a telling name (“bookmarks”, “favorites”, “history”, “cookies”, “downloads”, “tabs”, “session”, “cache”…, also in French): read according to their format if it is known, otherwise their addresses (http, https, ftp, file, in ASCII, UTF-8 or UTF-16) are collected, if they contain any. Excluded from this last track are interpreter histories (.bash_history…), Windows icon caches, programs, images, media, archives and source code, and folders of installed software (Program Files, /usr/share, node_modules…)."),
                            tr!("Téléphones : Chrome, Samsung Internet, Brave et Firefox sous Android (dossiers de données des applications, /data/data/…), Safari sous iOS (/private/var/mobile/Library/Safari).", "Phones: Chrome, Samsung Internet, Brave and Firefox on Android (application data folders, /data/data/…), Safari on iOS (/private/var/mobile/Library/Safari)."),
                            tr!("Chromium et dérivés — Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, et DuckDuckGo sous Windows (WebView2) : History (visites, téléchargements, recherches), Favicons, Cookies (ou Network/Cookies), Bookmarks (et Bookmarks.bak, Bookmarks.msbak d'Edge), Top Sites, Shortcuts ; onglets ouverts et récemment fermés (Sessions/Session_… et Sessions/Tabs_…, ou Current Session, Last Session, Current Tabs, Last Tabs des anciennes versions : chaque page de chaque onglet, la page affichée, les onglets et fenêtres fermés, avec leurs dates) ; cache (Cache/Cache_Data par blocs ou « simple », Code Cache, caches des service workers : adresse de chaque objet, date, en-têtes de la réponse, fichier qui en porte le contenu, et les entrées libérées encore lisibles du cache par blocs), dans le dossier du profil : « …/User Data/Default » ou « …/Profile 1 » (Windows : AppData/Local ; Opera : AppData/Roaming/Opera Software/Opera Stable ; DuckDuckGo : AppData/Local/Packages/DuckDuckGo.DesktopBrowser_…/LocalState/EBWebView ; macOS : Library/Application Support, et Library/Caches pour le cache ; Linux : .config, et .cache pour le cache).", "Chromium and derivatives — Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, and DuckDuckGo on Windows (WebView2): History (visits, downloads, searches), Favicons, Cookies (or Network/Cookies), Bookmarks (and Bookmarks.bak, Edge's Bookmarks.msbak), Top Sites, Shortcuts; open and recently closed tabs (Sessions/Session_… and Sessions/Tabs_…, or Current Session, Last Session, Current Tabs, Last Tabs of old versions: each page of each tab, the page displayed, closed tabs and windows, with their dates); cache (Cache/Cache_Data in blocks or “simple”, Code Cache, service worker caches: address of each object, date, response headers, file carrying its content, and the freed entries of the block cache still readable), in the profile folder: “…/User Data/Default” or “…/Profile 1” (Windows: AppData/Local; Opera: AppData/Roaming/Opera Software/Opera Stable; DuckDuckGo: AppData/Local/Packages/DuckDuckGo.DesktopBrowser_…/LocalState/EBWebView; macOS: Library/Application Support, and Library/Caches for the cache; Linux: .config, and .cache for the cache)."),
                            tr!("Firefox et Tor Browser : places.sqlite (visites, favoris, téléchargements, saisies de la barre d'adresse), favicons.sqlite, cookies.sqlite, downloads.sqlite des anciennes versions, sessions (sessionstore.jsonlz4, sessionstore-backups/recovery.jsonlz4…) et sauvegardes des favoris (bookmarkbackups). Cache : cache2/entries de chaque profil (AppData/Local/Mozilla/Firefox/Profiles, Library/Caches/Firefox/Profiles, .cache/mozilla/firefox), avec l'adresse, les dates de récupération, le nombre de récupérations, les en-têtes de la réponse, le site de premier niveau d'une entrée partitionnée et la navigation privée, et les entrées condamnées (cache2/doomed) en attente d'effacement. Profils : AppData/Roaming/Mozilla/Firefox/Profiles, Library/Application Support/Firefox/Profiles, .mozilla/firefox ; Tor : Browser/TorBrowser/Data/Browser/profile.default, ou TorBrowser-Data sous macOS. Tor ne garde d'historique que si l'utilisateur l'a activé ; ses cookies sont isolés par site (attribut « firstPartyDomain »).", "Firefox and Tor Browser: places.sqlite (visits, bookmarks, downloads, address bar entries), favicons.sqlite, cookies.sqlite, downloads.sqlite of old versions, sessions (sessionstore.jsonlz4, sessionstore-backups/recovery.jsonlz4…) and bookmark backups (bookmarkbackups). Cache: cache2/entries of each profile (AppData/Local/Mozilla/Firefox/Profiles, Library/Caches/Firefox/Profiles, .cache/mozilla/firefox), with the address, the fetch dates, the fetch count, the response headers, the top-level site of a partitioned entry and private browsing, and the doomed entries (cache2/doomed) waiting to be erased. Profiles: AppData/Roaming/Mozilla/Firefox/Profiles, Library/Application Support/Firefox/Profiles, .mozilla/firefox; Tor: Browser/TorBrowser/Data/Browser/profile.default, or TorBrowser-Data on macOS. Tor only keeps a history if the user enabled it; its cookies are isolated per site (“firstPartyDomain” attribute)."),
                            tr!("Safari : Library/Safari/History.db (visites, redirections, visites synchronisées par iCloud, et adresses effacées par l'utilisateur, dont il ne reste que la trace), History.plist des anciennes versions, Bookmarks.plist (favoris et liste de lecture), Downloads.plist, Favicon Cache/favicons.db avec ses images, Cookies.binarycookies (Library/Containers/com.apple.Safari/Data/Library/Cookies, ou Library/Cookies avant macOS 10.14) ; onglets : LastSession.plist (ouverts à la dernière fermeture), RecentlyClosedTabs.plist (fermés récemment), SafariTabs.db (onglets et groupes d'onglets, macOS 13 et iOS 16 et suivants), BrowserState.db (iOS), CloudTabs.db (onglets ouverts sur les autres appareils, par iCloud) ; cache : Library/Caches/com.apple.Safari/Cache.db (adresses, dates, type du contenu, fichier de fsCachedData qui le porte). DuckDuckGo sous macOS : ses bases Core Data (Library/Containers/com.duckduckgo.macos.browser) ; leurs adresses et titres sont chiffrés par l'application, seuls les dates et les compteurs se lisent.", "Safari: Library/Safari/History.db (visits, redirects, visits synchronized by iCloud, and addresses erased by the user, of which only the trace remains), History.plist of old versions, Bookmarks.plist (bookmarks and reading list), Downloads.plist, Favicon Cache/favicons.db with its images, Cookies.binarycookies (Library/Containers/com.apple.Safari/Data/Library/Cookies, or Library/Cookies before macOS 10.14); tabs: LastSession.plist (open at the last closing), RecentlyClosedTabs.plist (recently closed), SafariTabs.db (tabs and tab groups, macOS 13 and iOS 16 and later), BrowserState.db (iOS), CloudTabs.db (tabs open on the other devices, through iCloud); cache: Library/Caches/com.apple.Safari/Cache.db (addresses, dates, content type, fsCachedData file carrying it). DuckDuckGo on macOS: its Core Data databases (Library/Containers/com.duckduckgo.macos.browser); their addresses and titles are encrypted by the application, only dates and counters can be read."),
                            tr!("Internet Explorer et Edge d'avant Chromium : WebCacheV01.dat (AppData/Local/Microsoft/Windows/WebCache : historique, cookies, téléchargements, cache, et cookies d'Edge ancien), index.dat d'IE 4 à 9 (History.IE5, Content.IE5, Cookies, IEDownloadHistory), cookies en fichiers texte (Cookies, INetCookies), favoris en raccourcis .url (dossier Favoris), spartan.edb (favoris d'Edge ancien, y compris ceux marqués supprimés), onglets gardés pour la restauration (AppData/Local/Microsoft/Internet Explorer/Recovery/Active et Last Active : leurs adresses sont relevées).", "Internet Explorer and pre-Chromium Edge: WebCacheV01.dat (AppData/Local/Microsoft/Windows/WebCache: history, cookies, downloads, cache, and old Edge cookies), index.dat of IE 4 to 9 (History.IE5, Content.IE5, Cookies, IEDownloadHistory), cookies as text files (Cookies, INetCookies), favorites as .url shortcuts (Favorites folder), spartan.edb (old Edge favorites, including those marked deleted), tabs kept for restoring (AppData/Local/Microsoft/Internet Explorer/Recovery/Active and Last Active: their addresses are collected)."),
                            tr!("Formats communs à tous les navigateurs, reconnus à leur contenu où qu'ils soient : favoris exportés en HTML au format Netscape (« Exporter les favoris » de Chrome, Edge, Firefox, Safari…, avec dossiers, dates, mots-clés, étiquettes et icônes incorporées) ; cookies au format Netscape (cookies.txt d'extensions, de curl, de wget). Le navigateur se déduit alors du dossier, ou du nom du fichier (« chrome_favoris.html »).", "Formats common to all browsers, recognized by their content wherever they are: bookmarks exported as HTML in Netscape format (“Export bookmarks” of Chrome, Edge, Firefox, Safari…, with folders, dates, keywords, tags and embedded icons); cookies in Netscape format (cookies.txt from extensions, curl, wget). The browser is then deduced from the folder, or from the file name (“chrome_bookmarks.html”)."),
                            tr!("Vue Fichier d'un de ces fichiers : la liste de ses éléments, avec pour chacun la date (UTC), la nature (historique, favori, téléchargement, cookie, favicon, recherche, onglet de session, cache), l'adresse et le titre ou le nom ; les favicons sont affichés. Filtres par nature et par texte, tri par colonne (un clic sur son titre), ↑ ↓ pour parcourir. L'élément choisi est détaillé dessous : tous ses champs (transition, durée, page d'origine, taille et état d'un téléchargement, valeur, expiration et drapeaux d'un cookie, dossier d'un favori…), avec un bouton pour ouvrir le fichier source.", "File view of one of these files: the list of its items, with for each the date (UTC), the kind (history, bookmark, download, cookie, favicon, search, session tab, cache), the address and the title or name; favicons are displayed. Filters by kind and by text, sorting by column (a click on its title), ↑ ↓ to browse. The chosen item is detailed below: all its fields (transition, duration, referring page, size and state of a download, value, expiry and flags of a cookie, folder of a bookmark…), with a button to open the source file."),
                            tr!("Menu Traitements > « Extraire les éléments de navigation web » : sur l'onglet, la sélection ou toute l'image, tous les fichiers de navigateurs sont lus et leurs éléments rassemblés dans un onglet, tous navigateurs et utilisateurs confondus, avec les colonnes Navigateur et Trouvé, et des filtres par nature, par navigateur et par provenance : une chronologie de la navigation. En tête, le « Bilan par navigateur » compte, pour chacun, l'historique, les cookies, les téléchargements, le cache, les favicons, les favoris, les onglets et les recherches trouvés (« — » : rien de cette nature), et les fichiers lus hors de l'emplacement habituel ; un clic sur un nombre filtre la liste. Dessous, la liste des dossiers portant le nom d'un navigateur, ceux hors de l'emplacement habituel d'abord, chacun avec ce qu'il a donné et un bouton pour l'ouvrir. Le journal reprend ce bilan.", "Processing menu > “Extract web browsing artifacts”: on the tab, the selection or the whole image, all browser files are read and their items gathered in a tab, all browsers and users together, with the Browser and Found columns, and filters by kind, by browser and by provenance: a browsing timeline. At the top, the “Summary by browser” counts, for each, the history, cookies, downloads, cache, favicons, bookmarks, tabs and searches found (“—”: nothing of this kind), and the files read outside the usual location; a click on a number filters the list. Below, the list of folders bearing a browser's name, those outside the usual location first, each with what it gave and a button to open it. The log repeats this summary."),
                            tr!("Provenance (colonne « Trouvé », détail de l'élément, export CSV) : « habituel » (emplacement habituel du navigateur, dans le dossier d'un utilisateur) ; « copie » (dans un dossier qui porte le nom du navigateur, ailleurs : copie, sauvegarde, profil portable) ; « déplacé » (ailleurs, reconnu à son nom ou à son contenu : fichier déplacé ou renommé) ; « nom » (retenu pour son nom, adresses relevées). Les remarques du fichier disent dans quel dossier il a été trouvé, et si le nom de ce dossier contredit le format du fichier.", "Provenance (“Found” column, item detail, CSV export): “usual” (usual location of the browser, in a user's folder); “copy” (in a folder bearing the browser's name, elsewhere: copy, backup, portable profile); “moved” (elsewhere, recognized by its name or its content: file moved or renamed); “name” (kept for its name, addresses collected). The file's remarks say in which folder it was found, and whether that folder's name contradicts the file's format."),
                            tr!("« Exporter la liste (CSV)… » enregistre les éléments affichés (filtres appliqués) avec tous leurs champs et leur fichier source ; l'export est noté au journal de la session, avec son empreinte.", "“Export the list (CSV)…” saves the displayed items (filters applied) with all their fields and their source file; the export is noted in the session log, with its hash."),
                            tr!("Rien n'est ouvert ni chargé depuis Internet, et rien n'est déchiffré : les valeurs des cookies de Chromium, chiffrées par le système du poste (DPAPI sous Windows, trousseau sous macOS), sont signalées comme telles, leurs domaines, noms et dates restant lisibles. Le journal WAL d'une base SQLite est pris en compte ; les enregistrements effacés sont reconstitués par « Extraire les objets enfants » (dossier « $Enregistrements effacés » de la base). Une base ESE fermée sans soin (WebCacheV01.dat d'un poste éteint brutalement) peut ne pas montrer ses dernières écritures, restées dans les journaux .log voisins. L'historique journalier d'IE (MSHist…) est à l'heure locale du poste. Le contenu des objets en cache n'est pas extrait par ce traitement : le fichier qui le porte est nommé (f_00012a, …_0, entries/…, fsCachedData/…), pour l'ouvrir. Ne sont pas lus : les sessions chiffrées (sessions SNSS de version 2 ou 4, état « SessionState » des onglets de Safari récents), les onglets de Chrome sous Android (app_tabs), les caches de shaders (GPUCache). Les adresses relevées dans un fichier au nom évocateur sont celles qu'il contient, sans titre ni date.", "Nothing is opened or loaded from the Internet, and nothing is decrypted: the values of Chromium cookies, encrypted by the computer's system (DPAPI on Windows, keychain on macOS), are reported as such, their domains, names and dates remaining readable. The WAL journal of an SQLite database is taken into account; deleted records are rebuilt by “Extract child objects” (the database's “$Enregistrements effacés” folder). An ESE database closed carelessly (WebCacheV01.dat of a computer switched off abruptly) may not show its last writes, left in the neighboring .log journals. IE's daily history (MSHist…) is in the computer's local time. The content of cached objects is not extracted by this task: the file carrying it is named (f_00012a, …_0, entries/…, fsCachedData/…), so you can open it. Not read: encrypted sessions (SNSS sessions of version 2 or 4, “SessionState” state of recent Safari tabs), Chrome tabs on Android (app_tabs), shader caches (GPUCache). The addresses collected in a file with a telling name are those it contains, without title or date."),
                            tr!("Les bases SQLite des navigateurs restent des bases : « Extraire les objets enfants » en sort aussi les images rangées dans leurs cellules (favicons, miniatures).", "Browser SQLite databases remain databases: “Extract child objects” also takes out of them the images stored in their cells (favicons, thumbnails)."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Pair à pair (P2P)", "Peer-to-peer (P2P)"),
                        &[
                            tr!("La catégorie « Pair à pair (P2P) » du filtre Type regroupe les fichiers des logiciels de partage : torrents ; reprises et réglages des clients BitTorrent (resume.dat et settings.dat de uTorrent et BitTorrent, .fastresume de qBittorrent et des clients fondés sur libtorrent, torrents.fastresume et torrents.state de Deluge, .resume et settings.json de Transmission, sessions de rTorrent, réglages de Vuze) ; fichiers d'eMule et d'aMule (known.met, NNN.part.met, server.met, clients.met, emfriends.met, cancelled.met, StoredSearches.met, known2_64.met, preferences.dat, preferences.ini, AC_SearchStrings.dat, shareddir.dat…) et du réseau Kademlia (nodes.dat, preferencesKad.dat, index) ; collections eMule et listes de liens eD2k ou magnet ; fichiers de Shareaza, d'Ares Galaxy, de LimeWire et FrostWire, de DC++ (file d'attente, liste de fichiers partagés).",
                             "The Type filter's “Peer-to-peer (P2P)” category groups the files of sharing software: torrents; resume data and settings of BitTorrent clients (uTorrent and BitTorrent resume.dat and settings.dat, .fastresume of qBittorrent and libtorrent-based clients, Deluge torrents.fastresume and torrents.state, Transmission .resume and settings.json, rTorrent sessions, Vuze settings); eMule and aMule files (known.met, NNN.part.met, server.met, clients.met, emfriends.met, cancelled.met, StoredSearches.met, known2_64.met, preferences.dat, preferences.ini, AC_SearchStrings.dat, shareddir.dat…) and Kademlia network files (nodes.dat, preferencesKad.dat, indexes); eMule collections and lists of eD2k or magnet links; Shareaza, Ares Galaxy, LimeWire and FrostWire, DC++ files (download queue, shared file list)."),
                            tr!("Ils sont reconnus à leur contenu (syntaxe bencode et clés des torrents et des reprises, structure des .met d'eMule), même renommés ; un nom trop répandu (settings.dat, nodes.dat, downloads.dat, preferences.dat, settings.json) ne suffit pas : il faut aussi le contenu qui va avec.",
                             "They are recognized by their content (bencode syntax and keys of torrents and resume data, structure of eMule .met files), even renamed; a name that is too common (settings.dat, nodes.dat, downloads.dat, preferences.dat, settings.json) is not enough: the matching content is required too."),
                            tr!("Fichiers en cours de téléchargement (.!ut, .!bt, .!qB, .bc!, .az!, .!sync, .partial, .dctmp, .part, ___ARESTRA___…) : ils gardent le type de leur contenu quand celui-ci est reconnu (une vidéo dont le début est arrivé reste une vidéo, sans « extension incohérente ») et répondent alors à la fois à leur catégorie et à « Pair à pair ». Dans la vue Fichier, une ligne le rappelle au-dessus du lecteur.",
                             "Files being downloaded (.!ut, .!bt, .!qB, .bc!, .az!, .!sync, .partial, .dctmp, .part, ___ARESTRA___…): they keep the type of their content when it is recognized (a video whose beginning has arrived remains a video, without “inconsistent extension”) and then answer both their category and “Peer-to-peer”. In the File view, a line recalls it above the viewer."),
                            tr!("Vue Fichier (et panneau Aperçu) : un résumé, puis un onglet par tableau, triable (clic sur le titre d'une colonne), filtrable, avec tous les champs de la ligne choisie et « Copier le tableau » (à coller dans un tableur). Torrent : nom, empreinte d'info calculée (v1 et v2), lien magnet recomposé, fichiers, trackers par niveau, sources web, nœuds DHT, date et logiciel de création, commentaire. Reprises : dossier d'enregistrement, dates d'ajout et de fin, volumes téléchargés et envoyés, temps de partage, pièces reçues, étiquettes, trackers, et les pairs connus (adresses IP). known.met : chaque fichier partagé ou téléchargé, avec son empreinte eD2k et son lien, la date du fichier, le dernier partage, les demandes et le volume envoyé. NNN.part.met : le nom réel du fichier attendu, ce qui manque encore (zones, avancement, parties complètes) et la présence du fichier de données à côté. server.met, clients.met, emfriends.met, nodes.dat : serveurs, crédits par client, amis, contacts Kademlia. Un fichier bencodé montre aussi l'arbre complet de ses valeurs.",
                             "File view (and Preview panel): a summary, then one tab per table, sortable (click on a column title), filterable, with all the fields of the chosen row and “Copy the table” (to paste into a spreadsheet). Torrent: name, computed info hash (v1 and v2), rebuilt magnet link, files, trackers by tier, web seeds, DHT nodes, creation date and software, comment. Resume data: save folder, dates added and completed, data downloaded and uploaded, seeding time, pieces received, labels, trackers, and known peers (IP addresses). known.met: each file shared or downloaded, with its eD2k hash and link, file date, last shared, requests and data uploaded. NNN.part.met: the real name of the expected file, what is still missing (ranges, progress, complete parts) and the presence of the data file alongside. server.met, clients.met, emfriends.met, nodes.dat: servers, credits per client, friends, Kademlia contacts. A bencoded file also shows the full tree of its values."),
                            tr!("Téléchargement incomplet sans format reconnu : le fichier attendu, le logiciel (d'après l'extension), la part des blocs entièrement nuls (parties pas encore reçues, le plus souvent) et, pour un NNN.part d'eMule, ce que dit le NNN.part.met d'à côté. Les dates sont en UTC, ou à l'heure du fuseau appliqué à la preuve.",
                             "Incomplete download without a recognized format: the expected file, the software (from the extension), the share of entirely zero blocks (parts not received yet, most often) and, for an eMule NNN.part, what the NNN.part.met alongside says. Dates are in UTC, or in the time zone applied to the evidence."),
                            tr!("Rien n'est contacté : trackers, serveurs, pairs et liens restent du texte. « Ouvrir avec le logiciel par défaut » un torrent ou une collection eMule demande confirmation : un client de partage se mettrait à télécharger et à partager, et le poste d'examen rejoindrait les autres pairs. Ares Galaxy (chiffré), LimeWire, Shareaza et l'état de Deluge ne sont montrés que par leurs chaînes lisibles ; les index de Kademlia contiennent ce que d'autres clients ont publié, pas ce que l'utilisateur a partagé.",
                             "Nothing is contacted: trackers, servers, peers and links remain text. “Open with the default application” on a torrent or an eMule collection asks for confirmation: a sharing client would start downloading and sharing, and the examination workstation would join the other peers. Ares Galaxy (encrypted), LimeWire, Shareaza and Deluge state are only shown by their readable strings; Kademlia indexes contain what other clients published, not what the user shared."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Analyse du système d'exploitation", "Operating system analysis"),
                        &[
                            tr!("Menu Traitements > « Analyser l'OS » : les systèmes installés sur la preuve sont reconnus d'après la présence de fichiers clés (Windows, Linux, macOS, y compris un macOS réparti sur ses volumes système et données APFS, ou un Linux dont /home est une partition à part ; Android et iOS, d'après une extraction de leur système de fichiers ou leur seule partition de données). Chacun s'analyse à part ; le résultat s'ouvre dans un onglet. Les volumes qu'aucun système reconnu n'utilise (disque de données, clé USB, sauvegarde, partition de démarrage) sont analysés aussi, ensemble, sous « Sans système reconnu » : identification de chaque volume (numéro de série, celui que gardent les raccourcis et le Prefetch des postes où il a été branché), puis les traces des systèmes qui s'en sont servis, cherchées dans tout le volume : corbeilles, raccourcis, Jump Lists, Prefetch et journaux d'événements copiés, profils d'utilisateurs (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile et $J, marques de provenance, historiques des interpréteurs, SSH, FSEvents, et l'inventaire des artefacts de tous les systèmes. Seul un volume sans aucun fichier lisible (système de fichiers inconnu, volume chiffré encore verrouillé) n'est pas analysé.", "Processing menu > “Analyze the OS”: the systems installed on the evidence are recognized from the presence of key files (Windows, Linux, macOS, including a macOS spread over its APFS system and data volumes, or a Linux whose /home is a separate partition; Android and iOS, from an extraction of their file system or their data partition alone). Each one is analyzed separately; the result opens in a tab. Volumes that no recognized system uses (data disk, USB stick, backup, boot partition) are analyzed too, together, under “No recognized system”: identification of each volume (serial number, the one kept by the shortcuts and Prefetch of the computers it was plugged into), then the traces of the systems that used it, searched for throughout the volume: recycle bins, shortcuts, Jump Lists, copied Prefetch and event logs, user profiles (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile and $J, provenance marks, interpreter histories, SSH, FSEvents, and the inventory of the artifacts of all systems. Only a volume without any readable file (unknown file system, encrypted volume still locked) is not analyzed."),
                            tr!("L'onglet range les artefacts par famille : système, utilisateurs, exécution de programmes, fichiers et dossiers, réseau, communications (téléphones), périphériques, persistance, journaux. La « Vue d'ensemble » résume le système et compte, pour chaque artefact, les lignes, les lignes signalées (⚠) et les éléments effacés (✖) ; la « Chronologie » réunit toutes les lignes datées, de la plus récente à la plus ancienne (les journaux volumineux, USN et FSEvents, sur demande).", "The tab groups the artifacts by family: system, users, program execution, files and folders, network, communications (phones), devices, persistence, logs. The “Overview” summarizes the system and counts, for each artifact, the rows, the flagged rows (⚠) and the deleted items (✖); the “Timeline” gathers all dated rows, from the most recent to the oldest (the bulky logs, USN and FSEvents, on request)."),
                            tr!("Chaque tableau se trie d'un clic sur le titre d'une colonne, se filtre par texte ou sur les seules lignes signalées, se parcourt avec ↑ ↓ ; la ligne choisie est détaillée dessous, avec le chemin du fichier d'où elle vient (« Fichier source ») et un bouton pour l'ouvrir. « Exporter le tableau (CSV) » enregistre les lignes affichées ; « Exporter le rapport (HTML) » tout le rapport. Les deux sont notés au journal de la session avec leur empreinte.", "Each table is sorted by a click on a column title, filtered by text or on flagged rows only, browsed with ↑ ↓; the chosen row is detailed below, with the path of the file it comes from (“Source file”) and a button to open it. “Export the table (CSV)” saves the displayed rows; “Export the report (HTML)” the whole report. Both are noted in the session log with their hash."),
                            tr!("Windows : version, nom, fuseau horaire, dates d'installation et mises à niveau (SOFTWARE, SYSTEM) ; comptes locaux de SAM (dernière connexion, échecs, groupes, et empreintes NT et LM des mots de passe déchiffrées avec la clé de démarrage de la ruche SYSTEM, comme samdump2 ou RegRipper) et profils ; Prefetch (versions XP à 11, compressés compris) ; UserAssist, BAM/DAM, ShimCache, Amcache, SRUM (ressources, réseau, connexions par application) ; ShellBags (NTUSER.DAT et UsrClass.dat), raccourcis LNK (machine d'origine, adresse MAC, volume), Jump Lists, RecentDocs, ComDlg32, RunMRU, TypedPaths, recherches, fichiers récents d'Office ; corbeille ($I, INFO2) ; $LogFile (opérations sur les noms de fichiers) et journal USN ($J) ; interfaces, réseaux connus, profils Wi-Fi, partages, Bureau à distance sortant ; périphériques USB (USBSTOR, USB, lettres, noms de volume, setupapi) ; clés Run, Winlogon, IFEO, dossiers de démarrage, services, exclusions de Defender, tâches planifiées ; journaux d'événements (sessions et échecs, comptes et groupes, démarrages et arrêts, services, journaux effacés, horloge, processus, PowerShell, Defender, tâches, Bureau à distance, BITS, Wi-Fi, installations, USB).", "Windows: version, name, time zone, installation and upgrade dates (SOFTWARE, SYSTEM); SAM local accounts (last logon, failures, groups, and NT and LM password hashes decrypted with the SYSTEM hive's boot key, like samdump2 or RegRipper) and profiles; Prefetch (versions XP to 11, compressed included); UserAssist, BAM/DAM, ShimCache, Amcache, SRUM (resources, network, connections per application); ShellBags (NTUSER.DAT and UsrClass.dat), LNK shortcuts (original machine, MAC address, volume), Jump Lists, RecentDocs, ComDlg32, RunMRU, TypedPaths, searches, Office recent files; recycle bin ($I, INFO2); $LogFile (operations on file names) and USN journal ($J); interfaces, known networks, Wi-Fi profiles, shares, outgoing Remote Desktop; USB devices (USBSTOR, USB, letters, volume names, setupapi); Run keys, Winlogon, IFEO, startup folders, services, Defender exclusions, scheduled tasks; event logs (sessions and failures, accounts and groups, startups and shutdowns, services, cleared logs, clock, processes, PowerShell, Defender, tasks, Remote Desktop, BITS, Wi-Fi, installations, USB)."),
                            tr!("Linux : distribution, hôte, fuseau, noyaux, montages ; paquets et historique (dpkg, apt avec l'utilisateur et la commande, yum, dnf, pacman) ; comptes (passwd, état du mot de passe sans afficher le haché, groupes d'administration, sudo, dossiers sans compte) ; historiques des interpréteurs ; fichiers récents, vim, corbeille ; NetworkManager, configuration réseau, hosts ; SSH (clés autorisées, hôtes connus, clés privées, sshd_config) ; cron, systemd, rc.local, ld.so.preload, modules, démarrage de session ; wtmp, btmp, utmp, lastlog et journaux d'authentification.", "Linux: distribution, host, time zone, kernels, mounts; packages and history (dpkg, apt with the user and the command, yum, dnf, pacman); accounts (passwd, password state without showing the hash, administration groups, sudo, folders without an account); interpreter histories; recent files, vim, trash; NetworkManager, network configuration, hosts; SSH (authorized keys, known hosts, private keys, sshd_config); cron, systemd, rc.local, ld.so.preload, modules, session startup; wtmp, btmp, utmp, lastlog and authentication logs."),
                            tr!("macOS : version, noms, fuseau, fin de l'assistant de configuration, FileVault, historique des installations ; comptes dslocal (création, mot de passe, échecs, administrateurs), fenêtre de connexion ; KnowledgeC ; historiques ; quarantaine des téléchargements et corbeille ; autorisations TCC ; Wi-Fi, interfaces, Bluetooth ; SSH ; LaunchAgents, LaunchDaemons, cron, extensions du noyau ; FSEvents ; fichiers de journalisation.", "macOS: version, names, time zone, end of the setup assistant, FileVault, installation history; dslocal accounts (creation, password, failures, administrators), login window; KnowledgeC; histories; download quarantine and trash; TCC permissions; Wi-Fi, interfaces, Bluetooth; SSH; LaunchAgents, LaunchDaemons, cron, kernel extensions; FSEvents; log files."),
                            tr!("Android : fabricant, modèle, version et correctifs (build.prop), comptes, applications installées ; SMS et MMS, journal d'appels, contacts, messages WhatsApp (msgstore.db en clair). iOS : version, nom de l'appareil ; Messages (SMS, iMessage), journal d'appels, contacts, messages WhatsApp (ChatStorage.sqlite).", "Android: manufacturer, model, version and patches (build.prop), accounts, installed applications; SMS and MMS, call log, contacts, WhatsApp messages (unencrypted msgstore.db). iOS: version, device name; Messages (SMS, iMessage), call log, contacts, WhatsApp messages (ChatStorage.sqlite)."),
                            tr!("Pour chaque système, « Inventaire des artefacts » : tous les fichiers que la table des signatures range parmi les artefacts de ce système (registre, journaux, bases d'applications, mémoire, clés…), comptés par type, et les copies d'artefacts sensibles hors de leur emplacement habituel (ruches SAM, SECURITY ou SYSTEM, NTDS.dit, vidages de mémoire, clés DPAPI, trousseaux…), signalées. Un fichier y est reconnu à son contenu si « Identifier les types par signature » est passé sur lui — une copie renommée y est alors vue —, sinon à son nom ou à une extension propre à un seul format. Windows lit aussi les historiques de PowerShell (PSReadLine) et les marques de provenance des téléchargements (Zone.Identifier : adresse du fichier et de la page d'origine).", "For each system, “Artifact inventory”: all files that the signature table classes among the artifacts of this system (registry, logs, application databases, memory, keys…), counted by type, and the copies of sensitive artifacts outside their usual location (SAM, SECURITY or SYSTEM hives, NTDS.dit, memory dumps, DPAPI keys, keychains…), flagged. A file is recognized there by its content if “Identify file types by signature” has been run on it — a renamed copy is then seen —, otherwise by its name or by an extension specific to a single format. Windows also reads PowerShell histories (PSReadLine) and the provenance marks of downloads (Zone.Identifier: address of the file and of the original page)."),
                            tr!("Rien n'est écrit sur la preuve. Une ruche du registre « sale » est complétée en mémoire par ses journaux .LOG1 et .LOG2 au format récent (Windows 8.1 et suivants), entrée par entrée vérifiée ; sinon elle est signalée. Une base ESE (SRUM) fermée sans soin n'est pas réparée. $LogFile n'est pas rejoué et ne date pas ses opérations. Les dates notées « locale » sont en heure locale du poste examiné (fuseau indiqué dans l'identification du système) ; elles sont données telles qu'écrites, sans conversion, et rangées dans la chronologie comme si elles étaient en UTC. Ne sont pas décodés : journal binaire de systemd, journaux unifiés de macOS, listes de fichiers récents de macOS (sfl2), fichiers .evt de Windows XP.", "Nothing is written to the evidence. A “dirty” registry hive is completed in memory by its .LOG1 and .LOG2 journals in the recent format (Windows 8.1 and later), entry by entry verified; otherwise it is flagged. An ESE database (SRUM) closed carelessly is not repaired. $LogFile is not replayed and does not date its operations. Dates noted “local” are in the local time of the examined computer (time zone given in the system identification); they are given as written, without conversion, and placed in the timeline as if they were in UTC. Not decoded: systemd binary journal, macOS unified logs, macOS recent file lists (sfl2), Windows XP .evt files."),
                            tr!("Les secrets présents sur la preuve sont affichés pour documentation (empreintes des mots de passe de Windows, Linux et macOS, clés Wi-Fi) : OExplore les lit, ne les casse pas et n'y touche pas sur la preuve. Une clé Wi-Fi protégée par DPAPI (Windows) est montrée chiffrée.", "Secrets present on the evidence are shown for documentation (Windows, Linux and macOS password hashes, Wi-Fi keys): OExplore reads them, does not crack them and does not touch them on the evidence. A Wi-Fi key protected by DPAPI (Windows) is shown encrypted."),
                            tr!("Les lignes signalées (emplacement inhabituel, échec de connexion, journal effacé, connexion à distance, service ou tâche suspects, compte privilégié…) sont des pistes, pas des conclusions.", "Flagged rows (unusual location, logon failure, cleared log, remote connection, suspicious service or task, privileged account…) are leads, not conclusions."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Icônes et logos", "Icons and logos"),
                        &[
                            tr!("Dans l'onglet « Filtres » du panneau de gauche, le filtre Type montre, sous « Images » cochée, une case à trois états « Icônes et logos » : cochée, seulement les icônes et logos détectés parmi les images de l'onglet actif ; à « - », les images sauf eux. Elle reste grisée, « traitement à lancer », tant que la détection (menu Traitements, ou étape des traitements automatiques) n'a examiné aucune image. Aucun fichier n'est déplacé ni modifié.", "In the left panel's “Filters” tab, the Type filter shows, under “Images” when checked, a three-state “Icons and logos” box: checked, only the icons and logos detected among the active tab's images; at “-”, the images except them. It stays greyed out, “task to run”, as long as detection (Processing menu, or a step of automatic processing) has examined no image. No file is moved or modified."),
                            tr!("Les images sont examinées en tâche de fond, à mesure qu'un onglet en a besoin ; la liste se met à jour pendant ce temps. Le menu Traitements lance aussi l'examen sur l'onglet, la sélection ou toute l'image, avec un bilan dans le journal.", "Images are examined in the background, as a tab needs them; the list updates meanwhile. The Processing menu also starts the examination on the tab, the selection or the whole image, with a summary in the log."),
                            tr!("Deux modes, dans Réglages > Paramètres > Icônes et logos : par seuil, où cinq mesures (pourtour transparent, tour d'une seule couleur, épaisseur de ce cadre, couleurs dominantes, aplats) donnent un score comparé au seuil ; affiné, où chaque mesure, plus le canal de transparence, est un critère à cocher.", "Two modes, in Settings > Preferences > Icons and logos: by threshold, where five measurements (transparent border, single-color rim, thickness of this frame, dominant colors, flat areas) give a score compared with the threshold; refined, where each measurement, plus the transparency channel, is a criterion to check."),
                            tr!("Une image plus grande que la limite (800 px par défaut) n'est jamais décodée ni classée icône : c'est ce qui évite de prendre une planche de BD ou un scan à marges blanches pour un logo.", "An image larger than the limit (800 px by default) is never decoded or classified as an icon: this is what avoids taking a comic page or a scan with white margins for a logo."),
                            tr!("Le panneau Propriétés donne le verdict pour l'image sélectionnée, et le détail des mesures en infobulle. Les réglages sont gardés d'un lancement à l'autre.", "The Properties panel gives the verdict for the selected image, and the detail of the measurements in a tooltip. The settings are kept from one launch to the next."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Traitements (menu Traitements)", "Tasks (Processing menu)"),
                        &[
                            tr!("Aucun traitement ne se lance de lui-même, ni à l'ouverture ni ensuite : chacun se lance d'ici, du menu contextuel ou d'un bouton. Seul l'affichage suit ce que vous faites (aperçu et propriétés du fichier sélectionné, vignettes en vue Vignettes, examen des images quand vous choisissez le tri des icônes).", "No task starts by itself, neither on opening nor afterwards: each one is started from here, from the context menu or from a button. Only the display follows what you do (preview and properties of the selected file, thumbnails in the Thumbnails view, examination of images when you choose the icon sorting)."),
                            tr!("« Lancer les traitements automatiques » (en tête du menu) enchaîne plusieurs traitements sur la portée choisie (« Sur : » l'onglet actif, la sélection ou toute l'image), chacun lancé dès que le précédent est fini. Ordre par défaut : analyser l'OS, extraire les éléments de navigation web, identifier les types par signature, récupérer par carving, extraire les objets enfants des conteneurs, puis de nouveau identifier les types, analyser l'OS et extraire les éléments de navigation web (ils voient alors ce que le carving et l'extraction ont ajouté : un système dans un disque virtuel, un navigateur dans une archive…), puis indexer le contenu (le filtre « Recherche dans le contenu » y cherche ensuite ; un fichier binaire d'apparence aléatoire y est reconnu et écarté comme chiffré), et enfin détecter les fichiers chiffrés par entropie. L'ordre se règle dans Réglages > Paramètres > Traitements automatiques : une étape s'y ajoute, s'y retire, s'y déplace, et peut revenir plusieurs fois. Deux traitements hors de l'ordre par défaut peuvent y être ajoutés : calculer les empreintes des fichiers, et détecter les icônes et logos (avec les réglages de son onglet des Paramètres).", "“Run automatic processing” (at the top of the menu) chains several tasks on the chosen scope (“On:” the active tab, the selection or the whole image), each one started as soon as the previous one is finished. Default order: analyze the OS, extract web browsing artifacts, identify file types by signature, recover by carving, extract child objects from containers, then again identify file types, analyze the OS and extract web browsing artifacts (they then see what carving and extraction added: a system in a virtual disk, a browser in an archive…), then index the content (the “Content search” filter then searches it; a binary file of random appearance is recognized there and set aside as encrypted), and finally detect encrypted files by entropy. The order is set in Settings > Preferences > Automatic processing: a step can be added, removed or moved there, and can come back several times. Two tasks outside the default order can be added there: compute file hashes, and detect icons and logos (with the settings of its Preferences tab)."),
                            tr!("Chaque étape est le traitement du menu du même nom : son résultat s'ouvre dans son onglet et le menu Analyse le retrouve, comme s'il avait été lancé à la main. Une étape sans rien à faire est passée, et le journal dit pourquoi : pas d'image brute à balayer en mode logique, portée qui ne couvre aucun volume entier pour le carving ou l'analyse du système… Celle-ci n'est pas passée faute de système reconnu : les volumes sans système sont analysés quand même. Une identification des types qui revient dans l'ordre ne lit que les fichiers pas encore identifiés : les autres donneraient le même type. Le carving prend les types, l'alignement et l'espace balayé de sa fenêtre, l'extraction les options de la sienne (par défaut : tous les types, 512 octets, espace non alloué ; conteneurs imbriqués et documents compris).", "Each step is the menu task of the same name: its result opens in its tab and the Analysis menu finds it, as if it had been started by hand. A step with nothing to do is skipped, and the log says why: no raw image to scan in logical mode, scope covering no whole volume for carving or system analysis… The latter is not skipped for lack of a recognized system: volumes without a system are analyzed anyway. A type identification that comes back in the order only reads files not yet identified: the others would give the same type. Carving takes the types, the alignment and the scanned space from its window, extraction the options from its own (by default: all types, 512 bytes, unallocated space; nested containers and documents included)."),
                            tr!("La portée des traitements automatiques est figée au lancement (changer ensuite d'onglet ou de sélection n'y fait rien) et revue à chaque étape : les objets enfants extraits sous un conteneur de la portée, ou les fichiers carvés d'une partition choisie en entière, sont traités par les étapes suivantes ; rien hors d'elle. Le carving et l'analyse du système portent sur des volumes entiers (espace libre, registre, comptes, journaux) : ils ne s'appliquent qu'aux volumes que la portée couvre en entier (toute l'image, ou une partition choisie) ; sur un dossier ou des fichiers, ils sont passés, et le journal le dit.", "The scope of automatic processing is fixed at launch (changing tab or selection afterwards does nothing to it) and reviewed at each step: child objects extracted under a container of the scope, or carved files of a partition chosen in full, are processed by the following steps; nothing outside it. Carving and system analysis cover whole volumes (free space, registry, accounts, logs): they only apply to the volumes the scope covers in full (the whole image, or a chosen partition); on a folder or files, they are skipped, and the log says so."),
                            tr!("Pendant l'enchaînement, le menu Traitements dit où il en est (étape 3 sur 10…) et aucun autre traitement ne se lance ; la barre d'état le rappelle devant le traitement en cours. « Arrêter », dans la barre d'état ou le menu Traitements, interrompt l'étape en cours et ne lance pas les suivantes ; une étape interrompue par une erreur n'arrête pas les suivantes. Lancé pendant un traitement (les empreintes de l'image à l'ouverture, par exemple), l'enchaînement attend qu'il finisse. Le journal de la session note le lancement, chaque étape et le bilan.", "During the chain, the Processing menu says where it stands (step 3 of 10…) and no other task starts; the status bar shows it before the current task. “Stop”, in the status bar or the Processing menu, interrupts the current step and does not start the following ones; a step interrupted by an error does not stop the following ones. Started during a task (the image hashes on opening, for example), the chain waits for it to finish. The session log notes the launch, each step and the summary."),
                            tr!("Identification des types par signature : lit l'en-tête de chaque fichier et signale les extensions trompeuses. Tant qu'elle n'a pas été lancée, le type affiché est déduit de l'extension, en estompé ; les objets retrouvés par carving ou extraits d'un conteneur sont identifiés par ce traitement-là.", "File type identification by signature: reads the header of each file and flags misleading extensions. As long as it has not been run, the type shown is deduced from the extension, dimmed; objects found by carving or extracted from a container are identified by this task."),
                            tr!("La recherche dans le contenu et la recherche par empreinte se font dans les filtres de l'onglet : « Recherche dans le contenu » (une fois le contenu indexé, voir plus bas ; Ctrl+Maj+F y met le curseur) et « MD5 » (une ou plusieurs empreintes MD5, SHA-1 ou SHA-256, une fois les empreintes calculées). La vue hexadécimale d'un fichier cherche dans ses octets : texte, octets en hexadécimal (?? pour un octet quelconque) ou expression régulière.", "Content search and hash search are done in the tab's filters: “Content search” (once the content is indexed, see below; Ctrl+Shift+F puts the cursor there) and “MD5” (one or more MD5, SHA-1 or SHA-256 hashes, once the hashes are computed). The hexadecimal view of a file searches its bytes: text, bytes in hexadecimal (?? for any byte) or regular expression."),
                            tr!("Jeux d'empreintes : des listes de fichiers connus (NSRL, à écarter) ou à signaler (fichiers recherchés), en texte, en CSV de la NSRL ou en sortie de md5sum, sont comparées aux empreintes calculées. La colonne « Jeu d'empreintes » et deux filtres en tirent parti ; les fichiers à signaler figurent dans le rapport.", "Hash sets: lists of known files (NSRL, to set aside) or notable files (files sought), as text, NSRL CSV or md5sum output, are compared with the computed hashes. The “Hash set” column and two filters make use of them; notable files appear in the report."),
                            tr!("Détection des fichiers chiffrés par entropie et test du χ², y compris le profil des conteneurs VeraCrypt / TrueCrypt (présomption).", "Detection of encrypted files by entropy and χ² test, including the profile of VeraCrypt / TrueCrypt containers (presumption)."),
                            tr!("Empreintes MD5, SHA-1 et SHA-256 des fichiers, et de l'image entière, comparées aux empreintes de l'image entière stockées dans la preuve (E01). Un secteur illisible est remplacé par des zéros, compté et situé (LBA) : l'empreinte est alors dite incomplète, elle ne prouve pas l'intégrité. L'empreinte d'un fichier est aussi dite incomplète quand sa taille déclarée dépasse ses fragments, quand l'emplacement d'une partie est perdu, ou quand il touche une zone que l'outil d'acquisition n'a pas pu lire. Réglages > Paramètres peut faire calculer l'empreinte de l'image dès son ouverture.", "MD5, SHA-1 and SHA-256 hashes of files, and of the whole image, compared with the whole image hashes stored in the evidence (E01). An unreadable sector is replaced by zeros, counted and located (LBA): the hash is then called incomplete, it does not prove integrity. A file's hash is also called incomplete when its declared size exceeds its fragments, when the location of a part is lost, or when it touches an area the acquisition tool could not read. Settings > Preferences can have the image hash computed as soon as it is opened."),
                            tr!("AFF4 : les empreintes qu'il stocke ne portent pas sur le disque reconstitué mais sur ce que le conteneur range. Le même traitement les vérifie toutes, comme le validateur de référence : contenu des flux (MD5, SHA-1, SHA-256, SHA-512, BLAKE2b), empreintes de chaque bloc, index, segments de la carte, arbre d'empreintes jusqu'à l'image (blockMapHash, image répartie comprise), empreinte du disque entier des images antérieures au standard (linearBlockHash), empreintes des fichiers d'un conteneur logique, CRC-32 de chaque segment ZIP. Les contrôles non conformes sont notés au journal de la session ; tous sont repris dans le rapport.", "AFF4: the hashes it stores do not cover the rebuilt disk but what the container holds. The same task verifies them all, like the reference validator: stream content (MD5, SHA-1, SHA-256, SHA-512, BLAKE2b), hashes of each block, index, map segments, hash tree up to the image (blockMapHash, split image included), whole disk hash of pre-standard images (linearBlockHash), file hashes of a logical container, CRC-32 of each ZIP segment. Non-conforming checks are noted in the session log; all are included in the report."),
                            tr!("Extraction des objets enfants des conteneurs (archives, fichiers OLE, courriels) : voir la section « Conteneurs et objets enfants ».", "Extraction of child objects from containers (archives, OLE files, emails): see the “Containers and child objects” section."),
                            tr!("Extraction des éléments de navigation web (historique, cookies, téléchargements, cache, favicons, favoris, onglets des navigateurs, y compris dans les dossiers qui portent leur nom) : voir la section « Éléments de navigation web ».", "Extraction of web browsing artifacts (history, cookies, downloads, cache, favicons, bookmarks, browser tabs, including in folders bearing their name): see the “Web browsing artifacts” section."),
                            tr!("Analyse du système d'exploitation (Windows, Linux, macOS, Android, iOS) : voir la section « Analyse du système d'exploitation ».", "Operating system analysis (Windows, Linux, macOS, Android, iOS): see the “Operating system analysis” section."),
                            tr!("Chaque traitement se lance « Sur : » l'onglet actif, la sélection ou toute l'image : identification des types, extraction des objets enfants, indexation du contenu, éléments de navigation web, entropie, empreintes, icônes et logos, comparaison aux jeux d'empreintes, et les traitements automatiques. L'onglet : ce qu'il montre (image, partition, dossier ou conteneur, fichier affiché, éléments d'un résultat). La sélection : les éléments sélectionnés dans la liste ; si rien n'y est sélectionné, ce qui est choisi dans le panneau de gauche (l'image, une partition, un dossier ou un conteneur) ou le fichier affiché. Un dossier, ou un conteneur dont les objets enfants ont été extraits, compte pour tout ce qu'il contient, à toute profondeur. Le menu dit chaque fois ce que recouvre la portée ; le journal et l'affaire la notent. Les traitements qui portent par nature sur un tout le disent : l'analyse de l'OS se choisit par système reconnu, le carving par volume (celui de l'onglet actif, ceux de la sélection, ou tous), les empreintes de l'image sur l'image entière.", "Each task is started “On:” the active tab, the selection or the whole image: type identification, child object extraction, content indexing, web browsing artifacts, entropy, hashes, icons and logos, comparison with hash sets, and automatic processing. The tab: what it shows (image, partition, folder or container, displayed file, items of a result). The selection: the items selected in the list; if nothing is selected there, what is chosen in the left panel (the image, a partition, a folder or a container) or the displayed file. A folder, or a container whose child objects have been extracted, counts for everything it contains, at any depth. The menu always says what the scope covers; the log and the case note it. The tasks that by nature cover a whole say so: OS analysis is chosen per recognized system, carving per volume (that of the active tab, those of the selection, or all), image hashes on the whole image."),
                            tr!("Un seul traitement à la fois : tant que l'un tourne (barre d'état), le menu Traitements le rappelle et grise les autres ; lancé d'ailleurs (menu contextuel, bouton, fenêtre de recherche), un traitement est refusé, et le journal dit lequel est en cours. Il faut attendre qu'il finisse, ou l'arrêter (« Arrêter », dans la barre d'état). Ne comptent pas : l'ouverture de la preuve, l'enregistrement de l'affaire, la recherche par nom (immédiate), l'aperçu et les vignettes. L'examen des images que demande le tri des icônes d'un onglet cède la place au traitement lancé, et reprend quand il est fini.", "One task at a time: as long as one is running (status bar), the Processing menu says so and grays out the others; started from elsewhere (context menu, button, search window), a task is refused, and the log says which one is running. You must wait for it to finish, or stop it (“Stop”, in the status bar). Not counted: opening the evidence, saving the case, name search (immediate), preview and thumbnails. The examination of images that a tab's icon sorting requires gives way to the task started, and resumes when it is finished."),
                            tr!("Plusieurs fils se partagent les fichiers d'un même traitement (identification des types, détection du chiffrement, empreintes, recherche dans le contenu, éléments de navigation web) : leur nombre se règle dans Réglages > Paramètres > Ressources. Les résultats ne dépendent pas du nombre de fils ; ils sont rangés dans le même ordre.", "Several threads share the files of a same task (type identification, encryption detection, hashes, content search, web browsing artifacts): their number is set in Settings > Preferences > Resources. The results do not depend on the number of threads; they are stored in the same order."),
                            tr!("Pendant un traitement, l'interface reste fluide : les fils du traitement passent après elle quand les cœurs sont tous pris, et les lectures de la preuve se font sans s'attendre les unes les autres (l'aperçu et la vue hexadécimale ne patientent pas derrière le traitement). Une liste n'est refaite que si ses filtres ou son tri dépendent de ce que le traitement apprend (type, entropie, empreintes, icônes, balises), au plus une fois par seconde, et d'autant moins souvent qu'elle est longue ; sinon, ses colonnes se mettent à jour d'elles-mêmes. Le journal ne dessine que ses lignes visibles.", "During a task, the interface stays smooth: the task's threads give way to it when all cores are busy, and reads of the evidence happen without waiting for one another (the preview and the hexadecimal view do not wait behind the task). A list is only rebuilt if its filters or its sorting depend on what the task learns (type, entropy, hashes, icons, tags), at most once per second, and all the less often as it is long; otherwise, its columns update by themselves. The log only draws its visible lines."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Recherche dans le contenu (index)", "Content search (index)"),
                        &[
                            tr!("Menu Traitements > « Indexer le contenu… » : le texte de chaque fichier est extrait une fois et rangé dans un index, sur l'onglet, la sélection ou toute l'image. Ensuite, le filtre « Recherche dans le contenu », en tête du panneau des filtres, y cherche en un instant, sans relire la preuve, et se combine avec les autres filtres de l'onglet.", "Processing menu > “Index the content…”: the text of each file is extracted once and stored in an index, on the tab, the selection or the whole image. Then the “Content search” filter, at the top of the filters panel, searches it in an instant, without rereading the evidence, and combines with the tab's other filters."),
                            tr!("Ce qui est lu : textes (UTF-8, UTF-16, Windows-1252 ; un texte de toute taille, par tranches de 16 Mio coupées entre deux mots), HTML (scripts et styles écartés), documents bureautiques (texte, tableaux, propriétés dont les auteurs, commentaires, texte supprimé gardé par le suivi des modifications), PDF (page par page, d'après les glyphes dessinés : le texte invisible d'une numérisation avec reconnaissance de caractères compte aussi), courriels (EML, EMLX, MSG, mbox, PST et OST : en-têtes, corps, nom et texte des pièces jointes, un document par message), bases SQLite (cellules de chaque table et enregistrements effacés retrouvés), et pour tout autre fichier, binaire ou inconnu, ses chaînes (suites lisibles d'au moins 5 caractères, en 8 bits et en UTF-16).", "What is read: texts (UTF-8, UTF-16, Windows-1252; a text of any size, in 16 MiB slices cut between two words), HTML (scripts and styles set aside), office documents (text, tables, properties including authors, comments, deleted text kept by change tracking), PDF (page by page, from the drawn glyphs: the invisible text of a scan with character recognition counts too), emails (EML, EMLX, MSG, mbox, PST and OST: headers, body, name and text of attachments, one document per message), SQLite databases (cells of each table and deleted records found), and for any other file, binary or unknown, its strings (readable sequences of at least 5 characters, in 8 bits and in UTF-16)."),
                            tr!("Ce qui est écarté, la raison notée : images, sons et vidéos ; archives et images disque (leurs objets enfants sont indexés à leur place, une fois extraits) ; fichiers chiffrés (indice dans l'en-tête, ou verdict de l'entropie) ; programmes et bibliothèques, sauf case cochée ; documents au-delà de la taille réglée (128 Mio par défaut) et fichiers binaires au-delà de la leur (64 Mio). L'espace non alloué et le slack ne sont lus que si leur case est cochée (non par défaut) : leurs chaînes sont alors indexées, l'espace non alloué par tranches.", "What is set aside, the reason noted: images, sounds and videos; archives and disk images (their child objects are indexed in their place, once extracted); encrypted files (clue in the header, or entropy verdict); programs and libraries, unless the box is checked; documents beyond the set size (128 MiB by default) and binary files beyond theirs (64 MiB). Unallocated space and slack are only read if their box is checked (not by default): their strings are then indexed, unallocated space in slices."),
                            tr!("Un fichier au même contenu qu'un fichier déjà indexé (document lu en entier, ou SHA-256 déjà calculé) n'est pas relu : il reçoit les mêmes documents. Relancée, l'indexation complète l'index : seuls les fichiers apparus depuis (carving, objets enfants) et ceux écartés ou en échec sont lus ; « Tout refaire » le remplace.", "A file with the same content as a file already indexed (document read in full, or SHA-256 already computed) is not reread: it receives the same documents. Run again, indexing completes the index: only files that appeared since (carving, child objects) and those set aside or failed are read; “Redo everything” replaces it."),
                            tr!("Le texte saisi est trouvé partout où il se trouve, même au milieu d'un mot : « mat » trouve « matin », « format » et « mat ». Majuscules et accents ne comptent pas : « ete » trouve « Été ». Un seul caractère se trouve dans presque tous les mots : il se cherche entre guillemets, comme mot entier.", "The text entered is found wherever it is, even in the middle of a word: “form” finds “format”, “uniform” and “form”. Case and accents do not matter: “cafe” finds “Café”. A single character is found in almost every word: it is searched between quotes, as a whole word."),
                            tr!("Syntaxe : plusieurs textes, tous présents ; OU entre deux, l'un ou l'autre ; -texte, sans lui ; \"mat\", le mot entier et lui seul ; \"rendez-vous à la gare\", ces mots entiers, côte à côte et dans cet ordre ; mat*, au début d'un mot ; *mat, à la fin d'un mot (deux caractères au moins). Sans guillemets, un texte fait de plusieurs mots (jean-pierre, l'enquête, 06.12.34) se cherche comme dans le texte affiché, les séparateurs (espace, tiret, point, apostrophe) valant les uns pour les autres : « an-pie » trouve « Jean-Pierre ». Les extraits et le texte extrait surlignent la partie du mot qui répond.", "Syntax: several texts, all present; OR between two, one or the other; -text, without it; \"form\", the whole word and only it; \"meet at the station\", these whole words, side by side and in this order; form*, at the start of a word; *form, at the end of a word (two characters at least). Without quotes, a text made of several words (jean-pierre, o'brien, 06.12.34) is searched as in the displayed text, separators (space, hyphen, period, apostrophe) standing for one another: “an-pie” finds “Jean-Pierre”. Excerpts and extracted text highlight the part of the word that matches."),
                            tr!("Ce que l'index ne retient pas : une suite de plus de 64 caractères sans espace (base64, empreinte, clé) n'est pas indexée, ni rien de ce qu'elle contient ; elle se cherche par regex (ci-dessous), ou dans les octets d'un fichier (vue hexadécimale). Un texte qui se trouve dans plus d'un million de mots différents de l'index est refusé, avec un message : précisez-le.", "What the index does not keep: a sequence of more than 64 characters without a space (base64, hash, key) is not indexed, nor anything it contains; it is searched by regex (below), or in the bytes of a file (hexadecimal view). A text found in more than a million different words of the index is refused, with a message: make it more precise."),
                            tr!("« Recherche par regex » (case sous le champ) : le texte saisi est une expression régulière (syntaxe de la bibliothèque Rust regex), cherchée dans tout le texte extrait, tel qu'il s'affiche, et non dans l'index. Plus lente (tout le texte indexé est relu, sur plusieurs fils ; le filtre dit où elle en est), elle trouve aussi ce que l'index ne retient pas et les motifs : téléphones \\d{2}(\\.\\d{2}){4}, courriels, IBAN, numéros de pièces. Majuscules confondues ((?-i) pour les distinguer) ; les accents comptent ([eé]t[eé]) ; ^ et $ marquent le début et la fin d'une ligne. Une expression qui accepte une occurrence vide (a*) est refusée. Une occurrence ne passe pas d'une partie du texte à la suivante (page, message, tranche de 16 Mio). Les extraits et le texte extrait la surlignent ; « Chercher dans toute l'image » donne le nombre d'occurrences de chaque fichier, et la vue hexadécimale relance l'expression dans les octets (UTF-8).", "“Regex search” (box under the field): the text entered is a regular expression (syntax of the Rust regex library), searched in all the extracted text, as displayed, and not in the index. Slower (all the indexed text is reread, on several threads; the filter says how far it has got), it also finds what the index does not keep and patterns: phone numbers \\d{2}(\\.\\d{2}){4}, emails, IBANs, document numbers. Case-insensitive ((?-i) to distinguish case); accents count ([eé]t[eé]); ^ and $ mark the start and end of a line. An expression that accepts an empty match (a*) is refused. A match does not run from one part of the text into the next (page, message, 16 MiB slice). Excerpts and extracted text highlight it; “Search the whole image” gives the number of matches of each file, and the hexadecimal view runs the expression again in the bytes (UTF-8)."),
                            tr!("« Charger une liste (.txt)… » (sous le champ) : un fichier texte, un terme par ligne, remplace le texte saisi ; un fichier répond s'il contient l'un des termes. Chaque ligne se lit comme un seul texte de la syntaxe ci-dessus, sans opérateur (mat, \"mot entier\", début*, *fin, ou plusieurs mots côte à côte, comme dans le texte affiché) ; « Recherche par regex » cochée, chaque ligne est une expression régulière. Lignes vides ignorées ; une ligne fautive est dite par son numéro. Fichier en UTF-8, UTF-16 (Bloc-notes « Unicode ») ou Windows-1252, 10 000 termes et 16 Mio au plus ; lu au chargement (modifié ensuite, il se recharge). « Retirer » revient au champ. Le filtre Nom a le même bouton : un nom par ligne, lu selon le mode choisi (texte, jokers ou regex).", "“Load a list (.txt)…” (under the field): a text file, one term per line, replaces the text entered; a file matches if it contains one of the terms. Each line is read as a single text of the syntax above, without operators (form, \"whole word\", start*, *end, or several words side by side, as in the displayed text); with “Regex search” checked, each line is a regular expression. Empty lines ignored; a faulty line is reported by its number. File in UTF-8, UTF-16 (Notepad “Unicode”) or Windows-1252, 10,000 terms and 16 MiB at most; read on loading (modified afterwards, it reloads). “Remove” returns to the field. The Name filter has the same button: one name per line, read according to the chosen mode (text, wildcards or regex)."),
                            tr!("La liste descend dans tous les sous-dossiers. Le filtre dit combien de fichiers répondent, et combien de fichiers de la liste n'ont pas été indexés : ceux-là ne peuvent pas répondre, leur absence ne prouve rien. La case « Fichiers non indexés » cochée les liste ; à « - », elle les écarte (les seuls fichiers indexés) ; le panneau Propriétés dit pour chacun pourquoi (écarté, en échec, pas encore traité). « Chercher dans toute l'image » ouvre un onglet de résultat, avec le nombre d'occurrences de chaque fichier ; la vue hexadécimale y relance les mots cherchés dans les octets.", "The list goes down into all subfolders. The filter says how many files match, and how many files of the list have not been indexed: those cannot match, their absence proves nothing. The “Unindexed files” box checked lists them; at “-”, it sets them aside (only indexed files); the Properties panel says why for each (set aside, failed, not yet processed). “Search the whole image” opens a result tab, with the number of matches of each file; the hexadecimal view runs the searched words again in the bytes."),
                            tr!("Panneau Propriétés : « Contenu indexé » (oui, avec le nombre de documents et de mots ; sinon pourquoi), les extraits qui répondent à la recherche de l'onglet actif, occurrences surlignées, et « Afficher le texte extrait » : le texte tel qu'il a été indexé, partie par partie (page, message, table, tranche), recherche surlignée.", "Properties panel: “Indexed content” (yes, with the number of documents and words; otherwise why), the excerpts matching the active tab's search, matches highlighted, and “Show the extracted text”: the text as it was indexed, part by part (page, message, table, slice), search highlighted."),
                            tr!("Pendant la session, l'index est écrit dans un dossier de travail du dossier des fichiers temporaires (à côté d'OExplore par défaut ; jamais sur le support examiné : la garde le vérifie), effacé à la fermeture. À l'enregistrement de l'affaire, il est rangé à côté de son fichier, dans le dossier « <affaire> (texte indexé) » : segments et manifeste (index.json, avec le SHA-256 de chaque segment). L'affaire garde le SHA-256 du manifeste ; au chargement, le manifeste et chaque segment sont vérifiés, et un index altéré n'est pas rechargé (le journal le dit).", "During the session, the index is written in a working folder of the temporary files folder (next to OExplore by default; never on the examined medium: the guard checks it), erased on closing. When the case is saved, it is stored next to its file, in the “<case> (texte indexé)” folder: segments and manifest (index.json, with the SHA-256 of each segment). The case keeps the SHA-256 of the manifest; on loading, the manifest and each segment are verified, and an altered index is not reloaded (the log says so)."),
                            tr!("Tant que l'indexation n'a rien donné, le filtre est grisé : déroulé, il propose « Indexer le contenu… ». Il s'active dès la fin de l'indexation, ou au chargement d'une affaire dont l'index a été rechargé.", "As long as indexing has produced nothing, the filter is grayed out: expanded, it offers “Index the content…”. It becomes active as soon as indexing finishes, or when loading a case whose index was reloaded."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Récupération par carving", "Recovery by carving"),
                        &[
                            tr!("Retrouve des fichiers effacés d'après leur signature, sans passer par le système de fichiers.", "Finds deleted files from their signature, without going through the file system."),
                            tr!("Avant de lancer : choix des types recherchés, de l'alignement des en-têtes (512 octets retrouve aussi les fichiers d'un ancien formatage ; 4096 est plus rapide) et, si besoin, balayage de l'espace alloué (fichiers imbriqués dans d'autres) en plus du non alloué.", "Before starting: choice of the types searched, of the header alignment (512 bytes also finds files from an old formatting; 4096 is faster) and, if needed, scanning of allocated space (files nested in others) in addition to unallocated space."),
                            tr!("Résultats rangés dans le dossier « $Carving », classés par fiabilité : « fiable », le fichier est entier et les sommes de contrôle de son format se recalculent (PNG, ZIP, gzip, Ogg, journal EVTX, exécutable PE dont la somme est remplie) ; « probable », sa structure seule se tient de bout en bout ; « partiel », seul le début a été retrouvé.", "Results placed in the “$Carving” folder, classified by reliability: “reliable”, the file is whole and the checksums of its format can be recomputed (PNG, ZIP, gzip, Ogg, EVTX log, PE executable whose checksum is filled in); “probable”, its structure alone holds together from end to end; “partial”, only the beginning was found."),
                            tr!("Le type d'un en-tête est le plus précis de la table des signatures (un CR3 n'est pas pris pour un MP4, ni un CR2 pour un TIFF), et l'extension vient de la structure (DOCX, DLL, DNG, Opus…).", "The type of a header is the most precise in the signature table (a CR3 is not taken for an MP4, nor a CR2 for a TIFF), and the extension comes from the structure (DOCX, DLL, DNG, Opus…)."),
                            tr!("Limites : un Prefetch compressé de Windows 10 et 11 ne dit pas la longueur de ses données, il n'est pas retrouvé ; dans un journal EVTX, la place laissée libre après les enregistrements d'un fragment n'est couverte par aucune somme de contrôle.", "Limits: a compressed Prefetch from Windows 10 and 11 does not state the length of its data, it is not found; in an EVTX log, the space left free after the records of a chunk is covered by no checksum."),
                            tr!("Pour un volume APFS, le carving porte sur l'espace libre de son conteneur.", "For an APFS volume, carving covers the free space of its container."),
                            tr!("Indisponible en mode logique.", "Unavailable in logical mode."),
                        ],
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label("•");
                        ui.label(trf!("Formats reconnus par le carving : {carving}.", "Formats recognized by carving: {carving}."));
                    });
                    section(
                        ui,
                        tr!("Paramètres (menu Réglages)", "Preferences (Settings menu)"),
                        &[
                            tr!("Outils externes : ffmpeg, ffprobe et libmpv, trouvés ou non sur le poste, avec leur version et leur emplacement, et ce que chacun permet. « Détecter à nouveau » refait la recherche après une installation, sans relancer OExplore ; le résultat est noté dans le journal.", "External tools: ffmpeg, ffprobe and libmpv, found or not on this computer, with their version and location, and what each one allows. “Detect again” redoes the search after an installation, without restarting OExplore; the result is noted in the log."),
                            tr!("« Mode strict : aucun outil externe (ffmpeg, libmpv) » (onglet Outils externes) : rien de la preuve n'est confié à un programme tiers ; pas de lecture audio ou vidéo, et des vignettes vidéo seulement pour les formats qu'OExplore décode lui-même.", "“Strict mode: no external tool (ffmpeg, libmpv)” (External tools tab): nothing from the evidence is entrusted to a third-party program; no audio or video playback, and video thumbnails only for the formats OExplore decodes itself."),
                            tr!("« Montrer un aperçu avec plusieurs scènes » : la vignette de chaque vidéo devient une planche de scènes, chacune prise au milieu d'une tranche égale de la durée, disposées au plus près du carré. « Nombre de scènes » va de 2 à 16 (6 par défaut). Décochée, la vignette est une seule image : vers la première seconde par ffmpeg, au milieu de la vidéo par les images clés. Une scène tirée des images clés est la dernière image clé avant le milieu de sa tranche : sur une vidéo qui en a peu, plusieurs tranches donnent la même image, gardée une seule fois.", "“Show a preview with several scenes”: each video's thumbnail becomes a contact sheet of scenes, each one taken in the middle of an equal slice of the duration, arranged as close to a square as possible. “Number of scenes” goes from 2 to 16 (6 by default). Unchecked, the thumbnail is a single image: around the first second through ffmpeg, in the middle of the video through keyframes. A scene taken from keyframes is the last keyframe before the middle of its slice: on a video that has few, several slices give the same image, kept only once."),
                            tr!("Une vidéo dont la durée est inconnue, ou dont moins de deux scènes se décodent, garde une seule image. Chaque scène étant décodée à part, une planche demande un peu plus de temps qu'une image seule.", "A video whose duration is unknown, or of which fewer than two scenes can be decoded, keeps a single image. Each scene being decoded separately, a contact sheet takes a little more time than a single image."),
                            tr!("Chargement : « Calculer les empreintes de l'image dès son ouverture » (MD5, SHA-1 et SHA-256 du flux brut, en arrière-plan, interruptible ; vérification de l'arbre d'empreintes d'un conteneur AFF4) et « Avertir avant d'ouvrir un dossier en mode logique » (son parcours par le système peut mettre à jour des dates d'accès sur le support examiné).", "Loading: “Compute the image hashes as soon as it is opened” (MD5, SHA-1 and SHA-256 of the raw stream, in the background, interruptible; verification of the hash tree of an AFF4 container) and “Warn before opening a folder in logical mode” (browsing it through the system may update access dates on the examined medium)."),
                            tr!("Horodatage : le fuseau horaire du poste d'origine, choisi dans la base IANA intégrée à OExplore (Europe/Paris, America/New_York…, heure d'été et changements d'autrefois compris), ou un décalage fixe quand seul le décalage est connu ; « Celui de ce poste » propose le fuseau du poste d'examen. Les dates que le système de fichiers enregistre en UTC (NTFS, ext4, APFS, HFS+, comme celles des courriels et de la navigation web) sont montrées à l'heure de ce fuseau. Il ne s'applique pas aux systèmes qui écrivent l'heure locale sans fuseau (FAT, certaines dates exFAT, ZIP) : leurs dates restent telles qu'écrites. L'onglet dit, pour chaque volume de la preuve ouverte, ce que le fuseau fait de ses dates ; la feuille d'un volume (panneau Propriétés) aussi.", "Timestamps: the time zone of the original computer, chosen in the IANA database built into OExplore (Europe/Paris, America/New_York…, daylight saving time and past changes included), or a fixed offset when only the offset is known; “This computer's” offers the time zone of the examination workstation. Dates that the file system records in UTC (NTFS, ext4, APFS, HFS+, like those of emails and web browsing) are shown in the time of this time zone. It does not apply to systems that write local time without a time zone (FAT, some exFAT dates, ZIP): their dates remain as written. The tab says, for each volume of the open evidence, what the time zone does to its dates; so does a volume's sheet (Properties panel)."),
                            tr!("« Appliquer automatiquement ce fuseau à chaque image, dossier ou disque ouvert » : chaque preuve reçoit ce fuseau dès son ouverture, et la preuve ouverte le suit quand il change. Décochée, une preuve s'ouvre sans fuseau ; « Appliquer … à cette preuve » le lui donne, « Retirer le fuseau » le lui ôte. Chaque application est notée au journal ; le fuseau est enregistré avec l'affaire et rétabli avec elle, et figure dans le rapport et les propriétés de l'image.", "“Automatically apply this time zone to each image, folder or disk opened”: each evidence receives this time zone as soon as it is opened, and the open evidence follows it when it changes. Unchecked, an evidence opens without a time zone; “Apply … to this evidence” gives it one, “Remove the time zone” takes it away. Each application is noted in the log; the time zone is saved with the case and restored with it, and appears in the report and the image properties."),
                            tr!("Liste, propriétés, filtres de dates, courriels, navigation web, chronologie du système, exports et rapport suivent le fuseau ; le bodyfile reste en secondes UTC. Le journal de la session montre ses heures à l'heure du fuseau choisi dans cet onglet, décalage indiqué, qu'une preuve soit ouverte ou non et quel que soit le fuseau appliqué à la preuve : ce sont les heures de l'examen. Une date montrée à l'heure du fuseau porte son seul décalage (« … UTC+01:00 ») : son équivalent en UTC n'est pas répété.", "List, properties, date filters, emails, web browsing, system timeline, exports and report follow the time zone; the bodyfile remains in UTC seconds. The session log shows its times in the time zone chosen in this tab, offset indicated, whether an evidence is open or not and whatever time zone is applied to the evidence: these are the times of the examination. A date shown in the time zone carries only its offset (“… UTC+01:00”): its UTC equivalent is not repeated."),
                            tr!("« Format des dates » : l'ordre du jour, du mois et de l'année et leurs séparateurs, dans toute l'interface (liste, propriétés, filtres, courriels, navigation web, analyse du système, journal, exports, rapport). ISO 8601 (AAAA-MM-JJ HH:MM:SS) par défaut ; JJ/MM/AAAA, JJ-MM-AAAA, JJ.MM.AAAA, JJ:MM:AAAA, MM/JJ/AAAA, AAAA/MM/JJ ; ou « Personnalisé… », un motif comme « dd:mm:yyyy hh:mm:ss » (lettres françaises ou anglaises ; MM est le mois, ou les minutes après HH ou avant SS). Les six éléments sont obligatoires, l'année sur quatre chiffres. Les filtres de dates se saisissent dans le même ordre (« 15/03/2024 14:30 ») ; l'année en tête se lit toujours. Seule l'écriture change : ni la valeur, ni le fuseau, ni la précision. Restent en ISO 8601 ce qu'un programme relit : noms des fichiers d'export, instants notés dans l'affaire, texte indexé ; et le bodyfile, en secondes.", "“Date format”: the order of day, month and year and their separators, in the whole interface (list, properties, filters, emails, web browsing, system analysis, log, exports, report). ISO 8601 (YYYY-MM-DD HH:MM:SS) by default; DD/MM/YYYY, DD-MM-YYYY, DD.MM.YYYY, DD:MM:YYYY, MM/DD/YYYY, YYYY/MM/DD; or “Custom…”, a pattern such as “dd:mm:yyyy hh:mm:ss” (English or French letters; MM is the month, or the minutes after HH or before SS). The six elements are required, the year in four digits. Date filters are entered in the same order (“15/03/2024 14:30”); year first is always read. Only the writing changes: neither the value, nor the time zone, nor the precision. What a program rereads stays in ISO 8601: export file names, instants noted in the case, indexed text; and the bodyfile, in seconds."),
                            tr!("Ressources : la mémoire maximale qu'OExplore peut occuper (sans limite par défaut ; « ¾ de la mémoire du poste » en propose une) et le nombre de fils par traitement (automatique : un de moins que de cœurs, pour que l'interface garde le sien, 8 au plus ; un seul est conseillé pour un disque mécanique lu en direct). La barre d'état montre la mémoire occupée, en orange à 90 % du maximum, en rouge au-delà.", "Resources: the maximum memory OExplore may use (no limit by default; “¾ of this computer's memory” offers one) and the number of threads per task (automatic: one fewer than the cores, so that the interface keeps its own, 8 at most; a single one is advised for a mechanical disk read directly). The status bar shows the memory used, in orange at 90% of the maximum, in red beyond."),
                            tr!("Au-delà de la mémoire maximale, le traitement en cours est arrêté, aucun autre ne se lance, et le journal le dit ; un fichier qu'il faudrait lire d'un coup et qui ne tient pas dans ce qui reste est dit illisible, avec la raison. C'est une limite qu'OExplore s'impose et vérifie : elle compte sa propre mémoire, pas celle de mpv ou de ffmpeg, ni le cache de fichiers du système.", "Beyond the maximum memory, the current task is stopped, no other starts, and the log says so; a file that would have to be read in one go and does not fit in what remains is called unreadable, with the reason. This is a limit OExplore imposes on itself and checks: it counts its own memory, not that of mpv or ffmpeg, nor the system's file cache."),
                            tr!("Traitements automatiques : les étapes que lance le menu Traitements > « Lancer les traitements automatiques », dans leur ordre ; ⬆ et ⬇ les déplacent, ✖ en retire une, « Ajouter à la fin » en ajoute une (la même peut revenir), « Rétablir l'ordre par défaut » remet l'ordre d'origine. Le survol d'une étape dit ce qu'elle fait en automatique.", "Automatic processing: the steps that the Processing menu > “Run automatic processing” starts, in their order; ⬆ and ⬇ move them, ✖ removes one, “Add at the end” adds one (the same may come back), “Restore the default order” puts back the original order. Hovering over a step says what it does in automatic mode."),
                            tr!("Fichiers temporaires : où OExplore crée ses dossiers de travail (index du contenu, copies ouvertes avec le logiciel par défaut). Par défaut, le dossier « OExplore-temporaire », à côté d'OExplore (à côté du paquet OExplore.app sous macOS, du fichier AppImage sous Linux) : une copie portable, lancée depuis un support d'outils, n'écrit rien dans le dossier temporaire du poste. Créé à la première utilisation, il est retiré à la fermeture s'il est vide. S'il n'est pas utilisable (support protégé en écriture, dossier réservé, dossier d'un autre compte, refus de la garde), le dossier temporaire du système le remplace, et le journal le dit. On peut aussi choisir le dossier temporaire du système, ou un autre dossier : celui-là n'est jamais remplacé, et s'il manque (support débranché), le traitement n'est pas lancé. « Essayer cet emplacement » le vérifie sans rien y laisser.", "Temporary files: where OExplore creates its working folders (content index, copies opened with the default application). By default, the “OExplore-temporaire” folder, next to OExplore (next to the OExplore.app bundle on macOS, to the AppImage file on Linux): a portable copy, launched from a tools medium, writes nothing in the computer's temporary folder. Created on first use, it is removed on closing if it is empty. If it is not usable (write-protected medium, reserved folder, folder of another account, refusal by the guard), the system's temporary folder replaces it, and the log says so. You can also choose the system's temporary folder, or another folder: that one is never replaced, and if it is missing (medium unplugged), the task is not started. “Try this location” checks it without leaving anything there."),
                            tr!("Les dossiers de travail sont réservés au compte d'OExplore : sous Windows, ils reçoivent leurs propres droits (ce compte et le système seulement) ; sous Linux et macOS, ils sont en 0700, et ni le dossier des fichiers temporaires ni ceux qui le contiennent ne doivent permettre à un autre compte d'y défaire ce qu'OExplore crée (sinon il n'est pas employé). Un changement vaut pour les dossiers de travail créés ensuite.", "The working folders are reserved for OExplore's account: on Windows, they receive their own permissions (this account and the system only); on Linux and macOS, they are 0700, and neither the temporary files folder nor those containing it may allow another account to undo there what OExplore creates (otherwise it is not used). A change applies to the working folders created afterwards."),
                            tr!("Ces paramètres sont retrouvés au lancement suivant.", "These preferences are restored at the next launch."),
                        ],
                    );
                    section(
                        ui,
                        tr!("Export et traçabilité", "Export and traceability"),
                        &[
                            tr!("Menu Fichier > « Exporter les éléments sélectionnés… » (aussi « Exporter… » du clic droit dans la liste et l'arborescence, et du panneau Propriétés) : les fichiers et dossiers sélectionnés dans l'onglet actif sont copiés vers un dossier du poste ; un dossier l'est avec tout son contenu, sous-dossiers compris. Une fenêtre demande le dossier de destination (bouton « Parcourir… », ou chemin collé) et propose « Exporter avec l'arborescence » : cochée, chaque élément est copié à son emplacement d'origine, recréé sous le dossier de destination (un dossier par partition, puis le chemin dans la preuve), dossiers exportés recréés même vides ; décochée, tous les fichiers vont directement dans le dossier de destination, sans leurs dossiers. Les objets enfants déjà extraits d'un conteneur ne sont exportés que si la case « Avec les objets enfants des conteneurs » est cochée (cochée d'office par « Exporter avec les objets enfants… » du clic droit) ; avec l'arborescence, ils vont dans un dossier voisin du conteneur, « nom (objets enfants) ». Le dossier choisi et l'arborescence sont gardés pour l'export suivant. Rien n'est jamais écrasé : un nom déjà pris reçoit un numéro en tête (« 1_rapport.docx »), et deux dossiers différents qui tomberaient au même endroit ne sont pas fusionnés. Le CSV de l'export a une ligne par fichier (et par dossier recréé), avec les colonnes affichées dans la liste de l'onglet, dans leur ordre (dates écrites en entier, taille en octets), et, si Réglages > Paramètres > Export le demande (oui par défaut), une dernière colonne « SHA-256 du fichier exporté », calculée pendant la copie. La fiche d'export (version d'OExplore, preuve et empreintes de l'image, sélection, disposition, dossiers recréés, colonnes, SHA-256 du CSV) détaille les copies incomplètes (secteur illisible), les échecs et les copies renommées. Tous deux portent la date de l'export dans leur nom.", "File menu > “Export selected items…” (also “Export…” from the right-click in the list and the tree, and from the Properties panel): the files and folders selected in the active tab are copied to a folder of this computer; a folder is copied with all its content, subfolders included. A window asks for the destination folder (“Browse…” button, or pasted path) and offers “Export with the tree structure”: checked, each item is copied to its original location, recreated under the destination folder (one folder per partition, then the path in the evidence), exported folders recreated even if empty; unchecked, all files go directly into the destination folder, without their folders. Child objects already extracted from a container are only exported if the “With the containers' child objects” box is checked (checked automatically by “Export with child objects…” from the right-click); with the tree structure, they go into a folder next to the container, “name (child objects)”. The chosen folder and the tree structure are kept for the next export. Nothing is ever overwritten: a name already taken receives a number in front (“1_report.docx”), and two different folders that would fall in the same place are not merged. The export CSV has one row per file (and per recreated folder), with the columns shown in the tab's list, in their order (dates written in full, size in bytes), and, if Settings > Preferences > Export asks for it (yes by default), a last column “SHA-256 of the exported file”, computed during the copy. The export sheet (OExplore version, evidence and image hashes, selection, layout, recreated folders, columns, SHA-256 of the CSV) details incomplete copies (unreadable sector), failures and renamed copies. Both bear the export date in their name."),
                            tr!("« Ouvrir avec le logiciel par défaut » (clic droit sur un fichier, ou panneau Propriétés) copie le fichier hors de la preuve, en lecture seule et jamais exécutable, dans un dossier de travail du dossier des fichiers temporaires, effacé à la fermeture d'OExplore, puis le confie au système, qui l'ouvre avec le logiciel associé à son extension. Le chemin de la copie et son SHA-256 sont notés au journal de la session. Ce logiciel n'est pas confiné comme les lecteurs d'OExplore : un programme, un script, un raccourci, un installateur ou une image disque demande d'abord confirmation. Sous Windows, la copie est marquée « venue d'Internet » : Office l'ouvre en mode protégé, macros bloquées.", "“Open with the default application” (right-click on a file, or Properties panel) copies the file out of the evidence, read-only and never executable, into a working folder of the temporary files folder, erased when OExplore closes, then hands it to the system, which opens it with the application associated with its extension. The path of the copy and its SHA-256 are noted in the session log. This application is not confined like OExplore's viewers: a program, a script, a shortcut, an installer or a disk image first asks for confirmation. On Windows, the copy is marked “from the Internet”: Office opens it in protected mode, macros blocked."),
                            tr!("Le journal de la session (menu Affichage) note chaque opération, à l'heure du fuseau et au format choisis dans Réglages > Paramètres > Horodatage (en UTC par défaut), décalage indiqué : ouvertures, traitements et leurs bilans, exports et leurs empreintes, refus d'écriture, anomalies. Il sert pendant l'utilisation : il n'est pas enregistré, ni au fil de l'eau, ni à la demande, et disparaît à la fermeture d'OExplore. Ce qui doit rester se garde dans l'affaire, le rapport d'examen et les fiches d'export, qui portent leur date, la version d'OExplore et leurs empreintes.", "The session log (View menu) notes each operation, in the time zone and format chosen in Settings > Preferences > Timestamps (UTC by default), offset indicated: openings, tasks and their summaries, exports and their hashes, write refusals, anomalies. It serves during use: it is not saved, neither as it goes nor on request, and disappears when OExplore closes. What must remain is kept in the case, the examination report and the export sheets, which bear their date, the OExplore version and their hashes."),
                            tr!("Exporter la liste des éléments sélectionnés (menu Fichier, ou clic droit sur une sélection) : CSV des fichiers et dossiers sélectionnés dans l'onglet actif, un dossier suivi de tout son contenu (sans les objets enfants des conteneurs), sans rien copier, avec exactement les colonnes affichées dans la liste de l'onglet, dans leur ordre (dates écrites en entier, taille en octets) : cinq colonnes affichées, cinq colonnes au CSV. Si Réglages > Paramètres > Export demande l'empreinte (oui par défaut), une dernière colonne « SHA-256 calculé à l'export » s'y ajoute : chaque fichier est lu dans la preuve pendant l'écriture de la liste (une empreinte incomplète ou un fichier illisible y est dit, et au journal). Ou bodyfile pour mactime (The Sleuth Kit) : une date à l'heure locale du poste d'origine (FAT, exFAT, ZIP) y est écrite 0, car mactime la prendrait pour de l'UTC ; le bodyfile est toujours en secondes UTC, quel que soit le fuseau appliqué. Dans tout CSV, une cellule qui commencerait par = + - @ est neutralisée, pour qu'un nom de fichier piégé ne devienne pas une formule dans un tableur.", "Export the list of selected items (File menu, or right-click on a selection): CSV of the files and folders selected in the active tab, a folder followed by all its content (without the containers' child objects), without copying anything, with exactly the columns shown in the tab's list, in their order (dates written in full, size in bytes): five columns shown, five columns in the CSV. If Settings > Preferences > Export asks for the hash (yes by default), a last column “SHA-256 computed at export” is added: each file is read in the evidence while the list is written (an incomplete hash or an unreadable file is stated there, and in the log). Or bodyfile for mactime (The Sleuth Kit): a date in the local time of the original computer (FAT, exFAT, ZIP) is written 0 there, because mactime would take it for UTC; the bodyfile is always in UTC seconds, whatever time zone is applied. In any CSV, a cell that would start with = + - @ is neutralized, so that a booby-trapped file name does not become a formula in a spreadsheet."),
                            tr!("Balises : clic droit > « Baliser » pose une nouvelle balise ou l'une des balises déjà créées sur un ou plusieurs éléments, fichiers ou dossiers (dans la liste, les vignettes ou l'arborescence ; un dossier balisé l'est lui-même, pas son contenu) ; Ctrl+1 à Ctrl+9 posent les neuf premières balises sur la sélection. Un élément peut porter plusieurs balises : en poser une s'ajoute à celles qu'il porte ; dans le menu « Baliser », une balise que portent déjà tous les éléments visés est cochée (✔), et la choisir la leur retire. Chaque balise apparaît dans le filtre du panneau de gauche, avec son nombre d'éléments : cochez-en une ou plusieurs pour ne garder que les éléments qui portent l'une d'elles, mettez-en à « - » pour écarter leurs éléments. La case « Éléments balisés » cochée garde tous les éléments balisés ; à « - », les éléments sans balise (ce qui reste à examiner) : elle décoche alors les balises cochées, et cocher une balise la vide. Les balises sont gardées avec l'affaire ; elles n'ont pas de commentaire.", "Tags: right-click > “Tag” applies a new tag or one of the tags already created to one or more items, files or folders (in the list, the thumbnails or the tree; a tagged folder is tagged itself, not its content); Ctrl+1 to Ctrl+9 apply the first nine tags to the selection. An item can bear several tags: applying one adds it to those it bears; in the “Tag” menu, a tag that all the targeted items already bear is checked (✔), and choosing it removes it from them. Each tag appears in the left panel's filter, with its number of items: check one or more to keep only the items that bear one of them, set some to “-” to set their items aside. The “Tagged items” box checked keeps all tagged items; at “-”, the items without a tag (what remains to be examined): it then unchecks the checked tags, and checking a tag empties it. Tags are kept with the case; they have no comment."),
                            tr!("Menu Balises > « Ajouter une balise… » : crée une balise, et la pose si vous le voulez sur les éléments sélectionnés de l'onglet actif, fichiers ou dossiers. Sans sélection, la balise est seulement créée, prête à être posée. « Gérer les balises… » liste toutes les balises avec leur nombre d'éléments et leur raccourci : « Afficher » ouvre leurs éléments dans un onglet ; « Poser sur la sélection » et « Retirer de la sélection » agissent sur les éléments sélectionnés de l'onglet actif ; « Renommer… » change le nom sur tous les éléments (vers un nom existant, les deux balises sont réunies) ; « Supprimer… » retire la balise de tous les éléments. Une balise reste listée, même sans élément, jusqu'à sa suppression ; la liste des balises est enregistrée avec l'affaire. Chaque changement est noté au journal de la session.", "Tags menu > “Add a tag…”: creates a tag, and applies it if you wish to the selected items of the active tab, files or folders. Without a selection, the tag is only created, ready to be applied. “Manage tags…” lists all tags with their number of items and their shortcut: “Show” opens their items in a tab; “Apply to the selection” and “Remove from the selection” act on the selected items of the active tab; “Rename…” changes the name on all items (to an existing name, the two tags are merged); “Delete…” removes the tag from all items. A tag stays listed, even without items, until it is deleted; the list of tags is saved with the case. Each change is noted in the session log."),
                            tr!("Menu Analyse : une ligne par sorte de traitement (analyse de l'OS, éléments de navigation web, objets enfants), avec l'horodatage de son lancement (UTC). Un clic rouvre l'onglet du résultat déjà calculé, sans rien relancer. Un nouveau lancement de la même sorte remplace le précédent : seul le dernier est gardé.", "Analysis menu: one line per kind of task (OS analysis, web browsing artifacts, child objects), with the timestamp of its launch (UTC). A click reopens the tab of the result already computed, without restarting anything. A new run of the same kind replaces the previous one: only the last one is kept."),
                            tr!("Enregistrer l'affaire (menu Fichier) : un fichier JSON, à l'endroit choisi, qui garde le dernier traitement de chaque catégorie (quand, sur quoi, avec quels réglages, terminé ou non) et ses résultats : empreintes des fichiers et de l'image (avec la vérification d'intégrité AFF4), vérification des signatures, entropie, balises, fichiers carvés (position, taille, fiabilité), conteneurs dont les objets enfants ont été extraits, éléments de navigation web (les plus récents de chaque fichier de navigateur), analyses du système, indexation du contenu (ce qu'elle a fait de chaque fichier ; l'index lui-même, texte extrait compris, est rangé dans un dossier à côté du fichier d'affaire, « <affaire> (texte indexé) », et rechargé avec elle). Un résultat recalculé remplace l'ancien : rien n'est gardé en double. Le fichier est écrit à côté puis renommé : une affaire déjà enregistrée au même endroit reste intacte si l'écriture échoue. Son SHA-256 est noté au journal de la session.", "Save the case (File menu): a JSON file, at the chosen location, which keeps the last task of each category (when, on what, with which settings, finished or not) and its results: file and image hashes (with the AFF4 integrity verification), signature verification, entropy, tags, carved files (position, size, reliability), containers whose child objects were extracted, web browsing artifacts (the most recent of each browser file), system analyses, content indexing (what it did with each file; the index itself, extracted text included, is stored in a folder next to the case file, “<case> (texte indexé)”, and reloaded with it). A recomputed result replaces the old one: nothing is kept twice. The file is written alongside then renamed: a case already saved at the same location remains intact if the writing fails. Its SHA-256 is noted in the session log."),
                            tr!("Charger l'affaire (menu Fichier, rien ne doit être ouvert) : la preuve est rouverte, et cherchée auprès de l'examinateur si elle a changé de place. Son identité est contrôlée d'abord : une taille ou une empreinte stockée différente, et rien n'est rétabli. Ensuite, les fichiers carvés reviennent dans « $Carving » sans relire le support, les conteneurs sont réextraits (les objets enfants ne sont pas des données à part, mais une vue sur les octets de la preuve ; leur nombre est comparé à celui de l'enregistrement), les résultats retrouvent leurs éléments (par volume, chemin et référence MFT ou inode), et chaque analyse du système et chaque extraction des éléments de navigation web se rouvre dans un onglet. Les empreintes de l'image recalculées ensuite sont comparées à celles de l'affaire. Une affaire enregistrée avant que l'examinateur, le numéro de dossier et les commentaires de balise ne soient retirés se charge comme une autre : son examinateur et son dossier sont notés au journal, ses commentaires n'y sont pas repris (leur nombre est dit) ; ses balises reviennent.", "Load the case (File menu, nothing must be open): the evidence is reopened, and the examiner is asked where it is if it has moved. Its identity is checked first: a different size or stored hash, and nothing is restored. Then carved files come back into “$Carving” without rereading the medium, containers are re-extracted (child objects are not separate data, but a view on the bytes of the evidence; their number is compared with that of the save), results find their items again (by volume, path and MFT reference or inode), and each system analysis and each web browsing artifact extraction reopens in a tab. Image hashes recomputed afterwards are compared with those of the case. A case saved before the examiner, the case number and the tag comments were removed loads like any other: its examiner and its case number are noted in the log, its comments are not carried over (their number is stated); its tags come back."),
                            tr!("Résultats en attente : ceux d'un volume chiffré (LUKS, FileVault…) n'ont pas d'élément tant que le volume n'est pas déverrouillé ; conteneurs, objets enfants, rapports compris. Ils sont rattachés dès que l'élément réapparaît, et gardés en attendant dans l'affaire enregistrée. Les anciens dossiers d'examen (balises, empreintes) se chargent de la même façon ; leurs commentaires ne sont pas repris, et c'est dit.", "Pending results: those of an encrypted volume (LUKS, FileVault…) have no item as long as the volume is not unlocked; containers, child objects, reports included. They are attached as soon as the item reappears, and kept meanwhile in the saved case. Old examination folders (tags, hashes) load the same way; their comments are not carried over, and this is stated."),
                            tr!("Rapport d'examen (menu Fichier) : une fenêtre demande le n° de procédure et le n° de l'affaire (texte libre), le dossier où l'enregistrer (bouton « Parcourir… », ou chemin collé), le nom du rapport et son format, PDF ou HTML. Le rapport est un dossier de ce nom : il contient le rapport et un dossier « fichiers » où sont copiés les fichiers balisés, un sous-dossier par balise. Seuls les éléments balisés figurent au rapport, rangés par balise (ordre du menu Balises), puis, dans une même balise, par date de création, à défaut de modification, à défaut par ordre alphabétique du nom. Un élément qui porte plusieurs balises figure sous chacune, et son fichier est copié dans le sous-dossier de chacune. Chacun est présenté sur deux colonnes : à gauche l'image de son aperçu (celle du panneau Aperçu : l'image réduite, la première page d'un PDF, une ou plusieurs scènes d'une vidéo, une page dessinée d'après le texte ou le document), à droite son emplacement, état, type, taille, dates, référence, position, intégrité, copie et ses empreintes MD5, SHA-1 et SHA-256. Dans le PDF comme dans la page HTML, le titre de chaque fichier et le chemin de sa copie sont des liens qui ouvrent la copie avec le logiciel associé ; relatifs au dossier du rapport, ils restent valables si ce dossier est déplacé en entier (le lecteur demande en général confirmation ; les lecteurs de PDF intégrés à certains navigateurs ne suivent pas ces liens). Un programme, un script ou un document actif copié est signalé en rouge : l'ouvrir par son lien peut l'exécuter. En tête : procédure, affaire, date, version d'OExplore, et la preuve avec ses empreintes et leur vérification. Le PDF intègre ses polices (un caractère qu'elles ne dessinent pas y est écrit [U+XXXX], et c'est dit) ; la page HTML est autonome, sans script, tout texte venu de la preuve y est échappé. Le dossier du rapport ne doit pas exister : rien n'est écrasé. Le SHA-256 du rapport est noté au journal de la session.", "Examination report (File menu): a window asks for the procedure number and the case number (free text), the folder where to save it (“Browse…” button, or pasted path), the name of the report and its format, PDF or HTML. The report is a folder of that name: it contains the report and a “files” folder where the tagged files are copied, one subfolder per tag. Only tagged items appear in the report, grouped by tag (order of the Tags menu), then, within a tag, by creation date, failing that by modification date, failing that in alphabetical order of name. An item that bears several tags appears under each, and its file is copied into the subfolder of each. Each is presented in two columns: on the left the image of its preview (that of the Preview panel: the reduced image, the first page of a PDF, one or several scenes of a video, a page drawn from the text or the document), on the right its location, status, type, size, dates, reference, position, integrity, copy and its MD5, SHA-1 and SHA-256 hashes. In the PDF as in the HTML page, the title of each file and the path of its copy are links that open the copy with the associated application; relative to the report folder, they remain valid if that folder is moved as a whole (the viewer generally asks for confirmation; the PDF viewers built into some browsers do not follow these links). A copied program, script or active document is flagged in red: opening it through its link may run it. At the top: procedure, case, date, OExplore version, and the evidence with its hashes and their verification. The PDF embeds its fonts (a character they do not draw is written [U+XXXX] there, and this is stated); the HTML page is self-contained, without script, all text coming from the evidence is escaped there. The report folder must not exist: nothing is overwritten. The SHA-256 of the report is noted in the session log."),
                            tr!("La preuve n'est jamais modifiée : tout est ouvert en lecture seule.", "The evidence is never modified: everything is opened read-only."),
                            tr!("Aide > Langue : Français ou English, l'anglais par défaut. Le choix vaut aussitôt pour toute l'interface (menus, fenêtres, colonnes, manuel, journal) et pour ce qui est calculé ensuite (analyses, rapports, exports), et il est gardé d'un lancement à l'autre. Ce qui est déjà écrit ou calculé (lignes du journal, résultats d'une analyse, détails relevés à l'ouverture) garde la langue d'alors jusqu'à sa prochaine lecture. Les noms que OExplore donne aux éléments qu'il ajoute à l'arborescence ($Orphelins, $Non alloué, $Carving, $Instantanés, Pièces jointes…) restent en français dans les deux langues : ils font partie des chemins enregistrés dans les affaires, les exports et les rapports.", "Help > Language: Français or English, English by default. The choice applies at once to the whole interface (menus, windows, columns, manual, log) and to what is computed afterwards (analyses, reports, exports), and it is kept from one launch to the next. What is already written or computed (log lines, results of an analysis, details read on opening) keeps its former language until it is next read. The names OExplore gives to the items it adds to the tree ($Orphelins, $Non alloué, $Carving, $Instantanés, Pièces jointes…) stay in French in both languages: they are part of the paths saved in cases, exports and reports."),
                            tr!("D'un lancement à l'autre, OExplore garde seulement les colonnes de la liste, les paramètres du menu Réglages, le dernier dossier et le dernier format du rapport d'examen, le dernier dossier de destination des exports et le choix de l'arborescence, la langue de l'interface, et la position de sa fenêtre, dans le fichier app.ron de son dossier de données (~/.local/share/oexplore sous Linux, ~/Library/Application Support/OExplore sous macOS, %APPDATA%\\OExplore\\data sous Windows). Rien de la preuve n'y est écrit.", "From one launch to the next, OExplore only keeps the list columns, the Settings menu preferences, the last folder and format of the examination report, the last export destination folder and the tree structure choice, the interface language, and the position of its window, in the app.ron file of its data folder (~/.local/share/oexplore on Linux, ~/Library/Application Support/OExplore on macOS, %APPDATA%\\OExplore\\data on Windows). Nothing from the evidence is written there."),
                        ],
                    );
                });
            });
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
                            .on_hover_text(tr!("Ce qui manque se lit comme des zéros : l'empreinte de ce fichier ne prouve rien du fichier d'origine.", "What is missing reads as zeros: this file's hash proves nothing about the original file."));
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
                row(ui, "Type", if t.is_empty() { tr!("non reconnu", "not recognized").into() } else { format!("{t}{how}") });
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
        let arbre = if self.sh.ev.as_deref().is_some_and(tree::folder_opened) { tr!("Dossier ouvert et ses sous-dossiers", "Opened folder and its subfolders") } else { tr!("Image, partitions, volumes et dossiers", "Image, partitions, volumes and folders") };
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
                    ui.label(trf!("{} · {} · {} · lecture seule", "{} · {} · {} · read-only", ev.format.label(), fmt_size(ev.source.len()), ev.scheme.label()));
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
                let quoi = if self.sh.ev.as_deref().is_some_and(tree::folder_opened) { tr!("un dossier", "a folder") } else { tr!("une partition ou un dossier", "a partition or a folder") };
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
        self.expand_window(ctx);
        self.index_window(ctx);
        self.texte_window(ctx);
        self.crc_window_ui(ctx);
        self.unlock_window(ctx);
        self.passwords_window(ctx);
        self.tag_window(ctx);
        self.rapport_window(ctx);
        self.export_window(ctx);
        self.balise_windows(ctx);
        self.carve_window(ctx);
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
mod tests {
    use super::*;
    use crate::affaire::tests::{overwrite_file, plant_png, zip_stored};

    /// Image FAT d'essai, propre à chaque essai : un ZIP (un raccourci Internet
    /// et un ZIP imbriqué) à la place de /hasard.bin, et un PNG effacé dans
    /// l'espace libre, que seul le carving retrouve.
    fn image(tag: &str) -> PathBuf {
        use std::io::Read;
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
        let dir = std::env::temp_dir().join(format!("oexplore-auto-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fat.img");
        std::fs::write(&path, data).unwrap();
        let inner = zip_stored(&[("dedans.txt", b"objet imbrique")], None);
        let url = b"[InternetShortcut]\r\nURL=https://exemple.org/page\r\n";
        let lnk = lnk_bytes("D:\\rapport.docx");
        let outer = zip_stored(&[("lisez.txt", b"bonjour"), ("Favoris/exemple.url", url), ("interne.zip", &inner), ("Bureau/rapport.lnk", &lnk)], Some(30_000));
        overwrite_file(&path, "/hasard.bin", &outer);
        plant_png(&path);
        path
    }

    /// Raccourci Windows minimal : sa cible, sur un volume fixe.
    fn lnk_bytes(target: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[4..20].copy_from_slice(&oexplore_engine::os::lnk::CLSID);
        b[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
        let vol: Vec<u8> = [17u32, 3, 0x1234_5678, 16].iter().flat_map(|x| x.to_le_bytes()).chain([0]).collect();
        let base: Vec<u8> = target.bytes().chain([0]).collect();
        let (base_off, suffix_off) = (0x1C + vol.len(), 0x1C + vol.len() + base.len());
        for x in [suffix_off + 1, 0x1C, 1, 0x1C, base_off, 0, suffix_off] {
            b.extend((x as u32).to_le_bytes());
        }
        b.extend(vol);
        b.extend(base);
        b.push(0);
        b
    }

    fn app() -> (App, egui::Context) {
        // App::new lance un service local dont le port, global, est la seule
        // destination permise aux outils confinés (Landlock) : pas pendant
        // qu'un autre essai s'en sert (`apercu_video_par_sa_vignette`, dont
        // ffprobe échouait quand un autre essai changeait le port).
        let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        app_sous_verrou()
    }

    /// `app()` pour un essai qui tient déjà le verrou des essais locaux.
    fn app_sous_verrou() -> (App, egui::Context) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, None);
        // Avertissement du premier lancement déjà lu : sa fenêtre modale
        // bloquerait les autres essais de l'interface. Il a son propre essai
        // (`avertissement_au_premier_lancement`).
        app.settings.avertissement = crate::settings::AVERTISSEMENT;
        (app, ctx)
    }

    /// Écran d'accueil : les boutons d'ouverture ont tous la même taille.
    #[test]
    fn accueil_boutons_de_meme_taille() {
        let (mut app, ctx) = app();
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))), ..Default::default() };
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.welcome(ui));
        });
        let mut tailles: Vec<(i32, i32)> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Rect(r) if r.rect.width() < 1000.0 && r.rect.height() < 60.0 => Some((r.rect.width().round() as i32, r.rect.height().round() as i32)),
                _ => None,
            })
            .collect();
        tailles.sort_unstable();
        tailles.dedup();
        assert_eq!(tailles.len(), 1, "cadres des boutons : {tailles:?}");
        let boutons = out.shapes.iter().filter(|c| matches!(&c.shape, egui::Shape::Rect(r) if r.rect.width().round() as i32 == tailles[0].0)).count();
        assert_eq!(boutons, 5, "les cinq boutons");
    }

    /// La boucle de l'application, sans dessin, jusqu'à `done` ; un seul traitement à la fois, à chaque tour.
    fn run_until(app: &mut App, ctx: &egui::Context, what: &str, done: impl Fn(&App) -> bool) {
        let start = std::time::Instant::now();
        while !done(app) {
            assert!(start.elapsed().as_secs() < 180, "{what} : trop long ; journal : {:#?}", app.log);
            app.receive(ctx);
            app.pump_auto();
            let running: Vec<String> = app.jobs.iter().filter(|j| j.kind.exclusive()).map(|j| j.label()).collect();
            assert!(running.len() <= 1, "{what} : plusieurs traitements en même temps : {running:?}");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn opened(tag: &str) -> (App, egui::Context) {
        let (mut app, ctx) = app();
        app.open_now(image(tag), false);
        run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
        (app, ctx)
    }

    fn lines(app: &App, prefix: &str) -> Vec<String> {
        app.log.iter().map(|l| l.1.clone()).filter(|l| l.starts_with(prefix)).collect()
    }

    /// Archives 7z chiffrées (AES-256) et ZIP mêlant entrée en clair et entrée
    /// chiffrée (ZipCrypto), mot de passe « secret », dans un dossier ouvert en
    /// mode logique : extraites sans mot de passe, elles sont signalées ; le mot
    /// de passe donné, celle à la liste chiffrée est rouverte et celles au
    /// contenu chiffré reconnues lisibles (par une entrée chiffrée, pas par
    /// l'entrée en clair), leurs fichiers identifiés de nouveau. Le mot de passe
    /// n'apparaît jamais au journal.
    #[test]
    fn archives_chiffrees_et_mots_de_passe() {
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("oexplore-aes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(fixtures.join("chiffre-liste.7z"), dir.join("liste.7z")).unwrap();
        std::fs::copy(fixtures.join("chiffre-contenu.7z"), dir.join("contenu.7z")).unwrap();
        std::fs::copy(fixtures.join("zip-mixte.zip"), dir.join("mixte.zip")).unwrap();
        let (mut app, ctx) = app();
        app.open_now(dir.clone(), true);
        run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
        let key = |app: &App, p: &str| {
            let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
            (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).map(|i| (0u16, i))
        };
        let read = |app: &App, k: Key| {
            let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
            let mut buf = vec![0u8; vol.data_len(k.1) as usize];
            vol.read_node(k.1, 0, &mut buf).map(|n| buf[..n].to_vec())
        };
        let (liste, contenu, mixte) = (key(&app, "/liste.7z").unwrap(), key(&app, "/contenu.7z").unwrap(), key(&app, "/mixte.zip").unwrap());
        app.start_expand(vec![liste, contenu, mixte], true, false, None, "essai".into());
        run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty() && !a.archives_scellees.is_empty());
        assert_eq!(app.archives_verrouillees, BTreeSet::from([liste]));
        assert_eq!(app.archives_scellees, BTreeSet::from([contenu, mixte]));
        assert!(lines(&app, "Archives chiffrées qu'aucun mot de passe connu n'ouvre : 1 dont la liste des fichiers est chiffrée, 2 au contenu chiffré").len() == 1, "{:#?}", app.log);
        let notes = key(&app, "/contenu.7z/notes.txt").expect("inventoriée sans mot de passe");
        assert!(read(&app, notes).is_err());
        let (clair, secret) = (key(&app, "/mixte.zip/lisezmoi.txt").unwrap(), key(&app, "/mixte.zip/secret.txt").unwrap());
        assert_eq!(read(&app, clair).unwrap(), b"Archive remise par le temoin.\n");
        assert!(read(&app, secret).is_err());

        // Un mauvais mot de passe : rien ne s'ouvre.
        app.add_password("faux");
        run_until(&mut app, &ctx, "premier essai", |a| a.jobs.is_empty() && lines(a, "Objets enfants : ").len() >= 2);
        assert_eq!(app.archives_verrouillees, BTreeSet::from([liste]));
        assert!(read(&app, notes).is_err());
        // Le bon : la liste se rouvre, le contenu se lit, les fichiers sont identifiés de nouveau.
        app.add_password("secret");
        run_until(&mut app, &ctx, "second essai", |a| a.jobs.is_empty() && a.archives_verrouillees.is_empty() && a.archives_scellees.is_empty());
        run_until(&mut app, &ctx, "identification", |a| a.jobs.is_empty());
        let texte = b"Compte rendu d'audition, 3 mars.\n".repeat(4);
        assert_eq!(read(&app, notes).unwrap(), texte);
        assert_eq!(read(&app, key(&app, "/liste.7z/notes.txt").expect("liste rouverte")).unwrap(), texte);
        assert_eq!(read(&app, secret).unwrap(), b"Le code du coffre est 4512.\n");
        assert!(lines(&app, "Archives chiffrées : 2 archive(s) au contenu chiffré désormais lisible(s)").len() == 1, "{:#?}", app.log);
        // Déjà connu : rien de plus au journal.
        let before = app.log.len();
        app.add_password("secret");
        assert_eq!(app.log.len(), before);
        assert_eq!(app.passwords_window.message.as_deref(), Some("Déjà dans la liste."));
        // Le journal ne montre que des numéros.
        assert!(lines(&app, "Archives chiffrées : mot de passe n°2 ajouté").len() == 1);
        assert!(!app.log.iter().any(|l| l.1.contains("secret") || l.1.contains("faux")), "{:#?}", app.log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Une date de modification d'un fichier de l'image FAT d'essai : écrite à
    /// l'heure locale, sans fuseau.
    fn date_fat(app: &App) -> (oexplore_engine::catalog::Stamp, oexplore_engine::catalog::TimeBasis, u8) {
        let ev = app.sh.ev.as_ref().unwrap();
        let n = ev.volumes[0].catalog.nodes.iter().find(|n| !n.is_dir && n.stamp(1).is_some()).expect("un fichier daté");
        (n.stamp(1).unwrap(), n.basis, n.precision)
    }

    /// Onglet Horodatage : le fuseau n'est appliqué à l'ouverture que si la case
    /// est cochée ; la preuve ouverte suit alors le réglage ; il se pose et se
    /// retire à la main ; un nom inconnu est refusé ; tout est noté au journal ;
    /// et les heures locales de FAT, que ce système écrit sans fuseau, restent
    /// telles qu'écrites : le fuseau ne s'y applique pas.
    #[test]
    fn journal_suit_le_fuseau_choisi() {
        let paris = Fuseau::Iana("Europe/Paris".into());
        let (mut app, _ctx) = app();
        app.sync_fuseau();
        // Par défaut : UTC, sans décalage ; aucune ligne pour le premier réglage vu.
        assert_eq!(app.journal_horloge.entete(), "UTC");
        assert!(lines(&app, "Journal : ").is_empty());
        // Le fuseau choisi, sans preuve ouverte ni case cochée : le journal le suit.
        app.settings.fuseau = paris.clone();
        app.sync_fuseau();
        assert_eq!(app.journal_horloge.fuseau(), Some(&paris));
        assert_eq!(app.journal_horloge.entete(), "Europe/Paris");
        assert!(app.fuseau_preuve.is_none());
        let note = lines(&app, "Journal : ");
        assert!(note.len() == 1 && note[0].contains("Europe/Paris") && note[0].contains("décalage"), "{note:?}");
        // 15 mars 2024 à 14:30:07 UTC : 15:30:07 à Paris.
        assert_eq!(app.journal_horloge.instant(1_710_513_007), format!("{} +01:00", app.journal_horloge.format().ecrire(1_710_513_007 + 3600)));
        // Le même fuseau revu : rien de plus ; la case seule : rien non plus.
        app.sync_fuseau();
        app.settings.fuseau_auto = true;
        app.sync_fuseau();
        assert_eq!(lines(&app, "Journal : ").len(), 1);
        // Retour à l'UTC.
        app.settings.fuseau = Fuseau::default();
        app.sync_fuseau();
        assert_eq!(app.journal_horloge.entete(), "UTC");
        assert!(lines(&app, "Journal : ").last().is_some_and(|l| l.contains("en UTC, sans décalage")));
    }

    #[test]
    fn fuseau_applique_a_chaque_preuve() {
        let paris = Fuseau::Iana("Europe/Paris".into());
        let ny = Fuseau::Iana("America/New_York".into());
        // Case décochée (par défaut) : la preuve s'ouvre sans fuseau.
        let (mut app, ctx) = opened("fuseau");
        app.sync_fuseau();
        assert!(!app.settings.fuseau_auto);
        assert!(app.fuseau_preuve.is_none());
        let (st, basis, precision) = date_fat(&app);
        assert_eq!(basis, oexplore_engine::catalog::TimeBasis::Local);
        assert!(app.sh.horloge.full(st, precision, basis).contains("fuseau inconnu"));

        // À la main : Paris, dates à l'heure de Paris (réglage par défaut).
        app.settings.fuseau = paris.clone();
        app.sync_fuseau();
        assert!(app.fuseau_preuve.is_none(), "case décochée : le choix seul ne change rien à la preuve");
        app.set_fuseau(Some(paris.clone()), Origine::Manuel);
        assert_eq!(app.fuseau_preuve, Some((paris.clone(), Origine::Manuel)));
        assert_eq!(app.sh.horloge.fuseau(), Some(&paris));
        // FAT : l'heure locale telle qu'écrite, sans conversion ni décalage.
        let texte = app.sh.horloge.full(st, precision, basis);
        assert!(texte.contains("(heure locale du poste d'origine, telle qu'écrite : ce format n'enregistre pas de fuseau"), "{texte}");
        assert!(!texte.contains("UTC") && !texte.contains("+01:00") && !texte.contains("+02:00"), "{texte}");
        assert_eq!(app.sh.horloge.short(st.secs, basis), format!("{} (local)", oexplore_engine::catalog::fmt_time(st.secs)));
        assert!(dates_note(basis, precision, &app.sh.horloge).contains("le fuseau Europe/Paris de la preuve ne s'y applique pas"));
        // La feuille du volume le dit.
        let ev = app.sh.ev.clone().unwrap();
        let sheet = app.place_sheet(&ev, placeview::Place::Volume(0));
        let row = sheet.sections.iter().flat_map(|s| &s.rows).find(|r| r.0 == "Dates de ce volume").expect("ligne « Dates de ce volume »");
        assert!(row.1.contains("heures locales sans fuseau") && row.1.contains("le fuseau ne s'y applique pas"), "{}", row.1);
        assert!(lines(&app, "Fuseau horaire de ").iter().any(|l| l.contains(": Europe/Paris, appliqué depuis l'onglet Horodatage (base IANA")));

        // Case cochée : la preuve ouverte reçoit le fuseau choisi, et le suit.
        app.settings.fuseau = ny.clone();
        app.sync_fuseau();
        assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&paris), "case décochée : la preuve garde son fuseau");
        app.settings.fuseau_auto = true;
        app.sync_fuseau();
        assert_eq!(app.fuseau_preuve, Some((ny.clone(), Origine::Reglage)));
        assert!(app.log.last().unwrap().1.contains("America/New_York, appliqué automatiquement au changement du réglage, à la place de Europe/Paris"));

        // Un nom inconnu de la base : refusé, la preuve garde le sien.
        app.set_fuseau(Some(Fuseau::Iana("Mars/Olympus_Mons".into())), Origine::Manuel);
        assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&ny));
        assert!(app.log.last().unwrap().1.contains("inconnu de la base IANA intégrée"));

        // Retiré : dates en UTC, heures locales sans fuseau.
        app.set_fuseau(None, Origine::Manuel);
        assert!(app.sh.horloge.fuseau().is_none());
        assert!(app.log.last().unwrap().1.starts_with("Fuseau horaire America/New_York retiré de "));

        // Nouvelle preuve, case cochée : le fuseau choisi dès l'ouverture.
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
        app.open_now(image("fuseau-2"), false);
        assert!(app.fuseau_preuve.is_none(), "fermée : plus de fuseau");
        run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
        assert_eq!(app.fuseau_preuve, Some((ny.clone(), Origine::Ouverture)));
        assert_eq!(app.sh.horloge.fuseau(), Some(&ny));
        assert!(lines(&app, "Fuseau horaire de ").last().unwrap().contains("America/New_York, appliqué automatiquement à l'ouverture"));
    }

    /// Le fuseau de la preuve est enregistré avec l'affaire, et rétabli au
    /// chargement à la place de celui appliqué à l'ouverture.
    #[test]
    fn fuseau_enregistre_et_retabli_avec_l_affaire() {
        let paris = Fuseau::Iana("Europe/Paris".into());
        let (mut app, ctx) = opened("fuseau-affaire");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
        app.set_fuseau(Some(paris.clone()), Origine::Manuel);
        let path = app.sh.ev.as_ref().unwrap().path.clone();
        let snap = affaire::Snapshot {
            ev: app.sh.ev.clone().unwrap(),
            hashes: Vec::new(),
            tags: Vec::new(),
            tag_names: Vec::new(),
            idents: Vec::new(),
            entropy: Vec::new(),
            os: Vec::new(),
            browser: Vec::new(),
            image_hash: None,
            integrity: None,
            runs: affaire::Runs::default(),
            pending: affaire::Items::default(),
            contenu: Vec::new(),
            index: None,
            fuseau: app.fuseau_preuve.as_ref().map(|f| f.0.clone()),
        };
        let a = affaire::build(&snap, &std::sync::atomic::AtomicBool::new(false)).unwrap();
        let json = serde_json::to_vec(&a).unwrap();
        assert!(String::from_utf8_lossy(&json).contains(r#""horodatage":{"fuseau":{"iana":"Europe/Paris"},"base":""#));
        let a = affaire::parse(&json).unwrap();
        assert!(a.summary().contains("fuseau horaire Europe/Paris"));

        // Rouverte avec un autre fuseau appliqué automatiquement : celui de l'affaire l'emporte.
        // (Sans empreinte de l'image à l'ouverture : l'essai n'admet qu'un traitement à la fois.)
        app.settings.hash_on_open = false;
        app.close_image();
        app.settings.fuseau = Fuseau::Iana("Asia/Tokyo".into());
        app.settings.fuseau_auto = true;
        app.sync_fuseau();
        app.pending_affaire = Some(a);
        app.open_now(path, false);
        run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.fuseau_preuve.as_ref().is_some_and(|f| f.1 == Origine::Affaire));
        assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&paris));
        assert!(lines(&app, "Affaire : son fuseau remplace Asia/Tokyo").len() == 1, "{:#?}", app.log);

        // Une affaire d'avant cette version (sans fuseau) : la preuve garde celui de l'ouverture.
        let mut vieille = affaire::parse(&json).unwrap();
        vieille.horodatage = None;
        app.close_image();
        app.pending_affaire = Some(vieille);
        app.open_now(image("fuseau-affaire"), false);
        run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none());
        assert_eq!(app.fuseau_preuve, Some((Fuseau::Iana("Asia/Tokyo".into()), Origine::Ouverture)));
    }
    /// Une affaire d'avant la cinquante-huitième passe : son examinateur, son
    /// dossier et ses commentaires de balise sont dits au journal, pas repris ;
    /// la balise, elle, revient. Réenregistrée, l'affaire n'en garde rien.
    #[test]
    fn affaire_d_avant_examinateur_et_commentaires_dits() {
        let (mut app, ctx) = opened("affaire-commentaires");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
        let ev = app.sh.ev.clone().unwrap();
        let fichier = jobs::all_files(&ev)[0];
        app.pose_balise(vec![fichier], "photo");
        // Une seconde balise sur le même fichier : une seconde ligne dans l'affaire.
        app.pose_balise(vec![fichier], "à verser");
        let snapshot = |app: &App| affaire::Snapshot {
            ev: app.sh.ev.clone().unwrap(),
            hashes: Vec::new(),
            tags: app.sh.tags_affaire(),
            tag_names: app.sh.tag_names.iter().cloned().collect(),
            idents: Vec::new(),
            entropy: Vec::new(),
            os: Vec::new(),
            browser: Vec::new(),
            image_hash: None,
            integrity: None,
            runs: affaire::Runs::default(),
            pending: affaire::Items::default(),
            contenu: Vec::new(),
            index: None,
            fuseau: None,
        };
        let a = affaire::build(&snapshot(&app), &std::sync::atomic::AtomicBool::new(false)).unwrap();
        // Telle qu'une version d'avant l'aurait écrite.
        let mut v = serde_json::to_value(&a).unwrap();
        v["examinateur"] = "A. Martin".into();
        v["dossier"] = "2026/42".into();
        v["balises"][0]["commentaire"] = "vue de près".into();
        let a = affaire::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!((a.examinateur.as_str(), a.balises[0].commentaire.as_str()), ("A. Martin", "vue de près"));
        app.settings.hash_on_open = false;
        app.close_image();
        assert!(app.sh.tags.is_empty());
        app.affaire_read(0, std::env::temp_dir().join("affaire_d_avant.json"), Ok((Box::new(a), "0".repeat(64))));
        run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && !a.sh.tags.is_empty());
        assert_eq!(lines(&app, "Affaire enregistrée par « A. Martin », dossier « 2026/42 ».").len(), 1, "{:#?}", app.log);
        assert_eq!(lines(&app, "1 commentaire(s) de balise de cette affaire ne sont pas repris").len(), 1, "{:#?}", app.log);
        assert_eq!(app.sh.tags.get(&fichier), Some(&Balises::from(["photo".to_string(), "à verser".to_string()])), "les deux balises reviennent");
        let json = serde_json::to_string(&affaire::build(&snapshot(&app), &std::sync::atomic::AtomicBool::new(false)).unwrap()).unwrap();
        assert!(!json.contains("\"examinateur\"") && !json.contains("\"dossier\"") && !json.contains("\"commentaire\"") && !json.contains("Martin"), "{json}");
        assert!(json.contains("\"balise\":\"photo\"") && json.contains("\"balise\":\"à verser\""), "{json}");
    }

    /// Parcours complet dans l'application : extraction récursive, empreintes,
    /// balises sur les objets enfants, enregistrement, fermeture, chargement.
    /// Tout revient sur les mêmes objets enfants, sans avertissement. Pendant le
    /// chargement, enregistrer est refusé : l'affaire écrite n'aurait pas encore
    /// ses résultats, et remplacerait celle qui se charge.
    #[test]
    fn affaire_avec_objets_enfants_dans_l_application() {
        let (mut app, ctx) = opened("affaire-enfants");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
        let ev = app.sh.ev.clone().unwrap();
        let zip = (0u16, ev.volumes[0].catalog.find_path("/hasard.bin").unwrap());
        app.start_expand(vec![zip], true, true, None, "essai".into());
        run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty());
        let ev = app.sh.ev.clone().unwrap();
        let vol = ev.volumes[0].clone();
        let files = jobs::all_files(&ev);
        app.start_hashes(files.clone(), "toute l'image");
        run_until(&mut app, &ctx, "empreintes", |a| a.jobs.is_empty());
        let kids: Vec<Key> = (1..vol.catalog.nodes.len() as u32).filter(|&i| vol.node(i).flags & F_EMBEDDED != 0).map(|i| (0u16, i)).collect();
        assert!(kids.len() >= 5);
        for k in &kids {
            app.sh.tags.insert(*k, Balises::from([vol.catalog.path(k.1)]));
        }
        let hashes_before: HashMap<String, String> = app.sh.hashes.iter().map(|(k, h)| (vol.catalog.path(k.1), h.sha256.clone())).collect();
        let idents_before = app.sh.meta[0].iter().filter(|m| m.ident.is_some()).count();
        let dir = std::env::temp_dir().join(format!("oexplore-affaire-app-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("affaire.json");
        app.save_affaire_to(path.clone());
        run_until(&mut app, &ctx, "enregistrement", |a| a.jobs.is_empty());
        let saved = std::fs::read(&path).unwrap();
        let log_before = app.log.len();
        app.settings.hash_on_open = false;
        app.close_image();
        let job = app.new_job(JobKind::AffaireLoad, "Lecture de l'affaire");
        jobs::spawn_read_affaire(app.sh.bus.clone(), job, path.clone());
        // Preuve rouverte, rattachement en cours : enregistrer est refusé.
        run_until(&mut app, &ctx, "début du chargement", |a| a.affaire_job.is_some_and(|j| j.1));
        app.save_affaire_to(path.clone());
        assert!(lines(&app, "Enregistrement de l'affaire refusé : son chargement n'est pas fini").len() == 1, "{:#?}", app.log);
        assert!(!app.jobs.iter().any(|j| j.kind == JobKind::AffaireSave));
        run_until(&mut app, &ctx, "chargement", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && a.jobs.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), saved, "l'affaire chargée n'a pas été remplacée");
        let ev2 = app.sh.ev.clone().unwrap();
        let vol2 = &ev2.volumes[0];
        let hashes_after: HashMap<String, String> = app.sh.hashes.iter().map(|(k, h)| (vol2.catalog.path(k.1), h.sha256.clone())).collect();
        assert_eq!(hashes_after, hashes_before);
        let wrong = app.sh.tags.iter().filter(|(k, t)| *t != &Balises::from([vol2.catalog.path(k.1)])).count();
        assert_eq!((app.sh.tags.len(), wrong), (kids.len(), 0));
        assert_eq!(app.sh.meta[0].iter().filter(|m| m.ident.is_some()).count(), idents_before);
        assert!(app.affaire_pending.is_empty(), "{} en attente", app.affaire_pending.entries());
        assert!(!app.log[log_before..].iter().any(|l| l.1.contains("ATTENTION")), "{:#?}", &app.log[log_before..]);
        // Chargée, elle s'enregistre de nouveau.
        app.save_affaire_to(path.clone());
        run_until(&mut app, &ctx, "second enregistrement", |a| a.jobs.is_empty());
        assert!(lines(&app, "Affaire enregistrée : ").len() == 2, "{:#?}", app.log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Archive 7-Zip à la liste des fichiers chiffrée, extraite avec son mot de
    /// passe et enregistrée ; rechargée dans une session qui ne le connaît pas :
    /// elle est signalée, son extraction et les balises de ses objets enfants
    /// attendent ; le mot de passe donné, elle est rouverte et tout est rattaché.
    /// Un rattachement arrêté ne perd rien de ce qui attend.
    #[test]
    fn affaire_avec_archive_chiffree_rechargee_sans_mot_de_passe() {
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("oexplore-affaire-7z-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let preuve = dir.join("preuve");
        std::fs::create_dir_all(&preuve).unwrap();
        std::fs::copy(fixtures.join("chiffre-liste.7z"), preuve.join("liste.7z")).unwrap();
        let (mut app, ctx) = app();
        app.open_now(preuve.clone(), true);
        run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some() && a.jobs.is_empty());
        let archive = (0u16, app.sh.ev.as_ref().unwrap().volumes[0].catalog.find_path("/liste.7z").unwrap());
        app.add_password("secret");
        app.start_expand(vec![archive], true, false, None, "essai".into());
        run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty());
        let ev = app.sh.ev.clone().unwrap();
        let vol = ev.volumes[0].clone();
        let kids: Vec<Key> = vol.catalog.children(archive.1).iter().map(|&i| (0u16, i)).filter(|k| !vol.node(k.1).is_dir).collect();
        assert!(!kids.is_empty(), "{:#?}", app.log);
        for k in &kids {
            app.sh.tags.insert(*k, Balises::from([vol.catalog.path(k.1)]));
        }
        let path = dir.join("affaire.json");
        app.save_affaire_to(path.clone());
        run_until(&mut app, &ctx, "enregistrement", |a| a.jobs.is_empty());

        // Nouvelle session : aucun mot de passe connu.
        app.close_image();
        for (n, _) in app.sh.passwords.list() {
            app.sh.passwords.remove(n);
        }
        let log_before = app.log.len();
        // (Sans la fenêtre de mise en garde du mode logique, qui attendrait l'examinateur.)
        app.settings.warn_logical = false;
        let job = app.new_job(JobKind::AffaireLoad, "Lecture de l'affaire");
        jobs::spawn_read_affaire(app.sh.bus.clone(), job, path.clone());
        run_until(&mut app, &ctx, "chargement", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && a.jobs.is_empty());
        let journal: Vec<String> = app.log[log_before..].iter().map(|l| l.1.clone()).collect();
        assert!(journal.iter().any(|l| l.contains("ne se rouvre(nt) pas sans mot de passe")), "{journal:#?}");
        assert!(!journal.iter().any(|l| l.contains("même nombre d'objets enfants")), "{journal:#?}");
        assert_eq!(app.archives_verrouillees, BTreeSet::from([archive]));
        assert_eq!((app.affaire_pending.objets_enfants.len(), app.affaire_pending.balises.len()), (1, kids.len()));
        assert!(app.sh.tags.is_empty());

        // Un rattachement arrêté : ce qui attend reste.
        let waiting = app.affaire_pending.entries();
        let base = app.sh.ev.clone().unwrap();
        app.affaire_job = Some((9999, false));
        app.affaire_restored(9999, base, affaire::Restored { cancelled: true, ..Default::default() });
        assert_eq!(app.affaire_pending.entries(), waiting);
        assert!(lines(&app, "Rattachement des résultats de l'affaire en attente arrêté").len() == 1, "{:#?}", app.log);

        // Le mot de passe donné : l'archive est rouverte, les balises rattachées.
        // (Le rattachement part dès l'archive rouverte, pendant que ses objets enfants sont
        // identifiés : deux traitements à la fois, comme au chargement avec l'empreinte de l'image.)
        app.add_password("secret");
        let start = std::time::Instant::now();
        while !(app.jobs.is_empty() && app.affaire_job.is_none() && app.archives_verrouillees.is_empty() && app.affaire_pending.is_empty()) {
            assert!(start.elapsed().as_secs() < 180, "réouverture : trop long ; journal : {:#?}", app.log);
            app.receive(&ctx);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let ev2 = app.sh.ev.clone().unwrap();
        let wrong = app.sh.tags.iter().filter(|(k, t)| *t != &Balises::from([ev2.volumes[0].catalog.path(k.1)])).count();
        assert_eq!((app.sh.tags.len(), wrong), (kids.len(), 0));
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn traitements_automatiques_dans_l_ordre_par_defaut() {
        let (mut app, ctx) = opened("ordre");
        assert_eq!(app.settings.auto_steps, auto::default_steps());
        // Les empreintes de l'image partent à l'ouverture (réglage par défaut) : l'enchaînement attend leur fin.
        let hashing = app.running_treatment().is_some();
        app.start_auto(Scope::Image);
        assert!(app.auto.is_some());
        if hashing {
            assert!(app.auto.as_ref().unwrap().current().is_none(), "la première étape attend la fin du traitement en cours");
        }
        // Pendant l'enchaînement, rien d'autre ne se lance, même d'un menu contextuel.
        let files = jobs::all_files(app.sh.ev.as_ref().unwrap());
        assert_eq!(app.start_hashes(files, "essai"), Started::Refused);
        assert!(app.log.last().unwrap().1.contains("les traitements automatiques sont en cours"));
        run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());

        // Chaque étape dans l'ordre : 1, 2, 3, 4, 5, 3, 1, 2, 7, 6. Aucun système n'est installé sur cette
        // clé FAT : l'analyse du système a lieu quand même, deux fois (« Sans système reconnu »).
        let steps = lines(&app, "Traitements automatiques, étape ");
        let expected = [
            "étape 1 sur 10 (Analyser l'OS).",
            "étape 2 sur 10 (Extraire les éléments de navigation web).",
            "étape 3 sur 10 (Identifier les types par signature).",
            "étape 4 sur 10 (Récupérer par carving).",
            "étape 5 sur 10 (Extraire les objets enfants des conteneurs).",
            // Fichiers carvés et objets enfants sont identifiés dès leur ajout : rien à relire.
            "étape 6 sur 10 (Identifier les types par signature) : passée, tous les fichiers ont déjà leur type",
            "étape 7 sur 10 (Analyser l'OS).",
            "étape 8 sur 10 (Extraire les éléments de navigation web).",
            "étape 9 sur 10 (Indexer le contenu).",
            "étape 10 sur 10 (Détecter les fichiers chiffrés (entropie)).",
        ];
        assert_eq!(steps.len(), expected.len(), "{steps:#?}");
        for (got, want) in steps.iter().zip(expected) {
            assert!(got.contains(want), "{got} ≠ {want}");
        }
        let done = lines(&app, "Traitements automatiques terminés");
        assert_eq!(done.len(), 1, "{:#?}", app.log);
        assert!(done[0].contains("9 étape(s) faite(s), 1 passée(s), rien à faire sur 10"), "{}", done[0]);

        // Chaque étape a laissé son résultat, comme lancée à la main.
        for kind in [RunKind::Browser, RunKind::Signatures, RunKind::Carving, RunKind::Expand, RunKind::Entropy, RunKind::Index] {
            let run = app.runs.get(kind).unwrap_or_else(|| panic!("{} : pas de traitement noté", kind.label()));
            assert_eq!((run.etat.as_str(), run.portee.as_str()), (affaire::done(), if kind == RunKind::Carving { run.portee.as_str() } else { "toute l'image" }), "{}", kind.label());
        }
        // L'analyse du système aussi : le second passage remplace le premier, et voit ce que l'extraction a ajouté
        // (le raccourci tiré de l'archive).
        let run = app.runs.get(RunKind::Os).expect("analyse du système notée");
        assert_eq!(run.etat, affaire::done());
        assert!(run.portee.starts_with("Sans système reconnu — Partition 1"), "{}", run.portee);
        assert_eq!(app.os_reports.len(), 1);
        let report = &app.os_reports[0];
        assert_eq!((report.install.kind, report.title.as_str()), (oexplore_engine::os::OsKind::Aucun, "Artefacts hors installation"));
        assert!(report.sections.iter().any(|s| s.title == "Volumes examinés"));
        let links = report.sections.iter().find(|s| s.title == "Raccourcis (LNK)").expect("raccourci de l'archive lu");
        assert!(links.tables[0].rows.iter().any(|r| r.cells[3] == "D:\\rapport.docx"), "{:?}", links.tables[0].rows);
        assert_eq!(lines(&app, "Analyse du système terminée : Sans système reconnu — Partition 1").len(), 2, "{:#?}", app.log);
        assert!(app.dock.iter_all_tabs().any(|(_, t)| matches!(&t.target, Target::Os(r) if Arc::ptr_eq(r, report))), "son onglet est ouvert");
        let ev = app.sh.ev.clone().unwrap();
        let vol = &ev.volumes[0];
        let path_of = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p);
        assert!(path_of("/$Carving").is_some(), "le PNG effacé est retrouvé par le carving");
        let deep = path_of("/hasard.bin/interne.zip/dedans.txt").expect("ZIP imbriqué extrait");
        assert!(app.sh.meta((0, deep)).ident.is_some(), "objet enfant identifié");
        assert!(app.children_last.as_ref().is_some_and(|c| c.report.containers >= 2));
        // La seconde extraction des éléments de navigation web voit le raccourci tiré de l'archive.
        assert!(
            app.browser_reports.iter().flat_map(|r| &r.sources).flat_map(|s| &s.extract.entries).any(|e| e.url == "https://exemple.org/page"),
            "{:#?}",
            app.log
        );
        // Et tout est mesuré : l'entropie de chaque fichier.
        assert!(jobs::all_files(&ev).iter().filter(|&&k| vol.data_len(k.1) > 0).all(|&k| app.sh.meta(k).entropy.is_some()));
        // Et indexé : chaque fichier a sa couverture ; le texte de l'objet enfant imbriqué se retrouve.
        assert!(jobs::all_files(&ev).iter().all(|k| app.sh.contenu.couverture.contains_key(k)), "{:#?}", app.log);
        // Par mots, puis par expression régulière (tout le texte relu) : même réponse.
        for d in [crate::contenu::Demande::mots("IMBRIQUÉ"), crate::contenu::Demande::new(r"imbriqu\w\b", true)] {
            app.sh.contenu.demander(&d, &app.sh.bus);
            run_until(&mut app, &ctx, "recherche dans le contenu", |a| a.sh.contenu.reponse(&d).is_some());
            let r = app.sh.contenu.reponse(&d).unwrap();
            let crate::contenu::Reponse::Trouve { docs, .. } = &*r else { panic!("recherche {} refusée", d.decrire()) };
            assert_eq!(app.sh.contenu.occurrences((0, deep), docs), Some(1), "{}", d.decrire());
            let hits: Vec<Key> = app.sh.contenu.couverture.keys().copied().filter(|&k| app.sh.contenu.occurrences(k, docs).is_some()).collect();
            assert_eq!(hits, vec![(0, deep)], "{}", d.decrire());
        }
        // Fini : les traitements se lancent de nouveau.
        assert_ne!(app.start_hashes(jobs::all_files(&ev), "essai"), Started::Refused);
        // Le dossier de travail de l'index est effacé, comme à la fermeture de la preuve.
        app.sh.contenu.vider();
    }

    /// « Sur : la sélection » : rien de sélectionné dans la liste, c'est le
    /// dossier choisi dans le panneau de gauche ; un conteneur sélectionné
    /// compte avec ses objets enfants. Les traitements automatiques gardent la
    /// portée choisie au lancement et la revoient à chaque étape : les objets
    /// enfants extraits en cours de route y sont traités, rien hors d'elle ;
    /// le carving, qui balaie un volume entier, n'y est fait que si elle
    /// couvre un volume en entier.
    #[test]
    fn portee_des_traitements_et_de_la_selection() {
        let (mut app, ctx) = opened("portee");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
        let ev = app.sh.ev.clone().unwrap();
        let path_of = |app: &App, p: &str| {
            let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
            (0..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).map(|i| (0u16, i)).unwrap_or_else(|| panic!("{p} absent"))
        };
        let (dossier, lisez, zip) = (path_of(&app, "/DOSSIER"), path_of(&app, "/DOSSIER/lisez_moi.txt"), path_of(&app, "/hasard.bin"));

        // Dossier choisi dans l'arbre, rien de sélectionné dans la liste : la sélection, c'est lui.
        app.push_tab(Target::Dir(dossier.0, dossier.1));
        assert_eq!(app.scope_label(Scope::Selection), "la sélection : dossier « DOSSIER » du panneau de gauche");
        let (files, label) = app.scope(Scope::Selection);
        assert!(files.contains(&lisez) && !files.contains(&zip), "{files:?}");
        assert_eq!(label, "la sélection : dossier « DOSSIER » du panneau de gauche");
        assert_eq!(files, app.scope(Scope::Tab).0, "comme l'onglet");
        // Identification des types sur cette sélection : notée avec sa portée.
        app.start_idents_scope(Scope::Selection);
        run_until(&mut app, &ctx, "identification", |a| a.running_treatment().is_none());
        let run = app.runs.get(RunKind::Signatures).unwrap();
        assert_eq!((run.portee.as_str(), run.details.as_str()), (label.as_str(), format!("{} fichier(s)", files.len()).as_str()));
        assert!(app.sh.meta(lisez).ident.is_some() && app.sh.meta(zip).ident.is_none(), "rien hors de la portée");
        // Partition entière choisie dans l'arbre.
        app.push_tab(Target::Dir(0, ROOT));
        assert!(app.scope_label(Scope::Selection).ends_with(" entière, choisie dans le panneau de gauche"), "{}", app.scope_label(Scope::Selection));
        assert_eq!(app.emprise(Scope::Selection).0.volumes_entiers(&ev), [0]);
        // Onglet de résultat sans sélection : rien.
        app.push_tab(Target::Hits(Arc::new(HitSet { title: "essai".into(), items: vec![lisez], detail: HashMap::new(), hex_query: None })));
        assert!(app.scope(Scope::Selection).0.is_empty());
        assert_eq!(app.scope_label(Scope::Selection), "la sélection (aucun élément sélectionné)");

        // Le ZIP sélectionné dans la liste de la racine : traitements automatiques sur lui seul.
        app.push_tab(Target::Dir(0, ROOT));
        app.active_tab().unwrap().choisir(vec![zip]);
        assert_eq!(app.scope_label(Scope::Selection), "la sélection (1 élément(s))");
        app.settings.auto_steps = vec![Step::Signatures, Step::Expand, Step::Signatures, Step::Carving, Step::Os, Step::Index, Step::Entropy];
        app.start_auto(Scope::Selection);
        // Le choix est figé : changer la sélection ensuite n'y fait rien.
        app.active_tab().unwrap().choisir(vec![lisez]);
        run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
        assert_eq!(lines(&app, "Traitements automatiques lancés sur la sélection (1 élément(s)), 7 étape(s)").len(), 1, "{:#?}", app.log);
        let steps = lines(&app, "Traitements automatiques, étape ");
        let expected = [
            "étape 1 sur 7 (Identifier les types par signature).",
            "étape 2 sur 7 (Extraire les objets enfants des conteneurs).",
            "étape 3 sur 7 (Identifier les types par signature) : passée, tous les fichiers ont déjà leur type",
            "étape 4 sur 7 (Récupérer par carving) : passée, le carving balaie l'espace libre de volumes entiers, et la portée (la sélection (1 élément(s))) n'en couvre aucun en entier",
            "étape 5 sur 7 (Analyser l'OS) : passée, l'analyse du système lit des volumes entiers (registre, comptes, journaux, corbeilles), et la portée (la sélection (1 élément(s))) n'en couvre aucun en entier",
            "étape 6 sur 7 (Indexer le contenu).",
            "étape 7 sur 7 (Détecter les fichiers chiffrés (entropie)).",
        ];
        assert_eq!(steps.len(), expected.len(), "{steps:#?}");
        for (got, want) in steps.iter().zip(expected) {
            assert!(got.contains(want), "{got} ≠ {want}");
        }
        assert!(lines(&app, "Traitements automatiques terminés").iter().any(|l| l.contains("sur la sélection (1 élément(s))")));
        for kind in [RunKind::Expand, RunKind::Index, RunKind::Entropy] {
            assert_eq!(app.runs.get(kind).map(|r| r.portee.as_str()), Some("la sélection (1 élément(s))"), "{}", kind.label());
        }
        assert!(app.runs.get(RunKind::Carving).is_none(), "pas de carving pour un fichier");
        // Les objets enfants extraits en cours de route sont traités (le ZIP imbriqué compris) ; rien hors de la sélection.
        let deep = path_of(&app, "/hasard.bin/interne.zip/dedans.txt");
        let ev = app.sh.ev.clone().unwrap();
        for k in [zip, deep] {
            assert!(app.sh.contenu.couverture.contains_key(&k) && app.sh.meta(k).entropy.is_some(), "{}", ev.volumes[0].catalog.path(k.1));
        }
        assert!(!app.sh.contenu.couverture.contains_key(&lisez) && app.sh.meta(lisez).entropy.is_none(), "hors de la portée");

        // La partition entière, par l'onglet : le carving s'y fait, et l'analyse du système (sans système installé).
        app.settings.auto_steps = vec![Step::Carving, Step::Os];
        app.push_tab(Target::Dir(0, ROOT));
        app.start_auto(Scope::Tab);
        run_until(&mut app, &ctx, "carving", |a| a.auto.is_none());
        assert!(app.runs.get(RunKind::Carving).is_some_and(|r| r.etat == affaire::done()));
        assert!(app.runs.get(RunKind::Os).is_some_and(|r| r.etat == affaire::done()), "{:#?}", app.log);
        assert_eq!(app.os_reports.iter().map(|r| r.install.volumes.clone()).collect::<Vec<_>>(), [vec![0]]);
        let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
        assert!((1..vol.catalog.nodes.len() as u32).any(|i| vol.catalog.path(i) == "/$Carving"));
        app.sh.contenu.vider();
    }

    /// Les empreintes des fichiers et la détection des icônes, ajoutées à la
    /// liste des étapes : lancées sur la portée, puis passées quand elles
    /// reviennent, tout étant déjà fait. Les icônes examinées, la case
    /// « Icônes et logos » du filtre Type devient utilisable.
    #[test]
    fn traitements_automatiques_empreintes_et_icones() {
        let (mut app, ctx) = opened("empreintes-icones");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
        // Les images de cette clé ne sont que dans l'espace libre : le carving les retrouve d'abord.
        app.settings.auto_steps = vec![Step::Carving, Step::Hashes, Step::Icons, Step::Hashes, Step::Icons];
        assert!(!app.sh.icones_examinees());
        app.start_auto(Scope::Image);
        run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
        let steps = lines(&app, "Traitements automatiques, étape ");
        let expected = [
            "étape 1 sur 5 (Récupérer par carving).",
            "étape 2 sur 5 (Calculer les empreintes des fichiers).",
            "étape 3 sur 5 (Détecter les icônes et logos).",
            "étape 4 sur 5 (Calculer les empreintes des fichiers) : passée, empreintes des ",
            "étape 5 sur 5 (Détecter les icônes et logos) : passée, les ",
        ];
        assert_eq!(steps.len(), expected.len(), "{steps:#?}");
        for (got, want) in steps.iter().zip(expected) {
            assert!(got.contains(want), "{got} ≠ {want}");
        }
        assert!(lines(&app, "Traitements automatiques terminés")[0].contains("3 étape(s) faite(s), 2 passée(s), rien à faire sur 5"), "{:#?}", app.log);
        // Toutes les empreintes des fichiers, et chaque image examinée, avec son bilan au journal.
        let ev = app.sh.ev.clone().unwrap();
        let files = jobs::all_files(&ev);
        assert!(files.iter().all(|k| app.sh.hashes.contains_key(k)));
        let images: Vec<Key> = files.iter().copied().filter(|&k| app.sh.ident(k).category == Category::Image).collect();
        assert!(!images.is_empty() && images.iter().all(|&k| app.sh.meta(k).icon.is_some()));
        assert!(app.sh.icones_examinees());
        assert_eq!(lines(&app, "Détection des icônes : ").len(), 1, "{:#?}", app.log);
    }

    #[test]
    fn arreter_les_traitements_automatiques() {
        let (mut app, ctx) = opened("arret");
        app.settings.auto_steps = vec![Step::Signatures, Step::Carving, Step::Entropy];
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
        app.start_auto(Scope::Image);
        assert_eq!(app.auto.as_ref().and_then(|c| c.current()).map(|c| c.0), Some(0), "rien ne tourne : la première étape part aussitôt");
        app.stop_auto();
        assert!(app.auto.is_none());
        let stop = lines(&app, "Traitements automatiques arrêtés à la demande");
        assert!(stop.len() == 1 && stop[0].contains("non lancées : 2. Récupérer par carving ; 3. Détecter"), "{stop:?}");
        run_until(&mut app, &ctx, "arrêt", |a| a.jobs.is_empty());
        assert!(app.runs.get(RunKind::Carving).is_none() && app.runs.get(RunKind::Entropy).is_none(), "les étapes suivantes ne sont pas lancées");
    }

    /// « Analyser l'OS » à la main, sur une clé sans système installé : le
    /// menu propose « Sans système reconnu — … », et l'analyse a lieu, dans
    /// son onglet. La liste suit la preuve : une preuve remplacée (objets
    /// enfants extraits) la fait refaire.
    #[test]
    fn analyser_l_os_sans_systeme_a_la_main() {
        let (mut app, ctx) = opened("os-manuel");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
        let installs = app.os_installs();
        assert_eq!(installs.len(), 1, "{installs:?}");
        assert_eq!((installs[0].kind, installs[0].volumes.as_slice()), (oexplore_engine::os::OsKind::Aucun, [0usize].as_slice()));
        assert!(matches!(app.start_os(installs), Started::Job(_)));
        run_until(&mut app, &ctx, "analyse du système", |a| a.running_treatment().is_none() && !a.os_reports.is_empty());
        let r = app.os_reports[0].clone();
        assert_eq!(r.title, "Artefacts hors installation");
        assert!(r.sections.iter().any(|s| s.title == "Volumes examinés"));
        assert!(!r.sections.iter().any(|s| s.title == "Raccourcis (LNK)"), "le raccourci est encore dans l'archive");
        assert!(app.dock.iter_all_tabs().any(|(_, t)| matches!(&t.target, Target::Os(x) if Arc::ptr_eq(x, &r))), "son onglet est ouvert");
        let ev = app.sh.ev.clone().unwrap();
        let zip = (1..ev.volumes[0].catalog.nodes.len() as u32).find(|&i| ev.volumes[0].catalog.path(i) == "/hasard.bin").map(|i| (0u16, i)).unwrap();
        app.start_expand(vec![zip], true, false, None, "essai".into());
        run_until(&mut app, &ctx, "extraction", |a| a.running_treatment().is_none() && a.replacing().is_none() && !a.sh.ev.as_ref().is_some_and(|e| Arc::ptr_eq(e, &ev)));
        drop(ev);
        let installs = app.os_installs();
        assert!(matches!(app.start_os(installs), Started::Job(_)));
        run_until(&mut app, &ctx, "seconde analyse du système", |a| a.running_treatment().is_none() && a.os_reports.first().is_some_and(|x| !Arc::ptr_eq(x, &r)));
        let links = app.os_reports[0].sections.iter().find(|s| s.title == "Raccourcis (LNK)").expect("le raccourci extrait de l'archive est lu");
        assert_eq!(links.tables[0].rows[0].cells[3], "D:\\rapport.docx");
    }

    #[test]
    fn etape_arretee_ou_en_erreur() {
        let (mut app, _ctx) = app();
        // Arrêtée (bouton « Arrêter » de la barre d'état, ou mémoire) : l'enchaînement s'arrête.
        let job = app.new_job(JobKind::Idents, "Identification des types par signature");
        job.cancel.store(true, Ordering::Relaxed);
        let mut chain = Chain::new(vec![Step::Signatures, Step::Entropy], crate::journal::now_iso(), Emprise::Image, "toute l'image".into());
        chain.launched(job.id);
        app.auto = Some(chain);
        app.auto_job_done(job.id + 1000);
        assert!(app.auto.is_some(), "fin d'un autre traitement : ignorée");
        app.auto_job_done(job.id);
        assert!(app.auto.is_none());
        let last = &app.log.last().unwrap().1;
        assert!(last.starts_with("Traitements automatiques arrêtés : étape 1 sur 2") && last.contains("non lancées : 2. Détecter"), "{last}");
        // Interrompue par une erreur : la suivante partira quand même.
        let job = app.new_job(JobKind::Idents, "Identification des types par signature");
        job.failed.store(true, Ordering::Relaxed);
        let mut chain = Chain::new(vec![Step::Signatures, Step::Entropy], crate::journal::now_iso(), Emprise::Image, "toute l'image".into());
        chain.launched(job.id);
        app.auto = Some(chain);
        app.auto_job_done(job.id);
        assert_eq!(app.auto.as_ref().and_then(|c| c.due()), Some((1, Step::Entropy)));
        assert!(app.log.last().unwrap().1.contains("interrompue par une erreur ; les étapes suivantes sont lancées quand même"));
        // Aucune étape réglée : rien n'est lancé.
        app.auto = None;
        app.settings.auto_steps.clear();
        app.start_auto(Scope::Image);
        assert!(app.auto.is_none());
    }

    #[test]
    fn balises_du_menu() {
        let (mut app, ctx) = opened("balises");
        run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
        let files = jobs::all_files(app.sh.ev.as_ref().unwrap());
        let (a, b) = (files[0], files[1]);
        // Créée sans élément : listée, avec 0.
        app.manage_balise(ManageAction::Create("à verser".into()), Vec::new());
        assert_eq!(app.sh.balises(), vec![("à verser".to_string(), 0)]);
        // Posée (Ajouter une balise), puis sur deux éléments (Gérer, Ctrl+1).
        app.pose_balise(vec![a], " photo ");
        app.manage_balise(ManageAction::Pose("photo".into()), vec![a, b]);
        assert_eq!(app.sh.tags[&a], Balises::from(["photo".to_string()]));
        assert_eq!(app.sh.balises(), vec![("photo".to_string(), 2), ("à verser".to_string(), 0)]);
        // Une seconde balise sur le même élément : elle s'ajoute à la première.
        app.pose_balise(vec![a], "à verser");
        assert_eq!(app.sh.tags[&a], Balises::from(["photo".to_string(), "à verser".to_string()]));
        assert_eq!(app.sh.balises(), vec![("photo".to_string(), 2), ("à verser".to_string(), 1)]);
        // Afficher : un onglet avec ses éléments (les balises n'ont plus de commentaire à y montrer).
        app.manage_balise(ManageAction::Show("photo".into()), Vec::new());
        let shown = app.dock.iter_all_tabs().map(|(_, t)| t).find_map(|t| match &t.target {
            Target::Hits(h) => Some(h.clone()),
            _ => None,
        });
        let shown = shown.expect("onglet des éléments de la balise");
        assert_eq!((shown.title.as_str(), shown.items.len(), shown.detail.len()), ("Balise « photo » (2)", 2, 0));
        // Retirée de la sélection : l'autre balise de « a » reste ; « b » n'est plus annoté.
        app.manage_balise(ManageAction::Unpose("photo".into()), vec![a, b]);
        assert_eq!((app.sh.tags.get(&a), app.sh.tags.get(&b)), (Some(&Balises::from(["à verser".to_string()])), None));
        // Le menu « Baliser » retire une balise que portent tous les éléments visés.
        app.pose_balise(vec![a], "photo");
        app.sh.actions.push(Action::RetireBalise(vec![a], "à verser".into()));
        app.run_actions();
        assert_eq!(app.sh.tags.get(&a), Some(&Balises::from(["photo".to_string()])));
        assert!(app.log.last().unwrap().1.starts_with("Balise « à verser » retirée de 1 élément(s)"));
        // Renommée vers un nom existant : réunies.
        app.retire_balise(&[a], "photo");
        app.pose_balise(vec![b], "photo");
        app.manage_balise(ManageAction::Rename { from: "photo".into(), to: "à verser".into() }, Vec::new());
        assert_eq!(app.sh.balises(), vec![("à verser".to_string(), 1)]);
        assert!(app.log.last().unwrap().1.contains("réunie à la balise de ce nom"));
        // Enregistrée avec l'affaire, même sans élément.
        app.manage_balise(ManageAction::Create("plus tard".into()), Vec::new());
        app.manage_balise(ManageAction::Delete("à verser".into()), Vec::new());
        assert_eq!(app.sh.balises(), vec![("plus tard".to_string(), 0)]);
        assert!(!app.sh.tags.contains_key(&b));
        assert_eq!(app.runs.get(RunKind::Tags).map(|r| r.details.as_str()), Some("balise « à verser » supprimée"));
        // Fermée : plus rien.
        app.close_image();
        assert!(app.sh.balises().is_empty());
    }

    /// Panneau Aperçu : une vidéo apparaît par sa vignette, faite à la
    /// demande, jusqu'à la lecture ; sans vignette, par sa première image.
    /// Sauté si ffmpeg est absent.
    #[test]
    fn apercu_video_par_sa_vignette() {
        use crate::media::{Cover, VideoPlayer};
        let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("oexplore-apercu-video-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let made = std::process::Command::new("ffmpeg")
            .args(["-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=3", "-pix_fmt", "yuv420p"])
            .arg(dir.join("clip.mp4"))
            .status();
        if !made.is_ok_and(|s| s.success()) {
            eprintln!("ffmpeg absent : essai sauté");
            return;
        }
        crate::media::detect_ffmpeg();
        let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
        let vol = &ev.volumes[0];
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "clip.mp4").unwrap();
        let key = (0, id);
        let (mut app, ctx) = app_sous_verrou();
        app.sh.ev = Some(ev.clone());
        // Demandée au premier affichage, puis prête.
        assert!(matches!(app.video_cover(&ev, key), Cover::Pending));
        let start = std::time::Instant::now();
        let tex = loop {
            app.receive(&ctx);
            match app.video_cover(&ev, key) {
                Cover::Ready(tex, _) => break tex,
                Cover::Pending => {}
                Cover::None => panic!("vignette impossible"),
            }
            assert!(start.elapsed().as_secs() < 60, "vignette trop longue");
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // Pas de vignette pour ce qui n'est pas une vidéo : un dossier.
        assert!(matches!(app.video_cover(&ev, (0, oexplore_engine::catalog::ROOT)), Cover::None));
        // Le lecteur dessine la vignette tant que la lecture n'a pas commencé ; sans elle, la première image.
        let server = app.sh.media.clone().expect("service local");
        let url = server.publish(Arc::new(oexplore_engine::catalog::NodeSource { volume: vol.clone(), id }));
        let info = crate::media::probe(&url).expect("ffprobe ou ffmpeg");
        let poster = crate::media::frame_at(&url, 0.0, 960);
        assert!(poster.is_some());
        let mut player = VideoPlayer::new(server, url, info, poster, &ctx);
        let mut drawn = |cover: Cover| {
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| player.ui(ui, 1.0, cover));
            });
            let mut ids = Vec::new();
            let mut stack: Vec<egui::Shape> = out.shapes.into_iter().map(|c| c.shape).collect();
            while let Some(shape) = stack.pop() {
                match shape {
                    egui::Shape::Vec(v) => stack.extend(v),
                    s if s.texture_id() != egui::TextureId::default() => ids.push(s.texture_id()),
                    _ => {}
                }
            }
            ids
        };
        let with_cover = drawn(Cover::Ready(tex, egui::vec2(160.0, 120.0)));
        assert_eq!(with_cover, vec![tex]);
        let first_frame = drawn(Cover::None);
        assert_eq!(first_frame.len(), 1);
        assert_ne!(first_frame[0], tex);
        drop(player);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Textes dessinés par une image de l'interface, avec leur place.
    fn textes_dessines(out: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        let mut textes = Vec::new();
        let mut pile: Vec<egui::Shape> = out.shapes.iter().map(|c| c.shape.clone()).collect();
        while let Some(forme) = pile.pop() {
            match forme {
                egui::Shape::Vec(v) => pile.extend(v),
                egui::Shape::Text(t) => textes.push((t.galley.text().to_string(), t.galley.rect.translate(t.pos.to_vec2()))),
                _ => {}
            }
        }
        textes
    }

    /// Une image de l'application entière (`update`), avec ces événements.
    fn image_app(app: &mut App, ctx: &egui::Context, events: Vec<egui::Event>) -> Vec<(String, egui::Rect)> {
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1000.0))), events, ..Default::default() };
        let mut frame = eframe::Frame::_new_kittest();
        let out = ctx.run(input, |ctx| eframe::App::update(app, ctx, &mut frame));
        textes_dessines(&out)
    }

    /// Un clic (ou un survol seul) au centre du texte `quoi`, dessiné à l'image précédente.
    fn viser(textes: &[(String, egui::Rect)], quoi: &str, clic: bool) -> Vec<egui::Event> {
        // Le plus haut s'il y en a plusieurs : celui de la barre des menus.
        let (_, r) = textes
            .iter()
            .filter(|(t, _)| t == quoi)
            .min_by(|a, b| a.1.top().total_cmp(&b.1.top()))
            .unwrap_or_else(|| panic!("« {quoi} » absent : {:?}", textes.iter().map(|t| &t.0).collect::<Vec<_>>()));
        let pos = r.center();
        let mut events = vec![egui::Event::PointerMoved(pos)];
        if clic {
            for pressed in [true, false] {
                events.push(egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() });
            }
        }
        events
    }

    /// Avertissement de responsabilité au premier lancement : fenêtre modale,
    /// dans la langue choisie en tête. Dessous, les menus ne répondent pas ;
    /// Échap ne la ferme pas ; « J'ai compris » la ferme et le garde dans les
    /// réglages. Le texte reste dans la fenêtre « À propos ».
    #[test]
    fn avertissement_au_premier_lancement() {
        let (mut app, ctx) = app();
        app.settings.avertissement = 0;
        app.settings.langue = Langue::Francais;
        crate::langue::appliquer(Langue::Francais);
        image_app(&mut app, &ctx, Vec::new());
        let textes = image_app(&mut app, &ctx, Vec::new());
        let present = |textes: &[(String, egui::Rect)], quoi: &str| textes.iter().any(|(t, _)| t == quoi);
        assert!(present(&textes, "Avertissement"), "{textes:?}");
        assert!(textes.iter().any(|(t, _)| t.starts_with("Le logiciel OExplore et son créateur ne sont en aucun cas responsables")));
        // Le menu Fichier, sous la fenêtre, ne s'ouvre pas ; Échap ne la ferme pas.
        image_app(&mut app, &ctx, viser(&textes, "Fichier", true));
        image_app(&mut app, &ctx, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]);
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(!present(&textes, "Quitter"), "menu Fichier ouvert sous l'avertissement");
        assert!(present(&textes, "Avertissement"));
        // English : la fenêtre, et toute l'interface, en anglais.
        image_app(&mut app, &ctx, viser(&textes, "English", true));
        assert_eq!(app.settings.langue, Langue::Anglais);
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(present(&textes, "Disclaimer") && present(&textes, "File"), "{textes:?}");
        assert!(app.settings.avertissement < crate::settings::AVERTISSEMENT);
        // « I understand » : fermée, et gardée comme lue.
        image_app(&mut app, &ctx, viser(&textes, "I understand", true));
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(!present(&textes, "Disclaimer"), "{textes:?}");
        assert_eq!(app.settings.avertissement, crate::settings::AVERTISSEMENT);
        // Le texte reste dans « À propos ».
        // (une image pour que la fenêtre prenne sa taille, comme toute fenêtre d'egui).
        app.show_about = true;
        image_app(&mut app, &ctx, Vec::new());
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(textes.iter().any(|(t, _)| t.starts_with("The OExplore software and its creator shall in no event")), "{textes:?}");
        oexplore_engine::langue::regler_sur_ce_fil(None);
    }

    /// Menu Aide > Langue : un sous-menu « Français » et un sous-menu « English ».
    /// Choisir l'un met toute l'interface dans cette langue (les menus d'abord),
    /// le garde dans les réglages et le note au journal. L'anglais est la langue
    /// par défaut des réglages.
    #[test]
    fn menu_aide_langue() {
        assert_eq!(crate::settings::Settings::default().langue, Langue::Anglais);
        let (mut app, ctx) = app();
        crate::langue::appliquer(app.settings.langue);
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(textes.iter().any(|(t, _)| t == "Help") && textes.iter().any(|(t, _)| t == "File"), "menus en anglais");
        assert!(!textes.iter().any(|(t, _)| t == "Aide" || t == "Fichier"));
        // Aide > Langue > Français.
        image_app(&mut app, &ctx, viser(&textes, "Help", true));
        let textes = image_app(&mut app, &ctx, Vec::new());
        image_app(&mut app, &ctx, viser(&textes, "Language", false));
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(textes.iter().any(|(t, _)| t == "English"), "sous-menu English");
        let textes = image_app(&mut app, &ctx, viser(&textes, "Français", true));
        assert_eq!(app.settings.langue, Langue::Francais);
        assert!(!oexplore_engine::langue::anglais());
        assert!(app.log.iter().any(|l| l.1 == "Langue de l'interface : Français."), "{:?}", app.log);
        let textes = [textes, image_app(&mut app, &ctx, Vec::new())].concat();
        image_app(&mut app, &ctx, viser(&textes, "Aide", true));
        let textes = image_app(&mut app, &ctx, Vec::new());
        image_app(&mut app, &ctx, viser(&textes, "Langue", false));
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(textes.iter().any(|(t, _)| t == "Fichier"), "menus en français");
        // Aide > Langue > English : retour à l'anglais.
        image_app(&mut app, &ctx, viser(&textes, "English", true));
        assert_eq!(app.settings.langue, Langue::Anglais);
        assert!(oexplore_engine::langue::anglais());
        assert!(app.log.iter().any(|l| l.1 == "Interface language: English."), "{:?}", app.log);
        let textes = image_app(&mut app, &ctx, Vec::new());
        assert!(textes.iter().any(|(t, _)| t == "Help") && !textes.iter().any(|(t, _)| t == "Aide"));
        // Le choix est gardé avec les réglages (app.ron).
        let texte = serde_json::to_string(&app.settings).unwrap();
        assert!(texte.contains(r#""langue":"en""#), "{texte}");
        oexplore_engine::langue::regler_sur_ce_fil(None);
    }

    /// Rectangles pleins dessinés par une image de l'application entière, dans
    /// l'ordre où ils sont peints, chacun avec sa zone de découpe.
    fn rectangles_dessines(app: &mut App, ctx: &egui::Context) -> Vec<(egui::Rect, egui::epaint::RectShape)> {
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1000.0))), ..Default::default() };
        let mut frame = eframe::Frame::_new_kittest();
        let out = ctx.run(input, |ctx| eframe::App::update(app, ctx, &mut frame));
        let mut rects = Vec::new();
        for c in &out.shapes {
            let mut pile = vec![c.shape.clone()];
            while let Some(forme) = pile.pop() {
                match forme {
                    egui::Shape::Vec(v) => pile.extend(v.into_iter().rev()),
                    egui::Shape::Rect(r) => rects.push((c.clip_rect, r)),
                    _ => {}
                }
            }
        }
        rects
    }

    /// Couleur du fond en `p` : le dernier rectangle plein, opaque et grand
    /// (pas une ligne de liste ni un bouton) peint sous ce point.
    fn fond_en(rects: &[(egui::Rect, egui::epaint::RectShape)], p: egui::Pos2) -> Option<egui::Color32> {
        rects
            .iter()
            .rev()
            .find(|(clip, r)| clip.contains(p) && r.rect.contains(p) && r.fill.a() == 255 && r.rect.width() >= 200.0 && r.rect.height() >= 18.0)
            .map(|(_, r)| r.fill)
    }

    /// Les panneaux de gauche et de droite et le journal ont leur propre
    /// couleur ; les barres des menus, d'état et des onglets la leur ; la zone
    /// centrale (contenu de l'onglet, écran d'accueil) la sienne, la plus
    /// claire. Les champs de saisie suivent leur zone. Dans les deux thèmes, et
    /// après être passé de l'un à l'autre.
    #[test]
    fn panneaux_et_zone_centrale_distingues() {
        let (mut app, ctx) = opened("fonds");
        app.show_log = true;
        for dark in [true, false, true] {
            app.dark = dark;
            theme::apply(&ctx, dark);
            app.sh.pal = theme::palette(dark);
            let f = theme::fonds(dark);
            assert!(f.panneaux != f.centre && f.panneaux != f.barres && f.barres != f.centre);
            let mut rects = Vec::new();
            for _ in 0..3 {
                rects = rectangles_dessines(&mut app, &ctx);
            }
            let theme = if dark { "sombre" } else { "clair" };
            // Fenêtre de 1 400 × 1 000 : panneau de gauche jusqu'à 290 environ,
            // celui de droite depuis 1 100, journal au-dessus de la barre d'état.
            for (zone, p, fond) in [
                ("panneau de gauche", egui::pos2(40.0, 650.0), f.panneaux),
                ("panneau de droite", egui::pos2(1300.0, 750.0), f.panneaux),
                ("journal", egui::pos2(700.0, 900.0), f.panneaux),
                ("barre des menus", egui::pos2(1000.0, 8.0), f.barres),
                ("barre d'état", egui::pos2(1000.0, 993.0), f.barres),
                ("contenu de l'onglet", egui::pos2(700.0, 600.0), f.centre),
            ] {
                assert_eq!(fond_en(&rects, p), Some(fond), "{theme} : {zone}");
            }
            let barre = rects.iter().any(|(_, r)| r.fill == f.barres && r.rect.min.x > 250.0 && r.rect.max.x < 1150.0 && r.rect.min.y < 100.0);
            assert!(barre, "{theme} : barre des onglets au fond des barres");
            // Volet Filtres : le champ de la recherche dans le contenu (déroulé
            // comme par Ctrl+Maj+F) a la couleur des champs des panneaux. Il est
            // estompé tant que le contenu n'est pas indexé : sa couleur est
            // comparée sans l'opacité.
            app.left_pane = LeftPane::Filters;
            app.active_tab().unwrap().focus_content_filter();
            for _ in 0..2 {
                rects = rectangles_dessines(&mut app, &ctx);
            }
            let couleur_de = |c: egui::Color32, attendu: egui::Color32| {
                let [r, g, b, a] = c.to_srgba_unmultiplied();
                a > 0 && [(r, attendu.r()), (g, attendu.g()), (b, attendu.b())].iter().all(|(x, y)| x.abs_diff(*y) <= 2)
            };
            let champ = rects.iter().any(|(_, r)| couleur_de(r.fill, f.champ_panneaux) && r.rect.width() > 100.0 && r.rect.max.x < 290.0 && r.rect.min.y > 50.0);
            assert!(champ, "{theme} : champ de saisie du volet Filtres");
            app.left_pane = LeftPane::Tree;
            // Vue hexadécimale : ses champs (« Aller à l'offset », recherche) ont
            // la couleur des champs de la zone centrale, visible sur son fond.
            app.active_tab().unwrap().view = crate::tab::View::Hex;
            for _ in 0..2 {
                rects = rectangles_dessines(&mut app, &ctx);
            }
            let champ = rects.iter().any(|(_, r)| r.fill == f.champ_centre && r.rect.min.x > 290.0 && r.rect.max.x < 1100.0);
            assert!(champ, "{theme} : champs de saisie de la vue hexadécimale");
            app.active_tab().unwrap().view = crate::tab::View::List;
        }
        // Aucune preuve ouverte : l'écran d'accueil est au fond de la zone centrale.
        app.close_image();
        for dark in [false, true] {
            app.dark = dark;
            theme::apply(&ctx, dark);
            let f = theme::fonds(dark);
            let rects = rectangles_dessines(&mut app, &ctx);
            // Au bord, à l'écart des boutons de l'accueil ; le journal est toujours affiché en bas.
            assert_eq!(fond_en(&rects, egui::pos2(1380.0, 450.0)), Some(f.centre), "accueil");
            assert_eq!(fond_en(&rects, egui::pos2(700.0, 900.0)), Some(f.panneaux), "journal de l'accueil");
            assert_eq!(fond_en(&rects, egui::pos2(1000.0, 8.0)), Some(f.barres), "barre des menus de l'accueil");
        }
    }

    /// Mots qui ne s'écrivent qu'en français, pour repérer un texte resté en
    /// français dans l'interface en anglais.
    fn francais(texte: &str) -> bool {
        const MOTS: [&str; 56] = [
            "le", "la", "les", "des", "du", "de", "une", "est", "sont", "pas", "sur", "avec", "dans", "pour", "aux", "ou", "et", "qui", "que", "cette", "ces", "au", "à", "été",
            "fichier", "fichiers", "dossier", "dossiers", "preuve", "aucun", "aucune", "élément", "éléments", "ouvrir", "fermer", "taille", "nom", "chemin", "créé", "modifié",
            "effacé", "vérifier", "inconnu", "inconnue", "octets", "oui", "non", "seule", "seulement", "par", "sans", "tous", "toutes", "lu", "vide", "traitement",
        ];
        texte.split(|c: char| !c.is_alphanumeric() && c != 'é').any(|m| MOTS.contains(&m.to_lowercase().as_str()))
    }

    /// L'interface en anglais, preuve ouverte : menus, arborescence, liste,
    /// propriétés, manuel, fenêtre « À propos », journal. Aucun texte dessiné
    /// ne reste en français, hormis les données (noms de fichiers de la preuve,
    /// noms que OExplore donne à ce qu'il ajoute, comme « $Non alloué »). Dans
    /// un processus à part : la langue y vaut pour tout le programme, fils des
    /// traitements compris, sans changer celle des autres essais (le français).
    #[test]
    fn interface_en_anglais() {
        const VAR: &str = "OEXPLORE_ESSAI_INTERFACE_ANGLAIS";
        if std::env::var_os(VAR).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "app::tests::interface_en_anglais", "--nocapture", "--test-threads=1"])
                .env(VAR, "1")
                .output()
                .unwrap();
            let sortie = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(out.status.success() && sortie.contains("1 passed"), "{sortie}");
            return;
        }
        oexplore_engine::langue::regler(true);
        let (mut app, ctx) = opened("anglais");
        let mut vus: Vec<String> = Vec::new();
        let voir = |textes: Vec<(String, egui::Rect)>, vus: &mut Vec<String>| {
            vus.extend(textes.into_iter().map(|t| t.0));
        };
        for _ in 0..3 {
            voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
        }
        // Chaque menu, ouvert tour à tour.
        let barre = image_app(&mut app, &ctx, Vec::new());
        for menu in ["File", "Processing", "Analysis", "Tags", "View", "Settings", "Help"] {
            if barre.iter().any(|(t, _)| t == menu) {
                image_app(&mut app, &ctx, viser(&barre, menu, true));
                let ouvert = image_app(&mut app, &ctx, Vec::new());
                assert!(ouvert.len() > barre.len(), "menu {menu} ouvert");
                voir(ouvert, &mut vus);
                image_app(&mut app, &ctx, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]);
            }
        }
        // Tous les traitements automatiques (analyse du système, navigation web,
        // signatures, carving, objets enfants, index, entropie) : leurs lignes du
        // journal et leurs fenêtres de résultats.
        app.start_auto(Scope::Image);
        run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
        vus.extend(app.log.iter().map(|l| l.1.clone()));
        app.show_manual = true;
        app.show_about = true;
        app.show_log = true;
        app.settings_window.open = true;
        // Avertissement du premier lancement, par-dessus le reste.
        app.settings.avertissement = 0;
        for _ in 0..3 {
            voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
        }
        assert!(vus.iter().any(|t| t == "Disclaimer"), "avertissement absent : {vus:?}");
        // Données de la preuve et noms donnés par OExplore : en français tels quels.
        const DONNEES: [&str; 12] = ["lisez", "dedans", "bonjour", "Favoris", "Bureau", "rapport", "interne", "objet imbrique", "$Non alloué", "$Orphelins", "Français", "DOSSIER"];
        vus.sort();
        vus.dedup();
        let restes: Vec<&String> = vus.iter().filter(|t| francais(t) && !DONNEES.iter().any(|d| t.contains(d))).collect();
        assert!(restes.is_empty(), "textes en français dans l'interface en anglais : {restes:#?}");
        assert!(vus.iter().any(|t| t == "OExplore manual") && vus.iter().any(|t| t == "Help"), "{vus:?}");
    }
    /// Revue de la passe 62, point 1 : un traitement arrêté par la fermeture
    /// de la preuve rend encore ce qu'il avait calculé (il finit son fichier,
    /// puis envoie son dernier lot). Ces résultats ne doivent jamais se poser
    /// sur les éléments de même clé de la preuve ouverte ensuite. Avant la
    /// correction, la course ci-dessous en déposait dès le premier essai.
    #[test]
    fn resultats_d_une_preuve_fermee_ecartes() {
        let mk = |tag: &str, n: usize| {
            let dir = std::env::temp_dir().join(format!("oexplore-preuve-fermee-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..n {
                std::fs::write(dir.join(format!("f{i:05}.txt")), format!("{tag} {i}")).unwrap();
            }
            dir
        };
        let (a, b) = (mk("a", 3000), mk("b", 3000));
        let (mut app, ctx) = app();
        let ouvrir = |app: &mut App, p: &PathBuf| {
            app.open_now(p.clone(), true);
            run_until(app, &ctx, "ouverture", |x| x.sh.ev.is_some());
        };
        // Course réelle : empreintes de A lancées, A fermée, B ouverte aussitôt.
        for essai in 0..3u64 {
            ouvrir(&mut app, &a);
            let items = jobs::all_files(app.sh.ev.as_ref().unwrap());
            let _ = app.start_hashes(items, "essai");
            std::thread::sleep(std::time::Duration::from_millis(2 + essai));
            app.close_image();
            ouvrir(&mut app, &b);
            for _ in 0..200 {
                app.receive(&ctx);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert!(app.sh.hashes.is_empty(), "essai {essai} : {} empreinte(s) de A posées sur B", app.sh.hashes.len());
            run_until(&mut app, &ctx, "fin des traitements", |x| x.jobs.is_empty());
            app.close_image();
        }
        // Sans course : un résultat envoyé par un traitement de A après sa fermeture.
        ouvrir(&mut app, &a);
        let ev_a = app.sh.ev.clone().unwrap();
        let key = (0u16, ev_a.volumes[0].catalog.find_path("/f00000.txt").unwrap());
        let h = oexplore_engine::hash::hash_node(&ev_a.volumes[0], key.1, &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
        let bus_de_a = app.sh.bus.clone();
        app.close_image();
        ouvrir(&mut app, &b);
        assert_eq!(app.sh.ev.as_ref().unwrap().volumes[0].catalog.find_path("/f00000.txt"), Some(key.1), "même clé dans B");
        let lignes = app.log.len();
        bus_de_a.send(Msg::FileHashes(vec![(key, h.clone())]));
        bus_de_a.send(Msg::ImageHash(h.clone()));
        app.receive(&ctx);
        assert!(app.sh.hashes.is_empty() && app.image_hash.is_none(), "résultats de A écartés");
        let dites: Vec<&String> = app.log[lignes..].iter().map(|l| &l.1).filter(|l| l.contains("arrivés après sa fermeture")).collect();
        assert_eq!(dites.len(), 1, "une ligne au journal, pas une par message : {:?}", &app.log[lignes..]);
        // Ce que calcule un traitement de la preuve ouverte est gardé.
        app.sh.bus.clone().send(Msg::FileHashes(vec![(key, h)]));
        app.receive(&ctx);
        assert_eq!(app.sh.hashes.len(), 1);
        app.close_image();
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }
}

//! Menu Réglages > Paramètres : les outils externes qu'OExplore a trouvés sur
//! le poste, et les réglages des vidéos. Les réglages sont gardés d'un
//! lancement à l'autre (fichier app.ron, voir `App::save`).

use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};

use crate::dates::{self, Fuseau};
use crate::icon_detect::{self, Criterion, IconMode, IconSettings};
use oexplore_engine::format_dates::{self, FormatDate};
use crate::media::{self, FfmpegInfo, ToolInfo};
use crate::mpv::{self, MpvInfo};
use crate::theme::Palette;
use crate::thumbs;

/// Réglages gardés d'un lancement à l'autre. Les noms des champs sont écrits
/// tels quels dans le fichier de réglages ; un champ absent ou illisible
/// reprend sa valeur par défaut.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Vignette d'une vidéo : une planche de plusieurs scènes plutôt qu'une seule image.
    pub video_scenes: bool,
    /// Nombre de scènes de la planche.
    pub scene_count: u32,
    // « examiner » et « case_number » (examinateur et numéro de dossier) des
    // réglages d'avant la cinquante-huitième passe sont ignorés à la lecture :
    // l'onglet « Examen et traçabilité » qui les réglait a été retiré.
    // « journal_dir » (dossier des journaux d'audit) des réglages d'avant la
    // seizième passe est ignoré à la lecture : le journal n'est plus enregistré.
    /// Empreintes de l'image calculées dès son ouverture (en arrière-plan, interruptibles).
    pub hash_on_open: bool,
    /// Avertir, avant d'ouvrir un dossier en mode logique, que son parcours peut
    /// mettre à jour des dates d'accès sur le support.
    pub warn_logical: bool,
    /// Aucun outil externe (ffmpeg, libmpv) n'est lancé : rien de la preuve
    /// n'est confié à un programme tiers.
    pub strict_offline: bool,
    /// ffmpeg, ffprobe et libmpv sont cherchés d'abord à côté de l'exécutable
    /// d'OExplore (son dossier, puis ses sous-dossiers ffmpeg, ffmpeg/bin et
    /// mpv), puis là où le système les trouve. Nom gardé pour les réglages déjà
    /// enregistrés.
    pub ffmpeg_local_dir: bool,
    /// Fuseau horaire choisi (onglet Horodatage). Le décalage fixe des
    /// réglages d'avant (« local_offset »), qui convertissait les heures locales
    /// FAT et ZIP, n'est plus lu : le fuseau ne s'applique qu'aux dates UTC.
    pub fuseau: Fuseau,
    /// Ce fuseau est appliqué de lui-même à chaque image, dossier ou disque ouvert.
    pub fuseau_auto: bool,
    /// Format des dates dans toute l'interface (onglet Horodatage) : motif en
    /// lettres françaises, « JJ/MM/AAAA HH:MM:SS » ; ISO 8601 par défaut.
    pub format_dates: String,
    /// Objets enfants : le CRC-32 des entrées d'archive est recalculé pendant
    /// l'extraction (sinon toutes les entrées restent à vérifier à la demande).
    pub crc_auto: bool,
    /// Recalculer le CRC-32 de toutes les entrées, quelle que soit leur taille ;
    /// sinon seulement jusqu'à `crc_max_mib`.
    pub crc_all: bool,
    /// Seuil de taille d'entrée, en Mio, du recalcul automatique.
    pub crc_max_mib: u32,
    /// Fils qu'un traitement peut employer en même temps ; 0 : automatique
    /// (le nombre de cœurs du poste, 8 au plus).
    pub threads: usize,
    /// Mémoire maximale d'OExplore, en Mio ; 0 : sans limite.
    pub memory_mib: u64,
    /// Étapes des traitements automatiques (menu Traitements), dans l'ordre.
    #[serde(deserialize_with = "crate::auto::lenient_steps")]
    pub auto_steps: Vec<crate::auto::Step>,
    /// Indexation du contenu : taille maximale d'un document structuré, en Mio.
    pub index_max_document_mib: u32,
    /// Taille maximale d'un fichier binaire dont les chaînes sont relevées, en Mio.
    pub index_max_binaire_mib: u32,
    /// Longueur minimale d'une chaîne, en caractères.
    pub index_min_chaine: u32,
    /// Relever aussi les chaînes des programmes et bibliothèques.
    pub index_programmes: bool,
    /// Relever aussi les chaînes de l'espace non alloué (non par défaut).
    pub index_non_alloue: bool,
    /// Relever aussi les chaînes du slack (non par défaut).
    pub index_slack: bool,
    /// Où OExplore crée ses dossiers de travail (index du contenu, copies
    /// ouvertes avec le logiciel par défaut) : à côté de lui par défaut.
    pub temporaires: crate::prive::Emplacement,
    /// Exports (onglet Export) : l'empreinte SHA-256 de chaque copie est
    /// calculée pendant l'export des fichiers, et celle de chaque fichier
    /// pendant l'écriture de la liste des éléments sélectionnés ; elle est
    /// ajoutée en dernière colonne du CSV. Oui par défaut.
    pub export_empreinte: bool,
    /// Langue de l'interface (menu Aide > Langue) : l'anglais par défaut,
    /// y compris pour les réglages d'avant la soixante et unième passe.
    pub langue: crate::langue::Langue,
    /// Version de l'avertissement de responsabilité que l'examinateur a lue
    /// (« J'ai compris ») ; 0 : jamais lue, y compris pour les réglages d'avant
    /// la soixante-neuvième passe. L'avertissement s'affiche au lancement tant
    /// qu'elle est inférieure à `AVERTISSEMENT`.
    pub avertissement: u32,
    /// Détection des icônes et logos (onglet « Icônes et logos ») : mode,
    /// seuil, critères, limite de taille. Absente des réglages d'avant le
    /// 16 décembre 2026 : réglages par défaut.
    pub icones: IconSettings,
    /// Récupération par carving (onglet « Carving ») : types recherchés,
    /// alignement, espace balayé. Absente des réglages d'avant le 26 décembre
    /// 2026 : réglages par défaut.
    pub carving: crate::carving::CarveSettings,
}

/// Version du texte de l'avertissement de responsabilité, montré au premier
/// lancement. À augmenter si ce texte change de sens : il s'affiche alors de
/// nouveau, une fois.
pub const AVERTISSEMENT: u32 = 1;

/// Mémoire maximale la plus basse qu'on puisse régler, en Mio : en dessous,
/// l'affichage d'une image ordinaire ne tient plus.
pub const MEMORY_MIN_MIB: u64 = 256;

/// Et la plus haute (1 Pio) : de quoi ne jamais déborder en octets.
pub const MEMORY_MAX_MIB: u64 = 1 << 30;

/// Fils par traitement, au plus.
pub const THREADS_MAX: usize = 64;

/// Bornes du seuil de taille d'entrée, en Mio.
pub const CRC_MAX_MIB: std::ops::RangeInclusive<u32> = 1..=1_048_576;

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            video_scenes: true,
            scene_count: 6,
            hash_on_open: true,
            warn_logical: true,
            strict_offline: false,
            ffmpeg_local_dir: true,
            fuseau: Fuseau::default(),
            fuseau_auto: false,
            format_dates: format_dates::ISO.into(),
            crc_auto: true,
            crc_all: false,
            crc_max_mib: (oexplore_engine::container::CrcPolicy::DEFAULT_MAX >> 20) as u32,
            threads: 0,
            memory_mib: 0,
            auto_steps: crate::auto::default_steps(),
            index_max_document_mib: 128,
            index_max_binaire_mib: 64,
            index_min_chaine: 5,
            index_programmes: false,
            index_non_alloue: false,
            index_slack: false,
            temporaires: crate::prive::Emplacement::default(),
            export_empreinte: true,
            langue: crate::langue::Langue::default(),
            avertissement: 0,
            icones: IconSettings::default(),
            carving: crate::carving::CarveSettings::default(),
        }
    }
}

impl Settings {
    /// Réglages relus sur le disque, ramenés dans les bornes permises.
    pub fn repaired(mut self) -> Settings {
        self.scene_count = self.scene_count.clamp(*thumbs::SCENES.start(), *thumbs::SCENES.end());
        // Nom inconnu de la base intégrée (fichier retouché, base plus récente) : l'UTC.
        self.fuseau = self.fuseau.verifie().unwrap_or_default();
        // Motif illisible (fichier retouché) : l'ISO 8601 ; lisible : écrit en lettres françaises.
        self.format_dates = FormatDate::lire(&self.format_dates).map_or_else(|_| format_dates::ISO.into(), |f| f.motif());
        self.crc_max_mib = self.crc_max_mib.clamp(*CRC_MAX_MIB.start(), *CRC_MAX_MIB.end());
        self.threads = self.threads.min(THREADS_MAX);
        if self.memory_mib > 0 {
            self.memory_mib = self.memory_mib.clamp(MEMORY_MIN_MIB, MEMORY_MAX_MIB);
        }
        self.auto_steps.truncate(crate::auto::MAX_STEPS);
        crate::auto::migrate(&mut self.auto_steps);
        self.index_max_document_mib = self.index_max_document_mib.clamp(1, 4096);
        self.index_max_binaire_mib = self.index_max_binaire_mib.clamp(1, 65536);
        self.index_min_chaine = self.index_min_chaine.clamp(3, 64);
        self.icones = self.icones.repaired().migrer();
        self.carving = self.carving.repaired();
        // Chemin relatif ou vide (fichier retouché) : il dépendrait du dossier courant.
        if matches!(&self.temporaires, crate::prive::Emplacement::Dossier(d) if !d.is_absolute()) {
            self.temporaires = crate::prive::Emplacement::default();
        }
        self
    }

    /// Réglages de l'indexation du contenu.
    pub fn index_options(&self) -> oexplore_engine::texte::Options {
        oexplore_engine::texte::Options {
            max_document: u64::from(self.index_max_document_mib.clamp(1, 4096)) << 20,
            max_binaire: u64::from(self.index_max_binaire_mib.clamp(1, 65536)) << 20,
            programmes: self.index_programmes,
            non_alloue: self.index_non_alloue,
            slack: self.index_slack,
            min_chaine: self.index_min_chaine.clamp(3, 64) as usize,
        }
    }

    /// Mémoire maximale, en octets ; `None` : sans limite.
    pub fn memory_limit(&self) -> Option<u64> {
        (self.memory_mib > 0).then(|| self.memory_mib.clamp(MEMORY_MIN_MIB, MEMORY_MAX_MIB) << 20)
    }

    /// Entrées d'archive dont le CRC-32 est recalculé pendant l'extraction des objets enfants.
    pub fn crc_policy(&self) -> oexplore_engine::container::CrcPolicy {
        use oexplore_engine::container::CrcPolicy;
        match (self.crc_auto, self.crc_all) {
            (false, _) => CrcPolicy::Off,
            (true, true) => CrcPolicy::All,
            (true, false) => CrcPolicy::Max(u64::from(self.crc_max_mib) << 20),
        }
    }

    /// Scènes par vignette vidéo ; `None` : une seule image.
    pub fn video_scenes(&self) -> Option<u32> {
        self.video_scenes.then_some(self.scene_count)
    }
}

/// Formats des dates proposés : (motif, où on l'emploie).
pub fn formats() -> [(&'static str, &'static str); 7] {
    [
    (format_dates::ISO, tr!("ISO 8601, par défaut", "ISO 8601, default")),
    ("JJ/MM/AAAA HH:MM:SS", "France, Europe"),
    ("JJ-MM-AAAA HH:MM:SS", ""),
    ("JJ.MM.AAAA HH:MM:SS", tr!("Allemagne, Suisse", "Germany, Switzerland")),
    ("JJ:MM:AAAA HH:MM:SS", ""),
    ("MM/JJ/AAAA HH:MM:SS", tr!("États-Unis", "United States")),
    ("AAAA/MM/JJ HH:MM:SS", tr!("Japon, Chine", "Japan, China")),
]
}

/// Instant des exemples : le 15 mars 2024 à 14:30:07 UTC (un jour au-delà de
/// 12, pour qu'on ne le confonde pas avec le mois).
pub const EXEMPLE: oexplore_engine::catalog::Stamp = oexplore_engine::catalog::Stamp { secs: 1_710_513_007, nanos: 123_456_700 };

/// « UTC+01:00 », « UTC−05:30 ».
pub fn fmt_offset(minutes: i32) -> String {
    dates::fmt_decalage(minutes * 60)
}

/// Comment le fuseau de la preuve ouverte lui a été appliqué.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origine {
    /// À l'ouverture, la case « Appliquer automatiquement » étant cochée.
    Ouverture,
    /// Au changement du fuseau choisi, la case étant cochée.
    Reglage,
    /// Par le bouton de l'onglet Horodatage.
    Manuel,
    /// Rétabli au chargement de l'affaire.
    Affaire,
}

impl Origine {
    pub fn texte(self) -> &'static str {
        match self {
            Origine::Ouverture => tr!("appliqué automatiquement à l'ouverture", "applied automatically on opening"),
            Origine::Reglage => tr!("appliqué automatiquement au changement du réglage", "applied automatically when the setting changed"),
            Origine::Manuel => tr!("appliqué depuis l'onglet Horodatage", "applied from the Timestamps tab"),
            Origine::Affaire => tr!("rétabli avec l'affaire", "restored with the case"),
        }
    }
}

/// Ce que l'onglet Horodatage montre de la preuve ouverte.
pub struct PreuveFuseau<'a> {
    /// Chemin de l'image, du dossier ou du disque.
    pub chemin: String,
    /// Fuseau appliqué, et comment ; `None` : aucun.
    pub fuseau: Option<&'a (Fuseau, Origine)>,
    /// Chaque volume : (titre, fichiers aux dates UTC, fichiers à l'heure locale).
    pub volumes: &'a [(String, usize, usize)],
}

/// Ce que l'examinateur demande pour la preuve ouverte (onglet Horodatage).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DemandeFuseau {
    Appliquer(Fuseau),
    Retirer,
}

/// Résultat d'une détection des outils externes.
struct Detected {
    ffmpeg: FfmpegInfo,
    mpv: Option<MpvInfo>,
    /// libmpv trouvée mais inutilisable : pourquoi.
    mpv_problem: Option<String>,
}

impl Detected {
    /// Une ligne pour le journal : quels outils ont servi à l'analyse.
    fn summary(&self) -> String {
        let tool = |name: &str, t: &ToolInfo| match (&t.version, &t.problem) {
            (Some(v), None) => format!("{name} {v}{}", t.path.as_ref().map_or(String::new(), |p| format!(" ({})", p.display()))),
            (Some(v), Some(p)) => trf!("{name} {v}{} (écarté auparavant : {p})", "{name} {v}{} (set aside before: {p})", t.path.as_ref().map_or(String::new(), |p| format!(" ({})", p.display()))),
            (None, Some(p)) => trf!("{name} inutilisable ({p})", "{name} unusable ({p})"),
            (None, None) => trf!("{name} introuvable", "{name} not found"),
        };
        let mpv = match (&self.mpv, &self.mpv_problem) {
            (Some(m), _) => format!(
                "{}{}{}",
                mpv_label(m),
                m.path.as_ref().map_or(String::new(), |p| format!(" ({})", p.display())),
                crate::media::in_process_allowed().err().map_or(String::new(), |why| trf!(", non utilisée : {why}", ", not used: {why}"))
            ),
            (None, Some(p)) => trf!("libmpv inutilisable ({p})", "libmpv unusable ({p})"),
            (None, None) => tr!("libmpv introuvable", "libmpv not found").into(),
        };
        trf!(
            "Outils externes : {} ; {} ; {mpv}. Confinement des outils externes : {}.", "External tools: {}; {}; {mpv}. Confinement of external tools: {}.",
            tool("ffmpeg", &self.ffmpeg.ffmpeg),
            tool("ffprobe", &self.ffmpeg.ffprobe),
            crate::sandbox::describe()
        )
    }
}

/// « libmpv.so.2, API cliente 2.3 »
fn mpv_label(m: &MpvInfo) -> String {
    match m.api {
        Some((major, minor)) => trf!("{}, API cliente {major}.{minor}", "{}, client API {major}.{minor}", m.library),
        None => m.library.to_string(),
    }
}

/// Un outil dans la fenêtre : son nom, trouvé ou non, ce qu'on en sait, à quoi
/// il sert et, s'il manque, comment l'obtenir. L'état est écrit en toutes
/// lettres : la couleur n'est jamais le seul signal.
/// `problem` : fichiers trouvés mais qui n'ont pas pu servir, et pourquoi.
#[allow(clippy::too_many_arguments)]
fn tool_block(ui: &mut egui::Ui, pal: &Palette, name: &str, found: Option<(String, Option<String>)>, problem: Option<&str>, role: &str, missing: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(name).strong());
        match (&found, problem) {
            (Some((what, _)), _) => {
                ui.label(trf!("✔ Détecté : {what}", "✔ Detected: {what}"));
            }
            (None, Some(_)) => {
                ui.colored_label(pal.deleted, tr!("✖ Trouvé, mais inutilisable", "✖ Found, but unusable"));
            }
            (None, None) => {
                ui.colored_label(pal.deleted, tr!("✖ Introuvable", "✖ Not found"));
            }
        }
    });
    ui.indent(("outil", name), |ui| {
        if let Some((_, Some(path))) = &found {
            ui.add(egui::Label::new(RichText::new(path).monospace().color(pal.weak)).wrap());
        }
        if let Some(problem) = problem {
            let text = if found.is_some() { trf!("Écarté avant celui-ci : {problem}", "Set aside before this one: {problem}") } else { problem.to_string() };
            let color = if found.is_some() { pal.weak } else { ui.visuals().warn_fg_color };
            ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap());
        }
        ui.weak(role);
        if found.is_none() {
            ui.weak(missing);
        }
    });
    ui.add_space(4.0);
}

/// Onglets de la fenêtre.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Outils,
    Chargement,
    Horodatage,
    Videos,
    Icones,
    Carving,
    ObjetsEnfants,
    Ressources,
    Temporaires,
    Automatiques,
    Export,
}

impl Tab {
    const ALL: [Tab; 11] = [Tab::Outils, Tab::Chargement, Tab::Horodatage, Tab::Videos, Tab::Icones, Tab::Carving, Tab::ObjetsEnfants, Tab::Ressources, Tab::Temporaires, Tab::Automatiques, Tab::Export];

    fn label(self) -> &'static str {
        match self {
            Tab::Outils => tr!("Outils externes", "External tools"),
            Tab::Chargement => tr!("Chargement", "Loading"),
            Tab::Horodatage => tr!("Horodatage", "Timestamps"),
            Tab::Videos => tr!("Vidéos", "Videos"),
            Tab::Icones => tr!("Icônes et logos", "Icons and logos"),
            Tab::Carving => "Carving",
            Tab::ObjetsEnfants => tr!("Analyse des objets enfants", "Child object analysis"),
            Tab::Ressources => tr!("Ressources", "Resources"),
            Tab::Temporaires => tr!("Fichiers temporaires", "Temporary files"),
            Tab::Automatiques => tr!("Traitements automatiques", "Automatic processing"),
            Tab::Export => "Export",
        }
    }
}

/// Ce que l'onglet « Icônes et logos » montre à côté des réglages
/// (`Settings::icones`) : l'état de l'examen des images, relevé par
/// l'application.
#[derive(Clone, Copy, Debug, Default)]
pub struct OngletIcones {
    /// Par critère du mode affiné : nombre d'images déjà mesurées qui le remplissent.
    pub comptes: [usize; Criterion::ALL.len()],
    /// Images déjà mesurées.
    pub mesurees: usize,
    /// Examen en cours : images faites, et à faire en tout.
    pub progression: Option<(u64, u64)>,
    /// Examen arrêté à la demande.
    pub arrete: bool,
}

/// Fenêtre Réglages > Paramètres.
#[derive(Default)]
pub struct SettingsWindow {
    pub open: bool,
    tab: Tab,
    detected: Option<Detected>,
    /// Détection en cours, dans un fil à part : lancer ffmpeg prend un instant.
    pending: Option<Receiver<Detected>>,
    /// Nombre de scènes pendant qu'on fait glisser le curseur : appliqué au
    /// lâcher, sinon chaque cran ferait refaire les vignettes vidéo.
    scenes_draft: Option<u32>,
    /// Limite de taille du mode affiné (icônes) pendant qu'on fait glisser le
    /// curseur : appliquée au lâcher, sinon chaque pixel de course ferait
    /// examiner de nouvelles images.
    cote_draft: Option<u32>,
    /// Étape choisie pour être ajoutée aux traitements automatiques.
    auto_add: crate::auto::Step,
    /// Décalage fixe pendant qu'on fait glisser le curseur : appliqué au
    /// lâcher, sinon chaque cran changerait le fuseau de la preuve ouverte.
    fixe_draft: Option<i32>,
    /// Texte cherché dans la liste des fuseaux.
    recherche: String,
    /// La liste des fuseaux était ouverte à l'image précédente.
    liste_ouverte: bool,
    /// Libellé du fuseau choisi, refait quand il change.
    libelle: Option<(Fuseau, String)>,
    /// Motif personnalisé en cours de saisie ; `None` : un format de la liste.
    format_perso: Option<String>,
    /// Fuseau du poste d'examen, lu une fois.
    poste: Option<Option<Fuseau>>,
    /// Demande de l'examinateur pour la preuve ouverte, à traiter par l'application.
    pub demande: Option<DemandeFuseau>,
    /// Dernier essai d'un emplacement des fichiers temporaires (onglet
    /// Fichiers temporaires) : l'emplacement essayé, et ce qu'il a donné.
    essai_temporaires: Option<(crate::prive::Emplacement, Result<crate::prive::Retenu, String>)>,
}

impl SettingsWindow {
    /// La langue de l'interface a changé : les libellés gardés sont à refaire.
    pub fn langue_changee(&mut self) {
        self.libelle = None;
    }

    fn detect(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let ffmpeg = media::detect_ffmpeg();
            let mpv = mpv::detect();
            let _ = tx.send(Detected { ffmpeg, mpv, mpv_problem: mpv::problem() });
            ctx.request_repaint();
        });
        self.pending = Some(rx);
    }

    /// Ouvre la fenêtre sur l'onglet Horodatage.
    pub fn open_horodatage(&mut self) {
        self.open = true;
        self.tab = Tab::Horodatage;
    }

    /// Ouvre la fenêtre sur l'onglet Icônes et logos.
    pub fn open_icones(&mut self) {
        self.open = true;
        self.tab = Tab::Icones;
    }

    /// Ouvre la fenêtre sur l'onglet Carving.
    pub fn open_carving(&mut self) {
        self.open = true;
        self.tab = Tab::Carving;
    }

    /// Onglet « Icônes et logos » : réglages de la détection, repris d'OView,
    /// gardés d'un lancement à l'autre. Les images sont mesurées une fois :
    /// changer de mode, de seuil ou de critères reclasse aussitôt sans rien
    /// relire ; seule une limite de taille montée fait examiner les images
    /// devenues éligibles. Le filtre qui s'en sert est la case « Icônes et
    /// logos » du filtre Type, sous « Images ».
    fn icones_tab(&mut self, ui: &mut egui::Ui, s: &mut IconSettings, o: &OngletIcones) {
        let images = |n: usize| if n <= 1 { trf!("{n} image", "{n} image") } else { trf!("{n} images", "{n} images") };
        let warn = ui.visuals().warn_fg_color;
        ui.strong(tr!("Détection des icônes et logos", "Icon and logo detection"));
        ui.weak(tr!("Le filtre Type, sous « Images », a une case « Icônes et logos » : cochée, seulement eux ; à « - », sauf eux. Les images sont seulement mesurées : aucun fichier n'est déplacé ni modifié. Un seul des deux modes est actif à la fois.", "The Type filter, under “Images”, has an “Icons and logos” box: checked, only them; at “-”, except them. Images are only measured: no file is moved or modified. Only one of the two modes is active at a time."));
        ui.separator();
        egui::ScrollArea::vertical().max_height(420.0).auto_shrink([false, true]).show(ui, |ui| {
            // -- par seuil
            ui.radio_value(&mut s.mode, IconMode::Threshold, RichText::new(tr!("Par seuil", "By threshold")).strong());
            ui.add_enabled_ui(s.mode == IconMode::Threshold, |ui| {
                ui.indent("icones_seuil", |ui| {
                    ui.label(tr!("Seuil de détection", "Detection threshold"));
                    ui.spacing_mut().slider_width = (ui.available_width() - 60.0).max(80.0);
                    ui.add(egui::Slider::new(&mut s.threshold, icon_detect::THRESHOLD_RANGE).fixed_decimals(2));
                    ui.weak(trf!(
                        "Plus bas = plus d'images classées icônes. Cinq mesures sont combinées en un score, comparé à ce seuil ; \
                         le canal de transparence n'y entre pas. Images jusqu'à {} seulement.", "Lower = more images classified as icons. Five measurements are combined into a score, compared with this threshold; the transparency channel does not enter into it. Images up to {} only.",
                        icon_detect::limit_label(s.max_side)
                    ));
                });
            });
            ui.add_space(6.0);
            ui.separator();

            // -- affiné
            ui.radio_value(&mut s.mode, IconMode::Refined, RichText::new(tr!("Affiné", "Refined")).strong());
            ui.add_enabled_ui(s.mode == IconMode::Refined, |ui| {
                ui.indent("icones_affine", |ui| {
                    ui.weak(tr!("Une image est classée icône dès qu'un des critères cochés est rempli. À droite, le nombre d'images déjà mesurées qui remplissent chaque critère.", "An image is classified as an icon as soon as one of the checked criteria is met. On the right, the number of images already measured that meet each criterion."));
                    ui.add_space(4.0);
                    for (criterion, count) in Criterion::ALL.into_iter().zip(o.comptes) {
                        ui.horizontal(|ui| {
                            ui.checkbox(s.criteria.get_mut(criterion), criterion.label());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.weak(images(count));
                            });
                        });
                        ui.indent(("icones_critere", criterion.label()), |ui| {
                            ui.weak(criterion.requirement());
                        });
                    }
                    if s.criteria.count() == 0 {
                        ui.colored_label(warn, tr!("Aucun critère coché : aucune image n'est classée icône.", "No criterion checked: no image is classified as an icon."));
                    }
                    ui.add_space(6.0);
                    ui.label(tr!("Taille maximale", "Maximum size"));
                    ui.add_enabled_ui(!s.refined_unlimited, |ui| {
                        ui.spacing_mut().slider_width = (ui.available_width() - 80.0).max(80.0);
                        // Pris en compte au lâcher du curseur : sinon chaque pixel de
                        // course ferait examiner de nouvelles images.
                        let mut cote = self.cote_draft.unwrap_or(s.refined_max_side);
                        let r = ui.add(egui::Slider::new(&mut cote, icon_detect::MAX_SIDE_RANGE).logarithmic(true).suffix(tr!(" px", " px")));
                        if r.drag_stopped() || (r.changed() && !r.dragged()) {
                            s.refined_max_side = cote;
                            self.cote_draft = None;
                        } else if r.dragged() {
                            self.cote_draft = Some(cote);
                        }
                    });
                    ui.checkbox(&mut s.refined_unlimited, tr!("Sans limite", "No limit"));
                    ui.weak(
                        tr!("Plus grand côté au-delà duquel une image n'est jamais classée icône, ni même décodée. Baisser la limite est \
                         immédiat ; la monter fait examiner les images devenues éligibles. Au-delà de 800 px, une planche de BD ou un \
                         scan à marges blanches remplit souvent « Tour d'une seule couleur ».", "Longest side beyond which an image is never classified as an icon, nor even decoded. Lowering the limit is immediate; raising it has the newly eligible images examined. Beyond 800 px, a comic page or a scan with white margins often meets “Single-color rim”."),
                    );
                    if s.refined_unlimited {
                        ui.colored_label(warn, tr!("Toutes les images sont décodées : sur un gros volume de photos, l'examen peut être long.", "All images are decoded: on a large volume of photos, the examination may take long."));
                    }
                });
            });
        });
        ui.add_space(6.0);
        ui.separator();
        match o.progression {
            Some((done, total)) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(trf!("Examen en cours : {done} / {total} image(s).", "Examination in progress: {done} / {total} image(s)."));
                });
            }
            None if o.arrete => {
                ui.colored_label(warn, tr!("Examen arrêté. Il reprend dès que la case « Icônes et logos » du filtre Type change, ou depuis le menu Traitements.", "Examination stopped. It resumes as soon as the Type filter's “Icons and logos” box changes, or from the Processing menu."));
            }
            None => {
                ui.weak(trf!(
                    "{} mesurée(s) jusqu'ici. Les images sont examinées quand un onglet trie les icônes, ou depuis le menu Traitements.", "{} measured so far. Images are examined when a tab sorts icons, or from the Processing menu.",
                    images(o.mesurees)
                ));
            }
        }
    }

    /// Dessine la fenêtre si elle est ouverte. À la fin d'une détection, rend
    /// la ligne à écrire dans le journal. `preuve` : la preuve ouverte, pour
    /// l'onglet Horodatage ; `icones` : ce que montre l'onglet Icônes et logos.
    pub fn ui(&mut self, ctx: &egui::Context, settings: &mut Settings, pal: &Palette, preuve: Option<PreuveFuseau<'_>>, icones: OngletIcones) -> Option<String> {
        if !self.open {
            return None;
        }
        // Première ouverture de la session : les outils sont cherchés.
        if self.detected.is_none() && self.pending.is_none() {
            self.detect(ctx);
        }
        let mut report = None;
        if let Some(found) = self.pending.as_ref().and_then(|rx| rx.try_recv().ok()) {
            report = Some(found.summary());
            self.detected = Some(found);
            self.pending = None;
        }
        let busy = self.pending.is_some();
        let ffmpeg_missing = self.detected.as_ref().is_some_and(|d| !d.ffmpeg.ffmpeg.found());
        let (mut open, mut redetect, mut local_changed) = (true, false, false);
        egui::Window::new(tr!("Paramètres", "Preferences")).open(&mut open).collapsible(false).resizable(false).default_width(540.0).show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                for t in Tab::ALL {
                    ui.selectable_value(&mut self.tab, t, t.label());
                }
            });
            ui.separator();
            match self.tab {
                Tab::Outils => {
            ui.strong(tr!("Outils externes", "External tools"));
            ui.weak(tr!("OExplore n'embarque aucun décodeur audio ou vidéo : il se sert de ces outils s'ils sont installés sur le poste.", "OExplore embeds no audio or video decoder: it uses these tools if they are installed on this computer."));
            ui.add_space(6.0);
            ui.checkbox(&mut settings.strict_offline, tr!("Mode strict : aucun outil externe (ffmpeg, libmpv)", "Strict mode: no external tool (ffmpeg, libmpv)"))
                .on_hover_text(tr!("Rien de la preuve n'est confié à un programme tiers : pas de lecture audio ou vidéo, et des vignettes vidéo seulement pour les formats qu'OExplore décode lui-même (voir l'onglet Vidéos).", "Nothing from the evidence is entrusted to a third-party program: no audio or video playback, and video thumbnails only for the formats OExplore decodes itself (see the Videos tab)."));
            if settings.strict_offline {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("Mode strict : les outils ci-dessous ne reçoivent rien de la preuve, même s'ils sont détectés (ni vignette par ffmpeg, ni lecture par libmpv).", "Strict mode: the tools below receive nothing from the evidence, even if they are detected (no thumbnail through ffmpeg, no playback through libmpv)."))
                            .small()
                            .color(ui.visuals().warn_fg_color),
                    )
                    .wrap(),
                );
            }
            ui.add_space(6.0);
            let local = media::exe_dir().map_or_else(|| tr!("(dossier d'OExplore inconnu)", "(OExplore folder unknown)").to_string(), |d| d.display().to_string());
            let subdirs = media::TOOL_SUBDIRS.map(|d| trf!("« {} »", "“{}”", d.replace('/', std::path::MAIN_SEPARATOR_STR))).join(", ");
            let before = settings.ffmpeg_local_dir;
            ui.checkbox(&mut settings.ffmpeg_local_dir, tr!("Chercher ffmpeg, ffprobe et libmpv à côté d'OExplore", "Search for ffmpeg, ffprobe and libmpv next to OExplore"))
                .on_hover_text(trf!(
                    "Avant les emplacements du système, OExplore regarde dans son propre dossier, puis dans ses sous-dossiers {subdirs}. Utile pour une copie portable : déposez-y les outils.", "Before the system's locations, OExplore looks in its own folder, then in its subfolders {subdirs}. Useful for a portable copy: put the tools there."
                ));
            ui.add(egui::Label::new(RichText::new(trf!("Dossier d'OExplore : {local} (puis {subdirs})", "OExplore folder: {local} (then {subdirs})")).small().monospace().color(pal.weak)).wrap());
            if settings.ffmpeg_local_dir != before {
                // Pris en compte tout de suite par la détection relancée ci-dessous.
                media::set_local_dir(settings.ffmpeg_local_dir);
                local_changed = true;
            }
            ui.add_space(6.0);
            match &self.detected {
                Some(d) => {
                    let tool = |t: &ToolInfo| t.version.as_ref().map(|v| (format!("version {v}"), t.path.as_ref().map(|p| p.display().to_string())));
                    tool_block(
                        ui,
                        pal,
                        "ffmpeg",
                        tool(&d.ffmpeg.ffmpeg),
                        d.ffmpeg.ffmpeg.problem.as_deref(),
                        tr!("Vignettes des vidéos qu'OExplore ne décode pas lui-même (autres que H.264, HEVC, MPEG-1/2, MPEG-4 Part 2 et MJPEG en MP4, MOV, 3GP, MKV, WebM, AVI, MPEG-TS, MPEG-PS ou flux brut), et lecture muette quand libmpv manque.", "Thumbnails of videos that OExplore does not decode itself (other than H.264, HEVC, MPEG-1/2, MPEG-4 Part 2 and MJPEG in MP4, MOV, 3GP, MKV, WebM, AVI, MPEG-TS, MPEG-PS or raw stream), and silent playback when libmpv is missing."),
                        tr!("Placez ffmpeg (ffmpeg.exe sous Windows) à côté d'OExplore ou dans son sous-dossier « ffmpeg », ou installez-le avec le gestionnaire de paquets du système. Cliquez ensuite sur « Détecter à nouveau ».", "Place ffmpeg (ffmpeg.exe on Windows) next to OExplore or in its “ffmpeg” subfolder, or install it with the system's package manager. Then click “Detect again”."),
                    );
                    tool_block(
                        ui,
                        pal,
                        "ffprobe",
                        tool(&d.ffmpeg.ffprobe),
                        d.ffmpeg.ffprobe.problem.as_deref(),
                        tr!("Mesure des vidéos (dimensions, cadence, durée) pour la lecture muette.", "Measurement of videos (dimensions, frame rate, duration) for silent playback."),
                        tr!("Livré avec ffmpeg ; placez-le à côté de ffmpeg (ffprobe.exe sous Windows). Sans lui, la durée d'une vidéo est lue par ffmpeg.", "Supplied with ffmpeg; place it next to ffmpeg (ffprobe.exe on Windows). Without it, a video's duration is read by ffmpeg."),
                    );
                    tool_block(
                        ui,
                        pal,
                        "libmpv",
                        d.mpv.as_ref().map(|m| (mpv_label(m), m.path.as_ref().map(|p| p.display().to_string()))),
                        d.mpv_problem.as_deref(),
                        tr!("Lecteur intégré, avec le son, pour l'audio et la vidéo.", "Built-in player, with sound, for audio and video."),
                        tr!("Placez libmpv à côté d'OExplore ou dans son sous-dossier « mpv » : libmpv-2.dll sous Windows (archive « mpv-dev » ; mpv.exe seul ne suffit pas), libmpv.so.2 sous Linux, libmpv.2.dylib sous macOS ; ou installez mpv avec le gestionnaire de paquets du système.", "Place libmpv next to OExplore or in its “mpv” subfolder: libmpv-2.dll on Windows (“mpv-dev” archive; mpv.exe alone is not enough), libmpv.so.2 on Linux, libmpv.2.dylib on macOS; or install mpv with the system's package manager."),
                    );
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr!("Recherche des outils…", "Searching for the tools…"));
                    });
                }
            }
            ui.add(egui::Label::new(RichText::new(trf!("Confinement : {}.", "Confinement: {}.", crate::sandbox::describe())).small().color(pal.weak)).wrap())
                .on_hover_text(tr!("ffmpeg, ffprobe et les lecteurs externes décodent la preuve : ils sont lancés confinés, avec le service local d'OExplore pour seule destination réseau là où le système le permet. libmpv, chargée dans OExplore même, n'est pas confinée : le mode strict l'écarte.", "ffmpeg, ffprobe and the external players decode the evidence: they are launched confined, with OExplore's local service as their only network destination where the system allows it. libmpv, loaded inside OExplore itself, is not confined: strict mode excludes it."));
            ui.horizontal(|ui| {
                redetect |= ui
                    .add_enabled(!busy, egui::Button::new(tr!("Détecter à nouveau", "Detect again")))
                    .on_hover_text(tr!("Après avoir installé ffmpeg ou mpv, sans relancer OExplore. Le résultat est noté dans le journal.", "After installing ffmpeg or mpv, without restarting OExplore. The result is noted in the log."))
                    .clicked();
                if busy && self.detected.is_some() {
                    ui.spinner();
                }
            });

                }
                Tab::Chargement => {
                    ui.strong(tr!("Chargement", "Loading"));
                    ui.weak(tr!("Ce qu'OExplore fait quand une preuve est ouverte.", "What OExplore does when evidence is opened."));
                    ui.add_space(4.0);
                    ui.checkbox(&mut settings.hash_on_open, tr!("Calculer les empreintes de l'image dès son ouverture", "Compute the image hashes as soon as it is opened"))
                        .on_hover_text(tr!("MD5, SHA-1 et SHA-256 du flux brut, comparés aux empreintes stockées (E01) ; pour un conteneur AFF4, vérification de l'arbre d'empreintes qu'il stocke. En arrière-plan, interruptible.", "MD5, SHA-1 and SHA-256 of the raw stream, compared with the stored hashes (E01); for an AFF4 container, verification of the hash tree it stores. In the background, interruptible."));
                    ui.checkbox(&mut settings.warn_logical, tr!("Avertir avant d'ouvrir un dossier en mode logique", "Warn before opening a folder in logical mode"))
                        .on_hover_text(tr!("Le parcours d'un dossier par le système peut mettre à jour des dates d'accès sur le support examiné.", "Browsing a folder through the system may update access dates on the examined medium."));
                }
                Tab::Horodatage => self.horodatage_tab(ui, settings, pal, preuve.as_ref()),
                Tab::Videos => {
                    ui.strong(tr!("Vidéos", "Videos"));
            ui.checkbox(&mut settings.video_scenes, tr!("Montrer un aperçu avec plusieurs scènes", "Show a preview with several scenes")).on_hover_text(
                tr!("Dans les vues Vignettes et Pages, chaque vidéo montre une planche de scènes prises à intervalles réguliers, plutôt qu'une seule image.", "In the Thumbnails and Pages views, each video shows a contact sheet of scenes taken at regular intervals, rather than a single image."),
            );
            ui.add_enabled_ui(settings.video_scenes, |ui| {
                ui.indent("scenes_video", |ui| {
                    ui.horizontal(|ui| {
                        ui.label(tr!("Nombre de scènes", "Number of scenes"));
                        let mut n = self.scenes_draft.unwrap_or(settings.scene_count);
                        let r = ui.add(egui::Slider::new(&mut n, thumbs::SCENES));
                        if r.drag_stopped() || (r.changed() && !r.dragged()) {
                            settings.scene_count = n;
                            self.scenes_draft = None;
                        } else if r.dragged() {
                            self.scenes_draft = Some(n);
                        }
                    });
                    ui.weak(
                        tr!("Chaque scène est prise au milieu d'une tranche égale de la durée, ni au tout début ni à la toute fin ; \
                         la planche est disposée au plus près du carré. Chaque scène étant extraite par ffmpeg, plus il y en a, \
                         plus les vignettes sont longues à préparer.", "Each scene is taken in the middle of an equal slice of the duration, neither at the very beginning nor at the very end; the contact sheet is arranged as close to a square as possible. Each scene being extracted by ffmpeg, the more there are, the longer thumbnails take to prepare."),
                    );
                });
            });
            if ffmpeg_missing {
                ui.colored_label(ui.visuals().warn_fg_color, tr!("ffmpeg est introuvable : seules les vidéos H.264, HEVC, MPEG-1/2, MPEG-4 Part 2, H.263, Sorenson Spark, MPEG-4 de Microsoft, WMV 7, 8 et 9, VC-1, DV, ProRes, VP8, VP9, Theora, RealVideo 1 à 10, AV1, VP6, Cinepak et MJPEG (MP4, MOV, 3GP, MKV, WebM, AVI, MPEG-TS, MPEG-PS, FLV, WMV, RealMedia, MXF, DV, IVF, Ogg, flux brut…) ont une vignette, décodée par OExplore lui-même.", "ffmpeg cannot be found: only H.264, HEVC, MPEG-1/2, MPEG-4 Part 2, H.263, Sorenson Spark, Microsoft MPEG-4, WMV 7, 8 and 9, VC-1, DV, ProRes, VP8, VP9, Theora, RealVideo 1 to 10, AV1, VP6, Cinepak and MJPEG videos (MP4, MOV, 3GP, MKV, WebM, AVI, MPEG-TS, MPEG-PS, FLV, WMV, RealMedia, MXF, DV, IVF, Ogg, raw stream…) have a thumbnail, decoded by OExplore itself."));
            }
                }
                Tab::Icones => self.icones_tab(ui, &mut settings.icones, &icones),
                Tab::Carving => crate::carving::settings_tab(ui, &mut settings.carving),
                Tab::ObjetsEnfants => children_tab(ui, settings),
                Tab::Ressources => resources_tab(ui, settings),
                Tab::Temporaires => self.temporaires_tab(ui, settings, pal),
                Tab::Automatiques => crate::auto::settings_tab(ui, &mut settings.auto_steps, &mut self.auto_add),
                Tab::Export => export_tab(ui, settings, pal),
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.add_enabled(*settings != Settings::default(), egui::Button::new(tr!("Rétablir les valeurs par défaut", "Restore the default values"))).clicked() {
                    *settings = Settings::default();
                    self.scenes_draft = None;
                    self.cote_draft = None;
                    self.format_perso = None;
                }
                ui.weak(tr!("Gardés d'un lancement à l'autre.", "Kept from one launch to the next."));
            });
        });
        if redetect || local_changed {
            self.detect(ctx);
        }
        if !open {
            self.open = false;
            self.scenes_draft = None;
            self.cote_draft = None;
            self.fixe_draft = None;
            self.format_perso = None;
        }
        report
    }

    /// Onglet « Fichiers temporaires » : où OExplore crée ses dossiers de
    /// travail. Rien n'est créé à l'affichage : seulement quand un dossier est
    /// choisi, ou sur « Essayer cet emplacement ».
    fn temporaires_tab(&mut self, ui: &mut egui::Ui, settings: &mut Settings, pal: &Palette) {
        use crate::prive::{self, Emplacement};
        let texte = |ui: &mut egui::Ui, text: &str| {
            ui.add(egui::Label::new(text).wrap());
        };
        let weak = |ui: &mut egui::Ui, text: &str| {
            ui.add(egui::Label::new(RichText::new(text).small().color(pal.weak)).wrap());
        };
        let chemin = |ui: &mut egui::Ui, text: String| {
            ui.add(egui::Label::new(RichText::new(text).small().monospace().color(pal.weak)).wrap());
        };
        ui.strong(tr!("Fichiers temporaires", "Temporary files"));
        texte(
            ui,
            tr!("Pendant l'examen, OExplore crée des dossiers de travail : l'index du contenu (Traitements > Indexer le contenu) et les copies \
             des fichiers ouverts avec le logiciel par défaut. Ils sont réservés au compte qui lance OExplore, portent un nom tiré au hasard, \
             et sont effacés au plus tard à la fermeture d'OExplore. La garde du support examiné vérifie l'emplacement avant chaque \
             création : rien n'est jamais écrit sur la preuve.", "During the examination, OExplore creates working folders: the content index (Processing > Index the content) and the copies of files opened with the default application. They are reserved for the account that launches OExplore, bear a random name, and are erased at the latest when OExplore closes. The examined medium's guard checks the location before each creation: nothing is ever written to the evidence."),
        );
        ui.add_space(6.0);
        let mut choisir = false;
        ui.radio_value(&mut settings.temporaires, Emplacement::Executable, tr!("À côté d'OExplore (par défaut)", "Next to OExplore (default)"));
        ui.indent("temporaires_defaut", |ui| {
            chemin(ui, prive::defaut().map_or_else(|| tr!("(dossier d'OExplore inconnu)", "(OExplore folder unknown)").to_string(), |d| d.display().to_string()));
            weak(
                ui,
                tr!("Une copie portable d'OExplore, lancée depuis un support d'outils, n'écrit ainsi rien dans le dossier temporaire du poste. \
                 Le dossier est créé à la première utilisation, et retiré à la fermeture s'il est vide. S'il n'est pas utilisable \
                 (support protégé en écriture, OExplore installé dans un dossier réservé, dossier d'un autre compte), le dossier \
                 temporaire du système le remplace, et le journal le dit.", "A portable copy of OExplore, launched from a tools medium, thus writes nothing in the computer's temporary folder. The folder is created on first use, and removed on closing if it is empty. If it is not usable (write-protected medium, OExplore installed in a reserved folder, folder of another account), the system's temporary folder replaces it, and the log says so."),
            );
        });
        ui.radio_value(&mut settings.temporaires, Emplacement::Systeme, tr!("Dossier temporaire du système", "System temporary folder"));
        ui.indent("temporaires_systeme", |ui| {
            chemin(ui, std::env::temp_dir().display().to_string());
        });
        let choisi = match &settings.temporaires {
            Emplacement::Dossier(d) => Some(d.clone()),
            _ => None,
        };
        ui.horizontal(|ui| {
            choisir |= ui.radio(choisi.is_some(), tr!("Autre dossier", "Other folder")).clicked() && choisi.is_none();
            choisir |= ui.button(if choisi.is_some() { tr!("Choisir un autre dossier…", "Choose another folder…") } else { tr!("Choisir…", "Choose…") }).clicked();
        });
        ui.indent("temporaires_choisi", |ui| {
            if let Some(d) = &choisi {
                chemin(ui, d.display().to_string());
            }
            weak(
                ui,
                tr!("Un support d'outils, un disque de travail. Ce dossier n'est jamais remplacé par un autre : s'il est introuvable \
                 (support débranché) ou refusé par la garde, le traitement n'est pas lancé, et le journal dit pourquoi.", "A tools medium, a working disk. This folder is never replaced by another: if it cannot be found (medium unplugged) or is refused by the guard, the task is not started, and the log says why."),
            );
        });
        if choisir {
            let mut dialog = rfd::FileDialog::new().set_title(tr!("Dossier des fichiers temporaires", "Temporary files folder"));
            if let Some(d) = &choisi {
                dialog = dialog.set_directory(d);
            }
            if let Some(d) = dialog.pick_folder() {
                let e = Emplacement::Dossier(d.clone());
                // Le chemin est gardé dans les réglages, écrits en texte.
                let essai = if d.to_str().is_none() { Err(tr!("ce chemin contient des caractères qui ne peuvent pas être enregistrés dans les réglages", "this path contains characters that cannot be saved in the settings").to_string()) } else { prive::verifier(&e) };
                if essai.is_ok() {
                    settings.temporaires = e.clone();
                }
                self.essai_temporaires = Some((e, essai));
            }
        }
        ui.add_space(6.0);
        if ui.button(tr!("Essayer cet emplacement", "Try this location")).on_hover_text(tr!("Consulte la garde, crée le dossier s'il le faut (dossier par défaut), y crée puis efface un dossier de travail d'essai.", "Consults the guard, creates the folder if needed (default folder), creates then erases a test working folder there.")).clicked() {
            self.essai_temporaires = Some((settings.temporaires.clone(), prive::verifier(&settings.temporaires)));
        }
        match &self.essai_temporaires {
            Some((e, Ok(r))) if *e == settings.temporaires => match &r.remplace {
                None => {
                    ui.label(trf!("✔ Utilisable : {}", "✔ Usable: {}", r.chemin.display()));
                }
                Some(pourquoi) => {
                    ui.colored_label(ui.visuals().warn_fg_color, trf!("⚠ Le dossier à côté d'OExplore n'est pas utilisable ({pourquoi}) : le dossier temporaire du système le remplacera, {}.", "⚠ The folder next to OExplore is not usable ({pourquoi}): the system's temporary folder will replace it, {}.", r.chemin.display()));
                }
            },
            Some((e, Err(pourquoi))) if *e == settings.temporaires || matches!(e, Emplacement::Dossier(_)) => {
                let quoi = match e {
                    Emplacement::Dossier(d) if *e != settings.temporaires => trf!("✖ {} n'a pas été retenu : {pourquoi}.", "✖ {} was not kept: {pourquoi}.", d.display()),
                    _ => trf!("✖ Inutilisable : {pourquoi}.", "✖ Unusable: {pourquoi}."),
                };
                ui.add(egui::Label::new(RichText::new(quoi).color(pal.deleted)).wrap());
            }
            _ => {}
        }
        ui.add_space(6.0);
        match prive::en_service() {
            Some(r) => chemin(ui, trf!("En service dans cette session : {}", "In use in this session: {}", r.chemin.display())),
            None => weak(ui, tr!("Aucun dossier de travail n'a encore été créé dans cette session.", "No working folder has been created in this session yet.")),
        }
        weak(
            ui,
            tr!("Un changement vaut pour les dossiers de travail créés ensuite ; l'index du contenu déjà commencé reste où il est jusqu'à \
             la fermeture de la preuve. Sous Windows, chaque dossier de travail reçoit ses propres droits (le compte d'OExplore et le \
             système seulement), quels que soient ceux du dossier qui le contient ; sous Linux et macOS, ni ce dossier ni ceux qui le \
             contiennent ne doivent permettre à un autre compte d'y défaire ce qu'OExplore crée (dossier d'un autre compte, ouvert \
             en écriture à tous) : sinon, il n'est pas employé.", "A change applies to the working folders created afterwards; the content index already started stays where it is until the evidence is closed. On Windows, each working folder receives its own permissions (OExplore's account and the system only), whatever those of the folder containing it; on Linux and macOS, neither this folder nor those containing it may allow another account to undo there what OExplore creates (folder of another account, open for writing to all): otherwise, it is not used."),
        );
    }

    /// Onglet « Horodatage » : le fuseau horaire, son application à chaque
    /// preuve ouverte, la preuve ouverte elle-même, et l'affichage des dates.
    fn horodatage_tab(&mut self, ui: &mut egui::Ui, settings: &mut Settings, pal: &Palette, preuve: Option<&PreuveFuseau<'_>>) {
        let weak = |ui: &mut egui::Ui, text: String| {
            ui.add(egui::Label::new(RichText::new(text).small().color(pal.weak)).wrap());
        };
        ui.strong(tr!("Fuseau horaire", "Time zone"));
        ui.add(
            egui::Label::new(
                tr!("Les dates que le système de fichiers enregistre en UTC (NTFS, ext4, APFS, HFS+, comme celles des courriels et de la \
                 navigation web) sont montrées à l'heure de ce fuseau, avec leur décalage, plutôt qu'en UTC. Les systèmes qui écrivent \
                 l'heure locale, sans fuseau (FAT, certaines dates exFAT, ZIP), ne l'utilisent pas : leurs dates sont montrées telles \
                 qu'écrites, jamais converties. Le fuseau appliqué est rappelé dans le journal, le rapport et l'affaire. \
                 Les heures du journal de la session sont, elles, toujours montrées à l'heure du fuseau choisi ici, décalage indiqué.", "Dates that the file system records in UTC (NTFS, ext4, APFS, HFS+, like those of emails and web browsing) are shown in this time zone's time, with their offset, rather than in UTC. Systems that write local time, without a time zone (FAT, some exFAT dates, ZIP), do not use it: their dates are shown as written, never converted. The applied time zone is recalled in the log, the report and the case. The times of the session log are always shown in the time zone chosen here, offset indicated."),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        if self.libelle.as_ref().is_none_or(|(f, _)| *f != settings.fuseau) {
            self.libelle = Some((settings.fuseau.clone(), dates::libelle(&settings.fuseau)));
        }
        let shown = self.libelle.as_ref().map_or_else(String::new, |l| l.1.clone());
        let mut choisi: Option<Fuseau> = None;
        let mut ouverte = false;
        ui.horizontal(|ui| {
            ui.label(tr!("Fuseau", "Time zone"));
            egui::ComboBox::from_id_salt("fuseau_horaire")
                .selected_text(shown)
                .width(390.0)
                .height(360.0)
                .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                .show_ui(ui, |ui| {
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.recherche).hint_text(tr!("Chercher : Paris, new york, +05:30…", "Search: Paris, new york, +05:30…")).desired_width(f32::INFINITY),
                    );
                    // Le champ de recherche prend le clavier dès l'ouverture de la liste.
                    if !self.liste_ouverte {
                        edit.request_focus();
                    }
                    ouverte = true;
                    let norm = |s: &str| s.to_lowercase().replace(['_', '/'], " ").replace('−', "-");
                    let q = norm(self.recherche.trim());
                    let mut found = 0usize;
                    egui::ScrollArea::vertical().max_height(300.0).auto_shrink([false, true]).show(ui, |ui| {
                        let fixe = matches!(settings.fuseau, Fuseau::Fixe(_));
                        if q.is_empty() || norm(tr!("décalage fixe decalage fixe sans changement d'heure", "fixed offset without time change décalage fixe")).contains(&q) {
                            found += 1;
                            if ui
                                .selectable_label(fixe, tr!("Décalage fixe, sans changement d'heure…", "Fixed offset, without time change…"))
                                .on_hover_text(tr!("Quand seul le décalage est connu. Il ne suit ni l'heure d'été ni les changements d'autrefois : préférez le fuseau du lieu.", "When only the offset is known. It follows neither daylight saving time nor past changes: prefer the place's time zone."))
                                .clicked()
                            {
                                // Le décalage du fuseau choisi jusqu'ici, à cette saison ; sinon UTC+1.
                                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
                                let m = settings
                                    .fuseau
                                    .zone()
                                    .ok()
                                    .and_then(|tz| jiff::Timestamp::from_second(now).ok().map(|t| tz.to_offset(t).seconds() / 60))
                                    .filter(|m| *m != 0)
                                    .unwrap_or(60);
                                choisi = Some(if fixe { settings.fuseau.clone() } else { Fuseau::Fixe((m - m % 15).clamp(*dates::FIXE.start(), *dates::FIXE.end())) });
                                ui.close();
                            }
                        }
                        for c in dates::liste() {
                            if !q.is_empty() && !norm(&c.libelle).contains(&q) {
                                continue;
                            }
                            found += 1;
                            if ui.selectable_label(settings.fuseau == c.fuseau, &c.libelle).clicked() {
                                choisi = Some(c.fuseau.clone());
                                ui.close();
                            }
                        }
                    });
                    if found == 0 {
                        ui.weak(tr!("Aucun fuseau ne correspond.", "No time zone matches."));
                    }
                });
            if self.poste.is_none() {
                self.poste = Some(dates::fuseau_du_poste());
            }
            if let Some(Some(poste)) = &self.poste {
                if *poste != settings.fuseau
                    && !(poste.est_utc() && settings.fuseau.est_utc())
                    && ui
                        .button(tr!("Celui de ce poste", "This computer's"))
                        .on_hover_text(trf!("{} : le fuseau du poste d'examen. Ce n'est pas forcément celui du poste d'origine de la preuve.", "{}: the examination workstation's time zone. It is not necessarily that of the evidence's original computer.", poste.nom()))
                        .clicked()
                {
                    choisi = Some(poste.clone());
                }
            }
        });
        self.liste_ouverte = ouverte;
        if let Some(f) = choisi {
            if f != settings.fuseau {
                settings.fuseau = f;
            }
            self.recherche.clear();
            self.fixe_draft = None;
        }
        if let Fuseau::Fixe(m) = settings.fuseau {
            ui.indent("decalage_fixe", |ui| {
                ui.horizontal(|ui| {
                    ui.label(tr!("Décalage", "Offset"));
                    let mut v = self.fixe_draft.unwrap_or(m);
                    let r = ui.add(egui::Slider::new(&mut v, dates::FIXE).step_by(15.0).custom_formatter(|v, _| fmt_offset(v as i32)));
                    if r.drag_stopped() || (r.changed() && !r.dragged()) {
                        settings.fuseau = Fuseau::Fixe(v);
                        self.fixe_draft = None;
                    } else if r.dragged() {
                        self.fixe_draft = Some(v);
                    }
                });
                weak(ui, tr!("Fixe : ne suit ni les changements d'heure été / hiver, ni ceux d'autrefois.", "Fixed: follows neither summer / winter time changes, nor past ones.").into());
            });
        }
        weak(
            ui,
            trf!(
                "Base des fuseaux IANA {}, intégrée à OExplore : heure d'été et changements d'autrefois compris, la même sur tous les postes d'examen.", "IANA time zone database {}, built into OExplore: daylight saving time and past changes included, the same on all examination workstations.",
                dates::version_base()
            ),
        );
        ui.add_space(6.0);
        ui.checkbox(&mut settings.fuseau_auto, tr!("Appliquer automatiquement ce fuseau à chaque image, dossier ou disque ouvert", "Automatically apply this time zone to each image, folder or disk opened")).on_hover_text(
            tr!("À l'ouverture de chaque preuve ; et, tant que la case est cochée, à la preuve ouverte quand le fuseau choisi change. \
             Une affaire chargée rétablit le fuseau enregistré avec elle. Décochée, une preuve s'ouvre sans fuseau : dates en UTC, \
             heures locales sans fuseau connu ; le bouton ci-dessous applique alors le fuseau à la preuve ouverte.", "When each evidence is opened; and, as long as the box is checked, to the open evidence when the chosen time zone changes. A loaded case restores the time zone saved with it. Unchecked, an evidence opens without a time zone: dates in UTC, local times without a known time zone; the button below then applies the time zone to the open evidence."),
        );

        ui.add_space(8.0);
        self.format_dates_ui(ui, settings, pal);

        ui.add_space(8.0);
        ui.strong(tr!("Preuve ouverte", "Open evidence"));
        match preuve {
            None => {
                ui.weak(tr!("Aucune image, aucun dossier ni disque n'est ouvert.", "No image, folder or disk is open."));
            }
            Some(p) => {
                ui.add(egui::Label::new(RichText::new(&p.chemin).monospace().small().color(pal.weak)).wrap());
                match p.fuseau {
                    Some((f, o)) => ui.label(trf!("Fuseau {}, {}.", "Time zone {}, {}.", f.nom(), o.texte())),
                    None => ui.label(tr!("Aucun fuseau : dates en UTC.", "No time zone: dates in UTC.")),
                };
                // Ce que le fuseau fait des dates de chaque volume.
                let horloge = dates::Horloge::new(p.fuseau.map(|x| &x.0));
                egui::Grid::new("fuseau_volumes").num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
                    for (titre, utc, locale) in p.volumes {
                        ui.label(RichText::new(titre).small());
                        ui.add(egui::Label::new(RichText::new(dates::portee(&horloge, *utc, *locale)).small()).wrap());
                        ui.end_row();
                    }
                });
                ui.horizontal(|ui| {
                    let same = p.fuseau.is_some_and(|x| x.0 == settings.fuseau);
                    let pending = self.fixe_draft.is_some();
                    let label = match &settings.fuseau {
                        Fuseau::Iana(n) => trf!("Appliquer {n} à cette preuve", "Apply {n} to this evidence"),
                        Fuseau::Fixe(m) => trf!("Appliquer {} à cette preuve", "Apply {} to this evidence", fmt_offset(*m)),
                    };
                    if ui
                        .add_enabled(!same && !pending, egui::Button::new(label))
                        .on_disabled_hover_text(tr!("C'est déjà le fuseau de cette preuve.", "This is already the time zone of this evidence."))
                        .clicked()
                    {
                        self.demande = Some(DemandeFuseau::Appliquer(settings.fuseau.clone()));
                    }
                    if ui
                        .add_enabled(p.fuseau.is_some(), egui::Button::new(tr!("Retirer le fuseau", "Remove the time zone")))
                        .on_hover_text(tr!("Dates en UTC.", "Dates in UTC."))
                        .clicked()
                    {
                        self.demande = Some(DemandeFuseau::Retirer);
                    }
                });
            }
        }

        ui.add_space(8.0);
        let f = FormatDate::lire(&settings.format_dates).unwrap_or_default();
        let paris = f.ecrire(EXEMPLE.secs + 3600);
        weak(
            ui,
            trf!(
                "Avec un fuseau appliqué, les dates UTC sont montrées à son heure, suivies de leur seul décalage : « {paris} +01:00 » dans \
                 la liste des fichiers, « {paris} UTC+01:00 » dans les propriétés, les infobulles et les exports ; de même dans les filtres \
                 de dates, les courriels, la navigation web, la chronologie du système et le rapport. Le bodyfile reste en secondes UTC. \
                 Le journal de la session suit le fuseau choisi ici, qu'une preuve soit ouverte ou non, et le format des dates : \
                 « {paris} +01:00 ». Les tableaux de l'analyse du système \
                 gardent les dates telles qu'elle les a relevées, sans fuseau, au format choisi.", "With a time zone applied, UTC dates are shown in its time, followed only by their offset: “{paris} +01:00” in the file list, “{paris} UTC+01:00” in the properties, tooltips and exports; likewise in date filters, emails, web browsing, the system timeline and the report. The bodyfile remains in UTC seconds. The session log follows the time zone chosen here, whether an evidence is open or not, and the date format: “{paris} +01:00”. The system analysis tables keep the dates as it read them, without time zone, in the chosen format."
            ),
        );
    }

    /// « Format des dates » (onglet Horodatage) : un format de la liste, ou un
    /// motif personnalisé, vérifié à la saisie et appliqué dès qu'il est valable.
    fn format_dates_ui(&mut self, ui: &mut egui::Ui, settings: &mut Settings, pal: &Palette) {
        let weak = |ui: &mut egui::Ui, text: String| {
            ui.add(egui::Label::new(RichText::new(text).small().color(pal.weak)).wrap());
        };
        ui.strong(tr!("Format des dates", "Date format"));
        ui.add(
            egui::Label::new(
                tr!("L'ordre du jour, du mois et de l'année, et leurs séparateurs, dans toute l'interface : liste des fichiers, propriétés, \
                 filtres de dates (saisis dans le même ordre), courriels, navigation web, analyse du système, journal, exports et rapport. \
                 Seule l'écriture change : ni la valeur des dates, ni le fuseau, ni la précision.", "The order of day, month and year, and their separators, in the whole interface: file list, properties, date filters (entered in the same order), emails, web browsing, system analysis, log, exports and report. Only the writing changes: neither the value of the dates, nor the time zone, nor the precision."),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        let propose = formats().iter().any(|(m, _)| *m == settings.format_dates);
        let perso = self.format_perso.is_some() || !propose;
        let actuel = FormatDate::lire(&settings.format_dates).unwrap_or_default();
        let shown = if perso { trf!("Personnalisé · {}", "Custom · {}", actuel.motif_affiche()) } else { format!("{} · {}", actuel.motif_affiche(), actuel.ecrire(EXEMPLE.secs)) };
        ui.horizontal(|ui| {
            ui.label("Format");
            egui::ComboBox::from_id_salt("format_dates").selected_text(shown).width(390.0).show_ui(ui, |ui| {
                for (m, ou) in formats() {
                    let Ok(f) = FormatDate::lire(m) else { continue };
                    let ou = if ou.is_empty() { String::new() } else { format!(" ({ou})") };
                    if ui.selectable_label(!perso && settings.format_dates == m, format!("{} · {}{ou}", f.motif_affiche(), f.ecrire(EXEMPLE.secs))).clicked() {
                        settings.format_dates = m.to_string();
                        self.format_perso = None;
                    }
                }
                if ui.selectable_label(perso, tr!("Personnalisé…", "Custom…")).on_hover_text(tr!("Votre propre ordre et vos propres séparateurs", "Your own order and separators")).clicked() && self.format_perso.is_none() {
                    self.format_perso = Some(FormatDate::lire(&settings.format_dates).map_or_else(|_| settings.format_dates.clone(), |f| f.motif_affiche()));
                }
            });
        });
        if perso {
            let saisie = self.format_perso.get_or_insert_with(|| FormatDate::lire(&settings.format_dates).map_or_else(|_| settings.format_dates.clone(), |f| f.motif_affiche()));
            ui.indent("format_perso", |ui| {
                let mut erreur = None;
                ui.horizontal(|ui| {
                    ui.label(tr!("Motif", "Pattern"));
                    let r = ui.add(egui::TextEdit::singleline(saisie).desired_width(220.0).hint_text(tr!("JJ:MM:AAAA HH:MM:SS", "DD:MM:YYYY HH:MM:SS")));
                    match FormatDate::lire(saisie) {
                        Ok(f) => {
                            if r.changed() {
                                settings.format_dates = f.motif();
                            }
                            ui.label(format!("✔ {}", f.ecrire(EXEMPLE.secs)));
                        }
                        Err(e) => erreur = Some(e),
                    }
                });
                if let Some(e) = erreur {
                    ui.add(egui::Label::new(RichText::new(trf!("✖ {e}. Le format reste {}.", "✖ {e}. The format remains {}.", FormatDate::lire(&settings.format_dates).map_or_else(|_| settings.format_dates.clone(), |f| f.motif_affiche()))).color(ui.visuals().warn_fg_color)).wrap());
                }
                weak(
                    ui,
                    trf!(
                        "{} ; tout autre signe sépare les éléments. Lettres françaises ou anglaises (JJ ou DD, AAAA ou YYYY), majuscules \
                         ou minuscules : « dd:mm:yyyy hh:mm:ss » convient. MM est le mois, ou les minutes juste après HH ou juste avant SS. \
                         Les six éléments sont obligatoires, l'année sur quatre chiffres : une date montrée ne perd jamais de précision.", "{}; any other sign separates the elements. English or French letters (DD or JJ, YYYY or AAAA), upper or lower case: “dd:mm:yyyy hh:mm:ss” works. MM is the month, or the minutes just after HH or just before SS. The six elements are required, the year in four digits: a date shown never loses precision.",
                        format_dates::aide()
                    ),
                );
            });
        }
        weak(
            ui,
            trf!(
                "Aperçu : {} ; à la précision d'origine (NTFS) : {}.", "Preview: {}; at the original precision (NTFS): {}.",
                actuel.ecrire(EXEMPLE.secs),
                actuel.ecrire_stamp(EXEMPLE, 7)
            ),
        );
    }
}

/// Onglet « Ressources » : mémoire maximale d'OExplore, fils par traitement.
fn resources_tab(ui: &mut egui::Ui, settings: &mut Settings) {
    use oexplore_engine::catalog::fmt_size;
    use oexplore_engine::limits;
    let weak = ui.visuals().weak_text_color();
    let warn = ui.visuals().warn_fg_color;
    let note = |ui: &mut egui::Ui, text: String, color| {
        ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap());
    };

    ui.strong(tr!("Mémoire maximale", "Maximum memory"));
    let physical = limits::physical_memory();
    let used = limits::memory_in_use();
    // Proposée quand on pose une limite : les trois quarts de la mémoire du poste, ou 4 Gio.
    let suggested = physical.map_or(4096, |p| (p >> 20) * 3 / 4).max(MEMORY_MIN_MIB);
    let mut limited = settings.memory_mib > 0;
    ui.horizontal(|ui| {
        if ui.radio_value(&mut limited, false, tr!("Sans limite", "No limit")).changed() {
            settings.memory_mib = 0;
        }
        if ui.radio_value(&mut limited, true, tr!("Au plus", "At most")).changed() && settings.memory_mib == 0 {
            settings.memory_mib = suggested;
        }
        let max = physical.map_or(1 << 22, |p| (p >> 20).max(MEMORY_MIN_MIB));
        let mut mib = if limited { settings.memory_mib } else { suggested };
        let r = ui.add_enabled(limited, egui::DragValue::new(&mut mib).range(MEMORY_MIN_MIB..=max).speed(16.0).suffix(tr!(" Mio", " MiB")));
        if r.changed() && limited {
            settings.memory_mib = mib;
        }
        if limited {
            ui.weak(format!("({})", fmt_size(settings.memory_mib << 20)));
        }
        if let Some(p) = physical {
            if ui.add_enabled(limited, egui::Button::new(tr!("¾ de la mémoire du poste", "¾ of this computer's memory"))).on_hover_text(trf!("{} sur {}", "{} of {}", fmt_size(suggested << 20), fmt_size(p))).clicked() {
                settings.memory_mib = suggested;
            }
        }
    });
    let mut facts = Vec::new();
    if let Some(p) = physical {
        facts.push(trf!("Mémoire du poste : {}.", "This computer's memory: {}.", fmt_size(p)));
    }
    if let Some(u) = used {
        facts.push(trf!("Occupée par OExplore à l'instant : {}.", "Used by OExplore right now: {}.", fmt_size(u)));
    }
    if !facts.is_empty() {
        note(ui, facts.join(" "), weak);
    }
    note(
        ui,
        tr!("Au-delà, le traitement en cours est arrêté, et le journal le dit ; un fichier qu'il faudrait lire d'un coup pour l'analyser et qui ne tient pas \
         dans ce qui reste est signalé illisible, sans arrêter le traitement. Compte la mémoire d'OExplore lui-même : pas celle des programmes externes \
         (mpv, ffmpeg), ni les fichiers que le système garde en cache. S'applique aussitôt.", "Beyond it, the current task is stopped, and the log says so; a file that would have to be read in one go to be analyzed and that does not fit in what remains is reported unreadable, without stopping the task. Counts OExplore's own memory: not that of external programs (mpv, ffmpeg), nor the files the system keeps in cache. Applies at once.")
            .into(),
        weak,
    );
    if let (Some(limit), Some(u)) = (settings.memory_limit(), used) {
        if u >= limit {
            note(ui, trf!("Moins que ce qu'OExplore occupe déjà ({}) : tout traitement serait arrêté aussitôt, ou refusé.", "Less than what OExplore already uses ({}): any task would be stopped at once, or refused.", fmt_size(u)), warn);
        }
    }
    ui.add_space(8.0);

    ui.strong(tr!("Fils par traitement", "Threads per task"));
    let cores = limits::cores();
    let auto = limits::auto_threads();
    let mut fixed = settings.threads > 0;
    ui.horizontal(|ui| {
        if ui.radio_value(&mut fixed, false, trf!("Automatique ({auto})", "Automatic ({auto})")).changed() {
            settings.threads = 0;
        }
        if ui.radio_value(&mut fixed, true, tr!("Au plus", "At most")).changed() && settings.threads == 0 {
            settings.threads = auto;
        }
        let mut n = if fixed { settings.threads } else { auto };
        let r = ui.add_enabled(fixed, egui::DragValue::new(&mut n).range(1..=THREADS_MAX).speed(0.1).suffix(tr!(" fil(s)", " thread(s)")));
        if r.changed() && fixed {
            settings.threads = n;
        }
    });
    note(
        ui,
        trf!(
            "Le poste a {cores} cœur(s) ; automatique : un fil de moins, pour que l'interface garde un cœur, et {} au plus. Les fils des \
             traitements passent après l'interface : elle reste fluide pendant un traitement, même avec un fil par cœur. Plusieurs fils servent à l'identification des types, à la \
             détection du chiffrement, aux empreintes des fichiers et de l'image, au carving, à l'extraction des objets enfants, à la recherche dans le \
             contenu, aux éléments de navigation web et à la décompression des images (E01, AFF4…) ; la détection des icônes en emploie 3 au plus (une photo décodée pèse lourd). Un seul fil : \
             conseillé pour un disque mécanique lu en direct, que des lectures en parallèle ralentissent. S'applique aux traitements lancés ensuite.", "This computer has {cores} core(s); automatic: one thread fewer, so that the interface keeps a core, and {} at most. The tasks' threads give way to the interface: it stays smooth during a task, even with one thread per core. Several threads serve for type identification, encryption detection, file and image hashes, carving, child object extraction, content search, web browsing artifacts and the decompression of images (E01, AFF4…); icon detection uses 3 at most (a decoded photo weighs heavily). A single thread: advised for a mechanical disk read directly, which parallel reads slow down. Applies to the tasks started afterwards.",
            limits::AUTO_MAX_THREADS
        ),
        weak,
    );
    if fixed && settings.threads > cores {
        note(ui, trf!("Plus de fils que de cœurs ({cores}) : rarement plus rapide.", "More threads than cores ({cores}): rarely faster."), warn);
    } else if fixed && settings.threads == cores && cores > 1 {
        note(ui, tr!("Autant de fils que de cœurs : l'interface passe d'abord, mais l'aperçu et les vignettes se partagent ce qui reste.", "As many threads as cores: the interface comes first, but the preview and thumbnails share what remains.").into(), weak);
    }
    ui.add_space(8.0);
    ui.strong(tr!("Un traitement à la fois", "One task at a time"));
    note(
        ui,
        tr!("Un seul traitement tourne à la fois : tant qu'il n'est pas fini ou arrêté (« Arrêter », dans la barre d'état), les autres ne se lancent pas, \
         et le journal dit pourquoi. L'examen des icônes que demande le tri d'un onglet lui cède la place et reprend après.", "Only one task runs at a time: as long as it is not finished or stopped (“Stop”, in the status bar), the others do not start, and the log says why. The icon examination that a tab's sorting requires gives way to it and resumes afterwards.")
            .into(),
        weak,
    );
}

/// Onglet « Analyse des objets enfants » : le recalcul des CRC-32 des entrées d'archive.
fn children_tab(ui: &mut egui::Ui, settings: &mut Settings) {
    ui.strong(tr!("Vérification des CRC-32 (archives ZIP)", "CRC-32 verification (ZIP archives)"));
    ui.add(
        egui::Label::new(
            tr!("Chaque entrée d'une archive ZIP porte le CRC-32 de son contenu. Le recalculer demande de décompresser l'entrée \
             entière : un écart révèle un contenu altéré ou mal reconstitué (« somme de contrôle fausse »).", "Each entry of a ZIP archive carries the CRC-32 of its content. Recomputing it requires decompressing the whole entry: a mismatch reveals altered or badly rebuilt content (“wrong checksum”)."),
        )
        .wrap(),
    );
    ui.add_space(4.0);
    ui.checkbox(&mut settings.crc_auto, tr!("Traitement automatique : recalculer les CRC-32 pendant l'extraction des objets enfants", "Automatic processing: recompute CRC-32s during child object extraction"))
        .on_hover_text(tr!("Décoché, aucune entrée n'est vérifiée à l'extraction : toutes sont listées dans Analyse > Objets enfants > Entrées non traitées, d'où l'on choisit lesquelles vérifier.", "Unchecked, no entry is verified at extraction: all are listed in Analysis > Child objects > Unprocessed entries, from where you choose which ones to verify."));
    ui.add_enabled_ui(settings.crc_auto, |ui| {
        ui.indent("crc_mode", |ui| {
            ui.horizontal(|ui| {
                ui.radio_value(&mut settings.crc_all, false, tr!("Entrées d'au plus", "Entries of at most"));
                ui.add_enabled(
                    !settings.crc_all,
                    egui::DragValue::new(&mut settings.crc_max_mib).range(CRC_MAX_MIB).speed(1.0).suffix(tr!(" Mio", " MiB")),
                );
            });
            ui.radio_value(&mut settings.crc_all, true, tr!("Tout traiter, quelle que soit la taille des entrées", "Process everything, whatever the size of the entries"))
                .on_hover_text(tr!("Peut être long sur de grosses archives : chaque entrée est décompressée entièrement. L'arrêt du traitement reste possible.", "May take long on large archives: each entry is fully decompressed. Stopping the task remains possible."));
        });
    });
    ui.add_space(4.0);
    let (text, warn) = match (settings.crc_auto, settings.crc_all) {
        (false, _) => (tr!("Aucune entrée n'est vérifiée à l'extraction. Elles restent toutes à vérifier à la demande.", "No entry is verified at extraction. They all remain to be verified on request.").to_string(), false),
        (true, true) => (tr!("Toutes les entrées sont vérifiées, sans limite de taille ni de volume : l'extraction d'une grosse archive peut durer.", "All entries are verified, without size or volume limit: extracting a large archive may take time.").to_string(), true),
        (true, false) => (
            trf!(
                "Les entrées de plus de {} Mio ne sont pas vérifiées à l'extraction ; elles sont listées dans Analyse > Objets enfants > Entrées non traitées. \
                 Pour garder l'extraction rapide, chaque archive est de plus limitée à 512 Mio décodés au total ; les entrées au-delà sont listées de même.", "Entries larger than {} MiB are not verified at extraction; they are listed in Analysis > Child objects > Unprocessed entries. To keep extraction fast, each archive is also limited to 512 MiB decoded in total; entries beyond that are listed likewise.",
                settings.crc_max_mib
            ),
            false,
        ),
    };
    let color = if warn { ui.visuals().warn_fg_color } else { ui.visuals().weak_text_color() };
    ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap());
    ui.add_space(4.0);
    ui.weak(tr!("S'applique aux extractions lancées ensuite ; les entrées déjà extraites gardent leur état.", "Applies to extractions started afterwards; entries already extracted keep their state."));
}

/// Onglet « Export » : ce que les CSV de l'export des éléments et de la liste
/// des éléments sélectionnés contiennent.
fn export_tab(ui: &mut egui::Ui, settings: &mut Settings, pal: &Palette) {
    ui.strong(tr!("Export des éléments et de leur liste", "Export of items and of their list"));
    ui.add(
        egui::Label::new(
            tr!("Menu Fichier > « Exporter les éléments sélectionnés… », et « Exporter… » du clic droit ou du panneau Propriétés : les fichiers et \
             dossiers sélectionnés (un dossier avec tout son contenu) sont copiés dans le dossier choisi, à plat ou avec leur arborescence, avec \
             un CSV qui les décrit et une fiche d'export. Menu Fichier > « Exporter la liste des éléments sélectionnés… » : le CSV seul, sans rien \
             copier. Les colonnes de ces CSV sont exactement celles affichées dans la liste de l'onglet qui contient la sélection, dans le même \
             ordre (clic droit sur les titres des colonnes pour les choisir).", "File menu > “Export selected items…”, and “Export…” from the right-click or the Properties panel: the selected files and folders (a folder with all its content) are copied into the chosen folder, flat or with their tree structure, with a CSV describing them and an export sheet. File menu > “Export the list of selected items…”: the CSV alone, without copying anything. The columns of these CSVs are exactly those shown in the list of the tab containing the selection, in the same order (right-click on the column titles to choose them)."),
        )
        .wrap(),
    );
    ui.add_space(6.0);
    ui.checkbox(&mut settings.export_empreinte, tr!("Calculer l'empreinte des fichiers exportés ou listés", "Compute the hash of the exported or listed files"))
        .on_hover_text(tr!("SHA-256 de chaque copie, calculé pendant l'export sur les octets écrits ; pour une liste, de chaque fichier, lu dans la preuve pendant l'écriture de la liste.", "SHA-256 of each copy, computed during the export on the bytes written; for a list, of each file, read in the evidence while the list is written."));
    ui.indent("export_empreinte", |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(if settings.export_empreinte {
                    tr!("Une colonne est ajoutée à la fin du CSV : « SHA-256 du fichier exporté » pour un export, « SHA-256 calculé à l'export » pour une liste. \
                     Une empreinte incomplète y est marquée « (incomplète) », un échec y est dit.", "A column is added at the end of the CSV: “SHA-256 of the exported file” for an export, “SHA-256 computed at export” for a list. An incomplete hash is marked “(incomplete)” there, a failure is stated.")
                } else {
                    tr!("Aucune empreinte n'est calculée : le CSV n'a que les colonnes affichées. Les copies incomplètes et les échecs restent notés dans la fiche d'export et le journal.", "No hash is computed: the CSV only has the columns shown. Incomplete copies and failures remain noted in the export sheet and the log.")
                })
                .small()
                .color(pal.weak),
            )
            .wrap(),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use oexplore_engine::container::CrcPolicy;

    #[test]
    fn anciens_reglages_relus_sans_dossier_des_journaux() {
        // Réglages d'avant la seizième passe : le dossier des journaux d'audit est ignoré, le reste gardé.
        let old = r#"{"video_scenes":false,"journal_dir":"D:/journaux","hash_on_open":false}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!((s.video_scenes, s.hash_on_open), (false, false));
        assert!(!serde_json::to_string(&s).unwrap().contains("journal"));
    }

    /// Les onglets : « Chargement » (empreintes de l'image, avertissement du
    /// mode logique) en second, le mode strict dans « Outils externes », plus
    /// d'« Examen et traçabilité » ni d'examinateur.
    #[test]
    fn onglets_des_parametres() {
        let noms: Vec<&str> = Tab::ALL.iter().map(|t| t.label()).collect();
        assert_eq!(noms[..2], ["Outils externes", "Chargement"]);
        // Les réglages de la détection des icônes ont leur onglet.
        assert!(noms.contains(&"Icônes et logos"));
        assert!(!noms.contains(&"Examen et traçabilité"));
        let ctx = egui::Context::default();
        let pal = crate::theme::palette(true);
        let mut w = SettingsWindow { open: true, ..Default::default() };
        let mut s = Settings::default();
        let textes = |w: &mut SettingsWindow, s: &mut Settings| -> Vec<String> {
            let mut dernier = Vec::new();
            // La fenêtre se mesure d'abord, puis se dessine.
            for _ in 0..3 {
                let out = ctx.run(egui::RawInput::default(), |ctx| {
                    let _ = w.ui(ctx, s, &pal, None, OngletIcones::default());
                });
                dernier = out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None }).collect();
            }
            dernier
        };
        w.tab = Tab::Chargement;
        let t = textes(&mut w, &mut s);
        for attendu in ["Chargement", "Calculer les empreintes de l'image dès son ouverture", "Avertir avant d'ouvrir un dossier en mode logique"] {
            assert!(t.iter().any(|x| x == attendu), "{attendu} : {t:?}");
        }
        assert!(!t.iter().any(|x| x.starts_with("Mode strict") || x == "Examinateur" || x == "Numéro de dossier" || x == "Examen et traçabilité"), "{t:?}");
        w.tab = Tab::Outils;
        s.strict_offline = true;
        let t = textes(&mut w, &mut s);
        assert!(t.iter().any(|x| x == "Mode strict : aucun outil externe (ffmpeg, libmpv)"), "{t:?}");
        assert!(t.iter().any(|x| x.starts_with("Mode strict : les outils ci-dessous ne reçoivent rien de la preuve")), "{t:?}");
        assert!(!t.iter().any(|x| x.starts_with("Calculer les empreintes de l'image")), "{t:?}");
        // L'onglet Icônes et logos : les réglages de la détection, ouverts depuis le filtre Type.
        w.open = false;
        w.open_icones();
        assert!(w.open && w.tab == Tab::Icones);
        let mut vus = Vec::new();
        // La fenêtre, passée d'un onglet court à celui-ci, s'agrandit sur quelques images.
        for _ in 0..12 {
            let o = OngletIcones { comptes: [0, 2, 1, 0, 0, 0], mesurees: 7, progression: None, arrete: false };
            let avant = s.icones;
            let ecran = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1800.0))), ..Default::default() };
            let out = ctx.run(ecran, |ctx| {
                let _ = w.ui(ctx, &mut s, &pal, None, o);
            });
            assert_eq!(s.icones, avant, "rien de changé sans clic");
            vus = out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None }).collect();
        }
        for attendu in ["Détection des icônes et logos", "Par seuil", "Affiné", "Seuil de détection"] {
            assert!(vus.iter().any(|x| x == attendu), "{attendu} : {vus:?}");
        }
        assert!(vus.iter().any(|x| x.starts_with("7 images mesurée(s) jusqu'ici")), "{vus:?}");
        // L'onglet Carving : les options de la récupération par carving, ouvertes depuis son menu.
        w.open = false;
        w.open_carving();
        let t = textes(&mut w, &mut s);
        for attendu in ["Types recherchés", "Alignement des en-têtes", "512 octets", "4096 octets", "Balayer aussi l'espace alloué (fichiers imbriqués dans d'autres)"] {
            assert!(t.iter().any(|x| x == attendu), "{attendu} : {t:?}");
        }
        assert!(s.carving == Default::default() && !t.iter().any(|x| x.starts_with("Aucun type coché")), "{t:?}");
        // Gardés d'un lancement à l'autre, comme les autres réglages.
        assert!(vus.iter().any(|x| x == "Gardés d'un lancement à l'autre.") && !vus.iter().any(|x| x.contains("pour la session")), "{vus:?}");
    }

    /// Les réglages de la détection des icônes sont gardés avec les autres ;
    /// absents (réglages d'avant), ceux par défaut ; retouchés hors des
    /// bornes de l'onglet, ramenés dedans.
    #[test]
    fn reglages_des_icones_gardes_et_bornes() {
        let mut s = Settings::default();
        s.icones.mode = IconMode::Threshold;
        s.icones.threshold = 0.6;
        s.icones.criteria.palette = true;
        s.icones.refined_max_side = 2048;
        let relu: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(relu.repaired().icones, s.icones);
        let ancien: Settings = serde_json::from_str(r#"{"hash_on_open":false}"#).unwrap();
        assert_eq!(ancien.repaired().icones, IconSettings::default());
        // Les réglages par défaut d'avant le 26 décembre 2026, tels qu'écrits : ceux d'aujourd'hui.
        let ecrit = r#"{"icones":{"mode":"Threshold","threshold":0.45,"criteria":{"alpha":true,"transparency":true,"frame":false,"margin":false,"palette":false,"flatness":false},"max_side":800,"refined_max_side":800,"refined_unlimited":false}}"#;
        let ecrit: Settings = serde_json::from_str(ecrit).unwrap();
        assert!(ecrit.repaired() == Settings::default());
        let retouche: Settings = serde_json::from_str(r#"{"icones":{"threshold":7.0,"max_side":4000000000,"refined_max_side":1}}"#).unwrap();
        let r = retouche.repaired().icones;
        assert_eq!((r.threshold, r.max_side, r.refined_max_side), (0.85, icon_detect::DEFAULT_MAX_SIDE, *icon_detect::MAX_SIDE_RANGE.start()));
        assert_eq!(r.criteria, IconSettings::default().criteria, "critères absents : ceux par défaut");
    }

    #[test]
    fn anciens_reglages_relus_sans_examinateur_ni_dossier() {
        // Réglages d'avant la cinquante-huitième passe : examinateur et numéro de
        // dossier (onglet « Examen et traçabilité », retiré) sont ignorés, le reste gardé.
        let old = r#"{"examiner":"A. Martin","case_number":"2026/42","hash_on_open":false,"warn_logical":false,"strict_offline":true}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!((s.hash_on_open, s.warn_logical, s.strict_offline), (false, false, true));
        let text = serde_json::to_string(&s).unwrap();
        assert!(!text.contains("examiner") && !text.contains("case_number") && !text.contains("Martin"), "{text}");
    }

    #[test]
    fn empreinte_des_exports_par_defaut() {
        assert!(Settings::default().export_empreinte);
        // Réglages d'avant cette passe : l'empreinte des fichiers exportés est calculée.
        let s: Settings = serde_json::from_str(r#"{"examiner":"A. Martin"}"#).unwrap();
        assert!(s.export_empreinte);
        let s: Settings = serde_json::from_str(r#"{"export_empreinte":false}"#).unwrap();
        assert!(!s.repaired().export_empreinte);
    }

    #[test]
    fn crc_policy_suit_les_reglages() {
        let mut s = Settings::default();
        // Par défaut : automatique, jusqu'au seuil du moteur.
        assert_eq!(s.crc_policy(), CrcPolicy::Max(CrcPolicy::DEFAULT_MAX));
        s.crc_max_mib = 8;
        assert_eq!(s.crc_policy(), CrcPolicy::Max(8 << 20));
        s.crc_all = true;
        assert_eq!(s.crc_policy(), CrcPolicy::All);
        // Automatique décoché : rien n'est vérifié à l'extraction, quel que soit le reste.
        s.crc_auto = false;
        assert_eq!(s.crc_policy(), CrcPolicy::Off);
        s.crc_all = false;
        assert_eq!(s.crc_policy(), CrcPolicy::Off);
    }

    #[test]
    fn ressources_par_defaut_et_bornes() {
        // Par défaut : fils automatiques, mémoire sans limite.
        let s = Settings::default();
        assert_eq!((s.threads, s.memory_limit()), (0, None));
        // Réglages d'avant la dix-huitième passe : les ressources prennent leur valeur par défaut.
        let s: Settings = serde_json::from_str(r#"{"examiner":"A. Martin"}"#).unwrap();
        assert_eq!((s.threads, s.memory_mib), (0, 0));
        // Valeurs hors bornes (fichier retouché à la main) : ramenées dans les bornes.
        let s = Settings { threads: 10_000, memory_mib: 3, ..Settings::default() }.repaired();
        assert_eq!((s.threads, s.memory_limit()), (THREADS_MAX, Some(MEMORY_MIN_MIB << 20)));
        let s = Settings { memory_mib: u64::MAX, ..Settings::default() }.repaired();
        assert_eq!(s.memory_limit(), Some(MEMORY_MAX_MIB << 20));
        assert_eq!(Settings { memory_mib: 2048, ..Settings::default() }.memory_limit(), Some(2 << 30));
    }

    #[test]
    fn traitements_automatiques_par_defaut_et_relus() {
        // Réglages d'avant la vingtième passe : l'ordre par défaut de la demande.
        let s: Settings = serde_json::from_str(r#"{"examiner":"A. Martin"}"#).unwrap();
        assert_eq!(s.auto_steps, crate::auto::default_steps());
        // Ordre changé : retrouvé tel quel ; une étape inconnue n'emporte pas les autres réglages.
        let s = Settings { auto_steps: vec![crate::auto::Step::Entropy, crate::auto::Step::Os], ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.auto_steps, s.auto_steps);
        let s: Settings = serde_json::from_str(r#"{"hash_on_open":false,"auto_steps":["os","plus_tard"]}"#).unwrap();
        assert_eq!((s.hash_on_open, s.auto_steps.as_slice()), (false, [crate::auto::Step::Os].as_slice()));
        // Aucune étape : choix gardé (le menu ne lance alors rien).
        let s: Settings = serde_json::from_str(r#"{"auto_steps":[]}"#).unwrap();
        assert!(s.repaired().auto_steps.is_empty());
    }

    #[test]
    fn fuseau_par_defaut_et_reglages_d_avant() {
        // Par défaut : l'UTC choisi, rien d'appliqué de soi-même.
        let s = Settings::default();
        assert_eq!((s.fuseau.clone(), s.fuseau_auto), (Fuseau::Iana("UTC".into()), false));
        // Réglages d'avant : le décalage fixe (« local_offset ») convertissait les heures
        // locales FAT et ZIP ; le fuseau ne s'y applique plus, il est laissé. De même le
        // choix d'affichage d'une version intermédiaire (« dates_dans_le_fuseau »).
        for text in [r#"{"warn_logical":false}"#, r#"{"warn_logical":false,"local_offset":60}"#, r#"{"warn_logical":false,"dates_dans_le_fuseau":false}"#] {
            let s: Settings = serde_json::from_str(text).unwrap();
            assert!(s.repaired() == Settings { warn_logical: false, ..Settings::default() }, "{text}");
        }
        // Nom inconnu de la base (fichier retouché) : l'UTC ; nom mal écrit : corrigé ; décalage hors bornes : ramené.
        let s = Settings { fuseau: Fuseau::Iana("Mars/Olympus_Mons".into()), ..Settings::default() }.repaired();
        assert_eq!(s.fuseau, Fuseau::Iana("UTC".into()));
        let s = Settings { fuseau: Fuseau::Iana("europe/PARIS".into()), ..Settings::default() }.repaired();
        assert_eq!(s.fuseau, Fuseau::Iana("Europe/Paris".into()));
        let s = Settings { fuseau: Fuseau::Fixe(-10_000), ..Settings::default() }.repaired();
        assert_eq!(s.fuseau, Fuseau::Fixe(-12 * 60));
    }

    /// Avertissement de responsabilité : à lire avec des réglages neufs ou
    /// d'avant la soixante-neuvième passe ; « J'ai compris » est gardé d'un
    /// lancement à l'autre ; une version plus récente du texte le fait relire.
    #[test]
    fn avertissement_lu_garde_dans_le_fichier_de_reglages() {
        #[derive(Default)]
        struct Fichier(std::collections::HashMap<String, String>);
        impl eframe::Storage for Fichier {
            fn get_string(&self, key: &str) -> Option<String> {
                self.0.get(key).cloned()
            }
            fn set_string(&mut self, key: &str, value: String) {
                self.0.insert(key.into(), value);
            }
            fn flush(&mut self) {}
        }
        const { assert!(AVERTISSEMENT >= 1) };
        assert!(Settings::default().avertissement < AVERTISSEMENT);
        // Réglages d'avant, sans le champ : à lire.
        let mut f = Fichier::default();
        eframe::Storage::set_string(&mut f, "parametres", "(warn_logical: false)".into());
        let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
        assert!(back.avertissement < AVERTISSEMENT);
        // Lu : gardé, et plus montré.
        let s = Settings { avertissement: AVERTISSEMENT, ..Settings::default() };
        eframe::set_value(&mut f, "parametres", &s);
        let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
        assert_eq!(back.avertissement, AVERTISSEMENT);
        // Lu dans une version précédente du texte : à relire.
        let s = Settings { avertissement: AVERTISSEMENT - 1, ..Settings::default() };
        eframe::set_value(&mut f, "parametres", &s);
        let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
        assert!(back.avertissement < AVERTISSEMENT);
    }

    /// Le fichier de réglages d'eframe (RON) garde le fuseau, IANA ou fixe.
    #[test]
    fn fuseau_garde_dans_le_fichier_de_reglages() {
        #[derive(Default)]
        struct Fichier(std::collections::HashMap<String, String>);
        impl eframe::Storage for Fichier {
            fn get_string(&self, key: &str) -> Option<String> {
                self.0.get(key).cloned()
            }
            fn set_string(&mut self, key: &str, value: String) {
                self.0.insert(key.into(), value);
            }
            fn flush(&mut self) {}
        }
        for fuseau in [Fuseau::Iana("America/New_York".into()), Fuseau::Fixe(-210)] {
            let s = Settings { fuseau: fuseau.clone(), fuseau_auto: true, ..Settings::default() };
            let mut f = Fichier::default();
            eframe::set_value(&mut f, "parametres", &s);
            let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
            assert!(back == s, "{fuseau:?} : {:?}", f.0);
        }
        // Réglages d'avant, au format RON : relus, le décalage fixe laissé.
        let mut f = Fichier::default();
        eframe::Storage::set_string(&mut f, "parametres", "(warn_logical: false, local_offset: Some(120))".into());
        let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
        assert_eq!((back.fuseau, back.fuseau_auto, back.warn_logical), (Fuseau::Iana("UTC".into()), false, false));
    }

    /// Format des dates : ISO par défaut ; gardé dans le fichier de réglages ;
    /// un motif lisible est récrit en lettres françaises, un motif illisible
    /// (fichier retouché) ramené à l'ISO.
    #[test]
    fn format_des_dates_garde_et_repare() {
        assert_eq!(Settings::default().format_dates, "AAAA-MM-JJ HH:MM:SS");
        let s: Settings = serde_json::from_str(r#"{"examiner":"A. Martin"}"#).unwrap();
        assert_eq!(s.repaired().format_dates, "AAAA-MM-JJ HH:MM:SS");
        let s = Settings { format_dates: "dd:mm:yyyy hh:mm:ss".into(), ..Settings::default() }.repaired();
        assert_eq!(s.format_dates, "JJ:MM:AAAA HH:MM:SS");
        for bad in ["", "JJ/MM/AA HH:MM", "n'importe quoi"] {
            assert_eq!(Settings { format_dates: bad.into(), ..Settings::default() }.repaired().format_dates, "AAAA-MM-JJ HH:MM:SS", "{bad}");
        }
        let s = Settings { format_dates: "JJ/MM/AAAA HH:MM:SS".into(), ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert!(back.repaired() == s);
        // Chaque format proposé est valable, et déjà écrit tel que `repaired` le garde.
        for (m, _) in formats() {
            assert_eq!(FormatDate::lire(m).map(|f| f.motif()).as_deref(), Ok(m));
        }
        assert_eq!(FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap().ecrire(EXEMPLE.secs), "15/03/2024 14:30:07");
    }

    /// Dossier des fichiers temporaires : gardé tel quel dans le fichier de
    /// réglages (RON) ; à côté d'OExplore pour les réglages d'avant, et pour
    /// un chemin relatif ou vide (fichier retouché).
    #[test]
    fn dossier_des_fichiers_temporaires_garde() {
        use crate::prive::Emplacement;
        #[derive(Default)]
        struct Fichier(std::collections::HashMap<String, String>);
        impl eframe::Storage for Fichier {
            fn get_string(&self, key: &str) -> Option<String> {
                self.0.get(key).cloned()
            }
            fn set_string(&mut self, key: &str, value: String) {
                self.0.insert(key.into(), value);
            }
            fn flush(&mut self) {}
        }
        let cle = if cfg!(windows) { r"E:\Outils\Temporaires" } else { "/media/outils/Temporaires" };
        for e in [Emplacement::Executable, Emplacement::Systeme, Emplacement::Dossier(cle.into())] {
            let s = Settings { temporaires: e.clone(), ..Settings::default() };
            let mut f = Fichier::default();
            eframe::set_value(&mut f, "parametres", &s);
            let back = eframe::get_value::<Settings>(&f, "parametres").map(Settings::repaired).expect("relu");
            assert!(back.temporaires == e, "{e:?} : {:?}", f.0);
        }
        assert_eq!(Settings::default().temporaires, Emplacement::Executable);
        let mut f = Fichier::default();
        eframe::Storage::set_string(&mut f, "parametres", "(examiner: \"A. Martin\")".into());
        assert_eq!(eframe::get_value::<Settings>(&f, "parametres").expect("relu").temporaires, Emplacement::Executable);
        for d in ["", "Temporaires", "../x"] {
            let s = Settings { temporaires: Emplacement::Dossier(d.into()), ..Settings::default() }.repaired();
            assert_eq!(s.temporaires, Emplacement::Executable, "{d:?}");
        }
    }

    #[test]
    fn seuil_hors_bornes_ramene_dans_les_bornes() {
        let s = Settings { crc_max_mib: 0, ..Settings::default() }.repaired();
        assert_eq!(s.crc_max_mib, *CRC_MAX_MIB.start());
        let s = Settings { crc_max_mib: u32::MAX, ..Settings::default() }.repaired();
        assert_eq!(s.crc_max_mib, *CRC_MAX_MIB.end());
    }
}

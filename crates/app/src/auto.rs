//! Traitements automatiques : menu Traitements > « Lancer les traitements
//! automatiques » > « Sur : … ». Les étapes s'enchaînent d'elles-mêmes,
//! chacune lancée dès que la précédente est finie, dans l'ordre réglé dans
//! Réglages > Paramètres > Traitements automatiques. Chaque étape est le
//! traitement du menu du même nom, sur la portée choisie au lancement (onglet
//! actif, sélection ou toute l'image), résolue de nouveau à chaque étape pour
//! voir ce que les précédentes ont ajouté (`portee`).
//!
//! Ici : les étapes, leur ordre par défaut, leur enregistrement dans les
//! réglages, l'onglet qui les règle, et le suivi d'un enchaînement (`Chain`),
//! sans rien lancer. L'application lance chaque étape (`App::pump_auto`).

use eframe::egui::{self, RichText};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::portee::Emprise;

/// Une étape : un traitement du menu Traitements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Step {
    /// Analyser l'OS : tous les systèmes reconnus sur la preuve, et les volumes sans système.
    #[default]
    Os,
    /// Extraire les éléments de navigation web.
    Browser,
    /// Identifier les types par signature.
    Signatures,
    /// Récupérer par carving : tous les volumes.
    Carving,
    /// Extraire les objets enfants des conteneurs.
    Expand,
    /// Détecter les fichiers chiffrés par entropie.
    Entropy,
    /// Indexer le contenu, pour la recherche dans le contenu.
    Index,
    /// Calculer les empreintes des fichiers (MD5, SHA-1, SHA-256).
    Hashes,
    /// Détecter les icônes et logos parmi les images.
    Icons,
}

/// Ordre par défaut : 4, 3, 5, 3, 1, 2, 6, 7, 9 (demandé le 26 décembre 2026).
/// Le carving et l'extraction des objets enfants d'abord : l'analyse du système
/// et la navigation web voient ce qu'ils ont ajouté (système dans un disque
/// virtuel, navigateur dans une archive…). L'indexation vient après l'entropie :
/// elle profite de son verdict (un fichier chiffré n'est pas lu), des types
/// identifiés et des objets enfants extraits.
pub const DEFAULT: [Step; 9] = [Step::Carving, Step::Signatures, Step::Expand, Step::Signatures, Step::Os, Step::Browser, Step::Entropy, Step::Index, Step::Icons];

/// Ordres par défaut des versions précédentes : un enchaînement enregistré
/// tel quel dans les réglages n'a pas été choisi, il passe à l'ordre par
/// défaut actuel (`migrate`).
const ANCIENS_DEFAUTS: [&[Step]; 3] = [
    // Avant l'indexation du contenu.
    &[Step::Os, Step::Browser, Step::Signatures, Step::Carving, Step::Expand, Step::Signatures, Step::Os, Step::Browser, Step::Entropy],
    // Indexation après l'entropie.
    &[Step::Os, Step::Browser, Step::Signatures, Step::Carving, Step::Expand, Step::Signatures, Step::Os, Step::Browser, Step::Entropy, Step::Index],
    // Jusqu'au 26 décembre 2026.
    &[Step::Os, Step::Browser, Step::Signatures, Step::Carving, Step::Expand, Step::Signatures, Step::Os, Step::Browser, Step::Index, Step::Entropy],
];

/// Un ordre par défaut d'une version précédente devient l'ordre par défaut
/// actuel ; un ordre choisi est gardé tel quel.
pub fn migrate(steps: &mut Vec<Step>) {
    if ANCIENS_DEFAUTS.contains(&steps.as_slice()) {
        *steps = default_steps();
    }
}

/// Étapes au plus dans un enchaînement (réglages retouchés à la main).
pub const MAX_STEPS: usize = 32;

impl Step {
    /// Dans l'ordre de leur numéro (1 à 9). Les empreintes des fichiers ne font
    /// pas partie de l'ordre par défaut.
    pub const ALL: [Step; 9] = [Step::Os, Step::Browser, Step::Signatures, Step::Carving, Step::Expand, Step::Entropy, Step::Index, Step::Hashes, Step::Icons];

    /// Le nom du traitement, tel qu'au menu Traitements.
    pub fn label(self) -> &'static str {
        match self {
            Step::Os => tr!("Analyser l'OS", "Analyze the OS"),
            Step::Browser => tr!("Extraire les éléments de navigation web", "Extract web browsing artifacts"),
            Step::Signatures => tr!("Identifier les types par signature", "Identify file types by signature"),
            Step::Carving => tr!("Récupérer par carving", "Recover by carving"),
            Step::Expand => tr!("Extraire les objets enfants des conteneurs", "Extract child objects from containers"),
            Step::Entropy => tr!("Détecter les fichiers chiffrés (entropie)", "Detect encrypted files (entropy)"),
            Step::Index => tr!("Indexer le contenu", "Index the content"),
            Step::Hashes => tr!("Calculer les empreintes des fichiers", "Compute file hashes"),
            Step::Icons => tr!("Détecter les icônes et logos", "Detect icons and logos"),
        }
    }

    /// Numéro de l'étape (1 à 9), celui de la demande d'origine.
    #[cfg(test)]
    pub fn number(self) -> usize {
        Step::ALL.iter().position(|&s| s == self).map_or(0, |i| i + 1)
    }

    /// Ce que fait l'étape, en automatique, sur la portée choisie au lancement.
    pub fn describe(self) -> &'static str {
        match self {
            Step::Os => {
                tr!("Les volumes que la portée couvre en entier (toute l'image : tous ; une partition choisie : la sienne) : chaque système \
                 d'exploitation reconnu, et ensemble les volumes sans système reconnu (disque de données, clé USB…), où les traces des \
                 systèmes sont cherchées partout ; l'analyse lit des volumes entiers (registre, comptes, journaux, corbeilles). Passée si \
                 la portée n'est qu'un dossier ou des fichiers, ou si aucun volume n'a de fichier lisible.", "The volumes the scope covers in full (whole image: all; a chosen partition: its own): each recognized operating system, and together the volumes without a recognized system (data disk, USB stick…), where the traces of systems are searched for everywhere; the analysis reads whole volumes (registry, accounts, logs, recycle bins). Skipped if the scope is only a folder or files, or if no volume has a readable file.")
            }
            Step::Browser => tr!("Les fichiers de la portée.", "The files of the scope."),
            Step::Signatures => {
                tr!("Les fichiers de la portée. Quand elle revient dans l'ordre, seuls ceux pas encore identifiés sont lus : \
                 les autres donneraient le même résultat (les fichiers carvés et les objets enfants sont identifiés dès qu'ils sont ajoutés).", "The files of the scope. When it comes back in the order, only those not yet identified are read: the others would give the same result (carved files and child objects are identified as soon as they are added).")
            }
            Step::Carving => {
                tr!("Les volumes que la portée couvre en entier (toute l'image : tous ; une partition choisie : la sienne), avec les types, \
                 l'alignement et l'espace balayé de Réglages > Paramètres > Carving (par défaut : tous les types, 512 octets, espace non alloué seulement). \
                 Passée si la portée n'est qu'un dossier ou des fichiers (le carving balaie l'espace libre d'un volume entier), et en mode logique, \
                 sans image brute à balayer.", "The volumes the scope covers in full (whole image: all; a chosen partition: its own), with the types, the alignment and the scanned space from Settings > Preferences > Carving (by default: all types, 512 bytes, unallocated space only). Skipped if the scope is only a folder or files (carving scans the free space of a whole volume), and in logical mode, without a raw image to scan.")
            }
            Step::Expand => tr!("Les fichiers de la portée, avec les options de la fenêtre d'extraction (par défaut : conteneurs imbriqués et documents compris).", "The files of the scope, with the options of the extraction window (by default: nested containers and documents included)."),
            Step::Entropy => tr!("Les fichiers de la portée ; ceux au profil chiffré s'ouvrent dans un onglet.", "The files of the scope; those with an encrypted profile open in a tab."),
            Step::Index => {
                tr!("Les fichiers de la portée pas encore indexés, avec les réglages de la fenêtre « Indexer le contenu » (par défaut : sans les programmes, \
                 sans l'espace non alloué ni le slack). Le dossier des fichiers temporaires est proposé et vérifié avant la première étape. Ensuite, le filtre « Recherche dans le contenu » des onglets y cherche aussitôt.", "The files of the scope not yet indexed, with the settings of the “Index the content” window (by default: without programs, without unallocated space or slack). The temporary files folder is proposed and checked before the first step. Then the tabs' “Content search” filter searches them at once.")
            }
            Step::Hashes => {
                tr!("Les fichiers de la portée : MD5, SHA-1 et SHA-256 ; ceux déjà calculés ne le sont pas de nouveau. Ensuite, les filtres « Empreinte numérique » \
                 (doublons compris) et « Jeu d'empreintes » des onglets s'en servent.", "The files of the scope: MD5, SHA-1 and SHA-256; those already computed are not computed again. Then the tabs' “Hash” (duplicates included) and “Hash set” filters use them.")
            }
            Step::Icons => {
                tr!("Les images de la portée, avec les réglages de Réglages > Paramètres > Icônes et logos ; celles déjà examinées ne le sont pas \
                 de nouveau ; un bilan est noté au journal. Ensuite, la case « Icônes et logos » du filtre Type (sous « Images ») s'en sert.", "The images of the scope, with the settings of Settings > Preferences > Icons and logos; those already examined are not examined again; a summary is noted in the log. Then the Type filter's “Icons and logos” box (under “Images”) uses them.")
            }
        }
    }

    /// Nom écrit dans le fichier des réglages : ne change ni d'une version à
    /// l'autre, ni avec la langue de l'interface (les réglages sont relus
    /// avant qu'elle soit appliquée).
    fn key(self) -> &'static str {
        match self {
            Step::Os => "os",
            Step::Browser => "navigation_web",
            Step::Signatures => "signatures",
            Step::Carving => "carving",
            Step::Expand => "objets_enfants",
            Step::Entropy => "entropie",
            Step::Index => "indexation",
            Step::Hashes => "empreintes",
            Step::Icons => "icones",
        }
    }

    fn from_key(key: &str) -> Option<Step> {
        // « entropy » : écrit par une version d'avant le 17 décembre 2026,
        // dont le nom de l'étape suivait la langue de l'interface.
        Step::ALL.into_iter().find(|s| s.key() == key).or((key == "entropy").then_some(Step::Entropy))
    }
}

impl Serialize for Step {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.key())
    }
}

impl<'de> Deserialize<'de> for Step {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Step, D::Error> {
        let key = String::deserialize(d)?;
        Step::from_key(&key).ok_or_else(|| serde::de::Error::custom(trf!("étape inconnue « {key} »", "unknown step “{key}”")))
    }
}

/// L'ordre par défaut.
pub fn default_steps() -> Vec<Step> {
    DEFAULT.to_vec()
}

/// Lecture des réglages : une étape au nom inconnu (écrite par une version
/// plus récente) est ignorée, sans faire perdre les autres réglages.
pub fn lenient_steps<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Step>, D::Error> {
    let keys = Vec::<String>::deserialize(d)?;
    Ok(keys.iter().filter_map(|k| Step::from_key(k)).take(MAX_STEPS).collect())
}

/// « 1. Analyser l'OS ; 2. … »
pub fn order_text(steps: &[Step]) -> String {
    steps.iter().enumerate().map(|(i, s)| format!("{}. {}", i + 1, s.label())).collect::<Vec<_>>().join(tr!(" ; ", "; "))
}

// ------------------------------------------------------------ enchaînement

/// Comment une étape s'est terminée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Rien à faire (portée sans volume entier, mode logique pour le carving…).
    Skipped,
    /// Interrompue par une erreur : les suivantes sont lancées quand même.
    Failed,
    /// Arrêtée à la demande, ou faute de mémoire : l'enchaînement s'arrête.
    Cancelled,
}

/// Un enchaînement en cours.
#[derive(Clone, Debug)]
pub struct Chain {
    pub steps: Vec<Step>,
    /// Lancement (ISO 8601).
    pub debut: String,
    /// Où portent les étapes, choisi au lancement : résolu de nouveau à
    /// chaque étape, pour voir ce que les précédentes ont ajouté.
    pub emprise: Emprise,
    /// Sa description (« toute l'image », « dossier « Users » et ses sous-dossiers »…).
    pub portee: String,
    /// Prochaine étape à lancer.
    next: usize,
    /// Étape en cours : son rang, et le numéro de son traitement.
    current: Option<(usize, u64)>,
    outcomes: Vec<Outcome>,
    /// Une étape d'identification des types a déjà été lancée : les suivantes
    /// ne relisent que les fichiers pas encore identifiés.
    signatures_ran: bool,
}

impl Chain {
    pub fn new(steps: Vec<Step>, debut: String, emprise: Emprise, portee: String) -> Chain {
        Chain { steps, debut, emprise, portee, next: 0, current: None, outcomes: Vec::new(), signatures_ran: false }
    }

    /// L'étape en cours : son rang et le numéro de son traitement.
    pub fn current(&self) -> Option<(usize, u64)> {
        self.current
    }

    /// La prochaine étape à lancer, si aucune n'est en cours.
    pub fn due(&self) -> Option<(usize, Step)> {
        if self.current.is_some() {
            return None;
        }
        self.steps.get(self.next).map(|&s| (self.next, s))
    }

    /// Toutes les étapes ont été lancées et sont finies.
    pub fn is_over(&self) -> bool {
        self.current.is_none() && self.next >= self.steps.len()
    }

    /// Une étape d'identification a-t-elle déjà été lancée dans cet enchaînement ?
    pub fn signatures_ran(&self) -> bool {
        self.signatures_ran
    }

    /// L'étape `due` vient d'être lancée : le traitement `job`.
    pub fn launched(&mut self, job: u64) {
        if let Some((i, step)) = self.due() {
            self.signatures_ran |= step == Step::Signatures;
            self.current = Some((i, job));
            self.next = i + 1;
        }
    }

    /// L'étape `due` n'avait rien à faire.
    pub fn skipped(&mut self) {
        if self.due().is_some() {
            self.outcomes.push(Outcome::Skipped);
            self.next += 1;
        }
    }

    /// Fin du traitement `job` : rend son rang s'il était l'étape en cours.
    pub fn finished(&mut self, job: u64, outcome: Outcome) -> Option<usize> {
        let (i, _) = self.current.filter(|c| c.1 == job)?;
        self.current = None;
        self.outcomes.push(outcome);
        Some(i)
    }

    /// Étapes pas encore lancées, en toutes lettres (« 5. Extraire … ; 6. … »).
    pub fn remaining(&self) -> String {
        let from = self.current.map_or(self.next, |c| c.0 + 1).min(self.steps.len());
        self.steps[from..].iter().enumerate().map(|(i, s)| format!("{}. {}", from + i + 1, s.label())).collect::<Vec<_>>().join(tr!(" ; ", "; "))
    }

    /// « étape 3 sur 9 (Identifier les types par signature) », pour le rang `i`.
    pub fn position(&self, i: usize) -> String {
        trf!("étape {} sur {} ({})", "step {} of {} ({})", i + 1, self.steps.len(), self.steps.get(i).map_or("", |s| s.label()))
    }

    /// Où en est l'enchaînement, pour le menu et la barre d'état.
    pub fn status(&self) -> String {
        match self.current {
            Some((i, _)) => self.position(i),
            None if self.next < self.steps.len() => trf!("{}, en attente du traitement en cours", "{}, waiting for the running task", self.position(self.next)),
            None => tr!("fini", "finished").into(),
        }
    }

    /// Bilan : combien d'étapes faites, passées, interrompues.
    pub fn summary(&self) -> String {
        let count = |o: Outcome| self.outcomes.iter().filter(|&&x| x == o).count();
        let mut parts = vec![trf!("{} étape(s) faite(s)", "{} step(s) done", count(Outcome::Done))];
        for (o, label) in [(Outcome::Skipped, tr!("passée(s), rien à faire", "skipped (nothing to do)")), (Outcome::Failed, tr!("interrompue(s) par une erreur", "interrupted by an error")), (Outcome::Cancelled, tr!("arrêtée(s)", "stopped"))] {
            if count(o) > 0 {
                parts.push(format!("{} {label}", count(o)));
            }
        }
        trf!("{} sur {}", "{} (out of {})", parts.join(", "), self.steps.len())
    }
}

// ------------------------------------------------------------ réglages

/// Onglet « Traitements automatiques » de Réglages > Paramètres.
pub fn settings_tab(ui: &mut egui::Ui, steps: &mut Vec<Step>, adding: &mut Step) {
    let weak = ui.visuals().weak_text_color();
    ui.strong(tr!("Traitements automatiques", "Automatic processing"));
    ui.add(
        egui::Label::new(
            tr!("Menu Traitements > « Lancer les traitements automatiques » > « Sur : … » : les étapes ci-dessous, l'une après l'autre. \
             Chacune démarre dès que la précédente est finie, et porte sur la portée choisie au lancement : l'onglet actif, la sélection \
             (à défaut, ce qui est choisi dans le panneau de gauche) ou toute l'image ; un dossier ou un conteneur y compte pour tout ce \
             qu'il contient. Une étape peut revenir plusieurs fois : refaite après le carving et l'extraction des objets enfants, elle voit \
             ce qu'ils ont ajouté dans la portée. Le carving et l'analyse du système portent sur des volumes entiers : ils ne s'appliquent \
             qu'aux volumes que la portée couvre en entier.", "Processing menu > “Run automatic processing” > “On: …”: the steps below, one after another. Each one starts as soon as the previous one is finished, and covers the scope chosen at launch: the active tab, the selection (failing that, what is chosen in the left panel) or the whole image; a folder or a container counts there for everything it contains. A step can come back several times: redone after carving and child object extraction, it sees what they added to the scope. Carving and system analysis cover whole volumes: they only apply to the volumes the scope covers in full."),
        )
        .wrap(),
    );
    ui.add_space(6.0);
    if steps.is_empty() {
        ui.colored_label(ui.visuals().warn_fg_color, tr!("Aucune étape : le menu ne peut rien lancer. Ajoutez-en, ou rétablissez l'ordre par défaut.", "No step: the menu cannot start anything. Add some, or restore the default order."));
    }
    let (mut up, mut down, mut remove) = (None, None, None);
    egui::Grid::new("etapes_auto").num_columns(3).striped(true).spacing([8.0, 4.0]).show(ui, |ui| {
        let n = steps.len();
        for (i, s) in steps.iter().enumerate() {
            ui.label(format!("{}.", i + 1));
            ui.label(s.label()).on_hover_text(s.describe());
            ui.horizontal(|ui| {
                if ui.add_enabled(i > 0, egui::Button::new("⬆").small()).on_hover_text(tr!("Monter", "Move up")).clicked() {
                    up = Some(i);
                }
                if ui.add_enabled(i + 1 < n, egui::Button::new("⬇").small()).on_hover_text(tr!("Descendre", "Move down")).clicked() {
                    down = Some(i);
                }
                if ui.add(egui::Button::new("✖").small()).on_hover_text(tr!("Retirer cette étape", "Remove this step")).clicked() {
                    remove = Some(i);
                }
            });
            ui.end_row();
        }
    });
    if let Some(i) = up {
        steps.swap(i, i - 1);
    }
    if let Some(i) = down {
        steps.swap(i, i + 1);
    }
    if let Some(i) = remove {
        steps.remove(i);
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        // Assez haute pour toutes les étapes, sans défilement.
        egui::ComboBox::from_id_salt("etape_a_ajouter").selected_text(adding.label()).width(300.0).height(420.0).show_ui(ui, |ui| {
            for s in Step::ALL {
                ui.selectable_value(adding, s, s.label()).on_hover_text(s.describe());
            }
        });
        if ui.add_enabled(steps.len() < MAX_STEPS, egui::Button::new(tr!("Ajouter à la fin", "Add at the end"))).on_disabled_hover_text(trf!("{MAX_STEPS} étapes au plus.", "{MAX_STEPS} steps at most.")).clicked() {
            steps.push(*adding);
        }
    });
    ui.add_space(4.0);
    let is_default = steps.as_slice() == DEFAULT.as_slice();
    if ui.add_enabled(!is_default, egui::Button::new(tr!("Rétablir l'ordre par défaut", "Restore the default order"))).on_hover_text(order_text(&DEFAULT)).clicked() {
        *steps = default_steps();
    }
    ui.add_space(6.0);
    egui::CollapsingHeader::new(tr!("Ce que fait chaque étape", "What each step does")).id_salt("etapes_auto_detail").show(ui, |ui| {
        for s in Step::ALL {
            ui.add(egui::Label::new(RichText::new(format!("{} — {}", s.label(), s.describe())).small().color(weak)).wrap());
        }
    });
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                tr!("« Arrêter » (barre d'état ou menu Traitements) interrompt l'étape en cours et ne lance pas les suivantes. Une étape interrompue par une erreur \
                 n'arrête pas les suivantes ; le journal de la session dit comment chacune s'est terminée. Pendant l'enchaînement, aucun autre traitement \
                 ne se lance. Lancé alors qu'un traitement tourne (empreintes de l'image à l'ouverture), il attend que celui-ci finisse. \
                 Gardé d'un lancement à l'autre.", "“Stop” (status bar or Processing menu) interrupts the current step and does not start the following ones. A step interrupted by an error does not stop the following ones; the session log says how each one ended. During the chain, no other task starts. Started while a task is running (image hashes on opening), it waits for it to finish. Kept from one launch to the next."),
            )
            .small()
            .color(weak),
        )
        .wrap(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordre_par_defaut_de_la_demande() {
        // 4 carving, 3 signatures, 5 objets enfants, 3, 1 OS, 2 navigation, 6 entropie, 7 indexation, 9 icônes.
        let numbers: Vec<usize> = DEFAULT.iter().map(|s| s.number()).collect();
        assert_eq!(numbers, vec![4, 3, 5, 3, 1, 2, 6, 7, 9]);
        // L'ordre par défaut d'une version précédente passe au nouvel ordre ; un ordre choisi reste.
        for ancien in ANCIENS_DEFAUTS {
            let mut v = ancien.to_vec();
            migrate(&mut v);
            assert_eq!(v, DEFAULT);
        }
        let mut choisi = vec![Step::Entropy, Step::Index];
        migrate(&mut choisi);
        assert_eq!(choisi, [Step::Entropy, Step::Index]);
        assert!(order_text(&DEFAULT).starts_with("1. Récupérer par carving ; 2. Identifier les types par signature ; 3. Extraire les objets enfants"));
        // Empreintes des fichiers : proposées, pas dans l'ordre par défaut.
        assert_eq!((Step::Hashes.number(), Step::Icons.number()), (8, 9));
        assert!(!DEFAULT.contains(&Step::Hashes));
    }

    #[test]
    fn etapes_relues_sans_perdre_les_reglages() {
        #[derive(Serialize, Deserialize)]
        struct Holder {
            #[serde(deserialize_with = "lenient_steps")]
            steps: Vec<Step>,
        }
        let json = serde_json::to_string(&Holder { steps: DEFAULT.to_vec() }).unwrap();
        assert!(json.contains("\"objets_enfants\""), "noms stables dans le fichier : {json}");
        let back: Holder = serde_json::from_str(&json).unwrap();
        assert_eq!(back.steps, DEFAULT.to_vec());
        // Une étape d'une version plus récente est ignorée, les autres restent.
        let back: Holder = serde_json::from_str(r#"{"steps":["carving","inconnue","entropie"]}"#).unwrap();
        assert_eq!(back.steps, vec![Step::Carving, Step::Entropy]);
        // Les étapes ajoutées ensuite, sous leur propre nom.
        let json = serde_json::to_string(&Holder { steps: vec![Step::Hashes, Step::Icons] }).unwrap();
        assert_eq!(json, r#"{"steps":["empreintes","icones"]}"#);
        assert_eq!(serde_json::from_str::<Holder>(&json).unwrap().steps, vec![Step::Hashes, Step::Icons]);
        // Le nom de l'entropie ne dépend plus de la langue de l'interface ; celui
        // qu'écrivait une session en anglais est encore lu.
        oexplore_engine::langue::regler_sur_ce_fil(Some(true));
        let en_anglais = serde_json::to_string(&Holder { steps: vec![Step::Entropy] }).unwrap();
        let relu_en_anglais: Holder = serde_json::from_str(r#"{"steps":["entropie","entropy"]}"#).unwrap();
        oexplore_engine::langue::regler_sur_ce_fil(None);
        assert_eq!(en_anglais, r#"{"steps":["entropie"]}"#);
        assert_eq!(relu_en_anglais.steps, vec![Step::Entropy, Step::Entropy]);
        let many = format!(r#"{{"steps":[{}]}}"#, vec!["\"os\""; 100].join(","));
        assert_eq!(serde_json::from_str::<Holder>(&many).unwrap().steps.len(), MAX_STEPS);
    }

    #[test]
    fn enchainement_etape_par_etape() {
        let mut c = Chain::new(vec![Step::Os, Step::Signatures, Step::Carving, Step::Signatures], "2026-11-27T15:00:00Z".into(), Emprise::Image, "toute l'image".into());
        assert_eq!(c.due(), Some((0, Step::Os)));
        c.launched(11);
        assert_eq!((c.current(), c.due()), (Some((0, 11)), None), "rien d'autre tant que l'étape tourne");
        assert!(c.status().starts_with("étape 1 sur 4 (Analyser l'OS)"));
        // Fin d'un autre traitement : ignorée.
        assert_eq!(c.finished(99, Outcome::Done), None);
        assert_eq!(c.finished(11, Outcome::Done), Some(0));
        assert!(!c.signatures_ran());
        assert_eq!(c.due(), Some((1, Step::Signatures)));
        c.launched(12);
        assert!(c.signatures_ran(), "la seconde identification ne relira que les fichiers nouveaux");
        assert_eq!(c.remaining(), "3. Récupérer par carving ; 4. Identifier les types par signature");
        c.finished(12, Outcome::Failed);
        // Le carving n'a rien à faire (mode logique) : passé, la suite continue.
        c.skipped();
        assert_eq!(c.due(), Some((3, Step::Signatures)));
        assert!(c.status().contains("en attente"));
        c.launched(13);
        assert!(!c.is_over());
        c.finished(13, Outcome::Done);
        assert!(c.is_over());
        assert_eq!(c.summary(), "2 étape(s) faite(s), 1 passée(s), rien à faire, 1 interrompue(s) par une erreur sur 4");
        assert_eq!(c.remaining(), "");
    }
}

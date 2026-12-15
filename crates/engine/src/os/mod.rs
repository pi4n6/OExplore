//! Analyse forensique du système d'exploitation installé sur la preuve :
//! Windows, Linux, macOS, et les téléphones (Android, iOS).
//!
//! La détection ne lit que les catalogues (présence de fichiers clés). L'analyse
//! lit ensuite, en lecture seule, les artefacts propres à chaque système :
//! - Windows : ruches du registre (SYSTEM, SOFTWARE, SAM, NTUSER.DAT,
//!   UsrClass.dat, Amcache.hve), Prefetch, raccourcis LNK, listes de raccourcis
//!   (Jump Lists), ShellBags, SRUM, `$LogFile`, `$UsnJrnl:$J`, journaux
//!   d'événements (EVTX), corbeille, tâches planifiées, historiques de
//!   PowerShell, marques de provenance (`Zone.Identifier`) ;
//! - Linux : identification, comptes, connexions (wtmp, btmp, lastlog),
//!   journaux d'authentification, historiques des interpréteurs, tâches
//!   planifiées, services, paquets, réseau, corbeille ;
//! - macOS : identification, comptes, KnowledgeC, quarantaine des
//!   téléchargements, autorisations (TCC), agents et démons de lancement,
//!   réseaux Wi-Fi connus, FSEvents, historiques ;
//! - Android et iOS : identification du téléphone, comptes et applications
//!   (Android), SMS et messages, journal d'appels, contacts, WhatsApp ;
//! - les volumes où aucun système installé n'est reconnu (disque de données,
//!   clé USB, sauvegarde, partition de démarrage), ensemble (`sans`) : leur
//!   identification, puis les traces que les systèmes laissent sur tout
//!   volume qu'ils utilisent, cherchées partout. `plan` réunit le tout : rien
//!   n'échappe à l'analyse, sauf un volume sans aucun fichier lisible.
//!
//! Pour chacun, un inventaire tiré de la table des signatures (`inventory`) :
//! les artefacts du système présents, par type, et les copies d'artefacts
//! sensibles hors de leur emplacement habituel (une ruche SAM dans un dossier
//! temporaire, un vidage de LSASS sur le bureau).
//!
//! Rien n'est réparé ni rejoué : une ruche ou une base « sale » est signalée
//! comme telle. Chaque artefact est lu à part : une structure incohérente ne
//! coûte que sa propre section, signalée dans le rapport.

pub mod evt;
pub mod evtx;
mod inventory;
mod mobile;
pub mod journal;
pub mod tracev3;
pub mod lnk;
pub mod logfile;
pub mod prefetch;
pub mod regf;
pub mod shellitem;
pub mod winhash;

mod linux;
mod macos;
mod sans;
mod unix;
mod windows;

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::catalog::{days_from_civil, fmt_size, fmt_time_iso, Node, Status, Volume, ROOT};
use crate::Evidence;

/// (volume, nœud), comme dans l'application.
pub type Key = (u16, u32);

/// Types déjà reconnus au contenu par « Identifier les types par signature » :
/// l'analyse s'en sert pour trouver les artefacts renommés ou déplacés.
pub type Known = std::collections::HashMap<Key, &'static crate::sig::FileType>;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum OsKind {
    Windows,
    Linux,
    MacOs,
    Android,
    Ios,
    /// Volumes où aucun système installé n'est reconnu (disque de données,
    /// clé USB, sauvegarde, partition EFI…) : les artefacts que les systèmes
    /// laissent sur tout volume qu'ils utilisent y sont cherchés quand même.
    Aucun,
}

impl OsKind {
    pub fn label(self) -> &'static str {
        match self {
            OsKind::Windows => "Windows",
            OsKind::Linux => "Linux",
            OsKind::MacOs => "macOS",
            OsKind::Android => "Android",
            OsKind::Ios => "iOS",
            OsKind::Aucun => tr!("Sans système reconnu", "No recognized system"),
        }
    }

    /// Le système tel que la table des signatures le désigne ; sans système
    /// reconnu : tous à la fois.
    pub fn sig_os(self) -> crate::sig::Os {
        use crate::sig::Os;
        match self {
            OsKind::Windows => Os::WINDOWS,
            OsKind::Linux => Os::LINUX,
            OsKind::MacOs => Os::MACOS,
            OsKind::Android => Os::ANDROID,
            OsKind::Ios => Os::IOS,
            OsKind::Aucun => Os::WINDOWS.with(Os::LINUX).with(Os::MACOS).with(Os::ANDROID).with(Os::IOS),
        }
    }
}

/// Une installation reconnue sur la preuve.
#[derive(Clone, Debug)]
pub struct Install {
    pub kind: OsKind,
    /// Volume système d'abord, puis les autres volumes de l'installation
    /// (volume de données APFS, partition /home…).
    pub volumes: Vec<usize>,
    /// « Windows — Partition 3 « OS » ».
    pub title: String,
}

/// Familles d'artefacts, dans l'ordre d'affichage.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Group {
    System,
    Users,
    Execution,
    Files,
    Network,
    /// Messages, appels, contacts (téléphones).
    Communications,
    Devices,
    Persistence,
    Logs,
}

impl Group {
    pub const ALL: [Group; 9] = [Group::System, Group::Users, Group::Execution, Group::Files, Group::Network, Group::Communications, Group::Devices, Group::Persistence, Group::Logs];

    pub fn label(self) -> &'static str {
        match self {
            Group::System => tr!("Système", "System"),
            Group::Users => tr!("Utilisateurs", "Users"),
            Group::Execution => tr!("Exécution de programmes", "Program execution"),
            Group::Files => tr!("Fichiers et dossiers", "Files and folders"),
            Group::Network => tr!("Réseau", "Network"),
            Group::Communications => "Communications",
            Group::Devices => tr!("Périphériques", "Devices"),
            Group::Persistence => tr!("Persistance", "Persistence"),
            Group::Logs => tr!("Journaux", "Logs"),
        }
    }
}

/// Particularité d'une ligne, rendue en couleur.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mark {
    #[default]
    None,
    /// Fichier effacé, compte supprimé, élément retrouvé dans un espace libre.
    Deleted,
    /// À regarder : emplacement inhabituel, échec de connexion, journal effacé…
    Notable,
}

#[derive(Clone, Debug, Default)]
pub struct Row {
    pub cells: Vec<String>,
    /// Date de la ligne (secondes Unix, UTC) : tri et chronologie.
    pub time: Option<i64>,
    /// Fichier d'où vient la ligne.
    pub source: Option<Key>,
    pub mark: Mark,
    /// `time` est en heure locale du poste examiné (fuseau inconnu), pas en UTC.
    pub local: bool,
}

impl Row {
    pub fn new(cells: Vec<String>) -> Row {
        Row { cells, ..Default::default() }
    }
    pub fn at(mut self, t: Option<i64>) -> Row {
        self.time = t;
        self
    }
    pub fn from(mut self, k: Option<Key>) -> Row {
        self.source = k;
        self
    }
    /// Date de la ligne en heure locale du poste.
    pub fn local(mut self) -> Row {
        self.local = true;
        self
    }
    pub fn mark(mut self, m: Mark) -> Row {
        self.mark = m;
        self
    }
    pub fn notable_if(mut self, cond: bool) -> Row {
        if cond && self.mark == Mark::None {
            self.mark = Mark::Notable;
        }
        self
    }
}

/// Au-delà, les lignes d'un tableau ne sont plus gardées (elles sont comptées).
pub const MAX_ROWS: usize = 200_000;
/// Limite des tableaux volumineux (journaux du système de fichiers).
pub const MAX_ROWS_BULK: usize = 1_000_000;

#[derive(Clone, Debug, Default)]
pub struct Table {
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// Lignes laissées de côté au-delà de la limite.
    pub dropped: usize,
    /// Tableau volumineux (journal) : hors de la chronologie, sauf demande.
    pub bulk: bool,
}

impl Table {
    pub fn new(title: impl Into<String>, columns: &[&str]) -> Table {
        Table { title: title.into(), columns: columns.iter().map(|c| c.to_string()).collect(), ..Default::default() }
    }
    pub fn bulk(mut self) -> Table {
        self.bulk = true;
        self
    }
    pub fn push(&mut self, row: Row) {
        let max = if self.bulk { MAX_ROWS_BULK } else { MAX_ROWS };
        if self.rows.len() < max {
            self.rows.push(row);
        } else {
            self.dropped += 1;
        }
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    /// Les plus récentes d'abord ; sans date, à la fin.
    pub fn sort_recent(&mut self) {
        self.rows.sort_by(|a, b| match (a.time, b.time) {
            (Some(x), Some(y)) => y.cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
    }
}

/// Un fait (« Nom de l'ordinateur : … ») et le fichier d'où il vient.
#[derive(Clone, Debug)]
pub struct Fact {
    pub key: String,
    pub value: String,
    /// Fichier d'origine : cliquable dans l'interface.
    pub source: Option<Key>,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub group: Group,
    pub title: String,
    /// Ce qu'est l'artefact et ce qu'il prouve (ou ne prouve pas).
    pub about: String,
    pub facts: Vec<Fact>,
    pub tables: Vec<Table>,
    pub notes: Vec<String>,
    /// Fichiers lus : (clé, emplacement affiché).
    pub sources: Vec<(Key, String)>,
    /// Fichier d'où viennent les faits ajoutés par `fact` (hérité, surchargé par `fact_from`).
    primary: Option<Key>,
}

impl Section {
    pub fn new(group: Group, title: impl Into<String>, about: impl Into<String>) -> Section {
        Section { group, title: title.into(), about: about.into(), facts: Vec::new(), tables: Vec::new(), notes: Vec::new(), sources: Vec::new(), primary: None }
    }
    /// Fichier d'où viennent les faits qui suivent (jusqu'au prochain appel). Ajoute aussi à la liste des fichiers lus.
    pub fn primary(&mut self, ctx: &Ctx, k: Key) {
        self.primary = Some(k);
        self.source(ctx, k);
    }
    /// Fichier d'origine des faits qui suivent, sans l'ajouter aux fichiers lus (déjà fait ailleurs).
    pub fn primary_key(&mut self, k: Option<Key>) {
        self.primary = k;
    }
    pub fn fact(&mut self, k: impl Into<String>, v: impl Into<String>) {
        let src = self.primary;
        self.fact_from(k, v, src);
    }
    /// Comme `fact`, en précisant le fichier d'où vient l'information.
    pub fn fact_from(&mut self, k: impl Into<String>, v: impl Into<String>, source: Option<Key>) {
        let value = v.into();
        if !value.trim().is_empty() {
            self.facts.push(Fact { key: k.into(), value, source });
        }
    }
    pub fn note(&mut self, n: impl Into<String>) {
        let n = n.into();
        if !self.notes.contains(&n) && self.notes.len() < 200 {
            self.notes.push(n);
        }
    }
    pub fn table(&mut self, t: Table) {
        if !t.is_empty() {
            self.tables.push(t);
        }
    }
    pub fn source(&mut self, ctx: &Ctx, k: Key) {
        if !self.sources.iter().any(|s| s.0 == k) && self.sources.len() < 5000 {
            self.sources.push((k, ctx.shown(k)));
        }
    }
    /// Rien d'utile : ni fait, ni ligne, ni remarque.
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty() && self.tables.iter().all(|t| t.rows.is_empty()) && self.notes.is_empty()
    }
    pub fn rows(&self) -> usize {
        self.tables.iter().map(|t| t.rows.len()).sum()
    }
}

/// Résultat de l'analyse d'une installation.
#[derive(Clone, Debug)]
pub struct Report {
    pub install: Install,
    /// « Windows 10 Pro 22H2 (build 19045.3803) ».
    pub title: String,
    pub sections: Vec<Section>,
    /// Remarques générales (lecture incomplète, interruption…).
    pub notes: Vec<String>,
    /// L'analyse a été interrompue à la demande.
    pub cancelled: bool,
}

impl Report {
    pub fn rows(&self) -> usize {
        self.sections.iter().map(Section::rows).sum()
    }
}

// ---------------------------------------------------------------- détection

fn is_file(vol: &Volume, path: &str) -> bool {
    vol.catalog.find_path(path).is_some_and(|id| !vol.node(id).is_dir)
}

fn is_dir(vol: &Volume, path: &str) -> bool {
    vol.catalog.find_path(path).is_some_and(|id| vol.node(id).is_dir)
}

fn vol_name(vol: &Volume) -> String {
    let t = vol.title();
    t.split(" — ").next().unwrap_or(&t).to_string()
}

/// Installations reconnues, d'après la seule présence de fichiers clés.
pub fn detect(ev: &Evidence) -> Vec<Install> {
    let mut out: Vec<Install> = Vec::new();
    let mut used = vec![false; ev.volumes.len()];
    // iOS d'abord : il a, comme macOS, un SystemVersion.plist ; ses données sont sous /private/var/mobile
    // (ou /mobile, pour la seule partition des données).
    let ios_full = |v: &Volume| is_file(v, "/System/Library/CoreServices/SystemVersion.plist") && (is_dir(v, "/private/var/mobile") || is_dir(v, "/System/Library/CoreServices/SpringBoard.app"));
    let ios_data = |v: &Volume| is_dir(v, "/private/var/mobile/Library") || (is_dir(v, "/mobile/Library") && (is_dir(v, "/mobile/Library/SMS") || is_dir(v, "/mobile/Library/Preferences")));
    for (i, v) in ev.volumes.iter().enumerate() {
        if !used[i] && (ios_full(v) || ios_data(v)) {
            used[i] = true;
            let what = if ios_full(v) { "iOS" } else { tr!("iOS (données)", "iOS (data)") };
            out.push(Install { kind: OsKind::Ios, title: format!("{what} — {}", vol_name(v)), volumes: vec![i] });
        }
    }
    // Android : partition système (build.prop) et partition des données (packages.xml), réunies si elles sont toutes deux là.
    let android_sys = |v: &Volume| is_file(v, "/system/build.prop") && (is_dir(v, "/system/framework") || is_dir(v, "/system/app") || is_dir(v, "/data/data"));
    let android_data = |v: &Volume| is_file(v, "/data/system/packages.xml") || is_file(v, "/data/system/packages.list") || (is_file(v, "/system/packages.xml") && (is_dir(v, "/data") || is_dir(v, "/user_de")));
    let sys: Vec<usize> = (0..ev.volumes.len()).filter(|&i| !used[i] && android_sys(&ev.volumes[i])).collect();
    let data: Vec<usize> = (0..ev.volumes.len()).filter(|&i| !used[i] && !sys.contains(&i) && android_data(&ev.volumes[i])).collect();
    if let Some(&first) = sys.first().or(data.first()) {
        let mut vols = vec![first];
        vols.extend(data.iter().copied().filter(|&d| d != first));
        for &i in &vols {
            used[i] = true;
        }
        out.push(Install { kind: OsKind::Android, title: format!("Android — {}", vol_name(&ev.volumes[first])), volumes: vols });
        for &i in sys.iter().skip(1) {
            used[i] = true;
            out.push(Install { kind: OsKind::Android, title: format!("Android — {}", vol_name(&ev.volumes[i])), volumes: vec![i] });
        }
    }
    // macOS : volume système (SystemVersion.plist) et volume de données du même conteneur.
    let mac_sys = |v: &Volume| is_file(v, "/System/Library/CoreServices/SystemVersion.plist");
    let mac_data = |v: &Volume| is_dir(v, "/private/var/db/dslocal") || (is_dir(v, "/Users") && is_dir(v, "/private/var"));
    for (i, v) in ev.volumes.iter().enumerate() {
        if used[i] || !mac_sys(v) {
            continue;
        }
        let mut vols = vec![i];
        used[i] = true;
        if !mac_data(v) {
            for (j, w) in ev.volumes.iter().enumerate() {
                if !used[j] && j != i && w.index == v.index && w.container.is_some() && mac_data(w) {
                    vols.push(j);
                    used[j] = true;
                }
            }
        }
        out.push(Install { kind: OsKind::MacOs, title: format!("macOS — {}", vol_name(v)), volumes: vols });
    }
    // Volume de données macOS seul (image du seul volume de données).
    for (i, v) in ev.volumes.iter().enumerate() {
        if !used[i] && is_dir(v, "/private/var/db/dslocal") {
            used[i] = true;
            out.push(Install { kind: OsKind::MacOs, title: trf!("macOS (données) — {}", "macOS (data) — {}", vol_name(v)), volumes: vec![i] });
        }
    }
    for (i, v) in ev.volumes.iter().enumerate() {
        if used[i] {
            continue;
        }
        if is_file(v, "/Windows/System32/config/SOFTWARE") || is_file(v, "/Windows/System32/config/SYSTEM") || is_file(v, "/WINNT/system32/config/software") {
            used[i] = true;
            out.push(Install { kind: OsKind::Windows, title: format!("Windows — {}", vol_name(v)), volumes: vec![i] });
        } else if (is_file(v, "/etc/os-release") || is_file(v, "/usr/lib/os-release") || is_file(v, "/etc/passwd")) && (is_dir(v, "/usr") || is_dir(v, "/bin") || is_dir(v, "/etc")) {
            used[i] = true;
            let mut vols = vec![i];
            // /home sur une partition à part : un volume dont la racine porte des dossiers d'utilisateurs.
            for (j, w) in ev.volumes.iter().enumerate() {
                if !used[j] && j != i && !w.catalog.nodes.is_empty() && looks_like_home(w) {
                    vols.push(j);
                    used[j] = true;
                }
            }
            out.push(Install { kind: OsKind::Linux, title: format!("Linux — {}", vol_name(v)), volumes: vols });
        }
    }
    out
}

/// Tout ce que « Analyser l'OS » examine : chaque installation reconnue
/// (`detect`), puis, en une seule analyse, les volumes qu'aucune n'utilise et
/// qui portent au moins un fichier (`sans_systeme`). Vide seulement quand
/// aucun volume n'a de fichier lisible (système de fichiers inconnu, volume
/// chiffré encore verrouillé, image vide).
pub fn plan(ev: &Evidence) -> Vec<Install> {
    let mut out = detect(ev);
    let used: Vec<usize> = out.iter().flat_map(|i| i.volumes.iter().copied()).collect();
    let rest: Vec<usize> = (0..ev.volumes.len()).filter(|v| !used.contains(v)).collect();
    out.extend(sans_systeme(ev, rest));
    out
}

/// L'analyse « sans système reconnu » des volumes donnés, ceux qui n'ont
/// aucun fichier écartés (rien à y lire) ; `None` s'il n'en reste aucun.
pub fn sans_systeme(ev: &Evidence, volumes: Vec<usize>) -> Option<Install> {
    let volumes: Vec<usize> = volumes.into_iter().filter(|&v| ev.volumes.get(v).is_some_and(|vol| vol.catalog.nodes.iter().skip(1).any(|n| !n.is_dir))).collect();
    if volumes.is_empty() {
        return None;
    }
    let mut names: Vec<String> = volumes.iter().take(3).map(|&v| vol_name(&ev.volumes[v])).collect();
    if volumes.len() > 3 {
        names.push(trf!("et {} autre(s)", "and {} other(s)", volumes.len() - 3));
    }
    Some(Install { kind: OsKind::Aucun, title: format!("{} — {}", OsKind::Aucun.label(), names.join(", ")), volumes })
}

/// Racine d'une partition /home : des dossiers qui portent des fichiers de configuration d'interpréteur.
fn looks_like_home(v: &Volume) -> bool {
    if is_file(v, "/etc/passwd") || is_dir(v, "/Windows") {
        return false;
    }
    v.catalog.children(ROOT).iter().take(500).any(|&c| {
        let n = v.node(c);
        n.is_dir && [".bashrc", ".profile", ".bash_history", ".zshrc"].iter().any(|f| v.catalog.find_from(c, f).is_some())
    })
}

// --------------------------------------------------------------- analyse

/// Analyse une installation. `progress` : (étape, faite, total).
pub fn analyze(ev: &Evidence, install: &Install, cancel: &AtomicBool, progress: &(dyn Fn(&str, u64, u64) + Sync)) -> Report {
    analyze_with(ev, install, &Known::new(), cancel, progress)
}

/// Comme `analyze`, avec les types déjà reconnus au contenu (`Known`).
pub fn analyze_with(ev: &Evidence, install: &Install, known: &Known, cancel: &AtomicBool, progress: &(dyn Fn(&str, u64, u64) + Sync)) -> Report {
    let ctx = Ctx { ev, vols: install.volumes.clone(), cancel, notes: RefCell::new(Vec::new()), known };
    let mut report = Report { install: install.clone(), title: install.kind.label().to_string(), sections: Vec::new(), notes: Vec::new(), cancelled: false };
    match install.kind {
        OsKind::Windows => windows::analyze(&ctx, &mut report, progress),
        OsKind::Linux => linux::analyze(&ctx, &mut report, progress),
        OsKind::MacOs => macos::analyze(&ctx, &mut report, progress),
        OsKind::Android => mobile::analyze_android(&ctx, &mut report, progress),
        OsKind::Ios => mobile::analyze_ios(&ctx, &mut report, progress),
        OsKind::Aucun => sans::analyze(&ctx, &mut report, progress),
    }
    // Inventaire d'après la table des signatures : tous les artefacts du système, et les copies sensibles hors de leur place.
    progress(tr!("Inventaire des artefacts", "Artifact inventory"), 0, 0);
    let label = if install.kind == OsKind::Aucun { tr!("Windows, Linux, macOS, Android ou iOS", "Windows, Linux, macOS, Android or iOS") } else { install.kind.label() };
    step(&ctx, &mut report, tr!("Inventaire des artefacts", "Artifact inventory"), |c| inventory::section(c, install.kind.sig_os(), label));
    report.cancelled = ctx.cancelled();
    if report.cancelled {
        report.notes.push(tr!("Analyse interrompue à la demande : les sections affichées sont incomplètes.", "Analysis interrupted on request: the sections shown are incomplete.").into());
    }
    report.notes.extend(ctx.notes.into_inner());
    report.sections.retain(|s| !s.is_empty());
    report.sections.sort_by_key(|s| s.group);
    report
}

/// Une étape de l'analyse, isolée : une panique (structure incohérente) ne
/// coûte que sa section, signalée.
pub(crate) fn step(ctx: &Ctx, report: &mut Report, title: &str, f: impl FnOnce(&Ctx) -> Vec<Section>) {
    if ctx.cancelled() {
        return;
    }
    match catch_unwind(AssertUnwindSafe(|| f(ctx))) {
        Ok(sections) => report.sections.extend(sections),
        Err(_) => report.notes.push(trf!("{title} : structure incohérente, la lecture de cet artefact a été interrompue ; les autres ne sont pas touchés.", "{title}: inconsistent structure, reading of this artifact was interrupted; the others are not touched.")),
    }
}

/// Accès en lecture seule aux fichiers d'une installation.
pub struct Ctx<'a> {
    pub ev: &'a Evidence,
    /// Volumes de l'installation, volume système d'abord.
    pub vols: Vec<usize>,
    pub cancel: &'a AtomicBool,
    notes: RefCell<Vec<String>>,
    /// Types reconnus au contenu, quand l'identification par signature est passée.
    pub known: &'a Known,
}

impl Ctx<'_> {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn vol(&self, k: Key) -> &Arc<Volume> {
        &self.ev.volumes[k.0 as usize]
    }

    pub fn node(&self, k: Key) -> &Node {
        self.vol(k).node(k.1)
    }

    pub fn note(&self, n: String) {
        let mut notes = self.notes.borrow_mut();
        if !notes.contains(&n) && notes.len() < 200 {
            notes.push(n);
        }
    }

    /// Premier élément présent à ce chemin, dans les volumes de l'installation.
    pub fn find(&self, path: &str) -> Option<Key> {
        let mut fallback = None;
        for &v in &self.vols {
            let vol = &self.ev.volumes[v];
            if let Some(id) = vol.catalog.find_path(path) {
                if vol.node(id).status == Status::Allocated {
                    return Some((v as u16, id));
                }
                fallback.get_or_insert((v as u16, id));
            }
        }
        fallback
    }

    /// Fichier (pas un dossier) à ce chemin.
    pub fn file(&self, path: &str) -> Option<Key> {
        self.find(path).filter(|&k| !self.node(k).is_dir)
    }

    /// Éléments de tous les dossiers qui portent ce chemin dans les volumes de
    /// l'installation (un dossier existe souvent sur les deux volumes APFS).
    pub fn list(&self, path: &str) -> Vec<Key> {
        let mut out = Vec::new();
        for &v in &self.vols {
            let vol = &self.ev.volumes[v];
            if let Some(id) = vol.catalog.find_path(path) {
                for &c in vol.catalog.children(id) {
                    if vol.node(c).status != Status::Virtual {
                        out.push((v as u16, c));
                    }
                }
            }
        }
        out
    }

    /// Enfants d'un élément.
    pub fn children(&self, k: Key) -> Vec<Key> {
        self.vol(k).catalog.children(k.1).iter().filter(|&&c| self.vol(k).node(c).status != Status::Virtual).map(|&c| (k.0, c)).collect()
    }

    /// Enfant nommé (la casse n'est ignorée qu'en second recours).
    pub fn child(&self, k: Key, name: &str) -> Option<Key> {
        self.vol(k).catalog.find_from(k.1, name).map(|c| (k.0, c))
    }

    /// Tous les fichiers sous un élément, à toute profondeur (au plus `max`).
    pub fn walk(&self, k: Key, max: usize) -> Vec<Key> {
        let mut all = Vec::new();
        self.vol(k).catalog.descendants(k.1, &mut all);
        all.into_iter().filter(|&c| !self.vol(k).node(c).is_dir).take(max).map(|c| (k.0, c)).collect()
    }

    pub fn path(&self, k: Key) -> String {
        self.vol(k).catalog.path(k.1)
    }

    /// « Partition 3 · /Windows/Prefetch/CMD.EXE-….pf ».
    pub fn shown(&self, k: Key) -> String {
        format!("{} · {}", self.vol(k).place(), self.path(k))
    }

    pub fn size(&self, k: Key) -> u64 {
        self.vol(k).data_len(k.1)
    }

    /// Contenu entier d'un fichier, s'il ne dépasse pas `cap` octets.
    pub fn read(&self, k: Key, cap: usize) -> Result<Vec<u8>, String> {
        let len = self.size(k);
        if len > cap as u64 {
            return Err(trf!("{} : trop volumineux ({}), non lu (limite {})", "{}: too large ({}), not read (limit {})", self.shown(k), fmt_size(len), fmt_size(cap as u64)));
        }
        self.read_part(k, 0, len as usize)
    }

    /// Au plus `len` octets à partir de `offset`.
    pub fn read_part(&self, k: Key, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let vol = self.vol(k);
        let avail = vol.data_len(k.1).saturating_sub(offset);
        let len = len.min(usize::try_from(avail).unwrap_or(usize::MAX));
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        let mut missing = 0u64;
        while done < len {
            if self.cancelled() {
                return Err(tr!("interrompu", "interrupted").into());
            }
            let want = (len - done).min(4 << 20);
            match vol.read_node_counted(k.1, offset + done as u64, &mut buf[done..done + want], &mut missing) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) => return Err(trf!("{} : lecture impossible ({e})", "{}: cannot read ({e})", self.shown(k))),
            }
        }
        buf.truncate(done);
        if missing > 0 {
            self.note(trf!("{} : {missing} octet(s) au-delà de la fin de l'image, lus comme des zéros.", "{}: {missing} byte(s) beyond the end of the image, read as zeros.", self.shown(k)));
        }
        Ok(buf)
    }

    /// Les `len` derniers octets (journaux texte volumineux).
    pub fn read_tail(&self, k: Key, len: usize) -> Result<(Vec<u8>, bool), String> {
        let size = self.size(k);
        let start = size.saturating_sub(len as u64);
        Ok((self.read_part(k, start, len)?, start > 0))
    }

    /// Source d'octets d'un fichier (bases ESE, OLE…).
    pub fn source(&self, k: Key) -> crate::catalog::NodeSource {
        crate::catalog::NodeSource { volume: self.vol(k).clone(), id: k.1 }
    }

    pub fn is_deleted(&self, k: Key) -> bool {
        self.node(k).is_deleted()
    }

    /// Effacé ou carvé : un fichier récupéré est souvent incomplet, son
    /// défaut de structure n'est pas signalé un par un.
    pub fn recovered(&self, k: Key) -> bool {
        let n = self.node(k);
        n.is_deleted() || n.status == Status::Carved
    }
}

// ------------------------------------------------------------------ dates

/// FILETIME (pas de 100 ns depuis 1601) en secondes Unix. `None` pour 0 et
/// pour les valeurs « jamais » (0x7FFF…FFFF et au-delà) : elles ne désignent
/// aucune date. Une date hors de 1970–2200 est rendue telle quelle : en 1601
/// ou en 2400, c'est souvent la trace d'une falsification. `when` la signale
/// à l'affichage, comme le font les navigateurs (« valeur brute hors plage »).
pub fn filetime(ft: u64) -> Option<i64> {
    if ft == 0 || ft >= i64::MAX as u64 {
        return None;
    }
    Some((ft / 10_000_000) as i64 - 11_644_473_600)
}

/// La date tombe dans 1970–2200. Sert à reconnaître une structure (une date
/// lue au hasard n'y tombe pas) et à signaler une valeur brute hors plage.
pub fn plausible(secs: i64) -> Option<i64> {
    (0..7_258_118_400).contains(&secs).then_some(secs)
}

/// Date OLE Automation (jours depuis le 30 décembre 1899), rendue même hors de
/// 1970–2200 (voir `filetime`). `None` pour 0, une valeur négative ou non finie.
pub fn ole_date(d: f64) -> Option<i64> {
    if !d.is_finite() || d <= 0.0 {
        return None;
    }
    let secs = (d - 25_569.0) * 86_400.0;
    (secs.abs() < 1e15).then(|| secs.round() as i64)
}

/// Date Cocoa (secondes depuis le 1er janvier 2001), rendue même hors de
/// 1970–2200 (voir `filetime`). `None` pour 0 ou une valeur non finie.
pub fn cocoa(d: f64) -> Option<i64> {
    if !d.is_finite() || d == 0.0 || d.abs() >= 1e15 {
        return None;
    }
    Some(d as i64 + 978_307_200)
}

/// SYSTEMTIME (16 octets : année, mois, jour de la semaine, jour, heure, minute, seconde, ms).
pub fn systemtime(b: &[u8]) -> Option<i64> {
    if b.len() < 16 {
        return None;
    }
    let w = |i: usize| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]) as i64;
    let (y, m, d, h, mi, s) = (w(0), w(1), w(3), w(4), w(5), w(6));
    if !(1970..2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// Date et heure civiles en secondes (sans fuseau).
pub fn civil(y: i64, m: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(1970..2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// Mention ajoutée à une date hors de 1970–2200, gardée telle quelle.
pub fn out_of_range() -> &'static str {
    tr!("valeur brute hors de 1970–2200", "raw value outside 1970–2200")
}

/// « 2024-03-15 10:20:30 », ou rien. Une date hors de 1970–2200 est montrée
/// avec la mention `OUT_OF_RANGE`. Toujours en ISO 8601, quel que soit le
/// format des dates réglé : les tableaux se trient sur le texte de leurs
/// cellules ; l'interface montre ces dates au format réglé.
pub fn when(t: Option<i64>) -> String {
    t.map(|t| if plausible(t).is_some() { fmt_time_iso(t) } else { format!("{} ({OUT_OF_RANGE})", fmt_time_iso(t), OUT_OF_RANGE = out_of_range()) }).unwrap_or_default()
}

/// Date dont le fuseau n'est pas connu (heure locale du poste examiné), en ISO 8601 comme `when`.
pub fn when_local(t: Option<i64>) -> String {
    t.map(|t| if plausible(t).is_some() { trf!("{} (locale)", "{} (local)", fmt_time_iso(t)) } else { trf!("{} (locale, {OUT_OF_RANGE})", "{} (local, {OUT_OF_RANGE})", fmt_time_iso(t), OUT_OF_RANGE = out_of_range()) }).unwrap_or_default()
}

// ------------------------------------------------------------- utilitaires

pub(crate) fn le16(b: &[u8], o: usize) -> u16 {
    crate::catalog::le16(b, o)
}
pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    crate::catalog::le32(b, o)
}
pub(crate) fn le64(b: &[u8], o: usize) -> u64 {
    crate::catalog::le64(b, o)
}

/// Chaîne UTF-16LE arrêtée au premier caractère nul.
pub(crate) fn utf16z(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Chaîne d'octets (Windows-1252 approché par Latin-1) arrêtée au premier nul.
pub(crate) fn ansiz(b: &[u8]) -> String {
    b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
}

/// Texte d'un fichier : UTF-8, ou UTF-16 avec marque d'ordre des octets.
pub(crate) fn text(b: &[u8]) -> String {
    if b.starts_with(&[0xFF, 0xFE]) {
        return utf16z(&b[2..]);
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = b[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)).into_owned()
}

/// GUID au format habituel « {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} ».
pub(crate) fn guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// SID binaire en texte (« S-1-5-21-… »).
pub(crate) fn sid(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 {
        return None;
    }
    let count = b[1] as usize;
    if b.len() < 8 + 4 * count || count > 15 {
        return None;
    }
    let auth = b[2..8].iter().fold(0u64, |a, &x| (a << 8) | x as u64);
    let mut s = format!("S-1-{auth}");
    for i in 0..count {
        s.push_str(&format!("-{}", le32(b, 8 + 4 * i)));
    }
    Some(s)
}

/// Nom des SID bien connus.
pub fn well_known_sid(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "SERVICE LOCAL",
        "S-1-5-20" => tr!("SERVICE RÉSEAU", "NETWORK SERVICE"),
        "S-1-5-32-544" => tr!("Administrateurs", "Administrators"),
        "S-1-5-32-545" => tr!("Utilisateurs", "Users"),
        "S-1-1-0" => tr!("Tout le monde", "Everyone"),
        _ => return None,
    })
}

/// Chemin Windows (« C:\Users\bob ») vers un chemin du volume (« /Users/bob »).
pub(crate) fn win_to_vol(p: &str) -> String {
    let p = p.trim().trim_start_matches("\\??\\").trim_start_matches("\\\\?\\");
    let rest = match p.as_bytes() {
        [_, b':', ..] => &p[2..],
        _ => p,
    };
    let s = rest.replace('\\', "/");
    if s.starts_with('/') {
        s
    } else {
        format!("/{s}")
    }
}

/// Développe les variables d'environnement les plus courantes d'un chemin Windows.
pub(crate) fn expand_env(p: &str, profile: Option<&str>) -> String {
    let mut s = p.to_string();
    for (var, val) in [
        ("%systemroot%", "C:\\Windows"),
        ("%windir%", "C:\\Windows"),
        ("%systemdrive%", "C:"),
        ("%programfiles%", "C:\\Program Files"),
        ("%programfiles(x86)%", "C:\\Program Files (x86)"),
        ("%programdata%", "C:\\ProgramData"),
        ("%allusersprofile%", "C:\\ProgramData"),
    ] {
        if let Some(i) = s.to_lowercase().find(var) {
            s.replace_range(i..i + var.len(), val);
        }
    }
    if let Some(prof) = profile {
        for (var, sub) in [("%userprofile%", ""), ("%appdata%", "\\AppData\\Roaming"), ("%localappdata%", "\\AppData\\Local")] {
            if let Some(i) = s.to_lowercase().find(var) {
                s.replace_range(i..i + var.len(), &format!("{prof}{sub}"));
            }
        }
    }
    s
}

/// Emplacement qu'un programme malveillant affectionne : la ligne est signalée.
pub(crate) fn suspicious_path(p: &str) -> bool {
    let l = p.to_lowercase().replace('/', "\\");
    [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\programdata\\",
        "\\$recycle.bin\\",
        "\\downloads\\",
        "\\perflogs\\",
        "/tmp/",
        "/dev/shm/",
        "/var/tmp/",
    ]
    .iter()
    .any(|s| l.contains(s) || p.to_lowercase().contains(s))
        || l.contains("powershell") && (l.contains("-enc") || l.contains("-e ") || l.contains("downloadstring") || l.contains("frombase64"))
        || l.contains("mshta") && l.contains("http")
        || l.contains("rundll32") && l.contains("javascript")
}

/// Raccourcit un texte trop long pour une cellule.
pub(crate) fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// Lettres ROT13 (noms de UserAssist).
pub(crate) fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(filetime(0), None);
        assert_eq!(filetime(116_444_736_000_000_000), Some(0));
        // Hors de 1970–2200 : gardée, et signalée à l'affichage (point 14 de la revue).
        assert_eq!(filetime(1), Some(-11_644_473_600));
        assert_eq!(when(filetime(1)), "1601-01-01 00:00:00 (valeur brute hors de 1970–2200)");
        assert_eq!(when_local(Some(-1)), "1969-12-31 23:59:59 (locale, valeur brute hors de 1970–2200)");
        // « Jamais » (expiration d'un compte) : aucune date.
        assert_eq!(filetime(0x7FFF_FFFF_FFFF_FFFF), None);
        assert_eq!(filetime(u64::MAX), None);
        assert_eq!(cocoa(f64::INFINITY), None);
        assert_eq!(ole_date(1e300), None);
        assert_eq!(when(filetime(132_000_000_000_000_000)), "2019-04-17 18:40:00");
        assert_eq!(ole_date(25_569.5), Some(43_200));
        assert_eq!(cocoa(0.5).map(|t| t - 978_307_200), Some(0));
        let st = [0xE8, 0x07, 3, 0, 5, 0, 15, 0, 10, 0, 20, 0, 30, 0, 0, 0];
        assert_eq!(when(systemtime(&st)), "2024-03-15 10:20:30");
    }

    #[test]
    fn chaines() {
        assert_eq!(sid(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]).as_deref(), Some("S-1-5-32-544"));
        assert_eq!(win_to_vol("C:\\Users\\bob"), "/Users/bob");
        assert_eq!(win_to_vol("\\??\\C:\\Windows\\x.sys"), "/Windows/x.sys");
        assert_eq!(rot13("HRZR_EHACNGU"), "UEME_RUNPATH");
        assert_eq!(expand_env("%SystemRoot%\\system32\\x.exe", None), "C:\\Windows\\system32\\x.exe");
        assert!(suspicious_path("C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe"));
        assert!(!suspicious_path("C:\\Windows\\System32\\svchost.exe"));
        assert_eq!(guid(&[0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D]), "{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
    }
}

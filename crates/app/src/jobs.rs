//! Traitements en arrière-plan. L'interface ne lit jamais l'image elle-même
//! pour un travail long : elle lance un fil et reçoit les résultats par messages.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use eframe::egui;
use oexplore_engine::browser;
use oexplore_engine::carve::{self, CarveOptions};
use oexplore_engine::container;
use oexplore_engine::ecriture::Ecriture;
use oexplore_engine::entropy::{self, EntropyResult};
use oexplore_engine::hash::{self, Hashes};
use oexplore_engine::catalog::{DataLoc, Volume};
use oexplore_engine::sig::{self, Ident};
use oexplore_engine::{open_evidence_cancellable, Evidence};

use crate::browserview::{Folder, Report, Source};
use crate::icon_detect::{self, IconScan};
use crate::viewer::Loaded;

/// (volume, nœud)
pub type Key = (u16, u32);

#[derive(Clone, Copy, Default)]
pub struct Meta {
    pub ident: Option<Ident>,
    pub entropy: Option<EntropyResult>,
    /// Examen « est-ce une icône ? » des images.
    pub icon: Option<IconScan>,
}

pub enum Msg {
    /// Écriture refusée par la garde du support examiné (voir `garde`) : pourquoi.
    Refused { reason: String },
    /// Fin d'une ouverture : le numéro du traitement, pour écarter le résultat
    /// d'une ouverture que l'utilisateur a annulée entre-temps.
    Opened(u64, Result<Evidence, String>),
    Idents(Vec<(Key, Ident)>),
    Entropy(Vec<(Key, EntropyResult)>),
    Icons(Vec<(Key, IconScan)>),
    ImageHash(Hashes),
    /// Vérification d'intégrité propre au format (AFF4 : arbre d'empreintes).
    Integrity(Vec<oexplore_engine::source::Check>),
    FileHashes(Vec<(Key, Hashes)>),
    /// Indexation du contenu (traitement `job`) : un segment de plus, écrit
    /// dans le dossier de travail, et ce que l'indexation a fait des fichiers
    /// dont les documents y sont désormais.
    Indexed { job: u64, segment: Option<(Arc<oexplore_engine::index::Segment>, String)>, cover: Vec<(Key, crate::contenu::Couverture)> },
    /// Réponse de l'index à une requête du filtre « Recherche dans le contenu ».
    ContentQuery { generation: u64, demande: crate::contenu::Demande, reponse: Arc<crate::contenu::Reponse> },
    Exif(Key, Option<Vec<(String, String)>>),
    Thumb(Key, Option<egui::ColorImage>),
    ThumbsDropped(Vec<Key>),
    Viewer { tab: u64, serial: u64, loaded: Loaded },
    JobDone(u64),
    /// Carving terminé : `ev` remplace `base`, avec les fichiers retrouvés en plus ;
    /// `open` est le dossier `$Carving` à ouvrir.
    Carved { base: Arc<Evidence>, ev: Evidence, open: Option<(u16, u32)> },
    /// Déverrouillage d'un volume chiffré : en cas de succès, `ev` remplace `base`,
    /// où seul le volume `volume` a changé.
    Unlocked { base: Arc<Evidence>, volume: usize, result: Result<Evidence, String> },
    /// Objets enfants extraits : `ev` remplace `base`, avec les nœuds ajoutés ;
    /// `open` est le conteneur à ouvrir dans l'onglet actif.
    Expanded { base: Arc<Evidence>, ev: Arc<Evidence>, open: Option<Key> },
    /// Bilan d'une extraction d'objets enfants (même vide) : conteneurs, anomalies, entrées à vérifier.
    ExpandReport { ev: Arc<Evidence>, report: Arc<container::Report> },
    /// Un double-clic a pris un fichier pour un conteneur d'après son extension (un `.raw` d'appareil photo,
    /// un faux `.iso`), et il n'en est pas un : son emplacement. Il s'ouvre comme un fichier ordinaire.
    NotAContainer(String),
    /// Archives au contenu chiffré dont un fichier se lit désormais (un mot de
    /// passe donné depuis convient), parmi celles essayées sur la preuve `base`.
    ArchivesOuvertes { base: Arc<Evidence>, ouvertes: Vec<Key> },
    /// CRC-32 d'entrées d'archive vérifiés à la demande : le verdict de chacune
    /// (`None` : lecture impossible ou arrêt), et la preuve où les altérées sont marquées.
    CrcDone { base: Arc<Evidence>, ev: Option<Arc<Evidence>>, results: Vec<(Key, Option<bool>)> },
    /// Éléments de navigation web rassemblés par le traitement.
    BrowserReport(Arc<Report>),
    /// Analyse d'un système d'exploitation installé.
    OsReport(Arc<oexplore_engine::os::Report>),
    /// Fichier d'affaire lu : le numéro du traitement, le fichier, son contenu et son SHA-256.
    AffaireRead(u64, PathBuf, Result<(Box<crate::affaire::Affaire>, String), String>),
    /// Affaire appliquée à `base`, ou nouvel essai des résultats en attente.
    AffaireRestored { id: u64, base: Arc<Evidence>, restored: Box<crate::affaire::Restored> },
    /// Affaire enregistrée : le fichier, son SHA-256, son contenu en bref, et la preuve dont elle est l'affaire.
    AffaireSaved { path: PathBuf, sha256: String, summary: String, evidence: PathBuf, numeros: crate::titre::Numeros },
    Log(String),
    /// Opération à noter au journal de la session, en le montrant (export…).
    Notice(String),
    /// Résultat rattaché à la preuve ouverte (voir `Msg::de_la_preuve`), avec
    /// la génération de la preuve pour laquelle il a été calculé : `Bus::send`
    /// l'enveloppe ainsi. Arrivé après la fermeture de cette preuve, il est
    /// écarté, au lieu d'être posé sur les éléments de même clé de la suivante.
    DeLaPreuve { preuve: u64, msg: Box<Msg> },
}

impl Msg {
    /// Résultat qui porte sur des éléments de la preuve ouverte (désignés par
    /// leur clé, ou sur la preuve entière), sans dire de laquelle : les
    /// clés d'une autre preuve désignent d'autres fichiers. Les messages qui
    /// portent déjà leur preuve (`base`) ou leur traitement s'en passent.
    pub fn de_la_preuve(&self) -> bool {
        matches!(
            self,
            Msg::Idents(_)
                | Msg::Entropy(_)
                | Msg::Icons(_)
                | Msg::ImageHash(_)
                | Msg::Integrity(_)
                | Msg::FileHashes(_)
                | Msg::Exif(..)
                | Msg::Thumb(..)
                | Msg::Viewer { .. }
                | Msg::NotAContainer(_)
                | Msg::BrowserReport(_)
                | Msg::OsReport(_)
        )
    }

    /// Résultat d'un traitement (pas une vignette, un aperçu ou des EXIF
    /// demandés par l'affichage) : son rejet est dit au journal.
    pub fn est_un_traitement(&self) -> bool {
        self.de_la_preuve() && !matches!(self, Msg::Exif(..) | Msg::Thumb(..) | Msg::Viewer { .. })
    }

    /// Le message sans son enveloppe : pour les essais qui lisent le canal.
    #[cfg(test)]
    pub fn sans_preuve(self) -> Msg {
        match self {
            Msg::DeLaPreuve { msg, .. } => *msg,
            msg => msg,
        }
    }
}

#[derive(Clone)]
pub struct Bus {
    pub tx: Sender<Msg>,
    pub ctx: egui::Context,
    /// Génération de la preuve à laquelle se rapportent les résultats envoyés :
    /// celle qui était ouverte quand ce `Bus` a été copié pour un traitement,
    /// un aperçu ou une demande d'EXIF. L'application la change à chaque
    /// fermeture de preuve (`App::close_image`).
    pub preuve: u64,
}

impl Bus {
    pub fn new(tx: Sender<Msg>, ctx: egui::Context) -> Bus {
        Bus { tx, ctx, preuve: 0 }
    }

    /// Le même canal, pour les résultats de la preuve `preuve` : les fils
    /// durables (vignettes) servent des demandes de preuves successives.
    pub fn pour_preuve(&self, preuve: u64) -> Bus {
        Bus { preuve, ..self.clone() }
    }

    pub fn send(&self, msg: Msg) {
        let msg = if msg.de_la_preuve() { Msg::DeLaPreuve { preuve: self.preuve, msg: Box::new(msg) } } else { msg };
        let _ = self.tx.send(msg);
        self.ctx.request_repaint();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Open,
    Idents,
    Entropy,
    Icons,
    Hashes,
    ImageHash,
    Export,
    Carve,
    Unlock,
    /// Extraction des objets enfants des conteneurs.
    Expand,
    /// Vérification à la demande des CRC-32 d'entrées d'archive.
    Crc,
    /// Extraction des éléments de navigation web.
    Browser,
    /// Analyse du système d'exploitation.
    Os,
    /// Enregistrement d'une affaire.
    AffaireSave,
    /// Lecture d'une affaire, puis rattachement de ses résultats à la preuve.
    AffaireLoad,
    /// Indexation du contenu.
    Index,
}

impl JobKind {
    /// Un traitement : un seul à la fois. L'ouverture de la preuve et
    /// l'enregistrement d'une affaire n'en sont pas ; le déverrouillage et le
    /// rétablissement des résultats d'une affaire en sont, car ils changent ce
    /// que les traitements liraient.
    pub fn exclusive(self) -> bool {
        !matches!(self, JobKind::Open | JobKind::AffaireSave)
    }
}

#[derive(Clone)]
pub struct Job {
    pub id: u64,
    pub kind: JobKind,
    pub label: Arc<std::sync::Mutex<String>>,
    pub done: Arc<AtomicU64>,
    pub total: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    /// Fichier en cours de traitement, tel que le journal l'affiche ; vide si
    /// le traitement ne le publie pas.
    pub item: Arc<std::sync::Mutex<String>>,
    /// Le traitement a été interrompu par une erreur imprévue.
    pub failed: Arc<AtomicBool>,
}

impl Job {
    pub fn new(id: u64, kind: JobKind, label: &str) -> Job {
        Job {
            id,
            kind,
            label: Arc::new(std::sync::Mutex::new(label.to_string())),
            done: Arc::default(),
            total: Arc::default(),
            cancel: Arc::default(),
            item: Arc::default(),
            failed: Arc::default(),
        }
    }
    pub(crate) fn set(&self, done: u64, total: u64) {
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }
    /// Publie le fichier en cours (le journal le montre sur une seule ligne).
    pub(crate) fn set_item(&self, item: String) {
        if let Ok(mut i) = self.item.lock() {
            *i = item;
        }
    }
    pub fn item(&self) -> String {
        self.item.lock().map(|i| i.clone()).unwrap_or_default()
    }
    pub fn label(&self) -> String {
        self.label.lock().map(|l| l.clone()).unwrap_or_default()
    }
    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total.load(Ordering::Relaxed);
        (total > 0).then(|| (self.done.load(Ordering::Relaxed) as f32 / total as f32).min(1.0))
    }
}

/// Traite `items` sur au plus `max` fils, et au plus autant que le réglage
/// « fils par traitement » (Réglages > Ressources) le permet. Chaque fil prend
/// l'élément suivant dans une file commune : les tailles des fichiers sont trop
/// inégales pour des parts fixes. `work(i, élément)` rend ce qu'il faut
/// envoyer ; `send` reçoit les résultats par paquets de `batch`, ou toutes les
/// 300 ms. S'arrête quand le traitement est arrêté.
fn in_parallel<T: Sync, R: Send>(job: &Job, items: &[T], max: usize, batch: usize, work: impl Fn(usize, &T) -> Option<R> + Sync, send: impl Fn(Vec<R>) + Sync) {
    in_parallel_until(&|| job.cancelled(), items, max, batch, work, send);
}

/// Comme `in_parallel`, jusqu'à ce que `stop` soit vrai.
fn in_parallel_until<T: Sync, R: Send>(stop: &(dyn Fn() -> bool + Sync), items: &[T], max: usize, batch: usize, work: impl Fn(usize, &T) -> Option<R> + Sync, send: impl Fn(Vec<R>) + Sync) {
    let threads = oexplore_engine::limits::threads().min(max).min(items.len()).max(1);
    let next = AtomicUsize::new(0);
    let run = || {
        oexplore_engine::limits::background_thread();
        let mut out = Vec::new();
        let mut sent = std::time::Instant::now();
        loop {
            if stop() {
                break;
            }
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { break };
            if let Some(r) = work(i, item) {
                out.push(r);
            }
            if out.len() >= batch || (!out.is_empty() && sent.elapsed().as_millis() > 300) {
                send(std::mem::take(&mut out));
                sent = std::time::Instant::now();
            }
        }
        if !out.is_empty() {
            send(out);
        }
    };
    if threads == 1 {
        run();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| oexplore_engine::limits::one_of_many(run));
            }
        });
    }
}

/// Lance le fil d'un traitement, en retrait de l'interface : quand les cœurs
/// sont tous pris, le système sert l'interface d'abord, qui reste fluide.
pub(crate) fn treatment(work: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        oexplore_engine::limits::background_thread();
        work();
    });
}

/// Ouvre une preuve ; `logical` : le dossier est lu à travers le système.
/// L'ouverture s'arrête si `job.cancel` est levé ; une panique imprévue
/// devient une erreur, et la fin est toujours signalée.
pub fn spawn_open(bus: Bus, job: Job, path: PathBuf, logical: bool) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let ctx = bus.ctx.clone();
        let j = job.clone();
        let report = move |step: &str, done: u64, total: u64| {
            if let Ok(mut l) = j.label.lock() {
                *l = step.to_string();
            }
            j.set(done, total);
            ctx.request_repaint();
        };
        let result = if logical {
            catch_unwind(AssertUnwindSafe(|| oexplore_engine::open_logical(&path, &report)))
                .unwrap_or_else(|_| Err(trm!(anyhow::anyhow!("structure incohérente : l'ouverture a été interrompue", "inconsistent structure: the opening was interrupted"))))
        } else {
            open_evidence_cancellable(&path, &[], &report, job.cancel.clone())
        };
        bus.send(Msg::Opened(job.id, result.map_err(|e| format!("{e:#}"))));
    });
}

/// Ouvre un volume chiffré avec le secret saisi. Le secret ne quitte pas ce
/// fil : il n'est ni journalisé ni conservé, et la preuve n'est pas modifiée.
pub fn spawn_unlock(bus: Bus, job: Job, ev: Arc<Evidence>, volume: usize, mut secret: String) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let ctx = bus.ctx.clone();
        let j = job.clone();
        let report = move |done: u64, total: u64| {
            j.set(done, total);
            ctx.request_repaint();
        };
        let result = catch_unwind(AssertUnwindSafe(|| ev.unlock(volume, &secret, &job.cancel, &report)))
            .unwrap_or_else(|_| Err(trm!(anyhow::anyhow!("structure incohérente", "inconsistent structure"))))
            .map_err(|e| format!("{e:#}"));
        crate::wipe(&mut secret);
        bus.send(Msg::Unlocked { base: ev, volume, result });
    });
}

/// Fichiers d'une image, dans l'ordre des volumes : la portée par défaut des traitements.
pub fn all_files(ev: &Evidence) -> Vec<Key> {
    let mut out = Vec::new();
    for (v, vol) in ev.volumes.iter().enumerate() {
        for id in 1..vol.catalog.nodes.len() as u32 {
            if !vol.node(id).is_dir {
                out.push((v as u16, id));
            }
        }
    }
    out
}

/// Type d'un fichier : sa signature, et pour les fichiers des navigateurs
/// (historique, cookies… souvent sans extension), leur emplacement.
pub fn identify(ev: &Evidence, key: Key) -> Ident {
    identify_read(ev, key).0
}

/// Comme `identify`, avec l'erreur de lecture de l'en-tête s'il y en a eu une :
/// le type n'est alors déduit que de l'extension (et de l'emplacement).
fn identify_read(ev: &Evidence, key: Key) -> (Ident, Option<std::io::Error>) {
    let vol = &ev.volumes[key.0 as usize];
    // En-tête, nom, taille, et au besoin quelques lectures ciblées plus loin
    // (répertoire central d'un ZIP, répertoire OLE, schéma SQLite, secteur 16
    // d'une image ISO, pied d'un DMG ou d'un VHD).
    let (ident, error) = sig::identify_in(vol, key.1);
    let node = vol.node(key.1);
    let ident = if browser::candidate_name(&node.name) && !node.is_symlink() {
        let head = if error.is_none() { vol.read_head(key.1, sig::HEAD).unwrap_or_default() } else { Vec::new() };
        browser::refine(ident, &vol.catalog.path(key.1), &head)
    } else {
        ident
    };
    (ident, error)
}

/// Rassemble les éléments de navigation web (historique, favoris, favicons,
/// téléchargements, cookies, cache, onglets…) des fichiers de navigateurs
/// parmi `items`. Le tri (`browser::survey`) retient, sans rien lire :
///  - les noms typiques des navigateurs ;
///  - les fichiers de `typed`, dont le type déjà identifié par signature est
///    un élément de navigation web (fichier renommé ou déplacé) ;
///  - tout fichier rangé sous un dossier qui porte le nom d'un navigateur,
///    où qu'il soit (copie, sauvegarde, profil portable) ;
///  - les fichiers au nom évocateur (« bookmarks », « historique »…) ;
///  - les dossiers des caches de Chromium et de Firefox.
///
/// Chaque piste est ensuite examinée (`browser::examine`).
pub fn spawn_browser(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<Key>, typed: HashSet<Key>, title: String) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let mut by_vol: BTreeMap<u16, Vec<u32>> = BTreeMap::new();
        for k in items {
            by_vol.entry(k.0).or_default().push(k.1);
        }
        let mut leads: Vec<Key> = Vec::new();
        let mut found_folders: Vec<(Key, browser::Browser, usize)> = Vec::new();
        for (v, ids) in by_vol {
            let Some(vol) = ev.volumes.get(v as usize) else { continue };
            let survey = catch_unwind(AssertUnwindSafe(|| browser::survey(vol, &ids, &|id| typed.contains(&(v, id))))).unwrap_or_default();
            leads.extend(survey.leads.into_iter().map(|id| (v, id)));
            found_folders.extend(survey.folders.into_iter().map(|(id, b, n)| ((v, id), b, n)));
        }
        let total = leads.len() as u64;
        let done = AtomicUsize::new(0);
        // Résultats rangés dans l'ordre des pistes, quel que soit le fil qui les a lus.
        // Rang de la piste ; fichier lu, ou bien élément, emplacement et raison de l'échec.
        type Examined = (usize, Result<Source, (Key, String, String)>);
        let found: std::sync::Mutex<Vec<Examined>> = Default::default();
        in_parallel(
            &job,
            &leads,
            usize::MAX,
            usize::MAX,
            |i, &key| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                job.set(n as u64, total);
                let vol = &ev.volumes[key.0 as usize];
                let shown = format!("{}{}", vol.place(), vol.catalog.path(key.1));
                if i % 32 == 0 {
                    job.set_item(shown.clone());
                }
                let res = catch_unwind(AssertUnwindSafe(|| browser::examine(vol, key.1, &job.cancel)))
                    .unwrap_or_else(|_| Err(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into()));
                match res {
                    Ok(Some(x)) => {
                        job.set_item(shown.clone());
                        Some((i, Ok(Source { key, path: shown, extract: x })))
                    }
                    Ok(None) => None,
                    Err(e) if !job.cancelled() => Some((i, Err((key, shown, e)))),
                    Err(_) => None,
                }
            },
            |batch| found.lock().unwrap_or_else(|e| e.into_inner()).extend(batch),
        );
        let mut found = found.into_inner().unwrap_or_else(|e| e.into_inner());
        found.sort_by_key(|x| x.0);
        let (mut sources, mut failures) = (Vec::new(), Vec::new());
        for (_, r) in found {
            match r {
                Ok(s) => sources.push(s),
                Err(f) => failures.push(f),
            }
        }
        job.set(total, total);
        // Ce que chaque dossier nommé d'après un navigateur a donné : les fichiers lus dont il est le plus proche.
        let mut read: HashMap<Key, (usize, bool)> = HashMap::new();
        for s in &sources {
            let vol = &ev.volumes[s.key.0 as usize];
            if let Some((f, _)) = browser::browser_folder(vol, s.key.1) {
                let slot = read.entry((s.key.0, f)).or_default();
                slot.0 += 1;
                slot.1 |= s.extract.artifact.origin == browser::Origin::Usual;
            }
        }
        let folders = found_folders
            .into_iter()
            .map(|(key, browser, files)| {
                let vol = &ev.volumes[key.0 as usize];
                let (n, usual) = read.get(&key).copied().unwrap_or_default();
                Folder { key, path: format!("{}{}", vol.place(), vol.catalog.path(key.1)), browser, files, read: n, usual }
            })
            .collect();
        bus.send(Msg::BrowserReport(Arc::new(Report { title, sources, failures, folders })));
    });
}

/// Analyse les systèmes d'exploitation demandés, l'un après l'autre ; chaque
/// rapport part dès qu'il est prêt. La preuve est lue, jamais modifiée.
pub fn spawn_os(bus: Bus, job: Job, ev: Arc<Evidence>, installs: Vec<oexplore_engine::os::Install>, known: oexplore_engine::os::Known) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let n = installs.len();
        for (i, inst) in installs.into_iter().enumerate() {
            if job.cancelled() {
                break;
            }
            let ctx = bus.ctx.clone();
            let j = job.clone();
            let prefix = if n > 1 { trf!("{} ({}/{n}) — ", "{} ({}/{n}) —", inst.title, i + 1) } else { format!("{} — ", inst.title) };
            let progress = move |step: &str, done: u64, total: u64| {
                if let Ok(mut l) = j.label.lock() {
                    *l = trf!("Analyse du système : {prefix}{step}", "System analysis: {prefix}{step}");
                }
                j.set(done, total);
                ctx.request_repaint();
            };
            let report = catch_unwind(AssertUnwindSafe(|| oexplore_engine::os::analyze_with(&ev, &inst, &known, &job.cancel, &progress)));
            match report {
                Ok(r) => bus.send(Msg::OsReport(Arc::new(r))),
                Err(_) => bus.send(Msg::Log(trf!("Analyse de {} : structure incohérente, l'analyse a été interrompue ; la preuve n'est pas touchée.", "Analysis of {}: inconsistent structure, the analysis was interrupted; the evidence is not touched.", inst.title))),
            }
        }
    });
}

/// Lit l'en-tête de chaque fichier (et, quand le format l'exige, quelques
/// blocs plus loin) et l'identifie par signature ; `only` : ces fichiers
/// seulement (ceux qui ne sont pas encore identifiés, par exemple), sinon
/// tous ceux de l'image.
pub fn spawn_idents(bus: Bus, job: Job, ev: Arc<Evidence>, only: Option<Vec<Key>>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let files = only.unwrap_or_else(|| all_files(&ev));
        let total = files.len() as u64;
        // La barre d'avancement paraît dès le départ, même pour quelques fichiers.
        job.set(0, total.max(1));
        let (done, by_content, mismatches) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
        let unreadable: std::sync::Mutex<Vec<String>> = Default::default();
        // Par paquets, mais au moins toutes les 300 ms : la liste se met à jour
        // au fil de l'eau même quand la lecture est lente (E01, disque abîmé).
        in_parallel(
            &job,
            &files,
            usize::MAX,
            400,
            |i, &key| {
                let vol = &ev.volumes[key.0 as usize];
                // Fichier en cours pour le journal : de temps en temps suffit.
                if i % 64 == 0 {
                    job.set_item(place_of(vol, key.1));
                }
                // Une lecture qui panique ne coûte que le type de ce fichier.
                let ident = match catch_unwind(AssertUnwindSafe(|| identify_read(&ev, key))) {
                    Ok((ident, None)) => ident,
                    Ok((ident, Some(e))) => {
                        unreadable.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{} ({e})", place_of(vol, key.1)));
                        ident
                    }
                    Err(_) => {
                        unreadable.lock().unwrap_or_else(|e| e.into_inner()).push(trf!("{} (structure incohérente)", "{} (inconsistent structure)", place_of(vol, key.1)));
                        Ident::default()
                    }
                };
                by_content.fetch_add(usize::from(ident.by_content), Ordering::Relaxed);
                mismatches.fetch_add(usize::from(ident.mismatch), Ordering::Relaxed);
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                job.set(n as u64, total);
                Some((key, ident))
            },
            |batch| bus.send(Msg::Idents(batch)),
        );
        let (done, by_content, mismatches) = (done.into_inner(), by_content.into_inner(), mismatches.into_inner());
        let mut unreadable = unreadable.into_inner().unwrap_or_else(|e| e.into_inner());
        unreadable.sort();
        // Le journal nomme le dernier fichier réellement traité.
        if let Some(&key) = done.checked_sub(1).and_then(|i| files.get(i)) {
            job.set_item(place_of(&ev.volumes[key.0 as usize], key.1));
        }
        let state = if job.cancelled() { tr!("arrêtée à la demande", "stopped on request") } else { tr!("terminée", "finished") };
        let unread = if unreadable.is_empty() { String::new() } else { trf!(", {} illisible(s)", ", {} unreadable", unreadable.len()) };
        let filter = if mismatches > 0 { tr!(" Pour les afficher : filtre de la colonne Détails, « Extension incohérente ».", " To show them: Details column filter, “Inconsistent extension”.") } else { "" };
        bus.send(Msg::Log(trf!(
            "Identification des types par signature {state} : {done} fichier(s) examiné(s) sur {total} ; {by_content} reconnu(s) par leur signature, \
             {mismatches} à l'extension incohérente avec la signature{unread}. Les autres (vides ou de format non reconnu) gardent le type déduit du nom ou de l'extension.{filter}", "File type identification by signature {state}: {done} file(s) examined out of {total}; {by_content} recognized by their signature, {mismatches} with an extension inconsistent with the signature{unread}. The others (empty or of unrecognized format) keep the type deduced from the name or the extension.{filter}"
        )));
        report_problems(&bus, tr!("Identification des types", "Type identification"), tr!("fichier(s) illisible(s) : type déduit de l'extension seule", "unreadable file(s): type deduced from the extension only"), &unreadable);
    });
}

/// Mesure l'entropie des fichiers demandés et rend un verdict pour chacun.
pub fn spawn_entropy(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<(Key, Option<Ident>)>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let (flagged, failed, done) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
        in_parallel(
            &job,
            &items,
            usize::MAX,
            50,
            |_, (key, ident)| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                job.set(n as u64, items.len() as u64);
                let vol = &ev.volumes[key.0 as usize];
                if vol.data_len(key.1) == 0 {
                    return None;
                }
                let r = catch_unwind(AssertUnwindSafe(|| {
                    let ident = ident.unwrap_or_else(|| identify(&ev, *key));
                    entropy::analyze_node(vol, key.1, &ident)
                }));
                match r {
                    Ok(Ok(r)) => {
                        flagged.fetch_add(r.verdict.is_encrypted() as usize, Ordering::Relaxed);
                        Some((*key, r))
                    }
                    _ => {
                        failed.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                }
            },
            |batch| bus.send(Msg::Entropy(batch)),
        );
        let (flagged, failed) = (flagged.into_inner(), failed.into_inner());
        let state = if job.cancelled() { tr!("interrompue", "interrupted") } else { tr!("terminée", "finished") };
        let unread = if failed > 0 { trf!(", {failed} illisible(s) donc non mesuré(s)", ", {failed} unreadable hence not measured") } else { String::new() };
        bus.send(Msg::Log(trf!("Détection de chiffrement {state} : {} fichier(s) examiné(s), {flagged} signalé(s){unread}.", "Encryption detection {state}: {} file(s) examined, {flagged} flagged{unread}.", items.len())));
    });
}

/// Examine les images demandées : sont-ce des icônes ou des logos ? Les images
/// plus grandes que `max_side` ne sont pas décodées, seul leur en-tête est lu.
/// Peu de fils : une photo de 24 Mpx décodée pèse près de 100 Mo. File commune
/// plutôt que des paquets fixes : les tailles sont trop inégales pour bien se répartir.
pub fn spawn_icons(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<Key>, max_side: u32) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        // Réglage « fils par traitement », 3 au plus : une photo décodée pèse lourd.
        let threads = oexplore_engine::limits::threads().clamp(1, 3);
        let (next, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    oexplore_engine::limits::background_thread();
                    let mut batch = Vec::new();
                    let mut sent = std::time::Instant::now();
                    loop {
                        if job.cancelled() {
                            break;
                        }
                        let Some(&key) = items.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
                        let vol = &ev.volumes[key.0 as usize];
                        // Un décodeur qui panique sur un fichier piégé : l'image compte comme illisible.
                        let scan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| icon_detect::scan(vol, key.1, max_side)))
                            .unwrap_or(IconScan { side: 0, report: None, limit: max_side });
                        batch.push((key, scan));
                        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                        job.set(n as u64, items.len() as u64);
                        if batch.len() >= 64 || sent.elapsed().as_millis() > 300 {
                            bus.send(Msg::Icons(std::mem::take(&mut batch)));
                            sent = std::time::Instant::now();
                        }
                    }
                    if !batch.is_empty() {
                        bus.send(Msg::Icons(batch));
                    }
                });
            }
        });
    });
}

/// Carving des partitions demandées. La preuve n'est pas modifiée : le résultat
/// est une nouvelle `Evidence`, dont les catalogues portent en plus les fichiers
/// retrouvés. Les clés (volume, nœud) existantes restent valables.
pub fn spawn_carve(bus: Bus, job: Job, ev: Arc<Evidence>, volumes: Vec<usize>, options: CarveOptions) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let mut current: Option<Evidence> = None;
        let mut open = None;
        let mut fresh: Vec<Key> = Vec::new();
        for &v in &volumes {
            if job.cancelled() {
                break;
            }
            let vol = current.as_ref().unwrap_or(&*ev).volumes[v].clone();
            let place = vol.place();
            if let Ok(mut l) = job.label.lock() {
                *l = format!("Carving, {place}");
            }
            let (j, ctx, step) = (job.clone(), bus.ctx.clone(), AtomicU64::new(0));
            let result = catch_unwind(AssertUnwindSafe(|| {
                carve::run(&vol, &options, &job.cancel, &move |done, total| {
                    j.set(done, total);
                    if step.swap(done >> 26, Ordering::Relaxed) != done >> 26 {
                        ctx.request_repaint();
                    }
                })
            }));
            let Ok(result) = result else {
                bus.send(Msg::Log(trf!("Carving, {place} : interrompu par une structure incohérente ; ce volume n'a pas de résultat.", "Carving, {place}: interrupted by an inconsistent structure; this volume has no result.")));
                continue;
            };
            match result {
                Ok(out) => {
                    bus.send(Msg::Log(trf!("Carving, {place} : {}", "Carving, {place}: {}", out.report.summary())));
                    // Arrêté par une erreur de lecture : le traitement est noté « interrompu », pas « terminé ».
                    if out.report.stopped.as_ref().is_some_and(|s| s.cause.is_some()) {
                        job.failed.store(true, Ordering::Relaxed);
                    }
                    if out.nodes.is_empty() {
                        continue;
                    }
                    let first = vol.catalog.nodes.len() as u32;
                    let next = carve::with_carved(current.as_ref().unwrap_or(&*ev), v, out.nodes);
                    let grafted = &next.volumes[v];
                    fresh.extend((first..grafted.catalog.nodes.len() as u32).filter(|&id| !grafted.node(id).is_dir).map(|id| (v as u16, id)));
                    open = open.or(carve::carved_dir(grafted).map(|dir| (v as u16, dir)));
                    current = Some(next);
                }
                Err(e) => bus.send(Msg::Log(trf!("Carving, {place} : {e}.", "Carving, {place}: {e}."))),
            }
        }
        if let Some(new) = current {
            // Même arrêté en route : ce qui est retrouvé est identifié.
            let idents: std::sync::Mutex<Vec<(Key, Ident)>> = Default::default();
            let one = |_: usize, &k: &Key| Some((k, catch_unwind(AssertUnwindSafe(|| identify(&new, k))).unwrap_or_default()));
            in_parallel_until(&|| false, &fresh, usize::MAX, usize::MAX, one, |b| idents.lock().unwrap_or_else(|e| e.into_inner()).extend(b));
            bus.send(Msg::Carved { base: ev, ev: new, open });
            bus.send(Msg::Idents(idents.into_inner().unwrap_or_else(|e| e.into_inner())));
        }
    });
}

/// Garde d'un fil de traitement : quoi qu'il arrive, même une panique qui
/// l'interrompt, la fin du traitement est signalée (sa barre ne reste pas
/// figée), et une interruption imprévue est dite au journal, avec le fichier
/// qui était en cours.
pub(crate) struct Finish {
    pub(crate) bus: Bus,
    pub(crate) job: Job,
}

impl Drop for Finish {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.job.failed.store(true, Ordering::Relaxed);
            let item = self.job.item();
            let at = if item.is_empty() { String::new() } else { trf!(" pendant le traitement de {item}", " while processing {item}") };
            self.bus.send(Msg::Log(trf!(
                "{} : erreur inattendue{at}. Le traitement a été arrêté ; ce qui était déjà fait est perdu, la preuve n'est pas touchée.", "{}: unexpected error{at}. The task was stopped; what had already been done is lost, the evidence is not touched.",
                self.job.label()
            )));
        }
        self.bus.send(Msg::JobDone(self.job.id));
    }
}

/// Emplacement d'un élément tel que le journal l'affiche : « P1/archives/lot.zip ».
pub(crate) fn place_of(vol: &oexplore_engine::catalog::Volume, id: u32) -> String {
    format!("{}{}", vol.short_place(), vol.catalog.path(id))
}

/// Extrait les objets enfants des conteneurs demandés. La preuve n'est pas
/// modifiée : le résultat est une nouvelle `Evidence` dont les catalogues
/// portent les enfants sous leur parent. Les clés existantes restent valables.
pub fn spawn_expand(bus: Bus, job: Job, ev: Arc<Evidence>, targets: Vec<Key>, opts: container::Options, open: Option<Key>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        // L'interface se redessine d'elle-même tant qu'un traitement tourne :
        // pas besoin de la réveiller à chaque fichier.
        let j = job.clone();
        let report = move |step: &str, done: u64, total: u64| {
            if let Ok(mut l) = j.label.lock() {
                if l.as_str() != step {
                    *l = step.to_string();
                }
            }
            j.set(done, total);
        };
        let j = job.clone();
        let current = move |vol: &oexplore_engine::catalog::Volume, id: u32| j.set_item(place_of(vol, id));
        let targets: Vec<(usize, u32)> = targets.iter().map(|k| (k.0 as usize, k.1)).collect();
        let extra = |vol: &Arc<oexplore_engine::catalog::Volume>, id: u32, head: &[u8], cancel: &AtomicBool| crate::mail::children(vol, id, head, cancel);
        let out = container::expand(&ev, &targets, &opts, &extra, &job.cancel, &report, &current);
        bus.send(Msg::Log(trf!("Objets enfants : {}.", "Child objects: {}.", out.report.summary())));
        for p in out.report.problems.iter().take(30) {
            bus.send(Msg::Log(format!("  {p}")));
        }
        if out.report.problems.len() > 30 {
            bus.send(Msg::Log(trf!("  … et {} autre(s) anomalie(s).", "  … and {} other anomaly(ies).", out.report.problems.len() - 30)));
        }
        let summary = Arc::new(out.report.clone());
        match out.ev {
            Some(new) => {
                let new = Arc::new(new);
                bus.send(Msg::Expanded { base: ev.clone(), ev: new.clone(), open });
                bus.send(Msg::ExpandReport { ev: new.clone(), report: summary });
                // Les objets ajoutés sont identifiés par leur signature, pour que la
                // liste montre leur type ; un arrêt laisse les suivants à l'extension.
                let total = out.fresh.len() as u64;
                if total > 0 && !job.cancelled() {
                    report(tr!("Identification des objets enfants", "Identification of child objects"), 0, total);
                }
                let done = AtomicU64::new(0);
                in_parallel(
                    &job,
                    &out.fresh,
                    usize::MAX,
                    2000,
                    |i, &(v, id)| {
                        let key = (v as u16, id);
                        if i % 16 == 0 {
                            job.set_item(place_of(&new.volumes[v], id));
                        }
                        // Une lecture qui panique ne coûte que le type de ce fichier.
                        let ident = catch_unwind(AssertUnwindSafe(|| identify(&new, key))).unwrap_or_default();
                        job.set(done.fetch_add(1, Ordering::Relaxed) + 1, total);
                        Some((key, ident))
                    },
                    |batch| bus.send(Msg::Idents(batch)),
                );
            }
            None => {
                match open {
                    // Rien à extraire d'un fichier ouvert d'un double-clic : ce n'est pas un bilan, c'est un fichier ordinaire.
                    Some(k) if out.report.problems.is_empty() && !out.report.interrupted => bus.send(Msg::NotAContainer(place_of(&ev.volumes[k.0 as usize], k.1))),
                    _ => bus.send(Msg::ExpandReport { ev, report: summary }),
                }
            }
        }
    });
}

/// Essaie, pour chaque archive au contenu chiffré, de lire le début d'un de ses
/// fichiers (`(archive, fichier)`) : le moteur y essaie les mots de passe de
/// la session et retient celui qui convient. Rend les archives devenues lisibles.
pub fn spawn_check_sealed(bus: Bus, ev: Arc<Evidence>, archives: Vec<(Key, Key)>) {
    std::thread::spawn(move || {
        let ouvertes = archives
            .into_iter()
            .filter(|&(_, (v, id))| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ev.volumes.get(v as usize).is_some_and(|vol| vol.read_head(id, 16).is_ok()))).unwrap_or(false)
            })
            .map(|(a, _)| a)
            .collect();
        bus.send(Msg::ArchivesOuvertes { base: ev, ouvertes });
    });
}

/// Vérifie à la demande le CRC-32 d'entrées d'archive : chaque contenu décodé est
/// relu et comparé à la somme que l'archive annonce. Les entrées altérées sont
/// marquées dans une nouvelle preuve ; l'ancienne n'est pas modifiée.
pub fn spawn_crc(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<(Key, u32)>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let size = |k: &Key| ev.volumes[k.0 as usize].data_len(k.1);
        let total: u64 = items.iter().map(|i| size(&i.0)).sum();
        let mut done = 0u64;
        let mut results: Vec<(Key, Option<bool>)> = Vec::new();
        for &(key, crc) in &items {
            if job.cancelled() {
                break;
            }
            let vol = &ev.volumes[key.0 as usize];
            job.set_item(place_of(vol, key.1));
            let verdict = catch_unwind(AssertUnwindSafe(|| container::verify_crc(vol, key.1, crc, &job.cancel))).unwrap_or(None);
            results.push((key, verdict));
            done += size(&key);
            job.set(done, total.max(1));
        }
        let bad: Vec<(usize, u32)> = results.iter().filter(|r| r.1 == Some(false)).map(|r| (r.0 .0 as usize, r.0 .1)).collect();
        let marked = if bad.is_empty() { None } else { container::flag_nodes(&ev, &bad, oexplore_engine::catalog::F_CRC_BAD).map(Arc::new) };
        bus.send(Msg::CrcDone { base: ev, ev: marked, results });
    });
}

/// Noms réservés par Windows, refusés même avec une extension (« CON.txt »).
const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Longueur maximale d'un nom exporté, en octets UTF-8 (255 au plus sur tous
/// les systèmes ; de la marge pour les préfixes « 1_ » des homonymes).
const NAME_MAX: usize = 200;

/// Nom de fichier sûr pour l'export, sur tous les systèmes : ni séparateur, ni
/// caractère interdit, ni nom réservé de Windows, ni point ou espace final
/// (que Windows retire), et pas plus de `NAME_MAX` octets (l'extension est gardée).
pub fn safe_name(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_control() || "/\\:*?\"<>|".contains(c) { '_' } else { c }).collect();
    let mut s = s.trim().trim_end_matches(['.', ' ']).to_string();
    if s.is_empty() || s == "." || s == ".." {
        s = "_".into();
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        s = format!("_{s}");
    }
    if s.len() > NAME_MAX {
        let ext = s.rfind('.').map(|i| s[i..].to_string()).filter(|e| e.len() <= 16).unwrap_or_default();
        let mut cut = NAME_MAX - ext.len();
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s = format!("{}{ext}", &s[..cut]);
    }
    s
}

/// Ce que l'export doit inscrire en tête de sa fiche : la preuve, et ce que la
/// session en a vérifié.
#[derive(Clone, Default)]
pub struct ExportContext {
    /// Empreintes de l'image calculées pendant la session, s'il y en a.
    pub image_hash: Option<Hashes>,
    /// Vérification propre au format faite pendant la session (AFF4), s'il y en a.
    pub integrity: Option<Vec<oexplore_engine::source::Check>>,
    /// Fuseau appliqué à la preuve et affichage des dates, pour le manifeste.
    pub horloge: crate::dates::Horloge,
}

/// Position du premier octet d'un fichier dans l'image, s'il est décrit par des extents.
pub fn image_offset(vol: &Volume, id: u32) -> Option<u64> {
    match &vol.node(id).data {
        DataLoc::Runs(r) => r.iter().find(|r| !r.sparse).map(|r| vol.offset + r.offset),
        _ => None,
    }
}

/// Dates d'un nœud pour un manifeste ou une liste : création, modification, accès, changement.
pub fn csv_dates(n: &oexplore_engine::catalog::Node, horloge: &crate::dates::Horloge) -> [String; 4] {
    let d = |s: Option<oexplore_engine::catalog::Stamp>| s.map(|s| horloge.full(s, n.precision, n.basis)).unwrap_or_default();
    [d(n.stamp(0)), d(n.stamp(1)), d(n.stamp(2)), d(n.changed())]
}

/// Le CSV d'un export de fichiers : les colonnes affichées dans l'onglet de la
/// sélection (`tab::tableau_export`), et, si `empreinte` (Réglages >
/// Paramètres > Export, oui par défaut), le SHA-256 de chaque copie en
/// dernière colonne.
#[derive(Clone, Default)]
pub struct Manifeste {
    pub tableau: crate::tab::TableauExport,
    pub empreinte: bool,
    /// Ce qui a été demandé, pour la fiche : sélection, disposition
    /// (`exporter::disposition`). Vide : rien à en dire.
    pub demande: Vec<String>,
}

/// Titre de la colonne ajoutée quand l'empreinte des copies est calculée.
pub fn colonne_empreinte() -> &'static str {
    tr!("SHA-256 du fichier exporté", "SHA-256 of the exported file")
}

/// Copie des éléments hors de l'image (`exporter::plan`), avec un CSV
/// (`Manifeste`) et une fiche d'export. Les dossiers du plan (arborescence)
/// sont créés d'abord, puis les fichiers copiés ; le CSV a une ligne par
/// élément, dans l'ordre du plan. Rien n'est jamais écrasé : ni un fichier
/// homonyme (préfixe « 1_ »), ni un CSV précédent (horodaté). Un fichier dont
/// des octets n'ont pas pu être lus est exporté et marqué incomplet. Les copies
/// incomplètes, les échecs et les copies renommées sont détaillés dans la
/// fiche. Le CSV est noté au journal de la session avec son empreinte.
#[allow(clippy::too_many_arguments)]
pub fn spawn_export(bus: Bus, job: Job, ev: Arc<Evidence>, plan: Vec<crate::exporter::AExporter>, dir: PathBuf, ctx: ExportContext, manifeste: Manifeste, title: &'static str) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        if !crate::garde::allow(&bus, &dir) {
            return;
        }
        let started = crate::journal::now_iso();
        let Manifeste { tableau, empreinte, demande } = manifeste;
        let mut header = tableau.titres.clone();
        if empreinte {
            header.push(colonne_empreinte().to_string());
        }
        let vide = vec![String::new(); tableau.titres.len()];
        let mut manifest = format!("{}{}", crate::csv::BOM, crate::csv::line(&header));
        let (mut ok, mut incomplete, mut failed) = (0usize, 0usize, 0usize);
        // Pour la fiche : (emplacement dans l'image, ce qu'il en est).
        let (mut incompletes, mut echecs, mut renommes): (Vec<String>, Vec<String>, Vec<String>) = (Vec::new(), Vec::new(), Vec::new());
        // Les dossiers d'abord (arborescence) : un fichier du plan ne peut ainsi
        // jamais prendre la place d'un dossier ; il serait renommé à sa copie.
        let mut dossiers_crees = 0usize;
        let mut dossiers_echoues: HashMap<Key, String> = HashMap::new();
        for d in plan.iter().filter(|d| d.dossier) {
            if job.cancelled() {
                break;
            }
            match std::fs::create_dir_all(hash::long_path(&d.dest)) {
                Ok(()) => dossiers_crees += 1,
                Err(e) => {
                    let place = place_of(&ev.volumes[d.key.0 as usize], d.key.1);
                    bus.send(Msg::Log(trf!("Export : dossier {} impossible à créer ({e}).", "Export: cannot create folder {} ({e}).", d.dest.display())));
                    echecs.push(trf!("{place} : dossier {} impossible à créer ({e})", "{place}: cannot create folder {} ({e})", d.dest.display()));
                    dossiers_echoues.insert(d.key, e.to_string());
                }
            }
        }
        let fichiers = plan.iter().filter(|d| !d.dossier).count();
        let mut n_fichier = 0usize;
        for entree in &plan {
            if job.cancelled() {
                break;
            }
            let (key, dest) = (&entree.key, &entree.dest);
            let mut row = tableau.lignes.get(key).cloned().unwrap_or_else(|| vide.clone());
            if entree.dossier {
                // Un dossier recréé : sa ligne, sans empreinte ; un échec y est dit.
                if empreinte {
                    row.push(dossiers_echoues.get(key).map_or(String::new(), |e| trf!("ÉCHEC : dossier impossible à créer ({e})", "FAILURE: cannot create folder ({e})")));
                }
                manifest.push_str(&crate::csv::line(&row));
                continue;
            }
            job.set(n_fichier as u64, fichiers as u64);
            n_fichier += 1;
            let vol = &ev.volumes[key.0 as usize];
            let place = place_of(vol, key.1);
            job.set_item(place.clone());
            if let Some(p) = dest.parent() {
                if let Err(e) = std::fs::create_dir_all(hash::long_path(p)) {
                    bus.send(Msg::Log(trf!("Export : dossier {} impossible à créer ({e}).", "Export: cannot create folder {} ({e}).", p.display())));
                    failed += 1;
                    echecs.push(trf!("{place} : dossier {} impossible à créer ({e})", "{place}: cannot create folder {} ({e})", p.display()));
                    if empreinte {
                        row.push(trf!("ÉCHEC : dossier impossible à créer ({e})", "FAILURE: cannot create folder ({e})"));
                    }
                    manifest.push_str(&crate::csv::line(&row));
                    continue;
                }
            }
            // Jamais d'écrasement : un homonyme reçoit un suffixe ; la création
            // elle-même refuse un fichier apparu entre-temps. Une copie qui échoue
            // en route ne laisse rien sur le disque (`export::export_unique_with`).
            let result = catch_unwind(AssertUnwindSafe(|| oexplore_engine::export::export_unique_with(vol, key.1, dest, empreinte)))
                .unwrap_or_else(|_| Err(std::io::Error::other(tr!("structure incohérente pendant la lecture", "inconsistent structure during reading"))))
                .map_err(|e| e.to_string());
            match result {
                Ok((target, h)) => {
                    ok += 1;
                    let rel = target.strip_prefix(&dir).unwrap_or(&target).display().to_string();
                    if !h.complete() {
                        incomplete += 1;
                        bus.send(Msg::Log(trf!(
                            "Export de {place} : INCOMPLET, {} octet(s) n'ont pas pu être lus (image tronquée ou contenu illisible) ; noté dans la fiche d'export.", "Export of {place}: INCOMPLETE, {} byte(s) could not be read (truncated image or unreadable content); noted in the export sheet.",
                            h.missing
                        )));
                        incompletes.push(trf!("{place} → {rel} : {} octet(s) non lus, remplacés par des zéros", "{place} → {rel}: {} byte(s) not read, replaced by zeros", h.missing));
                    }
                    if target.file_name() != dest.file_name() {
                        renommes.push(format!("{place} → {rel}"));
                    }
                    if empreinte {
                        row.push(if h.complete() { h.sha256.clone() } else { trf!("{} (incomplète)", "{} (incomplete)", h.sha256) });
                    }
                }
                Err(e) => {
                    failed += 1;
                    bus.send(Msg::Log(trf!("Export de {place} impossible : {e}", "Cannot export {place}: {e}")));
                    echecs.push(trf!("{place} : {e}", "{place}: {e}"));
                    // Au CSV aussi, quand il a sa colonne d'empreinte : l'échec reste lié au fichier.
                    if empreinte {
                        row.push(trf!("ÉCHEC : {e}", "FAILURE: {e}"));
                    }
                }
            }
            manifest.push_str(&crate::csv::line(&row));
        }
        let interrupted = job.cancelled();
        // CSV et fiche, horodatés : un export suivant dans le même dossier ne les écrase pas.
        let stamp = started.replace([':', ','], "").replace('-', "");
        let stamp = &stamp[..15.min(stamp.len())];
        let manifest_path = dir.join(format!("oexplore_export_{stamp}.csv"));
        let manifest_hash = hash::sha256_hex(manifest.as_bytes());
        let write = |path: &Path, text: &str| -> Result<(), String> {
            use std::io::Write;
            let mut f = hash::create_new(path).map_err(|e| trf!("{} : {e}", "{}: {e}", path.display()))?;
            f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| trf!("{} : {e}", "{}: {e}", path.display()))
        };
        let mut problems = Vec::new();
        if let Err(e) = write(&manifest_path, &manifest) {
            problems.push(trf!("CSV non écrit ({e})", "CSV not written ({e})"));
        }
        let mut info = trf!(
            "Export OExplore\r\n\r\nVersion d'OExplore : {}\r\nDébut : {started}\r\nFin : {}\r\n\r\n\
             Preuve : {}\r\nFormat : {}\r\n{} : {} octets\r\n", "OExplore export\r\n\r\nOExplore version: {}\r\nStart: {started}\r\nEnd: {}\r\n\r\nEvidence: {}\r\nFormat: {}\r\n{}: {} bytes\r\n",
            crate::journal::version(),
            crate::journal::now_iso(),
            ev.path.display(),
            ev.format.label(),
            crate::support::taille(&ev).0,
            crate::support::taille(&ev).1
        );
        for h in &ev.stored_hashes {
            info.push_str(&trf!("Empreinte stockée {} : {}\r\n", "Stored hash {}: {}\r\n", h.algorithm, h.hex));
        }
        if let Some(h) = &ctx.image_hash {
            info.push_str(&trf!("{} : MD5 {} · SHA-1 {} · SHA-256 {}{}\r\n", "{}: MD5 {} · SHA-1 {} · SHA-256 {}{}\r\n", crate::support::quoi(Some(&ev)).empreintes_calculees(), h.md5, h.sha1, h.sha256, if h.complete() { "" } else { tr!(" (INCOMPLÈTES)", " (INCOMPLETE)") }));
        }
        if let Some(checks) = &ctx.integrity {
            info.push_str(&trf!("Vérification d'intégrité du format : {}\r\n", "Format integrity verification: {}\r\n", crate::report::integrity_summary(checks)));
            for c in checks.iter().filter(|c| c.outcome != oexplore_engine::source::Outcome::Conforme) {
                info.push_str(&format!("  {}\r\n", c.line()));
            }
        }
        if !demande.is_empty() {
            info.push_str("\r\n");
            for l in &demande {
                info.push_str(&format!("{l}\r\n"));
            }
        }
        if plan.iter().any(|d| d.dossier) {
            info.push_str(&trf!("{}Dossiers recréés : {dossiers_crees}\r\n", "{}Recreated folders: {dossiers_crees}\r\n", if demande.is_empty() { "\r\n" } else { "" }));
        }
        info.push_str(&trf!(
            "\r\nFichiers exportés : {ok}, dont {incomplete} incomplet(s) ; échecs : {failed}{}\r\nCSV : {} \r\nSHA-256 du CSV : {manifest_hash}\r\n\
             Colonnes du CSV (celles affichées dans l'onglet) : {}\r\nEmpreinte des fichiers exportés : {}\r\nDates : {}\r\n", "\r\nExported files: {ok}, of which {incomplete} incomplete; failures: {failed}{}\r\nCSV: {} \r\nSHA-256 of the CSV: {manifest_hash}\r\nCSV columns (those shown in the tab): {}\r\nHash of the exported files: {}\r\nDates: {}\r\n",
            if interrupted { tr!(" ; export interrompu à la demande", "; export interrupted on request") } else { "" },
            manifest_path.file_name().unwrap_or_default().to_string_lossy(),
            if tableau.titres.is_empty() { tr!("(aucune)", "(none)").to_string() } else { tableau.titres.join(tr!(" ; ", "; ")) },
            if empreinte { trf!("SHA-256 de chaque copie, colonne « {COLONNE_EMPREINTE} »", "SHA-256 of each copy, column “{COLONNE_EMPREINTE}”", COLONNE_EMPREINTE = colonne_empreinte()) } else { tr!("non calculée (Réglages > Paramètres > Export)", "not computed (Settings > Preferences > Export)").to_string() },
            ctx.horloge.resume()
        ));
        for (titre, liste) in [(tr!("Copies incomplètes", "Incomplete copies"), &incompletes), (tr!("Échecs", "Failures"), &echecs), (tr!("Copies renommées (un fichier du même nom existait déjà)", "Renamed copies (a file with the same name already existed)"), &renommes)] {
            if !liste.is_empty() {
                info.push_str(&trf!("\r\n{titre} ({}) :\r\n", "\r\n{titre} ({}):\r\n", liste.len()));
                for l in liste {
                    info.push_str(&format!("  {l}\r\n"));
                }
            }
        }
        let info_path = dir.join(format!("oexplore_export_{stamp}.txt"));
        if let Err(e) = write(&info_path, &info) {
            problems.push(trf!("fiche d'export non écrite ({e})", "export sheet not written ({e})"));
        }
        let mut message = trf!(
            "{title} : {ok} fichier(s){} vers {}{}{}, CSV {} (SHA-256 {manifest_hash}).", "{title}: {ok} file(s){} to {}{}{}, CSV {} (SHA-256 {manifest_hash}).",
            if dossiers_crees > 0 { trf!(" et {dossiers_crees} dossier(s) recréé(s)", " and {dossiers_crees} folder(s) recreated") } else { String::new() },
            dir.display(),
            if incomplete > 0 { trf!(", dont {incomplete} INCOMPLET(S)", ", of which {incomplete} INCOMPLETE") } else { String::new() },
            if failed > 0 { trf!(", {failed} échec(s)", ", {failed} failure(s)") } else { String::new() },
            manifest_path.file_name().unwrap_or_default().to_string_lossy()
        );
        if interrupted {
            message.push_str(tr!(" Export interrompu à la demande.", " Export interrupted on request."));
        }
        if !problems.is_empty() {
            message.push_str(&trf!(" ATTENTION : {}.", " WARNING: {}.", problems.join(tr!(" ; ", "; "))));
        }
        bus.send(Msg::Notice(message));
    });
}

pub fn spawn_image_hash(bus: Bus, job: Job, ev: Arc<Evidence>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let ctx = bus.ctx.clone();
        // Vérification propre au format d'abord (AFF4) : elle ne relit que ce que
        // le conteneur stocke, et reste possible quand le disque reconstitué est
        // démesuré (image creuse de plusieurs exaoctets).
        if let Some(v) = ev.verifier.clone() {
            let j = job.clone();
            let c = ctx.clone();
            let r = catch_unwind(AssertUnwindSafe(|| {
                v.verify(&job.cancel, &move |done, total| {
                    j.set(done, total);
                    if done % (64 << 20) == 0 {
                        c.request_repaint();
                    }
                })
            }));
            match r {
                Ok(Ok(Some(checks))) => bus.send(Msg::Integrity(checks)),
                Ok(Ok(None)) => {
                    bus.send(Msg::Log(tr!("Vérification d'intégrité annulée.", "Integrity verification canceled.").into()));
                    return;
                }
                Ok(Err(e)) => bus.send(Msg::Log(trf!("Vérification d'intégrité : erreur de lecture ({e}).", "Integrity verification: read error ({e})."))),
                Err(_) => bus.send(Msg::Log(tr!("Vérification d'intégrité : interrompue par une erreur inattendue.", "Integrity verification: interrupted by an unexpected error.").into())),
            }
        }
        if !ev.has_raw_image() {
            return;
        }
        let j = job.clone();
        let r = catch_unwind(AssertUnwindSafe(|| {
            hash::hash_source(ev.source.as_ref(), &job.cancel, &move |done, total| {
                j.set(done, total);
                if done % (64 << 20) == 0 {
                    ctx.request_repaint();
                }
            })
        }));
        match r {
            Ok(Ok(Some(h))) => bus.send(Msg::ImageHash(h)),
            Ok(Ok(None)) => bus.send(Msg::Log(tr!("Calcul des empreintes de l'image annulé.", "Image hash computation canceled.").into())),
            Ok(Err(e)) => bus.send(Msg::Log(trf!("Empreintes de l'image : erreur de lecture ({e}) ; aucune empreinte n'est donnée.", "Image hashes: read error ({e}); no hash is given."))),
            Err(_) => bus.send(Msg::Log(tr!("Empreintes de l'image : interrompues par une erreur inattendue.", "Image hashes: interrupted by an unexpected error.").into())),
        }
    });
}

/// Calcule MD5, SHA-1 et SHA-256 des fichiers demandés. Les fichiers illisibles
/// et les empreintes incomplètes sont comptés et dits au journal.
pub fn spawn_hashes(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<Key>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let size = |k: &Key| ev.volumes[k.0 as usize].data_len(k.1);
        let total: u64 = items.iter().map(size).sum();
        // Octets déjà hachés, tous fils confondus : la barre avance avec eux.
        let done = AtomicU64::new(0);
        let (failures, incomplete): (std::sync::Mutex<Vec<String>>, std::sync::Mutex<Vec<String>>) = Default::default();
        let push = |list: &std::sync::Mutex<Vec<String>>, s: String| list.lock().unwrap_or_else(|e| e.into_inner()).push(s);
        in_parallel(
            &job,
            &items,
            usize::MAX,
            200,
            |_, key| {
                let vol = &ev.volumes[key.0 as usize];
                let j = job.clone();
                let base = &done;
                let r = catch_unwind(AssertUnwindSafe(|| hash::hash_node(vol, key.1, &job.cancel, &move |d, _| j.set(base.load(Ordering::Relaxed) + d, total))));
                let out = match r {
                    Ok(Ok(Some(h))) => {
                        if !h.complete() {
                            push(&incomplete, place_of(vol, key.1));
                        }
                        Some((*key, h))
                    }
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        push(&failures, format!("{} ({e})", place_of(vol, key.1)));
                        None
                    }
                    Err(_) => {
                        push(&failures, trf!("{} (structure incohérente)", "{} (inconsistent structure)", place_of(vol, key.1)));
                        None
                    }
                };
                let n = done.fetch_add(size(key), Ordering::Relaxed) + size(key);
                job.set(n, total.max(1));
                out
            },
            |batch| bus.send(Msg::FileHashes(batch)),
        );
        let mut failures = failures.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut incomplete = incomplete.into_inner().unwrap_or_else(|e| e.into_inner());
        failures.sort();
        incomplete.sort();
        report_problems(&bus, tr!("Empreintes", "Hashes"), tr!("fichier(s) illisible(s), sans empreinte", "unreadable file(s), without hash"), &failures);
        report_problems(&bus, tr!("Empreintes", "Hashes"), tr!("empreinte(s) INCOMPLÈTE(S) : des octets n'ont pas pu être lus (image tronquée ?)", "INCOMPLETE hash(es): bytes could not be read (truncated image?)"), &incomplete);
    });
}

/// Dit au journal les éléments qu'un traitement n'a pas pu traiter (30 au plus, puis le compte).
fn report_problems(bus: &Bus, what: &str, label: &str, list: &[String]) {
    if list.is_empty() {
        return;
    }
    bus.send(Msg::Log(trf!("{what} : {} {label}.", "{what}: {} {label}.", list.len())));
    for p in list.iter().take(30) {
        bus.send(Msg::Log(format!("  {p}")));
    }
    if list.len() > 30 {
        bus.send(Msg::Log(trf!("  … et {} autre(s).", "  … and {} other(s).", list.len() - 30)));
    }
}

/// Ce que l'indexation du contenu doit traiter.
pub struct IndexWork {
    /// Fichiers, avec ce qui est déjà connu d'eux.
    pub items: Vec<crate::contenu::AIndexer>,
    pub opts: oexplore_engine::texte::Options,
    /// Index auquel ajouter : ses documents restent, et un fichier au même
    /// contenu qu'un fichier déjà indexé reçoit les mêmes documents. `None` : un nouvel index.
    pub base: Option<Arc<oexplore_engine::index::Index>>,
    /// Dossier de travail de la session, où les segments sont écrits.
    pub travail: PathBuf,
}

/// Ce que l'indexation a fait jusqu'ici, pour le bilan.
#[derive(Default)]
struct Bilan {
    indexes: usize,
    sans_texte: usize,
    doublons: usize,
    ecartes: BTreeMap<String, usize>,
    echecs: Vec<String>,
    mots: u64,
    docs: u64,
    segments: usize,
    octets: u64,
}

/// Documents en cours de rangement, partagés par les fils de l'indexation.
struct Collecte {
    ecrivain: oexplore_engine::index::Ecrivain,
    /// Couverture de chaque contenu déjà pris, par empreinte : un doublon la reçoit.
    connus: HashMap<[u8; 32], crate::contenu::Couverture>,
    /// Doublons d'un contenu pas encore fini : (fichier, documents de son slack).
    attente: HashMap<[u8; 32], Vec<(Key, Vec<u32>)>>,
    /// Couvertures à envoyer avec le prochain segment.
    prets: Vec<(Key, crate::contenu::Couverture)>,
    bilan: Bilan,
    erreur: Option<String>,
}

impl Collecte {
    /// Écrit le segment en cours (s'il a des documents) et envoie ce qui est prêt.
    fn vider(&mut self, travail: &Path, bus: &Bus, job: &Job) {
        let segment = if self.ecrivain.vide() {
            None
        } else {
            let suivant = self.ecrivain.suivant();
            let w = std::mem::replace(&mut self.ecrivain, oexplore_engine::index::Ecrivain::new(suivant));
            match w.ecrire(travail) {
                Ok((seg, sha)) => {
                    self.bilan.segments += 1;
                    self.bilan.octets += seg.octets;
                    Some((Arc::new(seg), sha))
                }
                Err(e) => {
                    // Les documents de ce segment sont perdus : leurs fichiers seront repris à la prochaine indexation.
                    self.erreur = Some(trf!("segment d'index non écrit dans {} ({e})", "index segment not written in {} ({e})", travail.display()));
                    self.prets.clear();
                    job.cancel.store(true, Ordering::Relaxed);
                    return;
                }
            }
        };
        let cover = std::mem::take(&mut self.prets);
        if segment.is_some() || !cover.is_empty() {
            bus.send(Msg::Indexed { job: job.id, segment, cover });
        }
    }
}

/// Indexation du contenu : le texte de chaque fichier est extrait
/// (`oexplore_engine::texte`, et `contenu::Extracteurs` pour les PDF et les
/// courriels), découpé en mots et rangé dans des segments d'index écrits dans
/// le dossier de travail de la session, par paquets bornés en mémoire. Chaque
/// segment écrit part aussitôt, avec la couverture des fichiers dont il porte
/// les documents : la recherche dans le contenu voit l'index grandir. Un
/// fichier dont le contenu a déjà été pris (même SHA-256) reçoit les mêmes
/// documents, sans être relu. La preuve est lue, jamais modifiée.
pub fn spawn_index(bus: Bus, job: Job, ev: Arc<Evidence>, w: IndexWork) {
    treatment(move || {
        use oexplore_engine::texte::{self, Etat, Issue};
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        if !crate::garde::allow(&bus, &w.travail) {
            return;
        }
        // Mémoire des segments en cours : le quart du maximum réglé, entre 16 et 256 Mio.
        let budget = oexplore_engine::limits::memory_limit().map_or(128 << 20, |l| (l / 4).clamp(16 << 20, 256 << 20) as usize);
        let base_docs = w.base.as_ref().map_or(0, |b| b.documents());
        let mut connus: HashMap<[u8; 32], crate::contenu::Couverture> = HashMap::new();
        if let Some(b) = &w.base {
            for (d, docs) in b.par_source() {
                connus.insert(d, crate::contenu::Couverture { etat: Etat::Indexe, docs });
            }
        }
        let reserves: std::sync::Mutex<HashSet<[u8; 32]>> = std::sync::Mutex::new(connus.keys().copied().collect());
        let collecte = std::sync::Mutex::new(Collecte {
            ecrivain: oexplore_engine::index::Ecrivain::new(base_docs),
            connus,
            attente: HashMap::new(),
            prets: Vec::new(),
            bilan: Bilan::default(),
            erreur: None,
        });
        let lock = || collecte.lock().unwrap_or_else(|e| e.into_inner());
        let size = |k: &Key| ev.volumes[k.0 as usize].data_len(k.1);
        let total: u64 = w.items.iter().map(|i| size(&i.0)).sum();
        let done = AtomicU64::new(0);
        // Un document : découpé en mots ici, puis rangé sous verrou.
        let ranger = |partie: String, texte: String| -> Option<(u32, u64)> {
            if texte.trim().is_empty() {
                return None;
            }
            let p = oexplore_engine::index::Prepare::new(partie, [0; 32], texte);
            let mots = p.mots;
            let mut c = lock();
            if c.erreur.is_some() {
                return None;
            }
            let id = c.ecrivain.ajouter(p);
            c.bilan.docs += 1;
            c.bilan.mots += mots;
            if c.ecrivain.memoire() > budget {
                c.vider(&w.travail, &bus, &job);
            }
            Some((id, mots))
        };
        in_parallel(
            &job,
            &w.items,
            usize::MAX,
            usize::MAX,
            |i, &(key, ident, chiffre, sha)| {
                let vol = &ev.volumes[key.0 as usize];
                if i % 16 == 0 {
                    job.set_item(place_of(vol, key.1));
                }
                let ident = ident.unwrap_or_else(|| catch_unwind(AssertUnwindSafe(|| identify(&ev, key))).unwrap_or_default());
                let (mut docs, mut mots) = (Vec::new(), 0u64);
                let reserver = |d: &[u8; 32]| reserves.lock().unwrap_or_else(|e| e.into_inner()).insert(*d);
                let issue = catch_unwind(AssertUnwindSafe(|| {
                    texte::extraire(vol, key.1, &ident, chiffre, sha, &w.opts, &crate::contenu::Extracteurs, &reserver, &job.cancel, &mut |partie, t| {
                        if let Some((id, n)) = ranger(partie, t) {
                            docs.push(id);
                            mots += n;
                        }
                    })
                }))
                .unwrap_or_else(|_| Issue::Etat(Etat::Echec(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into())));
                let mut slack = Vec::new();
                if w.opts.slack && !job.cancelled() {
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        texte::slack(vol, key.1, &w.opts, &job.cancel, &mut |partie, t| {
                            if let Some((id, _)) = ranger(partie, t) {
                                slack.push(id);
                            }
                        })
                    }));
                }
                let avec_slack = |mut d: Vec<u32>, s: &[u32]| {
                    d.extend_from_slice(s);
                    d
                };
                let mut c = lock();
                match issue {
                    Issue::Fait { source, erreur } => {
                        let etat = match erreur {
                            Some(e) => {
                                c.bilan.echecs.push(format!("{} ({e})", place_of(vol, key.1)));
                                Etat::Echec(e)
                            }
                            None if mots > 0 => {
                                c.bilan.indexes += 1;
                                Etat::Indexe
                            }
                            None => {
                                c.bilan.sans_texte += 1;
                                Etat::SansTexte(tr!("aucun mot lisible (document vide, PDF numérisé sans couche de texte…)", "no readable word (empty document, scanned PDF without a text layer…)").into())
                            }
                        };
                        let cov = crate::contenu::Couverture { etat, docs: docs.clone() };
                        if source != [0; 32] {
                            c.ecrivain.fixer_source(&docs, source);
                            c.connus.insert(source, cov.clone());
                            // Doublons arrivés avant lui : ils reçoivent ses documents.
                            for (k, s) in c.attente.remove(&source).unwrap_or_default() {
                                let d = crate::contenu::Couverture { etat: cov.etat.clone(), docs: avec_slack(cov.docs.clone(), &s) };
                                c.prets.push((k, d));
                            }
                        }
                        c.prets.push((key, crate::contenu::Couverture { etat: cov.etat, docs: avec_slack(docs, &slack) }));
                    }
                    Issue::Doublon(source) => {
                        c.bilan.doublons += 1;
                        match c.connus.get(&source).cloned() {
                            Some(cov) => c.prets.push((key, crate::contenu::Couverture { etat: cov.etat, docs: avec_slack(cov.docs, &slack) })),
                            None => c.attente.entry(source).or_default().push((key, slack)),
                        }
                    }
                    Issue::Etat(e) => {
                        match &e {
                            Etat::Ecarte(r) => *c.bilan.ecartes.entry(r.split(" : ").next().unwrap_or(r).to_string()).or_default() += 1,
                            Etat::SansTexte(_) => c.bilan.sans_texte += 1,
                            Etat::Echec(r) => c.bilan.echecs.push(format!("{} ({r})", place_of(vol, key.1))),
                            Etat::Indexe => c.bilan.indexes += 1,
                        }
                        c.prets.push((key, crate::contenu::Couverture { etat: e, docs: avec_slack(docs, &slack) }));
                    }
                }
                drop(c);
                let n = done.fetch_add(size(&key), Ordering::Relaxed) + size(&key);
                job.set(n, total.max(1));
                None::<()>
            },
            |_| {},
        );
        let mut c = lock();
        c.vider(&w.travail, &bus, &job);
        let Collecte { bilan, erreur, attente, .. } = &mut *c;
        let state = if job.cancelled() { tr!("arrêtée (à la demande, ou faute de mémoire)", "stopped (on request, or for lack of memory)") } else { tr!("terminée", "finished") };
        let mut ecartes: Vec<(String, usize)> = bilan.ecartes.iter().map(|(k, v)| (k.clone(), *v)).collect();
        ecartes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let n_ecartes: usize = ecartes.iter().map(|e| e.1).sum();
        let detail = if ecartes.is_empty() { String::new() } else { format!(" ({})", ecartes.iter().map(|(k, v)| trf!("{k} : {v}", "{k}: {v}")).collect::<Vec<_>>().join(tr!(" ; ", "; "))) };
        let restes: usize = attente.values().map(Vec::len).sum();
        bus.send(Msg::Notice(trf!(
            "Indexation du contenu {state} : {} fichier(s) examiné(s) ; {} indexé(s), dont {} au contenu identique à un fichier déjà indexé ; {} sans texte ; {n_ecartes} écarté(s){detail} ; {} en échec. \
             {} document(s), {} mot(s) ; {} segment(s) écrit(s) ({}) dans le dossier de travail de la session, rangés avec l'affaire à son enregistrement.{}", "Content indexing {state}: {} file(s) examined; {} indexed, of which {} with content identical to a file already indexed; {} without text; {n_ecartes} set aside{detail}; {} failed. {} document(s), {} word(s); {} segment(s) written ({}) in the session's working folder, stored with the case when it is saved.{}",
            w.items.len(),
            bilan.indexes + bilan.doublons,
            bilan.doublons,
            bilan.sans_texte,
            bilan.echecs.len(),
            bilan.docs,
            bilan.mots,
            bilan.segments,
            oexplore_engine::catalog::fmt_size(bilan.octets),
            if restes > 0 { trf!(" {restes} doublon(s) d'un fichier interrompu en route : non couverts, repris à la prochaine indexation.", " {restes} duplicate(s) of a file interrupted midway: not covered, resumed at the next indexing.") } else { String::new() }
        )));
        if let Some(e) = erreur {
            bus.send(Msg::Log(trf!("ATTENTION : indexation du contenu interrompue : {e}. Ce qui était déjà écrit reste dans l'index.", "WARNING: content indexing interrupted: {e}. What was already written remains in the index.")));
        }
        let mut echecs = std::mem::take(&mut bilan.echecs);
        echecs.sort();
        report_problems(&bus, tr!("Indexation du contenu", "Content indexing"), tr!("fichier(s) en échec (lecture ou décodage impossible)", "file(s) failed (cannot read or decode)"), &echecs);
    });
}

/// Forme d'une liste exportée.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ListingKind {
    /// Un élément par ligne, avec les colonnes affichées dans l'onglet.
    Csv,
    /// Format bodyfile de The Sleuth Kit, à passer à mactime.
    Bodyfile,
}

/// Ce que la session sait des éléments, au moment de l'export.
#[derive(Default)]
pub struct ListingContext {
    /// CSV : les colonnes affichées dans l'onglet de la sélection, et ce qu'il
    /// faut pour en écrire les cellules (`tab::ColonnesExport`).
    pub colonnes: crate::tab::ColonnesExport,
    /// CSV : SHA-256 de chaque fichier, calculé pendant l'écriture de la liste
    /// sur ses octets dans la preuve, en dernière colonne (Réglages >
    /// Paramètres > Export, oui par défaut).
    pub empreinte: bool,
    /// Bodyfile : les empreintes déjà calculées (MD5).
    pub hashes: std::collections::HashMap<Key, Hashes>,
    /// Fuseau appliqué à la preuve et affichage des dates.
    pub horloge: crate::dates::Horloge,
}

/// Titre de la colonne ajoutée à la liste des éléments sélectionnés quand
/// l'empreinte est demandée.
pub fn colonne_empreinte_liste() -> &'static str {
    tr!("SHA-256 calculé à l'export", "SHA-256 computed at export")
}

/// Écrit la liste des éléments, en flux (une sélection peut compter des
/// millions d'éléments), et consigne au journal son empreinte. En CSV : les
/// colonnes affichées dans l'onglet, et rien d'autre, sauf le SHA-256 de
/// chaque fichier en dernière colonne si `ctx.empreinte`.
pub fn spawn_listing(bus: Bus, job: Job, ev: Arc<Evidence>, items: Vec<Key>, path: PathBuf, kind: ListingKind, ctx: ListingContext) {
    treatment(move || {
        use std::io::Write;
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        if !crate::garde::allow(&bus, &path) {
            return;
        }
        // Dates à l'heure locale du poste d'origine, sans fuseau appliqué (FAT, ZIP…) :
        // écrites 0 dans un bodyfile (qui ne connaît que l'UTC). Comptées pour le dire.
        let local_unknown = std::cell::Cell::new(0usize);
        // MD5 calculés sur un contenu incomplet : écrits 0 dans un bodyfile, qui n'a pas de place pour le dire.
        let mut md5_incomplets = 0usize;
        // Empreintes de la liste : (incomplètes, illisibles), pour le bilan.
        let mut incompletes: Vec<String> = Vec::new();
        let mut illisibles: Vec<String> = Vec::new();
        let result = (|| -> std::io::Result<(usize, String)> {
            // Écrite à côté, puis mise à sa place : un fichier déjà là n'est ni vidé ni modifié.
            let file = Ecriture::new(&path)?;
            let mut out = HashingWriter::new(std::io::BufWriter::new(file));
            let mut rows = 0usize;
            match kind {
                ListingKind::Csv => {
                    let mut titres = ctx.colonnes.titres.clone();
                    if ctx.empreinte {
                        titres.push(colonne_empreinte_liste().to_string());
                    }
                    out.write_all(crate::csv::BOM.as_bytes())?;
                    out.write_all(crate::csv::line(&titres).as_bytes())?;
                    // Avec l'empreinte, la barre avance avec les octets lus.
                    let total: u64 = if ctx.empreinte { items.iter().map(|k| ev.volumes[k.0 as usize].data_len(k.1)).sum() } else { 0 };
                    let mut lus = 0u64;
                    for (i, k) in items.iter().enumerate() {
                        if job.cancelled() {
                            break;
                        }
                        if !ctx.empreinte && i % 4096 == 0 {
                            job.set(i as u64, items.len() as u64);
                        }
                        let Some(mut row) = ctx.colonnes.ligne(&ev, *k) else { continue };
                        if ctx.empreinte {
                            let vol = &ev.volumes[k.0 as usize];
                            job.set_item(place_of(vol, k.1));
                            let cellule = if vol.node(k.1).is_dir {
                                String::new()
                            } else {
                                let j = job.clone();
                                let fait = catch_unwind(AssertUnwindSafe(|| hash::hash_node(vol, k.1, &job.cancel, &move |d, _| j.set(lus + d, total.max(1)))))
                                    .unwrap_or_else(|_| Err(std::io::Error::other(tr!("structure incohérente pendant la lecture", "inconsistent structure during reading"))));
                                match fait {
                                    // Interrompue pendant la lecture : la ligne n'est pas écrite.
                                    Ok(None) => break,
                                    Ok(Some(h)) if h.complete() => h.sha256,
                                    Ok(Some(h)) => {
                                        incompletes.push(trf!("{} : {} octet(s) non lus", "{}: {} byte(s) not read", place_of(vol, k.1), h.missing));
                                        trf!("{} (incomplète)", "{} (incomplete)", h.sha256)
                                    }
                                    Err(e) => {
                                        illisibles.push(format!("{} ({e})", place_of(vol, k.1)));
                                        trf!("ÉCHEC : {e}", "FAILURE: {e}")
                                    }
                                }
                            };
                            lus += vol.data_len(k.1);
                            job.set(lus, total.max(1));
                            row.push(cellule);
                        }
                        out.write_all(crate::csv::line(&row).as_bytes())?;
                        rows += 1;
                    }
                }
                ListingKind::Bodyfile => {
                    // MD5|nom|inode|mode|UID|GID|taille|atime|mtime|ctime|crtime, secondes Unix UTC,
                    // quel que soit l'affichage choisi. Une date locale sans fuseau appliqué n'est pas
                    // un instant UTC : mactime l'afficherait comme tel. Elle est écrite 0 (« pas de date »), et comptée.
                    let secs = |n: &oexplore_engine::catalog::Node, s: Option<oexplore_engine::catalog::Stamp>| match s {
                        None => "0".to_string(),
                        Some(s) => match ctx.horloge.to_utc(s.secs, n.basis) {
                            (t, true) => t.to_string(),
                            (_, false) => {
                                local_unknown.set(local_unknown.get() + 1);
                                "0".to_string()
                            }
                        },
                    };
                    for (i, k) in items.iter().enumerate() {
                        if job.cancelled() {
                            break;
                        }
                        if i % 4096 == 0 {
                            job.set(i as u64, items.len() as u64);
                        }
                        let vol = &ev.volumes[k.0 as usize];
                        let n = vol.node(k.1);
                        let name = format!("{}{}{}", vol.short_place(), vol.catalog.path(k.1), if n.is_deleted() { " (deleted)" } else { "" }).replace(['|', '\n', '\r'], "_");
                        // Un MD5 d'octets manquants n'est pas celui du fichier : il ne se compare à rien.
                        let md5 = match ctx.hashes.get(k) {
                            Some(h) if h.complete() => h.md5.clone(),
                            Some(_) => {
                                md5_incomplets += 1;
                                "0".to_string()
                            }
                            None => "0".to_string(),
                        };
                        let mode = if n.is_dir { "d/drwxrwxrwx" } else { "r/rrwxrwxrwx" };
                        writeln!(out, "{md5}|{name}|{}|{mode}|0|0|{}|{}|{}|{}|{}", n.fs_ref, n.size, secs(n, n.stamp(2)), secs(n, n.stamp(1)), secs(n, n.changed()), secs(n, n.stamp(0)))?;
                        rows += 1;
                    }
                }
            }
            out.flush()?;
            let (buffered, sha) = out.into_parts();
            buffered.into_inner().map_err(|e| e.into_error())?.terminer()?;
            Ok((rows, sha))
        })();
        match result {
            Ok((rows, sha)) => {
                let empreintes = match (kind, ctx.empreinte) {
                    (ListingKind::Csv, true) => {
                        let mut e = trf!(", avec le SHA-256 de chaque fichier en colonne « {COLONNE_EMPREINTE_LISTE} »", ", with the SHA-256 of each file in column “{COLONNE_EMPREINTE_LISTE}”", COLONNE_EMPREINTE_LISTE = colonne_empreinte_liste());
                        if !incompletes.is_empty() {
                            e.push_str(&trf!(", dont {} INCOMPLÈTE(S)", ", of which {} INCOMPLETE", incompletes.len()));
                        }
                        if !illisibles.is_empty() {
                            e.push_str(&trf!(", {} fichier(s) illisible(s) (« ÉCHEC »)", ", {} unreadable file(s) (“FAILURE”)", illisibles.len()));
                        }
                        e
                    }
                    _ => String::new(),
                };
                bus.send(Msg::Notice(trf!(
                    "{} écrite : {rows} ligne(s) dans {} (SHA-256 {sha}){empreintes}{}.", "{} written: {rows} row(s) in {} (SHA-256 {sha}){empreintes}{}.",
                    match kind {
                        ListingKind::Csv => tr!("Liste des éléments sélectionnés", "List of selected items"),
                        ListingKind::Bodyfile => tr!("Liste des éléments sélectionnés (bodyfile)", "List of selected items (bodyfile)"),
                    },
                    path.display(),
                    if job.cancelled() { tr!(" — interrompue à la demande, donc incomplète", " — interrupted on request, hence incomplete") } else { "" }
                )));
                report_problems(&bus, tr!("Liste des éléments sélectionnés", "List of selected items"), tr!("empreinte(s) INCOMPLÈTE(S) : des octets n'ont pas pu être lus (image tronquée ?)", "INCOMPLETE hash(es): bytes could not be read (truncated image?)"), &incompletes);
                report_problems(&bus, tr!("Liste des éléments sélectionnés", "List of selected items"), tr!("fichier(s) illisible(s), sans empreinte", "unreadable file(s), without hash"), &illisibles);
                if md5_incomplets > 0 {
                    bus.send(Msg::Log(trf!(
                        "ATTENTION : {md5_incomplets} MD5 incomplet(s), calculé(s) alors que des octets n'ont pas pu être lus, écrit(s) 0 dans le bodyfile : ce format ne permet pas de dire qu'une empreinte est incomplète.", "WARNING: {md5_incomplets} incomplete MD5(s), computed while bytes could not be read, written 0 in the bodyfile: this format does not allow to say that a hash is incomplete."
                    )));
                }
                let n = local_unknown.get();
                if kind == ListingKind::Bodyfile && n > 0 {
                    bus.send(Msg::Log(trf!(
                        "ATTENTION : {n} date(s) à l'heure locale du poste d'origine (FAT, ZIP…), sans fuseau connu, écrite(s) 0 dans le bodyfile, \
                         qui ne connaît que l'UTC (mactime les aurait montrées comme de l'UTC). Ces formats n'enregistrent pas de fuseau : \
                         elles ne sont pas converties, même quand un fuseau est appliqué à la preuve.", "WARNING: {n} date(s) in the local time of the original computer (FAT, ZIP…), without a known time zone, written 0 in the bodyfile, which only knows UTC (mactime would have shown them as UTC). These formats do not record a time zone: they are not converted, even when a time zone is applied to the evidence."
                    )));
                }
            }
            Err(e) => bus.send(Msg::Log(trf!("ATTENTION : liste non écrite dans {} ({e}).", "WARNING: list not written in {} ({e}).", path.display()))),
        }
    });
}

/// Hachage SHA-256 de ce qui est écrit, pour consigner l'empreinte d'un export au journal.
pub(crate) struct HashingWriter<W: std::io::Write> {
    inner: W,
    digest: oexplore_engine::hash::Sha256Stream,
}

impl<W: std::io::Write> HashingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        HashingWriter { inner, digest: oexplore_engine::hash::Sha256Stream::new() }
    }
    /// L'écrivain d'origine et le SHA-256 de tout ce qui y a été écrit.
    pub(crate) fn into_parts(self) -> (W, String) {
        (self.inner, self.digest.finish())
    }
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Enregistre l'affaire : construite et écrite hors de l'interface. Le fichier
/// est d'abord écrit à côté, puis renommé : une affaire précédente au même
/// endroit reste intacte si l'écriture échoue ou est arrêtée.
pub fn spawn_save_affaire(bus: Bus, job: Job, snapshot: crate::affaire::Snapshot, path: PathBuf) {
    treatment(move || {
        use std::io::Write;
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        if !crate::garde::allow(&bus, &path) {
            return;
        }
        job.set(0, 3);
        let Some(mut affaire) = catch_unwind(AssertUnwindSafe(|| crate::affaire::build(&snapshot, &job.cancel))).unwrap_or(None) else {
            if !job.cancelled() {
                bus.send(Msg::Log(tr!("ATTENTION : affaire non enregistrée, sa construction a été interrompue par une erreur inattendue.", "WARNING: case not saved, its construction was interrupted by an unexpected error.").into()));
            } else {
                bus.send(Msg::Log(tr!("Enregistrement de l'affaire arrêté à la demande : rien n'a été écrit.", "Case save stopped on request: nothing was written.").into()));
            }
            return;
        };
        let evidence = snapshot.ev.path.clone();
        // Le contenu indexé, rangé à côté de l'affaire avant elle : l'affaire
        // n'est écrite qu'une fois son index en place, et en garde l'empreinte.
        if let Some((index, shas)) = &snapshot.index {
            let dossier = crate::contenu::dossier_de(&path);
            let nom = dossier.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let range = if crate::garde::allow(&bus, &dossier) {
                catch_unwind(AssertUnwindSafe(|| index.ranger(&dossier, shas, &job.cancel))).unwrap_or_else(|_| Err(tr!("erreur inattendue", "unexpected error").into()))
            } else {
                Err(tr!("destination refusée par la garde du support examiné", "destination refused by the examined medium's guard").into())
            };
            match range {
                Ok(sha) => {
                    affaire.contenu_indexe = Some(crate::affaire::IndexRange { dossier: nom, manifeste_sha256: sha.clone(), documents: index.documents(), segments: index.segments.len(), octets: index.octets() });
                    bus.send(Msg::Log(trf!(
                        "Contenu indexé rangé avec l'affaire dans {} : {} document(s), {} segment(s) ({}) ; SHA-256 du manifeste {sha}.", "Indexed content stored with the case in {}: {} document(s), {} segment(s) ({}); SHA-256 of the manifest {sha}.",
                        dossier.display(),
                        index.documents(),
                        index.segments.len(),
                        oexplore_engine::catalog::fmt_size(index.octets())
                    )));
                }
                Err(e) => {
                    // Sans son index, la couverture renverrait à des documents absents : elle n'est pas enregistrée.
                    affaire.contenu.clear();
                    bus.send(Msg::Log(trf!("ATTENTION : contenu indexé NON rangé dans {} ({e}) ; l'affaire est enregistrée sans lui : il faudra indexer de nouveau.", "WARNING: indexed content NOT stored in {} ({e}); the case is saved without it: indexing will have to be done again.", dossier.display())));
                }
            }
        }
        drop(snapshot);
        job.set(1, 3);
        let written = (|| -> Result<String, String> {
            let file = Ecriture::new(&path).map_err(|e| e.to_string())?;
            let mut out = HashingWriter::new(std::io::BufWriter::with_capacity(1 << 20, file));
            crate::affaire::write(&affaire, &mut out).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            let (buffered, sha) = out.into_parts();
            let file = buffered.into_inner().map_err(|e| e.to_string())?;
            if job.cancelled() {
                return Err(tr!("arrêté à la demande", "stopped on request").into());
            }
            job.set(2, 3);
            file.terminer().map_err(|e| e.to_string())?;
            Ok(sha)
        })();
        match written {
            Ok(sha256) => {
                job.set(3, 3);
                bus.send(Msg::AffaireSaved { path, sha256, summary: affaire.summary(), evidence, numeros: affaire.numeros() });
            }
            Err(e) => {
                let previous = if path.exists() { tr!(" ; l'affaire déjà enregistrée à cet endroit est intacte", "; the case already saved at this location is intact") } else { "" };
                bus.send(Msg::Log(trf!("ATTENTION : affaire non enregistrée dans {} ({e}){previous}.", "WARNING: case not saved in {} ({e}){previous}.", path.display())));
            }
        }
    });
}

/// Lit un fichier d'affaire (ou un ancien dossier d'examen).
pub fn spawn_read_affaire(bus: Bus, job: Job, path: PathBuf) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let result = std::fs::read(hash::long_path(&path)).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}")).and_then(|bytes| {
            let sha = hash::sha256_hex(&bytes);
            catch_unwind(AssertUnwindSafe(|| crate::affaire::parse(&bytes))).unwrap_or_else(|_| Err(tr!("structure incohérente", "inconsistent structure").into())).map(|a| (Box::new(a), sha))
        });
        if !job.cancelled() {
            bus.send(Msg::AffaireRead(job.id, path, result));
        }
    });
}

/// Réextraction des conteneurs d'une affaire : chacun seul, sans récursion
/// (les conteneurs imbriqués ont leur propre entrée), documents compris, et
/// courriels ouverts par l'application, comme lors d'une extraction ordinaire.
fn affaire_expand(job: &Job, base: &container::Options, ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool) -> container::Expanded {
    let extra = |vol: &Arc<Volume>, id: u32, head: &[u8], cancel: &AtomicBool| crate::mail::children(vol, id, head, cancel);
    let j = job.clone();
    let progress = move |step: &str, done: u64, total: u64| {
        if let Ok(mut l) = j.label.lock() {
            *l = trf!("Chargement de l'affaire — {step}", "Loading the case — {step}");
        }
        j.set(done, total);
    };
    let j = job.clone();
    let current = move |vol: &Volume, id: u32| j.set_item(place_of(vol, id));
    let opts = container::Options { recursive: false, documents: true, ..base.clone() };
    container::expand(ev, targets, &opts, &extra, cancel, &progress, &current)
}

/// Étape en cours d'un rattachement, dans la barre d'état.
fn affaire_step(job: &Job, step: &str) {
    if let Ok(mut l) = job.label.lock() {
        *l = trf!("Chargement de l'affaire — {step}", "Loading the case — {step}");
    }
    job.set(0, 0);
}

/// Applique l'affaire à la preuve qui vient d'être rouverte : identité de la
/// preuve, fichiers carvés remis à leur place, conteneurs réextraits, résultats
/// rattachés à leurs éléments.
/// `base` : contrôle des CRC et mots de passe des archives, pour les conteneurs réextraits.
pub fn spawn_restore_affaire(bus: Bus, job: Job, ev: Arc<Evidence>, affaire: crate::affaire::Affaire, base: container::Options, path: Option<PathBuf>) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let expander = |ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool| affaire_expand(&job, &base, ev, targets, cancel);
        let step = |s: &str| affaire_step(&job, s);
        let mut restored = catch_unwind(AssertUnwindSafe(|| crate::affaire::restore(&ev, affaire, &job.cancel, &expander, &step))).unwrap_or_else(|_| crate::affaire::Restored {
            refused: vec![tr!("structure incohérente dans le fichier d'affaire : le chargement a été interrompu", "inconsistent structure in the case file: loading was interrupted").into()],
            ..Default::default()
        });
        // Contenu indexé : son dossier, à côté du fichier d'affaire, segments vérifiés.
        if let (Some(r), true, false) = (restored.index_ref.clone(), restored.refused.is_empty(), restored.cancelled) {
            affaire_step(&job, tr!("Contenu indexé : vérification des segments", "Indexed content: verifying the segments"));
            restored.index = Some(open_affaire_index(&job, path.as_deref(), &r));
        }
        bus.send(Msg::AffaireRestored { id: job.id, base: ev, restored: Box::new(restored) });
    });
}

/// Rouvre l'index du contenu rangé à côté de l'affaire `path`, et vérifie
/// qu'il est celui que l'affaire a enregistré (SHA-256 du manifeste), puis
/// chaque segment (taille et SHA-256 d'après le manifeste).
fn open_affaire_index(job: &Job, path: Option<&Path>, r: &crate::affaire::IndexRange) -> Result<crate::contenu::Rouvert, String> {
    let path = path.ok_or(tr!("emplacement du fichier d'affaire inconnu", "case file location unknown"))?;
    // Un nom de dossier seul : rien hors du dossier de l'affaire.
    if r.dossier.is_empty() || r.dossier.contains(['/', '\\']) || r.dossier == "." || r.dossier == ".." {
        return Err(trf!("nom de dossier refusé « {} »", "folder name refused “{}”", r.dossier));
    }
    let dossier = path.with_file_name(&r.dossier);
    let j = job.clone();
    let (index, shas, sha) = catch_unwind(AssertUnwindSafe(|| oexplore_engine::index::Index::ouvrir(&dossier, &job.cancel, &move |d, t| j.set(d, t.max(1)))))
        .unwrap_or_else(|_| Err(tr!("structure incohérente", "inconsistent structure").into()))
        .map_err(|e| trf!("{} : {e}", "{}: {e}", dossier.display()))?;
    if !sha.eq_ignore_ascii_case(&r.manifeste_sha256) {
        return Err(trf!(
            "{} : manifeste de l'index MODIFIÉ depuis l'enregistrement de l'affaire (SHA-256 {sha} au lieu de {})", "{}: index manifest MODIFIED since the case was saved (SHA-256 {sha} instead of {})",
            dossier.display(),
            r.manifeste_sha256
        ));
    }
    Ok((index, shas))
}

/// Nouvel essai des résultats de l'affaire encore en attente de leur élément.
pub fn spawn_retry_affaire(bus: Bus, job: Job, ev: Arc<Evidence>, items: crate::affaire::Items, base: container::Options) {
    treatment(move || {
        let _finish = Finish { bus: bus.clone(), job: job.clone() };
        let keep = items.clone();
        let expander = |ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool| affaire_expand(&job, &base, ev, targets, cancel);
        let step = |s: &str| affaire_step(&job, s);
        // Arrêté ou interrompu par une erreur : rien n'est rattaché, les résultats restent en attente.
        let restored = match catch_unwind(AssertUnwindSafe(|| crate::affaire::retry(&ev, items, &job.cancel, &expander, &step))) {
            Ok(r) if !r.cancelled => r,
            Ok(_) => crate::affaire::Restored { pending: keep, cancelled: true, ..Default::default() },
            Err(_) => crate::affaire::Restored { pending: keep, ..Default::default() },
        };
        bus.send(Msg::AffaireRestored { id: job.id, base: ev, restored: Box::new(restored) });
    });
}

/// Lit les métadonnées EXIF d'une photo.
pub fn spawn_exif(bus: Bus, ev: Arc<Evidence>, key: Key) {
    std::thread::spawn(move || {
        let vol = &ev.volumes[key.0 as usize];
        let found = catch_unwind(AssertUnwindSafe(|| {
            // L'EXIF est presque toujours en tête de fichier ; sinon on relit tout (64 Mio au plus).
            let mut found = vol.read_head(key.1, 512 << 10).ok().and_then(|b| crate::exif::read(&b));
            if found.is_none() && (512 << 10..64 << 20).contains(&vol.data_len(key.1)) {
                found = vol.read_head(key.1, 64 << 20).ok().and_then(|b| crate::exif::read(&b));
            }
            found
        }))
        .ok()
        .flatten();
        bus.send(Msg::Exif(key, found));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    fn zip_stored(files: &[(&str, &[u8])]) -> Vec<u8> {
        // ZIP minimal, entrées stockées : de quoi fabriquer un conteneur d'essai.
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let local = out.len() as u32;
            let fields = |central: bool| {
                let mut h: Vec<u8> = if central { b"PK\x01\x02\x14\x00".to_vec() } else { b"PK\x03\x04".to_vec() };
                h.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                h.extend(0u32.to_le_bytes()); // CRC : non vérifié à la lecture
                h.extend((data.len() as u32).to_le_bytes());
                h.extend((data.len() as u32).to_le_bytes());
                h.extend((name.len() as u16).to_le_bytes());
                h.extend([0, 0]);
                if central {
                    h.extend([0u8; 10]);
                    h.extend(local.to_le_bytes());
                }
                h.extend(name.as_bytes());
                h
            };
            out.extend(fields(false));
            out.extend(*data);
            central.extend(fields(true));
        }
        let off = out.len() as u32;
        out.extend(&central);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((central.len() as u32).to_le_bytes());
        out.extend(off.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    /// Export des fichiers : le CSV n'a que les colonnes affichées, plus le
    /// SHA-256 de chaque copie quand les réglages le demandent ; la fiche dit
    /// les colonnes et les copies renommées.
    #[test]
    fn export_csv_des_colonnes_affichees() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("oexplore-export-colonnes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
        let img = dir.join("fat.img");
        std::fs::write(&img, data).unwrap();
        let ev = Arc::new(oexplore_engine::open_evidence(&img, &|_, _, _| {}).unwrap());
        let cat = &ev.volumes[0].catalog;
        let keys: Vec<Key> = ["/hasard.bin", "/DOSSIER/lisez_moi.txt"].iter().map(|p| (0u16, cat.find_path(p).unwrap())).collect();
        let tableau = crate::tab::TableauExport {
            titres: vec!["Nom".into(), "Taille (octets)".into()],
            lignes: keys.iter().map(|k| (*k, vec![ev.volumes[0].node(k.1).name.clone(), ev.volumes[0].node(k.1).size.to_string()])).collect(),
        };
        for empreinte in [true, false] {
            let out = dir.join(if empreinte { "avec" } else { "sans" });
            // Avec empreinte : le premier fichier deux fois, la seconde copie est renommée.
            let mut items = keys.clone();
            if empreinte {
                items.push(keys[0]);
            }
            let plan = crate::exporter::plan(&ev, &items, &out, false);
            let (tx, rx) = std::sync::mpsc::channel();
            let bus = Bus::new(tx, egui::Context::default());
            let manifeste = Manifeste { tableau: tableau.clone(), empreinte, demande: Vec::new() };
            spawn_export(bus, Job::new(9, JobKind::Export, "export"), ev.clone(), plan, out.clone(), ExportContext::default(), manifeste, "Export");
            let mut logs = Vec::new();
            loop {
                match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("fin de l'export") {
                    Msg::Log(l) | Msg::Notice(l) => logs.push(l),
                    Msg::JobDone(9) => break,
                    _ => {}
                }
            }
            let lire = |ext: &str| {
                // Le CSV ou la fiche de l'export, pas un fichier exporté (« lisez_moi.txt ») :
                // l'ordre du dossier varie avec l'horodatage de leur nom.
                let est_fiche = |p: &std::path::Path| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("oexplore_export_"));
                let p = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().path()).find(|p| est_fiche(p) && p.extension().is_some_and(|e| e == ext)).unwrap();
                std::fs::read_to_string(p).unwrap()
            };
            let csv = lire("csv");
            let lignes: Vec<&str> = csv.trim_start_matches('\u{feff}').lines().collect();
            if empreinte {
                assert_eq!(lignes[0], "\"Nom\";\"Taille (octets)\";\"SHA-256 du fichier exporté\"");
                assert_eq!(lignes.len(), 4);
                let attendu = oexplore_engine::hash::hash_node(&ev.volumes[0], keys[1].1, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
                assert_eq!(lignes[2], format!("\"lisez_moi.txt\";\"10\";\"{}\"", attendu.sha256));
                assert!(out.join("1_hasard.bin").is_file());
            } else {
                assert_eq!(lignes[0], "\"Nom\";\"Taille (octets)\"");
                assert_eq!(lignes[1..], ["\"hasard.bin\";\"30000\"", "\"lisez_moi.txt\";\"10\""]);
            }
            let fiche = lire("txt");
            assert!(fiche.contains("Colonnes du CSV (celles affichées dans l'onglet) : Nom ; Taille (octets)"), "{fiche}");
            assert_eq!(fiche.contains("Copies renommées"), empreinte, "{fiche}");
            assert_eq!(fiche.contains("non calculée (Réglages > Paramètres > Export)"), !empreinte);
            assert!(logs.iter().any(|l| l.starts_with(&format!("Export : {} fichier(s)", items.len()))), "{logs:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Point 11 de la revue : une date FAT (heure locale du poste d'origine)
    /// n'entre pas dans un bodyfile comme un instant UTC. Sans décalage supposé
    /// elle est écrite 0, et c'est dit ; avec un décalage, elle est convertie.
    #[test]
    fn bodyfile_sans_date_locale_presentee_en_utc() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("oexplore-bodyfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
        let img = dir.join("fat.img");
        std::fs::write(&img, data).unwrap();
        let ev = Arc::new(oexplore_engine::open_evidence(&img, &|_, _, _| {}).unwrap());
        let items: Vec<Key> = (1..ev.volumes[0].catalog.nodes.len() as u32).map(|i| (0u16, i)).collect();
        let dated = items.iter().filter(|k| ev.volumes[0].node(k.1).stamp(1).is_some()).count();
        assert!(dated > 0);
        let (entier, incomplet) = (items[0], items[1]);
        let run = |fuseau: Option<crate::dates::Fuseau>, name: &str| {
            let (tx, rx) = std::sync::mpsc::channel();
            let bus = Bus::new(tx, egui::Context::default());
            let job = Job::new(7, JobKind::Export, "bodyfile");
            let h = |md5: &str, missing: u64| Hashes { md5: md5.into(), sha1: String::new(), sha256: String::new(), missing };
            let hashes = [(entier, h("aa11", 0)), (incomplet, h("bb22", 512))].into_iter().collect();
            let ctx = ListingContext { horloge: crate::dates::Horloge::new(fuseau.as_ref()), hashes, ..Default::default() };
            let path = dir.join(name);
            // La liste remplace un fichier existant sans l'écrire en place : son autre nom garde son contenu.
            std::fs::write(&path, b"d'avant").unwrap();
            std::fs::hard_link(&path, dir.join(format!("{name}.autre"))).unwrap();
            spawn_listing(bus, job, ev.clone(), items.clone(), path.clone(), ListingKind::Bodyfile, ctx);
            let mut logs = Vec::new();
            loop {
                match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("fin du traitement") {
                    Msg::Log(l) | Msg::Notice(l) => logs.push(l),
                    Msg::JobDone(7) => break,
                    _ => {}
                }
            }
            assert_eq!(std::fs::read(dir.join(format!("{name}.autre"))).unwrap(), b"d'avant");
            (std::fs::read_to_string(path).unwrap(), logs)
        };
        // Sans fuseau, comme avec un fuseau appliqué à la preuve : FAT n'enregistre pas de fuseau,
        // la date de modification (9e champ) vaut 0 partout, et c'est signalé. Rien n'est converti.
        for (fuseau, nom) in [(None, "sans.body"), (Some(crate::dates::Fuseau::Fixe(60)), "fixe.body"), (Some(crate::dates::Fuseau::Iana("Europe/Paris".into())), "paris.body")] {
            let (text, logs) = run(fuseau, nom);
            assert!(text.lines().all(|l| l.split('|').nth(8) == Some("0")), "{nom} : {text}");
            assert!(logs.iter().any(|l| l.contains("écrite(s) 0 dans le bodyfile") && l.contains("même quand un fuseau est appliqué")), "{nom} : {logs:?}");
            // Point 15 de la revue du 27 décembre : le MD5 d'un contenu incomplet n'y va pas.
            let md5 = |k: &Key| text.lines().nth(items.iter().position(|x| x == k).unwrap()).unwrap().split('|').next().unwrap().to_string();
            assert_eq!((md5(&entier).as_str(), md5(&incomplet).as_str()), ("aa11", "0"), "{nom}");
            assert!(logs.iter().any(|l| l.contains("1 MD5 incomplet(s)")), "{nom} : {logs:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Attend la fin du traitement `id` ; rend les messages reçus d'ici là.
    fn messages_jusqu_a_la_fin(rx: &std::sync::mpsc::Receiver<Msg>, id: u64) -> Vec<Msg> {
        let mut out = Vec::new();
        loop {
            match rx.recv_timeout(std::time::Duration::from_secs(60)).expect("le traitement doit se terminer") {
                Msg::JobDone(n) if n == id => return out,
                m => out.push(m),
            }
        }
    }

    /// Indexation du contenu sur un dossier lu en mode logique, puis l'affaire :
    /// l'index est rangé à côté d'elle (« <affaire> (texte indexé) »), rechargé
    /// avec elle (segments vérifiés), et la recherche y retrouve les mêmes
    /// fichiers ; un segment altéré est refusé, et sa couverture avec lui.
    #[test]
    fn indexation_enregistree_et_rechargee_avec_l_affaire() {
        use oexplore_engine::index::requete;
        use oexplore_engine::texte::Etat;
        let root = std::env::temp_dir().join(format!("oexplore-index-affaire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("preuve");
        std::fs::create_dir_all(dir.join("sous")).unwrap();
        std::fs::create_dir_all(root.join("affaires")).unwrap();
        std::fs::write(dir.join("a.txt"), "Le virement de Jean-Pierre Dupont est parti.").unwrap();
        std::fs::write(dir.join("copie.txt"), "Le virement de Jean-Pierre Dupont est parti.").unwrap();
        std::fs::write(dir.join("sous/b.html"), "<p>Rendez-vous &agrave; la gare</p>").unwrap();
        std::fs::write(dir.join("sous/vide.txt"), "").unwrap();
        std::fs::write(dir.join("photo.png"), b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x01").unwrap();
        let ev = Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap());
        let files = all_files(&ev);
        let key = |e: &Evidence, p: &str| (0u16, (1..e.volumes[0].catalog.nodes.len() as u32).find(|&i| e.volumes[0].catalog.path(i) == p).unwrap());
        // SHA-256 calculés pour les deux copies : la seconde n'est pas relue.
        let sha = crate::contenu::sha256_octets(&oexplore_engine::hash::sha256_hex(&std::fs::read(dir.join("a.txt")).unwrap()));
        let (tx, rx) = std::sync::mpsc::channel();
        let bus = Bus::new(tx, egui::Context::default());
        let job = Job::new(1, JobKind::Index, "Indexation du contenu");
        let items = files.iter().map(|&k| (k, None, None, if ev.volumes[0].node(k.1).name.ends_with("a.txt") || ev.volumes[0].node(k.1).name == "copie.txt" { sha } else { None })).collect();
        let travail = root.join("travail");
        spawn_index(bus.clone(), job, ev.clone(), IndexWork { items, opts: oexplore_engine::texte::Options::default(), base: None, travail });
        let mut contenu = crate::contenu::Contenu::default();
        let mut bilan = String::new();
        for m in messages_jusqu_a_la_fin(&rx, 1) {
            match m {
                Msg::Indexed { segment, cover, .. } => {
                    if let Some((s, sha)) = segment {
                        assert_eq!(s.premier, contenu.documents());
                        contenu.ajouter(s, sha);
                    }
                    contenu.couverture.extend(cover);
                }
                Msg::Notice(n) => bilan = n,
                _ => {}
            }
        }
        assert!(bilan.contains("5 fichier(s) examiné(s)") && bilan.contains("3 indexé(s), dont 1 au contenu identique"), "{bilan}");
        assert_eq!(contenu.couverture.len(), files.len());
        let a = key(&ev, "/a.txt");
        assert_eq!(contenu.couverture[&a].etat, Etat::Indexe);
        assert_eq!(contenu.couverture[&key(&ev, "/copie.txt")].docs, contenu.couverture[&a].docs, "même contenu, mêmes documents");
        assert!(matches!(contenu.couverture[&key(&ev, "/photo.png")].etat, Etat::Ecarte(_)));
        assert!(matches!(contenu.couverture[&key(&ev, "/sous/vide.txt")].etat, Etat::SansTexte(_)));
        let index = contenu.index.clone().unwrap();
        let cherche = |c: &crate::contenu::Contenu, q: &str, e: &Evidence| -> Vec<String> {
            let docs = c.index.as_ref().unwrap().chercher(&requete::lire(q).unwrap(), &AtomicBool::new(false)).unwrap();
            let mut v: Vec<String> = c.couverture.keys().filter(|&&k| c.occurrences(k, &docs).is_some()).map(|k| e.volumes[0].catalog.path(k.1)).collect();
            v.sort();
            v
        };
        assert_eq!(cherche(&contenu, "\"jean pierre\" virement", &ev), ["/a.txt", "/copie.txt"]);
        assert_eq!(cherche(&contenu, "GARE", &ev), ["/sous/b.html"]);
        // Le texte saisi est trouvé au milieu des mots ; entre guillemets, le mot entier seulement.
        assert_eq!(cherche(&contenu, "irem", &ev), ["/a.txt", "/copie.txt"]);
        assert_eq!(cherche(&contenu, "ga", &ev), ["/sous/b.html"]);
        assert_eq!(cherche(&contenu, "\"irem\"", &ev), Vec::<String>::new());
        assert_eq!(cherche(&contenu, "an-pie", &ev), ["/a.txt", "/copie.txt"]);

        // Enregistrement de l'affaire : l'index va à côté d'elle.
        let path = root.join("affaires").join("affaire_essai.json");
        let snapshot = crate::affaire::Snapshot {
            ev: ev.clone(),
            hashes: Vec::new(),
            tags: Vec::new(),
            tag_names: Vec::new(),
            idents: Vec::new(),
            entropy: Vec::new(),
            os: Vec::new(),
            browser: Vec::new(),
            image_hash: None,
            integrity: None,
            runs: crate::affaire::Runs::default(),
            pending: crate::affaire::Items::default(),
            contenu: contenu.couverture.iter().map(|(k, c)| (*k, c.clone())).collect(),
            index: Some((index.clone(), contenu.shas.clone())),
            fuseau: None, numeros: Default::default(),
        };
        spawn_save_affaire(bus.clone(), Job::new(2, JobKind::AffaireSave, "Enregistrement"), snapshot, path.clone());
        let msgs = messages_jusqu_a_la_fin(&rx, 2);
        assert!(msgs.iter().any(|m| matches!(m, Msg::AffaireSaved { .. })), "affaire non enregistrée");
        let dossier = root.join("affaires").join("affaire_essai (texte indexé)");
        assert!(dossier.join("index.json").is_file());
        let a_lue = crate::affaire::parse(&std::fs::read(&path).unwrap()).unwrap();
        let r = a_lue.contenu_indexe.clone().expect("dossier de l'index noté dans l'affaire");
        assert_eq!((r.dossier.as_str(), r.documents), ("affaire_essai (texte indexé)", index.documents()));
        assert_eq!(a_lue.contenu.len(), files.len());

        // Rechargement sur la preuve rouverte : index vérifié, couverture rattachée aux mêmes fichiers.
        let restore = |n: u64, a: crate::affaire::Affaire| -> crate::affaire::Restored {
            let ev2 = Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap());
            spawn_restore_affaire(bus.clone(), Job::new(n, JobKind::AffaireLoad, "Chargement"), ev2, a, container::Options { crc: container::CrcPolicy::Off, ..Default::default() }, Some(path.clone()));
            messages_jusqu_a_la_fin(&rx, n)
                .into_iter()
                .find_map(|m| match m {
                    Msg::AffaireRestored { restored, .. } => Some(*restored),
                    _ => None,
                })
                .expect("affaire rétablie")
        };
        let mut rest = restore(3, a_lue.clone());
        assert!(rest.refused.is_empty(), "{:?}", rest.refused);
        let (idx2, shas2) = rest.index.take().expect("index rouvert").expect("segments conformes");
        let mut c2 = crate::contenu::Contenu::default();
        c2.remplacer(Some(idx2), shas2);
        c2.couverture.extend(std::mem::take(&mut rest.found.contenu));
        assert_eq!(c2.couverture.len(), files.len());
        let ev2 = oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        assert_eq!(cherche(&c2, "virement", &ev2), ["/a.txt", "/copie.txt"]);
        assert_eq!(c2.texte_de_test(key(&ev2, "/sous/b.html")), "Rendez-vous à la gare");

        // Un segment altéré depuis l'enregistrement : refusé, avec la couverture.
        let seg = std::fs::read_dir(&dossier).unwrap().flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "seg")).unwrap();
        let mut b = std::fs::read(&seg).unwrap();
        b[40] ^= 1;
        std::fs::write(&seg, &b).unwrap();
        let rest = restore(4, a_lue);
        let e = rest.index.expect("index tenté").err().expect("segment altéré refusé");
        assert!(e.contains("ALTÉRÉ"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Nouvel essai des résultats d'une affaire en attente, arrêté : il rend
    /// ce qui attendait, sans rien perdre.
    #[test]
    fn rattachement_arrete_rend_ce_qui_attendait() {
        let dir = std::env::temp_dir().join(format!("oexplore-rattachement-arrete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        let ev = Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap());
        let items = crate::affaire::Items {
            elements: vec![crate::affaire::Element { v: 0, chemin: "/absent.zip/x.txt".into(), fs_ref: 1, n: 0 }, crate::affaire::Element { v: 0, chemin: "/absent.zip".into(), fs_ref: 0, n: 0 }],
            balises: vec![crate::affaire::Balise { e: 0, balise: "b".into(), commentaire: String::new() }],
            objets_enfants: vec![crate::affaire::Expansion { e: 1, niveau: 0, enfants: 1 }],
            ..Default::default()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let bus = Bus::new(tx, egui::Context::default());
        let job = Job::new(1, JobKind::AffaireLoad, "Résultats de l'affaire en attente");
        job.cancel.store(true, Ordering::Relaxed);
        spawn_retry_affaire(bus, job, ev, items, container::Options::default());
        let r = messages_jusqu_a_la_fin(&rx, 1)
            .into_iter()
            .find_map(|m| match m {
                Msg::AffaireRestored { restored, .. } => Some(*restored),
                _ => None,
            })
            .expect("rattachement rendu");
        assert!(r.cancelled);
        assert_eq!((r.pending.balises.len(), r.pending.objets_enfants.len(), r.pending.elements.len()), (1, 1, 2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fils_partagent_les_elements_une_seule_fois() {
        // Chaque élément est traité une fois et une seule, quel que soit le nombre de fils.
        let items: Vec<u32> = (0..1000).collect();
        for threads in [1, 4] {
            let job = Job::new(1, JobKind::Hashes, "essai");
            let seen: std::sync::Mutex<Vec<u32>> = Default::default();
            let batches = AtomicUsize::new(0);
            in_parallel(&job, &items, threads, 64, |i, &x| { assert_eq!(i as u32, x); (x % 3 == 0).then_some(x) }, |b| {
                assert!(b.len() <= 64);
                batches.fetch_add(1, Ordering::Relaxed);
                seen.lock().unwrap().extend(b);
            });
            let mut seen = seen.into_inner().unwrap();
            seen.sort();
            assert_eq!(seen, items.iter().copied().filter(|x| x % 3 == 0).collect::<Vec<_>>());
            assert!(batches.load(Ordering::Relaxed) >= 334 / 64);
        }
        // Arrêté : plus rien n'est pris.
        let job = Job::new(2, JobKind::Hashes, "essai");
        job.cancel.store(true, Ordering::Relaxed);
        let taken = AtomicUsize::new(0);
        in_parallel(&job, &items, 4, 10, |_, _| { taken.fetch_add(1, Ordering::Relaxed); Some(()) }, |_| {});
        assert_eq!(taken.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn plan_d_export_avec_arborescence() {
        let dir = std::env::temp_dir().join(format!("oexplore-export-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inner = zip_stored(&[("c.txt", b"c")]);
        std::fs::File::create(dir.join("lot.zip")).unwrap().write_all(&zip_stored(&[("a/b.txt", b"b"), ("in.zip", &inner)])).unwrap();
        let ev = oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let targets = vec![(0usize, 1u32)];
        let out = container::expand(&ev, &targets, &container::Options::default(), &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {});
        let ev = out.ev.unwrap();
        // Un conteneur exporté avec ses objets enfants, arborescence recréée :
        // ils vont dans « nom (objets enfants) », à toute profondeur.
        let elements = crate::exporter::elements(&ev, &[(0, 1)], true);
        let plan = crate::exporter::plan(&ev, &elements, std::path::Path::new("/dest"), true);
        let p = format!("/dest/{}", safe_name(&ev.volumes[0].export_name()));
        // Comparés avec « / », quel que soit le séparateur du système.
        let texte = |d: &std::path::Path| d.display().to_string().replace('\\', "/");
        let paths: Vec<String> = plan.iter().filter(|e| !e.dossier).map(|e| texte(&e.dest)).collect();
        assert!(paths.contains(&format!("{p}/lot.zip")), "{paths:?}");
        assert!(paths.contains(&format!("{p}/lot.zip (objets enfants)/a/b.txt")), "{paths:?}");
        assert!(paths.contains(&format!("{p}/lot.zip (objets enfants)/in.zip")), "{paths:?}");
        assert!(paths.contains(&format!("{p}/lot.zip (objets enfants)/in.zip (objets enfants)/c.txt")), "{paths:?}");
        assert_eq!(paths.len(), 4);
        // Le dossier virtuel « a » de l'archive est recréé.
        assert!(plan.iter().any(|e| e.dossier && texte(&e.dest) == format!("{p}/lot.zip (objets enfants)/a")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// L'identification par signature rend un type pour chaque fichier, tient
    /// sa barre d'avancement jusqu'au bout, publie le fichier en cours et
    /// dresse son bilan au journal.
    #[test]
    fn identification_par_signature_avancement_et_bilan() {
        let dir = std::env::temp_dir().join(format!("oexplore-idents-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sous")).unwrap();
        let png = [&b"\x89PNG\r\n\x1a\n"[..], &[0u8; 64]].concat();
        std::fs::write(dir.join("photo.png"), &png).unwrap();
        // Une image PNG déguisée en document Word 97 : l'extension ment.
        std::fs::write(dir.join("sous/faux.doc"), &png).unwrap();
        std::fs::write(dir.join("note.txt"), b"Bonjour, ceci est un simple texte.\n").unwrap();
        std::fs::write(dir.join("vide.bin"), b"").unwrap();
        let ev = Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap());
        let files = all_files(&ev).len();
        assert_eq!(files, 4);

        let (tx, rx) = std::sync::mpsc::channel();
        let bus = Bus::new(tx, egui::Context::default());
        let job = Job::new(1, JobKind::Idents, "Identification des types par signature");
        spawn_idents(bus, job.clone(), ev.clone(), None);
        let (mut idents, mut logs) = (Vec::new(), Vec::new());
        loop {
            match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("le traitement doit se terminer").sans_preuve() {
                Msg::Idents(batch) => idents.extend(batch),
                Msg::Log(l) => logs.push(l),
                Msg::JobDone(1) => break,
                _ => {}
            }
        }

        assert_eq!(idents.len(), files, "un type par fichier");
        assert_eq!(job.fraction(), Some(1.0), "barre d'avancement menée au bout");
        assert!(!job.item().is_empty(), "fichier en cours publié pour le journal");
        let by_name = |name: &str| idents.iter().find(|(k, _)| ev.volumes[k.0 as usize].node(k.1).name == name).map(|(_, i)| *i).unwrap();
        let faux = by_name("faux.doc");
        assert!(faux.by_content && faux.mismatch, "PNG déguisé en .doc repéré");
        assert_eq!(faux.ftype.map(|t| t.name), Some("PNG"));
        assert!(by_name("photo.png").by_content && !by_name("photo.png").mismatch);
        assert!(!by_name("vide.bin").by_content);
        let bilan = logs.iter().find(|l| l.starts_with("Identification des types par signature terminée")).unwrap_or_else(|| panic!("bilan absent : {logs:?}"));
        assert!(bilan.contains("4 fichier(s) examiné(s) sur 4"), "{bilan}");
        assert!(bilan.contains("3 reconnu(s) par leur signature"), "{bilan}");
        assert!(bilan.contains("1 à l'extension incohérente"), "{bilan}");
        assert!(!bilan.contains("illisible"), "{bilan}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Le traitement lit au-delà de l'en-tête quand le format l'exige et
    /// reconnaît les artefacts des systèmes : un DOCX dont le répertoire est en
    /// fin de fichier, une ruche SAM à son nom interne, une image ISO à son
    /// secteur 16, un historique du shell et un fichier d'échange à leur nom.
    #[test]
    fn identification_par_signature_formats_des_systemes() {
        let dir = std::env::temp_dir().join(format!("oexplore-idents-os-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // ZIP : [Content_Types].xml (6 000 octets), puis word/document.xml, au-delà des 4 Kio lus d'abord.
        let mut zip = Vec::new();
        let mut central = Vec::new();
        for (name, size) in [("[Content_Types].xml", 6000usize), ("word/document.xml", 10)] {
            let off = zip.len() as u32;
            zip.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\0\0\0\0\0\0\0\0");
            zip.extend_from_slice(&(size as u32).to_le_bytes());
            zip.extend_from_slice(&(size as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&[0, 0]);
            zip.extend_from_slice(name.as_bytes());
            zip.resize(zip.len() + size, b'x');
            central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\0\0\0\0\0\0\0\0");
            central.extend_from_slice(&(size as u32).to_le_bytes());
            central.extend_from_slice(&(size as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd = zip.len() as u32;
        zip.extend_from_slice(&central);
        zip.extend_from_slice(b"PK\x05\x06\0\0\0\0\x02\0\x02\0");
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd.to_le_bytes());
        zip.extend_from_slice(&[0, 0]);
        std::fs::write(dir.join("rapport.zip"), &zip).unwrap();
        let mut hive = vec![0u8; 4096];
        hive[..4].copy_from_slice(b"regf");
        hive[0x14] = 1;
        hive[0x18] = 5;
        let name: Vec<u8> = "emRoot\\System32\\Config\\SAM".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        hive[0x30..0x30 + name.len()].copy_from_slice(&name);
        std::fs::write(dir.join("SAM"), &hive).unwrap();
        let mut iso = vec![0u8; 0x9000];
        iso[0x8000..0x8006].copy_from_slice(b"\x01CD001");
        std::fs::write(dir.join("disque.iso"), &iso).unwrap();
        std::fs::write(dir.join(".bash_history"), b"ls -la\ncd /tmp\n").unwrap();
        std::fs::write(dir.join("pagefile.sys"), (0..8192u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect::<Vec<u8>>()).unwrap();
        let ev = Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap());

        let (tx, rx) = std::sync::mpsc::channel();
        let bus = Bus::new(tx, egui::Context::default());
        let job = Job::new(2, JobKind::Idents, "Identification des types par signature");
        spawn_idents(bus, job, ev.clone(), None);
        let mut idents = Vec::new();
        loop {
            match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("le traitement doit se terminer").sans_preuve() {
                Msg::Idents(batch) => idents.extend(batch),
                Msg::JobDone(2) => break,
                _ => {}
            }
        }
        let by_name = |name: &str| idents.iter().find(|(k, _)| ev.volumes[k.0 as usize].node(k.1).name == name).map(|(_, i)| *i).unwrap();
        let docx = by_name("rapport.zip");
        assert_eq!(docx.type_name(), "Word (DOCX)");
        assert!(docx.by_content && !docx.mismatch);
        assert_eq!(by_name("SAM").type_name(), "Ruche SAM");
        assert_eq!(by_name("disque.iso").type_name(), "Image ISO 9660");
        assert_eq!(by_name(".bash_history").type_name(), "Historique du shell");
        let page = by_name("pagefile.sys");
        assert_eq!(page.type_name(), "Fichier d'échange Windows (pagefile.sys)");
        assert!(!page.by_content && !page.mismatch);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

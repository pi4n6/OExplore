//! Contenu indexé : ce que l'indexation a fait de chaque fichier, l'index de
//! la session, et la recherche dans le contenu (filtre « Recherche dans le
//! contenu » des onglets).
//!
//! L'index lui-même est dans le moteur (`oexplore_engine::index`) ; le texte
//! est tiré des fichiers par `oexplore_engine::texte`, et ici pour ce que
//! l'application sait lire : PDF (moteur de rendu hayro) et courriels
//! (`mail`). Pendant la session, les segments de l'index sont écrits dans un
//! dossier de travail, dans le dossier des fichiers temporaires (à côté
//! d'OExplore par défaut, voir `prive`) ; ils sont rangés
//! à côté de l'affaire quand elle est enregistrée (dossier « <affaire> (texte
//! indexé) »), et rechargés avec elle.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oexplore_engine::catalog::Volume;
use oexplore_engine::index::requete::{self, Recherche};
use oexplore_engine::index::{Index, Segment, Trouves};
use oexplore_engine::sig::Ident;
use oexplore_engine::texte::{Etat, Externe, Lecture};

use crate::jobs::{Bus, Key, Msg};
use crate::listes::Liste;

/// Un fichier à indexer : clé, type déjà identifié, verdict « chiffré » de
/// l'entropie (`None` : pas encore calculé), SHA-256 déjà calculé
/// (dédoublonnage sans relire).
pub type AIndexer = (Key, Option<Ident>, Option<bool>, Option<[u8; 32]>);

/// Extraits d'un fichier qui répondent à une recherche : (partie, extrait).
pub type Extraits = Vec<(String, requete::Extrait)>;

/// Un index rouvert et le SHA-256 de chacun de ses segments, par chemin.
pub type Rouvert = (Index, HashMap<PathBuf, String>);

/// Ce que l'indexation a fait d'un fichier, et ses documents dans l'index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Couverture {
    pub etat: Etat,
    /// Documents de l'index tirés de ce fichier (contenu, puis slack).
    pub docs: Vec<u32>,
}

/// Une recherche dans le contenu, telle que demandée : le texte saisi, ou une
/// liste chargée d'un fichier, et s'il s'agit d'expressions régulières.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Demande {
    pub texte: String,
    pub regex: bool,
    /// Liste chargée d'un fichier (`listes`) : un terme, ou une expression
    /// régulière si `regex`, par ligne ; l'un ou l'autre. `texte` est alors ignoré.
    pub liste: Option<Liste>,
}

impl Demande {
    /// Les espaces autour d'une requête par mots ne comptent pas ; ceux d'une
    /// expression régulière, si (« mot » n'est pas «  mot »).
    pub fn new(texte: &str, regex: bool) -> Demande {
        let texte = if regex { texte.to_string() } else { texte.trim().to_string() };
        Demande { texte, regex, liste: None }
    }

    /// Les termes d'une liste chargée d'un fichier, ou ses expressions régulières.
    pub fn liste(liste: Liste, regex: bool) -> Demande {
        Demande { texte: String::new(), regex, liste: Some(liste) }
    }

    #[cfg(test)]
    pub fn mots(texte: &str) -> Demande {
        Demande::new(texte, false)
    }

    pub fn est_vide(&self) -> bool {
        self.liste.is_none() && self.texte.trim().is_empty()
    }

    /// Pour un titre ou un résumé : « texte », regex « motif », ou la liste.
    pub fn decrire(&self) -> String {
        match (&self.liste, self.regex) {
            (Some(l), false) => trf!("liste {}", "list {}", l.decrire()),
            (Some(l), true) => trf!("liste d'expressions régulières {}", "list of regular expressions {}", l.decrire()),
            (None, true) => trf!("regex « {} »", "regex “{}”", self.texte),
            (None, false) => trf!("« {} »", "“{}”", self.texte),
        }
    }

    /// La recherche à faire ; `Err` porte le message à afficher.
    pub fn lire(&self) -> Result<Recherche, String> {
        match (&self.liste, self.regex) {
            (Some(l), true) => requete::lire_regex_liste(&l.lignes).map(Recherche::Regex),
            (Some(l), false) => requete::lire_liste(&l.lignes).map(Recherche::Mots),
            (None, true) => requete::lire_regex(&self.texte).map(Recherche::Regex),
            (None, false) => requete::lire(&self.texte).map(Recherche::Mots),
        }
    }
}

/// Réponse de l'index à une recherche.
pub enum Reponse {
    Trouve { recherche: Recherche, docs: Trouves },
    Erreur(String),
}

/// Le contenu indexé de la session.
#[derive(Default)]
pub struct Contenu {
    pub index: Option<Arc<Index>>,
    /// SHA-256 de chaque segment, par chemin (écrit à l'indexation, ou vérifié au chargement).
    pub shas: HashMap<PathBuf, String>,
    pub couverture: HashMap<Key, Couverture>,
    /// Change à chaque changement de l'index : les réponses gardées sont alors périmées.
    pub generation: u64,
    reponses: Mutex<HashMap<Demande, Arc<Reponse>>>,
    /// Recherches en cours.
    demandees: Mutex<HashMap<Demande, EnCours>>,
    /// Dossier de travail de la session, où l'indexation écrit ses segments.
    travail: Option<PathBuf>,
    /// Indexation en cours : son traitement (les messages d'un autre sont écartés).
    pub job: Option<u64>,
}

/// Une recherche en cours : de quoi l'arrêter, et quand elle a été attendue
/// pour la dernière fois.
struct EnCours {
    arret: Arc<AtomicBool>,
    attendue: Instant,
    /// Octets de texte relus (expression régulière), et en tout.
    fait: Arc<AtomicU64>,
    total: u64,
}

/// Une recherche que plus rien n'attend depuis ce délai (le texte saisi a
/// changé, l'onglet est fermé) est arrêtée : un texte court peut demander de
/// parcourir tout le dictionnaire de l'index.
const ABANDON: Duration = Duration::from_secs(2);

static TRAVAIL: AtomicU64 = AtomicU64::new(1);

/// Dossiers de travail créés par cette session : effacés à la fermeture d'OExplore.
static CREES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Nom du dossier de l'index rangé à côté d'une affaire.
pub fn dossier_de(affaire: &Path) -> PathBuf {
    let stem = affaire.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "affaire".into());
    affaire.with_file_name(format!("{stem} (texte indexé)"))
}

impl Contenu {
    pub fn documents(&self) -> u32 {
        self.index.as_ref().map_or(0, |i| i.documents())
    }

    /// Dossier de travail de la session, créé à la première demande dans le
    /// dossier des fichiers temporaires réglé : privé, sous un nom
    /// imprévisible, jamais repris s'il existe déjà (voir `prive`). La garde
    /// est consultée à chaque demande. `Err(None)` : la garde a refusé, et
    /// l'a dit ; `Err(Some(phrase))` : pourquoi le dossier manque.
    pub fn travail(&mut self, bus: &Bus) -> Result<PathBuf, Option<String>> {
        // Dossier disparu (support débranché, effacé à la main) : un autre est créé.
        if let Some(d) = self.travail.as_ref().filter(|d| d.is_dir()) {
            return if crate::garde::allow(bus, d) { Ok(d.clone()) } else { Err(None) };
        }
        let d = crate::prive::dossier(bus, &format!("oexplore-index-{}", TRAVAIL.fetch_add(1, Ordering::Relaxed)))?;
        if let Ok(mut c) = CREES.lock() {
            c.push(d.clone());
        }
        self.travail = Some(d.clone());
        Ok(d)
    }

    /// Dossier de travail déjà créé pour cette preuve, toujours là et permis par
    /// la garde : rien à redemander avant une indexation.
    pub fn travail_en_service(&self) -> Option<&Path> {
        self.travail.as_deref().filter(|d| d.is_dir() && crate::garde::refus(d).is_none())
    }

    fn perime(&mut self) {
        self.generation += 1;
        self.reponses.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.arreter_tout();
    }

    /// Les recherches en cours sont arrêtées (index changé ou fermé).
    fn arreter_tout(&self) {
        for (_, e) in self.demandees.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            e.arret.store(true, Ordering::Relaxed);
        }
    }

    /// `d` est attendue : sa recherche, si elle est en cours, continue. Celles
    /// que plus rien n'attend depuis `ABANDON` sont arrêtées.
    fn attendue(&self, demande: &Demande) {
        let now = Instant::now();
        let mut d = self.demandees.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = d.get_mut(demande) {
            e.attendue = now;
        }
        d.retain(|_, e| {
            let garde = now.duration_since(e.attendue) < ABANDON;
            if !garde {
                e.arret.store(true, Ordering::Relaxed);
            }
            garde
        });
    }

    /// Remplace l'index (chargement d'une affaire, nouvelle indexation complète).
    pub fn remplacer(&mut self, index: Option<Index>, shas: HashMap<PathBuf, String>) {
        self.index = index.map(Arc::new);
        self.shas = shas;
        self.perime();
    }

    /// Un segment de plus, écrit par l'indexation en cours.
    pub fn ajouter(&mut self, s: Arc<Segment>, sha: String) {
        self.shas.insert(s.path.clone(), sha);
        let next = self.index.as_deref().cloned().unwrap_or_default().avec(s);
        self.index = Some(Arc::new(next));
        self.perime();
    }

    /// Tout oublier (preuve fermée, OExplore quitté) ; le dossier de travail est
    /// effacé. L'index est lâché d'abord : sous Windows, un segment encore
    /// ouvert retient son dossier.
    pub fn vider(&mut self) {
        self.arreter_tout();
        let travail = self.travail.take();
        *self = Contenu { generation: self.generation + 1, ..Default::default() };
        if let Some(d) = travail {
            let _ = std::fs::remove_dir_all(oexplore_engine::hash::long_path(&d));
        }
    }

    /// Réponse déjà connue à la recherche `d`. Demander la réponse dit aussi
    /// qu'elle est toujours attendue.
    pub fn reponse(&self, d: &Demande) -> Option<Arc<Reponse>> {
        self.attendue(d);
        self.reponses.lock().unwrap_or_else(|e| e.into_inner()).get(d).cloned()
    }

    /// Avancement d'une recherche en cours par expression régulière (de 0 à 1).
    pub fn avancement(&self, d: &Demande) -> Option<f32> {
        let g = self.demandees.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get(d).filter(|e| e.total > 0)?;
        Some((e.fait.load(Ordering::Relaxed) as f64 / e.total as f64).min(1.0) as f32)
    }

    /// Demande la réponse à `d`, cherchée en tâche de fond ; elle arrive par
    /// `Msg::ContentQuery`. Sans index, la réponse est immédiate (rien). Une
    /// recherche que plus rien n'attend (voir `reponse`) est arrêtée, sans réponse.
    pub fn demander(&self, d: &Demande, bus: &Bus) {
        if d.est_vide() || self.reponse(d).is_some() || self.demandees.lock().unwrap_or_else(|e| e.into_inner()).contains_key(d) {
            return;
        }
        let recherche = match d.lire() {
            Ok(r) => r,
            Err(e) => {
                self.reponses.lock().unwrap_or_else(|e| e.into_inner()).insert(d.clone(), Arc::new(Reponse::Erreur(e)));
                return;
            }
        };
        let Some(index) = self.index.clone() else {
            self.reponses.lock().unwrap_or_else(|e| e.into_inner()).insert(d.clone(), Arc::new(Reponse::Trouve { recherche, docs: HashMap::new() }));
            return;
        };
        let (arret, fait) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
        let total = if d.regex { index.octets_de_texte() } else { 0 };
        self.demandees.lock().unwrap_or_else(|e| e.into_inner()).insert(d.clone(), EnCours { arret: arret.clone(), attendue: Instant::now(), fait: fait.clone(), total });
        let (bus, generation, demande) = (bus.clone(), self.generation, d.clone());
        std::thread::spawn(move || {
            oexplore_engine::limits::background_thread();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| index.rechercher(&recherche, &arret, &fait)))
                .unwrap_or_else(|_| Err(tr!("structure incohérente dans l'index : la recherche a été interrompue", "inconsistent structure in the index: the search was interrupted").into()));
            // Arrêtée : plus personne ne l'attend ; rien n'est gardé, pour qu'elle
            // soit relancée si on la redemande.
            if arret.load(Ordering::Relaxed) {
                return;
            }
            let reponse = match r {
                Ok(docs) => Reponse::Trouve { recherche, docs },
                Err(e) => Reponse::Erreur(e),
            };
            bus.send(Msg::ContentQuery { generation, demande, reponse: Arc::new(reponse) });
        });
    }

    /// Réponse arrivée ; écartée si l'index a changé depuis la demande.
    pub fn recevoir(&mut self, generation: u64, demande: Demande, reponse: Arc<Reponse>) -> bool {
        if generation != self.generation {
            return false;
        }
        self.demandees.lock().unwrap_or_else(|e| e.into_inner()).remove(&demande);
        self.reponses.lock().unwrap_or_else(|e| e.into_inner()).insert(demande, reponse);
        true
    }

    /// Occurrences dans le fichier `key` d'après la réponse ; `None` s'il n'y répond pas.
    pub fn occurrences(&self, key: Key, docs: &Trouves) -> Option<u32> {
        let c = self.couverture.get(&key)?;
        let n: u32 = c.docs.iter().filter_map(|d| docs.get(d)).sum();
        (n > 0).then_some(n)
    }

    /// Le fichier a-t-il été examiné par l'indexation (indexé, ou sans texte) ?
    pub fn traite(&self, key: Key) -> bool {
        self.couverture.get(&key).is_some_and(|c| matches!(c.etat, Etat::Indexe | Etat::SansTexte(_)) || !c.docs.is_empty())
    }

    /// Parties du texte extrait d'un fichier : (nom, document).
    pub fn parties(&self, key: Key) -> Vec<(String, u32)> {
        let (Some(c), Some(idx)) = (self.couverture.get(&key), &self.index) else { return Vec::new() };
        c.docs.iter().filter_map(|&d| idx.doc(d).map(|e| (e.partie.clone(), d))).collect()
    }
}

impl Contenu {
    /// Mots indexés d'un fichier (tous ses documents).
    pub fn mots(&self, key: Key) -> u64 {
        let (Some(c), Some(idx)) = (self.couverture.get(&key), &self.index) else { return 0 };
        c.docs.iter().filter_map(|&d| idx.doc(d)).map(|e| e.mots).sum()
    }

    /// Au plus `max` extraits du texte de `key` autour des occurrences de la
    /// recherche, dans les documents qui y répondent : (partie, extrait).
    pub fn extraits(&self, key: Key, docs: &Trouves, r: &Recherche, max: usize) -> Extraits {
        let Some(idx) = &self.index else { return Vec::new() };
        let mut out = Vec::new();
        for (partie, d) in self.parties(key) {
            if out.len() >= max {
                break;
            }
            if !docs.contains_key(&d) {
                continue;
            }
            let Ok(texte) = idx.texte(d) else { continue };
            let marques = r.surligner(&texte);
            for e in requete::extraits(&texte, &marques, max - out.len(), 60) {
                out.push((partie.clone(), e));
            }
        }
        out
    }
}

#[cfg(test)]
impl Contenu {
    /// Tout le texte indexé d'un fichier, parties bout à bout (essais).
    pub fn texte_de_test(&self, key: Key) -> String {
        self.parties(key).iter().filter_map(|(_, d)| self.index.as_ref()?.texte(*d).ok()).collect::<Vec<_>>().join("\n")
    }
}

/// SHA-256 écrit en hexadécimal, en octets.
pub fn sha256_octets(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// La recherche à relancer dans les octets d'un fichier (vue hexadécimale).
/// Par mots : les mots tels que saisis (sans opérateurs ni exclusions), un
/// mot-clé par ligne, en UTF-8 et en UTF-16, majuscules confondues. Par
/// expression régulière : la même, majuscules confondues (sur les octets :
/// UTF-8 seulement).
pub fn requete_hex(d: &Demande) -> Option<oexplore_engine::search::Query> {
    use oexplore_engine::search::{Mode, Query};
    // Liste chargée d'un fichier : ses expressions réunies (l'une ou l'autre),
    // ou ses termes, un mot-clé par ligne.
    if let Some(l) = &d.liste {
        if d.regex {
            let text = l.termes().map(|(_, t)| format!("(?:{t})")).collect::<Vec<_>>().join("|");
            return Some(Query { mode: Mode::Regex, text, ignore_case: true, utf16: false });
        }
        let mots: Vec<String> = l.termes().map(|(_, t)| t.trim().trim_matches('"').trim_matches('*').trim().to_string()).filter(|m| !m.is_empty()).collect();
        return (!mots.is_empty()).then(|| Query { mode: Mode::Text, text: mots.join("\n"), ignore_case: true, utf16: true });
    }
    if d.regex {
        return (!d.est_vide()).then(|| Query { mode: Mode::Regex, text: d.texte.clone(), ignore_case: true, utf16: false });
    }
    let texte = d.texte.as_str();
    let mut mots = Vec::new();
    let mut chars = texte.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let exclu = c == '-';
        if exclu {
            chars.next();
        }
        let mut m = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                m.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                m.push(c);
                chars.next();
            }
        }
        let m = m.trim_matches('*').trim().to_string();
        if !exclu && !m.is_empty() && !matches!(m.as_str(), "OU" | "OR" | "ET" | "AND" | "|") {
            mots.push(m);
        }
    }
    (!mots.is_empty()).then(|| Query { mode: Mode::Text, text: mots.join("\n"), ignore_case: true, utf16: true })
}

/// Texte avec des passages surlignés, pour l'affichage.
pub fn surligne(texte: &str, marques: &[std::ops::Range<usize>], police: eframe::egui::FontId, couleur: eframe::egui::Color32, fond: eframe::egui::Color32) -> eframe::egui::text::LayoutJob {
    use eframe::egui::text::{LayoutJob, TextFormat};
    let mut job = LayoutJob::default();
    let normal = TextFormat { font_id: police.clone(), color: couleur, ..Default::default() };
    let marque = TextFormat { font_id: police, color: couleur, background: fond, ..Default::default() };
    let mut pos = 0;
    for m in marques {
        let (a, b) = (m.start.min(texte.len()), m.end.min(texte.len()));
        if a < pos || !texte.is_char_boundary(a) || !texte.is_char_boundary(b) {
            continue;
        }
        job.append(&texte[pos..a], 0.0, normal.clone());
        job.append(&texte[a..b], 0.0, marque.clone());
        pos = b;
    }
    job.append(&texte[pos..], 0.0, normal);
    job
}

/// Au plus, ce que la fenêtre du texte extrait montre d'une partie.
const FENETRE_MAX: usize = 1 << 20;

/// Fenêtre « Texte extrait » : le texte indexé d'un fichier, partie par partie,
/// occurrences de la recherche surlignées.
pub struct TexteFenetre {
    pub key: Key,
    titre: String,
    parties: Vec<(String, u32)>,
    partie: usize,
    requete: Option<(Demande, Recherche)>,
    /// Partie chargée : (rang, texte, plages surlignées, tronqué).
    charge: Option<(usize, String, Vec<std::ops::Range<usize>>, bool)>,
    erreur: Option<String>,
}

impl TexteFenetre {
    pub fn new(contenu: &Contenu, key: Key, titre: String, demande: Option<Demande>) -> TexteFenetre {
        let requete = demande.and_then(|d| d.lire().ok().map(|r| (d, r)));
        let parties = contenu.parties(key);
        // Première partie où la recherche répond, s'il y en a une.
        let partie = requete
            .as_ref()
            .and_then(|(t, _)| contenu.reponse(t))
            .and_then(|r| match &*r {
                Reponse::Trouve { docs, .. } => parties.iter().position(|(_, d)| docs.contains_key(d)),
                Reponse::Erreur(_) => None,
            })
            .unwrap_or(0);
        TexteFenetre { key, titre, parties, partie, requete, charge: None, erreur: None }
    }

    /// Dessine la fenêtre ; `false` quand elle est fermée.
    pub fn show(&mut self, ctx: &eframe::egui::Context, contenu: &Contenu, pal: &crate::theme::Palette) -> bool {
        use eframe::egui;
        let mut open = true;
        if self.charge.as_ref().is_none_or(|c| c.0 != self.partie) {
            self.erreur = None;
            self.charge = None;
            if let (Some(&(_, d)), Some(idx)) = (self.parties.get(self.partie), &contenu.index) {
                match idx.texte(d) {
                    Ok(mut t) => {
                        let tronque = t.len() > FENETRE_MAX;
                        if tronque {
                            let mut cut = FENETRE_MAX;
                            while !t.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            t.truncate(cut);
                        }
                        let marques = self.requete.as_ref().map(|(_, r)| r.surligner(&t)).unwrap_or_default();
                        self.charge = Some((self.partie, t, marques, tronque));
                    }
                    Err(e) => self.erreur = Some(trf!("Texte illisible dans l'index : {e}", "Unreadable text in the index: {e}")),
                }
            }
        }
        egui::Window::new(trf!("Texte extrait — {}", "Extracted text — {}", self.titre)).id(egui::Id::new(("texte_extrait", self.key))).open(&mut open).default_size([720.0, 560.0]).resizable(true).show(ctx, |ui| {
            if self.parties.is_empty() {
                ui.label(tr!("Aucun texte indexé pour ce fichier.", "No indexed text for this file."));
                return;
            }
            ui.horizontal(|ui| {
                if self.parties.len() > 1 {
                    if ui.add_enabled(self.partie > 0, egui::Button::new("◀")).clicked() {
                        self.partie -= 1;
                    }
                    let nom = |p: &(String, u32)| if p.0.is_empty() { tr!("contenu", "content").to_string() } else { p.0.clone() };
                    egui::ComboBox::from_id_salt(("parties", self.key)).selected_text(nom(&self.parties[self.partie])).width(320.0).show_ui(ui, |ui| {
                        for (i, p) in self.parties.iter().enumerate() {
                            ui.selectable_value(&mut self.partie, i, nom(p));
                        }
                    });
                    if ui.add_enabled(self.partie + 1 < self.parties.len(), egui::Button::new("▶")).clicked() {
                        self.partie += 1;
                    }
                    ui.weak(trf!("partie {} sur {}", "part {} of {}", self.partie + 1, self.parties.len()));
                }
                if let Some((d, _)) = &self.requete {
                    ui.weak(trf!("recherche {} surlignée", "search {} highlighted", d.decrire()));
                }
            });
            if let Some(e) = &self.erreur {
                ui.colored_label(pal.deleted, e);
            }
            if let Some((_, texte, marques, tronque)) = &self.charge {
                ui.horizontal(|ui| {
                    ui.weak(trf!("{} caractère(s){}", "{} character(s){}", texte.chars().count(), if marques.is_empty() { String::new() } else { trf!(", {} occurrence(s) surlignée(s)", ", {} match(es) highlighted", marques.len()) }));
                    if *tronque {
                        ui.colored_label(ui.visuals().warn_fg_color, tr!("Partie affichée jusqu'à 1 Mio ; la recherche porte sur toute la partie.", "Part displayed up to 1 MiB; the search covers the whole part."));
                    }
                });
                ui.separator();
                let police = egui::FontId::monospace(crate::theme::pt(12.5));
                let job = surligne(texte, marques, police, ui.visuals().text_color(), pal.accent.gamma_multiply(0.45));
                egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
                    ui.add(egui::Label::new(job).wrap().selectable(true));
                });
            }
        });
        open
    }
}

/// Efface les dossiers de travail de la session (fermeture d'OExplore).
pub fn cleanup() {
    let dirs = CREES.lock().map(|mut c| std::mem::take(&mut *c)).unwrap_or_default();
    for d in dirs {
        let _ = std::fs::remove_dir_all(oexplore_engine::hash::long_path(&d));
    }
}

// ------------------------------------------------------------ extracteurs

/// Texte d'une pièce jointe de courriel, si elle en a : document
/// bureautique, PDF, HTML, texte. Rien n'est exécuté.
pub fn texte_de_piece(name: &str, data: &[u8]) -> Option<String> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let ident = oexplore_engine::sig::identify(&data[..data.len().min(4096)], &ext);
    if ident.is_a("PDF") {
        let mut t = String::new();
        let _ = pdf(data, &AtomicBool::new(false), &mut |nom, x| {
            if !nom.is_empty() {
                t.push_str(&format!("== {nom} ==\n"));
            }
            t.push_str(&x);
            t.push('\n');
        });
        return Some(t);
    }
    if ident.is_a("HTML") {
        return Some(oexplore_engine::texte::html_en_texte(&oexplore_engine::texte::decoder(data)));
    }
    if ident.ftype.is_some_and(|t| t.text) || ident.category == oexplore_engine::sig::Category::Text {
        return Some(oexplore_engine::texte::decoder(data));
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"\xD0\xCF\x11\xE0") || data.starts_with(b"{\\rtf") {
        return oexplore_engine::office::open(data, &ext).ok().map(|d| d.plain_text());
    }
    None
}

/// Les extracteurs de l'application, pour l'indexation : PDF et courriels.
pub struct Extracteurs;

impl Externe for Extracteurs {
    fn prend(&self, vol: &Arc<Volume>, id: u32, ident: &Ident) -> Option<Result<Lecture, String>> {
        if ident.is_a("PDF") {
            return Some(Ok(Lecture::Entier));
        }
        let kind = crate::mail::kind(ident, &vol.node(id).ext())?;
        Some(match kind {
            // Boîte mbox dont les messages sont déjà extraits : ils sont indexés à sa place.
            crate::mail::Kind::Mbox if !vol.catalog.children(id).is_empty() => Err(tr!("boîte de courriels : ses messages, extraits comme objets enfants, sont indexés à sa place", "mailbox: its messages, extracted as child objects, are indexed in its place").into()),
            crate::mail::Kind::Mbox | crate::mail::Kind::Pst => Ok(Lecture::Flux),
            _ => Ok(Lecture::Entier),
        })
    }

    fn extraire(&self, vol: &Arc<Volume>, id: u32, ident: &Ident, donnees: Option<&[u8]>, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<(), String> {
        if ident.is_a("PDF") {
            let data = donnees.ok_or(tr!("PDF non lu", "PDF not read"))?;
            return pdf(data, cancel, sortie);
        }
        match crate::mail::kind(ident, &vol.node(id).ext()) {
            Some(kind) => crate::mail::texts(vol, id, kind, donnees, cancel, sortie),
            None => Ok(()),
        }
    }
}

/// Texte d'un PDF, page par page, d'après les glyphes que dessine son
/// contenu (hayro) et leur caractère Unicode : le texte invisible d'une
/// numérisation avec reconnaissance de caractères compte aussi. Les mots et
/// les lignes sont reconstitués d'après la place des glyphes.
pub fn pdf(data: &[u8], cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<(), String> {
    use hayro::hayro_interpret::{interpret_page, Context, InterpreterCache, InterpreterSettings, TransformExt};
    use hayro::hayro_syntax::Pdf;
    use hayro::kurbo::Rect;
    let doc = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Pdf::new(Arc::new(data.to_vec()))))
        .map_err(|_| tr!("PDF illisible : structure incohérente", "unreadable PDF: inconsistent structure").to_string())?
        .map_err(|_| tr!("PDF illisible ou protégé par un mot de passe", "PDF unreadable or password-protected").to_string())?;
    let pages = doc.pages();
    let n = pages.len();
    let width = n.to_string().len();
    for (i, page) in pages.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let texte = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let cache = InterpreterCache::new();
            let (w, h) = page.render_dimensions();
            let mut ctx = Context::new(page.initial_transform(true).to_kurbo(), Rect::new(0.0, 0.0, w as f64, h as f64), &cache, page.xref(), InterpreterSettings::default());
            let mut r = Releve::default();
            interpret_page(page, &mut ctx, &mut r);
            r.texte
        }))
        .unwrap_or_default();
        sortie(if n > 1 { trf!("page {:0width$} sur {n}", "page {:0width$} of {n}", i + 1) } else { String::new() }, texte);
    }
    Ok(())
}

/// Relevé des glyphes d'une page.
#[derive(Default)]
struct Releve {
    texte: String,
    /// Glyphe précédent : fin (point), taille du corps, direction de la ligne.
    dernier: Option<(hayro::kurbo::Point, f64, hayro::kurbo::Vec2)>,
    /// Début et longueur de la dernière suite remplie : un contour du même texte n'est pas relevé deux fois.
    derniere_suite: Option<(hayro::kurbo::Point, usize)>,
}

impl Releve {
    fn glyphe(&mut self, t: hayro::kurbo::Affine, unicode: Option<String>, avance: f64) {
        use hayro::kurbo::Point;
        let o = t * Point::ZERO;
        let haut = t * Point::new(0.0, 1000.0) - o;
        let corps = haut.length();
        if !corps.is_finite() || corps < 1e-6 {
            return;
        }
        let ligne = t * Point::new(1000.0, 0.0) - o;
        let dir = if ligne.length() > 1e-9 { ligne / ligne.length() } else { hayro::kurbo::Vec2::new(1.0, 0.0) };
        let fin = t * Point::new(avance, 0.0);
        if let Some((prec, h, d)) = self.dernier {
            let v = o - prec;
            let le_long = v.dot(d);
            let travers = v.cross(d).abs();
            if travers > 0.6 * h {
                if !self.texte.ends_with('\n') {
                    self.texte.push('\n');
                }
            } else if le_long < -2.0 * h {
                // Retour loin en arrière sur la même hauteur : une autre colonne.
                if !self.texte.ends_with('\n') {
                    self.texte.push('\n');
                }
            } else if le_long > 0.2 * h && !self.texte.ends_with([' ', '\n']) {
                self.texte.push(' ');
            }
        }
        if let Some(u) = unicode {
            for c in u.chars() {
                // Caractères de contrôle et de la zone privée : rien de lisible.
                if !c.is_control() && !('\u{E000}'..='\u{F8FF}').contains(&c) {
                    self.texte.push(c);
                }
            }
        }
        self.dernier = Some((fin, corps, dir));
    }
}

impl<'a> hayro::hayro_interpret::Device<'a> for Releve {
    fn draw_path(&mut self, _: &hayro::kurbo::BezPath, _: hayro::hayro_interpret::DrawProps<'a>, _: &hayro::hayro_interpret::DrawMode) {}
    fn push_clip_path(&mut self, _: &hayro::hayro_interpret::ClipPath) {}
    fn push_transparency_group(&mut self, _: f32, _: Option<hayro::hayro_interpret::SoftMask<'a>>, _: hayro::hayro_interpret::BlendMode) {}
    fn draw_glyph_run(&mut self, run: &hayro::hayro_interpret::font::GlyphRun<'_, 'a>, props: hayro::hayro_interpret::DrawProps<'a>, mode: &hayro::hayro_interpret::DrawMode) {
        use hayro::hayro_interpret::font::Glyph;
        use hayro::hayro_interpret::hayro_cmap::BfString;
        let glyphs = run.glyphs();
        let Some(first) = glyphs.first() else { return };
        let debut = (props.transform * first.transform()) * hayro::kurbo::Point::ZERO;
        // Texte rempli puis contourné (mode 2) : la seconde suite est la même.
        if matches!(mode, hayro::hayro_interpret::DrawMode::Stroke(_)) && self.derniere_suite.is_some_and(|(p, n)| n == glyphs.len() && (p - debut).hypot() < 1e-3) {
            return;
        }
        for g in glyphs {
            let unicode = g.as_unicode().map(|b| match b {
                BfString::Char(c) => c.to_string(),
                BfString::String(s) => s,
            });
            let avance = match &**g {
                Glyph::Outline(o) => o.advance_width(),
                Glyph::Type3(t) => t.advance_width(),
            }
            .unwrap_or(500.0) as f64;
            self.glyphe(props.transform * g.transform(), unicode, avance);
        }
        self.derniere_suite = Some((debut, glyphs.len()));
    }
    fn draw_image(&mut self, _: hayro::hayro_interpret::Image<'a, '_>, _: hayro::hayro_interpret::ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Une recherche que plus rien n'attend est arrêtée ; celle qu'on attend continue.
    #[test]
    fn recherche_abandonnee_arretee() {
        let mut c = Contenu::default();
        let (ancienne, attendue) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let vieux = Instant::now().checked_sub(ABANDON + Duration::from_millis(10)).unwrap();
        {
            let mut d = c.demandees.lock().unwrap();
            let en_cours = |arret: &Arc<AtomicBool>| EnCours { arret: arret.clone(), attendue: vieux, fait: Arc::new(AtomicU64::new(40)), total: 100 };
            d.insert(Demande::mots("mat"), en_cours(&ancienne));
            d.insert(Demande::new("ma.in", true), en_cours(&attendue));
        }
        assert_eq!(c.avancement(&Demande::new("ma.in", true)), Some(0.4));
        assert!(c.reponse(&Demande::new("ma.in", true)).is_none());
        assert!(ancienne.load(Ordering::Relaxed), "plus attendue : arrêtée");
        assert!(!attendue.load(Ordering::Relaxed));
        assert!(!c.demandees.lock().unwrap().contains_key(&Demande::mots("mat")), "arrêtée : relancée si on la redemande");
        assert_eq!(c.avancement(&Demande::mots("mat")), None);
        // L'index change : ce qui est en cours s'arrête.
        c.remplacer(None, HashMap::new());
        assert!(attendue.load(Ordering::Relaxed));
        assert!(c.demandees.lock().unwrap().is_empty());
    }

    /// PDF minimal d'une page : le texte donné, en Helvetica (police standard, non incorporée).
    pub(crate) fn pdf_simple(lignes: &[&str]) -> Vec<u8> {
        let mut flux = String::from("BT /F1 12 Tf 72 720 Td 14 TL\n");
        for l in lignes {
            flux.push_str(&format!("({}) Tj T*\n", l.replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)")));
        }
        flux.push_str("ET");
        let objets = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_string(),
            format!("<< /Length {} >>\nstream\n{flux}\nendstream", flux.len()),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        ];
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut places = Vec::new();
        for (i, o) in objets.iter().enumerate() {
            places.push(out.len());
            out.extend(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objets.len() + 1).as_bytes());
        for p in places {
            out.extend(format!("{p:010} 00000 n \n").as_bytes());
        }
        out.extend(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objets.len() + 1).as_bytes());
        out
    }

    #[test]
    fn texte_d_un_pdf() {
        let data = pdf_simple(&["Virement de 3000 euros", "pour Jean Dupont"]);
        let mut parts = Vec::new();
        pdf(&data, &AtomicBool::new(false), &mut |n, t| parts.push((n, t))).unwrap();
        assert_eq!(parts.len(), 1);
        let t = &parts[0].1;
        assert!(t.contains("Virement de 3000 euros"), "{t:?}");
        assert!(t.contains("pour Jean Dupont"), "{t:?}");
        assert!(t.contains('\n'), "{t:?}");
        assert!(pdf(b"pas un pdf", &AtomicBool::new(false), &mut |_, _| {}).is_err());
    }
}

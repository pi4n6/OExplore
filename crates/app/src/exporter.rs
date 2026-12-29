//! Menu Fichier > « Exporter les éléments sélectionnés… » (et « Exporter… » du
//! clic droit, de l'arborescence et du panneau Propriétés) : la fenêtre qui
//! demande où exporter, et le plan de l'export.
//!
//! Les éléments sélectionnés sont des fichiers ou des dossiers ; un dossier est
//! exporté avec tout son contenu, sous-dossiers compris, à toute profondeur.
//!
//! - Sans « Exporter avec l'arborescence », tous les fichiers sont copiés
//!   directement dans le dossier de destination, sans leurs dossiers ; un nom
//!   déjà pris reçoit un numéro en tête (« 1_nom »), rien n'est écrasé.
//! - Avec, chaque élément est copié à son emplacement d'origine, recréé sous
//!   le dossier de destination : un dossier par partition (« Partition 2 »),
//!   puis le chemin dans la preuve. Les dossiers exportés sont recréés, même
//!   vides.
//!
//! Les objets enfants d'un conteneur (archive, document, courriel…) déjà
//! extraits ne sont exportés que si on le demande (case de la fenêtre, ou
//! « Exporter avec les objets enfants… » du clic droit) ; avec l'arborescence,
//! ils vont dans un dossier voisin du conteneur, « nom (objets enfants) ».

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};

use oexplore_engine::catalog::{fmt_size, ROOT};
use oexplore_engine::Evidence;

use crate::jobs::{safe_name, Key};
use crate::theme::Palette;

/// Un élément de l'export et sa destination : un dossier est créé
/// (arborescence seulement), un fichier copié.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AExporter {
    pub key: Key,
    pub dest: PathBuf,
    pub dossier: bool,
}

/// Les éléments d'un export : ceux de la sélection et, pour un dossier, tout
/// ce qu'il contient (sous-dossiers et fichiers, à toute profondeur). Les
/// objets enfants d'un conteneur n'y sont qu'avec `enfants`. Chaque élément
/// une fois, chacun après son parent, dans l'ordre de la sélection puis du
/// catalogue.
pub fn elements(ev: &Evidence, selection: &[Key], enfants: bool) -> Vec<Key> {
    let mut seen: HashSet<Key> = HashSet::new();
    let mut out = Vec::new();
    for &k in selection {
        let Some(vol) = ev.volumes.get(k.0 as usize).filter(|v| (k.1 as usize) < v.catalog.nodes.len()) else { continue };
        if !seen.insert(k) {
            continue;
        }
        out.push(k);
        let cat = &vol.catalog;
        let ouvrir = |id: u32| cat.nodes[id as usize].is_dir || (enfants && !cat.children(id).is_empty());
        if !ouvrir(k.1) {
            continue;
        }
        // En profondeur, dans l'ordre du catalogue ; `seen` protège d'un catalogue
        // incohérent (un élément rattaché deux fois).
        let mut pile: Vec<u32> = cat.children(k.1).iter().rev().copied().collect();
        while let Some(id) = pile.pop() {
            if !seen.insert((k.0, id)) {
                continue;
            }
            out.push((k.0, id));
            if ouvrir(id) {
                pile.extend(cat.children(id).iter().rev().copied());
            }
        }
    }
    out
}

/// Ce que l'export copiera, pour la fenêtre.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Apercu {
    pub fichiers: usize,
    pub dossiers: usize,
    /// Taille déclarée des fichiers, en octets.
    pub octets: u64,
    /// Fichiers dont des objets enfants ont été extraits.
    pub conteneurs: usize,
}

impl Apercu {
    pub fn de(ev: &Evidence, elements: &[Key]) -> Apercu {
        let mut a = Apercu::default();
        for k in elements {
            let vol = &ev.volumes[k.0 as usize];
            let n = vol.node(k.1);
            if n.is_dir {
                a.dossiers += 1;
            } else {
                a.fichiers += 1;
                a.octets = a.octets.saturating_add(n.size);
                if !vol.catalog.children(k.1).is_empty() {
                    a.conteneurs += 1;
                }
            }
        }
        a
    }
}

/// Où va chaque élément. À plat : les fichiers dans `dest`, les dossiers ne sont
/// pas recréés. Avec l'arborescence : `dest/<partition>/<chemin d'origine>`,
/// chaque dossier exporté recréé ; les objets enfants d'un conteneur dans
/// « nom (objets enfants) », à côté de lui. Deux dossiers différents qui
/// tomberaient au même endroit (un dossier effacé et un présent du même nom,
/// des noms qui ne diffèrent que par la casse) ne sont pas fusionnés : le
/// second reçoit un numéro en tête. Les homonymes parmi les fichiers sont
/// renommés à la copie (`export::export_unique_with`).
pub fn plan(ev: &Evidence, elements: &[Key], dest: &Path, arborescence: bool) -> Vec<AExporter> {
    let mut out = Vec::with_capacity(elements.len());
    if !arborescence {
        for &k in elements {
            let n = ev.volumes[k.0 as usize].node(k.1);
            if !n.is_dir {
                out.push(AExporter { key: k, dest: dest.join(safe_name(&n.name)), dossier: false });
            }
        }
        return out;
    }
    let mut lieux = Lieux { ev, dest, memo: HashMap::new(), pris: HashMap::new() };
    for &k in elements {
        let vol = &ev.volumes[k.0 as usize];
        let n = vol.node(k.1);
        if n.is_dir {
            out.push(AExporter { key: k, dest: lieux.dossier_de(k), dossier: true });
        } else {
            let parent = lieux.dossier_de((k.0, n.parent));
            out.push(AExporter { key: k, dest: parent.join(safe_name(&n.name)), dossier: false });
        }
    }
    out
}

/// Profondeur au-delà de laquelle un chemin est tenu pour incohérent (boucle
/// dans le catalogue) : l'élément est alors rangé sous sa partition.
const PROFONDEUR_MAX: usize = 512;

/// Les dossiers de l'arborescence recréée.
struct Lieux<'a> {
    ev: &'a Evidence,
    dest: &'a Path,
    /// Par élément : le dossier où vont ses enfants (un dossier : lui-même ; un
    /// conteneur : « nom (objets enfants) » ; la racine : sa partition).
    memo: HashMap<Key, PathBuf>,
    /// Chemins déjà donnés (en minuscules : Windows et macOS ne distinguent pas
    /// la casse), et l'élément à qui.
    pris: HashMap<String, Key>,
}

impl Lieux<'_> {
    fn dossier_de(&mut self, k: Key) -> PathBuf {
        if let Some(p) = self.memo.get(&k) {
            return p.clone();
        }
        let ev = self.ev;
        let vol = &ev.volumes[k.0 as usize];
        // Les ancêtres pas encore placés, du plus proche au plus lointain.
        let mut chaine = vec![k];
        let mut cur = k.1;
        while cur != ROOT && chaine.len() <= PROFONDEUR_MAX {
            let parent = vol.catalog.nodes.get(cur as usize).map_or(ROOT, |n| n.parent);
            if self.memo.contains_key(&(k.0, parent)) {
                break;
            }
            chaine.push((k.0, parent));
            cur = parent;
        }
        for c in chaine.into_iter().rev() {
            if self.memo.contains_key(&c) {
                continue;
            }
            let (parent, nom) = if c.1 == ROOT {
                (self.dest.to_path_buf(), vol.export_name())
            } else {
                let n = vol.node(c.1);
                let parent = self.memo.get(&(c.0, n.parent)).cloned().unwrap_or_else(|| self.dossier_de((c.0, ROOT)));
                (parent, if n.is_dir { n.name.clone() } else { trf!("{} (objets enfants)", "{} (child objects)", n.name) })
            };
            let p = self.unique(&parent, &safe_name(&nom), c);
            self.memo.insert(c, p);
        }
        self.memo.get(&k).cloned().unwrap_or_else(|| self.dest.to_path_buf())
    }

    /// `parent/nom`, ou `parent/1_nom`, `parent/2_nom`… s'il est déjà pris par un autre élément.
    fn unique(&mut self, parent: &Path, nom: &str, k: Key) -> PathBuf {
        let mut n = 0usize;
        loop {
            let p = if n == 0 { parent.join(nom) } else { parent.join(format!("{n}_{nom}")) };
            let cle = p.to_string_lossy().to_lowercase();
            match self.pris.get(&cle) {
                Some(autre) if *autre != k => n += 1,
                _ => {
                    self.pris.insert(cle, k);
                    return p;
                }
            }
        }
    }
}

// ------------------------------------------------------------------- fenêtre

/// Ce qui est gardé d'un lancement à l'autre : le dernier dossier de
/// destination et le choix de l'arborescence.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub destination: String,
    pub arborescence: bool,
}

/// Ce que la fenêtre demande, une fois tout vérifié.
#[derive(Clone, Debug, PartialEq)]
pub struct Demande {
    /// Les éléments sélectionnés (pas encore leur contenu).
    pub selection: Vec<Key>,
    pub destination: PathBuf,
    pub arborescence: bool,
    pub enfants: bool,
}

/// Dossier de destination tel qu'il est saisi ou collé : sans espaces autour,
/// ni les guillemets que met « Copier en tant que chemin d'accès » de Windows.
pub fn destination_saisie(texte: &str) -> PathBuf {
    crate::rapport::emplacement_saisi(texte)
}

/// Ce que donne la vérification du dossier de destination : le dossier, et
/// s'il contient déjà quelque chose ; sinon, pourquoi il ne convient pas.
pub type Verifie = Result<(PathBuf, bool), String>;

/// Vérifie le dossier de destination : chemin complet, dossier existant, hors
/// de la preuve. Rend le dossier, et s'il contient déjà quelque chose.
pub fn verifier(texte: &str) -> Verifie {
    let dest = destination_saisie(texte);
    if dest.as_os_str().is_empty() {
        return Err(tr!("Choisissez le dossier de destination (bouton « Parcourir… », ou collez un chemin).", "Choose the destination folder (“Browse…” button, or paste a path).").into());
    }
    if !dest.is_absolute() {
        return Err(tr!("Donnez le chemin complet du dossier de destination.", "Give the full path of the destination folder.").into());
    }
    if !dest.is_dir() {
        return Err(trf!("Dossier introuvable : {}.", "Folder not found: {}.", dest.display()));
    }
    if let Some(refus) = crate::garde::refus(&dest) {
        return Err(trf!("Emplacement refusé : {refus}", "Location refused: {refus}"));
    }
    let occupe = std::fs::read_dir(&dest).map(|mut d| d.next().is_some()).unwrap_or(false);
    Ok((dest, occupe))
}

/// Ce que la fenêtre sait de la sélection, calculé une fois.
#[derive(Clone, Copy, Debug, Default)]
struct Cache {
    /// La preuve (son adresse) et la case des objets enfants pour lesquelles il a été calculé.
    preuve: usize,
    enfants: bool,
    apercu: Apercu,
    /// Le premier fichier exporté, pour l'exemple de destination.
    premier: Option<Key>,
    sel_fichiers: usize,
    sel_dossiers: usize,
}

/// Fenêtre « Exporter les éléments sélectionnés ».
#[derive(Default)]
pub struct Fenetre {
    pub open: bool,
    /// Les éléments sélectionnés à l'ouverture de la fenêtre.
    pub selection: Vec<Key>,
    pub destination: String,
    pub arborescence: bool,
    /// Exporter aussi les objets enfants des conteneurs.
    pub enfants: bool,
    /// Ce que l'export copiera, refait seulement quand la preuve ou la case des
    /// objets enfants change (une sélection peut compter des millions d'éléments).
    apercu: Option<Cache>,
    /// Conteneurs parmi les fichiers exportés sans les objets enfants : la case
    /// n'est proposée que s'il y en a.
    conteneurs: usize,
    /// Dernière vérification : le texte vérifié, et ce qu'elle a donné.
    verifie: Option<(String, Verifie)>,
}

impl Fenetre {
    /// Ouvre la fenêtre sur ces éléments. Le dossier de destination et
    /// l'arborescence reprennent ceux de la session, sinon ceux du dernier
    /// export ; `enfants` : les objets enfants des conteneurs sont cochés
    /// (« Exporter avec les objets enfants… »).
    pub fn ouvrir(&mut self, selection: Vec<Key>, enfants: bool, prefs: &Preferences) {
        if self.destination.is_empty() {
            self.destination = prefs.destination.clone();
            self.arborescence = prefs.arborescence;
        }
        self.selection = selection;
        self.enfants = enfants;
        self.apercu = None;
        self.conteneurs = 0;
        self.verifie = None;
        self.open = true;
    }

    fn verification(&mut self) -> Verifie {
        if self.verifie.as_ref().is_none_or(|(t, _)| *t != self.destination) {
            self.verifie = Some((self.destination.clone(), verifier(&self.destination)));
        }
        self.verifie.as_ref().map_or_else(|| Err(String::new()), |v| v.1.clone())
    }

    /// L'aperçu, refait seulement quand la preuve ou la case des objets enfants change.
    fn apercu(&mut self, ev: &Evidence) -> Cache {
        let preuve = ev as *const Evidence as usize;
        if self.apercu.as_ref().is_none_or(|c| c.preuve != preuve || c.enfants != self.enfants) {
            // Une sélection d'une autre preuve (fermée entre-temps) : rien à exporter.
            self.selection.retain(|k| ev.volumes.get(k.0 as usize).is_some_and(|v| (k.1 as usize) < v.catalog.nodes.len()));
            let sel_dossiers = self.selection.iter().filter(|k| ev.volumes[k.0 as usize].node(k.1).is_dir).count();
            let els = elements(ev, &self.selection, self.enfants);
            let apercu = Apercu::de(ev, &els);
            let premier = els.iter().copied().find(|k| !ev.volumes[k.0 as usize].node(k.1).is_dir);
            if !self.enfants {
                self.conteneurs = apercu.conteneurs;
            } else if self.conteneurs == 0 {
                self.conteneurs = Apercu::de(ev, &elements(ev, &self.selection, false)).conteneurs;
            }
            self.apercu = Some(Cache { preuve, enfants: self.enfants, apercu, premier, sel_fichiers: self.selection.len() - sel_dossiers, sel_dossiers });
        }
        self.apercu.unwrap_or_default()
    }

    /// Dessine la fenêtre ; rend la demande quand « Exporter » est cliqué et que
    /// tout est en ordre. `empreinte` : Réglages > Paramètres > Export ;
    /// `occupe` : pourquoi un traitement ne peut pas être lancé maintenant.
    pub fn ui(&mut self, ctx: &egui::Context, ev: &Evidence, empreinte: bool, occupe: Option<&str>, pal: &Palette) -> Option<Demande> {
        if !self.open {
            return None;
        }
        let Cache { apercu, premier, sel_fichiers, sel_dossiers, .. } = self.apercu(ev);
        let verif = self.verification();
        let (mut open, mut exporter, mut annuler, mut parcourir) = (true, false, false, false);
        let weak = |ui: &mut egui::Ui, t: &str| {
            ui.add(egui::Label::new(RichText::new(t).small().color(pal.weak)).wrap());
        };
        egui::Window::new(tr!("Exporter les éléments sélectionnés", "Export selected items")).open(&mut open).collapsible(false).resizable(false).default_width(560.0).show(ctx, |ui| {
            let mut parts = Vec::new();
            if sel_fichiers > 0 {
                parts.push(trf!("{sel_fichiers} fichier(s)", "{sel_fichiers} file(s)"));
            }
            if sel_dossiers > 0 {
                parts.push(trf!("{sel_dossiers} dossier(s), exporté(s) avec tout leur contenu", "{sel_dossiers} folder(s), exported with all their content"));
            }
            ui.label(trf!("{} élément(s) sélectionné(s) : {}.", "{} item(s) selected: {}.", self.selection.len(), parts.join(" et ")));
            let mut copie = trf!("À copier : {} fichier(s), {}", "To copy: {} file(s), {}", apercu.fichiers, fmt_size(apercu.octets));
            if self.arborescence && apercu.dossiers > 0 {
                copie.push_str(&trf!(" ; {} dossier(s) recréé(s)", "; {} folder(s) recreated", apercu.dossiers));
            }
            ui.label(format!("{copie}."));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(tr!("Dossier de destination", "Destination folder"));
                ui.add(egui::TextEdit::singleline(&mut self.destination).desired_width(300.0).hint_text(tr!("chemin du dossier", "folder path")))
                    .on_hover_text(tr!("Dossier où les éléments sont copiés ; un chemin peut être collé ici.", "Folder where the items are copied; a path can be pasted here."));
                parcourir = ui.button(tr!("Parcourir…", "Browse…")).clicked();
            });
            ui.add_space(4.0);
            ui.checkbox(&mut self.arborescence, tr!("Exporter avec l'arborescence", "Export with the tree structure")).on_hover_text(
                tr!("Recrée sous le dossier de destination l'arborescence des fichiers et dossiers exportés : un dossier par partition, puis le chemin \
                 de chaque élément dans la preuve. Les dossiers exportés sont recréés, même vides.", "Recreates under the destination folder the tree structure of the exported files and folders: one folder per partition, then the path of each item in the evidence. Exported folders are recreated, even if empty."),
            );
            if self.arborescence {
                weak(ui, tr!("Chaque élément est copié à son emplacement d'origine, recréé sous le dossier de destination : partition, puis chemin dans la preuve.", "Each item is copied to its original location, recreated under the destination folder: partition, then path in the evidence."));
            } else {
                weak(ui, tr!("Tous les fichiers sont copiés directement dans le dossier de destination, sans leurs dossiers ; un nom déjà pris reçoit un numéro en tête (« 1_nom »).", "All files are copied directly into the destination folder, without their folders; a name already taken receives a number in front (“1_name”)."));
            }
            if self.conteneurs > 0 || self.enfants {
                ui.checkbox(&mut self.enfants, trf!("Avec les objets enfants des conteneurs ({} conteneur(s))", "With the containers' child objects ({} container(s))", self.conteneurs)).on_hover_text(
                    tr!("Archives, documents, courriels… dont les objets enfants ont été extraits : leur contenu est exporté aussi, à toute profondeur. \
                     Avec l'arborescence, il va dans un dossier voisin du conteneur, « nom (objets enfants) ».", "Archives, documents, emails… whose child objects have been extracted: their content is exported too, at any depth. With the tree structure, it goes into a folder next to the container, “name (child objects)”."),
                );
            }
            if let (Ok((dest, occupe_deja)), Some(k)) = (&verif, premier) {
                let exemple = plan(ev, &[k], dest, self.arborescence);
                if let Some(e) = exemple.first() {
                    weak(ui, &trf!("Par exemple : {}", "For example: {}", e.dest.display()));
                }
                if *occupe_deja {
                    weak(ui, tr!("Ce dossier n'est pas vide : rien n'y sera écrasé (un nom déjà pris reçoit un numéro en tête).", "This folder is not empty: nothing in it will be overwritten (a name already taken receives a number in front)."));
                }
            }
            weak(
                ui,
                if empreinte {
                    tr!("Dans le dossier de destination : un CSV des colonnes affichées dans l'onglet, avec le SHA-256 de chaque copie (Réglages > Paramètres > Export), et une fiche d'export.", "In the destination folder: a CSV of the columns shown in the tab, with the SHA-256 of each copy (Settings > Preferences > Export), and an export sheet.")
                } else {
                    tr!("Dans le dossier de destination : un CSV des colonnes affichées dans l'onglet, sans empreinte (Réglages > Paramètres > Export), et une fiche d'export.", "In the destination folder: a CSV of the columns shown in the tab, without hash (Settings > Preferences > Export), and an export sheet.")
                },
            );
            if let Err(e) = &verif {
                ui.colored_label(pal.deleted, e);
            }
            if apercu.fichiers == 0 && !(self.arborescence && apercu.dossiers > 0) {
                ui.colored_label(pal.deleted, tr!("Rien à copier : la sélection ne contient aucun fichier.", "Nothing to copy: the selection contains no file."));
            }
            if let Some(raison) = occupe {
                ui.colored_label(ui.visuals().warn_fg_color, raison);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let rien = apercu.fichiers == 0 && !(self.arborescence && apercu.dossiers > 0);
                exporter = ui
                    .add_enabled(verif.is_ok() && !rien && occupe.is_none(), egui::Button::new(trf!("Exporter ({} fichier(s))", "Export ({} file(s))", apercu.fichiers)))
                    .on_disabled_hover_text(tr!("Voir le message ci-dessus", "See the message above"))
                    .clicked();
                annuler = ui.button(tr!("Annuler", "Cancel")).clicked();
            });
        });
        if parcourir {
            let mut d = rfd::FileDialog::new().set_title(tr!("Dossier de destination de l'export", "Export destination folder"));
            let lieu = destination_saisie(&self.destination);
            if lieu.is_dir() {
                d = d.set_directory(&lieu);
            }
            if let Some(dir) = d.pick_folder() {
                self.destination = dir.display().to_string();
            }
            self.verifie = None;
        }
        if !open || annuler {
            self.open = false;
            return None;
        }
        if !exporter {
            return None;
        }
        // Vérifié de nouveau au clic : le dossier a pu disparaître entre-temps.
        self.verifie = None;
        let (destination, _) = self.verification().ok()?;
        self.open = false;
        Some(Demande { selection: self.selection.clone(), destination, arborescence: self.arborescence, enfants: self.enfants })
    }

    /// Ce qui est gardé d'un lancement à l'autre.
    pub fn preferences(&self) -> Preferences {
        Preferences { destination: destination_saisie(&self.destination).display().to_string(), arborescence: self.arborescence }
    }
}

/// Comment l'export range ses fichiers, pour la fiche d'export et le journal.
pub fn disposition(arborescence: bool, enfants: bool) -> String {
    trf!(
        "{} ; objets enfants des conteneurs : {}", "{}; containers' child objects: {}",
        if arborescence {
            tr!("arborescence recréée (un dossier par partition, puis le chemin d'origine dans la preuve)", "tree structure recreated (one folder per partition, then the original path in the evidence)")
        } else {
            tr!("à plat (tous les fichiers dans le dossier de destination, sans leurs dossiers)", "flat (all files in the destination folder, without their folders)")
        },
        if enfants { tr!("exportés", "exported") } else { tr!("non exportés", "not exported") }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    use oexplore_engine::container;

    /// Archive ZIP « stockée » (sans compression), pour les essais.
    fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let crc = crc32(data);
            let offset = out.len() as u32;
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend([20u8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend(crc.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(*data);
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend([20u8, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend(crc.to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend([0u8; 12]);
            central.extend(offset.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_len = central.len() as u32;
        out.extend(&central);
        let n = entries.len() as u16;
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend(n.to_le_bytes());
        out.extend(n.to_le_bytes());
        out.extend(cd_len.to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }

    /// Un dossier examiné en mode logique : deux sous-dossiers (dont un vide),
    /// des homonymes, une archive dont les objets enfants sont extraits.
    fn preuve(dir: &Path) -> Evidence {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir.join("Docs/Sous")).unwrap();
        std::fs::create_dir_all(dir.join("Docs/Vide")).unwrap();
        std::fs::create_dir_all(dir.join("Autre")).unwrap();
        std::fs::write(dir.join("Docs/a.txt"), b"a").unwrap();
        std::fs::write(dir.join("Docs/Sous/b.txt"), b"bb").unwrap();
        std::fs::write(dir.join("Autre/a.txt"), b"autre a").unwrap();
        std::fs::File::create(dir.join("Docs/lot.zip")).unwrap().write_all(&zip_stored(&[("x/c.txt", b"c")])).unwrap();
        let ev = oexplore_engine::open_logical(dir, &|_, _, _| {}).unwrap();
        let lot = ev.volumes[0].catalog.find_path("/Docs/lot.zip").unwrap();
        let out = container::expand(&ev, &[(0usize, lot)], &container::Options::default(), &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {});
        out.ev.expect("objets enfants extraits")
    }

    fn chemins(ev: &Evidence, keys: &[Key]) -> Vec<String> {
        keys.iter().map(|k| ev.volumes[k.0 as usize].catalog.path(k.1)).collect()
    }

    fn rel(plan: &[AExporter], base: &Path) -> Vec<(String, bool)> {
        plan.iter().map(|e| (e.dest.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"), e.dossier)).collect()
    }

    #[test]
    fn un_dossier_avec_tout_son_contenu() {
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-contenu-{}", std::process::id()));
        let ev = preuve(&dir.join("preuve"));
        let cat = &ev.volumes[0].catalog;
        let docs = (0u16, cat.find_path("/Docs").unwrap());
        let a = (0u16, cat.find_path("/Docs/a.txt").unwrap());
        let autre = (0u16, cat.find_path("/Autre/a.txt").unwrap());
        // Le dossier, puis son contenu en profondeur ; un fichier déjà dans un
        // dossier sélectionné n'est compté qu'une fois ; pas d'objets enfants.
        let els = elements(&ev, &[docs, a, autre], false);
        let mut vus = chemins(&ev, &els);
        assert_eq!(vus.remove(0), "/Docs");
        assert_eq!(vus.last().map(String::as_str), Some("/Autre/a.txt"));
        vus.sort();
        assert_eq!(vus, ["/Autre/a.txt", "/Docs/Sous", "/Docs/Sous/b.txt", "/Docs/Vide", "/Docs/a.txt", "/Docs/lot.zip"]);
        let ap = Apercu::de(&ev, &els);
        assert_eq!((ap.fichiers, ap.dossiers, ap.octets, ap.conteneurs), (4, 3, 1 + 2 + 7 + cat.nodes[cat.find_path("/Docs/lot.zip").unwrap() as usize].size, 1));
        // Chacun après son parent.
        for (i, k) in els.iter().enumerate() {
            let parent = (k.0, cat.nodes[k.1 as usize].parent);
            if let Some(j) = els.iter().position(|x| *x == parent) {
                assert!(j < i, "{}", cat.path(k.1));
            }
        }
        // Avec les objets enfants : le contenu de l'archive aussi.
        let avec = chemins(&ev, &elements(&ev, &[docs], true));
        assert!(avec.iter().any(|p| p == "/Docs/lot.zip/x/c.txt"), "{avec:?}");
        assert!(!chemins(&ev, &els).iter().any(|p| p.contains("c.txt")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_a_plat_et_avec_l_arborescence() {
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-plan-{}", std::process::id()));
        let ev = preuve(&dir.join("preuve"));
        let cat = &ev.volumes[0].catalog;
        let docs = (0u16, cat.find_path("/Docs").unwrap());
        let autre = (0u16, cat.find_path("/Autre/a.txt").unwrap());
        let dest = Path::new("/dest");
        let partition = safe_name(&ev.volumes[0].export_name());

        // À plat : les fichiers seuls, directement dans le dossier de destination.
        let els = elements(&ev, &[docs, autre], false);
        let p = plan(&ev, &els, dest, false);
        let mut vus = rel(&p, dest);
        vus.sort();
        let f = |s: &str| (s.to_string(), false);
        assert_eq!(vus, [f("a.txt"), f("a.txt"), f("b.txt"), f("lot.zip")]);

        // À côté du dossier examiné : la copie n'est jamais rangée dans la preuve elle-même.
        let voisin = std::fs::canonicalize(&dir).unwrap();
        let racine = std::fs::canonicalize(&ev.path).unwrap();
        assert_eq!(racine.parent(), Some(voisin.as_path()));
        assert!(plan(&ev, &els, &voisin, true).iter().all(|e| !e.dest.starts_with(&racine)));
        assert!(partition.starts_with("Dossier « "), "{partition}");

        // Avec l'arborescence : dossier ou partition, puis chemin d'origine ; dossiers recréés, même vides.
        let p = plan(&ev, &els, dest, true);
        let vus = rel(&p, dest);
        let attendu = |s: &str| format!("{partition}/{s}");
        for (chemin, dossier) in [("Docs", true), ("Docs/Sous", true), ("Docs/Vide", true), ("Docs/a.txt", false), ("Docs/Sous/b.txt", false), ("Docs/lot.zip", false), ("Autre/a.txt", false)] {
            assert!(vus.contains(&(attendu(chemin), dossier)), "{chemin} : {vus:?}");
        }
        assert_eq!(vus.len(), 7);
        // Un dossier vient avant son contenu.
        let pos = |s: &str| vus.iter().position(|v| v.0 == attendu(s)).unwrap();
        assert!(pos("Docs") < pos("Docs/Sous") && pos("Docs/Sous") < pos("Docs/Sous/b.txt"));

        // Avec les objets enfants : à côté du conteneur, dans « nom (objets enfants) ».
        let p = plan(&ev, &elements(&ev, &[docs], true), dest, true);
        let vus = rel(&p, dest);
        assert!(vus.contains(&(attendu("Docs/lot.zip"), false)), "{vus:?}");
        assert!(vus.contains(&(attendu("Docs/lot.zip (objets enfants)/x"), true)), "{vus:?}");
        assert!(vus.contains(&(attendu("Docs/lot.zip (objets enfants)/x/c.txt"), false)), "{vus:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Deux dossiers différents au même chemin (même nom à la casse près, que
    /// Windows et macOS confondent) ne sont pas fusionnés : le second reçoit un
    /// numéro en tête, et son contenu le suit.
    #[test]
    fn dossiers_homonymes_pas_fusionnes() {
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-homonymes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Rep/Sous")).unwrap();
        // Windows et macOS (par défaut) ne distinguent pas la casse : « SOUS »
        // y serait « Sous », et le cas ne peut pas être fabriqué sur le disque
        // de l'essai. Il vient d'une preuve (ext4…), et reste vérifié sous Linux.
        if dir.join("Rep/SOUS").exists() {
            eprintln!("système de fichiers insensible à la casse : essai sans objet ici");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        std::fs::create_dir_all(dir.join("Rep/SOUS")).unwrap();
        std::fs::write(dir.join("Rep/Sous/x.txt"), b"x").unwrap();
        std::fs::write(dir.join("Rep/SOUS/y.txt"), b"y").unwrap();
        let ev = oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let cat = &ev.volumes[0].catalog;
        let rep = (0u16, cat.find_path("/Rep").unwrap());
        let dest = Path::new("/d");
        let p = plan(&ev, &elements(&ev, &[rep], false), dest, true);
        let partition = safe_name(&ev.volumes[0].export_name());
        let vus: Vec<String> = rel(&p, dest).into_iter().map(|(c, _)| c.trim_start_matches(&format!("{partition}/")).to_string()).collect();
        // L'un garde son nom, l'autre est numéroté ; chacun garde son propre fichier.
        let (garde, numerote) = if vus.contains(&"Rep/Sous".to_string()) { ("Sous", "1_SOUS") } else { ("SOUS", "1_Sous") };
        let fichier = |d: &str| if d.ends_with("Sous") { "x.txt" } else { "y.txt" };
        for d in [garde, numerote] {
            assert!(vus.contains(&format!("Rep/{d}")), "{d} : {vus:?}");
            assert!(vus.contains(&format!("Rep/{d}/{}", fichier(d))), "{d} : {vus:?}");
        }
        assert_eq!(vus.len(), 5, "{vus:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// L'export de bout en bout : un dossier sélectionné et un fichier d'un
    /// autre dossier. À plat, tous les fichiers dans la destination (l'homonyme
    /// renommé) ; avec l'arborescence, chacun à son chemin d'origine, dossiers
    /// recréés même vides, une ligne du CSV par dossier et par fichier.
    #[test]
    fn export_de_bout_en_bout() {
        use crate::jobs::{spawn_export, Bus, ExportContext, Job, JobKind, Manifeste, Msg};
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-bout-{}", std::process::id()));
        let ev = std::sync::Arc::new(preuve(&dir.join("preuve")));
        let cat = &ev.volumes[0].catalog;
        let docs = (0u16, cat.find_path("/Docs").unwrap());
        let autre = (0u16, cat.find_path("/Autre/a.txt").unwrap());
        let partition = safe_name(&ev.volumes[0].export_name());
        let lancer = |plan: Vec<AExporter>, out: &Path, keys: &[Key]| -> (Vec<String>, String, String) {
            std::fs::create_dir_all(out).unwrap();
            let tableau = crate::tab::TableauExport {
                titres: vec!["Nom".into()],
                lignes: keys.iter().map(|k| (*k, vec![ev.volumes[0].node(k.1).name.clone()])).collect(),
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let bus = Bus::new(tx, egui::Context::default());
            let manifeste = Manifeste { tableau, empreinte: true, demande: vec![format!("Disposition : {}", disposition(true, false))] };
            spawn_export(bus, Job::new(12, JobKind::Export, "export"), ev.clone(), plan, out.to_path_buf(), ExportContext::default(), manifeste, "Export");
            let mut logs = Vec::new();
            loop {
                match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("fin de l'export") {
                    Msg::Log(l) | Msg::Notice(l) => logs.push(l),
                    Msg::JobDone(12) => break,
                    _ => {}
                }
            }
            let lire = |ext: &str| {
                let p = std::fs::read_dir(out).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("oexplore_export_")) && p.extension().is_some_and(|e| e == ext)).unwrap();
                std::fs::read_to_string(p).unwrap()
            };
            (logs, lire("csv"), lire("txt"))
        };
        let els = elements(&ev, &[docs, autre], false);

        // À plat.
        let out = dir.join("a_plat");
        let (logs, csv, _) = lancer(plan(&ev, &els, &out, false), &out, &els);
        assert!(logs.iter().any(|l| l.starts_with("Export : 4 fichier(s) vers")), "{logs:?}");
        let mut noms: Vec<String> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with("oexplore_export_")).collect();
        noms.sort();
        assert_eq!(noms, ["1_a.txt", "a.txt", "b.txt", "lot.zip"], "aucun dossier, l'homonyme renommé");
        assert_eq!(csv.trim_start_matches('\u{feff}').lines().count(), 5, "titres et quatre fichiers : {csv}");

        // Avec l'arborescence.
        let out = dir.join("arborescence");
        let (logs, csv, fiche) = lancer(plan(&ev, &els, &out, true), &out, &els);
        assert!(logs.iter().any(|l| l.starts_with("Export : 4 fichier(s) et 3 dossier(s) recréé(s) vers")), "{logs:?}");
        let base = out.join(&partition);
        assert_eq!(std::fs::read(base.join("Docs/a.txt")).unwrap(), b"a");
        assert_eq!(std::fs::read(base.join("Docs/Sous/b.txt")).unwrap(), b"bb");
        assert_eq!(std::fs::read(base.join("Autre/a.txt")).unwrap(), b"autre a");
        assert!(base.join("Docs/lot.zip").is_file());
        assert!(base.join("Docs/Vide").is_dir(), "dossier vide recréé");
        assert!(!base.join("Docs/lot.zip (objets enfants)").exists(), "objets enfants non demandés");
        let lignes: Vec<&str> = csv.trim_start_matches('\u{feff}').lines().collect();
        assert_eq!(lignes.len(), 8, "titres, trois dossiers et quatre fichiers : {csv}");
        assert_eq!(lignes[1], "\"Docs\";\"\"", "un dossier, sans empreinte");
        assert!(lignes.iter().any(|l| l.starts_with("\"b.txt\";\"") && l.len() > 70), "{csv}");
        assert!(fiche.contains("Dossiers recréés : 3") && fiche.contains("Disposition : arborescence recréée"), "{fiche}");
        assert!(!fiche.contains("Examinateur"), "{fiche}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn destination_verifiee() {
        assert!(verifier("").unwrap_err().contains("Choisissez"));
        assert!(verifier("relatif/dossier").unwrap_err().contains("chemin complet"));
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-dest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(verifier(&dir.display().to_string()).unwrap_err().starts_with("Dossier introuvable"));
        std::fs::create_dir_all(&dir).unwrap();
        // Collé entre guillemets (« Copier en tant que chemin d'accès » de Windows) : accepté.
        assert_eq!(verifier(&format!("  \"{}\" ", dir.display())), Ok((dir.clone(), false)));
        std::fs::write(dir.join("deja.txt"), b"x").unwrap();
        assert_eq!(verifier(&dir.display().to_string()), Ok((dir.clone(), true)), "pas vide : dit, pas refusé");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// La fenêtre : préremplie, dessinée, sans demande tant qu'« Exporter »
    /// n'est pas cliqué ; la case des objets enfants n'est proposée qu'avec des
    /// conteneurs extraits.
    #[test]
    fn fenetre_dessinee() {
        let dir = std::env::temp_dir().join(format!("oexplore-exporter-fenetre-{}", std::process::id()));
        let ev = preuve(&dir.join("preuve"));
        let cat = &ev.volumes[0].catalog;
        let docs = (0u16, cat.find_path("/Docs").unwrap());
        let mut f = Fenetre::default();
        f.ouvrir(vec![docs], false, &Preferences { destination: dir.display().to_string(), arborescence: true });
        assert!(f.open && f.arborescence && !f.enfants);
        let ctx = egui::Context::default();
        let pal = crate::theme::palette(true);
        for occupe in [None, Some("« Empreintes » en cours")] {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(f.ui(ctx, &ev, true, occupe, &pal).is_none());
            });
        }
        assert!(f.open);
        // Ce que montre la fenêtre (après sa mesure, au troisième passage).
        let mut textes = Vec::new();
        for _ in 0..3 {
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                let _ = f.ui(ctx, &ev, true, None, &pal);
            });
            textes = out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None }).collect::<Vec<_>>();
        }
        if std::env::var_os("OEXPLORE_MONTRER_FENETRE").is_some() {
            eprintln!("{textes:#?}");
        }
        for attendu in [
            "Exporter les éléments sélectionnés",
            "1 élément(s) sélectionné(s) : 1 dossier(s), exporté(s) avec tout leur contenu.",
            "Dossier de destination",
            "Parcourir…",
            "Exporter avec l'arborescence",
            "Avec les objets enfants des conteneurs (1 conteneur(s))",
            "Exporter (3 fichier(s))",
        ] {
            assert!(textes.iter().any(|t| t == attendu), "{attendu} : {textes:#?}");
        }
        // L'exemple : le premier fichier exporté, à son chemin d'origine.
        let premier = elements(&ev, &[docs], false).into_iter().find(|k| !ev.volumes[0].node(k.1).is_dir).unwrap();
        let chemin = ev.volumes[0].catalog.path(premier.1);
        let cible = chemin.split('/').filter(|c| !c.is_empty()).fold(dir.join(safe_name(&ev.volumes[0].export_name())), |p, c| p.join(c));
        let exemple = trf!("Par exemple : {}", "For example: {}", cible.display());
        assert!(textes.contains(&exemple), "{exemple} : {textes:#?}");
        assert_eq!(f.conteneurs, 1, "l'archive extraite est signalée");
        assert_eq!(f.apercu.map(|c| (c.apercu.fichiers, c.apercu.dossiers)), Some((3, 3)));
        // Cochée : l'aperçu compte les objets enfants.
        f.enfants = true;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            let _ = f.ui(ctx, &ev, false, None, &pal);
        });
        assert_eq!(f.apercu.map(|c| c.apercu.fichiers), Some(4));
        assert_eq!(f.preferences(), Preferences { destination: dir.display().to_string(), arborescence: true });
        // Rouverte pendant la session : la destination saisie reste.
        f.destination = "/ailleurs".into();
        f.open = false;
        f.ouvrir(vec![docs], true, &Preferences::default());
        assert_eq!((f.destination.as_str(), f.enfants), ("/ailleurs", true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

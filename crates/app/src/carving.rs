//! Réglages de la récupération par carving (Réglages > Paramètres > Carving),
//! gardés d'un lancement à l'autre avec les autres : les types recherchés,
//! l'alignement des en-têtes et l'espace balayé. Ils valent pour le menu
//! Traitements > « Récupérer par carving » comme pour l'étape du même nom des
//! traitements automatiques, qui se lancent sans rien demander.

use std::collections::HashSet;

use eframe::egui::{self, RichText};
use oexplore_engine::carve::{self, CarveOptions};
use oexplore_engine::sig::{Category, FileType};
use serde::{Deserialize, Serialize};

/// Alignements proposés, en octets ; le premier est celui par défaut.
pub const ALIGNEMENTS: [u32; 2] = [512, 4096];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CarveSettings {
    /// Types décochés, par leur nom dans la table des signatures. On garde les
    /// décochés plutôt que les cochés : un type qu'une version suivante sait
    /// retrouver est ainsi cherché sans qu'il faille y penser.
    pub types_exclus: Vec<String>,
    /// Alignement des en-têtes, en octets.
    pub alignement: u32,
    /// Balayer aussi l'espace alloué (fichiers imbriqués dans d'autres).
    pub espace_alloue: bool,
}

impl Default for CarveSettings {
    fn default() -> CarveSettings {
        let d = CarveOptions::default();
        CarveSettings { types_exclus: Vec::new(), alignement: d.align, espace_alloue: d.include_allocated }
    }
}

impl CarveSettings {
    /// Réglages relus du fichier de réglages : types inconnus de cette version
    /// oubliés, les autres dans l'ordre de la table et sans doublon ;
    /// alignement ramené à l'un de ceux que l'onglet propose.
    pub fn repaired(mut self) -> CarveSettings {
        let exclus = self.exclus();
        self.types_exclus = carve::supported().iter().filter(|t| exclus.contains(t.name)).map(|t| t.name.to_string()).collect();
        if !ALIGNEMENTS.contains(&self.alignement) {
            self.alignement = ALIGNEMENTS[0];
        }
        self
    }

    /// Les noms des types décochés, pour en interroger des centaines d'un coup.
    fn exclus(&self) -> HashSet<&str> {
        self.types_exclus.iter().map(String::as_str).collect()
    }

    /// Coche ou décoche ces types.
    fn cocher(&mut self, noms: &[&str], oui: bool) {
        let vus: HashSet<&str> = noms.iter().copied().collect();
        self.types_exclus.retain(|n| !vus.contains(n.as_str()));
        if !oui {
            self.types_exclus.extend(noms.iter().map(|n| n.to_string()));
        }
    }

    /// Les types cochés, dans l'ordre de `carve::supported()`.
    pub fn types(&self) -> Vec<&'static FileType> {
        let exclus = self.exclus();
        carve::supported().iter().copied().filter(|t| !exclus.contains(t.name)).collect()
    }

    /// Au moins un type est coché : sans quoi il n'y a rien à lancer.
    pub fn lancable(&self) -> bool {
        let exclus = self.exclus();
        carve::supported().iter().any(|t| !exclus.contains(t.name))
    }

    /// Options du moteur. Une liste de types vide y voudrait dire « tous » :
    /// l'appelant s'assure d'abord que `lancable`.
    pub fn options(&self) -> CarveOptions {
        CarveOptions { types: self.types(), align: self.alignement, include_allocated: self.espace_alloue }
    }

    /// Les options en une ligne, pour le journal et le résumé du traitement :
    /// les types cherchés y sont nommés, ou ceux qui ne le sont pas s'ils sont
    /// moins nombreux.
    pub fn detail(&self) -> String {
        let noms = |l: &[&FileType]| l.iter().map(|t| t.label()).collect::<Vec<_>>().join(", ");
        let types = self.types();
        let exclus = self.exclus();
        let sans: Vec<&FileType> = carve::supported().iter().copied().filter(|t| exclus.contains(t.name)).collect();
        self.ligne(&if sans.is_empty() {
            tr!("tous", "all").to_string()
        } else if sans.len() < types.len() {
            trf!("tous sauf {}", "all except {}", noms(&sans))
        } else {
            noms(&types)
        })
    }

    /// La même ligne, avec le nombre de types au lieu de leurs noms (menu).
    pub fn resume(&self) -> String {
        let (n, total) = (self.types().len(), carve::supported().len());
        self.ligne(&if n == total { tr!("tous", "all").to_string() } else { trf!("{n} sur {total}", "{n} of {total}") })
    }

    fn ligne(&self, types: &str) -> String {
        trf!(
            "types {types}, alignement {} octets, espace alloué {}", "types {types}, alignment {} bytes, allocated space {}",
            self.alignement,
            if self.espace_alloue { tr!("compris", "included") } else { tr!("exclu", "excluded") }
        )
    }
}

/// Extensions d'un format, puis les noms que portent d'ordinaire ses fichiers.
/// Une variante sans extension à elle porte celles du format dont elle dérive.
fn extensions(t: &FileType) -> String {
    if t.exts.is_empty() && t.names.is_empty() {
        return match t.parent() {
            Some(p) if !p.exts.is_empty() => trf!("celles de « {} »", "those of “{}”", p.label()),
            _ => tr!("sans extension propre", "no extension of its own").to_string(),
        };
    }
    t.exts.iter().map(|e| format!(".{e}")).chain(t.names.iter().map(|n| n.to_string())).collect::<Vec<_>>().join(", ")
}

/// Le format répond-il à ce que l'on cherche : un bout de son nom, ou le début
/// d'une de ses extensions ?
fn repond(t: &FileType, cherche: &str) -> bool {
    let q = cherche.trim().to_lowercase();
    let ext = q.strip_prefix('.').unwrap_or(&q);
    let exts = if t.exts.is_empty() && t.names.is_empty() { t.parent().map_or(t.exts, |p| p.exts) } else { t.exts };
    q.is_empty() || t.label().to_lowercase().contains(&q) || exts.iter().any(|e| e.starts_with(ext)) || t.names.iter().any(|n| n.contains(&q))
}

/// Largeur de la colonne des formats ; leurs extensions suivent, sur plusieurs
/// lignes s'il le faut.
const LARGEUR_FORMAT: f32 = 330.0;

/// Une ligne de la liste : à gauche ce que dessine `gauche`, à droite `droite`.
/// `case` : il commence par une case à cocher.
fn ligne_format(ui: &mut egui::Ui, droite: &str, case: bool, gauche: impl FnOnce(&mut egui::Ui)) {
    let decalage = if case { ((ui.spacing().interact_size.y - ui.text_style_height(&egui::TextStyle::Body)) / 2.0).max(0.0) } else { 0.0 };
    ui.horizontal_top(|ui| {
        let largeur = LARGEUR_FORMAT.min(ui.available_width() * 0.6);
        ui.scope(|ui| {
            ui.set_width(largeur);
            gauche(ui);
        });
        ui.vertical(|ui| {
            // À la hauteur du texte de la case à cocher, plus haute que lui.
            ui.add_space(decalage);
            ui.add(egui::Label::new(RichText::new(droite).weak()).wrap());
        });
    });
}

/// Onglet « Carving » de Réglages > Paramètres.
pub fn settings_tab(ui: &mut egui::Ui, s: &mut CarveSettings) {
    let weak = ui.visuals().weak_text_color();
    let note = |ui: &mut egui::Ui, text: &str| {
        ui.add(egui::Label::new(RichText::new(text).small().color(weak)).wrap());
    };
    let all = carve::supported();
    ui.strong(tr!("Récupération par carving", "Recovery by carving"));
    ui.add(
        egui::Label::new(tr!(
            "Options du menu Traitements > « Récupérer par carving » et de l'étape du même nom des traitements automatiques. La preuve est lue, jamais modifiée.",
            "Options of the Processing menu > “Recover by carving” and of the automatic processing step of the same name. The evidence is read, never modified."
        ))
        .wrap(),
    );
    ui.add_space(6.0);

    ui.strong(tr!("Types recherchés", "Types searched"));
    // Ce qui est tapé dans la recherche ne vaut que pour l'affichage.
    let id = ui.id().with("cherche_type_carving");
    let mut cherche: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let montres = |cherche: &str| -> Vec<&'static FileType> { all.iter().copied().filter(|t| repond(t, cherche)).collect() };
    ui.horizontal(|ui| {
        ui.label(tr!("Chercher un format ou une extension :", "Find a format or an extension:"));
        ui.add(egui::TextEdit::singleline(&mut cherche).desired_width(180.0));
        if !cherche.is_empty() && ui.small_button(tr!("Effacer", "Clear")).clicked() {
            cherche.clear();
        }
    });
    let vus = montres(&cherche);
    ui.horizontal(|ui| {
        // Sur ce que la recherche montre, s'il y en a une.
        let noms: Vec<&str> = vus.iter().map(|t| t.name).collect();
        if ui.small_button(tr!("Tous", "All")).clicked() {
            s.cocher(&noms, true);
        }
        if ui.small_button(tr!("Aucun", "None")).clicked() {
            s.cocher(&noms, false);
        }
        ui.weak(trf!("{} formats cherchés sur {}", "{} formats searched out of {}", s.types().len(), all.len()));
        if vus.len() < all.len() {
            ui.weak(trf!("({} montrés)", "({} shown)", vus.len()));
        }
    });
    ui.data_mut(|d| d.insert_temp(id, cherche.clone()));
    // Par catégorie, comme la liste des formats reconnus : chacune se coche d'un
    // coup. Barre toujours visible : la liste, coupée entre deux catégories,
    // aurait sinon l'air finie.
    ui.spacing_mut().scroll.dormant_handle_opacity = 0.6;
    let zone = egui::ScrollArea::vertical().id_salt("types_carving").max_height(300.0).auto_shrink([false, true]).scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible);
    zone.show(ui, |ui| {
        let exclus: HashSet<String> = s.types_exclus.iter().cloned().collect();
        for cat in Category::ALL {
            let types: Vec<&FileType> = vus.iter().copied().filter(|t| t.category == cat).collect();
            if types.is_empty() {
                continue;
            }
            ui.horizontal(|ui| {
                let coches = types.iter().filter(|t| !exclus.contains(t.name)).count();
                ui.strong(cat.label());
                ui.weak(trf!("{coches} sur {}", "{coches} of {}", types.len()));
                let on = coches == types.len();
                if ui.small_button(if on { tr!("aucun", "none") } else { tr!("tous", "all") }).clicked() {
                    let noms: Vec<&str> = types.iter().map(|t| t.name).collect();
                    s.cocher(&noms, !on);
                }
            });
            for t in types {
                ligne_format(ui, &extensions(t), true, |ui| {
                    let mut on = !exclus.contains(t.name);
                    if ui.checkbox(&mut on, t.label()).changed() {
                        s.cocher(&[t.name], on);
                    }
                });
            }
            ui.add_space(4.0);
        }
        // Ce qu'OExplore reconnaît par ailleurs, et pourquoi il n'est pas proposé.
        let sans: Vec<_> = carve::unsupported().into_iter().filter(|(t, _)| repond(t, &cherche)).collect();
        if vus.is_empty() && sans.is_empty() {
            ui.weak(tr!("Aucun format ne répond à cette recherche.", "No format matches this search."));
        }
        if !sans.is_empty() {
            let titre = trf!("Reconnus par OExplore, mais introuvables par carving : {}", "Recognized by OExplore, but not findable by carving: {}", sans.len());
            egui::CollapsingHeader::new(titre).id_salt("introuvables_carving").open((!cherche.trim().is_empty()).then_some(true)).show(ui, |ui| {
                note(ui, tr!("Seul leur nom ou leur emplacement les fait reconnaître. Le carving n'a que des octets : ces fichiers ressortent sous leur format commun, ou pas du tout.", "Only their name or location identifies them. Carving has only bytes: these files come out under their common format, or not at all."));
                for (t, sous) in sans {
                    let ou = sous.map_or_else(|| tr!("rien ne les distingue dans leur contenu", "nothing in their content identifies them").to_string(), |p| trf!("retrouvés sous « {} »", "found as “{}”", p.label()));
                    ligne_format(ui, &ou, false, |ui| {
                        ui.add(egui::Label::new(t.label()).wrap()).on_hover_text(extensions(t));
                    });
                }
            });
        }
    });
    if !s.lancable() {
        ui.colored_label(ui.visuals().warn_fg_color, tr!("Aucun type coché : le carving ne peut pas être lancé.", "No type checked: carving cannot be started."));
    }
    note(ui, tr!("Les formats qui n'écrivent nulle part leur longueur (texte, contenu chiffré, flux vidéo nus…) sont rangés à part, sous «\u{a0}Fin estimée\u{a0}».", "Formats that write their length nowhere (text, encrypted content, bare video streams…) are placed apart, under “Fin estimée” (estimated end)."));
    ui.add_space(6.0);

    ui.strong(tr!("Alignement des en-têtes", "Header alignment"));
    ui.horizontal(|ui| {
        for a in ALIGNEMENTS {
            ui.radio_value(&mut s.alignement, a, trf!("{a} octets", "{a} bytes"));
        }
    });
    note(ui, tr!("512 retrouve aussi les fichiers d'un ancien formatage ; 4096 est plus rapide sur un volume à clusters de 4 Kio.", "512 also finds files from an old formatting; 4096 is faster on a volume with 4 KiB clusters."));
    ui.add_space(6.0);

    ui.strong(tr!("Espace balayé", "Scanned space"));
    ui.checkbox(&mut s.espace_alloue, tr!("Balayer aussi l'espace alloué (fichiers imbriqués dans d'autres)", "Also scan allocated space (files nested in others)"));
    note(ui, tr!("Sans cette case, seul l'espace non alloué est balayé.", "Without this box, only unallocated space is scanned."));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Par défaut, ce que faisait la fenêtre du carving : tous les types, 512
    /// octets, espace non alloué seulement.
    #[test]
    fn options_par_defaut() {
        let s = CarveSettings::default();
        let o = s.options();
        assert_eq!((o.types.len(), o.align, o.include_allocated), (carve::supported().len(), 512, false));
        assert_eq!(s.detail(), "types tous, alignement 512 octets, espace alloué exclu");
        assert_eq!(s.resume(), s.detail());
        assert_eq!(s.alignement, ALIGNEMENTS[0]);
        // Un nom désigne un seul type : décocher l'un n'en décoche pas un autre.
        let noms: std::collections::HashSet<&str> = carve::supported().iter().map(|t| t.name).collect();
        assert_eq!(noms.len(), carve::supported().len());
    }

    #[test]
    fn types_decoches_et_relus() {
        let tous = carve::supported();
        let (a, b) = (tous[0].name, tous[3].name);
        let mut s = CarveSettings::default();
        s.cocher(&[b, a], false);
        s.cocher(&[a], false);
        assert_eq!(s.types().len(), tous.len() - 2);
        assert!(s.resume().starts_with(&format!("types {} sur {},", tous.len() - 2, tous.len())));
        // Peu de types décochés : ce sont eux que nomme le journal ; sinon, ceux qui sont cherchés.
        assert!(s.detail().starts_with(&format!("types tous sauf {}, {}, alignement", tous[0].label(), tous[3].label())), "{}", s.detail());
        let mut deux = CarveSettings::default();
        deux.cocher(&tous[2..].iter().map(|t| t.name).collect::<Vec<_>>(), false);
        assert!(deux.detail().starts_with(&format!("types {}, {}, alignement", tous[0].label(), tous[1].label())), "{}", deux.detail());
        // Relu dans l'ordre de la table ; un nom inconnu et un alignement impossible sont corrigés.
        s.types_exclus.push("Format d'une version future".into());
        s.alignement = 7;
        let relu: CarveSettings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        let relu = relu.repaired();
        assert_eq!((relu.types_exclus.as_slice(), relu.alignement), ([a.to_string(), b.to_string()].as_slice(), 512));
        // Tout recocher redonne les réglages par défaut, dans quelque ordre que ce soit.
        let mut s = relu;
        s.cocher(&[a], true);
        s.cocher(&[b], true);
        assert_eq!(s, CarveSettings::default());
        // Rien de coché : pas lançable (une liste vide voudrait dire « tous » pour le moteur).
        s.cocher(&tous.iter().map(|t| t.name).collect::<Vec<_>>(), false);
        assert!(!s.lancable() && s.options().types.is_empty());
    }

    /// L'onglet propose tous les formats que leur contenu fait reconnaître, et
    /// dit pour chaque autre pourquoi il n'y est pas ; on les retrouve à leur
    /// nom ou à leur extension.
    #[test]
    fn tous_les_formats_avec_leurs_extensions() {
        let tous = carve::supported();
        let autres = carve::unsupported();
        assert_eq!(tous.len() + autres.len(), oexplore_engine::sig::TYPES.len());
        assert!(tous.len() > 380, "{} formats cherchés", tous.len());
        for ext in ["jpg", "heic", "docx", "xls", "odt", "apk", "pst", "eml", "evtx", "torrent", "e01", "vmdk", "kdbx", "rar", "txt", "html", "url", "wasm", "ttf", "dwg"] {
            assert!(tous.iter().any(|t| repond(t, ext) && repond(t, &format!(".{ext}")) && extensions(t).contains(&format!(".{ext}"))), ".{ext} n'est pas proposé");
        }
        assert!(tous.iter().any(|t| repond(t, "WHATSAPP")) && !tous.iter().any(|t| repond(t, "format qui n'existe pas")));
        // Un format que son nom seul fait reconnaître n'est pas proposé ; celui sous lequel il ressort l'est.
        for (t, sous) in autres {
            assert!(!tous.iter().any(|x| std::ptr::eq(*x, t)), "{}", t.name);
            assert!(sous.is_none_or(|p| tous.iter().any(|x| std::ptr::eq(*x, p))), "{}", t.name);
        }
    }
}

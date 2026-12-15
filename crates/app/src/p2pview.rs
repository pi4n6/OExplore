//! Fichiers pair à pair dans l'onglet Fichier et le panneau Aperçu : la fiche
//! que le moteur en tire (`oexplore_engine::p2p`). Un résumé (champs et
//! notes), un onglet par tableau (fichiers, trackers, pairs, serveurs,
//! contacts…), triable, filtrable, avec tous les champs de la ligne choisie,
//! et l'arbre complet des valeurs d'un fichier bencodé.
//!
//! Rien n'est contacté ni ouvert : trackers, serveurs, pairs, liens eD2k et
//! magnet restent du texte, qu'on peut copier.

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use oexplore_engine::catalog::fmt_size;
use oexplore_engine::geometry::group;
use oexplore_engine::p2p::bencode::{B, V};
use oexplore_engine::p2p::{self, Fiche, Valeur};

use crate::dates::Horloge;

/// Valeur dans une cellule : date à l'heure du fuseau, taille courte.
pub fn ecrire(v: &Valeur, h: &Horloge) -> String {
    match v {
        Valeur::Date(t) => h.instant(*t),
        _ => v.texte(),
    }
}

/// Valeur dans un détail : date en toutes lettres (UTC ou décalage), taille exacte.
pub fn ecrire_complet(v: &Valeur, h: &Horloge) -> String {
    match v {
        Valeur::Date(t) => h.instant_full(*t),
        Valeur::Taille(n) if *n >= 1024 => {
            trf!("{} ({} octets)", "{} ({} bytes)", fmt_size(*n), group(*n))
        }
        _ => v.texte(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Onglet {
    Resume,
    Tableau(usize),
    Arbre,
}

/// Ce que l'utilisateur demande depuis la vue.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Rien,
    Hex,
}

/// Tri : (colonne, croissant).
type Tri = Option<(usize, bool)>;

/// Ce qui a donné l'ordre des lignes : tableau, tri, filtre.
type CleOrdre = (usize, Tri, String);

/// Une fiche affichée et l'état de son affichage.
pub struct Vue {
    pub fiche: Fiche,
    pub onglet: Onglet,
    /// Tri du tableau affiché : (colonne, croissant).
    tri: Tri,
    filtre: String,
    /// Lignes du tableau affiché, dans l'ordre et après filtre ; recalculées
    /// quand le tableau, le tri ou le filtre changent.
    ordre: Vec<usize>,
    ordre_pour: Option<CleOrdre>,
    choisie: Option<usize>,
}

/// Lignes de l'arbre montrées au plus sous un même nœud : un fichier de
/// reprise de dix mille torrents reste maniable.
const ENFANTS_MAX: usize = 2000;

impl Vue {
    pub fn new(fiche: Fiche) -> Vue {
        // Un résumé maigre (en-tête, nombre d'entrées) s'efface devant le premier tableau.
        let onglet = if fiche.resume.len() <= 3 && !fiche.tableaux.is_empty() { Onglet::Tableau(0) } else { Onglet::Resume };
        Vue { fiche, onglet, tri: None, filtre: String::new(), ordre: Vec::new(), ordre_pour: None, choisie: None }
    }

    fn changer(&mut self, o: Onglet) {
        if self.onglet != o {
            self.onglet = o;
            self.tri = None;
            self.filtre.clear();
            self.choisie = None;
            self.ordre_pour = None;
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, h: &Horloge, zoom: f32, id: u64) -> Action {
        let mut action = Action::Rien;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("🖧 {}", self.fiche.format)).strong());
            ui.separator();
            let mut choix = None;
            if ui.selectable_label(self.onglet == Onglet::Resume, tr!("Résumé", "Summary")).clicked() {
                choix = Some(Onglet::Resume);
            }
            for (i, t) in self.fiche.tableaux.iter().enumerate() {
                let n = t.lignes.len() + t.omises;
                if ui.selectable_label(self.onglet == Onglet::Tableau(i), format!("{} ({})", t.titre, group(n as u64))).clicked() {
                    choix = Some(Onglet::Tableau(i));
                }
            }
            if self.fiche.arbre.is_some()
                && ui
                    .selectable_label(self.onglet == Onglet::Arbre, tr!("Structure (bencode)", "Structure (bencode)"))
                    .on_hover_text(tr!("Toutes les valeurs du fichier, telles qu'enregistrées", "All the values of the file, as recorded"))
                    .clicked()
            {
                choix = Some(Onglet::Arbre);
            }
            if let Some(o) = choix {
                self.changer(o);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button(tr!("Hexadécimal", "Hexadecimal")).on_hover_text(tr!("Octets bruts du fichier", "Raw bytes of the file")).clicked() {
                    action = Action::Hex;
                }
            });
        });
        ui.separator();
        match self.onglet {
            Onglet::Resume => self.resume_ui(ui, h, id),
            Onglet::Tableau(i) if i < self.fiche.tableaux.len() => self.tableau_ui(ui, i, h, zoom, id),
            Onglet::Tableau(_) => self.changer(Onglet::Resume),
            Onglet::Arbre => self.arbre_ui(ui, h, id),
        }
        action
    }

    fn resume_ui(&mut self, ui: &mut egui::Ui, h: &Horloge, id: u64) {
        let weak = ui.visuals().weak_text_color();
        egui::ScrollArea::vertical().id_salt(("p2p_resume", id)).auto_shrink(false).show(ui, |ui| {
            if self.fiche.resume.is_empty() {
                ui.weak(tr!("Aucun champ.", "No field."));
            }
            egui::Grid::new(("p2p_champs", id)).num_columns(2).spacing([12.0, 4.0]).striped(true).show(ui, |ui| {
                for c in &self.fiche.resume {
                    ui.label(RichText::new(&c.nom).color(weak));
                    let t = ecrire_complet(&c.valeur, h);
                    let texte = if matches!(c.valeur, Valeur::Code(_)) { RichText::new(t).monospace() } else { RichText::new(t) };
                    ui.add(egui::Label::new(texte).wrap().selectable(true));
                    ui.end_row();
                }
            });
            if !self.fiche.tableaux.is_empty() {
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.weak(tr!("Tableaux :", "Tables:"));
                    let mut choix = None;
                    for (i, t) in self.fiche.tableaux.iter().enumerate() {
                        if ui.link(format!("{} ({})", t.titre, group((t.lignes.len() + t.omises) as u64))).clicked() {
                            choix = Some(i);
                        }
                    }
                    if let Some(i) = choix {
                        self.changer(Onglet::Tableau(i));
                    }
                });
            }
            for n in &self.fiche.notes {
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(n).color(weak)).wrap());
            }
        });
    }

    /// Recalcule l'ordre des lignes si le tableau, le tri ou le filtre ont changé.
    fn ordonner(&mut self, i: usize, h: &Horloge) {
        let cle = (i, self.tri, self.filtre.clone());
        if self.ordre_pour.as_ref() == Some(&cle) {
            return;
        }
        let t = &self.fiche.tableaux[i];
        let f = self.filtre.trim().to_lowercase();
        let mut ordre: Vec<usize> = (0..t.lignes.len())
            .filter(|&r| f.is_empty() || t.lignes[r].cellules.iter().chain(t.lignes[r].details.iter().map(|c| &c.valeur)).any(|v| ecrire(v, h).to_lowercase().contains(&f)))
            .collect();
        if let Some((col, croissant)) = self.tri {
            ordre.sort_by(|&a, &b| {
                // Les cellules vides restent en dernier, dans les deux sens.
                let (va, vb) = (&t.lignes[a].cellules[col], &t.lignes[b].cellules[col]);
                match (va.est_vide(), vb.est_vide()) {
                    (true, false) => std::cmp::Ordering::Greater,
                    (false, true) => std::cmp::Ordering::Less,
                    _ if croissant => va.comparer(vb),
                    _ => va.comparer(vb).reverse(),
                }
            });
        }
        self.ordre = ordre;
        self.ordre_pour = Some(cle);
        if self.choisie.is_some_and(|c| !self.ordre.contains(&c)) {
            self.choisie = None;
        }
    }

    fn tableau_ui(&mut self, ui: &mut egui::Ui, i: usize, h: &Horloge, zoom: f32, id: u64) {
        self.ordonner(i, h);
        let ncol = self.fiche.tableaux[i].colonnes.len();
        ui.horizontal(|ui| {
            ui.label("🔍");
            ui.add(egui::TextEdit::singleline(&mut self.filtre).hint_text(tr!("Filtrer les lignes…", "Filter the rows…")).desired_width(220.0));
            let t = &self.fiche.tableaux[i];
            ui.weak(if self.ordre.len() == t.lignes.len() {
                trf!("{} ligne(s)", "{} row(s)", group(t.lignes.len() as u64))
            } else {
                trf!("{} ligne(s) sur {}", "{} row(s) of {}", group(self.ordre.len() as u64), group(t.lignes.len() as u64))
            });
            if t.omises > 0 {
                ui.colored_label(ui.visuals().warn_fg_color, trf!("{} autre(s) non montrée(s)", "{} more not shown", group(t.omises as u64))).on_hover_text(trf!(
                    "Au-delà de {} lignes, le tableau s'arrête ; l'arbre ou la vue hexadécimale montrent le reste.",
                    "Beyond {} rows, the table stops; the tree or the hexadecimal view show the rest.",
                    group(p2p::LIGNES_MAX as u64)
                ));
            }
            if ui
                .small_button(tr!("Copier le tableau", "Copy the table"))
                .on_hover_text(tr!(
                    "Les lignes affichées, colonnes séparées par des tabulations, à coller dans un tableur",
                    "The displayed rows, columns separated by tabs, to paste into a spreadsheet"
                ))
                .clicked()
            {
                ui.ctx().copy_text(self.tsv(i, h));
            }
        });
        let avail = ui.available_height();
        let detail = if self.choisie.is_some() { (avail * 0.4).clamp(120.0, 320.0) } else { 0.0 };
        let hauteur = (avail - detail - 8.0).max(80.0);
        let mut clic = None;
        let mut trier = None;
        let ligne_h = (crate::theme::pt(14.0) * zoom.clamp(0.75, 2.0)).max(18.0);
        let largeur = ui.available_width();
        let mut table = TableBuilder::new(ui)
            .id_salt(("p2p_table", id, i))
            .striped(true)
            .resizable(true)
            .auto_shrink(false)
            .max_scroll_height(hauteur)
            .min_scrolled_height(0.0)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center));
        // Colonnes de largeur égale au départ ; la dernière prend le reste.
        let w = (largeur / ncol.max(1) as f32).clamp(80.0, 420.0);
        for c in 0..ncol {
            table = if c + 1 == ncol { table.column(Column::remainder().at_least(80.0).clip(true)) } else { table.column(Column::initial(w).at_least(40.0).clip(true)) };
        }
        let t = &self.fiche.tableaux[i];
        let tri = self.tri;
        let entete = h.entete();
        table
            .header(ligne_h + 2.0, |mut hd| {
                for (c, titre) in t.colonnes.iter().enumerate() {
                    hd.col(|ui| {
                        let fleche = match tri {
                            Some((x, true)) if x == c => " ⏶",
                            Some((x, false)) if x == c => " ⏷",
                            _ => "",
                        };
                        // Une colonne de dates dit à quelle heure elle les montre.
                        let dates = t.lignes.first().is_some_and(|l| matches!(l.cellules.get(c), Some(Valeur::Date(_))));
                        let titre = if dates { format!("{titre} ({entete}){fleche}") } else { format!("{titre}{fleche}") };
                        if ui.add(egui::Label::new(RichText::new(titre).strong()).sense(Sense::click()).selectable(false)).clicked() {
                            trier = Some(c);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(ligne_h, self.ordre.len(), |mut row| {
                    let r = self.ordre[row.index()];
                    let l = &t.lignes[r];
                    row.set_selected(self.choisie == Some(r));
                    for v in &l.cellules {
                        row.col(|ui| {
                            let texte = ecrire(v, h);
                            let rt = if matches!(v, Valeur::Code(_)) { RichText::new(texte).monospace() } else { RichText::new(texte) };
                            ui.add(egui::Label::new(rt).selectable(false).truncate());
                        });
                    }
                    if row.response().clicked() {
                        clic = Some(r);
                    }
                });
            });
        if let Some(c) = trier {
            self.tri = match self.tri {
                Some((x, true)) if x == c => Some((c, false)),
                Some((x, false)) if x == c => None,
                _ => Some((c, true)),
            };
        }
        if let Some(r) = clic {
            self.choisie = if self.choisie == Some(r) { None } else { Some(r) };
        }
        if let Some(r) = self.choisie {
            ui.separator();
            let l = &self.fiche.tableaux[i].lignes[r];
            let colonnes = &self.fiche.tableaux[i].colonnes;
            // Sans détail propre, la ligne elle-même, colonne par colonne.
            let champs: Vec<(String, &Valeur)> =
                if l.details.is_empty() { colonnes.iter().cloned().zip(l.cellules.iter()).collect() } else { l.details.iter().map(|c| (c.nom.clone(), &c.valeur)).collect() };
            let weak = ui.visuals().weak_text_color();
            ui.horizontal(|ui| {
                ui.strong(tr!("Détail", "Detail"));
                if ui.small_button(tr!("Copier", "Copy")).on_hover_text(tr!("Tous les champs de la ligne, un par ligne", "All the fields of the row, one per line")).clicked() {
                    let t: Vec<String> = champs.iter().filter(|(_, v)| !v.est_vide()).map(|(k, v)| format!("{k}\t{}", ecrire_complet(v, h))).collect();
                    ui.ctx().copy_text(t.join("\n"));
                }
            });
            egui::ScrollArea::vertical().id_salt(("p2p_detail", id, i)).auto_shrink(false).show(ui, |ui| {
                egui::Grid::new(("p2p_detail_grille", id, i)).num_columns(2).spacing([12.0, 3.0]).striped(true).show(ui, |ui| {
                    for (k, v) in &champs {
                        if v.est_vide() {
                            continue;
                        }
                        ui.label(RichText::new(k).color(weak));
                        let t = ecrire_complet(v, h);
                        let rt = if matches!(v, Valeur::Code(_)) { RichText::new(t).monospace() } else { RichText::new(t) };
                        ui.add(egui::Label::new(rt).wrap().selectable(true));
                        ui.end_row();
                    }
                });
            });
        }
    }

    /// Les lignes affichées du tableau `i`, en texte séparé par des tabulations.
    pub fn tsv(&mut self, i: usize, h: &Horloge) -> String {
        self.ordonner(i, h);
        let t = &self.fiche.tableaux[i];
        let propre = |s: String| s.replace(['\t', '\n', '\r'], " ");
        let mut out = t.colonnes.join("\t");
        for &r in &self.ordre {
            out.push('\n');
            out.push_str(&t.lignes[r].cellules.iter().map(|v| propre(ecrire(v, h))).collect::<Vec<_>>().join("\t"));
        }
        out
    }

    fn arbre_ui(&mut self, ui: &mut egui::Ui, h: &Horloge, id: u64) {
        let Some(racine) = &self.fiche.arbre else {
            return;
        };
        egui::ScrollArea::both().id_salt(("p2p_arbre", id)).auto_shrink(false).show(ui, |ui| {
            noeud(ui, "", racine, h, egui::Id::new(("p2p_noeud", id)), 0);
        });
    }
}

/// Texte d'une feuille de l'arbre : sa valeur telle qu'enregistrée, et ce
/// qu'elle veut dire quand le nom de sa clé le dit (date, durée, taille).
pub fn feuille(cle: &str, b: &B, h: &Horloge) -> String {
    match &b.v {
        V::Int(i) => match p2p::valeur_de_cle(cle, b) {
            v @ (Valeur::Date(_) | Valeur::Taille(_) | Valeur::Duree(_)) => {
                format!("{i}  →  {}", ecrire_complet(&v, h))
            }
            _ => i.to_string(),
        },
        V::Bytes(x) => match std::str::from_utf8(x) {
            Ok(t) if !t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => {
                format!("“{t}”")
            }
            _ => {
                let debut: String = x.iter().take(32).map(|c| format!("{c:02x}")).collect();
                trf!("‹{} octets› {}{}", "‹{} bytes› {}{}", group(x.len() as u64), debut, if x.len() > 32 { "…" } else { "" })
            }
        },
        V::List(l) => trf!("liste de {} élément(s)", "list of {} item(s)", group(l.len() as u64)),
        V::Dict(m) => trf!("dictionnaire de {} clé(s)", "dictionary of {} key(s)", group(m.len() as u64)),
    }
}

/// Un nœud de l'arbre et ce qu'il contient. `id` lui est propre et tient à
/// son chemin (clés et rangs depuis la racine) : un nœud ouvert le reste
/// quand un autre s'ouvre ou se ferme.
fn noeud(ui: &mut egui::Ui, cle: &str, b: &B, h: &Horloge, id: egui::Id, profondeur: usize) {
    let nom = if cle.is_empty() && profondeur == 0 { tr!("(racine)", "(root)").to_string() } else { cle.to_string() };
    let enfants: Vec<(String, &B)> = match &b.v {
        V::Dict(m) => m.iter().map(|(k, v)| (String::from_utf8_lossy(k).into_owned(), v)).collect(),
        V::List(l) => l.iter().enumerate().map(|(i, v)| (format!("[{i}]"), v)).collect(),
        _ => {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("{nom} :")).strong());
                ui.add(egui::Label::new(feuille(cle, b, h)).selectable(true));
            });
            return;
        }
    };
    egui::CollapsingHeader::new(format!("{nom} — {}", feuille(cle, b, h))).id_salt(id).default_open(profondeur == 0).show(ui, |ui| {
        for (i, (k, v)) in enfants.iter().take(ENFANTS_MAX).enumerate() {
            noeud(ui, k, v, h, id.with(i), profondeur + 1);
        }
        if enfants.len() > ENFANTS_MAX {
            ui.weak(trf!("… et {} autre(s), visibles en hexadécimal", "… and {} more, visible in hexadecimal", group((enfants.len() - ENFANTS_MAX) as u64)));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fiche() -> Fiche {
        let mut t = p2p::Tableau::new("Fichiers", &["Nom", "Taille", "Date"]);
        t.push(vec![Valeur::Texte("b.avi".into()), Valeur::Taille(10), Valeur::Date(1_700_000_000)], vec![p2p::Champ::new("Nom", Valeur::Texte("b.avi".into()))]);
        t.push(vec![Valeur::Texte("A.mkv".into()), Valeur::Taille(3000), Valeur::Date(1_600_000_000)], Vec::new());
        t.push(vec![Valeur::Texte("c.iso".into()), Valeur::Vide, Valeur::Vide], Vec::new());
        Fiche { format: "Essai".into(), resume: vec![p2p::Champ::new("Fichiers", Valeur::Nombre(3))], tableaux: vec![t], notes: vec!["Une note.".into()], arbre: None }
    }

    #[test]
    fn tri_filtre_et_copie() {
        let h = Horloge::default();
        let mut v = Vue::new(fiche());
        // Résumé maigre : le tableau d'abord.
        assert_eq!(v.onglet, Onglet::Tableau(0));
        v.tri = Some((1, false));
        assert_eq!(v.tsv(0, &h), "Nom\tTaille\tDate\nA.mkv\t2,9 Kio\t2020-09-13 12:26:40\nb.avi\t10 o\t2023-11-14 22:13:20\nc.iso\t\t");
        v.tri = Some((0, true));
        v.ordonner(0, &h);
        assert_eq!(v.ordre, vec![1, 0, 2]);
        // Le filtre porte sur le texte affiché, détails compris ; le tri reste.
        v.filtre = "AVI".into();
        v.ordonner(0, &h);
        assert_eq!(v.ordre, vec![0]);
        v.filtre = "2020".into();
        v.ordonner(0, &h);
        assert_eq!(v.ordre, vec![1]);
    }

    fn dessiner(v: &mut Vue) -> Vec<String> {
        let ctx = egui::Context::default();
        let h = Horloge::default();
        let mut textes = Vec::new();
        for _ in 0..2 {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 700.0))), ..Default::default() };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    v.ui(ui, &h, 1.0, 7);
                });
            });
            textes = out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None }).collect();
        }
        textes
    }

    /// Torrent lu et dessiné : onglets, résumé, tableau, arbre ; en anglais,
    /// aucun texte français hormis les données.
    #[test]
    fn torrent_dessine_dans_les_deux_langues() {
        let t = b"d8:announce25:http://t.example/announce13:creation datei1700000000e4:infod6:lengthi5e4:name5:a.txt12:piece lengthi16384e6:pieces20:AAAAAAAAAAAAAAAAAAAAee";
        for anglais in [false, true] {
            oexplore_engine::langue::regler_sur_ce_fil(Some(anglais));
            let fiche = p2p::lire(t, "a.torrent", p2p::noms::TORRENT).unwrap();
            let mut v = Vue::new(fiche);
            assert_eq!(v.onglet, Onglet::Resume);
            let textes = dessiner(&mut v);
            let (resume, fichiers, structure) = if anglais { ("Summary", "Files (1)", "Structure (bencode)") } else { ("Résumé", "Fichiers (1)", "Structure (bencode)") };
            for attendu in [resume, fichiers, "Trackers (1)", structure, "a.txt"] {
                assert!(textes.iter().any(|t| t == attendu), "{attendu} : {textes:?}");
            }
            assert!(textes.iter().any(|t| t.starts_with("magnet:?xt=urn:btih:")), "{textes:?}");
            let mut tous = textes.clone();
            v.changer(Onglet::Tableau(0));
            tous.extend(dessiner(&mut v));
            v.changer(Onglet::Arbre);
            tous.extend(dessiner(&mut v));
            assert!(tous.iter().any(|t| t == "“http://t.example/announce”"), "{tous:?}");
            if anglais {
                const MOTS: [&str; 16] = ["le", "la", "les", "des", "du", "de", "une", "est", "fichier", "fichiers", "nom", "taille", "créé", "empreinte", "pièces", "résumé"];
                let francais: Vec<&String> = tous.iter().filter(|t| t.split(|c: char| !c.is_alphanumeric() && c != 'é').any(|m| MOTS.contains(&m.to_lowercase().as_str()))).collect();
                assert!(francais.is_empty(), "textes en français : {francais:?}");
            }
        }
        oexplore_engine::langue::regler_sur_ce_fil(None);
    }

    #[test]
    fn feuilles_de_l_arbre() {
        let h = Horloge::default();
        let (b, _) = p2p::bencode::lire(b"d10:added_timei1700000000e4:infod6:pieces3:\x00\x01\x02e4:name5:a.isoe").unwrap();
        let date = b.get("added_time").unwrap();
        assert_eq!(feuille("added_time", date, &h), "1700000000  →  2023-11-14 22:13:20 UTC");
        assert_eq!(feuille("name", b.get("name").unwrap(), &h), "“a.iso”");
        assert_eq!(feuille("pieces", b.get("info").unwrap().get("pieces").unwrap(), &h), "‹3 octets› 000102");
        assert_eq!(feuille("", &b, &h), "dictionnaire de 3 clé(s)");
    }
}

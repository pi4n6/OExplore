//! Onglet « Arborescence » du panneau de gauche : image → partitions → dossiers.
//! Les fichiers se parcourent dans les onglets, pas dans l'arbre.
//! Un fichier conteneur dont les objets enfants ont été extraits y figure
//! comme un dossier, avec l'icône d'un colis.
//! Un clic ouvre l'élément dans l'onglet actif ; le clic du milieu, le
//! double-clic ou le menu contextuel l'ouvrent dans un nouvel onglet.
//! Les volumes d'un conteneur APFS sont décalés sous leur partition.
//! Chaque partition et chaque dossier porte une icône et, entre parenthèses,
//! le nombre de fichiers qu'il contient, sous-dossiers compris. Un dossier
//! ouvert (en mode logique, ou en bas niveau : le volume du poste qui le
//! porte) n'a pas de partition : l'arbre n'en parle pas.
//!
//! Quand la liste de l'onglet actif descend dans les sous-dossiers (« Inclure
//! les sous-dossiers », ou une recherche), tous les sous-dossiers de son
//! dossier sont sélectionnés dans l'arbre, comme lui : on voit ce qu'elle
//! couvre. Cocher la case déplie le dossier.
//!
//! Tous les sous-dossiers sont affichés, sans limite. Pour qu'un dossier qui en
//! a des dizaines de milliers reste fluide, une ligne repliée hors de la partie
//! visible n'est pas dessinée : sa place est seulement réservée.
//!
//! Au clavier, une fois l'arbre cliqué : ↑ ↓ passent d'une ligne à l'autre,
//! → déplie un dossier puis descend dans son contenu, ← le replie ou remonte
//! au dossier parent ; Début, Fin, Page précédente et Page suivante vont plus loin.

use std::sync::{Arc, Weak};

use eframe::egui::{self, collapsing_header::CollapsingState, Color32, RichText};
use oexplore_engine::catalog::{Catalog, Status, Volume, F_EMBEDDED, ROOT};
use oexplore_engine::volume::Scheme;
use oexplore_engine::Evidence;

use crate::app::{nav_keys, Action, KeyZone, Nav, Shared};

/// Un dossier ouvert : en mode logique, ou en bas niveau quand le volume qui
/// le porte est lu seul (sans table de partitions). Pas de partition à montrer.
pub fn folder_opened(ev: &Evidence) -> bool {
    ev.is_logical() || (ev.focus.is_some() && ev.scheme == Scheme::None)
}

/// Titre d'un volume dans l'arbre : « Partition 2 « Data » — NTFS » ; pour un
/// dossier ouvert, « Dossier « Documents » — … » ou « Volume « OS » — NTFS ».
fn volume_title(ev: Option<&Evidence>, vol: &Volume) -> String {
    match ev {
        Some(ev) if folder_opened(ev) => vol.volume_title(),
        _ => vol.title(),
    }
}
use crate::icons::{self, Icon};
use crate::jobs::Key;
use crate::tab::Target;

/// Une ligne de l'arbre telle qu'affichée : de quoi s'y déplacer au clavier.
struct Row {
    target: Target,
    /// Ligne du dossier ou de la partition qui la contient.
    parent: Option<usize>,
    /// Ligne dépliable : identifiant de son état, et si elle est dépliée.
    fold: Option<(egui::Id, bool)>,
}

pub struct TreeState {
    /// Par volume : nombre de fichiers de chaque dossier, sous-dossiers compris.
    /// Recalculé seulement quand le volume change (ouverture, carving, déverrouillage).
    counts: Vec<(Weak<Volume>, Vec<u32>)>,
    /// Lignes affichées à la dernière image, dans l'ordre de l'écran.
    rows: Vec<Row>,
    /// Ligne choisie au clavier, que l'arbre fait défiler jusqu'à elle.
    reveal: Option<Target>,
    /// Hauteur visible de l'arbre à la dernière image (Page précédente et suivante).
    view_h: f32,
    /// Hauteur d'une ligne, mesurée sur une ligne dessinée : la place réservée
    /// aux lignes hors de la partie visible. Zéro tant qu'aucune n'est mesurée.
    row_h: f32,
    /// Dossier à déplier, avec ses parents, à la prochaine image.
    open: Option<(Key, Vec<u32>)>,
    /// Lignes réellement dessinées à la dernière image (essais).
    #[cfg(test)]
    drawn: usize,
}

impl TreeState {
    pub fn new() -> TreeState {
        TreeState {
            counts: Vec::new(),
            rows: Vec::new(),
            reveal: None,
            view_h: 0.0,
            row_h: 0.0,
            open: None,
            #[cfg(test)]
            drawn: 0,
        }
    }

    /// Déplie le dossier `key` et ses parents, et l'amène dans la partie visible.
    pub fn open(&mut self, ev: &Evidence, key: Key) {
        let Some(vol) = ev.volumes.get(key.0 as usize).filter(|v| (key.1 as usize) < v.catalog.nodes.len()) else { return };
        let mut chain = vec![key.1];
        let mut cur = key.1;
        while cur != ROOT && chain.len() < 4096 {
            cur = vol.node(cur).parent;
            chain.push(cur);
        }
        self.open = Some((key, chain));
        self.reveal = Some(Target::Dir(key.0, key.1));
    }

    /// Le dossier `id` du volume `v` doit-il être déplié à cette image ?
    fn opening(&self, v: u16, id: u32) -> bool {
        self.open.as_ref().is_some_and(|(k, chain)| k.0 == v && chain.contains(&id))
    }

    /// Recompte les fichiers des volumes qui ont changé depuis le dernier passage.
    fn refresh(&mut self, ev: &Evidence) {
        self.counts.truncate(ev.volumes.len());
        for (v, vol) in ev.volumes.iter().enumerate() {
            let current = self.counts.get(v).is_some_and(|(w, _)| std::ptr::eq(w.as_ptr(), Arc::as_ptr(vol)));
            if !current {
                let entry = (Arc::downgrade(vol), file_counts(&vol.catalog));
                match self.counts.get_mut(v) {
                    Some(slot) => *slot = entry,
                    None => self.counts.push(entry),
                }
            }
        }
    }

    /// Nombre de fichiers du dossier `key`, sous-dossiers compris.
    pub fn files_in(&self, ev: &Evidence, key: Key) -> Option<u32> {
        let vol = ev.volumes.get(key.0 as usize)?;
        let (w, counts) = self.counts.get(key.0 as usize)?;
        if !std::ptr::eq(w.as_ptr(), Arc::as_ptr(vol)) {
            return None;
        }
        counts.get(key.1 as usize).copied()
    }

    /// Enregistre une ligne affichée ; rend sa position.
    fn push(&mut self, target: Target, parent: Option<usize>) -> usize {
        self.rows.push(Row { target, parent, fold: None });
        self.rows.len() - 1
    }

    /// Vrai si la ligne doit être amenée dans la partie visible.
    fn wants_reveal(&self, target: &Target) -> bool {
        self.reveal.as_ref() == Some(target)
    }
}

/// Pour chaque dossier, le nombre de fichiers qu'il contient à toute profondeur.
/// L'espace non alloué, exposé comme un fichier virtuel, n'est pas compté ;
/// les objets enfants des conteneurs le sont, et un conteneur compte pour un
/// fichier plus son contenu.
fn file_counts(cat: &Catalog) -> Vec<u32> {
    let mut counts = vec![0u32; cat.nodes.len()];
    let mut order = Vec::new();
    cat.descendants(ROOT, &mut order);
    // Chaque élément y suit son dossier : en remontant la liste, un dossier est
    // complet au moment où son total s'ajoute à celui de son parent.
    for &id in order.iter().rev() {
        let node = &cat.nodes[id as usize];
        let counted = node.status != Status::Virtual || node.flags & F_EMBEDDED != 0;
        let own = if node.is_dir { counts[id as usize] } else { u32::from(counted) + counts[id as usize] };
        if let Some(c) = counts.get_mut(node.parent as usize) {
            *c += own;
        }
    }
    counts
}

/// 1234567 → « 1 234 567 », groupé par milliers avec des espaces insécables.
pub fn group(n: u32) -> String {
    // Espace insécable en français, virgule en anglais.
    let sep = if oexplore_engine::langue::anglais() { ',' } else { '\u{a0}' };
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// Élément de l'arbre : icône, nom, puis le nombre de fichiers en plus discret.
/// Même allure qu'une étiquette sélectionnable ; l'icône est dessinée dans la place qui lui est réservée.
fn item(ui: &mut egui::Ui, selected: bool, icon: Icon, label: RichText, count: Option<u32>, weak: Color32) -> egui::Response {
    let id = egui::Id::new("icone");
    let mut atoms = egui::Atoms::new((egui::Atom::custom(id, egui::Vec2::splat(icons::SIZE)), label));
    if let Some(n) = count {
        atoms.push_right(RichText::new(format!("({})", group(n))).color(weak));
    }
    let shown = egui::Button::selectable(selected, atoms).atom_ui(ui);
    if let Some(rect) = shown.rect(id) {
        icon.paint(ui.painter(), rect);
    }
    shown.response
}

/// `unlock` : volume chiffré verrouillé, que le menu contextuel propose d'ouvrir.
fn handle(resp: egui::Response, sh: &mut Shared, target: Target, unlock: Option<usize>) {
    if resp.clicked() || resp.double_clicked() || resp.middle_clicked() || resp.secondary_clicked() {
        sh.keys = KeyZone::Tree;
    }
    if resp.double_clicked() || resp.middle_clicked() {
        sh.actions.push(Action::OpenTab(target.clone()));
    } else if resp.clicked() {
        sh.actions.push(Action::Navigate(target.clone()));
    }
    resp.context_menu(|ui| {
        if let Some(v) = unlock {
            if ui.button(tr!("Déverrouiller avec un mot de passe ou la clé de secours…", "Unlock with a password or the recovery key…")).clicked() {
                sh.actions.push(Action::Unlock(v));
                ui.close();
            }
            ui.separator();
        }
        if ui.button(tr!("Ouvrir dans un nouvel onglet", "Open in a new tab")).clicked() {
            sh.actions.push(Action::OpenTab(target.clone()));
            ui.close();
        }
        if ui.button(tr!("Ouvrir dans l'onglet actif", "Open in the active tab")).clicked() {
            sh.actions.push(Action::Navigate(target.clone()));
            ui.close();
        }
        // Un dossier (ou un conteneur) s'exporte et se balise d'ici aussi ; pas une partition.
        if let Target::Dir(v, n) = target {
            if n != ROOT {
                ui.separator();
                // Un conteneur : avec ses objets enfants (cochés dans la fenêtre), comme il est ouvert ici.
                let conteneur = sh.ev.as_ref().is_some_and(|ev| ev.volumes.get(v as usize).is_some_and(|vol| (n as usize) < vol.catalog.nodes.len() && !vol.node(n).is_dir));
                if ui
                    .button(tr!("Exporter…", "Export…"))
                    .on_hover_text(tr!("Copie ce dossier avec tout son contenu ; une fenêtre demande où, et s'il faut recréer l'arborescence", "Copies this folder with all its content; a window asks where, and whether to recreate the tree structure"))
                    .clicked()
                {
                    sh.actions.push(Action::Export { items: vec![(v, n)], enfants: conteneur });
                    ui.close();
                }
                ui.menu_button(crate::balises::menu_title(1), |ui| crate::balises::menu(ui, sh, &[(v, n)]));
            }
        }
    });
}

fn node_text(sh: &Shared, vol: &Volume, id: u32) -> RichText {
    let node = vol.node(id);
    let text = RichText::new(&node.name);
    match node.status {
        Status::Deleted => text.color(sh.pal.deleted),
        Status::Orphan => text.color(sh.pal.orphan),
        Status::Virtual | Status::Carved => text.color(sh.pal.virt),
        Status::Allocated => text,
    }
}

/// Plie ou déplie une ligne de l'arbre.
fn set_open(ctx: &egui::Context, id: egui::Id, open: bool) {
    let mut s = CollapsingState::load_with_default_open(ctx, id, !open);
    s.set_open(open);
    s.store(ctx);
}

/// Déplacement au clavier, d'après les lignes affichées à l'image précédente :
/// chaque ligne atteinte s'ouvre dans l'onglet actif, comme d'un clic.
fn keyboard(ctx: &egui::Context, sh: &mut Shared, state: &mut TreeState, current: &Option<Target>) {
    let wanted = [Nav::Up, Nav::Down, Nav::Left, Nav::Right, Nav::Home, Nav::End, Nav::PageUp, Nav::PageDown];
    let keys = nav_keys(ctx, &wanted);
    let len = state.rows.len();
    if keys.is_empty() || len == 0 {
        return;
    }
    let page = ((state.view_h / (ctx.style().spacing.interact_size.y + ctx.style().spacing.item_spacing.y)).floor() as usize).max(1);
    let mut pos = current.as_ref().and_then(|c| state.rows.iter().position(|r| &r.target == c));
    for (key, _) in keys {
        let row = pos.map(|p| &state.rows[p]);
        let next = match key {
            Nav::Down => Some(pos.map_or(0, |p| (p + 1).min(len - 1))),
            Nav::Up => Some(pos.map_or(0, |p| p.saturating_sub(1))),
            Nav::PageDown => Some(pos.map_or(0, |p| (p + page).min(len - 1))),
            Nav::PageUp => Some(pos.map_or(0, |p| p.saturating_sub(page))),
            Nav::Home => Some(0),
            Nav::End => Some(len - 1),
            Nav::Right => match row.and_then(|r| r.fold) {
                // Replié : on le déplie ; déplié : on descend sur son premier élément.
                Some((id, false)) => {
                    set_open(ctx, id, true);
                    break; // les lignes affichées changent : la suite attend la prochaine image
                }
                Some((_, true)) => pos.map(|p| p + 1).filter(|&n| n < len && state.rows[n].parent == pos),
                None => None,
            },
            Nav::Left => match row.and_then(|r| r.fold) {
                Some((id, true)) => {
                    set_open(ctx, id, false);
                    break;
                }
                _ => row.and_then(|r| r.parent),
            },
            _ => None,
        };
        if let Some(n) = next.filter(|&n| Some(n) != pos) {
            pos = Some(n);
            let target = state.rows[n].target.clone();
            state.reveal = Some(target.clone());
            sh.actions.push(Action::Navigate(target));
        }
    }
}

/// Ce que l'arbre montre de l'onglet actif : ce qu'il affiche, et le dossier
/// dont sa liste comprend les sous-dossiers.
#[derive(Clone, Copy)]
pub struct Focus<'a> {
    pub current: &'a Option<Target>,
    pub included: Option<Key>,
}

/// Une ligne repliée (ou sans sous-dossier) hors de la partie visible : elle
/// compte pour le clavier, sans être dessinée ; sa place est réservée avec
/// celle des lignes sautées qui la suivent (`reserve`). `h` : hauteur d'une
/// ligne ; `offset` : hauteur des lignes déjà sautées et pas encore réservées.
/// Rend faux s'il faut la dessiner.
#[allow(clippy::too_many_arguments)]
fn placeholder(ui: &mut egui::Ui, state: &mut TreeState, v: u16, vol: &Volume, id: u32, parent: Option<usize>, h: f32, offset: f32) -> bool {
    if h <= 0.0 {
        return false;
    }
    let rect = egui::Rect::from_min_size(ui.cursor().min + egui::vec2(0.0, offset), egui::vec2(ui.available_width().max(1.0), h));
    if ui.is_rect_visible(rect) || state.opening(v, id) {
        return false;
    }
    let fold = if vol.catalog.children(id).iter().any(|&c| vol.catalog.is_branch(c)) {
        let cid = ui.make_persistent_id(("arbre", v, id));
        if CollapsingState::load_with_default_open(ui.ctx(), cid, false).is_open() {
            // Dépliée : son contenu peut être visible, elle est dessinée.
            return false;
        }
        Some((cid, false))
    } else {
        None
    };
    let target = Target::Dir(v, id);
    if state.wants_reveal(&target) {
        ui.scroll_to_rect(rect, None);
    }
    let me = state.push(target, parent);
    state.rows[me].fold = fold;
    true
}

/// Réserve en une fois la place de `n` lignes sautées de hauteur `h`, avec
/// l'espacement que des lignes dessinées auraient eu entre elles.
fn reserve(ui: &mut egui::Ui, h: f32, n: &mut usize) {
    if *n > 0 {
        let gap = ui.spacing().item_spacing.y;
        ui.allocate_space(egui::vec2(1.0, h * *n as f32 + gap * (*n - 1) as f32));
        *n = 0;
    }
}

/// `inside` : la ligne est un sous-dossier du dossier dont la liste de
/// l'onglet actif comprend les sous-dossiers ; elle est sélectionnée comme lui.
#[allow(clippy::too_many_arguments)]
fn dir(ui: &mut egui::Ui, sh: &mut Shared, state: &mut TreeState, v: u16, vol: &Volume, id: u32, focus: Focus, parent: Option<usize>, inside: bool) {
    let children = vol.catalog.children(id);
    let has_sub = children.iter().any(|&c| vol.catalog.is_branch(c));
    let target = Target::Dir(v, id);
    let me = state.push(target.clone(), parent);
    #[cfg(test)]
    {
        state.drawn += 1;
    }
    let reveal = state.wants_reveal(&target);
    let selected = focus.current.as_ref() == Some(&target) || inside;
    let unlock = (id == ROOT && vol.is_locked()).then_some(v as usize);
    let folder = sh.ev.as_deref().is_some_and(folder_opened);
    let title = if id == ROOT { volume_title(sh.ev.as_deref(), vol) } else { String::new() };
    let (icon, label) = if id != ROOT && !vol.node(id).is_dir {
        (Icon::Container(icons::folder_color(&sh.pal, vol.node(id).status)), node_text(sh, vol, id))
    } else if id != ROOT {
        (Icon::Folder(icons::folder_color(&sh.pal, vol.node(id).status)), node_text(sh, vol, id))
    } else if let Some(e) = vol.encryption.as_ref().filter(|e| e.certain || e.unlocked.is_some()) {
        // Volume chiffré : cadenas et couleur, en plus de la mention dans le titre.
        let lock = if e.unlocked.is_some() { "🔓" } else { "🔒" };
        (Icon::Drive(sh.pal.encrypted), RichText::new(format!("{lock} {title}")).strong().color(sh.pal.encrypted))
    } else if vol.encryption.is_some() {
        // Simple présomption (contenu d'apparence aléatoire) : ni cadenas ni couleur du chiffrement.
        (Icon::Drive(ui.visuals().text_color()), RichText::new(format!("⚠ {title}")).strong())
    } else if vol.fs == oexplore_engine::volume::FsKind::Logical {
        // Dossier lu en mode logique : une icône de dossier, pas de disque.
        (Icon::Folder(ui.visuals().text_color()), RichText::new(title).strong())
    } else {
        (Icon::Drive(ui.visuals().text_color()), RichText::new(title).strong())
    };
    // Volume verrouillé : son contenu est inconnu, aucun nombre n'est affiché.
    let files = if vol.is_locked() { None } else { state.counts.get(v as usize).and_then(|c| c.1.get(id as usize).copied()) };
    let hint = match (unlock, files) {
        (Some(_), _) => Some(tr!("Volume verrouillé : clic droit pour le déverrouiller", "Locked volume: right-click to unlock it").to_string()),
        (None, Some(n)) if id == ROOT && vol.fs == oexplore_engine::volume::FsKind::Logical => Some(trf!("{} fichier(s) dans ce dossier et ses sous-dossiers", "{} file(s) in this folder and its subfolders", group(n))),
        (None, Some(n)) if id == ROOT && folder => Some(trf!("{} fichier(s) dans ce volume", "{} file(s) in this volume", group(n))),
        (None, Some(n)) if id == ROOT => Some(trf!("{} fichier(s) dans cette partition", "{} file(s) in this partition", group(n))),
        (None, Some(n)) if !vol.node(id).is_dir => Some(trf!("{} objet(s) enfant(s) extrait(s) de ce conteneur", "{} child object(s) extracted from this container", group(n))),
        (None, Some(n)) => Some(trf!("{} fichier(s) dans ce dossier et ses sous-dossiers", "{} file(s) in this folder and its subfolders", group(n))),
        (None, None) => None,
    };
    let hint = if inside {
        Some(trf!("{}Compris dans la liste de l'onglet actif (« Inclure les sous-dossiers »)", "{}Included in the active tab's list (“Include subfolders”)", hint.map(|h| format!("{h}\n")).unwrap_or_default()))
    } else {
        hint
    };
    // Dossier balisé : ses balises dans l'infobulle.
    let tag = (id != ROOT).then(|| sh.tags.get(&(v, id))).flatten().filter(|b| !b.is_empty());
    let hint = match tag {
        Some(b) => {
            let noms = b.iter().map(|l| trf!("« {l} »", "“{l}”")).collect::<Vec<_>>().join(", ");
            let quoi = if b.len() > 1 { trf!("Balises {noms}", "Tags {noms}") } else { trf!("Balise {noms}", "Tag {noms}") };
            Some(format!("{}{quoi}", hint.map(|h| format!("{h}\n")).unwrap_or_default()))
        }
        None => hint,
    };
    let weak = sh.pal.weak;
    let header = move |ui: &mut egui::Ui, sh: &mut Shared| {
        let resp = item(ui, selected, icon, label, files, weak);
        if reveal {
            resp.scroll_to_me(None);
        }
        let resp = match &hint {
            Some(h) => resp.on_hover_text(h.as_str()),
            None => resp,
        };
        handle(resp, sh, target, unlock);
    };
    if !has_sub {
        let row = ui.horizontal(|ui| {
            ui.add_space(18.0);
            header(ui, sh);
        });
        state.row_h = row.response.rect.height();
        return;
    }
    let cid = ui.make_persistent_id(("arbre", v, id));
    let mut fold = CollapsingState::load_with_default_open(ui.ctx(), cid, id == ROOT);
    if state.opening(v, id) {
        fold.set_open(true);
    }
    state.rows[me].fold = Some((cid, fold.is_open()));
    // Les sous-dossiers de ce dossier sont compris dans la liste de l'onglet actif.
    let below = inside || focus.included == Some((v, id));
    let (_, head, _) = fold.show_header(ui, |ui| header(ui, sh)).body(|ui| {
        let h = state.row_h;
        let step = h + ui.spacing().item_spacing.y;
        let mut skipped = 0usize;
        for &c in children.iter().filter(|&&c| vol.catalog.is_branch(c)) {
            if placeholder(ui, state, v, vol, c, Some(me), h, skipped as f32 * step) {
                skipped += 1;
                continue;
            }
            reserve(ui, h, &mut skipped);
            dir(ui, sh, state, v, vol, c, focus, Some(me), below);
        }
        reserve(ui, h, &mut skipped);
    });
    state.row_h = head.response.rect.height();
}

pub fn show(ui: &mut egui::Ui, sh: &mut Shared, state: &mut TreeState, focus: Focus) {
    let current = focus.current;
    let Some(ev) = sh.ev.clone() else {
        ui.weak(tr!("Aucune image ouverte.", "No image open."));
        return;
    };
    // Un clic dans l'arbre lui donne les touches de déplacement.
    if ui.rect_contains_pointer(ui.max_rect()) && ui.input(|i| i.pointer.any_pressed()) {
        sh.keys = KeyZone::Tree;
    }
    if sh.keys == KeyZone::Tree {
        keyboard(ui.ctx(), sh, state, current);
    }
    state.refresh(&ev);
    state.rows.clear();
    #[cfg(test)]
    {
        state.drawn = 0;
    }
    let out = egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        // Nom du fichier image, ou chemin du périphérique lu en direct.
        let name = ev.title();
        let image = state.push(Target::Image, None);
        let selected = current.as_ref() == Some(&Target::Image);
        let glyph = if ev.is_logical() { "📁" } else { "🖴" };
        let resp = ui.selectable_label(selected, RichText::new(format!("{glyph} {name}")).strong());
        if state.wants_reveal(&Target::Image) {
            resp.scroll_to_me(None);
        }
        // Format, table, et ce que la preuve dit du disque (secteur, géométrie) ;
        // pour un dossier ouvert, pas de table de partitions.
        let mut hint = if folder_opened(&ev) { ev.format.label().to_string() } else { trf!("{} · table de partitions : {}", "{} · partition table: {}", ev.format.label(), ev.scheme.label()) };
        if let Some((n, _)) = &ev.disk.sector {
            hint.push_str(&trf!(" · secteurs de {n} octets", " · sectors of {n} bytes"));
        }
        if let Some((c, _)) = &ev.disk.chs {
            hint.push_str(&trf!(" · {} cylindres, {} têtes, {} secteurs par piste", " · {} cylinders, {} heads, {} sectors per track", oexplore_engine::geometry::group(c.cylinders), c.heads, c.sectors_per_track));
        }
        hint.push_str(tr!("\nClic : ses propriétés dans le panneau de droite.", "\nClick: its properties in the right panel."));
        handle(resp.on_hover_text(hint), sh, Target::Image, None);
        ui.indent("volumes", |ui| {
            for (v, vol) in ev.volumes.iter().enumerate() {
                // Volume d'un conteneur : en retrait, sous la même partition que ses voisins.
                if vol.container.as_ref().is_some_and(|c| c.member.is_some()) {
                    ui.indent(("conteneur", v), |ui| dir(ui, sh, state, v as u16, vol, ROOT, focus, Some(image), false));
                } else {
                    dir(ui, sh, state, v as u16, vol, ROOT, focus, Some(image), false);
                }
            }
        });
    });
    state.view_h = out.inner_rect.height();
    // Le dossier à déplier l'a été (ses parents avec lui) : la demande est servie.
    state.open = None;
    // La ligne visée a été affichée, et le défilement demandé : c'est fait.
    if state.reveal.as_ref().is_some_and(|t| state.rows.iter().any(|r| &r.target == t)) {
        state.reveal = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::epaint::Shape;

    /// Dossiers d'essai : « gros » a `n` sous-dossiers ; « projet/a/b/c ».
    fn evidence(test: &str, n: usize) -> (Arc<Evidence>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("oexplore-arbre-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for i in 0..n {
            std::fs::create_dir_all(dir.join(format!("gros/d{i:05}"))).unwrap();
        }
        std::fs::create_dir_all(dir.join("projet/a/b/c")).unwrap();
        std::fs::write(dir.join("projet/a/b/c/f.txt"), b"x").unwrap();
        (Arc::new(oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap()), dir)
    }

    fn find(ev: &Evidence, path: &str) -> Key {
        let vol = &ev.volumes[0];
        (0, (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == path).unwrap_or_else(|| panic!("{path} absent")))
    }

    /// Une image de l'arbre, dans une fenêtre de 400 × 600 : les formes dessinées.
    fn frame(ctx: &egui::Context, sh: &mut Shared, state: &mut TreeState, focus: Focus) -> Vec<Shape> {
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(400.0, 600.0))), ..Default::default() };
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| show(ui, sh, state, focus));
        });
        fn flat(s: Shape, out: &mut Vec<Shape>) {
            match s {
                Shape::Vec(v) => v.into_iter().for_each(|s| flat(s, out)),
                s => out.push(s),
            }
        }
        let mut shapes = Vec::new();
        for c in out.shapes {
            flat(c.shape, &mut shapes);
        }
        shapes
    }

    /// Lignes sélectionnées dessinées : rectangles remplis de la couleur de la sélection.
    fn selected(ctx: &egui::Context, shapes: &[Shape]) -> usize {
        let fill = ctx.style().visuals.selection.bg_fill;
        shapes.iter().filter(|s| matches!(s, Shape::Rect(r) if r.fill == fill)).count()
    }

    fn shown(state: &TreeState, key: Key) -> bool {
        state.rows.iter().any(|r| r.target == Target::Dir(key.0, key.1))
    }

    #[test]
    fn tous_les_sous_dossiers_sans_points_de_suspension() {
        let (ev, dir) = evidence("tous", 20_000);
        let ctx = egui::Context::default();
        let mut sh = Shared::for_tests(ev.clone(), &ctx);
        let mut state = TreeState::new();
        let gros = find(&ev, "/gros");
        let current = Some(Target::Dir(gros.0, gros.1));
        state.open(&ev, gros);
        let mut shapes = Vec::new();
        for _ in 0..3 {
            shapes = frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None });
        }
        // Chacun des 20 000 sous-dossiers a sa ligne, dans l'ordre : aucun n'est remplacé par « … ».
        let vol = &ev.volumes[0];
        let rows: Vec<u32> = state
            .rows
            .iter()
            .filter_map(|r| match r.target {
                Target::Dir(0, id) if vol.node(id).parent == gros.1 => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 20_000);
        assert!(rows.windows(2).all(|w| vol.node(w[0]).name < vol.node(w[1]).name));
        // Seules les lignes de la partie visible sont dessinées.
        assert!(state.drawn < 80, "{} lignes dessinées", state.drawn);
        // Sans « Inclure les sous-dossiers », seul le dossier de l'onglet est sélectionné.
        assert_eq!(selected(&ctx, &shapes), 1);
        // Une image reste rapide (mesurée en compilation de mise au point).
        let t = std::time::Instant::now();
        frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: Some(gros) });
        eprintln!("image de l'arbre avec 20 000 sous-dossiers dépliés : {:?}", t.elapsed());
        // Tout en bas : les dernières lignes sont atteintes et dessinées.
        let last = (0, *rows.last().unwrap());
        state.reveal = Some(Target::Dir(last.0, last.1));
        for _ in 0..3 {
            frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None });
        }
        assert!(state.drawn < 80 && shown(&state, last));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sous_dossiers_selectionnes_quand_ils_sont_inclus() {
        let (ev, dir) = evidence("inclus", 5);
        let ctx = egui::Context::default();
        let mut sh = Shared::for_tests(ev.clone(), &ctx);
        let mut state = TreeState::new();
        let (projet, a) = (find(&ev, "/projet"), find(&ev, "/projet/a"));
        let current = Some(Target::Dir(projet.0, projet.1));
        // « projet » replié : ses sous-dossiers ne sont pas affichés.
        frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None });
        assert!(!shown(&state, a));
        // Cocher la case le déplie (et le reste) : « a » apparaît.
        state.open(&ev, projet);
        for _ in 0..3 {
            frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: Some(projet) });
        }
        assert!(shown(&state, a), "« a » affiché après l'ouverture");
        // Tout l'arbre de « projet » déplié.
        state.open(&ev, find(&ev, "/projet/a/b/c"));
        for _ in 0..3 {
            frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None });
        }
        let without = frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None });
        assert_eq!(selected(&ctx, &without), 1, "le dossier de l'onglet seul");
        // Case cochée : « projet », « a », « b » et « c » sélectionnés ; ni « gros » ni ses sous-dossiers.
        let with = frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: Some(projet) });
        assert_eq!(selected(&ctx, &with), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Un dossier ouvert en mode logique : l'arbre montre son nom, jamais de
    /// « Partition ».
    #[test]
    fn dossier_ouvert_sans_partition() {
        let (ev, dir) = evidence("dossier-seul", 1);
        assert!(folder_opened(&ev));
        let ctx = egui::Context::default();
        let mut sh = Shared::for_tests(ev.clone(), &ctx);
        let mut state = TreeState::new();
        let current: Option<Target> = None;
        let mut textes = Vec::new();
        for _ in 0..2 {
            textes = frame(&ctx, &mut sh, &mut state, Focus { current: &current, included: None })
                .into_iter()
                .filter_map(|s| match s {
                    Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
        }
        let nom = ev.path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(textes.iter().any(|t| t.contains(&format!("Dossier « {nom} »"))), "{textes:?}");
        assert!(!textes.iter().any(|t| t.contains("Partition") || t.contains("partition")), "{textes:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Clic droit sur un dossier de l'arbre : « Baliser » le vise, lui ; une
    /// partition ne le propose pas. Un dossier balisé le dit dans son infobulle.
    #[test]
    fn baliser_un_dossier_de_l_arbre() {
        let (ev, dir) = evidence("baliser", 1);
        let ctx = egui::Context::default();
        let mut sh = Shared::for_tests(ev.clone(), &ctx);
        let mut state = TreeState::new();
        let projet = find(&ev, "/projet");
        let current: Option<Target> = None;
        let mut t = 1.0;
        let mut run = |sh: &mut Shared, state: &mut TreeState, events: Vec<egui::Event>| -> Vec<(String, egui::Pos2)> {
            t += 0.5;
            let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(600.0, 600.0))), events, ..Default::default() };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| show(ui, sh, state, Focus { current: &current, included: None }));
            });
            out.shapes.iter().filter_map(|c| if let Shape::Text(t) = &c.shape { Some((t.galley.text().to_string(), t.visual_bounding_rect().center())) } else { None }).collect()
        };
        let at = |texts: &[(String, egui::Pos2)], what: &str| texts.iter().find(|(t, _)| t == what).map(|x| x.1).unwrap_or_else(|| panic!("« {what} » absent : {texts:?}"));
        let click = |pos: egui::Pos2, button: egui::PointerButton| {
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton { pos, button, pressed: true, modifiers: egui::Modifiers::NONE },
                egui::Event::PointerButton { pos, button, pressed: false, modifiers: egui::Modifiers::NONE },
            ]
        };
        run(&mut sh, &mut state, Vec::new());
        let texts = run(&mut sh, &mut state, Vec::new());
        // La partition (racine du dossier ouvert) : pas de « Baliser ».
        let racine = texts.iter().find(|(t, _)| t.contains("Dossier «")).map(|x| x.1).expect("ligne de la racine");
        run(&mut sh, &mut state, click(racine, egui::PointerButton::Secondary));
        let menu = run(&mut sh, &mut state, Vec::new());
        assert!(menu.iter().any(|x| x.0 == "Ouvrir dans l'onglet actif") && !menu.iter().any(|x| x.0 == "Baliser" || x.0 == "Exporter…"), "{menu:?}");
        run(&mut sh, &mut state, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE }]);
        sh.actions.clear();
        // Le dossier « projet » : « Baliser », puis « Nouvelle balise… ».
        let texts = run(&mut sh, &mut state, Vec::new());
        let pos = at(&texts, "projet");
        run(&mut sh, &mut state, vec![egui::Event::PointerMoved(pos)]);
        run(&mut sh, &mut state, click(pos, egui::PointerButton::Secondary));
        let menu = run(&mut sh, &mut state, Vec::new());
        // Il s'exporte aussi d'ici : la fenêtre de l'export, sur ce dossier.
        assert!(menu.iter().any(|x| x.0 == "Exporter…"), "{menu:?}");
        let baliser = at(&menu, "Baliser");
        let mut menu = run(&mut sh, &mut state, vec![egui::Event::PointerMoved(baliser)]);
        for _ in 0..4 {
            if menu.iter().any(|x| x.0 == "Nouvelle balise…") {
                break;
            }
            menu = run(&mut sh, &mut state, vec![egui::Event::PointerMoved(baliser)]);
        }
        let nouvelle = at(&menu, "Nouvelle balise…");
        run(&mut sh, &mut state, vec![egui::Event::PointerMoved(egui::pos2(nouvelle.x, baliser.y)), egui::Event::PointerMoved(nouvelle)]);
        run(&mut sh, &mut state, click(nouvelle, egui::PointerButton::Primary));
        let tagged: Vec<Vec<Key>> = sh.actions.iter().filter_map(|a| if let Action::Tag(k) = a { Some(k.clone()) } else { None }).collect();
        assert_eq!(tagged, vec![vec![projet]]);
        // « Exporter… » : la fenêtre de l'export, sur ce dossier, objets enfants non cochés.
        run(&mut sh, &mut state, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE }]);
        sh.actions.clear();
        let texts = run(&mut sh, &mut state, Vec::new());
        let pos = at(&texts, "projet");
        run(&mut sh, &mut state, vec![egui::Event::PointerMoved(pos)]);
        run(&mut sh, &mut state, click(pos, egui::PointerButton::Secondary));
        let menu = run(&mut sh, &mut state, Vec::new());
        let exporter = at(&menu, "Exporter…");
        run(&mut sh, &mut state, click(exporter, egui::PointerButton::Primary));
        let exports: Vec<(Vec<Key>, bool)> = sh.actions.iter().filter_map(|a| if let Action::Export { items, enfants } = a { Some((items.clone(), *enfants)) } else { None }).collect();
        assert_eq!(exports, vec![(vec![projet], false)]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

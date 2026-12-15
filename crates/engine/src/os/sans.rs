//! Volumes où aucun système installé n'est reconnu : disque de données, clé
//! USB, sauvegarde, collecte d'artefacts, partition de démarrage…
//!
//! Aucun système n'y est installé, mais ceux qui les ont utilisés y laissent
//! des traces : corbeilles, raccourcis, Prefetch et journaux d'événements
//! copiés, profils d'utilisateurs, journaux NTFS, marques de provenance,
//! historiques des interpréteurs, FSEvents. Elles sont cherchées dans tout le
//! volume, à toute profondeur, et lues par les mêmes lecteurs que pour un
//! système installé ; l'inventaire des artefacts (`inventory`) suit, pour
//! tous les systèmes à la fois.

use super::unix::{self, Account};
use super::{fmt_size, step, when, when_local, Ctx, Group, Key, Mark, Report, Row, Section, Table};
use crate::catalog::{Status, F_EMBEDDED, ROOT};

/// Au plus, par sorte de fichier : au-delà, le rapport le dit.
const MAX_FICHIERS: usize = 50_000;
/// Au plus, profils et dossiers personnels.
const MAX_DOSSIERS: usize = 2_000;

/// Fichiers d'historique des interpréteurs, et autres fichiers propres à un dossier personnel.
const MARQUES_UNIX: [&str; 17] = [
    ".bash_history",
    ".zsh_history",
    ".zhistory",
    ".sh_history",
    ".ash_history",
    ".python_history",
    ".mysql_history",
    ".psql_history",
    ".sqlite_history",
    ".node_repl_history",
    ".viminfo",
    ".bashrc",
    ".bash_profile",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
];

/// Ce que la traversée des volumes a trouvé.
#[derive(Default)]
pub(super) struct Trouves {
    /// Raccourcis : (utilisateur d'après le chemin, fichier).
    pub lnk: Vec<(String, Key)>,
    /// Listes de raccourcis automatiques et personnalisées.
    pub jump_auto: Vec<(String, Key)>,
    pub jump_custom: Vec<(String, Key)>,
    pub prefetch: Vec<Key>,
    pub evtx: Vec<Key>,
    pub evt: Vec<Key>,
    /// Profils Windows : (nom, dossier qui porte NTUSER.DAT ou AppData).
    pub profils: Vec<(String, Key)>,
    /// Dossiers personnels Unix : ceux qui portent un historique, .ssh, .local…
    pub comptes: Vec<Account>,
    /// Sortes de fichiers laissées au-delà de la limite : (sorte, nombre).
    pub laisses: Vec<(&'static str, usize)>,
}

/// Utilisateur d'après le chemin : le dossier qui suit « Users » ou « Documents and Settings ».
pub(super) fn owner(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("documents and settings"))
        .and_then(|i| parts.get(i + 1..parts.len().saturating_sub(1)).and_then(|rest| rest.first()))
        .map(|s| s.to_string())
        .unwrap_or_default()
}

/// Encore de la place pour un fichier de cette sorte ; sinon, il est compté parmi les laissés.
fn admis(list_len: usize, laisses: &mut Vec<(&'static str, usize)>, sorte: &'static str) -> bool {
    if list_len < MAX_FICHIERS {
        return true;
    }
    match laisses.iter_mut().find(|(s, _)| *s == sorte) {
        Some(x) => x.1 += 1,
        None => laisses.push((sorte, 1)),
    }
    false
}

/// Une traversée de chaque volume : les fichiers à lire, par sorte. Les objets
/// enfants (tirés d'une archive, d'un conteneur) et les fichiers carvés en
/// sont ; les dossiers personnels, seulement ceux de l'arborescence du volume.
pub(super) fn trouver(ctx: &Ctx) -> Trouves {
    let mut f = Trouves::default();
    let mut homes_win: Vec<Key> = Vec::new();
    let mut homes_unix: Vec<Key> = Vec::new();
    for &v in &ctx.vols {
        let vol = &ctx.ev.volumes[v];
        for id in 1..vol.catalog.nodes.len() as u32 {
            if id % 65_536 == 0 && ctx.cancelled() {
                return f;
            }
            let n = vol.node(id);
            let key = (v as u16, id);
            let lower = n.name.to_lowercase();
            // Arborescence du volume (pas un objet enfant ni un dossier virtuel) : profils et dossiers personnels.
            let in_tree = n.status != Status::Virtual && n.flags & F_EMBEDDED == 0;
            if in_tree {
                let parent = (v as u16, n.parent);
                if ((!n.is_dir && lower == "ntuser.dat") || (n.is_dir && lower == "appdata"))
                    && !super::windows::not_a_user(&vol.node(n.parent).name)
                    && !homes_win.contains(&parent)
                    && homes_win.len() < MAX_DOSSIERS
                {
                    homes_win.push(parent);
                }
                if ((!n.is_dir && MARQUES_UNIX.contains(&lower.as_str())) || (n.is_dir && (lower == ".ssh" || lower == ".local"))) && !homes_unix.contains(&parent) && homes_unix.len() < MAX_DOSSIERS {
                    homes_unix.push(parent);
                }
            }
            if n.is_dir || n.size == 0 {
                continue;
            }
            let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
            match ext {
                "lnk" if admis(f.lnk.len(), &mut f.laisses, tr!("raccourcis (.lnk)", "shortcuts (.lnk)")) => f.lnk.push((owner(&vol.catalog.path(id)), key)),
                "automaticdestinations-ms" if admis(f.jump_auto.len(), &mut f.laisses, tr!("listes de raccourcis", "shortcut lists")) => f.jump_auto.push((owner(&vol.catalog.path(id)), key)),
                "customdestinations-ms" if admis(f.jump_custom.len(), &mut f.laisses, tr!("listes de raccourcis", "shortcut lists")) => f.jump_custom.push((owner(&vol.catalog.path(id)), key)),
                "pf" if admis(f.prefetch.len(), &mut f.laisses, tr!("fichiers Prefetch", "Prefetch files")) => f.prefetch.push(key),
                "evtx" if admis(f.evtx.len(), &mut f.laisses, tr!("journaux d'événements (.evtx)", "event logs (.evtx)")) => f.evtx.push(key),
                "evt" if admis(f.evt.len(), &mut f.laisses, tr!("journaux d'événements (.evt)", "event logs (.evt)")) => f.evt.push(key),
                _ => {}
            }
        }
    }
    // Un dossier personnel à la racine du volume (profil copié sur une clé) n'a pas de nom : celui du volume en tient lieu.
    let nom = |h: Key| if h.1 == ROOT { trf!("(racine de {})", "(root of {})", ctx.vol(h).place()) } else { ctx.node(h).name.clone() };
    f.profils = homes_win.into_iter().map(|h| (nom(h), h)).collect();
    f.comptes = homes_unix.into_iter().map(|h| Account { name: nom(h), uid: None, home: Some(h) }).collect();
    f
}

/// Sans système reconnu : identification des volumes, puis les artefacts que
/// les systèmes laissent sur tout volume qu'ils utilisent.
pub(super) fn analyze(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    report.title = tr!("Artefacts hors installation", "Artifacts outside an installation").into();
    let steps: u64 = 7;
    progress("Volumes", 0, steps);
    step(ctx, report, tr!("Volumes examinés", "Volumes examined"), volumes);
    let mut n = 0u64;
    let mut next = |label: &str| {
        n += 1;
        progress(label, n, steps);
    };
    next(tr!("Recherche des artefacts dans tout le volume", "Searching for artifacts in the whole volume"));
    let f = trouver(ctx);
    if ctx.cancelled() {
        return;
    }
    super::windows::sans_installation(ctx, report, &f, &mut next);
    next(tr!("Linux et macOS : historiques, fichiers récents, SSH", "Linux and macOS: histories, recent files, SSH"));
    super::linux::sans_installation(ctx, report, &f.comptes);
    next(tr!("Corbeilles des volumes et FSEvents", "Volume recycle bins and FSEvents"));
    step(ctx, report, tr!("Corbeilles des volumes", "Volume recycle bins"), corbeilles);
    step(ctx, report, "FSEvents", super::macos::fsevents);
    for (sorte, n) in &f.laisses {
        report.notes.push(trf!("{n} {sorte} de plus, au-delà de {MAX_FICHIERS}, ne sont pas lus.", "{n} more {sorte}, beyond {MAX_FICHIERS}, are not read."));
    }
}

/// Paramètre du système de fichiers relevé à l'ouverture (`Volume::params`).
fn param(params: &[(String, String)], keys: &[&str]) -> String {
    params.iter().find(|(k, _)| keys.contains(&k.as_str())).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// Les volumes examinés : ce qui les identifie, et ce qu'ils portent.
fn volumes(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Volumes examinés", "Volumes examined"),
        tr!("Aucun système d'exploitation installé n'est reconnu sur ces volumes : ni Windows (Windows\\System32\\config), ni Linux \
         (/etc/os-release, /etc/passwd), ni macOS (SystemVersion.plist, dslocal), ni Android (build.prop, packages.xml), ni iOS \
         (/private/var/mobile). Disque de données, clé USB, sauvegarde, collecte d'artefacts ou partition de démarrage : les systèmes \
         qui s'en sont servis y laissent quand même des traces, cherchées ici dans tout le volume et à toute profondeur, objets \
         enfants et fichiers carvés compris : corbeilles, raccourcis et listes de raccourcis, Prefetch et journaux d'événements, \
         profils d'utilisateurs (NTUSER.DAT, UsrClass.dat, PowerShell), journaux NTFS ($LogFile, $J), marques de provenance, \
         historiques des interpréteurs, SSH, FSEvents ; puis l'inventaire des artefacts de tous les systèmes. Le numéro de série \
         d'un volume se retrouve dans les raccourcis et le Prefetch des postes où il a été branché.", "No installed operating system is recognized on these volumes: neither Windows (Windows\\System32\\config), nor Linux (/etc/os-release, /etc/passwd), nor macOS (SystemVersion.plist, dslocal), nor Android (build.prop, packages.xml), nor iOS (/private/var/mobile). Data disk, USB stick, backup, artifact collection or boot partition: the systems that used them still leave traces there, searched for here throughout the volume and at any depth, child objects and carved files included: recycle bins, shortcuts and shortcut lists, Prefetch and event logs, user profiles (NTUSER.DAT, UsrClass.dat, PowerShell), NTFS journals ($LogFile, $J), provenance marks, interpreter histories, SSH, FSEvents; then the inventory of the artifacts of all systems. A volume's serial number is found in the shortcuts and Prefetch of the computers it was plugged into."),
    );
    s.fact(tr!("Système d'exploitation installé", "Installed operating system"), if ctx.vols.len() > 1 { tr!("aucun reconnu sur ces volumes", "none recognized on these volumes") } else { tr!("aucun reconnu sur ce volume", "none recognized on this volume") });
    let mut t = Table::new(
        "Volumes",
        &["Volume", tr!("Système de fichiers", "File system"), tr!("Nom", "Name"), tr!("Taille", "Size"), tr!("Numéro de série ou UUID", "Serial number or UUID"), tr!("Fichiers présents", "Files present"), tr!("Effacés", "Deleted"), tr!("Carvés", "Carved"), tr!("Objets enfants", "Child objects"), tr!("Créé (UTC, d'après le système de fichiers)", "Created (UTC, according to the file system)")],
    );
    for &v in &ctx.vols {
        let vol = ctx.vol((v as u16, ROOT));
        let (mut present, mut deleted, mut carved, mut embedded) = (0usize, 0usize, 0usize, 0usize);
        for n in vol.catalog.nodes.iter().skip(1).filter(|n| !n.is_dir) {
            if n.flags & F_EMBEDDED != 0 {
                embedded += 1;
            } else if n.status == Status::Carved {
                carved += 1;
            } else if n.is_deleted() {
                deleted += 1;
            } else {
                present += 1;
            }
        }
        let name = if vol.label.is_empty() { vol.part_name.clone() } else { vol.label.clone() };
        let count = |n: usize| if n > 0 { n.to_string() } else { String::new() };
        t.push(Row::new(vec![
            vol.place(),
            vol.fs.label().to_string(),
            name,
            fmt_size(vol.len),
            param(&vol.params, &[tr!("Numéro de série", "Serial number"), "UUID"]),
            present.to_string(),
            count(deleted),
            count(carved),
            count(embedded),
            param(&vol.params, &[tr!("Création", "Creation")]),
        ]));
    }
    s.table(t);
    vec![s]
}

/// Corbeilles propres à un volume : celle de Linux sur un support amovible
/// (`.Trash-UID` à sa racine, norme XDG) et celle de macOS (`.Trashes/UID`).
fn corbeilles(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Corbeilles des volumes (.Trash-UID, .Trashes)", "Volume recycle bins (.Trash-UID, .Trashes)"),
        tr!("Sur un support amovible, Linux met à la corbeille dans .Trash-UID à la racine du volume : un fichier .trashinfo garde le \
         chemin d'origine (relatif au volume) et la date de suppression, en heure locale. macOS fait de même dans .Trashes/UID, \
         sans garder ni le chemin ni la date : seuls les éléments, leur taille et leurs dates sont listés. L'UID désigne le compte \
         du poste qui a supprimé le fichier.", "On a removable medium, Linux moves to the trash in .Trash-UID at the root of the volume: a .trashinfo file keeps the original path (relative to the volume) and the deletion date, in local time. macOS does the same in .Trashes/UID, keeping neither the path nor the date: only the items, their size and their dates are listed. The UID designates the account of the computer that deleted the file."),
    );
    let mut xdg = Table::new(tr!("Corbeille Linux (.Trash-UID)", "Linux trash (.Trash-UID)"), &[tr!("Supprimé le (locale)", "Deleted on (local)"), "UID", tr!("Chemin d'origine", "Original path"), tr!("Contenu présent", "Content present"), "Volume", tr!("Fichier .trashinfo", ".trashinfo file")]);
    let mut mac = Table::new(tr!("Corbeille macOS (.Trashes)", "macOS trash (.Trashes)"), &[tr!("Modifié (UTC)", "Modified (UTC)"), "UID", tr!("Élément", "Item"), tr!("Taille", "Size"), "Volume"]);
    for &v in &ctx.vols {
        let root = (v as u16, ROOT);
        let place = ctx.vol(root).place();
        for top in ctx.children(root) {
            let name = ctx.node(top).name.clone();
            if !ctx.node(top).is_dir {
                continue;
            }
            // .Trash-1000, ou .Trash/1000.
            let mut bins: Vec<(String, Key)> = Vec::new();
            if let Some(uid) = name.strip_prefix(".Trash-") {
                bins.push((uid.to_string(), top));
            } else if name == ".Trash" {
                bins.extend(ctx.children(top).into_iter().filter(|&k| ctx.node(k).is_dir).map(|k| (ctx.node(k).name.clone(), k)));
            } else if name == ".Trashes" {
                for user in ctx.children(top).into_iter().filter(|&k| ctx.node(k).is_dir) {
                    let uid = ctx.node(user).name.clone();
                    for k in ctx.children(user) {
                        let n = ctx.node(k);
                        if n.name == ".DS_Store" {
                            continue;
                        }
                        s.source(ctx, k);
                        mac.push(
                            Row::new(vec![when(n.modified), uid.clone(), n.name.clone(), if n.is_dir { "dossier".into() } else { fmt_size(n.size) }, place.clone()])
                                .at(n.modified)
                                .from(Some(k))
                                .mark(if ctx.is_deleted(k) { Mark::Deleted } else { Mark::None }),
                        );
                    }
                }
                continue;
            }
            for (uid, bin) in bins {
                let Some(info) = ctx.child(bin, "info") else { continue };
                let files = ctx.child(bin, "files");
                for k in ctx.children(info) {
                    if ctx.node(k).is_dir || !ctx.node(k).name.ends_with(".trashinfo") {
                        continue;
                    }
                    let Some(x) = unix::read_text(ctx, k, 1 << 16) else { continue };
                    let (path, date) = unix::trashinfo(&x);
                    let item = ctx.node(k).name.trim_end_matches(".trashinfo").to_string();
                    let present = files.and_then(|f| ctx.child(f, &item)).is_some();
                    s.source(ctx, k);
                    xdg.push(
                        Row::new(vec![when_local(date), uid.clone(), path.clone(), if present { tr!("oui", "yes").into() } else { tr!("non", "no").into() }, place.clone(), ctx.path(k)])
                            .at(date)
                            .local()
                            .from(Some(k))
                            .notable_if(super::suspicious_path(&path)),
                    );
                }
            }
        }
    }
    xdg.sort_recent();
    mac.sort_recent();
    s.table(xdg);
    s.table(mac);
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utilisateur_d_apres_le_chemin() {
        assert_eq!(owner("/Users/bob/AppData/Roaming/Microsoft/Windows/Recent/a.lnk"), "bob");
        assert_eq!(owner("/Sauvegarde/C/Documents and Settings/alice/Recent/b.lnk"), "alice");
        assert_eq!(owner("/rapport.lnk"), "");
        // Le fichier lui-même n'est pas un utilisateur.
        assert_eq!(owner("/Users/x.lnk"), "");
    }
}

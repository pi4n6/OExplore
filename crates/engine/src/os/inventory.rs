//! Inventaire des artefacts d'une installation, d'après la table des
//! signatures (`sig::TYPES`) : tous les formats que la table range parmi ceux
//! de ce système (registre, journaux, bases d'applications, mémoire, clés…),
//! comptés par type, et les copies d'artefacts sensibles trouvées hors de leur
//! emplacement habituel.
//!
//! Un fichier y entre à son contenu quand « Identifier les types par
//! signature » est déjà passé sur lui (une copie renommée de SAM reste une
//! ruche SAM), sinon à son nom ou à une extension qui n'appartient qu'à un
//! format. Les quelques fichiers dont le nom seul ne tranche pas (ruches
//! nommées SAM, SYSTEM…, vidages .dmp) sont lus en tête pour être confirmés.

use std::collections::HashMap;

use super::{clip, fmt_size, when, Ctx, Group, Key, Mark, Row, Section, Table};
use crate::catalog::Status;
use crate::sig::{self, Category, FileType, Os, TYPES};

/// Emplacements habituels d'un type, en minuscules ; « * » tient lieu d'un
/// élément de chemin. Un type absent de la liste n'a pas d'emplacement attendu.
type Usual = &'static [(&'static str, &'static [&'static str])];

const WINDOWS: Usual = &[
    ("Ruche SAM", &["/windows/system32/config/", "/windows/repair/", "/winnt/system32/config/", "/winnt/repair/"]),
    ("Ruche SECURITY", &["/windows/system32/config/", "/windows/repair/", "/winnt/system32/config/", "/winnt/repair/"]),
    ("Ruche SYSTEM", &["/windows/system32/config/", "/windows/repair/", "/winnt/system32/config/", "/winnt/repair/"]),
    ("Ruche SOFTWARE", &["/windows/system32/config/", "/windows/repair/", "/winnt/system32/config/", "/winnt/repair/"]),
    ("Ruche DEFAULT", &["/windows/system32/config/", "/windows/repair/", "/winnt/system32/config/"]),
    ("Ruche COMPONENTS", &["/windows/system32/config/"]),
    ("Ruche DRIVERS", &["/windows/system32/config/"]),
    ("Ruche Amcache", &["/windows/appcompat/programs/"]),
    ("Ruche utilisateur (NTUSER.DAT)", &["/users/*/", "/documents and settings/*/", "/windows/serviceprofiles/", "/windows/system32/config/systemprofile/"]),
    ("Ruche utilisateur (UsrClass.dat)", &["/users/*/appdata/local/microsoft/windows/", "/documents and settings/*/local settings/application data/microsoft/windows/", "/windows/serviceprofiles/"]),
    ("Annuaire Active Directory (NTDS.dit)", &["/windows/ntds/", "/windows/system32/"]),
    ("Journal d'événements (EVTX)", &["/windows/system32/winevt/logs/", "/windows/system32/logfiles/", "/windows/system32/config/systemprofile/"]),
    ("Prefetch", &["/windows/prefetch/"]),
    ("Usage des ressources (SRUM)", &["/windows/system32/sru/"]),
    ("Minividage Windows (minidump)", &["/windows/minidump/", "/windows/livekernelreports/", "/programdata/microsoft/windows/wer/", "/users/*/appdata/local/crashdumps/", "/windows/system32/config/systemprofile/appdata/local/crashdumps/"]),
    ("Vidage mémoire Windows (complet ou noyau)", &["/windows/memory.dmp", "/windows/minidump/", "/windows/livekernelreports/"]),
    ("Fichier d'hibernation Windows", &["/hiberfil.sys"]),
    ("Fichier d'échange Windows (pagefile.sys)", &["/pagefile.sys", "/swapfile.sys"]),
    ("Clé maîtresse DPAPI (Windows)", &["/users/*/appdata/roaming/microsoft/protect/", "/windows/system32/microsoft/protect/", "/documents and settings/*/application data/microsoft/protect/"]),
];

const UNIX: Usual = &[
    ("Comptes Unix (passwd, shadow, group)", &["/etc/", "/private/etc/", "/var/backups/", "/usr/share/", "/usr/lib/", "/snap/"]),
    ("Journal de connexions (utmp, wtmp, btmp)", &["/var/log/", "/var/run/", "/run/", "/private/var/log/", "/private/var/run/"]),
    ("Journal systemd (journald)", &["/var/log/journal/", "/run/log/journal/"]),
    ("Mémoire vive LiME", &[]),
    ("Trousseau Apple (keychain)", &["/users/*/library/keychains/", "/library/keychains/", "/system/library/keychains/", "/private/var/db/", "/private/var/keychains/"]),
    ("Activité Apple (KnowledgeC)", &["/private/var/db/coreduet/knowledge/", "/users/*/library/application support/knowledge/", "/private/var/mobile/library/coreduet/knowledge/"]),
    ("Autorisations macOS (TCC.db)", &["/library/application support/com.apple.tcc/", "/users/*/library/application support/com.apple.tcc/"]),
    ("Messages Apple (sms.db, chat.db)", &["/users/*/library/messages/", "/private/var/mobile/library/sms/"]),
    // À la racine du volume « VM » d'un conteneur APFS.
    ("Image de veille macOS (sleepimage)", &["/private/var/vm/", "/var/vm/", "/sleepimage"]),
];

/// Ce que l'inventaire retient d'un système (ou de plusieurs, sans système
/// reconnu) : leurs formats, catégories d'artefacts seulement.
fn wanted(t: &FileType, os: Os) -> bool {
    t.os.0 & os.0 != 0 && matches!(t.category, Category::System | Category::Database | Category::Disk | Category::Crypto | Category::Mail)
}

/// Le chemin (en minuscules) commence-t-il par l'un des motifs ?
fn under(path: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| {
        let (mut rest, mut ok) = (path, true);
        for (i, part) in p.split('*').enumerate() {
            if i == 0 {
                match rest.strip_prefix(part) {
                    Some(r) => rest = r,
                    None => {
                        ok = false;
                        break;
                    }
                }
            } else {
                // « * » : un élément de chemin, puis la suite du motif.
                let Some(slash) = rest.find('/') else {
                    ok = part.is_empty();
                    break;
                };
                match rest[slash..].strip_prefix(part) {
                    Some(r) => rest = r,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
        }
        ok
    })
}

/// Noms qui désignent peut-être une ruche ou un vidage, sans que le nom suffise : lus en tête.
fn worth_reading(name: &str, ext: &str) -> bool {
    matches!(name, "sam" | "system" | "software" | "security" | "default" | "components" | "drivers" | "bcd" | "ntds.dit" | "sam.save" | "system.save" | "security.save")
        || matches!(ext, "dmp" | "mdmp" | "hdmp" | "hiv" | "hve" | "save" | "sav" | "dit")
}

#[derive(Default)]
struct Tally {
    count: usize,
    deleted: usize,
    size: u64,
    by: [usize; 3],
    places: Vec<String>,
}

/// Section d'inventaire pour un système. `usual` : emplacements habituels des types sensibles.
pub(super) fn section(ctx: &Ctx, os: Os, label: &str) -> Vec<Section> {
    let usual: Vec<(&str, &[&str])> = match (os.contains(Os::WINDOWS), os.0 & !Os::WINDOWS.0 != 0) {
        (true, false) => WINDOWS.to_vec(),
        (false, _) => UNIX.to_vec(),
        // Sans système reconnu : les emplacements habituels de tous.
        (true, true) => WINDOWS.iter().chain(UNIX).copied().collect(),
    };
    let types: Vec<&'static FileType> = TYPES.iter().filter(|t| wanted(t, os)).collect();
    // Extensions qui n'appartiennent qu'à un seul format de toute la table : elles suffisent.
    let mut owners: HashMap<&str, Vec<&'static FileType>> = HashMap::new();
    for t in TYPES {
        for e in t.exts {
            owners.entry(e).or_default().push(t);
        }
    }
    let by_ext: HashMap<&str, &'static FileType> = owners.into_iter().filter(|(_, v)| v.len() == 1 && wanted(v[0], os)).map(|(e, v)| (e, v[0])).collect();
    let named: Vec<&'static FileType> = types.iter().copied().filter(|t| !t.names.is_empty()).collect();

    let mut found: Vec<(Key, &'static FileType, usize)> = Vec::new();
    let (mut reads, mut seen) = (0usize, 0usize);
    for &v in &ctx.vols {
        let vol = &ctx.ev.volumes[v];
        for id in 1..vol.catalog.nodes.len() as u32 {
            seen += 1;
            if seen % 4096 == 0 && ctx.cancelled() {
                return Vec::new();
            }
            let n = vol.node(id);
            if n.is_dir || n.size == 0 {
                continue;
            }
            let key = (v as u16, id);
            // 0 : contenu, 1 : nom, 2 : extension.
            if let Some(t) = ctx.known.get(&key).copied().filter(|t| wanted(t, os)) {
                found.push((key, t, 0));
                continue;
            }
            let lower = n.name.to_lowercase();
            let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
            if let Some(t) = named.iter().copied().find(|t| t.matches_name(&n.name)) {
                found.push((key, t, 1));
            } else if worth_reading(&lower, ext) && reads < 20_000 {
                reads += 1;
                let Ok(head) = vol.read_head(id, sig::HEAD) else { continue };
                if let Some(t) = sig::identify_head_in(vol, id, &head).ftype.filter(|t| wanted(t, os)) {
                    found.push((key, t, 0));
                }
            } else if let Some(&t) = by_ext.get(ext) {
                found.push((key, t, 2));
            }
        }
    }
    if found.is_empty() {
        return Vec::new();
    }

    let mut s = Section::new(
        Group::System,
        tr!("Inventaire des artefacts", "Artifact inventory"),
        trf!(
            "Les fichiers que la table des signatures range parmi les artefacts de {label} (registre, journaux, bases des applications, \
             mémoire, clés…), comptés par type : reconnus à leur contenu quand « Identifier les types par signature » est passé sur eux \
             (une copie renommée y est reconnue), sinon à leur nom, ou à une extension propre à un seul format. Les copies d'artefacts \
             sensibles hors de leur emplacement habituel sont listées à part : ruches SAM, SECURITY et SYSTEM, annuaire NTDS.dit, \
             vidages de mémoire, clés DPAPI, trousseaux… C'est la trace habituelle d'un vol d'identifiants, d'une exfiltration ou d'une \
             collecte ; ce peut être aussi une sauvegarde ou un outil d'administration.", "The files that the signature table classes among the artifacts of {label} (registry, logs, application databases, memory, keys…), counted by type: recognized by their content when “Identify file types by signature” has been run on them (a renamed copy is recognized there), otherwise by their name, or by an extension specific to a single format. Copies of sensitive artifacts outside their usual location are listed separately: SAM, SECURITY and SYSTEM hives, NTDS.dit directory, memory dumps, DPAPI keys, keychains… This is the usual trace of credential theft, exfiltration or collection; it may also be a backup or an administration tool."
        ),
    );
    if ctx.known.is_empty() {
        s.note(tr!("« Identifier les types par signature » n'est pas passé sur ces volumes : seuls le nom et l'extension ont servi, et une copie renommée n'est pas vue.", "“Identify file types by signature” has not been run on these volumes: only the name and the extension were used, and a renamed copy is not seen."));
    }
    let mut tallies: HashMap<&'static str, (Tally, &'static FileType)> = HashMap::new();
    let mut copies = Table::new(tr!("Hors de leur emplacement habituel", "Outside their usual location"), &[tr!("Modifié (UTC)", "Modified (UTC)"), "Type", tr!("Emplacement", "Location"), tr!("Taille", "Size"), tr!("Reconnu", "Recognized"), tr!("État", "Status")]);
    fn how_label() -> [&'static str; 3] {
        ["signature", tr!("nom", "name"), "extension"]
    }
    for &(k, t, how) in &found {
        let node = ctx.node(k);
        let path = ctx.path(k);
        let entry = tallies.entry(t.name).or_insert_with(|| (Tally::default(), t));
        let tally = &mut entry.0;
        tally.count += 1;
        tally.deleted += usize::from(node.is_deleted());
        tally.size += node.size;
        tally.by[how] += 1;
        let dir = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/").to_string();
        if tally.places.len() < 3 && !tally.places.contains(&dir) {
            tally.places.push(dir);
        }
        let Some((_, places)) = usual.iter().find(|(n, _)| *n == t.name) else { continue };
        let lower = path.to_lowercase();
        if under(&lower, places) {
            continue;
        }
        // Signalé hors de sa place : le contenu doit le confirmer (un fichier « group » n'est pas toujours une liste de groupes).
        if how != 0 {
            let vol = ctx.vol(k);
            let confirmed = vol.read_head(k.1, sig::HEAD).ok().is_some_and(|h| sig::identify_head_in(vol, k.1, &h).ftype.is_some_and(|f| f.is_a(t.name)));
            if !confirmed {
                continue;
            }
        }
        s.source(ctx, k);
        let state = match node.status {
            Status::Allocated => tr!("présent", "present"),
            Status::Deleted | Status::Orphan => tr!("effacé", "deleted"),
            Status::Carved => tr!("carvé", "carved"),
            Status::Virtual => tr!("objet enfant", "child object"),
        };
        let row = Row::new(vec![when(node.modified), t.name.to_string(), ctx.shown(k), fmt_size(node.size), how_label()[how].to_string(), state.to_string()]).at(node.modified).from(Some(k));
        copies.push(row.mark(if node.is_deleted() { Mark::Deleted } else { Mark::Notable }));
    }
    let mut rows: Vec<(Tally, &'static FileType)> = tallies.into_values().collect();
    rows.sort_by(|a, b| Category::ALL.iter().position(|c| *c == a.1.category).cmp(&Category::ALL.iter().position(|c| *c == b.1.category)).then(a.1.name.cmp(b.1.name)));
    let mut t = Table::new(tr!("Artefacts par type", "Artifacts by type"), &["Type", tr!("Catégorie", "Category"), tr!("Fichiers", "Files"), tr!("Dont effacés", "Of which deleted"), tr!("Taille totale", "Total size"), tr!("Reconnus (signature / nom / extension)", "Recognized (signature / name / extension)"), tr!("Emplacements (exemples)", "Locations (examples)")]);
    for (tally, ft) in rows {
        t.push(Row::new(vec![
            ft.name.to_string(),
            ft.category.label().to_string(),
            tally.count.to_string(),
            if tally.deleted > 0 { tally.deleted.to_string() } else { String::new() },
            fmt_size(tally.size),
            format!("{} / {} / {}", tally.by[0], tally.by[1], tally.by[2]),
            clip(&tally.places.join(tr!(" ; ", "; ")), 300),
        ]));
    }
    copies.sort_recent();
    s.fact(tr!("Artefacts recensés", "Artifacts listed"), trf!("{} fichier(s), {} type(s)", "{} file(s), {} type(s)", found.len(), t.rows.len()));
    if !copies.is_empty() {
        s.fact(tr!("Hors de leur emplacement habituel", "Outside their usual location"), copies.rows.len().to_string());
    }
    s.table(copies);
    s.table(t);
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emplacements() {
        assert!(under("/windows/system32/config/sam", &["/windows/system32/config/"]));
        assert!(under("/users/bob/ntuser.dat", &["/users/*/"]));
        assert!(under("/users/bob/appdata/local/crashdumps/a.dmp", &["/users/*/appdata/local/crashdumps/"]));
        assert!(!under("/users/bob/desktop/sam", &["/windows/system32/config/"]));
        assert!(!under("/temp/ntuser.dat", &["/users/*/"]));
        assert!(!under("/x", &[]));
    }
}

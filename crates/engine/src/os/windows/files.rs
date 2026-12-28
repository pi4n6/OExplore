//! Fichiers et dossiers : ShellBags, raccourcis LNK, listes de raccourcis
//! (Jump Lists), listes récentes du registre, Office, corbeille, `$LogFile`
//! et journal USN (`$J`).

use std::collections::HashMap;

use super::super::regf::RegKey;
use super::super::shellitem::{self, Item};
use super::super::{ansiz, clip, filetime, le16, le32, le64, lnk, logfile, suspicious_path, utf16z, when, Ctx, Group, Key, Mark, Row, Section, Table};
use super::{User, Win};
use crate::catalog::fmt_size;

// ------------------------------------------------------------------ ShellBags

#[allow(clippy::too_many_arguments)]
fn bag_walk(k: RegKey, prefix: &[Item], user: &str, hive: &str, src: Key, t: &mut Table, depth: u32, budget: &mut usize) {
    if depth > 40 || *budget == 0 {
        return;
    }
    // Ordre d'usage : MRUListEx (le premier est le plus récent).
    let order: Vec<u32> = k.bin("MRUListEx").map(|b| b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).take_while(|&x| x != u32::MAX).collect()).unwrap_or_default();
    for v in k.values() {
        let Ok(n) = v.name.parse::<u32>() else { continue };
        *budget = budget.saturating_sub(1);
        let d = v.data();
        let item = shellitem::parse_item(&d);
        let mut items = prefix.to_vec();
        items.push(item.clone());
        let sub = k.subkey(&v.name);
        let pos = order.iter().position(|&x| x == n);
        // La dernière écriture de la clé parente date l'élément le plus récent (position 0).
        let interacted = if pos == Some(0) { k.last_written() } else { None };
        t.push(
            Row::new(vec![
                shellitem::path(&items),
                when(interacted),
                item.kind.to_string(),
                when(item.modified),
                when(item.created),
                when(item.accessed),
                pos.map(|p| p.to_string()).unwrap_or_default(),
                user.to_string(),
                hive.to_string(),
                item.mft.map(|(r, s)| format!("{r}-{s}")).unwrap_or_default(),
            ])
            .at(interacted)
            .from(Some(src)),
        );
        if let Some(sub) = sub {
            bag_walk(sub, &items, user, hive, src, t, depth + 1, budget);
        }
    }
}

pub(super) fn shellbags(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        "ShellBags",
        tr!("Dossiers ouverts dans l'Explorateur par chaque utilisateur, y compris sur des supports amovibles, des partages réseau \
         ou dans des archives ZIP, et souvent bien après leur effacement. Les dates « modifié, créé, accédé » sont celles du \
         dossier au moment où il a été vu ; « dernière interaction » ne vaut que pour l'élément le plus récent de chaque niveau.", "Folders opened in Explorer by each user, including on removable media, network shares or in ZIP archives, and often long after their deletion. The “modified, created, accessed” dates are those of the folder when it was seen; “last interaction” only applies to the most recent item of each level."),
    );
    let mut t = Table::new(
        tr!("Dossiers vus", "Folders seen"),
        &[tr!("Chemin", "Path"), tr!("Dernière interaction (UTC)", "Last interaction (UTC)"), "Type", tr!("Modifié (UTC)", "Modified (UTC)"), tr!("Créé (UTC)", "Created (UTC)"), tr!("Accédé (UTC)", "Accessed (UTC)"), tr!("Position MRU", "MRU position"), tr!("Utilisateur", "User"), tr!("Ruche", "Hive"), tr!("Réf. MFT", "MFT ref.")],
    );
    let mut budget = 500_000usize;
    for u in &w.users {
        for (l, label, paths) in [
            (&u.usrclass, "UsrClass.dat", &["Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"][..]),
            (&u.ntuser, "NTUSER.DAT", &["Software\\Microsoft\\Windows\\Shell\\BagMRU", "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU"][..]),
        ] {
            let Some(l) = l else { continue };
            for p in paths {
                if let Some(k) = l.hive.open(p) {
                    s.source(ctx, l.key);
                    bag_walk(k, &[], &u.name, label, l.key, &mut t, 0, &mut budget);
                }
            }
        }
    }
    s.fact(tr!("Dossiers", "Folders"), t.rows.len().to_string());
    s.table(t);
    vec![s]
}

/// Attributs Windows (`FILE_ATTRIBUTE_…`) en clair ; ceux d'un fichier ordinaire
/// (« normal », « à archiver ») sont tus.
fn attributes(a: u32) -> String {
    [
        (0x10, tr!("dossier", "folder")),
        (0x01, tr!("lecture seule", "read-only")),
        (0x02, tr!("caché", "hidden")),
        (0x04, tr!("système", "system")),
        (0x100, tr!("temporaire", "temporary")),
        (0x200, tr!("creux", "sparse")),
        (0x400, tr!("point d'analyse", "reparse point")),
        (0x800, tr!("compressé", "compressed")),
        (0x1000, tr!("hors ligne", "offline")),
        (0x4000, tr!("chiffré (EFS)", "encrypted (EFS)")),
    ]
    .iter()
    .filter(|(bit, _)| a & bit != 0)
    .map(|(_, name)| *name)
    .collect::<Vec<_>>()
    .join(", ")
}

// --------------------------------------------------------------- raccourcis

fn lnk_row(ctx: &Ctx, k: Key, user: &str, l: &lnk::Link) -> Row {
    let n = ctx.node(k);
    let vol = [
        l.drive_type.clone(),
        l.drive_serial.map(|x| format!("{:04X}-{:04X}", x >> 16, x & 0xFFFF)).unwrap_or_default(),
        l.volume_label.clone(),
    ]
    .into_iter()
    .filter(|x| !x.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    Row::new(vec![
        when(n.modified),
        when(n.created),
        user.to_string(),
        l.target.clone(),
        when(l.created),
        when(l.modified),
        when(l.accessed),
        if l.size > 0 { l.size.to_string() } else { String::new() },
        attributes(l.attributes),
        vol,
        l.network_share.clone(),
        l.machine.clone(),
        l.mac.clone(),
        l.arguments.clone(),
        n.name.clone(),
    ])
    .at(n.modified)
    .from(Some(k))
    .mark(if ctx.is_deleted(k) { Mark::Deleted } else if suspicious_path(&l.target) || l.drive_type == tr!("amovible", "removable") { Mark::Notable } else { Mark::None })
}

fn lnk_columns() -> [&'static str; 15] {

    [
    tr!("Raccourci modifié (UTC)", "Shortcut modified (UTC)"),
    tr!("Raccourci créé (UTC)", "Shortcut created (UTC)"),
    tr!("Utilisateur", "User"),
    tr!("Cible", "Target"),
    tr!("Cible créée (UTC)", "Target created (UTC)"),
    tr!("Cible modifiée (UTC)", "Target modified (UTC)"),
    tr!("Cible accédée (UTC)", "Target accessed (UTC)"),
    tr!("Taille de la cible", "Target size"),
    tr!("Attributs de la cible", "Target attributes"),
    tr!("Volume (type, n° de série, nom)", "Volume (type, serial no., name)"),
    tr!("Partage réseau", "Network share"),
    tr!("Machine d'origine", "Original machine"),
    tr!("Adresse MAC", "MAC address"),
    "Arguments",
    tr!("Raccourci", "Shortcut"),
]

}

fn user_dirs<'a>(ctx: &Ctx, w: &'a Win) -> Vec<(&'a User, Key)> {
    w.users.iter().filter_map(|u| u.home.map(|h| (u, h))).filter(|(_, h)| ctx.node(*h).is_dir).collect()
}

pub(super) fn lnk_files(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut items = Vec::new();
    for (u, home) in user_dirs(ctx, w) {
        for sub in ["AppData/Roaming/Microsoft/Windows/Recent", "AppData/Roaming/Microsoft/Office/Recent", "Desktop", "Recent", tr!("Bureau", "Desktop")] {
            let Some(dir) = ctx.child(home, sub) else { continue };
            for k in ctx.children(dir) {
                let n = ctx.node(k);
                if !n.is_dir && n.name.to_lowercase().ends_with(".lnk") {
                    items.push((u.name.clone(), k));
                }
            }
        }
    }
    lnk_section(ctx, items)
}

/// Raccourcis donnés : (utilisateur, fichier).
pub(super) fn lnk_section(ctx: &Ctx, items: Vec<(String, Key)>) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Raccourcis (LNK)", "Shortcuts (LNK)"),
        tr!("Raccourcis créés par Windows à chaque ouverture d'un fichier (dossier Recent) ou par l'utilisateur (Bureau, Office) : \
         chemin de la cible, ses dates et sa taille à ce moment, volume (fixe, amovible, réseau), et machine d'origine. \
         La création du raccourci date la première ouverture, sa modification la dernière.", "Shortcuts created by Windows each time a file is opened (Recent folder) or by the user (Desktop, Office): path of the target, its dates and size at that time, volume (fixed, removable, network), and original machine. The shortcut's creation dates the first opening, its modification the last."),
    );
    let mut t = Table::new(tr!("Raccourcis", "Shortcuts"), &lnk_columns());
    for (user, k) in items {
        if ctx.cancelled() {
            break;
        }
        match ctx.read(k, 1 << 20).and_then(|b| lnk::parse(&b)) {
            Ok(l) => t.push(lnk_row(ctx, k, &user, &l)),
            Err(e) if !ctx.recovered(k) => s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k))),
            Err(_) => {}
        }
    }
    t.sort_recent();
    s.fact(tr!("Raccourcis lus", "Shortcuts read"), t.rows.len().to_string());
    s.table(t);
    vec![s]
}

/// Applications connues des listes de raccourcis, d'après leur identifiant.
fn app_id(id: &str) -> &'static str {
    match id {
        "1b4dd67f29cb1962" => tr!("Explorateur Windows", "Windows Explorer"),
        "f01b4d95cf55d32a" => tr!("Explorateur Windows (8.1, 10)", "Windows Explorer (8.1, 10)"),
        "5f7b5f1e01b83767" => tr!("Accès rapide (Explorateur)", "Quick access (Explorer)"),
        "9b9cdc69c1c24e2b" => tr!("Bloc-notes (64 bits)", "Notepad (64-bit)"),
        "918e0ecb43d17e23" => tr!("Bloc-notes (32 bits)", "Notepad (32-bit)"),
        "12dc1ea8e34b5a6" => "Paint",
        "7e4dca80246863e3" => tr!("Panneau de configuration", "Control Panel"),
        "9839aec31243a928" => "Microsoft Excel 2010",
        "a7bd71699cd38d1c" => "Microsoft Word 2010",
        "d00655d2aa12ff6d" => "Microsoft PowerPoint 2010",
        "5d696d521de238c3" => "Google Chrome",
        "9fda41b86ddcf1db" => "VLC",
        "28c8b86deab549a1" => "Internet Explorer",
        "1bc392b8e104a00e" => tr!("Connexion Bureau à distance", "Remote Desktop Connection"),
        _ => "",
    }
}

/// Entrées du flux DestList : (numéro, chemin, dernier accès, épinglé, accès, machine).
/// (numéro, chemin, dernier accès, épinglé, accès, machine)
type DestEntry = (u32, String, Option<i64>, bool, Option<u32>, String);

fn destlist(b: &[u8]) -> Vec<DestEntry> {
    let mut out = Vec::new();
    let version = le32(b, 0);
    let count = (le32(b, 4) as usize).min(100_000);
    let mut p = 32usize;
    for _ in 0..count {
        let (name_at, tail) = if version >= 2 { (128, 4) } else { (112, 0) };
        let Some(e) = b.get(p..) else { break };
        if e.len() < name_at + 2 {
            break;
        }
        let len = le16(e, name_at) as usize;
        let Some(path) = e.get(name_at + 2..name_at + 2 + 2 * len) else { break };
        out.push((
            le32(e, 88),
            utf16z(path),
            filetime(le64(e, 100)),
            le32(e, 108) != u32::MAX,
            (version >= 2).then(|| le32(e, 116)),
            ansiz(&e[72..88]),
        ));
        p += name_at + 2 + 2 * len + tail;
    }
    out
}

pub(super) fn jumplists(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let (mut auto, mut custom) = (Vec::new(), Vec::new());
    for (u, home) in user_dirs(ctx, w) {
        for (sub, ext, list) in [
            ("AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations", ".automaticdestinations-ms", &mut auto),
            ("AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations", ".customdestinations-ms", &mut custom),
        ] {
            let Some(dir) = ctx.child(home, sub) else { continue };
            for k in ctx.children(dir) {
                if ctx.node(k).name.to_lowercase().ends_with(ext) {
                    list.push((u.name.clone(), k));
                }
            }
        }
    }
    jumplist_section(ctx, auto, custom)
}

/// Listes de raccourcis données, automatiques et personnalisées : (utilisateur, fichier).
pub(super) fn jumplist_section(ctx: &Ctx, auto: Vec<(String, Key)>, custom: Vec<(String, Key)>) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Listes de raccourcis (Jump Lists)", "Shortcut lists (Jump Lists)"),
        tr!("Fichiers et dossiers récemment ouverts ou épinglés, par application (clic droit sur l'icône de la barre des tâches). \
         Les listes automatiques datent chaque dernier accès et comptent les ouvertures ; elles survivent souvent à l'effacement \
         du raccourci du dossier Recent.", "Files and folders recently opened or pinned, per application (right-click on the taskbar icon). Automatic lists date each last access and count openings; they often survive the deletion of the shortcut in the Recent folder."),
    );
    let mut t = Table::new(tr!("Entrées", "Entries"), &[tr!("Dernier accès (UTC)", "Last access (UTC)"), tr!("Utilisateur", "User"), "Application", tr!("Chemin", "Path"), tr!("Épinglé", "Pinned"), tr!("Accès", "Access"), "Machine", tr!("Cible créée (UTC)", "Target created (UTC)"), tr!("Cible modifiée (UTC)", "Target modified (UTC)"), tr!("Liste", "List")]);
    let app_of = |n: &str| {
        let id = n.split('.').next().unwrap_or("").to_lowercase();
        match app_id(&id) {
            "" => id,
            a => format!("{a} ({id})"),
        }
    };
    for (user, k) in auto {
        if ctx.cancelled() {
            break;
        }
        let n = ctx.node(k).name.clone();
        let app = app_of(&n);
        let src = ctx.source(k);
        let cfb = match crate::container::cfb::Cfb::open(&src) {
            Ok(c) => c,
            Err(e) => {
                if !ctx.recovered(k) {
                    s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k)));
                }
                continue;
            }
        };
        let Some(dl) = cfb.find("DestList") else { continue };
        for (num, path, last, pinned, count, host) in destlist(&cfb.read(&src, dl, 16 << 20)) {
            let link = cfb.find(&format!("{num:x}")).map(|i| cfb.read(&src, i, 1 << 20)).and_then(|b| lnk::parse(&b).ok());
            t.push(
                Row::new(vec![
                    when(last),
                    user.clone(),
                    app.clone(),
                    path.clone(),
                    if pinned { tr!("oui", "yes").into() } else { String::new() },
                    count.map(|c| c.to_string()).unwrap_or_default(),
                    host,
                    when(link.as_ref().and_then(|l| l.created)),
                    when(link.as_ref().and_then(|l| l.modified)),
                    n.clone(),
                ])
                .at(last)
                .from(Some(k))
                .notable_if(suspicious_path(&path)),
            );
        }
    }
    for (user, k) in custom {
        if ctx.cancelled() {
            break;
        }
        let n = ctx.node(k).name.clone();
        let Ok(b) = ctx.read(k, 16 << 20) else { continue };
        for l in lnk::scan_concatenated(&b) {
            t.push(
                Row::new(vec![
                    String::new(),
                    user.clone(),
                    app_of(&n),
                    l.target.clone(),
                    tr!("liste personnalisée", "custom list").into(),
                    String::new(),
                    l.machine.clone(),
                    when(l.created),
                    when(l.modified),
                    n.clone(),
                ])
                .from(Some(k)),
            );
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

// ------------------------------------------------------------ listes récentes

fn mru_order(k: &RegKey) -> Vec<String> {
    if let Some(b) = k.bin("MRUListEx") {
        return b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).take_while(|&x| x != u32::MAX).map(|x| x.to_string()).collect();
    }
    k.str("MRUList").map(|s| s.chars().map(|c| c.to_string()).collect()).unwrap_or_default()
}

/// Valeurs d'une liste MRU dans l'ordre d'usage : (position, nom de valeur, données).
fn mru_values(k: &RegKey) -> Vec<(usize, String, Vec<u8>)> {
    let order = mru_order(k);
    let mut vals: Vec<(usize, String, Vec<u8>)> = k
        .values()
        .into_iter()
        .filter(|v| !v.name.eq_ignore_ascii_case("MRUListEx") && !v.name.eq_ignore_ascii_case("MRUList"))
        .map(|v| (order.iter().position(|o| *o == v.name).unwrap_or(usize::MAX), v.name.clone(), v.data()))
        .collect();
    vals.sort_by_key(|v| v.0);
    vals
}

pub(super) fn mru(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Listes récentes du registre", "Registry recent lists"),
        tr!("Ce que chaque utilisateur a ouvert, cherché ou tapé : documents récents (RecentDocs), boîtes de dialogue Ouvrir et \
         Enregistrer (ComDlg32), commandes de la fenêtre Exécuter (RunMRU), chemins tapés dans l'Explorateur (TypedPaths), \
         recherches (WordWheelQuery), adresses tapées dans Internet Explorer, fichiers récents d'Office. La dernière écriture \
         d'une clé date l'élément en position 0 de sa liste.", "What each user opened, searched or typed: recent documents (RecentDocs), Open and Save dialog boxes (ComDlg32), Run window commands (RunMRU), paths typed in Explorer (TypedPaths), searches (WordWheelQuery), addresses typed in Internet Explorer, Office recent files. The last write of a key dates the item at position 0 of its list."),
    );
    let cols = ["Date (UTC)", tr!("Utilisateur", "User"), tr!("Valeur", "Value"), tr!("Détail", "Detail"), "Position", tr!("Liste", "List")];
    let mut recent = Table::new(tr!("Documents récents (RecentDocs)", "Recent documents (RecentDocs)"), &cols);
    let mut dialogs = Table::new(tr!("Boîtes de dialogue Ouvrir / Enregistrer", "Open / Save dialog boxes"), &cols);
    let mut typed = Table::new(tr!("Saisies (Exécuter, chemins, recherches, adresses)", "Entries (Run, paths, searches, addresses)"), &cols);
    let mut office = Table::new(tr!("Fichiers récents d'Office", "Office recent files"), &[tr!("Dernier accès (UTC)", "Last access (UTC)"), tr!("Utilisateur", "User"), tr!("Chemin", "Path"), "Application", tr!("Liste", "List")]);
    for u in &w.users {
        let Some(l) = &u.ntuser else { continue };
        let h = &l.hive;
        let src = Some(l.key);
        s.source(ctx, l.key);
        let ex = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
        let push = |t: &mut Table, k: &RegKey, pos: usize, name: &str, detail: String, list: &str| {
            let at = if pos == 0 { k.last_written() } else { None };
            let notable = suspicious_path(&detail) || suspicious_path(name);
            t.push(Row::new(vec![when(at), u.name.clone(), name.to_string(), detail, if pos == usize::MAX { String::new() } else { pos.to_string() }, list.to_string()]).at(at).from(src).notable_if(notable));
        };
        if let Some(k) = h.open(&format!("{ex}\\RecentDocs")) {
            for key in std::iter::once(k).chain(k.subkeys()) {
                let list = if key.name() == "RecentDocs" { "RecentDocs".to_string() } else { format!("RecentDocs\\{}", key.name()) };
                for (pos, _, d) in mru_values(&key) {
                    let name = utf16z(&d);
                    push(&mut recent, &key, pos, &name, String::new(), &list);
                }
            }
        }
        for (sub, kind) in [("ComDlg32\\OpenSavePidlMRU", 0), ("ComDlg32\\LastVisitedPidlMRU", 1), ("ComDlg32\\OpenSaveMRU", 2), ("ComDlg32\\LastVisitedMRU", 3), ("ComDlg32\\CIDSizeMRU", 4)] {
            let Some(k) = h.open(&format!("{ex}\\{sub}")) else { continue };
            let keys: Vec<RegKey> = if kind == 0 || kind == 2 { k.subkeys() } else { vec![k] };
            for key in keys {
                let list = format!("{sub}{}", if kind == 0 || kind == 2 { format!("\\{}", key.name()) } else { String::new() });
                for (pos, _, d) in mru_values(&key) {
                    let (name, detail) = match kind {
                        0 => (shellitem::path(&shellitem::parse_list(&d)), String::new()),
                        1 => {
                            let exe = utf16z(&d);
                            let rest = d.get(2 * exe.encode_utf16().count() + 2..).unwrap_or_default();
                            (exe, shellitem::path(&shellitem::parse_list(rest)))
                        }
                        3 => {
                            let exe = utf16z(&d);
                            let rest = d.get(2 * exe.encode_utf16().count() + 2..).unwrap_or_default();
                            (exe, utf16z(rest))
                        }
                        4 => (utf16z(&d), String::new()),
                        _ => (utf16z(&d), String::new()),
                    };
                    push(&mut dialogs, &key, pos, &name, detail, &list);
                }
            }
        }
        if let Some(k) = h.open(&format!("{ex}\\RunMRU")) {
            for (pos, _, d) in mru_values(&k) {
                push(&mut typed, &k, pos, utf16z(&d).trim_end_matches("\\1"), tr!("fenêtre Exécuter", "Run window").into(), "RunMRU");
            }
        }
        if let Some(k) = h.open(&format!("{ex}\\TypedPaths")) {
            for v in k.values() {
                let pos = v.name.trim_start_matches("url").parse::<usize>().map(|n| n.saturating_sub(1)).unwrap_or(usize::MAX);
                push(&mut typed, &k, pos, &v.string().unwrap_or_default(), tr!("barre d'adresse de l'Explorateur", "Explorer address bar").into(), "TypedPaths");
            }
        }
        if let Some(k) = h.open(&format!("{ex}\\WordWheelQuery")) {
            for (pos, _, d) in mru_values(&k) {
                push(&mut typed, &k, pos, &utf16z(&d), tr!("recherche dans l'Explorateur", "search in Explorer").into(), "WordWheelQuery");
            }
        }
        if let Some(k) = h.open("Software\\Microsoft\\Internet Explorer\\TypedURLs") {
            let times = h.open("Software\\Microsoft\\Internet Explorer\\TypedURLsTime");
            for v in k.values() {
                let t = times.as_ref().and_then(|tk| tk.bin(&v.name)).filter(|b| b.len() >= 8).and_then(|b| filetime(le64(&b, 0)));
                let url = v.string().unwrap_or_default();
                typed.push(Row::new(vec![when(t), u.name.clone(), url, tr!("adresse tapée (Internet Explorer, Explorateur)", "address typed (Internet Explorer, Explorer)").into(), v.name.clone(), "TypedURLs".into()]).at(t).from(src));
            }
        }
        // Office : « [F00000000][T01D…][O00000000]*C:\chemin ».
        if let Some(k) = h.open("Software\\Microsoft\\Office") {
            for (path, key) in k.descendants(20_000) {
                let name = key.name();
                if !name.eq_ignore_ascii_case("File MRU") && !name.eq_ignore_ascii_case("Place MRU") {
                    continue;
                }
                let app = path.split('\\').nth(1).unwrap_or("").to_string();
                for v in key.values() {
                    if !v.name.starts_with("Item ") || v.name.starts_with("Item Metadata") {
                        continue;
                    }
                    let raw = v.string().unwrap_or_default();
                    let t = raw.find("[T").and_then(|i| u64::from_str_radix(raw.get(i + 2..i + 18)?, 16).ok()).and_then(filetime);
                    let file = raw.rsplit('*').next().unwrap_or(&raw).to_string();
                    office.push(Row::new(vec![when(t), u.name.clone(), file.clone(), app.clone(), format!("Office\\{path}")]).at(t).from(src).notable_if(suspicious_path(&file)));
                }
            }
        }
    }
    for t in [&mut typed, &mut office] {
        t.sort_recent();
    }
    s.table(recent);
    s.table(dialogs);
    s.table(typed);
    s.table(office);
    vec![s]
}

// ----------------------------------------------------------------- corbeille

pub(super) fn recycle(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Corbeille", "Trash"),
        tr!("Fichiers mis à la corbeille : pour chacun, un fichier $I garde le chemin d'origine, la taille et la date de suppression, \
         et un fichier $R le contenu (tant que la corbeille n'a pas été vidée). Sous Windows XP, le fichier INFO2 en tient la liste.", "Files moved to the recycle bin: for each, a $I file keeps the original path, the size and the deletion date, and a $R file the content (as long as the recycle bin has not been emptied). On Windows XP, the INFO2 file keeps the list."),
    );
    let mut t = Table::new(tr!("Éléments supprimés", "Deleted items"), &[tr!("Supprimé le (UTC)", "Deleted on (UTC)"), tr!("Chemin d'origine", "Original path"), tr!("Taille", "Size"), tr!("Utilisateur", "User"), tr!("Contenu ($R) présent", "Content ($R) present"), tr!("Fichier", "File")]);
    for base in ["/$Recycle.Bin", "/RECYCLER", "/RECYCLED"] {
        for dir in ctx.list(base) {
            if !ctx.node(dir).is_dir {
                continue;
            }
            let sid = ctx.node(dir).name.clone();
            let user = w.who(&sid);
            for k in ctx.children(dir) {
                let name = ctx.node(k).name.clone();
                if name.starts_with("$I") && !ctx.node(k).is_dir {
                    let Ok(b) = ctx.read(k, 1 << 16) else { continue };
                    let (size, time, path) = match le64(&b, 0) {
                        1 => (le64(&b, 8), filetime(le64(&b, 16)), utf16z(b.get(24..).unwrap_or_default())),
                        2 => (le64(&b, 8), filetime(le64(&b, 16)), utf16z(b.get(28..28 + 2 * le32(&b, 24) as usize).unwrap_or_default())),
                        _ => continue,
                    };
                    let r = ctx.child(dir, &format!("$R{}", &name[2..])).is_some();
                    t.push(
                        Row::new(vec![when(time), path.clone(), fmt_size(size), user.clone(), if r { tr!("oui", "yes").into() } else { tr!("non", "no").into() }, ctx.path(k)])
                            .at(time)
                            .from(Some(k))
                            .mark(if ctx.is_deleted(k) { Mark::Deleted } else { Mark::None })
                            .notable_if(suspicious_path(&path)),
                    );
                } else if name.eq_ignore_ascii_case("INFO2") {
                    let Ok(b) = ctx.read(k, 16 << 20) else { continue };
                    let rec = (le32(&b, 12) as usize).max(280);
                    let mut p = 20usize;
                    while p + rec <= b.len() {
                        let e = &b[p..p + rec];
                        let path = if rec >= 800 { utf16z(&e[280..800]) } else { ansiz(&e[..260]) };
                        let time = filetime(le64(e, 268));
                        t.push(
                            Row::new(vec![when(time), path, fmt_size(le32(e, 276) as u64), user.clone(), format!("D{}{}", (b'a' + (le32(e, 264) as u8 % 26)) as char, le32(e, 260)), ctx.path(k)])
                                .at(time)
                                .from(Some(k)),
                        );
                        p += rec;
                    }
                }
            }
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

// ------------------------------------------------------------------ $LogFile

pub(super) fn logfile(ctx: &Ctx, w: &Win) -> Vec<Section> {
    logfile_on(ctx, w.volume, "")
}

/// Le `$LogFile` du volume `v` ; `suffix` s'ajoute au titre de la section
/// (« — Partition 2 », quand plusieurs volumes sont analysés ensemble).
pub(super) fn logfile_on(ctx: &Ctx, v: u16, suffix: &str) -> Vec<Section> {
    let vol = ctx.vol((v, 0)).clone();
    if vol.fs != crate::volume::FsKind::Ntfs {
        return Vec::new();
    }
    let Some(k) = vol.catalog.find_path("/$LogFile").map(|id| (v, id)).filter(|&k| !ctx.node(k).is_dir) else { return Vec::new() };
    let mut s = Section::new(
        Group::Files,
        trf!("Journal de transactions NTFS ($LogFile){suffix}", "NTFS transaction log ($LogFile){suffix}"),
        tr!("Journal circulaire des modifications des métadonnées NTFS, sur quelques minutes à quelques heures d'activité : \
         créations, renommages et effacements de fichiers y laissent le nom et les dates de l'attribut $FILE_NAME, \
         même quand la MFT ne les montre plus. Le journal n'est pas rejoué et ne date pas ses opérations.", "Circular log of NTFS metadata changes, over a few minutes to a few hours of activity: creations, renames and deletions of files leave the name and dates of the $FILE_NAME attribute there, even when the MFT no longer shows them. The log is not replayed and does not date its operations."),
    );
    s.source(ctx, k);
    let b = match ctx.read(k, 1 << 30) {
        Ok(b) => b,
        Err(e) => {
            s.note(e);
            return vec![s];
        }
    };
    let (restart, ops, counts) = logfile::ops(&b, vol.cluster_size as u64, 500_000);
    let Some(r) = restart else {
        s.note(tr!("Zone de redémarrage illisible : journal vide ou réinitialisé (par exemple par un pilote autre que celui de Windows).", "Unreadable restart area: empty or reset log (for example by a driver other than Windows')."));
        return vec![s];
    };
    s.fact(tr!("Version du journal", "Log version"), r.version.clone());
    s.fact(tr!("Taille", "Size"), fmt_size(r.file_size.max(b.len() as u64)));
    s.fact(tr!("LSN courant", "Current LSN"), r.current_lsn.to_string());
    s.fact(tr!("Dernier arrêt du volume", "Last volume shutdown"), if r.clean { tr!("propre", "clean") } else { tr!("non propre (arrêt brutal, ou volume encore monté à l'acquisition)", "not clean (abrupt shutdown, or volume still mounted at acquisition)") });
    let mut hist: Vec<(u32, &str)> = counts.iter().enumerate().filter(|(_, &n)| n > 0).map(|(i, &n)| (n, logfile::op_name(i as u16))).collect();
    hist.sort_by_key(|h| std::cmp::Reverse(h.0));
    s.fact(tr!("Opérations les plus fréquentes", "Most frequent operations"), hist.iter().take(8).map(|(n, o)| format!("{o} : {n}")).collect::<Vec<_>>().join(", "));
    // Noms actuels dans la MFT, et chemins des dossiers.
    let mut by_ref: HashMap<u64, u32> = HashMap::new();
    for (id, n) in vol.catalog.nodes.iter().enumerate().skip(1) {
        if n.flags & crate::catalog::F_ADS == 0 {
            by_ref.entry(n.fs_ref).or_insert(id as u32);
        }
    }
    let parents = crate::fs::usn::parent_paths(&vol);
    let mut t = Table::new(
        tr!("Opérations sur les noms de fichiers", "Operations on file names"),
        &["LSN", "Transaction", tr!("Opération", "Operation"), tr!("Signification", "Meaning"), tr!("Fichier ($FILE_NAME)", "File ($FILE_NAME)"), tr!("Dossier", "Folder"), tr!("Réf. MFT", "MFT ref."), tr!("Créé (UTC)", "Created (UTC)"), tr!("Modifié (UTC)", "Modified (UTC)"), tr!("MFT modifiée (UTC)", "MFT modified (UTC)"), tr!("Accédé (UTC)", "Accessed (UTC)"), tr!("Taille", "Size"), tr!("Nom actuel dans la MFT", "Current name in the MFT")],
    )
    .bulk();
    for op in &ops {
        let f = op.name.as_ref();
        let dir = f.map(|f| parents.get(&f.parent).cloned().unwrap_or_else(|| trf!("(dossier MFT {})", "(MFT folder {})", f.parent))).unwrap_or_default();
        let current = op.file_mft.and_then(|m| by_ref.get(&m)).map(|&id| vol.catalog.path(id)).unwrap_or_default();
        let deleting = matches!(op.redo, 0x03 | 0x0D | 0x0F);
        t.push(
            Row::new(vec![
                op.lsn.to_string(),
                op.transaction.to_string(),
                logfile::op_name(op.redo).to_string(),
                logfile::meaning(op).to_string(),
                f.map(|f| f.name.clone()).unwrap_or_default(),
                dir,
                op.file_mft.map(|m| m.to_string()).unwrap_or_default(),
                when(f.and_then(|f| f.created)),
                when(f.and_then(|f| f.modified)),
                when(f.and_then(|f| f.mft_modified)),
                when(f.and_then(|f| f.accessed)),
                f.filter(|f| f.size > 0).map(|f| f.size.to_string()).unwrap_or_default(),
                current,
            ])
            .from(Some(k))
            .mark(if deleting { Mark::Deleted } else { Mark::None }),
        );
    }
    s.fact(tr!("Opérations retenues", "Operations kept"), ops.len().to_string());
    s.table(t);
    vec![s]
}

// ----------------------------------------------------------------------- $J

pub(super) fn usn(ctx: &Ctx, w: &Win) -> Vec<Section> {
    usn_on(ctx, w.volume, "")
}

/// Le journal USN du volume `v` (`suffix` : voir `logfile_on`).
pub(super) fn usn_on(ctx: &Ctx, v: u16, suffix: &str) -> Vec<Section> {
    let vol = ctx.vol((v, 0)).clone();
    if vol.fs != crate::volume::FsKind::Ntfs {
        return Vec::new();
    }
    let Some(k) = vol.catalog.find_path("/$Extend/$UsnJrnl:$J").map(|id| (v, id)) else { return Vec::new() };
    let mut s = Section::new(
        Group::Files,
        trf!("Journal des modifications NTFS ($UsnJrnl:$J){suffix}", "NTFS change journal ($UsnJrnl:$J){suffix}"),
        tr!("Chaque création, écriture, renommage et effacement de fichier du volume, daté au dixième de microseconde, sur plusieurs \
         jours à plusieurs semaines. Les fichiers effacés y gardent leur nom bien après leur disparition de la MFT.", "Each creation, write, rename and deletion of a file of the volume, dated to the tenth of a microsecond, over several days to several weeks. Deleted files keep their name there long after their disappearance from the MFT."),
    );
    s.source(ctx, k);
    let Some(recs) = crate::fs::usn::records(&vol) else {
        s.note(tr!("Journal illisible.", "Unreadable journal."));
        return vec![s];
    };
    let parents = crate::fs::usn::parent_paths(&vol);
    let mut t = Table::new(tr!("Enregistrements", "Records"), &["Date (UTC)", tr!("Fichier", "File"), tr!("Dossier", "Folder"), tr!("Motifs", "Reasons"), "USN", tr!("Réf. MFT", "MFT ref."), tr!("Attributs", "Attributes")]).bulk();
    let (mut first, mut last) = (None, None);
    let mut deleted = 0usize;
    for r in &recs {
        let time = Some(r.time.secs);
        first = first.min(time).or(time);
        last = last.max(time);
        let del = r.reasons & 0x200 != 0;
        deleted += del as usize;
        let dir = parents.get(&r.parent).cloned().unwrap_or_else(|| trf!("(dossier MFT {})", "(MFT folder {})", r.parent));
        t.push(
            Row::new(vec![
                crate::catalog::fmt_stamp_iso(r.time, 7),
                r.name.clone(),
                dir.clone(),
                crate::fs::usn::reasons_text(r.reasons),
                r.usn.to_string(),
                r.file.to_string(),
                format!("{:#x}", r.attributes),
            ])
            .at(time)
            .from(Some(k))
            .mark(if del { Mark::Deleted } else { Mark::None })
            .notable_if(suspicious_path(&format!("{dir}/{}", r.name)) && r.reasons & 0x100 != 0),
        );
    }
    s.fact(tr!("Enregistrements", "Records"), recs.len().to_string());
    s.fact(tr!("Période couverte", "Period covered"), format!("{} → {} (UTC)", when(first), when(last)));
    s.fact("Effacements", deleted.to_string());
    if recs.len() >= crate::fs::usn::MAX_RECORDS {
        s.note(trf!("Seuls les {} premiers enregistrements sont lus.", "Only the first {} records are read.", crate::fs::usn::MAX_RECORDS));
    }
    s.table(t);
    let _ = clip;
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::attributes;

    /// Attributs de la cible d'un raccourci : seuls ceux qui apprennent quelque chose.
    #[test]
    fn attributs_en_clair() {
        assert_eq!(attributes(0x20), "");
        assert_eq!(attributes(0x26), "caché, système");
        assert_eq!(attributes(0x4011), "dossier, lecture seule, chiffré (EFS)");
    }
}

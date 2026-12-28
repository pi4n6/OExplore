//! Exécution de programmes : Prefetch, UserAssist, BAM, ShimCache, Amcache, SRUM.

use std::collections::HashMap;

use super::super::prefetch;
use super::super::{clip, filetime, le16, le32, le64, ole_date, rot13, suspicious_path, utf16z, when, Ctx, Group, Key, Mark, Row, Section, Table};
use super::Win;

pub(super) fn prefetch(ctx: &Ctx, _w: &Win) -> Vec<Section> {
    prefetch_of(ctx, ctx.list("/Windows/Prefetch").into_iter().filter(|&k| ctx.node(k).name.to_lowercase().ends_with(".pf")).collect())
}

/// Les fichiers Prefetch donnés.
pub(super) fn prefetch_of(ctx: &Ctx, list: Vec<Key>) -> Vec<Section> {
    let mut s = Section::new(
        Group::Execution,
        "Prefetch",
        tr!("Windows garde un fichier Prefetch par programme lancé : il prouve l'exécution, donne le nombre de lancements, \
         la date des huit derniers (un seul avant Windows 8), et les fichiers ouverts pendant les premières secondes. \
         Absent sur les serveurs et les disques SSD où le Prefetch est désactivé.", "Windows keeps one Prefetch file per program launched: it proves execution, gives the number of runs, the date of the last eight (only one before Windows 8), and the files opened during the first seconds. Missing on servers and on SSDs where Prefetch is disabled."),
    );
    let mut files = Table::new(
        tr!("Programmes exécutés", "Programs executed"),
        &[tr!("Dernière exécution (UTC)", "Last run (UTC)"), tr!("Exécutable", "Executable"), tr!("Exécutions", "Runs"), tr!("Exécutions précédentes (UTC)", "Previous runs (UTC)"), tr!("Chemin", "Path"), tr!("Volumes (n° de série, création UTC)", "Volumes (serial no., creation UTC)"), tr!("Fichiers ouverts hors de \\Windows", "Files opened outside \\Windows"), tr!("Fichier Prefetch", "Prefetch file"), tr!("Empreinte du chemin", "Path hash"), "Version"],
    );
    let mut runs = Table::new(tr!("Exécutions datées", "Dated runs"), &["Date (UTC)", tr!("Exécutable", "Executable"), tr!("Rang (1 : la plus récente)", "Rank (1: the most recent)"), tr!("Chemin", "Path")]);
    let mut bad = 0;
    for &k in &list {
        if ctx.cancelled() {
            break;
        }
        let deleted = ctx.is_deleted(k);
        let parsed = ctx.read(k, 16 << 20).and_then(|b| prefetch::parse(&b));
        let pf = match parsed {
            Ok(p) => p,
            Err(e) => {
                if !ctx.recovered(k) {
                    bad += 1;
                    s.note(trf!("{} : {e}", "{}: {e}", ctx.node(k).name));
                }
                continue;
            }
        };
        let exe_up = pf.exe.to_uppercase();
        let path = pf.files.iter().find(|f| f.to_uppercase().rsplit('\\').next().is_some_and(|n| n.starts_with(&exe_up))).map(|f| prefetch::strip_volume(f).to_string()).unwrap_or_default();
        let outside: Vec<String> =
            pf.files.iter().map(|f| prefetch::strip_volume(f).to_string()).filter(|f| !f.to_uppercase().starts_with("\\WINDOWS\\") && !f.to_uppercase().starts_with("\\$MFT")).collect();
        let last = pf.runs.first().copied();
        let mark = if deleted {
            Mark::Deleted
        } else if suspicious_path(&path) {
            Mark::Notable
        } else {
            Mark::None
        };
        files.push(
            Row::new(vec![
                when(last),
                pf.exe.clone(),
                pf.run_count.to_string(),
                pf.runs.iter().skip(1).map(|&t| when(Some(t))).collect::<Vec<_>>().join(tr!(" ; ", "; ")),
                path.clone(),
                pf.volumes.iter().map(|v| format!("{} ({:08X}{})", v.device, v.serial, v.created.map(|t| format!(", {}", when(Some(t)))).unwrap_or_default())).collect::<Vec<_>>().join(tr!(" ; ", "; ")),
                clip(&format!("{} : {}", outside.len(), outside.join(tr!(" ; ", "; "))), 2000),
                ctx.node(k).name.clone(),
                path_hash(&ctx.node(k).name, pf.hash),
                format!("{}{}", pf.version, if pf.compressed { tr!(", compressé", ", compressed") } else { "" }),
            ])
            .at(last)
            .from(Some(k))
            .mark(mark),
        );
        for (i, &t) in pf.runs.iter().enumerate() {
            runs.push(Row::new(vec![when(Some(t)), pf.exe.clone(), (i + 1).to_string(), path.clone()]).at(Some(t)).from(Some(k)).mark(mark));
        }
    }
    s.fact(tr!("Fichiers Prefetch", "Prefetch files"), list.len().to_string());
    if bad > 0 {
        s.fact(tr!("Illisibles", "Unreadable"), bad.to_string());
    }
    files.sort_recent();
    runs.sort_recent();
    s.table(files);
    s.table(runs);
    vec![s]
}

/// Empreinte du chemin du programme, que Windows écrit dans le fichier et dans
/// son nom (« CMD.EXE-4A81B364.pf ») : un nom qui en porte une autre a été changé.
fn path_hash(name: &str, hash: u32) -> String {
    let named = name.rsplit_once('.').and_then(|(stem, _)| stem.rsplit_once('-')).and_then(|(_, h)| u32::from_str_radix(h, 16).ok());
    match named {
        Some(h) if h != hash => trf!("{hash:08X} (nom du fichier : {h:08X})", "{hash:08X} (file name: {h:08X})"),
        _ => format!("{hash:08X}"),
    }
}

/// Dossiers connus qui préfixent les noms de UserAssist.
fn known_folder(g: &str) -> Option<&'static str> {
    Some(match g.to_ascii_uppercase().as_str() {
        "{6D809377-6AF0-444B-8957-A3773F02200E}" => "C:\\Program Files",
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}" => "C:\\Program Files (x86)",
        "{905E63B6-C1BF-494E-B29C-65B732D3D21A}" => "C:\\Program Files",
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" => "C:\\Windows\\System32",
        "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}" => "C:\\Windows\\SysWOW64",
        "{F38BF404-1D43-42F2-9305-67DE0B28FC23}" => "C:\\Windows",
        "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}" => tr!("Menu Démarrer (tous)", "Start menu (all)"),
        "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}" => tr!("Menu Démarrer", "Start menu"),
        "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}" => tr!("Épinglés", "Pinned"),
        "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}" => "%LOCALAPPDATA%",
        "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}" => "%APPDATA%",
        "{374DE290-123F-4565-9164-39C4925E467B}" => tr!("Téléchargements", "Downloads"),
        "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}" => "Documents",
        "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}" => tr!("Bureau", "Desktop"),
        _ => return None,
    })
}

fn expand_known(name: &str) -> String {
    if name.starts_with('{') {
        if let Some(end) = name.find('}') {
            if let Some(f) = known_folder(&name[..=end]) {
                return format!("{f}{}", &name[end + 1..]);
            }
        }
    }
    name.to_string()
}

pub(super) fn userassist(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Execution,
        "UserAssist",
        tr!("Programmes et raccourcis lancés depuis l'interface graphique (Explorateur, menu Démarrer), par utilisateur : \
         nombre de lancements, durée au premier plan et date du dernier. Les noms sont chiffrés en ROT13 dans le registre.", "Programs and shortcuts launched from the graphical interface (Explorer, Start menu), per user: number of runs, time in the foreground and date of the last one. Names are ROT13-encoded in the registry."),
    );
    let mut t = Table::new(tr!("Lancements depuis l'interface", "Launches from the interface"), &[tr!("Dernière exécution (UTC)", "Last run (UTC)"), tr!("Utilisateur", "User"), tr!("Programme ou raccourci", "Program or shortcut"), tr!("Exécutions", "Runs"), tr!("Durée au premier plan", "Time in the foreground"), tr!("Catégorie", "Category")]);
    for u in &w.users {
        let Some(l) = &u.ntuser else { continue };
        let Some(ua) = l.hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist") else { continue };
        s.source(ctx, l.key);
        for g in ua.subkeys() {
            let cat = match g.name().to_uppercase().as_str() {
                "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}" => tr!("exécutable", "executable"),
                "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}" => tr!("raccourci", "shortcut"),
                "{5E6AB780-7743-11CF-A12B-00AA004AE837}" | "{75048700-EF1F-11D0-9888-006097DEACF9}" => "Windows XP",
                _ => "autre",
            };
            let Some(count) = g.subkey("Count") else { continue };
            for v in count.values() {
                let name = rot13(&v.name);
                if name.starts_with("UEME_CTL") || name.is_empty() {
                    continue;
                }
                let d = v.data();
                let (runs, focus, last) = match d.len() {
                    72.. => (le32(&d, 4), Some(le32(&d, 12)), filetime(le64(&d, 60))),
                    16..=71 => (le32(&d, 4).saturating_sub(5), None, filetime(le64(&d, 8))),
                    _ => continue,
                };
                let focus = focus.filter(|&ms| ms > 0).map(|ms| format!("{}:{:02}:{:02}", ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60)).unwrap_or_default();
                let prog = expand_known(name.trim_start_matches("UEME_RUNPATH:").trim_start_matches("UEME_RUNPIDL:"));
                t.push(Row::new(vec![when(last), u.name.clone(), prog.clone(), runs.to_string(), focus, cat.into()]).at(last).from(Some(l.key)).notable_if(suspicious_path(&prog)));
            }
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

pub(super) fn bam(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Execution,
        "BAM / DAM",
        tr!("Le service de modération des tâches de fond (Windows 10 1709 et suivants) note, par utilisateur, la dernière exécution \
         de chaque programme. Les entrées s'effacent au bout d'une semaine environ.", "The background activity moderator service (Windows 10 1709 and later) records, per user, the last run of each program. Entries are erased after about a week."),
    );
    let mut t = Table::new(tr!("Dernières exécutions", "Last runs"), &[tr!("Dernière exécution (UTC)", "Last run (UTC)"), tr!("Utilisateur", "User"), tr!("Programme", "Program"), "Service"]);
    for svc in ["bam", "dam"] {
        for base in [format!("Services\\{svc}\\State\\UserSettings"), format!("Services\\{svc}\\UserSettings")] {
            let Some(k) = w.system(&base) else { continue };
            for user in k.subkeys() {
                let sid = user.name();
                for v in user.values() {
                    let d = v.data();
                    if d.len() < 8 || v.name.eq_ignore_ascii_case("Version") || v.name.eq_ignore_ascii_case("SequenceNumber") {
                        continue;
                    }
                    let last = filetime(le64(&d, 0));
                    t.push(Row::new(vec![when(last), w.who(&sid), v.name.clone(), svc.to_uppercase()]).at(last).from(w.sys.as_ref().map(|l| l.key)).notable_if(suspicious_path(&v.name)));
                }
            }
        }
    }
    if let Some(l) = &w.sys {
        s.source(ctx, l.key);
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

/// Entrées du cache de compatibilité : (chemin, date de modification du fichier, drapeau « exécuté » de Windows 7).
/// Entrée du cache : (chemin, date de modification du fichier, drapeau « exécuté » de Windows 7).
type ShimEntry = (String, Option<i64>, Option<bool>);

fn shim_entries(b: &[u8]) -> Result<(Vec<ShimEntry>, &'static str), String> {
    let mut out = Vec::new();
    let sig = le32(b, 0);
    match sig {
        0xBADC_0FEE => {
            // Windows 7 et 2008 R2 : 32 ou 64 bits.
            let n = (le32(b, 4) as usize).min(10_000);
            let x64 = {
                let off = le64(b, 0x80 + 8) as usize;
                le16(b, 0x80) <= le16(b, 0x82) && off > 0x80 && off < b.len()
            };
            let size = if x64 { 48 } else { 32 };
            for i in 0..n {
                let e = 0x80 + i * size;
                if e + size > b.len() {
                    break;
                }
                let len = le16(b, e) as usize;
                let (off, ft, flags) = if x64 { (le64(b, e + 8) as usize, le64(b, e + 16), le32(b, e + 24)) } else { (le32(b, e + 4) as usize, le64(b, e + 8), le32(b, e + 16)) };
                let path = off.checked_add(len).and_then(|end| b.get(off..end)).map(utf16z).unwrap_or_default();
                out.push((path, filetime(ft), Some(flags & 2 != 0)));
            }
            Ok((out, if x64 { tr!("Windows 7 (64 bits)", "Windows 7 (64-bit)") } else { tr!("Windows 7 (32 bits)", "Windows 7 (32-bit)") }))
        }
        0x30 | 0x34 | 0x80 => {
            // Windows 8, 8.1, 10, 11 : entrées « 00ts » / « 10ts ».
            let win8 = sig == 0x80;
            let mut p = sig as usize;
            while p + 12 <= b.len() && out.len() < 10_000 {
                let tag = &b[p..p + 4];
                if tag != b"10ts" && tag != b"00ts" {
                    break;
                }
                let size = le32(b, p + 8) as usize;
                let e = b.get(p + 12..p + 12 + size).unwrap_or_default();
                let plen = le16(e, 0) as usize;
                let path = e.get(2..2 + plen).map(utf16z).unwrap_or_default();
                let mut q = 2 + plen;
                if win8 && tag == b"10ts" {
                    q += 2 + le16(e, q) as usize;
                }
                if win8 {
                    q += 8;
                }
                out.push((path, filetime(le64(e, q)), None));
                p += 12 + size;
            }
            Ok((out, if win8 { "Windows 8 / 8.1" } else { "Windows 10 / 11" }))
        }
        0xDEAD_BEEF => Err(tr!("format de Windows XP, non décodé", "Windows XP format, not decoded").into()),
        _ => Err(trf!("format inconnu (signature {sig:#x})", "unknown format (signature {sig:#x})")),
    }
}

pub(super) fn shimcache(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Execution,
        "ShimCache (AppCompatCache)",
        tr!("Cache de compatibilité des applications : programmes que Windows a examinés, du plus récent au plus ancien, avec la date \
         de dernière modification du fichier (pas celle de l'exécution). Depuis Windows 8, la présence d'une entrée ne prouve pas \
         l'exécution ; sous Windows 7, l'indicateur « exécuté » le suggère. Le cache n'est écrit qu'à l'arrêt du système.", "Application compatibility cache: programs that Windows examined, from the most recent to the oldest, with the date of last modification of the file (not that of execution). Since Windows 8, the presence of an entry does not prove execution; on Windows 7, the “executed” flag suggests it. The cache is only written at system shutdown."),
    );
    let mut t = Table::new(tr!("Entrées", "Entries"), &["Position", tr!("Chemin", "Path"), tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Exécuté (Windows 7)", "Executed (Windows 7)"), tr!("Jeu de contrôle", "Control set")]);
    let Some(sys) = &w.sys else { return Vec::new() };
    s.source(ctx, sys.key);
    let mut sets: Vec<String> = sys.hive.root().subkeys().iter().map(|k| k.name()).filter(|n| n.to_lowercase().starts_with("controlset")).collect();
    sets.sort();
    for cs in sets {
        let Some(d) = sys.hive.open(&format!("{cs}\\Control\\Session Manager\\AppCompatCache")).and_then(|k| k.bin("AppCompatCache")) else { continue };
        match shim_entries(&d) {
            Ok((entries, fmt)) => {
                s.fact(format!("Format ({cs})"), trf!("{fmt}, {} entrée(s)", "{fmt}, {} entry(ies)", entries.len()));
                for (i, (path, t_mod, exec)) in entries.into_iter().enumerate() {
                    t.push(
                        Row::new(vec![(i + 1).to_string(), path.clone(), when(t_mod), exec.map(|e| if e { tr!("oui", "yes") } else { tr!("non", "no") }.to_string()).unwrap_or_default(), cs.clone()])
                            .from(Some(sys.key))
                            .notable_if(suspicious_path(&path)),
                    );
                }
            }
            Err(e) => s.note(trf!("{cs} : {e}", "{cs}: {e}")),
        }
    }
    s.table(t);
    vec![s]
}

pub(super) fn amcache(ctx: &Ctx) -> Vec<Section> {
    let Some(k) = ctx.file("/Windows/AppCompat/Programs/Amcache.hve") else { return Vec::new() };
    let mut s = Section::new(
        Group::Execution,
        "Amcache",
        tr!("Inventaire des programmes de Windows (Amcache.hve) : chemin, empreinte SHA-1, éditeur, version et date de compilation \
         des exécutables vus sur le poste. La dernière écriture de la clé approche la première présence du programme ; \
         une entrée ne prouve pas à elle seule l'exécution.", "Windows program inventory (Amcache.hve): path, SHA-1 hash, publisher, version and compilation date of the executables seen on the computer. The last write of the key approximates the first presence of the program; an entry alone does not prove execution."),
    );
    s.source(ctx, k);
    let l = match super::load_hive(ctx, k) {
        Ok(l) => l,
        Err(e) => {
            s.note(e);
            return vec![s];
        }
    };
    if let Some(r) = &l.hive.recovery {
        s.note(trf!("Amcache.hve : {r}.", "Amcache.hve: {r}."));
    }
    let mut files = Table::new(tr!("Fichiers inventoriés", "Inventoried files"), &[tr!("Première présence (UTC, clé)", "First presence (UTC, key)"), tr!("Chemin", "Path"), "SHA-1", tr!("Éditeur", "Publisher"), tr!("Produit", "Product"), "Version", tr!("Taille", "Size"), tr!("Compilé le", "Compiled on"), tr!("Composant du système", "System component")]);
    if let Some(inv) = l.hive.open("Root\\InventoryApplicationFile") {
        for e in inv.subkeys() {
            let path = e.str("LowerCaseLongPath").unwrap_or_default();
            let sha1 = e.str("FileId").map(|s| s.trim_start_matches("0000").to_string()).unwrap_or_default();
            let t = e.last_written();
            files.push(
                Row::new(vec![
                    when(t),
                    path.clone(),
                    sha1,
                    e.str("Publisher").unwrap_or_default(),
                    e.str("ProductName").unwrap_or_default(),
                    e.str("Version").unwrap_or_default(),
                    e.value("Size").map(|v| v.display()).unwrap_or_default(),
                    e.str("LinkDate").unwrap_or_default(),
                    if e.u32("IsOsComponent") == Some(1) { tr!("oui", "yes").into() } else { String::new() },
                ])
                .at(t)
                .from(Some(k))
                .notable_if(suspicious_path(&path)),
            );
        }
    }
    // Format ancien (Windows 7 et 8) : Root\File\{volume}\{entrée}.
    if let Some(old) = l.hive.open("Root\\File") {
        for vol in old.subkeys() {
            for e in vol.subkeys() {
                let path = e.str("15").unwrap_or_default();
                let t = e.last_written();
                files.push(
                    Row::new(vec![
                        when(t),
                        path.clone(),
                        e.str("101").map(|s| s.trim_start_matches("0000").to_string()).unwrap_or_default(),
                        e.str("1").unwrap_or_default(),
                        e.str("0").unwrap_or_default(),
                        e.str("d").unwrap_or_default(),
                        e.value("6").map(|v| v.display()).unwrap_or_default(),
                        e.u32("f").filter(|&x| x > 0).map(|x| when(Some(x as i64))).unwrap_or_default(),
                        String::new(),
                    ])
                    .at(t)
                    .from(Some(k))
                    .notable_if(suspicious_path(&path)),
                );
            }
        }
    }
    files.sort_recent();
    s.fact(tr!("Fichiers inventoriés", "Inventoried files"), files.rows.len().to_string());
    s.table(files);
    let mut apps = Table::new(tr!("Applications inventoriées", "Inventoried applications"), &[tr!("Installée le", "Installed on"), tr!("Nom", "Name"), "Version", tr!("Éditeur", "Publisher"), tr!("Dossier", "Folder"), "Source", tr!("Clé modifiée (UTC)", "Key modified (UTC)")]);
    if let Some(inv) = l.hive.open("Root\\InventoryApplication") {
        for e in inv.subkeys() {
            let Some(name) = e.str("Name") else { continue };
            apps.push(
                Row::new(vec![
                    e.str("InstallDate").unwrap_or_default(),
                    name,
                    e.str("Version").unwrap_or_default(),
                    e.str("Publisher").unwrap_or_default(),
                    e.str("RootDirPath").unwrap_or_default(),
                    e.str("Source").unwrap_or_default(),
                    when(e.last_written()),
                ])
                .at(e.last_written())
                .from(Some(k)),
            );
        }
    }
    apps.sort_recent();
    s.table(apps);
    vec![s]
}

/// Type d'interface d'après l'identifiant local (LUID) : ses 16 bits de poids fort.
fn if_type(luid: i64) -> &'static str {
    match (luid as u64 >> 48) & 0xFFFF {
        6 => "Ethernet",
        71 => "Wi-Fi",
        243 | 244 => tr!("réseau mobile", "mobile network"),
        23 => "PPP",
        131 => "tunnel",
        24 => tr!("boucle locale", "loopback"),
        _ => "",
    }
}

pub(super) fn srum(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let Some(k) = ctx.file("/Windows/System32/sru/SRUDB.dat") else { return Vec::new() };
    let mut s = Section::new(
        Group::Execution,
        "SRUM",
        tr!("Moniteur d'utilisation des ressources système (SRUDB.dat, Windows 8 et suivants) : par heure environ et par application, \
         temps processeur, octets lus et écrits, octets envoyés et reçus sur le réseau, durées de connexion. \
         Couvre en général les 30 à 60 derniers jours.", "System resource usage monitor (SRUDB.dat, Windows 8 and later): about hourly and per application, CPU time, bytes read and written, bytes sent and received on the network, connection durations. Generally covers the last 30 to 60 days."),
    );
    s.source(ctx, k);
    let src = ctx.source(k);
    let mut db = match crate::browser::ese::Ese::open(&src, ctx.cancel) {
        Ok(db) => db,
        Err(e) => {
            s.note(trf!("SRUDB.dat : {e}", "SRUDB.dat: {e}"));
            return vec![s];
        }
    };
    for n in db.take_notes() {
        s.note(n);
    }
    // Identifiants → noms d'applications et SID d'utilisateurs.
    let mut ids: HashMap<i64, String> = HashMap::new();
    let _ = db.rows("SruDbIdMapTable", &["IdType", "IdIndex", "IdBlob"], ctx.cancel, &mut |v| {
        let (ty, idx) = (v[0].int().unwrap_or(-1), v[1].int().unwrap_or(-1));
        let name = match (ty, v[2].bin()) {
            (3, Some(b)) => super::super::sid(b).map(|sid| w.who(&sid)).unwrap_or_default(),
            (_, Some(b)) => utf16z(b),
            _ => String::new(),
        };
        ids.insert(idx, name);
        true
    });
    let name = |v: &crate::browser::ese::EseValue| v.int().and_then(|i| ids.get(&i).cloned()).unwrap_or_default();
    let stamp = |v: &crate::browser::ese::EseValue| v.int().and_then(|raw| ole_date(f64::from_bits(raw as u64)));
    let mut apps = Table::new(
        tr!("Ressources par application", "Resources per application"),
        &["Date (UTC)", "Application", tr!("Utilisateur", "User"), tr!("Temps processeur premier plan", "Foreground CPU time"), tr!("Temps processeur arrière-plan", "Background CPU time"), tr!("Octets lus (premier plan)", "Bytes read (foreground)"), tr!("Octets écrits (premier plan)", "Bytes written (foreground)"), tr!("Octets lus (arrière-plan)", "Bytes read (background)"), tr!("Octets écrits (arrière-plan)", "Bytes written (background)")],
    );
    let cols = ["TimeStamp", "AppId", "UserId", "ForegroundCycleTime", "BackgroundCycleTime", "ForegroundBytesRead", "ForegroundBytesWritten", "BackgroundBytesRead", "BackgroundBytesWritten"];
    let _ = db.rows("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", &cols, ctx.cancel, &mut |v| {
        let t = stamp(&v[0]);
        let app = name(&v[1]);
        let mut cells = vec![when(t), app.clone(), name(&v[2])];
        cells.extend(v[3..].iter().map(|x| x.int().map(|n| n.to_string()).unwrap_or_default()));
        apps.push(Row::new(cells).at(t).from(Some(k)).notable_if(suspicious_path(&app)));
        true
    });
    let mut net = Table::new(tr!("Réseau par application", "Network per application"), &["Date (UTC)", "Application", tr!("Utilisateur", "User"), tr!("Octets envoyés", "Bytes sent"), tr!("Octets reçus", "Bytes received"), "Interface", tr!("Profil réseau (n°)", "Network profile (no.)")]);
    let _ = db.rows("{973F5D5C-1D90-4944-BE8E-24B94231A174}", &["TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd", "InterfaceLuid", "L2ProfileId"], ctx.cancel, &mut |v| {
        let t = stamp(&v[0]);
        let app = name(&v[1]);
        net.push(
            Row::new(vec![
                when(t),
                app.clone(),
                name(&v[2]),
                v[3].int().map(|n| n.to_string()).unwrap_or_default(),
                v[4].int().map(|n| n.to_string()).unwrap_or_default(),
                v[5].int().map(if_type).unwrap_or_default().to_string(),
                v[6].int().map(|n| n.to_string()).unwrap_or_default(),
            ])
            .at(t)
            .from(Some(k))
            .notable_if(suspicious_path(&app)),
        );
        true
    });
    let mut conn = Table::new(tr!("Connexions réseau", "Network connections"), &["Date (UTC)", tr!("Connecté depuis (UTC)", "Connected since (UTC)"), tr!("Durée connectée (s)", "Connected duration (s)"), "Interface", tr!("Profil réseau (n°)", "Network profile (no.)")]);
    let _ = db.rows("{DD6636C4-8929-4683-974E-22C046A43763}", &["TimeStamp", "ConnectStartTime", "ConnectedTime", "InterfaceLuid", "L2ProfileId"], ctx.cancel, &mut |v| {
        let t = stamp(&v[0]);
        conn.push(
            Row::new(vec![
                when(t),
                when(v[1].int().and_then(|f| filetime(f as u64))),
                v[2].int().map(|n| n.to_string()).unwrap_or_default(),
                v[3].int().map(if_type).unwrap_or_default().to_string(),
                v[4].int().map(|n| n.to_string()).unwrap_or_default(),
            ])
            .at(t)
            .from(Some(k)),
        );
        true
    });
    for n in db.take_notes() {
        s.note(n);
    }
    for t in [&mut apps, &mut net, &mut conn] {
        t.sort_recent();
    }
    s.fact(tr!("Applications et comptes connus", "Known applications and accounts"), ids.len().to_string());
    s.table(apps);
    s.table(net);
    s.table(conn);
    if s.tables.iter().all(|t| t.rows.is_empty()) {
        s.note(tr!("Aucune ligne lue dans les tables connues de SRUM (base vide, ou format d'une version de Windows non reconnue).", "No row read in the known SRUM tables (empty database, or format of an unrecognized Windows version)."));
    }
    vec![s]
}

/// Chronologie de Windows (ActivitiesCache.db) : applications ouvertes et
/// documents, par utilisateur, avec début, fin et durée d'usage. Introduite
/// avec Windows 10 1803 ; souvent désactivée depuis Windows 11.
pub(super) fn timeline(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut dbs: Vec<(super::super::Key, String)> = Vec::new();
    for u in &w.users {
        let Some(home) = u.home else { continue };
        let Some(base) = ctx.child(home, "AppData/Local/ConnectedDevicesPlatform") else { continue };
        for k in ctx.walk(base, 2000) {
            if ctx.node(k).name.eq_ignore_ascii_case("ActivitiesCache.db") {
                dbs.push((k, u.name.clone()));
            }
        }
    }
    if dbs.is_empty() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Execution,
        tr!("Chronologie de Windows (Timeline)", "Windows Timeline"),
        tr!("Activités enregistrées par la chronologie de Windows (ActivitiesCache.db) : application au premier plan et documents \
         ouverts, avec le début, la fin et la durée d'engagement de l'utilisateur. Un même usage apparaît souvent deux fois \
         (ouverture, puis engagement daté). Présent de Windows 10 1803 à 1909 surtout.", "Activities recorded by the Windows timeline (ActivitiesCache.db): application in the foreground and documents opened, with the start, end and duration of user engagement. The same use often appears twice (opening, then dated engagement). Present mostly from Windows 10 1803 to 1909."),
    );
    let mut t = Table::new(
        tr!("Activités", "Activities"),
        &[tr!("Début (UTC)", "Start (UTC)"), tr!("Utilisateur", "User"), "Application", tr!("Affichage", "View"), "Type", tr!("Fin (UTC)", "End (UTC)"), tr!("Durée (s)", "Duration (s)"), tr!("Adresse / document", "Address / document"), tr!("Dernière modification (UTC)", "Last modification (UTC)")],
    );
    for (k, user) in dbs {
        s.source(ctx, k);
        let res = crate::container::sqlite::with_db(ctx.vol(k), k.1, ctx.cancel, |db| {
            let cols = ["AppId", "ActivityType", "StartTime", "EndTime", "LastModifiedTime", "Payload", "ExpirationTime"];
            let _ = db.rows("Activity", &cols, &mut |v| {
                let app = app_of(&v[0].text());
                let kind = activity_type(v[1].int().unwrap_or(-1));
                let (start, end) = (v[2].int().and_then(super::super::plausible), v[3].int().and_then(super::super::plausible));
                let payload = v[5].blob().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_else(|| v[5].text());
                let (display, uri, dur) = payload_fields(&payload);
                let duration = match (start, end) {
                    (Some(a), Some(b)) if b > a => (b - a).to_string(),
                    _ => dur,
                };
                t.push(
                    Row::new(vec![
                        when(start),
                        user.clone(),
                        app.clone(),
                        display,
                        kind.into(),
                        when(end),
                        duration,
                        uri,
                        when(v[4].int().and_then(super::super::plausible)),
                    ])
                    .at(start.or(v[4].int()))
                    .from(Some(k))
                    .notable_if(suspicious_path(&app)),
                );
                true
            });
            db.take_notes()
        });
        match res {
            Ok(notes) => notes.into_iter().for_each(|n| s.note(n)),
            Err(e) => s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k))),
        }
    }
    t.sort_recent();
    s.fact(tr!("Activités", "Activities"), t.rows.len().to_string());
    s.table(t);
    vec![s]
}

/// Application depuis le champ AppId (tableau JSON de `{application, platform}`).
fn app_of(appid: &str) -> String {
    if let Ok(serde_json::Value::Array(a)) = serde_json::from_str::<serde_json::Value>(appid) {
        for e in &a {
            if let Some(app) = e.get("application").and_then(|x| x.as_str()) {
                if !app.is_empty() && app != "ms-shellactivity" {
                    return app.to_string();
                }
            }
        }
    }
    appid.trim_matches(['[', ']', '"']).to_string()
}

/// (affichage, adresse/document, durée d'engagement) depuis le Payload JSON.
fn payload_fields(payload: &str) -> (String, String, String) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
        return (String::new(), String::new(), String::new());
    };
    let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let display = [g("displayText"), g("appDisplayName")].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
    let uri = [g("activationUri"), g("contentUri"), g("description")].into_iter().find(|x| !x.is_empty() && x != "ms-shellactivity:").unwrap_or_default();
    let dur = v.get("activeDurationSeconds").and_then(|x| x.as_i64()).map(|n| n.to_string()).unwrap_or_default();
    (display, uri, dur)
}

fn activity_type(t: i64) -> &'static str {
    match t {
        2 => "notification",
        3 => tr!("mobile (lien)", "mobile (link)"),
        5 => tr!("ouverture / premier plan", "opening / foreground"),
        6 => tr!("engagement de l'utilisateur", "user engagement"),
        10 => tr!("presse-papier", "clipboard"),
        11 => tr!("copier-coller", "copy and paste"),
        16 => tr!("copie dans le cloud", "cloud copy"),
        _ => "autre",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dossiers_connus() {
        assert_eq!(expand_known("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe"), "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(expand_known("Microsoft.Windows.Explorer"), "Microsoft.Windows.Explorer");
    }

    /// L'empreinte du chemin est montrée, et l'écart avec le nom du fichier dit.
    #[test]
    fn empreinte_du_chemin() {
        assert_eq!(path_hash("CMD.EXE-4A81B364.pf", 0x4A81_B364), "4A81B364");
        assert_eq!(path_hash("CMD.EXE-4A81B364.pf", 0x0BD3_0981), "0BD30981 (nom du fichier : 4A81B364)");
        assert_eq!(path_hash("copie.pf", 0x0BD3_0981), "0BD30981");
    }

    #[test]
    fn shimcache_windows10() {
        let mut b = vec![0u8; 0x34];
        b[..4].copy_from_slice(&0x34u32.to_le_bytes());
        let path: Vec<u8> = "C:\\a.exe".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut e = Vec::new();
        e.extend_from_slice(&(path.len() as u16).to_le_bytes());
        e.extend_from_slice(&path);
        e.extend_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        e.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(b"10ts");
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(e.len() as u32).to_le_bytes());
        b.extend_from_slice(&e);
        let (entries, fmt) = shim_entries(&b).unwrap();
        assert_eq!(fmt, "Windows 10 / 11");
        assert_eq!(entries[0].0, "C:\\a.exe");
        assert_eq!(when(entries[0].1), "2019-04-17 18:40:00");
    }
}

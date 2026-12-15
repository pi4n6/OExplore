//! Analyse d'une installation de macOS (volume système et volume de données
//! APFS réunis, ou volume unique des versions plus anciennes).

use std::io::Read;

use super::unix::{self, Account};
use super::{clip, cocoa, plausible, step, suspicious_path, when, Ctx, Group, Key, Mark, Report, Row, Section, Table};
use crate::browser::plist::{self, Plist};
use crate::container::sqlite;

fn read_plist(ctx: &Ctx, k: Key) -> Option<Plist> {
    plist::parse(&ctx.read(k, 64 << 20).ok()?).ok()
}

fn plist_at(ctx: &Ctx, path: &str) -> Option<(Key, Plist)> {
    let k = ctx.file(path)?;
    Some((k, read_plist(ctx, k)?))
}

/// Valeur texte, ou premier élément d'un tableau de textes (comptes dslocal).
fn first(p: &Plist, key: &str) -> String {
    match p.get(key) {
        Some(Plist::Array(a)) => a.first().map(text).unwrap_or_default(),
        Some(v) => text(v),
        None => String::new(),
    }
}

fn text(p: &Plist) -> String {
    match p {
        Plist::String(s) => s.clone(),
        Plist::Int(i) => i.to_string(),
        Plist::Real(r) => r.to_string(),
        Plist::Bool(b) => if *b { tr!("oui", "yes") } else { tr!("non", "no") }.to_string(),
        Plist::Date(d) => when(cocoa(*d)),
        Plist::Data(d) => String::from_utf8_lossy(d).trim_end_matches('\0').to_string(),
        Plist::Array(a) => a.iter().map(text).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

fn date(p: Option<&Plist>) -> Option<i64> {
    p.and_then(|v| v.date()).and_then(cocoa)
}

struct MacUser {
    name: String,
    real: String,
    uid: i64,
    home: String,
    shell: String,
    created: Option<i64>,
    pwd_set: Option<i64>,
    failed: Option<i64>,
    failed_at: Option<i64>,
    /// Empreinte du mot de passe (ShadowHashData), au format hashcat `$ml$…`.
    hash: String,
    key: Key,
}

/// Empreinte SALTED-SHA512-PBKDF2 d'un compte, à partir de ShadowHashData.
/// Format hashcat 7100 : `$ml$<itérations>$<sel hex>$<entropie hex>`.
fn shadow_hash(p: &Plist) -> String {
    let data = match p.get("ShadowHashData") {
        Some(Plist::Array(a)) => match a.first() {
            Some(Plist::Data(d)) => d.clone(),
            _ => return String::new(),
        },
        Some(Plist::Data(d)) => d.clone(),
        _ => return String::new(),
    };
    let Ok(inner) = plist::parse(&data) else { return String::new() };
    let Some(e) = inner.get("SALTED-SHA512-PBKDF2") else { return String::new() };
    let hex = |k: &str| match e.get(k) {
        Some(Plist::Data(d)) => d.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        _ => String::new(),
    };
    let iter = e.get("iterations").and_then(|v| v.int()).unwrap_or(0);
    let (salt, entropy) = (hex("salt"), hex("entropy"));
    if entropy.is_empty() {
        return String::new();
    }
    format!("$ml${iter}${salt}${entropy}")
}

fn mac_users(ctx: &Ctx) -> Vec<MacUser> {
    let mut out = Vec::new();
    for k in ctx.list("/private/var/db/dslocal/nodes/Default/users") {
        let n = ctx.node(k).name.clone();
        if n.starts_with('_') || !n.ends_with(".plist") {
            continue;
        }
        let Some(p) = read_plist(ctx, k) else { continue };
        let uid: i64 = first(&p, "uid").parse().unwrap_or(-1);
        let policy = match p.get("accountPolicyData") {
            Some(Plist::Array(a)) => match a.first() {
                Some(Plist::Data(d)) => plist::parse(d).ok(),
                _ => None,
            },
            _ => None,
        };
        let pol = |key: &str| policy.as_ref().and_then(|x| x.get(key)).and_then(|v| match v {
            Plist::Real(r) => plausible(*r as i64),
            Plist::Int(i) => plausible(*i),
            _ => None,
        });
        out.push(MacUser {
            name: first(&p, "name"),
            real: first(&p, "realname"),
            uid,
            home: first(&p, "home"),
            shell: first(&p, "shell"),
            created: pol("creationTime"),
            pwd_set: pol("passwordLastSetTime"),
            failed: policy.as_ref().and_then(|x| x.get("failedLoginCount")).and_then(|v| v.int()),
            failed_at: pol("failedLoginTimestamp"),
            hash: shadow_hash(&p),
            key: k,
        });
    }
    out
}

fn accounts(ctx: &Ctx, users: &[MacUser]) -> Vec<Account> {
    let mut out: Vec<Account> = users
        .iter()
        .filter(|u| u.uid >= 500 || u.uid == 0)
        .filter_map(|u| {
            let home = ctx.find(&u.home).or_else(|| ctx.find(&format!("/private{}", u.home))).filter(|&k| ctx.node(k).is_dir)?;
            Some(Account { name: u.name.clone(), uid: Some(u.uid), home: Some(home) })
        })
        .collect();
    // Dossiers de /Users sans compte local correspondant (parmi TOUS les comptes
    // dslocal, pas seulement ceux gardés ci-dessus) : compte mobile ou de domaine,
    // ou compte supprimé. On ne tranche pas : ce ne sont pas forcément des suppressions.
    for k in ctx.list("/Users") {
        let n = ctx.node(k);
        let name = n.name.clone();
        let known = users.iter().any(|u| u.name.eq_ignore_ascii_case(&name) || u.home.trim_end_matches('/').eq_ignore_ascii_case(&format!("/Users/{name}")));
        if n.is_dir && !matches!(name.as_str(), "Shared" | "Guest" | ".localized") && !name.starts_with('.') && !known && !out.iter().any(|a| a.home == Some(k)) {
            out.push(Account { name, uid: None, home: Some(k) });
        }
    }
    out
}

pub(super) fn analyze(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    let steps = 8u64;
    progress("Identification", 0, steps);
    let users = mac_users(ctx);
    let acc = accounts(ctx, &users);
    report.title = title(ctx);
    step(ctx, report, tr!("Système", "System"), system);
    step(ctx, report, tr!("Programmes installés", "Installed programs"), installed_apps);
    progress(tr!("Comptes", "Accounts"), 1, steps);
    step(ctx, report, tr!("Comptes", "Accounts"), |c| users_section(c, &users, &acc));
    progress(tr!("Utilisation des applications", "Application usage"), 2, steps);
    step(ctx, report, "KnowledgeC", |c| knowledgec(c, &acc));
    step(ctx, report, tr!("Historiques", "Histories"), |c| vec![unix::histories(c, &acc, Group::Execution)]);
    progress(tr!("Téléchargements et autorisations", "Downloads and permissions"), 3, steps);
    step(ctx, report, tr!("Quarantaine", "Quarantine"), |c| quarantine(c, &acc));
    step(ctx, report, "TCC", |c| tcc(c, &acc));
    progress(tr!("Réseau", "Network"), 4, steps);
    step(ctx, report, tr!("Réseau", "Network"), network);
    step(ctx, report, "SSH", |c| unix::ssh(c, &acc, "/private/etc"));
    progress(tr!("Persistance", "Persistence"), 5, steps);
    step(ctx, report, tr!("Persistance", "Persistence"), |c| persistence(c, &acc));
    progress("FSEvents", 6, steps);
    step(ctx, report, "FSEvents", fsevents);
    progress(tr!("Journaux", "Logs"), 7, steps);
    step(ctx, report, tr!("Journaux unifiés", "Unified logs"), unified_logs);
    step(ctx, report, tr!("Journaux", "Logs"), |c| logs(c, &acc));
    progress(tr!("Terminé", "Finished"), steps, steps);
}

fn title(ctx: &Ctx) -> String {
    match plist_at(ctx, "/System/Library/CoreServices/SystemVersion.plist") {
        Some((_, p)) => format!("{} {} ({})", first(&p, "ProductName"), first(&p, "ProductVersion"), first(&p, "ProductBuildVersion")),
        None => "macOS".into(),
    }
}

fn system(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Identification du système", "System identification"),
        tr!("Version de macOS, noms de l'ordinateur, fuseau horaire, fin de l'assistant de configuration (installation ou première \
         mise en route), chiffrement FileVault du volume, et historique des installations (mises à jour du système et logiciels).", "macOS version, computer names, time zone, end of the setup assistant (installation or first startup), FileVault encryption of the volume, and installation history (system updates and software)."),
    );
    if let Some(k) = ctx.file("/System/Library/CoreServices/SystemVersion.plist") {
        s.source(ctx, k);
        s.fact_from(tr!("Système", "System"), title(ctx), Some(k));
    }
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/SystemConfiguration/preferences.plist") {
        s.source(ctx, k);
        if let Some(sys) = p.get("System").and_then(|x| x.get("System")) {
            s.fact_from(tr!("Nom de l'ordinateur", "Computer name"), first(sys, "ComputerName"), Some(k));
            s.fact_from(tr!("Nom d'hôte", "Host name"), first(sys, "HostName"), Some(k));
        }
        if let Some(h) = p.get("System").and_then(|x| x.get("Network")).and_then(|x| x.get("HostNames")) {
            s.fact_from(tr!("Nom local (Bonjour)", "Local name (Bonjour)"), first(h, "LocalHostName"), Some(k));
        }
    }
    for path in ["/private/etc/localtime", "/etc/localtime"] {
        if let Some(k) = ctx.find(path) {
            if let Ok(b) = ctx.read(k, 4096) {
                if !b.starts_with(b"TZif") {
                    let t = String::from_utf8_lossy(&b).to_string();
                    s.source(ctx, k);
                    s.fact_from(tr!("Fuseau horaire", "Time zone"), t.rsplit("zoneinfo/").next().unwrap_or(&t).to_string(), Some(k));
                    break;
                }
            }
        }
    }
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/.GlobalPreferences.plist") {
        if let Some(c) = p.get("com.apple.TimeZonePref.Last_Selected_City") {
            let v: Vec<String> = c.array().iter().map(text).filter(|x| !x.is_empty()).collect();
            if !v.is_empty() {
                s.source(ctx, k);
                s.fact_from(tr!("Dernière ville choisie pour le fuseau", "Last city chosen for the time zone"), v.join(", "), Some(k));
            }
        }
    }
    for path in ["/private/var/db/.AppleSetupDone", "/var/db/.AppleSetupDone"] {
        if let Some(k) = ctx.find(path) {
            s.source(ctx, k);
            s.fact_from(tr!("Assistant de configuration terminé (UTC)", "Setup assistant completed (UTC)"), when(ctx.node(k).modified), Some(k));
            break;
        }
    }
    s.fact(tr!("FileVault (chiffrement du disque)", "FileVault (disk encryption)"), filevault(ctx));
    if let Some((k, p)) = plist_at(ctx, "/Library/Receipts/InstallHistory.plist") {
        s.source(ctx, k);
        let mut t = Table::new(tr!("Historique des installations", "Installation history"), &["Date (UTC)", tr!("Nom", "Name"), "Version", tr!("Installé par", "Installed by"), tr!("Paquets", "Packages")]);
        for e in p.array() {
            let d = date(e.get("date"));
            t.push(
                Row::new(vec![when(d), first(e, "displayName"), first(e, "displayVersion"), first(e, "processName"), clip(&e.get("packageIdentifiers").map(|x| x.array().iter().map(text).collect::<Vec<_>>().join(", ")).unwrap_or_default(), 500)])
                    .at(d)
                    .from(Some(k)),
            );
        }
        t.sort_recent();
        s.table(t);
    }
    vec![s]
}

/// État de FileVault : d'après le chiffrement du volume constaté par le moteur,
/// et à défaut un indice par fichier. Toujours renseigné.
fn filevault(ctx: &Ctx) -> String {
    for &v in &ctx.vols {
        let vol = &ctx.ev.volumes[v];
        if let Some(e) = &vol.encryption {
            return trf!("oui — {} ({}){}", "yes — {} ({}){}", e.kind.label(), vol.place(), if e.unlocked.is_some() { tr!(", déverrouillé", ", unlocked") } else { "" });
        }
    }
    if ctx.find("/private/var/db/FileVaultMaster.keychain").is_some() {
        return tr!("clé de récupération institutionnelle présente (FileVaultMaster.keychain) ; état du volume non constaté ici", "institutional recovery key present (FileVaultMaster.keychain); state of the volume not observed here").into();
    }
    tr!("non constaté (volume non chiffré, ou analyse en mode logique où le chiffrement du volume n'est pas visible)", "not observed (unencrypted volume, or analysis in logical mode where the volume's encryption is not visible)").into()
}

/// Programmes installés : paquets (.app) et reçus d'installation.
fn installed_apps(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Programmes installés", "Installed programs"),
        tr!("Applications présentes (.app) dans /Applications, /Applications/Utilities et /System/Applications, avec leur version et \
         leur identifiant (lus dans Contents/Info.plist), et reçus d'installation de /private/var/db/receipts (paquets .pkg posés \
         sur le système, avec leur date).", "Applications present (.app) in /Applications, /Applications/Utilities and /System/Applications, with their version and identifier (read in Contents/Info.plist), and installation receipts from /private/var/db/receipts (.pkg packages put on the system, with their date)."),
    );
    let mut apps = Table::new("Applications (.app)", &[tr!("Modifié (UTC)", "Modified (UTC)"), tr!("Nom", "Name"), "Version", tr!("Identifiant", "Identifier"), tr!("Chemin", "Path")]);
    for base in ["/Applications", "/Applications/Utilities", "/System/Applications", "/System/Applications/Utilities"] {
        for k in ctx.list(base) {
            let n = ctx.node(k);
            if !n.name.ends_with(".app") || !n.is_dir {
                continue;
            }
            let info = ctx.child(k, "Contents/Info.plist").and_then(|ik| read_plist(ctx, ik));
            let name = info.as_ref().map(|p| first(p, "CFBundleName")).filter(|x| !x.is_empty()).unwrap_or_else(|| n.name.trim_end_matches(".app").to_string());
            let ver = info.as_ref().map(|p| first(p, "CFBundleShortVersionString")).unwrap_or_default();
            let id = info.as_ref().map(|p| first(p, "CFBundleIdentifier")).unwrap_or_default();
            apps.push(Row::new(vec![when(n.modified), name, ver, id, ctx.path(k)]).at(n.modified).from(Some(k)));
        }
    }
    apps.sort_recent();
    s.fact("Applications", apps.rows.len().to_string());
    s.table(apps);
    // Reçus d'installation : un plist par paquet posé.
    let mut rec = Table::new(tr!("Reçus d'installation (paquets)", "Installation receipts (packages)"), &[tr!("Installé le (UTC)", "Installed on (UTC)"), tr!("Paquet", "Package"), "Version", tr!("Dossier d'installation", "Installation folder"), tr!("Fichier", "File")]);
    for k in ctx.list("/private/var/db/receipts") {
        let n = ctx.node(k).name.clone();
        if !n.ends_with(".plist") {
            continue;
        }
        let Some(p) = read_plist(ctx, k) else { continue };
        let installed = p.get("InstallDate").and_then(|v| v.date()).and_then(cocoa).or(ctx.node(k).modified);
        rec.push(
            Row::new(vec![when(installed), first(&p, "PackageIdentifier"), first(&p, "PackageVersion"), first(&p, "InstallPrefixPath"), ctx.path(k)])
                .at(installed)
                .from(Some(k)),
        );
    }
    rec.sort_recent();
    if !rec.is_empty() {
        s.fact(tr!("Reçus de paquets", "Package receipts"), rec.rows.len().to_string());
    }
    s.table(rec);
    vec![s]
}

fn users_section(ctx: &Ctx, users: &[MacUser], acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Users,
        tr!("Comptes", "Accounts"),
        tr!("Comptes locaux (base dslocal) : création, dernier changement de mot de passe, échecs de connexion, appartenance au \
         groupe des administrateurs ; réglages de la fenêtre de connexion (dernier utilisateur, connexion automatique, scripts \
         de connexion). Les comptes de service (« _… ») sont écartés.", "Local accounts (dslocal database): creation, last password change, login failures, membership of the administrators group; login window settings (last user, automatic login, login scripts). Service accounts (“_…”) are excluded."),
    );
    let admins: Vec<String> = plist_at(ctx, "/private/var/db/dslocal/nodes/Default/groups/admin.plist")
        .map(|(_, p)| p.get("users").map(|u| u.array().iter().map(text).collect()).unwrap_or_default())
        .unwrap_or_default();
    let mut t = Table::new(tr!("Comptes locaux", "Local accounts"), &[tr!("Compte", "Account"), "UID", tr!("Nom complet", "Full name"), tr!("Dossier", "Folder"), tr!("Interpréteur", "Shell"), tr!("Créé (UTC)", "Created (UTC)"), tr!("Mot de passe changé (UTC)", "Password changed (UTC)"), tr!("Échecs", "Failures"), tr!("Dernier échec (UTC)", "Last failure (UTC)"), tr!("Administrateur", "Administrator"), tr!("Empreinte (ShadowHashData)", "Hash (ShadowHashData)")]);
    for u in users {
        let admin = admins.contains(&u.name);
        t.push(
            Row::new(vec![
                u.name.clone(),
                u.uid.to_string(),
                u.real.clone(),
                u.home.clone(),
                u.shell.clone(),
                when(u.created),
                when(u.pwd_set),
                u.failed.map(|f| f.to_string()).unwrap_or_default(),
                when(u.failed_at),
                if admin { tr!("oui", "yes").into() } else { String::new() },
                u.hash.clone(),
            ])
            .at(u.created)
            .from(Some(u.key))
            .notable_if(admin && u.uid >= 500 || u.uid == 0 && !u.shell.ends_with("false")),
        );
    }
    t.sort_recent();
    s.table(t);
    // Dossiers de /Users sans compte local : NON marqués comme supprimés (ils ne le
    // sont pas forcément : compte mobile, de domaine, ou effacé).
    let mut orphans = Table::new(tr!("Dossiers d'utilisateur sans compte local", "User folders without a local account"), &[tr!("Dossier", "Folder"), tr!("Modifié (UTC)", "Modified (UTC)"), tr!("Nature possible", "Possible kind")]);
    for a in acc.iter().filter(|a| a.uid.is_none()) {
        let Some(home) = a.home else { continue };
        orphans.push(
            Row::new(vec![ctx.path(home), when(ctx.node(home).modified), tr!("compte mobile, de domaine, ou supprimé", "mobile, domain or deleted account").into()])
                .at(ctx.node(home).modified)
                .from(Some(home)),
        );
    }
    if !orphans.is_empty() {
        s.note(tr!("Des dossiers de /Users n'ont pas de compte local correspondant dans dslocal. Ce ne sont pas forcément des comptes supprimés : un compte mobile (Active Directory, LDAP) ou de domaine a un dossier local sans entrée dslocal.", "Some folders of /Users have no corresponding local account in dslocal. These are not necessarily deleted accounts: a mobile (Active Directory, LDAP) or domain account has a local folder without a dslocal entry."));
    }
    s.table(orphans);
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/com.apple.loginwindow.plist") {
        s.source(ctx, k);
        s.fact_from(tr!("Dernier utilisateur connecté", "Last user logged in"), first(&p, "lastUserName"), Some(k));
        let auto = first(&p, "autoLoginUser");
        if !auto.is_empty() {
            s.fact_from(tr!("Connexion automatique", "Automatic connection"), auto, Some(k));
        }
        s.fact_from(tr!("Compte invité", "Guest account"), if first(&p, "GuestEnabled") == tr!("oui", "yes") { tr!("activé", "enabled") } else { "" }, Some(k));
        for hook in ["LoginHook", "LogoutHook"] {
            let v = first(&p, hook);
            if !v.is_empty() {
                s.fact_from(hook, v, Some(k));
                s.note(trf!("{hook} défini : un script lancé à chaque connexion ou déconnexion (mécanisme ancien, souvent détourné).", "{hook} set: a script launched at each login or logout (old mechanism, often abused)."));
            }
        }
    }
    vec![s]
}

fn knowledgec(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut dbs: Vec<(Key, String)> = ctx.file("/private/var/db/CoreDuet/Knowledge/knowledgeC.db").map(|k| (k, tr!("système", "system").to_string())).into_iter().collect();
    for a in acc {
        if let Some(k) = a.home.and_then(|h| ctx.child(h, "Library/Application Support/Knowledge/knowledgeC.db")) {
            dbs.push((k, a.name.clone()));
        }
    }
    if dbs.is_empty() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Execution,
        tr!("Utilisation des applications (KnowledgeC)", "Application usage (KnowledgeC)"),
        tr!("Base de connaissance de macOS : applications utilisées et au premier plan, avec début et fin, verrouillage et \
         rétroéclairage de l'écran, branchement au secteur, notifications, sites visités dans Safari… sur plusieurs semaines.", "macOS knowledge base: applications used and in the foreground, with start and end, screen lock and backlight, connection to mains power, notifications, sites visited in Safari… over several weeks."),
    );
    let mut t = Table::new(tr!("Événements", "Events"), &[tr!("Début (UTC)", "Start (UTC)"), tr!("Fin (UTC)", "End (UTC)"), tr!("Durée (s)", "Duration (s)"), tr!("Flux", "Stream"), tr!("Valeur", "Value"), "Base"]);
    for (k, who) in dbs {
        s.source(ctx, k);
        let res = sqlite::with_db(ctx.vol(k), k.1, ctx.cancel, |db| {
            let _ = db.rows("ZOBJECT", &["ZSTREAMNAME", "ZVALUESTRING", "ZSTARTDATE", "ZENDDATE", "ZVALUEINTEGER"], &mut |v| {
                let stream = v[0].text();
                if stream.is_empty() {
                    return true;
                }
                let (a, b) = (v[2].real().and_then(cocoa), v[3].real().and_then(cocoa));
                let value = if v[1].is_null() { v[4].text() } else { v[1].text() };
                let dur = match (a, b) {
                    (Some(a), Some(b)) if b >= a => (b - a).to_string(),
                    _ => String::new(),
                };
                t.push(Row::new(vec![when(a), when(b), dur, stream, value.clone(), who.clone()]).at(a).from(Some(k)).notable_if(suspicious_path(&value)));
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
    s.table(t);
    vec![s]
}

fn quarantine(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Téléchargements (quarantaine)", "Downloads (quarantine)"),
        tr!("Chaque fichier téléchargé par une application (navigateur, messagerie, AirDrop…) est inscrit dans la base de \
         quarantaine de l'utilisateur : date, application, adresse du fichier et de la page d'origine, expéditeur d'un courriel.", "Each file downloaded by an application (browser, messaging, AirDrop…) is recorded in the user's quarantine database: date, application, address of the file and of the original page, sender of an email."),
    );
    let mut t = Table::new(tr!("Fichiers téléchargés", "Downloaded files"), &["Date (UTC)", tr!("Utilisateur", "User"), "Application", tr!("Adresse du fichier", "File address"), tr!("Page d'origine", "Original page"), tr!("Expéditeur", "Sender"), "Base"]);
    for a in acc {
        let Some(home) = a.home else { continue };
        let k = ctx.child(home, "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2").or_else(|| ctx.child(home, "Library/Preferences/com.apple.LaunchServices.QuarantineEvents"));
        let Some(k) = k else { continue };
        s.source(ctx, k);
        let res = sqlite::with_db(ctx.vol(k), k.1, ctx.cancel, |db| {
            let _ = db.rows(
                "LSQuarantineEvent",
                &["LSQuarantineTimeStamp", "LSQuarantineAgentName", "LSQuarantineAgentBundleIdentifier", "LSQuarantineDataURLString", "LSQuarantineOriginURLString", "LSQuarantineSenderName", "LSQuarantineSenderAddress"],
                &mut |v| {
                    let tm = v[0].real().and_then(cocoa);
                    let agent = if v[1].text().is_empty() { v[2].text() } else { v[1].text() };
                    let sender = [v[5].text(), v[6].text()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
                    t.push(Row::new(vec![when(tm), a.name.clone(), agent, v[3].text(), v[4].text(), sender, ctx.path(k)]).at(tm).from(Some(k)));
                    true
                },
            );
        });
        if let Err(e) = res {
            s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k)));
        }
    }
    t.sort_recent();
    s.table(t);
    // Corbeille de chaque utilisateur.
    let mut tr = Table::new(tr!("Corbeille", "Trash"), &[tr!("Mis à la corbeille ou modifié (UTC)", "Moved to the trash or modified (UTC)"), tr!("Utilisateur", "User"), tr!("Élément", "Item"), tr!("Taille", "Size")]);
    for a in acc {
        let Some(dir) = a.home.and_then(|h| ctx.child(h, ".Trash")) else { continue };
        for k in ctx.children(dir) {
            let n = ctx.node(k);
            if n.name == ".DS_Store" {
                continue;
            }
            let t = n.changed().map(|c| c.secs).or(n.modified);
            tr.push(Row::new(vec![when(t), a.name.clone(), n.name.clone(), crate::catalog::fmt_size(ctx.size(k))]).at(t).from(Some(k)));
        }
    }
    tr.sort_recent();
    s.table(tr);
    vec![s]
}

fn tcc_service(s: &str) -> String {
    let l = match s.trim_start_matches("kTCCService") {
        "Camera" => tr!("caméra", "camera"),
        "Microphone" => tr!("micro", "microphone"),
        "ScreenCapture" => tr!("enregistrement de l'écran", "screen recording"),
        "Accessibility" => tr!("accessibilité (contrôle de l'ordinateur)", "accessibility (control of the computer)"),
        "SystemPolicyAllFiles" => tr!("accès complet au disque", "full disk access"),
        "SystemPolicyDesktopFolder" => tr!("dossier Bureau", "Desktop folder"),
        "SystemPolicyDocumentsFolder" => tr!("dossier Documents", "Documents folder"),
        "SystemPolicyDownloadsFolder" => tr!("dossier Téléchargements", "Downloads folder"),
        "SystemPolicyRemovableVolumes" => tr!("supports amovibles", "removable media"),
        "SystemPolicyNetworkVolumes" => tr!("volumes réseau", "network volumes"),
        "AddressBook" => "contacts",
        "Calendar" => tr!("calendrier", "calendar"),
        "Photos" => "photos",
        "ListenEvent" => tr!("surveillance du clavier", "keyboard monitoring"),
        "PostEvent" => tr!("envoi d'événements clavier et souris", "sending keyboard and mouse events"),
        "AppleEvents" => tr!("pilotage d'autres applications", "controlling other applications"),
        "Location" | "LocationServices" => tr!("localisation", "location"),
        _ => return s.to_string(),
    };
    format!("{l} ({s})")
}

fn tcc(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut dbs: Vec<(Key, String)> = ctx.file("/Library/Application Support/com.apple.TCC/TCC.db").map(|k| (k, tr!("système", "system").to_string())).into_iter().collect();
    for a in acc {
        if let Some(k) = a.home.and_then(|h| ctx.child(h, "Library/Application Support/com.apple.TCC/TCC.db")) {
            dbs.push((k, a.name.clone()));
        }
    }
    if dbs.is_empty() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Persistence,
        tr!("Autorisations accordées (TCC)", "Permissions granted (TCC)"),
        tr!("Accès que l'utilisateur ou l'administrateur a accordés (ou refusés) aux applications : caméra, micro, enregistrement \
         de l'écran, accessibilité, accès complet au disque… Un outil de surveillance ou de prise de contrôle à distance a \
         besoin de plusieurs d'entre eux.", "Access that the user or the administrator granted (or refused) to applications: camera, microphone, screen recording, accessibility, full disk access… A surveillance or remote control tool needs several of them."),
    );
    let mut t = Table::new(tr!("Autorisations", "Permissions"), &[tr!("Modifiée (UTC)", "Modified (UTC)"), "Service", "Application", tr!("Décision", "Decision"), "Base"]);
    for (k, who) in dbs {
        s.source(ctx, k);
        let res = sqlite::with_db(ctx.vol(k), k.1, ctx.cancel, |db| {
            let _ = db.rows("access", &["service", "client", "auth_value", "allowed", "last_modified"], &mut |v| {
                let allowed = match (v[2].int(), v[3].int()) {
                    (Some(2), _) | (None, Some(1)) => tr!("autorisé", "allowed"),
                    (Some(3), _) => tr!("autorisé en partie", "partly allowed"),
                    (Some(0), _) | (None, Some(0)) => tr!("refusé", "denied"),
                    _ => "",
                };
                let tm = v[4].int().and_then(plausible);
                let svc = v[0].text();
                let sensitive = ["ScreenCapture", "Accessibility", "SystemPolicyAllFiles", "ListenEvent", "PostEvent", "Camera", "Microphone"].iter().any(|x| svc.contains(x));
                t.push(Row::new(vec![when(tm), tcc_service(&svc), v[1].text(), allowed.into(), who.clone()]).at(tm).from(Some(k)).notable_if(sensitive && allowed.starts_with(tr!("autorisé", "allowed"))));
                true
            });
        });
        if let Err(e) = res {
            s.note(trf!("{} : {e}", "{}: {e}", ctx.shown(k)));
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

fn mac_addr(p: Option<&Plist>) -> String {
    match p {
        Some(Plist::Data(d)) => d.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"),
        _ => String::new(),
    }
}

fn network(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::Network,
        tr!("Réseau", "Network"),
        tr!("Réseaux Wi-Fi connus (date d'ajout et de dernière connexion), interfaces réseau avec leur adresse MAC, et appareils \
         Bluetooth appairés.", "Known Wi-Fi networks (date added and of last connection), network interfaces with their MAC address, and paired Bluetooth devices."),
    );
    let mut wifi = Table::new(tr!("Réseaux Wi-Fi connus", "Known Wi-Fi networks"), &[tr!("Dernière connexion (UTC)", "Last connection (UTC)"), tr!("Réseau (SSID)", "Network (SSID)"), tr!("Ajouté (UTC)", "Added (UTC)"), tr!("Sécurité", "Security"), "Source"]);
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/com.apple.wifi.known-networks.plist") {
        s.source(ctx, k);
        if let Plist::Dict(d) = &p {
            for (key, n) in d {
                let last = [date(n.get("JoinedByUserAt")), date(n.get("JoinedBySystemAt")), date(n.get("LastAutoJoinAt")), date(n.get("UpdatedAt"))].into_iter().flatten().max();
                let ssid = match n.get("SSID") {
                    Some(v) => text(v),
                    None => key.trim_start_matches("wifi.network.ssid.").to_string(),
                };
                wifi.push(Row::new(vec![when(last), ssid, when(date(n.get("AddedAt"))), text(n.get("SupportedSecurityTypes").unwrap_or(&Plist::Null)), "com.apple.wifi.known-networks.plist".into()]).at(last).from(Some(k)));
            }
        }
    }
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist") {
        s.source(ctx, k);
        let mut nets: Vec<&Plist> = p.get("RememberedNetworks").map(|r| r.array().iter().collect()).unwrap_or_default();
        if let Some(Plist::Dict(d)) = p.get("KnownNetworks") {
            nets.extend(d.iter().map(|(_, v)| v));
        }
        for n in nets {
            let last = [date(n.get("LastConnected")), date(n.get("LastAutoJoinAt")), date(n.get("LastManualJoinAt"))].into_iter().flatten().max();
            wifi.push(Row::new(vec![when(last), first(n, "SSIDString"), when(date(n.get("AddedAt"))), first(n, "SecurityType"), "com.apple.airport.preferences.plist".into()]).at(last).from(Some(k)));
        }
    }
    wifi.sort_recent();
    s.table(wifi);
    let mut ifs = Table::new("Interfaces", &[tr!("Nom", "Name"), "Type", tr!("Adresse MAC", "MAC address"), "Description"]);
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist") {
        s.source(ctx, k);
        for i in p.get("Interfaces").map(|x| x.array()).unwrap_or_default() {
            let desc = i.get("SCNetworkInterfaceInfo").map(|x| first(x, "UserDefinedName")).unwrap_or_default();
            ifs.push(Row::new(vec![first(i, "BSD Name"), first(i, "SCNetworkInterfaceType"), mac_addr(i.get("IOMACAddress")), desc]).from(Some(k)));
        }
    }
    s.table(ifs);
    let mut bt = Table::new(tr!("Appareils Bluetooth", "Bluetooth devices"), &[tr!("Dernière mise à jour du nom (UTC)", "Last name update (UTC)"), tr!("Adresse", "Address"), tr!("Nom", "Name"), "Source"]);
    if let Some((k, p)) = plist_at(ctx, "/Library/Preferences/com.apple.Bluetooth.plist") {
        s.source(ctx, k);
        if let Some(Plist::Dict(d)) = p.get("DeviceCache") {
            for (mac, dev) in d {
                let t = date(dev.get("LastNameUpdate")).or(date(dev.get("LastInquiryUpdate")));
                bt.push(Row::new(vec![when(t), mac.clone(), first(dev, "Name"), "DeviceCache".into()]).at(t).from(Some(k)));
            }
        }
        for list in ["PairedDevices", "HIDDevices"] {
            for mac in p.get(list).map(|x| x.array()).unwrap_or_default() {
                bt.push(Row::new(vec![String::new(), text(mac), String::new(), list.into()]).from(Some(k)));
            }
        }
    }
    bt.sort_recent();
    s.table(bt);
    vec![s]
}

fn persistence(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Persistence,
        tr!("Agents et démons de lancement", "Launch agents and daemons"),
        tr!("Programmes lancés au démarrage ou à la connexion par launchd (LaunchAgents, LaunchDaemons de /Library et des \
         utilisateurs ; ceux d'Apple dans /System sont écartés), tâches cron et extensions du noyau ajoutées. Un programme \
         situé dans /tmp, /Users/Shared, un dossier caché ou la bibliothèque d'un utilisateur est signalé.", "Programs launched at startup or at login by launchd (LaunchAgents, LaunchDaemons of /Library and of users; Apple's in /System are excluded), cron jobs and added kernel extensions. A program located in /tmp, /Users/Shared, a hidden folder or a user's library is flagged."),
    );
    let mut t = Table::new(tr!("Éléments", "Items"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), "Type", tr!("Utilisateur", "User"), tr!("Étiquette", "Tag"), tr!("Programme", "Program"), tr!("Au chargement", "At load"), tr!("Maintenu actif", "Kept alive"), tr!("Fichier", "File")]);
    let mut dirs: Vec<(Key, String, &str)> = Vec::new();
    for (p, kind) in [("/Library/LaunchAgents", tr!("agent (tous les utilisateurs)", "agent (all users)")), ("/Library/LaunchDaemons", tr!("démon (système)", "daemon (system)"))] {
        for &v in &ctx.vols {
            if let Some(id) = ctx.ev.volumes[v].catalog.find_path(p) {
                dirs.push(((v as u16, id), String::new(), kind));
            }
        }
    }
    for a in acc {
        if let Some(k) = a.home.and_then(|h| ctx.child(h, "Library/LaunchAgents")) {
            dirs.push((k, a.name.clone(), tr!("agent (utilisateur)", "agent (user)")));
        }
    }
    for (dir, user, kind) in dirs {
        for k in ctx.children(dir) {
            let n = ctx.node(k);
            if n.is_dir || !n.name.ends_with(".plist") {
                continue;
            }
            let Some(p) = read_plist(ctx, k) else { continue };
            let args: Vec<String> = p.get("ProgramArguments").map(|a| a.array().iter().map(text).collect()).unwrap_or_default();
            let prog = match first(&p, "Program") {
                x if !x.is_empty() => format!("{x} {}", args.iter().skip(1).cloned().collect::<Vec<_>>().join(" ")).trim().to_string(),
                _ => args.join(" "),
            };
            let lower = prog.to_lowercase();
            let odd = suspicious_path(&prog) || unix::risky_command(&prog) || lower.starts_with("/users/") || lower.contains("/.") || lower.contains("/users/shared") || lower.contains("osascript") || lower.contains("curl ");
            let m = n.modified;
            t.push(
                Row::new(vec![when(m), kind.into(), user.clone(), first(&p, "Label"), clip(&prog, 1000), first(&p, "RunAtLoad"), text(p.get("KeepAlive").unwrap_or(&Plist::Null)), ctx.path(k)])
                    .at(m)
                    .from(Some(k))
                    .notable_if(odd),
            );
        }
    }
    for k in ctx.list("/private/var/at/tabs") {
        let Some(x) = unix::read_text(ctx, k, 1 << 20) else { continue };
        for l in unix::cron_lines(&x) {
            let m = ctx.node(k).modified;
            t.push(Row::new(vec![when(m), "cron".into(), ctx.node(k).name.clone(), String::new(), l, String::new(), String::new(), ctx.path(k)]).at(m).from(Some(k)).mark(Mark::Notable));
        }
    }
    for k in ctx.list("/Library/Extensions") {
        let n = ctx.node(k);
        if n.name.ends_with(".kext") {
            t.push(Row::new(vec![when(n.modified), tr!("extension du noyau", "kernel extension").into(), String::new(), n.name.clone(), String::new(), String::new(), String::new(), ctx.path(k)]).at(n.modified).from(Some(k)));
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

/// Drapeaux d'un enregistrement FSEvents (constantes FSE_* du noyau, d'après plaso).
fn fse_flags(f: u32) -> String {
    fn names() -> [(u32, &'static str); 18] {
        [
        (0x0000_0001, tr!("créé", "created")),
        (0x0000_0002, tr!("supprimé", "deleted")),
        (0x0000_0004, tr!("métadonnées modifiées", "metadata changed")),
        (0x0000_0008, tr!("renommé", "renamed")),
        (0x0000_0010, tr!("modifié", "modified")),
        (0x0000_0020, tr!("échangé", "exchanged")),
        (0x0000_0040, tr!("infos Finder modifiées", "Finder info changed")),
        (0x0000_0080, tr!("dossier créé", "folder created")),
        (0x0000_0100, tr!("droits modifiés", "permissions changed")),
        (0x0000_0200, tr!("attribut étendu modifié", "extended attribute changed")),
        (0x0000_0400, tr!("attribut étendu supprimé", "extended attribute removed")),
        (0x0000_1000, tr!("révision de document", "document revision")),
        (0x0000_4000, "clone"),
        (0x0008_0000, tr!("dernier lien physique supprimé", "last hard link removed")),
        (0x0200_0000, tr!("montage", "mount")),
        (0x0400_0000, tr!("démontage", "unmount")),
        (0x2000_0000, tr!("fin de transaction", "end of transaction")),
        (0x0010_0000, tr!("lien physique", "hard link")),
    ]
    }
    let v: Vec<&str> = names().iter().filter(|(b, _)| f & b != 0).map(|(_, n)| *n).collect();
    let kind = if f & 0x0100_0000 != 0 {
        "dossier"
    } else if f & 0x0080_0000 != 0 {
        "fichier"
    } else if f & 0x0040_0000 != 0 {
        tr!("lien symbolique", "symbolic link")
    } else {
        ""
    };
    match (kind, v.is_empty()) {
        ("", true) => format!("{f:#x}"),
        ("", false) => v.join(", "),
        (k, true) => k.to_string(),
        (k, false) => trf!("{k} : {}", "{k}: {}", v.join(", ")),
    }
}

/// Enregistrements d'une page FSEvents décompressée : (chemin, identifiant, drapeaux).
pub fn fsevents_records(b: &[u8]) -> Vec<(String, u64, u32)> {
    let mut out = Vec::new();
    let mut page = 0usize;
    while page + 12 <= b.len() && out.len() < 2_000_000 {
        let magic = &b[page..page + 4];
        let version = match magic {
            b"1SLD" => 1,
            b"2SLD" => 2,
            b"3SLD" => 3,
            _ => break,
        };
        let size = super::le32(b, page + 8) as usize;
        let end = (page + size).min(b.len());
        if size < 12 {
            break;
        }
        let mut p = page + 12;
        let tail = match version {
            1 => 12,
            2 => 20,
            _ => 24,
        };
        while p < end {
            let Some(z) = b[p..end].iter().position(|&c| c == 0) else { break };
            let path = String::from_utf8_lossy(&b[p..p + z]).into_owned();
            let at = p + z + 1;
            if at + tail > end {
                break;
            }
            out.push((path, super::le64(b, at), super::le32(b, at + 8)));
            p = at + tail;
        }
        page = end;
    }
    out
}

pub(super) fn fsevents(ctx: &Ctx) -> Vec<Section> {
    let files: Vec<Key> = ctx.list("/.fseventsd").into_iter().filter(|&k| !ctx.node(k).is_dir && ctx.node(k).name != "fseventsd-uuid").collect();
    if files.is_empty() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Files,
        "FSEvents",
        tr!("Journal des modifications du système de fichiers de macOS (.fseventsd) : créations, suppressions, renommages et \
         modifications, y compris sur les supports amovibles. Les enregistrements ne sont pas datés un par un : la date \
         indiquée est celle du fichier qui les contient (fin de sa période d'écriture).", "macOS file system change log (.fseventsd): creations, deletions, renames and modifications, including on removable media. Records are not dated one by one: the date shown is that of the file containing them (end of its writing period)."),
    );
    let mut t = Table::new(tr!("Enregistrements", "Records"), &[tr!("Date du fichier (UTC)", "File date (UTC)"), tr!("Chemin", "Path"), tr!("Événements", "Events"), tr!("Identifiant", "Identifier"), tr!("Fichier", "File")]).bulk();
    let mut bad = 0usize;
    for k in files {
        if ctx.cancelled() {
            break;
        }
        let Ok(raw) = ctx.read(k, 64 << 20) else { continue };
        let mut b = Vec::new();
        if flate2::read::MultiGzDecoder::new(&raw[..]).take(512 << 20).read_to_end(&mut b).is_err() && b.is_empty() {
            bad += 1;
            continue;
        }
        let m = ctx.node(k).modified;
        let name = ctx.node(k).name.clone();
        for (path, id, flags) in fsevents_records(&b) {
            let del = flags & 0x0000_0002 != 0;
            t.push(Row::new(vec![when(m), path.clone(), fse_flags(flags), id.to_string(), name.clone()]).at(m).from(Some(k)).mark(if del { Mark::Deleted } else { Mark::None }).notable_if(suspicious_path(&path) && flags & 0x0000_0001 != 0));
        }
    }
    if bad > 0 {
        s.note(trf!("{bad} fichier(s) .fseventsd illisible(s).", "{bad} unreadable .fseventsd file(s)."));
    }
    s.fact(tr!("Enregistrements", "Records"), t.rows.len().to_string());
    s.table(t);
    vec![s]
}

/// Journaux unifiés (.tracev3) : décodage best-effort.
fn unified_logs(ctx: &Ctx) -> Vec<Section> {
    let base = "/private/var/db/Diagnostics";
    if ctx.find(base).is_none() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Logs,
        tr!("Journaux unifiés (.tracev3)", "Unified logs (.tracev3)"),
        tr!("Journaux unifiés de macOS (/private/var/db/Diagnostics). OExplore décode la structure et convertit les horodatages \
         (temps continu → temps réel via les fichiers .timesync), et extrait le texte lisible. La reconstitution complète des messages (chaîne de format résolue dans uuidtext et le \
         cache partagé .dsc, processus émetteur) n'est pas faite ici : le texte montré est le fragment lisible brut, à prendre comme tel.", "macOS unified logs (/private/var/db/Diagnostics). OExplore decodes the structure and converts the timestamps (continuous time → real time via the .timesync files), and extracts the readable text. Full reconstruction of the messages (format string resolved in uuidtext and the .dsc shared cache, emitting process) is not done here: the text shown is the raw readable fragment, to be taken as such."),
    );
    // Base de temps : tous les .timesync.
    let mut ts = super::tracev3::TimeSync::default();
    if let Some(dir) = ctx.find(&format!("{base}/timesync")) {
        for k in ctx.walk(dir, 1000) {
            if ctx.node(k).name.ends_with(".timesync") {
                if let Ok(b) = ctx.read(k, 16 << 20) {
                    ts.add(&b);
                }
            }
        }
    }
    let mut t = Table::new(tr!("Entrées des journaux unifiés", "Unified log entries"), &["Date (UTC)", "Type", tr!("Fil", "Thread"), tr!("Texte lisible (partiel)", "Readable text (partial)"), tr!("Fichier", "File")]).bulk();
    let (mut first, mut last, mut total, mut files) = (None, None, 0usize, 0usize);
    for sub in ["Persist", "Special", "Signpost", "HighVolume", "Live"] {
        let Some(dir) = ctx.find(&format!("{base}/{sub}")) else { continue };
        for k in ctx.walk(dir, 5000) {
            if ctx.cancelled() {
                break;
            }
            let name = ctx.node(k).name.clone();
            if !name.ends_with(".tracev3") {
                continue;
            }
            let Ok(b) = ctx.read(k, 256 << 20) else { continue };
            files += 1;
            s.source(ctx, k);
            super::tracev3::read(&b, &ts, &mut |e| {
                first = first.min(e.time).or(e.time);
                last = last.max(e.time);
                total += 1;
                t.push(
                    Row::new(vec![
                        when(e.time),
                        super::tracev3::log_type(e.activity, e.log_type).to_string(),
                        e.thread.to_string(),
                        clip(&e.message, 2000),
                        name.clone(),
                    ])
                    .at(e.time)
                    .from(Some(k))
                    .notable_if(suspicious_path(&e.message)),
                );
                !ctx.cancelled()
            });
        }
    }
    s.fact(tr!("Sessions de démarrage (.timesync)", "Boot sessions (.timesync)"), ts.boots().to_string());
    s.fact(tr!("Fichiers .tracev3 lus", ".tracev3 files read"), files.to_string());
    s.fact(tr!("Entrées", "Entries"), total.to_string());
    s.fact(tr!("Période couverte", "Period covered"), format!("{} → {} (UTC)", when(first), when(last)));
    t.sort_recent();
    s.table(t);
    vec![s]
}

fn logs(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Logs,
        tr!("Journaux", "Logs"),
        tr!("Fichiers de /private/var/log (install.log, system.log, wifi.log…), du plus récemment modifié au plus ancien. Les \
         journaux unifiés (tracev3, /private/var/db/diagnostics) ne sont pas décodés ici.", "Files of /private/var/log (install.log, system.log, wifi.log…), from the most recently modified to the oldest. Unified logs (tracev3, /private/var/db/diagnostics) are not decoded here."),
    );
    if let Some(t) = unix::log_listing(ctx, "/private/var/log", tr!("Fichiers de /private/var/log", "Files of /private/var/log")) {
        s.table(t);
    }
    if let Some(t) = unix::logins(ctx, &["/private/var/run", "/private/var/log"]) {
        s.table(t);
    }
    let _ = acc;
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drapeaux_fsevents() {
        // Valeurs des essais de plaso : « Hi, Sierra », dossier renommé.
        assert_eq!(fse_flags(0x0100_0008), "dossier : renommé");
        assert_eq!(fse_flags(0x0080_0014), "fichier : métadonnées modifiées, modifié");
        assert_eq!(fse_flags(0x0100_0080), "dossier : dossier créé");
    }
}

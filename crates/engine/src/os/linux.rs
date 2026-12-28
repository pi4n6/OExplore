//! Analyse d'une installation de Linux.

use std::collections::HashMap;

use super::unix::{self, Account};
use super::{clip, plausible, step, suspicious_path, when, when_local, Ctx, Group, Key, Mark, Report, Row, Section, Table};
use crate::catalog::F_SYMLINK;

/// Contenu d'un petit fichier texte du système.
fn small(ctx: &Ctx, path: &str) -> Option<(Key, String)> {
    let k = ctx.file(path)?;
    Some((k, unix::read_text(ctx, k, 4 << 20)?))
}

/// Valeurs « CLÉ=valeur » (os-release, lsb-release).
fn kv(txt: &str) -> HashMap<String, String> {
    txt.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').trim_matches('\'').to_string()))
        .collect()
}

struct Passwd {
    name: String,
    uid: i64,
    gid: i64,
    gecos: String,
    home: String,
    shell: String,
}

fn passwd(ctx: &Ctx) -> Vec<Passwd> {
    let Some((_, txt)) = small(ctx, "/etc/passwd") else { return Vec::new() };
    txt.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7).then(|| Passwd {
                name: f[0].into(),
                uid: f[2].parse().unwrap_or(-1),
                gid: f[3].parse().unwrap_or(-1),
                gecos: f[4].into(),
                home: f[5].into(),
                shell: f[6].into(),
            })
        })
        .collect()
}

/// Dossier personnel : sur le volume racine, ou sur une partition /home à part.
fn home_of(ctx: &Ctx, path: &str) -> Option<Key> {
    ctx.find(path).or_else(|| path.strip_prefix("/home").filter(|r| !r.is_empty()).and_then(|r| ctx.find(r))).filter(|&k| ctx.node(k).is_dir)
}

/// Comptes dotés d'un dossier personnel, plus les dossiers de /home sans compte (comptes supprimés).
fn accounts(ctx: &Ctx, pw: &[Passwd]) -> Vec<Account> {
    let mut out: Vec<Account> = Vec::new();
    for p in pw {
        if p.home.is_empty() || p.home == "/" || (p.uid > 0 && p.uid < 1000 && p.name != "root") {
            continue;
        }
        if let Some(h) = home_of(ctx, &p.home) {
            out.push(Account { name: p.name.clone(), uid: Some(p.uid), home: Some(h) });
        }
    }
    let mut extra = ctx.list("/home");
    // Partition /home à part : sa racine.
    for &v in ctx.vols.iter().skip(1) {
        extra.extend(ctx.children((v as u16, crate::catalog::ROOT)));
    }
    for k in extra {
        let n = ctx.node(k);
        if n.is_dir && n.name != "lost+found" && !out.iter().any(|a| a.home == Some(k) || a.name == n.name) {
            out.push(Account { name: trf!("{} (sans compte)", "{} (without account)", n.name), uid: None, home: Some(k) });
        }
    }
    out
}

pub(super) fn analyze(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    let steps = 8u64;
    progress("Identification", 0, steps);
    let pw = passwd(ctx);
    let acc = accounts(ctx, &pw);
    report.title = title(ctx);
    step(ctx, report, tr!("Système", "System"), system);
    progress(tr!("Paquets", "Packages"), 1, steps);
    step(ctx, report, tr!("Paquets", "Packages"), packages);
    progress(tr!("Comptes", "Accounts"), 2, steps);
    step(ctx, report, tr!("Comptes", "Accounts"), |c| users(c, &pw, &acc));
    progress(tr!("Historiques", "Histories"), 3, steps);
    step(ctx, report, tr!("Historiques", "Histories"), |c| vec![unix::histories(c, &acc, Group::Execution)]);
    progress(tr!("Fichiers récents et corbeille", "Recent files and trash"), 4, steps);
    step(ctx, report, tr!("Fichiers récents", "Recent files"), |c| recent(c, &acc));
    progress(tr!("Réseau", "Network"), 5, steps);
    step(ctx, report, tr!("Réseau", "Network"), network);
    step(ctx, report, "SSH", |c| unix::ssh(c, &acc, "/etc"));
    progress(tr!("Persistance", "Persistence"), 6, steps);
    step(ctx, report, tr!("Persistance", "Persistence"), |c| persistence(c, &acc));
    progress(tr!("Journaux", "Logs"), 7, steps);
    step(ctx, report, tr!("Journaux", "Logs"), |c| logs(c, &pw));
    progress(tr!("Terminé", "Finished"), steps, steps);
}

/// Sans système reconnu (`super::sans`) : les dossiers personnels trouvés
/// n'importe où donnent leurs historiques, leurs fichiers récents, leur
/// corbeille et leurs clés SSH, comme ceux d'une installation.
pub(super) fn sans_installation(ctx: &Ctx, report: &mut Report, acc: &[Account]) {
    if acc.is_empty() {
        return;
    }
    let from = report.sections.len();
    step(ctx, report, tr!("Historiques", "Histories"), |c| vec![unix::histories(c, acc, Group::Execution)]);
    step(ctx, report, tr!("Fichiers récents", "Recent files"), |c| recent(c, acc));
    step(ctx, report, "SSH", |c| unix::ssh(c, acc, "/etc"));
    for s in &mut report.sections[from..] {
        s.about.push_str(tr!(" Aucun système n'étant reconnu, les dossiers personnels sont ceux qui portent un historique, .ssh ou .local, où qu'ils soient ; l'utilisateur est le nom du dossier.", " No system being recognized, the home folders are those that hold a history, .ssh or .local, wherever they are; the user is the folder's name."));
    }
}

fn title(ctx: &Ctx) -> String {
    for p in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Some((_, t)) = small(ctx, p) {
            let m = kv(&t);
            if let Some(n) = m.get("PRETTY_NAME").or(m.get("NAME")) {
                return n.clone();
            }
        }
    }
    // Avant « debian_version », qu'Ubuntu et Mint gardent de Debian.
    if let Some(n) = small(ctx, "/etc/lsb-release").and_then(|(_, t)| kv(&t).get("DISTRIB_DESCRIPTION").cloned()) {
        return n;
    }
    for p in ["/etc/redhat-release", "/etc/system-release", "/etc/SuSE-release"] {
        if let Some((_, t)) = small(ctx, p) {
            return t.lines().next().unwrap_or("Linux").trim().to_string();
        }
    }
    if let Some((_, t)) = small(ctx, "/etc/debian_version") {
        return format!("Debian {}", t.trim());
    }
    "Linux".into()
}

/// Cible d'un lien symbolique (son contenu), ou le contenu du fichier.
fn link_or_text(ctx: &Ctx, path: &str) -> Option<String> {
    let k = ctx.find(path)?;
    let b = ctx.read(k, 1 << 16).ok()?;
    let s = String::from_utf8_lossy(&b).trim().to_string();
    if ctx.node(k).flags & F_SYMLINK != 0 {
        return Some(s);
    }
    // Fichier de fuseau (TZif) : pas de nom dedans, seulement la dernière ligne (règle POSIX).
    if b.starts_with(b"TZif") {
        return s.lines().last().map(|l| trf!("{} (règle du fichier copié)", "{} (rule of the copied file)", l.trim()));
    }
    Some(s)
}

fn system(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Identification du système", "System identification"),
        tr!("Distribution, nom de l'hôte, fuseau horaire, noyaux installés et points de montage. Les journaux texte de Linux sont \
         le plus souvent en heure locale : le fuseau sert à les lire. La date d'installation n'est pas enregistrée en tant que \
         telle ; les dates de création de quelques fichiers créés à l'installation l'approchent.", "Distribution, host name, time zone, installed kernels and mount points. Linux text logs are most often in local time: the time zone serves to read them. The installation date is not recorded as such; the creation dates of a few files created at installation approximate it."),
    );
    // Chaque fait pointe vers le fichier d'où il vient (cliquable dans l'interface).
    let mut release_key = None;
    for p in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Some((k, t)) = small(ctx, p) {
            release_key = Some(k);
            s.source(ctx, k);
            s.fact_from(tr!("Système", "System"), title(ctx), Some(k));
            let m = kv(&t);
            for (key, label) in [("ID", tr!("Identifiant", "Identifier")), ("VERSION", "Version"), ("VERSION_CODENAME", tr!("Nom de code", "Code name")), ("BUILD_ID", tr!("Construction", "Build"))] {
                if let Some(v) = m.get(key) {
                    s.fact_from(label, v.clone(), Some(k));
                }
            }
            break;
        }
    }
    if release_key.is_none() {
        s.fact(tr!("Système", "System"), title(ctx));
    }
    let host_key = ctx.file("/etc/hostname").or_else(|| ctx.file("/etc/HOSTNAME")).or_else(|| ctx.file("/etc/sysconfig/network"));
    if let Some(k) = host_key {
        s.source(ctx, k);
    }
    let host = small(ctx, "/etc/hostname").map(|x| x.1.trim().to_string()).or_else(|| small(ctx, "/etc/HOSTNAME").map(|x| x.1.trim().to_string())).or_else(|| {
        small(ctx, "/etc/sysconfig/network").and_then(|(_, t)| kv(&t).get("HOSTNAME").cloned())
    });
    s.fact_from(tr!("Nom de l'hôte", "Host name"), host.unwrap_or_default(), host_key);
    let tz_key = ctx.file("/etc/timezone").or_else(|| ctx.find("/etc/localtime"));
    if let Some(k) = tz_key {
        s.source(ctx, k);
    }
    let tz = small(ctx, "/etc/timezone").map(|x| x.1.trim().to_string()).or_else(|| link_or_text(ctx, "/etc/localtime"));
    s.fact_from(tr!("Fuseau horaire", "Time zone"), tz.map(|t| t.trim_start_matches("../").trim_start_matches("/usr/share/zoneinfo/").trim_start_matches("usr/share/zoneinfo/").to_string()).unwrap_or_default(), tz_key);
    if let Some((k, t)) = small(ctx, "/etc/machine-id") {
        s.source(ctx, k);
        s.fact_from(tr!("Identifiant de machine", "Machine identifier"), t.trim().to_string(), Some(k));
        s.fact_from(tr!("Création de /etc/machine-id (UTC)", "Creation of /etc/machine-id (UTC)"), when(ctx.node(k).created), Some(k));
    }
    for (path, label) in [("/lost+found", tr!("Création de /lost+found (création du système de fichiers)", "Creation of /lost+found (creation of the file system)")), ("/var/log/installer", tr!("Création de /var/log/installer", "Creation of /var/log/installer")), ("/root", tr!("Création de /root", "Creation of /root"))] {
        if let Some(k) = ctx.find(path) {
            if let Some(t) = ctx.node(k).created {
                s.fact_from(format!("{label} (UTC)"), when(Some(t)), Some(k));
            }
        }
    }
    let boot_key = ctx.find("/boot").or_else(|| ctx.find("/lib/modules"));
    if let Some(k) = boot_key {
        s.source(ctx, k);
    }
    let mut kernels: Vec<String> = ctx.list("/boot").into_iter().map(|k| ctx.node(k).name.clone()).filter(|n| n.starts_with("vmlinuz-")).map(|n| n.trim_start_matches("vmlinuz-").to_string()).collect();
    for base in ["/lib/modules", "/usr/lib/modules"] {
        for k in ctx.list(base) {
            let n = ctx.node(k).name.clone();
            if ctx.node(k).is_dir && !kernels.contains(&n) {
                kernels.push(n);
            }
        }
    }
    kernels.sort();
    s.fact_from(tr!("Noyaux installés", "Installed kernels"), kernels.join(", "), boot_key);
    if let Some((k, t)) = small(ctx, "/etc/fstab") {
        s.source(ctx, k);
        let mut tb = Table::new(tr!("Points de montage (/etc/fstab)", "Mount points (/etc/fstab)"), &[tr!("Périphérique", "Device"), tr!("Point de montage", "Mount point"), "Type", "Options"]);
        for l in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 3 {
                tb.push(Row::new(vec![f[0].into(), f[1].into(), f[2].into(), f.get(3).unwrap_or(&"").to_string()]).from(Some(k)).notable_if(f[2] == "crypto_LUKS" || f[0].starts_with("/dev/mapper")));
            }
        }
        s.table(tb);
    }
    if let Some((k, t)) = small(ctx, "/etc/crypttab") {
        s.source(ctx, k);
        let n = t.lines().filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).count();
        if n > 0 {
            s.fact(tr!("Volumes chiffrés (/etc/crypttab)", "Encrypted volumes (/etc/crypttab)"), n.to_string());
        }
    }
    vec![s]
}

fn packages(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Paquets installés", "Installed packages"),
        tr!("Paquets installés (dpkg) et historique des installations, mises à jour et suppressions : journaux de dpkg, d'apt (avec \
         la commande tapée et l'utilisateur qui l'a lancée), de yum, dnf et pacman. Ces journaux sont en heure locale.", "Installed packages (dpkg) and history of installations, updates and removals: logs of dpkg, apt (with the command typed and the user who ran it), yum, dnf and pacman. These logs are in local time."),
    );
    if let Some((k, t)) = small(ctx, "/var/lib/dpkg/status").or_else(|| ctx.file("/var/lib/dpkg/status").and_then(|k| Some((k, unix::read_text(ctx, k, 128 << 20)?)))) {
        s.source(ctx, k);
        let mut tb = Table::new(tr!("Paquets (dpkg)", "Packages (dpkg)"), &[tr!("Paquet", "Package"), "Version", "Architecture", tr!("État", "Status"), tr!("Taille installée (Kio)", "Installed size (KiB)")]);
        for block in t.split("\n\n") {
            let m: HashMap<&str, &str> = block.lines().filter_map(|l| l.split_once(": ")).collect();
            if let Some(p) = m.get("Package") {
                tb.push(Row::new(vec![p.to_string(), m.get("Version").unwrap_or(&"").to_string(), m.get("Architecture").unwrap_or(&"").to_string(), m.get("Status").unwrap_or(&"").to_string(), m.get("Installed-Size").unwrap_or(&"").to_string()]).from(Some(k)));
            }
        }
        s.fact(tr!("Paquets dpkg", "dpkg packages"), tb.rows.len().to_string());
        s.table(tb);
    }
    let mut hist = Table::new(tr!("Historique des paquets", "Package history"), &[tr!("Date (locale)", "Date (local)"), "Action", tr!("Paquet", "Package"), "Version", tr!("Journal", "Log")]);
    let mut apt = Table::new(tr!("Commandes apt", "apt commands"), &[tr!("Début (locale)", "Start (local)"), tr!("Utilisateur", "User"), tr!("Commande", "Command"), tr!("Installés", "Installed"), tr!("Supprimés", "Removed"), tr!("Journal", "Log")]);
    for k in ctx.list("/var/log").into_iter().chain(ctx.list("/var/log/apt")) {
        let name = ctx.node(k).name.clone();
        if ctx.node(k).is_dir {
            continue;
        }
        let (y, m) = unix::year_month(ctx.node(k).modified.unwrap_or(0));
        if name.starts_with("dpkg.log") {
            let Some(t) = unix::read_text(ctx, k, 64 << 20) else { continue };
            s.source(ctx, k);
            for l in t.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 5 && matches!(f[2], "install" | "upgrade" | "remove" | "purge") {
                    let tm = unix::line_time(l, y, m).map(|x| x.0);
                    let action = match f[2] {
                        "install" => "installation",
                        "upgrade" => tr!("mise à jour", "update"),
                        "remove" => tr!("suppression", "removal"),
                        _ => "purge",
                    };
                    hist.push(Row::new(vec![when_local(tm), action.into(), f[3].into(), f.get(5).unwrap_or(&"").to_string(), name.clone()]).at(tm).from(Some(k)).local());
                }
            }
        } else if name.starts_with("history.log") {
            let Some(t) = unix::read_text(ctx, k, 64 << 20) else { continue };
            s.source(ctx, k);
            for block in t.split("\n\n") {
                let m: HashMap<&str, &str> = block.lines().filter_map(|l| l.split_once(": ")).collect();
                let Some(start) = m.get("Start-Date") else { continue };
                let tm = unix::line_time(&start.replacen("  ", " ", 1), y, 12).map(|x| x.0);
                let user = m.get("Requested-By").map(|u| u.split(' ').next().unwrap_or(u).to_string()).unwrap_or_default();
                let cmd = m.get("Commandline").unwrap_or(&"").to_string();
                apt.push(
                    Row::new(vec![when_local(tm), user, cmd.clone(), clip(m.get("Install").unwrap_or(&""), 500), clip(m.get("Remove").or(m.get("Purge")).unwrap_or(&""), 500), name.clone()])
                        .at(tm)
                        .local()
                        .from(Some(k))
                        .notable_if(cmd.contains("remove") || cmd.contains("purge")),
                );
            }
        } else if name.starts_with("yum.log") || name.starts_with("dnf.rpm.log") || name.starts_with("pacman.log") {
            let Some(t) = unix::read_text(ctx, k, 64 << 20) else { continue };
            s.source(ctx, k);
            for l in t.lines() {
                let line = l.trim_start_matches('[');
                let Some((tm, utc, rest)) = unix::line_time(line, y, m) else { continue };
                let rest = rest.trim_start_matches(|c: char| c != ' ' && rest.starts_with(['+', '-', ']'])).trim_start_matches(']').trim();
                let rest = rest.trim_start_matches("SUBDEBUG ").trim_start_matches("[ALPM] ");
                for (pre, action) in [("Installed: ", "installation"), ("Updated: ", tr!("mise à jour", "update")), ("Erased: ", tr!("suppression", "removal")), ("Upgraded: ", tr!("mise à jour", "update")), ("installed ", "installation"), ("upgraded ", tr!("mise à jour", "update")), ("removed ", tr!("suppression", "removal"))] {
                    if let Some(p) = rest.strip_prefix(pre) {
                        let mut it = p.splitn(2, ' ');
                        let row = Row::new(vec![unix::when_maybe_local(Some(tm), utc), action.into(), it.next().unwrap_or("").into(), it.next().unwrap_or("").trim_matches(['(', ')']).into(), name.clone()]).at(Some(tm)).from(Some(k));
                        hist.push(if utc { row } else { row.local() });
                        break;
                    }
                }
            }
        }
    }
    hist.sort_recent();
    apt.sort_recent();
    s.table(apt);
    s.table(hist);
    vec![s]
}

fn users(ctx: &Ctx, pw: &[Passwd], acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Users,
        tr!("Comptes et groupes", "Accounts and groups"),
        tr!("Comptes du système (/etc/passwd), état de leur mot de passe et date de son dernier changement (/etc/shadow ; le haché \
         lui-même n'est pas affiché), groupes donnant des droits d'administration, règles sudo, et dossiers personnels sans \
         compte (comptes supprimés). Un deuxième compte d'UID 0 ou un mot de passe vide sont signalés.", "System accounts (/etc/passwd), state of their password and date of its last change (/etc/shadow; the hash itself is not shown), groups granting administration rights, sudo rules, and home folders without an account (deleted accounts). A second account with UID 0 or an empty password are flagged."),
    );
    let shadow: HashMap<String, Vec<String>> = small(ctx, "/etc/shadow")
        .map(|(k, t)| {
            s.source(ctx, k);
            t.lines().map(|l| l.split(':').map(str::to_string).collect::<Vec<_>>()).filter(|f| f.len() >= 3).map(|f| (f[0].clone(), f)).collect()
        })
        .unwrap_or_default();
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    if let Some((k, t)) = small(ctx, "/etc/group") {
        s.source(ctx, k);
        for l in t.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4 && ["sudo", "wheel", "adm", "admin", "root", "docker", "lxd", "libvirt", "disk", "shadow"].contains(&f[0]) {
                for m in f[3].split(',').filter(|m| !m.is_empty()) {
                    groups.entry(m.to_string()).or_default().push(f[0].to_string());
                }
            }
        }
    }
    let mut t = Table::new(tr!("Comptes", "Accounts"), &[tr!("Compte", "Account"), "UID", "GID", tr!("Nom complet", "Full name"), tr!("Dossier", "Folder"), tr!("Interpréteur", "Shell"), tr!("Mot de passe", "Password"), tr!("Empreinte (/etc/shadow)", "Hash (/etc/shadow)"), tr!("Changé le (UTC)", "Changed on (UTC)"), tr!("Groupes privilégiés", "Privileged groups"), tr!("Dossier modifié (UTC)", "Folder modified (UTC)")]);
    for p in pw {
        let mut hash = String::new();
        let (state, changed) = match shadow.get(&p.name) {
            Some(f) => {
                let h = f[1].as_str();
                // L'empreinte est en clair dans /etc/shadow ; on l'affiche telle quelle (hors marqueurs de verrouillage).
                if h.starts_with('$') {
                    hash = h.to_string();
                }
                let state = match h {
                    "" => tr!("vide (connexion sans mot de passe)", "empty (login without password)").to_string(),
                    "*" | "!" | "!!" | "!*" => tr!("aucun (connexion par mot de passe impossible)", "none (password login impossible)").into(),
                    h if h.starts_with('!') => tr!("verrouillé", "locked").into(),
                    h if h.starts_with("$y$") => tr!("défini (yescrypt)", "set (yescrypt)").into(),
                    h if h.starts_with("$6$") => tr!("défini (SHA-512)", "set (SHA-512)").into(),
                    h if h.starts_with("$5$") => tr!("défini (SHA-256)", "set (SHA-256)").into(),
                    h if h.starts_with("$1$") => tr!("défini (MD5, faible)", "set (MD5, weak)").into(),
                    h if h.starts_with("$2") => tr!("défini (bcrypt)", "set (bcrypt)").into(),
                    _ => tr!("défini", "set").into(),
                };
                let days = f.get(2).and_then(|d| d.parse::<i64>().ok()).filter(|&d| d > 0);
                (state, days.and_then(|d| plausible(d * 86_400)))
            }
            None => (String::new(), None),
        };
        let login = !p.shell.ends_with("nologin") && !p.shell.ends_with("false") && !p.shell.is_empty();
        let home = home_of(ctx, &p.home);
        let g = groups.get(&p.name).map(|g| g.join(", ")).unwrap_or_default();
        let notable = (p.uid == 0 && p.name != "root") || state.starts_with(tr!("vide", "empty")) || (login && p.uid >= 1000 && !g.is_empty());
        t.push(
            Row::new(vec![
                p.name.clone(),
                p.uid.to_string(),
                p.gid.to_string(),
                p.gecos.trim_end_matches(',').to_string(),
                p.home.clone(),
                p.shell.clone(),
                state,
                hash,
                when(changed),
                g,
                when(home.and_then(|h| ctx.node(h).modified)),
            ])
            .at(changed)
            .notable_if(notable),
        );
    }
    for a in acc.iter().filter(|a| a.uid.is_none()) {
        t.push(Row::new(vec![a.name.clone(), String::new(), String::new(), String::new(), a.home.map(|h| ctx.shown(h)).unwrap_or_default(), String::new(), String::new(), String::new(), String::new(), String::new(), when(a.home.and_then(|h| ctx.node(h).modified))]).mark(Mark::Deleted));
    }
    s.fact(tr!("Comptes pouvant ouvrir une session", "Accounts that can log in"), pw.iter().filter(|p| !p.shell.ends_with("nologin") && !p.shell.ends_with("false")).count().to_string());
    s.table(t);
    let mut sudo = Table::new(tr!("Règles sudo", "sudo rules"), &[tr!("Fichier", "File"), tr!("Règle", "Rule"), tr!("Fichier modifié (UTC)", "File modified (UTC)")]);
    let mut files: Vec<Key> = ctx.file("/etc/sudoers").into_iter().collect();
    files.extend(ctx.list("/etc/sudoers.d").into_iter().filter(|&k| !ctx.node(k).is_dir));
    for k in files {
        s.source(ctx, k);
        let Some(txt) = unix::read_text(ctx, k, 1 << 20) else { continue };
        for l in txt.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("Defaults")) {
            sudo.push(Row::new(vec![ctx.path(k), l.to_string(), when(ctx.node(k).modified)]).from(Some(k)).notable_if(l.contains("NOPASSWD")));
        }
    }
    s.table(sudo);
    vec![s]
}

fn recent(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Files,
        tr!("Fichiers récents et corbeille", "Recent files and trash"),
        tr!("Fichiers récemment ouverts dans les applications de bureau (recently-used.xbel), fichiers édités avec vim (.viminfo), \
         et fichiers mis à la corbeille avec leur chemin d'origine et leur date de suppression (heure locale).", "Files recently opened in desktop applications (recently-used.xbel), files edited with vim (.viminfo), and files moved to the trash with their original path and deletion date (local time)."),
    );
    let mut rec = Table::new(tr!("Fichiers récents (recently-used.xbel)", "Recent files (recently-used.xbel)"), &[tr!("Dernière visite (UTC)", "Last visit (UTC)"), tr!("Utilisateur", "User"), tr!("Fichier", "File"), tr!("Ajouté (UTC)", "Added (UTC)"), tr!("Modifié (UTC)", "Modified (UTC)"), "Applications"]);
    let mut vim = Table::new(tr!("Fichiers édités avec vim (.viminfo)", "Files edited with vim (.viminfo)"), &[tr!("Utilisateur", "User"), tr!("Fichier", "File"), tr!("Fichier .viminfo modifié (UTC)", ".viminfo file modified (UTC)")]);
    let mut trash = Table::new(tr!("Corbeille", "Trash"), &[tr!("Supprimé le (locale)", "Deleted on (local)"), tr!("Utilisateur", "User"), tr!("Chemin d'origine", "Original path"), tr!("Contenu présent", "Content present"), tr!("Fichier .trashinfo", ".trashinfo file")]);
    let iso = |v: &str| unix::line_time(v, 2000, 12).map(|x| x.0);
    for a in acc {
        let Some(home) = a.home else { continue };
        if let Some(k) = ctx.child(home, ".local/share/recently-used.xbel") {
            s.source(ctx, k);
            if let Some(x) = unix::read_text(ctx, k, 16 << 20) {
                for b in x.split("<bookmark ").skip(1) {
                    let attr = |n: &str| b.split(&format!("{n}=\"")).nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
                    let href = unix::percent_decode(attr("href").trim_start_matches("file://"));
                    let apps: Vec<String> = b.split("<bookmark:application name=\"").skip(1).filter_map(|r| r.split('"').next()).map(str::to_string).collect();
                    let visited = iso(&attr("visited"));
                    rec.push(Row::new(vec![when(visited), a.name.clone(), href.clone(), when(iso(&attr("added"))), when(iso(&attr("modified"))), apps.join(", ")]).at(visited).from(Some(k)).notable_if(suspicious_path(&href)));
                }
            }
        }
        if let Some(k) = ctx.child(home, ".viminfo") {
            if let Some(x) = unix::read_text(ctx, k, 8 << 20) {
                let mut seen = Vec::new();
                for l in x.lines() {
                    if let Some(f) = l.strip_prefix("> ") {
                        if !seen.contains(&f) {
                            seen.push(f);
                            vim.push(Row::new(vec![a.name.clone(), f.to_string(), when(ctx.node(k).modified)]).from(Some(k)));
                        }
                    }
                }
            }
        }
        if let Some(info) = ctx.child(home, ".local/share/Trash/info") {
            let files = ctx.child(home, ".local/share/Trash/files");
            for k in ctx.children(info) {
                let Some(x) = unix::read_text(ctx, k, 1 << 16) else { continue };
                let (path, date) = unix::trashinfo(&x);
                let name = ctx.node(k).name.trim_end_matches(".trashinfo").to_string();
                let present = files.and_then(|f| ctx.child(f, &name)).is_some();
                trash.push(Row::new(vec![when_local(date), a.name.clone(), path.clone(), if present { tr!("oui", "yes").into() } else { tr!("non", "no").into() }, ctx.path(k)]).at(date).from(Some(k)).local().notable_if(suspicious_path(&path)));
            }
        }
    }
    rec.sort_recent();
    trash.sort_recent();
    s.table(rec);
    s.table(vim);
    s.table(trash);
    vec![s]
}

fn network(ctx: &Ctx) -> Vec<Section> {
    let mut s = Section::new(
        Group::Network,
        tr!("Réseau", "Network"),
        tr!("Connexions enregistrées par NetworkManager (réseaux Wi-Fi et filaires, avec la date de dernière connexion ; les clés ne \
         sont pas affichées), configuration des interfaces (ifupdown, netplan), serveurs DNS et entrées ajoutées au fichier hosts.", "Connections recorded by NetworkManager (Wi-Fi and wired networks, with the date of last connection; keys are not shown), interface configuration (ifupdown, netplan), DNS servers and entries added to the hosts file."),
    );
    let mut nm = Table::new(tr!("Connexions (NetworkManager)", "Connections (NetworkManager)"), &[tr!("Dernière connexion (UTC)", "Last connection (UTC)"), tr!("Nom", "Name"), "Type", "SSID", "Interface", "Adressage IPv4", tr!("Connexion automatique", "Automatic connection"), tr!("Clé (en clair dans le fichier)", "Key (in clear in the file)"), tr!("Fichier", "File")]);
    for dir in ["/etc/NetworkManager/system-connections", "/etc/sysconfig/network-scripts"] {
        for k in ctx.list(dir) {
            if ctx.node(k).is_dir {
                continue;
            }
            let Some(x) = unix::read_text(ctx, k, 1 << 20) else { continue };
            s.source(ctx, k);
            let mut m: HashMap<String, String> = HashMap::new();
            let mut sect = String::new();
            for l in x.lines().map(str::trim) {
                if l.starts_with('[') {
                    sect = l.trim_matches(['[', ']']).to_string();
                } else if let Some((a, b)) = l.split_once('=') {
                    m.insert(format!("{sect}.{}", a.trim()), b.trim().trim_matches('"').to_string());
                }
            }
            let g = |k: &str| m.get(k).cloned().unwrap_or_default();
            let ts = m.get("connection.timestamp").and_then(|t| t.parse().ok()).and_then(plausible);
            let name = if g("connection.id").is_empty() { g(".NAME") } else { g("connection.id") };
            // Clé PSK (Wi-Fi) ou secret 802.1x/VPN, inscrits en clair dans le fichier.
            let key = [g("wifi-security.psk"), g("802-11-wireless-security.psk"), g("vpn.secrets")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
            nm.push(
                Row::new(vec![when(ts), name, g("connection.type") + &g(".TYPE"), g("wifi.ssid") + &g(".ESSID"), g("connection.interface-name") + &g(".DEVICE"), g("ipv4.method") + &g(".BOOTPROTO"), g("connection.autoconnect") + &g(".ONBOOT"), key, ctx.path(k)])
                    .at(ts)
                    .from(Some(k)),
            );
        }
    }
    nm.sort_recent();
    s.table(nm);
    let mut cfg = Table::new("Configuration", &[tr!("Fichier", "File"), tr!("Ligne", "Line")]);
    let mut files: Vec<Key> = ["/etc/network/interfaces", "/etc/resolv.conf", "/etc/hosts", "/etc/systemd/resolved.conf"].iter().filter_map(|p| ctx.file(p)).collect();
    files.extend(ctx.list("/etc/netplan").into_iter().filter(|&k| !ctx.node(k).is_dir));
    files.extend(ctx.list("/etc/network/interfaces.d").into_iter().filter(|&k| !ctx.node(k).is_dir));
    for k in files {
        let Some(x) = unix::read_text(ctx, k, 1 << 20) else { continue };
        let hosts = ctx.node(k).name == "hosts";
        for l in x.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // Fichier hosts : seules les entrées qui ne sont pas celles d'origine.
            if hosts && (l.contains("localhost") || l.starts_with("ff0") || l.starts_with("fe00") || l.starts_with("::1") || l.starts_with("127.0.1.1")) {
                continue;
            }
            cfg.push(Row::new(vec![ctx.path(k), l.to_string()]).from(Some(k)).notable_if(hosts));
        }
    }
    s.table(cfg);
    vec![s]
}

fn persistence(ctx: &Ctx, acc: &[Account]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Persistence,
        tr!("Démarrage automatique et tâches planifiées", "Autostart and scheduled tasks"),
        tr!("Tâches cron (système et utilisateurs), services systemd ajoutés par l'administrateur et services activés, rc.local, \
         modules du noyau chargés au démarrage, bibliothèques préchargées (/etc/ld.so.preload, signe fréquent de rootkit) et \
         programmes lancés à l'ouverture d'une session graphique.", "cron jobs (system and users), systemd services added by the administrator and enabled services, rc.local, kernel modules loaded at startup, preloaded libraries (/etc/ld.so.preload, a frequent sign of a rootkit) and programs launched when a graphical session opens."),
    );
    let mut t = Table::new(tr!("Éléments", "Items"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Mécanisme", "Mechanism"), tr!("Utilisateur", "User"), tr!("Élément", "Item"), tr!("Commande", "Command"), tr!("Fichier", "File")]);
    let add = |t: &mut Table, k: Key, mech: &str, user: &str, item: &str, cmd: &str, notable: bool| {
        let m = ctx.node(k).modified;
        t.push(Row::new(vec![when(m), mech.into(), user.into(), item.into(), clip(cmd, 1000), ctx.path(k)]).at(m).from(Some(k)).notable_if(notable || suspicious_path(cmd) || unix::risky_command(cmd)));
    };
    let mut crons: Vec<(Key, String)> = Vec::new();
    if let Some(k) = ctx.file("/etc/crontab") {
        crons.push((k, tr!("système", "system").into()));
    }
    for k in ctx.list("/etc/cron.d") {
        crons.push((k, tr!("système", "system").into()));
    }
    for dir in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
        for k in ctx.list(dir) {
            if !ctx.node(k).is_dir {
                crons.push((k, ctx.node(k).name.clone()));
            }
        }
    }
    for (k, user) in crons {
        if ctx.node(k).is_dir {
            continue;
        }
        let Some(x) = unix::read_text(ctx, k, 1 << 20) else { continue };
        for l in unix::cron_lines(&x) {
            add(&mut t, k, "cron", &user, "", &l, user != tr!("système", "system"));
        }
    }
    for p in ["hourly", "daily", "weekly", "monthly"] {
        for k in ctx.list(&format!("/etc/cron.{p}")) {
            let n = ctx.node(k).name.clone();
            if n != ".placeholder" {
                add(&mut t, k, &format!("cron.{p}"), "", &n, "", false);
            }
        }
    }
    // Unités systemd de l'administrateur, et unités activées (liens dans *.wants).
    if let Some(base) = ctx.find("/etc/systemd/system") {
        for k in ctx.walk(base, 5000) {
            let n = ctx.node(k);
            let name = n.name.clone();
            let parent = ctx.node((k.0, n.parent)).name.clone();
            if n.flags & F_SYMLINK != 0 {
                if parent.ends_with(".wants") {
                    let target = ctx.read(k, 4096).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                    add(&mut t, k, &trf!("systemd (activé : {parent})", "systemd (enabled: {parent})"), "", &name, &target, false);
                }
                continue;
            }
            if name.ends_with(".service") || name.ends_with(".timer") {
                let x = unix::read_text(ctx, k, 1 << 20).unwrap_or_default();
                let exec: Vec<&str> = x.lines().filter_map(|l| l.trim().strip_prefix("ExecStart=")).collect();
                add(&mut t, k, tr!("systemd (unité de l'administrateur)", "systemd (administrator's unit)"), "", &name, &exec.join(tr!(" ; ", "; ")), true);
            }
        }
    }
    for p in ["/etc/rc.local", "/etc/rc.d/rc.local"] {
        if let Some(k) = ctx.file(p) {
            let x = unix::read_text(ctx, k, 1 << 20).unwrap_or_default();
            for l in x.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "exit 0") {
                add(&mut t, k, "rc.local", "", "", l, true);
            }
        }
    }
    if let Some(k) = ctx.file("/etc/ld.so.preload") {
        let x = unix::read_text(ctx, k, 1 << 16).unwrap_or_default();
        for l in x.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            add(&mut t, k, "ld.so.preload", "", l, "", true);
        }
    }
    let mut mods: Vec<Key> = ctx.file("/etc/modules").into_iter().collect();
    mods.extend(ctx.list("/etc/modules-load.d"));
    for k in mods {
        let x = unix::read_text(ctx, k, 1 << 16).unwrap_or_default();
        for l in x.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            add(&mut t, k, tr!("module du noyau", "kernel module"), "", l, "", false);
        }
    }
    for a in acc {
        let Some(home) = a.home else { continue };
        for (sub, mech) in [(".config/autostart", tr!("démarrage de session (XDG)", "session startup (XDG)")), (".config/systemd/user", tr!("systemd (utilisateur)", "systemd (user)"))] {
            let Some(dir) = ctx.child(home, sub) else { continue };
            for k in ctx.walk(dir, 1000) {
                let x = unix::read_text(ctx, k, 1 << 20).unwrap_or_default();
                let exec: Vec<&str> = x.lines().filter_map(|l| l.trim().strip_prefix("Exec=").or_else(|| l.trim().strip_prefix("ExecStart="))).collect();
                add(&mut t, k, mech, &a.name, &ctx.node(k).name.clone(), &exec.join(tr!(" ; ", "; ")), true);
            }
        }
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

/// Lignes des journaux d'authentification qui comptent.
fn auth_event(rest: &str) -> Option<(&'static str, String, String, bool)> {
    // rest : « hôte programme[pid]: message »
    let mut it = rest.splitn(3, ' ');
    let _host = it.next()?;
    let prog = it.next()?.trim_end_matches(':');
    let msg = it.next().unwrap_or("").trim();
    let prog_name = prog.split('[').next().unwrap_or(prog);
    let word_after = |m: &str, key: &str| m.split(key).nth(1).map(|r| r.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
    if prog_name == "sshd" {
        if msg.starts_with("Accepted ") {
            let user = word_after(msg, " for ");
            let from = word_after(msg, " from ");
            return Some((tr!("connexion SSH réussie", "successful SSH login"), user, trf!("depuis {from} ({})", "from {from} ({})", msg.split_whitespace().nth(1).unwrap_or("")), true));
        }
        if msg.starts_with("Failed password") || msg.starts_with("Failed publickey") {
            let user = if msg.contains("invalid user") { word_after(msg, "invalid user ") } else { word_after(msg, " for ") };
            return Some((tr!("échec de connexion SSH", "SSH login failure"), user, trf!("depuis {}", "from {}", word_after(msg, " from ")), true));
        }
        if msg.starts_with("Invalid user") {
            return Some((tr!("compte inexistant (SSH)", "nonexistent account (SSH)"), word_after(msg, "Invalid user "), trf!("depuis {}", "from {}", word_after(msg, " from ")), true));
        }
        return None;
    }
    if prog_name == "sudo" {
        if let Some((user, cmd)) = msg.split_once(" : ") {
            if cmd.contains("COMMAND=") {
                let target = cmd.split("USER=").nth(1).and_then(|r| r.split(' ').next()).unwrap_or("");
                return Some((tr!("commande sudo", "sudo command"), user.trim().to_string(), trf!("en tant que {target} : {}", "as {target}: {}", cmd.split("COMMAND=").nth(1).unwrap_or("")), true));
            }
            if cmd.contains("incorrect password") {
                return Some((tr!("échec sudo (mot de passe)", "sudo failure (password)"), user.trim().to_string(), cmd.to_string(), true));
            }
        }
        return None;
    }
    if prog_name.starts_with("su") && (msg.contains("session opened for user") || msg.starts_with("Successful su")) {
        return Some((tr!("changement d'utilisateur (su)", "user change (su)"), word_after(msg, "for user "), msg.to_string(), true));
    }
    if matches!(prog_name, "useradd" | "userdel" | "usermod" | "groupadd" | "passwd" | "chpasswd" | "gpasswd") {
        return Some((tr!("gestion des comptes", "account management"), word_after(msg, "name=").trim_end_matches(',').to_string(), msg.to_string(), true));
    }
    if prog_name == "systemd-logind" && msg.starts_with("New session") {
        return Some((tr!("nouvelle session", "new session"), word_after(msg, "of user ").trim_end_matches('.').to_string(), msg.to_string(), false));
    }
    None
}

fn logs(ctx: &Ctx, pw: &[Passwd]) -> Vec<Section> {
    let mut s = Section::new(
        Group::Logs,
        tr!("Connexions et authentification", "Logins and authentication"),
        tr!("Sessions ouvertes et fermées, démarrages et échecs de connexion (wtmp, btmp, lastlog, en UTC), et ce que les journaux \
         d'authentification retiennent : connexions SSH, échecs, commandes sudo, changements d'utilisateur, créations de \
         comptes. Les journaux syslog sans année sont datés d'après la date de modification du fichier, en heure locale. \
         Le journal binaire de systemd (journald) n'est pas décodé.", "Sessions opened and closed, startups and login failures (wtmp, btmp, lastlog, in UTC), and what the authentication logs keep: SSH logins, failures, sudo commands, user changes, account creations. Syslog logs without a year are dated from the file's modification date, in local time. The systemd binary journal (journald) is not decoded."),
    );
    if let Some(t) = unix::logins(ctx, &["/var/log", "/var/run", "/run"]) {
        s.table(t);
    }
    // lastlog : un enregistrement de 292 octets par UID.
    if let Some(k) = ctx.file("/var/log/lastlog") {
        let mut t = Table::new(tr!("Dernière connexion par compte (lastlog)", "Last login per account (lastlog)"), &["Date (UTC)", tr!("Compte", "Account"), "Terminal", tr!("Hôte", "Host")]);
        for p in pw.iter().filter(|p| p.uid >= 0 && p.uid < 1 << 24) {
            let Ok(r) = ctx.read_part(k, p.uid as u64 * 292, 292) else { continue };
            if r.len() < 292 {
                continue;
            }
            let tm = plausible(super::le32(&r, 0) as i64);
            if tm.is_none() {
                continue;
            }
            t.push(Row::new(vec![when(tm), p.name.clone(), super::ansiz(&r[4..36]), super::ansiz(&r[36..292])]).at(tm).from(Some(k)));
        }
        t.sort_recent();
        s.table(t);
    }
    let mut auth = Table::new(tr!("Journaux d'authentification", "Authentication logs"), &["Date", tr!("Événement", "Event"), tr!("Utilisateur", "User"), tr!("Détails", "Details"), tr!("Journal", "Log")]);
    for k in ctx.list("/var/log") {
        let name = ctx.node(k).name.clone();
        if ctx.node(k).is_dir || !(name.starts_with("auth.log") || name.starts_with("secure")) {
            continue;
        }
        s.source(ctx, k);
        let (y, m) = unix::year_month(ctx.node(k).modified.unwrap_or(0));
        let Some(txt) = unix::read_text(ctx, k, 128 << 20) else { continue };
        for line in txt.lines() {
            let Some((tm, utc, rest)) = unix::line_time(line, y, m) else { continue };
            if let Some((what, user, detail, notable)) = auth_event(rest) {
                let row = Row::new(vec![unix::when_maybe_local(Some(tm), utc), what.into(), user, clip(&detail, 600), name.clone()]).at(Some(tm)).from(Some(k));
                auth.push(if utc { row } else { row.local() }.notable_if(notable && (what.starts_with("échec") || what.contains("failure") || what.contains("gestion") || what.contains("management") || what == tr!("connexion SSH réussie", "successful SSH login"))));
            }
        }
    }
    auth.sort_recent();
    s.table(auth);
    let mut out = vec![s];
    // Journal binaire de systemd (/var/log/journal, /run/log/journal) : décodé.
    let journals: Vec<Key> = ["/var/log/journal", "/run/log/journal"]
        .iter()
        .filter_map(|p| ctx.find(p))
        .flat_map(|j| ctx.walk(j, 100_000))
        .filter(|&k| ctx.node(k).name.ends_with(".journal") && !ctx.node(k).is_dir)
        .collect();
    if !journals.is_empty() {
        let mut j = Section::new(
            Group::Logs,
            tr!("Journal de systemd (journald)", "systemd journal (journald)"),
            tr!("Journal binaire de systemd : messages du noyau, des services et des sessions, avec leur date (UTC), leur priorité, \
             le programme émetteur et son PID. Les enregistrements d'audit (connexions, sudo, modifications de comptes) y figurent \
             aussi quand auditd écrit dans le journal.", "systemd binary journal: kernel, service and session messages, with their date (UTC), priority, emitting program and its PID. Audit records (logins, sudo, account changes) appear there too when auditd writes to the journal."),
        );
        let mut t = Table::new(tr!("Entrées du journal", "Journal entries"), &["Date (UTC)", tr!("Priorité", "Priority"), tr!("Programme", "Program"), "PID", tr!("Unité", "Unit"), "Message", tr!("Fichier", "File")]).bulk();
        let mut total = 0usize;
        for k in &journals {
            if ctx.cancelled() {
                break;
            }
            j.source(ctx, *k);
            let Ok(b) = ctx.read(*k, 512 << 20) else { continue };
            let name = ctx.node(*k).name.clone();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::journal::read(&b, &mut |e| {
                    total += 1;
                    let msg = e.message();
                    let prio = e.get("PRIORITY");
                    let audit = e.get("_TRANSPORT") == "audit" || !e.get("_AUDIT_TYPE_NAME").is_empty();
                    let ident = e.ident();
                    // Signalé : audit, échec/erreur, ou programme sensible.
                    let notable = audit || matches!(prio, "0" | "1" | "2" | "3") || ["sshd", "sudo", "su", "systemd-logind"].contains(&ident.as_str());
                    t.push(
                        Row::new(vec![
                            when(e.time),
                            super::journal::priority(prio).to_string(),
                            ident,
                            e.get("_PID").to_string(),
                            e.get("_SYSTEMD_UNIT").to_string(),
                            clip(&msg, 2000),
                            name.clone(),
                        ])
                        .at(e.time)
                        .from(Some(*k))
                        .notable_if(notable),
                    );
                    !ctx.cancelled()
                })
            }));
            if res.is_err() {
                j.note(trf!("{name} : structure incohérente, lecture interrompue pour ce fichier.", "{name}: inconsistent structure, reading interrupted for this file."));
            }
        }
        j.fact(tr!("Entrées", "Entries"), total.to_string());
        t.sort_recent();
        j.table(t);
        out.push(j);
    }
    if let Some(t) = unix::log_listing(ctx, "/var/log", tr!("Fichiers de /var/log", "Files of /var/log")) {
        let mut l = Section::new(Group::Logs, tr!("Fichiers de journalisation", "Log files"), tr!("Tous les fichiers de /var/log, du plus récemment modifié au plus ancien. Un journal vidé ou absent peut trahir un effacement de traces.", "All files of /var/log, from the most recently modified to the oldest. An emptied or missing log may betray an erasure of traces."));
        let empty = t.rows.iter().filter(|r| r.cells[2] == crate::catalog::fmt_size(0)).count();
        if empty > 0 {
            l.fact(tr!("Fichiers vides", "Empty files"), empty.to_string());
        }
        l.table(t);
        out.push(l);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lignes_d_authentification() {
        let e = auth_event("srv sshd[812]: Accepted publickey for alice from 10.0.0.5 port 50022 ssh2: RSA SHA256:x").unwrap();
        assert_eq!((e.0, e.1.as_str()), ("connexion SSH réussie", "alice"));
        assert!(e.2.starts_with("depuis 10.0.0.5"));
        let e = auth_event("srv sshd[813]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2").unwrap();
        assert_eq!(e.1, "admin");
        let e = auth_event("srv sudo:    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt install nmap").unwrap();
        assert_eq!((e.0, e.1.as_str()), ("commande sudo", "bob"));
        assert!(e.2.contains("nmap"));
        assert!(auth_event("srv CRON[1]: pam_unix(cron:session): session opened for user root").is_none());
    }
}

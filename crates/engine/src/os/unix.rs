//! Ce que Linux et macOS ont en commun : historiques des interpréteurs de
//! commandes, clés et hôtes SSH, tables cron, journaux texte (compressés ou
//! non) et leurs dates, enregistrements utmp.

use std::io::Read;

use super::{civil, clip, le32, plausible, when, when_local, Ctx, Group, Key, Mark, Row, Section, Table};

/// Un compte et son dossier personnel.
#[derive(Clone, Debug)]
pub struct Account {
    pub name: String,
    pub uid: Option<i64>,
    pub home: Option<Key>,
}

/// Contenu d'un fichier texte, décompressé s'il se termine par .gz (au plus `cap` octets).
pub fn read_text(ctx: &Ctx, k: Key, cap: usize) -> Option<String> {
    let raw = ctx.read_part(k, 0, cap).ok()?;
    let bytes = if raw.starts_with(&[0x1F, 0x8B]) {
        let mut out = Vec::new();
        let _ = flate2::read::MultiGzDecoder::new(&raw[..]).take(cap as u64 * 4).read_to_end(&mut out);
        out
    } else {
        raw
    };
    Some(super::text(&bytes))
}

pub fn month(m: &str) -> Option<i64> {
    Some(match m.get(..3)?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    })
}

/// Date en tête d'une ligne de journal : (date, en UTC, reste de la ligne).
/// Formats : RFC 3339 (« 2021-03-04T10:11:12.123+01:00 », converti en UTC),
/// « 2021-03-04 10:11:12 » (heure locale), syslog classique
/// (« Mar  4 10:11:12 », heure locale, l'année étant déduite de `year_hint`).
pub fn line_time(line: &str, year_hint: i64, month_hint: i64) -> Option<(i64, bool, &str)> {
    let b = line.as_bytes();
    if b.len() >= 19 && b[4] == b'-' && b[7] == b'-' && (b[10] == b'T' || b[10] == b' ') && b[13] == b':' {
        let n = |a: usize, z: usize| line.get(a..z)?.parse::<i64>().ok();
        let t = civil(n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?)?;
        let mut rest = &line[19..];
        if let Some(r) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
            rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
        }
        // Décalage : Z, +01:00, +0100.
        if let Some(r) = rest.strip_prefix('Z') {
            return Some((t, true, r.trim_start()));
        }
        if rest.starts_with(['+', '-']) {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let digits: String = rest[1..].chars().take_while(|c| c.is_ascii_digit() || *c == ':').filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                let off = digits[..2].parse::<i64>().ok()? * 3600 + digits[2..4].parse::<i64>().ok()? * 60;
                let skip = 1 + rest[1..].chars().take_while(|c| c.is_ascii_digit() || *c == ':').count();
                return Some((t - sign * off, true, rest[skip..].trim_start()));
            }
        }
        return Some((t, false, rest.trim_start()));
    }
    if b.len() >= 15 && b[3] == b' ' && b[9] == b':' && b[12] == b':' {
        let m = month(&line[..3])?;
        let d: i64 = line[4..6].trim().parse().ok()?;
        let (h, mi, s): (i64, i64, i64) = (line[7..9].parse().ok()?, line[10..12].parse().ok()?, line[13..15].parse().ok()?);
        // Mois postérieur à celui du fichier : l'année précédente.
        let y = if m > month_hint { year_hint - 1 } else { year_hint };
        return Some((civil(y, m, d, h, mi, s)?, false, line[15..].trim_start()));
    }
    None
}

/// Année et mois (UTC) d'une date Unix.
pub fn year_month(t: i64) -> (i64, i64) {
    let s = crate::catalog::fmt_time_iso(t);
    (s[..4].parse().unwrap_or(1970), s[5..7].parse().unwrap_or(1))
}

const SHELL_HINTS: [&str; 22] = [
    "wget ", "curl ", "| sh", "|sh", "| bash", "nc -e", "ncat ", "base64 -d", "chmod +x /tmp", "chmod 777", "rm -rf /var/log", "history -c", "unset histfile", "shred ", "/dev/tcp/", "mkfifo", "python -c", "python3 -c", "perl -e", "crontab -", "useradd", "passwd",
];

/// Commande qui télécharge, ouvre un accès distant, efface des traces ou crée un compte.
pub fn risky_command(cmd: &str) -> bool {
    let lower = cmd.to_lowercase();
    SHELL_HINTS.iter().any(|h| lower.contains(h))
}

/// Historiques des interpréteurs de commandes de chaque compte.
pub fn histories(ctx: &Ctx, accounts: &[Account], group: Group) -> Section {
    let mut s = Section::new(
        group,
        tr!("Historiques des commandes", "Command histories"),
        tr!("Commandes tapées dans les interpréteurs (bash, zsh, fish), Python et les clients de bases de données. Bash ne date ses \
         lignes que si HISTTIMEFORMAT était réglé ; zsh les date avec l'option EXTENDED_HISTORY ; fish toujours. Les commandes \
         qui téléchargent, ouvrent un accès distant, effacent des traces ou créent des comptes sont signalées.", "Commands typed in shells (bash, zsh, fish), Python and database clients. Bash only dates its lines if HISTTIMEFORMAT was set; zsh dates them with the EXTENDED_HISTORY option; fish always. Commands that download, open remote access, erase traces or create accounts are flagged."),
    );
    let mut t = Table::new(tr!("Commandes", "Commands"), &["Date (UTC)", tr!("Utilisateur", "User"), tr!("Historique", "History"), tr!("Ligne", "Line"), tr!("Commande", "Command")]);
    for a in accounts {
        let Some(home) = a.home else { continue };
        let mut files: Vec<(Key, String)> = Vec::new();
        for f in [
            ".bash_history",
            ".zsh_history",
            ".zhistory",
            ".sh_history",
            ".ash_history",
            ".history",
            ".local/share/fish/fish_history",
            ".config/fish/fish_history",
            ".python_history",
            ".mysql_history",
            ".psql_history",
            ".sqlite_history",
            ".node_repl_history",
        ] {
            if let Some(k) = ctx.child(home, f) {
                files.push((k, f.to_string()));
            }
        }
        if let Some(dir) = ctx.child(home, ".zsh_sessions") {
            for k in ctx.children(dir) {
                if ctx.node(k).name.ends_with(".history") {
                    files.push((k, format!(".zsh_sessions/{}", ctx.node(k).name)));
                }
            }
        }
        for (k, label) in files {
            if ctx.node(k).is_dir {
                continue;
            }
            s.source(ctx, k);
            let Some(txt) = read_text(ctx, k, 32 << 20) else { continue };
            s.fact(format!("{} · {label}", a.name), trf!("{} ligne(s), modifié le {} UTC", "{} line(s), modified on {} UTC", txt.lines().count(), when(ctx.node(k).modified)));
            let mut pending_time: Option<i64> = None;
            let fish = label.ends_with("fish_history");
            let mut fish_cmd: Option<(usize, String)> = None;
            let push = |t: &mut Table, n: usize, time: Option<i64>, cmd: &str| {
                t.push(Row::new(vec![when(time), a.name.clone(), label.clone(), n.to_string(), clip(cmd, 2000)]).at(time).from(Some(k)).notable_if(risky_command(cmd)));
            };
            for (i, line) in txt.lines().enumerate() {
                if fish {
                    if let Some(c) = line.strip_prefix("- cmd: ") {
                        if let Some((n, prev)) = fish_cmd.take() {
                            push(&mut t, n, None, &prev);
                        }
                        fish_cmd = Some((i + 1, c.to_string()));
                    } else if let Some(w) = line.trim().strip_prefix("when: ") {
                        if let Some((n, c)) = fish_cmd.take() {
                            push(&mut t, n, w.trim().parse().ok().and_then(plausible), &c);
                        }
                    }
                    continue;
                }
                // Bash : « #1614850000 » sur la ligne qui précède la commande.
                if let Some(ts) = line.strip_prefix('#').and_then(|x| x.trim().parse::<i64>().ok()) {
                    pending_time = plausible(ts);
                    continue;
                }
                // Zsh étendu : « : 1614850000:0;commande ».
                if let Some(rest) = line.strip_prefix(": ") {
                    if let Some((head, cmd)) = rest.split_once(';') {
                        let ts = head.split(':').next().and_then(|x| x.trim().parse::<i64>().ok()).and_then(plausible);
                        push(&mut t, i + 1, ts, cmd);
                        continue;
                    }
                }
                if line.trim().is_empty() {
                    continue;
                }
                push(&mut t, i + 1, pending_time.take(), line);
            }
            if let Some((n, c)) = fish_cmd {
                push(&mut t, n, None, &c);
            }
        }
    }
    s.table(t);
    s
}

/// Clés autorisées, hôtes connus, clés privées et configuration du serveur SSH.
pub fn ssh(ctx: &Ctx, accounts: &[Account], etc: &str) -> Vec<Section> {
    let mut s = Section::new(
        Group::Network,
        "SSH",
        tr!("Clés publiques autorisées à se connecter à chaque compte (un accès persistant possible), machines auxquelles chaque \
         utilisateur s'est connecté (known_hosts, en clair ou hachées), clés privées présentes, et réglages du serveur SSH.", "Public keys allowed to log in to each account (a possible persistent access), machines each user connected to (known_hosts, in clear or hashed), private keys present, and SSH server settings."),
    );
    if let Some(k) = ctx.file(&format!("{etc}/ssh/sshd_config")) {
        s.source(ctx, k);
        if let Some(txt) = read_text(ctx, k, 1 << 20) {
            for line in txt.lines().map(str::trim).filter(|l| !l.starts_with('#') && !l.is_empty()) {
                let mut it = line.split_whitespace();
                let (Some(key), Some(val)) = (it.next(), it.next()) else { continue };
                if ["permitrootlogin", "passwordauthentication", "port", "listenaddress", "pubkeyauthentication", "allowusers", "permitemptypasswords"].contains(&key.to_lowercase().as_str()) {
                    s.fact(trf!("sshd : {key}", "sshd: {key}"), val.to_string());
                }
            }
        }
    }
    let mut keys = Table::new(tr!("Clés autorisées (authorized_keys)", "Authorized keys (authorized_keys)"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Compte", "Account"), "Type", tr!("Commentaire", "Comment"), "Options", tr!("Fichier", "File")]);
    let mut hosts = Table::new(tr!("Hôtes connus (known_hosts)", "Known hosts (known_hosts)"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Utilisateur", "User"), tr!("Hôte", "Host"), tr!("Type de clé", "Key type"), tr!("Ligne", "Line")]);
    let mut privs = Table::new(tr!("Clés et configuration du client", "Client keys and configuration"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Utilisateur", "User"), tr!("Fichier", "File"), tr!("Nature", "Kind")]);
    for a in accounts {
        let Some(dir) = a.home.and_then(|h| ctx.child(h, ".ssh")) else { continue };
        for k in ctx.children(dir) {
            let n = ctx.node(k);
            if n.is_dir {
                continue;
            }
            let name = n.name.clone();
            let modified = n.modified;
            if name.starts_with("authorized_keys") {
                s.source(ctx, k);
                let Some(txt) = read_text(ctx, k, 4 << 20) else { continue };
                for line in txt.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let i = parts.iter().position(|p| p.starts_with("ssh-") || p.starts_with("ecdsa-") || p.starts_with("sk-")).unwrap_or(0);
                    let opts = parts[..i].join(" ");
                    let comment = parts.get(i + 2..).map(|c| c.join(" ")).unwrap_or_default();
                    keys.push(Row::new(vec![when(modified), a.name.clone(), parts.get(i).unwrap_or(&"").to_string(), comment, opts.clone(), ctx.path(k)]).at(modified).from(Some(k)).notable_if(opts.contains("command=")));
                }
            } else if name.starts_with("known_hosts") {
                s.source(ctx, k);
                let Some(txt) = read_text(ctx, k, 8 << 20) else { continue };
                for (i, line) in txt.lines().enumerate().filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#')) {
                    let mut it = line.split_whitespace();
                    let host = it.next().unwrap_or("");
                    let shown = if host.starts_with("|1|") { tr!("(haché)", "(hashed)").to_string() } else { host.to_string() };
                    hosts.push(Row::new(vec![when(modified), a.name.clone(), shown, it.next().unwrap_or("").to_string(), (i + 1).to_string()]).at(modified).from(Some(k)));
                }
            } else if name.starts_with("id_") && !name.ends_with(".pub") {
                privs.push(Row::new(vec![when(modified), a.name.clone(), ctx.path(k), tr!("clé privée", "private key").into()]).at(modified).from(Some(k)).mark(Mark::Notable));
            } else if name == "config" {
                privs.push(Row::new(vec![when(modified), a.name.clone(), ctx.path(k), tr!("configuration du client (hôtes, identités)", "client configuration (hosts, identities)").into()]).at(modified).from(Some(k)));
            }
        }
    }
    s.table(keys);
    s.table(hosts);
    s.table(privs);
    vec![s]
}

/// Lignes actives d'une table cron.
pub fn cron_lines(txt: &str) -> Vec<String> {
    txt.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter(|l| !l.contains('=') || l.split_whitespace().count() > 5).map(str::to_string).collect()
}

/// Un enregistrement utmp, wtmp ou btmp.
#[derive(Clone, Debug)]
pub struct Utmp {
    pub kind: i32,
    pub pid: i32,
    pub line: String,
    pub user: String,
    pub host: String,
    pub time: Option<i64>,
}

/// Enregistrements d'un fichier utmp (glibc, 384 octets sur x86, 400 sur les autres architectures 64 bits).
pub fn utmp(b: &[u8]) -> Vec<Utmp> {
    let plausible_at = |size: usize| {
        (0..b.len() / size).take(16).filter(|i| {
            let r = &b[i * size..];
            let t = if size == 384 { le32(r, 340) as i64 } else { super::le64(r, 344) as i64 };
            (0..=9).contains(&(le32(r, 0) as i32)) && (plausible(t).is_some() || t == 0)
        }).count()
    };
    let size = if b.len().is_multiple_of(400) && plausible_at(400) > plausible_at(384) { 400 } else { 384 };
    let mut out = Vec::new();
    for r in b.chunks_exact(size).take(5_000_000) {
        let kind = le32(r, 0) as i32;
        if !(1..=9).contains(&kind) {
            continue;
        }
        let t = if size == 384 { le32(r, 340) as i64 } else { super::le64(r, 344) as i64 };
        out.push(Utmp { kind, pid: le32(r, 4) as i32, line: super::ansiz(&r[8..40]), user: super::ansiz(&r[44..76]), host: super::ansiz(&r[76..332]), time: plausible(t) });
    }
    out
}

pub fn utmp_kind(k: i32) -> &'static str {
    match k {
        1 => tr!("changement de niveau d'exécution", "run level change"),
        2 => tr!("démarrage du système", "system boot"),
        3 => tr!("heure changée (nouvelle)", "time changed (new)"),
        4 => tr!("heure changée (ancienne)", "time changed (old)"),
        5 => tr!("processus d'initialisation", "init process"),
        6 => tr!("invite de connexion", "login prompt"),
        7 => tr!("ouverture de session", "session opening"),
        8 => tr!("fin de session", "session end"),
        9 => tr!("comptabilité", "accounting"),
        _ => "",
    }
}

/// Table des connexions : wtmp (sessions, démarrages), btmp (échecs), utmp (sessions ouvertes à l'acquisition).
pub fn logins(ctx: &Ctx, dirs: &[&str]) -> Option<Table> {
    let mut t = Table::new(tr!("Connexions (wtmp, btmp, utmp)", "Logins (wtmp, btmp, utmp)"), &["Date (UTC)", tr!("Événement", "Event"), tr!("Utilisateur", "User"), "Terminal", tr!("Hôte distant", "Remote host"), "PID", tr!("Fichier", "File")]);
    for dir in dirs {
        for k in ctx.list(dir) {
            let name = ctx.node(k).name.clone();
            let failed = name.starts_with("btmp");
            if !(name.starts_with("wtmp") || failed || name == "utmp" || name == "utmpx") || ctx.node(k).is_dir || name.ends_with(".gz") {
                continue;
            }
            let Ok(b) = ctx.read(k, 512 << 20) else { continue };
            for u in utmp(&b) {
                if matches!(u.kind, 5 | 6) {
                    continue;
                }
                let what = if failed { tr!("échec de connexion", "login failure") } else { utmp_kind(u.kind) };
                let user = if u.kind == 2 && u.user.is_empty() { "reboot".to_string() } else { u.user.clone() };
                t.push(
                    Row::new(vec![when(u.time), what.into(), user, u.line.clone(), u.host.clone(), u.pid.to_string(), ctx.path(k)])
                        .at(u.time)
                        .from(Some(k))
                        .mark(if failed { Mark::Notable } else { Mark::None })
                        .notable_if(u.kind == 7 && !u.host.is_empty() && !u.host.starts_with(':')),
                );
            }
        }
    }
    t.sort_recent();
    (!t.is_empty()).then_some(t)
}

/// Fichier de corbeille XDG (.trashinfo) : (chemin d'origine, date de suppression, locale).
pub fn trashinfo(txt: &str) -> (String, Option<i64>) {
    let mut path = String::new();
    let mut date = None;
    for l in txt.lines() {
        if let Some(p) = l.strip_prefix("Path=") {
            path = percent_decode(p);
        } else if let Some(d) = l.strip_prefix("DeletionDate=") {
            date = line_time(d, 2000, 12).map(|x| x.0);
        }
    }
    (path, date)
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fichiers d'un dossier de journaux, triés : (date de modification, taille, chemin).
pub fn log_listing(ctx: &Ctx, dir: &str, title: &str) -> Option<Table> {
    let base = ctx.find(dir)?;
    let mut t = Table::new(title, &[tr!("Modifié (UTC)", "Modified (UTC)"), tr!("Fichier", "File"), tr!("Taille", "Size"), tr!("Créé (UTC)", "Created (UTC)")]);
    for k in ctx.walk(base, 20_000) {
        let n = ctx.node(k);
        t.push(Row::new(vec![when(n.modified), ctx.path(k), crate::catalog::fmt_size(ctx.size(k)), when(n.created)]).at(n.modified).from(Some(k)).mark(if ctx.is_deleted(k) { Mark::Deleted } else { Mark::None }));
    }
    t.sort_recent();
    Some(t)
}

/// Date en heure locale ou UTC, selon la ligne.
pub fn when_maybe_local(t: Option<i64>, utc: bool) -> String {
    if utc {
        when(t)
    } else {
        when_local(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_de_journaux() {
        let (t, utc, rest) = line_time("2021-03-04T10:11:12.123456+01:00 host sshd[1]: x", 2000, 1).unwrap();
        assert!(utc);
        assert_eq!(when(Some(t)), "2021-03-04 09:11:12");
        assert_eq!(rest, "host sshd[1]: x");
        let (t, utc, rest) = line_time("Dec 31 23:59:01 host cron[2]: y", 2022, 1).unwrap();
        assert!(!utc);
        assert_eq!(when(Some(t)), "2021-12-31 23:59:01");
        assert_eq!(rest, "host cron[2]: y");
        assert_eq!(line_time("2021-03-04 10:11:12 install x", 0, 0).map(|x| (x.1, x.2)), Some((false, "install x")));
    }

    #[test]
    fn divers() {
        assert_eq!(percent_decode("/home/a/Mes%20documents/%C3%A9t%C3%A9.txt"), "/home/a/Mes documents/été.txt");
        assert_eq!(trashinfo("[Trash Info]\nPath=/home/a/x%20y\nDeletionDate=2021-03-04T10:11:12\n").0, "/home/a/x y");
        assert_eq!(cron_lines("# c\nSHELL=/bin/sh\n*/5 * * * * root /x.sh\n"), vec!["*/5 * * * * root /x.sh".to_string()]);
    }
}

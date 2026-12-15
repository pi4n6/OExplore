//! Journaux d'événements (Windows\System32\winevt\Logs\*.evtx) : bilan de
//! chaque journal, puis les événements qui comptent pour un examen
//! (sessions, comptes, démarrages et arrêts, services, journaux effacés,
//! Bureau à distance, PowerShell, Windows Defender, tâches planifiées…).

use super::super::evtx::{self, Event};
use super::super::{clip, suspicious_path, when, Ctx, Group, Key, Mark, Row, Section, Table};
use super::Win;
use crate::catalog::fmt_size;

/// Tableaux d'événements, dans l'ordre d'affichage.
fn tables() -> [&'static str; 12] {
    [
    tr!("Sessions (ouvertures, échecs, Bureau à distance)", "Sessions (logons, failures, Remote Desktop)"),
    tr!("Comptes et groupes", "Accounts and groups"),
    tr!("Démarrages et arrêts", "Startups and shutdowns"),
    tr!("Services installés ou modifiés", "Services installed or modified"),
    tr!("Journaux effacés et horloge modifiée", "Logs cleared and clock changed"),
    tr!("Processus créés", "Processes created"),
    "PowerShell",
    "Windows Defender",
    tr!("Tâches planifiées", "Scheduled tasks"),
    tr!("Réseau et transferts", "Network and transfers"),
    tr!("Applications (installations, plantages)", "Applications (installations, crashes)"),
    tr!("Périphériques", "Devices"),
]
}

/// (journal, source attendue (sous-chaîne, vide : toutes), identifiant, tableau, libellé)
fn specs() -> Vec<(&'static str, &'static str, u32, usize, &'static str)> {
    vec![
    ("security", "", 4624, 0, tr!("ouverture de session", "session opening")),
    ("security", "", 4625, 0, tr!("échec d'ouverture de session", "logon failure")),
    ("security", "", 4634, 0, tr!("fermeture de session", "logoff")),
    ("security", "", 4647, 0, tr!("déconnexion demandée par l'utilisateur", "logoff requested by the user")),
    ("security", "", 4648, 0, tr!("connexion avec des identifiants explicites", "logon with explicit credentials")),
    ("security", "", 4778, 0, tr!("session reconnectée (Bureau à distance)", "session reconnected (Remote Desktop)")),
    ("security", "", 4779, 0, tr!("session déconnectée (Bureau à distance)", "session disconnected (Remote Desktop)")),
    ("security", "", 4720, 1, tr!("compte créé", "account created")),
    ("security", "", 4722, 1, tr!("compte activé", "account enabled")),
    ("security", "", 4723, 1, tr!("changement de mot de passe", "password change")),
    ("security", "", 4724, 1, tr!("mot de passe réinitialisé", "password reset")),
    ("security", "", 4725, 1, tr!("compte désactivé", "account disabled")),
    ("security", "", 4726, 1, tr!("compte supprimé", "account deleted")),
    ("security", "", 4738, 1, tr!("compte modifié", "account changed")),
    ("security", "", 4740, 1, tr!("compte verrouillé", "account locked out")),
    ("security", "", 4767, 1, tr!("compte déverrouillé", "account unlocked")),
    ("security", "", 4781, 1, tr!("compte renommé", "account renamed")),
    ("security", "", 4728, 1, tr!("membre ajouté à un groupe global", "member added to a global group")),
    ("security", "", 4732, 1, tr!("membre ajouté à un groupe local", "member added to a local group")),
    ("security", "", 4756, 1, tr!("membre ajouté à un groupe universel", "member added to a universal group")),
    ("security", "", 4729, 1, tr!("membre retiré d'un groupe global", "member removed from a global group")),
    ("security", "", 4733, 1, tr!("membre retiré d'un groupe local", "member removed from a local group")),
    ("security", "", 4608, 2, tr!("démarrage de Windows", "Windows startup")),
    ("security", "", 1100, 2, tr!("arrêt du service des journaux", "event log service stopped")),
    ("system", "eventlog", 6005, 2, tr!("démarrage du service des journaux (démarrage du système)", "event log service started (system startup)")),
    ("system", "eventlog", 6006, 2, tr!("arrêt du service des journaux (arrêt du système)", "event log service stopped (system shutdown)")),
    ("system", "eventlog", 6008, 2, tr!("arrêt inattendu", "unexpected shutdown")),
    ("system", "user32", 1074, 2, tr!("arrêt ou redémarrage demandé", "shutdown or restart requested")),
    ("system", "kernel-general", 12, 2, tr!("démarrage du noyau", "kernel startup")),
    ("system", "kernel-general", 13, 2, tr!("arrêt du noyau", "kernel shutdown")),
    ("system", "kernel-power", 41, 2, tr!("redémarrage sans arrêt propre", "restart without clean shutdown")),
    ("system", "service control manager", 7045, 3, tr!("service installé", "service installed")),
    ("system", "service control manager", 7040, 3, tr!("type de démarrage d'un service modifié", "service start type changed")),
    ("security", "", 4697, 3, tr!("service installé", "service installed")),
    ("security", "", 1102, 4, tr!("journal de sécurité effacé", "security log cleared")),
    ("system", "eventlog", 104, 4, tr!("journal effacé", "log cleared")),
    ("security", "", 4616, 4, tr!("heure du système modifiée", "system time changed")),
    ("system", "kernel-general", 1, 4, tr!("heure du système modifiée", "system time changed")),
    ("security", "", 4688, 5, tr!("processus créé", "process created")),
    ("microsoft-windows-sysmon%4operational", "", 1, 5, tr!("processus créé (Sysmon)", "process created (Sysmon)")),
    ("microsoft-windows-powershell%4operational", "", 4104, 6, tr!("bloc de script exécuté", "script block executed")),
    ("windows powershell", "", 400, 6, tr!("moteur PowerShell démarré", "PowerShell engine started")),
    ("microsoft-windows-windows defender%4operational", "", 1116, 7, tr!("menace détectée", "threat detected")),
    ("microsoft-windows-windows defender%4operational", "", 1117, 7, tr!("action contre une menace", "action against a threat")),
    ("microsoft-windows-windows defender%4operational", "", 5001, 7, tr!("protection en temps réel désactivée", "real-time protection disabled")),
    ("microsoft-windows-windows defender%4operational", "", 5007, 7, tr!("configuration modifiée", "configuration changed")),
    ("security", "", 4698, 8, tr!("tâche planifiée créée", "scheduled task created")),
    ("security", "", 4699, 8, tr!("tâche planifiée supprimée", "scheduled task deleted")),
    ("security", "", 4700, 8, tr!("tâche planifiée activée", "scheduled task enabled")),
    ("security", "", 4701, 8, tr!("tâche planifiée désactivée", "scheduled task disabled")),
    ("security", "", 4702, 8, tr!("tâche planifiée modifiée", "scheduled task updated")),
    ("microsoft-windows-taskscheduler%4operational", "", 106, 8, tr!("tâche planifiée enregistrée", "scheduled task registered")),
    ("microsoft-windows-taskscheduler%4operational", "", 141, 8, tr!("tâche planifiée supprimée", "scheduled task deleted")),
    ("microsoft-windows-terminalservices-localsessionmanager%4operational", "", 21, 0, tr!("session ouverte (Bureau à distance ou console)", "session opened (Remote Desktop or console)")),
    ("microsoft-windows-terminalservices-localsessionmanager%4operational", "", 22, 0, tr!("interpréteur de session démarré", "session shell started")),
    ("microsoft-windows-terminalservices-localsessionmanager%4operational", "", 23, 0, tr!("session fermée", "session closed")),
    ("microsoft-windows-terminalservices-localsessionmanager%4operational", "", 24, 0, tr!("session déconnectée", "session disconnected")),
    ("microsoft-windows-terminalservices-localsessionmanager%4operational", "", 25, 0, tr!("session reconnectée", "session reconnected")),
    ("microsoft-windows-terminalservices-remoteconnectionmanager%4operational", "", 1149, 0, tr!("authentification réussie (Bureau à distance)", "successful authentication (Remote Desktop)")),
    ("microsoft-windows-bits-client%4operational", "", 59, 9, tr!("transfert BITS démarré", "BITS transfer started")),
    ("microsoft-windows-bits-client%4operational", "", 60, 9, tr!("transfert BITS terminé", "BITS transfer completed")),
    ("microsoft-windows-wlan-autoconfig%4operational", "", 8001, 9, tr!("connecté à un réseau Wi-Fi", "connected to a Wi-Fi network")),
    ("microsoft-windows-wlan-autoconfig%4operational", "", 8003, 9, tr!("déconnecté d'un réseau Wi-Fi", "disconnected from a Wi-Fi network")),
    ("microsoft-windows-sysmon%4operational", "", 3, 9, tr!("connexion réseau (Sysmon)", "network connection (Sysmon)")),
    ("microsoft-windows-sysmon%4operational", "", 22, 9, tr!("requête DNS (Sysmon)", "DNS query (Sysmon)")),
    ("application", "application error", 1000, 10, tr!("plantage d'une application", "application crash")),
    ("application", "msiinstaller", 1033, 10, tr!("installation d'un produit", "product installation")),
    ("application", "msiinstaller", 1034, 10, tr!("désinstallation d'un produit", "product uninstallation")),
    ("application", "msiinstaller", 11707, 10, tr!("installation réussie", "installation succeeded")),
    ("application", "msiinstaller", 11724, 10, tr!("suppression réussie", "removal succeeded")),
    ("microsoft-windows-partition%4diagnostic", "", 1006, 11, tr!("support branché ou retiré", "medium plugged or removed")),
    ("microsoft-windows-driverframeworks-usermode%4operational", "", 2003, 11, tr!("périphérique connecté", "device connected")),
    ("microsoft-windows-driverframeworks-usermode%4operational", "", 2100, 11, tr!("périphérique (pilote en mode utilisateur)", "device (user-mode driver)")),
]
}

fn logon_type(t: &str) -> String {
    let l = match t {
        "0" => tr!("système", "system"),
        "2" => "interactive",
        "3" => tr!("réseau", "network"),
        "4" => tr!("tâche planifiée", "scheduled task"),
        "5" => "service",
        "7" => tr!("déverrouillage", "unlock"),
        "8" => tr!("réseau (texte clair)", "network (clear text)"),
        "9" => tr!("nouvelles informations d'identification", "new credentials"),
        "10" => tr!("Bureau à distance", "Remote Desktop"),
        "11" => "interactive (cache)",
        "12" => tr!("Bureau à distance (cache)", "Remote Desktop (cached)"),
        "13" => tr!("déverrouillage (cache)", "unlock (cached)"),
        _ => return format!("type {t}"),
    };
    format!("{l} ({t})")
}

fn failure(code: &str) -> &'static str {
    match code.to_lowercase().as_str() {
        "0xc000006a" => tr!("mot de passe faux", "wrong password"),
        "0xc0000064" => tr!("compte inexistant", "nonexistent account"),
        "0xc0000234" => tr!("compte verrouillé", "account locked out"),
        "0xc0000072" => tr!("compte désactivé", "account disabled"),
        "0xc000006f" => tr!("hors des heures autorisées", "outside allowed hours"),
        "0xc0000070" => tr!("poste non autorisé", "workstation not allowed"),
        "0xc0000193" => tr!("compte expiré", "account expired"),
        "0xc0000071" => tr!("mot de passe expiré", "password expired"),
        "0xc0000133" => tr!("horloges désynchronisées", "clocks out of sync"),
        "0xc0000224" => tr!("mot de passe à changer", "password must be changed"),
        "0xc000015b" => tr!("type de session non accordé", "logon type not granted"),
        "0xc000006d" => tr!("nom ou mot de passe faux", "wrong name or password"),
        _ => "",
    }
}

fn join(parts: &[(&str, &str)]) -> String {
    parts.iter().filter(|(_, v)| !v.is_empty() && *v != "-").map(|(k, v)| if k.is_empty() { v.to_string() } else { format!("{k} {v}") }).collect::<Vec<_>>().join(", ")
}

fn account(dom: &str, name: &str) -> String {
    match (dom, name) {
        (_, "" | "-") => String::new(),
        ("" | "-", n) => n.to_string(),
        (d, n) => format!("{d}\\{n}"),
    }
}

/// Compte machine ou de service, sans intérêt pour les sessions.
fn service_account(e: &Event) -> bool {
    let sid = e.get("TargetUserSid");
    let name = e.get("TargetUserName");
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") || name.ends_with('$') || name.starts_with("DWM-") || name.starts_with("UMFD-") || name == "ANONYMOUS LOGON" && e.event_id != 4625
}

const POWERSHELL_HINTS: [&str; 10] = ["downloadstring", "downloadfile", "frombase64string", "-enc", "invoke-expression", "iex ", "net.webclient", "invoke-mimikatz", "bypass", "hidden"];

/// (utilisateur, détails, à signaler)
fn describe(e: &Event, w: &Win) -> (String, String, bool) {
    let g = |k: &str| e.get(k);
    let subject = account(g("SubjectDomainName"), g("SubjectUserName"));
    let target = account(g("TargetDomainName"), g("TargetUserName"));
    match e.event_id {
        4624 | 4634 | 4647 => {
            let ip = g("IpAddress");
            let remote = !matches!(ip, "" | "-" | "::1" | "127.0.0.1");
            let lt = g("LogonType");
            let d = join(&[("", &logon_type(lt)), (tr!("depuis", "from"), ip), (tr!("poste", "workstation"), g("WorkstationName")), (tr!("processus", "process"), g("ProcessName")), (tr!("authentification", "authentication"), g("AuthenticationPackageName")), ("session", g("TargetLogonId"))]);
            (target, d, lt == "10" || (lt == "3" && remote && e.event_id == 4624))
        }
        4625 => {
            let code = if g("SubStatus").is_empty() || g("SubStatus") == "0x0" { g("Status") } else { g("SubStatus") };
            let reason = failure(code);
            let d = join(&[("", &logon_type(g("LogonType"))), (tr!("motif", "reason"), if reason.is_empty() { code } else { reason }), (tr!("depuis", "from"), g("IpAddress")), (tr!("poste", "workstation"), g("WorkstationName")), (tr!("processus", "process"), g("ProcessName"))]);
            (target, d, true)
        }
        4648 => (subject, join(&[(tr!("vers le compte", "to account"), &target), (tr!("serveur", "server"), g("TargetServerName")), (tr!("depuis", "from"), g("IpAddress")), (tr!("processus", "process"), g("ProcessName"))]), true),
        4778 | 4779 => (account(g("AccountDomain"), g("AccountName")), join(&[("client", g("ClientName")), (tr!("adresse", "address"), g("ClientAddress")), ("session", g("SessionName"))]), true),
        4720 | 4722 | 4723 | 4724 | 4725 | 4726 | 4738 | 4740 | 4767 => (target, join(&[("par", &subject), ("SID", g("TargetSid"))]), matches!(e.event_id, 4720 | 4724 | 4726)),
        4781 => (subject, join(&[(tr!("ancien nom", "old name"), g("OldTargetUserName")), (tr!("nouveau nom", "new name"), g("NewTargetUserName"))]), true),
        4728 | 4732 | 4756 | 4729 | 4733 => {
            let member = if g("MemberName").is_empty() || g("MemberName") == "-" { w.who(g("MemberSid")) } else { g("MemberName").to_string() };
            let group = account(g("TargetDomainName"), g("TargetUserName"));
            let admin = group.to_lowercase().contains("admin");
            (member, join(&[(tr!("groupe", "group"), &group), ("par", &subject)]), admin && matches!(e.event_id, 4728 | 4732 | 4756))
        }
        1102 => (subject, tr!("journal de sécurité effacé", "security log cleared").into(), true),
        104 => (g("SubjectUserName").to_string(), join(&[("journal", g("Channel"))]), true),
        4616 => (subject, join(&[(tr!("avant", "before"), g("PreviousTime")), (tr!("après", "after"), g("NewTime")), (tr!("processus", "process"), g("ProcessName"))]), !g("ProcessName").to_lowercase().contains("svchost") && !g("ProcessName").to_lowercase().contains("vmtoolsd")),
        4688 => {
            let cmd = if g("CommandLine").is_empty() { g("NewProcessName") } else { g("CommandLine") };
            (subject, join(&[("", &clip(cmd, 600)), ("parent", g("ParentProcessName"))]), suspicious_path(cmd))
        }
        4697 | 7045 => {
            let path = if g("ImagePath").is_empty() { g("ServiceFileName") } else { g("ImagePath") };
            let user = if subject.is_empty() { w.who(&e.user_sid) } else { subject };
            (user, join(&[("service", g("ServiceName")), (tr!("exécutable", "executable"), path), (tr!("démarrage", "start"), if g("StartType").is_empty() { g("ServiceStartType") } else { g("StartType") }), (tr!("compte", "account"), if g("AccountName").is_empty() { g("ServiceAccount") } else { g("AccountName") })]), suspicious_path(path) || path.to_lowercase().contains("powershell") || path.to_lowercase().contains("cmd.exe"))
        }
        7040 => (w.who(&e.user_sid), join(&[("service", g("param1")), (tr!("de", "of"), g("param2")), ("à", g("param3"))]), false),
        4698..=4702 => (subject, join(&[(tr!("tâche", "task"), g("TaskName"))]), e.event_id == 4698),
        6005 | 6006 => (String::new(), String::new(), false),
        6008 => (String::new(), join(&[(tr!("arrêt précédent à", "previous shutdown at"), &e.data.iter().take(2).map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(" "))]), true),
        1074 => (g("param7").to_string(), join(&[(tr!("processus", "process"), g("param1")), (tr!("motif", "reason"), g("param3")), ("type", g("param5")), (tr!("commentaire", "comment"), g("param6"))]), false),
        12 if e.provider.contains("Kernel-General") => (String::new(), join(&[(tr!("démarré à", "started at"), g("StartTime"))]), false),
        13 if e.provider.contains("Kernel-General") => (String::new(), join(&[(tr!("arrêté à", "stopped at"), g("StopTime"))]), false),
        1 if e.provider.contains("Kernel-General") => (w.who(&e.user_sid), join(&[(tr!("avant", "before"), g("OldTime")), (tr!("après", "after"), g("NewTime")), (tr!("motif", "reason"), g("Reason"))]), false),
        41 if e.provider.contains("Kernel-Power") => (String::new(), join(&[(tr!("code d'arrêt", "stop code"), g("BugcheckCode")), (tr!("bouton d'alimentation", "power button"), g("PowerButtonTimestamp"))]), true),
        1000 if e.provider.contains("Application Error") => {
            let v: Vec<&str> = e.data.iter().map(|(_, v)| v.as_str()).collect();
            let all = v.join(", ");
            let parts: Vec<&str> = all.split(", ").collect();
            (w.who(&e.user_sid), join(&[("application", parts.first().copied().unwrap_or("")), ("module", parts.get(3).copied().unwrap_or("")), ("code", parts.get(6).copied().unwrap_or(""))]), false)
        }
        _ if e.provider.contains("TerminalServices-LocalSessionManager") => (g("User").to_string(), join(&[(tr!("adresse", "address"), g("Address")), ("session", g("SessionID"))]), !matches!(g("Address"), "" | "LOCAL")),
        1149 => (account(g("Param2"), g("Param1")), join(&[(tr!("depuis", "from"), g("Param3"))]), true),
        4104 => {
            let text = g("ScriptBlockText");
            let lower = text.to_lowercase();
            (w.who(&e.user_sid), join(&[("", &clip(&text.replace(['\r', '\n'], " "), 500)), ("fichier", g("Path"))]), POWERSHELL_HINTS.iter().any(|h| lower.contains(h)))
        }
        400 => {
            let all: String = e.data.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>().join("\n");
            let host = all.lines().find_map(|l| l.trim().strip_prefix("HostApplication=")).unwrap_or("");
            let lower = host.to_lowercase();
            (String::new(), clip(host, 500), POWERSHELL_HINTS.iter().any(|h| lower.contains(h)))
        }
        1116 | 1117 => (g("Detection User").to_string(), join(&[(tr!("menace", "threat"), g("Threat Name")), (tr!("gravité", "severity"), g("Severity Name")), (tr!("chemin", "path"), g("Path")), ("action", g("Action Name"))]), true),
        5001 => (String::new(), tr!("protection en temps réel désactivée", "real-time protection disabled").into(), true),
        5007 => (String::new(), join(&[(tr!("ancienne valeur", "old value"), g("Old Value")), (tr!("nouvelle valeur", "new value"), g("New Value"))]), g("New Value").to_lowercase().contains("exclusions")),
        106 | 141 => (g("UserContext").to_string() + g("UserName"), join(&[(tr!("tâche", "task"), g("TaskName"))]), e.event_id == 106),
        59 | 60 => (w.who(&e.user_sid), join(&[(tr!("tâche", "task"), g("name")), (tr!("adresse", "address"), g("url")), ("octets", g("bytesTransferred"))]), false),
        8001 | 8003 => (String::new(), join(&[(tr!("réseau", "network"), g("SSID")), ("interface", g("InterfaceDescription")), (tr!("authentification", "authentication"), g("AuthenticationAlgorithm")), (tr!("motif", "reason"), g("Reason"))]), false),
        1 if e.provider.contains("Sysmon") => (g("User").to_string(), join(&[("", &clip(g("CommandLine"), 600)), ("parent", g("ParentImage")), (tr!("empreintes", "hashes"), g("Hashes"))]), suspicious_path(g("CommandLine"))),
        3 if e.provider.contains("Sysmon") => (g("User").to_string(), join(&[(tr!("programme", "program"), g("Image")), (tr!("vers", "to"), &format!("{}:{}", g("DestinationIp"), g("DestinationPort"))), (tr!("hôte", "host"), g("DestinationHostname"))]), suspicious_path(g("Image"))),
        22 if e.provider.contains("Sysmon") => (g("User").to_string(), join(&[(tr!("nom", "name"), g("QueryName")), (tr!("programme", "program"), g("Image"))]), false),
        1006 if e.provider.contains("Partition") => (String::new(), join(&[(tr!("fabricant", "manufacturer"), g("Manufacturer")), (tr!("modèle", "model"), g("Model")), (tr!("n° de série", "serial no."), g("SerialNumber")), (tr!("capacité", "capacity"), g("Capacity"))]), true),
        _ => {
            let d: Vec<String> = e.data.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| trf!("{k} : {}", "{k}: {}", clip(v, 200))).collect();
            (w.who(&e.user_sid), clip(&d.join(tr!(" ; ", "; ")), 800), false)
        }
    }
}

/// Le nom de fichier du journal, sans extension, en minuscules (« microsoft-windows-sysmon%4operational »).
fn log_name(name: &str) -> String {
    name.to_lowercase().trim_end_matches(".evtx").to_string()
}

pub(super) fn evtx(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let logs: Vec<Key> = ctx.list("/Windows/System32/winevt/Logs").into_iter().filter(|&k| ctx.node(k).name.to_lowercase().ends_with(".evtx") && !ctx.node(k).is_dir).collect();
    let evt_logs: Vec<Key> = ["/Windows/System32/config", "/WINNT/system32/config"]
        .iter()
        .flat_map(|d| ctx.list(d))
        .filter(|&k| ctx.node(k).name.to_lowercase().ends_with(".evt") && !ctx.node(k).is_dir)
        .collect();
    events_of(ctx, w, logs, evt_logs)
}

/// Les journaux donnés : EVTX (Vista et suivants) et .evt (2000, XP, 2003).
pub(super) fn events_of(ctx: &Ctx, w: &Win, logs: Vec<Key>, evt_logs: Vec<Key>) -> Vec<Section> {
    if logs.is_empty() && evt_logs.is_empty() {
        return Vec::new();
    }
    let mut s = Section::new(
        Group::Logs,
        tr!("Journaux d'événements", "Event logs"),
        tr!("Bilan de chaque journal (nombre d'événements, période couverte), puis les événements qui comptent pour un examen, \
         rangés par thème. Seuls ces identifiants d'événements sont repris ; les journaux complets restent à ouvrir avec un \
         outil dédié. Les ouvertures de session des comptes système et machine sont écartées. Un journal effacé, un arrêt \
         inattendu, une connexion à distance ou un service installé hors des dossiers habituels sont signalés.", "Summary of each log (number of events, period covered), then the events that matter for an examination, grouped by theme. Only these event identifiers are included; the complete logs remain to be opened with a dedicated tool. Logons of system and machine accounts are set aside. A cleared log, an unexpected shutdown, a remote connection or a service installed outside the usual folders are flagged."),
    );
    let mut summary = Table::new(tr!("Journaux présents", "Logs present"), &[tr!("Dernier événement (UTC)", "Last event (UTC)"), tr!("Journal", "Log"), tr!("Événements", "Events"), tr!("Premier événement (UTC)", "First event (UTC)"), tr!("Taille", "Size"), tr!("État", "Status")]);
    let mut tables: Vec<Table> = tables().iter().map(|t| Table::new(*t, &["Date (UTC)", "ID", tr!("Événement", "Event"), tr!("Utilisateur", "User"), tr!("Détails", "Details"), tr!("Ordinateur", "Computer"), tr!("Journal", "Log"), tr!("Enregistrement", "Record")])).collect();
    for &k in &logs {
        if ctx.cancelled() {
            break;
        }
        let name = ctx.node(k).name.clone();
        let ln = log_name(&name);
        let all_specs = specs();
        let specs: Vec<_> = all_specs.iter().filter(|s| s.0 == ln).collect();
        let src = ctx.source(k);
        let mut kept = 0usize;
        let res = if specs.is_empty() {
            evtx::stats(&src, ctx.cancel)
        } else {
            s.source(ctx, k);
            evtx::read(&src, ctx.cancel, &mut |e| {
                let Some(spec) = specs.iter().find(|s| s.2 == e.event_id && (s.1.is_empty() || e.provider.to_lowercase().contains(s.1))) else { return true };
                if matches!(e.event_id, 4624 | 4634 | 4647) && service_account(&e) {
                    return true;
                }
                // Synchronisation périodique de l'horloge : même heure avant et après.
                if e.event_id == 1 && e.get("OldTime") == e.get("NewTime") {
                    return true;
                }
                let (user, details, notable) = describe(&e, w);
                kept += 1;
                tables[spec.3].push(
                    Row::new(vec![when(e.time), e.event_id.to_string(), spec.4.to_string(), user, details, e.computer.clone(), name.clone(), e.record_id.to_string()])
                        .at(e.time)
                        .from(Some(k))
                        .mark(if notable { Mark::Notable } else { Mark::None }),
                );
                true
            })
        };
        match res {
            Ok(st) => {
                let mut state = Vec::new();
                if st.dirty {
                    state.push(tr!("sale", "dirty").to_string());
                }
                if st.full {
                    state.push(tr!("plein", "full").to_string());
                }
                if st.bad_chunks > 0 {
                    state.push(trf!("{} bloc(s) abîmé(s)", "{} damaged chunk(s)", st.bad_chunks));
                }
                if st.bad_records > 0 {
                    state.push(trf!("{} événement(s) illisible(s)", "{} unreadable event(s)", st.bad_records));
                }
                if kept > 0 {
                    state.push(trf!("{kept} événement(s) repris", "{kept} event(s) included"));
                }
                if st.records == 0 {
                    continue;
                }
                summary.push(
                    Row::new(vec![when(st.last), name.clone(), st.records.to_string(), when(st.first), fmt_size(ctx.size(k)), state.join(", ")]).at(st.last).from(Some(k)),
                );
            }
            // Un journal carvé est souvent incomplet : son défaut n'est pas signalé.
            Err(e) if e != tr!("interrompu", "interrupted") && ctx.node(k).status != crate::catalog::Status::Carved => s.note(trf!("{name} : {e}", "{name}: {e}")),
            Err(_) => {}
        }
    }
    // Journaux de Windows 2000/XP/2003 (.evt), dans le même rapport.
    let mut generic = Table::new(tr!("Événements (.evt, Windows 2000/XP/2003)", "Events (.evt, Windows 2000/XP/2003)"), &["Date (UTC)", "ID", "Type", "Source", tr!("Détails", "Details"), tr!("Ordinateur", "Computer"), tr!("Journal", "Log"), tr!("Enregistrement", "Record")]);
    for k in &evt_logs {
        if ctx.cancelled() {
            break;
        }
        let name = ctx.node(*k).name.clone();
        let Ok(b) = ctx.read(*k, 256 << 20) else { continue };
        if !super::super::evt::is_evt(&b) {
            continue;
        }
        s.source(ctx, *k);
        let recs = super::super::evt::read(&b);
        let (mut first, mut last) = (None, None);
        for r in &recs {
            first = first.min(r.time).or(r.time);
            last = last.max(r.time);
            let id = r.event_id;
            let details = clip(&r.strings.iter().filter(|s| !s.trim().is_empty()).take(8).cloned().collect::<Vec<_>>().join(" · "), 800);
            let user = if r.user_sid.is_empty() { String::new() } else { w.who(&r.user_sid) };
            if let Some((ti, label, notable)) = evt_spec(id) {
                tables[ti].push(
                    Row::new(vec![when(r.time), id.to_string(), label.into(), user, details.clone(), r.computer.clone(), name.clone(), r.number.to_string()])
                        .at(r.time)
                        .from(Some(*k))
                        .mark(if notable { Mark::Notable } else { Mark::None }),
                );
            }
            generic.push(
                Row::new(vec![when(r.time), id.to_string(), super::super::evt::type_label(r.event_type).into(), r.source.clone(), details, r.computer.clone(), name.clone(), r.number.to_string()])
                    .at(r.time)
                    .from(Some(*k))
                    .mark(if r.event_type == 16 { Mark::Notable } else { Mark::None }),
            );
        }
        if !recs.is_empty() {
            summary.push(Row::new(vec![when(last), name.clone(), recs.len().to_string(), when(first), fmt_size(ctx.size(*k)), super::super::evt::log_label(&name).to_string()]).at(last).from(Some(*k)));
        }
    }
    summary.sort_recent();
    s.fact(tr!("Journaux", "Logs"), (logs.len() + evt_logs.len()).to_string());
    s.table(summary);
    for mut t in tables {
        t.sort_recent();
        s.table(t);
    }
    generic.sort_recent();
    s.table(generic);
    vec![s]
}

/// Correspondance des identifiants d'événements de Windows 2000/XP/2003 avec
/// les tableaux thématiques : (indice, libellé, à signaler).
fn evt_spec(id: u16) -> Option<(usize, &'static str, bool)> {
    Some(match id {
        528 => (0, tr!("ouverture de session", "session opening"), false),
        540 => (0, tr!("ouverture de session réseau", "network logon"), false),
        538 => (0, tr!("fermeture de session", "logoff"), false),
        551 => (0, tr!("déconnexion demandée par l'utilisateur", "logoff requested by the user"), false),
        529..=537 | 539 => (0, tr!("échec d'ouverture de session", "logon failure"), true),
        682 => (0, tr!("session reconnectée (Bureau à distance)", "session reconnected (Remote Desktop)"), true),
        683 => (0, tr!("session déconnectée (Bureau à distance)", "session disconnected (Remote Desktop)"), false),
        624 => (1, tr!("compte créé", "account created"), true),
        626 => (1, tr!("compte activé", "account enabled"), false),
        628 => (1, tr!("mot de passe réinitialisé", "password reset"), true),
        629 => (1, tr!("compte désactivé", "account disabled"), false),
        630 => (1, tr!("compte supprimé", "account deleted"), true),
        642 => (1, tr!("compte modifié", "account changed"), false),
        632 | 636 | 660 => (1, tr!("membre ajouté à un groupe", "member added to a group"), true),
        633 | 637 | 661 => (1, tr!("membre retiré d'un groupe", "member removed from a group"), false),
        512 => (2, tr!("démarrage de Windows", "Windows startup"), false),
        513 => (2, tr!("arrêt de Windows", "Windows shutdown"), false),
        6005 => (2, tr!("démarrage du service des journaux (démarrage du système)", "event log service started (system startup)"), false),
        6006 => (2, tr!("arrêt du service des journaux (arrêt du système)", "event log service stopped (system shutdown)"), false),
        6008 => (2, tr!("arrêt inattendu", "unexpected shutdown"), true),
        6009 => (2, tr!("version de Windows au démarrage", "Windows version at startup"), false),
        601 => (3, tr!("service installé", "service installed"), true),
        517 => (4, tr!("journal d'audit effacé", "audit log cleared"), true),
        520 | 577 => (4, tr!("heure du système modifiée", "system time changed"), false),
        592 => (5, tr!("processus créé", "process created"), false),
        _ => return None,
    })
}

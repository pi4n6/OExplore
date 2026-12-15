//! Analyse d'une installation de Windows.
//!
//! Les ruches du registre sont lues une fois (SYSTEM, SOFTWARE, SAM, puis
//! NTUSER.DAT et UsrClass.dat de chaque profil), journaux de transactions
//! rejoués en mémoire si elles sont sales ; chaque artefact est ensuite tiré
//! dans sa propre étape (voir `super::step`).

mod events;
mod exec;
mod files;
mod net;
mod traces;

use std::collections::HashMap;

use super::regf::{Hive, RegKey};
use super::winhash;
use super::{filetime, step, when, Ctx, Group, Key, Mark, Report, Row, Section, Table};

/// Une ruche chargée, et le fichier d'où elle vient.
pub(super) struct Loaded {
    pub hive: Hive,
    pub key: Key,
}

pub(super) struct User {
    /// Nom du dossier de profil (« bob »).
    pub name: String,
    pub sid: Option<String>,
    /// Dossier du profil sur le volume.
    pub home: Option<Key>,
    pub ntuser: Option<Loaded>,
    pub usrclass: Option<Loaded>,
}

pub(super) struct Win {
    pub sys: Option<Loaded>,
    pub soft: Option<Loaded>,
    pub sam: Option<Loaded>,
    /// Jeu de contrôle courant (« ControlSet001 »).
    pub cs: String,
    pub users: Vec<User>,
    /// SID → nom de compte.
    pub sids: HashMap<String, String>,
    /// Volume système.
    pub volume: u16,
}

impl Win {
    pub fn system(&self, path: &str) -> Option<RegKey<'_>> {
        self.sys.as_ref()?.hive.open(&format!("{}\\{path}", self.cs))
    }
    pub fn software(&self, path: &str) -> Option<RegKey<'_>> {
        self.soft.as_ref()?.hive.open(path)
    }
    /// Nom d'un SID : compte local, profil, ou SID bien connu.
    pub fn who(&self, sid: &str) -> String {
        if let Some(n) = self.sids.get(sid) {
            return n.clone();
        }
        super::well_known_sid(sid).map(str::to_string).unwrap_or_else(|| sid.to_string())
    }
}

/// Lit une ruche et ses journaux de transactions voisins.
pub(super) fn load_hive(ctx: &Ctx, k: Key) -> Result<Loaded, String> {
    let data = ctx.read(k, 1 << 30)?;
    let name = ctx.node(k).name.to_lowercase();
    let mut logs = Vec::new();
    let parent = (k.0, ctx.node(k).parent);
    for c in ctx.children(parent) {
        let n = ctx.node(c).name.to_lowercase();
        if (n == format!("{name}.log1") || n == format!("{name}.log2")) && !ctx.node(c).is_dir {
            if let Ok(b) = ctx.read(c, 512 << 20) {
                logs.push(b);
            }
        }
    }
    let hive = Hive::parse(data, &logs).map_err(|e| trf!("{} : {e}", "{}: {e}", ctx.shown(k)))?;
    Ok(Loaded { hive, key: k })
}

fn try_hive(ctx: &Ctx, path: &str) -> Option<Loaded> {
    let k = ctx.file(path)?;
    match load_hive(ctx, k) {
        Ok(l) => Some(l),
        Err(e) => {
            ctx.note(e);
            None
        }
    }
}

/// Noms de dossiers de profil qui ne sont pas des utilisateurs.
pub(super) fn not_a_user(name: &str) -> bool {
    matches!(name.to_lowercase().as_str(), "public" | "default" | "default user" | "all users" | "localservice" | "networkservice" | "defaultapppool")
}

fn load(ctx: &Ctx) -> Win {
    let volume = ctx.vols[0] as u16;
    let sys = try_hive(ctx, "/Windows/System32/config/SYSTEM");
    let soft = try_hive(ctx, "/Windows/System32/config/SOFTWARE");
    let sam = try_hive(ctx, "/Windows/System32/config/SAM");
    let cs = sys
        .as_ref()
        .and_then(|s| s.hive.open("Select"))
        .and_then(|k| k.u32("Current"))
        .map(|n| format!("ControlSet{n:03}"))
        .unwrap_or_else(|| "ControlSet001".into());
    let mut w = Win { sys, soft, sam, cs, users: Vec::new(), sids: HashMap::new(), volume };
    // Profils : ProfileList d'abord, puis les dossiers de /Users et de /Documents and Settings.
    let mut profiles: Vec<(String, Option<String>)> = Vec::new();
    let mut sids = Vec::new();
    if let Some(pl) = w.software("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
        for k in pl.subkeys() {
            let sid = k.name();
            if let Some(p) = k.str("ProfileImagePath") {
                let vp = super::win_to_vol(&super::expand_env(&p, None));
                let name = vp.rsplit('/').next().unwrap_or("").to_string();
                sids.push((sid.clone(), name));
                if sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-") {
                    profiles.push((vp, Some(sid)));
                }
            }
        }
    }
    w.sids.extend(sids);
    for base in ["/Users", "/Documents and Settings"] {
        for k in ctx.list(base) {
            let n = ctx.node(k);
            if n.is_dir && !not_a_user(&n.name) && ctx.child(k, "NTUSER.DAT").is_some() {
                let vp = format!("{base}/{}", n.name);
                if !profiles.iter().any(|(p, _)| p.eq_ignore_ascii_case(&vp)) {
                    profiles.push((vp, None));
                }
            }
        }
    }
    for (vp, sid) in profiles {
        let home = ctx.find(&vp).filter(|&k| ctx.node(k).is_dir);
        let name = vp.rsplit('/').next().unwrap_or("").to_string();
        let ntuser = home.and_then(|h| ctx.child(h, "NTUSER.DAT")).and_then(|k| match load_hive(ctx, k) {
            Ok(l) => Some(l),
            Err(e) => {
                ctx.note(e);
                None
            }
        });
        let usrclass = home
            .and_then(|h| ctx.child(h, "AppData/Local/Microsoft/Windows/UsrClass.dat").or_else(|| ctx.child(h, "Local Settings/Application Data/Microsoft/Windows/UsrClass.dat")))
            .and_then(|k| load_hive(ctx, k).ok());
        w.users.push(User { name, sid, home, ntuser, usrclass });
    }
    // Comptes locaux : RID → nom, et SID complet quand le préfixe de la machine est connu.
    if let Some(names) = w.sam.as_ref().and_then(|s| s.hive.open("SAM\\Domains\\Account\\Users\\Names")) {
        let prefix = machine_sid(&w);
        for k in names.subkeys() {
            if let (Some(p), Some(v)) = (&prefix, k.value("")) {
                w.sids.entry(format!("{p}-{}", v.vtype)).or_insert_with(|| k.name());
            }
        }
    }
    w
}

/// SID de la machine (« S-1-5-21-a-b-c ») : fin de la valeur V du domaine de comptes de SAM.
fn machine_sid(w: &Win) -> Option<String> {
    let v = w.sam.as_ref()?.hive.open("SAM\\Domains\\Account")?.bin("V")?;
    let tail = v.get(v.len().checked_sub(24)?..)?;
    super::sid(tail).filter(|s| s.starts_with("S-1-5-21-"))
}

pub(super) fn analyze(ctx: &Ctx, report: &mut Report, progress: &(dyn Fn(&str, u64, u64) + Sync)) {
    let steps: u64 = 12;
    progress(tr!("Lecture des ruches du registre", "Reading the registry hives"), 0, steps);
    let w = load(ctx);
    report.title = title(&w);
    let mut n = 0u64;
    let mut next = |label: &str| {
        n += 1;
        progress(label, n, steps);
    };
    next(tr!("Système et comptes", "System and accounts"));
    step(ctx, report, tr!("Système", "System"), |c| system(c, &w));
    step(ctx, report, tr!("Comptes", "Accounts"), |c| accounts(c, &w));
    next("Prefetch");
    step(ctx, report, "Prefetch", |c| exec::prefetch(c, &w));
    next(tr!("Exécution de programmes (registre)", "Program execution (registry)"));
    step(ctx, report, "UserAssist", |c| exec::userassist(c, &w));
    step(ctx, report, "BAM", |c| exec::bam(c, &w));
    step(ctx, report, "ShimCache", |c| exec::shimcache(c, &w));
    step(ctx, report, "Amcache", exec::amcache);
    next("SRUM");
    step(ctx, report, "SRUM", |c| exec::srum(c, &w));
    step(ctx, report, "Timeline", |c| exec::timeline(c, &w));
    step(ctx, report, "PowerShell", |c| traces::powershell(c, &w));
    next(tr!("ShellBags, raccourcis et listes récentes", "ShellBags, shortcuts and recent lists"));
    step(ctx, report, "ShellBags", |c| files::shellbags(c, &w));
    step(ctx, report, tr!("Raccourcis LNK", "LNK shortcuts"), |c| files::lnk_files(c, &w));
    step(ctx, report, "Jump Lists", |c| files::jumplists(c, &w));
    step(ctx, report, tr!("Listes récentes", "Recent lists"), |c| files::mru(c, &w));
    step(ctx, report, "Zone.Identifier", |c| traces::zone_identifiers(c, &w));
    next(tr!("Corbeille", "Trash"));
    step(ctx, report, tr!("Corbeille", "Trash"), |c| files::recycle(c, &w));
    next("$LogFile");
    step(ctx, report, "$LogFile", |c| files::logfile(c, &w));
    next("Journal USN ($J)");
    step(ctx, report, "$J", |c| files::usn(c, &w));
    next(tr!("Réseau et périphériques", "Network and devices"));
    step(ctx, report, tr!("Réseau", "Network"), |c| net::network(c, &w));
    step(ctx, report, tr!("Périphériques", "Devices"), |c| net::devices(c, &w));
    next(tr!("Persistance", "Persistence"));
    step(ctx, report, tr!("Persistance", "Persistence"), |c| net::persistence(c, &w));
    step(ctx, report, tr!("Tâches planifiées", "Scheduled tasks"), |c| net::tasks(c, &w));
    next(tr!("Journaux d'événements", "Event logs"));
    step(ctx, report, tr!("Journaux d'événements", "Event logs"), |c| events::evtx(c, &w));
    next(tr!("Terminé", "Finished"));
}

/// Sans système reconnu (`super::sans`) : les artefacts de Windows qui ne
/// demandent pas les ruches du système, cherchés dans tout le volume. Les
/// profils trouvés n'importe où (dossier qui porte NTUSER.DAT ou AppData)
/// donnent leur registre (UserAssist, ShellBags, listes récentes) et leur
/// historique de PowerShell ; les raccourcis, listes de raccourcis, Prefetch
/// et journaux d'événements sont lus où qu'ils soient ; chaque volume NTFS
/// donne sa corbeille, son `$LogFile` et son journal USN.
pub(super) fn sans_installation(ctx: &Ctx, report: &mut Report, f: &super::sans::Trouves, next: &mut dyn FnMut(&str)) {
    let w = loose(ctx, &f.profils);
    // Où les fichiers ont été cherchés, dit dans chaque section qui en vient.
    let partout = |report: &mut Report, from: usize| {
        for s in &mut report.sections[from..] {
            s.about.push_str(tr!(" Aucun système n'étant reconnu, ces fichiers sont cherchés dans tout le volume, à toute profondeur, et pas seulement à leur emplacement habituel.", " No system being recognized, these files are searched for throughout the volume, at any depth, and not only in their usual location."));
        }
    };
    next(tr!("Windows : profils des utilisateurs, registre et PowerShell", "Windows: user profiles, registry and PowerShell"));
    let from = report.sections.len();
    // Sans ruche d'utilisateur lue, ces sections ne diraient que « 0 ».
    if w.users.iter().any(|u| u.ntuser.is_some() || u.usrclass.is_some()) {
        step(ctx, report, "UserAssist", |c| exec::userassist(c, &w));
        step(ctx, report, "ShellBags", |c| files::shellbags(c, &w));
        step(ctx, report, tr!("Listes récentes", "Recent lists"), |c| files::mru(c, &w));
    }
    step(ctx, report, "PowerShell", |c| traces::powershell(c, &w));
    next(tr!("Windows : Prefetch, raccourcis, listes de raccourcis, marques de provenance", "Windows: Prefetch, shortcuts, shortcut lists, provenance marks"));
    if !f.prefetch.is_empty() {
        step(ctx, report, "Prefetch", |c| exec::prefetch_of(c, f.prefetch.clone()));
    }
    if !f.lnk.is_empty() {
        step(ctx, report, tr!("Raccourcis LNK", "LNK shortcuts"), |c| files::lnk_section(c, f.lnk.clone()));
    }
    if !f.jump_auto.is_empty() || !f.jump_custom.is_empty() {
        step(ctx, report, "Jump Lists", |c| files::jumplist_section(c, f.jump_auto.clone(), f.jump_custom.clone()));
    }
    step(ctx, report, "Zone.Identifier", |c| traces::zone_identifiers(c, &w));
    if !f.evtx.is_empty() || !f.evt.is_empty() {
        step(ctx, report, tr!("Journaux d'événements", "Event logs"), |c| events::events_of(c, &w, f.evtx.clone(), f.evt.clone()));
    }
    partout(report, from);
    next(tr!("Windows : corbeille et journaux NTFS ($LogFile, $J)", "Windows: recycle bin and NTFS journals ($LogFile, $J)"));
    step(ctx, report, tr!("Corbeille", "Trash"), |c| files::recycle(c, &w));
    for &v in &ctx.vols {
        let vol = ctx.vol((v as u16, 0));
        if vol.fs != crate::volume::FsKind::Ntfs {
            continue;
        }
        let suffix = if ctx.vols.len() > 1 { format!(" — {}", vol.place()) } else { String::new() };
        step(ctx, report, "$LogFile", |c| files::logfile_on(c, v as u16, &suffix));
        step(ctx, report, "$J", |c| files::usn_on(c, v as u16, &suffix));
    }
}

/// Un Windows sans ruches du système : les seuls profils donnés.
fn loose(ctx: &Ctx, profils: &[(String, Key)]) -> Win {
    let mut w = Win { sys: None, soft: None, sam: None, cs: "ControlSet001".into(), users: Vec::new(), sids: HashMap::new(), volume: ctx.vols[0] as u16 };
    for (name, home) in profils {
        let ntuser = ctx.child(*home, "NTUSER.DAT").filter(|&k| !ctx.node(k).is_dir).and_then(|k| match load_hive(ctx, k) {
            Ok(l) => Some(l),
            Err(e) => {
                ctx.note(e);
                None
            }
        });
        let usrclass = ctx
            .child(*home, "AppData/Local/Microsoft/Windows/UsrClass.dat")
            .or_else(|| ctx.child(*home, "Local Settings/Application Data/Microsoft/Windows/UsrClass.dat"))
            .and_then(|k| load_hive(ctx, k).ok());
        w.users.push(User { name: name.clone(), sid: None, home: Some(*home), ntuser, usrclass });
    }
    w
}

fn title(w: &Win) -> String {
    let Some(cv) = w.software("Microsoft\\Windows NT\\CurrentVersion") else { return "Windows".into() };
    let mut product = cv.str("ProductName").unwrap_or_else(|| "Windows".into());
    let build = cv.str("CurrentBuild").or_else(|| cv.str("CurrentBuildNumber")).unwrap_or_default();
    // Windows 11 garde « Windows 10 » dans ProductName : c'est le numéro de build qui tranche.
    if build.parse::<u32>().is_ok_and(|b| b >= 22_000) {
        product = product.replace("Windows 10", "Windows 11");
    }
    let display = cv.str("DisplayVersion").or_else(|| cv.str("ReleaseId")).or_else(|| cv.str("CSDVersion")).unwrap_or_default();
    let ubr = cv.u32("UBR").map(|u| format!(".{u}")).unwrap_or_default();
    let mut t = product;
    if !display.is_empty() {
        t.push_str(&format!(" {display}"));
    }
    if !build.is_empty() {
        t.push_str(&format!(" (build {build}{ubr})"));
    }
    t
}

fn hive_row(ctx: &Ctx, label: &str, l: &Loaded) -> Row {
    let h = &l.hive;
    let state = match (&h.recovery, h.dirty) {
        (Some(r), _) => r.clone(),
        (None, true) => tr!("sale", "dirty").into(),
        (None, false) => tr!("propre", "clean").into(),
    };
    Row::new(vec![
        label.into(),
        ctx.shown(l.key),
        when(h.last_written),
        state,
        if h.bad_checksum { tr!("fausse", "wrong").into() } else { tr!("juste", "correct").into() },
        h.embedded_name.clone(),
    ])
    .at(h.last_written)
    .from(Some(l.key))
    .notable_if(h.dirty)
}

fn tz_offset(minutes: i64) -> String {
    let m = -minutes;
    format!("UTC{}{:02}:{:02}", if m < 0 { '-' } else { '+' }, m.abs() / 60, m.abs() % 60)
}

fn system(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::System,
        tr!("Identification du système", "System identification"),
        tr!("Version de Windows, nom de l'ordinateur, fuseau horaire et dates d'installation, d'après les ruches SOFTWARE et SYSTEM. \
         Le fuseau horaire sert à lire les dates enregistrées en heure locale (profils réseau, setupapi, tâches planifiées).", "Windows version, computer name, time zone and installation dates, from the SOFTWARE and SYSTEM hives. The time zone is used to read dates recorded in local time (network profiles, setupapi, scheduled tasks)."),
    );
    s.primary_key(w.soft.as_ref().map(|l| l.key));
    if let Some(cv) = w.software("Microsoft\\Windows NT\\CurrentVersion") {
        s.fact(tr!("Système", "System"), title(w));
        s.fact(tr!("Édition", "Edition"), cv.str("EditionID").unwrap_or_default());
        s.fact(tr!("Version du noyau", "Kernel version"), cv.str("CurrentVersion").unwrap_or_default());
        if let Some(t) = cv.u32("InstallDate").filter(|&t| t > 0) {
            s.fact("Installation (InstallDate)", format!("{} UTC", crate::catalog::fmt_time_iso(t as i64)));
        }
        if let Some(t) = cv.u64("InstallTime").and_then(filetime) {
            s.fact("Installation (InstallTime)", format!("{} UTC", crate::catalog::fmt_time_iso(t)));
        }
        s.fact(tr!("Propriétaire enregistré", "Registered owner"), cv.str("RegisteredOwner").unwrap_or_default());
        s.fact(tr!("Organisation enregistrée", "Registered organization"), cv.str("RegisteredOrganization").unwrap_or_default());
        s.fact(tr!("Identifiant de produit", "Product ID"), cv.str("ProductId").unwrap_or_default());
        s.fact(tr!("Dossier système", "System folder"), cv.str("SystemRoot").unwrap_or_default());
    }
    s.primary_key(w.sys.as_ref().map(|l| l.key));
    if let Some(k) = w.system("Control\\ComputerName\\ComputerName") {
        s.fact(tr!("Nom de l'ordinateur", "Computer name"), k.str("ComputerName").unwrap_or_default());
    }
    if let Some(k) = w.system("Services\\Tcpip\\Parameters") {
        s.fact(tr!("Nom d'hôte", "Host name"), k.str("Hostname").unwrap_or_default());
        s.fact(tr!("Domaine", "Domain"), k.str("Domain").or_else(|| k.str("NV Domain")).unwrap_or_default());
    }
    if let Some(k) = w.system("Control\\TimeZoneInformation") {
        let name = k.str("TimeZoneKeyName").or_else(|| k.str("StandardName")).unwrap_or_default();
        let bias = k.u32("Bias").map(|b| b as i32 as i64);
        let active = k.u32("ActiveTimeBias").map(|b| b as i32 as i64);
        let mut tz = name;
        if let Some(b) = bias {
            tz.push_str(&format!(" — {}", tz_offset(b)));
        }
        if let (Some(a), Some(b)) = (active, bias) {
            if a != b {
                tz.push_str(&trf!(", {} au dernier arrêt (heure d'été)", ", {} at last shutdown (daylight saving time)", tz_offset(a)));
            }
        }
        s.fact(tr!("Fuseau horaire", "Time zone"), tz);
        if k.u32("RealTimeIsUniversal") == Some(1) {
            s.fact(tr!("Horloge matérielle", "Hardware clock"), tr!("en UTC (RealTimeIsUniversal)", "in UTC (RealTimeIsUniversal)"));
        }
    }
    if let Some(t) = w.system("Control\\Windows").and_then(|k| k.bin("ShutdownTime")).filter(|b| b.len() >= 8).and_then(|b| filetime(super::le64(&b, 0))) {
        s.fact(tr!("Dernier arrêt enregistré", "Last recorded shutdown"), format!("{} UTC", crate::catalog::fmt_time_iso(t)));
    }
    if let Some(a) = w.system("Control\\Session Manager\\Environment").and_then(|k| k.str("PROCESSOR_ARCHITECTURE")) {
        s.fact("Architecture", a);
    }
    if let Some(v) = w.system("Control\\FileSystem").and_then(|k| k.u32("NtfsDisableLastAccessUpdate")) {
        let off = v & 1 == 1;
        s.fact(tr!("Dates d'accès NTFS", "NTFS access dates"), if off { trf!("non mises à jour ({v:#x}) : les dates d'accès ne prouvent rien", "not updated ({v:#x}): access dates prove nothing") } else { trf!("mises à jour ({v:#x})", "updated ({v:#x})") });
    }
    if let Some(v) = w.system("Control\\Session Manager\\Memory Management\\PrefetchParameters").and_then(|k| k.u32("EnablePrefetcher")) {
        s.fact("Prefetch", match v {
            0 => tr!("désactivé (0)", "disabled (0)").to_string(),
            1 => tr!("applications seulement (1)", "applications only (1)").into(),
            2 => tr!("démarrage seulement (2)", "boot only (2)").into(),
            3 => tr!("applications et démarrage (3)", "applications and boot (3)").into(),
            v => v.to_string(),
        });
    }
    s.fact(tr!("Jeu de contrôle courant", "Current control set"), w.cs.clone());
    // État des ruches lues.
    let mut hives = Table::new(tr!("Ruches du registre lues", "Registry hives read"), &[tr!("Ruche", "Hive"), tr!("Emplacement", "Location"), tr!("Dernière écriture (UTC)", "Last write (UTC)"), tr!("État", "Status"), tr!("Somme de contrôle", "Checksum"), tr!("Nom enregistré", "Recorded name")]);
    for (label, l) in [("SYSTEM", &w.sys), ("SOFTWARE", &w.soft), ("SAM", &w.sam)] {
        if let Some(l) = l {
            hives.push(hive_row(ctx, label, l));
            s.source(ctx, l.key);
        }
    }
    for u in &w.users {
        for (label, l) in [("NTUSER.DAT", &u.ntuser), ("UsrClass.dat", &u.usrclass)] {
            if let Some(l) = l {
                let who = match &u.sid {
                    Some(sid) => format!("{label} ({}, {sid})", u.name),
                    None => format!("{label} ({})", u.name),
                };
                hives.push(hive_row(ctx, &who, l));
                s.source(ctx, l.key);
            }
        }
    }
    if hives.rows.iter().any(|r| r.mark == Mark::Notable) {
        s.note(tr!("Une ruche sale non réparée peut ne pas montrer les dernières modifications du registre.", "An unrepaired dirty hive may not show the latest registry changes."));
    }
    s.table(hives);
    // Mises à niveau de Windows (SYSTEM\Setup\Source OS…).
    let mut up = Table::new(tr!("Mises à niveau de Windows", "Windows upgrades"), &[tr!("Mise à niveau (UTC)", "Upgrade (UTC)"), tr!("Version précédente", "Previous version"), "Build", tr!("Installée le (UTC)", "Installed on (UTC)"), tr!("Clé", "Key")]);
    if let Some(setup) = w.sys.as_ref().and_then(|l| l.hive.open("Setup")) {
        for k in setup.subkeys().into_iter().filter(|k| k.name().starts_with("Source OS")) {
            let installed = k.u32("InstallDate").filter(|&t| t > 0).map(|t| t as i64);
            up.push(
                Row::new(vec![
                    when(k.last_written()),
                    format!("{} {}", k.str("ProductName").unwrap_or_default(), k.str("DisplayVersion").or_else(|| k.str("ReleaseId")).unwrap_or_default()),
                    k.str("CurrentBuild").unwrap_or_default(),
                    when(installed),
                    k.name(),
                ])
                .at(k.last_written()),
            );
        }
    }
    up.sort_recent();
    s.table(up);
    let mut out = vec![s];
    // Programmes installés.
    let mut p = Section::new(
        Group::System,
        tr!("Programmes installés", "Installed programs"),
        tr!("Entrées de désinstallation du registre (SOFTWARE, partie 32 bits comprise, et NTUSER.DAT de chaque utilisateur). \
         La date d'installation est celle que le programme déclare ; la dernière écriture de la clé la complète.", "Uninstall entries of the registry (SOFTWARE, 32-bit part included, and each user's NTUSER.DAT). The installation date is the one the program declares; the last write of the key completes it."),
    );
    let mut t = Table::new(tr!("Programmes installés", "Installed programs"), &[tr!("Installé le", "Installed on"), tr!("Nom", "Name"), "Version", tr!("Éditeur", "Publisher"), tr!("Emplacement", "Location"), tr!("Portée", "Scope"), tr!("Clé modifiée (UTC)", "Key modified (UTC)")]);
    let mut add = |k: RegKey, scope: &str| {
        for e in k.subkeys() {
            let Some(name) = e.str("DisplayName") else { continue };
            let date = e.str("InstallDate").unwrap_or_default();
            let parsed = (date.len() == 8).then(|| super::civil(date[..4].parse().ok()?, date[4..6].parse().ok()?, date[6..8].parse().ok()?, 0, 0, 0)).flatten();
            t.push(
                Row::new(vec![
                    if parsed.is_some() { format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..8]) } else { date },
                    name,
                    e.str("DisplayVersion").unwrap_or_default(),
                    e.str("Publisher").unwrap_or_default(),
                    e.str("InstallLocation").unwrap_or_default(),
                    scope.to_string(),
                    when(e.last_written()),
                ])
                .at(parsed.or(e.last_written())),
            );
        }
    };
    for path in ["Microsoft\\Windows\\CurrentVersion\\Uninstall", "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"] {
        if let Some(k) = w.software(path) {
            add(k, if path.starts_with("WOW") { tr!("machine (32 bits)", "machine (32-bit)") } else { "machine" });
        }
    }
    for u in &w.users {
        if let Some(k) = u.ntuser.as_ref().and_then(|l| l.hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall")) {
            add(k, &trf!("utilisateur {}", "user {}", u.name));
        }
    }
    t.sort_recent();
    p.table(t);
    if let Some(l) = &w.soft {
        p.source(ctx, l.key);
    }
    out.push(p);
    out
}

fn sam_string(v: &[u8], entry: usize) -> String {
    let (off, len) = (super::le32(v, entry) as usize, super::le32(v, entry + 4) as usize);
    v.get(0xCC + off..0xCC + off + len).map(super::utf16z).unwrap_or_default()
}

fn alias_name(rid: u32) -> String {
    match rid {
        544 => tr!("Administrateurs", "Administrators").into(),
        545 => tr!("Utilisateurs", "Users").into(),
        546 => tr!("Invités", "Guests").into(),
        547 => tr!("Utilisateurs avec pouvoir", "Power Users").into(),
        551 => tr!("Opérateurs de sauvegarde", "Backup Operators").into(),
        555 => tr!("Utilisateurs du Bureau à distance", "Remote Desktop Users").into(),
        562 => tr!("Utilisateurs du modèle COM distribué", "Distributed COM Users").into(),
        578 => tr!("Administrateurs Hyper-V", "Hyper-V Administrators").into(),
        580 => tr!("Utilisateurs de gestion à distance", "Remote Management Users").into(),
        r => format!("alias {r}"),
    }
}

fn accounts(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Users,
        tr!("Comptes et profils", "Accounts and profiles"),
        tr!("Comptes locaux de la base SAM (dernière connexion, changement de mot de passe, nombre de connexions et d'échecs, état), \
         empreintes NT (et LM) des mots de passe déchiffrées avec la clé de démarrage de la ruche SYSTEM — comme samdump2 ou \
         RegRipper, pour documenter ce que la preuve contient ; elles ne sont pas cassées —, groupes locaux, et profils présents \
         sur le disque (ProfileList). Les comptes de domaine n'apparaissent que par leur profil.", "Local accounts of the SAM database (last login, password change, number of logins and failures, state), NT (and LM) password hashes decrypted with the boot key of the SYSTEM hive — like samdump2 or RegRipper, to document what the evidence contains; they are not cracked —, local groups, and profiles present on the disk (ProfileList). Domain accounts only appear through their profile."),
    );
    // Empreintes des mots de passe : RID → (NT, LM), déchiffrées une fois.
    let hashes: HashMap<u32, winhash::Hashes> = match (&w.sam, &w.sys) {
        (Some(sam), Some(sys)) => winhash::sam_hashes(&sam.hive, &sys.hive, &w.cs).map(|v| v.into_iter().collect()).unwrap_or_default(),
        _ => HashMap::new(),
    };
    let mut groups: HashMap<u32, Vec<String>> = HashMap::new();
    if let Some(sam) = &w.sam {
        s.source(ctx, sam.key);
        // Appartenance aux groupes locaux : Builtin\Aliases\Members\<SID du domaine>\<RID>.
        if let Some(m) = sam.hive.open("SAM\\Domains\\Builtin\\Aliases\\Members") {
            for dom in m.subkeys() {
                for r in dom.subkeys() {
                    let Ok(rid) = u32::from_str_radix(&r.name(), 16) else { continue };
                    let d = r.value("").map(|v| v.data()).unwrap_or_default();
                    let mut list: Vec<String> = d.chunks_exact(4).map(|c| alias_name(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect();
                    list.dedup();
                    groups.entry(rid).or_default().extend(list);
                }
            }
        }
        let mut t = Table::new(
            tr!("Comptes locaux (SAM)", "Local accounts (SAM)"),
            &[tr!("Compte", "Account"), "RID", tr!("Nom complet", "Full name"), tr!("Commentaire", "Comment"), tr!("Dernière connexion (UTC)", "Last connection (UTC)"), tr!("Mot de passe changé (UTC)", "Password changed (UTC)"), tr!("Dernier échec (UTC)", "Last failure (UTC)"), tr!("Connexions", "Logins"), tr!("Échecs", "Failures"), tr!("État", "Status"), tr!("Empreinte NT", "NT hash"), tr!("Empreinte LM", "LM hash"), tr!("Groupes", "Groups"), tr!("Compte Microsoft", "Microsoft account"), tr!("Créé (UTC, clé Names)", "Created (UTC, Names key)")],
        );
        let users = sam.hive.open("SAM\\Domains\\Account\\Users");
        if let (Some(users), Some(names)) = (users, sam.hive.open("SAM\\Domains\\Account\\Users\\Names")) {
            for nk in names.subkeys() {
                let Some(rid) = nk.value("").map(|v| v.vtype) else { continue };
                let Some(uk) = users.subkey(&format!("{rid:08X}")) else { continue };
                let f = uk.bin("F").unwrap_or_default();
                let v = uk.bin("V").unwrap_or_default();
                let ft = |o: usize| (f.len() >= o + 8).then(|| filetime(super::le64(&f, o))).flatten();
                let acb = super::le16(&f, 0x38);
                let mut state = Vec::new();
                if acb & 0x0001 != 0 {
                    state.push(tr!("désactivé", "disabled"));
                }
                if acb & 0x0004 != 0 {
                    state.push(tr!("mot de passe non exigé", "password not required"));
                }
                if acb & 0x0200 != 0 {
                    state.push(tr!("mot de passe sans expiration", "password never expires"));
                }
                if acb & 0x0400 != 0 {
                    state.push(tr!("verrouillé", "locked"));
                }
                let last = ft(0x08);
                let expires = super::le64(&f, 0x20);
                if expires != 0 && expires != 0x7FFF_FFFF_FFFF_FFFF {
                    state.push(tr!("date d'expiration fixée", "expiration date set"));
                }
                let h = hashes.get(&rid);
                let nt = h.and_then(|h| h.nt.clone()).unwrap_or_default();
                // Empreinte LM : vide par défaut (Windows ne la stocke plus depuis Vista).
                let lm = h.and_then(|h| h.lm.clone()).filter(|l| l != winhash::BLANK_LM).unwrap_or_default();
                t.push(
                    Row::new(vec![
                        nk.name(),
                        rid.to_string(),
                        sam_string(&v, 0x18),
                        sam_string(&v, 0x24),
                        when(last),
                        when(ft(0x18)),
                        when(ft(0x28)),
                        super::le16(&f, 0x42).to_string(),
                        super::le16(&f, 0x40).to_string(),
                        if state.is_empty() { tr!("actif", "active").into() } else { state.join(", ") },
                        nt,
                        lm,
                        groups.get(&rid).map(|g| g.join(", ")).unwrap_or_default(),
                        uk.str("InternetUserName").unwrap_or_default(),
                        when(nk.last_written()),
                    ])
                    .at(last)
                    .from(Some(sam.key))
                    .notable_if(groups.get(&rid).is_some_and(|g| g.iter().any(|x| x == tr!("Administrateurs", "Administrators"))) && acb & 1 == 0),
                );
            }
        }
        s.table(t);
    }
    let mut p = Table::new(tr!("Profils (ProfileList)", "Profiles (ProfileList)"), &[tr!("Utilisateur", "User"), "SID", tr!("Chemin du profil", "Profile path"), tr!("Dernier chargement (UTC)", "Last load (UTC)"), tr!("Dernier déchargement (UTC)", "Last unload (UTC)"), tr!("Clé modifiée (UTC)", "Key modified (UTC)"), tr!("Dossier présent", "Folder present")]);
    if let Some(pl) = w.software("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
        for k in pl.subkeys() {
            let sid = k.name();
            let path = k.str("ProfileImagePath").unwrap_or_default();
            let hl = |hi: &str, lo: &str| match (k.u32(hi), k.u32(lo)) {
                (Some(h), Some(l)) => filetime((h as u64) << 32 | l as u64),
                _ => None,
            };
            let load = hl("LocalProfileLoadTimeHigh", "LocalProfileLoadTimeLow");
            let present = ctx.find(&super::win_to_vol(&super::expand_env(&path, None))).is_some();
            p.push(
                Row::new(vec![
                    w.who(&sid),
                    sid.clone(),
                    path,
                    when(load),
                    when(hl("LocalProfileUnloadTimeHigh", "LocalProfileUnloadTimeLow")),
                    when(k.last_written()),
                    if present { tr!("oui", "yes").into() } else { tr!("non", "no").into() },
                ])
                .at(load.or(k.last_written()))
                .mark(if present { Mark::None } else { Mark::Deleted }),
            );
        }
    }
    p.sort_recent();
    s.table(p);
    vec![s]
}

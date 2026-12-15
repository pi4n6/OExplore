//! Réseau, périphériques, persistance et tâches planifiées.

use super::super::regf::RegKey;
use super::super::{clip, expand_env, filetime, le64, lnk, suspicious_path, systemtime, text, utf16z, when, when_local, Ctx, Group, Mark, Row, Section, Table};
use super::Win;

fn first_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let start = from + i;
        let after = &xml[start + open.len()..];
        // « <name> » et non « <nameX> ».
        if after.starts_with('>') || after.starts_with(' ') {
            let gt = after.find('>')?;
            if after[..gt].ends_with('/') {
                return Some("");
            }
            let body = &after[gt + 1..];
            let end = body.find(&format!("</{tag}>"))?;
            return Some(body[..end].trim());
        }
        from = start + open.len();
    }
    None
}

fn unxml(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

pub(super) fn network(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Network,
        tr!("Réseau", "Network"),
        tr!("Cartes et adresses IP (dernier bail DHCP compris), réseaux auxquels le poste s'est connecté (profils réseau, avec \
         l'adresse MAC de la passerelle), profils Wi-Fi, partages offerts, lecteurs réseau, et connexions Bureau à distance \
         sortantes. Les dates des profils réseau sont en heure locale du poste.", "Adapters and IP addresses (last DHCP lease included), networks the computer connected to (network profiles, with the MAC address of the gateway), Wi-Fi profiles, shares offered, network drives, and outgoing Remote Desktop connections. Network profile dates are in the computer's local time."),
    );
    // Cartes : description par GUID.
    let mut cards = std::collections::HashMap::new();
    if let Some(nc) = w.software("Microsoft\\Windows NT\\CurrentVersion\\NetworkCards") {
        for k in nc.subkeys() {
            if let (Some(g), Some(d)) = (k.str("ServiceName"), k.str("Description")) {
                cards.insert(g.to_uppercase(), d);
            }
        }
    }
    let mut ifs = Table::new("Interfaces", &[tr!("Bail obtenu (UTC)", "Lease obtained (UTC)"), tr!("Carte", "Adapter"), "DHCP", tr!("Adresse IP", "IP address"), tr!("Masque", "Mask"), tr!("Passerelle", "Gateway"), tr!("Serveur DHCP", "DHCP server"), "DNS", tr!("Domaine", "Domain"), "Interface"]);
    if let Some(k) = w.system("Services\\Tcpip\\Parameters\\Interfaces") {
        for i in k.subkeys() {
            let dhcp = i.u32("EnableDHCP") == Some(1);
            let pick = |a: &str, b: &str| {
                let v = if dhcp { i.value(a).or_else(|| i.value(b)) } else { i.value(b).or_else(|| i.value(a)) };
                v.map(|v| if v.vtype == super::super::regf::REG_MULTI_SZ { v.multi().join(", ") } else { v.string().unwrap_or_default() }).unwrap_or_default()
            };
            let ip = pick("DhcpIPAddress", "IPAddress");
            if ip.is_empty() || ip == "0.0.0.0" {
                continue;
            }
            let lease = i.u32("LeaseObtainedTime").map(|t| t as i64).filter(|&t| t > 0);
            ifs.push(
                Row::new(vec![
                    when(lease),
                    cards.get(&i.name().to_uppercase()).cloned().unwrap_or_default(),
                    if dhcp { tr!("oui", "yes").into() } else { tr!("non", "no").into() },
                    ip,
                    pick("DhcpSubnetMask", "SubnetMask"),
                    pick("DhcpDefaultGateway", "DefaultGateway"),
                    if dhcp { i.str("DhcpServer").unwrap_or_default() } else { String::new() },
                    pick("DhcpNameServer", "NameServer"),
                    pick("DhcpDomain", "Domain"),
                    i.name(),
                ])
                .at(lease),
            );
        }
    }
    s.table(ifs);
    // Profils réseau et signatures (passerelle).
    let mut gw: std::collections::HashMap<String, (String, String)> = std::collections::HashMap::new();
    for kind in ["Unmanaged", "Managed"] {
        if let Some(k) = w.software(&format!("Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\{kind}")) {
            for sig in k.subkeys() {
                if let Some(g) = sig.str("ProfileGuid") {
                    let mac = sig.bin("DefaultGatewayMac").filter(|b| b.len() == 6).map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")).unwrap_or_default();
                    gw.insert(g.to_uppercase(), (mac, sig.str("DnsSuffix").unwrap_or_default()));
                }
            }
        }
    }
    let mut prof = Table::new(tr!("Réseaux connus", "Known networks"), &[tr!("Dernière connexion (locale)", "Last connection (local)"), tr!("Nom", "Name"), "Type", tr!("Catégorie", "Category"), tr!("Première connexion (locale)", "First connection (local)"), tr!("MAC de la passerelle", "Gateway MAC"), tr!("Suffixe DNS", "DNS suffix"), "Description"]);
    if let Some(k) = w.software("Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles") {
        for p in k.subkeys() {
            let last = p.bin("DateLastConnected").and_then(|b| systemtime(&b));
            let (mac, dns) = gw.get(&p.name().to_uppercase()).cloned().unwrap_or_default();
            prof.push(
                Row::new(vec![
                    when_local(last),
                    p.str("ProfileName").unwrap_or_default(),
                    match p.u32("NameType") {
                        Some(0x06) => tr!("filaire", "wired").into(),
                        Some(0x17) => tr!("haut débit mobile", "mobile broadband").into(),
                        Some(0x47) => tr!("sans fil", "wireless").into(),
                        Some(0xF3) => tr!("réseau mobile", "mobile network").into(),
                        Some(n) => format!("{n:#x}"),
                        None => String::new(),
                    },
                    match p.u32("Category") {
                        Some(0) => "public".into(),
                        Some(1) => tr!("privé", "private").into(),
                        Some(2) => tr!("domaine", "domain").into(),
                        _ => String::new(),
                    },
                    when_local(p.bin("DateCreated").and_then(|b| systemtime(&b))),
                    mac,
                    dns,
                    p.str("Description").unwrap_or_default(),
                ])
                .at(last)
                .local(),
            );
        }
    }
    prof.sort_recent();
    s.table(prof);
    // Profils Wi-Fi (fichiers XML de WlanSvc).
    let mut wifi = Table::new(tr!("Profils Wi-Fi", "Wi-Fi profiles"), &[tr!("Fichier modifié (UTC)", "File modified (UTC)"), tr!("Réseau (SSID)", "Network (SSID)"), tr!("Authentification", "Authentication"), tr!("Chiffrement", "Encryption"), tr!("Connexion", "Connection"), tr!("Clé", "Key"), tr!("Clé protégée", "Protected key"), tr!("Fichier", "File")]);
    if let Some(base) = ctx.find("/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces") {
        for k in ctx.walk(base, 2000) {
            if !ctx.node(k).name.to_lowercase().ends_with(".xml") {
                continue;
            }
            let Ok(b) = ctx.read(k, 1 << 20) else { continue };
            let x = text(&b);
            let ssid = first_tag(&x, "SSIDConfig").and_then(|c| first_tag(c, "name")).or_else(|| first_tag(&x, "name")).map(unxml).unwrap_or_default();
            // protected=false : clé en clair. protected=true : chiffrée par DPAPI (clé maître
            // de l'utilisateur), affichée telle quelle — son déchiffrement demande le secret de l'utilisateur.
            let material = first_tag(&x, "keyMaterial").map(unxml).unwrap_or_default();
            let protected = first_tag(&x, "protected") == Some("true");
            let n = ctx.node(k);
            wifi.push(
                Row::new(vec![
                    when(n.modified),
                    ssid,
                    first_tag(&x, "authentication").unwrap_or("").into(),
                    first_tag(&x, "encryption").unwrap_or("").into(),
                    first_tag(&x, "connectionMode").map(|m| if m == "auto" { tr!("automatique", "automatic").to_string() } else { m.to_string() }).unwrap_or_default(),
                    material,
                    if protected { tr!("oui (DPAPI)", "yes (DPAPI)").into() } else { String::new() },
                    ctx.path(k),
                ])
                .at(n.modified)
                .from(Some(k)),
            );
            s.source(ctx, k);
        }
    }
    wifi.sort_recent();
    s.table(wifi);
    // Partages, lecteurs réseau, Bureau à distance.
    let mut shares = Table::new(tr!("Partages, lecteurs réseau et Bureau à distance", "Shares, network drives and Remote Desktop"), &["Date (UTC)", "Type", tr!("Utilisateur", "User"), tr!("Nom", "Name"), tr!("Détail", "Detail")]);
    if let Some(k) = w.system("Services\\LanmanServer\\Shares") {
        for v in k.values() {
            let detail = v.multi().into_iter().filter(|x| x.starts_with("Path=") || x.starts_with("Remark=")).collect::<Vec<_>>().join(", ");
            shares.push(Row::new(vec![String::new(), tr!("partage offert", "share offered").into(), String::new(), v.name.clone(), detail]));
        }
    }
    for u in &w.users {
        let Some(l) = &u.ntuser else { continue };
        let src = Some(l.key);
        if let Some(k) = l.hive.open("Network") {
            for d in k.subkeys() {
                let t = d.last_written();
                shares.push(Row::new(vec![when(t), tr!("lecteur réseau", "network drive").into(), u.name.clone(), format!("{}:", d.name()), d.str("RemotePath").unwrap_or_default()]).at(t).from(src));
            }
        }
        if let Some(k) = l.hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2") {
            for m in k.subkeys() {
                let n = m.name();
                if n.starts_with("##") {
                    let t = m.last_written();
                    shares.push(Row::new(vec![when(t), tr!("partage ouvert (MountPoints2)", "share opened (MountPoints2)").into(), u.name.clone(), n.replace('#', "\\"), String::new()]).at(t).from(src));
                }
            }
        }
        if let Some(k) = l.hive.open("Software\\Microsoft\\Terminal Server Client\\Servers") {
            for h in k.subkeys() {
                let t = h.last_written();
                shares.push(Row::new(vec![when(t), tr!("Bureau à distance sortant", "outgoing Remote Desktop").into(), u.name.clone(), h.name(), h.str("UsernameHint").map(|x| trf!("compte {x}", "account {x}")).unwrap_or_default()]).at(t).from(src).mark(Mark::Notable));
            }
        }
        if let Some(k) = l.hive.open("Software\\Microsoft\\Terminal Server Client\\Default") {
            for v in k.values() {
                shares.push(Row::new(vec![String::new(), tr!("Bureau à distance sortant (MRU)", "outgoing Remote Desktop (MRU)").into(), u.name.clone(), v.string().unwrap_or_default(), v.name.clone()]).from(src));
            }
        }
    }
    shares.sort_recent();
    s.table(shares);
    if let Some(l) = &w.sys {
        s.source(ctx, l.key);
    }
    if let Some(l) = &w.soft {
        s.source(ctx, l.key);
    }
    vec![s]
}

/// Dates d'un périphérique : Properties\{83da6326-…}\0064 (première installation), 0066 (dernière arrivée), 0067 (dernier retrait).
fn device_times(dev: &RegKey) -> [Option<i64>; 3] {
    let mut out = [None; 3];
    let Some(props) = dev.open("Properties\\{83da6326-97a6-4088-9453-a1923f573b29}") else { return out };
    for (i, id) in ["0064", "0066", "0067"].iter().enumerate() {
        let k = props.subkey(id).or_else(|| props.subkey(&format!("0000{id}")));
        let Some(k) = k else { continue };
        // Windows 8 et suivants : valeur par défaut ; Windows 7 : sous-clé 00000000, valeur « Data ».
        let v = k.value("").map(|v| v.data()).or_else(|| k.subkey("00000000").and_then(|s| s.bin("Data")));
        out[i] = v.filter(|b| b.len() >= 8).and_then(|b| filetime(le64(&b, 0)));
    }
    out
}

pub(super) fn devices(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Devices,
        tr!("Périphériques USB", "USB devices"),
        tr!("Supports de stockage et appareils USB branchés sur le poste : fabricant, modèle, numéro de série, première \
         installation, dernière connexion et dernier retrait, lettre de lecteur et nom de volume quand ils sont connus. \
         Un numéro de série dont le deuxième caractère est « & » a été inventé par Windows (le support n'en a pas).", "Storage media and USB devices plugged into the computer: manufacturer, model, serial number, first installation, last connection and last removal, drive letter and volume name when known. A serial number whose second character is “&” was invented by Windows (the medium has none)."),
    );
    let Some(sys) = &w.sys else { return Vec::new() };
    s.source(ctx, sys.key);
    // Lettres de lecteur : \DosDevices\X: → identifiant du périphérique.
    let mut letters: Vec<(String, String)> = Vec::new();
    if let Some(md) = sys.hive.open("MountedDevices") {
        for v in md.values() {
            let d = v.data();
            let id = utf16z(&d);
            if id.contains("USBSTOR") || id.contains("SCSI#Disk") || id.contains("#Disk&") {
                letters.push((v.name.clone(), id.to_uppercase()));
            }
        }
    }
    // Noms de volume (Windows Portable Devices).
    let mut labels: Vec<(String, String)> = Vec::new();
    if let Some(pd) = w.software("Microsoft\\Windows Portable Devices\\Devices") {
        for d in pd.subkeys() {
            if let Some(n) = d.str("FriendlyName") {
                labels.push((d.name().to_uppercase(), n));
            }
        }
    }
    let mut stor = Table::new(
        tr!("Supports de stockage USB (USBSTOR)", "USB storage media (USBSTOR)"),
        &[tr!("Dernière connexion (UTC)", "Last connection (UTC)"), tr!("Fabricant", "Manufacturer"), tr!("Modèle", "Model"), tr!("Révision", "Revision"), tr!("N° de série", "Serial no."), tr!("Nom", "Name"), tr!("Première installation (UTC)", "First installation (UTC)"), tr!("Dernier retrait (UTC)", "Last removal (UTC)"), tr!("Lettre ou volume", "Letter or volume"), tr!("Nom de volume", "Volume name"), tr!("Clé modifiée (UTC)", "Key modified (UTC)")],
    );
    if let Some(k) = w.system("Enum\\USBSTOR") {
        for class in k.subkeys() {
            let cname = class.name();
            let part = |p: &str| cname.split('&').find(|x| x.starts_with(p)).map(|x| x[p.len()..].replace('_', " ")).unwrap_or_default();
            for dev in class.subkeys() {
                let serial = dev.name();
                let [first, arrival, removal] = device_times(&dev);
                let su = serial.to_uppercase();
                let key_serial = su.split('&').next().unwrap_or(&su).to_string();
                let letter = letters.iter().filter(|(_, id)| id.contains(&key_serial)).map(|(n, _)| n.replace("\\DosDevices\\", "")).collect::<Vec<_>>().join(", ");
                let label = labels.iter().filter(|(id, _)| id.contains(&key_serial)).map(|(_, n)| n.clone()).collect::<Vec<_>>().join(", ");
                let last = arrival.or(dev.last_written());
                stor.push(
                    Row::new(vec![
                        when(arrival),
                        part("Ven_"),
                        part("Prod_"),
                        part("Rev_"),
                        serial.clone(),
                        dev.str("FriendlyName").unwrap_or_default(),
                        when(first),
                        when(removal),
                        letter,
                        label,
                        when(dev.last_written()),
                    ])
                    .at(last)
                    .from(Some(sys.key))
                    .mark(Mark::Notable),
                );
            }
        }
    }
    stor.sort_recent();
    s.table(stor);
    let mut usb = Table::new(tr!("Appareils USB", "USB devices"), &[tr!("Dernière connexion (UTC)", "Last connection (UTC)"), tr!("Identifiant (VID, PID)", "Identifier (VID, PID)"), tr!("N° de série", "Serial no."), "Description", tr!("Fabricant", "Manufacturer"), tr!("Première installation (UTC)", "First installation (UTC)"), tr!("Dernier retrait (UTC)", "Last removal (UTC)"), tr!("Clé modifiée (UTC)", "Key modified (UTC)")]);
    if let Some(k) = w.system("Enum\\USB") {
        for class in k.subkeys() {
            let cname = class.name();
            if cname.starts_with("ROOT_HUB") {
                continue;
            }
            for dev in class.subkeys() {
                let [first, arrival, removal] = device_times(&dev);
                let desc = dev.str("FriendlyName").or_else(|| dev.str("DeviceDesc")).unwrap_or_default();
                let desc = desc.rsplit(';').next().unwrap_or(&desc).to_string();
                let mfg = dev.str("Mfg").unwrap_or_default();
                usb.push(
                    Row::new(vec![
                        when(arrival),
                        cname.clone(),
                        dev.name(),
                        desc,
                        mfg.rsplit(';').next().unwrap_or(&mfg).to_string(),
                        when(first),
                        when(removal),
                        when(dev.last_written()),
                    ])
                    .at(arrival.or(dev.last_written()))
                    .from(Some(sys.key)),
                );
            }
        }
    }
    usb.sort_recent();
    s.table(usb);
    // setupapi.dev.log : première installation de chaque périphérique (heure locale).
    let mut setup = Table::new(tr!("Premières installations (setupapi)", "First installations (setupapi)"), &[tr!("Date (locale)", "Date (local)"), tr!("Périphérique", "Device"), tr!("Journal", "Log")]);
    for p in ["/Windows/INF/setupapi.dev.log", "/Windows/setupapi.log"] {
        let Some(k) = ctx.file(p) else { continue };
        let Ok(b) = ctx.read_part(k, 0, 64 << 20) else { continue };
        s.source(ctx, k);
        let txt = String::from_utf8_lossy(&b);
        let mut pending: Option<String> = None;
        for line in txt.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix(">>>  [Device Install") {
                let dev = rest.split(" - ").nth(1).unwrap_or("").trim_end_matches(']').to_string();
                pending = (dev.to_uppercase().contains("USB") || dev.to_uppercase().contains("WPDBUSENUM")).then_some(dev);
            } else if let (Some(rest), Some(dev)) = (l.strip_prefix(">>>  Section start "), pending.take()) {
                let d: Vec<i64> = rest.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).filter_map(|x| x.parse().ok()).collect();
                let t = (d.len() >= 6).then(|| super::super::civil(d[0], d[1], d[2], d[3], d[4], d[5])).flatten();
                setup.push(Row::new(vec![when_local(t), dev, ctx.node(k).name.clone()]).at(t).from(Some(k)).local());
            }
        }
    }
    setup.sort_recent();
    s.table(setup);
    vec![s]
}

pub(super) fn persistence(ctx: &Ctx, w: &Win) -> Vec<Section> {
    let mut s = Section::new(
        Group::Persistence,
        tr!("Démarrage automatique", "Autostart"),
        tr!("Ce qui se lance tout seul : clés Run et RunOnce (machine et utilisateurs), Winlogon, débogueurs d'images (IFEO), \
         dossiers de démarrage, services, et exclusions de Windows Defender. Les lignes signalées pointent vers des \
         emplacements que les programmes malveillants affectionnent ; elles restent à vérifier.", "What starts by itself: Run and RunOnce keys (machine and users), Winlogon, image debuggers (IFEO), startup folders, services, and Windows Defender exclusions. Flagged rows point to locations that malicious programs favor; they remain to be checked."),
    );
    let mut run = Table::new(tr!("Clés de démarrage", "Startup keys"), &[tr!("Clé modifiée (UTC)", "Key modified (UTC)"), tr!("Emplacement", "Location"), tr!("Utilisateur", "User"), tr!("Nom", "Name"), tr!("Commande", "Command")]);
    fn add_key(run: &mut Table, k: Option<RegKey>, place: &str, user: &str, src: Option<super::super::Key>) {
        let Some(k) = k else { return };
        for v in k.values() {
            let cmd = v.string().unwrap_or_default();
            if cmd.is_empty() {
                continue;
            }
            run.push(Row::new(vec![when(k.last_written()), place.to_string(), user.to_string(), v.name.clone(), cmd.clone()]).at(k.last_written()).from(src).notable_if(suspicious_path(&cmd)));
        }
    }
    let soft_src = w.soft.as_ref().map(|l| l.key);
    for p in [
        "Microsoft\\Windows\\CurrentVersion\\Run",
        "Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
        "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    ] {
        add_key(&mut run, w.software(p), &format!("HKLM\\SOFTWARE\\{p}"), "", soft_src);
    }
    for u in &w.users {
        let Some(l) = &u.ntuser else { continue };
        for p in ["Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"] {
            add_key(&mut run, l.hive.open(p), &format!("HKCU\\{p}"), &u.name, Some(l.key));
        }
        if let Some(k) = l.hive.open("Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows") {
            for name in ["Load", "Run"] {
                if let Some(v) = k.str(name) {
                    run.push(Row::new(vec![when(k.last_written()), format!("HKCU\\…\\Windows NT\\CurrentVersion\\Windows\\{name}"), u.name.clone(), name.into(), v]).at(k.last_written()).from(Some(l.key)).mark(Mark::Notable));
                }
            }
        }
    }
    // Winlogon : seules les valeurs qui diffèrent de celles de Windows.
    if let Some(k) = w.software("Microsoft\\Windows NT\\CurrentVersion\\Winlogon") {
        for (name, normal) in [("Shell", "explorer.exe"), ("Userinit", "c:\\windows\\system32\\userinit.exe,"), ("Taskman", "")] {
            if let Some(v) = k.str(name) {
                if v.trim().to_lowercase() != normal {
                    run.push(Row::new(vec![when(k.last_written()), "HKLM\\…\\Winlogon".into(), String::new(), name.into(), v]).at(k.last_written()).from(soft_src).mark(Mark::Notable));
                }
            }
        }
    }
    if let Some(k) = w.software("Microsoft\\Windows NT\\CurrentVersion\\Windows") {
        if let Some(v) = k.str("AppInit_DLLs").filter(|v| !v.trim().is_empty()) {
            run.push(Row::new(vec![when(k.last_written()), "HKLM\\…\\Windows\\AppInit_DLLs".into(), String::new(), "AppInit_DLLs".into(), v]).at(k.last_written()).from(soft_src).mark(Mark::Notable));
        }
    }
    if let Some(k) = w.software("Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options") {
        for e in k.subkeys() {
            if let Some(d) = e.str("Debugger") {
                run.push(Row::new(vec![when(e.last_written()), tr!("HKLM\\…\\Image File Execution Options (débogueur)", "HKLM\\…\\Image File Execution Options (debugger)").into(), String::new(), e.name(), d]).at(e.last_written()).from(soft_src).mark(Mark::Notable));
            }
        }
    }
    // Dossiers de démarrage.
    let mut startup_dirs: Vec<(String, super::super::Key)> = Vec::new();
    if let Some(k) = ctx.find("/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp") {
        startup_dirs.push((String::new(), k));
    }
    for u in &w.users {
        if let Some(k) = u.home.and_then(|h| ctx.child(h, "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")) {
            startup_dirs.push((u.name.clone(), k));
        }
    }
    for (user, dir) in startup_dirs {
        for k in ctx.children(dir) {
            let n = ctx.node(k);
            if n.is_dir || n.name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let target = if n.name.to_lowercase().ends_with(".lnk") { ctx.read(k, 1 << 20).ok().and_then(|b| lnk::parse(&b).ok()).map(|l| format!("{} {}", l.target, l.arguments)) } else { None };
            let cmd = target.unwrap_or_else(|| n.name.clone());
            run.push(Row::new(vec![when(n.modified), tr!("dossier de démarrage", "startup folder").into(), user.clone(), n.name.clone(), cmd.trim().to_string()]).at(n.modified).from(Some(k)).mark(Mark::Notable));
        }
    }
    run.sort_recent();
    s.table(run);
    // Services.
    let mut svc = Table::new(tr!("Services et pilotes", "Services and drivers"), &[tr!("Clé modifiée (UTC)", "Key modified (UTC)"), tr!("Nom", "Name"), tr!("Nom affiché", "Display name"), tr!("Exécutable", "Executable"), tr!("DLL de service", "Service DLL"), tr!("Démarrage", "Start"), "Type", tr!("Compte", "Account")]);
    if let Some(k) = w.system("Services") {
        for e in k.subkeys() {
            let Some(path) = e.str("ImagePath") else { continue };
            let start = match e.u32("Start") {
                Some(0) => tr!("au démarrage (boot)", "at boot"),
                Some(1) => tr!("système", "system"),
                Some(2) => tr!("automatique", "automatic"),
                Some(3) => tr!("manuel", "manual"),
                Some(4) => tr!("désactivé", "disabled"),
                _ => "",
            };
            let ty = match e.u32("Type") {
                Some(1) => tr!("pilote noyau", "kernel driver"),
                Some(2) => tr!("pilote de système de fichiers", "file system driver"),
                Some(0x10) => tr!("processus propre", "own process"),
                Some(0x20) => tr!("processus partagé", "shared process"),
                Some(t) if t & 0x100 != 0 => tr!("interactif", "interactive"),
                _ => "",
            };
            let dll = e.open("Parameters").and_then(|p| p.str("ServiceDll")).unwrap_or_default();
            let full = expand_env(&path, None);
            let odd = suspicious_path(&full) || suspicious_path(&dll) || {
                let l = full.to_lowercase();
                (l.contains("cmd.exe") || l.contains("powershell") || l.contains("mshta") || l.contains("rundll32")) && e.u32("Start") != Some(4)
            };
            svc.push(
                Row::new(vec![when(e.last_written()), e.name(), e.str("DisplayName").unwrap_or_default(), path, dll, start.into(), ty.into(), e.str("ObjectName").unwrap_or_default()])
                    .at(e.last_written())
                    .from(w.sys.as_ref().map(|l| l.key))
                    .notable_if(odd),
            );
        }
    }
    svc.sort_recent();
    s.table(svc);
    // Windows Defender : exclusions et désactivations.
    let mut def = Table::new(tr!("Windows Defender : exclusions et désactivations", "Windows Defender: exclusions and deactivations"), &[tr!("Clé modifiée (UTC)", "Key modified (UTC)"), tr!("Réglage", "Setting"), tr!("Valeur", "Value")]);
    for base in ["Microsoft\\Windows Defender", "Policies\\Microsoft\\Windows Defender"] {
        for kind in ["Paths", "Extensions", "Processes", "IpAddresses"] {
            if let Some(k) = w.software(&format!("{base}\\Exclusions\\{kind}")) {
                for v in k.values() {
                    def.push(Row::new(vec![when(k.last_written()), format!("exclusion ({kind})"), v.name.clone()]).at(k.last_written()).from(soft_src).mark(Mark::Notable));
                }
            }
        }
        for (sub, name) in [("", "DisableAntiSpyware"), ("Real-Time Protection", "DisableRealtimeMonitoring"), ("Real-Time Protection", "DisableBehaviorMonitoring")] {
            let k = if sub.is_empty() { w.software(base) } else { w.software(&format!("{base}\\{sub}")) };
            if let Some(k) = k {
                if k.u32(name) == Some(1) {
                    def.push(Row::new(vec![when(k.last_written()), name.into(), tr!("1 (désactivé)", "1 (disabled)").into()]).at(k.last_written()).from(soft_src).mark(Mark::Notable));
                }
            }
        }
    }
    s.table(def);
    if let Some(l) = &w.soft {
        s.source(ctx, l.key);
    }
    vec![s]
}

pub(super) fn tasks(ctx: &Ctx, _w: &Win) -> Vec<Section> {
    let Some(base) = ctx.find("/Windows/System32/Tasks") else { return Vec::new() };
    let mut s = Section::new(
        Group::Persistence,
        tr!("Tâches planifiées", "Scheduled tasks"),
        tr!("Définitions XML des tâches planifiées (Windows\\System32\\Tasks) : programme lancé, déclencheurs, compte, auteur et \
         date d'enregistrement (heure locale). Les tâches créées par un attaquant imitent souvent les noms de Microsoft.", "XML definitions of the scheduled tasks (Windows\\System32\\Tasks): program launched, triggers, account, author and registration date (local time). Tasks created by an attacker often imitate Microsoft names."),
    );
    let mut t = Table::new(tr!("Tâches", "Tasks"), &[tr!("Fichier créé (UTC)", "File created (UTC)"), tr!("Tâche", "Task"), tr!("Commande", "Command"), "Arguments", tr!("Déclencheurs", "Triggers"), tr!("Compte", "Account"), tr!("Auteur", "Author"), tr!("Enregistrée (locale)", "Registered (local)"), "Active", tr!("Fichier modifié (UTC)", "File modified (UTC)")]);
    for k in ctx.walk(base, 20_000) {
        let Ok(b) = ctx.read(k, 4 << 20) else { continue };
        let x = text(&b);
        if !x.contains("<Task") {
            continue;
        }
        let n = ctx.node(k);
        let cmd = first_tag(&x, "Command").map(unxml).unwrap_or_default();
        let args = first_tag(&x, "Arguments").map(unxml).unwrap_or_default();
        let com = first_tag(&x, "ClassId").map(|c| format!("COM {c}")).unwrap_or_default();
        let triggers: Vec<&str> = [
            ("LogonTrigger", tr!("ouverture de session", "session opening")),
            ("BootTrigger", tr!("démarrage", "start")),
            ("CalendarTrigger", tr!("calendrier", "calendar")),
            ("TimeTrigger", tr!("date fixe", "fixed date")),
            ("IdleTrigger", tr!("inactivité", "idle")),
            ("EventTrigger", tr!("événement", "event")),
            ("RegistrationTrigger", tr!("enregistrement", "registration")),
            ("SessionStateChangeTrigger", tr!("changement de session", "session change")),
        ]
        .iter()
        .filter(|(tag, _)| x.contains(&format!("<{tag}")))
        .map(|(_, l)| *l)
        .collect();
        let reg = first_tag(&x, "Date").unwrap_or("");
        let d: Vec<i64> = reg.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).take(6).filter_map(|p| p.parse().ok()).collect();
        let reg_t = (d.len() == 6).then(|| super::super::civil(d[0], d[1], d[2], d[3], d[4], d[5])).flatten();
        let full = format!("{cmd} {args}");
        let path = ctx.path(k);
        t.push(
            Row::new(vec![
                when(n.created),
                first_tag(&x, "URI").map(unxml).unwrap_or_else(|| path.trim_start_matches("/Windows/System32/Tasks").to_string()),
                if cmd.is_empty() { com } else { cmd.clone() },
                clip(&args, 1000),
                triggers.join(", "),
                first_tag(&x, "UserId").map(unxml).unwrap_or_default(),
                first_tag(&x, "Author").map(unxml).unwrap_or_default(),
                when_local(reg_t),
                first_tag(&x, "Enabled").map(|e| if e == "false" { tr!("non", "no") } else { tr!("oui", "yes") }.to_string()).unwrap_or_else(|| tr!("oui", "yes").into()),
                when(n.modified),
            ])
            .at(n.created)
            .from(Some(k))
            .mark(if ctx.is_deleted(k) { Mark::Deleted } else { Mark::None })
            .notable_if(suspicious_path(&full) || full.to_lowercase().contains("-enc")),
        );
    }
    t.sort_recent();
    s.table(t);
    vec![s]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balises() {
        let x = "<Task><Actions><Exec><Command>C:\\a.exe</Command><Arguments>-x &amp; y</Arguments></Exec></Actions><Enabled>false</Enabled></Task>";
        assert_eq!(first_tag(x, "Command"), Some("C:\\a.exe"));
        assert_eq!(first_tag(x, "Arguments").map(unxml).as_deref(), Some("-x & y"));
        assert_eq!(first_tag("<nameX>a</nameX><name>b</name>", "name"), Some("b"));
    }
}

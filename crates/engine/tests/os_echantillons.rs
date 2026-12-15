//! Lecteurs d'artefacts de systèmes d'exploitation, sur de vrais fichiers.
//!
//! Les échantillons ne sont pas livrés avec OExplore (licences diverses) : ces
//! essais ne tournent que si `OEXPLORE_OS_SAMPLES` désigne un dossier qui les
//! contient, rangés comme dans les dépôts publics d'où ils viennent :
//! - `hives/` : ruches de regipy (regipy_tests/data, décompressées) ;
//! - `EricZimmerman_Prefetch/Prefetch.Test/TestFiles/` ;
//! - `EricZimmerman_Lnk/Lnk.Test/TestFiles/` ;
//! - `omerbenamram_evtx/samples/` ;
//! - `plaso/test_data/` (SRUDB.dat, automaticDestinations-ms, recycler…).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use oexplore_engine::os::{evtx, lnk, prefetch, regf, shellitem};

fn root() -> Option<PathBuf> {
    std::env::var_os("OEXPLORE_OS_SAMPLES").map(PathBuf::from).filter(|p| p.is_dir())
}

struct Bytes(Vec<u8>);
impl oexplore_engine::source::ImageSource for Bytes {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let o = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
}

#[test]
fn ruches() {
    let Some(r) = root() else { return };
    let soft = regf::Hive::parse(std::fs::read(r.join("hives/SOFTWARE")).unwrap(), &[]).unwrap();
    let cv = soft.open("Microsoft\\Windows NT\\CurrentVersion").expect("CurrentVersion");
    println!("ProductName = {:?}, build = {:?}, InstallDate = {:?}", cv.str("ProductName"), cv.str("CurrentBuild"), cv.u32("InstallDate"));
    assert!(cv.str("ProductName").unwrap().starts_with("Windows"));
    let sys = regf::Hive::parse(std::fs::read(r.join("hives/SYSTEM")).unwrap(), &[]).unwrap();
    let cur = sys.open("Select").and_then(|k| k.u32("Current")).unwrap();
    let cn = sys.open(&format!("ControlSet{cur:03}\\Control\\ComputerName\\ComputerName")).and_then(|k| k.str("ComputerName"));
    println!("ControlSet{cur:03}, ComputerName = {cn:?}, dirty = {}", sys.dirty);
    assert!(cn.is_some());
    let sam = regf::Hive::parse(std::fs::read(r.join("hives/SAM")).unwrap(), &[]).unwrap();
    let names: Vec<String> = sam.open("SAM\\Domains\\Account\\Users\\Names").unwrap().subkeys().iter().map(|k| k.name()).collect();
    println!("SAM : {names:?}");
    assert!(names.iter().any(|n| n == "Administrator"));
    // Données longues (db) : AppCompatCache dépasse souvent 16 Kio.
    let acc = sys.open(&format!("ControlSet{cur:03}\\Control\\Session Manager\\AppCompatCache")).and_then(|k| k.bin("AppCompatCache")).unwrap();
    println!("AppCompatCache : {} octets, signature {:02x?}", acc.len(), &acc[..8]);
    assert!(acc.len() > 16_344);
}

#[test]
fn journaux_de_transactions() {
    let Some(r) = root() else { return };
    let dir = r.join("mkorman90_regipy/regipy_tests/data");
    let xz = |n: &str| {
        let out = std::process::Command::new("xz").args(["-dc"]).arg(dir.join(n)).output().ok()?;
        out.status.success().then_some(out.stdout)
    };
    let (Some(hive), Some(l1), Some(l2)) = (xz("transactions_NTUSER.DAT.xz"), xz("transactions_ntuser.dat.log1.xz"), xz("transactions_ntuser.dat.log2.xz")) else { return };
    let before = regf::Hive::parse(hive.clone(), &[]).unwrap();
    let after = regf::Hive::parse(hive, &[l1, l2]).unwrap();
    println!("sale : {} ; {:?}", after.dirty, after.recovery);
    assert!(before.dirty);
    assert!(after.recovery.as_deref().unwrap_or("").contains("rejouée"), "{:?}", after.recovery);
}

#[test]
fn prefetch_toutes_versions() {
    let Some(r) = root() else { return };
    let dir = r.join("EricZimmerman_Prefetch/Prefetch.Test/TestFiles");
    let mut ok = 0;
    for sub in ["XPPro", "Win2k3", "Vista", "Win7", "Win8x", "Win2012", "Win2012R2", "Win10"] {
        for e in std::fs::read_dir(dir.join(sub)).unwrap() {
            let p = e.unwrap().path();
            let b = std::fs::read(&p).unwrap();
            match prefetch::parse(&b) {
                Ok(pf) => {
                    ok += 1;
                    println!(
                        "{sub:9} v{} {:>5} {:<32} exécutions {:>4}, dernière {}, {} fichiers, volumes {:?}",
                        pf.version,
                        if pf.compressed { "MAM" } else { "" },
                        pf.exe,
                        pf.run_count,
                        oexplore_engine::os::when(pf.runs.first().copied()),
                        pf.files.len(),
                        pf.volumes.iter().map(|v| format!("{} {:08X}", v.device, v.serial)).collect::<Vec<_>>()
                    );
                    assert!(!pf.exe.is_empty());
                    assert!(pf.run_count > 0 && pf.run_count < 100_000, "{p:?}");
                    assert!(!pf.runs.is_empty());
                }
                Err(e) => println!("{sub:9} {:?} : {e}", p.file_name().unwrap()),
            }
        }
    }
    assert!(ok > 40);
}

#[test]
fn raccourcis() {
    let Some(r) = root() else { return };
    let dir = r.join("EricZimmerman_Lnk/Lnk.Test/TestFiles");
    let mut ok = 0;
    let mut with_mac = 0;
    let mut files = Vec::new();
    for e in walk(&dir) {
        files.push(e);
    }
    files.sort();
    for p in files {
        let b = std::fs::read(&p).unwrap();
        if !lnk::is_lnk(&b) {
            continue;
        }
        match lnk::parse(&b) {
            Ok(l) => {
                ok += 1;
                if !l.mac.is_empty() {
                    with_mac += 1;
                }
                if ok <= 25 {
                    println!("{:<40} → {} [{} {} {:?}] {} {}", p.file_name().unwrap().to_string_lossy(), l.target, l.drive_type, l.volume_label, l.drive_serial, l.machine, l.mac);
                }
            }
            Err(e) => println!("{p:?} : {e}"),
        }
    }
    println!("{ok} raccourcis lus, {with_mac} avec adresse MAC");
    assert!(ok > 50);
}

fn walk(d: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn shellbags() {
    let Some(r) = root() else { return };
    let h = regf::Hive::parse(std::fs::read(r.join("hives/UsrClass.dat")).unwrap(), &[]).unwrap();
    let bag = h.open("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU").expect("BagMRU");
    let mut paths = Vec::new();
    fn go(k: regf::RegKey, prefix: &[shellitem::Item], out: &mut Vec<String>, depth: u32) {
        if depth > 20 {
            return;
        }
        for v in k.values() {
            if v.name.parse::<u32>().is_err() {
                continue;
            }
            let d = v.data();
            let mut items = prefix.to_vec();
            items.push(shellitem::parse_item(&d));
            out.push(shellitem::path(&items));
            if let Some(sub) = k.subkey(&v.name) {
                go(sub, &items, out, depth + 1);
            }
        }
    }
    go(bag, &[], &mut paths, 0);
    for p in paths.iter().take(40) {
        println!("{p}");
    }
    println!("{} chemins", paths.len());
    assert!(paths.iter().any(|p| p.contains(":\\")));
}

#[test]
fn journaux_evenements() {
    let Some(r) = root() else { return };
    let dir = r.join("omerbenamram_evtx/samples");
    for name in ["security.evtx", "2-vss_7-System.evtx", "new-user-security.evtx", "2-system-Security-dirty.evtx", "Application.evtx", "2-vss_0-Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx", "sample_with_a_bad_chunk_magic.evtx"] {
        let Ok(b) = std::fs::read(dir.join(name)) else { continue };
        let src = Bytes(b);
        let mut ids: std::collections::BTreeMap<u32, usize> = Default::default();
        let mut sample: Option<evtx::Event> = None;
        let st = evtx::read(&src, &AtomicBool::new(false), &mut |e| {
            *ids.entry(e.event_id).or_default() += 1;
            if sample.is_none() && (e.event_id == 4624 || e.event_id == 7045 || e.event_id == 1149 || e.event_id == 4720) {
                sample = Some(e);
            }
            true
        })
        .unwrap();
        println!(
            "{name} : {} blocs ({} abîmés), {} événements ({} illisibles), {} → {}, sale {}",
            st.chunks,
            st.bad_chunks,
            st.records,
            st.bad_records,
            oexplore_engine::os::when(st.first),
            oexplore_engine::os::when(st.last),
            st.dirty
        );
        println!("  identifiants : {:?}", ids.iter().take(20).collect::<Vec<_>>());
        if let Some(e) = sample {
            println!("  exemple {} {} {} {} : {:?}", e.event_id, e.provider, e.channel, e.computer, e.data.iter().take(12).collect::<Vec<_>>());
        }
        assert!(st.records > 0);
        assert!(st.bad_records * 20 <= st.records, "trop d'événements illisibles dans {name}");
    }
}

#[test]
fn srum() {
    let Some(r) = root() else { return };
    let Ok(b) = std::fs::read(r.join("plaso/test_data/SRUDB.dat")) else { return };
    let src = Bytes(b);
    let cancel = AtomicBool::new(false);
    let mut db = oexplore_engine::browser::ese::Ese::open(&src, &cancel).unwrap();
    for t in &db.tables {
        println!("table {} : {:?}", t.name, t.columns.iter().map(|c| (&c.name, c.ctype)).take(8).collect::<Vec<_>>());
    }
    let mut n = 0;
    db.rows("SruDbIdMapTable", &["IdType", "IdIndex", "IdBlob"], &cancel, &mut |v| {
        n += 1;
        if n < 5 {
            println!("{:?}", v);
        }
        true
    })
    .unwrap();
    assert!(n > 0);
}

#[test]
fn journal_ntfs() {
    let Some(r) = root() else { return };
    let p = r.join("plaso/test_data/usnjrnl.qcow2");
    if !p.exists() {
        return;
    }
    let ev = oexplore_engine::open_evidence(&p, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let id = vol.catalog.find_path("/$LogFile").unwrap();
    let mut b = vec![0u8; vol.data_len(id) as usize];
    let n = vol.read_node(id, 0, &mut b).unwrap();
    b.truncate(n);
    let (restart, ops, counts) = oexplore_engine::os::logfile::ops(&b, vol.cluster_size as u64, 100_000);
    let r = restart.expect("zone de redémarrage");
    println!("version {}, LSN courant {}, propre {}, {} octets", r.version, r.current_lsn, r.clean, b.len());
    let total: u32 = counts.iter().sum();
    println!("{total} opérations, {} retenues", ops.len());
    for (i, c) in counts.iter().enumerate().filter(|(_, c)| **c > 0) {
        println!("  {} : {c}", oexplore_engine::os::logfile::op_name(i as u16));
    }
    for o in ops.iter().take(40) {
        println!("  LSN {} tx {} {} {:?} {:?}", o.lsn, o.transaction, oexplore_engine::os::logfile::op_name(o.redo), o.file_mft, o.name.as_ref().map(|f| (&f.name, f.parent, oexplore_engine::os::when(f.created))));
    }
    assert!(total > 0);
    assert!(ops.iter().any(|o| o.name.as_ref().is_some_and(|f| f.name.ends_with(".txt"))));
}

/// Des milliers de variantes abîmées des échantillons : aucun lecteur ne doit
/// paniquer, boucler ni réserver une mémoire démesurée.
#[test]
fn echantillons_abimes() {
    let Some(r) = root() else { return };
    let files: Vec<(&str, PathBuf)> = vec![
        ("regf", r.join("hives/SAM")),
        ("regf", r.join("hives/NTUSER.DAT")),
        ("pf", r.join("EricZimmerman_Prefetch/Prefetch.Test/TestFiles/Win10/CALC.EXE-3FBEF7FD.pf")),
        ("pf", r.join("EricZimmerman_Prefetch/Prefetch.Test/TestFiles/Win7/CMD.EXE-4A81B364.pf")),
        ("lnk", r.join("EricZimmerman_Lnk/Lnk.Test/TestFiles/Misc/local.file.seven.test")),
        ("evtx", r.join("omerbenamram_evtx/samples/new-user-security.evtx")),
    ];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for (kind, path) in files {
        let Ok(orig) = std::fs::read(&path) else { continue };
        for round in 0..300 {
            let mut b = orig.clone();
            let n = 1 + (next() % 64) as usize;
            for _ in 0..n {
                let i = (next() as usize) % b.len();
                b[i] = next() as u8;
            }
            if round % 7 == 0 {
                b.truncate((next() as usize) % b.len());
            }
            let t = std::time::Instant::now();
            let ok = std::panic::catch_unwind(|| match kind {
                "regf" => {
                    if let Ok(h) = regf::Hive::parse(b.clone(), &[b.clone()]) {
                        for (_, k) in h.root().descendants(5000) {
                            for v in k.values() {
                                let _ = v.display();
                            }
                        }
                    }
                }
                "pf" => {
                    let _ = prefetch::parse(&b);
                }
                "lnk" => {
                    let _ = lnk::parse(&b);
                    let _ = shellitem::parse_list(&b);
                }
                _ => {
                    let _ = evtx::read(&Bytes(b.clone()), &AtomicBool::new(false), &mut |_| true);
                }
            });
            assert!(ok.is_ok(), "{kind} : panique sur la variante {round}");
            assert!(t.elapsed().as_secs() < 5, "{kind} : variante {round} trop lente");
        }
    }
}

#[test]
fn empreintes_sam() {
    let Some(r) = root() else { return };
    let sam = regf::Hive::parse(std::fs::read(r.join("hives/SAM")).unwrap(), &[]).unwrap();
    let sys = regf::Hive::parse(std::fs::read(r.join("hives/SYSTEM")).unwrap(), &[]).unwrap();
    let cur = sys.open("Select").and_then(|k| k.u32("Current")).unwrap();
    let boot = oexplore_engine::os::winhash::boot_key(&sys, &format!("ControlSet{cur:03}")).unwrap();
    println!("bootkey {}", boot.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert_eq!(boot.iter().map(|b| format!("{b:02x}")).collect::<String>(), "e7f28d88f470cfed67dbcdb62ed1275b");
    let hashes = oexplore_engine::os::winhash::sam_hashes(&sam, &sys, &format!("ControlSet{cur:03}")).unwrap();
    let mut by_rid: std::collections::HashMap<u32, String> = Default::default();
    for (rid, h) in &hashes {
        println!("RID {rid} : NT {:?} LM {:?}", h.nt, h.lm);
        if let Some(nt) = &h.nt {
            by_rid.insert(*rid, nt.clone());
        }
    }
    // Empreintes NT calculées avec un DES de référence indépendant.
    assert_eq!(by_rid.get(&500).map(String::as_str), Some("1f5e4e2417f25da37a311a4bd2d71c43"), "Administrator");
    assert_eq!(by_rid.get(&501).map(String::as_str), Some("31d6cfe0d16ae931b73c59d7e0c089c0"), "Invité (mot de passe vide)");
    assert_eq!(by_rid.get(&1000).map(String::as_str), Some("4b085127abc865a2eb857810f27c4f02"), "Preston");
}

#[test]
fn evt_xp() {
    let Some(r) = root() else { return };
    let Ok(b) = std::fs::read(r.join("plaso/test_data/SysEvent.Evt")) else { return };
    let recs = oexplore_engine::os::evt::read(&b);
    println!("{} enregistrements .evt", recs.len());
    let mut ids: std::collections::BTreeMap<u16, usize> = Default::default();
    for rec in &recs {
        *ids.entry(rec.event_id).or_default() += 1;
    }
    for rec in recs.iter().take(6) {
        println!(
            "#{} {} id={} {} src={} comp={} : {:?}",
            rec.number,
            oexplore_engine::os::when(rec.time),
            rec.event_id,
            oexplore_engine::os::evt::type_label(rec.event_type),
            rec.source,
            rec.computer,
            rec.strings.iter().take(3).collect::<Vec<_>>()
        );
    }
    println!("identifiants : {:?}", ids.iter().take(12).collect::<Vec<_>>());
    assert!(recs.len() > 100);
    assert!(recs.iter().any(|r| r.time.is_some() && !r.source.is_empty()));
}

#[test]
fn journal_systemd() {
    let Some(r) = root() else { return };
    for name in ["system.journal", "user-1000.journal"] {
        let Ok(b) = std::fs::read(r.join("plaso/test_data/systemd/journal").join(name)) else { continue };
        let mut n = 0;
        let mut shown = 0;
        let mut first = None;
        let mut last = None;
        let cnt = oexplore_engine::os::journal::read(&b, &mut |e| {
            n += 1;
            first = first.min(e.time).or(e.time);
            last = last.max(e.time);
            if shown < 5 && !e.message().is_empty() {
                shown += 1;
                println!("  {} [{}] {} : {}", oexplore_engine::os::when(e.time), oexplore_engine::os::journal::priority(e.get("PRIORITY")), e.ident(), e.message().chars().take(90).collect::<String>());
            }
            true
        })
        .unwrap();
        println!("{name} : {cnt} entrées, {} → {}", oexplore_engine::os::when(first), oexplore_engine::os::when(last));
        assert_eq!(cnt, n);
        assert!(cnt >= 1, "{name}");
    }
}

#[test]
fn tracev3_unifies() {
    let Some(r) = root() else { return };
    let dmg = r.join("plaso/test_data/unified_logging1.dmg");
    if !dmg.exists() {
        return;
    }
    let ev = oexplore_engine::open_evidence(&dmg, &|_, _, _| {}).unwrap();
    let vol = ev.volumes.iter().find(|v| v.catalog.find_path("/private/var/db/Diagnostics").is_some()).expect("volume diagnostics");
    let read_file = |path: &str| -> Option<Vec<u8>> {
        let id = vol.catalog.find_path(path)?;
        let mut b = vec![0u8; vol.data_len(id) as usize];
        let n = vol.read_node(id, 0, &mut b).ok()?;
        b.truncate(n);
        Some(b)
    };
    let mut ts = oexplore_engine::os::tracev3::TimeSync::default();
    // tous les .timesync
    if let Some(d) = vol.catalog.find_path("/private/var/db/Diagnostics/timesync") {
        let mut kids = Vec::new();
        vol.catalog.descendants(d, &mut kids);
        for k in kids {
            if vol.node(k).name.ends_with(".timesync") {
                let mut b = vec![0u8; vol.data_len(k) as usize];
                let n = vol.read_node(k, 0, &mut b).unwrap();
                b.truncate(n);
                ts.add(&b);
            }
        }
    }
    println!("sessions de démarrage : {}", ts.boots());
    let b = read_file("/private/var/db/Diagnostics/Persist/0000000000000001.tracev3").expect("persist");
    let mut shown = 0;
    let mut in_2023 = 0;
    let st = oexplore_engine::os::tracev3::read(&b, &ts, &mut |e| {
        if let Some(t) = e.time {
            // 2022-06-01 .. 2024-01-01
            if (1654041600..1704067200).contains(&t) {
                in_2023 += 1;
            }
        }
        if shown < 8 && !e.message.is_empty() {
            shown += 1;
            println!("  {} {} : {}", oexplore_engine::os::when(e.time), oexplore_engine::os::tracev3::log_type(e.activity, e.log_type), e.message.chars().take(80).collect::<String>());
        }
        true
    });
    println!("firehose {} blocs, {} entrées, {} → {}, {} dans la plage attendue", st.chunks, st.entries, oexplore_engine::os::when(st.first), oexplore_engine::os::when(st.last), in_2023);
    assert!(st.entries > 0, "aucune entrée");
}

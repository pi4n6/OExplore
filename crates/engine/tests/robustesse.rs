//! Robustesse face aux images abîmées ou falsifiées : chaque image d'essai est
//! altérée au hasard (graine fixe, donc reproductible), puis ouverte et
//! parcourue en entier. Aucun cas ne doit faire paniquer le moteur, ni durer
//! indéfiniment : un support saisi peut être endommagé, ou préparé pour
//! piéger l'outil d'analyse.
//!
//! `OEXPLORE_MUTATIONS=<n>` : nombre de variantes par image (8 par défaut).
//! `OEXPLORE_GRAINE=<n>` : graine de départ, pour rejouer un cas signalé.

use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oexplore_engine::{hash, open_evidence};

/// Les deux essais posent chacun un crochet de panique, qui est global : ils
/// passent l'un après l'autre.
static SERIAL: Mutex<()> = Mutex::new(());

/// Générateur pseudo-aléatoire xorshift64* : sans dépendance, reproductible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn load(name: &str) -> Vec<u8> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    data
}

/// Débuts d'enregistrements reconnaissables : enregistrements MFT et blocs
/// d'index NTFS, en-têtes de disques virtuels, tables de partitions.
fn anchors(data: &[u8]) -> Vec<usize> {
    const SIGS: [&[u8]; 9] = [b"FILE0", b"INDX(", b"conectix", b"cxsparse", b"vhdxfile", b"QFI\xfb", b"KDMV", b"EFI PART", b"koly"];
    let mut out = Vec::new();
    for off in (0..data.len()).step_by(512) {
        if SIGS.iter().any(|s| data[off..].starts_with(s)) {
            out.push(off);
        }
    }
    out
}

/// Altère `count` octets : valeur au hasard, 0, 0xFF, ±1, ou un champ de
/// 32 bits porté au maximum (tailles et compteurs extrêmes). Les positions
/// visent les structures : octets non nuls (ces images sont peu remplies),
/// premier mégaoctet (secteurs d'amorce, superblocs, tables de groupes,
/// inodes), ou voisinage d'un enregistrement reconnu.
fn mutate(data: &mut [u8], rng: &mut Rng, count: usize, anchors: &[usize]) {
    let mut done = 0;
    let mut tries = 0;
    let zone = rng.below(3);
    while done < count && tries < count * 2000 {
        tries += 1;
        let i = match zone {
            1 => rng.below(data.len().min(1 << 20)),
            2 if !anchors.is_empty() => (anchors[rng.below(anchors.len())] + rng.below(1024)).min(data.len() - 1),
            _ => rng.below(data.len()),
        };
        if data[i] == 0 && rng.below(8) != 0 {
            continue;
        }
        match rng.below(6) {
            0 => data[i] = rng.next() as u8,
            1 => data[i] = 0,
            2 => data[i] = 0xFF,
            3 => data[i] = data[i].wrapping_add(1),
            4 => data[i] = data[i].wrapping_sub(1),
            _ => {
                let j = i & !3;
                if j + 4 <= data.len() {
                    data[j..j + 4].copy_from_slice(&u32::MAX.to_le_bytes());
                }
            }
        }
        done += 1;
    }
}

/// Ouvre et parcourt l'image : tous les chemins, le début de chaque fichier,
/// l'empreinte complète des petits fichiers.
/// Rend le nombre d'éléments parcourus (0 : image refusée à l'ouverture).
fn exercise(path: &std::path::Path) -> usize {
    let Ok(ev) = open_evidence(path, &|_, _, _| {}) else { return 0 };
    // Ce que l'interface, le rapport et oexplore-cli affichent du disque et des volumes.
    let _ = ev.disk.rows(ev.source.len());
    let mut seen = 0;
    let cancel = AtomicBool::new(false);
    for vol in &ev.volumes {
        for id in 1..vol.catalog.nodes.len() as u32 {
            seen += 1;
            let _ = vol.catalog.path(id);
            let n = vol.node(id);
            if n.is_dir {
                let _ = vol.catalog.children(id);
                continue;
            }
            let _ = vol.read_head(id, 4096);
            if vol.data_len(id) <= 256 * 1024 {
                let _ = hash::hash_node(vol, id, &cancel, &|_, _| {});
            }
        }
    }
    // Vérification propre au format (AFF4) : elle relit et décode tout le conteneur.
    if let Some(v) = &ev.verifier {
        let _ = v.verify(&cancel, &|_, _| {});
    }
    seen
}

#[test]
fn images_alterees_sans_panique_ni_blocage() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let variants: u64 = std::env::var("OEXPLORE_MUTATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let seed0: u64 = std::env::var("OEXPLORE_GRAINE").ok().and_then(|v| v.parse().ok()).unwrap_or(0x005E_ED0F_7E57);
    let fixtures = [
        "ntfs.img", "ext4.img", "fat.img", "ntfs.E01", "erreurs.Ex01", "gpt_disk.img", "mbr_disk.img", "dyn.vhd", "disque.vhdx", "comp.qcow2", "v2.qcow2", "flux.vmdk",
        "wof.img", "luks1.img", "luks2.img", "rr.iso", "joliet.iso", "essai.dmg", "xattr.img", "ext4-inline.img", "fat-fragmente.img", "ntfs64k.img",
        // AFF4 : disque derrière une carte (format c-aff4, zone illisible), conteneur logique (pyaff4).
        "mbr_disk.aff4", "logique.aff4",
    ];
    let dir = std::env::temp_dir().join(format!("oexplore-robustesse-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Assez large pour une compilation sans optimisation sur une machine lente.
    let budget = Duration::from_secs(60);
    // L'ouverture rattrape elle-même les paniques (elle rend alors une erreur) :
    // un crochet les relève toutes, même rattrapées, avec leur emplacement.
    let panics: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = panics.clone();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let msg = info.payload().downcast_ref::<String>().cloned().or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        sink.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{msg} ({at})"));
    }));
    let mut failures = Vec::new();
    for (f, name) in fixtures.iter().enumerate() {
        let original = load(name);
        let marks = anchors(&original);
        let (mut opened, mut nodes) = (0u64, 0usize);
        for v in 0..variants {
            let seed = seed0 ^ ((f as u64) << 32) ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut rng = Rng(seed);
            let mut data = original.clone();
            let count = 1 + rng.below(64);
            mutate(&mut data, &mut rng, count, &marks);
            let path = dir.join(name);
            std::fs::write(&path, &data).unwrap();
            let start = Instant::now();
            let outcome = catch_unwind(AssertUnwindSafe(|| exercise(&path)));
            let took = start.elapsed();
            for p in panics.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                failures.push(format!("{name} graine {seed} : panique « {p} »"));
            }
            if let Ok(n) = outcome {
                opened += (n > 0) as u64;
                nodes += n;
            }
            if took > budget {
                failures.push(format!("{name} graine {seed} : {took:?}, au-delà de {budget:?}"));
            }
        }
        // Visible avec --nocapture : les variantes doivent en majorité s'ouvrir,
        // sinon l'essai ne vérifie que le refus d'ouverture.
        eprintln!("{name} : {opened}/{variants} variantes ouvertes, {nodes} éléments parcourus");
    }
    let _ = std::panic::take_hook();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{} cas en échec :\n{}", failures.len(), failures.join("\n"));
}

/// Conteneurs altérés : une base SQLite et un flux gzip valides, puis des
/// octets au hasard derrière la signature de chaque format. Mêmes exigences :
/// ni panique, ni blocage.
#[test]
fn conteneurs_alteres_sans_panique_ni_blocage() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    use oexplore_engine::catalog::{Catalog, DataLoc, Node, Status, Volume, ROOT};
    use oexplore_engine::container::{list, Format};
    use oexplore_engine::source::{MemSource, Source};
    use oexplore_engine::volume::FsKind;

    let variants: u64 = std::env::var("OEXPLORE_MUTATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(8) * 25;
    let seed0: u64 = std::env::var("OEXPLORE_GRAINE").ok().and_then(|v| v.parse().ok()).unwrap_or(0xC0_17A1_4E55);

    // Base SQLite réelle, avec une table et des BLOB.
    let dir = std::env::temp_dir().join(format!("oexplore-robustesse-c-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("essai.db");
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch("PRAGMA page_size=1024; CREATE TABLE t(id INTEGER PRIMARY KEY, nom TEXT, donnees BLOB);").unwrap();
        for i in 0..60 {
            let blob: Vec<u8> = (0..(i * 37) % 3000).map(|k| (k * 7 + i) as u8).collect();
            c.execute("INSERT INTO t(nom, donnees) VALUES (?1, ?2)", rusqlite::params![format!("élément {i}"), blob]).unwrap();
        }
        c.execute("DELETE FROM t WHERE id % 3 = 0", []).unwrap();
    }
    let sqlite = std::fs::read(&db).unwrap();
    let gzip = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&b"Rapport confidentiel ".repeat(500)).unwrap();
        e.finish().unwrap()
    };
    let magics: [(Format, &[u8]); 9] = [
        (Format::Zip, b"PK\x03\x04"),
        (Format::SevenZip, b"7z\xBC\xAF\x27\x1C"),
        (Format::Bzip2, b"BZh9"),
        (Format::Xz, b"\xFD7zXZ\x00"),
        (Format::Zstd, b"\x28\xB5\x2F\xFD"),
        (Format::Cfb, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
        (Format::Pdf, b"%PDF-1.4\n"),
        (Format::Rtf, b"{\\rtf1\\ansi "),
        (Format::Tar, b""),
    ];

    let panics: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = panics.clone();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let msg = info.payload().downcast_ref::<String>().cloned().or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        sink.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{msg} ({at})"));
    }));
    let budget = Duration::from_secs(30);
    let mut failures = Vec::new();
    let empty: Source = Arc::new(MemSource(Arc::from(Vec::new())));
    let (mut listed, mut children) = (0u64, 0usize);
    for v in 0..variants {
        let seed = (seed0 ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
        let mut rng = Rng(seed);
        let (format, data) = match rng.below(4) {
            0 => {
                let mut d = sqlite.clone();
                let n = 1 + rng.below(32);
                mutate(&mut d, &mut rng, n, &[]);
                (Format::Sqlite, d)
            }
            1 => {
                let mut d = gzip.clone();
                let n = 1 + rng.below(8);
                mutate(&mut d, &mut rng, n, &[]);
                (Format::Gzip, d)
            }
            _ => {
                let (f, magic) = magics[rng.below(magics.len())];
                let mut d = magic.to_vec();
                let len = rng.below(8192);
                d.extend((0..len).map(|_| rng.next() as u8));
                if f == Format::Tar && d.len() > 262 {
                    d[257..262].copy_from_slice(b"ustar");
                }
                (f, d)
            }
        };
        let mut catalog = Catalog::new();
        let mut node = Node::dir(ROOT, "objet", Status::Allocated);
        node.is_dir = false;
        node.size = data.len() as u64;
        node.data = DataLoc::Inline(Arc::from(data));
        let id = catalog.add(node);
        catalog.finish();
        let vol = Arc::new(Volume {
            index: 0, naming: Default::default(),
            offset: 0,
            len: 0,
            part_type: String::new(),
            part_name: String::new(),
            fs: FsKind::Unknown,
            label: String::new(),
            cluster_size: 512,
            source: empty.clone(),
            catalog,
            free_runs: Arc::from(Vec::new()),
            notes: Vec::new(),
            external: None,
            encryption: None,
            container: None,
            unlock: None,
            params: Vec::new(),
        });
        let start = Instant::now();
        if let Ok(Ok(l)) = catch_unwind(AssertUnwindSafe(|| list(&vol, id, format, oexplore_engine::container::CrcPolicy::Max(64 << 20), &oexplore_engine::container::Passwords::default(), &AtomicBool::new(false)))) {
            listed += (!l.children.is_empty()) as u64;
            children += l.children.len();
        }
        let took = start.elapsed();
        for p in panics.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            failures.push(format!("{} graine {seed} : panique « {p} »", format.label()));
        }
        if took > budget {
            failures.push(format!("{} graine {seed} : {took:?}, au-delà de {budget:?}", format.label()));
        }
    }
    let _ = std::panic::take_hook();
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("conteneurs : {listed}/{variants} variantes avec des enfants, {children} enfants au total");
    assert!(failures.is_empty(), "{} cas en échec :\n{}", failures.len(), failures.join("\n"));
}

/// Décompresseurs WOF (XPRESS, LZX) sur des flux `WofCompressedData` réels
/// altérés : ni panique, ni débordement, ni lecture hors limites.
#[test]
fn decompresseurs_wof_sans_panique() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    use oexplore_engine::fs::wof::{chunk_bounds, WofAlgo};
    let dir = std::env::temp_dir().join(format!("oexplore-robustesse-w-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wof.img");
    std::fs::write(&path, load("wof.img")).unwrap();
    let ev = open_evidence(&path, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let mut streams = Vec::new();
    for (name, algo) in [("xpress4k", WofAlgo::Xpress4k), ("xpress8k", WofAlgo::Xpress8k), ("xpress16k", WofAlgo::Xpress16k), ("lzx", WofAlgo::Lzx)] {
        let file = vol.catalog.find_path(&format!("/Windows/{name}.bin")).unwrap();
        let raw = vol.catalog.find_path(&format!("/Windows/{name}.bin:WofCompressedData")).unwrap();
        streams.push((algo, vol.node(file).size, vol.read_head(raw, 1 << 20).unwrap()));
    }
    let variants: u64 = std::env::var("OEXPLORE_MUTATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(8) * 25;
    let seed0: u64 = std::env::var("OEXPLORE_GRAINE").ok().and_then(|v| v.parse().ok()).unwrap_or(0x0F0F_C0DE);
    let mut failures = Vec::new();
    let mut decoded = 0u64;
    for v in 0..variants {
        let seed = (seed0 ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
        let mut rng = Rng(seed);
        let (algo, size, original) = &streams[rng.below(streams.len())];
        let mut data = original.clone();
        let count = 1 + rng.below(16);
        mutate(&mut data, &mut rng, count, &[]);
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let n = size.div_ceil(algo.chunk_size() as u64);
            let mut ok = 0u64;
            for i in 0..n {
                let mut entry = |k: u64, w: usize| -> Option<u64> {
                    let at = usize::try_from(k).ok()?.checked_mul(w)?;
                    let mut b = [0u8; 8];
                    b[..w].copy_from_slice(data.get(at..at + w)?);
                    Some(u64::from_le_bytes(b))
                };
                let Some((s, e, u)) = chunk_bounds(*size, data.len() as u64, *algo, i, &mut entry) else { continue };
                let chunk = &data[s as usize..e as usize];
                if chunk.len() < u && algo.decompress(chunk, u).is_some_and(|d| d.len() == u) {
                    ok += 1;
                }
            }
            ok
        }));
        match outcome {
            Ok(n) => decoded += n,
            Err(_) => failures.push(format!("{} graine {seed} : panique", algo.label())),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("WOF : {variants} flux altérés, {decoded} blocs encore décodés");
    assert!(failures.is_empty(), "{} cas en échec :\n{}", failures.len(), failures.join("\n"));
}

/// En-têtes LUKS altérés, puis déverrouillage avec la bonne phrase de passe :
/// ni panique, ni allocation démesurée ; une dérivation de clé trop longue
/// (nombre d'itérations falsifié) s'interrompt par l'annulation.
#[test]
fn luks_altere_sans_panique() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    use std::sync::atomic::Ordering;
    let variants: u64 = std::env::var("OEXPLORE_MUTATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(8) * 3;
    let seed0: u64 = std::env::var("OEXPLORE_GRAINE").ok().and_then(|v| v.parse().ok()).unwrap_or(0x01AC_50FF);
    let dir = std::env::temp_dir().join(format!("oexplore-robustesse-l-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let images = [load("luks1.img"), load("luks2.img")];
    let mut failures = Vec::new();
    let mut opened = 0u64;
    for v in 0..variants {
        let seed = (seed0 ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
        let mut rng = Rng(seed);
        let which = rng.below(2);
        let mut data = images[which].clone();
        // Altérations dans l'en-tête et le JSON (LUKS2 : les 16 premiers Kio).
        let head = if which == 0 { 592 } else { 16384 };
        let count = 1 + rng.below(6);
        for _ in 0..count {
            let i = rng.below(head);
            data[i] = match rng.below(4) {
                0 => rng.next() as u8,
                1 => data[i].wrapping_add(1),
                2 => b'9',
                _ => 0,
            };
        }
        let path = dir.join(format!("luks{which}.img"));
        std::fs::write(&path, &data).unwrap();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let Ok(ev) = open_evidence(&path, &|_, _, _| {}) else { return false };
            if ev.volumes.first().is_none_or(|vol| vol.unlock.is_none()) {
                return false;
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let flag = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(5));
                flag.store(true, Ordering::Relaxed);
            });
            ev.unlock(0, "phrase secrète", &cancel, &|_, _| {}).is_ok()
        }));
        match outcome {
            Ok(ok) => opened += ok as u64,
            Err(_) => failures.push(format!("luks{} graine {seed} : panique", which + 1)),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("LUKS : {variants} en-têtes altérés, {opened} encore déverrouillés");
    assert!(failures.is_empty(), "{} cas en échec :\n{}", failures.len(), failures.join("\n"));
}

/// Point 25 de la revue : les mutations au hasard avaient manqué deux défauts
/// des secteurs d'amorçage NTFS (octet 0x0D). Ici, chaque champ des secteurs
/// d'amorçage et des superblocs reçoit tour à tour des valeurs limites
/// (0, 1, demi-plage, maximum ; pour un octet, aussi 0x80, 0x81, 0xC1, 0xE0,
/// 0xF4), puis l'image est ouverte et parcourue. Ni panique, ni blocage.
#[test]
fn champs_des_secteurs_d_amorcage_aux_limites() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // (image, position du secteur d'amorçage ou du superbloc, champs (position, taille en octets)).
    type Fields = &'static [(usize, usize)];
    let ntfs: Fields = &[(0x0B, 2), (0x0D, 1), (0x0E, 2), (0x15, 1), (0x18, 2), (0x1A, 2), (0x1C, 4), (0x28, 8), (0x30, 8), (0x38, 8), (0x40, 1), (0x44, 1)];
    let fat: Fields = &[(0x0B, 2), (0x0D, 1), (0x0E, 2), (0x10, 1), (0x11, 2), (0x13, 2), (0x16, 2), (0x18, 2), (0x1A, 2), (0x1C, 4), (0x20, 4), (0x24, 4), (0x2C, 4), (0x30, 2), (0x32, 2)];
    let ext: Fields = &[(0, 4), (4, 4), (20, 4), (24, 4), (32, 4), (40, 4), (76, 4), (88, 2), (92, 4), (96, 4), (100, 4), (0xFE, 2), (0x150, 4)];
    let cases: [(&str, usize, Fields); 4] = [("ntfs.img", 0, ntfs), ("ntfs64k.img", 0, ntfs), ("fat.img", 0, fat), ("ext4.img", 1024, ext)];
    let dir = std::env::temp_dir().join(format!("oexplore-robustesse-champs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let budget = Duration::from_secs(60);
    let panics: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = panics.clone();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let msg = info.payload().downcast_ref::<String>().cloned().or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        sink.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{msg} ({at})"));
    }));
    let mut failures = Vec::new();
    let mut tried = 0usize;
    for (name, base, fields) in cases {
        let original = load(name);
        for &(at, size) in fields {
            let values: Vec<u64> = match size {
                1 => vec![0, 1, 0x7F, 0x80, 0x81, 0xC1, 0xE0, 0xF4, 0xFF],
                2 => vec![0, 1, 0x8000, 0xFFFF],
                4 => vec![0, 1, 0x8000_0000, 0xFFFF_FFFF],
                _ => vec![0, 1, 1 << 63, u64::MAX],
            };
            for value in values {
                let mut data = original.clone();
                data[base + at..base + at + size].copy_from_slice(&value.to_le_bytes()[..size]);
                let path = dir.join(name);
                std::fs::write(&path, &data).unwrap();
                let start = Instant::now();
                let _ = catch_unwind(AssertUnwindSafe(|| exercise(&path)));
                tried += 1;
                for p in panics.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
                    failures.push(format!("{name} champ 0x{at:X} ({size} octet(s)) = 0x{value:X} : panique « {p} »"));
                }
                if start.elapsed() > budget {
                    failures.push(format!("{name} champ 0x{at:X} = 0x{value:X} : {:?}, au-delà de {budget:?}", start.elapsed()));
                }
            }
        }
    }
    eprintln!("{tried} variantes de champs essayées");
    let _ = std::panic::take_hook();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{} cas en échec :\n{}", failures.len(), failures.join("\n"));
}

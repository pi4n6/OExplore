//! Objets enfants des conteneurs, et lecture des documents bureautiques.
//! Les archives sont fabriquées ici, octet par octet, sauf celles qu'il faut
//! tenir d'outils tiers (archives ZIP chiffrées : `tests/fixtures`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::catalog::{Catalog, DataLoc, Node, Run, Status, Volume, F_ARCHIVE_ENCRYPTED, F_EMBEDDED, F_EMBED_RAW, ROOT};
use oexplore_engine::container::{self, Options};
use oexplore_engine::office::{self, Block, PartKind, Style};
use oexplore_engine::source::{ImageFormat, MemSource, Source};
use oexplore_engine::volume::{FsKind, Scheme};
use oexplore_engine::{open_logical, Evidence};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-conteneurs-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn crc32(data: &[u8]) -> u32 {
    let mut h = flate2::Crc::new();
    h.update(data);
    h.sum()
}

/// ZIP minimal : (nom, contenu, compressé ?).
fn zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, packed) in files {
        let body = if *packed { deflate(data) } else { data.to_vec() };
        let method: u16 = if *packed { 8 } else { 0 };
        let local = out.len() as u32;
        let header = |sig: &[u8], central: bool| {
            let mut h = sig.to_vec();
            if central {
                h.extend(20u16.to_le_bytes());
            }
            h.extend(20u16.to_le_bytes());
            h.extend(0x0800u16.to_le_bytes()); // noms en UTF-8
            h.extend(method.to_le_bytes());
            h.extend(0x6000u16.to_le_bytes()); // 12:00:00
            h.extend(0x5865u16.to_le_bytes()); // 2024-03-05
            h.extend(crc32(data).to_le_bytes());
            h.extend((body.len() as u32).to_le_bytes());
            h.extend((data.len() as u32).to_le_bytes());
            h.extend((name.len() as u16).to_le_bytes());
            h.extend(0u16.to_le_bytes());
            if central {
                h.extend([0u8; 6]); // commentaire, disque, attributs internes
                h.extend(0u32.to_le_bytes()); // attributs externes
                h.extend(local.to_le_bytes());
            }
            h.extend(name.as_bytes());
            h
        };
        out.extend(header(b"PK\x03\x04", false));
        out.extend(&body);
        central.extend(header(b"PK\x01\x02", true));
    }
    let cd_off = out.len() as u32;
    out.extend(&central);
    out.extend(b"PK\x05\x06");
    out.extend([0u8; 4]);
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((central.len() as u32).to_le_bytes());
    out.extend(cd_off.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

/// TAR ustar minimal.
fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&c| c as u32).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend(h);
        out.extend(*data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend([0u8; 1024]);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::GzBuilder::new().filename("origine.txt").write(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Fichier OLE minimal (secteurs de 512) : un grand flux en secteurs normaux,
/// un petit dans le mini-flux, et un stockage vide.
fn ole(big: &[u8], small: &[u8]) -> Vec<u8> {
    ole_named(("Grand", big), ("Petit", small))
}

/// Même chose, avec les noms des deux flux.
fn ole_named((big_name, big): (&str, &[u8]), (small_name, small): (&str, &[u8])) -> Vec<u8> {
    const END: u32 = 0xFFFF_FFFE;
    const FREE: u32 = 0xFFFF_FFFF;
    // Disposition : 0 FAT, 1 répertoire, 2 mini-FAT, puis le grand flux, puis le mini-flux.
    let big_start = 3u32;
    let big_n = big.len().div_ceil(512) as u32;
    let mini_start = big_start + big_n;
    let mini_len = small.len().div_ceil(64) * 64;
    let mini_n = mini_len.div_ceil(512) as u32;
    let chain = |table: &mut Vec<u32>, start: u32, n: u32| {
        for i in 0..n {
            table[(start + i) as usize] = if i + 1 == n { END } else { start + i + 1 };
        }
    };
    let mut fat = vec![FREE; 128];
    fat[0] = 0xFFFF_FFFD;
    fat[1] = END;
    fat[2] = END;
    chain(&mut fat, big_start, big_n);
    chain(&mut fat, mini_start, mini_n);
    let mut minifat = vec![FREE; 128];
    chain(&mut minifat, 0, small.len().div_ceil(64) as u32);
    let entry = |name: &str, kind: u8, right: u32, child: u32, start: u32, size: u64| {
        let mut e = [0u8; 128];
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        e[..units.len()].copy_from_slice(&units);
        e[0x40..0x42].copy_from_slice(&((units.len() + 2) as u16).to_le_bytes());
        e[0x42] = kind;
        e[0x43] = 1;
        e[0x44..0x48].copy_from_slice(&FREE.to_le_bytes());
        e[0x48..0x4C].copy_from_slice(&right.to_le_bytes());
        e[0x4C..0x50].copy_from_slice(&child.to_le_bytes());
        e[0x74..0x78].copy_from_slice(&start.to_le_bytes());
        e[0x78..0x80].copy_from_slice(&size.to_le_bytes());
        e
    };
    let mut out = vec![0u8; 512];
    out[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    out[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes());
    out[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
    out[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
    out[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
    out[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
    out[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // secteurs de FAT
    out[0x30..0x34].copy_from_slice(&1u32.to_le_bytes()); // répertoire
    out[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
    out[0x3C..0x40].copy_from_slice(&2u32.to_le_bytes()); // mini-FAT
    out[0x40..0x44].copy_from_slice(&1u32.to_le_bytes());
    out[0x44..0x48].copy_from_slice(&END.to_le_bytes());
    for i in 1..109 {
        out[0x4C + i * 4..0x50 + i * 4].copy_from_slice(&FREE.to_le_bytes());
    }
    out[0x4C..0x50].copy_from_slice(&0u32.to_le_bytes());
    out.extend(fat.iter().flat_map(|v| v.to_le_bytes()));
    out.extend(entry("Root Entry", 5, FREE, 1, mini_start, mini_len as u64));
    out.extend(entry(big_name, 2, 2, FREE, big_start, big.len() as u64));
    out.extend(entry(small_name, 2, 3, FREE, 0, small.len() as u64));
    out.extend(entry("Dossier", 1, FREE, FREE, 0, 0));
    out.extend(minifat.iter().flat_map(|v| v.to_le_bytes()));
    let mut b = big.to_vec();
    b.resize(big_n as usize * 512, 0);
    out.extend(b);
    let mut m = small.to_vec();
    m.resize(mini_n as usize * 512, 0);
    out.extend(m);
    out
}

fn expand_all(ev: &Evidence, opts: &Options) -> container::Expanded {
    let targets: Vec<(usize, u32)> = ev.volumes.iter().enumerate().flat_map(|(v, vol)| (1..vol.catalog.nodes.len() as u32).map(move |i| (v, i))).collect();
    container::expand(ev, &targets, opts, &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {})
}

#[test]
fn archives_imbriquees_en_mode_logique() {
    let dir = scratch("logique");
    let big: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    let inner = zip(&[("profond/secret.txt", b"au fond", true)]);
    let archive = zip(&[("docs/note.txt", b"bonjour le monde", false), ("docs/gros.bin", &big, true), ("imbrique.zip", &inner, false)]);
    let tarball = tar(&[("lot/archive.zip", &archive), ("lot/lisez-moi.txt", b"texte")]);
    fs::write(dir.join("paquet.tar.gz"), gzip(&tarball)).unwrap();
    fs::write(dir.join("ordinaire.txt"), b"rien a extraire").unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    let ev2 = out.ev.expect("des enfants ajoutés");
    assert_eq!(out.report.containers, 4, "{}", out.report.summary()); // gzip, tar, zip, zip imbriqué
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));

    // Les anciennes clés gardent leur sens ; les enfants sont virtuels et marqués.
    let parent = find("/paquet.tar.gz");
    assert_eq!(ev.volumes[0].catalog.path(parent), "/paquet.tar.gz");
    let tar_child = find("/paquet.tar.gz/origine.txt");
    assert_eq!(vol.node(tar_child).size, tarball.len() as u64);
    assert_eq!(vol.node(tar_child).status, Status::Virtual);
    assert!(vol.node(tar_child).flags & F_EMBEDDED != 0);
    assert_eq!(vol.catalog.container_of(tar_child), Some(parent));
    assert!(vol.catalog.is_branch(parent));

    let note = find("/paquet.tar.gz/origine.txt/lot/archive.zip/docs/note.txt");
    assert_eq!(vol.read_head(note, 100).unwrap(), b"bonjour le monde");
    assert_eq!(vol.node(note).modified, Some(oexplore_engine::catalog::days_from_civil(2024, 3, 5) * 86_400 + 12 * 3600));
    let gros = find("/paquet.tar.gz/origine.txt/lot/archive.zip/docs/gros.bin");
    assert_eq!(vol.read_head(gros, usize::MAX).unwrap(), big);
    // Lecture au milieu d'un enfant décompressé.
    let mut part = [0u8; 32];
    assert_eq!(vol.read_node(gros, 150_000, &mut part).unwrap(), 32);
    assert_eq!(&part[..], &big[150_000..150_032]);
    let secret = find("/paquet.tar.gz/origine.txt/lot/archive.zip/imbrique.zip/profond/secret.txt");
    assert_eq!(vol.read_head(secret, 100).unwrap(), b"au fond");
    // Dossier d'archive : virtuel, et parcouru par `descendants`.
    let docs = find("/paquet.tar.gz/origine.txt/lot/archive.zip/docs");
    assert!(vol.node(docs).is_dir && vol.node(docs).status == Status::Virtual);
    let mut all = Vec::new();
    vol.catalog.descendants(ROOT, &mut all);
    assert!(all.contains(&secret));
    // Un conteneur déjà extrait ne l'est pas deux fois.
    let again = expand_all(&ev2, &Options::default());
    assert!(again.ev.is_none());
    // Sans récursivité : une seule couche.
    let flat = expand_all(&ev, &Options { recursive: false, ..Default::default() });
    assert_eq!(flat.report.containers, 1);
    let _ = fs::remove_dir_all(&dir);
}

/// Une extraction n'a plus de limite globale (« Limite d'objets atteinte :
/// l'extraction s'est arrêtée ») : une archive piégée n'arrête que la fouille
/// de ses propres conteneurs, les autres fichiers sont extraits à fond.
/// Une entrée d'archive nommée comme l'espace non alloué est un fichier comme
/// un autre : typée, et son texte indexé.
#[test]
fn entree_nommee_comme_l_espace_non_alloue() {
    let dir = scratch("homonyme");
    fs::write(dir.join("a.zip"), zip(&[(oexplore_engine::UNALLOCATED_NAME, b"%PDF-1.4\nrien\n%%EOF\n", false)])).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let ev = expand_all(&ev, &Options::default()).ev.unwrap();
    let vol = &ev.volumes[0];
    let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == oexplore_engine::UNALLOCATED_NAME).unwrap();
    assert!(!vol.node(id).is_raw_area() && !oexplore_engine::texte::est_non_alloue(vol, id));
    assert_eq!(oexplore_engine::sig::identify_in(vol, id).0.type_name(), "PDF");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_piegee_sans_arreter_les_autres() {
    let dir = scratch("piege");
    // Douze archives de cent fichiers vides chacune, comprimées dans une seule.
    let noms: Vec<String> = (0..100).map(|i| format!("{i:03}")).collect();
    let couche = zip(&noms.iter().map(|n| (n.as_str(), &b""[..], false)).collect::<Vec<_>>());
    let couches: Vec<String> = (0..12).map(|i| format!("c{i:02}.zip")).collect();
    let piege = zip(&couches.iter().map(|n| (n.as_str(), &couche[..], true)).collect::<Vec<_>>());
    assert!(piege.len() / 64 < 300, "{} octets", piege.len());
    fs::write(dir.join("a-piege.zip"), &piege).unwrap();
    // Rangée après elle, une archive ordinaire et son contenu imbriqué.
    let interne = zip(&[("au-fond.txt", b"trouve", true)]);
    fs::write(dir.join("b-saine.zip"), zip(&[("x/interne.zip", &interne, true), ("y.txt", b"y", false)])).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let opts = Options { max_per_target: 300, ..Default::default() };
    // Le plafond tombe au même endroit quel que soit le nombre de fils : ce qu'un
    // autre fil a examiné d'avance au-delà n'est pas gardé.
    for fils in [1, 2, 6] {
        oexplore_engine::limits::set_threads(fils);
        let out = expand_all(&ev, &opts);
        assert_eq!(out.report.children, 12 + 300 + 3, "{fils} fils");
    }
    oexplore_engine::limits::set_threads(4);
    let out = expand_all(&ev, &opts);
    oexplore_engine::limits::set_threads(0);
    let ev2 = out.ev.unwrap();
    let paths = |ev: &Evidence| -> Vec<String> { (1..ev.volumes[0].catalog.nodes.len() as u32).map(|i| ev.volumes[0].catalog.path(i)).collect() };
    let p = paths(&ev2);
    assert!(p.contains(&"/b-saine.zip/x/interne.zip/au-fond.txt".to_string()), "l'archive saine est extraite à fond : {}", out.report.summary());
    // Piège : ses douze couches, puis trois d'entre elles (au-delà de 300), pas les suivantes.
    assert_eq!(p.iter().filter(|x| x.starts_with("/a-piege.zip/")).count(), 12 + 300);
    assert!(out.report.problems.iter().any(|x| x.contains("/a-piege.zip") && x.contains("archive piégée ?")), "{:?}", out.report.problems);
    assert_eq!(out.report.problems.len(), 1);
    assert!(!out.report.interrupted && out.report.memory_full.is_none());

    // Relancée, l'extraction ouvre ce qui restait : chaque fichier a sa propre mesure.
    let suite = expand_all(&ev2, &opts);
    assert_eq!(paths(&suite.ev.unwrap()).iter().filter(|x| x.starts_with("/a-piege.zip/")).count(), 12 + 1200);
    // Sans piège déclaré, tout vient du premier coup.
    let tout = expand_all(&ev, &Options::default());
    assert!(tout.report.problems.is_empty() && tout.report.children == 12 + 1200 + 3, "{}", tout.report.summary());
    let _ = fs::remove_dir_all(&dir);
}

/// Les objets sont rangés dans l'arborescence par lots : quelle que soit leur
/// taille, mêmes éléments, mêmes numéros, mêmes contenus. Et le contenu d'un
/// objet se lit à travers toutes les passes suivantes, sans que le volume
/// d'avant chacune reste en mémoire.
#[test]
fn rangement_par_lots() {
    let dir = scratch("lots");
    for i in 0..6 {
        let texte = format!("contenu {i} ").repeat(400);
        let interne = zip(&[("fond.txt", texte.as_bytes(), true), ("brut.txt", texte.as_bytes(), false)]);
        fs::write(dir.join(format!("{i}.tar.gz")), gzip(&tar(&[("d/interne.zip", &interne), ("d/note.txt", texte.as_bytes())]))).unwrap();
    }
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vue = |opts: &Options| -> Vec<(String, Vec<u8>)> {
        let ev = expand_all(&ev, opts).ev.unwrap();
        let v = &ev.volumes[0];
        (1..v.catalog.nodes.len() as u32).map(|i| (v.catalog.path(i), if v.node(i).is_dir { Vec::new() } else { v.read_head(i, usize::MAX).unwrap() })).collect()
    };
    let reference = vue(&Options::default());
    assert!(reference.iter().any(|(p, c)| p == "/3.tar.gz/origine.txt/d/interne.zip/fond.txt" && c.starts_with(b"contenu 3 contenu 3 ")), "{:?}", reference.iter().map(|x| &x.0).collect::<Vec<_>>());
    for batch in [1, 2, 5] {
        let mut lots = vue(&Options { batch, ..Default::default() });
        let mut attendu = reference.clone();
        lots.sort();
        attendu.sort();
        assert_eq!(lots, attendu, "lots de {batch}");
    }
    // P3 de la revue du 27 décembre : sur plusieurs fils, les objets portent les
    // mêmes numéros que sur un seul, quelle que soit la taille des lots.
    for batch in [1, 3, 50_000] {
        let opts = Options { batch, ..Default::default() };
        let sur = |fils: usize| {
            oexplore_engine::limits::set_threads(fils);
            let v = vue(&opts);
            oexplore_engine::limits::set_threads(0);
            v
        };
        let seul = sur(1);
        for fils in [2, 3, 8] {
            assert_eq!(sur(fils), seul, "lots de {batch}, {fils} fils");
        }
    }
    // Une passe après l'autre : les lecteurs s'enchaînent.
    let mut cur = open_logical(&dir, &|_, _, _| {}).unwrap();
    for _ in 0..4 {
        if let Some(next) = expand_all(&cur, &Options { recursive: false, ..Default::default() }).ev {
            cur = next;
        }
    }
    let v = &cur.volumes[0];
    // (`find_path` ne suit pas les éléments virtuels.)
    let id = (1..v.catalog.nodes.len() as u32).find(|&i| v.catalog.path(i) == "/5.tar.gz/origine.txt/d/interne.zip/fond.txt").unwrap();
    assert_eq!(v.read_head(id, 10).unwrap(), b"contenu 5 ");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn enfant_stocke_sur_extents_fragmentes() {
    // Un ZIP coupé en deux fragments du volume, dans le désordre.
    let archive = zip(&[("a.txt", b"premier fichier, stocke tel quel", false), ("b.txt", &b"x".repeat(5000), true)]);
    let cut = 40;
    let mut disk = vec![0xEEu8; 8192];
    disk[4096..4096 + archive.len() - cut].copy_from_slice(&archive[cut..]);
    disk[100..100 + cut].copy_from_slice(&archive[..cut]);
    let src: Source = Arc::new(MemSource(Arc::from(disk)));
    let mut catalog = Catalog::new();
    let mut node = Node::dir(ROOT, "archive.zip", Status::Allocated);
    node.is_dir = false;
    node.size = archive.len() as u64;
    node.data = DataLoc::Runs(Arc::from(vec![
        Run { offset: 100, len: cut as u64, sparse: false },
        Run { offset: 4096, len: (archive.len() - cut) as u64, sparse: false },
    ]));
    catalog.add(node);
    catalog.finish();
    let vol = Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len: 8192,
        part_type: "essai".into(),
        part_name: String::new(),
        fs: FsKind::Unknown,
        label: String::new(),
        cluster_size: 512,
        source: src.clone(),
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    };
    let ev = Evidence {
        path: "essai".into(),
        format: ImageFormat::Raw,
        source: src,
        scheme: Scheme::None,
        volumes: vec![Arc::new(vol)],
        meta: Vec::new(),
        disk_encryption: None,
        focus: None,
        stored_hashes: Vec::new(),
        acquisition_errors: Vec::new(),
        warnings: Vec::new(),
        verifier: None,
        disk: Default::default(),
    };
    let out = expand_all(&ev, &Options::default());
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    let a = vol.catalog.find_from(1, "a.txt").or_else(|| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "a.txt")).unwrap();
    // Stocké sans compression : l'enfant pointe directement sur les octets de la
    // preuve. Ses données (à l'octet 35 de l'archive) chevauchent la coupure.
    match &vol.node(a).data {
        DataLoc::Runs(r) => {
            assert_eq!(r.len(), 2);
            assert_eq!((r[0].offset, r[0].len), (135, 5));
            assert_eq!(r[1].offset, 4096);
        }
        other => panic!("extent attendu, trouvé {other:?}"),
    }
    assert_eq!(vol.read_head(a, 100).unwrap(), b"premier fichier, stocke tel quel");
    let b = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "b.txt").unwrap();
    assert_eq!(vol.read_head(b, usize::MAX).unwrap(), b"x".repeat(5000));
}

#[test]
fn fichier_ole_et_methode_inconnue() {
    let dir = scratch("ole");
    let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    fs::write(dir.join("composé.doc"), ole(&big, b"petit flux du mini-flux")).unwrap();
    // Entrée ZIP en Deflate64 (méthode 9), non prise en charge : octets bruts.
    let mut z = zip(&[("x.bin", b"abcdef", false)]);
    for i in 0..z.len() - 4 {
        if &z[i..i + 4] == b"PK\x03\x04" {
            z[i + 8] = 9;
        }
        if &z[i..i + 4] == b"PK\x01\x02" {
            z[i + 10] = 9;
        }
    }
    fs::write(dir.join("d64.zip"), z).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options { documents: true, ..Default::default() });
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    let find = |name: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == name).unwrap_or_else(|| panic!("{name} absent"));
    assert_eq!(vol.read_head(find("Grand"), usize::MAX).unwrap(), big);
    assert_eq!(vol.read_head(find("Petit"), 100).unwrap(), b"petit flux du mini-flux");
    assert!(vol.node(find("Dossier")).is_dir);
    let raw = find("x.bin");
    assert!(vol.node(raw).flags & F_EMBED_RAW != 0);
    assert_eq!(vol.read_head(raw, 100).unwrap(), b"abcdef");
    assert!(out.report.problems.iter().any(|p| p.contains("Deflate64")), "{:?}", out.report.problems);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn miniatures_d_un_thumbs_db() {
    let dir = scratch("thumbs");
    // Flux « 1 » : en-tête de 12 octets (sa taille, l'indice, la taille de l'image), puis le JPEG.
    let mut jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00".to_vec();
    jpeg.extend((0..6000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    jpeg.extend(b"\xFF\xD9");
    let mut thumb = Vec::new();
    for v in [12u32, 1, jpeg.len() as u32] {
        thumb.extend(v.to_le_bytes());
    }
    thumb.extend(&jpeg);
    // Catalog : en-tête de 16 octets, puis l'entrée n° 1 (date, nom du fichier d'origine).
    let mut catalog = Vec::new();
    catalog.extend(16u16.to_le_bytes());
    catalog.extend(7u16.to_le_bytes());
    for v in [1u32, 96, 96] {
        catalog.extend(v.to_le_bytes());
    }
    let name: Vec<u8> = "vacances.png".encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
    catalog.extend((16 + name.len() as u32 + 4).to_le_bytes());
    catalog.extend(1u32.to_le_bytes());
    catalog.extend(133_500_000_000_000_000u64.to_le_bytes()); // FILETIME : 2024
    catalog.extend(&name);
    catalog.extend([0u8; 4]);
    fs::write(dir.join("Thumbs.db"), ole_named(("1", &thumb), ("Catalog", &catalog))).unwrap();

    // Une base de miniatures se fouille sans l'option « documents ».
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    assert_eq!(out.report.formats, vec![("Thumbs.db", 1)], "{}", out.report.summary());
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    let mini = find("/Thumbs.db/Miniatures/vacances.png.jpg");
    assert_eq!(vol.read_head(mini, usize::MAX).unwrap(), jpeg);
    assert_eq!(vol.node(mini).modified, oexplore_engine::catalog::filetime_to_unix(133_500_000_000_000_000));
    // Les flux bruts restent visibles, à part.
    assert_eq!(vol.read_head(find("/Thumbs.db/Structure OLE/1"), usize::MAX).unwrap(), thumb);
    let _ = fs::remove_dir_all(&dir);
}

/// Enregistrement BLIP OfficeArt : en-tête (instance, type, longueur), puis `body`.
fn blip(inst: u16, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut r = (inst << 4).to_le_bytes().to_vec();
    r.extend(kind.to_le_bytes());
    r.extend((body.len() as u32).to_le_bytes());
    r.extend(body);
    r
}

#[test]
fn images_des_documents_office_97_2003() {
    let dir = scratch("blip");
    let noise = |seed: u32, n: usize| -> Vec<u8> { (0..n as u32).map(|i| (i.wrapping_add(seed).wrapping_mul(2_654_435_761) >> 13) as u8).collect() };
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(noise(1, 300));
    let mut jpeg = b"\xFF\xD8\xFF\xE0".to_vec();
    jpeg.extend(noise(2, 400));
    // EMF : type 1, signature « EMF » à l'octet 40 ; compressé (zlib) dans l'enregistrement.
    let mut emf = 1u32.to_le_bytes().to_vec();
    emf.extend(noise(3, 36));
    emf.extend(b" EMF");
    emf.extend(noise(4, 500));
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&emf).unwrap();
    let emf_z = z.finish().unwrap();
    let mut dib = 40u32.to_le_bytes().to_vec();
    dib.extend(2u32.to_le_bytes());
    dib.extend(2u32.to_le_bytes());
    dib.extend(1u16.to_le_bytes());
    dib.extend(24u16.to_le_bytes());
    dib.extend([0u8; 24]);
    dib.extend(noise(5, 16));
    let uid = [0x5Au8; 16];
    let with_tag = |uids: usize, data: &[u8]| -> Vec<u8> { [&uid.repeat(uids)[..], &[0xFF], data].concat() };
    // Flux « Data » de Word : du remplissage, puis les images (le JPEG avec deux identifiants).
    let mut data = noise(9, 100);
    data.extend(blip(0x6E0, 0xF01E, &with_tag(1, &png)));
    data.extend(noise(10, 37));
    data.extend(blip(0x46B, 0xF01D, &with_tag(2, &jpeg)));
    let mut meta = uid.to_vec();
    meta.extend((emf.len() as u32).to_le_bytes());
    meta.extend([0u8; 24]);
    meta.extend((emf_z.len() as u32).to_le_bytes());
    meta.extend([0x00, 0xFE]);
    meta.extend(&emf_z);
    data.extend(blip(0x3D4, 0xF01A, &meta));
    data.extend(blip(0x7A8, 0xF01F, &with_tag(1, &dib)));
    // Au moins 4 Kio : un flux plus court se lirait dans le mini-flux.
    data.extend(noise(11, 4096));
    fs::write(dir.join("lettre.doc"), ole_named(("Data", &data), ("WordDocument", b"texte du document"))).unwrap();

    // Classeur : une image de 20 000 octets dans le groupe de dessin, coupée en
    // enregistrements BIFF MSODRAWINGGROUP puis CONTINUE de 8 224 octets au plus.
    let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
    big.extend(noise(6, 20_000));
    let group = blip(0x6E0, 0xF01E, &with_tag(1, &big));
    let mut wb = Vec::new();
    let record = |wb: &mut Vec<u8>, kind: u16, body: &[u8]| {
        wb.extend(kind.to_le_bytes());
        wb.extend((body.len() as u16).to_le_bytes());
        wb.extend(body);
    };
    record(&mut wb, 0x0809, &[0u8; 16]);
    for (i, part) in group.chunks(8224).enumerate() {
        record(&mut wb, if i == 0 { 0x00EB } else { 0x003C }, part);
    }
    record(&mut wb, 0x000A, &[]);
    fs::write(dir.join("comptes.xls"), ole_named(("Workbook", &wb), ("\u{5}SummaryInformation", b"resume"))).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    let read = |p: &str| {
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
        vol.read_head(id, usize::MAX).unwrap()
    };
    assert_eq!(read("/lettre.doc/Images/image 1.png"), png);
    assert_eq!(read("/lettre.doc/Images/image 2.jpg"), jpeg);
    assert_eq!(read("/lettre.doc/Images/image 3.emf"), emf);
    let bmp = read("/lettre.doc/Images/image 4.bmp");
    assert_eq!((&bmp[..2], &bmp[14..]), (&b"BM"[..], &dib[..]));
    assert_eq!(u32::from_le_bytes(bmp[10..14].try_into().unwrap()), 54);
    assert_eq!(read("/comptes.xls/Images/image 1.png"), big);
    // Les flux bruts restent là, à leur place habituelle.
    assert_eq!(read("/lettre.doc/Data"), data);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detection_des_formats() {
    assert_eq!(container::detect(b"PK\x03\x04", "docx"), Some(container::Format::Zip));
    assert_eq!(container::detect(b"\x1F\x8B\x08\x00", ""), Some(container::Format::Gzip));
    assert_eq!(container::detect(b"!<arch>\ndebian", "deb"), Some(container::Format::Ar));
    assert_eq!(container::detect(&tar(&[("a", b"b")]), "bin"), Some(container::Format::Tar));
    assert_eq!(container::detect(b"BZh91AY&SY", ""), Some(container::Format::Bzip2));
    assert_eq!(container::detect(b"BZhx", ""), None);
    assert_eq!(container::detect(b"bonjour", "txt"), None);
    assert_eq!(container::split_path("a/../b\\c//./d"), vec!["a", "(..)", "b", "c", "d"]);
}

// ------------------------------------------------------------- bureautique

const DOCX_STYLES: &str = r#"<?xml version="1.0"?><w:styles xmlns:w="w"><w:style w:styleId="Titre1"><w:name w:val="heading 1"/></w:style></w:styles>"#;
const DOCX_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="w"><w:body>
<w:p><w:pPr><w:pStyle w:val="Titre1"/><w:tabs><w:tab w:val="left" w:pos="100"/></w:tabs></w:pPr><w:r><w:t>Introduction</w:t></w:r></w:p>
<w:p><w:r><w:t xml:space="preserve">Café &amp; </w:t></w:r><w:del><w:r><w:delText>ancien</w:delText></w:r></w:del><w:r><w:tab/><w:t>nouveau</w:t></w:r></w:p>
<w:tbl><w:tr><w:tc><w:p><w:r><w:t>A1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
<w:p><w:pPr><w:numPr><w:ilvl w:val="1"/></w:numPr></w:pPr><w:r><w:t>puce</w:t></w:r></w:p>
</w:body></w:document>"#;

#[test]
fn document_word_ooxml() {
    let core = r#"<cp:coreProperties xmlns:cp="c" xmlns:dc="d" xmlns:dcterms="t"><dc:creator>Alice</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy><dcterms:created>2024-01-02T03:04:05Z</dcterms:created></cp:coreProperties>"#;
    let bytes = zip(&[
        ("word/document.xml", DOCX_BODY.as_bytes(), true),
        ("word/styles.xml", DOCX_STYLES.as_bytes(), true),
        ("docProps/core.xml", core.as_bytes(), false),
    ]);
    let doc = office::open(&bytes, "docx").unwrap();
    assert!(doc.kind.contains("DOCX"));
    assert!(doc.props.contains(&("Auteur".into(), "Alice".into())));
    assert!(doc.props.contains(&("Dernier auteur".into(), "Bob".into())));
    assert!(doc.props.contains(&("Créé".into(), "2024-01-02 03:04:05 UTC".into())));
    let blocks = &doc.parts[0].blocks;
    assert!(matches!(&blocks[0], Block::Para { text, style: Style::Heading(1) } if text == "Introduction"));
    assert!(matches!(&blocks[1], Block::Para { text, .. } if text == "Café & ⟦ancien⟧\tnouveau"), "{:?}", blocks[1]);
    assert!(matches!(&blocks[2], Block::Table(rows) if rows == &vec![vec!["A1".to_string(), "B1".to_string()]]));
    assert!(matches!(&blocks[3], Block::Para { style: Style::List(1), .. }));
    assert!(doc.notes.iter().any(|n| n.contains("supprimé")));
}

#[test]
fn classeur_excel_ooxml() {
    let wb = r#"<workbook xmlns:r="r"><workbookPr/><sheets><sheet name="Données" sheetId="1" r:id="rId1"/><sheet name="Cachée" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"#;
    let rels = r#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>"#;
    let sst = r#"<sst><si><t>Nom</t></si><si><r><t>Mon</t></r><r><t>tant</t></r></si></sst>"#;
    let styles = r#"<styleSheet><numFmts><numFmt numFmtId="164" formatCode="dd/mm/yyyy"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="164"/></cellXfs></styleSheet>"#;
    let s1 = r#"<worksheet><sheetData><row r="2"><c r="B2" t="s"><v>0</v></c><c r="C2" t="s"><v>1</v></c></row><row r="3"><c r="B3" t="inlineStr"><is><t>x</t></is></c><c r="C3"><v>12.5</v></c><c r="D3" s="1"><v>45000</v></c></row></sheetData></worksheet>"#;
    let s2 = r#"<worksheet><sheetData><row r="1"><c r="A1" t="b"><v>1</v></c></row></sheetData></worksheet>"#;
    let bytes = zip(&[
        ("xl/workbook.xml", wb.as_bytes(), true),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes(), true),
        ("xl/sharedStrings.xml", sst.as_bytes(), true),
        ("xl/styles.xml", styles.as_bytes(), true),
        ("xl/worksheets/sheet1.xml", s1.as_bytes(), true),
        ("xl/worksheets/sheet2.xml", s2.as_bytes(), true),
    ]);
    let doc = office::open(&bytes, "xlsx").unwrap();
    assert_eq!(doc.parts.len(), 2);
    assert_eq!(doc.parts[0].kind, PartKind::Sheet { first_row: 1, first_col: 1 });
    let Block::Table(rows) = &doc.parts[0].blocks[0] else { panic!() };
    assert_eq!(rows[0], vec!["Nom", "Montant", ""]);
    assert_eq!(rows[1], vec!["x", "12,5", "2023-03-15"]);
    assert!(doc.parts[1].hidden);
    let Block::Table(rows) = &doc.parts[1].blocks[0] else { panic!() };
    assert_eq!(rows[0], vec!["VRAI"]);
}

#[test]
fn texte_opendocument_et_rtf() {
    let content = r#"<office:document-content xmlns:office="o" xmlns:text="t" xmlns:table="b"><office:body><office:text>
<text:h text:outline-level="2">Chapitre</text:h><text:p>Un<text:s text:c="2"/>deux<text:tab/>trois</text:p>
<text:list><text:list-item><text:p>élément</text:p></text:list-item></text:list>
<table:table table:name="T"><table:table-row><table:table-cell><text:p>c1</text:p></table:table-cell><table:table-cell><text:p>c2</text:p></table:table-cell></table:table-row></table:table>
</office:text></office:body></office:document-content>"#;
    let meta = r#"<office:document-meta><office:meta><meta:initial-creator>Alice</meta:initial-creator><meta:editing-duration>PT1H30M</meta:editing-duration></office:meta></office:document-meta>"#;
    let bytes =
        zip(&[("mimetype", b"application/vnd.oasis.opendocument.text", false), ("content.xml", content.as_bytes(), true), ("meta.xml", meta.as_bytes(), true)]);
    let doc = office::open(&bytes, "odt").unwrap();
    assert!(doc.props.contains(&("Auteur".into(), "Alice".into())));
    assert!(doc.props.contains(&("Temps d'édition".into(), "90 min".into())));
    let b = &doc.parts[0].blocks;
    assert!(matches!(&b[0], Block::Para { text, style: Style::Heading(2) } if text == "Chapitre"));
    assert!(matches!(&b[1], Block::Para { text, .. } if text == "Un  deux\ttrois"));
    assert!(matches!(&b[2], Block::Para { style: Style::List(0), .. }));
    assert!(matches!(&b[3], Block::Table(r) if r[0] == vec!["c1", "c2"]));

    let rtf = br"{\rtf1\ansi\ansicpg1252{\fonttbl{\f0 Arial;}}{\info{\author Alice}{\creatim\yr2024\mo3\dy1\hr10\min5}}\pard Caf\'e9 \u8364?\par{\*\generator x}\intbl a\cell b\cell\row\pard fin\par}";
    let doc = office::open(rtf, "rtf").unwrap();
    assert!(doc.props.contains(&("Auteur".into(), "Alice".into())));
    let b = &doc.parts[0].blocks;
    assert!(matches!(&b[0], Block::Para { text, .. } if text == "Café €"), "{b:?}");
    assert!(b.iter().any(|x| matches!(x, Block::Table(r) if r[0] == vec!["a", "b"])), "{b:?}");
    assert!(b.iter().any(|x| matches!(x, Block::Para { text, .. } if text == "fin")));
}

/// Source d'enfant piégée : chaque lecture panique, comme un décodeur sur des données corrompues.
struct Piege;

impl container::ChildSource for Piege {
    fn read_all(&self, _: &Volume, _: u32) -> std::io::Result<Vec<u8>> {
        panic!("décodeur piégé")
    }
    fn read_head(&self, _: &Volume, _: u32, _: usize) -> Option<std::io::Result<Vec<u8>>> {
        panic!("décodeur piégé")
    }
}

#[test]
fn une_erreur_ne_bloque_pas_l_extraction() {
    let dir = scratch("piege");
    fs::write(dir.join("a.zip"), zip(&[("un.txt", b"premier", true)])).unwrap();
    fs::write(dir.join("b.piege"), b"BOOM : l'analyseur de l'appelant panique sur ce fichier").unwrap();
    fs::write(dir.join("c.piege"), b"PIEGE : ses enfants paniquent a la lecture").unwrap();
    fs::write(dir.join("d.zip"), zip(&[("deux.txt", b"second", false)])).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let targets: Vec<(usize, u32)> = (1..vol.catalog.nodes.len() as u32).map(|i| (0, i)).collect();
    let extra = |_: &Arc<Volume>, _: u32, head: &[u8], _: &AtomicBool| -> Option<Result<container::Listing, String>> {
        if head.starts_with(b"BOOM") {
            panic!("analyseur piégé");
        }
        head.starts_with(b"PIEGE").then(|| {
            let child = container::Child::file(vec!["enfant.bin".into()], 10, container::ChildData::Custom(Arc::new(Piege)));
            Ok(container::Listing { format: "piège", children: vec![child], notes: Vec::new() })
        })
    };
    let seen = std::sync::Mutex::new(Vec::new());
    let current = |v: &Volume, id: u32| seen.lock().unwrap().push(v.catalog.path(id));
    let out = container::expand(&ev, &targets, &Options::default(), &extra, &AtomicBool::new(false), &|_, _, _| {}, &current);

    // L'extraction est allée au bout : les deux ZIP et le conteneur piégé ont leurs enfants.
    assert_eq!(out.report.containers, 3, "{}", out.report.summary());
    assert!(!out.report.interrupted);
    // Le fichier qui fait paniquer l'analyseur devient une anomalie, avec son chemin.
    assert_eq!(out.report.problems.len(), 1, "{:?}", out.report.problems);
    assert!(out.report.problems[0].contains("/b.piege"), "{:?}", out.report.problems);
    // Chaque fichier a été annoncé avant son examen, piégés compris.
    let seen = seen.into_inner().unwrap();
    for p in ["/a.zip", "/b.piege", "/c.piege", "/d.zip"] {
        assert!(seen.iter().any(|s| s == p), "{p} non annoncé : {seen:?}");
    }
    // Lire l'enfant piégé échoue proprement, sans panique, en entier comme en tête.
    let ev2 = out.ev.unwrap();
    let vol2 = &ev2.volumes[0];
    let enfant = (1..vol2.catalog.nodes.len() as u32).find(|&i| vol2.catalog.path(i) == "/c.piege/enfant.bin").unwrap();
    assert!(vol2.read_head(enfant, 4096).is_err());
    let mut buf = [0u8; 10];
    assert!(vol2.read_node(enfant, 0, &mut buf).is_err());
    // Les autres enfants restent lisibles.
    let un = (1..vol2.catalog.nodes.len() as u32).find(|&i| vol2.catalog.path(i) == "/a.zip/un.txt").unwrap();
    assert_eq!(vol2.read_head(un, 100).unwrap(), b"premier");
}

#[test]
fn arret_demande_pendant_l_extraction() {
    let dir = scratch("arret");
    for i in 0..5 {
        fs::write(dir.join(format!("{i}.zip")), zip(&[("x.txt", b"x", false)])).unwrap();
    }
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let targets: Vec<(usize, u32)> = (1..vol.catalog.nodes.len() as u32).map(|i| (0, i)).collect();
    for fils in [1, 4] {
        oexplore_engine::limits::set_threads(fils);
        let cancel = AtomicBool::new(false);
        // Arrêt demandé pendant l'examen du deuxième fichier.
        let count = std::sync::atomic::AtomicUsize::new(0);
        let current = |_: &Volume, _: u32| {
            if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        };
        let out = container::expand(&ev, &targets, &Options::default(), &|_, _, _, _| None, &cancel, &|_, _, _| {}, &current);
        oexplore_engine::limits::set_threads(0);
        assert!(out.report.interrupted, "{}", out.report.summary());
        assert!(out.report.containers <= 2, "{}", out.report.summary());
    }
}

/// ZIP : CRC-32 recalculé (entrée altérée marquée), et entrée cachée hors du
/// répertoire central retrouvée par ses en-têtes locaux.
#[test]
fn zip_crc_et_entree_hors_repertoire() {
    let dir = scratch("zipcrc");
    // Trois entrées, dont la troisième sera retirée du répertoire central.
    let mut data = zip(&[("bon.txt", b"contenu intact", false), ("altere.txt", b"contenu d'origine", false), ("cache.txt", b"secret", false)]);
    // Altère un octet du contenu stocké de « altere.txt » (après son en-tête local de 30 + 10 octets).
    let at = data.windows(17).position(|w| w == b"contenu d'origine").unwrap();
    data[at] = b'C';
    // Retire la troisième entrée du répertoire central : nombre d'entrées 3 → 2.
    let eocd = data.len() - 22;
    let cd_off = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    // Entrées centrales : 46 octets plus le nom (« bon.txt », 7 ; « altere.txt », 10).
    let mut cut = data[..cd_off + (46 + 7) + (46 + 10)].to_vec();
    let cd_len = cut.len() - cd_off;
    cut.extend(b"PK\x05\x06");
    cut.extend([0u8; 4]);
    cut.extend(2u16.to_le_bytes());
    cut.extend(2u16.to_le_bytes());
    cut.extend((cd_len as u32).to_le_bytes());
    cut.extend((cd_off as u32).to_le_bytes());
    cut.extend(0u16.to_le_bytes());
    fs::write(dir.join("lot.zip"), &cut).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    let bon = find("/lot.zip/bon.txt");
    let altere = find("/lot.zip/altere.txt");
    assert_eq!(vol.node(bon).flags & oexplore_engine::catalog::F_CRC_BAD, 0);
    assert!(vol.node(altere).flags & oexplore_engine::catalog::F_CRC_BAD != 0);
    let cache = find("/lot.zip/$Hors répertoire central/cache.txt");
    assert_eq!(vol.read_head(cache, 100).unwrap(), b"secret");
    assert!(out.report.problems.iter().any(|p| p.contains("CRC-32")), "{:?}", out.report.problems);
    assert!(out.report.problems.iter().any(|p| p.contains("répertoire central")), "{:?}", out.report.problems);
    let _ = fs::remove_dir_all(&dir);
}

/// CRC-32 des entrées ZIP : vérifié jusqu'au seuil choisi, le reste est listé
/// (avec le CRC attendu) puis vérifié à la demande ; « tout vérifier » et
/// « rien de automatique » donnent les deux extrêmes.
#[test]
fn zip_crc_seuil_liste_et_verification_a_la_demande() {
    use oexplore_engine::catalog::F_CRC_BAD;
    use oexplore_engine::container::{CrcPolicy, CrcSkip};
    let dir = scratch("zipseuil");
    let petit = b"petit contenu";
    let gros = vec![b'G'; 5000];
    let mut altere = vec![b'A'; 6000];
    let mut data = zip(&[("petit.txt", petit, false), ("gros.bin", &gros, false), ("gros-altere.bin", &altere, false)]);
    // Altère un octet du contenu stocké de la troisième entrée : son CRC annoncé ne correspond plus.
    let at = data.windows(6000).position(|w| w == altere.as_slice()).unwrap();
    data[at + 10] = b'Z';
    altere[10] = b'Z';
    fs::write(dir.join("lot.zip"), &data).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();

    // Seuil de 1000 octets : « petit.txt » vérifié, les deux gros listés comme dépassant le seuil.
    let out = expand_all(&ev, &Options { crc: CrcPolicy::Max(1000), ..Options::default() });
    let ev2 = out.ev.as_ref().expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    assert_eq!(out.report.unverified.len(), 2, "{:?}", out.report.unverified);
    assert!(out.report.unverified.iter().all(|u| u.pending.why == CrcSkip::Size));
    let (gros_id, altere_id) = (find("/lot.zip/gros.bin"), find("/lot.zip/gros-altere.bin"));
    assert_eq!(out.report.unverified.iter().map(|u| u.node).collect::<Vec<_>>(), vec![gros_id, altere_id]);
    assert_eq!(out.report.unverified[0].size, 5000);
    // Un réglage n'est pas une anomalie : les entrées laissées de côté ne figurent que dans `unverified`.
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    // Rien n'est marqué tant que rien n'est vérifié.
    assert_eq!(vol.node(altere_id).flags & F_CRC_BAD, 0);

    // Vérification à la demande : conforme pour l'un, faux pour l'autre.
    let cancel = AtomicBool::new(false);
    let verdicts: Vec<Option<bool>> = out.report.unverified.iter().map(|u| container::verify_crc(vol, u.node, u.pending.crc, &cancel)).collect();
    assert_eq!(verdicts, vec![Some(true), Some(false)]);
    let marked = container::flag_nodes(ev2, &[(0, altere_id)], F_CRC_BAD).expect("un drapeau posé");
    let v = &marked.volumes[0];
    assert!(v.node(altere_id).flags & F_CRC_BAD != 0);
    assert_eq!(v.node(gros_id).flags & F_CRC_BAD, 0);
    // L'ancienne preuve n'est pas modifiée, et le contenu se lit toujours à travers la nouvelle.
    assert_eq!(vol.node(altere_id).flags & F_CRC_BAD, 0);
    assert_eq!(v.read_head(gros_id, 5000).unwrap(), gros);
    assert_eq!(v.read_head(altere_id, 6000).unwrap(), altere);
    // Aucun changement à faire : aucune nouvelle preuve.
    assert!(container::flag_nodes(&marked, &[(0, altere_id)], F_CRC_BAD).is_none());
    // Arrêt demandé : pas de verdict.
    assert_eq!(container::verify_crc(vol, gros_id, 0, &AtomicBool::new(true)), None);

    // Tout vérifier : plus rien en attente, et l'entrée altérée est marquée d'emblée.
    let out = expand_all(&ev, &Options { crc: CrcPolicy::All, ..Options::default() });
    assert!(out.report.unverified.is_empty(), "{:?}", out.report.unverified);
    let vol = &out.ev.as_ref().unwrap().volumes[0];
    let altere_id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == "/lot.zip/gros-altere.bin").unwrap();
    assert!(vol.node(altere_id).flags & F_CRC_BAD != 0);

    // Aucune vérification automatique : les trois entrées attendent, et rien n'est marqué.
    let out = expand_all(&ev, &Options { crc: CrcPolicy::Off, ..Options::default() });
    assert_eq!(out.report.unverified.len(), 3);
    assert!(out.report.unverified.iter().all(|u| u.pending.why == CrcSkip::Off));
    let vol = &out.ev.as_ref().unwrap().volumes[0];
    assert!((1..vol.catalog.nodes.len() as u32).all(|i| vol.node(i).flags & F_CRC_BAD == 0));
    let _ = fs::remove_dir_all(&dir);
}

/// Image d'essai gzippée de `tests/fixtures`, écrite sous `name` dans `dir`.
fn unpack_fixture(dir: &std::path::Path, fixture: &str, name: &str) {
    use std::io::Read;
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{fixture}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    fs::write(dir.join(name), data).unwrap();
}

/// Un bloc bzip2 plein et incompressible (photos, vidéos) était dit endommagé,
/// et l'archive ne donnait aucun fichier. `plein.tar.bz2` vient de bzip2 1.0.8.
#[test]
fn bzip2_d_un_contenu_incompressible() {
    const PHOTO: &str = "1956a4f528b80f2710cf7ec6996726b9"; // md5sum de l'original
    let dir = scratch("bzip2");
    let packed = fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/plein.tar.bz2")).unwrap();
    let mut tar = Vec::new();
    std::io::Read::read_to_end(&mut bzip2::read::BzDecoder::new(&packed[..]), &mut tar).unwrap();
    fs::write(dir.join("photos.tar.bz2"), &packed).unwrap();
    // Deux flux bout à bout (pbzip2, ou `cat a.bz2 b.bz2`).
    fs::write(dir.join("double.bz2"), [&packed[..], &packed[..]].concat()).unwrap();
    // Le même flux dans un ZIP, sous la méthode 12 (bzip2).
    let mut z = zip(&[("photos.tar", &packed, false)]);
    let central = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    for (method, crc, size) in [(8, 14, 22), (central + 10, central + 16, central + 24)] {
        z[method..method + 2].copy_from_slice(&12u16.to_le_bytes());
        z[crc..crc + 4].copy_from_slice(&crc32(&tar).to_le_bytes());
        z[size..size + 4].copy_from_slice(&(tar.len() as u32).to_le_bytes());
    }
    fs::write(dir.join("photos.zip"), z).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options { recursive: true, ..Options::default() });
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let ev = out.ev.expect("des enfants ajoutés");
    let vol = &ev.volumes[0];
    let hash = |p: &str| {
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
        let h = oexplore_engine::hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
        assert!(h.complete(), "{p}");
        h.md5
    };
    assert_eq!(hash("/photos.tar.bz2/photos.tar/photo.bin"), PHOTO);
    assert_eq!(hash("/photos.zip/photos.tar/photo.bin"), PHOTO);
    let twice = MemSource(Arc::from([&tar[..], &tar[..]].concat()));
    let want = oexplore_engine::hash::hash_source(&twice, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert_eq!(hash("/double.bz2/double"), want.md5);

    // Un flux vraiment coupé reste signalé.
    let dir = scratch("bzip2-coupe");
    fs::write(dir.join("coupe.bz2"), &packed[..packed.len() / 2]).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    assert!(out.report.problems.iter().any(|p| p.contains("flux endommagé")), "{:?}", out.report.problems);
}

/// Les images .iso et .dmg rangées dans une preuve sont des conteneurs : leur
/// arborescence devient celle de leurs objets enfants, lue en place.
#[test]
fn images_iso_et_dmg_comme_conteneurs() {
    let dir = scratch("iso-dmg");
    unpack_fixture(&dir, "rr.iso", "disque.iso");
    unpack_fixture(&dir, "essai.dmg", "mac.dmg");
    // Même extension, autre contenu : pas une image, rien à signaler.
    fs::write(dir.join("faux.iso"), "ceci n'est pas une image disque\n".repeat(2000)).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let iso = vol.catalog.find_path("/disque.iso").unwrap();
    let dmg = vol.catalog.find_path("/mac.dmg").unwrap();
    let faux = vol.catalog.find_path("/faux.iso").unwrap();
    assert!(container::is_container(vol, iso) && container::is_container(vol, dmg));
    assert!(!container::is_container(vol, faux));

    let out = expand_all(&ev, &Options::default());
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    assert!(out.report.formats.contains(&("Image ISO", 1)) && out.report.formats.contains(&("Image DMG", 1)), "{:?}", out.report.formats);
    let ev2 = out.ev.as_ref().expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    // `find_path` ne cherche pas parmi les éléments virtuels (les objets enfants le sont).
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    let read = |p: &str| {
        let id = find(p);
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        assert_eq!(vol.read_node(id, 0, &mut buf).unwrap(), buf.len());
        buf
    };
    // ISO 9660 + Rock Ridge : noms, contenus, dates, liens, fichiers cachés, profondeur.
    assert_eq!(read("/disque.iso/lisez-moi.txt"), b"Bonjour ISO\n");
    assert_eq!(read("/disque.iso/Dossier/a/b/c/d/e/f/g/h/i/profond.txt"), b"tout au fond\n");
    assert_eq!(vol.node(find("/disque.iso/lisez-moi.txt")).modified, Some(1_614_834_367));
    assert!(vol.node(find("/disque.iso/lisez-moi.txt")).flags & F_EMBEDDED != 0);
    assert!(vol.node(find("/disque.iso/secret.txt")).flags & oexplore_engine::catalog::F_HIDDEN != 0);
    assert!(vol.node(find("/disque.iso/lien")).flags & oexplore_engine::catalog::F_SYMLINK != 0);
    // Un fichier de l'image, lu en place, redonne l'empreinte que The Sleuth Kit relève à l'ouverture directe de l'ISO.
    let big = find("/disque.iso/Dossier/données très longues à nommer.bin");
    let h = oexplore_engine::hash::hash_node(vol, big, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete());
    assert_eq!(h.sha256, "f8b0585eb91f58c007a5634362c9f90d8543822c113f702523bc7b73408a9392");
    // Le DMG est décodé à la lecture : l'arborescence du volume FAT qu'il porte.
    assert!(read("/mac.dmg/TEXTE.TXT").starts_with(b"Le DMG compresse, lu par Vestige.\n"));
    // Conteneurs devenus parents, et l'ISO factice reste un fichier ordinaire.
    assert!(!vol.catalog.children(find("/disque.iso")).is_empty() && !vol.catalog.children(find("/mac.dmg")).is_empty());
    assert!(vol.catalog.children(find("/faux.iso")).is_empty());
}

/// Les disques virtuels (VHD, VHDX, VMDK, QCOW2) rangés dans une preuve sont des
/// conteneurs (VDI compris) : chacun se lit comme le disque MBR d'où il a été fabriqué (un
/// volume FAT12 et un volume ext4), et ses fichiers deviennent des objets
/// enfants, lus en place. Un descripteur VMDK trouve ses extents dans son dossier.
#[test]
fn disques_virtuels_comme_conteneurs() {
    // Ce que le disque d'origine contient, relevé à son ouverture directe.
    let raw_dir = scratch("virtuels-brut");
    unpack_fixture(&raw_dir, "mbr_disk.img", "mbr.img");
    let raw = oexplore_engine::open_evidence(&raw_dir.join("mbr.img"), &|_, _, _| {}).unwrap();
    let paths = |v: &Volume| (1..v.catalog.nodes.len() as u32).map(|i| (i, v.catalog.path(i))).collect::<Vec<_>>();
    let content = |v: &Volume, id: u32| {
        let mut buf = vec![0u8; v.data_len(id) as usize];
        assert_eq!(v.read_node(id, 0, &mut buf).unwrap(), buf.len());
        buf
    };
    // Chemin sous `prefix`, dans le volume dont le chemin commence par « Partition N » ; un seul doit convenir.
    let find = |v: &Volume, prefix: &str, suffix: &str| {
        let hits: Vec<u32> = paths(v).into_iter().filter(|(_, p)| p.starts_with(prefix) && p.ends_with(suffix)).map(|(i, _)| i).collect();
        assert_eq!(hits.len(), 1, "{prefix}…{suffix} : {hits:?}");
        hits[0]
    };
    let direct = |fs: FsKind, path: &str| {
        let v = raw.volumes.iter().find(|v| v.fs == fs).unwrap_or_else(|| panic!("volume {fs:?}"));
        let id = paths(v).into_iter().find(|(_, p)| p == path).unwrap_or_else(|| panic!("{path} absent")).0;
        content(v, id)
    };
    let note = direct(FsKind::Fat12, "/DOSSIER/lisez_moi.txt");
    let bin = direct(FsKind::Fat12, "/hasard.bin");
    let a_txt = direct(FsKind::Ext4, "/docs/a.txt");
    let deep = direct(FsKind::Ext4, "/docs/sous/hasard.bin");
    assert_eq!((bin.len(), deep.len()), (30000, 50000));

    let dir = scratch("virtuels");
    let disks = ["fixe.vhd", "dyn.vhd", "disque.vhdx", "clair.vmdk", "flux.vmdk", "plat.vmdk", "comp.qcow2", "v2.qcow2", "dyn.vdi", "fixe.vdi"];
    for name in disks {
        unpack_fixture(&dir, name, name);
    }
    unpack_fixture(&dir, "plat-flat.vmdk", "plat-flat.vmdk"); // l'extent du descripteur plat.vmdk
    // Un extent clairsemé numéroté dont le descripteur est à côté fait partie du disque que décrit ce descripteur :
    // pas un second disque. Sans descripteur, il se lit seul.
    unpack_fixture(&dir, "plat.vmdk", "essai.vmdk");
    unpack_fixture(&dir, "clair.vmdk", "essai-s001.vmdk");
    unpack_fixture(&dir, "clair.vmdk", "orphelin-s001.vmdk");
    // Descripteur sans son extent : l'inventaire échoue en le disant, sans rien inventer.
    fs::create_dir_all(dir.join("seul")).unwrap();
    unpack_fixture(&dir.join("seul"), "plat.vmdk", "plat.vmdk");
    // Même extension, autre contenu : un fichier ordinaire.
    fs::write(dir.join("faux.vhd"), "ceci n'est pas un disque virtuel\n".repeat(2000)).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    for name in disks {
        let id = vol.catalog.find_path(&format!("/{name}")).unwrap();
        assert!(container::is_container(vol, id), "{name}");
    }
    assert!(!container::is_container(vol, vol.catalog.find_path("/faux.vhd").unwrap()));
    // Le fichier plat de l'extent n'est pas un disque virtuel en soi : c'est le disque brut.
    assert!(!container::is_container(vol, vol.catalog.find_path("/plat-flat.vmdk").unwrap()));
    assert!(container::is_container(vol, vol.catalog.find_path("/essai.vmdk").unwrap()));
    assert!(!container::is_container(vol, vol.catalog.find_path("/essai-s001.vmdk").unwrap()));
    assert!(container::is_container(vol, vol.catalog.find_path("/orphelin-s001.vmdk").unwrap()));

    let out = expand_all(&ev, &Options::default());
    // Seul le descripteur orphelin pose problème, et son message dit pourquoi.
    assert_eq!(out.report.problems.len(), 1, "{:?}", out.report.problems);
    assert!(format!("{:?}", out.report.problems).contains("plat-flat.vmdk"), "{:?}", out.report.problems);
    for label in ["Disque virtuel VHD", "Disque virtuel VHDX", "Disque virtuel VMDK", "Disque virtuel QCOW2", "Disque virtuel VDI"] {
        assert!(out.report.formats.iter().any(|(l, n)| *l == label && *n > 0), "{label} : {:?}", out.report.formats);
    }
    let ev2 = out.ev.as_ref().expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    for name in disks {
        let top = format!("/{name}/Partition ");
        // Deux volumes lisibles : un dossier « Partition N … » chacun.
        assert_eq!(content(vol, find(vol, &top, "/DOSSIER/lisez_moi.txt")), note, "{name}");
        let b = find(vol, &top, "FAT12/hasard.bin");
        assert_eq!(content(vol, b), bin, "{name}");
        assert!(vol.node(b).flags & F_EMBEDDED != 0, "{name}");
        assert_eq!(content(vol, find(vol, &top, "/docs/a.txt")), a_txt, "{name}");
        assert_eq!(content(vol, find(vol, &top, "/docs/sous/hasard.bin")), deep, "{name}");
        // Les fichiers effacés du disque d'origine ne sont pas repris.
        assert!(!paths(vol).iter().any(|(_, p)| p.starts_with(&format!("/{name}/")) && (p.ends_with("/_fface.txt") || p.ends_with("/efface.txt"))), "{name}");
        // Le disque est devenu parent, ses fichiers sont ses enfants.
        let id = vol.catalog.find_path(&format!("/{name}")).unwrap();
        assert!(!vol.catalog.children(id).is_empty(), "{name}");
    }
    assert!(vol.catalog.children(vol.catalog.find_path("/faux.vhd").unwrap()).is_empty());
    let seul = paths(vol).into_iter().find(|(_, p)| p == "/seul/plat.vmdk").unwrap().0;
    assert!(vol.catalog.children(seul).is_empty());
}

/// Tout le contenu d'un fichier de volume : une lecture peut rendre moins que demandé (fichier NTFS compressé, par exemple).
fn read_whole(v: &Volume, id: u32) -> Vec<u8> {
    let mut buf = vec![0u8; v.data_len(id) as usize];
    let mut got = 0;
    while got < buf.len() {
        let n = v.read_node(id, got as u64, &mut buf[got..]).unwrap();
        assert!(n > 0, "{} : lecture interrompue à {got} octets sur {}", v.catalog.path(id), buf.len());
        got += n;
    }
    buf
}

/// Empreintes SHA-256 des fichiers présents d'un volume lu directement : ce que doit redonner le disque brut rangé dans une preuve.
fn direct_hashes(ev: &Evidence) -> Vec<String> {
    let mut out = Vec::new();
    for v in &ev.volumes {
        let mut stack = vec![ROOT];
        while let Some(dir) = stack.pop() {
            for &k in v.catalog.children(dir) {
                let n = v.node(k);
                if n.status != Status::Allocated {
                    continue;
                }
                if n.is_dir {
                    stack.push(k);
                } else {
                    out.push(oexplore_engine::hash::sha256_hex(&read_whole(v, k)));
                }
            }
        }
    }
    out.sort();
    out
}

/// Les disques bruts (`.dd`, `.raw`, `.img`…) rangés dans une preuve sont des conteneurs : reconnus à leur
/// table de partitions (MBR, GPT) ou, sans table, au système de fichiers qui occupe le fichier. Leurs fichiers
/// sont ceux qu'on relève à l'ouverture directe de la même image, ni plus ni moins.
#[test]
fn disques_bruts_comme_conteneurs() {
    let dir = scratch("bruts");
    let images = [
        ("mbr_disk.img", "disque.raw"), // MBR : volumes FAT12 et ext4
        ("gpt_disk.img", "gpt.dd"),     // GPT
        ("fat.img", "disquette.img"),   // volume FAT seul, sans table
        ("ext4.img", "racine.dd"),      // volume ext4 seul
        ("ntfs.img", "windows.raw"),    // volume NTFS seul
    ];
    let mut expected = Vec::new();
    for (fixture, name) in images {
        unpack_fixture(&dir, fixture, name);
        let direct = oexplore_engine::open_evidence(&dir.join(name), &|_, _, _| {}).unwrap();
        let hashes = direct_hashes(&direct);
        assert!(!hashes.is_empty(), "{name} : rien à comparer");
        expected.push((name, hashes));
    }
    // Pas des disques : du bruit, des zéros, du texte, sous les mêmes extensions.
    let noise: Vec<u8> = (0..1_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    fs::write(dir.join("bruit.raw"), &noise).unwrap();
    fs::write(dir.join("vide.dd"), vec![0u8; 1 << 20]).unwrap();
    fs::write(dir.join("notes.dd"), "du texte, pas un disque\n".repeat(5000)).unwrap();
    // Une signature 55AA à la fin du premier secteur ne fait pas une table de partitions.
    let mut almost = vec![0x41u8; 1 << 20];
    almost[510] = 0x55;
    almost[511] = 0xAA;
    fs::write(dir.join("presque.img"), almost).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    for (_, name) in images {
        let id = vol.catalog.find_path(&format!("/{name}")).unwrap();
        assert!(container::is_container(vol, id), "{name}");
    }
    for name in ["bruit.raw", "vide.dd", "notes.dd", "presque.img"] {
        assert!(!container::is_container(vol, vol.catalog.find_path(&format!("/{name}")).unwrap()), "{name}");
    }

    let out = expand_all(&ev, &Options::default());
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    assert!(out.report.formats.iter().any(|(l, n)| *l == "Disque brut" && *n == images.len()), "{:?}", out.report.formats);
    let ev2 = out.ev.as_ref().expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    for (name, hashes) in expected {
        let id = vol.catalog.find_path(&format!("/{name}")).unwrap();
        let mut all = Vec::new();
        vol.catalog.descendants(id, &mut all);
        let mut got: Vec<String> = all
            .into_iter()
            .filter(|&k| !vol.node(k).is_dir)
            .map(|k| {
                assert!(vol.node(k).flags & F_EMBEDDED != 0);
                oexplore_engine::hash::sha256_hex(&read_whole(vol, k))
            })
            .collect();
        got.sort();
        assert_eq!(got, hashes, "{name} : fichiers différents de l'ouverture directe");
    }
    // Les faux disques restent des fichiers ordinaires.
    for name in ["bruit.raw", "vide.dd", "notes.dd", "presque.img"] {
        assert!(vol.catalog.children(vol.catalog.find_path(&format!("/{name}")).unwrap()).is_empty(), "{name}");
    }
}

/// VDI refusé ou signalé quand il ne peut pas être lu fidèlement, dans une preuve comme à l'ouverture directe.
#[test]
fn vdi_differentiation_et_troncature() {
    let dir = scratch("vdi-limites");
    unpack_fixture(&dir, "dyn.vdi", "dyn.vdi");
    let original = fs::read(dir.join("dyn.vdi")).unwrap();
    // Disque de différenciation (type 4) : son contenu dépend d'un parent absent, refusé avec la raison.
    let mut diff = original.clone();
    diff[76..80].copy_from_slice(&4u32.to_le_bytes());
    fs::write(dir.join("diff.vdi"), &diff).unwrap();
    // Copie incomplète : le fichier s'arrête au milieu des blocs alloués.
    fs::write(dir.join("coupe.vdi"), &original[..original.len() * 3 / 5]).unwrap();
    // Même extension, contenu quelconque.
    fs::write(dir.join("faux.vdi"), "ceci n'est pas un VDI\n".repeat(500)).unwrap();

    // Ouverture directe.
    let err = oexplore_engine::open_evidence(&dir.join("diff.vdi"), &|_, _, _| {}).err().expect("refusé");
    assert!(format!("{err:#}").contains("dépend d'un disque parent"), "{err:#}");
    let cut = oexplore_engine::open_evidence(&dir.join("coupe.vdi"), &|_, _, _| {}).unwrap();
    assert!(cut.warnings.iter().any(|w| w.contains("dépassent la fin du fichier")), "{:?}", cut.warnings);

    // Rangés dans une preuve : le différentiel est un problème signalé avec la raison, le tronqué est ouvert et son avertissement signalé.
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    assert!(!container::is_container(&ev.volumes[0], ev.volumes[0].catalog.find_path("/faux.vdi").unwrap()));
    let out = expand_all(&ev, &Options::default());
    let problems = format!("{:?}", out.report.problems);
    assert!(problems.contains("diff.vdi") && problems.contains("dépend d'un disque parent"), "{problems}");
    assert!(!problems.contains("faux.vdi"), "{problems}");
    assert!(problems.contains("coupe.vdi") && problems.contains("dépassent la fin du fichier"), "{problems}");
}

/// Découpe l'image `fixture` en segments de `piece` octets, écrits sous `{stem}.{suffixe}` dans `dir` ;
/// renvoie les noms de fichiers dans l'ordre.
fn split_fixture(dir: &std::path::Path, fixture: &str, stem: &str, suffixes: &[String], piece: usize) -> Vec<String> {
    unpack_fixture(dir, fixture, "entier.tmp");
    let whole = fs::read(dir.join("entier.tmp")).unwrap();
    fs::remove_file(dir.join("entier.tmp")).unwrap();
    let parts: Vec<&[u8]> = whole.chunks(piece).collect();
    assert!(parts.len() <= suffixes.len(), "{fixture} : {} segments pour {} suffixes", parts.len(), suffixes.len());
    parts
        .iter()
        .zip(suffixes)
        .map(|(part, suffix)| {
            let name = format!("{stem}.{suffix}");
            fs::write(dir.join(&name), part).unwrap();
            name
        })
        .collect()
}

/// Empreintes des fichiers vivants sous `id`, une fois les enfants d'un conteneur ajoutés.
fn embedded_hashes(vol: &Volume, id: u32) -> Vec<String> {
    let mut all = Vec::new();
    vol.catalog.descendants(id, &mut all);
    let mut out: Vec<String> = all
        .into_iter()
        .filter(|&k| !vol.node(k).is_dir)
        .map(|k| {
            assert!(vol.node(k).flags & F_EMBEDDED != 0, "{}", vol.catalog.path(k));
            oexplore_engine::hash::sha256_hex(&read_whole(vol, k))
        })
        .collect();
    out.sort();
    out
}

/// Un disque brut découpé en segments, rangé dans une preuve, est réassemblé : le premier segment présent devient
/// le disque entier, les autres restent des fichiers ordinaires, et le contenu est celui de l'ouverture directe.
#[test]
fn disque_brut_segmente_reassemble_dans_une_preuve() {
    let dir = scratch("segments");
    let numeric: Vec<String> = (1..=9).map(|i| format!("{i:03}")).collect();
    let letters: Vec<String> = ["aa", "ab", "ac", "ad", "ae", "af"].iter().map(|s| s.to_string()).collect();
    // Disque MBR (14 Mio) en segments de 4 Mio, disque GPT en segments de 3 Mio : le dernier segment est plus court.
    let mbr = split_fixture(&dir, "mbr_disk.img", "disque", &numeric, 4 << 20);
    let gpt = split_fixture(&dir, "gpt_disk.img", "gpt", &letters, 3 << 20);
    assert!(mbr.len() >= 4 && gpt.len() >= 2, "{mbr:?} {gpt:?}");

    // Référence : les fichiers de l'image entière, ouverte directement.
    let reference = |fixture: &str| {
        let whole = scratch(&format!("segments-ref-{fixture}"));
        unpack_fixture(&whole, fixture, "entier.img");
        direct_hashes(&oexplore_engine::open_evidence(&whole.join("entier.img"), &|_, _, _| {}).unwrap())
    };
    let (mbr_ref, gpt_ref) = (reference("mbr_disk.img"), reference("gpt_disk.img"));
    assert!(!mbr_ref.is_empty() && !gpt_ref.is_empty());

    // Un seul disque brut sans rapport, et un autre qui n'est pas une série : un fichier `.001` de texte.
    fs::write(dir.join("notes.001"), "du texte, pas un disque\n".repeat(5000)).unwrap();
    let noise: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    for (i, part) in noise.chunks(1 << 20).enumerate() {
        fs::write(dir.join(format!("bruit.{:03}", i + 1)), part).unwrap();
    }

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let id = |name: &str| vol.catalog.find_path(&format!("/{name}")).unwrap();
    // Seul le premier segment d'une série est un conteneur.
    assert!(container::is_container(vol, id(&mbr[0])));
    assert!(container::is_container(vol, id(&gpt[0])));
    for name in mbr[1..].iter().chain(&gpt[1..]) {
        assert!(!container::is_container(vol, id(name)), "{name} est un segment, pas un disque");
    }
    // Du texte ou du bruit en segments ne fait pas un disque.
    for name in ["notes.001", "bruit.001", "bruit.002", "bruit.003"] {
        assert!(!container::is_container(vol, id(name)), "{name}");
    }

    let out = expand_all(&ev, &Options::default());
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    assert!(out.report.formats.iter().any(|(l, n)| *l == "Disque brut" && *n == 2), "{:?}", out.report.formats);
    let vol = &out.ev.as_ref().expect("des enfants ajoutés").volumes[0];
    let id = |name: &str| vol.catalog.find_path(&format!("/{name}")).unwrap();
    assert_eq!(embedded_hashes(vol, id(&mbr[0])), mbr_ref, "disque MBR : fichiers différents de l'image entière");
    assert_eq!(embedded_hashes(vol, id(&gpt[0])), gpt_ref, "disque GPT : fichiers différents de l'image entière");
    // Les segments suivants, le texte et le bruit restent des fichiers sans enfants.
    for name in mbr[1..].iter().chain(&gpt[1..]).map(String::as_str).chain(["notes.001", "bruit.001"]) {
        assert!(vol.catalog.children(id(name)).is_empty(), "{name}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Série dont un segment manque : les segments présents avant le trou sont réassemblés, l'anomalie est signalée,
/// et une série dont le premier segment manque est lue à partir du premier présent.
#[test]
fn disque_brut_segmente_incomplet() {
    let dir = scratch("segments-trou");
    let numeric: Vec<String> = (1..=9).map(|i| format!("{i:03}")).collect();
    // Volume FAT (sans table) en segments de 1 Mio, dont le troisième est retiré.
    let names = split_fixture(&dir, "fat.img", "trou", &numeric, 1 << 20);
    assert!(names.len() >= 4, "{names:?}");
    fs::remove_file(dir.join(&names[2])).unwrap();
    // Série dont le premier segment (.001) manque : elle commence au deuxième présent.
    let names_b = split_fixture(&dir, "fat.img", "tete", &numeric, 1 << 20);
    fs::remove_file(dir.join(&names_b[0])).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options::default());
    let problems = out.report.problems.iter().map(|p| format!("{p:?}")).collect::<Vec<_>>().join("\n");
    assert!(problems.contains("trou.001") && problems.contains(".003 manque alors que .004 existe"), "{problems}");
    // Le volume FAT est relu depuis son premier segment : son secteur de démarrage est valide, le contenu apparaît.
    let vol = &out.ev.as_ref().expect("des enfants ajoutés").volumes[0];
    let first = vol.catalog.find_path("/trou.001").unwrap();
    assert!(!vol.catalog.children(first).is_empty(), "les segments avant le trou doivent être lus");
    // Sans premier segment, le volume n'a plus de secteur de démarrage : rien n'est inventé.
    let head = vol.catalog.find_path("/tete.002").unwrap();
    assert!(vol.catalog.children(head).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

/// Un segment dont une partie n'est pas lisible (taille déclarée plus grande que les extents) décale les
/// suivants : la série est lue, mais l'anomalie est signalée au nom du disque, avec le segment en cause.
#[test]
fn disque_brut_segmente_dont_un_segment_est_illisible() {
    let dir = scratch("segments-illisible");
    unpack_fixture(&dir, "fat.img", "fat.img");
    let whole = fs::read(dir.join("fat.img")).unwrap();
    const PIECE: usize = 1 << 20;
    let pieces = whole.chunks(PIECE).count();
    assert!(pieces >= 3, "{pieces}");
    let src: Source = Arc::new(MemSource(Arc::from(whole.clone())));
    let mut catalog = Catalog::new();
    for (i, part) in whole.chunks(PIECE).enumerate() {
        let mut node = Node::dir(ROOT, format!("d.{:03}", i + 1), Status::Allocated);
        node.is_dir = false;
        node.size = part.len() as u64;
        // Le deuxième segment n'a d'extents que pour sa première moitié.
        let len = if i == 1 { part.len() as u64 / 2 } else { part.len() as u64 };
        node.data = DataLoc::Runs(Arc::from(vec![Run { offset: (i * PIECE) as u64, len, sparse: false }]));
        catalog.add(node);
    }
    catalog.finish();
    let vol = Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len: whole.len() as u64,
        part_type: "essai".into(),
        part_name: String::new(),
        fs: FsKind::Unknown,
        label: String::new(),
        cluster_size: 512,
        source: src.clone(),
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    };
    let ev = Evidence {
        path: "essai".into(),
        format: ImageFormat::Raw,
        source: src,
        scheme: Scheme::None,
        volumes: vec![Arc::new(vol)],
        meta: Vec::new(),
        disk_encryption: None,
        focus: None,
        stored_hashes: Vec::new(),
        acquisition_errors: Vec::new(),
        warnings: Vec::new(),
        verifier: None,
        disk: Default::default(),
    };
    let out = expand_all(&ev, &Options::default());
    let problems = out.report.problems.iter().map(|p| format!("{p:?}")).collect::<Vec<_>>().join("\n");
    assert!(problems.contains("d.001") && problems.contains("Segment d.002") && problems.contains("octets lisibles sur"), "{problems}");
    assert!(problems.contains("segments suivants sont lus à la suite et se trouvent décalés"), "{problems}");
    assert!(!problems.contains("Segment d.003") && !problems.contains("Segment d.001"), "{problems}");
    // Le volume FAT, dont le secteur de démarrage est dans le premier segment, est tout de même listé.
    let vol = &out.ev.as_ref().expect("des enfants ajoutés").volumes[0];
    assert!(!vol.catalog.children(vol.catalog.find_path("/d.001").unwrap()).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

/// Archives 7z réelles, fabriquées par py7zr 1.1.4 et gardées telles quelles
/// en hexadécimal : LZMA2 en bloc solide, PPMd, Deflate, filtre BCJ devant
/// LZMA2 ; une archive au contenu chiffré (AES-256, mot de passe « secret »),
/// et une dont la liste des fichiers l'est aussi. Garde-fou des mises à jour de
/// sevenz-rust2 et lzma-rust2.
#[test]
fn archives_7z_decodees() {
    let dir = sept_z("sept-z");
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options { recursive: false, ..Default::default() });
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent : {:?}", out.report.problems));
    let read = |p: &str| {
        let id = find(p);
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        vol.read_node(id, 0, &mut buf).map(|n| buf[..n].to_vec())
    };
    let notes = b"Compte rendu d'audition, 3 mars.\n".repeat(4);
    for a in ["lzma2", "ppmd", "deflate", "bzip2", "bcj"] {
        assert_eq!(read(&format!("/{a}.7z/notes.txt")).unwrap(), notes, "{a}");
        assert_eq!(read(&format!("/{a}.7z/dossier/rapport.csv")).unwrap(), b"date;lieu;montant\n2024-03-01;Lyon;17\n", "{a}");
    }
    // Méthode qu'aucun décodeur ne connaît : les entrées sont listées, et c'est dit d'emblée.
    assert!(read("/deflate64.7z/notes.txt").is_err());
    assert!(out.report.problems.iter().any(|p| p.contains("/deflate64.7z : méthode(s) de compression non prise(s) en charge (Deflate64)")), "{:?}", out.report.problems);
    // Sans mot de passe, contenu chiffré : les entrées et leur taille sont connues,
    // leur contenu refusé, sans panique ; l'archive est signalée.
    assert_eq!(vol.data_len(find("/chiffre.7z/notes.txt")), notes.len() as u64);
    let e = read("/chiffre.7z/notes.txt").unwrap_err();
    assert!(e.to_string().contains("mot de passe inconnu"), "{e}");
    let chiffre = vol.catalog.find_path("/chiffre.7z").unwrap();
    assert_eq!(out.report.sealed, vec![(0, chiffre)]);
    assert!(out.report.problems.iter().any(|p| p.contains("/chiffre.7z : contenu chiffré qu'aucun mot de passe connu n'ouvre (AES-256)")), "{:?}", out.report.problems);
    // Ses entrées sont marquées chiffrées, celles des autres archives non.
    assert_eq!(vol.node(find("/chiffre.7z/notes.txt")).flags & F_ARCHIVE_ENCRYPTED, F_ARCHIVE_ENCRYPTED);
    assert_eq!(vol.node(find("/lzma2.7z/notes.txt")).flags & F_ARCHIVE_ENCRYPTED, 0);
    // Liste des fichiers chiffrée : pas d'enfants, l'archive est signalée.
    let entetes = vol.catalog.find_path("/entetes.7z").unwrap();
    assert!(vol.catalog.children(entetes).is_empty());
    assert_eq!(out.report.locked, vec![(0, entetes)]);
    assert!(out.report.problems.iter().any(|p| p.contains("/entetes.7z : archive chiffrée (AES-256), liste des fichiers comprise : mot de passe nécessaire")), "{:?}", out.report.problems);
    let _ = fs::remove_dir_all(&dir);
}

/// Archives 7z chiffrées (AES-256) : les mots de passe de la session sont
/// essayés dans l'ordre, le bon reconnu au CRC-32, un mauvais écarté sans
/// fausse lecture. Ajouté après coup, un mot de passe rend lisible le contenu
/// d'une archive déjà inventoriée ; une archive à la liste chiffrée se rouvre.
#[test]
fn archives_7z_chiffrees() {
    let dir = sept_z("sept-z-aes");
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let passwords = container::Passwords::default();
    // Un mauvais mot de passe seulement : rien ne s'ouvre, rien n'est mal lu.
    assert_eq!(passwords.add("faux"), Some(1));
    assert_eq!(passwords.add("faux"), None, "déjà connu");
    let opts = Options { recursive: false, passwords: passwords.clone(), ..Default::default() };
    let out = expand_all(&ev, &opts);
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = ev2.volumes[0].clone();
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    let read = |vol: &Volume, p: &str| {
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        vol.read_node(id, 0, &mut buf).map(|n| buf[..n].to_vec())
    };
    let notes = b"Compte rendu d'audition, 3 mars.\n".repeat(4);
    assert!(read(&vol, "/chiffre.7z/notes.txt").is_err());
    assert!(out.report.problems.iter().any(|p| p.contains("/entetes.7z : archive chiffrée (AES-256), liste des fichiers comprise : aucun des 1 mot(s) de passe connus ne l'ouvre")), "{:?}", out.report.problems);
    let entetes = vol.catalog.find_path("/entetes.7z").unwrap();
    assert_eq!(out.report.locked, vec![(0, entetes)]);
    // Le bon mot de passe ajouté : le contenu déjà inventorié se lit aussitôt.
    assert_eq!(passwords.add("secret"), Some(2));
    assert_eq!(read(&vol, "/chiffre.7z/notes.txt").unwrap(), notes);
    assert_eq!(read(&vol, "/chiffre.7z/dossier/rapport.csv").unwrap(), b"date;lieu;montant\n2024-03-01;Lyon;17\n");
    assert_eq!(vol.read_head(find("/chiffre.7z/notes.txt"), 9).unwrap(), b"Compte re");
    // L'archive à la liste chiffrée se rouvre, avec le mot de passe n°2.
    let again = container::expand(&ev2, &[(0, entetes)], &opts, &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {});
    let ev3 = again.ev.expect("liste déchiffrée");
    assert!(again.report.locked.is_empty() && again.report.sealed.is_empty());
    assert!(again.report.problems.iter().any(|p| p.contains("/entetes.7z : archive chiffrée (AES-256), liste des fichiers comprise : ouverte avec le mot de passe n°2 de la session")), "{:?}", again.report.problems);
    assert_eq!(read(&ev3.volumes[0], "/entetes.7z/notes.txt").unwrap(), notes);
    assert_eq!(read(&ev3.volumes[0], "/entetes.7z/dossier/rapport.csv").unwrap(), b"date;lieu;montant\n2024-03-01;Lyon;17\n");
    // Le contenu d'une archive inventoriée après coup : lu et dit dès l'inventaire.
    let fresh = expand_all(&open_logical(&dir, &|_, _, _| {}).unwrap(), &opts);
    assert!(fresh.report.sealed.is_empty() && fresh.report.locked.is_empty());
    assert!(fresh.report.problems.iter().any(|p| p.contains("/chiffre.7z : contenu chiffré (AES-256) : lu avec le mot de passe n°2 de la session")), "{:?}", fresh.report.problems);
    // Retiré, un mot de passe n'est plus essayé ; son numéro n'est jamais repris.
    assert!(passwords.remove(1));
    assert_eq!(passwords.list().iter().map(|p| p.0).collect::<Vec<_>>(), vec![2]);
    assert_eq!(passwords.add("autre"), Some(3));
    assert_eq!(format!("{passwords:?}"), "Passwords(2 mot(s) de passe)", "jamais montrés");
    let _ = fs::remove_dir_all(&dir);
}

/// Mot de passe accentué (7-Zip le prend en UTF-16) : « Clé d'été € ».
#[test]
fn archive_7z_mot_de_passe_accentue() {
    let dir = scratch("sept-z-accents");
    let raw = "377abcaf271c000457e5fbdd90000000000000002800000000000000a0709fad31c06dec5842bc49a8a9e92652d6695344cbff87cb304f4c842912e8baf475d849c5a6ba65372facfa916e45ad7db7d860e5273205f2c977397e480e759bf02b6262d95e99ccffbf5fe25abae2fc982a68d51b41e67bb6f3989a4169145319c5eba402eb41ab27cc56549d96fd257c0551e972735d78ef20644a9ea1026683ebfdd1f8585a7e66a8cd562a71f28c47f017062001097000070b0100012406f1070112530fb01d0cb9cd4ba5c5041f2b8f3e7271230c6b0000";
    fs::write(dir.join("accents.7z"), (0..raw.len() / 2).map(|i| u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>()).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let passwords = container::Passwords::default();
    passwords.add("Cle d'ete €");
    passwords.add("Clé d'été €");
    let out = expand_all(&ev, &Options { recursive: false, passwords, ..Default::default() });
    let ev2 = out.ev.expect("liste déchiffrée");
    let vol = &ev2.volumes[0];
    let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == "/accents.7z/aveu.txt").expect("aveu.txt");
    let mut buf = vec![0u8; vol.data_len(id) as usize];
    assert_eq!(vol.read_node(id, 0, &mut buf).unwrap(), buf.len());
    assert_eq!(buf, b"secret de l'enquete\n");
    assert!(out.report.problems.iter().any(|p| p.contains("ouverte avec le mot de passe n°2")), "{:?}", out.report.problems);
    let _ = fs::remove_dir_all(&dir);
}

/// Archives ZIP chiffrées par des outils tiers (`tests/fixtures`, fabriquées
/// par `fabrication/zip_chiffres.py`) : ZipCrypto (Info-ZIP) et AES de WinZip
/// de 128, 192 et 256 bits (pyzipper). Comme pour 7-Zip, les mots de passe de
/// la session sont essayés ; le bon n'est retenu que vérifié sur tout le
/// contenu, un mauvais ne donne jamais de fausse lecture ; ajouté après coup,
/// il rend lisibles les entrées déjà inventoriées.
#[test]
fn archives_zip_chiffrees() {
    let dir = scratch("zip-chiffres");
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for f in ["zip-zipcrypto.zip", "zip-aes.zip", "zip-mixte.zip"] {
        fs::copy(fixtures.join(f), dir.join(f)).unwrap();
    }
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let passwords = container::Passwords::default();
    assert_eq!(passwords.add("faux"), Some(1));
    let opts = Options { recursive: false, passwords: passwords.clone(), ..Default::default() };
    let out = expand_all(&ev, &opts);
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = ev2.volumes[0].clone();
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
    let read = |p: &str| {
        let id = find(p);
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        vol.read_node(id, 0, &mut buf).map(|n| buf[..n].to_vec())
    };
    // Aucun mot de passe connu ne les ouvre : noms, tailles et dates seulement.
    let mut sealed = out.report.sealed.clone();
    sealed.sort();
    let mut expected: Vec<(usize, u32)> = ["/zip-aes.zip", "/zip-mixte.zip", "/zip-zipcrypto.zip"].iter().map(|p| (0, vol.catalog.find_path(p).unwrap())).collect();
    expected.sort();
    assert_eq!(sealed, expected);
    let problem = |text: &str| assert!(out.report.problems.iter().any(|p| p.contains(text)), "« {text} » absent : {:#?}", out.report.problems);
    problem("/zip-zipcrypto.zip : contenu chiffré qu'aucun mot de passe connu n'ouvre (ZipCrypto : 3 entrée(s)) ; noms, tailles et dates seulement");
    problem("/zip-aes.zip : contenu chiffré qu'aucun mot de passe connu n'ouvre (AES-128 : 1 entrée(s), AES-192 : 1 entrée(s), AES-256 : 1 entrée(s))");
    let notes = b"Compte rendu d'audition, 3 mars.\n".repeat(40);
    for p in ["/zip-zipcrypto.zip/notes.txt", "/zip-aes.zip/notes.txt"] {
        let n = vol.node(find(p));
        assert_eq!((n.size, n.flags & (F_ARCHIVE_ENCRYPTED | F_EMBED_RAW)), (notes.len() as u64, F_ARCHIVE_ENCRYPTED), "{p}");
        let e = read(p).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{p}");
        assert!(e.to_string().contains("aucun des 1 mot(s) de passe connus ne l'ouvre"), "{e}");
    }
    // L'entrée en clair d'une archive mixte se lit sans mot de passe.
    assert_eq!(read("/zip-mixte.zip/lisezmoi.txt").unwrap(), b"Archive remise par le temoin.\n");
    assert_eq!(vol.node(find("/zip-mixte.zip/lisezmoi.txt")).flags & F_ARCHIVE_ENCRYPTED, 0);
    assert!(read("/zip-mixte.zip/secret.txt").is_err());
    // Le bon mot de passe ajouté : tout se lit aussitôt, en entier comme par le début.
    assert_eq!(passwords.add("secret"), Some(2));
    let csv = b"date;lieu;montant\n2024-03-01;Lyon;17\n";
    for z in ["zip-zipcrypto.zip", "zip-aes.zip"] {
        assert_eq!(read(&format!("/{z}/notes.txt")).unwrap(), notes, "{z}");
        assert_eq!(read(&format!("/{z}/dossier/rapport.csv")).unwrap(), csv, "{z}");
        assert_eq!(vol.read_head(find(&format!("/{z}/notes.txt")), 9).unwrap(), b"Compte re");
    }
    assert_eq!(read("/zip-zipcrypto.zip/vide.txt").unwrap(), b"");
    assert_eq!(read("/zip-mixte.zip/secret.txt").unwrap(), b"Le code du coffre est 4512.\n");
    use sha2::Digest;
    let hasard = read("/zip-aes.zip/hasard.bin").unwrap();
    assert_eq!(hasard.len(), 9000);
    assert_eq!(format!("{:x}", sha2::Sha256::digest(&hasard)), "2906f3df56311fb750e71d7b51a555204dd45a4285235f81cbf5b93bde9ff7ad");
    // Inventoriées avec le mot de passe déjà connu : lues, et dit dès l'inventaire.
    let fresh = expand_all(&open_logical(&dir, &|_, _, _| {}).unwrap(), &opts);
    assert!(fresh.report.sealed.is_empty(), "{:?}", fresh.report.sealed);
    assert!(fresh.report.problems.iter().any(|p| p.contains("/zip-zipcrypto.zip : contenu chiffré (ZipCrypto : 3 entrée(s)) : lu avec le mot de passe n°2 de la session")), "{:#?}", fresh.report.problems);
    let _ = fs::remove_dir_all(&dir);
}

/// Mot de passe accentué dont les octets sont en page de code 850 ; entrées
/// altérées après chiffrement : jamais lues, et le message dit pourquoi
/// (ZipCrypto : contrôle de l'en-tête passé, CRC-32 faux ; AES : code
/// d'authentification faux). Les autres entrées de l'archive se lisent.
#[test]
fn zip_chiffre_accents_et_alterations() {
    let dir = scratch("zip-alteres");
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    fs::copy(fixtures.join("zip-cp850.zip"), dir.join("accents.zip")).unwrap();
    // Un octet du contenu chiffré de la première entrée (notes.txt), modifié.
    for (from, to, skip) in [("zip-zipcrypto.zip", "zc-altere.zip", 12), ("zip-aes.zip", "aes-altere.zip", 18)] {
        let mut z = fs::read(fixtures.join(from)).unwrap();
        let data = 30 + u16::from_le_bytes([z[26], z[27]]) as usize + u16::from_le_bytes([z[28], z[29]]) as usize;
        z[data + skip + 5] ^= 0x20;
        fs::write(dir.join(to), z).unwrap();
    }
    // Et la plus petite entrée, celle sur qui le mot de passe est cherché dès l'inventaire.
    let mut z = fs::read(fixtures.join("zip-aes.zip")).unwrap();
    let at = z.windows(19).position(|w| w == b"dossier/rapport.csv").unwrap() - 30;
    let data = at + 30 + u16::from_le_bytes([z[at + 26], z[at + 27]]) as usize + u16::from_le_bytes([z[at + 28], z[at + 29]]) as usize;
    z[data + 14 + 3] ^= 0x01;
    fs::write(dir.join("aes-petite-alteree.zip"), z).unwrap();
    let passwords = container::Passwords::default();
    passwords.add("Clé d'été");
    passwords.add("secret");
    let out = expand_all(&open_logical(&dir, &|_, _, _| {}).unwrap(), &Options { recursive: false, passwords, ..Default::default() });
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    let read = |p: &str| {
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"));
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        vol.read_node(id, 0, &mut buf).map(|n| buf[..n].to_vec())
    };
    assert_eq!(read("/accents.zip/aveu.txt").unwrap(), b"secret de l'enquete\n");
    assert!(
        out.report.problems.iter().any(|p| p.contains("/accents.zip : contenu chiffré (ZipCrypto : 1 entrée(s)) : lu avec le mot de passe n°1 de la session (ses octets en page de code 850)")),
        "{:#?}",
        out.report.problems
    );
    let zc = read("/zc-altere.zip/notes.txt").unwrap_err().to_string();
    assert!(zc.contains("le mot de passe n°2 passe le contrôle de l'en-tête de chiffrement, mais le contenu déchiffré n'a pas le CRC-32 annoncé"), "{zc}");
    let aes = read("/aes-altere.zip/notes.txt").unwrap_err().to_string();
    assert!(aes.contains("le mot de passe n°2 est reconnu par la valeur de contrôle, mais le code d'authentification (HMAC-SHA1) ne correspond pas"), "{aes}");
    // Le reste de ces archives n'en souffre pas.
    assert_eq!(read("/zc-altere.zip/dossier/rapport.csv").unwrap(), b"date;lieu;montant\n2024-03-01;Lyon;17\n");
    assert_eq!(read("/aes-altere.zip/dossier/rapport.csv").unwrap(), b"date;lieu;montant\n2024-03-01;Lyon;17\n");
    // Altérée, l'entrée sur qui le mot de passe est cherché ne fait pas passer
    // l'archive pour impénétrable : la suivante est essayée, et l'altération dite.
    let problem = |text: &str| assert!(out.report.problems.iter().any(|p| p.contains(text)), "« {text} » absent : {:#?}", out.report.problems);
    problem("/aes-petite-alteree.zip : contenu chiffré (AES-128 : 1 entrée(s), AES-192 : 1 entrée(s), AES-256 : 1 entrée(s)) : lu avec le mot de passe n°2 de la session");
    problem("/aes-petite-alteree.zip : contenu chiffré, « dossier/rapport.csv » : le mot de passe n°2 est reconnu par la valeur de contrôle, mais le code d'authentification");
    assert!(out.report.sealed.is_empty(), "{:?}", out.report.sealed);
    assert!(read("/aes-petite-alteree.zip/dossier/rapport.csv").is_err());
    assert_eq!(read("/aes-petite-alteree.zip/notes.txt").unwrap(), b"Compte rendu d'audition, 3 mars.\n".repeat(40));
    let _ = fs::remove_dir_all(&dir);
}

/// Archive ZIP d'une seule entrée stockée, chiffrée en AES-256 comme WinZip (AE-2).
fn zip_aes256(name: &str, data: &[u8], password: &[u8]) -> Vec<u8> {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use hmac::Mac;
    let salt = [0x5Au8; 16];
    let mut dk = [0u8; 66];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &salt, 1000, &mut dk);
    let cipher = aes::Aes256::new_from_slice(&dk[..32]).unwrap();
    let mut body = data.to_vec();
    for (i, chunk) in body.chunks_mut(16).enumerate() {
        let mut block = GenericArray::from((i as u128 + 1).to_le_bytes());
        cipher.encrypt_block(&mut block);
        chunk.iter_mut().zip(block.iter()).for_each(|(b, k)| *b ^= k);
    }
    let mut mac = <hmac::Hmac<sha1::Sha1> as Mac>::new_from_slice(&dk[32..64]).unwrap();
    mac.update(&body);
    let mut payload = salt.to_vec();
    payload.extend_from_slice(&dk[64..]);
    payload.extend_from_slice(&body);
    payload.extend_from_slice(&mac.finalize().into_bytes()[..10]);
    let extra = [0x01u8, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 0, 0];
    let header = |central: bool| {
        let mut h = if central { b"PK\x01\x02\x33\x00".to_vec() } else { b"PK\x03\x04".to_vec() };
        h.extend(51u16.to_le_bytes());
        h.extend(1u16.to_le_bytes()); // chiffré
        h.extend(99u16.to_le_bytes()); // AES
        h.extend([0, 0x60, 0x65, 0x58]); // 12:00:00, 2024-03-05
        h.extend(0u32.to_le_bytes()); // AE-2 : pas de CRC-32
        h.extend((payload.len() as u32).to_le_bytes());
        h.extend((data.len() as u32).to_le_bytes());
        h.extend((name.len() as u16).to_le_bytes());
        h.extend((extra.len() as u16).to_le_bytes());
        if central {
            h.extend([0u8; 14]); // commentaire, disque, attributs, position de l'en-tête local (0)
        }
        h.extend(name.as_bytes());
        h.extend(extra);
        h
    };
    let mut out = header(false);
    out.extend(&payload);
    let cd = header(true);
    let cd_off = out.len() as u32;
    out.extend(&cd);
    out.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend((cd.len() as u32).to_le_bytes());
    out.extend(cd_off.to_le_bytes());
    out.extend([0, 0]);
    out
}

/// Grande entrée chiffrée (au-delà de ce qui est gardé entier en mémoire) :
/// lue en flux, déchiffrée à mesure, après vérification de tout son contenu.
#[test]
fn zip_aes_grande_entree_lue_en_flux() {
    let dir = scratch("zip-aes-flux");
    let data: Vec<u8> = (0..(65u32 << 20) + 5).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    fs::write(dir.join("gros.zip"), zip_aes256("video.bin", &data, b"secret")).unwrap();
    let passwords = container::Passwords::default();
    passwords.add("secret");
    let out = expand_all(&open_logical(&dir, &|_, _, _| {}).unwrap(), &Options { recursive: false, passwords, ..Default::default() });
    assert!(out.report.problems.iter().any(|p| p.contains("contenu chiffré (AES-256 : 1 entrée(s)) : lu avec le mot de passe n°1")), "{:#?}", out.report.problems);
    let ev2 = out.ev.expect("une entrée");
    let vol = &ev2.volumes[0];
    let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == "/gros.zip/video.bin").expect("video.bin");
    assert_eq!(vol.data_len(id), data.len() as u64);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0usize;
    while at < data.len() {
        let n = vol.read_node(id, at as u64, &mut buf).unwrap();
        assert!(n > 0, "lecture arrêtée à {at}");
        assert!(buf[..n] == data[at..at + n], "contenu différent à {at}");
        at += n;
    }
    // En arrière : relu depuis le début.
    let mut tail = [0u8; 5];
    assert_eq!(vol.read_node(id, data.len() as u64 - 5, &mut tail).unwrap(), 5);
    assert_eq!(&tail[..], &data[data.len() - 5..]);
    let _ = fs::remove_dir_all(&dir);
}

/// Dossier d'essai garni des archives 7z réelles (voir `archives_7z_decodees`).
fn sept_z(name: &str) -> PathBuf {
    let dir = scratch(name);
    let hex = |h: &str| (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>();
    for (name, h) in [
        ("lzma2.7z", "377abcaf271c0004737a7df9dd00000000000000160000000000000046172210e000a8004b5d00219bc9a7342fcee84346df1e391ebe790fd0fadd74052feae4fdc293110eab4f25a9a590bb8381d801a3882feef566f29800621b19c0623ab415de259bdcd40df8862d9f856e07c13bb3e000e0009800825d0000813307ae0fd2e825bd40bb94641c7eeb6263f6b997922ae1a44ff10005d7d0b6fd35308de0ae29a485ed0c303275202e71e69104308c7c6f109695f81b48fa909487bf4f6b3666f0ca5eea7b0c1714382cd1d9634cf9d84996202cdac5235ce183949fa4bd06d71b1b7c9adcefdebd3fc5f849320fcd1cc56c79b1255a00000000001706530109808a00070b010001212101180c80990000"),
        ("ppmd.7z", "377abcaf271c00042104342cce0000000000000016000000000000007bb0d45500432e097c29c8e2a57c85800cd68e3fae813c1f4793b72c3f193c39ea1bbbca2199ca0188755e4d56db31a00d9ddb1599d6c72e228a1537215903267eb59909284546dfba00e0009400805d0000813307ae0fd240677d40c090d343c52a2d04afe73ae8b6ed988625efe9922dca630b57f49a745b7d80c1df1fb3227292849726078536880a76cae7d9fdbba2c5a3cf18d40d6dd83c9ec80c6851b9a4c8f1623263f75dda89275319af8bacba5b3931712dc7acdb38881cc4e06bcee474029f18b99a66d60e1d37c03f000000001706460109808800070b010001212101180c80950000"),
        ("deflate.7z", "377abcaf271c0004e3177af4cb00000000000000160000000000000051dba38273cecf2d284955284acd4b295548514f2c4dc92cc9cccfd3513056c84d2c2ad6e372a6bd8294c49254eb9cccd452ebdcfcbc92c4bc122e230323135d03635d03436b9fcafc3c6b43732e00e0008c00785d0000813307ae0fd280ebbd40c090cee5cb329f194fddf8af962918d5f7393e5d47efbd3055bea7ad4b41b1e383760e948684ac26c7debd8cfa29363fe8c4460d5e8680937beab682ff2998d6423cdb9f55eaa6c55691073739eb5faf623c80e4afce95b43826808394b0fa1d4bb923281aae765c04a00000000017064b0109808000070b010001212101180c808d0000"),
        ("bzip2.7z", "377abcaf271c0004397642d8fb00000000000000220000000000000025762581425a6839314159265359abb48b11000024dd80001040877c8808042627de202000682553d40d07a86d10300554a3d46d4f53691800693570661405088443e0c1f40e5920dd23c13286c8bc38346dcff9142c91f4941d1bf11265b33c7302e39f3c132b7c1f0b0a172a46450b6257b177245385090abb48b1100000813307ae0fd4d27c594215f6af2bcb76f653815aa340debed7134b446ffedacb112a875188c08efd45a58d133db2b6a652d668688fa509e38d111404c3edb0eab0ed6e1d55c2413e4a5ffa8ec8b9bc583be8bdc75d8fe133faaac6acb97d61003279b1d6aa3af7f91fd9fc138fd048e7be1ba05298bf5f070678a6f0200000001706790109808200070b01000123030101055d001000000c80aa0a01c2bacc270000"),
        ("deflate64.7z", "377abcaf271c00042b5dedfecf000000000000002200000000000000799a40aebdca2b0e80300c0050cf29ea308cec4382a8c4728926ad58c25a323ac1edb9054f3f2617bcaa0c6ca64eea538e790bb18498f07c4d31edd361ed76812eca0378a6c1d5abe902051af567fd237c0000813307ae0fd29aba3d40c090cee5df4529839a69fc275174e0daa7a5478f3ccaa2a1ada44a2c2a1b68f887acc9080c997159ca8899d6481e24afedf663867ea2cf52ad3d4bca3fb3b0c7ac6aebd684e5c94b744bd1f16d74f9ee33edf4caae1c5e3ba9d976539824ad9f7d2f6764294b573127f32cb6b2258d0efe310000000017064d0109808200070b01000123030101055d001000000c80aa0a01607573250000"),
        ("bcj.7z", "377abcaf271c0004ff0cb333dc000000000000001600000000000000b4a3ea39e000a8004b5d00219bc9a7342fcee84346df1e391ebe790fd0fadd74052feae4fdc293110eab4f25a9a590bb8381d801a3882feef566f29800621b19c0623ab415de259bdcd40df8862d9f856e07c13bb3e000e0009800815d0000813307ae0fd2e825bd40bb94641c7eeacb1003ed94495ee1d443df7501dc118cbef13a50614e5e3c5b720c5c30cfb92eae8fc4508a72bd25e07bf02c3b54c82b351adb9f20b6a3afe7cd076b27e33b77706df81c5cd7d26a6c84cc24bd1fa1effba3bb34b5f3bc5935840218c424279f819ea6eed29f1e3373c1c12584000000001706530109808900070b010001212101180c80990000"),
        ("chiffre.7z", "377abcaf271c00043818194e05010000000000001600000000000000bdaa3aeab5d90ffdcef844748f74e294457831de7251c85ef358c731e9a4cc46e8ad1b76c791d93bc81e458ab48b289115cba83a78b5780c3c899138335a14bdd226bb9a5b43308172397c5bc0ec30b23f5c92fb03d60dfac7862fbf33af611bbf788603e000b0009d5d0000813307ae0fd390265bd267db6a2f0e6cbf72e2a1e35e75982bfb3a8dc25676a780f9c6e9aedd910519da28389e5815dd79686c34b533ebf2dd27c5306787382cdc393f8dba7288d405d3238d564a46ad65dbbd1f5b5dbd67fb29f31e01b57f688e5c8c96e7a5df2f312a37f660a0b649743b37e042699e526c4466be617391a64a0959f5c84670ef515bb347ef4bcdcb80526df792b96ab35800000000170660010980a500070b010001212101180c80b10000"),
        ("entetes.7z", "377abcaf271c0004e754990020010000000000002a000000000000002ea08f5ddef39210aafcd1a83585c5d9d139bbc22525b65215fd462f6432ce82909848f58bbf3374e1eeb182c793e8caa5dee1c0efa35167226eab87110ad242a6737218c18430ebf7e51ec6e6584a5dc6d2874495cce47bc3d06266188aeba47b7cacbd4274651f510f41f6312c957be72b64e36c0967429e9e9172547665318ade8613e18cfa74000d51f9fa8b43c5e80d3423958a7a58c12b81200c9e998ee84e3bd6ed481bdc947a316b33770910b8adffec5b424cd197da00b7ae406bcc1abbc097e5147835d2f4f07bfcff13f99dcceaa0756cf819ce2056798d74a9a6f1a6f2b024f42a1787ced00fd266de2f56344a4fc24b38f696447ef247d87214556e8a3d2124bd15e7b0bc175df3effc6271a3638c1c3ff2b62a92f403eb6fa554aa39c0170660010980c000070b0100012406f1070112530ffec84dca637e91b7ec68f6827f332b890c80b10000"),
    ] {
        fs::write(dir.join(name), hex(h)).unwrap();
    }
    dir
}

/// Conteneurs reconnus à leur contenu, quelle que soit leur extension, comme le
/// fait l'identification par signature : images disque renommées, TAR ancien
/// sans « ustar », extension Chrome (ZIP précédé de son en-tête), sauvegardes
/// Android (TAR, compressé ou non, chiffré), flux lzip, LZ4, Snappy, LZFSE et
/// jsonlz4 de Firefox.
#[test]
fn conteneurs_reconnus_a_leur_contenu() {
    let dir = scratch("contenu");
    // Images disque sous un nom quelconque.
    unpack_fixture(&dir, "rr.iso", "sans-extension");
    unpack_fixture(&dir, "disque.vhdx", "copie.dat");
    // TAR ancien format : pas de « ustar », la somme de contrôle seule.
    let mut v7 = tar(&[("ancien.txt", b"format v7")]);
    v7[257..265].fill(0);
    v7[148..156].copy_from_slice(b"        ");
    let sum: u32 = v7[..512].iter().map(|&c| c as u32).sum();
    v7[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    fs::write(dir.join("archive.dat"), &v7).unwrap();
    // Extension Chrome (CRX 3) : en-tête, puis le ZIP.
    let mut crx = b"Cr24\x03\x00\x00\x00\x06\x00\x00\x00\x0a\x04abcd".to_vec();
    crx.extend(zip(&[("manifest.json", br#"{"name":"extension"}"#, true)]));
    fs::write(dir.join("extension.crx"), &crx).unwrap();
    // Sauvegardes Android : compressée (zlib), non compressée, chiffrée.
    let inner = tar(&[("apps/com.exemple/db/notes.db", b"base de l'application")]);
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&inner).unwrap();
    let mut ab = b"ANDROID BACKUP\n5\n1\nnone\n".to_vec();
    ab.extend(z.finish().unwrap());
    fs::write(dir.join("telephone.ab"), &ab).unwrap();
    let mut plain = b"ANDROID BACKUP\n1\n0\nnone\n".to_vec();
    plain.extend(&inner);
    fs::write(dir.join("clair.bak"), &plain).unwrap();
    let mut enc = b"ANDROID BACKUP\n5\n1\nAES-256\nAABB\nCCDD\n10000\nEEFF\n0011\n".to_vec();
    enc.extend([0x5Au8; 64]);
    fs::write(dir.join("chiffre.ab"), &enc).unwrap();
    // Flux compressés.
    // Texte compressé tel quel ci-dessous (fabriqué sous l'ancien nom du logiciel).
    let text = b"contenu lzip de Vestige\n".repeat(3);
    let lzip = (0..64).map(|i| u8::from_str_radix(&"4c5a4950011000319bca19dae9cadc8c636b31a7f33931114642ef72fe445d9c20abe4554f6bffff7e8800007b87985548000000000000004000000000000000"[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>();
    fs::write(dir.join("notes.lz"), &lzip).unwrap();
    let mut lz4 = lz4_flex::frame::FrameEncoder::new(Vec::new());
    lz4.write_all(b"trame LZ4 ").unwrap();
    fs::write(dir.join("journal.bin"), lz4.finish().unwrap()).unwrap();
    let mut sz = snap::write::FrameEncoder::new(Vec::new());
    sz.write_all(b"flux Snappy").unwrap();
    fs::write(dir.join("cache.sz"), sz.into_inner().unwrap()).unwrap();
    let mut lzfse = Vec::new();
    lzfse_rust::encode_bytes(b"donnees LZFSE d'Apple, donnees LZFSE d'Apple", &mut lzfse).unwrap();
    fs::write(dir.join("objet"), &lzfse).unwrap();
    let json = br#"{"version":["sessionrestore",1],"windows":[{"tabs":[]}]}"#;
    let mut moz = b"mozLz40\x00".to_vec();
    moz.extend((json.len() as u32).to_le_bytes());
    moz.extend(lz4_flex::block::compress(json));
    fs::write(dir.join("recovery.jsonlz4"), &moz).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev, &Options { recursive: false, ..Default::default() });
    let ev2 = out.ev.expect("des enfants ajoutés");
    let vol = &ev2.volumes[0];
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent : {:?}", out.report.formats));
    let read = |p: &str| {
        let id = find(p);
        let mut buf = vec![0u8; vol.data_len(id) as usize];
        assert_eq!(vol.read_node(id, 0, &mut buf).unwrap(), buf.len());
        buf
    };
    assert_eq!(read("/sans-extension/lisez-moi.txt"), b"Bonjour ISO\n");
    assert!(!vol.catalog.children(find("/copie.dat")).is_empty(), "VHDX renommé");
    assert_eq!(read("/archive.dat/ancien.txt"), b"format v7");
    assert_eq!(read("/extension.crx/manifest.json"), br#"{"name":"extension"}"#);
    assert_eq!(read("/telephone.ab/telephone.tar"), inner);
    assert_eq!(read("/clair.bak/clair.bak.tar"), inner);
    let raw = find("/chiffre.ab/chiffre.tar (chiffré)");
    assert!(vol.node(raw).flags & F_EMBED_RAW != 0 && vol.data_len(raw) == 64);
    assert!(out.report.problems.iter().any(|p| p.contains("sauvegarde chiffrée")), "{:?}", out.report.problems);
    assert!(!out.report.problems.iter().any(|p| p.contains("extension.crx")), "l'en-tête d'une extension Chrome n'a rien d'anormal : {:?}", out.report.problems);
    assert_eq!(read("/notes.lz/notes"), text);
    assert_eq!(read("/journal.bin/journal.bin (décompressé)"), b"trame LZ4 ");
    assert_eq!(read("/cache.sz/cache"), b"flux Snappy");
    assert_eq!(read("/objet/objet (décompressé)"), b"donnees LZFSE d'Apple, donnees LZFSE d'Apple");
    assert_eq!(read("/recovery.jsonlz4/recovery.json"), json);
    // Le TAR de la sauvegarde s'ouvre à son tour.
    let deeper = expand_all(&ev2, &Options { recursive: false, ..Default::default() });
    let ev3 = deeper.ev.expect("TAR des sauvegardes");
    let vol3 = &ev3.volumes[0];
    assert!((1..vol3.catalog.nodes.len() as u32).any(|i| vol3.catalog.path(i) == "/telephone.ab/telephone.tar/apps/com.exemple/db/notes.db"));
    // Double-clic : le type identifié dit ce qui s'ouvre comme une archive.
    let kind = |name: &str| {
        let v = &ev.volumes[0];
        let id = v.catalog.find_path(name).unwrap();
        container::archive_kind(&oexplore_engine::sig::identify_in(v, id).0, &v.node(id).ext())
    };
    assert_eq!(kind("/extension.crx"), Some(container::Format::Zip));
    assert_eq!(kind("/telephone.ab"), Some(container::Format::AndroidBackup));
    assert_eq!(kind("/archive.dat"), Some(container::Format::Tar));
    assert_eq!(kind("/sans-extension"), Some(container::Format::Iso));
    let _ = fs::remove_dir_all(&dir);
}

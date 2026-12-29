//! Intégrité du contenu lu : un octet qui n'a pas pu être lu ne doit jamais
//! passer pour lu. Chaque essai part d'une preuve abîmée (image tronquée,
//! chaîne d'allocation trop courte, copie incomplète, secteurs illisibles) et
//! vérifie que l'empreinte se dit incomplète, du nombre exact d'octets
//! manquants, et que l'arborescence reste celle du volume.

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::catalog::{Status, Volume};
use oexplore_engine::device::DeviceSource;
use oexplore_engine::hash;
use oexplore_engine::source::{ImageSource, MemSource, Source};
use oexplore_engine::volume::FsKind;

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-integrite-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fixture(name: &str, test: &str) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let path = dir(test).join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn find(vol: &Volume, name: &str) -> Option<u32> {
    (0..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == name && vol.node(i).status != Status::Virtual)
}

fn hash_of(vol: &Volume, id: u32) -> hash::Hashes {
    hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap()
}

// ------------------------------------------------------------------ FAT32

const TOTAL: u32 = 70_000; // secteurs de 512 octets : 34 Mio, assez de clusters pour du FAT32
const FAT_SECTORS: u32 = 547;
const RESERVED: u32 = 32;

/// Volume FAT32 minimal, clusters de 512 octets : HELLO.TXT (13 octets,
/// cluster 3), et BIG.TXT dont la taille déclarée (1 500 octets) dépasse sa
/// chaîne d'allocation (un seul cluster).
fn fat32() -> Vec<u8> {
    let mut img = vec![0u8; TOTAL as usize * 512];
    let b = &mut img[..512];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"MSWIN4.1");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 1;
    b[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    b[16] = 2;
    b[21] = 0xF8;
    b[32..36].copy_from_slice(&TOTAL.to_le_bytes());
    b[36..40].copy_from_slice(&FAT_SECTORS.to_le_bytes());
    b[44..48].copy_from_slice(&2u32.to_le_bytes());
    b[66] = 0x29;
    b[71..82].copy_from_slice(b"INTEGRITE  ");
    b[82..90].copy_from_slice(b"FAT32   ");
    b[510] = 0x55;
    b[511] = 0xAA;
    for copy in 0..2 {
        let fat = (RESERVED + copy * FAT_SECTORS) as usize * 512;
        for (i, v) in [0x0FFF_FFF8u32, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF].iter().enumerate() {
            img[fat + i * 4..fat + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    let data = (RESERVED + 2 * FAT_SECTORS) as usize * 512;
    let cluster = |c: usize| data + (c - 2) * 512;
    let mut entry = |slot: usize, name: &[u8; 11], first: u16, size: u32| {
        let e = cluster(2) + slot * 32;
        img[e..e + 11].copy_from_slice(name);
        img[e + 11] = 0x20;
        img[e + 26..e + 28].copy_from_slice(&first.to_le_bytes());
        img[e + 28..e + 32].copy_from_slice(&size.to_le_bytes());
    };
    entry(0, b"HELLO   TXT", 3, 13);
    entry(1, b"BIG     TXT", 4, 1500);
    img[cluster(3)..cluster(3) + 13].copy_from_slice(b"Bonjour, juge");
    img[cluster(4)..cluster(4) + 512].fill(b'A');
    img
}

fn scan_fat(bytes: Vec<u8>) -> Volume {
    let src: Source = Arc::new(MemSource(Arc::from(bytes)));
    let s = oexplore_engine::fs::fat::scan(&src, &|_, _| {}).expect("analyse FAT");
    Volume {
        index: 0,
        naming: Default::default(),
        offset: 0,
        len: src.len(),
        part_type: String::new(),
        part_name: String::new(),
        fs: FsKind::Fat32,
        label: s.label,
        cluster_size: s.cluster_size,
        source: src,
        catalog: s.catalog,
        free_runs: Arc::from(s.free_runs),
        notes: s.notes,
        external: s.external,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    }
}

/// Une image FAT32 tronquée reste lue comme du FAT32 : le type vient du
/// secteur d'amorçage, pas de la taille de l'image. La troncature est dite.
#[test]
fn fat32_tronque_reste_fat32() {
    let mut cut = fat32();
    cut.truncate(20 << 20); // 20 Mio sur 34
    let vol = scan_fat(cut);
    let id = find(&vol, "HELLO.TXT").expect("HELLO.TXT retrouvé dans l'image tronquée");
    let mut b = [0u8; 13];
    assert_eq!(vol.read_node(id, 0, &mut b).unwrap(), 13);
    assert_eq!(&b, b"Bonjour, juge");
    assert!(vol.notes.iter().any(|n| n.contains("Volume FAT32 tronqué")), "{:?}", vol.notes);
    // Image complète : pas de note de troncature.
    assert!(!scan_fat(fat32()).notes.iter().any(|n| n.contains("tronqué")));
}

/// Taille déclarée plus grande que la chaîne d'allocation : l'écart manque,
/// et l'empreinte comme l'export le disent.
#[test]
fn chaine_plus_courte_que_la_taille() {
    let vol = scan_fat(fat32());
    let id = find(&vol, "BIG.TXT").unwrap();
    assert_eq!((vol.node(id).size, vol.data_len(id)), (1500, 512));
    assert_eq!(vol.completeness(id).missing, 988);
    assert_eq!(hash_of(&vol, id).missing, 988);
    let out = dir("chaine").join("BIG.TXT");
    assert_eq!(hash::export_node(&vol, id, &out).unwrap().missing, 988);
    // Fichier intact à côté : rien ne manque.
    let ok = find(&vol, "HELLO.TXT").unwrap();
    assert!(vol.completeness(ok).is_complete());
    assert!(hash_of(&vol, ok).complete());
}

// ------------------------------------------------------------------- ext2

/// Image ext2 coupée avant le bloc d'indirection d'un fichier : la suite du
/// fichier n'est pas un trou, son emplacement est perdu. Les zéros rendus à
/// sa place sont comptés, exactement.
#[test]
fn ext2_indirection_perdue() {
    let path = fixture("ext2-tronque.img", "ext2");
    let ev = oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
    let vol = ev.volumes.iter().find(|v| find(v, "f").is_some()).expect("volume ext2");
    let id = find(vol, "f").unwrap();
    // 12 blocs directs lisibles, 188 perdus avec le bloc d'indirection.
    assert_eq!(vol.completeness(id).missing, 188 * 1024);
    let h = hash_of(vol, id);
    assert_eq!(h.missing, 188 * 1024);
    let mut head = vec![0u8; 12 * 1024];
    assert_eq!(vol.read_node(id, 0, &mut head).unwrap(), head.len());
    assert!(head.iter().enumerate().all(|(i, &b)| b == (i % 251 + 1) as u8), "les 12 premiers blocs sont intacts");
}

// ------------------------------------------------------------------- VMDK

/// Extent plat plus court que ce qu'annonce le descripteur (copie
/// incomplète) : averti à l'ouverture, compté dans l'empreinte.
#[test]
fn vmdk_extent_incomplet() {
    let d = dir("vmdk");
    std::fs::write(d.join("court-flat.vmdk"), vec![0x5Au8; 512 * 1024]).unwrap();
    std::fs::write(
        d.join("court.vmdk"),
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n\nRW 2048 FLAT \"court-flat.vmdk\" 0\nRW 1024 ZERO\n",
    )
    .unwrap();
    let o = oexplore_engine::source::open_image(&d.join("court.vmdk")).unwrap();
    assert!(o.warnings.iter().any(|w| w.contains("court-flat.vmdk") && w.contains("524288 présents")), "{:?}", o.warnings);
    let h = hash::hash_source(o.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    // L'extent ZERO est nul par définition : seuls les 512 Kio absents manquent.
    assert_eq!(o.source.len(), 3 * 512 * 1024);
    assert_eq!(h.missing, 512 * 1024);
    // Su sans rien lire : la fin du premier extent manque, l'extent ZERO non.
    assert_eq!(o.source.missing(0, o.source.len()), 512 * 1024);
    assert_eq!(o.source.missing(0, 512 * 1024), 0);
    assert_eq!(o.source.missing(1024 * 1024, 512 * 1024), 0);
}

/// VMDK d'instantané (`monolithicSparse`, celui que fait VMware) : son
/// descripteur, rangé dans le fichier, nomme son disque parent. Il s'ouvrait
/// seul, et ce que le parent porte se lisait comme des zéros, sans rien dire.
#[test]
fn vmdk_d_instantane_refuse_sans_son_parent() {
    let p = fixture("clair.vmdk", "vmdk-instantane");
    let base = std::fs::read(&p).unwrap();
    let le64 = |o: usize| u64::from_le_bytes(base[o..o + 8].try_into().unwrap()) as usize;
    let (at, len) = (le64(28) * 512, le64(36) * 512);
    let text = String::from_utf8_lossy(&base[at..at + len]).trim_end_matches('\0').to_string();
    assert!(text.contains("parentCID=ffffffff"), "{text}");
    let open = |text: &str| {
        let mut data = base.clone();
        data[at..at + len].fill(0);
        data[at..at + text.len()].copy_from_slice(text.as_bytes());
        std::fs::write(&p, data).unwrap();
        oexplore_engine::source::open_image(&p).map(|o| o.source.len()).map_err(|e| e.to_string())
    };
    assert!(open(&text).is_ok(), "disque sans parent");
    // L'enfant tel qu'il est écrit : identifiant et nom du parent.
    let child = text.replace("parentCID=ffffffff", "parentCID=ca338da0\nparentFileNameHint=\"disque de base.vmdk\"");
    let e = open(&child).expect_err("instantané ouvert seul");
    assert!(e.contains("instantané") && e.contains("disque de base.vmdk"), "{e}");
    // L'identifiant seul suffit, et l'absence de base de données du disque ne le cache pas.
    let bare = text.replace("parentCID=ffffffff", "parentCID=ca338da0").replace("ddb.", "#");
    assert!(open(&bare).is_err_and(|e| e.contains("instantané")));
}

/// Revue de la passe 62, point 3 : un E01 dont les derniers segments
/// manquent s'ouvrait sans rien dire (la bibliothèque `ewf` n'y voit pas
/// d'erreur), et sa fin passait pour des blocs illisibles au premier hachage.
/// La série est simulée par une section « volume » qui annonce deux blocs de
/// plus que les tables n'en décrivent : c'est ce que voit le lecteur quand le
/// dernier segment manque (la section du premier décrit l'image entière).
#[test]
fn e01_segments_de_fin_manquants() {
    let p = fixture("ntfs.E01", "e01-incomplet");
    let intact = oexplore_engine::open_evidence(&p, &|_, _, _| {}).unwrap();
    assert!(!intact.warnings.iter().any(|w| w.contains("incomplète")), "{:?}", intact.warnings);
    let len = intact.source.len();
    drop(intact);

    let mut data = std::fs::read(&p).unwrap();
    // Section « volume » : descripteur de 76 octets, puis nombre de blocs (4),
    // secteurs par bloc (8), octets par secteur (12), nombre de secteurs (16) ;
    // somme Adler-32 des 1 048 premiers octets à la suite.
    let mut pos = 13usize;
    let at = loop {
        let kind = data[pos..pos + 16].split(|&b| b == 0).next().unwrap().to_vec();
        if kind == b"volume" || kind == b"disk" {
            break pos + 76;
        }
        let next = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap()) as usize;
        assert!(next > pos, "section volume introuvable");
        pos = next;
    };
    let le32 = |d: &[u8], o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
    let (chunks, spc, bps) = (le32(&data, at + 4), le32(&data, at + 8), le32(&data, at + 12));
    let sectors = u64::from_le_bytes(data[at + 16..at + 24].try_into().unwrap());
    let chunk = spc as u64 * bps as u64;
    assert_eq!(sectors * bps as u64, len);
    data[at + 4..at + 8].copy_from_slice(&(chunks + 2).to_le_bytes());
    data[at + 16..at + 24].copy_from_slice(&(sectors + 2 * spc as u64).to_le_bytes());
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &data[at..at + 1048] {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    data[at + 1048..at + 1052].copy_from_slice(&((b << 16) | a).to_le_bytes());
    std::fs::write(&p, &data).unwrap();

    let ev = oexplore_engine::open_evidence(&p, &|_, _, _| {}).unwrap();
    let total = ev.source.len();
    assert_eq!(total, len + 2 * chunk);
    // Dit à l'ouverture, et dans les propriétés de la preuve (donc dans le rapport).
    let w = ev.warnings.iter().find(|w| w.contains("Image E01 incomplète")).unwrap_or_else(|| panic!("{:?}", ev.warnings));
    assert!(w.contains(&format!("{} bloc(s)", chunks + 2)) && w.contains(&format!("que {chunks}")) && w.contains("ntfs.E01"), "{w}");
    assert!(ev.meta.iter().any(|(k, v)| k == "Blocs présents" && v.starts_with(&format!("{chunks} sur {}", chunks + 2))), "{:?}", ev.meta);
    assert!(ev.meta.iter().any(|(k, v)| k == "Attention" && v == w));
    // Su sans rien lire : la fin absente, et elle seule, manque.
    assert_eq!(ev.source.missing(0, total), 2 * chunk);
    assert_eq!(ev.source.missing(0, len), 0);
    assert_eq!(ev.source.missing(len - 10, 20), 10);
    // Lue : des zéros, comptés comme manquants, sans « secteur illisible ».
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().expect("empreinte calculée");
    assert_eq!(h.missing, 2 * chunk);
    assert_eq!(ev.source.read_errors(), 0);
    let mut buf = vec![0xEEu8; 2 * chunk as usize];
    let (n, filled) = oexplore_engine::source::count_filled(|| oexplore_engine::source::read_full(ev.source.as_ref(), len - chunk, &mut buf).unwrap());
    assert_eq!(n, 2 * chunk as usize);
    assert_eq!(filled, chunk, "seule la moitié lue au-delà de la fin présente est comptée");
    assert!(buf[chunk as usize..].iter().all(|&b| b == 0));
    // Le début de l'image est intact : le volume NTFS se lit comme avant.
    assert!(ev.volumes.iter().any(|v| v.fs == FsKind::Ntfs && v.catalog.nodes.len() > 10));
}

// --------------------------------------------------- lecture d'un périphérique

/// Secteurs illisibles d'un périphérique : remplacés par des zéros et comptés,
/// à chaque lecture, même quand le bloc est servi par le cache.
#[test]
fn secteurs_illisibles_comptes_a_chaque_lecture() {
    let path = dir("peripherique").join("disque.bin");
    // 300 Kio lisibles ; le « périphérique » en annonce 320 : les 40 derniers
    // secteurs ne se lisent pas.
    std::fs::write(&path, vec![0x11u8; 300 << 10]).unwrap();
    let dev = DeviceSource::with_file(std::fs::File::open(&path).unwrap(), 320 << 10, 512);
    // Un secteur pas encore lu ne peut pas être dit illisible d'avance.
    assert_eq!(dev.missing(0, 320 << 10), 0);
    let cancel = AtomicBool::new(false);
    for _ in 0..2 {
        let h = hash::hash_source(&dev, &cancel, &|_, _| {}).unwrap().unwrap();
        assert_eq!(h.missing, 20 << 10);
    }
    assert_eq!(dev.read_errors(), 40);
    // Une fois rencontrés, ils sont connus : à l'octet près, sur toute plage.
    assert_eq!(dev.missing(0, 320 << 10), 20 << 10);
    assert_eq!(dev.missing((300 << 10) - 100, 612), 512);
    assert_eq!(dev.missing(0, 300 << 10), 0);
    // Une lecture qui ne touche que des secteurs lisibles n'est pas suspecte.
    let mut b = vec![0u8; 4096];
    let (_, filled) = oexplore_engine::source::count_filled(|| dev.read_at(0, &mut b));
    assert_eq!(filled, 0);
}

/// Revue de la passe 62, point 4 : un bloc de 256 Kio entièrement illisible
/// faisait échouer la lecture (« plus rien ne répond »), donc l'empreinte du
/// support et tout ce qui traversait la zone, alors qu'un disque qui flanche
/// a souvent des zones abîmées de cette taille. Le support répond encore
/// ailleurs : la zone se lit comme des zéros, comptés, et la lecture continue.
#[test]
fn zone_entiere_illisible_lue_en_zeros_comptes() {
    let path = dir("zone-illisible").join("disque.bin");
    // 300 Kio lisibles ; le « périphérique » en annonce 1 Mio : la fin du
    // deuxième bloc, puis les troisième et quatrième entiers, ne se lisent pas.
    let data: Vec<u8> = (0..300u32 << 10).map(|i| (i % 251) as u8 | 1).collect();
    std::fs::write(&path, &data).unwrap();
    let dev = DeviceSource::with_file(std::fs::File::open(&path).unwrap(), 1 << 20, 512);
    let cancel = AtomicBool::new(false);
    let h = hash::hash_source(&dev, &cancel, &|_, _| {}).unwrap().expect("empreinte calculée malgré les blocs illisibles");
    let absent = (1u64 << 20) - (300 << 10);
    assert_eq!(h.missing, absent);
    assert_eq!(dev.read_errors(), absent / 512);
    assert_eq!(dev.bad_sectors().first().copied(), Some(600), "premier secteur illisible : 300 Kio / 512");
    assert_eq!(dev.missing(0, 1 << 20), absent);
    assert_eq!(dev.missing(0, 300 << 10), 0);
    // Une lecture au milieu d'un bloc entièrement illisible : des zéros, comptés.
    let mut b = vec![0xEEu8; 4096];
    let (n, filled) = oexplore_engine::source::count_filled(|| oexplore_engine::source::read_full(&dev, 700 << 10, &mut b).unwrap());
    assert_eq!((n, filled), (4096, 4096));
    assert!(b.iter().all(|&x| x == 0));
    // Ce qui se lit reste exact.
    let mut b = vec![0u8; 1024];
    oexplore_engine::source::read_full(&dev, (300 << 10) - 1024, &mut b).unwrap();
    assert_eq!(&b[..], &data[(300 << 10) - 1024..]);
}

/// Revue de la passe 62, point 4 : un support qui ne répond plus du tout
/// (retiré, accès refusé) reste une erreur de lecture, pas un disque de zéros.
#[test]
fn peripherique_muet_reste_une_erreur() {
    let d = dir("peripherique-muet");
    // Rien ne se lit nulle part : aucun secteur sain à relire.
    let vide = d.join("vide.bin");
    std::fs::write(&vide, b"").unwrap();
    let dev = DeviceSource::with_file(std::fs::File::open(&vide).unwrap(), 1 << 20, 512);
    let mut b = vec![0u8; 4096];
    assert!(dev.read_at(0, &mut b).is_err());
    assert!(dev.read_at(600 << 10, &mut b).is_err());
    assert!(hash::hash_source(&dev, &AtomicBool::new(false), &|_, _| {}).is_err());
    // Accès refusé à la lecture (fichier ouvert en écriture seule) : l'erreur
    // le dit, sans relire ailleurs, même après des secteurs lus.
    let plein = d.join("plein.bin");
    std::fs::write(&plein, vec![7u8; 1 << 20]).unwrap();
    let ecriture = std::fs::OpenOptions::new().write(true).open(&plein).unwrap();
    let dev = DeviceSource::with_file(ecriture, 1 << 20, 512);
    let e = dev.read_at(0, &mut b).unwrap_err();
    assert!(oexplore_engine::device::peripherique_absent(&e), "{e:?}");
    #[cfg(target_os = "linux")]
    {
        let code = |c: i32| oexplore_engine::device::peripherique_absent(&std::io::Error::from_raw_os_error(c));
        assert!(code(19) && code(6) && code(123), "ENODEV, ENXIO, ENOMEDIUM : support absent");
        assert!(!code(5) && !code(61), "EIO, ENODATA : secteur abîmé");
    }
}

// ------------------------------------------------- intégrité sans lecture

/// Ce que dit l'intégrité, calculée sans rien lire (`Volume::completeness`),
/// est ce que constate la lecture de chaque octet (l'empreinte), fichier par
/// fichier, sur des images coupées en cours de volume.
#[test]
fn integrite_sans_lecture_egale_lecture() {
    let mut checked = (0usize, 0usize);
    for (name, cut) in [("ntfs.img", 12usize << 20), ("ext4.img", 5 << 20), ("fat.img", 3 << 20)] {
        let path = fixture(name, "sans-lecture");
        let data = std::fs::read(&path).unwrap();
        let short = path.with_file_name(format!("coupe-{name}"));
        std::fs::write(&short, &data[..cut]).unwrap();
        for p in [&path, &short] {
            let ev = oexplore_engine::open_evidence(p, &|_, _, _| {}).unwrap();
            for vol in &ev.volumes {
                for id in 1..vol.catalog.nodes.len() as u32 {
                    let n = vol.node(id);
                    if n.is_dir || n.size == 0 {
                        continue;
                    }
                    let Ok(Some(h)) = hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}) else { continue };
                    let c = vol.completeness(id);
                    assert_eq!(c.missing, h.missing, "{} : {} ({} octets)", p.display(), vol.catalog.path(id), n.size);
                    checked.0 += 1;
                    checked.1 += usize::from(!c.is_complete());
                }
            }
        }
    }
    assert!(checked.1 > 0, "aucun fichier incomplet dans les images coupées");
    assert!(checked.0 > checked.1 * 2, "{checked:?}");
}

/// Disques virtuels dont le fichier a été coupé (copie incomplète) : pour le
/// disque entier comme pour chaque fichier, l'intégrité sans lecture est ce
/// que constate la lecture.
#[test]
fn disques_virtuels_coupes() {
    let mut tried = Vec::new();
    for (name, keep) in [("dyn.vdi", 0.6), ("fixe.vdi", 0.6), ("v2.qcow2", 0.6), ("comp.qcow2", 0.3), ("disque.vhdx", 0.6), ("dyn.vhd", 0.6)] {
        let path = fixture(name, "vdisques");
        let data = std::fs::read(&path).unwrap();
        let short = path.with_file_name(format!("coupe-{name}"));
        std::fs::write(&short, &data[..(data.len() as f64 * keep) as usize]).unwrap();
        let Ok(ev) = oexplore_engine::open_evidence(&short, &|_, _, _| {}) else {
            tried.push(format!("{name} : refusé"));
            continue;
        };
        let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
        assert_eq!(ev.source.missing(0, ev.source.len()), h.missing, "{name} : disque entier");
        let mut files = (0, 0);
        for vol in &ev.volumes {
            for id in 1..vol.catalog.nodes.len() as u32 {
                if vol.node(id).is_dir {
                    continue;
                }
                let Ok(Some(fh)) = hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}) else { continue };
                assert_eq!(vol.completeness(id).missing, fh.missing, "{name} : {}", vol.catalog.path(id));
                files.0 += 1;
                files.1 += usize::from(fh.missing > 0);
            }
        }
        tried.push(format!("{name} : disque {} manquants, {} fichiers dont {} incomplets", h.missing, files.0, files.1));
        assert!(h.missing > 0, "{name} : la coupure n'enlève rien");
    }
    eprintln!("{tried:#?}");
    assert!(tried.iter().all(|t| !t.ends_with("refusé")), "{tried:#?}");
}

/// Point 15 de la revue : un bloc compressé abîmé d'un E01 faisait échouer
/// toute lecture qui le touchait (empreinte de l'image, export). Il se lit
/// maintenant comme des zéros, comptés comme manquants et listés comme
/// secteurs illisibles ; le reste de l'image se lit normalement.
#[test]
fn e01_bloc_abime_lu_en_zeros_comptes() {
    let p = fixture("ntfs.E01", "e01-abime");
    let mut data = std::fs::read(&p).unwrap();
    let le32 = |d: &[u8], o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
    let le64 = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    // Sections : descripteur de 76 octets, dont le nom et la position de la suivante.
    let find = |kind: &[u8]| {
        let mut pos = 13usize;
        while !(data[pos..].starts_with(kind) && data[pos + kind.len()] == 0) {
            pos = le64(&data, pos + 16) as usize;
        }
        pos + 76
    };
    let (volume, table) = (find(b"volume"), find(b"table"));
    let chunk = le32(&data, volume + 8) as u64 * le32(&data, volume + 12) as u64;
    let len = le64(&data, volume + 16) * le32(&data, volume + 12) as u64;
    // Un bloc compressé (bit fort de son décalage), assez long pour être abîmé en son milieu.
    let base = le64(&data, table + 8);
    let entry = |i: usize| le32(&data, table + 24 + 4 * i);
    let place = |i: usize| base + (entry(i) & 0x7FFF_FFFF) as u64;
    let i = (1..le32(&data, table) as usize - 1).find(|&i| entry(i) >> 31 == 1 && place(i + 1) - place(i) > 256).expect("bloc compressé");
    let (index, at, size) = (i as u64, place(i), place(i + 1) - place(i));
    let mid = (at + size / 2) as usize;
    for b in &mut data[mid..mid + 32] {
        *b ^= 0xA5;
    }
    std::fs::write(&p, &data).unwrap();

    let ev = oexplore_engine::open_evidence(&p, &|_, _, _| {}).unwrap();
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().expect("empreinte calculée, pas d'échec");
    let expected = chunk.min(len - index * chunk);
    assert_eq!(h.missing, expected, "le bloc abîmé, et lui seul, est compté manquant");
    assert_eq!(ev.source.missing(index * chunk, chunk), expected);
    assert_eq!(ev.source.missing(0, index * chunk), 0, "les blocs d'avant sont intacts");
    let sectors = ev.source.bad_sectors();
    assert_eq!(ev.source.read_errors(), expected.div_ceil(512));
    assert_eq!(sectors.first().copied(), Some(index * chunk / 512));
    // Le bloc abîmé se lit en zéros ; le volume NTFS reste parcouru.
    let mut buf = vec![1u8; chunk as usize];
    let n = oexplore_engine::source::read_full(ev.source.as_ref(), index * chunk, &mut buf).unwrap();
    assert!(buf[..n].iter().all(|&b| b == 0));
    assert!(ev.volumes.iter().any(|v| v.fs == FsKind::Ntfs && v.catalog.nodes.len() > 10));
}

/// Point 13 de la revue du 27 décembre : la table d'allocation d'un volume NTFS,
/// effacée, remplacée par des zéros à l'acquisition ou perdue avec son
/// enregistrement, ne fait plus passer tout le volume pour de l'espace libre.
#[test]
fn bitmap_ntfs_perdue_refaite_d_apres_les_fichiers() {
    use oexplore_engine::catalog::{DataLoc, Run};
    let p = fixture("ntfs.img", "bitmap");
    let sain = std::fs::read(&p).unwrap();
    let lire = |data: &[u8]| {
        std::fs::write(&p, data).unwrap();
        oexplore_engine::open_evidence(&p, &|_, _, _| {}).unwrap()
    };
    let libres = |v: &Volume| {
        let mut out: Vec<(u64, u64)> = v.free_runs.iter().map(|r: &Run| (r.offset, r.offset + r.len)).collect();
        out.sort_unstable();
        out
    };
    let ev = lire(&sain);
    let v = &ev.volumes[0];
    let attendu = libres(v);
    assert!(!attendu.is_empty() && !v.notes.iter().any(|n| n.contains("$Bitmap")), "{:?}", v.notes);
    let id = find(v, "$Bitmap").unwrap();
    let DataLoc::Runs(table) = &v.node(id).data else { panic!("$Bitmap non résident") };
    let table = table.iter().find(|r| !r.sparse).copied().unwrap();

    // Ses clusters remplacés par des zéros : mêmes zones libres qu'avant.
    let mut d = sain.clone();
    d[table.offset as usize..(table.offset + table.len) as usize].fill(0);
    let ev = lire(&d);
    let v = &ev.volumes[0];
    assert_eq!(libres(v), attendu);
    assert!(v.notes.iter().any(|n| n.contains("$Bitmap illisible ou effacée pour tout le volume")), "{:?}", v.notes);

    // Son enregistrement perdu : seuls ses propres clusters s'y ajoutent.
    let boot = &sain[..512];
    let cluster = u16::from_le_bytes([boot[11], boot[12]]) as usize * boot[13] as usize;
    let mft = u64::from_le_bytes(boot[0x30..0x38].try_into().unwrap()) as usize * cluster;
    let mut d = sain;
    assert_eq!(&d[mft + 6 * 1024..][..4], b"FILE");
    d[mft + 6 * 1024..mft + 7 * 1024].fill(0);
    let ev = lire(&d);
    let v = &ev.volumes[0];
    assert!(v.notes.iter().any(|n| n.contains("$Bitmap illisible")), "{:?}", v.notes);
    let somme = |l: &[(u64, u64)]| l.iter().map(|(a, z)| z - a).sum::<u64>();
    assert_eq!(somme(&libres(v)), somme(&attendu) + table.len);
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

//! Géométrie du disque et paramètres des volumes, sur les images d'essai :
//! ce que chaque format dit du disque (secteur, cylindres, têtes, secteurs
//! par piste), et ce que chaque secteur d'amorçage ou superbloc dit du volume
//! (taille de cluster, numéro de série…). Les valeurs attendues sont celles
//! qu'écrivent les outils qui ont fabriqué les images (qemu-img, mkfs.fat,
//! mkfs.ext4, mkntfs, genisoimage).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use oexplore_engine::geometry::Chs;
use oexplore_engine::{open_evidence, open_logical, Evidence};

fn fixture(name: &str, test: &str) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let dir = std::env::temp_dir().join(format!("oexplore-geo-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn open(path: &Path) -> Evidence {
    open_evidence(path, &|_, _, _| {}).unwrap()
}

fn row<'a>(rows: &'a [(String, String)], k: &str) -> Option<&'a str> {
    rows.iter().find(|r| r.0 == k).map(|r| r.1.as_str())
}

fn sector(ev: &Evidence) -> Option<(u32, &str)> {
    ev.disk.sector.as_ref().map(|(n, s)| (*n, s.as_str()))
}

fn chs(ev: &Evidence) -> Option<(Chs, &str)> {
    ev.disk.chs.as_ref().map(|(c, s)| (*c, s.as_str()))
}

#[test]
fn geometrie_des_disques_virtuels() {
    // VHD (qemu-img) : 422 cylindres, 4 têtes, 17 secteurs par piste, au pied.
    for name in ["dyn.vhd", "fixe.vhd"] {
        let ev = open(&fixture(name, "vhd"));
        assert_eq!(chs(&ev), Some((Chs { cylinders: 422, heads: 4, sectors_per_track: 17 }, "pied du VHD")), "{name}");
        assert_eq!(sector(&ev).map(|s| s.0), Some(512));
        let rows = ev.disk.rows(ev.source.len());
        assert_eq!(row(&rows, "Cylindres"), Some("422"));
        assert!(row(&rows, "Application créatrice").is_some_and(|a| a.contains("qemu")), "{rows:?}");
        // 422 × 4 × 17 secteurs couvrent tout le disque : pas de mention LBA.
        assert!(!row(&rows, "Source de la géométrie").unwrap().contains("LBA"));
    }
    // VHDX : secteurs logique et physique des métadonnées ; pas de géométrie CHS dans ce format.
    let ev = open(&fixture("disque.vhdx", "vhdx"));
    assert_eq!(sector(&ev), Some((512, "métadonnées du VHDX")));
    assert_eq!((ev.disk.physical_sector, ev.disk.chs.is_none()), (Some(512), true));
    // VMDK : descripteur intégré (clairsemé, streamOptimized) ou fichier à part (plat).
    // Le descripteur et son fichier de données, côte à côte dans le même dossier.
    let flat = fixture("plat.vmdk", "vmdk");
    fixture("plat-flat.vmdk", "vmdk");
    for path in [fixture("clair.vmdk", "vmdk"), fixture("flux.vmdk", "vmdk"), flat] {
        let ev = open(&path);
        assert_eq!(chs(&ev), Some((Chs { cylinders: 28, heads: 16, sectors_per_track: 63 }, "descripteur du VMDK (ddb.geometry)")), "{}", path.display());
        assert_eq!(row(&ev.disk.params, "Contrôleur virtuel"), Some("ide"));
    }
    // VDI (VBoxManage) : secteur de l'en-tête, géométrie laissée à zéro : rien d'inventé.
    let ev = open(&fixture("dyn.vdi", "vdi"));
    assert_eq!(sector(&ev), Some((512, "en-tête du VDI")));
    assert_eq!(ev.disk.chs, None);
}

#[test]
fn e01_et_tables_de_partitions() {
    // E01 (ewfacquire) : la section « volume » donne le secteur et le support ; sa géométrie est à zéro.
    let ev = open(&fixture("ntfs.E01", "e01"));
    assert_eq!(sector(&ev), Some((512, "section « volume » de l'E01")));
    assert_eq!(ev.disk.chs, None);
    let rows = ev.disk.rows(ev.source.len());
    assert_eq!((row(&rows, "Secteurs"), row(&rows, "Type de support"), row(&rows, "Compression")), (Some("32\u{a0}768"), Some("disque fixe"), Some("rapide")));
    // Le volume NTFS : son secteur d'amorçage.
    let p = &ev.volumes[0].params;
    assert_eq!(row(p, "Taille de cluster"), Some("4\u{a0}096 octets (4,0 Kio)"));
    assert_eq!((row(p, "Cluster de la MFT"), row(p, "Enregistrement de la MFT")), (Some("4"), Some("1\u{a0}024 octets (1,0 Kio)")));
    assert!(row(p, "Numéro de série").is_some_and(|s| s.ends_with("2070-793C)")));

    // MBR fabriqué par un outil récent : adresses CHS à zéro, seulement le secteur.
    let path = fixture("mbr_disk.img", "mbr");
    let ev = open(&path);
    assert_eq!(sector(&ev).map(|s| s.0), Some(512));
    assert_eq!(ev.disk.chs, None, "pas de géométrie inventée");
    // Les mêmes partitions avec leurs adresses CHS en 255 têtes et 63 secteurs (fdisk) : la géométrie est retrouvée.
    let mut data = std::fs::read(&path).unwrap();
    let put = |e: &mut [u8], c: u16, h: u8, s: u8| {
        e[0] = h;
        e[1] = s | (((c >> 8) as u8 & 3) << 6);
        e[2] = c as u8;
    };
    put(&mut data[447..450], 0, 32, 33);
    put(&mut data[451..454], 0, 162, 34);
    put(&mut data[463..466], 0, 162, 35);
    put(&mut data[467..470], 1, 167, 38);
    let chs_path = path.with_file_name("mbr_chs.img");
    std::fs::write(&chs_path, data).unwrap();
    let ev = open(&chs_path);
    assert_eq!(chs(&ev), Some((Chs { cylinders: 1, heads: 255, sectors_per_track: 63 }, "adresses CHS des partitions de la table MBR")));
    // Les cylindres sont ceux qui tiennent entiers dans le disque : le reste fait moins d'un cylindre, sans mention LBA.
    let rows = ev.disk.rows(ev.source.len());
    assert_eq!(row(&rows, "Source de la géométrie"), Some("adresses CHS des partitions de la table MBR"));

    // GPT : secteur d'après la position de l'en-tête.
    let ev = open(&fixture("gpt_disk.img", "gpt"));
    assert_eq!(sector(&ev), Some((512, "position de l'en-tête GPT")));
    // Ses volumes : FAT (mkfs.fat) et ext4 (mkfs.ext4).
    let fat = &ev.volumes[0].params;
    assert_eq!((row(fat, "Taille de cluster"), row(fat, "Numéro de série"), row(fat, "Type déclaré")), (Some("2\u{a0}048 octets (2,0 Kio)"), Some("664B-F7B4"), Some("FAT12")));
    assert_eq!(row(fat, "Géométrie inscrite au formatage"), Some("2 têtes, 32 secteurs par piste"));
    let ext = &ev.volumes[1].params;
    assert_eq!((row(ext, "Taille de bloc"), row(ext, "UUID")), (Some("1\u{a0}024 octets (1,0 Kio)"), Some("f6819038-a018-407d-b252-aaeca9ecd5ec")));
    assert_eq!((row(ext, "État"), row(ext, "Journal")), (Some("démonté proprement"), Some("oui")));
    assert!(row(ext, "Fonctions").is_some_and(|f| f.contains("extent") && f.contains("metadata_csum")));
    // Image d'un seul volume, sans table : pas de secteur de disque affirmé.
    let ev = open(&fixture("ext4.img", "ext4"));
    assert!(ev.disk.is_empty());
    assert_eq!(row(&ev.volumes[0].params, "Nom du volume"), Some("EXT4ESSAI"));
}

#[test]
fn iso_et_apfs() {
    let ev = open(&fixture("joliet.iso", "iso"));
    let p = &ev.volumes[0].params;
    assert_eq!((row(p, "Identifiant du volume"), row(p, "Taille de bloc logique")), (Some("JOLIET"), Some("2\u{a0}048 octets (2,0 Kio)")));
    assert_eq!(row(p, "Extensions"), Some("Joliet (noms longs Unicode)"));
    assert!(row(p, "Création").is_some_and(|d| d.contains("(UTC+")));
    // Conteneur APFS : ses membres et le conteneur lui-même portent ses paramètres.
    let ev = open(&fixture("mac_dechiffre.img", "apfs"));
    for v in ev.volumes.iter().filter(|v| v.container.is_some()) {
        assert_eq!(row(&v.params, "Taille de bloc"), Some("4\u{a0}096 octets (4,0 Kio)"));
        assert_eq!(row(&v.params, "Fusion Drive"), None);
    }
}

#[test]
fn mode_logique_le_systeme_du_poste() {
    let dir = std::env::temp_dir().join(format!("oexplore-geo-{}-logique", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"contenu").unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    assert!(ev.disk.is_empty(), "pas de disque lu en mode logique");
    let p = &ev.volumes[0].params;
    #[cfg(unix)]
    assert!(row(p, "Taille de bloc annoncée par le système").is_some(), "{p:?}");
    #[cfg(target_os = "linux")]
    assert!(row(p, "Système de fichiers du poste").is_some_and(|f| !f.is_empty()), "{p:?}");
    let _ = p;
}

/// Descripteur VMDK aux géométries démesurées (cas de la revue de la
/// vingt et unième passe) : la preuve s'ouvre, ses lignes s'affichent, la
/// géométrie est dite incohérente. Avant, `Disk::rows` débordait, et
/// l'application se fermait dès que le panneau Propriétés montrait le disque.
#[test]
fn vmdk_a_geometrie_demesuree() {
    let dir = std::env::temp_dir().join(format!("oexplore-geo-{}-demesure", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("flat.bin"), vec![0u8; 1 << 20]).unwrap();
    let text = "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n\nRW 2048 FLAT \"flat.bin\" 0\n\n\
                ddb.geometry.cylinders = \"4294967295\"\nddb.geometry.heads = \"4294967295\"\nddb.geometry.sectors = \"4294967295\"\nddb.adapterType = \"ide\"\n";
    let path = dir.join("geo.vmdk");
    std::fs::write(&path, text).unwrap();
    let ev = open(&path);
    let (c, _) = chs(&ev).expect("géométrie relevée, telle quelle");
    assert_eq!((c.cylinders, c.heads, c.sectors_per_track), (4_294_967_295, 4_294_967_295, 4_294_967_295));
    let rows = ev.disk.rows(ev.source.len());
    assert!(row(&rows, "Source de la géométrie").unwrap().contains("géométrie incohérente, rien n'en est déduit"), "{rows:?}");
    assert!(!row(&rows, "Source de la géométrie").unwrap().contains("LBA"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Un secteur d'amorçage NTFS piégé sur une partition (cas de la revue de la
/// vingt et unième passe : octet 0x0D à 0xC1, soit 2^63 secteurs par cluster)
/// n'empêche plus d'ouvrir le disque. Avant, la lecture de ses paramètres
/// débordait hors de la protection propre à chaque volume, et toute
/// l'ouverture échouait (« structure incohérente »), partitions saines comprises.
#[test]
fn secteur_ntfs_piege_sur_une_partition() {
    let p = fixture("mbr_disk.img", "piege");
    let mut data = std::fs::read(&p).unwrap();
    // Zone non partitionnée en fin de disque (13 Mio) : un faux secteur d'amorçage NTFS.
    let at = 13_631_488usize;
    let boot = &mut data[at..at + 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 0xC1;
    boot[40..48].copy_from_slice(&2048u64.to_le_bytes());
    boot[510] = 0x55;
    boot[511] = 0xAA;
    std::fs::write(&p, &data).unwrap();
    let ev = open(&p);
    // Les partitions saines sont analysées comme d'habitude.
    assert_eq!(ev.volumes.len(), 3);
    assert_eq!(ev.volumes[0].label, "FATESSAI");
    assert_eq!(ev.volumes[1].label, "EXT4ESSAI");
    assert!(ev.volumes[1].catalog.nodes.len() > 1);
    // La zone piégée est un volume NTFS dont l'analyse échoue, valeur brute montrée.
    let v = &ev.volumes[2];
    assert_eq!(v.fs, oexplore_engine::volume::FsKind::Ntfs);
    assert_eq!(row(&v.params, "Secteurs par cluster"), Some("valeur 0xC1 incohérente"));
    assert_eq!(row(&v.params, "Taille de cluster"), None);
    assert!(v.notes.iter().any(|n| n.contains("Analyse NTFS impossible")), "{:?}", v.notes);
}

/// Une image PNG de 1 × 1 pixel, entière (sommes de contrôle justes).
const PNG: [u8; 67] = [
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0, 0x3A, 0x7E, 0x9B, 0x55, 0, 0, 0, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60,
    0, 0, 0, 2, 0, 1, 0x48, 0xAF, 0xA4, 0x71, 0, 0, 0, 0, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

/// Point 7 de la revue du 27 décembre : ce qui se trouve après la fin d'un
/// système de fichiers, dans sa partition, après la fin d'un ISO ou dans les
/// derniers secteurs hors de tout cluster, est montré comme un volume de plus,
/// après les autres, et le carving le fouille.
#[test]
fn espace_apres_le_systeme_de_fichiers() {
    use oexplore_engine::carve;
    let png = |ev: &Evidence, v: usize| {
        let out = carve::run(&ev.volumes[v], &carve::CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}).unwrap();
        out.nodes.iter().filter(|n| n.name.ends_with(".png")).count()
    };
    let ecrire = |test: &str, data: &[u8]| {
        let p = fixture("fat.img", test).with_file_name("apres.dd");
        std::fs::write(&p, data).unwrap();
        p
    };
    let lire = |name: &str, test: &str| std::fs::read(fixture(name, test)).unwrap();

    // Partition plus grande que son système de fichiers : 64 Kio de reste.
    let fat = lire("fat.img", "apres-fat");
    let (debut, reste) = (2048 * 512usize, 128 * 512usize);
    let mut d = vec![0u8; debut];
    d.extend_from_slice(&fat);
    d.resize(debut + fat.len() + reste, 0);
    d[446 + 4] = 0x0C;
    d[454..458].copy_from_slice(&2048u32.to_le_bytes());
    d[458..462].copy_from_slice(&(((fat.len() + reste) / 512) as u32).to_le_bytes());
    d[510..512].copy_from_slice(&[0x55, 0xAA]);
    let n = |ev: &Evidence| ev.volumes.len();
    let vide = open(&ecrire("apres-fat", &d));
    let sans = n(&vide);
    d[debut + fat.len() + 8192..][..PNG.len()].copy_from_slice(&PNG);
    let ev = open(&ecrire("apres-fat", &d));
    assert_eq!(n(&ev), sans + 1, "un reste nul ne se montre pas, un reste écrit si");
    let v = ev.volumes.last().unwrap();
    assert!(v.offset as usize <= debut + fat.len() && v.offset + v.len == d.len() as u64, "{} {}", v.offset, v.len);
    assert_eq!(v.part_type, "espace après le système de fichiers de la partition 1");
    assert!(v.title().contains("espace après le système de fichiers"), "{}", v.title());
    assert_eq!(png(&ev, sans), 1);

    // NTFS sans table de partitions : sa copie de secours n'est pas un reste.
    let mut d = lire("ntfs.img", "apres-ntfs");
    assert_eq!(n(&open(&ecrire("apres-ntfs", &d))), 1);
    d.extend_from_slice(&[0; 512]);
    d.extend_from_slice(&PNG);
    d.resize(d.len().next_multiple_of(512), 0);
    let ev = open(&ecrire("apres-ntfs", &d));
    assert_eq!((n(&ev), png(&ev, 1)), (2, 1));

    // Données ajoutées à la fin d'une image ISO.
    let mut d = lire("joliet.iso", "apres-iso");
    let sans = n(&open(&ecrire("apres-iso", &d)));
    let iso = d.len();
    d.resize(iso + 4096, 0);
    d[iso + 2048..][..PNG.len()].copy_from_slice(&PNG);
    let ev = open(&ecrire("apres-iso", &d));
    assert_eq!((sans, n(&ev), png(&ev, sans)), (1, 2, 1));

    for test in ["apres-fat", "apres-ntfs", "apres-iso"] {
        let _ = std::fs::remove_dir_all(fixture("fat.img", test).parent().unwrap());
    }
}

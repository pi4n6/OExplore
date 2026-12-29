//! Noms des volumes, selon ce qui est analysé : « Partition N » pour une
//! partition d'une image ou d'un disque ; le nom du dossier en mode logique ;
//! « Volume » pour un volume lu seul (clé USB, volume du poste qui porte un
//! dossier ouvert en bas niveau).

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::catalog::Volume;
use oexplore_engine::source::{ImageFormat, MemSource, Source};
use oexplore_engine::{evidence_from_source, open_evidence, open_logical, Evidence};

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-titres-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn image(nom: &str, d: &std::path::Path) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/{nom}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let path = d.join(nom);
    std::fs::write(&path, data).unwrap();
    path
}

/// L'image, lue comme le serait le support du poste (`\\.\D:`).
fn en_direct(path: &std::path::Path) -> Evidence {
    let octets = std::fs::read(path).unwrap();
    let source: Source = Arc::new(MemSource(octets.into()));
    evidence_from_source(path, source, ImageFormat::Device, Vec::new(), Vec::new(), &|_, _, _| {}, &Arc::new(AtomicBool::new(false))).unwrap()
}

/// (titre sans le système de fichiers, devant un chemin, en court, dossier d'export).
fn noms(v: &Volume) -> [String; 4] {
    [v.title().split(" — ").next().unwrap().to_string(), v.place(), v.short_place(), v.export_name()]
}

#[test]
fn dossier_en_mode_logique_sans_partition() {
    let d = dir("Documents");
    std::fs::write(d.join("a.txt"), b"a").unwrap();
    let ev = open_logical(&d, &|_, _, _| {}).unwrap();
    let nom = d.file_name().unwrap().to_string_lossy().into_owned();
    let v = &ev.volumes[0];
    assert_eq!(v.title(), format!("Dossier « {nom} » — mode logique (lu par le système)"));
    assert_eq!(noms(v), [format!("Dossier « {nom} »"), format!("Dossier « {nom} »"), nom.clone(), format!("Dossier « {nom} »")]);
    // Un lecteur ou un partage entier, tel que Windows en donne le chemin : pas de nom de dossier.
    for (chemin, titre, court, export) in [(r"\\?\D:\", r"D:\", "D:", "Dossier « D »"), (r"\\?\UNC\serveur\partage\", r"\\serveur\partage\", r"\\serveur\partage", r"Dossier « \\serveur\partage »"), ("/", "/", "", "Dossier")] {
        let mut racine = v.derive(Default::default(), None);
        racine.label = chemin.into();
        // Sous Windows, « partage » n'est pas le nom d'un dossier : c'est une racine, comme ici.
        assert_eq!(noms(&racine), [format!("Dossier « {titre} »"), format!("Dossier « {titre} »"), court.into(), export.into()], "{chemin}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn partition_d_une_image_volume_lu_en_direct() {
    let d = dir("ntfs");
    let path = image("ntfs.img", &d);
    let ev = open_evidence(&path, &|_, _, _| {}).unwrap();
    let nom = |v: &Volume| if v.label.is_empty() { String::new() } else { format!(" « {} »", v.label) };
    let v = &ev.volumes[0];
    assert_eq!(noms(v), [format!("Partition 1{}", nom(v)), "Partition 1".into(), "P1".into(), "Partition 1".into()]);
    // Le même volume, lu en direct sur le poste : pas de table de partitions, pas de partition.
    let ev = en_direct(&path);
    let v = &ev.volumes[0];
    let (seul, plusieurs) = (["Volume", "Volume", "Volume"], ["Volume 1", "V1", "Volume 1"]);
    let attendu = if ev.volumes.len() > 1 { plusieurs } else { seul };
    assert_eq!(noms(v), [format!("{}{}", attendu[0], nom(v)), attendu[0].into(), attendu[1].into(), attendu[2].into()]);
    assert!(v.title().ends_with("— NTFS"));
    // Un disque partitionné lu en direct garde ses numéros de partition.
    let ev = en_direct(&image("mbr_disk.img", &d));
    for v in &ev.volumes {
        assert_eq!(v.place(), format!("Partition {}", v.index + 1));
    }
    assert!(ev.volumes.len() > 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// L'étendue laissée après le système de fichiers est montrée à part : un
/// numéro la distingue du volume.
#[test]
fn deux_volumes_lus_en_direct_numerotes() {
    let d = dir("reste");
    let path = image("ntfs.img", &d);
    let mut octets = std::fs::read(&path).unwrap();
    octets.resize(octets.len() + (8 << 20), 0x5A);
    std::fs::write(&path, octets).unwrap();
    let ev = en_direct(&path);
    assert_eq!(ev.volumes.iter().map(|v| (v.place(), v.short_place())).collect::<Vec<_>>(), [("Volume 1".to_string(), "V1".to_string()), ("Volume 2".into(), "V2".into())]);
    let _ = std::fs::remove_dir_all(&d);
}

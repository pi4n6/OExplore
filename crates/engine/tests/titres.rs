//! Titres des volumes : « Partition N » pour une partition d'une image ; rien
//! de tel pour un dossier ouvert, en mode logique (son nom) ou en bas niveau
//! (le volume du poste qui le porte).

use std::io::Read;
use std::path::PathBuf;

use oexplore_engine::{open_evidence, open_logical};

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-titres-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn dossier_en_mode_logique_sans_partition() {
    let d = dir("Documents");
    std::fs::write(d.join("a.txt"), b"a").unwrap();
    let ev = open_logical(&d, &|_, _, _| {}).unwrap();
    let nom = d.file_name().unwrap().to_string_lossy().into_owned();
    for titre in [ev.volumes[0].title(), ev.volumes[0].volume_title()] {
        assert_eq!(titre, format!("Dossier « {nom} » — mode logique (lu par le système)"));
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn volume_porteur_d_un_dossier_sans_numero_de_partition() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs.img.gz");
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let d = dir("ntfs");
    let path = d.join("ntfs.img");
    std::fs::write(&path, data).unwrap();
    let ev = open_evidence(&path, &|_, _, _| {}).unwrap();
    let v = &ev.volumes[0];
    assert!(v.title().starts_with("Partition 1"), "{}", v.title());
    assert!(v.volume_title().starts_with("Volume") && v.volume_title().ends_with("— NTFS"), "{}", v.volume_title());
    assert_eq!(v.volume_title().replacen("Volume", "Partition 1", 1), v.title());
    let _ = std::fs::remove_dir_all(&d);
}

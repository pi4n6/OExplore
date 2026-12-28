//! Mode logique : un dossier lu à travers le système, sans rien modifier.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use oexplore_engine::carve::{self, CarveError, CarveOptions};
#[cfg(unix)]
use oexplore_engine::catalog::F_SYMLINK;
use oexplore_engine::catalog::{F_HIDDEN, ROOT};
use oexplore_engine::source::ImageFormat;
use oexplore_engine::volume::FsKind;
use oexplore_engine::{hash, open_logical};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-logique-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dossier_lu_par_le_systeme() {
    let dir = scratch("lecture");
    let big: Vec<u8> = (0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    fs::write(dir.join("note.txt"), b"bonjour").unwrap();
    fs::create_dir_all(dir.join("photos/2024")).unwrap();
    fs::write(dir.join("photos/2024/gros.bin"), &big).unwrap();
    fs::write(dir.join(".cache"), b"x").unwrap();
    fs::write(dir.join("vide"), b"").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("note.txt", dir.join("lien")).unwrap();
    let before = fs::metadata(dir.join("note.txt")).unwrap().modified().unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    assert_eq!(ev.format, ImageFormat::Logical);
    assert!(ev.is_logical() && ev.is_live());
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Logical);
    let find = |p: &str| vol.catalog.find_path(p).unwrap_or_else(|| panic!("{p} absent"));

    assert_eq!(vol.read_head(find("/note.txt"), usize::MAX).unwrap(), b"bonjour");
    let gros = find("/photos/2024/gros.bin");
    assert_eq!(vol.node(gros).size, big.len() as u64);
    assert_eq!(vol.read_head(gros, usize::MAX).unwrap(), big);
    // Lecture au milieu, puis alternée avec un autre fichier.
    let mut part = [0u8; 16];
    assert_eq!(vol.read_node(gros, 123_456, &mut part).unwrap(), 16);
    assert_eq!(&part, &big[123_456..123_472]);
    assert_eq!(vol.read_head(find("/note.txt"), 3).unwrap(), b"bon");
    assert!(vol.node(find("/.cache")).flags & F_HIDDEN != 0 || cfg!(windows));
    assert_eq!(vol.data_len(find("/vide")), 0);
    assert!(vol.node(find("/photos")).is_dir);
    assert!(vol.node(find("/photos")).modified.is_some());
    #[cfg(unix)]
    {
        let lien = find("/lien");
        assert!(vol.node(lien).flags & F_SYMLINK != 0);
        assert_eq!(vol.read_head(lien, 100).unwrap(), b"note.txt"); // cible, non suivie
    }
    assert_eq!(vol.catalog.children(ROOT).len(), if cfg!(unix) { 5 } else { 4 });

    // Empreintes et export fonctionnent comme pour une image.
    let out = scratch("export");
    let h = hash::export_node(vol, gros, &out.join("gros.bin")).unwrap();
    assert_eq!(fs::read(out.join("gros.bin")).unwrap(), big);
    assert_eq!(h.md5.len(), 32);

    // Pas de support brut : le carving refuse, sans rien toucher.
    assert!(matches!(carve::run(vol, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}), Err(CarveError::Logical)));
    // Rien n'a été modifié dans le dossier.
    assert_eq!(fs::metadata(dir.join("note.txt")).unwrap().modified().unwrap(), before);
    assert_eq!(fs::read(dir.join("note.txt")).unwrap(), b"bonjour");
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

#[test]
fn refus_et_erreurs() {
    let dir = scratch("refus");
    fs::write(dir.join("f"), b"1").unwrap();
    assert!(open_logical(&dir.join("f"), &|_, _, _| {}).is_err(), "un fichier n'est pas un dossier");
    assert!(open_logical(&dir.join("absent"), &|_, _, _| {}).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Dossier illisible : listé, signalé dans les notes, le reste est lu.
        fs::create_dir(dir.join("ferme")).unwrap();
        fs::write(dir.join("ferme/secret"), b"s").unwrap();
        fs::set_permissions(dir.join("ferme"), fs::Permissions::from_mode(0o000)).unwrap();
        let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
        let vol = &ev.volumes[0];
        let root_user = fs::read_dir(dir.join("ferme")).is_ok();
        fs::set_permissions(dir.join("ferme"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(vol.catalog.find_path("/f").is_some() && vol.catalog.find_path("/ferme").is_some());
        if !root_user {
            assert!(vol.notes.iter().any(|n| n.contains("refusé")), "{:?}", vol.notes);
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// Windows, volume NTFS : les flux de données alternatifs sont listés en mode
/// logique, comme « nom:flux », et lus par le système.
#[cfg(windows)]
#[test]
fn flux_alternatifs_sous_windows() {
    use oexplore_engine::catalog::F_ADS;
    let dir = scratch("flux");
    let file = dir.join("note.txt");
    std::fs::write(&file, b"visible").unwrap();
    // Un flux nommé ne s'écrit que sur NTFS : ailleurs (ReFS, FAT), l'essai est sans objet.
    if std::fs::write(dir.join("note.txt:secret"), b"flux cache").is_err() {
        eprintln!("volume sans flux nommés : essai sauté");
        return;
    }
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let ads = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "note.txt:secret").expect("flux listé");
    assert!(vol.node(ads).flags & F_ADS != 0);
    assert_eq!(vol.read_head(ads, 64).unwrap(), b"flux cache");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sous Windows, un fichier à l'attribut « hors connexion » (celui que portent,
/// avec d'autres, les fichiers OneDrive en ligne seulement) est listé, jamais
/// ouvert : ni pendant le parcours, ni après, s'il l'a reçu depuis.
#[cfg(windows)]
#[test]
fn fichier_en_ligne_jamais_lu() {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use oexplore_engine::catalog::F_ONLINE;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileAttributesW(name: *const u16, attributes: u32) -> i32;
    }
    let offline = |p: &Path| {
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY : chemin terminé par un zéro.
        assert!(unsafe { SetFileAttributesW(wide.as_ptr(), 0x1000) } != 0, "{}", std::io::Error::last_os_error());
    };
    let dir = scratch("en-ligne");
    for n in ["avant.txt", "apres.txt", "local.txt"] {
        fs::write(dir.join(n), b"contenu").unwrap();
    }
    offline(&dir.join("avant.txt"));
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    offline(&dir.join("apres.txt"));
    let vol = &ev.volumes[0];
    let find = |p: &str| vol.catalog.find_path(p).unwrap_or_else(|| panic!("{p} absent"));
    assert_eq!(vol.read_head(find("/local.txt"), 100).unwrap(), b"contenu");
    let avant = find("/avant.txt");
    assert_eq!((vol.node(avant).flags & F_ONLINE, vol.node(avant).size), (F_ONLINE, 7));
    assert_eq!(vol.completeness(avant).missing, 7);
    let e = vol.read_head(find("/apres.txt"), 100).expect_err("remis en ligne depuis le parcours").to_string();
    assert!(e.contains("contenu en ligne"), "{e}");
}

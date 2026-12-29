//! OExplore — visionneuse forensique d'images disque (dd, E01, AFF4).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// Textes dans les deux langues (`tr!`, `trf!`, `trm!`), pour tous les modules.
#[macro_use]
extern crate oexplore_engine;

mod affaire;
mod apercus;
mod app;
mod auto;
mod balises;
mod browserview;
mod carving;
mod case;
mod childview;
mod contenu;
mod crcview;
mod csv;
mod dates;
mod devices;
mod exif;
mod exporter;
mod garde;
mod hexview;
mod icon_detect;
mod icons;
mod images;
mod imagescles;
mod jobs;
mod journal;
mod langue;
mod listes;
mod mail;
mod mailview;
mod media;
mod mpv;
mod osview;
mod ouvrir;
mod p2pview;
mod pdf;
mod pe;
mod placeview;
mod pochette;
mod portee;
mod prive;
mod rapport;
mod report;
mod sandbox;
mod settings;
mod support;
mod tab;
mod temporaires;
mod theme;
mod thumbs;
mod titre;
mod tree;
mod viewer;

use eframe::egui;

/// Allocateur du système, qui compte la mémoire occupée : la mémoire maximale
/// réglée (Réglages > Paramètres > Ressources) se mesure par lui.
#[global_allocator]
static ALLOCATOR: oexplore_engine::limits::Counting = oexplore_engine::limits::Counting;

/// Efface un secret de la mémoire avant de le libérer (mot de passe saisi) :
/// `String::clear` ne fait que remettre la longueur à zéro.
pub fn wipe(s: &mut String) {
    // SAFETY : des zéros forment de l'UTF-8 valide, et la chaîne est vidée aussitôt.
    unsafe {
        let v = s.as_mut_vec();
        for b in v.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

/// Sous Windows, les DLL chargées par leur seul nom (par OExplore ou par ses
/// bibliothèques) ne sont plus cherchées dans le dossier courant ni dans le
/// PATH : seulement dans le dossier d'OExplore et dans ceux du système. Lancé
/// depuis un dossier d'export, OExplore ne charge pas une DLL tirée de la preuve.
#[cfg(windows)]
fn safe_dll_search() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(flags: u32) -> i32;
    }
    const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;
    // SAFETY : un drapeau documenté, sans pointeur ; un échec laisse l'ordre par défaut.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    }
}

/// Réglages gardés sous l'ancien nom du logiciel (Vestige) : repris une fois,
/// au premier lancement sous le nom d'OExplore. L'ancien fichier reste en place.
fn reprendre_les_reglages_de_vestige() {
    let (Some(nouveau), Some(ancien)) = (eframe::storage_dir("OExplore"), eframe::storage_dir("Vestige")) else { return };
    let (n, a) = (nouveau.join("app.ron"), ancien.join("app.ron"));
    if nouveau != ancien && !n.exists() && a.is_file() && std::fs::create_dir_all(&nouveau).is_ok() {
        let _ = std::fs::copy(&a, &n);
    }
}

fn main() -> eframe::Result {
    #[cfg(windows)]
    safe_dll_search();
    // OExplore relancé comme décodeur d'une image clé (vignettes vidéo) : pas
    // d'interface, une image de l'entrée standard vers la sortie standard.
    if std::env::args_os().nth(1).is_some_and(|a| a == imagescles::DRAPEAU) {
        imagescles::servir();
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("OExplore")
            .with_inner_size([1400.0, 880.0])
            .with_min_inner_size([960.0, 600.0]),
        // La taille de la fenêtre est gardée par OExplore avec ses réglages, et
        // pas par eframe : celui-ci réécrirait app.ron à chaque déplacement, y
        // compris quand l'écriture est suspendue (preuve vivante qui porte le
        // dossier de données d'OExplore ; voir `App::save`).
        persist_window: false,
        ..Default::default()
    };
    reprendre_les_reglages_de_vestige();
    // Une image peut être passée en argument : oexplore preuve.E01
    // De même un périphérique (oexplore /dev/sdb) ou un dossier à lire en bas niveau.
    let initial = std::env::args().nth(1).filter(|a| !a.is_empty()).map(std::path::PathBuf::from);
    eframe::run_native(
        "OExplore",
        options,
        Box::new(move |cc| {
            theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc, initial)))
        }),
    )
}

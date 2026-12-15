//! Outil d'essai : décode l'image principale d'un ou plusieurs AVIF et
//! affiche le format et l'empreinte de ses plans (comme `attendu-avif.txt`),
//! ses dimensions affichées ; avec `--png dossier`, y écrit l'image finale.
//!
//! cargo run --example avif -- [--png dossier] image.avif…

use oexplore_images_cles::avif;
use sha2::{Digest, Sha256};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let png = if args.first().map(String::as_str) == Some("--png") {
        let d = args.remove(1);
        args.remove(0);
        Some(d)
    } else {
        None
    };
    for f in args {
        let data = match std::fs::read(&f) {
            Ok(d) => d,
            Err(e) => {
                println!("{f} erreur lecture : {e}");
                continue;
            }
        };
        match avif::plans(&data) {
            Ok((format, plans)) => {
                let e: String = Sha256::digest(&plans).iter().map(|b| format!("{b:02x}")).collect();
                let dims = avif::dimensions(&data).map(|(l, h)| format!("{l}x{h}")).unwrap_or_else(|e| e.to_string());
                println!("{f} {format} {e} {dims}");
                if let (Some(dir), Ok(d)) = (&png, avif::decoder(&data)) {
                    let nom = std::path::Path::new(&f).file_stem().unwrap().to_string_lossy().to_string();
                    image::save_buffer(std::path::Path::new(dir).join(format!("{nom}.png")), &d.rgba, d.largeur, d.hauteur, image::ColorType::Rgba8).unwrap();
                }
            }
            Err(e) => println!("{f} erreur : {e}"),
        }
    }
}

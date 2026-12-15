//! Graines de fuzzing : écrit le message de décodage (`Entree`) de chaque
//! image clé des vidéos données, pour que la cible `images_cles` exerce
//! directement les décodeurs.
//!
//! cargo run --example graines -- dossier video1.mp4 video2.mov …

use oexplore_images_cles::Video;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dossier = std::path::Path::new(&args[1]);
    for f in &args[2..] {
        let data = std::fs::read(f)?;
        let Ok(video) = Video::ouvrir(&data) else { continue };
        let nom = std::path::Path::new(f).file_stem().unwrap_or_default().to_string_lossy().into_owned();
        for i in 0..video.cles().len() {
            if let Ok(e) = video.echantillon(&data, i) {
                std::fs::write(dossier.join(format!("{nom}-{i}.entree")), e.entree.serialiser())?;
            }
        }
    }
    Ok(())
}

//! Outil d'essai : décode toutes les images clés d'une vidéo (ou `n` réparties)
//! et affiche leur provenance ; avec un dossier, y écrit chaque image en PNG.
//!
//! cargo run --example extraire -- video.mp4 [n] [dossier]

use oexplore_images_cles::{decoder, Video};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1])?;
    let video = Video::ouvrir(&data)?;
    let (codec, format) = video.codec();
    println!("{} piste {} : {format} {codec:?}, {} échantillons, {} images clés retenues (une sur {}), durée {:?} s (instants : {:?}), orientation {:?}, {} hors du fichier{}",
        video.piste.conteneur.nom(), video.piste.id, video.piste.echantillons, video.cles().len(), video.piste.pas, video.duree(), video.piste.temps, video.piste.orientation, video.piste.hors_fichier,
        match (video.fragmente, video.piste.echantillonne) { (true, _) => ", fragmentée", (_, true) => ", échantillonnée", _ => "" });
    let choix: Vec<usize> = match args.get(2).and_then(|n| n.parse().ok()) {
        Some(n) => video.choisir(n),
        None => (0..video.cles().len()).collect(),
    };
    for i in choix {
        let e = video.echantillon(&data, i)?;
        let p = &e.provenance;
        match decoder(&e) {
            Ok(img) => {
                let d = &img.decodee;
                println!("n°{} pos {} long {} t {:.3} {}x{} {} {} octets:{} pixels:{}", p.numero, p.position, p.longueur, p.instant, d.largeur, d.hauteur, d.pixels, d.decodeur, hex(&p.empreinte_octets), hex(&d.empreinte_pixels));
                if let Some(dir) = args.get(3) {
                    // Numéro d'échantillon, ou position quand il est inconnu (0).
                    let nom = if p.numero > 0 { format!("cle_{:06}", p.numero) } else { format!("cle_p{}", p.position) };
                    let out = std::path::Path::new(dir).join(format!("{nom}.png"));
                    image::save_buffer(out, &d.rgba, d.largeur, d.hauteur, image::ColorType::Rgba8)?;
                    if let Ok((_, plans)) = oexplore_images_cles::plans_decodes(&e.entree) {
                        std::fs::write(std::path::Path::new(dir).join(format!("{nom}.yuv")), plans)?;
                    }
                }
            }
            Err(err) => println!("n°{} pos {} long {} : ÉCHEC {err}", p.numero, p.position, p.longueur),
        }
    }
    Ok(())
}

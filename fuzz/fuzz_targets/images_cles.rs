//! Index (MP4/MOV/3GP fragmentés ou non, Matroska/WebM, AVI, MPEG-TS, MPEG-PS,
//! FLV, Dahua DAV, ASF, RealMedia, Ogg, MXF, DV, flux bruts) et décodage des images
//! clés (crate images-cles : HEVC, H.264, MPEG-1/2, MPEG-4 Part 2, H.263,
//! Sorenson Spark, MPEG-4 de Microsoft, WMV1, WMV2, DV, ProRes, VP8, VP9,
//! Theora, WMV3 et VC-1, RealVideo 1 à 10, AV1, VP6, Cinepak, MJPEG), et
//! images AVIF (module `avif` : conteneur HEIF, grilles, opacité) :
//! toute entrée doit donner une erreur ou des images, sans panique ni boucle.
//! Corpus de départ : les vidéos de crates/images-cles/tests/fixtures, et les
//! messages de décodage qu'en tire `cargo run --example graines`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = oexplore_images_cles::planche(&data, 3);
    // Le message transmis au processus de décodage doit lui aussi résister.
    if let Ok(e) = oexplore_images_cles::Entree::deserialiser(data) {
        let _ = oexplore_images_cles::decoder_entree(&e);
    }
    let _ = oexplore_images_cles::Decodee::deserialiser(data);
    let _ = oexplore_images_cles::avif::dimensions(data);
    let _ = oexplore_images_cles::avif::decoder(data);
});

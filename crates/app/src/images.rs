//! Décodage des images de la preuve, pour le lecteur, les vignettes et la
//! détection des icônes. Tout passe par ici, avec les mêmes règles :
//!  - le format est reconnu au contenu, jamais à l'extension ;
//!  - HEIF / HEIC (photos d'iPhone et de nombreux appareils récents) est
//!    décodé en Rust, sans bibliothèque à installer : d'abord par zune-heic,
//!    rapide et sobre (84 Mo pour une photo de 24 Mpx), puis, s'il échoue,
//!    par heic-decoder, plus gourmand mais plus complet (chrominance 4:2:2
//!    et 4:4:4 des appareils photo, données réparties en plusieurs blocs) ;
//!  - AVIF (HEIF à codage AV1) est décodé par la crate des images clés
//!    (module `avif`, pixels identiques à libavif) : opacité, grilles,
//!    découpe, rotation et miroir compris ;
//!  - l'orientation EXIF est appliquée : une photo prise en portrait
//!    s'affiche droite ;
//!  - une image démesurée (bombe de décompression) est refusée d'après son
//!    seul en-tête, avant toute allocation ;
//!  - un décodeur qui panique sur un fichier piégé n'emporte rien avec lui.

use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

use eframe::egui;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{DynamicImage, GrayAlphaImage, GrayImage, ImageDecoder, ImageReader, RgbImage, RgbaImage};

/// Au-delà, une image est refusée sans être décodée : 400 millions de pixels,
/// soit 1,6 Go une fois en RGBA.
const MAX_PIXELS: u64 = 400_000_000;
/// Taille maximale des données d'un HEIF (leur bloc `mdat`).
const MAX_HEIF_DATA: usize = 256 << 20;
/// Début de la raison donnée pour un AVIF que la crate ne décode pas (image
/// en couches, données dans un autre fichier…) : le fichier n'est pas en
/// cause, la variante du format l'est.
pub fn avif_not_covered() -> &'static str {
    tr!("variante d'AVIF non décodée ici", "AVIF variant not decoded here")
}

/// Image réduite pour l'affichage.
pub struct Decoded {
    pub image: egui::ColorImage,
    /// Dimensions réelles, orientation appliquée, avant réduction.
    pub dims: (u32, u32),
}

/// Codage des images d'un conteneur HEIF, d'après les marques de sa boîte `ftyp`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Heif {
    /// HEVC (H.265) : HEIC, la quasi-totalité des fichiers.
    Hevc,
    /// AV1 : AVIF.
    Av1,
}

fn heif_kind(b: &[u8]) -> Option<Heif> {
    if b.get(4..8) != Some(b"ftyp") || b.len() < 16 {
        return None;
    }
    let size = (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize).clamp(16, b.len().min(512));
    // Marque principale, puis marques compatibles.
    let brands: Vec<&[u8]> = std::iter::once(&b[8..12]).chain(b[16..size].chunks_exact(4)).collect();
    let has = |names: &[&[u8; 4]]| brands.iter().any(|x| names.iter().any(|n| *x == &n[..]));
    if has(&[b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"hevm", b"hevs"]) {
        Some(Heif::Hevc)
    } else if has(&[b"avif", b"avis"]) {
        Some(Heif::Av1)
    } else if has(&[b"mif1", b"msf1", b"miaf"]) {
        Some(Heif::Hevc) // HEIF générique : HEVC dans l'immense majorité des cas
    } else {
        None
    }
}

/// Exécute un décodeur en le protégeant d'une panique.
fn guarded<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(tr!("le décodeur a échoué sur ce fichier (endommagé ou piégé)", "the decoder failed on this file (damaged or booby-trapped)").into()))
}

fn check_size(w: u64, h: u64) -> Result<(), String> {
    if w == 0 || h == 0 {
        Err(tr!("dimensions nulles", "zero dimensions").into())
    } else if w * h > MAX_PIXELS {
        Err(trf!("image démesurée ({w} × {h} pixels), refusée sans être décodée", "oversized image ({w} × {h} pixels), refused without being decoded"))
    } else {
        Ok(())
    }
}

/// Pixels entrelacés 8 bits de zune-heic vers une image.
fn interleaved(px: Vec<u8>, w: u32, h: u32, components: usize) -> Option<DynamicImage> {
    match components {
        4 => RgbaImage::from_raw(w, h, px).map(DynamicImage::ImageRgba8),
        3 => RgbImage::from_raw(w, h, px).map(DynamicImage::ImageRgb8),
        2 => GrayAlphaImage::from_raw(w, h, px).map(DynamicImage::ImageLumaA8),
        1 => GrayImage::from_raw(w, h, px).map(DynamicImage::ImageLuma8),
        _ => None,
    }
}

fn heif_zune(bytes: &[u8]) -> Result<DynamicImage, String> {
    use zune_heic::zune_core::bytestream::ZCursor;
    use zune_heic::zune_core::options::DecoderOptions;
    let options = DecoderOptions::default().set_max_width(32768).set_max_height(32768).set_hevc_max_mdat_size(MAX_HEIF_DATA);
    let mut d = zune_heic::HeifDecoder::new_with_options(ZCursor::new(bytes), options);
    d.decode_headers().map_err(|e| format!("{e:?}"))?;
    let (w, h) = (d.width().unwrap_or(0), d.height().unwrap_or(0));
    check_size(w as u64, h as u64)?;
    let px = d.decode().map_err(|e| format!("{e:?}"))?;
    let components = d.colorspace().map_or(0, |c| c.num_components());
    interleaved(px, w as u32, h as u32, components).ok_or_else(|| tr!("tampon de pixels incohérent", "inconsistent pixel buffer").into())
}

fn heif_full(bytes: &[u8]) -> Result<DynamicImage, String> {
    let info = heic_decoder::probe(bytes).map_err(|e| e.to_string())?;
    check_size(info.width as u64, info.height as u64)?;
    let img = heic_decoder::decode(bytes).map_err(|e| e.to_string())?;
    let rgba = img.to_rgba8().map_err(|e| e.to_string())?;
    drop(img); // les plans YCbCr (4 octets par échantillon) sont libérés aussitôt
    RgbaImage::from_raw(rgba.width as u32, rgba.height as u32, rgba.data).map(DynamicImage::ImageRgba8).ok_or_else(|| tr!("tampon de pixels incohérent", "inconsistent pixel buffer").into())
}

fn decode_heif(bytes: &[u8]) -> Result<DynamicImage, String> {
    guarded(|| heif_zune(bytes))
        .or_else(|first| guarded(|| heif_full(bytes)).map_err(|second| trf!("HEIF non décodé ({second} ; {first})", "HEIF not decoded ({second}; {first})")))
}

/// AVIF : dimensions d'après les propriétés (bombe refusée avant tout
/// décodage), puis image principale décodée, opacité et transformations
/// appliquées.
fn decode_avif(bytes: &[u8]) -> Result<DynamicImage, String> {
    use oexplore_images_cles::{avif, Erreur};
    let raison = |e: Erreur| match e {
        Erreur::CodecNonCouvert(m) => format!("{AVIF_NOT_COVERED} ({m})", AVIF_NOT_COVERED = avif_not_covered()),
        e => e.to_string(),
    };
    let (w, h) = avif::dimensions(bytes).map_err(raison)?;
    check_size(w as u64, h as u64)?;
    let d = avif::decoder(bytes).map_err(raison)?;
    RgbaImage::from_raw(d.largeur, d.hauteur, d.rgba).map(DynamicImage::ImageRgba8).ok_or_else(|| tr!("tampon de pixels incohérent", "inconsistent pixel buffer").into())
}

fn decode_common(bytes: &[u8]) -> Result<DynamicImage, String> {
    let reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
    if reader.format().is_none() {
        return Err(tr!("format d'image non reconnu", "image format not recognized").into());
    }
    let mut decoder = reader.into_decoder().map_err(|e| e.to_string())?;
    let (w, h) = decoder.dimensions();
    check_size(w as u64, h as u64)?;
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).map_err(|e| e.to_string())?;
    img.apply_orientation(orientation);
    Ok(img)
}

/// Vrai si l'en-tête `head` (quelques Kio) est celui d'un format que les
/// décodeurs savent lire : HEIF (HEVC ou AV1), ou un format de la crate
/// `image` compilé ici. Sert à ne pas lire un fichier en entier pour rien.
pub fn decodable(head: &[u8]) -> bool {
    match heif_kind(head) {
        Some(Heif::Hevc | Heif::Av1) => true,
        None => image::guess_format(head).is_ok_and(|f| f.reading_enabled()),
    }
}

/// Image entière, orientation appliquée. Le canal alpha éventuel est celui du
/// format d'origine (GIF, WebP et ICO en ont toujours un, même tout opaque).
pub fn decode_full(bytes: &[u8]) -> Result<DynamicImage, String> {
    match heif_kind(bytes) {
        Some(Heif::Av1) => guarded(|| decode_avif(bytes)),
        Some(Heif::Hevc) => decode_heif(bytes),
        None => guarded(|| decode_common(bytes)),
    }
}

/// Réduit une image à `max` pixels de côté. Une forte réduction prend le
/// filtre rapide, la différence ne se voit pas ; une faible, un filtre fin.
pub fn shrink(img: DynamicImage, max: u32) -> DynamicImage {
    let side = img.width().max(img.height());
    if side <= max {
        img
    } else if side / max.max(1) >= 2 {
        img.thumbnail(max, max)
    } else {
        img.resize(max, max, FilterType::CatmullRom)
    }
}

/// Décode et réduit à `max` pixels de côté au plus.
pub fn decode(bytes: &[u8], max: u32) -> Result<Decoded, String> {
    let img = decode_full(bytes)?;
    let dims = (img.width(), img.height());
    let rgba = shrink(img, max).into_rgba8();
    let image = egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw());
    Ok(Decoded { image, dims })
}

/// Plus grand côté, sans décoder les pixels quand le format le permet.
/// Un HEIF doit être fourni en entier : il range ses descriptions n'importe où.
pub fn side(bytes: &[u8]) -> Option<u32> {
    let dims = match heif_kind(bytes) {
        Some(Heif::Av1) => guarded(|| oexplore_images_cles::avif::dimensions(bytes).map(|(w, h)| (w as u64, h as u64)).map_err(|e| e.to_string())),
        Some(Heif::Hevc) => guarded(|| {
            use zune_heic::zune_core::bytestream::ZCursor;
            use zune_heic::zune_core::options::DecoderOptions;
            let options = DecoderOptions::default().set_hevc_max_mdat_size(MAX_HEIF_DATA);
            let mut d = zune_heic::HeifDecoder::new_with_options(ZCursor::new(bytes), options);
            match d.decode_headers() {
                Ok(()) => Ok((d.width().unwrap_or(0) as u64, d.height().unwrap_or(0) as u64)),
                Err(_) => heic_decoder::probe(bytes).map(|i| (i.width as u64, i.height as u64)).map_err(|e| e.to_string()),
            }
        }),
        None => guarded(|| {
            let reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
            reader.into_dimensions().map(|(w, h)| (w as u64, h as u64)).map_err(|e| e.to_string())
        }),
    };
    dims.ok().filter(|&(w, h)| w > 0 && h > 0).map(|(w, h)| w.max(h).min(u32::MAX as u64) as u32)
}

/// Damier de fond, à la manière des logiciels d'image : il rend la
/// transparence visible, et une icône noire comme une blanche s'y détache.
/// Seule la partie réellement visible est peinte.
pub fn checkerboard(painter: &egui::Painter, rect: egui::Rect, rounding: f32) {
    let visible = rect.intersect(painter.clip_rect());
    if !visible.is_positive() {
        return;
    }
    let (light, dark) = if painter.ctx().style().visuals.dark_mode {
        (egui::Color32::from_gray(72), egui::Color32::from_gray(52))
    } else {
        (egui::Color32::from_gray(238), egui::Color32::from_gray(212))
    };
    painter.rect_filled(rect, rounding, light);
    const SQUARE: f32 = 12.0;
    let first_col = ((visible.left() - rect.left()) / SQUARE).floor().max(0.0) as i64;
    let last_col = ((visible.right() - rect.left()) / SQUARE).ceil().max(0.0) as i64;
    let first_row = ((visible.top() - rect.top()) / SQUARE).floor().max(0.0) as i64;
    let last_row = ((visible.bottom() - rect.top()) / SQUARE).ceil().max(0.0) as i64;
    for row in first_row..last_row {
        for col in first_col..last_col {
            if (row + col) % 2 == 0 {
                continue;
            }
            let origin = egui::pos2(rect.left() + col as f32 * SQUARE, rect.top() + row as f32 * SQUARE);
            let cell = egui::Rect::from_min_max(origin, egui::pos2((origin.x + SQUARE).min(rect.right()), (origin.y + SQUARE).min(rect.bottom()))).intersect(visible);
            if cell.is_positive() {
                painter.rect_filled(cell, 0.0, dark);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marques_heif() {
        let ftyp = |major: &[u8; 4], compat: &[&[u8; 4]]| {
            let mut b = vec![0, 0, 0, (16 + 4 * compat.len()) as u8];
            b.extend_from_slice(b"ftyp");
            b.extend_from_slice(major);
            b.extend_from_slice(&[0; 4]);
            for c in compat {
                b.extend_from_slice(*c);
            }
            b
        };
        assert!(heif_kind(&ftyp(b"heic", &[b"mif1", b"heic"])) == Some(Heif::Hevc));
        assert!(heif_kind(&ftyp(b"avif", &[b"mif1", b"miaf"])) == Some(Heif::Av1));
        assert!(heif_kind(&ftyp(b"avis", &[b"msf1"])) == Some(Heif::Av1));
        assert!(heif_kind(&ftyp(b"mif1", &[b"heic"])) == Some(Heif::Hevc));
        assert!(heif_kind(&ftyp(b"isom", &[b"mp41"])).is_none()); // une vidéo MP4
        assert!(heif_kind(b"\x89PNG\r\n\x1a\n").is_none());
    }

    #[test]
    fn bombe_refusee_sans_allocation() {
        // En-tête PNG annonçant 100 000 × 100 000 pixels, sans données.
        let crc32 = |data: &[u8]| {
            let mut crc = !0u32;
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { 0xEDB8_8320 ^ (crc >> 1) } else { crc >> 1 };
                }
            }
            !crc
        };
        let mut ihdr = b"IHDR".to_vec();
        ihdr.extend_from_slice(&100_000u32.to_be_bytes());
        ihdr.extend_from_slice(&100_000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0d".to_vec();
        png.extend_from_slice(&ihdr);
        png.extend_from_slice(&crc32(&ihdr).to_be_bytes());
        // Blocs IDAT (vide) et IEND : le décodeur lit jusqu'aux données avant de rendre l'en-tête.
        for kind in [&b"IDAT"[..], &b"IEND"[..]] {
            png.extend_from_slice(&[0, 0, 0, 0]);
            png.extend_from_slice(kind);
            png.extend_from_slice(&crc32(kind).to_be_bytes());
        }
        let err = decode_full(&png).unwrap_err();
        assert!(err.contains("démesurée"), "{err}");
        assert_eq!(side(&png), Some(100_000));
    }

    /// AVIF : décodé par la crate des images clés, opacité et
    /// transformations comprises ; une variante non décodée le dit.
    #[test]
    fn avif() {
        let lire = |nom: &str| std::fs::read(format!("{}/../images-cles/tests/fixtures/{nom}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let d = lire("avif-opacite.avif");
        assert!(decodable(&d[..d.len().min(4096)]));
        let img = decode_full(&d).unwrap();
        assert_eq!((img.width(), img.height()), (96, 64));
        let rgba = img.to_rgba8();
        assert!(rgba.pixels().any(|p| p[3] < 255) && rgba.pixels().any(|p| p[3] == 255));
        assert_eq!(side(&d), Some(96));
        // Découpe 80 × 48, quart de tour : 48 × 80.
        let d = lire("avif-transformations.avif");
        assert_eq!(side(&d), Some(80));
        let img = decode(&d, 40).unwrap();
        assert_eq!((img.dims, img.image.size), ((48, 80), [24, 40]));
        // Grille coupée à 66 × 126.
        let img = decode_full(&lire("avif-grille-coupee.avif")).unwrap();
        assert_eq!((img.width(), img.height()), (66, 126));
        let err = decode_full(&lire("avif-couches.avif")).unwrap_err();
        assert!(err.starts_with(avif_not_covered()) && err.contains("a1lx"), "{err}");
        let mut abime = lire("avif-420.avif");
        abime.truncate(abime.len() - 200);
        let err = decode_full(&abime).unwrap_err();
        assert!(!err.starts_with(avif_not_covered()), "{err}");
    }

    #[test]
    fn reduction() {
        let img = DynamicImage::ImageRgba8(RgbaImage::new(1000, 500));
        let small = shrink(img, 100);
        assert_eq!((small.width(), small.height()), (100, 50));
        let img = DynamicImage::ImageRgba8(RgbaImage::new(150, 30));
        assert_eq!(shrink(img, 100).width(), 100); // faible réduction : filtre fin
        let img = DynamicImage::ImageRgba8(RgbaImage::new(80, 30));
        assert_eq!(shrink(img, 100).width(), 80); // jamais agrandie
    }
}

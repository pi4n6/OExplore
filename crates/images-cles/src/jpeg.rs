//! Image d'une vidéo MJPEG : chaque échantillon est un JPEG complet.
//!
//! Beaucoup d'appareils omettent les tables de Huffman et comptent sur les
//! tables par défaut de la norme MJPEG. zune-jpeg (décodeur JPEG d'OExplore)
//! les applique quand il voit le segment `AVI1` : il est ajouté s'il manque.

use crate::Erreur;

/// Segment APP0 `AVI1` (MJPEG d'OpenDML), sans autre contenu utile.
const AVI1: [u8; 18] = [0xFF, 0xE0, 0x00, 0x10, b'A', b'V', b'I', b'1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Le JPEG déclare-t-il ses tables de Huffman (segment DHT avant les données) ?
fn a_des_tables(data: &[u8]) -> bool {
    let mut i = 2;
    while i + 4 <= data.len() {
        if data[i] != 0xFF {
            return false;
        }
        let m = data[i + 1];
        if m == 0xC4 {
            return true;
        }
        if m == 0xDA || m == 0xD9 {
            return false;
        }
        if m == 0xFF || (0xD0..=0xD7).contains(&m) || m == 0x01 {
            i += 1;
            continue;
        }
        let l = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        i += 2 + l;
    }
    false
}

pub fn decoder(data: &[u8]) -> Result<(u32, u32, Vec<u8>), Erreur> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return Err(Erreur::Decodage("pas de marqueur de début JPEG".into()));
    }
    let complete;
    let data = if a_des_tables(data) {
        data
    } else {
        let mut v = Vec::with_capacity(data.len() + AVI1.len());
        v.extend_from_slice(&data[..2]);
        v.extend_from_slice(&AVI1);
        v.extend_from_slice(&data[2..]);
        complete = v;
        &complete[..]
    };
    let mut dec = image::codecs::jpeg::JpegDecoder::new(std::io::Cursor::new(data)).map_err(|e| Erreur::Decodage(e.to_string()))?;
    let (l, h) = image::ImageDecoder::dimensions(&dec);
    if l as u64 * h as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let mut limites = image::Limits::default();
    limites.max_alloc = Some(crate::MAX_PIXELS * 4 + (16 << 20));
    image::ImageDecoder::set_limits(&mut dec, limites).map_err(|e| Erreur::Decodage(e.to_string()))?;
    let img = image::DynamicImage::from_decoder(dec).map_err(|e| Erreur::Decodage(e.to_string()))?;
    let rgba = img.to_rgba8();
    Ok((rgba.width(), rgba.height(), rgba.into_raw()))
}

#[cfg(test)]
mod essais {
    use super::*;

    /// JPEG sans ses segments DHT : décodé avec les tables par défaut, il
    /// doit donner la même image que l'original (encodé avec ces tables).
    #[test]
    fn mjpeg_sans_tables_de_huffman() {
        let mut pixels = Vec::new();
        for y in 0..48u32 {
            for x in 0..64u32 {
                pixels.extend_from_slice(&[(x * 4) as u8, (y * 5) as u8, ((x + y) * 2) as u8]);
            }
        }
        let mut jpeg = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 85).encode(&pixels, 64, 48, image::ExtendedColorType::Rgb8).unwrap();
        assert!(a_des_tables(&jpeg));
        let mut sans = jpeg[..2].to_vec();
        let mut i = 2;
        while i + 4 <= jpeg.len() && jpeg[i] == 0xFF && jpeg[i + 1] != 0xDA {
            let l = u16::from_be_bytes([jpeg[i + 2], jpeg[i + 3]]) as usize;
            if jpeg[i + 1] != 0xC4 {
                sans.extend_from_slice(&jpeg[i..i + 2 + l]);
            }
            i += 2 + l;
        }
        sans.extend_from_slice(&jpeg[i..]);
        assert!(!a_des_tables(&sans));
        assert_eq!(decoder(&sans).unwrap(), decoder(&jpeg).unwrap());
    }
}

//! Flux élémentaires vus par les conteneurs sans index des images clés (AVI
//! sans index, MPEG-TS) : découpage en unités, reconnaissance d'une image clé,
//! ensembles de paramètres transmis dans le flux.

use crate::bits::codes_de_depart;
use crate::Codec;

/// Unités NAL d'un flux à codes de départ (H.264, HEVC « Annexe B ») : sans
/// le code de départ ni les zéros qui le précèdent.
pub fn nals_annexe_b(d: &[u8]) -> Vec<&[u8]> {
    let codes = codes_de_depart(d);
    let mut out = Vec::with_capacity(codes.len());
    for (k, &(p, _)) in codes.iter().enumerate() {
        let debut = p + 3;
        let mut fin = codes.get(k + 1).map_or(d.len(), |c| c.0);
        while fin > debut && d[fin - 1] == 0 {
            fin -= 1; // trailing_zero_8bits, ou premier zéro d'un code sur 4 octets
        }
        if fin > debut {
            out.push(&d[debut..fin]);
        }
    }
    out
}

/// Le flux commence-t-il par un code de départ (00 00 01, ou 00 00 00 01) ?
pub fn annexe_b(d: &[u8]) -> bool {
    d.starts_with(&[0, 0, 1]) || d.starts_with(&[0, 0, 0, 1])
}

/// Premier ue(v) d'une RBSP qui commence à `d` (sans octets d'émulation au
/// début, ce qui vaut pour les premiers champs d'une tranche).
pub(crate) fn ue(d: &[u8], bit: &mut usize) -> Option<u32> {
    let lire = |p: usize| d.get(p / 8).map(|b| (b >> (7 - p % 8)) & 1);
    let mut zeros = 0;
    while lire(*bit)? == 0 {
        zeros += 1;
        *bit += 1;
        if zeros > 31 {
            return None;
        }
    }
    *bit += 1;
    let mut v = 0u64;
    for _ in 0..zeros {
        v = (v << 1) | lire(*bit)? as u64;
        *bit += 1;
    }
    u32::try_from((1u64 << zeros) - 1 + v).ok()
}

/// Type de tranche H.264 (0..9) d'une unité NAL de tranche.
pub fn type_tranche_h264(nal: &[u8]) -> Option<u32> {
    let corps = nal.get(1..)?;
    let mut bit = 0;
    ue(corps, &mut bit)?; // first_mb_in_slice
    ue(corps, &mut bit)
}

/// Unités NAL d'une image, en flux à codes de départ ou à longueurs (4 octets).
fn nals(d: &[u8]) -> Vec<&[u8]> {
    if annexe_b(d) {
        return nals_annexe_b(d);
    }
    let mut out = Vec::new();
    let mut r = d;
    while r.len() >= 4 {
        let n = u32::from_be_bytes([r[0], r[1], r[2], r[3]]) as usize;
        let Some(nal) = r.get(4..4 + n) else { break };
        out.push(nal);
        r = &r[4 + n..];
    }
    out
}

/// L'image (unité d'accès, ou son début) est-elle une image clé ? `None` :
/// on ne peut pas le dire d'après ces octets.
pub fn est_cle(codec: Codec, d: &[u8]) -> Option<bool> {
    match codec {
        Codec::Mjpeg => Some(d.starts_with(&[0xFF, 0xD8])),
        // Sans tranche dans ces octets (en-têtes, SEI) : on ne peut pas dire.
        Codec::H264 => {
            for nal in nals(d) {
                match nal.first()? & 0x1F {
                    5 => return Some(true),
                    1 => {
                        // Tranche I (ou SI) d'une image non IDR : image clé
                        // décodable seule (point de reprise d'un GOP ouvert).
                        return Some(matches!(type_tranche_h264(nal)? % 5, 2 | 4));
                    }
                    _ => {}
                }
            }
            None
        }
        Codec::Hevc => {
            for nal in nals(d) {
                let t = (nal.first()? >> 1) & 0x3F;
                if (16..=21).contains(&t) {
                    return Some(true);
                }
                if t < 16 {
                    return Some(false);
                }
            }
            None
        }
        Codec::Mpeg2 => {
            for (p, code) in codes_de_depart(d) {
                if code == 0x00 {
                    let b = d.get(p + 5)?;
                    return Some((b >> 3) & 7 == 1);
                }
            }
            None
        }
        Codec::Mpeg4 => {
            for (p, code) in codes_de_depart(d) {
                if code == 0xB6 {
                    return Some(d.get(p + 4)? >> 6 == 0);
                }
            }
            None
        }
        Codec::H263 | Codec::Sorenson => crate::h263::est_intra(d, codec == Codec::Sorenson),
        Codec::MsMpeg4(v) => crate::msmpeg4::est_intra(d, v),
        // Toutes les images DV sont intra.
        Codec::Dv | Codec::ProRes => Some(true),
        Codec::Vp8 => crate::vp8::est_cle(d),
        Codec::Vp9 => crate::vp9::est_cle(d),
        Codec::Theora => Some(crate::theora::est_cle(d)),
        // WMV3 : il faut l'en-tête de séquence du conteneur ; VC-1 avancé :
        // seulement si l'image le porte.
        Codec::Wmv3 => None,
        Codec::Vc1 => crate::vc1::est_cle(&[], d, false),
        // RealVideo : images réassemblées (table des tranches en tête).
        Codec::Rv10 | Codec::Rv20 => crate::rv10::est_intra(d, codec == Codec::Rv20),
        Codec::Rv30 | Codec::Rv40 => crate::rv34::est_cle(d, codec == Codec::Rv30),
        Codec::Av1 => crate::av1::est_cle(d),
        Codec::Vp6 | Codec::Vp6f => crate::vp6::est_cle(d, false),
        Codec::Vp6a => crate::vp6::est_cle(d, true),
        Codec::Cinepak => crate::cinepak::est_cle(d),
        Codec::NonCouvert(_) => None,
    }
}

/// Comme `est_cle`, avec la configuration du conteneur, sans laquelle on
/// ne sait pas lire l'en-tête d'une image WMV3 (ni toujours VC-1).
pub fn est_cle_avec(codec: Codec, config: &[u8], d: &[u8]) -> Option<bool> {
    match codec {
        Codec::Wmv3 => crate::vc1::est_cle(config, d, true),
        Codec::Vc1 => crate::vc1::est_cle(config, d, false),
        _ => est_cle(codec, d),
    }
}

/// Ensembles de paramètres H.264 (SPS, PPS) ou HEVC (VPS, SPS, PPS) d'une
/// image à codes de départ, recopiés avec leurs codes de départ.
pub fn ensembles(codec: Codec, d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for nal in nals_annexe_b(d) {
        let Some(&h) = nal.first() else { continue };
        let garder = match codec {
            Codec::H264 => matches!(h & 0x1F, 7 | 8),
            Codec::Hevc => (32..=34).contains(&((h >> 1) & 0x3F)),
            _ => false,
        };
        if garder {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(nal);
        }
    }
    out
}

/// En-têtes de séquence MPEG-1/2 (B3 et ses extensions) ou en-têtes MPEG-4
/// jusqu'au VOL compris (B0, B5, 00..2F) d'une image : la configuration de
/// la piste quand le conteneur n'en donne pas.
pub fn entetes_mpeg(codec: Codec, d: &[u8]) -> Vec<u8> {
    let codes = codes_de_depart(d);
    for (k, &(p, c)) in codes.iter().enumerate() {
        let debut = matches!((codec, c), (Codec::Mpeg2, 0xB3) | (Codec::Mpeg4, 0xB0 | 0xB5 | 0x00..=0x2F));
        if !debut {
            continue;
        }
        // Jusqu'à la première image (00 pour MPEG-2, B3/B6 pour MPEG-4).
        let fin = codes[k + 1..].iter().find(|&&(_, c2)| match codec {
            Codec::Mpeg2 => c2 == 0x00 || c2 == 0xB8,
            _ => c2 == 0xB3 || c2 == 0xB6,
        });
        return d[p..fin.map_or(d.len(), |f| f.0)].to_vec();
    }
    Vec::new()
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn unites_et_images_cles() {
        let d = [0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3, 0, 0, 0, 1, 0x65, 0x88, 0];
        let n = nals_annexe_b(&d);
        assert_eq!(n, vec![&[0x67, 1, 2][..], &[0x68, 3][..], &[0x65, 0x88][..]]);
        assert_eq!(est_cle(Codec::H264, &d), Some(true));
        // Tranche non IDR : first_mb 0 (1), slice_type 7 (0001000) → I.
        assert_eq!(est_cle(Codec::H264, &[0, 0, 1, 0x41, 0b1000_1000, 0]), Some(true));
        // slice_type 0 (P).
        assert_eq!(est_cle(Codec::H264, &[0, 0, 1, 0x41, 0b1100_0000]), Some(false));
        assert_eq!(ensembles(Codec::H264, &d), vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3]);
        // MPEG-2 : en-tête d'image, type I.
        assert_eq!(est_cle(Codec::Mpeg2, &[0, 0, 1, 0, 0, 0x0F, 0xFF]), Some(true));
        assert_eq!(est_cle(Codec::Mpeg2, &[0, 0, 1, 0, 0, 0x17, 0xFF]), Some(false));
        assert_eq!(est_cle(Codec::Mpeg4, &[0, 0, 1, 0xB6, 0x10]), Some(true));
        assert_eq!(est_cle(Codec::Mpeg4, &[0, 0, 1, 0xB6, 0x50]), Some(false));
        // MPEG-4 de Microsoft : type d'image sur 2 bits (v2 à WMV1), 1 bit (WMV2).
        assert_eq!(est_cle(Codec::MsMpeg4(3), &[0b0010_1101]), Some(true));
        assert_eq!(est_cle(Codec::MsMpeg4(3), &[0b0100_1101]), Some(false));
        assert_eq!(est_cle(Codec::MsMpeg4(5), &[0b0000_0000]), Some(true));
        assert_eq!(est_cle(Codec::MsMpeg4(5), &[0b1000_0000]), Some(false));
        assert_eq!(est_cle(Codec::MsMpeg4(4), &[]), None);
        // H.263 : code de départ d'image, puis en-tête ; QCIF intra, puis prédite.
        let qcif = |p: u8| [0, 0, 0x80, 0x02, 0x08 | p << 1, 0x08, 0x20, 0, 0];
        assert_eq!(est_cle(Codec::H263, &qcif(0)), Some(true));
        assert_eq!(est_cle(Codec::H263, &qcif(1)), Some(false));
        assert_eq!(est_cle(Codec::H263, &[1, 2, 3]), None);
    }
}

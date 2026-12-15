//! Images intra de RealVideo 1 et G2 (RV10, RV20), en Rust sûr : vidéos
//! RealMedia (`.rm`) de la fin des années 1990 et du début des années 2000.
//!
//! Ce sont des variantes de H.263, décodées par les macroblocs du module
//! `h263`, sous des en-têtes propres, repris de ffmpeg (`rv10.c`) :
//! - RV10 : en-tête d'image par tranche (marqueur, type, QP, position et
//!   nombre de macroblocs) ; la version 3 (sous-version non nulle) code le
//!   terme continu des images intra en écart au bloc précédent de la même
//!   composante, sur des codes propres, à partir des valeurs de l'en-tête ;
//!   échappement long d'un coefficient sur 12 bits ;
//! - RV20 : type sur 2 bits, QP, numéro de séquence (8 ou 13 bits), taille
//!   choisie parmi celles de la configuration (RPR), numéro du premier
//!   macrobloc ; codage intra avancé (annexe I), quantification modifiée
//!   (annexe T) et filtre de déblocage (annexe J) toujours actifs.
//!
//! L'image (réassemblée par `rm::extraire`) commence par le nombre de
//! tranches moins un et leur table (8 octets chacune), comme les paquets de
//! ffmpeg. Une tranche qui déborde sur la suivante est lue jusqu'au bout de
//! celle-ci, qui est alors sautée (`rv10_decode_frame`). Refusés : images
//! prédites et PB, tranches manquantes (ffmpeg les masque), versions autres
//! que 1 et 2.

use std::sync::OnceLock;

use crate::bits::Lecteur;
use crate::h263::{LireDc, Macroblocs, Options, TermeContinu};
use crate::tables_msmpeg4::{MBA_LONGUEUR, MBA_MAX};
use crate::tables_rv::{RV10_DC_CHROM, RV10_DC_LUM};
use crate::vlc::VlcLong;
use crate::{Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("RealVideo 1/G2 : {quoi}"))
}

const INVALIDE: Erreur = Erreur::Incoherent("RealVideo 1/G2 : tranche illisible");

/// Codes du terme continu de la version 3 : (table, symboles) ; le dernier
/// rang de chaque table est le préfixe de l'échappement.
struct TablesDc {
    lum: (VlcLong, Vec<u8>),
    chrom: (VlcLong, Vec<u8>),
}

/// Codes attribués dans l'ordre des longueurs (`ff_vlc_init_from_lengths`),
/// plus le préfixe d'échappement.
fn table_dc(t: &[(u8, u8)], prefixe: u32, lp: u8) -> (VlcLong, Vec<u8>) {
    let mut code = 0u64;
    let mut codes = Vec::with_capacity(t.len() + 1);
    let mut syms = Vec::with_capacity(t.len());
    for &(s, l) in t {
        codes.push(((code >> (32 - l)) as u32, l));
        syms.push(s);
        code += 1u64 << (32 - l);
    }
    codes.push((prefixe, lp));
    (VlcLong::new(&codes), syms)
}

fn tables_dc() -> &'static TablesDc {
    static T: OnceLock<TablesDc> = OnceLock::new();
    T.get_or_init(|| TablesDc { lum: table_dc(&RV10_DC_LUM, 0x7F, 7), chrom: table_dc(&RV10_DC_CHROM, 0x1FE, 9) })
}

/// Écart du terme continu (`ff_rv_decode_dc`) : l'échappement occupe 18 bits
/// et vaut 255.
fn ecart_dc(l: &mut Lecteur, lum: bool) -> Result<i32, Erreur> {
    let t = tables_dc();
    let (vlc, syms, lp) = if lum { (&t.lum.0, &t.lum.1, 7) } else { (&t.chrom.0, &t.chrom.1, 9) };
    let k = vlc.lire(l)?;
    if k == syms.len() {
        l.sauter(18 - lp)?;
        return Ok(255);
    }
    Ok(syms[k] as i32)
}

/// Version du flux d'après la configuration (`rv10_decode_init`).
#[derive(Clone, Copy, Debug)]
struct Version {
    rv20: bool,
    mineure: u32,
    /// RV10 : 3 si la sous-version est non nulle, 1 sinon ; 0 pour une
    /// configuration de version 2.
    rv10: u32,
}

fn version(config: &[u8], rv20: bool) -> Result<Version, Erreur> {
    if config.len() < 8 {
        return Err(Erreur::Incoherent("RealVideo 1/G2 : configuration trop courte"));
    }
    let sub_id = u32::from_be_bytes([config[4], config[5], config[6], config[7]]);
    let (majeure, mineure, micro) = (sub_id >> 28, (sub_id >> 20) & 0xFF, (sub_id >> 12) & 0xFF);
    let rv10 = match majeure {
        1 => {
            if micro != 0 {
                3
            } else {
                1
            }
        }
        2 => 0,
        _ => return Err(non_couvert(&format!("version {sub_id:08X}"))),
    };
    Ok(Version { rv20, mineure, rv10 })
}

/// Position et nombre de macroblocs d'une tranche, d'après son en-tête.
struct EnteteTranche {
    qp: i32,
    mb: usize,
    nombre: usize,
    /// RV10 version 3 : termes continus de départ (Y, Cb, Cr).
    dc: Option<[i32; 3]>,
}

/// En-tête RV10 (`rv10_decode_picture_header`) ; `ici` : macrobloc atteint
/// par la tranche précédente.
fn entete_rv10(l: &mut Lecteur, v: &Version, mbl: usize, mbh: usize, ici: usize) -> Result<EnteteTranche, Erreur> {
    let _marqueur = l.bit()?;
    if l.bit()? {
        return Err(non_couvert("image prédite"));
    }
    if l.bit()? {
        return Err(non_couvert("image PB"));
    }
    let qp = l.lire(5)? as i32;
    if qp == 0 {
        return Err(Erreur::Incoherent("RealVideo 1 : QP nul"));
    }
    let dc = if v.rv10 == 3 { Some([l.lire(8)? as i32, l.lire(8)? as i32, l.lire(8)? as i32]) } else { None };
    let nmb = mbl * mbh;
    let (mb, nombre) = if l.voir(12) == 0 || (ici != 0 && ici < nmb) {
        let x = l.lire(6)? as usize;
        let y = l.lire(6)? as usize;
        let n = l.lire(12)? as usize;
        if x >= mbl || y >= mbh {
            return Err(INVALIDE);
        }
        (y * mbl + x, n)
    } else {
        (0, nmb)
    };
    l.sauter(3)?;
    Ok(EnteteTranche { qp, mb, nombre, dc })
}

/// En-tête RV20 (`rv20_decode_picture_header`) : rend aussi les dimensions
/// de l'image (RPR).
fn entete_rv20(l: &mut Lecteur, v: &Version, config: &[u8], origine: (usize, usize), taille: usize) -> Result<(EnteteTranche, (usize, usize)), Erreur> {
    if l.lire(2)? >= 2 {
        return Err(non_couvert("image prédite"));
    }
    if l.bit()? {
        return Err(Erreur::Incoherent("RealVideo G2 : bit réservé"));
    }
    let qp = l.lire(5)? as i32;
    if qp == 0 {
        return Err(Erreur::Incoherent("RealVideo G2 : QP nul"));
    }
    if v.mineure >= 2 {
        l.sauter(1)?; // filtre de boucle : toujours actif chez ffmpeg
    }
    l.sauter(if v.mineure <= 1 { 8 } else { 13 })?;
    let rpr_max = config[1] as u32 & 7;
    let mut dims = origine;
    if rpr_max != 0 {
        let f = l.lire(32 - rpr_max.leading_zeros())? as usize;
        if f != 0 {
            let (Some(&w), Some(&h)) = (config.get(6 + 2 * f), config.get(7 + 2 * f)) else {
                return Err(Erreur::Incoherent("RealVideo G2 : configuration trop courte pour sa taille"));
            };
            dims = (4 * w as usize, 4 * h as usize);
        }
        if taille < dims.0.div_ceil(16) * dims.1.div_ceil(16) / 8 {
            return Err(INVALIDE);
        }
    }
    if dims.0 == 0 || dims.1 == 0 {
        return Err(Erreur::Incoherent("RealVideo G2 : dimensions nulles"));
    }
    let (mbl, mbh) = (dims.0.div_ceil(16), dims.1.div_ceil(16));
    let nmb = mbl * mbh;
    let i = MBA_MAX.iter().position(|&m| nmb - 1 <= m as usize).unwrap_or(6);
    let mb = l.lire(MBA_LONGUEUR[i] as u32)? as usize;
    l.sauter(1)?; // pas d'arrondi
    if mb >= nmb {
        return Err(INVALIDE);
    }
    Ok((EnteteTranche { qp, mb, nombre: nmb - mb, dc: None }, dims))
}

/// Décode l'image clé `d` (table des tranches comprise) ; `config` : données
/// propres au flux (après les 26 premiers octets du type) ; `largeur` et
/// `hauteur` : taille déclarée par le conteneur.
pub fn decoder(config: &[u8], d: &[u8], largeur: usize, hauteur: usize, rv20: bool) -> Result<Plans, Erreur> {
    let v = version(config, rv20)?;
    let n = *d.first().ok_or(INVALIDE)? as usize + 1;
    let corps = &d[1..];
    if corps.len() <= 8 * n {
        return Err(Erreur::Incoherent("RealVideo 1/G2 : table des tranches trop longue"));
    }
    let table = |k: usize| u32::from_le_bytes([corps[8 * k + 4], corps[8 * k + 5], corps[8 * k + 6], corps[8 * k + 7]]) as i64;
    let donnees = &corps[8 * n..];
    let taille = donnees.len();
    let origine = (largeur, hauteur);
    let mut etat: Option<(Macroblocs, (usize, usize))> = None;
    let mut ici = 0usize;
    let mut i = 0;
    while i < n {
        let debut = table(i);
        if debut >= taille as i64 {
            return Err(INVALIDE);
        }
        let fin = |k: usize| if k >= n { taille as i64 } else { table(k) };
        let (t1, t2) = (fin(i + 1) - debut, fin(i + 2) - debut);
        if t1 <= 0 || t2 <= 0 || debut + t1.max(t2) > taille as i64 {
            return Err(INVALIDE);
        }
        let tranche = &donnees[debut as usize..(debut + t1.max(t2)) as usize];
        let lus = decoder_tranche(&mut etat, &mut ici, &v, config, tranche, t1 as usize, t2 as usize, origine, taille)?;
        if lus > 8 * t1 as usize {
            i += 1;
        }
        i += 1;
    }
    let (m, dims) = etat.ok_or(INVALIDE)?;
    if m.faits.iter().any(|&f| !f) {
        return Err(Erreur::Incoherent("RealVideo 1/G2 : macroblocs manquants"));
    }
    // Proportions gardées comme ffmpeg lors d'un changement de taille courant.
    let sar = if 2 * dims.0 * origine.1 == dims.1 * origine.0 {
        Some((2, 1))
    } else if dims.0 * origine.1 == 2 * dims.1 * origine.0 {
        Some((1, 2))
    } else {
        None
    };
    Ok(m.im.plans(dims.0, dims.1, sar))
}

/// Une tranche (`rv10_decode_packet`) : rend le nombre de bits retenus.
#[allow(clippy::too_many_arguments)]
fn decoder_tranche(etat: &mut Option<(Macroblocs, (usize, usize))>, ici: &mut usize, v: &Version, config: &[u8], d: &[u8], t1: usize, t2: usize, origine: (usize, usize), taille: usize) -> Result<usize, Erreur> {
    let mut actifs = 8 * t1;
    let mut l = Lecteur::new(d);
    let (e, dims) = if v.rv20 {
        entete_rv20(&mut l, v, config, origine, taille)?
    } else {
        let (mbl, mbh) = (origine.0.div_ceil(16), origine.1.div_ceil(16));
        (entete_rv10(&mut l, v, mbl, mbh, *ici)?, origine)
    };
    if dims.0 == 0 || dims.1 == 0 {
        return Err(Erreur::Incoherent("RealVideo 1/G2 : dimensions nulles"));
    }
    let (mbl, mbh) = (dims.0.div_ceil(16), dims.1.div_ceil(16));
    let nmb = mbl * mbh;
    if e.nombre > nmb - e.mb {
        return Err(INVALIDE);
    }
    if taille < nmb / 8 {
        return Err(INVALIDE);
    }
    match etat {
        Some((_, d0)) if *d0 != dims => return Err(non_couvert("tailles différentes entre tranches d'une image")),
        Some(_) if e.mb == 0 => return Err(non_couvert("image recommencée dans le même paquet")),
        Some(_) => {}
        None => {
            if (l.reste() as u64) < nmb as u64 / 8 {
                return Err(INVALIDE);
            }
            *etat = Some((Macroblocs::new(dims.0, dims.1, e.qp)?, dims));
        }
    }
    let (m, _) = etat.as_mut().unwrap();
    m.qp = e.qp;
    m.tranche(e.mb);
    m.dc_rv10_vu = [false; 3];
    if let Some(dc) = e.dc {
        m.dc_rv10 = dc;
    }
    let lire_dc: LireDc = &ecart_dc;
    let o = Options {
        aic: v.rv20,
        quant_modifiee: v.rv20,
        filtre: v.rv20,
        sorenson_v1: false,
        echappement_rv10: !v.rv20,
        dc: if !v.rv20 && v.rv10 == 3 { TermeContinu::Rv10 } else { TermeContinu::H263 },
        dc_rv10: Some(lire_dc),
    };
    let total = 8 * d.len();
    let mut mb = e.mb;
    for _ in 0..e.nombre {
        m.macrobloc(&mut l, mb, &o)?;
        let pos = l.position();
        // Fin de tranche vue par ff_h263_decode_mb (toute la mémoire lue)…
        let reste = total.saturating_sub(pos);
        let mut v16 = l.voir(16);
        if reste < 16 {
            v16 >>= 16 - reste;
        }
        let mut fin = v16 == 0;
        // … puis par rv10_decode_packet (taille de la tranche seule).
        if actifs >= pos {
            let mut w = l.voir(16);
            if pos + 16 > actifs {
                w >>= (pos + 16 - actifs).min(31);
            }
            if w == 0 {
                fin = true;
            }
        }
        if actifs < pos && 8 * t2 >= pos {
            actifs = 8 * t2;
            fin = false;
        }
        if actifs < pos {
            return Err(INVALIDE);
        }
        mb += 1;
        *ici = mb;
        if fin {
            break;
        }
    }
    Ok(actifs)
}

/// L'image est-elle intra ? D'après l'en-tête de sa première tranche.
pub fn est_intra(d: &[u8], rv20: bool) -> Option<bool> {
    let n = *d.first()? as usize + 1;
    let corps = d.get(1..)?;
    let debut = u32::from_le_bytes(corps.get(4..8)?.try_into().ok()?) as usize;
    let tranche = corps.get(8 * n + debut..)?;
    let b = *tranche.first()?;
    Some(if rv20 { b >> 6 < 2 } else { b & 0x40 == 0 })
}

#[cfg(test)]
mod essais {
    use super::*;

    fn config(sub_id: u32) -> Vec<u8> {
        let mut c = vec![0, 0, 0, 8];
        c.extend_from_slice(&sub_id.to_be_bytes());
        c
    }

    #[test]
    fn versions() {
        let v = version(&config(0x1000_3000), false).unwrap();
        assert_eq!((v.rv10, v.mineure), (3, 0));
        assert_eq!(version(&config(0x1000_0000), false).unwrap().rv10, 1);
        assert_eq!(version(&config(0x1000_1000), false).unwrap().rv10, 3);
        let v = version(&config(0x2020_0002), true).unwrap();
        assert_eq!((v.rv10, v.mineure, v.rv20), (0, 2, true));
        assert!(matches!(version(&config(0x3020_0002), true), Err(Erreur::CodecNonCouvert(_))));
        assert!(version(&[0; 7], false).is_err());
    }

    #[test]
    fn termes_continus_de_la_version_3() {
        // Chaque symbole de chaque table se relit ; l'échappement occupe 18 bits.
        for (t, lum) in [(&RV10_DC_LUM[..], true), (&RV10_DC_CHROM[..], false)] {
            let mut code = 0u64;
            for &(s, l) in t {
                let c = (code >> (32 - l)) << (32 - l);
                let d = (c as u32).to_be_bytes();
                assert_eq!(ecart_dc(&mut Lecteur::new(&d), lum).unwrap(), s as i32);
                code += 1u64 << (32 - l);
            }
        }
        let mut l = Lecteur::new(&[0x7F << 1, 0, 0xC0, 0xFF]);
        assert_eq!(ecart_dc(&mut l, true).unwrap(), 255);
        assert_eq!(l.position(), 18);
        let mut l = Lecteur::new(&[0xFF, 0, 0x80, 0xFF]);
        assert_eq!(ecart_dc(&mut l, false).unwrap(), 255);
        assert_eq!(l.position(), 18);
        // Chrominance : 0x1FF ne mène à rien.
        assert!(ecart_dc(&mut Lecteur::new(&[0xFF, 0x80, 0, 0]), false).is_err());
    }

    #[test]
    fn refus_et_images_intra() {
        let mut d = vec![0u8, 1, 0, 0, 0, 0, 0, 0, 0];
        // RV10 : bit de type à 0 (intra) ; RV20 : type sur 2 bits.
        d.push(0b1000_0000);
        assert_eq!(est_intra(&d, false), Some(true));
        assert_eq!(est_intra(&d, true), Some(false));
        d[9] = 0b0100_0000;
        assert_eq!(est_intra(&d, false), Some(false));
        assert_eq!(est_intra(&d, true), Some(true));
        assert_eq!(est_intra(&d[..5], false), None);
        // Table plus longue que l'image, début de tranche hors des données.
        assert!(decoder(&config(0x1000_3000), &[3, 1, 0, 0, 0, 0, 0, 0, 0], 176, 144, false).is_err());
        assert!(decoder(&config(0x1000_3000), &[0, 1, 0, 0, 0, 40, 0, 0, 0, 1, 2], 176, 144, false).is_err());
    }
}

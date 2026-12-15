//! Décodage d'un VOP I de MPEG-4 Part 2 (ISO/IEC 14496-2), en Rust sûr :
//! DivX, XviD, appareils photo et téléphones d'avant H.264.
//!
//! Couvert : profils Simple et Advanced Simple, forme rectangulaire, 8 bits,
//! 4:2:0 ; quantification H.263 ou MPEG (matrices comprises) ; prédiction du
//! terme continu et des coefficients alternatifs ; échappements des trois
//! types ; seuil intra_dc_vlc_thr ; paquets vidéo (marqueurs de reprise,
//! extensions d'en-tête) ; vidéo entrelacée (transformée de trame, balayage
//! vertical alterné).
//!
//! Refusé, par une erreur explicite : partitions de données et VLC
//! réversibles, formes non rectangulaires, plus de 8 bits, estimation de
//! complexité, NEWPRED, résolution réduite, échelonnement, en-tête court
//! (H.263), VOP non codé, VOP qui n'est pas intra.
//!
//! La transformée inverse est celle de `idct` (celle de ffmpeg) : les flux de
//! la plupart des encodeurs sont décodés comme ffmpeg les décode. Pour les flux
//! XviD, ffmpeg emploie une autre transformée, aussi conforme : quelques
//! échantillons diffèrent alors d'un niveau.

use std::sync::OnceLock;

use crate::bits::{codes_de_depart, Lecteur};
use crate::couleurs::Couleurs;
use crate::tables_mpeg::*;
use crate::vlc::Vlc;
use crate::{idct, Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("MPEG-4 Part 2 : {quoi}"))
}

struct Tables {
    b16: Vlc,
    b6: Vlc,
    b8: Vlc,
    dc_lum: Vlc,
    dc_chrom: Vlc,
    /// Plus grand niveau pour (last, run), plus grand parcours pour (last, niveau).
    lmax: [[u8; 64]; 2],
    rmax: [[u8; 64]; 2],
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let (mut lmax, mut rmax) = ([[0u8; 64]; 2], [[0u8; 64]; 2]);
        for k in 0..102 {
            let last = (k >= DERNIER16) as usize;
            let (run, niveau) = (PARCOURS16[k] as usize, NIVEAUX16[k] as usize);
            lmax[last][run] = lmax[last][run].max(niveau as u8);
            rmax[last][niveau] = rmax[last][niveau].max(run as u8);
        }
        Tables { b16: Vlc::new(&B16), b6: Vlc::new(&B6), b8: Vlc::new(&B8), dc_lum: Vlc::new(&DC4_LUM), dc_chrom: Vlc::new(&DC4_CHROM), lmax, rmax }
    })
}

/// En-tête VOL (video_object_layer) et ce qui en vient des en-têtes précédents.
#[derive(Clone)]
struct Vol {
    largeur: usize,
    hauteur: usize,
    bits_temps: u32,
    entrelace: bool,
    quant_mpeg: bool,
    intra: [u8; 64],
    sans_reprise: bool,
    /// reduced_resolution_vop_enable : un bit de plus dans l'en-tête des VOP I.
    resolution_reduite: bool,
    sar: Option<(u32, u32)>,
    couleurs: Option<Couleurs>,
}

const SAR: [(u32, u32); 6] = [(0, 0), (1, 1), (12, 11), (10, 11), (16, 11), (40, 33)];

/// Matrice transmise en zigzag ; moins de 64 valeurs : la dernière se répète.
fn matrice(l: &mut Lecteur) -> Result<[u8; 64], Erreur> {
    let mut m = [0u8; 64];
    let mut dernier = 0u8;
    let mut i = 0;
    while i < 64 {
        let v = l.lire(8)? as u8;
        if v == 0 {
            break;
        }
        dernier = v;
        m[ZIGZAG[i]] = v;
        i += 1;
    }
    if dernier == 0 {
        return Err(Erreur::Incoherent("MPEG-4 : matrice de quantification vide"));
    }
    for &pos in &ZIGZAG[i..] {
        m[pos] = dernier;
    }
    Ok(m)
}

/// visual_object : description des couleurs.
fn objet_visuel(d: &[u8]) -> Option<Couleurs> {
    let mut l = Lecteur::new(d);
    if l.bit().ok()? {
        l.lire(7).ok()?;
    }
    if !matches!(l.lire(4).ok()?, 1 | 2) {
        return None;
    }
    if !l.bit().ok()? {
        return None;
    }
    l.lire(3).ok()?; // video_format
    let pleine = l.bit().ok()?;
    let (mut p, mut t, mut m) = (2, 2, 2);
    if l.bit().ok()? {
        p = l.lire(8).ok()? as u8;
        t = l.lire(8).ok()? as u8;
        m = l.lire(8).ok()? as u8;
    }
    Some(Couleurs { primaires: p, transfert: t, matrice: m, pleine })
}

fn vol(d: &[u8], couleurs: Option<Couleurs>) -> Result<Vol, Erreur> {
    let mut l = Lecteur::new(d);
    l.lire(1)?; // random_accessible_vol
    let genre = l.lire(8)?;
    if genre == 0x12 {
        return Err(non_couvert("profil Studio"));
    }
    let mut verid = 1;
    if l.bit()? {
        verid = l.lire(4)?;
        l.lire(3)?;
    }
    let aspect = l.lire(4)? as usize;
    let mut sar = SAR.get(aspect).copied().filter(|s| s.0 > 0 && *s != (1, 1));
    if aspect == 15 {
        let (a, b) = (l.lire(8)?, l.lire(8)?);
        sar = (a > 0 && b > 0 && a != b).then_some((a, b));
    }
    if l.bit()? {
        if l.lire(2)? != 1 {
            return Err(non_couvert("chrominance autre que 4:2:0"));
        }
        l.lire(1)?; // low_delay
        if l.bit()? {
            l.sauter(15 + 1 + 15 + 1 + 15 + 1 + 3 + 11 + 1 + 15 + 1)?;
        }
    }
    let forme = l.lire(2)?;
    if forme != 0 {
        return Err(non_couvert("forme non rectangulaire"));
    }
    l.marqueur()?;
    let resolution = l.lire(16)?;
    if resolution == 0 {
        return Err(Erreur::Incoherent("MPEG-4 : vop_time_increment_resolution nul"));
    }
    l.marqueur()?;
    let bits_temps = (32 - (resolution - 1).leading_zeros()).max(1);
    if l.bit()? {
        l.lire(bits_temps)?; // fixed_vop_time_increment
    }
    l.marqueur()?;
    let largeur = l.lire(13)? as usize;
    l.marqueur()?;
    let hauteur = l.lire(13)? as usize;
    l.marqueur()?;
    if largeur == 0 || hauteur == 0 {
        return Err(Erreur::Incoherent("MPEG-4 : dimensions nulles"));
    }
    let entrelace = l.bit()?;
    l.lire(1)?; // obmc_disable
    let sprite = l.lire(if verid == 1 { 1 } else { 2 })?;
    if sprite == 1 || sprite == 2 {
        if sprite != 2 {
            l.sauter(4 * 14)?;
        }
        l.lire(6 + 2 + 1)?;
        if sprite != 2 {
            l.lire(1)?;
        }
    }
    if l.bit()? {
        // not_8_bit
        let (precision, bits) = (l.lire(4)?, l.lire(4)?);
        if precision != 5 || bits != 8 {
            return Err(non_couvert("précision autre que 8 bits"));
        }
    }
    let quant_mpeg = l.bit()?;
    let mut intra = MATRICE_INTRA4;
    if quant_mpeg {
        if l.bit()? {
            intra = matrice(&mut l)?;
        }
        if l.bit()? {
            matrice(&mut l)?; // non intra
        }
    }
    if verid != 1 {
        l.lire(1)?; // quarter_sample
    }
    if !l.bit()? {
        return Err(non_couvert("estimation de complexité"));
    }
    let sans_reprise = l.bit()?;
    if l.bit()? {
        return Err(non_couvert("partitions de données"));
    }
    let mut resolution_reduite = false;
    if verid != 1 {
        if l.bit()? {
            return Err(non_couvert("NEWPRED"));
        }
        resolution_reduite = l.bit()?;
    }
    if l.bit()? {
        return Err(non_couvert("échelonnement"));
    }
    let _ = sprite;
    Ok(Vol { largeur, hauteur, bits_temps, entrelace, quant_mpeg, intra, sans_reprise, resolution_reduite, sar, couleurs })
}

/// Valeurs gardées par bloc pour la prédiction : terme continu reconstruit,
/// première colonne et première ligne (niveaux quantifiés), QP du macrobloc.
#[derive(Clone, Copy)]
struct Pred {
    dc: i32,
    col: [i32; 8],
    ligne: [i32; 8],
    qp: i32,
}

fn echelle_dc(qp: i32, chroma: bool) -> i32 {
    match (chroma, qp) {
        (_, ..=4) => 8,
        (false, 5..=8) => 2 * qp,
        (false, 9..=24) => qp + 8,
        (false, _) => 2 * qp - 16,
        (true, 5..=24) => (qp + 13) / 2,
        (true, _) => qp - 6,
    }
}

/// Seuil de intra_dc_vlc_thr : la VLC propre au terme continu sert si QP < seuil.
const SEUILS_DC: [i32; 8] = [32, 13, 15, 17, 19, 21, 23, 0];

fn arrondi_div(a: i32, b: i32) -> i32 {
    (if a >= 0 { a + (b >> 1) } else { a - (b >> 1) }) / b
}

/// Marqueur de reprise (paquet vidéo) à cette position : bourrage jusqu'à
/// l'octet (un 0 puis des 1), puis 16 zéros et un 1 (VOP I). Rend la
/// position qui suit le marqueur.
fn reprise(l: &Lecteur) -> Option<usize> {
    let pos = l.position();
    let n = 8 - pos % 8;
    if l.voir(n as u32) != (1 << (n - 1)) - 1 {
        return None;
    }
    let mut c = l.clone();
    c.placer(pos + n);
    (c.reste() >= 17 && c.lire(17).ok()? == 1).then_some(pos + n + 17)
}

/// Décode le VOP I `d` (après son code de départ).
fn vop(v: &Vol, d: &[u8]) -> Result<Plans, Erreur> {
    let tb = tables();
    let mut l = Lecteur::new(d);
    let genre = l.lire(2)?;
    if genre != 0 {
        return Err(non_couvert("image clé qui n'est pas un VOP I"));
    }
    let mut k = 0;
    while l.bit()? {
        k += 1;
        if k > 64 {
            return Err(Erreur::Incoherent("MPEG-4 : modulo_time_base démesuré"));
        }
    }
    l.marqueur()?;
    l.lire(v.bits_temps)?;
    l.marqueur()?;
    if !l.bit()? {
        return Err(non_couvert("VOP non codé"));
    }
    if v.resolution_reduite && l.bit()? {
        return Err(non_couvert("VOP à résolution réduite"));
    }
    let mut seuil = SEUILS_DC[l.lire(3)? as usize];
    let mut alterne = false;
    if v.entrelace {
        l.lire(1)?; // top_field_first
        alterne = l.bit()?;
    }
    let mut qp = l.lire(5)? as i32;
    if qp == 0 {
        return Err(Erreur::Incoherent("MPEG-4 : vop_quant nul"));
    }
    let (mbl, mbh) = (v.largeur.div_ceil(16), v.hauteur.div_ceil(16));
    if (mbl * 16) as u64 * (mbh * 16) as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let nmb = mbl * mbh;
    let bits_mb = (usize::BITS - (nmb - 1).leading_zeros()).max(1);
    let (sy, sc) = (mbl * 16, mbl * 8);
    let mut y = vec![0u8; sy * mbh * 16];
    let mut cb = vec![128u8; sc * mbh * 8];
    let mut cr = vec![128u8; sc * mbh * 8];
    // Prédiction : blocs de luminance (2 par macrobloc et par sens), de chrominance (1).
    let vide = Pred { dc: 1024, col: [0; 8], ligne: [0; 8], qp: 0 };
    let mut pl = vec![vide; 4 * nmb];
    let mut pc = [vec![vide; nmb], vec![vide; nmb]];
    let mut faits = vec![false; nmb];
    let mut debut_paquet = 0usize;
    let mut mb = 0usize;
    while mb < nmb {
        // Paquet vidéo : marqueur de reprise, numéro de macrobloc, QP, extension d'en-tête.
        if mb > 0 && !v.sans_reprise {
            if let Some(apres) = reprise(&l) {
                l.placer(apres);
                let n = l.lire(bits_mb)? as usize;
                if n >= nmb || n < mb {
                    return Err(Erreur::Incoherent("MPEG-4 : paquet vidéo mal placé"));
                }
                qp = l.lire(5)? as i32;
                if qp == 0 {
                    return Err(Erreur::Incoherent("MPEG-4 : quant_scale nul"));
                }
                if l.bit()? {
                    let mut k = 0;
                    while l.bit()? {
                        k += 1;
                        if k > 64 {
                            return Err(Erreur::Incoherent("MPEG-4 : modulo_time_base démesuré"));
                        }
                    }
                    l.marqueur()?;
                    l.lire(v.bits_temps)?;
                    l.marqueur()?;
                    if l.lire(2)? != 0 {
                        return Err(Erreur::Incoherent("MPEG-4 : paquet d'un autre type de VOP"));
                    }
                    seuil = SEUILS_DC[l.lire(3)? as usize];
                }
                debut_paquet = n;
                mb = n;
            }
        }
        let (mx, my) = (mb % mbl, mb / mbl);
        // mcbpc (bourrage ignoré), ac_pred_flag, cbpy, dquant.
        let mcbpc = loop {
            let c = tb.b6.lire(&mut l)?;
            if c != 8 {
                break c;
            }
        };
        let ac_pred = l.bit()?;
        let cbpy = tb.b8.lire(&mut l)?;
        let qp_courant = qp;
        if mcbpc >= 4 {
            const DQ: [i32; 4] = [-1, -2, 1, 2];
            qp = (qp + DQ[l.lire(2)? as usize]).clamp(1, 31);
        }
        let dc_vlc = qp_courant < seuil;
        let dct_trame = v.entrelace && l.bit()?;
        let cbp = (mcbpc & 3) | (cbpy << 2);
        for b in 0..6usize {
            let chroma = b >= 4;
            let echelle = echelle_dc(qp, chroma);
            // Voisins A (gauche), B (haut gauche), C (haut) du bloc.
            let dispo = |x: isize, y: isize| -> Option<usize> {
                if x < 0 || y < 0 {
                    return None;
                }
                let n = y as usize * mbl + x as usize;
                (n >= debut_paquet && n < mb || (n == mb)).then_some(n)
            };
            let (mxi, myi) = (mx as isize, my as isize);
            // (macrobloc, bloc) des voisins A, B, C.
            type Voisin = Option<(usize, usize)>;
            let (a, bb, c): (Voisin, Voisin, Voisin) = if chroma {
                (dispo(mxi - 1, myi).map(|n| (n, 0)), dispo(mxi - 1, myi - 1).map(|n| (n, 0)), dispo(mxi, myi - 1).map(|n| (n, 0)))
            } else {
                // (macrobloc, bloc) : 0 1 / 2 3.
                let (bx, by) = (b % 2, b / 2);
                let voisin = |dx: isize, dy: isize| -> Option<(usize, usize)> {
                    let (x, y) = (bx as isize + dx, by as isize + dy);
                    let (mxo, myo) = (mxi + x.div_euclid(2), myi + y.div_euclid(2));
                    dispo(mxo, myo).map(|n| (n, (y.rem_euclid(2) * 2 + x.rem_euclid(2)) as usize))
                };
                (voisin(-1, 0), voisin(-1, -1), voisin(0, -1))
            };
            let lire_pred = |p: Option<(usize, usize)>| -> Pred {
                match p {
                    Some((n, _)) if chroma => pc[b - 4][n],
                    Some((n, k)) => pl[4 * n + k],
                    None => vide,
                }
            };
            let (pa, pb, pcc) = (lire_pred(a), lire_pred(bb), lire_pred(c));
            let haut = (pa.dc - pb.dc).abs() < (pb.dc - pcc.dc).abs();
            let pred_dc = if haut { pcc.dc } else { pa.dc };
            let mut qf = [0i32; 64];
            let mut debut = 0usize;
            if dc_vlc {
                let taille = if chroma { tb.dc_chrom.lire(&mut l)? } else { tb.dc_lum.lire(&mut l)? } as u32;
                let mut diff = 0i32;
                if taille > 0 {
                    let x = l.lire(taille)? as i32;
                    diff = if x < 1 << (taille - 1) { x - (1 << taille) + 1 } else { x };
                    if taille > 8 {
                        l.marqueur()?;
                    }
                }
                qf[0] = diff;
                debut = 1;
            }
            let scan: &[usize; 64] = if alterne {
                &ALTERNE_V
            } else if ac_pred {
                if haut {
                    &ALTERNE_H
                } else {
                    &ALTERNE_V
                }
            } else {
                &ZIGZAG
            };
            if cbp >> (5 - b) & 1 == 1 {
                let mut i = debut;
                loop {
                    let k = tb.b16.lire(&mut l)?;
                    let (last, run, niveau) = if k == 102 {
                        // Échappements : niveau + LMAX, parcours + RMAX + 1, ou longueur fixe.
                        if !l.bit()? {
                            let k = tb.b16.lire(&mut l)?;
                            if k == 102 {
                                return Err(Erreur::Incoherent("MPEG-4 : échappement dans un échappement"));
                            }
                            let last = (k >= DERNIER16) as usize;
                            let run = PARCOURS16[k] as usize;
                            let n = NIVEAUX16[k] as i32 + tb.lmax[last][run] as i32;
                            (last == 1, run, if l.bit()? { -n } else { n })
                        } else if !l.bit()? {
                            let k = tb.b16.lire(&mut l)?;
                            if k == 102 {
                                return Err(Erreur::Incoherent("MPEG-4 : échappement dans un échappement"));
                            }
                            let last = (k >= DERNIER16) as usize;
                            let niveau = NIVEAUX16[k] as usize;
                            let run = PARCOURS16[k] as usize + tb.rmax[last][niveau] as usize + 1;
                            let n = niveau as i32;
                            (last == 1, run, if l.bit()? { -n } else { n })
                        } else {
                            let last = l.bit()?;
                            let run = l.lire(6)? as usize;
                            l.marqueur()?;
                            let n = l.signe(12)?;
                            l.marqueur()?;
                            if n == 0 {
                                return Err(Erreur::Incoherent("MPEG-4 : niveau d'échappement nul"));
                            }
                            (last, run, n)
                        }
                    } else {
                        let n = NIVEAUX16[k] as i32;
                        (k >= DERNIER16, PARCOURS16[k] as usize, if l.bit()? { -n } else { n })
                    };
                    i += run;
                    if i > 63 {
                        return Err(Erreur::Incoherent("MPEG-4 : coefficients au-delà du bloc"));
                    }
                    qf[scan[i]] = niveau;
                    i += 1;
                    if last {
                        break;
                    }
                }
            }
            // Terme continu prédit (arrondi), reconstruit et borné à [0, 2047].
            qf[0] += (pred_dc + (echelle >> 1)) / echelle;
            let dc_rec = (qf[0] * echelle).clamp(0, 2047);
            // Coefficients alternatifs prédits : première colonne (de A) ou ligne (de C).
            if ac_pred {
                let (p, meme_mb) = if haut { (pcc, matches!(b, 2 | 3)) } else { (pa, matches!(b, 1 | 3)) };
                let adapter = |x: i32| if meme_mb || p.qp == 0 || p.qp == qp { x } else { arrondi_div(x * p.qp, qp) };
                for i in 1..8 {
                    if haut {
                        qf[i] += adapter(p.ligne[i]);
                    } else {
                        qf[8 * i] += adapter(p.col[i]);
                    }
                }
            }
            let mut garde = Pred { dc: dc_rec, col: [0; 8], ligne: [0; 8], qp };
            for i in 1..8 {
                garde.col[i] = qf[8 * i];
                garde.ligne[i] = qf[i];
            }
            if chroma {
                pc[b - 4][mb] = garde;
            } else {
                pl[4 * mb + b] = garde;
            }
            // Quantification inverse : terme continu, puis H.263 ou MPEG.
            let mut f = [0i32; 64];
            f[0] = qf[0] * echelle;
            if v.quant_mpeg {
                for pos in 1..64 {
                    let x = qf[pos];
                    if x != 0 {
                        let m = ((x.abs() as i64 * 2 * qp as i64 * v.intra[pos] as i64) >> 4) as i32;
                        f[pos] = if x < 0 { -m.min(2048) } else { m.min(2047) };
                    }
                }
            } else {
                let ajout = (qp - 1) | 1;
                for pos in 1..64 {
                    let x = qf[pos];
                    if x != 0 {
                        let m = x.abs() * 2 * qp + ajout;
                        f[pos] = if x < 0 { -m.min(2048) } else { m.min(2047) };
                    }
                }
            }
            let mut bloc = [0i16; 64];
            for (o, &x) in bloc.iter_mut().zip(f.iter()) {
                *o = x.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            }
            if chroma {
                let plan = if b == 4 { &mut cb } else { &mut cr };
                idct::poser(&mut bloc, plan, my * 8 * sc + mx * 8, sc);
            } else {
                let (x, yy, pas) = if dct_trame { ((b % 2) * 8, b / 2, 2) } else { ((b % 2) * 8, (b / 2) * 8, 1) };
                idct::poser(&mut bloc, &mut y, (my * 16 + yy) * sy + mx * 16 + x, pas * sy);
            }
        }
        faits[mb] = true;
        mb += 1;
    }
    if faits.iter().any(|&f| !f) {
        return Err(Erreur::Incoherent("MPEG-4 : VOP incomplet"));
    }
    let (lw, h) = (v.largeur, v.hauteur);
    let (lc, hc) = (lw.div_ceil(2), h.div_ceil(2));
    let mut yy = Vec::with_capacity(lw * h);
    for r in 0..h {
        yy.extend_from_slice(&y[r * sy..r * sy + lw]);
    }
    let (mut ccb, mut ccr) = (Vec::with_capacity(lc * hc), Vec::with_capacity(lc * hc));
    for r in 0..hc {
        ccb.extend_from_slice(&cb[r * sc..r * sc + lc]);
        ccr.extend_from_slice(&cr[r * sc..r * sc + lc]);
    }
    Ok(Plans { largeur: lw, hauteur: h, y: yy, cb: ccb, cr: ccr, a: Vec::new(), sous_h: 2, sous_v: 2, profondeur: 8, couleurs: v.couleurs, sar: v.sar, trame_seule: false })
}

/// `config` : en-têtes VOS, VO et VOL de la piste (ou rien) ; `donnees` :
/// l'image clé (en-têtes éventuels, puis le VOP).
/// vop_time_increment_resolution d'un en-tête VOL (octets qui suivent son
/// code de départ), pour dater les VOP d'un flux sans conteneur.
pub fn resolution_temps(d: &[u8]) -> Option<u32> {
    let mut l = Lecteur::new(d);
    l.lire(9).ok()?; // random_accessible_vol, video_object_type_indication
    let mut verid = 1;
    if l.bit().ok()? {
        verid = l.lire(4).ok()?;
        l.lire(3).ok()?;
    }
    if l.lire(4).ok()? == 15 {
        l.lire(16).ok()?;
    }
    if l.bit().ok()? {
        l.lire(3).ok()?;
        if l.bit().ok()? {
            l.sauter(79).ok()?;
        }
    }
    let forme = l.lire(2).ok()?;
    if forme == 3 && verid != 1 {
        l.lire(4).ok()?;
    }
    l.marqueur().ok()?;
    let r = l.lire(16).ok()?;
    (r > 0).then_some(r)
}

/// Début d'un en-tête de VOP (octets qui suivent son code de départ) :
/// (vop_coding_type, modulo_time_base en secondes, vop_time_increment).
pub fn temps_vop(d: &[u8], resolution: u32) -> Option<(u8, u32, u32)> {
    let mut l = Lecteur::new(d);
    let genre = l.lire(2).ok()? as u8;
    let mut secondes = 0;
    while l.bit().ok()? {
        secondes += 1;
        if secondes > 3600 {
            return None;
        }
    }
    l.marqueur().ok()?;
    let bits = (32 - resolution.saturating_sub(1).leading_zeros()).max(1);
    let increment = l.lire(bits).ok()?;
    Some((genre, secondes, increment))
}

/// Code temporel d'un en-tête GOV (octets qui suivent son code de départ),
/// en secondes.
pub fn temps_gov(d: &[u8]) -> Option<u32> {
    let mut l = Lecteur::new(d);
    let (h, m) = (l.lire(5).ok()?, l.lire(6).ok()?);
    l.marqueur().ok()?;
    let s = l.lire(6).ok()?;
    Some(h * 3600 + m * 60 + s)
}

pub fn decoder(config: &[u8], donnees: &[u8]) -> Result<Plans, Erreur> {
    let mut v: Option<Vol> = None;
    let mut couleurs = None;
    for d in [config, donnees] {
        let codes = codes_de_depart(d);
        for (k, &(p, code)) in codes.iter().enumerate() {
            let fin = codes.get(k + 1).map_or(d.len(), |c| c.0);
            let corps = &d[(p + 4).min(fin)..fin];
            match code {
                0xB5 => couleurs = objet_visuel(corps).or(couleurs),
                0x20..=0x2F => v = Some(vol(corps, couleurs)?),
                0xB6 => {
                    let v = v.as_ref().ok_or(Erreur::Incoherent("MPEG-4 : VOP sans en-tête VOL"))?;
                    return vop(v, &d[p + 4..]);
                }
                _ => {}
            }
        }
    }
    // En-tête court (H.263) : 22 bits 0000 0000 0000 0000 1000 00.
    if donnees.len() >= 3 && donnees[0] == 0 && donnees[1] == 0 && donnees[2] & 0xFC == 0x80 {
        return Err(non_couvert("en-tête court (H.263)"));
    }
    Err(Erreur::Incoherent("MPEG-4 : aucun VOP"))
}

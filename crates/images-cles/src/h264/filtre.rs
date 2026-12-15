//! Filtre anti-blocs (norme H.264, 8.7) d'une image toute intra : intensité
//! 4 aux bords des macroblocs (3 aux bords horizontaux touchant un macrobloc
//! de trame), 3 à l'intérieur ; de 8 à 14 bits (seuils mis à l'échelle de la
//! profondeur), chrominance 4:2:0, 4:2:2 (huit lignes de blocs 4×4) ou
//! 4:4:4 (filtrée comme la luminance, avec son QP).
//!
//! Le QP d'un macrobloc I_PCM ou sans perte est QP' nul, comme dans ffmpeg
//! (la norme dit QPY nul : même chose à 8 bits seulement).

use super::image::Image;
use super::tables::{ALPHA, BETA, TC0};

/// Seuils d'un bord : α, β et tc0, déjà mis à l'échelle de la profondeur.
#[derive(Clone, Copy)]
struct Seuils {
    alpha: i32,
    beta: i32,
    tc0: i32,
}

/// Filtre les échantillons de part et d'autre d'un bord, sur une ligne :
/// `q0` est l'indice du premier échantillon après le bord, `pas` l'écart
/// entre deux échantillons qui traversent le bord. `chroma` : filtre de
/// chrominance (4:2:0, 4:2:2), deux échantillons de part et d'autre.
fn bord(pl: &mut [u16], q0: usize, pas: usize, bs: u8, sl: Seuils, chroma: bool, max: i32) {
    let Seuils { alpha, beta, tc0 } = sl;
    let at = |k: isize| (q0 as isize + k * pas as isize) as usize;
    let v = |k: isize| pl[at(k)] as i32;
    let (p0, p1, q0v, q1) = (v(-1), v(-2), v(0), v(1));
    if (p0 - q0v).abs() >= alpha || (p1 - p0).abs() >= beta || (q1 - q0v).abs() >= beta {
        return;
    }
    let clip = |x: i32| x.clamp(0, max) as u16;
    if chroma {
        if bs < 4 {
            let tc = tc0 + 1;
            let d = ((((q0v - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
            pl[at(-1)] = clip(p0 + d);
            pl[at(0)] = clip(q0v - d);
        } else {
            pl[at(-1)] = ((2 * p1 + p0 + q1 + 2) >> 2) as u16;
            pl[at(0)] = ((2 * q1 + q0v + p1 + 2) >> 2) as u16;
        }
        return;
    }
    let (p2, q2) = (v(-3), v(2));
    let (ap, aq) = ((p2 - p0).abs(), (q2 - q0v).abs());
    if bs < 4 {
        let tc = tc0 + (ap < beta) as i32 + (aq < beta) as i32;
        let d = ((((q0v - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
        pl[at(-1)] = clip(p0 + d);
        pl[at(0)] = clip(q0v - d);
        if ap < beta {
            pl[at(-2)] = (p1 + ((p2 + ((p0 + q0v + 1) >> 1) - (p1 << 1)) >> 1).clamp(-tc0, tc0)) as u16;
        }
        if aq < beta {
            pl[at(1)] = (q1 + ((q2 + ((p0 + q0v + 1) >> 1) - (q1 << 1)) >> 1).clamp(-tc0, tc0)) as u16;
        }
    } else {
        let (p3, q3) = (v(-4), v(3));
        let fort = (p0 - q0v).abs() < ((alpha >> 2) + 2);
        if ap < beta && fort {
            pl[at(-1)] = ((p2 + 2 * p1 + 2 * p0 + 2 * q0v + q1 + 4) >> 3) as u16;
            pl[at(-2)] = ((p2 + p1 + p0 + q0v + 2) >> 2) as u16;
            pl[at(-3)] = ((2 * p3 + 3 * p2 + p1 + p0 + q0v + 4) >> 3) as u16;
        } else {
            pl[at(-1)] = ((2 * p1 + p0 + q1 + 2) >> 2) as u16;
        }
        if aq < beta && fort {
            pl[at(0)] = ((p1 + 2 * p0 + 2 * q0v + 2 * q1 + q2 + 4) >> 3) as u16;
            pl[at(1)] = ((p0 + q0v + q1 + q2 + 2) >> 2) as u16;
            pl[at(2)] = ((2 * q3 + 3 * q2 + q1 + q0v + p0 + 4) >> 3) as u16;
        } else {
            pl[at(0)] = ((2 * q1 + q0v + p1 + 2) >> 2) as u16;
        }
    }
}

/// Seuils α, β et tc0 pour les QP' des deux macroblocs (moyenne, moins
/// QpBdOffset), avec les décalages de la tranche, mis à l'échelle de la
/// profondeur `bd` (8.7.2.2).
fn seuils(qp_p: i32, qp_q: i32, decalage: i32, fa: i32, fb: i32, bs: u8, bd: u32) -> Seuils {
    let qpav = ((qp_p + qp_q + 1) >> 1) - decalage;
    let ia = (qpav + fa).clamp(0, 51) as usize;
    let ib = (qpav + fb).clamp(0, 51) as usize;
    let tc0 = if bs < 4 { TC0[ia][bs as usize - 1] as i32 } else { 0 };
    let e = bd - 8;
    Seuils { alpha: (ALPHA[ia] as i32) << e, beta: (BETA[ib] as i32) << e, tc0: tc0 << e }
}

/// Filtre anti-blocs d'une image toute intra (8.7) : progressive, trame
/// d'une image en trames séparées, ou image MBAFF. Les échantillons de part et
/// d'autre d'un bord sont pris dans l'image telle qu'elle est disposée ; pour
/// un macrobloc de trame d'une image MBAFF, une ligne sur deux.
pub fn filtrer(img: &mut Image) {
    let (l, h) = (img.l, img.h);
    let f = img.f;
    let (bd, max, decalage) = (f.bd, f.max(), f.decalage());
    let (cw, ch) = f.mb_c();
    let s = l * 16;
    let sc = l * cw;
    for a in 0..l * h {
        let m = img.mbs[a];
        let (idc, fa, fb) = img.filtres[m.tranche as usize - 1];
        if idc == 1 {
            continue;
        }
        let champ = img.de_trame(a);
        let g = img.geo(a, 16, 16);
        // Macrobloc voisin d'un échantillon (plan où un macrobloc mesure
        // `w` × `hh`), s'il peut être filtré.
        let voisin_en = |img: &Image, x: isize, y: isize, w: usize, hh: usize| -> Option<usize> {
            if x < 0 || y < 0 {
                return None;
            }
            let n = if img.mbaff { img.mb_en(x as usize, y as usize, w, hh) } else { (y as usize / hh) * l + x as usize / w };
            let mn = img.mbs[n];
            (mn.tranche != 0 && (idc != 2 || mn.tranche == m.tranche)).then_some(n)
        };
        let voisin = |img: &Image, x: isize, y: isize| voisin_en(img, x, y, 16, 16);
        let seuil = |qp_p: i32, qp_q: i32, bs: u8| seuils(qp_p, qp_q, decalage, fa, fb, bs, bd);
        // Macrobloc d'image sous une paire de trames : le bord du haut est
        // filtré deux fois, trame par trame (8.7, fieldModeInFrameFilteringFlag).
        let double = img.mbaff && !champ && a % 2 == 0 && a / 2 >= l && img.mbs[a - 2 * l].champ;

        // Plans : luminance, puis Cb et Cr (comme la luminance en 4:4:4).
        let plans = match f.idc {
            0 => 1,
            _ => 3,
        };
        for p in 0..plans {
            let chroma = p > 0 && f.idc != 3;
            let (w, hh, pas_s) = if p == 0 || f.idc == 3 { (16, 16, s) } else { (cw, ch, sc) };
            let gp = img.geo(a, w, hh);
            let qp_de = |n: &super::image::InfoMb| if p == 0 { n.qp } else { n.qpc[p - 1] };
            let qq = qp_de(&m);
            // Bords verticaux : chaque ligne a son voisin de gauche. En
            // luminance (et 4:4:4), tous les 4 échantillons, sauf ceux
            // intérieurs aux blocs 8×8 ; en 4:2:0 et 4:2:2, 0 et 4.
            let bords_v: &[usize] = if chroma {
                &[0, 4]
            } else if m.t8 {
                &[0, 8]
            } else {
                &[0, 4, 8, 12]
            };
            for &x in bords_v {
                for k in 0..hh {
                    let y = gp.y + gp.pas * k;
                    let q0 = y * pas_s + gp.x + x;
                    let (qp_p, bs) = if x == 0 {
                        match voisin_en(img, gp.x as isize - 1, y as isize, w, hh) {
                            Some(n) => (qp_de(&img.mbs[n]), 4),
                            None => continue,
                        }
                    } else {
                        (qq, 3)
                    };
                    let sl = seuil(qp_p, qq, bs);
                    let pl = match p {
                        0 => &mut img.y,
                        1 => &mut img.cb,
                        _ => &mut img.cr,
                    };
                    bord(pl, q0, 1, bs, sl, chroma, max);
                }
            }
            // Bords horizontaux : en luminance (et 4:4:4), tous les 4
            // échantillons sauf ceux intérieurs aux blocs 8×8 ; en 4:2:0, 0
            // et 4 ; en 4:2:2, 0, 4, 8 et 12 quelle que soit la transformée.
            let bords_h: &[usize] = match (chroma, hh) {
                (true, 8) => &[0, 4],
                (true, _) => &[0, 4, 8, 12],
                (false, _) if m.t8 => &[0, 8],
                _ => &[0, 4, 8, 12],
            };
            for &y in bords_h {
                if y == 0 && double {
                    for parite in 0..2 {
                        let Some(n) = voisin(img, g.x as isize, g.y as isize - 2 + parite as isize) else { continue };
                        let sl = seuil(qp_de(&img.mbs[n]), qq, 3);
                        let pl = match p {
                            0 => &mut img.y,
                            1 => &mut img.cb,
                            _ => &mut img.cr,
                        };
                        for k in 0..w {
                            bord(pl, (gp.y + parite) * pas_s + gp.x + k, 2 * pas_s, 3, sl, chroma, max);
                        }
                    }
                    continue;
                }
                let (qp_p, bs) = if y == 0 {
                    match voisin(img, g.x as isize, g.y as isize - g.pas as isize) {
                        // bS 4 entre deux macroblocs d'image, 3 si l'un est de trame.
                        Some(n) => (qp_de(&img.mbs[n]), if champ || img.de_trame(n) { 3 } else { 4 }),
                        None => continue,
                    }
                } else {
                    (qq, 3)
                };
                let sl = seuil(qp_p, qq, bs);
                let pl = match p {
                    0 => &mut img.y,
                    1 => &mut img.cb,
                    _ => &mut img.cr,
                };
                for k in 0..w {
                    bord(pl, (gp.y + gp.pas * y) * pas_s + gp.x + k, gp.pas * pas_s, bs, sl, chroma, max);
                }
            }
        }
    }
}

//! Prédiction intra (norme H.264, 8.3) : 4×4, 8×8 (échantillons de référence
//! filtrés), 16×16 et chrominance 4:2:0 (8×8) ou 4:2:2 (8×16), de 8 à 14
//! bits. La prédiction est écrite dans le plan ; le résidu y est ajouté
//! ensuite.
//!
//! Un bloc est désigné par l'indice `o` de son premier échantillon et le pas
//! `s` d'une ligne à la suivante : un macrobloc de trame d'une image MBAFF a
//! un pas double, et ses voisins sont alors les lignes de même parité.

use crate::Erreur;

/// Disponibilité des échantillons voisins d'un bloc.
#[derive(Clone, Copy, Debug)]
pub struct Voisins {
    pub gauche: bool,
    pub haut: bool,
    pub haut_droite: bool,
    pub haut_gauche: bool,
}

const MANQUE: Erreur = Erreur::Incoherent("prédiction intra sans ses échantillons voisins");

/// Références d'un bloc N×N : haut (2N, haut-droite compris), gauche (N), coin.
struct Refs<const N: usize, const N2: usize> {
    t: [i32; N2],
    l: [i32; N],
    d: i32,
}

fn lire<const N: usize, const N2: usize>(p: &[u16], o: usize, s: usize, v: Voisins) -> Refs<N, N2> {
    let mut r = Refs { t: [0; N2], l: [0; N], d: 0 };
    if v.haut {
        let ligne = o - s;
        for i in 0..N {
            r.t[i] = p[ligne + i] as i32;
        }
        for i in N..N2 {
            r.t[i] = if v.haut_droite { p[ligne + i] as i32 } else { r.t[N - 1] };
        }
    }
    if v.gauche {
        for (i, l) in r.l.iter_mut().enumerate() {
            *l = p[o + i * s - 1] as i32;
        }
    }
    if v.haut_gauche {
        r.d = p[o - s - 1] as i32;
    }
    r
}

/// Les neuf modes 4×4 et 8×8 (8.3.1.2 et 8.3.2.2), sur des références déjà
/// prêtes ; `milieu` : 1 << (BitDepth − 1), DC sans voisin.
fn nxn<const N: usize, const N2: usize>(r: &Refs<N, N2>, mode: u8, v: Voisins, milieu: i32) -> Result<[[i32; N]; N], Erreur> {
    let t = |k: i32| if k < 0 { r.d } else { r.t[k as usize] };
    let l = |k: i32| if k < 0 { r.d } else { r.l[k as usize] };
    let n = N as i32;
    let besoin = match mode {
        0 | 3 | 7 => v.haut,
        1 | 8 => v.gauche,
        2 => true,
        4..=6 => v.haut && v.gauche && v.haut_gauche,
        _ => return Err(Erreur::Incoherent("mode de prédiction intra inconnu")),
    };
    if !besoin {
        return Err(MANQUE);
    }
    let mut out = [[0i32; N]; N];
    if mode == 2 {
        let st: i32 = r.t[..N].iter().sum();
        let sl: i32 = r.l.iter().sum();
        let lg = N.trailing_zeros() as i32; // 2 ou 3
        let dc = match (v.haut, v.gauche) {
            (true, true) => (st + sl + n) >> (lg + 1),
            (false, true) => (sl + (n >> 1)) >> lg,
            (true, false) => (st + (n >> 1)) >> lg,
            _ => milieu,
        };
        return Ok([[dc; N]; N]);
    }
    for (y, ligne) in out.iter_mut().enumerate() {
        let y = y as i32;
        for (x, o) in ligne.iter_mut().enumerate() {
            let x = x as i32;
            *o = match mode {
                0 => t(x),
                1 => l(y),
                3 => {
                    if x == n - 1 && y == n - 1 {
                        (t(2 * n - 2) + 3 * t(2 * n - 1) + 2) >> 2
                    } else {
                        (t(x + y) + 2 * t(x + y + 1) + t(x + y + 2) + 2) >> 2
                    }
                }
                4 => {
                    if x > y {
                        (t(x - y - 2) + 2 * t(x - y - 1) + t(x - y) + 2) >> 2
                    } else if x < y {
                        (l(y - x - 2) + 2 * l(y - x - 1) + l(y - x) + 2) >> 2
                    } else {
                        (t(0) + 2 * r.d + l(0) + 2) >> 2
                    }
                }
                5 => {
                    let z = 2 * x - y;
                    if z >= 0 && z % 2 == 0 {
                        (t(x - (y >> 1) - 1) + t(x - (y >> 1)) + 1) >> 1
                    } else if z >= 0 {
                        (t(x - (y >> 1) - 2) + 2 * t(x - (y >> 1) - 1) + t(x - (y >> 1)) + 2) >> 2
                    } else if z == -1 {
                        (l(0) + 2 * r.d + t(0) + 2) >> 2
                    } else {
                        (l(y - 2 * x - 1) + 2 * l(y - 2 * x - 2) + l(y - 2 * x - 3) + 2) >> 2
                    }
                }
                6 => {
                    let z = 2 * y - x;
                    if z >= 0 && z % 2 == 0 {
                        (l(y - (x >> 1) - 1) + l(y - (x >> 1)) + 1) >> 1
                    } else if z >= 0 {
                        (l(y - (x >> 1) - 2) + 2 * l(y - (x >> 1) - 1) + l(y - (x >> 1)) + 2) >> 2
                    } else if z == -1 {
                        (l(0) + 2 * r.d + t(0) + 2) >> 2
                    } else {
                        (t(x - 2 * y - 1) + 2 * t(x - 2 * y - 2) + t(x - 2 * y - 3) + 2) >> 2
                    }
                }
                7 => {
                    if y % 2 == 0 {
                        (t(x + (y >> 1)) + t(x + (y >> 1) + 1) + 1) >> 1
                    } else {
                        (t(x + (y >> 1)) + 2 * t(x + (y >> 1) + 1) + t(x + (y >> 1) + 2) + 2) >> 2
                    }
                }
                _ => {
                    let z = x + 2 * y;
                    if z > 2 * n - 3 {
                        l(n - 1)
                    } else if z == 2 * n - 3 {
                        (l(n - 2) + 3 * l(n - 1) + 2) >> 2
                    } else if z % 2 == 0 {
                        (l(y + (x >> 1)) + l(y + (x >> 1) + 1) + 1) >> 1
                    } else {
                        (l(y + (x >> 1)) + 2 * l(y + (x >> 1) + 1) + l(y + (x >> 1) + 2) + 2) >> 2
                    }
                }
            };
        }
    }
    Ok(out)
}

/// Écrit une prédiction ; écrêtée (mode plan seulement, `max` > 0) comme
/// ffmpeg, les autres modes, moyennes de leurs références, restant dans les
/// bornes de celles-ci.
fn ecrire<const W: usize>(p: &mut [u16], o: usize, s: usize, pred: &[[i32; W]], max: i32) {
    for (j, ligne) in pred.iter().enumerate() {
        for (i, &v) in ligne.iter().enumerate() {
            p[o + j * s + i] = if max > 0 { v.clamp(0, max) } else { v } as u16;
        }
    }
}

/// `max` : (1 << BitDepth) − 1.
pub fn pred4x4(p: &mut [u16], o: usize, s: usize, mode: u8, v: Voisins, max: i32) -> Result<(), Erreur> {
    let r = lire::<4, 8>(p, o, s, v);
    let pred = nxn(&r, mode, v, (max + 1) >> 1)?;
    ecrire(p, o, s, &pred, 0);
    Ok(())
}

pub fn pred8x8(p: &mut [u16], o: usize, s: usize, mode: u8, v: Voisins, max: i32) -> Result<(), Erreur> {
    let r = lire::<8, 16>(p, o, s, v);
    // Filtrage des échantillons de référence (8.3.2.2.1).
    let mut f = Refs::<8, 16> { t: [0; 16], l: [0; 8], d: 0 };
    if v.haut {
        f.t[0] = if v.haut_gauche { (r.d + 2 * r.t[0] + r.t[1] + 2) >> 2 } else { (3 * r.t[0] + r.t[1] + 2) >> 2 };
        for i in 1..15 {
            f.t[i] = (r.t[i - 1] + 2 * r.t[i] + r.t[i + 1] + 2) >> 2;
        }
        f.t[15] = (r.t[14] + 3 * r.t[15] + 2) >> 2;
    }
    if v.haut_gauche {
        f.d = match (v.haut, v.gauche) {
            (true, true) => (r.t[0] + 2 * r.d + r.l[0] + 2) >> 2,
            (true, false) => (3 * r.d + r.t[0] + 2) >> 2,
            (false, true) => (3 * r.d + r.l[0] + 2) >> 2,
            _ => r.d,
        };
    }
    if v.gauche {
        f.l[0] = if v.haut_gauche { (r.d + 2 * r.l[0] + r.l[1] + 2) >> 2 } else { (3 * r.l[0] + r.l[1] + 2) >> 2 };
        for i in 1..7 {
            f.l[i] = (r.l[i - 1] + 2 * r.l[i] + r.l[i + 1] + 2) >> 2;
        }
        f.l[7] = (r.l[6] + 3 * r.l[7] + 2) >> 2;
    }
    let pred = nxn(&f, mode, v, (max + 1) >> 1)?;
    ecrire(p, o, s, &pred, 0);
    Ok(())
}

/// Prédiction 16×16 (8.3.3) : vertical, horizontal, DC, plan.
pub fn pred16x16(p: &mut [u16], o: usize, s: usize, mode: u8, v: Voisins, max: i32) -> Result<(), Erreur> {
    let r = lire::<16, 16>(p, o, s, Voisins { haut_droite: false, ..v });
    let mut pred = [[0i32; 16]; 16];
    let present = match mode {
        0 => v.haut,
        1 => v.gauche,
        2 => true,
        3 => v.haut && v.gauche && v.haut_gauche,
        _ => return Err(Erreur::Incoherent("mode de prédiction intra 16×16 inconnu")),
    };
    if !present {
        return Err(MANQUE);
    }
    match mode {
        0 => pred.iter_mut().for_each(|l| l.copy_from_slice(&r.t)),
        1 => pred.iter_mut().zip(r.l.iter()).for_each(|(l, &g)| *l = [g; 16]),
        2 => {
            let (st, sl): (i32, i32) = (r.t.iter().sum(), r.l.iter().sum());
            let dc = match (v.haut, v.gauche) {
                (true, true) => (st + sl + 16) >> 5,
                (false, true) => (sl + 8) >> 4,
                (true, false) => (st + 8) >> 4,
                _ => (max + 1) >> 1,
            };
            pred = [[dc; 16]; 16];
        }
        _ => {
            let t = |k: i32| if k < 0 { r.d } else { r.t[k as usize] };
            let l = |k: i32| if k < 0 { r.d } else { r.l[k as usize] };
            let (mut h, mut vv) = (0, 0);
            for i in 0..8 {
                h += (i + 1) * (t(8 + i) - t(6 - i));
                vv += (i + 1) * (l(8 + i) - l(6 - i));
            }
            let a = 16 * (r.l[15] + r.t[15]);
            let (b, c) = ((5 * h + 32) >> 6, (5 * vv + 32) >> 6);
            for (j, ligne) in pred.iter_mut().enumerate() {
                for (i, o) in ligne.iter_mut().enumerate() {
                    *o = (a + b * (i as i32 - 7) + c * (j as i32 - 7) + 16) >> 5;
                }
            }
        }
    }
    ecrire(p, o, s, &pred, if mode == 3 { max } else { 0 });
    Ok(())
}

/// Prédiction de la chrominance 4:2:0 (bloc 8×8) ou 4:2:2 (bloc 8×16,
/// `haut4` = 4 rangées de blocs 4×4) (8.3.4) : DC, horizontal, vertical, plan.
pub fn pred_chroma(p: &mut [u16], o: usize, s: usize, mode: u8, v: Voisins, haut4: usize, max: i32) -> Result<(), Erreur> {
    let h = 4 * haut4;
    // Références : 8 en haut, `h` à gauche, le coin.
    let mut r = Refs::<16, 16> { t: [0; 16], l: [0; 16], d: 0 };
    if v.haut {
        for i in 0..8 {
            r.t[i] = p[o - s + i] as i32;
        }
    }
    if v.gauche {
        for i in 0..h {
            r.l[i] = p[o + i * s - 1] as i32;
        }
    }
    if v.haut_gauche {
        r.d = p[o - s - 1] as i32;
    }
    let mut pred = [[0i32; 8]; 16];
    let present = match mode {
        0 => true,
        1 => v.gauche,
        2 => v.haut,
        3 => v.haut && v.gauche && v.haut_gauche,
        _ => return Err(Erreur::Incoherent("mode de prédiction de chrominance inconnu")),
    };
    if !present {
        return Err(MANQUE);
    }
    let milieu = (max + 1) >> 1;
    match mode {
        0 => {
            // DC par bloc 4×4, avec la préférence propre à chaque position (8.3.4.1 à 8.3.4.3).
            for by in (0..h).step_by(4) {
                for bx in [0, 4] {
                    let st: i32 = r.t[bx..bx + 4].iter().sum();
                    let sl: i32 = r.l[by..by + 4].iter().sum();
                    let dc = if (bx == 0 && by == 0) || (bx > 0 && by > 0) {
                        match (v.haut, v.gauche) {
                            (true, true) => (st + sl + 4) >> 3,
                            (false, true) => (sl + 2) >> 2,
                            (true, false) => (st + 2) >> 2,
                            _ => milieu,
                        }
                    } else if bx > 0 {
                        if v.haut {
                            (st + 2) >> 2
                        } else if v.gauche {
                            (sl + 2) >> 2
                        } else {
                            milieu
                        }
                    } else if v.gauche {
                        (sl + 2) >> 2
                    } else if v.haut {
                        (st + 2) >> 2
                    } else {
                        milieu
                    };
                    for ligne in pred.iter_mut().skip(by).take(4) {
                        ligne[bx..bx + 4].fill(dc);
                    }
                }
            }
        }
        1 => pred.iter_mut().zip(r.l.iter()).for_each(|(l, &g)| *l = [g; 8]),
        2 => pred.iter_mut().for_each(|l| l.copy_from_slice(&r.t[..8])),
        _ => {
            // xCF = 0 ; yCF = 4 en 4:2:2 (8.3.4.4).
            let ycf = h as i32 / 2 - 4;
            let t = |k: i32| if k < 0 { r.d } else { r.t[k as usize] };
            let l = |k: i32| if k < 0 { r.d } else { r.l[k as usize] };
            let (mut hh, mut vv) = (0, 0);
            for i in 0..4 {
                hh += (i + 1) * (t(4 + i) - t(2 - i));
            }
            for i in 0..4 + ycf {
                vv += (i + 1) * (l(4 + ycf + i) - l(2 + ycf - i));
            }
            let a = 16 * (r.l[h - 1] + r.t[7]);
            let b = (34 * hh + 32) >> 6;
            let c = ((if h == 16 { 5 } else { 34 }) * vv + 32) >> 6;
            for (j, ligne) in pred.iter_mut().enumerate().take(h) {
                for (i, o) in ligne.iter_mut().enumerate() {
                    *o = (a + b * (i as i32 - 3) + c * (j as i32 - 3 - ycf) + 16) >> 5;
                }
            }
        }
    }
    ecrire(p, o, s, &pred[..h], if mode == 3 { max } else { 0 });
    Ok(())
}

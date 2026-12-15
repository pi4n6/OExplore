//! Transformée en cosinus discrète inverse 8×8 de MPEG-1, MPEG-2 et MPEG-4
//! Part 2, en entiers.
//!
//! Ces normes ne fixent pas la transformée au bit près : elles demandent une
//! précision (IEEE 1180), et chaque décodeur a la sienne. Celle-ci reprend
//! l'arithmétique de la transformée « simple » de ffmpeg (coefficients
//! cos(kπ/16)·√2·2^14 arrondis, décalages de 11 bits par ligne et de 20 par
//! colonne, raccourci des lignes réduites au terme continu) : les images
//! sont alors celles de ffmpeg au bit près. Les calculs se font modulo 2^32,
//! comme en C, et les lignes intermédiaires sur 16 bits.

const W1: i32 = 22725;
const W2: i32 = 21407;
const W3: i32 = 19266;
const W4: i32 = 16383;
const W5: i32 = 12873;
const W6: i32 = 8867;
const W7: i32 = 4520;
const DECALAGE_LIGNE: u32 = 11;
const DECALAGE_COLONNE: u32 = 20;

#[inline]
fn m(a: i32, b: i32) -> i32 {
    a.wrapping_mul(b)
}

pub(crate) fn ligne(r: &mut [i16]) {
    if r[1..8].iter().all(|&x| x == 0) {
        let v = (r[0] as i32).wrapping_mul(8) as i16;
        r[..8].fill(v);
        return;
    }
    let x: [i32; 8] = std::array::from_fn(|i| r[i] as i32);
    let mut a0 = m(W4, x[0]).wrapping_add(1 << (DECALAGE_LIGNE - 1));
    let (mut a1, mut a2, mut a3) = (a0, a0, a0);
    a0 = a0.wrapping_add(m(W2, x[2]));
    a1 = a1.wrapping_add(m(W6, x[2]));
    a2 = a2.wrapping_sub(m(W6, x[2]));
    a3 = a3.wrapping_sub(m(W2, x[2]));
    let mut b0 = m(W1, x[1]).wrapping_add(m(W3, x[3]));
    let mut b1 = m(W3, x[1]).wrapping_sub(m(W7, x[3]));
    let mut b2 = m(W5, x[1]).wrapping_sub(m(W1, x[3]));
    let mut b3 = m(W7, x[1]).wrapping_sub(m(W5, x[3]));
    if x[4] != 0 || x[5] != 0 || x[6] != 0 || x[7] != 0 {
        a0 = a0.wrapping_add(m(W4, x[4])).wrapping_add(m(W6, x[6]));
        a1 = a1.wrapping_sub(m(W4, x[4])).wrapping_sub(m(W2, x[6]));
        a2 = a2.wrapping_sub(m(W4, x[4])).wrapping_add(m(W2, x[6]));
        a3 = a3.wrapping_add(m(W4, x[4])).wrapping_sub(m(W6, x[6]));
        b0 = b0.wrapping_add(m(W5, x[5])).wrapping_add(m(W7, x[7]));
        b1 = b1.wrapping_sub(m(W1, x[5])).wrapping_sub(m(W5, x[7]));
        b2 = b2.wrapping_add(m(W7, x[5])).wrapping_add(m(W3, x[7]));
        b3 = b3.wrapping_add(m(W3, x[5])).wrapping_sub(m(W1, x[7]));
    }
    let d = DECALAGE_LIGNE;
    r[0] = (a0.wrapping_add(b0) >> d) as i16;
    r[7] = (a0.wrapping_sub(b0) >> d) as i16;
    r[1] = (a1.wrapping_add(b1) >> d) as i16;
    r[6] = (a1.wrapping_sub(b1) >> d) as i16;
    r[2] = (a2.wrapping_add(b2) >> d) as i16;
    r[5] = (a2.wrapping_sub(b2) >> d) as i16;
    r[3] = (a3.wrapping_add(b3) >> d) as i16;
    r[4] = (a3.wrapping_sub(b3) >> d) as i16;
}

/// Colonne `j` du bloc, écrite dans `sortie` (8 valeurs).
fn colonne(b: &[i16; 64], j: usize) -> [i32; 8] {
    let c = |i: usize| b[8 * i + j] as i32;
    let mut a0 = m(W4, c(0) + ((1 << (DECALAGE_COLONNE - 1)) / W4));
    let (mut a1, mut a2, mut a3) = (a0, a0, a0);
    a0 = a0.wrapping_add(m(W2, c(2)));
    a1 = a1.wrapping_add(m(W6, c(2)));
    a2 = a2.wrapping_sub(m(W6, c(2)));
    a3 = a3.wrapping_sub(m(W2, c(2)));
    let mut b0 = m(W1, c(1));
    let mut b1 = m(W3, c(1));
    let mut b2 = m(W5, c(1));
    let mut b3 = m(W7, c(1));
    b0 = b0.wrapping_add(m(W3, c(3)));
    b1 = b1.wrapping_sub(m(W7, c(3)));
    b2 = b2.wrapping_sub(m(W1, c(3)));
    b3 = b3.wrapping_sub(m(W5, c(3)));
    if c(4) != 0 {
        a0 = a0.wrapping_add(m(W4, c(4)));
        a1 = a1.wrapping_sub(m(W4, c(4)));
        a2 = a2.wrapping_sub(m(W4, c(4)));
        a3 = a3.wrapping_add(m(W4, c(4)));
    }
    if c(5) != 0 {
        b0 = b0.wrapping_add(m(W5, c(5)));
        b1 = b1.wrapping_sub(m(W1, c(5)));
        b2 = b2.wrapping_add(m(W7, c(5)));
        b3 = b3.wrapping_add(m(W3, c(5)));
    }
    if c(6) != 0 {
        a0 = a0.wrapping_add(m(W6, c(6)));
        a1 = a1.wrapping_sub(m(W2, c(6)));
        a2 = a2.wrapping_add(m(W2, c(6)));
        a3 = a3.wrapping_sub(m(W6, c(6)));
    }
    if c(7) != 0 {
        b0 = b0.wrapping_add(m(W7, c(7)));
        b1 = b1.wrapping_sub(m(W5, c(7)));
        b2 = b2.wrapping_add(m(W3, c(7)));
        b3 = b3.wrapping_sub(m(W1, c(7)));
    }
    let d = DECALAGE_COLONNE;
    [
        a0.wrapping_add(b0) >> d,
        a1.wrapping_add(b1) >> d,
        a2.wrapping_add(b2) >> d,
        a3.wrapping_add(b3) >> d,
        a3.wrapping_sub(b3) >> d,
        a2.wrapping_sub(b2) >> d,
        a1.wrapping_sub(b1) >> d,
        a0.wrapping_sub(b0) >> d,
    ]
}

/// Transformée inverse de `bloc` (coefficients en ordre naturel, ligne = fréquence
/// verticale), écrite en échantillons 8 bits saturés : `plan[o + y·s + x]`.
pub fn poser(bloc: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize) {
    for i in 0..8 {
        ligne(&mut bloc[8 * i..8 * i + 8]);
    }
    for j in 0..8 {
        let c = colonne(bloc, j);
        for (i, &v) in c.iter().enumerate() {
            plan[o + i * s + j] = v.clamp(0, 255) as u8;
        }
    }
}

/// Transformée inverse sur place, sans saturation (ffmpeg :
/// `ff_simple_idct_int16_8bit`) : résultats sur 16 bits, comme en C.
pub fn transformer(bloc: &mut [i16; 64]) {
    for i in 0..8 {
        ligne(&mut bloc[8 * i..8 * i + 8]);
    }
    for j in 0..8 {
        let c = colonne(bloc, j);
        for (i, &v) in c.iter().enumerate() {
            bloc[8 * i + j] = v as i16;
        }
    }
}

/// Transformée 2-4-8 du DV (deux transformées 4×8, une par trame ; ffmpeg :
/// `ff_simple_idct248_put`) : somme et différence des lignes paires et
/// impaires, transformée de 8 sur chaque ligne, puis de 4 sur chaque
/// colonne de chaque trame. Lignes paires de l'image : première trame.
pub fn poser_248(bloc: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize) {
    for k in 0..4 {
        for j in 0..8 {
            let (a0, a1) = (bloc[16 * k + j], bloc[16 * k + 8 + j]);
            bloc[16 * k + j] = a0.wrapping_add(a1);
            bloc[16 * k + 8 + j] = a0.wrapping_sub(a1);
        }
    }
    for i in 0..8 {
        ligne(&mut bloc[8 * i..8 * i + 8]);
    }
    // cos(π/8)/√2 et sin(π/8)/√2 sur 12 bits ; décalage 4 + 1 + 12.
    const C1: i32 = 2676;
    const C2: i32 = 1108;
    const D: u32 = 17;
    let colonne4 = |plan: &mut [u8], o: usize, s: usize, c: usize| {
        let a = |k: usize| bloc[c + 16 * k] as i32;
        let (a0, a1, a2, a3) = (a(0), a(1), a(2), a(3));
        let c0 = m(a0.wrapping_add(a2), 1 << 11).wrapping_add(1 << (D - 1));
        let c2 = m(a0.wrapping_sub(a2), 1 << 11).wrapping_add(1 << (D - 1));
        let c1 = m(a1, C1).wrapping_add(m(a3, C2));
        let c3 = m(a1, C2).wrapping_sub(m(a3, C1));
        for (i, v) in [c0.wrapping_add(c1), c2.wrapping_add(c3), c2.wrapping_sub(c3), c0.wrapping_sub(c1)].into_iter().enumerate() {
            plan[o + i * s] = (v >> D).clamp(0, 255) as u8;
        }
    };
    for j in 0..8 {
        colonne4(plan, o + j, 2 * s, j);
        colonne4(plan, o + s + j, 2 * s, 8 + j);
    }
}

/// Constantes d'une transformée « simple » de ffmpeg à plus de 8 bits :
/// coefficients W1 à W7 (indices 1 à 7), décalage des lignes (avec le
/// décalage supplémentaire), des colonnes, et terme continu seul.
struct Simple {
    w: [i32; 8],
    ligne: u32,
    colonne: u32,
}

/// 10 bits avec décalage supplémentaire de 2 (ffmpeg :
/// `idctRowCondDC_extrashift_10`, `idctSparseCol_extrashift_10`).
const SIMPLE_10: Simple = Simple { w: [0, 22725, 21407, 19265, 16384, 12873, 8867, 4520], ligne: 13 + 2, colonne: 18 };
/// 12 bits (ffmpeg : `idctRowCondDC_int16_12bit`, `idctSparseCol_int16_12bit`).
const SIMPLE_12: Simple = Simple { w: [0, 45451, 42813, 38531, 32767, 25746, 17734, 9041], ligne: 16, colonne: 17 };

fn ligne_g(r: &mut [i16], k: &Simple) {
    if r[1..8].iter().all(|&x| x == 0) {
        // Terme continu seul : DC_SHIFT - décalage = -1 dans les deux cas.
        let v = ((r[0] as i32 + 1) >> 1) as i16;
        r[..8].fill(v);
        return;
    }
    let w = &k.w;
    let x: [i32; 8] = std::array::from_fn(|i| r[i] as i32);
    let mut a0 = m(w[4], x[0]).wrapping_add(1 << (k.ligne - 1));
    let (mut a1, mut a2, mut a3) = (a0, a0, a0);
    a0 = a0.wrapping_add(m(w[2], x[2]));
    a1 = a1.wrapping_add(m(w[6], x[2]));
    a2 = a2.wrapping_sub(m(w[6], x[2]));
    a3 = a3.wrapping_sub(m(w[2], x[2]));
    let mut b0 = m(w[1], x[1]).wrapping_add(m(w[3], x[3]));
    let mut b1 = m(w[3], x[1]).wrapping_sub(m(w[7], x[3]));
    let mut b2 = m(w[5], x[1]).wrapping_sub(m(w[1], x[3]));
    let mut b3 = m(w[7], x[1]).wrapping_sub(m(w[5], x[3]));
    if x[4] != 0 || x[5] != 0 || x[6] != 0 || x[7] != 0 {
        a0 = a0.wrapping_add(m(w[4], x[4])).wrapping_add(m(w[6], x[6]));
        a1 = a1.wrapping_sub(m(w[4], x[4])).wrapping_sub(m(w[2], x[6]));
        a2 = a2.wrapping_sub(m(w[4], x[4])).wrapping_add(m(w[2], x[6]));
        a3 = a3.wrapping_add(m(w[4], x[4])).wrapping_sub(m(w[6], x[6]));
        b0 = b0.wrapping_add(m(w[5], x[5])).wrapping_add(m(w[7], x[7]));
        b1 = b1.wrapping_sub(m(w[1], x[5])).wrapping_sub(m(w[5], x[7]));
        b2 = b2.wrapping_add(m(w[7], x[5])).wrapping_add(m(w[3], x[7]));
        b3 = b3.wrapping_add(m(w[3], x[5])).wrapping_sub(m(w[1], x[7]));
    }
    let d = k.ligne;
    r[0] = (a0.wrapping_add(b0) >> d) as i16;
    r[7] = (a0.wrapping_sub(b0) >> d) as i16;
    r[1] = (a1.wrapping_add(b1) >> d) as i16;
    r[6] = (a1.wrapping_sub(b1) >> d) as i16;
    r[2] = (a2.wrapping_add(b2) >> d) as i16;
    r[5] = (a2.wrapping_sub(b2) >> d) as i16;
    r[3] = (a3.wrapping_add(b3) >> d) as i16;
    r[4] = (a3.wrapping_sub(b3) >> d) as i16;
}

fn colonne_g(b: &[i16; 64], j: usize, k: &Simple) -> [i32; 8] {
    let w = &k.w;
    let c = |i: usize| b[8 * i + j] as i32;
    let mut a0 = m(w[4], c(0) + (1 << (k.colonne - 1)) / w[4]);
    let (mut a1, mut a2, mut a3) = (a0, a0, a0);
    a0 = a0.wrapping_add(m(w[2], c(2)));
    a1 = a1.wrapping_add(m(w[6], c(2)));
    a2 = a2.wrapping_sub(m(w[6], c(2)));
    a3 = a3.wrapping_sub(m(w[2], c(2)));
    let mut b0 = m(w[1], c(1)).wrapping_add(m(w[3], c(3)));
    let mut b1 = m(w[3], c(1)).wrapping_sub(m(w[7], c(3)));
    let mut b2 = m(w[5], c(1)).wrapping_sub(m(w[1], c(3)));
    let mut b3 = m(w[7], c(1)).wrapping_sub(m(w[5], c(3)));
    if c(4) != 0 {
        a0 = a0.wrapping_add(m(w[4], c(4)));
        a1 = a1.wrapping_sub(m(w[4], c(4)));
        a2 = a2.wrapping_sub(m(w[4], c(4)));
        a3 = a3.wrapping_add(m(w[4], c(4)));
    }
    if c(5) != 0 {
        b0 = b0.wrapping_add(m(w[5], c(5)));
        b1 = b1.wrapping_sub(m(w[1], c(5)));
        b2 = b2.wrapping_add(m(w[7], c(5)));
        b3 = b3.wrapping_add(m(w[3], c(5)));
    }
    if c(6) != 0 {
        a0 = a0.wrapping_add(m(w[6], c(6)));
        a1 = a1.wrapping_sub(m(w[2], c(6)));
        a2 = a2.wrapping_add(m(w[2], c(6)));
        a3 = a3.wrapping_sub(m(w[6], c(6)));
    }
    if c(7) != 0 {
        b0 = b0.wrapping_add(m(w[7], c(7)));
        b1 = b1.wrapping_sub(m(w[5], c(7)));
        b2 = b2.wrapping_add(m(w[3], c(7)));
        b3 = b3.wrapping_sub(m(w[1], c(7)));
    }
    let d = k.colonne;
    [
        a0.wrapping_add(b0) >> d,
        a1.wrapping_add(b1) >> d,
        a2.wrapping_add(b2) >> d,
        a3.wrapping_add(b3) >> d,
        a3.wrapping_sub(b3) >> d,
        a2.wrapping_sub(b2) >> d,
        a1.wrapping_sub(b1) >> d,
        a0.wrapping_sub(b0) >> d,
    ]
}

/// Transformée inverse des ProRes (ffmpeg : `ff_prores_idct_10` ou `_12`,
/// puis `put_pixels`) : coefficients multipliés par `qmat` (sur 16 bits,
/// comme en C), lignes, décalage de 8192 du terme continu, colonnes,
/// échantillons bornés à [4, 2^n - 5] : `plan[o + y·s + x]`.
pub fn poser_prores(bloc: &mut [i16; 64], qmat: &[i16; 64], douze: bool, plan: &mut [u16], o: usize, s: usize) {
    let k = if douze { &SIMPLE_12 } else { &SIMPLE_10 };
    for (c, q) in bloc.iter_mut().zip(qmat) {
        *c = c.wrapping_mul(*q);
    }
    for i in 0..8 {
        ligne_g(&mut bloc[8 * i..8 * i + 8], k);
    }
    let max = if douze { 4091 } else { 1019 };
    for j in 0..8 {
        bloc[j] = bloc[j].wrapping_add(8192);
        let c = colonne_g(bloc, j, k);
        for (i, &v) in c.iter().enumerate() {
            plan[o + i * s + j] = (v as i16 as i32).clamp(4, max) as u16;
        }
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Transformée en virgule flottante (référence de la norme).
    fn reference(b: &[i16; 64]) -> [f64; 64] {
        let mut out = [0f64; 64];
        let c = |k: usize| if k == 0 { std::f64::consts::FRAC_1_SQRT_2 } else { 1.0 };
        for y in 0..8 {
            for x in 0..8 {
                let mut s = 0.0;
                for v in 0..8 {
                    for u in 0..8 {
                        s += c(u) * c(v) * b[8 * v + u] as f64 * (((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI) / 16.0).cos() * (((2 * y + 1) as f64 * v as f64 * std::f64::consts::PI) / 16.0).cos();
                    }
                }
                out[8 * y + x] = s / 4.0;
            }
        }
        out
    }

    #[test]
    fn precision_ieee_1180() {
        // Blocs au hasard, coefficients dans [-256, 255] : écart au plus 1
        // avec la référence, écart moyen faible (conditions de IEEE 1180).
        let mut g = 0x1234_5678_9ABC_DEF0u64;
        let mut hasard = || {
            g ^= g << 13;
            g ^= g >> 7;
            g ^= g << 17;
            g
        };
        let mut somme = 0i64;
        for _ in 0..2000 {
            let mut b = [0i16; 64];
            for v in b.iter_mut() {
                *v = (hasard() % 512) as i16 - 256;
            }
            // Sortie autour de 128 : terme continu décalé, comme en intra.
            b[0] = b[0].saturating_add(1024);
            let r = reference(&b);
            let mut plan = [0u8; 64];
            poser(&mut b.clone(), &mut plan, 0, 8);
            for k in 0..64 {
                let attendu = r[k].round().clamp(0.0, 255.0) as i64;
                let e = plan[k] as i64 - attendu;
                assert!(e.abs() <= 1, "écart {e}");
                somme += e;
            }
        }
        assert!(somme.abs() < 2000 * 64 / 100, "biais {somme}");
        // Terme continu seul : bloc uniforme.
        let mut b = [0i16; 64];
        b[0] = 1024;
        let mut plan = [0u8; 64];
        poser(&mut b, &mut plan, 0, 8);
        assert!(plan.iter().all(|&p| p == 128));
    }
}

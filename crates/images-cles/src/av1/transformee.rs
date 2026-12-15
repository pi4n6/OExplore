//! AV1 : déquantification et transformées inverses (sections 7.12 et 7.13).
//! Les raccourcis de libdav1d sont repris là où ils changent le résultat
//! d'un flux hors limites : bloc DCT au seul coefficient continu, Walsh-
//! Hadamard sans écrêtage intermédiaire.

use super::tuile::{Decodeur, DCT_DCT, IDTX};
use crate::tables_av1 as t;

fn round2(x: i64, n: u32) -> i64 {
    if n == 0 {
        x
    } else {
        (x + (1 << (n - 1))) >> n
    }
}

fn cos128(angle: i32) -> i64 {
    let a = (angle & 255) as usize;
    let c = &t::COS128_LOOKUP;
    (match a {
        0..=64 => c[a] as i32,
        65..=128 => -(c[128 - a] as i32),
        129..=192 => -(c[a - 128] as i32),
        _ => c[256 - a] as i32,
    }) as i64
}

fn sin128(angle: i32) -> i64 {
    cos128(angle - 64)
}

fn brev(n: u32, x: usize) -> usize {
    let mut r = 0;
    for i in 0..n {
        r |= ((x >> i) & 1) << (n - 1 - i);
    }
    r
}

/// Rotation B( a, b, angle, flip ).
fn b(t: &mut [i64], a: usize, b: usize, angle: i32, flip: bool) {
    let x = t[a] * cos128(angle) - t[b] * sin128(angle);
    let y = t[a] * sin128(angle) + t[b] * cos128(angle);
    t[a] = round2(x, 12);
    t[b] = round2(y, 12);
    if flip {
        t.swap(a, b);
    }
}

/// Rotation de Hadamard H( a, b, flip, r ).
fn h(t: &mut [i64], a: usize, b: usize, flip: bool, r: u32) {
    let (a, b) = if flip { (b, a) } else { (a, b) };
    let (x, y) = (t[a], t[b]);
    let (min, max) = (-(1i64 << (r - 1)), (1i64 << (r - 1)) - 1);
    t[a] = (x + y).clamp(min, max);
    t[b] = (x - y).clamp(min, max);
}

/// DCT inverse de 2^n points (section 7.13.2.3).
fn dct(t: &mut [i64], n: u32, r: u32) {
    let n0 = 1usize << n;
    let copie: Vec<i64> = t[..n0].to_vec();
    for (i, v) in t[..n0].iter_mut().enumerate() {
        *v = copie[brev(n, i)];
    }
    if n == 6 {
        for i in 0..16 {
            b(t, 32 + i, 63 - i, 63 - 4 * brev(4, i) as i32, false);
        }
    }
    if n >= 5 {
        for i in 0..8 {
            b(t, 16 + i, 31 - i, 6 + ((brev(3, 7 - i) as i32) << 3), false);
        }
    }
    if n == 6 {
        for i in 0..16 {
            h(t, 32 + i * 2, 33 + i * 2, i & 1 == 1, r);
        }
    }
    if n >= 4 {
        for i in 0..4 {
            b(t, 8 + i, 15 - i, 12 + ((brev(2, 3 - i) as i32) << 4), false);
        }
    }
    if n >= 5 {
        for i in 0..8 {
            h(t, 16 + 2 * i, 17 + 2 * i, i & 1 == 1, r);
        }
    }
    if n == 6 {
        for i in 0..4 {
            for j in 0..2 {
                b(t, 62 - i * 4 - j, 33 + i * 4 + j, 60 - 16 * brev(2, i) as i32 + 64 * j as i32, true);
            }
        }
    }
    if n >= 3 {
        for i in 0..2 {
            b(t, 4 + i, 7 - i, 56 - 32 * i as i32, false);
        }
    }
    if n >= 4 {
        for i in 0..4 {
            h(t, 8 + 2 * i, 9 + 2 * i, i & 1 == 1, r);
        }
    }
    if n >= 5 {
        for i in 0..2 {
            for j in 0..2 {
                b(t, 30 - 4 * i - j, 17 + 4 * i + j, 24 + ((j as i32) << 6) + ((1 - i as i32) << 5), true);
            }
        }
    }
    if n == 6 {
        for i in 0..8 {
            for j in 0..2 {
                h(t, 32 + i * 4 + j, 35 + i * 4 - j, i & 1 == 1, r);
            }
        }
    }
    for i in 0..2 {
        b(t, 2 * i, 2 * i + 1, 32 + 16 * i as i32, i == 0);
    }
    if n >= 3 {
        for i in 0..2 {
            h(t, 4 + 2 * i, 5 + 2 * i, i == 1, r);
        }
    }
    if n >= 4 {
        for i in 0..2 {
            b(t, 14 - i, 9 + i, 48 + 64 * i as i32, true);
        }
    }
    if n >= 5 {
        for i in 0..4 {
            for j in 0..2 {
                h(t, 16 + 4 * i + j, 19 + 4 * i - j, i & 1 == 1, r);
            }
        }
    }
    if n == 6 {
        for i in 0..2 {
            for j in 0..4 {
                b(t, 61 - i * 8 - j, 34 + i * 8 + j, 56 - i as i32 * 32 + (j as i32 >> 1) * 64, true);
            }
        }
    }
    for i in 0..2 {
        h(t, i, 3 - i, false, r);
    }
    if n >= 3 {
        b(t, 6, 5, 32, true);
    }
    if n >= 4 {
        for i in 0..2 {
            for j in 0..2 {
                h(t, 8 + 4 * i + j, 11 + 4 * i - j, i == 1, r);
            }
        }
    }
    if n >= 5 {
        for i in 0..4 {
            b(t, 29 - i, 18 + i, 48 + (i as i32 >> 1) * 64, true);
        }
    }
    if n == 6 {
        for i in 0..4 {
            for j in 0..4 {
                h(t, 32 + 8 * i + j, 39 + 8 * i - j, i & 1 == 1, r);
            }
        }
    }
    if n >= 3 {
        for i in 0..4 {
            h(t, i, 7 - i, false, r);
        }
    }
    if n >= 4 {
        for i in 0..2 {
            b(t, 13 - i, 10 + i, 32, true);
        }
    }
    if n >= 5 {
        for i in 0..2 {
            for j in 0..4 {
                h(t, 16 + i * 8 + j, 23 + i * 8 - j, i == 1, r);
            }
        }
    }
    if n == 6 {
        for i in 0..8 {
            b(t, 59 - i, 36 + i, if i < 4 { 48 } else { 112 }, true);
        }
    }
    if n >= 4 {
        for i in 0..8 {
            h(t, i, 15 - i, false, r);
        }
    }
    if n >= 5 {
        for i in 0..4 {
            b(t, 27 - i, 20 + i, 32, true);
        }
    }
    if n == 6 {
        for i in 0..8 {
            h(t, 32 + i, 47 - i, false, r);
            h(t, 48 + i, 63 - i, true, r);
        }
    }
    if n >= 5 {
        for i in 0..16 {
            h(t, i, 31 - i, false, r);
        }
    }
    if n == 6 {
        for i in 0..8 {
            b(t, 55 - i, 40 + i, 32, true);
        }
    }
    if n == 6 {
        for i in 0..32 {
            h(t, i, 63 - i, false, r);
        }
    }
}

fn adst_entree(t: &mut [i64], n: u32) {
    let n0 = 1usize << n;
    let copie: Vec<i64> = t[..n0].to_vec();
    for (i, v) in t[..n0].iter_mut().enumerate() {
        *v = copie[if i & 1 == 1 { i - 1 } else { n0 - i - 1 }];
    }
}

fn adst_sortie(t: &mut [i64], n: u32) {
    let n0 = 1usize << n;
    let copie: Vec<i64> = t[..n0].to_vec();
    for (i, v) in t[..n0].iter_mut().enumerate() {
        let a = (i >> 3) & 1;
        let b = ((i >> 2) & 1) ^ ((i >> 3) & 1);
        let c = ((i >> 1) & 1) ^ ((i >> 2) & 1);
        let d = (i & 1) ^ ((i >> 1) & 1);
        let idx = ((d << 3) | (c << 2) | (b << 1) | a) >> (4 - n);
        *v = if i & 1 == 1 { -copie[idx] } else { copie[idx] };
    }
}

fn adst4(t: &mut [i64]) {
    const S1: i64 = 1321;
    const S2: i64 = 2482;
    const S3: i64 = 3344;
    const S4: i64 = 3803;
    let mut s = [0i64; 7];
    s[0] = S1 * t[0];
    s[1] = S2 * t[0];
    s[2] = S3 * t[1];
    s[3] = S4 * t[2];
    s[4] = S1 * t[2];
    s[5] = S2 * t[3];
    s[6] = S4 * t[3];
    let a7 = t[0] - t[2];
    let b7 = a7 + t[3];
    s[0] += s[3];
    s[1] -= s[4];
    s[3] = s[2];
    s[2] = S3 * b7;
    s[0] += s[5];
    s[1] -= s[6];
    let x0 = s[0] + s[3];
    let x1 = s[1] + s[3];
    let x2 = s[2];
    let x3 = s[0] + s[1] - s[3];
    t[0] = round2(x0, 12);
    t[1] = round2(x1, 12);
    t[2] = round2(x2, 12);
    t[3] = round2(x3, 12);
}

fn adst8(t: &mut [i64], r: u32) {
    adst_entree(t, 3);
    for i in 0..4 {
        b(t, 2 * i, 2 * i + 1, 60 - 16 * i as i32, true);
    }
    for i in 0..4 {
        h(t, i, 4 + i, false, r);
    }
    for i in 0..2 {
        b(t, 4 + 3 * i, 5 + i, 48 - 32 * i as i32, true);
    }
    for i in 0..2 {
        for j in 0..2 {
            h(t, 4 * j + i, 2 + 4 * j + i, false, r);
        }
    }
    for i in 0..2 {
        b(t, 2 + 4 * i, 3 + 4 * i, 32, true);
    }
    adst_sortie(t, 3);
}

fn adst16(t: &mut [i64], r: u32) {
    adst_entree(t, 4);
    for i in 0..8 {
        b(t, 2 * i, 2 * i + 1, 62 - 8 * i as i32, true);
    }
    for i in 0..8 {
        h(t, i, 8 + i, false, r);
    }
    for i in 0..2 {
        b(t, 8 + 2 * i, 9 + 2 * i, 56 - 32 * i as i32, true);
        b(t, 13 + 2 * i, 12 + 2 * i, 8 + 32 * i as i32, true);
    }
    for i in 0..4 {
        for j in 0..2 {
            h(t, 8 * j + i, 4 + 8 * j + i, false, r);
        }
    }
    for i in 0..2 {
        for j in 0..2 {
            b(t, 4 + 8 * j + 3 * i, 5 + 8 * j + i, 48 - 32 * i as i32, true);
        }
    }
    for i in 0..2 {
        for j in 0..4 {
            h(t, 4 * j + i, 2 + 4 * j + i, false, r);
        }
    }
    for i in 0..4 {
        b(t, 2 + 4 * i, 3 + 4 * i, 32, true);
    }
    adst_sortie(t, 4);
}

fn identite(t: &mut [i64], n: u32) {
    for v in t[..1 << n].iter_mut() {
        *v = match n {
            2 => round2(*v * 5793, 12),
            3 => *v * 2,
            4 => round2(*v * 11586, 12),
            _ => *v * 4,
        };
    }
}

fn wht(t: &mut [i64], decalage: u32) {
    let mut a = t[0] >> decalage;
    let mut c = t[1] >> decalage;
    let mut d = t[2] >> decalage;
    let mut b = t[3] >> decalage;
    a += c;
    d -= b;
    let e = (a - d) >> 1;
    b = e - b;
    c = e - c;
    a -= b;
    d += c;
    t[0] = a;
    t[1] = b;
    t[2] = c;
    t[3] = d;
}

/// Sorte de transformée 1D : 0 DCT, 1 ADST, 2 identité ; (verticale, horizontale).
fn sortes(tt: u8) -> (u8, u8) {
    match tt {
        0 => (0, 0),
        1 => (1, 0),
        2 => (0, 1),
        3 | 6 | 7 | 8 => (1, 1),
        4 => (1, 0),
        5 => (0, 1),
        9 => (2, 2),
        10 => (0, 2),
        11 => (2, 0),
        12 | 14 => (1, 2),
        _ => (2, 1),
    }
}

fn transformee_1d(t: &mut [i64], sorte: u8, n: u32, r: u32) {
    match sorte {
        0 => dct(t, n, r),
        1 => match n {
            2 => adst4(t),
            3 => adst8(t, r),
            _ => adst16(t, r),
        },
        _ => identite(t, n),
    }
}

impl Decodeur {
    /// get_qindex( 0, segment_id ).
    fn qindex(&self) -> i32 {
        let f = &self.f;
        let seg = self.b.seg;
        if f.seg && f.seg_actif[seg][0] {
            let base = if f.dq { self.q_courant } else { f.q_base };
            (base + f.seg_val[seg][0]).clamp(0, 255)
        } else if f.dq {
            self.q_courant
        } else {
            f.q_base
        }
    }

    /// reconstruct.
    pub(super) fn reconstruire(&mut self, plan: usize, x0: usize, y0: usize, tx: usize, eob: usize) {
        let tt = self.type_plan;
        let decal_dq = match tx {
            3 | 9 | 10 | 17 | 18 => 1,
            4 | 11 | 12 => 2,
            _ => 0,
        };
        let (log2w, log2h) = (t::TX_WIDTH_LOG2[tx] as u32, t::TX_HEIGHT_LOG2[tx] as u32);
        let (w, h) = (1usize << log2w, 1usize << log2h);
        let (tw, th) = (w.min(32), h.min(32));
        let inv_haut = matches!(tt, 4 | 6 | 8 | 14);
        let inv_gauche = matches!(tt, 5 | 6 | 7 | 15);
        let bd = self.profondeur as u32;
        let q = self.qindex();
        let (ddc, dac) = match plan {
            0 => (self.f.dq_y_dc, 0),
            1 => (self.f.dq_u_dc, self.f.dq_u_ac),
            _ => (self.f.dq_v_dc, self.f.dq_v_ac),
        };
        let bi = ((bd - 8) >> 1) as usize;
        let q_dc = t::DC_QLOOKUP[bi][(q + ddc).clamp(0, 255) as usize] as i64;
        let q_ac = t::AC_QLOOKUP[bi][(q + dac).clamp(0, 255) as usize] as i64;
        let niveau = self.f.niveau_qm[plan][self.b.seg] as usize;
        let qm = self.f.qm && tt < IDTX && niveau < 15;
        let lim = 1i64 << (7 + bd);
        let mut dq = vec![0i64; tw * th];
        for i in 0..th {
            for j in 0..tw {
                let k = i * tw + j;
                let v = self.quant[k] as i64;
                if v == 0 {
                    continue;
                }
                let mut q = if k == 0 { q_dc } else { q_ac };
                if qm {
                    q = round2(q * t::QUANTIZER_MATRIX[niveau][(plan > 0) as usize][t::QM_OFFSET[tx] as usize + k] as i64, 5);
                }
                let p = v * q;
                let m = ((p.abs() & 0xFF_FFFF) >> decal_dq) * p.signum();
                dq[k] = m.clamp(-lim, lim - 1);
            }
        }
        let mut res = vec![0i64; w * h];
        if self.b.sans_perte {
            let mut tmp = [0i64; 16];
            for i in 0..4 {
                let mut l = [dq[i * 4], dq[i * 4 + 1], dq[i * 4 + 2], dq[i * 4 + 3]];
                wht(&mut l, 2);
                tmp[i * 4..i * 4 + 4].copy_from_slice(&l);
            }
            for j in 0..4 {
                let mut c = [tmp[j], tmp[4 + j], tmp[8 + j], tmp[12 + j]];
                wht(&mut c, 0);
                for i in 0..4 {
                    res[i * 4 + j] = c[i];
                }
            }
        } else if tt == DCT_DCT && eob == 1 {
            // Raccourci de libdav1d (`inv_txfm_add_c`, has_dconly).
            let mut v = dq[0];
            if log2w.abs_diff(log2h) == 1 {
                v = (v * 181 + 128) >> 8;
            }
            v = (v * 181 + 128) >> 8;
            v = round2(v, t::TRANSFORM_ROW_SHIFT[tx] as u32);
            v = (v * 181 + 128 + 2048) >> 12;
            res.fill(v);
        } else {
            let (sv, sh) = sortes(tt);
            let r_lig = bd + 8;
            let r_col = (bd + 6).max(16);
            let decal_lig = t::TRANSFORM_ROW_SHIFT[tx] as u32;
            let (cmin, cmax) = (-(1i64 << (r_col - 1)), (1i64 << (r_col - 1)) - 1);
            let mut tl = [0i64; 64];
            for i in 0..th {
                tl[..w].fill(0);
                tl[..tw].copy_from_slice(&dq[i * tw..(i + 1) * tw]);
                if tl[..tw].iter().all(|&v| v == 0) {
                    continue;
                }
                if log2w.abs_diff(log2h) == 1 {
                    for v in tl[..tw].iter_mut() {
                        *v = round2(*v * 2896, 12);
                    }
                }
                transformee_1d(&mut tl, sh, log2w, r_lig);
                for j in 0..w {
                    res[i * w + j] = round2(tl[j], decal_lig).clamp(cmin, cmax);
                }
            }
            for j in 0..w {
                for i in 0..h {
                    tl[i] = res[i * w + j];
                }
                transformee_1d(&mut tl, sv, log2h, r_col);
                for i in 0..h {
                    res[i * w + j] = round2(tl[i], 4);
                }
            }
        }
        let pas = self.pas[plan];
        let max = self.max as i64;
        let p = &mut self.plans[plan];
        for i in 0..h {
            let yy = if inv_haut { h - 1 - i } else { i };
            for j in 0..w {
                let xx = if inv_gauche { w - 1 - j } else { j };
                let o = (y0 + yy) * pas + x0 + xx;
                p[o] = (p[o] as i64 + res[i * w + j]).clamp(0, max) as u16;
            }
        }
    }
}

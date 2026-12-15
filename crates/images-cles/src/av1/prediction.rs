//! AV1 : prédiction intra (section 7.11.2), palette (7.11.4) et chrominance
//! prédite par la luminance (7.11.5).

use super::tuile::{Decodeur, DC, D67, LISSE, LISSE_H, LISSE_V, V_PRED};
use crate::tables_av1 as t;

/// Décalage des bords dans leurs tableaux : les indices −2 et au-delà restent valides.
const O: isize = 32;
const N_BORD: usize = 2 * 128 + 2 * O as usize;

fn round2(x: i32, n: u32) -> i32 {
    if n == 0 {
        x
    } else {
        (x + (1 << (n - 1))) >> n
    }
}

fn round2_signe(x: i32, n: u32) -> i32 {
    if x >= 0 {
        round2(x, n)
    } else {
        -round2(-x, n)
    }
}

/// Bord (AboveRow ou LeftCol) indexé à partir de −O.
struct Bord([i32; N_BORD]);

impl Bord {
    fn get(&self, i: isize) -> i32 {
        self.0[(i + O).clamp(0, N_BORD as isize - 1) as usize]
    }
    fn set(&mut self, i: isize, v: i32) {
        if let Some(c) = self.0.get_mut((i + O) as usize) {
            *c = v;
        }
    }
}

/// Force du filtre des bords (section 7.11.2.9).
fn force_filtre(w: usize, h: usize, type_filtre: bool, delta: i32) -> usize {
    let d = delta.abs();
    let wh = w + h;
    if !type_filtre {
        if wh <= 8 {
            (d >= 56) as usize
        } else if wh <= 16 {
            (d >= 40) as usize
        } else if wh <= 24 {
            if d >= 32 {
                3
            } else if d >= 16 {
                2
            } else {
                (d >= 8) as usize
            }
        } else if wh <= 32 {
            if d >= 32 {
                3
            } else if d >= 4 {
                2
            } else {
                1
            }
        } else {
            3
        }
    } else if wh <= 8 {
        if d >= 64 {
            2
        } else {
            (d >= 40) as usize
        }
    } else if wh <= 16 {
        if d >= 48 {
            2
        } else {
            (d >= 20) as usize
        }
    } else if wh <= 24 {
        if d >= 4 {
            3
        } else {
            0
        }
    } else {
        3
    }
}

/// Suréchantillonnage du bord ? (section 7.11.2.10).
fn surechantillonner(w: usize, h: usize, type_filtre: bool, delta: i32) -> bool {
    let d = delta.abs();
    if d <= 0 || d >= 40 {
        false
    } else if !type_filtre {
        w + h <= 16
    } else {
        w + h <= 8
    }
}

/// Filtre du bord (section 7.11.2.12) : `n` échantillons à partir de −1.
fn filtrer_bord(b: &mut Bord, n: usize, force: usize) {
    if force == 0 {
        return;
    }
    let bord: Vec<i32> = (0..n).map(|i| b.get(i as isize - 1)).collect();
    for i in 1..n {
        let mut s = 0;
        for j in 0..5 {
            let k = (i as isize - 2 + j as isize).clamp(0, n as isize - 1) as usize;
            s += t::INTRA_EDGE_KERNEL[force - 1][j] as i32 * bord[k];
        }
        b.set(i as isize - 1, (s + 8) >> 4);
    }
}

/// Suréchantillonnage du bord (section 7.11.2.11).
fn surechantillon(b: &mut Bord, n: usize, max: i32) {
    let mut dup = vec![0i32; n + 3];
    dup[0] = b.get(-1);
    for i in -1..n as isize {
        dup[(i + 2) as usize] = b.get(i);
    }
    dup[n + 2] = b.get(n as isize - 1);
    b.set(-2, dup[0]);
    for i in 0..n {
        let s = -dup[i] + 9 * dup[i + 1] + 9 * dup[i + 2] - dup[i + 3];
        let s = round2(s, 4).clamp(0, max);
        b.set(2 * i as isize - 1, s);
        b.set(2 * i as isize, dup[i + 2]);
    }
}

fn poids_lisses(log2: u32) -> &'static [u8] {
    match log2 {
        2 => &t::SM_WEIGHTS_TX_4X4,
        3 => &t::SM_WEIGHTS_TX_8X8,
        4 => &t::SM_WEIGHTS_TX_16X16,
        5 => &t::SM_WEIGHTS_TX_32X32,
        _ => &t::SM_WEIGHTS_TX_64X64,
    }
}

impl Decodeur {
    fn lisse(&self, r: usize, c: usize, plan: usize) -> bool {
        let i = r * self.mi_pas + c;
        let mode = if plan == 0 { self.modes_y[i] } else { self.modes_uv[i] };
        (LISSE..=LISSE_H).contains(&mode)
    }

    /// get_filter_type.
    fn type_filtre(&self, plan: usize) -> bool {
        let b = &self.b;
        let mut haut = false;
        let mut gauche = false;
        if if plan == 0 { b.dispo_h } else { b.dispo_h_c } {
            let (mut r, mut c) = (b.r - 1, b.c);
            if plan > 0 {
                if self.ss_x == 1 && b.c & 1 == 0 {
                    c += 1;
                }
                if self.ss_y == 1 && b.r & 1 == 1 {
                    r -= 1;
                }
            }
            haut = self.lisse(r, c, plan);
        }
        if if plan == 0 { b.dispo_g } else { b.dispo_g_c } {
            let (mut r, mut c) = (b.r, b.c - 1);
            if plan > 0 {
                if self.ss_x == 1 && b.c & 1 == 1 {
                    c -= 1;
                }
                if self.ss_y == 1 && b.r & 1 == 0 {
                    r += 1;
                }
            }
            gauche = self.lisse(r, c, plan);
        }
        haut || gauche
    }

    /// predict_intra.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn predire_intra(&mut self, plan: usize, x: usize, y: usize, gauche: bool, haut: bool, haut_droite: bool, bas_gauche: bool, mode: u8, log2w: u32, log2h: u32) {
        let (w, h) = (1usize << log2w, 1usize << log2h);
        let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
        let max_x = ((self.mi_cols * 4) >> sx) - 1;
        let max_y = ((self.mi_rows * 4) >> sy) - 1;
        let pas = self.pas[plan];
        let bd = self.profondeur as u32;
        let max = self.max;
        let mut dessus = Bord([0; N_BORD]);
        let mut cote = Bord([0; N_BORD]);
        {
            let p = &self.plans[plan];
            let px = |yy: usize, xx: usize| p[yy * pas + xx] as i32;
            let n = (w + h) as isize;
            if !haut && gauche {
                let v = px(y, x - 1);
                (0..n).for_each(|i| dessus.set(i, v));
            } else if !haut && !gauche {
                (0..n).for_each(|i| dessus.set(i, (1 << (bd - 1)) - 1));
            } else {
                let limite = max_x.min(x + if haut_droite { 2 * w } else { w } - 1);
                (0..n).for_each(|i| dessus.set(i, px(y - 1, limite.min(x + i as usize))));
            }
            if !gauche && haut {
                let v = px(y - 1, x);
                (0..n).for_each(|i| cote.set(i, v));
            } else if !gauche && !haut {
                (0..n).for_each(|i| cote.set(i, (1 << (bd - 1)) + 1));
            } else {
                let limite = max_y.min(y + if bas_gauche { 2 * h } else { h } - 1);
                (0..n).for_each(|i| cote.set(i, px(limite.min(y + i as usize), x - 1)));
            }
            let coin = if haut && gauche {
                px(y - 1, x - 1)
            } else if haut {
                px(y - 1, x)
            } else if gauche {
                px(y, x - 1)
            } else {
                1 << (bd - 1)
            };
            dessus.set(-1, coin);
            cote.set(-1, coin);
        }
        let mut pred = vec![0i32; w * h];
        if plan == 0 && self.b.filtre.is_some() {
            let m = self.b.filtre.unwrap_or(0) as usize;
            for i2 in 0..h >> 1 {
                for j4 in 0..w >> 2 {
                    let mut p = [0i32; 7];
                    for (i, v) in p.iter_mut().enumerate() {
                        *v = if i < 5 {
                            if i2 == 0 {
                                dessus.get(((j4 << 2) + i) as isize - 1)
                            } else if j4 == 0 && i == 0 {
                                cote.get(((i2 << 1) - 1) as isize)
                            } else {
                                pred[((i2 << 1) - 1) * w + (j4 << 2) + i - 1]
                            }
                        } else if j4 == 0 {
                            cote.get(((i2 << 1) + i - 5) as isize)
                        } else {
                            pred[((i2 << 1) + i - 5) * w + (j4 << 2) - 1]
                        };
                    }
                    for i1 in 0..2 {
                        for j1 in 0..4 {
                            let taps = &t::INTRA_FILTER_TAPS[m][(i1 << 2) + j1];
                            let pr: i32 = (0..7).map(|i| taps[i] as i32 * p[i]).sum();
                            pred[((i2 << 1) + i1) * w + (j4 << 2) + j1] = round2_signe(pr, 4).clamp(0, max);
                        }
                    }
                }
            }
        } else if (V_PRED..=D67).contains(&mode) {
            let delta = if plan == 0 { self.b.angle_y } else { self.b.angle_uv };
            let angle = t::MODE_TO_ANGLE[mode as usize] as i32 + delta * 3;
            let (mut up_d, mut up_c) = (0u32, 0u32);
            if self.filtre_bord {
                let type_filtre = self.type_filtre(plan);
                if angle != 90 && angle != 180 {
                    if angle > 90 && angle < 180 && w + h >= 24 {
                        let v = round2(cote.get(0) * 5 + dessus.get(-1) * 6 + dessus.get(0) * 5, 4);
                        dessus.set(-1, v);
                        cote.set(-1, v);
                    }
                    if haut {
                        let force = force_filtre(w, h, type_filtre, angle - 90);
                        let n = w.min(max_x - x + 1) + if angle < 90 { h } else { 0 } + 1;
                        filtrer_bord(&mut dessus, n, force);
                    }
                    if gauche {
                        let force = force_filtre(w, h, type_filtre, angle - 180);
                        let n = h.min(max_y - y + 1) + if angle > 180 { w } else { 0 } + 1;
                        filtrer_bord(&mut cote, n, force);
                    }
                }
                if surechantillonner(w, h, type_filtre, angle - 90) {
                    up_d = 1;
                    surechantillon(&mut dessus, w + if angle < 90 { h } else { 0 }, max);
                }
                if surechantillonner(w, h, type_filtre, angle - 180) {
                    up_c = 1;
                    surechantillon(&mut cote, h + if angle > 180 { w } else { 0 }, max);
                }
            }
            let derivee = |a: i32| t::DR_INTRA_DERIVATIVE[a.clamp(0, 89) as usize] as i32;
            let interp = |b: &Bord, base: isize, decal: i32| round2(b.get(base) * (32 - decal) + b.get(base + 1) * decal, 5);
            if angle < 90 {
                let dx = derivee(angle);
                let max_base = ((w + h - 1) as isize) << up_d;
                for i in 0..h {
                    let idx = (i as i32 + 1) * dx;
                    for j in 0..w {
                        let base = ((idx >> (6 - up_d)) as isize) + ((j as isize) << up_d);
                        let decal = ((idx << up_d) >> 1) & 0x1F;
                        pred[i * w + j] = if base < max_base { interp(&dessus, base, decal) } else { dessus.get(max_base) };
                    }
                }
            } else if angle > 90 && angle < 180 {
                let dx = derivee(180 - angle);
                let dy = derivee(angle - 90);
                for i in 0..h {
                    for j in 0..w {
                        let idx = ((j as i32) << 6) - (i as i32 + 1) * dx;
                        let base = (idx >> (6 - up_d)) as isize;
                        pred[i * w + j] = if base >= -(1 << up_d) {
                            interp(&dessus, base, ((idx << up_d) >> 1) & 0x1F)
                        } else {
                            let idx = ((i as i32) << 6) - (j as i32 + 1) * dy;
                            let base = (idx >> (6 - up_c)) as isize;
                            interp(&cote, base, ((idx << up_c) >> 1) & 0x1F)
                        };
                    }
                }
            } else if angle > 180 {
                let dy = derivee(270 - angle);
                for j in 0..w {
                    let idx = (j as i32 + 1) * dy;
                    for i in 0..h {
                        let base = ((idx >> (6 - up_c)) as isize) + ((i as isize) << up_c);
                        pred[i * w + j] = interp(&cote, base, ((idx << up_c) >> 1) & 0x1F);
                    }
                }
            } else if angle == 90 {
                for i in 0..h {
                    for j in 0..w {
                        pred[i * w + j] = dessus.get(j as isize);
                    }
                }
            } else {
                for i in 0..h {
                    let v = cote.get(i as isize);
                    pred[i * w..(i + 1) * w].fill(v);
                }
            }
        } else if mode == LISSE {
            let (px, py) = (poids_lisses(log2w), poids_lisses(log2h));
            let (bas, droite) = (cote.get(h as isize - 1), dessus.get(w as isize - 1));
            for i in 0..h {
                for j in 0..w {
                    let s = py[i] as i32 * dessus.get(j as isize) + (256 - py[i] as i32) * bas + px[j] as i32 * cote.get(i as isize) + (256 - px[j] as i32) * droite;
                    pred[i * w + j] = round2(s, 9);
                }
            }
        } else if mode == LISSE_V {
            let py = poids_lisses(log2h);
            let bas = cote.get(h as isize - 1);
            for i in 0..h {
                for j in 0..w {
                    pred[i * w + j] = round2(py[i] as i32 * dessus.get(j as isize) + (256 - py[i] as i32) * bas, 8);
                }
            }
        } else if mode == LISSE_H {
            let px = poids_lisses(log2w);
            let droite = dessus.get(w as isize - 1);
            for i in 0..h {
                for j in 0..w {
                    pred[i * w + j] = round2(px[j] as i32 * cote.get(i as isize) + (256 - px[j] as i32) * droite, 8);
                }
            }
        } else if mode == DC {
            let v = if haut && gauche {
                let s: i32 = (0..h).map(|k| cote.get(k as isize)).sum::<i32>() + (0..w).map(|k| dessus.get(k as isize)).sum::<i32>();
                (s + ((w + h) >> 1) as i32) / (w + h) as i32
            } else if gauche {
                let s: i32 = (0..h).map(|k| cote.get(k as isize)).sum();
                ((s + (h >> 1) as i32) >> log2h).clamp(0, max)
            } else if haut {
                let s: i32 = (0..w).map(|k| dessus.get(k as isize)).sum();
                ((s + (w >> 1) as i32) >> log2w).clamp(0, max)
            } else {
                1 << (bd - 1)
            };
            pred.fill(v);
        } else {
            // PAETH_PRED
            let coin = dessus.get(-1);
            for i in 0..h {
                let g = cote.get(i as isize);
                for j in 0..w {
                    let a = dessus.get(j as isize);
                    let base = a + g - coin;
                    let (pg, ph, pc) = ((base - g).abs(), (base - a).abs(), (base - coin).abs());
                    pred[i * w + j] = if pg <= ph && pg <= pc {
                        g
                    } else if ph <= pc {
                        a
                    } else {
                        coin
                    };
                }
            }
        }
        let p = &mut self.plans[plan];
        for i in 0..h {
            let o = (y + i) * pas + x;
            for (d, &v) in p[o..o + w].iter_mut().zip(&pred[i * w..(i + 1) * w]) {
                *d = v as u16;
            }
        }
    }

    /// predict_palette.
    pub(super) fn predire_palette(&mut self, plan: usize, x0: usize, y0: usize, x: usize, y: usize, tx: usize) {
        let (w, h) = (t::TX_WIDTH[tx] as usize, t::TX_HEIGHT[tx] as usize);
        let couleurs = self.b.couleurs[plan];
        let carte = &self.carte[(plan > 0) as usize];
        let pas = self.pas[plan];
        let p = &mut self.plans[plan];
        for i in 0..h {
            for j in 0..w {
                p[(y0 + i) * pas + x0 + j] = couleurs[carte[(y * 4 + i) * 64 + x * 4 + j] as usize & 7];
            }
        }
    }

    /// predict_chroma_from_luma.
    pub(super) fn cfl(&mut self, plan: usize, x0: usize, y0: usize, tx: usize) {
        let (w, h) = (t::TX_WIDTH[tx] as usize, t::TX_HEIGHT[tx] as usize);
        let (sx, sy) = (self.ss_x, self.ss_y);
        let alpha = self.b.cfl[plan - 1];
        let (max_w, max_h) = self.max_luma;
        let pas_l = self.pas[0];
        let mut l = vec![0i32; w * h];
        let mut somme = 0i32;
        {
            let luma = &self.plans[0];
            for i in 0..h {
                let ly = ((y0 + i) << sy).min(max_h.saturating_sub(1 << sy));
                for j in 0..w {
                    let lx = ((x0 + j) << sx).min(max_w.saturating_sub(1 << sx));
                    let mut s = 0i32;
                    for dy in 0..=sy {
                        for dx in 0..=sx {
                            s += luma[(ly + dy) * pas_l + lx + dx] as i32;
                        }
                    }
                    let v = s << (3 - sx - sy);
                    l[i * w + j] = v;
                    somme += v;
                }
            }
        }
        let moy = round2(somme, t::TX_WIDTH_LOG2[tx] as u32 + t::TX_HEIGHT_LOG2[tx] as u32);
        let pas = self.pas[plan];
        let max = self.max;
        let p = &mut self.plans[plan];
        for i in 0..h {
            for j in 0..w {
                let o = (y0 + i) * pas + x0 + j;
                let v = p[o] as i32 + round2_signe(alpha * (l[i * w + j] - moy), 6);
                p[o] = v.clamp(0, max) as u16;
            }
        }
    }
}

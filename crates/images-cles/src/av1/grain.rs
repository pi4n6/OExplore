//! AV1 : synthèse du grain de film (section 7.18.3), appliquée par
//! ffmpeg (libdav1d) aux images rendues.

use super::entete::Grain;
use super::filtres::Image;
use crate::tables_av1 as t;

struct Aleas(u32);

impl Aleas {
    /// get_random_number.
    fn tirer(&mut self, bits: u32) -> u32 {
        let r = self.0;
        let bit = (r ^ (r >> 1) ^ (r >> 3) ^ (r >> 12)) & 1;
        let r = (r >> 1) | (bit << 15);
        self.0 = r;
        (r >> (16 - bits)) & ((1 << bits) - 1)
    }
}

fn round2(x: i32, n: u32) -> i32 {
    if n == 0 {
        x
    } else {
        (x + (1 << (n - 1))) >> n
    }
}

/// Table d'échelle (scaling lookup initialization) d'un plan.
fn table(points: &[(u8, u8)]) -> [i32; 256] {
    let mut lut = [0i32; 256];
    let Some(&(x0, y0)) = points.first() else { return lut };
    for v in lut.iter_mut().take(x0 as usize) {
        *v = y0 as i32;
    }
    for p in points.windows(2) {
        let (dy, dx) = (p[1].1 as i32 - p[0].1 as i32, p[1].0 as i32 - p[0].0 as i32);
        if dx <= 0 {
            continue;
        }
        let delta = dy * ((65536 + (dx >> 1)) / dx);
        for x in 0..dx {
            lut[(p[0].0 as i32 + x) as usize] = p[0].1 as i32 + ((x * delta + 32768) >> 16);
        }
    }
    let (xn, yn) = points[points.len() - 1];
    for v in lut.iter_mut().skip(xn as usize) {
        *v = yn as i32;
    }
    lut
}

fn echelle(lut: &[i32; 256], index: i32, bd: u32) -> i32 {
    let s = bd - 8;
    let x = (index >> s) as usize;
    let reste = index - ((x as i32) << s);
    if bd == 8 || x >= 255 {
        lut[x.min(255)]
    } else {
        let (debut, fin) = (lut[x], lut[x + 1]);
        debut + round2((fin - debut) * reste, s)
    }
}

/// Points croissants exigés par la spécification ; libdav1d refuse
/// l'image sinon (`parse_frame_hdr`).
pub(super) fn valide(g: &Grain) -> bool {
    [&g.points_y, &g.points_cb, &g.points_cr].iter().all(|p| p.windows(2).all(|w| w[1].0 > w[0].0))
}

/// Ajoute le grain aux plans `img` (w × h en luminance).
#[allow(clippy::too_many_arguments)]
pub(super) fn appliquer(g: &Grain, img: &mut Image, w: usize, h: usize, ss_x: usize, ss_y: usize, bd: u32, mono: bool, identite: bool) {
    let centre = 128i32 << (bd - 8);
    let (gmin, gmax) = (-centre, (256 << (bd - 8)) - 1 - centre);
    let mut alea = Aleas(g.graine as u32);
    // Grain de luminance.
    let decal = 12 - bd + g.decalage_echelle;
    let mut luma = vec![[0i32; 82]; 73];
    for ligne in luma.iter_mut() {
        for v in ligne.iter_mut() {
            let x = if g.points_y.is_empty() { 0 } else { t::GAUSSIAN_SEQUENCE[alea.tirer(11) as usize] as i32 };
            *v = round2(x, decal);
        }
    }
    let lag = g.decalage_ar as isize;
    let dar = g.decalage_coef_ar;
    for y in 3..73 {
        for x in 3..82 - 3 {
            let mut s = 0;
            let mut pos = 0;
            'l: for dr in -lag..=0 {
                for dc in -lag..=lag {
                    if dr == 0 && dc == 0 {
                        break 'l;
                    }
                    s += luma[(y as isize + dr) as usize][(x as isize + dc) as usize] * g.ar_y[pos];
                    pos += 1;
                }
            }
            luma[y][x] = (luma[y][x] + round2(s, dar)).clamp(gmin, gmax);
        }
    }
    // Grain de chrominance.
    let (cw, ch) = (if ss_x == 1 { 44 } else { 82 }, if ss_y == 1 { 38 } else { 73 });
    let mut cb = vec![[0i32; 82]; 73];
    let mut cr = vec![[0i32; 82]; 73];
    if !mono {
        for (k, plan) in [&mut cb, &mut cr].into_iter().enumerate() {
            alea.0 = g.graine as u32 ^ if k == 0 { 0xb524 } else { 0x49d8 };
            let actif = g.chroma_de_luma || !(if k == 0 { &g.points_cb } else { &g.points_cr }).is_empty();
            for ligne in plan.iter_mut().take(ch) {
                for v in ligne.iter_mut().take(cw) {
                    let x = if actif { t::GAUSSIAN_SEQUENCE[alea.tirer(11) as usize] as i32 } else { 0 };
                    *v = round2(x, decal);
                }
            }
        }
        for y in 3..ch {
            for x in 3..cw - 3 {
                let (mut s0, mut s1) = (0, 0);
                let mut pos = 0;
                'c: for dr in -lag..=0 {
                    for dc in -lag..=lag {
                        let (c0, c1) = (g.ar_cb[pos], g.ar_cr[pos]);
                        if dr == 0 && dc == 0 {
                            if !g.points_y.is_empty() {
                                let (lx, ly) = (((x - 3) << ss_x) + 3, ((y - 3) << ss_y) + 3);
                                let mut l = 0;
                                for i in 0..=ss_y {
                                    for j in 0..=ss_x {
                                        l += luma[ly + i][lx + j];
                                    }
                                }
                                let l = round2(l, (ss_x + ss_y) as u32);
                                s0 += l * c0;
                                s1 += l * c1;
                            }
                            break 'c;
                        }
                        let (yy, xx) = ((y as isize + dr) as usize, (x as isize + dc) as usize);
                        s0 += cb[yy][xx] * c0;
                        s1 += cr[yy][xx] * c1;
                        pos += 1;
                    }
                }
                cb[y][x] = (cb[y][x] + round2(s0, dar)).clamp(gmin, gmax);
                cr[y][x] = (cr[y][x] + round2(s1, dar)).clamp(gmin, gmax);
            }
        }
    }
    let luts = [table(&g.points_y), table(if g.chroma_de_luma { &g.points_y } else { &g.points_cb }), table(if g.chroma_de_luma { &g.points_y } else { &g.points_cr })];
    // Bandes de bruit.
    let n_plans = if mono { 1 } else { 3 };
    let bandes = h.div_ceil(2).div_ceil(16);
    let largeurs = [w + 34, ((w + ss_x) >> ss_x) + 34, ((w + ss_x) >> ss_x) + 34];
    let mut bruit: Vec<[Vec<i32>; 3]> = Vec::with_capacity(bandes);
    for n in 0..bandes {
        alea.0 = g.graine as u32 ^ ((((n * 37 + 178) & 255) << 8) as u32) ^ ((n * 173 + 105) & 255) as u32;
        let mut b: [Vec<i32>; 3] = std::array::from_fn(|p| if p < n_plans { vec![0; 34 * largeurs[p]] } else { Vec::new() });
        for x in (0..w.div_ceil(2)).step_by(16) {
            let r = alea.tirer(8) as usize;
            let (ox, oy) = (r >> 4, r & 15);
            for (p, bp) in b.iter_mut().enumerate().take(n_plans) {
                let (psx, psy) = if p > 0 { (ss_x, ss_y) } else { (0, 0) };
                let px = if psx == 1 { 6 + ox } else { 9 + ox * 2 };
                let py = if psy == 1 { 6 + oy } else { 9 + oy * 2 };
                let source = match p {
                    0 => &luma,
                    1 => &cb,
                    _ => &cr,
                };
                let lg = largeurs[p];
                for i in 0..34 >> psy {
                    for j in 0..34 >> psx {
                        let mut v = source[py + i][px + j];
                        let k = if psx == 0 { x * 2 + j } else { x + j };
                        if psx == 0 {
                            if j < 2 && g.chevauchement && x > 0 {
                                let ancien = bp[i * lg + k];
                                v = if j == 0 { ancien * 27 + v * 17 } else { ancien * 17 + v * 27 };
                                v = round2(v, 5).clamp(gmin, gmax);
                            }
                        } else if j == 0 && g.chevauchement && x > 0 {
                            let ancien = bp[i * lg + k];
                            v = round2(ancien * 23 + v * 22, 5).clamp(gmin, gmax);
                        }
                        bp[i * lg + k] = v;
                    }
                }
            }
        }
        bruit.push(b);
    }
    // Image de bruit, puis mélange.
    let image_bruit = |p: usize, y: usize, x: usize| -> i32 {
        let psy = if p > 0 { ss_y } else { 0 };
        let n = y >> (5 - psy);
        let i = y - (n << (5 - psy));
        let lg = largeurs[p];
        let mut v = bruit[n][p][i * lg + x];
        if psy == 0 {
            if i < 2 && n > 0 && g.chevauchement {
                let ancien = bruit[n - 1][p][(i + 32) * lg + x];
                v = if i == 0 { ancien * 27 + v * 17 } else { ancien * 17 + v * 27 };
                v = round2(v, 5).clamp(gmin, gmax);
            }
        } else if i < 1 && n > 0 && g.chevauchement {
            let ancien = bruit[n - 1][p][(i + 16) * lg + x];
            v = round2(ancien * 23 + v * 22, 5).clamp(gmin, gmax);
        }
        v
    };
    let (vmin, max_luma, max_chroma) = if g.restreint {
        let max_l = 235 << (bd - 8);
        (16 << (bd - 8), max_l, if identite { max_l } else { 240 << (bd - 8) })
    } else {
        let m = (256 << (bd - 8)) - 1;
        (0, m, m)
    };
    let max_px = (1i32 << bd) - 1;
    let decal_echelle = g.echelle;
    if !mono {
        let (wc, hc) = ((w + ss_x) >> ss_x, (h + ss_y) >> ss_y);
        let pas_y = img.pas[0];
        for y in 0..hc {
            for x in 0..wc {
                let (lx, ly) = (x << ss_x, y << ss_y);
                let suivant = (lx + 1).min(w - 1);
                let moy = if ss_x == 1 {
                    round2(img.plans[0][ly * pas_y + lx] as i32 + img.plans[0][ly * pas_y + suivant] as i32, 1)
                } else {
                    img.plans[0][ly * pas_y + lx] as i32
                };
                for (k, points, (mult, mult_luma, decalage)) in [(1usize, &g.points_cb, g.cb), (2, &g.points_cr, g.cr)] {
                    if points.is_empty() && !g.chroma_de_luma {
                        continue;
                    }
                    let o = y * img.pas[k] + x;
                    let orig = img.plans[k][o] as i32;
                    let fusion = if g.chroma_de_luma {
                        moy
                    } else {
                        let combine = moy * (mult_luma - 128) + orig * (mult - 128);
                        ((combine >> 6) + ((decalage - 256) << (bd - 8))).clamp(0, max_px)
                    };
                    let b = round2(echelle(&luts[k], fusion, bd) * image_bruit(k, y, x), decal_echelle);
                    img.plans[k][o] = (orig + b).clamp(vmin, max_chroma) as u16;
                }
            }
        }
    }
    if !g.points_y.is_empty() {
        for y in 0..h {
            for x in 0..w {
                let o = y * img.pas[0] + x;
                let orig = img.plans[0][o] as i32;
                let b = round2(echelle(&luts[0], orig, bd) * image_bruit(0, y, x), decal_echelle);
                img.plans[0][o] = (orig + b).clamp(vmin, max_luma) as u16;
            }
        }
    }
}

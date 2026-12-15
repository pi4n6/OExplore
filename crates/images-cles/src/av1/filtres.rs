//! AV1 : CDEF (section 7.15), suréchantillonnage horizontal (superres,
//! 7.16) et restauration (7.17).

use super::entete::{RESTAURATION_SGR, RESTAURATION_WIENER};
use super::tuile::Decodeur;
use crate::tables_av1 as t;

/// Plans d'une image : échantillons et pas de chaque plan.
pub(super) struct Image {
    pub plans: [Vec<u16>; 3],
    pub pas: [usize; 3],
}

fn floor_log2(x: u32) -> i32 {
    31 - x.leading_zeros() as i32
}

fn contraindre(diff: i32, seuil: i32, amorti: i32) -> i32 {
    if seuil == 0 {
        return 0;
    }
    let adj = (amorti - floor_log2(seuil as u32)).max(0);
    let v = (seuil - (diff.abs() >> adj)).clamp(0, diff.abs());
    if diff < 0 {
        -v
    } else {
        v
    }
}

impl Decodeur {
    /// Direction et variance d'un bloc 8×8 de luminance (section 7.15.2).
    fn direction(&self, src: &[u16], r: usize, c: usize) -> (usize, u32) {
        let pas = self.pas[0];
        let (x0, y0) = (c * 4, r * 4);
        let mut partiel = [[0i32; 15]; 8];
        let decal = self.profondeur as u32 - 8;
        for i in 0..8 {
            for j in 0..8 {
                let x = (src[(y0 + i) * pas + x0 + j] as i32 >> decal) - 128;
                partiel[0][i + j] += x;
                partiel[1][i + j / 2] += x;
                partiel[2][i] += x;
                partiel[3][3 + i - j / 2] += x;
                partiel[4][7 + i - j] += x;
                partiel[5][3 - i / 2 + j] += x;
                partiel[6][j] += x;
                partiel[7][i / 2 + j] += x;
            }
        }
        let d = &t::DIV_TABLE;
        let mut cout = [0i64; 8];
        for (&a, &b) in partiel[2][..8].iter().zip(&partiel[6][..8]) {
            cout[2] += (a * a) as i64;
            cout[6] += (b * b) as i64;
        }
        cout[2] *= d[8] as i64;
        cout[6] *= d[8] as i64;
        for i in 0..7 {
            cout[0] += ((partiel[0][i] * partiel[0][i] + partiel[0][14 - i] * partiel[0][14 - i]) as i64) * d[i + 1] as i64;
            cout[4] += ((partiel[4][i] * partiel[4][i] + partiel[4][14 - i] * partiel[4][14 - i]) as i64) * d[i + 1] as i64;
        }
        cout[0] += (partiel[0][7] * partiel[0][7]) as i64 * d[8] as i64;
        cout[4] += (partiel[4][7] * partiel[4][7]) as i64 * d[8] as i64;
        for i in (1..8).step_by(2) {
            for j in 0..5 {
                cout[i] += (partiel[i][3 + j] * partiel[i][3 + j]) as i64;
            }
            cout[i] *= d[8] as i64;
            for j in 0..3 {
                cout[i] += ((partiel[i][j] * partiel[i][j] + partiel[i][10 - j] * partiel[i][10 - j]) as i64) * d[2 * j + 2] as i64;
            }
        }
        let mut meilleur = 0i64;
        let mut dir = 0;
        for (i, &c) in cout.iter().enumerate() {
            if c > meilleur {
                meilleur = c;
                dir = i;
            }
        }
        (dir, ((meilleur - cout[(dir + 4) & 7]) >> 10) as u32)
    }

    /// CDEF de toute l'image (section 7.15) : `self.plans` devient CdefFrame ;
    /// rend CurrFrame (avant CDEF) s'il diffère.
    pub(super) fn cdef(&mut self) -> Option<[Vec<u16>; 3]> {
        if self.cdef_idx.iter().all(|&v| v < 0) {
            return None;
        }
        let src = self.plans.clone();
        let cs = self.profondeur as i32 - 8;
        let amorti = self.f.cdef_amorti as i32;
        for r in (0..self.mi_rows).step_by(2) {
            for c in (0..self.mi_cols).step_by(2) {
                let idx = self.cdef_idx[(r >> 4) * self.cdef_pas + (c >> 4)];
                if idx < 0 {
                    continue;
                }
                let idx = idx as usize;
                let p = self.mi_pas;
                let i = r * p + c;
                if self.sauts[i] != 0 && self.sauts[i + p] != 0 && self.sauts[i + 1] != 0 && self.sauts[i + p + 1] != 0 {
                    continue;
                }
                let (ydir, var) = self.direction(&src[0], r, c);
                let (yp, ys) = self.f.cdef_y[idx];
                let pri = (yp as i32) << cs;
                let sec = (ys as i32) << cs;
                let dir = if pri == 0 { 0 } else { ydir };
                let var_str = if var >> 6 != 0 { floor_log2(var >> 6).min(12) } else { 0 };
                let pri = if var != 0 { (pri * (4 + var_str) + 8) >> 4 } else { 0 };
                self.filtre_cdef(&src[0], 0, r, c, pri, sec, amorti + cs, dir);
                if self.n_plans > 1 {
                    let (up, us) = self.f.cdef_uv[idx];
                    let pri = (up as i32) << cs;
                    let sec = (us as i32) << cs;
                    let dir = if pri == 0 { 0 } else { t::CDEF_UV_DIR[self.ss_x][self.ss_y][ydir] as usize };
                    for (plan, s) in src.iter().enumerate().skip(1) {
                        self.filtre_cdef(s, plan, r, c, pri, sec, amorti + cs - 1, dir);
                    }
                }
            }
        }
        Some(src)
    }

    /// CDEF filter process (section 7.15.3).
    #[allow(clippy::too_many_arguments)]
    fn filtre_cdef(&mut self, src: &[u16], plan: usize, r: usize, c: usize, pri: i32, sec: i32, amorti: i32, dir: usize) {
        if pri == 0 && sec == 0 {
            return;
        }
        let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
        let (x0, y0) = ((c * 4) >> sx, (r * 4) >> sy);
        let (w, h) = (8 >> sx, 8 >> sy);
        let pas = self.pas[plan];
        let cs = self.profondeur as i32 - 8;
        let prises = (pri >> cs) & 1;
        let (mi_rows, mi_cols) = (self.mi_rows as isize, self.mi_cols as isize);
        let lire = |y: isize, x: isize| -> Option<i32> {
            let (cr, cc) = ((y << sy) >> 2, (x << sx) >> 2);
            if cr >= 0 && cr < mi_rows && cc >= 0 && cc < mi_cols {
                Some(src[y as usize * pas + x as usize] as i32)
            } else {
                None
            }
        };
        let dst = &mut self.plans[plan];
        for i in 0..h {
            for j in 0..w {
                let (y, x) = ((y0 + i) as isize, (x0 + j) as isize);
                let v = src[(y0 + i) * pas + x0 + j] as i32;
                let (mut somme, mut max, mut min) = (0, v, v);
                for k in 0..2 {
                    for signe in [-1isize, 1] {
                        let o = &t::CDEF_DIRECTIONS[dir][k];
                        if let Some(p) = lire(y + signe * o[0] as isize, x + signe * o[1] as isize) {
                            somme += t::CDEF_PRI_TAPS[prises as usize][k] as i32 * contraindre(p - v, pri, amorti);
                            max = max.max(p);
                            min = min.min(p);
                        }
                        for d in [(dir + 6) & 7, (dir + 2) & 7] {
                            let o = &t::CDEF_DIRECTIONS[d][k];
                            if let Some(s) = lire(y + signe * o[0] as isize, x + signe * o[1] as isize) {
                                somme += t::CDEF_SEC_TAPS[prises as usize][k] as i32 * contraindre(s - v, sec, amorti);
                                max = max.max(s);
                                min = min.min(s);
                            }
                        }
                    }
                }
                dst[(y0 + i) * pas + x0 + j] = (v + ((8 + somme - (somme < 0) as i32) >> 4)).clamp(min, max) as u16;
            }
        }
    }

    /// Suréchantillonnage horizontal (section 7.16) des plans `src`.
    pub(super) fn superres(&self, src: &[Vec<u16>; 3], pas: &[usize; 3]) -> Image {
        let mut out = Image { plans: Default::default(), pas: [0; 3] };
        for plan in 0..self.n_plans {
            let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            let bas = (self.f.largeur + sx) >> sx;
            let haut = (self.f.largeur_sr + sx) >> sx;
            let h = (self.f.hauteur + sy) >> sy;
            let pas_x = ((bas << 14) + haut / 2) / haut;
            let err = haut as i64 * pas_x as i64 - ((bas as i64) << 14);
            let mut initial = ((-(((haut - bas) as i64) << 13) + (haut / 2) as i64) / haut as i64) + (1 << 7) - err / 2;
            initial &= (1 << 14) - 1;
            let max_x = ((self.mi_cols >> sx) * 4 - 1) as i64;
            let mut p = vec![0u16; haut * h];
            for y in 0..h {
                let ligne = &src[plan][y * pas[plan]..];
                for x in 0..haut {
                    let sxp = -(1i64 << 14) + initial + x as i64 * pas_x as i64;
                    let px = sxp >> 14;
                    let sub = ((sxp & ((1 << 14) - 1)) >> 8) as usize;
                    let mut s = 0i64;
                    for k in 0..8 {
                        let xx = (px + k as i64 - 3).clamp(0, max_x) as usize;
                        s += ligne[xx] as i64 * t::UPSCALE_FILTER[sub][k] as i64;
                    }
                    p[y * haut + x] = ((s + 64) >> 7).clamp(0, self.max as i64) as u16;
                }
            }
            out.plans[plan] = p;
            out.pas[plan] = haut;
        }
        out
    }

    /// Restauration (section 7.17) : `cdef` filtrée vers sa copie rendue ;
    /// `cur` : image avant CDEF (lignes hors de la bande).
    pub(super) fn restauration(&self, cdef: &Image, cur: &Image) -> Image {
        let mut out = Image { plans: cdef.plans.clone(), pas: cdef.pas };
        for plan in 0..self.n_plans {
            if self.f.lr_type[plan] == 0 {
                continue;
            }
            let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            let taille = self.f.lr_taille[plan];
            let (lignes, cols) = (self.lr_lignes[plan], self.lr_cols[plan]);
            let fin_x = ((self.f.largeur_sr + sx) >> sx) - 1;
            let fin_y = ((self.f.hauteur + sy) >> sy) - 1;
            for ly in (0..self.f.hauteur).step_by(4) {
                let bande = (ly + 8) / 64;
                let debut_bande = (bande as isize * 64 - 8) >> sy;
                let fin_bande = debut_bande + (64 >> sy) - 1;
                let ul = (lignes - 1).min(((ly + 8) >> sy) / taille);
                let y = ly >> sy;
                if y > fin_y {
                    continue;
                }
                let h = (4 >> sy).min(fin_y - y + 1);
                let src = Source { cdef, cur, plan, fin_x, fin_y, debut_bande, fin_bande };
                for uc in 0..cols {
                    let x0 = uc * taille;
                    let x1 = if uc == cols - 1 { fin_x + 1 } else { (uc + 1) * taille };
                    if x0 >= x1 {
                        continue;
                    }
                    let u = &self.lr[plan][ul * cols + uc];
                    match u.type_ {
                        RESTAURATION_WIENER => self.wiener(&src, &mut out, u, x0, y, x1 - x0, h),
                        RESTAURATION_SGR => self.sgr(&src, &mut out, u, x0, y, x1 - x0, h),
                        _ => {}
                    }
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn wiener(&self, src: &Source, out: &mut Image, u: &super::tuile::UniteLr, x: usize, y: usize, w: usize, h: usize) {
        let bd = self.profondeur as i32;
        let (r0, r1) = if bd == 12 { (5, 9) } else { (3, 11) };
        let filtre = |c: &[i32; 3]| {
            let mut f = [0i32; 7];
            f[3] = 128;
            for i in 0..3 {
                f[i] = c[i];
                f[6 - i] = c[i];
                f[3] -= 2 * c[i];
            }
            f
        };
        let (fv, fh) = (filtre(&u.wiener[0]), filtre(&u.wiener[1]));
        let decalage = 1i32 << (bd + 7 - r0 - 1);
        let limite = (1i32 << (bd + 1 + 7 - r0)) - 1;
        let mut inter = vec![0i32; (h + 6) * w];
        for r in 0..h + 6 {
            for c in 0..w {
                let mut s = 0;
                for (k, &f) in fh.iter().enumerate() {
                    s += f * src.lire(x as isize + c as isize + k as isize - 3, y as isize + r as isize - 3);
                }
                let v = (s + (1 << (r0 - 1))) >> r0;
                inter[r * w + c] = v.clamp(-decalage, limite - decalage);
            }
        }
        let pas = out.pas[src.plan];
        let p = &mut out.plans[src.plan];
        for r in 0..h {
            for c in 0..w {
                let mut s = 0;
                for (k, &f) in fv.iter().enumerate() {
                    s += f * inter[(r + k) * w + c];
                }
                let v = (s + (1 << (r1 - 1))) >> r1;
                p[(y + r) * pas + x + c] = v.clamp(0, self.max) as u16;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sgr(&self, src: &Source, out: &mut Image, u: &super::tuile::UniteLr, x: usize, y: usize, w: usize, h: usize) {
        let ens = u.sgr as usize;
        let flt0 = self.boite(src, x, y, w, h, ens, 0);
        let flt1 = self.boite(src, x, y, w, h, ens, 1);
        let (w0, w1) = (u.xqd[0], u.xqd[1]);
        let w2 = (1 << 7) - w0 - w1;
        let (r0, r1) = (t::SGR_PARAMS[ens][0], t::SGR_PARAMS[ens][2]);
        let pas = out.pas[src.plan];
        let p = &mut out.plans[src.plan];
        for i in 0..h {
            for j in 0..w {
                let v0 = src.cdef.plans[src.plan][(y + i) * src.cdef.pas[src.plan] + x + j] as i64;
                let uu = v0 << 4;
                let mut v = w1 as i64 * uu;
                v += w0 as i64 * if r0 != 0 { flt0[i * w + j] } else { uu };
                v += w2 as i64 * if r1 != 0 { flt1[i * w + j] } else { uu };
                let s = (v + (1 << 10)) >> 11;
                p[(y + i) * pas + x + j] = s.clamp(0, self.max as i64) as u16;
            }
        }
    }

    /// Box filter process (section 7.17.3).
    #[allow(clippy::too_many_arguments)]
    fn boite(&self, src: &Source, x: usize, y: usize, w: usize, h: usize, ens: usize, passe: usize) -> Vec<i64> {
        let r = t::SGR_PARAMS[ens][passe * 2] as isize;
        if r == 0 {
            return Vec::new();
        }
        let eps = t::SGR_PARAMS[ens][passe * 2 + 1] as i64;
        let bd = self.profondeur as u32;
        let n = (2 * r + 1) * (2 * r + 1);
        let n = n as i64;
        let n2e = n * n * eps;
        let s = ((1i64 << 20) + n2e / 2) / n2e;
        let un_sur_n = ((1i64 << 12) + n / 2) / n;
        let (lw, lh) = (w + 2, h + 2);
        let mut aa = vec![0i64; lw * lh];
        let mut bb = vec![0i64; lw * lh];
        let round2 = |v: i64, k: u32| if k == 0 { v } else { (v + (1 << (k - 1))) >> k };
        for i in -1..h as isize + 1 {
            for j in -1..w as isize + 1 {
                let (mut a, mut b) = (0i64, 0i64);
                for dy in -r..=r {
                    for dx in -r..=r {
                        let c = src.lire(x as isize + j + dx, y as isize + i + dy) as i64;
                        a += c * c;
                        b += c;
                    }
                }
                let a = round2(a, 2 * (bd - 8));
                let d = round2(b, bd - 8);
                let p = (a * n - d * d).max(0);
                let z = round2(p * s, 20);
                let a2 = if z >= 255 {
                    256
                } else if z == 0 {
                    1
                } else {
                    ((z << 8) + z / 2) / (z + 1)
                };
                let b2 = ((1 << 8) - a2) * b * un_sur_n;
                let k = (i + 1) as usize * lw + (j + 1) as usize;
                aa[k] = a2;
                bb[k] = round2(b2, 12);
            }
        }
        let mut f = vec![0i64; w * h];
        for i in 0..h {
            let decal = if passe == 0 && i & 1 == 1 { 4 } else { 5 };
            for j in 0..w {
                let (mut a, mut b) = (0i64, 0i64);
                for dy in -1isize..=1 {
                    for dx in -1isize..=1 {
                        let poids = if passe == 0 {
                            if (i as isize + dy) & 1 == 1 {
                                if dx == 0 {
                                    6
                                } else {
                                    5
                                }
                            } else {
                                0
                            }
                        } else if dx == 0 || dy == 0 {
                            4
                        } else {
                            3
                        };
                        let k = (i as isize + 1 + dy) as usize * lw + (j as isize + 1 + dx) as usize;
                        a += poids * aa[k];
                        b += poids * bb[k];
                    }
                }
                let v = a * src.cdef.plans[src.plan][(y + i) * src.cdef.pas[src.plan] + x + j] as i64 + b;
                f[i * w + j] = round2(v, 8 + decal - 4);
            }
        }
        f
    }
}

/// Get source sample process (section 7.17.6).
struct Source<'a> {
    cdef: &'a Image,
    cur: &'a Image,
    plan: usize,
    fin_x: usize,
    fin_y: usize,
    debut_bande: isize,
    fin_bande: isize,
}

impl Source<'_> {
    fn lire(&self, x: isize, y: isize) -> i32 {
        let x = x.clamp(0, self.fin_x as isize) as usize;
        let y = y.clamp(0, self.fin_y as isize);
        let (img, y) = if y < self.debut_bande {
            (self.cur, y.max(self.debut_bande - 2))
        } else if y > self.fin_bande {
            (self.cur, y.min(self.fin_bande + 2))
        } else {
            (self.cdef, y)
        };
        img.plans[self.plan][y as usize * img.pas[self.plan] + x] as i32
    }
}

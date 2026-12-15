//! AV1 : filtre de dégroupage (section 7.14), pour une image intra.

use super::tuile::Decodeur;
use crate::tables_av1 as t;

/// Échantillons de part et d'autre d'un bord : p6..p0 puis q0..q6.
struct Ligne<'a> {
    p: &'a mut [u16],
    o: usize,
    pas: usize,
}

impl Ligne<'_> {
    /// Échantillon à `k` pas du bord (k = 0 : q0 ; k = −1 : p0).
    fn v(&self, k: isize) -> i32 {
        self.p[(self.o as isize + k * self.pas as isize) as usize] as i32
    }
    fn mettre(&mut self, k: isize, v: i32) {
        self.p[(self.o as isize + k * self.pas as isize) as usize] = v as u16;
    }
}

impl Decodeur {
    /// Niveau, limite, limite de bord et seuil d'un bloc (sections 7.14.4 et 7.14.5).
    fn force(&self, r: usize, c: usize, plan: usize, passe: usize) -> (i32, i32, i32, i32) {
        let f = &self.f;
        let i = r * self.mi_pas + c;
        let seg = self.segs[i] as usize;
        let k = if plan == 0 { passe } else { plan + 1 };
        let delta = if f.dlf { self.dlf[i][if f.dlf_multi { k } else { 0 }] as i32 } else { 0 };
        let mut lvl = (delta + f.lf_niveau[k] as i32).clamp(0, 63);
        if f.seg && f.seg_actif[seg][1 + k] {
            lvl = (lvl + f.seg_val[seg][1 + k]).clamp(0, 63);
        }
        if f.lf_deltas {
            let n = lvl >> 5;
            lvl = (lvl + (f.lf_ref[0] << n)).clamp(0, 63);
        }
        let nettete = f.lf_nettete as i32;
        let decalage = if nettete > 4 {
            2
        } else if nettete > 0 {
            1
        } else {
            0
        };
        let limite = if nettete > 0 { (lvl >> decalage).clamp(1, 9 - nettete) } else { (lvl >> decalage).max(1) };
        (lvl, limite, 2 * (lvl + 2) + limite, lvl >> 4)
    }

    /// Filtre de boucle de toute l'image (section 7.14.1).
    pub(super) fn filtre_boucle(&mut self) {
        if self.f.lf_niveau[0] == 0 && self.f.lf_niveau[1] == 0 {
            return;
        }
        for plan in 0..self.n_plans {
            if plan > 0 && self.f.lf_niveau[1 + plan] == 0 {
                continue;
            }
            let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            for passe in 0..2 {
                for r in (0..self.mi_rows).step_by(1 << sy) {
                    for c in (0..self.mi_cols).step_by(1 << sx) {
                        self.bord(plan, passe, r, c, sx, sy);
                    }
                }
            }
        }
    }

    /// Edge loop filter process (section 7.14.2).
    fn bord(&mut self, plan: usize, passe: usize, r: usize, c: usize, sx: usize, sy: usize) {
        let (x, y) = (c * 4, r * 4);
        if x >= self.f.largeur || y >= self.f.hauteur || (passe == 0 && x == 0) || (passe == 1 && y == 0) {
            return;
        }
        let (r, c) = (r | sy, c | sx);
        let (xp, yp) = (x >> sx, y >> sy);
        let (pr, pc) = if passe == 0 { (r, c - (1 << sx)) } else { (r - (1 << sy), c) };
        let pas = self.mi_pas;
        let tx = self.lf_tx[plan][(r >> sy) * pas + (c >> sx)] as usize;
        let tx_prec = self.lf_tx[plan][(pr >> sy) * pas + (pc >> sx)] as usize;
        let bord_tx = if passe == 0 { xp % t::TX_WIDTH[tx] as usize == 0 } else { yp % t::TX_HEIGHT[tx] as usize == 0 };
        // Image intra : tous les blocs sont intra, le filtre s'applique à
        // tous les bords de transformée.
        if !bord_tx {
            return;
        }
        let base = if passe == 0 { t::TX_WIDTH[tx_prec].min(t::TX_WIDTH[tx]) } else { t::TX_HEIGHT[tx_prec].min(t::TX_HEIGHT[tx]) } as usize;
        let taille = base.min(if plan == 0 { 16 } else { 8 });
        let mut fo = self.force(r, c, plan, passe);
        if fo.0 == 0 {
            fo = self.force(pr, pc, plan, passe);
        }
        if fo.0 == 0 {
            return;
        }
        let pas_p = self.pas[plan];
        let bd = self.profondeur as u32;
        for i in 0..4 {
            let (xx, yy) = if passe == 0 { (xp, yp + i) } else { (xp + i, yp) };
            let mut l = Ligne { p: &mut self.plans[plan], o: yy * pas_p + xx, pas: if passe == 0 { 1 } else { pas_p } };
            filtrer(&mut l, plan, fo, taille, bd);
        }
    }
}

/// Sample filtering process (section 7.14.6).
fn filtrer(l: &mut Ligne, plan: usize, (_, limite, blimite, seuil): (i32, i32, i32, i32), taille: usize, bd: u32) {
    let s = bd - 8;
    let (q0, q1, p0, p1) = (l.v(0), l.v(1), l.v(-1), l.v(-2));
    let hev = (p1 - p0).abs() > seuil << s || (q1 - q0).abs() > seuil << s;
    let longueur = if taille == 4 {
        4
    } else if plan != 0 {
        6
    } else if taille == 8 {
        8
    } else {
        16
    };
    let (lim, blim) = (limite << s, blimite << s);
    let mut masque = (p1 - p0).abs() > lim || (q1 - q0).abs() > lim || (p0 - q0).abs() * 2 + (p1 - q1).abs() / 2 > blim;
    let (q2, p2) = if longueur >= 6 { (l.v(2), l.v(-3)) } else { (0, 0) };
    let (q3, p3) = if longueur >= 8 { (l.v(3), l.v(-4)) } else { (0, 0) };
    if longueur >= 6 {
        masque |= (p2 - p1).abs() > lim || (q2 - q1).abs() > lim;
    }
    if longueur >= 8 {
        masque |= (p3 - p2).abs() > lim || (q3 - q2).abs() > lim;
    }
    if masque {
        return;
    }
    let un = 1 << s;
    let plat = taille >= 8 && {
        let mut m = (p1 - p0).abs() > un || (q1 - q0).abs() > un || (p2 - p0).abs() > un || (q2 - q0).abs() > un;
        if longueur >= 8 {
            m |= (p3 - p0).abs() > un || (q3 - q0).abs() > un;
        }
        !m
    };
    let plat2 = taille >= 16 && {
        let m = (1..=3).any(|k| (l.v(-1 - 3 - k) - p0).abs() > un || (l.v(3 + k) - q0).abs() > un);
        !m
    };
    if taille == 4 || !plat {
        etroit(l, hev, bd);
    } else if taille == 8 || !plat2 {
        large(l, plan, 3);
    } else {
        large(l, plan, 4);
    }
}

/// Narrow filter process (section 7.14.6.3).
fn etroit(l: &mut Ligne, hev: bool, bd: u32) {
    let m = 0x80 << (bd - 8);
    let (bas, haut) = (-(1 << (bd - 1)), (1 << (bd - 1)) - 1);
    let c = |v: i32| v.clamp(bas, haut);
    let (ps1, ps0, qs0, qs1) = (l.v(-2) - m, l.v(-1) - m, l.v(0) - m, l.v(1) - m);
    let mut f = if hev { c(ps1 - qs1) } else { 0 };
    f = c(f + 3 * (qs0 - ps0));
    let f1 = c(f + 4) >> 3;
    let f2 = c(f + 3) >> 3;
    l.mettre(0, c(qs0 - f1) + m);
    l.mettre(-1, c(ps0 + f2) + m);
    if !hev {
        let f = (f1 + 1) >> 1;
        l.mettre(1, c(qs1 - f) + m);
        l.mettre(-2, c(ps1 + f) + m);
    }
}

/// Wide filter process (section 7.14.6.4).
fn large(l: &mut Ligne, plan: usize, log2: u32) {
    let n: isize = if log2 == 4 {
        6
    } else if plan == 0 {
        3
    } else {
        2
    };
    let n2: isize = if log2 == 3 && plan == 0 { 0 } else { 1 };
    let mut sortie = [0i32; 12];
    for i in -n..n {
        let mut t = 0;
        for j in -n..=n {
            let p = (i + j).clamp(-(n + 1), n);
            let tap = if j.abs() <= n2 { 2 } else { 1 };
            t += l.v(p) * tap;
        }
        sortie[(i + n) as usize] = (t + (1 << (log2 - 1))) >> log2;
    }
    for i in -n..n {
        l.mettre(i, sortie[(i + n) as usize]);
    }
}

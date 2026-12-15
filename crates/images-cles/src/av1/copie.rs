//! AV1 : copie intra (intrabc, outils d'écran) : vecteur prédit
//! (find_mv_stack, section 7.10.2, réduit aux images intra), vecteur lu
//! (5.11.32), recadrage du vecteur comme libdav1d, prédiction par copie
//! bilinéaire depuis l'image en cours (7.11.3), tailles de transformées
//! variables (5.11.17) et arbre de transformées (5.11.36).

use super::inc;
use super::symboles::Symboles;
use super::tuile::{hauteur_bloc, largeur_bloc, Decodeur};
use crate::tables_av1 as t;
use crate::Erreur;

/// Clip3 de la spécification (sans exigence d'ordre des bornes).
fn clip3(bas: i32, haut: i32, v: i32) -> i32 {
    if v < bas {
        bas
    } else if v > haut {
        haut
    } else {
        v
    }
}

/// lower_mv_precision avec force_integer_mv (images intra).
fn entier(v: i32) -> i32 {
    let a = (v.abs() + 3) >> 3;
    if v > 0 {
        a << 3
    } else {
        -(a << 3)
    }
}

impl Decodeur {
    fn est_inter(&self, i: usize) -> bool {
        self.inters.get(i).is_some_and(|&v| v != 0)
    }

    /// add_ref_mv_candidate et search stack process, liste 0 seulement.
    fn candidat(&self, pile: &mut Vec<([i32; 2], u32)>, r: usize, c: usize, poids: u32) {
        let i = r * self.mi_pas + c;
        if !self.est_inter(i) {
            return;
        }
        let mv = self.mvs[i].map(entier);
        if let Some(e) = pile.iter_mut().find(|e| e.0 == mv) {
            e.1 += poids;
        } else if pile.len() < 8 {
            pile.push((mv, poids));
        }
    }

    /// Scan row process (dr < 0) ou scan col process (dc < 0).
    fn balayer(&self, pile: &mut Vec<([i32; 2], u32)>, ligne: bool, delta: isize) {
        let b = &self.b;
        let (bw4, bh4) = (b.bw4, b.bh4);
        let (dim, reste) = if ligne { (bw4, self.mi_cols - b.c) } else { (bh4, self.mi_rows - b.r) };
        let fin = dim.min(reste).min(16);
        let pas16 = dim >= 16;
        let (mut dr, mut dc) = if ligne { (delta, 0isize) } else { (0isize, delta) };
        if delta.abs() > 1 {
            if ligne {
                dr += (b.r & 1) as isize;
                dc = 1 - (b.c & 1) as isize;
            } else {
                dr = 1 - (b.r & 1) as isize;
                dc += (b.c & 1) as isize;
            }
        }
        let mut i = 0;
        while i < fin {
            let (r, c) = if ligne { (b.r as isize + dr, b.c as isize + dc + i as isize) } else { (b.r as isize + dr + i as isize, b.c as isize + dc) };
            if !self.dedans(r, c) {
                break;
            }
            let (r, c) = (r as usize, c as usize);
            let t4 = self.tailles[r * self.mi_pas + c] as usize;
            let n = if ligne { t::NUM_4X4_BLOCKS_WIDE[t4] } else { t::NUM_4X4_BLOCKS_HIGH[t4] } as usize;
            let mut len = dim.min(n);
            if delta.abs() > 1 {
                len = len.max(2);
            }
            if pas16 {
                len = len.max(4);
            }
            self.candidat(pile, r, c, 2 * len as u32);
            i += len;
        }
    }

    /// Scan point process.
    fn point(&self, pile: &mut Vec<([i32; 2], u32)>, dr: isize, dc: isize) {
        let (r, c) = (self.b.r as isize + dr, self.b.c as isize + dc);
        if self.dedans(r, c) && self.ecrits[r as usize * self.mi_pas + c as usize] != 0 {
            self.candidat(pile, r as usize, c as usize, 4);
        }
    }

    /// Vecteur d'un bloc en copie intra : find_mv_stack( 0 ), assign_mv( 0 ),
    /// puis recadrage de libdav1d (`decode_b`, vecteur ramené dans la partie
    /// déjà décodée de la tuile).
    pub(super) fn vecteur_copie(&mut self, sy: &mut Symboles) -> Result<(), Erreur> {
        let (bw4, bh4) = (self.b.bw4, self.b.bh4);
        let mut pile: Vec<([i32; 2], u32)> = Vec::with_capacity(8);
        self.balayer(&mut pile, true, -1);
        self.balayer(&mut pile, false, -1);
        if bw4.max(bh4) <= 16 {
            self.point(&mut pile, -1, bw4 as isize);
        }
        let proches = pile.len();
        for e in pile.iter_mut() {
            e.1 += 640;
        }
        self.point(&mut pile, -1, -1);
        self.balayer(&mut pile, true, -3);
        self.balayer(&mut pile, false, -3);
        if bh4 > 1 {
            self.balayer(&mut pile, true, -5);
        }
        if bw4 > 1 {
            self.balayer(&mut pile, false, -5);
        }
        trier(&mut pile[..proches]);
        trier(&mut pile[proches..]);
        // Context and clamping process.
        let (r, c) = (self.b.r as i32, self.b.c as i32);
        let (bw, bh) = (largeur_bloc(self.b.taille) as i32, hauteur_bloc(self.b.taille) as i32);
        let haut = -(r * 4 * 8);
        let bas = (self.mi_rows as i32 - bh4 as i32 - r) * 4 * 8;
        let gauche = -(c * 4 * 8);
        let droite = (self.mi_cols as i32 - bw4 as i32 - c) * 4 * 8;
        let pile: Vec<[i32; 2]> = pile.iter().map(|e| [clip3(haut - 128 - bh * 8, bas + 128 + bh * 8, e.0[0]), clip3(gauche - 128 - bw * 8, droite + 128 + bw * 8, e.0[1])]).collect();
        let pred = |k: usize| pile.get(k).copied().unwrap_or([0, 0]);
        let mut mv = pred(0);
        if mv == [0, 0] {
            mv = pred(1);
        }
        if mv == [0, 0] {
            let sb4 = if self.sb128 { 32 } else { 16 };
            mv = if (self.b.r as isize - sb4) < self.tuile[0] as isize { [0, -(sb4 as i32 * 4 + 256) * 8] } else { [-(sb4 as i32 * 4 * 8), 0] };
        }
        // read_mv( 0 ), contexte MV_INTRABC_CONTEXT.
        let joint = sy.symbole(&mut self.cdf.mv_joint);
        if joint == 2 || joint == 3 {
            mv[0] += self.composante(sy, 0);
        }
        if joint == 1 || joint == 3 {
            mv[1] += self.composante(sy, 1);
        }
        // Recadrage de libdav1d.
        let ss_x = self.ss_x as i32;
        let ss_y = self.ss_y as i32;
        let (bw4, bh4) = (bw4 as i32, bh4 as i32);
        let mut bord_g = self.tuile[2] as i32 * 4;
        let mut bord_h = self.tuile[0] as i32 * 4;
        if self.b.chroma {
            if bw4 < 2 && ss_x == 1 {
                bord_g += 4;
            }
            if bh4 < 2 && ss_y == 1 {
                bord_h += 4;
            }
        }
        let mut sg = c * 4 + (mv[1] >> 3);
        let mut sh = r * 4 + (mv[0] >> 3);
        let mut sd = sg + bw4 * 4;
        let mut sb = sh + bh4 * 4;
        let bord_d = ((self.tuile[3] as i32 + (bw4 - 1)) & !(bw4 - 1)) * 4;
        if sg < bord_g {
            sd += bord_g - sg;
            sg = bord_g;
        } else if sd > bord_d {
            sg -= sd - bord_d;
            sd = bord_d;
        }
        if sh < bord_h {
            sb += bord_h - sh;
            sh = bord_h;
        }
        let k = if self.sb128 { 5 } else { 4 };
        let sbx = (c >> k) << (k + 2);
        let sby = (r >> k) << (k + 2);
        let taille_sb = 1 << (k + 2);
        if sb > sby && sd > sbx {
            if sh - bord_h >= sb - sby {
                sh -= sb - sby;
                sb = sby;
            } else if sg - bord_g >= sd - sbx {
                sg -= sd - sbx;
                sd = sbx;
            }
        }
        if sb > sby + taille_sb {
            sh -= sb - (sby + taille_sb);
            sb = sby + taille_sb;
        }
        if sb > sby && sd > sbx {
            return inc("AV1 : copie intra depuis le superbloc en cours");
        }
        self.b.mv = [(sh - r * 4) * 8, (sg - c * 4) * 8];
        Ok(())
    }

    /// read_mv_component (vecteurs entiers, sans haute précision).
    fn composante(&mut self, sy: &mut Symboles, comp: usize) -> i32 {
        let signe = sy.symbole(&mut self.cdf.mv_signe[comp]) == 1;
        let classe = sy.symbole(&mut self.cdf.mv_classe[comp]);
        let mag = if classe == 0 {
            let b0 = sy.symbole(&mut self.cdf.mv_classe0[comp]) as i32;
            ((b0 << 3) | (3 << 1) | 1) + 1
        } else {
            let mut d = 0i32;
            for i in 0..classe {
                d |= (sy.symbole(&mut self.cdf.mv_bit[comp][i]) as i32) << i;
            }
            (2 << (classe + 2)) + ((d << 3) | (3 << 1) | 1) + 1
        };
        if signe {
            -mag
        } else {
            mag
        }
    }

    /// Prédiction d'un bloc en copie intra (compute_prediction et
    /// predict_inter, filtre bilinéaire, image en cours).
    pub(super) fn predire_copie(&mut self) {
        let b = self.b.clone();
        for plan in 0..if b.chroma { 3 } else { 1 } {
            let (sx, sy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            let ps = t::SUBSAMPLED_SIZE[b.taille][sx][sy] as usize;
            let w = t::NUM_4X4_BLOCKS_WIDE[ps] as usize * 4;
            let h = t::NUM_4X4_BLOCKS_HIGH[ps] as usize * 4;
            let (x, y) = ((b.c >> sx) * 4, (b.r >> sy) * 4);
            // Motion vector scaling process sans changement d'échelle.
            let sxp = ((((x as i64) << 4) + ((2 * b.mv[1] as i64) >> sx)) << 6) + 32;
            let syp = ((((y as i64) << 4) + ((2 * b.mv[0] as i64) >> sy)) << 6) + 32;
            let dernier_x = ((self.mi_cols * 4 + sx) >> sx) as i64 - 1;
            let dernier_y = ((self.mi_rows * 4 + sy) >> sy) as i64 - 1;
            let (r0, r1) = if self.profondeur == 12 { (5, 9) } else { (3, 11) };
            let pas = self.pas[plan];
            let src = &self.plans[plan];
            let filtre = &t::SUBPEL_FILTERS[3];
            let hi = h + 7;
            let mut inter = vec![0i32; hi * w];
            for r in 0..hi {
                let yy = ((syp >> 10) + r as i64 - 3).clamp(0, dernier_y) as usize;
                for c in 0..w {
                    let p = sxp + 1024 * c as i64;
                    let f = &filtre[((p >> 6) & 15) as usize];
                    let mut s = 0i32;
                    for (k, &ft) in f.iter().enumerate() {
                        let xx = ((p >> 10) + k as i64 - 3).clamp(0, dernier_x) as usize;
                        s += ft as i32 * src[yy * pas + xx] as i32;
                    }
                    inter[r * w + c] = (s + (1 << (r0 - 1))) >> r0;
                }
            }
            let mut pred = vec![0u16; w * h];
            for r in 0..h {
                let p = (syp & 1023) + 1024 * r as i64;
                let f = &filtre[((p >> 6) & 15) as usize];
                for c in 0..w {
                    let mut s = 0i32;
                    for (k, &ft) in f.iter().enumerate() {
                        s += ft as i32 * inter[((p >> 10) as usize + k) * w + c];
                    }
                    pred[r * w + c] = ((s + (1 << (r1 - 1))) >> r1).clamp(0, self.max) as u16;
                }
            }
            let dst = &mut self.plans[plan];
            for r in 0..h {
                dst[(y + r) * pas + x..(y + r) * pas + x + w].copy_from_slice(&pred[r * w..(r + 1) * w]);
            }
        }
    }

    /// Largeur de transformée au-dessus (get_above_tx_width).
    fn tx_dessus(&self, r: usize, c: usize) -> usize {
        if r == self.b.r {
            if !self.b.dispo_h {
                return 64;
            }
            let i = (r - 1) * self.mi_pas + c;
            if self.sauts[i] != 0 && self.est_inter(i) {
                return largeur_bloc(self.tailles[i] as usize);
            }
        }
        t::TX_WIDTH[self.txs[(r - 1) * self.mi_pas + c] as usize] as usize
    }

    /// Hauteur de transformée à gauche (get_left_tx_height).
    fn tx_gauche(&self, r: usize, c: usize) -> usize {
        if c == self.b.c {
            if !self.b.dispo_g {
                return 64;
            }
            let i = r * self.mi_pas + c - 1;
            if self.sauts[i] != 0 && self.est_inter(i) {
                return hauteur_bloc(self.tailles[i] as usize);
            }
        }
        t::TX_HEIGHT[self.txs[r * self.mi_pas + c - 1] as usize] as usize
    }

    /// Contexte de tx_depth (bloc intra) : voisins en copie intra compris.
    pub(super) fn contexte_profondeur(&self, max_rect: usize) -> usize {
        let (r, c) = (self.b.r, self.b.c);
        let haut = if !self.b.dispo_h {
            0
        } else if self.est_inter((r - 1) * self.mi_pas + c) {
            largeur_bloc(self.tailles[(r - 1) * self.mi_pas + c] as usize)
        } else {
            self.tx_dessus(r, c)
        };
        let gauche = if !self.b.dispo_g {
            0
        } else if self.est_inter(r * self.mi_pas + c - 1) {
            hauteur_bloc(self.tailles[r * self.mi_pas + c - 1] as usize)
        } else {
            self.tx_gauche(r, c)
        };
        (haut >= t::TX_WIDTH[max_rect] as usize) as usize + (gauche >= t::TX_HEIGHT[max_rect] as usize) as usize
    }

    /// read_block_tx_size d'un bloc en copie intra non sauté.
    pub(super) fn tailles_variables(&mut self, sy: &mut Symboles) {
        let taille = self.b.taille;
        let max = t::MAX_TX_SIZE_RECT[taille] as usize;
        let (w4, h4) = ((t::TX_WIDTH[max] / 4) as usize, (t::TX_HEIGHT[max] / 4) as usize);
        let (r0, c0) = (self.b.r, self.b.c);
        for r in (r0..r0 + self.b.bh4).step_by(h4) {
            for c in (c0..c0 + self.b.bw4).step_by(w4) {
                self.taille_variable(sy, r, c, max, 0);
            }
        }
    }

    /// read_var_tx_size.
    fn taille_variable(&mut self, sy: &mut Symboles, r: usize, c: usize, tx: usize, prof: usize) {
        if r >= self.mi_rows || c >= self.mi_cols {
            return;
        }
        let separer = if tx == 0 || prof == 2 {
            false
        } else {
            let haut = (self.tx_dessus(r, c) < t::TX_WIDTH[tx] as usize) as usize;
            let gauche = (self.tx_gauche(r, c) < t::TX_HEIGHT[tx] as usize) as usize;
            let taille = 64.min(largeur_bloc(self.b.taille).max(hauteur_bloc(self.b.taille)));
            let max_tx = (0..19).find(|&k| t::TX_WIDTH[k] as usize == taille && t::TX_HEIGHT[k] as usize == taille).unwrap_or(4);
            let ctx = (t::TX_SIZE_SQR_UP[tx] as usize != max_tx) as usize * 3 + (4 - max_tx) * 6 + haut + gauche;
            sy.symbole(&mut self.cdf.txfm_split[ctx.min(20)]) == 1
        };
        let (w4, h4) = ((t::TX_WIDTH[tx] / 4) as usize, (t::TX_HEIGHT[tx] / 4) as usize);
        if separer {
            let sous = t::SPLIT_TX_SIZE[tx] as usize;
            let (pw, ph) = ((t::TX_WIDTH[sous] / 4) as usize, (t::TX_HEIGHT[sous] / 4) as usize);
            for i in (0..h4).step_by(ph) {
                for j in (0..w4).step_by(pw) {
                    self.taille_variable(sy, r + i, c + j, sous, prof + 1);
                }
            }
        } else {
            for i in 0..h4 {
                let o = (r + i) * self.mi_pas + c;
                self.txs[o..o + w4].fill(tx as u8);
            }
            self.b.tx = tx;
        }
    }

    /// transform_tree.
    pub(super) fn arbre_tx(&mut self, sy: &mut Symboles, x: usize, y: usize, w: usize, h: usize) -> Result<(), Erreur> {
        if x >= self.mi_cols * 4 || y >= self.mi_rows * 4 {
            return Ok(());
        }
        let tx_l = self.txs[(y >> 2) * self.mi_pas + (x >> 2)] as usize;
        if w <= t::TX_WIDTH[tx_l] as usize && h <= t::TX_HEIGHT[tx_l] as usize {
            let Some(tx) = (0..19).find(|&k| t::TX_WIDTH[k] as usize == w && t::TX_HEIGHT[k] as usize == h) else {
                return inc("AV1 : taille de transformée introuvable");
            };
            return self.bloc_tx(sy, 0, x, y, tx, 0, 0);
        }
        if w > h {
            self.arbre_tx(sy, x, y, w / 2, h)?;
            self.arbre_tx(sy, x + w / 2, y, w / 2, h)
        } else if w < h {
            self.arbre_tx(sy, x, y, w, h / 2)?;
            self.arbre_tx(sy, x, y + h / 2, w, h / 2)
        } else {
            self.arbre_tx(sy, x, y, w / 2, h / 2)?;
            self.arbre_tx(sy, x + w / 2, y, w / 2, h / 2)?;
            self.arbre_tx(sy, x, y + h / 2, w / 2, h / 2)?;
            self.arbre_tx(sy, x + w / 2, y + h / 2, w / 2, h / 2)
        }
    }
}

/// Sorting process : tri stable par poids décroissants.
fn trier(p: &mut [([i32; 2], u32)]) {
    let mut fin = p.len();
    while fin > 0 {
        let mut nouvelle = 0;
        for i in 1..fin {
            if p[i - 1].1 < p[i].1 {
                p.swap(i - 1, i);
                nouvelle = i;
            }
        }
        fin = nouvelle;
    }
}

//! AV1 : tuiles d'une image intra (sections 5.11 et 6.10) : partition des
//! superblocs, modes, palettes, tailles et types de transformées,
//! coefficients ; la prédiction et la reconstruction sont appelées bloc de
//! transformée par bloc de transformée.

use super::entete::{self, Sequence, Trame};
use super::filtres::Image;
use super::inc;
use super::symboles::{Cdfs, Symboles};
use crate::bits::Lecteur;
use crate::tables_av1 as t;
use crate::{Erreur, Plans};

// Tailles de bloc.
pub(super) const B4X4: usize = 0;
pub(super) const B8X8: usize = 3;
pub(super) const B64X64: usize = 12;
pub(super) const B128X128: usize = 15;
pub(super) const B_INVALIDE: u8 = 22;

// Partitions.
const P_AUCUNE: usize = 0;
const P_H: usize = 1;
const P_V: usize = 2;
const P_QUATRE: usize = 3;
const P_H_A: usize = 4;
const P_H_B: usize = 5;
const P_V_A: usize = 6;
const P_V_B: usize = 7;
const P_H4: usize = 8;

// Modes intra.
pub(super) const DC: u8 = 0;
pub(super) const V_PRED: u8 = 1;
pub(super) const D67: u8 = 8;
pub(super) const LISSE: u8 = 9;
pub(super) const LISSE_V: u8 = 10;
pub(super) const LISSE_H: u8 = 11;
pub(super) const CFL: u8 = 13;

// Tailles de transformée.
pub(super) const TX_4X4: usize = 0;
pub(super) const TX_16X16: usize = 2;
pub(super) const TX_32X32: usize = 3;
pub(super) const TX_16X32: usize = 9;
pub(super) const TX_32X16: usize = 10;
pub(super) const TX_16X64: usize = 17;
pub(super) const TX_64X16: usize = 18;

// Types de transformée.
pub(super) const DCT_DCT: u8 = 0;
pub(super) const IDTX: u8 = 9;
pub(super) const V_DCT: u8 = 10;
pub(super) const H_DCT: u8 = 11;
pub(super) const V_ADST: u8 = 12;
pub(super) const H_ADST: u8 = 13;
pub(super) const V_FLIPADST: u8 = 14;
pub(super) const H_FLIPADST: u8 = 15;

/// Classe d'un type de transformée : 0 (2D), 1 (horizontale seule), 2 (verticale seule).
pub(super) fn classe_tx(tt: u8) -> usize {
    match tt {
        V_DCT | V_ADST | V_FLIPADST => 2,
        H_DCT | H_ADST | H_FLIPADST => 1,
        _ => 0,
    }
}

pub(super) fn largeur_bloc(b: usize) -> usize {
    4 * t::NUM_4X4_BLOCKS_WIDE[b] as usize
}

pub(super) fn hauteur_bloc(b: usize) -> usize {
    4 * t::NUM_4X4_BLOCKS_HIGH[b] as usize
}

/// Paramètres de restauration d'une unité.
#[derive(Clone, Copy, Default)]
pub(super) struct UniteLr {
    pub type_: u8,
    pub wiener: [[i32; 3]; 2],
    pub sgr: u8,
    pub xqd: [i32; 2],
}

/// Bloc en cours (variables de décodage d'un bloc).
#[derive(Clone, Default)]
pub(super) struct Bloc {
    pub r: usize,
    pub c: usize,
    pub taille: usize,
    pub bw4: usize,
    pub bh4: usize,
    pub chroma: bool,
    pub dispo_h: bool,
    pub dispo_g: bool,
    pub dispo_h_c: bool,
    pub dispo_g_c: bool,
    pub saut: bool,
    pub seg: usize,
    pub sans_perte: bool,
    pub mode_y: u8,
    pub mode_uv: u8,
    pub angle_y: i32,
    pub angle_uv: i32,
    pub cfl: [i32; 2],
    pub pal: [usize; 2],
    pub couleurs: [[u16; 8]; 3],
    pub filtre: Option<u8>,
    pub tx: usize,
    /// Copie intra (use_intrabc, is_inter) et son vecteur (ligne, colonne).
    pub inter: bool,
    pub mv: [i32; 2],
}

pub(super) struct Decodeur {
    pub mi_cols: usize,
    pub mi_rows: usize,
    /// Pas des tableaux par bloc 4×4 (colonnes alignées sur les superblocs).
    pub mi_pas: usize,
    pub n_plans: usize,
    pub ss_x: usize,
    pub ss_y: usize,
    pub profondeur: u8,
    pub max: i32,
    pub sb128: bool,
    pub cdef: bool,
    pub filtre_bord: bool,
    pub filtre_intra: bool,
    pub plans: [Vec<u16>; 3],
    pub pas: [usize; 3],
    pub tailles: Vec<u8>,
    pub modes_y: Vec<u8>,
    pub modes_uv: Vec<u8>,
    pub sauts: Vec<u8>,
    pub txs: Vec<u8>,
    pub segs: Vec<u8>,
    pub pal_tailles: [Vec<u8>; 2],
    pub pal_couleurs: [Vec<[u16; 8]>; 2],
    pub dlf: Vec<[i8; 4]>,
    pub tx_types: Vec<u8>,
    /// Copie intra : blocs « inter » (IsInters), vecteurs, blocs déjà décodés.
    pub inters: Vec<u8>,
    pub mvs: Vec<[i32; 2]>,
    pub ecrits: Vec<u8>,
    /// Tailles des transformées pour le filtre de boucle, par plan, en blocs 4×4 du plan.
    pub lf_tx: [Vec<u8>; 3],
    /// Indice CDEF de chaque bloc 64×64 (−1 : pas de filtrage).
    pub cdef_idx: Vec<i8>,
    pub cdef_pas: usize,
    pub lr: [Vec<UniteLr>; 3],
    pub lr_cols: [usize; 3],
    pub lr_lignes: [usize; 3],
    haut_niveau: [Vec<u8>; 3],
    haut_dc: [Vec<u8>; 3],
    gauche_niveau: [Vec<u8>; 3],
    gauche_dc: [Vec<u8>; 3],
    /// BlockDecoded[plan][y + 1][x + 1].
    pub decode: [[[bool; 34]; 34]; 3],
    pub tuile: [usize; 4],
    pub q_courant: i32,
    dlf_courant: [i32; 4],
    lire_deltas: bool,
    ref_wiener: [[[i32; 3]; 2]; 3],
    ref_sgr: [[i32; 2]; 3],
    pub cdf: Box<Cdfs>,
    pub b: Bloc,
    pub quant: Vec<i32>,
    pub carte: [Vec<u8>; 2],
    pub type_plan: u8,
    pub max_luma: (usize, usize),
    prochaine_tuile: usize,
    /// Copie des paramètres d'image utiles aux blocs.
    pub f: Trame,
}

impl Decodeur {
    pub fn new(s: &Sequence, f: &Trame) -> Result<Decodeur, Erreur> {
        if (f.largeur_sr as u64) * (f.hauteur as u64) > crate::MAX_PIXELS {
            return Err(Erreur::TropGrand("image"));
        }
        let sb4 = if s.sb128 { 32 } else { 16 };
        let cols = f.mi_cols.next_multiple_of(sb4);
        let lignes = f.mi_rows.next_multiple_of(sb4);
        let n_plans = if s.mono { 1 } else { 3 };
        let (ss_x, ss_y) = (s.ss_x, s.ss_y);
        let pas = [cols * 4, (cols * 4) >> ss_x, (cols * 4) >> ss_x];
        let haut = [lignes * 4, (lignes * 4) >> ss_y, (lignes * 4) >> ss_y];
        let n = cols * lignes;
        let ecran = f.ecran;
        let mut lr_cols = [0; 3];
        let mut lr_lignes = [0; 3];
        let mut lr: [Vec<UniteLr>; 3] = Default::default();
        for p in 0..n_plans {
            if f.lr_type[p] != entete::RESTAURATION_AUCUNE {
                let (sx, sy) = if p == 0 { (0, 0) } else { (ss_x, ss_y) };
                let u = f.lr_taille[p];
                let unites = |taille: usize| ((taille + (u >> 1)) / u).max(1);
                lr_lignes[p] = unites((f.hauteur + ((1 << sy) >> 1)) >> sy);
                lr_cols[p] = unites((f.largeur_sr + ((1 << sx) >> 1)) >> sx);
                lr[p] = vec![UniteLr::default(); lr_lignes[p] * lr_cols[p]];
            }
        }
        let cdef_pas = cols / 16;
        Ok(Decodeur {
            mi_cols: f.mi_cols,
            mi_rows: f.mi_rows,
            mi_pas: cols,
            n_plans,
            ss_x,
            ss_y,
            profondeur: s.profondeur,
            max: (1 << s.profondeur) - 1,
            sb128: s.sb128,
            cdef: s.cdef,
            filtre_bord: s.filtre_bord,
            filtre_intra: s.filtre_intra,
            plans: std::array::from_fn(|k| if k < n_plans { vec![0u16; pas[k] * haut[k]] } else { Vec::new() }),
            pas,
            tailles: vec![0; n],
            modes_y: vec![0; n],
            modes_uv: vec![0; n],
            sauts: vec![0; n],
            txs: vec![0; n],
            segs: vec![0; n],
            pal_tailles: std::array::from_fn(|_| if ecran { vec![0; n] } else { Vec::new() }),
            pal_couleurs: std::array::from_fn(|_| if ecran { vec![[0; 8]; n] } else { Vec::new() }),
            dlf: if f.dlf { vec![[0; 4]; n] } else { Vec::new() },
            tx_types: vec![0; n],
            inters: if f.intrabc { vec![0; n] } else { Vec::new() },
            mvs: if f.intrabc { vec![[0; 2]; n] } else { Vec::new() },
            ecrits: if f.intrabc { vec![0; n] } else { Vec::new() },
            lf_tx: std::array::from_fn(|k| if k < n_plans { vec![0; n] } else { Vec::new() }),
            cdef_idx: vec![-1; cdef_pas * (lignes / 16)],
            cdef_pas,
            lr,
            lr_cols,
            lr_lignes,
            haut_niveau: std::array::from_fn(|_| vec![0; cols + 32]),
            haut_dc: std::array::from_fn(|_| vec![0; cols + 32]),
            gauche_niveau: std::array::from_fn(|_| vec![0; lignes + 32]),
            gauche_dc: std::array::from_fn(|_| vec![0; lignes + 32]),
            decode: [[[false; 34]; 34]; 3],
            tuile: [0; 4],
            q_courant: f.q_base,
            dlf_courant: [0; 4],
            lire_deltas: false,
            ref_wiener: [[[0; 3]; 2]; 3],
            ref_sgr: [[0; 2]; 3],
            cdf: Cdfs::initiales(f.q_base),
            b: Bloc::default(),
            quant: vec![0; 1024],
            carte: [vec![0; 64 * 64], vec![0; 64 * 64]],
            type_plan: 0,
            max_luma: (0, 0),
            prochaine_tuile: 0,
            f: f.clone(),
        })
    }

    /// Un groupe de tuiles ; vrai quand c'est le dernier de l'image.
    pub fn groupe_de_tuiles(&mut self, s: &Sequence, f: &Trame, d: &[u8]) -> Result<bool, Erreur> {
        let n_cols = f.cols_tuiles.len() - 1;
        let n = n_cols * (f.ligs_tuiles.len() - 1);
        let mut r = Lecteur::new(d);
        let (debut, fin) = if n > 1 && r.bit()? {
            let b = f.log2_tuiles;
            (r.lire(b)? as usize, r.lire(b)? as usize)
        } else {
            (0, n - 1)
        };
        if debut != self.prochaine_tuile || fin < debut || fin >= n {
            return inc("AV1 : groupe de tuiles inattendu");
        }
        let mut o = r.position().div_ceil(8);
        for num in debut..=fin {
            let taille = if num == fin {
                d.len() - o
            } else {
                let k = f.octets_taille;
                if d.len() - o < k {
                    return inc("AV1 : taille de tuile tronquée");
                }
                let mut v = 0usize;
                for i in 0..k {
                    v |= (d[o + i] as usize) << (8 * i);
                }
                o += k;
                v + 1
            };
            if taille > d.len() - o {
                return inc("AV1 : tuile plus longue que le groupe");
            }
            let (lt, ct) = (num / n_cols, num % n_cols);
            self.tuile = [f.ligs_tuiles[lt], f.ligs_tuiles[lt + 1], f.cols_tuiles[ct], f.cols_tuiles[ct + 1]];
            self.q_courant = f.q_base;
            self.cdf = Cdfs::initiales(f.q_base);
            let mut sy = Symboles::new(&d[o..o + taille], !f.sans_maj_cdf);
            self.decoder_tuile(&mut sy, s)?;
            o += taille;
        }
        self.prochaine_tuile = fin + 1;
        Ok(fin == n - 1)
    }

    /// Filtres de fin d'image (décodage, CDEF, superres, restauration),
    /// puis plans rendus (section 7.18).
    pub fn terminer(&mut self, s: &Sequence, f: &Trame) -> Result<Plans, Erreur> {
        self.filtre_boucle();
        let avant_cdef = self.cdef();
        let superres = f.largeur != f.largeur_sr;
        let restauration = f.lr_type.iter().any(|&t| t != entete::RESTAURATION_AUCUNE);
        let plans = std::mem::take(&mut self.plans);
        let cdef = if superres { self.superres(&plans, &self.pas) } else { Image { plans, pas: self.pas } };
        let mut fin = if restauration {
            let cur = match avant_cdef {
                Some(p) if superres => self.superres(&p, &self.pas),
                Some(p) => Image { plans: p, pas: self.pas },
                None => Image { plans: cdef.plans.clone(), pas: cdef.pas },
            };
            self.restauration(&cdef, &cur)
        } else {
            cdef
        };
        let (l, h) = (f.largeur_sr, f.hauteur);
        if let Some(g) = &f.grain {
            super::grain::appliquer(g, &mut fin, l, h, self.ss_x, self.ss_y, self.profondeur as u32, self.n_plans == 1, s.couleurs.matrice == 0);
        }
        let (lc, hc) = ((l + self.ss_x) >> self.ss_x, (h + self.ss_y) >> self.ss_y);
        let huit = self.profondeur == 8;
        let couper = |p: &Vec<u16>, pas: usize, l: usize, h: usize| -> Vec<u8> {
            let mut v = Vec::with_capacity(l * h * if huit { 1 } else { 2 });
            for y in 0..h {
                for &x in &p[y * pas..y * pas + l] {
                    if huit {
                        v.push(x as u8);
                    } else {
                        v.extend_from_slice(&x.to_le_bytes());
                    }
                }
            }
            v
        };
        let mono = self.n_plans == 1;
        Ok(Plans {
            largeur: l,
            hauteur: h,
            y: couper(&fin.plans[0], fin.pas[0], l, h),
            cb: if mono { Vec::new() } else { couper(&fin.plans[1], fin.pas[1], lc, hc) },
            cr: if mono { Vec::new() } else { couper(&fin.plans[2], fin.pas[2], lc, hc) },
            a: Vec::new(),
            sous_h: 1 << self.ss_x,
            sous_v: 1 << self.ss_y,
            profondeur: self.profondeur,
            couleurs: Some(s.couleurs),
            sar: sar(l, h, f.rendu),
            trame_seule: false,
        })
    }

    pub(super) fn dedans(&self, r: isize, c: isize) -> bool {
        let [r0, r1, c0, c1] = self.tuile;
        c >= c0 as isize && c < c1 as isize && r >= r0 as isize && r < r1 as isize
    }

    fn mi(&self, r: usize, c: usize) -> usize {
        r * self.mi_pas + c
    }

    fn decoder_tuile(&mut self, sy: &mut Symboles, s: &Sequence) -> Result<(), Erreur> {
        for p in 0..3 {
            self.haut_niveau[p].fill(0);
            self.haut_dc[p].fill(0);
        }
        self.dlf_courant = [0; 4];
        for p in 0..3 {
            self.ref_sgr[p] = [-32, 31];
            self.ref_wiener[p] = [[3, -7, 15]; 2];
        }
        let sb = if s.sb128 { B128X128 } else { B64X64 };
        let sb4 = t::NUM_4X4_BLOCKS_WIDE[sb] as usize;
        let [r0, r1, c0, c1] = self.tuile;
        for r in (r0..r1).step_by(sb4) {
            for p in 0..3 {
                self.gauche_niveau[p].fill(0);
                self.gauche_dc[p].fill(0);
            }
            for c in (c0..c1).step_by(sb4) {
                self.lire_deltas = self.f.dq;
                // clear_cdef
                let i = (r >> 4) * self.cdef_pas + (c >> 4);
                self.cdef_idx[i] = -1;
                if s.sb128 {
                    self.cdef_idx[i + 1] = -1;
                    self.cdef_idx[i + self.cdef_pas] = -1;
                    self.cdef_idx[i + self.cdef_pas + 1] = -1;
                }
                self.effacer_decodes(r, c, sb4);
                self.lire_lr(sy, r, c, sb);
                self.partition(sy, r, c, sb)?;
            }
        }
        Ok(())
    }

    /// clear_block_decoded_flags.
    fn effacer_decodes(&mut self, r: usize, c: usize, sb4: usize) {
        for p in 0..self.n_plans {
            let (sx, sy) = if p > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            let l4 = ((self.tuile[3] - c) >> sx) as isize;
            let h4 = ((self.tuile[1] - r) >> sy) as isize;
            for y in -1..=(sb4 >> sy) as isize {
                for x in -1..=(sb4 >> sx) as isize {
                    self.decode[p][(y + 1) as usize][(x + 1) as usize] = (y < 0 && x < l4) || (x < 0 && y < h4);
                }
            }
            self.decode[p][(sb4 >> sy) + 1][0] = false;
        }
    }

    fn partition(&mut self, sy: &mut Symboles, r: usize, c: usize, taille: usize) -> Result<(), Erreur> {
        if r >= self.mi_rows || c >= self.mi_cols {
            return Ok(());
        }
        let dispo_h = self.dedans(r as isize - 1, c as isize);
        let dispo_g = self.dedans(r as isize, c as isize - 1);
        let n4 = t::NUM_4X4_BLOCKS_WIDE[taille] as usize;
        let moitie = n4 >> 1;
        let quart = moitie >> 1;
        let lignes = r + moitie < self.mi_rows;
        let cols = c + moitie < self.mi_cols;
        let p = if taille < B8X8 {
            P_AUCUNE
        } else {
            let bsl = t::MI_WIDTH_LOG2[taille];
            let haut = dispo_h && t::MI_WIDTH_LOG2[self.tailles[self.mi(r - 1, c)] as usize] < bsl;
            let gauche = dispo_g && t::MI_HEIGHT_LOG2[self.tailles[self.mi(r, c - 1)] as usize] < bsl;
            let ctx = gauche as usize * 2 + haut as usize;
            let cdf: &mut [u16] = match bsl {
                1 => &mut self.cdf.part8[ctx],
                2 => &mut self.cdf.part16[ctx],
                3 => &mut self.cdf.part32[ctx],
                4 => &mut self.cdf.part64[ctx],
                _ => &mut self.cdf.part128[ctx],
            };
            if lignes && cols {
                sy.symbole(cdf)
            } else if cols || lignes {
                let pr = |k: usize| cdf[k] as u32 - if k > 0 { cdf[k - 1] as u32 } else { 0 };
                let mut somme = if cols {
                    pr(P_V) + pr(P_QUATRE) + pr(P_H_A) + pr(P_V_A) + pr(P_V_B)
                } else {
                    pr(P_H) + pr(P_QUATRE) + pr(P_H_A) + pr(P_H_B) + pr(P_V_A)
                };
                if taille != B128X128 {
                    somme += if cols { pr(P_H4 + 1) } else { pr(P_H4) };
                }
                let mut binaire = [((1u32 << 15).saturating_sub(somme)) as u16, 1 << 15, 0];
                if sy.symbole(&mut binaire) == 1 {
                    P_QUATRE
                } else if cols {
                    P_H
                } else {
                    P_V
                }
            } else {
                P_QUATRE
            }
        };
        let sous = t::PARTITION_SUBSIZE[p][taille] as usize;
        let sep = t::PARTITION_SUBSIZE[P_QUATRE][taille] as usize;
        if sous >= B_INVALIDE as usize || (sep >= B_INVALIDE as usize && p >= P_H_A) {
            return inc("AV1 : partition impossible");
        }
        match p {
            P_AUCUNE => self.bloc(sy, r, c, sous)?,
            P_H => {
                self.bloc(sy, r, c, sous)?;
                if lignes {
                    self.bloc(sy, r + moitie, c, sous)?;
                }
            }
            P_V => {
                self.bloc(sy, r, c, sous)?;
                if cols {
                    self.bloc(sy, r, c + moitie, sous)?;
                }
            }
            P_QUATRE => {
                self.partition(sy, r, c, sous)?;
                self.partition(sy, r, c + moitie, sous)?;
                self.partition(sy, r + moitie, c, sous)?;
                self.partition(sy, r + moitie, c + moitie, sous)?;
            }
            P_H_A => {
                self.bloc(sy, r, c, sep)?;
                self.bloc(sy, r, c + moitie, sep)?;
                self.bloc(sy, r + moitie, c, sous)?;
            }
            P_H_B => {
                self.bloc(sy, r, c, sous)?;
                self.bloc(sy, r + moitie, c, sep)?;
                self.bloc(sy, r + moitie, c + moitie, sep)?;
            }
            P_V_A => {
                self.bloc(sy, r, c, sep)?;
                self.bloc(sy, r + moitie, c, sep)?;
                self.bloc(sy, r, c + moitie, sous)?;
            }
            P_V_B => {
                self.bloc(sy, r, c, sous)?;
                self.bloc(sy, r, c + moitie, sep)?;
                self.bloc(sy, r + moitie, c + moitie, sep)?;
            }
            P_H4 => {
                for k in 0..4 {
                    if k < 3 || r + quart * 3 < self.mi_rows {
                        self.bloc(sy, r + quart * k, c, sous)?;
                    }
                }
            }
            _ => {
                for k in 0..4 {
                    if k < 3 || c + quart * 3 < self.mi_cols {
                        self.bloc(sy, r, c + quart * k, sous)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn bloc(&mut self, sy: &mut Symboles, r: usize, c: usize, taille: usize) -> Result<(), Erreur> {
        let bw4 = t::NUM_4X4_BLOCKS_WIDE[taille] as usize;
        let bh4 = t::NUM_4X4_BLOCKS_HIGH[taille] as usize;
        let chroma = if (bh4 == 1 && self.ss_y == 1 && r & 1 == 0) || (bw4 == 1 && self.ss_x == 1 && c & 1 == 0) { false } else { self.n_plans > 1 };
        let dispo_h = self.dedans(r as isize - 1, c as isize);
        let dispo_g = self.dedans(r as isize, c as isize - 1);
        let (mut dispo_h_c, mut dispo_g_c) = (false, false);
        if chroma {
            dispo_h_c = if self.ss_y == 1 && bh4 == 1 { self.dedans(r as isize - 2, c as isize) } else { dispo_h };
            dispo_g_c = if self.ss_x == 1 && bw4 == 1 { self.dedans(r as isize, c as isize - 2) } else { dispo_g };
            if t::SUBSAMPLED_SIZE[taille][self.ss_x][self.ss_y] == B_INVALIDE {
                return inc("AV1 : taille de bloc impossible pour la chrominance");
            }
        }
        self.b = Bloc { r, c, taille, bw4, bh4, chroma, dispo_h, dispo_g, dispo_h_c, dispo_g_c, ..Bloc::default() };
        self.infos_mode(sy)?;
        self.jetons_palette(sy);
        self.taille_tx(sy);
        if self.b.saut {
            self.effacer_contextes();
        }
        let (mode_y, mode_uv) = (self.b.mode_y, self.b.mode_uv);
        for y in 0..bh4 {
            let i = self.mi(r + y, c);
            self.modes_y[i..i + bw4].fill(mode_y);
            if chroma {
                self.modes_uv[i..i + bw4].fill(mode_uv);
            }
            if self.f.intrabc {
                self.ecrits[i..i + bw4].fill(1);
                if self.b.inter {
                    self.mvs[i..i + bw4].fill(self.b.mv);
                }
            }
        }
        if self.b.inter {
            self.predire_copie();
        }
        self.residu(sy)?;
        let b = &self.b;
        for y in 0..bh4 {
            let i = (r + y) * self.mi_pas + c;
            self.sauts[i..i + bw4].fill(b.saut as u8);
            if self.f.intrabc {
                self.inters[i..i + bw4].fill(b.inter as u8);
            }
            self.tailles[i..i + bw4].fill(taille as u8);
            self.segs[i..i + bw4].fill(b.seg as u8);
            if self.f.ecran {
                for k in 0..2 {
                    self.pal_tailles[k][i..i + bw4].fill(b.pal[k] as u8);
                    if b.pal[k] > 0 {
                        self.pal_couleurs[k][i..i + bw4].fill(b.couleurs[k]);
                    }
                }
            }
            if self.f.dlf {
                let d = self.dlf_courant.map(|v| v as i8);
                self.dlf[i..i + bw4].fill(d);
            }
        }
        Ok(())
    }

    /// reset_block_context.
    fn effacer_contextes(&mut self) {
        let b = &self.b;
        for p in 0..if b.chroma { 3 } else { 1 } {
            let (sx, sy) = if p > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            for i in b.c >> sx..(b.c + b.bw4) >> sx {
                self.haut_niveau[p][i] = 0;
                self.haut_dc[p][i] = 0;
            }
            for i in b.r >> sy..(b.r + b.bh4) >> sy {
                self.gauche_niveau[p][i] = 0;
                self.gauche_dc[p][i] = 0;
            }
        }
    }

    fn seg_actif(&self, k: usize) -> bool {
        self.f.seg && self.f.seg_actif[self.b.seg][k]
    }

    /// intra_frame_mode_info.
    fn infos_mode(&mut self, sy: &mut Symboles) -> Result<(), Erreur> {
        if self.f.seg_avant_saut {
            self.segment(sy);
        }
        // read_skip
        self.b.saut = if self.f.seg_avant_saut && self.seg_actif(6) {
            true
        } else {
            let (r, c) = (self.b.r, self.b.c);
            let mut ctx = 0;
            if self.b.dispo_h {
                ctx += self.sauts[self.mi(r - 1, c)] as usize;
            }
            if self.b.dispo_g {
                ctx += self.sauts[self.mi(r, c - 1)] as usize;
            }
            sy.symbole(&mut self.cdf.saut[ctx]) == 1
        };
        if !self.f.seg_avant_saut {
            self.segment(sy);
        }
        self.b.sans_perte = self.f.sans_perte[self.b.seg];
        self.lire_cdef(sy);
        let sb = if self.sb128 { B128X128 } else { B64X64 };
        let bord = self.b.taille == sb && self.b.saut;
        if !bord && self.lire_deltas {
            // read_delta_qindex
            let mut abs = sy.symbole(&mut self.cdf.delta_q) as i32;
            if abs == 3 {
                let n = sy.litteral(3) + 1;
                abs = sy.litteral(n) as i32 + (1 << n) + 1;
            }
            if abs != 0 {
                let signe = sy.litteral(1) == 1;
                let reduit = if signe { -abs } else { abs };
                self.q_courant = (self.q_courant + (reduit << self.f.dq_res)).clamp(1, 255);
            }
            // read_delta_lf
            if self.f.dlf {
                let n = if self.f.dlf_multi { if self.n_plans > 1 { 4 } else { 2 } } else { 1 };
                for i in 0..n {
                    let cdf = if self.f.dlf_multi { &mut self.cdf.delta_lf_multi[i] } else { &mut self.cdf.delta_lf };
                    let mut abs = sy.symbole(cdf) as i32;
                    if abs == 3 {
                        let n = sy.litteral(3) + 1;
                        abs = sy.litteral(n) as i32 + (1 << n) + 1;
                    }
                    if abs != 0 {
                        let signe = sy.litteral(1) == 1;
                        let reduit = if signe { -abs } else { abs };
                        self.dlf_courant[i] = (self.dlf_courant[i] + (reduit << self.f.dlf_res)).clamp(-63, 63);
                    }
                }
            }
        }
        self.lire_deltas = false;
        if self.f.intrabc && sy.symbole(&mut self.cdf.intrabc) == 1 {
            self.b.inter = true;
            return self.vecteur_copie(sy);
        }
        let (r, c) = (self.b.r, self.b.c);
        let haut = t::INTRA_MODE_CONTEXT[if self.b.dispo_h { self.modes_y[self.mi(r - 1, c)] as usize } else { 0 }] as usize;
        let gauche = t::INTRA_MODE_CONTEXT[if self.b.dispo_g { self.modes_y[self.mi(r, c - 1)] as usize } else { 0 }] as usize;
        self.b.mode_y = sy.symbole(&mut self.cdf.y_mode[haut][gauche]) as u8;
        let taille = self.b.taille;
        if taille >= B8X8 && (V_PRED..=D67).contains(&self.b.mode_y) {
            self.b.angle_y = sy.symbole(&mut self.cdf.angle[self.b.mode_y as usize - 1]) as i32 - 3;
        }
        if self.b.chroma {
            let y = self.b.mode_y as usize;
            let (bw, bh) = (largeur_bloc(taille), hauteur_bloc(taille));
            let cfl = if self.b.sans_perte { t::SUBSAMPLED_SIZE[taille][self.ss_x][self.ss_y] as usize == B4X4 } else { bw.max(bh) <= 32 };
            self.b.mode_uv = if cfl { sy.symbole(&mut self.cdf.uv_cfl[y]) } else { sy.symbole(&mut self.cdf.uv_sans_cfl[y]) } as u8;
            if self.b.mode_uv == CFL {
                let signes = sy.symbole(&mut self.cdf.cfl_signe);
                let (su, sv) = ((signes + 1) / 3, (signes + 1) % 3);
                if su != 0 {
                    let a = sy.symbole(&mut self.cdf.cfl_alpha[(su - 1) * 3 + sv]) as i32 + 1;
                    self.b.cfl[0] = if su == 1 { -a } else { a };
                }
                if sv != 0 {
                    let a = sy.symbole(&mut self.cdf.cfl_alpha[(sv - 1) * 3 + su]) as i32 + 1;
                    self.b.cfl[1] = if sv == 1 { -a } else { a };
                }
            }
            if taille >= B8X8 && (V_PRED..=D67).contains(&self.b.mode_uv) {
                self.b.angle_uv = sy.symbole(&mut self.cdf.angle[self.b.mode_uv as usize - 1]) as i32 - 3;
            }
        }
        if taille >= B8X8 && largeur_bloc(taille) <= 64 && hauteur_bloc(taille) <= 64 && self.f.ecran {
            self.infos_palette(sy);
        }
        // filter_intra_mode_info
        if self.filtre_intra && self.b.mode_y == DC && self.b.pal[0] == 0 && largeur_bloc(taille).max(hauteur_bloc(taille)) <= 32 && sy.symbole(&mut self.cdf.filtre[taille]) == 1 {
            self.b.filtre = Some(sy.symbole(&mut self.cdf.filtre_mode) as u8);
        }
        Ok(())
    }

    /// intra_segment_id.
    fn segment(&mut self, sy: &mut Symboles) {
        if !self.f.seg {
            self.b.seg = 0;
            return;
        }
        let (r, c) = (self.b.r, self.b.c);
        let (dh, dg) = (self.b.dispo_h, self.b.dispo_g);
        let hg = if dh && dg { self.segs[self.mi(r - 1, c - 1)] as i32 } else { -1 };
        let h = if dh { self.segs[self.mi(r - 1, c)] as i32 } else { -1 };
        let g = if dg { self.segs[self.mi(r, c - 1)] as i32 } else { -1 };
        let pred = if h == -1 {
            g.max(0)
        } else if g == -1 || hg == h {
            h
        } else {
            g
        };
        if self.b.saut {
            self.b.seg = pred as usize;
            return;
        }
        let ctx = if hg < 0 {
            0
        } else if hg == h && hg == g {
            2
        } else if hg == h || hg == g || h == g {
            1
        } else {
            0
        };
        let diff = sy.symbole(&mut self.cdf.segment[ctx]) as i32;
        let max = self.f.seg_dernier as i32 + 1;
        let v = neg_deinterleave(diff, pred, max);
        // Hors des segments actifs : 0, comme libdav1d (`decode_b`).
        self.b.seg = if (0..max).contains(&v) { v as usize } else { 0 };
    }

    /// read_cdef.
    fn lire_cdef(&mut self, sy: &mut Symboles) {
        if self.b.saut || self.f.tout_sans_perte_code || !self.cdef || self.f.intrabc {
            return;
        }
        let (r, c) = (self.b.r & !15, self.b.c & !15);
        let i = (r >> 4) * self.cdef_pas + (c >> 4);
        if self.cdef_idx[i] == -1 {
            let v = sy.litteral(self.f.cdef_bits) as i8;
            let (w4, h4) = (self.b.bw4, self.b.bh4);
            for y in (r..r + h4).step_by(16) {
                for x in (c..c + w4).step_by(16) {
                    self.cdef_idx[(y >> 4) * self.cdef_pas + (x >> 4)] = v;
                }
            }
        }
    }
}

impl Decodeur {
    /// palette_mode_info.
    fn infos_palette(&mut self, sy: &mut Symboles) {
        let taille = self.b.taille;
        let bctx = (t::MI_WIDTH_LOG2[taille] + t::MI_HEIGHT_LOG2[taille]) as usize - 2;
        let bd = self.profondeur as u32;
        let (r, c) = (self.b.r, self.b.c);
        if self.b.mode_y == DC {
            let mut ctx = 0;
            if self.b.dispo_h && self.pal_tailles[0][self.mi(r - 1, c)] > 0 {
                ctx += 1;
            }
            if self.b.dispo_g && self.pal_tailles[0][self.mi(r, c - 1)] > 0 {
                ctx += 1;
            }
            if sy.symbole(&mut self.cdf.pal_y_mode[bctx][ctx]) == 1 {
                let n = sy.symbole(&mut self.cdf.pal_y_taille[bctx]) + 2;
                let mut v = self.couleurs_avec_cache(sy, 0, n);
                let mut idx = v.1;
                if idx < n {
                    let mut bits = bd - 3 + sy.litteral(2);
                    while idx < n {
                        let delta = sy.litteral(bits) as i32 + 1;
                        v.0[idx] = (v.0[idx - 1] as i32 + delta).min(self.max) as u16;
                        let plage = (1 << bd) - v.0[idx] as i32 - 1;
                        bits = bits.min(ceil_log2(plage));
                        idx += 1;
                    }
                }
                v.0[..n].sort_unstable();
                self.b.pal[0] = n;
                self.b.couleurs[0] = v.0;
            }
        }
        if self.b.chroma && self.b.mode_uv == DC {
            let ctx = (self.b.pal[0] > 0) as usize;
            if sy.symbole(&mut self.cdf.pal_uv_mode[ctx]) == 1 {
                let n = sy.symbole(&mut self.cdf.pal_uv_taille[bctx]) + 2;
                let mut v = self.couleurs_avec_cache(sy, 1, n);
                let mut idx = v.1;
                if idx < n {
                    let mut bits = bd - 3 + sy.litteral(2);
                    while idx < n {
                        let delta = sy.litteral(bits) as i32;
                        v.0[idx] = (v.0[idx - 1] as i32 + delta).min(self.max) as u16;
                        let plage = (1 << bd) - v.0[idx] as i32;
                        bits = bits.min(ceil_log2(plage));
                        idx += 1;
                    }
                }
                v.0[..n].sort_unstable();
                self.b.couleurs[1] = v.0;
                let mut cv = [0u16; 8];
                if sy.litteral(1) == 1 {
                    let max = 1i32 << bd;
                    let bits = bd - 4 + sy.litteral(2);
                    cv[0] = sy.litteral(bd) as u16;
                    for idx in 1..n {
                        let mut delta = sy.litteral(bits) as i32;
                        if delta != 0 && sy.litteral(1) == 1 {
                            delta = -delta;
                        }
                        let mut val = cv[idx - 1] as i32 + delta;
                        if val < 0 {
                            val += max;
                        }
                        if val >= max {
                            val -= max;
                        }
                        cv[idx] = val.clamp(0, self.max) as u16;
                    }
                } else {
                    for c in cv.iter_mut().take(n) {
                        *c = sy.litteral(bd) as u16;
                    }
                }
                self.b.couleurs[2] = cv;
                self.b.pal[1] = n;
            }
        }
    }

    /// Couleurs reprises du cache (get_palette_cache), puis la première
    /// couleur explicite ; rend les couleurs et leur nombre.
    fn couleurs_avec_cache(&mut self, sy: &mut Symboles, plan: usize, n: usize) -> ([u16; 8], usize) {
        let (r, c) = (self.b.r, self.b.c);
        let n_haut = if (r * 4) % 64 != 0 { self.pal_tailles[plan][self.mi(r - 1, c)] as usize } else { 0 };
        let n_gauche = if self.b.dispo_g { self.pal_tailles[plan][self.mi(r, c - 1)] as usize } else { 0 };
        let haut = if n_haut > 0 { self.pal_couleurs[plan][self.mi(r - 1, c)] } else { [0; 8] };
        let gauche = if n_gauche > 0 { self.pal_couleurs[plan][self.mi(r, c - 1)] } else { [0; 8] };
        let mut cache = [0u16; 16];
        let (mut ih, mut ig, mut nc) = (0, 0, 0);
        let ajouter = |cache: &mut [u16; 16], nc: &mut usize, v: u16| {
            if *nc == 0 || v != cache[*nc - 1] {
                cache[*nc] = v;
                *nc += 1;
            }
        };
        while ih < n_haut && ig < n_gauche {
            let (a, g) = (haut[ih], gauche[ig]);
            if g < a {
                ajouter(&mut cache, &mut nc, g);
                ig += 1;
            } else {
                ajouter(&mut cache, &mut nc, a);
                ih += 1;
                if g == a {
                    ig += 1;
                }
            }
        }
        for &v in &haut[ih..n_haut] {
            ajouter(&mut cache, &mut nc, v);
        }
        for &v in &gauche[ig..n_gauche] {
            ajouter(&mut cache, &mut nc, v);
        }
        let mut couleurs = [0u16; 8];
        let mut idx = 0;
        for &v in &cache[..nc] {
            if idx >= n {
                break;
            }
            if sy.litteral(1) == 1 {
                couleurs[idx] = v;
                idx += 1;
            }
        }
        if idx < n {
            couleurs[idx] = sy.litteral(self.profondeur as u32) as u16;
            idx += 1;
        }
        (couleurs, idx)
    }

    /// palette_tokens.
    fn jetons_palette(&mut self, sy: &mut Symboles) {
        let taille = self.b.taille;
        let (bh, bw) = (hauteur_bloc(taille), largeur_bloc(taille));
        let eh = bh.min((self.mi_rows - self.b.r) * 4);
        let el = bw.min((self.mi_cols - self.b.c) * 4);
        for k in 0..2 {
            let n = self.b.pal[k];
            if n == 0 {
                continue;
            }
            let (mut bh, mut bw, mut eh, mut el) = (bh, bw, eh, el);
            if k == 1 {
                bh >>= self.ss_y;
                bw >>= self.ss_x;
                eh >>= self.ss_y;
                el >>= self.ss_x;
                if bw < 4 {
                    bw += 2;
                    el += 2;
                }
                if bh < 4 {
                    bh += 2;
                    eh += 2;
                }
            }
            let mut carte = std::mem::take(&mut self.carte[k]);
            carte[0] = sy.ns(n as u32) as u8;
            for i in 1..eh + el - 1 {
                for j in ((i + 1).saturating_sub(eh)..=i.min(el - 1)).rev() {
                    let (hash, ordre) = contexte_couleur(&carte, i - j, j, n);
                    let ctx = t::PALETTE_COLOR_CONTEXT[hash].max(0) as usize;
                    let cdf: &mut [u16] = match n {
                        2 => &mut self.cdf.pal2[k][ctx],
                        3 => &mut self.cdf.pal3[k][ctx],
                        4 => &mut self.cdf.pal4[k][ctx],
                        5 => &mut self.cdf.pal5[k][ctx],
                        6 => &mut self.cdf.pal6[k][ctx],
                        7 => &mut self.cdf.pal7[k][ctx],
                        _ => &mut self.cdf.pal8[k][ctx],
                    };
                    carte[(i - j) * 64 + j] = ordre[sy.symbole(cdf)];
                }
            }
            for i in 0..eh {
                let v = carte[i * 64 + el - 1];
                carte[i * 64 + el..i * 64 + bw].fill(v);
            }
            for i in eh..bh {
                carte.copy_within((eh - 1) * 64..(eh - 1) * 64 + bw, i * 64);
            }
            self.carte[k] = carte;
        }
    }

    /// read_block_tx_size.
    fn taille_tx(&mut self, sy: &mut Symboles) {
        let taille = self.b.taille;
        if self.f.tx_mode == entete::TX_AU_CHOIX && taille > B4X4 && self.b.inter && !self.b.saut && !self.b.sans_perte {
            self.tailles_variables(sy);
            return;
        }
        let choix = !self.b.saut || !self.b.inter;
        self.b.tx = if self.b.sans_perte {
            TX_4X4
        } else {
            let max_rect = t::MAX_TX_SIZE_RECT[taille] as usize;
            let max_prof = t::MAX_TX_DEPTH[taille];
            let mut tx = max_rect;
            if taille > B4X4 && choix && self.f.tx_mode == entete::TX_AU_CHOIX {
                let ctx = self.contexte_profondeur(max_rect);
                let prof = match max_prof {
                    4 => sy.symbole(&mut self.cdf.tx64[ctx]),
                    3 => sy.symbole(&mut self.cdf.tx32[ctx]),
                    2 => sy.symbole(&mut self.cdf.tx16[ctx]),
                    _ => sy.symbole(&mut self.cdf.tx8[ctx]),
                };
                for _ in 0..prof {
                    tx = t::SPLIT_TX_SIZE[tx] as usize;
                }
            }
            tx
        };
        let (r, c, bw4) = (self.b.r, self.b.c, self.b.bw4);
        for y in 0..self.b.bh4 {
            let i = (r + y) * self.mi_pas + c;
            self.txs[i..i + bw4].fill(self.b.tx as u8);
        }
    }

    /// get_tx_size.
    fn tx_plan(&self, plan: usize) -> usize {
        if plan == 0 {
            return self.b.tx;
        }
        let uv = t::MAX_TX_SIZE_RECT[t::SUBSAMPLED_SIZE[self.b.taille][self.ss_x][self.ss_y] as usize] as usize;
        if t::TX_WIDTH[uv] == 64 || t::TX_HEIGHT[uv] == 64 {
            if t::TX_WIDTH[uv] == 16 {
                return TX_16X32;
            }
            if t::TX_HEIGHT[uv] == 16 {
                return TX_32X16;
            }
            return TX_32X32;
        }
        uv
    }

    /// residual.
    fn residu(&mut self, sy: &mut Symboles) -> Result<(), Erreur> {
        let taille = self.b.taille;
        let lc = (largeur_bloc(taille) >> 6).max(1);
        let hc = (hauteur_bloc(taille) >> 6).max(1);
        let morceau = if lc > 1 || hc > 1 { B64X64 } else { taille };
        for cy in 0..hc {
            for cx in 0..lc {
                for plan in 0..if self.b.chroma { 3 } else { 1 } {
                    if plan == 0 && self.b.inter && !self.b.sans_perte {
                        let ps = t::SUBSAMPLED_SIZE[morceau][0][0] as usize;
                        let (w, h) = (largeur_bloc(ps), hauteur_bloc(ps));
                        self.arbre_tx(sy, (self.b.c + (cx << 4)) * 4, (self.b.r + (cy << 4)) * 4, w, h)?;
                        continue;
                    }
                    let tx = if self.b.sans_perte { TX_4X4 } else { self.tx_plan(plan) };
                    let pas_x = (t::TX_WIDTH[tx] >> 2) as usize;
                    let pas_y = (t::TX_HEIGHT[tx] >> 2) as usize;
                    let (sx, sy_) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
                    let ps = t::SUBSAMPLED_SIZE[morceau][sx][sy_] as usize;
                    let n4l = t::NUM_4X4_BLOCKS_WIDE[ps] as usize;
                    let n4h = t::NUM_4X4_BLOCKS_HIGH[ps] as usize;
                    let bx = (self.b.c >> sx) * 4;
                    let by = (self.b.r >> sy_) * 4;
                    for y in (0..n4h).step_by(pas_y) {
                        for x in (0..n4l).step_by(pas_x) {
                            self.bloc_tx(sy, plan, bx, by, tx, x + ((cx << 4) >> sx), y + ((cy << 4) >> sy_))?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// transform_block.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn bloc_tx(&mut self, sy: &mut Symboles, plan: usize, bx: usize, by: usize, tx: usize, x: usize, y: usize) -> Result<(), Erreur> {
        let (x0, y0) = (bx + 4 * x, by + 4 * y);
        let (sx, ssy) = if plan > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
        let lig = (y0 << ssy) >> 2;
        let col = (x0 << sx) >> 2;
        let masque = if self.sb128 { 31 } else { 15 };
        let (sbr, sbc) = ((lig & masque) >> ssy, (col & masque) >> sx);
        let pas_x = (t::TX_WIDTH[tx] >> 2) as usize;
        let pas_y = (t::TX_HEIGHT[tx] >> 2) as usize;
        if x0 >= (self.mi_cols * 4) >> sx || y0 >= (self.mi_rows * 4) >> ssy {
            return Ok(());
        }
        if self.b.inter {
            // Prédiction faite pour tout le bloc (copie intra).
        } else if self.b.pal[(plan > 0) as usize] > 0 {
            self.predire_palette(plan, x0, y0, x, y, tx);
        } else {
            let cfl = plan > 0 && self.b.mode_uv == CFL;
            let mode = if plan == 0 {
                self.b.mode_y
            } else if cfl {
                DC
            } else {
                self.b.mode_uv
            };
            let gauche = (if plan == 0 { self.b.dispo_g } else { self.b.dispo_g_c }) || x > 0;
            let haut = (if plan == 0 { self.b.dispo_h } else { self.b.dispo_h_c }) || y > 0;
            let haut_droite = self.decode[plan][sbr][sbc + pas_x + 1];
            let bas_gauche = self.decode[plan][sbr + pas_y + 1][sbc];
            self.predire_intra(plan, x0, y0, gauche, haut, haut_droite, bas_gauche, mode, t::TX_WIDTH_LOG2[tx] as u32, t::TX_HEIGHT_LOG2[tx] as u32);
            if cfl {
                self.cfl(plan, x0, y0, tx);
            }
        }
        if plan == 0 && !self.b.inter {
            self.max_luma = (x0 + pas_x * 4, y0 + pas_y * 4);
        }
        if !self.b.saut {
            let eob = self.coefficients(sy, plan, x0, y0, tx);
            if eob > 0 {
                self.reconstruire(plan, x0, y0, tx, eob);
            }
        }
        let pas = self.mi_pas;
        for i in 0..pas_y {
            let o = ((lig >> ssy) + i) * pas + (col >> sx);
            self.lf_tx[plan][o..o + pas_x].fill(tx as u8);
            self.decode[plan][sbr + i + 1][sbc + 1..sbc + 1 + pas_x].fill(true);
        }
        Ok(())
    }

    /// get_tx_set.
    fn ensemble_tx(&self, tx: usize) -> usize {
        let haut = t::TX_SIZE_SQR_UP[tx] as usize;
        if self.b.inter {
            return if haut > TX_32X32 {
                0
            } else if self.f.tx_reduit || haut == TX_32X32 {
                3
            } else if t::TX_SIZE_SQR[tx] as usize == TX_16X16 {
                2
            } else {
                1
            };
        }
        if haut >= TX_32X32 {
            0
        } else if self.f.tx_reduit || t::TX_SIZE_SQR[tx] as usize == TX_16X16 {
            2
        } else {
            1
        }
    }

    /// compute_tx_type.
    fn type_tx(&self, plan: usize, tx: usize, x4: usize, y4: usize) -> u8 {
        if self.b.sans_perte || t::TX_SIZE_SQR_UP[tx] as usize > TX_32X32 {
            return DCT_DCT;
        }
        if plan == 0 {
            return self.tx_types[y4 * self.mi_pas + x4];
        }
        if self.b.inter {
            let x = self.b.c.max(x4 << self.ss_x);
            let y = self.b.r.max(y4 << self.ss_y);
            let tt = self.tx_types[y * self.mi_pas + x];
            return if t::TX_TYPE_IN_SET_INTER[self.ensemble_tx(tx)][tt as usize] == 0 { DCT_DCT } else { tt };
        }
        let tt = t::MODE_TO_TXFM[self.b.mode_uv as usize];
        if t::TX_TYPE_IN_SET_INTRA[self.ensemble_tx(tx)][tt as usize] == 0 {
            return DCT_DCT;
        }
        tt
    }

    /// coeffs : rend la position de fin.
    fn coefficients(&mut self, sy: &mut Symboles, plan: usize, x0: usize, y0: usize, tx: usize) -> usize {
        let (x4, y4) = (x0 >> 2, y0 >> 2);
        let w4 = (t::TX_WIDTH[tx] >> 2) as usize;
        let h4 = (t::TX_HEIGHT[tx] >> 2) as usize;
        let tx_ctx = (t::TX_SIZE_SQR[tx] as usize + t::TX_SIZE_SQR_UP[tx] as usize + 1) >> 1;
        let pt = (plan > 0) as usize;
        let seg_eob = if tx == TX_16X64 || tx == TX_64X16 { 512 } else { (t::TX_WIDTH[tx] as usize * t::TX_HEIGHT[tx] as usize).min(1024) };
        self.quant[..seg_eob].fill(0);
        let mut eob = 0;
        let mut cul = 0u32;
        let mut dc_cat = 0u8;
        let (mut max_x4, mut max_y4) = (self.mi_cols, self.mi_rows);
        if plan > 0 {
            max_x4 >>= self.ss_x;
            max_y4 >>= self.ss_y;
        }
        // all_zero
        let ctx = {
            let (w, h) = (t::TX_WIDTH[tx] as usize, t::TX_HEIGHT[tx] as usize);
            let bs = t::SUBSAMPLED_SIZE[self.b.taille][if plan > 0 { self.ss_x } else { 0 }][if plan > 0 { self.ss_y } else { 0 }] as usize;
            let (bw, bh) = (largeur_bloc(bs), hauteur_bloc(bs));
            if plan == 0 {
                let (mut haut, mut gauche) = (0u8, 0u8);
                for k in 0..w4 {
                    if x4 + k < max_x4 {
                        haut = haut.max(self.haut_niveau[plan][x4 + k]);
                    }
                }
                for k in 0..h4 {
                    if y4 + k < max_y4 {
                        gauche = gauche.max(self.gauche_niveau[plan][y4 + k]);
                    }
                }
                if bw == w && bh == h {
                    0
                } else if haut == 0 && gauche == 0 {
                    1
                } else if haut == 0 || gauche == 0 {
                    2 + (haut.max(gauche) > 3) as usize
                } else if haut.max(gauche) <= 3 {
                    4
                } else if haut.min(gauche) <= 3 {
                    5
                } else {
                    6
                }
            } else {
                let (mut haut, mut gauche) = (0u8, 0u8);
                for k in 0..w4 {
                    if x4 + k < max_x4 {
                        haut |= self.haut_niveau[plan][x4 + k] | self.haut_dc[plan][x4 + k];
                    }
                }
                for k in 0..h4 {
                    if y4 + k < max_y4 {
                        gauche |= self.gauche_niveau[plan][y4 + k] | self.gauche_dc[plan][y4 + k];
                    }
                }
                7 + (haut != 0) as usize + (gauche != 0) as usize + if bw * bh > w * h { 3 } else { 0 }
            }
        };
        if sy.symbole(&mut self.cdf.txb_saut[tx_ctx][ctx]) == 1 {
            if plan == 0 {
                for j in 0..h4 {
                    let o = (y4 + j) * self.mi_pas + x4;
                    self.tx_types[o..o + w4].fill(DCT_DCT);
                }
            }
        } else {
            if plan == 0 {
                self.lire_type_tx(sy, x4, y4, tx);
            }
            let tt = self.type_tx(plan, tx, x4, y4);
            self.type_plan = tt;
            let scan = balayage(tx, tt);
            let classe = classe_tx(tt);
            let multi = (t::TX_WIDTH_LOG2[tx] as usize).min(5) + (t::TX_HEIGHT_LOG2[tx] as usize).min(5) - 4;
            let c2 = (classe != 0) as usize;
            let pt_eob = 1 + match multi {
                0 => sy.symbole(&mut self.cdf.eob16[pt][c2]),
                1 => sy.symbole(&mut self.cdf.eob32[pt][c2]),
                2 => sy.symbole(&mut self.cdf.eob64[pt][c2]),
                3 => sy.symbole(&mut self.cdf.eob128[pt][c2]),
                4 => sy.symbole(&mut self.cdf.eob256[pt][c2]),
                5 => sy.symbole(&mut self.cdf.eob512[pt]),
                _ => sy.symbole(&mut self.cdf.eob1024[pt]),
            };
            eob = if pt_eob < 2 { pt_eob } else { (1 << (pt_eob - 2)) + 1 };
            if pt_eob >= 3 {
                if sy.symbole(&mut self.cdf.eob_extra[tx_ctx][pt][pt_eob - 3]) == 1 {
                    eob += 1 << (pt_eob - 3);
                }
                for i in 1..pt_eob - 2 {
                    if sy.litteral(1) == 1 {
                        eob += 1 << (pt_eob - 3 - i);
                    }
                }
            }
            eob = eob.min(seg_eob);
            let adj = t::ADJUSTED_TX_SIZE[tx] as usize;
            let bwl = t::TX_WIDTH_LOG2[adj] as usize;
            let largeur = 1usize << bwl;
            let hauteur = t::TX_HEIGHT[adj] as usize;
            let tx_ctx_br = tx_ctx.min(3);
            for c in (0..eob).rev() {
                let pos = scan[c] as usize;
                let lig = pos >> bwl;
                let col = pos - (lig << bwl);
                let mut niveau = if c == eob - 1 {
                    let ctx = if c == 0 {
                        0
                    } else if c <= (hauteur << bwl) / 8 {
                        1
                    } else if c <= (hauteur << bwl) / 4 {
                        2
                    } else {
                        3
                    };
                    sy.symbole(&mut self.cdf.base_eob[tx_ctx][pt][ctx]) as i32 + 1
                } else {
                    let mut mag = 0;
                    for o in &t::SIG_REF_DIFF_OFFSET[classe] {
                        let (rl, rc) = (lig + o[0] as usize, col + o[1] as usize);
                        if rl < hauteur && rc < largeur {
                            mag += self.quant[(rl << bwl) + rc].abs().min(3);
                        }
                    }
                    let mut ctx = ((mag + 1) >> 1).min(4) as usize;
                    if classe == 0 {
                        ctx = if lig == 0 && col == 0 { 0 } else { ctx + t::COEFF_BASE_CTX_OFFSET[tx][lig.min(4)][col.min(4)] as usize };
                    } else {
                        let idx = if classe == 2 { lig } else { col };
                        ctx += t::COEFF_BASE_POS_CTX_OFFSET[idx.min(2)] as usize;
                    }
                    sy.symbole(&mut self.cdf.base[tx_ctx][pt][ctx]) as i32
                };
                if niveau > 2 {
                    let mut mag = 0;
                    for o in &t::MAG_REF_OFFSET_WITH_TX_CLASS[classe] {
                        let (rl, rc) = (lig + o[0] as usize, col + o[1] as usize);
                        if rl < hauteur && rc < largeur {
                            mag += self.quant[rl * largeur + rc].min(15);
                        }
                    }
                    let mag = ((mag + 1) >> 1).min(6) as usize;
                    let ctx = if pos == 0 {
                        mag
                    } else if match classe {
                        0 => lig < 2 && col < 2,
                        1 => col == 0,
                        _ => lig == 0,
                    } {
                        mag + 7
                    } else {
                        mag + 14
                    };
                    for _ in 0..4 {
                        let br = sy.symbole(&mut self.cdf.br[tx_ctx_br][pt][ctx]) as i32;
                        niveau += br;
                        if br < 3 {
                            break;
                        }
                    }
                }
                self.quant[pos] = niveau;
            }
            for (c, &pos) in scan.iter().enumerate().take(eob) {
                let pos = pos as usize;
                let mut v = self.quant[pos] as i64;
                let signe = if v != 0 {
                    if c == 0 {
                        let mut d = 0i32;
                        for k in 0..w4 {
                            if x4 + k < max_x4 {
                                d += [0, -1, 1][self.haut_dc[plan][x4 + k] as usize];
                            }
                        }
                        for k in 0..h4 {
                            if y4 + k < max_y4 {
                                d += [0, -1, 1][self.gauche_dc[plan][y4 + k] as usize];
                            }
                        }
                        let ctx = match d.signum() {
                            -1 => 1,
                            1 => 2,
                            _ => 0,
                        };
                        sy.symbole(&mut self.cdf.dc_signe[pt][ctx]) == 1
                    } else {
                        sy.litteral(1) == 1
                    }
                } else {
                    false
                };
                if v > 14 {
                    let mut longueur = 0;
                    loop {
                        longueur += 1;
                        if sy.litteral(1) == 1 || longueur > 32 {
                            break;
                        }
                    }
                    let mut x = 1i64;
                    for _ in 0..longueur - 1 {
                        x = (x << 1) | sy.litteral(1) as i64;
                    }
                    v = x + 14;
                }
                if pos == 0 && v > 0 {
                    dc_cat = if signe { 1 } else { 2 };
                }
                let v = (v & 0xFFFFF) as i32;
                cul += v as u32;
                self.quant[pos] = if signe { -v } else { v };
            }
            cul = cul.min(63);
        }
        for i in 0..w4 {
            self.haut_niveau[plan][x4 + i] = cul as u8;
            self.haut_dc[plan][x4 + i] = dc_cat;
        }
        for i in 0..h4 {
            self.gauche_niveau[plan][y4 + i] = cul as u8;
            self.gauche_dc[plan][y4 + i] = dc_cat;
        }
        eob
    }

    /// transform_type : type de transformée d'un bloc de luminance.
    fn lire_type_tx(&mut self, sy: &mut Symboles, x4: usize, y4: usize, tx: usize) {
        let ens = self.ensemble_tx(tx);
        let q = if self.f.seg { self.f.qindex_seg(self.b.seg) } else { self.f.q_base };
        let tt = if ens > 0 && q > 0 {
            let dir = match self.b.filtre {
                Some(m) => t::FILTER_INTRA_MODE_TO_INTRA_DIR[m as usize],
                None => self.b.mode_y,
            } as usize;
            let sqr = t::TX_SIZE_SQR[tx] as usize;
            if self.b.inter {
                match ens {
                    1 => t::TX_TYPE_INTER_INV_SET1[sy.symbole(&mut self.cdf.inter_tx1[sqr])],
                    2 => t::TX_TYPE_INTER_INV_SET2[sy.symbole(&mut self.cdf.inter_tx2)],
                    _ => t::TX_TYPE_INTER_INV_SET3[sy.symbole(&mut self.cdf.inter_tx3[sqr])],
                }
            } else if ens == 1 {
                t::TX_TYPE_INTRA_INV_SET1[sy.symbole(&mut self.cdf.tx_type1[sqr][dir])]
            } else {
                t::TX_TYPE_INTRA_INV_SET2[sy.symbole(&mut self.cdf.tx_type2[sqr][dir])]
            }
        } else {
            DCT_DCT
        };
        let (w4, h4) = ((t::TX_WIDTH[tx] >> 2) as usize, (t::TX_HEIGHT[tx] >> 2) as usize);
        for j in 0..h4 {
            let o = (y4 + j) * self.mi_pas + x4;
            self.tx_types[o..o + w4].fill(tt);
        }
    }

    /// read_lr.
    fn lire_lr(&mut self, sy: &mut Symboles, r: usize, c: usize, taille: usize) {
        if self.f.intrabc {
            return;
        }
        let w = t::NUM_4X4_BLOCKS_WIDE[taille] as usize;
        let h = t::NUM_4X4_BLOCKS_HIGH[taille] as usize;
        for p in 0..self.n_plans {
            if self.f.lr_type[p] == entete::RESTAURATION_AUCUNE {
                continue;
            }
            let (sx, ssy) = if p > 0 { (self.ss_x, self.ss_y) } else { (0, 0) };
            let u = self.f.lr_taille[p];
            let (lignes, cols) = (self.lr_lignes[p], self.lr_cols[p]);
            let l0 = (r * (4 >> ssy)).div_ceil(u);
            let l1 = lignes.min(((r + h) * (4 >> ssy)).div_ceil(u));
            let (num, den) = if self.f.denom != 8 { ((4 >> sx) * self.f.denom, u * 8) } else { (4 >> sx, u) };
            let c0 = (c * num).div_ceil(den);
            let c1 = cols.min(((c + w) * num).div_ceil(den));
            for ul in l0..l1 {
                for uc in c0..c1 {
                    self.unite_lr(sy, p, ul * cols + uc);
                }
            }
        }
    }

    /// read_lr_unit.
    fn unite_lr(&mut self, sy: &mut Symboles, p: usize, i: usize) {
        let type_ = match self.f.lr_type[p] {
            entete::RESTAURATION_WIENER => {
                if sy.symbole(&mut self.cdf.wiener) == 1 {
                    entete::RESTAURATION_WIENER
                } else {
                    entete::RESTAURATION_AUCUNE
                }
            }
            entete::RESTAURATION_SGR => {
                if sy.symbole(&mut self.cdf.sgr) == 1 {
                    entete::RESTAURATION_SGR
                } else {
                    entete::RESTAURATION_AUCUNE
                }
            }
            _ => sy.symbole(&mut self.cdf.restauration) as u8,
        };
        let mut u = UniteLr { type_, ..UniteLr::default() };
        if type_ == entete::RESTAURATION_WIENER {
            for passe in 0..2 {
                let premier = if p > 0 { 1 } else { 0 };
                for j in premier..3 {
                    let min = t::WIENER_TAPS_MIN[j] as i32;
                    let max = t::WIENER_TAPS_MAX[j] as i32;
                    let k = t::WIENER_TAPS_K[j] as u32;
                    let v = sous_exp_ref(sy, min, max + 1, k, self.ref_wiener[p][passe][j]);
                    u.wiener[passe][j] = v;
                    self.ref_wiener[p][passe][j] = v;
                }
            }
        } else if type_ == entete::RESTAURATION_SGR {
            let ens = sy.litteral(4) as usize;
            u.sgr = ens as u8;
            for k in 0..2 {
                let rayon = t::SGR_PARAMS[ens][k * 2];
                let min = t::SGRPROJ_XQD_MIN[k] as i32;
                let max = t::SGRPROJ_XQD_MAX[k] as i32;
                let v = if rayon != 0 {
                    sous_exp_ref(sy, min, max + 1, 4, self.ref_sgr[p][k])
                } else if k == 1 {
                    ((1 << 7) - self.ref_sgr[p][0]).clamp(min, max)
                } else {
                    0
                };
                u.xqd[k] = v;
                self.ref_sgr[p][k] = v;
            }
        }
        if let Some(d) = self.lr[p].get_mut(i) {
            *d = u;
        }
    }
}

/// decode_signed_subexp_with_ref_bool.
fn sous_exp_ref(sy: &mut Symboles, bas: i32, haut: i32, k: u32, r: i32) -> i32 {
    let mx = haut - bas;
    let r = r - bas;
    // decode_subexp_bool
    let v = {
        let (mut i, mut mk) = (0u32, 0i32);
        loop {
            let b2 = if i > 0 { k + i - 1 } else { k };
            let a = 1i32 << b2;
            if mx <= mk + 3 * a {
                break sy.ns((mx - mk) as u32) as i32 + mk;
            }
            if sy.litteral(1) == 1 {
                i += 1;
                mk += a;
            } else {
                break sy.litteral(b2) as i32 + mk;
            }
        }
    };
    let x = if (r << 1) <= mx { recentrer(r, v) } else { mx - 1 - recentrer(mx - 1 - r, v) };
    x + bas
}

fn recentrer(r: i32, v: i32) -> i32 {
    if v > 2 * r {
        v
    } else if v & 1 == 1 {
        r - ((v + 1) >> 1)
    } else {
        r + (v >> 1)
    }
}

fn ceil_log2(x: i32) -> u32 {
    if x < 2 {
        return 0;
    }
    32 - ((x - 1) as u32).leading_zeros()
}

/// get_palette_color_context : (ColorContextHash, ColorOrder).
fn contexte_couleur(carte: &[u8], r: usize, c: usize, n: usize) -> (usize, [u8; 8]) {
    let mut scores = [0usize; 8];
    let mut ordre = [0u8, 1, 2, 3, 4, 5, 6, 7];
    if c > 0 {
        scores[carte[r * 64 + c - 1] as usize] += 2;
    }
    if r > 0 && c > 0 {
        scores[carte[(r - 1) * 64 + c - 1] as usize] += 1;
    }
    if r > 0 {
        scores[carte[(r - 1) * 64 + c] as usize] += 2;
    }
    for i in 0..3 {
        let mut max = scores[i];
        let mut imax = i;
        for (j, &v) in scores.iter().enumerate().take(n).skip(i + 1) {
            if v > max {
                max = v;
                imax = j;
            }
        }
        if imax != i {
            let o = ordre[imax];
            for k in (i + 1..=imax).rev() {
                scores[k] = scores[k - 1];
                ordre[k] = ordre[k - 1];
            }
            scores[i] = max;
            ordre[i] = o;
        }
    }
    // Palette_Color_Hash_Multipliers : 1, 2, 2.
    let hash = scores[0] + scores[1] * 2 + scores[2] * 2;
    (hash, ordre)
}

/// get_scan.
fn balayage(tx: usize, tt: u8) -> &'static [u16] {
    match tx {
        TX_16X64 => return &t::DEFAULT_SCAN_16X32,
        TX_64X16 => return &t::DEFAULT_SCAN_32X16,
        _ => {}
    }
    if t::TX_SIZE_SQR_UP[tx] == 4 {
        return &t::DEFAULT_SCAN_32X32;
    }
    let classe = if tt == IDTX { 0 } else { classe_tx(tt) };
    match (classe, tx) {
        (2, 0) => &t::MROW_SCAN_4X4,
        (2, 5) => &t::MROW_SCAN_4X8,
        (2, 6) => &t::MROW_SCAN_8X4,
        (2, 1) => &t::MROW_SCAN_8X8,
        (2, 7) => &t::MROW_SCAN_8X16,
        (2, 8) => &t::MROW_SCAN_16X8,
        (2, 2) => &t::MROW_SCAN_16X16,
        (2, 13) => &t::MROW_SCAN_4X16,
        (2, _) => &t::MROW_SCAN_16X4,
        (1, 0) => &t::MCOL_SCAN_4X4,
        (1, 5) => &t::MCOL_SCAN_4X8,
        (1, 6) => &t::MCOL_SCAN_8X4,
        (1, 1) => &t::MCOL_SCAN_8X8,
        (1, 7) => &t::MCOL_SCAN_8X16,
        (1, 8) => &t::MCOL_SCAN_16X8,
        (1, 2) => &t::MCOL_SCAN_16X16,
        (1, 13) => &t::MCOL_SCAN_4X16,
        (1, _) => &t::MCOL_SCAN_16X4,
        (_, 0) => &t::DEFAULT_SCAN_4X4,
        (_, 5) => &t::DEFAULT_SCAN_4X8,
        (_, 6) => &t::DEFAULT_SCAN_8X4,
        (_, 1) => &t::DEFAULT_SCAN_8X8,
        (_, 7) => &t::DEFAULT_SCAN_8X16,
        (_, 8) => &t::DEFAULT_SCAN_16X8,
        (_, 2) => &t::DEFAULT_SCAN_16X16,
        (_, 9) => &t::DEFAULT_SCAN_16X32,
        (_, 10) => &t::DEFAULT_SCAN_32X16,
        (_, 13) => &t::DEFAULT_SCAN_4X16,
        (_, 14) => &t::DEFAULT_SCAN_16X4,
        (_, 15) => &t::DEFAULT_SCAN_8X32,
        (_, 16) => &t::DEFAULT_SCAN_32X8,
        _ => &t::DEFAULT_SCAN_32X32,
    }
}

fn neg_deinterleave(diff: i32, r: i32, max: i32) -> i32 {
    if r == 0 {
        return diff;
    }
    if r >= max - 1 {
        return max - diff - 1;
    }
    if 2 * r < max {
        if diff <= 2 * r {
            return if diff & 1 == 1 { r + ((diff + 1) >> 1) } else { r - (diff >> 1) };
        }
        diff
    } else {
        if diff <= 2 * (max - r - 1) {
            return if diff & 1 == 1 { r + ((diff + 1) >> 1) } else { r - (diff >> 1) };
        }
        max - (diff + 1)
    }
}

/// Proportions des pixels comme ffmpeg (`libdav1d.c`) : hauteur × largeur
/// rendue ÷ (largeur × hauteur rendue).
fn sar(l: usize, h: usize, rendu: (u32, u32)) -> Option<(u32, u32)> {
    let (n, d) = (h as u64 * rendu.0 as u64, l as u64 * rendu.1 as u64);
    if n == d || n == 0 || d == 0 {
        return None;
    }
    let g = pgcd(n, d);
    let (n, d) = (n / g, d / g);
    Some((u32::try_from(n).ok()?, u32::try_from(d).ok()?))
}

fn pgcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        pgcd(b, a % b)
    }
}

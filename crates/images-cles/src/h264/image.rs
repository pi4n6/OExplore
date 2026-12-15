//! Décodage des macroblocs d'une tranche I (norme H.264, 7.3.5 et 8.3 à 8.5),
//! dans une image progressive, une trame (image en trames séparées) ou une
//! image MBAFF (paires de macroblocs, chacune d'image ou de trame) ; de 8 à
//! 14 bits, monochrome, 4:2:0, 4:2:2 ou 4:4:4 (Cb et Cr codés comme la
//! luminance), macroblocs sans perte (transformée contournée, prédiction
//! DPCM du profil High 4:4:4 Predictive).
//!
//! Dans une image MBAFF, les voisins d'un macrobloc sont pris dans l'image
//! telle qu'elle est disposée : pour un macrobloc de trame, les lignes de
//! même parité (tableau 6-4 de la norme, qui revient à cette géométrie).
//!
//! Là où ffmpeg s'écarte de la norme, la crate fait comme lui (l'image
//! affichée est la même qu'avec ffmpeg) :
//! - avec qpprime_y_zero_transform_bypass_flag, la mise à l'échelle des
//!   coefficients non DC est l'identité à QP' nul, pour chaque composante
//!   (une chrominance dont QP'C n'est pas nul reste mise à l'échelle, même
//!   transformée contournée ; une chrominance à QP'C nul ne l'est pas, même
//!   transformée appliquée) ;
//! - les deux écarts que ffmpeg reproduit pour les flux de x264 antérieurs
//!   à la version 151 (`Contexte::x264`) : contextes de coded_block_flag des
//!   blocs 8×8 en 4:4:4 CABAC, prédiction DPCM 8×8 sur références non filtrées.

use super::bits::Bits;
use super::cabac::Cabac;
use super::intra::{self, Voisins};
use super::params::{Matrices, Pps, Sps};
use super::tables::*;
use crate::Erreur;

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Genre {
    #[default]
    I4x4,
    I8x8,
    I16x16,
    Pcm,
}

/// Format des échantillons : chroma_format_idc et profondeur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// 0 monochrome, 1 4:2:0, 2 4:2:2, 3 4:4:4.
    pub idc: u32,
    /// Bits par échantillon, de 8 à 14.
    pub bd: u32,
}

impl Format {
    /// Largeur et hauteur d'un macrobloc dans un plan de chrominance (MbWidthC, MbHeightC).
    pub fn mb_c(&self) -> (usize, usize) {
        match self.idc {
            0 => (0, 0),
            1 => (8, 8),
            2 => (8, 16),
            _ => (16, 16),
        }
    }
    pub fn max(&self) -> i32 {
        (1 << self.bd) - 1
    }
    /// QpBdOffset.
    pub fn decalage(&self) -> i32 {
        6 * (self.bd as i32 - 8)
    }
    /// Chrominance codée à part (4:2:0, 4:2:2), avec DC et mode propres.
    fn chroma_propre(&self) -> bool {
        matches!(self.idc, 1 | 2)
    }
}

/// QP'C d'une composante de chrominance pour un QP'Y (8.5.8, tableau 8-15).
pub fn qp_chroma(qp_y: i32, decalage_c: i32, f: Format) -> i32 {
    let off = f.decalage();
    let qpi = (qp_y - off + decalage_c).clamp(-off, 51);
    if qpi < 0 {
        qpi + off
    } else {
        CHROMA_QP[qpi as usize] as i32 + off
    }
}

/// Ce qu'un macrobloc décodé laisse à ses voisins et au filtre.
#[derive(Clone, Copy)]
pub struct InfoMb {
    /// Numéro de tranche + 1 ; 0 : pas encore décodé.
    pub tranche: u32,
    pub genre: Genre,
    pub t8: bool,
    /// QP'Y du filtre : celui du macrobloc, 0 pour I_PCM (comme ffmpeg, qui
    /// prend QP' nul, et non QPY nul comme la norme : l'écart ne se voit
    /// qu'au-delà de 8 bits).
    pub qp: i32,
    /// QP'C de Cb et de Cr du filtre, tirés de `qp`.
    pub qpc: [i32; 2],
    /// Mode de prédiction de chaque bloc 4×4 (ordre luma4x4BlkIdx) ; 2 (DC) hors I_NxN.
    pub modes: [u8; 16],
    /// Coefficients non nuls par bloc 4×4 : luminance (0 à 15), Cb (16 à 31),
    /// Cr (32 à 47) ; en 4:2:0 et 4:2:2, les blocs de chrominance dans l'ordre
    /// chroma4x4BlkIdx, en 4:4:4 dans l'ordre luma4x4BlkIdx.
    pub nz: [u8; 48],
    pub cbp: u8,
    pub mode_chroma: u8,
    pub dqp: bool,
    /// coded_block_flag des blocs DC : luminance 16×16, puis Cb et Cr (DC de
    /// chrominance, ou DC 16×16 en 4:4:4).
    pub dc: [bool; 3],
    /// Macrobloc de trame (paire de trame d'une image MBAFF, ou image en trames).
    pub champ: bool,
}

impl Default for InfoMb {
    fn default() -> InfoMb {
        InfoMb { tranche: 0, genre: Genre::I4x4, t8: false, qp: 0, qpc: [0; 2], modes: [2; 16], nz: [0; 48], cbp: 0, mode_chroma: 0, dqp: false, dc: [false; 3], champ: false }
    }
}

/// Position (x, y) en pixels du bloc 4×4 d'indice luma4x4BlkIdx.
const BX: [usize; 16] = [0, 4, 0, 4, 8, 12, 8, 12, 0, 4, 0, 4, 8, 12, 8, 12];
const BY: [usize; 16] = [0, 0, 4, 4, 0, 0, 4, 4, 8, 8, 12, 12, 8, 8, 12, 12];
/// Indice du bloc 4×4 en (x/4, y/4).
const BLK: [[usize; 4]; 4] = [[0, 1, 4, 5], [2, 3, 6, 7], [8, 9, 12, 13], [10, 11, 14, 15]];
/// DC de chrominance 4:2:2 : bloc 4×4 (chroma4x4BlkIdx) du n-ième coefficient
/// (matrice c de 8.5.11.1 : c0 c2 / c1 c5 / c3 c6 / c4 c7).
const DC422: [usize; 8] = [0, 2, 1, 4, 6, 3, 5, 7];

/// ctxBlockCat (tableau 9-42) par composante (Y, Cb, Cr en 4:4:4) : DC
/// 16×16, AC 16×16, 4×4, 8×8.
const CAT: [[usize; 3]; 4] = [[0, 6, 10], [1, 7, 11], [2, 8, 12], [5, 9, 13]];
/// ctxIdxOffset + ctxIdxBlockCatOffset par ctxBlockCat (tableaux 9-34 et 9-40) :
/// coded_block_flag, significant_coeff_flag et last_significant_coeff_flag
/// (macroblocs d'image, de trame), coeff_abs_level_minus1.
const CBF: [usize; 14] = [85, 89, 93, 97, 101, 1012, 460, 464, 468, 1016, 472, 476, 480, 1020];
const SIG: [[usize; 14]; 2] = [[105, 120, 134, 149, 152, 402, 484, 499, 513, 660, 528, 543, 557, 718], [277, 292, 306, 321, 324, 436, 776, 791, 805, 675, 820, 835, 849, 733]];
const LAST: [[usize; 14]; 2] = [[166, 181, 195, 210, 213, 417, 572, 587, 601, 690, 616, 631, 645, 748], [338, 353, 367, 382, 385, 451, 864, 879, 893, 699, 908, 923, 937, 757]];
const ABS: [usize; 14] = [227, 237, 247, 257, 266, 426, 952, 962, 972, 708, 982, 992, 1002, 766];

/// Bloc voisin : dans le macrobloc courant, dans un autre, ou absent.
#[derive(Clone, Copy)]
enum Voisin {
    Courant(usize),
    Autre(usize, usize),
    Absent,
}

/// LevelScale des listes Intra (Y, Cb, Cr), par qP % 6 et position (raster).
pub struct Echelles {
    l4: [[[i32; 16]; 6]; 3],
    l8: [[[i32; 64]; 6]; 3],
}

#[allow(clippy::needless_range_loop)]
pub fn echelles(m: &Matrices) -> Echelles {
    let mut e = Echelles { l4: [[[0; 16]; 6]; 3], l8: [[[0; 64]; 6]; 3] };
    for liste in 0..3 {
        for q in 0..6 {
            for k in 0..16 {
                let pos = ZIGZAG4[k];
                let (i, j) = (pos / 4, pos % 4);
                let n = if i % 2 == 0 && j % 2 == 0 { 0 } else if i % 2 == 1 && j % 2 == 1 { 1 } else { 2 };
                e.l4[liste][q][pos] = m.m4[liste][k] as i32 * NORM4[q][n];
            }
            for k in 0..64 {
                let pos = ZIGZAG8[k];
                let (i, j) = (pos / 8, pos % 8);
                let n = if i % 4 == 0 && j % 4 == 0 {
                    0
                } else if i % 2 == 1 && j % 2 == 1 {
                    1
                } else if i % 4 == 2 && j % 4 == 2 {
                    2
                } else if (i % 4 == 0 && j % 2 == 1) || (i % 2 == 1 && j % 4 == 0) {
                    3
                } else if (i % 4 == 0 && j % 4 == 2) || (i % 4 == 2 && j % 4 == 0) {
                    4
                } else {
                    5
                };
                // Listes 8×8 Intra Y, Cb, Cr : rangs 0, 2, 4.
                e.l8[liste][q][pos] = m.m8[2 * liste][k] as i32 * NORM8[q][n];
            }
        }
    }
    e
}

pub enum Lecteur<'a> {
    Cavlc(Bits<'a>),
    Cabac(Box<Cabac<'a>>),
}

/// Image en cours de décodage : plans complets (multiples d'un macrobloc)
/// et macroblocs. Un échantillon par `u16`, quelle que soit la profondeur.
pub struct Image {
    pub l: usize,
    /// Hauteur en macroblocs de l'image décodée (d'une trame en trames séparées).
    pub h: usize,
    pub f: Format,
    pub y: Vec<u16>,
    /// Vides en monochrome.
    pub cb: Vec<u16>,
    pub cr: Vec<u16>,
    pub mbs: Vec<InfoMb>,
    /// (disable_deblocking_filter_idc, FilterOffsetA, FilterOffsetB) par tranche.
    pub filtres: Vec<(u32, i32, i32)>,
    /// Image MBAFF : macroblocs par paires (haut, bas), d'image ou de trame.
    pub mbaff: bool,
    /// Trame d'une image en trames séparées : tous les macroblocs sont de trame.
    pub champ: bool,
}

/// Coefficients d'un macrobloc, en ordre de balayage ; par composante
/// (luminance, puis Cb et Cr en 4:4:4).
struct Coeffs {
    dc: [[i32; 16]; 3],
    ac: [[[i32; 16]; 16]; 3],
    c8: [[[i32; 64]; 4]; 3],
    /// Chrominance 4:2:0 et 4:2:2 : DC (4 ou 8) et AC (4 ou 8 blocs).
    dc_c: [[i32; 8]; 2],
    ac_c: [[[i32; 16]; 8]; 2],
}

/// Macrobloc courant pendant son analyse.
struct Local {
    genre: Genre,
    t8: bool,
    modes: [u8; 16],
    nz: [u8; 48],
    cbp: u8,
    dc: [bool; 3],
}

/// Paramètres de la tranche utiles aux macroblocs.
pub struct Contexte<'p> {
    pub sps: &'p Sps,
    pub pps: &'p Pps,
    pub echelles: &'p Echelles,
    pub tranche: u32,
    /// QP'Y courant (prédiction de mb_qp_delta).
    pub qp: i32,
    /// Version de x264 annoncée par le flux (SEI), comme `x264_build` de
    /// ffmpeg : en deçà de 151, ffmpeg reproduit deux écarts de x264.
    pub x264: Option<u32>,
}

impl Contexte<'_> {
    fn ancien_x264(&self) -> bool {
        self.x264.is_some_and(|v| v < 151)
    }
}

fn vlc(b: &mut Bits, lens: &[u8], codes: &[u8]) -> Result<usize, Erreur> {
    for (i, (&l, &c)) in lens.iter().zip(codes).enumerate() {
        if l > 0 && b.voir(l as u32) == c as u32 {
            b.sauter(l as usize)?;
            return Ok(i);
        }
    }
    Err(Erreur::Incoherent("code CAVLC inconnu"))
}

/// residual_block_cavlc : coefficients 0..max (ordre de balayage) ; rend
/// TotalCoeff. `nc` : −1 DC de chrominance 4:2:0, −2 DC de chrominance 4:2:2.
fn cavlc(b: &mut Bits, nc: i32, out: &mut [i32], max: usize) -> Result<u8, Erreur> {
    let (tc, t1) = if nc == -1 {
        let i = vlc(b, &CHROMA_DC_TOKEN_LEN, &CHROMA_DC_TOKEN_BITS)?;
        (i / 4, i % 4)
    } else if nc == -2 {
        let i = vlc(b, &CHROMA422_DC_TOKEN_LEN, &CHROMA422_DC_TOKEN_BITS)?;
        (i / 4, i % 4)
    } else if nc >= 8 {
        let code = b.bits(6)? as usize;
        if code == 3 {
            (0, 0)
        } else {
            ((code >> 2) + 1, code & 3)
        }
    } else {
        let t = if nc < 2 { 0 } else if nc < 4 { 1 } else { 2 };
        let i = vlc(b, &COEFF_TOKEN_LEN[t], &COEFF_TOKEN_BITS[t])?;
        (i / 4, i % 4)
    };
    if t1 > tc || tc > max {
        return Err(Erreur::Incoherent("coeff_token incohérent"));
    }
    if tc == 0 {
        return Ok(0);
    }
    let mut niveaux = [0i32; 16];
    let mut suffixe = if tc > 10 && t1 < 3 { 1u32 } else { 0 };
    for (i, niveau) in niveaux.iter_mut().enumerate().take(tc) {
        if i < t1 {
            *niveau = if b.bit()? == 1 { -1 } else { 1 };
            continue;
        }
        let mut prefixe = 0u32;
        while b.bit()? == 0 {
            prefixe += 1;
            if prefixe > 28 {
                return Err(Erreur::Incoherent("level_prefix démesuré"));
            }
        }
        let taille = if prefixe == 14 && suffixe == 0 { 4 } else if prefixe >= 15 { prefixe - 3 } else { suffixe };
        let mut code = (prefixe.min(15) as i64) << suffixe;
        if taille > 0 {
            code += b.bits(taille)? as i64;
        }
        if prefixe >= 15 && suffixe == 0 {
            code += 15;
        }
        if prefixe >= 16 {
            code += (1i64 << (prefixe - 3)) - 4096;
        }
        if i == t1 && t1 < 3 {
            code += 2;
        }
        let v = if code % 2 == 0 { (code + 2) >> 1 } else { (-code - 1) >> 1 };
        *niveau = v.clamp(i32::MIN as i64 / 2, i32::MAX as i64 / 2) as i32;
        if suffixe == 0 {
            suffixe = 1;
        }
        if v.abs() > (3i64 << (suffixe - 1)) && suffixe < 6 {
            suffixe += 1;
        }
    }
    let mut zeros = 0usize;
    if tc < max {
        zeros = match nc {
            -1 => vlc(b, &CHROMA_DC_TZ_LEN[tc - 1], &CHROMA_DC_TZ_BITS[tc - 1])?,
            -2 => vlc(b, &CHROMA422_DC_TZ_LEN[tc - 1], &CHROMA422_DC_TZ_BITS[tc - 1])?,
            _ => vlc(b, &TOTAL_ZEROS_LEN[tc - 1], &TOTAL_ZEROS_BITS[tc - 1])?,
        };
        if zeros > max - tc {
            return Err(Erreur::Incoherent("total_zeros incohérent"));
        }
    }
    let mut runs = [0usize; 16];
    let mut reste = zeros;
    for run in runs.iter_mut().take(tc - 1) {
        if reste > 0 {
            let r = vlc(b, &RUN_LEN[reste.min(7) - 1], &RUN_BITS[reste.min(7) - 1])?;
            if r > reste {
                return Err(Erreur::Incoherent("run_before incohérent"));
            }
            *run = r;
            reste -= r;
        }
    }
    runs[tc - 1] = reste;
    let mut n: isize = -1;
    for i in (0..tc).rev() {
        n += runs[i] as isize + 1;
        out[n as usize] = niveaux[i];
    }
    Ok(tc as u8)
}

/// residual_block_cabac. `cbf` : ctxIdxInc de coded_block_flag, ou `None`
/// (bloc 8×8 hors 4:4:4, drapeau déduit). `nc8` : NumC8x8 (DC de
/// chrominance). Rend (codé, nombre de coefficients non nuls).
#[allow(clippy::too_many_arguments)]
fn cabac_bloc(c: &mut Cabac, cat: usize, cbf: Option<usize>, out: &mut [i32], max: usize, champ: bool, nc8: usize) -> Result<(bool, u8), Erreur> {
    if let Some(inc) = cbf {
        if c.decision(CBF[cat] + inc) == 0 {
            return Ok((false, 0));
        }
    }
    let (sig_b, last_b, abs_b) = (SIG[champ as usize][cat], LAST[champ as usize][cat], ABS[cat]);
    let huit = max == 64;
    let sig8 = if champ { &SIG_8X8_CHAMP } else { &SIG_8X8 };
    let mut sig = [false; 64];
    let mut n = max;
    let mut i = 0;
    while i + 1 < n {
        let (is, il) = if cat == 3 {
            let k = (i / nc8).min(2);
            (k, k)
        } else if huit {
            (sig8[i] as usize, LAST_8X8[i] as usize)
        } else {
            (i, i)
        };
        if c.decision(sig_b + is) == 1 {
            sig[i] = true;
            if c.decision(last_b + il) == 1 {
                n = i + 1;
                break;
            }
        }
        i += 1;
    }
    sig[n - 1] = true;
    let (mut eq1, mut gt1, mut compte) = (0usize, 0usize, 0u8);
    for i in (0..n).rev() {
        if !sig[i] {
            continue;
        }
        let inc0 = if gt1 != 0 { 0 } else { (1 + eq1).min(4) };
        let mut prefixe = 0u32;
        if c.decision(abs_b + inc0) == 1 {
            prefixe = 1;
            let inc = 5 + gt1.min(4 - (cat == 3) as usize);
            while prefixe < 14 && c.decision(abs_b + inc) == 1 {
                prefixe += 1;
            }
        }
        let mut abs = prefixe as i64;
        if prefixe == 14 {
            let (mut k, mut suffixe) = (0u32, 0i64);
            while c.contournement() == 1 {
                suffixe += 1i64 << k;
                k += 1;
                if k > 30 {
                    return Err(Erreur::Incoherent("CABAC : niveau démesuré"));
                }
            }
            while k > 0 {
                k -= 1;
                suffixe += (c.contournement() as i64) << k;
            }
            abs += suffixe;
        }
        let v = (abs + 1).min(i32::MAX as i64 / 2) as i32;
        out[i] = if c.contournement() == 1 { -v } else { v };
        if abs == 0 {
            eq1 += 1;
        } else {
            gt1 += 1;
        }
        compte += 1;
    }
    c.verifier()?;
    Ok((true, compte))
}

fn sature(v: i64) -> i32 {
    v.clamp(-(1 << 21), 1 << 21) as i32
}

/// Facteur de mise à l'échelle d'un coefficient 4×4 à la manière de ffmpeg
/// (LevelScale4x4 << (qP / 6 + 2) ; l'identité, 64, à qP nul sans perte) :
/// d = (c × facteur + 32) >> 6 est la formule de 8.5.12.1.
fn facteur4(ls: i32, qp: i32, ident: bool) -> i64 {
    if ident && qp == 0 {
        64
    } else {
        (ls as i64) << (qp / 6 + 2)
    }
}

fn facteur8(ls: i32, qp: i32, ident: bool) -> i64 {
    if ident && qp == 0 {
        64
    } else {
        (ls as i64) << (qp / 6)
    }
}

fn q(c: i32, facteur: i64) -> i32 {
    sature((c as i64 * facteur + 32) >> 6)
}

/// Transformée inverse 4×4 (8.5.12.2), en place ; résultat (x + 32) >> 6.
fn idct4(d: &mut [i32; 16]) {
    for i in 0..4 {
        let r = &mut d[4 * i..4 * i + 4];
        let (e0, e1, e2, e3) = (r[0] + r[2], r[0] - r[2], (r[1] >> 1) - r[3], r[1] + (r[3] >> 1));
        r.copy_from_slice(&[e0 + e3, e1 + e2, e1 - e2, e0 - e3]);
    }
    for j in 0..4 {
        let (f0, f1, f2, f3) = (d[j], d[4 + j], d[8 + j], d[12 + j]);
        let (g0, g1, g2, g3) = (f0 + f2, f0 - f2, (f1 >> 1) - f3, f1 + (f3 >> 1));
        d[j] = (g0 + g3 + 32) >> 6;
        d[4 + j] = (g1 + g2 + 32) >> 6;
        d[8 + j] = (g1 - g2 + 32) >> 6;
        d[12 + j] = (g0 - g3 + 32) >> 6;
    }
}

fn idct8_1d(v: [i32; 8]) -> [i32; 8] {
    let a0 = v[0] + v[4];
    let a4 = v[0] - v[4];
    let a2 = (v[2] >> 1) - v[6];
    let a6 = v[2] + (v[6] >> 1);
    let b0 = a0 + a6;
    let b2 = a4 + a2;
    let b4 = a4 - a2;
    let b6 = a0 - a6;
    let a1 = -v[3] + v[5] - v[7] - (v[7] >> 1);
    let a3 = v[1] + v[7] - v[3] - (v[3] >> 1);
    let a5 = -v[1] + v[7] + v[5] + (v[5] >> 1);
    let a7 = v[3] + v[5] + v[1] + (v[1] >> 1);
    let b1 = a1 + (a7 >> 2);
    let b7 = a7 - (a1 >> 2);
    let b3 = a3 + (a5 >> 2);
    let b5 = (a3 >> 2) - a5;
    [b0 + b7, b2 + b5, b4 + b3, b6 + b1, b6 - b1, b4 - b3, b2 - b5, b0 - b7]
}

/// Transformée inverse 8×8 (8.5.13.2), en place ; résultat (x + 32) >> 6.
fn idct8(d: &mut [i32; 64]) {
    for i in 0..8 {
        let mut r = [0i32; 8];
        r.copy_from_slice(&d[8 * i..8 * i + 8]);
        d[8 * i..8 * i + 8].copy_from_slice(&idct8_1d(r));
    }
    for j in 0..8 {
        let c = idct8_1d(std::array::from_fn(|i| d[8 * i + j]));
        for i in 0..8 {
            d[8 * i + j] = (c[i] + 32) >> 6;
        }
    }
}

/// Prédiction DPCM d'un résidu sans perte (8.5.15) : cumul vertical (mode
/// 0) ou horizontal (mode 1) d'un bloc `l` × `h` en raster.
fn dpcm(r: &mut [i32], l: usize, h: usize, horizontal: bool) {
    if horizontal {
        for j in 0..h {
            for i in 1..l {
                r[j * l + i] += r[j * l + i - 1];
            }
        }
    } else {
        for j in 1..h {
            for i in 0..l {
                r[j * l + i] += r[(j - 1) * l + i];
            }
        }
    }
}

/// Ajoute un résidu `l` × `h` (raster) au plan : avec écrêtage à `max`, ou,
/// transformée contournée, modulo la taille d'un échantillon de ffmpeg (un
/// octet à 8 bits, deux au-delà), qui n'écrête pas l'addition sans perte (un
/// flux conforme reste dans les bornes ; un flux qui en sort donne ainsi la
/// même image qu'avec ffmpeg).
#[allow(clippy::too_many_arguments)]
fn ajouter(p: &mut [u16], o: usize, s: usize, l: usize, h: usize, r: &[i32], max: i32, contourne: bool) {
    let module = if max > 255 { 1 << 16 } else { 1 << 8 };
    for j in 0..h {
        for i in 0..l {
            let k = o + j * s + i;
            let v = p[k] as i32 + r[j * l + i];
            p[k] = if contourne { v.rem_euclid(module) } else { v.clamp(0, max) } as u16;
        }
    }
}

/// Origine et pas d'un macrobloc dans un plan : (x, y, pas des lignes).
#[derive(Clone, Copy)]
pub struct Geo {
    pub x: usize,
    pub y: usize,
    pub pas: usize,
}

impl Image {
    pub fn new(l: usize, h: usize, f: Format, mbaff: bool, champ: bool) -> Image {
        let n = l * h;
        let (cw, ch) = f.mb_c();
        let c = n * cw * ch;
        let milieu = 1u16 << (f.bd - 1);
        Image { l, h, f, y: vec![0; n * 256], cb: vec![milieu; c], cr: vec![milieu; c], mbs: vec![InfoMb::default(); n], filtres: Vec::new(), mbaff, champ }
    }

    /// Le macrobloc `a` est-il de trame ?
    pub fn de_trame(&self, a: usize) -> bool {
        self.champ || self.mbs[a].champ
    }

    /// Place du macrobloc `a` dans un plan où un macrobloc mesure `w` × `h`.
    pub fn geo(&self, a: usize, w: usize, h: usize) -> Geo {
        if !self.mbaff {
            return Geo { x: (a % self.l) * w, y: (a / self.l) * h, pas: 1 };
        }
        let p = a / 2;
        let (px, py, bas) = (p % self.l, p / self.l, a % 2);
        if self.mbs[a].champ {
            Geo { x: px * w, y: py * 2 * h + bas, pas: 2 }
        } else {
            Geo { x: px * w, y: py * 2 * h + bas * h, pas: 1 }
        }
    }

    /// Macrobloc qui contient l'échantillon (x, y) d'un plan où un
    /// macrobloc mesure `w` × `h` (image MBAFF).
    pub fn mb_en(&self, x: usize, y: usize, w: usize, h: usize) -> usize {
        let p = (y / (2 * h)) * self.l + x / w;
        if self.mbs[2 * p].champ {
            2 * p + y % 2
        } else {
            2 * p + (y % (2 * h)) / h
        }
    }

    pub fn dispo(&self, n: usize, tranche: u32) -> bool {
        self.mbs[n].tranche == tranche
    }

    /// Paire voisine (macrobloc du haut) d'un macrobloc d'une image MBAFF :
    /// décalage (dx, dy) en paires.
    fn paire(&self, a: usize, t: u32, dx: isize, dy: isize) -> Option<usize> {
        let p = a / 2;
        let (px, py) = ((p % self.l) as isize + dx, (p / self.l) as isize + dy);
        if px < 0 || py < 0 || px >= self.l as isize {
            return None;
        }
        let n = 2 * (py as usize * self.l + px as usize);
        self.dispo(n, t).then_some(n)
    }

    fn mb_a(&self, a: usize, t: u32) -> Option<usize> {
        (!a.is_multiple_of(self.l) && self.dispo(a - 1, t)).then(|| a - 1)
    }
    fn mb_b(&self, a: usize, t: u32) -> Option<usize> {
        (a >= self.l && self.dispo(a - self.l, t)).then(|| a - self.l)
    }
    fn mb_c(&self, a: usize, t: u32) -> Option<usize> {
        (a >= self.l && !(a + 1).is_multiple_of(self.l) && self.dispo(a + 1 - self.l, t)).then(|| a + 1 - self.l)
    }
    fn mb_d(&self, a: usize, t: u32) -> Option<usize> {
        (a >= self.l && !a.is_multiple_of(self.l) && self.dispo(a - self.l - 1, t)).then(|| a - self.l - 1)
    }

    /// Disponibilité des voisins A (gauche), B (haut), C (haut droite), D (haut gauche).
    pub fn regions(&self, a: usize, t: u32) -> [bool; 4] {
        if !self.mbaff {
            return [self.mb_a(a, t).is_some(), self.mb_b(a, t).is_some(), self.mb_c(a, t).is_some(), self.mb_d(a, t).is_some()];
        }
        let gauche = self.paire(a, t, -1, 0).is_some();
        if a % 2 == 1 && !self.mbs[a].champ {
            // Bas d'une paire d'image : au-dessus, le haut de la paire.
            return [gauche, true, false, gauche];
        }
        [gauche, self.paire(a, t, 0, -1).is_some(), self.paire(a, t, 1, -1).is_some(), self.paire(a, t, -1, -1).is_some()]
    }

    /// Bloc 4×4 voisin de la position (xn, yn) du macrobloc `a`, positions
    /// locales, -1 au-delà du bord : luminance (et Cb, Cr en 4:4:4), ou
    /// chrominance 4:2:0 et 4:2:2 si `chroma`.
    fn voisin(&self, a: usize, t: u32, xn: isize, yn: isize, chroma: bool) -> Voisin {
        let (w, h) = if chroma { self.f.mb_c() } else { (16, 16) };
        let (wi, hi) = (w as isize, h as isize);
        let indice = |x: usize, y: usize| if chroma { (y / 4) * 2 + x / 4 } else { BLK[y / 4][x / 4] };
        if (0..wi).contains(&xn) && (0..hi).contains(&yn) {
            return Voisin::Courant(indice(xn as usize, yn as usize));
        }
        let [da, db, dc, dd] = self.regions(a, t);
        let dispo = match (xn < 0, yn < 0) {
            (true, false) => da,
            (false, true) if xn < wi => db,
            (false, true) => dc,
            (true, true) => dd,
            _ => false,
        };
        if !dispo || yn >= hi {
            return Voisin::Absent;
        }
        if !self.mbaff {
            let m = match (xn < 0, yn < 0, xn >= wi) {
                (true, false, _) => self.mb_a(a, t),
                (false, true, false) => self.mb_b(a, t),
                (false, true, true) => self.mb_c(a, t),
                _ => self.mb_d(a, t),
            };
            let Some(m) = m else { return Voisin::Absent };
            return Voisin::Autre(m, indice(((xn + wi) % wi) as usize, ((yn + hi) % hi) as usize));
        }
        let g = self.geo(a, w, h);
        let (x, y) = (g.x as isize + xn, g.y as isize + g.pas as isize * yn);
        if x < 0 || y < 0 {
            return Voisin::Absent;
        }
        let m = self.mb_en(x as usize, y as usize, w, h);
        let gm = self.geo(m, w, h);
        Voisin::Autre(m, indice(x as usize - gm.x, (y as usize - gm.y) / gm.pas))
    }

    /// Blocs 4×4 de luminance voisins (6.4.11.4) : gauche, haut.
    fn voisins4(&self, a: usize, t: u32, blk: usize) -> (Voisin, Voisin) {
        let (x, y) = (BX[blk] as isize, BY[blk] as isize);
        (self.voisin(a, t, x - 1, y, false), self.voisin(a, t, x, y - 1, false))
    }

    /// Blocs 4×4 de chrominance voisins (chroma4x4BlkIdx de la composante).
    fn voisins_c(&self, a: usize, t: u32, c: usize) -> (Voisin, Voisin) {
        let (x, y) = (((c % 2) * 4) as isize, ((c / 2) * 4) as isize);
        (self.voisin(a, t, x - 1, y, true), self.voisin(a, t, x, y - 1, true))
    }

    /// Macroblocs voisins A et B (6.4.11.1) : ceux des échantillons (-1, 0) et (0, -1).
    fn mb_voisins(&self, a: usize, t: u32) -> (Option<usize>, Option<usize>) {
        if !self.mbaff {
            return (self.mb_a(a, t), self.mb_b(a, t));
        }
        let m = |v: Voisin| match v {
            Voisin::Autre(n, _) => Some(n),
            _ => None,
        };
        (m(self.voisin(a, t, -1, 0, false)), m(self.voisin(a, t, 0, -1, false)))
    }

    fn nz(&self, v: Voisin, loc: &Local, off: usize) -> Option<u8> {
        match v {
            Voisin::Courant(j) => Some(loc.nz[off + j]),
            Voisin::Autre(n, j) => Some(self.mbs[n].nz[off + j]),
            Voisin::Absent => None,
        }
    }

    fn nc(&self, (va, vb): (Voisin, Voisin), loc: &Local, off: usize) -> i32 {
        match (self.nz(va, loc, off), self.nz(vb, loc, off)) {
            (Some(a), Some(b)) => (a as i32 + b as i32 + 1) >> 1,
            (Some(a), None) => a as i32,
            (None, Some(b)) => b as i32,
            _ => 0,
        }
    }

    /// condTermFlagN de coded_block_flag d'un bloc 4×4 de luminance, ou de
    /// Cb, Cr en 4:4:4 (`off` 0, 16, 32 ; catégories 1, 2, 7, 8, 11, 12) :
    /// voisin 8×8 non codé, 0 ; sinon, son coded_block_flag.
    fn cbf_luma(&self, v: Voisin, loc: &Local, off: usize) -> usize {
        let (genre, cbp, j, nz) = match v {
            Voisin::Absent => return 1,
            Voisin::Courant(j) => (loc.genre, loc.cbp, j, loc.nz[off + j]),
            Voisin::Autre(n, j) => (self.mbs[n].genre, self.mbs[n].cbp, j, self.mbs[n].nz[off + j]),
        };
        if genre == Genre::Pcm {
            1
        } else if cbp & (1 << (j / 4)) == 0 {
            0
        } else {
            (nz > 0) as usize
        }
    }

    /// condTermFlagN de coded_block_flag d'un bloc 8×8 en 4:4:4 (catégories
    /// 5, 9, 13), le macrobloc courant étant en transformée 8×8 : un voisin
    /// sans transformée 8×8 compte pour 0, ou pour 1 avec x264 avant 151.
    fn cbf_8x8(&self, v: Voisin, loc: &Local, off: usize, ancien_x264: bool) -> usize {
        let (cbp, j, nz) = match v {
            Voisin::Absent => return 1,
            Voisin::Courant(j) => (loc.cbp, j, loc.nz[off + j]),
            Voisin::Autre(n, j) => {
                let m = &self.mbs[n];
                if m.genre == Genre::Pcm {
                    return 1;
                }
                if !m.t8 {
                    return ancien_x264 as usize;
                }
                (m.cbp, j, m.nz[off + j])
            }
        };
        (cbp & (1 << (j / 4)) != 0 && nz > 0) as usize
    }

    fn cbf_chroma_ac(&self, v: Voisin, loc: &Local, comp: usize) -> usize {
        let (cbp, nz) = match v {
            Voisin::Absent => return 1,
            Voisin::Courant(j) => (loc.cbp, loc.nz[16 + 16 * comp + j]),
            Voisin::Autre(n, j) => (self.mbs[n].cbp, self.mbs[n].nz[16 + 16 * comp + j]),
        };
        (cbp >> 4 == 2 && nz > 0) as usize
    }

    /// mb_field_decoding_flag de la paire du macrobloc `a` (haut d'une paire
    /// d'une image MBAFF), lu et noté sur les deux macroblocs.
    pub fn champ_de_paire(&mut self, lec: &mut Lecteur, a: usize, t: u32) -> Result<(), Erreur> {
        let champ = match lec {
            Lecteur::Cavlc(b) => b.drapeau()?,
            Lecteur::Cabac(c) => {
                let cond = |n: Option<usize>| n.is_some_and(|n| self.mbs[n].champ) as usize;
                c.decision(70 + cond(self.paire(a, t, -1, 0)) + cond(self.paire(a, t, 0, -1))) == 1
            }
        };
        self.mbs[a].champ = champ;
        self.mbs[a + 1].champ = champ;
        Ok(())
    }

    /// Décode le macrobloc `a` et le reconstruit (prédiction et résidu).
    pub fn macrobloc(&mut self, lec: &mut Lecteur, a: usize, ctx: &mut Contexte) -> Result<(), Erreur> {
        let t = ctx.tranche;
        let f = self.f;
        let champ = self.de_trame(a);
        let (na, nb) = self.mb_voisins(a, t);
        let mut loc = Local { genre: Genre::I4x4, t8: false, modes: [2; 16], nz: [0; 48], cbp: 0, dc: [false; 3] };
        let mut mode16 = 0u8;

        // mb_type
        let mut pcm = false;
        match lec {
            Lecteur::Cavlc(b) => {
                let ty = b.ue()?;
                match ty {
                    0 => {}
                    1..=24 => {
                        let n = ty - 1;
                        loc.genre = Genre::I16x16;
                        mode16 = (n % 4) as u8;
                        loc.cbp = (((n / 4) % 3) << 4) as u8 | if n >= 12 { 15 } else { 0 };
                    }
                    25 => pcm = true,
                    _ => return Err(Erreur::Incoherent("mb_type inconnu dans une tranche I")),
                }
            }
            Lecteur::Cabac(c) => {
                let cond = |n: Option<usize>| n.is_some_and(|n| matches!(self.mbs[n].genre, Genre::I16x16 | Genre::Pcm)) as usize;
                if c.decision(3 + cond(na) + cond(nb)) == 1 {
                    if c.terminaison() == 1 {
                        pcm = true;
                    } else {
                        loc.genre = Genre::I16x16;
                        let luma = c.decision(6);
                        let chroma = if c.decision(7) == 1 { 1 + c.decision(8) } else { 0 };
                        mode16 = (2 * c.decision(9) + c.decision(10)) as u8;
                        loc.cbp = (chroma << 4) as u8 | if luma == 1 { 15 } else { 0 };
                    }
                }
            }
        }
        if pcm {
            return self.pcm(lec, a, ctx);
        }
        if loc.cbp >> 4 != 0 && !f.chroma_propre() {
            return Err(Erreur::Incoherent("mb_type avec chrominance codée en monochrome ou 4:4:4"));
        }

        // Modes de prédiction intra (I_NxN).
        if loc.genre != Genre::I16x16 {
            if ctx.pps.transform_8x8 {
                loc.t8 = match lec {
                    Lecteur::Cavlc(b) => b.drapeau()?,
                    Lecteur::Cabac(c) => {
                        let cond = |n: Option<usize>| n.is_some_and(|n| self.mbs[n].t8) as usize;
                        c.decision(399 + cond(na) + cond(nb)) == 1
                    }
                };
            }
            if loc.t8 {
                loc.genre = Genre::I8x8;
            }
            let nblocs = if loc.t8 { 4 } else { 16 };
            for k in 0..nblocs {
                let (prev, rem) = match lec {
                    Lecteur::Cavlc(b) => {
                        let p = b.drapeau()?;
                        (p, if p { 0 } else { b.bits(3)? as u8 })
                    }
                    Lecteur::Cabac(c) => {
                        let p = c.decision(68) == 1;
                        (p, if p { 0 } else { (c.decision(69) | c.decision(69) << 1 | c.decision(69) << 2) as u8 })
                    }
                };
                let blk = if loc.t8 { 4 * k } else { k };
                let (va, vb) = self.voisins4(a, t, blk);
                let mode_de = |v: Voisin| match v {
                    Voisin::Courant(j) => Some(loc.modes[j]),
                    Voisin::Autre(n, j) => Some(self.mbs[n].modes[j]),
                    Voisin::Absent => None,
                };
                let predit = match (mode_de(va), mode_de(vb)) {
                    (Some(x), Some(y)) => x.min(y),
                    _ => 2,
                };
                let mode = if prev { predit } else if rem < predit { rem } else { rem + 1 };
                if loc.t8 {
                    loc.modes[blk..blk + 4].fill(mode);
                } else {
                    loc.modes[blk] = mode;
                }
            }
        }

        // Mode de chrominance (4:2:0 et 4:2:2).
        let mut mode_chroma = 0u8;
        if f.chroma_propre() {
            mode_chroma = match lec {
                Lecteur::Cavlc(b) => {
                    let m = b.ue()?;
                    if m > 3 {
                        return Err(Erreur::Incoherent("intra_chroma_pred_mode inconnu"));
                    }
                    m as u8
                }
                Lecteur::Cabac(c) => {
                    let cond = |n: Option<usize>| n.is_some_and(|n| self.mbs[n].mode_chroma != 0 && self.mbs[n].genre != Genre::Pcm) as usize;
                    if c.decision(64 + cond(na) + cond(nb)) == 0 {
                        0
                    } else if c.decision(67) == 0 {
                        1
                    } else {
                        2 + c.decision(67) as u8
                    }
                }
            };
        }

        // coded_block_pattern.
        if loc.genre != Genre::I16x16 {
            loc.cbp = match lec {
                Lecteur::Cavlc(b) => {
                    let code = b.ue()? as usize;
                    let table: &[u8] = if f.chroma_propre() { &CBP_INTRA } else { &CBP_INTRA_GRIS };
                    *table.get(code).ok_or(Erreur::Incoherent("coded_block_pattern inconnu"))?
                }
                Lecteur::Cabac(c) => {
                    let mut luma = 0u8;
                    for b8 in 0..4usize {
                        // Bloc 8×8 voisin : non codé ? (le macrobloc courant d'après `luma`)
                        let zero = |v: Voisin, luma: u8| -> usize {
                            (match v {
                                Voisin::Absent => false,
                                Voisin::Courant(j) => (luma >> (j / 4)) & 1 == 0,
                                Voisin::Autre(n, j) => self.mbs[n].genre != Genre::Pcm && (self.mbs[n].cbp >> (j / 4)) & 1 == 0,
                            }) as usize
                        };
                        let (bx, by) = (((b8 % 2) * 8) as isize, ((b8 / 2) * 8) as isize);
                        let ca = zero(self.voisin(a, t, bx - 1, by, false), luma);
                        let cb = zero(self.voisin(a, t, bx, by - 1, false), luma);
                        luma |= (c.decision(73 + ca + 2 * cb) as u8) << b8;
                    }
                    let mut chroma = 0u8;
                    if f.chroma_propre() {
                        let cond = |n: Option<usize>, deux: bool| n.is_some_and(|n| if deux { self.mbs[n].cbp >> 4 == 2 } else { self.mbs[n].cbp >> 4 != 0 }) as usize;
                        if c.decision(77 + cond(na, false) + 2 * cond(nb, false)) == 1 {
                            chroma = 1 + c.decision(81 + cond(na, true) + 2 * cond(nb, true)) as u8;
                        }
                    }
                    luma | chroma << 4
                }
            };
        }
        let (cbp_l, cbp_c) = (loc.cbp & 15, loc.cbp >> 4);

        // mb_qp_delta : de −(26 + QpBdOffsetY / 2) à 25 + QpBdOffsetY / 2 ;
        // QP'Y reste dans 0..=51 + QpBdOffsetY (7.4.5).
        let off = f.decalage();
        let mut dqp = 0i32;
        if cbp_l > 0 || cbp_c > 0 || loc.genre == Genre::I16x16 {
            dqp = match lec {
                Lecteur::Cavlc(b) => b.se()?,
                Lecteur::Cabac(c) => {
                    let prec = a.checked_sub(1).filter(|&p| self.dispo(p, t)).is_some_and(|p| self.mbs[p].dqp);
                    let mut k = 0i32;
                    let mut i = 60 + prec as usize;
                    while c.decision(i) == 1 {
                        k += 1;
                        i = if k == 1 { 62 } else { 63 };
                        if k > 2 * (52 + off) {
                            return Err(Erreur::Incoherent("mb_qp_delta démesuré"));
                        }
                    }
                    if k % 2 == 1 {
                        (k + 1) / 2
                    } else {
                        -(k / 2)
                    }
                }
            };
            if !(-(26 + off / 2)..=25 + off / 2).contains(&dqp) {
                return Err(Erreur::Incoherent("mb_qp_delta hors bornes"));
            }
        }
        let qp = (ctx.qp + dqp + 52 + off) % (52 + off);
        ctx.qp = qp;
        let qpc = [ctx.pps.decalage_cb, ctx.pps.decalage_cr].map(|o| qp_chroma(qp, o, f));

        // Résidus : luminance, puis Cb et Cr comme elle en 4:4:4.
        let mut co = Coeffs { dc: [[0; 16]; 3], ac: [[[0; 16]; 16]; 3], c8: [[[0; 64]; 4]; 3], dc_c: [[0; 8]; 2], ac_c: [[[0; 16]; 8]; 2] };
        let plans = if f.idc == 3 { 3 } else { 1 };
        for p in 0..plans {
            self.residu_luma(lec, a, t, p, &mut loc, &mut co, champ, ctx)?;
        }
        if f.chroma_propre() && cbp_c > 0 {
            let nc8 = f.idc as usize; // NumC8x8 : 1 (4:2:0) ou 2 (4:2:2)
            for comp in 0..2 {
                match lec {
                    Lecteur::Cavlc(b) => {
                        cavlc(b, -(nc8 as i32), &mut co.dc_c[comp], 4 * nc8)?;
                    }
                    Lecteur::Cabac(c) => {
                        let cond = |n: Option<usize>| n.map_or(1, |n| self.mbs[n].dc[1 + comp] as usize);
                        loc.dc[1 + comp] = cabac_bloc(c, 3, Some(cond(na) + 2 * cond(nb)), &mut co.dc_c[comp], 4 * nc8, champ, nc8)?.0;
                    }
                }
            }
            if cbp_c == 2 {
                for comp in 0..2 {
                    for blk in 0..4 * nc8 {
                        let v = self.voisins_c(a, t, blk);
                        let mut tmp = [0i32; 16];
                        let n = match lec {
                            Lecteur::Cavlc(b) => {
                                let nc = self.nc(v, &loc, 16 + 16 * comp);
                                cavlc(b, nc, &mut tmp, 15)?
                            }
                            Lecteur::Cabac(c) => {
                                let inc = self.cbf_chroma_ac(v.0, &loc, comp) + 2 * self.cbf_chroma_ac(v.1, &loc, comp);
                                cabac_bloc(c, 4, Some(inc), &mut tmp, 15, champ, 1)?.1
                            }
                        };
                        loc.nz[16 + 16 * comp + blk] = n;
                        co.ac_c[comp][blk][1..16].copy_from_slice(&tmp[..15]);
                    }
                }
            }
        }

        // Reconstruction.
        let r = Rec { a, t, mode16, mode_c: mode_chroma, qp, qpc, bypass: ctx.sps.sans_perte && qp == 0 };
        for p in 0..plans {
            self.reconstruire_luma(&r, p, &loc, &co, ctx)?;
        }
        if f.chroma_propre() {
            self.reconstruire_chroma(&r, &loc, &co, ctx)?;
        }
        let champ_mb = self.mbs[a].champ;
        self.mbs[a] = InfoMb {
            tranche: t,
            genre: loc.genre,
            t8: loc.t8,
            qp,
            qpc,
            modes: if loc.genre == Genre::I16x16 { [2; 16] } else { loc.modes },
            nz: loc.nz,
            cbp: loc.cbp,
            mode_chroma,
            dqp: dqp != 0,
            dc: loc.dc,
            champ: champ_mb,
        };
        Ok(())
    }

    /// residual_luma() d'une composante : luminance (`p` = 0), ou Cb, Cr en
    /// 4:4:4 (`p` = 1, 2), avec leurs catégories et leurs blocs voisins.
    #[allow(clippy::too_many_arguments)]
    fn residu_luma(&self, lec: &mut Lecteur, a: usize, t: u32, p: usize, loc: &mut Local, co: &mut Coeffs, champ: bool, ctx: &Contexte) -> Result<(), Erreur> {
        let off = 16 * p;
        let cbp_l = loc.cbp & 15;
        if loc.genre == Genre::I16x16 {
            let v = self.voisins4(a, t, 0);
            match lec {
                Lecteur::Cavlc(b) => {
                    let nc = self.nc(v, loc, off);
                    cavlc(b, nc, &mut co.dc[p], 16)?;
                }
                Lecteur::Cabac(c) => {
                    let (na, nb) = self.mb_voisins(a, t);
                    let cond = |n: Option<usize>| n.map_or(1, |n| self.mbs[n].dc[p] as usize);
                    loc.dc[p] = cabac_bloc(c, CAT[0][p], Some(cond(na) + 2 * cond(nb)), &mut co.dc[p], 16, champ, 1)?.0;
                }
            }
        }
        for b8 in 0..4 {
            if cbp_l & (1 << b8) == 0 {
                continue;
            }
            if loc.t8 {
                if let Lecteur::Cabac(c) = lec {
                    // coded_block_flag des blocs 8×8 : en 4:4:4 seulement.
                    let cbf = if self.f.idc == 3 {
                        let (va, vb) = self.voisins4(a, t, 4 * b8);
                        let ancien = ctx.ancien_x264();
                        Some(self.cbf_8x8(va, loc, off, ancien) + 2 * self.cbf_8x8(vb, loc, off, ancien))
                    } else {
                        None
                    };
                    let (_, n) = cabac_bloc(c, CAT[3][p], cbf, &mut co.c8[p][b8], 64, champ, 1)?;
                    loc.nz[off + 4 * b8..off + 4 * b8 + 4].fill(n);
                    continue;
                }
            }
            for i4 in 0..4 {
                let blk = 4 * b8 + i4;
                let v = self.voisins4(a, t, blk);
                let ac16 = loc.genre == Genre::I16x16;
                let cat = CAT[if ac16 { 1 } else { 2 }][p];
                let mut tmp = [0i32; 16];
                let max = if ac16 { 15 } else { 16 };
                let n = match lec {
                    Lecteur::Cavlc(b) => {
                        let nc = self.nc(v, loc, off);
                        cavlc(b, nc, &mut tmp, max)?
                    }
                    Lecteur::Cabac(c) => {
                        let inc = self.cbf_luma(v.0, loc, off) + 2 * self.cbf_luma(v.1, loc, off);
                        cabac_bloc(c, cat, Some(inc), &mut tmp, max, champ, 1)?.1
                    }
                };
                loc.nz[off + blk] = n;
                if loc.t8 {
                    for (k, &x) in tmp.iter().enumerate() {
                        co.c8[p][b8][4 * k + i4] = x;
                    }
                } else if ac16 {
                    co.ac[p][blk][1..16].copy_from_slice(&tmp[..15]);
                } else {
                    co.ac[p][blk] = tmp;
                }
            }
        }
        Ok(())
    }

    /// Macrobloc I_PCM : échantillons transmis tels quels (7.3.5, 9.3.1.2).
    fn pcm(&mut self, lec: &mut Lecteur, a: usize, ctx: &mut Contexte) -> Result<(), Erreur> {
        let f = self.f;
        let (cw, ch) = f.mb_c();
        let n = 256 + 2 * cw * ch;
        let mut ech = Vec::with_capacity(n);
        match lec {
            Lecteur::Cavlc(b) => {
                while !b.aligne() {
                    b.bit()?;
                }
                for _ in 0..n {
                    ech.push(b.bits(f.bd)? as u16);
                }
            }
            Lecteur::Cabac(c) => ech = c.pcm(n, f.bd)?,
        }
        let g = self.geo(a, 16, 16);
        let s = self.l * 16;
        for j in 0..16 {
            let o = (g.y + g.pas * j) * s + g.x;
            self.y[o..o + 16].copy_from_slice(&ech[16 * j..16 * j + 16]);
        }
        if cw > 0 {
            let gc = self.geo(a, cw, ch);
            let sc = self.l * cw;
            for comp in 0..2 {
                let plan = if comp == 0 { &mut self.cb } else { &mut self.cr };
                for j in 0..ch {
                    let o = (gc.y + gc.pas * j) * sc + gc.x;
                    let k = 256 + cw * ch * comp + cw * j;
                    plan[o..o + cw].copy_from_slice(&ech[k..k + cw]);
                }
            }
        }
        // Pour le filtre, QP' nul (comme ffmpeg) ; QPY reste celui de la prédiction (7.4.5).
        let qpc = [ctx.pps.decalage_cb, ctx.pps.decalage_cr].map(|o| qp_chroma(0, o, f));
        let champ = self.mbs[a].champ;
        self.mbs[a] = InfoMb { tranche: ctx.tranche, genre: Genre::Pcm, t8: false, qp: 0, qpc, modes: [2; 16], nz: [16; 48], cbp: 0x2F, mode_chroma: 0, dqp: false, dc: [true; 3], champ };
        Ok(())
    }

    /// Prédiction et résidu de la luminance, ou de Cb, Cr en 4:4:4 (`p`).
    #[allow(clippy::needless_range_loop)]
    fn reconstruire_luma(&mut self, r: &Rec, p: usize, loc: &Local, co: &Coeffs, ctx: &Contexte) -> Result<(), Erreur> {
        let (a, t) = (r.a, r.t);
        let max = self.f.max();
        let g = self.geo(a, 16, 16);
        let s = self.l * 16 * g.pas;
        let base = g.y * self.l * 16 + g.x;
        let o = |x: usize, y: usize| base + y * s + x;
        let (scan4, scan8): (&[usize; 16], &[usize; 64]) = if self.de_trame(a) { (&CHAMP4, &CHAMP8) } else { (&ZIGZAG4, &ZIGZAG8) };
        let [da, db, dc_, dd] = self.regions(a, t);
        let voisins = |bx: usize, by: usize, taille: usize, blk4: Option<usize>| Voisins {
            gauche: bx > 0 || da,
            haut: by > 0 || db,
            haut_gauche: match (bx > 0, by > 0) {
                (true, true) => true,
                (false, true) => da,
                (true, false) => db,
                (false, false) => dd,
            },
            haut_droite: if by == 0 {
                if bx + taille < 16 {
                    db
                } else {
                    dc_
                }
            } else {
                bx + taille < 16 && !matches!(blk4, Some(3) | Some(11))
            },
        };
        let qp = if p == 0 { r.qp } else { r.qpc[p - 1] };
        let ident = ctx.sps.sans_perte;
        // DPCM (8.5.15) : seulement pour le profil High 4:4:4 Predictive, comme ffmpeg.
        let dpcm_ok = r.bypass && ctx.sps.profil == 244;
        let e4 = &ctx.echelles.l4[p][(qp % 6) as usize];
        let plan = match p {
            0 => &mut self.y,
            1 => &mut self.cb,
            _ => &mut self.cr,
        };
        match loc.genre {
            Genre::I16x16 => {
                intra::pred16x16(plan, o(0, 0), s, r.mode16, voisins(0, 0, 16, None), max)?;
                let mut c = [0i32; 16];
                for k in 0..16 {
                    c[scan4[k]] = co.dc[p][k];
                }
                // DC : Hadamard 4×4 puis mise à l'échelle (8.5.10), ou tel quel sans perte.
                let mut dcs = [0i32; 16];
                if r.bypass {
                    dcs = c;
                } else {
                    const H: [[i64; 4]; 4] = [[1, 1, 1, 1], [1, 1, -1, -1], [1, -1, -1, 1], [1, -1, 1, -1]];
                    let fac = facteur4(e4[0], qp, ident);
                    for i in 0..4 {
                        for j in 0..4 {
                            let mut v = 0i64;
                            for k in 0..4 {
                                for m in 0..4 {
                                    v += H[i][k] * c[4 * k + m] as i64 * H[m][j];
                                }
                            }
                            dcs[4 * i + j] = sature((v * fac + 128) >> 8);
                        }
                    }
                }
                let mut res = [0i32; 256];
                for blk in 0..16 {
                    let (bx, by) = (BX[blk], BY[blk]);
                    let mut d = [0i32; 16];
                    d[0] = dcs[4 * (by / 4) + bx / 4];
                    for k in 1..16 {
                        let x = co.ac[p][blk][k];
                        if x != 0 {
                            d[scan4[k]] = q(x, facteur4(e4[scan4[k]], qp, ident));
                        }
                    }
                    if !r.bypass && d.iter().any(|&x| x != 0) {
                        idct4(&mut d);
                    }
                    for j in 0..4 {
                        res[(by + j) * 16 + bx..(by + j) * 16 + bx + 4].copy_from_slice(&d[4 * j..4 * j + 4]);
                    }
                }
                if dpcm_ok && r.mode16 < 2 {
                    dpcm(&mut res, 16, 16, r.mode16 == 1);
                }
                ajouter(plan, o(0, 0), s, 16, 16, &res, max, r.bypass);
            }
            Genre::I4x4 => {
                for blk in 0..16 {
                    let (bx, by) = (BX[blk], BY[blk]);
                    let mode = loc.modes[blk];
                    intra::pred4x4(plan, o(bx, by), s, mode, voisins(bx, by, 4, Some(blk)), max)?;
                    let mut d = [0i32; 16];
                    for k in 0..16 {
                        let x = co.ac[p][blk][k];
                        if x != 0 {
                            d[scan4[k]] = q(x, facteur4(e4[scan4[k]], qp, ident));
                        }
                    }
                    if !d.iter().any(|&x| x != 0) {
                        continue;
                    }
                    if r.bypass {
                        if dpcm_ok && mode < 2 {
                            dpcm(&mut d, 4, 4, mode == 1);
                        }
                    } else {
                        idct4(&mut d);
                    }
                    ajouter(plan, o(bx, by), s, 4, 4, &d, max, r.bypass);
                }
            }
            Genre::I8x8 => {
                let e8 = &ctx.echelles.l8[p][(qp % 6) as usize];
                for b8 in 0..4 {
                    let (bx, by) = ((b8 % 2) * 8, (b8 / 2) * 8);
                    let mode = loc.modes[4 * b8];
                    let v = voisins(bx, by, 8, None);
                    // x264 avant 151 : DPCM 8×8 sur les références non filtrées (ffmpeg).
                    let brut = dpcm_ok && ctx.ancien_x264() && ((mode == 0 && v.haut) || (mode == 1 && v.gauche));
                    let refs: [i32; 8] = std::array::from_fn(|i| if !brut { 0 } else if mode == 0 { plan[o(bx, by) - s + i] as i32 } else { plan[o(bx, by) + i * s - 1] as i32 });
                    intra::pred8x8(plan, o(bx, by), s, mode, v, max)?;
                    let mut d = [0i32; 64];
                    for k in 0..64 {
                        let x = co.c8[p][b8][k];
                        if x != 0 {
                            d[scan8[k]] = q(x, facteur8(e8[scan8[k]], qp, ident));
                        }
                    }
                    if r.bypass {
                        if dpcm_ok && mode < 2 {
                            dpcm(&mut d, 8, 8, mode == 1);
                        }
                    } else if d.iter().any(|&x| x != 0) {
                        idct8(&mut d);
                    }
                    if brut {
                        for j in 0..8 {
                            for i in 0..8 {
                                plan[o(bx, by) + j * s + i] = refs[if mode == 0 { i } else { j }] as u16;
                            }
                        }
                    }
                    ajouter(plan, o(bx, by), s, 8, 8, &d, max, r.bypass);
                }
            }
            Genre::Pcm => {}
        }
        Ok(())
    }

    /// Prédiction et résidu de la chrominance 4:2:0 ou 4:2:2.
    #[allow(clippy::needless_range_loop)]
    fn reconstruire_chroma(&mut self, r: &Rec, loc: &Local, co: &Coeffs, ctx: &Contexte) -> Result<(), Erreur> {
        let (cw, ch) = self.f.mb_c();
        let max = self.f.max();
        let [da, db, _, dd] = self.regions(r.a, r.t);
        let scan4: &[usize; 16] = if self.de_trame(r.a) { &CHAMP4 } else { &ZIGZAG4 };
        let gc = self.geo(r.a, cw, ch);
        let sc = self.l * cw * gc.pas;
        let basec = gc.y * self.l * cw + gc.x;
        let v = Voisins { gauche: da, haut: db, haut_gauche: dd, haut_droite: false };
        let ident = ctx.sps.sans_perte;
        let nblocs = ch / 2; // 4 ou 8 blocs 4×4
        for comp in 0..2 {
            let plan = if comp == 0 { &mut self.cb } else { &mut self.cr };
            intra::pred_chroma(plan, basec, sc, r.mode_c, v, ch / 4, max)?;
            if loc.cbp >> 4 == 0 {
                continue;
            }
            let q_c = r.qpc[comp];
            let e = &ctx.echelles.l4[1 + comp];
            let c = co.dc_c[comp].map(|x| x as i64);
            // DC (8.5.11) : transformée de Hadamard 2×2 (4:2:0) ou 2×4 (4:2:2).
            let mut dcs = [0i32; 8];
            if r.bypass {
                if nblocs == 4 {
                    dcs[..4].copy_from_slice(&co.dc_c[comp][..4]);
                } else {
                    for k in 0..8 {
                        dcs[DC422[k]] = co.dc_c[comp][k];
                    }
                }
            } else if nblocs == 4 {
                let fac = facteur4(e[(q_c % 6) as usize][0], q_c, ident);
                let f = [c[0] + c[1] + c[2] + c[3], c[0] - c[1] + c[2] - c[3], c[0] + c[1] - c[2] - c[3], c[0] - c[1] - c[2] + c[3]];
                for k in 0..4 {
                    dcs[k] = sature((f[k] * fac) >> 7);
                }
            } else {
                let qdc = q_c + 3;
                let fac = facteur4(e[(qdc % 6) as usize][0], qdc, ident);
                let mut m = [[0i64; 2]; 4];
                for k in 0..8 {
                    m[DC422[k] / 2][DC422[k] % 2] = c[k];
                }
                let lig: [[i64; 2]; 4] = std::array::from_fn(|i| [m[i][0] + m[i][1], m[i][0] - m[i][1]]);
                for x in 0..2 {
                    let (z0, z1, z2, z3) = (lig[0][x] + lig[2][x], lig[0][x] - lig[2][x], lig[1][x] - lig[3][x], lig[1][x] + lig[3][x]);
                    for (y, f) in [z0 + z3, z1 + z2, z1 - z2, z0 - z3].into_iter().enumerate() {
                        dcs[2 * y + x] = sature((f * fac + 128) >> 8);
                    }
                }
            }
            let ec = &e[(q_c % 6) as usize];
            let mut res = [0i32; 128];
            for blk in 0..nblocs {
                let mut d = [0i32; 16];
                d[0] = dcs[blk];
                for k in 1..16 {
                    let x = co.ac_c[comp][blk][k];
                    if x != 0 {
                        d[scan4[k]] = q(x, facteur4(ec[scan4[k]], q_c, ident));
                    }
                }
                if !r.bypass && d.iter().any(|&x| x != 0) {
                    idct4(&mut d);
                }
                let (bx, by) = ((blk % 2) * 4, (blk / 2) * 4);
                for j in 0..4 {
                    res[(by + j) * 8 + bx..(by + j) * 8 + bx + 4].copy_from_slice(&d[4 * j..4 * j + 4]);
                }
            }
            // DPCM : intra_chroma_pred_mode 1 (horizontal) ou 2 (vertical).
            if r.bypass && ctx.sps.profil == 244 && matches!(r.mode_c, 1 | 2) {
                dpcm(&mut res[..8 * ch], 8, ch, r.mode_c == 1);
            }
            ajouter(plan, basec, sc, 8, ch, &res, max, r.bypass);
        }
        Ok(())
    }
}

/// Ce que la reconstruction d'un macrobloc partage entre ses composantes.
struct Rec {
    a: usize,
    t: u32,
    mode16: u8,
    mode_c: u8,
    /// QP'Y et QP'C.
    qp: i32,
    qpc: [i32; 2],
    /// TransformBypassModeFlag : qpprime_y_zero_transform_bypass_flag et QP'Y nul.
    bypass: bool,
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn transformees_inverses() {
        // DC seul : le bloc entier vaut (DC + 32) >> 6.
        let mut d = [0i32; 16];
        d[0] = 640;
        idct4(&mut d);
        assert!(d.iter().all(|&x| x == 10));
        let mut d = [0i32; 64];
        d[0] = 640;
        idct8(&mut d);
        assert!(d.iter().all(|&x| x == 10));
    }

    #[test]
    fn mise_a_l_echelle_comme_la_norme() {
        // d = (c × LS << (qP/6 + 2) + 32) >> 6 : la formule de 8.5.12.1.
        for qp in 0..88 {
            for ls in [10, 16, 25, 160, 4080] {
                for c in [-3000, -7, -1, 1, 2, 5, 1234] {
                    let v = c as i64 * ls as i64;
                    let norme = if qp >= 24 { v << (qp / 6 - 4) } else { (v + (1 << (3 - qp / 6))) >> (4 - qp / 6) };
                    assert_eq!(q(c, facteur4(ls, qp, false)) as i64, norme.clamp(-(1 << 21), 1 << 21));
                    let norme8 = if qp >= 36 { v << (qp / 6 - 6) } else { (v + (1 << (5 - qp / 6))) >> (6 - qp / 6) };
                    assert_eq!(q(c, facteur8(ls, qp, false)) as i64, norme8.clamp(-(1 << 21), 1 << 21));
                }
            }
        }
        // Sans perte, à QP' nul : l'identité.
        assert_eq!(q(-1234, facteur4(160, 0, true)), -1234);
        assert_eq!(q(77, facteur8(160, 0, true)), 77);
    }

    #[test]
    fn qp_de_chrominance() {
        let f8 = Format { idc: 1, bd: 8 };
        let f10 = Format { idc: 1, bd: 10 };
        assert_eq!(qp_chroma(51, 0, f8), 39);
        assert_eq!(qp_chroma(29, 0, f8), 29);
        assert_eq!(qp_chroma(0, -12, f8), 0);
        // 10 bits : QP'C = QPC + 12, QPI pouvant descendre à −12.
        assert_eq!(qp_chroma(63, 0, f10), 51);
        assert_eq!(qp_chroma(0, -12, f10), 0);
        assert_eq!(qp_chroma(12, -12, f10), 0);
        assert_eq!(qp_chroma(30, 0, f10), 30);
    }
}

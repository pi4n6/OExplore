//! Décodeur d'images clés VP8 (RFC 6386 ; WebM, Matroska, AVI, IVF).
//!
//! VP8 est défini au bit près : décodeur arithmétique booléen, prédiction
//! intra, transformées entières, filtre de boucle. Écrit d'après la norme et
//! le décodeur de ffmpeg (`vp8.c`, `vp8dsp.c`, `h264pred.c`), dont il reprend
//! les tables (`tables_vp8.rs`) et les écarts connus à la lettre de la norme
//! (bornage du filtre, comme libvpx). L'image est reconstruite entière, sans
//! filtre (la prédiction intra lit des voisins non filtrés), puis filtrée
//! macrobloc par macrobloc dans l'ordre du balayage : c'est ce que fait
//! ffmpeg en mettant de côté les bords non filtrés.
//!
//! Bords de l'image : la ligne au-dessus vaut 127 (coin compris), la colonne
//! à gauche 129 ; les termes continus 16×16 et 8×8 n'utilisent que les côtés
//! présents (128 sans aucun). Une image clé à segmentation active sans carte
//! de segments reprend, dans ffmpeg, celle de l'image précédente : ici, le
//! segment 0.

use crate::couleurs::Couleurs;
use crate::tables_vp8 as t;
use crate::{Erreur, Plans};

/// Décodeur arithmétique booléen (ffmpeg : `vpx_rac`), deux octets à la fois ;
/// VP9 se sert du même.
pub(crate) struct Rac<'a> {
    /// Données à partir du début de la partition ; la lecture peut déborder
    /// sur la suite du paquet, comme dans ffmpeg, puis lit des zéros.
    d: &'a [u8],
    pos: usize,
    fin: usize,
    haut: u32,
    bits: i32,
    code: u32,
    /// Appels à `epuise` une fois les données consommées.
    fin_atteinte: u32,
}

impl<'a> Rac<'a> {
    pub(crate) fn new(d: &'a [u8], taille: usize) -> Rac<'a> {
        let o = |i: usize| *d.get(i).unwrap_or(&0) as u32;
        Rac { d, pos: 3, fin: taille, haut: 255, bits: -16, code: (o(0) << 16) | (o(1) << 8) | o(2), fin_atteinte: 0 }
    }

    fn renorm(&mut self) -> u32 {
        let decalage = self.haut.leading_zeros().saturating_sub(24);
        self.haut <<= decalage;
        self.code <<= decalage;
        self.bits += decalage as i32;
        if self.bits >= 0 && self.pos < self.fin {
            let o = |i: usize| *self.d.get(i).unwrap_or(&0) as u32;
            self.code |= ((o(self.pos) << 8) | o(self.pos + 1)) << self.bits;
            self.pos += 2;
            self.bits -= 16;
        }
        self.code
    }

    pub(crate) fn prob(&mut self, p: u8) -> bool {
        let code = self.renorm();
        let bas = 1 + (((self.haut - 1) * p as u32) >> 8);
        let seuil = bas << 16;
        if code >= seuil {
            self.haut -= bas;
            self.code = code - seuil;
            true
        } else {
            self.haut = bas;
            self.code = code;
            false
        }
    }

    pub(crate) fn bit(&mut self) -> bool {
        self.prob(128)
    }

    pub(crate) fn uint(&mut self, n: u32) -> u32 {
        (0..n).fold(0, |v, _| (v << 1) | self.bit() as u32)
    }

    fn sint(&mut self, n: u32) -> i32 {
        if !self.bit() {
            return 0;
        }
        let v = self.uint(n) as i32;
        if self.bit() {
            -v
        } else {
            v
        }
    }

    pub(crate) fn arbre(&mut self, arbre: &[[i8; 2]], probs: &[u8]) -> u8 {
        let mut i = 0i8;
        loop {
            i = arbre[i as usize][self.prob(probs[i as usize]) as usize];
            if i <= 0 {
                return (-i) as u8;
            }
        }
    }

    /// Données épuisées depuis plus de dix appels (ffmpeg : `vpx_rac_is_end`).
    pub(crate) fn epuise(&mut self) -> bool {
        if self.pos >= self.fin && self.bits >= 0 {
            self.fin_atteinte += 1;
        }
        self.fin_atteinte > 10
    }
}

// Modes 16×16 et de chrominance (valeurs de ffmpeg) ; B_PRED : 4.
const DC: u8 = 0;
const H: u8 = 1;
const V: u8 = 2;
const TM: u8 = 3;
const B_PRED: u8 = 4;
// Modes 4×4 (valeurs de ffmpeg).
const B_VE: u8 = 0;
const B_HE: u8 = 1;
const B_DC: u8 = 2;
const B_LD: u8 = 3;
const B_RD: u8 = 4;
const B_VR: u8 = 5;
const B_HD: u8 = 6;
const B_VL: u8 = 7;
const B_HU: u8 = 8;
const B_TM: u8 = 9;

/// Arbres de codes (ffmpeg : `vp8data.h`) : feuilles négatives (−mode).
const ARBRE_Y: [[i8; 2]; 4] = [[-(B_PRED as i8), 1], [2, 3], [-(DC as i8), -(V as i8)], [-(H as i8), -(TM as i8)]];
const ARBRE_B: [[i8; 2]; 9] = [
    [-(B_DC as i8), 1],
    [-(B_TM as i8), 2],
    [-(B_VE as i8), 3],
    [4, 6],
    [-(B_HE as i8), 5],
    [-(B_RD as i8), -(B_VR as i8)],
    [-(B_LD as i8), 7],
    [-(B_VL as i8), 8],
    [-(B_HD as i8), -(B_HU as i8)],
];
const ARBRE_UV: [[i8; 2]; 3] = [[-(DC as i8), 1], [-(V as i8), 2], [-(H as i8), -(TM as i8)]];

/// Mode 4×4 implicite d'un mode 16×16 (contexte des voisins).
fn mode_b_implicite(m: u8) -> u8 {
    match m {
        V => B_VE,
        H => B_HE,
        TM => B_TM,
        _ => B_DC,
    }
}

#[derive(Clone, Copy, Default)]
struct Quant {
    y: [i16; 2],
    y2: [i16; 2],
    uv: [i16; 2],
}

#[derive(Clone, Copy, Default)]
struct Filtre {
    niveau: i32,
    interieur: i32,
    bords_internes: bool,
}

struct Plan {
    l: usize,
    p: Vec<u8>,
}

impl Plan {
    fn px(&self, x: usize, y: usize) -> u8 {
        self.p[y * self.l + x]
    }
    /// Ligne au-dessus de (x0, y0), n échantillons : 127 hors de l'image.
    fn dessus(&self, x0: usize, y0: usize, n: usize) -> Vec<i32> {
        (0..n).map(|i| if y0 == 0 { 127 } else { self.px(x0 + i, y0 - 1) as i32 }).collect()
    }
    /// Colonne à gauche : 129 hors de l'image.
    fn gauche(&self, x0: usize, y0: usize, n: usize) -> Vec<i32> {
        (0..n).map(|i| if x0 == 0 { 129 } else { self.px(x0 - 1, y0 + i) as i32 }).collect()
    }
    /// Coin au-dessus à gauche : 127 sur la première ligne, 129 sur la
    /// première colonne.
    fn coin(&self, x0: usize, y0: usize) -> i32 {
        if y0 == 0 {
            127
        } else if x0 == 0 {
            129
        } else {
            self.px(x0 - 1, y0 - 1) as i32
        }
    }
}

fn borne(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Prédiction 16×16 ou 8×8 (n) : terme continu à la manière de H.264
/// (côtés présents seulement), vertical, horizontal, TrueMotion.
#[allow(clippy::needless_range_loop)]
fn predire_bloc(pl: &mut Plan, x0: usize, y0: usize, n: usize, mode: u8, mbx: usize, mby: usize) {
    let a = pl.dessus(x0, y0, n);
    let g = pl.gauche(x0, y0, n);
    let c = pl.coin(x0, y0);
    let log2 = n.trailing_zeros();
    let dc = match (mbx > 0, mby > 0) {
        (true, true) => (a.iter().sum::<i32>() + g.iter().sum::<i32>() + n as i32) >> (log2 + 1),
        (true, false) => (g.iter().sum::<i32>() + (n as i32 >> 1)) >> log2,
        (false, true) => (a.iter().sum::<i32>() + (n as i32 >> 1)) >> log2,
        (false, false) => 128,
    };
    for y in 0..n {
        for x in 0..n {
            let v = match mode {
                V => a[x],
                H => g[y],
                TM => g[y] + a[x] - c,
                _ => dc,
            };
            pl.p[(y0 + y) * pl.l + x0 + x] = borne(v);
        }
    }
}

/// Prédiction 4×4 : `a` (8 : dessus puis dessus à droite), `g`, `c`.
fn predire_4x4(mode: u8, a: &[i32; 8], g: &[i32; 4], c: i32) -> [[u8; 4]; 4] {
    let mut o = [[0i32; 4]; 4];
    let (t0, t1, t2, t3, t4, t5, t6, t7) = (a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    let (l0, l1, l2, l3) = (g[0], g[1], g[2], g[3]);
    let lt = c;
    let moy3 = |x: i32, y: i32, z: i32| (x + 2 * y + z + 2) >> 2;
    let moy2 = |x: i32, y: i32| (x + y + 1) >> 1;
    match mode {
        B_VE => {
            o = [[moy3(lt, t0, t1), moy3(t0, t1, t2), moy3(t1, t2, t3), moy3(t2, t3, t4)]; 4];
        }
        B_HE => {
            let v = [moy3(lt, l0, l1), moy3(l0, l1, l2), moy3(l1, l2, l3), moy3(l2, l3, l3)];
            o = v.map(|c| [c; 4]);
        }
        B_DC => {
            let dc = (t0 + t1 + t2 + t3 + l0 + l1 + l2 + l3 + 4) >> 3;
            o = [[dc; 4]; 4];
        }
        B_TM => {
            o = std::array::from_fn(|y| std::array::from_fn(|x| g[y] + a[x] - lt));
        }
        B_LD => {
            let s = [moy3(t0, t1, t2), moy3(t1, t2, t3), moy3(t2, t3, t4), moy3(t3, t4, t5), moy3(t4, t5, t6), moy3(t5, t6, t7), (t6 + 3 * t7 + 2) >> 2];
            o = std::array::from_fn(|y| std::array::from_fn(|x| s[x + y]));
        }
        B_RD => {
            // Diagonale : de (0,3) vers (3,0).
            let s = [moy3(l3, l2, l1), moy3(l2, l1, l0), moy3(l1, l0, lt), moy3(l0, lt, t0), moy3(lt, t0, t1), moy3(t0, t1, t2), moy3(t1, t2, t3)];
            o = std::array::from_fn(|y| std::array::from_fn(|x| s[3 + x - y]));
        }
        B_VR => {
            o[0][0] = moy2(lt, t0);
            o[2][1] = o[0][0];
            o[0][1] = moy2(t0, t1);
            o[2][2] = o[0][1];
            o[0][2] = moy2(t1, t2);
            o[2][3] = o[0][2];
            o[0][3] = moy2(t2, t3);
            o[1][0] = moy3(l0, lt, t0);
            o[3][1] = o[1][0];
            o[1][1] = moy3(lt, t0, t1);
            o[3][2] = o[1][1];
            o[1][2] = moy3(t0, t1, t2);
            o[3][3] = o[1][2];
            o[1][3] = moy3(t1, t2, t3);
            o[2][0] = moy3(lt, l0, l1);
            o[3][0] = moy3(l0, l1, l2);
        }
        B_HD => {
            o[0][0] = moy2(lt, l0);
            o[1][2] = o[0][0];
            o[0][1] = moy3(l0, lt, t0);
            o[1][3] = o[0][1];
            o[0][2] = moy3(lt, t0, t1);
            o[0][3] = moy3(t0, t1, t2);
            o[1][0] = moy2(l0, l1);
            o[2][2] = o[1][0];
            o[1][1] = moy3(lt, l0, l1);
            o[2][3] = o[1][1];
            o[2][0] = moy2(l1, l2);
            o[3][2] = o[2][0];
            o[2][1] = moy3(l0, l1, l2);
            o[3][3] = o[2][1];
            o[3][0] = moy2(l2, l3);
            o[3][1] = moy3(l1, l2, l3);
        }
        B_VL => {
            o[0][0] = moy2(t0, t1);
            o[0][1] = moy2(t1, t2);
            o[2][0] = o[0][1];
            o[0][2] = moy2(t2, t3);
            o[2][1] = o[0][2];
            o[0][3] = moy2(t3, t4);
            o[2][2] = o[0][3];
            o[1][0] = moy3(t0, t1, t2);
            o[1][1] = moy3(t1, t2, t3);
            o[3][0] = o[1][1];
            o[1][2] = moy3(t2, t3, t4);
            o[3][1] = o[1][2];
            o[1][3] = moy3(t3, t4, t5);
            o[3][2] = o[1][3];
            o[2][3] = moy3(t4, t5, t6);
            o[3][3] = moy3(t5, t6, t7);
        }
        _ => {
            // B_HU
            o[0][0] = moy2(l0, l1);
            o[0][1] = moy3(l0, l1, l2);
            o[0][2] = moy2(l1, l2);
            o[1][0] = o[0][2];
            o[0][3] = moy3(l1, l2, l3);
            o[1][1] = o[0][3];
            o[1][2] = moy2(l2, l3);
            o[2][0] = o[1][2];
            o[1][3] = moy3(l2, l3, l3);
            o[2][1] = o[1][3];
            for (y, x) in [(2, 2), (2, 3), (3, 0), (3, 1), (3, 2), (3, 3)] {
                o[y][x] = l3;
            }
        }
    }
    o.map(|r| r.map(borne))
}

/// Transformée inverse 4×4 ajoutée (ffmpeg : `vp8_idct_add_c`), sur 16 bits.
fn idct_ajouter(b: &[i16; 16], pl: &mut Plan, x0: usize, y0: usize) {
    let m2 = |a: i32| ((a * 20091) >> 16) + a;
    let m3 = |a: i32| (a * 35468) >> 16;
    let mut tmp = [0i16; 16];
    for i in 0..4 {
        let c = |k: usize| b[k * 4 + i] as i32;
        let t0 = c(0) + c(2);
        let t1 = c(0) - c(2);
        let t2 = m3(c(1)) - m2(c(3));
        let t3 = m2(c(1)) + m3(c(3));
        tmp[i * 4] = (t0 + t3) as i16;
        tmp[i * 4 + 1] = (t1 + t2) as i16;
        tmp[i * 4 + 2] = (t1 - t2) as i16;
        tmp[i * 4 + 3] = (t0 - t3) as i16;
    }
    for i in 0..4 {
        let c = |k: usize| tmp[k * 4 + i] as i32;
        let t0 = c(0) + c(2);
        let t1 = c(0) - c(2);
        let t2 = m3(c(1)) - m2(c(3));
        let t3 = m2(c(1)) + m3(c(3));
        let o = (y0 + i) * pl.l + x0;
        for (k, v) in [t0 + t3, t1 + t2, t1 - t2, t0 - t3].into_iter().enumerate() {
            pl.p[o + k] = borne(pl.p[o + k] as i32 + ((v + 4) >> 3));
        }
    }
}

/// Transformée de Walsh-Hadamard des termes continus (ffmpeg : `vp8_luma_dc_wht_c`).
fn wht(dc: &mut [i16; 16], blocs: &mut [[i16; 16]]) {
    for i in 0..4 {
        let t0 = dc[i] as i32 + dc[12 + i] as i32;
        let t1 = dc[4 + i] as i32 + dc[8 + i] as i32;
        let t2 = dc[4 + i] as i32 - dc[8 + i] as i32;
        let t3 = dc[i] as i32 - dc[12 + i] as i32;
        dc[i] = (t0 + t1) as i16;
        dc[4 + i] = (t3 + t2) as i16;
        dc[8 + i] = (t0 - t1) as i16;
        dc[12 + i] = (t3 - t2) as i16;
    }
    for i in 0..4 {
        let t0 = dc[i * 4] as i32 + dc[i * 4 + 3] as i32 + 3;
        let t1 = dc[i * 4 + 1] as i32 + dc[i * 4 + 2] as i32;
        let t2 = dc[i * 4 + 1] as i32 - dc[i * 4 + 2] as i32;
        let t3 = dc[i * 4] as i32 - dc[i * 4 + 3] as i32 + 3;
        blocs[i * 4][0] = ((t0 + t1) >> 3) as i16;
        blocs[i * 4 + 1][0] = ((t3 + t2) >> 3) as i16;
        blocs[i * 4 + 2][0] = ((t0 - t1) >> 3) as i16;
        blocs[i * 4 + 3][0] = ((t3 - t2) >> 3) as i16;
    }
}

/// Probabilités des jetons, par type, bande, contexte.
type Jetons = [[[[u8; 11]; 3]; 8]; 4];

/// Coefficients d'un bloc (ffmpeg : `decode_block_coeffs`) : rang suivant le
/// dernier lu (0 : aucun).
fn coefficients(c: &mut Rac, b: &mut [i16; 16], p: &[[[u8; 11]; 3]; 8], debut: usize, ctx: usize, q: [i16; 2]) -> usize {
    let proba = |i: usize, k: usize| &p[t::BANDE[i] as usize][k];
    let mut i = debut;
    let mut tp = proba(i, ctx);
    if !c.prob(tp[0]) {
        return 0;
    }
    loop {
        if !c.prob(tp[1]) {
            i += 1;
            if i == 16 {
                return 16;
            }
            tp = proba(i, 0);
            continue;
        }
        let (v, k) = if !c.prob(tp[2]) {
            (1, 1)
        } else {
            let v = if !c.prob(tp[3]) {
                let mut v = c.prob(tp[4]) as i32;
                if v != 0 {
                    v += c.prob(tp[5]) as i32;
                }
                v + 2
            } else if !c.prob(tp[6]) {
                if !c.prob(tp[7]) {
                    5 + c.prob(t::CATEGORIES[0][0]) as i32
                } else {
                    7 + ((c.prob(t::CATEGORIES[1][0]) as i32) << 1) + c.prob(t::CATEGORIES[1][1]) as i32
                }
            } else {
                let a = c.prob(tp[8]) as usize;
                let bb = c.prob(tp[9 + a]) as usize;
                let cat = (a << 1) + bb;
                let mut v = 0i32;
                for &pp in t::CATEGORIES[2 + cat].iter().take_while(|&&x| x != 0) {
                    v = (v << 1) + c.prob(pp) as i32;
                }
                3 + (8 << cat) + v
            };
            (v, 2)
        };
        let s = if c.bit() { -v } else { v };
        b[t::ZIGZAG[i] as usize] = s.wrapping_mul(q[(i > 0) as usize] as i32) as i16;
        i += 1;
        if i == 16 {
            return 16;
        }
        tp = proba(i, k);
        if !c.prob(tp[0]) {
            return i;
        }
    }
}

/// Image clé décodée.
#[allow(clippy::needless_range_loop)]
pub(crate) fn decoder(d: &[u8]) -> Result<Plans, Erreur> {
    let inc = |m| Err(Erreur::Incoherent(m));
    if d.len() < 10 {
        return inc("VP8 : image trop courte");
    }
    if d[0] & 1 != 0 {
        return inc("VP8 : pas une image clé");
    }
    let entete = ((d[0] as usize) | (d[1] as usize) << 8 | (d[2] as usize) << 16) >> 5;
    let buf = &d[3..];
    if entete + 7 > buf.len() {
        return inc("VP8 : en-tête plus long que l'image");
    }
    if buf[..3] != [0x9D, 0x01, 0x2A] {
        return inc("VP8 : code de départ absent");
    }
    let l = (u16::from_le_bytes([buf[3], buf[4]]) & 0x3FFF) as usize;
    let h = (u16::from_le_bytes([buf[5], buf[6]]) & 0x3FFF) as usize;
    if l == 0 || h == 0 {
        return inc("VP8 : dimensions nulles");
    }
    let (mbl, mbh) = (l.div_ceil(16), h.div_ceil(16));
    if (mbl * mbh * 256) as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let buf = &buf[7..];
    if entete == 0 {
        return inc("VP8 : première partition vide");
    }
    let mut c = Rac::new(buf, entete);
    let reste = &buf[entete..];
    let espace = c.bit();
    let pleine = c.bit();
    // Segmentation.
    let seg_active = c.bit();
    let (mut seg_carte, mut seg_absolu) = (false, false);
    let mut seg_quant = [0i32; 4];
    let mut seg_filtre = [0i32; 4];
    let mut seg_probs = [255u8; 3];
    if seg_active {
        seg_carte = c.bit();
        let donnees = c.bit();
        if donnees {
            seg_absolu = c.bit();
            for q in &mut seg_quant {
                *q = c.sint(7);
            }
            for f in &mut seg_filtre {
                *f = c.sint(6);
            }
        }
        if seg_carte {
            for p in &mut seg_probs {
                *p = if c.bit() { c.uint(8) as u8 } else { 255 };
            }
        }
    }
    // Filtre.
    let simple = c.bit();
    let niveau = c.uint(6) as i32;
    let nettete = c.uint(3) as i32;
    let mut delta_ref = [0i32; 4];
    let mut delta_mode = [0i32; 4];
    let deltas = c.bit();
    if deltas && c.bit() {
        for v in delta_ref.iter_mut().chain(delta_mode.iter_mut()) {
            if c.bit() {
                *v = c.uint(6) as i32;
                if c.bit() {
                    *v = -*v;
                }
            }
        }
    }
    // Partitions des coefficients.
    let np = 1usize << c.uint(2);
    if reste.len() < 3 * (np - 1) {
        return inc("VP8 : partitions incohérentes");
    }
    let mut parts = Vec::with_capacity(np);
    let mut o = 3 * (np - 1);
    for i in 0..np {
        let taille = if i + 1 < np {
            let k = 3 * i;
            (reste[k] as usize) | (reste[k + 1] as usize) << 8 | (reste[k + 2] as usize) << 16
        } else {
            reste.len() - o
        };
        if o + taille > reste.len() || (taille == 0 && i + 1 < np) {
            return inc("VP8 : partitions incohérentes");
        }
        parts.push(Rac::new(&reste[o..], taille));
        o += taille;
    }
    // Quantificateurs.
    let yac = c.uint(7) as i32;
    let dq: Vec<i32> = (0..5).map(|_| c.sint(4)).collect();
    let mut quants = [Quant::default(); 4];
    for (s, q) in quants.iter_mut().enumerate() {
        let base = if seg_active { seg_quant[s] + if seg_absolu { 0 } else { yac } } else { yac };
        let i = |d: i32| (base + d).clamp(0, 127) as usize;
        q.y = [t::QUANT_DC[i(dq[0])] as i16, t::QUANT_AC[i(0)] as i16];
        q.y2 = [(t::QUANT_DC[i(dq[1])] as i32 * 2) as i16, ((t::QUANT_AC[i(dq[2])] as i32 * 101581) >> 16).max(8) as i16];
        q.uv = [(t::QUANT_DC[i(dq[3])] as i16).min(132), t::QUANT_AC[i(dq[4])] as i16];
    }
    // Probabilités des jetons : défaut, puis mises à jour.
    let _maj_probas = c.bit();
    let mut jetons: Jetons = t::JETONS;
    for (i, ti) in jetons.iter_mut().enumerate() {
        for (j, tj) in ti.iter_mut().enumerate() {
            for (k, tk) in tj.iter_mut().enumerate() {
                for (m, v) in tk.iter_mut().enumerate() {
                    if c.prob(t::JETONS_MAJ[i][j][k][m]) {
                        *v = c.uint(8) as u8;
                    }
                }
            }
        }
    }
    let saut_actif = c.bit();
    let saut_p = if saut_actif { c.uint(8) as u8 } else { 0 };

    // Reconstruction.
    let mut y = Plan { l: mbl * 16, p: vec![0; mbl * 16 * mbh * 16] };
    let mut u = Plan { l: mbl * 8, p: vec![0; mbl * 8 * mbh * 8] };
    let mut v = Plan { l: mbl * 8, p: vec![0; mbl * 8 * mbh * 8] };
    let mut haut_b = vec![B_DC; mbl * 4];
    let mut haut_nnz = vec![[0u8; 9]; mbl];
    let mut filtres = vec![Filtre::default(); mbl * mbh];
    for my in 0..mbh {
        if c.epuise() {
            return inc("VP8 : modes tronqués");
        }
        let mut gauche_b = [B_DC; 4];
        let mut gauche_nnz = [0u8; 9];
        let part = my & (np - 1);
        for mx in 0..mbl {
            if c.epuise() {
                return inc("VP8 : modes tronqués");
            }
            let seg = if seg_carte {
                let b = c.prob(seg_probs[0]) as usize;
                c.prob(seg_probs[1 + b]) as usize + 2 * b
            } else {
                0
            };
            let mut saut = saut_actif && c.prob(saut_p);
            let mode = c.arbre(&ARBRE_Y, &t::MODE_Y);
            let mut modes_b = [0u8; 16];
            if mode == B_PRED {
                for by in 0..4 {
                    for bx in 0..4 {
                        let ctx = &t::MODE_B[haut_b[mx * 4 + bx] as usize][gauche_b[by] as usize];
                        let m = c.arbre(&ARBRE_B, ctx);
                        modes_b[by * 4 + bx] = m;
                        haut_b[mx * 4 + bx] = m;
                        gauche_b[by] = m;
                    }
                }
            } else {
                let m = mode_b_implicite(mode);
                haut_b[mx * 4..mx * 4 + 4].fill(m);
                gauche_b = [m; 4];
            }
            let mode_uv = c.arbre(&ARBRE_UV, &t::MODE_UV);

            // Coefficients.
            let q = quants[seg];
            let mut blocs = [[0i16; 16]; 24];
            let mut nnz = [0usize; 24];
            let hn = &mut haut_nnz[mx];
            if !saut {
                let pc = &mut parts[part];
                if pc.epuise() {
                    return inc("VP8 : coefficients tronqués");
                }
                let mut total = 0;
                let (mut debut, mut type_y, mut avec_dc) = (0, 3, 0);
                if mode != B_PRED {
                    let mut dc = [0i16; 16];
                    let n = coefficients(pc, &mut dc, &jetons[1], 0, (hn[8] + gauche_nnz[8]) as usize, q.y2);
                    let nz = (n > 0) as u8;
                    hn[8] = nz;
                    gauche_nnz[8] = nz;
                    if n > 0 {
                        total += n;
                        avec_dc = 1;
                        wht(&mut dc, &mut blocs[..16]);
                    }
                    debut = 1;
                    type_y = 0;
                }
                for by in 0..4 {
                    for bx in 0..4 {
                        let k = by * 4 + bx;
                        let n = coefficients(pc, &mut blocs[k], &jetons[type_y], debut, (gauche_nnz[by] + hn[bx]) as usize, q.y);
                        nnz[k] = n + avec_dc;
                        let nz = (n > 0) as u8;
                        hn[bx] = nz;
                        gauche_nnz[by] = nz;
                        total += n;
                    }
                }
                for plan in 0..2 {
                    for by in 0..2 {
                        for bx in 0..2 {
                            let k = 16 + plan * 4 + by * 2 + bx;
                            let (ig, ih) = (4 + plan * 2 + by, 4 + plan * 2 + bx);
                            let n = coefficients(pc, &mut blocs[k], &jetons[2], 0, (gauche_nnz[ig] + hn[ih]) as usize, q.uv);
                            nnz[k] = n;
                            let nz = (n > 0) as u8;
                            hn[ih] = nz;
                            gauche_nnz[ig] = nz;
                            total += n;
                        }
                    }
                }
                if total == 0 {
                    saut = true;
                }
            }
            if saut {
                // Contextes remis à zéro ; celui du bloc Y2 seulement s'il en a un.
                hn[..8].fill(0);
                gauche_nnz[..8].fill(0);
                if mode != B_PRED {
                    hn[8] = 0;
                    gauche_nnz[8] = 0;
                }
                nnz = [0; 24];
            }

            // Prédiction et reconstruction.
            let (x0, y0) = (mx * 16, my * 16);
            if mode == B_PRED {
                for by in 0..4 {
                    for bx in 0..4 {
                        let (x, yy) = (x0 + 4 * bx, y0 + 4 * by);
                        let dessus = y.dessus(x, yy, 4);
                        let droite: Vec<i32> = if my == 0 && (by == 0 || bx == 3) {
                            vec![127; 4]
                        } else if bx == 3 {
                            if mx == mbl - 1 {
                                vec![y.px(x0 + 15, y0 - 1) as i32; 4]
                            } else {
                                (0..4).map(|i| y.px(x0 + 16 + i, y0 - 1) as i32).collect()
                            }
                        } else {
                            (0..4).map(|i| y.px(x + 4 + i, yy - 1) as i32).collect()
                        };
                        let a: [i32; 8] = std::array::from_fn(|i| if i < 4 { dessus[i] } else { droite[i - 4] });
                        let g: [i32; 4] = std::array::from_fn(|i| y.gauche(x, yy, 4)[i]);
                        let p = predire_4x4(modes_b[by * 4 + bx], &a, &g, y.coin(x, yy));
                        for (r, ligne) in p.iter().enumerate() {
                            let o = (yy + r) * y.l + x;
                            y.p[o..o + 4].copy_from_slice(ligne);
                        }
                        let k = by * 4 + bx;
                        if nnz[k] > 0 {
                            idct_ajouter(&blocs[k], &mut y, x, yy);
                        }
                    }
                }
            } else {
                predire_bloc(&mut y, x0, y0, 16, mode, mx, my);
                for k in 0..16 {
                    if nnz[k] > 0 {
                        idct_ajouter(&blocs[k], &mut y, x0 + 4 * (k % 4), y0 + 4 * (k / 4));
                    }
                }
            }
            for (i, pl) in [&mut u, &mut v].into_iter().enumerate() {
                predire_bloc(pl, mx * 8, my * 8, 8, mode_uv, mx, my);
                for k in 0..4 {
                    if nnz[16 + 4 * i + k] > 0 {
                        idct_ajouter(&blocs[16 + 4 * i + k], pl, mx * 8 + 4 * (k % 2), my * 8 + 4 * (k / 2));
                    }
                }
            }

            // Force du filtre (ffmpeg : `filter_level_for_mb`).
            let mut n = if seg_active { seg_filtre[seg] + if seg_absolu { 0 } else { niveau } } else { niveau };
            if deltas {
                n += delta_ref[0];
                if mode == B_PRED {
                    n += delta_mode[0];
                }
            }
            let n = n.clamp(0, 63);
            let mut interieur = n;
            if nettete > 0 {
                interieur >>= (nettete + 3) >> 2;
                interieur = interieur.min(9 - nettete);
            }
            filtres[my * mbl + mx] = Filtre { niveau: n, interieur: interieur.max(1), bords_internes: !saut || mode == B_PRED };
        }
    }

    // Filtre de boucle, macrobloc par macrobloc ; aucun si le niveau de
    // l'image est nul, quels que soient segments et corrections.
    for my in (0..mbh).filter(|_| niveau > 0) {
        for mx in 0..mbl {
            let f = filtres[my * mbl + mx];
            if f.niveau == 0 {
                continue;
            }
            if simple {
                filtrer_simple(&mut y, mx, my, &f);
            } else {
                filtrer_normal(&mut y, &mut u, &mut v, mx, my, &f);
            }
        }
    }

    let couper = |pl: &Plan, l: usize, h: usize| -> Vec<u8> { (0..h).flat_map(|r| pl.p[r * pl.l..r * pl.l + l].iter().copied()).collect() };
    let (lc, hc) = (l.div_ceil(2), h.div_ceil(2));
    Ok(Plans {
        largeur: l,
        hauteur: h,
        y: couper(&y, l, h),
        cb: couper(&u, lc, hc),
        cr: couper(&v, lc, hc),
        a: Vec::new(),
        sous_h: 2,
        sous_v: 2,
        profondeur: 8,
        // ffmpeg : BT.601 sauf espace « réservé » ; la plage vaut toujours.
        couleurs: Some(Couleurs { primaires: 2, transfert: 2, matrice: if espace { 2 } else { 5 }, pleine }),
        sar: None,
        trame_seule: false,
    })
}

// Filtre de boucle (ffmpeg : `vp8dsp.c`). `o` : premier échantillon après
// le bord ; `s` : pas à travers le bord.
fn i8b(n: i32) -> i32 {
    n.clamp(-128, 127)
}

fn charger(p: &[u8], o: usize, s: usize) -> [i32; 8] {
    std::array::from_fn(|k| p[o + k * s - 4 * s] as i32)
}

fn commun(p: &mut [u8], o: usize, s: usize, quatre: bool) {
    let [_, _, p1, p0, q0, q1, _, _] = charger(p, o, s);
    let mut a = 3 * (q0 - p0);
    if quatre {
        a += i8b(p1 - q1);
    }
    let a = i8b(a);
    let f1 = (a + 4).min(127) >> 3;
    let f2 = (a + 3).min(127) >> 3;
    p[o - s] = borne(p0 + f2);
    p[o] = borne(q0 - f1);
    if !quatre {
        let a = (f1 + 1) >> 1;
        p[o - 2 * s] = borne(p1 + a);
        p[o + s] = borne(q1 - a);
    }
}

fn limite_simple(p: &[u8], o: usize, s: usize, lim: i32) -> bool {
    let [_, _, p1, p0, q0, q1, _, _] = charger(p, o, s);
    2 * (p0 - q0).abs() + ((p1 - q1).abs() >> 1) <= lim
}

fn limite_normale(p: &[u8], o: usize, s: usize, e: i32, i: i32) -> bool {
    let [p3, p2, p1, p0, q0, q1, q2, q3] = charger(p, o, s);
    limite_simple(p, o, s, e) && (p3 - p2).abs() <= i && (p2 - p1).abs() <= i && (p1 - p0).abs() <= i && (q3 - q2).abs() <= i && (q2 - q1).abs() <= i && (q1 - q0).abs() <= i
}

fn variance(p: &[u8], o: usize, s: usize, seuil: i32) -> bool {
    let [_, _, p1, p0, q0, q1, _, _] = charger(p, o, s);
    (p1 - p0).abs() > seuil || (q1 - q0).abs() > seuil
}

fn bord_mb(p: &mut [u8], o: usize, s: usize) {
    let [_, p2, p1, p0, q0, q1, q2, _] = charger(p, o, s);
    let w = i8b(i8b(p1 - q1) + 3 * (q0 - p0));
    let a0 = (27 * w + 63) >> 7;
    let a1 = (18 * w + 63) >> 7;
    let a2 = (9 * w + 63) >> 7;
    p[o - 3 * s] = borne(p2 + a2);
    p[o - 2 * s] = borne(p1 + a1);
    p[o - s] = borne(p0 + a0);
    p[o] = borne(q0 - a0);
    p[o + s] = borne(q1 - a1);
    p[o + 2 * s] = borne(q2 - a2);
}

/// `n` positions le long du bord : `o + i·le_long`, pas `s` à travers.
#[allow(clippy::too_many_arguments)]
fn bord(p: &mut [u8], o: usize, le_long: usize, s: usize, n: usize, e: i32, i: i32, seuil: i32, interne: bool) {
    for k in 0..n {
        let x = o + k * le_long;
        if limite_normale(p, x, s, e, i) {
            if variance(p, x, s, seuil) {
                commun(p, x, s, true);
            } else if interne {
                commun(p, x, s, false);
            } else {
                bord_mb(p, x, s);
            }
        }
    }
}

/// Seuil de variance des images clés (ffmpeg : `hev_thresh_lut[1]`).
fn seuil_variance(niveau: i32) -> i32 {
    match niveau {
        40.. => 2,
        15.. => 1,
        _ => 0,
    }
}

fn filtrer_normal(y: &mut Plan, u: &mut Plan, v: &mut Plan, mx: usize, my: usize, f: &Filtre) {
    let bl = 2 * f.niveau + f.interieur;
    let mbl = bl + 4;
    let seuil = seuil_variance(f.niveau);
    let (ly, lc) = (y.l, u.l);
    let oy = my * 16 * ly + mx * 16;
    let oc = my * 8 * lc + mx * 8;
    if mx > 0 {
        bord(&mut y.p, oy, ly, 1, 16, mbl, f.interieur, seuil, false);
        bord(&mut u.p, oc, lc, 1, 8, mbl, f.interieur, seuil, false);
        bord(&mut v.p, oc, lc, 1, 8, mbl, f.interieur, seuil, false);
    }
    if f.bords_internes {
        for dx in [4, 8, 12] {
            bord(&mut y.p, oy + dx, ly, 1, 16, bl, f.interieur, seuil, true);
        }
        bord(&mut u.p, oc + 4, lc, 1, 8, bl, f.interieur, seuil, true);
        bord(&mut v.p, oc + 4, lc, 1, 8, bl, f.interieur, seuil, true);
    }
    if my > 0 {
        bord(&mut y.p, oy, 1, ly, 16, mbl, f.interieur, seuil, false);
        bord(&mut u.p, oc, 1, lc, 8, mbl, f.interieur, seuil, false);
        bord(&mut v.p, oc, 1, lc, 8, mbl, f.interieur, seuil, false);
    }
    if f.bords_internes {
        for dy in [4, 8, 12] {
            bord(&mut y.p, oy + dy * ly, 1, ly, 16, bl, f.interieur, seuil, true);
        }
        bord(&mut u.p, oc + 4 * lc, 1, lc, 8, bl, f.interieur, seuil, true);
        bord(&mut v.p, oc + 4 * lc, 1, lc, 8, bl, f.interieur, seuil, true);
    }
}

fn filtrer_simple(y: &mut Plan, mx: usize, my: usize, f: &Filtre) {
    let bl = 2 * f.niveau + f.interieur;
    let mbl = bl + 4;
    let ly = y.l;
    let oy = my * 16 * ly + mx * 16;
    let simple = |p: &mut [u8], o: usize, le_long: usize, s: usize, lim: i32| {
        for k in 0..16 {
            let x = o + k * le_long;
            if limite_simple(p, x, s, lim) {
                commun(p, x, s, true);
            }
        }
    };
    if mx > 0 {
        simple(&mut y.p, oy, ly, 1, mbl);
    }
    if f.bords_internes {
        for dx in [4, 8, 12] {
            simple(&mut y.p, oy + dx, ly, 1, bl);
        }
    }
    if my > 0 {
        simple(&mut y.p, oy, 1, ly, mbl);
    }
    if f.bords_internes {
        for dy in [4, 8, 12] {
            simple(&mut y.p, oy + dy * ly, 1, ly, bl);
        }
    }
}

/// Image clé ? (premier bit de l'en-tête à 0, code de départ présent).
pub(crate) fn est_cle(d: &[u8]) -> Option<bool> {
    let b = *d.first()?;
    Some(b & 1 == 0 && d.get(3..6) == Some(&[0x9D, 0x01, 0x2A]))
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn arbres_et_rac() {
        // Décodeur booléen : un flux de zéros donne des zéros à p = 128.
        let z = [0u8; 16];
        let mut c = Rac::new(&z, 16);
        assert_eq!(c.uint(8), 0);
        // Tous les modes des arbres sont atteignables.
        let mut vus = [false; 10];
        for &[a, b] in &ARBRE_B {
            for x in [a, b] {
                if x <= 0 {
                    vus[(-x) as usize] = true;
                }
            }
        }
        assert!(vus.iter().all(|&v| v));
    }

    #[test]
    fn transformees() {
        // Terme continu seul : la transformée complète vaut (dc + 4) >> 3 partout.
        let mut pl = Plan { l: 4, p: vec![100; 16] };
        let mut b = [0i16; 16];
        b[0] = 83;
        idct_ajouter(&b, &mut pl, 0, 0);
        assert!(pl.p.iter().all(|&x| x == 100 + ((83 + 4) >> 3)));
        // Walsh-Hadamard d'un terme continu seul : (dc + 3) >> 3 partout.
        let mut dc = [0i16; 16];
        dc[0] = 61;
        let mut blocs = [[0i16; 16]; 16];
        wht(&mut dc, &mut blocs);
        assert!(blocs.iter().all(|b| b[0] == (61 + 3) >> 3));
    }
}

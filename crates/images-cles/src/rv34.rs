//! Images intra de RealVideo 8 (RV30) et RealVideo 9 et 10 (RV40), en Rust
//! sûr : fichiers RealMedia (`.rm`, `.rmvb`) des années 2000.
//!
//! Le décodage suit ffmpeg (`rv34.c`, `rv30.c`, `rv40.c`, `rv34dsp.c`,
//! `rv40dsp.c` et les variantes RV40 de `h264pred.c`) :
//! - en-tête de tranche (RV40 : type, quantificateur, jeu de codes, taille
//!   normalisée ou codée ; RV30 : taille choisie dans la configuration),
//!   numéro du premier macrobloc ; tranches lues dans l'ordre, la fin de
//!   chacune donnée par le début de la suivante ;
//! - macroblocs intra 16 × 16 (termes continus dans un bloc à part) ou
//!   4 × 4 (modes de prédiction codés selon les voisins : RV40 par paires,
//!   RV30 en Exp-Golomb entrelacé), motif des blocs codés, coefficients par
//!   sous-blocs 2 × 2, échappements ; quantification inverse et transformée
//!   de RV30/40 (arrondis et troncatures sur 16 bits de ffmpeg) ;
//! - prédiction intra de H.264 avec ses variantes RV40, voisins disponibles
//!   d'après le début de la tranche ;
//! - filtre de boucle de RV40 (fort et faible, tramage) ou de RV30, rangée
//!   après rangée avec le retard de deux rangées de ffmpeg.
//!
//! Comme ffmpeg, un en-tête de tranche est lu jusqu'à la fin de l'image, et
//! un code qui déborde de sa tranche lit la suivante. La transformée suit le
//! code C de ffmpeg : celle en assembleur x86 en diffère quand la
//! déquantification déborde de 16 bits (`-cpuflags 0` pour comparer).
//!
//! Refusés par une erreur explicite : images prédites ; prédiction qui lit
//! des pixels hors de l'image (ffmpeg y lit la marge de sa mémoire, au
//! contenu variable) ; tranches manquantes, illisibles ou annoncées ailleurs
//! qu'à la suite de la précédente (ffmpeg masque, ou décode deux fois).
//!
//! Non reproduit : ffmpeg garde d'une image à l'autre le bloc de
//! coefficients ; un terme continu qu'y laisserait la fin de l'image
//! précédente (bloc 16 × 16 réduit à son terme continu, ce qu'aucun
//! encodeur n'écrit) compterait dans le premier bloc de l'image clé dont le
//! terme continu est nul. La crate part d'un bloc vide, comme ffmpeg pour
//! la première image d'un flux.

use std::sync::OnceLock;

use crate::bits::LecteurFf;
use crate::tables_rv as t;
use crate::vlc::VlcLong;
use crate::{Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("RealVideo 8/9/10 : {quoi}"))
}

const INVALIDE: Erreur = Erreur::Incoherent("RealVideo 8/9/10 : macrobloc illisible");
const HORS_IMAGE: &str = "prédiction qui lit hors de l'image";

/// Codes canoniques de `rv34_gen_vlc` : par longueur croissante, dans
/// l'ordre des rangs (longueur 0 : pas de code).
fn canoniques(longueurs: &[u8]) -> VlcLong {
    let mut compte = [0u32; 17];
    for &l in longueurs {
        compte[l as usize] += 1;
    }
    compte[0] = 0;
    let mut debut = [0u32; 18];
    for i in 0..16 {
        debut[i + 1] = (debut[i] + compte[i]) << 1;
    }
    let codes: Vec<(u32, u8)> = longueurs
        .iter()
        .map(|&l| {
            let c = debut[l as usize];
            debut[l as usize] += 1;
            (c, l)
        })
        .collect();
    VlcLong::new(&codes)
}

/// Codes de `ff_vlc_init_from_lengths` : attribués dans l'ordre donné ;
/// rend aussi les symboles.
fn dans_l_ordre(t: &[(u8, u8)]) -> (VlcLong, Vec<u8>) {
    let mut code = 0u64;
    let mut codes = Vec::with_capacity(t.len());
    for &(_, l) in t {
        codes.push(((code >> (32 - l)) as u32, l));
        code += 1u64 << (32 - l);
    }
    (VlcLong::new(&codes), t.iter().map(|x| x.0).collect())
}

struct Jeu {
    cbppat: [VlcLong; 2],
    cbp: [[VlcLong; 4]; 2],
    first: [VlcLong; 4],
    second: [VlcLong; 2],
    third: [VlcLong; 2],
    coeff: VlcLong,
}

struct Tables {
    jeux: Vec<Jeu>,
    aic_haut: (VlcLong, Vec<u8>),
    aic_un: Vec<Option<(VlcLong, Vec<u8>)>>,
    aic_deux: Vec<(VlcLong, Vec<u8>)>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| Tables {
        jeux: t::JEUX_INTRA
            .iter()
            .map(|j| Jeu {
                cbppat: [canoniques(j.cbppat[0]), canoniques(j.cbppat[1])],
                cbp: [0, 1].map(|a| [0, 1, 2, 3].map(|k| canoniques(j.cbp[a + 2 * k]))),
                first: [0, 1, 2, 3].map(|k| canoniques(j.first[k])),
                second: [canoniques(j.second[0]), canoniques(j.second[1])],
                third: [canoniques(j.third[0]), canoniques(j.third[1])],
                coeff: canoniques(j.coeff),
            })
            .collect(),
        aic_haut: dans_l_ordre(&t::RV40_AIC_HAUT),
        aic_un: (0..90).map(|k| (k % 10 != 9).then(|| dans_l_ordre(&t::RV40_AIC_UN[k]))).collect(),
        aic_deux: t::RV40_AIC_DEUX.iter().map(|x| dans_l_ordre(x)).collect(),
    })
}

/// Exp-Golomb entrelacé (`get_interleaved_ue_golomb`), octet par octet
/// comme ffmpeg : un code non terminé s'arrête quand sa valeur devient
/// trop grande ou que la lecture atteint sa borne, 8 bits après la fin.
fn golomb_entrelace(g: &mut LecteurFf) -> u32 {
    let mut b = (g.voir(32) >> 24) as usize;
    if g.voir(32) & 0xAA80_0000 != 0 {
        g.sauter(t::GOLOMB_LONGUEUR[b] as usize);
        return t::GOLOMB_VALEUR[b] as u32;
    }
    let mut ret = 1u32;
    loop {
        let l = t::GOLOMB_LONGUEUR[b] as u32;
        g.sauter(l.min(8) as usize);
        if l != 9 {
            ret = (ret << ((l - 1) >> 1)) | t::GOLOMB_DONNEES[b] as u32;
            break;
        }
        ret = (ret << 4) | t::GOLOMB_DONNEES[b] as u32;
        b = (g.voir(32) >> 24) as usize;
        if ret >= 0x800_0000 || g.reste() <= -8 {
            break;
        }
    }
    ret - 1
}

/// Ce que dit l'en-tête d'une tranche.
#[derive(Clone, Copy, Debug)]
struct Tranche {
    intra: bool,
    quant: usize,
    jeu: usize,
    largeur: usize,
    hauteur: usize,
    debut: usize,
}

/// Version et taille de départ (celle du conteneur).
struct Flux<'a> {
    rv30: bool,
    config: &'a [u8],
    origine: (usize, usize),
}

fn premier_mb(g: &mut LecteurFf, l: usize, h: usize) -> usize {
    let n = l.div_ceil(16) * h.div_ceil(16);
    let i = t::MB_MAX.iter().take(5).position(|&m| m as isize >= n as isize - 1).unwrap_or(5);
    g.lire(t::MB_BITS[i] as u32) as usize
}

/// `av_image_check_size` (format inconnu : 8 octets par pixel).
fn taille_valide(l: usize, h: usize) -> bool {
    let pas = 8 * l as u64 + 128 * 8;
    l > 0 && h > 0 && l <= i32::MAX as usize && h <= i32::MAX as usize && pas < i32::MAX as u64 && pas * (h as u64 + 128) < i32::MAX as u64
}

/// Dimension RV40 (`get_dimension`).
fn dimension(g: &mut LecteurFf, table: &[i32]) -> Option<usize> {
    let mut v = table[g.lire(3) as usize] as i64;
    if v < 0 {
        v = table[(g.lire(1) as i64 - v) as usize] as i64;
    }
    if v == 0 {
        loop {
            if g.reste() < 8 {
                return None;
            }
            let t = g.lire(8) as i64;
            v += t << 2;
            if t != 0xFF {
                break;
            }
        }
    }
    usize::try_from(v).ok()
}

/// En-tête de tranche (`rv40_parse_slice_header`, `rv30_parse_slice_header`)
/// lu par `g` ; `courant` : taille de l'image en cours (RV40, images
/// prédites). Comme ffmpeg, RV30 ne contrôle pas ici la taille choisie.
fn entete(f: &Flux, g: &mut LecteurFf, courant: (usize, usize)) -> Option<Tranche> {
    let (genre, quant, jeu, largeur, hauteur);
    if f.rv30 {
        if g.lire(3) != 0 {
            return None;
        }
        genre = g.lire(2);
        if g.bit() {
            return None;
        }
        quant = g.lire(5) as usize;
        g.sauter(1 + 13);
        let max_rpr = (f.config[1] & 7) as u32;
        let rpr = g.lire(bits_rpr(max_rpr)) as usize;
        if rpr != 0 {
            if rpr > max_rpr as usize || f.config.len() < 8 + 2 * rpr {
                return None;
            }
            (largeur, hauteur) = ((f.config[6 + 2 * rpr] as usize) << 2, (f.config[7 + 2 * rpr] as usize) << 2);
        } else {
            (largeur, hauteur) = f.origine;
        }
        jeu = 0;
    } else {
        if g.bit() {
            return None;
        }
        genre = g.lire(2);
        quant = g.lire(5) as usize;
        if g.lire(2) != 0 {
            return None;
        }
        jeu = g.lire(2) as usize;
        g.sauter(1 + 13);
        if genre <= 1 || !g.bit() {
            largeur = dimension(g, &t::RV40_LARGEURS)?;
            hauteur = dimension(g, &t::RV40_HAUTEURS)?;
        } else {
            (largeur, hauteur) = courant;
        }
        if !taille_valide(largeur, hauteur) {
            return None;
        }
    }
    let debut = premier_mb(g, largeur, hauteur);
    if f.rv30 {
        g.sauter(1);
    }
    Some(Tranche { intra: genre <= 1, quant, jeu, largeur, hauteur, debut })
}

/// Lit un code d'une table.
fn code(g: &mut LecteurFf, v: &VlcLong) -> Result<usize, Erreur> {
    v.lire(g).map_err(|_| INVALIDE)
}

/// Motif des blocs codés (`rv34_decode_cbp`).
fn motif(g: &mut LecteurFf, j: &Jeu, table: usize) -> Result<u32, Erreur> {
    const MASQUES: [u32; 3] = [0x100000, 0x010000, 0x110000];
    const DECALAGES: [u32; 4] = [0, 2, 8, 10];
    let c = code(g, &j.cbppat[table])?;
    let pattern = c & 0xF;
    let c = c >> 4;
    let uns = t::COUNT_ONES[pattern] as usize;
    let mut cbp = 0u32;
    for (k, masque) in [8, 4, 2, 1].into_iter().enumerate() {
        if pattern & masque != 0 {
            cbp |= (t::CBP_CODE[code(g, &j.cbp[table][uns])?] as u32) << DECALAGES[k];
        }
    }
    let m = *t::MODULO_TROIS.get(c).ok_or(INVALIDE)? as u32;
    for i in 0..4 {
        let v = (m >> (6 - 2 * i)) & 3;
        if v == 1 {
            cbp |= MASQUES[g.bit() as usize] << i;
        }
        if v == 2 {
            cbp |= MASQUES[2] << i;
        }
    }
    Ok(cbp)
}

/// Un coefficient (`decode_coeff`), rangé sur 16 bits comme ffmpeg.
fn coeff(dst: &mut i16, c: u32, esc: u32, g: &mut LecteurFf, v: &VlcLong, q: i32) -> Result<(), Erreur> {
    if c == 0 {
        return Ok(());
    }
    let mut c = c as i32;
    if c as u32 == esc {
        c = code(g, v)? as i32;
        if c > 23 {
            c -= 23;
            c = 22 + ((1 << c) | g.lire(c as u32) as i32);
        }
        c += esc as i32;
    }
    if g.bit() {
        c = -c;
    }
    *dst = ((c * q + 8) >> 4) as i16;
    Ok(())
}

fn sous_bloc(dst: &mut [i16; 16], o: usize, c: usize, deux: bool, g: &mut LecteurFf, v: &VlcLong, q: i32) -> Result<(), Erreur> {
    let f = *t::MODULO_TROIS.get(c).ok_or(INVALIDE)? as u32;
    coeff(&mut dst[o], f >> 6, 3, g, v, q)?;
    if deux {
        coeff(&mut dst[o + 4], (f >> 4) & 3, 2, g, v, q)?;
        coeff(&mut dst[o + 1], (f >> 2) & 3, 2, g, v, q)?;
    } else {
        coeff(&mut dst[o + 1], (f >> 4) & 3, 2, g, v, q)?;
        coeff(&mut dst[o + 4], (f >> 2) & 3, 2, g, v, q)?;
    }
    coeff(&mut dst[o + 5], f & 3, 2, g, v, q)
}

/// Coefficients d'un bloc 4 × 4 (`rv34_decode_block`) : rend « a des
/// coefficients alternatifs ».
#[allow(clippy::too_many_arguments)]
fn bloc(dst: &mut [i16; 16], g: &mut LecteurFf, j: &Jeu, fc: usize, sc: usize, q_dc: i32, q_ac1: i32, q_ac2: i32) -> Result<bool, Erreur> {
    let c = code(g, &j.first[fc])?;
    let pattern = c & 7;
    let c = c >> 3;
    let f = *t::MODULO_TROIS.get(c).ok_or(INVALIDE)? as u32;
    let mut has_ac = true;
    if f & 0x3F != 0 {
        coeff(&mut dst[0], f >> 6, 3, g, &j.coeff, q_dc)?;
        coeff(&mut dst[1], (f >> 4) & 3, 2, g, &j.coeff, q_ac1)?;
        coeff(&mut dst[4], (f >> 2) & 3, 2, g, &j.coeff, q_ac1)?;
        coeff(&mut dst[5], f & 3, 2, g, &j.coeff, q_ac2)?;
    } else {
        coeff(&mut dst[0], f >> 6, 3, g, &j.coeff, q_dc)?;
        if pattern == 0 {
            return Ok(false);
        }
        has_ac = false;
    }
    if pattern & 4 != 0 {
        let c = code(g, &j.second[sc])?;
        sous_bloc(dst, 2, c, false, g, &j.coeff, q_ac2)?;
    }
    if pattern & 2 != 0 {
        // Coefficients 1 et 2 échangés dans ce sous-bloc, comme chez ffmpeg.
        let c = code(g, &j.second[sc])?;
        sous_bloc(dst, 8, c, true, g, &j.coeff, q_ac2)?;
    }
    if pattern & 1 != 0 {
        let c = code(g, &j.third[sc])?;
        sous_bloc(dst, 10, c, false, g, &j.coeff, q_ac2)?;
    }
    Ok(has_ac || pattern != 0)
}

// ------------------------------------------------------------ transformées

fn lignes(b: &[i16; 16]) -> [i32; 16] {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let (b0, b1, b2, b3) = (b[i] as i32, b[i + 4] as i32, b[i + 8] as i32, b[i + 12] as i32);
        let z0 = 13 * (b0 + b2);
        let z1 = 13 * (b0 - b2);
        let z2 = 7 * b1 - 17 * b3;
        let z3 = 17 * b1 + 7 * b3;
        t[4 * i] = z0 + z3;
        t[4 * i + 1] = z1 + z2;
        t[4 * i + 2] = z1 - z2;
        t[4 * i + 3] = z0 - z3;
    }
    t
}

/// `rv34_idct_add_c` : ajoute la transformée inverse, vide le bloc.
fn idct_ajouter(p: &mut [u8], o: usize, s: usize, b: &mut [i16; 16]) {
    let t = lignes(b);
    *b = [0; 16];
    for i in 0..4 {
        let z0 = 13 * (t[i] + t[8 + i]) + 0x200;
        let z1 = 13 * (t[i] - t[8 + i]) + 0x200;
        let z2 = 7 * t[4 + i] - 17 * t[12 + i];
        let z3 = 17 * t[4 + i] + 7 * t[12 + i];
        let r = o + i * s;
        for (k, v) in [z0 + z3, z1 + z2, z1 - z2, z0 - z3].into_iter().enumerate() {
            p[r + k] = (p[r + k] as i32 + (v >> 10)).clamp(0, 255) as u8;
        }
    }
}

/// `rv34_idct_dc_add_c`.
fn idct_dc_ajouter(p: &mut [u8], o: usize, s: usize, dc: i32) {
    let dc = (13 * 13 * dc + 0x200) >> 10;
    for i in 0..4 {
        for k in 0..4 {
            p[o + i * s + k] = (p[o + i * s + k] as i32 + dc).clamp(0, 255) as u8;
        }
    }
}

/// `rv34_inv_transform_noround_c` : bloc des termes continus.
fn transformee_dc(b: &mut [i16; 16]) {
    let t = lignes(b);
    for i in 0..4 {
        let z0 = 39 * (t[i] + t[8 + i]);
        let z1 = 39 * (t[i] - t[8 + i]);
        let z2 = 21 * t[4 + i] - 51 * t[12 + i];
        let z3 = 51 * t[4 + i] + 21 * t[12 + i];
        b[i * 4] = ((z0 + z3) >> 11) as i16;
        b[i * 4 + 1] = ((z1 + z2) >> 11) as i16;
        b[i * 4 + 2] = ((z1 - z2) >> 11) as i16;
        b[i * 4 + 3] = ((z0 - z3) >> 11) as i16;
    }
}

/// `rv34_inv_transform_dc_noround_c`.
fn transformee_dc_seul(b: &mut [i16; 16]) {
    let dc = ((13 * 13 * 3 * b[0] as i32) >> 11) as i16;
    *b = [dc; 16];
}

// ------------------------------------------------------------ prédiction

/// Un plan de l'image, aux dimensions des macroblocs.
struct Plan {
    p: Vec<u8>,
    l: usize,
    h: usize,
}

impl Plan {
    fn px(&self, x: isize, y: isize) -> Result<i32, Erreur> {
        if x < 0 || y < 0 || x as usize >= self.l || y as usize >= self.h {
            return Err(non_couvert(HORS_IMAGE));
        }
        Ok(self.p[y as usize * self.l + x as usize] as i32)
    }
}

// Modes 4 × 4 (numérotation de h264pred.h).
const VERT: usize = 0;
const HOR: usize = 1;
const DC: usize = 2;
const DDL: usize = 3;
const DDR: usize = 4;
const VR: usize = 5;
const HD: usize = 6;
const VL: usize = 7;
const HU: usize = 8;
const LEFT_DC: usize = 9;
const TOP_DC: usize = 10;
const DC_128: usize = 11;
const DDL_NODOWN: usize = 12;
const HU_NODOWN: usize = 13;
const VL_NODOWN: usize = 14;

/// Modes 4 × 4 de RV30/40 vers ceux de H.264 (`ittrans`).
const ITTRANS: [usize; 9] = [DC, VERT, HOR, DDR, DDL, VR, VL, HU, HD];

/// Prédiction 4 × 4 en (x, y) (`rv34_pred_4x4_block`).
#[allow(clippy::too_many_arguments)]
fn pred4x4(pl: &mut Plan, x: usize, y: usize, mode: usize, haut: bool, gauche: bool, bas: bool, droite: bool) -> Result<(), Erreur> {
    let mut m = mode;
    if !haut && !gauche {
        m = DC_128;
    } else if !haut {
        if m == VERT {
            m = HOR;
        }
        if m == DC {
            m = LEFT_DC;
        }
    } else if !gauche {
        if m == HOR {
            m = VERT;
        }
        if m == DC {
            m = TOP_DC;
        }
        if m == DDL {
            m = DDL_NODOWN;
        }
    }
    if !bas {
        if m == DDL {
            m = DDL_NODOWN;
        }
        if m == HU {
            m = HU_NODOWN;
        }
        if m == VL {
            m = VL_NODOWN;
        }
    }
    let (xi, yi) = (x as isize, y as isize);
    let besoin_t = matches!(m, VERT | DC | TOP_DC | DDL | DDL_NODOWN | DDR | VR | HD | VL | VL_NODOWN | HU | HU_NODOWN);
    let besoin_tr = matches!(m, DDL | DDL_NODOWN | VL | VL_NODOWN | HU | HU_NODOWN);
    let besoin_l = matches!(m, HOR | DC | LEFT_DC | DDL | DDL_NODOWN | DDR | VR | HD | VL | VL_NODOWN | HU | HU_NODOWN);
    let besoin_dl = matches!(m, DDL | VL | HU);
    let besoin_lt = matches!(m, DDR | VR | HD);
    let mut tt = [0i32; 8];
    let mut ll = [0i32; 8];
    let mut lt = 0;
    // Pixels du haut (x + k, y - 1) et de gauche (x - 1, y + k), k dans `plage`.
    let haut_de = |tt: &mut [i32; 8], plage: std::ops::Range<usize>| -> Result<(), Erreur> {
        for k in plage {
            tt[k] = pl.px(xi + k as isize, yi - 1)?;
        }
        Ok(())
    };
    let gauche_de = |ll: &mut [i32; 8], plage: std::ops::Range<usize>| -> Result<(), Erreur> {
        for k in plage {
            ll[k] = pl.px(xi - 1, yi + k as isize)?;
        }
        Ok(())
    };
    if besoin_t {
        haut_de(&mut tt, 0..4)?;
    }
    if besoin_tr {
        if !droite && haut {
            // Pixels de droite absents : le dernier du haut, répété.
            let v = pl.px(xi + 3, yi - 1)?;
            tt[4..].fill(v);
        } else {
            haut_de(&mut tt, 4..8)?;
        }
    }
    if besoin_l {
        gauche_de(&mut ll, 0..4)?;
    }
    if besoin_dl {
        gauche_de(&mut ll, 4..8)?;
    }
    if besoin_lt {
        lt = pl.px(xi - 1, yi - 1)?;
    }
    let [t0, t1, t2, t3, t4, t5, t6, t7] = tt;
    let [l0, l1, l2, l3, l4, l5, l6, l7] = ll;
    let mut o = [[0i32; 4]; 4]; // o[ligne][colonne]
    match m {
        VERT => o = [[t0, t1, t2, t3]; 4],
        HOR => {
            for (r, &l) in o.iter_mut().zip(&[l0, l1, l2, l3]) {
                *r = [l; 4];
            }
        }
        DC => o = [[(t0 + t1 + t2 + t3 + l0 + l1 + l2 + l3 + 4) >> 3; 4]; 4],
        LEFT_DC => o = [[(l0 + l1 + l2 + l3 + 2) >> 2; 4]; 4],
        TOP_DC => o = [[(t0 + t1 + t2 + t3 + 2) >> 2; 4]; 4],
        DC_128 => o = [[128; 4]; 4],
        DDR => {
            o[3][0] = (l3 + 2 * l2 + l1 + 2) >> 2;
            let v = (l2 + 2 * l1 + l0 + 2) >> 2;
            o[2][0] = v;
            o[3][1] = v;
            let v = (l1 + 2 * l0 + lt + 2) >> 2;
            o[1][0] = v;
            o[2][1] = v;
            o[3][2] = v;
            let v = (l0 + 2 * lt + t0 + 2) >> 2;
            o[0][0] = v;
            o[1][1] = v;
            o[2][2] = v;
            o[3][3] = v;
            let v = (lt + 2 * t0 + t1 + 2) >> 2;
            o[0][1] = v;
            o[1][2] = v;
            o[2][3] = v;
            let v = (t0 + 2 * t1 + t2 + 2) >> 2;
            o[0][2] = v;
            o[1][3] = v;
            o[0][3] = (t1 + 2 * t2 + t3 + 2) >> 2;
        }
        VR => {
            let v = (lt + t0 + 1) >> 1;
            o[0][0] = v;
            o[2][1] = v;
            let v = (t0 + t1 + 1) >> 1;
            o[0][1] = v;
            o[2][2] = v;
            let v = (t1 + t2 + 1) >> 1;
            o[0][2] = v;
            o[2][3] = v;
            o[0][3] = (t2 + t3 + 1) >> 1;
            let v = (l0 + 2 * lt + t0 + 2) >> 2;
            o[1][0] = v;
            o[3][1] = v;
            let v = (lt + 2 * t0 + t1 + 2) >> 2;
            o[1][1] = v;
            o[3][2] = v;
            let v = (t0 + 2 * t1 + t2 + 2) >> 2;
            o[1][2] = v;
            o[3][3] = v;
            o[1][3] = (t1 + 2 * t2 + t3 + 2) >> 2;
            o[2][0] = (lt + 2 * l0 + l1 + 2) >> 2;
            o[3][0] = (l0 + 2 * l1 + l2 + 2) >> 2;
        }
        HD => {
            let v = (lt + l0 + 1) >> 1;
            o[0][0] = v;
            o[1][2] = v;
            let v = (l0 + 2 * lt + t0 + 2) >> 2;
            o[0][1] = v;
            o[1][3] = v;
            o[0][2] = (lt + 2 * t0 + t1 + 2) >> 2;
            o[0][3] = (t0 + 2 * t1 + t2 + 2) >> 2;
            let v = (l0 + l1 + 1) >> 1;
            o[1][0] = v;
            o[2][2] = v;
            let v = (lt + 2 * l0 + l1 + 2) >> 2;
            o[1][1] = v;
            o[2][3] = v;
            let v = (l1 + l2 + 1) >> 1;
            o[2][0] = v;
            o[3][2] = v;
            let v = (l0 + 2 * l1 + l2 + 2) >> 2;
            o[2][1] = v;
            o[3][3] = v;
            o[3][0] = (l2 + l3 + 1) >> 1;
            o[3][1] = (l1 + 2 * l2 + l3 + 2) >> 2;
        }
        DDL | DDL_NODOWN => {
            // pred4x4_down_left_rv40(_nodown)
            let (a, b, c, d) = if m == DDL {
                (l2 + l4 + 2 * l3, l3 + l5 + 2 * l4, l4 + l6 + 2 * l5, l5 + l7 + 2 * l6)
            } else {
                (l2 + 3 * l3, l3 * 4, l3 * 4, l3 * 4)
            };
            o[0][0] = (t0 + t2 + 2 * t1 + 2 + l0 + l2 + 2 * l1 + 2) >> 3;
            let v = (t1 + t3 + 2 * t2 + 2 + l1 + l3 + 2 * l2 + 2) >> 3;
            o[0][1] = v;
            o[1][0] = v;
            let v = (t2 + t4 + 2 * t3 + 2 + a + 2) >> 3;
            o[0][2] = v;
            o[1][1] = v;
            o[2][0] = v;
            let v = (t3 + t5 + 2 * t4 + 2 + b + 2) >> 3;
            o[0][3] = v;
            o[1][2] = v;
            o[2][1] = v;
            o[3][0] = v;
            let v = (t4 + t6 + 2 * t5 + 2 + c + 2) >> 3;
            o[1][3] = v;
            o[2][2] = v;
            o[3][1] = v;
            let v = (t5 + t7 + 2 * t6 + 2 + d + 2) >> 3;
            o[2][3] = v;
            o[3][2] = v;
            o[3][3] = if m == DDL { (t6 + t7 + 1 + l6 + l7 + 1) >> 2 } else { (t6 + t7 + 1 + 2 * l3 + 1) >> 2 };
        }
        VL | VL_NODOWN => {
            // pred4x4_vertical_left_rv40 (l1, l2, l3, l4 : l4 = l3 sans le bas).
            let l4 = if m == VL { l4 } else { l3 };
            o[0][0] = (2 * t0 + 2 * t1 + l1 + 2 * l2 + l3 + 4) >> 3;
            let v = (t1 + t2 + 1) >> 1;
            o[0][1] = v;
            o[2][0] = v;
            let v = (t2 + t3 + 1) >> 1;
            o[0][2] = v;
            o[2][1] = v;
            let v = (t3 + t4 + 1) >> 1;
            o[0][3] = v;
            o[2][2] = v;
            o[2][3] = (t4 + t5 + 1) >> 1;
            o[1][0] = (t0 + 2 * t1 + t2 + l2 + 2 * l3 + l4 + 4) >> 3;
            let v = (t1 + 2 * t2 + t3 + 2) >> 2;
            o[1][1] = v;
            o[3][0] = v;
            let v = (t2 + 2 * t3 + t4 + 2) >> 2;
            o[1][2] = v;
            o[3][1] = v;
            let v = (t3 + 2 * t4 + t5 + 2) >> 2;
            o[1][3] = v;
            o[3][2] = v;
            o[3][3] = (t4 + 2 * t5 + t6 + 2) >> 2;
        }
        HU => {
            o[0][0] = (t1 + 2 * t2 + t3 + 2 * l0 + 2 * l1 + 4) >> 3;
            o[0][1] = (t2 + 2 * t3 + t4 + l0 + 2 * l1 + l2 + 4) >> 3;
            let v = (t3 + 2 * t4 + t5 + 2 * l1 + 2 * l2 + 4) >> 3;
            o[0][2] = v;
            o[1][0] = v;
            let v = (t4 + 2 * t5 + t6 + l1 + 2 * l2 + l3 + 4) >> 3;
            o[0][3] = v;
            o[1][1] = v;
            let v = (t5 + 2 * t6 + t7 + 2 * l2 + 2 * l3 + 4) >> 3;
            o[1][2] = v;
            o[2][0] = v;
            let v = (t6 + 3 * t7 + l2 + 3 * l3 + 4) >> 3;
            o[1][3] = v;
            o[2][1] = v;
            let v = (l3 + 2 * l4 + l5 + 2) >> 2;
            o[2][3] = v;
            o[3][1] = v;
            let v = (t6 + t7 + l3 + l4 + 2) >> 2;
            o[3][0] = v;
            o[2][2] = v;
            o[3][2] = (l4 + l5 + 1) >> 1;
            o[3][3] = (l4 + 2 * l5 + l6 + 2) >> 2;
        }
        HU_NODOWN => {
            o[0][0] = (t1 + 2 * t2 + t3 + 2 * l0 + 2 * l1 + 4) >> 3;
            o[0][1] = (t2 + 2 * t3 + t4 + l0 + 2 * l1 + l2 + 4) >> 3;
            let v = (t3 + 2 * t4 + t5 + 2 * l1 + 2 * l2 + 4) >> 3;
            o[0][2] = v;
            o[1][0] = v;
            let v = (t4 + 2 * t5 + t6 + l1 + 2 * l2 + l3 + 4) >> 3;
            o[0][3] = v;
            o[1][1] = v;
            let v = (t5 + 2 * t6 + t7 + 2 * l2 + 2 * l3 + 4) >> 3;
            o[1][2] = v;
            o[2][0] = v;
            let v = (t6 + 3 * t7 + l2 + 3 * l3 + 4) >> 3;
            o[1][3] = v;
            o[2][1] = v;
            o[2][3] = l3;
            o[3][1] = l3;
            let v = (t6 + t7 + 2 * l3 + 2) >> 2;
            o[3][0] = v;
            o[2][2] = v;
            o[3][2] = l3;
            o[3][3] = l3;
        }
        _ => return Err(INVALIDE),
    }
    for (r, ligne) in o.iter().enumerate() {
        for (c, &v) in ligne.iter().enumerate() {
            pl.p[(y + r) * pl.l + x + c] = v as u8;
        }
    }
    Ok(())
}

// Modes 16 × 16 et 8 × 8 (h264pred.h).
const DC8: usize = 0;
const HOR8: usize = 1;
const VERT8: usize = 2;
const PLANE8: usize = 3;
const LEFT_DC8: usize = 4;
const TOP_DC8: usize = 5;
const DC_128_8: usize = 6;
const ITTRANS16: [usize; 4] = [DC8, VERT8, HOR8, PLANE8];

/// `adjust_pred16`.
fn ajuster16(mut m: usize, haut: bool, gauche: bool) -> usize {
    if !haut && !gauche {
        m = DC_128_8;
    } else if !haut {
        if m == PLANE8 || m == VERT8 {
            m = HOR8;
        }
        if m == DC8 {
            m = LEFT_DC8;
        }
    } else if !gauche {
        if m == PLANE8 || m == HOR8 {
            m = VERT8;
        }
        if m == DC8 {
            m = TOP_DC8;
        }
    }
    m
}

/// Prédiction 16 × 16 (luminance) ou 8 × 8 (chrominance, variantes RV40
/// des termes continus).
fn pred_grand(pl: &mut Plan, x: usize, y: usize, n: usize, m: usize) -> Result<(), Erreur> {
    let (xi, yi) = (x as isize, y as isize);
    let haut = |k: usize| pl.px(xi + k as isize, yi - 1);
    let gauche = |k: usize| pl.px(xi - 1, yi + k as isize);
    let mut o = vec![0i32; n * n];
    match m {
        VERT8 => {
            for k in 0..n {
                let v = haut(k)?;
                for r in 0..n {
                    o[r * n + k] = v;
                }
            }
        }
        HOR8 => {
            for r in 0..n {
                let v = gauche(r)?;
                o[r * n..(r + 1) * n].fill(v);
            }
        }
        DC8 | LEFT_DC8 | TOP_DC8 => {
            let mut s = 0;
            if m != TOP_DC8 {
                for k in 0..n {
                    s += gauche(k)?;
                }
            }
            if m != LEFT_DC8 {
                for k in 0..n {
                    s += haut(k)?;
                }
            }
            let v = if m == DC8 { (s + n as i32) >> (if n == 16 { 5 } else { 4 }) } else { (s + n as i32 / 2) >> (if n == 16 { 4 } else { 3 }) };
            o.fill(v);
        }
        DC_128_8 => o.fill(128),
        PLANE8 if n == 16 => {
            // pred16x16_plane_compat (rv40).
            let mut h = haut(8)? - haut(6)?;
            let mut v = gauche(8)? - gauche(6)?;
            for k in 2..=8isize {
                let t = |i: isize| if i < 0 { pl.px(xi - 1, yi - 1) } else { pl.px(xi + i, yi - 1) };
                let l = |i: isize| if i < 0 { pl.px(xi - 1, yi - 1) } else { pl.px(xi - 1, yi + i) };
                h += k as i32 * (t(7 + k)? - t(7 - k)?);
                v += k as i32 * (l(7 + k)? - l(7 - k)?);
            }
            let h = (h + (h >> 2)) >> 4;
            let v = (v + (v >> 2)) >> 4;
            let mut a = 16 * (gauche(15)? + haut(15)? + 1) - 7 * (v + h);
            for r in 0..16 {
                let mut b = a;
                a += v;
                for c in 0..16 {
                    o[r * 16 + c] = (b >> 5).clamp(0, 255);
                    b += h;
                }
            }
        }
        _ => return Err(INVALIDE),
    }
    for r in 0..n {
        for c in 0..n {
            pl.p[(y + r) * pl.l + x + c] = o[r * n + c] as u8;
        }
    }
    Ok(())
}

// ------------------------------------------------------------ image

const MB_INTRA: u8 = 1;
const MB_INTRA16: u8 = 2;

struct Image {
    rv30: bool,
    largeur: usize,
    hauteur: usize,
    mbl: usize,
    mbh: usize,
    y: Plan,
    cb: Plan,
    cr: Plan,
    /// Modes 4 × 4 : rangée de macroblocs précédente puis courante, 4
    /// lignes chacune, `stride` = 4 × mbl + 4 (4 cases de marge à gauche).
    modes: Vec<i8>,
    stride: usize,
    genre: Vec<u8>,
    qscale: Vec<u8>,
    cbp_luma: Vec<u16>,
    cbp_chroma: Vec<u8>,
    deblock: Vec<u16>,
    faits: Vec<bool>,
    /// `s->block[0]` : ce qu'y laisse un bloc vaut pour le suivant.
    bloc: [i16; 16],
    mb_x: usize,
    mb_y: usize,
    resync_x: usize,
    resync_y: usize,
    premiere_ligne: bool,
}

impl Image {
    fn new(rv30: bool, largeur: usize, hauteur: usize) -> Result<Image, Erreur> {
        let (mbl, mbh) = (largeur.div_ceil(16), hauteur.div_ceil(16));
        if (mbl * 16) as u64 * (mbh * 16) as u64 > crate::MAX_PIXELS {
            return Err(Erreur::TropGrand("image"));
        }
        let n = mbl * mbh;
        let stride = mbl * 4 + 4;
        Ok(Image {
            rv30,
            largeur,
            hauteur,
            mbl,
            mbh,
            y: Plan { p: vec![0; n * 256], l: mbl * 16, h: mbh * 16 },
            cb: Plan { p: vec![0; n * 64], l: mbl * 8, h: mbh * 8 },
            cr: Plan { p: vec![0; n * 64], l: mbl * 8, h: mbh * 8 },
            modes: vec![-1; stride * 8],
            stride,
            genre: vec![0; n],
            qscale: vec![0; n],
            cbp_luma: vec![0; n],
            cbp_chroma: vec![0; n],
            deblock: vec![0; n],
            faits: vec![false; n],
            bloc: [0; 16],
            mb_x: 0,
            mb_y: 0,
            resync_x: 0,
            resync_y: 0,
            premiere_ligne: true,
        })
    }

    /// Modes 4 × 4 de RV40 (`rv40_decode_intra_types`) ; `o` : premier
    /// mode du macrobloc dans `modes`.
    fn modes_rv40(&mut self, g: &mut LecteurFf, o: usize) -> Result<(), Erreur> {
        let tb = tables();
        let s = self.stride;
        for i in 0..4 {
            let ligne = o + i * s;
            if i == 0 && self.premiere_ligne {
                let k = code(g, &tb.aic_haut.0)?;
                let p = tb.aic_haut.1[k] as i8;
                self.modes[ligne] = (p >> 2) & 2;
                self.modes[ligne + 1] = (p >> 1) & 2;
                self.modes[ligne + 2] = p & 2;
                self.modes[ligne + 3] = (p << 1) & 2;
                continue;
            }
            let mut j = 0;
            while j < 4 {
                let ptr = ligne + j;
                let a = self.modes[ptr - s + 1] as i32;
                let b = self.modes[ptr - s] as i32;
                let c = self.modes[ptr - 1] as i32;
                let motif = a + b * 16 + c * 256;
                let k = t::RV40_MOTIFS.iter().position(|&m| m as i32 == motif);
                if let (true, Some(k)) = (j < 3, k) {
                    let n = code(g, &tb.aic_deux[k].0)?;
                    let v = tb.aic_deux[k].1[n];
                    self.modes[ptr] = (v >> 4) as i8;
                    self.modes[ptr + 1] = (v & 0xF) as i8;
                    j += 2;
                } else {
                    let v = if b != -1 && c != -1 {
                        let (vlc, syms) = tb.aic_un[(b + c * 10) as usize].as_ref().ok_or(INVALIDE)?;
                        syms[code(g, vlc)?] as i8
                    } else {
                        match c {
                            -1 if b < 2 => (g.bit() as i8) ^ 1,
                            0 | 2 => ((g.bit() as i8) ^ 1) << 1,
                            _ => 0,
                        }
                    };
                    self.modes[ptr] = v;
                    j += 1;
                }
            }
        }
        Ok(())
    }

    /// Modes 4 × 4 de RV30 (`rv30_decode_intra_types`).
    fn modes_rv30(&mut self, g: &mut LecteurFf, o: usize) -> Result<(), Erreur> {
        let s = self.stride;
        for i in 0..4 {
            let mut d = o + i * s;
            for _ in 0..2 {
                let c = golomb_entrelace(g) << 1;
                if c > 160 {
                    return Err(INVALIDE);
                }
                let c = c as usize;
                for k in 0..2 {
                    let a = (self.modes[d - s] + 1) as usize;
                    let b = (self.modes[d - 1] + 1) as usize;
                    let m = t::RV30_ITYPE_CONTEXTE[a * 90 + b * 9 + t::RV30_ITYPE_CODE[c + k] as usize];
                    if m == 9 {
                        return Err(INVALIDE);
                    }
                    self.modes[d] = m as i8;
                    d += 1;
                }
            }
        }
        Ok(())
    }

    /// Un macrobloc intra (`rv34_decode_intra_macroblock`).
    fn macrobloc(&mut self, g: &mut LecteurFf, tr: &Tranche) -> Result<(), Erreur> {
        let (mx, my) = (self.mb_x, self.mb_y);
        let mb = my * self.mbl + mx;
        // Voisins disponibles (avail_cache) : haut, haut-droite, gauche ; celui
        // du coin haut-gauche n'est lu par aucune prédiction (le coin l'est
        // toujours, dès que le haut ou la gauche l'est).
        let dist = (mx as isize - self.resync_x as isize) + (my as isize - self.resync_y as isize) * self.mbl as isize;
        let w = self.mbl as isize;
        let a_gauche = mx > 0 && dist != 0;
        let a_haut = dist >= w;
        let a_hd = mx + 1 < self.mbl && dist >= w - 1;
        let q = tr.quant;
        let o = 4 * self.stride + mx * 4 + 4;
        let is16 = g.bit();
        if is16 {
            let m = g.lire(2) as i8;
            for r in 0..4 {
                self.modes[o + r * self.stride..o + r * self.stride + 4].fill(m);
            }
        } else {
            if !self.rv30 {
                g.sauter(1); // « Need DQUANT » : bit attendu à 1, ignoré
            }
            if self.rv30 {
                self.modes_rv30(g, o)?;
            } else {
                self.modes_rv40(g, o)?;
            }
        }
        let mut qq = q;
        if tr.jeu == 2 && qq < 19 {
            qq += 10;
        } else if tr.jeu != 0 && qq < 26 {
            qq += 5;
        }
        let jeu = &tables().jeux[t::QUANT_VERS_JEU[qq.min(31)] as usize];
        let cbp = motif(g, jeu, is16 as usize)?;
        self.cbp_luma[mb] = cbp as u16;
        self.cbp_chroma[mb] = (cbp >> 16) as u8;
        self.deblock[mb] = 0xFFFF;
        self.qscale[mb] = q as u8;
        self.genre[mb] = if is16 { MB_INTRA16 } else { MB_INTRA };
        let q_ac = t::QSCALE[q] as i32;
        let cq_dc = t::QSCALE[t::CHROMA_QUANT[1][q] as usize] as i32;
        let cq_ac = t::QSCALE[t::CHROMA_QUANT[0][q] as usize] as i32;
        let (sy, sc) = (self.y.l, self.cb.l);
        let mut cbp = cbp;
        if is16 {
            // rv34_output_i16x16
            let dcq = if self.rv30 { t::RV30_LUMA_DC[q] } else { t::RV40_LUMA_DC[q] };
            let q_dc = t::QSCALE[dcq as usize] as i32;
            let mut b16 = [0i16; 16];
            if bloc(&mut b16, g, jeu, 3, 0, q_dc, q_dc, q_ac)? {
                transformee_dc(&mut b16);
            } else {
                transformee_dc_seul(&mut b16);
            }
            let m = ajuster16(ITTRANS16[self.modes[o] as usize & 3], a_haut, a_gauche);
            pred_grand(&mut self.y, mx * 16, my * 16, 16, m)?;
            for j in 0..4 {
                for i in 0..4 {
                    let dc = b16[i + j * 4];
                    let has_ac = if cbp & 1 != 0 { bloc(&mut self.bloc, g, jeu, 2, 0, q_ac, q_ac, q_ac)? } else { false };
                    cbp >>= 1;
                    let pos = (my * 16 + j * 4) * sy + mx * 16 + i * 4;
                    if has_ac {
                        self.bloc[0] = dc;
                        idct_ajouter(&mut self.y.p, pos, sy, &mut self.bloc);
                    } else {
                        idct_dc_ajouter(&mut self.y.p, pos, sy, dc as i32);
                    }
                }
            }
            let mut m = ITTRANS16[self.modes[o] as usize & 3];
            if m == PLANE8 {
                m = DC8;
            }
            let m = ajuster16(m, a_haut, a_gauche);
            for k in 0..2 {
                let pl = if k == 0 { &mut self.cb } else { &mut self.cr };
                pred_grand(pl, mx * 8, my * 8, 8, m)?;
                for i in 0..4 {
                    let code_bloc = cbp & 1 != 0;
                    cbp >>= 1;
                    if !code_bloc {
                        continue;
                    }
                    let pos = (my * 8 + (i >> 1) * 4) * sc + mx * 8 + (i & 1) * 4;
                    let pl = if k == 0 { &mut self.cb } else { &mut self.cr };
                    traiter(&mut self.bloc, g, jeu, &mut pl.p, pos, sc, 0, 1, cq_dc, cq_ac)?;
                }
            }
        } else {
            // rv34_output_intra
            let mut avail = [false; 48];
            avail[1] = a_haut;
            avail[2] = a_haut;
            avail[3] = a_haut;
            avail[4] = a_haut;
            avail[5] = a_hd;
            avail[8] = a_gauche;
            avail[16] = a_gauche;
            avail[24] = a_gauche;
            avail[32] = a_gauche;
            for j in 0..4 {
                for i in 0..4 {
                    let idx = 9 + j * 8 + i;
                    let mode = *ITTRANS.get(self.modes[o + j * self.stride + i] as usize).ok_or(INVALIDE)?;
                    pred4x4(&mut self.y, mx * 16 + i * 4, my * 16 + j * 4, mode, avail[idx - 8], avail[idx - 1], avail[idx + 7], avail[idx - 7])?;
                    avail[idx] = true;
                    let code_bloc = cbp & 1 != 0;
                    cbp >>= 1;
                    if !code_bloc {
                        continue;
                    }
                    let pos = (my * 16 + j * 4) * sy + mx * 16 + i * 4;
                    traiter(&mut self.bloc, g, jeu, &mut self.y.p, pos, sy, 1, 0, q_ac, q_ac)?;
                }
            }
            for k in 0..2 {
                // avail_cache : 2 et 3 haut, 4 haut-droite, 5 et 9 gauche ; 6, 7,
                // 10, 11 : blocs du macrobloc, remis à zéro pour chaque plan.
                let mut cache = [false; 12];
                cache[2] = a_haut;
                cache[3] = a_haut;
                cache[4] = a_hd;
                cache[5] = a_gauche;
                cache[9] = a_gauche;
                for j in 0..2 {
                    for i in 0..2 {
                        let ac = 6 + j * 4 + i;
                        let mode = *ITTRANS.get(self.modes[o + j * 2 * self.stride + i * 2] as usize).ok_or(INVALIDE)?;
                        let pl = if k == 0 { &mut self.cb } else { &mut self.cr };
                        pred4x4(pl, mx * 8 + i * 4, my * 8 + j * 4, mode, cache[ac - 4], cache[ac - 1], i == 0 && j == 0, cache[ac - 3])?;
                        cache[ac] = true;
                        let code_bloc = cbp & 1 != 0;
                        cbp >>= 1;
                        if !code_bloc {
                            continue;
                        }
                        let pos = (my * 8 + j * 4) * sc + mx * 8 + i * 4;
                        let pl = if k == 0 { &mut self.cb } else { &mut self.cr };
                        traiter(&mut self.bloc, g, jeu, &mut pl.p, pos, sc, 0, 1, cq_dc, cq_ac)?;
                    }
                }
            }
        }
        self.faits[mb] = true;
        Ok(())
    }
}

/// `rv34_process_block`.
#[allow(clippy::too_many_arguments)]
fn traiter(b: &mut [i16; 16], g: &mut LecteurFf, j: &Jeu, p: &mut [u8], pos: usize, s: usize, fc: usize, sc: usize, q_dc: i32, q_ac: i32) -> Result<(), Erreur> {
    if bloc(b, g, j, fc, sc, q_dc, q_ac, q_ac)? {
        idct_ajouter(p, pos, s, b);
    } else {
        idct_dc_ajouter(p, pos, s, b[0] as i32);
        b[0] = 0;
    }
    Ok(())
}

// ------------------------------------------------------------ filtres

const DITHER_L: [i32; 16] = [0x40, 0x50, 0x20, 0x60, 0x30, 0x50, 0x40, 0x30, 0x50, 0x40, 0x50, 0x30, 0x60, 0x20, 0x50, 0x40];
const DITHER_R: [i32; 16] = [0x40, 0x30, 0x60, 0x20, 0x50, 0x30, 0x30, 0x40, 0x40, 0x40, 0x50, 0x30, 0x20, 0x60, 0x30, 0x40];

/// Pixel `k` (de -4 à 3) de part et d'autre d'un bord, ligne `i`.
#[inline]
fn ix(o: usize, pas: usize, long: usize, i: usize, k: isize) -> usize {
    (o as isize + i as isize * long as isize + k * pas as isize) as usize
}

fn force(p: &[u8], o: usize, pas: usize, long: usize, beta: i32, beta2: i32, bord: bool) -> (bool, bool, bool) {
    let v = |i: usize, k: isize| p[ix(o, pas, long, i, k)] as i32;
    let (mut s10, mut s01, mut s12, mut s21) = (0, 0, 0, 0);
    for i in 0..4 {
        s10 += v(i, -2) - v(i, -1);
        s01 += v(i, 1) - v(i, 0);
    }
    let p1 = s10.abs() < (beta << 2);
    let q1 = s01.abs() < (beta << 2);
    if (!p1 && !q1) || !bord {
        return (false, p1, q1);
    }
    for i in 0..4 {
        s12 += v(i, -2) - v(i, -3);
        s21 += v(i, 1) - v(i, 2);
    }
    let fort = p1 && s12.abs() < beta2 && q1 && s21.abs() < beta2;
    (fort, p1, q1)
}

#[allow(clippy::too_many_arguments)]
fn faible(p: &mut [u8], o: usize, pas: usize, long: usize, fp1: bool, fq1: bool, alpha: i32, beta: i32, lim_p0q0: i32, lim_q1: i32, lim_p1: i32) {
    for i in 0..4 {
        let at = |k: isize| ix(o, pas, long, i, k);
        let v = |p: &[u8], k: isize| p[at(k)] as i32;
        let d_p1p0 = v(p, -2) - v(p, -1);
        let d_q1q0 = v(p, 1) - v(p, 0);
        let d_p1p2 = v(p, -2) - v(p, -3);
        let d_q1q2 = v(p, 1) - v(p, 2);
        let mut t = v(p, 0) - v(p, -1);
        if t == 0 {
            continue;
        }
        let u = (alpha * t.abs()) >> 7;
        if u > 3 - (fp1 && fq1) as i32 {
            continue;
        }
        t *= 4;
        if fp1 && fq1 {
            t += v(p, -2) - v(p, 1);
        }
        let diff = ((t + 4) >> 3).clamp(-lim_p0q0, lim_p0q0);
        p[at(-1)] = (v(p, -1) + diff).clamp(0, 255) as u8;
        p[at(0)] = (v(p, 0) - diff).clamp(0, 255) as u8;
        if fp1 && d_p1p2.abs() <= beta {
            let t = (d_p1p0 + d_p1p2 - diff) >> 1;
            p[at(-2)] = (v(p, -2) - t.clamp(-lim_p1, lim_p1)).clamp(0, 255) as u8;
        }
        if fq1 && d_q1q2.abs() <= beta {
            let t = (d_q1q0 + d_q1q2 + diff) >> 1;
            p[at(1)] = (v(p, 1) - t.clamp(-lim_q1, lim_q1)).clamp(0, 255) as u8;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fort(p: &mut [u8], o: usize, pas: usize, long: usize, alpha: i32, lims: i32, dmode: usize, chroma: bool) {
    for i in 0..4 {
        let at = |k: isize| ix(o, pas, long, i, k);
        let v = |p: &[u8], k: isize| p[at(k)] as i32;
        let t = v(p, 0) - v(p, -1);
        if t == 0 {
            continue;
        }
        let sflag = (alpha * t.abs()) >> 7;
        if sflag > 1 {
            continue;
        }
        let mut p0 = (25 * v(p, -3) + 26 * v(p, -2) + 26 * v(p, -1) + 26 * v(p, 0) + 25 * v(p, 1) + DITHER_L[dmode + i]) >> 7;
        let mut q0 = (25 * v(p, -2) + 26 * v(p, -1) + 26 * v(p, 0) + 26 * v(p, 1) + 25 * v(p, 2) + DITHER_R[dmode + i]) >> 7;
        if sflag != 0 {
            p0 = p0.clamp(v(p, -1) - lims, v(p, -1) + lims);
            q0 = q0.clamp(v(p, 0) - lims, v(p, 0) + lims);
        }
        let mut p1 = (25 * v(p, -4) + 26 * v(p, -3) + 26 * v(p, -2) + 26 * p0 + 25 * v(p, 0) + DITHER_L[dmode + i]) >> 7;
        let mut q1 = (25 * v(p, -1) + 26 * q0 + 26 * v(p, 1) + 26 * v(p, 2) + 25 * v(p, 3) + DITHER_R[dmode + i]) >> 7;
        if sflag != 0 {
            p1 = p1.clamp(v(p, -2) - lims, v(p, -2) + lims);
            q1 = q1.clamp(v(p, 1) - lims, v(p, 1) + lims);
        }
        p[at(-2)] = p1 as u8;
        p[at(-1)] = p0 as u8;
        p[at(0)] = q0 as u8;
        p[at(1)] = q1 as u8;
        if !chroma {
            p[at(-3)] = ((25 * v(p, -1) + 26 * v(p, -2) + 51 * v(p, -3) + 26 * v(p, -4) + 64) >> 7) as u8;
            p[at(2)] = ((25 * v(p, 0) + 26 * v(p, 1) + 51 * v(p, 2) + 26 * v(p, 3) + 64) >> 7) as u8;
        }
    }
}

/// `rv40_adaptive_loop_filter` ; `dir` 0 : bord horizontal, 1 : vertical.
#[allow(clippy::too_many_arguments)]
fn adaptatif(p: &mut [u8], o: usize, stride: usize, dmode: usize, lim_q1: i32, lim_p1: i32, alpha: i32, beta: i32, beta2: i32, chroma: bool, bord: bool, dir: usize) {
    let (pas, long) = if dir == 0 { (stride, 1) } else { (1, stride) };
    let (strong, fp1, fq1) = force(p, o, pas, long, beta, beta2, bord);
    let lims = fp1 as i32 + fq1 as i32 + ((lim_q1 + lim_p1) >> 1) + 1;
    if strong {
        fort(p, o, pas, long, alpha, lims, dmode, chroma);
    } else if fp1 && fq1 {
        faible(p, o, pas, long, true, true, alpha, beta, lims, lim_q1, lim_p1);
    } else if fp1 || fq1 {
        faible(p, o, pas, long, fp1, fq1, alpha, beta, lims >> 1, lim_q1 >> 1, lim_p1 >> 1);
    }
}

impl Image {
    fn intra(&self, k: usize) -> bool {
        self.genre[k] == MB_INTRA || self.genre[k] == MB_INTRA16
    }

    /// `rv40_loop_filter` de la rangée `row`.
    fn filtre_rv40(&mut self, row: usize) {
        const MASK_CUR: u32 = 0x0001;
        const MASK_RIGHT: u32 = 0x0008;
        const MASK_BOTTOM: u32 = 0x0010;
        const MASK_TOP: u32 = 0x1000;
        const MASK_Y_TOP_ROW: u32 = 0x000F;
        const MASK_Y_LAST_ROW: u32 = 0xF000;
        const MASK_Y_LEFT_COL: u32 = 0x1111;
        const MASK_Y_RIGHT_COL: u32 = 0x8888;
        const MASK_C_TOP_ROW: u32 = 0x0003;
        const MASK_C_LAST_ROW: u32 = 0x000C;
        const MASK_C_LEFT_COL: u32 = 0x0005;
        const MASK_C_RIGHT_COL: u32 = 0x000A;
        let mbl = self.mbl;
        for mb_x in 0..mbl {
            let k = row * mbl + mb_x;
            if self.intra(k) {
                self.cbp_luma[k] = 0xFFFF;
                self.deblock[k] = 0xFFFF;
                self.cbp_chroma[k] = 0xFF;
            }
        }
        let petite = self.largeur * self.hauteur <= 176 * 144;
        for mb_x in 0..mbl {
            let k = row * mbl + mb_x;
            let q = self.qscale[k] as usize;
            let alpha = t::RV40_ALPHA[q] as i32;
            let beta = t::RV40_BETA[q] as i32;
            let beta_y = beta * 3 + if petite { beta } else { 0 };
            let beta_c = beta * 3;
            let avail = [true, row > 0, mb_x > 0, row + 1 < self.mbh];
            let voisin = [k as isize, k as isize - mbl as isize, k as isize - 1, (k + mbl) as isize];
            let (mut mvmasks, mut cbp, mut uvcbp, mut strong, mut clip) = ([0u32; 4], [0u32; 4], [[0u32; 2]; 4], [false; 4], [0i32; 4]);
            for i in 0..4 {
                let genre;
                if avail[i] {
                    let pos = voisin[i] as usize;
                    mvmasks[i] = self.deblock[pos] as u32;
                    genre = pos;
                    cbp[i] = self.cbp_luma[pos] as u32;
                    uvcbp[i] = [(self.cbp_chroma[pos] & 0xF) as u32, (self.cbp_chroma[pos] >> 4) as u32];
                } else {
                    genre = k;
                }
                strong[i] = self.intra(genre);
                clip[i] = t::RV40_CLIP[strong[i] as usize + 1][q] as i32;
            }
            let (cur, top, left, bottom) = (0, 1, 2, 3);
            let y_to_deblock = mvmasks[cur] | (mvmasks[bottom] << 16);
            let mut y_h = y_to_deblock | ((cbp[cur] << 4) & !MASK_Y_TOP_ROW) | ((cbp[top] & MASK_Y_LAST_ROW) >> 12);
            let mut y_v = y_to_deblock | ((cbp[cur] << 1) & !MASK_Y_LEFT_COL) | ((cbp[left] & MASK_Y_RIGHT_COL) >> 3);
            if mb_x == 0 {
                y_v &= !MASK_Y_LEFT_COL;
            }
            if row == 0 {
                y_h &= !MASK_Y_TOP_ROW;
            }
            if row == self.mbh - 1 || strong[cur] || strong[bottom] {
                y_h &= !(MASK_Y_TOP_ROW << 16);
            }
            let mut c_to = [0u32; 2];
            let mut c_v = [0u32; 2];
            let mut c_h = [0u32; 2];
            for i in 0..2 {
                c_to[i] = (uvcbp[bottom][i] << 4) | uvcbp[cur][i];
                c_v[i] = c_to[i] | ((uvcbp[cur][i] << 1) & !MASK_C_LEFT_COL) | ((uvcbp[left][i] & MASK_C_RIGHT_COL) >> 1);
                c_h[i] = c_to[i] | ((uvcbp[top][i] & MASK_C_LAST_ROW) >> 2) | (uvcbp[cur][i] << 2);
                if mb_x == 0 {
                    c_v[i] &= !MASK_C_LEFT_COL;
                }
                if row == 0 {
                    c_h[i] &= !MASK_C_TOP_ROW;
                }
                if row == self.mbh - 1 || strong[cur] || strong[bottom] {
                    c_h[i] &= !(MASK_C_TOP_ROW << 4);
                }
            }
            let sy = self.y.l;
            for j in (0..16).step_by(4) {
                for i in 0..4 {
                    let ij = i + j;
                    let o = mb_x * 16 + i * 4 + (row * 16 + j) * sy;
                    let clip_cur = if y_to_deblock & (MASK_CUR << ij) != 0 { clip[cur] } else { 0 };
                    let dither = if j != 0 { ij } else { i * 4 };
                    if y_h & (MASK_BOTTOM << ij) != 0 {
                        let lq = if y_to_deblock & (MASK_BOTTOM << ij) != 0 { clip[cur] } else { 0 };
                        adaptatif(&mut self.y.p, o + 4 * sy, sy, dither, lq, clip_cur, alpha, beta, beta_y, false, false, 0);
                    }
                    if y_v & (MASK_CUR << ij) != 0 && (i != 0 || !(strong[cur] || strong[left])) {
                        let clip_left = if i == 0 {
                            if mvmasks[left] & (MASK_RIGHT << j) != 0 {
                                clip[left]
                            } else {
                                0
                            }
                        } else if y_to_deblock & (MASK_CUR << (ij - 1)) != 0 {
                            clip[cur]
                        } else {
                            0
                        };
                        adaptatif(&mut self.y.p, o, sy, dither, clip_cur, clip_left, alpha, beta, beta_y, false, false, 1);
                    }
                    if j == 0 && y_h & (MASK_CUR << i) != 0 && (strong[cur] || strong[top]) {
                        let lp = if mvmasks[top] & (MASK_TOP << i) != 0 { clip[top] } else { 0 };
                        adaptatif(&mut self.y.p, o, sy, dither, clip_cur, lp, alpha, beta, beta_y, false, true, 0);
                    }
                    if y_v & (MASK_CUR << ij) != 0 && i == 0 && (strong[cur] || strong[left]) {
                        let clip_left = if mvmasks[left] & (MASK_RIGHT << j) != 0 { clip[left] } else { 0 };
                        adaptatif(&mut self.y.p, o, sy, dither, clip_cur, clip_left, alpha, beta, beta_y, false, true, 1);
                    }
                }
            }
            let sc = self.cb.l;
            for kk in 0..2 {
                let pl = if kk == 0 { &mut self.cb.p } else { &mut self.cr.p };
                for j in 0..2 {
                    for i in 0..2 {
                        let ij = i + j * 2;
                        let o = mb_x * 8 + i * 4 + (row * 8 + j * 4) * sc;
                        let clip_cur = if c_to[kk] & (MASK_CUR << ij) != 0 { clip[cur] } else { 0 };
                        if c_h[kk] & (MASK_CUR << (ij + 2)) != 0 {
                            let clip_bot = if c_to[kk] & (MASK_CUR << (ij + 2)) != 0 { clip[cur] } else { 0 };
                            adaptatif(pl, o + 4 * sc, sc, i * 8, clip_bot, clip_cur, alpha, beta, beta_c, true, false, 0);
                        }
                        if c_v[kk] & (MASK_CUR << ij) != 0 && (i != 0 || !(strong[cur] || strong[left])) {
                            let clip_left = if i == 0 {
                                if uvcbp[left][kk] & (MASK_CUR << (2 * j + 1)) != 0 {
                                    clip[left]
                                } else {
                                    0
                                }
                            } else if c_to[kk] & (MASK_CUR << (ij - 1)) != 0 {
                                clip[cur]
                            } else {
                                0
                            };
                            adaptatif(pl, o, sc, j * 8, clip_cur, clip_left, alpha, beta, beta_c, true, false, 1);
                        }
                        if j == 0 && c_h[kk] & (MASK_CUR << ij) != 0 && (strong[cur] || strong[top]) {
                            let clip_top = if uvcbp[top][kk] & (MASK_CUR << (ij + 2)) != 0 { clip[top] } else { 0 };
                            adaptatif(pl, o, sc, i * 8, clip_cur, clip_top, alpha, beta, beta_c, true, true, 0);
                        }
                        if c_v[kk] & (MASK_CUR << ij) != 0 && i == 0 && (strong[cur] || strong[left]) {
                            let clip_left = if uvcbp[left][kk] & (MASK_CUR << (2 * j + 1)) != 0 { clip[left] } else { 0 };
                            adaptatif(pl, o, sc, j * 8, clip_cur, clip_left, alpha, beta, beta_c, true, true, 1);
                        }
                    }
                }
            }
        }
    }

    /// `rv30_loop_filter` de la rangée `row` : bords verticaux, puis horizontaux.
    fn filtre_rv30(&mut self, row: usize) {
        let faible = |p: &mut [u8], o: usize, pas: usize, long: usize, lim: i32| {
            for i in 0..4 {
                let at = |k: isize| ix(o, pas, long, i, k);
                let v = |p: &[u8], k: isize| p[at(k)] as i32;
                let diff = (((v(p, -2) - v(p, 1)) - (v(p, -1) - v(p, 0)) * 4) >> 3).clamp(-lim, lim);
                p[at(-1)] = (v(p, -1) + diff).clamp(0, 255) as u8;
                p[at(0)] = (v(p, 0) - diff).clamp(0, 255) as u8;
            }
        };
        let mbl = self.mbl;
        for mb_x in 0..mbl {
            let k = row * mbl + mb_x;
            if self.intra(k) {
                self.deblock[k] = 0xFFFF;
                self.cbp_chroma[k] = 0xFF;
            }
        }
        let (sy, sc) = (self.y.l, self.cb.l);
        let mut left_lim = 0;
        for mb_x in 0..mbl {
            let k = row * mbl + mb_x;
            let cur_lim = t::RV30_LIMITES[self.qscale[k] as usize] as i32;
            if mb_x > 0 {
                left_lim = t::RV30_LIMITES[self.qscale[k - 1] as usize] as i32;
            }
            for j in (0..16).step_by(4) {
                for i in (mb_x == 0) as usize..4 {
                    let ij = i + j;
                    let o = mb_x * 16 + (row * 16 + j) * sy + 4 * i;
                    let lim = if self.deblock[k] & (1 << ij) != 0 {
                        cur_lim
                    } else if i == 0 && self.deblock[k - 1] & (1 << (ij + 3)) != 0 {
                        left_lim
                    } else if i != 0 && self.deblock[k] & (1 << (ij - 1)) != 0 {
                        cur_lim
                    } else {
                        0
                    };
                    if lim != 0 {
                        faible(&mut self.y.p, o, 1, sy, lim);
                    }
                }
            }
            for kk in 0..2 {
                let cur_cbp = (self.cbp_chroma[k] >> (kk * 4)) & 0xF;
                let left_cbp = if mb_x > 0 { (self.cbp_chroma[k - 1] >> (kk * 4)) & 0xF } else { 0 };
                let pl = if kk == 0 { &mut self.cb.p } else { &mut self.cr.p };
                for j in (0..8).step_by(4) {
                    for i in (mb_x == 0) as usize..2 {
                        let ij = i + (j >> 1);
                        let o = mb_x * 8 + (row * 8 + j) * sc + 4 * i;
                        let lim = if cur_cbp & (1 << ij) != 0 {
                            cur_lim
                        } else if i == 0 && left_cbp & (1 << (ij + 1)) != 0 {
                            left_lim
                        } else if i != 0 && cur_cbp & (1 << (ij - 1)) != 0 {
                            cur_lim
                        } else {
                            0
                        };
                        if lim != 0 {
                            faible(pl, o, 1, sc, lim);
                        }
                    }
                }
            }
        }
        let mut top_lim = 0;
        for mb_x in 0..mbl {
            let k = row * mbl + mb_x;
            let cur_lim = t::RV30_LIMITES[self.qscale[k] as usize] as i32;
            if row > 0 {
                top_lim = t::RV30_LIMITES[self.qscale[k - mbl] as usize] as i32;
            }
            for j in (4 * (row == 0) as usize..16).step_by(4) {
                for i in 0..4 {
                    let ij = i + j;
                    let o = mb_x * 16 + (row * 16 + j) * sy + 4 * i;
                    let lim = if self.deblock[k] & (1 << ij) != 0 {
                        cur_lim
                    } else if j == 0 && self.deblock[k - mbl] & (1 << (ij + 12)) != 0 {
                        top_lim
                    } else if j != 0 && self.deblock[k] & (1 << (ij - 4)) != 0 {
                        cur_lim
                    } else {
                        0
                    };
                    if lim != 0 {
                        faible(&mut self.y.p, o, sy, 1, lim);
                    }
                }
            }
            for kk in 0..2 {
                let cur_cbp = (self.cbp_chroma[k] >> (kk * 4)) & 0xF;
                let top_cbp = if row > 0 { (self.cbp_chroma[k - mbl] >> (kk * 4)) & 0xF } else { 0 };
                let tout = self.cbp_chroma[k];
                let pl = if kk == 0 { &mut self.cb.p } else { &mut self.cr.p };
                for j in (4 * (row == 0) as usize..8).step_by(4) {
                    for i in 0..2 {
                        let ij = i + (j >> 1);
                        let o = mb_x * 8 + (row * 8 + j) * sc + 4 * i;
                        // ffmpeg teste ici le motif des deux plans de chrominance.
                        let lim = if tout & (1 << ij) != 0 {
                            cur_lim
                        } else if j == 0 && top_cbp & (1 << (ij + 2)) != 0 {
                            top_lim
                        } else if j != 0 && cur_cbp & (1 << (ij - 2)) != 0 {
                            cur_lim
                        } else {
                            0
                        };
                        if lim != 0 {
                            faible(pl, o, sc, 1, lim);
                        }
                    }
                }
            }
        }
    }

    fn filtrer(&mut self, row: usize) {
        if self.rv30 {
            self.filtre_rv30(row);
        } else {
            self.filtre_rv40(row);
        }
    }

    /// Une tranche (`rv34_decode_slice`) : `d`, les données depuis son
    /// début jusqu'à la fin de l'image, dont `taille` octets sont à elle ;
    /// rend vrai si l'image est finie.
    fn tranche(&mut self, f: &Flux, fin: usize, d: &[u8], taille: usize) -> Result<bool, Erreur> {
        let mut g = LecteurFf::borne(d, taille);
        let tr = entete(f, &mut g, (self.largeur, self.hauteur)).ok_or(Erreur::Incoherent("RealVideo 8/9/10 : en-tête de tranche invalide"))?;
        if !tr.intra {
            return Err(non_couvert("tranche prédite dans une image intra"));
        }
        if (tr.largeur, tr.hauteur) != (self.largeur, self.hauteur) {
            return Err(Erreur::Incoherent("RealVideo 8/9/10 : tailles différentes entre tranches"));
        }
        if tr.debut != self.mb_y * self.mbl + self.mb_x {
            // ffmpeg reprend au macrobloc annoncé : trou masqué ou
            // macroblocs décodés deux fois.
            return Err(Erreur::Incoherent("RealVideo 8/9/10 : tranche hors de sa place"));
        }
        let mut restants = fin as isize - tr.debut as isize;
        self.modes.fill(-1);
        self.premiere_ligne = true;
        self.resync_x = self.mb_x;
        self.resync_y = self.mb_y;
        loop {
            // check_slice_end
            if self.mb_y >= self.mbh || restants == 0 {
                break;
            }
            let bits = g.reste();
            if bits <= 0 || (bits < 8 && g.voir(bits as u32) == 0) {
                break;
            }
            self.macrobloc(&mut g, &tr)?;
            self.mb_x += 1;
            if self.mb_x == self.mbl {
                self.mb_x = 0;
                self.mb_y += 1;
                let n = self.stride * 4;
                self.modes.copy_within(n..2 * n, 0);
                self.modes[n..].fill(-1);
                if self.mb_y >= 2 {
                    self.filtrer(self.mb_y - 2);
                }
            }
            if self.mb_x == self.resync_x {
                self.premiere_ligne = false;
            }
            restants -= 1;
        }
        Ok(self.mb_y == self.mbh)
    }
}

/// Bits du choix de taille de RV30 : `av_log2(max_rpr) + 1` (1 pour 0).
fn bits_rpr(max_rpr: u32) -> u32 {
    if max_rpr == 0 {
        1
    } else {
        32 - max_rpr.leading_zeros()
    }
}

/// Début de la tranche `n` (`get_slice_offset`) : petit-boutiste si le
/// champ qui le précède vaut 1, gros-boutiste sinon ; la fin des données
/// après la dernière.
fn debut_tranche(d: &[u8], n: usize, nombre: usize, taille: i64) -> i64 {
    if n < nombre {
        let a = 1 + 8 * n;
        let un = u32::from_le_bytes([d[a], d[a + 1], d[a + 2], d[a + 3]]);
        let b = [d[a + 4], d[a + 5], d[a + 6], d[a + 7]];
        (if un == 1 { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }) as i32 as i64
    } else {
        taille
    }
}

/// Décode l'image clé `d` (table des tranches comprise) ; `config` : données
/// propres au flux ; `largeur`, `hauteur` : taille déclarée par le conteneur.
pub fn decoder(config: &[u8], d: &[u8], largeur: usize, hauteur: usize, rv30: bool) -> Result<Plans, Erreur> {
    if rv30 && config.len() < 2 {
        return Err(Erreur::Incoherent("RealVideo 8 : configuration trop courte"));
    }
    let f = Flux { rv30, config, origine: (largeur, hauteur) };
    let nombre = *d.first().ok_or(INVALIDE)? as usize + 1;
    if d.len() < 1 + 8 * nombre {
        return Err(Erreur::Incoherent("RealVideo 8/9/10 : table des tranches tronquée"));
    }
    let donnees = &d[1 + 8 * nombre..];
    let taille = donnees.len() as i64;
    let debut0 = debut_tranche(d, 0, nombre, taille);
    if debut0 < 0 || debut0 > taille {
        return Err(Erreur::Incoherent("RealVideo 8/9/10 : début de tranche invalide"));
    }
    let premiere = entete(&f, &mut LecteurFf::new(&donnees[debut0 as usize..]), (largeur, hauteur));
    let premiere = match premiere {
        Some(p) if p.debut == 0 => p,
        _ => return Err(Erreur::Incoherent("RealVideo 8/9/10 : première tranche invalide")),
    };
    if !premiere.intra {
        return Err(non_couvert("image prédite"));
    }
    // Taille de la première tranche (ffmpeg la contrôle si elle change) ou
    // du conteneur (contrôlée à l'ouverture du décodeur).
    if !taille_valide(premiere.largeur, premiere.hauteur) {
        return Err(Erreur::Incoherent("RealVideo 8/9/10 : dimensions invalides"));
    }
    let mut im = Image::new(rv30, premiere.largeur, premiere.hauteur)?;
    let nmb = im.mbl * im.mbh;
    let mut fini = false;
    for i in 0..nombre {
        let a = debut_tranche(d, i, nombre, taille);
        let b = debut_tranche(d, i + 1, nombre, taille);
        if a < 0 || a > b || b > taille {
            break;
        }
        let mut n = b - a;
        let mut fin = nmb;
        if i + 1 < nombre {
            let c = debut_tranche(d, i + 2, nombre, taille);
            if c < b || c > taille {
                break;
            }
            match entete(&f, &mut LecteurFf::new(&donnees[b as usize..]), (im.largeur, im.hauteur)) {
                None => n = c - a,
                Some(s) => fin = s.debut,
            }
        }
        fini = im.tranche(&f, fin, &donnees[a as usize..], n as usize)?;
        if fini {
            break;
        }
    }
    if !fini || im.faits.iter().any(|&f| !f) {
        return Err(Erreur::Incoherent("RealVideo 8/9/10 : macroblocs manquants"));
    }
    im.filtrer(im.mbh - 1);
    let (l, h) = (im.largeur, im.hauteur);
    let (lc, hc) = (l.div_ceil(2), h.div_ceil(2));
    let mut y = Vec::with_capacity(l * h);
    for r in 0..h {
        y.extend_from_slice(&im.y.p[r * im.y.l..r * im.y.l + l]);
    }
    let (mut cb, mut cr) = (Vec::with_capacity(lc * hc), Vec::with_capacity(lc * hc));
    for r in 0..hc {
        cb.extend_from_slice(&im.cb.p[r * im.cb.l..r * im.cb.l + lc]);
        cr.extend_from_slice(&im.cr.p[r * im.cr.l..r * im.cr.l + lc]);
    }
    // Proportions gardées par ffmpeg lors d'un changement de taille.
    let sar = ((l, h) != (largeur, hauteur) && largeur > 0 && hauteur > 0).then(|| reduire((h * largeur) as u32, (l * hauteur) as u32));
    let sar = sar.filter(|&(a, b)| a != b);
    Ok(Plans { largeur: l, hauteur: h, y, cb, cr, a: Vec::new(), sous_h: 2, sous_v: 2, profondeur: 8, couleurs: None, sar, trame_seule: false })
}

fn reduire(a: u32, b: u32) -> (u32, u32) {
    let (mut x, mut y) = (a, b);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    let g = x.max(1);
    (a / g, b / g)
}

/// L'image est-elle intra ? D'après l'en-tête de sa première tranche.
pub fn est_cle(d: &[u8], rv30: bool) -> Option<bool> {
    let n = *d.first()? as usize + 1;
    let corps = d.get(1 + 8 * n..)?;
    let a = 1;
    let un = u32::from_le_bytes(d.get(a..a + 4)?.try_into().ok()?);
    let b: [u8; 4] = d.get(a + 4..a + 8)?.try_into().ok()?;
    let debut = if un == 1 { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } as usize;
    let o = *corps.get(debut)?;
    // RV30 : 3 bits nuls, puis le type ; RV40 : 1 bit nul, puis le type.
    let genre = if rv30 { (o >> 3) & 3 } else { (o >> 5) & 3 };
    Some(genre <= 1)
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Écrit des champs (valeur, bits) de poids fort en tête.
    fn bits(champs: &[(u64, u32)]) -> Vec<u8> {
        let mut o = Vec::new();
        let (mut acc, mut n) = (0u8, 0u32);
        for &(v, l) in champs {
            for k in (0..l).rev() {
                acc = (acc << 1) | ((v >> k) & 1) as u8;
                n += 1;
                if n == 8 {
                    o.push(acc);
                    (acc, n) = (0, 0);
                }
            }
        }
        if n > 0 {
            o.push(acc << (8 - n));
        }
        o
    }

    fn golomb(v: u32) -> Vec<(u64, u32)> {
        let v = v as u64 + 1;
        let n = 63 - v.leading_zeros();
        let mut c: Vec<(u64, u32)> = (0..n).rev().flat_map(|k| [(0, 1), ((v >> k) & 1, 1)]).collect();
        c.push((1, 1));
        c
    }

    #[test]
    fn golomb_entrelace_comme_ffmpeg() {
        for v in [0u32, 1, 2, 5, 14, 15, 30, 80, 81, 160, 1000, 123_456] {
            let mut c = golomb(v);
            c.push((0b1011, 4));
            let d = bits(&c);
            let mut g = LecteurFf::new(&d);
            assert_eq!(golomb_entrelace(&mut g), v, "{v}");
            assert_eq!(g.lire(4), 0b1011, "{v} : position");
        }
        // Code sans fin : arrêté 8 bits après la borne (un octet nul : 255),
        // ou quand la valeur dépasse 2^27.
        assert_eq!(golomb_entrelace(&mut LecteurFf::new(&[0])), 255);
        assert_eq!(golomb_entrelace(&mut LecteurFf::new(&[0; 16])), 0x0FFF_FFFF);
        // La borne d'une tranche, pas la fin des données, arrête la lecture.
        assert_eq!(golomb_entrelace(&mut LecteurFf::borne(&[0; 16], 1)), 255);
    }

    #[test]
    fn codes_canoniques_et_dans_l_ordre() {
        // Longueurs 1, 2, (rien), 2 : codes 0, 10, 11.
        let v = canoniques(&[1, 2, 0, 2]);
        for (b, rang) in [(0b0000_0000u8, 0), (0b1000_0000, 1), (0b1100_0000, 3)] {
            assert_eq!(v.lire(&mut LecteurFf::new(&[b])).unwrap(), rang);
        }
        // Codes attribués dans l'ordre donné : 0, 10, 11.
        let (v, s) = dans_l_ordre(&[(7, 1), (3, 2), (9, 2)]);
        assert_eq!(s, [7, 3, 9]);
        for (b, rang) in [(0b0111_1111u8, 0), (0b1000_0000, 1), (0b1100_0000, 2)] {
            assert_eq!(v.lire(&mut LecteurFf::new(&[b])).unwrap(), rang);
        }
        // Tous les jeux se construisent ; leurs codes sont complets.
        let t = tables();
        assert_eq!(t.jeux.len(), 5);
        assert_eq!(t.aic_un.iter().filter(|x| x.is_none()).count(), 9);
    }

    #[test]
    fn transformees_du_seul_terme_continu() {
        for dc in [-32768i32, -4000, -1, 0, 1, 7, 300, 32767] {
            let mut a = [0i16; 16];
            a[0] = dc as i16;
            let mut b = a;
            transformee_dc(&mut a);
            transformee_dc_seul(&mut b);
            assert_eq!(a, b, "{dc}");
            let (mut p, mut q) = (vec![100u8; 64], vec![100u8; 64]);
            let mut c = [0i16; 16];
            c[0] = dc as i16;
            idct_ajouter(&mut p, 9, 8, &mut c);
            assert_eq!(c, [0; 16], "bloc vidé");
            idct_dc_ajouter(&mut q, 9, 8, dc);
            assert_eq!(p, q, "{dc}");
        }
    }

    #[test]
    fn tables_de_tranches_petit_et_gros_boutistes() {
        let mut d = vec![1u8];
        d.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        d.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 40]);
        assert_eq!(debut_tranche(&d, 0, 2, 99), 0);
        assert_eq!(debut_tranche(&d, 1, 2, 99), 40);
        assert_eq!(debut_tranche(&d, 2, 2, 99), 99);
        d[9..17].copy_from_slice(&[1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(debut_tranche(&d, 1, 2, 99), -1);
    }

    fn flux40() -> Flux<'static> {
        Flux { rv30: false, config: &[], origine: (176, 144) }
    }

    #[test]
    fn entetes_de_rv40() {
        // Intra, q 9, jeu 2, taille normalisée 320 × 240, premier macrobloc 17 (9 bits).
        let d = bits(&[(0, 1), (0, 2), (9, 5), (0, 2), (2, 2), (0, 1), (5, 13), (3, 3), (3, 3), (17, 9)]);
        let t = entete(&flux40(), &mut LecteurFf::new(&d), (1, 1)).unwrap();
        assert_eq!((t.intra, t.quant, t.jeu, t.largeur, t.hauteur, t.debut), (true, 9, 2, 320, 240, 17));
        // Hauteurs choisies par un bit (180, 360, 576) ; largeur en échappement : 255 × 4 + 3 × 4.
        let d = bits(&[(0, 1), (1, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (7, 3), (255, 8), (3, 8), (6, 3), (1, 1), (0, 11)]);
        let t = entete(&flux40(), &mut LecteurFf::new(&d), (1, 1)).unwrap();
        assert_eq!((t.intra, t.largeur, t.hauteur), (true, 1032, 360), "type 1 : intra");
        // Image prédite qui garde la taille courante.
        let d = bits(&[(0, 1), (2, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (1, 1), (0, 7)]);
        let t = entete(&flux40(), &mut LecteurFf::new(&d), (176, 144)).unwrap();
        assert_eq!((t.intra, t.largeur, t.hauteur), (false, 176, 144));
        // Bit de tête, bits réservés, échappement tronqué, largeur ou hauteur
        // nulle, image démesurée (2^20 × 144, au-delà d'av_image_check_size) : refus.
        let mut demesuree = vec![(0, 1), (0, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (7, 3)];
        demesuree.extend(std::iter::repeat_n((255, 8), 1028));
        demesuree.extend([(4, 8), (2, 3), (0, 32)]);
        for d in [
            bits(&[(1, 1), (0, 31)]),
            bits(&[(0, 1), (0, 2), (9, 5), (1, 2), (0, 22)]),
            bits(&[(0, 1), (0, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (7, 3), (255, 8)]),
            bits(&[(0, 1), (0, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (7, 3), (0, 8), (0, 3), (0, 8)]),
            bits(&[(0, 1), (0, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (0, 3), (7, 3), (1, 1), (0, 8), (0, 16)]),
            bits(&demesuree),
        ] {
            assert!(entete(&flux40(), &mut LecteurFf::new(&d), (176, 144)).is_none(), "{d:02x?}");
        }
    }

    #[test]
    fn entetes_de_rv30() {
        // Trois tailles dans la configuration : choix sur 2 bits.
        let config = [0u8, 3, 0, 8, 0x30, 0x20, 0, 2, 22, 18, 44, 36, 30, 25];
        let f = Flux { rv30: true, config: &config, origine: (176, 144) };
        let d = bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (3, 2), (5, 7), (0, 1)]);
        let t = entete(&f, &mut LecteurFf::new(&d), (1, 1)).unwrap();
        assert_eq!((t.largeur, t.hauteur, t.debut, t.quant), (120, 100, 5, 12));
        let d = bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (0, 2), (5, 7), (0, 1)]);
        assert_eq!(entete(&f, &mut LecteurFf::new(&d), (1, 1)).unwrap().largeur, 176);
        // Trois bits de tête non nuls, bit après le type : refus.
        for tete in [(1, 3), (4, 3)] {
            let d = bits(&[tete, (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (0, 2), (5, 7), (0, 1)]);
            assert!(entete(&f, &mut LecteurFf::new(&d), (1, 1)).is_none());
        }
        let d = bits(&[(0, 3), (0, 2), (1, 1), (12, 5), (0, 1), (0, 13), (0, 2), (5, 7), (0, 1)]);
        assert!(entete(&f, &mut LecteurFf::new(&d), (1, 1)).is_none());
        // Choix au-delà de la configuration (4 > 3, ou données trop courtes) : refus.
        let f2 = Flux { rv30: true, config: &config[..11], origine: (176, 144) };
        let d = bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (2, 2), (0, 8)]);
        assert!(entete(&f2, &mut LecteurFf::new(&d), (1, 1)).is_none());
        let c5 = [0u8, 5, 0, 8, 0, 0, 0, 0];
        let f5 = Flux { rv30: true, config: &c5, origine: (176, 144) };
        let d = bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (6, 3), (0, 8)]);
        assert!(entete(&f5, &mut LecteurFf::new(&d), (1, 1)).is_none());
        // Sans taille dans la configuration, le choix tient sur un bit.
        assert_eq!(bits_rpr(0), 1);
        assert_eq!(bits_rpr(1), 1);
        assert_eq!(bits_rpr(3), 2);
        assert_eq!(bits_rpr(4), 3);
        assert_eq!(bits_rpr(7), 3);
    }

    #[test]
    fn tailles_valides_comme_av_image_check_size() {
        assert!(taille_valide(1, 1));
        assert!(!taille_valide(0, 5));
        assert!(!taille_valide(5, 0));
        assert!(taille_valide(16383, 16129));
        assert!(!taille_valide(16383, 16130));
        assert!(!taille_valide(1 << 28, 1));
        // RV30 : taille nulle de la configuration, refusée à la première tranche.
        let config = [0u8, 1, 0, 8, 0x30, 0x20, 0, 2, 0, 0];
        let mut d = vec![0u8, 1, 0, 0, 0, 0, 0, 0, 0];
        d.extend(bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (1, 1), (0, 6), (0, 1), (0, 32)]));
        assert!(matches!(decoder(&config, &d, 176, 144, true), Err(Erreur::Incoherent(_))));
        // Taille nulle du conteneur, gardée par la tranche (RV30 sans taille choisie).
        let mut d = vec![0u8, 1, 0, 0, 0, 0, 0, 0, 0];
        d.extend(bits(&[(0, 3), (0, 2), (0, 1), (12, 5), (0, 1), (0, 13), (0, 1), (0, 6), (0, 1), (0, 32)]));
        assert!(matches!(decoder(&config, &d, 0, 144, true), Err(Erreur::Incoherent(_))));
    }

    #[test]
    fn prediction_hors_de_l_image_refusee() {
        let mut pl = Plan { p: vec![50; 32 * 32], l: 32, h: 32 };
        // Sans voisins : 128, rien n'est lu.
        pred4x4(&mut pl, 0, 0, DDL, false, false, true, false).unwrap();
        assert_eq!(pl.p[0], 128);
        // Diagonale vers le bas à gauche, en haut de l'image : lit la rangée -1.
        assert!(pred4x4(&mut pl, 4, 0, DDL, false, true, false, false).is_err());
        // Haut à droite au bord droit, sans le haut : lit au-delà de la largeur.
        assert!(pred4x4(&mut pl, 28, 8, VL, false, true, false, false).is_err());
        // Avec le haut, les pixels de droite absents sont ceux du haut répétés.
        pred4x4(&mut pl, 28, 8, VL, true, true, false, false).unwrap();
        // Bas à gauche (HU) au bord gauche : x = -1.
        assert!(pred4x4(&mut pl, 0, 4, HU, true, false, true, true).is_err());
        // 16 × 16 : le plan lit le coin haut-gauche.
        assert!(pred_grand(&mut pl, 0, 16, 16, PLANE8).is_err());
        pred_grand(&mut pl, 16, 16, 16, PLANE8).unwrap();
    }

    #[test]
    fn refus_et_images_cles() {
        let entete40 = |genre: u64| bits(&[(0, 1), (genre, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (1, 1), (0, 7)]);
        let paquet = |corps: &[u8]| {
            let mut d = vec![0u8, 1, 0, 0, 0, 0, 0, 0, 0];
            d.extend_from_slice(corps);
            d
        };
        // Image prédite : non couverte ; type 1 : intra.
        let mut p = entete40(2);
        p.extend_from_slice(&[0; 16]);
        assert_eq!(est_cle(&paquet(&p), false), Some(false));
        assert!(matches!(decoder(&[], &paquet(&p), 176, 144, false), Err(Erreur::CodecNonCouvert(_))));
        assert_eq!(est_cle(&paquet(&entete40(1)), false), Some(true));
        // RV30 : trois bits nuls, puis le type.
        assert_eq!(est_cle(&paquet(&[0b0001_0000]), true), Some(false));
        assert_eq!(est_cle(&paquet(&[0b0000_1000]), true), Some(true));
        // Table des tranches tronquée, début hors des données, configuration de RV30 trop courte.
        assert!(decoder(&[], &[3, 1, 0, 0, 0], 176, 144, false).is_err());
        assert!(decoder(&[], &[0, 1, 0, 0, 0, 9, 0, 0, 0, 0], 176, 144, false).is_err());
        assert!(decoder(&[0], &paquet(&[0; 8]), 176, 144, true).is_err());
        assert_eq!(est_cle(&[], false), None);
        // Première tranche qui ne commence pas l'image : refus.
        let d = bits(&[(0, 1), (0, 2), (9, 5), (0, 2), (0, 2), (0, 1), (0, 13), (7, 3), (44, 8), (2, 3), (3, 7), (0, 16)]);
        assert!(decoder(&[], &paquet(&d), 176, 144, false).is_err());
    }
}

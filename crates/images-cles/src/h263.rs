//! Images intra de H.263 (UIT-T H.263), en Rust sûr : vidéos 3GP des anciens
//! téléphones, visioconférence, FLV Sorenson Spark, en-tête court de MPEG-4
//! Part 2.
//!
//! Couvert : H.263 de base, aux formats normalisés ; H.263+ (PLUSPTYPE) :
//! formats et proportions personnalisés, codage intra avancé (annexe I :
//! prédiction du terme continu et des coefficients, table propre), filtre de
//! déblocage (annexe J), tranches (annexe K), quantification modifiée (annexe
//! T, échappements étendus) ; en-têtes de GOB ; Sorenson Spark (en-tête et
//! échappements propres). Les autres annexes ne concernent que les images
//! prédites, sauf le codage arithmétique (annexe E), refusé.
//!
//! Le décodage suit ffmpeg (`ituh263dec.c`, `h263.c`) : même lecture des
//! en-têtes, même reprise après une fin de tranche, même filtre appliqué
//! macrobloc par macrobloc. La transformée inverse est celle de `idct`.

use std::sync::OnceLock;

use crate::bits::Lecteur;
use crate::tables_mpeg::{ALTERNE_H, ALTERNE_V, B6, B8, ZIGZAG};
use crate::tables_msmpeg4::{TableRl, CHROMA_QP, FORCE_FILTRE, FORMATS_H263, MBA_LONGUEUR, MBA_MAX, PROPORTIONS_H263, QUANT_MODIFIE, TCOEF_AIC, TCOEF_H263};
use crate::vlc::Vlc;
use crate::{idct, Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("H.263 : {quoi}"))
}

const INCOHERENT: Erreur = Erreur::Incoherent("H.263 : macrobloc illisible");

/// Variante du flux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variante {
    H263,
    /// Sorenson Spark (FLV) : en-tête propre ; échappements de H.263 (format 0)
    /// ou sur 7 ou 11 bits (format 1).
    Sorenson,
}

/// Une table de coefficients prête à lire.
pub(crate) struct Coefficients {
    vlc: Vlc,
    table: &'static TableRl,
}

impl Coefficients {
    pub(crate) fn new(table: &'static TableRl) -> Coefficients {
        Coefficients { vlc: Vlc::new(table.codes), table }
    }

    /// (dernier, parcours, niveau) d'un code, ou `None` pour l'échappement.
    pub(crate) fn lire(&self, l: &mut Lecteur) -> Result<Option<(bool, usize, i32)>, Erreur> {
        let k = self.vlc.lire(l)?;
        if k == self.table.parcours.len() {
            return Ok(None);
        }
        Ok(Some((k >= self.table.dernier, self.table.parcours[k] as usize, self.table.niveaux[k] as i32)))
    }
}

struct Tables {
    mcbpc: Vlc,
    cbpy: Vlc,
    tcoef: Coefficients,
    aic: Coefficients,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| Tables { mcbpc: Vlc::new(&B6), cbpy: Vlc::new(&B8), tcoef: Coefficients::new(&TCOEF_H263), aic: Coefficients::new(&TCOEF_AIC) })
}

/// Ce que dit l'en-tête de l'image.
#[derive(Clone, Debug)]
struct Entete {
    largeur: usize,
    hauteur: usize,
    qp: i32,
    aic: bool,
    filtre: bool,
    tranches: bool,
    quant_modifiee: bool,
    /// Échappements de Sorenson Spark (version 1 du format).
    sorenson_v1: bool,
    sar: Option<(u32, u32)>,
    /// Premier macrobloc (en-tête de tranche de l'image, annexe K).
    premier_mb: Option<usize>,
}

/// Saute les octets d'information supplémentaire (PEI, puis 8 bits, tant que PEI = 1).
fn pei(l: &mut Lecteur) -> Result<(), Erreur> {
    let mut n = 0;
    while l.bit()? {
        l.lire(8)?;
        n += 1;
        if n > 1 << 16 {
            return Err(Erreur::Incoherent("H.263 : informations supplémentaires démesurées"));
        }
    }
    Ok(())
}

/// Numéro de macrobloc d'un en-tête de tranche (annexe K).
fn mba(l: &mut Lecteur, nmb: usize) -> Result<usize, Erreur> {
    let i = MBA_MAX.iter().position(|&m| nmb - 1 <= m as usize).unwrap_or(6);
    Ok(l.lire(MBA_LONGUEUR[i] as u32)? as usize)
}

fn entete_h263(l: &mut Lecteur) -> Result<Entete, Erreur> {
    // Code de départ d'image (22 bits) à une position d'octet, comme ffmpeg.
    let mut trouve = false;
    let octets = l.total() / 8;
    for k in 0..octets.saturating_sub(2) {
        l.placer(8 * k);
        if l.voir(22) == 0x20 {
            l.sauter(22)?;
            trouve = true;
            break;
        }
    }
    if !trouve {
        return Err(Erreur::Incoherent("H.263 : code de départ d'image absent"));
    }
    l.lire(8)?; // référence temporelle
    if !l.bit()? || l.bit()? {
        return Err(Erreur::Incoherent("H.263 : PTYPE invalide"));
    }
    l.lire(3)?; // écran partagé, caméra, gel
    let format = l.lire(3)? as usize;
    let mut e = Entete { largeur: 0, hauteur: 0, qp: 0, aic: false, filtre: false, tranches: false, quant_modifiee: false, sorenson_v1: false, sar: Some((12, 11)), premier_mb: None };
    if format != 7 && format != 6 {
        // H.263 de base.
        let (w, h) = FORMATS_H263[format];
        if w == 0 {
            return Err(Erreur::Incoherent("H.263 : format source interdit"));
        }
        (e.largeur, e.hauteur) = (w as usize, h as usize);
        if l.bit()? {
            return Err(non_couvert("image clé qui n'est pas intra"));
        }
        l.lire(1)?; // vecteurs non restreints
        if l.bit()? {
            return Err(non_couvert("codage arithmétique (annexe E)"));
        }
        l.lire(1)?; // prédiction avancée
        l.lire(1)?; // images PB
        e.qp = l.lire(5)? as i32;
        l.lire(1)?; // CPM
    } else {
        // H.263+ : PLUSPTYPE.
        let ufep = l.lire(3)?;
        if ufep == 0 {
            return Err(non_couvert("en-tête incomplet (UFEP = 0) : options de l'image précédente"));
        }
        if ufep != 1 {
            return Err(Erreur::Incoherent("H.263 : UFEP réservé"));
        }
        let format = l.lire(3)? as usize;
        let pcf = l.bit()?;
        let umv = l.bit()?;
        if l.bit()? {
            return Err(non_couvert("codage arithmétique (annexe E)"));
        }
        l.lire(1)?; // prédiction avancée
        e.aic = l.bit()?;
        e.filtre = l.bit()?;
        e.tranches = l.bit()?;
        l.lire(1)?; // sélection de l'image de référence
        l.lire(1)?; // segments indépendants
        l.lire(1)?; // VLC inter alternative
        e.quant_modifiee = l.bit()?;
        l.lire(4)?;
        let genre = l.lire(3)?;
        if genre != 0 && genre != 7 {
            return Err(non_couvert("image clé qui n'est pas intra"));
        }
        l.lire(2)?;
        l.lire(1)?; // arrondi
        l.lire(4)?;
        if format == 6 {
            let par = l.lire(4)? as usize;
            e.largeur = (l.lire(9)? as usize + 1) * 4;
            l.marqueur()?;
            e.hauteur = l.lire(9)? as usize * 4;
            e.sar = if par == 15 {
                let (a, b) = (l.lire(8)?, l.lire(8)?);
                Some((a, b))
            } else {
                Some(PROPORTIONS_H263[par])
            };
        } else {
            let (w, h) = FORMATS_H263[format];
            (e.largeur, e.hauteur) = (w as usize, h as usize);
        }
        if e.largeur == 0 || e.hauteur == 0 {
            return Err(Erreur::Incoherent("H.263 : dimensions nulles"));
        }
        if pcf {
            l.lire(1 + 7)?; // horloge personnalisée
            l.lire(2)?; // référence temporelle étendue
        }
        if umv && !l.bit()? {
            l.lire(1)?;
        }
        if e.tranches {
            l.lire(2)?; // tranches rectangulaires, dans le désordre
        }
        e.qp = l.lire(5)? as i32;
    }
    pei(l)?;
    if e.tranches {
        l.marqueur()?;
        let nmb = e.largeur.div_ceil(16) * e.hauteur.div_ceil(16);
        e.premier_mb = Some(mba(l, nmb)?);
        l.marqueur()?;
    }
    if e.sar.is_some_and(|(a, b)| a == 0 || b == 0 || a == b) {
        e.sar = None;
    }
    Ok(e)
}

fn entete_sorenson(l: &mut Lecteur) -> Result<Entete, Erreur> {
    if l.lire(17)? != 1 {
        return Err(Erreur::Incoherent("Sorenson Spark : code de départ d'image absent"));
    }
    let version = l.lire(5)?;
    if version > 1 {
        return Err(Erreur::Incoherent("Sorenson Spark : version inconnue"));
    }
    l.lire(8)?; // référence temporelle
    let (largeur, hauteur) = match l.lire(3)? {
        0 => (l.lire(8)? as usize, l.lire(8)? as usize),
        1 => (l.lire(16)? as usize, l.lire(16)? as usize),
        2 => (352, 288),
        3 => (176, 144),
        4 => (128, 96),
        5 => (320, 240),
        6 => (160, 120),
        _ => (0, 0),
    };
    if largeur == 0 || hauteur == 0 {
        return Err(Erreur::Incoherent("Sorenson Spark : dimensions nulles"));
    }
    if l.lire(2)? != 0 {
        return Err(non_couvert("image clé qui n'est pas intra"));
    }
    l.lire(1)?; // déblocage (ignoré par ffmpeg)
    let qp = l.lire(5)? as i32;
    pei(l)?;
    Ok(Entete { largeur, hauteur, qp, aic: false, filtre: false, tranches: false, quant_modifiee: false, sorenson_v1: version == 1, sar: None, premier_mb: None })
}

/// En-tête de GOB ou de tranche à la position du lecteur (`h263_decode_gob_header`) :
/// (macrobloc, QP) si valide.
fn entete_gob(l: &mut Lecteur, e: &Entete, mbl: usize, mbh: usize) -> Option<(usize, i32)> {
    if l.voir(16) != 0 {
        return None;
    }
    l.sauter(16).ok()?;
    let mut reste = l.reste().min(32);
    while reste > 13 {
        if l.bit().ok()? {
            break;
        }
        reste -= 1;
    }
    if reste <= 13 {
        return None;
    }
    let nmb = mbl * mbh;
    let (mb, qp) = if e.tranches {
        if !l.bit().ok()? {
            return None;
        }
        let mb = mba(l, nmb).ok()?;
        if nmb > 1583 && !l.bit().ok()? {
            return None;
        }
        let qp = l.lire(5).ok()? as i32;
        if !l.bit().ok()? {
            return None;
        }
        l.lire(2).ok()?;
        (mb, qp)
    } else {
        let gob = l.lire(5).ok()? as usize;
        let hauteur_gob = if e.hauteur <= 400 { 1 } else if e.hauteur <= 800 { 2 } else { 4 };
        l.lire(2).ok()?;
        let qp = l.lire(5).ok()? as i32;
        (gob * hauteur_gob * mbl, qp)
    };
    (mb / mbl.max(1) < mbh && qp != 0).then_some((mb, qp))
}

/// Reprise après une fin de tranche (`ff_h263_resync`) : l'en-tête suivant,
/// là où l'on est, sinon cherché octet par octet depuis le début de la
/// tranche. Rend (position après l'en-tête, macrobloc, QP).
fn reprendre(d: &[u8], ici: usize, debut_tranche: usize, e: &Entete, mbl: usize, mbh: usize) -> Option<(usize, usize, i32)> {
    let mut l = Lecteur::new(d);
    l.placer(ici);
    if let Some((mb, qp)) = entete_gob(&mut l, e, mbl, mbh) {
        return Some((l.position(), mb, qp));
    }
    let mut p = debut_tranche.div_ceil(8) * 8;
    let total = d.len() * 8;
    while total.saturating_sub(p) > 16 + 1 + 5 + 5 {
        let mut l = Lecteur::new(d);
        l.placer(p);
        if l.voir(16) == 0 {
            if let Some((mb, qp)) = entete_gob(&mut l, e, mbl, mbh) {
                return Some((l.position(), mb, qp));
            }
        }
        p += 8;
    }
    None
}

/// Valeurs gardées pour la prédiction de l'annexe I : terme continu
/// reconstruit, première colonne et première ligne (niveaux).
#[derive(Clone, Copy)]
struct Pred {
    dc: i32,
    col: [i32; 8],
    ligne: [i32; 8],
}

const VIDE: Pred = Pred { dc: 1024, col: [0; 8], ligne: [0; 8] };

/// Plans de l'image en cours, aux dimensions des macroblocs.
pub(crate) struct Image {
    pub mbl: usize,
    pub mbh: usize,
    pub y: Vec<u8>,
    pub cb: Vec<u8>,
    pub cr: Vec<u8>,
}

impl Image {
    pub(crate) fn new(largeur: usize, hauteur: usize) -> Result<Image, Erreur> {
        let (mbl, mbh) = (largeur.div_ceil(16), hauteur.div_ceil(16));
        if (mbl * 16) as u64 * (mbh * 16) as u64 > crate::MAX_PIXELS {
            return Err(Erreur::TropGrand("image"));
        }
        Ok(Image { mbl, mbh, y: vec![0; mbl * mbh * 256], cb: vec![128; mbl * mbh * 64], cr: vec![128; mbl * mbh * 64] })
    }

    /// Pose un bloc (coefficients reconstruits) par la transformée de ffmpeg.
    pub(crate) fn poser(&mut self, b: usize, mx: usize, my: usize, bloc: &mut [i16; 64]) {
        let (sy, sc) = (self.mbl * 16, self.mbl * 8);
        match b {
            0..=3 => idct::poser(bloc, &mut self.y, (my * 16 + (b / 2) * 8) * sy + mx * 16 + (b % 2) * 8, sy),
            4 => idct::poser(bloc, &mut self.cb, my * 8 * sc + mx * 8, sc),
            _ => idct::poser(bloc, &mut self.cr, my * 8 * sc + mx * 8, sc),
        }
    }

    /// Plans aux dimensions de l'image.
    pub(crate) fn plans(self, largeur: usize, hauteur: usize, sar: Option<(u32, u32)>) -> Plans {
        let (sy, sc) = (self.mbl * 16, self.mbl * 8);
        let (lc, hc) = (largeur.div_ceil(2), hauteur.div_ceil(2));
        let mut y = Vec::with_capacity(largeur * hauteur);
        for r in 0..hauteur {
            y.extend_from_slice(&self.y[r * sy..r * sy + largeur]);
        }
        let (mut cb, mut cr) = (Vec::with_capacity(lc * hc), Vec::with_capacity(lc * hc));
        for r in 0..hc {
            cb.extend_from_slice(&self.cb[r * sc..r * sc + lc]);
            cr.extend_from_slice(&self.cr[r * sc..r * sc + lc]);
        }
        Plans { largeur, hauteur, y, cb, cr, a: Vec::new(), sous_h: 2, sous_v: 2, profondeur: 8, couleurs: None, sar, trame_seule: false }
    }
}

/// Filtre de déblocage de H.263 (annexe J), d'un bord vertical (`vertical`) ou
/// horizontal de 8 échantillons ; `o` : premier échantillon après le bord.
fn filtrer_bord(p: &mut [u8], o: usize, pas_bord: usize, pas_long: usize, qp: i32) {
    let force = FORCE_FILTRE[qp.clamp(0, 31) as usize] as i32;
    for k in 0..8 {
        let c = o + k * pas_long;
        let (p0, p1, p2, p3) = (p[c - 2 * pas_bord] as i32, p[c - pas_bord] as i32, p[c] as i32, p[c + pas_bord] as i32);
        let d = (p0 - p3 + 4 * (p2 - p1)) / 8;
        let d1 = if d < -2 * force {
            0
        } else if d < -force {
            -2 * force - d
        } else if d < force {
            d
        } else if d < 2 * force {
            2 * force - d
        } else {
            0
        };
        let sat = |v: i32| if v & 256 != 0 { (!(v >> 31)) & 255 } else { v };
        let (q1, q2) = (sat(p1 + d1), sat(p2 - d1));
        p[c - pas_bord] = q1 as u8;
        p[c] = q2 as u8;
        let ad1 = d1.abs() >> 1;
        let d2 = ((p0 - p3) / 4).clamp(-ad1, ad1);
        p[c - 2 * pas_bord] = (p0 - d2) as u8;
        p[c + pas_bord] = (p3 + d2) as u8;
    }
}

/// Filtre du macrobloc (mx, my), juste après sa reconstruction, dans l'ordre
/// de ffmpeg (`ff_h263_loop_filter`) ; `qps` : QP de chaque macrobloc déjà
/// décodé ; `chroma` : table du QP de chrominance.
pub(crate) fn filtrer_mb(im: &mut Image, mx: usize, my: usize, qps: &[i32], chroma: &dyn Fn(i32) -> i32) {
    let (sy, sc) = (im.mbl * 16, im.mbl * 8);
    let mbl = im.mbl;
    let y0 = my * 16 * sy + mx * 16;
    let c0 = my * 8 * sc + mx * 8;
    // `v` : bord horizontal (filtre vertical) ; `h` : bord vertical.
    let v = |p: &mut [u8], o: usize, s: usize, qp: i32| filtrer_bord(p, o, s, 1, qp);
    let h = |p: &mut [u8], o: usize, s: usize, qp: i32| filtrer_bord(p, o, 1, s, qp);
    let qp_c = qps[my * mbl + mx];
    v(&mut im.y, y0 + 8 * sy, sy, qp_c);
    v(&mut im.y, y0 + 8 * sy + 8, sy, qp_c);
    if my > 0 {
        let qp_tt = qps[(my - 1) * mbl + mx];
        let qp_tc = qp_c;
        let cq = chroma(qp_tc);
        v(&mut im.y, y0, sy, qp_tc);
        v(&mut im.y, y0 + 8, sy, qp_tc);
        v(&mut im.cb, c0, sc, cq);
        v(&mut im.cr, c0, sc, cq);
        h(&mut im.y, y0 - 8 * sy + 8, sy, qp_tt);
        if mx > 0 {
            let qp_dt = qp_tt;
            let cq = chroma(qp_dt);
            h(&mut im.y, y0 - 8 * sy, sy, qp_dt);
            h(&mut im.cb, c0 - 8 * sc, sc, cq);
            h(&mut im.cr, c0 - 8 * sc, sc, cq);
        }
    }
    h(&mut im.y, y0 + 8, sy, qp_c);
    if my + 1 == im.mbh {
        h(&mut im.y, y0 + 8 * sy + 8, sy, qp_c);
    }
    if mx > 0 {
        let qp_lc = qp_c;
        h(&mut im.y, y0, sy, qp_lc);
        if my + 1 == im.mbh {
            let cq = chroma(qp_lc);
            h(&mut im.y, y0 + 8 * sy, sy, qp_lc);
            h(&mut im.cb, c0, sc, cq);
            h(&mut im.cr, c0, sc, cq);
        }
    }
}

/// Terme continu d'un bloc intra hors de l'annexe I.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TermeContinu {
    /// Huit bits (255 : 128).
    H263,
    /// RV10 version 3 (images intra) : écart au terme continu précédent de
    /// la composante, sauf pour le premier bloc de chaque composante de la
    /// tranche, qui reprend la valeur de l'en-tête.
    Rv10,
}

/// Lecture de l'écart du terme continu de RV10 version 3 (luminance ou non).
pub(crate) type LireDc<'a> = &'a dyn Fn(&mut Lecteur, bool) -> Result<i32, Erreur>;

/// Options de décodage des macroblocs.
pub(crate) struct Options<'a> {
    pub aic: bool,
    pub quant_modifiee: bool,
    pub filtre: bool,
    /// Échappements de Sorenson Spark (version 1 du format).
    pub sorenson_v1: bool,
    /// Échappement du niveau -128 : 12 bits signés (RV10), sinon annexe T.
    pub echappement_rv10: bool,
    pub dc: TermeContinu,
    /// Écart du terme continu de RV10 (luminance ou non) : `ff_rv_decode_dc`.
    pub dc_rv10: Option<LireDc<'a>>,
}

/// État des macroblocs d'une image : plans, QP de chaque macrobloc,
/// valeurs de prédiction de l'annexe I, début de la tranche.
pub(crate) struct Macroblocs {
    pub im: Image,
    pub mbl: usize,
    pub qps: Vec<i32>,
    pub faits: Vec<bool>,
    pl: Vec<Pred>,
    pc: [Vec<Pred>; 2],
    pub qp: i32,
    /// Première rangée de la tranche, et macrobloc où elle commence.
    pub premiere_ligne: bool,
    pub rx: usize,
    pub ry: usize,
    /// RV10 version 3 : terme continu précédent de chaque composante, et
    /// premier bloc de la composante déjà vu dans la tranche.
    pub dc_rv10: [i32; 3],
    pub dc_rv10_vu: [bool; 3],
}

impl Macroblocs {
    pub(crate) fn new(largeur: usize, hauteur: usize, qp: i32) -> Result<Macroblocs, Erreur> {
        let im = Image::new(largeur, hauteur)?;
        let mbl = im.mbl;
        let nmb = mbl * im.mbh;
        Ok(Macroblocs { im, mbl, qps: vec![0; nmb], faits: vec![false; nmb], pl: vec![VIDE; 4 * nmb], pc: [vec![VIDE; nmb], vec![VIDE; nmb]], qp, premiere_ligne: true, rx: 0, ry: 0, dc_rv10: [0; 3], dc_rv10_vu: [false; 3] })
    }

    /// Commence une tranche au macrobloc `mb`.
    pub(crate) fn tranche(&mut self, mb: usize) {
        (self.rx, self.ry) = (mb % self.mbl, mb / self.mbl);
        self.premiere_ligne = true;
    }

    /// Décode le macrobloc `mb` (et le filtre, si demandé).
    pub(crate) fn macrobloc(&mut self, l: &mut Lecteur, mb: usize, o: &Options) -> Result<(), Erreur> {
        let tb = tables();
        let mbl = self.mbl;
        let (mx, my) = (mb % mbl, mb / mbl);
        if self.rx == mx && self.ry + 1 == my {
            self.premiere_ligne = false;
        }
        let chroma = |qp: i32| if o.quant_modifiee { CHROMA_QP[qp as usize] as i32 } else { qp };
        // mcbpc (bourrage ignoré), annexe I, cbpy, dquant.
        let mcbpc = loop {
            let c = tb.mcbpc.lire(l)?;
            if c != 8 {
                break c;
            }
        };
        let (mut ac_pred, mut gauche) = (false, false);
        if o.aic {
            ac_pred = l.bit()?;
            if ac_pred {
                gauche = l.bit()?;
            }
        }
        let cbpy = tb.cbpy.lire(l)?;
        let cbp = (mcbpc & 3) | (cbpy << 2);
        let mut qp = self.qp;
        if mcbpc >= 4 {
            if o.quant_modifiee {
                qp = if l.bit()? { QUANT_MODIFIE[l.lire(1)? as usize][qp as usize] as i32 } else { l.lire(5)? as i32 };
            } else {
                const DQ: [i32; 4] = [-1, -2, 1, 2];
                qp += DQ[l.lire(2)? as usize];
            }
            qp = qp.clamp(1, 31);
        }
        self.qp = qp;
        let qpc = chroma(qp);
        for b in 0..6usize {
            let chroma_bloc = b >= 4;
            let mut bloc = [0i32; 64];
            let mut i = 0usize;
            if !o.aic {
                let dc = match o.dc {
                    // Terme continu sur 8 bits (255 : 128) ; 0 et 128 sont
                    // interdits, tolérés comme ffmpeg.
                    TermeContinu::H263 => {
                        let dc = l.lire(8)? as i32;
                        if dc == 255 {
                            128
                        } else {
                            dc
                        }
                    }
                    TermeContinu::Rv10 => {
                        let c = b.saturating_sub(3);
                        if self.dc_rv10_vu[c] {
                            let lire = o.dc_rv10.ok_or(INCOHERENT)?;
                            self.dc_rv10[c] = (self.dc_rv10[c] + lire(l, b < 4)?) & 0xFF;
                        } else {
                            self.dc_rv10_vu[c] = true;
                        }
                        self.dc_rv10[c]
                    }
                };
                bloc[0] = dc;
                i = 1;
            }
            let scan: &[usize; 64] = if o.aic && ac_pred {
                if gauche {
                    &ALTERNE_V
                } else {
                    &ALTERNE_H
                }
            } else {
                &ZIGZAG
            };
            if cbp >> (5 - b) & 1 == 1 {
                let table = if o.aic { &tb.aic } else { &tb.tcoef };
                loop {
                    let (dernier, run, niveau) = match table.lire(l)? {
                        Some((dernier, run, n)) => (dernier, run, if l.bit()? { -n } else { n }),
                        None if o.sorenson_v1 => {
                            let onze = l.bit()?;
                            let dernier = l.bit()?;
                            let run = l.lire(6)? as usize;
                            let n = if onze { l.signe(11)? } else { l.signe(7)? };
                            (dernier, run, n)
                        }
                        None => {
                            let dernier = l.bit()?;
                            let run = l.lire(6)? as usize;
                            let mut n = l.lire(8)? as u8 as i8 as i32;
                            if n == -128 {
                                n = if o.echappement_rv10 {
                                    // RV10 : 12 bits signés.
                                    l.signe(12)?
                                } else {
                                    // Niveau étendu (annexe T) : 5 bits, puis 6 bits signés.
                                    let bas = l.lire(5)? as i32;
                                    bas | (l.signe(6)? << 5)
                                };
                            }
                            (dernier, run, n)
                        }
                    };
                    i += run;
                    if i > 63 {
                        return Err(Erreur::Incoherent("H.263 : coefficients au-delà du bloc"));
                    }
                    bloc[scan[i]] = niveau;
                    i += 1;
                    if dernier {
                        break;
                    }
                }
            }
            let q = if chroma_bloc { qpc } else { qp };
            if o.aic {
                // Prédiction du terme continu et des coefficients (h263_pred_acdc).
                let (bx, by) = (b % 2, b / 2);
                let (pl, pc) = (&self.pl, &self.pc);
                let lire = |x: isize, y: isize| -> Pred {
                    if chroma_bloc {
                        if x < 0 || y < 0 {
                            return VIDE;
                        }
                        pc[b - 4][y as usize * mbl + x as usize]
                    } else {
                        let (gx, gy) = (2 * mx as isize + bx as isize + x, 2 * my as isize + by as isize + y);
                        if gx < 0 || gy < 0 {
                            return VIDE;
                        }
                        let (m, k) = ((gy as usize / 2) * mbl + gx as usize / 2, (gy as usize % 2) * 2 + gx as usize % 2);
                        pl[4 * m + k]
                    }
                };
                let (gx, gy) = if chroma_bloc { (mx as isize, my as isize) } else { (0, 0) };
                let (pa, pcc) = if chroma_bloc { (lire(gx - 1, gy), lire(gx, gy - 1)) } else { (lire(-1, 0), lire(0, -1)) };
                let (mut a, mut c) = (pa.dc, pcc.dc);
                if self.premiere_ligne && b != 3 {
                    if b != 2 {
                        c = 1024;
                    }
                    if b != 1 && mx == self.rx {
                        a = 1024;
                    }
                }
                let mut pred_dc = 1024;
                if ac_pred {
                    if gauche {
                        if a != 1024 {
                            for k in 1..8 {
                                bloc[8 * k] += pa.col[k];
                            }
                            pred_dc = a;
                        }
                    } else if c != 1024 {
                        for (v, p) in bloc[1..8].iter_mut().zip(&pcc.ligne[1..]) {
                            *v += p;
                        }
                        pred_dc = c;
                    }
                } else if a != 1024 && c != 1024 {
                    pred_dc = (a + c) >> 1;
                } else if a != 1024 {
                    pred_dc = a;
                } else {
                    pred_dc = c;
                }
                let echelle = 2 * q;
                bloc[0] = bloc[0] * echelle + pred_dc;
                bloc[0] = if bloc[0] < 0 { 0 } else { bloc[0] | 1 };
                let mut g = Pred { dc: bloc[0], col: [0; 8], ligne: [0; 8] };
                for k in 1..8 {
                    g.col[k] = bloc[8 * k];
                    g.ligne[k] = bloc[k];
                }
                if chroma_bloc {
                    self.pc[b - 4][mb] = g;
                } else {
                    self.pl[4 * mb + b] = g;
                }
            } else {
                bloc[0] *= 8;
            }
            // Quantification inverse des coefficients alternatifs (dct_unquantize_h263_intra).
            let (qmul, qadd) = (2 * q, if o.aic { 0 } else { (q - 1) | 1 });
            let mut x = [0i16; 64];
            x[0] = bloc[0] as i16;
            for k in 1..64 {
                let n = bloc[k];
                if n != 0 {
                    x[k] = (if n < 0 { n * qmul - qadd } else { n * qmul + qadd }) as i16;
                }
            }
            self.im.poser(b, mx, my, &mut x);
        }
        self.qps[mb] = qp;
        self.faits[mb] = true;
        if o.filtre {
            filtrer_mb(&mut self.im, mx, my, &self.qps, &chroma);
        }
        Ok(())
    }
}

/// Décode l'image clé `d` (en-tête d'image compris).
pub fn decoder(d: &[u8], variante: Variante) -> Result<Plans, Erreur> {
    let mut l = Lecteur::new(d);
    let e = match variante {
        Variante::H263 => entete_h263(&mut l)?,
        Variante::Sorenson => entete_sorenson(&mut l)?,
    };
    let (mbl, mbh) = (e.largeur.div_ceil(16), e.hauteur.div_ceil(16));
    let nmb = mbl.saturating_mul(mbh);
    // Au moins un bit par macrobloc : pas d'image géante pour quelques octets.
    if (l.reste() as u64) < nmb as u64 {
        return Err(Erreur::Incoherent("H.263 : image trop courte pour ses macroblocs"));
    }
    if e.qp == 0 {
        return Err(Erreur::Incoherent("H.263 : QP nul"));
    }
    let mut m = Macroblocs::new(e.largeur, e.hauteur, e.qp)?;
    let o = Options { aic: e.aic, quant_modifiee: e.quant_modifiee, filtre: e.filtre, sorenson_v1: e.sorenson_v1, echappement_rv10: false, dc: TermeContinu::H263, dc_rv10: None };
    let mut mb = e.premier_mb.unwrap_or(0);
    let mut debut_tranche_bits = l.position();
    m.tranche(mb);
    while mb < nmb {
        m.macrobloc(&mut l, mb, &o)?;
        mb += 1;
        // Fin de tranche : les 16 bits suivants (ou ce qui reste) sont nuls.
        let n = l.reste().min(16);
        if mb < nmb && l.voir(n as u32) == 0 {
            let Some((apres, debut, q)) = reprendre(d, l.position(), debut_tranche_bits, &e, mbl, mbh) else { break };
            if debut < mb {
                return Err(Erreur::Incoherent("H.263 : tranche qui recule"));
            }
            l.placer(apres);
            debut_tranche_bits = apres;
            mb = debut;
            m.qp = q;
            m.tranche(mb);
        }
    }
    if m.faits.iter().any(|&f| !f) {
        return Err(INCOHERENT);
    }
    Ok(m.im.plans(e.largeur, e.hauteur, e.sar))
}

/// L'image est-elle intra ? D'après son en-tête (`None` : en-tête illisible).
pub fn est_intra(d: &[u8], sorenson: bool) -> Option<bool> {
    let mut l = Lecteur::new(d);
    let r = if sorenson { entete_sorenson(&mut l) } else { entete_h263(&mut l) };
    match r {
        Ok(_) => Some(true),
        Err(Erreur::CodecNonCouvert(m)) if m.contains("pas intra") => Some(false),
        Err(_) => None,
    }
}

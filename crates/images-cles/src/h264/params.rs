//! Ensembles de paramètres (SPS, PPS) et en-tête de tranche, pour les
//! tranches I d'une image progressive, MBAFF ou en trames séparées, de 8 à
//! 14 bits, monochrome, 4:2:0, 4:2:2 ou 4:4:4, avec ou sans perte. Ce qui
//! n'est pas couvert est refusé par une erreur explicite (repli de
//! l'appelant sur ffmpeg).

use super::bits::Bits;
use super::tables::*;
use crate::Erreur;

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("H.264 : {quoi}"))
}

/// Matrices de quantification, en ordre zigzag, dans l'ordre de la norme
/// (7.4.2.1.1, tableau 7-2) : six 4×4 (Intra Y, Cb, Cr, Inter Y, Cb, Cr) et
/// six 8×8 (Intra Y, Inter Y, Intra Cb, Inter Cb, Intra Cr, Inter Cr ; celles
/// de chrominance ne servent qu'en 4:4:4).
#[derive(Clone, Debug, PartialEq)]
pub struct Matrices {
    pub m4: [[u8; 16]; 6],
    pub m8: [[u8; 64]; 6],
}

impl Matrices {
    pub fn plates() -> Matrices {
        Matrices { m4: [[16; 16]; 6], m8: [[16; 64]; 6] }
    }
}

/// scaling_list() : rend la liste, ou `None` pour la matrice par défaut.
fn liste<const N: usize>(b: &mut Bits) -> Result<Option<[u8; N]>, Erreur> {
    let mut l = [0u8; N];
    let (mut dernier, mut suivant) = (8i32, 8i32);
    for (j, v) in l.iter_mut().enumerate() {
        if suivant != 0 {
            let delta = b.se()?;
            if !(-128..=127).contains(&delta) {
                return Err(Erreur::Incoherent("matrice de quantification : écart hors bornes"));
            }
            suivant = (dernier + delta + 256) % 256;
            if j == 0 && suivant == 0 {
                return Ok(None);
            }
        }
        *v = if suivant == 0 { dernier } else { suivant } as u8;
        dernier = *v as i32;
    }
    Ok(Some(l))
}

/// Lit `n` listes (6 de 4×4, puis 2 ou 6 de 8×8) avec la règle de repli
/// (tableau 7-2) : A (SPS, `repli` = None) ou B (PPS, `repli` = matrices
/// de la séquence). Les listes 8×8 non transmises suivent la même règle.
fn listes(b: &mut Bits, n: usize, repli: Option<&Matrices>) -> Result<Matrices, Erreur> {
    let mut m = Matrices::plates();
    for i in 0..12 {
        let present = i < n && b.drapeau()?;
        if i < 6 {
            let defaut = if i < 3 { DEFAUT_4X4_INTRA } else { DEFAUT_4X4_INTER };
            m.m4[i] = if present {
                liste::<16>(b)?.unwrap_or(defaut)
            } else if i == 0 || i == 3 {
                repli.map_or(defaut, |r| r.m4[i])
            } else {
                m.m4[i - 1]
            };
        } else {
            let k = i - 6;
            let defaut = if k % 2 == 0 { DEFAUT_8X8_INTRA } else { DEFAUT_8X8_INTER };
            m.m8[k] = if present {
                liste::<64>(b)?.unwrap_or(defaut)
            } else if k < 2 {
                repli.map_or(defaut, |r| r.m8[k])
            } else {
                m.m8[k - 2]
            };
        }
    }
    Ok(m)
}

pub use crate::couleurs::Couleurs;

#[derive(Clone, Debug)]
pub struct Sps {
    pub id: u32,
    pub profil: u32,
    /// chroma_format_idc : 0 monochrome, 1 4:2:0, 2 4:2:2, 3 4:4:4.
    pub chroma: u32,
    /// Bits par échantillon, de 8 à 14 (luminance et chrominance égales).
    pub bd: u32,
    /// qpprime_y_zero_transform_bypass_flag : macroblocs sans perte à QP'Y nul.
    pub sans_perte: bool,
    pub matrices: Matrices,
    /// seq_scaling_matrix_present_flag : décide de la règle de repli des
    /// listes absentes du PPS (A si nul, B sinon ; 7.4.2.2).
    pub matrices_presentes: bool,
    pub log2_max_frame_num: u32,
    pub poc_type: u32,
    pub log2_max_poc_lsb: u32,
    pub delta_poc_toujours_nul: bool,
    pub trames_seulement: bool,
    /// mb_adaptive_frame_field_flag : images MBAFF (paires de macroblocs).
    pub mbaff: bool,
    pub largeur_mbs: usize,
    pub hauteur_mbs: usize,
    /// Recadrage en pixels de luminance : gauche, droite, haut, bas.
    pub recadrage: [usize; 4],
    pub couleurs: Option<Couleurs>,
    /// Proportions d'un pixel (VUI), si elles sont déclarées.
    pub sar: Option<(u32, u32)>,
    /// Cadence (VUI) : (num_units_in_tick, time_scale) ; une image dure deux
    /// unités, une trame une.
    pub cadence: Option<(u32, u32)>,
}

const SAR: [(u32, u32); 17] = [(0, 0), (1, 1), (12, 11), (10, 11), (16, 11), (40, 33), (24, 11), (20, 11), (32, 11), (80, 33), (18, 11), (15, 11), (64, 33), (160, 99), (4, 3), (3, 2), (2, 1)];

pub fn sps(d: &[u8]) -> Result<Sps, Erreur> {
    let mut b = Bits::new(d);
    let profil = b.bits(8)?;
    b.sauter(16)?; // contraintes, niveau
    let id = b.ue()?;
    if id > 31 {
        return Err(Erreur::Incoherent("identifiant de SPS hors bornes"));
    }
    let (mut chroma, mut bd, mut sans_perte) = (1, 8, false);
    let mut matrices = Matrices::plates();
    let mut matrices_presentes = false;
    if matches!(profil, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135 | 144) {
        chroma = b.ue()?;
        if chroma > 3 {
            return Err(Erreur::Incoherent("SPS : chroma_format_idc inconnu"));
        }
        if chroma == 3 && b.drapeau()? {
            return Err(non_couvert("plans de couleur séparés"));
        }
        let (bl, bc) = (b.ue()?, b.ue()?);
        if bl > 6 || bc > 6 {
            return Err(Erreur::Incoherent("SPS : profondeur au-delà de 14 bits"));
        }
        if bl != bc && chroma != 0 {
            return Err(non_couvert(&format!("profondeurs différentes ({} et {} bits)", 8 + bl, 8 + bc)));
        }
        bd = 8 + bl;
        sans_perte = b.drapeau()?;
        if b.drapeau()? {
            matrices_presentes = true;
            matrices = listes(&mut b, if chroma != 3 { 8 } else { 12 }, None)?;
        }
    }
    let log2_max_frame_num = b.ue()? + 4;
    let poc_type = b.ue()?;
    let (mut log2_max_poc_lsb, mut delta_poc_toujours_nul) = (0, false);
    match poc_type {
        0 => log2_max_poc_lsb = b.ue()? + 4,
        1 => {
            delta_poc_toujours_nul = b.drapeau()?;
            b.se()?;
            b.se()?;
            let n = b.ue()?;
            if n > 255 {
                return Err(Erreur::Incoherent("SPS : cycle de POC démesuré"));
            }
            for _ in 0..n {
                b.se()?;
            }
        }
        2 => {}
        _ => return Err(Erreur::Incoherent("SPS : pic_order_cnt_type inconnu")),
    }
    if log2_max_frame_num > 16 || log2_max_poc_lsb > 16 {
        return Err(Erreur::Incoherent("SPS : compteur démesuré"));
    }
    b.ue()?; // max_num_ref_frames
    b.bit()?; // gaps_in_frame_num_value_allowed_flag
    let largeur_mbs = b.ue()? as usize + 1;
    let unites = b.ue()? as usize + 1;
    let trames_seulement = b.drapeau()?;
    let mbaff = !trames_seulement && b.drapeau()?;
    b.bit()?; // direct_8x8_inference_flag
    let hauteur_mbs = unites * if trames_seulement { 1 } else { 2 };
    if (largeur_mbs * 16) as u64 * (hauteur_mbs * 16) as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let mut recadrage = [0usize; 4];
    if b.drapeau()? {
        // CropUnitX, CropUnitY (7.4.2.1.1) : SubWidthC, SubHeightC.
        let (ux, uy) = match chroma {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        };
        let uy = uy * if trames_seulement { 1 } else { 2 };
        for (i, r) in recadrage.iter_mut().enumerate() {
            *r = b.ue()? as usize * if i < 2 { ux } else { uy };
        }
        if recadrage[0] + recadrage[1] >= largeur_mbs * 16 || recadrage[2] + recadrage[3] >= hauteur_mbs * 16 {
            return Err(Erreur::Incoherent("SPS : recadrage plus grand que l'image"));
        }
    }
    let (mut couleurs, mut sar, mut cadence) = (None, None, None);
    if b.drapeau()? {
        // VUI, jusqu'à la cadence ; une VUI tronquée n'empêche pas le décodage.
        let mut vui = || -> Result<(), Erreur> {
            if b.drapeau()? {
                let idc = b.bits(8)? as usize;
                sar = if idc == 255 { Some((b.bits(16)?, b.bits(16)?)) } else { SAR.get(idc).copied() };
                sar = sar.filter(|&(h, v)| h > 0 && v > 0);
            }
            if b.drapeau()? {
                b.bit()?;
            }
            if b.drapeau()? {
                b.bits(3)?;
                let pleine = b.drapeau()?;
                let (mut p, mut t, mut m) = (2, 2, 2);
                if b.drapeau()? {
                    p = b.bits(8)? as u8;
                    t = b.bits(8)? as u8;
                    m = b.bits(8)? as u8;
                }
                couleurs = Some(Couleurs { primaires: p, transfert: t, matrice: m, pleine });
            }
            if b.drapeau()? {
                b.ue()?; // chroma_sample_loc_type_top_field
                b.ue()?;
            }
            if b.drapeau()? {
                let (n, t) = (b.bits(32)?, b.bits(32)?);
                cadence = (n > 0 && t > 0).then_some((n, t));
            }
            Ok(())
        };
        let _ = vui();
    }
    Ok(Sps { id, profil, chroma, bd, sans_perte, matrices, matrices_presentes, log2_max_frame_num, poc_type, log2_max_poc_lsb, delta_poc_toujours_nul, trames_seulement, mbaff, largeur_mbs, hauteur_mbs, recadrage, couleurs, sar, cadence })
}

#[derive(Clone, Debug)]
pub struct Pps {
    pub id: u32,
    pub sps: u32,
    pub cabac: bool,
    pub poc_bas_present: bool,
    pub qp_initial: i32,
    pub decalage_cb: i32,
    pub decalage_cr: i32,
    pub controle_filtre: bool,
    pub redondance: bool,
    pub transform_8x8: bool,
    pub matrices: Matrices,
}

pub fn pps(d: &[u8], spss: &[Option<Sps>]) -> Result<Pps, Erreur> {
    let mut b = Bits::new(d);
    let id = b.ue()?;
    let sps_id = b.ue()?;
    if id > 255 || sps_id > 31 {
        return Err(Erreur::Incoherent("identifiant de PPS hors bornes"));
    }
    let sps = spss[sps_id as usize].as_ref().ok_or(Erreur::Incoherent("PPS sans son SPS"))?;
    let cabac = b.drapeau()?;
    let poc_bas_present = b.drapeau()?;
    if b.ue()? != 0 {
        return Err(non_couvert("groupes de tranches (FMO)"));
    }
    b.ue()?;
    b.ue()?; // num_ref_idx_l0/l1_default_active_minus1
    b.bit()?;
    b.bits(2)?; // weighted_pred_flag, weighted_bipred_idc
    // QP' (QP + QpBdOffsetY) : de 0 à 51 + QpBdOffsetY.
    let decalage = 6 * (sps.bd as i32 - 8);
    let qp_initial = 26 + decalage + b.se()?;
    b.se()?; // pic_init_qs_minus26
    let decalage_cb = b.se()?;
    if !(0..=51 + decalage).contains(&qp_initial) || !(-12..=12).contains(&decalage_cb) {
        return Err(Erreur::Incoherent("PPS : quantification hors bornes"));
    }
    let controle_filtre = b.drapeau()?;
    b.bit()?; // constrained_intra_pred_flag : sans effet sur une image toute intra
    let redondance = b.drapeau()?;
    let (mut transform_8x8, mut matrices, mut decalage_cr) = (false, sps.matrices.clone(), decalage_cb);
    if b.encore() {
        transform_8x8 = b.drapeau()?;
        if b.drapeau()? {
            let n = 6 + if sps.chroma != 3 { 2 } else { 6 } * transform_8x8 as usize;
            let repli = sps.matrices_presentes.then_some(&sps.matrices);
            matrices = listes(&mut b, n, repli)?;
        }
        decalage_cr = b.se()?;
        if !(-12..=12).contains(&decalage_cr) {
            return Err(Erreur::Incoherent("PPS : quantification hors bornes"));
        }
    }
    Ok(Pps { id, sps: sps_id, cabac, poc_bas_present, qp_initial, decalage_cb, decalage_cr, controle_filtre, redondance, transform_8x8, matrices })
}

/// En-tête d'une tranche. Pour une tranche P ou B, seuls les champs qui
/// situent l'image (jusqu'au compteur d'ordre) sont lus.
#[derive(Clone, Debug)]
pub struct Tranche {
    pub premier_mb: usize,
    /// slice_type % 5 : 0 P, 1 B, 2 I, 3 SP, 4 SI.
    pub genre: u32,
    pub pps: u32,
    pub frame_num: u32,
    /// field_pic_flag, bottom_field_flag.
    pub champ: bool,
    pub bas: bool,
    pub idr: Option<u32>,
    pub poc_lsb: u32,
    pub redondante: bool,
    /// QP'Y de la tranche (QPY + QpBdOffsetY).
    pub qp: i32,
    /// disable_deblocking_filter_idc, FilterOffsetA, FilterOffsetB.
    pub filtre: (u32, i32, i32),
}

impl Tranche {
    /// Ce qui distingue une image (trame ou image entière) d'une autre (7.4.1.2.4).
    pub fn image(&self) -> (bool, bool, u32, Option<u32>, u32, u32) {
        (self.champ, self.bas, self.frame_num, self.idr, self.poc_lsb, self.pps)
    }
}

/// Lit l'en-tête ; `b` est laissé au début des données d'une tranche I.
pub fn tranche(b: &mut Bits, nal_type: u8, nal_ref: u8, ppss: &[Option<Pps>], spss: &[Option<Sps>]) -> Result<Tranche, Erreur> {
    let premier_mb = b.ue()? as usize;
    let genre = b.ue()?;
    if genre > 9 {
        return Err(Erreur::Incoherent("type de tranche inconnu"));
    }
    let genre = genre % 5;
    let pps_id = b.ue()?;
    let pps = ppss.get(pps_id as usize).and_then(|p| p.as_ref()).ok_or(Erreur::Incoherent("tranche sans son PPS"))?;
    let sps = spss[pps.sps as usize].as_ref().ok_or(Erreur::Incoherent("PPS sans son SPS"))?;
    let frame_num = b.bits(sps.log2_max_frame_num)?;
    let (mut champ, mut bas) = (false, false);
    if !sps.trames_seulement {
        champ = b.drapeau()?;
        if champ {
            bas = b.drapeau()?;
        }
    }
    let idr = if nal_type == 5 { Some(b.ue()?) } else { None };
    let mut poc_lsb = 0;
    if sps.poc_type == 0 {
        poc_lsb = b.bits(sps.log2_max_poc_lsb)?;
        if pps.poc_bas_present && !champ {
            b.se()?;
        }
    }
    if sps.poc_type == 1 && !sps.delta_poc_toujours_nul {
        b.se()?;
        if pps.poc_bas_present && !champ {
            b.se()?;
        }
    }
    // Taille de l'image en macroblocs : d'une trame si l'image en est une.
    let taille = sps.largeur_mbs * sps.hauteur_mbs / if champ { 2 } else { 1 };
    let mbaff = sps.mbaff && !champ;
    if premier_mb.saturating_mul(1 + mbaff as usize) >= taille {
        return Err(Erreur::Incoherent("tranche au-delà de l'image"));
    }
    let mut t = Tranche { premier_mb, genre, pps: pps_id, frame_num, champ, bas, idr, poc_lsb, redondante: false, qp: 0, filtre: (0, 0, 0) };
    if genre != 2 {
        return Ok(t);
    }
    if pps.redondance {
        t.redondante = b.ue()? > 0;
    }
    if nal_ref != 0 {
        // dec_ref_pic_marking()
        if nal_type == 5 {
            b.bits(2)?;
        } else if b.drapeau()? {
            for _ in 0..64 {
                let op = b.ue()?;
                match op {
                    0 => break,
                    1 | 2 | 4 | 6 => {
                        b.ue()?;
                    }
                    3 => {
                        b.ue()?;
                        b.ue()?;
                    }
                    5 => {}
                    _ => return Err(Erreur::Incoherent("marquage des références inconnu")),
                }
            }
        }
    }
    let qp = pps.qp_initial + b.se()?;
    if !(0..=51 + 6 * (sps.bd as i32 - 8)).contains(&qp) {
        return Err(Erreur::Incoherent("QP de tranche hors bornes"));
    }
    t.qp = qp;
    if pps.controle_filtre {
        let idc = b.ue()?;
        if idc > 2 {
            return Err(Erreur::Incoherent("disable_deblocking_filter_idc inconnu"));
        }
        t.filtre.0 = idc;
        if idc != 1 {
            let (a, be) = (b.se()?, b.se()?);
            if !(-6..=6).contains(&a) || !(-6..=6).contains(&be) {
                return Err(Erreur::Incoherent("décalages du filtre hors bornes"));
            }
            t.filtre.1 = a * 2;
            t.filtre.2 = be * 2;
        }
    }
    Ok(t)
}

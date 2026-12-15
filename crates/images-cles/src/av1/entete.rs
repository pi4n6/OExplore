//! AV1 : unités OBU, en-tête de séquence et en-tête d'image (spécification,
//! sections 5.3 à 5.9), lus jusqu'au bout pour les images intra seulement.

use crate::bits::Lecteur;
use crate::couleurs::Couleurs;
use crate::tables_av1 as t;
use crate::Erreur;

use super::inc;

pub(super) const OBU_SEQUENCE: u8 = 1;
pub(super) const OBU_DELIMITEUR: u8 = 2;
pub(super) const OBU_ENTETE: u8 = 3;
pub(super) const OBU_TUILES: u8 = 4;
pub(super) const OBU_IMAGE: u8 = 6;
pub(super) const OBU_ENTETE_REDONDANT: u8 = 7;

pub(super) const IMAGE_CLE: u8 = 0;
pub(super) const IMAGE_INTRA: u8 = 2;

pub(super) const RESTAURATION_AUCUNE: u8 = 0;
pub(super) const RESTAURATION_WIENER: u8 = 1;
pub(super) const RESTAURATION_SGR: u8 = 2;

pub(super) const TX_SEULEMENT_4X4: u8 = 0;
pub(super) const TX_AU_CHOIX: u8 = 2;

/// Une unité OBU : type, couches (temporelle, spatiale) de l'extension, charge.
pub(super) struct Obu<'a> {
    pub type_: u8,
    pub couches: Option<(u8, u8)>,
    pub charge: &'a [u8],
}

/// leb128 : au plus 8 octets, valeur sur 32 bits.
fn leb128(d: &[u8], o: &mut usize) -> Result<usize, Erreur> {
    let mut v = 0u64;
    for i in 0..8 {
        let Some(&b) = d.get(*o) else { return inc("AV1 : taille d'OBU tronquée") };
        *o += 1;
        v |= ((b & 0x7F) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return usize::try_from(v).ok().filter(|&v| v <= u32::MAX as usize).ok_or(Erreur::Incoherent("AV1 : taille d'OBU démesurée"));
        }
    }
    inc("AV1 : taille d'OBU trop longue")
}

/// Unités OBU d'un paquet ; sans champ de taille, l'unité va jusqu'à la fin.
pub(super) fn obus(d: &[u8]) -> Result<Vec<Obu<'_>>, Erreur> {
    let mut v = Vec::new();
    let mut o = 0;
    while o < d.len() {
        let h = d[o];
        o += 1;
        if h & 0x80 != 0 {
            return inc("AV1 : bit interdit d'un en-tête d'OBU");
        }
        let type_ = (h >> 3) & 15;
        let couches = if h & 4 != 0 {
            let Some(&e) = d.get(o) else { return inc("AV1 : extension d'OBU tronquée") };
            o += 1;
            Some((e >> 5, (e >> 3) & 3))
        } else {
            None
        };
        let taille = if h & 2 != 0 { leb128(d, &mut o)? } else { d.len() - o };
        if taille > d.len() - o {
            return inc("AV1 : OBU plus longue que le paquet");
        }
        v.push(Obu { type_, couches, charge: &d[o..o + taille] });
        o += taille;
    }
    Ok(v)
}

#[derive(Clone, Debug)]
pub(super) struct Sequence {
    pub reduit: bool,
    /// operating_point_idc du point de fonctionnement 0.
    pub op_idc: u16,
    /// Modèle de décodeur : longueur de buffer_removal_time, et pour chaque
    /// point de fonctionnement (idc, modèle présent).
    pub modele: Option<(u32, Vec<(u16, bool)>)>,
    /// frame_presentation_time : longueur, si les instants sont transmis.
    pub instants: Option<u32>,
    pub bits_largeur: u32,
    pub bits_hauteur: u32,
    pub largeur_max: u32,
    pub hauteur_max: u32,
    /// Identifiants d'image : (longueur de l'écart, longueur de l'identifiant).
    pub ids: Option<(u32, u32)>,
    pub sb128: bool,
    pub filtre_intra: bool,
    pub filtre_bord: bool,
    pub bits_ordre: u32,
    /// seq_force_screen_content_tools : 0, 1, ou 2 (au choix de l'image).
    pub ecran: u8,
    /// seq_force_integer_mv : 0, 1, ou 2 (au choix de l'image).
    pub mv_entier: u8,
    pub superres: bool,
    pub cdef: bool,
    pub restauration: bool,
    pub profondeur: u8,
    pub mono: bool,
    pub ss_x: usize,
    pub ss_y: usize,
    pub couleurs: Couleurs,
    pub uv_separe: bool,
    pub grain: bool,
}

fn uvlc(r: &mut Lecteur) -> Result<u32, Erreur> {
    let mut zeros = 0;
    while !r.bit()? {
        zeros += 1;
        if zeros >= 32 {
            return Ok(u32::MAX);
        }
    }
    let v = r.lire(zeros)?;
    Ok(v + ((1u64 << zeros) - 1) as u32)
}

pub(super) fn sequence(d: &[u8]) -> Result<Sequence, Erreur> {
    let r = &mut Lecteur::new(d);
    let profil = r.lire(3)? as u8;
    if profil > 2 {
        return inc("AV1 : profil réservé");
    }
    let fixe = r.bit()?;
    let reduit = r.bit()?;
    if reduit && !fixe {
        // Refusé par libdav1d (`dav1d_parse_sequence_header`).
        return inc("AV1 : en-tête réduit d'une image non fixe");
    }
    let mut op_idc = 0;
    let mut modele = None;
    let mut instants = None;
    if reduit {
        r.lire(5)?;
    } else {
        let mut dm = None;
        if r.bit()? {
            // timing_info
            r.lire(32)?;
            r.lire(32)?;
            let egal = r.bit()?;
            if egal && uvlc(r)? == u32::MAX {
                return inc("AV1 : num_ticks_per_picture démesuré");
            }
            if r.bit()? {
                let delai = r.lire(5)? + 1;
                r.lire(32)?;
                let retrait = r.lire(5)? + 1;
                let presentation = r.lire(5)? + 1;
                dm = Some((delai, retrait));
                if !egal {
                    instants = Some(presentation);
                }
            }
        }
        let delai_initial = r.bit()?;
        let n = r.lire(5)? + 1;
        let mut ops = Vec::new();
        for i in 0..n {
            let idc = r.lire(12)? as u16;
            // Couches temporelles et spatiales toutes deux désignées (libdav1d).
            if idc != 0 && (idc & 0xFF == 0 || idc & 0xF00 == 0) {
                return inc("AV1 : point de fonctionnement sans couche");
            }
            if i == 0 {
                op_idc = idc;
            }
            if r.lire(5)? > 7 {
                r.lire(1)?;
            }
            let mut present = false;
            if let Some((delai, _)) = dm {
                present = r.bit()?;
                if present {
                    r.lire(delai)?;
                    r.lire(delai)?;
                    r.lire(1)?;
                }
            }
            if delai_initial && r.bit()? {
                r.lire(4)?;
            }
            ops.push((idc, present));
        }
        if let Some((_, retrait)) = dm {
            modele = Some((retrait, ops));
        }
    }
    let bits_largeur = r.lire(4)? + 1;
    let bits_hauteur = r.lire(4)? + 1;
    let largeur_max = r.lire(bits_largeur)? + 1;
    let hauteur_max = r.lire(bits_hauteur)? + 1;
    let ids = if !reduit && r.bit()? {
        let delta = r.lire(4)? + 2;
        let supplement = r.lire(3)? + 1;
        Some((delta, delta + supplement))
    } else {
        None
    };
    let sb128 = r.bit()?;
    let filtre_intra = r.bit()?;
    let filtre_bord = r.bit()?;
    let mut bits_ordre = 0;
    let mut ecran = 2;
    let mut mv_entier = 2;
    if !reduit {
        r.lire(4)?; // interintra, masked, warped, dual filter
        let ordre = r.bit()?;
        if ordre {
            r.lire(2)?; // jnt_comp, ref_frame_mvs
        }
        if !r.bit()? {
            ecran = r.lire(1)? as u8;
        }
        if ecran > 0 && !r.bit()? {
            mv_entier = r.lire(1)? as u8;
        }
        if ordre {
            bits_ordre = r.lire(3)? + 1;
        }
    }
    let superres = r.bit()?;
    let cdef = r.bit()?;
    let restauration = r.bit()?;
    // color_config
    let haute = r.bit()?;
    let profondeur = if profil == 2 && haute {
        if r.bit()? {
            12
        } else {
            10
        }
    } else if haute {
        10
    } else {
        8
    };
    let mono = profil != 1 && r.bit()?;
    let (mut primaires, mut transfert, mut matrice) = (2, 2, 2);
    if r.bit()? {
        primaires = r.lire(8)? as u8;
        transfert = r.lire(8)? as u8;
        matrice = r.lire(8)? as u8;
    }
    let pleine;
    let (mut ss_x, mut ss_y) = (1, 1);
    let mut uv_separe = false;
    if mono {
        pleine = r.bit()?;
    } else {
        if primaires == 1 && transfert == 13 && matrice == 0 {
            if profil != 1 && !(profil == 2 && profondeur == 12) {
                return inc("AV1 : RVB en dehors des profils 4:4:4");
            }
            pleine = true;
            ss_x = 0;
            ss_y = 0;
        } else {
            pleine = r.bit()?;
            match profil {
                0 => {}
                1 => {
                    ss_x = 0;
                    ss_y = 0;
                }
                _ => {
                    if profondeur == 12 {
                        ss_x = r.lire(1)? as usize;
                        ss_y = if ss_x == 1 { r.lire(1)? as usize } else { 0 };
                    } else {
                        ss_y = 0;
                    }
                }
            }
            if ss_x == 1 && ss_y == 1 {
                r.lire(2)?; // chroma_sample_position
            }
        }
        uv_separe = r.bit()?;
    }
    let grain = r.bit()?;
    Ok(Sequence {
        reduit,
        op_idc,
        modele,
        instants,
        bits_largeur,
        bits_hauteur,
        largeur_max,
        hauteur_max,
        ids,
        sb128,
        filtre_intra,
        filtre_bord,
        bits_ordre,
        ecran,
        mv_entier,
        superres,
        cdef,
        restauration,
        profondeur,
        mono,
        ss_x,
        ss_y,
        couleurs: Couleurs { primaires, transfert, matrice, pleine },
        uv_separe,
        grain,
    })
}

/// Paramètres du grain de film (section 5.9.30).
#[derive(Clone, Debug, Default)]
pub(super) struct Grain {
    pub graine: u16,
    pub points_y: Vec<(u8, u8)>,
    pub chroma_de_luma: bool,
    pub points_cb: Vec<(u8, u8)>,
    pub points_cr: Vec<(u8, u8)>,
    pub echelle: u32,
    pub decalage_ar: usize,
    pub ar_y: [i32; 24],
    pub ar_cb: [i32; 25],
    pub ar_cr: [i32; 25],
    pub decalage_coef_ar: u32,
    pub decalage_echelle: u32,
    pub cb: (i32, i32, i32),
    pub cr: (i32, i32, i32),
    pub chevauchement: bool,
    pub restreint: bool,
}

/// En-tête d'une image ; complet pour les images intra seulement.
#[derive(Clone, Debug, Default)]
pub(super) struct Trame {
    pub existante: bool,
    pub type_: u8,
    pub montree: bool,
    pub sans_maj_cdf: bool,
    pub ecran: bool,
    pub largeur: usize,
    pub hauteur: usize,
    /// Largeur avant réduction (superres) : celle de l'image rendue.
    pub largeur_sr: usize,
    pub denom: usize,
    pub rendu: (u32, u32),
    pub intrabc: bool,
    pub mi_cols: usize,
    pub mi_rows: usize,
    /// Débuts des colonnes et des rangées de tuiles en unités de 4×4, fin comprise.
    pub cols_tuiles: Vec<usize>,
    pub ligs_tuiles: Vec<usize>,
    pub log2_tuiles: u32,
    pub octets_taille: usize,
    pub q_base: i32,
    pub dq_y_dc: i32,
    pub dq_u_dc: i32,
    pub dq_u_ac: i32,
    pub dq_v_dc: i32,
    pub dq_v_ac: i32,
    pub qm: bool,
    pub seg: bool,
    pub seg_actif: [[bool; 8]; 8],
    pub seg_val: [[i32; 8]; 8],
    pub seg_avant_saut: bool,
    pub seg_dernier: usize,
    pub dq: bool,
    pub dq_res: u32,
    pub dlf: bool,
    pub dlf_res: u32,
    pub dlf_multi: bool,
    pub sans_perte: [bool; 8],
    pub tout_sans_perte_code: bool,
    pub tout_sans_perte: bool,
    pub niveau_qm: [[u8; 8]; 3],
    pub lf_niveau: [u8; 4],
    pub lf_nettete: u8,
    pub lf_deltas: bool,
    pub lf_ref: [i32; 8],
    pub lf_mode: [i32; 2],
    pub cdef_amorti: u32,
    pub cdef_bits: u32,
    pub cdef_y: [(u8, u8); 8],
    pub cdef_uv: [(u8, u8); 8],
    pub lr_type: [u8; 3],
    pub lr_taille: [usize; 3],
    pub tx_mode: u8,
    pub tx_reduit: bool,
    pub grain: Option<Grain>,
}

impl Trame {
    pub fn intra(&self) -> bool {
        self.type_ == IMAGE_CLE || self.type_ == IMAGE_INTRA
    }

    /// get_qindex( 1, segmentId ) : sans les écarts de bloc.
    pub fn qindex_seg(&self, seg: usize) -> i32 {
        if self.seg && self.seg_actif[seg][0] {
            (self.q_base + self.seg_val[seg][0]).clamp(0, 255)
        } else {
            self.q_base
        }
    }
}

fn su(r: &mut Lecteur, n: u32) -> Result<i32, Erreur> {
    r.signe(n)
}

fn ns(r: &mut Lecteur, n: u32) -> Result<u32, Erreur> {
    let w = 32 - n.leading_zeros();
    let m = (1u32 << w) - n;
    let v = r.lire(w - 1)?;
    if v < m {
        return Ok(v);
    }
    Ok((v << 1) - m + r.lire(1)?)
}

fn delta_q(r: &mut Lecteur) -> Result<i32, Erreur> {
    Ok(if r.bit()? { su(r, 7)? } else { 0 })
}

fn tile_log2(blk: usize, cible: usize) -> u32 {
    let mut k = 0;
    while (blk << k) < cible {
        k += 1;
    }
    k
}

/// uncompressed_header : arrêté après le type et l'affichage pour les images
/// non intra ; `couches` : celles de l'OBU (temporelle, spatiale). Rend
/// l'en-tête et sa longueur en bits.
pub(super) fn trame(s: &Sequence, d: &[u8], couches: Option<(u8, u8)>) -> Result<(Trame, usize), Erreur> {
    let r = &mut Lecteur::new(d);
    let mut f = Trame::default();
    let mut montrable = false;
    let mut resilient = true;
    if s.reduit {
        f.type_ = IMAGE_CLE;
        f.montree = true;
    } else {
        f.existante = r.bit()?;
        if f.existante {
            return Ok((f, r.position()));
        }
        f.type_ = r.lire(2)? as u8;
        f.montree = r.bit()?;
        if !f.intra() {
            return Ok((f, r.position()));
        }
        if f.montree {
            if let Some(n) = s.instants {
                r.lire(n)?;
            }
        } else {
            montrable = r.bit()?;
        }
        if !(f.type_ == IMAGE_CLE && f.montree) {
            resilient = r.bit()?;
        }
    }
    f.sans_maj_cdf = r.bit()?;
    f.ecran = if s.ecran == 2 { r.bit()? } else { s.ecran == 1 };
    if f.ecran && s.mv_entier == 2 {
        r.lire(1)?; // force_integer_mv
    }
    if let Some((_, id)) = s.ids {
        r.lire(id)?; // current_frame_id
    }
    let changement_taille = !s.reduit && r.bit()?;
    r.lire(s.bits_ordre)?; // order_hint
    if let Some((n, ops)) = &s.modele {
        if r.bit()? {
            let (tid, sid) = couches.unwrap_or((0, 0));
            for &(idc, present) in ops {
                if present {
                    let dans_t = (idc >> tid) & 1 == 1;
                    let dans_s = (idc >> (sid + 8)) & 1 == 1;
                    if idc == 0 || (dans_t && dans_s) {
                        r.lire(*n)?;
                    }
                }
            }
        }
    }
    let rafraichir = if f.type_ == IMAGE_CLE && f.montree { 0xFF } else { r.lire(8)? };
    if rafraichir != 0xFF && resilient && s.bits_ordre > 0 {
        for _ in 0..8 {
            r.lire(s.bits_ordre)?;
        }
    }
    // frame_size, superres_params, compute_image_size
    let (l, h) = if changement_taille { (r.lire(s.bits_largeur)? + 1, r.lire(s.bits_hauteur)? + 1) } else { (s.largeur_max, s.hauteur_max) };
    f.largeur_sr = l as usize;
    f.hauteur = h as usize;
    f.denom = 8;
    if s.superres && r.bit()? {
        f.denom = r.lire(3)? as usize + 9;
    }
    // Au moins 16 colonnes (ou toutes), comme libdav1d et libaom.
    f.largeur = ((f.largeur_sr * 8 + f.denom / 2) / f.denom).max(f.largeur_sr.min(16));
    f.mi_cols = 2 * ((f.largeur + 7) >> 3);
    f.mi_rows = 2 * ((f.hauteur + 7) >> 3);
    // render_size
    f.rendu = if r.bit()? { (r.lire(16)? + 1, r.lire(16)? + 1) } else { (f.largeur_sr as u32, f.hauteur as u32) };
    if f.ecran && f.largeur_sr == f.largeur {
        f.intrabc = r.bit()?;
    }
    let _sans_maj_fin = s.reduit || f.sans_maj_cdf || r.bit()?;
    tuiles(s, &mut f, r)?;
    // quantization_params
    f.q_base = r.lire(8)? as i32;
    f.dq_y_dc = delta_q(r)?;
    if !s.mono {
        let different = s.uv_separe && r.bit()?;
        f.dq_u_dc = delta_q(r)?;
        f.dq_u_ac = delta_q(r)?;
        if different {
            f.dq_v_dc = delta_q(r)?;
            f.dq_v_ac = delta_q(r)?;
        } else {
            f.dq_v_dc = f.dq_u_dc;
            f.dq_v_ac = f.dq_u_ac;
        }
    }
    f.qm = r.bit()?;
    let mut qm = [15u8; 3];
    if f.qm {
        qm[0] = r.lire(4)? as u8;
        qm[1] = r.lire(4)? as u8;
        qm[2] = if s.uv_separe { r.lire(4)? as u8 } else { qm[1] };
    }
    // segmentation_params (image intra : carte et données toujours transmises)
    f.seg = r.bit()?;
    if f.seg {
        for i in 0..8 {
            for j in 0..8 {
                if r.bit()? {
                    f.seg_actif[i][j] = true;
                    let bits = t::SEGMENTATION_FEATURE_BITS[j] as u32;
                    let limite = t::SEGMENTATION_FEATURE_MAX[j] as i32;
                    f.seg_val[i][j] = if t::SEGMENTATION_FEATURE_SIGNED[j] == 1 { su(r, 1 + bits)?.clamp(-limite, limite) } else { (r.lire(bits)? as i32).clamp(0, limite) };
                }
            }
        }
    }
    for i in 0..8 {
        for j in 0..8 {
            if f.seg_actif[i][j] {
                f.seg_dernier = i;
                if j >= 5 {
                    f.seg_avant_saut = true;
                }
            }
        }
    }
    // delta_q_params, delta_lf_params
    if f.q_base > 0 {
        f.dq = r.bit()?;
    }
    if f.dq {
        f.dq_res = r.lire(2)?;
        if !f.intrabc {
            f.dlf = r.bit()?;
        }
        if f.dlf {
            f.dlf_res = r.lire(2)?;
            f.dlf_multi = r.bit()?;
        }
    }
    f.tout_sans_perte_code = true;
    for seg in 0..8 {
        let q = f.qindex_seg(seg);
        f.sans_perte[seg] = q == 0 && f.dq_y_dc == 0 && f.dq_u_ac == 0 && f.dq_u_dc == 0 && f.dq_v_ac == 0 && f.dq_v_dc == 0;
        if !f.sans_perte[seg] {
            f.tout_sans_perte_code = false;
        }
        for (niveaux, &q) in f.niveau_qm.iter_mut().zip(&qm) {
            niveaux[seg] = if f.qm && !f.sans_perte[seg] { q } else { 15 };
        }
    }
    f.tout_sans_perte = f.tout_sans_perte_code && f.largeur == f.largeur_sr;
    // loop_filter_params
    f.lf_ref = [1, 0, 0, 0, -1, 0, -1, -1];
    if !(f.tout_sans_perte_code || f.intrabc) {
        f.lf_niveau[0] = r.lire(6)? as u8;
        f.lf_niveau[1] = r.lire(6)? as u8;
        if !s.mono && (f.lf_niveau[0] != 0 || f.lf_niveau[1] != 0) {
            f.lf_niveau[2] = r.lire(6)? as u8;
            f.lf_niveau[3] = r.lire(6)? as u8;
        }
        f.lf_nettete = r.lire(3)? as u8;
        f.lf_deltas = r.bit()?;
        if f.lf_deltas && r.bit()? {
            for i in 0..8 {
                if r.bit()? {
                    f.lf_ref[i] = su(r, 7)?;
                }
            }
            for i in 0..2 {
                if r.bit()? {
                    f.lf_mode[i] = su(r, 7)?;
                }
            }
        }
    }
    // cdef_params
    f.cdef_amorti = 3;
    if !(f.tout_sans_perte_code || f.intrabc || !s.cdef) {
        f.cdef_amorti = r.lire(2)? + 3;
        f.cdef_bits = r.lire(2)?;
        for i in 0..1 << f.cdef_bits {
            let p = r.lire(4)? as u8;
            let sec = r.lire(2)? as u8;
            f.cdef_y[i] = (p, sec + (sec == 3) as u8);
            if !s.mono {
                let p = r.lire(4)? as u8;
                let sec = r.lire(2)? as u8;
                f.cdef_uv[i] = (p, sec + (sec == 3) as u8);
            }
        }
    }
    // lr_params
    if !(f.tout_sans_perte || f.intrabc || !s.restauration) {
        let mut chroma = false;
        let mut utilise = false;
        for i in 0..if s.mono { 1 } else { 3 } {
            f.lr_type[i] = t::REMAP_LR_TYPE[r.lire(2)? as usize];
            if f.lr_type[i] != RESTAURATION_AUCUNE {
                utilise = true;
                chroma |= i > 0;
            }
        }
        if utilise {
            let mut decalage = r.lire(1)?;
            if s.sb128 {
                decalage += 1;
            } else if decalage == 1 {
                decalage += r.lire(1)?;
            }
            f.lr_taille[0] = 256 >> (2 - decalage);
            let uv = if s.ss_x == 1 && s.ss_y == 1 && chroma { r.lire(1)? } else { 0 };
            f.lr_taille[1] = f.lr_taille[0] >> uv;
            f.lr_taille[2] = f.lr_taille[0] >> uv;
        }
    }
    // read_tx_mode
    f.tx_mode = if f.tout_sans_perte_code { TX_SEULEMENT_4X4 } else if r.bit()? { TX_AU_CHOIX } else { 1 };
    f.tx_reduit = r.bit()?;
    // film_grain_params
    if s.grain && (f.montree || montrable) && r.bit()? {
        f.grain = Some(grain(s, r)?);
    }
    Ok((f, r.position()))
}

/// tile_info.
fn tuiles(s: &Sequence, f: &mut Trame, r: &mut Lecteur) -> Result<(), Erreur> {
    let decalage = if s.sb128 { 5 } else { 4 };
    let sb_cols = (f.mi_cols + (1 << decalage) - 1) >> decalage;
    let sb_rows = (f.mi_rows + (1 << decalage) - 1) >> decalage;
    let taille_sb = decalage + 2;
    let largeur_max_sb = 4096 >> taille_sb;
    let mut aire_max_sb = (4096 * 2304) >> (2 * taille_sb);
    let min_log2_cols = tile_log2(largeur_max_sb, sb_cols);
    let max_log2_cols = tile_log2(1, sb_cols.min(64));
    let max_log2_rows = tile_log2(1, sb_rows.min(64));
    let min_log2 = min_log2_cols.max(tile_log2(aire_max_sb, sb_rows * sb_cols));
    let (log2_cols, log2_rows);
    f.cols_tuiles.clear();
    f.ligs_tuiles.clear();
    if r.bit()? {
        let mut lc = min_log2_cols;
        while lc < max_log2_cols && r.bit()? {
            lc += 1;
        }
        let largeur = (sb_cols + (1 << lc) - 1) >> lc;
        let mut debut = 0;
        while debut < sb_cols {
            f.cols_tuiles.push(debut << decalage);
            debut += largeur;
        }
        let mut lr = min_log2.saturating_sub(lc);
        while lr < max_log2_rows && r.bit()? {
            lr += 1;
        }
        let hauteur = (sb_rows + (1 << lr) - 1) >> lr;
        let mut debut = 0;
        while debut < sb_rows {
            f.ligs_tuiles.push(debut << decalage);
            debut += hauteur;
        }
        log2_cols = lc;
        log2_rows = lr;
    } else {
        let mut plus_large = 0;
        let mut debut = 0;
        while debut < sb_cols {
            f.cols_tuiles.push(debut << decalage);
            let n = ns(r, (sb_cols - debut).min(largeur_max_sb) as u32)? as usize + 1;
            plus_large = plus_large.max(n);
            debut += n;
        }
        log2_cols = tile_log2(1, f.cols_tuiles.len());
        aire_max_sb = if min_log2 > 0 { (sb_rows * sb_cols) >> (min_log2 + 1) } else { sb_rows * sb_cols };
        let hauteur_max = (aire_max_sb / plus_large).max(1);
        let mut debut = 0;
        while debut < sb_rows {
            f.ligs_tuiles.push(debut << decalage);
            let n = ns(r, (sb_rows - debut).min(hauteur_max) as u32)? as usize + 1;
            debut += n;
        }
        log2_rows = tile_log2(1, f.ligs_tuiles.len());
    }
    if f.cols_tuiles.len() > 64 || f.ligs_tuiles.len() > 64 {
        return inc("AV1 : trop de tuiles");
    }
    f.cols_tuiles.push(f.mi_cols);
    f.ligs_tuiles.push(f.mi_rows);
    f.log2_tuiles = log2_cols + log2_rows;
    if f.log2_tuiles > 0 {
        let maj = r.lire(f.log2_tuiles)? as usize; // context_update_tile_id
        if maj >= (f.cols_tuiles.len() - 1) * (f.ligs_tuiles.len() - 1) {
            return inc("AV1 : tuile de mise à jour hors de l'image");
        }
        f.octets_taille = r.lire(2)? as usize + 1;
    }
    Ok(())
}

/// film_grain_params, après apply_grain (image intra : update_grain implicite).
fn grain(s: &Sequence, r: &mut Lecteur) -> Result<Grain, Erreur> {
    let mut g = Grain { graine: r.lire(16)? as u16, ..Grain::default() };
    let points = |r: &mut Lecteur, max: usize| -> Result<Vec<(u8, u8)>, Erreur> {
        let n = r.lire(4)? as usize;
        if n > max {
            return inc("AV1 : trop de points du grain de film");
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push((r.lire(8)? as u8, r.lire(8)? as u8));
        }
        Ok(v)
    };
    g.points_y = points(r, 14)?;
    g.chroma_de_luma = !s.mono && r.bit()?;
    if !(s.mono || g.chroma_de_luma || (s.ss_x == 1 && s.ss_y == 1 && g.points_y.is_empty())) {
        g.points_cb = points(r, 10)?;
        g.points_cr = points(r, 10)?;
        if s.ss_x == 1 && s.ss_y == 1 && g.points_cb.is_empty() != g.points_cr.is_empty() {
            return inc("AV1 : grain de film sur une seule chrominance en 4:2:0");
        }
    }
    g.echelle = r.lire(2)? + 8;
    g.decalage_ar = r.lire(2)? as usize;
    let n_luma = 2 * g.decalage_ar * (g.decalage_ar + 1);
    let n_chroma = if g.points_y.is_empty() { n_luma } else { n_luma + 1 };
    if !g.points_y.is_empty() {
        for i in 0..n_luma {
            g.ar_y[i] = r.lire(8)? as i32 - 128;
        }
    }
    if g.chroma_de_luma || !g.points_cb.is_empty() {
        for i in 0..n_chroma {
            g.ar_cb[i] = r.lire(8)? as i32 - 128;
        }
    }
    if g.chroma_de_luma || !g.points_cr.is_empty() {
        for i in 0..n_chroma {
            g.ar_cr[i] = r.lire(8)? as i32 - 128;
        }
    }
    g.decalage_coef_ar = r.lire(2)? + 6;
    g.decalage_echelle = r.lire(2)?;
    if !g.points_cb.is_empty() {
        g.cb = (r.lire(8)? as i32, r.lire(8)? as i32, r.lire(9)? as i32);
    }
    if !g.points_cr.is_empty() {
        g.cr = (r.lire(8)? as i32, r.lire(8)? as i32, r.lire(9)? as i32);
    }
    g.chevauchement = r.bit()?;
    g.restreint = r.bit()?;
    if !super::grain::valide(&g) {
        return inc("AV1 : points du grain de film non croissants");
    }
    Ok(g)
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Image de plus de 4096 × 2304 pixels (8K) : un nombre minimal de
    /// rangées de tuiles s'impose, même en découpage uniforme.
    #[test]
    fn tuiles_d_une_image_8k() {
        let ivf = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/av1-q.ivf")).unwrap();
        let n = u32::from_le_bytes(ivf[32..36].try_into().unwrap()) as usize;
        let paquet = &ivf[44..44 + n];
        let o = obus(paquet).unwrap().into_iter().find(|o| o.type_ == OBU_SEQUENCE).unwrap();
        let s = sequence(o.charge).unwrap();
        assert!(!s.sb128);
        let mut f = Trame { mi_cols: 2 * (8192 / 8), mi_rows: 2 * (4352 / 8), ..Trame::default() };
        // Uniforme, sans colonne ni rangée de plus ; context_update_tile_id,
        // tile_size_bytes.
        let d = [0b1000_0000u8, 0];
        tuiles(&s, &mut f, &mut Lecteur::new(&d)).unwrap();
        // 128 superblocs de large (au moins 2 colonnes), 68 de haut : 4 tuiles au moins.
        assert_eq!((f.cols_tuiles.len() - 1, f.ligs_tuiles.len() - 1), (2, 2));
        assert_eq!(f.log2_tuiles, 2);
    }
}

//! Décodeur d'images clés VP9 (WebM, Matroska, MP4, IVF, AVI, FLV).
//!
//! VP9 est défini au bit près ; ce décodeur suit pas à pas celui de ffmpeg
//! (`vp9.c`, `vp9block.c`, `vp9recon.c`, `vp9lpf.c`, `vp9dsp_template.c`),
//! auquel il est comparé image par image, et en reprend les tables
//! (`tables_vp9.rs`, relevées et contrôlées par `outils/tables-vp9`).
//! Couvert : images clés et images intra-seules (dont le contexte de
//! probabilités est remis à zéro), profils 0 à 3, 8, 10 et 12 bits, 4:2:0,
//! 4:2:2, 4:4:0, 4:4:4 et RVB, sans perte (Walsh-Hadamard), segmentation,
//! tuiles, filtre de boucle ; super-images (plusieurs images dans un paquet,
//! dont une image de référence cachée) : on décode la première image clé.
//!
//! Comme dans ffmpeg, l'image est décodée par rangées de superblocs (64×64) :
//! chaque rangée est reconstruite, sa dernière ligne non filtrée mise de côté
//! pour la prédiction intra de la rangée suivante, puis la rangée est
//! filtrée. Les plans sont alloués à des multiples de 64 pixels ; seuls les
//! pixels dans des multiples de 8 de la taille de l'image servent à prédire
//! ou à filtrer, comme dans ffmpeg, puis l'image est recadrée.
//!
//! Les transformées reproduisent les débordements du code C de ffmpeg :
//! coefficients et calculs intermédiaires sur 16 et 32 bits en 8 bits, sur
//! 32 et 64 bits au-delà ; cela ne change rien aux flux valides.

use crate::couleurs::Couleurs;
use crate::tables_vp9 as t;
use crate::vp8::Rac;
use crate::{Erreur, Plans};

fn inc<T>(m: &'static str) -> Result<T, Erreur> {
    Err(Erreur::Incoherent(m))
}

// Modes intra, dans l'ordre de ffmpeg.
const V: u8 = 0;
const H: u8 = 1;
const DC: u8 = 2;
const D45: u8 = 3;
const D135: u8 = 4;
const D117: u8 = 5;
const D153: u8 = 6;
const D63: u8 = 7;
const D207: u8 = 8;
const TM: u8 = 9;
// Modes de repli aux bords de l'image (ffmpeg : `check_intra_mode`).
const DC_GAUCHE: u8 = 10;
const DC_HAUT: u8 = 11;
const DC_128: u8 = 12;
const DC_127: u8 = 13;
const DC_129: u8 = 14;

/// Arbres de codes (ffmpeg : `vp9data.c`) : feuilles négatives (−valeur).
const ARBRE_MODE: [[i8; 2]; 9] = [
    [-(DC as i8), 1],
    [-(TM as i8), 2],
    [-(V as i8), 3],
    [4, 6],
    [-(H as i8), 5],
    [-(D135 as i8), -(D117 as i8)],
    [-(D45 as i8), 7],
    [-(D63 as i8), 8],
    [-(D153 as i8), -(D207 as i8)],
];
const ARBRE_PARTITION: [[i8; 2]; 3] = [[0, 1], [-1, 2], [-2, -3]];
const ARBRE_SEGMENT: [[i8; 2]; 7] = [[1, 2], [3, 4], [5, 6], [0, -1], [-2, -3], [-4, -5], [-6, -7]];

// Partitions.
const P_AUCUNE: usize = 0;
const P_H: usize = 1;
const P_V: usize = 2;
// (3 : découpage en quatre.)
// Tailles de bloc : 64×64 (0) … 8×8 (9), 8×4 (10), 4×8 (11), 4×4 (12).
const BS_8X8: usize = 9;
const BS_8X4: usize = 10;
const BS_4X8: usize = 11;
/// Contexte de partition laissé à gauche et au-dessus par chaque taille.
const CTX_GAUCHE: [u8; 13] = [0x0, 0x8, 0x0, 0x8, 0xc, 0x8, 0xc, 0xe, 0xc, 0xe, 0xf, 0xe, 0xf];
const CTX_HAUT: [u8; 13] = [0x0, 0x0, 0x8, 0x8, 0x8, 0xc, 0xc, 0xc, 0xe, 0xe, 0xe, 0xf, 0xf];
/// Plus grande transformée de chaque taille de bloc.
const TX_MAX: [usize; 13] = [3, 3, 3, 3, 2, 2, 2, 1, 1, 1, 0, 0, 0];
const TX_COMMUTABLE: usize = 4;
/// Nombre de coefficients de chaque bande, par taille de transformée.
const BANDES: [[usize; 6]; 4] = [[1, 2, 3, 4, 3, 3], [1, 2, 3, 4, 11, 43], [1, 2, 3, 4, 11, 235], [1, 2, 3, 4, 11, 1003]];

/// Lecteur des bits de l'en-tête non compressé (ffmpeg : `get_bits`, lecteur
/// borné : au-delà de la fin, la position ne dépasse pas 8 bits après la
/// fin, et les octets lus sont ceux qui suivent dans le paquet, puis des zéros).
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    fin: usize,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8], taille: usize) -> Bits<'a> {
        Bits { d, pos: 0, fin: taille * 8 + 8 }
    }

    fn bit(&mut self) -> u32 {
        let p = self.pos;
        let o = *self.d.get(p >> 3).unwrap_or(&0);
        if self.pos < self.fin {
            self.pos += 1;
        }
        ((o >> (7 - (p & 7))) & 1) as u32
    }

    fn n(&mut self, n: u32) -> u32 {
        (0..n).fold(0, |v, _| (v << 1) | self.bit())
    }

    /// Valeur suivie de son signe (ffmpeg : `get_sbits_inv`).
    fn signe(&mut self, n: u32) -> i32 {
        let v = self.n(n) as i32;
        if self.bit() == 1 {
            -v
        } else {
            v
        }
    }

    fn zero_un_deux(&mut self) -> u32 {
        if self.bit() == 0 {
            0
        } else {
            1 + self.bit()
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Segment {
    q: Option<i32>,
    lf: Option<i32>,
    saut: bool,
}

/// En-tête non compressé d'une image intra.
struct Entete {
    /// Image clé (sinon intra-seule : invisible, sans référence).
    cle: bool,
    bpp: u32,
    ss_h: usize,
    ss_v: usize,
    couleurs: Couleurs,
    l: usize,
    h: usize,
    /// Filtre de boucle : niveau (0 à 63), netteté, corrections actives et
    /// correction des blocs intra (image de référence 0).
    niveau: i32,
    nettete: i32,
    lf_actif: bool,
    lf_ref0: i32,
    yac: i32,
    ydc: i32,
    uvdc: i32,
    uvac: i32,
    sans_perte: bool,
    seg_active: bool,
    seg_carte: bool,
    seg_probs: [u8; 7],
    seg_absolu: bool,
    segments: [Segment; 8],
    log2_col: u32,
    log2_lig: u32,
    /// Position (dans l'image) et taille de l'en-tête compressé.
    debut_c: usize,
    taille_c: usize,
}

/// Ce que donne la lecture de l'en-tête d'une image.
enum Sorte {
    Intra(Box<Entete>),
    /// Image prédite, ou intra-seule qui hérite des probabilités des images
    /// précédentes : pas décodable seule.
    Dependante,
    /// Réaffichage d'une image déjà décodée.
    Existante,
}

fn entete(d: &[u8], taille: usize) -> Result<Sorte, Erreur> {
    let mut b = Bits::new(d, taille);
    if b.n(2) != 2 {
        return inc("VP9 : marqueur d'image absent");
    }
    let mut profil = b.bit();
    profil |= b.bit() << 1;
    if profil == 3 {
        profil += b.bit();
    }
    if profil > 3 {
        return inc("VP9 : profil inconnu");
    }
    if b.bit() == 1 {
        return Ok(Sorte::Existante);
    }
    let cle = b.bit() == 0;
    let invisible = b.bit() == 0;
    let resilient = b.bit() == 1;
    let (bpp, ss_h, ss_v, couleurs);
    if cle {
        if b.n(24) != 0x49_83_42 {
            return inc("VP9 : code de synchronisation absent");
        }
        (bpp, ss_h, ss_v, couleurs) = espace(&mut b, profil)?;
    } else {
        let intra_seule = invisible && b.bit() == 1;
        let remise = if resilient { 0 } else { b.n(2) };
        if !intra_seule {
            return Ok(Sorte::Dependante);
        }
        if b.n(24) != 0x49_83_42 {
            return inc("VP9 : code de synchronisation absent");
        }
        if profil >= 1 {
            (bpp, ss_h, ss_v, couleurs) = espace(&mut b, profil)?;
        } else {
            (bpp, ss_h, ss_v) = (8, 1, 1);
            couleurs = Couleurs { primaires: 2, transfert: 2, matrice: 5, pleine: false };
        }
        // Contexte de probabilités remis à zéro (3 : tous, 2 : celui de
        // l'image) ou image résiliente ; sinon, il dépend des images précédentes.
        if !resilient && remise < 2 {
            return Ok(Sorte::Dependante);
        }
        b.n(8); // images de référence rafraîchies
    }
    let l = b.n(16) as usize + 1;
    let h = b.n(16) as usize + 1;
    if b.bit() == 1 {
        b.n(32); // taille d'affichage, ignorée par ffmpeg
    }
    if !resilient {
        b.bit(); // rafraîchir le contexte
        b.bit(); // mode parallèle
    }
    b.n(2); // indice du contexte : sans effet pour une image intra (tous remis à zéro ou celui-ci)
    // Filtre de boucle.
    let niveau = b.n(6) as i32;
    let nettete = b.n(3) as i32;
    let mut lf_ref = [1, 0, -1, -1];
    let lf_actif = b.bit() == 1;
    if lf_actif && b.bit() == 1 {
        for r in &mut lf_ref {
            if b.bit() == 1 {
                *r = b.signe(6);
            }
        }
        for _ in 0..2 {
            if b.bit() == 1 {
                b.signe(6);
            }
        }
    }
    // Quantification.
    let yac = b.n(8) as i32;
    let mut delta = || if b.bit() == 1 { b.signe(4) } else { 0 };
    let (ydc, uvdc, uvac) = (delta(), delta(), delta());
    let sans_perte = yac == 0 && ydc == 0 && uvdc == 0 && uvac == 0;
    // Segmentation.
    let mut seg_carte = false;
    let mut seg_probs = [255u8; 7];
    let mut seg_absolu = false;
    let mut segments = [Segment::default(); 8];
    let seg_active = b.bit() == 1;
    if seg_active {
        seg_carte = b.bit() == 1;
        if seg_carte {
            for p in &mut seg_probs {
                *p = if b.bit() == 1 { b.n(8) as u8 } else { 255 };
            }
            if b.bit() == 1 {
                for _ in 0..3 {
                    if b.bit() == 1 {
                        b.n(8);
                    }
                }
            }
        }
        if b.bit() == 1 {
            seg_absolu = b.bit() == 1;
            for s in &mut segments {
                if b.bit() == 1 {
                    s.q = Some(b.signe(8));
                }
                if b.bit() == 1 {
                    s.lf = Some(b.signe(6));
                }
                if b.bit() == 1 {
                    b.n(2); // image de référence : sans objet en intra
                }
                s.saut = b.bit() == 1;
            }
        }
    }
    if (l as u64) * (h as u64) > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    // Tuiles.
    let sb_cols = l.div_ceil(64);
    let mut log2_col = 0;
    while sb_cols > 64 << log2_col {
        log2_col += 1;
    }
    let mut max = 0;
    while sb_cols >> max >= 4 {
        max += 1;
    }
    let max = (max as u32).saturating_sub(1);
    while max > log2_col {
        if b.bit() == 1 {
            log2_col += 1;
        } else {
            break;
        }
    }
    let log2_lig = b.zero_un_deux();
    let taille_c = b.n(16) as usize;
    let debut_c = b.pos.div_ceil(8);
    if debut_c > taille || taille_c > taille - debut_c {
        return inc("VP9 : en-tête compressé plus long que l'image");
    }
    Ok(Sorte::Intra(Box::new(Entete {
        cle,
        bpp,
        ss_h,
        ss_v,
        couleurs,
        l,
        h,
        niveau,
        nettete,
        lf_actif,
        lf_ref0: lf_ref[0],
        yac,
        ydc,
        uvdc,
        uvac,
        sans_perte,
        seg_active,
        seg_carte,
        seg_probs,
        seg_absolu,
        segments,
        log2_col,
        log2_lig,
        debut_c,
        taille_c,
    })))
}

/// Profondeur, sous-échantillonnage et couleurs (ffmpeg : `read_colorspace_details`).
fn espace(b: &mut Bits, profil: u32) -> Result<(u32, usize, usize, Couleurs), Erreur> {
    let bits = if profil <= 1 { 0 } else { 1 + b.bit() };
    let bpp = 8 + 2 * bits;
    // Espaces de VP9 vers les matrices de H.273 (non précisé, BT.601, BT.709,
    // SMPTE 170M, SMPTE 240M, BT.2020, réservé, RVB).
    let matrice = [2, 5, 1, 6, 7, 9, 3, 0][b.n(3) as usize];
    if matrice == 0 {
        if profil & 1 == 0 {
            return inc("VP9 : RVB hors des profils 1 et 3");
        }
        if b.bit() == 1 {
            return inc("VP9 : bit réservé du RVB");
        }
        return Ok((bpp, 0, 0, Couleurs { primaires: 2, transfert: 2, matrice: 0, pleine: true }));
    }
    let pleine = b.bit() == 1;
    let (ss_h, ss_v) = if profil & 1 == 1 {
        let ss_h = b.bit() as usize;
        let ss_v = b.bit() as usize;
        if ss_h == 1 && ss_v == 1 {
            return inc("VP9 : 4:2:0 dans les profils 1 et 3");
        }
        if b.bit() == 1 {
            return inc("VP9 : bit réservé de l'espace de couleurs");
        }
        (ss_h, ss_v)
    } else {
        (1, 1)
    };
    Ok((bpp, ss_h, ss_v, Couleurs { primaires: 2, transfert: 2, matrice, pleine }))
}

/// Mise à jour différentielle d'une probabilité (ffmpeg : `update_prob`).
fn maj_prob(c: &mut Rac, p: u8) -> u8 {
    let d = if !c.bit() {
        c.uint(4) as usize
    } else if !c.bit() {
        c.uint(4) as usize + 16
    } else if !c.bit() {
        c.uint(5) as usize + 32
    } else {
        let mut d = c.uint(7) as usize;
        if d >= 65 {
            d = (d << 1) - 65 + c.bit() as usize;
        }
        d + 64
    };
    let v = t::INV_MAP[d] as i32;
    let recentrer = |v: i32, m: i32| {
        if v > 2 * m {
            v
        } else if v & 1 == 1 {
            m - ((v + 1) >> 1)
        } else {
            m + (v >> 1)
        }
    };
    let p = p as i32;
    (if p <= 128 { 1 + recentrer(v, p - 1) } else { 255 - recentrer(v, 255 - p) }) as u8
}

/// Probabilités de l'image : défauts, puis en-tête compressé.
struct Probas {
    mode_tx: usize,
    tx8: [u8; 2],
    tx16: [[u8; 2]; 2],
    tx32: [[u8; 3]; 2],
    saut: [u8; 3],
    /// [transformée][plan][bande][contexte][nœud] (intra seulement).
    coef: [[[[[u8; 11]; 6]; 6]; 2]; 4],
}

fn en_tete_compresse(c: &mut Rac, sans_perte: bool) -> Result<Probas, Erreur> {
    if c.bit() {
        return inc("VP9 : bit de marquage de l'en-tête compressé");
    }
    let mut p = Probas { mode_tx: 0, tx8: t::TX8P, tx16: t::TX16P, tx32: t::TX32P, saut: t::SAUT, coef: [[[[[0; 11]; 6]; 6]; 2]; 4] };
    if !sans_perte {
        p.mode_tx = c.uint(2) as usize;
        if p.mode_tx == 3 {
            p.mode_tx += c.bit() as usize;
        }
        if p.mode_tx == TX_COMMUTABLE {
            for v in &mut p.tx8 {
                if c.prob(252) {
                    *v = maj_prob(c, *v);
                }
            }
            for v in p.tx16.iter_mut().flatten() {
                if c.prob(252) {
                    *v = maj_prob(c, *v);
                }
            }
            for v in p.tx32.iter_mut().flatten() {
                if c.prob(252) {
                    *v = maj_prob(c, *v);
                }
            }
        }
    }
    for i in 0..4 {
        let maj = c.bit();
        for j in 0..2 {
            for k in 0..2 {
                for l in 0..6 {
                    for m in 0..6 {
                        // La bande 0 n'a que trois contextes.
                        if l == 0 && m >= 3 {
                            break;
                        }
                        let r = t::JETONS[i][j][k][l][m];
                        let mut q = r;
                        if maj {
                            for n in 0..3 {
                                q[n] = if c.prob(252) { maj_prob(c, r[n]) } else { r[n] };
                            }
                        }
                        // Probabilités des images intra : k = 0 seulement ;
                        // celles des blocs inter sont lues pour avancer.
                        if k == 0 {
                            let d = &mut p.coef[i][j][l][m];
                            d[..3].copy_from_slice(&q);
                            d[3..].copy_from_slice(&t::PARETO8[q[2] as usize]);
                        }
                    }
                }
            }
        }
        if p.mode_tx == i {
            break;
        }
    }
    for v in &mut p.saut {
        if c.prob(252) {
            *v = maj_prob(c, *v);
        }
    }
    Ok(p)
}

/// Niveaux et masques du filtre de boucle d'un superbloc (ffmpeg : `VP9Filter`).
#[derive(Clone)]
struct Filtre {
    niveau: [u8; 64],
    /// [luminance, chrominance][colonnes, rangées][ligne][16, 8, 4, 4 internes].
    masque: [[[[u8; 4]; 8]; 2]; 2],
}

/// Un bloc décodé.
struct Bloc {
    bs: usize,
    seg: usize,
    saut: bool,
    tx: usize,
    uvtx: usize,
    modes: [u8; 4],
    uvmode: u8,
}

/// État du décodage d'une image.
struct Etat<'e> {
    e: &'e Entete,
    p: Probas,
    cols: usize,
    rows: usize,
    huit: bool,
    max: i32,
    ss_h: usize,
    ss_v: usize,
    plans: [Vec<u16>; 3],
    pas: [usize; 3],
    /// Dernière ligne non filtrée de la rangée de superblocs précédente.
    pred_haut: [Vec<u16>; 3],
    a_part: Vec<u8>,
    a_saut: Vec<u8>,
    a_tx: Vec<u8>,
    a_mode: Vec<u8>,
    a_nnz: [Vec<u8>; 3],
    g_part: [u8; 8],
    g_saut: [u8; 8],
    g_tx: [u8; 8],
    g_mode: [u8; 16],
    g_nnz: [[u8; 16]; 3],
    debut_tuile: usize,
    filtres: Vec<Filtre>,
    lim: [i32; 64],
    mblim: [i32; 64],
    /// Multiplicateurs [segment][luma, chroma][continu, autres].
    qmul: [[[i32; 2]; 2]; 8],
    /// Niveau du filtre de boucle des blocs intra, par segment.
    lflvl: [u8; 8],
    coef: [Vec<i32>; 3],
    eob: [Vec<u16>; 3],
}

pub(crate) fn decoder(d: &[u8]) -> Result<Plans, Erreur> {
    let images = super_image(d);
    let mut premiere_erreur = None;
    let mut intra = None;
    for &(debut, taille) in &images {
        match entete(&d[debut..], taille) {
            Ok(Sorte::Intra(e)) => {
                if e.cle {
                    return decoder_image(&d[debut..], taille, &e);
                }
                if intra.is_none() {
                    intra = Some((debut, taille, e));
                }
            }
            Ok(_) => {}
            Err(err) => {
                premiere_erreur.get_or_insert(err);
            }
        }
    }
    if let Some((debut, taille, e)) = intra {
        return decoder_image(&d[debut..], taille, &e);
    }
    Err(premiere_erreur.unwrap_or(Erreur::Incoherent("VP9 : pas d'image clé")))
}

/// Images d'un paquet : une seule, ou celles d'une super-image d'après son
/// index final (ffmpeg : `vp9_superframe_split`).
fn super_image(d: &[u8]) -> Vec<(usize, usize)> {
    let seule = vec![(0, d.len())];
    let Some(&m) = d.last() else { return seule };
    if m & 0xE0 != 0xC0 {
        return seule;
    }
    let octets = 1 + ((m >> 3) & 3) as usize;
    let n = 1 + (m & 7) as usize;
    let index = 2 + n * octets;
    if d.len() < index || d[d.len() - index] != m {
        return seule;
    }
    let mut o = d.len() + 1 - index;
    let (mut images, mut debut) = (Vec::new(), 0usize);
    for _ in 0..n {
        let mut t = 0usize;
        for j in 0..octets {
            t |= (d[o] as usize) << (8 * j);
            o += 1;
        }
        // ffmpeg rejette le paquet entier (taille nulle ou trop grande).
        if t == 0 || debut + t > d.len() - index {
            return Vec::new();
        }
        images.push((debut, t));
        debut += t;
    }
    images
}

/// Image clé ? D'après le premier octet, comme l'analyseur de ffmpeg
/// (`vp9_parser.c`) : ni réaffichage, ni image prédite.
pub(crate) fn est_cle(d: &[u8]) -> Option<bool> {
    let b = *d.first()?;
    let profil = ((b >> 5) & 1) | (((b >> 4) & 1) << 1);
    // Bits lus avant le drapeau de réaffichage : marqueur, profil (et bit
    // réservé du profil 3).
    let k = if profil == 3 {
        if (b >> 3) & 1 == 1 {
            return None;
        }
        5
    } else {
        4
    };
    if (b >> (7 - k)) & 1 == 1 {
        return Some(false);
    }
    Some((b >> (6 - k)) & 1 == 0)
}

fn decoder_image(d: &[u8], taille: usize, e: &Entete) -> Result<Plans, Erreur> {
    let mut c = Rac::new(&d[e.debut_c..], e.taille_c);
    if e.taille_c == 0 {
        return inc("VP9 : en-tête compressé vide");
    }
    let p = en_tete_compresse(&mut c, e.sans_perte)?;
    let (cols, rows) = (e.l.div_ceil(8), e.h.div_ceil(8));
    let (sb_cols, sb_rows) = (cols.div_ceil(8), rows.div_ceil(8));
    let (ss_h, ss_v) = (e.ss_h, e.ss_v);
    let pas = [sb_cols * 64, (sb_cols * 64) >> ss_h, (sb_cols * 64) >> ss_h];
    let hauteurs = [sb_rows * 64, (sb_rows * 64) >> ss_v, (sb_rows * 64) >> ss_v];
    // Seuils du filtre selon la netteté (ffmpeg : `filter_lut`).
    let (mut lim, mut mblim) = ([0i32; 64], [0i32; 64]);
    for i in 1..64 {
        let mut limite = i as i32;
        if e.nettete > 0 {
            limite >>= (e.nettete + 3) >> 2;
            limite = limite.min(9 - e.nettete);
        }
        limite = limite.max(1);
        lim[i] = limite;
        mblim[i] = 2 * (i as i32 + 2) + limite;
    }
    // Quantificateurs et niveaux de filtre par segment.
    let bi = ((e.bpp - 8) / 2) as usize;
    let (mut qmul, mut lflvl) = ([[[0i32; 2]; 2]; 8], [0u8; 8]);
    for i in 0..if e.seg_active { 8 } else { 1 } {
        let s = e.segments[i];
        let qyac = match s.q {
            Some(q) if e.seg_active => if e.seg_absolu { q } else { e.yac + q }.clamp(0, 255),
            _ => e.yac,
        };
        let q = |delta: i32| (qyac + delta).clamp(0, 255) as usize;
        qmul[i] = [
            [t::QUANT_DC[bi][q(e.ydc)] as i32, t::QUANT_AC[bi][q(0)] as i32],
            [t::QUANT_DC[bi][q(e.uvdc)] as i32, t::QUANT_AC[bi][q(e.uvac)] as i32],
        ];
        let sh = (e.niveau >= 32) as u32;
        let niv = match s.lf {
            Some(f) if e.seg_active => if e.seg_absolu { f } else { e.niveau + f }.clamp(0, 63),
            _ => e.niveau,
        };
        lflvl[i] = if e.lf_actif { (niv + e.lf_ref0 * (1 << sh)).clamp(0, 63) } else { niv } as u8;
    }
    let n_coef = [4096, 4096 >> (ss_h + ss_v), 4096 >> (ss_h + ss_v)];
    let mut s = Etat {
        e,
        p,
        cols,
        rows,
        huit: e.bpp == 8,
        max: (1 << e.bpp) - 1,
        ss_h,
        ss_v,
        plans: std::array::from_fn(|k| vec![0u16; pas[k] * hauteurs[k]]),
        pas,
        pred_haut: std::array::from_fn(|k| vec![0u16; pas[k]]),
        a_part: vec![0; sb_cols * 8],
        a_saut: vec![0; sb_cols * 8],
        a_tx: vec![0; sb_cols * 8],
        a_mode: vec![DC; sb_cols * 16],
        a_nnz: [vec![0; sb_cols * 16], vec![0; (sb_cols * 16) >> ss_h], vec![0; (sb_cols * 16) >> ss_h]],
        g_part: [0; 8],
        g_saut: [0; 8],
        g_tx: [0; 8],
        g_mode: [DC; 16],
        g_nnz: [[0; 16]; 3],
        debut_tuile: 0,
        filtres: vec![Filtre { niveau: [0; 64], masque: [[[[0; 4]; 8]; 2]; 2] }; sb_cols],
        lim,
        mblim,
        qmul,
        lflvl,
        coef: std::array::from_fn(|k| vec![0i32; n_coef[k]]),
        eob: std::array::from_fn(|k| vec![0u16; n_coef[k] / 16]),
    };
    // Tuiles : rangées de tuiles, chacune avec ses colonnes de tuiles.
    let mut o = e.debut_c + e.taille_c;
    let (n_col, n_lig) = (1usize << e.log2_col, 1usize << e.log2_lig);
    let bornes = |idx: usize, log2: u32, n: usize| ((((idx * n) >> log2).min(n)) << 3, ((((idx + 1) * n) >> log2).min(n)) << 3);
    for tl in 0..n_lig {
        let (lig0, lig1) = bornes(tl, e.log2_lig, sb_rows);
        let mut racs = Vec::with_capacity(n_col);
        for tc in 0..n_col {
            let t = if tc == n_col - 1 && tl == n_lig - 1 {
                taille - o
            } else {
                if taille - o < 4 {
                    return inc("VP9 : taille de tuile hors de l'image");
                }
                let t = u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as usize;
                o += 4;
                t
            };
            if t > taille - o {
                return inc("VP9 : tuile plus longue que l'image");
            }
            if t == 0 {
                return inc("VP9 : tuile vide");
            }
            let mut r = Rac::new(&d[o..], t);
            if r.bit() {
                return inc("VP9 : bit de marquage d'une tuile");
            }
            racs.push(r);
            o += t;
        }
        for row in (lig0..lig1).step_by(8) {
            for (tc, c) in racs.iter_mut().enumerate() {
                let (col0, col1) = bornes(tc, e.log2_col, sb_cols);
                s.debut_tuile = col0;
                s.g_part = [0; 8];
                s.g_saut = [0; 8];
                s.g_mode = [DC; 16];
                s.g_nnz = [[0; 16]; 3];
                for col in (col0..col1).step_by(8) {
                    s.filtres[col >> 3].masque = [[[[0; 4]; 8]; 2]; 2];
                    if c.epuise() {
                        return inc("VP9 : données de tuile épuisées");
                    }
                    s.superbloc(c, row, col, 0);
                }
            }
            // Dernière ligne non filtrée, pour la rangée suivante.
            if row + 8 < rows {
                for k in 0..3 {
                    let y = ((row * 8) >> if k == 0 { 0 } else { ss_v }) + (64 >> if k == 0 { 0 } else { ss_v }) - 1;
                    let n = (8 * cols) >> if k == 0 { 0 } else { ss_h };
                    let pas = s.pas[k];
                    let (plan, dest) = (&s.plans[k], &mut s.pred_haut[k]);
                    dest[..n].copy_from_slice(&plan[y * pas..y * pas + n]);
                }
            }
            if e.niveau > 0 {
                for col in (0..cols).step_by(8) {
                    s.filtrer_superbloc(row, col);
                }
            }
        }
    }
    // Recadrage.
    let (l, h) = (e.l, e.h);
    let (lc, hc) = ((l + ss_h) >> ss_h, (h + ss_v) >> ss_v);
    let couper = |k: usize, l: usize, h: usize| -> Vec<u8> {
        let p = &s.plans[k];
        let mut v = Vec::with_capacity(l * h * if s.huit { 1 } else { 2 });
        for y in 0..h {
            for &x in &p[y * s.pas[k]..y * s.pas[k] + l] {
                if s.huit {
                    v.push(x as u8);
                } else {
                    v.extend_from_slice(&x.to_le_bytes());
                }
            }
        }
        v
    };
    Ok(Plans {
        largeur: l,
        hauteur: h,
        y: couper(0, l, h),
        cb: couper(1, lc, hc),
        cr: couper(2, lc, hc),
        a: Vec::new(),
        sous_h: 1 << ss_h,
        sous_v: 1 << ss_v,
        profondeur: e.bpp as u8,
        couleurs: Some(e.couleurs),
        sar: None,
        trame_seule: false,
    })
}

impl Etat<'_> {
    /// Partition d'un bloc (ffmpeg : `decode_sb`) ; `bl` : 0 pour 64×64 … 3 pour 8×8.
    fn superbloc(&mut self, c: &mut Rac, row: usize, col: usize, bl: usize) {
        let ctx = ((self.a_part[col] >> (3 - bl)) & 1) | (((self.g_part[row & 7] >> (3 - bl)) & 1) << 1);
        let p = &t::KF_PARTITION[bl][ctx as usize];
        let hbs = 4 >> bl;
        if bl == 3 {
            let bp = c.arbre(&ARBRE_PARTITION, p) as usize;
            self.bloc(c, row, col, bl, bp);
        } else if col + hbs < self.cols {
            if row + hbs < self.rows {
                match c.arbre(&ARBRE_PARTITION, p) as usize {
                    P_AUCUNE => self.bloc(c, row, col, bl, P_AUCUNE),
                    P_H => {
                        self.bloc(c, row, col, bl, P_H);
                        self.bloc(c, row + hbs, col, bl, P_H);
                    }
                    P_V => {
                        self.bloc(c, row, col, bl, P_V);
                        self.bloc(c, row, col + hbs, bl, P_V);
                    }
                    _ => {
                        self.superbloc(c, row, col, bl + 1);
                        self.superbloc(c, row, col + hbs, bl + 1);
                        self.superbloc(c, row + hbs, col, bl + 1);
                        self.superbloc(c, row + hbs, col + hbs, bl + 1);
                    }
                }
            } else if c.prob(p[1]) {
                self.superbloc(c, row, col, bl + 1);
                self.superbloc(c, row, col + hbs, bl + 1);
            } else {
                self.bloc(c, row, col, bl, P_H);
            }
        } else if row + hbs < self.rows {
            if c.prob(p[2]) {
                self.superbloc(c, row, col, bl + 1);
                self.superbloc(c, row + hbs, col, bl + 1);
            } else {
                self.bloc(c, row, col, bl, P_V);
            }
        } else {
            self.superbloc(c, row, col, bl + 1);
        }
    }

    /// Un bloc : modes, coefficients, reconstruction, masques du filtre
    /// (ffmpeg : `ff_vp9_decode_block`).
    fn bloc(&mut self, c: &mut Rac, row: usize, col: usize, bl: usize, bp: usize) {
        let bs = bl * 3 + bp;
        let (w4, h4) = (t::BWH[1][bs][0] as usize, t::BWH[1][bs][1] as usize);
        let mut b = self.modes(c, row, col, bs);
        let tx = b.tx;
        let reduire = (self.ss_h == 1 && w4 * 2 == 1 << tx) || (self.ss_v == 1 && h4 * 2 == 1 << tx);
        b.uvtx = tx - reduire as usize;
        if !b.saut {
            self.coefficients(c, &b, row, col);
        } else {
            // Contextes des coefficients remis à zéro sur toute la taille du bloc.
            let row7 = row & 7;
            self.a_nnz[0][col * 2..col * 2 + w4 * 2].fill(0);
            self.g_nnz[0][row7 * 2..row7 * 2 + h4 * 2].fill(0);
            for pl in 1..3 {
                let (a0, an) = if self.ss_h == 1 { (col, w4) } else { (col * 2, w4 * 2) };
                self.a_nnz[pl][a0..a0 + an].fill(0);
                let (g0, gn) = if self.ss_v == 1 { (row7, h4) } else { (row7 * 2, h4 * 2) };
                self.g_nnz[pl][g0..g0 + gn].fill(0);
            }
        }
        self.reconstruire(&b, row, col);
        // Niveau du filtre et bords à filtrer.
        let lvl = self.lflvl[b.seg];
        if self.e.niveau > 0 && lvl > 0 {
            let (x_fin, y_fin) = ((self.cols - col).min(w4), (self.rows - row).min(h4));
            let (row7, col7) = (row & 7, col & 7);
            let f = &mut self.filtres[col >> 3];
            for y in 0..h4 {
                f.niveau[(row7 + y) * 8 + col7..(row7 + y) * 8 + col7 + w4].fill(lvl);
            }
            masquer(&mut f.masque[0], 0, 0, row7, col7, x_fin, y_fin, 0, 0, b.tx);
            if self.ss_h == 1 || self.ss_v == 1 {
                let col_fin = if self.cols & 1 == 1 && col + w4 >= self.cols { self.cols & 7 } else { 0 };
                let row_fin = if self.rows & 1 == 1 && row + h4 >= self.rows { self.rows & 7 } else { 0 };
                masquer(&mut f.masque[1], self.ss_h, self.ss_v, row7, col7, x_fin, y_fin, col_fin, row_fin, b.uvtx);
            }
        }
    }

    /// Segment, saut, taille de transformée et modes intra (ffmpeg : `decode_mode`).
    fn modes(&mut self, c: &mut Rac, row: usize, col: usize, bs: usize) -> Bloc {
        let e = self.e;
        let row7 = row & 7;
        let max_tx = TX_MAX[bs];
        let (have_a, have_l) = (row > 0, col > self.debut_tuile);
        let seg = if e.seg_active && e.seg_carte { c.arbre(&ARBRE_SEGMENT, &e.seg_probs) as usize } else { 0 };
        let mut saut = e.seg_active && e.segments[seg].saut;
        if !saut {
            let ctx = (self.g_saut[row7] + self.a_saut[col]) as usize;
            saut = c.prob(self.p.saut[ctx]);
        }
        let tx = if self.p.mode_tx == TX_COMMUTABLE {
            let mt = max_tx as u8;
            let (a, g) = (if self.a_saut[col] != 0 { mt } else { self.a_tx[col] }, if self.g_saut[row7] != 0 { mt } else { self.g_tx[row7] });
            let ctx = match (have_a, have_l) {
                (true, true) => (a + g > mt) as usize,
                (true, false) => if self.a_saut[col] != 0 { 1 } else { (self.a_tx[col] * 2 > mt) as usize },
                (false, true) => if self.g_saut[row7] != 0 { 1 } else { (self.g_tx[row7] * 2 > mt) as usize },
                (false, false) => 1,
            };
            let p = &self.p;
            match max_tx {
                3 => {
                    let mut t = c.prob(p.tx32[ctx][0]) as usize;
                    if t > 0 {
                        t += c.prob(p.tx32[ctx][1]) as usize;
                        if t == 2 {
                            t += c.prob(p.tx32[ctx][2]) as usize;
                        }
                    }
                    t
                }
                2 => {
                    let mut t = c.prob(p.tx16[ctx][0]) as usize;
                    if t > 0 {
                        t += c.prob(p.tx16[ctx][1]) as usize;
                    }
                    t
                }
                1 => c.prob(p.tx8[ctx]) as usize,
                _ => 0,
            }
        } else {
            max_tx.min(self.p.mode_tx)
        };
        // Modes : probabilités selon les modes du dessus et de gauche.
        let (ai, gi) = (col * 2, row7 * 2);
        let mut m = [0u8; 4];
        let kf = |c: &mut Rac, a: u8, g: u8| c.arbre(&ARBRE_MODE, &t::KF_MODE_Y[a as usize][g as usize]);
        if bs > BS_8X8 {
            m[0] = kf(c, self.a_mode[ai], self.g_mode[gi]);
            self.a_mode[ai] = m[0];
            if bs != BS_8X4 {
                m[1] = kf(c, self.a_mode[ai + 1], m[0]);
            } else {
                m[1] = m[0];
            }
            self.g_mode[gi] = m[1];
            self.a_mode[ai + 1] = m[1];
            if bs != BS_4X8 {
                m[2] = kf(c, self.a_mode[ai], self.g_mode[gi + 1]);
                self.a_mode[ai] = m[2];
                if bs != BS_8X4 {
                    m[3] = kf(c, self.a_mode[ai + 1], m[2]);
                } else {
                    m[3] = m[2];
                }
                self.g_mode[gi + 1] = m[3];
                self.a_mode[ai + 1] = m[3];
            } else {
                m[2] = m[0];
                m[3] = m[1];
                self.g_mode[gi + 1] = m[1];
                self.a_mode[ai + 1] = m[1];
            }
        } else {
            m[0] = kf(c, self.a_mode[ai], self.g_mode[gi]);
            m = [m[0]; 4];
            let (wa, hg) = (t::BWH[0][bs][0] as usize, t::BWH[0][bs][1] as usize);
            self.a_mode[ai..ai + wa].fill(m[0]);
            self.g_mode[gi..gi + hg].fill(m[0]);
        }
        let uvmode = c.arbre(&ARBRE_MODE, &t::KF_MODE_UV[m[3] as usize]);
        // Contextes laissés aux blocs voisins.
        let (wa, hg) = (t::BWH[1][bs][0] as usize, t::BWH[1][bs][1] as usize);
        self.a_saut[col..col + wa].fill(saut as u8);
        self.a_tx[col..col + wa].fill(tx as u8);
        self.a_part[col..col + wa].fill(CTX_HAUT[bs]);
        self.g_saut[row7..row7 + hg].fill(saut as u8);
        self.g_tx[row7..row7 + hg].fill(tx as u8);
        self.g_part[row7..row7 + hg].fill(CTX_GAUCHE[bs]);
        Bloc { bs, seg, saut, tx, uvtx: 0, modes: m, uvmode }
    }

    /// Coefficients des trois plans (ffmpeg : `decode_coeffs`).
    fn coefficients(&mut self, c: &mut Rac, b: &Bloc, row: usize, col: usize) {
        let (w4, h4) = (t::BWH[1][b.bs][0] as usize * 2, t::BWH[1][b.bs][1] as usize * 2);
        let fin_x = (2 * (self.cols - col)).min(w4);
        let fin_y = (2 * (self.rows - row)).min(h4);
        let qmul = self.qmul[b.seg];
        let txi = if self.e.sans_perte { 4 } else { b.tx };
        for pl in 0..3 {
            let (tx, sh, sv) = if pl == 0 { (b.tx, 0, 0) } else { (b.uvtx, self.ss_h, self.ss_v) };
            let (w4, fin_x, h4, fin_y) = (w4 >> sh, fin_x >> sh, h4 >> sv, fin_y >> sv);
            let a0 = if pl == 0 { col * 2 } else { col << (1 - sh) };
            let g0 = if pl == 0 { (row & 7) * 2 } else { (row & 7) << (1 - sv) };
            let pas = 1 << tx;
            let probs = &self.p.coef[tx][(pl > 0) as usize];
            let bandes = &BANDES[tx];
            let mut a = std::mem::take(&mut self.a_nnz[pl]);
            let mut g = self.g_nnz[pl];
            let (la, lg) = (&mut a[a0..], &mut g[g0..]);
            // Contextes fusionnés : non nul si l'un des 4×4 couverts l'est.
            if pas > 1 {
                for n in (0..fin_y).step_by(pas) {
                    lg[n] = lg[n..n + pas].iter().any(|&v| v != 0) as u8;
                }
                for n in (0..fin_x).step_by(pas) {
                    la[n] = la[n..n + pas].iter().any(|&v| v != 0) as u8;
                }
            }
            let mut n = 0;
            for y in (0..fin_y).step_by(pas) {
                for x in (0..fin_x).step_by(pas) {
                    // Luminance : balayage selon le mode (sous-blocs 4×4 des
                    // blocs de moins de 8×8 : chacun le sien) ; chrominance :
                    // balayage par défaut, sans le cas sans perte (même balayage).
                    let (bal, vois) = if pl == 0 {
                        balayage(txi, t::TYPE_TX[b.modes[if b.bs > BS_8X8 { n } else { 0 }] as usize] as usize)
                    } else {
                        balayage(tx, 0)
                    };
                    let nnz = (la[x] + lg[y]) as usize;
                    let eob = jetons(c, &mut self.coef[pl][16 * n..16 * (n + pas * pas)], tx == 3, self.huit, self.e.bpp, probs, nnz, bal, vois, bandes, qmul[(pl > 0) as usize]);
                    let nz = (eob > 0) as u8;
                    la[x] = nz;
                    lg[y] = nz;
                    self.eob[pl][n] = eob as u16;
                    n += pas * pas;
                }
            }
            // Contextes recopiés sur les 4×4 couverts (dans l'image seulement
            // si le bloc la dépasse).
            if pas > 1 {
                for (v, fin, tout) in [(&mut *la, fin_x, fin_x == w4), (&mut *lg, fin_y, fin_y == h4)] {
                    for n in (0..fin).step_by(pas) {
                        let k = if tout { pas - 1 } else { (fin - n - 1).min(pas - 1) };
                        let x = v[n];
                        v[n + 1..n + 1 + k].fill(x);
                    }
                }
            }
            self.a_nnz[pl] = a;
            self.g_nnz[pl] = g;
        }
    }
}

/// Balayage et voisins d'une transformée (ffmpeg : `ff_vp9_scans`) ;
/// `tx` 4 : sans perte (4×4, balayage par défaut).
fn balayage(tx: usize, txtp: usize) -> (&'static [u16], &'static [[u16; 2]]) {
    match (tx, txtp) {
        (0, 1) => (&t::BAL_COL_4X4, &t::VOIS_COL_4X4),
        (0, 2) => (&t::BAL_ROW_4X4, &t::VOIS_ROW_4X4),
        (0, _) | (4, _) => (&t::BAL_DEFAULT_4X4, &t::VOIS_DEFAULT_4X4),
        (1, 1) => (&t::BAL_COL_8X8, &t::VOIS_COL_8X8),
        (1, 2) => (&t::BAL_ROW_8X8, &t::VOIS_ROW_8X8),
        (1, _) => (&t::BAL_DEFAULT_8X8, &t::VOIS_DEFAULT_8X8),
        (2, 1) => (&t::BAL_COL_16X16, &t::VOIS_COL_16X16),
        (2, 2) => (&t::BAL_ROW_16X16, &t::VOIS_ROW_16X16),
        (2, _) => (&t::BAL_DEFAULT_16X16, &t::VOIS_DEFAULT_16X16),
        _ => (&t::BAL_DEFAULT_32X32, &t::VOIS_DEFAULT_32X32),
    }
}

/// Jetons d'un bloc de transformée (ffmpeg : `decode_coeffs_b_generic`) ;
/// rend le nombre de positions lues.
#[allow(clippy::too_many_arguments)]
fn jetons(c: &mut Rac, coef: &mut [i32], t32: bool, huit: bool, bpp: u32, p: &[[[u8; 11]; 6]; 6], nnz: usize, bal: &[u16], vois: &[[u16; 2]], bandes: &[usize; 6], qmul: [i32; 2]) -> usize {
    let n_coef = bal.len();
    let (mut i, mut bande, mut reste) = (0usize, 0usize, bandes[0]);
    let mut nnz = nnz;
    let mut cache = [0u8; 1024];
    let avancer = |bande: &mut usize, reste: &mut usize| {
        *reste -= 1;
        if *reste == 0 {
            *bande += 1;
            *reste = if *bande < 6 { bandes[*bande] } else { 0 };
        }
    };
    let mut apres_zero = false;
    loop {
        let tp = &p[bande][nnz];
        if !apres_zero && !c.prob(tp[0]) {
            break;
        }
        apres_zero = false;
        let rc = bal[i] as usize;
        if !c.prob(tp[1]) {
            avancer(&mut bande, &mut reste);
            cache[rc] = 0;
            nnz = (1 + cache[vois[i][0] as usize] as usize + cache[vois[i][1] as usize] as usize) >> 1;
            i += 1;
            if i == n_coef {
                break;
            }
            apres_zero = true;
            continue;
        }
        let val: u32 = if !c.prob(tp[2]) {
            cache[rc] = 1;
            1
        } else if !c.prob(tp[3]) {
            if !c.prob(tp[4]) {
                cache[rc] = 2;
                2
            } else {
                cache[rc] = 3;
                3 + c.prob(tp[5]) as u32
            }
        } else if !c.prob(tp[6]) {
            cache[rc] = 4;
            if !c.prob(tp[7]) {
                5 + c.prob(159) as u32
            } else {
                let v = 7 + ((c.prob(165) as u32) << 1);
                v + c.prob(145) as u32
            }
        } else {
            cache[rc] = 5;
            let bits = |c: &mut Rac, probs: &[u8]| probs.iter().fold(0u32, |v, &q| (v << 1) | c.prob(q) as u32);
            if !c.prob(tp[8]) {
                if !c.prob(tp[9]) {
                    11 + bits(c, &[173, 148, 140])
                } else {
                    19 + bits(c, &[176, 155, 140, 135])
                }
            } else if !c.prob(tp[10]) {
                35 + bits(c, &[180, 157, 141, 134, 130])
            } else {
                let mut v = 0;
                if !huit {
                    if bpp == 12 {
                        v = bits(c, &[255, 255]);
                    }
                    v = (v << 2) | bits(c, &[255, 255]);
                }
                v = (v << 14) | bits(c, &[254, 254, 254, 252, 249, 243, 230, 196, 177, 153, 140, 133, 130, 129]);
                67 + v
            }
        };
        avancer(&mut bande, &mut reste);
        let signe = c.bit();
        let q = qmul[(i > 0) as usize] as u32;
        let v = (if signe { val.wrapping_neg() } else { val }).wrapping_mul(q) as i32;
        let v = if t32 { v / 2 } else { v };
        coef[rc] = if huit { v as i16 as i32 } else { v };
        nnz = (1 + cache[vois[i][0] as usize] as usize + cache[vois[i][1] as usize] as usize) >> 1;
        i += 1;
        if i >= n_coef {
            break;
        }
    }
    i
}

/// Bords nécessaires à chaque mode : gauche, dessus, coin, dessus à droite
/// (4×4), gauche de haut en bas (ffmpeg : `edges`).
const BORDS: [(bool, bool, bool, bool, bool); 15] = [
    (false, true, false, false, false), // V
    (true, false, false, false, false), // H
    (true, true, false, false, false),  // DC
    (false, true, false, true, false),  // D45
    (true, true, true, false, false),   // D135
    (true, true, true, false, false),   // D117
    (true, true, true, false, false),   // D153
    (false, true, false, true, false),  // D63
    (true, false, false, false, true),  // D207
    (true, true, true, false, false),   // TM
    (true, false, false, false, false), // DC à gauche
    (false, true, false, false, false), // DC au-dessus
    (false, false, false, false, false),
    (false, false, false, false, false),
    (false, false, false, false, false),
];

/// Mode de repli selon les bords présents : [mode][gauche][dessus].
const REPLI: [[[u8; 2]; 2]; 10] = [
    [[DC_127, V], [DC_127, V]],
    [[DC_129, DC_129], [H, H]],
    [[DC_128, DC_HAUT], [DC_GAUCHE, DC]],
    [[DC_127, D45], [DC_127, D45]],
    [[D135, D135], [D135, D135]],
    [[D117, D117], [D117, D117]],
    [[D153, D153], [D153, D153]],
    [[DC_127, D63], [DC_127, D63]],
    [[DC_129, DC_129], [D207, D207]],
    [[DC_129, V], [H, TM]],
];

impl Etat<'_> {
    /// Prédiction intra puis résidu, bloc de transformée par bloc de
    /// transformée (ffmpeg : `intra_recon`).
    fn reconstruire(&mut self, b: &Bloc, row: usize, col: usize) {
        let (w4, h4) = (t::BWH[1][b.bs][0] as usize * 2, t::BWH[1][b.bs][1] as usize * 2);
        let fin_x = (2 * (self.cols - col)).min(w4);
        let fin_y = (2 * (self.rows - row)).min(h4);
        for pl in 0..3 {
            let (tx, sh, sv) = if pl == 0 { (b.tx, 0, 0) } else { (b.uvtx, self.ss_h, self.ss_v) };
            let txa = if self.e.sans_perte { 4 } else { tx };
            let (w, fin_x, fin_y) = (w4 >> sh, fin_x >> sh, fin_y >> sv);
            let pas = 1 << tx;
            let (x0, y0) = ((col * 8) >> sh, (row * 8) >> sv);
            let mut n = 0;
            for y in (0..fin_y).step_by(pas) {
                for x in (0..fin_x).step_by(pas) {
                    let mode = if pl > 0 {
                        b.uvmode
                    } else {
                        b.modes[if b.bs > BS_8X8 && b.tx == 0 { y * 2 + x } else { 0 }]
                    };
                    let txtp = if pl == 0 { t::TYPE_TX[mode as usize] as usize } else { 0 };
                    let (px, py) = (x0 + 4 * x, y0 + 4 * y);
                    self.predire(pl, mode, px, py, tx, col, x, w, row, y, sh, sv);
                    let eob = if b.saut { 0 } else { self.eob[pl][n] as usize };
                    if eob > 0 {
                        let o = py * self.pas[pl] + px;
                        let (pas_pl, huit, max) = (self.pas[pl], self.huit, self.max);
                        let coef = &mut self.coef[pl][16 * n..16 * (n + pas * pas)];
                        transformer(&mut self.plans[pl][o..], pas_pl, coef, txa, txtp, eob, huit, max);
                    }
                    n += pas * pas;
                }
            }
        }
    }

    /// Bords d'un bloc de transformée puis prédiction (ffmpeg : `check_intra_mode`).
    #[allow(clippy::too_many_arguments)]
    fn predire(&mut self, pl: usize, mode: u8, px: usize, py: usize, tx: usize, col: usize, x: usize, w: usize, row: usize, y: usize, sh: usize, sv: usize) {
        let have_top = row > 0 || y > 0;
        let have_left = col > self.debut_tuile || x > 0;
        let have_right = x + 1 < w;
        let mode = REPLI[mode as usize][have_left as usize][have_top as usize];
        let (b_g, b_h, b_coin, b_hd, inverse) = BORDS[mode as usize];
        let n = 4 << tx;
        let base = 128i32 << (self.e.bpp - 8);
        let pas = self.pas[pl];
        // haut[0] : coin ; haut[1 + i] : ligne du dessus.
        let mut haut = [0i32; 1 + 64];
        let mut gauche = [0i32; 32];
        if b_h {
            let dispo = (((self.cols - col) << (1 - sh)) - x) * 4;
            if have_top {
                // Haut d'une rangée de superblocs : ligne mise de côté avant filtrage.
                let (src, i0): (&[u16], usize) = if row & 7 == 0 && y == 0 { (&self.pred_haut[pl], px) } else { (&self.plans[pl], (py - 1) * pas + px) };
                let k = n.min(dispo);
                for i in 0..k {
                    haut[1 + i] = src[i0 + i] as i32;
                }
                let der = haut[k];
                haut[1 + k..1 + n].fill(der);
                if b_coin && have_left {
                    haut[0] = src[i0 - 1] as i32;
                }
                if tx == 0 && b_hd {
                    if have_right && 8 <= dispo {
                        for i in 4..8 {
                            haut[1 + i] = src[i0 + i] as i32;
                        }
                    } else {
                        let a3 = haut[4];
                        haut[5..9].fill(a3);
                    }
                }
            } else {
                haut[1..1 + n].fill(base - 1);
                if tx == 0 && b_hd {
                    haut[5..9].fill(base - 1);
                }
            }
            if b_coin && !(have_left && have_top) {
                haut[0] = base + if have_top { 1 } else { -1 };
            }
        }
        if b_g {
            if have_left {
                let dispo = (((self.rows - row) << (1 - sv)) - y) * 4;
                let k = n.min(dispo);
                let p = &self.plans[pl];
                for i in 0..k {
                    let v = p[(py + i) * pas + px - 1] as i32;
                    if inverse {
                        gauche[i] = v;
                    } else {
                        gauche[n - 1 - i] = v;
                    }
                }
                if inverse {
                    let der = gauche[k - 1];
                    gauche[k..n].fill(der);
                } else {
                    let der = gauche[n - k];
                    gauche[..n - k].fill(der);
                }
            } else {
                gauche[..n].fill(base + 1);
            }
        }
        let mut out = [0i32; 1024];
        predire_bloc(&mut out, n, mode, &gauche, &haut, base, self.max);
        let p = &mut self.plans[pl];
        for j in 0..n {
            for i in 0..n {
                p[(py + j) * pas + px + i] = out[j * n + i] as u16;
            }
        }
    }
}

/// Prédiction intra d'un bloc n×n (ffmpeg : `vp9dsp_template.c`). `g` :
/// colonne de gauche, de bas en haut (`g[n − 1]` touche le coin), sauf pour
/// D207 (de haut en bas) ; `h[0]` : coin, `h[1 + i]` : ligne du dessus.
#[allow(clippy::needless_range_loop)] // indices du C de ffmpeg
fn predire_bloc(out: &mut [i32; 1024], n: usize, mode: u8, g: &[i32; 32], h: &[i32; 65], base: i32, max: i32) {
    let tp = |i: isize| h[(i + 1) as usize];
    let l = |i: usize| g[i];
    let mut dst = |x: usize, y: usize, v: i32| out[y * n + x] = v;
    let log2n = n.trailing_zeros();
    match mode {
        V => {
            for y in 0..n {
                for x in 0..n {
                    dst(x, y, tp(x as isize));
                }
            }
        }
        H => {
            for y in 0..n {
                for x in 0..n {
                    dst(x, y, l(n - 1 - y));
                }
            }
        }
        DC | DC_GAUCHE | DC_HAUT | DC_128 | DC_127 | DC_129 => {
            let somme_h: i32 = (0..n).map(|i| tp(i as isize)).sum();
            let somme_g: i32 = (0..n).map(l).sum();
            let v = match mode {
                DC => (somme_h + somme_g + n as i32) >> (log2n + 1),
                DC_GAUCHE => (somme_g + (n as i32 >> 1)) >> log2n,
                DC_HAUT => (somme_h + (n as i32 >> 1)) >> log2n,
                DC_128 => base,
                DC_127 => base - 1,
                _ => base + 1,
            };
            out[..n * n].fill(v);
        }
        TM => {
            let tl = tp(-1);
            for y in 0..n {
                let d = l(n - 1 - y) - tl;
                for x in 0..n {
                    dst(x, y, (tp(x as isize) + d).clamp(0, max));
                }
            }
        }
        _ if n == 4 => predire_4x4(out, mode, g, h),
        D45 => {
            let mut v = [0i32; 32];
            for i in 0..n - 2 {
                v[i] = (tp(i as isize) + tp(i as isize + 1) * 2 + tp(i as isize + 2) + 2) >> 2;
            }
            v[n - 2] = (tp(n as isize - 2) + tp(n as isize - 1) * 3 + 2) >> 2;
            for y in 0..n {
                for x in 0..n {
                    dst(x, y, if x + y < n - 1 { v[x + y] } else { tp(n as isize - 1) });
                }
            }
        }
        D135 => {
            let mut v = [0i32; 64];
            for i in 0..n - 2 {
                v[i] = (l(i) + l(i + 1) * 2 + l(i + 2) + 2) >> 2;
                v[n + 1 + i] = (tp(i as isize) + tp(i as isize + 1) * 2 + tp(i as isize + 2) + 2) >> 2;
            }
            v[n - 2] = (l(n - 2) + l(n - 1) * 2 + tp(-1) + 2) >> 2;
            v[n - 1] = (l(n - 1) + tp(-1) * 2 + tp(0) + 2) >> 2;
            v[n] = (tp(-1) + tp(0) * 2 + tp(1) + 2) >> 2;
            for y in 0..n {
                for x in 0..n {
                    dst(x, y, v[n - 1 - y + x]);
                }
            }
        }
        D117 => {
            let (mut ve, mut vo) = ([0i32; 48], [0i32; 48]);
            let m = n / 2;
            for i in 0..m - 2 {
                vo[i] = (l(i * 2 + 3) + l(i * 2 + 2) * 2 + l(i * 2 + 1) + 2) >> 2;
                ve[i] = (l(i * 2 + 4) + l(i * 2 + 3) * 2 + l(i * 2 + 2) + 2) >> 2;
            }
            vo[m - 2] = (l(n - 1) + l(n - 2) * 2 + l(n - 3) + 2) >> 2;
            ve[m - 2] = (tp(-1) + l(n - 1) * 2 + l(n - 2) + 2) >> 2;
            ve[m - 1] = (tp(-1) + tp(0) + 1) >> 1;
            vo[m - 1] = (l(n - 1) + tp(-1) * 2 + tp(0) + 2) >> 2;
            for i in 0..n - 1 {
                let i2 = i as isize;
                ve[m + i] = (tp(i2) + tp(i2 + 1) + 1) >> 1;
                vo[m + i] = (tp(i2 - 1) + tp(i2) * 2 + tp(i2 + 1) + 2) >> 2;
            }
            for j in 0..m {
                for x in 0..n {
                    dst(x, 2 * j, ve[m - 1 - j + x]);
                    dst(x, 2 * j + 1, vo[m - 1 - j + x]);
                }
            }
        }
        D153 => {
            let mut v = [0i32; 96];
            for i in 0..n - 2 {
                v[i * 2] = (l(i + 1) + l(i) + 1) >> 1;
                v[i * 2 + 1] = (l(i + 2) + l(i + 1) * 2 + l(i) + 2) >> 2;
                let i2 = i as isize;
                v[n * 2 + i] = (tp(i2 - 1) + tp(i2) * 2 + tp(i2 + 1) + 2) >> 2;
            }
            v[n * 2 - 2] = (tp(-1) + l(n - 1) + 1) >> 1;
            v[n * 2 - 4] = (l(n - 1) + l(n - 2) + 1) >> 1;
            v[n * 2 - 1] = (tp(0) + tp(-1) * 2 + l(n - 1) + 2) >> 2;
            v[n * 2 - 3] = (tp(-1) + l(n - 1) * 2 + l(n - 2) + 2) >> 2;
            for y in 0..n {
                for x in 0..n {
                    dst(x, y, v[n * 2 - 2 - y * 2 + x]);
                }
            }
        }
        D63 => {
            let (mut ve, mut vo) = ([0i32; 32], [0i32; 32]);
            for i in 0..n - 2 {
                let i2 = i as isize;
                ve[i] = (tp(i2) + tp(i2 + 1) + 1) >> 1;
                vo[i] = (tp(i2) + tp(i2 + 1) * 2 + tp(i2 + 2) + 2) >> 2;
            }
            let nn = n as isize;
            ve[n - 2] = (tp(nn - 2) + tp(nn - 1) + 1) >> 1;
            vo[n - 2] = (tp(nn - 2) + tp(nn - 1) * 3 + 2) >> 2;
            let fin = tp(nn - 1);
            for j in 0..n / 2 {
                for x in 0..n {
                    let k = j + x;
                    dst(x, 2 * j, if x < n - j - 1 { ve[k] } else { fin });
                    dst(x, 2 * j + 1, if x < n - j - 1 { vo[k] } else { fin });
                }
            }
        }
        _ => {
            // D207, colonne de gauche de haut en bas.
            let mut v = [0i32; 64];
            for i in 0..n - 2 {
                v[i * 2] = (l(i) + l(i + 1) + 1) >> 1;
                v[i * 2 + 1] = (l(i) + l(i + 1) * 2 + l(i + 2) + 2) >> 2;
            }
            v[n * 2 - 4] = (l(n - 2) + l(n - 1) + 1) >> 1;
            v[n * 2 - 3] = (l(n - 2) + l(n - 1) * 3 + 2) >> 2;
            for y in 0..n {
                for x in 0..n {
                    let k = y * 2 + x;
                    dst(x, y, if k < n * 2 - 2 { v[k] } else { l(n - 1) });
                }
            }
        }
    }
}

/// Modes directionnels 4×4, écrits à part dans ffmpeg (D45 et D63 y lisent
/// la ligne du dessus à droite).
#[allow(clippy::needless_range_loop)] // indices du C de ffmpeg
fn predire_4x4(out: &mut [i32; 1024], mode: u8, g: &[i32; 32], h: &[i32; 65]) {
    let a = |i: usize| h[1 + i];
    let tl = h[0];
    let mut d = [[0i32; 4]; 4]; // d[x][y]
    let f3 = |p: i32, q: i32, r: i32| (p + q * 2 + r + 2) >> 2;
    let f2 = |p: i32, q: i32| (p + q + 1) >> 1;
    match mode {
        D45 => {
            for x in 0..4 {
                for y in 0..4 {
                    let k = x + y;
                    d[x][y] = if k < 6 { f3(a(k), a(k + 1), a(k + 2)) } else { a(7) };
                }
            }
        }
        D135 => {
            let (l0, l1, l2, l3) = (g[3], g[2], g[1], g[0]);
            d[0][3] = f3(l1, l2, l3);
            let v = f3(l0, l1, l2);
            d[0][2] = v;
            d[1][3] = v;
            let v = f3(tl, l0, l1);
            d[0][1] = v;
            d[1][2] = v;
            d[2][3] = v;
            let v = f3(l0, tl, a(0));
            for k in 0..4 {
                d[k][k] = v;
            }
            let v = f3(tl, a(0), a(1));
            d[1][0] = v;
            d[2][1] = v;
            d[3][2] = v;
            let v = f3(a(0), a(1), a(2));
            d[2][0] = v;
            d[3][1] = v;
            d[3][0] = f3(a(1), a(2), a(3));
        }
        D117 => {
            let (l0, l1, l2) = (g[3], g[2], g[1]);
            d[0][3] = f3(l0, l1, l2);
            d[0][2] = f3(tl, l0, l1);
            let v = f2(tl, a(0));
            d[0][0] = v;
            d[1][2] = v;
            let v = f3(l0, tl, a(0));
            d[0][1] = v;
            d[1][3] = v;
            let v = f2(a(0), a(1));
            d[1][0] = v;
            d[2][2] = v;
            let v = f3(tl, a(0), a(1));
            d[1][1] = v;
            d[2][3] = v;
            let v = f2(a(1), a(2));
            d[2][0] = v;
            d[3][2] = v;
            let v = f3(a(0), a(1), a(2));
            d[2][1] = v;
            d[3][3] = v;
            d[3][0] = f2(a(2), a(3));
            d[3][1] = f3(a(1), a(2), a(3));
        }
        D153 => {
            let (l0, l1, l2, l3) = (g[3], g[2], g[1], g[0]);
            d[2][0] = f3(tl, a(0), a(1));
            d[3][0] = f3(a(0), a(1), a(2));
            let v = f2(tl, l0);
            d[0][0] = v;
            d[2][1] = v;
            let v = f3(a(0), tl, l0);
            d[1][0] = v;
            d[3][1] = v;
            let v = f2(l0, l1);
            d[0][1] = v;
            d[2][2] = v;
            let v = f3(tl, l0, l1);
            d[1][1] = v;
            d[3][2] = v;
            let v = f2(l1, l2);
            d[0][2] = v;
            d[2][3] = v;
            let v = f3(l0, l1, l2);
            d[1][2] = v;
            d[3][3] = v;
            d[0][3] = f2(l2, l3);
            d[1][3] = f3(l1, l2, l3);
        }
        D63 => {
            d[0][0] = f2(a(0), a(1));
            d[0][1] = f3(a(0), a(1), a(2));
            let v = f2(a(1), a(2));
            d[1][0] = v;
            d[0][2] = v;
            let v = f3(a(1), a(2), a(3));
            d[1][1] = v;
            d[0][3] = v;
            let v = f2(a(2), a(3));
            d[2][0] = v;
            d[1][2] = v;
            let v = f3(a(2), a(3), a(4));
            d[2][1] = v;
            d[1][3] = v;
            let v = f2(a(3), a(4));
            d[3][0] = v;
            d[2][2] = v;
            let v = f3(a(3), a(4), a(5));
            d[3][1] = v;
            d[2][3] = v;
            d[3][2] = f2(a(4), a(5));
            d[3][3] = f3(a(4), a(5), a(6));
        }
        _ => {
            // D207 : colonne de gauche de haut en bas.
            let (l0, l1, l2, l3) = (g[0], g[1], g[2], g[3]);
            d[0][0] = f2(l0, l1);
            d[1][0] = f3(l0, l1, l2);
            let v = f2(l1, l2);
            d[0][1] = v;
            d[2][0] = v;
            let v = f3(l1, l2, l3);
            d[1][1] = v;
            d[3][0] = v;
            let v = f2(l2, l3);
            d[0][2] = v;
            d[2][1] = v;
            let v = (l2 + l3 * 3 + 2) >> 2;
            d[1][2] = v;
            d[3][1] = v;
            for (x, y) in [(0, 3), (1, 3), (2, 2), (2, 3), (3, 2), (3, 3)] {
                d[x][y] = l3;
            }
        }
    }
    for y in 0..4 {
        for x in 0..4 {
            out[y * 4 + x] = d[x][y];
        }
    }
}

// Transformées inverses (ffmpeg : `vp9dsp_template.c`). Calculs sur i64 :
// `w` ramène à l'entier du C avant chaque décalage (32 bits en 8 bits ; en
// 10 et 12 bits, le C calcule sur 64 bits), `s` au type des coefficients
// rangés (16 bits en 8 bits, 32 au-delà).
#[derive(Clone, Copy)]
struct Tr {
    huit: bool,
}

impl Tr {
    fn w(self, x: i64) -> i64 {
        if self.huit {
            x as i32 as i64
        } else {
            x
        }
    }

    /// (x + 2^13) >> 14 dans l'entier du C.
    fn r(self, x: i64) -> i64 {
        self.w(x.wrapping_add(1 << 13)) >> 14
    }

    fn s(self, x: i64) -> i64 {
        if self.huit {
            x as i16 as i64
        } else {
            x as i32 as i64
        }
    }

    fn idct4(self, i: &[i64], o: &mut [i64]) {
        let t0 = self.r((i[0] + i[2]) * 11585);
        let t1 = self.r((i[0] - i[2]) * 11585);
        let t2 = self.r(i[1] * 6270 - i[3] * 15137);
        let t3 = self.r(i[1] * 15137 + i[3] * 6270);
        o[0] = self.s(t0 + t3);
        o[1] = self.s(t1 + t2);
        o[2] = self.s(t1 - t2);
        o[3] = self.s(t0 - t3);
    }

    fn iadst4(self, i: &[i64], o: &mut [i64]) {
        let t0 = 5283 * i[0] + 15212 * i[2] + 9929 * i[3];
        let t1 = 9929 * i[0] - 5283 * i[2] - 15212 * i[3];
        let t2 = 13377 * (i[0] - i[2] + i[3]);
        let t3 = 13377 * i[1];
        o[0] = self.s(self.r(t0 + t3));
        o[1] = self.s(self.r(t1 + t3));
        o[2] = self.s(self.r(t2));
        o[3] = self.s(self.r(t0 + t1 - t3));
    }

    fn idct8(self, i: &[i64], o: &mut [i64]) {
        let t0a = self.r((i[0] + i[4]) * 11585);
        let t1a = self.r((i[0] - i[4]) * 11585);
        let t2a = self.r(i[2] * 6270 - i[6] * 15137);
        let t3a = self.r(i[2] * 15137 + i[6] * 6270);
        let t4a = self.r(i[1] * 3196 - i[7] * 16069);
        let t5a = self.r(i[5] * 13623 - i[3] * 9102);
        let t6a = self.r(i[5] * 9102 + i[3] * 13623);
        let t7a = self.r(i[1] * 16069 + i[7] * 3196);
        let t0 = t0a + t3a;
        let t1 = t1a + t2a;
        let t2 = t1a - t2a;
        let t3 = t0a - t3a;
        let t4 = t4a + t5a;
        let t5a = t4a - t5a;
        let t7 = t7a + t6a;
        let t6a = t7a - t6a;
        let t5 = self.r((t6a - t5a) * 11585);
        let t6 = self.r((t6a + t5a) * 11585);
        o[0] = self.s(t0 + t7);
        o[1] = self.s(t1 + t6);
        o[2] = self.s(t2 + t5);
        o[3] = self.s(t3 + t4);
        o[4] = self.s(t3 - t4);
        o[5] = self.s(t2 - t5);
        o[6] = self.s(t1 - t6);
        o[7] = self.s(t0 - t7);
    }

    fn iadst8(self, i: &[i64], o: &mut [i64]) {
        let t0a = 16305 * i[7] + 1606 * i[0];
        let t1a = 1606 * i[7] - 16305 * i[0];
        let t2a = 14449 * i[5] + 7723 * i[2];
        let t3a = 7723 * i[5] - 14449 * i[2];
        let t4a = 10394 * i[3] + 12665 * i[4];
        let t5a = 12665 * i[3] - 10394 * i[4];
        let t6a = 4756 * i[1] + 15679 * i[6];
        let t7a = 15679 * i[1] - 4756 * i[6];
        let t0 = self.r(t0a + t4a);
        let t1 = self.r(t1a + t5a);
        let t2 = self.r(t2a + t6a);
        let t3 = self.r(t3a + t7a);
        let t4 = self.r(t0a - t4a);
        let t5 = self.r(t1a - t5a);
        let t6 = self.r(t2a - t6a);
        let t7 = self.r(t3a - t7a);
        let t4a = 15137 * t4 + 6270 * t5;
        let t5a = 6270 * t4 - 15137 * t5;
        let t6a = 15137 * t7 - 6270 * t6;
        let t7a = 6270 * t7 + 15137 * t6;
        o[0] = self.s(t0 + t2);
        o[7] = self.s(-(t1 + t3));
        let t2 = t0 - t2;
        let t3 = t1 - t3;
        o[1] = self.s(-self.r(t4a + t6a));
        o[6] = self.s(self.r(t5a + t7a));
        let t6 = self.r(t4a - t6a);
        let t7 = self.r(t5a - t7a);
        o[3] = self.s(-self.r((t2 + t3) * 11585));
        o[4] = self.s(self.r((t2 - t3) * 11585));
        o[2] = self.s(self.r((t6 + t7) * 11585));
        o[5] = self.s(-self.r((t6 - t7) * 11585));
    }

    fn idct16(self, i: &[i64], o: &mut [i64]) {
        let t0a = self.r((i[0] + i[8]) * 11585);
        let t1a = self.r((i[0] - i[8]) * 11585);
        let t2a = self.r(i[4] * 6270 - i[12] * 15137);
        let t3a = self.r(i[4] * 15137 + i[12] * 6270);
        let t4a = self.r(i[2] * 3196 - i[14] * 16069);
        let t7a = self.r(i[2] * 16069 + i[14] * 3196);
        let t5a = self.r(i[10] * 13623 - i[6] * 9102);
        let t6a = self.r(i[10] * 9102 + i[6] * 13623);
        let t8a = self.r(i[1] * 1606 - i[15] * 16305);
        let t15a = self.r(i[1] * 16305 + i[15] * 1606);
        let t9a = self.r(i[9] * 12665 - i[7] * 10394);
        let t14a = self.r(i[9] * 10394 + i[7] * 12665);
        let t10a = self.r(i[5] * 7723 - i[11] * 14449);
        let t13a = self.r(i[5] * 14449 + i[11] * 7723);
        let t11a = self.r(i[13] * 15679 - i[3] * 4756);
        let t12a = self.r(i[13] * 4756 + i[3] * 15679);

        let t0 = t0a + t3a;
        let t1 = t1a + t2a;
        let t2 = t1a - t2a;
        let t3 = t0a - t3a;
        let t4 = t4a + t5a;
        let t5 = t4a - t5a;
        let t6 = t7a - t6a;
        let t7 = t7a + t6a;
        let t8 = t8a + t9a;
        let t9 = t8a - t9a;
        let t10 = t11a - t10a;
        let t11 = t11a + t10a;
        let t12 = t12a + t13a;
        let t13 = t12a - t13a;
        let t14 = t15a - t14a;
        let t15 = t15a + t14a;

        let t5a = self.r((t6 - t5) * 11585);
        let t6a = self.r((t6 + t5) * 11585);
        let t9a = self.r(t14 * 6270 - t9 * 15137);
        let t14a = self.r(t14 * 15137 + t9 * 6270);
        let t10a = self.r(-(t13 * 15137 + t10 * 6270));
        let t13a = self.r(t13 * 6270 - t10 * 15137);

        let t0a = t0 + t7;
        let t1a = t1 + t6a;
        let t2a = t2 + t5a;
        let t3a = t3 + t4;
        let t4 = t3 - t4;
        let t5 = t2 - t5a;
        let t6 = t1 - t6a;
        let t7 = t0 - t7;
        let t8a = t8 + t11;
        let t9 = t9a + t10a;
        let t10 = t9a - t10a;
        let t11a = t8 - t11;
        let t12a = t15 - t12;
        let t13 = t14a - t13a;
        let t14 = t14a + t13a;
        let t15a = t15 + t12;

        let t10a = self.r((t13 - t10) * 11585);
        let t13a = self.r((t13 + t10) * 11585);
        let t11 = self.r((t12a - t11a) * 11585);
        let t12 = self.r((t12a + t11a) * 11585);

        let v = [
            t0a + t15a, t1a + t14, t2a + t13a, t3a + t12, t4 + t11, t5 + t10a, t6 + t9, t7 + t8a,
            t7 - t8a, t6 - t9, t5 - t10a, t4 - t11, t3a - t12, t2a - t13a, t1a - t14, t0a - t15a,
        ];
        for (o, v) in o.iter_mut().zip(v) {
            *o = self.s(v);
        }
    }

    fn iadst16(self, i: &[i64], o: &mut [i64]) {
        let t0 = i[15] * 16364 + i[0] * 804;
        let t1 = i[15] * 804 - i[0] * 16364;
        let t2 = i[13] * 15893 + i[2] * 3981;
        let t3 = i[13] * 3981 - i[2] * 15893;
        let t4 = i[11] * 14811 + i[4] * 7005;
        let t5 = i[11] * 7005 - i[4] * 14811;
        let t6 = i[9] * 13160 + i[6] * 9760;
        let t7 = i[9] * 9760 - i[6] * 13160;
        let t8 = i[7] * 11003 + i[8] * 12140;
        let t9 = i[7] * 12140 - i[8] * 11003;
        let t10 = i[5] * 8423 + i[10] * 14053;
        let t11 = i[5] * 14053 - i[10] * 8423;
        let t12 = i[3] * 5520 + i[12] * 15426;
        let t13 = i[3] * 15426 - i[12] * 5520;
        let t14 = i[1] * 2404 + i[14] * 16207;
        let t15 = i[1] * 16207 - i[14] * 2404;

        let t0a = self.r(t0 + t8);
        let t1a = self.r(t1 + t9);
        let t2a = self.r(t2 + t10);
        let t3a = self.r(t3 + t11);
        let t4a = self.r(t4 + t12);
        let t5a = self.r(t5 + t13);
        let t6a = self.r(t6 + t14);
        let t7a = self.r(t7 + t15);
        let t8a = self.r(t0 - t8);
        let t9a = self.r(t1 - t9);
        let t10a = self.r(t2 - t10);
        let t11a = self.r(t3 - t11);
        let t12a = self.r(t4 - t12);
        let t13a = self.r(t5 - t13);
        let t14a = self.r(t6 - t14);
        let t15a = self.r(t7 - t15);

        let t8 = t8a * 16069 + t9a * 3196;
        let t9 = t8a * 3196 - t9a * 16069;
        let t10 = t10a * 9102 + t11a * 13623;
        let t11 = t10a * 13623 - t11a * 9102;
        let t12 = t13a * 16069 - t12a * 3196;
        let t13 = t13a * 3196 + t12a * 16069;
        let t14 = t15a * 9102 - t14a * 13623;
        let t15 = t15a * 13623 + t14a * 9102;

        let t0 = t0a + t4a;
        let t1 = t1a + t5a;
        let t2 = t2a + t6a;
        let t3 = t3a + t7a;
        let t4 = t0a - t4a;
        let t5 = t1a - t5a;
        let t6 = t2a - t6a;
        let t7 = t3a - t7a;
        let t8a = self.r(t8 + t12);
        let t9a = self.r(t9 + t13);
        let t10a = self.r(t10 + t14);
        let t11a = self.r(t11 + t15);
        let t12a = self.r(t8 - t12);
        let t13a = self.r(t9 - t13);
        let t14a = self.r(t10 - t14);
        let t15a = self.r(t11 - t15);

        let t4a = t4 * 15137 + t5 * 6270;
        let t5a = t4 * 6270 - t5 * 15137;
        let t6a = t7 * 15137 - t6 * 6270;
        let t7a = t7 * 6270 + t6 * 15137;
        let t12 = t12a * 15137 + t13a * 6270;
        let t13 = t12a * 6270 - t13a * 15137;
        let t14 = t15a * 15137 - t14a * 6270;
        let t15 = t15a * 6270 + t14a * 15137;

        o[0] = self.s(t0 + t2);
        o[15] = self.s(-(t1 + t3));
        let t2a = t0 - t2;
        let t3a = t1 - t3;
        o[3] = self.s(-self.r(t4a + t6a));
        o[12] = self.s(self.r(t5a + t7a));
        let t6 = self.r(t4a - t6a);
        let t7 = self.r(t5a - t7a);
        o[1] = self.s(-(t8a + t10a));
        o[14] = self.s(t9a + t11a);
        let t10 = t8a - t10a;
        let t11 = t9a - t11a;
        o[2] = self.s(self.r(t12 + t14));
        o[13] = self.s(-self.r(t13 + t15));
        let t14a = self.r(t12 - t14);
        let t15a = self.r(t13 - t15);

        o[7] = self.s(self.r(-(t2a + t3a) * 11585));
        o[8] = self.s(self.r((t2a - t3a) * 11585));
        o[4] = self.s(self.r((t7 + t6) * 11585));
        o[11] = self.s(self.r((t7 - t6) * 11585));
        o[6] = self.s(self.r((t11 + t10) * 11585));
        o[9] = self.s(self.r((t11 - t10) * 11585));
        o[5] = self.s(self.r(-(t14a + t15a) * 11585));
        o[10] = self.s(self.r((t14a - t15a) * 11585));
    }

    fn idct32(self, i: &[i64], o: &mut [i64]) {
        let r = |x: i64| self.r(x);
        let t0a = r((i[0] + i[16]) * 11585);
        let t1a = r((i[0] - i[16]) * 11585);
        let t2a = r(i[8] * 6270 - i[24] * 15137);
        let t3a = r(i[8] * 15137 + i[24] * 6270);
        let t4a = r(i[4] * 3196 - i[28] * 16069);
        let t7a = r(i[4] * 16069 + i[28] * 3196);
        let t5a = r(i[20] * 13623 - i[12] * 9102);
        let t6a = r(i[20] * 9102 + i[12] * 13623);
        let t8a = r(i[2] * 1606 - i[30] * 16305);
        let t15a = r(i[2] * 16305 + i[30] * 1606);
        let t9a = r(i[18] * 12665 - i[14] * 10394);
        let t14a = r(i[18] * 10394 + i[14] * 12665);
        let t10a = r(i[10] * 7723 - i[22] * 14449);
        let t13a = r(i[10] * 14449 + i[22] * 7723);
        let t11a = r(i[26] * 15679 - i[6] * 4756);
        let t12a = r(i[26] * 4756 + i[6] * 15679);
        let t16a = r(i[1] * 804 - i[31] * 16364);
        let t31a = r(i[1] * 16364 + i[31] * 804);
        let t17a = r(i[17] * 12140 - i[15] * 11003);
        let t30a = r(i[17] * 11003 + i[15] * 12140);
        let t18a = r(i[9] * 7005 - i[23] * 14811);
        let t29a = r(i[9] * 14811 + i[23] * 7005);
        let t19a = r(i[25] * 15426 - i[7] * 5520);
        let t28a = r(i[25] * 5520 + i[7] * 15426);
        let t20a = r(i[5] * 3981 - i[27] * 15893);
        let t27a = r(i[5] * 15893 + i[27] * 3981);
        let t21a = r(i[21] * 14053 - i[11] * 8423);
        let t26a = r(i[21] * 8423 + i[11] * 14053);
        let t22a = r(i[13] * 9760 - i[19] * 13160);
        let t25a = r(i[13] * 13160 + i[19] * 9760);
        let t23a = r(i[29] * 16207 - i[3] * 2404);
        let t24a = r(i[29] * 2404 + i[3] * 16207);

        let t0 = t0a + t3a;
        let t1 = t1a + t2a;
        let t2 = t1a - t2a;
        let t3 = t0a - t3a;
        let t4 = t4a + t5a;
        let t5 = t4a - t5a;
        let t6 = t7a - t6a;
        let t7 = t7a + t6a;
        let t8 = t8a + t9a;
        let t9 = t8a - t9a;
        let t10 = t11a - t10a;
        let t11 = t11a + t10a;
        let t12 = t12a + t13a;
        let t13 = t12a - t13a;
        let t14 = t15a - t14a;
        let t15 = t15a + t14a;
        let t16 = t16a + t17a;
        let t17 = t16a - t17a;
        let t18 = t19a - t18a;
        let t19 = t19a + t18a;
        let t20 = t20a + t21a;
        let t21 = t20a - t21a;
        let t22 = t23a - t22a;
        let t23 = t23a + t22a;
        let t24 = t24a + t25a;
        let t25 = t24a - t25a;
        let t26 = t27a - t26a;
        let t27 = t27a + t26a;
        let t28 = t28a + t29a;
        let t29 = t28a - t29a;
        let t30 = t31a - t30a;
        let t31 = t31a + t30a;

        let t5a = r((t6 - t5) * 11585);
        let t6a = r((t6 + t5) * 11585);
        let t9a = r(t14 * 6270 - t9 * 15137);
        let t14a = r(t14 * 15137 + t9 * 6270);
        let t10a = r(-(t13 * 15137 + t10 * 6270));
        let t13a = r(t13 * 6270 - t10 * 15137);
        let t17a = r(t30 * 3196 - t17 * 16069);
        let t30a = r(t30 * 16069 + t17 * 3196);
        let t18a = r(-(t29 * 16069 + t18 * 3196));
        let t29a = r(t29 * 3196 - t18 * 16069);
        let t21a = r(t26 * 13623 - t21 * 9102);
        let t26a = r(t26 * 9102 + t21 * 13623);
        let t22a = r(-(t25 * 9102 + t22 * 13623));
        let t25a = r(t25 * 13623 - t22 * 9102);

        let t0a = t0 + t7;
        let t1a = t1 + t6a;
        let t2a = t2 + t5a;
        let t3a = t3 + t4;
        let t4a = t3 - t4;
        let t5 = t2 - t5a;
        let t6 = t1 - t6a;
        let t7a = t0 - t7;
        let t8a = t8 + t11;
        let t9 = t9a + t10a;
        let t10 = t9a - t10a;
        let t11a = t8 - t11;
        let t12a = t15 - t12;
        let t13 = t14a - t13a;
        let t14 = t14a + t13a;
        let t15a = t15 + t12;
        let t16a = t16 + t19;
        let t17 = t17a + t18a;
        let t18 = t17a - t18a;
        let t19a = t16 - t19;
        let t20a = t23 - t20;
        let t21 = t22a - t21a;
        let t22 = t22a + t21a;
        let t23a = t23 + t20;
        let t24a = t24 + t27;
        let t25 = t25a + t26a;
        let t26 = t25a - t26a;
        let t27a = t24 - t27;
        let t28a = t31 - t28;
        let t29 = t30a - t29a;
        let t30 = t30a + t29a;
        let t31a = t31 + t28;

        let t10a = r((t13 - t10) * 11585);
        let t13a = r((t13 + t10) * 11585);
        let t11 = r((t12a - t11a) * 11585);
        let t12 = r((t12a + t11a) * 11585);
        let t18a = r(t29 * 6270 - t18 * 15137);
        let t29a = r(t29 * 15137 + t18 * 6270);
        let t19 = r(t28a * 6270 - t19a * 15137);
        let t28 = r(t28a * 15137 + t19a * 6270);
        let t20 = r(-(t27a * 15137 + t20a * 6270));
        let t27 = r(t27a * 6270 - t20a * 15137);
        let t21a = r(-(t26 * 15137 + t21 * 6270));
        let t26a = r(t26 * 6270 - t21 * 15137);

        let t0 = t0a + t15a;
        let t1 = t1a + t14;
        let t2 = t2a + t13a;
        let t3 = t3a + t12;
        let t4 = t4a + t11;
        let t5a = t5 + t10a;
        let t6a = t6 + t9;
        let t7 = t7a + t8a;
        let t8 = t7a - t8a;
        let t9a = t6 - t9;
        let t10 = t5 - t10a;
        let t11a = t4a - t11;
        let t12a = t3a - t12;
        let t13 = t2a - t13a;
        let t14a = t1a - t14;
        let t15 = t0a - t15a;
        let t16 = t16a + t23a;
        let t17a = t17 + t22;
        let t18 = t18a + t21a;
        let t19a = t19 + t20;
        let t20a = t19 - t20;
        let t21 = t18a - t21a;
        let t22a = t17 - t22;
        let t23 = t16a - t23a;
        let t24 = t31a - t24a;
        let t25a = t30 - t25;
        let t26 = t29a - t26a;
        let t27a = t28 - t27;
        let t28a = t28 + t27;
        let t29 = t29a + t26a;
        let t30a = t30 + t25;
        let t31 = t31a + t24a;

        let t20 = r((t27a - t20a) * 11585);
        let t27 = r((t27a + t20a) * 11585);
        let t21a = r((t26 - t21) * 11585);
        let t26a = r((t26 + t21) * 11585);
        let t22 = r((t25a - t22a) * 11585);
        let t25 = r((t25a + t22a) * 11585);
        let t23a = r((t24 - t23) * 11585);
        let t24a = r((t24 + t23) * 11585);

        let v = [
            t0 + t31, t1 + t30a, t2 + t29, t3 + t28a, t4 + t27, t5a + t26a, t6a + t25, t7 + t24a,
            t8 + t23a, t9a + t22, t10 + t21a, t11a + t20, t12a + t19a, t13 + t18, t14a + t17a, t15 + t16,
            t15 - t16, t14a - t17a, t13 - t18, t12a - t19a, t11a - t20, t10 - t21a, t9a - t22, t8 - t23a,
            t7 - t24a, t6a - t25, t5a - t26a, t4 - t27, t3 - t28a, t2 - t29, t1 - t30a, t0 - t31,
        ];
        for (o, v) in o.iter_mut().zip(v) {
            *o = self.s(v);
        }
    }

    /// Walsh-Hadamard (sans perte) : entiers 32 bits du C, quelle que soit la profondeur.
    fn iwht4(self, i: &[i64], o: &mut [i64], passe: usize) {
        let e = |k: usize| if passe == 0 { (i[k] >> 2) as i32 } else { i[k] as i32 };
        let (mut t0, mut t1, mut t2, mut t3) = (e(0), e(3), e(1), e(2));
        t0 = t0.wrapping_add(t2);
        t3 = t3.wrapping_sub(t1);
        let t4 = t0.wrapping_sub(t3) >> 1;
        t1 = t4.wrapping_sub(t1);
        t2 = t4.wrapping_sub(t2);
        t0 = t0.wrapping_sub(t1);
        t3 = t3.wrapping_add(t2);
        for (k, v) in [t0, t1, t2, t3].into_iter().enumerate() {
            o[k] = self.s(v as i64);
        }
    }
}

/// Transformée inverse d'un bloc ajoutée à la prédiction (ffmpeg :
/// `itxfm_add`), coefficients remis à zéro. `txa` : 0 à 3 (4×4 à 32×32),
/// 4 : Walsh-Hadamard ; `txtp` : DCT_DCT, DCT_ADST, ADST_DCT, ADST_ADST.
#[allow(clippy::too_many_arguments)]
fn transformer(dst: &mut [u16], pas: usize, coef: &mut [i32], txa: usize, txtp: usize, eob: usize, huit: bool, max: i32) {
    let tr = Tr { huit };
    let sz = if txa == 4 { 4 } else { 4 << txa };
    let bits = [4u32, 5, 6, 6, 0][txa];
    let ajouter = |dst: &mut [u16], x: usize, y: usize, v: i64| {
        let v = if bits > 0 { (v.wrapping_add(1 << (bits - 1)) as i32) >> bits } else { v as i32 };
        let p = &mut dst[y * pas + x];
        *p = (*p as i32).saturating_add(v).clamp(0, max) as u16;
    };
    // Terme continu seul (DCT dans les deux sens).
    if eob == 1 && txa < 4 && (txtp == 0 || txa == 3) {
        let t = tr.r(tr.r(coef[0] as i64 * 11585) * 11585);
        coef[0] = 0;
        for y in 0..sz {
            for x in 0..sz {
                ajouter(dst, x, y, t);
            }
        }
        return;
    }
    type Un = fn(Tr, &[i64], &mut [i64]);
    let (a, b): (Un, Un) = match (txa, txtp) {
        (0, 0) => (Tr::idct4, Tr::idct4),
        (0, 1) => (Tr::iadst4, Tr::idct4),
        (0, 2) => (Tr::idct4, Tr::iadst4),
        (0, _) => (Tr::iadst4, Tr::iadst4),
        (1, 0) => (Tr::idct8, Tr::idct8),
        (1, 1) => (Tr::iadst8, Tr::idct8),
        (1, 2) => (Tr::idct8, Tr::iadst8),
        (1, _) => (Tr::iadst8, Tr::iadst8),
        (2, 0) => (Tr::idct16, Tr::idct16),
        (2, 1) => (Tr::iadst16, Tr::idct16),
        (2, 2) => (Tr::idct16, Tr::iadst16),
        (2, _) => (Tr::iadst16, Tr::iadst16),
        (3, _) => (Tr::idct32, Tr::idct32),
        _ => (|t, i, o| Tr::iwht4(t, i, o, 0), |t, i, o| Tr::iwht4(t, i, o, 1)),
    };
    let mut tmp = [0i64; 1024];
    let (mut entree, mut sortie) = ([0i64; 32], [0i64; 32]);
    // Premier passage sur les colonnes du tableau rangé, transposé dans `tmp`.
    for i in 0..sz {
        for k in 0..sz {
            entree[k] = coef[i + k * sz] as i64;
        }
        a(tr, &entree[..sz], &mut tmp[i * sz..i * sz + sz]);
    }
    coef[..sz * sz].fill(0);
    for i in 0..sz {
        for k in 0..sz {
            entree[k] = tmp[i + k * sz];
        }
        b(tr, &entree[..sz], &mut sortie[..sz]);
        for (j, &v) in sortie[..sz].iter().enumerate() {
            ajouter(dst, i, j, v);
        }
    }
}

/// Bords à filtrer d'un bloc (ffmpeg : `mask_edges`, bloc intra) : bits par
/// colonne de 8 pixels, pour chaque ligne de 8 pixels du superbloc.
#[allow(clippy::too_many_arguments, clippy::needless_range_loop)]
fn masquer(masque: &mut [[[u8; 4]; 8]; 2], ss_h: usize, ss_v: usize, row7: usize, col7: usize, w: usize, h: usize, col_fin: usize, row_fin: usize, tx: usize) {
    const COL_LARGE: [u32; 2] = [0x11, 0x01];
    const LIG_LARGE: [usize; 2] = [0x03, 0x07];
    let (mut w, mut h) = (w, h);
    // En chrominance sous-échantillonnée, les bords vont par 8 pixels : un
    // bloc 4×4 impair ne compte pas, un pair compte double (sauf au bord).
    if tx == 0 && (ss_v | ss_h) != 0 {
        if h == ss_v {
            if row7 & 1 == 1 {
                return;
            }
            if row_fin == 0 {
                h += 1;
            }
        }
        if w == ss_h {
            if col7 & 1 == 1 {
                return;
            }
            if col_fin == 0 {
                w += 1;
            }
        }
    }
    let t = 1u32 << col7;
    let m_col = (t << w) - t;
    let m_moins = (t << (w - 1)) - t;
    let ou = |m: &mut u8, v: u32| *m |= v as u8;
    if tx == 0 {
        let m_lig_8 = m_col & COL_LARGE[ss_h];
        let m_lig_4 = m_col - m_lig_8;
        for y in row7..row7 + h {
            let id = 2 - ((y & LIG_LARGE[ss_v]) == 0) as usize;
            ou(&mut masque[0][y][1], m_lig_8);
            ou(&mut masque[0][y][2], m_lig_4);
            // Bogue de libvpx reproduit : colonne impaire non filtrée en bord
            // droit, la ligne impaire non plus.
            if ss_h & ss_v == 1 && col_fin & 1 == 1 && y & 1 == 1 {
                ou(&mut masque[1][y][id], m_moins);
            } else {
                ou(&mut masque[1][y][id], m_col);
            }
            if ss_h == 0 {
                ou(&mut masque[0][y][3], m_col);
            }
            if ss_v == 0 {
                if ss_h == 1 && col_fin & 1 == 1 {
                    ou(&mut masque[1][y][3], m_moins);
                } else {
                    ou(&mut masque[1][y][3], m_col);
                }
            }
        }
    } else {
        const MASQUES: [u32; 4] = [0xff, 0x55, 0x11, 0x01];
        let id = (tx == 1) as usize;
        let l2 = tx + ss_h - 1;
        let m_lig = m_col & MASQUES[l2];
        // Bord impair en chrominance : filtre de 8 pour ne pas sortir de l'image.
        if ss_h == 1 && tx > 1 && w & 1 == 1 {
            let m_16 = m_moins & MASQUES[l2];
            let m_8 = m_lig - m_16;
            for y in row7..row7 + h {
                ou(&mut masque[0][y][0], m_16);
                ou(&mut masque[0][y][1], m_8);
            }
        } else {
            for y in row7..row7 + h {
                ou(&mut masque[0][y][id], m_lig);
            }
        }
        let l2 = tx + ss_v - 1;
        let pas = 1 << l2;
        if ss_v == 1 && tx > 1 && h & 1 == 1 {
            let mut y = row7;
            while y + 1 < h + row7 {
                ou(&mut masque[1][y][0], m_col);
                y += pas;
            }
            if y - row7 == h - 1 {
                ou(&mut masque[1][y][1], m_col);
            }
        } else {
            let mut y = row7;
            while y < h + row7 {
                ou(&mut masque[1][y][id], m_col);
                y += pas;
            }
        }
    }
}

/// Filtre d'un bord sur 8 pixels (ffmpeg : `loop_filter`) : `o` premier
/// pixel après le bord, `sa` le long du bord, `sb` à travers.
#[allow(clippy::too_many_arguments)]
fn filtre(p: &mut [u16], o: usize, sa: isize, sb: isize, e: i32, i: i32, h: i32, wd: u32, bpp: u32) {
    let dec = bpp - 8;
    let (e, i, h, f) = (e << dec, i << dec, h << dec, 1 << dec);
    let max = (1 << bpp) - 1;
    let borne_s = |v: i32| v.clamp(-(1 << (bpp - 1)), (1 << (bpp - 1)) - 1);
    let haut_s = (1 << (bpp - 1)) - 1;
    for k in 0..8isize {
        let base = o as isize + k * sa;
        let at = |p: &[u16], j: isize| p[(base + j * sb) as usize] as i32;
        let (p3, p2, p1, p0) = (at(p, -4), at(p, -3), at(p, -2), at(p, -1));
        let (q0, q1, q2, q3) = (at(p, 0), at(p, 1), at(p, 2), at(p, 3));
        let fm = (p3 - p2).abs() <= i
            && (p2 - p1).abs() <= i
            && (p1 - p0).abs() <= i
            && (q1 - q0).abs() <= i
            && (q2 - q1).abs() <= i
            && (q3 - q2).abs() <= i
            && (p0 - q0).abs() * 2 + ((p1 - q1).abs() >> 1) <= e;
        if !fm {
            continue;
        }
        let mut ext = [0i32; 8]; // p7, p6, p5, p4, q4, q5, q6, q7
        let mut flat8out = false;
        if wd >= 16 {
            ext = [at(p, -8), at(p, -7), at(p, -6), at(p, -5), at(p, 4), at(p, 5), at(p, 6), at(p, 7)];
            flat8out = ext[..4].iter().all(|&v| (v - p0).abs() <= f) && ext[4..].iter().all(|&v| (v - q0).abs() <= f);
        }
        let flat8in = wd >= 8 && (p3 - p0).abs() <= f && (p2 - p0).abs() <= f && (p1 - p0).abs() <= f && (q1 - q0).abs() <= f && (q2 - q0).abs() <= f && (q3 - q0).abs() <= f;
        let mut ecrire = |j: isize, v: i32| p[(base + j * sb) as usize] = v as u16;
        if wd >= 16 && flat8out && flat8in {
            // 16 échantillons p7..q7 : sommes glissantes de 16 avec bords répétés.
            let [p7, p6, p5, p4, q4, q5, q6, q7] = ext;
            let s = [p7, p6, p5, p4, p3, p2, p1, p0, q0, q1, q2, q3, q4, q5, q6, q7];
            let ech = |k: isize| s[k.clamp(0, 15) as usize];
            for j in 1..15isize {
                // Sortie j (p6 … q6) : moyenne de s[j−7 .. j+8] (bords répétés) + s[j].
                let mut somme = 8 + ech(j);
                for k in j - 7..=j + 7 {
                    somme += ech(k);
                }
                ecrire(j - 8, somme >> 4);
            }
        } else if wd >= 8 && flat8in {
            ecrire(-3, (p3 + p3 + p3 + 2 * p2 + p1 + p0 + q0 + 4) >> 3);
            ecrire(-2, (p3 + p3 + p2 + 2 * p1 + p0 + q0 + q1 + 4) >> 3);
            ecrire(-1, (p3 + p2 + p1 + 2 * p0 + q0 + q1 + q2 + 4) >> 3);
            ecrire(0, (p2 + p1 + p0 + 2 * q0 + q1 + q2 + q3 + 4) >> 3);
            ecrire(1, (p1 + p0 + q0 + 2 * q1 + q2 + q3 + q3 + 4) >> 3);
            ecrire(2, (p0 + q0 + q1 + 2 * q2 + q3 + q3 + q3 + 4) >> 3);
        } else {
            let hev = (p1 - p0).abs() > h || (q1 - q0).abs() > h;
            if hev {
                let f0 = borne_s(p1 - q1);
                let f0 = borne_s(3 * (q0 - p0) + f0);
                let f1 = (f0 + 4).min(haut_s) >> 3;
                let f2 = (f0 + 3).min(haut_s) >> 3;
                ecrire(-1, (p0 + f2).clamp(0, max));
                ecrire(0, (q0 - f1).clamp(0, max));
            } else {
                let f0 = borne_s(3 * (q0 - p0));
                let f1 = (f0 + 4).min(haut_s) >> 3;
                let f2 = (f0 + 3).min(haut_s) >> 3;
                ecrire(-1, (p0 + f2).clamp(0, max));
                ecrire(0, (q0 - f1).clamp(0, max));
                let f = (f1 + 1) >> 1;
                ecrire(-2, (p1 + f).clamp(0, max));
                ecrire(1, (q1 - f).clamp(0, max));
            }
        }
    }
}

impl Etat<'_> {
    /// Filtre de boucle d'un superbloc (ffmpeg : `ff_vp9_loopfilter_sb`) :
    /// luminance (bords verticaux puis horizontaux), puis chaque chrominance.
    fn filtrer_superbloc(&mut self, row: usize, col: usize) {
        let f = self.filtres[col >> 3].clone();
        let uv = self.ss_h | self.ss_v;
        for pl in 0..3 {
            let (sh, sv, m) = if pl == 0 { (0, 0, 0) } else { (self.ss_h, self.ss_v, uv) };
            let pas = self.pas[pl];
            let o = ((row * 8) >> sv) * pas + ((col * 8) >> sh);
            self.colonnes(pl, col, sh, sv, &f.niveau, &f.masque[m][0], o, pas);
            self.rangees(pl, row, sh, sv, &f.niveau, &f.masque[m][1], o, pas);
        }
    }

    fn params(&self, l: u8) -> (i32, i32, i32) {
        (self.mblim[l as usize], self.lim[l as usize], (l >> 4) as i32)
    }

    /// Bords entre colonnes (ffmpeg : `filter_plane_cols`).
    #[allow(clippy::too_many_arguments)]
    fn colonnes(&mut self, pl: usize, col: usize, ss_h: usize, ss_v: usize, niveaux: &[u8; 64], masque: &[[u8; 4]; 8], o: usize, ls: usize) {
        let bpp = self.e.bpp;
        let ls_i = ls as isize;
        let mut lvl = 0usize;
        let mut dst = o;
        let mut y = 0;
        while y < 8 {
            let (h1, h2) = (masque[y], masque[y + 1 + ss_v]);
            let hm1 = (h1[0] | h1[1] | h1[2]) as u32;
            let hm13 = h1[3] as u32;
            let hm2 = (h2[1] | h2[2]) as u32;
            let hm23 = h2[3] as u32;
            let hm = hm1 | hm2 | hm13 | hm23;
            let (mut ptr, mut l) = (dst, lvl);
            let mut x = 1u32;
            while hm & !(x - 1) != 0 {
                let bas = 8 << ss_v;
                if col > 0 || x > 1 {
                    if hm1 & x != 0 {
                        let (e, i, h) = self.params(niveaux[l]);
                        let p = &mut self.plans[pl];
                        if h1[0] as u32 & x != 0 {
                            if h2[0] as u32 & x != 0 {
                                filtre(p, ptr, ls_i, 1, e, i, h, 16, bpp);
                                filtre(p, ptr + 8 * ls, ls_i, 1, e, i, h, 16, bpp);
                            } else {
                                filtre(p, ptr, ls_i, 1, e, i, h, 16, bpp);
                            }
                        } else if hm2 & x != 0 {
                            let (e2, i2, h2_) = self.params(niveaux[l + bas]);
                            let p = &mut self.plans[pl];
                            filtre(p, ptr, ls_i, 1, e, i, h, if h1[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                            filtre(p, ptr + 8 * ls, ls_i, 1, e2, i2, h2_, if h2[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                        } else {
                            filtre(p, ptr, ls_i, 1, e, i, h, if h1[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                        }
                    } else if hm2 & x != 0 {
                        let (e, i, h) = self.params(niveaux[l + bas]);
                        filtre(&mut self.plans[pl], ptr + 8 * ls, ls_i, 1, e, i, h, if h2[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                    }
                }
                if ss_h == 1 {
                    if x & 0xAA != 0 {
                        l += 2;
                    }
                } else {
                    if hm13 & x != 0 {
                        let (e, i, h) = self.params(niveaux[l]);
                        if hm23 & x != 0 {
                            let (e2, i2, h2_) = self.params(niveaux[l + bas]);
                            let p = &mut self.plans[pl];
                            filtre(p, ptr + 4, ls_i, 1, e, i, h, 4, bpp);
                            filtre(p, ptr + 4 + 8 * ls, ls_i, 1, e2, i2, h2_, 4, bpp);
                        } else {
                            filtre(&mut self.plans[pl], ptr + 4, ls_i, 1, e, i, h, 4, bpp);
                        }
                    } else if hm23 & x != 0 {
                        let (e, i, h) = self.params(niveaux[l + bas]);
                        filtre(&mut self.plans[pl], ptr + 8 * ls + 4, ls_i, 1, e, i, h, 4, bpp);
                    }
                    l += 1;
                }
                x <<= 1;
                ptr += 8 >> ss_h;
            }
            y += 2 << ss_v;
            dst += 16 * ls;
            lvl += 16 << ss_v;
        }
    }

    /// Bords entre rangées (ffmpeg : `filter_plane_rows`).
    #[allow(clippy::too_many_arguments, clippy::needless_range_loop)]
    fn rangees(&mut self, pl: usize, row: usize, ss_h: usize, ss_v: usize, niveaux: &[u8; 64], masque: &[[u8; 4]; 8], o: usize, ls: usize) {
        let bpp = self.e.bpp;
        let ls_i = ls as isize;
        let mut lvl = 0usize;
        let mut dst = o;
        for y in 0..8 {
            let vmask = masque[y];
            let vm = (vmask[0] | vmask[1] | vmask[2]) as u32;
            let vm3 = vmask[3] as u32;
            let (mut ptr, mut l) = (dst, lvl);
            let mut x = 1u32;
            let pas_x = 1 + ss_h as u32;
            let voisin = 1 + ss_h;
            while vm & !(x - 1) != 0 {
                let x2 = x << pas_x;
                if row > 0 || y > 0 {
                    if vm & x != 0 {
                        let (e, i, h) = self.params(niveaux[l]);
                        if vmask[0] as u32 & x != 0 {
                            let p = &mut self.plans[pl];
                            if vmask[0] as u32 & x2 != 0 {
                                filtre(p, ptr, 1, ls_i, e, i, h, 16, bpp);
                                filtre(p, ptr + 8, 1, ls_i, e, i, h, 16, bpp);
                            } else {
                                filtre(p, ptr, 1, ls_i, e, i, h, 16, bpp);
                            }
                        } else if vm & x2 != 0 {
                            let (e2, i2, h2) = self.params(niveaux[l + voisin]);
                            let p = &mut self.plans[pl];
                            filtre(p, ptr, 1, ls_i, e, i, h, if vmask[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                            filtre(p, ptr + 8, 1, ls_i, e2, i2, h2, if vmask[1] as u32 & x2 != 0 { 8 } else { 4 }, bpp);
                        } else {
                            filtre(&mut self.plans[pl], ptr, 1, ls_i, e, i, h, if vmask[1] as u32 & x != 0 { 8 } else { 4 }, bpp);
                        }
                    } else if vm & x2 != 0 {
                        let (e, i, h) = self.params(niveaux[l + voisin]);
                        filtre(&mut self.plans[pl], ptr + 8, 1, ls_i, e, i, h, if vmask[1] as u32 & x2 != 0 { 8 } else { 4 }, bpp);
                    }
                }
                if ss_v == 0 {
                    if vm3 & x != 0 {
                        let (e, i, h) = self.params(niveaux[l]);
                        if vm3 & x2 != 0 {
                            let (e2, i2, h2) = self.params(niveaux[l + voisin]);
                            let p = &mut self.plans[pl];
                            filtre(p, ptr + ls * 4, 1, ls_i, e, i, h, 4, bpp);
                            filtre(p, ptr + ls * 4 + 8, 1, ls_i, e2, i2, h2, 4, bpp);
                        } else {
                            filtre(&mut self.plans[pl], ptr + ls * 4, 1, ls_i, e, i, h, 4, bpp);
                        }
                    } else if vm3 & x2 != 0 {
                        let (e, i, h) = self.params(niveaux[l + voisin]);
                        filtre(&mut self.plans[pl], ptr + ls * 4 + 8, 1, ls_i, e, i, h, 4, bpp);
                    }
                }
                x <<= 2 << ss_h;
                ptr += 16;
                l += 2 << ss_h;
            }
            dst += (8 * ls) >> ss_v;
            if ss_v == 1 {
                if y & 1 == 1 {
                    lvl += 16;
                }
            } else {
                lvl += 8;
            }
        }
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn image_cle_d_apres_le_premier_octet() {
        // Marqueur 10, profil (bit bas, bit haut), [réservé], réaffichage, type, montrée.
        assert_eq!(est_cle(&[0b1000_0010]), Some(true));
        assert_eq!(est_cle(&[0b1000_0110]), Some(false));
        assert_eq!(est_cle(&[0b1000_1000]), Some(false));
        assert_eq!(est_cle(&[0b1010_0010]), Some(true)); // profil 1
        assert_eq!(est_cle(&[0b1001_0010]), Some(true)); // profil 2
        assert_eq!(est_cle(&[0b1011_0001]), Some(true)); // profil 3
        assert_eq!(est_cle(&[0b1011_0011]), Some(false));
        assert_eq!(est_cle(&[0b1011_0100]), Some(false)); // profil 3, réaffichage
        assert_eq!(est_cle(&[0b1011_1000]), None); // profil 3, bit réservé
        assert_eq!(est_cle(&[]), None);
    }

    #[test]
    fn super_images() {
        let mut d = vec![1u8; 5];
        d.extend([2u8; 3]);
        // Index : marqueur 110 00 001 (tailles sur 1 octet, 2 images).
        d.extend([0xC1, 5, 3, 0xC1]);
        assert_eq!(super_image(&d), vec![(0, 5), (5, 3)]);
        // Marqueurs différents : une seule image.
        let mut e = d.clone();
        e[8] = 0xC2;
        assert_eq!(super_image(&e), vec![(0, e.len())]);
        // Taille nulle ou trop grande : paquet rejeté, comme ffmpeg.
        let mut e = d.clone();
        e[10] = 0;
        assert!(super_image(&e).is_empty());
        let mut e = d.clone();
        e[10] = 4;
        assert!(super_image(&e).is_empty());
        assert_eq!(super_image(&[]), vec![(0, 0)]);
    }

    #[test]
    fn mise_a_jour_des_probabilites() {
        // Flux nul : premier code (7), recentré autour de la probabilité.
        let z = [0u8; 8];
        assert_eq!(maj_prob(&mut Rac::new(&z, 8), 128), 124);
        assert_eq!(maj_prob(&mut Rac::new(&z, 8), 200), 204);
        assert_eq!(maj_prob(&mut Rac::new(&z, 8), 1), 8);
        // (écart codé, probabilité, octets du codeur booléen de libvpx, résultat
        // du `update_prob` de ffmpeg) : les quatre longueurs de code, les
        // bornes de chacune (15/16, 31/32, 63/64, 128/129/130 : bit
        // supplémentaire au-delà de 65), les deux sens du recentrage.
        let cas: [(usize, u8, &[u8], u8); 78] = [
        (0, 1, &[0, 0], 8),
        (0, 100, &[0, 0], 96),
        (0, 128, &[0, 0], 124),
        (0, 129, &[0, 0], 133),
        (0, 200, &[0, 0], 204),
        (0, 255, &[0, 0], 248),
        (15, 1, &[120, 0], 203),
        (15, 100, &[120, 0], 203),
        (15, 128, &[120, 0], 229),
        (15, 129, &[120, 0], 28),
        (15, 200, &[120, 0], 53),
        (15, 255, &[120, 0], 53),
        (16, 1, &[128, 0], 216),
        (16, 100, &[128, 0], 216),
        (16, 128, &[128, 0], 20),
        (16, 129, &[128, 0], 237),
        (16, 200, &[128, 0], 40),
        (16, 255, &[128, 0], 40),
        (31, 1, &[187, 136], 14),
        (31, 100, &[187, 136], 93),
        (31, 128, &[187, 136], 121),
        (31, 129, &[187, 136], 136),
        (31, 200, &[187, 136], 207),
        (31, 255, &[187, 136], 242),
        (32, 1, &[191, 128, 0], 15),
        (32, 100, &[191, 128, 0], 107),
        (32, 128, &[191, 128, 0], 135),
        (32, 129, &[191, 128, 0], 122),
        (32, 200, &[191, 128, 0], 193),
        (32, 255, &[191, 128, 0], 241),
        (63, 1, &[222, 66, 0], 49),
        (63, 100, &[222, 66, 0], 124),
        (63, 128, &[222, 66, 0], 152),
        (63, 129, &[222, 66, 0], 105),
        (63, 200, &[222, 66, 0], 176),
        (63, 255, &[222, 66, 0], 207),
        (64, 1, &[223, 64, 0], 50),
        (64, 100, &[223, 64, 0], 75),
        (64, 128, &[223, 64, 0], 103),
        (64, 129, &[223, 64, 0], 154),
        (64, 200, &[223, 64, 0], 225),
        (64, 255, &[223, 64, 0], 206),
        (65, 1, &[223, 127, 128], 51),
        (65, 100, &[223, 127, 128], 125),
        (65, 128, &[223, 127, 128], 153),
        (65, 129, &[223, 127, 128], 104),
        (65, 200, &[223, 127, 128], 175),
        (65, 255, &[223, 127, 128], 205),
        (128, 1, &[239, 32, 0], 119),
        (128, 100, &[239, 32, 0], 159),
        (128, 128, &[239, 32, 0], 187),
        (128, 129, &[239, 32, 0], 70),
        (128, 200, &[239, 32, 0], 137),
        (128, 255, &[239, 32, 0], 137),
        (129, 1, &[239, 95, 128], 120),
        (129, 100, &[239, 95, 128], 40),
        (129, 128, &[239, 95, 128], 68),
        (129, 129, &[239, 95, 128], 189),
        (129, 200, &[239, 95, 128], 136),
        (129, 255, &[239, 95, 128], 136),
        (130, 1, &[239, 127, 64], 121),
        (130, 100, &[239, 127, 64], 160),
        (130, 128, &[239, 127, 64], 188),
        (130, 129, &[239, 127, 64], 69),
        (130, 200, &[239, 127, 64], 135),
        (130, 255, &[239, 127, 64], 135),
        (200, 1, &[248, 45, 192], 197),
        (200, 100, &[248, 45, 192], 198),
        (200, 128, &[248, 45, 192], 226),
        (200, 129, &[248, 45, 192], 31),
        (200, 200, &[248, 45, 192], 59),
        (200, 255, &[248, 45, 192], 59),
        (254, 1, &[254, 224, 64], 254),
        (254, 100, &[254, 224, 64], 254),
        (254, 128, &[254, 224, 64], 1),
        (254, 129, &[254, 224, 64], 2),
        (254, 200, &[254, 224, 64], 2),
        (254, 255, &[254, 224, 64], 2),
        ];
        for (d, p, octets, attendu) in cas {
            assert_eq!(maj_prob(&mut Rac::new(octets, octets.len()), p), attendu, "écart {d}, probabilité {p}");
        }
    }

    #[test]
    fn profil_et_reaffichage() {
        // Profil 3 au bit réservé levé : profil 4, refusé comme par ffmpeg.
        assert!(matches!(entete(&[0b1011_1000, 0, 0, 0], 4), Err(Erreur::Incoherent(m)) if m.contains("profil")));
        // Réaffichage de la référence 3 : un octet.
        assert!(matches!(entete(&[0b1000_1011], 1), Ok(Sorte::Existante)));
        // Image prédite.
        assert!(matches!(entete(&[0b1000_0110, 0, 0, 0], 4), Ok(Sorte::Dependante)));
        // Image clé sans code de synchronisation.
        assert!(matches!(entete(&[0b1000_0010, 0x49, 0x83, 0x43], 4), Err(Erreur::Incoherent(m)) if m.contains("synchronisation")));
    }

    #[test]
    fn bits_au_dela_de_la_fin() {
        // Au-delà de la taille : les octets qui suivent, puis des zéros ; la
        // position ne dépasse pas la fin de plus de 8 bits.
        let d = [0xFF, 0x80];
        let mut b = Bits::new(&d, 1);
        assert_eq!(b.n(8), 0xFF);
        assert_eq!(b.bit(), 1);
        assert_eq!(b.n(20), 0);
        assert_eq!(b.pos, 16);
    }

    #[test]
    fn terme_continu_seul_comme_la_transformee_complete() {
        // Le raccourci du terme continu (eob = 1) donne la même chose que la
        // transformée entière, en 8 comme en 12 bits.
        for (huit, max) in [(true, 255), (false, 4095)] {
            for txa in 0..4 {
                let sz = 4 << txa;
                for dc in [-700, -33, 1, 58, 900] {
                    let mut a = vec![100u16; sz * sz];
                    let mut b = a.clone();
                    let mut c = vec![0i32; sz * sz];
                    c[0] = dc;
                    let mut c2 = c.clone();
                    transformer(&mut a, sz, &mut c, txa, 0, 1, huit, max);
                    transformer(&mut b, sz, &mut c2, txa, 0, 2, huit, max);
                    assert_eq!(a, b, "tx {txa}, dc {dc}");
                    assert!(c.iter().chain(&c2).all(|&v| v == 0));
                }
            }
        }
    }

    #[test]
    fn walsh_hadamard_sans_perte() {
        // Terme continu seul : réparti également sur les 16 pixels (somme
        // conservée), sans raccourci ni arrondi.
        let mut p = vec![0u16; 16];
        let mut c = vec![0i32; 16];
        c[0] = 64;
        transformer(&mut p, 4, &mut c, 4, 0, 1, true, 255);
        assert_eq!(p, vec![4; 16]);
        assert!(c.iter().all(|&v| v == 0));
    }
}

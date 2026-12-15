//! Images intra VC-1 (SMPTE 421M) : Windows Media Video 9 (WMV3, profils
//! simple et principal) et VC-1 avancé (WVC1, WMVA), en Rust sûr.
//!
//! Profils simple et principal : l'en-tête de séquence (`STRUCT_C`, 4 octets)
//! vient du conteneur, avec les dimensions ; les images n'ont pas de codes de
//! départ. Profil avancé : en-tête de séquence et point d'entrée à codes de
//! départ (dans la configuration ou devant l'image), image éventuellement en
//! tranches, progressive, entrelacée par image (transformée par trame
//! choisie macrobloc par macrobloc) ou par trames (deux trames codées l'une
//! après l'autre ; la seconde, souvent prédite, est alors interpolée).
//!
//! VC-1 est défini au bit près. Le décodage suit celui de ffmpeg (`vc1.c`,
//! `vc1dec.c`, `vc1_block.c`, `vc1_loopfilter.c`, `vc1dsp.c`), qu'il reprend
//! pas à pas, jusque dans ses écarts à la norme, pour donner les mêmes
//! pixels : macroblocs reconstruits sur 16 bits dans un anneau de blocs, avec
//! le même retard d'un macrobloc et d'une rangée pour le lissage des
//! recouvrements (`overlap`), l'écriture des pixels et le filtre de boucle ;
//! réduction de la plage (`RANGEREDFRM`) appliquée macrobloc par macrobloc,
//! avant que ses recouvrements de droite et du bas ne soient lissés ;
//! transformée « simple » de ffmpeg pour WMV3 sans transformée rapide ;
//! quantification par macrobloc ignorée avec `DQUANT = 2`, mise à l'échelle
//! des luminance et chrominance du point d'entrée (`RANGE_MAPY`, `RANGE_MAPUV`)
//! ignorée, comme ffmpeg.
//!
//! Refusés, par une erreur explicite : images prédites (P, B), images « X8 »
//! (`intrax8` de WMV2), résolution réduite (`RESPIC`), images Windows Media
//! (sprites), chrominance autre que 4:2:0, images progressives segmentées et
//! fenêtres de recadrage (« pan-scan », que ffmpeg ne lit pas : ses images en
//! seraient fausses).

use std::sync::OnceLock;

use crate::bits::LecteurFf;
use crate::couleurs::Couleurs;
use crate::tables_msmpeg4::{BALAYAGES_WMV1, DC_CHROM, DC_LUM, MB_INTRA};
use crate::tables_vc1 as t;
use crate::vlc::{Vlc, VlcLong};
use crate::{Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("VC-1 : {quoi}"))
}

const INVALIDE: Erreur = Erreur::Incoherent("VC-1 : en-têtes ou image invalides");
const TRONQUE: Erreur = Erreur::Incoherent("VC-1 : image trop courte pour ses macroblocs");

struct Vlcs {
    mb_intra: VlcLong,
    dc_lum: [VlcLong; 2],
    dc_chrom: [VlcLong; 2],
    imode: Vlc,
    norm2: Vlc,
    norm6: Vlc,
    ac: Vec<VlcLong>,
}

fn vlcs() -> &'static Vlcs {
    static V: OnceLock<Vlcs> = OnceLock::new();
    V.get_or_init(|| Vlcs {
        mb_intra: VlcLong::new(&MB_INTRA),
        dc_lum: [VlcLong::new(&DC_LUM[0]), VlcLong::new(&DC_LUM[1])],
        dc_chrom: [VlcLong::new(&DC_CHROM[0]), VlcLong::new(&DC_CHROM[1])],
        imode: Vlc::new(&t::IMODE),
        norm2: Vlc::new(&t::NORM2),
        norm6: Vlc::new(&t::NORM6),
        ac: t::AC.iter().map(|a| VlcLong::new(a.codes)).collect(),
    })
}

// ------------------------------------------------------------ codes de départ

const SEQUENCE: u8 = 0x0F;
const POINT_D_ENTREE: u8 = 0x0E;
const IMAGE: u8 = 0x0D;
const TRAME: u8 = 0x0C;
const TRANCHE: u8 = 0x0B;

/// `find_next_marker` : position du prochain code 00 00 01 xx à partir de
/// `debut`, sinon la fin.
fn marqueur(d: &[u8], debut: usize) -> usize {
    let mut i = debut;
    while i + 3 < d.len() {
        if d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1 {
            return i;
        }
        i += 1;
    }
    d.len()
}

/// `vc1_unescape_buffer` : retire les octets d'émulation (00 00 03 0x).
fn desechapper(s: &[u8]) -> Vec<u8> {
    if s.len() < 4 {
        return s.to_vec();
    }
    let mut o = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == 3 && i >= 2 && s[i - 1] == 0 && s[i - 2] == 0 && i + 1 < s.len() && s[i + 1] < 4 {
            o.push(s[i + 1]);
            i += 2;
        } else {
            o.push(s[i]);
            i += 1;
        }
    }
    o
}

/// Unités à codes de départ : (type, contenu désechappé, octets bruts depuis
/// le code de départ).
fn unites(d: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut debut = marqueur(d, 0);
    while debut < d.len() {
        let suivant = marqueur(d, debut + 4);
        if suivant > debut + 4 {
            out.push((d[debut + 3], desechapper(&d[debut + 4..suivant])));
        }
        debut = suivant;
    }
    out
}

/// `decode_rowskip` : rangées sautées (nulles) ou lues bit à bit.
fn rangees(d: &mut [u8], debut: usize, largeur: usize, hauteur: usize, stride: usize, g: &mut LecteurFf) {
    for y in 0..hauteur {
        let o = debut + y * stride;
        if !g.bit() {
            for x in 0..largeur {
                if let Some(v) = d.get_mut(o + x) {
                    *v = 0;
                }
            }
        } else {
            for x in 0..largeur {
                let b = g.lire(1) as u8;
                if let Some(v) = d.get_mut(o + x) {
                    *v = b;
                }
            }
        }
    }
}

/// `decode_colskip` : colonnes sautées (nulles) ou lues bit à bit.
fn colonnes(d: &mut [u8], debut: usize, largeur: usize, hauteur: usize, stride: usize, g: &mut LecteurFf) {
    for x in 0..largeur {
        let lue = g.bit();
        for y in 0..hauteur {
            let b = if lue { g.lire(1) as u8 } else { 0 };
            if let Some(v) = d.get_mut(debut + x + y * stride) {
                *v = b;
            }
        }
    }
}

fn decode012(g: &mut LecteurFf) -> u32 {
    if !g.bit() {
        0
    } else {
        g.lire(1) + 1
    }
}

// ------------------------------------------------------------ séquence

#[derive(Clone, Default)]
struct Sequence {
    profil: u32,
    res_sprite: bool,
    res_x8: bool,
    multires: bool,
    res_fasttx: bool,
    loop_filter: bool,
    dquant: u32,
    overlap: bool,
    rangered: bool,
    max_b_frames: u32,
    quantizer_mode: u32,
    finterpflag: bool,
    extended_mv: bool,
    // Profil avancé.
    postprocflag: bool,
    max_l: usize,
    max_h: usize,
    broadcast: bool,
    interlace: bool,
    tfcntrflag: bool,
    sar: Option<(u32, u32)>,
    couleurs: Option<Couleurs>,
    hrd: Option<u32>,
    // Point d'entrée.
    entree: bool,
    panscanflag: bool,
    refdist_flag: bool,
    largeur: usize,
    hauteur: usize,
}

/// En-tête de séquence des profils simple et principal (`STRUCT_C`).
fn sequence_simple(g: &mut LecteurFf, s: &mut Sequence) -> Result<(), Erreur> {
    s.profil = g.lire(2);
    if s.profil == 3 {
        return sequence_avancee(g, s);
    }
    if g.bit() {
        return Err(non_couvert("ancien mode entrelacé (RES_Y411)"));
    }
    s.res_sprite = g.bit();
    g.sauter(3 + 5); // frmrtq, bitrtq
    s.loop_filter = g.bit();
    s.res_x8 = g.bit();
    s.multires = g.bit();
    s.res_fasttx = g.bit();
    let fastuvmc = g.bit();
    if s.profil == 0 && !fastuvmc {
        return Err(INVALIDE);
    }
    s.extended_mv = g.bit();
    if s.profil == 0 && s.extended_mv {
        return Err(INVALIDE);
    }
    s.dquant = g.lire(2);
    g.sauter(1); // vstransform
    if g.bit() {
        return Err(INVALIDE); // RES_TRANSTAB
    }
    s.overlap = g.bit();
    g.sauter(1); // resync_marker
    s.rangered = g.bit();
    s.max_b_frames = g.lire(3);
    s.quantizer_mode = g.lire(2);
    s.finterpflag = g.bit();
    Ok(())
}

/// En-tête de séquence du profil avancé.
fn sequence_avancee(g: &mut LecteurFf, s: &mut Sequence) -> Result<(), Erreur> {
    s.profil = 3;
    g.sauter(3); // level
    if g.lire(2) != 1 {
        return Err(non_couvert("chrominance autre que 4:2:0"));
    }
    g.sauter(3 + 5);
    s.postprocflag = g.bit();
    s.max_l = ((g.lire(12) + 1) << 1) as usize;
    s.max_h = ((g.lire(12) + 1) << 1) as usize;
    s.broadcast = g.bit();
    s.interlace = g.bit();
    s.tfcntrflag = g.bit();
    s.finterpflag = g.bit();
    g.sauter(1);
    if g.bit() {
        return Err(non_couvert("images progressives segmentées (PSF)"));
    }
    s.max_b_frames = 7;
    if g.bit() {
        let w = g.lire(14) + 1;
        let h = g.lire(14) + 1;
        let ar = if g.bit() { g.lire(4) } else { 0 };
        s.sar = if ar > 0 && ar < 14 {
            Some(t::PROPORTIONS[ar as usize])
        } else if ar == 15 {
            Some((g.lire(8) + 1, g.lire(8) + 1))
        } else {
            let (l, hh) = (s.max_l as u32, s.max_h as u32);
            (l > 0 && hh > 0).then_some((hh * w, l * h))
        };
        if g.bit() {
            if g.bit() {
                g.sauter(16);
            } else {
                g.sauter(8 + 4);
            }
        }
        if g.bit() {
            let p = g.lire(8) as u8;
            let tr = g.lire(8) as u8;
            let m = g.lire(8) as u8;
            s.couleurs = Some(Couleurs { primaires: p, transfert: tr, matrice: if matches!(m, 1 | 6 | 7) { m } else { 2 }, pleine: false });
        }
    }
    if g.bit() {
        let n = g.lire(5);
        g.sauter(8);
        for _ in 0..n {
            g.sauter(32);
        }
        s.hrd = Some(n);
    }
    Ok(())
}

/// Point d'entrée (profil avancé).
fn point_d_entree(g: &mut LecteurFf, s: &mut Sequence) {
    g.sauter(2); // broken_link, closed_entry
    s.panscanflag = g.bit();
    s.refdist_flag = g.bit();
    s.loop_filter = g.bit();
    g.sauter(1); // fastuvmc
    s.extended_mv = g.bit();
    s.dquant = g.lire(2);
    g.sauter(1); // vstransform
    s.overlap = g.bit();
    s.quantizer_mode = g.lire(2);
    if let Some(n) = s.hrd {
        g.sauter(8 * n as usize);
    }
    if g.bit() {
        s.largeur = ((g.lire(12) + 1) << 1) as usize;
        s.hauteur = ((g.lire(12) + 1) << 1) as usize;
    } else {
        s.largeur = s.max_l;
        s.hauteur = s.max_h;
    }
    if s.extended_mv {
        g.sauter(1);
    }
    if g.bit() {
        g.sauter(3); // RANGE_MAPY, ignoré comme ffmpeg
    }
    if g.bit() {
        g.sauter(3);
    }
    s.entree = true;
}

// ------------------------------------------------------------ image

const PROGRESSIF: u32 = 0;
const ENTRELACE_IMAGE: u32 = 1;
const ENTRELACE_TRAMES: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Type {
    I,
    P,
    B,
    Bi,
}

/// Plan de bits d'une image : valeurs par macrobloc, ou lus macrobloc par
/// macrobloc (`raw`).
struct PlanBits {
    v: Vec<u8>,
    brut: bool,
}

/// État du décodage : celui de `VC1Context` et `MpegEncContext` utile aux
/// images intra.
struct Contexte<'a> {
    s: &'a Sequence,
    g: LecteurFf<'a>,
    // Géométrie.
    mb_width: usize,
    /// Rangées de macroblocs de l'image (paires en trames séparées).
    mb_height: usize,
    mb_stride: usize,
    b8_stride: usize,
    // En-tête.
    fcm: u32,
    field_mode: bool,
    second_field: bool,
    tff: bool,
    pq: i32,
    pqindex: u32,
    halfpq: i32,
    pquantizer: bool,
    rangeredfrm: bool,
    condover: u32,
    dquantfrm: bool,
    dqprofile: u32,
    dqsbedge: u32,
    dqbilevel: bool,
    altpq: i32,
    y_ac: u32,
    c_ac: u32,
    dc_table: usize,
    fieldtx: PlanBits,
    acpred: PlanBits,
    overflags: PlanBits,
    // Décodage.
    codingset: usize,
    codingset2: usize,
    esc3_level: u32,
    esc3_run: u32,
    mb_x: usize,
    mb_y: usize,
    start_mb_y: usize,
    end_mb_y: usize,
    first_slice_line: bool,
    block_index: [isize; 6],
    dest: [isize; 3],
    y_dc_scale: i32,
    c_dc_scale: i32,
    ac_pred: bool,
    a_avail: bool,
    c_avail: bool,
    dc_val: Vec<i16>,
    ac_val: Vec<i16>,
    coded_block: Vec<u8>,
    /// Origine des tableaux de prédiction (`dc_val[0]` de ffmpeg).
    base_dc: isize,
    base_cb: isize,
    qscale: Vec<i8>,
    /// Anneau des macroblocs reconstruits (six blocs de 64 coefficients).
    blocs: Vec<[i16; 384]>,
    cur: usize,
    left: usize,
    topleft: usize,
    top: usize,
    // Image.
    plans: [Vec<u8>; 3],
    linesize: isize,
    uvlinesize: isize,
    /// Origine de chaque plan pour la trame en cours.
    origine: [isize; 3],
}

const BLOCK_MAP: [usize; 6] = [0, 2, 1, 3, 4, 5];

impl<'a> Contexte<'a> {
    fn bits_restants(&self) -> isize {
        self.g.reste()
    }

    /// `bitplane_decoding`.
    fn plan_de_bits(&mut self) -> Result<PlanBits, Erreur> {
        let width = self.mb_width;
        let height = self.mb_height >> self.field_mode as u32;
        let stride = self.mb_stride;
        let mut data = vec![0u8; stride * self.mb_height.max(1) + 1];
        let invert = self.g.bit() as u8;
        let imode = vlcs().imode.lire(&mut self.g)?;
        let g = &mut self.g;
        let mut p = 0usize; // planep
        match imode {
            0 => {
                return Ok(PlanBits { v: data, brut: true });
            }
            1 | 2 => {
                let (mut y, mut offset);
                if (height * width) & 1 == 1 {
                    data[p] = g.lire(1) as u8;
                    p += 1;
                    y = 1;
                    offset = 1;
                    if offset == width {
                        offset = 0;
                        p += stride - width;
                    }
                } else {
                    y = 0;
                    offset = 0;
                }
                while y < height * width {
                    let code = vlcs().norm2.lire(g)? as u8;
                    data[p] = code & 1;
                    p += 1;
                    offset += 1;
                    if offset == width {
                        offset = 0;
                        p += stride - width;
                    }
                    if let Some(x) = data.get_mut(p) {
                        *x = code >> 1;
                    }
                    p += 1;
                    offset += 1;
                    if offset == width {
                        offset = 0;
                        p += stride - width;
                    }
                    y += 2;
                }
            }
            3 | 4 => {
                if height.is_multiple_of(3) && !width.is_multiple_of(3) {
                    // Pavés de 2 × 3.
                    let mut y = 0;
                    while y < height {
                        let mut x = width & 1;
                        while x < width {
                            let code = vlcs().norm6.lire(g)? as u8;
                            for k in 0..6 {
                                let idx = p + x + (k & 1) + stride * (k >> 1);
                                if let Some(v) = data.get_mut(idx) {
                                    *v = (code >> k) & 1;
                                }
                            }
                            x += 2;
                        }
                        p += stride * 3;
                        y += 3;
                    }
                    if width & 1 == 1 {
                        colonnes(&mut data, 0, 1, height, stride, g);
                    }
                } else {
                    // Pavés de 3 × 2.
                    p += (height & 1) * stride;
                    let mut y = height & 1;
                    while y < height {
                        let mut x = width % 3;
                        while x < width {
                            let code = vlcs().norm6.lire(g)? as u8;
                            for k in 0..6 {
                                let idx = p + x + (k % 3) + stride * (k / 3);
                                if let Some(v) = data.get_mut(idx) {
                                    *v = (code >> k) & 1;
                                }
                            }
                            x += 3;
                        }
                        p += stride * 2;
                        y += 2;
                    }
                    let x = width % 3;
                    if x > 0 {
                        colonnes(&mut data, 0, x, height, stride, g);
                    }
                    if height & 1 == 1 {
                        rangees(&mut data, x, width - x, 1, stride, g);
                    }
                }
            }
            5 => rangees(&mut data, 0, width, height, stride, g),
            6 => colonnes(&mut data, 0, width, height, stride, g),
            _ => {}
        }
        if imode == 2 || imode == 4 {
            // Opérateur différentiel.
            data[0] ^= invert;
            for x in 1..width {
                data[x] ^= data[x - 1];
            }
            for y in 1..height {
                let r = y * stride;
                data[r] ^= data[r - stride];
                for x in 1..width {
                    if data[r + x - 1] != data[r + x - stride] {
                        data[r + x] ^= invert;
                    } else {
                        data[r + x] ^= data[r + x - 1];
                    }
                }
            }
        } else if invert == 1 {
            for v in data.iter_mut().take(stride * height) {
                *v = (*v == 0) as u8;
            }
        }
        Ok(PlanBits { v: data, brut: false })
    }

    fn vop_dquant(&mut self) {
        if self.s.dquant != 2 {
            self.dquantfrm = self.g.bit();
            if !self.dquantfrm {
                return;
            }
            self.dqprofile = self.g.lire(2);
            match self.dqprofile {
                1 | 2 => self.dqsbedge = self.g.lire(2),
                3 => {
                    self.dqbilevel = self.g.bit();
                    if !self.dqbilevel {
                        self.halfpq = 0;
                        return;
                    }
                }
                _ => {}
            }
        }
        let pqdiff = self.g.lire(3) as i32;
        self.altpq = if pqdiff == 7 { self.g.lire(5) as i32 } else { self.pq + pqdiff + 1 };
    }

    /// Quantificateur de l'image (commun aux en-têtes).
    fn quantificateur(&mut self) -> Result<(), Erreur> {
        let pqindex = self.g.lire(5);
        if pqindex == 0 {
            return Err(INVALIDE);
        }
        self.pq = t::PQUANT[(self.s.quantizer_mode != 0) as usize][pqindex as usize] as i32;
        self.pqindex = pqindex;
        self.halfpq = if pqindex < 9 { self.g.lire(1) as i32 } else { 0 };
        self.pquantizer = match self.s.quantizer_mode {
            0 => pqindex < 9,
            2 => false,
            1 => self.g.bit(),
            _ => true,
        };
        self.dquantfrm = false;
        Ok(())
    }

    fn bfraction(&mut self) -> Result<bool, Erreur> {
        let mut i = self.g.lire(3);
        if i == 7 {
            i = 7 + self.g.lire(4);
        }
        if i == 21 {
            return Err(INVALIDE);
        }
        // Index 22 : fraction nulle, image BI.
        Ok(i == 22)
    }

    /// En-tête d'image des profils simple et principal ; rend son type.
    fn entete_simple(&mut self) -> Result<Type, Erreur> {
        self.field_mode = false;
        self.fcm = PROGRESSIF;
        if self.s.finterpflag {
            self.g.sauter(1);
        }
        self.g.sauter(2);
        self.rangeredfrm = self.s.rangered && self.g.bit();
        let mut ty = if self.g.bit() {
            Type::P
        } else if self.s.max_b_frames > 0 && !self.g.bit() {
            Type::B
        } else {
            Type::I
        };
        if ty == Type::B && self.bfraction()? {
            ty = Type::Bi;
        }
        if !matches!(ty, Type::I | Type::Bi) {
            return Ok(ty);
        }
        self.g.sauter(7);
        if self.bits_restants() < 5 {
            return Err(INVALIDE);
        }
        self.quantificateur()?;
        if self.s.extended_mv {
            self.g.unaire(false, 3);
        }
        if self.s.multires && self.g.lire(2) != 0 {
            return Err(non_couvert("image à résolution réduite (RESPIC)"));
        }
        if self.s.res_x8 && self.g.bit() {
            return Err(non_couvert("image intra « X8 » (intrax8)"));
        }
        self.c_ac = decode012(&mut self.g);
        self.y_ac = decode012(&mut self.g);
        self.dc_table = self.g.lire(1) as usize;
        Ok(ty)
    }

    /// En-tête d'image (ou de la première trame) du profil avancé.
    fn entete_avance(&mut self, hauteur: usize) -> Result<(Type, Option<Type>), Erreur> {
        self.field_mode = false;
        self.fcm = if self.s.interlace { decode012(&mut self.g) } else { PROGRESSIF };
        self.field_mode = self.fcm == ENTRELACE_TRAMES;
        let mut seconde = None;
        let mut ty;
        if self.field_mode {
            self.mb_height = hauteur.div_ceil(16).next_multiple_of(2);
            let fptype = self.g.lire(3);
            ty = if fptype & 4 != 0 { if fptype & 2 != 0 { Type::Bi } else { Type::B } } else if fptype & 2 != 0 { Type::P } else { Type::I };
            seconde = Some(if fptype & 4 != 0 { if fptype & 1 != 0 { Type::Bi } else { Type::B } } else if fptype & 1 != 0 { Type::P } else { Type::I });
        } else {
            self.mb_height = hauteur.div_ceil(16);
            ty = match self.g.unaire(false, 4) {
                0 => Type::P,
                1 => Type::B,
                2 => Type::I,
                3 => Type::Bi,
                _ => return Err(non_couvert("image prédite sautée")),
            };
        }
        if self.s.tfcntrflag {
            self.g.sauter(8);
        }
        if self.s.broadcast {
            if !self.s.interlace {
                self.g.sauter(2);
            } else {
                self.tff = self.g.bit();
                self.g.sauter(1);
            }
        } else {
            self.tff = true;
        }
        if self.s.panscanflag {
            return Err(non_couvert("fenêtres de recadrage (pan-scan), que ffmpeg ne lit pas"));
        }
        let intra = |t: Type| matches!(t, Type::I | Type::Bi);
        if !intra(ty) && !seconde.is_some_and(intra) {
            return Ok((ty, seconde));
        }
        self.g.sauter(1); // rnd
        if self.s.interlace {
            self.g.sauter(1); // uvsamp
        }
        if self.field_mode {
            if self.s.refdist_flag && !matches!(ty, Type::B | Type::Bi) {
                let mut refdist = self.g.lire(2);
                if refdist == 3 {
                    refdist += self.g.unaire(false, 14);
                }
                if refdist > 16 {
                    return Err(INVALIDE);
                }
            }
            if matches!(ty, Type::B | Type::Bi) {
                self.bfraction()?;
            }
        } else if self.fcm == PROGRESSIF {
            if self.s.finterpflag {
                self.g.sauter(1);
            }
            if ty == Type::B && self.bfraction()? {
                ty = Type::Bi;
            }
        }
        if intra(ty) {
            self.commun_avance()?;
        }
        Ok((ty, seconde))
    }

    /// Fin de l'en-tête d'une image ou d'une trame intra (`parse_common_info`).
    fn commun_avance(&mut self) -> Result<(), Erreur> {
        self.quantificateur()?;
        if self.s.postprocflag {
            self.g.sauter(2);
        }
        if self.fcm == ENTRELACE_IMAGE {
            self.fieldtx = self.plan_de_bits()?;
        } else {
            self.fieldtx.brut = false;
            self.fieldtx.v.fill(0);
        }
        self.acpred = self.plan_de_bits()?;
        self.condover = 0;
        if self.s.overlap && self.pq <= 8 {
            self.condover = decode012(&mut self.g);
            if self.condover == 2 {
                self.overflags = self.plan_de_bits()?;
            }
        }
        self.c_ac = decode012(&mut self.g);
        self.y_ac = decode012(&mut self.g);
        self.dc_table = self.g.lire(1) as usize;
        if self.s.dquant > 0 {
            self.vop_dquant();
        }
        Ok(())
    }

    // -------------------------------------------------------- macroblocs

    fn init_block_index(&mut self) {
        let (b8, mbs, mbh) = (self.b8_stride as isize, self.mb_stride as isize, self.mb_height as isize);
        let (x, y) = (self.mb_x as isize, self.mb_y as isize);
        self.block_index = [b8 * (y * 2) - 2 + x * 2, b8 * (y * 2) - 1 + x * 2, b8 * (y * 2 + 1) - 2 + x * 2, b8 * (y * 2 + 1) - 1 + x * 2, mbs * (y + 1) + b8 * mbh * 2 + x - 1, mbs * (y + mbh + 2) + b8 * mbh * 2 + x - 1];
        self.dest = [self.origine[0] + (x - 1) * 16 + y * self.linesize * 16, self.origine[1] + (x - 1) * 8 + y * self.uvlinesize * 8, self.origine[2] + (x - 1) * 8 + y * self.uvlinesize * 8];
    }

    fn update_block_index(&mut self) {
        for k in 0..4 {
            self.block_index[k] += 2;
        }
        self.block_index[4] += 1;
        self.block_index[5] += 1;
        self.dest[0] += 16;
        self.dest[1] += 8;
        self.dest[2] += 8;
    }

    fn wrap(&self, n: usize) -> isize {
        if n < 4 {
            self.b8_stride as isize
        } else {
            self.mb_stride as isize
        }
    }

    fn dc(&self, i: isize) -> i32 {
        *self.dc_val.get((self.base_dc + i) as usize).unwrap_or(&0) as i32
    }

    fn cb(&self, i: isize) -> u8 {
        *self.coded_block.get((self.base_cb + i) as usize).unwrap_or(&0)
    }

    /// `vc1_coded_block_pred` : prédiction du bit « bloc codé » d'un bloc de
    /// luminance, et sa place.
    fn coded_block_pred(&self, n: usize) -> (u8, isize) {
        let xy = self.block_index[n];
        let wrap = self.b8_stride as isize;
        let (a, b, c) = (self.cb(xy - 1), self.cb(xy - 1 - wrap), self.cb(xy - wrap));
        (if b == c { a } else { c }, xy)
    }

    fn qscale_de(&self, mb_pos: isize) -> i32 {
        *self.qscale.get(mb_pos as usize).unwrap_or(&0) as i32
    }

    /// `vc1_decode_ac_coeff` : (dernier, parcours, valeur).
    fn ac_coeff(&mut self, cs: usize) -> Result<(bool, usize, i32), Erreur> {
        let tab = &t::AC[cs];
        let n = tab.codes.len();
        let index = vlcs().ac[cs].lire(&mut self.g)?;
        let (run, level, last, sign);
        if index != n - 1 {
            run = tab.rl[index].0 as usize;
            level = tab.rl[index].1 as i32;
            last = index >= tab.dernier || self.g.reste() < 0;
            sign = self.g.bit();
        } else {
            let escape = if self.g.bit() { 0 } else if self.g.bit() { 1 } else { 2 };
            // decode210 : « 1 » → 0, « 01 » → 1, « 00 » → 2.
            if escape != 2 {
                let index = vlcs().ac[cs].lire(&mut self.g)?;
                if index >= n - 1 {
                    return Err(INVALIDE);
                }
                let (r, l) = (tab.rl[index].0 as usize, tab.rl[index].1 as i32);
                let lst = index >= tab.dernier;
                if escape == 0 {
                    let delta = if lst { tab.delta_niveau_dernier.get(r) } else { tab.delta_niveau.get(r) };
                    level = l + *delta.ok_or(INVALIDE)? as i32;
                    run = r;
                } else {
                    let delta = if lst { tab.delta_parcours_dernier.get(l as usize) } else { tab.delta_parcours.get(l as usize) };
                    run = r + *delta.ok_or(INVALIDE)? as usize + 1;
                    level = l;
                }
                last = lst;
                sign = self.g.bit();
            } else {
                last = self.g.bit();
                if self.esc3_level == 0 {
                    if self.pq < 8 || self.dquantfrm {
                        self.esc3_level = self.g.lire(3);
                        if self.esc3_level == 0 {
                            self.esc3_level = self.g.lire(2) + 8;
                        }
                    } else {
                        self.esc3_level = self.g.unaire(true, 6) + 2;
                    }
                    self.esc3_run = 3 + self.g.lire(2);
                }
                run = self.g.lire(self.esc3_run) as usize;
                sign = self.g.bit();
                level = self.g.lire(self.esc3_level) as i32;
            }
        }
        Ok((last, run, if sign { -level } else { level }))
    }

    /// Différence du terme continu lue (`dcdiff`), avant prédiction.
    fn dc_diff(&mut self, n: usize, quant: i32) -> Result<i32, Erreur> {
        let v = vlcs();
        let mut d = if n < 4 { v.dc_lum[self.dc_table].lire(&mut self.g)? } else { v.dc_chrom[self.dc_table].lire(&mut self.g)? } as i32;
        if d != 0 {
            let m = if quant == 1 || quant == 2 { 3 - quant } else { 0 };
            if d == 119 {
                d = self.g.lire(8 + m as u32) as i32;
            } else if m > 0 {
                d = (d << m) + self.g.lire(m as u32) as i32 - ((1 << m) - 1);
            }
            if self.g.bit() {
                d = -d;
            }
        }
        Ok(d)
    }

    fn zz(&self, k: usize) -> &'static [u8; 64] {
        static TABLES: OnceLock<[[[u8; 64]; 4]; 2]> = OnceLock::new();
        let tb = TABLES.get_or_init(|| {
            let mut z = [[[0u8; 64]; 4]; 2];
            for s in 0..4 {
                for i in 0..64 {
                    z[0][s][i] = BALAYAGES_WMV1[s][i] as u8;
                    let x = BALAYAGES_WMV1[s][i];
                    z[1][s][i] = ((x >> 3) | ((x & 7) << 3)) as u8;
                }
            }
            z
        });
        &tb[self.transpose() as usize][k]
    }

    fn zzi() -> &'static [u8; 64] {
        static Z: OnceLock<[u8; 64]> = OnceLock::new();
        Z.get_or_init(|| {
            let mut z = [0u8; 64];
            for (i, v) in z.iter_mut().enumerate() {
                let x = t::ZZ_ENTRELACE[i];
                *v = (x >> 3) | ((x & 7) << 3);
            }
            z
        })
    }

    /// Coefficients rangés transposés (profil avancé, ou WMV3 à transformée
    /// rapide) : sinon ordre naturel et transformée « simple ».
    fn transpose(&self) -> bool {
        self.s.profil == 3 || self.s.res_fasttx
    }

    fn sh(&self) -> (usize, usize) {
        if self.transpose() {
            (0, 3)
        } else {
            (3, 0)
        }
    }

    /// `vc1_decode_i_block` (profils simple et principal).
    fn bloc_i(&mut self, ring: usize, b: usize, n: usize, coded: bool, cs: usize) -> Result<(), Erreur> {
        let dcdiff = self.dc_diff(n, self.pq)?;
        // vc1_i_pred_dc
        const DCPRED: [i32; 32] = [-1, 1024, 512, 341, 256, 205, 171, 146, 128, 114, 102, 93, 85, 79, 73, 68, 64, 60, 57, 54, 51, 49, 47, 45, 43, 41, 39, 38, 37, 35, 34, 33];
        let scale = if n < 4 { self.y_dc_scale } else { self.c_dc_scale };
        let wrap = self.wrap(n);
        let bi = self.block_index[n];
        let (mut a, mut b_, mut c) = (self.dc(bi - wrap), self.dc(bi - 1 - wrap), self.dc(bi - 1));
        let exterieur = if self.pq < 9 || !self.s.overlap { DCPRED[scale.clamp(0, 31) as usize] } else { 0 };
        if self.first_slice_line && n != 2 && n != 3 {
            b_ = exterieur;
            a = exterieur;
        }
        if self.mb_x == 0 && n != 1 && n != 3 {
            b_ = exterieur;
            c = exterieur;
        }
        let (pred, gauche) = if (a - b_).abs() <= (b_ - c).abs() { (c, true) } else { (a, false) };
        let dc = (dcdiff + pred) as i16;
        if let Some(x) = self.dc_val.get_mut((self.base_dc + bi) as usize) {
            *x = dc;
        }
        let o = 64 * BLOCK_MAP[b];
        self.blocs[ring][o] = (dc as i32 * scale) as i16;
        let scale = self.pq * 2 + self.halfpq;
        let (lsh, tsh) = self.sh();
        let acv = (self.base_dc + bi) * 16;
        let acp = if gauche { acv - 16 } else { acv - 16 * wrap };
        let pq = self.pq;
        if coded {
            let zz = if self.ac_pred { self.zz(if gauche { 3 } else { 2 }) } else { self.zz(1) };
            let mut i = 1usize;
            loop {
                let (last, skip, value) = self.ac_coeff(cs)?;
                i += skip;
                if i > 63 {
                    break;
                }
                self.blocs[ring][o + zz[i] as usize] = value as i16;
                i += 1;
                if last {
                    break;
                }
            }
            if self.ac_pred {
                let (sh, off) = if gauche { (lsh, 0) } else { (tsh, 8) };
                for k in 1..8 {
                    let p = self.ac(acp + off + k as isize);
                    let x = &mut self.blocs[ring][o + (k << sh)];
                    *x = (*x as i32 + p as i32) as i16;
                }
            }
            for k in 1..8 {
                let (l, tp) = (self.blocs[ring][o + (k << lsh)], self.blocs[ring][o + (k << tsh)]);
                self.set_ac(acv + k as isize, l);
                self.set_ac(acv + 8 + k as isize, tp);
            }
            for k in 1..64 {
                let x = &mut self.blocs[ring][o + k];
                if *x != 0 {
                    *x = (*x as i32 * scale) as i16;
                    if !self.pquantizer {
                        *x = (*x as i32 + if *x < 0 { -pq } else { pq }) as i16;
                    }
                }
            }
        } else {
            for k in 0..16 {
                self.set_ac(acv + k, 0);
            }
            if self.ac_pred {
                let (sh, off) = if gauche { (lsh, 0) } else { (tsh, 8) };
                for k in 0..8 {
                    let p = self.ac(acp + off + k);
                    self.set_ac(acv + off + k, p);
                }
                for k in 1..8 {
                    let p = self.ac(acp + off + k as isize) as i32;
                    let mut v = (p * scale) as i16;
                    if !self.pquantizer && v != 0 {
                        v = (v as i32 + if v < 0 { -pq } else { pq }) as i16;
                    }
                    self.blocs[ring][o + (k << sh)] = v;
                }
            }
        }
        Ok(())
    }

    fn ac(&self, i: isize) -> i16 {
        *self.ac_val.get(i as usize).unwrap_or(&0)
    }

    fn set_ac(&mut self, i: isize, v: i16) {
        if let Some(x) = self.ac_val.get_mut(i as usize) {
            *x = v;
        }
    }

    /// `ff_vc1_pred_dc` (profil avancé) : (prédiction, vers la gauche).
    fn pred_dc_avance(&self, n: usize) -> (i32, bool) {
        let mb_pos = (self.mb_x + self.mb_y * self.mb_stride) as isize;
        let q1 = self.qscale_de(mb_pos).abs();
        let dqi = t::ECHELLE_DC[q1.clamp(0, 31) as usize] as i32 - 1;
        if dqi < 0 {
            return (0, false);
        }
        let echelle = |c: i32, q2: i32| -> i32 { ((c as u32).wrapping_mul(t::ECHELLE_DC[q2.clamp(0, 31) as usize] as u32).wrapping_mul(t::DQSCALE[dqi as usize] as u32).wrapping_add(0x20000) as i32) >> 18 };
        let wrap = self.wrap(n);
        let bi = self.block_index[n];
        let (mut a, mut b, mut c) = (self.dc(bi - wrap), self.dc(bi - 1 - wrap), self.dc(bi - 1));
        let (a_avail, c_avail) = (self.a_avail, self.c_avail);
        let ms = self.mb_stride as isize;
        if c_avail && n != 1 && n != 3 {
            let q2 = self.qscale_de(mb_pos - 1).abs();
            if q2 != 0 && q2 != q1 {
                c = echelle(c, q2);
            }
        }
        if a_avail && n != 2 && n != 3 {
            let q2 = self.qscale_de(mb_pos - ms).abs();
            if q2 != 0 && q2 != q1 {
                a = echelle(a, q2);
            }
        }
        if a_avail && c_avail && n != 3 {
            let mut off = mb_pos;
            if n != 1 {
                off -= 1;
            }
            if n != 2 {
                off -= ms;
            }
            let q2 = self.qscale_de(off).abs();
            if q2 != 0 && q2 != q1 {
                b = echelle(b, q2);
            }
        }
        if c_avail && (!a_avail || (a - b).abs() <= (b - c).abs()) {
            (c, true)
        } else if a_avail {
            (a, false)
        } else {
            (0, true)
        }
    }

    /// `vc1_decode_i_block_adv`.
    fn bloc_i_avance(&mut self, ring: usize, b: usize, n: usize, coded: bool, cs: usize, mquant: i32) -> Result<(), Erreur> {
        let quant = mquant.abs();
        let dcdiff = self.dc_diff(n, quant)?;
        let (pred, gauche) = self.pred_dc_avance(n);
        let bi = self.block_index[n];
        let wrap = self.wrap(n);
        let dc = (dcdiff + pred) as i16;
        if let Some(x) = self.dc_val.get_mut((self.base_dc + bi) as usize) {
            *x = dc;
        }
        let scale = if n < 4 { self.y_dc_scale } else { self.c_dc_scale };
        let o = 64 * BLOCK_MAP[b];
        self.blocs[ring][o] = (dc as i32 * scale) as i16;
        let use_pred = self.ac_pred && (self.a_avail || self.c_avail);
        let scale = quant * 2 + if mquant < 0 { 0 } else { self.halfpq };
        let acv = (self.base_dc + bi) * 16;
        let acp = if gauche { acv - 16 } else { acv - 16 * wrap };
        let mb_pos = (self.mb_x + self.mb_y * self.mb_stride) as isize;
        let q1 = self.qscale_de(mb_pos);
        let mut q2 = 0;
        if n == 3 {
            q2 = q1;
        } else if gauche {
            if n == 1 {
                q2 = q1;
            } else if self.c_avail && mb_pos != 0 {
                q2 = self.qscale_de(mb_pos - 1);
            }
        } else if n == 2 {
            q2 = q1;
        } else if self.a_avail && mb_pos >= self.mb_stride as isize {
            q2 = self.qscale_de(mb_pos - self.mb_stride as isize);
        }
        let (lsh, tsh) = self.sh();
        let halfpq = self.halfpq;
        let echelle_q = |q: i32| q.abs() * 2 + if q < 0 { 0 } else { halfpq } - 1;
        if coded {
            let zz: &[u8; 64] = if self.ac_pred {
                if !use_pred && self.fcm == ENTRELACE_IMAGE {
                    Self::zzi()
                } else {
                    self.zz(if gauche { 3 } else { 2 })
                }
            } else if self.fcm != ENTRELACE_IMAGE {
                self.zz(1)
            } else {
                Self::zzi()
            };
            let mut i = 1usize;
            loop {
                let (last, skip, value) = self.ac_coeff(cs)?;
                i += skip;
                if i > 63 {
                    break;
                }
                self.blocs[ring][o + zz[i] as usize] = value as i16;
                i += 1;
                if last {
                    break;
                }
            }
            if use_pred {
                let (sh, off) = if gauche { (lsh, 0) } else { (tsh, 8) };
                let q1e = echelle_q(q1);
                if q1e < 1 {
                    return Err(INVALIDE);
                }
                let q2e = if q2 != 0 { echelle_q(q2) } else { 0 };
                for k in 1..8 {
                    let p = self.ac(acp + off + k as isize) as i32;
                    let add = if q2e != 0 && q1e != q2e { ((p as u32).wrapping_mul(q2e as u32).wrapping_mul(t::DQSCALE[(q1e - 1).clamp(0, 62) as usize] as u32).wrapping_add(0x20000) as i32) >> 18 } else { p };
                    let x = &mut self.blocs[ring][o + (k << sh)];
                    *x = (*x as i32 + add) as i16;
                }
            }
            for k in 1..8 {
                let (l, tp) = (self.blocs[ring][o + (k << lsh)], self.blocs[ring][o + (k << tsh)]);
                self.set_ac(acv + k as isize, l);
                self.set_ac(acv + 8 + k as isize, tp);
            }
            for k in 1..64 {
                let x = &mut self.blocs[ring][o + k];
                if *x != 0 {
                    *x = (*x as i32 * scale) as i16;
                    if !self.pquantizer {
                        *x = (*x as i32 + if *x < 0 { -quant } else { quant }) as i16;
                    }
                }
            }
        } else {
            for k in 0..16 {
                self.set_ac(acv + k, 0);
            }
            if use_pred {
                let (sh, off) = if gauche { (lsh, 0) } else { (tsh, 8) };
                for k in 0..8 {
                    let p = self.ac(acp + off + k);
                    self.set_ac(acv + off + k, p);
                }
                let q1e = echelle_q(q1);
                if q1e < 1 {
                    return Err(INVALIDE);
                }
                let q2e = if q2 != 0 { echelle_q(q2) } else { 0 };
                if q2e != 0 && q1e != q2e {
                    for k in 1..8 {
                        let p = self.ac(acv + off + k) as i32;
                        let v = ((p as u32).wrapping_mul(q2e as u32).wrapping_mul(t::DQSCALE[(q1e - 1).clamp(0, 62) as usize] as u32).wrapping_add(0x20000) as i32) >> 18;
                        self.set_ac(acv + off + k, v as i16);
                    }
                }
                for k in 1..8 {
                    let p = self.ac(acv + off + k as isize) as i32;
                    let mut v = (p * scale) as i16;
                    if !self.pquantizer && v != 0 {
                        v = (v as i32 + if v < 0 { -quant } else { quant }) as i16;
                    }
                    self.blocs[ring][o + (k << sh)] = v;
                }
            }
        }
        Ok(())
    }

    /// Transformée inverse d'un bloc reconstruit.
    fn transformer(&mut self, ring: usize, b: usize) {
        let o = 64 * BLOCK_MAP[b];
        let transpose = self.transpose();
        let bloc: &mut [i16; 64] = (&mut self.blocs[ring][o..o + 64]).try_into().unwrap();
        if transpose {
            transformee_vc1(bloc);
        } else {
            crate::idct::transformer(bloc);
        }
    }

    /// Ensembles de codes des coefficients (luminance, chrominance).
    fn choisir_tables(&mut self) {
        self.codingset = match self.y_ac {
            0 => if self.pqindex <= 8 { 6 } else { 2 },
            1 => 0,
            _ => 4,
        };
        self.codingset2 = match self.c_ac {
            0 => if self.pqindex <= 8 { 7 } else { 3 },
            1 => 1,
            _ => 5,
        };
    }

    fn avancer_anneau(&mut self, n: usize) {
        self.topleft = (self.topleft + 1) % n;
        self.top = (self.top + 1) % n;
        self.left = (self.left + 1) % n;
        self.cur = (self.cur + 1) % n;
    }

    /// `vc1_decode_i_blocks` (profils simple et principal).
    fn macroblocs_i(&mut self) -> Result<(), Erreur> {
        self.choisir_tables();
        self.y_dc_scale = t::ECHELLE_DC[self.pq as usize] as i32;
        self.c_dc_scale = self.y_dc_scale;
        let anneau = self.mb_width + 2;
        self.first_slice_line = true;
        self.mb_y = self.start_mb_y;
        while self.mb_y < self.end_mb_y {
            self.mb_x = 0;
            self.init_block_index();
            while self.mb_x < self.mb_width {
                self.update_block_index();
                let cur = self.cur;
                self.blocs[cur] = [0; 384];
                let mb_pos = self.mb_x + self.mb_y * self.mb_width;
                if let Some(q) = self.qscale.get_mut(mb_pos) {
                    *q = self.pq as i8;
                }
                let mut cbp = vlcs().mb_intra.lire(&mut self.g)? as u32;
                self.ac_pred = self.g.bit();
                for k in 0..6 {
                    let mut val = (cbp >> (5 - k)) & 1;
                    if k < 4 {
                        let (pred, xy) = self.coded_block_pred(k);
                        val ^= pred as u32;
                        if let Some(c) = self.coded_block.get_mut((self.base_cb + xy) as usize) {
                            *c = val as u8;
                        }
                    }
                    cbp |= val << (5 - k);
                    let cs = if k < 4 { self.codingset } else { self.codingset2 };
                    self.bloc_i(cur, k, k, val == 1, cs)?;
                    self.transformer(cur, k);
                }
                if self.s.overlap && self.pq >= 9 {
                    self.recouvrements();
                    if self.rangeredfrm {
                        for v in self.blocs[cur].iter_mut() {
                            *v = (*v as i32 * 2) as i16;
                        }
                    }
                    self.poser(true);
                } else {
                    if self.rangeredfrm {
                        for v in self.blocs[cur].iter_mut() {
                            *v = ((*v as i32 - 64) * 2) as i16;
                        }
                    }
                    self.poser(false);
                }
                if self.s.loop_filter {
                    self.filtre_boucle();
                }
                if self.g.reste() < 0 {
                    return Err(TRONQUE);
                }
                self.avancer_anneau(anneau);
                self.mb_x += 1;
            }
            self.first_slice_line = false;
            self.mb_y += 1;
        }
        Ok(())
    }

    /// `vc1_decode_i_blocks_adv`.
    fn macroblocs_i_avance(&mut self) -> Result<(), Erreur> {
        if self.g.reste() <= 1 {
            return Err(TRONQUE);
        }
        self.choisir_tables();
        let anneau = self.mb_width + 2;
        self.first_slice_line = true;
        self.mb_y = self.start_mb_y;
        if self.start_mb_y > 0 {
            self.mb_x = 0;
            self.init_block_index();
            let debut = self.block_index[0] - self.b8_stride as isize;
            for k in 0..=self.b8_stride as isize {
                if let Some(c) = self.coded_block.get_mut((self.base_cb + debut + k) as usize) {
                    *c = 0;
                }
            }
        }
        while self.mb_y < self.end_mb_y {
            self.mb_x = 0;
            self.init_block_index();
            while self.mb_x < self.mb_width {
                let mut mquant = self.pq;
                self.update_block_index();
                let cur = self.cur;
                self.blocs[cur] = [0; 384];
                let mb_pos = self.mb_x + self.mb_y * self.mb_stride;
                if self.fieldtx.brut {
                    let b = self.g.lire(1) as u8;
                    if let Some(x) = self.fieldtx.v.get_mut(mb_pos) {
                        *x = b;
                    }
                }
                if self.g.reste() <= 1 {
                    return Err(TRONQUE);
                }
                let mut cbp = vlcs().mb_intra.lire(&mut self.g)? as u32;
                self.ac_pred = if self.acpred.brut { self.g.bit() } else { *self.acpred.v.get(mb_pos).unwrap_or(&0) != 0 };
                if self.condover == 2 && self.overflags.brut {
                    let b = self.g.lire(1) as u8;
                    if let Some(x) = self.overflags.v.get_mut(mb_pos) {
                        *x = b;
                    }
                }
                // GET_MQUANT
                if self.dquantfrm {
                    let mut edges = 0;
                    if self.dqprofile == 3 {
                        if self.dqbilevel {
                            mquant = if self.g.bit() { -self.altpq } else { self.pq };
                        } else {
                            let mqdiff = self.g.lire(3) as i32;
                            mquant = if mqdiff != 7 { -self.pq - mqdiff } else { -(self.g.lire(5) as i32) };
                        }
                    }
                    if self.dqprofile == 2 {
                        edges = 1 << self.dqsbedge;
                    } else if self.dqprofile == 1 {
                        edges = (3 << self.dqsbedge) % 15;
                    } else if self.dqprofile == 0 {
                        edges = 15;
                    }
                    if edges & 1 != 0 && self.mb_x == 0 {
                        mquant = -self.altpq;
                    }
                    if edges & 2 != 0 && self.mb_y == 0 {
                        mquant = -self.altpq;
                    }
                    if edges & 4 != 0 && self.mb_x == self.mb_width - 1 {
                        mquant = -self.altpq;
                    }
                    if edges & 8 != 0 && self.mb_y == (self.mb_height >> self.field_mode as u32) - 1 {
                        mquant = -self.altpq;
                    }
                    if mquant == 0 || !(-31..=31).contains(&mquant) {
                        mquant = 1;
                    }
                }
                if let Some(q) = self.qscale.get_mut(mb_pos) {
                    *q = mquant as i8;
                }
                self.y_dc_scale = t::ECHELLE_DC[mquant.unsigned_abs() as usize] as i32;
                self.c_dc_scale = self.y_dc_scale;
                for k in 0..6 {
                    let mut val = (cbp >> (5 - k)) & 1;
                    if k < 4 {
                        let (pred, xy) = self.coded_block_pred(k);
                        val ^= pred as u32;
                        if let Some(c) = self.coded_block.get_mut((self.base_cb + xy) as usize) {
                            *c = val as u8;
                        }
                    }
                    cbp |= val << (5 - k);
                    self.a_avail = !self.first_slice_line || k == 2 || k == 3;
                    self.c_avail = self.mb_x != 0 || k == 1 || k == 3;
                    let cs = if k < 4 { self.codingset } else { self.codingset2 };
                    self.bloc_i_avance(cur, k, k, val == 1, cs, mquant)?;
                    self.transformer(cur, k);
                }
                if self.s.overlap && (self.pq >= 9 || self.condover != 0) {
                    self.recouvrements();
                }
                self.poser(true);
                if self.s.loop_filter {
                    self.filtre_boucle();
                }
                if self.g.reste() < 0 {
                    return Err(TRONQUE);
                }
                self.avancer_anneau(anneau);
                self.mb_x += 1;
            }
            self.first_slice_line = false;
            self.mb_y += 1;
        }
        Ok(())
    }

    // -------------------------------------------------------- recouvrements

    fn recouvrement_actif(&self, mb_pos: isize, voisin: Option<isize>) -> bool {
        if self.pq >= 9 {
            return true;
        }
        if self.s.profil != 3 {
            return false;
        }
        if self.condover == 1 {
            return true;
        }
        let f = |p: isize| *self.overflags.v.get(p as usize).unwrap_or(&0) != 0;
        f(mb_pos) && voisin.is_none_or(f)
    }

    /// `ff_vc1_i_overlap_filter`.
    fn recouvrements(&mut self) {
        let mb_pos = (self.mb_x + self.mb_y * self.mb_stride) as isize;
        let ms = self.mb_stride as isize;
        let entrelace = self.fcm == ENTRELACE_IMAGE;
        let ftx = |s: &Self, p: isize| *s.fieldtx.v.get(p as usize).unwrap_or(&0) != 0;
        for i in 0..6 {
            if self.mb_x == 0 && (i & 5) != 1 {
                continue;
            }
            let interne = (i & 5) == 1;
            if self.recouvrement_actif(mb_pos, if interne { None } else { Some(mb_pos - 1) }) {
                let (gauche, droite) = (if self.mb_x > 0 { self.left } else { self.cur }, self.cur);
                let lf = entrelace && self.mb_x > 0 && ftx(self, mb_pos - 1);
                let rf = entrelace && ftx(self, mb_pos);
                self.h_overlap(gauche, droite, lf, rf, i);
            }
        }
        if !entrelace {
            for i in 0..6 {
                if self.first_slice_line && i & 2 == 0 {
                    continue;
                }
                let interne = i & 2 != 0;
                if self.mb_x > 0 && self.recouvrement_actif(mb_pos - 1, if interne { None } else { Some(mb_pos - 1 - ms) }) {
                    let haut = if self.first_slice_line { self.left } else { self.topleft };
                    self.v_overlap(haut, self.left, i);
                }
                if self.mb_x == self.mb_width - 1 && self.recouvrement_actif(mb_pos, if interne { None } else { Some(mb_pos - ms) }) {
                    let haut = if self.first_slice_line { self.cur } else { self.top };
                    self.v_overlap(haut, self.cur, i);
                }
            }
        }
    }

    /// `vc1_h_overlap_filter` : bords verticaux (gauche et interne).
    fn h_overlap(&mut self, gauche: usize, droite: usize, lf: bool, rf: bool, n: usize) {
        let x = lf != rf;
        let (ls, rs) = (if x { 16 - 8 * lf as usize } else { 8 }, if x { 16 - 8 * rf as usize } else { 8 });
        match n {
            0 => self.h_s_overlap((gauche, 128), (droite, 0), ls, rs, if lf || rf { 0 } else { 1 }),
            1 => self.h_s_overlap((droite, 0), (droite, 128), 8, 8, if rf { 0 } else { 1 }),
            2 => {
                let l = if !lf && rf { (gauche, 128 + 8) } else { (gauche, 192) };
                let r = if lf && !rf { (droite, 8) } else { (droite, 64) };
                self.h_s_overlap(l, r, ls, rs, if lf || rf { 2 } else { 1 });
            }
            3 => self.h_s_overlap((droite, 64), (droite, 192), 8, 8, if rf { 2 } else { 1 }),
            _ => self.h_s_overlap((gauche, 64 * n), (droite, 64 * n), 8, 8, 1),
        }
    }

    fn h_s_overlap(&mut self, (lb, lo): (usize, usize), (rb, ro): (usize, usize), lstride: usize, rstride: usize, flags: u32) {
        let mut rnd1 = if flags & 2 != 0 { 3 } else { 4 };
        let mut rnd2 = 7 - rnd1;
        for i in 0..8 {
            let (li, ri) = (lo + i * lstride, ro + i * rstride);
            if li + 7 >= 384 || ri + 1 >= 384 {
                break;
            }
            let a = self.blocs[lb][li + 6] as i32;
            let b = self.blocs[lb][li + 7] as i32;
            let c = self.blocs[rb][ri] as i32;
            let d = self.blocs[rb][ri + 1] as i32;
            let d1 = a - d;
            let d2 = a - d + b - c;
            self.blocs[lb][li + 6] = ((a * 8 - d1 + rnd1) >> 3) as i16;
            self.blocs[lb][li + 7] = ((b * 8 - d2 + rnd2) >> 3) as i16;
            self.blocs[rb][ri] = ((c * 8 + d2 + rnd1) >> 3) as i16;
            self.blocs[rb][ri + 1] = ((d * 8 + d1 + rnd2) >> 3) as i16;
            if flags & 1 != 0 {
                rnd2 = 7 - rnd2;
                rnd1 = 7 - rnd1;
            }
        }
    }

    /// `vc1_v_overlap_filter` : bords horizontaux (haut et interne).
    fn v_overlap(&mut self, haut: usize, bas: usize, n: usize) {
        let (t_, b_) = match n {
            0 => ((haut, 64), (bas, 0)),
            1 => ((haut, 192), (bas, 128)),
            2 => ((bas, 0), (bas, 64)),
            3 => ((bas, 128), (bas, 192)),
            _ => ((haut, 64 * n), (bas, 64 * n)),
        };
        let (mut rnd1, mut rnd2) = (4, 3);
        for i in 0..8 {
            let (tb, to) = (t_.0, t_.1 + i);
            let (bb, bo) = (b_.0, b_.1 + i);
            let a = self.blocs[tb][to + 48] as i32;
            let b = self.blocs[tb][to + 56] as i32;
            let c = self.blocs[bb][bo] as i32;
            let d = self.blocs[bb][bo + 8] as i32;
            let d1 = a - d;
            let d2 = a - d + b - c;
            self.blocs[tb][to + 48] = ((a * 8 - d1 + rnd1) >> 3) as i16;
            self.blocs[tb][to + 56] = ((b * 8 - d2 + rnd2) >> 3) as i16;
            self.blocs[bb][bo] = ((c * 8 + d2 + rnd1) >> 3) as i16;
            self.blocs[bb][bo + 8] = ((d * 8 + d1 + rnd2) >> 3) as i16;
            rnd2 = 7 - rnd2;
            rnd1 = 7 - rnd1;
        }
    }

    // -------------------------------------------------------- pixels

    /// Pose un bloc de 8 × 8 (saturé, avec le décalage de 128 si `signe`).
    fn poser_bloc(&mut self, ring: usize, b: usize, plan: usize, dest: isize, stride: isize, signe: bool) {
        let o = 64 * BLOCK_MAP[b];
        for y in 0..8 {
            for x in 0..8 {
                let v = self.blocs[ring][o + 8 * y + x] as i32;
                let p = if signe { (v + 128).clamp(0, 255) } else { v.clamp(0, 255) } as u8;
                let i = dest + y as isize * stride + x as isize;
                if i >= 0 {
                    if let Some(px) = self.plans[plan].get_mut(i as usize) {
                        *px = p;
                    }
                }
            }
        }
    }

    /// `vc1_put_blocks_clamped`.
    fn poser(&mut self, signe: bool) {
        let (ls, uvls) = (self.linesize, self.uvlinesize);
        let entrelace = self.fcm == ENTRELACE_IMAGE;
        let d = self.dest;
        if !self.first_slice_line && !entrelace {
            if self.mb_x > 0 {
                for i in 0..6 {
                    let dst = d[0] + ((i as isize & 2) - 4) * 4 * ls + ((i as isize & 1) - 2) * 8;
                    if i > 3 {
                        self.poser_bloc(self.topleft, i, i - 3, d[i - 3] - 8 * uvls - 8, uvls, signe);
                    } else {
                        self.poser_bloc(self.topleft, i, 0, dst, ls, signe);
                    }
                }
            }
            if self.mb_x == self.mb_width - 1 {
                for i in 0..6 {
                    let dst = d[0] + ((i as isize & 2) - 4) * 4 * ls + (i as isize & 1) * 8;
                    if i > 3 {
                        self.poser_bloc(self.top, i, i - 3, d[i - 3] - 8 * uvls, uvls, signe);
                    } else {
                        self.poser_bloc(self.top, i, 0, dst, ls, signe);
                    }
                }
            }
        }
        if self.mb_y == self.end_mb_y - 1 || entrelace {
            let ftx = |s: &Self, p: usize| entrelace && *s.fieldtx.v.get(p).unwrap_or(&0) != 0;
            if self.mb_x > 0 {
                let f = ftx(self, self.mb_y * self.mb_stride + self.mb_x - 1);
                for i in 0..6 {
                    let ii = i as isize;
                    let dst = if f { d[0] + ((ii & 2) >> 1) * ls + ((ii & 1) - 2) * 8 } else { d[0] + (ii & 2) * 4 * ls + ((ii & 1) - 2) * 8 };
                    if i > 3 {
                        self.poser_bloc(self.left, i, i - 3, d[i - 3] - 8, uvls, signe);
                    } else {
                        self.poser_bloc(self.left, i, 0, dst, ls << f as u32, signe);
                    }
                }
            }
            if self.mb_x == self.mb_width - 1 {
                let f = ftx(self, self.mb_y * self.mb_stride + self.mb_x);
                for i in 0..6 {
                    let ii = i as isize;
                    let dst = if f { d[0] + ((ii & 2) >> 1) * ls + (ii & 1) * 8 } else { d[0] + (ii & 2) * 4 * ls + (ii & 1) * 8 };
                    if i > 3 {
                        self.poser_bloc(self.cur, i, i - 3, d[i - 3], uvls, signe);
                    } else {
                        self.poser_bloc(self.cur, i, 0, dst, ls << f as u32, signe);
                    }
                }
            }
        }
    }

    // -------------------------------------------------------- filtre de boucle

    fn px(&self, plan: usize, i: isize) -> i32 {
        if i < 0 {
            return 0;
        }
        *self.plans[plan].get(i as usize).unwrap_or(&0) as i32
    }

    fn set_px(&mut self, plan: usize, i: isize, v: i32) {
        if i >= 0 {
            if let Some(p) = self.plans[plan].get_mut(i as usize) {
                *p = v.clamp(0, 255) as u8;
            }
        }
    }

    /// `vc1_filter_line` : filtre une paire de pixels ; vrai si les trois
    /// autres paires du groupe de quatre doivent l'être aussi.
    fn filtrer_ligne(&mut self, plan: usize, src: isize, stride: isize, pq: i32) -> bool {
        let p = |s: &Self, k: isize| s.px(plan, src + k * stride);
        let mut a0 = (2 * (p(self, -2) - p(self, 1)) - 5 * (p(self, -1) - p(self, 0)) + 4) >> 3;
        let a0_sign = a0 >> 31;
        a0 = (a0 ^ a0_sign) - a0_sign;
        if a0 < pq {
            let a1 = ((2 * (p(self, -4) - p(self, -1)) - 5 * (p(self, -3) - p(self, -2)) + 4) >> 3).abs();
            let a2 = ((2 * (p(self, 0) - p(self, 3)) - 5 * (p(self, 1) - p(self, 2)) + 4) >> 3).abs();
            if a1 < a0 || a2 < a0 {
                let mut clip = p(self, -1) - p(self, 0);
                let clip_sign = clip >> 31;
                clip = ((clip ^ clip_sign) - clip_sign) >> 1;
                if clip != 0 {
                    let a3 = a1.min(a2);
                    let mut d = 5 * (a3 - a0);
                    let mut d_sign = d >> 31;
                    d = ((d ^ d_sign) - d_sign) >> 3;
                    d_sign ^= a0_sign;
                    if d_sign ^ clip_sign == 0 {
                        d = d.min(clip);
                        d = (d ^ d_sign) - d_sign;
                        let (m1, z) = (p(self, -1), p(self, 0));
                        self.set_px(plan, src - stride, m1 - d);
                        self.set_px(plan, src, z + d);
                    }
                    return true;
                }
            }
        }
        false
    }

    /// `vc1_loop_filter` : `len` pixels le long du bord.
    fn filtre_bord(&mut self, plan: usize, src: isize, step: isize, stride: isize, len: usize, pq: i32) {
        let mut s = src;
        for _ in 0..len / 4 {
            if self.filtrer_ligne(plan, s + 2 * step, stride, pq) {
                self.filtrer_ligne(plan, s, stride, pq);
                self.filtrer_ligne(plan, s + step, stride, pq);
                self.filtrer_ligne(plan, s + 3 * step, stride, pq);
            }
            s += step * 4;
        }
    }

    /// Filtre d'un bord horizontal (`vc1_v_loop_filterN`).
    fn filtre_v(&mut self, plan: usize, dst: isize, stride: isize, len: usize) {
        let pq = self.pq;
        self.filtre_bord(plan, dst, 1, stride, len, pq);
    }

    /// Filtre d'un bord vertical (`vc1_h_loop_filterN`).
    fn filtre_h(&mut self, plan: usize, dst: isize, stride: isize, len: usize) {
        let pq = self.pq;
        self.filtre_bord(plan, dst, stride, 1, len, pq);
    }

    /// `vc1_i_v_loop_filter`.
    fn i_v(&mut self, dest: isize, haut: bool, fieldtx: bool, n: usize) {
        if (n & 5) == 1 {
            return;
        }
        if !haut || n & 2 != 0 {
            let (ls, uvls) = (self.linesize, self.uvlinesize);
            let plan = n.saturating_sub(3);
            let dst = if n > 3 { dest } else { dest + (n as isize & 2) * 4 * ls + (n as isize & 1) * 8 };
            if self.fcm == ENTRELACE_IMAGE {
                if n > 3 {
                    self.filtre_v(plan, dst, 2 * uvls, 8);
                    self.filtre_v(plan, dst + uvls, 2 * uvls, 8);
                } else if n < 2 || !fieldtx {
                    self.filtre_v(plan, dst, 2 * ls, 16);
                    self.filtre_v(plan, dst + ls, 2 * ls, 16);
                }
            } else if n > 3 {
                self.filtre_v(plan, dst, uvls, 8);
            } else {
                self.filtre_v(plan, dst, ls, 16);
            }
        }
    }

    /// `vc1_i_h_loop_filter`.
    fn i_h(&mut self, dest: isize, gauche: bool, n: usize) {
        if n & 2 != 0 {
            return;
        }
        if !gauche || (n & 5) == 1 {
            let (ls, uvls) = (self.linesize, self.uvlinesize);
            let plan = n.saturating_sub(3);
            let dst = if n > 3 { dest } else { dest + (n as isize & 2) * 4 * ls + (n as isize & 1) * 8 };
            if self.fcm == ENTRELACE_IMAGE {
                if n > 3 {
                    self.filtre_h(plan, dst, 2 * uvls, 4);
                    self.filtre_h(plan, dst + uvls, 2 * uvls, 4);
                } else {
                    self.filtre_h(plan, dst, 2 * ls, 8);
                    self.filtre_h(plan, dst + ls, 2 * ls, 8);
                }
            } else if n > 3 {
                self.filtre_h(plan, dst, uvls, 8);
            } else {
                self.filtre_h(plan, dst, ls, 16);
            }
        }
    }

    /// `ff_vc1_i_loop_filter` : en retard d'une rangée et d'une colonne sur
    /// les recouvrements.
    fn filtre_boucle(&mut self) {
        let mb_pos = self.mb_x + self.mb_y * self.mb_stride;
        let (ls, uvls) = (self.linesize, self.uvlinesize);
        let d = self.dest;
        let ftx = |s: &Self, p: usize| *s.fieldtx.v.get(p).unwrap_or(&0) != 0;
        let fin_x = self.mb_width - 1;
        if !self.first_slice_line {
            let mut dest = d[0] - 16 * ls - 16;
            let haut = self.mb_y == self.start_mb_y + 1;
            if self.mb_x > 0 {
                let f = ftx(self, mb_pos - self.mb_stride - 1);
                for i in 0..6 {
                    self.i_v(if i > 3 { d[i - 3] - 8 * uvls - 8 } else { dest }, haut, f, i);
                }
            }
            if self.mb_x == fin_x {
                dest += 16;
                let f = ftx(self, mb_pos - self.mb_stride);
                for i in 0..6 {
                    self.i_v(if i > 3 { d[i - 3] - 8 * uvls } else { dest }, haut, f, i);
                }
            }
        }
        if self.mb_y == self.end_mb_y - 1 {
            let mut dest = d[0] - 16;
            let haut = self.first_slice_line;
            if self.mb_x > 0 {
                let f = ftx(self, mb_pos - 1);
                for i in 0..6 {
                    self.i_v(if i > 3 { d[i - 3] - 8 } else { dest }, haut, f, i);
                }
            }
            if self.mb_x == fin_x {
                dest += 16;
                let f = ftx(self, mb_pos);
                for i in 0..6 {
                    self.i_v(if i > 3 { d[i - 3] } else { dest }, haut, f, i);
                }
            }
        }
        if self.mb_y >= self.start_mb_y + 2 {
            let mut dest = d[0] - 32 * ls - 16;
            if self.mb_x > 0 {
                let gauche = self.mb_x == 1;
                for i in 0..6 {
                    self.i_h(if i > 3 { d[i - 3] - 16 * uvls - 8 } else { dest }, gauche, i);
                }
            }
            if self.mb_x == fin_x {
                dest += 16;
                let gauche = self.mb_x == 0;
                for i in 0..6 {
                    self.i_h(if i > 3 { d[i - 3] - 16 * uvls } else { dest }, gauche, i);
                }
            }
        }
        if self.mb_y == self.end_mb_y - 1 {
            if self.mb_y > self.start_mb_y {
                let mut dest = d[0] - 16 * ls - 16;
                if self.mb_x > 0 {
                    let gauche = self.mb_x == 1;
                    for i in 0..6 {
                        self.i_h(if i > 3 { d[i - 3] - 8 * uvls - 8 } else { dest }, gauche, i);
                    }
                }
                if self.mb_x == fin_x {
                    let gauche = self.mb_x == 0;
                    dest += 16;
                    for i in 0..6 {
                        self.i_h(if i > 3 { d[i - 3] - 8 * uvls } else { dest }, gauche, i);
                    }
                }
            }
            let mut dest = d[0] - 16;
            if self.mb_x > 0 {
                let gauche = self.mb_x == 1;
                for i in 0..6 {
                    self.i_h(if i > 3 { d[i - 3] - 8 } else { dest }, gauche, i);
                }
            }
            if self.mb_x == fin_x {
                dest += 16;
                let gauche = self.mb_x == 0;
                for i in 0..6 {
                    self.i_h(if i > 3 { d[i - 3] } else { dest }, gauche, i);
                }
            }
        }
    }
}

/// `vc1_inv_trans_8x8_c` : transformée de VC-1 sur un bloc transposé ; les
/// résultats intermédiaires sont gardés sur 16 bits.
fn transformee_vc1(bloc: &mut [i16; 64]) {
    let mut tmp = [0i16; 64];
    let passe = |s: &dyn Fn(usize) -> i32, arrondi: i32, dernier: bool| -> [i32; 8] {
        let t1 = 12 * (s(0) + s(32)) + arrondi;
        let t2 = 12 * (s(0) - s(32)) + arrondi;
        let t3 = 16 * s(16) + 6 * s(48);
        let t4 = 6 * s(16) - 16 * s(48);
        let (t5, t6, t7, t8) = (t1 + t3, t2 + t4, t2 - t4, t1 - t3);
        let u1 = 16 * s(8) + 15 * s(24) + 9 * s(40) + 4 * s(56);
        let u2 = 15 * s(8) - 4 * s(24) - 16 * s(40) - 9 * s(56);
        let u3 = 9 * s(8) - 16 * s(24) + 4 * s(40) + 15 * s(56);
        let u4 = 4 * s(8) - 9 * s(24) + 15 * s(40) - 16 * s(56);
        let e = dernier as i32;
        [t5 + u1, t6 + u2, t7 + u3, t8 + u4, t8 - u4 + e, t7 - u3 + e, t6 - u2 + e, t5 - u1 + e]
    };
    for i in 0..8 {
        let r = passe(&|k| bloc[i + k] as i32, 4, false);
        for (j, v) in r.iter().enumerate() {
            tmp[8 * i + j] = (v >> 3) as i16;
        }
    }
    for i in 0..8 {
        let r = passe(&|k| tmp[i + k] as i32, 64, true);
        for (j, v) in r.iter().enumerate() {
            bloc[i + 8 * j] = (v >> 7) as i16;
        }
    }
}

/// Paramètres extraits de la configuration et de l'image.
pub(crate) fn decoder(config: &[u8], donnees: &[u8], wmv3: bool, largeur: usize, hauteur: usize) -> Result<Plans, Erreur> {
    let mut s = Sequence::default();
    let mut image: Vec<u8> = donnees.to_vec();
    let mut tranches: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut trame2: Option<Vec<u8>> = None;
    if wmv3 {
        let mut g = LecteurFf::new(config);
        if config.len() < 4 {
            return Err(Erreur::Incoherent("WMV3 : en-tête de séquence (STRUCT_C) absent"));
        }
        sequence_simple(&mut g, &mut s)?;
        s.largeur = largeur;
        s.hauteur = hauteur;
        if s.profil == 3 {
            return Err(non_couvert("profil avancé déclaré dans un en-tête WMV3"));
        }
    } else {
        for (code, u) in unites(config).into_iter().chain(unites(donnees).into_iter().filter(|u| u.0 == SEQUENCE)) {
            let mut g = LecteurFf::new(&u);
            match code {
                SEQUENCE if !s.entree || s.profil != 3 => {
                    sequence_simple(&mut g, &mut s)?;
                    if s.profil != 3 {
                        return Err(non_couvert("en-tête de séquence d'un autre profil"));
                    }
                }
                POINT_D_ENTREE if s.profil == 3 => point_d_entree(&mut g, &mut s),
                _ => {}
            }
        }
        if s.profil != 3 {
            return Err(Erreur::Incoherent("VC-1 : en-tête de séquence absent"));
        }
        if donnees.len() >= 4 && donnees[0] == 0 && donnees[1] == 0 && donnees[2] == 1 {
            // Image à codes de départ.
            let mut vue = false;
            for (code, u) in unites(donnees) {
                match code {
                    IMAGE => {
                        image = u;
                        vue = true;
                    }
                    POINT_D_ENTREE => point_d_entree(&mut LecteurFf::new(&u), &mut s),
                    TRAME => trame2 = Some(u),
                    TRANCHE if trame2.is_none() => {
                        let mby = LecteurFf::new(&u).lire(9) as usize;
                        tranches.push((mby, u));
                    }
                    TRANCHE => {
                        let mby = LecteurFf::new(&u).lire(9) as usize;
                        tranches.push((mby | 1 << 20, u));
                    }
                    _ => {}
                }
            }
            if !vue {
                return Err(Erreur::Incoherent("VC-1 : unité d'image absente"));
            }
        } else if s.interlace && donnees.first().is_some_and(|b| b & 0xC0 == 0xC0) {
            // Trames séparées par un code de départ de trame.
            let m = marqueur(donnees, 0);
            if m + 4 > donnees.len() || donnees[m + 3] != TRAME {
                return Err(Erreur::Incoherent("VC-1 : image entrelacée sans seconde trame"));
            }
            trame2 = Some(desechapper(&donnees[m + 4..]));
            image = desechapper(&donnees[..m]);
        } else {
            image = desechapper(donnees);
        }
        if !s.entree {
            return Err(Erreur::Incoherent("VC-1 : point d'entrée absent"));
        }
    }
    let (l, h) = (s.largeur, s.hauteur);
    if l < 2 || h < 2 || l as u64 * h as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image VC-1"));
    }
    if s.res_sprite {
        return Err(non_couvert("image Windows Media (sprites)"));
    }
    decoder_image(&s, &image, trame2.as_deref(), &tranches, l, h)
}

fn decoder_image<'a>(s: &'a Sequence, image: &'a [u8], trame2: Option<&'a [u8]>, tranches: &'a [(usize, Vec<u8>)], l: usize, h: usize) -> Result<Plans, Erreur> {
    let mb_width = l.div_ceil(16);
    let mb_height_frame = h.div_ceil(16);
    let mb_height_alloc = mb_height_frame.next_multiple_of(2);
    let mb_stride = mb_width + 1;
    let b8_stride = mb_width * 2 + 1;
    let y_size = b8_stride * (2 * mb_height_alloc + 1);
    let c_size = mb_stride * (mb_height_alloc + 1);
    let plan_vide = || PlanBits { v: vec![0u8; mb_stride * mb_height_alloc + 1], brut: false };
    let (pl, ph) = (mb_width * 16, mb_height_alloc * 16);
    let mut c = Contexte {
        s,
        g: LecteurFf::new(image),
        mb_width,
        mb_height: mb_height_frame,
        mb_stride,
        b8_stride,
        fcm: PROGRESSIF,
        field_mode: false,
        second_field: false,
        tff: true,
        pq: 0,
        pqindex: 0,
        halfpq: 0,
        pquantizer: false,
        rangeredfrm: false,
        condover: 0,
        dquantfrm: false,
        dqprofile: 0,
        dqsbedge: 0,
        dqbilevel: false,
        altpq: 0,
        y_ac: 0,
        c_ac: 0,
        dc_table: 0,
        fieldtx: plan_vide(),
        acpred: plan_vide(),
        overflags: plan_vide(),
        codingset: 0,
        codingset2: 0,
        esc3_level: 0,
        esc3_run: 0,
        mb_x: 0,
        mb_y: 0,
        start_mb_y: 0,
        end_mb_y: 0,
        first_slice_line: true,
        block_index: [0; 6],
        dest: [0; 3],
        y_dc_scale: 0,
        c_dc_scale: 0,
        ac_pred: false,
        a_avail: false,
        c_avail: false,
        dc_val: vec![1024i16; y_size + 2 * c_size],
        ac_val: vec![0i16; (y_size + 2 * c_size) * 16],
        coded_block: vec![0u8; y_size + 2 * b8_stride],
        base_dc: b8_stride as isize + 1,
        base_cb: b8_stride as isize + 1,
        qscale: vec![0i8; mb_stride * (mb_height_alloc + 1)],
        blocs: vec![[0i16; 384]; mb_width + 2],
        cur: 0,
        left: 0,
        topleft: 0,
        top: 0,
        plans: [vec![0u8; pl * ph], vec![0u8; pl / 2 * ph / 2], vec![0u8; pl / 2 * ph / 2]],
        linesize: pl as isize,
        uvlinesize: (pl / 2) as isize,
        origine: [0; 3],
    };
    let intra = |t: Type| matches!(t, Type::I | Type::Bi);
    let (premier, second) = if s.profil == 3 { c.entete_avance(h)? } else { (c.entete_simple()?, None) };
    if !intra(premier) && !second.is_some_and(intra) {
        return Err(non_couvert("image prédite (pas une image intra)"));
    }
    if c.mb_height >> c.field_mode as u32 == 0 {
        return Err(INVALIDE);
    }
    let field_mode = c.field_mode;
    let tff = c.tff;
    let mut faites = [false; 2];
    if field_mode {
        c.linesize *= 2;
        c.uvlinesize *= 2;
    }
    let mb_rows = c.mb_height >> field_mode as u32;
    // Première trame (ou image) : sa partie, puis ses tranches.
    let premieres: Vec<&(usize, Vec<u8>)> = tranches.iter().filter(|t| t.0 < 1 << 20).collect();
    let secondes: Vec<&(usize, Vec<u8>)> = tranches.iter().filter(|t| t.0 >= 1 << 20).collect();
    if intra(premier) {
        c.second_field = false;
        decoder_trame(&mut c, &premieres, mb_rows, tff)?;
        faites[0] = true;
    }
    if let (Some(t2), Some(ty2)) = (trame2, second) {
        if intra(ty2) {
            let mut c2 = c.nouvelle_trame(t2);
            c2.second_field = true;
            c2.commun_avance()?;
            decoder_trame(&mut c2, &secondes, mb_rows, tff)?;
            c = c2;
            faites[1] = true;
        }
    }
    let mut plans = std::mem::take(&mut c.plans);
    let mut trame_seule = false;
    if field_mode && !(faites[0] && faites[1]) {
        // Trame manquante : moyenne des lignes voisines de la trame décodée
        // (parité de la trame décodée : 0 en haut).
        let premiere_haut = tff;
        let haut_decode = if faites[0] { premiere_haut } else { !premiere_haut };
        let p = (!haut_decode) as usize;
        trame_seule = true;
        for (plan, larg, haut) in [(0usize, pl, ph), (1, pl / 2, ph / 2), (2, pl / 2, ph / 2)] {
            let v = &mut plans[plan];
            for r in 0..haut / 2 {
                let dst = 2 * r + 1 - p;
                let (a, b) = if p == 1 { (2 * r.saturating_sub(1) + 1, 2 * r + 1) } else { (2 * r, 2 * (r + 1).min(haut / 2 - 1)) };
                for x in 0..larg {
                    v[dst * larg + x] = ((v[a * larg + x] as u16 + v[b * larg + x] as u16).div_ceil(2)) as u8;
                }
            }
        }
    }
    // Recadrage aux dimensions codées.
    let (lc, hc) = (l.div_ceil(2), h.div_ceil(2));
    let mut y = Vec::with_capacity(l * h);
    for r in 0..h {
        y.extend_from_slice(&plans[0][r * pl..r * pl + l]);
    }
    let (mut cb, mut cr) = (Vec::with_capacity(lc * hc), Vec::with_capacity(lc * hc));
    for r in 0..hc {
        cb.extend_from_slice(&plans[1][r * pl / 2..r * pl / 2 + lc]);
        cr.extend_from_slice(&plans[2][r * pl / 2..r * pl / 2 + lc]);
    }
    Ok(Plans { largeur: l, hauteur: h, y, cb, cr, a: Vec::new(), sous_h: 2, sous_v: 2, profondeur: 8, couleurs: s.couleurs, sar: s.sar, trame_seule })
}

impl<'a> Contexte<'a> {
    /// Contexte de la seconde trame : mêmes tableaux, nouvelles données.
    fn nouvelle_trame(self, d: &'a [u8]) -> Contexte<'a> {
        Contexte { g: LecteurFf::new(d), ..self }
    }
}

/// Décode une trame (ou une image progressive ou entrelacée) : sa partie
/// principale puis ses tranches, comme la boucle de `vc1_decode_frame`.
fn decoder_trame<'a>(c: &mut Contexte<'a>, tranches: &[&'a (usize, Vec<u8>)], mb_rows: usize, tff: bool) -> Result<(), Erreur> {
    // Origine des plans : trame du bas une ligne plus bas.
    let bas = c.field_mode && (c.second_field == tff);
    c.origine = if bas { [c.linesize / 2, c.uvlinesize / 2, c.uvlinesize / 2] } else { [0, 0, 0] };
    let debuts: Vec<usize> = tranches.iter().map(|t| (t.0 & 0x1FF) % mb_rows.max(1)).collect();
    for i in 0..=tranches.len() {
        if i > 0 {
            let d: &'a [u8] = &tranches[i - 1].1;
            c.g = LecteurFf::new(d);
            c.g.sauter(9);
            if c.g.bit() {
                // En-tête d'image répété dans la tranche.
                let h = c.mb_height * 16;
                let (ty, _) = c.entete_avance(h)?;
                if !matches!(ty, Type::I | Type::Bi) {
                    return Err(non_couvert("tranche d'une image prédite"));
                }
            }
        }
        c.start_mb_y = if i == 0 { 0 } else { debuts[i - 1] };
        c.end_mb_y = if i == tranches.len() { mb_rows } else { debuts[i].min(mb_rows) };
        if c.end_mb_y <= c.start_mb_y {
            continue;
        }
        c.esc3_level = 0;
        c.cur = 0;
        c.left = c.mb_width + 1; // -1 dans ffmpeg : jamais lu en colonne 0
        c.topleft = 1;
        c.top = 2;
        if c.s.profil == 3 {
            c.macroblocs_i_avance()?;
        } else {
            c.macroblocs_i()?;
        }
    }
    Ok(())
}

/// En-tête de séquence et point d'entrée d'une image (profil avancé), avec
/// leurs codes de départ : la configuration d'un flux qui ne les donne
/// qu'avec certaines images (MPEG-TS). Vide s'il manque l'un des deux.
pub(crate) fn entetes(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut seq, mut ep) = (false, false);
    let mut debut = marqueur(d, 0);
    while debut < d.len() {
        let suivant = marqueur(d, debut + 4);
        match d[debut + 3] {
            SEQUENCE if !seq => {
                out.extend_from_slice(&d[debut..suivant]);
                seq = true;
            }
            POINT_D_ENTREE if seq && !ep => {
                out.extend_from_slice(&d[debut..suivant]);
                ep = true;
            }
            _ => {}
        }
        debut = suivant;
    }
    if seq && ep {
        out
    } else {
        Vec::new()
    }
}

/// Image intra (I, ou BI : intra quoique de type B) d'après les premiers
/// octets de l'image et l'en-tête de séquence (configuration ou image) ;
/// trames séparées : d'après la première trame. `None` : on ne sait pas.
pub(crate) fn est_cle(config: &[u8], d: &[u8], wmv3: bool) -> Option<bool> {
    if wmv3 {
        let mut s = Sequence::default();
        sequence_simple(&mut LecteurFf::new(config), &mut s).ok()?;
        if s.profil == 3 {
            return None;
        }
        let mut g = LecteurFf::new(d);
        if s.finterpflag {
            g.sauter(1);
        }
        g.sauter(2);
        if s.rangered {
            g.sauter(1);
        }
        if g.bit() {
            return Some(false);
        }
        if s.max_b_frames > 0 && !g.bit() {
            // Image B, ou BI (fraction d'index 22) : intra, décodable seule.
            let mut i = g.lire(3);
            if i == 7 {
                i = 7 + g.lire(4);
            }
            return Some(i == 22);
        }
        return Some(true);
    }
    let image = if d.len() >= 4 && d[..3] == [0, 0, 1] { unites(d).into_iter().find(|u| u.0 == IMAGE)?.1 } else { desechapper(&d[..d.len().min(16)]) };
    let mut s = Sequence::default();
    for (code, u) in unites(config).into_iter().chain(unites(d).into_iter().filter(|u| u.0 == SEQUENCE)) {
        if code == SEQUENCE {
            sequence_simple(&mut LecteurFf::new(&u), &mut s).ok()?;
        }
    }
    if s.profil != 3 {
        return None;
    }
    let mut g = LecteurFf::new(&image);
    let fcm = if s.interlace { decode012(&mut g) } else { 0 };
    if fcm == ENTRELACE_TRAMES {
        // Première trame I (paires I/I, I/P) ou BI (BI/B, BI/BI).
        let fp = g.lire(3);
        return Some(matches!(fp, 0 | 1 | 6 | 7));
    }
    // I, ou BI : intra, décodable seule.
    Some(matches!(g.unaire(false, 4), 2 | 3))
}

#[cfg(test)]
mod essais {
    use super::*;

    #[derive(Default)]
    struct Bits(Vec<bool>);

    impl Bits {
        fn n(mut self, v: u32, l: u32) -> Self {
            for k in (0..l).rev() {
                self.0.push((v >> k) & 1 == 1);
            }
            self
        }
        fn octets(&self) -> Vec<u8> {
            self.0.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (k, &b)| a | (b as u8) << (7 - k))).collect()
        }
    }

    /// STRUCT_C du profil principal.
    fn struct_c(sprite: bool, x8: bool, multires: bool, bimages: u32) -> Vec<u8> {
        Bits::default()
            .n(1, 2)
            .n(0, 1)
            .n(sprite as u32, 1)
            .n(5, 3)
            .n(10, 5)
            .n(1, 1)
            .n(x8 as u32, 1)
            .n(multires as u32, 1)
            .n(1, 1)
            .n(1, 1)
            .n(0, 1)
            .n(0, 2)
            .n(0, 1)
            .n(0, 1)
            .n(0, 1)
            .n(0, 1)
            .n(0, 1)
            .n(bimages, 3)
            .n(0, 2)
            .n(0, 1)
            .n(1, 1)
            .n(0x402F, 16)
            .octets()
    }

    #[test]
    fn desechappement_et_unites() {
        assert_eq!(desechapper(&[0, 0, 3, 1, 9]), vec![0, 0, 1, 9]);
        assert_eq!(desechapper(&[0, 0, 3, 4, 9]), vec![0, 0, 3, 4, 9]);
        assert_eq!(desechapper(&[0, 0, 3, 0, 0, 3, 1]), vec![0, 0, 0, 0, 1]);
        assert_eq!(desechapper(&[0, 0, 3]), vec![0, 0, 3]);
        assert_eq!(desechapper(&[0, 0, 3, 3, 7]), vec![0, 0, 3, 7]);
        let d = [0x24, 0, 0, 1, 0x0F, 7, 0, 0, 3, 2, 0, 0, 1, 0x0E, 8, 0, 0, 1, 0x0D, 9, 9];
        let u = unites(&d);
        assert_eq!(u, vec![(0x0F, vec![7, 0, 0, 2]), (0x0E, vec![8]), (0x0D, vec![9, 9])]);
        assert_eq!(entetes(&d), d[1..15].to_vec());
        assert!(entetes(&d[1..13]).is_empty());
    }

    #[test]
    fn transformee_terme_continu() {
        for dc in [-3000i16, -64, -1, 0, 1, 100, 2047] {
            let mut b = [0i16; 64];
            b[0] = dc;
            transformee_vc1(&mut b);
            let p = (12 * dc as i32 + 4) >> 3;
            for (i, &v) in b.iter().enumerate() {
                let e = (i / 8 >= 4) as i32;
                assert_eq!(v as i32, (12 * p + 64 + e) >> 7, "{dc} {i}");
            }
        }
    }

    #[test]
    fn proportions_et_couleurs_de_la_sequence() {
        // Profil avancé 4:2:0, 64 × 48, extension d'affichage : (proportions, couleurs).
        let seq = |ar: Option<(u32, u32, u32)>, couleurs: Option<(u32, u32, u32)>| {
            let mut b = Bits::default().n(2, 3).n(1, 2).n(0, 8).n(0, 1).n(31, 12).n(23, 12).n(0, 4).n(1, 1).n(0, 1).n(1, 1).n(31, 14).n(47, 14);
            b = match ar {
                Some((i, x, y)) => {
                    b = b.n(1, 1).n(i, 4);
                    if i == 15 {
                        b = b.n(x - 1, 8).n(y - 1, 8);
                    }
                    b
                }
                None => b.n(0, 1),
            };
            b = b.n(0, 1);
            b = match couleurs {
                Some((p, t, m)) => b.n(1, 1).n(p, 8).n(t, 8).n(m, 8),
                None => b.n(0, 1),
            };
            let o = b.n(0, 1).n(0, 16).octets();
            let mut g = LecteurFf::new(&o);
            let mut s = Sequence::default();
            sequence_avancee(&mut g, &mut s).unwrap();
            (s.sar, s.couleurs.map(|c| (c.primaires, c.transfert, c.matrice)), (s.max_l, s.max_h))
        };
        assert_eq!(seq(Some((4, 0, 0)), Some((1, 1, 1))), (Some((16, 11)), Some((1, 1, 1)), (64, 48)));
        assert_eq!(seq(Some((13, 0, 0)), Some((5, 4, 6))).0, Some((160, 99)));
        assert_eq!(seq(Some((15, 10, 11)), Some((5, 4, 6))).1, Some((5, 4, 6)));
        assert_eq!(seq(Some((15, 10, 11)), None), (Some((10, 11)), None, (64, 48)));
        // Sans indice, ou indice 14 : d'après la taille d'affichage (32 × 48 pour 64 × 48).
        assert_eq!(seq(None, Some((1, 1, 3))), (Some((48 * 32, 64 * 48)), Some((1, 1, 2)), (64, 48)));
        assert_eq!(seq(Some((14, 0, 0)), Some((1, 1, 7))).0, Some((48 * 32, 64 * 48)));
    }

    #[test]
    fn refus_nommes() {
        let refus = |config: &[u8], image: &[u8], wmv3: bool, quoi: &str| match decoder(config, image, wmv3, 64, 48) {
            Err(Erreur::CodecNonCouvert(m)) => assert!(m.contains(quoi), "{m}"),
            r => panic!("{quoi} : {:?}", r.map(|p| p.largeur)),
        };
        // Image I du profil principal : FRMCNT, PTYPE, BF, PQINDEX 9, puis X8 / RESPIC.
        let i = |extra: (u32, u32)| Bits::default().n(0, 2).n(0, 1).n(0, 7).n(9, 5).n(extra.0, extra.1).n(0, 16).octets();
        refus(&struct_c(false, true, false, 0), &i((1, 1)), true, "X8");
        refus(&struct_c(false, false, true, 0), &i((2, 2)), true, "RESPIC");
        refus(&struct_c(true, false, false, 0), &i((0, 0)), true, "sprites");
        // Image P : refusée, et dite non clé.
        let p = Bits::default().n(0, 2).n(1, 1).n(0, 20).octets();
        refus(&struct_c(false, false, false, 0), &p, true, "prédite");
        let sc = struct_c(false, false, false, 2);
        let (img_i, img_b, img_bi) = (Bits::default().n(0, 2).n(0, 1).n(1, 1).n(0, 8).octets(), Bits::default().n(0, 2).n(0, 1).n(0, 1).n(3, 3).n(0, 8).octets(), Bits::default().n(0, 2).n(0, 2).n(7, 3).n(15, 4).octets());
        assert_eq!([est_cle(&sc, &p, true), est_cle(&sc, &img_i, true), est_cle(&sc, &img_b, true), est_cle(&sc, &img_bi, true)], [Some(false), Some(true), Some(false), Some(true)]);
        // Profil avancé : chrominance, PSF, puis pan-scan au point d'entrée.
        let seq = |chroma: u32, psf: u32| {
            let mut v = vec![0, 0, 1, 0x0F];
            v.extend(Bits::default().n(3, 2).n(2, 3).n(chroma, 2).n(0, 8).n(0, 1).n(31, 12).n(23, 12).n(0, 4).n(1, 1).n(psf, 1).n(0, 1).n(0, 1).n(1, 8).octets());
            v
        };
        let ep = |panscan: u32| {
            let mut v = vec![0, 0, 1, 0x0E];
            v.extend(Bits::default().n(0, 2).n(panscan, 1).n(0, 1).n(1, 1).n(1, 1).n(0, 1).n(0, 2).n(0, 1).n(0, 1).n(0, 2).n(0, 1).n(0, 1).n(0, 1).n(1, 8).octets());
            v
        };
        let image = {
            let mut v = vec![0, 0, 1, 0x0D];
            v.extend(Bits::default().n(0b110, 3).n(0, 30).octets());
            v
        };
        // Images I et BI (code unaire 110, 1110), P et B ; trames : la première
        // I (paires I/I, I/P) ou BI (BI/B, BI/BI) ; tout sans code de départ.
        let cfg = [seq(1, 0), ep(0)].concat();
        let ptype = |code: u32, l: u32| Bits::default().n(code, l).n(0, 30).octets();
        assert_eq!([0b0, 0b10, 0b110, 0b1110].map(|c| est_cle(&cfg, &ptype(c, if c == 0 { 1 } else { 32 - c.leading_zeros() }), false)), [Some(false), Some(false), Some(true), Some(true)]);
        let entrelace = {
            let mut v = vec![0, 0, 1, 0x0F];
            v.extend(Bits::default().n(3, 2).n(2, 3).n(1, 2).n(0, 8).n(0, 1).n(31, 12).n(23, 12).n(0, 1).n(1, 1).n(0, 2).n(0, 1).n(0, 1).n(0, 1).n(1, 8).octets());
            [v, ep(0)].concat()
        };
        let trames = |fp: u32| Bits::default().n(0b11, 2).n(fp, 3).n(0, 30).octets();
        assert_eq!((0..8).map(|fp| est_cle(&entrelace, &trames(fp), false)).collect::<Vec<_>>(), [true, true, false, false, false, false, true, true].map(Some));
        refus(&[seq(2, 0), ep(0)].concat(), &image, false, "4:2:0");
        refus(&[seq(1, 1), ep(0)].concat(), &image, false, "PSF");
        refus(&[seq(1, 0), ep(1)].concat(), &image, false, "pan-scan");
        assert_eq!(est_cle(&[seq(1, 0), ep(0)].concat(), &image, false), Some(true));
    }
}

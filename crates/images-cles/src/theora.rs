//! Images clés Theora (Xiph.Org, dérivé de VP3 ; Ogg, Matroska), en Rust sûr.
//!
//! Theora est défini au bit près : arbres de Huffman, quantificateurs et
//! limites du filtre de boucle viennent du troisième en-tête (« tables »),
//! que le conteneur transmet avec l'image (`config`). Une image clé ne
//! dépend de rien d'autre : tous ses blocs sont intra, codés dans l'ordre de
//! Hilbert à l'intérieur de chaque superbloc de 32 × 32, plan par plan.
//!
//! Écrit d'après le décodeur de ffmpeg (`vp3.c`, `vp3dsp.c`), qu'il suit pas
//! à pas, jusque dans ses écarts : jetons rangés par rang de coefficient sur
//! 16 bits (une très longue fin de bloc y déborde), coefficients et termes
//! continus multipliés puis tronqués à 16 bits, transformée sur 16 bits
//! entre ses deux passes, arrêt sur la fin des données sans erreur.
//! L'image est reconstruite dans l'orientation de Theora (première rangée en
//! bas), filtrée bloc par bloc dans l'ordre du balayage, retournée, puis
//! recadrée à la région d'image de l'en-tête comme le fait ffmpeg : le
//! décalage vertical sur 8 bits, et le décalage horizontal ramené à un
//! multiple de 32 octets par plan (`av_frame_apply_cropping` sans
//! `AV_CODEC_FLAG_UNALIGNED`), la largeur gardant alors la marge de gauche.
//!
//! Refusés, par une erreur explicite : les flux antérieurs à la version
//! 3.2.0 (alpha de 2003-2004, tables par défaut de VP3) et le format de pixels
//! réservé.

use crate::bits::LecteurFf;
use crate::couleurs::Couleurs;
use crate::tables_theora as t;
use crate::vlc::VlcLong;
use crate::{Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("Theora : {quoi}"))
}

const INVALIDE: Erreur = Erreur::Incoherent("Theora : en-têtes ou image invalides");

/// Les trois paquets d'en-tête de la configuration : longueurs sur 32 bits
/// (Ogg, par cette crate), laçage de Xiph (Matroska) ou longueurs sur
/// 16 bits (extradata de ffmpeg).
pub(crate) fn paquets(config: &[u8]) -> Result<[&[u8]; 3], Erreur> {
    let mut v: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    if config.first() == Some(&2) {
        // Laçage : tailles des deux premiers paquets, le troisième jusqu'au bout.
        i = 1;
        let mut tailles = [0usize; 2];
        for t in &mut tailles {
            loop {
                let b = *config.get(i).ok_or(INVALIDE)?;
                i += 1;
                *t += b as usize;
                if b < 255 {
                    break;
                }
            }
        }
        for n in tailles {
            v.push(config.get(i..i + n).ok_or(INVALIDE)?);
            i += n;
        }
        v.push(&config[i..]);
    } else {
        let seize = config.len() >= 9 && config[2] == 0x80 && &config[3..9] == b"theora";
        let l = if seize { 2 } else { 4 };
        while v.len() < 3 && i + l <= config.len() {
            let n = config[i..i + l].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
            i += l;
            v.push(config.get(i..i + n).ok_or(INVALIDE)?);
            i += n;
        }
    }
    let mut out: [&[u8]; 3] = [&[]; 3];
    for p in v {
        let k = match p.first() {
            Some(0x80) => 0,
            Some(0x81) => 1,
            Some(0x82) => 2,
            _ => continue,
        };
        if p.get(1..7) == Some(b"theora") {
            out[k] = p;
        }
    }
    if out[0].is_empty() || out[2].is_empty() {
        return Err(non_couvert("en-têtes d'identification ou de tables absents"));
    }
    Ok(out)
}

/// En-tête d'identification.
pub(crate) struct Entete {
    pub version: u32,
    /// Taille de l'image codée (multiple de 16).
    pub largeur: usize,
    pub hauteur: usize,
    pub visible_l: usize,
    pub visible_h: usize,
    /// Décalages de ffmpeg : à gauche, et depuis le haut sur 8 bits.
    pub decalage_x: usize,
    pub decalage_y: usize,
    pub sar: Option<(u32, u32)>,
    pub espace: u8,
    /// Sous-échantillonnage de la chrominance (log2) : (0, 0), (1, 0) ou (1, 1).
    pub sx: u32,
    pub sy: u32,
}

fn log2(x: u32) -> u32 {
    if x == 0 {
        0
    } else {
        31 - x.leading_zeros()
    }
}

pub(crate) fn entete(p: &[u8]) -> Result<Entete, Erreur> {
    let mut g = LecteurFf::new(p);
    g.sauter(7 * 8);
    if g.reste() < 206 {
        return Err(INVALIDE);
    }
    let version = g.lire(24);
    if version < 0x030200 {
        return Err(non_couvert(&format!("version {}.{}.{} antérieure à 3.2.0", version >> 16, (version >> 8) & 255, version & 255)));
    }
    let largeur = (g.lire(16) as usize) << 4;
    let hauteur = (g.lire(16) as usize) << 4;
    let visible_l = g.lire(24) as usize;
    let visible_h = g.lire(24) as usize;
    let ox = g.lire(8) as usize;
    let oy = g.lire(8) as usize;
    // av_image_check_size, puis les bornes de ffmpeg.
    let taille_ok = visible_l > 0 && visible_h > 0 && (visible_l as u64 + 128) * (visible_h as u64 + 128) < (i32::MAX / 8) as u64;
    if !taille_ok || visible_l + ox > largeur || visible_h + oy > hauteur || visible_l < 18 {
        return Err(INVALIDE);
    }
    g.sauter(64); // cadence
    let (pn, pd) = (g.lire(24), g.lire(24));
    let espace = g.lire(8) as u8;
    g.sauter(24 + 6 + 5); // débit, qualité, fréquence des images clés
    let (sx, sy) = match g.lire(2) {
        0 => (1, 1),
        2 => (1, 0),
        3 => (0, 0),
        _ => return Err(non_couvert("format de pixels réservé")),
    };
    if largeur < 18 || largeur as u64 * hauteur as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image Theora"));
    }
    let sar = (pn > 0 && pd > 0).then(|| reduire(pn, pd));
    Ok(Entete { version, largeur, hauteur, visible_l, visible_h, decalage_x: ox, decalage_y: (hauteur - visible_h - oy) as u8 as usize, sar, espace, sx, sy })
}

fn reduire(a: u32, b: u32) -> (u32, u32) {
    let (mut x, mut y) = (a, b);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    (a / x, b / x)
}

/// Troisième en-tête : limites du filtre, quantificateurs, arbres de Huffman.
pub(crate) struct Tables {
    limites: [u8; 64],
    ac: [u32; 64],
    dc: [u32; 64],
    matrices: Vec<[u8; 64]>,
    /// [intra/inter][plan] : nombre de plages, tailles, matrices de base.
    qr_nombre: [[usize; 3]; 2],
    qr_taille: [[[u32; 64]; 3]; 2],
    qr_base: [[[usize; 65]; 3]; 2],
    /// 80 arbres : codes (longueur ≥ 1) et le jeton de chacun.
    huffman: Vec<(VlcLong, Vec<u8>)>,
}

/// Feuilles d'un arbre de Huffman dans l'ordre de lecture : (longueur, jeton).
fn arbre(g: &mut LecteurFf, longueur: u32, feuilles: &mut Vec<(u8, u8)>) -> Result<(), Erreur> {
    if g.bit() {
        if feuilles.len() >= 32 {
            return Err(INVALIDE);
        }
        feuilles.push((longueur as u8, g.lire(5) as u8));
        Ok(())
    } else {
        if longueur >= 31 {
            return Err(INVALIDE);
        }
        arbre(g, longueur + 1, feuilles)?;
        arbre(g, longueur + 1, feuilles)
    }
}

pub(crate) fn tables(p: &[u8]) -> Result<Tables, Erreur> {
    let mut g = LecteurFf::new(p);
    g.sauter(7 * 8);
    let mut limites = [0u8; 64];
    let n = g.lire(3);
    if n > 0 {
        for l in &mut limites {
            *l = g.lire(n) as u8;
        }
    }
    let mut ac = [0u32; 64];
    let n = g.lire(4) + 1;
    for a in &mut ac {
        *a = g.lire(n);
    }
    let mut dc = [0u32; 64];
    let n = g.lire(4) + 1;
    for d in &mut dc {
        *d = g.lire(n);
    }
    let nm = g.lire(9) as usize + 1;
    if nm > 384 {
        return Err(INVALIDE);
    }
    let mut matrices = vec![[0u8; 64]; nm];
    for m in &mut matrices {
        for x in m.iter_mut() {
            *x = g.lire(8) as u8;
        }
    }
    let mut qr_nombre = [[0usize; 3]; 2];
    let mut qr_taille = [[[0u32; 64]; 3]; 2];
    let mut qr_base = [[[0usize; 65]; 3]; 2];
    for inter in 0..2 {
        for plan in 0..3 {
            let nouveau = if inter > 0 || plan > 0 { g.bit() } else { true };
            if !nouveau {
                let (qtj, plj) = if inter == 1 && g.bit() { (0, plan) } else { ((3 * inter + plan - 1) / 3, (plan + 2) % 3) };
                qr_nombre[inter][plan] = qr_nombre[qtj][plj];
                qr_taille[inter][plan] = qr_taille[qtj][plj];
                qr_base[inter][plan] = qr_base[qtj][plj];
            } else {
                let (mut qri, mut qi) = (0usize, 0u32);
                loop {
                    let i = g.lire(log2(nm as u32 - 1) + 1) as usize;
                    if i >= nm {
                        return Err(INVALIDE);
                    }
                    qr_base[inter][plan][qri] = i;
                    if qi >= 63 {
                        break;
                    }
                    let i = g.lire(log2(63 - qi) + 1) + 1;
                    qr_taille[inter][plan][qri] = i;
                    qri += 1;
                    qi += i;
                }
                if qi > 63 {
                    return Err(INVALIDE);
                }
                qr_nombre[inter][plan] = qri;
            }
        }
    }
    let mut huffman = Vec::with_capacity(80);
    for _ in 0..80 {
        let mut feuilles = Vec::new();
        arbre(&mut g, 0, &mut feuilles)?;
        // Codes dans l'ordre des feuilles (ff_vlc_init_from_lengths) ; une
        // feuille de longueur nulle (arbre réduit à elle) n'a pas de code.
        let mut code = 0u64;
        let (mut codes, mut jetons) = (Vec::new(), Vec::new());
        for &(l, j) in &feuilles {
            if l == 0 {
                continue;
            }
            codes.push(((code >> (32 - l)) as u32, l));
            jetons.push(j);
            code += 1u64 << (32 - l);
        }
        huffman.push((VlcLong::new(&codes), jetons));
    }
    Ok(Tables { limites, ac, dc, matrices, qr_nombre, qr_taille, qr_base, huffman })
}

/// Code des plages de superblocs, valeurs 1 à 34.
fn vlc_plages() -> VlcLong {
    let mut code = 0u64;
    let mut codes = Vec::new();
    for &l in &t::PLAGE_SB {
        codes.push(((code >> (32 - l)) as u32, l));
        code += 1u64 << (32 - l as u32);
    }
    VlcLong::new(&codes)
}

const TRANSPOSE: fn(usize) -> usize = |x| (x >> 3) | ((x & 7) << 3);

/// Matrices de quantification intra par plan pour le quantificateur `qi`,
/// rangées comme ffmpeg (transposées) ; le terme continu est celui de `qi0`.
fn quantification(tb: &Tables, qi: u32, qi0: u32) -> [[i16; 64]; 3] {
    let calculer = |qi: u32, plan: usize| -> [i16; 64] {
        let mut m = [0i16; 64];
        let (n, tailles, bases) = (tb.qr_nombre[0][plan], &tb.qr_taille[0][plan], &tb.qr_base[0][plan]);
        let (mut somme, mut qri) = (0u32, 0usize);
        while qri < n {
            somme += tailles[qri];
            if qi <= somme {
                break;
            }
            qri += 1;
        }
        let qri = qri.min(63);
        let taille = tailles[qri].max(1) as i64;
        let debut = somme as i64 - tailles[qri] as i64;
        let (bmi, bmj) = (&tb.matrices[bases[qri]], &tb.matrices[bases[qri + 1].min(tb.matrices.len() - 1)]);
        for i in 0..64 {
            let coeff = (2 * (somme as i64 - qi as i64) * bmi[i] as i64 - 2 * (debut - qi as i64) * bmj[i] as i64 + taille) / (2 * taille);
            let qmin = 8i64 << (i == 0) as u32;
            let echelle = if i == 0 { tb.dc[qi as usize] } else { tb.ac[qi as usize] } as i64;
            m[TRANSPOSE(i)] = ((echelle * coeff) / 100 * 4).clamp(qmin, 4096) as i16;
        }
        m
    };
    let mut q = [[0i16; 64]; 3];
    for (plan, m) in q.iter_mut().enumerate() {
        *m = calculer(qi, plan);
        m[0] = calculer(qi0, plan)[0];
    }
    q
}

/// Coefficient d'un jeton selon ses bits de complément.
fn coefficient(jeton: usize, bits: u32) -> i16 {
    if (17..=22).contains(&jeton) {
        let n = 1u32 << (t::COEFF_BITS[jeton] - 1);
        let base = t::COEFF_BASE[jeton - 17];
        if bits < n {
            base + bits as i16
        } else {
            -(base + (bits - n) as i16)
        }
    } else {
        *t::COEFF_CONSTANTS[jeton].get(bits as usize).unwrap_or(&0)
    }
}

/// État du décodage des jetons, comme dans ffmpeg.
struct Jetons<'a> {
    /// Tous les jetons, rang de coefficient après rang, plan après plan.
    v: Vec<i16>,
    /// Début de la liste (plan, rang), puis position de lecture.
    pos: [[usize; 64]; 3],
    /// Blocs qui atteignent chaque rang, par plan.
    nombre: [[i32; 64]; 3],
    /// Blocs codés de chaque plan, dans l'ordre de codage.
    liste: [&'a [usize]; 3],
    dc: Vec<i16>,
}

impl Jetons<'_> {
    fn lire(&self, i: usize) -> i16 {
        *self.v.get(i).unwrap_or(&0)
    }

    /// `unpack_vlcs` : jetons du rang `rang` du plan `plan`.
    fn rang(&mut self, g: &mut LecteurFf, table: &(VlcLong, Vec<u8>), rang: usize, plan: usize, mut fin: i64) -> Result<i64, Erreur> {
        self.pos[plan][rang] = self.v.len();
        let n = self.nombre[plan][rang] as i64;
        if n < 0 {
            return Err(INVALIDE);
        }
        let (mut ci, mut finis);
        if fin > n {
            ci = n;
            finis = n;
            fin -= n;
        } else {
            ci = fin;
            finis = fin;
            fin = 0;
        }
        if finis > 0 {
            self.v.push((finis << 2) as i16);
        }
        while ci < n && g.reste() > 0 {
            let jeton = table.1[table.0.lire(g)?] as usize;
            if jeton <= 6 {
                let (base, bits) = t::FIN_DE_BLOC[jeton];
                fin = base as i64 + if bits > 0 { g.lire(bits as u32) as i64 } else { 0 };
                if fin == 0 {
                    fin = i32::MAX as i64;
                }
                if fin > n - ci {
                    self.v.push(((n - ci) << 2) as i16);
                    finis += n - ci;
                    fin -= n - ci;
                    ci = n;
                } else {
                    self.v.push((fin << 2) as i16);
                    finis += fin;
                    ci += fin;
                    fin = 0;
                }
            } else {
                let b = t::COEFF_BITS[jeton];
                let coeff = coefficient(jeton, if b > 0 { g.lire(b as u32) } else { 0 });
                let mut zeros = t::ZEROS_BASE[jeton] as usize;
                if t::ZEROS_BITS[jeton] > 0 {
                    zeros += g.lire(t::ZEROS_BITS[jeton] as u32) as usize;
                }
                if zeros > 0 {
                    self.v.push((coeff as i32 * 512 + ((zeros as i32) << 2) + 1) as i16);
                } else {
                    if rang == 0 {
                        let f = self.liste[plan][ci as usize];
                        self.dc[f] = coeff;
                    }
                    self.v.push((coeff as i32 * 4 + 2) as i16);
                }
                let zeros = zeros.min(64 - rang);
                for i in rang + 1..=(rang + zeros).min(63) {
                    self.nombre[plan][i] -= 1;
                }
                ci += 1;
            }
        }
        if finis > 0 {
            for i in rang + 1..64 {
                self.nombre[plan][i] = self.nombre[plan][i].wrapping_sub(finis as i32);
            }
        }
        Ok(fin)
    }

    /// `vp3_dequant` : coefficients du bloc suivant du plan, déquantifiés.
    fn bloc(&mut self, plan: usize, q: &[i16; 64], dc0: i16, dc: i16, bloc: &mut [i16; 64]) {
        let mut i = 0usize;
        loop {
            let p = self.pos[plan][i];
            let jeton = self.lire(p) as i32;
            match jeton & 3 {
                0 => {
                    let j = jeton - 1;
                    if j < 4 {
                        self.pos[plan][i] += 1;
                    } else if let Some(x) = self.v.get_mut(p) {
                        *x = (j & !3) as i16;
                    }
                    break;
                }
                1 => {
                    self.pos[plan][i] += 1;
                    i += ((jeton >> 2) & 0x7f) as usize;
                    if i > 63 {
                        return;
                    }
                    let k = TRANSPOSE(t::ZIGZAG[i] as usize);
                    bloc[k] = ((jeton >> 9) * q[k] as i32) as i16;
                    i += 1;
                }
                2 => {
                    let k = TRANSPOSE(t::ZIGZAG[i] as usize);
                    bloc[k] = ((jeton >> 2) * q[k] as i32) as i16;
                    self.pos[plan][i] += 1;
                    i += 1;
                }
                _ => return,
            }
            if i >= 64 {
                break;
            }
        }
        bloc[0] = (dc as i32 * dc0 as i32) as i16;
    }
}

/// Prédiction du terme continu d'un plan (tous ses blocs intra).
fn predire_dc(dc: &mut [i16], debut: usize, l: usize, h: usize) {
    const POIDS: [[i32; 4]; 16] = [
        [0, 0, 0, 0],
        [0, 0, 0, 128],
        [0, 0, 128, 0],
        [0, 0, 53, 75],
        [0, 128, 0, 0],
        [0, 64, 0, 64],
        [0, 128, 0, 0],
        [0, 0, 53, 75],
        [128, 0, 0, 0],
        [0, 0, 0, 128],
        [64, 0, 64, 0],
        [0, 0, 53, 75],
        [0, 128, 0, 0],
        [-104, 116, 0, 116],
        [24, 80, 24, 0],
        [-104, 116, 0, 116],
    ];
    let (mut vul, mut vu, mut vur, mut vl) = (0i32, 0i32, 0i32, 0i32);
    let mut dernier = 0i16;
    for y in 0..h {
        for x in 0..l {
            let i = debut + y * l + x;
            let mut masque = 0usize;
            if x > 0 {
                vl = dc[i - 1] as i32;
                masque |= 1;
            }
            if y > 0 {
                vu = dc[i - l] as i32;
                masque |= 4;
                if x > 0 {
                    vul = dc[i - l - 1] as i32;
                    masque |= 8;
                }
                if x + 1 < l {
                    vur = dc[i - l + 1] as i32;
                    masque |= 2;
                }
            }
            let pred = if masque == 0 {
                dernier as i32
            } else {
                let w = POIDS[masque];
                let mut p = (w[0] * vul + w[1] * vu + w[2] * vur + w[3] * vl) / 128;
                if masque == 15 || masque == 13 {
                    if (p - vu).abs() > 128 {
                        p = vu;
                    } else if (p - vl).abs() > 128 {
                        p = vl;
                    } else if (p - vul).abs() > 128 {
                        p = vul;
                    }
                }
                p
            };
            dc[i] = (dc[i] as i32 + pred) as i16;
            dernier = dc[i];
        }
    }
}

#[inline]
fn mul(a: i32, b: i32) -> i32 {
    ((a as u32).wrapping_mul(b as u32) as i32) >> 16
}

const C1: i32 = 64277;
const C2: i32 = 60547;
const C3: i32 = 54491;
const C4: i32 = 46341;
const C5: i32 = 36410;
const C6: i32 = 25080;
const C7: i32 = 12785;

/// Transformée inverse de VP3 (`idct` de `vp3dsp.c`, type « put ») : bloc
/// transposé, intermédiaires sur 16 bits, écrite avec le décalage de 128.
pub(crate) fn idct_poser(bloc: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize) {
    for i in 0..8 {
        let ip = |k: usize| bloc[k * 8 + i] as i32;
        if (0..8).any(|k| ip(k) != 0) {
            let a = mul(C1, ip(1)).wrapping_add(mul(C7, ip(7)));
            let b = mul(C7, ip(1)).wrapping_sub(mul(C1, ip(7)));
            let c = mul(C3, ip(3)).wrapping_add(mul(C5, ip(5)));
            let d = mul(C3, ip(5)).wrapping_sub(mul(C5, ip(3)));
            let ad = mul(C4, a.wrapping_sub(c));
            let bd = mul(C4, b.wrapping_sub(d));
            let cd = a.wrapping_add(c);
            let dd = b.wrapping_add(d);
            let e = mul(C4, ip(0).wrapping_add(ip(4)));
            let f = mul(C4, ip(0).wrapping_sub(ip(4)));
            let g = mul(C2, ip(2)).wrapping_add(mul(C6, ip(6)));
            let h = mul(C6, ip(2)).wrapping_sub(mul(C2, ip(6)));
            let (ed, gd) = (e.wrapping_sub(g), e.wrapping_add(g));
            let (add, bdd) = (f.wrapping_add(ad), bd.wrapping_sub(h));
            let (fd, hd) = (f.wrapping_sub(ad), bd.wrapping_add(h));
            let r = [gd.wrapping_add(cd), add.wrapping_add(hd), add.wrapping_sub(hd), ed.wrapping_add(dd), ed.wrapping_sub(dd), fd.wrapping_add(bdd), fd.wrapping_sub(bdd), gd.wrapping_sub(cd)];
            for (k, v) in r.into_iter().enumerate() {
                bloc[k * 8 + i] = v as i16;
            }
        }
    }
    for i in 0..8 {
        let ip = |k: usize| bloc[i * 8 + k] as i32;
        let sortie = |v: i32| v.clamp(0, 255) as u8;
        if (1..8).any(|k| ip(k) != 0) {
            let a = mul(C1, ip(1)).wrapping_add(mul(C7, ip(7)));
            let b = mul(C7, ip(1)).wrapping_sub(mul(C1, ip(7)));
            let c = mul(C3, ip(3)).wrapping_add(mul(C5, ip(5)));
            let d = mul(C3, ip(5)).wrapping_sub(mul(C5, ip(3)));
            let ad = mul(C4, a.wrapping_sub(c));
            let bd = mul(C4, b.wrapping_sub(d));
            let cd = a.wrapping_add(c);
            let dd = b.wrapping_add(d);
            let e = mul(C4, ip(0).wrapping_add(ip(4))).wrapping_add(8 + 16 * 128);
            let f = mul(C4, ip(0).wrapping_sub(ip(4))).wrapping_add(8 + 16 * 128);
            let g = mul(C2, ip(2)).wrapping_add(mul(C6, ip(6)));
            let h = mul(C6, ip(2)).wrapping_sub(mul(C2, ip(6)));
            let (ed, gd) = (e.wrapping_sub(g), e.wrapping_add(g));
            let (add, bdd) = (f.wrapping_add(ad), bd.wrapping_sub(h));
            let (fd, hd) = (f.wrapping_sub(ad), bd.wrapping_add(h));
            let r = [gd.wrapping_add(cd), add.wrapping_add(hd), add.wrapping_sub(hd), ed.wrapping_add(dd), ed.wrapping_sub(dd), fd.wrapping_add(bdd), fd.wrapping_sub(bdd), gd.wrapping_sub(cd)];
            for (k, v) in r.into_iter().enumerate() {
                plan[o + k * s + i] = sortie(v >> 4);
            }
        } else {
            let v = sortie(128 + ((C4.wrapping_mul(ip(0)).wrapping_add(8 << 16)) >> 20));
            for k in 0..8 {
                plan[o + k * s + i] = v;
            }
        }
    }
    *bloc = [0; 64];
}

/// Limites du filtre (`ff_vp3dsp_set_bounding_values`), indices -127 à 128.
fn bornes(limite: i32) -> [i32; 256] {
    let mut b = [0i32; 256];
    let mut poser = |x: i32, v: i32| b[(x + 127) as usize] = v;
    for x in 0..limite {
        poser(-x, -x);
        poser(x, x);
    }
    let (mut x, mut v) = (limite, limite);
    while x < 128 && v > 0 {
        poser(x, v);
        poser(-x, -v);
        x += 1;
        v -= 1;
    }
    if v > 0 {
        poser(128, v);
    }
    b
}

/// Filtre de boucle d'un plan (tous les blocs codés) : dans l'ordre du
/// balayage, bord gauche puis bord du haut de chaque bloc.
fn filtrer(plan: &mut [u8], s: usize, fl: usize, fh: usize, b: &[i32; 256]) {
    let borne = |v: i32| b[(((v + 4) >> 3) + 127) as usize];
    for y in 0..fh {
        for x in 0..fl {
            let o = 8 * y * s + 8 * x;
            if x > 0 {
                for k in 0..8 {
                    let p = o + k * s;
                    let f = borne((plan[p - 2] as i32 - plan[p + 1] as i32) + (plan[p] as i32 - plan[p - 1] as i32) * 3);
                    plan[p - 1] = (plan[p - 1] as i32 + f).clamp(0, 255) as u8;
                    plan[p] = (plan[p] as i32 - f).clamp(0, 255) as u8;
                }
            }
            if y > 0 {
                for k in 0..8 {
                    let p = o + k;
                    let f = borne((plan[p - 2 * s] as i32 - plan[p + s] as i32) + (plan[p] as i32 - plan[p - s] as i32) * 3);
                    plan[p - s] = (plan[p - s] as i32 + f).clamp(0, 255) as u8;
                    plan[p] = (plan[p] as i32 - f).clamp(0, 255) as u8;
                }
            }
        }
    }
}

/// Recadrage à gauche que garde `av_frame_apply_cropping` sans
/// `AV_CODEC_FLAG_UNALIGNED` : le début de chaque plan doit rester aligné
/// sur 32 octets ; sinon le recadrage est réduit d'autant de bits que le
/// plan le moins aligné en manque. Les lignes des plans de ffmpeg étant des
/// multiples de 32 octets au moins, seul compte le décalage horizontal de
/// chaque plan (`gauche >> sx` pour la chrominance).
fn recadrage_gauche(gauche: usize, sx: u32) -> usize {
    if gauche == 0 {
        return 0;
    }
    let ctz = |x: usize| x.trailing_zeros().min(5);
    let mut min = ctz(gauche);
    if gauche >> sx != 0 {
        min = min.min(ctz(gauche >> sx));
    }
    if min >= 5 {
        return gauche;
    }
    let decalage = 5 + gauche.trailing_zeros() - min;
    gauche & !((1usize << decalage) - 1)
}

/// Image clé seulement vue comme telle par son premier octet (paquet de
/// données intra).
pub(crate) fn est_cle(donnees: &[u8]) -> bool {
    donnees.first().is_some_and(|b| b & 0xC0 == 0)
}

pub(crate) fn decoder(config: &[u8], donnees: &[u8]) -> Result<Plans, Erreur> {
    let [ident, _, setup] = paquets(config)?;
    let e = entete(ident)?;
    let tb = tables(setup)?;
    let mut g = LecteurFf::new(donnees);
    if donnees.is_empty() {
        return Err(non_couvert("paquet vide (image répétée)"));
    }
    if g.bit() {
        return Err(non_couvert("paquet d'en-tête à la place d'une image"));
    }
    if g.bit() {
        return Err(non_couvert("image prédite (pas une image clé)"));
    }
    let mut qps = [0u32; 3];
    let mut nqps = 0;
    loop {
        qps[nqps] = g.lire(6);
        nqps += 1;
        if nqps >= 3 || !g.bit() {
            break;
        }
    }
    // Image clé : type de codage (ignoré, comme ffmpeg) et deux bits réservés.
    g.sauter(3);
    let qmat: Vec<[[i16; 64]; 3]> = (0..nqps).map(|k| quantification(&tb, qps[k], qps[0])).collect();

    // Géométrie.
    let (l, h) = (e.largeur, e.hauteur);
    let (lc, hc) = (l >> e.sx, h >> e.sy);
    let fl = [l / 8, (l / 8) >> e.sx];
    let fh = [h / 8, (h / 8) >> e.sy];
    let debut = [0, fl[0] * fh[0], fl[0] * fh[0] + fl[1] * fh[1]];
    let total = debut[2] + fl[1] * fh[1];
    let mut ordre: Vec<usize> = Vec::with_capacity(total);
    let mut par_plan = [0usize; 3];
    for plan in 0..3 {
        let (pl, ph) = if plan == 0 { (l, h) } else { (lc, hc) };
        let (sbl, sbh) = (pl.div_ceil(32), ph.div_ceil(32));
        let (f_l, f_h) = (fl[(plan > 0) as usize], fh[(plan > 0) as usize]);
        let avant = ordre.len();
        for sby in 0..sbh {
            for sbx in 0..sbl {
                for &(hx, hy) in &t::HILBERT {
                    let (x, y) = (4 * sbx + hx as usize, 4 * sby + hy as usize);
                    if x < f_l && y < f_h {
                        ordre.push(debut[plan] + y * f_l + x);
                    }
                }
            }
        }
        par_plan[plan] = ordre.len() - avant;
    }

    // Quantificateur de chaque bloc.
    let mut qpi = vec![0u8; total];
    let plages = vlc_plages();
    let mut restants = total as i64;
    for q in 0..nqps.saturating_sub(1) {
        if restants <= 0 {
            break;
        }
        let (mut i, mut lus, mut a_q) = (0usize, 0i64, 0i64);
        let mut bit = !g.bit();
        let mut plage = 0u32;
        loop {
            if plage == 4129 {
                bit = g.bit();
            } else {
                bit = !bit;
            }
            plage = plages.lire(&mut g)? as u32 + 1;
            if plage == 34 {
                plage += g.lire(12);
            }
            lus += plage as i64;
            if !bit {
                a_q += plage as i64;
            }
            let mut j = 0;
            while j < plage {
                let f = *ordre.get(i).ok_or(INVALIDE)?;
                if qpi[f] as usize == q {
                    qpi[f] += bit as u8;
                    j += 1;
                }
                i += 1;
            }
            if !(lus < restants && g.reste() > 0) {
                break;
            }
        }
        restants -= a_q;
    }

    // Jetons des coefficients.
    let (l0, l1) = ordre.split_at(par_plan[0]);
    let (l1, l2) = l1.split_at(par_plan[1]);
    let mut jt = Jetons {
        v: Vec::new(),
        pos: [[0; 64]; 3],
        nombre: [[par_plan[0] as i32; 64], [par_plan[1] as i32; 64], [par_plan[2] as i32; 64]],
        liste: [l0, l1, l2],
        dc: vec![0i16; total],
    };
    if g.reste() < 16 {
        return Err(INVALIDE);
    }
    let dc_y = g.lire(4) as usize;
    let dc_c = g.lire(4) as usize;
    let mut fin = jt.rang(&mut g, &tb.huffman[dc_y], 0, 0, 0)?;
    if g.reste() < 8 {
        return Err(INVALIDE);
    }
    predire_dc(&mut jt.dc, 0, fl[0], fh[0]);
    fin = jt.rang(&mut g, &tb.huffman[dc_c], 0, 1, fin)?;
    fin = jt.rang(&mut g, &tb.huffman[dc_c], 0, 2, fin)?;
    predire_dc(&mut jt.dc, debut[1], fl[1], fh[1]);
    predire_dc(&mut jt.dc, debut[2], fl[1], fh[1]);
    if g.reste() < 8 {
        return Err(INVALIDE);
    }
    let ac_y = g.lire(4) as usize;
    let ac_c = g.lire(4) as usize;
    for rang in 1..64 {
        let groupe = match rang {
            1..=5 => 16,
            6..=14 => 32,
            15..=27 => 48,
            _ => 64,
        };
        fin = jt.rang(&mut g, &tb.huffman[ac_y + groupe], rang, 0, fin)?;
        fin = jt.rang(&mut g, &tb.huffman[ac_c + groupe], rang, 1, fin)?;
        fin = jt.rang(&mut g, &tb.huffman[ac_c + groupe], rang, 2, fin)?;
    }

    // Reconstruction, dans l'ordre de codage de chaque plan.
    let mut plans = [vec![0u8; l * h], vec![0u8; lc * hc], vec![0u8; lc * hc]];
    let mut bloc = [0i16; 64];
    for (plan, sortie) in plans.iter_mut().enumerate() {
        let s = if plan == 0 { l } else { lc };
        let f_l = fl[(plan > 0) as usize];
        for &f in jt.liste[plan] {
            let k = f - debut[plan];
            let (x, y) = (k % f_l, k / f_l);
            let q = &qmat[qpi[f] as usize][plan];
            let (dc0, dc) = (qmat[0][plan][0], jt.dc[f]);
            jt.bloc(plan, q, dc0, dc, &mut bloc);
            idct_poser(&mut bloc, sortie, 8 * y * s + 8 * x, s);
        }
    }
    let limite = tb.limites[qps[0] as usize] as i32;
    if limite > 0 {
        let b = bornes(limite);
        for (plan, p) in plans.iter_mut().enumerate() {
            let k = (plan > 0) as usize;
            filtrer(p, if plan == 0 { l } else { lc }, fl[k], fh[k], &b);
        }
    }

    // Retournement et recadrage, comme ffmpeg.
    let gauche = recadrage_gauche(e.decalage_x, e.sx);
    let droite = l - e.visible_l - e.decalage_x;
    let haut = e.decalage_y;
    let bas = h.checked_sub(e.visible_h + haut).ok_or(INVALIDE)?;
    let (ls, hs) = (l - gauche - droite, h - haut - bas);
    let couper = |p: &[u8], pl: usize, ph: usize, x0: usize, y0: usize, w: usize, hh: usize| -> Vec<u8> {
        let mut o = Vec::with_capacity(w * hh);
        for r in 0..hh {
            // Rangée `y0 + r` depuis le haut : rangée `ph - 1 - (y0 + r)` de Theora.
            let src = (ph - 1 - (y0 + r)) * pl;
            o.extend_from_slice(&p[src + x0..src + x0 + w]);
        }
        o
    };
    let y = couper(&plans[0], l, h, gauche, haut, ls, hs);
    let (wc, hcs) = (ls.div_ceil(1 << e.sx), hs.div_ceil(1 << e.sy));
    let (xc, yc) = (gauche >> e.sx, haut >> e.sy);
    if xc + wc > lc || yc + hcs > hc {
        return Err(INVALIDE);
    }
    let cb = couper(&plans[1], lc, hc, xc, yc, wc, hcs);
    let cr = couper(&plans[2], lc, hc, xc, yc, wc, hcs);
    let couleurs = match e.espace {
        1 => Some(Couleurs { primaires: 4, transfert: 1, matrice: 5, pleine: false }),
        2 => Some(Couleurs { primaires: 5, transfert: 1, matrice: 5, pleine: false }),
        _ => None,
    };
    let _ = e.version;
    Ok(Plans { largeur: ls, hauteur: hs, y, cb, cr, a: Vec::new(), sous_h: 1 << e.sx, sous_v: 1 << e.sy, profondeur: 8, couleurs, sar: e.sar, trame_seule: false })
}

#[cfg(test)]
mod essais {
    use super::*;

    fn entete_ident(version: u32, pf: u32) -> Vec<u8> {
        let mut b: Vec<(u64, u32)> = vec![(0x80, 8)];
        b.extend(b"theora".iter().map(|&c| (c as u64, 8)));
        b.extend([(version as u64, 24), (11, 16), (9, 16), (176, 24), (144, 24), (0, 8), (0, 8), (25, 32), (1, 32), (8, 24), (6, 24), (2, 8), (0, 24), (40, 6), (6, 5), (pf as u64, 2), (0, 3)]);
        let mut o = Vec::new();
        let (mut acc, mut n) = (0u64, 0u32);
        for (v, l) in b {
            for k in (0..l).rev() {
                acc = (acc << 1) | ((v >> k) & 1);
                n += 1;
                if n == 8 {
                    o.push(acc as u8);
                    (acc, n) = (0, 0);
                }
            }
        }
        if n > 0 {
            o.push((acc << (8 - n)) as u8);
        }
        o
    }

    #[test]
    fn trois_formats_de_configuration() {
        let i = entete_ident(0x030201, 0);
        let c = b"\x81theora-commentaires".to_vec();
        let s = b"\x82theora-tables".to_vec();
        // Longueurs sur 32 bits (Ogg, par cette crate), sans commentaires.
        let mut a = Vec::new();
        for p in [&i, &s] {
            a.extend_from_slice(&(p.len() as u32).to_be_bytes());
            a.extend_from_slice(p);
        }
        // Laçage de Xiph (Matroska) ; longueurs sur 16 bits (extradata de ffmpeg).
        let mut x = vec![2u8, i.len() as u8, c.len() as u8];
        x.extend_from_slice(&i);
        x.extend_from_slice(&c);
        x.extend_from_slice(&s);
        let mut f = Vec::new();
        for p in [&i, &c, &s] {
            f.extend_from_slice(&(p.len() as u16).to_be_bytes());
            f.extend_from_slice(p);
        }
        for cfg in [&a, &x, &f] {
            let [pi, _, ps] = paquets(cfg).unwrap();
            assert_eq!((pi, ps), (&i[..], &s[..]));
        }
        assert!(paquets(&x[..3 + i.len()]).is_err());
        // Laçage d'un paquet de 255 octets et plus (255, puis le reste), et
        // d'un paquet de 252 octets (un seul octet, sous 255).
        for n in [300, 245] {
            let long = [b"\x81theora".to_vec(), vec![b'x'; n]].concat();
            let mut x = vec![2u8, i.len() as u8];
            x.extend(if long.len() >= 255 { vec![255, (long.len() - 255) as u8] } else { vec![long.len() as u8] });
            x.extend_from_slice(&i);
            x.extend_from_slice(&long);
            x.extend_from_slice(&s);
            let [pi, pc, ps] = paquets(&x).unwrap();
            assert_eq!((pi, pc, ps), (&i[..], &long[..], &s[..]));
        }
        let e = entete(&i).unwrap();
        assert_eq!((e.largeur, e.hauteur, e.visible_l, e.visible_h, e.decalage_y, e.sx, e.sy), (176, 144, 176, 144, 0, 1, 1));
        assert_eq!((e.sar, e.espace), (Some((4, 3)), 2));
    }

    /// Troisième en-tête minimal : une matrice, une plage, et 80 arbres
    /// donnés par `arbre` (bits).
    fn entete_tables(arbre: &[(u32, u32)]) -> Vec<u8> {
        let mut b: Vec<(u32, u32)> = vec![(0x82, 8)];
        b.extend(b"theora".iter().map(|&c| (c as u32, 8)));
        b.extend([(0, 3), (0, 4)]);
        b.extend([(1, 1); 64]);
        b.push((0, 4));
        b.extend([(1, 1); 64]);
        b.push((0, 9));
        b.extend([(64, 8); 64]);
        // Intra Y : matrice 0, une plage de 63, matrice 0 ; le reste recopié.
        b.extend([(0, 1), (62, 6), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1)]);
        for _ in 0..80 {
            b.extend_from_slice(arbre);
        }
        let mut o = Vec::new();
        let (mut acc, mut n) = (0u64, 0u32);
        for (v, l) in b {
            for k in (0..l).rev() {
                acc = (acc << 1) | ((v as u64 >> k) & 1);
                n += 1;
                if n == 8 {
                    o.push(acc as u8);
                    (acc, n) = (0, 0);
                }
            }
        }
        o.push((acc << (8 - n)) as u8);
        o
    }

    #[test]
    fn arbres_et_feuille_seule() {
        // Arbre de deux feuilles (jetons 5 et 9) : codes 0 et 1 dans l'ordre.
        let tb = tables(&entete_tables(&[(0, 1), (1, 1), (5, 5), (1, 1), (9, 5)])).unwrap();
        assert_eq!(tb.huffman.len(), 80);
        assert_eq!(tb.huffman[79].1, vec![5, 9]);
        let mut g = LecteurFf::new(&[0b0100_0000]);
        assert_eq!((tb.huffman[0].0.lire(&mut g).unwrap(), tb.huffman[0].0.lire(&mut g).unwrap()), (0, 1));
        assert_eq!((tb.qr_nombre[0], tb.qr_taille[0][0][0], tb.qr_base[1][2][0]), ([1, 1, 1], 63, 0));
        // Arbre réduit à une feuille (longueur nulle) : aucun code, comme
        // ff_vlc_init_from_lengths qui saute les longueurs nulles.
        let tb = tables(&entete_tables(&[(1, 1), (7, 5)])).unwrap();
        assert!(tb.huffman.iter().all(|h| h.1.is_empty()));
        // Arbre trop profond (32 niveaux) : refusé.
        let mut profond = vec![(0, 1); 32];
        profond.push((1, 1));
        assert!(tables(&entete_tables(&profond)).is_err());
    }

    #[test]
    fn versions_et_formats_refuses() {
        assert!(matches!(entete(&entete_ident(0x030100, 0)), Err(Erreur::CodecNonCouvert(m)) if m.contains("3.2.0")));
        assert!(matches!(entete(&entete_ident(0x030201, 1)), Err(Erreur::CodecNonCouvert(m)) if m.contains("réservé")));
        assert_eq!((entete(&entete_ident(0x030201, 2)).unwrap().sx, entete(&entete_ident(0x030201, 3)).unwrap().sx), (1, 0));
    }

    #[test]
    fn recadrage_aligne_comme_ffmpeg() {
        // (décalage, sous-échantillonnage horizontal) → recadrage gardé ;
        // vérifié sur ffmpeg 6.1.1 avec des en-têtes retouchés.
        for (g, sx, attendu) in [(0, 1, 0), (1, 1, 0), (2, 1, 0), (7, 1, 0), (16, 1, 0), (31, 1, 0), (32, 1, 0), (33, 1, 32), (48, 1, 0), (64, 1, 64), (65, 1, 64), (96, 1, 64), (32, 0, 32), (31, 0, 0), (48, 0, 32), (64, 0, 64)] {
            assert_eq!(recadrage_gauche(g, sx), attendu, "{g} {sx}");
        }
    }

    #[test]
    fn bornes_du_filtre_de_boucle() {
        for l in 1..128 {
            let b = bornes(l);
            for v in -127i32..=128 {
                let x = v.abs();
                let attendu = if x < l { v } else if x < 2 * l && x < 128 { v.signum() * (2 * l - x) } else if v == 128 && 2 * l > 128 { 2 * l - 128 } else { 0 };
                assert_eq!(b[(v + 127) as usize], attendu, "limite {l}, {v}");
            }
        }
    }

    #[test]
    fn coefficients_des_jetons() {
        assert_eq!((coefficient(17, 0), coefficient(17, 1), coefficient(17, 2), coefficient(17, 3)), (7, 8, -7, -8));
        assert_eq!((coefficient(22, 0), coefficient(22, 511), coefficient(22, 512), coefficient(22, 1023)), (69, 580, -69, -580));
        assert_eq!((coefficient(9, 0), coefficient(13, 1), coefficient(30, 3), coefficient(7, 5)), (1, -3, -3, 0));
        assert!(est_cle(&[0x00]) && !est_cle(&[0x40]) && !est_cle(&[0x80]) && !est_cle(&[]));
    }

    #[test]
    fn terme_continu_seul() {
        // Un bloc réduit à son terme continu : valeur uniforme, le terme passant
        // par les deux passes (C4·(C4·dc >> 16) >> 20).
        let mut p = vec![0u8; 64];
        for dc in [-2000i16, -1, 0, 7, 513, 3000] {
            let mut b = [0i16; 64];
            b[0] = dc;
            idct_poser(&mut b, &mut p, 0, 8);
            let v = (128 + ((C4 * mul(C4, dc as i32) + (8 << 16)) >> 20)).clamp(0, 255) as u8;
            assert!(p.iter().all(|&x| x == v), "{dc}");
            assert_eq!(b, [0; 64]);
        }
    }
}

//! Cinepak (SuperMac, Radius ; AVI `cvid`, QuickTime, Matroska) : images
//! clés, comme le décodeur de ffmpeg 6.1.1 (`cinepak.c`), au pixel près.
//!
//! Une image est faite de bandes horizontales ; chacune porte deux
//! dictionnaires de 256 vecteurs (4 luminances et, en couleur, deux
//! chrominances converties aussitôt en RVB), puis les blocs de 4 × 4 pixels :
//! un vecteur V1 agrandi au double, ou quatre vecteurs V4. Le décodeur de
//! ffmpeg garde l'image et les dictionnaires d'une image à l'autre ; une image
//! clé de l'encodeur les envoie en entier, et la crate part, comme ffmpeg au
//! début du flux, d'une image et de dictionnaires à zéro.
//!
//! Sortie RVB 24 bits (plans G, B, R) ; vidéo à palette (8 bits par pixel
//! déclarés par le conteneur) : index de palette, puis couleurs de la palette
//! (celle du conteneur, à zéro sinon, comme ffmpeg). Comme ffmpeg, une erreur
//! au milieu des données laisse l'image telle que décodée jusque-là ; les
//! données de Sega FILM (octets en plus après l'en-tête) sont reconnues à la
//! taille annoncée.
//!
//! Configuration (crate) : bits par pixel déclarés (un octet, 24 au-delà de
//! 255), puis la palette éventuelle, quatre octets par couleur (B, V, R, 0).

use crate::{couleurs::Couleurs, Erreur, Plans};

fn inc<T>(m: &'static str) -> Result<T, Erreur> {
    Err(Erreur::Incoherent(m))
}

/// Dictionnaire : 256 vecteurs de 4 pixels RVB (12 octets ; à palette, le
/// premier octet de chaque pixel est l'index).
type Dictionnaire = [[u8; 12]; 256];

const MAX_BANDES: usize = 32;

fn rb16(d: &[u8], i: usize) -> usize {
    (d[i] as usize) << 8 | d[i + 1] as usize
}

fn rb24(d: &[u8], i: usize) -> usize {
    (d[i] as usize) << 16 | (d[i + 1] as usize) << 8 | d[i + 2] as usize
}

fn rb32(d: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}

/// Morceau de dictionnaire (`cinepak_decode_codebook`) : vecteurs de 4
/// luminances (bit 2) ou de 6 valeurs (luminances, chrominances), mise à
/// jour partielle (bit 0 : un drapeau par vecteur) ; s'arrête aux données.
fn dictionnaire(dict: &mut Dictionnaire, id: u8, d: &[u8]) {
    let n = if id & 4 != 0 { 4 } else { 6 };
    let (mut drapeaux, mut masque) = (0u32, 0u32);
    let mut p = 0;
    for v in dict.iter_mut() {
        if id & 1 != 0 {
            masque >>= 1;
            if masque == 0 {
                if p + 4 > d.len() {
                    break;
                }
                drapeaux = rb32(d, p);
                p += 4;
                masque = 0x8000_0000;
            }
        }
        if id & 1 == 0 || drapeaux & masque != 0 {
            if p + n > d.len() {
                break;
            }
            for k in 0..4 {
                v[3 * k..3 * k + 3].fill(d[p + k]);
            }
            if n == 6 {
                let (u, w) = (d[p + 4] as i8 as i32, d[p + 5] as i8 as i32);
                for k in 0..4 {
                    let y = v[3 * k] as i32;
                    v[3 * k] = (y + w * 2).clamp(0, 255) as u8;
                    v[3 * k + 1] = (y - u / 2 - w).clamp(0, 255) as u8;
                    v[3 * k + 2] = (y + u * 2).clamp(0, 255) as u8;
                }
            }
            p += n;
        }
    }
}

/// Une bande : dictionnaires et coordonnées.
#[derive(Clone)]
struct Bande {
    v4: Box<Dictionnaire>,
    v1: Box<Dictionnaire>,
}

/// Image en cours : `octets` par pixel (3, ou 1 à palette), avec une marge
/// (blocs qui débordent de l'image, à droite et en bas).
struct Image {
    pas: usize,
    octets: usize,
    hauteur: usize,
    pixels: Vec<u8>,
}

impl Image {
    /// Quatre pixels de la ligne `y` à partir de `x`, d'après 4 « pixels » de
    /// 3 octets (à palette, leur premier octet).
    fn poser(&mut self, y: usize, x: usize, px: [&[u8]; 4]) {
        let o = y * self.pas + x * self.octets;
        for (k, p) in px.iter().enumerate() {
            if self.octets == 3 {
                self.pixels[o + 3 * k..o + 3 * k + 3].copy_from_slice(&p[..3]);
            } else {
                self.pixels[o + k] = p[0];
            }
        }
    }
}

/// Rectangle d'une bande : x1, x2, y1, y2 (x2 et y2 exclus).
#[derive(Clone, Copy)]
struct Zone {
    x1: usize,
    x2: usize,
    y1: usize,
    y2: usize,
}

/// Blocs d'une bande (`cinepak_decode_vectors`) : 0x30 (V4 ou V1 au choix,
/// drapeaux), 0x31 (blocs inchangés ou codés, puis V4/V1), 0x32 (V1 seuls).
fn vecteurs(img: &mut Image, b: &Bande, id: u8, d: &[u8], z: Zone) -> Result<(), Erreur> {
    let Zone { x1, x2, y1, y2 } = z;
    let (mut drapeaux, mut masque) = (0u32, 0u32);
    let mut p = 0;
    let h = img.hauteur as i64;
    for y in (y1..y2).step_by(4) {
        // Lignes au-delà de l'image : celle du haut du bloc, ou la
        // précédente, réécrite ensuite (les lignes sont posées de bas en haut).
        let r0 = y;
        let mut r = [r0; 4];
        if h - (y as i64) > 1 {
            r[1] = r0 + 1;
            if h - (y as i64) > 2 {
                r[2] = r0 + 2;
                if h - (y as i64) > 3 {
                    r[3] = r0 + 3;
                }
            }
        }
        for x in (x1..x2).step_by(4) {
            if id & 1 != 0 {
                masque >>= 1;
                if masque == 0 {
                    if p + 4 > d.len() {
                        return inc("Cinepak : drapeaux de blocs tronqués");
                    }
                    drapeaux = rb32(d, p);
                    p += 4;
                    masque = 0x8000_0000;
                }
            }
            if id & 1 == 0 || drapeaux & masque != 0 {
                if id & 2 == 0 {
                    masque >>= 1;
                    if masque == 0 {
                        if p + 4 > d.len() {
                            return inc("Cinepak : drapeaux de blocs tronqués");
                        }
                        drapeaux = rb32(d, p);
                        p += 4;
                        masque = 0x8000_0000;
                    }
                }
                if id & 2 != 0 || !drapeaux & masque != 0 {
                    // V1 : chaque pixel du vecteur couvre 2 × 2 pixels.
                    let Some(&i) = d.get(p) else { return inc("Cinepak : bloc tronqué") };
                    p += 1;
                    let v = &b.v1[i as usize];
                    let c = |k: usize| &v[3 * k..3 * k + 3];
                    img.poser(r[3], x, [c(2), c(2), c(3), c(3)]);
                    img.poser(r[2], x, [c(2), c(2), c(3), c(3)]);
                    img.poser(r[1], x, [c(0), c(0), c(1), c(1)]);
                    img.poser(r[0], x, [c(0), c(0), c(1), c(1)]);
                } else if drapeaux & masque != 0 {
                    // V4 : un vecteur par quart de bloc (2 × 2 pixels).
                    if p + 4 > d.len() {
                        return inc("Cinepak : bloc tronqué");
                    }
                    let v = [&b.v4[d[p] as usize], &b.v4[d[p + 1] as usize], &b.v4[d[p + 2] as usize], &b.v4[d[p + 3] as usize]];
                    p += 4;
                    let c = |j: usize, k: usize| &v[j][3 * k..3 * k + 3];
                    img.poser(r[3], x, [c(2, 2), c(2, 3), c(3, 2), c(3, 3)]);
                    img.poser(r[2], x, [c(2, 0), c(2, 1), c(3, 0), c(3, 1)]);
                    img.poser(r[1], x, [c(0, 2), c(0, 3), c(1, 2), c(1, 3)]);
                    img.poser(r[0], x, [c(0, 0), c(0, 1), c(1, 0), c(1, 1)]);
                }
            }
        }
    }
    Ok(())
}

/// Une bande (`cinepak_decode_strip`) : coordonnées dans l'image arrondie
/// au multiple de 4 (`l4` × `h4`), morceaux de dictionnaire, puis les blocs,
/// qui la terminent.
fn bande(img: &mut Image, b: &mut Bande, d: &[u8], (l4, h4): (usize, usize), z: Zone) -> Result<(), Erreur> {
    if z.x2 > l4 || z.y2 > h4 || z.x1 >= z.x2 || z.y1 >= z.y2 {
        return inc("Cinepak : bande hors de l'image");
    }
    let mut p = 0;
    while p + 4 <= d.len() {
        let id = d[p];
        let taille = rb24(d, p + 1).checked_sub(4).ok_or(Erreur::Incoherent("Cinepak : morceau de taille invalide"))?;
        p += 4;
        let taille = taille.min(d.len() - p);
        let m = &d[p..p + taille];
        match id {
            0x20 | 0x21 | 0x24 | 0x25 => dictionnaire(&mut b.v4, id, m),
            0x22 | 0x23 | 0x26 | 0x27 => dictionnaire(&mut b.v1, id, m),
            0x30..=0x32 => return vecteurs(img, b, id, m, z),
            _ => {}
        }
        p += taille;
    }
    inc("Cinepak : bande sans blocs")
}

/// Palette du conteneur : couleurs (B, V, R, 0) à la suite, 256 au plus.
fn palette(config: &[u8]) -> [[u8; 3]; 256] {
    let mut pal = [[0u8; 3]; 256];
    for (c, q) in pal.iter_mut().zip(config.get(1..).unwrap_or(&[]).chunks_exact(4)) {
        *c = [q[2], q[1], q[0]];
    }
    pal
}

/// Configuration d'après un AVI (`strf`) : `biBitCount`, puis, à 8 bits ou
/// moins, la palette que ffmpeg tire des données qui suivent l'en-tête
/// (`avidec.c` : les 4 · 2^bits derniers octets, avant « BottomUp »).
pub(crate) fn config_avi(bits: u16, extra: &[u8]) -> Vec<u8> {
    let mut c = vec![bits.min(255) as u8];
    if !extra.is_empty() && bits <= 8 {
        let taille = ((1usize << bits) << 2).min(extra.len());
        let mut debut = extra.len() - taille;
        if debut >= 9 && extra.ends_with(b"BottomUp\0") {
            debut -= 9;
        }
        c.extend_from_slice(&extra[debut..debut + taille / 4 * 4]);
    }
    c
}

/// Palette par défaut du Macintosh à 256 couleurs (celle de QuickTime,
/// `qtpalette.c` de ffmpeg) : cube de 6 × 6 × 6 (FF à 00, noir en dernier),
/// dégradés de rouge, de vert, de bleu et de gris, noir.
fn palette_mac() -> Vec<[u8; 3]> {
    const CUBE: [u8; 6] = [0xFF, 0xCC, 0x99, 0x66, 0x33, 0x00];
    const RAMPE: [u8; 10] = [0xEE, 0xDD, 0xBB, 0xAA, 0x88, 0x77, 0x55, 0x44, 0x22, 0x11];
    let mut v = Vec::with_capacity(256);
    for r in CUBE {
        for g in CUBE {
            for b in CUBE {
                v.push([r, g, b]);
            }
        }
    }
    v.pop();
    for k in 0..3 {
        for x in RAMPE {
            let mut c = [0; 3];
            c[k] = x;
            v.push(c);
        }
    }
    v.extend(RAMPE.iter().map(|&x| [x, x, x]));
    v.push([0, 0, 0]);
    v
}

/// Configuration d'après une description QuickTime (après l'en-tête de la
/// boîte) : profondeur, et palette comme `ff_get_qtpalette` (pas de
/// palette de gris pour Cinepak ; table de couleurs de la description, ou
/// palette du Macintosh) ; profondeur réduite à ses 5 bits avec une palette.
pub(crate) fn config_qt(e: &[u8]) -> Vec<u8> {
    let be16 = |i: usize| e.get(i..i + 2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let profondeur = be16(74);
    let (bits, gris, table) = (profondeur & 0x1F, profondeur & 0x20 != 0, be16(76));
    if gris || ![1, 2, 4, 8].contains(&bits) {
        return vec![profondeur.min(255) as u8];
    }
    let mut pal = vec![[0u8; 3]; 256];
    if table != 0 {
        // Palette par défaut ; seule celle de 8 bits sert (Cinepak à palette).
        if bits == 8 {
            pal = palette_mac();
        }
    } else {
        // Table de la description : premier index sur 32 bits, drapeaux,
        // dernier index, puis 4 valeurs de 16 bits (0, R, V, B) par couleur.
        let lire = |i: usize| e.get(i).copied().unwrap_or(0);
        let debut = e.get(78..82).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        let fin = be16(84) as u32;
        if debut <= 255 && fin <= 255 {
            for (k, i) in (debut..=fin).enumerate() {
                let o = 86 + 8 * k;
                pal[i as usize] = [lire(o + 2), lire(o + 4), lire(o + 6)];
            }
        }
    }
    let mut c = vec![bits as u8];
    for [r, g, b] in pal {
        c.extend_from_slice(&[b, g, r, 0]);
    }
    c
}

/// Décode une image clé de `largeur` × `hauteur` (dimensions du conteneur,
/// que le décodeur de ffmpeg prend aussi).
pub(crate) fn decoder(config: &[u8], d: &[u8], largeur: usize, hauteur: usize) -> Result<Plans, Erreur> {
    if largeur == 0 || hauteur == 0 {
        return inc("Cinepak : dimensions nulles");
    }
    if largeur as u64 * hauteur as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image Cinepak"));
    }
    if d.len() < 10 {
        return inc("Cinepak : en-tête d'image tronqué");
    }
    let a_palette = config.first() == Some(&8);
    let mut n = rb16(d, 8);
    // Image vide : ffmpeg n'en sort pas d'image (sauf changement de palette).
    if n == 0 {
        return inc("Cinepak : image sans bandes");
    }
    // cinepak_predecode_check : taille annoncée (95 % de dommages tolérés).
    let annoncee = rb24(d, 1);
    if (d.len() as u64) < annoncee as u64 * 5 / 100 {
        return inc("Cinepak : image tronquée");
    }
    if annoncee == 0 {
        return Err(Erreur::CodecNonCouvert("Cinepak : taille d'image nulle".into()));
    }
    // Sega FILM : taille du paquet ni égale ni multiple de la taille annoncée.
    let saut = if annoncee != d.len() && !d.len().is_multiple_of(annoncee) {
        if d.len() >= 16 && d[10..16] == [0xFE, 0, 0, 6, 0, 0] { 6 } else { 2 }
    } else {
        0
    };
    if d.len() < 10 + saut + n * 12 {
        return inc("Cinepak : en-têtes de bandes tronqués");
    }
    let t = rb24(d, 10 + saut + 1);
    if !(12..=annoncee).contains(&t) {
        return inc("Cinepak : taille de bande invalide");
    }
    let drapeaux = d[0];
    let (l4, h4) = ((largeur + 3) & !3, (hauteur + 3) & !3);
    let octets = if a_palette { 1 } else { 3 };
    // Marge : 3 pixels à droite et 3 lignes en bas (bande qui ne commence
    // pas sur un multiple de 4).
    let pas = (l4 + 3) * octets;
    let mut img = Image { pas, octets, hauteur, pixels: vec![0; pas * (h4 + 3)] };
    let zero = Bande { v4: Box::new([[0; 12]; 256]), v1: Box::new([[0; 12]; 256]) };
    let mut bandes: Vec<Bande> = Vec::new();
    n = n.min(MAX_BANDES);
    let mut p = 10 + saut;
    let mut y0 = 0u16;
    for i in 0..n {
        if p + 12 > d.len() {
            break;
        }
        let e = &d[p..p + 12];
        // y1 nul : à la suite de la bande précédente (coordonnées sur 16 bits).
        let (y1, y2) = match rb16(e, 4) as u16 {
            0 => (y0, y0.wrapping_add(rb16(e, 8) as u16)),
            y1 => (y1, rb16(e, 8) as u16),
        };
        let (x1, x2) = (rb16(e, 6), rb16(e, 10));
        let Some(taille) = rb24(e, 1).checked_sub(12) else { break };
        p += 12;
        let taille = taille.min(d.len() - p);
        // Dictionnaires : ceux de la bande précédente, sauf drapeau 1 de
        // l'image ; la première bande garde les siens (à zéro ici).
        let b = if i > 0 && drapeaux & 1 == 0 { bandes[i - 1].clone() } else { zero.clone() };
        bandes.push(b);
        if bande(&mut img, &mut bandes[i], &d[p..p + taille], (l4, h4), Zone { x1, x2, y1: y1 as usize, y2: y2 as usize }).is_err() {
            break;
        }
        p += taille;
        y0 = y2;
    }
    // Plans G, B, R de l'image (sans la marge).
    let pal = palette(config);
    let mut plans = [Vec::with_capacity(largeur * hauteur), Vec::with_capacity(largeur * hauteur), Vec::with_capacity(largeur * hauteur)];
    for y in 0..hauteur {
        let ligne = &img.pixels[y * pas..y * pas + largeur * octets];
        for px in ligne.chunks_exact(octets) {
            let [r, g, b] = if a_palette { pal[px[0] as usize] } else { [px[0], px[1], px[2]] };
            plans[0].push(g);
            plans[1].push(b);
            plans[2].push(r);
        }
    }
    let [g, b, r] = plans;
    Ok(Plans {
        largeur,
        hauteur,
        y: g,
        cb: b,
        cr: r,
        a: Vec::new(),
        sous_h: 1,
        sous_v: 1,
        profondeur: 8,
        couleurs: Some(Couleurs { primaires: 2, transfert: 2, matrice: 0, pleine: true }),
        sar: None,
        trame_seule: false,
    })
}

/// Image clé ? Comme le décodeur de ffmpeg : une bande de type 0x10.
pub(crate) fn est_cle(d: &[u8]) -> Option<bool> {
    if d.len() < 10 {
        return None;
    }
    let annoncee = rb24(d, 1);
    let saut = if annoncee != 0 && annoncee != d.len() && !d.len().is_multiple_of(annoncee) {
        if d.len() >= 16 && d[10..16] == [0xFE, 0, 0, 6, 0, 0] { 6 } else { 2 }
    } else {
        0
    };
    let n = rb16(d, 8).min(MAX_BANDES);
    let mut p = 10 + saut;
    for _ in 0..n {
        let e = d.get(p..p + 12)?;
        if e[0] == 0x10 {
            return Some(true);
        }
        p += 12 + rb24(e, 1).checked_sub(12)?;
    }
    Some(false)
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn dictionnaires() {
        let mut d: Dictionnaire = [[7; 12]; 256];
        // Partiel : drapeaux tronqués (3 octets) : rien.
        dictionnaire(&mut d, 0x21, &[0xFF, 0xFF, 0xFF]);
        assert!(d.iter().all(|v| v == &[7; 12]));
        // Complet de 6 valeurs : exactement une entrée, puis rien (5 octets).
        dictionnaire(&mut d, 0x20, &[10, 20, 30, 40, 0, 0, 1, 2, 3, 4, 5]);
        assert_eq!(d[0], [10, 10, 10, 20, 20, 20, 30, 30, 30, 40, 40, 40]);
        assert_eq!(d[1], [7; 12]);
        // Chrominances : R = Y + 2V, G = Y - U/2 - V (division vers zéro), B = Y + 2U, bornés.
        dictionnaire(&mut d, 0x20, &[100, 0, 255, 128, 0xFD, 0x05]);
        assert_eq!(&d[0][..3], &[110, 96, 94]);
        assert_eq!(&d[0][3..6], &[10, 0, 0]);
        assert_eq!(&d[0][6..9], &[255, 251, 249]);
        dictionnaire(&mut d, 0x20, &[0, 0, 0, 0, 0x80, 0x7F]);
        assert_eq!(&d[0][..3], &[254, 0, 0]);
        // Partiel de 4 valeurs : entrées 1 et 31, puis le mot suivant (entrée 32).
        let mut d: Dictionnaire = [[7; 12]; 256];
        dictionnaire(&mut d, 0x25, &[0x40, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0x80, 0, 0, 0, 9, 9, 9, 9]);
        assert_eq!((d[0], d[1][0], d[31][0], d[32][0], d[33]), ([7; 12], 1, 5, 9, [7; 12]));
        assert_eq!(d[1], [1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4]);
    }

    #[test]
    fn configurations() {
        // AVI : palette à la fin des données, avant « BottomUp ».
        let mut extra = vec![9u8; 3];
        extra.extend((0..8u8).flat_map(|k| [k, k + 1, k + 2, 0]));
        assert_eq!(config_avi(24, &extra), vec![24]);
        assert_eq!(config_avi(300, &extra), vec![255]);
        assert_eq!(config_avi(8, &[]), vec![8]);
        // Moins de 1024 octets : la palette part du début des données (ffmpeg).
        let c = config_avi(8, &extra);
        assert_eq!((c[0], c.len(), &c[1..5]), (8, 1 + 32, &[9, 9, 9, 0][..]));
        let c = config_avi(2, &extra);
        assert_eq!(&c[1..], &extra[extra.len() - 16..]);
        let mut bas = extra.clone();
        bas.extend_from_slice(b"BottomUp\0");
        let c = config_avi(2, &bas);
        assert_eq!((c.len(), &c[c.len() - 4..]), (1 + 16, &[7, 8, 9, 0][..]));
        // Palette qui prend toutes les données : « BottomUp » n'est pas retiré.
        let c = config_avi(8, &bas);
        assert_eq!((c.len(), &c[1..5]), (1 + 44, &[9, 9, 9, 0][..]));
        // Trop court pour être précédé de « BottomUp » (moins de 9 octets avant).
        let c = config_avi(2, b"BottomUp\0");
        assert_eq!(&c[1..], &b"BottomUp"[..]);
        // Palette : B, V, R, 0 vers R, V, B.
        let p = palette(&[8, 1, 2, 3, 0, 4, 5, 6, 0]);
        assert_eq!((p[0], p[1], p[2]), ([3, 2, 1], [6, 5, 4], [0, 0, 0]));
        // QuickTime : profondeur 24, 40 (gris : pas de palette pour Cinepak),
        // 8 avec table dans la description, 8 avec la palette du Macintosh.
        let mut e = vec![0u8; 86];
        e[74..76].copy_from_slice(&24u16.to_be_bytes());
        assert_eq!(config_qt(&e), vec![24]);
        e[74..76].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(config_qt(&e), vec![40]);
        e[74..76].copy_from_slice(&0x128u16.to_be_bytes());
        assert_eq!(config_qt(&e), vec![255]);
        // 0x108 : 8 bits, palette ; bits réduits à 5 (8, et non 255).
        e[74..76].copy_from_slice(&0x108u16.to_be_bytes());
        assert_eq!((config_qt(&e)[0], config_qt(&e).len()), (8, 1 + 1024));
        e[74..76].copy_from_slice(&8u16.to_be_bytes());
        e[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes());
        let c = config_qt(&e);
        assert_eq!((c[0], c.len(), &c[1..5], &c[c.len() - 8..]), (8, 1 + 1024, &[0xFF, 0xFF, 0xFF, 0][..], &[0x11, 0x11, 0x11, 0, 0, 0, 0, 0][..]));
        assert_eq!(&c[1 + 4 * 215..1 + 4 * 216], &[0, 0, 0xEE, 0]);
        e[74..76].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(config_qt(&e)[1..], [0u8; 1024]);
        // Table de la description : index 2 à 3 (premier index sur 32 bits).
        let mut e = vec![0u8; 78];
        e[74..76].copy_from_slice(&8u16.to_be_bytes());
        e.extend_from_slice(&[0, 0, 0, 2, 0x80, 0, 0, 3]);
        e.extend_from_slice(&[0, 2, 0x11, 0xAA, 0x22, 0xBB, 0x33, 0xCC]);
        e.extend_from_slice(&[0, 3, 0x44, 0, 0x55, 0, 0x66]);
        let c = config_qt(&e);
        assert_eq!(&c[1..9], &[0; 8]);
        assert_eq!(&c[9..17], &[0x33, 0x22, 0x11, 0, 0x66, 0x55, 0x44, 0]);
        // Bornes hors de 0..255 : pas de table.
        e[78..82].copy_from_slice(&256u32.to_be_bytes());
        assert!(config_qt(&e)[1..].iter().all(|&x| x == 0));
        e[78..82].copy_from_slice(&0u32.to_be_bytes());
        e[84..86].copy_from_slice(&256u16.to_be_bytes());
        assert!(config_qt(&e)[1..].iter().all(|&x| x == 0));
        assert_eq!(config_qt(&[]), vec![0]);
        assert_eq!(palette_mac().len(), 256);
    }

    #[test]
    fn images_cles() {
        let entete = |n: u16, saut: &[u8], bandes: &[u8]| {
            let mut p = vec![1, 0, 0, 0, 0, 16, 0, 16];
            p.extend_from_slice(&n.to_be_bytes());
            p.extend_from_slice(saut);
            p.extend_from_slice(bandes);
            let t = p.len() - saut.len();
            p[1..4].copy_from_slice(&(t as u32).to_be_bytes()[1..]);
            p
        };
        let bande = |id: u8| [id, 0, 0, 12, 0, 0, 0, 0, 0, 16, 0, 16];
        assert_eq!(est_cle(&entete(1, &[], &bande(0x10))), Some(true));
        assert_eq!(est_cle(&entete(1, &[], &bande(0x11))), Some(false));
        assert_eq!(est_cle(&entete(2, &[], &[bande(0x11), bande(0x10)].concat())), Some(true));
        assert_eq!(est_cle(&entete(2, &[0, 0], &[bande(0x11), bande(0x10)].concat())), Some(true));
        assert_eq!(est_cle(&entete(1, &[0xFE, 0, 0, 6, 0, 0], &bande(0x10))), Some(true));
        assert_eq!(est_cle(&entete(2, &[], &bande(0x11))), None);
        assert_eq!(est_cle(&[0; 9]), None);
        // Taille de bande invalide : image clé si la bande l'a déjà dit.
        let mut p = entete(2, &[], &[bande(0x11), bande(0x10)].concat());
        p[13] = 11;
        assert_eq!(est_cle(&p), None);
        let mut p = entete(1, &[], &bande(0x10));
        p[13] = 11;
        assert_eq!(est_cle(&p), Some(true));
    }

    #[test]
    fn blocs() {
        // Une bande de 4 × 4 : V1 (index 0), V4 (index 0 à 3) ; drapeaux tronqués.
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 4, pixels: vec![0; 7 * 3 * 7] };
        let mut b = Bande { v4: Box::new([[0; 12]; 256]), v1: Box::new([[0; 12]; 256]) };
        b.v1[0] = [1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4];
        for k in 0..4 {
            b.v4[k] = [10 * k as u8; 12];
            b.v4[k][0] = 10 * k as u8 + 1;
        }
        assert!(vecteurs(&mut img, &b, 0x32, &[0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        let ligne = |img: &Image, y: usize| img.pixels[y * img.pas..y * img.pas + 12].iter().step_by(3).copied().collect::<Vec<u8>>();
        assert_eq!((ligne(&img, 0), ligne(&img, 2)), (vec![1, 1, 2, 2], vec![3, 3, 4, 4]));
        assert!(vecteurs(&mut img, &b, 0x30, &[0x80, 0, 0, 0, 0, 1, 2, 3], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!((ligne(&img, 0), ligne(&img, 1), ligne(&img, 3)), (vec![1, 0, 11, 10], vec![0, 0, 10, 10], vec![20, 20, 30, 30]));
        assert!(vecteurs(&mut img, &b, 0x30, &[0x80, 0, 0, 0, 0, 1, 2], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_err());
        assert!(vecteurs(&mut img, &b, 0x30, &[0x80, 0, 0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_err());
        assert!(vecteurs(&mut img, &b, 0x31, &[0x80, 0, 0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_err());
        assert!(vecteurs(&mut img, &b, 0x32, &[], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_err());
        // Bloc sauté (0x31, premier bit nul) : rien n'est lu ni écrit.
        let avant = img.pixels.clone();
        assert!(vecteurs(&mut img, &b, 0x31, &[0, 0, 0, 0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!(img.pixels, avant);
        // Hauteur 2 : les lignes 2 et 3 du bloc retombent sur la ligne 0.
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 2, pixels: vec![0; 7 * 3 * 7] };
        assert!(vecteurs(&mut img, &b, 0x32, &[0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!((ligne(&img, 0), ligne(&img, 1), ligne(&img, 2)), (vec![1, 1, 2, 2], vec![1, 1, 2, 2], vec![0; 4]));
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 3, pixels: vec![0; 7 * 3 * 7] };
        assert!(vecteurs(&mut img, &b, 0x32, &[0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!((ligne(&img, 1), ligne(&img, 2), ligne(&img, 3)), (vec![1, 1, 2, 2], vec![3, 3, 4, 4], vec![0; 4]));
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 1, pixels: vec![0; 7 * 3 * 7] };
        assert!(vecteurs(&mut img, &b, 0x32, &[0], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!((ligne(&img, 0), ligne(&img, 1)), (vec![1, 1, 2, 2], vec![0; 4]));
        // V4 sur une ligne : la ligne du haut du bloc, posée en dernier.
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 1, pixels: vec![0; 7 * 3 * 7] };
        assert!(vecteurs(&mut img, &b, 0x30, &[0x80, 0, 0, 0, 0, 1, 2, 3], Zone { x1: 0, x2: 4, y1: 0, y2: 4 }).is_ok());
        assert_eq!((ligne(&img, 0), ligne(&img, 1)), (vec![1, 0, 11, 10], vec![0; 4]));
    }

    #[test]
    fn bandes() {
        let mut img = Image { pas: 7 * 3, octets: 3, hauteur: 4, pixels: vec![0; 7 * 3 * 7] };
        let mut b = Bande { v4: Box::new([[0; 12]; 256]), v1: Box::new([[0; 12]; 256]) };
        let message = |r: Result<(), Erreur>| r.err().map(|e| e.to_string()).unwrap_or_default();
        // Morceau des blocs vide (en-tête seul, au bout de la bande) : lu.
        assert!(message(bande(&mut img, &mut b, &[0x30, 0, 0, 4], (4, 4), Zone { x1: 0, x2: 4, y1: 0, y2: 4 })).contains("drapeaux de blocs tronqués"));
        assert!(message(bande(&mut img, &mut b, &[0x42, 0, 0, 4], (4, 4), Zone { x1: 0, x2: 4, y1: 0, y2: 4 })).contains("sans blocs"));
        assert!(message(bande(&mut img, &mut b, &[0x30, 0, 0, 3], (4, 4), Zone { x1: 0, x2: 4, y1: 0, y2: 4 })).contains("taille invalide"));
        assert!(message(bande(&mut img, &mut b, &[0x32, 0, 0, 5, 0], (4, 4), Zone { x1: 0, x2: 4, y1: 0, y2: 4 })).is_empty());
        assert!(message(bande(&mut img, &mut b, &[0x32, 0, 0, 5, 0], (4, 4), Zone { x1: 0, x2: 4, y1: 4, y2: 4 })).contains("hors de l'image"));
        assert!(message(bande(&mut img, &mut b, &[0x32, 0, 0, 5, 0], (4, 4), Zone { x1: 0, x2: 4, y1: 0, y2: 8 })).contains("hors de l'image"));
    }
}

//! Décodage d'une image I MPEG-1 (ISO/IEC 11172-2) ou MPEG-2 (ISO/IEC
//! 13818-2, H.262), en Rust sûr.
//!
//! Couvert : images I, progressives ou entrelacées (images avec transformée
//! de trame `dct_type`, ou trames séparées), 4:2:0 et 4:2:2, matrices de
//! quantification, échelle non linéaire, balayage alterné, tables B-14 et
//! B-15, précision du terme continu de 8 à 11 bits, vecteurs de dissimulation
//! (lus et ignorés), plusieurs tranches. Les tranches doivent couvrir
//! l'image : une image incomplète est refusée.
//!
//! Une paire de trames I/P n'a qu'une trame décodable : l'autre est
//! interpolée (`Plans::trame_seule`).
//!
//! Refusé, par une erreur explicite : 4:4:4, extensions d'échelonnement
//! (scalable), images D de MPEG-1, image clé qui n'est pas une image I.
//!
//! La transformée inverse est celle de `idct` (celle de ffmpeg) : MPEG-2 n'en
//! fixe pas l'arithmétique, et d'autres décodeurs peuvent différer d'un
//! niveau sur quelques échantillons.

use std::sync::OnceLock;

use crate::bits::{codes_de_depart, Lecteur};
use crate::couleurs::Couleurs;
use crate::tables_mpeg::*;
use crate::vlc::Vlc;
use crate::{idct, Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("MPEG-2 : {quoi}"))
}

struct Tables {
    b14: Vlc,
    b15: Vlc,
    b1: Vlc,
    b10: Vlc,
    b12: Vlc,
    b13: Vlc,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| Tables { b14: Vlc::new(&B14), b15: Vlc::new(&B15), b1: Vlc::new(&B1), b10: Vlc::new(&B10), b12: Vlc::new(&B12), b13: Vlc::new(&B13) })
}

/// En-tête de séquence et ses extensions.
#[derive(Clone)]
struct Sequence {
    largeur: usize,
    hauteur: usize,
    mpeg2: bool,
    progressive: bool,
    /// 1 : 4:2:0, 2 : 4:2:2, 3 : 4:4:4.
    chroma: u8,
    aspect: u8,
    /// Matrices intra, ordre naturel : luminance, chrominance.
    intra: [u8; 64],
    intra_c: [u8; 64],
    couleurs: Option<Couleurs>,
    affichage: Option<(u32, u32)>,
    echelonnable: bool,
}

/// Matrice lue en ordre zigzag, rendue en ordre naturel.
fn matrice(l: &mut Lecteur) -> Result<[u8; 64], Erreur> {
    let mut m = [0u8; 64];
    for &pos in ZIGZAG.iter() {
        m[pos] = l.lire(8)? as u8;
    }
    if m.contains(&0) {
        return Err(Erreur::Incoherent("MPEG-2 : matrice de quantification nulle"));
    }
    Ok(m)
}

fn sequence(d: &[u8]) -> Result<Sequence, Erreur> {
    let mut l = Lecteur::new(d);
    let largeur = l.lire(12)? as usize;
    let hauteur = l.lire(12)? as usize;
    let aspect = l.lire(4)? as u8;
    l.lire(4)?; // frame_rate_code
    l.lire(18)?; // bit_rate_value
    l.marqueur()?;
    l.lire(10)?; // vbv_buffer_size_value
    l.lire(1)?; // constrained_parameters_flag
    let intra = if l.bit()? { matrice(&mut l)? } else { MATRICE_INTRA12 };
    if largeur == 0 || hauteur == 0 {
        return Err(Erreur::Incoherent("MPEG-2 : dimensions nulles"));
    }
    Ok(Sequence { largeur, hauteur, mpeg2: false, progressive: true, chroma: 1, aspect, intra, intra_c: intra, couleurs: None, affichage: None, echelonnable: false })
}

/// Extensions de séquence (identifiants 1, 2, 3, 5).
fn extension_sequence(s: &mut Sequence, d: &[u8]) -> Result<(), Erreur> {
    let mut l = Lecteur::new(d);
    match l.lire(4)? {
        1 => {
            s.mpeg2 = true;
            l.lire(8)?; // profile_and_level_indication
            s.progressive = l.bit()?;
            s.chroma = l.lire(2)? as u8;
            let (hx, vx) = (l.lire(2)? as usize, l.lire(2)? as usize);
            s.largeur = (s.largeur & 0xFFF) | hx << 12;
            s.hauteur = (s.hauteur & 0xFFF) | vx << 12;
            if s.chroma == 0 {
                return Err(Erreur::Incoherent("MPEG-2 : chroma_format réservé"));
            }
        }
        2 => {
            l.lire(3)?; // video_format
            if l.bit()? {
                let (p, t, m) = (l.lire(8)? as u8, l.lire(8)? as u8, l.lire(8)? as u8);
                s.couleurs = Some(Couleurs { primaires: p, transfert: t, matrice: m, pleine: false });
            }
            let lh = l.lire(14)?;
            l.marqueur()?;
            let lv = l.lire(14)?;
            if lh > 0 && lv > 0 {
                s.affichage = Some((lh, lv));
            }
        }
        3 => {
            if l.bit()? {
                s.intra = matrice(&mut l)?;
                s.intra_c = s.intra;
            }
            if l.bit()? {
                matrice(&mut l)?; // non intra
            }
            if l.bit()? {
                s.intra_c = matrice(&mut l)?;
            }
        }
        5 => s.echelonnable = true,
        _ => {}
    }
    Ok(())
}

/// En-tête d'image et extension de codage d'image.
#[derive(Clone, Copy)]
struct Image {
    genre: u8,
    f_code: [u8; 2],
    precision_dc: u8,
    /// 1 : trame du haut, 2 : trame du bas, 3 : image.
    structure: u8,
    image_dct: bool,
    dissimulation: bool,
    q_non_lineaire: bool,
    vlc_intra: bool,
    alterne: bool,
}

fn image(d: &[u8]) -> Result<Image, Erreur> {
    let mut l = Lecteur::new(d);
    l.lire(10)?; // temporal_reference
    let genre = l.lire(3)? as u8;
    Ok(Image { genre, f_code: [1, 1], precision_dc: 0, structure: 3, image_dct: true, dissimulation: false, q_non_lineaire: false, vlc_intra: false, alterne: false })
}

fn extension_image(im: &mut Image, d: &[u8]) -> Result<bool, Erreur> {
    let mut l = Lecteur::new(d);
    if l.lire(4)? != 8 {
        return Ok(false);
    }
    let f = [l.lire(4)? as u8, l.lire(4)? as u8];
    l.lire(8)?; // f_code arrière
    im.f_code = f;
    im.precision_dc = l.lire(2)? as u8;
    im.structure = l.lire(2)? as u8;
    l.lire(1)?; // top_field_first
    im.image_dct = l.bit()?;
    im.dissimulation = l.bit()?;
    im.q_non_lineaire = l.bit()?;
    im.vlc_intra = l.bit()?;
    im.alterne = l.bit()?;
    if im.structure == 0 {
        return Err(Erreur::Incoherent("MPEG-2 : picture_structure réservée"));
    }
    Ok(true)
}

/// Image en cours de décodage : plans de l'image entière, macroblocs reçus.
struct Tampon {
    mbl: usize,
    mbh: usize,
    y: Vec<u8>,
    cb: Vec<u8>,
    cr: Vec<u8>,
    /// Macroblocs décodés, par trame (0 : haut, 1 : bas) ou pour l'image (0).
    faits: [Vec<bool>; 2],
}

/// Décode une tranche dans `t`. `trame` : 0 ou 1 pour une trame, `None` pour une image.
fn tranche(t: &mut Tampon, s: &Sequence, im: &Image, code: u8, d: &[u8]) -> Result<(), Erreur> {
    let tb = tables();
    let mut l = Lecteur::new(d);
    let trame = match im.structure {
        1 => Some(0usize),
        2 => Some(1),
        _ => None,
    };
    let rangs = if trame.is_some() { t.mbh / 2 } else { t.mbh };
    let mut rang = code as usize - 1;
    if s.hauteur > 2800 {
        rang += (l.lire(3)? as usize) << 7;
    }
    if s.echelonnable {
        return Err(non_couvert("extension d'échelonnement"));
    }
    if rang >= rangs {
        return Err(Erreur::Incoherent("MPEG-2 : tranche au-delà de l'image"));
    }
    let echelle = |code: u32| -> i32 {
        if !s.mpeg2 {
            code as i32
        } else if im.q_non_lineaire {
            NON_LINEAIRE[code as usize] as i32
        } else {
            2 * code as i32
        }
    };
    let mut q = l.lire(5)?;
    if q == 0 {
        return Err(Erreur::Incoherent("MPEG-2 : quantiser_scale_code nul"));
    }
    while l.bit()? {
        l.lire(8)?; // intra_slice_flag… ou extra_information_slice
    }
    let reinit = 128i32 << im.precision_dc;
    let mut dc = [reinit; 3];
    let mut adresse = (rang * t.mbl) as isize - 1;
    let par_mb = match s.chroma {
        1 => 6,
        2 => 8,
        _ => return Err(non_couvert("chrominance 4:4:4")),
    };
    let scan: &[usize; 64] = if im.alterne { &ALTERNE_V } else { &ZIGZAG };
    let faits = &mut t.faits[trame.unwrap_or(0)];
    let total = rangs * t.mbl;
    loop {
        // macroblock_address_increment, échappements et bourrage compris.
        let mut increment = 0usize;
        loop {
            match l.voir(11) {
                0x008 => {
                    l.sauter(11)?;
                    increment += 33;
                }
                0x00F if !s.mpeg2 => l.sauter(11)?,
                _ => break,
            }
            if increment > total {
                return Err(Erreur::Incoherent("MPEG-2 : adresse de macrobloc démesurée"));
            }
        }
        let k = tb.b1.lire(&mut l)?;
        if k >= 33 {
            return Err(Erreur::Incoherent("MPEG-2 : bourrage de macrobloc inattendu"));
        }
        increment += k + 1;
        if increment != 1 && adresse >= rang as isize * t.mbl as isize {
            return Err(Erreur::Incoherent("MPEG-2 : macrobloc sauté dans une image I"));
        }
        adresse += increment as isize;
        let a = adresse as usize;
        if a >= total || faits[a] {
            return Err(Erreur::Incoherent("MPEG-2 : macrobloc hors de l'image ou décodé deux fois"));
        }
        // macroblock_type d'une image I : 1 (intra) ou 01 (intra, quantification).
        let quant = match l.voir(2) {
            2 | 3 => {
                l.sauter(1)?;
                false
            }
            1 => {
                l.sauter(2)?;
                true
            }
            _ => return Err(Erreur::Incoherent("MPEG-2 : macroblock_type inconnu")),
        };
        let dct_trame = s.mpeg2 && im.structure == 3 && !im.image_dct && l.bit()?;
        if quant {
            q = l.lire(5)?;
            if q == 0 {
                return Err(Erreur::Incoherent("MPEG-2 : quantiser_scale_code nul"));
            }
        }
        if im.dissimulation {
            // Vecteur de dissimulation : lu, sans effet sur une image intra décodable.
            if im.structure != 3 {
                l.lire(1)?;
            }
            for r in 0..2 {
                let c = tb.b10.lire(&mut l)?;
                if c != 0 {
                    l.lire(1)?;
                    if im.f_code[r] > 1 {
                        l.lire(im.f_code[r] as u32 - 1)?;
                    }
                }
            }
            l.marqueur()?;
        }
        let qs = echelle(q);
        let (mx, my) = (a % t.mbl, a / t.mbl);
        for b in 0..par_mb {
            let cc = if b < 4 { 0 } else { 1 + (b % 2) };
            let mut f = [0i32; 64];
            // Terme continu.
            let taille = if cc == 0 { tb.b12.lire(&mut l)? } else { tb.b13.lire(&mut l)? } as u32;
            let mut diff = 0i32;
            if taille > 0 {
                let v = l.lire(taille)? as i32;
                diff = if v < 1 << (taille - 1) { v - (1 << taille) + 1 } else { v };
            }
            dc[cc] += diff;
            if !(0..(2048 << im.precision_dc)).contains(&dc[cc]) {
                return Err(Erreur::Incoherent("MPEG-2 : terme continu hors bornes"));
            }
            f[0] = dc[cc] << (3 - im.precision_dc);
            // Coefficients alternatifs.
            let vlc = if im.vlc_intra { &tb.b15 } else { &tb.b14 };
            let w = if cc == 0 { &s.intra } else { &s.intra_c };
            let mut n = 1usize;
            let mut somme = f[0];
            loop {
                let k = vlc.lire(&mut l)?;
                if k == 112 {
                    break; // fin de bloc
                }
                let (run, niveau) = if k == 111 {
                    let run = l.lire(6)? as usize;
                    let niveau = if s.mpeg2 {
                        let v = l.signe(12)?;
                        if v == 0 || v == -2048 {
                            return Err(Erreur::Incoherent("MPEG-2 : niveau d'échappement interdit"));
                        }
                        v
                    } else {
                        match l.signe(8)? {
                            0 => l.lire(8)? as i32,
                            -128 => l.lire(8)? as i32 - 256,
                            v => v,
                        }
                    };
                    (run, niveau)
                } else {
                    let v = NIVEAUX12[k] as i32;
                    (PARCOURS12[k] as usize, if l.bit()? { -v } else { v })
                };
                n += run;
                if n > 63 {
                    return Err(Erreur::Incoherent("MPEG-2 : coefficients au-delà du bloc"));
                }
                let pos = scan[n];
                let mut v = (niveau.abs() as i64 * w[pos] as i64 * qs as i64 / if s.mpeg2 { 16 } else { 8 }) as i32;
                if !s.mpeg2 && v % 2 == 0 && v != 0 {
                    v -= 1; // MPEG-1 : coefficients rendus impairs
                }
                v = v.min(2048);
                let v = if niveau < 0 { -v } else { v.min(2047) };
                f[pos] = v;
                somme += v;
                n += 1;
            }
            if s.mpeg2 && somme % 2 == 0 {
                f[63] ^= 1; // contrôle de discordance (7.4.4)
            }
            let mut bloc = [0i16; 64];
            for (b16, &v) in bloc.iter_mut().zip(f.iter()) {
                *b16 = v as i16;
            }
            // Place du bloc dans les plans.
            let (s_y, s_c) = (t.mbl * 16, t.mbl * 8);
            match (cc, trame) {
                (0, None) => {
                    let (x, y, pas) = if dct_trame { ((b % 2) * 8, b / 2, 2) } else { ((b % 2) * 8, (b / 2) * 8, 1) };
                    idct::poser(&mut bloc, &mut t.y, (my * 16 + y) * s_y + mx * 16 + x, pas * s_y);
                }
                (0, Some(p)) => {
                    let (x, y) = ((b % 2) * 8, (b / 2) * 8);
                    idct::poser(&mut bloc, &mut t.y, (2 * (my * 16 + y) + p) * s_y + mx * 16 + x, 2 * s_y);
                }
                (_, trame) => {
                    let plan = if cc == 1 { &mut t.cb } else { &mut t.cr };
                    let hc = if s.chroma == 1 { 8 } else { 16 };
                    let bas = b >= 6; // 4:2:2 : blocs 6 et 7 en bas
                    match trame {
                        None => {
                            let (y, pas) = if s.chroma == 2 && dct_trame { (bas as usize, 2) } else { (bas as usize * 8, 1) };
                            idct::poser(&mut bloc, plan, (my * hc + y) * s_c + mx * 8, pas * s_c);
                        }
                        Some(p) => {
                            let y = bas as usize * 8;
                            idct::poser(&mut bloc, plan, (2 * (my * hc + y) + p) * s_c + mx * 8, 2 * s_c);
                        }
                    }
                }
            }
        }
        faits[a] = true;
        // Fin de tranche : un code de départ suit (23 zéros).
        if l.reste() < 24 || l.voir(23) == 0 {
            break;
        }
    }
    Ok(())
}

/// Les données commencent-elles par une trame seule, sans sa complémentaire ?
pub fn trame_isolee(d: &[u8]) -> bool {
    let mut images = 0;
    let mut premiere = None;
    for (p, code) in codes_de_depart(d) {
        match code {
            0x00 => images += 1,
            0xB5 if images > 0 => {
                if let Some(c) = d.get(p + 4..) {
                    let mut im = match image(&[0, 0x08]) {
                        Ok(i) => i,
                        Err(_) => return false,
                    };
                    if let Ok(true) = extension_image(&mut im, c) {
                        match (images, premiere) {
                            (1, None) => premiere = Some(im.structure),
                            (2, Some(s)) => return !(im.structure != 3 && im.structure != s && s != 3),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    matches!(premiere, Some(1 | 2))
}

/// Image qui commence les données, si c'est une trame : (trame du bas,
/// référence temporelle).
pub fn trame(d: &[u8]) -> Option<(bool, u32)> {
    let codes = codes_de_depart(d);
    let (k, &(p, _)) = codes.iter().enumerate().find(|(_, c)| c.1 == 0x00)?;
    let tr = Lecteur::new(d.get(p + 4..)?).lire(10).ok()?;
    let &(pe, _) = codes.get(k + 1).filter(|c| c.1 == 0xB5)?;
    let mut im = image(d.get(p + 4..)?).ok()?;
    if !extension_image(&mut im, d.get(pe + 4..)?).ok()? || im.structure == 3 {
        return None;
    }
    Some((im.structure == 2, tr))
}

/// Proportions d'un pixel : MPEG-2, d'après le rapport de l'image affichée ;
/// MPEG-1, d'après le code de forme des pixels.
fn sar(s: &Sequence) -> Option<(u32, u32)> {
    if s.mpeg2 {
        let (n, d) = match s.aspect {
            2 => (4, 3),
            3 => (16, 9),
            4 => (221, 100),
            _ => return None,
        };
        // La taille d'affichage n'est prise que si elle est vraisemblable.
        let (l, h) = match s.affichage {
            Some((l, h)) if l as usize <= s.largeur && h as usize <= s.hauteur && l * 2 >= s.largeur as u32 && h * 2 >= s.hauteur as u32 => (l, h),
            _ => (s.largeur as u32, s.hauteur as u32),
        };
        Some((n * h, d * l))
    } else {
        // Hauteur/largeur d'un pixel (tableau 2-D.10 de MPEG-1), en dix-millièmes.
        const RAPPORTS: [u32; 15] = [0, 10000, 6735, 7031, 7615, 8055, 8437, 8935, 9157, 9815, 10255, 10695, 10950, 11575, 12015];
        let r = *RAPPORTS.get(s.aspect as usize)?;
        (r > 0 && r != 10000).then_some((10000, r))
    }
}

/// `config` : en-têtes de séquence de la piste (ou rien) ; `donnees` : l'image clé.
pub fn decoder(config: &[u8], donnees: &[u8]) -> Result<Plans, Erreur> {
    let mut seq: Option<Sequence> = None;
    let mut sources: Vec<(&[u8], usize, u8)> = Vec::new(); // (données, position, code)
    for d in [config, donnees] {
        let codes = codes_de_depart(d);
        for &(p, c) in &codes {
            sources.push((d, p, c));
        }
    }
    let mut t: Option<Tampon> = None;
    let mut im: Option<Image> = None;
    // Trames reçues : (structure, intra) ; une image complète met fin au décodage.
    let mut trames: Vec<u8> = Vec::new();
    let mut seconde_inter = false;
    let mut apres_sequence = false;
    let mut fini = false;
    for (k, &(d, p, code)) in sources.iter().enumerate() {
        let fin = sources.get(k + 1).filter(|n| std::ptr::eq(n.0, d)).map_or(d.len(), |n| n.1);
        let corps = &d[(p + 4).min(fin)..fin];
        match code {
            0xB3 => {
                if t.is_some() {
                    break; // nouvelle séquence après l'image
                }
                seq = Some(sequence(corps)?);
                apres_sequence = true;
            }
            0xB5 => {
                let id = corps.first().map_or(0, |b| b >> 4);
                if let (Some(i), false, 8) = (im.as_mut(), apres_sequence, id) {
                    extension_image(i, corps)?;
                } else if let Some(s) = seq.as_mut() {
                    // Séquence, affichage ; matrices (aussi après une image : elles valent dès elle).
                    if apres_sequence || id == 3 {
                        extension_sequence(s, corps)?;
                    }
                }
            }
            0xB8 => {}
            0x00 => {
                apres_sequence = false;
                if let Some(i) = im {
                    trames.push(i.structure);
                }
                // Image entière, ou deux trames : c'est assez.
                if trames.first() == Some(&3) || trames.len() >= 2 {
                    fini = true;
                    break;
                }
                let s = seq.as_ref().ok_or(Erreur::Incoherent("MPEG-2 : image sans en-tête de séquence"))?;
                let i = image(corps)?;
                if i.genre != 1 {
                    if trames.is_empty() {
                        return Err(non_couvert(if i.genre == 4 { "image D (MPEG-1)" } else { "image clé qui n'est pas une image I" }));
                    }
                    seconde_inter = true;
                    break;
                }
                if t.is_none() {
                    let mbl = s.largeur.div_ceil(16);
                    let mbh = if s.progressive { s.hauteur.div_ceil(16) } else { 2 * s.hauteur.div_ceil(32) };
                    if (mbl * 16) as u64 * (mbh * 16) as u64 > crate::MAX_PIXELS {
                        return Err(Erreur::TropGrand("image"));
                    }
                    let hc = if s.chroma == 1 { 8 } else { 16 };
                    t = Some(Tampon { mbl, mbh, y: vec![0; mbl * mbh * 256], cb: vec![128; mbl * mbh * 8 * hc], cr: vec![128; mbl * mbh * 8 * hc], faits: [vec![false; mbl * mbh], vec![false; mbl * mbh]] });
                }
                im = Some(i);
            }
            0x01..=0xAF => {
                let (Some(s), Some(i), Some(t)) = (seq.as_ref(), im.as_ref(), t.as_mut()) else { continue };
                if i.structure != 3 && !s.mpeg2 {
                    return Err(Erreur::Incoherent("MPEG-1 : trame"));
                }
                // Seconde trame de même parité que la première : on s'arrête.
                if trames.first().is_some_and(|&f| f == i.structure) {
                    fini = true;
                    break;
                }
                tranche(t, s, i, code, corps)?;
            }
            0xB7 => break,
            _ => {}
        }
    }
    let _ = fini;
    if let Some(i) = im {
        if !seconde_inter && trames.len() < 2 && trames.first() != Some(&3) {
            trames.push(i.structure);
        }
    }
    let s = seq.ok_or(Erreur::Incoherent("MPEG-2 : image sans en-tête de séquence"))?;
    let mut t = t.ok_or(Erreur::Incoherent("MPEG-2 : aucune image"))?;
    let premiere = *trames.first().ok_or(Erreur::Incoherent("MPEG-2 : aucune image"))?;
    let rangs_trame = t.mbh / 2;
    let complet = |f: &Vec<bool>, n: usize| f[..n].iter().all(|&x| x);
    let trame_seule;
    if premiere == 3 {
        if !complet(&t.faits[0], t.mbl * t.mbh) {
            return Err(Erreur::Incoherent("MPEG-2 : image incomplète"));
        }
        trame_seule = false;
    } else {
        let p = (premiere - 1) as usize;
        if !complet(&t.faits[p], t.mbl * rangs_trame) {
            return Err(Erreur::Incoherent("MPEG-2 : trame incomplète"));
        }
        let seconde = trames.get(1).is_some_and(|&f| f != premiere && f != 3) && complet(&t.faits[1 - p], t.mbl * rangs_trame);
        trame_seule = !seconde;
        if trame_seule {
            // Trame manquante : moyenne des lignes voisines de la trame décodée.
            let hc = if s.chroma == 1 { 8 } else { 16 };
            for (plan, larg, haut) in [(&mut t.y, t.mbl * 16, t.mbh * 16), (&mut t.cb, t.mbl * 8, t.mbh * hc), (&mut t.cr, t.mbl * 8, t.mbh * hc)] {
                for r in 0..haut / 2 {
                    let dst = 2 * r + 1 - p;
                    let (a, b) = if p == 1 { (2 * r.saturating_sub(1) + 1, 2 * r + 1) } else { (2 * r, 2 * (r + 1).min(haut / 2 - 1)) };
                    for x in 0..larg {
                        plan[dst * larg + x] = ((plan[a * larg + x] as u16 + plan[b * larg + x] as u16).div_ceil(2)) as u8;
                    }
                }
            }
        }
    }
    // Recadrage aux dimensions annoncées.
    let (l, h) = (s.largeur, s.hauteur);
    let (sy, sc) = (t.mbl * 16, t.mbl * 8);
    let (lc, hcr) = (l.div_ceil(2), if s.chroma == 1 { h.div_ceil(2) } else { h });
    let mut y = Vec::with_capacity(l * h);
    for r in 0..h {
        y.extend_from_slice(&t.y[r * sy..r * sy + l]);
    }
    let (mut cb, mut cr) = (Vec::with_capacity(lc * hcr), Vec::with_capacity(lc * hcr));
    for r in 0..hcr {
        cb.extend_from_slice(&t.cb[r * sc..r * sc + lc]);
        cr.extend_from_slice(&t.cr[r * sc..r * sc + lc]);
    }
    Ok(Plans { largeur: l, hauteur: h, y, cb, cr, a: Vec::new(), sous_h: 2, sous_v: if s.chroma == 1 { 2 } else { 1 }, profondeur: 8, couleurs: s.couleurs, sar: sar(&s), trame_seule })
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Trames séparées : une trame seule se reconnaît, une paire non ; la
    /// paire se décode entière, la trame seule avec l'autre interpolée.
    #[test]
    fn trames_isolees_et_paires() {
        let ts = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mpeg2-trames.ts")).unwrap();
        let v = crate::Video::ouvrir(&ts).unwrap();
        let e = v.echantillon(&ts, 0).unwrap();
        let es = e.entree.donnees;
        let images: Vec<usize> = codes_de_depart(&es).into_iter().filter(|c| c.1 == 0x00).map(|c| c.0).collect();
        assert!(images.len() >= 2);
        let premiere = &es[..images[1]];
        assert_eq!(trame(&es), Some((false, 0)));
        assert!(!trame_isolee(&es));
        assert!(trame_isolee(premiere));
        assert!(!decoder(&e.entree.config, &es).unwrap().trame_seule);
        let seule = decoder(&e.entree.config, premiere).unwrap();
        assert!(seule.trame_seule);
        // Les lignes de la trame décodée sont celles de la paire.
        let paire = decoder(&e.entree.config, &es).unwrap();
        let l = paire.largeur;
        for r in (0..paire.hauteur).step_by(2) {
            assert_eq!(seule.y[r * l..(r + 1) * l], paire.y[r * l..(r + 1) * l]);
        }
    }
}

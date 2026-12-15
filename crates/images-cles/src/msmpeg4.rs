//! Images intra du MPEG-4 de Microsoft, en Rust sûr : MS-MPEG4 v2 (`MP42`),
//! v3 (`MP43`, `DIV3` : DivX ;-) 3), WMV1 (Windows Media Video 7) et WMV2
//! (Windows Media Video 8), en AVI et en ASF.
//!
//! Ces codecs dérivent de H.263 et de MPEG-4 Part 2 avec leurs propres
//! tables : motif des blocs codés prédit, terme continu prédit (tables 0 et
//! 1), six tables de coefficients, trois échappements, balayages propres à
//! WMV1 et WMV2, transformée inverse propre à WMV2, filtre de déblocage de
//! H.263 pour WMV2. Les dimensions viennent du conteneur.
//!
//! Le décodage suit ffmpeg (`msmpeg4dec.c`, `msmpeg4.c`, `wmv2dec.c`), qui
//! sert de référence : en particulier, pour MS-MPEG4 v3, ffmpeg garde par
//! défaut les échelles du terme continu de ses anciennes versions
//! (`workaround_bugs`), reprises ici. Refusés, par une erreur explicite :
//! MS-MPEG4 v1 (aucun encodeur pour le vérifier) et les images « X8 » de
//! WMV2 (codage intra propre, `intrax8`).

use std::sync::OnceLock;

use crate::bits::Lecteur;
use crate::h263::{filtrer_mb, Coefficients, Image};
use crate::tables_mpeg::{ALTERNE_H, ALTERNE_V, B8, ZIGZAG};
use crate::tables_msmpeg4::*;
use crate::vlc::{Vlc, VlcLong};
use crate::{Erreur, Plans};

fn non_couvert(quoi: &str) -> Erreur {
    Erreur::CodecNonCouvert(format!("MPEG-4 de Microsoft : {quoi}"))
}

const PRESQUE_RIEN: Erreur = Erreur::Incoherent("MPEG-4 de Microsoft : image trop courte pour ses macroblocs");

struct Tables {
    rl: Vec<Coefficients>,
    /// Plus grand niveau pour (dernier, parcours), plus grand parcours pour
    /// (dernier, niveau), de chaque table.
    lmax: Vec<[[u8; 64]; 2]>,
    rmax: Vec<[[u8; 128]; 2]>,
    mb_intra: Vlc,
    cbpy: Vlc,
    v2_cbpc: Vlc,
    dc_lum: [VlcLong; 2],
    dc_chrom: [VlcLong; 2],
    v2_dc_lum: VlcLong,
    v2_dc_chrom: VlcLong,
}

/// Codes du terme continu de MS-MPEG4 v2 : ceux de MPEG-4, complémentés
/// (`init_h263_dc_for_msmpeg4`), suivis du niveau ; valeur : niveau + 256.
fn dc_v2(tailles: &[(u32, u8); 13]) -> Vec<(u32, u8)> {
    (-256i32..256)
        .map(|niveau| {
            let taille = 32 - niveau.unsigned_abs().leading_zeros();
            let l = if niveau < 0 { (-niveau) as u32 ^ ((1 << taille) - 1) } else { niveau as u32 };
            let (mut code, mut n) = (tailles[taille as usize].0, tailles[taille as usize].1 as u32);
            code ^= (1 << n) - 1;
            if taille > 0 {
                code = (code << taille) | l;
                n += taille;
                if taille > 8 {
                    code = (code << 1) | 1;
                    n += 1;
                }
            }
            (code, n as u8)
        })
        .collect()
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut lmax = Vec::new();
        let mut rmax = Vec::new();
        for t in RL_MSMPEG4 {
            let (mut lm, mut rm) = ([[0u8; 64]; 2], [[0u8; 128]; 2]);
            for k in 0..t.parcours.len() {
                let last = (k >= t.dernier) as usize;
                let (run, niveau) = (t.parcours[k] as usize, t.niveaux[k] as usize);
                lm[last][run] = lm[last][run].max(niveau as u8);
                rm[last][niveau] = rm[last][niveau].max(run as u8);
            }
            lmax.push(lm);
            rmax.push(rm);
        }
        Tables {
            rl: RL_MSMPEG4.iter().map(|t| Coefficients::new(t)).collect(),
            lmax,
            rmax,
            mb_intra: Vlc::new(&MB_INTRA),
            cbpy: Vlc::new(&B8),
            v2_cbpc: Vlc::new(&V2_INTRA_CBPC),
            dc_lum: [VlcLong::new(&DC_LUM[0]), VlcLong::new(&DC_LUM[1])],
            dc_chrom: [VlcLong::new(&DC_CHROM[0]), VlcLong::new(&DC_CHROM[1])],
            v2_dc_lum: VlcLong::new(&dc_v2(&DC_MPEG4_LUM)),
            v2_dc_chrom: VlcLong::new(&dc_v2(&DC_MPEG4_CHROM)),
        }
    })
}

/// 0, 10 ou 11 : 0, 1 ou 2 (`decode012`).
fn decode012(l: &mut Lecteur) -> Result<usize, Erreur> {
    Ok(if !l.bit()? { 0 } else { 1 + l.bit()? as usize })
}

/// Transformée inverse de WMV2 (`wmv2dsp.c`), posée dans le plan.
fn poser_wmv2(b: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize) {
    const W: [i32; 8] = [2048, 2841, 2676, 2408, 2048, 1609, 1108, 565];
    for r in 0..8 {
        let x = |k: usize| b[8 * r + k] as i32;
        let a1 = W[1] * x(1) + W[7] * x(7);
        let a7 = W[7] * x(1) - W[1] * x(7);
        let a5 = W[5] * x(5) + W[3] * x(3);
        let a3 = W[3] * x(5) - W[5] * x(3);
        let a2 = W[2] * x(2) + W[6] * x(6);
        let a6 = W[6] * x(2) - W[2] * x(6);
        let a0 = W[0] * x(0) + W[0] * x(4);
        let a4 = W[0] * x(0) - W[0] * x(4);
        let s1 = (181u32.wrapping_mul((a1 - a5 + a7 - a3) as u32).wrapping_add(128) as i32) >> 8;
        let s2 = (181u32.wrapping_mul((a1 - a5 - a7 + a3) as u32).wrapping_add(128) as i32) >> 8;
        let v = [
            (a0 + a2 + a1 + a5 + 128) >> 8,
            (a4 + a6 + s1 + 128) >> 8,
            (a4 - a6 + s2 + 128) >> 8,
            (a0 - a2 + a7 + a3 + 128) >> 8,
            (a0 - a2 - a7 - a3 + 128) >> 8,
            (a4 - a6 - s2 + 128) >> 8,
            (a4 + a6 - s1 + 128) >> 8,
            (a0 + a2 - a1 - a5 + 128) >> 8,
        ];
        for k in 0..8 {
            b[8 * r + k] = v[k] as i16;
        }
    }
    for c in 0..8 {
        let x = |k: usize| b[8 * k + c] as i32;
        let a1 = (W[1] * x(1) + W[7] * x(7) + 4) >> 3;
        let a7 = (W[7] * x(1) - W[1] * x(7) + 4) >> 3;
        let a5 = (W[5] * x(5) + W[3] * x(3) + 4) >> 3;
        let a3 = (W[3] * x(5) - W[5] * x(3) + 4) >> 3;
        let a2 = (W[2] * x(2) + W[6] * x(6) + 4) >> 3;
        let a6 = (W[6] * x(2) - W[2] * x(6) + 4) >> 3;
        let a0 = (W[0] * x(0) + W[0] * x(4)) >> 3;
        let a4 = (W[0] * x(0) - W[0] * x(4)) >> 3;
        let s1 = (181u32.wrapping_mul((a1 - a5 + a7 - a3) as u32).wrapping_add(128) as i32) >> 8;
        let s2 = (181u32.wrapping_mul((a1 - a5 - a7 + a3) as u32).wrapping_add(128) as i32) >> 8;
        let v = [
            (a0 + a2 + a1 + a5 + (1 << 13)) >> 14,
            (a4 + a6 + s1 + (1 << 13)) >> 14,
            (a4 - a6 + s2 + (1 << 13)) >> 14,
            (a0 - a2 + a7 + a3 + (1 << 13)) >> 14,
            (a0 - a2 - a7 - a3 + (1 << 13)) >> 14,
            (a4 - a6 - s2 + (1 << 13)) >> 14,
            (a4 + a6 - s1 + (1 << 13)) >> 14,
            (a0 + a2 - a1 - a5 + (1 << 13)) >> 14,
        ];
        for k in 0..8 {
            // Lignes intermédiaires sur 16 bits, comme en C (`short`).
            b[8 * k + c] = v[k] as i16;
        }
    }
    for r in 0..8 {
        for k in 0..8 {
            plan[o + r * s + k] = (b[8 * r + k] as i32).clamp(0, 255) as u8;
        }
    }
}

/// Prédiction des coefficients : première colonne et première ligne de chaque bloc.
#[derive(Clone, Copy)]
struct Ac {
    col: [i32; 8],
    ligne: [i32; 8],
}

const AC_VIDE: Ac = Ac { col: [0; 8], ligne: [0; 8] };

/// `version` : 2 (MP42), 3 (MP43), 4 (WMV1), 5 (WMV2) ; `config` : données
/// du codec (WMV2 : 4 octets) ; dimensions du conteneur.
pub fn decoder(config: &[u8], d: &[u8], version: u8, largeur: usize, hauteur: usize) -> Result<Plans, Erreur> {
    let tb = tables();
    if largeur == 0 || hauteur == 0 {
        return Err(Erreur::Incoherent("MPEG-4 de Microsoft : dimensions inconnues"));
    }
    // Image allouée après l'en-tête : au moins un bit par macrobloc.
    let (mbl, mbh) = (largeur.div_ceil(16), hauteur.div_ceil(16));
    let nmb = mbl.saturating_mul(mbh);
    let mut l = Lecteur::new(d);
    // En-tête d'image.
    let filtre;
    let hauteur_tranche;
    let qp;
    let (mut rl_y, mut rl_c, mut table_dc, mut rl_par_mb) = (2usize, 2usize, 0usize, false);
    if version == 5 {
        // WMV2 : en-tête du codec (données du conteneur), puis de l'image.
        if config.len() < 4 {
            return Err(Erreur::Incoherent("WMV2 : en-tête du codec absent"));
        }
        let mut c = Lecteur::new(config);
        c.lire(5 + 11 + 1)?; // cadence, débit, mspel
        filtre = c.bit()?;
        c.lire(1)?; // transformée adaptative (images prédites)
        let j = c.bit()?;
        c.lire(1)?;
        let rl_bit = c.bit()?;
        let code = c.lire(3)? as usize;
        if code == 0 {
            return Err(Erreur::Incoherent("WMV2 : nombre de tranches nul"));
        }
        hauteur_tranche = mbh / code;
        if l.bit()? {
            return Err(non_couvert("image clé qui n'est pas intra"));
        }
        l.lire(7)?;
        qp = l.lire(5)? as i32;
        if j && l.bit()? {
            return Err(non_couvert("WMV2 : image intra « X8 » (J-frame)"));
        }
        rl_par_mb = rl_bit && l.bit()?;
        if !rl_par_mb {
            rl_c = decode012(&mut l)?;
            rl_y = decode012(&mut l)?;
        }
        table_dc = l.bit()? as usize;
        if (l.reste() as u64) < nmb as u64 {
            return Err(PRESQUE_RIEN);
        }
    } else {
        if (l.reste() as u64) < nmb as u64 {
            return Err(PRESQUE_RIEN);
        }
        filtre = false;
        if l.lire(2)? != 0 {
            return Err(non_couvert("image clé qui n'est pas intra"));
        }
        qp = l.lire(5)? as i32;
        let code = l.lire(5)? as usize;
        if code < 0x17 {
            return Err(Erreur::Incoherent("MPEG-4 de Microsoft : code de tranches invalide"));
        }
        hauteur_tranche = mbh / (code - 0x16);
        match version {
            3 => {
                rl_c = decode012(&mut l)?;
                rl_y = decode012(&mut l)?;
                table_dc = l.bit()? as usize;
            }
            4 => {
                // En-tête étendu dans l'image : cadence, débit, arrondi.
                l.lire(5)?;
                let debit = l.lire(11)? * 1024;
                l.lire(1)?;
                rl_par_mb = debit > 50 * 1024 && l.bit()?;
                if !rl_par_mb {
                    rl_c = decode012(&mut l)?;
                    rl_y = decode012(&mut l)?;
                }
                table_dc = l.bit()? as usize;
            }
            _ => {}
        }
    }
    if qp == 0 {
        return Err(Erreur::Incoherent("MPEG-4 de Microsoft : QP nul"));
    }
    if hauteur_tranche == 0 {
        return Err(Erreur::Incoherent("MPEG-4 de Microsoft : tranches plus nombreuses que les rangées"));
    }
    let mut im = Image::new(largeur, hauteur)?;
    let (echelle_y, echelle_c) = match version {
        2 => (8, 8),
        3 => (ECHELLE_Y_ANCIENNE[qp as usize] as i32, ECHELLE_C_WMV1[qp as usize] as i32),
        _ => (ECHELLE_Y_WMV1[qp as usize] as i32, ECHELLE_C_WMV1[qp as usize] as i32),
    };
    let (balayage, bal_h, bal_v): (&[usize; 64], &[usize; 64], &[usize; 64]) = if version >= 4 { (&BALAYAGES_WMV1[1], &BALAYAGES_WMV1[2], &BALAYAGES_WMV1[3]) } else { (&ZIGZAG, &ALTERNE_H, &ALTERNE_V) };
    let run_diff = (version >= 4) as usize;
    let (qmul, qadd) = (2 * qp, (qp - 1) | 1);
    // Termes continus reconstruits (niveau × échelle) et motifs codés, par
    // bloc de luminance (2 × 2 par macrobloc) et de chrominance ; prédiction
    // des coefficients.
    let mut dc_l = vec![1024i32; 4 * nmb];
    let mut dc_c = [vec![1024i32; nmb], vec![1024i32; nmb]];
    let mut codes = vec![false; 4 * nmb];
    let mut ac_l = vec![AC_VIDE; 4 * nmb];
    let mut ac_c = [vec![AC_VIDE; nmb], vec![AC_VIDE; nmb]];
    let qps = vec![qp; nmb];
    // Échappements de type 3 de WMV1 et WMV2 : longueurs fixées au premier.
    let mut esc3: Option<(u32, u32)> = None;
    let mut debut_tranche = 0usize;
    for my in 0..mbh {
        if my == debut_tranche + hauteur_tranche {
            // Nouvelle tranche : prédiction du haut coupée (v2, v3).
            debut_tranche = my;
            if version < 4 {
                for mx in 0..mbl {
                    let m = (my - 1) * mbl + mx;
                    ac_l[4 * m + 2] = AC_VIDE;
                    ac_l[4 * m + 3] = AC_VIDE;
                    ac_c[0][m] = AC_VIDE;
                    ac_c[1][m] = AC_VIDE;
                }
            }
        }
        let premiere_ligne = my == debut_tranche;
        for mx in 0..mbl {
            let mb = my * mbl + mx;
            // Motif des blocs codés.
            let cbp = if version == 2 {
                let c = tb.v2_cbpc.lire(&mut l)?;
                (c, l.bit()?)
            } else {
                let code = tb.mb_intra.lire(&mut l)?;
                let mut cbp = 0usize;
                for i in 0..6 {
                    let mut v = (code >> (5 - i)) & 1 == 1;
                    if i < 4 {
                        // Prédiction : B (haut gauche) = C (haut) ? A (gauche) : C.
                        let (bx, by) = (2 * mx + i % 2, 2 * my + i / 2);
                        let lire = |x: isize, y: isize| -> bool {
                            if x < 0 || y < 0 {
                                return false;
                            }
                            let (x, y) = (x as usize, y as usize);
                            codes[4 * ((y / 2) * mbl + x / 2) + (y % 2) * 2 + x % 2]
                        };
                        let (bxi, byi) = (bx as isize, by as isize);
                        let (a, b, c) = (lire(bxi - 1, byi), lire(bxi - 1, byi - 1), lire(bxi, byi - 1));
                        v ^= if b == c { a } else { c };
                        codes[4 * mb + i] = v;
                    }
                    cbp |= (v as usize) << (5 - i);
                }
                (cbp, l.bit()?)
            };
            let (mut cbp, ac_pred) = cbp;
            if version == 2 {
                cbp |= tb.cbpy.lire(&mut l)? << 2;
            } else if rl_par_mb && cbp != 0 {
                rl_y = decode012(&mut l)?;
                rl_c = rl_y;
            }
            for b in 0..6usize {
                let chroma = b >= 4;
                let echelle = if chroma { echelle_c } else { echelle_y };
                // Terme continu.
                let mut niveau = if version == 2 {
                    (if chroma { tb.v2_dc_chrom.lire(&mut l)? } else { tb.v2_dc_lum.lire(&mut l)? }) as i32 - 256
                } else {
                    let k = if chroma { tb.dc_chrom[table_dc].lire(&mut l)? } else { tb.dc_lum[table_dc].lire(&mut l)? } as i32;
                    if k == 119 {
                        let n = l.lire(8)? as i32;
                        if l.bit()? {
                            -n
                        } else {
                            n
                        }
                    } else if k != 0 && l.bit()? {
                        -k
                    } else {
                        k
                    }
                };
                // Prédiction : voisins A (gauche), B (haut gauche), C (haut).
                let (a, bb, c) = if chroma {
                    let p = &dc_c[b - 4];
                    let lire = |x: isize, y: isize| if x < 0 || y < 0 { 1024 } else { p[y as usize * mbl + x as usize] };
                    let (x, y) = (mx as isize, my as isize);
                    (lire(x - 1, y), lire(x - 1, y - 1), lire(x, y - 1))
                } else {
                    let (gx, gy) = ((2 * mx + b % 2) as isize, (2 * my + b / 2) as isize);
                    let lire = |x: isize, y: isize| {
                        if x < 0 || y < 0 {
                            return 1024;
                        }
                        let (x, y) = (x as usize, y as usize);
                        dc_l[4 * ((y / 2) * mbl + x / 2) + (y % 2) * 2 + x % 2]
                    };
                    (lire(gx - 1, gy), lire(gx - 1, gy - 1), lire(gx, gy - 1))
                };
                let (mut bb, mut c) = (bb, c);
                if premiere_ligne && b & 2 == 0 && version < 4 {
                    bb = 1024;
                    c = 1024;
                }
                let div = |v: i32| (v + (echelle >> 1)) / echelle;
                let (a, bb, c) = (div(a), div(bb), div(c));
                let haut = if version > 3 { (a - bb).abs() < (bb - c).abs() } else { (a - bb).abs() <= (bb - c).abs() };
                niveau += if haut { c } else { a };
                if niveau > 256 * echelle {
                    return Err(Erreur::Incoherent("MPEG-4 de Microsoft : terme continu hors bornes"));
                }
                if chroma {
                    dc_c[b - 4][mb] = niveau * echelle;
                } else {
                    dc_l[4 * mb + b] = niveau * echelle;
                }
                let mut bloc = [0i32; 64];
                bloc[0] = niveau;
                // Coefficients.
                if cbp >> (5 - b) & 1 == 1 {
                    let t = if chroma { 3 + rl_c } else { rl_y };
                    let table = &tb.rl[t];
                    let scan: &[usize; 64] = if ac_pred {
                        if haut {
                            bal_h
                        } else {
                            bal_v
                        }
                    } else {
                        balayage
                    };
                    // Prochaine position libre, après le terme continu.
                    let mut i = 1usize;
                    loop {
                        let (dernier, run, niveau) = match table.lire(&mut l)? {
                            Some((dernier, run, n)) => (dernier, run, if l.bit()? { -n } else { n }),
                            None => {
                                if !l.bit()? {
                                    if !l.bit()? {
                                        // Troisième échappement.
                                        if version <= 3 {
                                            let dernier = l.bit()?;
                                            let run = l.lire(6)? as usize;
                                            (dernier, run, l.signe(8)?)
                                        } else {
                                            let dernier = l.bit()?;
                                            let (ll, rl) = match esc3 {
                                                Some(e) => e,
                                                None => {
                                                    let ll = if qp < 8 {
                                                        let ll = l.lire(3)?;
                                                        if ll == 0 {
                                                            8 + l.lire(1)?
                                                        } else {
                                                            ll
                                                        }
                                                    } else {
                                                        let mut ll = 2;
                                                        while ll < 8 && l.voir(1) == 0 {
                                                            ll += 1;
                                                            l.sauter(1)?;
                                                        }
                                                        if ll < 8 {
                                                            l.sauter(1)?;
                                                        }
                                                        ll
                                                    };
                                                    let e = (ll, l.lire(2)? + 3);
                                                    esc3 = Some(e);
                                                    e
                                                }
                                            };
                                            let run = l.lire(rl)? as usize;
                                            let signe = l.bit()?;
                                            let n = l.lire(ll)? as i32;
                                            (dernier, run, if signe { -n } else { n })
                                        }
                                    } else {
                                        // Deuxième échappement : parcours + plus grand parcours.
                                        let (dernier, run, n) = table.lire(&mut l)?.ok_or(Erreur::Incoherent("MPEG-4 de Microsoft : échappement dans un échappement"))?;
                                        let run = run + tb.rmax[t][dernier as usize][n as usize] as usize + run_diff;
                                        (dernier, run, if l.bit()? { -n } else { n })
                                    }
                                } else {
                                    // Premier échappement : niveau + plus grand niveau.
                                    let (dernier, run, n) = table.lire(&mut l)?.ok_or(Erreur::Incoherent("MPEG-4 de Microsoft : échappement dans un échappement"))?;
                                    let n = n + tb.lmax[t][dernier as usize][run] as i32;
                                    (dernier, run, if l.bit()? { -n } else { n })
                                }
                            }
                        };
                        i += run;
                        // Au-delà du bloc, ou dernier coefficient sans « last » :
                        // ignoré, et le bloc s'arrête (ffmpeg, par défaut).
                        if i > 63 || (i == 63 && !dernier) {
                            break;
                        }
                        bloc[scan[i]] = niveau;
                        i += 1;
                        if dernier {
                            break;
                        }
                    }
                }
                // Prédiction des coefficients (ff_mpeg4_pred_ac), puis mise en réserve.
                let (vx, vy) = if chroma { (mx as isize, my as isize) } else { ((2 * mx + b % 2) as isize, (2 * my + b / 2) as isize) };
                let lire_ac = |x: isize, y: isize| -> Ac {
                    if x < 0 || y < 0 {
                        return AC_VIDE;
                    }
                    let (x, y) = (x as usize, y as usize);
                    if chroma {
                        ac_c[b - 4][y * mbl + x]
                    } else {
                        ac_l[4 * ((y / 2) * mbl + x / 2) + (y % 2) * 2 + x % 2]
                    }
                };
                if ac_pred {
                    if haut {
                        let p = lire_ac(vx, vy - 1);
                        for (v, q) in bloc[1..8].iter_mut().zip(&p.ligne[1..]) {
                            *v += q;
                        }
                    } else {
                        let p = lire_ac(vx - 1, vy);
                        for k in 1..8 {
                            bloc[8 * k] += p.col[k];
                        }
                    }
                }
                let mut g = AC_VIDE;
                for k in 1..8 {
                    g.col[k] = bloc[8 * k];
                    g.ligne[k] = bloc[k];
                }
                if chroma {
                    ac_c[b - 4][mb] = g;
                } else {
                    ac_l[4 * mb + b] = g;
                }
                // Quantification inverse (dct_unquantize_h263_intra).
                let mut x = [0i16; 64];
                x[0] = (bloc[0] * echelle) as i16;
                for k in 1..64 {
                    let n = bloc[k];
                    if n != 0 {
                        x[k] = (if n < 0 { n * qmul - qadd } else { n * qmul + qadd }) as i16;
                    }
                }
                if version == 5 {
                    let (sy, sc) = (mbl * 16, mbl * 8);
                    match b {
                        0..=3 => poser_wmv2(&mut x, &mut im.y, (my * 16 + (b / 2) * 8) * sy + mx * 16 + (b % 2) * 8, sy),
                        4 => poser_wmv2(&mut x, &mut im.cb, my * 8 * sc + mx * 8, sc),
                        _ => poser_wmv2(&mut x, &mut im.cr, my * 8 * sc + mx * 8, sc),
                    }
                } else {
                    im.poser(b, mx, my, &mut x);
                }
            }
            if filtre {
                filtrer_mb(&mut im, mx, my, &qps, &|q| q);
            }
        }
    }
    Ok(im.plans(largeur, hauteur, None))
}

/// L'image est-elle intra ? D'après son premier bit (WMV2) ou ses deux premiers.
pub fn est_intra(d: &[u8], version: u8) -> Option<bool> {
    let b = *d.first()?;
    Some(if version == 5 { b & 0x80 == 0 } else { b >> 6 == 0 })
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn terme_continu_v2() {
        // Niveau 0 : code de taille 0 complémenté ; niveaux ±1 : taille 1.
        let t = dc_v2(&DC_MPEG4_LUM);
        assert_eq!(t.len(), 512);
        let (c0, l0) = DC_MPEG4_LUM[0];
        assert_eq!(t[256], (c0 ^ ((1 << l0) - 1), l0));
        let (c1, l1) = DC_MPEG4_LUM[1];
        assert_eq!(t[257], (((c1 ^ ((1 << l1) - 1)) << 1) | 1, l1 + 1));
        assert_eq!(t[255], ((c1 ^ ((1 << l1) - 1)) << 1, l1 + 1));
        // Niveau -256 : taille 9, bit de marque final ; 255 : taille 8, sans.
        assert_eq!(t[0].1, DC_MPEG4_LUM[9].1 + 9 + 1);
        assert_eq!(t[0].0 & 1, 1);
        assert_eq!(t[511].1, DC_MPEG4_LUM[8].1 + 8);
        assert!(crate::vlc::sans_prefixe(&t));
    }

    #[test]
    fn transformee_wmv2() {
        // Terme continu seul : bloc uniforme.
        let mut b = [0i16; 64];
        b[0] = 1024;
        let mut p = [0u8; 64];
        poser_wmv2(&mut b, &mut p, 0, 8);
        assert!(p.iter().all(|&v| v == 128), "{p:?}");
    }
}

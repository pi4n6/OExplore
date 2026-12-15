//! Décodeur d'images DV (IEC 61834, SMPTE 314M et 370M) : DV et DVCAM
//! (25 Mbit/s, 4:1:1 en 525/60, 4:2:0 en 625/50), DVCPRO (4:1:1),
//! DVCPRO50 (4:2:2), DVCPRO HD (1080i, 720p). Toutes les images DV sont
//! intra.
//!
//! Écrit d'après le décodeur de ffmpeg (`dvdec.c`), dont il reprend les
//! choix, transformée inverse comprise (la norme ne fixe pas la transformée
//! au bit près) : profil d'après l'en-tête, placement des macroblocs,
//! pondérations, transformées 8×8 et 2-4-8, et les trois passes de lecture
//! des coefficients (bloc, macrobloc, segment vidéo : les bits en trop d'un
//! bloc servent aux blocs voisins). Comme ffmpeg, un segment dont un bloc
//! déborde sans marque de fin, ou dont les macroblocs ont des états
//! différents, est relu sans sa troisième passe.

use crate::tables_dv as t;
use crate::{idct, Erreur, Plans};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Format {
    Yuv411,
    Yuv420,
    Yuv422,
}

/// Profil d'image (ffmpeg : `dv_profiles`).
struct Profil {
    dsf: u8,
    stype: u8,
    taille: usize,
    sequences: usize,
    canaux: usize,
    largeur: usize,
    hauteur: usize,
    /// Proportions des pixels : 4:3, 16:9.
    sar: [(u32, u32); 2],
    format: Format,
    /// Blocs par macrobloc.
    bpm: usize,
    tailles: &'static [u8; 8],
}

#[allow(clippy::too_many_arguments)]
const fn profil(dsf: u8, stype: u8, taille: usize, sequences: usize, canaux: usize, largeur: usize, hauteur: usize, sar: [(u32, u32); 2], format: Format) -> Profil {
    let hd = stype & 0x10 != 0;
    Profil { dsf, stype, taille, sequences, canaux, largeur, hauteur, sar, format, bpm: if hd { 8 } else { 6 }, tailles: if hd { &t::TAILLES_100 } else { &t::TAILLES_25_50 } }
}

const SAR_525: [(u32, u32); 2] = [(8, 9), (32, 27)];
const SAR_625: [(u32, u32); 2] = [(16, 15), (64, 45)];
const PROFILS: [Profil; 10] = [
    profil(0, 0, 120_000, 10, 1, 720, 480, SAR_525, Format::Yuv411),
    profil(1, 0, 144_000, 12, 1, 720, 576, SAR_625, Format::Yuv420),
    profil(1, 0, 144_000, 12, 1, 720, 576, SAR_625, Format::Yuv411),
    profil(0, 4, 240_000, 10, 2, 720, 480, SAR_525, Format::Yuv422),
    profil(1, 4, 288_000, 12, 2, 720, 576, SAR_625, Format::Yuv422),
    profil(0, 0x14, 480_000, 10, 4, 1280, 1080, [(1, 1), (3, 2)], Format::Yuv422),
    profil(1, 0x14, 576_000, 12, 4, 1440, 1080, [(1, 1), (4, 3)], Format::Yuv422),
    profil(0, 0x18, 240_000, 10, 2, 960, 720, [(1, 1), (4, 3)], Format::Yuv422),
    profil(1, 0x18, 288_000, 12, 2, 960, 720, [(1, 1), (4, 3)], Format::Yuv422),
    profil(1, 1, 144_000, 12, 1, 720, 576, SAR_625, Format::Yuv420),
];

impl Profil {
    fn hd(&self) -> bool {
        self.stype & 0x10 != 0
    }
    fn est_1080i50(&self) -> bool {
        self.stype == 0x14 && self.dsf == 1
    }
    fn est_720p50(&self) -> bool {
        self.stype == 0x18 && self.dsf == 1
    }
}

/// Profil d'une image (ffmpeg : `ff_dv_frame_profile`, sans le profil
/// précédent ni le code du conteneur).
fn profil_image(d: &[u8]) -> Option<&'static Profil> {
    if d.len() < 6 * 80 {
        return None;
    }
    let dsf = d[3] >> 7;
    let b = d[80 * 5 + 48 + 3];
    let (stype, pal) = (b & 0x1F, b & 0x20 != 0);
    // 576i50 à 25 Mbit/s en 4:1:1 (DVCPRO) : champ APT non nul.
    if dsf == 1 && stype == 0 && d[4] & 0x07 != 0 {
        return Some(&PROFILS[2]);
    }
    // Fichiers PAL au drapeau DSF nul (ffmpeg, tickets 8333 et 2177).
    if dsf == 0 && pal && stype == 0 && d.len() == PROFILS[1].taille {
        return Some(&PROFILS[1]);
    }
    if let Some(p) = PROFILS.iter().find(|p| p.dsf == dsf && p.stype == stype) {
        return Some(p);
    }
    // Fichiers de QuickTime 3 (ffmpeg, ticket 217).
    if d[3] & 0x7F == 0x3F && b == 0xFF {
        return Some(&PROFILS[dsf as usize]);
    }
    None
}

/// Segment vidéo : premier bloc DIF et coordonnées de ses cinq macroblocs
/// (ffmpeg : `ff_dv_init_dynamic_tables`, `dv_calc_mb_coordinates`).
struct Segment {
    bloc: usize,
    mb: [u16; 5],
}

fn coordonnees(p: &Profil, canal: usize, seq: usize, case: usize) -> [u16; 5] {
    const OFF: [usize; 5] = [2, 6, 8, 0, 4];
    const SHUF1: [usize; 5] = [36, 18, 54, 0, 72];
    const SHUF2: [usize; 5] = [24, 12, 36, 0, 48];
    const SHUF3: [usize; 5] = [18, 9, 27, 0, 36];
    const L_START: [usize; 10] = [0, 4, 9, 13, 18, 22, 27, 31, 36, 40];
    const L_START_MELE: [usize; 5] = [9, 4, 13, 0, 18];
    const SERPENT1: [usize; 27] = [0, 1, 2, 2, 1, 0, 0, 1, 2, 2, 1, 0, 0, 1, 2, 2, 1, 0, 0, 1, 2, 2, 1, 0, 0, 1, 2];
    const SERPENT2: [usize; 30] = [0, 1, 2, 3, 4, 5, 5, 4, 3, 2, 1, 0, 0, 1, 2, 3, 4, 5, 5, 4, 3, 2, 1, 0, 0, 1, 2, 3, 4, 5];
    const REMAP: [(usize, usize); 64] = [
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 1), (0, 2), (0, 3), (10, 0), (10, 1), (10, 2), (10, 3), (20, 0), (20, 1), (20, 2), (20, 3),
        (30, 0), (30, 1), (30, 2), (30, 3), (40, 0), (40, 1), (40, 2), (40, 3), (50, 0), (50, 1), (50, 2), (50, 3), (60, 0), (60, 1), (60, 2), (60, 3),
        (70, 0), (70, 1), (70, 2), (70, 3), (0, 64), (0, 65), (0, 66), (10, 64), (10, 65), (10, 66), (20, 64), (20, 65), (20, 66), (30, 64), (30, 65), (30, 66),
        (40, 64), (40, 65), (40, 66), (50, 64), (50, 65), (50, 66), (60, 64), (60, 65), (60, 66), (70, 64), (70, 65), (70, 66), (0, 67), (20, 67), (40, 67), (60, 67),
    ];
    let mut tbl = [0u16; 5];
    for (m, v) in tbl.iter_mut().enumerate() {
        let (x, y, dx, dy) = match p.largeur {
            1440 => {
                let blk = (canal * 11 + seq) * 27 + case;
                let (x, y) = if canal == 0 && seq == 11 {
                    let x = m * 27 + case;
                    if x < 90 {
                        (x, 0)
                    } else {
                        ((x - 90) * 2, 67)
                    }
                } else {
                    let i = (4 * canal + blk + OFF[m]) % 11;
                    let k = (blk / 11) % 27;
                    (SHUF1[m] + (canal & 1) * 9 + k % 9, (i * 3 + k / 9) * 2 + (canal >> 1) + 1)
                };
                (x, y, 1, 9)
            }
            1280 => {
                let blk = (canal * 10 + seq) * 27 + case;
                let i = (4 * canal + seq / 5 + 2 * blk + OFF[m]) % 10;
                let k = (blk / 5) % 27;
                let (mut x, mut y) = (SHUF1[m] + (canal & 1) * 9 + k % 9, (i * 3 + k / 9) * 2 + (canal >> 1) + 4);
                if x >= 80 {
                    let r = REMAP[y.min(63)];
                    x = r.0 + ((x - 80) << (y > 59) as usize);
                    y = r.1;
                }
                (x, y, 1, 9)
            }
            960 => {
                let blk = (canal * 10 + seq) * 27 + case;
                let i = (4 * canal + seq / 5 + 2 * blk + OFF[m]) % 10;
                let k = (blk / 5) % 27 + (i & 1) * 3;
                (SHUF2[m] + k % 6 + 6 * (canal & 1), L_START[i] + k / 6 + 45 * (canal >> 1), 1, 9)
            }
            _ => match p.format {
                Format::Yuv422 => (SHUF3[m] + case / 3, SERPENT1[case] + ((((seq + OFF[m]) % p.sequences) << 1) + canal) * 3, 1, 8),
                Format::Yuv420 => (SHUF3[m] + case / 3, SERPENT1[case] + ((seq + OFF[m]) % p.sequences) * 3, 1, 9),
                Format::Yuv411 => {
                    let i = (seq + OFF[m]) % p.sequences;
                    let k = case + if m == 1 || m == 2 { 3 } else { 0 };
                    let x = L_START_MELE[m] + k / 6;
                    let mut y = SERPENT2[k] + i * 6;
                    if x > 21 {
                        y = y * 2 - i * 6;
                    }
                    (x, y, 2, 8)
                }
            },
        };
        *v = ((x << dx) | (y << dy)) as u16;
    }
    tbl
}

fn segments(p: &Profil) -> Vec<Segment> {
    let mut v = Vec::new();
    let mut b = 0;
    for c in 0..p.canaux {
        for s in 0..p.sequences {
            b += 6;
            for j in 0..27 {
                b += (j % 3 == 0) as usize;
                if !(p.est_1080i50() && c != 0 && s == 11) && !(p.est_720p50() && s > 9) {
                    v.push(Segment { bloc: b, mb: coordonnees(p, c, s, j) });
                }
                b += 5;
            }
        }
    }
    v
}

/// Codes des coefficients, lus d'un coup sur 16 bits (le code est complet :
/// toute suite de 16 bits commence par un code).
fn table_codes() -> &'static [u16] {
    static T: OnceLock<Vec<u16>> = OnceLock::new();
    T.get_or_init(|| {
        let mut v = vec![0u16; 1 << 16];
        for (i, &(c, l, _, _)) in t::CODES.iter().enumerate() {
            let debut = (c as usize) << (16 - l);
            v[debut..debut + (1 << (16 - l))].fill(i as u16);
        }
        v
    })
}

/// Facteurs de déquantification (ffmpeg : `dv_init_weight_tables`) :
/// `[classe 3][mode 2-4-8][QNO + origine][rang]` en SD,
/// `[chrominance][classe][QNO][rang]` en HD.
fn facteurs(p: &Profil) -> Vec<u32> {
    let mut f = Vec::new();
    if p.hd() {
        let (p1, p2) = if p.hauteur == 720 { (&t::POIDS_720_Y, &t::POIDS_720_C) } else { (&t::POIDS_1080_Y, &t::POIDS_1080_C) };
        for poids in [p1, p2] {
            for c in 0..4 {
                for s in 0..16 {
                    for &w in poids.iter() {
                        f.push(((t::PAS_DV100[s] as u32) << (c + 9)).wrapping_mul(w as u32));
                    }
                }
            }
        }
    } else {
        let mut f1 = Vec::with_capacity(2 * 22 * 64);
        for poids in [&t::POIDS_88, &t::POIDS_248] {
            for s in 0..22 {
                let mut c = 0;
                for (i, &w) in poids.iter().enumerate() {
                    while i >= t::ZONES[c] as usize {
                        c += 1;
                    }
                    f1.push((w as u32) << (t::QUANT_DECALAGES[s][c] + 1));
                }
            }
        }
        f.extend(f1.iter().copied());
        f.extend(f1.iter().map(|&x| x << 1));
    }
    f
}

/// Suite de bits lue d'un tampon : `pos` et `fin` en bits. Au-delà de `fin`,
/// le tampon continue (ffmpeg lit les codes d'un coup, au-delà de la fin
/// du bloc) ; au-delà du tampon, des zéros.
struct Flux {
    octets: Vec<u8>,
    pos: usize,
    fin: usize,
}

impl Flux {
    fn bit(&self, i: usize) -> u32 {
        self.octets.get(i >> 3).map_or(0, |b| (b >> (7 - (i & 7))) as u32 & 1)
    }
    fn regarder16(&self, i: usize) -> usize {
        (0..16).fold(0, |a, k| (a << 1) | self.bit(i + k) as usize)
    }
    /// Bits [pos, fin), suivis de ceux que verrait la lecture au-delà.
    fn reste(&self) -> Vec<bool> {
        (self.pos..self.fin + 32).map(|i| self.bit(i) == 1).collect()
    }
}

fn empaqueter(bits: &[bool]) -> Vec<u8> {
    let mut v = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            v[i >> 3] |= 0x80 >> (i & 7);
        }
    }
    v
}

/// État d'un bloc en cours de lecture.
struct Bloc {
    pos: usize,
    /// Bits d'un code coupé par la fin d'une zone, à reprendre en tête.
    partiel: Vec<bool>,
    base: usize,
    balayage: &'static [u8; 64],
    mode_248: bool,
}

/// Coefficients AC d'un bloc (ffmpeg : `dv_decode_ac`), lus de `f` précédé
/// des bits en attente du bloc.
fn lire_ac(f: &mut Flux, b: &mut Bloc, coef: &mut [i16; 64], facteurs: &[u32]) {
    let codes = table_codes();
    let p = b.partiel.len();
    let mut tete = std::mem::take(&mut b.partiel);
    tete.extend(f.reste());
    let g = Flux { octets: empaqueter(&tete), pos: 0, fin: p + (f.fin - f.pos.min(f.fin)) };
    let mut i = 0;
    loop {
        let (_, l, run, niveau) = t::CODES[codes[g.regarder16(i)] as usize];
        let l = l as usize;
        if i + l > g.fin {
            b.partiel = (i..g.fin).map(|k| g.bit(k) == 1).collect();
            i = g.fin;
            break;
        }
        i += l;
        b.pos += run as usize + 1;
        if b.pos >= 64 {
            break;
        }
        let v = ((niveau as i32 as u32).wrapping_mul(facteurs[b.base + b.pos]).wrapping_add(1 << 13) >> 14) as i32;
        coef[b.balayage[b.pos] as usize] = v as i16;
    }
    // Le premier code lu contient les bits en attente (sinon il aurait tenu
    // dans la zone précédente) : i ≥ p.
    f.pos = if i >= g.fin { f.fin } else { f.pos + i - p };
}

/// Image décodée : plans aux dimensions du profil.
pub(crate) fn decoder(d: &[u8]) -> Result<Plans, Erreur> {
    let p = profil_image(d).ok_or(Erreur::Incoherent("DV : profil d'image inconnu"))?;
    if d.len() < p.taille {
        return Err(Erreur::Incoherent("DV : image incomplète"));
    }
    let d = &d[..p.taille];
    let facteurs = facteurs(p);
    let (l, h) = (p.largeur, p.hauteur);
    let (sh, sv) = match p.format {
        Format::Yuv411 => (4, 1),
        Format::Yuv420 => (2, 2),
        Format::Yuv422 => (2, 1),
    };
    let (lc, hc) = (l / sh, h / sv);
    let mut y = vec![0u8; l * h];
    let mut cb = vec![0u8; lc * hc];
    let mut cr = vec![0u8; lc * hc];
    for s in segments(p) {
        segment(p, d, &s, &facteurs, &mut y, &mut cb, &mut cr, l, lc);
    }
    // Proportions : pack de contrôle vidéo (VSC) de la VAUX.
    let vsc = &d[80 * 5 + 48 + 5..];
    let sar = (vsc[0] == 0x61).then(|| {
        let apt = d[4] & 0x07;
        let dispo = vsc[2] & 0x07;
        p.sar[(dispo == 2 || (apt == 0 && dispo == 7)) as usize]
    });
    Ok(Plans { largeur: l, hauteur: h, y, cb, cr, a: Vec::new(), sous_h: sh, sous_v: sv, profondeur: 8, couleurs: None, sar, trame_seule: false })
}

#[allow(clippy::too_many_arguments)]
fn segment(p: &Profil, d: &[u8], s: &Segment, facteurs: &[u32], y: &mut [u8], cb: &mut [u8], cr: &mut [u8], l: usize, lc: usize) {
    let n = 5 * p.bpm;
    let mut coef = vec![[0i16; 64]; n];
    let mut blocs: Vec<Bloc> = Vec::with_capacity(n);
    let mut champ = [false; 5];
    let mut vs_abime = false;
    let mut mb_abime = [false; 5];
    let mut repris = false;
    // État (STA) des macroblocs : un état « 0xE » ou des états différents
    // marquent un segment abîmé (ffmpeg, dissimulation des erreurs).
    let sta: Vec<u8> = (0..5).map(|m| d[(s.bloc + m) * 80 + 3] >> 4).collect();
    if sta.contains(&0x0E) || sta.iter().any(|&x| x != sta[0]) {
        vs_abime = true;
    }
    loop {
        blocs.clear();
        coef.iter_mut().for_each(|c| *c = [0; 64]);
        let mut vs_bits: Vec<bool> = Vec::new();
        for m in 0..5 {
            let base = (s.bloc + m) * 80;
            let quant = (d[base + 3] & 0x0F) as usize;
            let mut o = (base + 4) * 8;
            let mut mb_bits: Vec<bool> = Vec::new();
            champ[m] = false;
            for j in 0..p.bpm {
                let taille = p.tailles[j] as usize;
                let debut = o >> 3;
                let mut f = Flux { octets: d[debut..(debut + 48).min(d.len())].to_vec(), pos: 0, fin: taille };
                let dc = ((f.regarder16(0) >> 7) as i32) << 23 >> 23;
                let dct_mode = f.bit(9) == 1;
                let classe = ((f.bit(10) << 1) | f.bit(11)) as usize;
                f.pos = 12;
                let k = blocs.len();
                let (base, balayage, mode_248) = if p.hd() {
                    champ[m] |= j == 0 && dct_mode;
                    (((j >= 4) as usize * 4 * 16 + classe * 16 + quant) * 64, &t::ZIGZAG, false)
                } else {
                    let q = quant + t::QUANT_ORIGINE[classe] as usize;
                    (((classe == 3) as usize * 2 * 22 + dct_mode as usize * 22 + q.min(21)) * 64, if dct_mode { &t::ZIGZAG_248 } else { &t::ZIGZAG }, dct_mode)
                };
                coef[k][0] = (dc * 4 + 1024) as i16;
                let mut b = Bloc { pos: 0, partiel: Vec::new(), base, balayage, mode_248 };
                lire_ac(&mut f, &mut b, &mut coef[k], facteurs);
                if b.pos >= 64 {
                    mb_bits.extend((f.pos..f.fin).map(|i| f.bit(i) == 1));
                    if b.pos < 127 {
                        vs_abime = true;
                        mb_abime[m] = true;
                    }
                }
                blocs.push(b);
                o += taille;
            }
            if mb_abime[m] {
                continue;
            }
            // Deuxième passe : bits en trop des blocs finis du macrobloc.
            let mut f = Flux { fin: mb_bits.len(), octets: empaqueter(&mb_bits), pos: 0 };
            let mut fini = true;
            for j in 0..p.bpm {
                let k = m * p.bpm + j;
                if blocs[k].pos < 64 && f.pos < f.fin {
                    lire_ac(&mut f, &mut blocs[k], &mut coef[k], facteurs);
                    if blocs[k].pos < 64 {
                        fini = false;
                        break;
                    }
                    if blocs[k].pos < 127 {
                        vs_abime = true;
                        mb_abime[m] = true;
                    }
                }
            }
            if fini {
                vs_bits.extend((f.pos..f.fin).map(|i| f.bit(i) == 1));
            }
        }
        // Troisième passe : bits en trop de tout le segment.
        let mut f = Flux { fin: vs_bits.len(), octets: empaqueter(&vs_bits), pos: 0 };
        for k in 0..n {
            if blocs[k].pos < 64 && f.pos < f.fin && !vs_abime {
                lire_ac(&mut f, &mut blocs[k], &mut coef[k], facteurs);
            }
            if blocs[k].pos >= 64 && blocs[k].pos < 127 {
                vs_abime = true;
            }
        }
        if vs_abime && !repris {
            repris = true;
            continue;
        }
        break;
    }
    placer(p, d, s, &mut coef, &blocs, &champ, y, cb, cr, l, lc);
}

/// Transformées et placement des blocs (ffmpeg : fin de `dv_decode_video_segment`).
#[allow(clippy::too_many_arguments)]
fn placer(p: &Profil, d: &[u8], s: &Segment, coef: &mut [[i16; 64]], blocs: &[Bloc], champ: &[bool; 5], y: &mut [u8], cb: &mut [u8], cr: &mut [u8], l: usize, lc: usize) {
    let poser = |b: &Bloc, c: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize| {
        if b.mode_248 {
            idct::poser_248(c, plan, o, s);
        } else {
            idct::poser(c, plan, o, s);
        }
    };
    let hc = cb.len() / lc.max(1);
    #[allow(clippy::needless_range_loop)]
    for m in 0..5 {
        let mb_x = (s.mb[m] & 0xFF) as usize;
        let mut mb_y = (s.mb[m] >> 8) as usize;
        // 720p : images coupées en deux, la seconde moitié décalée.
        if p.hauteur == 720 && d[1] & 0x0C == 0 {
            mb_y = if mb_y > 17 { mb_y - 18 } else { mb_y + 72 };
        }
        let k0 = m * p.bpm;
        let fm = champ[m] as usize;
        // Hors de l'image (en-tête abîmé) : ignoré.
        if (mb_y + 1) * 8 > p.hauteur || mb_x * 8 >= l {
            continue;
        }
        let y_pas = if p.format == Format::Yuv420 || (p.format == Format::Yuv411 && mb_x >= 88) || (p.hauteur >= 720 && mb_y != 134) {
            l << ((1 - fm) * 3)
        } else {
            16
        };
        let yo = (mb_y * l + mb_x) << 3;
        let lim_y = y.len();
        let dans = |o: usize, s: usize| o + 7 * s + 8 <= lim_y;
        if mb_y == 134 && champ[m] {
            ligne_134_luma(coef, k0, y, yo, l);
        } else {
            let ls = l << fm;
            let places: &[(usize, usize)] = if p.stype == 4 { &[(0, 0), (2, 8)] } else { &[(0, 0), (1, 8), (2, y_pas), (3, 8 + y_pas)] };
            for &(j, dx) in places {
                if dans(yo + dx, ls) {
                    poser(&blocs[k0 + j], &mut coef[k0 + j], y, yo + dx, ls);
                }
            }
        }
        // Chrominance : Cr puis Cb.
        let co = ((mb_y >> (p.format == Format::Yuv420) as usize) * lc + (mb_x >> if p.format == Format::Yuv411 { 2 } else { 1 })) << 3;
        let mut k = k0 + 4;
        for plan in [&mut *cr, &mut *cb] {
            if p.format == Format::Yuv411 && mb_x >= 704 / 8 {
                // Dernière colonne en 4:1:1 : bloc de 8×8 coupé en deux
                // moitiés de 4×8, l'une sous l'autre.
                let mut px = [0u8; 64];
                poser(&blocs[k], &mut coef[k], &mut px, 0, 8);
                for r in 0..8 {
                    for x in 0..4 {
                        let (a, b) = (co + r * lc + x, co + (r + 8) * lc + x);
                        if b < plan.len() {
                            plan[a] = px[r * 8 + x];
                            plan[b] = px[r * 8 + 4 + x];
                        }
                    }
                }
                k += 1;
            } else {
                let c_pas = if mb_y == 134 { 8 } else { lc << ((1 - fm) * 3) };
                if mb_y == 134 && champ[m] {
                    ligne_134_chroma(coef, k, plan, co, lc);
                    k += 2;
                } else {
                    let ls = lc << fm;
                    if co + 7 * ls + 8 <= plan.len() && co / lc < hc {
                        poser(&blocs[k], &mut coef[k], plan, co, ls);
                    }
                    k += 1;
                    if p.bpm == 8 {
                        if co + c_pas + 7 * ls + 8 <= plan.len() {
                            poser(&blocs[k], &mut coef[k], plan, co + c_pas, ls);
                        }
                        k += 1;
                    }
                }
            }
        }
    }
}

/// Moitié haute ou basse d'un bloc transformé (4 lignes), une ligne sur deux.
fn poser_8x4(c: &[i16], plan: &mut [u8], o: usize, s: usize) {
    for i in 0..4 {
        for j in 0..8 {
            if let Some(v) = plan.get_mut(o + i * s + j) {
                *v = c[i * 8 + j].clamp(0, 255) as u8;
            }
        }
    }
}

/// Dernière rangée du 1080 en mode trame (ffmpeg :
/// `dv100_idct_put_last_row_field_luma`).
fn ligne_134_luma(coef: &mut [[i16; 64]], k: usize, y: &mut [u8], o: usize, l: usize) {
    for b in &mut coef[k..k + 4] {
        idct::transformer(b);
    }
    let s = l << 1;
    for (b, dx, dy) in [(0, 0, 0), (1, 8, 0), (2, 0, 1), (3, 8, 1)] {
        poser_8x4(&coef[k + b][..32], y, o + dx + dy * l, s);
        poser_8x4(&coef[k + b][32..], y, o + dx + 16 + dy * l, s);
    }
}

fn ligne_134_chroma(coef: &mut [[i16; 64]], k: usize, plan: &mut [u8], o: usize, lc: usize) {
    for b in &mut coef[k..k + 2] {
        idct::transformer(b);
    }
    let s = lc << 1;
    poser_8x4(&coef[k][..32], plan, o, s);
    poser_8x4(&coef[k][32..], plan, o + 8, s);
    poser_8x4(&coef[k + 1][..32], plan, o + lc, s);
    poser_8x4(&coef[k + 1][32..], plan, o + 8 + lc, s);
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn segments_et_profils() {
        // Nombre de segments vidéo : ffmpeg, `dv_work_pool_size`.
        let n: Vec<usize> = PROFILS.iter().map(|p| segments(p).len()).collect();
        assert_eq!(n, [270, 324, 324, 540, 648, 1080, 1215, 540, 540, 324]);
        // Chaque macrobloc de chaque profil couvre une place distincte.
        for p in &PROFILS {
            let mut vus = std::collections::HashSet::new();
            for s in segments(p) {
                for m in s.mb {
                    assert!(vus.insert(m), "{} × {} : {m:#x} deux fois", p.largeur, p.hauteur);
                }
            }
        }
    }

    #[test]
    fn codes_complets() {
        let t = table_codes();
        // Fin de bloc : 0110.
        assert_eq!(t::CODES[t[0b0110 << 12] as usize].2, 127);
        assert!(t.iter().all(|&i| (i as usize) < t::CODES.len()));
    }
}

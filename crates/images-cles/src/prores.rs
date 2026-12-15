//! Décodeur d'images Apple ProRes (422 Proxy, LT, standard, HQ ; 4444 et
//! 4444 XQ, opacité comprise), progressives ou entrelacées. Toutes les
//! images ProRes sont intra.
//!
//! Écrit d'après le décodeur de ffmpeg (`proresdec2.c`), dont il reprend
//! les choix : profondeur de 10 bits, ou de 12 pour les codes `ap4h` et
//! `ap4x` du conteneur (la norme ne la fixe pas : c'est le choix du
//! décodeur) ; transformées « simples » de ffmpeg à 10 et 12 bits ;
//! échantillons bornés à [4, 2^n − 5]. Une tranche illisible est laissée
//! noire, comme ffmpeg la laisse vide ; l'image n'est refusée que si
//! toutes le sont.

use crate::couleurs::Couleurs;
use crate::tables_prores as t;
use crate::{idct, Erreur, Plans};

/// Lecture bit à bit d'une plage ; des zéros au-delà, comme les octets qui
/// suivent dans ffmpeg (sans conséquence sur un flux valide).
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    fin: usize,
}

impl Bits<'_> {
    fn voir(&self, n: u32) -> u32 {
        let mut v = 0u64;
        for k in 0..5 {
            v = (v << 8) | *self.d.get(self.pos / 8 + k).unwrap_or(&0) as u64;
        }
        if n == 0 {
            return 0;
        }
        ((v << (self.pos % 8)) >> (40 - n)) as u32 & ((1u64 << n) - 1) as u32
    }
    fn sauter(&mut self, n: u32) {
        self.pos += n as usize;
    }
    fn lire(&mut self, n: u32) -> u32 {
        let v = self.voir(n);
        self.sauter(n);
        v
    }
    fn reste(&self) -> isize {
        self.fin as isize - self.pos as isize
    }
}

const ILLISIBLE: Erreur = Erreur::Incoherent("ProRes : code illisible");

/// Mot de code de Rice ou exp-Golomb selon le livre (ffmpeg : `DECODE_CODEWORD`).
fn mot(b: &mut Bits, livre: u8) -> Result<u32, Erreur> {
    let tampon = b.voir(32);
    let bascule = (livre & 3) as u32;
    let rice = (livre >> 5) as u32;
    let exp = ((livre >> 2) & 7) as u32;
    let q = if tampon == 0 { 31 } else { tampon.leading_zeros() };
    if q > bascule {
        let n = exp.wrapping_sub(bascule).wrapping_add(q << 1);
        if n > 31 {
            return Err(ILLISIBLE);
        }
        let v = b.voir(n).wrapping_sub(1 << exp).wrapping_add((bascule + 1) << rice);
        b.sauter(n);
        Ok(v)
    } else if rice > 0 {
        b.sauter(q + 1);
        let v = (q << rice) + b.voir(rice);
        b.sauter(rice);
        Ok(v)
    } else {
        b.sauter(q + 1);
        Ok(q)
    }
}

fn signe(x: u32) -> i32 {
    ((x >> 1) as i32) ^ -((x & 1) as i32)
}

/// Termes continus des blocs d'une tranche (ffmpeg : `decode_dc_coeffs`).
fn termes_continus(b: &mut Bits, blocs: &mut [[i16; 64]]) -> Result<(), Erreur> {
    let mut prec = signe(mot(b, t::PREMIER_DC)?) as i16;
    blocs[0][0] = prec;
    let (mut code, mut sg) = (5u32, 0i32);
    for bl in blocs.iter_mut().skip(1) {
        code = mot(b, t::DC[code.min(6) as usize])?;
        if code != 0 {
            sg ^= -((code & 1) as i32);
        } else {
            sg = 0;
        }
        prec = prec.wrapping_add(((((code + 1) >> 1) as i32 ^ sg) - sg) as i16);
        bl[0] = prec;
    }
    Ok(())
}

/// Coefficients AC, entrelacés d'un bloc à l'autre (ffmpeg : `decode_ac_coeffs`).
fn coefficients(b: &mut Bits, blocs: &mut [[i16; 64]], balayage: &[u8; 64]) -> Result<(), Erreur> {
    let n = blocs.len();
    let log2 = n.trailing_zeros();
    let masque = n - 1;
    let max = 64usize << log2;
    let (mut parcours, mut niveau) = (4u32, 2u32);
    let mut pos = masque;
    loop {
        let reste = b.reste();
        if reste <= 0 || (reste < 32 && b.voir(reste as u32) == 0) {
            break;
        }
        parcours = mot(b, t::PARCOURS[parcours.min(15) as usize])?;
        pos = pos.wrapping_add(parcours as usize + 1);
        if pos >= max {
            return Err(Erreur::Incoherent("ProRes : coefficients endommagés"));
        }
        niveau = mot(b, t::NIVEAU[niveau.min(9) as usize])?.wrapping_add(1);
        let i = pos >> log2;
        let neg = b.lire(1) == 1;
        let v = if neg { (niveau as i32).wrapping_neg() } else { niveau as i32 };
        blocs[pos & masque][balayage[i] as usize] = v as i16;
    }
    Ok(())
}

/// Opacité d'une tranche (ffmpeg : `unpack_alpha`) : différences et
/// répétitions, sur 8 ou 16 bits, ramenées à `prof` bits.
fn opacite(b: &mut Bits, n: usize, seize: bool, douze: bool) -> Vec<u16> {
    let nb = if seize { 16 } else { 8 };
    let masque = (1i32 << nb) - 1;
    let ramener = |v: i32| -> u16 {
        (match (seize, douze) {
            (true, false) => v >> 6,
            (true, true) => v >> 4,
            (false, false) => (v << 2) | (v >> 6),
            (false, true) => (v << 4) | (v >> 4),
        }) as u16
    };
    let mut out = Vec::with_capacity(n);
    let mut a = masque;
    while out.len() < n {
        loop {
            let v = if b.lire(1) == 1 {
                b.lire(nb) as i32
            } else {
                let v = b.lire(if seize { 7 } else { 4 }) as i32;
                let s = v & 1;
                let v = (v + 2) >> 1;
                if s != 0 {
                    -v
                } else {
                    v
                }
            };
            a = (a + v) & masque;
            out.push(ramener(a));
            if out.len() >= n {
                break;
            }
            if !(b.reste() > 0 && b.lire(1) == 1) {
                break;
            }
        }
        let mut r = b.lire(4) as usize;
        if r == 0 {
            r = b.lire(11) as usize;
        }
        let r = r.min(n - out.len());
        out.extend(std::iter::repeat_n(ramener(a), r));
    }
    out
}

struct Image {
    /// Largeur et hauteur utiles, puis complétées aux macroblocs.
    l: usize,
    h: usize,
    lp: usize,
    lcp: usize,
    y: Vec<u16>,
    cb: Vec<u16>,
    cr: Vec<u16>,
    a: Vec<u16>,
}

struct Entete {
    /// 0 : progressive ; 1 : trame du haut d'abord ; 2 : du bas.
    genre: u8,
    alpha: u8,
    c444: bool,
    qmat_y: [u8; 64],
    qmat_c: [u8; 64],
    couleurs: Couleurs,
}

fn be16(d: &[u8], i: usize) -> usize {
    ((*d.get(i).unwrap_or(&0) as usize) << 8) | *d.get(i + 1).unwrap_or(&0) as usize
}

/// Image décodée. `config` : code du conteneur (`ap4h`, `ap4x` : 12 bits).
pub(crate) fn decoder(config: &[u8], d: &[u8]) -> Result<Plans, Erreur> {
    let douze = matches!(config, b"ap4h" | b"ap4x");
    // Atome « icpf » (taille, code) en tête de l'image ; Matroska le retire,
    // ffmpeg le remet à la lecture (`matroska_parse_prores`).
    let buf = if d.get(4..8) == Some(b"icpf") { &d[8..] } else { d };
    if buf.len() < 20 {
        return Err(Erreur::Incoherent("ProRes : en-tête d'image absent"));
    }
    let taille_entete = be16(buf, 0);
    if taille_entete > buf.len() {
        return Err(Erreur::Incoherent("ProRes : en-tête trop long"));
    }
    if be16(buf, 2) > 1 {
        return Err(Erreur::CodecNonCouvert(format!("ProRes, version {} de l'en-tête", be16(buf, 2))));
    }
    let (l, h) = (be16(buf, 8), be16(buf, 10));
    if l == 0 || h == 0 {
        return Err(Erreur::Incoherent("ProRes : dimensions nulles"));
    }
    if (l * h) as u64 > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let alpha = buf[17] & 0x0F;
    if alpha > 2 {
        return Err(Erreur::Incoherent("ProRes : mode d'opacité inconnu"));
    }
    let mut e = Entete {
        genre: (buf[12] >> 2) & 3,
        alpha,
        c444: buf[12] & 0xC0 == 0xC0,
        qmat_y: [4; 64],
        qmat_c: [4; 64],
        // Matrice 0 : « inconnue » en ProRes (non l'identité de H.264) ; comme 2.
        couleurs: Couleurs { primaires: buf[14], transfert: buf[15], matrice: if buf[16] == 0 { 2 } else { buf[16] }, pleine: false },
    };
    let drapeaux = buf[19];
    let mut p = 20;
    if drapeaux & 2 != 0 {
        e.qmat_y.copy_from_slice(buf.get(p..p + 64).ok_or(Erreur::Incoherent("ProRes : en-tête tronqué"))?);
        p += 64;
    }
    e.qmat_c = if drapeaux & 1 != 0 { buf.get(p..p + 64).ok_or(Erreur::Incoherent("ProRes : en-tête tronqué"))?.try_into().unwrap_or([4; 64]) } else { e.qmat_y };

    let mbl = l.div_ceil(16);
    let mbh = if e.genre != 0 { h.div_ceil(32) } else { h.div_ceil(16) };
    let lp = mbl * 16;
    let hp = mbh * 16 * if e.genre != 0 { 2 } else { 1 };
    let lcp = if e.c444 { lp } else { lp / 2 };
    let mut im = Image { l, h, lp, lcp, y: vec![0; lp * hp], cb: vec![0; lcp * hp], cr: vec![0; lcp * hp], a: if e.alpha != 0 { vec![0; lp * hp] } else { Vec::new() } };

    let mut reste = &buf[taille_entete..];
    let mut premiere = true;
    loop {
        let n = image(&e, &mut im, reste, premiere, mbl, mbh, douze)?;
        reste = reste.get(n..).unwrap_or(&[]);
        if e.genre != 0 && !reste.is_empty() && premiere {
            premiere = false;
            continue;
        }
        break;
    }
    Ok(plans(im, &e, douze))
}

/// Une image (une trame en entrelacé) : en-tête, index des tranches, tranches.
fn image(e: &Entete, im: &mut Image, buf: &[u8], premiere: bool, mbl: usize, mbh: usize, douze: bool) -> Result<usize, Erreur> {
    let incoherent = |m| Err(Erreur::Incoherent(m));
    let entete = (*buf.first().unwrap_or(&0) >> 3) as usize;
    if entete < 8 || entete > buf.len() {
        return incoherent("ProRes : en-tête d'image incohérent");
    }
    let taille = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if taille > buf.len() {
        return incoherent("ProRes : image plus longue que les données");
    }
    let (log2l, log2h) = (buf[7] >> 4, buf[7] & 0x0F);
    if log2l > 3 || log2h != 0 {
        return Err(Erreur::CodecNonCouvert(format!("ProRes, tranches de {} × {} macroblocs", 1 << log2l, 1 << log2h)));
    }
    let par_rangee = (mbl >> log2l) + (mbl & ((1 << log2l) - 1)).count_ones() as usize;
    let n = mbh * par_rangee;
    if n == 0 || entete + 2 * n > buf.len() {
        return incoherent("ProRes : nombre de tranches incohérent");
    }
    let mut tranches = Vec::with_capacity(n);
    let mut debut = entete + 2 * n;
    let (mut mx, mut my) = (0, 0);
    let mut largeur = 1usize << log2l;
    for i in 0..n {
        let t = be16(buf, entete + 2 * i);
        while mbl - mx < largeur {
            largeur >>= 1;
        }
        if t < 6 {
            return incoherent("ProRes : tranche trop courte");
        }
        if debut + t > buf.len() {
            return incoherent("ProRes : tranche hors des données");
        }
        tranches.push((mx, my, largeur, &buf[debut..debut + t]));
        debut += t;
        mx += largeur;
        if mx == mbl {
            largeur = 1 << log2l;
            mx = 0;
            my += 1;
        }
    }
    if mx != 0 || my != mbh {
        return incoherent("ProRes : macroblocs comptés de travers");
    }
    let mut erreurs = 0;
    for &(mx, my, nmb, d) in &tranches {
        if tranche(e, im, d, mx, my, nmb, premiere, douze).is_err() {
            erreurs += 1;
        }
    }
    if erreurs == n {
        return incoherent("ProRes : aucune tranche lisible");
    }
    Ok(taille)
}

#[allow(clippy::too_many_arguments)]
fn tranche(e: &Entete, im: &mut Image, d: &[u8], mx: usize, my: usize, nmb: usize, premiere: bool, douze: bool) -> Result<(), Erreur> {
    let entete = (d[0] >> 3) as usize;
    let q = (d[1] as i32).clamp(1, 224);
    let q = if q > 128 { (q - 96) << 2 } else { q };
    let ty = be16(d, 2) as isize;
    let tu = be16(d, 4) as isize;
    let total = d.len() as isize;
    let mut tv = total - ty - tu - entete as isize;
    if entete > 7 {
        tv = be16(d, 6) as isize;
    }
    let ta = total - ty - tu - tv - entete as isize;
    if ty < 0 || tu < 0 || tv < 0 || entete as isize + ty + tu + tv > total {
        return Err(Erreur::Incoherent("ProRes : tailles des plans incohérentes"));
    }
    let (ty, tu, tv, ta) = (ty as usize, tu as usize, tv as usize, ta.max(0) as usize);
    let qy: [i16; 64] = std::array::from_fn(|i| (e.qmat_y[i] as i32 * q) as i16);
    let qc: [i16; 64] = std::array::from_fn(|i| (e.qmat_c[i] as i32 * q) as i16);
    let entrelace = e.genre != 0;
    let (sy, sc) = if entrelace { (2 * im.lp, 2 * im.lcp) } else { (im.lp, im.lcp) };
    // Seconde trame (ou première, si celle du bas vient d'abord) : une ligne plus bas.
    let decale = entrelace && (premiere ^ (e.genre == 1));
    let ligne = (my * 16 * sy) + if decale { im.lp } else { 0 };
    let ligne_c = (my * 16 * sc) + if decale { im.lcp } else { 0 };
    let balayage = if entrelace { &t::BALAYAGE_ENTRELACE } else { &t::BALAYAGE_PROGRESSIF };
    let d = &d[entete..];
    // Luminance : quatre blocs par macrobloc.
    let mut blocs = vec![[0i16; 64]; nmb * 4];
    let mut b = Bits { d: &d[..ty], pos: 0, fin: ty * 8 };
    termes_continus(&mut b, &mut blocs)?;
    coefficients(&mut b, &mut blocs, balayage)?;
    let mut o = ligne + mx * 16;
    for m in 0..nmb {
        for (k, dx, dy) in [(0, 0, 0), (1, 8, 0), (2, 0, 8), (3, 8, 8)] {
            idct::poser_prores(&mut blocs[4 * m + k], &qy, douze, &mut im.y, o + dx + dy * sy, sy);
        }
        o += 16;
    }
    // Chrominance : deux blocs (4:2:2) ou quatre (4:4:4) par macrobloc.
    let colonnes = if e.c444 { 2 } else { 1 };
    let x0 = mx * if e.c444 { 16 } else { 8 };
    if tu + tv > 0 {
        for (plan, debut, taille) in [(&mut im.cb, ty, tu), (&mut im.cr, ty + tu, tv)] {
            let mut blocs = vec![[0i16; 64]; nmb * 2 * colonnes];
            let mut b = Bits { d: &d[debut..debut + taille], pos: 0, fin: taille * 8 };
            termes_continus(&mut b, &mut blocs)?;
            coefficients(&mut b, &mut blocs, balayage)?;
            let mut o = ligne_c + x0;
            let mut k = 0;
            for _ in 0..nmb * colonnes {
                idct::poser_prores(&mut blocs[k], &qc, douze, plan, o, sc);
                idct::poser_prores(&mut blocs[k + 1], &qc, douze, plan, o + 8 * sc, sc);
                k += 2;
                o += 8;
            }
        }
    } else {
        // Sans chrominance : gris (ffmpeg : 511, ou 511 × 4 en 12 bits).
        let v = if douze { 511 * 4 } else { 511 };
        for r in 0..16 {
            for x in 0..nmb * 8 * colonnes {
                im.cb[ligne_c + r * sc + x0 + x] = v;
                im.cr[ligne_c + r * sc + x0 + x] = v;
            }
        }
    }
    // Opacité : 16 lignes de 16 × nmb valeurs.
    if e.alpha != 0 && ta > 0 {
        let debut = ty + tu + tv;
        let mut b = Bits { d: &d[debut..debut + ta], pos: 0, fin: ta * 8 };
        let v = opacite(&mut b, nmb * 256, e.alpha == 2, douze);
        let o = ligne + mx * 16;
        for (r, rangee) in v.chunks(16 * nmb).enumerate() {
            im.a[o + r * sy..o + r * sy + 16 * nmb].copy_from_slice(rangee);
        }
    }
    Ok(())
}

/// Plans à la taille utile, deux octets petit-boutistes par échantillon.
fn plans(im: Image, e: &Entete, douze: bool) -> Plans {
    let couper = |v: &[u16], lp: usize, l: usize, h: usize| -> Vec<u8> {
        let mut o = Vec::with_capacity(l * h * 2);
        for r in 0..h {
            for &x in &v[r * lp..r * lp + l] {
                o.extend_from_slice(&x.to_le_bytes());
            }
        }
        o
    };
    let lc = if e.c444 { im.l } else { im.l.div_ceil(2) };
    Plans {
        largeur: im.l,
        hauteur: im.h,
        y: couper(&im.y, im.lp, im.l, im.h),
        cb: couper(&im.cb, im.lcp, lc, im.h),
        cr: couper(&im.cr, im.lcp, lc, im.h),
        a: if im.a.is_empty() { Vec::new() } else { couper(&im.a, im.lp, im.l, im.h) },
        sous_h: if e.c444 { 1 } else { 2 },
        sous_v: 1,
        profondeur: if douze { 12 } else { 10 },
        couleurs: Some(e.couleurs),
        sar: None,
        trame_seule: false,
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn mots_de_code() {
        // Rice d'ordre 0 (livre 0x04 : exp 1, bascule 0) : « 1 » → 0.
        let d = [0b1000_0000u8, 0, 0, 0, 0];
        let mut b = Bits { d: &d, pos: 0, fin: 40 };
        assert_eq!(mot(&mut b, 0x04).unwrap(), 0);
        assert_eq!(b.pos, 1);
        // exp-Golomb d'ordre 1 au-delà du seuil : « 01x » puis…
        let d = [0b0100_0000u8, 0, 0, 0, 0];
        let mut b = Bits { d: &d, pos: 0, fin: 40 };
        let v = mot(&mut b, 0x04).unwrap();
        assert_eq!((v, b.pos), (1, 3));
        assert_eq!(signe(3), -2);
        assert_eq!(signe(4), 2);
    }
}

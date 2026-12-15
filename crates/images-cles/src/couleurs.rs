//! YCbCr (4:2:0, 4:1:1, 4:2:2, 4:4:4 ou monochrome ; 8 à 14 bits) vers RVBA,
//! pour les décodeurs de la crate qui ne convertissent pas eux-mêmes.
//!
//! Matrice : celle que déclare le flux, sinon la convention des lecteurs
//! (BT.601 sous 720 lignes, BT.709 au-delà) ; la matrice 0 (identité) d'un
//! flux 4:4:4 donne les plans G, B, R, la matrice 8 YCgCo. Chrominance interpolée
//! (bilinéaire), échantillons placés comme le veut le type 0 de H.264 et de
//! MPEG-2 : alignés horizontalement sur la luminance, à mi-hauteur
//! verticalement en 4:2:0.

/// Description des couleurs du flux (VUI H.264, extension d'affichage
/// MPEG-2, VOL MPEG-4) : primaires, transfert, matrice, plage complète.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Couleurs {
    pub primaires: u8,
    pub transfert: u8,
    pub matrice: u8,
    pub pleine: bool,
}

fn coefficients(c: Option<Couleurs>, hauteur: usize) -> (f32, f32) {
    match c.map(|c| c.matrice) {
        Some(1) => (0.2126, 0.0722),
        Some(5) | Some(6) => (0.299, 0.114),
        Some(9) | Some(10) => (0.2627, 0.0593),
        Some(4) => (0.30, 0.11),
        Some(7) => (0.212, 0.087),
        _ if hauteur < 720 => (0.299, 0.114),
        _ => (0.2126, 0.0722),
    }
}

/// Pour chaque position de luminance : deux échantillons de chrominance et le poids du second.
fn poids(n: usize, nc: usize, sous: usize, decalage: f32) -> Vec<(usize, usize, f32)> {
    (0..n)
        .map(|p| {
            let c = ((p as f32 - decalage) / sous as f32).clamp(0.0, nc.saturating_sub(1) as f32);
            let i0 = c.floor() as usize;
            (i0, (i0 + 1).min(nc.saturating_sub(1)), c - i0 as f32)
        })
        .collect()
}

/// Plans d'un décodeur de la crate vers RVBA opaque. Chrominance de
/// `largeur.div_ceil(sous_h)` × `hauteur.div_ceil(sous_v)` échantillons ;
/// au-delà de 8 bits, deux octets par échantillon (petit-boutiste). L'opacité
/// (ProRes 4444) n'est pas appliquée : une image transparente resterait
/// invisible dans une vignette.
pub(crate) fn rgba(p: &crate::Plans) -> Vec<u8> {
    let (l, h) = (p.largeur, p.hauteur);
    let pleine = p.couleurs.is_some_and(|c| c.pleine);
    let (ys, yo, cs) = if pleine { (255.0, 0.0, 255.0) } else { (219.0, 16.0, 224.0) };
    let octet = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    // Échantillon ramené à l'échelle de 8 bits.
    let large = p.profondeur > 8;
    let echelle = 1.0 / (1u32 << p.profondeur.saturating_sub(8)) as f32;
    let ech = |plan: &[u8], i: usize| -> f32 {
        if large {
            u16::from_le_bytes([plan[2 * i], plan[2 * i + 1]]) as f32 * echelle
        } else {
            plan[i] as f32
        }
    };
    let mut out = Vec::with_capacity(l * h * 4);
    let matrice = p.couleurs.map(|c| c.matrice);
    if !p.cb.is_empty() && p.sous_h == 1 && p.sous_v == 1 && matrice == Some(0) {
        // Plans G, B, R : pleine échelle, comme ffmpeg les lit.
        for i in 0..l * h {
            let c = |plan: &[u8]| octet(ech(plan, i) / 255.0);
            out.extend_from_slice(&[c(&p.cr), c(&p.y), c(&p.cb), 255]);
        }
        return out;
    }
    if p.cb.is_empty() {
        for i in 0..l * h {
            let g = octet((ech(&p.y, i) - yo) / ys);
            out.extend_from_slice(&[g, g, g, 255]);
        }
        return out;
    }
    let (sous_h, sous_v) = (p.sous_h.max(1), p.sous_v.max(1));
    let (kr, kb) = coefficients(p.couleurs, h);
    let (lc, hc) = (l.div_ceil(sous_h), h.div_ceil(sous_v));
    let (px, py) = (poids(l, lc, sous_h, 0.0), poids(h, hc, sous_v, if sous_v == 2 { 0.5 } else { 0.0 }));
    let echant = |plan: &[u8], (i0, i1, wx): (usize, usize, f32), (j0, j1, wy): (usize, usize, f32)| {
        let a = ech(plan, j0 * lc + i0) * (1.0 - wx) + ech(plan, j0 * lc + i1) * wx;
        let b = ech(plan, j1 * lc + i0) * (1.0 - wx) + ech(plan, j1 * lc + i1) * wx;
        a * (1.0 - wy) + b * wy
    };
    for (j, &wy) in py.iter().enumerate() {
        for (i, &wx) in px.iter().enumerate() {
            let yy = (ech(&p.y, j * l + i) - yo) / ys;
            let pb = (echant(&p.cb, wx, wy) - 128.0) / cs;
            let pr = (echant(&p.cr, wx, wy) - 128.0) / cs;
            let (r, g, b) = if matrice == Some(8) {
                // YCgCo : Cg dans Cb, Co dans Cr.
                let t = yy - pb;
                (t + pr, yy + pb, t - pr)
            } else {
                let r = yy + 2.0 * (1.0 - kr) * pr;
                let b = yy + 2.0 * (1.0 - kb) * pb;
                (r, (yy - kr * r - kb * b) / (1.0 - kr - kb), b)
            };
            out.extend_from_slice(&[octet(r), octet(g), octet(b), 255]);
        }
    }
    out
}

#[cfg(test)]
mod essais {
    use crate::Plans;

    #[allow(clippy::too_many_arguments)]
    fn plans(l: usize, h: usize, sous_h: usize, sous_v: usize, profondeur: u8, y: u16, cb: u16, cr: u16) -> Plans {
        let n = if profondeur > 8 { 2 } else { 1 };
        let rempli = |v: u16, k: usize| -> Vec<u8> {
            (0..k).flat_map(|_| if n == 2 { v.to_le_bytes().to_vec() } else { vec![v as u8] }).collect()
        };
        let kc = l.div_ceil(sous_h) * h.div_ceil(sous_v);
        Plans { largeur: l, hauteur: h, y: rempli(y, l * h), cb: rempli(cb, kc), cr: rempli(cr, kc), a: Vec::new(), sous_h, sous_v, profondeur, couleurs: None, sar: None, trame_seule: false }
    }

    #[test]
    fn profondeurs_et_sous_echantillonnages() {
        // Même couleur en 8, 10 et 12 bits, en 4:2:0, 4:1:1, 4:2:2 et 4:4:4.
        let r = super::rgba(&plans(9, 5, 2, 2, 8, 81, 90, 240));
        assert!(r[0] > 250 && r[1] < 3 && r[2] < 3 && r[3] == 255, "{:?}", &r[..4]);
        for (sh, sv) in [(4, 1), (2, 1), (1, 1)] {
            assert_eq!(super::rgba(&plans(9, 5, sh, sv, 8, 81, 90, 240)), r);
        }
        assert_eq!(super::rgba(&plans(9, 5, 2, 1, 10, 81 << 2, 90 << 2, 240 << 2)), r);
        assert_eq!(super::rgba(&plans(9, 5, 1, 1, 12, 81 << 4, 90 << 4, 240 << 4)), r);
        // Monochrome sur deux octets.
        let mut g = plans(3, 2, 1, 1, 10, 940, 0, 0);
        (g.cb, g.cr) = (Vec::new(), Vec::new());
        assert_eq!(&super::rgba(&g)[..4], &[255, 255, 255, 255]);
        // 14 bits.
        assert_eq!(super::rgba(&plans(9, 5, 2, 2, 14, 81 << 6, 90 << 6, 240 << 6)), r);
    }

    #[test]
    fn rvb_et_ycgco() {
        let c = |matrice| Some(super::Couleurs { primaires: 1, transfert: 1, matrice, pleine: false });
        // Matrice 0 en 4:4:4 : plans G, B, R, pleine échelle.
        let mut p = plans(2, 2, 1, 1, 8, 200, 30, 250);
        p.couleurs = c(0);
        assert_eq!(&super::rgba(&p)[..4], &[250, 200, 30, 255]);
        p.profondeur = 10;
        (p.y, p.cb, p.cr) = (plans(2, 2, 1, 1, 10, 1023, 0, 512).y, plans(2, 2, 1, 1, 10, 0, 0, 0).y, plans(2, 2, 1, 1, 10, 512, 0, 0).y);
        assert_eq!(&super::rgba(&p)[..4], &[128, 255, 0, 255]);
        // YCgCo : gris quand Cg et Co sont au milieu.
        let mut q = plans(2, 2, 1, 1, 8, 126, 128, 128);
        q.couleurs = c(8);
        let v = super::rgba(&q);
        assert!(v[0] == v[1] && v[1] == v[2], "{:?}", &v[..4]);
    }
}

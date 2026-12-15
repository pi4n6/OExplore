//! Index d'un fichier IVF (`.ivf` : sortie brute des outils de libvpx et de
//! libaom, vecteurs d'essai VP8, VP9 et AV1). Rien n'est décodé ici.
//!
//! Un en-tête de 32 octets (« DKIF », version, taille de l'en-tête, code du
//! codec, dimensions, base de temps, nombre d'images), puis les images, chacune
//! précédée de sa taille (4 octets) et de son horodatage (8 octets). Pas
//! d'index ni de drapeau d'image clé : les en-têtes sont parcourus un à un
//! (lus par blocs), et la nature de l'image vient de ses premiers octets.
//! Comme ffmpeg, les images commencent à l'octet 32 quelle que soit la taille
//! annoncée de l'en-tête. Au-delà de `MAX_IMAGES` images, le parcours
//! s'arrête (`Piste::echantillonne`).

use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste, Recueil, Temps};
use crate::{flux, lire_au_plus, Codec, Erreur, Lecture};

/// Images parcourues au plus.
pub const MAX_IMAGES: u64 = 8_000_000;
const BLOC: usize = 256 << 10;
/// Octets d'une image lus pour dire si c'est une image clé.
const TETE: usize = 16;
/// AV1 : en-têtes des OBU jusqu'à l'image montrée, au-delà d'éventuelles images
/// d'autres couches.
const TETE_AV1: usize = 64 << 10;

fn le16(d: &[u8], at: usize) -> u32 {
    u16::from_le_bytes([d[at], d[at + 1]]) as u32
}

fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

pub fn reconnaitre(src: &dyn Lecture) -> bool {
    lire_au_plus(src, 0, 8).is_ok_and(|t| t.len() == 8 && &t[..4] == b"DKIF" && le16(&t, 4) == 0 && le16(&t, 6) == 32)
}

fn codec(code: &[u8; 4]) -> Codec {
    match code {
        b"VP80" => Codec::Vp8,
        b"VP90" => Codec::Vp9,
        b"AV01" => Codec::Av1,
        _ => Codec::NonCouvert("inconnu"),
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let t = lire_au_plus(src, 0, 32)?;
    if t.len() < 32 || &t[..4] != b"DKIF" {
        return Err(Erreur::ConteneurInconnu);
    }
    let code: [u8; 4] = t[8..12].try_into().unwrap();
    let c = codec(&code);
    let (den, num) = (le32(&t, 16), le32(&t, 20));
    if den == 0 || num == 0 {
        return Err(Erreur::Incoherent("IVF : base de temps nulle"));
    }
    let mut piste = Piste::nouvelle(Conteneur::Ivf, 0, den);
    let mut d = Description::nouvelle(c, crate::quatre(&code));
    (d.largeur, d.hauteur) = (le16(&t, 12) as u16, le16(&t, 14) as u16);
    piste.descriptions.push(d);
    piste.temps = Temps::Horodatages;

    let taille = src.taille();
    let mut recueil: Recueil<Cle> = Recueil::default();
    let mut pos = 32u64;
    let mut n = 0u64;
    let mut bloc: Vec<u8> = Vec::new();
    let mut debut_bloc = 0u64;
    let mut dernier = 0i64;
    // AV1 : l'en-tête d'image suit souvent l'en-tête de séquence.
    let tete_max = if c == Codec::Av1 { TETE_AV1 } else { TETE };
    while pos + 12 <= taille {
        if n >= MAX_IMAGES {
            piste.echantillonne = true;
            break;
        }
        // En-tête et début de l'image, dans le bloc courant ou un nouveau.
        let dans = pos >= debut_bloc && pos + (12 + tete_max) as u64 <= debut_bloc + bloc.len() as u64;
        if !dans {
            bloc = lire_au_plus(src, pos, BLOC)?;
            debut_bloc = pos;
        }
        let o = (pos - debut_bloc) as usize;
        let h = &bloc[o..];
        let longueur = le32(h, 0);
        let pts = u64::from_le_bytes(h[4..12].try_into().unwrap()) as i64;
        let fin = pos + 12 + longueur as u64;
        n += 1;
        if fin > taille {
            if flux::est_cle(c, &h[12..h.len().min(12 + tete_max)]) == Some(true) {
                piste.hors_fichier = 1;
            }
            break;
        }
        let tete = &h[12..(12 + longueur as usize).min(h.len()).min(12 + tete_max)];
        if longueur > 0 && flux::est_cle(c, tete) == Some(true) {
            let instant = pts.saturating_mul(num as i64);
            recueil.ajouter(Cle { numero: n.min(u32::MAX as u64) as u32, position: pos + 12, longueur, instant, description: 1, suite: None, coupe: None });
        }
        dernier = pts;
        pos = fin;
    }
    piste.echantillons = n.min(u32::MAX as u64) as u32;
    piste.duree = (dernier.max(0) as u64).saturating_add(1).saturating_mul(num as u64);
    piste.pas = recueil.pas;
    piste.cles = recueil.retenues;
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

#[cfg(test)]
mod essais {
    use super::*;

    struct Memoire(Vec<u8>);
    impl Lecture for Memoire {
        fn taille(&self) -> u64 {
            self.0.len() as u64
        }
        fn lire(&self, position: u64, tampon: &mut [u8]) -> std::io::Result<()> {
            let p = position as usize;
            let s = self.0.get(p..p + tampon.len()).ok_or(std::io::ErrorKind::UnexpectedEof)?;
            tampon.copy_from_slice(s);
            Ok(())
        }
    }

    fn image(d: &mut Vec<u8>, pts: u64, cle: bool, n: usize) {
        d.extend_from_slice(&(n as u32).to_le_bytes());
        d.extend_from_slice(&pts.to_le_bytes());
        let mut f = vec![0u8; n];
        f[0] = if cle { 0x10 } else { 0x11 };
        if cle {
            f[3..6].copy_from_slice(&[0x9D, 0x01, 0x2A]);
        }
        d.extend_from_slice(&f);
    }

    #[test]
    fn parcours() {
        let mut d = b"DKIF\0\0\x20\0VP80".to_vec();
        d.extend_from_slice(&[64, 0, 48, 0, 30, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]);
        image(&mut d, 0, true, 40);
        image(&mut d, 1, false, 20);
        image(&mut d, 2, true, 30);
        image(&mut d, 3, true, 30);
        d.truncate(d.len() - 5);
        let src = Memoire(d);
        assert!(reconnaitre(&src));
        let i = lire(&src).unwrap();
        let p = i.piste;
        assert_eq!(p.echelle, 30);
        assert_eq!(p.cles.iter().map(|c| (c.numero, c.position, c.longueur, c.instant)).collect::<Vec<_>>(), [(1, 44, 40, 0), (3, 44 + 40 + 32 + 12, 30, 2)]);
        assert_eq!(p.hors_fichier, 1);
        assert_eq!(p.descriptions[0].codec, Codec::Vp8);
        assert_eq!((p.descriptions[0].largeur, p.descriptions[0].hauteur), (64, 48));
    }
}

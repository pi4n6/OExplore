//! Flux DV brut (`.dv`, `.dif` : captures de caméscopes MiniDV, DVCAM,
//! DVCPRO) : une suite d'images DV de taille fixe, chacune faite de
//! séquences DIF (IEC 61834, SMPTE 314M et 370M). Toutes les images sont
//! des images clés : l'image `k` est la plage `k × taille` du fichier.
//!
//! Le profil (taille d'une image, cadence, dimensions) vient de l'en-tête de
//! la première image : drapeau 50/60 Hz (DSF) et type de signal (STYPE) du
//! pack « source » de la VAUX, comme ffmpeg (`ff_dv_frame_profile`).

use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Profil d'une image DV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profil {
    pub taille: u32,
    /// Durée d'une image : (numérateur, dénominateur) de secondes.
    pub periode: (u32, u32),
    pub largeur: u16,
    pub hauteur: u16,
    pub nom: &'static str,
}

/// Octets à lire pour reconnaître le profil.
pub const OCTETS_PROFIL: usize = 80 * 6;

/// Profil d'une image d'après son début (`OCTETS_PROFIL` octets au moins).
pub fn profil(d: &[u8]) -> Option<Profil> {
    if d.len() < OCTETS_PROFIL {
        return None;
    }
    let dsf = d[3] >> 7;
    let b = d[80 * 5 + 48 + 3];
    let (stype, pal) = (b & 0x1F, b & 0x20 != 0);
    let p = |taille, periode, largeur, hauteur, nom| Some(Profil { taille, periode, largeur, hauteur, nom });
    match (dsf, stype) {
        (1, 0) if d[4] & 0x07 != 0 => p(144_000, (1, 25), 720, 576, "DVCPRO 625/50"),
        (0, 0) if pal => p(144_000, (1, 25), 720, 576, "DV 625/50"),
        (0, 0) => p(120_000, (1001, 30000), 720, 480, "DV 525/60"),
        (1, 0) | (1, 1) => p(144_000, (1, 25), 720, 576, "DV 625/50"),
        (0, 4) => p(240_000, (1001, 30000), 720, 480, "DVCPRO50 525/60"),
        (1, 4) => p(288_000, (1, 25), 720, 576, "DVCPRO50 625/50"),
        (0, 0x14) => p(480_000, (1001, 30000), 1280, 1080, "DVCPRO HD 1080i60"),
        (1, 0x14) => p(576_000, (1, 25), 1440, 1080, "DVCPRO HD 1080i50"),
        (0, 0x18) => p(240_000, (1001, 60000), 960, 720, "DVCPRO HD 720p60"),
        (1, 0x18) => p(288_000, (1, 50), 960, 720, "DVCPRO HD 720p50"),
        // QuickTime 3 : pack source absent.
        (_, _) if d[3] & 0x7F == 0x3F && b == 0xFF => if dsf == 0 { p(120_000, (1001, 30000), 720, 480, "DV 525/60") } else { p(144_000, (1, 25), 720, 576, "DV 625/50") },
        _ => None,
    }
}

/// Le fichier commence-t-il par une image DV (en-tête de la première séquence DIF) ?
pub fn reconnaitre(src: &dyn Lecture) -> bool {
    lire_au_plus(src, 0, OCTETS_PROFIL).is_ok_and(|d| d.len() >= 4 && (u32::from_be_bytes([d[0], d[1], d[2], d[3]]) & 0xFFFF_FF7F) == 0x1F07_003F && profil(&d).is_some())
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let tete = lire_au_plus(src, 0, OCTETS_PROFIL)?;
    let p = profil(&tete).ok_or(Erreur::ConteneurInconnu)?;
    let taille = src.taille();
    let n = taille / p.taille as u64;
    let (num, den) = p.periode;
    let mut piste = Piste::nouvelle(Conteneur::Dv, 0, den);
    let mut d = Description::nouvelle(Codec::Dv, p.nom.to_string());
    (d.largeur, d.hauteur) = (p.largeur, p.hauteur);
    piste.descriptions.push(d);
    piste.toutes_cles = true;
    piste.temps = Temps::Cadence;
    piste.echantillons = n.min(u32::MAX as u64) as u32;
    piste.duree = n * num as u64;
    // Toutes les images : au-delà de `MAX_CLES`, `eclaircir` en garde une
    // sur k ; on n'en crée pas plus de 4 × MAX_CLES.
    let pas = n.div_ceil(4 * crate::index::MAX_CLES).max(1);
    let mut k = 0;
    while k < n {
        piste.cles.push(Cle { numero: (k + 1).min(u32::MAX as u64) as u32, position: k * p.taille as u64, longueur: p.taille, instant: (k * num as u64) as i64, description: 1, suite: None, coupe: None });
        k += pas;
    }
    piste.pas = pas as u32;
    if !taille.is_multiple_of(p.taille as u64) {
        piste.hors_fichier = 1; // dernière image coupée
    }
    if piste.cles.is_empty() {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn profils() {
        let mut d = vec![0u8; OCTETS_PROFIL];
        d[..4].copy_from_slice(&[0x1F, 0x07, 0x00, 0xBF]);
        assert_eq!(profil(&d).unwrap().taille, 144_000);
        d[3] = 0x3F;
        assert_eq!(profil(&d).unwrap().taille, 120_000);
        d[80 * 5 + 48 + 3] = 0x04;
        assert_eq!(profil(&d).unwrap().nom, "DVCPRO50 525/60");
        d[80 * 5 + 48 + 3] = 0x1E;
        assert!(profil(&d).is_none());
    }
}

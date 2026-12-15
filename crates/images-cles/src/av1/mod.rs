//! AV1 : images intra (images clés), d'après la spécification AV1
//! (dépôt av1-spec, version 1.0.0 avec errata) ; sortie identique à
//! ffmpeg 6.1.1, qui décode l'AV1 par libdav1d 1.4.1 (grain de film
//! compris).
//!
//! Seules les images intra (KEY_FRAME, INTRA_ONLY_FRAME) sont décodées : la
//! première du paquet qui est montrée, copie intra (outils d'écran) comprise.
//! Sert aussi aux images AVIF (module `avif`).

mod boucle;
mod copie;
mod entete;
mod filtres;
mod grain;
mod prediction;
mod symboles;
mod transformee;
mod tuile;

use crate::{Erreur, Plans};
use entete::{Obu, Sequence, Trame};

fn inc<T>(m: &'static str) -> Result<T, Erreur> {
    Err(Erreur::Incoherent(m))
}

/// Séquence du paquet, sinon celle de la configuration (av1C : quatre
/// octets puis des OBU).
fn sequence_de(config: &[u8], obus: &[Obu]) -> Result<Option<Sequence>, Erreur> {
    if let Some(o) = obus.iter().find(|o| o.type_ == entete::OBU_SEQUENCE) {
        return entete::sequence(o.charge).map(Some);
    }
    let c = if config.first().is_some_and(|&b| b & 0x80 != 0) { config.get(4..).unwrap_or(&[]) } else { config };
    if let Ok(v) = entete::obus(c) {
        if let Some(o) = v.iter().find(|o| o.type_ == entete::OBU_SEQUENCE) {
            return entete::sequence(o.charge).map(Some);
        }
    }
    Ok(None)
}

/// Unité gardée par le point de fonctionnement 0.
fn gardee(s: &Sequence, o: &Obu) -> bool {
    if o.type_ == entete::OBU_SEQUENCE || o.type_ == entete::OBU_DELIMITEUR || s.op_idc == 0 {
        return true;
    }
    match o.couches {
        Some((t, sp)) => (s.op_idc >> t) & 1 == 1 && (s.op_idc >> (sp + 8)) & 1 == 1,
        None => true,
    }
}

pub(crate) fn decoder(config: &[u8], d: &[u8]) -> Result<Plans, Erreur> {
    let obus = entete::obus(d)?;
    let mut seq = sequence_de(config, &obus)?;
    // Image en cours : en-tête, décodeur (si c'est l'image cherchée).
    let mut courante: Option<(Trame, Option<tuile::Decodeur>)> = None;
    let mut vue = false;
    for o in &obus {
        match o.type_ {
            entete::OBU_SEQUENCE => {
                seq = Some(entete::sequence(o.charge)?);
                continue;
            }
            entete::OBU_DELIMITEUR => {
                vue = false;
                continue;
            }
            _ => {}
        }
        let Some(s) = seq.as_ref() else {
            if matches!(o.type_, entete::OBU_ENTETE | entete::OBU_IMAGE) {
                return inc("AV1 : image sans en-tête de séquence");
            }
            continue;
        };
        if !gardee(s, o) {
            continue;
        }
        let mut tuiles = None;
        match o.type_ {
            entete::OBU_ENTETE | entete::OBU_ENTETE_REDONDANT | entete::OBU_IMAGE => {
                if vue {
                    if o.type_ == entete::OBU_IMAGE {
                        return inc("AV1 : image dans une image");
                    }
                    continue;
                }
                let (f, bits) = entete::trame(s, o.charge, o.couches)?;
                if f.existante {
                    if o.type_ == entete::OBU_IMAGE {
                        return inc("AV1 : réaffichage dans une OBU d'image");
                    }
                    // Image déjà décodée, montrée à nouveau : rien à décoder ici.
                    continue;
                }
                vue = true;
                let dec = if f.intra() && f.montree { Some(tuile::Decodeur::new(s, &f)?) } else { None };
                if o.type_ == entete::OBU_IMAGE {
                    tuiles = Some(&o.charge[bits.div_ceil(8)..]);
                }
                courante = Some((f, dec));
            }
            entete::OBU_TUILES if vue => tuiles = Some(o.charge),
            _ => {}
        }
        if let (Some(t), Some((f, dec))) = (tuiles, courante.as_mut()) {
            match dec.as_mut() {
                Some(dec) => {
                    if dec.groupe_de_tuiles(s, f, t)? {
                        return dec.terminer(s, f);
                    }
                }
                // Image non décodée : ses autres groupes de tuiles sont ignorés.
                None => vue = false,
            }
        }
    }
    inc("AV1 : pas d'image intra montrée dans le paquet")
}

/// Image clé ? Comme l'analyseur de ffmpeg (`av1_parser.c`) : la dernière
/// image montrée du paquet (couche spatiale 0) est une image clé, et non une
/// image réaffichée. Le début du paquet suffit (unités tronquées admises).
pub(crate) fn est_cle(d: &[u8]) -> Option<bool> {
    let mut o = 0;
    let mut reduit = false;
    let mut cle = None;
    while o < d.len() {
        let h = d[o];
        o += 1;
        if h & 0x80 != 0 {
            break;
        }
        let type_ = (h >> 3) & 15;
        let mut spatiale = 0;
        if h & 4 != 0 {
            let Some(&e) = d.get(o) else { break };
            o += 1;
            spatiale = (e >> 3) & 3;
        }
        let taille = if h & 2 != 0 {
            let mut v = 0usize;
            let mut fini = false;
            for i in 0..8 {
                let Some(&b) = d.get(o) else { break };
                o += 1;
                v |= ((b & 0x7F) as usize) << (7 * i);
                if b & 0x80 == 0 {
                    fini = true;
                    break;
                }
            }
            if !fini {
                break;
            }
            v
        } else {
            d.len() - o
        };
        let Some(&b) = d.get(o) else { break };
        match type_ {
            entete::OBU_SEQUENCE => reduit = (b >> 3) & 1 == 1,
            entete::OBU_ENTETE | entete::OBU_IMAGE if spatiale == 0 => {
                if reduit {
                    cle = Some(true);
                } else {
                    let existante = b & 0x80 != 0;
                    if existante || b & 0x10 != 0 {
                        cle = Some(!existante && (b >> 5) & 3 == entete::IMAGE_CLE);
                    }
                }
            }
            _ => {}
        }
        o = o.saturating_add(taille);
    }
    cle
}

#[cfg(test)]
mod essais {
    use super::*;

    /// OBU avec champ de taille.
    fn obu(type_: u8, charge: &[u8]) -> Vec<u8> {
        let mut v = vec![(type_ << 3) | 2, charge.len() as u8];
        v.extend_from_slice(charge);
        v
    }

    #[test]
    fn images_cles_comme_l_analyseur_de_ffmpeg() {
        let td = obu(entete::OBU_DELIMITEUR, &[]);
        // Image clé montrée, intra-seule montrée, inter, réaffichage, image
        // cachée seule.
        for (premier, cle) in [(0b0001_0000, Some(true)), (0b0101_0000, Some(false)), (0b0011_0000, Some(false)), (0b1000_0000, Some(false)), (0b0000_0000, None)] {
            let d = [td.clone(), obu(entete::OBU_IMAGE, &[premier, 0, 0])].concat();
            assert_eq!(est_cle(&d), cle, "{premier:08b}");
        }
        // La dernière image montrée compte ; celles des couches spatiales > 0 non.
        let cachee = obu(entete::OBU_IMAGE, &[0b0000_0000, 0]);
        let cle = obu(entete::OBU_IMAGE, &[0b0001_0000, 0]);
        let inter = obu(entete::OBU_ENTETE, &[0b0011_0000, 0]);
        assert_eq!(est_cle(&[cachee.clone(), cle.clone()].concat()), Some(true));
        assert_eq!(est_cle(&[cle.clone(), td.clone(), inter.clone()].concat()), Some(false));
        let mut couche1 = vec![(entete::OBU_IMAGE << 3) | 6, 1 << 3, 2, 0b0011_0000, 0];
        assert_eq!(est_cle(&[cle.clone(), couche1.clone()].concat()), Some(true));
        couche1[1] = 0; // couche spatiale 0 : elle compte
        assert_eq!(est_cle(&[cle.clone(), couche1].concat()), Some(false));
        // En-tête de séquence réduit : image clé sans autre lecture.
        let seq = obu(entete::OBU_SEQUENCE, &[0b0001_1000]);
        assert_eq!(est_cle(&[seq, obu(entete::OBU_IMAGE, &[0xFF])].concat()), Some(true));
        // Unité tronquée (taille annoncée au-delà des octets) : le début suffit.
        assert_eq!(est_cle(&[td.clone(), vec![(entete::OBU_IMAGE << 3) | 2, 0x80 | 5, 0x01, 0b0001_0000]].concat()), Some(true));
        assert_eq!(est_cle(&[0x80, 0, 0]), None);
        assert_eq!(est_cle(&[]), None);
    }

    #[test]
    fn unites_obu() {
        let v = entete::obus(&[0x12, 0x00, 0x32, 0x81, 0x00, 0x05]).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].type_, v[1].type_, v[1].charge.len()), (2, 6, 1));
        // Sans champ de taille : jusqu'à la fin ; extension : couches.
        let v = entete::obus(&[0x34, 0b0110_1000, 7, 8, 9]).unwrap();
        assert_eq!((v[0].couches, v[0].charge), (Some((3, 1)), &[7u8, 8, 9][..]));
        for faux in [&[0x92, 0][..], &[0x12][..], &[0x12, 0x05][..], &[0x34][..], &[0x12, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80][..]] {
            assert!(entete::obus(faux).is_err(), "{faux:?}");
        }
    }

    #[test]
    fn sequences_refusees_comme_libdav1d() {
        // Profil 0, image fixe, en-tête réduit, niveau 0, puis la suite.
        let mut d = vec![0b0001_1000, 0, 0, 0, 0, 0, 0, 0];
        assert!(entete::sequence(&d).is_ok());
        d[0] = 0b0000_1000; // réduit sans image fixe
        assert!(entete::sequence(&d).is_err());
        d[0] = 0b0111_1000; // profil 3
        assert!(entete::sequence(&d).is_err());
    }
}

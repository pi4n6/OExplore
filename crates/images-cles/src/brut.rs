//! Index d'un flux vidéo brut, sans conteneur : H.264 ou HEVC à codes de
//! départ (`.264`, `.h264`, `.265`, `.hevc`, exports d'enregistreurs),
//! MPEG-1/2 (`.m1v`, `.m2v`, `.mpv`), MPEG-4 Part 2 (`.m4v`, `.cmp`).
//!
//! Le fichier est le flux : il est découpé en unités d'accès (`unites`), et
//! chaque image clé est une plage contiguë du fichier. Un flux brut n'a pas
//! d'horodatages, sauf MPEG-4 (temps des VOP) : l'instant d'une image est son
//! rang multiplié par la période qu'annonce le flux (VUI H.264, VPS HEVC,
//! en-tête de séquence MPEG-1/2), ou supposé à 25 images par seconde
//! (`Temps::Supposee`). Au-delà de `MAX_PARCOURS`, `FENETRES` fenêtres
//! réparties sont parcourues, et l'instant d'une image est estimé d'après
//! sa position (`Temps::Position`).

use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste, Recueil, Temps};
use crate::unites::{devine, Decoupeur, Unite};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

pub use crate::ts::{FENETRES, MAX_PARCOURS};

const MAX_FENETRE: u64 = 16 << 20;
const BLOC: usize = 1 << 20;

/// Le fichier est-il un flux vidéo brut ? Son codec, d'après ses premiers
/// octets : il doit commencer par un code de départ.
pub fn reconnaitre(src: &dyn Lecture) -> Option<Codec> {
    let d = lire_au_plus(src, 0, 256 << 10).ok()?;
    let zeros = d.iter().take(64).take_while(|&&b| b == 0).count();
    if zeros < 2 || d.get(zeros) != Some(&1) {
        return None;
    }
    devine(&d)
}

fn nom(codec: Codec) -> &'static str {
    match codec {
        Codec::H264 => "flux H.264 (Annexe B)",
        Codec::Hevc => "flux HEVC (Annexe B)",
        Codec::Mpeg2 => "flux MPEG-1/2",
        Codec::Mpeg4 => "flux MPEG-4 Part 2",
        _ => "flux vidéo",
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    lire_borne(src, MAX_PARCOURS)
}

#[doc(hidden)]
pub fn lire_borne(src: &dyn Lecture, max_parcours: u64) -> Result<Index, Erreur> {
    let codec = reconnaitre(src).ok_or(Erreur::ConteneurInconnu)?;
    let taille = src.taille();
    let echantillonner = taille > max_parcours;
    let fenetres: Vec<(u64, u64)> = if echantillonner {
        let pas = taille / FENETRES;
        (0..FENETRES).map(|k| (k * pas, (k * pas + MAX_FENETRE).min(taille))).collect()
    } else {
        vec![(0, taille)]
    };
    let mut dec = Decoupeur::new(codec);
    let mut cles: Recueil<(u32, Unite)> = Recueil::default();
    let mut rang = 0u32;
    // Fichier échantillonné : unités vues (octets, durée), pour l'estimation.
    let (mut octets_vus, mut duree_vue) = (0u64, 0u64);
    let mut fin_max = 0i64;
    for &(d, f) in &fenetres {
        dec.reprendre(d);
        let mut rendre = |u: Unite| -> bool {
            rang += 1;
            octets_vus += u.fin - u.debut;
            duree_vue += u.duree as u64;
            fin_max = fin_max.max(u.instant + u.duree as i64);
            if u.cle {
                cles.ajouter((rang, u));
                return !echantillonner;
            }
            true
        };
        let mut pos = d;
        let mut arret = false;
        while pos < f {
            let bloc = lire_au_plus(src, pos, (BLOC as u64).min(f - pos) as usize)?;
            if bloc.is_empty() {
                break;
            }
            pos += bloc.len() as u64;
            if !dec.pousser(&bloc, &mut rendre) {
                arret = true;
                break;
            }
        }
        if !arret {
            // Fin du fichier : l'unité en cours est complète ; fin d'une
            // fenêtre : elle est perdue.
            if f == taille {
                dec.finir(&mut rendre);
            } else {
                dec.vider(&mut rendre);
            }
        }
    }
    let pas = cles.pas;
    let mut cles = cles.retenues;
    cles.dedup_by_key(|c| c.1.debut);
    let ((echelle, _), supposee) = dec.cadence();
    let mut piste = Piste::nouvelle(Conteneur::Brut, 0, echelle);
    piste.pas = pas;
    piste.echantillonne = echantillonner;
    piste.temps = if echantillonner {
        Temps::Position
    } else if supposee {
        Temps::Supposee
    } else if codec == Codec::Mpeg4 {
        Temps::Horodatages
    } else {
        Temps::Cadence
    };
    // Échantillonné : instants proportionnels à la position, d'après la
    // durée moyenne d'un octet dans les fenêtres parcourues.
    let par_octet = if octets_vus > 0 { duree_vue as f64 / octets_vus as f64 } else { 0.0 };
    if echantillonner {
        piste.duree = (taille as f64 * par_octet) as u64;
    } else {
        piste.duree = fin_max.max(0) as u64;
        piste.echantillons = rang;
    }
    for (rang, u) in cles {
        let Ok(longueur) = u32::try_from(u.fin - u.debut) else { continue };
        let instant = if echantillonner { (u.debut as f64 * par_octet) as i64 } else { u.instant };
        piste.cles.push(Cle { numero: if echantillonner { 0 } else { rang }, position: u.debut, longueur, instant, description: 1, suite: None, coupe: None });
    }
    let mut d = Description::nouvelle(codec, nom(codec).to_string());
    d.config = dec.config();
    piste.descriptions.push(d);
    if piste.cles.is_empty() {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

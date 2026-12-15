//! Index d'un flux de programme MPEG (MPEG-PS, ISO/IEC 13818-1 §2.5) ou d'un
//! flux système MPEG-1 (ISO/IEC 11172-1) : `.mpg`, `.mpeg`, `.vob` des DVD,
//! `.vro` des enregistreurs DVD, `.mod` des caméscopes, `.dat` des Vidéo CD
//! (secteurs RIFF CDXA), enregistrements Hikvision (en-tête `IMKH`).
//!
//! Un flux de programme est fait de « packs » (en-tête 00 00 01 BA) qui
//! portent des paquets PES ; une image est répartie sur plusieurs paquets
//! (2 Kio sur un DVD), et un paquet peut finir une image et en commencer une
//! autre. Les paquets du flux vidéo sont parcourus, leur charge utile mise
//! bout à bout et découpée en unités d'accès (`unites`) ; l'instant d'une
//! image vient du PTS du paquet où elle commence. Au-delà de `MAX_PARCOURS`,
//! seules `FENETRES` fenêtres réparties sur le fichier sont parcourues.
//!
//! Le codec vient de la table des flux (PSM, 00 00 01 BC) quand il y en a
//! une (Hikvision : H.264 ou HEVC), sinon du contenu du flux (DVD et Vidéo
//! CD : MPEG-2 et MPEG-1).
//!
//! Une image clé occupe, dans le fichier, la plage du premier paquet PES qui
//! la porte au dernier, les autres flux compris (`Cle::position`,
//! `Cle::longueur`) ; ses octets sont la part `Cle::coupe` des charges utiles
//! du flux vidéo de cette plage.

use std::collections::VecDeque;

use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Extraction, Index, Piste, Recueil, Temps};
use crate::unites::{devine, Decoupeur, Unite};
use crate::{lire_au_plus, ts, Codec, Erreur, Lecture};

pub use ts::{FENETRES, MAX_PARCOURS};

/// Octets parcourus au plus dans une fenêtre.
const MAX_FENETRE: u64 = 16 << 20;
/// Octets parcourus au début pour trouver le flux vidéo, la PSM et le codec.
const SONDE: u64 = 16 << 20;
/// Octets du flux vidéo gardés pour reconnaître son codec.
const ECHANTILLON: usize = 512 << 10;
/// Bloc de lecture (plus grand qu'un paquet PES : 65 541 octets).
const BLOC: usize = 1 << 20;

/// En-tête de pack valide en tête de `d` : sa longueur. MPEG-2 : 14 octets et
/// le bourrage ; MPEG-1 : 12 octets. Les bits de marquage sont vérifiés.
fn pack(d: &[u8]) -> Option<usize> {
    if d.len() < 12 || d[..4] != [0, 0, 1, 0xBA] {
        return None;
    }
    if d[4] >> 6 == 1 {
        let d = d.get(..14)?;
        let marques = d[4] & 4 != 0 && d[6] & 4 != 0 && d[8] & 4 != 0 && d[9] & 1 != 0 && d[12] & 3 == 3;
        return marques.then_some(14 + (d[13] & 7) as usize);
    }
    if d[4] >> 4 == 2 {
        let marques = d[4] & 1 != 0 && d[6] & 1 != 0 && d[8] & 1 != 0 && d[9] & 0x80 != 0 && d[11] & 1 != 0;
        return marques.then_some(12);
    }
    None
}

/// Premier pack du fichier : en tête, après l'en-tête Hikvision (`IMKH`, 40
/// octets), ou dans les secteurs d'un Vidéo CD (RIFF CDXA).
pub fn debut(src: &dyn Lecture) -> Option<u64> {
    let d = lire_au_plus(src, 0, 64 << 10).ok()?;
    if pack(&d).is_some() {
        return Some(0);
    }
    let enveloppe = d.starts_with(b"IMKH") || (d.len() >= 12 && &d[..4] == b"RIFF" && &d[8..12] == b"CDXA");
    if !enveloppe {
        return None;
    }
    (1..d.len().saturating_sub(12)).find(|&p| d[p] == 0 && pack(&d[p..]).is_some()).map(|p| p as u64)
}

/// Un paquet du flux : position, identifiant de flux, octets (en-tête compris).
struct Paquet<'a> {
    position: u64,
    sid: u8,
    octets: &'a [u8],
}

/// Parcourt les paquets complets de `d` (position `base` dans le fichier).
/// Rend le nombre d'octets traités (le reste commence par un paquet
/// incomplet), et `false` si `rendre` a demandé l'arrêt. Entre deux packs,
/// les octets étrangers (en-têtes de secteurs d'un Vidéo CD, octets abîmés)
/// sont sautés jusqu'au pack suivant.
fn analyser(d: &[u8], base: u64, fin_fichier: bool, rendre: &mut dyn FnMut(Paquet) -> bool) -> (usize, bool) {
    let mut i = 0;
    while i + 4 <= d.len() {
        let r = &d[i..];
        if r[..3] == [0, 0, 1] {
            let n = match r[3] {
                0xBA => match pack(r) {
                    Some(n) => Some(n),
                    None if r.len() < 24 && !fin_fichier => return (i, true),
                    None => None,
                },
                0xB9 => Some(4),
                0xBB..=0xFF => {
                    if r.len() < 6 {
                        return (if fin_fichier { d.len() } else { i }, true);
                    }
                    let n = 6 + u16::from_be_bytes([r[4], r[5]]) as usize;
                    if n == 6 {
                        None // longueur nulle : interdite dans un flux de programme
                    } else if n > r.len() {
                        return (if fin_fichier { d.len() } else { i }, true);
                    } else {
                        if !rendre(Paquet { position: base + i as u64, sid: r[3], octets: &r[..n] }) {
                            return (i + n, false);
                        }
                        Some(n)
                    }
                }
                _ => None,
            };
            if let Some(n) = n {
                i += n;
                continue;
            }
        }
        // Octets étrangers : jusqu'au prochain pack valide.
        match (i + 1..d.len().saturating_sub(3)).find(|&j| d[j] == 0 && d[j + 1] == 0 && d[j + 2] == 1 && d[j + 3] == 0xBA && (pack(&d[j..]).is_some() || d.len() - j < 24)) {
            Some(j) => i = j,
            None => return (d.len().saturating_sub(3).max(i), true),
        }
    }
    (if fin_fichier { d.len() } else { i }, true)
}

/// Parcourt les paquets du fichier de `debut` à `fin`.
fn parcourir(src: &dyn Lecture, debut: u64, fin: u64, rendre: &mut dyn FnMut(Paquet) -> bool) -> Result<(), Erreur> {
    let mut pos = debut;
    while pos < fin {
        let n = (BLOC as u64).min(fin - pos) as usize;
        let bloc = lire_au_plus(src, pos, n)?;
        if bloc.is_empty() {
            break;
        }
        let dernier = pos + bloc.len() as u64 >= fin;
        let (traite, continuer) = analyser(&bloc, pos, dernier, rendre);
        if !continuer || dernier {
            break;
        }
        pos += traite.max(1) as u64;
    }
    Ok(())
}

/// En-tête PES d'un paquet complet (syntaxe MPEG-2 ou MPEG-1) : (PTS,
/// position de la charge utile).
fn entete_pes(d: &[u8]) -> Option<(Option<u64>, usize)> {
    let sid = *d.get(3)?;
    if matches!(sid, 0xBC | 0xBE | 0xBF | 0xF0 | 0xF1 | 0xF2 | 0xF8 | 0xFF) {
        return Some((None, 6));
    }
    let pts = |b: &[u8]| ((b[0] as u64 >> 1) & 7) << 30 | (b[1] as u64) << 22 | (b[2] as u64 >> 1) << 15 | (b[3] as u64) << 7 | b[4] as u64 >> 1;
    if d.get(6)? >> 6 == 2 {
        let n = 9 + *d.get(8)? as usize;
        let p = (d[7] & 0x80 != 0).then(|| d.get(9..14).map(pts)).flatten();
        return (n <= d.len()).then_some((p, n));
    }
    // MPEG-1 : bourrage, tampon STD, puis PTS (et DTS) ou 0x0F.
    let mut i = 6;
    while *d.get(i)? == 0xFF {
        i += 1;
        if i > 6 + 16 {
            return None;
        }
    }
    if d.get(i)? >> 6 == 1 {
        i += 2;
    }
    let b = *d.get(i)?;
    match b >> 4 {
        2 => Some((Some(pts(d.get(i..i + 5)?)), i + 5)),
        3 => Some((Some(pts(d.get(i..i + 5)?)), i + 10)).filter(|&(_, n)| n <= d.len()),
        _ if b == 0x0F => Some((None, i + 1)),
        _ => None,
    }
}

/// Charges utiles du flux `flux` dans des paquets lus du fichier (la tranche
/// commence au début d'un paquet), en-têtes ôtés.
pub fn extraire(brut: &[u8], flux: u8) -> Result<Vec<u8>, Erreur> {
    let mut out = Vec::with_capacity(brut.len());
    analyser(brut, 0, true, &mut |p| {
        if p.sid == flux {
            if let Some((_, n)) = entete_pes(p.octets) {
                out.extend_from_slice(&p.octets[n..]);
            }
        }
        true
    });
    if out.is_empty() {
        return Err(Erreur::Incoherent("aucune donnée du flux vidéo dans la plage"));
    }
    Ok(out)
}

/// Table des flux (PSM) : (identifiant de flux, type de flux).
fn psm(d: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    let Some(info) = d.get(8..10).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else { return out };
    let i = 10 + info;
    let Some(n) = d.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else { return out };
    let mut j = i + 2;
    let fin = (i + 2 + n).min(d.len());
    while j + 4 <= fin {
        let (genre, sid) = (d[j], d[j + 1]);
        let l = u16::from_be_bytes([d[j + 2], d[j + 3]]) as usize;
        out.push((sid, genre));
        j += 4 + l;
    }
    out
}

/// Ce que la sonde du début du fichier a trouvé.
struct Sonde {
    flux: u8,
    genre: Option<u8>,
    echantillon: Vec<u8>,
}

fn sonder(src: &dyn Lecture, debut: u64) -> Result<Option<Sonde>, Erreur> {
    let mut table: Vec<(u8, u8)> = Vec::new();
    let mut flux: Option<u8> = None;
    let mut echantillon = Vec::new();
    let fin = (debut + SONDE).min(src.taille());
    parcourir(src, debut, fin, &mut |p| {
        match p.sid {
            0xBC if table.is_empty() => table = psm(p.octets),
            0xE0..=0xEF => {
                let f = *flux.get_or_insert(p.sid);
                if f == p.sid && echantillon.len() < ECHANTILLON {
                    if let Some((_, n)) = entete_pes(p.octets) {
                        echantillon.extend_from_slice(&p.octets[n..]);
                    }
                }
            }
            _ => {}
        }
        echantillon.len() < ECHANTILLON
    })?;
    // La PSM peut annoncer un flux vidéo autre que le premier vu.
    let genre = |sid: u8| table.iter().find(|e| e.0 == sid).map(|e| e.1);
    Ok(flux.map(|f| Sonde { flux: f, genre: genre(f), echantillon }))
}

/// Un paquet PES du flux vidéo, situé dans le fichier et dans le flux.
#[derive(Clone, Copy)]
struct Releve {
    position: u64,
    fin: u64,
    es_debut: u64,
    es_fin: u64,
    pts: Option<u64>,
}

fn releve_de(releves: &VecDeque<Releve>, es: u64) -> Option<&Releve> {
    let i = releves.partition_point(|r| r.es_fin <= es);
    releves.get(i).filter(|r| r.es_debut <= es)
}

/// Une image clé trouvée : (rang, plage, coupe, PTS, instant d'après le flux).
struct Trouvee {
    rang: u32,
    position: u64,
    fin: u64,
    coupe: (u32, u32),
    pts: Option<u64>,
    instant_flux: i64,
}

/// Écart entre deux PTS (horloge de 90 kHz sur 33 bits, qui reboucle).
fn ecart(pts: u64, premier: u64) -> i64 {
    let d = (pts.wrapping_sub(premier)) & ((1 << 33) - 1);
    if d >= 1 << 32 {
        d as i64 - (1 << 33)
    } else {
        d as i64
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    lire_borne(src, MAX_PARCOURS)
}

/// Comme `lire`, avec une autre taille au-delà de laquelle le fichier est
/// échantillonné (essais).
#[doc(hidden)]
pub fn lire_borne(src: &dyn Lecture, max_parcours: u64) -> Result<Index, Erreur> {
    let taille_fichier = src.taille();
    let debut = debut(src).ok_or(Erreur::ConteneurInconnu)?;
    let sonde = sonder(src, debut)?.ok_or(Erreur::SansPisteVideo)?;
    let flux = sonde.flux;
    let (codec, format) = match sonde.genre {
        Some(g) => (ts::codec_de_type(g).0, format!("flux 0x{flux:02X}, type 0x{g:02X}")),
        None => (devine(&sonde.echantillon).unwrap_or(Codec::NonCouvert("vidéo inconnue (MPEG-PS sans table des flux)")), format!("flux 0x{flux:02X}")),
    };
    let mut piste = Piste::nouvelle(Conteneur::MpegPs, flux as u32, 90_000);
    piste.extraction = Extraction::Ps { flux };
    let mut description = Description::nouvelle(codec, format);
    if let Codec::NonCouvert(_) = codec {
        piste.descriptions.push(description);
        return Ok(Index { piste, fragmente: false });
    }

    let echantillonner = taille_fichier - debut > max_parcours;
    let fenetres: Vec<(u64, u64)> = if echantillonner {
        piste.echantillonne = true;
        let pas = (taille_fichier - debut) / FENETRES;
        (0..FENETRES).map(|k| (debut + k * pas, (debut + k * pas + MAX_FENETRE).min(taille_fichier))).collect()
    } else {
        vec![(debut, taille_fichier)]
    };
    let mut dec = Decoupeur::new(codec);
    let mut trouvees: Recueil<Trouvee> = Recueil::default();
    let mut rang = 0u32;
    let mut es = 0u64;
    // PTS de référence (PTS, instant d'après le flux) : dater les images sans PTS.
    let mut reference: Option<(u64, i64)> = None;
    let mut premier_pts: Option<u64> = None;
    let mut dernier_pts: Option<u64> = None;
    for &(d, f) in &fenetres {
        let mut releves: VecDeque<Releve> = VecDeque::new();
        // PES dont le PTS a déjà servi : il date la première image qui y commence.
        let mut pts_pris: Option<u64> = None;
        dec.reprendre(es);
        let mut trouve = false;
        let mut traiter = |u: Unite, releves: &VecDeque<Releve>, rang: &mut u32, trouvees: &mut Recueil<Trouvee>, reference: &mut Option<(u64, i64)>| -> bool {
            *rang += 1;
            let mut pts = None;
            if let Some(r) = releve_de(releves, u.repere) {
                if r.pts.is_some() && pts_pris != Some(r.es_debut) {
                    pts = r.pts;
                    pts_pris = Some(r.es_debut);
                }
            }
            if let Some(p) = pts {
                *reference = Some((p, u.instant));
            }
            if !u.cle {
                return true;
            }
            let (Some(r1), Some(r2)) = (releve_de(releves, u.debut), releve_de(releves, u.fin - 1)) else { return true };
            let (Ok(saut), Ok(longueur)) = (u32::try_from(u.debut - r1.es_debut), u32::try_from(u.fin - u.debut)) else { return true };
            trouvees.ajouter(Trouvee { rang: *rang, position: r1.position, fin: r2.fin, coupe: (saut, longueur), pts, instant_flux: u.instant });
            !echantillonner
        };
        parcourir(src, d, f, &mut |p| {
            if p.sid != flux {
                return true;
            }
            let Some((pts, n)) = entete_pes(p.octets) else { return true };
            let charge = &p.octets[n..];
            if premier_pts.is_none() {
                premier_pts = pts;
            }
            if charge.is_empty() {
                return true;
            }
            releves.push_back(Releve { position: p.position, fin: p.position + p.octets.len() as u64, es_debut: es, es_fin: es + charge.len() as u64, pts });
            es += charge.len() as u64;
            let mut continuer = true;
            dec.pousser(charge, &mut |u| {
                continuer = traiter(u, &releves, &mut rang, &mut trouvees, &mut reference);
                continuer
            });
            let plancher = dec.plancher();
            while releves.front().is_some_and(|r| r.es_fin <= plancher) {
                releves.pop_front();
            }
            if !continuer {
                trouve = true;
            }
            continuer
        })?;
        if !trouve {
            // Fin du fichier : l'unité en cours est complète ; fin d'une
            // fenêtre : elle est perdue.
            let mut rendre = |u| traiter(u, &releves, &mut rang, &mut trouvees, &mut reference);
            if f == taille_fichier {
                dec.finir(&mut rendre);
            } else {
                dec.vider(&mut rendre);
            }
        }
    }
    // Durée : jusqu'au dernier PTS du fichier.
    let depuis = taille_fichier.saturating_sub(4 << 20).max(debut);
    parcourir(src, depuis, taille_fichier, &mut |p| {
        if p.sid == flux {
            if let Some((Some(pts), _)) = entete_pes(p.octets) {
                dernier_pts = Some(pts);
            }
        }
        true
    })?;
    let premier = premier_pts.unwrap_or(0);
    piste.echantillons = if echantillonner { 0 } else { rang };
    piste.pas = trouvees.pas;
    let mut trouvees = trouvees.retenues;
    // Fenêtres qui se recouvrent (petit fichier échantillonné) : une image une fois.
    trouvees.dedup_by_key(|t| t.position);
    let ((echelle, _), supposee) = dec.cadence();
    let mut sans_pts = 0;
    for t in trouvees {
        let longueur = t.fin.saturating_sub(t.position);
        let Ok(longueur) = u32::try_from(longueur) else { continue };
        if longueur > crate::MAX_ECHANTILLON {
            continue;
        }
        // Sans PTS : d'après le dernier PTS vu et la cadence du flux.
        let instant = match (t.pts, reference) {
            (Some(p), _) => ecart(p, premier),
            (None, Some((p, i))) => {
                sans_pts += 1;
                ecart(p, premier) + (t.instant_flux - i) * 90_000 / echelle.max(1) as i64
            }
            (None, None) => {
                sans_pts += 1;
                t.instant_flux * 90_000 / echelle.max(1) as i64
            }
        };
        piste.cles.push(Cle { numero: if echantillonner { 0 } else { t.rang }, position: t.position, longueur, instant, description: 1, suite: None, coupe: Some(t.coupe) });
    }
    if sans_pts > 0 {
        piste.temps = if supposee { Temps::Supposee } else { Temps::Cadence };
    }
    // Durée : jusqu'au dernier PTS, avec le décalage des PTS recousus.
    let decalage = recoudre(&mut piste.cles, 90_000);
    let fin = dernier_pts.map_or(0, |d| ecart(d, premier) + decalage);
    piste.duree = fin.max(piste.cles.iter().map(|c| c.instant).max().unwrap_or(0)).max(0) as u64;
    description.config = dec.config();
    piste.descriptions.push(description);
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
    fn packs_et_paquets() {
        // Pack MPEG-2 (SCR 0, débit 1), paquet vidéo avec PTS 1, puis paquet MPEG-1.
        let mut d = vec![0, 0, 1, 0xBA, 0x44, 0, 4, 0, 4, 1, 0, 0, 3, 0xF8];
        let pes2 = [0, 0, 1, 0xE0, 0, 11, 0x80, 0x80, 5, 0x21, 0, 1, 0, 3, 0xAA, 0xBB, 0xCC];
        d.extend_from_slice(&pes2);
        d.extend_from_slice(&[9, 9, 9]); // octets étrangers
        d.extend_from_slice(&[0, 0, 1, 0xBA, 0x21, 0, 1, 0, 1, 0x80, 0, 1]);
        let pes1 = [0, 0, 1, 0xE0, 0, 9, 0xFF, 0x40, 0, 0x21, 0, 1, 0, 3, 0xDD];
        d.extend_from_slice(&pes1);
        assert_eq!(pack(&d), Some(14));
        assert_eq!(entete_pes(&pes2), Some((Some(1), 14)));
        assert_eq!(entete_pes(&pes1), Some((Some(1), 14)));
        assert_eq!(extraire(&d, 0xE0).unwrap(), vec![0xAA, 0xBB, 0xCC, 0xDD]);
        assert!(extraire(&d, 0xE1).is_err());
        let mut vus = Vec::new();
        let (n, _) = analyser(&d, 100, true, &mut |p| {
            vus.push((p.position, p.sid));
            true
        });
        assert_eq!(n, d.len());
        assert_eq!(vus, vec![(114, 0xE0), (100 + 14 + 17 + 3 + 12, 0xE0)]);
        // Coupé au milieu d'un paquet : rien n'est rendu au-delà.
        let (n, _) = analyser(&d[..20], 0, false, &mut |_| true);
        assert_eq!(n, 14);
    }

    #[test]
    fn table_des_flux() {
        let mut d = vec![0, 0, 1, 0xBC, 0, 0, 0xE0, 0xFF, 0, 2, 0xAA, 0xBB, 0, 8];
        d.extend_from_slice(&[0x1B, 0xE0, 0, 0, 0x0F, 0xC0, 0, 0]);
        assert_eq!(psm(&d), vec![(0xE0, 0x1B), (0xC0, 0x0F)]);
    }
}

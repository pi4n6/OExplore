//! Index d'un fichier RealMedia (`.rm`, `.rmvb`) : flux vidéo, images et
//! images clés, avec leur place dans le fichier et leur instant. Rien n'est
//! décodé ici.
//!
//! Un fichier RealMedia est fait de blocs (`.RMF`, `PROP`, `MDPR` par flux,
//! `DATA`, `INDX`). Les paquets de `DATA` portent chacun un flux, un instant
//! (ms) et un drapeau « image clé ». Une image vidéo y est découpée en
//! tranches, une par paquet, ou plusieurs images tiennent dans un paquet :
//! `extraire` réassemble l'image comme ffmpeg (`rm_assemble_video_frame`) —
//! nombre de tranches moins un, table des tranches (8 octets chacune), puis
//! les données —, ce qu'attendent les décodeurs RealVideo.
//!
//! Les paquets sont parcourus (en-têtes et premiers octets) jusqu'à
//! `MAX_PARCOURS` octets ; au-delà, l'index `INDX` du flux vidéo, s'il est
//! là, désigne les paquets des images clés, sinon `FENETRES` fenêtres
//! réparties sont parcourues (`Piste::echantillonne`).

use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Extraction, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

pub use crate::ts::{FENETRES, MAX_PARCOURS};

/// Taille maximale d'un bloc d'en-tête (`PROP`, `MDPR`…) lu en mémoire.
const MAX_BLOC: u32 = 1 << 20;
/// Taille maximale de l'index lu en mémoire.
const MAX_INDEX: u32 = 64 << 20;
/// Blocs d'en-tête parcourus au plus.
const MAX_BLOCS: u32 = 4096;
/// Recherche d'un paquet après un paquet illisible, et en tout dans un fichier.
const MAX_RECHERCHE: u64 = 1 << 20;
const MAX_RECHERCHE_TOTALE: u64 = 64 << 20;

fn be16(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as u32)
}

fn be32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn reconnaitre(src: &dyn Lecture) -> bool {
    lire_au_plus(src, 0, 4).is_ok_and(|t| t == b".RMF")
}

/// Codec d'un flux RealVideo, d'après son code à quatre lettres.
fn codec(f: &[u8; 4]) -> Codec {
    match f {
        b"RV10" => Codec::Rv10,
        b"RV20" => Codec::Rv20,
        b"RV30" => Codec::Rv30,
        b"RV40" => Codec::Rv40,
        b"RV60" => Codec::NonCouvert("RealVideo 11"),
        _ => Codec::NonCouvert("inconnu"),
    }
}

/// Nombre à 2 ou 4 octets des en-têtes de tranche (`get_num` de ffmpeg).
fn nombre(d: &[u8], at: &mut usize) -> Option<u32> {
    let n = be16(d, *at) & 0x7FFF;
    if *at + 2 > d.len() {
        return None;
    }
    *at += 2;
    if n >= 0x4000 {
        return Some(n - 0x4000);
    }
    let n1 = be16(d, *at);
    if *at + 2 > d.len() {
        return None;
    }
    *at += 2;
    Some((n << 16) | n1)
}

/// Morceau d'image vidéo au début d'un paquet (ou après l'image précédente
/// du même paquet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Morceau {
    /// 0 : tranche ; 1 : image entière ; 2 : dernière tranche ; 3 : image
    /// dans un paquet qui en porte plusieurs.
    genre: u8,
    /// Nombre de tranches annoncé (en-tête), moins un.
    tranches: u8,
    sequence: u8,
    /// Taille de l'image entière (genres 0, 2, 3).
    taille: u32,
    /// Position de la tranche dans l'image (0, 2), instant (3).
    position: u32,
    image: u8,
    /// Longueur de l'en-tête du morceau.
    entete: usize,
}

fn morceau(d: &[u8]) -> Option<Morceau> {
    let h = *d.first()?;
    let genre = h >> 6;
    let mut at = 1;
    let mut m = Morceau { genre, tranches: h & 0x3F, sequence: 0, taille: 0, position: 0, image: 0, entete: 0 };
    if genre != 3 {
        m.sequence = *d.get(at)?;
        at += 1;
    }
    if genre != 1 {
        m.taille = nombre(d, &mut at)?;
        m.position = nombre(d, &mut at)?;
        m.image = *d.get(at)?;
        at += 1;
    }
    m.entete = at;
    Some(m)
}

/// Image en cours de réassemblage : numéro d'image, tranches prévues au
/// plus, table des tranches (début de chacune), données, taille annoncée.
struct Assemblage {
    image: u8,
    tranches: usize,
    table: Vec<u32>,
    donnees: Vec<u8>,
    taille: usize,
}

/// Réassemble les images du flux `flux` des paquets de `brut` (qui doit
/// commencer par un paquet) et rend la première complète.
pub fn extraire(brut: &[u8], flux: u16) -> Result<Vec<u8>, Erreur> {
    let mut pos = 0usize;
    let mut cours: Option<Assemblage> = None;
    while pos + 12 <= brut.len() {
        let version = be16(brut, pos);
        let longueur = be16(brut, pos + 2) as usize;
        if version > 1 || longueur < 12 || pos + longueur > brut.len() {
            break;
        }
        let entete = if version == 0 { 12 } else { 13 };
        let numero = be16(brut, pos + 4) as u16;
        let d = &brut[pos + entete..pos + longueur];
        pos += longueur;
        if numero != flux {
            continue;
        }
        {
            let m = morceau(d).ok_or(Erreur::Incoherent("RealMedia : en-tête de tranche tronqué"))?;
            let reste = &d[m.entete..];
            if m.genre & 1 == 1 {
                // Image entière : une seule tranche.
                let n = if m.genre == 3 { m.taille as usize } else { reste.len() };
                let donnees = reste.get(..n).ok_or(Erreur::Incoherent("RealMedia : image tronquée"))?;
                let mut out = vec![0u8];
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(donnees);
                return Ok(out);
            }
            if cours.as_ref().is_none_or(|c| c.image != m.image) || m.sequence & 0x7F == 1 {
                if m.taille as u64 > crate::MAX_ECHANTILLON as u64 {
                    return Err(Erreur::TropGrand("image clé"));
                }
                cours = Some(Assemblage { image: m.image, tranches: 2 * m.tranches as usize + 1, table: Vec::new(), donnees: Vec::with_capacity(m.taille as usize), taille: m.taille as usize });
            }
            let c = cours.as_mut().unwrap();
            let n = if m.genre == 2 { reste.len().min(m.position as usize) } else { reste.len() };
            if c.table.len() >= c.tranches || c.donnees.len() + n > c.taille {
                return Err(Erreur::Incoherent("RealMedia : tranche hors de son image"));
            }
            c.table.push(c.donnees.len() as u32);
            c.donnees.extend_from_slice(&reste[..n]);
            if m.genre == 2 || c.donnees.len() == c.taille {
                let c = cours.take().unwrap();
                let mut out = vec![(c.table.len() - 1) as u8];
                for t in c.table {
                    out.extend_from_slice(&1u32.to_le_bytes());
                    out.extend_from_slice(&t.to_le_bytes());
                }
                out.extend_from_slice(&c.donnees);
                return Ok(out);
            }
        }
    }
    Err(Erreur::Incoherent("RealMedia : image clé incomplète dans sa plage"))
}

/// Image clé repérée : début du premier paquet, fin du dernier.
#[derive(Clone, Copy)]
struct Vue {
    numero: u32,
    debut: u64,
    fin: u64,
    instant: i64,
}

struct Parcours<'a> {
    src: &'a dyn Lecture,
    taille: u64,
    flux: u16,
    images: u32,
    /// Image en cours : (numéro d'image, début, clé, instant, octets reçus, taille).
    cours: Option<(u8, u64, bool, i64, u64, u64)>,
    cles: Recueil<Vue>,
    hors_fichier: u32,
    premier: Option<i64>,
    dernier: i64,
    recherche: std::cell::Cell<u64>,
}

impl Parcours<'_> {
    /// Parcourt les paquets de `pos` à `fin` ; une image commencée avant
    /// `fin` est suivie jusqu'à sa fin. Rend la position atteinte.
    fn parcourir(&mut self, mut pos: u64, fin: u64, numeroter: bool) -> Result<u64, Erreur> {
        let mut paquets = 0u64;
        while pos + 12 <= self.taille && (pos < fin || self.cours.is_some()) && paquets < 50_000_000 {
            let h = lire_au_plus(self.src, pos, 12 + 16)?;
            let version = be16(&h, 0);
            let longueur = be16(&h, 2) as u64;
            if &h[..4] == b"INDX" || &h[..4] == b"DATA" {
                break;
            }
            if version > 1 || longueur < 12 {
                match self.retrouver(pos + 1)? {
                    Some(p) => {
                        pos = p;
                        self.cours = None;
                        continue;
                    }
                    None => break,
                }
            }
            if pos + longueur > self.taille {
                if self.cours.is_some_and(|c| c.2) {
                    self.hors_fichier = self.hors_fichier.saturating_add(1);
                }
                self.cours = None;
                break;
            }
            paquets += 1;
            let entete = if version == 0 { 12 } else { 13 };
            if be16(&h, 4) as u16 == self.flux {
                let instant = be32(&h, 6) as i64;
                let cle = version == 0 && h[11] & 2 != 0;
                self.paquet(&h[entete.min(h.len())..], pos, longueur, cle, instant, numeroter);
            }
            pos += longueur;
        }
        Ok(pos)
    }

    fn paquet(&mut self, d: &[u8], pos: u64, longueur: u64, cle: bool, instant: i64, numeroter: bool) {
        let Some(m) = morceau(d) else { return };
        let fin = pos + longueur;
        let nouvelle = |s: &mut Self| {
            s.images = s.images.saturating_add(1);
            s.premier.get_or_insert(instant);
            s.dernier = s.dernier.max(instant);
        };
        if m.genre & 1 == 1 {
            // Image entière (et les suivantes du même paquet, qui ne sont pas clés).
            nouvelle(self);
            self.cours = None;
            if cle {
                self.cles.ajouter(Vue { numero: if numeroter { self.images } else { 0 }, debut: pos, fin, instant });
            }
            return;
        }
        let debut_image = self.cours.is_none_or(|c| c.0 != m.image) || m.sequence & 0x7F == 1;
        if debut_image {
            nouvelle(self);
            self.cours = Some((m.image, pos, cle, instant, 0, m.taille as u64));
        }
        let Some(c) = self.cours.as_mut() else { return };
        c.4 += longueur.saturating_sub(12 + m.entete as u64);
        if m.genre == 2 || c.4 >= c.5 {
            let (_, debut, cle, t, _, _) = self.cours.take().unwrap();
            if cle {
                self.cles.ajouter(Vue { numero: if numeroter { self.images } else { 0 }, debut, fin, instant: t });
            }
        }
    }

    /// Prochain paquet plausible : version 0, longueur qui mène à un autre
    /// paquet plausible (vérifié dans le bloc lu quand il y tient).
    fn retrouver(&self, mut pos: u64) -> Result<Option<u64>, Erreur> {
        let limite = pos.saturating_add(MAX_RECHERCHE.min(self.recherche.get())).min(self.taille);
        while pos + 12 <= limite {
            let bloc = lire_au_plus(self.src, pos, 64 << 10)?;
            if bloc.len() < 12 {
                return Ok(None);
            }
            let utile = bloc.len() - 11;
            self.recherche.set(self.recherche.get().saturating_sub(utile as u64));
            for i in 0..utile {
                let flux = be16(&bloc, i + 4);
                if bloc[i] != 0 || bloc[i + 1] != 0 || (flux as u16 != self.flux && flux > 64) {
                    continue;
                }
                let l = be16(&bloc, i + 2) as usize;
                if l < 12 {
                    continue;
                }
                let p = pos + i as u64;
                let suivant = match bloc.get(i + l..i + l + 4) {
                    Some(s) => s.to_vec(),
                    None => lire_au_plus(self.src, p + l as u64, 4)?,
                };
                if suivant.len() < 4 || (suivant[0] == 0 && suivant[1] == 0 && be16(&suivant, 2) >= 12) || &suivant[..] == b"INDX" {
                    return Ok(Some(p));
                }
            }
            pos += utile as u64;
        }
        Ok(None)
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    lire_borne(src, MAX_PARCOURS)
}

#[doc(hidden)]
pub fn lire_borne(src: &dyn Lecture, max_parcours: u64) -> Result<Index, Erreur> {
    if !reconnaitre(src) {
        return Err(Erreur::ConteneurInconnu);
    }
    let taille = src.taille();
    let mut pos = be32(&lire_au_plus(src, 0, 8)?, 4) as u64;
    let (mut duree, mut index, mut donnees) = (0u64, 0u64, None);
    let mut video: Option<(u16, Description)> = None;
    for _ in 0..MAX_BLOCS {
        if pos + 10 > taille {
            break;
        }
        let h = lire_au_plus(src, pos, 10)?;
        let n = be32(&h, 4);
        if n < 10 {
            break;
        }
        match &h[..4] {
            b"PROP" if n <= MAX_BLOC => {
                let b = lire_au_plus(src, pos + 10, n as usize - 10)?;
                duree = be32(&b, 20) as u64;
                index = be32(&b, 28) as u64;
            }
            b"MDPR" if n <= MAX_BLOC && video.is_none() => {
                let b = lire_au_plus(src, pos + 10, n as usize - 10)?;
                let numero = be16(&b, 0) as u16;
                // Nom et type MIME (longueur sur un octet), puis les données propres.
                let mut at = 30;
                let nom = *b.get(at).unwrap_or(&0) as usize;
                at += 1 + nom;
                let mime = *b.get(at).unwrap_or(&0) as usize;
                at += 1 + mime;
                let taille_type = be32(&b, at) as usize;
                at += 4;
                let t = b.get(at..at + taille_type).unwrap_or(&[]);
                if t.get(4..8) == Some(b"VIDO") && t.len() >= 26 {
                    let mut f = [0u8; 4];
                    f.copy_from_slice(&t[8..12]);
                    let mut d = Description::nouvelle(codec(&f), crate::quatre(&f));
                    d.largeur = be16(t, 12) as u16;
                    d.hauteur = be16(t, 14) as u16;
                    d.config = t[26..].to_vec();
                    video = Some((numero, d));
                }
            }
            b"DATA" => {
                donnees = Some(pos);
                break;
            }
            _ => {}
        }
        pos = pos.saturating_add(n as u64);
    }
    let (flux, description) = video.ok_or(Erreur::SansPisteVideo)?;
    let donnees = donnees.ok_or(Erreur::Incoherent("RealMedia sans bloc DATA"))?;
    let debut = donnees + 18;
    let mut p = Parcours { src, taille, flux, images: 0, cours: None, cles: Recueil::default(), hors_fichier: 0, premier: None, dernier: 0, recherche: std::cell::Cell::new(MAX_RECHERCHE_TOTALE) };
    let mut echantillonne = false;
    if taille.saturating_sub(debut) <= max_parcours {
        p.parcourir(debut, taille, true)?;
    } else {
        echantillonne = true;
        let points = index_video(src, index, flux, taille)?;
        if !points.is_empty() {
            for q in points {
                p.cours = None;
                p.parcourir(q, q + 1, false)?;
            }
        } else {
            let pas = (taille - debut) / FENETRES;
            let par_fenetre = (max_parcours / FENETRES).max(1 << 16);
            for k in 0..FENETRES {
                let de = debut + k * pas;
                let de = if k == 0 { de } else { p.retrouver(de)?.unwrap_or(taille) };
                p.cours = None;
                p.parcourir(de, (de + par_fenetre).min(taille), false)?;
            }
        }
    }
    let mut piste = Piste::nouvelle(Conteneur::Rm, flux as u32, 1000);
    piste.descriptions.push(description);
    piste.extraction = Extraction::Rm { flux };
    piste.echantillonne = echantillonne;
    piste.echantillons = if echantillonne { 0 } else { p.images };
    piste.temps = Temps::Horodatages;
    piste.pas = p.cles.pas;
    let premier = p.premier.unwrap_or(0);
    let mut cles: Vec<Cle> = p
        .cles
        .retenues
        .iter()
        .map(|v| Cle { numero: v.numero, position: v.debut, longueur: (v.fin - v.debut).min(u32::MAX as u64) as u32, instant: v.instant - premier, description: 1, suite: None, coupe: None })
        .collect();
    cles.sort_by_key(|c| c.position);
    cles.dedup_by_key(|c| c.position);
    let decalage = recoudre(&mut cles, 1000);
    piste.cles = cles;
    piste.hors_fichier = p.hors_fichier;
    piste.duree = if duree > 0 { duree } else { (p.dernier - premier + decalage).max(0) as u64 };
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

/// Positions des paquets désignés par l'index `INDX` du flux vidéo.
fn index_video(src: &dyn Lecture, mut pos: u64, flux: u16, taille: u64) -> Result<Vec<u64>, Erreur> {
    let mut out = Vec::new();
    for _ in 0..64 {
        if pos == 0 || pos + 20 > taille {
            break;
        }
        let h = lire_au_plus(src, pos, 20)?;
        if &h[..4] != b"INDX" {
            break;
        }
        let n = be32(&h, 10) as u64;
        let numero = be16(&h, 14) as u16;
        let suivant = be32(&h, 16) as u64;
        if numero == flux && n * 14 <= MAX_INDEX as u64 {
            let x = lire_au_plus(src, pos + 20, (n * 14) as usize)?;
            for e in x.chunks_exact(14) {
                let q = be32(e, 6) as u64;
                if q < taille {
                    out.push(q);
                }
            }
            break;
        }
        pos = suivant;
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn tranches() {
        // Tranche (genre 0) : 2 tranches annoncées (1 → 3 ?) ; numéro de
        // séquence 0x81 ; taille 10 sur 2 octets ; position 0 ; image 5.
        let d = [0x01, 0x81, 0x40, 0x0A, 0x40, 0x00, 5, 9, 9];
        let m = morceau(&d).unwrap();
        assert_eq!((m.genre, m.tranches, m.sequence, m.taille, m.position, m.image, m.entete), (0, 1, 0x81, 10, 0, 5, 7));
        // Nombre sur 4 octets.
        let mut at = 0;
        assert_eq!(nombre(&[0x00, 0x01, 0x00, 0x02], &mut at), Some(0x1_0002));
        // Deux paquets d'une même image, entrelacés d'un paquet d'un autre flux.
        let paquet = |flux: u16, charge: &[u8]| {
            let mut p = vec![0, 0];
            p.extend_from_slice(&((12 + charge.len()) as u16).to_be_bytes());
            p.extend_from_slice(&flux.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, 0, 0, 2]);
            p.extend_from_slice(charge);
            p
        };
        let mut brut = paquet(1, &[0x01, 0x81, 0x40, 0x06, 0x40, 0x00, 5, 1, 2, 3]);
        brut.extend(paquet(0, &[7, 7, 7]));
        brut.extend(paquet(1, &[0x81, 0x02, 0x40, 0x06, 0x40, 0x06, 5, 4, 5, 6]));
        let image = extraire(&brut, 1).unwrap();
        assert_eq!(image[0], 1); // deux tranches
        assert_eq!(&image[1..17], &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(&image[17..], &[1, 2, 3, 4, 5, 6]);
    }
}

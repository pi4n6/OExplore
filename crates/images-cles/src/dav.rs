//! Index d'un enregistrement Dahua (`.dav`) : trames « DHAV » successives,
//! chacune avec son en-tête (type, voie, numéro, longueur, date), ses
//! extensions (codec, dimensions, cadence), sa charge utile et une fin
//! « dhav » qui répète sa longueur. Rien n'est décodé ici.
//!
//! La charge utile d'une trame vidéo est une image complète en flux à codes
//! de départ (H.264, HEVC ; MPEG-4 Part 2 et MJPEG sur d'anciens modèles) :
//! une image clé (type 0xFD) est une plage contiguë du fichier, qui porte
//! ses ensembles de paramètres. Les instants suivent ffmpeg : la date de la
//! trame (à la seconde), affinée par son compteur de millisecondes.
//!
//! Les trames sont parcourues une à une, en-têtes seulement. Une trame
//! illisible fait chercher « DHAV » plus loin (`MAX_RECHERCHE` octets au
//! plus). Au-delà de `MAX_TRAMES` trames estimées, `FENETRES` fenêtres
//! réparties sur le fichier sont parcourues (`Piste::echantillonne`). Seule la
//! voie de la première image clé est gardée : un export à plusieurs caméras
//! mêlerait sinon leurs images.

use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

pub const MAX_TRAMES: u64 = 8_000_000;
pub const FENETRES: u64 = 96;
const MAX_RECHERCHE: u64 = 4 << 20;
/// Octets examinés au plus, en tout, pour retrouver des trames.
const MAX_RECHERCHE_TOTALE: u64 = 64 << 20;
/// En-tête de fichier « DAHUA » de certains exports : 1 024 octets.
const ENTETE_DAHUA: u64 = 0x400;

const IMAGE_CLE: u8 = 0xFD;
const IMAGE: u8 = 0xFC;
const SON: u8 = 0xF0;
const DONNEES: u8 = 0xF1;

fn le16(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32)
}

fn le32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Position de la première trame, si le fichier est un enregistrement Dahua.
pub fn debut(src: &dyn Lecture) -> Option<u64> {
    let t = lire_au_plus(src, 0, 5).ok()?;
    if t.starts_with(b"DAHUA") {
        return Some(ENTETE_DAHUA);
    }
    (t.len() == 5 && &t[..4] == b"DHAV" && matches!(t[4], SON | DONNEES | IMAGE | IMAGE_CLE)).then_some(0)
}

/// Codec d'après l'extension 0x81 (codes de ffmpeg).
fn codec(code: u8) -> Codec {
    match code {
        0x1 => Codec::Mpeg4,
        0x3 => Codec::Mjpeg,
        0x2 | 0x4 | 0x8 => Codec::H264,
        0xC => Codec::Hevc,
        _ => Codec::NonCouvert("inconnu"),
    }
}

/// En-tête d'une trame lu en mémoire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Trame {
    genre: u8,
    voie: u8,
    numero: u32,
    /// Longueur totale, en-tête et fin « dhav » compris.
    longueur: u32,
    date: u32,
    millisecondes: u32,
    /// Longueur de l'en-tête, extensions comprises.
    entete: u32,
    code: Option<u8>,
    largeur: u16,
    hauteur: u16,
    cadence: u8,
}

/// Lit l'en-tête d'une trame et ses extensions (`h` : au moins 24 octets).
fn trame(h: &[u8]) -> Option<Trame> {
    if h.len() < 24 || &h[..4] != b"DHAV" || !matches!(h[4], SON | DONNEES | IMAGE | IMAGE_CLE) {
        return None;
    }
    let longueur = le32(h, 12);
    if longueur < 24 {
        return None;
    }
    let mut t = Trame { genre: h[4], voie: h[6], numero: le32(h, 8), longueur, date: le32(h, 16), millisecondes: le16(h, 20), entete: 24, code: None, largeur: 0, hauteur: 0, cadence: 0 };
    if t.genre == DONNEES {
        return Some(t);
    }
    let ext = h[22] as usize;
    t.entete = 24 + ext as u32;
    // Extensions : un octet de type, puis 3 ou 7 octets (ffmpeg, `parse_ext`).
    let e = h.get(24..24 + ext).unwrap_or(&[]);
    let mut i = 0;
    while i < e.len() {
        let g = e[i];
        let n = match g {
            0x80 => {
                t.largeur = 8 * *e.get(i + 2).unwrap_or(&0) as u16;
                t.hauteur = 8 * *e.get(i + 3).unwrap_or(&0) as u16;
                4
            }
            0x81 => {
                t.code = e.get(i + 2).copied();
                t.cadence = *e.get(i + 3).unwrap_or(&0);
                4
            }
            0x82 => {
                t.largeur = le16(e, i + 4) as u16;
                t.hauteur = le16(e, i + 6) as u16;
                8
            }
            0x83 | 0x84 | 0x85 | 0x8b | 0x94 | 0x96 | 0xa0 | 0xb2 | 0xb4 => 4,
            0x88 | 0x8c | 0x91 | 0x92 | 0x93 | 0x95 | 0x9a | 0x9b | 0xb3 => 8,
            _ => break, // type inconnu : le reste de l'en-tête est ignoré
        };
        i += n;
    }
    (t.longueur >= t.entete + 8).then_some(t)
}

/// Secondes depuis 1970 d'une date « DHAV » (année depuis 2000 sur 6 bits,
/// mois, jour, heure, minute, seconde), en temps universel comme ffmpeg.
fn secondes(date: u32) -> i64 {
    let (s, mi, h) = ((date & 0x3F) as i64, ((date >> 6) & 0x3F) as i64, ((date >> 12) & 0x1F) as i64);
    let (j, mo, a) = (((date >> 17) & 0x1F) as i64, ((date >> 22) & 0x0F) as i64, ((date >> 26) & 0x3F) as i64 + 2000);
    // Jours depuis le 1er janvier 1970 (calendrier grégorien proleptique).
    let (a2, m2) = if mo <= 2 { (a - 1, mo + 9) } else { (a, mo - 3) };
    let ere = a2.div_euclid(400);
    let ae = a2 - ere * 400;
    let ja = (153 * m2 + 2) / 5 + j - 1;
    let jours = ere * 146_097 + ae * 365 + ae / 4 - ae / 100 + ja - 719_468;
    ((jours * 24 + h) * 60 + mi) * 60 + s
}

#[derive(Clone, Copy)]
struct Vue {
    numero: u32,
    position: u64,
    longueur: u32,
    instant: i64,
    suite: Option<(u64, u32)>,
}

struct Parcours<'a> {
    src: &'a dyn Lecture,
    taille: u64,
    trames: u64,
    images: u32,
    voie: Option<u8>,
    description: Option<Description>,
    cadence: u8,
    cles: Recueil<Vue>,
    attente: Option<u64>,
    hors_fichier: u32,
    /// Horloge de ffmpeg (`get_pts`) : seconde, millisecondes et numéro de
    /// la trame précédente, instant courant.
    derniere: Option<(i64, u32, u32)>,
    pts: i64,
    premier: Option<i64>,
    dernier: i64,
    recherche: std::cell::Cell<u64>,
}

impl Parcours<'_> {
    fn parcourir(&mut self, mut pos: u64, fin: u64, max: u64, numeroter: bool) -> Result<u64, Erreur> {
        let mut vues = 0u64;
        while pos.saturating_add(24) <= fin && vues < max {
            let h = lire_au_plus(self.src, pos, 24 + 255)?;
            let Some(t) = trame(&h) else {
                match self.retrouver(pos + 1, fin)? {
                    Some(p) => {
                        pos = p;
                        continue;
                    }
                    None => return Ok(fin),
                }
            };
            let fin_trame = pos.saturating_add(t.longueur as u64);
            if fin_trame > self.taille {
                if t.genre == IMAGE_CLE {
                    self.hors_fichier = self.hors_fichier.saturating_add(1);
                }
                return Ok(fin);
            }
            vues += 1;
            self.trames += 1;
            if matches!(t.genre, IMAGE | IMAGE_CLE) && *self.voie.get_or_insert(t.voie) == t.voie {
                self.image(&t, pos, numeroter);
            }
            pos = fin_trame;
        }
        Ok(pos)
    }

    fn image(&mut self, t: &Trame, pos: u64, numeroter: bool) {
        if t.cadence > 0 {
            self.cadence = t.cadence;
        }
        if let Some(c) = t.code {
            let d = self.description.get_or_insert_with(|| Description::nouvelle(codec(c), format!("DHAV 0x{c:X}")));
            if d.largeur == 0 && t.largeur > 0 {
                (d.largeur, d.hauteur) = (t.largeur, t.hauteur);
            }
        }
        // Instant, comme ffmpeg : même seconde, écart des compteurs de
        // millisecondes (ou du numéro de trame et de la cadence) ; sinon la date.
        let s = secondes(t.date);
        match self.derniere {
            Some((s0, ms0, n0)) if s0 == s => {
                let mut ecart = t.millisecondes as i64 - ms0 as i64;
                if ecart < 0 {
                    ecart += 65535;
                }
                if ecart == 0 && self.cadence > 0 {
                    ecart = (t.numero.wrapping_sub(n0) as i64) * 1000 / self.cadence as i64;
                }
                self.pts += ecart;
            }
            _ => self.pts = s * 1000,
        }
        self.derniere = Some((s, t.millisecondes, t.numero));
        self.premier.get_or_insert(self.pts);
        self.dernier = self.dernier.max(self.pts);
        self.images = self.images.saturating_add(1);
        let donnees = pos + t.entete as u64;
        let longueur = t.longueur - t.entete - 8;
        if let Some(attendue) = self.attente.take() {
            if let Some(v) = self.cles.retenues.last_mut().filter(|v| v.position == attendue) {
                v.suite = Some((donnees, longueur));
            }
        }
        if t.genre == IMAGE_CLE && longueur > 0 {
            self.cles.ajouter(Vue { numero: if numeroter { self.images } else { 0 }, position: donnees, longueur, instant: self.pts, suite: None });
            self.attente = Some(donnees);
        }
    }

    /// Prochaine trame plausible : « DHAV », en-tête lisible, et sa fin
    /// « dhav » à sa place (quand elle est dans le fichier). Vérifiée dans le
    /// bloc lu quand elle y tient.
    fn retrouver(&self, mut pos: u64, fin: u64) -> Result<Option<u64>, Erreur> {
        let limite = pos.saturating_add(MAX_RECHERCHE.min(self.recherche.get())).min(fin);
        while pos < limite {
            let bloc = lire_au_plus(self.src, pos, 64 << 10)?;
            if bloc.len() < 4 {
                return Ok(None);
            }
            let utile = bloc.len() - 3;
            self.recherche.set(self.recherche.get().saturating_sub(utile as u64));
            for i in 0..utile {
                if &bloc[i..i + 4] != b"DHAV" {
                    continue;
                }
                let p = pos + i as u64;
                let h = match bloc.get(i..i + 24 + 255) {
                    Some(h) => h.to_vec(),
                    None => lire_au_plus(self.src, p, 24 + 255)?,
                };
                if let Some(t) = trame(&h) {
                    let f = p.saturating_add(t.longueur as u64);
                    if f > self.taille {
                        return Ok(Some(p));
                    }
                    let k = i + t.longueur as usize - 8;
                    let queue = match bloc.get(k..k + 4) {
                        Some(q) => q.to_vec(),
                        None => lire_au_plus(self.src, f - 8, 4)?,
                    };
                    if queue == b"dhav" {
                        return Ok(Some(p));
                    }
                }
            }
            pos += utile as u64;
        }
        Ok(None)
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    lire_borne(src, MAX_TRAMES)
}

#[doc(hidden)]
pub fn lire_borne(src: &dyn Lecture, max_trames: u64) -> Result<Index, Erreur> {
    let debut = debut(src).ok_or(Erreur::ConteneurInconnu)?;
    let taille = src.taille();
    let mut p = Parcours {
        src,
        taille,
        trames: 0,
        images: 0,
        voie: None,
        description: None,
        cadence: 0,
        cles: Recueil::default(),
        attente: None,
        hors_fichier: 0,
        derniere: None,
        pts: 0,
        premier: None,
        dernier: 0,
        recherche: std::cell::Cell::new(MAX_RECHERCHE_TOTALE),
    };
    let essai = 4096u64.min(max_trames);
    let suite = p.parcourir(debut, taille, essai, true)?;
    let mut echantillonne = false;
    if p.trames >= essai && suite < taille {
        let estimees = taille / (suite.saturating_sub(debut) / p.trames).max(1);
        if estimees > max_trames {
            echantillonne = true;
            let pas = taille / FENETRES;
            let par_fenetre = (max_trames / FENETRES).max(16);
            for k in 1..FENETRES {
                if let Some(q) = p.retrouver((k * pas).max(suite), taille)? {
                    // L'horloge repart de la date de la fenêtre.
                    p.derniere = None;
                    p.attente = None;
                    p.parcourir(q, taille, par_fenetre, false)?;
                }
            }
        } else {
            p.parcourir(suite, taille, max_trames - essai, true)?;
        }
    }
    let description = p.description.ok_or(if p.images > 0 { Erreur::Incoherent("DAV sans extension de codec") } else { Erreur::SansPisteVideo })?;
    let mut piste = Piste::nouvelle(Conteneur::Dav, p.voie.unwrap_or(0) as u32, 1000);
    piste.descriptions.push(description);
    piste.echantillonne = echantillonne;
    piste.echantillons = if echantillonne { 0 } else { p.images };
    piste.temps = Temps::Horodatages;
    piste.pas = p.cles.pas;
    let premier = p.premier.unwrap_or(0);
    let mut cles: Vec<Cle> = p
        .cles
        .retenues
        .iter()
        .map(|v| Cle { numero: if echantillonne { 0 } else { v.numero }, position: v.position, longueur: v.longueur, instant: v.instant - premier, description: 1, suite: v.suite, coupe: None })
        .collect();
    let decalage = recoudre(&mut cles, 1000);
    piste.cles = cles;
    piste.hors_fichier = p.hors_fichier;
    // De la première à la dernière image, plus une période.
    let etendue = (p.dernier - premier + decalage).max(0) as u64;
    piste.duree = if !echantillonne && p.images >= 2 { etendue + etendue / (p.images as u64 - 1) } else { etendue };
    if piste.duree == 0 {
        piste.duree = u64::MAX; // inconnue : `Video::duree` prend la dernière image clé
    }
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn en_tete_et_date() {
        // 2019-06-01 12:34:56 : (19 << 26) | (6 << 22) | (1 << 17) | (12 << 12) | (34 << 6) | 56.
        let date = (19 << 26) | (6 << 22) | (1 << 17) | (12 << 12) | (34 << 6) | 56;
        assert_eq!(secondes(date), 1_559_392_496);
        let mut h = b"DHAV\xFD\x00\x01\x00".to_vec();
        h.extend_from_slice(&7u32.to_le_bytes());
        h.extend_from_slice(&100u32.to_le_bytes());
        h.extend_from_slice(&date.to_le_bytes());
        h.extend_from_slice(&[0x10, 0x00, 8, 0]);
        h.extend_from_slice(&[0x81, 0, 0x08, 25, 0x80, 0, 40, 30]);
        let t = trame(&h).unwrap();
        assert_eq!((t.genre, t.voie, t.numero, t.longueur, t.entete), (IMAGE_CLE, 1, 7, 100, 32));
        assert_eq!((t.code, t.cadence, t.largeur, t.hauteur, t.millisecondes), (Some(8), 25, 320, 240, 16));
        assert_eq!(codec(8), Codec::H264);
        assert_eq!(codec(0xC), Codec::Hevc);
        // Longueur plus courte que l'en-tête : refusée.
        h[12] = 20;
        assert!(trame(&h).is_none());
    }
}

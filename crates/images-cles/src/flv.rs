//! Index d'un fichier FLV (Flash Video : Adobe FLV 10.1, et « Enhanced
//! RTMP » v1 pour HEVC, AV1 et VP9) : balises vidéo, images clés avec leur
//! position, leur longueur et leur instant. Rien n'est décodé ici.
//!
//! Un FLV n'a pas d'index fiable : la table `keyframes` de `onMetaData`,
//! ajoutée par certains outils, peut manquer ou être fausse. Les balises sont
//! donc parcourues une à une, en-têtes seulement (16 octets lus par balise).
//! Une balise illisible (fichier coupé, octets abîmés) fait chercher la
//! suivante plus loin, sur `MAX_RECHERCHE` octets au plus. Au-delà de
//! `MAX_BALISES` balises estimées, `FENETRES` fenêtres réparties sur le
//! fichier sont parcourues (`Piste::echantillonne`).
//!
//! L'image clé est la charge utile de sa balise, après l'en-tête vidéo : pour
//! H.264 et HEVC, les unités NAL à longueurs de 4 octets, comme en MP4, avec
//! la configuration `avcC` ou `hvcC` de la dernière balise « en-tête de
//! séquence ». Une configuration qui change en cours de fichier (changement
//! de définition d'une diffusion) fait une nouvelle description.

use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Balises parcourues au plus (en-têtes seulement) ; au-delà, des fenêtres.
pub const MAX_BALISES: u64 = 8_000_000;
/// Fenêtres réparties sur le fichier, au-delà de `MAX_BALISES` balises.
pub const FENETRES: u64 = 96;
/// Octets examinés au plus pour retrouver une balise après une balise
/// illisible, et en tout dans un fichier.
const MAX_RECHERCHE: u64 = 4 << 20;
const MAX_RECHERCHE_TOTALE: u64 = 64 << 20;
/// Taille maximale d'une balise de métadonnées lue en mémoire.
const MAX_META: u32 = 1 << 20;
/// Taille maximale d'une configuration (`avcC`, `hvcC`, VOL).
const MAX_CONFIG: u32 = 1 << 16;
/// Descriptions distinctes gardées au plus (changements de configuration).
const MAX_DESCRIPTIONS: usize = 64;

const BALISE_SON: u8 = 8;
const BALISE_VIDEO: u8 = 9;
const BALISE_META: u8 = 18;

fn be24(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 3).map_or(0, |b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
}

fn be32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Le fichier commence-t-il comme un FLV ?
pub fn reconnaitre(src: &dyn Lecture) -> bool {
    let Ok(t) = lire_au_plus(src, 0, 9) else { return false };
    t.len() == 9 && &t[..3] == b"FLV" && t[3] == 1 && be32(&t, 5) >= 9
}

/// Codec d'une balise vidéo : code classique (4 bits) ou code à quatre
/// lettres des FLV étendus.
fn codec(code: u32, etendu: bool) -> (Codec, String) {
    if etendu {
        let f = code.to_be_bytes();
        let nom = crate::quatre(&f);
        return match &f {
            b"hvc1" => (Codec::Hevc, nom),
            b"av01" => (Codec::Av1, nom),
            b"vp09" => (Codec::Vp9, nom),
            b"avc1" => (Codec::H264, nom),
            _ => (Codec::NonCouvert("inconnu"), nom),
        };
    }
    let c = match code {
        2 => Codec::Sorenson,
        3 => Codec::NonCouvert("Screen Video"),
        4 => Codec::Vp6f,
        5 => Codec::Vp6a,
        6 => Codec::NonCouvert("Screen Video 2"),
        7 => Codec::H264,
        8 => Codec::H263,
        9 => Codec::Mpeg4,
        // Extension répandue en Chine (code 12) : HEVC empaqueté comme H.264.
        12 => Codec::Hevc,
        _ => Codec::NonCouvert("inconnu"),
    };
    (c, format!("FLV {code}"))
}

/// Ce que dit l'en-tête vidéo d'une balise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contenu {
    /// Configuration du décodeur, à `debut` octets du début des données.
    Configuration { debut: u32 },
    /// Une image : clé ou non, ses données à `debut` octets, décalage de
    /// présentation (ms).
    Image { cle: bool, debut: u32, decalage: i32 },
    /// Fin de séquence, métadonnées, commande : rien à prendre.
    Autre,
}

/// Lit l'en-tête vidéo (les premiers octets des données d'une balise).
fn contenu(t: &[u8], taille: u32) -> Option<(u32, bool, Contenu)> {
    let b = *t.first()?;
    let etendu = b & 0x80 != 0;
    if etendu {
        let genre = (b >> 4) & 7;
        let paquet = b & 0x0F;
        let code = be32(t, 1);
        if taille < 5 {
            return None;
        }
        let c = match paquet {
            _ if genre == 5 => Contenu::Autre,
            0 => Contenu::Configuration { debut: 5 },
            // HEVC : décalage de présentation sur 3 octets ; AV1, VP9 : sans.
            1 if &code.to_be_bytes() == b"hvc1" => Contenu::Image { cle: genre == 1, debut: 8, decalage: signe24(be24(t, 5)) },
            1 | 3 => Contenu::Image { cle: genre == 1, debut: 5, decalage: 0 },
            _ => Contenu::Autre,
        };
        return Some((code, true, c));
    }
    let genre = b >> 4;
    let code = (b & 0x0F) as u32;
    if genre == 5 {
        return Some((code, false, Contenu::Autre));
    }
    let cle = genre == 1 || genre == 4;
    let c = match code {
        // H.264, MPEG-4 Part 2 (non normalisé), HEVC (code 12) : type de
        // paquet, décalage de présentation, puis les données.
        7 | 9 | 12 => {
            if taille < 5 {
                return None;
            }
            match t.get(1)? {
                0 => Contenu::Configuration { debut: 5 },
                1 => Contenu::Image { cle, debut: 5, decalage: signe24(be24(t, 2)) },
                _ => Contenu::Autre,
            }
        }
        // VP6, VP6 avec opacité : un octet d'ajustement des dimensions (la
        // configuration ; ffmpeg ne garde que celui qu'il voit d'abord).
        4 | 5 => Contenu::Image { cle, debut: 2, decalage: 0 },
        _ => Contenu::Image { cle, debut: 1, decalage: 0 },
    };
    Some((code, false, c))
}

fn signe24(v: u32) -> i32 {
    ((v << 8) as i32) >> 8
}

/// En-tête d'une balise : (type, taille des données, horodatage en ms).
fn entete(h: &[u8]) -> Option<(u8, u32, u32)> {
    if h.len() < 11 {
        return None;
    }
    // Deux bits réservés à 0 ; le bit « filtre » (chiffrement) est accepté ici.
    if h[0] & 0xC0 != 0 {
        return None;
    }
    let genre = h[0] & 0x1F;
    if !matches!(genre, BALISE_SON | BALISE_VIDEO | BALISE_META) {
        return None;
    }
    // Identifiant de flux : toujours 0.
    if h[8..11] != [0, 0, 0] {
        return None;
    }
    let horodatage = be24(h, 4) | (h[7] as u32) << 24;
    Some((genre, be24(h, 1), horodatage))
}

/// Une balise vidéo vue au parcours.
#[derive(Clone, Copy)]
struct Vue {
    /// Rang de la balise vidéo (à partir de 1 ; 0 si échantillonné).
    numero: u32,
    position: u64,
    longueur: u32,
    instant: i64,
    description: u32,
    suite: Option<(u64, u32)>,
}

struct Parcours<'a> {
    src: &'a dyn Lecture,
    taille: u64,
    balises: u64,
    images: u32,
    descriptions: Vec<Description>,
    /// Configurations déjà vues (contenu), dans l'ordre des descriptions.
    configs: Vec<Vec<u8>>,
    courante: u32,
    /// Codec de la piste vidéo (premier vu) : les balises d'un autre codec sont ignorées.
    code: Option<(u32, bool)>,
    cles: Recueil<Vue>,
    /// Position de l'image clé qui attend l'image suivante (seconde trame).
    attente: Option<u64>,
    hors_fichier: u32,
    premier: Option<u32>,
    dernier: u32,
    chiffrees: u32,
    /// Octets qui restent à examiner pour retrouver des balises.
    recherche: std::cell::Cell<u64>,
}

impl Parcours<'_> {
    /// Parcourt les balises de `pos` à `fin` (au plus `max` balises) ; rend
    /// la position où le parcours s'arrête. `pos` est le début d'une balise.
    fn parcourir(&mut self, mut pos: u64, fin: u64, max: u64, numeroter: bool) -> Result<u64, Erreur> {
        let mut vues = 0u64;
        while pos.saturating_add(11) <= fin && vues < max {
            let h = lire_au_plus(self.src, pos, 16)?;
            let Some((genre, n, horodatage)) = entete(&h) else {
                match self.retrouver(pos + 1, fin)? {
                    Some(p) => {
                        pos = p;
                        continue;
                    }
                    None => return Ok(fin),
                }
            };
            let fin_balise = pos + 11 + n as u64;
            if fin_balise > self.taille {
                // Dernière balise coupée.
                if genre == BALISE_VIDEO {
                    self.hors_fichier = self.hors_fichier.saturating_add(1);
                }
                break;
            }
            vues += 1;
            self.balises += 1;
            if genre == BALISE_VIDEO && n > 0 {
                if h[0] & 0x20 != 0 {
                    self.chiffrees = self.chiffrees.saturating_add(1);
                } else {
                    self.video(&h[11..], pos, n, horodatage, numeroter)?;
                }
            }
            // Taille de la balise précédente, puis la balise suivante.
            pos = fin_balise + 4;
        }
        Ok(pos)
    }

    fn video(&mut self, t: &[u8], pos: u64, n: u32, horodatage: u32, numeroter: bool) -> Result<(), Erreur> {
        let Some((code, etendu, c)) = contenu(t, n) else { return Ok(()) };
        if *self.code.get_or_insert((code, etendu)) != (code, etendu) {
            return Ok(()); // balise d'un autre codec : pas la piste retenue
        }
        let donnees = pos + 11;
        match c {
            Contenu::Configuration { debut } => {
                if n <= debut || n - debut > MAX_CONFIG {
                    return Ok(());
                }
                let config = lire_au_plus(self.src, donnees + debut as u64, (n - debut) as usize)?;
                match self.configs.iter().position(|c| *c == config) {
                    Some(k) => self.courante = k as u32 + 1,
                    None if self.configs.len() < MAX_DESCRIPTIONS => {
                        let (codec, format) = codec(code, etendu);
                        let mut d = Description::nouvelle(codec, format);
                        d.config = config.clone();
                        // Première configuration : elle remplace la description sans configuration.
                        if self.configs.is_empty() && self.descriptions.len() == 1 && self.descriptions[0].config.is_empty() && self.cles.retenues.is_empty() {
                            self.descriptions[0] = d;
                        } else {
                            self.descriptions.push(d);
                        }
                        self.configs.push(config);
                        self.courante = self.descriptions.len() as u32;
                    }
                    None => {}
                }
            }
            Contenu::Image { cle, debut, decalage } => {
                self.images = self.images.saturating_add(1);
                // Image qui suit une image clé : elle porte la seconde trame
                // si l'image clé n'en est qu'une (H.264 en trames séparées).
                if let Some(attendue) = self.attente.take() {
                    if let Some(v) = self.cles.retenues.last_mut().filter(|v| v.position == attendue) {
                        if n > debut {
                            v.suite = Some((donnees + debut as u64, n - debut));
                        }
                    }
                }
                self.premier.get_or_insert(horodatage);
                self.dernier = self.dernier.max(horodatage);
                if !cle || n <= debut {
                    return Ok(());
                }
                if self.descriptions.is_empty() {
                    let (codec, format) = codec(code, etendu);
                    let mut d = Description::nouvelle(codec, format);
                    if matches!(codec, Codec::Vp6f | Codec::Vp6a) {
                        d.config = t.get(1).map(|&b| vec![b]).unwrap_or_default();
                    }
                    self.descriptions.push(d);
                    self.courante = 1;
                }
                let position = donnees + debut as u64;
                self.cles.ajouter(Vue {
                    numero: if numeroter { self.images } else { 0 },
                    position,
                    longueur: n - debut,
                    instant: horodatage as i64 + decalage as i64,
                    description: self.courante.max(1),
                    suite: None,
                });
                self.attente = Some(position);
            }
            Contenu::Autre => {}
        }
        Ok(())
    }

    /// Première balise plausible à partir de `pos` : en-tête valide, taille
    /// de balise répétée juste après elle, et la suivante valide aussi. Les
    /// candidates sont vérifiées dans le bloc lu, sans autre lecture quand
    /// elles y tiennent.
    fn retrouver(&self, mut pos: u64, fin: u64) -> Result<Option<u64>, Erreur> {
        let limite = pos.saturating_add(MAX_RECHERCHE.min(self.recherche.get())).min(fin);
        while pos < limite {
            let bloc = lire_au_plus(self.src, pos, 64 << 10)?;
            if bloc.len() < 11 {
                return Ok(None);
            }
            let utile = bloc.len() - 10;
            self.recherche.set(self.recherche.get().saturating_sub(utile as u64));
            for i in 0..utile {
                if !matches!(bloc[i], BALISE_SON | BALISE_VIDEO | BALISE_META) || bloc[i + 8..i + 11] != [0, 0, 0] {
                    continue;
                }
                let p = pos + i as u64;
                if self.plausible(&bloc, i, p)? {
                    return Ok(Some(p));
                }
            }
            pos += utile as u64;
        }
        Ok(None)
    }

    /// La balise qui commence à `p` (à `i` dans `bloc`) est-elle plausible ?
    fn plausible(&self, bloc: &[u8], i: usize, p: u64) -> Result<bool, Erreur> {
        let morceau = |q: u64, n: usize| -> Result<Vec<u8>, Erreur> {
            let k = (q - p) as usize + i;
            match bloc.get(k..k + n) {
                Some(b) => Ok(b.to_vec()),
                None => lire_au_plus(self.src, q, n),
            }
        };
        let Some((_, n, _)) = entete(&morceau(p, 11)?) else { return Ok(false) };
        let apres = p + 11 + n as u64;
        if apres + 4 > self.taille {
            return Ok(apres <= self.taille);
        }
        if be32(&morceau(apres, 4)?, 0) != n + 11 {
            return Ok(false);
        }
        if apres + 4 + 11 > self.taille {
            return Ok(true);
        }
        Ok(entete(&morceau(apres + 4, 11)?).is_some())
    }
}

/// Dimensions et durée annoncées par `onMetaData` (AMF0), si on les trouve.
fn metadonnees(d: &[u8]) -> (Option<f64>, Option<f64>, Option<f64>) {
    // Recherche des noms de propriétés suivis d'un nombre (type 0) : plus
    // robuste qu'un analyseur AMF complet sur des métadonnées mal formées.
    let nombre = |nom: &[u8]| -> Option<f64> {
        let mut motif = (nom.len() as u16).to_be_bytes().to_vec();
        motif.extend_from_slice(nom);
        motif.push(0);
        let i = d.windows(motif.len()).position(|w| w == motif.as_slice())? + motif.len();
        let b = d.get(i..i + 8)?;
        let v = f64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        v.is_finite().then_some(v)
    };
    (nombre(b"width"), nombre(b"height"), nombre(b"duration"))
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    lire_borne(src, MAX_BALISES)
}

#[doc(hidden)]
pub fn lire_borne(src: &dyn Lecture, max_balises: u64) -> Result<Index, Erreur> {
    if !reconnaitre(src) {
        return Err(Erreur::ConteneurInconnu);
    }
    let taille = src.taille();
    let tete = lire_au_plus(src, 0, 9)?;
    let debut = be32(&tete, 5) as u64 + 4;
    let mut p = Parcours {
        src,
        taille,
        balises: 0,
        images: 0,
        descriptions: Vec::new(),
        configs: Vec::new(),
        courante: 0,
        code: None,
        cles: Recueil::default(),
        attente: None,
        hors_fichier: 0,
        premier: None,
        dernier: 0,
        chiffrees: 0,
        recherche: std::cell::Cell::new(MAX_RECHERCHE_TOTALE),
    };
    // Métadonnées : première balise de script, au début du fichier.
    let (mut largeur, mut hauteur, mut duree) = (None, None, None);
    if let Some((BALISE_META, n, _)) = entete(&lire_au_plus(src, debut, 11)?) {
        if n <= MAX_META {
            let m = lire_au_plus(src, debut + 11, n as usize)?;
            (largeur, hauteur, duree) = metadonnees(&m);
        }
    }
    // Premières balises : de quoi estimer leur nombre total.
    let essai = 4096u64.min(max_balises);
    let suite = p.parcourir(debut, taille, essai, true)?;
    let mut echantillonne = false;
    if p.balises >= essai && suite < taille {
        let estimees = taille / (suite.saturating_sub(debut) / p.balises).max(1);
        if estimees > max_balises {
            // Fenêtres réparties sur le reste du fichier, chacune ouverte
            // sur la première balise plausible.
            echantillonne = true;
            let pas = taille / FENETRES;
            let par_fenetre = (max_balises / FENETRES).max(16);
            for k in 1..FENETRES {
                if let Some(q) = p.retrouver((k * pas).max(suite), taille)? {
                    p.parcourir(q, taille, par_fenetre, false)?;
                }
            }
        } else {
            p.parcourir(suite, taille, max_balises - essai, true)?;
        }
    }
    if p.descriptions.is_empty() {
        if p.chiffrees > 0 {
            return Err(Erreur::CodecNonCouvert("FLV chiffré (balises filtrées)".into()));
        }
        return Err(Erreur::SansPisteVideo);
    }
    let mut piste = Piste::nouvelle(Conteneur::Flv, 9, 1000);
    for d in &mut p.descriptions {
        if let (Some(l), Some(h)) = (largeur, hauteur) {
            if l >= 1.0 && h >= 1.0 && l <= u16::MAX as f64 && h <= u16::MAX as f64 {
                d.largeur = l as u16;
                d.hauteur = h as u16;
            }
        }
    }
    piste.descriptions = p.descriptions;
    piste.echantillons = if echantillonne { 0 } else { p.images };
    piste.echantillonne = echantillonne;
    piste.temps = Temps::Horodatages;
    let premier = p.premier.unwrap_or(0) as i64;
    piste.pas = p.cles.pas;
    let mut cles: Vec<Cle> = p
        .cles
        .retenues
        .iter()
        .map(|v| Cle { numero: v.numero, position: v.position, longueur: v.longueur, instant: v.instant - premier, description: v.description, suite: v.suite, coupe: None })
        .collect();
    let decalage = recoudre(&mut cles, 1000);
    piste.cles = cles;
    piste.hors_fichier = p.hors_fichier;
    // Durée de la vidéo : de la première à la dernière image, plus une
    // période ; échantillonné, celle des métadonnées (qui comptent le son).
    let etendue = (p.dernier as i64 - premier + decalage).max(0) as u64;
    let d = duree.filter(|d| *d > 0.0 && *d < 1e9).map(|d| (d * 1000.0) as u64);
    piste.duree = match (echantillonne, p.images) {
        (false, n) if n >= 2 => etendue + etendue / (n as u64 - 1),
        _ => d.unwrap_or(etendue),
    };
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
    fn en_tetes() {
        // Balise vidéo de 5 octets à 40 ms.
        assert_eq!(entete(&[9, 0, 0, 5, 0, 0, 40, 0, 0, 0, 0]), Some((9, 5, 40)));
        // Identifiant de flux non nul, type inconnu, bits réservés : refusés.
        assert_eq!(entete(&[9, 0, 0, 5, 0, 0, 40, 0, 0, 0, 1]), None);
        assert_eq!(entete(&[7, 0, 0, 5, 0, 0, 40, 0, 0, 0, 0]), None);
        assert_eq!(entete(&[0x49, 0, 0, 5, 0, 0, 40, 0, 0, 0, 0]), None);
        // Horodatage étendu (octet de poids fort après les trois autres).
        assert_eq!(entete(&[9, 0, 0, 5, 0, 0, 1, 2, 0, 0, 0]).unwrap().2, (2 << 24) | 1);
        // H.264 : configuration, image clé avec décalage négatif.
        assert_eq!(contenu(&[0x17, 0, 0, 0, 0], 40).unwrap().2, Contenu::Configuration { debut: 5 });
        assert_eq!(contenu(&[0x17, 1, 0xFF, 0xFF, 0xD8], 40).unwrap().2, Contenu::Image { cle: true, debut: 5, decalage: -40 });
        assert_eq!(contenu(&[0x27, 1, 0, 0, 0], 40).unwrap().2, Contenu::Image { cle: false, debut: 5, decalage: 0 });
        // FLV étendu : HEVC (décalage), AV1 (sans).
        assert_eq!(contenu(b"\x91hvc1\x00\x00\x28", 40).unwrap().2, Contenu::Image { cle: true, debut: 8, decalage: 40 });
        assert_eq!(contenu(b"\x93hvc1", 40).unwrap().2, Contenu::Image { cle: true, debut: 5, decalage: 0 });
        assert_eq!(contenu(b"\x91av01", 40).unwrap().2, Contenu::Image { cle: true, debut: 5, decalage: 0 });
        // Sorenson Spark : les données suivent l'octet d'en-tête.
        assert_eq!(contenu(&[0x12, 0], 40).unwrap().2, Contenu::Image { cle: true, debut: 1, decalage: 0 });
        assert_eq!(codec(2, false).0, Codec::Sorenson);
        assert_eq!(codec(u32::from_be_bytes(*b"hvc1"), true).0, Codec::Hevc);
    }
}

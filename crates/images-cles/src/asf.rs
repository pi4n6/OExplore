//! Index d'un fichier ASF (Windows Media : `.wmv`, `.asf`) : flux vidéo,
//! images (« objets média ») et images clés, avec leur place dans le
//! fichier et leur instant. Rien n'est décodé ici.
//!
//! Un fichier ASF est fait de paquets de taille fixe (`File Properties`).
//! Chaque paquet porte une ou plusieurs charges utiles : un morceau d'un
//! objet média d'un flux (numéro de l'objet, décalage dans l'objet, taille
//! de l'objet, instant de présentation, drapeau « image clé »). Une image
//! s'étend donc sur un ou plusieurs paquets, entremêlés à ceux du son :
//! comme en MPEG-TS, la plage d'une image clé couvre les paquets de son
//! premier à son dernier morceau, et `extraire` y recolle ses morceaux.
//!
//! Les paquets sont tous lus jusqu'à `MAX_PARCOURS` octets de données. Au-delà,
//! l'index simple (`Simple Index Object`), s'il existe, désigne les paquets
//! des images clés ; sinon `FENETRES` fenêtres de paquets réparties sur le
//! fichier sont lues (`Piste::echantillonne`).

use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Extraction, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

pub use crate::ts::{FENETRES, MAX_PARCOURS};

const ENTETE: [u8; 16] = [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];
const DONNEES: [u8; 16] = [0x36, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];
const PROPRIETES_FICHIER: [u8; 16] = [0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11, 0x8E, 0xE4, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65];
const PROPRIETES_FLUX: [u8; 16] = [0x91, 0x07, 0xDC, 0xB7, 0xB7, 0xA9, 0xCF, 0x11, 0x8E, 0xE6, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65];
const EXTENSION_ENTETE: [u8; 16] = [0xB5, 0x03, 0xBF, 0x5F, 0x2E, 0xA9, 0xCF, 0x11, 0x8E, 0xE3, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65];
const PROPRIETES_FLUX_ETENDUES: [u8; 16] = [0xCB, 0xA5, 0xE6, 0x14, 0x72, 0xC6, 0x32, 0x43, 0x83, 0x99, 0xA9, 0x69, 0x52, 0x06, 0x5B, 0x5A];
const VIDEO: [u8; 16] = [0xC0, 0xEF, 0x19, 0xBC, 0x4D, 0x5B, 0xCF, 0x11, 0xA8, 0xFD, 0x00, 0x80, 0x5F, 0x5C, 0x44, 0x2B];
const INDEX_SIMPLE: [u8; 16] = [0x90, 0x08, 0x00, 0x33, 0xB1, 0xE5, 0xCF, 0x11, 0x89, 0xF4, 0x00, 0xA0, 0xC9, 0x03, 0x49, 0xCB];
const CHIFFREMENT: [u8; 16] = [0xFB, 0xB3, 0x11, 0x22, 0x23, 0xBD, 0xD2, 0x11, 0xB4, 0xB7, 0x00, 0xA0, 0xC9, 0x55, 0xFC, 0x6E];
const CHIFFREMENT_ETENDU: [u8; 16] = [0x14, 0xE6, 0x8A, 0x29, 0x22, 0x26, 0x17, 0x4C, 0xB9, 0x35, 0xDA, 0xE0, 0x7E, 0xE9, 0x28, 0x9C];

/// Taille maximale de l'en-tête ASF lu en mémoire.
const MAX_ENTETE: u64 = 16 << 20;
/// Taille maximale de l'index simple lu en mémoire.
const MAX_INDEX: u64 = 64 << 20;
/// Taille d'un paquet : bornes raisonnables (les encodeurs emploient 1 à 64 Kio).
const MIN_PAQUET: u32 = 32;
const MAX_PAQUET: u32 = 1 << 20;
/// Objets en cours d'assemblage suivis au plus (morceaux dans le désordre).
const MAX_EN_COURS: usize = 64;

fn le16(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32)
}

fn le32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le64(d: &[u8], at: usize) -> u64 {
    le32(d, at) as u64 | (le32(d, at + 4) as u64) << 32
}

/// Le fichier commence-t-il par l'en-tête ASF ?
pub fn reconnaitre(src: &dyn Lecture) -> bool {
    lire_au_plus(src, 0, 16).is_ok_and(|t| t == ENTETE)
}

/// Objets successifs d'un contenu : (GUID, contenu sans l'en-tête de 24 octets).
fn objets(mut d: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    std::iter::from_fn(move || {
        if d.len() < 24 {
            return None;
        }
        let n = le64(d, 16);
        if n < 24 || n > d.len() as u64 {
            return None;
        }
        let (o, reste) = d.split_at(n as usize);
        d = reste;
        Some((&o[..16], &o[24..]))
    })
}

/// Ce que l'en-tête dit du fichier et de son flux vidéo.
struct Entete {
    taille_paquet: u32,
    preroll: u64,
    /// Durée de lecture, en centaines de nanosecondes (0 : inconnue).
    duree: u64,
    flux: u8,
    description: Description,
    chiffre: bool,
}

/// Propriétés d'un flux vidéo : (numéro, description, chiffré).
fn flux_video(o: &[u8]) -> Option<(u8, Description, bool)> {
    if o.get(..16)? != VIDEO {
        return None;
    }
    let specifique = le32(o, 40) as usize;
    let drapeaux = le16(o, 48);
    let numero = (drapeaux & 0x7F) as u8;
    let t = o.get(54..54 + specifique)?;
    // Largeur, hauteur, drapeaux, taille du format, puis BITMAPINFOHEADER.
    let format = t.get(11..)?;
    let mut fourcc = [0u8; 4];
    fourcc.copy_from_slice(format.get(16..20)?);
    let codec = crate::avi::codec_fourcc(&fourcc);
    let mut d = Description::nouvelle(codec, crate::quatre(&fourcc));
    d.largeur = (le32(t, 0)).min(u16::MAX as u32) as u16;
    d.hauteur = (le32(t, 4)).min(u16::MAX as u32) as u16;
    // Données du codec après les 40 octets de BITMAPINFOHEADER (biSize les
    // compte souvent avec elles : ffmpeg l'ignore, de même ici).
    if format.len() > 40 {
        d.config = format[40..].to_vec();
    }
    Some((numero, d, drapeaux & 0x8000 != 0))
}

fn lire_entete(e: &[u8]) -> Result<Entete, Erreur> {
    // Nombre d'objets (4), deux réservés (2), puis les objets.
    let corps = e.get(6..).ok_or(Erreur::Incoherent("en-tête ASF tronqué"))?;
    let (mut taille_paquet, mut preroll, mut duree) = (0u32, 0u64, 0u64);
    let mut video: Option<(u8, Description, bool)> = None;
    let mut chiffre = false;
    let retenir = |o: &[u8], video: &mut Option<(u8, Description, bool)>| {
        if video.is_none() {
            *video = flux_video(o);
        }
    };
    for (guid, o) in objets(corps) {
        match guid {
            g if g == PROPRIETES_FICHIER => {
                // ID (16), taille, date, paquets (8 chacun), durée de lecture,
                // durée d'envoi, preroll, drapeaux (4), taille min., max.
                duree = le64(o, 40);
                preroll = le64(o, 56);
                let (min, max) = (le32(o, 68), le32(o, 72));
                if min == max {
                    taille_paquet = min;
                }
            }
            g if g == PROPRIETES_FLUX => retenir(o, &mut video),
            g if g == EXTENSION_ENTETE => {
                // Réservé (16 + 2), taille des données (4), puis des objets.
                for (g2, o2) in objets(o.get(22..).unwrap_or(&[])) {
                    if g2 == PROPRIETES_FLUX_ETENDUES {
                        // Propriétés de flux qui peuvent finir par celles d'un flux caché.
                        let noms = le16(o2, 60) as usize;
                        let extensions = le16(o2, 62) as usize;
                        let mut at = 64;
                        for _ in 0..noms {
                            at += 4 + le16(o2, at + 2) as usize;
                        }
                        for _ in 0..extensions {
                            at += 22 + le32(o2, at + 18) as usize;
                        }
                        if let Some(reste) = o2.get(at..) {
                            for (g3, o3) in objets(reste) {
                                if g3 == PROPRIETES_FLUX {
                                    retenir(o3, &mut video);
                                }
                            }
                        }
                    }
                }
            }
            g if g == CHIFFREMENT || g == CHIFFREMENT_ETENDU => chiffre = true,
            _ => {}
        }
    }
    let (flux, description, flux_chiffre) = video.ok_or(Erreur::SansPisteVideo)?;
    if !(MIN_PAQUET..=MAX_PAQUET).contains(&taille_paquet) {
        return Err(Erreur::Incoherent("ASF : taille de paquet absente ou impossible"));
    }
    Ok(Entete { taille_paquet, preroll, duree, flux, description, chiffre: chiffre || flux_chiffre })
}

/// Un morceau d'objet média dans un paquet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Morceau {
    pub flux: u8,
    pub cle: bool,
    pub objet: u32,
    pub decalage: u32,
    /// Taille de l'objet entier (0 : inconnue).
    pub taille_objet: u32,
    /// Instant de présentation (ms).
    pub instant: u32,
    /// Données du morceau dans le paquet : (début, longueur).
    pub donnees: (usize, usize),
}

/// Champ de 0, 1, 2 ou 4 octets selon `genre` (2 bits).
fn champ(p: &[u8], at: &mut usize, genre: u8, defaut: u32) -> Option<u32> {
    let (n, v) = match genre & 3 {
        0 => return Some(defaut),
        1 => (1, *p.get(*at)? as u32),
        2 => (2, le16(p, *at)),
        _ => (4, le32(p, *at)),
    };
    if *at + n > p.len() {
        return None;
    }
    *at += n;
    Some(v)
}

/// Morceaux d'un paquet ; `None` si le paquet est illisible. Les objets
/// compressés (plusieurs petits objets dans une charge utile) sont rendus un
/// par un.
pub(crate) fn morceaux(p: &[u8]) -> Option<Vec<Morceau>> {
    let mut at = 0usize;
    let mut drapeaux = *p.first()?;
    if drapeaux & 0x80 != 0 {
        // Correction d'erreurs : 0x82 puis deux octets.
        let n = (drapeaux & 0x0F) as usize;
        if drapeaux & 0x60 != 0 {
            return None;
        }
        at = 1 + n;
        drapeaux = *p.get(at)?;
    }
    let proprietes = *p.get(at + 1)?;
    at += 2;
    let longueur = champ(p, &mut at, drapeaux >> 5, p.len() as u32)? as usize;
    champ(p, &mut at, drapeaux >> 1, 0)?; // séquence
    let bourrage = champ(p, &mut at, drapeaux >> 3, 0)? as usize;
    let instant_paquet = le32(p, at);
    at += 6; // instant d'envoi, durée
    let fin = longueur.min(p.len()).checked_sub(bourrage)?;
    let (n, genre_taille) = if drapeaux & 1 != 0 {
        let b = *p.get(at)?;
        at += 1;
        ((b & 0x3F) as usize, b >> 6)
    } else {
        (1, 0)
    };
    let mut out = Vec::new();
    for _ in 0..n {
        let s = *p.get(at)?;
        at += 1;
        let objet = champ(p, &mut at, proprietes >> 4, 0)?;
        let decalage = champ(p, &mut at, proprietes >> 2, 0)?;
        let replique = champ(p, &mut at, proprietes, 0)? as usize;
        let (mut taille_objet, mut instant) = (0u32, instant_paquet);
        let mut delta = None;
        if replique >= 8 {
            taille_objet = le32(p, at);
            instant = le32(p, at + 4);
        } else if replique == 1 {
            delta = Some(*p.get(at)? as u32);
        } else if replique != 0 {
            return None;
        }
        at = at.checked_add(replique)?;
        let taille = if drapeaux & 1 != 0 { champ(p, &mut at, genre_taille, 0)? as usize } else { fin.checked_sub(at)? };
        let fin_morceau = at.checked_add(taille)?;
        if fin_morceau > fin {
            return None;
        }
        match delta {
            None => out.push(Morceau { flux: s & 0x7F, cle: s & 0x80 != 0, objet, decalage, taille_objet, instant, donnees: (at, taille) }),
            Some(delta) => {
                // Charge compressée : le décalage est l'instant du premier objet ;
                // chaque objet est précédé de sa taille (un octet).
                let (mut q, mut k) = (at, 0u32);
                while q < fin_morceau {
                    let t = p[q] as usize;
                    q += 1;
                    if q + t > fin_morceau {
                        return None;
                    }
                    out.push(Morceau { flux: s & 0x7F, cle: s & 0x80 != 0, objet: objet.wrapping_add(k), decalage: 0, taille_objet: t as u32, instant: decalage.wrapping_add(k.wrapping_mul(delta)), donnees: (q, t) });
                    q += t;
                    k += 1;
                }
            }
        }
        at = fin_morceau;
    }
    Some(out)
}

/// Octets de l'image clé du flux `flux` dans une plage de paquets entiers :
/// le premier objet clé qui y commence, ses morceaux recollés à leur place.
pub fn extraire(brut: &[u8], flux: u8, taille_paquet: u32) -> Result<Vec<u8>, Erreur> {
    let tp = taille_paquet as usize;
    if tp == 0 {
        return Err(Erreur::Incoherent("ASF : taille de paquet nulle"));
    }
    let mut cible: Option<(u32, Vec<u8>, Vec<bool>)> = None;
    let mut recus = 0usize;
    for p in brut.chunks(tp) {
        let Some(m) = morceaux(p) else { continue };
        for m in m.into_iter().filter(|m| m.flux == flux) {
            match &mut cible {
                None if m.cle && m.decalage == 0 => {
                    let n = m.taille_objet.max(m.donnees.1 as u32) as usize;
                    if n > crate::MAX_ECHANTILLON as usize {
                        return Err(Erreur::TropGrand("image clé"));
                    }
                    cible = Some((m.objet, vec![0; n], vec![false; n]));
                }
                _ => {}
            }
            if let Some((objet, octets, vus)) = &mut cible {
                if m.objet != *objet {
                    continue;
                }
                let (d, n) = m.donnees;
                let debut = m.decalage as usize;
                let fin = (debut + n).min(octets.len());
                if debut >= fin {
                    continue;
                }
                octets[debut..fin].copy_from_slice(&p[d..d + (fin - debut)]);
                for v in &mut vus[debut..fin] {
                    if !*v {
                        *v = true;
                        recus += 1;
                    }
                }
                if recus == octets.len() {
                    return Ok(std::mem::take(octets));
                }
            }
        }
    }
    Err(Erreur::Incoherent("ASF : image clé incomplète dans sa plage"))
}

/// Une image clé repérée : premier et dernier paquet, instant.
#[derive(Clone, Copy)]
struct Vue {
    numero: u32,
    premier: u64,
    dernier: u64,
    instant: i64,
}

/// Objet en cours d'assemblage.
struct EnCours {
    objet: u32,
    premier: u64,
    cle: bool,
    instant: u32,
    taille: u32,
    recus: u32,
}

struct Parcours<'a> {
    src: &'a dyn Lecture,
    debut: u64,
    taille_paquet: u32,
    paquets: u64,
    flux: u8,
    images: u32,
    en_cours: Vec<EnCours>,
    cles: Recueil<Vue>,
    hors_fichier: u32,
    premier: Option<u32>,
    dernier: u32,
}

impl Parcours<'_> {
    /// Lit les paquets `de .. a` ; les objets commencés avant `a` sont
    /// suivis au-delà, sur `prolonger` paquets au plus.
    fn parcourir(&mut self, de: u64, a: u64, prolonger: u64, numeroter: bool) -> Result<(), Erreur> {
        let tp = self.taille_paquet as u64;
        let fin = (a + prolonger).min(self.paquets);
        let mut k = de;
        // Lecture par blocs de paquets.
        let par_bloc = ((1u64 << 20) / tp).max(1);
        while k < fin {
            let n = par_bloc.min(fin - k);
            let bloc = lire_au_plus(self.src, self.debut + k * tp, (n * tp) as usize)?;
            for (i, p) in bloc.chunks(tp as usize).enumerate() {
                let numero = k + i as u64;
                if numero >= a && self.en_cours.is_empty() {
                    return Ok(());
                }
                let Some(morceaux) = morceaux(p) else { continue };
                let flux = self.flux;
                for m in morceaux.into_iter().filter(|m| m.flux == flux) {
                    self.morceau(&m, numero, numero < a, numeroter);
                }
            }
            if (bloc.len() as u64) < n * tp {
                // Fichier coupé : les objets commencés n'ont pas de fin.
                self.hors_fichier = self.hors_fichier.saturating_add(self.en_cours.iter().filter(|e| e.cle).count() as u32);
                self.en_cours.clear();
                return Ok(());
            }
            k += n;
        }
        self.en_cours.clear();
        Ok(())
    }

    fn morceau(&mut self, m: &Morceau, paquet: u64, nouveaux: bool, numeroter: bool) {
        if m.decalage == 0 && nouveaux {
            self.images = self.images.saturating_add(1);
            self.premier.get_or_insert(m.instant);
            self.dernier = self.dernier.max(m.instant);
            if self.en_cours.len() >= MAX_EN_COURS {
                self.en_cours.remove(0);
            }
            self.en_cours.retain(|e| e.objet != m.objet);
            self.en_cours.push(EnCours { objet: m.objet, premier: paquet, cle: m.cle, instant: m.instant, taille: m.taille_objet.max(m.donnees.1 as u32), recus: 0 });
        }
        let Some(i) = self.en_cours.iter().position(|e| e.objet == m.objet) else { return };
        let e = &mut self.en_cours[i];
        e.recus = e.recus.saturating_add(m.donnees.1 as u32);
        if e.recus >= e.taille {
            let e = self.en_cours.remove(i);
            if e.cle {
                self.cles.ajouter(Vue { numero: if numeroter { self.images } else { 0 }, premier: e.premier, dernier: paquet, instant: e.instant as i64 });
            }
        }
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
    let t = lire_au_plus(src, 0, 30)?;
    let n = le64(&t, 16);
    if n > MAX_ENTETE {
        return Err(Erreur::TropGrand("en-tête ASF"));
    }
    let e = lire_au_plus(src, 24, n.saturating_sub(24) as usize)?;
    let entete = lire_entete(&e)?;
    // Objet de données : en-tête de 50 octets, puis les paquets.
    let d = lire_au_plus(src, n, 50)?;
    if d.len() < 50 || d[..16] != DONNEES {
        return Err(Erreur::Incoherent("ASF : objet de données introuvable"));
    }
    let taille_donnees = le64(&d, 16);
    let debut = n + 50;
    let tp = entete.taille_paquet as u64;
    // Paquets : d'après la taille de l'objet (0 ou fausse pour une diffusion
    // enregistrée : jusqu'à la fin du fichier).
    let fin_donnees = if taille_donnees >= 50 { n.saturating_add(taille_donnees).min(taille) } else { taille };
    let paquets = fin_donnees.saturating_sub(debut) / tp;
    let mut p = Parcours { src, debut, taille_paquet: entete.taille_paquet, paquets, flux: entete.flux, images: 0, en_cours: Vec::new(), cles: Recueil::default(), hors_fichier: 0, premier: None, dernier: 0 };
    // Paquets que peut couvrir une image : de quoi finir celles d'une fenêtre.
    let prolonger = (crate::MAX_ECHANTILLON as u64 / tp).min(1 << 16) + 2;
    let mut echantillonne = false;
    if paquets * tp <= max_parcours {
        p.parcourir(0, paquets, 0, true)?;
    } else {
        echantillonne = true;
        let index = index_simple(src, fin_donnees, taille)?;
        if !index.is_empty() {
            for &k in index.iter().filter(|&&k| k < paquets) {
                p.parcourir(k, k + 1, prolonger, false)?;
            }
        } else {
            let par_fenetre = (max_parcours / FENETRES / tp).max(1);
            for f in 0..FENETRES {
                let de = f * paquets / FENETRES;
                p.parcourir(de, (de + par_fenetre).min(paquets), prolonger, false)?;
            }
        }
    }
    let mut piste = Piste::nouvelle(Conteneur::Asf, entete.flux as u32, 1000);
    let mut description = entete.description;
    if entete.chiffre {
        description.codec = Codec::NonCouvert("Windows Media protégé (DRM)");
    }
    piste.descriptions.push(description);
    piste.extraction = Extraction::Asf { flux: entete.flux, taille_paquet: entete.taille_paquet };
    piste.echantillonne = echantillonne;
    piste.echantillons = if echantillonne { 0 } else { p.images };
    piste.temps = Temps::Horodatages;
    piste.pas = p.cles.pas;
    let premier = p.premier.unwrap_or(0) as i64;
    let mut cles: Vec<Cle> = p
        .cles
        .retenues
        .iter()
        .map(|v| Cle { numero: v.numero, position: debut + v.premier * tp, longueur: ((v.dernier - v.premier + 1) * tp).min(u32::MAX as u64) as u32, instant: v.instant - premier, description: 1, suite: None, coupe: None })
        .collect();
    cles.sort_by_key(|c| c.position);
    cles.dedup_by_key(|c| c.position);
    let decalage = recoudre(&mut cles, 1000);
    piste.cles = cles;
    piste.hors_fichier = p.hors_fichier;
    // Durée de lecture (100 ns) moins le preroll (ms), sinon le dernier instant.
    let duree = (entete.duree / 10_000).saturating_sub(entete.preroll);
    piste.duree = if duree > 0 { duree } else { (p.dernier as i64 - premier + decalage).max(0) as u64 };
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

/// Paquets désignés par l'index simple (après l'objet de données), sans doublon.
fn index_simple(src: &dyn Lecture, mut pos: u64, taille: u64) -> Result<Vec<u64>, Erreur> {
    let mut out = Vec::new();
    for _ in 0..16 {
        if pos + 24 > taille {
            break;
        }
        let h = lire_au_plus(src, pos, 24)?;
        let n = le64(&h, 16);
        if n < 24 {
            break;
        }
        if h[..16] == INDEX_SIMPLE && n <= MAX_INDEX {
            let x = lire_au_plus(src, pos + 24, (n - 24) as usize)?;
            // ID (16), intervalle (8), paquets par entrée au plus (4), entrées (4).
            let entrees = le32(&x, 28) as usize;
            for k in 0..entrees {
                let at = 32 + 6 * k;
                if at + 6 > x.len() {
                    break;
                }
                out.push(le32(&x, at) as u64);
            }
            break;
        }
        pos = pos.saturating_add(n);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn paquet_a_plusieurs_charges() {
        // Paquet de 64 octets : correction d'erreurs (82 00 00), plusieurs
        // charges (drapeaux 0x01 ; deux charges, tailles sur un octet : 0x42),
        // propriétés 0x5D (réplique 1 octet, décalage 4, objet 1).
        let mut p = vec![0x82, 0, 0, 0x01, 0x5D, 0, 0, 0, 0, 0, 0, 0x42];
        // Charge 1 : flux 2 clé, objet 7, décalage 0, réplique 8 (taille 5, instant 1000), 3 octets.
        p.extend_from_slice(&[0x82, 7, 0, 0, 0, 0, 8, 5, 0, 0, 0, 0xE8, 3, 0, 0, 3, 0xA, 0xB, 0xC]);
        // Charge 2 : flux 2 clé, objet 7, décalage 3, réplique 8, 2 octets.
        p.extend_from_slice(&[0x82, 7, 3, 0, 0, 0, 8, 5, 0, 0, 0, 0xE8, 3, 0, 0, 2, 0xD, 0xE]);
        p.resize(64, 0);
        let m = morceaux(&p).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].flux, m[0].cle, m[0].objet, m[0].decalage, m[0].taille_objet, m[0].instant), (2, true, 7, 0, 5, 1000));
        assert_eq!((m[1].decalage, m[1].donnees.1), (3, 2));
        assert_eq!(extraire(&p, 2, 64).unwrap(), vec![0xA, 0xB, 0xC, 0xD, 0xE]);
        // Morceau qui dépasse le paquet : illisible.
        let mut q = p.clone();
        q[46] = 200;
        assert!(morceaux(&q).is_none());
    }
}

//! Index d'un fichier Ogg vidéo (`.ogv`, RFC 3533 ; Theora) : flux logique
//! vidéo, paquets et images clés, avec leur place dans le fichier et leur
//! instant. Rien n'est décodé ici.
//!
//! Un fichier Ogg est une suite de pages (« OggS »), chacune d'un flux
//! logique (numéro de série) ; les paquets d'un flux sont découpés en
//! segments et peuvent s'étendre sur plusieurs pages, entremêlées à celles du
//! son. La plage d'une image clé couvre les pages de son premier à son
//! dernier segment ; `Cle::coupe` désigne l'image dans les corps de page du
//! flux mis bout à bout (comme pour MPEG-PS).
//!
//! Theora : les trois premiers paquets sont les en-têtes (identification,
//! commentaires, tables) ; l'identification et les tables sont gardées
//! comme configuration (longueur sur 32 bits puis paquet, chacun), que le
//! décodeur reçoit avec l'image : sans elles, rien ne se décode. Les
//! commentaires, inutiles au décodage et de taille quelconque, sont laissés.
//! Un paquet de données dont le deuxième bit est nul est une image intra.
//! Les instants viennent des positions de granule (numéro de l'image clé et
//! images depuis elle).
//!
//! VP8 (« OggVP8 ») : un ou deux paquets d'en-tête (« OVP80 », flux puis
//! commentaires), puis une image VP8 par paquet, clé si le premier bit est
//! nul ; la position de granule porte l'instant de la fin de la dernière
//! image de la page (en images) dans ses 32 bits de poids fort.
//!
//! Pages parcourues jusqu'à `MAX_PARCOURS` octets, puis `FENETRES` fenêtres
//! réparties (`Piste::echantillonne`).

use crate::index::{eclaircir, Cle, Conteneur, Description, Extraction, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

pub use crate::ts::{FENETRES, MAX_PARCOURS};

/// Taille maximale d'un paquet d'en-tête gardé.
const MAX_ENTETES: usize = 4 << 20;
const MAX_RECHERCHE: u64 = 1 << 20;

fn le32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le64(d: &[u8], at: usize) -> u64 {
    le32(d, at) as u64 | (le32(d, at + 4) as u64) << 32
}

fn be(d: &[u8], at: usize, n: usize) -> u32 {
    d.get(at..at + n).map_or(0, |b| b.iter().fold(0u32, |v, &x| (v << 8) | x as u32))
}

pub fn reconnaitre(src: &dyn Lecture) -> bool {
    lire_au_plus(src, 0, 5).is_ok_and(|t| t.len() == 5 && &t[..4] == b"OggS" && t[4] == 0)
}

/// En-tête d'une page : (drapeaux, granule, série, longueur de l'en-tête,
/// table des segments).
struct Page<'a> {
    drapeaux: u8,
    granule: u64,
    serie: u32,
    entete: usize,
    segments: &'a [u8],
}

impl Page<'_> {
    fn corps(&self) -> usize {
        self.segments.iter().map(|&s| s as usize).sum()
    }
}

fn page(h: &[u8]) -> Option<Page<'_>> {
    if h.len() < 27 || &h[..4] != b"OggS" || h[4] != 0 {
        return None;
    }
    let n = h[26] as usize;
    let segments = h.get(27..27 + n)?;
    Some(Page { drapeaux: h[5], granule: le64(h, 6), serie: le32(h, 14), entete: 27 + n, segments })
}

/// Codec d'un flux d'après son premier paquet.
fn codec_flux(p: &[u8]) -> Option<(Codec, &'static str)> {
    if p.starts_with(b"\x80theora") {
        Some((Codec::Theora, "theora"))
    } else if p.starts_with(b"OVP80") {
        Some((Codec::Vp8, "VP8"))
    } else if p.starts_with(b"BBCD\0") {
        Some((Codec::NonCouvert("Dirac"), "dirac"))
    } else if p.starts_with(b"\x80daala") {
        Some((Codec::NonCouvert("Daala"), "daala"))
    } else {
        None
    }
}

/// Recolle les corps des pages du flux `serie` de `brut` (qui commence par
/// une page), puis rend la part `coupe` désignée par l'appelant.
pub fn extraire(brut: &[u8], serie: u32) -> Result<Vec<u8>, Erreur> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(p) = page(&brut[pos..]) {
        let n = p.corps();
        let fin = pos + p.entete + n;
        if fin > brut.len() {
            break;
        }
        if p.serie == serie {
            out.extend_from_slice(&brut[pos + p.entete..fin]);
        }
        pos = fin;
    }
    Ok(out)
}

/// Image clé repérée.
#[derive(Clone, Copy)]
struct Vue {
    numero: u32,
    /// Début de la première page, fin de la dernière.
    debut: u64,
    fin: u64,
    /// Début de l'image dans les corps du flux à partir de la première page.
    decalage: u32,
    longueur: u32,
    /// Numéro de l'image dans le flux (d'après les granules), si connu.
    image: Option<i64>,
}

/// Paquet en cours de lecture : page où il commence, son début dans le
/// corps de cette page, sa longueur jusqu'ici, son premier octet.
struct EnCours {
    debut: u64,
    decalage: u32,
    longueur: u32,
    premier_octet: Option<u8>,
}

struct Parcours<'a> {
    src: &'a dyn Lecture,
    taille: u64,
    serie: Option<u32>,
    description: Option<Description>,
    entetes: Vec<u8>,
    paquets_entete: u32,
    /// Fin des en-têtes : premier paquet de données vu.
    entetes_finis: bool,
    vp8: bool,
    /// Theora : décalage des granules, cadence.
    decalage_granule: u32,
    cadence: (u32, u32),
    images: u32,
    cours: Option<EnCours>,
    /// Octets du paquet d'en-tête en cours.
    tampon: Vec<u8>,
    /// Images clés de la page en cours, en attente de son granule.
    attente: Vec<Vue>,
    cles: Recueil<Vue>,
    hors_fichier: u32,
    dernier_granule: Option<i64>,
}

impl Parcours<'_> {
    fn parcourir(&mut self, mut pos: u64, fin: u64, numeroter: bool) -> Result<u64, Erreur> {
        let mut pages = 0u64;
        while pos + 27 <= self.taille && (pos < fin || self.cours.is_some()) && pages < 20_000_000 {
            let h = lire_au_plus(self.src, pos, 27 + 255)?;
            let Some(p) = page(&h) else {
                self.cours = None;
                match self.retrouver(pos + 1)? {
                    Some(q) => {
                        pos = q;
                        continue;
                    }
                    None => break,
                }
            };
            let n = p.corps();
            let fin_page = pos + (p.entete + n) as u64;
            if fin_page > self.taille {
                let vp8 = self.vp8;
                if self.cours.as_ref().is_some_and(|c| c.premier_octet.is_some_and(|b| if vp8 { b & 1 == 0 } else { b & 0xC0 == 0 })) {
                    self.hors_fichier = self.hors_fichier.saturating_add(1);
                }
                break;
            }
            pages += 1;
            if p.drapeaux & 0x02 != 0 && self.serie.is_none() {
                // Début d'un flux : est-ce de la vidéo ?
                let corps = lire_au_plus(self.src, pos + p.entete as u64, n.min(64))?;
                if let Some((codec, nom)) = codec_flux(&corps) {
                    self.serie = Some(p.serie);
                    let mut d = Description::nouvelle(codec, nom.to_string());
                    self.vp8 = nom == "VP8";
                    if nom == "VP8" && corps.len() >= 26 && corps[5] == 1 {
                        d.largeur = be(&corps, 8, 2) as u16;
                        d.hauteur = be(&corps, 10, 2) as u16;
                        let (pn, pd) = (be(&corps, 12, 3), be(&corps, 15, 3));
                        if pn > 0 && pd > 0 {
                            d.pasp = Some((pn, pd));
                        }
                        self.cadence = (be(&corps, 18, 4), be(&corps, 22, 4));
                    }
                    if nom == "theora" && corps.len() >= 42 {
                        d.largeur = be(&corps, 14, 3).min(u16::MAX as u32) as u16;
                        d.hauteur = be(&corps, 17, 3).min(u16::MAX as u32) as u16;
                        self.cadence = (be(&corps, 22, 4), be(&corps, 26, 4));
                        let (pn, pd) = (be(&corps, 30, 3), be(&corps, 33, 3));
                        if pn > 0 && pd > 0 {
                            d.pasp = Some((pn, pd));
                        }
                        self.decalage_granule = (((corps[40] & 3) as u32) << 3) | (corps[41] >> 5) as u32;
                    }
                    self.description = Some(d);
                }
            }
            if Some(p.serie) == self.serie {
                let segments = p.segments.to_vec();
                let drapeaux = p.drapeaux;
                let granule = p.granule;
                let entete = p.entete;
                self.page_video(pos, fin_page, entete, &segments, drapeaux, granule, numeroter)?;
            }
            pos = fin_page;
        }
        Ok(pos)
    }

    #[allow(clippy::too_many_arguments)]
    fn page_video(&mut self, pos: u64, fin_page: u64, entete: usize, segments: &[u8], drapeaux: u8, granule: u64, numeroter: bool) -> Result<(), Erreur> {
        let continue_paquet = drapeaux & 0x01 != 0;
        // Page qui continue un paquet dont on n'a pas vu le début : ce
        // morceau est ignoré jusqu'à la fin du paquet.
        let mut ignorer = continue_paquet && self.cours.is_none();
        if !continue_paquet {
            self.cours = None;
            self.tampon.clear();
        }
        let corps_pos = pos + entete as u64;
        let total_corps: usize = segments.iter().map(|&s| s as usize).sum();
        // En-têtes pas encore tous lus : le corps de la page est lu en entier.
        let corps = if !self.entetes_finis { lire_au_plus(self.src, corps_pos, total_corps)? } else { Vec::new() };
        let mut debut = 0u32; // début du paquet courant dans le corps de la page
        let mut terminees = 0u32;
        let mut i = 0;
        while i < segments.len() {
            // Un paquet (ou sa partie dans la page) : segments jusqu'au
            // premier de moins de 255 octets.
            let mut n = 0u32;
            let mut fini = false;
            while i < segments.len() {
                n += segments[i] as u32;
                i += 1;
                if segments[i - 1] < 255 {
                    fini = true;
                    break;
                }
            }
            if ignorer {
                ignorer = !fini;
                debut += n;
                continue;
            }
            if self.cours.is_none() {
                let premier = if n > 0 { lire_au_plus(self.src, corps_pos + debut as u64, 1)?.first().copied() } else { None };
                self.cours = Some(EnCours { debut: pos, decalage: debut, longueur: 0, premier_octet: premier });
            }
            if !self.entetes_finis && self.tampon.len() + n as usize <= MAX_ENTETES {
                self.tampon.extend_from_slice(&corps[debut as usize..(debut + n) as usize]);
            }
            let c = self.cours.as_mut().unwrap();
            c.longueur += n;
            debut += n;
            if !fini {
                continue;
            }
            let c = self.cours.take().unwrap();
            let paquet = std::mem::take(&mut self.tampon);
            let entete = if self.vp8 { !self.entetes_finis && paquet.starts_with(b"OVP80") } else { c.premier_octet.is_some_and(|b| b & 0x80 != 0) };
            match c.premier_octet {
                Some(_) if entete => {
                    // Theora : identification et tables seulement.
                    if !self.vp8 && self.paquets_entete < 3 && paquet.first() != Some(&0x81) && !paquet.is_empty() {
                        self.entetes.extend_from_slice(&(paquet.len() as u32).to_be_bytes());
                        self.entetes.extend_from_slice(&paquet);
                    }
                    self.paquets_entete += 1;
                    if !self.vp8 && self.paquets_entete >= 3 {
                        self.entetes_finis = true;
                    }
                }
                premier => {
                    // Image (un paquet vide répète l'image précédente).
                    self.entetes_finis = true;
                    self.images = self.images.saturating_add(1);
                    terminees += 1;
                    let cle = if self.vp8 { premier.is_some_and(|b| b & 1 == 0) } else { premier.is_some_and(|b| b & 0x40 == 0) };
                    if cle && c.longueur > 0 {
                        self.attente.push(Vue { numero: if numeroter { self.images } else { 0 }, debut: c.debut, fin: fin_page, decalage: c.decalage, longueur: c.longueur, image: Some(terminees as i64) });
                    }
                }
            }
        }
        // Granule de la page : numéro de la dernière image terminée.
        let derniere = if self.vp8 {
            // OggVP8 : instant de la fin de la dernière image dans les 32 bits
            // de poids fort (ffmpeg écrit « pts + durée »).
            (granule != u64::MAX && terminees > 0).then(|| (granule >> 32) as i64 - 1)
        } else if granule != u64::MAX && self.decalage_granule < 64 && terminees > 0 {
            let s = self.decalage_granule;
            let (cle, depuis) = if s == 0 { (granule, 0) } else { (granule >> s, granule & ((1u64 << s) - 1)) };
            Some((cle + depuis) as i64 - 1)
        } else {
            None
        };
        if derniere.is_some() {
            self.dernier_granule = derniere;
        }
        for mut v in self.attente.drain(..) {
            v.image = derniere.map(|d| d - (terminees as i64 - v.image.unwrap_or(terminees as i64)));
            self.cles.ajouter(v);
        }
        Ok(())
    }

    fn retrouver(&self, mut pos: u64) -> Result<Option<u64>, Erreur> {
        let limite = pos.saturating_add(MAX_RECHERCHE).min(self.taille);
        while pos + 27 <= limite {
            let bloc = lire_au_plus(self.src, pos, 64 << 10)?;
            if bloc.len() < 27 {
                return Ok(None);
            }
            if let Some(i) = bloc.windows(5).position(|w| w == b"OggS\0") {
                return Ok(Some(pos + i as u64));
            }
            pos += (bloc.len() - 4) as u64;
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
    let mut p = Parcours {
        src,
        taille,
        serie: None,
        description: None,
        entetes: Vec::new(),
        paquets_entete: 0,
        entetes_finis: false,
        vp8: false,
        decalage_granule: 0,
        cadence: (0, 0),
        images: 0,
        cours: None,
        tampon: Vec::new(),
        attente: Vec::new(),
        cles: Recueil::default(),
        hors_fichier: 0,
        dernier_granule: None,
    };
    let echantillonne = taille > max_parcours;
    if !echantillonne {
        p.parcourir(0, taille, true)?;
    } else {
        // Le début (en-têtes), puis des fenêtres.
        let par_fenetre = (max_parcours / FENETRES).max(1 << 16);
        p.parcourir(0, par_fenetre, true)?;
        for k in 1..FENETRES {
            if let Some(q) = p.retrouver(k * taille / FENETRES)? {
                p.cours = None;
                p.attente.clear();
                p.parcourir(q, q + par_fenetre, false)?;
            }
        }
    }
    let mut description = p.description.ok_or(Erreur::SansPisteVideo)?;
    if !p.vp8 && p.paquets_entete >= 3 {
        description.config = p.entetes;
    }
    let serie = p.serie.unwrap_or(0);
    let (frn, frd) = if p.cadence.0 > 0 && p.cadence.1 > 0 { p.cadence } else { (25, 1) };
    let mut piste = Piste::nouvelle(Conteneur::Ogg, serie, frn);
    piste.descriptions.push(description);
    piste.extraction = Extraction::Ogg { serie };
    piste.echantillonne = echantillonne;
    piste.echantillons = if echantillonne { 0 } else { p.images };
    piste.temps = if p.cadence.0 > 0 { Temps::Horodatages } else { Temps::Supposee };
    piste.pas = p.cles.pas;
    let mut cles: Vec<Cle> = Vec::new();
    for v in &p.cles.retenues {
        // Numéro d'image : granule, sinon le rang de l'image dans le parcours.
        let image = v.image.unwrap_or(v.numero.saturating_sub(1) as i64);
        cles.push(Cle {
            numero: v.numero,
            position: v.debut,
            longueur: (v.fin - v.debut).min(u32::MAX as u64) as u32,
            instant: image.max(0) * frd as i64,
            description: 1,
            suite: None,
            coupe: Some((v.decalage, v.longueur)),
        });
    }
    piste.cles = cles;
    piste.hors_fichier = p.hors_fichier;
    piste.duree = p.dernier_granule.map_or(0, |g| (g.max(0) as u64 + 1) * frd as u64);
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
    fn pages_et_corps() {
        // Deux pages du flux 7 et une du flux 9 entre elles.
        let fabriquer = |serie: u32, continue_: bool, segments: &[u8], corps: &[u8]| {
            let mut p = b"OggS\0".to_vec();
            p.push(if continue_ { 1 } else { 0 });
            p.extend_from_slice(&0u64.to_le_bytes());
            p.extend_from_slice(&serie.to_le_bytes());
            p.extend_from_slice(&[0; 8]);
            p.push(segments.len() as u8);
            p.extend_from_slice(segments);
            p.extend_from_slice(corps);
            p
        };
        let mut brut = fabriquer(7, false, &[3], b"abc");
        brut.extend(fabriquer(9, false, &[2], b"zz"));
        brut.extend(fabriquer(7, true, &[2], b"de"));
        assert_eq!(extraire(&brut, 7).unwrap(), b"abcde");
        assert_eq!(page(&brut).unwrap().corps(), 3);
    }
}

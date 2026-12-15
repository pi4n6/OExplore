//! Découpage d'un flux élémentaire vidéo à codes de départ (H.264 et HEVC
//! « Annexe B », MPEG-1/2, MPEG-4 Part 2) en unités d'accès, à la volée :
//! les octets arrivent par morceaux (paquets PES d'un MPEG-PS, blocs d'un
//! fichier brut) et seules les positions sont gardées.
//!
//! Une unité d'accès va du premier en-tête qui précède son image (séquence,
//! GOP, délimiteur, ensembles de paramètres, SEI…) jusqu'au début de l'unité
//! suivante (7.4.1.2.3 de H.264, 7.4.2.4.4 de HEVC, 2.1.1 de ISO/IEC 13818-1).
//! Deux trames d'une même image (H.264 et MPEG-2 en trames séparées) sont
//! réunies en une unité.
//!
//! Le découpeur garde aussi la configuration vue dans le flux (ensembles de
//! paramètres, en-tête de séquence, VOL) et la cadence qu'il annonce, pour
//! dater les images d'un flux sans horodatage.

use crate::bits::codes_de_depart;
use crate::{h264, hevc, mpeg4, Codec};

/// Octets lus au-delà d'un code de départ avant de le traiter (en-têtes,
/// ensembles de paramètres, début de tranche).
const VUE: usize = 4096;
/// Octets accumulés avant une analyse (les codes de départ sont cherchés par
/// lots, pas à chaque paquet de 2 Kio).
const LOT: usize = 64 << 10;
/// Une unité d'accès plus longue est abandonnée : flux abîmé.
const MAX_UNITE: u64 = crate::MAX_ECHANTILLON as u64;
/// Ensembles de paramètres gardés au plus, taille d'un ensemble, et
/// changements suivis au plus (au-delà, les derniers vus restent) : un flux
/// fabriqué ne doit pas faire relire sans fin des ensembles.
const MAX_ENSEMBLES: usize = 32;
const MAX_ENSEMBLE: usize = 2048;
const MAX_CHANGEMENTS: u32 = 4096;
/// Ensembles lus au plus pour y trouver la cadence.
const MAX_ESSAIS_CADENCE: u32 = 64;
/// Codes de départ suivants examinés pour délimiter un en-tête (séquence et
/// extensions, VOS à VOL).
const CODES_ENTETE: usize = 8;

/// Une unité d'accès : une image, ou les deux trames d'une image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unite {
    /// Position du premier octet, et de l'octet qui suit le dernier, dans le flux.
    pub debut: u64,
    pub fin: u64,
    /// Octet auquel se rattache un horodatage PES : code de l'image (MPEG-1/2,
    /// MPEG-4), premier octet de l'unité (H.264, HEVC).
    pub repere: u64,
    pub cle: bool,
    /// La première image est une trame : (trame du bas, identifiant de l'image).
    pub champ: Option<(bool, u32)>,
    /// Instant de présentation calculé d'après le flux, en unités de
    /// `Decoupeur::cadence().0`.
    pub instant: i64,
    /// Durée d'affichage, mêmes unités (0 : inconnue).
    pub duree: u32,
}

struct EnCours {
    debut: u64,
    repere: u64,
    /// temporal_reference (MPEG-1/2), pour l'identifiant de trame.
    tr: u32,
    cle: bool,
    champ: Option<(bool, u32)>,
    instant: i64,
    duree: u32,
}

pub struct Decoupeur {
    codec: Codec,
    tampon: Vec<u8>,
    /// Position dans le flux de `tampon[0]`.
    base: u64,
    /// Reprise de la recherche des codes de départ dans `tampon`.
    suivant: usize,
    cours: Option<EnCours>,
    /// Début des en-têtes vus depuis la dernière image : début de l'unité suivante.
    attente: Option<u64>,
    /// Première trame d'une image, en attente de la seconde.
    retenue: Option<Unite>,
    /// Ensembles de paramètres (type, identifiant, unité NAL).
    ensembles: Vec<(u8, u32, Vec<u8>)>,
    /// Les mêmes, à codes de départ.
    ensembles_flux: Vec<u8>,
    /// Les mêmes, lus (H.264), pour les en-têtes de tranche.
    parametres: h264::Parametres,
    changements: u32,
    essais_cadence: u32,
    /// En-têtes MPEG (séquence, VOL) vus en dernier.
    entetes: Vec<u8>,
    config_figee: Option<Vec<u8>>,
    /// Cadence annoncée : (unités par seconde, unités par image).
    annoncee: Option<(u32, u32)>,
    figee: Option<(u32, u32)>,
    supposee: bool,
    // Temps.
    ticks: u64,
    base_gop: Option<u64>,
    progressif: bool,
    /// Cadence de l'en-tête de séquence MPEG-1/2, avant son extension.
    cadence_sequence: Option<(u32, u32)>,
    resolution: Option<u32>,
    secondes: u64,
    origine: Option<i64>,
    dernier_instant: i64,
    duree_vop: Option<u32>,
}

/// Cadence supposée faute d'annonce : 25 images par seconde.
const SUPPOSEE: (u32, u32) = (50, 2);

/// Cadences de MPEG-1 et MPEG-2 (frame_rate_code 1 à 8).
const CADENCES_MPEG: [(u32, u32); 8] = [(24000, 1001), (24, 1), (25, 1), (30000, 1001), (30, 1), (50, 1), (60000, 1001), (60, 1)];

impl Decoupeur {
    pub fn new(codec: Codec) -> Decoupeur {
        Decoupeur {
            codec,
            tampon: Vec::new(),
            base: 0,
            suivant: 0,
            cours: None,
            attente: None,
            retenue: None,
            ensembles: Vec::new(),
            ensembles_flux: Vec::new(),
            parametres: h264::Parametres::default(),
            changements: 0,
            essais_cadence: 0,
            entetes: Vec::new(),
            config_figee: None,
            annoncee: None,
            figee: None,
            supposee: false,
            ticks: 0,
            base_gop: None,
            progressif: false,
            cadence_sequence: None,
            resolution: None,
            secondes: 0,
            origine: None,
            dernier_instant: 0,
            duree_vop: None,
        }
    }

    /// Reprend à la position `position` du flux, après un saut (fichier
    /// échantillonné) : l'unité en cours est perdue, la configuration gardée.
    pub fn reprendre(&mut self, position: u64) {
        self.tampon.clear();
        self.base = position;
        self.suivant = 0;
        self.cours = None;
        self.attente = None;
        self.retenue = None;
        self.base_gop = None;
    }

    /// Configuration vue dans le flux : celle de la première image clé rendue,
    /// sinon la dernière vue.
    pub fn config(&self) -> Vec<u8> {
        if let Some(c) = &self.config_figee {
            return c.clone();
        }
        self.config_courante()
    }

    fn config_courante(&self) -> Vec<u8> {
        match self.codec {
            Codec::H264 | Codec::Hevc => self.ensembles_flux.clone(),
            _ => self.entetes.clone(),
        }
    }

    /// (unités par seconde, unités par image), et si elle est supposée faute
    /// d'annonce dans le flux.
    pub fn cadence(&self) -> ((u32, u32), bool) {
        match self.figee {
            Some(c) => (c, self.supposee),
            None => (self.annoncee.unwrap_or(SUPPOSEE), self.annoncee.is_none()),
        }
    }

    /// Première position du flux dont une unité rendue plus tard peut partir.
    pub fn plancher(&self) -> u64 {
        let mut p = self.base + self.suivant as u64;
        for v in [self.retenue.map(|r| r.debut), self.cours.as_ref().map(|c| c.debut), self.attente].into_iter().flatten() {
            p = p.min(v);
        }
        p
    }

    /// Ajoute des octets du flux. `rendre` reçoit chaque unité terminée et
    /// dit s'il faut continuer ; `false` : arrêt demandé.
    pub fn pousser(&mut self, octets: &[u8], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        self.tampon.extend_from_slice(octets);
        if self.tampon.len() < self.suivant + VUE + LOT {
            return true;
        }
        self.analyser(false, rendre)
    }

    /// Analyse ce qui est accumulé (fin d'une fenêtre d'un fichier
    /// échantillonné) ; l'unité en cours reste en suspens.
    pub fn vider(&mut self, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        self.analyser(false, rendre)
    }

    /// Fin du flux : les unités en suspens sont rendues.
    pub fn finir(&mut self, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        if !self.analyser(true, rendre) {
            return false;
        }
        let fin = self.base + self.tampon.len() as u64;
        if !self.clore(fin, rendre) {
            return false;
        }
        match self.retenue.take() {
            Some(r) => rendre(r),
            None => true,
        }
    }

    fn analyser(&mut self, fin: bool, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        let tampon = std::mem::take(&mut self.tampon);
        let n = tampon.len();
        let depuis = self.suivant;
        let mut reprise = n.saturating_sub(3).max(depuis);
        let mut continuer = true;
        let codes = codes_de_depart(&tampon[depuis..]);
        for (k, &(q, _)) in codes.iter().enumerate() {
            let p = depuis + q;
            if !fin && p + VUE > n {
                reprise = p;
                break;
            }
            let fin_w = (p + VUE).min(n);
            let w = &tampon[p..fin_w];
            // Codes suivants dans la fenêtre (positions dans `w`) : délimitent
            // l'unité NAL ou l'en-tête, sans nouvelle recherche.
            let suivants: Vec<(usize, u8)> = codes[k + 1..].iter().take(CODES_ENTETE).map(|&(r, c)| (depuis + r - p, c)).take_while(|&(r, _)| r < w.len()).collect();
            // H.264, HEVC : le zéro qui précède un code de départ (zero_byte)
            // appartient à l'unité qui commence.
            let zero = matches!(self.codec, Codec::H264 | Codec::Hevc) && p > 0 && tampon[p - 1] == 0;
            if !self.evenement(self.base + p as u64 - zero as u64, w, &suivants, rendre) {
                continuer = false;
                reprise = p + 3;
                break;
            }
        }
        // Unité ou en-têtes qui n'en finissent pas (flux abîmé) : abandonnés,
        // pour que la mémoire des appelants (positions des paquets) reste bornée.
        let bout = self.base + n as u64;
        if self.cours.as_ref().is_some_and(|c| bout - c.debut > MAX_UNITE) {
            self.cours = None;
        }
        if self.attente.is_some_and(|a| bout - a > MAX_UNITE) {
            self.attente = None;
        }
        if self.retenue.is_some_and(|r| bout - r.debut > 2 * MAX_UNITE) {
            if let Some(r) = self.retenue.take() {
                if continuer && !self.rendre_unite(r, rendre) {
                    continuer = false;
                }
            }
        }
        // Les octets avant la reprise ne servent plus (sauf celui qui la
        // précède : zero_byte possible).
        let mut tampon = tampon;
        let garde = reprise.saturating_sub(1);
        tampon.drain(..garde);
        self.base += garde as u64;
        self.suivant = reprise - garde;
        self.tampon = tampon;
        continuer
    }

    /// En-têtes qui précèdent une image : début de l'unité suivante.
    fn entetes_avant(&mut self, a: u64) {
        if self.attente.is_none() {
            self.attente = Some(a);
        }
    }

    fn figer(&mut self) -> (u32, u32) {
        if let Some(c) = self.figee {
            return c;
        }
        let c = match (self.codec, self.resolution) {
            (Codec::Mpeg4, Some(r)) => Some((r, (r / 25).max(1))),
            _ => self.annoncee,
        };
        self.supposee = c.is_none();
        let c = c.unwrap_or(SUPPOSEE);
        self.figee = Some(c);
        c
    }

    /// Une image commence en `a` : l'unité en cours se termine.
    fn nouvelle_image(&mut self, a: u64, cle: bool, champ: Option<(bool, u32)>, instant: Option<i64>, duree: u32, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        let debut = self.attente.take().unwrap_or(a);
        if !self.clore(debut, rendre) {
            return false;
        }
        let instant = instant.unwrap_or(self.ticks as i64);
        self.ticks += duree as u64;
        let repere = match self.codec {
            Codec::Mpeg2 | Codec::Mpeg4 => a,
            _ => debut,
        };
        self.cours = Some(EnCours { debut, repere, tr: 0, cle, champ, instant, duree });
        true
    }

    fn clore(&mut self, fin: u64, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        let Some(c) = self.cours.take() else { return true };
        if fin <= c.debut || fin - c.debut > MAX_UNITE {
            return true;
        }
        let u = Unite { debut: c.debut, fin, repere: c.repere, cle: c.cle, champ: c.champ, instant: c.instant, duree: c.duree };
        self.emettre(u, rendre)
    }

    fn emettre(&mut self, u: Unite, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        if let Some(r) = self.retenue.take() {
            if let (Some((b1, n1)), Some((b2, n2))) = (r.champ, u.champ) {
                if b1 != b2 && n1 == n2 && u.debut == r.fin {
                    // Trame complémentaire : une seule image.
                    return self.rendre_unite(Unite { fin: u.fin, duree: r.duree + u.duree, ..r }, rendre);
                }
            }
            if !self.rendre_unite(r, rendre) {
                return false;
            }
        }
        if u.champ.is_some() {
            self.retenue = Some(u);
            return true;
        }
        self.rendre_unite(u, rendre)
    }

    fn rendre_unite(&mut self, u: Unite, rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        if u.cle && self.config_figee.is_none() {
            let c = self.config_courante();
            if !c.is_empty() {
                self.config_figee = Some(c);
            }
        }
        rendre(u)
    }

    /// Unité NAL qui commence au code de départ en tête de `w`, jusqu'au
    /// code suivant (ou la fin de `w`), zéros de fin ôtés.
    fn corps<'w>(w: &'w [u8], suivants: &[(usize, u8)]) -> &'w [u8] {
        let mut fin = suivants.first().map_or(w.len(), |c| c.0).clamp(3.min(w.len()), w.len());
        while fin > 3 && w[fin - 1] == 0 {
            fin -= 1;
        }
        &w[3.min(fin)..fin]
    }

    /// En-tête MPEG qui commence en tête de `w` : jusqu'au premier code
    /// suivant qui n'en fait pas partie (`internes` : extensions, données
    /// utilisateur…), au plus `CODES_ENTETE` codes plus loin.
    fn entete<'w>(w: &'w [u8], suivants: &[(usize, u8)], internes: fn(u8) -> bool) -> &'w [u8] {
        let fin = match suivants.iter().find(|s| !internes(s.1)) {
            Some(s) => s.0,
            None if suivants.len() >= CODES_ENTETE => suivants[CODES_ENTETE - 1].0,
            None => w.len(),
        };
        &w[..fin]
    }

    fn garder_ensemble(&mut self, genre: u8, id: u32, nal: &[u8]) {
        if nal.is_empty() || nal.len() > MAX_ENSEMBLE || self.changements >= MAX_CHANGEMENTS {
            return;
        }
        match self.ensembles.iter().position(|e| e.0 == genre && e.1 == id) {
            Some(i) if self.ensembles[i].2 == nal => return,
            Some(i) => self.ensembles[i].2 = nal.to_vec(),
            None if self.ensembles.len() < MAX_ENSEMBLES => self.ensembles.push((genre, id, nal.to_vec())),
            None => return,
        }
        self.changements += 1;
        self.ensembles.sort_by_key(|e| (e.0, e.1));
        self.ensembles_flux.clear();
        for (_, _, n) in &self.ensembles {
            self.ensembles_flux.extend_from_slice(&[0, 0, 0, 1]);
            self.ensembles_flux.extend_from_slice(n);
        }
        if self.codec == Codec::H264 {
            // Relus dans l'ordre (un PPS dépend de son SPS).
            let mut p = h264::Parametres::default();
            for (_, _, n) in &self.ensembles {
                p.ajouter(n);
            }
            self.parametres = p;
        }
    }

    fn evenement(&mut self, a: u64, w: &[u8], suivants: &[(usize, u8)], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        let Some(&c) = w.get(3) else { return true };
        match self.codec {
            Codec::Mpeg2 => self.mpeg2(a, c, w, suivants, rendre),
            Codec::H264 => self.h264(a, c, w, suivants, rendre),
            Codec::Hevc => self.hevc(a, c, w, suivants, rendre),
            Codec::Mpeg4 => self.mpeg4(a, c, w, suivants, rendre),
            _ => true,
        }
    }

    fn mpeg2(&mut self, a: u64, c: u8, w: &[u8], suivants: &[(usize, u8)], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        match c {
            0xB3 => {
                self.entetes_avant(a);
                // En-tête de séquence et ses extensions, jusqu'au GOP ou à l'image.
                self.entetes = Self::entete(w, suivants, |c| matches!(c, 0xB5 | 0xB2)).to_vec();
                if self.figee.is_none() {
                    if let Some(&(n, d)) = w.get(7).and_then(|b| CADENCES_MPEG.get(((b & 0x0F) as usize).wrapping_sub(1))) {
                        self.cadence_sequence = Some((n, d));
                        self.annoncee = Some((2 * n, 2 * d));
                    }
                }
            }
            0xB8 => {
                self.entetes_avant(a);
                self.base_gop = Some(self.ticks);
            }
            0xB5 => match w.get(4).map(|b| b >> 4) {
                Some(1) => {
                    if let Some(b) = w.get(5) {
                        self.progressif = (b >> 3) & 1 == 1;
                    }
                    // frame_rate_extension_n et _d : cadence × (n + 1) / (d + 1).
                    if let (Some(&b9), Some((n, d)), None) = (w.get(9), self.cadence_sequence, self.figee) {
                        let (en, ed) = (((b9 >> 5) & 3) as u32 + 1, (b9 & 0x1F) as u32 + 1);
                        self.annoncee = Some((2 * n * en, 2 * d * ed));
                    }
                }
                Some(8) => {
                    let (Some(&b6), Some(&b7)) = (w.get(6), w.get(7)) else { return true };
                    let (_, image) = self.figer();
                    let progressif = self.progressif;
                    if let Some(cours) = self.cours.as_mut() {
                        let structure = b6 & 3;
                        let (tff, rff) = ((b7 >> 7) as u32, ((b7 >> 1) & 1) as u32);
                        let duree = if structure != 3 {
                            image / 2
                        } else if progressif {
                            image * (1 + rff * (1 + tff))
                        } else {
                            image / 2 * (2 + rff)
                        };
                        cours.champ = matches!(structure, 1 | 2).then_some((structure == 2, cours.tr));
                        self.ticks = self.ticks - cours.duree as u64 + duree as u64;
                        cours.duree = duree;
                    }
                }
                _ => {}
            },
            0x00 => {
                let (Some(&b4), Some(&b5)) = (w.get(4), w.get(5)) else { return true };
                let tr = (b4 as u32) << 2 | (b5 as u32) >> 6;
                let genre = (b5 >> 3) & 7;
                let (_, image) = self.figer();
                let instant = self.base_gop.map(|g| (g + tr as u64 * image as u64) as i64);
                // Trame ou image : dit par l'extension d'image qui suit (MPEG-2).
                if !self.nouvelle_image(a, genre == 1, None, instant, image, rendre) {
                    return false;
                }
                if let Some(cours) = self.cours.as_mut() {
                    cours.tr = tr;
                }
            }
            0xB7 => {
                if !self.clore(a + 4, rendre) {
                    return false;
                }
                self.attente = None;
            }
            _ => {}
        }
        true
    }

    fn h264(&mut self, a: u64, h: u8, w: &[u8], suivants: &[(usize, u8)], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        if h & 0x80 != 0 {
            return true;
        }
        match h & 0x1F {
            6 | 9 | 13..=18 => self.entetes_avant(a),
            t @ (7 | 8) => {
                self.entetes_avant(a);
                let nal = Self::corps(w, suivants);
                if let Some(id) = h264::identifiant(nal) {
                    self.garder_ensemble(t, id, nal);
                }
                if t == 7 && self.annoncee.is_none() && self.essais_cadence < MAX_ESSAIS_CADENCE {
                    self.essais_cadence += 1;
                    self.annoncee = h264::cadence(nal).map(|(n, t)| (t, 2 * n));
                }
            }
            t @ (1 | 2 | 5) => {
                let nal = Self::corps(w, suivants);
                let mut bit = 0;
                let premier = crate::flux::ue(&nal[1.min(nal.len())..], &mut bit);
                if premier != Some(0) && self.attente.is_none() {
                    return true; // tranche suivante de la même image
                }
                let cle = t == 5 || matches!(crate::flux::type_tranche_h264(nal).map(|t| t % 5), Some(2 | 4));
                let (_, image) = self.figer();
                let champ = self.parametres.tranche(nal).filter(|t| t.0).map(|t| (t.1, t.2));
                let duree = if champ.is_some() { image / 2 } else { image };
                return self.nouvelle_image(a, cle, champ, None, duree, rendre);
            }
            _ => {}
        }
        true
    }

    fn hevc(&mut self, a: u64, h0: u8, w: &[u8], suivants: &[(usize, u8)], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        let Some(&h1) = w.get(4) else { return true };
        if h0 & 0x80 != 0 || ((h0 & 1) << 5 | h1 >> 3) != 0 {
            return true; // en-tête invalide, ou couche supérieure
        }
        let t = (h0 >> 1) & 0x3F;
        match t {
            32..=34 => {
                self.entetes_avant(a);
                let nal = Self::corps(w, suivants);
                if let Some(id) = hevc::identifiant(nal) {
                    self.garder_ensemble(t, id, nal);
                }
                if self.annoncee.is_none() && t != 34 && self.essais_cadence < MAX_ESSAIS_CADENCE {
                    self.essais_cadence += 1;
                    let c = if t == 32 { hevc::cadence(nal) } else { hevc::cadence_sps(nal) };
                    self.annoncee = c.map(|(n, t)| (t, n));
                }
            }
            35 | 39 | 41..=44 | 48..=55 => self.entetes_avant(a),
            0..=31 => {
                let premier = w.get(5).is_some_and(|b| b >> 7 == 1);
                if !premier && self.attente.is_none() {
                    return true;
                }
                let (_, image) = self.figer();
                return self.nouvelle_image(a, (16..=21).contains(&t), None, None, image, rendre);
            }
            _ => {}
        }
        true
    }

    fn mpeg4(&mut self, a: u64, c: u8, w: &[u8], suivants: &[(usize, u8)], rendre: &mut dyn FnMut(Unite) -> bool) -> bool {
        match c {
            0xB0 | 0xB5 | 0x00..=0x2F => {
                let premier = self.attente.is_none();
                self.entetes_avant(a);
                if premier {
                    self.entetes = Self::entete(w, suivants, |c| matches!(c, 0xB0 | 0xB2 | 0xB5 | 0x00..=0x2F)).to_vec();
                }
                if (0x20..=0x2F).contains(&c) && self.resolution.is_none() {
                    self.resolution = mpeg4::resolution_temps(&w[4.min(w.len())..]);
                }
            }
            0xB3 => {
                self.entetes_avant(a);
                if let Some(s) = mpeg4::temps_gov(&w[4.min(w.len())..]) {
                    self.secondes = s as u64;
                }
            }
            0xB6 => {
                let Some(&b4) = w.get(4) else { return true };
                let (echelle, image) = self.figer();
                // Instant du VOP (secondes de modulo_time_base, vop_time_increment),
                // quand la cadence figée est celle du VOL ; sinon, rang de l'image.
                let mut instant = None;
                if let Some(r) = self.resolution.filter(|&r| r == echelle && !self.supposee) {
                    instant = Some(self.dernier_instant);
                    if let Some((genre, modulo, increment)) = mpeg4::temps_vop(&w[4..], r) {
                        let s = self.secondes + modulo as u64;
                        if genre != 2 {
                            self.secondes = s;
                        }
                        let t = (s as i64).saturating_mul(r as i64).saturating_add(increment as i64);
                        let o = *self.origine.get_or_insert(t);
                        instant = Some(t - o);
                        self.dernier_instant = t - o;
                    }
                }
                // Durée d'un VOP : jusqu'au VOP suivant, s'il vient après.
                let mut duree = self.duree_vop.unwrap_or(image);
                if let (Some(t), Some(c)) = (instant, self.cours.as_mut()) {
                    if t > c.instant {
                        c.duree = u32::try_from(t - c.instant).unwrap_or(u32::MAX);
                        duree = c.duree;
                        self.duree_vop = Some(duree);
                    }
                }
                return self.nouvelle_image(a, b4 >> 6 == 0, None, instant, duree, rendre);
            }
            _ => {}
        }
        true
    }
}

/// Codec d'un flux élémentaire à codes de départ, d'après des marques sûres :
/// en-tête de séquence MPEG-1/2, VOS ou VO + VOL MPEG-4, SPS ou délimiteur
/// H.264, VPS, SPS ou délimiteur HEVC. `None` : rien de sûr dans ces octets.
pub fn devine(d: &[u8]) -> Option<Codec> {
    let codes = codes_de_depart(d);
    for (k, &(p, c)) in codes.iter().enumerate() {
        let apres = |i: usize| d.get(p + i).copied();
        let suivant = codes.get(k + 1);
        let proche = |max: usize| suivant.filter(|s| s.0 - p <= max).map(|s| s.1);
        match c {
            0xB3 => {
                // MPEG-4 : GOV (3 octets), suivi d'un VOP. MPEG-1/2 : en-tête de séquence.
                if proche(8) == Some(0xB6) {
                    return Some(Codec::Mpeg4);
                }
                let (Some(b4), Some(b5), Some(b6), Some(b7)) = (apres(4), apres(5), apres(6), apres(7)) else { continue };
                let largeur = (b4 as u32) << 4 | (b5 as u32) >> 4;
                let hauteur = ((b5 & 0x0F) as u32) << 8 | b6 as u32;
                if largeur > 0 && hauteur > 0 && (1..=8).contains(&(b7 & 0x0F)) && (b7 >> 4) != 0 {
                    return Some(Codec::Mpeg2);
                }
            }
            0xB0 if matches!(proche(16), Some(0xB5 | 0x00..=0x1F | 0xB2)) => return Some(Codec::Mpeg4),
            0x00..=0x1F if matches!(proche(4), Some(0x20..=0x2F)) => return Some(Codec::Mpeg4),
            _ => {}
        }
        // H.264 : SPS (profil connu, bits réservés nuls, niveau connu), délimiteur.
        if c & 0x9F == 0x07 {
            let (Some(profil), Some(contraintes), Some(niveau)) = (apres(4), apres(5), apres(6)) else { continue };
            if matches!(profil, 66 | 77 | 88 | 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) && contraintes & 3 == 0 && matches!(niveau, 9..=13 | 20..=22 | 30..=32 | 40..=42 | 50..=52 | 60..=62) {
                return Some(Codec::H264);
            }
        }
        if c == 0x09 && apres(4).is_some_and(|b| b & 0x1F == 0x10) {
            return Some(Codec::H264);
        }
        // HEVC : VPS, SPS, PPS, délimiteur (couche 0, sous-couche 1).
        if matches!(c, 0x40 | 0x42 | 0x44 | 0x46) && apres(4) == Some(0x01) {
            return Some(Codec::Hevc);
        }
    }
    None
}

#[cfg(test)]
mod essais {
    use super::*;

    fn unites(codec: Codec, d: &[u8], morceaux: &mut dyn FnMut() -> usize) -> Vec<Unite> {
        let mut dec = Decoupeur::new(codec);
        let mut out = Vec::new();
        let mut i = 0;
        while i < d.len() {
            let n = morceaux().clamp(1, d.len() - i);
            dec.pousser(&d[i..i + n], &mut |u| {
                out.push(u);
                true
            });
            i += n;
        }
        dec.finir(&mut |u| {
            out.push(u);
            true
        });
        out
    }

    /// Les unités ne dépendent pas du découpage des octets en morceaux
    /// (paquets PES de 2 Kio, blocs de 1 Mio, ou un octet à la fois).
    #[test]
    fn decoupage_independant_des_morceaux() {
        let mut graine = 0x1234_5678_9ABC_DEF1u64;
        for (f, codec, n) in [("h264.264", Codec::H264, 15), ("hevc.265", Codec::Hevc, 15), ("mpeg2.m2v", Codec::Mpeg2, 15), ("mpeg4.m4v", Codec::Mpeg4, 15), ("mpeg2-trames.m2v", Codec::Mpeg2, 8), ("jm-paff.264", Codec::H264, 12)] {
            let d = std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            let entier = unites(codec, &d, &mut || usize::MAX);
            assert_eq!(entier.len(), n, "{f}");
            // Contiguës, du début à la fin du fichier.
            assert_eq!(entier[0].debut, 0, "{f}");
            assert_eq!(entier.last().unwrap().fin, d.len() as u64, "{f}");
            assert!(entier.windows(2).all(|w| w[0].fin == w[1].debut), "{f}");
            for taille in [1usize, 2, 3, 5, 188, 2048] {
                assert_eq!(unites(codec, &d, &mut || taille), entier, "{f} par {taille}");
            }
            let mut hasard = || {
                graine ^= graine << 13;
                graine ^= graine >> 7;
                graine ^= graine << 17;
                (graine % 9000) as usize
            };
            assert_eq!(unites(codec, &d, &mut hasard), entier, "{f} au hasard");
        }
    }

    #[test]
    fn codecs_devines() {
        assert_eq!(devine(&[0, 0, 1, 0xB3, 0x0A, 0x00, 0x78, 0x13]), Some(Codec::Mpeg2));
        // GOV MPEG-4 (B3) suivi d'un VOP : pas un en-tête de séquence.
        assert_eq!(devine(&[0, 0, 1, 0xB3, 0, 0, 0x10, 0, 0, 1, 0xB6, 0x10]), Some(Codec::Mpeg4));
        assert_eq!(devine(&[0, 0, 1, 0x00, 0, 0, 1, 0x20, 0, 0xC4]), Some(Codec::Mpeg4));
        assert_eq!(devine(&[0, 0, 0, 1, 0x67, 100, 0, 31, 0xAC]), Some(Codec::H264));
        assert_eq!(devine(&[0, 0, 0, 1, 0x09, 0xF0, 0, 0, 1]), Some(Codec::H264));
        assert_eq!(devine(&[0, 0, 0, 1, 0x40, 0x01, 0x0C]), Some(Codec::Hevc));
        // Tranche MPEG-2 de rang 0x67 : pas un SPS (profil inconnu).
        assert_eq!(devine(&[0, 0, 1, 0x67, 0x0A, 0xFF, 0xFF]), None);
        assert_eq!(devine(b"rien de tout cela"), None);
    }
}

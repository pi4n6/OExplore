//! Index d'un flux de transport MPEG-2 (ISO/IEC 13818-1) : paquets de 188
//! octets, de 192 (M2TS des caméscopes AVCHD et des Blu-ray : 4 octets
//! d'horodatage avant chaque paquet) ou de 204.
//!
//! Un flux de transport n'a pas d'index : les paquets du flux vidéo sont
//! parcourus, chaque paquet PES (une image, d'ordinaire) est rassemblé assez
//! pour reconnaître une image clé (`flux::est_cle`), et son instant vient du
//! PTS. Au-delà de `MAX_PARCOURS`, seules `FENETRES` fenêtres réparties sur
//! le fichier sont parcourues : la première image clé de chacune est retenue.
//!
//! Le programme vient de la PAT et de la PMT ; sans elles (fichier découpé),
//! le premier flux PES vidéo est pris, et son codec reconnu à son contenu.
//!
//! Une image clé occupe, dans le fichier, une plage de paquets : du premier
//! paquet de son PES au dernier, les paquets des autres flux compris. Le PES
//! suivant est noté : il porte la seconde trame quand l'image clé est une
//! trame seule (H.264 et MPEG-2 en trames séparées).

use crate::flux;
use crate::index::{eclaircir, recoudre, Cle, Conteneur, Description, Extraction, Index, Piste};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Taille au-delà de laquelle le fichier est échantillonné plutôt que parcouru.
pub const MAX_PARCOURS: u64 = 256 << 20;
/// Fenêtres parcourues dans un fichier échantillonné.
pub const FENETRES: u64 = 96;
/// Octets parcourus au plus dans une fenêtre.
const MAX_FENETRE: u64 = 16 << 20;
/// Octets de début d'un PES gardés pour reconnaître une image clé.
const TETE_PES: usize = 64 << 10;
/// Octets parcourus au plus à la recherche des tables PAT et PMT.
const MAX_TABLES: u64 = 16 << 20;
/// Bloc de lecture.
const BLOC: usize = 1 << 20;

/// (position du premier paquet, taille d'un paquet, octets avant la synchronisation).
pub fn synchronisation(src: &dyn Lecture) -> Option<(u64, u16, u8)> {
    let d = lire_au_plus(src, 0, 64 << 10).ok()?;
    for (taille, avant) in [(188usize, 0usize), (192, 4), (204, 0)] {
        let paquets = d.len() / taille;
        let besoin = paquets.clamp(1, 8);
        if paquets < 2 && d.len() != taille {
            continue;
        }
        for o in 0..taille.min(d.len()) {
            if (0..besoin).all(|k| d.get(o + avant + k * taille) == Some(&0x47)) && (besoin >= 3 || o == 0) {
                return Some((o as u64, taille as u16, avant as u8));
            }
        }
    }
    None
}

/// Un paquet de transport : PID, début d'unité, charge utile.
struct Paquet<'a> {
    pid: u16,
    debut: bool,
    charge: &'a [u8],
}

fn paquet(p: &[u8]) -> Option<Paquet<'_>> {
    if p.len() < 188 || p[0] != 0x47 {
        return None;
    }
    let pid = u16::from_be_bytes([p[1] & 0x1F, p[2]]);
    let debut = p[1] & 0x40 != 0;
    let controle = (p[3] >> 4) & 3;
    let mut o = 4;
    if controle & 2 != 0 {
        o += 1 + p[4] as usize;
    }
    let charge = if controle & 1 != 0 && o <= 188 { &p[o..188] } else { &[][..] };
    Some(Paquet { pid, debut, charge })
}

/// En-tête PES : (identifiant de flux, PTS, longueur de l'en-tête).
fn entete_pes(d: &[u8]) -> Option<(u8, Option<u64>, usize)> {
    if d.len() < 9 || d[..3] != [0, 0, 1] {
        return None;
    }
    let sid = d[3];
    if !(0xE0..=0xEF).contains(&sid) && sid != 0xFD {
        return Some((sid, None, 6));
    }
    let n = 9 + d[8] as usize;
    let pts = if d[7] & 0x80 != 0 && d.len() >= 14 {
        let b = &d[9..14];
        Some(((b[0] as u64 >> 1) & 7) << 30 | (b[1] as u64) << 22 | (b[2] as u64 >> 1) << 15 | (b[3] as u64) << 7 | b[4] as u64 >> 1)
    } else {
        None
    };
    Some((sid, pts, n))
}

/// Charge utile du flux `pid` dans des paquets lus du fichier (la tranche
/// commence au début d'un paquet), en-têtes PES retirés.
pub fn extraire(brut: &[u8], pid: u16, taille: u16, avant: u8) -> Result<Vec<u8>, Erreur> {
    let (taille, avant) = (taille as usize, avant as usize);
    if taille < 188 + avant {
        return Err(Erreur::Incoherent("taille de paquet impossible"));
    }
    let mut out = Vec::with_capacity(brut.len());
    for p in brut.chunks(taille) {
        let Some(pq) = p.get(avant..).and_then(paquet) else { continue };
        if pq.pid != pid {
            continue;
        }
        let mut c = pq.charge;
        if pq.debut {
            if let Some((_, _, n)) = entete_pes(c) {
                c = c.get(n..).unwrap_or(&[]);
            }
        }
        out.extend_from_slice(c);
    }
    if out.is_empty() {
        return Err(Erreur::Incoherent("aucune donnée du flux vidéo dans la plage"));
    }
    Ok(out)
}

/// Lecture des paquets du fichier par blocs.
struct Paquets<'a> {
    src: &'a dyn Lecture,
    taille: usize,
    avant: usize,
    pos: u64,
    fin: u64,
    bloc: Vec<u8>,
    bloc_pos: u64,
}

impl<'a> Paquets<'a> {
    fn new(src: &'a dyn Lecture, debut: u64, fin: u64, taille: u16, avant: u8) -> Paquets<'a> {
        Paquets { src, taille: taille as usize, avant: avant as usize, pos: debut, fin, bloc: Vec::new(), bloc_pos: debut }
    }

    /// Paquet suivant : (position de son début, octets). Se resynchronise
    /// après des octets parasites.
    fn suivant(&mut self) -> Result<Option<(u64, Vec<u8>)>, Erreur> {
        loop {
            if self.pos + self.taille as u64 > self.fin {
                return Ok(None);
            }
            let rel = (self.pos - self.bloc_pos) as usize;
            if self.bloc.is_empty() || rel + self.taille > self.bloc.len() {
                self.bloc_pos = self.pos;
                let n = (BLOC as u64).min(self.fin - self.pos) as usize;
                self.bloc = lire_au_plus(self.src, self.pos, n)?;
                if self.bloc.len() < self.taille {
                    return Ok(None);
                }
                continue;
            }
            let p = &self.bloc[rel..rel + self.taille];
            if p[self.avant] == 0x47 {
                let pos = self.pos;
                self.pos += self.taille as u64;
                return Ok(Some((pos, p.to_vec())));
            }
            // Perte de synchronisation : chercher trois paquets alignés.
            let mut trouve = None;
            for o in 1..self.bloc.len().saturating_sub(rel) {
                let ok = (0..3).all(|k| self.bloc.get(rel + o + self.avant + k * self.taille) == Some(&0x47));
                if ok {
                    trouve = Some(o);
                    break;
                }
            }
            match trouve {
                Some(o) => self.pos += o as u64,
                None => {
                    // Rien dans ce bloc : on passe au suivant (en gardant un recouvrement).
                    let saut = (self.bloc.len() - rel).saturating_sub(3 * self.taille).max(1);
                    self.pos += saut as u64;
                    self.bloc.clear();
                }
            }
        }
    }
}

/// Sections PSI (PAT, PMT) : rassemblées par PID.
fn section_complete(tampon: &[u8]) -> Option<&[u8]> {
    let n = ((*tampon.get(1)? as usize & 0x0F) << 8 | *tampon.get(2)? as usize) + 3;
    tampon.get(..n)
}

/// Le flux vidéo du premier programme qui en a un : (PID, type de flux).
fn programme(src: &dyn Lecture, debut: u64, taille: u16, avant: u8) -> Result<Option<(u16, u8)>, Erreur> {
    let fin = (debut + MAX_TABLES).min(src.taille());
    let mut it = Paquets::new(src, debut, fin, taille, avant);
    let mut pmts: Vec<u16> = Vec::new();
    let mut tampons: std::collections::HashMap<u16, Vec<u8>> = std::collections::HashMap::new();
    while let Some((_, p)) = it.suivant()? {
        let Some(pq) = paquet(&p[avant as usize..]) else { continue };
        if pq.pid != 0 && !pmts.contains(&pq.pid) {
            continue;
        }
        let t = tampons.entry(pq.pid).or_default();
        if pq.debut {
            let Some(&pointeur) = pq.charge.first() else { continue };
            t.clear();
            t.extend_from_slice(pq.charge.get(1 + pointeur as usize..).unwrap_or(&[]));
        } else if !t.is_empty() {
            t.extend_from_slice(pq.charge);
        }
        let Some(s) = section_complete(t) else { continue };
        let s = s.to_vec();
        if pq.pid == 0 && s.first() == Some(&0x00) {
            // PAT : (programme, PID de sa PMT).
            for e in s.get(8..s.len().saturating_sub(4)).unwrap_or(&[]).chunks_exact(4) {
                let num = u16::from_be_bytes([e[0], e[1]]);
                let pid = u16::from_be_bytes([e[2] & 0x1F, e[3]]);
                if num != 0 && !pmts.contains(&pid) {
                    pmts.push(pid);
                }
            }
        } else if s.first() == Some(&0x02) && s.len() >= 16 {
            let info = (u16::from_be_bytes([s[10] & 0x0F, s[11]])) as usize;
            let mut i = 12 + info;
            let fin = s.len().saturating_sub(4);
            while i + 5 <= fin {
                let genre = s[i];
                let pid = u16::from_be_bytes([s[i + 1] & 0x1F, s[i + 2]]);
                let es_info = (u16::from_be_bytes([s[i + 3] & 0x0F, s[i + 4]])) as usize;
                if matches!(genre, 0x01 | 0x02 | 0x10 | 0x1B | 0x24 | 0xEA | 0x42 | 0xD1 | 0x21 | 0x33) {
                    return Ok(Some((pid, genre)));
                }
                i += 5 + es_info;
            }
        }
        t.clear();
    }
    Ok(None)
}

pub(crate) fn codec_de_type(genre: u8) -> (Codec, String) {
    let c = match genre {
        0x01 | 0x02 => Codec::Mpeg2,
        0x10 => Codec::Mpeg4,
        0x1B => Codec::H264,
        0x24 => Codec::Hevc,
        0xEA => Codec::Vc1,
        0x42 => Codec::NonCouvert("AVS"),
        0xD1 => Codec::NonCouvert("Dirac"),
        0x21 => Codec::NonCouvert("JPEG 2000"),
        0x33 => Codec::NonCouvert("VVC"),
        _ => Codec::NonCouvert("inconnu"),
    };
    (c, format!("type de flux 0x{genre:02X}"))
}

/// Codec d'un flux élémentaire vidéo, d'après son contenu (sans PMT).
fn codec_devine(d: &[u8]) -> Codec {
    for (p, code) in crate::bits::codes_de_depart(d) {
        match code {
            0xB3 => return Codec::Mpeg2,
            0xB0 | 0xB5 | 0x20..=0x2F | 0xB6 => return Codec::Mpeg4,
            _ => {}
        }
        let h = d.get(p + 3).copied().unwrap_or(0);
        if h & 0x80 == 0 && matches!(h & 0x1F, 7 | 9) && h != 0x40 {
            return Codec::H264;
        }
        if h & 0x81 == 0 && matches!((h >> 1) & 0x3F, 32 | 35) {
            return Codec::Hevc;
        }
    }
    Codec::NonCouvert("inconnu")
}

/// Un PES du flux vidéo en cours de rassemblement.
struct Pes {
    position: u64,
    fin: u64,
    pts: Option<u64>,
    tete: Vec<u8>,
}

/// Ce que le parcours retient d'un PES terminé.
struct Fini {
    position: u64,
    fin: u64,
    pts: Option<u64>,
    cle: bool,
    /// Image qui commence le PES, si c'est une trame : (trame du bas, numéro d'image).
    trame: Option<(bool, u32)>,
}

/// État du parcours : configuration vue.
struct Etat {
    codec: Codec,
    config: Vec<u8>,
}

impl Etat {
    fn observer(&mut self, tete: &[u8]) {
        match self.codec {
            Codec::H264 | Codec::Hevc => {
                let e = flux::ensembles(self.codec, tete);
                if !e.is_empty() && self.config.is_empty() {
                    self.config = e;
                }
            }
            Codec::Mpeg2 | Codec::Mpeg4 => {
                let e = flux::entetes_mpeg(self.codec, tete);
                if !e.is_empty() && self.config.is_empty() {
                    self.config = e;
                }
            }
            Codec::Vc1 if self.config.is_empty() => self.config = crate::vc1::entetes(tete),
            _ => {}
        }
    }
}

/// Parcourt les paquets de `debut` à `fin` ; `rendre` reçoit chaque PES
/// terminé et dit s'il faut continuer.
fn parcourir(src: &dyn Lecture, debut: u64, fin: u64, sync: (u16, u8), pid: u16, etat: &mut Etat, rendre: &mut dyn FnMut(Fini, &mut Etat) -> bool) -> Result<(), Erreur> {
    let (taille, avant) = sync;
    let mut it = Paquets::new(src, debut, fin, taille, avant);
    let mut cours: Option<Pes> = None;
    let terminer = |p: Pes, etat: &mut Etat| -> Fini {
        let tete = p.tete.get(entete_pes(&p.tete).map_or(0, |e| e.2).min(p.tete.len())..).unwrap_or(&[]);
        etat.observer(tete);
        // VC-1 : l'en-tête de séquence vu plus tôt dit si l'image est entrelacée.
        let cle = if etat.codec == Codec::Vc1 { crate::vc1::est_cle(&etat.config, tete, false) } else { flux::est_cle(etat.codec, tete) }.unwrap_or(false);
        let trame = match etat.codec {
            Codec::H264 if cle => crate::h264::premiere_tranche(&etat.config, tete).filter(|t| t.0).map(|t| (t.1, t.2)),
            Codec::Mpeg2 if cle => crate::mpeg2::trame(tete),
            _ => None,
        };
        Fini { position: p.position, fin: p.fin, pts: p.pts, cle, trame }
    };
    while let Some((pos, p)) = it.suivant()? {
        let Some(pq) = paquet(&p[avant as usize..]) else { continue };
        if pq.pid != pid {
            continue;
        }
        if pq.debut {
            if let Some(f) = cours.take() {
                if !rendre(terminer(f, etat), etat) {
                    return Ok(());
                }
            }
            let pts = entete_pes(pq.charge).and_then(|e| e.1);
            cours = Some(Pes { position: pos, fin: pos + taille as u64, pts, tete: pq.charge.to_vec() });
        } else if let Some(c) = cours.as_mut() {
            c.fin = pos + taille as u64;
            if c.tete.len() < TETE_PES {
                c.tete.extend_from_slice(pq.charge);
            }
        }
    }
    if let Some(f) = cours.take() {
        rendre(terminer(f, etat), etat);
    }
    Ok(())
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
    let (debut, taille, avant) = synchronisation(src).ok_or(Erreur::ConteneurInconnu)?;
    let sync = (taille, avant);
    let (pid, mut codec, format) = match programme(src, debut, taille, avant)? {
        Some((pid, genre)) => {
            let (c, f) = codec_de_type(genre);
            (pid, c, f)
        }
        None => {
            // Sans PAT ni PMT : premier PES vidéo, codec reconnu au contenu.
            let mut it = Paquets::new(src, debut, (debut + MAX_TABLES).min(taille_fichier), taille, avant);
            let mut trouve = None;
            while let Some((_, p)) = it.suivant()? {
                let Some(pq) = paquet(&p[avant as usize..]) else { continue };
                if pq.debut {
                    if let Some((sid, _, n)) = entete_pes(pq.charge) {
                        if (0xE0..=0xEF).contains(&sid) {
                            trouve = Some((pq.pid, codec_devine(pq.charge.get(n..).unwrap_or(&[]))));
                            break;
                        }
                    }
                }
            }
            let (pid, c) = trouve.ok_or(Erreur::SansPisteVideo)?;
            (pid, c, "flux PES vidéo".to_string())
        }
    };
    if codec == Codec::NonCouvert("inconnu") && format == "flux PES vidéo" {
        codec = Codec::NonCouvert("vidéo inconnue (MPEG-TS sans PMT)");
    }
    let mut piste = Piste::nouvelle(Conteneur::MpegTs, pid as u32, 90_000);
    piste.extraction = Extraction::Ts { pid, taille, avant };
    let mut etat = Etat { codec, config: Vec::new() };

    // Parcours (complet, ou par fenêtres), en notant les PES terminés.
    // (rang, PES, plage du PES suivant)
    type Retenu = (u32, Fini, Option<(u64, u64)>);
    let mut finis: Vec<Retenu> = Vec::new();
    let mut premier_pts = None;
    let mut rang = 0u32;
    let echantillonner = taille_fichier - debut > max_parcours;
    let fenetres: Vec<(u64, u64)> = if echantillonner {
        piste.echantillonne = true;
        let pas = (taille_fichier - debut) / FENETRES;
        (0..FENETRES)
            .map(|k| {
                let d = debut + (k * pas) / taille as u64 * taille as u64;
                (d, (d + MAX_FENETRE).min(taille_fichier))
            })
            .collect()
    } else {
        vec![(debut, taille_fichier)]
    };
    for &(d, f) in &fenetres {
        let mut attente: Option<usize> = None;
        parcourir(src, d, f, sync, pid, &mut etat, &mut |fini, _| {
            rang += 1;
            if premier_pts.is_none() {
                premier_pts = fini.pts;
            }
            let mut seconde = false;
            if let Some(i) = attente.take() {
                // Le PES qui suit une image clé : seconde trame possible.
                finis[i].2 = Some((fini.position, fini.fin));
                // Trame complémentaire de l'image clé (I/I) : elle n'en est pas une autre.
                seconde = matches!((finis[i].1.trame, fini.trame), (Some((b1, n1)), Some((b2, n2))) if b1 != b2 && n1 == n2);
                if echantillonner {
                    return false;
                }
            }
            if fini.cle && !seconde {
                finis.push((rang, fini, None));
                attente = Some(finis.len() - 1);
            }
            true
        })?;
    }
    // Instants : PTS relatifs au premier ; durée jusqu'au dernier PTS du fichier.
    let premier = premier_pts.unwrap_or(0);
    let mut dernier_pts = None;
    let depuis = taille_fichier.saturating_sub(4 << 20).max(debut);
    let depuis = debut + (depuis - debut) / taille as u64 * taille as u64;
    parcourir(src, depuis, taille_fichier, sync, pid, &mut etat, &mut |fini, _| {
        if let Some(p) = fini.pts {
            dernier_pts = Some(p);
        }
        true
    })?;
    piste.echantillons = if echantillonner { 0 } else { rang };
    for (rang, f, suivant) in finis {
        let longueur = f.fin.saturating_sub(f.position);
        let Ok(longueur) = u32::try_from(longueur) else { continue };
        if longueur > crate::MAX_ECHANTILLON {
            continue;
        }
        let instant = f.pts.map_or(0, |p| ecart(p, premier));
        let suite = suivant.and_then(|(p, fin)| u32::try_from(fin.saturating_sub(p)).ok().filter(|&l| l <= crate::MAX_ECHANTILLON).map(|l| (p, l)));
        piste.cles.push(Cle { numero: if echantillonner { 0 } else { rang }, position: f.position, longueur, instant, description: 1, suite, coupe: None });
    }
    // Durée : jusqu'au dernier PTS, avec le décalage des PTS recousus.
    let decalage = recoudre(&mut piste.cles, 90_000);
    let fin = dernier_pts.map_or(0, |d| ecart(d, premier) + decalage);
    piste.duree = fin.max(piste.cles.iter().map(|c| c.instant).max().unwrap_or(0)).max(0) as u64;
    let mut d = Description::nouvelle(etat.codec, format);
    d.config = etat.config;
    piste.descriptions.push(d);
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
    fn paquets_et_pes() {
        let mut p = vec![0x47, 0x41, 0x00, 0x10];
        p.extend_from_slice(&[0, 0, 1, 0xE0, 0, 0, 0x80, 0x80, 5, 0x21, 0, 0x01, 0, 0x03]);
        p.extend_from_slice(&[0, 0, 0, 1, 0x09, 0xF0]);
        p.resize(188, 0xFF);
        let pq = paquet(&p).unwrap();
        assert_eq!((pq.pid, pq.debut), (0x100, true));
        let (sid, pts, n) = entete_pes(pq.charge).unwrap();
        assert_eq!((sid, pts, n), (0xE0, Some(1), 14));
        let e = extraire(&p, 0x100, 188, 0).unwrap();
        assert_eq!(&e[..6], &[0, 0, 0, 1, 0x09, 0xF0]);
        assert!(extraire(&p, 0x101, 188, 0).is_err());
        assert_eq!(ecart(5, (1 << 33) - 5), 10);
        assert_eq!(ecart(0, 10), -10);
    }
}

//! Index d'un fichier MP4, MOV ou 3GP (ISO/IEC 14496-12, QuickTime) : piste
//! vidéo, descriptions des échantillons, images clés avec leur position, leur
//! longueur et leur instant. Rien n'est décodé ici.
//!
//! Tout est borné avant d'être lu ou réservé : taille de `moov`, nombre
//! d'échantillons, nombre d'images clés retenues. Une table incohérente
//! (échantillon hors du fichier, compteurs contradictoires) est une erreur, pas
//! une approximation.
//!
//! MP4 fragmenté (ISO/IEC 14496-12, § 8.8 : enregistreurs, captures d'écran,
//! téléchargements DASH) : les échantillons sont décrits par les fragments
//! (`moof` : `tfhd`, `tfdt`, `trun`), avec les valeurs par défaut de
//! `mvex/trex`. Une image clé est un échantillon dont les drapeaux ne disent
//! pas « non synchronisé » ; sans drapeaux, ses premiers octets tranchent.
//! Les échantillons de `moov` (fichiers hybrides) viennent d'abord. Au-delà de
//! `MAX_FRAGMENTS` fragments, `MAX_FRAGMENTS` fragments répartis sur le
//! fichier sont lus (`Piste::echantillonne`).

use crate::index::{Cle, Conteneur, Description, Index, Piste, Recueil, Temps, MAX_CLES};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Taille maximale de la boîte `moov` lue en mémoire.
pub const MAX_MOOV: u64 = 256 << 20;
/// Nombre maximal d'échantillons d'une piste.
pub const MAX_ECHANTILLONS: u64 = 50_000_000;
/// Nombre maximal de boîtes parcourues au premier niveau du fichier (un
/// fichier fragmenté en a deux par fragment).
const MAX_BOITES: u32 = 4_000_000;
/// Fragments (`moof`) lus au plus ; au-delà, des fragments répartis.
pub const MAX_FRAGMENTS: usize = 200_000;
/// Taille maximale d'une boîte `moof` lue en mémoire.
const MAX_MOOF: u64 = 64 << 20;

/// Une boîte : son type et son contenu (sans l'en-tête).
#[derive(Clone, Copy)]
pub struct Boite<'a> {
    pub kind: [u8; 4],
    pub corps: &'a [u8],
}

/// Boîtes filles successives d'un contenu.
pub struct Boites<'a> {
    reste: &'a [u8],
}

pub fn boites(data: &[u8]) -> Boites<'_> {
    Boites { reste: data }
}

impl<'a> Iterator for Boites<'a> {
    type Item = Result<Boite<'a>, Erreur>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reste.len() < 8 {
            return None; // octets de bourrage en fin de boîte : tolérés
        }
        let size = u32::from_be_bytes([self.reste[0], self.reste[1], self.reste[2], self.reste[3]]) as u64;
        let kind = [self.reste[4], self.reste[5], self.reste[6], self.reste[7]];
        let (entete, total) = match size {
            0 => (8, self.reste.len() as u64),
            1 => {
                if self.reste.len() < 16 {
                    self.reste = &[];
                    return Some(Err(Erreur::Incoherent("boîte tronquée")));
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.reste[8..16]);
                (16, u64::from_be_bytes(b))
            }
            n => (8, n),
        };
        if total < entete || total > self.reste.len() as u64 {
            self.reste = &[];
            return Some(Err(Erreur::Incoherent("boîte qui dépasse son parent")));
        }
        let total = total as usize;
        let corps = &self.reste[entete as usize..total];
        self.reste = &self.reste[total..];
        Some(Ok(Boite { kind, corps }))
    }
}

/// Première fille du type demandé.
fn fille<'a>(data: &'a [u8], kind: &[u8; 4]) -> Result<Option<&'a [u8]>, Erreur> {
    for b in boites(data) {
        let b = b?;
        if &b.kind == kind {
            return Ok(Some(b.corps));
        }
    }
    Ok(None)
}

fn be16(d: &[u8], at: usize) -> Result<u16, Erreur> {
    d.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or(Erreur::Incoherent("champ hors de sa boîte"))
}

fn be32(d: &[u8], at: usize) -> Result<u32, Erreur> {
    d.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok_or(Erreur::Incoherent("champ hors de sa boîte"))
}

fn be64(d: &[u8], at: usize) -> Result<u64, Erreur> {
    let b = d.get(at..at + 8).ok_or(Erreur::Incoherent("champ hors de sa boîte"))?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(u64::from_be_bytes(a))
}

/// Orientation d'affichage, tirée de la matrice de `tkhd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Orientation {
    #[default]
    Normale,
    /// Rotation de 90° dans le sens des aiguilles d'une montre.
    Droite,
    Demi,
    /// Rotation de 90° dans le sens inverse.
    Gauche,
    MiroirHorizontal,
    MiroirVertical,
    /// Transposition : rotation à droite puis miroir horizontal.
    Transposee,
    /// Anti-transposition : rotation à droite puis miroir vertical.
    AntiTransposee,
}

impl Orientation {
    /// Matrice `a b u c d v x y w` (16.16 et 2.30), sens ISO/IEC 14496-12 :
    /// x' = a·x + c·y, y' = b·x + d·y, l'axe y vers le bas. `None` : angle
    /// qui n'est pas un multiple de 90°.
    fn de_matrice(m: &[i32; 9]) -> Option<Orientation> {
        let s = |v: i32| -> Option<i8> {
            // En i64 : `abs` de i32::MIN déborderait (trouvé par le fuzzing).
            const UN: i64 = 1 << 16;
            const TOL: i64 = 1 << 10;
            let v = v as i64;
            if v.abs() < TOL {
                Some(0)
            } else if (v - UN).abs() < TOL {
                Some(1)
            } else if (v + UN).abs() < TOL {
                Some(-1)
            } else {
                None
            }
        };
        Some(match (s(m[0])?, s(m[1])?, s(m[3])?, s(m[4])?) {
            (1, 0, 0, 1) => Orientation::Normale,
            (0, 1, -1, 0) => Orientation::Droite,
            (-1, 0, 0, -1) => Orientation::Demi,
            (0, -1, 1, 0) => Orientation::Gauche,
            (-1, 0, 0, 1) => Orientation::MiroirHorizontal,
            (1, 0, 0, -1) => Orientation::MiroirVertical,
            (0, 1, 1, 0) => Orientation::Transposee,
            (0, -1, -1, 0) => Orientation::AntiTransposee,
            _ => return None,
        })
    }

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn depuis_code(c: u8) -> Orientation {
        match c {
            1 => Orientation::Droite,
            2 => Orientation::Demi,
            3 => Orientation::Gauche,
            4 => Orientation::MiroirHorizontal,
            5 => Orientation::MiroirVertical,
            6 => Orientation::Transposee,
            7 => Orientation::AntiTransposee,
            _ => Orientation::Normale,
        }
    }
}

/// Trouve `moov` au premier niveau du fichier et lit sa piste vidéo.
pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let taille = src.taille();
    let mut pos = 0u64;
    let mut moov = None;
    let mut ftyp = false;
    let mut moof = false;
    let mut moofs: Vec<(u64, u64)> = Vec::new();
    let mut n = 0;
    while pos.saturating_add(8) <= taille {
        n += 1;
        if n > MAX_BOITES {
            return Err(Erreur::Incoherent("trop de boîtes au premier niveau"));
        }
        let mut h = [0u8; 16];
        let avail = (taille - pos).min(16) as usize;
        src.lire(pos, &mut h[..avail]).map_err(Erreur::Lecture)?;
        let size = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as u64;
        let kind = [h[4], h[5], h[6], h[7]];
        let (entete, total) = match size {
            0 => (8, taille - pos),
            1 if avail >= 16 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&h[8..16]);
                (16, u64::from_be_bytes(b))
            }
            1 => return Err(Erreur::Incoherent("boîte tronquée")),
            s => (8, s),
        };
        if total < entete {
            return Err(Erreur::Incoherent("boîte de taille impossible"));
        }
        if n == 1 && !matches!(&kind, b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"pnot" | b"styp" | b"sidx" | b"moof") {
            return Err(Erreur::PasMp4);
        }
        match &kind {
            b"ftyp" => ftyp = true,
            b"moof" => {
                moof = true;
                moofs.push((pos, total));
            }
            b"moov" if moov.is_none() => {
                let longueur = total - entete;
                if longueur > MAX_MOOV {
                    return Err(Erreur::TropGrand("boîte moov"));
                }
                let fin = pos.checked_add(total).ok_or(Erreur::Incoherent("boîte moov"))?;
                if fin > taille {
                    return Err(Erreur::Incoherent("boîte moov tronquée"));
                }
                let mut corps = vec![0u8; longueur as usize];
                src.lire(pos + entete, &mut corps).map_err(Erreur::Lecture)?;
                moov = Some(corps);
            }
            _ => {}
        }
        pos = match pos.checked_add(total) {
            Some(p) => p,
            None => break,
        };
    }
    let _ = ftyp;
    let Some(moov) = moov else {
        // Segment DASH ou CMAF sans son segment d'initialisation.
        return Err(if moof { Erreur::Fragmente } else { Erreur::SansIndex });
    };
    let mvex = fille(&moov, b"mvex")?;
    let frag = Fragments { src, moofs: &moofs, trex: mvex.map(trex).unwrap_or_default(), duree: mvex.and_then(mehd) };
    let mut premiere_erreur = None;
    for b in boites(&moov) {
        let b = b?;
        if &b.kind != b"trak" {
            continue;
        }
        match piste(b.corps, taille, &frag) {
            Ok(Some(p)) => return Ok(Index { piste: p, fragmente: mvex.is_some() || moof }),
            Ok(None) => {}
            Err(e) => {
                premiere_erreur.get_or_insert(e);
            }
        }
    }
    Err(premiere_erreur.unwrap_or(if mvex.is_some() || moof { Erreur::Fragmente } else { Erreur::SansPisteVideo }))
}

/// Valeurs par défaut d'une piste fragmentée (`trex`).
#[derive(Clone, Copy, Default, Debug)]
struct Defauts {
    description: u32,
    duree: u32,
    taille: u32,
    drapeaux: Option<u32>,
}

/// Fragments d'un fichier et ce que `mvex` en dit.
struct Fragments<'a> {
    src: &'a dyn Lecture,
    /// (position, taille) des boîtes `moof`.
    moofs: &'a [(u64, u64)],
    /// `trex` par identifiant de piste.
    trex: Vec<(u32, Defauts)>,
    /// Durée du film fragmenté (`mehd`), en unités du film.
    duree: Option<u64>,
}

fn trex(mvex: &[u8]) -> Vec<(u32, Defauts)> {
    let mut out = Vec::new();
    for b in boites(mvex).map_while(Result::ok) {
        if &b.kind == b"trex" && b.corps.len() >= 24 {
            let v = |at| be32(b.corps, at).unwrap_or(0);
            out.push((v(4), Defauts { description: v(8), duree: v(12), taille: v(16), drapeaux: Some(v(20)) }));
        }
    }
    out
}

fn mehd(mvex: &[u8]) -> Option<u64> {
    let m = fille(mvex, b"mehd").ok()??;
    match m.first() {
        Some(1) => be64(m, 4).ok(),
        _ => be32(m, 4).ok().map(u64::from),
    }
}

/// Une image clé d'un fragment, avant numérotation.
#[derive(Clone, Copy)]
struct VueFragment {
    numero: u32,
    position: u64,
    longueur: u32,
    instant: i64,
    description: u32,
    suite: Option<(u64, u32)>,
}

/// Échantillons des fragments de la piste `id` : images clés, nombre
/// d'échantillons, images clés hors du fichier, échantillonné ou non.
struct LusFragments {
    cles: Vec<Cle>,
    echantillons: u32,
    hors_fichier: u32,
    echantillonne: bool,
    pas: u32,
    sans_tfdt: bool,
    fin: i64,
}

impl Fragments<'_> {
    fn lire(&self, id: u32, dts_initial: i64, numero_initial: u32, codec: Codec, descriptions: u32) -> Result<LusFragments, Erreur> {
        let taille = self.src.taille();
        let defauts = self.trex.iter().find(|(t, _)| *t == id).map(|t| t.1).unwrap_or(Defauts { description: 1, ..Defauts::default() });
        let choisis: Vec<(u64, u64)> = if self.moofs.len() > MAX_FRAGMENTS {
            (0..MAX_FRAGMENTS).map(|k| self.moofs[k * self.moofs.len() / MAX_FRAGMENTS]).collect()
        } else {
            self.moofs.to_vec()
        };
        let echantillonne = choisis.len() < self.moofs.len();
        let mut recueil: Recueil<VueFragment> = Recueil::default();
        let mut dts = dts_initial;
        let mut numero = numero_initial;
        let mut hors_fichier = 0u32;
        let mut sans_tfdt = false;
        let mut attente: Option<u64> = None;
        let mut vus = 0u64;
        for &(pos, total) in &choisis {
            if total > MAX_MOOF {
                return Err(Erreur::TropGrand("boîte moof"));
            }
            let moof = lire_au_plus(self.src, pos, total as usize)?;
            let entete = if be32(&moof, 0)? == 1 { 16 } else { 8 };
            let corps = moof.get(entete..).unwrap_or(&[]);
            // Fin des données de la piste précédente du fragment : base par
            // défaut de la suivante.
            let mut base_suivante = pos;
            for traf in boites(corps) {
                let traf = traf?;
                if &traf.kind != b"traf" {
                    continue;
                }
                let tfhd = fille(traf.corps, b"tfhd")?.ok_or(Erreur::Incoherent("traf sans tfhd"))?;
                let drapeaux = be32(tfhd, 0)? & 0xFF_FFFF;
                let piste = be32(tfhd, 4)?;
                let mut at = 8;
                let mut base = if drapeaux & 0x02_0000 != 0 { pos } else { base_suivante };
                if drapeaux & 0x01 != 0 {
                    base = be64(tfhd, at)?;
                    at += 8;
                }
                let mut d = defauts;
                if piste != id {
                    if let Some(t) = self.trex.iter().find(|(t, _)| *t == piste) {
                        d = t.1;
                    }
                }
                if drapeaux & 0x02 != 0 {
                    d.description = be32(tfhd, at)?;
                    at += 4;
                }
                if drapeaux & 0x08 != 0 {
                    d.duree = be32(tfhd, at)?;
                    at += 4;
                }
                if drapeaux & 0x10 != 0 {
                    d.taille = be32(tfhd, at)?;
                    at += 4;
                }
                if drapeaux & 0x20 != 0 {
                    d.drapeaux = Some(be32(tfhd, at)?);
                }
                if piste == id {
                    match fille(traf.corps, b"tfdt")? {
                        Some(t) => dts = if t.first() == Some(&1) { be64(t, 4)? as i64 } else { be32(t, 4)? as i64 },
                        None => sans_tfdt = true,
                    }
                }
                let mut fin_donnees = base;
                for trun in boites(traf.corps) {
                    let trun = trun?;
                    if &trun.kind != b"trun" {
                        continue;
                    }
                    let t = trun.corps;
                    let version = *t.first().ok_or(Erreur::Incoherent("trun vide"))?;
                    let f = be32(t, 0)? & 0xFF_FFFF;
                    let n = be32(t, 4)?;
                    let mut at = 8;
                    let mut position = fin_donnees;
                    if f & 0x01 != 0 {
                        position = base.wrapping_add(be32(t, at)? as i32 as i64 as u64);
                        at += 4;
                    }
                    let mut premiers = None;
                    if f & 0x04 != 0 {
                        premiers = Some(be32(t, at)?);
                        at += 4;
                    }
                    // Échantillons de toutes les pistes parcourus au plus.
                    vus += n as u64;
                    if vus > 2 * MAX_ECHANTILLONS {
                        return Err(Erreur::TropGrand("nombre d'échantillons des fragments"));
                    }
                    let par = 4 * ((f & 0x100 != 0) as usize + (f & 0x200 != 0) as usize + (f & 0x400 != 0) as usize + (f & 0x800 != 0) as usize);
                    if (n as u64).saturating_mul(par as u64) > t.len().saturating_sub(at) as u64 {
                        return Err(Erreur::Incoherent("trun plus longue que sa boîte"));
                    }
                    for k in 0..n {
                        let mut duree = d.duree;
                        let mut longueur = d.taille;
                        let mut fl = d.drapeaux;
                        let mut decalage = 0i64;
                        if f & 0x100 != 0 {
                            duree = be32(t, at)?;
                            at += 4;
                        }
                        if f & 0x200 != 0 {
                            longueur = be32(t, at)?;
                            at += 4;
                        }
                        if f & 0x400 != 0 {
                            fl = Some(be32(t, at)?);
                            at += 4;
                        } else if k == 0 && premiers.is_some() {
                            fl = premiers;
                        }
                        if f & 0x800 != 0 {
                            let v = be32(t, at)?;
                            decalage = if version == 0 { v as i64 } else { v as i32 as i64 };
                            at += 4;
                        }
                        if piste == id {
                            numero = numero.saturating_add(1);
                            if let Some(a) = attente.take() {
                                if let Some(v) = recueil.retenues.last_mut().filter(|v| v.position == a) {
                                    v.suite = Some((position, longueur));
                                }
                            }
                            let cle = match fl {
                                Some(fl) => fl & 0x1_0000 == 0,
                                None => longueur > 0 && position.checked_add(longueur as u64).is_some_and(|e| e <= taille) && cle_d_apres_donnees(self.src, position, longueur, codec)?,
                            };
                            if cle && longueur > 0 {
                                if position.checked_add(longueur as u64).is_none_or(|e| e > taille) {
                                    hors_fichier = hors_fichier.saturating_add(1);
                                } else if d.description == 0 || d.description > descriptions {
                                    return Err(Erreur::Incoherent("échantillon sans description"));
                                } else {
                                    recueil.ajouter(VueFragment { numero, position, longueur, instant: dts.saturating_add(decalage), description: d.description, suite: None });
                                    attente = Some(position);
                                }
                            }
                            dts = dts.saturating_add(duree as i64);
                        }
                        position = position.saturating_add(longueur as u64);
                    }
                    fin_donnees = position;
                }
                base_suivante = fin_donnees;
            }
        }
        let cles = recueil
            .retenues
            .iter()
            .map(|v| Cle { numero: if echantillonne { 0 } else { v.numero }, position: v.position, longueur: v.longueur, instant: v.instant, description: v.description, suite: v.suite, coupe: None })
            .collect();
        Ok(LusFragments { cles, echantillons: numero - numero_initial, hors_fichier, echantillonne, pas: recueil.pas, sans_tfdt, fin: dts })
    }
}

/// Image clé ou non, d'après ses premiers octets (échantillon sans drapeaux).
fn cle_d_apres_donnees(src: &dyn Lecture, position: u64, longueur: u32, codec: Codec) -> Result<bool, Erreur> {
    let tete = lire_au_plus(src, position, (longueur as usize).min(4096))?;
    Ok(crate::flux::est_cle(codec, &tete).unwrap_or(false))
}

/// Lit une piste ; `None` si ce n'est pas une piste vidéo avec des échantillons
/// (dans `moov` ou dans les fragments).
fn piste(trak: &[u8], taille_fichier: u64, frag: &Fragments) -> Result<Option<Piste>, Erreur> {
    let Some(mdia) = fille(trak, b"mdia")? else { return Ok(None) };
    let Some(hdlr) = fille(mdia, b"hdlr")? else { return Ok(None) };
    // « pict » : suite d'images HEIF (AVIF `avis`), que ffmpeg lit comme une vidéo.
    if !matches!(hdlr.get(8..12), Some(b"vide" | b"pict")) {
        return Ok(None);
    }
    let tkhd = fille(trak, b"tkhd")?.ok_or(Erreur::Incoherent("piste sans tkhd"))?;
    let (id, matrice_at) = match tkhd.first() {
        Some(1) => (be32(tkhd, 20)?, 52),
        _ => (be32(tkhd, 12)?, 40),
    };
    let mut m = [0i32; 9];
    for (i, v) in m.iter_mut().enumerate() {
        *v = be32(tkhd, matrice_at + 4 * i)? as i32;
    }
    let (orientation, orientation_ignoree) = match Orientation::de_matrice(&m) {
        Some(o) => (o, false),
        None => (Orientation::Normale, true),
    };
    let mdhd = fille(mdia, b"mdhd")?.ok_or(Erreur::Incoherent("piste sans mdhd"))?;
    let (echelle, duree) = match mdhd.first() {
        Some(1) => (be32(mdhd, 20)?, be64(mdhd, 24)?),
        _ => (be32(mdhd, 12)?, be32(mdhd, 16)? as u64),
    };
    if echelle == 0 {
        return Err(Erreur::Incoherent("échelle de temps nulle"));
    }
    let minf = fille(mdia, b"minf")?.ok_or(Erreur::Incoherent("piste sans minf"))?;
    let stbl = fille(minf, b"stbl")?.ok_or(Erreur::Incoherent("piste sans stbl"))?;
    let descriptions = stsd(fille(stbl, b"stsd")?.ok_or(Erreur::Incoherent("piste sans stsd"))?)?;
    let tables = Tables::lire(stbl)?;
    if tables.echantillons == 0 && frag.moofs.is_empty() {
        return Ok(None);
    }
    let (mut cles, mut pas, mut hors_fichier) = tables.cles(taille_fichier, descriptions.len() as u32)?;
    let mut p = Piste::nouvelle(Conteneur::Mp4, id, echelle);
    p.duree = duree;
    p.orientation = orientation;
    p.orientation_ignoree = orientation_ignoree;
    p.echantillons = tables.echantillons;
    p.toutes_cles = tables.stss.is_none() && frag.moofs.is_empty();
    if !frag.moofs.is_empty() {
        // Les fragments suivent les échantillons de `moov`.
        let lus = frag.lire(id, tables.fin_dts()?, tables.echantillons, descriptions[0].codec, descriptions.len() as u32)?;
        if lus.echantillons == 0 && tables.echantillons == 0 {
            return Ok(None);
        }
        cles.extend(lus.cles);
        hors_fichier = hors_fichier.saturating_add(lus.hors_fichier);
        pas = pas.max(lus.pas);
        p.echantillons = p.echantillons.saturating_add(lus.echantillons);
        if lus.echantillonne {
            p.echantillonne = true;
            p.echantillons = 0;
            if lus.sans_tfdt {
                // Instants cumulés sur des fragments disjoints : faux ; on les
                // estime d'après la position, sur la durée annoncée.
                p.temps = Temps::Position;
                let total = frag.duree.map(|d| d as i64).unwrap_or(lus.fin).max(1);
                let t = frag.src.taille().max(1);
                for c in &mut cles {
                    c.instant = ((c.position as u128 * total as u128) / t as u128) as i64;
                }
            }
        }
        // Durée : celle de `mdhd` ne couvre souvent que `moov` (fichier
        // hybride) ou rien ; la fin du dernier fragment lu, si elle va plus loin.
        if p.duree == u32::MAX as u64 || p.duree == u64::MAX || (!lus.echantillonne && (lus.fin.max(0) as u64) > p.duree) {
            p.duree = lus.fin.max(0) as u64;
        }
        if cles.len() as u64 > MAX_CLES {
            let k = (cles.len() as u64).div_ceil(MAX_CLES) as usize;
            cles = cles.into_iter().step_by(k).collect();
            pas = pas.saturating_mul(k as u32);
        }
    }
    p.descriptions = descriptions;
    p.pas = pas;
    p.cles = cles;
    p.hors_fichier = hors_fichier;
    Ok(Some(p))
}

/// Entrées de `stsd` (VisualSampleEntry, même disposition dans QuickTime).
fn stsd(corps: &[u8]) -> Result<Vec<Description>, Erreur> {
    let n = be32(corps, 4)?;
    let mut out = Vec::new();
    for b in boites(corps.get(8..).unwrap_or(&[])).take(n.min(64) as usize) {
        let b = b?;
        let mut d = Description::nouvelle(crate::codec(&b.kind), crate::quatre(&b.kind));
        if d.codec == Codec::ProRes {
            // Profondeur du décodeur selon le code (ap4h, ap4x : 12 bits).
            d.config = b.kind.to_vec();
        }
        // 6 réservés, 2 index de référence, 16 prédéfinis, largeur, hauteur…
        d.largeur = be16(b.corps, 24).unwrap_or(0);
        d.hauteur = be16(b.corps, 26).unwrap_or(0);
        if d.codec == Codec::Cinepak {
            // Profondeur (74), table de couleurs (76, puis la table) : palette.
            d.config = crate::cinepak::config_qt(b.corps);
        }
        if let Some(filles) = b.corps.get(78..) {
            for f in boites(filles) {
                let Ok(f) = f else { break }; // extension mal formée : la description reste utilisable
                match &f.kind {
                    b"hvcC" if d.codec == Codec::Hevc => d.config = f.corps.to_vec(),
                    b"avcC" if d.codec == Codec::H264 => d.config = f.corps.to_vec(),
                    b"av1C" if d.codec == Codec::Av1 => d.config = f.corps.to_vec(),
                    // dvc1 : profil et niveau, 6 octets, puis en-tête de séquence et point d'entrée.
                    b"dvc1" if d.codec == Codec::Vc1 && f.corps.len() > 7 && f.corps[0] & 0xF0 == 0xC0 => d.config = f.corps[7..].to_vec(),
                    b"esds" if matches!(d.codec, Codec::Mpeg4 | Codec::Mpeg2) => {
                        if let Some((objet, dsi)) = esds(f.corps) {
                            d.codec = match objet {
                                0x20 => Codec::Mpeg4,
                                0x60..=0x65 | 0x6A => Codec::Mpeg2,
                                0x6C => Codec::Mjpeg,
                                _ => Codec::NonCouvert("MPEG-4 Systems : objet vidéo inconnu"),
                            };
                            d.config = dsi;
                        }
                    }
                    b"colr" => d.colr = Some(f.corps.to_vec()),
                    b"pasp" if f.corps.len() >= 8 => {
                        let (h, v) = (be32(f.corps, 0)?, be32(f.corps, 4)?);
                        if h > 0 && v > 0 {
                            d.pasp = Some((h, v));
                        }
                    }
                    _ => {}
                }
            }
        }
        out.push(d);
    }
    if out.is_empty() {
        return Err(Erreur::Incoherent("stsd sans description"));
    }
    Ok(out)
}

/// Descripteur MPEG-4 (ISO/IEC 14496-1) : étiquette, contenu.
fn descripteur(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let mut n = 0usize;
    let mut i = 1;
    loop {
        let b = *d.get(i)?;
        n = (n << 7) | (b & 0x7F) as usize;
        i += 1;
        if b & 0x80 == 0 || i > 4 {
            break;
        }
    }
    let contenu = d.get(i..i.checked_add(n)?)?;
    Some((tag, contenu, &d[i + n..]))
}

/// `esds` : objectTypeIndication et DecoderSpecificInfo (en-tête VOL du
/// MPEG-4 Part 2, ou rien).
fn esds(corps: &[u8]) -> Option<(u8, Vec<u8>)> {
    let (tag, es, _) = descripteur(corps.get(4..)?)?;
    if tag != 3 {
        return None;
    }
    // ES_ID, drapeaux, et ce qu'ils annoncent.
    let drapeaux = *es.get(2)?;
    let mut i = 3;
    if drapeaux & 0x80 != 0 {
        i += 2;
    }
    if drapeaux & 0x40 != 0 {
        i += 1 + *es.get(i)? as usize;
    }
    if drapeaux & 0x20 != 0 {
        i += 2;
    }
    let mut reste = es.get(i..)?;
    while let Some((tag, contenu, suite)) = descripteur(reste) {
        if tag == 4 {
            let objet = *contenu.first()?;
            let dsi = contenu.get(13..).and_then(descripteur).filter(|d| d.0 == 5).map(|d| d.1.to_vec()).unwrap_or_default();
            return Some((objet, dsi));
        }
        reste = suite;
    }
    None
}

/// Tables d'échantillons de `stbl`, lues en place (rien n'est recopié).
struct Tables<'a> {
    echantillons: u32,
    /// Taille commune, ou table `stsz` (4 octets) / `stz2` (4, 8 ou 16 bits).
    taille_fixe: u32,
    tailles: &'a [u8],
    bits_taille: u8,
    stsc: &'a [u8],
    nb_stsc: u32,
    chunks: &'a [u8],
    nb_chunks: u32,
    chunks64: bool,
    stts: &'a [u8],
    nb_stts: u32,
    ctts: Option<(&'a [u8], u32)>,
    stss: Option<(&'a [u8], u32)>,
}

/// Table d'un `FullBox` : nombre d'entrées (au décalage `at`), entrées qui suivent.
fn table(corps: &[u8], at: usize, entree: usize) -> Result<(&[u8], u32), Erreur> {
    let n = be32(corps, at)?;
    let debut = at + 4;
    let besoin = (n as u64).checked_mul(entree as u64).ok_or(Erreur::Incoherent("table démesurée"))?;
    let reste = corps.get(debut..).unwrap_or(&[]);
    if besoin > reste.len() as u64 {
        return Err(Erreur::Incoherent("table plus longue que sa boîte"));
    }
    Ok((&reste[..besoin as usize], n))
}

impl<'a> Tables<'a> {
    fn lire(stbl: &'a [u8]) -> Result<Tables<'a>, Erreur> {
        let (taille_fixe, tailles, bits_taille, echantillons) = if let Some(stsz) = fille(stbl, b"stsz")? {
            let fixe = be32(stsz, 4)?;
            let n = be32(stsz, 8)?;
            if fixe != 0 {
                (fixe, &[][..], 32, n)
            } else {
                let (t, n) = table(stsz, 8, 4)?;
                (0, t, 32, n)
            }
        } else if let Some(stz2) = fille(stbl, b"stz2")? {
            let bits = *stz2.get(7).ok_or(Erreur::Incoherent("stz2 tronquée"))?;
            if !matches!(bits, 4 | 8 | 16) {
                return Err(Erreur::Incoherent("stz2 : taille de champ inconnue"));
            }
            let n = be32(stz2, 8)?;
            let octets = (n as u64 * bits as u64).div_ceil(8);
            let reste = stz2.get(12..).unwrap_or(&[]);
            if octets > reste.len() as u64 {
                return Err(Erreur::Incoherent("stz2 plus longue que sa boîte"));
            }
            (0, &reste[..octets as usize], bits, n)
        } else {
            return Err(Erreur::Incoherent("piste sans table des tailles"));
        };
        if echantillons as u64 > MAX_ECHANTILLONS {
            return Err(Erreur::TropGrand("nombre d'échantillons"));
        }
        let (stsc, nb_stsc) = table(fille(stbl, b"stsc")?.ok_or(Erreur::Incoherent("piste sans stsc"))?, 4, 12)?;
        let (chunks, nb_chunks, chunks64) = if let Some(co64) = fille(stbl, b"co64")? {
            let (t, n) = table(co64, 4, 8)?;
            (t, n, true)
        } else {
            let stco = fille(stbl, b"stco")?.ok_or(Erreur::Incoherent("piste sans table des blocs"))?;
            let (t, n) = table(stco, 4, 4)?;
            (t, n, false)
        };
        let (stts, nb_stts) = table(fille(stbl, b"stts")?.ok_or(Erreur::Incoherent("piste sans stts"))?, 4, 8)?;
        let ctts = match fille(stbl, b"ctts")? {
            Some(c) => Some(table(c, 4, 8)?),
            None => None,
        };
        let stss = match fille(stbl, b"stss")? {
            Some(s) => Some(table(s, 4, 4)?),
            None => None,
        };
        Ok(Tables { echantillons, taille_fixe, tailles, bits_taille, stsc, nb_stsc, chunks, nb_chunks, chunks64, stts, nb_stts, ctts, stss })
    }

    fn taille(&self, i: u32) -> u32 {
        if self.taille_fixe != 0 {
            return self.taille_fixe;
        }
        let i = i as usize;
        match self.bits_taille {
            32 => u32::from_be_bytes([self.tailles[4 * i], self.tailles[4 * i + 1], self.tailles[4 * i + 2], self.tailles[4 * i + 3]]),
            16 => u16::from_be_bytes([self.tailles[2 * i], self.tailles[2 * i + 1]]) as u32,
            8 => self.tailles[i] as u32,
            _ => {
                let b = self.tailles[i / 2];
                if i.is_multiple_of(2) { (b >> 4) as u32 } else { (b & 0x0F) as u32 }
            }
        }
    }

    fn chunk(&self, i: u32) -> u64 {
        let i = i as usize;
        if self.chunks64 {
            let mut a = [0u8; 8];
            a.copy_from_slice(&self.chunks[8 * i..8 * i + 8]);
            u64::from_be_bytes(a)
        } else {
            u32::from_be_bytes([self.chunks[4 * i], self.chunks[4 * i + 1], self.chunks[4 * i + 2], self.chunks[4 * i + 3]]) as u64
        }
    }

    /// Parcourt tous les échantillons une fois et retient les images clés.
    fn cles(&self, taille_fichier: u64, descriptions: u32) -> Result<(Vec<Cle>, u32, u32), Erreur> {
        let total_cles = match self.stss {
            Some((_, n)) => n as u64,
            None => self.echantillons as u64,
        };
        let pas = total_cles.div_ceil(MAX_CLES).max(1) as u32;
        let mut cles: Vec<Cle> = Vec::with_capacity(total_cles.min(MAX_CLES) as usize);
        let mut rang_cle = 0u64; // rang parmi les images clés, pour le pas
        let mut hors_fichier = 0u32;

        let mut s = 0u32; // index d'échantillon (0..)
        let mut dts: i64 = 0;
        let (mut stts_i, mut stts_reste, mut stts_delta) = (0u32, 0u32, 0u32);
        let (mut ctts_i, mut ctts_reste, mut ctts_val) = (0u32, 0u32, 0i32);
        let mut stss_i = 0u32;
        let mut prochaine_cle = self.prochaine_cle(&mut stss_i)?;

        let mut stsc_i = 0u32;
        let mut chunk = 0u32; // index de bloc (0..)
        let mut attente: Option<usize> = None; // image clé qui attend l'échantillon suivant
        while s < self.echantillons && chunk < self.nb_chunks {
            // Entrée de stsc qui couvre ce bloc.
            while stsc_i + 1 < self.nb_stsc && (self.stsc_premier(stsc_i + 1)? as u64) <= chunk as u64 + 1 {
                stsc_i += 1;
            }
            if self.nb_stsc == 0 {
                return Err(Erreur::Incoherent("stsc vide"));
            }
            let par_bloc = be32(self.stsc, stsc_i as usize * 12 + 4)?;
            let description = be32(self.stsc, stsc_i as usize * 12 + 8)?;
            if par_bloc as u64 > MAX_ECHANTILLONS {
                return Err(Erreur::Incoherent("stsc : bloc démesuré"));
            }
            let mut pos = self.chunk(chunk);
            for _ in 0..par_bloc {
                if s >= self.echantillons {
                    break;
                }
                let longueur = self.taille(s);
                // Instant de décodage (stts) et décalage de présentation (ctts).
                while stts_reste == 0 && stts_i < self.nb_stts {
                    stts_reste = be32(self.stts, stts_i as usize * 8)?;
                    stts_delta = be32(self.stts, stts_i as usize * 8 + 4)?;
                    stts_i += 1;
                }
                if let Some((ctts, nb)) = self.ctts {
                    while ctts_reste == 0 && ctts_i < nb {
                        ctts_reste = be32(ctts, ctts_i as usize * 8)?;
                        ctts_val = be32(ctts, ctts_i as usize * 8 + 4)? as i32;
                        ctts_i += 1;
                    }
                }
                let numero = s + 1;
                if let Some(i) = attente.take() {
                    cles[i].suite = Some((pos, longueur));
                }
                let est_cle = match prochaine_cle {
                    None => self.stss.is_none(),
                    Some(k) => k == numero,
                };
                if est_cle {
                    if rang_cle.is_multiple_of(pas as u64) {
                        if description == 0 || description > descriptions {
                            return Err(Erreur::Incoherent("échantillon sans description"));
                        }
                        if pos.checked_add(longueur as u64).is_none_or(|fin| fin > taille_fichier) {
                            hors_fichier = hors_fichier.saturating_add(1);
                        } else {
                            let decalage = if ctts_reste > 0 { ctts_val as i64 } else { 0 };
                            cles.push(Cle { numero, position: pos, longueur, instant: dts.saturating_add(decalage), description, suite: None, coupe: None });
                            attente = Some(cles.len() - 1);
                        }
                    }
                    rang_cle += 1;
                    if self.stss.is_some() {
                        prochaine_cle = self.prochaine_cle(&mut stss_i)?;
                    }
                }
                pos = pos.saturating_add(longueur as u64);
                if stts_reste > 0 {
                    stts_reste -= 1;
                    dts = dts.saturating_add(stts_delta as i64);
                }
                ctts_reste = ctts_reste.saturating_sub(1);
                s += 1;
            }
            chunk += 1;
        }
        Ok((cles, pas, hors_fichier))
    }

    /// Instant de décodage qui suit le dernier échantillon (somme de `stts`).
    fn fin_dts(&self) -> Result<i64, Erreur> {
        let mut t = 0i64;
        for i in 0..self.nb_stts {
            let n = be32(self.stts, i as usize * 8)? as i64;
            let d = be32(self.stts, i as usize * 8 + 4)? as i64;
            t = t.saturating_add(n.saturating_mul(d));
        }
        Ok(t)
    }

    fn stsc_premier(&self, i: u32) -> Result<u32, Erreur> {
        be32(self.stsc, i as usize * 12)
    }

    /// Prochain numéro d'image clé de `stss` (croissant, sinon incohérent).
    fn prochaine_cle(&self, i: &mut u32) -> Result<Option<u32>, Erreur> {
        let Some((stss, n)) = self.stss else { return Ok(None) };
        if *i >= n {
            return Ok(Some(0)); // plus aucune : 0 ne correspond à aucun numéro
        }
        let k = be32(stss, *i as usize * 4)?;
        if *i > 0 && k <= be32(stss, (*i as usize - 1) * 4)? {
            return Err(Erreur::Incoherent("stss : numéros non croissants"));
        }
        *i += 1;
        Ok(Some(k))
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn matrices_d_orientation() {
        let un = 1 << 16;
        let m = |a: i32, b: i32, c: i32, d: i32| [a, b, 0, c, d, 0, 0, 0, 1 << 30];
        assert_eq!(Orientation::de_matrice(&m(un, 0, 0, un)), Some(Orientation::Normale));
        assert_eq!(Orientation::de_matrice(&m(0, un, -un, 0)), Some(Orientation::Droite));
        assert_eq!(Orientation::de_matrice(&m(0, -un, un, 0)), Some(Orientation::Gauche));
        assert_eq!(Orientation::de_matrice(&m(-un, 0, 0, -un)), Some(Orientation::Demi));
        // Valeurs extrêmes d'une matrice falsifiée : refusées, sans débordement.
        assert_eq!(Orientation::de_matrice(&m(i32::MIN, 0, 0, i32::MIN)), None);
        assert_eq!(Orientation::de_matrice(&m(i32::MAX, i32::MIN, i32::MIN, i32::MAX)), None);
    }
}

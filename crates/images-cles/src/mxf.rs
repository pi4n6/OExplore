//! Index d'un fichier MXF (SMPTE 377M : caméras professionnelles XDCAM,
//! XAVC, P2, Canon XF, IMX/D-10, montage) : piste image, images et images
//! clés, avec leur place dans le fichier et leur instant. Rien n'est décodé
//! ici.
//!
//! Un MXF est une suite de triplets KLV (clé de 16 octets, longueur BER,
//! valeur). Les images sont des éléments d'essence « image » (GC Picture,
//! CP Picture, GC Compound pour le DV), d'un même numéro de piste :
//!
//! - enveloppées image par image (« frame wrapping », le cas des caméras) :
//!   chaque élément est une image, plage contiguë du fichier ; les codecs
//!   tout intra (DV, D-10, VC-3, ProRes, JPEG 2000) n'ont que des images
//!   clés, les autres (MPEG-2 à GOP long, H.264, HEVC) sont reconnues
//!   d'après leurs premiers octets ;
//! - enveloppées d'un seul tenant (« clip wrapping », OP-Atom) : un seul
//!   élément ; ses images viennent de la table d'index (taille fixe par image,
//!   ou décalage de chacune et drapeau « accès aléatoire »), ou à défaut d'un
//!   découpage du flux élémentaire comme pour un flux brut.
//!
//! Le codec vient des premiers octets de l'image, sinon du label de codage
//! du descripteur. L'instant d'une image est son rang divisé par la cadence
//! (« edit rate ») de la piste. Les triplets sont parcourus (clés et
//! longueurs) jusqu'à `MAX_TRIPLETS`.

use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste, Recueil, Temps};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Triplets parcourus au plus.
pub const MAX_TRIPLETS: u64 = 20_000_000;
/// Taille maximale d'un ensemble de métadonnées lu en mémoire.
const MAX_ENSEMBLE: u64 = 1 << 20;
/// Taille maximale d'un segment d'index lu en mémoire.
const MAX_INDEX: u64 = 64 << 20;
/// Avance d'en-tête (« run-in ») tolérée avant la partition d'en-tête.
const MAX_AVANCE: usize = 65536;
const MAX_RECHERCHE: u64 = 4 << 20;

const PREFIXE: [u8; 4] = [0x06, 0x0E, 0x2B, 0x34];
/// Paquet de partition d'en-tête (octets 0 à 12 ; 13 : genre, 14 : état).
const PARTITION: [u8; 13] = [0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01];
const SEGMENT_INDEX: [u8; 16] = [0x06, 0x0E, 0x2B, 0x34, 0x02, 0x53, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01, 0x10, 0x01, 0x00];

fn be(d: &[u8], at: usize, n: usize) -> u64 {
    d.get(at..at + n).map_or(0, |b| b.iter().fold(0u64, |v, &x| (v << 8) | x as u64))
}

/// Position du paquet de partition d'en-tête (après l'avance éventuelle).
pub fn debut(src: &dyn Lecture) -> Option<u64> {
    let t = lire_au_plus(src, 0, MAX_AVANCE + 16).ok()?;
    let i = t.windows(13).take(MAX_AVANCE).position(|w| w == PARTITION)?;
    (t.get(i + 13) == Some(&0x02)).then_some(i as u64)
}

/// Clé et longueur d'un triplet : (clé, longueur de l'en-tête, longueur de la valeur).
fn triplet(h: &[u8]) -> Option<([u8; 16], usize, u64)> {
    if h.len() < 17 || h[..4] != PREFIXE {
        return None;
    }
    let mut cle = [0u8; 16];
    cle.copy_from_slice(&h[..16]);
    let b = h[16];
    if b & 0x80 == 0 {
        return Some((cle, 17, b as u64));
    }
    let n = (b & 0x7F) as usize;
    if n == 0 || n > 8 || h.len() < 17 + n {
        return None;
    }
    Some((cle, 17 + n, be(h, 17, n)))
}

/// Numéro de piste d'un élément d'essence image (GC Picture 0x15, CP
/// Picture 0x05, GC Compound 0x18 du DV), sinon `None`.
fn element_image(c: &[u8; 16]) -> Option<u32> {
    let essence = c[4] == 0x01 && c[5] == 0x02 && c[6] == 0x01 && c[8..12] == [0x0D, 0x01, 0x03, 0x01];
    (essence && matches!(c[12], 0x05 | 0x15 | 0x18)).then(|| u32::from_be_bytes([c[12], c[13], c[14], c[15]]))
}

/// Ensemble local de métadonnées (clé 06 0E 2B 34 02 53 01 01 0D 01 01 01 01 01 xx 00) : son type.
fn ensemble(c: &[u8; 16]) -> Option<u8> {
    (c[4..8] == [0x02, 0x53, 0x01, 0x01] && c[8..14] == [0x0D, 0x01, 0x01, 0x01, 0x01, 0x01]).then_some(c[14])
}

/// Éléments d'un ensemble local : (étiquette, valeur).
fn elements(d: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        if at + 4 > d.len() {
            return None;
        }
        let t = be(d, at, 2) as u16;
        let n = be(d, at + 2, 2) as usize;
        let v = d.get(at + 4..at + 4 + n)?;
        at += 4 + n;
        Some((t, v))
    })
}

fn rationnel(v: &[u8]) -> Option<(u32, u32)> {
    let (n, d) = (be(v, 0, 4) as u32, be(v, 4, 4) as u32);
    (v.len() >= 8 && n > 0 && d > 0 && n < 1 << 30 && d < 1 << 30).then_some((n, d))
}

/// Codec d'après les premiers octets d'une image.
fn reconnaitre_codec(d: &[u8]) -> Option<Codec> {
    if d.len() >= 4 && (be(d, 0, 4) as u32 & 0xFFFF_FF7F) == 0x1F07_003F {
        return Some(Codec::Dv);
    }
    if d.get(4..8) == Some(b"icpf") {
        return Some(Codec::ProRes);
    }
    if d.starts_with(&[0, 0, 2, 0x80]) && matches!(d.get(4), Some(1..=3)) {
        return Some(Codec::NonCouvert("VC-3 (DNxHD)"));
    }
    if d.starts_with(&[0xFF, 0x4F, 0xFF, 0x51]) {
        return Some(Codec::NonCouvert("JPEG 2000"));
    }
    if d.starts_with(&[0xFF, 0xD8]) {
        return Some(Codec::Mjpeg);
    }
    let zeros = d.iter().take(64).take_while(|&&b| b == 0).count();
    if zeros >= 2 && d.get(zeros) == Some(&1) {
        return crate::unites::devine(d);
    }
    None
}

/// Code QuickTime d'un label ProRes (ffmpeg : `mxf_prores_codec_uls`) :
/// il fixe la profondeur du décodeur (ap4h, ap4x : 12 bits).
fn code_prores(ul: &[u8]) -> Vec<u8> {
    match (ul.get(8..14), ul.get(14)) {
        (Some([0x04, 0x01, 0x02, 0x02, 0x03, 0x06]), Some(&p @ 1..=6)) => [b"apco", b"apcs", b"apcn", b"apch", b"ap4h", b"ap4x"][p as usize - 1].to_vec(),
        _ => Vec::new(),
    }
}

/// Codec d'après le label de codage du descripteur (table de ffmpeg).
fn codec_du_label(ul: &[u8]) -> Codec {
    if ul.len() < 16 || ul[..4] != PREFIXE {
        return Codec::NonCouvert("inconnu");
    }
    match (&ul[8..13], ul[13]) {
        ([0x04, 0x01, 0x02, 0x02, 0x01], 0x31 | 0x32) => Codec::H264,
        ([0x04, 0x01, 0x02, 0x02, 0x01], 0x20) => Codec::Mpeg4,
        ([0x04, 0x01, 0x02, 0x02, 0x01], _) => Codec::Mpeg2,
        ([0x04, 0x01, 0x02, 0x02, 0x02], _) => Codec::Dv,
        ([0x04, 0x01, 0x02, 0x02, 0x03], 0x01) => Codec::NonCouvert("JPEG 2000"),
        ([0x04, 0x01, 0x02, 0x02, 0x03], 0x02) | ([0x04, 0x01, 0x02, 0x02, 0x71], _) => Codec::NonCouvert("VC-3 (DNxHD)"),
        ([0x04, 0x01, 0x02, 0x02, 0x03], 0x06) => Codec::ProRes,
        ([0x04, 0x01, 0x02, 0x02, 0x03], 0x09) => Codec::NonCouvert("FFV1"),
        ([0x04, 0x01, 0x02, 0x02, 0x04], _) => Codec::NonCouvert("VC-1"),
        ([0x04, 0x01, 0x02, 0x01, _], _) => Codec::NonCouvert("vidéo non compressée"),
        ([0x0E, 0x04, 0x02, 0x01, 0x02], 0x04) => Codec::NonCouvert("VC-3 (DNxHD)"),
        ([0x0E, 0x04, 0x02, 0x01, 0x02], 0x11) => Codec::ProRes,
        _ => Codec::NonCouvert("inconnu"),
    }
}

/// Descripteur d'image : cadence, label de codage, dimensions.
struct Descripteur {
    cadence: Option<(u32, u32)>,
    label: Vec<u8>,
    largeur: u16,
    hauteur: u16,
}

/// Segment d'index : taille fixe par image, ou entrées (drapeaux, décalage).
#[derive(Default)]
struct Segment {
    debut: i64,
    duree: i64,
    taille_fixe: u32,
    cadence: Option<(u32, u32)>,
    entrees: Vec<(u8, u64)>,
}

fn segment(v: &[u8]) -> Segment {
    let mut s = Segment::default();
    for (t, x) in elements(v) {
        match t {
            0x3F05 => s.taille_fixe = be(x, 0, 4) as u32,
            0x3F0B => s.cadence = rationnel(x),
            0x3F0C => s.debut = be(x, 0, 8) as i64,
            0x3F0D => s.duree = be(x, 0, 8) as i64,
            0x3F0A => {
                let (n, l) = (be(x, 0, 4) as usize, be(x, 4, 4) as usize);
                if l >= 11 {
                    for k in 0..n {
                        let at = 8 + k * l;
                        if at + 11 > x.len() {
                            break;
                        }
                        s.entrees.push((x[at + 2], be(x, at + 3, 8)));
                    }
                }
            }
            _ => {}
        }
    }
    s
}

/// Vue sur une partie d'une source (valeur d'un triplet).
struct Tranche<'a> {
    src: &'a dyn Lecture,
    debut: u64,
    taille: u64,
}

impl Lecture for Tranche<'_> {
    fn taille(&self) -> u64 {
        self.taille
    }
    fn lire(&self, position: u64, tampon: &mut [u8]) -> std::io::Result<()> {
        if position.saturating_add(tampon.len() as u64) > self.taille {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.src.lire(self.debut + position, tampon)
    }
}

#[derive(Clone, Copy)]
struct Vue {
    numero: u32,
    position: u64,
    longueur: u32,
    rang: i64,
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let debut = debut(src).ok_or(Erreur::ConteneurInconnu)?;
    let taille = src.taille();
    let mut pos = debut;
    let mut piste_image: Option<u32> = None;
    let mut codec: Option<Codec> = None;
    let mut elements_image: Vec<(u64, u64)> = Vec::new();
    let mut images = 0u32;
    let mut cles: Recueil<Vue> = Recueil::default();
    let mut hors_fichier = 0u32;
    // Pistes (numéro, cadence), descripteurs d'image, segments d'index.
    let mut pistes: Vec<(u32, (u32, u32))> = Vec::new();
    let mut descripteurs: Vec<Descripteur> = Vec::new();
    let mut segments: Vec<Segment> = Vec::new();
    let mut n = 0u64;
    while pos + 17 <= taille && n < MAX_TRIPLETS {
        let h = lire_au_plus(src, pos, 25)?;
        let Some((cle, entete, longueur)) = triplet(&h) else {
            // Octets illisibles : prochain triplet plausible.
            match retrouver(src, pos + 1, taille)? {
                Some(p) => {
                    pos = p;
                    continue;
                }
                None => break,
            }
        };
        n += 1;
        let valeur = pos + entete as u64;
        let fin = valeur.saturating_add(longueur);
        if let Some(numero) = element_image(&cle) {
            if *piste_image.get_or_insert(numero) == numero {
                if fin > taille {
                    hors_fichier = hors_fichier.saturating_add(1);
                    break;
                }
                let tete = lire_au_plus(src, valeur, (longueur as usize).min(4096))?;
                let c = *codec.get_or_insert_with(|| reconnaitre_codec(&tete).unwrap_or(Codec::NonCouvert("inconnu")));
                images = images.saturating_add(1);
                if elements_image.len() < 2 {
                    elements_image.push((valeur, longueur));
                }
                let cle_image = match c {
                    Codec::Mpeg2 | Codec::Mpeg4 | Codec::H264 | Codec::Hevc => cle_d_apres_flux(src, valeur, longueur, c, &tete)?,
                    _ => true,
                };
                if cle_image && longueur > 0 && longueur <= u32::MAX as u64 {
                    cles.ajouter(Vue { numero: images, position: valeur, longueur: longueur as u32, rang: images as i64 - 1 });
                }
            }
        } else if let Some(genre) = ensemble(&cle) {
            if longueur <= MAX_ENSEMBLE && matches!(genre, 0x3B | 0x28 | 0x29 | 0x51 | 0x27) {
                let v = lire_au_plus(src, valeur, longueur as usize)?;
                if genre == 0x3B {
                    let (mut numero, mut cadence) = (None, None);
                    for (t, x) in elements(&v) {
                        match t {
                            0x4804 => numero = Some(be(x, 0, 4) as u32),
                            0x4B01 => cadence = rationnel(x),
                            _ => {}
                        }
                    }
                    if let (Some(n), Some(c)) = (numero, cadence) {
                        pistes.push((n, c));
                    }
                } else {
                    let (mut cadence, mut label, mut l, mut ha) = (None, Vec::new(), 0u16, 0u16);
                    for (t, x) in elements(&v) {
                        match t {
                            0x3001 => cadence = rationnel(x),
                            0x3201 => label = x.to_vec(),
                            0x3203 => l = be(x, 0, 4).min(u16::MAX as u64) as u16,
                            0x3202 => ha = be(x, 0, 4).min(u16::MAX as u64) as u16,
                            _ => {}
                        }
                    }
                    if !label.is_empty() {
                        descripteurs.push(Descripteur { cadence, label, largeur: l, hauteur: ha });
                    }
                }
            }
        } else if cle == SEGMENT_INDEX && longueur <= MAX_INDEX {
            segments.push(segment(&lire_au_plus(src, valeur, longueur as usize)?));
        }
        pos = fin;
    }
    let numero = piste_image.ok_or(Erreur::SansPisteVideo)?;
    // Cadence : celle de la piste image, sinon du descripteur, de l'index, ou 25.
    let cadence = pistes
        .iter()
        .find(|p| p.0 == numero)
        .map(|p| p.1)
        .or_else(|| descripteurs.iter().find_map(|d| d.cadence))
        .or_else(|| segments.iter().find_map(|s| s.cadence));
    let (num, den) = cadence.unwrap_or((25, 1));
    let descripteur = descripteurs.first();
    let mut codec = codec.unwrap_or(Codec::NonCouvert("inconnu"));
    if matches!(codec, Codec::NonCouvert("inconnu")) {
        if let Some(d) = descripteur {
            codec = codec_du_label(&d.label);
        }
    }
    let b = numero.to_be_bytes();
    let format = format!("MXF {:02X}.{:02X}.{:02X}.{:02X}", b[0], b[1], b[2], b[3]);
    let mut description = Description::nouvelle(codec, format);
    if let Some(d) = descripteur {
        (description.largeur, description.hauteur) = (d.largeur, d.hauteur);
        if codec == Codec::ProRes {
            description.config = code_prores(&d.label);
        }
    }
    let mut piste = Piste::nouvelle(Conteneur::Mxf, numero, num);
    piste.temps = if cadence.is_some() { Temps::Horodatages } else { Temps::Supposee };
    piste.toutes_cles = !matches!(codec, Codec::Mpeg2 | Codec::Mpeg4 | Codec::H264 | Codec::Hevc);
    // Un seul élément : enveloppe d'un seul tenant, si l'index ou le flux
    // y voient plusieurs images.
    let mut vues = cles.retenues;
    let mut pas = cles.pas;
    let mut echantillonne = false;
    if images == 1 {
        let (v, l) = elements_image[0];
        let mut dedans: Vec<Vue> = Vec::new();
        let fixe = segments.iter().map(|s| s.taille_fixe).find(|&t| t > 0);
        let entrees: Vec<(u8, u64)> = segments.iter().flat_map(|s| s.entrees.iter().copied()).collect();
        if let Some(t) = fixe.filter(|&t| l >= 2 * t as u64) {
            let n = l / t as u64;
            for k in 0..n {
                dedans.push(Vue { numero: k as u32 + 1, position: v + k * t as u64, longueur: t, rang: k as i64 });
            }
        } else if entrees.len() >= 2 {
            for (k, &(drapeaux, decalage)) in entrees.iter().enumerate() {
                let suivant = entrees.get(k + 1).map_or(l, |e| e.1);
                if decalage >= l || suivant <= decalage {
                    continue;
                }
                let cle = piste.toutes_cles || drapeaux & 0x80 != 0;
                if cle {
                    dedans.push(Vue { numero: k as u32 + 1, position: v + decalage, longueur: (suivant - decalage).min(u32::MAX as u64) as u32, rang: k as i64 });
                }
            }
        } else if matches!(codec, Codec::Mpeg2 | Codec::Mpeg4 | Codec::H264 | Codec::Hevc) {
            let t = Tranche { src, debut: v, taille: l };
            if let Ok(index) = crate::brut::lire(&t) {
                echantillonne = index.piste.echantillonne;
                let periode = |instant: i64| -> i64 {
                    // Instants du flux (unités du flux) ramenés au rang d'image.
                    let (e, f) = (index.piste.echelle.max(1) as i64, num as i64);
                    instant * f / e / den.max(1) as i64
                };
                for c in &index.piste.cles {
                    dedans.push(Vue { numero: c.numero, position: v + c.position, longueur: c.longueur, rang: periode(c.instant) });
                }
                if let Some(d) = index.piste.descriptions.first() {
                    description.config = d.config.clone();
                }
                piste.echantillons = index.piste.echantillons;
            }
        }
        if !dedans.is_empty() {
            if piste.echantillons == 0 && !echantillonne {
                piste.echantillons = fixe.map_or(entrees.len() as u32, |t| (l / t as u64) as u32);
            }
            let mut r: Recueil<Vue> = Recueil::default();
            for d in dedans {
                r.ajouter(d);
            }
            vues = r.retenues;
            pas = r.pas;
        } else {
            piste.echantillons = 1;
        }
    } else {
        piste.echantillons = images;
    }
    piste.descriptions.push(description);
    piste.echantillonne = echantillonne;
    piste.pas = pas;
    piste.cles = vues.iter().map(|v| Cle { numero: v.numero, position: v.position, longueur: v.longueur, instant: v.rang * den as i64, description: 1, suite: None, coupe: None }).collect();
    piste.hors_fichier = hors_fichier;
    piste.duree = piste.echantillons as u64 * den as u64;
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

/// Image clé ou non, d'après ses premiers octets (lus par paliers).
fn cle_d_apres_flux(src: &dyn Lecture, valeur: u64, longueur: u64, codec: Codec, tete: &[u8]) -> Result<bool, Erreur> {
    if let Some(c) = crate::flux::est_cle(codec, tete) {
        return Ok(c);
    }
    if tete.len() as u64 >= longueur {
        return Ok(false);
    }
    let tout = lire_au_plus(src, valeur, (longueur as usize).min(crate::MAX_ECHANTILLON as usize))?;
    Ok(crate::flux::est_cle(codec, &tout).unwrap_or(false))
}

/// Prochain triplet plausible (préfixe SMPTE et longueur BER lisible).
fn retrouver(src: &dyn Lecture, mut pos: u64, taille: u64) -> Result<Option<u64>, Erreur> {
    let limite = pos.saturating_add(MAX_RECHERCHE).min(taille);
    while pos + 17 <= limite {
        let bloc = lire_au_plus(src, pos, 64 << 10)?;
        if bloc.len() < 17 {
            return Ok(None);
        }
        for i in 0..bloc.len() - 16 {
            if bloc[i..i + 4] == PREFIXE && triplet(&bloc[i..]).is_some() {
                return Ok(Some(pos + i as u64));
            }
        }
        pos += (bloc.len() - 16) as u64;
    }
    Ok(None)
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn triplets_et_codecs() {
        let mut h = vec![0x06, 0x0E, 0x2B, 0x34, 0x01, 0x02, 0x01, 0x01, 0x0D, 0x01, 0x03, 0x01, 0x15, 0x01, 0x05, 0x00];
        h.extend_from_slice(&[0x83, 0x00, 0x65, 0x55]);
        let (c, e, l) = triplet(&h).unwrap();
        assert_eq!((e, l), (20, 0x6555));
        assert_eq!(element_image(&c), Some(0x1501_0500));
        // Son (GC Sound 0x16) : pas une image.
        let mut son = c;
        son[12] = 0x16;
        assert_eq!(element_image(&son), None);
        assert_eq!(reconnaitre_codec(&[0x1F, 0x07, 0x00, 0xBF, 0x78]), Some(Codec::Dv));
        assert_eq!(reconnaitre_codec(&[0, 0, 0, 1, 0x67, 100, 0, 30]), Some(Codec::H264));
        let ul = [0x06, 0x0E, 0x2B, 0x34, 0x04, 0x01, 0x01, 0x0D, 0x04, 0x01, 0x02, 0x02, 0x03, 0x06, 0x03, 0x00];
        assert_eq!(codec_du_label(&ul), Codec::ProRes);
        assert_eq!(code_prores(&ul), b"apcn".to_vec());
    }
}

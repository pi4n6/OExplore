//! Index d'un fichier AVI (RIFF) : premier flux vidéo, ses images clés avec
//! leur position, leur longueur et leur instant.
//!
//! Les images clés viennent de l'index OpenDML (`indx` et ses `ix##`, pour
//! les fichiers de plus de 1 Gio) ou de l'index `idx1`. Sans index (fichier
//! d'enregistreur interrompu, index abîmé), les blocs de `movi` sont
//! parcourus, et une image est dite clé d'après ses premiers octets (`flux`).
//! Tout est borné ; un index qui désigne autre chose que des blocs du flux
//! est ignoré.

use crate::flux;
use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

/// Taille maximale de l'en-tête `hdrl` lu en mémoire.
const MAX_HDRL: u64 = 16 << 20;
/// Taille maximale d'un index (`idx1`, `ix##`) lu en mémoire.
const MAX_INDEX: u64 = 256 << 20;
/// Blocs de `movi` parcourus au plus, faute d'index.
const MAX_BLOCS: u64 = 4_000_000;
/// Images retenues au plus avant éclaircissement.
const MAX_IMAGES: u64 = 50_000_000;

const AVIIF_KEYFRAME: u32 = 0x10;

fn le16(d: &[u8], at: usize) -> u16 {
    d.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn le32(d: &[u8], at: usize) -> u32 {
    d.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le64(d: &[u8], at: usize) -> u64 {
    le32(d, at) as u64 | (le32(d, at + 4) as u64) << 32
}

/// Codec d'après le code à quatre lettres de `biCompression` (casse ignorée).
pub fn codec_fourcc(f: &[u8; 4]) -> Codec {
    let mut k = *f;
    k.make_ascii_uppercase();
    match &k {
        b"H264" | b"X264" | b"AVC1" | b"DAVC" | b"VSSH" | b"AVC3" | b"Q264" | b"V264" | b"GAVC" | b"UMSV" | b"SMV2" => Codec::H264,
        b"HEVC" | b"H265" | b"HEV1" | b"HVC1" | b"X265" => Codec::Hevc,
        b"XVID" | b"DIVX" | b"DX50" | b"FMP4" | b"MP4V" | b"M4S2" | b"MP4S" | b"3IV2" | b"DIVF" | b"DM4V" | b"BLZ0" | b"RMP4" | b"SEDG" | b"WV1F" | b"UMP4" | b"XVIX" | b"SMP4" | b"DXGM" | b"LMP4" | b"M4CC" | b"GEOV" | b"HDX4" | b"DIGI" | b"EM4A" | b"EPHV" | b"FVFW" | b"INMC" | b"DREX" | b"QMP4" | b"PLV1" | b"NDIG" | b"DYM4" => Codec::Mpeg4,
        b"MPG1" | b"MPG2" | b"MPEG" | b"PIM1" | b"PIM2" | b"MMES" | b"EM2V" | b"MPGI" | b"LMP2" | b"MP2V" | b"M701" | b"M702" | b"M703" | b"M704" | b"M705" | b"HDV1" | b"HDV2" | b"HDV3" | b"HDV5" | b"HDV6" | b"HDV7" | b"HDV8" | b"HDV9" | b"SLIF" | b"EM2T" | b"MPGV" => Codec::Mpeg2,
        b"MJPG" | b"AVRN" | b"LJPG" | b"JPGL" | b"DMB1" | b"JPEG" | b"IJPG" | b"ACDV" | b"SLMJ" | b"CJPG" | b"AVDJ" | b"QIVG" | b"MJPA" => Codec::Mjpeg,
        // Codes de ffmpeg (riff.c).
        b"DIV3" | b"MP43" | b"DIV4" | b"DIV5" | b"DIV6" | b"AP41" | b"COL1" | b"COL0" | b"MPG3" | b"DVX3" => Codec::MsMpeg4(3),
        b"MP42" | b"DIV2" => Codec::MsMpeg4(2),
        b"MP41" | b"MPG4" | b"DIV1" => Codec::NonCouvert("MPEG-4 de Microsoft v1"),
        b"WMV1" => Codec::MsMpeg4(4),
        b"WMV2" => Codec::MsMpeg4(5),
        b"WMV3" => Codec::Wmv3,
        b"WVC1" | b"WMVA" => Codec::Vc1,
        b"VP80" => Codec::Vp8,
        b"VP90" => Codec::Vp9,
        b"VP60" | b"VP61" | b"VP62" => Codec::Vp6,
        b"VP6F" | b"FLV4" => Codec::Vp6f,
        b"VP6A" => Codec::Vp6a,
        b"CVID" => Codec::Cinepak,
        b"IV50" | b"IV41" | b"IV32" | b"IV31" => Codec::NonCouvert("Indeo"),
        b"DVSD" | b"DV25" | b"DV50" | b"DVHD" | b"DVH1" | b"DVSL" | b"CDVC" | b"CDVH" | b"CDV5" | b"DVC " | b"DVCS" | b"DVIS" | b"PDVC" | b"SL25" | b"SLDV" | b"AVD1" | b"DVCP" => Codec::Dv,
        b"H263" | b"S263" | b"U263" | b"M263" | b"X263" => Codec::H263,
        b"I263" => Codec::NonCouvert("H.263 d'Intel"),
        b"FFV1" => Codec::NonCouvert("FFV1"),
        b"HFYU" | b"FFVH" => Codec::NonCouvert("HuffYUV"),
        b"\0\0\0\0" | b"DIB " | b"RAW " | b"RGB " => Codec::NonCouvert("vidéo non compressée"),
        _ => Codec::NonCouvert("inconnu"),
    }
}

/// Blocs (chunks) successifs d'un contenu RIFF en mémoire : (code, contenu).
fn blocs(mut d: &[u8]) -> impl Iterator<Item = ([u8; 4], &[u8])> {
    std::iter::from_fn(move || {
        if d.len() < 8 {
            return None;
        }
        let mut id = [0u8; 4];
        id.copy_from_slice(&d[..4]);
        let n = le32(d, 4) as usize;
        let fin = 8usize.checked_add(n)?.min(d.len());
        let c = &d[8..fin];
        d = &d[(fin + (n & 1)).min(d.len())..];
        Some((id, c))
    })
}

/// Le flux vidéo retenu et ce qu'en dit `hdrl`.
struct Flux {
    numero: u32,
    echelle: u32,
    cadence: u32,
    debut: u32,
    longueur: u32,
    description: Description,
    /// Super-index OpenDML : positions des index `ix##`.
    super_index: Vec<u64>,
}

fn flux_video(hdrl: &[u8]) -> Result<Flux, Erreur> {
    let mut numero = 0u32;
    for (id, c) in blocs(hdrl) {
        if &id != b"LIST" || c.get(..4) != Some(b"strl") {
            continue;
        }
        let (mut strh, mut strf, mut indx, mut vprp) = (None, None, None, None);
        for (id, c) in blocs(&c[4..]) {
            match &id {
                b"strh" => strh = Some(c),
                b"strf" => strf = Some(c),
                b"indx" => indx = Some(c),
                b"vprp" => vprp = Some(c),
                _ => {}
            }
        }
        let n = numero;
        numero += 1;
        let Some(strh) = strh else { continue };
        if strh.get(..4) != Some(b"vids") {
            continue;
        }
        let strf = strf.unwrap_or(&[]);
        let mut fourcc = [0u8; 4];
        if strf.len() >= 20 {
            fourcc.copy_from_slice(&strf[16..20]);
        }
        let mut codec = codec_fourcc(&fourcc);
        if matches!(codec, Codec::NonCouvert("inconnu")) && strh.len() >= 8 {
            // biCompression inconnu : fccHandler du flux.
            let mut h = [0u8; 4];
            h.copy_from_slice(&strh[4..8]);
            if !matches!(codec_fourcc(&h), Codec::NonCouvert(_)) {
                (codec, fourcc) = (codec_fourcc(&h), h);
            }
        }
        let mut d = Description::nouvelle(codec, crate::quatre(&fourcc));
        let (l, h) = (le32(strf, 4) as i32, le32(strf, 8) as i32);
        d.largeur = l.unsigned_abs().min(u16::MAX as u32) as u16;
        d.hauteur = h.unsigned_abs().min(u16::MAX as u32) as u16;
        // Données du codec après les 40 octets de BITMAPINFOHEADER : biSize
        // les compte souvent avec elles (ffmpeg, entre autres) ; ffmpeg le
        // lit d'après la taille du bloc, de même ici.
        if strf.len() > 40 {
            d.config = strf[40..].to_vec();
        }
        if codec == Codec::Cinepak {
            d.config = crate::cinepak::config_avi(u16::from_le_bytes([strf.get(14).copied().unwrap_or(0), strf.get(15).copied().unwrap_or(0)]), strf.get(40..).unwrap_or(&[]));
        }
        // Proportions de l'image (vprp) : rapport largeur:hauteur affiché.
        if let Some(v) = vprp {
            let rapport = le32(v, 20);
            let (rx, ry) = ((rapport >> 16) as u64, (rapport & 0xFFFF) as u64);
            let (lv, hv) = (le32(v, 24) as u64, le32(v, 28) as u64);
            if rx > 0 && ry > 0 && lv > 0 && hv > 0 && rx * hv != ry * lv {
                let (a, b) = (rx * hv, ry * lv);
                d.pasp = u32::try_from(a).ok().zip(u32::try_from(b).ok());
            }
        }
        let mut super_index = Vec::new();
        if let Some(x) = indx {
            // AVISUPERINDEX : wLongsPerEntry, sous-type, type 0 (index d'index).
            if x.len() >= 24 && x[3] == 0 {
                let entrees = le32(x, 4) as usize;
                for k in 0..entrees.min(1 << 16) {
                    let at = 24 + 16 * k;
                    if at + 16 > x.len() {
                        break;
                    }
                    super_index.push(le64(x, at));
                }
            }
        }
        return Ok(Flux {
            numero: n,
            echelle: le32(strh, 20),
            cadence: le32(strh, 24),
            debut: le32(strh, 28),
            longueur: le32(strh, 32),
            description: d,
            super_index,
        });
    }
    Err(Erreur::SansPisteVideo)
}

/// Codes de bloc du flux vidéo `n` : « ndc » et « ndb ».
fn est_du_flux(id: &[u8], n: u32) -> bool {
    let chiffres = [b'0' + (n / 10 % 10) as u8, b'0' + (n % 10) as u8];
    id.len() >= 4 && id[..2] == chiffres && matches!(&id[2..4], b"dc" | b"db")
}

/// Une image du flux : position et longueur des données, image clé ou non.
#[derive(Clone, Copy)]
struct Img {
    position: u64,
    longueur: u32,
    cle: Option<bool>,
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let taille_fichier = src.taille();
    // RIFF AVI, puis RIFF AVIX (OpenDML) les uns derrière les autres.
    let mut hdrl = None;
    let mut movis: Vec<(u64, u64)> = Vec::new(); // (position du code « movi », fin)
    let mut idx1 = None;
    let mut pos = 0u64;
    let mut riffs = 0;
    while pos + 12 <= taille_fichier && riffs < 1024 {
        riffs += 1;
        let t = lire_au_plus(src, pos, 12)?;
        if &t[..4] != b"RIFF" || !matches!(&t[8..12], b"AVI " | b"AVIX") {
            break;
        }
        let fin_riff = pos.saturating_add(8).saturating_add(le32(&t, 4) as u64).min(taille_fichier);
        let mut q = pos + 12;
        let mut k = 0;
        while q + 8 <= fin_riff && k < 100_000 {
            k += 1;
            let e = lire_au_plus(src, q, 12)?;
            let n = le32(&e, 4) as u64;
            let fin = q.saturating_add(8).saturating_add(n);
            match (&e[..4], e.get(8..12)) {
                (b"LIST", Some(b"hdrl")) if hdrl.is_none() => {
                    if n > MAX_HDRL {
                        return Err(Erreur::TropGrand("en-tête AVI"));
                    }
                    hdrl = Some(lire_au_plus(src, q + 12, (n.saturating_sub(4)) as usize)?);
                }
                (b"LIST", Some(b"movi")) => movis.push((q + 8, fin.min(fin_riff))),
                (b"idx1", _) if idx1.is_none() && n <= MAX_INDEX => idx1 = Some(lire_au_plus(src, q + 8, n as usize)?),
                _ => {}
            }
            q = fin.saturating_add(n & 1);
        }
        pos = fin_riff.saturating_add(fin_riff & 1);
        if pos <= 12 {
            break;
        }
    }
    let hdrl = hdrl.ok_or(Erreur::Incoherent("AVI sans en-tête (hdrl)"))?;
    let f = flux_video(&hdrl)?;
    let (cadence, echelle) = if f.cadence > 0 && f.echelle > 0 { (f.cadence, f.echelle) } else { (25, 1) };
    let mut piste = Piste::nouvelle(Conteneur::Avi, f.numero, cadence);
    piste.duree = f.longueur as u64 * echelle as u64;
    let codec = f.description.codec;
    let config = f.description.config.clone();
    piste.descriptions.push(f.description);
    if matches!(codec, Codec::Mjpeg) {
        piste.toutes_cles = true;
    }

    // Images du flux, d'après l'index OpenDML, sinon idx1, sinon le parcours.
    let mut images: Vec<Img> = Vec::new();
    for &p in &f.super_index {
        if index_opendml(src, p, &mut images).is_err() {
            images.clear();
            break;
        }
    }
    if images.is_empty() {
        if let (Some(x), Some(&(movi, _))) = (&idx1, movis.first()) {
            if index_idx1(src, x, movi, f.numero, &mut images).is_err() {
                images.clear();
            }
        }
    }
    if images.is_empty() {
        for &(debut, fin) in &movis {
            parcourir(src, debut + 4, fin, f.numero, &mut images)?;
            if images.len() as u64 >= MAX_IMAGES {
                break;
            }
        }
    }
    piste.echantillons = u32::try_from(images.len()).unwrap_or(u32::MAX);
    // Index qui dit toutes les images clés d'un codec à prédiction : souvent
    // faux (enregistreurs) ; le flux tranche.
    let inter = matches!(codec, Codec::H264 | Codec::Hevc | Codec::Mpeg2 | Codec::Mpeg4 | Codec::H263 | Codec::Sorenson | Codec::MsMpeg4(_) | Codec::Wmv3 | Codec::Vc1);
    let douteux = inter && images.len() > 1 && images.iter().all(|i| i.cle == Some(true) || i.longueur == 0);
    for (n, im) in images.iter().enumerate() {
        let cle = match im.cle {
            _ if piste.toutes_cles => true,
            Some(c) if !douteux => c,
            _ => im.longueur > 0 && cle_d_apres_flux(src, im, codec, &config)?,
        };
        if !cle || im.longueur == 0 {
            continue;
        }
        if im.position.checked_add(im.longueur as u64).is_none_or(|fin| fin > taille_fichier) {
            piste.hors_fichier = piste.hors_fichier.saturating_add(1);
            continue;
        }
        let instant = (f.debut as i64 + n as i64).saturating_mul(echelle as i64);
        let suite = images[n + 1..].iter().find(|i| i.longueur > 0).map(|i| (i.position, i.longueur));
        piste.cles.push(Cle { numero: n as u32 + 1, position: im.position, longueur: im.longueur, instant, description: 1, suite, coupe: None });
    }
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

/// Image clé ou non, d'après ses premiers octets (lus par paliers).
fn cle_d_apres_flux(src: &dyn Lecture, im: &Img, codec: Codec, config: &[u8]) -> Result<bool, Erreur> {
    for palier in [256usize, 4096, crate::MAX_ECHANTILLON as usize] {
        let tete = lire_au_plus(src, im.position, (im.longueur as usize).min(palier))?;
        if let Some(c) = flux::est_cle_avec(codec, config, &tete) {
            return Ok(c);
        }
        if tete.len() >= im.longueur as usize {
            break;
        }
    }
    Ok(false)
}

/// Configuration absente du conteneur : ensembles de paramètres (H.264,
/// HEVC) ou en-têtes de séquence (MPEG-1/2, MPEG-4) de la première image clé.
pub(crate) fn completer_config(src: &dyn Lecture, piste: &mut Piste) -> Result<(), Erreur> {
    let Some(cle) = piste.cles.first().copied() else { return Ok(()) };
    let d = &piste.descriptions[0];
    let manque = match d.codec {
        Codec::H264 => d.config.first() != Some(&1) && flux::ensembles(Codec::H264, &d.config).is_empty(),
        Codec::Hevc => d.config.first() != Some(&1) && flux::ensembles(Codec::Hevc, &d.config).is_empty(),
        Codec::Mpeg2 | Codec::Mpeg4 => flux::entetes_mpeg(d.codec, &d.config).is_empty(),
        _ => false,
    };
    if !manque || cle.longueur > crate::MAX_ECHANTILLON {
        return Ok(());
    }
    let brut = lire_au_plus(src, cle.position, cle.longueur as usize)?;
    let donnees = crate::extraire(piste, brut, cle.coupe)?;
    let d = &mut piste.descriptions[0];
    let trouve = match d.codec {
        Codec::H264 | Codec::Hevc => flux::ensembles(d.codec, &donnees),
        _ => flux::entetes_mpeg(d.codec, &donnees),
    };
    if !trouve.is_empty() {
        d.config = trouve;
    }
    Ok(())
}

/// Index OpenDML (`ix##`) à la position `p` : ajoute les images du flux.
fn index_opendml(src: &dyn Lecture, p: u64, images: &mut Vec<Img>) -> Result<(), Erreur> {
    let t = lire_au_plus(src, p, 32)?;
    if t.len() < 32 || &t[..2] != b"ix" {
        return Err(Erreur::Incoherent("index OpenDML introuvable"));
    }
    let n = le32(&t, 4) as u64;
    if n > MAX_INDEX {
        return Err(Erreur::TropGrand("index OpenDML"));
    }
    let x = lire_au_plus(src, p + 8, n as usize)?;
    let par_entree = le16(&x, 0) as usize * 4;
    if x.get(3) != Some(&1) || par_entree < 8 {
        return Err(Erreur::Incoherent("index OpenDML d'un type inconnu"));
    }
    let entrees = le32(&x, 4) as usize;
    let base = le64(&x, 12);
    for k in 0..entrees {
        let at = 24 + par_entree * k;
        if at + 8 > x.len() || images.len() as u64 >= MAX_IMAGES {
            break;
        }
        let taille = le32(&x, at + 4);
        images.push(Img { position: base.saturating_add(le32(&x, at) as u64), longueur: taille & 0x7FFF_FFFF, cle: Some(taille & 0x8000_0000 == 0) });
    }
    Ok(())
}

/// Index `idx1` : positions relatives au code « movi », ou absolues ; la
/// première entrée du flux le dit (le code du bloc doit s'y trouver).
fn index_idx1(src: &dyn Lecture, x: &[u8], movi: u64, numero: u32, images: &mut Vec<Img>) -> Result<(), Erreur> {
    let entrees = || x.chunks_exact(16).filter(|e| est_du_flux(&e[..4], numero));
    let Some(premiere) = entrees().next() else { return Err(Erreur::Incoherent("idx1 sans le flux vidéo")) };
    let decalage = le32(premiere, 8) as u64;
    let mut base = None;
    for b in [movi, 0] {
        if lire_au_plus(src, b + decalage, 4)?.as_slice() == &premiere[..4] {
            base = Some(b);
            break;
        }
    }
    let base = base.ok_or(Erreur::Incoherent("idx1 ne désigne pas les blocs"))?;
    for e in entrees() {
        if images.len() as u64 >= MAX_IMAGES {
            break;
        }
        images.push(Img { position: base + le32(e, 8) as u64 + 8, longueur: le32(e, 12), cle: Some(le32(e, 4) & AVIIF_KEYFRAME != 0) });
    }
    Ok(())
}

/// Parcourt `movi` (et ses listes « rec ») : blocs du flux vidéo.
fn parcourir(src: &dyn Lecture, debut: u64, fin: u64, numero: u32, images: &mut Vec<Img>) -> Result<(), Erreur> {
    let mut pile = vec![(debut, fin)];
    let mut vus = 0u64;
    while let Some((mut q, fin)) = pile.pop() {
        while q + 8 <= fin && vus < MAX_BLOCS {
            vus += 1;
            let e = lire_au_plus(src, q, 12)?;
            if e.len() < 8 {
                break;
            }
            let n = le32(&e, 4) as u64;
            if &e[..4] == b"LIST" {
                pile.push((q.saturating_add(8).saturating_add(n).min(fin), fin));
                pile.push((q + 12, q.saturating_add(8).saturating_add(n).min(fin)));
                break;
            }
            if est_du_flux(&e[..4], numero) {
                images.push(Img { position: q + 8, longueur: u32::try_from(n).unwrap_or(u32::MAX), cle: None });
            } else if !e[..4].iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ' || *c == b'_') {
                break; // plus de blocs lisibles (fichier coupé ou abîmé)
            }
            q = q.saturating_add(8).saturating_add(n).saturating_add(n & 1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn codes_et_blocs() {
        assert_eq!(codec_fourcc(b"xvid"), Codec::Mpeg4);
        assert_eq!(codec_fourcc(b"H264"), Codec::H264);
        assert_eq!(codec_fourcc(b"mpg2"), Codec::Mpeg2);
        assert_eq!(codec_fourcc(b"DIV3"), Codec::MsMpeg4(3));
        assert!(matches!(codec_fourcc(b"MP41"), Codec::NonCouvert(_)));
        assert!(est_du_flux(b"00dc", 0) && est_du_flux(b"01db", 1) && !est_du_flux(b"01wb", 1) && !est_du_flux(b"00dc", 1));
        let d = [b'a', b'b', b'c', b'd', 3, 0, 0, 0, 1, 2, 3, 0, b'e', b'f', b'g', b'h', 0, 0, 0, 0];
        let v: Vec<_> = blocs(&d).collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].1, &[1, 2, 3]);
    }
}

#[cfg(test)]
mod essais_index {
    use super::*;

    /// Index OpenDML seul (idx1 effacé) : le super-index mène à « ix00 »,
    /// qui donne les 30 images et leurs 3 images clés.
    #[test]
    fn index_opendml_lu() {
        let d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/h264-opendml.avi")).unwrap();
        let src: &dyn Lecture = &d;
        let i = d.windows(4).position(|w| w == b"hdrl").unwrap();
        let n = le32(&d, i - 4) as usize;
        let f = flux_video(&d[i + 4..i + n]).unwrap();
        assert_eq!(f.super_index.len(), 1);
        let mut images = Vec::new();
        index_opendml(src, f.super_index[0], &mut images).unwrap();
        assert_eq!(images.len(), 30);
        assert_eq!(images.iter().filter(|i| i.cle == Some(true)).count(), 3);
    }
}

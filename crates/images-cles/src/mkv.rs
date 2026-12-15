//! Index d'un fichier Matroska ou WebM (EBML, RFC 9559) : première piste
//! vidéo, ses images clés avec leur position, leur longueur et leur instant.
//!
//! Les images clés viennent de l'index `Cues` quand il est là et qu'il
//! désigne bien des blocs de la piste ; sinon les grappes (`Cluster`) sont
//! parcourues, bloc par bloc (en-têtes seulement). Un enregistrement
//! interrompu n'a souvent pas d'index, et sa dernière grappe est tronquée :
//! ce qui est lisible est gardé. Au-delà de `MAX_GRAPPES` grappes sans index,
//! seules `MAX_GRAPPES` grappes réparties sur le fichier sont parcourues.
//!
//! Tout est borné : taille des éléments lus en mémoire, nombre d'éléments
//! parcourus. Une image clé est la première image de son bloc (blocs à
//! plusieurs images, « lacing », compris).

use crate::index::{eclaircir, Cle, Conteneur, Description, Index, Piste};
use crate::{lire_au_plus, Codec, Erreur, Lecture};

const EBML: u32 = 0x1A45_DFA3;
const DOCTYPE: u32 = 0x4282;
const SEGMENT: u32 = 0x1853_8067;
const SEEKHEAD: u32 = 0x114D_9B74;
const INFO: u32 = 0x1549_A966;
const TIMECODESCALE: u32 = 0x2A_D7B1;
const DURATION: u32 = 0x4489;
const TRACKS: u32 = 0x1654_AE6B;
const TRACKENTRY: u32 = 0xAE;
const TRACKNUMBER: u32 = 0xD7;
const TRACKTYPE: u32 = 0x83;
const CODECID: u32 = 0x86;
const CODECPRIVATE: u32 = 0x63A2;
const VIDEO: u32 = 0xE0;
const PIXELWIDTH: u32 = 0xB0;
const PIXELHEIGHT: u32 = 0xBA;
const DISPLAYWIDTH: u32 = 0x54B0;
const DISPLAYHEIGHT: u32 = 0x54BA;
const DISPLAYUNIT: u32 = 0x54B2;
const CONTENTENCODINGS: u32 = 0x6D80;
const CONTENTENCODING: u32 = 0x6240;
const CONTENTCOMPRESSION: u32 = 0x5034;
const CONTENTCOMPALGO: u32 = 0x4254;
const CONTENTCOMPSETTINGS: u32 = 0x4255;
const CONTENTENCRYPTION: u32 = 0x5035;
const CUES: u32 = 0x1C53_BB6B;
const CUEPOINT: u32 = 0xBB;
const CUETIME: u32 = 0xB3;
const CUETRACKPOSITIONS: u32 = 0xB7;
const CUETRACK: u32 = 0xF7;
const CUECLUSTERPOSITION: u32 = 0xF1;
const CUERELATIVEPOSITION: u32 = 0xF0;
const CLUSTER: u32 = 0x1F43_B675;
const TIMECODE: u32 = 0xE7;
const SIMPLEBLOCK: u32 = 0xA3;
const BLOCKGROUP: u32 = 0xA0;
const BLOCK: u32 = 0xA1;
const REFERENCEBLOCK: u32 = 0xFB;
const TAGS: u32 = 0x1254_C367;
const CHAPTERS: u32 = 0x1043_A770;
const ATTACHMENTS: u32 = 0x1941_A469;

/// Taille maximale d'un élément d'en-tête lu en mémoire (Info, Tracks).
const MAX_ENTETE: u64 = 16 << 20;
/// Taille maximale de l'index `Cues` lu en mémoire.
const MAX_CUES: u64 = 64 << 20;
/// Éléments du premier niveau du segment parcourus au plus.
const MAX_HAUT: u32 = 2_000_000;
/// Grappes parcourues au plus, faute d'index (réparties sur le fichier au-delà).
pub const MAX_GRAPPES: usize = 8192;
/// En-têtes de blocs lus au plus, faute d'index.
const MAX_BLOCS: u64 = 4_000_000;
/// Éléments d'une grappe lus au plus.
const MAX_DANS_GRAPPE: u32 = 200_000;

const TRONQUE: Erreur = Erreur::Incoherent("élément EBML tronqué");

/// Entier à longueur variable d'EBML : (valeur, longueur). `marque` : garder
/// le bit de longueur (identifiants) ou l'ôter (tailles).
fn vint(d: &[u8], marque: bool) -> Option<(u64, usize)> {
    let b0 = *d.first()?;
    let n = b0.leading_zeros() as usize + 1;
    if n > 8 {
        return None;
    }
    let mut v = if marque { b0 as u64 } else { (b0 as u64) & (0xFF >> n) };
    for i in 1..n {
        v = (v << 8) | *d.get(i)? as u64;
    }
    Some((v, n))
}

/// En-tête d'élément : identifiant, taille (`None` : inconnue), longueur de l'en-tête.
fn entete(d: &[u8]) -> Option<(u32, Option<u64>, usize)> {
    let (id, ni) = vint(d, true)?;
    if ni > 4 {
        return None;
    }
    let (taille, nt) = vint(d.get(ni..)?, false)?;
    let inconnue = taille == (1u64 << (7 * nt)) - 1;
    Some((id as u32, (!inconnue).then_some(taille), ni + nt))
}

/// Éléments fils d'un contenu en mémoire : (identifiant, contenu).
fn fils(mut d: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    std::iter::from_fn(move || {
        let (id, taille, n) = entete(d)?;
        let taille = taille.unwrap_or((d.len() - n) as u64);
        let fin = n.checked_add(usize::try_from(taille).ok()?)?;
        if fin > d.len() {
            // Élément tronqué (fichier coupé) : on garde ce qui est là.
            let c = &d[n..];
            d = &[];
            return Some((id, c));
        }
        let c = &d[n..fin];
        d = &d[fin..];
        Some((id, c))
    })
}

fn uint(d: &[u8]) -> u64 {
    d.iter().take(8).fold(0u64, |v, &b| (v << 8) | b as u64)
}

fn flottant(d: &[u8]) -> Option<f64> {
    match d.len() {
        4 => Some(f32::from_be_bytes([d[0], d[1], d[2], d[3]]) as f64),
        8 => Some(f64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])),
        _ => None,
    }
}

/// En-tête d'élément lu dans le fichier : (identifiant, taille, longueur d'en-tête).
fn entete_a(src: &dyn Lecture, pos: u64) -> Result<(u32, Option<u64>, usize), Erreur> {
    let b = lire_au_plus(src, pos, 12)?;
    entete(&b).ok_or(TRONQUE)
}

/// « matroska » ou « webm », d'après l'en-tête EBML.
pub fn genre(src: &dyn Lecture) -> Conteneur {
    let Ok(b) = lire_au_plus(src, 0, 256) else { return Conteneur::Matroska };
    if let Some((EBML, Some(t), n)) = entete(&b) {
        let corps = &b[n..b.len().min(n + t as usize)];
        if fils(corps).any(|(id, c)| id == DOCTYPE && c.starts_with(b"webm")) {
            return Conteneur::WebM;
        }
    }
    Conteneur::Matroska
}

/// Piste vidéo décrite dans `Tracks`.
struct PisteVideo {
    numero: u64,
    description: Description,
}

fn codec_fourcc(f: &[u8]) -> Codec {
    let mut k = [0u8; 4];
    k.copy_from_slice(&f[..4]);
    crate::avi::codec_fourcc(&k)
}

fn piste_video(tracks: &[u8]) -> Result<PisteVideo, Erreur> {
    for (id, entree) in fils(tracks) {
        if id != TRACKENTRY {
            continue;
        }
        let (mut numero, mut genre, mut codec_id, mut prive) = (0u64, 0u64, String::new(), Vec::new());
        let (mut l, mut h, mut dl, mut dh, mut unite) = (0u64, 0u64, None, None, 0u64);
        let mut prefixe = Vec::new();
        let mut refus = None;
        for (id, c) in fils(entree) {
            match id {
                TRACKNUMBER => numero = uint(c),
                TRACKTYPE => genre = uint(c),
                CODECID => codec_id = String::from_utf8_lossy(c).trim_end_matches('\0').to_string(),
                CODECPRIVATE => prive = c.to_vec(),
                VIDEO => {
                    for (id, c) in fils(c) {
                        match id {
                            PIXELWIDTH => l = uint(c),
                            PIXELHEIGHT => h = uint(c),
                            DISPLAYWIDTH => dl = Some(uint(c)),
                            DISPLAYHEIGHT => dh = Some(uint(c)),
                            DISPLAYUNIT => unite = uint(c),
                            _ => {}
                        }
                    }
                }
                CONTENTENCODINGS => {
                    for (id, enc) in fils(c) {
                        if id != CONTENTENCODING {
                            continue;
                        }
                        for (id, c) in fils(enc) {
                            match id {
                                CONTENTENCRYPTION => refus = Some("Matroska : images chiffrées"),
                                CONTENTCOMPRESSION => {
                                    let mut algo = 0;
                                    for (id, c) in fils(c) {
                                        match id {
                                            CONTENTCOMPALGO => algo = uint(c),
                                            CONTENTCOMPSETTINGS => prefixe = c.to_vec(),
                                            _ => {}
                                        }
                                    }
                                    if algo != 3 {
                                        refus = Some("Matroska : images compressées (zlib, bzip2, LZO)");
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if genre != 1 {
            continue;
        }
        let (codec, config) = match codec_id.as_str() {
            "V_MPEG4/ISO/AVC" => (Codec::H264, prive),
            "V_MPEGH/ISO/HEVC" => (Codec::Hevc, prive),
            "V_MPEG1" | "V_MPEG2" => (Codec::Mpeg2, prive),
            "V_MPEG4/ISO/SP" | "V_MPEG4/ISO/ASP" | "V_MPEG4/ISO/AP" => (Codec::Mpeg4, prive),
            "V_MJPEG" => (Codec::Mjpeg, Vec::new()),
            // Cinepak : bits par pixel, sans palette (ffmpeg n'en lit pas ici).
            "V_MS/VFW/FOURCC" if prive.len() >= 40 && codec_fourcc(&prive[16..20]) == Codec::Cinepak => (Codec::Cinepak, vec![u16::from_le_bytes([prive[14], prive[15]]).min(255) as u8]),
            "V_MS/VFW/FOURCC" if prive.len() >= 40 => (codec_fourcc(&prive[16..20]), prive[40..].to_vec()),
            // Description QuickTime (ffmpeg y range Cinepak) : taille, code,
            // puis comme dans `stsd` ; ffmpeg ajoute la taille quand elle
            // manque (données commençant par un code connu).
            "V_QUICKTIME" if prive.len() >= 21 => {
                let mut p = prive.clone();
                if !matches!(crate::codec(&p[..4].try_into().unwrap()), Codec::NonCouvert(_)) {
                    p.splice(0..0, ((p.len() + 4) as u32).to_be_bytes());
                }
                let code: [u8; 4] = p[4..8].try_into().unwrap();
                match crate::codec(&code) {
                    Codec::Cinepak => (Codec::Cinepak, if p.len() >= 86 { crate::cinepak::config_qt(&p[8..]) } else { vec![0] }),
                    Codec::ProRes => (Codec::ProRes, code.to_vec()),
                    c => (c, Vec::new()),
                }
            }
            "V_MPEG4/ISO/AVC3" => (Codec::NonCouvert("H.264 (avc3 sans configuration)"), prive),
            "V_VP8" => (Codec::Vp8, Vec::new()),
            "V_VP9" => (Codec::Vp9, Vec::new()),
            "V_AV1" => (Codec::Av1, prive),
            "V_THEORA" => (Codec::Theora, prive),
            "V_PRORES" => (Codec::ProRes, prive),
            // RealVideo : les données propres au flux suivent l'en-tête
            // « VIDO » de 26 octets (absent des fichiers de ffmpeg).
            "V_REAL/RV10" | "V_REAL/RV20" | "V_REAL/RV30" | "V_REAL/RV40" => {
                let c = match &codec_id[7..] {
                    "RV10" => Codec::Rv10,
                    "RV20" => Codec::Rv20,
                    "RV30" => Codec::Rv30,
                    _ => Codec::Rv40,
                };
                (c, prive.get(26..).unwrap_or(&[]).to_vec())
            }
            "V_FFV1" => (Codec::NonCouvert("FFV1"), Vec::new()),
            "V_UNCOMPRESSED" => (Codec::NonCouvert("vidéo non compressée"), Vec::new()),
            _ => (Codec::NonCouvert("inconnu"), Vec::new()),
        };
        let codec = match refus {
            Some(r) if !matches!(codec, Codec::NonCouvert(_)) => Codec::NonCouvert(r),
            _ => codec,
        };
        let mut d = Description::nouvelle(codec, codec_id);
        d.largeur = l.min(u16::MAX as u64) as u16;
        d.hauteur = h.min(u16::MAX as u64) as u16;
        d.config = config;
        d.prefixe = prefixe;
        // Taille d'affichage (en pixels, centimètres, pouces ou rapport ; la
        // taille de l'image si elle manque) : proportions des pixels. Comme
        // pour ffmpeg, elles priment sur celles du flux, carrées comprises.
        let (dl, dh) = (dl.unwrap_or(l), dh.unwrap_or(h));
        if unite < 4 && dl > 0 && dh > 0 && l > 0 && h > 0 {
            let (n, m) = (dl.saturating_mul(h), dh.saturating_mul(l));
            let g = pgcd(n, m).max(1);
            if let (Ok(a), Ok(b)) = (u32::try_from(n / g), u32::try_from(m / g)) {
                d.pasp = Some((a, b));
            }
        }
        return Ok(PisteVideo { numero, description: d });
    }
    Err(Erreur::SansPisteVideo)
}

fn pgcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// En-tête d'un bloc (SimpleBlock ou Block) : numéro de piste, instant
/// relatif, drapeaux, et place de la première image dans le bloc.
struct EnteteBloc {
    piste: u64,
    instant: i16,
    drapeaux: u8,
    /// Décalage de la première image depuis le début du contenu du bloc, et sa longueur.
    image: (u64, u64),
}

/// `d` : début du contenu du bloc (au moins quelques dizaines d'octets, ou tout).
fn entete_bloc(d: &[u8], taille: u64) -> Option<EnteteBloc> {
    let (piste, n) = vint(d, false)?;
    let instant = i16::from_be_bytes([*d.get(n)?, *d.get(n + 1)?]);
    let drapeaux = *d.get(n + 2)?;
    let mut p = n + 3;
    let image = match (drapeaux >> 1) & 3 {
        0 => (p as u64, taille.checked_sub(p as u64)?),
        laçage => {
            let nombre = *d.get(p)? as u64 + 1;
            p += 1;
            let premiere = match laçage {
                1 => {
                    // Xiph : tailles en octets de 255 cumulés.
                    let mut t = 0u64;
                    loop {
                        let b = *d.get(p)?;
                        p += 1;
                        t += b as u64;
                        if b != 255 {
                            break;
                        }
                    }
                    // Sauter les tailles des autres images.
                    for _ in 1..nombre.saturating_sub(1) {
                        while *d.get(p)? == 255 {
                            p += 1;
                        }
                        p += 1;
                    }
                    t
                }
                3 => {
                    let (t, k) = vint(d.get(p..)?, false)?;
                    p += k;
                    for _ in 1..nombre.saturating_sub(1) {
                        let (_, k) = vint(d.get(p..)?, false)?;
                        p += k;
                    }
                    t
                }
                _ => taille.checked_sub(p as u64)? / nombre,
            };
            if (p as u64).checked_add(premiere)? > taille {
                return None;
            }
            (p as u64, premiere)
        }
    };
    Some(EnteteBloc { piste, instant, drapeaux, image })
}

/// Contexte du parcours d'une grappe.
struct Parcours<'a> {
    src: &'a dyn Lecture,
    taille_fichier: u64,
    piste: u64,
    echelle_ns: u64,
    blocs: u64,
    cles: Vec<Cle>,
    hors_fichier: u32,
    images: u32,
    /// Image clé qui attend le bloc suivant de la piste (seconde trame possible).
    attente: Option<usize>,
}

impl Parcours<'_> {
    /// Ajoute l'image clé d'un bloc dont le contenu commence à `pos` (taille `taille`).
    fn bloc(&mut self, pos: u64, taille: u64, temps_grappe: u64, cle_groupe: Option<bool>) -> Result<(), Erreur> {
        self.blocs += 1;
        let tete = lire_au_plus(self.src, pos, 64.min(taille as usize).max(4))?;
        let b = match entete_bloc(&tete, taille) {
            Some(b) => b,
            // Tailles d'un laçage plus longues que l'aperçu : on relit plus loin.
            None if tete.len() < taille as usize => match entete_bloc(&lire_au_plus(self.src, pos, 4096.min(taille as usize))?, taille) {
                Some(b) => b,
                None => return Ok(()),
            },
            None => return Ok(()),
        };
        if b.piste != self.piste {
            return Ok(());
        }
        self.images = self.images.saturating_add(1);
        let position = pos + b.image.0;
        let Ok(longueur) = u32::try_from(b.image.1) else { return Ok(()) };
        if let Some(i) = self.attente.take() {
            self.cles[i].suite = Some((position, longueur));
        }
        let cle = cle_groupe.unwrap_or(b.drapeaux & 0x80 != 0);
        if !cle {
            return Ok(());
        }
        if position.checked_add(longueur as u64).is_none_or(|f| f > self.taille_fichier) {
            self.hors_fichier = self.hors_fichier.saturating_add(1);
            return Ok(());
        }
        let t = (temps_grappe as i64).saturating_add(b.instant as i64);
        let instant = t.saturating_mul(self.echelle_ns as i64);
        self.cles.push(Cle { numero: self.images, position, longueur, instant, description: 1, suite: None, coupe: None });
        self.attente = Some(self.cles.len() - 1);
        Ok(())
    }

    /// Parcourt la grappe dont le contenu commence à `debut` et finit au plus
    /// à `fin` ; rend la fin réelle (taille inconnue : premier élément du
    /// premier niveau rencontré).
    fn grappe(&mut self, debut: u64, fin: u64) -> Result<u64, Erreur> {
        let mut pos = debut;
        let mut temps = 0u64;
        let mut n = 0;
        while pos < fin && self.blocs < MAX_BLOCS {
            n += 1;
            if n > MAX_DANS_GRAPPE {
                break;
            }
            let Ok((id, taille, h)) = entete_a(self.src, pos) else { break };
            if matches!(id, CLUSTER | CUES | TAGS | CHAPTERS | ATTACHMENTS | SEEKHEAD | INFO | TRACKS) {
                return Ok(pos); // grappe de taille inconnue : elle s'arrête ici
            }
            let Some(taille) = taille else { break };
            let corps = pos + h as u64;
            match id {
                TIMECODE => temps = uint(&lire_au_plus(self.src, corps, taille.min(8) as usize)?),
                SIMPLEBLOCK => self.bloc(corps, taille, temps, None)?,
                BLOCKGROUP if taille <= 1 << 30 => {
                    // Block, et ReferenceBlock s'il y en a un (sinon image clé).
                    let mut q = corps;
                    let fin_groupe = corps + taille;
                    let mut bloc = None;
                    let mut reference = false;
                    let mut k = 0;
                    while q < fin_groupe && k < 64 {
                        k += 1;
                        let Ok((id, Some(t), h)) = entete_a(self.src, q) else { break };
                        match id {
                            BLOCK => bloc = Some((q + h as u64, t)),
                            REFERENCEBLOCK => reference = true,
                            _ => {}
                        }
                        q = q.saturating_add(h as u64 + t);
                    }
                    if let Some((p, t)) = bloc {
                        self.bloc(p, t, temps, Some(!reference))?;
                    }
                }
                _ => {}
            }
            pos = corps.saturating_add(taille);
        }
        Ok(pos.min(fin))
    }
}

pub fn lire(src: &dyn Lecture) -> Result<Index, Erreur> {
    let taille_fichier = src.taille();
    let (id, Some(t), h) = entete_a(src, 0)? else { return Err(Erreur::Incoherent("en-tête EBML")) };
    if id != EBML {
        return Err(Erreur::ConteneurInconnu);
    }
    let conteneur = genre(src);
    let mut pos = h as u64 + t;
    // Segment (on tolère des éléments Void avant lui).
    let mut segment = None;
    for _ in 0..16 {
        if pos >= taille_fichier {
            break;
        }
        let (id, t, h) = entete_a(src, pos)?;
        if id == SEGMENT {
            let debut = pos + h as u64;
            let fin = t.map_or(taille_fichier, |t| debut.saturating_add(t).min(taille_fichier));
            segment = Some((debut, fin));
            break;
        }
        pos = pos.saturating_add(h as u64).saturating_add(t.ok_or(TRONQUE)?);
    }
    let (seg, fin_seg) = segment.ok_or(Erreur::SansIndex)?;

    // Éléments du premier niveau.
    let (mut info, mut tracks, mut cues) = (None, None, None);
    let mut grappes: Vec<(u64, u64)> = Vec::new(); // (début du contenu, fin)
    let mut pos = seg;
    let mut n = 0;
    while pos + 2 <= fin_seg {
        n += 1;
        if n > MAX_HAUT {
            break;
        }
        let Ok((id, t, h)) = entete_a(src, pos) else { break };
        let corps = pos + h as u64;
        // En-tête qui déborde du segment : corps vide (sinon `fin - corps`
        // passerait sous zéro ; trouvé par les mutations).
        let fin = t.map_or(fin_seg, |t| corps.saturating_add(t).min(fin_seg)).max(corps);
        let lire_corps = |max: u64| -> Result<Option<Vec<u8>>, Erreur> {
            if fin - corps > max {
                return Err(Erreur::TropGrand("élément Matroska"));
            }
            Ok(Some(lire_au_plus(src, corps, (fin - corps) as usize)?))
        };
        match id {
            INFO if info.is_none() => info = lire_corps(MAX_ENTETE)?,
            TRACKS if tracks.is_none() => tracks = lire_corps(MAX_ENTETE)?,
            CUES if cues.is_none() => cues = lire_corps(MAX_CUES).ok().flatten(),
            CLUSTER => {
                if t.is_none() {
                    // Taille inconnue (enregistrement en direct) : on cherche sa fin.
                    let mut p = Parcours { src, taille_fichier, piste: u64::MAX, echelle_ns: 1, blocs: 0, cles: Vec::new(), hors_fichier: 0, images: 0, attente: None };
                    let f = p.grappe(corps, fin_seg)?;
                    grappes.push((corps, f));
                    pos = f; // au moins `corps`, donc après l'en-tête : on avance
                    continue;
                }
                grappes.push((corps, fin));
            }
            _ => {}
        }
        if t.is_none() {
            break;
        }
        pos = fin;
    }
    let tracks = tracks.ok_or(Erreur::Incoherent("Matroska sans pistes (Tracks)"))?;
    let video = piste_video(&tracks)?;
    let (mut echelle_ns, mut duree) = (1_000_000u64, 0f64);
    if let Some(info) = &info {
        for (id, c) in fils(info) {
            match id {
                TIMECODESCALE if uint(c) > 0 => echelle_ns = uint(c),
                DURATION => duree = flottant(c).unwrap_or(0.0),
                _ => {}
            }
        }
    }
    let mut piste = Piste::nouvelle(conteneur, video.numero.min(u32::MAX as u64) as u32, 1_000_000_000);
    if duree.is_finite() && duree > 0.0 {
        piste.duree = (duree * echelle_ns as f64) as u64;
    }
    piste.descriptions.push(video.description);
    let mut p = Parcours { src, taille_fichier, piste: video.numero, echelle_ns, blocs: 0, cles: Vec::new(), hors_fichier: 0, images: 0, attente: None };

    // L'index, s'il désigne bien des images clés de la piste.
    let mut par_index = false;
    if let Some(cues) = &cues {
        let mut points = Vec::new();
        for (id, point) in fils(cues) {
            if id != CUEPOINT {
                continue;
            }
            let mut temps = None;
            for (id, c) in fils(point) {
                match id {
                    CUETIME => temps = Some(uint(c)),
                    CUETRACKPOSITIONS => {
                        let (mut piste, mut grappe, mut relative) = (0, None, None);
                        for (id, c) in fils(c) {
                            match id {
                                CUETRACK => piste = uint(c),
                                CUECLUSTERPOSITION => grappe = Some(uint(c)),
                                CUERELATIVEPOSITION => relative = Some(uint(c)),
                                _ => {}
                            }
                        }
                        if let (true, Some(t), Some(g)) = (piste == video.numero, temps, grappe) {
                            points.push((t, g, relative));
                        }
                    }
                    _ => {}
                }
            }
        }
        if !points.is_empty() {
            par_index = index_cues(&mut p, seg, &points)?;
            if !par_index {
                p.cles.clear();
                p.hors_fichier = 0;
            }
        }
    }
    if !par_index {
        p.images = 0;
        let choisies: Vec<(u64, u64)> = if grappes.len() > MAX_GRAPPES {
            piste.echantillonne = true;
            (0..MAX_GRAPPES).map(|k| grappes[k * grappes.len() / MAX_GRAPPES]).collect()
        } else {
            grappes.clone()
        };
        for (debut, fin) in choisies {
            p.grappe(debut, fin)?;
            if p.blocs >= MAX_BLOCS {
                piste.echantillonne = true;
                break;
            }
        }
        if piste.echantillonne {
            for c in &mut p.cles {
                c.numero = 0;
            }
        }
        piste.echantillons = p.images;
    }
    piste.cles = p.cles;
    piste.hors_fichier = p.hors_fichier;
    if piste.cles.is_empty() && piste.hors_fichier == 0 {
        return Err(Erreur::SansIndex);
    }
    piste.cles.sort_by_key(|c| (c.instant, c.position));
    piste.cles.dedup_by_key(|c| c.position);
    eclaircir(&mut piste);
    Ok(Index { piste, fragmente: false })
}

/// Images clés désignées par l'index : chaque point doit mener à un bloc de
/// la piste, à l'instant annoncé. Faux sinon (l'index est alors ignoré).
fn index_cues(p: &mut Parcours, seg: u64, points: &[(u64, u64, Option<u64>)]) -> Result<bool, Erreur> {
    let mut valides = 0usize;
    for &(temps, grappe, relative) in points {
        let pos_grappe = seg.saturating_add(grappe);
        if pos_grappe >= p.taille_fichier {
            p.hors_fichier = p.hors_fichier.saturating_add(1);
            continue;
        }
        let Ok((CLUSTER, t, h)) = entete_a(p.src, pos_grappe) else { return Ok(false) };
        let corps = pos_grappe + h as u64;
        let fin = t.map_or(p.taille_fichier, |t| corps.saturating_add(t).min(p.taille_fichier));
        // Instant de la grappe : parmi ses premiers éléments (CRC-32, Void avant).
        let mut temps_grappe = None;
        let mut q = corps;
        for _ in 0..4 {
            let Ok((id, Some(t), h)) = entete_a(p.src, q) else { break };
            if id == TIMECODE {
                temps_grappe = Some(uint(&lire_au_plus(p.src, q + h as u64, t.min(8) as usize)?));
                break;
            }
            if matches!(id, SIMPLEBLOCK | BLOCKGROUP) {
                break;
            }
            q = q.saturating_add(h as u64 + t);
        }
        let (avant, hors_avant) = (p.cles.len(), p.hors_fichier);
        match (relative, temps_grappe) {
            (Some(r), Some(tg)) => {
                let pos = corps.saturating_add(r);
                let Ok((id, Some(t), h)) = entete_a(p.src, pos) else { return Ok(false) };
                match id {
                    SIMPLEBLOCK => p.bloc(pos + h as u64, t, tg, Some(true))?,
                    BLOCKGROUP => {
                        let Ok((BLOCK, Some(tb), hb)) = entete_a(p.src, pos + h as u64) else { return Ok(false) };
                        p.bloc(pos + (h + hb) as u64, tb, tg, Some(true))?;
                    }
                    _ => return Ok(false),
                }
                // Bloc suivant de la piste dans la grappe (seconde trame possible).
                let mut q = pos.saturating_add(h as u64 + t);
                for _ in 0..64 {
                    if p.attente.is_none() || q >= fin {
                        break;
                    }
                    let Ok((id, Some(t), h)) = entete_a(p.src, q) else { break };
                    let corps_b = q + h as u64;
                    let (bp, bt) = match id {
                        SIMPLEBLOCK => (corps_b, t),
                        BLOCKGROUP => match entete_a(p.src, corps_b) {
                            Ok((BLOCK, Some(tb), hb)) => (corps_b + hb as u64, tb),
                            _ => break,
                        },
                        CLUSTER | CUES => break,
                        _ => {
                            q = corps_b.saturating_add(t);
                            continue;
                        }
                    };
                    let tete = lire_au_plus(p.src, bp, 64.min(bt as usize).max(4))?;
                    if let Some(b) = entete_bloc(&tete, bt) {
                        if b.piste == p.piste {
                            if let (Some(i), Ok(l)) = (p.attente.take(), u32::try_from(b.image.1)) {
                                p.cles[i].suite = Some((bp + b.image.0, l));
                            }
                        }
                    }
                    q = corps_b.saturating_add(t);
                }
                p.attente = None;
            }
            _ => {
                // Sans position relative : la grappe est parcourue, et l'image
                // clé de la piste à l'instant annoncé retenue.
                let mut q = Parcours { src: p.src, taille_fichier: p.taille_fichier, piste: p.piste, echelle_ns: p.echelle_ns, blocs: 0, cles: Vec::new(), hors_fichier: 0, images: 0, attente: None };
                q.grappe(corps, fin)?;
                if let Some(c) = q.cles.into_iter().find(|c| c.instant == (temps as i64).saturating_mul(p.echelle_ns as i64)) {
                    p.cles.push(c);
                }
            }
        }
        if p.cles.len() > avant {
            let c = p.cles.last_mut().expect("ajoutée");
            if c.instant != (temps as i64).saturating_mul(p.echelle_ns as i64) {
                return Ok(false); // le point ne désigne pas le bon bloc
            }
            c.numero = 0;
            valides += 1;
        } else if p.hors_fichier == hors_avant {
            return Ok(false); // ni bloc de la piste, ni bloc au-delà de la fin
        }
    }
    Ok(valides > 0)
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn entiers_et_lacage() {
        assert_eq!(vint(&[0x81], false), Some((1, 1)));
        assert_eq!(vint(&[0x40, 0x02], false), Some((2, 2)));
        assert_eq!(vint(&[0x1A, 0x45, 0xDF, 0xA3], true), Some((0x1A45_DFA3, 4)));
        assert_eq!(entete(&[0xA3, 0xFF]), Some((0xA3, None, 2)));
        assert!(vint(&[0], false).is_none());
        // Bloc simple : piste 1, instant 5, image clé, sans laçage.
        let b = [0x81, 0, 5, 0x80, 9, 9, 9];
        let e = entete_bloc(&b, 7).unwrap();
        assert_eq!((e.piste, e.instant, e.drapeaux, e.image), (1, 5, 0x80, (4, 3)));
        // Laçage Xiph : 3 images de 300, 2 et le reste.
        let mut b = vec![0x81, 0, 0, 0x82, 2, 255, 45, 2];
        b.extend(vec![7u8; 310]);
        let e = entete_bloc(&b, b.len() as u64).unwrap();
        assert_eq!(e.image, (8, 300));
        // Laçage EBML : 2 images, la première de 3 octets.
        let b = [0x81, 0, 0, 0x86, 1, 0x83, 1, 2, 3, 4, 5];
        assert_eq!(entete_bloc(&b, 11).unwrap().image, (6, 3));
        // Laçage fixe : 2 images de 2 octets.
        let b = [0x81, 0, 0, 0x84, 1, 1, 2, 3, 4];
        assert_eq!(entete_bloc(&b, 9).unwrap().image, (5, 2));
        // Laçage incohérent : refusé.
        assert!(entete_bloc(&[0x81, 0, 0, 0x82, 1, 200], 6).is_none());
    }

    #[test]
    fn element_qui_deborde_du_segment() {
        // Segment de 4 octets dont le seul élément (Info) a son octet de
        // taille après la fin du segment : erreur, pas de soustraction
        // négative (trouvé par les mutations de la quarante-cinquième passe).
        let d: Vec<u8> = vec![0x1A, 0x45, 0xDF, 0xA3, 0x80, 0x18, 0x53, 0x80, 0x67, 0x84, 0x15, 0x49, 0xA9, 0x66, 0x81, 0];
        assert!(lire(&d).is_err());
    }
}

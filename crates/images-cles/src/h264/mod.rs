//! Décodage d'une image clé H.264 (AVC), en Rust sûr.
//!
//! Couvert : tranches I, de 8 à 14 bits, monochrome, 4:2:0, 4:2:2 ou 4:4:4 ;
//! CAVLC et CABAC ; prédiction 4×4, 8×8 et 16×16 ; matrices de
//! quantification ; plusieurs tranches ; macroblocs I_PCM ; macroblocs sans
//! perte (transformée contournée, DPCM) ; filtre anti-blocs. Images
//! progressives, images MBAFF (paires de macroblocs d'image ou de trame) et
//! images en trames séparées (PAFF). Profils Baseline (sans FMO), Main,
//! High, High 10, High 4:2:2, High 4:4:4 Predictive et leurs variantes
//! intra, CAVLC 4:4:4 Intra.
//!
//! Un flux 4:4:4 dont la VUI déclare la matrice 0 (RVB) donne des plans G, B,
//! R (`gbrp` de ffmpeg) ; 4:2:0 à 4:4:4 au-delà de 8 bits, deux octets par
//! échantillon.
//!
//! Une image en trames séparées dont la seconde trame n'est pas intra (paire
//! I/P, fréquente en diffusion) n'a qu'une trame décodable : l'autre est
//! interpolée, et l'image le dit (`Plans::trame_seule`).
//!
//! Entrée : configuration `avcC` et échantillon à longueurs (MP4, Matroska),
//! ou flux à codes de départ (AVI, MPEG-TS), avec les ensembles de paramètres
//! dans la configuration ou dans l'image.
//!
//! Refusé, par une erreur explicite (l'appelant passe alors à ffmpeg) : plans
//! de couleur séparés, profondeurs de luminance et de chrominance
//! différentes, groupes de tranches (FMO), partitions de données, image clé
//! faite de tranches P ou B.

mod bits;
mod cabac;
mod filtre;
mod image;
mod intra;
mod params;
mod tables;

use bits::{rbsp, Bits};
/// Lecteur de RBSP (Exp-Golomb), aussi pour les ensembles de paramètres HEVC.
pub use bits::Bits as BitsPublics;
use image::{Contexte, Format, Image, Lecteur};
use params::{Pps, Sps};

use crate::{flux, Erreur, Plans};

/// Unités NAL d'un échantillon : longueur sur `taille` octets, puis l'unité.
fn nals(data: &[u8], taille: usize) -> Result<Vec<&[u8]>, Erreur> {
    let mut out = Vec::new();
    let mut reste = data;
    while !reste.is_empty() {
        if reste.len() < taille {
            return Err(Erreur::Incoherent("échantillon H.264 tronqué"));
        }
        let n = reste[..taille].iter().fold(0usize, |n, &b| (n << 8) | b as usize);
        reste = &reste[taille..];
        if n > reste.len() {
            return Err(Erreur::Incoherent("unité NAL plus longue que l'échantillon"));
        }
        out.push(&reste[..n]);
        reste = &reste[n..];
    }
    Ok(out)
}

/// Unités NAL d'un échantillon : à longueurs sur `taille` octets si la
/// configuration est une `avcC` et que les longueurs couvrent l'échantillon
/// (un échantillon qui commence par une unité de 256 à 511 octets commence
/// aussi par 00 00 01), sinon à codes de départ s'il en commence par un.
fn decouper(avcc: bool, taille: usize, donnees: &[u8]) -> Result<Vec<&[u8]>, Erreur> {
    if a_codes_de_depart(avcc, taille, donnees) {
        Ok(flux::nals_annexe_b(donnees))
    } else {
        nals(donnees, taille)
    }
}

/// L'échantillon est-il à codes de départ (voir `decouper`) ?
fn a_codes_de_depart(avcc: bool, taille: usize, donnees: &[u8]) -> bool {
    if avcc && nals(donnees, taille).is_ok_and(|v| v.iter().all(|n| n.first().is_some_and(|h| h & 0x80 == 0))) {
        return false;
    }
    flux::annexe_b(donnees)
}

struct Etat {
    spss: Vec<Option<Sps>>,
    ppss: Vec<Option<Pps>>,
}

impl Etat {
    fn ensemble(&mut self, nal: &[u8]) -> Result<(), Erreur> {
        let d = rbsp(nal);
        match nal.first().map(|b| b & 0x1F) {
            Some(7) => {
                let s = params::sps(&d)?;
                let id = s.id as usize;
                self.spss[id] = Some(s);
            }
            Some(8) => {
                let p = params::pps(&d, &self.spss)?;
                let id = p.id as usize;
                self.ppss[id] = Some(p);
            }
            _ => {}
        }
        Ok(())
    }
}

/// Ensembles de paramètres d'un flux, lus au fil du flux, pour lire les
/// en-têtes de tranche sans relire les ensembles à chaque image.
pub struct Parametres(Etat);

impl Default for Parametres {
    fn default() -> Parametres {
        Parametres(Etat { spss: vec![None; 32], ppss: vec![None; 256] })
    }
}

impl Parametres {
    /// SPS ou PPS (unité NAL sans code de départ) ; un ensemble illisible est ignoré.
    pub fn ajouter(&mut self, nal: &[u8]) {
        let _ = self.0.ensemble(nal);
    }

    /// (trame, trame du bas, frame_num) d'une tranche (unité NAL sans code de départ).
    pub fn tranche(&self, nal: &[u8]) -> Option<(bool, bool, u32)> {
        let h = *nal.first()?;
        let ty = h & 0x1F;
        if !matches!(ty, 1 | 5) {
            return None;
        }
        let d = rbsp(nal);
        let th = params::tranche(&mut Bits::new(&d), ty, (h >> 5) & 3, &self.0.ppss, &self.0.spss).ok()?;
        Some((th.champ, th.bas, th.frame_num))
    }
}

/// Identifiant d'un SPS ou d'un PPS (unité NAL sans code de départ).
pub fn identifiant(nal: &[u8]) -> Option<u32> {
    let d = rbsp(nal);
    let mut b = Bits::new(d.get(1..)?);
    if nal.first()? & 0x1F == 7 {
        b.sauter(24).ok()?;
    }
    b.ue().ok()
}

/// Cadence annoncée par un SPS (unité NAL sans code de départ) :
/// (num_units_in_tick, time_scale).
pub fn cadence(nal: &[u8]) -> Option<(u32, u32)> {
    params::sps(&rbsp(nal)).ok()?.cadence
}

/// Première tranche d'une image : (trame, trame du bas, frame_num), avec les
/// ensembles de paramètres de `config` (à codes de départ) et de l'image.
pub fn premiere_tranche(config: &[u8], donnees: &[u8]) -> Option<(bool, bool, u32)> {
    let mut etat = Etat { spss: vec![None; 32], ppss: vec![None; 256] };
    for nal in flux::nals_annexe_b(config).into_iter().chain(flux::nals_annexe_b(donnees)) {
        let h = *nal.first()?;
        match h & 0x1F {
            7 | 8 => {
                let _ = etat.ensemble(nal);
            }
            ty @ (1 | 5) => {
                let d = rbsp(nal);
                let th = params::tranche(&mut Bits::new(&d), ty, (h >> 5) & 3, &etat.ppss, &etat.spss).ok()?;
                return Some((th.champ, th.bas, th.frame_num));
            }
            _ => {}
        }
    }
    None
}

/// L'échantillon ne porte-t-il qu'une trame, sans sa complémentaire ?
/// (Image en trames séparées dont chaque trame est un échantillon.)
pub fn trame_isolee(config: &[u8], donnees: &[u8]) -> bool {
    let mut etat = Etat { spss: vec![None; 32], ppss: vec![None; 256] };
    let mut taille = 4;
    if config.first() == Some(&1) && config.len() >= 7 {
        taille = (config[4] & 3) as usize + 1;
        let mut pos = 5;
        for k in 0..2 {
            let Some(&n) = config.get(pos) else { return false };
            let n = if k == 0 { n & 0x1F } else { n } as usize;
            pos += 1;
            for _ in 0..n {
                let Some(l) = config.get(pos..pos + 2) else { return false };
                let l = u16::from_be_bytes([l[0], l[1]]) as usize;
                let Some(nal) = config.get(pos + 2..pos + 2 + l) else { return false };
                let _ = etat.ensemble(nal);
                pos += 2 + l;
            }
        }
    } else {
        for nal in flux::nals_annexe_b(config) {
            let _ = etat.ensemble(nal);
        }
    }
    let unites = decouper(config.first() == Some(&1), taille, donnees).unwrap_or_default();
    let mut premiere: Option<bool> = None;
    for nal in unites {
        let Some(&h) = nal.first() else { continue };
        let (ty, nal_ref) = (h & 0x1F, (h >> 5) & 3);
        match ty {
            7 | 8 => {
                let _ = etat.ensemble(nal);
            }
            1 | 5 => {
                let d = rbsp(nal);
                let Ok(th) = params::tranche(&mut Bits::new(&d), ty, nal_ref, &etat.ppss, &etat.spss) else { return false };
                match premiere {
                    None if !th.champ => return false,
                    None => premiere = Some(th.bas),
                    Some(bas) if !th.champ || th.bas != bas => return false,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    premiere.is_some()
}

/// Version de x264 d'une SEI de données utilisateur non enregistrées
/// (unité NAL 6, sans code de départ), comme ffmpeg la lit : « x264 - core
/// N » après les 16 octets de l'UUID, N > 0.
pub fn version_x264(nal: &[u8]) -> Option<u32> {
    if nal.first()? & 0x1F != 6 {
        return None;
    }
    let d = rbsp(nal);
    let mut i = 0;
    let mut version = None;
    // Messages SEI : type et taille (octets 0xFF cumulés), charge utile.
    while i < d.len() && d[i] != 0x80 {
        let mut lire = || -> Option<usize> {
            let mut v = 0usize;
            loop {
                let b = *d.get(i)?;
                i += 1;
                v += b as usize;
                if b != 0xFF {
                    return Some(v);
                }
            }
        };
        let (genre, taille) = (lire()?, lire()?);
        let charge = d.get(i..i.checked_add(taille)?)?;
        i += taille;
        if genre == 5 && taille > 16 {
            if let Some(v) = core_x264(&charge[16..]) {
                version = Some(v);
            }
        }
    }
    version
}

/// Unités NAL d'un échantillon, avec la taille des longueurs (avcC) ou à
/// codes de départ ; `taille` : celle que donne `config` (avcC), sinon 4.
fn unites<'a>(config: &[u8], donnees: &'a [u8]) -> Vec<&'a [u8]> {
    let avcc = config.first() == Some(&1) && config.len() >= 7;
    decouper(avcc, if avcc { (config[4] & 3) as usize + 1 } else { 4 }, donnees).unwrap_or_default()
}

/// Ensembles de paramètres de `config` (avcC, ou à codes de départ) et de l'échantillon.
fn sps_de(config: &[u8], donnees: &[u8]) -> Vec<Sps> {
    let mut v = Vec::new();
    let mut ajouter = |nal: &[u8]| {
        if nal.first().is_some_and(|h| h & 0x1F == 7) {
            if let Ok(s) = params::sps(&rbsp(nal)) {
                v.push(s);
            }
        }
    };
    if config.first() == Some(&1) && config.len() >= 7 {
        // avcC : SPS après l'octet 5.
        let mut pos = 6;
        for _ in 0..config[5] & 0x1F {
            let Some(l) = config.get(pos..pos + 2) else { break };
            let l = u16::from_be_bytes([l[0], l[1]]) as usize;
            let Some(nal) = config.get(pos + 2..pos + 2 + l) else { break };
            ajouter(nal);
            pos += 2 + l;
        }
    } else {
        flux::nals_annexe_b(config).into_iter().for_each(&mut ajouter);
    }
    unites(config, donnees).into_iter().for_each(&mut ajouter);
    v
}

/// L'image dépend-elle de la version de x264 (4:4:4, ou profil High 4:4:4
/// Predictive : `Contexte::x264`) sans que l'échantillon ni la configuration
/// ne la portent ? L'appelant cherche alors la SEI de x264 au début du flux
/// (x264 ne l'écrit qu'avec la première image), et la met en tête de
/// l'échantillon (`prefixer_nal`), comme ffmpeg qui retient la version lue.
pub fn version_x264_manquante(config: &[u8], donnees: &[u8]) -> bool {
    let concerne = sps_de(config, donnees).iter().any(|s| s.chroma == 3 || s.profil == 244);
    concerne && !flux::nals_annexe_b(config).into_iter().chain(unites(config, donnees)).any(|n| version_x264(n).is_some())
}

/// L'unité NAL SEI qui porte la version de x264, s'il y en a une.
pub fn sei_x264<'a>(config: &[u8], donnees: &'a [u8]) -> Option<&'a [u8]> {
    unites(config, donnees).into_iter().find(|n| version_x264(n).is_some())
}

/// `nal` en tête de l'échantillon, dans le format de celui-ci.
pub fn prefixer_nal(config: &[u8], donnees: &[u8], nal: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(nal.len() + 4 + donnees.len());
    let avcc = config.first() == Some(&1) && config.len() >= 7;
    let taille = if avcc { (config[4] & 3) as usize + 1 } else { 4 };
    if a_codes_de_depart(avcc, taille, donnees) {
        v.extend_from_slice(&[0, 0, 0, 1]);
    } else {
        v.extend_from_slice(&(nal.len() as u64).to_be_bytes()[8 - taille..]);
    }
    v.extend_from_slice(nal);
    v.extend_from_slice(donnees);
    v
}

/// sscanf(texte, "x264 - core %d") : blancs facultatifs autour de « - » et
/// avant le nombre, signe permis.
fn core_x264(t: &[u8]) -> Option<u32> {
    let blancs = |t: &[u8]| -> usize { t.iter().take_while(|c| c.is_ascii_whitespace()).count() };
    let mut i = 0;
    for mot in [&b"x264"[..], b"-", b"core"] {
        i += blancs(&t[i..]);
        if !t[i..].starts_with(mot) {
            return None;
        }
        i += mot.len();
    }
    i += blancs(&t[i..]);
    let negatif = match t.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let chiffres: Vec<u8> = t[i..].iter().take_while(|c| c.is_ascii_digit()).copied().collect();
    if chiffres.is_empty() || negatif {
        return None;
    }
    let v = std::str::from_utf8(&chiffres).ok()?.parse::<u64>().ok()?;
    (v > 0 && v <= i32::MAX as u64).then_some(v as u32)
}

/// Une image en cours : image décodée, ce qui l'identifie, son SPS.
struct EnCours {
    img: Image,
    cle: (bool, bool, u32, Option<u32>, u32, u32),
    sps: u32,
    /// La seconde trame de la paire n'est pas intra.
    complete: bool,
}

/// `config` : contenu de `avcC`, ou ensembles de paramètres à codes de
/// départ, ou rien ; `donnees` : l'image clé (à longueurs ou à codes de départ).
pub fn decoder(config: &[u8], donnees: &[u8]) -> Result<Plans, Erreur> {
    let mut etat = Etat { spss: vec![None; 32], ppss: vec![None; 256] };
    let mut taille = 4;
    if config.first() == Some(&1) {
        if config.len() < 7 {
            return Err(Erreur::Incoherent("avcC illisible"));
        }
        taille = (config[4] & 3) as usize + 1;
        // Ensembles de paramètres de avcC : SPS, puis PPS.
        let mut pos = 5;
        for k in 0..2 {
            let n = if k == 0 { config[pos] & 0x1F } else { *config.get(pos).ok_or(Erreur::Incoherent("avcC tronquée"))? } as usize;
            pos += 1;
            for _ in 0..n {
                let l = config.get(pos..pos + 2).ok_or(Erreur::Incoherent("avcC tronquée"))?;
                let l = u16::from_be_bytes([l[0], l[1]]) as usize;
                let nal = config.get(pos + 2..pos + 2 + l).ok_or(Erreur::Incoherent("avcC tronquée"))?;
                etat.ensemble(nal)?;
                pos += 2 + l;
            }
        }
    } else if !config.is_empty() {
        for nal in flux::nals_annexe_b(config) {
            if matches!(nal.first().map(|h| h & 0x1F), Some(7 | 8)) {
                // Un ensemble illisible de la configuration n'empêche pas ceux de l'image.
                let _ = etat.ensemble(nal);
            }
        }
    }
    let unites = decouper(config.first() == Some(&1), taille, donnees)?;
    // Version de x264 : SEI de la configuration (flux à codes de départ) ou
    // de l'échantillon (l'appelant y place celle du début du flux).
    let mut x264 = None;
    for nal in flux::nals_annexe_b(config).into_iter().chain(unites.iter().copied()) {
        if let Some(v) = version_x264(nal) {
            x264 = Some(v);
        }
    }

    let mut finies: Vec<EnCours> = Vec::new();
    let mut cours: Option<EnCours> = None;
    for nal in unites {
        let Some(&h) = nal.first() else { continue };
        if h & 0x80 != 0 {
            return Err(Erreur::Incoherent("unité NAL invalide"));
        }
        let (ty, nal_ref) = (h & 0x1F, (h >> 5) & 3);
        match ty {
            7 | 8 => etat.ensemble(nal)?,
            2..=4 => return Err(Erreur::CodecNonCouvert("H.264 : partitions de données".into())),
            1 | 5 => {
                let d = rbsp(nal);
                let mut b = Bits::new(&d);
                let th = params::tranche(&mut b, ty, nal_ref, &etat.ppss, &etat.spss)?;
                if th.redondante {
                    continue;
                }
                // Nouvelle image : la précédente est finie.
                let nouvelle = cours.as_ref().is_some_and(|c| c.cle != th.image() || (th.premier_mb == 0 && c.img.mbs[0].tranche != 0));
                if nouvelle {
                    finies.push(cours.take().expect("image en cours"));
                }
                // Une image entière, ou deux trames : c'est assez.
                let premiere = finies.first();
                if let Some(p) = premiere {
                    if !p.img.champ || finies.len() >= 2 {
                        break;
                    }
                }
                if th.genre != 2 {
                    if premiere.is_none() && cours.is_none() {
                        return Err(Erreur::CodecNonCouvert(format!(
                            "H.264 : {}",
                            if th.genre <= 1 { "image clé avec des tranches P ou B (rafraîchissement progressif ?)" } else { "tranches SP ou SI" }
                        )));
                    }
                    if let Some(c) = cours.as_mut() {
                        if premiere.is_none() {
                            return Err(Erreur::CodecNonCouvert("H.264 : image clé faite de tranches I et P".into()));
                        }
                        c.complete = false;
                    }
                    // Seconde trame d'une paire I/P : seule la première se décode.
                    break;
                }
                let pps = etat.ppss[th.pps as usize].as_ref().ok_or(Erreur::Incoherent("tranche sans son PPS"))?;
                let sps = etat.spss[pps.sps as usize].as_ref().ok_or(Erreur::Incoherent("PPS sans son SPS"))?;
                if let Some(p) = premiere {
                    if !th.champ || th.bas == p.cle.1 || p.sps != sps.id {
                        break; // pas la trame complémentaire : on s'en tient à la première
                    }
                }
                let mbaff = sps.mbaff && !th.champ;
                let format = Format { idc: sps.chroma, bd: sps.bd };
                let c = cours.get_or_insert_with(|| EnCours {
                    img: Image::new(sps.largeur_mbs, sps.hauteur_mbs / if th.champ { 2 } else { 1 }, format, mbaff, th.champ),
                    cle: th.image(),
                    sps: sps.id,
                    complete: true,
                });
                if c.sps != sps.id || c.img.l != sps.largeur_mbs || c.img.f != format {
                    return Err(Erreur::Incoherent("tranches d'une même image sur des SPS différents"));
                }
                let im = &mut c.img;
                im.filtres.push(th.filtre);
                let echelles = image::echelles(&pps.matrices);
                let mut ctx = Contexte { sps, pps, echelles: &echelles, tranche: im.filtres.len() as u32, qp: th.qp, x264 };
                let n = im.l * im.h;
                let mut a = th.premier_mb * (1 + mbaff as usize);
                let mut lec = if pps.cabac {
                    while !b.aligne() {
                        if b.bit()? != 1 {
                            return Err(Erreur::Incoherent("cabac_alignment_one_bit nul"));
                        }
                    }
                    Lecteur::Cabac(Box::new(cabac::Cabac::new(b, th.qp - format.decalage())?))
                } else {
                    Lecteur::Cavlc(b)
                };
                loop {
                    if a >= n || im.mbs[a].tranche != 0 {
                        return Err(Erreur::Incoherent("tranche qui déborde ou recouvre une autre"));
                    }
                    if mbaff && a.is_multiple_of(2) {
                        im.champ_de_paire(&mut lec, a, ctx.tranche)?;
                    }
                    im.macrobloc(&mut lec, a, &mut ctx)?;
                    a += 1;
                    let fin = match &mut lec {
                        // Pas de end_of_slice_flag entre les deux macroblocs d'une paire (7.3.4).
                        Lecteur::Cabac(_) if mbaff && a % 2 == 1 => false,
                        Lecteur::Cabac(c) => {
                            let f = c.terminaison() == 1;
                            c.verifier()?;
                            f
                        }
                        Lecteur::Cavlc(b) => !b.encore(),
                    };
                    if fin {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(c) = cours.take() {
        finies.push(c);
    }
    let mut finies = finies.into_iter();
    let mut premiere = finies.next().ok_or(Erreur::Incoherent("image clé H.264 sans tranche"))?;
    if premiere.img.mbs.iter().any(|m| m.tranche == 0) {
        return Err(Erreur::Incoherent("image clé H.264 incomplète"));
    }
    filtre::filtrer(&mut premiere.img);
    let sps = etat.spss[premiere.sps as usize].clone().ok_or(Erreur::Incoherent("SPS disparu"))?;
    let f = premiere.img.f;
    let (cw, ch) = f.mb_c();
    let (l, hp) = (premiere.img.l * 16, sps.hauteur_mbs * 16);
    let (lc, hc) = (premiere.img.l * cw, sps.hauteur_mbs * ch);
    let (y, cb, cr, trame_seule);
    if !premiere.img.champ {
        let i = premiere.img;
        (y, cb, cr, trame_seule) = (i.y, i.cb, i.cr, false);
    } else {
        // Trames : entrelacées, ou la seconde interpolée si elle manque.
        let seconde = finies.next().filter(|s| s.complete && !s.img.mbs.iter().any(|m| m.tranche == 0));
        let seconde = seconde.map(|mut s| {
            filtre::filtrer(&mut s.img);
            s
        });
        let bas_premier = premiere.cle.1;
        let plan = |(lw, hw): (usize, usize), f: &dyn Fn(&Image) -> &Vec<u16>, autre: Option<&Image>| -> Vec<u16> {
            let mut out = vec![0u16; lw * hw];
            let p = f(&premiere.img);
            for r in 0..hw / 2 {
                let dst = 2 * r + bas_premier as usize;
                out[dst * lw..(dst + 1) * lw].copy_from_slice(&p[r * lw..(r + 1) * lw]);
            }
            for r in 0..hw / 2 {
                let dst = 2 * r + 1 - bas_premier as usize;
                match autre {
                    Some(s) => out[dst * lw..(dst + 1) * lw].copy_from_slice(&f(s)[r * lw..(r + 1) * lw]),
                    None => {
                        // Ligne manquante : moyenne des lignes voisines de l'autre trame.
                        let (h0, h1) = if bas_premier { (r.saturating_sub(1), r) } else { (r, (r + 1).min(hw / 2 - 1)) };
                        for x in 0..lw {
                            out[dst * lw + x] = ((p[h0 * lw + x] as u32 + p[h1 * lw + x] as u32).div_ceil(2)) as u16;
                        }
                    }
                }
            }
            out
        };
        let s = seconde.as_ref().map(|s| &s.img);
        y = plan((l, hp), &|i: &Image| &i.y, s);
        (cb, cr) = if cw > 0 { (plan((lc, hc), &|i: &Image| &i.cb, s), plan((lc, hc), &|i: &Image| &i.cr, s)) } else { (Vec::new(), Vec::new()) };
        trame_seule = s.is_none();
    }
    // Recadrage, puis échantillons sur un octet (8 bits) ou deux (petit-boutistes).
    let [g, d, ht, bas] = sps.recadrage;
    let (largeur, hauteur) = (l - g - d, hp - ht - bas);
    let octets = |p: &[u16], lp: usize, (x0, y0, w, h): (usize, usize, usize, usize)| -> Vec<u8> {
        let mut out = Vec::with_capacity(w * h * if f.bd > 8 { 2 } else { 1 });
        for r in y0..y0 + h {
            for &v in &p[r * lp + x0..r * lp + x0 + w] {
                if f.bd > 8 {
                    out.extend_from_slice(&v.to_le_bytes());
                } else {
                    out.push(v as u8);
                }
            }
        }
        out
    };
    let yy = octets(&y, l, (g, ht, largeur, hauteur));
    // SubWidthC, SubHeightC ; 2 en monochrome (sans plans de chrominance).
    let (sous_h, sous_v) = match f.idc {
        1 => (2, 2),
        2 => (2, 1),
        3 => (1, 1),
        _ => (2, 2),
    };
    let (ccb, ccr) = if cw > 0 {
        let fen = (g / sous_h, ht / sous_v, largeur / sous_h, hauteur / sous_v);
        (octets(&cb, lc, fen), octets(&cr, lc, fen))
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(Plans { largeur, hauteur, y: yy, cb: ccb, cr: ccr, a: Vec::new(), sous_h, sous_v, profondeur: f.bd as u8, couleurs: sps.couleurs, sar: sps.sar, trame_seule })
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Trames en deux échantillons (MP4) : chacune seule se reconnaît, la
    /// paire non ; la première seule se décode avec l'autre interpolée.
    #[test]
    fn trames_isolees() {
        let mp4 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/jm-paff-cavlc.mp4")).unwrap();
        let v = crate::Video::ouvrir(&mp4).unwrap();
        let c = v.cles()[0];
        let (p, n) = c.suite.unwrap();
        let premiere = &mp4[c.position as usize..(c.position + c.longueur as u64) as usize];
        let seconde = &mp4[p as usize..p as usize + n as usize];
        let config = &v.piste.descriptions[0].config;
        assert!(trame_isolee(config, premiere));
        let mut paire = premiere.to_vec();
        paire.extend_from_slice(seconde);
        assert!(!trame_isolee(config, &paire));
        assert!(decoder(config, premiere).unwrap().trame_seule);
        let entiere = decoder(config, &paire).unwrap();
        assert!(!entiere.trame_seule);
        // Une image progressive n'est pas une trame.
        let h = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/h264.mp4")).unwrap();
        let v = crate::Video::ouvrir(&h).unwrap();
        let c = v.cles()[0];
        assert!(!trame_isolee(&v.piste.descriptions[0].config, &h[c.position as usize..(c.position + c.longueur as u64) as usize]));
    }

    /// Échantillon à longueurs dont la première unité mesure de 256 à 511
    /// octets : il commence par 00 00 01, sans être à codes de départ.
    #[test]
    fn longueur_qui_ressemble_a_un_code_de_depart() {
        let h = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/h264.mp4")).unwrap();
        let v = crate::Video::ouvrir(&h).unwrap();
        let c = v.cles()[0];
        let config = &v.piste.descriptions[0].config;
        let donnees = &h[c.position as usize..(c.position + c.longueur as u64) as usize];
        // Unité de bourrage (type 12) de 300 octets en tête.
        let mut bourrage = vec![0x0C];
        bourrage.extend(std::iter::repeat_n(0xFF, 298));
        bourrage.push(0x80);
        let d = prefixer_nal(config, donnees, &bourrage);
        assert!(d.starts_with(&[0, 0, 1, 0x2C]));
        assert_eq!(decoder(config, &d).unwrap().y, decoder(config, donnees).unwrap().y);
        assert!(!trame_isolee(config, &d));
    }

    #[test]
    fn version_de_x264() {
        let sei = |texte: &[u8]| {
            let mut n = vec![0x06, 0x05, (16 + texte.len()) as u8];
            n.extend_from_slice(&[0xDC; 16]);
            n.extend_from_slice(texte);
            n.push(0x80);
            n
        };
        assert_eq!(version_x264(&sei(b"x264 - core 150 r2833 df79067")), Some(150));
        assert_eq!(version_x264(&sei(b"x264-core 151")), Some(151));
        assert_eq!(version_x264(&sei(b"x264 - core   +42 ")), Some(42));
        assert_eq!(version_x264(&sei(b"x264 - core 0")), None);
        assert_eq!(version_x264(&sei(b"x264 - core -3")), None);
        assert_eq!(version_x264(&sei(b"x265 - core 150")), None);
        // Autre message SEI avant (période de tampon), puis celui de x264.
        let mut deux = vec![0x06, 0x00, 0x01, 0x80];
        deux.extend_from_slice(&sei(b"x264 - core 148")[1..]);
        assert_eq!(version_x264(&deux), Some(148));
        assert_eq!(version_x264(&[0x06, 0x05, 0xFF]), None);
    }
}

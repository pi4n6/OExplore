//! Image clé HEVC décodée par `heic-decoder`, le décodeur des photos HEIC.
//!
//! Une photo HEIC est une image HEVC complète, comme une image clé de vidéo
//! (IDR, CRA ou BLA). Plutôt que d'appeler les fonctions internes, instables,
//! du décodeur, l'image clé est enveloppée dans un fichier HEIF minimal, en
//! mémoire : la configuration `hvcC` de la vidéo, recopiée telle quelle, et
//! les octets de l'échantillon. Le décodeur est alors appelé par son API
//! publique, qui applique la fenêtre de conformité (recadrage) et convertit
//! les couleurs.

use crate::Erreur;

/// Types d'unités NAL des ensembles de paramètres (VPS, SPS, PPS).
const NAL_VPS: u8 = 32;
const NAL_PPS: u8 = 34;

/// Image décodée : plans YCbCr (pour l'empreinte) et RVBA.
pub struct Decodee {
    pub largeur: u32,
    pub hauteur: u32,
    pub rgba: Vec<u8>,
    /// Plans Y, Cb, Cr à la suite, 8 bits sur un octet, au-delà sur deux
    /// octets petit-boutistes : la disposition de `ffmpeg -f rawvideo`
    /// (`yuv420p`, `yuv420p10le`, `yuv422p10le`…).
    pub plans: Vec<u8>,
    pub format_plans: String,
}

/// Unités NAL d'un échantillon (longueur sur `taille` octets, puis l'unité).
fn nals(data: &[u8], taille: usize) -> Result<Vec<&[u8]>, Erreur> {
    let mut out = Vec::new();
    let mut reste = data;
    while !reste.is_empty() {
        if reste.len() < taille {
            return Err(Erreur::Incoherent("échantillon HEVC tronqué"));
        }
        let mut n = 0usize;
        for &b in &reste[..taille] {
            n = (n << 8) | b as usize;
        }
        reste = &reste[taille..];
        if n > reste.len() {
            return Err(Erreur::Incoherent("unité NAL plus longue que l'échantillon"));
        }
        out.push(&reste[..n]);
        reste = &reste[n..];
    }
    Ok(out)
}

/// Tableaux de `hvcC` : (octet de type, unités).
type Tableaux<'a> = Vec<(u8, Vec<&'a [u8]>)>;

fn tableaux(hvcc: &[u8]) -> Result<Tableaux<'_>, Erreur> {
    let n = *hvcc.get(22).ok_or(Erreur::Incoherent("hvcC tronquée"))?;
    let mut pos = 23usize;
    let mut out = Vec::new();
    for _ in 0..n {
        let t = *hvcc.get(pos).ok_or(Erreur::Incoherent("hvcC tronquée"))?;
        let k = hvcc.get(pos + 1..pos + 3).ok_or(Erreur::Incoherent("hvcC tronquée"))?;
        let k = u16::from_be_bytes([k[0], k[1]]);
        pos += 3;
        let mut unites = Vec::new();
        for _ in 0..k {
            let l = hvcc.get(pos..pos + 2).ok_or(Erreur::Incoherent("hvcC tronquée"))?;
            let l = u16::from_be_bytes([l[0], l[1]]) as usize;
            pos += 2;
            unites.push(hvcc.get(pos..pos + l).ok_or(Erreur::Incoherent("hvcC tronquée"))?);
            pos += l;
        }
        out.push((t, unites));
    }
    Ok(out)
}

/// `hvcC` avec les ensembles de paramètres transmis dans l'échantillon
/// (pistes `hev1`) : ceux-ci remplacent ceux de même type.
fn hvcc_complete(hvcc: &[u8], echantillon: &[u8]) -> Result<Vec<u8>, Erreur> {
    let taille = (*hvcc.get(21).ok_or(Erreur::Incoherent("hvcC tronquée"))? & 3) as usize + 1;
    let mut dans_flux: Tableaux = Vec::new();
    for nal in nals(echantillon, taille)? {
        let Some(&b0) = nal.first() else { continue };
        let t = (b0 >> 1) & 0x3F;
        if (NAL_VPS..=NAL_PPS).contains(&t) {
            match dans_flux.iter_mut().find(|(k, _)| *k == t) {
                Some((_, v)) => v.push(nal),
                None => dans_flux.push((t, vec![nal])),
            }
        }
    }
    if dans_flux.is_empty() {
        return Ok(hvcc.to_vec());
    }
    let mut tous: Tableaux = tableaux(hvcc)?.into_iter().filter(|(t, _)| !dans_flux.iter().any(|(k, _)| *k == (t & 0x3F))).collect();
    for (t, v) in dans_flux {
        tous.push((0x80 | t, v));
    }
    let mut out = hvcc[..22].to_vec();
    out.push(u8::try_from(tous.len()).map_err(|_| Erreur::Incoherent("hvcC : trop de tableaux"))?);
    for (t, v) in tous {
        out.push(t);
        out.extend_from_slice(&u16::try_from(v.len()).map_err(|_| Erreur::Incoherent("hvcC : trop d'unités"))?.to_be_bytes());
        for u in v {
            out.extend_from_slice(&u16::try_from(u.len()).map_err(|_| Erreur::Incoherent("ensemble de paramètres démesuré"))?.to_be_bytes());
            out.extend_from_slice(u);
        }
    }
    Ok(out)
}

fn boite(kind: &[u8; 4], corps: &[u8]) -> Result<Vec<u8>, Erreur> {
    let n = u32::try_from(corps.len() + 8).map_err(|_| Erreur::TropGrand("image clé"))?;
    let mut b = Vec::with_capacity(corps.len() + 8);
    b.extend_from_slice(&n.to_be_bytes());
    b.extend_from_slice(kind);
    b.extend_from_slice(corps);
    Ok(b)
}

/// `FullBox` : version 0, drapeaux nuls.
fn boite_pleine(kind: &[u8; 4], corps: &[u8]) -> Result<Vec<u8>, Erreur> {
    let mut c = vec![0u8; 4];
    c.extend_from_slice(corps);
    boite(kind, &c)
}

/// Fichier HEIF d'une seule image : l'image clé, sa configuration et ses
/// dimensions, et sa description des couleurs si la vidéo en a une.
fn heif(hvcc: &[u8], colr: Option<&[u8]>, largeur: u16, hauteur: u16, donnees: &[u8]) -> Result<Vec<u8>, Erreur> {
    let longueur = u32::try_from(donnees.len()).map_err(|_| Erreur::TropGrand("image clé"))?;
    let mut ftyp = b"heic".to_vec();
    ftyp.extend_from_slice(&0u32.to_be_bytes());
    ftyp.extend_from_slice(b"mif1heic");
    // hdlr : version et drapeaux, pre_defined, type, 3 réservés, nom vide.
    let mut hdlr = vec![0u8; 8];
    hdlr.extend_from_slice(b"pict");
    hdlr.extend_from_slice(&[0u8; 13]);
    let pitm = 1u16.to_be_bytes();
    let mut infe = vec![2u8, 0, 0, 0]; // version 2
    infe.extend_from_slice(&1u16.to_be_bytes());
    infe.extend_from_slice(&0u16.to_be_bytes());
    infe.extend_from_slice(b"hvc1");
    infe.push(0);
    let mut iinf = 1u16.to_be_bytes().to_vec();
    iinf.extend(boite(b"infe", &infe)?);
    // iloc version 1 : données dans `idat` (méthode de construction 1).
    let mut iloc = vec![1u8, 0, 0, 0, 0x44, 0x00];
    iloc.extend_from_slice(&1u16.to_be_bytes()); // une entrée
    iloc.extend_from_slice(&1u16.to_be_bytes()); // élément 1
    iloc.extend_from_slice(&1u16.to_be_bytes()); // méthode 1 : idat
    iloc.extend_from_slice(&0u16.to_be_bytes()); // référence de données
    iloc.extend_from_slice(&1u16.to_be_bytes()); // un extent
    iloc.extend_from_slice(&0u32.to_be_bytes());
    iloc.extend_from_slice(&longueur.to_be_bytes());
    let mut ispe = Vec::new();
    ispe.extend_from_slice(&(largeur as u32).to_be_bytes());
    ispe.extend_from_slice(&(hauteur as u32).to_be_bytes());
    let mut ipco = boite(b"hvcC", hvcc)?;
    ipco.extend(boite_pleine(b"ispe", &ispe)?);
    let mut associations = vec![0x81u8, 0x02];
    if let Some(c) = colr {
        ipco.extend(boite(b"colr", c)?);
        associations.push(0x03);
    }
    let mut ipma = 1u32.to_be_bytes().to_vec();
    ipma.extend_from_slice(&1u16.to_be_bytes());
    ipma.push(associations.len() as u8);
    ipma.extend_from_slice(&associations);
    let mut iprp = boite(b"ipco", &ipco)?;
    iprp.extend(boite_pleine(b"ipma", &ipma)?);

    let mut meta = vec![0u8; 4];
    meta.extend(boite(b"hdlr", &hdlr)?);
    meta.extend(boite_pleine(b"pitm", &pitm)?);
    meta.extend(boite_pleine(b"iinf", &iinf)?);
    meta.extend(boite(b"iloc", &iloc)?);
    meta.extend(boite(b"iprp", &iprp)?);
    meta.extend(boite(b"idat", donnees)?);
    let mut f = boite(b"ftyp", &ftyp)?;
    f.extend(boite(b"meta", &meta)?);
    Ok(f)
}

/// RBSP d'une unité NAL HEVC (en-tête de 2 octets ôté, octets d'émulation retirés).
fn rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal.iter().skip(2) {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

/// Ce que l'en-tête `hvcC` reprend du SPS : profil (12 octets), chrominance,
/// profondeurs, et dimensions recadrées.
struct ResumeSps {
    profil: [u8; 12],
    chroma: u8,
    bits_l: u8,
    bits_c: u8,
    largeur: u32,
    hauteur: u32,
}

fn resume_sps(nal: &[u8]) -> Option<ResumeSps> {
    let d = rbsp(nal);
    let mut profil = [0u8; 12];
    profil.copy_from_slice(d.get(1..13)?);
    let sous_couches = ((d[0] >> 1) & 7) as usize;
    let mut b = crate::h264::BitsPublics::new(&d);
    b.sauter(8 + 96).ok()?;
    let mut presents = [(false, false); 8];
    for p in presents.iter_mut().take(sous_couches) {
        *p = (b.drapeau().ok()?, b.drapeau().ok()?);
    }
    if sous_couches > 0 {
        b.sauter(2 * (8 - sous_couches)).ok()?;
    }
    for &(profil_present, niveau_present) in presents.iter().take(sous_couches) {
        b.sauter(if profil_present { 88 } else { 0 } + if niveau_present { 8 } else { 0 }).ok()?;
    }
    b.ue().ok()?; // sps_seq_parameter_set_id
    let chroma = b.ue().ok()?;
    if chroma == 3 {
        b.drapeau().ok()?;
    }
    let (mut largeur, mut hauteur) = (b.ue().ok()?, b.ue().ok()?);
    if b.drapeau().ok()? {
        let (sx, sy) = match chroma {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        };
        let (g, dr, h, ba) = (b.ue().ok()?, b.ue().ok()?, b.ue().ok()?, b.ue().ok()?);
        largeur = largeur.checked_sub(sx * (g + dr))?;
        hauteur = hauteur.checked_sub(sy * (h + ba))?;
    }
    let (bits_l, bits_c) = (b.ue().ok()?, b.ue().ok()?);
    Some(ResumeSps { profil, chroma: chroma.min(3) as u8, bits_l: bits_l.min(7) as u8, bits_c: bits_c.min(7) as u8, largeur, hauteur })
}

/// Identifiant d'un VPS, d'un SPS ou d'un PPS (unité NAL sans code de départ).
pub fn identifiant(nal: &[u8]) -> Option<u32> {
    let d = rbsp(nal);
    match (nal.first()? >> 1) & 0x3F {
        32 => Some((*d.first()? >> 4) as u32),
        33 => {
            let sous_couches = ((d.first()? >> 1) & 7) as usize;
            let mut b = crate::h264::BitsPublics::new(&d);
            b.sauter(8 + 96).ok()?;
            let mut presents = [(false, false); 8];
            for p in presents.iter_mut().take(sous_couches) {
                *p = (b.drapeau().ok()?, b.drapeau().ok()?);
            }
            if sous_couches > 0 {
                b.sauter(2 * (8 - sous_couches)).ok()?;
            }
            for &(pp, np) in presents.iter().take(sous_couches) {
                b.sauter(if pp { 88 } else { 0 } + if np { 8 } else { 0 }).ok()?;
            }
            b.ue().ok()
        }
        34 => crate::h264::BitsPublics::new(&d).ue().ok(),
        _ => None,
    }
}

/// Cadence annoncée par la VUI d'un SPS (unité NAL sans code de départ) :
/// (vui_num_units_in_tick, vui_time_scale) ; une image dure une unité.
pub fn cadence_sps(nal: &[u8]) -> Option<(u32, u32)> {
    let d = rbsp(nal);
    let sous_couches = ((d.first()? >> 1) & 7) as usize;
    let mut b = crate::h264::BitsPublics::new(&d);
    b.sauter(8 + 96).ok()?;
    let mut presents = [(false, false); 8];
    for p in presents.iter_mut().take(sous_couches) {
        *p = (b.drapeau().ok()?, b.drapeau().ok()?);
    }
    if sous_couches > 0 {
        b.sauter(2 * (8 - sous_couches)).ok()?;
    }
    for &(pp, np) in presents.iter().take(sous_couches) {
        b.sauter(if pp { 88 } else { 0 } + if np { 8 } else { 0 }).ok()?;
    }
    b.ue().ok()?; // sps_seq_parameter_set_id
    if b.ue().ok()? == 3 {
        b.bit().ok()?;
    }
    b.ue().ok()?;
    b.ue().ok()?;
    if b.drapeau().ok()? {
        for _ in 0..4 {
            b.ue().ok()?;
        }
    }
    b.ue().ok()?; // bit_depth_luma_minus8
    b.ue().ok()?;
    let bits_poc = b.ue().ok()? + 4;
    if bits_poc > 16 {
        return None;
    }
    let tous = b.drapeau().ok()?;
    for _ in if tous { 0 } else { sous_couches }..=sous_couches {
        b.ue().ok()?;
        b.ue().ok()?;
        b.ue().ok()?;
    }
    for _ in 0..6 {
        b.ue().ok()?; // tailles des blocs, profondeurs de transformée
    }
    if b.drapeau().ok()? && b.drapeau().ok()? {
        // scaling_list_data
        for taille in 0..4 {
            let pas = if taille == 3 { 3 } else { 1 };
            for _ in (0..6).step_by(pas) {
                if !b.drapeau().ok()? {
                    b.ue().ok()?;
                } else {
                    let n = 64.min(1 << (4 + (taille << 1)));
                    if taille > 1 {
                        b.se().ok()?;
                    }
                    for _ in 0..n {
                        b.se().ok()?;
                    }
                }
            }
        }
    }
    b.sauter(2).ok()?; // amp, sao
    if b.drapeau().ok()? {
        b.sauter(8).ok()?;
        b.ue().ok()?;
        b.ue().ok()?;
        b.bit().ok()?;
    }
    // Ensembles d'images de référence (7.3.7).
    let n = b.ue().ok()? as usize;
    if n > 64 {
        return None;
    }
    let mut comptes: Vec<usize> = Vec::with_capacity(n);
    for i in 0..n {
        let predit = i != 0 && b.drapeau().ok()?;
        if predit {
            b.bit().ok()?;
            b.ue().ok()?;
            let mut c = 0;
            for _ in 0..=*comptes.last()? {
                let utilise = b.drapeau().ok()?;
                if utilise || b.drapeau().ok()? {
                    c += 1;
                }
            }
            comptes.push(c);
        } else {
            let (neg, pos) = (b.ue().ok()? as usize, b.ue().ok()? as usize);
            if neg + pos > 32 {
                return None;
            }
            for _ in 0..neg + pos {
                b.ue().ok()?;
                b.bit().ok()?;
            }
            comptes.push(neg + pos);
        }
    }
    if b.drapeau().ok()? {
        let n = b.ue().ok()? as usize;
        if n > 32 {
            return None;
        }
        b.sauter(n * (bits_poc as usize + 1)).ok()?;
    }
    b.sauter(2).ok()?; // temporal_mvp, strong_intra_smoothing
    if !b.drapeau().ok()? {
        return None; // pas de VUI
    }
    if b.drapeau().ok()? && b.bits(8).ok()? == 255 {
        b.sauter(32).ok()?;
    }
    if b.drapeau().ok()? {
        b.bit().ok()?;
    }
    if b.drapeau().ok()? {
        b.sauter(4).ok()?;
        if b.drapeau().ok()? {
            b.sauter(24).ok()?;
        }
    }
    if b.drapeau().ok()? {
        b.ue().ok()?;
        b.ue().ok()?;
    }
    b.sauter(3).ok()?; // neutral_chroma, field_seq, frame_field_info
    if b.drapeau().ok()? {
        for _ in 0..4 {
            b.ue().ok()?;
        }
    }
    if !b.drapeau().ok()? {
        return None;
    }
    let (n, t) = (b.bits(32).ok()?, b.bits(32).ok()?);
    (n > 0 && t > 0).then_some((n, t))
}

/// Cadence annoncée par un VPS (unité NAL sans code de départ) :
/// (vps_num_units_in_tick, vps_time_scale) ; une image dure une unité.
pub fn cadence(nal: &[u8]) -> Option<(u32, u32)> {
    let d = rbsp(nal);
    let mut b = crate::h264::BitsPublics::new(&d);
    b.sauter(4 + 1 + 1 + 6).ok()?;
    let sous_couches = b.bits(3).ok()? as usize;
    b.sauter(1 + 16 + 96).ok()?;
    let mut presents = [(false, false); 8];
    for p in presents.iter_mut().take(sous_couches) {
        *p = (b.drapeau().ok()?, b.drapeau().ok()?);
    }
    if sous_couches > 0 {
        b.sauter(2 * (8 - sous_couches)).ok()?;
    }
    for &(profil_present, niveau_present) in presents.iter().take(sous_couches) {
        b.sauter(if profil_present { 88 } else { 0 } + if niveau_present { 8 } else { 0 }).ok()?;
    }
    let tous = b.drapeau().ok()?;
    for _ in if tous { 0 } else { sous_couches }..=sous_couches {
        b.ue().ok()?;
        b.ue().ok()?;
        b.ue().ok()?;
    }
    let max_couche = b.bits(6).ok()? as usize;
    let ensembles = b.ue().ok()? as usize;
    if ensembles > 1023 {
        return None;
    }
    b.sauter(ensembles * (max_couche + 1)).ok()?;
    if !b.drapeau().ok()? {
        return None;
    }
    let (n, t) = (b.bits(32).ok()?, b.bits(32).ok()?);
    (n > 0 && t > 0).then_some((n, t))
}

/// `hvcC` construite d'après les ensembles de paramètres d'un flux à codes de
/// départ (MPEG-TS, AVI), et l'image clé en unités à longueurs de 4 octets.
fn depuis_flux(config: &[u8], donnees: &[u8]) -> Result<(Vec<u8>, Vec<u8>, u16, u16), Erreur> {
    let mut tableaux: Vec<(u8, Vec<&[u8]>)> = Vec::new();
    let mut echantillon = Vec::with_capacity(donnees.len() + 64);
    let config_nals = crate::flux::nals_annexe_b(config);
    let image_nals = crate::flux::nals_annexe_b(donnees);
    for (dans_image, nal) in config_nals.iter().map(|n| (false, *n)).chain(image_nals.iter().map(|n| (true, *n))) {
        let Some(&b0) = nal.first() else { continue };
        let t = (b0 >> 1) & 0x3F;
        if (NAL_VPS..=NAL_PPS).contains(&t) {
            match tableaux.iter_mut().find(|(k, _)| *k == t) {
                // Les ensembles de l'image remplacent ceux de la configuration.
                Some((_, v)) if dans_image && !v.iter().any(|u| image_nals.contains(u)) => *v = vec![nal],
                Some((_, v)) => {
                    if !v.contains(&nal) {
                        v.push(nal)
                    }
                }
                None => tableaux.push((t, vec![nal])),
            }
        }
        if dans_image {
            echantillon.extend_from_slice(&(u32::try_from(nal.len()).map_err(|_| Erreur::TropGrand("unité NAL"))?).to_be_bytes());
            echantillon.extend_from_slice(nal);
        }
    }
    let sps = tableaux.iter().find(|(t, _)| *t == 33).and_then(|(_, v)| v.first()).ok_or(Erreur::Incoherent("HEVC : SPS absent du flux"))?;
    let r = resume_sps(sps).ok_or(Erreur::Incoherent("HEVC : SPS illisible"))?;
    let mut h = vec![1u8];
    h.extend_from_slice(&r.profil);
    h.extend_from_slice(&[0xF0, 0x00, 0xFC, 0xFC | r.chroma, 0xF8 | r.bits_l, 0xF8 | r.bits_c, 0, 0, 0x0F]);
    h.push(tableaux.len() as u8);
    for (t, v) in &tableaux {
        h.push(0x80 | t);
        h.extend_from_slice(&(v.len() as u16).to_be_bytes());
        for u in v {
            h.extend_from_slice(&u16::try_from(u.len()).map_err(|_| Erreur::Incoherent("ensemble de paramètres démesuré"))?.to_be_bytes());
            h.extend_from_slice(u);
        }
    }
    Ok((h, echantillon, r.largeur.min(u16::MAX as u32) as u16, r.hauteur.min(u16::MAX as u32) as u16))
}

pub fn decoder(hvcc: &[u8], colr: Option<&[u8]>, largeur: u16, hauteur: u16, donnees: &[u8]) -> Result<Decodee, Erreur> {
    let converti;
    let (hvcc, donnees, largeur, hauteur) = if hvcc.first() != Some(&1) && crate::flux::annexe_b(donnees) {
        converti = depuis_flux(hvcc, donnees)?;
        let (l, h) = (if largeur > 0 { largeur } else { converti.2 }, if hauteur > 0 { hauteur } else { converti.3 });
        (&converti.0[..], &converti.1[..], l, h)
    } else {
        (hvcc, donnees, largeur, hauteur)
    };
    let hvcc = hvcc_complete(hvcc, donnees)?;
    let fichier = heif(&hvcc, colr, largeur, hauteur, donnees)?;
    let info = heic_decoder::probe(&fichier).map_err(|e| Erreur::Decodage(e.to_string()))?;
    if (info.width as u64).saturating_mul(info.height as u64) > crate::MAX_PIXELS {
        return Err(Erreur::TropGrand("image"));
    }
    let image = heic_decoder::decode(&fichier).map_err(|e| Erreur::Decodage(e.to_string()))?;
    // Sans description des couleurs (ou « non précisée »), la convention des
    // lecteurs : BT.601 en définition standard, BT.709 au-delà. heic-decoder
    // prendrait BT.709 partout, ffmpeg BT.601 partout.
    let couleurs = match image.color_info {
        Some(c) if c.matrix_coefficients != 2 => None,
        c => Some(heic_decoder::ColorInfo {
            color_primaries: c.map_or(2, |c| c.color_primaries),
            transfer_characteristics: c.map_or(2, |c| c.transfer_characteristics),
            matrix_coefficients: if image.height < 720 { 6 } else { 1 },
            full_range: c.is_some_and(|c| c.full_range),
        }),
    };
    let options = heic_decoder::RgbOptions { color: couleurs, upsampling: heic_decoder::ChromaUpsampling::Bilinear };
    let rgba = image.to_rgba8_with_options(&options).map_err(|e| Erreur::Decodage(e.to_string()))?;
    let (largeur, hauteur) = (u32::try_from(rgba.width).map_err(|_| Erreur::TropGrand("image"))?, u32::try_from(rgba.height).map_err(|_| Erreur::TropGrand("image"))?);
    let large = image.bit_depth_luma > 8 || image.bit_depth_chroma > 8;
    let mut plans = Vec::with_capacity((image.y.len() + image.cb.len() + image.cr.len()) * if large { 2 } else { 1 });
    let mut pousser = |plan: &[i32]| {
        for &v in plan {
            if large {
                plans.extend_from_slice(&(v.clamp(0, u16::MAX as i32) as u16).to_le_bytes());
            } else {
                plans.push(v.clamp(0, 255) as u8);
            }
        }
    };
    pousser(&image.y);
    if image.chroma_format_idc != 0 {
        pousser(&image.cb);
        pousser(&image.cr);
    }
    let echant = match image.chroma_format_idc {
        0 => "gray",
        1 => "yuv420p",
        2 => "yuv422p",
        _ => "yuv444p",
    };
    let format_plans = if large { format!("{echant}{}le", image.bit_depth_luma) } else { echant.to_string() };
    Ok(Decodee { largeur, hauteur, rgba: rgba.data, plans, format_plans })
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn hvcc_complete_remplace_les_ensembles_du_flux() {
        // hvcC : 22 octets d'en-tête (longueur des NAL sur 4 octets), un
        // tableau SPS d'une unité [0x42, 0x01, 0xAA].
        let mut hvcc = vec![0u8; 22];
        hvcc[21] = 3;
        hvcc.extend_from_slice(&[1, 0x80 | 33, 0, 1, 0, 3, 0x42, 0x01, 0xAA]);
        // Échantillon : un SPS [0x42, 0x01, 0xBB] puis une tranche IDR.
        let mut ech = vec![0, 0, 0, 3, 0x42, 0x01, 0xBB];
        ech.extend_from_slice(&[0, 0, 0, 2, 0x26, 0x01]);
        let h = hvcc_complete(&hvcc, &ech).unwrap();
        let t = tableaux(&h).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].0 & 0x3F, 33);
        assert_eq!(t[0].1, vec![&[0x42u8, 0x01, 0xBB][..]]);
        // Sans ensemble dans le flux : hvcC inchangée.
        assert_eq!(hvcc_complete(&hvcc, &[0, 0, 0, 2, 0x26, 0x01]).unwrap(), hvcc);
        // Longueur d'unité qui dépasse l'échantillon : erreur.
        assert!(hvcc_complete(&hvcc, &[0, 0, 0, 9, 0x26]).is_err());
    }
}

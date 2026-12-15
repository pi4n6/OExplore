//! Images AVIF (HEIF à codage AV1) : l'image principale d'un fichier, son
//! opacité, ses transformations, décodées par le module `av1` de la crate.
//!
//! Conteneur HEIF (ISO/IEC 23008-12) et contraintes de MIAF et d'AVIF :
//! boîte `meta` (élément principal `pitm`, emplacements `iloc` dans le
//! fichier ou dans `idat`, éléments `iinf`, références `iref`, propriétés
//! `iprp` : `av1C`, `ispe`, `pixi`, `colr`, `auxC`, `clap`, `irot`, `imir`,
//! `pasp`). Images en grille (`grid`, tuiles de mêmes dimensions coupées à
//! la taille de sortie), opacité dans un élément auxiliaire (`auxl`, type
//! `urn:mpeg:mpegB:cicp:systems:auxiliary:alpha`), prémultipliée ou non
//! (`prem`). Pixels identiques à libavif 1.0.4 (avifdec, qui décode par
//! libdav1d 1.4.1) avant conversion en RVB ; les transformations (`clap`,
//! puis `irot`, puis `imir`, l'ordre de MIAF) et la
//! conversion sont celles de la crate. Une suite d'images (`avis`) sans
//! image principale est une vidéo : la crate la lit comme un MP4.
//!
//! Refusés : propriété essentielle inconnue, image en couches (`a1lx`,
//! `lsel`) ou à point de fonctionnement choisi (`a1op`), élément construit
//! d'après un autre (`iloc` méthode 2), données dans un autre fichier.

use crate::{couleurs::Couleurs, Decodee, Erreur, Plans};
use sha2::{Digest, Sha256};

pub const DECODEUR_AVIF: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (AVIF, AV1 intra)");

fn inc<T>(m: &'static str) -> Result<T, Erreur> {
    Err(Erreur::Incoherent(m))
}

/// Lecture d'entiers gros-boutistes, bornée.
struct Lecteur<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Lecteur<'a> {
    fn new(d: &'a [u8]) -> Self {
        Lecteur { d, p: 0 }
    }
    fn octets(&mut self, n: usize) -> Result<&'a [u8], Erreur> {
        let r = self.d.get(self.p..self.p.checked_add(n).ok_or(Erreur::Incoherent("AVIF : boîte tronquée"))?).ok_or(Erreur::Incoherent("AVIF : boîte tronquée"))?;
        self.p += n;
        Ok(r)
    }
    fn u8(&mut self) -> Result<u8, Erreur> {
        Ok(self.octets(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Erreur> {
        let b = self.octets(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Erreur> {
        let b = self.octets(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// Entier de 0, 4 ou 8 octets (champs de taille variable de `iloc`).
    fn taille(&mut self, n: u8) -> Result<u64, Erreur> {
        match n {
            0 => Ok(0),
            4 => Ok(self.u32()? as u64),
            8 => {
                let b = self.octets(8)?;
                Ok(u64::from_be_bytes(b.try_into().unwrap()))
            }
            _ => inc("AVIF : taille de champ invalide dans iloc"),
        }
    }
    /// En-tête de boîte complète (`FullBox`) : version, drapeaux.
    fn complete(&mut self) -> Result<(u8, u32), Erreur> {
        let v = self.u32()?;
        Ok(((v >> 24) as u8, v & 0xFF_FFFF))
    }
    fn reste(&self) -> &'a [u8] {
        &self.d[self.p.min(self.d.len())..]
    }
}

/// Une boîte : (type, contenu).
type Boite<'a> = ([u8; 4], &'a [u8]);

/// Boîtes à la suite.
fn boites(d: &[u8]) -> Result<Vec<Boite<'_>>, Erreur> {
    let mut v = Vec::new();
    let mut p = 0usize;
    while p < d.len() {
        if d.len() - p < 8 {
            return inc("AVIF : boîte tronquée");
        }
        let taille = u32::from_be_bytes(d[p..p + 4].try_into().unwrap()) as u64;
        let type_: [u8; 4] = d[p + 4..p + 8].try_into().unwrap();
        let (entete, taille) = match taille {
            0 => (8, (d.len() - p) as u64),
            1 => {
                let b = d.get(p + 8..p + 16).ok_or(Erreur::Incoherent("AVIF : boîte tronquée"))?;
                (16, u64::from_be_bytes(b.try_into().unwrap()))
            }
            t => (8, t),
        };
        if taille < entete as u64 || taille > (d.len() - p) as u64 {
            return inc("AVIF : taille de boîte invalide");
        }
        let fin = p + taille as usize;
        v.push((type_, &d[p + entete..fin]));
        p = fin;
    }
    Ok(v)
}

/// Propriétés d'un élément (ipco), dans l'ordre de leurs associations.
#[derive(Clone)]
enum Propriete<'a> {
    Av1c(&'a [u8]),
    Ispe(u32, u32),
    Couleurs(Couleurs),
    /// Type de l'image auxiliaire.
    Aux(&'a [u8]),
    Clap([i64; 8]),
    Irot(u8),
    Imir(u8),
    Pasp(u32, u32),
    /// a1op, lsel, a1lx : couches et points de fonctionnement.
    Couches(&'static str, bool),
    /// Propriété sans effet sur les pixels (pixi, profil ICC, métadonnées HDR…).
    Neutre,
    /// Type inconnu de la crate.
    Inconnue([u8; 4]),
}

fn propriete(type_: [u8; 4], c: &[u8]) -> Result<Propriete<'_>, Erreur> {
    let mut r = Lecteur::new(c);
    Ok(match &type_ {
        b"av1C" => Propriete::Av1c(c),
        b"ispe" => {
            r.complete()?;
            Propriete::Ispe(r.u32()?, r.u32()?)
        }
        b"colr" => match r.octets(4)? {
            b"nclx" => {
                let (primaires, transfert, matrice) = (r.u16()?, r.u16()?, r.u16()?);
                let pleine = r.u8()? & 0x80 != 0;
                let sature = |v: u16| v.min(255) as u8;
                Propriete::Couleurs(Couleurs { primaires: sature(primaires), transfert: sature(transfert), matrice: sature(matrice), pleine })
            }
            _ => Propriete::Neutre,
        },
        b"auxC" => {
            r.complete()?;
            let s = r.reste();
            Propriete::Aux(&s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())])
        }
        b"clap" => {
            let mut v = [0i64; 8];
            for (k, x) in v.iter_mut().enumerate() {
                let u = r.u32()?;
                // Largeur et hauteur : non signées ; décalages : signés ; dénominateurs : non signés.
                *x = if k == 4 || k == 6 { u as i32 as i64 } else { u as i64 };
            }
            Propriete::Clap(v)
        }
        b"irot" => Propriete::Irot(r.u8()? & 3),
        b"imir" => Propriete::Imir(r.u8()? & 1),
        b"pasp" => Propriete::Pasp(r.u32()?, r.u32()?),
        b"a1op" => Propriete::Couches("point de fonctionnement choisi (a1op)", r.u8()? != 0),
        b"lsel" => Propriete::Couches("couche choisie (lsel)", r.u16()? != 0xFFFF),
        b"a1lx" => Propriete::Couches("image en couches (a1lx)", true),
        b"pixi" | b"clli" | b"mdcv" | b"cclv" | b"amve" | b"rloc" | b"udes" => Propriete::Neutre,
        _ => Propriete::Inconnue(type_),
    })
}

/// Un élément : type, emplacement de ses données, propriétés.
struct Element<'a> {
    id: u32,
    type_: [u8; 4],
    /// (méthode de construction, morceaux (position, longueur ; 0 : jusqu'au bout)).
    emplacement: Option<(u8, Vec<(u64, u64)>)>,
    proprietes: Vec<(Propriete<'a>, bool)>,
}

/// Description d'un fichier HEIF : éléments, références, données.
struct Heif<'a> {
    fichier: &'a [u8],
    idat: &'a [u8],
    principal: u32,
    elements: Vec<Element<'a>>,
    /// (type, de, vers…)
    references: Vec<([u8; 4], u32, Vec<u32>)>,
}

impl<'a> Heif<'a> {
    fn lire(fichier: &'a [u8]) -> Result<Heif<'a>, Erreur> {
        let haut = boites(fichier)?;
        if haut.first().map(|b| &b.0) != Some(b"ftyp") {
            return inc("AVIF : boîte ftyp absente");
        }
        let meta = haut.iter().find(|b| &b.0 == b"meta").ok_or(Erreur::Incoherent("AVIF : boîte meta absente"))?.1;
        let mut r = Lecteur::new(meta);
        r.complete()?;
        let mut h = Heif { fichier, idat: &[], principal: 0, elements: Vec::new(), references: Vec::new() };
        let mut principal = None;
        let mut ipco = Vec::new();
        let mut ipma = Vec::new();
        let mut emplacements = Vec::new();
        let mut pict = false;
        for (t, c) in boites(r.reste())? {
            let mut r = Lecteur::new(c);
            match &t {
                b"hdlr" => {
                    r.complete()?;
                    r.u32()?;
                    pict = r.octets(4)? == b"pict";
                }
                b"pitm" => {
                    let (v, _) = r.complete()?;
                    principal = Some(if v == 0 { r.u16()? as u32 } else { r.u32()? });
                }
                b"idat" => h.idat = c,
                b"iinf" => {
                    let (v, _) = r.complete()?;
                    if v == 0 {
                        r.u16()?;
                    } else {
                        r.u32()?;
                    }
                    for (t, c) in boites(r.reste())? {
                        if &t != b"infe" {
                            continue;
                        }
                        let mut r = Lecteur::new(c);
                        let (v, _) = r.complete()?;
                        if v < 2 {
                            continue;
                        }
                        let id = if v == 2 { r.u16()? as u32 } else { r.u32()? };
                        r.u16()?;
                        let type_: [u8; 4] = r.octets(4)?.try_into().unwrap();
                        h.elements.push(Element { id, type_, emplacement: None, proprietes: Vec::new() });
                    }
                }
                b"iloc" => {
                    let (v, _) = r.complete()?;
                    let a = r.u8()?;
                    let b = r.u8()?;
                    let (t_decalage, t_longueur, t_base, t_index) = (a >> 4, a & 15, b >> 4, if v >= 1 { b & 15 } else { 0 });
                    let n = if v < 2 { r.u16()? as u32 } else { r.u32()? };
                    for _ in 0..n {
                        let id = if v < 2 { r.u16()? as u32 } else { r.u32()? };
                        let methode = if v >= 1 { (r.u16()? & 15) as u8 } else { 0 };
                        if r.u16()? != 0 {
                            return Err(Erreur::CodecNonCouvert("AVIF : données dans un autre fichier".into()));
                        }
                        let base = r.taille(t_base)?;
                        let k = r.u16()?;
                        let mut morceaux = Vec::new();
                        for _ in 0..k {
                            r.taille(t_index)?;
                            let decalage = r.taille(t_decalage)?;
                            let longueur = r.taille(t_longueur)?;
                            morceaux.push((base.checked_add(decalage).ok_or(Erreur::Incoherent("AVIF : emplacement invalide"))?, longueur));
                        }
                        emplacements.push((id, methode, morceaux));
                    }
                }
                b"iref" => {
                    let (v, _) = r.complete()?;
                    for (t, c) in boites(r.reste())? {
                        let mut r = Lecteur::new(c);
                        let de = if v == 0 { r.u16()? as u32 } else { r.u32()? };
                        let n = r.u16()?;
                        let mut vers = Vec::with_capacity(n as usize);
                        for _ in 0..n {
                            vers.push(if v == 0 { r.u16()? as u32 } else { r.u32()? });
                        }
                        h.references.push((t, de, vers));
                    }
                }
                b"iprp" => {
                    for (t, c) in boites(c)? {
                        match &t {
                            b"ipco" => ipco = boites(c)?,
                            b"ipma" => {
                                let mut r = Lecteur::new(c);
                                let (v, drapeaux) = r.complete()?;
                                let n = r.u32()?;
                                for _ in 0..n {
                                    let id = if v < 1 { r.u16()? as u32 } else { r.u32()? };
                                    let k = r.u8()?;
                                    let mut a = Vec::with_capacity(k as usize);
                                    for _ in 0..k {
                                        let (essentielle, index) = if drapeaux & 1 != 0 {
                                            let x = r.u16()?;
                                            (x & 0x8000 != 0, x & 0x7FFF)
                                        } else {
                                            let x = r.u8()?;
                                            (x & 0x80 != 0, (x & 0x7F) as u16)
                                        };
                                        a.push((index, essentielle));
                                    }
                                    ipma.push((id, a));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if !pict {
            return inc("AVIF : la boîte meta ne décrit pas d'image (hdlr)");
        }
        h.principal = principal.ok_or(Erreur::Incoherent("AVIF : élément principal (pitm) absent"))?;
        for (id, methode, morceaux) in emplacements {
            if let Some(e) = h.elements.iter_mut().find(|e| e.id == id) {
                e.emplacement = Some((methode, morceaux));
            }
        }
        for (id, a) in ipma {
            let Some(e) = h.elements.iter_mut().find(|e| e.id == id) else { continue };
            for (index, essentielle) in a {
                if index == 0 {
                    continue;
                }
                let (t, c) = ipco.get(index as usize - 1).ok_or(Erreur::Incoherent("AVIF : propriété absente de ipco"))?;
                e.proprietes.push((propriete(*t, c)?, essentielle));
            }
        }
        Ok(h)
    }

    fn element(&self, id: u32) -> Result<&Element<'a>, Erreur> {
        self.elements.iter().find(|e| e.id == id).ok_or(Erreur::Incoherent("AVIF : élément introuvable"))
    }

    /// Données d'un élément, morceaux mis bout à bout.
    fn donnees(&self, e: &Element) -> Result<Vec<u8>, Erreur> {
        let (methode, morceaux) = e.emplacement.as_ref().ok_or(Erreur::Incoherent("AVIF : élément sans emplacement (iloc)"))?;
        let source = match methode {
            0 => self.fichier,
            1 => self.idat,
            _ => return Err(Erreur::CodecNonCouvert("AVIF : élément construit d'après un autre (iloc, méthode 2)".into())),
        };
        let mut v = Vec::new();
        for &(debut, longueur) in morceaux {
            let debut = usize::try_from(debut).map_err(|_| Erreur::Incoherent("AVIF : emplacement hors du fichier"))?;
            let fin = if longueur == 0 { source.len() } else { usize::try_from(longueur).ok().and_then(|l| debut.checked_add(l)).ok_or(Erreur::Incoherent("AVIF : emplacement hors du fichier"))? };
            v.extend_from_slice(source.get(debut..fin).ok_or(Erreur::Incoherent("AVIF : emplacement hors du fichier"))?);
        }
        Ok(v)
    }

    fn vers(&self, type_: &[u8; 4], de: u32) -> Vec<u32> {
        self.references.iter().filter(|r| &r.0 == type_ && r.1 == de).flat_map(|r| r.2.iter().copied()).collect()
    }

    /// Élément d'opacité de `id` : auxiliaire (`auxl` vers `id`) de type alpha.
    fn opacite(&self, id: u32) -> Option<&Element<'a>> {
        self.references.iter().filter(|r| &r.0 == b"auxl" && r.2.contains(&id)).filter_map(|r| self.element(r.1).ok()).find(|e| {
            e.proprietes.iter().any(|(p, _)| matches!(p, Propriete::Aux(t) if *t == b"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha" || *t == b"urn:mpeg:hevc:2015:auxid:1"))
        })
    }

    /// Plans d'un élément `av01` ou `grid`.
    fn plans(&self, e: &Element, profondeur_appel: u8) -> Result<Plans, Erreur> {
        for (p, essentielle) in &e.proprietes {
            match p {
                Propriete::Inconnue(t) if *essentielle => return Err(Erreur::CodecNonCouvert(format!("AVIF : propriété essentielle « {} » inconnue", crate::quatre(t)))),
                Propriete::Couches(nom, true) => return Err(Erreur::CodecNonCouvert(format!("AVIF : {nom}"))),
                _ => {}
            }
        }
        match &e.type_ {
            b"av01" => {
                let config = e.proprietes.iter().find_map(|(p, _)| if let Propriete::Av1c(c) = p { Some(*c) } else { None }).ok_or(Erreur::Incoherent("AVIF : élément AV1 sans av1C"))?;
                crate::av1::decoder(config, &self.donnees(e)?)
            }
            b"grid" if profondeur_appel == 0 => self.grille(e),
            t => Err(Erreur::CodecNonCouvert(format!("AVIF : élément de type « {} »", crate::quatre(t)))),
        }
    }

    /// Grille : tuiles (références `dimg`, ligne après ligne) de mêmes
    /// dimensions et de même format, coupées à la taille de sortie.
    fn grille(&self, e: &Element) -> Result<Plans, Erreur> {
        let d = self.donnees(e)?;
        let mut r = Lecteur::new(&d);
        if r.u8()? != 0 {
            return inc("AVIF : version de grille inconnue");
        }
        let grand = r.u8()? & 1 != 0;
        let (lignes, colonnes) = (r.u8()? as usize + 1, r.u8()? as usize + 1);
        let (l, h) = if grand { (r.u32()? as usize, r.u32()? as usize) } else { (r.u16()? as usize, r.u16()? as usize) };
        let tuiles = self.vers(b"dimg", e.id);
        if tuiles.len() != lignes * colonnes {
            return inc("AVIF : nombre de tuiles de la grille");
        }
        if l == 0 || h == 0 || (l as u64) * (h as u64) > crate::MAX_PIXELS * 4 {
            return Err(Erreur::TropGrand("grille AVIF"));
        }
        let mut sortie: Option<Plans> = None;
        let (mut lt, mut ht) = (0, 0);
        for (k, &id) in tuiles.iter().enumerate() {
            let t = self.plans(self.element(id)?, 1)?;
            let s = sortie.get_or_insert_with(|| {
                (lt, ht) = (t.largeur, t.hauteur);
                let o = if t.profondeur > 8 { 2 } else { 1 };
                let (lc, hc) = (l.div_ceil(t.sous_h), h.div_ceil(t.sous_v));
                let n = if t.cb.is_empty() { 0 } else { lc * hc * o };
                Plans { largeur: l, hauteur: h, y: vec![0; l * h * o], cb: vec![0; n], cr: vec![0; n], a: Vec::new(), sous_h: t.sous_h, sous_v: t.sous_v, profondeur: t.profondeur, couleurs: t.couleurs, sar: None, trame_seule: false }
            });
            if (t.largeur, t.hauteur, t.sous_h, t.sous_v, t.profondeur, t.cb.is_empty()) != (lt, ht, s.sous_h, s.sous_v, s.profondeur, s.cb.is_empty()) {
                return inc("AVIF : tuiles de grille dissemblables");
            }
            if k == 0 && (colonnes * lt < l || (colonnes - 1) * lt >= l || lignes * ht < h || (lignes - 1) * ht >= h) {
                return inc("AVIF : les tuiles ne couvrent pas exactement la grille");
            }
            // MIAF 7.3.11.4.2, que libavif applique : dimensions paires là où
            // la chrominance est sous-échantillonnée, tuiles et grille.
            if k == 0 && !s.cb.is_empty() && ((s.sous_h == 2 && (lt % 2 == 1 || l % 2 == 1)) || (s.sous_v == 2 && (ht % 2 == 1 || h % 2 == 1))) {
                return inc("AVIF : dimensions impaires en sous-échantillonnage");
            }
            let o = if s.profondeur > 8 { 2 } else { 1 };
            let (x0, y0) = ((k % colonnes) * lt, (k / colonnes) * ht);
            let copier = |dst: &mut [u8], src: &[u8], ld: usize, hd: usize, ls: usize, hs: usize, x0: usize, y0: usize| {
                let n = ls.min(ld - x0.min(ld)) * o;
                for y in 0..hs.min(hd.saturating_sub(y0)) {
                    let d = ((y0 + y) * ld + x0) * o;
                    dst[d..d + n].copy_from_slice(&src[y * ls * o..y * ls * o + n]);
                }
            };
            copier(&mut s.y, &t.y, l, h, lt, ht, x0, y0);
            if !t.cb.is_empty() {
                let (ldc, hdc) = (l.div_ceil(s.sous_h), h.div_ceil(s.sous_v));
                let (lsc, hsc) = (lt.div_ceil(s.sous_h), ht.div_ceil(s.sous_v));
                let (xc, yc) = (x0 / s.sous_h, y0 / s.sous_v);
                copier(&mut s.cb, &t.cb, ldc, hdc, lsc, hsc, xc, yc);
                copier(&mut s.cr, &t.cr, ldc, hdc, lsc, hsc, xc, yc);
            }
        }
        sortie.ok_or(Erreur::Incoherent("AVIF : grille vide"))
    }
}

/// Image principale : plans (opacité comprise), couleurs déclarées,
/// transformations, proportions des pixels, opacité prémultipliée.
struct Principale<'a> {
    plans: Plans,
    transformations: Vec<Propriete<'a>>,
    pasp: Option<(u32, u32)>,
    premultipliee: bool,
}

fn principale(fichier: &[u8]) -> Result<Principale<'_>, Erreur> {
    let h = Heif::lire(fichier)?;
    let e = h.element(h.principal)?;
    let mut plans = h.plans(e, 0)?;
    // Taille annoncée : celle des pixels décodés (ispe), sinon refus.
    if let Some((l, hh)) = e.proprietes.iter().find_map(|(p, _)| if let Propriete::Ispe(l, h) = p { Some((*l as usize, *h as usize)) } else { None }) {
        if (l, hh) != (plans.largeur, plans.hauteur) {
            return inc("AVIF : taille décodée différente de ispe");
        }
    }
    if let Some(c) = e.proprietes.iter().find_map(|(p, _)| if let Propriete::Couleurs(c) = p { Some(*c) } else { None }) {
        plans.couleurs = Some(c);
    }
    let mut premultipliee = false;
    if let Some(a) = h.opacite(e.id) {
        let pa = h.plans(a, 0)?;
        // Comme libavif : mêmes dimensions et même profondeur que l'image.
        if (pa.largeur, pa.hauteur, pa.profondeur) != (plans.largeur, plans.hauteur, plans.profondeur) {
            return inc("AVIF : opacité d'une autre taille ou profondeur que l'image");
        }
        // Opacité : luminance de l'élément auxiliaire.
        plans.a = pa.y;
        premultipliee = h.references.iter().any(|r| &r.0 == b"prem" && r.1 == e.id && r.2.contains(&a.id));
    }
    // Ordre de MIAF (celui de libavif et des navigateurs) : découpe, rotation, miroir.
    let mut transformations: Vec<Propriete> = e.proprietes.iter().filter(|(p, _)| matches!(p, Propriete::Clap(_) | Propriete::Irot(_) | Propriete::Imir(_))).map(|(p, _)| p.clone()).collect();
    transformations.sort_by_key(|p| match p {
        Propriete::Clap(_) => 0,
        Propriete::Irot(_) => 1,
        _ => 2,
    });
    let pasp = e.proprietes.iter().find_map(|(p, _)| if let Propriete::Pasp(a, b) = p { Some((*a, *b)) } else { None });
    Ok(Principale { plans, transformations, pasp, premultipliee })
}

/// Vrai si le fichier commence comme un HEIF de marque AVIF.
pub fn est_avif(debut: &[u8]) -> bool {
    if debut.get(4..8) != Some(b"ftyp") || debut.len() < 16 {
        return false;
    }
    let n = (u32::from_be_bytes(debut[..4].try_into().unwrap()) as usize).clamp(16, debut.len().min(512));
    std::iter::once(&debut[8..12]).chain(debut[16..n].chunks_exact(4)).any(|m| m == b"avif" || m == b"avis")
}

/// Plans de l'image principale avant transformations et conversion (Y,
/// Cb, Cr, opacité à la suite), et leur format : ce que décode libavif,
/// pour la comparaison.
pub fn plans(fichier: &[u8]) -> Result<(String, Vec<u8>), Erreur> {
    let p = principale(fichier)?.plans;
    Ok((p.format(), p.octets()))
}

/// Rectangle de découpe (x, y, largeur, hauteur) d'une ouverture propre
/// (`clap`), comme libavif : centre à (L - 1)/2 + décalage, coordonnées
/// entières, dans l'image ; sinon, pas de découpe.
fn decoupe(c: &[i64; 8], l: i64, h: i64) -> Option<(usize, usize, usize, usize)> {
    // En 128 bits : les produits de champs de 32 bits ne débordent pas.
    let [lnum, lden, hnum, hden, dxnum, dxden, dynum, dyden] = c.map(|x| x as i128);
    let (l, h) = (l as i128, h as i128);
    if lden <= 0 || hden <= 0 || dxden <= 0 || dyden <= 0 || lnum % lden != 0 || hnum % hden != 0 {
        return None;
    }
    let (lc, hc) = (lnum / lden, hnum / hden);
    // x0 = (L - 1)/2 + dx - (lc - 1)/2, en fractions de dénominateur 2·dxden.
    let x2 = (l - 1 - (lc - 1)) * dxden + 2 * dxnum;
    let y2 = (h - 1 - (hc - 1)) * dyden + 2 * dynum;
    if x2 % (2 * dxden) != 0 || y2 % (2 * dyden) != 0 {
        return None;
    }
    let (x0, y0) = (x2 / (2 * dxden), y2 / (2 * dyden));
    if lc <= 0 || hc <= 0 || x0 < 0 || y0 < 0 || x0 + lc > l || y0 + hc > h {
        return None;
    }
    Some((x0 as usize, y0 as usize, lc as usize, hc as usize))
}

/// Dimensions après les proportions des pixels (`pasp`, entre 1/4 et 4) :
/// largeur des pixels codés étirée, hauteur si l'image a tourné d'un quart.
fn etirer(l: u32, h: u32, pasp: Option<(u32, u32)>, tournee: bool) -> (u32, u32) {
    let Some((ph, pv)) = pasp.filter(|&(a, b)| a > 0 && b > 0) else { return (l, h) };
    let r = ph as f64 / pv as f64;
    if !(0.25..=4.0).contains(&r) || ph == pv {
        return (l, h);
    }
    let e = |x: u32| ((x as f64 * r).round() as u32).max(1);
    let (nl, nh) = if tournee { (l, e(h)) } else { (e(l), h) };
    // Pas d'image étirée au-delà de la taille admise pour une grille.
    if nl as u64 * nh as u64 > crate::MAX_PIXELS * 4 {
        return (l, h);
    }
    (nl, nh)
}

/// Image principale décodée, opacité appliquée (non prémultipliée),
/// transformations faites (`clap`, `irot`, `imir`, dans cet ordre),
/// proportions des pixels rendues.
pub fn decoder(fichier: &[u8]) -> Result<Decodee, Erreur> {
    let p = principale(fichier)?;
    let format = p.plans.format();
    let (l, h) = (p.plans.largeur as u32, p.plans.hauteur as u32);
    let mut rgba = crate::couleurs::rgba(&p.plans);
    if !p.plans.a.is_empty() {
        let grand = p.plans.profondeur > 8;
        let max = ((1u32 << p.plans.profondeur) - 1) as f32;
        for (i, px) in rgba.chunks_exact_mut(4).enumerate() {
            let a = if grand { u16::from_le_bytes([p.plans.a[2 * i], p.plans.a[2 * i + 1]]) as f32 } else { p.plans.a[i] as f32 } / max;
            if p.premultipliee {
                for c in &mut px[..3] {
                    *c = if a > 0.0 { ((*c as f32 / a).round()).min(255.0) as u8 } else { 0 };
                }
            }
            px[3] = (a * 255.0).round() as u8;
        }
    }
    let rvb = p.plans.rvb();
    let empreinte_pixels: [u8; 32] = Sha256::digest(p.plans.octets()).into();
    let mut img = image::RgbaImage::from_raw(l, h, rgba).ok_or(Erreur::Decodage("dimensions incohérentes".into()))?;
    use image::imageops::{crop_imm, flip_horizontal, flip_vertical, rotate180, rotate270, rotate90};
    for t in &p.transformations {
        img = match *t {
            Propriete::Clap(c) => match decoupe(&c, img.width() as i64, img.height() as i64) {
                Some((x, y, lc, hc)) => crop_imm(&img, x as u32, y as u32, lc as u32, hc as u32).to_image(),
                None => img,
            },
            // Rotation dans le sens inverse des aiguilles d'une montre.
            Propriete::Irot(1) => rotate270(&img),
            Propriete::Irot(2) => rotate180(&img),
            Propriete::Irot(3) => rotate90(&img),
            // Axe 0 : vertical (haut et bas échangés) ; 1 : horizontal (gauche et droite).
            Propriete::Imir(0) => flip_vertical(&img),
            Propriete::Imir(_) => flip_horizontal(&img),
            _ => img,
        };
    }
    let tournee = p.transformations.iter().any(|t| matches!(t, Propriete::Irot(1 | 3)));
    let (nl, nh) = etirer(img.width(), img.height(), p.pasp, tournee);
    if (nl, nh) != img.dimensions() {
        img = image::imageops::resize(&img, nl, nh, image::imageops::FilterType::Triangle);
    }
    Ok(Decodee {
        largeur: img.width(),
        hauteur: img.height(),
        rgba: img.into_raw(),
        empreinte_pixels,
        pixels: format!("{} {format}", if rvb { "RVB" } else { "YCbCr" }),
        decodeur: DECODEUR_AVIF.to_string(),
    })
}

/// Dimensions affichées (découpe, rotation et proportions des pixels
/// comprises), d'après les seules propriétés, sans décoder les pixels.
pub fn dimensions(fichier: &[u8]) -> Result<(u32, u32), Erreur> {
    let h = Heif::lire(fichier)?;
    let e = h.element(h.principal)?;
    let (mut l, mut ht) = match &e.type_ {
        b"grid" => {
            let d = h.donnees(e)?;
            let mut r = Lecteur::new(&d);
            r.u8()?;
            let grand = r.u8()? & 1 != 0;
            r.u16()?;
            if grand { (r.u32()?, r.u32()?) } else { (r.u16()? as u32, r.u16()? as u32) }
        }
        _ => e.proprietes.iter().find_map(|(p, _)| if let Propriete::Ispe(l, h) = p { Some((*l, *h)) } else { None }).ok_or(Erreur::Incoherent("AVIF : taille (ispe) absente"))?,
    };
    let mut tournee = false;
    let mut pasp = None;
    for (p, _) in &e.proprietes {
        match p {
            Propriete::Clap(c) => {
                if let Some((_, _, lc, hc)) = decoupe(c, l as i64, ht as i64) {
                    (l, ht) = (lc as u32, hc as u32);
                }
            }
            Propriete::Irot(1 | 3) => tournee = true,
            Propriete::Pasp(a, b) => pasp = Some((*a, *b)),
            _ => {}
        }
    }
    if tournee {
        (l, ht) = (ht, l);
    }
    Ok(etirer(l, ht, pasp, tournee))
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn ouverture_propre() {
        // libavif : 96 × 64, clap 80 × 48 décalée de (0, -4) → (8, 4).
        assert_eq!(decoupe(&[80, 1, 48, 1, 0, 1, -4, 1], 96, 64), Some((8, 4, 80, 48)));
        assert_eq!(decoupe(&[96, 1, 64, 1, 0, 1, 0, 1], 96, 64), Some((0, 0, 96, 64)));
        // Fractions : 160/2 × 96/2, décalages -8/2 et 4/4.
        assert_eq!(decoupe(&[160, 2, 96, 2, -8, 2, 4, 4], 96, 64), Some((4, 9, 80, 48)));
        // Centre non entier, dimensions non entières, hors de l'image, nulles,
        // dénominateurs nuls ou négatifs : pas de découpe.
        assert_eq!(decoupe(&[81, 1, 48, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 47, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[81, 2, 48, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 47, 2, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 1, 2, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 0, 1, 1, 2], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 10, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, -10, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 0, 1, 10, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 0, 1, -10, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 48, 1, 8, 1, 8, 1], 96, 64), Some((16, 16, 80, 48)));
        assert_eq!(decoupe(&[80, 1, 48, 1, -8, 1, -8, 1], 96, 64), Some((0, 0, 80, 48)));
        assert_eq!(decoupe(&[0, 1, 48, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 0, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[98, 1, 48, 1, 0, 1, 0, 1], 96, 64), None);
        assert_eq!(decoupe(&[80, 1, 66, 1, 0, 1, 0, 1], 96, 64), None);
        for k in [1, 3, 5, 7] {
            let mut c = [80, 1, 48, 1, 0, 1, 0, 1];
            c[k] = 0;
            assert_eq!(decoupe(&c, 96, 64), None, "{k}");
            c[k] = -1;
            assert_eq!(decoupe(&c, 96, 64), None, "{k}");
        }
        // Champs de 32 bits extrêmes : pas de débordement.
        let m = u32::MAX as i64;
        assert_eq!(decoupe(&[m, 1, m, 1, i32::MIN as i64, m, i32::MAX as i64, m], m, m), None);
        assert_eq!(decoupe(&[m - 2, 1, 2, 1, 0, 1, 0, 1], m, 4), Some((1, 1, m as usize - 2, 2)));
    }

    #[test]
    fn proprietes() {
        fn p<'a>(t: &[u8; 4], c: &'a [u8]) -> Option<Propriete<'a>> {
            propriete(*t, c).ok()
        }
        // Type d'image auxiliaire sans zéro final : jusqu'au bout.
        assert!(matches!(p(b"auxC", b"\0\0\0\0urn:a\0x"), Some(Propriete::Aux(b"urn:a"))));
        assert!(matches!(p(b"auxC", b"\0\0\0\0urn:b"), Some(Propriete::Aux(b"urn:b"))));
        // Bits réservés de irot et imir ignorés.
        assert!(matches!(p(b"irot", &[0xFE]), Some(Propriete::Irot(2))));
        assert!(matches!(p(b"imir", &[0xFE]), Some(Propriete::Imir(0))));
        assert!(matches!(p(b"imir", &[0x03]), Some(Propriete::Imir(1))));
        // nclx : codes au-delà de 255 saturés (inconnus), plage complète au bit 7.
        match p(b"colr", b"nclx\x01\x02\x00\x10\x01\x00\x80") {
            Some(Propriete::Couleurs(c)) => assert_eq!((c.primaires, c.transfert, c.matrice, c.pleine), (255, 16, 255, true)),
            _ => panic!("nclx"),
        }
        match p(b"colr", b"nclx\x00\x01\x00\x0D\x00\x00\x7F") {
            Some(Propriete::Couleurs(c)) => assert_eq!((c.primaires, c.transfert, c.matrice, c.pleine), (1, 13, 0, false)),
            _ => panic!("nclx"),
        }
        assert!(matches!(p(b"colr", b"prof\0\0"), Some(Propriete::Neutre)));
        assert!(matches!(p(b"colr", b"rICC"), Some(Propriete::Neutre)));
        assert!(p(b"colr", b"nclx\0\0").is_none());
        assert!(matches!(p(b"ispe", b"\0\0\0\0\0\0\0\x60\0\0\0\x40"), Some(Propriete::Ispe(96, 64))));
        assert!(matches!(p(b"a1op", &[0]), Some(Propriete::Couches(_, false))));
        assert!(matches!(p(b"a1op", &[1]), Some(Propriete::Couches(_, true))));
        assert!(matches!(p(b"lsel", &[0xFF, 0xFF]), Some(Propriete::Couches(_, false))));
        assert!(matches!(p(b"lsel", &[0, 0]), Some(Propriete::Couches(_, true))));
        assert!(matches!(p(b"pixi", &[]), Some(Propriete::Neutre)));
        assert!(matches!(p(b"xyzw", &[]), Some(Propriete::Inconnue(t)) if &t == b"xyzw"));
    }

    #[test]
    fn proportions() {
        assert_eq!(etirer(96, 64, None, false), (96, 64));
        assert_eq!(etirer(96, 64, Some((4, 3)), false), (128, 64));
        assert_eq!(etirer(96, 64, Some((4, 3)), true), (96, 85));
        assert_eq!(etirer(96, 64, Some((3, 4)), false), (72, 64));
        assert_eq!(etirer(96, 64, Some((5, 5)), false), (96, 64));
        assert_eq!(etirer(96, 64, Some((0, 3)), false), (96, 64));
        assert_eq!(etirer(96, 64, Some((3, 0)), false), (96, 64));
        assert_eq!(etirer(96, 64, Some((4, 1)), false), (384, 64));
        assert_eq!(etirer(96, 64, Some((1, 4)), false), (24, 64));
        assert_eq!(etirer(96, 64, Some((9, 2)), false), (96, 64));
        assert_eq!(etirer(96, 64, Some((2, 9)), false), (96, 64));
        assert_eq!(etirer(1, 1, Some((1, 3)), false), (1, 1));
        assert_eq!(etirer(20000, 8000, Some((4, 1)), false), (20000, 8000));
        assert_eq!(etirer(20000, 4000, Some((2, 1)), false), (40000, 4000));
    }

    #[test]
    fn marques() {
        let ftyp = |majeure: &[u8; 4], compat: &[&[u8; 4]]| {
            let mut v = ((16 + 4 * compat.len()) as u32).to_be_bytes().to_vec();
            v.extend_from_slice(b"ftyp");
            v.extend_from_slice(majeure);
            v.extend_from_slice(&[0; 4]);
            for c in compat {
                v.extend_from_slice(*c);
            }
            v.extend_from_slice(b"\0\0\0\x08free");
            v
        };
        assert!(est_avif(&ftyp(b"avif", &[])));
        assert!(est_avif(&ftyp(b"avis", &[])));
        assert!(est_avif(&ftyp(b"mif1", &[b"miaf", b"avif"])));
        assert!(est_avif(&ftyp(b"msf1", &[b"avis"])));
        assert!(!est_avif(&ftyp(b"heic", &[b"mif1", b"heic"])));
        assert!(!est_avif(&ftyp(b"isom", &[b"mp41"])));
        // Marque compatible au-delà de la boîte, ou boîte tronquée.
        let mut d = ftyp(b"mif1", &[b"miaf"]);
        d.extend_from_slice(b"avif");
        assert!(!est_avif(&d));
        assert!(!est_avif(&ftyp(b"avif", &[])[..15]));
        // Marques lues dans les 512 premiers octets seulement.
        let loin: Vec<&[u8; 4]> = std::iter::repeat_n(b"mif1", 130).chain([b"avif"]).collect();
        assert!(!est_avif(&ftyp(b"mif1", &loin)));
        assert!(est_avif(&ftyp(b"mif1", &loin[7..])));
        assert!(!est_avif(b"\0\0\0\x10ftypheic\0\0\0\0"));
        let mut d = ftyp(b"avif", &[]);
        d[4] = b'f';
        d[5] = b'r';
        assert!(!est_avif(&d));
    }

    #[test]
    fn lectures() {
        let mut r = Lecteur::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(r.taille(0).unwrap(), 0);
        assert_eq!(r.taille(4).unwrap(), 0x0102_0304);
        assert!(r.taille(8).is_err());
        assert!(r.taille(2).is_err());
        let mut r = Lecteur::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        r.u8().unwrap();
        assert_eq!(r.taille(8).unwrap(), 0x0203_0405_0607_0809);
        assert!(r.u8().is_err());
        assert_eq!(r.reste(), &[] as &[u8]);
        let mut r = Lecteur::new(&[0x02, 0xAB, 0xCD, 0xEF, 9]);
        assert_eq!(r.complete().unwrap(), (2, 0xAB_CDEF));
        assert_eq!(r.reste(), &[9]);
        // Boîtes : taille 0 (jusqu'au bout), 1 (sur 64 bits), invalides.
        let b = boites(b"\0\0\0\x0Aabcdxy\0\0\0\0efghzz").unwrap();
        assert_eq!(b, vec![(*b"abcd", &b"xy"[..]), (*b"efgh", &b"zz"[..])]);
        let b = boites(b"\0\0\0\x01abcd\0\0\0\0\0\0\0\x11q").unwrap();
        assert_eq!(b, vec![(*b"abcd", &b"q"[..])]);
        assert!(boites(b"\0\0\0\x01abcd\0\0\0\0\0\0\0\x0Fq").is_err());
        assert!(boites(b"\0\0\0\x01abcd\0\0\0\0\0\0\0\x12q").is_err());
        assert!(boites(b"\0\0\0\x01abcd\0\0\0").is_err());
        assert!(boites(b"\0\0\0\x07abcd").is_err());
        assert!(boites(b"\0\0\0\x0Babcd").is_err());
        assert!(boites(b"\0\0\0\x08abc").is_err());
        assert_eq!(boites(b"\0\0\0\x08abcd").unwrap(), vec![(*b"abcd", &b""[..])]);
        assert_eq!(boites(b"").unwrap(), vec![]);
    }
}

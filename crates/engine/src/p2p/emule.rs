//! eMule et aMule : fichiers `.met` (fichiers connus, téléchargements en
//! cours, serveurs, crédits, amis, annulations, recherches, empreintes AICH),
//! `preferences.dat`, collections, et le réseau Kademlia (`nodes.dat`,
//! `preferencesKad.dat`). Formats relus dans les sources d'eMule (opcodes.h,
//! packets.cpp, KnownFile.cpp, PartFile.cpp, ServerList.cpp,
//! ClientCredits.cpp, Friend.cpp, KnownFileList.cpp, SearchList.cpp,
//! SHAHashSet.cpp, Collection.cpp, kademlia/routing/RoutingZone.cpp,
//! kademlia/kademlia/Prefs.cpp) ; aMule écrit les mêmes.
//!
//! Tout est en petit-boutiste. Les adresses des serveurs et des clients sont
//! rangées dans l'ordre du réseau (a.b.c.d), celles de Kademlia comme un
//! entier (d.c.b.a sur le disque).

use super::{base32, date, hex, lien_ed2k, texte, Champ, Fiche, Tableau, Valeur};

// ---------------------------------------------------------------- lecture

pub(super) struct R<'a> {
    d: &'a [u8],
    pub p: usize,
}

fn fin(p: usize) -> String {
    trf!("fin du fichier atteinte (octet {p})", "end of file reached (byte {p})")
}

impl<'a> R<'a> {
    pub fn new(d: &'a [u8]) -> R<'a> {
        R { d, p: 0 }
    }
    pub fn reste(&self) -> usize {
        self.d.len().saturating_sub(self.p)
    }
    pub fn prendre(&mut self, n: usize) -> Result<&'a [u8], String> {
        let b = self.p.checked_add(n).filter(|&b| b <= self.d.len()).ok_or_else(|| fin(self.p))?;
        let s = &self.d[self.p..b];
        self.p = b;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.prendre(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, String> {
        let b = self.prendre(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        let b = self.prendre(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        let b = self.prendre(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    pub fn hash16(&mut self) -> Result<[u8; 16], String> {
        let mut a = [0u8; 16];
        a.copy_from_slice(self.prendre(16)?);
        Ok(a)
    }
    /// Chaîne précédée de sa longueur sur 16 bits.
    pub fn chaine(&mut self) -> Result<String, String> {
        let n = self.u16()? as usize;
        Ok(texte(self.prendre(n)?))
    }
}

/// Valeur d'une balise eMule (`CTag`).
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Val {
    Str(String),
    Int(u64),
    Float(f32),
    Hash([u8; 16]),
    Blob(Vec<u8>),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Tag {
    /// Identifiant (FT_…, ST_…), 0 si la balise a un nom.
    pub id: u8,
    pub nom: Vec<u8>,
    pub val: Val,
}

impl Tag {
    fn int(&self) -> Option<u64> {
        match self.val {
            Val::Int(n) => Some(n),
            _ => None,
        }
    }
    fn str(&self) -> Option<&str> {
        match &self.val {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Une balise, dans l'une ou l'autre écriture : ancienne (type, longueur du
/// nom sur 16 bits, nom ; nom d'un octet = identifiant), ou nouvelle (type
/// avec le bit 0x80, identifiant d'un octet ; types compacts).
pub(super) fn tag(r: &mut R) -> Result<Tag, String> {
    let debut = r.p;
    let t = r.u8()?;
    let (ty, id, nom) = if t & 0x80 != 0 {
        (t & 0x7F, r.u8()?, Vec::new())
    } else {
        let n = r.u16()? as usize;
        if n == 1 {
            (t, r.u8()?, Vec::new())
        } else {
            (t, 0, r.prendre(n)?.to_vec())
        }
    };
    let val = match ty {
        0x01 => Val::Hash(r.hash16()?),
        0x02 => Val::Str(r.chaine()?),
        0x03 => Val::Int(u64::from(r.u32()?)),
        0x04 => Val::Float(f32::from_le_bytes(r.prendre(4)?.try_into().map_err(|_| fin(r.p))?)),
        0x05 => Val::Bool(r.u8()? != 0),
        0x06 => {
            let n = r.u16()? as usize;
            r.prendre(n / 8 + 1)?;
            Val::Bool(false)
        }
        0x07 => {
            let n = r.u32()? as usize;
            Val::Blob(r.prendre(n)?.to_vec())
        }
        0x08 => Val::Int(u64::from(r.u16()?)),
        0x09 => Val::Int(u64::from(r.u8()?)),
        0x0A => {
            let n = r.u8()? as usize;
            Val::Blob(r.prendre(n)?.to_vec())
        }
        0x0B => Val::Int(r.u64()?),
        0x11..=0x26 => Val::Str(texte(r.prendre((ty - 0x11 + 1) as usize)?)),
        _ => return Err(trf!("balise de type inconnu 0x{ty:02X} (octet {debut})", "tag of unknown type 0x{ty:02X} (byte {debut})")),
    };
    Ok(Tag { id, nom, val })
}

fn tags(r: &mut R, n: u32) -> Result<Vec<Tag>, String> {
    // Chaque balise prend au moins 4 octets : un nombre démesuré est une incohérence.
    if n as usize > r.reste() / 3 + 1 {
        return Err(trf!("{n} balises annoncées, plus que le fichier n'en peut contenir (octet {})", "{n} tags announced, more than the file can hold (byte {})", r.p));
    }
    (0..n).map(|_| tag(r)).collect()
}

/// Valeur d'une balise, pour l'affichage.
fn val(t: &Tag) -> Valeur {
    match &t.val {
        Val::Str(s) => Valeur::Texte(s.clone()),
        Val::Int(n) => Valeur::Nombre(*n as i64),
        Val::Float(x) => Valeur::Texte(format!("{x}")),
        Val::Hash(h) => Valeur::Code(hex(h).to_uppercase()),
        Val::Blob(b) => super::torrent::octets(b),
        Val::Bool(b) => Valeur::Booleen(*b),
    }
}

fn nom_de_balise(t: &Tag) -> String {
    if t.id != 0 {
        trf!("Balise 0x{:02X}", "Tag 0x{:02X}", t.id)
    } else {
        trf!("Balise « {} »", "Tag “{}”", texte(&t.nom))
    }
}

fn md4(h: &[u8]) -> String {
    hex(h).to_uppercase()
}

/// Adresse dans l'ordre du réseau (serveurs, clients eD2k).
fn ip_reseau(b: [u8; 4], port: u16) -> String {
    format!("{}.{}.{}.{}:{port}", b[0], b[1], b[2], b[3])
}

/// Adresse rangée comme un entier (Kademlia).
fn ip_entier(v: u32) -> String {
    std::net::Ipv4Addr::from(v).to_string()
}

/// Identifiant Kademlia : quatre entiers de 32 bits, écrits comme eMule.
fn kad_id(b: &[u8]) -> String {
    b.chunks_exact(4).map(|c| format!("{:08X}", u32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect()
}

fn arret(f: &mut Fiche, quoi: &str, i: u32, n: u32, e: &str) {
    f.notes.push(trf!("Lecture arrêtée au {quoi} {} sur {n} : {e}.", "Reading stopped at {quoi} {} of {n}: {e}.", i + 1));
}

// --------------------------------------------------- fichiers (FT_…)

/// Ce que disent les balises d'un fichier (known.met, part.met, résultats).
#[derive(Default)]
struct Fichier {
    nom: String,
    taille: Option<u64>,
    details: Vec<Champ>,
    envoye_bas: Option<u64>,
    envoye_haut: Option<u64>,
    demandes: Option<u64>,
    acceptees: Option<u64>,
    dernier_partage: Option<i64>,
    /// Zones manquantes (part.met) : numéro → (début, fin exclue).
    trous: std::collections::BTreeMap<u32, (Option<u64>, Option<u64>)>,
}

fn priorite(n: u64) -> String {
    match n {
        0 => tr!("basse", "low").into(),
        1 => tr!("normale", "normal").into(),
        2 => tr!("haute", "high").into(),
        3 => tr!("très haute", "very high").into(),
        4 => tr!("très basse", "very low").into(),
        5 => tr!("automatique", "automatic").into(),
        n => n.to_string(),
    }
}

fn lire_balises_fichier(tags: &[Tag]) -> Fichier {
    let mut f = Fichier::default();
    for t in tags {
        if t.id == 0 && matches!(t.nom.first(), Some(0x09 | 0x0A)) {
            let k = std::str::from_utf8(&t.nom[1..]).ok().and_then(|s| s.parse().ok()).unwrap_or(u32::MAX);
            let e = f.trous.entry(k).or_default();
            if t.nom[0] == 0x09 {
                e.0 = t.int();
            } else {
                e.1 = t.int();
            }
            continue;
        }
        let d = |nom: &str, v: Valeur| Champ::new(nom, v);
        let champ = match t.id {
            0x01 => {
                f.nom = t.str().unwrap_or_default().to_string();
                None
            }
            0x02 => {
                f.taille = t.int();
                None
            }
            0x3A => None,
            0x03 => Some(d(tr!("Type (déclaré)", "Type (declared)"), val(t))),
            0x04 => Some(d(tr!("Format (déclaré)", "Format (declared)"), val(t))),
            0x05 => Some(d(tr!("Vu complet pour la dernière fois", "Last seen complete"), date(t.int().unwrap_or(0) as i64))),
            0x08 => Some(d(tr!("Reçu", "Received"), t.int().map_or(Valeur::Vide, Valeur::Taille))),
            0x0B => Some(d("Description", val(t))),
            0x12 => Some(d(tr!("Nom du fichier partiel", "Partial file name"), val(t))),
            0x14 => Some(d(tr!("État", "State"), Valeur::Texte(if t.int() == Some(0) { tr!("actif", "active") } else { tr!("en pause ou arrêté", "paused or stopped") }.into()))),
            0x15 => Some(d(tr!("Sources", "Sources"), val(t))),
            0x18 => Some(d(tr!("Priorité de téléchargement", "Download priority"), Valeur::Texte(priorite(t.int().unwrap_or(0))))),
            0x19 => Some(d(tr!("Priorité d'envoi", "Upload priority"), Valeur::Texte(priorite(t.int().unwrap_or(0))))),
            0x1A => Some(d(tr!("Gain de compression", "Compression gain"), t.int().map_or(Valeur::Vide, Valeur::Taille))),
            0x1B => Some(d(tr!("Perte par corruption", "Loss due to corruption"), t.int().map_or(Valeur::Vide, Valeur::Taille))),
            0x20 => Some(d(tr!("Dernière publication Kad (mot-clé)", "Last Kad publication (keyword)"), date(t.int().unwrap_or(0) as i64))),
            0x21 => Some(d(tr!("Dernière publication Kad (source)", "Last Kad publication (source)"), date(t.int().unwrap_or(0) as i64))),
            0x22 => Some(d(tr!("Version des métadonnées", "Metadata version"), Valeur::Nombre((t.int().unwrap_or(0) & 0x0F) as i64))),
            0x23 => Some(d(tr!("Temps de téléchargement actif", "Active download time"), t.int().map_or(Valeur::Vide, Valeur::Duree))),
            0x24 => Some(d(tr!("Parties corrompues", "Corrupted parts"), val(t))),
            0x26 => Some(d(tr!("Dernière publication Kad (commentaire)", "Last Kad publication (comment)"), date(t.int().unwrap_or(0) as i64))),
            0x27 => Some(d(tr!("Empreinte AICH", "AICH hash"), Valeur::Code(t.str().unwrap_or_default().to_string()))),
            0x28 => Some(d(tr!("Empreinte eD2k", "eD2k hash"), val(t))),
            0x30 => Some(d(tr!("Sources complètes", "Complete sources"), val(t))),
            0x34 => {
                f.dernier_partage = t.int().map(|n| n as i64);
                None
            }
            0x35 => Some(d(tr!("Empreintes AICH des parties", "AICH part hashes"), Valeur::Code(match &t.val {
                Val::Blob(b) => trf!("{} octets", "{} bytes", b.len()),
                _ => String::new(),
            }))),
            0x50 => {
                f.envoye_bas = t.int();
                None
            }
            0x54 => {
                f.envoye_haut = t.int();
                None
            }
            0x51 => {
                f.demandes = t.int();
                None
            }
            0x52 => {
                f.acceptees = t.int();
                None
            }
            0x53 => Some(d(tr!("Catégorie (numéro)", "Category (number)"), val(t))),
            0x55 => Some(d(tr!("Sources au plus", "Maximum sources"), val(t))),
            0xD0 => Some(d(tr!("Artiste", "Artist"), val(t))),
            0xD1 => Some(d("Album", val(t))),
            0xD2 => Some(d(tr!("Titre", "Title"), val(t))),
            0xD3 => Some(d(tr!("Durée", "Duration"), t.int().map_or_else(|| val(t), Valeur::Duree))),
            0xD4 => Some(d(tr!("Débit (kbit/s)", "Bitrate (kbit/s)"), val(t))),
            0xD5 => Some(d("Codec", val(t))),
            0xF6 => Some(d(tr!("Commentaire", "Comment"), val(t))),
            0xF7 => Some(d(tr!("Note", "Rating"), val(t))),
            0x16 | 0x25 => None,
            _ => Some(Champ::new(nom_de_balise(t), val(t))),
        };
        if let Some(c) = champ.filter(|c| !c.valeur.est_vide()) {
            f.details.push(c);
        }
    }
    if let (Some(lo), Some(hi)) = (f.taille, tags.iter().find(|t| t.id == 0x3A).and_then(Tag::int)) {
        f.taille = Some(lo | hi << 32);
    }
    f
}

impl Fichier {
    fn envoye(&self) -> Option<u64> {
        self.envoye_bas.map(|lo| lo | self.envoye_haut.unwrap_or(0) << 32)
    }
}

/// Empreintes MD4 d'un fichier : la sienne, puis celles de ses parties.
fn jeu_md4(r: &mut R) -> Result<([u8; 16], Vec<[u8; 16]>), String> {
    let h = r.hash16()?;
    let n = r.u16()? as usize;
    if n * 16 > r.reste() {
        return Err(trf!("{n} empreintes de parties annoncées, au-delà de la fin du fichier", "{n} part hashes announced, beyond the end of the file"));
    }
    let parts = (0..n).map(|_| r.hash16()).collect::<Result<Vec<_>, _>>()?;
    Ok((h, parts))
}

fn entete(d: &[u8], admis: &[u8]) -> Result<u8, String> {
    match d.first() {
        Some(h) if admis.contains(h) => Ok(*h),
        Some(h) => Err(trf!("en-tête 0x{h:02X} inattendu", "unexpected header 0x{h:02X}")),
        None => Err(tr!("fichier vide", "empty file").into()),
    }
}

// --------------------------------------------------------- known.met

/// Fichiers connus (`known.met`) : tout fichier qu'eMule a partagé ou
/// téléchargé, avec ses empreintes et ses statistiques d'envoi.
pub fn known(d: &[u8]) -> Result<Fiche, String> {
    let h = entete(d, &[0x0E, 0x0F])?;
    let mut r = R::new(d);
    r.p = 1;
    let n = r.u32()?;
    let mut f = Fiche::new(tr!("eMule / aMule : fichiers connus (known.met)", "eMule / aMule: known files (known.met)"));
    let mut t = Tableau::new(
        tr!("Fichiers connus", "Known files"),
        &[tr!("Nom", "Name"), tr!("Taille", "Size"), tr!("Empreinte eD2k", "eD2k hash"), tr!("Date du fichier", "File date"), tr!("Dernier partage", "Last shared"), tr!("Demandes", "Requests"), tr!("Envoyé", "Uploaded")],
    );
    for i in 0..n {
        let rec = (|| -> Result<(), String> {
            let date_fichier = r.u32()?;
            let (h, parts) = jeu_md4(&mut r)?;
            let nb = r.u32()?;
            let b = lire_balises_fichier(&tags(&mut r, nb)?);
            let taille = b.taille.unwrap_or(0);
            let mut details = vec![
                Champ::new(tr!("Nom", "Name"), Valeur::Texte(b.nom.clone())),
                Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille)),
                Champ::new(tr!("Empreinte eD2k", "eD2k hash"), Valeur::Code(md4(&h))),
                Champ::new(tr!("Lien eD2k", "eD2k link"), Valeur::Code(lien_ed2k(&b.nom, taille, &h))),
                Champ::new(tr!("Date du fichier (modification, relevée au calcul des empreintes)", "File date (modification, taken when hashing)"), date(i64::from(date_fichier))),
                Champ::new(tr!("Dernier partage", "Last shared"), date(b.dernier_partage.unwrap_or(0))),
                Champ::new(tr!("Demandes", "Requests"), b.demandes.map_or(Valeur::Vide, |n| Valeur::Nombre(n as i64))),
                Champ::new(tr!("Envois acceptés", "Accepted uploads"), b.acceptees.map_or(Valeur::Vide, |n| Valeur::Nombre(n as i64))),
                Champ::new(tr!("Envoyé", "Uploaded"), b.envoye().map_or(Valeur::Vide, Valeur::Taille)),
                Champ::new(tr!("Empreintes des parties", "Part hashes"), Valeur::Nombre(parts.len() as i64)),
            ];
            details.extend(b.details.iter().cloned());
            details.retain(|c| !c.valeur.est_vide());
            let envoye = b.envoye();
            t.push(
                vec![
                    Valeur::Texte(b.nom),
                    Valeur::Taille(taille),
                    Valeur::Code(md4(&h)),
                    date(i64::from(date_fichier)),
                    date(b.dernier_partage.unwrap_or(0)),
                    b.demandes.map_or(Valeur::Vide, |n| Valeur::Nombre(n as i64)),
                    envoye.map_or(Valeur::Vide, Valeur::Taille),
                ],
                details,
            );
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("fichier", "file"), i, n, &e);
            break;
        }
    }
    f.champ(tr!("En-tête", "Header"), Valeur::Code(format!("0x{h:02X}{}", if h == 0x0F { tr!(" (tailles sur 64 bits)", " (64-bit sizes)") } else { "" })));
    f.champ(tr!("Fichiers annoncés", "Files announced"), Valeur::Nombre(i64::from(n)));
    f.champ(tr!("Fichiers lus", "Files read"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(tr!("known.met garde chaque fichier qu'eMule (ou aMule) a partagé ou fini de télécharger, même retiré depuis des dossiers partagés : nom, taille, empreinte eD2k, date du fichier, dernier partage et statistiques d'envoi. eMule en retire de lui-même les fichiers qu'il n'a plus vus partagés depuis longtemps.", "known.met keeps each file eMule (or aMule) has shared or finished downloading, even if removed since from the shared folders: name, size, eD2k hash, file date, last shared and upload statistics. eMule itself removes files it has not seen shared for a long time.").into());
    Ok(f)
}

// --------------------------------------------------------- part.met

/// Taille d'une partie eD2k.
const PARTIE: u64 = 9_728_000;

/// Téléchargement en cours (`NNN.part.met`, et ses sauvegardes `.bak`) :
/// le nom réel du fichier attendu, son empreinte, ce qui manque encore.
pub fn part_met(d: &[u8], nom: &str) -> Result<Fiche, String> {
    let v = entete(d, &[0xE0, 0xE1, 0xE2])?;
    let mut r = R::new(d);
    r.p = 1;
    let mut f = Fiche::new(tr!("eMule / aMule : téléchargement en cours (.part.met)", "eMule / aMule: download in progress (.part.met)"));
    // eMule 0.48 et eDonkey : variantes anciennes, reconnues comme eMule les reconnaît.
    let ancien = v == 0xE1 || (v == 0xE0 && d.get(24..28) == Some(&[0, 0, 2, 1]));
    let (date_part, h, parts) = if ancien {
        let temp = r.u32()?;
        if temp == 0 {
            let (h, p) = jeu_md4(&mut r)?;
            (0, h, p)
        } else {
            r.p = 2;
            let dt = r.u32()?;
            (dt, r.hash16()?, Vec::new())
        }
    } else {
        let dt = r.u32()?;
        let (h, p) = jeu_md4(&mut r)?;
        (dt, h, p)
    };
    let nb = r.u32()?;
    let liste = tags(&mut r, nb)?;
    let b = lire_balises_fichier(&liste);
    let taille = b.taille.unwrap_or(0);
    f.champ(tr!("Nom", "Name"), Valeur::Texte(b.nom.clone()));
    f.champ(tr!("Taille", "Size"), Valeur::Taille(taille));
    f.champ(tr!("Empreinte eD2k", "eD2k hash"), Valeur::Code(md4(&h)));
    f.champ(tr!("Lien eD2k", "eD2k link"), Valeur::Code(lien_ed2k(&b.nom, taille, &h)));
    let lower = nom.to_lowercase();
    if let Some(i) = lower.find(".part.met") {
        f.champ(tr!("Fichier de données (à côté)", "Data file (alongside)"), Valeur::Texte(nom[..i + 5].to_string()));
    }
    f.champ(tr!("Date du fichier de données", "Data file date"), date(i64::from(date_part)));
    // Zones manquantes : début et fin (exclue) de chacune.
    let mut trous: Vec<(u64, u64)> = b.trous.values().filter_map(|(a, z)| Some((((*a)?), (*z)?))).filter(|(a, z)| z > a).collect();
    trous.sort_unstable();
    let manquant = trous.iter().fold(0u64, |s, (a, z)| s.saturating_add(z - a));
    if taille > 0 {
        f.champ(tr!("Manquant", "Missing"), Valeur::Taille(manquant.min(taille)));
        f.champ(tr!("Avancement", "Progress"), Valeur::Part(1.0 - manquant.min(taille) as f64 / taille as f64));
        // Parties touchées par une zone manquante, comptées zone par zone (la
        // taille vient du fichier : pas de parcours partie par partie).
        let n_parts = taille.div_ceil(PARTIE);
        let mut incompletes = 0u64;
        let mut derniere: Option<u64> = None;
        for (a, z) in &trous {
            let z = (*z).min(taille);
            if z <= *a {
                continue;
            }
            let (p0, p1) = (a / PARTIE, (z - 1) / PARTIE);
            let debut = match derniere {
                Some(d) if d >= p0 => d + 1,
                _ => p0,
            };
            if p1 >= debut {
                incompletes += p1 - debut + 1;
            }
            derniere = Some(derniere.map_or(p1, |d| d.max(p1)));
        }
        f.champ(tr!("Parties complètes (9 728 000 octets chacune)", "Complete parts (9,728,000 bytes each)"), Valeur::Texte(format!("{} / {n_parts}", n_parts.saturating_sub(incompletes))));
    }
    for c in &b.details {
        f.resume.push(c.clone());
    }
    f.champ(tr!("Envoyé", "Uploaded"), b.envoye().map_or(Valeur::Vide, Valeur::Taille));
    f.champ(tr!("Version", "Version"), Valeur::Code(format!("0x{v:02X}{}", if v == 0xE2 { tr!(" (fichier de plus de 4 Gio)", " (file larger than 4 GiB)") } else { "" })));
    let mut tz = Tableau::new(tr!("Zones manquantes", "Missing ranges"), &[tr!("Début", "Start"), tr!("Fin", "End"), tr!("Taille", "Size")]);
    for (a, z) in &trous {
        tz.push(vec![Valeur::Nombre(*a as i64), Valeur::Nombre((z - 1) as i64), Valeur::Taille(z - a)], Vec::new());
    }
    f.tableau(tz);
    let mut tp = Tableau::new(tr!("Empreintes des parties", "Part hashes"), &[tr!("Partie", "Part"), "MD4"]);
    for (i, p) in parts.iter().enumerate() {
        tp.push(vec![Valeur::Nombre(i as i64), Valeur::Code(md4(p))], Vec::new());
    }
    f.tableau(tp);
    f.notes.push(tr!("eMule range les données reçues dans « NNN.part », sous un numéro : le nom réel du fichier attendu n'est qu'ici. Les zones manquantes sont celles que le fichier de données n'a pas encore reçues ; ailleurs, il contient le début du vrai fichier.", "eMule stores the data received in “NNN.part”, under a number: the real name of the expected file is only here. The missing ranges are those the data file has not received yet; elsewhere, it contains the start of the real file.").into());
    Ok(f)
}

// --------------------------------------------------------- server.met

/// Liste des serveurs eD2k (`server.met`, `server_met.download`).
pub fn server(d: &[u8]) -> Result<Fiche, String> {
    entete(d, &[0x0E, 0xE0])?;
    let mut r = R::new(d);
    r.p = 1;
    let n = r.u32()?;
    let mut f = Fiche::new(tr!("eMule / aMule : serveurs eD2k (server.met)", "eMule / aMule: eD2k servers (server.met)"));
    let mut t = Tableau::new(
        tr!("Serveurs", "Servers"),
        &[tr!("Nom", "Name"), tr!("Adresse", "Address"), "Description", tr!("Utilisateurs", "Users"), tr!("Fichiers", "Files"), tr!("Échecs", "Failures"), "Version"],
    );
    for i in 0..n {
        let rec = (|| -> Result<(), String> {
            let ip: [u8; 4] = r.prendre(4)?.try_into().map_err(|_| fin(r.p))?;
            let port = r.u16()?;
            let nb = r.u32()?;
            let liste = tags(&mut r, nb)?;
            let mut adresse = ip_reseau(ip, port);
            let (mut nom, mut desc, mut users, mut files, mut echecs, mut version) = (String::new(), String::new(), Valeur::Vide, Valeur::Vide, Valeur::Vide, String::new());
            let mut details = Vec::new();
            for tg in &liste {
                let c = match (tg.id, texte(&tg.nom).to_ascii_lowercase().as_str()) {
                    (0x01, _) => {
                        nom = tg.str().unwrap_or_default().into();
                        None
                    }
                    (0x0B, _) => {
                        desc = tg.str().unwrap_or_default().into();
                        None
                    }
                    (0x0C, _) => Some(Champ::new(tr!("Ping (ms)", "Ping (ms)"), val(tg))),
                    (0x0D, _) => {
                        echecs = val(tg);
                        None
                    }
                    (0x0E, _) => Some(Champ::new(tr!("Priorité", "Priority"), Valeur::Texte(match tg.int() {
                        Some(0) => tr!("normale", "normal").into(),
                        Some(1) => tr!("haute", "high").into(),
                        Some(2) => tr!("basse", "low").into(),
                        _ => String::new(),
                    }))),
                    (0x85, _) => {
                        // Serveur à adresse dynamique : son nom DNS remplace l'adresse.
                        if let Some(dns) = tg.str().filter(|s| !s.is_empty()) {
                            adresse = format!("{dns}:{port}");
                        }
                        None
                    }
                    (0x87, _) => Some(Champ::new(tr!("Utilisateurs au plus", "Maximum users"), val(tg))),
                    (0x88, _) => Some(Champ::new(tr!("Limite souple de fichiers", "Soft file limit"), val(tg))),
                    (0x89, _) => Some(Champ::new(tr!("Limite stricte de fichiers", "Hard file limit"), val(tg))),
                    (0x90, _) => Some(Champ::new(tr!("Dernier ping (approché)", "Last ping (approximate)"), date(tg.int().unwrap_or(0) as i64))),
                    (0x91, _) => {
                        version = match tg.val {
                            Val::Int(v) => format!("{}.{:02}", v >> 16, v & 0xFFFF),
                            _ => tg.str().unwrap_or_default().into(),
                        };
                        None
                    }
                    (0x94, _) => Some(Champ::new(tr!("Utilisateurs à ID basse", "Low-ID users"), val(tg))),
                    (0x92 | 0x93 | 0x95 | 0x96 | 0x97 | 0x98 | 0x0F | 0x10, _) => None,
                    (0, "users") => {
                        users = val(tg);
                        None
                    }
                    (0, "files") => {
                        files = val(tg);
                        None
                    }
                    _ => Some(Champ::new(nom_de_balise(tg), val(tg))),
                };
                if let Some(c) = c.filter(|c| !c.valeur.est_vide()) {
                    details.push(c);
                }
            }
            let mut tous = vec![
                Champ::new(tr!("Nom", "Name"), Valeur::Texte(nom.clone())),
                Champ::new(tr!("Adresse", "Address"), Valeur::Code(adresse.clone())),
                Champ::new("Description", Valeur::Texte(desc.clone())),
                Champ::new(tr!("Utilisateurs", "Users"), users.clone()),
                Champ::new(tr!("Fichiers", "Files"), files.clone()),
                Champ::new(tr!("Échecs de connexion", "Connection failures"), echecs.clone()),
                Champ::new("Version", Valeur::Texte(version.clone())),
            ];
            tous.extend(details);
            tous.retain(|c| !c.valeur.est_vide());
            t.push(vec![Valeur::Texte(nom), Valeur::Code(adresse), Valeur::Texte(desc), users, files, echecs, Valeur::Texte(version)], tous);
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("serveur", "server"), i, n, &e);
            break;
        }
    }
    f.champ(tr!("Serveurs", "Servers"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(tr!("Liste des serveurs eD2k connus du logiciel, mise à jour par lui (et souvent téléchargée d'un site de listes) : elle dit sur quels serveurs il a pu se connecter, pas ce qu'il y a cherché.", "List of eD2k servers known to the software, updated by it (and often downloaded from a list site): it says which servers it could connect to, not what it searched there.").into());
    Ok(f)
}

// --------------------------------------------------------- clients.met

/// Crédits des autres clients (`clients.met`) : volumes échangés avec chacun.
pub fn clients(d: &[u8]) -> Result<Fiche, String> {
    let v = entete(d, &[0x11, 0x12])?;
    let mut r = R::new(d);
    r.p = 1;
    let n = r.u32()?;
    let taille_rec = if v == 0x12 { 119 } else { 38 };
    let mut f = Fiche::new(tr!("eMule / aMule : crédits des clients (clients.met)", "eMule / aMule: client credits (clients.met)"));
    let mut t = Tableau::new(
        tr!("Clients", "Clients"),
        &[tr!("Empreinte de l'utilisateur", "User hash"), tr!("Envoyé à ce client", "Uploaded to this client"), tr!("Reçu de ce client", "Downloaded from this client"), tr!("Dernier contact", "Last seen"), tr!("Clé publique", "Public key")],
    );
    for i in 0..n {
        let Ok(b) = r.prendre(taille_rec) else {
            arret(&mut f, "client", i, n, &fin(r.p));
            break;
        };
        let le = |o: usize| u64::from(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]));
        let envoye = le(16) | le(28) << 32;
        let recu = le(20) | le(32) << 32;
        let vu = le(24) as i64;
        let cle = if v == 0x12 { b[38] } else { 0 };
        t.push(
            vec![Valeur::Code(md4(&b[..16])), Valeur::Taille(envoye), Valeur::Taille(recu), date(vu), if cle > 0 { Valeur::Code(trf!("{cle} octets", "{cle} bytes")) } else { Valeur::Vide }],
            Vec::new(),
        );
    }
    f.champ("Clients", Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(tr!("Un client y est désigné par son empreinte d'utilisateur, pas par son nom ni son adresse. eMule en retire, à chaque démarrage, ceux qu'il n'a pas vus depuis 150 jours ; une sauvegarde clients.met.bak se trouve souvent à côté.", "A client is designated there by its user hash, not by its name or address. At each startup, eMule removes those it has not seen for 150 days; a clients.met.bak backup is often alongside.").into());
    Ok(f)
}

// --------------------------------------------------------- emfriends.met

/// Liste d'amis (`emfriends.met`).
pub fn amis(d: &[u8]) -> Result<Fiche, String> {
    entete(d, &[0x0E])?;
    let mut r = R::new(d);
    r.p = 1;
    let n = r.u32()?;
    let mut f = Fiche::new(tr!("eMule / aMule : amis (emfriends.met)", "eMule / aMule: friends (emfriends.met)"));
    let mut t = Tableau::new(
        tr!("Amis", "Friends"),
        &[tr!("Nom", "Name"), tr!("Empreinte de l'utilisateur", "User hash"), tr!("Dernière adresse", "Last address"), tr!("Dernier contact", "Last seen"), tr!("Dernière conversation", "Last chat"), tr!("Identifiant Kad", "Kad ID")],
    );
    for i in 0..n {
        let rec = (|| -> Result<(), String> {
            let h = r.hash16()?;
            let ip: [u8; 4] = r.prendre(4)?.try_into().map_err(|_| fin(r.p))?;
            let port = r.u16()?;
            let vu = r.u32()?;
            let parle = r.u32()?;
            let nb = r.u32()?;
            let liste = tags(&mut r, nb)?;
            let nom = liste.iter().find(|x| x.id == 0x01).and_then(Tag::str).unwrap_or_default().to_string();
            let kad = liste.iter().find(|x| x.id == 0x02).and_then(|x| if let Val::Hash(h) = x.val { Some(kad_id(&h)) } else { None }).unwrap_or_default();
            let adresse = if ip == [0; 4] { String::new() } else { ip_reseau(ip, port) };
            t.push(vec![Valeur::Texte(nom), Valeur::Code(md4(&h)), Valeur::Code(adresse), date(i64::from(vu)), date(i64::from(parle)), Valeur::Code(kad)], Vec::new());
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("ami", "friend"), i, n, &e);
            break;
        }
    }
    f.champ(tr!("Amis", "Friends"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    Ok(f)
}

// --------------------------------------------------------- cancelled.met

/// Téléchargements annulés (`cancelled.met`).
pub fn annules(d: &[u8]) -> Result<Fiche, String> {
    let h = entete(d, &[0x0F, 0x0E])?;
    let mut r = R::new(d);
    r.p = 1;
    let mut f = Fiche::new(tr!("eMule : téléchargements annulés (cancelled.met)", "eMule: canceled downloads (cancelled.met)"));
    let ancien = h == 0x0E;
    if !ancien {
        let v = r.u8()?;
        let graine = r.u32()?;
        f.champ("Version", Valeur::Nombre(i64::from(v)));
        f.champ(tr!("Graine", "Seed"), Valeur::Code(format!("{graine:08X}")));
    }
    let n = r.u32()?;
    let mut t = Tableau::new(
        tr!("Annulés", "Canceled"),
        &[if ancien { tr!("Empreinte eD2k", "eD2k hash") } else { tr!("Empreinte salée (MD5)", "Salted hash (MD5)") }],
    );
    for i in 0..n {
        let rec = (|| -> Result<(), String> {
            let x = r.hash16()?;
            let nb = r.u8()?;
            tags(&mut r, u32::from(nb))?;
            t.push(vec![Valeur::Code(md4(&x))], Vec::new());
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("téléchargement annulé", "canceled download"), i, n, &e);
            break;
        }
    }
    f.champ(tr!("Téléchargements annulés", "Canceled downloads"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(if ancien {
        tr!("Ancienne version : les empreintes eD2k des fichiers dont le téléchargement a été annulé, en clair.", "Old version: the eD2k hashes of the files whose download was canceled, in clear.").to_string()
    } else {
        tr!("Le nom des fichiers n'est pas gardé, et leurs empreintes sont salées : MD5 de la graine (4 octets, petit-boutiste) suivie de l'empreinte eD2k du fichier. On ne peut pas en tirer les fichiers ; on peut vérifier qu'un fichier d'empreinte eD2k connue a été annulé, en calculant ce MD5.", "File names are not kept, and their hashes are salted: MD5 of the seed (4 bytes, little-endian) followed by the file's eD2k hash. The files cannot be derived from them; one can check that a file of known eD2k hash was canceled, by computing that MD5.").to_string()
    });
    Ok(f)
}

// --------------------------------------------------------- StoredSearches.met

fn type_de_recherche(n: u8) -> String {
    match n {
        0 => tr!("automatique", "automatic").into(),
        1 => tr!("serveur eD2k", "eD2k server").into(),
        2 => tr!("eD2k global", "global eD2k").into(),
        3 => "Kademlia".into(),
        4 => tr!("base de contenus", "content database").into(),
        n => n.to_string(),
    }
}

/// Recherches gardées d'une session à l'autre (`StoredSearches.met`), avec leurs résultats.
pub fn recherches(d: &[u8]) -> Result<Fiche, String> {
    entete(d, &[0x0F])?;
    let mut r = R::new(d);
    r.p = 1;
    let v = r.u8()?;
    if v != 1 {
        return Err(trf!("version {v} inconnue", "unknown version {v}"));
    }
    let n = r.u16()?;
    let mut f = Fiche::new(tr!("eMule : recherches enregistrées (StoredSearches.met)", "eMule: stored searches (StoredSearches.met)"));
    let mut tr_ = Tableau::new(tr!("Recherches", "Searches"), &[tr!("Expression cherchée", "Search expression"), "Type", tr!("Résultats", "Results")]);
    let mut tf = Tableau::new(tr!("Résultats", "Results"), &[tr!("Recherche", "Search"), tr!("Nom", "Name"), tr!("Taille", "Size"), tr!("Empreinte eD2k", "eD2k hash"), tr!("Sources", "Sources")]);
    for i in 0..u32::from(n) {
        let rec = (|| -> Result<(), String> {
            let _id = r.u32()?;
            let ty = r.u8()?;
            let _partages = r.u8()?;
            let titre = r.chaine()?;
            let expr = r.chaine()?;
            let _genre = r.chaine()?;
            let nf = r.u32()?;
            let quoi = if expr.is_empty() { titre.clone() } else { expr.clone() };
            tr_.push(vec![Valeur::Texte(quoi.clone()), Valeur::Texte(type_de_recherche(ty)), Valeur::Nombre(i64::from(nf))], Vec::new());
            for _ in 0..nf {
                let h = r.hash16()?;
                let _client = r.u32()?;
                let _port = r.u16()?;
                let nb = r.u32()?;
                let liste = tags(&mut r, nb)?;
                let b = lire_balises_fichier(&liste);
                let sources = liste.iter().find(|x| x.id == 0x15).map_or(Valeur::Vide, val);
                let taille = b.taille.unwrap_or(0);
                let mut details = vec![
                    Champ::new(tr!("Recherche", "Search"), Valeur::Texte(quoi.clone())),
                    Champ::new(tr!("Nom", "Name"), Valeur::Texte(b.nom.clone())),
                    Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille)),
                    Champ::new(tr!("Empreinte eD2k", "eD2k hash"), Valeur::Code(md4(&h))),
                    Champ::new(tr!("Lien eD2k", "eD2k link"), Valeur::Code(lien_ed2k(&b.nom, taille, &h))),
                ];
                details.extend(b.details.iter().cloned());
                tf.push(vec![Valeur::Texte(quoi.clone()), Valeur::Texte(b.nom), Valeur::Taille(taille), Valeur::Code(md4(&h)), sources], details);
            }
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("recherche", "search"), i, u32::from(n), &e);
            break;
        }
    }
    f.champ(tr!("Recherches", "Searches"), Valeur::Nombre(tr_.lignes.len() as i64));
    f.champ(tr!("Résultats", "Results"), Valeur::Nombre(tf.lignes.len() as i64));
    f.tableau(tr_);
    f.tableau(tf);
    f.notes.push(tr!("Les recherches encore ouvertes dans la fenêtre Recherche quand eMule a été fermé, avec les résultats reçus : ce que l'utilisateur a cherché, et ce que le réseau lui a proposé (pas forcément téléchargé).", "The searches still open in the Search window when eMule was closed, with the results received: what the user searched for, and what the network offered (not necessarily downloaded).").into());
    Ok(f)
}

// --------------------------------------------------------- known2_64.met

/// Empreintes AICH des fichiers connus (`known2_64.met`).
pub fn aich(d: &[u8]) -> Result<Fiche, String> {
    entete(d, &[0x02])?;
    let mut r = R::new(d);
    r.p = 1;
    let mut f = Fiche::new(tr!("eMule / aMule : empreintes AICH (known2_64.met)", "eMule / aMule: AICH hashes (known2_64.met)"));
    let mut t = Tableau::new(tr!("Ensembles d'empreintes", "Hash sets"), &[tr!("Empreinte AICH maîtresse", "AICH master hash"), tr!("Empreintes", "Hashes")]);
    while r.reste() > 0 {
        let rec = (|| -> Result<(), String> {
            let maitre = r.prendre(20)?.to_vec();
            let n = r.u32()? as usize;
            if n.checked_mul(20).is_none_or(|x| x > r.reste()) {
                return Err(trf!("{n} empreintes annoncées, au-delà de la fin du fichier", "{n} hashes announced, beyond the end of the file"));
            }
            r.prendre(n * 20)?;
            t.push(vec![Valeur::Code(base32(&maitre)), Valeur::Nombre(n as i64)], Vec::new());
            Ok(())
        })();
        if let Err(e) = rec {
            f.notes.push(trf!("Lecture arrêtée : {e}.", "Reading stopped: {e}."));
            break;
        }
    }
    f.champ(tr!("Ensembles", "Sets"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(tr!("Empreintes de contrôle des parties (AICH) des fichiers partagés ; l'empreinte maîtresse est celle que known.met et les liens eD2k donnent pour chaque fichier.", "Part control hashes (AICH) of shared files; the master hash is the one known.met and eD2k links give for each file.").into());
    Ok(f)
}

// --------------------------------------------------------- preferences.dat

/// `preferences.dat` : version, empreinte de l'utilisateur, place de la fenêtre.
pub fn preferences(d: &[u8]) -> Result<Fiche, String> {
    if d.len() < 17 {
        return Err(tr!("fichier trop court", "file too short").into());
    }
    let mut f = Fiche::new(tr!("eMule : préférences binaires (preferences.dat)", "eMule: binary preferences (preferences.dat)"));
    f.champ("Version", Valeur::Code(format!("0x{:02X}", d[0])));
    f.champ(tr!("Empreinte de l'utilisateur", "User hash"), Valeur::Code(md4(&d[1..17])));
    if d[6] == 14 && d[15] == 111 {
        f.champ(tr!("Marque eMule de l'empreinte (octets 5 et 14)", "eMule mark of the hash (bytes 5 and 14)"), Valeur::Booleen(true));
    }
    f.notes.push(tr!("L'empreinte de l'utilisateur identifie ce client eMule sur le réseau eD2k, d'une session à l'autre : les autres clients la gardent dans leur clients.met, les serveurs la voient. Elle est tirée au hasard à la première installation.", "The user hash identifies this eMule client on the eD2k network, from one session to another: other clients keep it in their clients.met, servers see it. It is drawn at random at the first installation.").into());
    Ok(f)
}

// --------------------------------------------------------- Kademlia

/// Contacts Kademlia (`nodes.dat`), versions 0 à 3, et la variante d'amorçage.
pub fn kad_noeuds(d: &[u8]) -> Result<Fiche, String> {
    let mut r = R::new(d);
    let mut n = r.u32()?;
    let mut version = 0;
    let mut amorcage = false;
    if n == 0 {
        version = r.u32()?;
        // Version 3 : un champ de plus, l'édition (1 : liste d'amorçage).
        if version == 3 {
            amorcage = r.u32()? == 1;
        }
        if !(1..=3).contains(&version) {
            return Err(trf!("version {version} inconnue", "unknown version {version}"));
        }
        n = r.u32()?;
    }
    let taille = match (version, amorcage) {
        (_, true) | (0 | 1, _) => 25,
        _ => 34,
    };
    let mut f = Fiche::new(tr!("Kademlia (eMule, aMule) : contacts (nodes.dat)", "Kademlia (eMule, aMule): contacts (nodes.dat)"));
    f.champ("Version", Valeur::Nombre(i64::from(version)));
    if amorcage {
        f.champ(tr!("Liste d'amorçage", "Bootstrap list"), Valeur::Booleen(true));
    }
    let mut t = Tableau::new(
        tr!("Contacts", "Contacts"),
        &[tr!("Identifiant Kad", "Kad ID"), tr!("Adresse IP", "IP address"), tr!("Port UDP", "UDP port"), tr!("Port TCP", "TCP port"), "Version", tr!("Vérifié", "Verified")],
    );
    for i in 0..n {
        let Ok(b) = r.prendre(taille) else {
            arret(&mut f, "contact", i, n, &fin(r.p));
            break;
        };
        let ip = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
        let udp = u16::from_le_bytes([b[20], b[21]]);
        let tcp = u16::from_le_bytes([b[22], b[23]]);
        let verifie = if taille == 34 { Valeur::Booleen(b[33] != 0) } else { Valeur::Vide };
        let v = if version >= 1 || amorcage { Valeur::Nombre(i64::from(b[24])) } else { Valeur::Vide };
        t.push(vec![Valeur::Code(kad_id(&b[..16])), Valeur::Code(ip_entier(ip)), Valeur::Nombre(i64::from(udp)), Valeur::Nombre(i64::from(tcp)), v, verifie], Vec::new());
    }
    f.champ(tr!("Contacts", "Contacts"), Valeur::Nombre(t.lignes.len() as i64));
    f.tableau(t);
    f.notes.push(tr!("Les contacts du réseau Kademlia que le client connaissait à sa dernière fermeture : d'autres utilisateurs du réseau, pas des correspondants choisis. Leur présence montre que Kad a été utilisé.", "The Kademlia network contacts the client knew when it last closed: other users of the network, not chosen correspondents. Their presence shows that Kad was used.").into());
    Ok(f)
}

/// `preferencesKad.dat` : dernière adresse publique vue par le réseau, identifiant du client.
pub fn kad_prefs(d: &[u8]) -> Result<Fiche, String> {
    let mut r = R::new(d);
    let ip = r.u32()?;
    r.u16()?;
    let id = r.prendre(16)?;
    let mut f = Fiche::new(tr!("Kademlia (eMule, aMule) : préférences (preferencesKad.dat)", "Kademlia (eMule, aMule): preferences (preferencesKad.dat)"));
    if ip != 0 {
        f.champ(tr!("Dernière adresse IP publique connue", "Last known public IP address"), Valeur::Code(ip_entier(ip)));
    }
    f.champ(tr!("Identifiant du client Kad", "Kad client ID"), Valeur::Code(kad_id(id)));
    f.notes.push(tr!("L'identifiant Kad reste le même d'une session à l'autre ; l'adresse IP est la dernière que le réseau a renvoyée au client comme étant la sienne.", "The Kad ID stays the same from one session to another; the IP address is the last one the network returned to the client as its own.").into());
    Ok(f)
}

// --------------------------------------------------------- collection

/// Collection eMule binaire (`.emulecollection`) : nom, auteur, fichiers.
pub fn collection(d: &[u8]) -> Result<Fiche, String> {
    let mut r = R::new(d);
    let v = r.u32()?;
    if !(1..=2).contains(&v) {
        // Forme texte : une liste de liens eD2k.
        return super::liens::texte(d);
    }
    let nb = r.u32()?;
    let entete = tags(&mut r, nb)?;
    let mut f = Fiche::new(tr!("Collection eMule (.emulecollection)", "eMule collection (.emulecollection)"));
    f.champ(tr!("Nom de la collection", "Collection name"), Valeur::Texte(entete.iter().find(|t| t.id == 0x01).and_then(Tag::str).unwrap_or_default().into()));
    f.champ(tr!("Auteur", "Author"), Valeur::Texte(entete.iter().find(|t| t.id == 0x31).and_then(Tag::str).unwrap_or_default().into()));
    let signee = entete.iter().any(|t| t.id == 0x32);
    let n = r.u32()?;
    let mut t = Tableau::new(tr!("Fichiers", "Files"), &[tr!("Nom", "Name"), tr!("Taille", "Size"), tr!("Empreinte eD2k", "eD2k hash"), tr!("Lien eD2k", "eD2k link")]);
    for i in 0..n {
        let rec = (|| -> Result<(), String> {
            let nbf = r.u32()?;
            let liste = tags(&mut r, nbf)?;
            let b = lire_balises_fichier(&liste);
            let h = liste.iter().find_map(|x| if let (0x28, Val::Hash(h)) = (x.id, &x.val) { Some(*h) } else { None }).unwrap_or([0; 16]);
            let taille = b.taille.unwrap_or(0);
            t.push(vec![Valeur::Texte(b.nom.clone()), Valeur::Taille(taille), Valeur::Code(md4(&h)), Valeur::Code(lien_ed2k(&b.nom, taille, &h))], b.details);
            Ok(())
        })();
        if let Err(e) = rec {
            arret(&mut f, tr!("fichier", "file"), i, n, &e);
            break;
        }
    }
    f.champ(tr!("Fichiers", "Files"), Valeur::Nombre(t.lignes.len() as i64));
    if signee {
        f.champ(tr!("Signée par l'auteur (clé RSA)", "Signed by the author (RSA key)"), Valeur::Booleen(true));
        f.notes.push(tr!("La signature n'est pas vérifiée ici.", "The signature is not verified here.").into());
    }
    f.tableau(t);
    Ok(f)
}

// --------------------------------------------------------- .met sans nom connu

/// Un `.met` dont le nom ne dit pas le contenu : chaque format est essayé,
/// d'après son premier octet, et le premier qui se lit entièrement l'emporte.
pub fn deviner(d: &[u8], nom: &str) -> Result<Fiche, String> {
    type Lecteur = fn(&[u8], &str) -> Result<Fiche, String>;
    let essais: [Lecteur; 8] = [
        |d, _| known(d),
        |d, n| part_met(d, n),
        |d, _| server(d),
        |d, _| amis(d),
        |d, _| clients(d),
        |d, _| annules(d),
        |d, _| recherches(d),
        |d, _| aich(d),
    ];
    for essai in essais {
        if let Ok(f) = essai(d, nom) {
            if !f.notes.iter().any(|n| n.contains(tr!("Lecture arrêtée", "Reading stopped"))) {
                return Ok(f);
            }
        }
    }
    Err(tr!("aucun format .met d'eMule ne se lit entièrement dans ce fichier", "no eMule .met format reads entirely in this file").into())
}

// --------------------------------------------------------- reconnaissance

/// Vérifications pour la table des signatures : lisent l'en-tête (4 Kio au
/// plus) sans rien garder ; `len` est la taille du fichier entier. Une liste
/// vide n'est reconnue par aucune : rien ne la distingue d'une autre, le nom
/// du fichier en décide.
pub(crate) mod verif {
    use super::*;

    /// L'un des `.met`, quand la taille du fichier n'est pas connue.
    pub fn sans_taille(d: &[u8]) -> bool {
        let n = |at: usize| d.get(at..at + 4).map_or(0, |b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
        known(d) || part_met(d) || server(d) || amis(d) || recherches(d) && n(1) != 1
            || {
                let taille = 5 + n(1).saturating_mul(if d.first() == Some(&0x12) { 119 } else { 38 });
                clients(&d[..d.len().min(taille as usize)], taille)
            }
            // Téléchargements annulés : aucune balise, donc un octet nul tous les 17.
            || n(6) > 0 && annules(d, 10 + n(6) * 17) && d[10..].chunks_exact(17).take(n(6) as usize).all(|c| c[16] == 0 && c[..16] != [0; 16])
            || (1..=100_000).contains(&n(21)) && d.first() == Some(&0x02) && d[1..21] != [0; 20]
    }

    /// Premier enregistrement d'un known.met, et ses balises de nom et de taille.
    pub fn known(d: &[u8]) -> bool {
        if !matches!(d.first(), Some(0x0E | 0x0F)) {
            return false;
        }
        let mut r = R::new(d);
        r.p = 1;
        let Ok(n) = r.u32() else { return false };
        if n == 0 || n > 10_000_000 {
            return false;
        }
        (|| -> Result<bool, String> {
            r.u32()?;
            jeu_md4(&mut r)?;
            let nb = r.u32()?;
            if !(2..=1000).contains(&nb) {
                return Ok(false);
            }
            let premiere = tag(&mut r)?;
            Ok(premiere.id == 0x01 && premiere.str().is_some())
        })()
        .unwrap_or(false)
    }

    pub fn part_met(d: &[u8]) -> bool {
        if !matches!(d.first(), Some(0xE0 | 0xE2)) {
            return false;
        }
        let mut r = R::new(d);
        r.p = 1;
        (|| -> Result<bool, String> {
            r.u32()?;
            jeu_md4(&mut r)?;
            let nb = r.u32()?;
            if !(2..=10_000).contains(&nb) {
                return Ok(false);
            }
            let premiere = tag(&mut r)?;
            Ok(premiere.id == 0x01 && premiere.str().is_some())
        })()
        .unwrap_or(false)
    }

    pub fn server(d: &[u8]) -> bool {
        if !matches!(d.first(), Some(0x0E | 0xE0)) {
            return false;
        }
        let mut r = R::new(d);
        r.p = 1;
        let Ok(n) = r.u32() else { return false };
        if n == 0 || n > 1_000_000 {
            return false;
        }
        (|| -> Result<bool, String> {
            r.prendre(6)?;
            let nb = r.u32()?;
            if !(1..=200).contains(&nb) {
                return Ok(false);
            }
            let t = tags(&mut r, nb)?;
            // Le nom du serveur, et rien qui ne se rencontre dans un fichier connu.
            Ok(t.iter().any(|x| x.id == 0x01 && x.str().is_some()) && !t.iter().any(|x| x.id == 0x02))
        })()
        .unwrap_or(false)
    }

    pub fn clients(d: &[u8], len: u64) -> bool {
        let taille = match d.first() {
            Some(0x12) => 119u64,
            Some(0x11) => 38,
            _ => return false,
        };
        if d.len() < 5 {
            return false;
        }
        let n = u64::from(u32::from_le_bytes([d[1], d[2], d[3], d[4]]));
        if n == 0 || n > 50_000_000 {
            return false;
        }
        // La taille du fichier est exactement celle des enregistrements annoncés.
        if len != 5 + n * taille {
            return false;
        }
        // Dernier contact plausible pour les premiers enregistrements lus.
        d[5..].chunks_exact(taille as usize).take(8).all(|c| crate::p2p::date_plausible(i64::from(u32::from_le_bytes([c[24], c[25], c[26], c[27]]))))
    }

    pub fn amis(d: &[u8]) -> bool {
        if d.first() != Some(&0x0E) {
            return false;
        }
        let mut r = R::new(d);
        r.p = 1;
        let Ok(n) = r.u32() else { return false };
        if n == 0 || n > 100_000 {
            return false;
        }
        (|| -> Result<bool, String> {
            r.prendre(16 + 4 + 2 + 4 + 4)?;
            let nb = r.u32()?;
            if nb > 16 {
                return Ok(false);
            }
            let t = tags(&mut r, nb)?;
            Ok(t.iter().all(|x| matches!(x.id, 0x01 | 0x02)) && t.iter().any(|x| x.id == 0x01 && x.str().is_some()))
        })()
        .unwrap_or(false)
    }

    pub fn annules(d: &[u8], len: u64) -> bool {
        if d.len() < 10 || d[0] != 0x0F || d[1] != 0x01 {
            return false;
        }
        let n = u64::from(u32::from_le_bytes([d[6], d[7], d[8], d[9]]));
        // eMule n'y écrit aucune balise : 17 octets par téléchargement annulé.
        n > 0 && n <= 10_000_000 && len == 10 + n * 17
    }

    pub fn recherches(d: &[u8]) -> bool {
        if d.len() < 12 || d[0] != 0x0F || d[1] != 0x01 {
            return false;
        }
        let mut r = R::new(d);
        r.p = 2;
        (|| -> Result<bool, String> {
            let n = r.u16()?;
            if n == 0 {
                return Ok(r.reste() == 0);
            }
            r.u32()?;
            let ty = r.u8()?;
            let partages = r.u8()?;
            if ty > 4 || partages > 1 {
                return Ok(false);
            }
            for _ in 0..3 {
                r.chaine()?;
            }
            Ok(true)
        })()
        .unwrap_or(false)
    }

    pub fn aich(d: &[u8], len: u64) -> bool {
        if d.first() != Some(&0x02) || len < 25 {
            return false;
        }
        // Les enregistrements lus dans l'en-tête s'enchaînent sans dépasser le fichier.
        let mut p = 1u64;
        let mut vus = 0;
        while p + 24 <= d.len() as u64 && vus < 64 {
            let o = p as usize + 20;
            let n = u64::from(u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]));
            if n == 0 || n > 1 << 22 {
                return false;
            }
            p += 24 + n * 20;
            if p > len {
                return false;
            }
            vus += 1;
        }
        vus > 0
    }

    pub fn kad_noeuds(d: &[u8], len: u64) -> bool {
        if d.len() < 8 {
            return false;
        }
        let le = |o: usize| u64::from(u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]));
        let (n, debut, taille) = if le(0) == 0 {
            match le(4) {
                1 if d.len() >= 12 => (le(8), 12, 25),
                2 if d.len() >= 12 => (le(8), 12, 34),
                3 if d.len() >= 16 => (le(12), 16, if le(8) == 1 { 25 } else { 34 }),
                _ => return false,
            }
        } else {
            (le(0), 4, 25)
        };
        n > 0 && len == debut + n * taille
    }

    pub fn collection(d: &[u8]) -> bool {
        if d.len() < 12 || !(d.starts_with(&[1, 0, 0, 0]) || d.starts_with(&[2, 0, 0, 0])) {
            return false;
        }
        let mut r = R::new(d);
        r.p = 4;
        (|| -> Result<bool, String> {
            let nb = r.u32()?;
            if !(1..=3).contains(&nb) {
                return Ok(false);
            }
            let t = tag(&mut r)?;
            Ok(t.id == 0x01 && t.str().is_some())
        })()
        .unwrap_or(false)
    }
}

// --------------------------------------------------------- étendue (carving)

/// Octets qu'occupe un `.met` ou une collection au début de `d`, d'après sa
/// seule structure. Sinon : vrai si la lecture est allée jusqu'au bout de `d`
/// (il peut en manquer), faux si la structure ne tient pas. Ces formats
/// comptent leurs enregistrements : la fin du dernier est celle du fichier.
pub fn etendue(d: &[u8]) -> Result<usize, bool> {
    type Marche = fn(&mut R) -> Result<(), String>;
    let marches: &[Marche] = match d.first().copied().unwrap_or(0) {
        0x01 | 0x02 if d.get(1..4) == Some(&[0, 0, 0]) => &[|r| {
            r.p = 4;
            let nb = r.u32()?;
            tags(r, nb)?;
            for _ in 0..compte(r)? {
                let nb = r.u32()?;
                tags(r, nb)?;
            }
            Ok(())
        }],
        // known2 : ensembles à la suite, sans leur nombre ; jusqu'à la rupture.
        0x02 => &[|r| {
            let mut bon = 1;
            r.p = 1;
            while let (Ok(h), Ok(n)) = (r.prendre(20).map(|h| h.iter().any(|&b| b != 0)), r.u32()) {
                if !h || n == 0 || r.prendre(n as usize * 20).is_err() {
                    break;
                }
                bon = r.p;
            }
            r.p = bon;
            if bon == 1 { Err(String::new()) } else { Ok(()) }
        }],
        0x11 | 0x12 => &[|r| {
            let taille = if r.d[0] == 0x12 { 119 } else { 38 };
            let n = compte(r)? as usize;
            r.prendre(n.checked_mul(taille).ok_or_else(String::new)?).map(|_| ())
        }],
        _ => &[
            // Fichiers connus.
            |r| {
                for _ in 0..compte(r)? {
                    r.u32()?;
                    jeu_md4(r)?;
                    let nb = r.u32()?;
                    tags(r, nb)?;
                }
                Ok(())
            },
            // Téléchargement en cours.
            |r| {
                r.u32()?;
                jeu_md4(r)?;
                let nb = r.u32()?;
                if nb == 0 {
                    return Err(String::new());
                }
                tags(r, nb).map(|_| ())
            },
            // Serveurs.
            |r| {
                for _ in 0..compte(r)? {
                    r.prendre(6)?;
                    let nb = r.u32()?;
                    tags(r, nb)?;
                }
                Ok(())
            },
            // Amis.
            |r| {
                for _ in 0..compte(r)? {
                    r.prendre(16 + 6 + 8)?;
                    let nb = r.u32()?;
                    tags(r, nb)?;
                }
                Ok(())
            },
            // Recherches enregistrées.
            |r| {
                if r.u8()? != 1 {
                    return Err(String::new());
                }
                let n = r.u16()?;
                for _ in 0..n {
                    r.prendre(6)?;
                    for _ in 0..3 {
                        r.chaine()?;
                    }
                    for _ in 0..r.u32()? {
                        r.prendre(22)?;
                        let nb = r.u32()?;
                        tags(r, nb)?;
                    }
                }
                if n == 0 { Err(String::new()) } else { Ok(()) }
            },
            // Téléchargements annulés.
            |r| {
                if r.d[0] == 0x0F {
                    r.prendre(5)?;
                }
                for _ in 0..compte(r)? {
                    r.hash16()?;
                    let nb = r.u8()?;
                    tags(r, u32::from(nb))?;
                }
                Ok(())
            },
        ],
    };
    let mut loin = false;
    for m in marches {
        let mut r = R::new(d);
        r.p = 1;
        if m(&mut r).is_ok() {
            return Ok(r.p);
        }
        loin |= 2 * r.p > d.len();
    }
    Err(loin)
}

/// Nombre d'enregistrements ; un fichier vide ne se distingue de rien.
fn compte(r: &mut R) -> Result<u32, String> {
    match r.u32()? {
        0 => Err(String::new()),
        n => Ok(n),
    }
}

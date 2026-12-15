//! Listes de liens eD2k et magnet (collections eMule en texte, listes
//! copiées par l'utilisateur), et chaînes lisibles des formats propriétaires.

use super::{de_base32, hex, noms, Champ, Fiche, Tableau, Valeur};

/// Décodage des « %XX » d'une adresse ; « + » vaut une espace dans une requête.
fn decoder(t: &str, plus: bool) -> String {
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                Ok(x) => {
                    out.push(x);
                    i += 3;
                    continue;
                }
                Err(_) => out.push(b'%'),
            },
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    super::texte(&out)
}

/// Un lien eD2k : `ed2k://|file|nom|taille|empreinte|…|/`.
fn ed2k(l: &str) -> Option<(Vec<Valeur>, Vec<Champ>)> {
    let corps = l.get(7..)?;
    let parts: Vec<&str> = corps.split('|').collect();
    match parts.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("file") => {
            let nom = decoder(parts.get(2)?, false);
            let taille: u64 = parts.get(3)?.parse().ok()?;
            let h = parts.get(4)?.to_ascii_uppercase();
            if h.len() != 32 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let mut details = vec![Champ::new(tr!("Nom", "Name"), Valeur::Texte(nom.clone())), Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille)), Champ::new(tr!("Empreinte eD2k", "eD2k hash"), Valeur::Code(h.clone()))];
            for p in &parts[5..] {
                if let Some(a) = p.strip_prefix("h=") {
                    details.push(Champ::new(tr!("Empreinte AICH", "AICH hash"), Valeur::Code(a.to_string())));
                } else if let Some(s) = p.strip_prefix("sources,") {
                    details.push(Champ::new("Sources", Valeur::Code(s.to_string())));
                }
            }
            details.push(Champ::new(tr!("Lien", "Link"), Valeur::Code(l.to_string())));
            Some((vec![Valeur::Texte("eD2k".into()), Valeur::Texte(nom), Valeur::Taille(taille), Valeur::Code(h), Valeur::Code(l.to_string())], details))
        }
        Some("server") => {
            let adresse = format!("{}:{}", parts.get(2)?, parts.get(3)?);
            Some((vec![Valeur::Texte(tr!("eD2k (serveur)", "eD2k (server)").into()), Valeur::Vide, Valeur::Vide, Valeur::Code(adresse), Valeur::Code(l.to_string())], Vec::new()))
        }
        Some("serverlist") => Some((vec![Valeur::Texte(tr!("eD2k (liste de serveurs)", "eD2k (server list)").into()), Valeur::Vide, Valeur::Vide, Valeur::Code(parts.get(2)?.to_string()), Valeur::Code(l.to_string())], Vec::new())),
        _ => None,
    }
}

/// Un lien magnet : `magnet:?xt=urn:btih:…&dn=…&xl=…&tr=…`.
fn magnet(l: &str) -> Option<(Vec<Valeur>, Vec<Champ>)> {
    let q = l.get(8..)?;
    let mut nom = String::new();
    let mut taille = None;
    let mut empreintes = Vec::new();
    let mut details = Vec::new();
    for p in q.split('&') {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let v = decoder(v, true);
        match k.to_ascii_lowercase().as_str() {
            "dn" => nom = v,
            "xl" => taille = v.parse::<u64>().ok(),
            k if k == "xt" || k.starts_with("xt.") => {
                // Empreinte BitTorrent v1 : 40 caractères hexadécimaux, ou 32 en base 32.
                let e = match v.strip_prefix("urn:btih:") {
                    Some(h) if h.len() == 32 => de_base32(h).map(|b| hex(&b)).unwrap_or(h.to_string()),
                    Some(h) => h.to_ascii_lowercase(),
                    None => v.clone(),
                };
                empreintes.push(e.clone());
                details.push(Champ::new(tr!("Empreinte", "Hash"), Valeur::Code(e)));
            }
            "tr" => details.push(Champ::new("Tracker", Valeur::Code(v))),
            "ws" | "as" => details.push(Champ::new(tr!("Source web", "Web seed"), Valeur::Code(v))),
            "x.pe" => details.push(Champ::new(tr!("Pair", "Peer"), Valeur::Code(v))),
            _ => {}
        }
    }
    if empreintes.is_empty() {
        return None;
    }
    details.insert(0, Champ::new(tr!("Nom", "Name"), Valeur::Texte(nom.clone())));
    if let Some(t) = taille {
        details.insert(1, Champ::new(tr!("Taille", "Size"), Valeur::Taille(t)));
    }
    details.push(Champ::new(tr!("Lien", "Link"), Valeur::Code(l.to_string())));
    details.retain(|c| !c.valeur.est_vide());
    Some((vec![Valeur::Texte("magnet".into()), Valeur::Texte(nom), taille.map_or(Valeur::Vide, Valeur::Taille), Valeur::Code(empreintes.join(" ")), Valeur::Code(l.to_string())], details))
}

/// Liens d'une ligne de texte.
fn liens_de_ligne(ligne: &str) -> impl Iterator<Item = &str> {
    ligne.split(|c: char| c.is_whitespace() || c == '"' || c == '<' || c == '>').filter(|m| {
        let m = m.to_ascii_lowercase();
        m.starts_with("ed2k://") || m.starts_with("magnet:?")
    })
}

/// Texte fait de liens eD2k ou magnet (une collection eMule en texte, une liste).
pub fn texte(d: &[u8]) -> Result<Fiche, String> {
    let t = crate::texte::decoder(d);
    let mut f = Fiche::new(tr!("Liens eD2k ou magnet", "eD2k or magnet links"));
    let mut tab = Tableau::new(tr!("Liens", "Links"), &["Type", tr!("Nom", "Name"), tr!("Taille", "Size"), tr!("Empreinte", "Hash"), tr!("Lien", "Link")]);
    let mut autres = 0;
    for ligne in t.lines() {
        for l in liens_de_ligne(ligne) {
            let lu = if l.to_ascii_lowercase().starts_with("ed2k://") { ed2k(l) } else { magnet(l) };
            match lu {
                Some((c, d)) => tab.push(c, d),
                None => autres += 1,
            }
        }
    }
    if tab.lignes.is_empty() {
        return Err(tr!("aucun lien eD2k ou magnet lisible", "no readable eD2k or magnet link").into());
    }
    f.champ(tr!("Liens", "Links"), Valeur::Nombre(tab.lignes.len() as i64));
    if autres > 0 {
        f.notes.push(trf!("{autres} lien(s) mal formé(s) écarté(s).", "{autres} malformed link(s) set aside."));
    }
    f.tableau(tab);
    Ok(f)
}

/// Le texte est-il fait de liens eD2k ou magnet ? Lignes non vides hors
/// commentaires (« # ») : au moins une, et toutes des liens.
pub(crate) fn est_liste_de_liens(t: &str) -> bool {
    let mut vus = 0;
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(50) {
        let m = l.to_ascii_lowercase();
        if !(m.starts_with("ed2k://|") || m.starts_with("magnet:?")) {
            return false;
        }
        vus += 1;
    }
    vus > 0
}

/// Chaînes lisibles d'un fichier propriétaire : suites d'au moins 4
/// caractères imprimables, en 8 bits (UTF-8 compris) et en UTF-16LE.
pub fn chaines(d: &[u8], type_name: &str) -> Fiche {
    const MAX: usize = 20_000;
    let mut f = Fiche::new(crate::sig::by_name(type_name).map_or(type_name, |t| t.label()));
    let mut t = Tableau::new(tr!("Chaînes lisibles", "Readable strings"), &[tr!("Position", "Offset"), tr!("Codage", "Encoding"), tr!("Texte", "Text")]);
    let mut trouvees: Vec<(usize, &str, String)> = Vec::new();
    // 8 bits.
    let mut debut = None;
    for (i, &c) in d.iter().chain(std::iter::once(&0)).enumerate() {
        let imprimable = (0x20..0x7F).contains(&c) || c >= 0x80 || c == b'\t';
        match (imprimable, debut) {
            (true, None) => debut = Some(i),
            (false, Some(a)) => {
                let s = String::from_utf8_lossy(&d[a..i]);
                let lisibles = s.chars().filter(|c| c.is_alphanumeric() || c.is_ascii_punctuation() || *c == ' ').count();
                if lisibles >= 4 && lisibles * 10 >= s.chars().count() * 8 {
                    trouvees.push((a, "8 bits", s.into_owned()));
                }
                debut = None;
            }
            _ => {}
        }
    }
    // UTF-16LE.
    for parite in 0..2 {
        let mut courant = String::new();
        let mut a = parite;
        let mut i = parite;
        loop {
            // Après le dernier caractère entier, une fin qui clôt la chaîne en cours.
            let u = (i + 1 < d.len()).then(|| u16::from_le_bytes([d[i], d[i + 1]]));
            let c = u.and_then(|u| char::from_u32(u32::from(u))).filter(|c| !c.is_control() && *c >= ' ');
            match c {
                Some(c) if c.is_alphanumeric() || c.is_ascii_punctuation() || c == ' ' => {
                    if courant.is_empty() {
                        a = i;
                    }
                    courant.push(c);
                }
                _ => {
                    // Une suite d'octets ASCII lue en UTF-16 donne des caractères d'Asie : écartée.
                    if courant.chars().count() >= 4 && courant.chars().filter(char::is_ascii).count() * 2 >= courant.chars().count() {
                        trouvees.push((a, "UTF-16", std::mem::take(&mut courant)));
                    }
                    courant.clear();
                }
            }
            if u.is_none() {
                break;
            }
            i += 2;
        }
    }
    trouvees.sort_by_key(|x| x.0);
    let total = trouvees.len();
    for (p, codage, s) in trouvees.into_iter().take(MAX) {
        t.push(vec![Valeur::Nombre(p as i64), Valeur::Texte(codage.into()), Valeur::Texte(s)], Vec::new());
    }
    t.omises += total.saturating_sub(MAX);
    f.champ(tr!("Chaînes lisibles", "Readable strings"), Valeur::Nombre(total as i64));
    let note = match type_name {
        noms::KAD_INDEX => tr!(
            "Index du réseau Kademlia : les mots-clés, sources et commentaires que d'autres clients ont publiés sur ce nœud, qui les garde pour le réseau. Ils ne disent pas ce que l'utilisateur de ce poste a partagé ou cherché.",
            "Kademlia network index: the keywords, sources and comments that other clients published on this node, which keeps them for the network. They do not say what the user of this computer shared or searched."
        ),
        noms::SHAREAZA_SD | noms::SHAREAZA_BIBLIO => tr!(
            "Format interne de Shareaza (objets MFC sérialisés), non décodé : ses chaînes lisibles donnent d'ordinaire les noms de fichiers, leurs empreintes (SHA-1, TTH, eD2k) et des adresses de sources.",
            "Shareaza internal format (serialized MFC objects), not decoded: its readable strings usually give the file names, their hashes (SHA-1, TTH, eD2k) and source addresses."
        ),
        noms::ARES => tr!(
            "Fichiers d'Ares Galaxy, chiffrés par le logiciel : leurs chaînes lisibles disent peu de chose sans déchiffrement, que cette vue ne fait pas.",
            "Ares Galaxy files, encrypted by the software: their readable strings say little without decryption, which this view does not do."
        ),
        noms::LIMEWIRE => tr!(
            "Objets Java sérialisés de LimeWire ou de FrostWire, jamais interprétés ici : leurs chaînes lisibles donnent les noms et chemins des téléchargements, et leurs empreintes (urn:sha1).",
            "Serialized Java objects of LimeWire or FrostWire, never interpreted here: their readable strings give the names and paths of downloads, and their hashes (urn:sha1)."
        ),
        noms::DELUGE_ETAT => tr!(
            "État de Deluge, sérialisé par Python (pickle), jamais interprété ici : ses chaînes lisibles donnent les noms, dossiers et trackers des torrents. Les reprises sont dans torrents.fastresume, à côté.",
            "Deluge state, serialized by Python (pickle), never interpreted here: its readable strings give the names, folders and trackers of the torrents. The resume data is in torrents.fastresume, alongside."
        ),
        _ => tr!("Format non décodé : ses chaînes lisibles seulement.", "Format not decoded: its readable strings only."),
    };
    f.notes.push(note.into());
    f.tableau(t);
    f
}

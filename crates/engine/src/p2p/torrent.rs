//! BitTorrent : métadonnées (`.torrent`, BEP 3, 12, 19, 27, 47, 52) et
//! fichiers de reprise des clients (libtorrent — qBittorrent, Deluge —,
//! uTorrent et BitTorrent, Transmission), tous en bencode.

use sha1::{Digest, Sha1};
use sha2::Sha256;

use super::bencode::{self, B, V};
use super::{date, date_plausible, hex, noms, pairs_compacts, Champ, Fiche, Tableau, Valeur};

fn racine(d: &[u8]) -> Result<B, String> {
    let (b, _) = bencode::lire(d)?;
    Ok(b)
}

fn racine_dict(d: &[u8]) -> Result<B, String> {
    let b = racine(d)?;
    if b.dict().is_none() {
        return Err(tr!("le contenu n'est pas un dictionnaire bencodé", "the content is not a bencoded dictionary").into());
    }
    Ok(b)
}

/// Chaîne lisible (UTF-8 sans caractère de contrôle), sinon `None`.
fn lisible(b: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(b).ok()?;
    (!t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))).then(|| t.to_string())
}

/// Une clé qui désigne une date (« added_on », « completed_time », « done-date »…).
fn cle_de_date(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["date", "_on", "time", "timestamp", "last_", "last-", "seen"].iter().any(|m| k.contains(m)) && !k.contains("seconds") && !["seedtime", "active_time", "seeding_time", "finished_time", "runtime", "time-checked"].contains(&k.as_str())
}

/// Une clé qui désigne une durée en secondes.
fn cle_de_duree(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k.contains("seconds") || ["seedtime", "active_time", "seeding_time", "finished_time", "runtime"].contains(&k.as_str())
}

/// Une clé qui désigne un volume de données.
fn cle_de_taille(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["downloaded", "uploaded", "length", "size", "corrupt", "wasted"].iter().any(|m| k.contains(m)) && !k.contains("limit") && !k.contains("rate")
}

/// Valeur d'une clé, d'après sa nature probable : date, durée, taille,
/// texte, empreinte (20 ou 32 octets), octets bruts.
pub fn valeur(k: &str, v: &B) -> Valeur {
    match &v.v {
        V::Int(i) if cle_de_date(k) && date_plausible(*i) => Valeur::Date(*i),
        V::Int(i) if cle_de_duree(k) && *i >= 0 => Valeur::Duree(*i as u64),
        V::Int(i) if cle_de_taille(k) && *i >= 0 => Valeur::Taille(*i as u64),
        V::Int(i) => Valeur::Nombre(*i),
        V::Bytes(b) => match lisible(b) {
            Some(t) => Valeur::Texte(t),
            None => octets(b),
        },
        V::List(l) if l.iter().all(|x| x.bytes().is_some_and(|b| lisible(b).is_some())) && l.len() <= 50 => {
            Valeur::Texte(l.iter().filter_map(|x| x.bytes().and_then(lisible)).collect::<Vec<_>>().join(", "))
        }
        V::List(l) => Valeur::Texte(trf!("liste de {} élément(s)", "list of {} item(s)", l.len())),
        V::Dict(m) => Valeur::Texte(trf!("dictionnaire de {} clé(s)", "dictionary of {} key(s)", m.len())),
    }
}

/// Octets bruts : en hexadécimal s'ils sont courts (empreintes), sinon leur nombre.
pub(super) fn octets(b: &[u8]) -> Valeur {
    if b.len() <= 64 {
        Valeur::Code(hex(b))
    } else {
        Valeur::Code(trf!("{} octets : {}…", "{} bytes: {}…", b.len(), hex(&b[..24])))
    }
}

/// Champs scalaires d'un dictionnaire, hors des clés déjà montrées.
fn autres_champs(d: &B, deja: &[&str]) -> Vec<Champ> {
    d.dict()
        .unwrap_or_default()
        .iter()
        .filter_map(|(k, v)| {
            let k = String::from_utf8_lossy(k).into_owned();
            (!deja.contains(&k.as_str())).then(|| Champ::new(k.clone(), valeur(&k, v)))
        })
        .filter(|c| !c.valeur.est_vide())
        .collect()
}

/// Chaînes d'une liste (ou une chaîne seule).
fn chaines(v: Option<&B>) -> Vec<String> {
    match v {
        Some(b) => match &b.v {
            V::Bytes(x) => vec![String::from_utf8_lossy(x).into_owned()],
            V::List(l) => l.iter().filter_map(B::str).collect(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    }
}

/// Trackers, par niveau (BEP 12) : `announce-list`, sinon `announce` seul.
fn trackers(racine: &B, cle_liste: &str, cle_seule: &str) -> Tableau {
    let mut t = Tableau::new("Trackers", &[tr!("Niveau", "Tier"), tr!("Adresse", "Address")]);
    let mut vus = std::collections::HashSet::new();
    if let Some(niveaux) = racine.get(cle_liste).and_then(B::list) {
        for (i, niveau) in niveaux.iter().enumerate() {
            let urls = match niveau.list() {
                Some(l) => l.iter().filter_map(B::str).collect(),
                None => niveau.str().into_iter().collect::<Vec<_>>(),
            };
            for u in urls {
                if vus.insert(u.clone()) {
                    t.push(vec![Valeur::Nombre(i as i64 + 1), Valeur::Code(u)], Vec::new());
                }
            }
        }
    }
    if let Some(u) = racine.get_str(cle_seule) {
        if !u.is_empty() && vus.insert(u.clone()) {
            t.push(vec![Valeur::Vide, Valeur::Code(u)], Vec::new());
        }
    }
    t
}

/// Encodage d'un composant d'adresse (liens magnet).
fn url(t: &str) -> String {
    t.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Fichiers d'un dictionnaire « info » : (chemin, taille, détails) ; nombre de fichiers de remplissage écartés.
fn fichiers_info(info: &B) -> (Vec<(String, u64, Vec<Champ>)>, usize) {
    let nom = info.get_str("name.utf-8").or_else(|| info.get_str("name")).unwrap_or_default();
    let mut out = Vec::new();
    let mut remplissage = 0;
    if let Some(liste) = info.get("files").and_then(B::list) {
        let mut decalage = 0u64;
        for f in liste {
            let taille = f.get_int("length").unwrap_or(0).max(0) as u64;
            let parties = {
                let p = chaines(f.get("path.utf-8"));
                if p.is_empty() {
                    chaines(f.get("path"))
                } else {
                    p
                }
            };
            let attr = f.get_str("attr").unwrap_or_default();
            let chemin = std::iter::once(nom.clone()).chain(parties.iter().cloned()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join("/");
            // BEP 47 : fichiers de remplissage, qui alignent les suivants sur les pièces.
            if attr.contains('p') || parties.last().is_some_and(|p| p.starts_with("_____padding_file")) || parties.first().is_some_and(|p| p == ".pad") {
                remplissage += 1;
                decalage = decalage.saturating_add(taille);
                continue;
            }
            let mut details = vec![Champ::new(tr!("Chemin", "Path"), Valeur::Texte(chemin.clone())), Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille)), Champ::new(tr!("Position dans le torrent", "Position in the torrent"), Valeur::Taille(decalage))];
            if !attr.is_empty() {
                details.push(Champ::new(tr!("Attributs (BEP 47)", "Attributes (BEP 47)"), Valeur::Code(attr)));
            }
            if let Some(m) = f.get_str("md5sum") {
                details.push(Champ::new("MD5", Valeur::Code(m)));
            }
            if let Some(s) = f.get_bytes("sha1") {
                details.push(Champ::new("SHA-1", Valeur::Code(hex(s))));
            }
            decalage = decalage.saturating_add(taille);
            out.push((chemin, taille, details));
        }
    } else if let Some(arbre) = info.get("file tree") {
        // BitTorrent v2 (BEP 52) : arbre de dictionnaires, la feuille sous la clé vide.
        fn parcourir(b: &B, chemin: &mut Vec<String>, out: &mut Vec<(String, u64, Vec<Champ>)>, profondeur: usize) {
            let Some(m) = b.dict() else { return };
            if profondeur > 32 {
                return;
            }
            for (k, v) in m {
                if k.is_empty() {
                    let taille = v.get_int("length").unwrap_or(0).max(0) as u64;
                    let c = chemin.join("/");
                    let mut details = vec![Champ::new(tr!("Chemin", "Path"), Valeur::Texte(c.clone())), Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille))];
                    if let Some(r) = v.get_bytes("pieces root") {
                        details.push(Champ::new(tr!("Racine des pièces (SHA-256)", "Pieces root (SHA-256)"), Valeur::Code(hex(r))));
                    }
                    out.push((c, taille, details));
                } else {
                    chemin.push(String::from_utf8_lossy(k).into_owned());
                    parcourir(v, chemin, out, profondeur + 1);
                    chemin.pop();
                }
            }
        }
        let mut chemin = vec![nom.clone()];
        parcourir(arbre, &mut chemin, &mut out, 0);
    } else if let Some(taille) = info.get_int("length") {
        out.push((nom.clone(), taille.max(0) as u64, vec![Champ::new(tr!("Chemin", "Path"), Valeur::Texte(nom.clone())), Champ::new(tr!("Taille", "Size"), Valeur::Taille(taille.max(0) as u64))]));
    }
    (out, remplissage)
}

fn tableau_fichiers(fichiers: Vec<(String, u64, Vec<Champ>)>) -> Tableau {
    let mut t = Tableau::new(tr!("Fichiers", "Files"), &[tr!("Chemin", "Path"), tr!("Taille", "Size")]);
    for (c, n, details) in fichiers {
        t.push(vec![Valeur::Texte(c), Valeur::Taille(n)], details);
    }
    t
}

/// Sources web (BEP 19 : `url-list`, BEP 17 : `httpseeds`).
fn sources_web(racine: &B) -> Tableau {
    let mut t = Tableau::new(tr!("Sources web", "Web seeds"), &[tr!("Adresse", "Address")]);
    for u in chaines(racine.get("url-list")).into_iter().chain(chaines(racine.get("httpseeds"))) {
        if !u.is_empty() {
            t.push(vec![Valeur::Code(u)], Vec::new());
        }
    }
    t
}

/// Métadonnées d'un torrent (`.torrent`).
pub fn metainfo(d: &[u8]) -> Result<Fiche, String> {
    let r = racine_dict(d)?;
    let mut f = Fiche::new(tr!("Torrent (métadonnées BitTorrent)", "Torrent (BitTorrent metadata)"));
    let info = r.get("info").filter(|i| i.dict().is_some());
    let nom = info.and_then(|i| i.get_str("name.utf-8").or_else(|| i.get_str("name"))).unwrap_or_default();
    f.champ(tr!("Nom", "Name"), Valeur::Texte(nom.clone()));
    let mut btih = None;
    let mut btmh = None;
    if let Some(info) = info {
        let brut = &d[info.span.clone()];
        let v2 = info.get_int("meta version") == Some(2);
        if !v2 || info.get("pieces").is_some() {
            let h = hex(&Sha1::digest(brut));
            f.champ(tr!("Empreinte d'info (v1, SHA-1)", "Info hash (v1, SHA-1)"), Valeur::Code(h.clone()));
            btih = Some(h);
        }
        if v2 {
            let h = hex(&Sha256::digest(brut));
            f.champ(tr!("Empreinte d'info (v2, SHA-256)", "Info hash (v2, SHA-256)"), Valeur::Code(h.clone()));
            btmh = Some(h);
        }
    } else {
        f.notes.push(tr!("Pas de dictionnaire « info » : ni nom de fichier, ni empreinte d'info. Fichier incomplet, ou autre fichier bencodé.", "No “info” dictionary: no file name, no info hash. Incomplete file, or another bencoded file.").into());
    }
    let trk = trackers(&r, "announce-list", "announce");
    if btih.is_some() || btmh.is_some() {
        let mut lien = String::from("magnet:?");
        let mut parts = Vec::new();
        if let Some(h) = &btih {
            parts.push(format!("xt=urn:btih:{h}"));
        }
        if let Some(h) = &btmh {
            parts.push(format!("xt=urn:btmh:1220{h}"));
        }
        if !nom.is_empty() {
            parts.push(format!("dn={}", url(&nom)));
        }
        for l in trk.lignes.iter().take(5) {
            if let Valeur::Code(u) = &l.cellules[1] {
                parts.push(format!("tr={}", url(u)));
            }
        }
        lien.push_str(&parts.join("&"));
        f.champ(tr!("Lien magnet (recomposé)", "Magnet link (rebuilt)"), Valeur::Code(lien));
    }
    let mut remplissage = 0;
    if let Some(info) = info {
        let (fichiers, pad) = fichiers_info(info);
        remplissage = pad;
        let total = fichiers.iter().fold(0u64, |s, x| s.saturating_add(x.1));
        f.champ(tr!("Taille totale", "Total size"), Valeur::Taille(total));
        f.champ(tr!("Fichiers", "Files"), Valeur::Nombre(fichiers.len() as i64));
        if let Some(n) = info.get_int("piece length") {
            f.champ(tr!("Taille des pièces", "Piece size"), Valeur::Taille(n.max(0) as u64));
        }
        if let Some(p) = info.get_bytes("pieces") {
            f.champ(tr!("Pièces", "Pieces"), Valeur::Nombre((p.len() / 20) as i64));
        }
        if let Some(p) = info.get_int("private") {
            f.champ(tr!("Privé (sans DHT ni échange de pairs)", "Private (no DHT nor peer exchange)"), Valeur::Booleen(p == 1));
        }
        f.champ("Source", Valeur::Texte(info.get_str("source").unwrap_or_default()));
        f.tableau(tableau_fichiers(fichiers));
    }
    f.champ(tr!("Créé le", "Created on"), date(r.get_int("creation date").unwrap_or(0)));
    f.champ(tr!("Créé par", "Created by"), Valeur::Texte(r.get_str("created by.utf-8").or_else(|| r.get_str("created by")).unwrap_or_default()));
    f.champ(tr!("Commentaire", "Comment"), Valeur::Texte(r.get_str("comment.utf-8").or_else(|| r.get_str("comment")).unwrap_or_default()));
    f.champ(tr!("Éditeur", "Publisher"), Valeur::Texte(r.get_str("publisher.utf-8").or_else(|| r.get_str("publisher")).unwrap_or_default()));
    f.champ(tr!("Site de l'éditeur", "Publisher's site"), Valeur::Code(r.get_str("publisher-url").unwrap_or_default()));
    f.champ(tr!("Encodage déclaré", "Declared encoding"), Valeur::Texte(r.get_str("encoding").unwrap_or_default()));
    f.tableau(trk);
    f.tableau(sources_web(&r));
    let mut noeuds = Tableau::new(tr!("Nœuds DHT", "DHT nodes"), &[tr!("Adresse", "Address")]);
    for n in r.get("nodes").and_then(B::list).unwrap_or_default() {
        if let (Some(h), Some(p)) = (n.list().and_then(|l| l.first()).and_then(B::str), n.list().and_then(|l| l.get(1)).and_then(B::int)) {
            noeuds.push(vec![Valeur::Code(format!("{h}:{p}"))], Vec::new());
        }
    }
    f.tableau(noeuds);
    f.notes.push(
        tr!("L'empreinte d'info est calculée ici sur le dictionnaire « info » tel qu'enregistré : c'est l'identifiant du torrent sur le réseau (« btih » des liens magnet), le même pour tous ceux qui le partagent. Le lien magnet est recomposé à partir du fichier ; il n'est pas écrit dedans.", "The info hash is computed here over the “info” dictionary as recorded: it is the torrent's identifier on the network (“btih” of magnet links), the same for everyone sharing it. The magnet link is rebuilt from the file; it is not written in it.").into(),
    );
    if remplissage > 0 {
        f.notes.push(trf!("{remplissage} fichier(s) de remplissage (BEP 47), qui ne contiennent que des zéros, ne sont pas listés.", "{remplissage} padding file(s) (BEP 47), which only contain zeros, are not listed."));
    }
    f.arbre = Some(r);
    Ok(f)
}

/// Pièces reçues d'après un champ « pieces » de reprise : un octet par pièce, bit 0 = reçue.
fn pieces_recues(b: &[u8]) -> (usize, usize) {
    (b.iter().filter(|&&x| x & 1 == 1).count(), b.len())
}

/// Champs d'une reprise de libtorrent (qBittorrent, Deluge, et tout client fondé sur libtorrent).
fn champs_libtorrent(r: &B) -> (Vec<Champ>, Option<String>) {
    let mut c = Vec::new();
    let mut push = |nom: &str, v: Valeur| {
        if !v.est_vide() {
            c.push(Champ::new(nom, v));
        }
    };
    let nom = r
        .get_str("qBt-name")
        .filter(|n| !n.is_empty())
        .or_else(|| r.get_str("name"))
        .or_else(|| r.get("info").and_then(|i| i.get_str("name.utf-8").or_else(|| i.get_str("name"))))
        .unwrap_or_default();
    push(tr!("Nom", "Name"), Valeur::Texte(nom));
    let empreinte = r.get_bytes("info-hash").filter(|h| h.len() == 20 && h.iter().any(|&b| b != 0)).map(hex);
    push(tr!("Empreinte d'info (v1)", "Info hash (v1)"), Valeur::Code(empreinte.clone().unwrap_or_default()));
    push(tr!("Empreinte d'info (v2)", "Info hash (v2)"), Valeur::Code(r.get_bytes("info-hash2").filter(|h| h.len() == 32 && h.iter().any(|&b| b != 0)).map(hex).unwrap_or_default()));
    push(tr!("Dossier d'enregistrement", "Save folder"), Valeur::Texte(r.get_str("save_path").or_else(|| r.get_str("qBt-savePath")).unwrap_or_default()));
    push(tr!("Dossier des fichiers incomplets", "Incomplete files folder"), Valeur::Texte(r.get_str("qBt-downloadPath").unwrap_or_default()));
    push(tr!("Catégorie", "Category"), Valeur::Texte(r.get_str("qBt-category").unwrap_or_default()));
    push(tr!("Étiquettes", "Tags"), Valeur::Texte(chaines(r.get("qBt-tags")).join(", ")));
    push(tr!("Ajouté le", "Added on"), date(r.get_int("added_time").unwrap_or(0)));
    push(tr!("Terminé le", "Completed on"), date(r.get_int("completed_time").unwrap_or(0)));
    push(tr!("Dernier téléchargement", "Last download"), date(r.get_int("last_download").unwrap_or(0)));
    push(tr!("Dernier envoi", "Last upload"), date(r.get_int("last_upload").unwrap_or(0)));
    push(tr!("Vu complet pour la dernière fois", "Last seen complete"), date(r.get_int("last_seen_complete").unwrap_or(0)));
    if let Some(n) = r.get_int("total_downloaded") {
        push(tr!("Téléchargé", "Downloaded"), Valeur::Taille(n.max(0) as u64));
    }
    if let Some(n) = r.get_int("total_uploaded") {
        push(tr!("Envoyé", "Uploaded"), Valeur::Taille(n.max(0) as u64));
    }
    if let Some(n) = r.get_int("active_time") {
        push(tr!("Temps actif", "Active time"), Valeur::Duree(n.max(0) as u64));
    }
    if let Some(n) = r.get_int("seeding_time") {
        push(tr!("Temps de partage (seed)", "Seeding time"), Valeur::Duree(n.max(0) as u64));
    }
    if let Some(p) = r.get_bytes("pieces").filter(|p| !p.is_empty()) {
        let (recues, total) = pieces_recues(p);
        push(tr!("Pièces reçues", "Pieces received"), Valeur::Texte(format!("{recues} / {total}")));
        push(tr!("Avancement", "Progress"), Valeur::Part(recues as f64 / total as f64));
    }
    if let Some(p) = r.get_int("paused") {
        push(tr!("En pause", "Paused"), Valeur::Booleen(p == 1));
    }
    push(tr!("Version de libtorrent", "libtorrent version"), Valeur::Texte(r.get_str("libtorrent-version").unwrap_or_default()));
    (c, empreinte)
}

/// Pairs d'une reprise de libtorrent : compacts (IPv4, IPv6), connus puis bannis.
fn tableau_pairs(r: &B) -> Tableau {
    let mut t = Tableau::new(tr!("Pairs", "Peers"), &[tr!("Adresse", "Address"), tr!("Liste", "List")]);
    for (cle, v6, quoi) in [("peers", false, tr!("connus", "known")), ("peers6", true, tr!("connus", "known")), ("banned_peers", false, tr!("bannis", "banned")), ("banned_peers6", true, tr!("bannis", "banned"))] {
        if let Some(b) = r.get_bytes(cle) {
            for p in pairs_compacts(b, v6) {
                t.push(vec![Valeur::Code(p), Valeur::Texte(quoi.into())], Vec::new());
            }
        }
    }
    t
}

/// Reprise de libtorrent (`.fastresume` de qBittorrent, de Deluge…).
pub fn fastresume(d: &[u8]) -> Result<Fiche, String> {
    let r = racine_dict(d)?;
    let mut f = Fiche::new(tr!("Reprise de téléchargement libtorrent (qBittorrent, Deluge…)", "libtorrent resume data (qBittorrent, Deluge…)"));
    let (champs, _) = champs_libtorrent(&r);
    f.resume = champs;
    if let Some(info) = r.get("info").filter(|i| i.dict().is_some()) {
        let (fichiers, _) = fichiers_info(info);
        f.tableau(tableau_fichiers(fichiers));
    }
    let renommes = chaines(r.get("mapped_files"));
    if !renommes.is_empty() {
        let mut t = Tableau::new(tr!("Fichiers renommés", "Renamed files"), &[tr!("Rang", "Index"), tr!("Chemin", "Path")]);
        for (i, c) in renommes.into_iter().enumerate().filter(|(_, c)| !c.is_empty()) {
            t.push(vec![Valeur::Nombre(i as i64), Valeur::Texte(c)], Vec::new());
        }
        f.tableau(t);
    }
    f.tableau(trackers(&r, "trackers", ""));
    f.tableau(sources_web(&r));
    f.tableau(tableau_pairs(&r));
    f.notes.push(tr!("Fichier de reprise de libtorrent : l'état du téléchargement tel que le client l'a laissé (dossier, dates, volumes échangés, pièces reçues, pairs connus). Les champs « qBt- » sont ceux de qBittorrent ; le .torrent de même nom, à côté, en donne les fichiers.", "libtorrent resume file: the state of the download as the client left it (folder, dates, data exchanged, pieces received, known peers). The “qBt-” fields are qBittorrent's; the .torrent of the same name, alongside, gives its files.").into());
    f.arbre = Some(r);
    Ok(f)
}

/// Reprises de Deluge : un dictionnaire, empreinte d'info → reprise libtorrent bencodée.
pub fn deluge(d: &[u8]) -> Result<Fiche, String> {
    let r = racine_dict(d)?;
    let mut f = Fiche::new(tr!("Reprises de Deluge (libtorrent)", "Deluge resume data (libtorrent)"));
    let mut t = Tableau::new("Torrents", &[tr!("Nom", "Name"), tr!("Empreinte d'info", "Info hash"), tr!("Dossier", "Folder"), tr!("Ajouté le", "Added on"), tr!("Terminé le", "Completed on"), tr!("Téléchargé", "Downloaded"), tr!("Envoyé", "Uploaded")]);
    let mut illisibles = 0;
    for (k, v) in r.dict().unwrap_or_default() {
        let Some(b) = v.bytes() else { continue };
        let Ok((reprise, _)) = bencode::lire(b) else {
            illisibles += 1;
            continue;
        };
        let (mut champs, empreinte) = champs_libtorrent(&reprise);
        let cle = String::from_utf8_lossy(k).into_owned();
        let get = |nom: &str, c: &[Champ]| c.iter().find(|x| x.nom == nom).map(|x| x.valeur.clone()).unwrap_or(Valeur::Vide);
        let cellules = vec![
            get(tr!("Nom", "Name"), &champs),
            Valeur::Code(empreinte.unwrap_or(cle.clone())),
            get(tr!("Dossier d'enregistrement", "Save folder"), &champs),
            get(tr!("Ajouté le", "Added on"), &champs),
            get(tr!("Terminé le", "Completed on"), &champs),
            get(tr!("Téléchargé", "Downloaded"), &champs),
            get(tr!("Envoyé", "Uploaded"), &champs),
        ];
        for p in tableau_pairs(&reprise).lignes {
            champs.push(Champ::new(tr!("Pair", "Peer"), p.cellules[0].clone()));
        }
        for l in trackers(&reprise, "trackers", "").lignes {
            champs.push(Champ::new("Tracker", l.cellules[1].clone()));
        }
        t.push(cellules, champs);
    }
    f.champ("Torrents", Valeur::Nombre(t.lignes.len() as i64));
    if illisibles > 0 {
        f.notes.push(trf!("{illisibles} reprise(s) illisible(s).", "{illisibles} unreadable resume record(s)."));
    }
    f.tableau(t);
    f.notes.push(tr!("Deluge range ici la reprise libtorrent de chaque torrent, sous son empreinte d'info. Les noms et dossiers affichés dans Deluge sont dans torrents.state, à côté.", "Deluge stores here each torrent's libtorrent resume data, under its info hash. The names and folders shown in Deluge are in torrents.state, alongside.").into());
    f.arbre = Some(r);
    Ok(f)
}

/// Reprises de uTorrent et de BitTorrent (`resume.dat`) : une entrée par
/// torrent, sous le nom de son fichier `.torrent`.
pub fn utorrent(d: &[u8]) -> Result<Fiche, String> {
    let r = racine_dict(d)?;
    let mut f = Fiche::new(tr!("Reprises de uTorrent / BitTorrent", "uTorrent / BitTorrent resume data"));
    let mut t = Tableau::new(
        "Torrents",
        &[tr!("Nom", "Name"), tr!("Fichier .torrent", ".torrent file"), tr!("Dossier", "Folder"), tr!("Ajouté le", "Added on"), tr!("Terminé le", "Completed on"), tr!("Téléchargé", "Downloaded"), tr!("Envoyé", "Uploaded"), tr!("Empreinte d'info", "Info hash")],
    );
    const CONNUS: [&str; 11] = ["caption", "path", "added_on", "completed_on", "downloaded", "uploaded", "info", "label", "labels", "trackers", "seedtime"];
    for (k, v) in r.dict().unwrap_or_default() {
        let cle = String::from_utf8_lossy(k).into_owned();
        if cle.starts_with('.') || v.dict().is_none() {
            continue;
        }
        let empreinte = v.get_bytes("info").filter(|h| h.len() == 20).map(hex).unwrap_or_default();
        let nom = v.get_str("caption").unwrap_or_default();
        let dossier = v.get_str("path").unwrap_or_default();
        let taille = |c: &str| v.get_int(c).map_or(Valeur::Vide, |n| Valeur::Taille(n.max(0) as u64));
        let cellules = vec![
            Valeur::Texte(nom.clone()),
            Valeur::Texte(cle.clone()),
            Valeur::Texte(dossier.clone()),
            date(v.get_int("added_on").unwrap_or(0)),
            date(v.get_int("completed_on").unwrap_or(0)),
            taille("downloaded"),
            taille("uploaded"),
            Valeur::Code(empreinte.clone()),
        ];
        let mut details = vec![
            Champ::new(tr!("Nom", "Name"), Valeur::Texte(nom)),
            Champ::new(tr!("Fichier .torrent", ".torrent file"), Valeur::Texte(cle)),
            Champ::new(tr!("Dossier", "Folder"), Valeur::Texte(dossier)),
            Champ::new(tr!("Empreinte d'info", "Info hash"), Valeur::Code(empreinte)),
            Champ::new(tr!("Ajouté le", "Added on"), date(v.get_int("added_on").unwrap_or(0))),
            Champ::new(tr!("Terminé le", "Completed on"), date(v.get_int("completed_on").unwrap_or(0))),
            Champ::new(tr!("Téléchargé", "Downloaded"), taille("downloaded")),
            Champ::new(tr!("Envoyé", "Uploaded"), taille("uploaded")),
            Champ::new(tr!("Temps de partage (seed)", "Seeding time"), v.get_int("seedtime").map_or(Valeur::Vide, |n| Valeur::Duree(n.max(0) as u64))),
            Champ::new(tr!("Étiquette", "Label"), Valeur::Texte(v.get_str("label").unwrap_or_default())),
            Champ::new(tr!("Étiquettes", "Labels"), Valeur::Texte(chaines(v.get("labels")).join(", "))),
        ];
        for tr in chaines(v.get("trackers")) {
            details.push(Champ::new("Tracker", Valeur::Code(tr)));
        }
        details.extend(autres_champs(v, &CONNUS));
        details.retain(|c| !c.valeur.est_vide());
        t.push(cellules, details);
    }
    f.champ("Torrents", Valeur::Nombre(t.lignes.len() as i64));
    f.champ(tr!("Contrôle .fileguard", ".fileguard check"), Valeur::Code(r.get_bytes(".fileguard").map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default()));
    f.tableau(t);
    f.notes.push(tr!("uTorrent et BitTorrent gardent ici chaque torrent ajouté, sous le nom de son fichier .torrent, tant qu'il n'est pas retiré de la liste : dossier d'enregistrement, dates d'ajout et de fin, volumes échangés. Le champ « .fileguard » est l'empreinte du reste du fichier, que le logiciel vérifie au démarrage.", "uTorrent and BitTorrent keep here each torrent added, under the name of its .torrent file, as long as it is not removed from the list: save folder, dates added and completed, data exchanged. The “.fileguard” field is the hash of the rest of the file, which the software checks at startup.").into());
    f.arbre = Some(r);
    Ok(f)
}

/// Reprise de Transmission (`<nom>.<empreinte>.resume`).
pub fn transmission(d: &[u8]) -> Result<Fiche, String> {
    let r = racine_dict(d)?;
    let mut f = Fiche::new(tr!("Reprise de Transmission", "Transmission resume data"));
    f.champ(tr!("Nom", "Name"), Valeur::Texte(r.get_str("name").unwrap_or_default()));
    f.champ(tr!("Dossier d'enregistrement", "Save folder"), Valeur::Texte(r.get_str("destination").unwrap_or_default()));
    f.champ(tr!("Dossier des fichiers incomplets", "Incomplete files folder"), Valeur::Texte(r.get_str("incomplete-dir").unwrap_or_default()));
    f.champ(tr!("Ajouté le", "Added on"), date(r.get_int("added-date").unwrap_or(0)));
    f.champ(tr!("Terminé le", "Completed on"), date(r.get_int("done-date").unwrap_or(0)));
    f.champ(tr!("Dernière activité", "Last activity"), date(r.get_int("activity-date").unwrap_or(0)));
    for (cle, nom) in [("downloaded", tr!("Téléchargé", "Downloaded")), ("uploaded", tr!("Envoyé", "Uploaded")), ("corrupt", tr!("Données corrompues", "Corrupt data"))] {
        if let Some(n) = r.get_int(cle) {
            f.champ(nom, Valeur::Taille(n.max(0) as u64));
        }
    }
    for (cle, nom) in [("downloading-time-seconds", tr!("Temps de téléchargement", "Downloading time")), ("seeding-time-seconds", tr!("Temps de partage (seed)", "Seeding time"))] {
        if let Some(n) = r.get_int(cle) {
            f.champ(nom, Valeur::Duree(n.max(0) as u64));
        }
    }
    if let Some(p) = r.get_int("paused") {
        f.champ(tr!("En pause", "Paused"), Valeur::Booleen(p == 1));
    }
    f.champ(tr!("Étiquettes", "Labels"), Valeur::Texte(chaines(r.get("labels")).join(", ")));
    f.champ(tr!("Groupe", "Group"), Valeur::Texte(r.get_str("group").unwrap_or_default()));
    if let Some(p) = r.get("progress") {
        if p.get_str("have").as_deref() == Some("all") {
            f.champ(tr!("Avancement", "Progress"), Valeur::Part(1.0));
        } else if let Some(bits) = p.get_bytes("pieces").or_else(|| p.get_bytes("blocks")) {
            // Champ de bits : un bit par pièce (ou bloc), le premier en poids fort.
            let recus: u64 = bits.iter().map(|b| u64::from(b.count_ones())).sum();
            if !bits.is_empty() {
                f.champ(tr!("Avancement (approché, d'après le champ de bits)", "Progress (approximate, from the bitfield)"), Valeur::Part(recus as f64 / (bits.len() * 8) as f64));
            }
        }
    }
    let fichiers = chaines(r.get("files"));
    if !fichiers.is_empty() {
        let mut t = Tableau::new(tr!("Fichiers", "Files"), &[tr!("Rang", "Index"), tr!("Chemin", "Path")]);
        for (i, c) in fichiers.into_iter().enumerate() {
            t.push(vec![Valeur::Nombre(i as i64), Valeur::Texte(c)], Vec::new());
        }
        f.tableau(t);
    }
    for cle in ["peers2", "peers2-6"] {
        if let Some(b) = r.get_bytes(cle) {
            f.champ(trf!("Pairs enregistrés ({cle})", "Peers recorded ({cle})"), Valeur::Code(trf!("{} octets, structure interne de Transmission", "{} bytes, Transmission's internal structure", b.len())));
        }
    }
    f.notes.push(tr!("Transmission garde un fichier de reprise par torrent (« nom.empreinte.resume ») et le .torrent à côté, dans « torrents ». Les pairs enregistrés le sont dans la structure en mémoire de Transmission, qui dépend de sa version : leur contenu n'est pas décodé ici.", "Transmission keeps one resume file per torrent (“name.hash.resume”) and the .torrent alongside, in “torrents”. The recorded peers are stored in Transmission's in-memory structure, which depends on its version: their content is not decoded here.").into());
    f.arbre = Some(r);
    Ok(f)
}

/// Tout autre fichier bencodé : ses champs de premier niveau, et son arbre.
pub fn generique(d: &[u8], type_name: &str) -> Result<Fiche, String> {
    let r = racine(d)?;
    let mut f = Fiche::new(crate::sig::by_name(type_name).map_or(type_name, |t| t.label()));
    if r.dict().is_some() {
        for c in autres_champs(&r, &[]).into_iter().take(200) {
            f.resume.push(c);
        }
    }
    if type_name == noms::UTORRENT_REGLAGES {
        f.notes.push(tr!("Réglages et état de uTorrent ou de BitTorrent : dossiers par défaut, ports, historique de l'interface, contacts DHT, flux RSS. Les dates sont reconnues d'après le nom des clés.", "uTorrent or BitTorrent settings and state: default folders, ports, interface history, DHT contacts, RSS feeds. Dates are recognized from the key names.").into());
    } else {
        f.notes.push(tr!("Les dates, durées et tailles sont reconnues d'après le nom des clés ; l'arbre montre toutes les valeurs telles qu'enregistrées.", "Dates, durations and sizes are recognized from the key names; the tree shows all values as recorded.").into());
    }
    f.arbre = Some(r);
    Ok(f)
}

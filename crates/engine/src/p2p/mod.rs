//! Fichiers des logiciels de partage pair à pair (P2P) : BitTorrent et ses
//! clients (`.torrent`, reprises de libtorrent — qBittorrent, Deluge —, de
//! uTorrent, de Transmission, réglages de uTorrent et de Vuze), eMule et
//! aMule (fichiers `.met`, `.part.met`, collections), le réseau Kademlia
//! (`nodes.dat`), Shareaza, Ares Galaxy, LimeWire et FrostWire, DC++, et les
//! fichiers en cours de téléchargement (`.!ut`, `.!qB`, `.part`…).
//!
//! Chaque fichier est lu en entier, en mémoire, et rendu comme une `Fiche` :
//! un résumé, des tableaux (fichiers, trackers, pairs, serveurs, contacts…),
//! des notes, et pour le bencode l'arbre complet des valeurs. Rien n'est
//! contacté : un tracker, un serveur, un pair ou un lien magnet est du texte.
//!
//! Les formats ont été relus dans les sources des logiciels qui les écrivent
//! (eMule 0.50a et ses suites, libtorrent, Transmission) ; ce qui n'y est pas
//! documenté (Ares, LimeWire, Shareaza, état de Deluge) n'est montré que par
//! ses chaînes lisibles, en le disant.

pub mod bencode;
pub(crate) mod emule;
pub(crate) mod liens;
mod torrent;

pub use torrent::valeur as valeur_de_cle;

use std::cmp::Ordering;

/// Noms des types de la table des signatures (`sig::TYPES`) propres au pair
/// à pair : identifiants stables, enregistrés dans les affaires. La table et
/// la lecture (`lire`) les partagent.
pub mod noms {
    pub const BENCODE: &str = "Données bencodées (BitTorrent)";
    pub const TORRENT: &str = "Torrent (.torrent)";
    pub const FASTRESUME: &str = "Reprise de téléchargement libtorrent (.fastresume)";
    pub const DELUGE: &str = "Reprise Deluge (torrents.fastresume)";
    pub const UTORRENT: &str = "Reprise uTorrent / BitTorrent (resume.dat)";
    pub const UTORRENT_REGLAGES: &str = "Réglages et état uTorrent / BitTorrent (settings.dat, dht.dat, rss.dat)";
    pub const TRANSMISSION: &str = "Reprise Transmission (.resume)";
    pub const RTORRENT: &str = "Session rTorrent (.rtorrent, .libtorrent_resume)";
    pub const VUZE: &str = "Réglages et téléchargements Vuze / Azureus (.config)";
    pub const INCOMPLET: &str = "Téléchargement incomplet (client P2P)";
    pub const PART: &str = "Téléchargement incomplet (.part)";
    pub const MET: &str = "Fichier eMule (.met)";
    pub const KNOWN: &str = "eMule : fichiers connus (known.met)";
    pub const PART_MET: &str = "eMule : téléchargement en cours (.part.met)";
    pub const SERVER: &str = "eMule : serveurs (server.met)";
    pub const CLIENTS: &str = "eMule : crédits des clients (clients.met)";
    pub const AMIS: &str = "eMule : amis (emfriends.met)";
    pub const ANNULES: &str = "eMule : téléchargements annulés (cancelled.met)";
    pub const RECHERCHES: &str = "eMule : recherches enregistrées (StoredSearches.met)";
    pub const AICH: &str = "eMule : empreintes AICH (known2_64.met)";
    pub const PREFERENCES: &str = "eMule : identifiant de l'utilisateur (preferences.dat)";
    pub const KAD_NOEUDS: &str = "Kademlia : contacts (nodes.dat)";
    pub const KAD_PREFS: &str = "Kademlia : identifiant du client (preferencesKad.dat)";
    pub const KAD_INDEX: &str = "Kademlia : index des mots-clés et des sources";
    pub const COLLECTION: &str = "Collection eMule (.emulecollection)";
    pub const LIENS: &str = "Liens eD2k ou magnet (texte)";
    pub const EMULE_INI: &str = "Réglages eMule / aMule (preferences.ini, amule.conf)";
    pub const EMULE_RECHERCHES: &str = "eMule : historique des recherches saisies (AC_SearchStrings.dat)";
    pub const EMULE_LISTES: &str = "eMule : dossiers partagés et listes (shareddir.dat, staticservers.dat…)";
    pub const SHAREAZA_SD: &str = "Shareaza : téléchargement en cours (.sd)";
    pub const SHAREAZA_BIBLIO: &str = "Shareaza : bibliothèque (Library1.dat, Library2.dat)";
    pub const ARES: &str = "Ares Galaxy : partages et téléchargements (ShareH.dat, ShareL.dat…)";
    pub const LIMEWIRE: &str = "LimeWire / FrostWire : téléchargements (downloads.dat)";
    pub const DCPP_FILE: &str = "DC++ : file d'attente (Queue.xml)";
    pub const DCPP_LISTE: &str = "DC++ : liste de fichiers partagés (files.xml)";
    pub const QBITTORRENT_INI: &str = "Réglages qBittorrent (qBittorrent.ini, .conf)";
    pub const TRANSMISSION_JSON: &str = "Réglages Transmission (settings.json)";
    pub const DELUGE_ETAT: &str = "État Deluge (torrents.state)";
}

/// Extensions des fichiers en cours de téléchargement d'un client P2P : le
/// contenu y est celui du fichier attendu, en partie seulement.
/// uTorrent, BitTorrent, qBittorrent, BitComet, Vuze, Resilio Sync,
/// Shareaza, DC++.
pub const EXT_INCOMPLETS: &[&str] = &["!ut", "!bt", "!qb", "bc!", "az!", "!sync", "partial", "dctmp"];
/// Noms des fichiers en cours de téléchargement d'Ares Galaxy.
pub const NOMS_INCOMPLETS: &[&str] = &["___arestra___*"];

/// Logiciel qu'annonce l'extension d'un téléchargement incomplet.
pub fn client_incomplet(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "!ut" => "uTorrent",
        "!bt" => "BitTorrent",
        "!qb" => "qBittorrent",
        "bc!" => "BitComet",
        "az!" => "Vuze / Azureus",
        "!sync" => "Resilio Sync",
        "partial" => "Shareaza",
        "dctmp" => "DC++",
        "part" => tr!("eMule, aMule, Transmission ou un navigateur web", "eMule, aMule, Transmission or a web browser"),
        _ => return None,
    })
}

/// Le nom désigne-t-il un fichier en cours de téléchargement (client P2P, ou
/// `.part`) ? Rend le logiciel annoncé et le nom du fichier attendu (sans
/// l'extension ajoutée, quand il y en a une). Le contenu n'y entre pas : ces
/// fichiers gardent le format du fichier attendu (vidéo, archive…), qui le
/// reste dans la colonne Type ; le filtre « Pair à pair » les montre aussi.
pub fn telechargement_incomplet(nom: &str) -> Option<(&'static str, String)> {
    let lower = nom.to_lowercase();
    if let Some(reste) = lower.strip_prefix("___arestra___") {
        let debut = nom.len() - reste.len();
        return Some(("Ares Galaxy", nom[debut..].to_string()));
    }
    let (stem, ext) = nom.rsplit_once('.')?;
    let ext = ext.to_lowercase();
    if stem.is_empty() || !(EXT_INCOMPLETS.contains(&ext.as_str()) || ext == "part") {
        return None;
    }
    Some((client_incomplet(&ext)?, stem.to_string()))
}

// --------------------------------------------------------------- la fiche

/// Une valeur montrée : l'application l'écrit (dates à l'heure du fuseau,
/// tailles dans la langue de l'interface) et la trie selon sa nature.
#[derive(Clone, Debug, PartialEq)]
pub enum Valeur {
    Vide,
    Texte(String),
    /// Instant Unix, en UTC.
    Date(i64),
    /// Taille ou volume de données, en octets.
    Taille(u64),
    Nombre(i64),
    /// Durée, en secondes.
    Duree(u64),
    /// Proportion, de 0 à 1.
    Part(f64),
    /// Empreinte, identifiant, clé ou adresse : en chasse fixe.
    Code(String),
    Booleen(bool),
}

impl Valeur {
    /// Texte, sans le format des dates ni le fuseau (dates en ISO 8601, UTC) :
    /// pour les essais et les vignettes (qui n'en montrent pas).
    pub fn texte(&self) -> String {
        match self {
            Valeur::Vide => String::new(),
            Valeur::Texte(t) | Valeur::Code(t) => t.clone(),
            Valeur::Date(t) => format!("{} UTC", crate::catalog::fmt_time_iso(*t)),
            Valeur::Taille(n) => crate::catalog::fmt_size(*n),
            Valeur::Nombre(n) => n.to_string(),
            Valeur::Duree(s) => duree(*s),
            Valeur::Part(p) => pourcent(*p),
            Valeur::Booleen(b) => if *b { tr!("oui", "yes") } else { tr!("non", "no") }.into(),
        }
    }

    pub fn est_vide(&self) -> bool {
        match self {
            Valeur::Vide => true,
            Valeur::Texte(t) | Valeur::Code(t) => t.is_empty(),
            _ => false,
        }
    }

    /// Ordre de tri : les vides en dernier, les nombres selon leur valeur, le
    /// texte sans tenir compte de la casse.
    pub fn comparer(&self, autre: &Valeur) -> Ordering {
        fn rang(v: &Valeur) -> u8 {
            match v {
                Valeur::Vide => 3,
                Valeur::Texte(_) | Valeur::Code(_) => 1,
                _ => 0,
            }
        }
        fn nombre(v: &Valeur) -> f64 {
            match v {
                Valeur::Date(t) | Valeur::Nombre(t) => *t as f64,
                Valeur::Taille(n) | Valeur::Duree(n) => *n as f64,
                Valeur::Part(p) => *p,
                Valeur::Booleen(b) => f64::from(u8::from(*b)),
                _ => 0.0,
            }
        }
        match (self, autre) {
            (Valeur::Texte(a) | Valeur::Code(a), Valeur::Texte(b) | Valeur::Code(b)) => a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b)),
            _ if rang(self) != rang(autre) || rang(self) != 0 => rang(self).cmp(&rang(autre)),
            _ => nombre(self).partial_cmp(&nombre(autre)).unwrap_or(Ordering::Equal),
        }
    }
}

/// « 3 j 04:05:06 », « 00:01:02 ».
pub fn duree(s: u64) -> String {
    let (j, h, m, sec) = (s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60);
    if j > 0 {
        trf!("{j} j {h:02}:{m:02}:{sec:02}", "{j} d {h:02}:{m:02}:{sec:02}")
    } else {
        format!("{h:02}:{m:02}:{sec:02}")
    }
}

/// « 37,5 % » ; « 37.5 % » en anglais.
pub fn pourcent(p: f64) -> String {
    let t = format!("{:.1} %", (p * 100.0).clamp(0.0, 100.0));
    if crate::langue::anglais() {
        t
    } else {
        t.replace('.', ",")
    }
}

/// Un champ du résumé ou du détail d'une ligne.
#[derive(Clone, Debug, PartialEq)]
pub struct Champ {
    pub nom: String,
    pub valeur: Valeur,
}

impl Champ {
    pub fn new(nom: impl Into<String>, valeur: Valeur) -> Champ {
        Champ { nom: nom.into(), valeur }
    }
}

/// Une ligne d'un tableau : ses cellules (une par colonne), et tous ses
/// champs, montrés quand elle est choisie.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Ligne {
    pub cellules: Vec<Valeur>,
    pub details: Vec<Champ>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Tableau {
    pub titre: String,
    pub colonnes: Vec<String>,
    pub lignes: Vec<Ligne>,
    /// Lignes non retenues, au-delà de `LIGNES_MAX`.
    pub omises: usize,
}

/// Lignes gardées au plus par tableau.
pub const LIGNES_MAX: usize = 200_000;

impl Tableau {
    pub fn new(titre: impl Into<String>, colonnes: &[&str]) -> Tableau {
        Tableau { titre: titre.into(), colonnes: colonnes.iter().map(|c| c.to_string()).collect(), lignes: Vec::new(), omises: 0 }
    }

    /// Ajoute une ligne (au plus `LIGNES_MAX`) ; les cellules manquantes sont vides.
    pub fn push(&mut self, mut cellules: Vec<Valeur>, details: Vec<Champ>) {
        if self.lignes.len() >= LIGNES_MAX {
            self.omises += 1;
            return;
        }
        cellules.resize(self.colonnes.len(), Valeur::Vide);
        self.lignes.push(Ligne { cellules, details });
    }
}

/// Ce que montre l'onglet Fichier d'un fichier pair à pair.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Fiche {
    /// Format et logiciel, en clair : « Torrent (BitTorrent) ».
    pub format: String,
    pub resume: Vec<Champ>,
    pub tableaux: Vec<Tableau>,
    /// Ce qu'il faut savoir pour lire la fiche (limites, provenance des champs).
    pub notes: Vec<String>,
    /// Contenu bencodé : l'arbre de toutes les valeurs.
    pub arbre: Option<bencode::B>,
}

impl Fiche {
    fn new(format: impl Into<String>) -> Fiche {
        Fiche { format: format.into(), ..Fiche::default() }
    }

    /// Ajoute un champ au résumé, s'il n'est pas vide.
    fn champ(&mut self, nom: impl Into<String>, valeur: Valeur) {
        if !valeur.est_vide() {
            self.resume.push(Champ::new(nom, valeur));
        }
    }

    fn tableau(&mut self, t: Tableau) {
        if !t.lignes.is_empty() || t.omises > 0 {
            self.tableaux.push(t);
        }
    }

    /// Valeur d'un champ du résumé, d'après son nom.
    pub fn valeur(&self, nom: &str) -> Option<&Valeur> {
        self.resume.iter().find(|c| c.nom == nom).map(|c| &c.valeur)
    }

    /// Tableau d'après son titre (sans le nombre de lignes).
    pub fn table(&self, titre: &str) -> Option<&Tableau> {
        self.tableaux.iter().find(|t| t.titre == titre)
    }

    /// Ce qu'elle contient, en quelques mots : « 3 fichiers · 2 trackers ».
    pub fn sommaire(&self) -> String {
        self.tableaux.iter().map(|t| format!("{} : {}", t.titre, t.lignes.len() + t.omises)).collect::<Vec<_>>().join(" · ")
    }
}

/// Types que `lire` sait mettre en fiche.
pub fn lisible(type_name: &str) -> bool {
    use noms::*;
    matches!(
        type_name,
        BENCODE
            | TORRENT
            | FASTRESUME
            | DELUGE
            | UTORRENT
            | UTORRENT_REGLAGES
            | TRANSMISSION
            | RTORRENT
            | VUZE
            | MET
            | KNOWN
            | PART_MET
            | SERVER
            | CLIENTS
            | AMIS
            | ANNULES
            | RECHERCHES
            | AICH
            | PREFERENCES
            | KAD_NOEUDS
            | KAD_PREFS
            | KAD_INDEX
            | COLLECTION
            | LIENS
            | SHAREAZA_SD
            | SHAREAZA_BIBLIO
            | ARES
            | LIMEWIRE
            | DELUGE_ETAT
    )
}

/// Lit un fichier pair à pair entier (`d`), d'après son type (`type_name`,
/// nom de la table) et son nom. `Err` : le contenu ne suit pas le format.
pub fn lire(d: &[u8], nom: &str, type_name: &str) -> Result<Fiche, String> {
    use noms::*;
    match type_name {
        TORRENT => torrent::metainfo(d),
        FASTRESUME => torrent::fastresume(d),
        DELUGE => torrent::deluge(d),
        UTORRENT => torrent::utorrent(d),
        TRANSMISSION => torrent::transmission(d),
        BENCODE | UTORRENT_REGLAGES | RTORRENT | VUZE => torrent::generique(d, type_name),
        KNOWN => emule::known(d),
        PART_MET => emule::part_met(d, nom),
        SERVER => emule::server(d),
        CLIENTS => emule::clients(d),
        AMIS => emule::amis(d),
        ANNULES => emule::annules(d),
        RECHERCHES => emule::recherches(d),
        AICH => emule::aich(d),
        MET => emule::deviner(d, nom),
        PREFERENCES => emule::preferences(d),
        KAD_NOEUDS => emule::kad_noeuds(d),
        KAD_PREFS => emule::kad_prefs(d),
        COLLECTION => emule::collection(d),
        LIENS => liens::texte(d),
        KAD_INDEX | SHAREAZA_SD | SHAREAZA_BIBLIO | ARES | LIMEWIRE | DELUGE_ETAT => Ok(liens::chaines(d, type_name)),
        _ => Err(tr!("format pair à pair non pris en charge par cette vue", "peer-to-peer format not supported by this view").into()),
    }
}

// --------------------------------------------------------------- outils

/// Octets en hexadécimal, en minuscules.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Octets en base 32 (RFC 4648, sans remplissage) : l'écriture des empreintes
/// AICH d'eMule et des liens magnet anciens.
pub fn base32(b: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &x in b {
        acc = acc << 8 | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

/// Base 32 vers octets (casse ignorée) ; `None` si un caractère n'en est pas.
pub fn de_base32(t: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in t.trim_end_matches('=').bytes() {
        let v = match c.to_ascii_uppercase() {
            b'A'..=b'Z' => c.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5 | u32::from(v)) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Date Unix plausible pour un logiciel P2P : de 1999 (Napster) à 2100.
pub fn date_plausible(t: i64) -> bool {
    (915_148_800..4_102_444_800).contains(&t)
}

/// Date Unix si elle est plausible, sinon vide (0 : jamais).
fn date(t: i64) -> Valeur {
    if date_plausible(t) {
        Valeur::Date(t)
    } else {
        Valeur::Vide
    }
}

/// Texte d'octets enregistrés par un logiciel : UTF-8 avec ou sans marque
/// d'ordre, sinon Windows-1252 (la page de code des anciennes versions d'eMule
/// en Europe de l'Ouest).
pub fn texte(b: &[u8]) -> String {
    let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    match std::str::from_utf8(b) {
        Ok(t) => t.to_string(),
        Err(_) => b.iter().map(|&c| windows_1252(c)).collect(),
    }
}

fn windows_1252(c: u8) -> char {
    const HAUT: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž', '\u{8F}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', 'ž', 'Ÿ',
    ];
    match c {
        0x80..=0x9F => HAUT[(c - 0x80) as usize],
        _ => c as char,
    }
}

/// Adresse IPv4 écrite dans l'ordre des octets du fichier (a.b.c.d).
fn ipv4(b: &[u8]) -> String {
    match b {
        [a, b, c, d, ..] => format!("{a}.{b}.{c}.{d}"),
        _ => String::new(),
    }
}

/// Pairs compacts de BitTorrent (BEP 23) : 6 octets par pair IPv4, 18 par
/// pair IPv6, adresse puis port (gros-boutiste).
pub fn pairs_compacts(b: &[u8], v6: bool) -> Vec<String> {
    let n = if v6 { 18 } else { 6 };
    b.chunks_exact(n)
        .map(|c| {
            let port = u16::from_be_bytes([c[n - 2], c[n - 1]]);
            if v6 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&c[..16]);
                format!("[{}]:{port}", std::net::Ipv6Addr::from(a))
            } else {
                format!("{}:{port}", ipv4(c))
            }
        })
        .collect()
}

/// Lien eD2k d'un fichier : `ed2k://|file|nom|taille|empreinte|/`.
pub fn lien_ed2k(nom: &str, taille: u64, md4: &[u8]) -> String {
    let nom: String = nom.chars().map(|c| if c == '|' { '_' } else { c }).collect();
    format!("ed2k://|file|{nom}|{taille}|{}|/", hex(md4).to_uppercase())
}

#[cfg(test)]
mod tests;

//! Texte des fichiers, pour l'indexation du contenu (`index`).
//!
//! Pour chaque fichier, un extracteur est choisi d'après son type reconnu par
//! signature : texte brut (UTF-8, UTF-16, Windows-1252), HTML, documents
//! bureautiques (`office`), bases SQLite (cellules et enregistrements
//! effacés), et pour les fichiers binaires ou inconnus, les « chaînes » (suites
//! de caractères lisibles, en 8 bits et en UTF-16). Les PDF et les courriels
//! sont lus par l'application (`Externe`), qui en a les décodeurs.
//!
//! Le texte d'un fichier est rendu en une ou plusieurs parties : un gros texte
//! par tranches, une base table par table, un PDF page par page. Chaque
//! partie devient un document de l'index.
//!
//! Rien n'est exécuté ni interprété : ni script, ni macro, ni lien. Ce qui n'est
//! pas lu (images, archives, programmes, fichiers trop gros…) l'est par choix,
//! et la raison est rendue (`Etat::Ecarte`) : l'absence d'un mot dans l'index
//! ne vaut que pour ce qui a été indexé.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::catalog::Volume;
use crate::sig::{Category, Ident};

/// Octets lus par tranche pour un texte brut ou des chaînes ; une tranche donne une partie.
pub const TRANCHE: u64 = 16 << 20;
/// Recouvrement entre deux tranches de chaînes : une chaîne à cheval sur la limite reste entière.
const RECOUVREMENT: usize = 4096;

/// Réglages de l'extraction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Au-delà, un document structuré (bureautique, HTML, PDF, courriel) n'est
    /// pas lu : il faudrait le charger en entier.
    pub max_document: u64,
    /// Au-delà, les chaînes d'un fichier binaire ou inconnu ne sont pas
    /// relevées (fichier d'échange, base de registre démesurée…).
    pub max_binaire: u64,
    /// Relever les chaînes des programmes et bibliothèques (exe, dll, so…).
    pub programmes: bool,
    /// Relever les chaînes de l'espace non alloué de chaque volume.
    pub non_alloue: bool,
    /// Relever les chaînes du slack : la fin du dernier cluster de chaque
    /// fichier, au-delà de son contenu.
    pub slack: bool,
    /// Longueur minimale d'une chaîne, en caractères.
    pub min_chaine: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options { max_document: 128 << 20, max_binaire: 64 << 20, programmes: false, non_alloue: false, slack: false, min_chaine: 5 }
    }
}

impl Options {
    /// En clair, pour le journal et l'affaire.
    pub fn decrire(&self) -> String {
        let oui = |b: bool| if b { tr!("oui", "yes") } else { tr!("non", "no") };
        trf!(
            "documents jusqu'à {}, chaînes des fichiers binaires jusqu'à {} (au moins {} caractères), programmes : {}, espace non alloué : {}, slack : {}", "documents up to {}, strings of binary files up to {} (at least {} characters), programs: {}, unallocated space: {}, slack: {}",
            crate::catalog::fmt_size(self.max_document),
            crate::catalog::fmt_size(self.max_binaire),
            self.min_chaine,
            oui(self.programmes),
            oui(self.non_alloue),
            oui(self.slack)
        )
    }
}

/// Ce que l'indexation a fait d'un fichier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Etat {
    /// Texte extrait et indexé.
    Indexe,
    /// Lu, mais aucun texte : pourquoi (fichier vide, PDF sans texte…).
    SansTexte(String),
    /// Pas lu, par choix (type, taille, option) : pourquoi.
    Ecarte(String),
    /// Lecture ou décodage impossibles : pourquoi.
    Echec(String),
}

impl Etat {
    /// Code stable, écrit dans l'affaire.
    pub fn code(&self) -> &'static str {
        match self {
            Etat::Indexe => "indexe",
            Etat::SansTexte(_) => "sans_texte",
            Etat::Ecarte(_) => "ecarte",
            Etat::Echec(_) => "echec",
        }
    }

    pub fn raison(&self) -> &str {
        match self {
            Etat::Indexe => "",
            Etat::SansTexte(r) | Etat::Ecarte(r) | Etat::Echec(r) => r,
        }
    }

    pub fn depuis(code: &str, raison: &str) -> Option<Etat> {
        Some(match code {
            "indexe" => Etat::Indexe,
            "sans_texte" => Etat::SansTexte(raison.to_string()),
            "ecarte" => Etat::Ecarte(raison.to_string()),
            "echec" => Etat::Echec(raison.to_string()),
            _ => return None,
        })
    }

    /// En clair : « indexé », « écarté : archive… ».
    pub fn libelle(&self) -> String {
        match self {
            Etat::Indexe => tr!("indexé", "indexed").into(),
            Etat::SansTexte(r) => trf!("sans texte : {r}", "no text: {r}"),
            Etat::Ecarte(r) => trf!("écarté : {r}", "set aside: {r}"),
            Etat::Echec(r) => trf!("échec : {r}", "failure: {r}"),
        }
    }
}

/// Comment un extracteur de l'application lit le fichier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lecture {
    /// Le fichier entier, lu par le moteur (au plus `max_document`).
    Entier,
    /// Lu par l'extracteur lui-même, au fil (boîtes de courriels).
    Flux,
}

/// Extracteur fourni par l'application (PDF, courriels).
pub trait Externe: Sync {
    /// Prend-il ce fichier ? Et comment le lit-il ? `Err` : il le prend mais
    /// ne le lit pas, pour la raison donnée (fichier écarté).
    fn prend(&self, vol: &Arc<Volume>, id: u32, ident: &Ident) -> Option<Result<Lecture, String>>;
    /// Rend le texte du fichier, partie par partie (`sortie(nom, texte)`).
    /// `donnees` : le fichier entier, pour `Lecture::Entier`.
    fn extraire(&self, vol: &Arc<Volume>, id: u32, ident: &Ident, donnees: Option<&[u8]>, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<(), String>;
}

/// Issue de l'extraction d'un fichier.
#[derive(Debug, PartialEq, Eq)]
pub enum Issue {
    /// Fichier lu, parties rendues ; empreinte de ce qui a été lu (zéro :
    /// inconnue). `erreur` : le décodage a échoué en route (les parties déjà
    /// rendues restent).
    Fait { source: [u8; 32], erreur: Option<String> },
    /// Même contenu qu'un fichier déjà pris (`reserver` a dit non) : il reçoit ses documents.
    Doublon([u8; 32]),
    /// Rien n'a été rendu : pourquoi.
    Etat(Etat),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Externe(Lecture),
    Bureautique,
    Html,
    Texte,
    Sqlite,
    Chaines,
}

impl Route {
    /// Marque mêlée à l'empreinte : un même contenu lu autrement n'est pas un
    /// doublon. Elle change quand le décodage change (« 2 » : octets étrangers à
    /// l'UTF-8 décodés un à un) : une nouvelle indexation relit alors ce qu'une
    /// version antérieure avait lu.
    fn marque(self) -> &'static [u8] {
        match self {
            Route::Externe(_) => b"externe",
            Route::Bureautique => b"bureautique",
            Route::Html => b"html2",
            Route::Texte => b"texte2",
            Route::Sqlite => b"sqlite",
            Route::Chaines => b"chaines",
        }
    }
}

/// Espace non alloué d'un volume, exposé comme un fichier.
pub fn est_non_alloue(vol: &Volume, id: u32) -> bool {
    let n = vol.node(id);
    n.is_raw_area() && n.name == crate::UNALLOCATED_NAME
}

/// Le début ressemble-t-il à du texte (UTF-8 ou Windows-1252 sans
/// caractères de contrôle, ou UTF-16) ?
pub fn semble_texte(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    if head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF") || crate::sig::looks_utf16le(head) {
        return true;
    }
    let ctrl = head.iter().filter(|&&c| c < 0x20 && !matches!(c, b'\n' | b'\r' | b'\t' | 0x0C)).count();
    ctrl * 100 <= head.len()
}

fn route(vol: &Arc<Volume>, id: u32, ident: &Ident, chiffre: Option<bool>, opts: &Options, externe: &dyn Externe) -> Result<Route, Etat> {
    let node = vol.node(id);
    let len = vol.data_len(id);
    if est_non_alloue(vol, id) {
        return if opts.non_alloue { Ok(Route::Chaines) } else { Err(Etat::Ecarte(tr!("espace non alloué : option « espace non alloué » non cochée", "unallocated space: “unallocated space” option not checked").into())) };
    }
    if len == 0 {
        return Err(Etat::SansTexte(if node.size == 0 { tr!("fichier vide", "empty file").into() } else { tr!("plus aucun pointeur vers le contenu", "no more pointer to the content").into() }));
    }
    if ident.encrypted_hint || chiffre == Some(true) {
        return Err(Etat::Ecarte(tr!("chiffré : contenu illisible sans la clé", "encrypted: content unreadable without the key").into()));
    }
    match externe.prend(vol, id, ident) {
        Some(Ok(l)) => return Ok(Route::Externe(l)),
        Some(Err(raison)) => return Err(Etat::Ecarte(raison)),
        None => {}
    }
    let textuel = ident.ftype.is_some_and(|t| t.text) || ident.category == Category::Text;
    if ident.is_a("HTML") || ident.is_a("SVG") {
        return Ok(Route::Html);
    }
    if textuel {
        return Ok(Route::Texte);
    }
    let head = || vol.read_head(id, 4096).unwrap_or_default();
    Ok(match ident.category {
        Category::Document => {
            let h = head();
            if h.starts_with(b"PK\x03\x04") || h.starts_with(b"\xD0\xCF\x11\xE0") || h.starts_with(b"{\\rtf") {
                Route::Bureautique
            } else if semble_texte(&h) {
                Route::Texte
            } else {
                Route::Chaines
            }
        }
        Category::Database | Category::Browser if ident.is_a("SQLite") => Route::Sqlite,
        Category::Image | Category::Video | Category::Audio => return Err(Etat::Ecarte(tr!("image, son ou vidéo : pas de texte à extraire", "image, sound or video: no text to extract").into())),
        Category::Archive => {
            return Err(Etat::Ecarte(tr!("archive : ses objets enfants sont indexés à sa place, une fois extraits (Traitements > Extraire les objets enfants)", "archive: its child objects are indexed in its place, once extracted (Processing > Extract child objects)").into()))
        }
        Category::Disk => return Err(Etat::Ecarte(tr!("image disque : ses fichiers sont indexés une fois ses objets enfants extraits", "disk image: its files are indexed once its child objects are extracted").into())),
        Category::Crypto => return Err(Etat::Ecarte(tr!("chiffré : contenu illisible sans la clé", "encrypted: content unreadable without the key").into())),
        Category::Executable if !opts.programmes => return Err(Etat::Ecarte(tr!("programme ou bibliothèque : option « programmes » non cochée", "program or library: “programs” option not checked").into())),
        _ => {
            if semble_texte(&head()) {
                Route::Texte
            } else {
                Route::Chaines
            }
        }
    })
}

/// Lit un fichier entier, de taille déjà vérifiée.
fn lire_entier(vol: &Volume, id: u32) -> Result<Vec<u8>, Etat> {
    let len = vol.data_len(id);
    vol.read_head(id, len as usize).map_err(|e| Etat::Echec(trf!("lecture impossible : {e}", "cannot read: {e}")))
}

fn empreinte(route: Route, data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(route.marque());
    h.update(data);
    h.finalize().into()
}

/// Empreinte d'un contenu dont le SHA-256 est déjà connu (empreintes calculées).
fn empreinte_connue(route: Route, sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(route.marque());
    h.update(b"sha256:");
    h.update(sha256);
    h.finalize().into()
}

/// Extrait le texte d'un fichier, partie par partie (`sortie(nom, texte)`).
///
/// `chiffre` : verdict de la détection par entropie, `None` si elle n'a pas
/// été faite ; un fichier binaire sans format reconnu, dont on lirait les
/// chaînes, est alors examiné ici (un contenu d'apparence aléatoire n'a que
/// des chaînes de hasard, et il est écarté comme chiffré). `connu` : le
/// SHA-256 du contenu, s'il a été calculé. `reserver(empreinte)` est appelé
/// quand l'empreinte du contenu est connue avant la lecture : `false` si un
/// fichier de même contenu a déjà été pris, qui donnera ses documents.
#[allow(clippy::too_many_arguments)]
pub fn extraire(
    vol: &Arc<Volume>,
    id: u32,
    ident: &Ident,
    chiffre: Option<bool>,
    connu: Option<[u8; 32]>,
    opts: &Options,
    externe: &dyn Externe,
    reserver: &dyn Fn(&[u8; 32]) -> bool,
    cancel: &AtomicBool,
    sortie: &mut dyn FnMut(String, String),
) -> Issue {
    let route = match route(vol, id, ident, chiffre, opts, externe) {
        Ok(r) => r,
        Err(e) => return Issue::Etat(e),
    };
    let len = vol.data_len(id);
    let entier = matches!(route, Route::Bureautique | Route::Html | Route::Externe(Lecture::Entier));
    if entier && len > opts.max_document {
        return Issue::Etat(Etat::Ecarte(trf!(
            "document de {} : au-delà de la taille maximale réglée ({})", "document of {}: beyond the maximum size set ({})",
            crate::catalog::fmt_size(len),
            crate::catalog::fmt_size(opts.max_document)
        )));
    }
    if route == Route::Chaines && !est_non_alloue(vol, id) && len > opts.max_binaire {
        return Issue::Etat(Etat::Ecarte(trf!(
            "fichier binaire de {} : au-delà de la taille maximale réglée pour les chaînes ({})", "binary file of {}: beyond the maximum size set for strings ({})",
            crate::catalog::fmt_size(len),
            crate::catalog::fmt_size(opts.max_binaire)
        )));
    }
    if route == Route::Chaines && chiffre.is_none() && !est_non_alloue(vol, id) {
        if let Ok(r) = crate::entropy::analyze_node(vol, id, ident) {
            if r.verdict.is_encrypted() {
                return Issue::Etat(Etat::Ecarte(trf!("chiffré d'après l'entropie ({}) : contenu illisible sans la clé", "encrypted according to entropy ({}): content unreadable without the key", r.verdict.label())));
            }
        }
    }
    if entier {
        let data = match lire_entier(vol, id) {
            Ok(d) => d,
            Err(e) => return Issue::Etat(e),
        };
        let digest = empreinte(route, &data);
        if !reserver(&digest) {
            return Issue::Doublon(digest);
        }
        let r = match route {
            Route::Bureautique => bureautique(&data, &vol.node(id).ext(), sortie),
            Route::Html => {
                let t = html_en_texte(&decoder(&data));
                sortie(String::new(), t);
                Ok(())
            }
            _ => externe.extraire(vol, id, ident, Some(&data), cancel, sortie),
        };
        return Issue::Fait { source: digest, erreur: r.err() };
    }
    // Au fil : empreinte connue d'avance seulement si le contenu a déjà été haché.
    let digest = connu.map(|s| empreinte_connue(route, &s));
    if let Some(d) = &digest {
        if !reserver(d) {
            return Issue::Doublon(*d);
        }
    }
    let r = match route {
        Route::Sqlite => crate::container::sqlite::textes_du_fichier(vol, id, cancel, TRANCHE as usize, sortie).map(|_| None),
        Route::Externe(_) => externe.extraire(vol, id, ident, None, cancel, sortie).map(|_| None),
        Route::Texte => texte_au_fil(vol, id, cancel, sortie).map(Some),
        _ => chaines_au_fil(vol, id, 0, len, opts.min_chaine, false, cancel, sortie).map(Some),
    };
    match r {
        // Empreinte inconnue (base, boîte lue au fil, sans empreinte calculée) : zéro.
        Ok(lu) => Issue::Fait { source: digest.or_else(|| lu.map(|h| empreinte_connue(route, &h))).unwrap_or([0; 32]), erreur: None },
        Err(e) => Issue::Fait { source: digest.unwrap_or([0; 32]), erreur: Some(if cancel.load(Ordering::Relaxed) { trf!("interrompu ({e})", "interrupted ({e})") } else { e }) },
    }
}

/// Chaînes du slack d'un fichier : au-delà de son contenu, jusqu'à la fin de
/// son dernier cluster. Rend `true` si une partie a été rendue.
pub fn slack(vol: &Arc<Volume>, id: u32, opts: &Options, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<bool, String> {
    let (debut, fin) = (vol.data_len(id), vol.alloc_len(id));
    if fin <= debut || est_non_alloue(vol, id) {
        return Ok(false);
    }
    let mut rendu = false;
    chaines_au_fil(vol, id, debut, fin, opts.min_chaine, true, cancel, &mut |nom, texte| {
        rendu = true;
        let nom = if nom.is_empty() { tr!("slack (au-delà de la fin du contenu)", "slack (beyond the end of the content)").to_string() } else { trf!("slack, {nom}", "slack, {nom}") };
        sortie(nom, texte);
    })?;
    Ok(rendu)
}

// ------------------------------------------------------------ bureautique

fn bureautique(data: &[u8], ext: &str, sortie: &mut dyn FnMut(String, String)) -> Result<(), String> {
    let doc = crate::office::open(data, ext).map_err(|e| trf!("document illisible : {e}", "unreadable document: {e}"))?;
    let mut t = doc.plain_text();
    if !doc.props.is_empty() {
        t.push_str(tr!("== Propriétés ==\n", "== Properties ==\n"));
        for (k, v) in &doc.props {
            t.push_str(&format!("{k} : {v}\n"));
        }
    }
    sortie(String::new(), t);
    Ok(())
}

// ------------------------------------------------------------ décodage du texte

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codage {
    /// UTF-8, ou Windows-1252 là où ce n'est pas de l'UTF-8 valide.
    Huit,
    Utf16le,
    Utf16be,
}

/// Codage d'un texte d'après son début, et longueur de sa marque d'ordre.
fn codage(head: &[u8]) -> (Codage, usize) {
    if head.starts_with(b"\xEF\xBB\xBF") {
        (Codage::Huit, 3)
    } else if head.starts_with(b"\xFF\xFE") {
        (Codage::Utf16le, 2)
    } else if head.starts_with(b"\xFE\xFF") {
        (Codage::Utf16be, 2)
    } else if crate::sig::looks_utf16le(head) {
        (Codage::Utf16le, 0)
    } else {
        (Codage::Huit, 0)
    }
}

/// Décode `b` séquence par séquence : UTF-8 là où il est valide, Windows-1252
/// (la page de code des textes d'Europe occidentale sous Windows) pour les
/// octets qui ne le sont pas. Un octet étranger au milieu d'un texte (journal où
/// plusieurs programmes écrivent, texte abîmé) ne change ainsi que lui-même,
/// comme dans `chaines`. `reste` reçoit une fin de caractère UTF-8 coupée, à
/// reprendre avec la suite.
fn huit_bits(b: &[u8], reste: &mut Vec<u8>, dernier: bool) -> String {
    let mut out = String::with_capacity(b.len());
    let mut morceaux = b.utf8_chunks().peekable();
    while let Some(m) = morceaux.next() {
        out.push_str(m.valid());
        let faux = m.invalid();
        // Caractère coupé en fin de tampon : la suite le complétera.
        let coupe = !dernier && morceaux.peek().is_none() && std::str::from_utf8(faux).is_err_and(|e| e.error_len().is_none());
        if coupe {
            reste.extend_from_slice(faux);
        } else if !faux.is_empty() {
            out.push_str(&crate::office::cp1252(faux));
        }
    }
    out
}

/// Décode de l'UTF-16. `reste` reçoit un octet seul en fin de tampon, ou la
/// première moitié d'un caractère de deux unités, à reprendre avec la suite.
fn seize_bits(b: &[u8], be: bool, reste: &mut Vec<u8>, dernier: bool) -> String {
    let unite = |c: &[u8]| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) };
    let mut n = b.len() / 2 * 2;
    if !dernier && n >= 2 && (0xD800..0xDC00).contains(&unite(&b[n - 2..n])) {
        n -= 2;
    }
    if !dernier {
        reste.extend_from_slice(&b[n..]);
    }
    let units: Vec<u16> = b[..n].chunks_exact(2).map(unite).collect();
    String::from_utf16_lossy(&units)
}

/// Texte d'octets en mémoire : marque d'ordre, UTF-16, UTF-8, et Windows-1252 pour ce qui n'en est pas.
pub fn decoder(b: &[u8]) -> String {
    let (c, bom) = codage(&b[..b.len().min(4096)]);
    let mut reste = Vec::new();
    match c {
        Codage::Huit => huit_bits(&b[bom..], &mut reste, true),
        Codage::Utf16le => seize_bits(&b[bom..], false, &mut reste, true),
        Codage::Utf16be => seize_bits(&b[bom..], true, &mut reste, true),
    }
}

/// Nom d'une tranche : ses octets dans le fichier.
fn tranche(debut: u64, fin: u64) -> String {
    trf!("octets {debut:#x} à {:#x}", "bytes {debut:#x} to {:#x}", fin.saturating_sub(1))
}

/// Texte brut lu au fil, tranche par tranche, coupé entre deux mots. Rend le
/// SHA-256 de ce qui a été lu.
fn texte_au_fil(vol: &Volume, id: u32, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<[u8; 32], String> {
    let len = vol.data_len(id);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; TRANCHE as usize];
    let mut reste: Vec<u8> = Vec::new();
    let mut texte = String::new();
    let mut codage_lu = None;
    let (mut pos, mut debut_partie) = (0u64, 0u64);
    let plusieurs = len > TRANCHE;
    while pos < len {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let want = (len - pos).min(TRANCHE) as usize;
        let mut n = 0usize;
        while n < want {
            let r = vol.read_node(id, pos + n as u64, &mut buf[n..want]).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            if r == 0 {
                break;
            }
            n += r;
        }
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        let mut bloc = std::mem::take(&mut reste);
        let (c, bom) = *codage_lu.get_or_insert_with(|| codage(&buf[..n.min(4096)]));
        let saut = if pos == 0 { bom } else { 0 };
        bloc.extend_from_slice(&buf[saut..n]);
        pos += n as u64;
        let dernier = pos >= len;
        texte.push_str(&match c {
            Codage::Huit => huit_bits(&bloc, &mut reste, dernier),
            Codage::Utf16le => seize_bits(&bloc, false, &mut reste, dernier),
            Codage::Utf16be => seize_bits(&bloc, true, &mut reste, dernier),
        });
        if dernier {
            break;
        }
        // Une partie par tranche, coupée après le dernier blanc : aucun mot n'est coupé.
        let coupe = texte.rfind(|c: char| c.is_whitespace()).map_or(0, |i| i + texte[i..].chars().next().map_or(1, char::len_utf8));
        if coupe > 0 {
            let suite = texte.split_off(coupe);
            sortie(tranche(debut_partie, pos), std::mem::replace(&mut texte, suite));
            debut_partie = pos;
        }
    }
    if !texte.is_empty() || !plusieurs {
        sortie(if plusieurs { tranche(debut_partie, len) } else { String::new() }, texte);
    }
    Ok(h.finalize().into())
}

// ------------------------------------------------------------ chaînes

/// Caractère lisible d'une chaîne.
fn lisible(c: char) -> bool {
    !c.is_control() || c == '\t'
}

/// Chaînes de `b` dont le début tombe dans `utile` : suites d'au moins `min`
/// caractères lisibles, en ASCII, UTF-8 ou Windows-1252, et en UTF-16LE (aux
/// deux alignements). Une ligne par chaîne.
fn chaines(b: &[u8], utile: std::ops::Range<usize>, min: usize, out: &mut String) {
    let min = min.max(2);
    // 8 bits.
    let (mut i, mut debut, mut run, mut n) = (0usize, 0usize, String::new(), 0usize);
    let fin_run = |run: &mut String, n: &mut usize, debut: usize, out: &mut String| {
        if *n >= min && utile.contains(&debut) {
            out.push_str(run.trim());
            out.push('\n');
        }
        run.clear();
        *n = 0;
    };
    while i < b.len() {
        let c = b[i];
        let (ch, l) = if c < 0x80 {
            (c as char, 1)
        } else {
            let l = match c {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => 0,
            };
            match (l > 0).then(|| b.get(i..i + l).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.chars().next())).flatten() {
                Some(ch) => (ch, l),
                // Windows-1252 : lettres accentuées (sauf ÿ, l'octet 0xFF étant
                // partout dans les fichiers binaires), €, « », °. Le reste ne compte pas.
                None if matches!(c, 0xC0..=0xFE | 0x80 | 0xAB | 0xBB | 0xB0) && c != 0xD7 && c != 0xF7 => (crate::office::cp1252(&[c]).chars().next().unwrap_or('\u{FFFD}'), 1),
                None => ('\u{FFFD}', 1),
            }
        };
        if lisible(ch) && ch != '\u{FFFD}' && !(('\u{80}'..='\u{9F}').contains(&ch)) {
            if n == 0 {
                debut = i;
            }
            run.push(ch);
            n += 1;
        } else {
            fin_run(&mut run, &mut n, debut, out);
        }
        i += l;
    }
    fin_run(&mut run, &mut n, debut, out);
    // UTF-16LE : latin, grec, cyrillique, ponctuation.
    for align in 0..2 {
        let (mut run, mut n, mut debut) = (String::new(), 0usize, 0usize);
        let mut j = align;
        while j + 1 < b.len() {
            let u = u16::from_le_bytes([b[j], b[j + 1]]);
            let ok = matches!(u, 0x20..=0x7E | 0x09 | 0xA0..=0x24F | 0x370..=0x4FF | 0x2010..=0x2027 | 0x20AC);
            if ok {
                if n == 0 {
                    debut = j;
                }
                run.push(char::from_u32(u as u32).unwrap_or(' '));
                n += 1;
            } else {
                fin_run(&mut run, &mut n, debut, out);
            }
            j += 2;
        }
        fin_run(&mut run, &mut n, debut, out);
    }
}

/// Chaînes des octets `debut..fin` d'un fichier (ou de ses octets alloués,
/// slack compris, avec `alloues`), tranche par tranche. Rend le SHA-256 de ce
/// qui a été lu.
#[allow(clippy::too_many_arguments)]
fn chaines_au_fil(vol: &Volume, id: u32, debut: u64, fin: u64, min: usize, alloues: bool, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    let plusieurs = fin - debut > TRANCHE;
    let mut pos = debut;
    let mut buf = Vec::new();
    while pos < fin {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        // Un octet avant la tranche (une chaîne commencée avant n'est pas reprise), et un recouvrement après.
        let avant = pos.min(1) as usize;
        let a = pos - avant as u64;
        let b = (pos + TRANCHE).min(fin);
        let lire_jusqu = (b + RECOUVREMENT as u64).min(fin);
        buf.resize((lire_jusqu - a) as usize, 0);
        let mut done = 0usize;
        while done < buf.len() {
            let r = if alloues { vol.read_node_alloc(id, a + done as u64, &mut buf[done..]) } else { vol.read_node(id, a + done as u64, &mut buf[done..]) };
            let n = r.map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            if n == 0 {
                break;
            }
            done += n;
        }
        buf.truncate(done);
        if buf.is_empty() {
            break;
        }
        let propres = ((b - a) as usize).min(buf.len());
        h.update(&buf[avant.min(propres)..propres]);
        let mut out = String::new();
        // Les chaînes qui commencent dans la tranche. Celle qui commence à l'octet
        // d'avant est la suite d'une chaîne déjà relevée avec la tranche précédente.
        chaines(&buf, avant..propres, min, &mut out);
        if !out.is_empty() {
            sortie(if plusieurs { tranche(pos, b) } else { String::new() }, out);
        }
        pos = b;
    }
    Ok(h.finalize().into())
}

// ------------------------------------------------------------ HTML

/// Entité HTML nommée courante.
fn entite(nom: &str) -> Option<char> {
    Some(match nom {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "eacute" => 'é',
        "egrave" => 'è',
        "ecirc" => 'ê',
        "euml" => 'ë',
        "agrave" => 'à',
        "acirc" => 'â',
        "auml" => 'ä',
        "ccedil" => 'ç',
        "icirc" => 'î',
        "iuml" => 'ï',
        "ocirc" => 'ô',
        "ouml" => 'ö',
        "ugrave" => 'ù',
        "ucirc" => 'û',
        "uuml" => 'ü',
        "Eacute" => 'É',
        "Egrave" => 'È',
        "Agrave" => 'À',
        "Ccedil" => 'Ç',
        "oelig" => 'œ',
        "OElig" => 'Œ',
        "szlig" => 'ß',
        "ntilde" => 'ñ',
        "euro" => '€',
        "laquo" => '«',
        "raquo" => '»',
        "rsquo" => '’',
        "lsquo" => '‘',
        "rdquo" => '”',
        "ldquo" => '“',
        "hellip" => '…',
        "ndash" => '–',
        "mdash" => '—',
        "copy" => '©',
        "reg" => '®',
        "deg" => '°',
        _ => return None,
    })
}

/// Remplace les entités HTML (nommées courantes et numériques).
fn entites(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let fin = rest[1..].find(';').map(|j| j + 1).filter(|&j| j <= 10);
        let decode = fin.and_then(|j| {
            let nom = &rest[1..j];
            if let Some(num) = nom.strip_prefix('#') {
                let v = match num.strip_prefix(['x', 'X']) {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => num.parse::<u32>().ok(),
                };
                v.and_then(char::from_u32).map(|c| (c, j))
            } else {
                entite(nom).map(|c| (c, j))
            }
        });
        match decode {
            Some((c, j)) => {
                out.push(c);
                rest = &rest[j + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Texte lisible d'une page HTML, sans rien interpréter : balises retirées,
/// scripts et styles écartés, entités décodées, une ligne par bloc.
pub fn html_en_texte(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &lower[i..];
            // Le contenu des scripts et des styles n'est pas du texte ; un commentaire non plus.
            if rest.starts_with("<!--") {
                i = rest.find("-->").map_or(bytes.len(), |p| i + p + 3);
                continue;
            }
            let skip_to = ["script", "style"].iter().find_map(|t| rest.starts_with(&format!("<{t}")).then(|| rest.find(&format!("</{t}")).map_or(bytes.len(), |p| i + p)));
            if let Some(p) = skip_to {
                i = p;
            }
            let end = html[i..].find('>').map_or(bytes.len(), |p| i + p + 1);
            let tag = lower[i..end].trim_start_matches(['<', '/']).split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("").to_string();
            if matches!(tag.as_str(), "p" | "br" | "div" | "li" | "tr" | "td" | "th" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "table" | "title" | "section" | "article" | "pre" | "blockquote") && !out.ends_with('\n') {
                out.push('\n');
            }
            i = end;
        } else {
            let end = html[i..].find('<').map_or(bytes.len(), |p| i + p);
            out.push_str(&html[i..end]);
            i = end;
        }
    }
    let text = entites(&out);
    let mut lines: Vec<&str> = Vec::new();
    for l in text.lines().map(str::trim) {
        if !(l.is_empty() && lines.last().is_some_and(|p| p.is_empty())) {
            lines.push(l);
        }
    }
    lines.join("\n").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodage() {
        assert_eq!(decoder("été".as_bytes()), "été");
        assert_eq!(decoder(b"\xE9t\xE9 \x80"), "été €");
        assert_eq!(decoder(b"\xEF\xBB\xBFabc"), "abc");
        let utf16: Vec<u8> = "\u{FEFF}Bonjour été".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decoder(&utf16), "Bonjour été");
        let sans_bom: Vec<u8> = "Bonjour tout le monde".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decoder(&sans_bom), "Bonjour tout le monde");
    }

    /// Point 8 de la revue du 27 décembre : un octet qui n'est pas de l'UTF-8 ne
    /// change plus que lui-même. Avant, toute la tranche (jusqu'à 16 Mio) passait
    /// en Windows-1252, et « été » n'y était plus trouvé.
    #[test]
    fn un_octet_etranger_ne_change_que_lui_meme() {
        let mut b = "élève, forêt, ".as_bytes().to_vec();
        b.push(0xE9);
        b.extend_from_slice(" — reçu à Noël, 5 €, 🙂".as_bytes());
        assert_eq!(decoder(&b), "élève, forêt, é — reçu à Noël, 5 €, 🙂");
        // Séquence commencée et jamais finie, au milieu puis à la toute fin.
        assert_eq!(decoder(b"a\xE2\x82 \xC3\xA9t\xC3"), "aâ‚ étÃ");
        // Un caractère coupé entre deux tranches, où que tombe la coupe.
        for texte in ["été 🙂 €", "\u{1F600}"] {
            for coupe in 0..=texte.len() {
                let mut reste = Vec::new();
                let mut lu = huit_bits(&texte.as_bytes()[..coupe], &mut reste, false);
                let mut suite = std::mem::take(&mut reste);
                suite.extend_from_slice(&texte.as_bytes()[coupe..]);
                lu.push_str(&huit_bits(&suite, &mut reste, true));
                assert_eq!((lu.as_str(), reste.len()), (texte, 0), "{coupe}");
            }
            let seize: Vec<u8> = texte.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
            for coupe in 0..=seize.len() {
                let mut reste = Vec::new();
                let mut lu = seize_bits(&seize[..coupe], true, &mut reste, false);
                let mut suite = std::mem::take(&mut reste);
                suite.extend_from_slice(&seize[coupe..]);
                lu.push_str(&seize_bits(&suite, true, &mut reste, true));
                assert_eq!((lu.as_str(), reste.len()), (texte, 0), "{coupe}");
            }
        }
    }

    #[test]
    fn chaines_8_et_16_bits() {
        let mut b = vec![0u8, 1, 2];
        b.extend_from_slice(b"mot de passe");
        b.extend_from_slice(&[0, 0xFF, 3]);
        b.extend_from_slice(b"ab");
        b.extend_from_slice(&[0xFF, 0xFF]);
        b.extend("Dupont été".encode_utf16().flat_map(|u| u.to_le_bytes()));
        b.extend_from_slice(&[0xFF, 0xFF]);
        b.extend_from_slice("caf\u{e9} cr\u{e8}me".as_bytes());
        b.push(0);
        b.extend_from_slice(b"Num\xE9ro");
        let mut out = String::new();
        chaines(&b, 0..b.len(), 5, &mut out);
        let lignes: Vec<&str> = out.lines().collect();
        assert!(lignes.contains(&"mot de passe"), "{lignes:?}");
        assert!(lignes.contains(&"Dupont été"), "{lignes:?}");
        assert!(lignes.contains(&"café crème"), "{lignes:?}");
        assert!(lignes.contains(&"Numéro"), "{lignes:?}");
        assert!(!lignes.contains(&"ab"));
        // Une chaîne qui commence hors de la plage utile n'est pas relevée.
        let mut out = String::new();
        chaines(b"xxxxxx\0yyyyyy", 1..13, 5, &mut out);
        assert_eq!(out.lines().collect::<Vec<_>>(), ["yyyyyy"]);
    }

    #[test]
    fn html() {
        let t = html_en_texte("<html><head><title>Titre</title><style>p{}</style><script>alert(1)</script></head><body><!-- caché --><p>Caf&eacute; &amp; cr&#232;me&nbsp;&#x20AC;</p><p>B</p></body></html>");
        assert_eq!(t, "Titre\nCafé & crème €\nB");
        assert_eq!(entites("a &unknown; b &"), "a &unknown; b &");
    }
}

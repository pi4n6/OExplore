//! Où chercher les fichiers des navigateurs, et d'où vient chacun.
//!
//! Trois pistes, de la plus sûre à la plus large :
//!  - les emplacements habituels (« …/Google/Chrome/User Data/Default »),
//!    reconnus à leur chemin (`recognize`) ;
//!  - tout dossier qui porte le nom d'un navigateur, où qu'il soit : copie
//!    d'un profil sur une clé, sauvegarde « Chrome 2023 », profil portable,
//!    dossier « firefox_ancien »… Chaque fichier qu'il contient est examiné,
//!    reconnu à son contenu, et rattaché au navigateur que le dossier nomme ;
//!  - les fichiers dont le nom évoque un élément de navigation (« bookmarks »,
//!    « favoris », « historique », « cookies », « onglets »…) : s'ils ne sont
//!    d'aucun format connu, les adresses qu'ils contiennent sont relevées.
//!
//! `survey` fait ce tri sur le catalogue, sans rien lire ; `examine` lit
//! ensuite chaque piste.

use std::collections::{HashMap, HashSet};

use super::{Browser, Kind, Store};
use crate::catalog::{Volume, ROOT};

/// Comment un fichier de navigateur a été trouvé.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
pub enum Origin {
    /// À l'emplacement habituel du navigateur, dans le dossier d'un utilisateur.
    #[default]
    Usual,
    /// Dans un dossier qui porte le nom d'un navigateur, ailleurs qu'à son
    /// emplacement habituel : copie, sauvegarde, profil portable.
    Folder,
    /// Ailleurs, reconnu à son nom ou à son contenu : fichier déplacé ou renommé.
    Elsewhere,
    /// Retrouvé à son seul nom (« bookmarks », « historique »…) : ses adresses sont relevées.
    Name,
}

impl Origin {
    pub const ALL: [Origin; 4] = [Origin::Usual, Origin::Folder, Origin::Elsewhere, Origin::Name];

    pub fn label(self) -> &'static str {
        match self {
            Origin::Usual => tr!("emplacement habituel du navigateur", "usual location of the browser"),
            Origin::Folder => tr!("dossier nommé d'après le navigateur, hors de l'emplacement habituel (copie, sauvegarde)", "folder named after the browser, outside the usual location (copy, backup)"),
            Origin::Elsewhere => tr!("ailleurs, reconnu à son nom ou à son contenu (fichier déplacé ou renommé)", "elsewhere, recognized by its name or its content (file moved or renamed)"),
            Origin::Name => tr!("nom évocateur, adresses relevées dans le contenu", "telling name, addresses collected in the content"),
        }
    }

    /// Libellé court, pour une colonne.
    pub fn short(self) -> &'static str {
        match self {
            Origin::Usual => tr!("habituel", "usual"),
            Origin::Folder => tr!("copie", "copy"),
            Origin::Elsewhere => tr!("déplacé", "moved"),
            Origin::Name => tr!("nom", "name"),
        }
    }

    /// Code stable, pour les fichiers d'affaire.
    pub fn code(self) -> &'static str {
        match self {
            Origin::Usual => tr!("habituel", "usual"),
            Origin::Folder => "dossier",
            Origin::Elsewhere => tr!("ailleurs", "elsewhere"),
            Origin::Name => tr!("nom", "name"),
        }
    }

    pub fn from_code(s: &str) -> Origin {
        Origin::ALL.into_iter().find(|o| o.code() == s).unwrap_or_default()
    }
}

// ------------------------------------------------------ noms de dossiers

/// Mots d'un nom : coupés aux séparateurs, aux changements de casse
/// (« GoogleChrome », « EBWebView ») et entre lettres et chiffres, en minuscules.
fn words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if let Some(&prev) = i.checked_sub(1).and_then(|p| chars.get(p)) {
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            let boundary = prev.is_alphanumeric()
                && ((prev.is_lowercase() && c.is_uppercase())
                    || (prev.is_uppercase() && c.is_uppercase() && next_lower)
                    || (prev.is_alphabetic() != c.is_alphabetic()));
            if boundary && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Lettres et chiffres seuls, en minuscules et sans accents : « Mozilla Firefox » → « mozillafirefox ».
fn squash(name: &str) -> String {
    name.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).map(fold_accent).collect()
}

fn fold_accent(c: char) -> char {
    match c {
        'à' | 'â' | 'ä' | 'á' | 'ã' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'î' | 'ï' | 'í' | 'ì' => 'i',
        'ô' | 'ö' | 'ó' | 'ò' | 'õ' => 'o',
        'û' | 'ü' | 'ú' | 'ù' => 'u',
        'ç' => 'c',
        'ñ' => 'n',
        other => other,
    }
}

/// Dérivés de Firefox et de Chromium sans entrée à eux : rattachés à leur famille.
const GECKO_DERIVED: &[&str] = & ["waterfox", "librewolf", "palemoon", "seamonkey", "floorp", "mullvadbrowser", "icecat", "basilisk", "iceweasel"];
const CHROMIUM_DERIVED: &[&str] =
    &["yandex", "epicprivacybrowser", "comododragon", "centbrowser", "iridium", "slimjet", "thorium", "ungoogled", "maxthon", "ucbrowser", "coccoc", "srwareiron"];

/// Navigateur que désigne le nom d'un dossier (ou d'un fichier) : « Chrome »,
/// « Google Chrome », « google-chrome », « Mozilla Firefox »,
/// « firefox_sauvegarde », « Opera GX Stable », « BraveSoftware »,
/// « com.android.chrome », « TorBrowser-Data »… Les mots courts (Edge, Opera,
/// Brave, Tor) doivent être des mots entiers : « Knowledge », « Operations »,
/// « Editor » ne désignent rien.
pub fn folder_browser(name: &str) -> Option<Browser> {
    let w = words(name);
    let s = squash(name);
    let has = |x: &str| s.contains(x);
    let word = |x: &str| w.iter().any(|t| t == x);
    let pair = |a: &str, b: &str| w.windows(2).any(|p| p[0] == a && p[1] == b);
    if s.is_empty() {
        return None;
    }
    Some(if has("torbrowser") || has("torproject") || pair("tor", "browser") || w == ["tor"] {
        Browser::Tor
    } else if has("operagx") || pair("opera", "gx") {
        Browser::OperaGx
    } else if has("samsunginternet") || has("sbrowser") {
        Browser::SamsungInternet
    } else if has("duckduckgo") {
        Browser::DuckDuckGo
    } else if has("microsoftedge") || word("edge") || word("msedge") || word("emmx") {
        Browser::Edge
    } else if has("internetexplorer") || has("iexplore") {
        Browser::InternetExplorer
    } else if has("bravesoftware") || has("bravebrowser") || word("brave") {
        Browser::Brave
    } else if has("operasoftware") || has("operastable") || word("opera") {
        Browser::Opera
    } else if has("vivaldi") {
        Browser::Vivaldi
    } else if has("chromium") || pair("app", "chrome") || CHROMIUM_DERIVED.iter().any(|d| has(d)) {
        // « app_chrome » : le dossier que tous les navigateurs bâtis sur Chromium ont sous Android.
        Browser::Chromium
    } else if has("chrome") && !["chromecast", "chromebook", "chromeos", "chromedriver", "chromebox", "chromebit", "chromeremote"].iter().any(|x| has(x)) {
        Browser::Chrome
    } else if has("firefox") || (has("mozilla") && !has("thunderbird")) || GECKO_DERIVED.iter().any(|d| has(d)) {
        Browser::Firefox
    } else if has("safari") {
        Browser::Safari
    } else {
        return None;
    })
}

/// Un dossier dont le nom arrête la remontée : ce qu'il contient n'est pas à
/// un navigateur, même rangé sous un dossier qui en porte le nom (Thunderbird
/// sous « Mozilla »).
fn stops_search(name: &str) -> bool {
    let s = squash(name);
    s.contains("thunderbird")
}

/// Famille d'un navigateur, ou de ce que produit un format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Family {
    Chromium,
    Gecko,
    WebKit,
    Ie,
}

pub(super) fn family(b: Browser) -> Option<Family> {
    Some(match b {
        Browser::Chrome
        | Browser::Edge
        | Browser::Brave
        | Browser::Opera
        | Browser::OperaGx
        | Browser::Vivaldi
        | Browser::SamsungInternet
        | Browser::Chromium
        | Browser::DuckDuckGo => Family::Chromium,
        Browser::Firefox | Browser::Tor => Family::Gecko,
        Browser::Safari => Family::WebKit,
        Browser::InternetExplorer => Family::Ie,
        Browser::Other => return None,
    })
}

/// Famille du navigateur qui écrit ce format ; `None` pour les formats
/// communs à plusieurs (raccourcis Internet, favoris exportés, cookies
/// WebKit d'une application…).
pub(super) fn store_family(s: Store) -> Option<Family> {
    Some(match s {
        Store::ChromiumHistory
        | Store::ChromiumBookmarks
        | Store::ChromiumFavicons
        | Store::ChromiumCookies
        | Store::ChromiumTopSites
        | Store::ChromiumShortcuts
        | Store::ChromiumSession
        | Store::ChromiumCache => Family::Chromium,
        Store::FirefoxPlaces
        | Store::FirefoxFavicons
        | Store::FirefoxCookies
        | Store::FirefoxDownloads
        | Store::FirefoxSession
        | Store::FirefoxBookmarkBackup
        | Store::FirefoxCache => Family::Gecko,
        Store::SafariHistory | Store::SafariHistoryPlist | Store::SafariBookmarks | Store::SafariDownloads | Store::SafariFavicons | Store::SafariSession | Store::SafariTabs => {
            Family::WebKit
        }
        Store::WebCache | Store::IndexDat | Store::IeCookie | Store::EdgeSpartan | Store::IeRecovery => Family::Ie,
        Store::BinaryCookies
        | Store::DuckDuckGoCoreData
        | Store::InternetShortcut
        | Store::WebKitCache
        | Store::BookmarksHtml
        | Store::CookiesTxt
        | Store::NamedFile => return None,
    })
}

/// Navigateur retenu pour un fichier : celui que dit son chemin, sauf s'il
/// n'y désigne que la famille (« Chromium », « Autre ») ; le dossier nommé
/// d'après un navigateur précise alors, s'il est de la même famille que le
/// format. Rend aussi la remarque à faire si le dossier et le format se
/// contredisent.
pub(super) fn attribute(store: Store, by_path: Browser, hint: Option<(Browser, &str)>) -> (Browser, Option<String>) {
    let Some((h, dir)) = hint else { return (by_path, None) };
    let compatible = match store_family(store) {
        None => true,
        Some(Family::Ie) => matches!(h, Browser::InternetExplorer | Browser::Edge),
        Some(f) => family(h) == Some(f),
    };
    if !compatible {
        let note = trf!(
            "Rangé dans le dossier « {dir} », dont le nom désigne {}, mais le fichier est au format de {} : le navigateur retenu est celui du format.", "Stored in folder “{dir}”, whose name designates {}, but the file is in the format of {}: the browser retained is that of the format.",
            h.label(),
            by_path.label()
        );
        return (by_path, Some(note));
    }
    let generic = matches!(by_path, Browser::Chromium | Browser::Other) || (by_path == Browser::Firefox && h == Browser::Tor);
    // Edge d'avant Chromium partage les formats d'Internet Explorer : le libellé les couvre déjà.
    if generic && store_family(store) != Some(Family::Ie) {
        (h, None)
    } else {
        (by_path, None)
    }
}

/// Le chemin (en minuscules, « / ») est-il dans le dossier d'un utilisateur
/// du poste, là où les navigateurs rangent leurs profils ? Windows, macOS,
/// Linux (root compris), Android (dossiers de données des applications), iOS.
pub fn in_user_area(lower: &str) -> bool {
    let parts: Vec<&str> = lower.split('/').filter(|p| !p.is_empty()).collect();
    let after = |i: usize, n: usize| parts.len() > i + n;
    parts.iter().enumerate().any(|(i, p)| match *p {
        "users" | "home" | "documents and settings" => after(i, 2),
        "root" => i == 0 && after(i, 1),
        "data" => matches!(parts.get(i + 1), Some(&"data") | Some(&"user") | Some(&"user_de")) && after(i, 3),
        "mobile" => i > 0 && parts[i - 1] == "var" && after(i, 1),
        "systemprofile" => after(i, 1),
        _ => false,
    })
}

// ------------------------------------------------------ noms de fichiers

/// Extensions qu'un fichier de navigation n'a pas : programmes, bibliothèques,
/// médias, polices, archives, disques, code source et schémas (pleins
/// d'adresses qui ne sont pas des visites).
const NOT_NAVIGATION: &[&str] = &[
    "exe", "dll", "sys", "so", "dylib", "a", "lib", "o", "obj", "class", "jar", "pyc", "pyo", "pdb", "msi", "cab", "efi", "mui", "png", "jpg", "jpeg", "gif",
    "bmp", "ico", "icns", "webp", "tif", "tiff", "heic", "svg", "mp3", "mp4", "m4a", "avi", "mkv", "mov", "wav", "flac", "ogg", "webm", "ttf", "otf", "woff",
    "woff2", "zip", "7z", "rar", "gz", "bz2", "xz", "zst", "tar", "tgz", "iso", "dmg", "vhd", "vhdx", "vmdk", "js", "mjs", "ts", "css", "scss", "map", "py",
    "rb", "pl", "php", "java", "c", "h", "cpp", "rs", "go", "cs", "xsd", "dtd",
];

/// Fichier d'un programme installé (bibliothèque, ressource, image, script) :
/// rangé sous un dossier qui porte le nom du navigateur (« Program
/// Files/Google/Chrome/Application »), il n'est pas lu pour autant.
fn program_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
    NOT_NAVIGATION.contains(&ext) || matches!(ext, "pak" | "ja" | "nexe" | "mui" | "cat" | "manifest" | "bin" | "sig" | "chk" | "xpi" | "crx")
}

/// Noms qui contiennent un mot évocateur sans être à un navigateur :
/// historiques des interpréteurs, caches du système.
fn not_navigation_name(lower: &str) -> bool {
    lower.starts_with('.')
        || lower.starts_with("consolehost_history")
        || lower.starts_with("fish_history")
        || lower.starts_with("iconcache")
        || lower.starts_with("thumbcache")
        || lower.starts_with("fontcache")
        || lower.starts_with("idx_thumbcache")
        || lower.contains("_history.txt") && lower.contains("psreadline")
}

/// Dossiers de logiciels installés : leurs fichiers « HISTORY », « cache »,
/// « bookmarks » sont de la documentation ou du code, pas une navigation.
fn software_path(lower: &str) -> bool {
    [
        "/site-packages/",
        "/dist-packages/",
        "/node_modules/",
        "/usr/share/",
        "/usr/lib/",
        "/usr/local/lib/",
        "/program files/",
        "/program files (x86)/",
        "/windows/winsxs/",
        "/windows/servicing/",
        "/windows/installer/",
        ".app/contents/",
        "/system/library/",
        "/library/frameworks/",
        "/.git/",
        "/.svn/",
        "/.cargo/registry/",
        "/.rustup/",
        "/go/pkg/mod/",
        "/.m2/repository/",
        "/.gradle/",
        "/gems/",
        "/extensions/",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// Nature qu'annonce le nom d'un fichier : « bookmarks.json », « favoris.html »,
/// « historique_chrome.txt », « mes cookies.txt », « onglets ouverts.txt »,
/// « téléchargements.csv »… `None` si le nom n'évoque rien, ou s'il est
/// celui d'un fichier qui n'est pas de la navigation (historique d'un
/// interpréteur, cache d'icônes, programme, image, code source).
pub fn name_kind(name: &str) -> Option<Kind> {
    let lower = name.to_lowercase();
    if not_navigation_name(&lower) {
        return None;
    }
    let ext = match lower.rsplit_once('.') {
        Some((stem, e)) if !stem.is_empty() && e.len() <= 8 => e,
        _ => "",
    };
    if NOT_NAVIGATION.contains(&ext) {
        return None;
    }
    let s = squash(&lower);
    let w: Vec<String> = words(name).into_iter().map(|t| t.chars().map(fold_accent).collect()).collect();
    let any = |xs: &[&str]| xs.iter().any(|x| s.contains(x));
    let word = |f: &dyn Fn(&str) -> bool| w.iter().any(|t| f(t));
    Some(if any(&["favicon"]) {
        Kind::Favicon
    } else if any(&["bookmark", "favori", "favorite", "favourite", "signet", "marquepage", "lesezeichen", "marcador"]) {
        Kind::Bookmark
    } else if any(&["download", "telecharg"]) {
        Kind::Download
    } else if any(&["cookie"]) {
        Kind::Cookie
    } else if word(&|t| matches!(t, "search" | "searches" | "recherche" | "recherches")) {
        Kind::Search
    } else if word(&|t| t.starts_with("histor") || matches!(t, "visited" | "visites" | "browsing")) {
        Kind::Visit
    } else if word(&|t| t.starts_with("session") || t.starts_with("onglet") || matches!(t, "tab" | "tabs")) || any(&["opentabs"]) {
        Kind::Session
    } else if word(&|t| matches!(t, "cache" | "caches" | "cached") || (t.ends_with("cache") && t.len() > 5)) {
        Kind::Cache
    } else {
        return None;
    })
}

/// Comme `name_kind`, en écartant aussi les dossiers de logiciels installés.
pub fn named_lead(name: &str, lower_path: &str) -> Option<Kind> {
    name_kind(name).filter(|_| !software_path(lower_path))
}

// ------------------------------------------------- dossiers de cache

/// Fichier d'un cache de Chromium ou de Firefox, d'après son nom : il est lu
/// avec son dossier, pas seul.
pub(super) fn cache_file_name(name: &str, parent: &str) -> bool {
    let n = name.to_ascii_lowercase();
    // Les noms des caches sont en ASCII : les découpages qui suivent restent sur des caractères entiers.
    if !n.is_ascii() {
        return false;
    }
    let hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    // Chromium, cache par blocs : index, data_0…, f_000001… ; cache simple : 16 chiffres hexadécimaux puis _0, _1 ou _s.
    let blockfile = n == "index" || (n.starts_with("data_") && n[5..].bytes().all(|b| b.is_ascii_digit()) && n.len() > 5) || (n.starts_with("f_") && hex(&n[2..], 6));
    let simple = n.len() == 18 && hex(&n[..16], 16) && matches!(&n[16..], "_0" | "_1" | "_s");
    let p = parent.to_ascii_lowercase();
    // Firefox : entries/ et doomed/ de cache2, des noms de 40 chiffres hexadécimaux (SHA-1 de la clé).
    let gecko = (p == "entries" || p == "doomed") && hex(&n, 40);
    blockfile || simple || gecko || n == "the-real-index"
}

// --------------------------------------------------------------- tri

/// Pistes trouvées dans une portée, avant toute lecture.
#[derive(Default, Debug)]
pub struct Survey {
    /// Fichiers à examiner, puis dossiers de cache, dans l'ordre du catalogue.
    pub leads: Vec<u32>,
    /// Dossiers dont le nom désigne un navigateur, chacun avec ce navigateur
    /// et le nombre de fichiers de la portée qu'il contient (le plus proche
    /// de chaque fichier).
    pub folders: Vec<(u32, Browser, usize)>,
}

/// Mémoire des dossiers déjà vus : le dossier nommé d'après un navigateur le
/// plus proche, parmi lui et ses parents.
#[derive(Default)]
pub struct FolderMemo {
    memo: HashMap<u32, Option<(u32, Browser)>>,
}

impl FolderMemo {
    /// Dossier nommé d'après un navigateur le plus proche de `dir` (lui compris).
    pub fn nearest(&mut self, vol: &Volume, dir: u32) -> Option<(u32, Browser)> {
        let mut chain: Vec<u32> = Vec::new();
        let mut cur = dir;
        let mut found: Option<(u32, Browser)> = None;
        for _ in 0..512 {
            if let Some(&known) = self.memo.get(&cur) {
                found = known;
                break;
            }
            if cur == ROOT || cur as usize >= vol.catalog.nodes.len() {
                break;
            }
            let node = vol.node(cur);
            if stops_search(&node.name) {
                self.memo.insert(cur, None);
                break;
            }
            if let Some(b) = folder_browser(&node.name) {
                found = Some((cur, b));
                self.memo.insert(cur, found);
                break;
            }
            chain.push(cur);
            cur = node.parent;
        }
        for c in chain {
            self.memo.insert(c, found);
        }
        found
    }
}

/// Dossier nommé d'après un navigateur le plus proche du nœud `id` (lui
/// compris s'il est un dossier).
pub fn browser_folder(vol: &Volume, id: u32) -> Option<(u32, Browser)> {
    let start = if vol.node(id).is_dir { id } else { vol.node(id).parent };
    FolderMemo::default().nearest(vol, start)
}

/// Trie les fichiers `files` d'un volume (ceux de la portée) sans rien lire :
///  - noms typiques des navigateurs (`candidate_name`) ;
///  - fichiers dont le type, déjà identifié par signature, est un élément de
///    navigation (`typed`) ;
///  - tout fichier rangé sous un dossier qui porte le nom d'un navigateur ;
///  - fichiers au nom évocateur (`named_lead`) ;
///  - dossiers des caches de Chromium et de Firefox (leurs fichiers sont lus
///    avec eux, pas un à un).
pub fn survey(vol: &Volume, files: &[u32], typed: &dyn Fn(u32) -> bool) -> Survey {
    let mut memo = FolderMemo::default();
    let mut leads: Vec<u32> = Vec::new();
    let mut caches: HashSet<u32> = HashSet::new();
    let mut folders: HashMap<u32, (Browser, usize)> = HashMap::new();
    for &id in files {
        if id == ROOT || id as usize >= vol.catalog.nodes.len() {
            continue;
        }
        let node = vol.node(id);
        if node.is_dir {
            continue;
        }
        let parent = node.parent;
        let parent_name = if (parent as usize) < vol.catalog.nodes.len() { vol.node(parent).name.as_str() } else { "" };
        let folder = memo.nearest(vol, parent);
        if let Some((f, b)) = folder {
            folders.entry(f).or_insert((b, 0)).1 += 1;
        }
        if cache_file_name(&node.name, parent_name) {
            // Le dossier du cache ; pour l'index réel du cache simple de Chromium, celui au-dessus d'« index-dir ».
            let dir = if node.name.eq_ignore_ascii_case("the-real-index") { vol.node(parent).parent } else { parent };
            caches.insert(cache_root(vol, dir));
            continue;
        }
        let wanted = super::candidate_name(&node.name) || typed(id) || (folder.is_some() && !program_file(&node.name)) || {
            name_kind(&node.name).is_some() && named_lead(&node.name, &vol.catalog.path(id).replace('\\', "/").to_ascii_lowercase()).is_some()
        };
        if wanted {
            leads.push(id);
        }
    }
    let mut caches: Vec<u32> = caches.into_iter().collect();
    caches.sort_unstable();
    leads.extend(caches);
    let mut folders: Vec<(u32, Browser, usize)> = folders.into_iter().map(|(f, (b, n))| (f, b, n)).collect();
    folders.sort_unstable();
    Survey { leads, folders }
}

/// Dossier qui représente un cache : « cache2 » pour ses sous-dossiers
/// « entries » et « doomed » (Firefox), le dossier lui-même sinon.
fn cache_root(vol: &Volume, dir: u32) -> u32 {
    let n = vol.node(dir);
    if (n.name.eq_ignore_ascii_case("entries") || n.name.eq_ignore_ascii_case("doomed")) && vol.node(n.parent).name.eq_ignore_ascii_case("cache2") {
        n.parent
    } else {
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mots_des_noms() {
        assert_eq!(words("GoogleChrome"), ["google", "chrome"]);
        assert_eq!(words("EBWebView"), ["eb", "web", "view"]);
        assert_eq!(words("Opera GX Stable"), ["opera", "gx", "stable"]);
        assert_eq!(words("chrome2023_bak"), ["chrome", "2023", "bak"]);
    }

    #[test]
    fn dossiers_de_navigateurs() {
        for (name, b) in [
            ("Chrome", Browser::Chrome),
            ("Google Chrome", Browser::Chrome),
            ("google-chrome", Browser::Chrome),
            ("Chrome 2023", Browser::Chrome),
            ("ChromeBackup", Browser::Chrome),
            ("sauvegarde_chrome", Browser::Chrome),
            ("com.android.chrome", Browser::Chrome),
            ("Chromium", Browser::Chromium),
            ("app_chrome", Browser::Chromium),
            ("Yandex", Browser::Chromium),
            ("Microsoft Edge", Browser::Edge),
            ("Edge", Browser::Edge),
            ("MicrosoftEdge_8wekyb3d8bbwe", Browser::Edge),
            ("com.microsoft.emmx", Browser::Edge),
            ("BraveSoftware", Browser::Brave),
            ("Brave-Browser", Browser::Brave),
            ("com.brave.browser", Browser::Brave),
            ("Opera Software", Browser::Opera),
            ("Opera Stable", Browser::Opera),
            ("Opera GX Stable", Browser::OperaGx),
            ("Vivaldi", Browser::Vivaldi),
            ("DuckDuckGo.DesktopBrowser_ya2fgkz3nks94", Browser::DuckDuckGo),
            ("com.sec.android.app.sbrowser", Browser::SamsungInternet),
            ("Mozilla", Browser::Firefox),
            ("Mozilla Firefox", Browser::Firefox),
            ("firefox_ancien", Browser::Firefox),
            ("org.mozilla.fenix", Browser::Firefox),
            ("LibreWolf", Browser::Firefox),
            ("Tor Browser", Browser::Tor),
            ("TorBrowser-Data", Browser::Tor),
            ("tor", Browser::Tor),
            ("Safari", Browser::Safari),
            ("com.apple.Safari", Browser::Safari),
            ("Internet Explorer", Browser::InternetExplorer),
        ] {
            assert_eq!(folder_browser(name), Some(b), "{name}");
        }
        for name in ["Knowledge", "Operations", "Editor", "History", "Default", "Chromecast", "Thunderbird", "Mozilla Thunderbird", "Bravery", "Storage", "Hedge"] {
            assert_eq!(folder_browser(name), None, "{name}");
        }
    }

    #[test]
    fn noms_evocateurs() {
        for (name, k) in [
            ("bookmarks.json", Kind::Bookmark),
            ("mes_favoris.txt", Kind::Bookmark),
            ("Favorites backup.html", Kind::Bookmark),
            ("historique.txt", Kind::Visit),
            ("Chrome History 2023.csv", Kind::Visit),
            ("cookies.txt", Kind::Cookie),
            ("téléchargements.csv", Kind::Download),
            ("onglets ouverts.txt", Kind::Session),
            ("open_tabs.json", Kind::Session),
            ("favicons.db", Kind::Favicon),
            ("search_history.json", Kind::Search),
            ("WebCache backup.dat", Kind::Cache),
        ] {
            assert_eq!(name_kind(name), Some(k), "{name}");
        }
        for name in [".bash_history", ".zsh_history", "ConsoleHost_history.txt", "iconcache_32.db", "thumbcache_256.db", "bookmarks.js", "history.png", "rapport.pdf", "notes.txt", "establish.txt", "research.txt", "prehistoric", "cachet.txt"] {
            assert_eq!(name_kind(name), None, "{name}");
        }
        assert!(named_lead("HISTORY.rst", "/usr/lib/python3/dist-packages/x/history.rst").is_none());
        assert!(named_lead("history.txt", "/users/a/documents/history.txt").is_some());
    }

    #[test]
    fn zones_d_utilisateur() {
        assert!(in_user_area("/users/alice/appdata/local/google/chrome/user data/default/history"));
        assert!(in_user_area("/home/bob/.config/google-chrome/default/history"));
        assert!(in_user_area("/root/.mozilla/firefox/x.default/places.sqlite"));
        assert!(in_user_area("/data/data/com.android.chrome/app_chrome/default/history"));
        assert!(in_user_area("/private/var/mobile/library/safari/history.db"));
        assert!(!in_user_area("/sauvegardes/chrome/history"));
        assert!(!in_user_area("/users/history"));
    }

    #[test]
    fn navigateur_retenu() {
        // Le chemin ne dit que la famille : le dossier précise.
        assert_eq!(attribute(Store::ChromiumHistory, Browser::Chromium, Some((Browser::Vivaldi, "Vivaldi"))).0, Browser::Vivaldi);
        // Le chemin dit déjà le navigateur (Edge sous Android, dans « app_chrome ») : il l'emporte.
        assert_eq!(attribute(Store::ChromiumHistory, Browser::Edge, Some((Browser::Chromium, "app_chrome"))).0, Browser::Edge);
        // Formats et dossier en désaccord : le format décide, et c'est dit.
        let (b, note) = attribute(Store::FirefoxPlaces, Browser::Firefox, Some((Browser::Chrome, "Chrome")));
        assert_eq!(b, Browser::Firefox);
        assert!(note.is_some());
        // Formats communs : le dossier nomme le navigateur.
        assert_eq!(attribute(Store::BookmarksHtml, Browser::Other, Some((Browser::Firefox, "Firefox"))).0, Browser::Firefox);
        assert_eq!(attribute(Store::FirefoxPlaces, Browser::Firefox, Some((Browser::Tor, "Tor Browser"))).0, Browser::Tor);
    }

    #[test]
    fn fichiers_de_cache() {
        assert!(cache_file_name("index", "Cache_Data"));
        assert!(cache_file_name("data_1", "Cache_Data"));
        assert!(cache_file_name("f_00012a", "Cache_Data"));
        assert!(cache_file_name("0123456789abcdef_0", "Cache_Data"));
        assert!(cache_file_name("0123456789ABCDEF0123456789ABCDEF01234567", "entries"));
        assert!(!cache_file_name("0123456789ABCDEF0123456789ABCDEF01234567", "Downloads"));
        assert!(!cache_file_name("data_x", "Cache"));
        assert!(!cache_file_name("History", "Default"));
        assert!(!cache_file_name("éééééééé_0", "Cache") && !cache_file_name("data_é", "Cache") && !cache_file_name("f_ééé", "Cache"));
        for n in ["é", "éé.é", ".", "..", "", "a.", ".a", "ÉDGE", "Ünïcødé Chrome", "tor\u{0}"] {
            let _ = (folder_browser(n), name_kind(n), words(n), squash(n), program_file(n));
        }
    }
}

//! Éléments de navigation web : ce que les navigateurs gardent des sites visités.
//!
//! Historique (URL visitées), favoris, favicons, téléchargements, cookies,
//! recherches, onglets de session. Chaque navigateur a ses fichiers, à des
//! emplacements connus ; `recognize` les reconnaît à leur chemin (et à leur
//! en-tête quand il est lu), `extract` en tire les éléments.
//!
//! Un fichier copié ailleurs ou renommé (« History » devenu « h.db » dans une
//! archive, une session de Firefox sauvegardée à part) est reconnu à son
//! contenu, comme le fait l'identification par signature (`sig`) : tables des
//! bases SQLite, JSON décompressé des fichiers jsonlz4, signatures d'index.dat
//! et des cookies WebKit (`recognize_node`). Le navigateur et le profil se
//! déduisent alors de ce que le chemin en dit encore.
//!
//! Navigateurs pris en charge, sous Windows, macOS, Linux, Android et iOS :
//!  - Chromium et ses dérivés (Chrome, Edge, Brave, Opera, Opera GX, Vivaldi,
//!    Samsung Internet, DuckDuckGo sous Windows, qui s'appuie sur WebView2) :
//!    History, Favicons, Cookies (bases SQLite), Bookmarks (JSON), Top Sites,
//!    Shortcuts ; sous Android, dans le dossier de données de l'application ;
//!  - Firefox et Tor Browser : places.sqlite, favicons.sqlite, cookies.sqlite,
//!    downloads.sqlite (anciennes versions), sessions et sauvegardes de favoris
//!    (jsonlz4) ;
//!  - Safari : History.db, History.plist (anciennes versions), Bookmarks.plist,
//!    Downloads.plist, Favicon Cache, Cookies.binarycookies ; DuckDuckGo sous
//!    macOS (bases Core Data, champs chiffrés) ;
//!  - Internet Explorer et Edge d'avant Chromium : WebCacheV01.dat (base ESE),
//!    index.dat (IE 4 à 9), cookies en fichiers texte, favoris en raccourcis
//!    .url, spartan.edb.
//!
//! Sessions et caches : onglets des sessions de Chromium (SNSS), de Safari
//! (LastSession.plist, RecentlyClosedTabs.plist, BrowserState.db,
//! SafariTabs.db, CloudTabs.db) et d'Internet Explorer (Recovery) ; caches de
//! Chromium (par blocs et « simple »), de Firefox (cache2) et de WebKit
//! (Cache.db). Formats communs : favoris exportés en HTML (format Netscape),
//! cookies au format Netscape (cookies.txt).
//!
//! Où chercher (`locate`) : aux emplacements habituels, mais aussi dans tout
//! dossier qui porte le nom d'un navigateur (copie, sauvegarde, profil
//! portable), et parmi les fichiers au nom évocateur (« bookmarks »,
//! « historique »…), dont les adresses sont relevées s'ils ne sont d'aucun
//! format connu. Chaque fichier lu dit d'où il vient (`Origin`).
//!
//! Rien n'est écrit ni déchiffré : les valeurs chiffrées (cookies de Chromium,
//! champs de DuckDuckGo sous macOS, sessions chiffrées) sont signalées comme telles.

// Les lectures de tables passent par des n-uplets de colonnes, le temps de
// relier les lignes entre elles (visites et adresses, favoris et dossiers).
#![allow(clippy::type_complexity)]

mod apple;
mod cache;
mod chromium;
pub mod ese;
mod firefox;
mod ie;
pub mod locate;
pub mod plist;
mod snss;
mod urls;

pub use locate::{browser_folder, folder_browser, in_user_area, name_kind, survey, Origin, Survey};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::catalog::{fmt_time, Volume};
use crate::sig::{self, Category, Ident};

/// Au-delà, la lecture d'un fichier s'arrête et le dit.
pub const MAX_ENTRIES: usize = 2_000_000;

// ------------------------------------------------------------------ types

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Opera,
    OperaGx,
    Vivaldi,
    DuckDuckGo,
    /// Samsung Internet (Android), bâti sur Chromium.
    SamsungInternet,
    Chromium,
    Firefox,
    Tor,
    Safari,
    InternetExplorer,
    /// Raccourci Internet, cookies WebKit d'une autre application…
    Other,
}

impl Browser {
    pub fn label(self) -> &'static str {
        match self {
            Browser::Chrome => "Google Chrome",
            Browser::Edge => "Microsoft Edge",
            Browser::Brave => "Brave",
            Browser::Opera => "Opera",
            Browser::OperaGx => "Opera GX",
            Browser::Vivaldi => "Vivaldi",
            Browser::DuckDuckGo => "DuckDuckGo",
            Browser::SamsungInternet => "Samsung Internet",
            Browser::Chromium => "Chromium",
            Browser::Firefox => "Firefox",
            Browser::Tor => "Tor Browser",
            Browser::Safari => "Safari",
            Browser::InternetExplorer => tr!("Internet Explorer / Edge (ancien)", "Internet Explorer / Edge (old)"),
            Browser::Other => tr!("Autre", "Other"),
        }
    }
}

/// Ce qu'est le fichier : la base ou le document d'un navigateur.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Store {
    ChromiumHistory,
    ChromiumBookmarks,
    ChromiumFavicons,
    ChromiumCookies,
    ChromiumTopSites,
    ChromiumShortcuts,
    FirefoxPlaces,
    FirefoxFavicons,
    FirefoxCookies,
    FirefoxDownloads,
    FirefoxSession,
    FirefoxBookmarkBackup,
    SafariHistory,
    SafariHistoryPlist,
    SafariBookmarks,
    SafariDownloads,
    SafariFavicons,
    BinaryCookies,
    DuckDuckGoCoreData,
    WebCache,
    IndexDat,
    IeCookie,
    InternetShortcut,
    EdgeSpartan,
    /// Session de Chromium (SNSS) : onglets ouverts, ou récemment fermés.
    ChromiumSession,
    /// Dossier d'un cache de Chromium (par blocs ou « simple »).
    ChromiumCache,
    /// Dossier « cache2 » d'un profil de Firefox.
    FirefoxCache,
    /// Cache.db de WebKit (Safari, applications de macOS et d'iOS).
    WebKitCache,
    /// LastSession.plist, RecentlyClosedTabs.plist de Safari.
    SafariSession,
    /// SafariTabs.db, BrowserState.db (iOS), CloudTabs.db.
    SafariTabs,
    /// Onglets d'Internet Explorer gardés pour la restauration (Recovery).
    IeRecovery,
    /// Favoris exportés en HTML, au format Netscape (tous navigateurs).
    BookmarksHtml,
    /// Cookies au format Netscape (cookies.txt d'extensions, de curl, de wget…).
    CookiesTxt,
    /// Fichier d'aucun format connu, retrouvé à son nom : ses adresses sont relevées.
    NamedFile,
}

impl Store {
    /// Nom du type, tel que la table des signatures le connaît (`sig::TYPES`).
    pub fn type_name(self) -> &'static str {
        match self {
            Store::ChromiumHistory => "Historique Chromium",
            Store::ChromiumBookmarks => "Favoris Chromium",
            Store::ChromiumFavicons => "Favicons Chromium",
            Store::ChromiumCookies => "Cookies Chromium",
            Store::ChromiumTopSites => "Sites fréquents Chromium",
            Store::ChromiumShortcuts => "Raccourcis d'adresse Chromium",
            Store::FirefoxPlaces => "Historique et favoris Firefox",
            Store::FirefoxFavicons => "Favicons Firefox",
            Store::FirefoxCookies => "Cookies Firefox",
            Store::FirefoxDownloads => "Téléchargements Firefox (ancien)",
            Store::FirefoxSession => "Session Firefox",
            Store::FirefoxBookmarkBackup => "Sauvegarde des favoris Firefox",
            Store::SafariHistory => "Historique Safari",
            Store::SafariHistoryPlist => "Historique Safari (plist)",
            Store::SafariBookmarks => "Favoris Safari",
            Store::SafariDownloads => "Téléchargements Safari",
            Store::SafariFavicons => "Favicons Safari",
            Store::BinaryCookies => "Cookies WebKit (binarycookies)",
            Store::DuckDuckGoCoreData => "Base DuckDuckGo (macOS)",
            Store::WebCache => "WebCache IE / Edge (ESE)",
            Store::IndexDat => "Index IE (index.dat)",
            Store::IeCookie => "Cookie Internet Explorer",
            Store::InternetShortcut => "Raccourci Internet (.url)",
            Store::EdgeSpartan => "Favoris Edge ancien (spartan.edb)",
            Store::ChromiumSession => "Session Chromium (onglets)",
            Store::ChromiumCache => "Cache Chromium",
            Store::FirefoxCache => "Cache Firefox (cache2)",
            Store::WebKitCache => "Cache WebKit (Cache.db)",
            Store::SafariSession => "Session Safari (plist)",
            Store::SafariTabs => "Onglets Safari",
            Store::IeRecovery => "Onglets Internet Explorer (Recovery)",
            Store::BookmarksHtml => "Favoris exportés (HTML Netscape)",
            Store::CookiesTxt => "Cookies au format Netscape (cookies.txt)",
            Store::NamedFile => tr!("Fichier au nom évocateur (adresses relevées)", "File with a telling name (addresses collected)"),
        }
    }

    pub const ALL: [Store; 34] = [
        Store::ChromiumHistory,
        Store::ChromiumBookmarks,
        Store::ChromiumFavicons,
        Store::ChromiumCookies,
        Store::ChromiumTopSites,
        Store::ChromiumShortcuts,
        Store::FirefoxPlaces,
        Store::FirefoxFavicons,
        Store::FirefoxCookies,
        Store::FirefoxDownloads,
        Store::FirefoxSession,
        Store::FirefoxBookmarkBackup,
        Store::SafariHistory,
        Store::SafariHistoryPlist,
        Store::SafariBookmarks,
        Store::SafariDownloads,
        Store::SafariFavicons,
        Store::BinaryCookies,
        Store::DuckDuckGoCoreData,
        Store::WebCache,
        Store::IndexDat,
        Store::IeCookie,
        Store::InternetShortcut,
        Store::EdgeSpartan,
        Store::ChromiumSession,
        Store::ChromiumCache,
        Store::FirefoxCache,
        Store::WebKitCache,
        Store::SafariSession,
        Store::SafariTabs,
        Store::IeRecovery,
        Store::BookmarksHtml,
        Store::CookiesTxt,
        Store::NamedFile,
    ];

    /// Un fichier, de type connu de la table des signatures : ni un dossier
    /// de cache, ni un fichier retrouvé à son seul nom.
    pub fn is_file_type(self) -> bool {
        !matches!(self, Store::ChromiumCache | Store::FirefoxCache | Store::NamedFile)
    }

    /// Base SQLite : les fichiers rangés dans ses cellules s'extraient comme d'une autre base.
    pub fn is_sqlite(self) -> bool {
        self.format() == Format::Sqlite
    }

    /// Format du contenu, pour vérifier l'en-tête.
    fn format(self) -> Format {
        match self {
            Store::ChromiumHistory
            | Store::ChromiumFavicons
            | Store::ChromiumCookies
            | Store::ChromiumTopSites
            | Store::ChromiumShortcuts
            | Store::FirefoxPlaces
            | Store::FirefoxFavicons
            | Store::FirefoxCookies
            | Store::FirefoxDownloads
            | Store::SafariHistory
            | Store::SafariFavicons
            | Store::DuckDuckGoCoreData
            | Store::WebKitCache
            | Store::SafariTabs => Format::Sqlite,
            Store::ChromiumBookmarks => Format::Json,
            Store::FirefoxSession => Format::MozLz4,
            Store::FirefoxBookmarkBackup => Format::MozLz4OrJson,
            Store::SafariHistoryPlist | Store::SafariBookmarks | Store::SafariDownloads | Store::SafariSession => Format::Plist,
            Store::BinaryCookies => Format::BinaryCookies,
            Store::WebCache | Store::EdgeSpartan => Format::Ese,
            Store::IndexDat => Format::IndexDat,
            Store::IeCookie => Format::IeCookie,
            Store::InternetShortcut => Format::Shortcut,
            Store::ChromiumSession => Format::Snss,
            Store::ChromiumCache | Store::FirefoxCache | Store::NamedFile => Format::Any,
            Store::IeRecovery => Format::Ole,
            Store::BookmarksHtml => Format::NetscapeHtml,
            Store::CookiesTxt => Format::CookiesTxt,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Sqlite,
    Json,
    MozLz4,
    MozLz4OrJson,
    Plist,
    BinaryCookies,
    Ese,
    IndexDat,
    IeCookie,
    Shortcut,
    Snss,
    Ole,
    NetscapeHtml,
    CookiesTxt,
    /// Dossier, ou contenu quelconque.
    Any,
}

impl Format {
    fn accepts(self, head: &[u8]) -> bool {
        let text = || head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head).trim_ascii_start();
        match self {
            Format::Sqlite => head.starts_with(b"SQLite format 3\x00"),
            Format::Json => text().starts_with(b"{"),
            Format::MozLz4 => head.starts_with(b"mozLz40\x00"),
            Format::MozLz4OrJson => head.starts_with(b"mozLz40\x00") || text().starts_with(b"{"),
            Format::Plist => head.starts_with(b"bplist00") || text().starts_with(b"<?xml") || text().starts_with(b"<plist"),
            Format::BinaryCookies => head.starts_with(b"cook"),
            Format::Ese => head.get(4..8) == Some(&[0xEF, 0xCD, 0xAB, 0x89]),
            Format::IndexDat => head.starts_with(b"Client UrlCache MMF Ver "),
            Format::IeCookie => ie::looks_like_cookie(head),
            Format::Shortcut => {
                let lower = String::from_utf8_lossy(&head[..head.len().min(4096)]).to_ascii_lowercase();
                lower.contains("[internetshortcut]") || (head.len() > 2 && head[1] == 0 && sig::looks_utf16le(head))
            }
            Format::Snss => head.starts_with(b"SNSS"),
            Format::Ole => head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
            Format::NetscapeHtml => urls::is_netscape_bookmarks(head),
            Format::CookiesTxt => urls::is_cookies_txt(head),
            Format::Any => true,
        }
    }
}

/// Un fichier de navigateur reconnu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub browser: Browser,
    pub store: Store,
    /// Utilisateur du poste et profil du navigateur, quand le chemin les donne :
    /// « alice · Default ».
    pub profile: String,
    /// Où le fichier a été trouvé : emplacement habituel, copie dans un
    /// dossier du navigateur, ailleurs, ou à son seul nom.
    pub origin: Origin,
}

/// Nature d'un élément de navigation web.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Default)]
pub enum Kind {
    /// Une page visitée (historique).
    #[default]
    Visit,
    Bookmark,
    Download,
    Cookie,
    Favicon,
    /// Terme cherché depuis la barre d'adresse.
    Search,
    /// Onglet ouvert ou récemment fermé, gardé dans une session.
    Session,
    /// Adresse d'un objet mis en cache.
    Cache,
}

impl Kind {
    pub const ALL: [Kind; 8] = [Kind::Visit, Kind::Bookmark, Kind::Download, Kind::Cookie, Kind::Favicon, Kind::Search, Kind::Session, Kind::Cache];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Visit => tr!("Historique", "History"),
            Kind::Bookmark => tr!("Favori", "Bookmark"),
            Kind::Download => tr!("Téléchargement", "Download"),
            Kind::Cookie => "Cookie",
            Kind::Favicon => "Favicon",
            Kind::Search => tr!("Recherche", "Search"),
            Kind::Session => tr!("Onglet de session", "Session tab"),
            Kind::Cache => "Cache",
        }
    }

    pub fn plural(self) -> &'static str {
        match self {
            Kind::Visit => tr!("visites", "visits"),
            Kind::Bookmark => "favoris",
            Kind::Download => tr!("téléchargements", "downloads"),
            Kind::Cookie => "cookies",
            Kind::Favicon => "favicons",
            Kind::Search => tr!("recherches", "searches"),
            Kind::Session => tr!("onglets de session", "session tabs"),
            Kind::Cache => tr!("objets en cache", "cached objects"),
        }
    }
}

/// Un élément de navigation web.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub kind: Kind,
    /// Adresse : page visitée, favori, source du téléchargement, domaine du
    /// cookie, page du favicon.
    pub url: String,
    /// Titre de la page, nom du favori, nom du cookie, fichier téléchargé, terme cherché.
    pub title: String,
    /// Date principale, en secondes Unix (UTC) : visite, ajout du favori,
    /// début du téléchargement, création du cookie.
    pub time: Option<i64>,
    /// Le reste, déjà mis en forme : (libellé, valeur).
    pub fields: Vec<(&'static str, String)>,
    /// Image du favicon, telle que la base la garde.
    pub image: Option<Arc<[u8]>>,
}

impl Entry {
    /// Une date hors de la plage plausible (1990–2200) n'est pas prise pour la
    /// date de l'élément, mais elle n'est pas écartée : elle est gardée comme
    /// champ, car une valeur aberrante est elle-même un indice.
    fn new(kind: Kind, url: impl Into<String>, title: impl Into<String>, time: Option<i64>) -> Entry {
        let mut e = Entry { kind, url: url.into(), title: title.into(), ..Default::default() };
        match time {
            Some(t) if plausible(t) => e.time = Some(t),
            Some(t) => e.fields.push((tr!("Date hors plage", "Date out of range"), trf!("{} UTC (valeur brute hors de 1990–2200)", "{} UTC (raw value outside 1990–2200)", fmt_time(t)))),
            None => {}
        }
        e
    }

    /// Ajoute un champ s'il n'est pas vide.
    fn field(&mut self, label: &'static str, value: impl Into<String>) -> &mut Entry {
        let v = value.into();
        if !v.trim().is_empty() {
            self.fields.push((label, v));
        }
        self
    }

    /// Ajoute une date, mise en forme en UTC ; signalée si elle sort de la plage plausible.
    fn date(&mut self, label: &'static str, t: Option<i64>) -> &mut Entry {
        if let Some(t) = t {
            let note = if plausible(t) { "" } else { tr!(" (valeur brute hors de 1990–2200)", " (raw value outside 1990–2200)") };
            self.fields.push((label, format!("{} UTC{note}", fmt_time(t))));
        }
        self
    }

    /// Valeur d'un champ, par son libellé.
    pub fn get(&self, label: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.0 == label).map(|f| f.1.as_str())
    }
}

/// Ce que donne un fichier.
#[derive(Clone, Debug)]
pub struct Extract {
    pub artifact: Artifact,
    pub entries: Vec<Entry>,
    /// Anomalies, limites, valeurs chiffrées : ce que l'enquêteur doit savoir.
    pub notes: Vec<String>,
}

impl Extract {
    /// Résumé : « 1 204 visites, 37 favoris ».
    pub fn summary(&self) -> String {
        summarize(&self.entries)
    }
}

/// « 1 204 visites, 37 favoris », ou « aucun élément ».
pub fn summarize(entries: &[Entry]) -> String {
    let mut parts = Vec::new();
    for k in Kind::ALL {
        let n = entries.iter().filter(|e| e.kind == k).count();
        if n > 0 {
            parts.push(format!("{} {}", group(n), if n == 1 { k.label().to_lowercase() } else { k.plural().to_string() }));
        }
    }
    if parts.is_empty() {
        tr!("aucun élément", "no item").into()
    } else {
        parts.join(", ")
    }
}

/// 1204 → « 1 204 ».
fn group(n: usize) -> String {
    let sep = if crate::langue::anglais() { ',' } else { '\u{202F}' };
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------- dates

// Les conversions rendent la valeur telle quelle, même aberrante : c'est
// `Entry` qui décide si elle est plausible, et garde la valeur brute sinon.

/// Microsecondes depuis le 1er janvier 1601 (Chromium, WebKit sous Windows).
pub fn webkit_time(us: i64) -> Option<i64> {
    (us > 0).then(|| us / 1_000_000 - 11_644_473_600)
}

/// Microsecondes depuis 1970 (Firefox, « PRTime »).
pub fn pr_time(us: i64) -> Option<i64> {
    (us > 0).then_some(us / 1_000_000)
}

/// Secondes depuis le 1er janvier 2001 (Cocoa : Safari, Core Data).
pub fn cocoa_time(s: f64) -> Option<i64> {
    (s.is_finite() && s != 0.0 && s.abs() < 1e15).then(|| s as i64 + 978_307_200)
}

/// FILETIME : pas de 100 ns depuis 1601.
pub fn filetime(ft: u64) -> Option<i64> {
    crate::catalog::filetime_to_unix(ft)
}

/// Entre 1990 et 2200 : au-delà, la valeur n'est pas une date de cette nature.
pub fn plausible(t: i64) -> bool {
    (631_152_000..7_258_118_400).contains(&t)
}

// ---------------------------------------------------------- reconnaissance

/// Noms de fichiers qui peuvent être ceux d'un navigateur : un premier tri,
/// sans calculer le chemin, ni rien allouer (l'affichage le demande pour
/// chaque fichier d'une liste). Casse indifférente.
pub fn candidate_name(name: &str) -> bool {
    let n = name.as_bytes();
    let ends = |s: &str| n.len() >= s.len() && n[n.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes());
    let starts = |s: &str| n.len() >= s.len() && n[..s.len()].eq_ignore_ascii_case(s.as_bytes());
    CANDIDATES.iter().any(|c| n.eq_ignore_ascii_case(c.as_bytes()))
        || ends(".binarycookies")
        || starts("session_")
        || starts("tabs_")
        || ends(".url")
        || ends(".jsonlz4")
        || starts("upgrade.jsonlz4")
        || (ends(".sqlite") && !n.windows(4).any(|w| w.eq_ignore_ascii_case(b"-wal")))
        || ends(".cookie")
        || ends(".txt")
}

/// Noms exacts des fichiers de navigateur, en minuscules.
const CANDIDATES: &[&str] = &[
    "history",
    "favicons",
    "cookies",
    "bookmarks",
    "bookmarks.bak",
    "bookmarks.msbak",
    "current session",
    "last session",
    "current tabs",
    "last tabs",
    "lastsession.plist",
    "recentlyclosedtabs.plist",
    "safaritabs.db",
    "browserstate.db",
    "cloudtabs.db",
    "cache.db",
    "bookmarks.html",
    "bookmarks.htm",
    "favoris.html",
    "favorites.html",
    "top sites",
    "shortcuts",
    "places.sqlite",
    "favicons.sqlite",
    "cookies.sqlite",
    "downloads.sqlite",
    "sessionstore.jsonlz4",
    "recovery.jsonlz4",
    "recovery.baklz4",
    "previous.jsonlz4",
    "history.db",
    "history.plist",
    "bookmarks.plist",
    "downloads.plist",
    "favicons.db",
    "webcachev01.dat",
    "webcachev24.dat",
    "webcachev16.dat",
    "index.dat",
    "spartan.edb",
];

/// Reconnaît un fichier de navigateur à son chemin dans le volume
/// (« /Users/alice/AppData/Local/Google/Chrome/User Data/Default/History »)
/// et, s'il est fourni, à son en-tête. Sans en-tête (`head` vide), le chemin
/// seul décide.
pub fn recognize(path: &str, head: &[u8]) -> Option<Artifact> {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let mut parts: Vec<&str> = lower.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.pop()?;
    let parent = parts.last().copied().unwrap_or("");
    let has = |s: &str| lower.contains(s);
    let chromium = chromium_browser(&lower);
    let profile_dir = |p: &str| p == "default" || p.starts_with("profile ") || p == "guest profile" || p == "system profile";
    let in_profile = profile_dir(parent) || (parent == "network" && parts.len() >= 2 && profile_dir(parts[parts.len() - 2]));
    let gecko = gecko_path(&lower);
    let safari = has("/safari/") || has("com.apple.safari") || has("apple computer/safari") || has("mobilesafari");

    let store = match name {
        "history" if chromium.is_some() || in_profile => Store::ChromiumHistory,
        "favicons" if chromium.is_some() || in_profile => Store::ChromiumFavicons,
        "cookies" if chromium.is_some() || in_profile || has("/app_webview/") => Store::ChromiumCookies,
        "bookmarks" | "bookmarks.bak" | "bookmarks.msbak" if chromium.is_some() || in_profile => Store::ChromiumBookmarks,
        "current session" | "last session" | "current tabs" | "last tabs" if chromium.is_some() || in_profile => Store::ChromiumSession,
        n if parent == "sessions" && (n.starts_with("session_") || n.starts_with("tabs_")) => Store::ChromiumSession,
        "top sites" if chromium.is_some() || in_profile => Store::ChromiumTopSites,
        "shortcuts" if chromium.is_some() || in_profile => Store::ChromiumShortcuts,
        "places.sqlite" => Store::FirefoxPlaces,
        "favicons.sqlite" => Store::FirefoxFavicons,
        "cookies.sqlite" if gecko || parts.iter().any(|p| p.contains(".default")) => Store::FirefoxCookies,
        "downloads.sqlite" if gecko || parts.iter().any(|p| p.contains(".default")) => Store::FirefoxDownloads,
        n if gecko && (n.ends_with(".jsonlz4") || n.ends_with(".baklz4") || n.starts_with("upgrade.jsonlz4")) && parent != "bookmarkbackups" => {
            Store::FirefoxSession
        }
        n if parent == "bookmarkbackups" && (n.ends_with(".jsonlz4") || n.ends_with(".json")) => Store::FirefoxBookmarkBackup,
        "history.db" if safari => Store::SafariHistory,
        "history.plist" if safari => Store::SafariHistoryPlist,
        "bookmarks.plist" if safari => Store::SafariBookmarks,
        "downloads.plist" if safari => Store::SafariDownloads,
        "favicons.db" if has("favicon cache") || has("faviconcache") => Store::SafariFavicons,
        "lastsession.plist" | "recentlyclosedtabs.plist" if safari => Store::SafariSession,
        "safaritabs.db" | "browserstate.db" | "cloudtabs.db" if safari => Store::SafariTabs,
        "cache.db" if safari => Store::WebKitCache,
        "bookmarks.html" | "bookmarks.htm" | "favoris.html" | "favorites.html" => Store::BookmarksHtml,
        "cookies.txt" => Store::CookiesTxt,
        n if n.ends_with(".dat") && has("/internet explorer/recovery/") => Store::IeRecovery,
        n if n.ends_with(".binarycookies") => Store::BinaryCookies,
        n if has("com.duckduckgo.macos.browser") && n.ends_with(".sqlite") => Store::DuckDuckGoCoreData,
        "webcachev01.dat" | "webcachev24.dat" | "webcachev16.dat" => Store::WebCache,
        "spartan.edb" => Store::EdgeSpartan,
        "index.dat"
            if head.starts_with(b"Client UrlCache MMF Ver ")
                || has("history.ie5")
                || has("content.ie5")
                || has("/cookies/")
                || has("iedownloadhistory")
                || has("temporary internet files")
                || has("/microsoft/windows/history/")
                || has("/history/") =>
        {
            Store::IndexDat
        }
        n if (n.ends_with(".txt") || n.ends_with(".cookie")) && (parent == "cookies" || parent == "inetcookies" || parent == "low" && has("/inetcookies/")) => {
            Store::IeCookie
        }
        n if n.ends_with(".url") => Store::InternetShortcut,
        _ => return None,
    };
    if !head.is_empty() && !store.format().accepts(head) {
        return None;
    }
    // Un .txt de dossier « Cookies » sans en-tête lu : on ne l'affirme pas.
    if head.is_empty() && store == Store::IeCookie && !has("/microsoft/windows/") {
        return None;
    }
    let origin = if locate::in_user_area(&lower) { Origin::Usual } else { Origin::Elsewhere };
    Some(Artifact { browser: browser_of(store, &lower), store, profile: profile_of(path, store), origin })
}

/// Chemin d'un profil de Firefox (ou d'un dérivé : Tor Browser, Firefox pour Android), en minuscules.
fn gecko_path(lower: &str) -> bool {
    let has = |s: &str| lower.contains(s);
    has("mozilla/firefox") || has("/firefox/profiles/") || has("torbrowser") || has("tor browser") || has("tor-browser") || has("/.mozilla/") || has("org.mozilla.")
}

/// Reconnaît un fichier de navigateur du volume : à son chemin d'abord
/// (`recognize`), sinon à son contenu, d'après l'identification par signature
/// (bases SQLite à leurs tables, sessions jsonlz4 à leur JSON, index.dat et
/// cookies WebKit à leur signature). `head` : ses premiers octets (4 Kio).
///
/// Le navigateur se précise par le dossier le plus proche qui en porte le
/// nom (« Sauvegardes/Vivaldi/History »), et la provenance (`Origin`) dit si
/// le fichier est à l'emplacement habituel, dans un tel dossier ailleurs, ou
/// ailleurs encore. Un dossier de cache est reconnu comme tel (`recognize_dir`).
pub fn recognize_node(vol: &Volume, id: u32, head: &[u8]) -> Option<Artifact> {
    if vol.node(id).is_dir {
        return recognize_dir(vol, id);
    }
    let path = vol.catalog.path(id);
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let (mut a, by_path) = match recognize(&path, head) {
        Some(a) => (a, true),
        None => {
            if head.is_empty() {
                return None;
            }
            let store = store_of(&sig::identify_head_in(vol, id, head))?;
            if !store.format().accepts(head) {
                return None;
            }
            // Hors de son emplacement, le dossier parent n'est pas un profil : seul l'utilisateur est dit.
            (Artifact { browser: browser_of(store, &lower), store, profile: user_of(&path).unwrap_or_default(), origin: Origin::Elsewhere }, false)
        }
    };
    settle(vol, id, &mut a, &lower, by_path);
    Some(a)
}

/// Dossier d'un cache de navigateur : cache de Chromium (par blocs, ou
/// « simple » : Cache, Code Cache, caches des service workers), « cache2 » de
/// Firefox.
pub fn recognize_dir(vol: &Volume, id: u32) -> Option<Artifact> {
    let store = cache::dir_store(vol, id)?;
    let path = vol.catalog.path(id);
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let mut a = Artifact { browser: browser_of(store, &lower), store, profile: profile_of(&path, store), origin: Origin::Usual };
    settle(vol, id, &mut a, &lower, true);
    Some(a)
}

/// Navigateur et provenance d'un fichier reconnu, d'après le dossier nommé
/// d'après un navigateur le plus proche ; à défaut, le nom du fichier
/// lui-même peut nommer le navigateur (« chrome_favoris.html »,
/// « Edge_Backup.History »). Dans les deux cas, seulement si le chemin ne
/// disait que la famille, et si le format est de cette famille.
fn settle(vol: &Volume, id: u32, a: &mut Artifact, lower: &str, by_path: bool) {
    let folder = locate::browser_folder(vol, id);
    let own = || if vol.node(id).is_dir { None } else { folder_browser(stem(&vol.node(id).name)) };
    let hint = folder.map(|(_, b)| b).or_else(own);
    a.browser = locate::attribute(a.store, a.browser, hint.map(|b| (b, ""))).0;
    // Favoris exportés, cookies.txt : un format commun n'a pas d'emplacement habituel.
    let has_place = !matches!(a.store, Store::BookmarksHtml | Store::CookiesTxt | Store::NamedFile);
    a.origin = if a.store == Store::NamedFile {
        Origin::Name
    } else if by_path && has_place && locate::in_user_area(lower) {
        Origin::Usual
    } else if folder.is_some() {
        Origin::Folder
    } else {
        Origin::Elsewhere
    };
}

/// Nom sans son extension.
fn stem(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => name,
    }
}

/// Remarques sur la provenance d'un fichier lu : le dossier qui a nommé son
/// navigateur, ou le désaccord entre ce dossier et le format.
fn origin_notes(vol: &Volume, id: u32, a: &Artifact) -> Vec<String> {
    let mut out = Vec::new();
    let folder = locate::browser_folder(vol, id);
    if let Some((f, b)) = folder {
        let place = vol.catalog.path(f);
        if let (_, Some(n)) = locate::attribute(a.store, a.browser, Some((b, &place))) {
            out.push(n);
        }
        if a.origin == Origin::Folder {
            out.push(trf!(
                "Trouvé dans « {place} », dossier dont le nom désigne {}, hors de l'emplacement habituel du navigateur : copie, sauvegarde ou profil portable.", "Found in “{place}”, a folder whose name designates {}, outside the browser's usual location: copy, backup or portable profile.",
                b.label()
            ));
        }
    }
    if a.origin == Origin::Elsewhere {
        out.push(tr!("Hors de l'emplacement habituel du navigateur et hors d'un dossier qui en porte le nom : fichier déplacé, copié ou renommé, reconnu à son nom ou à son contenu.", "Outside the browser's usual location and outside a folder bearing its name: file moved, copied or renamed, recognized by its name or its content.").into());
    }
    out
}

/// Utilisateur du poste, d'après le dossier qui suit Users, home ou Documents and Settings.
fn user_of(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    let i = parts.iter().position(|p| p.eq_ignore_ascii_case("users") || p.eq_ignore_ascii_case("home") || p.eq_ignore_ascii_case("documents and settings"))?;
    parts.get(i + 1).map(|s| s.to_string())
}

/// Navigateur d'un fichier reconnu, d'après ce que son chemin (en minuscules) en dit.
fn browser_of(store: Store, lower: &str) -> Browser {
    let has = |s: &str| lower.contains(s);
    let chromium = chromium_browser(lower);
    match store {
        Store::ChromiumHistory
        | Store::ChromiumFavicons
        | Store::ChromiumCookies
        | Store::ChromiumBookmarks
        | Store::ChromiumTopSites
        | Store::ChromiumShortcuts
        | Store::ChromiumSession
        | Store::ChromiumCache => chromium.unwrap_or(Browser::Chromium),
        Store::FirefoxPlaces
        | Store::FirefoxFavicons
        | Store::FirefoxCookies
        | Store::FirefoxDownloads
        | Store::FirefoxSession
        | Store::FirefoxBookmarkBackup
        | Store::FirefoxCache => {
            if has("torbrowser") || has("tor browser") || has("tor-browser") {
                Browser::Tor
            } else {
                Browser::Firefox
            }
        }
        Store::SafariHistory
        | Store::SafariHistoryPlist
        | Store::SafariBookmarks
        | Store::SafariDownloads
        | Store::SafariFavicons
        | Store::SafariSession
        | Store::SafariTabs => Browser::Safari,
        Store::WebKitCache if has("safari") => Browser::Safari,
        Store::WebKitCache | Store::BookmarksHtml | Store::CookiesTxt | Store::NamedFile => Browser::Other,
        Store::BinaryCookies if has("duckduckgo") => Browser::DuckDuckGo,
        Store::BinaryCookies if has("com.apple.safari") || lower.ends_with("/library/cookies/cookies.binarycookies") => Browser::Safari,
        Store::BinaryCookies => Browser::Other,
        Store::DuckDuckGoCoreData => Browser::DuckDuckGo,
        Store::WebCache | Store::IndexDat | Store::IeCookie | Store::EdgeSpartan | Store::IeRecovery => Browser::InternetExplorer,
        Store::InternetShortcut if has("/favorites/") || has("/favoris/") => Browser::InternetExplorer,
        Store::InternetShortcut => Browser::Other,
    }
}

/// Navigateur de la famille Chromium, d'après le chemin (en minuscules).
fn chromium_browser(lower: &str) -> Option<Browser> {
    let has = |s: &str| lower.contains(s);
    Some(if has("bravesoftware") || has("brave-browser") || has("com.brave.browser") {
        Browser::Brave
    } else if has("com.sec.android.app.sbrowser") || has("/app_sbrowser/") {
        Browser::SamsungInternet
    } else if has("microsoft/edge") || has("microsoft edge") || has("microsoft-edge") || has("com.microsoft.emmx") {
        Browser::Edge
    } else if has("opera gx") || has("operagx") {
        Browser::OperaGx
    } else if has("opera software") || has("com.operasoftware") || has("/opera/") || has("/.config/opera") || has("com.opera.browser") {
        Browser::Opera
    } else if has("duckduckgo") {
        Browser::DuckDuckGo
    } else if has("vivaldi") {
        Browser::Vivaldi
    } else if has("google/chrome") || has("google-chrome") || has("com.android.chrome") || has("/chrome/user data") {
        Browser::Chrome
    } else if has("chromium") || has("/user data/") || has("ebwebview") || has("/app_chrome/") {
        Browser::Chromium
    } else {
        return None;
    })
}

/// « alice · Default » : l'utilisateur du poste (dossier sous Users, home ou
/// Documents and Settings) et le profil du navigateur.
fn profile_of(path: &str, store: Store) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    let lower: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    let user = lower.iter().position(|p| p == "users" || p == "home" || p == "documents and settings").and_then(|i| parts.get(i + 1)).map(|s| s.to_string());
    let dir = |back: usize| parts.len().checked_sub(back + 1).and_then(|i| parts.get(i)).map(|s| s.to_string());
    let profile = match store {
        Store::ChromiumHistory
        | Store::ChromiumFavicons
        | Store::ChromiumBookmarks
        | Store::ChromiumTopSites
        | Store::ChromiumShortcuts
        | Store::ChromiumCookies => {
            let p = dir(1).unwrap_or_default();
            if p.eq_ignore_ascii_case("network") {
                dir(2)
            } else {
                Some(p)
            }
        }
        Store::FirefoxPlaces | Store::FirefoxFavicons | Store::FirefoxCookies | Store::FirefoxDownloads => dir(1),
        Store::FirefoxSession | Store::FirefoxBookmarkBackup => {
            let p = dir(1).unwrap_or_default();
            if p.eq_ignore_ascii_case("sessionstore-backups") || p.eq_ignore_ascii_case("bookmarkbackups") {
                dir(2)
            } else {
                Some(p)
            }
        }
        Store::ChromiumSession => {
            let p = dir(1).unwrap_or_default();
            if p.eq_ignore_ascii_case("sessions") {
                dir(2)
            } else {
                Some(p)
            }
        }
        // Le chemin est celui du dossier du cache : le profil est le dossier qui le contient.
        Store::ChromiumCache => {
            let k = lower.iter().rposition(|p| matches!(p.as_str(), "cache" | "code cache" | "service worker" | "media cache" | "application cache" | "gpucache"));
            k.and_then(|k| k.checked_sub(1)).and_then(|i| parts.get(i)).map(|s| s.to_string())
        }
        Store::FirefoxCache => {
            let k = lower.iter().rposition(|p| p == "cache2").unwrap_or(parts.len().saturating_sub(1));
            k.checked_sub(1).and_then(|i| parts.get(i)).map(|s| s.to_string())
        }
        // Cache.db d'une application : le dossier de l'application (« com.apple.Safari »).
        Store::WebKitCache => dir(1),
        _ => None,
    };
    let mut out: Vec<String> = Vec::new();
    if let Some(u) = user {
        out.push(u);
    }
    if let Some(p) = profile.filter(|p| !p.is_empty() && Some(p.as_str()) != out.first().map(|s| s.as_str())) {
        out.push(p);
    }
    out.join(" · ")
}

/// Type et catégorie d'un fichier de navigateur reconnu : remplace ce que la
/// signature seule a trouvé (une base SQLite, un JSON…). `ident` est rendu
/// tel quel si le fichier n'en est pas un.
pub fn refine(ident: Ident, path: &str, head: &[u8]) -> Ident {
    match recognize(path, head).and_then(|a| sig::by_name(a.store.type_name())) {
        Some(t) => Ident { ftype: Some(t), category: Category::Browser, by_content: ident.by_content, mismatch: false, encrypted_hint: false },
        None => ident,
    }
}

/// Le fichier est-il un élément de navigation web reconnu, d'après son type ?
pub fn store_of(ident: &Ident) -> Option<Store> {
    let name = ident.type_name();
    Store::ALL.into_iter().find(|s| s.type_name() == name)
}

// --------------------------------------------------------------- extraction

/// Tire les éléments de navigation web d'un fichier du volume, ou d'un
/// dossier de cache. Les fichiers voisins utiles sont lus aussi : journal WAL
/// d'une base SQLite, images du cache de favicons de Safari, fichiers d'un
/// cache.
pub fn extract(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool) -> Result<Extract, String> {
    if vol.node(id).is_dir {
        let a = recognize_dir(vol, id).ok_or(tr!("ce dossier n'est pas un cache de navigateur reconnu", "this folder is not a recognized browser cache"))?;
        return read_store(vol, id, a, cancel);
    }
    let head = vol.read_head(id, 4096).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    let artifact = recognize_node(vol, id, &head).ok_or(tr!("ce fichier n'est pas reconnu comme un fichier de navigateur", "this file is not recognized as a browser file"))?;
    read_store(vol, id, artifact, cancel)
}

/// Examine une piste du tri (`survey`) : fichier de navigateur reconnu (à son
/// chemin ou à son contenu), dossier de cache, ou fichier au nom évocateur
/// dont les adresses sont relevées. `Ok(None)` : rien de cela, sans erreur.
/// `Err` : fichier reconnu mais illisible.
pub fn examine(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool) -> Result<Option<Extract>, String> {
    let node = vol.node(id);
    if node.is_dir {
        let Some(a) = recognize_dir(vol, id) else { return Ok(None) };
        let x = read_store(vol, id, a, cancel)?;
        return Ok((!x.entries.is_empty()).then_some(x));
    }
    let path = vol.catalog.path(id);
    let head = match vol.read_head(id, 4096) {
        Ok(h) => h,
        // Illisible : une erreur seulement si le chemin ou le nom l'annonçait comme un fichier de navigateur.
        Err(e) if recognize(&path, &[]).is_some() || name_kind(&node.name).is_some() => return Err(trf!("lecture impossible : {e}", "cannot read: {e}")),
        Err(_) => return Ok(None),
    };
    if let Some(a) = recognize_node(vol, id, &head) {
        return read_store(vol, id, a, cancel).map(Some);
    }
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let Some(kind) = locate::named_lead(&node.name, &lower) else { return Ok(None) };
    urls::named(vol, id, &head, kind, cancel)
}

/// Lit un fichier (ou un dossier de cache) reconnu.
fn read_store(vol: &Arc<Volume>, id: u32, artifact: Artifact, cancel: &AtomicBool) -> Result<Extract, String> {
    let path = vol.catalog.path(id);
    let name = vol.node(id).name.clone();
    let mut out = Extract { artifact: artifact.clone(), entries: Vec::new(), notes: origin_notes(vol, id, &artifact) };
    let res = match artifact.store {
        Store::ChromiumHistory => chromium::history(vol, id, cancel, &mut out),
        Store::ChromiumFavicons => chromium::favicons(vol, id, cancel, &mut out),
        Store::ChromiumCookies => chromium::cookies(vol, id, cancel, &mut out),
        Store::ChromiumBookmarks => chromium::bookmarks(&read_all(vol, id)?, &mut out),
        Store::ChromiumTopSites => chromium::top_sites(vol, id, cancel, &mut out),
        Store::ChromiumShortcuts => chromium::shortcuts(vol, id, cancel, &mut out),
        Store::ChromiumSession => snss::session(&read_all(vol, id)?, &name, &mut out),
        Store::ChromiumCache => cache::chromium(vol, id, cancel, &mut out),
        Store::FirefoxPlaces => firefox::places(vol, id, cancel, &mut out),
        Store::FirefoxFavicons => firefox::favicons(vol, id, cancel, &mut out),
        Store::FirefoxCookies => firefox::cookies(vol, id, cancel, &mut out),
        Store::FirefoxDownloads => firefox::old_downloads(vol, id, cancel, &mut out),
        Store::FirefoxSession => firefox::session(&read_all(vol, id)?, &mut out),
        Store::FirefoxBookmarkBackup => firefox::bookmark_backup(&read_all(vol, id)?, &mut out),
        Store::FirefoxCache => cache::firefox(vol, id, cancel, &mut out),
        Store::SafariHistory => apple::history_db(vol, id, cancel, &mut out),
        Store::SafariHistoryPlist => apple::history_plist(&read_all(vol, id)?, &mut out),
        Store::SafariBookmarks => apple::bookmarks(&read_all(vol, id)?, &mut out),
        Store::SafariDownloads => apple::downloads(&read_all(vol, id)?, &mut out),
        Store::SafariFavicons => apple::favicons(vol, id, cancel, &mut out),
        Store::SafariSession => apple::session_plist(&read_all(vol, id)?, &name, &mut out),
        Store::SafariTabs => apple::tabs_db(vol, id, cancel, &mut out),
        Store::BinaryCookies => apple::binary_cookies(&read_all(vol, id)?, &mut out),
        Store::DuckDuckGoCoreData => apple::duckduckgo(vol, id, cancel, &mut out),
        Store::WebKitCache => cache::webkit(vol, id, cancel, &mut out),
        Store::WebCache => ie::webcache(vol, id, cancel, &mut out),
        Store::EdgeSpartan => ie::spartan(vol, id, cancel, &mut out),
        Store::IndexDat => ie::index_dat(&read_all(vol, id)?, &path, &mut out),
        Store::IeCookie => ie::cookie_file(&read_all(vol, id)?, &mut out),
        Store::IeRecovery => urls::ie_recovery(&read_all(vol, id)?, &path, &mut out),
        Store::InternetShortcut => ie::shortcut(&read_all(vol, id)?, &path, vol.node(id).modified.or(vol.node(id).created), &mut out),
        Store::BookmarksHtml => urls::netscape_bookmarks(&read_all(vol, id)?, &mut out),
        Store::CookiesTxt => urls::cookies_txt(&read_all(vol, id)?, &mut out),
        Store::NamedFile => {
            let kind = name_kind(&name).unwrap_or(Kind::Visit);
            urls::scrape_into(vol, id, kind, &mut out)
        }
    };
    if cancel.load(Ordering::Relaxed) {
        return Err(tr!("interrompu", "interrupted").into());
    }
    res?;
    if out.entries.len() >= MAX_ENTRIES {
        out.entries.truncate(MAX_ENTRIES);
        out.notes.push(trf!("plus de {} éléments : lecture arrêtée", "more than {} items: reading stopped", group(MAX_ENTRIES)));
    }
    Ok(out)
}

/// Au-delà, un fichier qui se lit en entier (JSON, plist, index.dat) est refusé.
const READ_ALL_MAX: u64 = 512 << 20;

fn read_all(vol: &Volume, id: u32) -> Result<Vec<u8>, String> {
    let len = vol.data_len(id);
    if len > READ_ALL_MAX {
        return Err(trf!("fichier trop gros pour être lu en mémoire ({len} octets)", "file too large to be read in memory ({len} bytes)"));
    }
    vol.read_head(id, len as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))
}

/// Ajoute une note, sans doublon.
fn note(out: &mut Extract, s: impl Into<String>) {
    let s = s.into();
    if !out.notes.contains(&s) {
        out.notes.push(s);
    }
}

/// Reporte les anomalies d'une lecture de base dans les notes.
fn absorb(out: &mut Extract, notes: Vec<String>) {
    for n in notes {
        note(out, n);
    }
}

/// « https://exemple.fr/chemin » → « exemple.fr ».
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    rest
}

/// Octets d'une image reconnue à sa signature (PNG, JPEG, ICO, GIF…).
fn is_image(b: &[u8]) -> bool {
    sig::identify(&b[..b.len().min(4096)], "").category == Category::Image
}

/// Valeurs « Oui » / rien pour un drapeau.
fn yes(b: bool) -> &'static str {
    if b {
        tr!("oui", "yes")
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le premier tri par le nom, sans allocation, rend ce que rendait la
    /// comparaison sur le nom passé en minuscules.
    #[test]
    fn noms_candidats_casse_indifferente() {
        let old = |name: &str| {
            let n = name.to_ascii_lowercase();
            CANDIDATES.contains(&n.as_str())
                || n.ends_with(".binarycookies")
                || n.starts_with("session_")
                || n.starts_with("tabs_")
                || n.ends_with(".url")
                || n.ends_with(".jsonlz4")
                || n.starts_with("upgrade.jsonlz4")
                || (n.ends_with(".sqlite") && !n.contains("-wal"))
                || n.ends_with(".cookie")
                || n.ends_with(".txt")
        };
        let mut names: Vec<String> = CANDIDATES.iter().flat_map(|c| [c.to_string(), c.to_uppercase(), format!("x{c}"), format!("{c}x")]).collect();
        names.extend(
            ["places.sqlite-wal", "PLACES.SQLITE-WAL", "Places.sqlite", "a-WAL.sqlite", "Session_123", "TABS_1", "notes.TXT", "été.txt", "Été", "x.Cookie", "rien", "", "é", "upgrade.jsonlz4-2024"]
                .map(String::from),
        );
        for n in &names {
            assert_eq!(candidate_name(n), old(n), "{n:?}");
        }
        assert!(candidate_name("History") && candidate_name("COOKIES") && !candidate_name("histoire"));
    }

    #[test]
    fn reconnaissance_par_chemin() {
        let a = recognize("/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Chrome, Store::ChromiumHistory));
        assert_eq!(a.profile, "alice · Default");
        let a = recognize("/Users/bob/AppData/Local/BraveSoftware/Brave-Browser/User Data/Profile 1/Network/Cookies", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Brave, Store::ChromiumCookies));
        assert_eq!(a.profile, "bob · Profile 1");
        let a = recognize("/Users/c/AppData/Roaming/Opera Software/Opera Stable/Default/Bookmarks", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Opera, Store::ChromiumBookmarks));
        let a = recognize("/Users/c/AppData/Roaming/Opera Software/Opera GX Stable/History", &[]).unwrap();
        assert_eq!(a.browser, Browser::OperaGx);
        let a = recognize("/Users/d/AppData/Local/Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView/Default/History", &[]).unwrap();
        assert_eq!(a.browser, Browser::DuckDuckGo);
        let a = recognize("/Users/e/AppData/Local/Microsoft/Edge/User Data/Default/Favicons", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Edge, Store::ChromiumFavicons));
        let a = recognize("/home/f/.config/google-chrome/Default/History", &[]).unwrap();
        assert_eq!((a.browser, a.profile.as_str()), (Browser::Chrome, "f · Default"));
        let a = recognize("/Users/g/Library/Application Support/Firefox/Profiles/x1y2.default-release/places.sqlite", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Firefox, Store::FirefoxPlaces));
        assert_eq!(a.profile, "g · x1y2.default-release");
        let a = recognize("/Users/h/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite", &[]).unwrap();
        assert_eq!(a.browser, Browser::Tor);
        let a = recognize("/Users/h/AppData/Roaming/Mozilla/Firefox/Profiles/a.default/sessionstore-backups/recovery.jsonlz4", &[]).unwrap();
        assert_eq!((a.store, a.profile.as_str()), (Store::FirefoxSession, "h · a.default"));
        let a = recognize("/Users/i/Library/Safari/History.db", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Safari, Store::SafariHistory));
        let a = recognize("/Users/i/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::Safari, Store::BinaryCookies));
        let a = recognize("/Users/i/Library/Safari/Favicon Cache/favicons.db", &[]).unwrap();
        assert_eq!(a.store, Store::SafariFavicons);
        let a = recognize("/Users/j/Library/Containers/com.duckduckgo.macos.browser/Data/Library/Application Support/Database.sqlite", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::DuckDuckGo, Store::DuckDuckGoCoreData));
        let a = recognize("/Users/k/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::InternetExplorer, Store::WebCache));
        let a = recognize("/Documents and Settings/l/Local Settings/History/History.IE5/index.dat", &[]).unwrap();
        assert_eq!((a.store, a.profile.as_str()), (Store::IndexDat, "l"));
        let a = recognize("/Users/m/Favorites/Liens/Bing.url", &[]).unwrap();
        assert_eq!((a.browser, a.store), (Browser::InternetExplorer, Store::InternetShortcut));
        let a = recognize("/Users/m/AppData/Local/Microsoft/Windows/INetCookies/ABC123.cookie", &[]).unwrap();
        assert_eq!(a.store, Store::IeCookie);
        // Noms courants hors d'un navigateur : rien.
        assert!(recognize("/Users/n/Documents/History", &[]).is_none());
        assert!(recognize("/Users/n/Documents/notes.txt", &[]).is_none());
        assert!(recognize("/var/log/index.dat", &[]).is_none());
        // L'en-tête doit aller avec le format attendu.
        assert!(recognize("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History", b"PK\x03\x04").is_none());
        assert!(recognize("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History", b"SQLite format 3\x00").is_some());
    }

    #[test]
    fn dates() {
        // 13 300 000 000 s depuis 1601, moins 11 644 473 600 : 1 655 526 400 en temps Unix.
        assert_eq!(webkit_time(13_300_000_000_000_000).map(fmt_time).unwrap(), "2022-06-18 04:26:40");
        assert_eq!(pr_time(1_700_000_000_000_000), Some(1_700_000_000));
        assert_eq!(cocoa_time(700_000_000.5), Some(1_678_307_200));
        assert_eq!(webkit_time(0), None);
        assert_eq!(host_of("https://user@exemple.fr:8080/a?b"), "exemple.fr:8080");
    }
}

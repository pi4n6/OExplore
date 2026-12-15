//! Safari (et WebKit) : History.db, History.plist, Bookmarks.plist,
//! Downloads.plist, Favicon Cache, Cookies.binarycookies, onglets
//! (LastSession.plist, RecentlyClosedTabs.plist, SafariTabs.db,
//! BrowserState.db, CloudTabs.db) ; DuckDuckGo sous macOS. Les dates sont en
//! secondes depuis le 1er janvier 2001.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::plist::{self, Plist};
use super::{absorb, cocoa_time, note, yes, Entry, Extract, Kind, MAX_ENTRIES};
use crate::catalog::{fmt_size, Volume};
use crate::container::sqlite::{with_db, Value};

fn int(v: &Value) -> i64 {
    v.int().unwrap_or(0)
}

/// History.db : adresses (history_items), visites (history_visits) et
/// adresses effacées de l'historique (history_tombstones).
pub(super) fn history_db(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let mut items: HashMap<i64, (String, i64)> = HashMap::new();
        db.rows("history_items", &["id", "url", "visit_count"], &mut |v| {
            items.insert(int(&v[0]), (v[1].text(), int(&v[2])));
            true
        })?;
        let mut visits: Vec<(i64, i64, f64, String, i64, i64, i64, i64, i64)> = Vec::new();
        db.rows(
            "history_visits",
            &["id", "history_item", "visit_time", "title", "load_successful", "redirect_source", "redirect_destination", "origin", "http_non_get"],
            &mut |v| {
                visits.push((
                    int(&v[0]),
                    int(&v[1]),
                    v[2].real().unwrap_or(0.0),
                    v[3].text(),
                    v[4].int().unwrap_or(1),
                    int(&v[5]),
                    int(&v[6]),
                    int(&v[7]),
                    int(&v[8]),
                ));
                visits.len() < MAX_ENTRIES
            },
        )?;
        let item_of_visit: HashMap<i64, i64> = visits.iter().map(|v| (v.0, v.1)).collect();
        let url_of = |visit: i64| item_of_visit.get(&visit).and_then(|i| items.get(i)).map(|i| i.0.clone());
        let mut synced = 0usize;
        for (_, item, time, title, ok, from, to, origin, non_get) in &visits {
            let (url, count) = items.get(item).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Visit, url, title.clone(), cocoa_time(*time));
            if *ok == 0 {
                e.field(tr!("Chargement", "Loading"), tr!("échec", "failed"));
            }
            if *from != 0 {
                e.field(tr!("Redirigée depuis", "Redirected from"), url_of(*from).unwrap_or_default());
            }
            if *to != 0 {
                e.field(tr!("Redirigée vers", "Redirected to"), url_of(*to).unwrap_or_default());
            }
            if *non_get != 0 {
                e.field(tr!("Requête", "Request"), tr!("autre que GET (formulaire envoyé)", "other than GET (form submitted)"));
            }
            if *origin == 1 {
                synced += 1;
                e.field(tr!("Origine", "Origin"), tr!("autre appareil, synchronisée par iCloud", "other device, synchronized by iCloud"));
            }
            e.field(tr!("Visites de l'adresse", "Visits of the address"), count.to_string());
            out.entries.push(e);
        }
        // Adresses effacées par l'utilisateur : gardées pour propager l'effacement aux autres appareils.
        db.rows("history_tombstones", &["url", "start_time", "end_time"], &mut |v| {
            let mut e = Entry::new(Kind::Visit, v[0].text(), "", cocoa_time(v[2].real().unwrap_or(0.0)));
            e.field(tr!("Effacée de l'historique", "Deleted from history"), tr!("oui : l'adresse a été supprimée par l'utilisateur, seule sa trace demeure", "yes: the address was deleted by the user, only its trace remains"));
            e.date(tr!("Période effacée, début", "Erased period, start"), cocoa_time(v[1].real().unwrap_or(0.0)));
            out.entries.push(e);
            true
        })?;
        if synced > 0 {
            note(out, trf!("{synced} visite(s) proviennent d'un autre appareil (synchronisation iCloud), pas de ce poste.", "{synced} visit(s) come from another device (iCloud synchronization), not from this computer."));
        }
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

/// History.plist (Safari 7 et antérieurs, Safari pour Windows).
pub(super) fn history_plist(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let p = plist::parse(data)?;
    for item in p.get("WebHistoryDates").map(Plist::array).unwrap_or_default() {
        let url = item.get("").and_then(Plist::str).unwrap_or_default();
        let title = item.get("title").and_then(Plist::str).unwrap_or_default();
        let mut e = Entry::new(Kind::Visit, url, title, item.get("lastVisitedDate").and_then(Plist::date).and_then(cocoa_time));
        e.field(tr!("Visites de l'adresse", "Visits of the address"), item.get("visitCount").and_then(Plist::int).map(|n| n.to_string()).unwrap_or_default());
        let redirects: Vec<&str> = item.get("redirectURLs").map(Plist::array).unwrap_or_default().iter().filter_map(Plist::str).collect();
        if !redirects.is_empty() {
            e.field(tr!("Redirigée vers", "Redirected to"), redirects.join(" → "));
        }
        out.entries.push(e);
    }
    Ok(())
}

/// Bookmarks.plist : favoris, et liste de lecture.
pub(super) fn bookmarks(data: &[u8], out: &mut Extract) -> Result<(), String> {
    fn walk(node: &Plist, folder: &str, depth: usize, out: &mut Extract) {
        if depth > 64 || out.entries.len() >= MAX_ENTRIES {
            return;
        }
        match node.get("WebBookmarkType").and_then(Plist::str) {
            Some("WebBookmarkTypeLeaf") => {
                let url = node.get("URLString").and_then(Plist::str).unwrap_or_default();
                let title = node.get("URIDictionary").and_then(|d| d.get("title")).and_then(Plist::str).unwrap_or_default();
                let reading = node.get("ReadingList");
                let mut e = Entry::new(Kind::Bookmark, url, title, reading.and_then(|r| r.get("DateAdded")).and_then(Plist::date).and_then(cocoa_time));
                e.field(tr!("Dossier", "Folder"), folder);
                if let Some(r) = reading {
                    e.date(tr!("Dernière lecture", "Last read"), r.get("DateLastViewed").and_then(Plist::date).and_then(cocoa_time));
                    e.field(tr!("Aperçu", "Preview"), r.get("PreviewText").and_then(Plist::str).unwrap_or_default());
                }
                out.entries.push(e);
            }
            _ => {
                let title = node.get("Title").and_then(Plist::str).unwrap_or_default();
                let name = match title {
                    "BookmarksBar" => tr!("Barre des favoris", "Favorites bar"),
                    "BookmarksMenu" => tr!("Menu des favoris", "Favorites menu"),
                    "com.apple.ReadingList" => tr!("Liste de lecture", "Reading list"),
                    t => t,
                };
                let here = match (folder.is_empty(), name.is_empty()) {
                    (_, true) => folder.to_string(),
                    (true, false) => name.to_string(),
                    (false, false) => format!("{folder} › {name}"),
                };
                for c in node.get("Children").map(Plist::array).unwrap_or_default() {
                    walk(c, &here, depth + 1, out);
                }
            }
        }
    }
    walk(&plist::parse(data)?, "", 0, out);
    Ok(())
}

/// Downloads.plist.
pub(super) fn downloads(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let p = plist::parse(data)?;
    for d in p.get("DownloadHistory").map(Plist::array).unwrap_or_default() {
        let s = |k: &str| d.get(k).and_then(Plist::str).unwrap_or_default().to_string();
        let date = |k: &str| d.get(k).and_then(Plist::date).and_then(cocoa_time);
        let mut e = Entry::new(Kind::Download, s("DownloadEntryURL"), s("DownloadEntryPath"), date("DownloadEntryDateAddedKey"));
        e.date(tr!("Fin", "End"), date("DownloadEntryDateFinishedKey"));
        let total = d.get("DownloadEntryProgressTotalToLoad").and_then(Plist::int).unwrap_or(0);
        let got = d.get("DownloadEntryProgressBytesSoFar").and_then(Plist::int).unwrap_or(0);
        if total > 0 {
            e.field(tr!("Taille", "Size"), trf!("{} ({total} octets)", "{} ({total} bytes)", fmt_size(total as u64)));
        }
        if got != total {
            e.field(tr!("Reçu", "Received"), trf!("{got} octets", "{got} bytes"));
        }
        e.field(tr!("Retiré de la liste une fois fini", "Removed from the list once finished"), yes(matches!(d.get("DownloadEntryRemoveWhenDoneKey"), Some(Plist::Bool(true)))));
        e.field(tr!("Identifiant", "Identifier"), s("DownloadEntryIdentifier"));
        out.entries.push(e);
    }
    Ok(())
}

/// Favicon Cache/favicons.db : pages (page_url), icônes (icon_info) ; les
/// images sont des fichiers du dossier « favicons » voisin.
pub(super) fn favicons(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    // Images voisines, par nom de fichier en majuscules.
    let mut images: HashMap<String, u32> = HashMap::new();
    let parent = vol.node(id).parent;
    for &c in vol.catalog.children(parent) {
        if vol.node(c).is_dir && vol.node(c).name.eq_ignore_ascii_case("favicons") {
            for &f in vol.catalog.children(c) {
                images.insert(vol.node(f).name.to_ascii_uppercase(), f);
            }
        }
    }
    let read = |name: &str| -> Option<Arc<[u8]>> {
        let f = *images.get(&name.to_ascii_uppercase())?;
        (vol.data_len(f) <= 1 << 20).then(|| vol.read_head(f, 1 << 20).ok().map(Arc::from)).flatten()
    };
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let mut icons: HashMap<String, (String, f64, i64)> = HashMap::new();
        db.rows("icon_info", &["uuid", "url", "timestamp", "width"], &mut |v| {
            icons.insert(v[0].text(), (v[1].text(), v[2].real().unwrap_or(0.0), int(&v[3])));
            true
        })?;
        db.rows("page_url", &["uuid", "url"], &mut |v| {
            let uuid = v[0].text();
            let (icon, time, width) = icons.get(&uuid).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Favicon, v[1].text(), icon.clone(), cocoa_time(time));
            e.field(tr!("Icône", "Icon"), icon);
            if width > 0 {
                e.field(tr!("Taille", "Size"), trf!("{width}×{width} px", "{width}×{width} px"));
            }
            e.image = read(&uuid);
            out.entries.push(e);
            out.entries.len() < MAX_ENTRIES
        })?;
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

/// Cookies.binarycookies (Safari, et les applications qui utilisent WebKit).
pub(super) fn binary_cookies(data: &[u8], out: &mut Extract) -> Result<(), String> {
    if !data.starts_with(b"cook") || data.len() < 8 {
        return Err(tr!("en-tête « cook » absent", "“cook” header missing").into());
    }
    let be32 = |at: usize| data.get(at..at + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
    let pages = be32(4).ok_or(tr!("en-tête tronqué", "truncated header"))? as usize;
    if pages > 1 << 20 {
        return Err(trf!("nombre de pages incohérent ({pages})", "inconsistent number of pages ({pages})"));
    }
    let mut at = 8 + 4 * pages;
    for p in 0..pages {
        let size = be32(8 + 4 * p).ok_or(tr!("table des pages tronquée", "truncated page table"))? as usize;
        let page = data.get(at..at.saturating_add(size)).ok_or(tr!("page hors du fichier", "page outside the file"))?;
        at += size;
        if let Err(e) = cookie_page(page, out) {
            note(out, trf!("page {} : {e}", "page {}: {e}", p + 1));
        }
    }
    Ok(())
}

fn cookie_page(page: &[u8], out: &mut Extract) -> Result<(), String> {
    let le32 = |b: &[u8], at: usize| b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let le64f = |b: &[u8], at: usize| b.get(at..at + 8).map(|s| f64::from_le_bytes(s.try_into().unwrap_or([0; 8])));
    if page.get(..4) != Some(&[0, 0, 1, 0]) {
        return Err(tr!("en-tête de page inattendu", "unexpected page header").into());
    }
    let n = le32(page, 4).ok_or(tr!("page tronquée", "truncated page"))? as usize;
    for i in 0..n.min(1 << 16) {
        let off = le32(page, 8 + 4 * i).ok_or(tr!("table des cookies tronquée", "truncated cookie table"))? as usize;
        let size = le32(page, off).ok_or(tr!("cookie hors de la page", "cookie outside the page"))? as usize;
        let rec = page.get(off..off.saturating_add(size)).ok_or(tr!("cookie tronqué", "truncated cookie"))?;
        if rec.len() < 56 {
            continue;
        }
        let flags = le32(rec, 8).unwrap_or(0);
        let text = |field: usize| -> String {
            let o = le32(rec, field).unwrap_or(0) as usize;
            if o == 0 || o >= rec.len() {
                return String::new();
            }
            let s = &rec[o..];
            String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]).into_owned()
        };
        let (domain, name, path, value) = (text(16), text(20), text(24), text(28));
        let mut e = Entry::new(Kind::Cookie, format!("{domain}{path}"), name, le64f(rec, 48).and_then(cocoa_time));
        e.field(tr!("Valeur", "Value"), value);
        e.field(tr!("Domaine", "Domain"), domain);
        e.field(tr!("Chemin", "Path"), path);
        e.date("Expire", le64f(rec, 40).and_then(cocoa_time));
        e.field(tr!("Sécurisé (HTTPS)", "Secure (HTTPS)"), yes(flags & 1 != 0));
        e.field("HttpOnly", yes(flags & 4 != 0));
        e.field(
            "SameSite",
            match (flags >> 3) & 7 {
                5 => "Lax",
                7 => "Strict",
                _ => "",
            },
        );
        out.entries.push(e);
    }
    Ok(())
}

/// Bases Core Data de DuckDuckGo sous macOS (historique, favoris, favicons).
/// Les noms de tables et de colonnes viennent du modèle de l'application ;
/// on les reconnaît à leur nom plutôt que de les figer. Les adresses et les
/// titres sont chiffrés par l'application (clé dans le trousseau) : seules
/// les dates et les compteurs se lisent alors.
pub(super) fn duckduckgo(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let encrypted = std::cell::Cell::new(0usize);
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        for table in db.table_names() {
            let upper = table.to_ascii_uppercase();
            let kind = if upper.contains("HISTORY") || upper.contains("VISIT") {
                Kind::Visit
            } else if upper.contains("BOOKMARK") {
                Kind::Bookmark
            } else if upper.contains("FAVICON") {
                Kind::Favicon
            } else {
                continue;
            };
            if !upper.starts_with('Z') {
                continue;
            }
            let cols = db.columns(&table);
            let find = |pred: &dyn Fn(&str) -> bool| cols.iter().find(|c| pred(&c.to_ascii_uppercase())).cloned();
            let url = find(&|c| c.contains("URL") && !c.contains("DOCUMENT") && !c.contains("FAVICON"));
            let page = find(&|c| c.contains("DOCUMENTURL"));
            let title = find(&|c| c.contains("TITLE"));
            let date =
                find(&|c| c.contains("LASTVISIT") || c.contains("DATEADDED") || c.contains("DATECREATED") || c.ends_with("DATE") || c.contains("TIMESTAMP"));
            let count = find(&|c| c.contains("NUMBEROFVISITS") || c.contains("VISITCOUNT"));
            let image = find(&|c| c.contains("IMAGE"));
            let folder = find(&|c| c == "ZISFOLDER");
            let names: Vec<String> =
                [&url, &page, &title, &date, &count, &image, &folder].iter().map(|c| c.as_deref().unwrap_or(tr!("_absente_", "_missing_")).to_string()).collect();
            let want: Vec<&str> = names.iter().map(String::as_str).collect();
            let label = table.clone();
            db.rows(&table, &want, &mut |v| {
                if v[6].int() == Some(1) {
                    return true; // dossier de favoris
                }
                let text = |x: &Value| -> String {
                    match x {
                        Value::Blob(b) => {
                            let t = String::from_utf8_lossy(b);
                            if t.chars().all(|c| !c.is_control()) && (t.contains("://") || t.chars().all(|c| c.is_ascii_graphic() || c == ' ')) {
                                t.into_owned()
                            } else {
                                encrypted.set(encrypted.get() + 1);
                                trf!("[chiffré, {} octets]", "[encrypted, {} bytes]", b.len())
                            }
                        }
                        other => other.text(),
                    }
                };
                let addr = if kind == Kind::Favicon && !v[1].is_null() { text(&v[1]) } else { text(&v[0]) };
                let mut e = Entry::new(kind, addr, text(&v[2]), v[3].real().and_then(cocoa_time));
                if kind == Kind::Favicon {
                    e.field(tr!("Icône", "Icon"), text(&v[0]));
                }
                if let Some(n) = v[4].int() {
                    e.field(tr!("Visites", "Visits"), n.to_string());
                }
                e.field("Table", label.clone());
                if let Some(img) = v[5].blob() {
                    let plain = super::is_image(img);
                    if plain {
                        e.image = Some(Arc::from(img));
                    } else {
                        encrypted.set(encrypted.get() + 1);
                    }
                }
                out.entries.push(e);
                out.entries.len() < MAX_ENTRIES
            })?;
        }
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    let encrypted = encrypted.get();
    if encrypted > 0 {
        note(
            out,
            trf!("{encrypted} valeur(s) chiffrée(s) par DuckDuckGo : la clé est dans le trousseau de l'utilisateur et n'est pas utilisée ici. Les dates et les compteurs restent lisibles.", "{encrypted} value(s) encrypted by DuckDuckGo: the key is in the user's keychain and is not used here. Dates and counters remain readable."),
        );
    }
    Ok(())
}

// ------------------------------------------------------------ onglets

/// LastSession.plist (onglets ouverts à la dernière fermeture de Safari) et
/// RecentlyClosedTabs.plist (onglets et fenêtres fermés récemment) : chaque
/// dictionnaire qui porte une adresse d'onglet (« TabURL »).
pub(super) fn session_plist(data: &[u8], name: &str, out: &mut Extract) -> Result<(), String> {
    let p = plist::parse(data)?;
    let recent = name.to_ascii_lowercase().contains("recentlyclosed");
    struct Walk {
        recent: bool,
        windows: usize,
        tabs: usize,
        sealed: usize,
    }
    fn walk(p: &Plist, closed: Option<f64>, w: &mut Walk, depth: usize, out: &mut Extract) {
        if depth > 32 || out.entries.len() >= MAX_ENTRIES {
            return;
        }
        match p {
            Plist::Dict(d) => {
                let closed = p.get("DateClosed").and_then(Plist::date).or(closed);
                if p.get("TabStates").is_some() {
                    w.windows += 1;
                }
                if let Some(url) = p.get("TabURL").and_then(Plist::str) {
                    w.tabs += 1;
                    let title = p.get("TabTitle").and_then(Plist::str).unwrap_or_default();
                    let last = p.get("LastVisitTime").and_then(Plist::date);
                    let mut e = Entry::new(Kind::Session, url, title, if w.recent { closed.or(last) } else { last }.and_then(cocoa_time));
                    e.field(
                        tr!("État", "Status"),
                        if w.recent {
                            tr!("onglet fermé récemment (RecentlyClosedTabs.plist)", "tab recently closed (RecentlyClosedTabs.plist)")
                        } else {
                            tr!("onglet ouvert à la dernière fermeture de Safari (LastSession.plist)", "tab open at Safari's last closing (LastSession.plist)")
                        },
                    );
                    if w.windows > 0 {
                        e.field(tr!("Fenêtre", "Window"), w.windows.to_string());
                    }
                    e.field(tr!("Onglet", "Tab"), w.tabs.to_string());
                    e.date(tr!("Fermé le", "Closed on"), closed.and_then(cocoa_time));
                    e.date(tr!("Dernière visite", "Last visit"), last.and_then(cocoa_time));
                    if p.get("IsAppTab").is_some_and(|v| matches!(v, Plist::Bool(true))) {
                        e.field(tr!("Épinglé", "Pinned"), tr!("oui", "yes"));
                    }
                    if p.get("TabIsPrivate").or_else(|| p.get("IsPrivateBrowsing")).is_some_and(|v| matches!(v, Plist::Bool(true))) {
                        e.field(tr!("Navigation privée", "Private browsing"), tr!("oui", "yes"));
                    }
                    out.entries.push(e);
                } else if p.get("SessionState").is_some() {
                    w.sealed += 1;
                }
                for (_, v) in d {
                    walk(v, closed, w, depth + 1, out);
                }
            }
            Plist::Array(a) => {
                for v in a {
                    walk(v, closed, w, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut w = Walk { recent, windows: 0, tabs: 0, sealed: 0 };
    walk(&p, None, &mut w, 0, out);
    if w.tabs == 0 && w.sealed > 0 {
        note(out, trf!("{} onglet(s) dont l'état est gardé sous une forme chiffrée ou binaire (SessionState) : leurs adresses ne sont pas lues.", "{} tab(s) whose state is kept in an encrypted or binary form (SessionState): their addresses are not read.", w.sealed));
    }
    note(out, trf!("{} onglet(s) dans {} fenêtre(s).", "{} tab(s) in {} window(s).", w.tabs, w.windows.max(usize::from(w.tabs > 0))));
    Ok(())
}

/// Bases des onglets : CloudTabs.db (onglets ouverts sur les autres
/// appareils de l'utilisateur, par iCloud), BrowserState.db (Safari sous
/// iOS), SafariTabs.db (macOS 13 et iOS 16 et suivants : onglets et groupes
/// d'onglets, rangés comme des favoris). Les colonnes sont prises si elles
/// existent : leurs noms varient d'une version à l'autre.
pub(super) fn tabs_db(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        if db.has("cloud_tabs") {
            let mut devices: HashMap<String, String> = HashMap::new();
            db.rows("cloud_tab_devices", &["device_uuid", "device_name"], &mut |v| {
                devices.insert(v[0].text(), v[1].text());
                true
            })?;
            db.rows("cloud_tabs", &["device_uuid", "title", "url", "is_pinned", "position"], &mut |v| {
                let mut e = Entry::new(Kind::Session, v[2].text(), v[1].text(), None);
                e.field(tr!("État", "Status"), tr!("onglet ouvert sur un autre appareil (onglets iCloud)", "tab open on another device (iCloud tabs)"));
                e.field(tr!("Appareil", "Camera"), devices.get(&v[0].text()).cloned().unwrap_or_else(|| v[0].text()));
                e.field(tr!("Épinglé", "Pinned"), yes(v[3].int().unwrap_or(0) != 0));
                out.entries.push(e);
                out.entries.len() < MAX_ENTRIES
            })?;
            note(out, tr!("Onglets iCloud : ouverts sur d'autres appareils de l'utilisateur, pas forcément sur celui-ci.", "iCloud tabs: open on the user's other devices, not necessarily on this one."));
        } else if db.has("tabs") {
            db.rows("tabs", &["title", "url", "user_visible_url", "last_viewed_time", "private_browsing", "opened_from_link", "order_index"], &mut |v| {
                let url = if v[1].text().is_empty() { v[2].text() } else { v[1].text() };
                let mut e = Entry::new(Kind::Session, url, v[0].text(), v[3].real().and_then(cocoa_time));
                e.field(tr!("État", "Status"), tr!("onglet ouvert (Safari sous iOS)", "open tab (Safari on iOS)"));
                e.field(tr!("Navigation privée", "Private browsing"), yes(v[4].int().unwrap_or(0) != 0));
                e.field(tr!("Ouvert depuis un lien", "Opened from a link"), yes(v[5].int().unwrap_or(0) != 0));
                if let Some(i) = v[6].int() {
                    e.field(tr!("Rang", "Rank"), (i + 1).to_string());
                }
                out.entries.push(e);
                out.entries.len() < MAX_ENTRIES
            })?;
        } else if db.has("bookmarks") {
            // Groupes d'onglets : les dossiers (type 1) ; les onglets : les lignes qui ont une adresse.
            let mut folders: HashMap<i64, String> = HashMap::new();
            let mut rows: Vec<(i64, String, String, Option<f64>, Option<f64>)> = Vec::new();
            db.rows("bookmarks", &["id", "parent", "type", "title", "url", "last_modified", "date_closed"], &mut |v| {
                let (id, parent, url) = (v[0].int().unwrap_or(0), v[1].int().unwrap_or(0), v[4].text());
                if v[2].int() == Some(1) {
                    folders.insert(id, v[3].text());
                }
                if !url.is_empty() {
                    rows.push((parent, url, v[3].text(), v[5].real(), v[6].real()));
                }
                rows.len() < MAX_ENTRIES
            })?;
            for (parent, url, title, modified, closed) in rows {
                let mut e = Entry::new(Kind::Session, url, title, modified.and_then(cocoa_time));
                e.field(tr!("État", "Status"), if closed.is_some_and(|c| c != 0.0) { tr!("onglet fermé", "closed tab") } else { tr!("onglet (SafariTabs.db)", "tab (SafariTabs.db)") });
                e.field(tr!("Groupe d'onglets", "Tab group"), folders.get(&parent).cloned().unwrap_or_default());
                e.date(tr!("Fermé le", "Closed on"), closed.and_then(cocoa_time));
                out.entries.push(e);
            }
        } else {
            note(out, tr!("Aucune table d'onglets connue (cloud_tabs, tabs, bookmarks) dans cette base.", "No known tab table (cloud_tabs, tabs, bookmarks) in this database."));
        }
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

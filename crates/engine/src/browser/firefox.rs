//! Firefox et Tor Browser (même moteur, mêmes fichiers). Les dates des bases
//! sont en microsecondes depuis 1970 (PRTime), celles des sessions en
//! millisecondes.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::{absorb, note, pr_time, yes, Entry, Extract, Kind, MAX_ENTRIES};
use crate::catalog::{fmt_size, Volume};
use crate::container::sqlite::{with_db, Value};

fn int(v: &Value) -> i64 {
    v.int().unwrap_or(0)
}

fn ms_time(ms: i64) -> Option<i64> {
    pr_time(ms.saturating_mul(1000))
}

fn visit_type(t: i64) -> &'static str {
    match t {
        1 => tr!("lien suivi", "link followed"),
        2 => tr!("adresse saisie", "address typed"),
        3 => "favori",
        4 => tr!("contenu intégré", "embedded content"),
        5 => tr!("redirection permanente", "permanent redirect"),
        6 => tr!("redirection temporaire", "temporary redirect"),
        7 => tr!("téléchargement", "download"),
        8 => tr!("lien dans un cadre", "link in a frame"),
        9 => tr!("rechargement", "reload"),
        _ => "",
    }
}

/// Dossiers racines des favoris, par leur GUID.
fn root_name(guid: &str) -> Option<&'static str> {
    Some(match guid {
        "root________" => "",
        "menu________" => tr!("Menu des marque-pages", "Bookmarks menu"),
        "toolbar_____" => tr!("Barre personnelle", "Bookmarks toolbar"),
        "unfiled_____" => tr!("Autres marque-pages", "Other bookmarks"),
        "mobile______" => tr!("Marque-pages mobiles", "Mobile bookmarks"),
        "tags________" => tr!("Étiquettes", "Tags"),
        _ => return None,
    })
}

/// « file:///C:/Users/a/T%C3%A9l%C3%A9chargements/x.pdf » → chemin lisible.
fn file_uri(uri: &str) -> String {
    let Some(rest) = uri.strip_prefix("file://") else { return uri.to_string() };
    let rest = rest.strip_prefix('/').filter(|r| r.as_bytes().get(1) == Some(&b':')).unwrap_or(rest);
    let mut bytes = Vec::with_capacity(rest.len());
    let b = rest.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&rest[i + 1..i + 3], 16) {
                bytes.push(v);
                i += 3;
                continue;
            }
        }
        bytes.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// places.sqlite : historique, favoris, téléchargements (annotations),
/// saisies de la barre d'adresse, favicons des versions antérieures à 55.
pub(super) fn places(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        // moz_places : id → (adresse, titre, visites, saisie, dernière visite, masquée, favicon ancien)
        let mut places: HashMap<i64, (String, String, i64, bool, i64, bool, i64)> = HashMap::new();
        db.rows("moz_places", &["id", "url", "title", "visit_count", "typed", "last_visit_date", "hidden", "favicon_id"], &mut |v| {
            places.insert(int(&v[0]), (v[1].text(), v[2].text(), int(&v[3]), int(&v[4]) != 0, int(&v[5]), int(&v[6]) != 0, int(&v[7])));
            true
        })?;
        let mut visits: Vec<(i64, i64, i64, i64, i64)> = Vec::new();
        db.rows("moz_historyvisits", &["id", "from_visit", "place_id", "visit_date", "visit_type"], &mut |v| {
            visits.push((int(&v[0]), int(&v[1]), int(&v[2]), int(&v[3]), int(&v[4])));
            visits.len() < MAX_ENTRIES
        })?;
        let place_of_visit: HashMap<i64, i64> = visits.iter().map(|v| (v.0, v.2)).collect();
        let mut visited = HashSet::new();
        for &(_, from, place, date, vt) in &visits {
            visited.insert(place);
            let (url, title, count, typed, _, hidden, _) = places.get(&place).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Visit, url, title, pr_time(date));
            e.field("Transition", visit_type(vt));
            if let Some(origin) = place_of_visit.get(&from).and_then(|p| places.get(p)) {
                e.field(tr!("Venue de", "Came from"), origin.0.clone());
            }
            e.field(tr!("Visites de l'adresse", "Visits of the address"), count.to_string());
            e.field(tr!("Adresse saisie", "Address typed"), yes(typed));
            e.field(tr!("Masquée", "Hidden"), yes(hidden));
            out.entries.push(e);
        }
        let mut rest: Vec<_> = places.iter().filter(|(id, p)| !visited.contains(*id) && p.4 > 0).collect();
        rest.sort_by_key(|(id, _)| **id);
        for (_, (url, title, count, typed, last, hidden, _)) in rest {
            let mut e = Entry::new(Kind::Visit, url.clone(), title.clone(), pr_time(*last));
            e.field("Source", tr!("table des adresses seule (visites détaillées absentes ou expirées)", "address table only (detailed visits missing or expired)"));
            e.field(tr!("Visites de l'adresse", "Visits of the address"), count.to_string());
            e.field(tr!("Adresse saisie", "Address typed"), yes(*typed));
            e.field(tr!("Masquée", "Hidden"), yes(*hidden));
            out.entries.push(e);
        }

        // Favoris : dossiers d'abord, pour donner à chaque favori son chemin.
        let mut marks: Vec<(i64, i64, i64, i64, String, i64, i64, String)> = Vec::new();
        db.rows("moz_bookmarks", &["id", "type", "fk", "parent", "title", "dateAdded", "lastModified", "guid"], &mut |v| {
            marks.push((int(&v[0]), int(&v[1]), int(&v[2]), int(&v[3]), v[4].text(), int(&v[5]), int(&v[6]), v[7].text()));
            true
        })?;
        let folders: HashMap<i64, (String, i64)> =
            marks.iter().filter(|m| m.1 == 2).map(|m| (m.0, (root_name(&m.7).map(str::to_string).unwrap_or_else(|| m.4.clone()), m.3))).collect();
        let path_of = |mut id: i64| {
            let mut parts = Vec::new();
            for _ in 0..64 {
                let Some((name, parent)) = folders.get(&id) else { break };
                if !name.is_empty() {
                    parts.push(name.clone());
                }
                if *parent == id {
                    break;
                }
                id = *parent;
            }
            parts.reverse();
            parts.join(" › ")
        };
        for m in marks.iter().filter(|m| m.1 == 1) {
            let (url, page_title, ..) = places.get(&m.2).cloned().unwrap_or_default();
            let folder = path_of(m.3);
            // Sous « Étiquettes », une entrée est l'étiquette posée sur une adresse, pas un favori.
            if folder.starts_with(tr!("Étiquettes", "Tags")) {
                let tag = folder.trim_start_matches(tr!("Étiquettes", "Tags")).trim_start_matches(" › ").to_string();
                let mut e = Entry::new(Kind::Bookmark, url, page_title, pr_time(m.5));
                e.field(tr!("Étiquette", "Tag"), tag);
                out.entries.push(e);
                continue;
            }
            let mut e = Entry::new(Kind::Bookmark, url, if m.4.is_empty() { page_title } else { m.4.clone() }, pr_time(m.5));
            e.field(tr!("Dossier", "Folder"), folder);
            e.date(tr!("Modifié", "Modified"), pr_time(m.6));
            out.entries.push(e);
        }

        // Téléchargements (Firefox 26 et suivants) : annotations des adresses.
        let mut attrs: HashMap<i64, String> = HashMap::new();
        db.rows("moz_anno_attributes", &["id", "name"], &mut |v| {
            attrs.insert(int(&v[0]), v[1].text());
            true
        })?;
        // place → (fichier, date d'ajout, métadonnées JSON)
        let mut downloads: HashMap<i64, (String, i64, String)> = HashMap::new();
        db.rows("moz_annos", &["place_id", "anno_attribute_id", "content", "dateAdded"], &mut |v| {
            let slot = || (String::new(), 0, String::new());
            match attrs.get(&int(&v[1])).map(String::as_str) {
                Some("downloads/destinationFileURI") => {
                    let d = downloads.entry(int(&v[0])).or_insert_with(slot);
                    d.0 = file_uri(&v[2].text());
                    d.1 = int(&v[3]);
                }
                Some("downloads/destinationFileName") => {
                    let d = downloads.entry(int(&v[0])).or_insert_with(slot);
                    if d.0.is_empty() {
                        d.0 = v[2].text();
                        d.1 = int(&v[3]);
                    }
                }
                Some("downloads/metaData") => downloads.entry(int(&v[0])).or_insert_with(slot).2 = v[2].text(),
                _ => {}
            }
            true
        })?;
        let mut dl: Vec<_> = downloads.into_iter().collect();
        dl.sort_by_key(|d| d.1 .1);
        for (place, (file, added, meta)) in dl {
            let (url, title, ..) = places.get(&place).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Download, url, file, pr_time(added));
            e.field(tr!("Titre de la page", "Page title"), title);
            if let Ok(m) = serde_json::from_str::<serde_json::Value>(&meta) {
                e.date(tr!("Fin", "End"), m.get("endTime").and_then(|t| t.as_i64()).and_then(ms_time));
                if let Some(size) = m.get("fileSize").and_then(|s| s.as_u64()) {
                    e.field(tr!("Taille", "Size"), trf!("{} ({size} octets)", "{} ({size} bytes)", fmt_size(size)));
                }
                e.field(
                    tr!("État", "Status"),
                    match m.get("state").and_then(|s| s.as_i64()) {
                        Some(0) => tr!("en cours", "in progress"),
                        Some(1) => tr!("terminé", "finished"),
                        Some(2) => tr!("échec", "failed"),
                        Some(3) => tr!("annulé", "canceled"),
                        Some(4) => tr!("en pause", "paused"),
                        Some(8) => tr!("bloqué (contrôle parental)", "blocked (parental control)"),
                        _ => "",
                    },
                );
                e.field(tr!("Fichier supprimé", "File deleted"), yes(m.get("deleted").and_then(|d| d.as_bool()).unwrap_or(false)));
            }
            out.entries.push(e);
        }

        // Ce que l'utilisateur a tapé dans la barre d'adresse avant de choisir une page.
        db.rows("moz_inputhistory", &["place_id", "input", "use_count"], &mut |v| {
            let (url, ..) = places.get(&int(&v[0])).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Search, url, v[1].text(), None);
            e.field("Source", tr!("texte tapé dans la barre d'adresse, et la page choisie", "text typed in the address bar, and the page chosen"));
            e.field(tr!("Score d'usage", "Usage score"), format!("{:.2}", v[2].real().unwrap_or(0.0)));
            out.entries.push(e);
            true
        })?;

        // Favicons des anciennes versions (avant Firefox 55), dans la même base.
        if db.has("moz_favicons") {
            let mut icons: HashMap<i64, (String, Option<Arc<[u8]>>, i64)> = HashMap::new();
            db.rows("moz_favicons", &["id", "url", "data", "expiration"], &mut |v| {
                icons.insert(int(&v[0]), (v[1].text(), v[2].blob().map(Arc::from), int(&v[3])));
                true
            })?;
            let mut pages: Vec<_> = places.values().filter(|p| p.6 > 0).collect();
            pages.sort_by(|a, b| a.0.cmp(&b.0));
            for p in pages {
                if let Some((icon, data, exp)) = icons.get(&p.6) {
                    let mut e = Entry::new(Kind::Favicon, p.0.clone(), icon.clone(), None);
                    e.field(tr!("Icône", "Icon"), icon.clone());
                    e.date("Expire", pr_time(*exp));
                    e.image = data.clone();
                    out.entries.push(e);
                }
            }
        }
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

/// favicons.sqlite (Firefox 55 et suivants).
pub(super) fn favicons(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let mut icons: HashMap<i64, (String, i64, i64, Option<Arc<[u8]>>)> = HashMap::new();
        db.rows("moz_icons", &["id", "icon_url", "width", "expire_ms", "data"], &mut |v| {
            icons.insert(int(&v[0]), (v[1].text(), int(&v[2]), int(&v[3]), v[4].blob().map(Arc::from)));
            true
        })?;
        let mut pages: HashMap<i64, String> = HashMap::new();
        db.rows("moz_pages_w_icons", &["id", "page_url"], &mut |v| {
            pages.insert(int(&v[0]), v[1].text());
            true
        })?;
        // Une page peut avoir plusieurs tailles d'icône : la plus proche de 32 px.
        let mut best: HashMap<i64, i64> = HashMap::new();
        let mut linked = HashSet::new();
        db.rows("moz_icons_to_pages", &["page_id", "icon_id"], &mut |v| {
            let (page, icon) = (int(&v[0]), int(&v[1]));
            linked.insert(icon);
            let w = |i: &i64| icons.get(i).map_or(i64::MAX, |x| (x.1 - 32).abs());
            if best.get(&page).is_none_or(|cur| w(&icon) < w(cur)) {
                best.insert(page, icon);
            }
            true
        })?;
        let mut list: Vec<_> = best.into_iter().collect();
        list.sort();
        for (page, icon) in list {
            let (icon_url, width, exp, data) = icons.get(&icon).cloned().unwrap_or_default();
            let mut e = Entry::new(Kind::Favicon, pages.get(&page).cloned().unwrap_or_default(), icon_url.clone(), None);
            e.field(tr!("Icône", "Icon"), icon_url);
            if width > 0 {
                e.field(tr!("Taille", "Size"), trf!("{width}×{width} px", "{width}×{width} px"));
            }
            e.date("Expire", ms_time(exp));
            e.image = data;
            out.entries.push(e);
        }
        // Icônes qu'aucune page ne réclame plus (les autres tailles d'une icône montrée ne sont pas répétées).
        let mut orphans: Vec<_> = icons.iter().filter(|(i, _)| !linked.contains(*i)).collect();
        orphans.sort_by_key(|(i, _)| **i);
        for (_, (icon_url, width, exp, data)) in orphans {
            let mut e = Entry::new(Kind::Favicon, icon_url.clone(), icon_url.clone(), None);
            e.field("Page", tr!("aucune page associée", "no associated page"));
            if *width > 0 {
                e.field(tr!("Taille", "Size"), trf!("{width}×{width} px", "{width}×{width} px"));
            }
            e.date("Expire", ms_time(*exp));
            e.image = data.clone();
            out.entries.push(e);
        }
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

/// cookies.sqlite. Sous Tor Browser, les cookies sont isolés par site
/// (« firstPartyDomain » dans les attributs d'origine).
pub(super) fn cookies(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let cols = ["host", "path", "name", "value", "creationTime", "lastAccessed", "expiry", "isSecure", "isHttpOnly", "sameSite", "originAttributes"];
        db.rows("moz_cookies", &cols, &mut |v| {
            let host = v[0].text();
            let path = v[1].text();
            let mut e = Entry::new(Kind::Cookie, format!("{host}{path}"), v[2].text(), pr_time(int(&v[4])));
            e.field(tr!("Valeur", "Value"), v[3].text());
            e.field(tr!("Domaine", "Domain"), host);
            e.field(tr!("Chemin", "Path"), path);
            // Secondes, ou millisecondes dans les versions récentes.
            let exp = int(&v[6]);
            e.date("Expire", if exp > 100_000_000_000 { ms_time(exp) } else { pr_time(exp.saturating_mul(1_000_000)) });
            e.date(tr!("Dernier accès", "Last access"), pr_time(int(&v[5])));
            e.field(tr!("Sécurisé (HTTPS)", "Secure (HTTPS)"), yes(int(&v[7]) != 0));
            e.field("HttpOnly", yes(int(&v[8]) != 0));
            e.field(
                "SameSite",
                match v[9].int() {
                    Some(0) => "None",
                    Some(1) => "Lax",
                    Some(2) => "Strict",
                    _ => "",
                },
            );
            let origin = v[10].text();
            if origin.contains("privateBrowsingId=1") {
                e.field(tr!("Navigation privée", "Private browsing"), tr!("oui", "yes"));
            }
            e.field(tr!("Attributs d'origine", "Origin attributes"), origin);
            out.entries.push(e);
            out.entries.len() < MAX_ENTRIES
        })?;
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

/// downloads.sqlite (jusqu'à Firefox 25).
pub(super) fn old_downloads(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let notes = with_db(vol, id, cancel, |db| -> Result<Vec<String>, String> {
        let cols = ["name", "source", "target", "tempPath", "startTime", "endTime", "state", "referrer", "currBytes", "maxBytes", "mimeType"];
        db.rows("moz_downloads", &cols, &mut |v| {
            let target = file_uri(&v[2].text());
            let mut e = Entry::new(Kind::Download, v[1].text(), if target.is_empty() { v[0].text() } else { target }, pr_time(int(&v[4])));
            e.date(tr!("Fin", "End"), pr_time(int(&v[5])));
            let total = int(&v[9]);
            if total > 0 {
                e.field(tr!("Taille", "Size"), trf!("{} ({total} octets)", "{} ({total} bytes)", fmt_size(total as u64)));
            }
            if int(&v[8]) != total {
                e.field(tr!("Reçu", "Received"), trf!("{} octets", "{} bytes", int(&v[8])));
            }
            e.field(
                tr!("État", "Status"),
                match int(&v[6]) {
                    0 => tr!("en cours", "in progress"),
                    1 => tr!("terminé", "finished"),
                    2 => tr!("échec", "failed"),
                    3 => tr!("annulé", "canceled"),
                    4 => tr!("en pause", "paused"),
                    _ => "",
                },
            );
            e.field(tr!("Référent", "Referrer"), v[7].text());
            e.field(tr!("Type MIME", "MIME type"), v[10].text());
            e.field(tr!("Chemin temporaire", "Temporary path"), v[3].text());
            out.entries.push(e);
            true
        })?;
        Ok(db.take_notes())
    })??;
    absorb(out, notes);
    Ok(())
}

// ------------------------------------------------------------- jsonlz4

/// Décompresse un bloc LZ4 (sans en-tête de trame) d'au plus `max` octets.
pub(crate) fn lz4_block(src: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(max.min(64 << 20));
    let mut i = 0;
    let bad = || tr!("bloc LZ4 corrompu", "corrupt LZ4 block").to_string();
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(i).ok_or_else(bad)?;
                i += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let end = i.checked_add(lit).filter(|&e| e <= src.len()).ok_or_else(bad)?;
        out.extend_from_slice(&src[i..end]);
        i = end;
        if out.len() > max {
            return Err(tr!("contenu plus long qu'annoncé", "content longer than announced").into());
        }
        if i >= src.len() {
            break; // dernière séquence : des littéraux seulement
        }
        let off = u16::from_le_bytes([*src.get(i).ok_or_else(bad)?, *src.get(i + 1).ok_or_else(bad)?]) as usize;
        i += 2;
        if off == 0 || off > out.len() {
            return Err(bad());
        }
        let mut len = (token & 15) as usize;
        if len == 15 {
            loop {
                let b = *src.get(i).ok_or_else(bad)?;
                i += 1;
                len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        len += 4;
        if out.len() + len > max {
            return Err(tr!("contenu plus long qu'annoncé", "content longer than announced").into());
        }
        let start = out.len() - off;
        for k in 0..len {
            let b = out[start + k];
            out.push(b);
        }
    }
    Ok(out)
}

/// Contenu JSON d'un fichier « mozLz4 » (ou JSON en clair).
fn moz_json(data: &[u8]) -> Result<serde_json::Value, String> {
    let raw = if let Some(rest) = data.strip_prefix(b"mozLz40\x00") {
        if rest.len() < 4 {
            return Err(tr!("en-tête mozLz4 tronqué", "truncated mozLz4 header").into());
        }
        let size = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if size > 512 << 20 {
            return Err(trf!("taille annoncée démesurée ({size} octets)", "oversized announced size ({size} bytes)"));
        }
        lz4_block(&rest[4..], size)?
    } else {
        data.to_vec()
    };
    serde_json::from_slice(&raw).map_err(|e| trf!("JSON illisible : {e}", "unreadable JSON: {e}"))
}

/// Sessions (sessionstore.jsonlz4, recovery.jsonlz4…) : chaque onglet des
/// fenêtres ouvertes ou fermées, avec l'historique de l'onglet.
pub(super) fn session(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let json = moz_json(data)?;
    let mut tab_no = 0usize;
    let mut tabs = |tabs: Option<&serde_json::Value>, window: &str, closed_at: Option<i64>, out: &mut Extract| {
        for tab in tabs.and_then(|t| t.as_array()).into_iter().flatten() {
            // Onglet fermé : son état est rangé sous « state ».
            let (state, closed) = match tab.get("state") {
                Some(s) => (s, tab.get("closedAt").and_then(|c| c.as_i64()).and_then(ms_time).or(closed_at)),
                None => (tab, closed_at),
            };
            tab_no += 1;
            let entries = state.get("entries").and_then(|e| e.as_array()).cloned().unwrap_or_default();
            let index = state.get("index").and_then(|i| i.as_u64()).unwrap_or(entries.len() as u64) as usize;
            let last = state.get("lastAccessed").and_then(|l| l.as_i64()).and_then(ms_time);
            for (i, entry) in entries.iter().enumerate() {
                let url = entry.get("url").and_then(|u| u.as_str()).unwrap_or("");
                if url.is_empty() {
                    continue;
                }
                let current = i + 1 == index;
                let title = entry.get("title").and_then(|t| t.as_str()).unwrap_or("");
                let mut e = Entry::new(Kind::Session, url, title, if current { last } else { None });
                e.field(tr!("Fenêtre", "Window"), window);
                e.field(tr!("Onglet", "Tab"), tab_no.to_string());
                e.field(tr!("Position dans l'onglet", "Position in the tab"), trf!("page {} sur {}{}", "page {} of {}{}", i + 1, entries.len(), if current { tr!(", affichée", ", displayed") } else { "" }));
                e.date(tr!("Fermé le", "Closed on"), closed);
                if let Some(r) = entry.get("referrerInfo").and_then(|r| r.as_str()).filter(|r| r.starts_with("http")) {
                    e.field(tr!("Référent", "Referrer"), r);
                }
                out.entries.push(e);
            }
        }
    };
    let windows = |key: &str| json.get(key).and_then(|w| w.as_array()).cloned().unwrap_or_default();
    for (n, w) in windows("windows").iter().enumerate() {
        let label = trf!("ouverte n° {}", "open no. {}", n + 1);
        tabs(w.get("tabs"), &label, None, out);
        tabs(w.get("_closedTabs"), &trf!("{label}, onglets fermés", "{label}, closed tabs"), None, out);
    }
    for (n, w) in windows("_closedWindows").iter().enumerate() {
        let closed = w.get("closedAt").and_then(|c| c.as_i64()).and_then(ms_time);
        tabs(w.get("tabs"), &trf!("fermée n° {}", "closed no. {}", n + 1), closed, out);
    }
    if let Some(s) = json.get("session") {
        let started = s.get("startTime").and_then(|t| t.as_i64()).and_then(ms_time);
        let updated = s.get("lastUpdate").and_then(|t| t.as_i64()).and_then(ms_time);
        if let (Some(a), Some(b)) = (started, updated) {
            note(
                out,
                trf!("Session commencée le {} UTC, enregistrée pour la dernière fois le {} UTC.", "Session started on {} UTC, last saved on {} UTC.", crate::catalog::fmt_time(a), crate::catalog::fmt_time(b)),
            );
        }
    }
    Ok(())
}

/// Sauvegarde des favoris (bookmarkbackups/*.jsonlz4) : l'arborescence entière.
pub(super) fn bookmark_backup(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let json = moz_json(data)?;
    fn walk(node: &serde_json::Value, folder: &str, depth: usize, out: &mut Extract) {
        if depth > 64 || out.entries.len() >= MAX_ENTRIES {
            return;
        }
        let title = node.get("title").and_then(|t| t.as_str()).unwrap_or("");
        let guid = node.get("guid").and_then(|g| g.as_str()).unwrap_or("");
        match node.get("typeCode").and_then(|t| t.as_i64()) {
            Some(1) => {
                let url = node.get("uri").and_then(|u| u.as_str()).unwrap_or("");
                let mut e = Entry::new(Kind::Bookmark, url, title, node.get("dateAdded").and_then(|d| d.as_i64()).and_then(pr_time));
                e.field(tr!("Dossier", "Folder"), folder);
                e.date(tr!("Modifié", "Modified"), node.get("lastModified").and_then(|d| d.as_i64()).and_then(pr_time));
                e.field(tr!("Mot-clé", "Keyword"), node.get("keyword").and_then(|k| k.as_str()).unwrap_or(""));
                e.field(tr!("Étiquettes", "Tags"), node.get("tags").and_then(|k| k.as_str()).unwrap_or(""));
                out.entries.push(e);
            }
            Some(2) | None => {
                let name = root_name(guid).map(str::to_string).unwrap_or_else(|| title.to_string());
                let here = match (folder.is_empty(), name.is_empty()) {
                    (_, true) => folder.to_string(),
                    (true, false) => name,
                    (false, false) => format!("{folder} › {name}"),
                };
                for c in node.get("children").and_then(|c| c.as_array()).into_iter().flatten() {
                    walk(c, &here, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    walk(&json, "", 0, out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4() {
        // « abcabcabcabc » : 3 littéraux puis une copie de 9 octets à distance 3.
        let block = [0x35, b'a', b'b', b'c', 3, 0];
        assert_eq!(lz4_block(&block, 64).unwrap(), b"abcabcabcabc");
        // Littéraux seuls, longueur étendue (15 + 2).
        let mut b = vec![0xF0, 2];
        b.extend_from_slice(&[b'x'; 17]);
        assert_eq!(lz4_block(&b, 64).unwrap(), vec![b'x'; 17]);
        assert!(lz4_block(&[0x10, b'a', 9, 0], 64).is_err());
    }

    #[test]
    fn chemins_de_fichier() {
        assert_eq!(file_uri("file:///C:/Users/a/T%C3%A9l%C3%A9chargements/x.pdf"), "C:/Users/a/Téléchargements/x.pdf");
        assert_eq!(file_uri("file:///home/a/b%20c.zip"), "/home/a/b c.zip");
    }
}

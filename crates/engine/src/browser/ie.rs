//! Internet Explorer et Edge d'avant Chromium : WebCacheV01.dat (base ESE,
//! IE 10 et 11, Edge « EdgeHTML »), index.dat (IE 4 à 9), cookies en
//! fichiers texte, favoris en raccourcis .url, spartan.edb.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::ese::{Ese, EseValue};
use super::{filetime, note, Entry, Extract, Kind, MAX_ENTRIES};
use crate::catalog::{fmt_size, NodeSource, Volume};

/// « Visited: alice@https://exemple.fr/ » → (Some("alice"), "https://exemple.fr/").
/// Même forme pour « Cookie:alice@exemple.fr/ » et « :2024031520240316: alice@… ».
fn split_user(s: &str) -> (Option<&str>, &str) {
    let Some(at) = s.find('@') else { return (None, s) };
    let before = &s[..at];
    if before.contains("://") || !before.contains(':') {
        return (None, s);
    }
    let user = before.rsplit(':').next().unwrap_or("").trim();
    (Some(user), &s[at + 1..])
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])))
}

/// Texte terminé par un octet nul, lu en Windows-1252 (ASCII en pratique).
fn cstr(b: &[u8], at: usize) -> String {
    let Some(s) = b.get(at..) else { return String::new() };
    s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())].iter().map(|&c| c as char).collect()
}

/// Textes UTF-16 (au moins 4 caractères imprimables) trouvés dans des octets.
fn utf16_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    let mut flush = |cur: &mut Vec<u16>| {
        if cur.len() >= 4 {
            out.push(String::from_utf16_lossy(cur));
        }
        cur.clear();
    };
    for pair in b.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u >= 0x20 && u != 0xFFFF && !(0xD800..0xE000).contains(&u) {
            cur.push(u);
        } else {
            flush(&mut cur);
        }
    }
    flush(&mut cur);
    out
}

// ---------------------------------------------------------- WebCache (ESE)

/// Nature des entrées d'un conteneur de WebCache, d'après son nom.
fn container_kind(name: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase();
    Some(if n.starts_with("history") || n.starts_with("mshist") {
        Kind::Visit
    } else if n.starts_with("cookies") {
        Kind::Cookie
    } else if n.starts_with("iedownload") {
        Kind::Download
    } else if n == "content" {
        Kind::Cache
    } else {
        return None;
    })
}

/// Ligne marquée effacée dans la base ESE, mais encore lisible.
fn deleted_row() -> &'static str {
    tr!("oui : ligne marquée effacée dans la base, encore lisible (effacement de l'historique, expiration, nettoyage par le navigateur…)", "yes: row marked deleted in the database, still readable (history clearing, expiry, cleanup by the browser…)")
}

pub(super) fn webcache(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let src = NodeSource { volume: vol.clone(), id };
    let mut db = Ese::open(&src, cancel)?;
    let mut containers: Vec<(i64, String, String)> = Vec::new();
    db.rows("Containers", &["ContainerId", "Name", "Directory"], cancel, &mut |v| {
        containers.push((v[0].int().unwrap_or(-1), v[1].text(), v[2].text()));
        true
    })?;
    if containers.is_empty() {
        note(out, tr!("table « Containers » absente ou vide", "“Containers” table missing or empty"));
    }
    let cols = [
        "Url",
        "AccessedTime",
        "ModifiedTime",
        "CreationTime",
        "ExpiryTime",
        "AccessCount",
        "Filename",
        "FileSize",
        "ResponseHeaders",
        "RedirectUrl",
        "SyncTime",
    ];
    for (cid, name, dir) in &containers {
        let Some(kind) = container_kind(name) else { continue };
        let edge = dir.to_ascii_lowercase().contains("microsoftedge");
        let label = format!("{name}{}", if edge { tr!(" (Edge ancien)", " (old Edge)") } else { "" });
        db.rows_all(&format!("Container_{cid}"), &cols, cancel, &mut |v, deleted| {
            let raw = v[0].text();
            let (user, url) = split_user(&raw);
            let ft = |i: usize| v[i].int().and_then(|t| filetime(t as u64));
            let mut e = Entry::new(kind, url, "", if kind == Kind::Cookie { ft(3).or(ft(2)) } else { ft(1).or(ft(2)) });
            e.field(tr!("Utilisateur", "User"), user.unwrap_or_default());
            match kind {
                Kind::Download => {
                    // ResponseHeaders : adresse source et chemin du fichier, en UTF-16.
                    let strings = v[8].bin().map(utf16_strings).unwrap_or_default();
                    let path = strings.iter().find(|s| s.len() > 3 && (s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'\\' || s.starts_with("\\\\")));
                    if let Some(p) = path {
                        e.title = p.clone();
                    }
                    if e.url.is_empty() || !e.url.contains("://") {
                        if let Some(u) = strings.iter().find(|s| s.contains("://")) {
                            e.url = u.clone();
                        }
                    }
                }
                Kind::Cache => {
                    e.title = v[6].text();
                    let size = v[7].int().unwrap_or(0);
                    if size > 0 {
                        e.field(tr!("Taille", "Size"), fmt_size(size as u64));
                    }
                }
                _ => {}
            }
            e.date(tr!("Dernier accès", "Last access"), ft(1));
            e.date(tr!("Modifié", "Modified"), ft(2));
            e.date(tr!("Créé", "Created"), ft(3));
            e.date("Expire", ft(4));
            if let Some(n) = v[5].int().filter(|&n| n > 0) {
                e.field(tr!("Accès", "Access"), n.to_string());
            }
            e.field(tr!("Redirigée vers", "Redirected to"), v[9].text());
            e.field(tr!("Conteneur", "Container"), format!("{label} — table Container_{cid}"));
            if deleted {
                e.field(tr!("Supprimé", "Deleted"), deleted_row());
            }
            out.entries.push(e);
            out.entries.len() < MAX_ENTRIES
        })?;
    }
    // Cookies d'Edge ancien (Windows 10 1709 et suivants) : tables CookieEntryEx_N.
    let cookie_tables: Vec<String> = db.tables.iter().filter(|t| t.name.starts_with("CookieEntryEx")).map(|t| t.name.clone()).collect();
    for t in cookie_tables {
        db.rows_all(&t, &["RDomain", "Name", "Value", "Path", "Expires", "LastModified", "Flags"], cancel, &mut |v, deleted| {
            // Domaine écrit à l'envers : « com.exemple.www ».
            let rdomain = v[0].text();
            let domain: Vec<&str> = rdomain.split('.').rev().collect();
            let domain = domain.join(".");
            let path = v[3].text();
            let mut e = Entry::new(Kind::Cookie, format!("{domain}{path}"), v[1].text(), v[5].int().and_then(|t| filetime(t as u64)));
            e.field(tr!("Valeur", "Value"), v[2].text());
            e.field(tr!("Domaine", "Domain"), domain);
            e.field(tr!("Chemin", "Path"), path);
            e.date("Expire", v[4].int().and_then(|t| filetime(t as u64)));
            e.field(tr!("Conteneur", "Container"), trf!("{t} (Edge ancien)", "{t} (old Edge)"));
            if deleted {
                e.field(tr!("Supprimé", "Deleted"), deleted_row());
            }
            out.entries.push(e);
            true
        })?;
    }
    for n in db.take_notes() {
        note(out, n);
    }
    Ok(())
}

/// spartan.edb : favoris d'Edge d'avant Chromium, y compris ceux marqués supprimés.
pub(super) fn spartan(vol: &Arc<Volume>, id: u32, cancel: &AtomicBool, out: &mut Extract) -> Result<(), String> {
    let src = NodeSource { volume: vol.clone(), id };
    let mut db = Ese::open(&src, cancel)?;
    let mut items: Vec<(Vec<u8>, Vec<u8>, String, String, Option<i64>, bool, bool)> = Vec::new();
    db.rows("Favorites", &["ItemId", "ParentId", "Title", "URL", "DateUpdated", "IsFolder", "IsDeleted"], cancel, &mut |v| {
        let b = |x: &EseValue| x.bin().map(<[u8]>::to_vec).unwrap_or_default();
        items.push((
            b(&v[0]),
            b(&v[1]),
            v[2].text(),
            v[3].text(),
            v[4].int().and_then(|t| filetime(t as u64)),
            v[5].int() == Some(1) || v[5].int() == Some(255),
            v[6].int().unwrap_or(0) != 0,
        ));
        true
    })?;
    let folders: HashMap<Vec<u8>, (String, Vec<u8>)> = items.iter().filter(|i| i.5).map(|i| (i.0.clone(), (i.2.clone(), i.1.clone()))).collect();
    for (_, parent, title, url, date, folder, deleted) in &items {
        if *folder || url.is_empty() {
            continue;
        }
        let mut path = Vec::new();
        let mut cur = parent.clone();
        for _ in 0..64 {
            let Some((name, up)) = folders.get(&cur) else { break };
            if !name.is_empty() && name != "_Favorites_Bar_" {
                path.push(name.clone());
            } else if name == "_Favorites_Bar_" {
                path.push(tr!("Barre des favoris", "Favorites bar").into());
            }
            cur = up.clone();
        }
        path.reverse();
        let mut e = Entry::new(Kind::Bookmark, url.clone(), title.clone(), *date);
        e.field(tr!("Dossier", "Folder"), path.join(" › "));
        if *deleted {
            e.field(tr!("Supprimé", "Deleted"), tr!("oui : favori effacé par l'utilisateur, encore présent dans la base", "yes: favorite deleted by the user, still present in the database"));
        }
        out.entries.push(e);
    }
    for n in db.take_notes() {
        note(out, n);
    }
    Ok(())
}

// ---------------------------------------------------------------- index.dat

/// index.dat d'Internet Explorer 4 à 9 : historique (History.IE5), cache
/// (Content.IE5), cookies, téléchargements (IEDownloadHistory).
pub(super) fn index_dat(data: &[u8], path: &str, out: &mut Extract) -> Result<(), String> {
    if !data.starts_with(b"Client UrlCache MMF Ver ") {
        return Err(tr!("en-tête « Client UrlCache MMF » absent", "“Client UrlCache MMF” header missing").into());
    }
    let version = cstr(data, 24).chars().take(3).collect::<String>();
    let lower = path.to_ascii_lowercase();
    let kind = if lower.contains("iedownloadhistory") {
        Kind::Download
    } else if lower.contains("/cookies/") {
        Kind::Cookie
    } else if lower.contains("history") {
        Kind::Visit
    } else {
        Kind::Cache
    };
    if lower.contains("mshist") {
        note(out, tr!("Historique journalier ou hebdomadaire (dossier MSHist…) : ses dates sont à l'heure locale du poste, pas en UTC.", "Daily or weekly history (MSHist… folder): its dates are in the computer's local time, not in UTC."));
    }
    let mut at = 0x80usize;
    while at + 0x80 <= data.len() && out.entries.len() < MAX_ENTRIES {
        let sig = &data[at..at + 4];
        let blocks = le32(data, at + 4) as usize;
        if (sig == b"URL " || sig == b"REDR") && (1..=0x4000).contains(&blocks) {
            let rec = &data[at..(at + blocks * 0x80).min(data.len())];
            if sig == b"REDR" {
                let raw = cstr(rec, 0x10);
                let (user, url) = split_user(&raw);
                let mut e = Entry::new(kind, url, "", None);
                e.field(tr!("Utilisateur", "User"), user.unwrap_or_default());
                e.field(tr!("Nature", "Kind"), "redirection");
                out.entries.push(e);
            } else {
                let loc = le32(rec, 0x34) as usize;
                let raw = if loc > 0 && loc < rec.len() { cstr(rec, loc) } else { String::new() };
                if !raw.is_empty() {
                    let (user, url) = split_user(&raw);
                    let modified = filetime(le64(rec, 0x08));
                    let accessed = filetime(le64(rec, 0x10));
                    let mut e = Entry::new(kind, url, "", accessed.max(modified));
                    e.field(tr!("Utilisateur", "User"), user.unwrap_or_default());
                    e.date(tr!("Modifié", "Modified"), modified);
                    e.date(tr!("Dernier accès", "Last access"), accessed);
                    let file = le32(rec, 0x3C) as usize;
                    if file > 0 && file < rec.len() {
                        let f = cstr(rec, file);
                        if kind == Kind::Cache || kind == Kind::Download {
                            e.title = f.clone();
                        }
                        e.field(tr!("Fichier en cache", "Cached file"), f);
                    }
                    if version.starts_with('5') {
                        let hits = le32(rec, 0x54);
                        if hits > 0 && hits < 1_000_000 {
                            e.field(tr!("Accès", "Access"), hits.to_string());
                        }
                    }
                    out.entries.push(e);
                }
            }
            at += blocks * 0x80;
            continue;
        }
        at += 0x80;
    }
    Ok(())
}

// ------------------------------------------------------------- cookies texte

/// Un cookie d'Internet Explorer en texte : nom, valeur, hôte/chemin, drapeaux,
/// expiration et création (FILETIME en deux moitiés), puis « * ».
pub(super) fn looks_like_cookie(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&head[..head.len().min(4096)]);
    let lines: Vec<&str> = text.lines().collect();
    lines.len() >= 9
        && lines[2].contains('/')
        && lines[3..8].iter().all(|l| !l.is_empty() && l.trim().chars().all(|c| c.is_ascii_digit()))
        && lines[8].trim() == "*"
}

pub(super) fn cookie_file(data: &[u8], out: &mut Extract) -> Result<(), String> {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.lines().collect();
    for rec in lines.split(|l| l.trim() == "*") {
        let rec: Vec<&str> = rec.iter().copied().skip_while(|l| l.is_empty()).collect();
        if rec.len() < 8 {
            continue;
        }
        let num = |i: usize| rec[i].trim().parse::<u64>().unwrap_or(0);
        let (host, path) = match rec[2].find('/') {
            Some(i) => (&rec[2][..i], &rec[2][i..]),
            None => (rec[2], "/"),
        };
        let mut e = Entry::new(Kind::Cookie, rec[2], rec[0], filetime(num(7) << 32 | num(6)));
        e.field(tr!("Valeur", "Value"), rec[1]);
        e.field(tr!("Domaine", "Domain"), host);
        e.field(tr!("Chemin", "Path"), path);
        e.date("Expire", filetime(num(5) << 32 | num(4)));
        e.field(tr!("Sécurisé (HTTPS)", "Secure (HTTPS)"), if num(3) & 1 != 0 { tr!("oui", "yes") } else { "" });
        out.entries.push(e);
    }
    Ok(())
}

// --------------------------------------------------------- raccourcis .url

/// Raccourci Internet (.url) : favori d'Internet Explorer quand il est dans
/// le dossier Favoris, lien posé ailleurs (bureau…) sinon.
pub(super) fn shortcut(data: &[u8], path: &str, created: Option<i64>, out: &mut Extract) -> Result<(), String> {
    let text = if data.starts_with(b"\xFF\xFE") {
        String::from_utf16_lossy(&data[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)).into_owned()
    };
    let mut section = String::new();
    let (mut url, mut icon, mut modified) = (String::new(), String::new(), None);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        if section != "[internetshortcut]" && section != "[default]" {
            continue;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "url" if url.is_empty() || section == "[internetshortcut]" => url = v.trim().to_string(),
            "iconfile" => icon = v.trim().to_string(),
            "modified" => {
                let hex: Vec<u8> = (0..v.trim().len() / 2).filter_map(|i| u8::from_str_radix(v.trim().get(2 * i..2 * i + 2)?, 16).ok()).collect();
                if hex.len() >= 8 {
                    modified = filetime(le64(&hex, 0));
                }
            }
            _ => {}
        }
    }
    if url.is_empty() {
        return Err(tr!("adresse absente du raccourci", "address missing from the shortcut").into());
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.last().map_or("", |n| n.strip_suffix(".url").or_else(|| n.strip_suffix(".URL")).unwrap_or(n));
    let fav = parts.iter().position(|p| p.eq_ignore_ascii_case("favorites") || p.eq_ignore_ascii_case("favoris"));
    let mut e = Entry::new(Kind::Bookmark, url, name, modified.or(created));
    match fav {
        Some(i) => e.field(tr!("Dossier", "Folder"), parts[i + 1..parts.len() - 1].join(" › ")),
        None => e.field(tr!("Emplacement", "Location"), parts[..parts.len().saturating_sub(1)].join("/")),
    };
    e.field(tr!("Icône", "Icon"), icon);
    out.entries.push(e);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utilisateur_et_adresse() {
        assert_eq!(split_user("Visited: alice@https://exemple.fr/a@b"), (Some("alice"), "https://exemple.fr/a@b"));
        assert_eq!(split_user(":2024031520240316: bob@http://x.org/"), (Some("bob"), "http://x.org/"));
        assert_eq!(split_user("Cookie:carol@exemple.fr/"), (Some("carol"), "exemple.fr/"));
        assert_eq!(split_user("https://user@exemple.fr/"), (None, "https://user@exemple.fr/"));
    }

    #[test]
    fn cookie_texte() {
        let data =
            b"SID\nabc123\nexemple.fr/\n1536\n2840000000\n31000000\n1950000000\n30900000\n*\nlang\nfr\nexemple.fr/compte\n0\n0\n31000000\n0\n30900000\n*\n";
        assert!(looks_like_cookie(data));
        let mut out = Extract {
            artifact: super::super::recognize("/Users/a/AppData/Roaming/Microsoft/Windows/Cookies/a@exemple[1].txt", &[]).unwrap(),
            entries: Vec::new(),
            notes: Vec::new(),
        };
        cookie_file(data, &mut out).unwrap();
        assert_eq!(out.entries.len(), 2);
        assert_eq!(out.entries[0].title, "SID");
        assert_eq!(out.entries[0].get("Valeur"), Some("abc123"));
        assert_eq!(out.entries[1].get("Chemin"), Some("/compte"));
        assert!(out.entries[0].time.is_some());
    }

    #[test]
    fn raccourci() {
        let data = b"[DEFAULT]\r\nBASEURL=https://a.fr/\r\n[InternetShortcut]\r\nURL=https://a.fr/page\r\nIconFile=https://a.fr/favicon.ico\r\nModified=20E36E3C8F3BD80105\r\n";
        let mut out = Extract { artifact: super::super::recognize("/Users/m/Favorites/Liens/A.url", &[]).unwrap(), entries: Vec::new(), notes: Vec::new() };
        shortcut(data, "/Users/m/Favorites/Liens/A.url", None, &mut out).unwrap();
        let e = &out.entries[0];
        assert_eq!((e.url.as_str(), e.title.as_str()), ("https://a.fr/page", "A"));
        assert_eq!(e.get("Dossier"), Some("Liens"));
        assert!(e.time.is_some());
    }

    #[test]
    fn index_dat_minimal() {
        // En-tête, puis un enregistrement « URL » de 2 blocs à 0x100.
        let mut d = b"Client UrlCache MMF Ver 5.2\0".to_vec();
        d.resize(0x100, 0);
        let mut rec = vec![0u8; 0x100];
        rec[..4].copy_from_slice(b"URL ");
        rec[4..8].copy_from_slice(&2u32.to_le_bytes());
        rec[8..16].copy_from_slice(&132_500_000_000_000_000u64.to_le_bytes());
        rec[0x34..0x38].copy_from_slice(&0x68u32.to_le_bytes());
        rec[0x68..0x68 + 36].copy_from_slice(b"Visited: dan@https://exemple.fr/page");
        d.extend(rec);
        let path = "/Users/dan/AppData/Local/Microsoft/Windows/History/History.IE5/index.dat";
        let mut out = Extract { artifact: super::super::recognize(path, &[]).unwrap(), entries: Vec::new(), notes: Vec::new() };
        index_dat(&d, path, &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].url, "https://exemple.fr/page");
        assert_eq!(out.entries[0].get("Utilisateur"), Some("dan"));
        assert_eq!(out.entries[0].kind, Kind::Visit);
    }
}

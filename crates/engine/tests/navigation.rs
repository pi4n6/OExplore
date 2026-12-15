//! Éléments de navigation web : de vraies bases fabriquées par SQLite avec les
//! schémas des navigateurs, rangées aux emplacements qu'ils utilisent, puis
//! lues par OExplore (en Rust pur, sans SQLite).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use rusqlite::{params, Connection};
use oexplore_engine::browser::{self, Browser, Kind, Store};
use oexplore_engine::catalog::Volume;
use oexplore_engine::open_logical;
use oexplore_engine::sig::{self, Category};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-navigation-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn find(vol: &Volume, p: &str) -> u32 {
    (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent"))
}

fn db(root: &Path, rel: &str, sql: &str) -> Connection {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let c = Connection::open(&path).unwrap();
    c.execute_batch(sql).unwrap();
    c
}

/// µs depuis 1601 pour une date Unix.
fn webkit(t: i64) -> i64 {
    (t + 11_644_473_600) * 1_000_000
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa\x00\x00\x00\x00IEND\xaeB`\x82";

fn chromium_profile(root: &Path, base: &str) {
    let c = db(
        root,
        &format!("{base}/History"),
        "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
         CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL,visited_link_id INTEGER DEFAULT 0 NOT NULL, app_id TEXT);
         CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
         CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) );
         CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL);",
    );
    c.execute("INSERT INTO urls VALUES (1,'https://www.qwant.com/?q=oexplore','oexplore - Qwant',2,0,?1,0)", params![webkit(1_700_000_100)]).unwrap();
    c.execute("INSERT INTO urls VALUES (2,'https://exemple.fr/article','Un article',1,1,?1,0)", params![webkit(1_700_000_200)]).unwrap();
    c.execute("INSERT INTO urls VALUES (3,'https://ancien.fr/','Page ancienne',4,0,?1,0)", params![webkit(1_600_000_000)]).unwrap();
    c.execute(
        "INSERT INTO visits(id,url,visit_time,from_visit,transition,visit_duration) VALUES (10,1,?1,0,?2,5000000)",
        params![webkit(1_700_000_100), 1 | 0x0200_0000],
    )
    .unwrap();
    c.execute("INSERT INTO visits(id,url,visit_time,from_visit,transition,visit_duration) VALUES (11,2,?1,10,0,0)", params![webkit(1_700_000_200)]).unwrap();
    c.execute(
        "INSERT INTO downloads VALUES (1,'g','C:\\Users\\alice\\Downloads\\rapport.crdownload','C:\\Users\\alice\\Downloads\\rapport.pdf',?1,2048,2048,1,0,0,x'',?2,1,0,0,'https://exemple.fr/article','https://exemple.fr/','','https://exemple.fr/article','','GET','','','','','','application/pdf','application/pdf')",
        params![webkit(1_700_000_300), webkit(1_700_000_305)],
    )
    .unwrap();
    c.execute("INSERT INTO downloads_url_chains VALUES (1,0,'https://exemple.fr/dl?id=1')", []).unwrap();
    c.execute("INSERT INTO downloads_url_chains VALUES (1,1,'https://cdn.exemple.fr/rapport.pdf')", []).unwrap();
    c.execute("INSERT INTO keyword_search_terms VALUES (2,1,'oexplore','oexplore')", []).unwrap();

    let c = db(
        root,
        &format!("{base}/Favicons"),
        "CREATE TABLE favicons(id INTEGER PRIMARY KEY,url LONGVARCHAR NOT NULL,icon_type INTEGER DEFAULT 1);
         CREATE TABLE favicon_bitmaps(id INTEGER PRIMARY KEY,icon_id INTEGER NOT NULL,last_updated INTEGER DEFAULT 0,image_data BLOB,width INTEGER DEFAULT 0,height INTEGER DEFAULT 0,last_requested INTEGER DEFAULT 0);
         CREATE TABLE icon_mapping(id INTEGER PRIMARY KEY,page_url LONGVARCHAR NOT NULL,icon_id INTEGER,page_url_type INTEGER DEFAULT 0);",
    );
    c.execute("INSERT INTO favicons VALUES (1,'https://exemple.fr/favicon.ico',1)", []).unwrap();
    c.execute("INSERT INTO favicon_bitmaps VALUES (1,1,?1,?2,16,16,0)", params![webkit(1_700_000_250), PNG]).unwrap();
    c.execute("INSERT INTO icon_mapping VALUES (1,'https://exemple.fr/article',1,0)", []).unwrap();

    let c = db(
        root,
        &format!("{base}/Network/Cookies"),
        "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
         CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,top_frame_site_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL,is_persistent INTEGER NOT NULL,priority INTEGER NOT NULL,samesite INTEGER NOT NULL,source_scheme INTEGER NOT NULL,source_port INTEGER NOT NULL,last_update_utc INTEGER NOT NULL,source_type INTEGER NOT NULL,has_cross_site_ancestor INTEGER NOT NULL);",
    );
    c.execute(
        "INSERT INTO cookies VALUES (?1,'.exemple.fr','','session','',x'7631300102030405060708090a0b0c0d0e0f','/',?2,1,1,?1,1,1,1,1,2,443,?1,0,0)",
        params![webkit(1_700_000_210), webkit(1_800_000_000)],
    )
    .unwrap();
    c.execute("INSERT INTO cookies VALUES (?1,'exemple.fr','','lang','fr',x'','/compte',0,0,0,?1,0,0,1,-1,2,443,?1,0,0)", params![webkit(1_700_000_220)])
        .unwrap();

    let bookmarks = format!(
        r#"{{"checksum":"x","roots":{{"bookmark_bar":{{"children":[{{"date_added":"{}","name":"OExplore","type":"url","url":"https://oexplore.example/"}},{{"children":[{{"date_added":"{}","name":"Docs","type":"url","url":"https://docs.example/"}}],"name":"Travail","type":"folder"}}],"name":"Barre de favoris","type":"folder"}},"other":{{"children":[],"name":"Autres favoris","type":"folder"}},"synced":{{"children":[],"name":"Mobile","type":"folder"}}}},"version":1}}"#,
        webkit(1_690_000_000),
        webkit(1_690_000_100)
    );
    fs::write(root.join(base).join("Bookmarks"), bookmarks).unwrap();
}

#[test]
fn chromium_et_derives() {
    let dir = scratch("chromium");
    chromium_profile(&dir, "Users/alice/AppData/Local/Google/Chrome/User Data/Default");
    chromium_profile(&dir, "Users/bob/AppData/Local/BraveSoftware/Brave-Browser/User Data/Profile 1");
    chromium_profile(&dir, "Users/carol/AppData/Roaming/Opera Software/Opera Stable/Default");
    chromium_profile(&dir, "Users/dan/AppData/Local/Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView/Default");
    chromium_profile(&dir, "Users/erin/AppData/Local/Microsoft/Edge/User Data/Default");
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let cancel = AtomicBool::new(false);

    for (base, browser, profile) in [
        ("/Users/alice/AppData/Local/Google/Chrome/User Data/Default", Browser::Chrome, "alice · Default"),
        ("/Users/bob/AppData/Local/BraveSoftware/Brave-Browser/User Data/Profile 1", Browser::Brave, "bob · Profile 1"),
        ("/Users/carol/AppData/Roaming/Opera Software/Opera Stable/Default", Browser::Opera, "carol · Default"),
        ("/Users/dan/AppData/Local/Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView/Default", Browser::DuckDuckGo, "dan · Default"),
        ("/Users/erin/AppData/Local/Microsoft/Edge/User Data/Default", Browser::Edge, "erin · Default"),
    ] {
        // Historique : visites, adresse sans visite, téléchargement, recherche.
        let id = find(vol, &format!("{base}/History"));
        let head = vol.read_head(id, 4096).unwrap();
        let ident = browser::refine(sig::identify(&head, ""), &vol.catalog.path(id), &head);
        assert_eq!((ident.category, ident.type_name()), (Category::Browser, "Historique Chromium"));
        assert!(!ident.mismatch);
        let x = browser::extract(vol, id, &cancel).unwrap();
        assert_eq!((x.artifact.browser, x.artifact.profile.as_str()), (browser, profile));
        let visits: Vec<_> = x.entries.iter().filter(|e| e.kind == Kind::Visit).collect();
        assert_eq!(visits.len(), 3, "{:?}", x.entries);
        assert_eq!(visits[0].url, "https://www.qwant.com/?q=oexplore");
        assert_eq!(visits[0].time, Some(1_700_000_100));
        assert_eq!(visits[0].get("Transition"), Some("adresse saisie, depuis la barre d'adresse"));
        assert_eq!(visits[0].get("Durée"), Some("5 s"));
        assert_eq!(visits[1].get("Venue de"), Some("https://www.qwant.com/?q=oexplore"));
        assert_eq!(visits[2].url, "https://ancien.fr/");
        assert!(visits[2].get("Source").is_some());
        let dl = x.entries.iter().find(|e| e.kind == Kind::Download).unwrap();
        assert_eq!(dl.url, "https://cdn.exemple.fr/rapport.pdf");
        assert_eq!(dl.title, "C:\\Users\\alice\\Downloads\\rapport.pdf");
        assert_eq!(dl.time, Some(1_700_000_300));
        assert_eq!(dl.get("État"), Some("terminé"));
        assert_eq!(dl.get("Redirections"), Some("https://exemple.fr/dl?id=1 → https://cdn.exemple.fr/rapport.pdf"));
        let s = x.entries.iter().find(|e| e.kind == Kind::Search).unwrap();
        assert_eq!(s.title, "oexplore");

        // Favicons : l'image elle-même.
        let x = browser::extract(vol, find(vol, &format!("{base}/Favicons")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 1);
        assert_eq!(x.entries[0].url, "https://exemple.fr/article");
        assert_eq!(x.entries[0].image.as_deref(), Some(PNG));
        assert_eq!(x.entries[0].get("Taille"), Some("16×16 px"));

        // Cookies : valeur chiffrée signalée, valeur en clair lue.
        let x = browser::extract(vol, find(vol, &format!("{base}/Network/Cookies")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 2);
        assert!(x.entries[0].get("Valeur").unwrap().starts_with("chiffrée (format v10"));
        assert_eq!(x.entries[0].get("SameSite"), Some("Lax"));
        assert_eq!(x.entries[1].get("Valeur"), Some("fr"));
        assert_eq!(x.entries[1].url, "exemple.fr/compte");
        assert!(x.notes.iter().any(|n| n.contains("chiffrée")));

        // Favoris : arborescence de dossiers.
        let x = browser::extract(vol, find(vol, &format!("{base}/Bookmarks")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 2);
        assert_eq!(x.entries[1].get("Dossier"), Some("Barre de favoris › Travail"));
        assert_eq!(x.entries[0].time, Some(1_690_000_000));
    }
}

fn lz4_literals(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xF0];
    let mut n = data.len() - 15;
    while n >= 255 {
        out.push(255);
        n -= 255;
    }
    out.push(n as u8);
    out.extend_from_slice(data);
    out
}

fn gecko_profile(root: &Path, base: &str) {
    let c = db(
        root,
        &format!("{base}/places.sqlite"),
        "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL , description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
         CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, parent INTEGER, position INTEGER, title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER, lastModified INTEGER, guid TEXT, syncStatus INTEGER NOT NULL DEFAULT 0, syncChangeCounter INTEGER NOT NULL DEFAULT 1);
         CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
         CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
         CREATE TABLE moz_inputhistory (place_id INTEGER NOT NULL, input LONGVARCHAR NOT NULL, use_count INTEGER, PRIMARY KEY (place_id, input));
         INSERT INTO moz_places(id,url,title,visit_count,typed,last_visit_date) VALUES (1,'http://onion.example/','Service caché',1,1,1700000100000000);
         INSERT INTO moz_places(id,url,title,visit_count,typed,last_visit_date) VALUES (2,'https://exemple.fr/fichier.zip','',1,0,1700000200000000);
         INSERT INTO moz_places(id,url,title,visit_count,last_visit_date) VALUES (3,'https://mozilla.org/','Mozilla',0,NULL);
         INSERT INTO moz_historyvisits VALUES (1,0,1,1700000100000000,2,0,0,NULL);
         INSERT INTO moz_historyvisits VALUES (2,1,2,1700000200000000,7,0,0,NULL);
         INSERT INTO moz_bookmarks VALUES (1,2,NULL,0,0,'',NULL,NULL,1,1,'root________',0,1);
         INSERT INTO moz_bookmarks VALUES (2,2,NULL,1,0,'menu',NULL,NULL,1,1,'menu________',0,1);
         INSERT INTO moz_bookmarks VALUES (3,2,NULL,1,1,'toolbar',NULL,NULL,1,1,'toolbar_____',0,1);
         INSERT INTO moz_bookmarks VALUES (4,2,NULL,3,0,'Projets',NULL,NULL,1,1,'abcdefghijkl',0,1);
         INSERT INTO moz_bookmarks VALUES (5,1,3,4,0,'Mozilla !',NULL,NULL,1690000000000000,1690000001000000,'mnopqrstuvwx',0,1);
         INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI');
         INSERT INTO moz_anno_attributes VALUES (2,'downloads/metaData');
         INSERT INTO moz_annos VALUES (1,2,1,'file:///home/f/T%C3%A9l%C3%A9chargements/fichier.zip',0,4,3,1700000201000000,1700000201000000);
         INSERT INTO moz_annos VALUES (2,2,2,'{\"state\":1,\"endTime\":1700000205000,\"fileSize\":4096}',0,4,3,1700000205000000,1700000205000000);
         INSERT INTO moz_inputhistory VALUES (1,'oni',1.0);",
    );
    drop(c);
    let c = db(
        root,
        &format!("{base}/favicons.sqlite"),
        "CREATE TABLE moz_icons ( id INTEGER PRIMARY KEY, icon_url TEXT NOT NULL, fixed_icon_url_hash INTEGER NOT NULL, width INTEGER NOT NULL DEFAULT 0, root INTEGER NOT NULL DEFAULT 0, color INTEGER, expire_ms INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, data BLOB);
         CREATE TABLE moz_pages_w_icons ( id INTEGER PRIMARY KEY, page_url TEXT NOT NULL, page_url_hash INTEGER NOT NULL);
         CREATE TABLE moz_icons_to_pages ( page_id INTEGER NOT NULL, icon_id INTEGER NOT NULL, expire_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (page_id, icon_id), FOREIGN KEY (page_id) REFERENCES moz_pages_w_icons ON DELETE CASCADE, FOREIGN KEY (icon_id) REFERENCES moz_icons ON DELETE CASCADE ) WITHOUT ROWID;",
    );
    c.execute("INSERT INTO moz_icons VALUES (1,'https://mozilla.org/favicon-16.png',0,16,0,NULL,1800000000000,0,?1)", params![PNG]).unwrap();
    c.execute("INSERT INTO moz_icons VALUES (2,'https://mozilla.org/favicon-192.png',0,192,0,NULL,1800000000000,0,?1)", params![PNG]).unwrap();
    c.execute_batch("INSERT INTO moz_pages_w_icons VALUES (1,'https://mozilla.org/',0); INSERT INTO moz_icons_to_pages VALUES (1,2,0); INSERT INTO moz_icons_to_pages VALUES (1,1,0);").unwrap();
    db(
        root,
        &format!("{base}/cookies.sqlite"),
        "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes));
         INSERT INTO moz_cookies VALUES (1,'^firstPartyDomain=onion.example','id','42','.onion.example','/',1800000000,1700000150000000,1700000110000000,1,0,0,1,1,0,0);",
    );
    let session = r#"{"version":["sessionrestore",1],"windows":[{"tabs":[{"entries":[{"url":"https://a.example/","title":"A"},{"url":"https://b.example/","title":"B"}],"index":2,"lastAccessed":1700000300000}],"_closedTabs":[{"state":{"entries":[{"url":"https://ferme.example/","title":"Fermé"}],"index":1},"closedAt":1700000400000}]}],"_closedWindows":[],"session":{"lastUpdate":1700000500000,"startTime":1700000000000}}"#.as_bytes();
    let mut lz = b"mozLz40\0".to_vec();
    lz.extend_from_slice(&(session.len() as u32).to_le_bytes());
    lz.extend(lz4_literals(session));
    let p = root.join(base).join("sessionstore-backups");
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join("recovery.jsonlz4"), lz).unwrap();
}

#[test]
fn firefox_et_tor() {
    let dir = scratch("gecko");
    gecko_profile(&dir, "Users/f/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd.default-release");
    gecko_profile(&dir, "Users/g/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default");
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let cancel = AtomicBool::new(false);
    for (base, browser) in [
        ("/Users/f/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd.default-release", Browser::Firefox),
        ("/Users/g/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default", Browser::Tor),
    ] {
        let x = browser::extract(vol, find(vol, &format!("{base}/places.sqlite")), &cancel).unwrap();
        assert_eq!((x.artifact.browser, x.artifact.store), (browser, Store::FirefoxPlaces));
        let visits: Vec<_> = x.entries.iter().filter(|e| e.kind == Kind::Visit).collect();
        assert_eq!(visits.len(), 2, "{:?}", x.entries);
        assert_eq!((visits[0].url.as_str(), visits[0].time), ("http://onion.example/", Some(1_700_000_100)));
        assert_eq!(visits[0].get("Transition"), Some("adresse saisie"));
        assert_eq!(visits[1].get("Venue de"), Some("http://onion.example/"));
        let bm: Vec<_> = x.entries.iter().filter(|e| e.kind == Kind::Bookmark).collect();
        assert_eq!(bm.len(), 1);
        assert_eq!((bm[0].title.as_str(), bm[0].get("Dossier")), ("Mozilla !", Some("Barre personnelle › Projets")));
        assert_eq!(bm[0].time, Some(1_690_000_000));
        let dl = x.entries.iter().find(|e| e.kind == Kind::Download).unwrap();
        assert_eq!(dl.title, "/home/f/Téléchargements/fichier.zip");
        assert_eq!(dl.get("État"), Some("terminé"));
        assert_eq!(dl.get("Fin"), Some("2023-11-14 22:16:45 UTC"));
        assert_eq!(x.entries.iter().find(|e| e.kind == Kind::Search).unwrap().title, "oni");

        // Favicons : la taille la plus proche de 32 px (table WITHOUT ROWID).
        let x = browser::extract(vol, find(vol, &format!("{base}/favicons.sqlite")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 1, "{:?}", x.entries);
        assert_eq!(x.entries[0].title, "https://mozilla.org/favicon-16.png");
        assert_eq!(x.entries[0].image.as_deref(), Some(PNG));

        let x = browser::extract(vol, find(vol, &format!("{base}/cookies.sqlite")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 1);
        assert_eq!(x.entries[0].get("Attributs d'origine"), Some("^firstPartyDomain=onion.example"));
        assert_eq!(x.entries[0].get("Expire"), Some("2027-01-15 08:00:00 UTC"));

        // Session : onglet ouvert (deux pages), onglet fermé.
        let x = browser::extract(vol, find(vol, &format!("{base}/sessionstore-backups/recovery.jsonlz4")), &cancel).unwrap();
        assert_eq!(x.entries.len(), 3, "{:?}", x.entries);
        assert_eq!(x.entries[1].url, "https://b.example/");
        assert_eq!(x.entries[1].time, Some(1_700_000_300));
        assert_eq!(x.entries[2].get("Fermé le"), Some("2023-11-14 22:20:00 UTC"));
        assert!(x.notes.iter().any(|n| n.starts_with("Session commencée")));
    }
}

fn cocoa(t: i64) -> f64 {
    (t - 978_307_200) as f64 + 0.25
}

fn binary_cookie() -> Vec<u8> {
    let strings: [&[u8]; 4] = [b".apple.com\0", b"dslang\0", b"/\0", b"FR-FR\0"];
    let mut rec = vec![0u8; 56];
    let mut off = 56u32;
    for (i, s) in strings.iter().enumerate() {
        rec[16 + 4 * i..20 + 4 * i].copy_from_slice(&off.to_le_bytes());
        off += s.len() as u32;
    }
    rec[8..12].copy_from_slice(&5u32.to_le_bytes());
    rec[40..48].copy_from_slice(&cocoa(1_800_000_000).to_le_bytes());
    rec[48..56].copy_from_slice(&cocoa(1_700_000_000).to_le_bytes());
    for s in strings {
        rec.extend_from_slice(s);
    }
    let size = rec.len() as u32;
    rec[0..4].copy_from_slice(&size.to_le_bytes());
    let mut page = vec![0, 0, 1, 0];
    page.extend_from_slice(&1u32.to_le_bytes());
    page.extend_from_slice(&16u32.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes());
    page.extend(rec);
    let mut f = b"cook".to_vec();
    f.extend_from_slice(&1u32.to_be_bytes());
    f.extend_from_slice(&(page.len() as u32).to_be_bytes());
    f.extend(page);
    f.extend_from_slice(&[0, 0, 0, 0, 7, 0x17, 0x20, 5]);
    f
}

#[test]
fn safari() {
    let dir = scratch("safari");
    let lib = "Users/h/Library/Safari";
    let c = db(
        &dir,
        &format!("{lib}/History.db"),
        "CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL UNIQUE,domain_expansion TEXT NULL,visit_count INTEGER NOT NULL,daily_visit_counts BLOB NOT NULL,weekly_visit_counts BLOB NULL,autocomplete_triggers BLOB NULL,should_recompute_derived_visit_counts INTEGER NOT NULL,visit_count_score INTEGER NOT NULL, status_code INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT,history_item INTEGER NOT NULL REFERENCES history_items(id) ON DELETE CASCADE,visit_time REAL NOT NULL,title TEXT NULL,load_successful BOOLEAN NOT NULL DEFAULT 1,http_non_get BOOLEAN NOT NULL DEFAULT 0,synthesized BOOLEAN NOT NULL DEFAULT 0,redirect_source INTEGER NULL UNIQUE REFERENCES history_visits(id) ON DELETE CASCADE,redirect_destination INTEGER NULL UNIQUE REFERENCES history_visits(id) ON DELETE CASCADE,origin INTEGER NOT NULL DEFAULT 0,generation INTEGER NOT NULL DEFAULT 0,attributes INTEGER NOT NULL DEFAULT 0,score INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY AUTOINCREMENT,start_time REAL NOT NULL,end_time REAL NOT NULL,url TEXT,generation INTEGER NOT NULL DEFAULT 0);",
    );
    c.execute("INSERT INTO history_items VALUES (1,'http://apple.com/',NULL,2,x'',NULL,NULL,0,0,0)", []).unwrap();
    c.execute("INSERT INTO history_items VALUES (2,'https://www.apple.com/fr/',NULL,2,x'',NULL,NULL,0,0,0)", []).unwrap();
    c.execute("INSERT INTO history_visits(id,history_item,visit_time,title) VALUES (1,1,?1,NULL)", params![cocoa(1_700_000_000)]).unwrap();
    c.execute(
        "INSERT INTO history_visits(id,history_item,visit_time,title,redirect_source,origin) VALUES (2,2,?1,'Apple (France)',1,1)",
        params![cocoa(1_700_000_001)],
    )
    .unwrap();
    c.execute("UPDATE history_visits SET redirect_destination = 2 WHERE id = 1", []).unwrap();
    c.execute("INSERT INTO history_tombstones VALUES (1,?1,?2,'https://secret.example/',0)", params![cocoa(1_699_000_000), cocoa(1_699_900_000)]).unwrap();
    let downloads = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>DownloadHistory</key><array><dict>
<key>DownloadEntryURL</key><string>https://exemple.fr/a.dmg</string>
<key>DownloadEntryPath</key><string>~/Downloads/a.dmg</string>
<key>DownloadEntryProgressTotalToLoad</key><integer>1000</integer>
<key>DownloadEntryProgressBytesSoFar</key><integer>1000</integer>
<key>DownloadEntryDateAddedKey</key><date>2023-11-14T22:13:20Z</date>
<key>DownloadEntryDateFinishedKey</key><date>2023-11-14T22:13:30Z</date>
</dict></array></dict></plist>"#;
    fs::write(dir.join(lib).join("Downloads.plist"), downloads).unwrap();
    let bookmarks = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Children</key><array>
<dict><key>Title</key><string>BookmarksBar</string><key>WebBookmarkType</key><string>WebBookmarkTypeList</string><key>Children</key><array>
<dict><key>URLString</key><string>https://www.apple.com/</string><key>URIDictionary</key><dict><key>title</key><string>Apple</string></dict><key>WebBookmarkType</key><string>WebBookmarkTypeLeaf</string></dict>
</array></dict>
<dict><key>Title</key><string>com.apple.ReadingList</string><key>WebBookmarkType</key><string>WebBookmarkTypeList</string><key>Children</key><array>
<dict><key>URLString</key><string>https://lire.example/</string><key>URIDictionary</key><dict><key>title</key><string>À lire</string></dict><key>WebBookmarkType</key><string>WebBookmarkTypeLeaf</string><key>ReadingList</key><dict><key>DateAdded</key><date>2023-11-14T22:13:20Z</date><key>PreviewText</key><string>Résumé</string></dict></dict>
</array></dict>
</array><key>WebBookmarkType</key><string>WebBookmarkTypeList</string></dict></plist>"#;
    fs::write(dir.join(lib).join("Bookmarks.plist"), bookmarks).unwrap();
    let c = db(
        &dir,
        &format!("{lib}/Favicon Cache/favicons.db"),
        "CREATE TABLE icon_info (uuid TEXT NOT NULL PRIMARY KEY, url TEXT NOT NULL UNIQUE, timestamp REAL NOT NULL, width REAL NOT NULL, height REAL NOT NULL, has_generated_representations INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE page_url (uuid TEXT NOT NULL, url TEXT NOT NULL PRIMARY KEY);",
    );
    c.execute("INSERT INTO icon_info VALUES ('ABCD-1234','https://www.apple.com/favicon.ico',?1,32.0,32.0,0)", params![cocoa(1_700_000_000)]).unwrap();
    c.execute("INSERT INTO page_url VALUES ('ABCD-1234','https://www.apple.com/fr/')", []).unwrap();
    fs::create_dir_all(dir.join(lib).join("Favicon Cache/favicons")).unwrap();
    fs::write(dir.join(lib).join("Favicon Cache/favicons/ABCD-1234"), PNG).unwrap();
    let ck = dir.join("Users/h/Library/Containers/com.apple.Safari/Data/Library/Cookies");
    fs::create_dir_all(&ck).unwrap();
    fs::write(ck.join("Cookies.binarycookies"), binary_cookie()).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let cancel = AtomicBool::new(false);
    let x = browser::extract(vol, find(vol, "/Users/h/Library/Safari/History.db"), &cancel).unwrap();
    assert_eq!(x.artifact.browser, Browser::Safari);
    assert_eq!(x.entries.len(), 3, "{:?}", x.entries);
    assert_eq!(x.entries[0].get("Redirigée vers"), Some("https://www.apple.com/fr/"));
    assert_eq!(x.entries[0].time, Some(1_700_000_000));
    assert_eq!(x.entries[1].title, "Apple (France)");
    assert!(x.entries[1].get("Origine").unwrap().contains("iCloud"));
    assert_eq!(x.entries[2].url, "https://secret.example/");
    assert!(x.entries[2].get("Effacée de l'historique").is_some());

    let x = browser::extract(vol, find(vol, "/Users/h/Library/Safari/Downloads.plist"), &cancel).unwrap();
    assert_eq!((x.entries[0].url.as_str(), x.entries[0].title.as_str()), ("https://exemple.fr/a.dmg", "~/Downloads/a.dmg"));
    assert_eq!(x.entries[0].time, Some(1_700_000_000));
    assert_eq!(x.entries[0].get("Fin"), Some("2023-11-14 22:13:30 UTC"));

    let x = browser::extract(vol, find(vol, "/Users/h/Library/Safari/Bookmarks.plist"), &cancel).unwrap();
    assert_eq!(x.entries.len(), 2);
    assert_eq!(x.entries[0].get("Dossier"), Some("Barre des favoris"));
    assert_eq!(x.entries[1].get("Dossier"), Some("Liste de lecture"));
    assert_eq!(x.entries[1].get("Aperçu"), Some("Résumé"));

    let x = browser::extract(vol, find(vol, "/Users/h/Library/Safari/Favicon Cache/favicons.db"), &cancel).unwrap();
    assert_eq!(x.entries[0].url, "https://www.apple.com/fr/");
    assert_eq!(x.entries[0].image.as_deref(), Some(PNG));

    let id = find(vol, "/Users/h/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies");
    let head = vol.read_head(id, 4096).unwrap();
    assert_eq!(sig::identify(&head, "binarycookies").category, Category::Browser);
    let x = browser::extract(vol, id, &cancel).unwrap();
    assert_eq!(x.entries.len(), 1);
    let e = &x.entries[0];
    assert_eq!((e.url.as_str(), e.title.as_str(), e.get("Valeur")), (".apple.com/", "dslang", Some("FR-FR")));
    assert_eq!(e.time, Some(1_700_000_000));
    assert_eq!(e.get("Sécurisé (HTTPS)"), Some("oui"));
    assert_eq!(e.get("HttpOnly"), Some("oui"));
}

#[test]
fn internet_explorer_fichiers_texte() {
    let dir = scratch("ie");
    let fav = dir.join("Users/i/Favorites/Liens");
    fs::create_dir_all(&fav).unwrap();
    fs::write(fav.join("Bing.url"), "[InternetShortcut]\r\nURL=https://www.bing.com/\r\n").unwrap();
    let ck = dir.join("Users/i/AppData/Roaming/Microsoft/Windows/Cookies");
    fs::create_dir_all(&ck).unwrap();
    fs::write(ck.join("i@bing[1].txt"), "MUID\nABC\nbing.com/\n1024\n2840000000\n31000000\n1950000000\n30900000\n*\n").unwrap();
    // Un texte quelconque dans le même dossier n'est pas un cookie.
    fs::write(ck.join("notes.txt"), "rien à voir\n").unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let cancel = AtomicBool::new(false);
    let x = browser::extract(vol, find(vol, "/Users/i/Favorites/Liens/Bing.url"), &cancel).unwrap();
    assert_eq!(
        (x.artifact.browser, x.entries[0].url.as_str(), x.entries[0].get("Dossier")),
        (Browser::InternetExplorer, "https://www.bing.com/", Some("Liens"))
    );
    let x = browser::extract(vol, find(vol, "/Users/i/AppData/Roaming/Microsoft/Windows/Cookies/i@bing[1].txt"), &cancel).unwrap();
    assert_eq!((x.entries[0].title.as_str(), x.entries[0].get("Valeur")), ("MUID", Some("ABC")));
    let id = find(vol, "/Users/i/AppData/Roaming/Microsoft/Windows/Cookies/notes.txt");
    assert!(browser::extract(vol, id, &cancel).is_err());
    let head = vol.read_head(id, 4096).unwrap();
    assert_ne!(browser::refine(sig::identify(&head, "txt"), &vol.catalog.path(id), &head).category, Category::Browser);
}

/// Fichiers de navigateur copiés ailleurs ou renommés : reconnus à leur
/// contenu (tables des bases, JSON décompressé des sessions de Firefox), comme
/// le fait l'identification par signature, puis lus comme à leur place. Le
/// chemin dit encore ce qu'il peut (navigateur, profil) ; sinon, le navigateur
/// est celui de la famille (Chromium, Firefox, Safari).
#[test]
fn fichiers_deplaces_ou_renommes_et_navigateurs_mobiles() {
    let dir = scratch("renommes");
    chromium_profile(&dir, "source/chrome");
    gecko_profile(&dir, "source/firefox");
    let dest = dir.join("Users/eve/Desktop/copie");
    fs::create_dir_all(&dest).unwrap();
    fs::copy(dir.join("source/chrome/History"), dest.join("h.db")).unwrap();
    fs::copy(dir.join("source/chrome/Network/Cookies"), dest.join("c.dat")).unwrap();
    fs::copy(dir.join("source/firefox/places.sqlite"), dest.join("p")).unwrap();
    fs::copy(dir.join("source/firefox/sessionstore-backups/recovery.jsonlz4"), dest.join("session.bak")).unwrap();
    // Android : Samsung Internet et Firefox, dans les dossiers de données des applications.
    chromium_profile(&dir, "data/data/com.sec.android.app.sbrowser/app_sbrowser/Default");
    gecko_profile(&dir, "data/data/org.mozilla.firefox/files/mozilla/x1y2z3.default");
    // Une base quelconque n'est pas un historique.
    db(&dir, "Users/eve/Desktop/copie/autre.db", "CREATE TABLE urls(id INTEGER, url TEXT); CREATE TABLE notes(t TEXT);");

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let cancel = AtomicBool::new(false);
    let typ = |p: &str| sig::identify_in(vol, find(vol, p)).0;
    for (p, t) in [
        ("/Users/eve/Desktop/copie/h.db", "Historique Chromium"),
        ("/Users/eve/Desktop/copie/c.dat", "Cookies Chromium"),
        ("/Users/eve/Desktop/copie/p", "Historique et favoris Firefox"),
        ("/Users/eve/Desktop/copie/session.bak", "Session Firefox"),
        ("/source/chrome/Favicons", "Favicons Chromium"),
        ("/source/firefox/favicons.sqlite", "Favicons Firefox"),
        ("/source/firefox/cookies.sqlite", "Cookies Firefox"),
    ] {
        let i = typ(p);
        assert_eq!((i.type_name(), i.category, i.by_content), (t, Category::Browser, true), "{p}");
    }
    assert_eq!(typ("/Users/eve/Desktop/copie/autre.db").type_name(), "SQLite");

    let x = browser::extract(vol, find(vol, "/Users/eve/Desktop/copie/h.db"), &cancel).unwrap();
    assert_eq!((x.artifact.store, x.artifact.browser, x.artifact.profile.as_str()), (Store::ChromiumHistory, Browser::Chromium, "eve"));
    assert_eq!(x.entries.iter().filter(|e| e.kind == Kind::Visit).count(), 3);
    let x = browser::extract(vol, find(vol, "/Users/eve/Desktop/copie/session.bak"), &cancel).unwrap();
    assert_eq!((x.artifact.store, x.artifact.browser), (Store::FirefoxSession, Browser::Firefox));
    assert!(x.entries.iter().any(|e| e.url == "https://ferme.example/"));
    let x = browser::extract(vol, find(vol, "/Users/eve/Desktop/copie/p"), &cancel).unwrap();
    assert!(x.entries.iter().any(|e| e.kind == Kind::Visit && e.url == "http://onion.example/"));
    assert!(browser::extract(vol, find(vol, "/Users/eve/Desktop/copie/autre.db"), &cancel).is_err());

    let x = browser::extract(vol, find(vol, "/data/data/com.sec.android.app.sbrowser/app_sbrowser/Default/History"), &cancel).unwrap();
    assert_eq!(x.artifact.browser, Browser::SamsungInternet);
    let x = browser::extract(vol, find(vol, "/data/data/org.mozilla.firefox/files/mozilla/x1y2z3.default/cookies.sqlite"), &cancel).unwrap();
    assert_eq!((x.artifact.store, x.artifact.browser), (Store::FirefoxCookies, Browser::Firefox));
    let a = browser::recognize("/private/var/mobile/Library/Safari/History.db", &[]).unwrap();
    assert_eq!((a.browser, a.store), (Browser::Safari, Store::SafariHistory));
    let a = browser::recognize("/data/data/com.android.chrome/app_chrome/Default/History", &[]).unwrap();
    assert_eq!(a.browser, Browser::Chrome);
}

// ------------------------------------------------------------------------
// Quinzième passe : dossiers nommés d'après un navigateur, sauvegardes,
// noms évocateurs, caches et onglets.

fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

/// Commande SNSS : taille (16 bits, numéro compris), numéro, contenu.
fn snss_command(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut c = ((payload.len() + 1) as u16).to_le_bytes().to_vec();
    c.push(id);
    c.extend(payload);
    c
}

/// Pickle d'une page d'onglet (UpdateTabNavigation).
fn snss_nav(tab: i32, index: i32, url: &str, title: &str, t: i64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(tab.to_le_bytes());
    b.extend(index.to_le_bytes());
    b.extend((url.len() as i32).to_le_bytes());
    b.extend(url.as_bytes());
    pad4(&mut b);
    let units: Vec<u16> = title.encode_utf16().collect();
    b.extend((units.len() as i32).to_le_bytes());
    for u in units {
        b.extend(u.to_le_bytes());
    }
    pad4(&mut b);
    for v in [0i32, 0, 0, 0, 0, 0, 0] {
        b.extend(v.to_le_bytes()); // état, transition, post, référent, politique, adresse demandée, agent
    }
    b.extend(webkit(t).to_le_bytes());
    b.extend(0i32.to_le_bytes());
    b.extend(200i32.to_le_bytes());
    let mut out = (b.len() as u32).to_le_bytes().to_vec();
    out.extend(b);
    out
}

/// En-têtes d'une réponse gardée par Chromium (HttpResponseInfo).
fn response_info(headers: &str, t: i64) -> Vec<u8> {
    let raw = format!("{}\0\0", headers.replace('\n', "\0"));
    let mut b = Vec::new();
    b.extend(0i32.to_le_bytes());
    b.extend(webkit(t).to_le_bytes());
    b.extend(webkit(t + 1).to_le_bytes());
    b.extend((raw.len() as i32).to_le_bytes());
    b.extend(raw.as_bytes());
    pad4(&mut b);
    let mut out = (b.len() as u32).to_le_bytes().to_vec();
    out.extend(b);
    out
}

/// Entrée du cache simple de Chromium : en-tête, clé, contenu, fin du flux 1, en-têtes HTTP, fin du flux 0.
fn simple_entry(key: &str, body: &[u8], headers: &str, t: i64) -> Vec<u8> {
    let eof = |size: usize| {
        let mut e = 0xf4fa_6f45_970d_41d8u64.to_le_bytes().to_vec();
        e.extend(1u32.to_le_bytes());
        e.extend(0u32.to_le_bytes());
        e.extend((size as u32).to_le_bytes());
        e.extend(0u32.to_le_bytes());
        e
    };
    let mut f = 0xfcfb_6d1b_a772_5c30u64.to_le_bytes().to_vec();
    f.extend(5u32.to_le_bytes());
    f.extend((key.len() as u32).to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(key.as_bytes());
    f.extend(body);
    f.extend(eof(body.len()));
    let info = response_info(headers, t);
    f.extend(&info);
    f.extend(eof(info.len()));
    f
}

/// En-tête d'un fichier de blocs du cache de Chromium, blocs `used` alloués.
fn block_header(entry_size: u32, this_file: i16, used: &[usize]) -> Vec<u8> {
    let mut h = vec![0u8; 8192];
    h[0..4].copy_from_slice(&0xC104_CAC3u32.to_le_bytes());
    h[4..8].copy_from_slice(&0x20000u32.to_le_bytes());
    h[8..10].copy_from_slice(&this_file.to_le_bytes());
    h[12..16].copy_from_slice(&entry_size.to_le_bytes());
    for &b in used {
        let w = 80 + (b / 32) * 4;
        let v = u32::from_le_bytes(h[w..w + 4].try_into().unwrap()) | 1 << (b % 32);
        h[w..w + 4].copy_from_slice(&v.to_le_bytes());
    }
    h
}

/// Entrée (EntryStore) du cache par blocs : 256 octets.
fn block_entry(key: &str, t: i64, head: (u32, u32), body: (u32, u32)) -> Vec<u8> {
    let mut e = vec![0u8; 256];
    e[24..32].copy_from_slice(&webkit(t).to_le_bytes());
    e[32..36].copy_from_slice(&(key.len() as u32).to_le_bytes());
    e[40..44].copy_from_slice(&head.1.to_le_bytes());
    e[44..48].copy_from_slice(&body.1.to_le_bytes());
    e[56..60].copy_from_slice(&head.0.to_le_bytes());
    e[60..64].copy_from_slice(&body.0.to_le_bytes());
    e[96..96 + key.len()].copy_from_slice(key.as_bytes());
    e
}

/// Entrée de cache2 (Firefox) : contenu, métadonnées gros-boutistes, position des métadonnées.
fn gecko_cache_entry(key: &str, body: &[u8], fetched: u32) -> Vec<u8> {
    let mut f = body.to_vec();
    let off = f.len() as u32;
    f.extend(0u32.to_be_bytes());
    if !body.is_empty() {
        f.extend(0u16.to_be_bytes());
    }
    for v in [3u32, 2, fetched, fetched, 0, u32::MAX, key.len() as u32, 0] {
        f.extend(v.to_be_bytes());
    }
    f.extend(key.as_bytes());
    f.push(0);
    f.extend(b"request-method\0GET\0response-head\0HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\0");
    f.extend(off.to_be_bytes());
    f
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// Ce que l'extraction a trouvé, par chemin.
struct Found {
    store: Store,
    browser: Browser,
    origin: browser::Origin,
    entries: Vec<browser::Entry>,
    notes: Vec<String>,
}

fn survey_all(vol: &std::sync::Arc<Volume>) -> (std::collections::BTreeMap<String, Found>, browser::Survey) {
    let files: Vec<u32> = (1..vol.catalog.nodes.len() as u32).filter(|&i| !vol.catalog.nodes[i as usize].is_dir).collect();
    let typed = |id: u32| browser::store_of(&sig::identify_in(vol, id).0).is_some();
    let survey = browser::survey(vol, &files, &typed);
    let cancel = AtomicBool::new(false);
    let mut out = std::collections::BTreeMap::new();
    for &id in &survey.leads {
        if let Some(x) = browser::examine(vol, id, &cancel).unwrap_or_else(|e| panic!("{} : {e}", vol.catalog.path(id))) {
            let a = x.artifact;
            out.insert(vol.catalog.path(id), Found { store: a.store, browser: a.browser, origin: a.origin, entries: x.entries, notes: x.notes });
        }
    }
    (out, survey)
}

#[test]
fn sauvegardes_dossiers_nommes_et_noms_evocateurs() {
    let dir = scratch("sauvegardes");
    // Une copie de profil Chrome dans une sauvegarde : ni « User Data », ni « Default ».
    chromium_profile(&dir, "Sauvegardes/Chrome 2023");
    let mut session = b"SNSS".to_vec();
    session.extend(1i32.to_le_bytes());
    session.extend(snss_command(0, &[1, 0, 0, 0, 5, 0, 0, 0]));
    session.extend(snss_command(6, &snss_nav(5, 0, "https://onglet.example/", "Onglet ouvert", 1_700_000_300)));
    session.extend(snss_command(7, &[5, 0, 0, 0, 0, 0, 0, 0]));
    put(&dir, "Sauvegardes/Chrome 2023/Sessions/Session_13340000000000000", &session);
    // Le nom du fichier lui-même désigne le navigateur.
    fs::copy(dir.join("Sauvegardes/Chrome 2023/History"), dir.join("Sauvegardes/Edge_Backup.History")).unwrap();
    gecko_profile(&dir, "Sauvegardes/Chrome 2023/vieux firefox mélangé");
    // Une base Firefox rangée sous un dossier Chrome : le format l'emporte, et c'est dit.
    fs::copy(dir.join("Sauvegardes/Chrome 2023/vieux firefox mélangé/places.sqlite"), dir.join("Sauvegardes/Chrome 2023/places.sqlite")).unwrap();
    // Un dossier dont le nom désigne Edge : la famille du format (Chromium) est précisée par lui.
    fs::create_dir_all(dir.join("Sauvegardes/Edge_Backup/Default")).unwrap();
    fs::copy(dir.join("Sauvegardes/Chrome 2023/History"), dir.join("Sauvegardes/Edge_Backup/Default/History")).unwrap();
    // Firefox ancien, avec son cache.
    gecko_profile(&dir, "Backup/firefox_ancien");
    put(&dir, "Backup/firefox_ancien/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567", &gecko_cache_entry("O^partitionKey=%28https%2Csite.example%29,a,:https://cdn.example/logo.png", PNG, 1_700_000_400));
    put(&dir, "Backup/firefox_ancien/cache2/doomed/89ABCDEF0123456789ABCDEF0123456789ABCDEF", &gecko_cache_entry(":https://efface.example/", b"", 1_700_000_500));
    // Fichiers au nom évocateur, hors de tout dossier de navigateur.
    put(&dir, "Users/alice/Documents/mes_bookmarks.txt", b"Sites utiles :\nhttps://exemple.fr/a (le premier)\nhttp://deux.example/b.\n");
    put(&dir, "Users/alice/Documents/historique.txt", b"Rien que du texte, sans adresse.\n");
    put(&dir, "Users/alice/.bash_history", b"curl https://ne-doit-pas-sortir.example/\n");
    put(&dir, "Users/alice/Documents/rapport.js", b"// bookmarks\nfetch('https://code.example/')\n");
    put(
        &dir,
        "Users/alice/Documents/bookmarks-2023-05-01.json",
        br#"{"guid":"root________","title":"","typeCode":2,"root":"placesRoot","children":[{"title":"Menu","typeCode":2,"root":"bookmarksMenuFolder","children":[{"title":"Sauve","typeCode":1,"uri":"https://sauve.example/","dateAdded":1700000000000000}]}]}"#,
    );
    // Formats communs, reconnus à leur contenu où qu'ils soient.
    let html = br#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<TITLE>Bookmarks</TITLE>
<DL><p>
<DT><H3>Travail</H3>
<DL><p><DT><A HREF="https://exporte.example/" ADD_DATE="1700000000">Exporte</A></DL><p>
</DL><p>"#;
    put(&dir, "Users/alice/Desktop/export.html", html);
    put(&dir, "Users/alice/Desktop/chrome_favoris.html", html);
    put(&dir, "Users/alice/Downloads/cookies.txt", b"# Netscape HTTP Cookie File\n.exemple.fr\tTRUE\t/\tTRUE\t1800000000\tsid\tabc\n");

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let (found, survey) = survey_all(vol);
    let get = |p: &str| found.get(p).unwrap_or_else(|| panic!("{p} non trouvé ; trouvés : {:?}", found.keys().collect::<Vec<_>>()));
    use browser::Origin::*;

    let h = get("/Sauvegardes/Chrome 2023/History");
    assert_eq!((h.store, h.browser, h.origin), (Store::ChromiumHistory, Browser::Chrome, Folder));
    assert!(h.notes.iter().any(|n| n.contains("Sauvegardes/Chrome 2023")), "{:?}", h.notes);
    let b = get("/Sauvegardes/Chrome 2023/Bookmarks");
    assert_eq!((b.store, b.browser, b.origin), (Store::ChromiumBookmarks, Browser::Chrome, Folder));
    let s = get("/Sauvegardes/Chrome 2023/Sessions/Session_13340000000000000");
    assert_eq!((s.store, s.browser), (Store::ChromiumSession, Browser::Chrome));
    assert_eq!((s.entries[0].url.as_str(), s.entries[0].title.as_str(), s.entries[0].time), ("https://onglet.example/", "Onglet ouvert", Some(1_700_000_300)));
    let m = get("/Sauvegardes/Chrome 2023/vieux firefox mélangé/places.sqlite");
    // « vieux firefox mélangé » est le dossier le plus proche : il désigne Firefox, d'accord avec le format.
    assert_eq!((m.store, m.browser), (Store::FirefoxPlaces, Browser::Firefox));
    let f = get("/Sauvegardes/Chrome 2023/places.sqlite");
    assert_eq!((f.store, f.browser, f.origin), (Store::FirefoxPlaces, Browser::Firefox, Folder));
    assert!(f.notes.iter().any(|n| n.contains("le navigateur retenu est celui du format")), "{:?}", f.notes);
    let o = get("/Sauvegardes/Edge_Backup.History");
    assert_eq!((o.store, o.browser, o.origin), (Store::ChromiumHistory, Browser::Edge, Elsewhere));
    let e = get("/Sauvegardes/Edge_Backup/Default/History");
    assert_eq!((e.store, e.browser, e.origin), (Store::ChromiumHistory, Browser::Edge, Folder));

    let p = get("/Backup/firefox_ancien/places.sqlite");
    assert_eq!((p.browser, p.origin), (Browser::Firefox, Folder));
    let c = get("/Backup/firefox_ancien/cache2");
    assert_eq!((c.store, c.browser, c.origin), (Store::FirefoxCache, Browser::Firefox, Folder));
    assert_eq!(c.entries.len(), 2);
    let logo = c.entries.iter().find(|x| x.url == "https://cdn.example/logo.png").unwrap();
    assert_eq!((logo.kind, logo.time, logo.get("Type de contenu"), logo.get("Site de premier niveau")), (Kind::Cache, Some(1_700_000_400), Some("image/png"), Some("https://site.example")));
    assert!(c.entries.iter().any(|x| x.url == "https://efface.example/" && x.get("Supprimé").is_some()));

    let n = get("/Users/alice/Documents/mes_bookmarks.txt");
    assert_eq!((n.store, n.origin), (Store::NamedFile, Name));
    let urls: Vec<(&str, Kind)> = n.entries.iter().map(|x| (x.url.as_str(), x.kind)).collect();
    assert_eq!(urls, [("https://exemple.fr/a", Kind::Bookmark), ("http://deux.example/b", Kind::Bookmark)]);
    for absent in ["/Users/alice/Documents/historique.txt", "/Users/alice/.bash_history", "/Users/alice/Documents/rapport.js"] {
        assert!(!found.contains_key(absent), "{absent} ne devait rien donner");
    }
    let j = get("/Users/alice/Documents/bookmarks-2023-05-01.json");
    assert_eq!((j.store, j.browser, j.origin), (Store::FirefoxBookmarkBackup, Browser::Firefox, Name));
    assert_eq!(j.entries[0].url, "https://sauve.example/");

    let x = get("/Users/alice/Desktop/export.html");
    assert_eq!((x.store, x.browser, x.origin), (Store::BookmarksHtml, Browser::Other, Elsewhere));
    assert_eq!(x.entries[0].get("Dossier"), Some("Travail"));
    // Le nom du fichier nomme le navigateur d'un format commun.
    assert_eq!(get("/Users/alice/Desktop/chrome_favoris.html").browser, Browser::Chrome);
    let k = get("/Users/alice/Downloads/cookies.txt");
    assert_eq!((k.store, k.origin, k.entries.len()), (Store::CookiesTxt, Elsewhere, 1));

    // Les dossiers nommés d'après un navigateur, avec le nombre de fichiers de chacun.
    let folders: Vec<(String, Browser)> = survey.folders.iter().map(|&(f, b, _)| (vol.catalog.path(f), b)).collect();
    for want in [("/Sauvegardes/Chrome 2023", Browser::Chrome), ("/Sauvegardes/Edge_Backup", Browser::Edge), ("/Backup/firefox_ancien", Browser::Firefox)] {
        assert!(folders.contains(&(want.0.to_string(), want.1)), "{want:?} absent de {folders:?}");
    }
    // Le dossier de cache est une piste, ses fichiers non.
    assert!(!survey.leads.iter().any(|&l| vol.catalog.path(l).contains("/entries/")));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn caches_et_onglets() {
    let dir = scratch("caches");
    let t = 1_700_000_000;
    // Chrome : cache simple, avec son faux index.
    let cache = "Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data";
    let mut fake = 0x656e_7465_7220_796fu64.to_le_bytes().to_vec();
    fake.extend([0u8; 16]);
    put(&dir, &format!("{cache}/index"), &fake);
    put(&dir, &format!("{cache}/0123456789abcdef_0"), &simple_entry("1/0/_dk_https://site.example https://site.example https://site.example/page.html", b"<html>bonjour</html>", "HTTP/1.1 200\nContent-Type: text/html", t));
    put(&dir, &format!("{cache}/fedcba9876543210_0"), &simple_entry("_dk_https://gpu.example sans adresse", b"", "HTTP/1.1 200", t));
    // Edge : cache par blocs ; une entrée en service, une libérée.
    let blocks = "Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/Cache/Cache_Data";
    let mut index = 0xC103_CAC3u32.to_le_bytes().to_vec();
    index.extend([0u8; 1020]);
    put(&dir, &format!("{blocks}/index"), &index);
    let head = response_info("HTTP/1.1 200 OK\nContent-Type: application/javascript\nLast-Modified: Tue, 14 Nov 2023 22:00:00 GMT", t);
    let mut data2 = block_header(1024, 2, &[0]);
    let mut block = head.clone();
    block.resize(1024, 0);
    data2.extend(block);
    put(&dir, &format!("{blocks}/data_2"), &data2);
    let mut data1 = block_header(256, 1, &[0]);
    data1.extend(block_entry("https://edge.example/app.js", t, (0xB002_0000, head.len() as u32), (0x8000_0001, 5)));
    data1.extend(block_entry("https://libere.example/vieux.js", t - 100, (0, 0), (0, 0)));
    put(&dir, &format!("{blocks}/data_1"), &data1);
    put(&dir, &format!("{blocks}/data_0"), &block_header(36, 0, &[]));
    put(&dir, &format!("{blocks}/f_000001"), b"x=1;\n");
    // GPUCache : même format, aucune adresse ; rien à rendre.
    put(&dir, "Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/GPUCache/index", &index);
    // Safari : onglets de la dernière session, onglets fermés, cache.
    let last = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>SessionVersion</key><string>1.0</string><key>SessionWindows</key><array><dict><key>TabStates</key><array>
<dict><key>TabURL</key><string>https://ouvert.example/</string><key>TabTitle</key><string>Ouvert</string><key>LastVisitTime</key><real>721692800</real></dict>
<dict><key>TabURL</key><string>https://second.example/</string><key>TabTitle</key><string>Second</string></dict>
</array></dict></array></dict></plist>"#;
    put(&dir, "Users/carol/Library/Safari/LastSession.plist", last);
    let closed = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ClosedTabOrWindowPersistentStates</key><array><dict><key>PersistentState</key><dict>
<key>TabURL</key><string>https://ferme.example/</string><key>TabTitle</key><string>Ferme</string><key>DateClosed</key><date>2023-11-14T22:15:00Z</date>
</dict><key>PersistentStateType</key><integer>0</integer></dict></array></dict></plist>"#;
    put(&dir, "Users/carol/Library/Safari/RecentlyClosedTabs.plist", closed);
    let c = db(
        &dir,
        "Users/carol/Library/Caches/com.apple.Safari/Cache.db",
        "CREATE TABLE cfurl_cache_response(entry_ID INTEGER PRIMARY KEY, version INTEGER, hash_value INTEGER, storage_policy INTEGER, request_key TEXT UNIQUE, time_stamp TIMESTAMP, partition TEXT);
         CREATE TABLE cfurl_cache_blob_data(entry_ID INTEGER PRIMARY KEY, response_object BLOB, request_object BLOB, proto_props BLOB, user_info BLOB);
         CREATE TABLE cfurl_cache_receiver_data(entry_ID INTEGER PRIMARY KEY, isDataOnFS INTEGER, receiver_data BLOB);
         INSERT INTO cfurl_cache_response VALUES (1,0,0,0,'https://safari.example/image.jpg','2023-11-14 22:13:20',NULL);",
    );
    let resp = b"<plist version=\"1.0\"><dict><key>Array</key><array><string>x</string><dict><key>Content-Type</key><string>image/jpeg</string></dict></array></dict></plist>";
    c.execute("INSERT INTO cfurl_cache_blob_data VALUES (1,?1,NULL,NULL,NULL)", params![&resp[..]]).unwrap();
    c.execute("INSERT INTO cfurl_cache_receiver_data VALUES (1,1,?1)", params![&b"0A1B2C3D-UUID"[..]]).unwrap();
    drop(c);
    // iOS : onglets de Safari.
    let c = db(
        &dir,
        "private/var/mobile/Library/Safari/BrowserState.db",
        "CREATE TABLE tabs (id INTEGER PRIMARY KEY, uuid TEXT, title TEXT, url TEXT, user_visible_url TEXT, last_viewed_time REAL, private_browsing INTEGER, opened_from_link INTEGER, order_index INTEGER);
         CREATE TABLE tab_sessions (id INTEGER PRIMARY KEY, tab_uuid TEXT, session_data BLOB);",
    );
    c.execute("INSERT INTO tabs VALUES (1,'u','Mobile','https://mobile.example/','',?1,1,0,0)", params![cocoa(t)]).unwrap();
    drop(c);
    // Internet Explorer : onglets gardés pour la restauration (fichier OLE, adresses en UTF-16).
    let mut ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
    ole.extend([0u8; 504]);
    for u in "https://ie.example/page".encode_utf16() {
        ole.extend(u.to_le_bytes());
    }
    ole.extend([0u8; 2]);
    put(&dir, "Users/dan/AppData/Local/Microsoft/Internet Explorer/Recovery/Last Active/{0B9D6F2C-1A2B-4C3D-8E9F-001122334455}.dat", &ole);

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let (found, _) = survey_all(vol);
    let get = |p: &str| found.get(p).unwrap_or_else(|| panic!("{p} non trouvé ; trouvés : {:?}", found.keys().collect::<Vec<_>>()));
    use browser::Origin::*;

    let s = get(&format!("/{cache}"));
    assert_eq!((s.store, s.browser, s.origin), (Store::ChromiumCache, Browser::Chrome, Usual));
    assert_eq!(s.entries.len(), 1, "l'entrée sans adresse est écartée");
    let e = &s.entries[0];
    assert_eq!((e.url.as_str(), e.time, e.get("Type de contenu"), e.get("Site de premier niveau")), ("https://site.example/page.html", Some(t + 1), Some("text/html"), Some("https://site.example")));
    assert_eq!(e.get("Taille du contenu"), Some("20 o"));

    let b = get(&format!("/{blocks}"));
    assert_eq!((b.store, b.browser), (Store::ChromiumCache, Browser::Edge));
    let app = b.entries.iter().find(|x| x.url == "https://edge.example/app.js").unwrap();
    assert_eq!((app.time, app.title.as_str(), app.get("Type de contenu"), app.get("Code HTTP")), (Some(t), "f_000001", Some("application/javascript"), Some("HTTP/1.1 200 OK")));
    let freed = b.entries.iter().find(|x| x.url == "https://libere.example/vieux.js").unwrap();
    assert!(freed.get("Supprimé").is_some());
    assert!(!found.keys().any(|k| k.contains("GPUCache")));

    let l = get("/Users/carol/Library/Safari/LastSession.plist");
    assert_eq!((l.store, l.browser, l.origin, l.entries.len()), (Store::SafariSession, Browser::Safari, Usual, 2));
    assert_eq!((l.entries[0].url.as_str(), l.entries[0].time), ("https://ouvert.example/", Some(t)));
    let r = get("/Users/carol/Library/Safari/RecentlyClosedTabs.plist");
    assert_eq!((r.entries[0].url.as_str(), r.entries[0].time), ("https://ferme.example/", Some(t + 100)));
    let w = get("/Users/carol/Library/Caches/com.apple.Safari/Cache.db");
    assert_eq!((w.store, w.browser), (Store::WebKitCache, Browser::Safari));
    assert_eq!((w.entries[0].url.as_str(), w.entries[0].time, w.entries[0].get("Type de contenu")), ("https://safari.example/image.jpg", Some(t), Some("image/jpeg")));
    assert_eq!(w.entries[0].get("Fichier du contenu"), Some("fsCachedData/0A1B2C3D-UUID"));
    let i = get("/private/var/mobile/Library/Safari/BrowserState.db");
    assert_eq!((i.store, i.entries[0].url.as_str(), i.entries[0].time, i.entries[0].get("Navigation privée")), (Store::SafariTabs, "https://mobile.example/", Some(t), Some("oui")));
    let ie = get("/Users/dan/AppData/Local/Microsoft/Internet Explorer/Recovery/Last Active/{0B9D6F2C-1A2B-4C3D-8E9F-001122334455}.dat");
    assert_eq!((ie.store, ie.browser, ie.entries[0].url.as_str(), ie.entries[0].kind), (Store::IeRecovery, Browser::InternetExplorer, "https://ie.example/page", Kind::Session));
    let _ = fs::remove_dir_all(&dir);
}

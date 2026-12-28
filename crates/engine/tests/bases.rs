//! Fichiers rangés dans les bases de données : de vraies bases SQLite,
//! fabriquées ici par SQLite lui-même, que le lecteur d'OExplore (en Rust
//! pur, sans SQLite) doit relire à l'identique.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use rusqlite::{params, Connection};
use oexplore_engine::catalog::{Status, Volume, F_EMBEDDED};
use oexplore_engine::container::{self, Format, Options};
use oexplore_engine::{open_logical, Evidence};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-bases-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Octets pseudo-aléatoires reproductibles.
fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn jpeg(seed: u32, n: usize) -> Vec<u8> {
    let mut v = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00".to_vec();
    v.extend(noise(seed, n));
    v.extend(b"\xFF\xD9");
    v
}

fn png(seed: u32, n: usize) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
    v.extend(noise(seed, n));
    v.extend(b"IEND\xAE\x42\x60\x82");
    v
}

fn expand_all(ev: &Evidence) -> container::Expanded {
    let targets: Vec<(usize, u32)> = ev.volumes.iter().enumerate().flat_map(|(v, vol)| (1..vol.catalog.nodes.len() as u32).map(move |i| (v, i))).collect();
    container::expand(ev, &targets, &Options::default(), &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {})
}

fn find(vol: &Volume, p: &str) -> u32 {
    (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| {
        let all: Vec<String> = (1..vol.catalog.nodes.len() as u32).map(|i| vol.catalog.path(i)).collect();
        panic!("{p} absent ; présents : {all:?}")
    })
}

fn content(vol: &Volume, p: &str) -> Vec<u8> {
    vol.read_head(find(vol, p), usize::MAX).unwrap()
}

/// Fichiers enfants (pas les dossiers) sous un chemin.
/// Fichiers trouvés dans les cellules d'une base (l'espace libre, rangé à part, n'en fait pas partie).
fn files_under(vol: &Volume, prefix: &str) -> Vec<String> {
    let mut v: Vec<String> = (1..vol.catalog.nodes.len() as u32)
        .filter(|&i| !vol.node(i).is_dir)
        .map(|i| vol.catalog.path(i))
        .filter(|p| p.starts_with(prefix) && !p.contains("/$Espace libre/"))
        .collect();
    v.sort();
    v
}

#[test]
fn images_dans_des_bases_sqlite() {
    let dir = scratch("sqlite");

    // Pages de 1024 octets : petites images dans la page, grandes en débordement.
    let photos = dir.join("photos.db");
    let c = Connection::open(&photos).unwrap();
    c.execute_batch(
        "PRAGMA page_size=1024; VACUUM;
         CREATE TABLE contacts (id INTEGER PRIMARY KEY, nom TEXT, avatar BLOB);
         CREATE TABLE \"pièces jointes\" (id INTEGER PRIMARY KEY, nom TEXT, contenu BLOB);
         CREATE INDEX i_avatar ON contacts(avatar);
         CREATE TABLE bruit (k BLOB, v BLOB);",
    )
    .unwrap();
    for i in 1..=200u32 {
        let avatar = (i % 4 != 0).then(|| png(i, 60));
        c.execute("INSERT INTO contacts VALUES (?1, ?2, ?3)", params![i, format!("contact {i}"), avatar]).unwrap();
    }
    for i in 1..=12u32 {
        c.execute("INSERT INTO \"pièces jointes\" VALUES (?1, ?2, ?3)", params![i, format!("p{i}.jpg"), jpeg(1000 + i, 5000 + 700 * i as usize)]).unwrap();
    }
    // Des BLOB qui ne sont pas des fichiers : empreintes, « MZ » nu, synchronisation MP3.
    for i in 0..100u32 {
        let mut mz = b"MZ".to_vec();
        mz.extend(noise(i, 80));
        c.execute("INSERT INTO bruit VALUES (?1, ?2)", params![noise(7000 + i, 32), mz]).unwrap();
    }
    let mut mp3 = vec![0xFF, 0xFB, 0x90, 0x00];
    mp3.extend(noise(1, 200));
    c.execute("INSERT INTO bruit VALUES (?1, NULL)", params![mp3]).unwrap();
    drop(c);

    // WITHOUT ROWID à clé composite (nom, dossier) ; Core Data : 0x01 devant le fichier.
    let app = dir.join("app.sqlite");
    let c = Connection::open(&app).unwrap();
    c.execute_batch(
        "CREATE TABLE fichiers (dossier TEXT, nom TEXT, data BLOB, PRIMARY KEY (nom, dossier)) WITHOUT ROWID;
         CREATE TABLE ZPHOTO (Z_PK INTEGER PRIMARY KEY, ZIMAGE BLOB);",
    )
    .unwrap();
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.extend(noise(9, 9000));
    for (d, n, data) in [("z", "c.jpg", jpeg(3, 400)), ("a", "b.pdf", pdf.clone()), ("a", "a.png", png(5, 6000))] {
        c.execute("INSERT INTO fichiers VALUES (?1, ?2, ?3)", params![d, n, data]).unwrap();
    }
    let mut core_data = vec![1u8];
    core_data.extend(jpeg(8, 3000));
    c.execute("INSERT INTO ZPHOTO VALUES (7, ?1)", params![core_data]).unwrap();
    drop(c);

    // UTF-16, pages de 65536 : images en base64 dans des colonnes texte.
    let web = dir.join("web.db");
    let c = Connection::open(&web).unwrap();
    c.execute_batch("PRAGMA encoding='UTF-16le'; PRAGMA page_size=65536; CREATE TABLE pages (id INTEGER PRIMARY KEY, icone TEXT);").unwrap();
    let icon = png(11, 900);
    let b64 = |b: &[u8]| -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        b.chunks(3)
            .flat_map(|c| {
                let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
                (0..4).map(move |i| if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
            })
            .collect()
    };
    c.execute("INSERT INTO pages VALUES (1, ?1)", params![format!("data:image/png;base64,{}", b64(&icon))]).unwrap();
    c.execute("INSERT INTO pages VALUES (2, 'un texte ordinaire, assez long pour être examiné, sans fichier dedans')", []).unwrap();
    drop(c);

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    assert_eq!(out.report.containers, 3, "{}", out.report.summary());
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];

    // Les avatars (150) et les pièces jointes (12), sous leur table ; rien du bruit,
    // et l'index sur les avatars ne les double pas.
    assert_eq!(files_under(vol, "/photos.db/contacts/").len(), 150);
    assert!(files_under(vol, "/photos.db/bruit").is_empty(), "{:?}", files_under(vol, "/photos.db/bruit"));
    assert_eq!(files_under(vol, "/photos.db/").len(), 162);
    assert_eq!(content(vol, "/photos.db/contacts/7_avatar.png"), png(7, 60));
    for i in 1..=12u32 {
        let p = format!("/photos.db/pièces jointes/{i}_contenu.jpg");
        assert_eq!(content(vol, &p), jpeg(1000 + i, 5000 + 700 * i as usize), "{p}");
    }
    let n = find(vol, "/photos.db/pièces jointes/3_contenu.jpg");
    assert_eq!(vol.node(n).status, Status::Virtual);
    assert!(vol.node(n).flags & F_EMBEDDED != 0);
    // Lecture au milieu d'une valeur en débordement.
    let mut part = [0u8; 64];
    assert_eq!(vol.read_node(n, 3000, &mut part).unwrap(), 64);
    assert_eq!(&part[..], &jpeg(1003, 7100)[3000..3064]);

    // WITHOUT ROWID : rang dans l'ordre de la clé, colonnes clé d'abord.
    assert_eq!(content(vol, "/app.sqlite/fichiers/1_data.png"), png(5, 6000));
    assert_eq!(content(vol, "/app.sqlite/fichiers/2_data.pdf"), pdf);
    assert_eq!(content(vol, "/app.sqlite/fichiers/3_data.jpg"), jpeg(3, 400));
    assert_eq!(content(vol, "/app.sqlite/ZPHOTO/7_ZIMAGE.jpg"), jpeg(8, 3000));

    // Base64 dans un texte UTF-16 ; le texte ordinaire ne donne rien.
    assert_eq!(content(vol, "/web.db/pages/1_icone.png"), icon);
    assert_eq!(files_under(vol, "/web.db/").len(), 1);

    // L'aperçu (inventaire sans greffe) voit la même chose.
    let photos_id = find(&ev.volumes[0], "/photos.db");
    let l = container::list(&ev.volumes[0], photos_id, Format::Sqlite, container::CrcPolicy::Off, &container::Passwords::default(), &AtomicBool::new(false)).unwrap();
    assert_eq!(l.format, "SQLite");
    assert_eq!(l.children.iter().filter(|c| c.path[0] != "$Espace libre").count(), 162);
    let _ = fs::remove_dir_all(&dir);
}

/// Copie une base et son journal pendant que la connexion est ouverte : le
/// journal n'est pas encore reporté dans la base.
fn snapshot(db: &Path, dest: &Path) {
    fs::create_dir_all(dest).unwrap();
    let name = db.file_name().unwrap().to_str().unwrap();
    fs::copy(db, dest.join(name)).unwrap();
    fs::copy(db.with_file_name(format!("{name}-wal")), dest.join(format!("{name}-wal"))).unwrap();
}

#[test]
fn journal_wal_non_reporte() {
    let dir = scratch("wal");
    let live = dir.join("vivant");
    fs::create_dir_all(&live).unwrap();
    let db = live.join("messages.db");
    let c = Connection::open(&db).unwrap();
    let _: String = c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)).unwrap();
    c.execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE t (id INTEGER PRIMARY KEY, data BLOB);").unwrap();
    c.execute("INSERT INTO t VALUES (1, ?1)", params![png(1, 3000)]).unwrap();
    let _: (i64, i64, i64) = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    // La deuxième image n'existe que dans le journal.
    c.execute("INSERT INTO t VALUES (2, ?1)", params![jpeg(2, 20_000)]).unwrap();
    snapshot(&db, &dir.join("saisie"));
    drop(c);
    fs::remove_dir_all(&live).unwrap();
    // La même base, sans son journal.
    fs::create_dir_all(dir.join("seule")).unwrap();
    fs::copy(dir.join("saisie/messages.db"), dir.join("seule/messages.db")).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    assert!(out.report.formats.iter().any(|(f, n)| *f == "SQLite (avec journal WAL)" && *n == 1), "{}", out.report.summary());
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    assert_eq!(content(vol, "/saisie/messages.db/t/1_data.png"), png(1, 3000));
    assert_eq!(content(vol, "/saisie/messages.db/t/2_data.jpg"), jpeg(2, 20_000));
    assert_eq!(files_under(vol, "/seule/messages.db/"), ["/seule/messages.db/t/1_data.png"]);
    // L'espace libre de la base est rangé à part, pour la recherche et le carving.
    let free = find(vol, "/seule/messages.db/$Espace libre/blocs_libres.bin");
    assert!(vol.data_len(free) > 0);
    // Des octets mis bout à bout, pas un fichier : pas de type.
    assert!(vol.node(free).is_raw_area() && oexplore_engine::sig::identify_in(vol, free).0.ftype.is_none());
    assert!(!vol.node(find(vol, "/seule/messages.db/t/1_data.png")).is_raw_area());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn base_abimee_sans_panique() {
    let dir = scratch("abimee");
    let db = dir.join("source.db");
    let c = Connection::open(&db).unwrap();
    c.execute_batch("PRAGMA page_size=512; VACUUM; CREATE TABLE t (id INTEGER PRIMARY KEY, data BLOB);").unwrap();
    for i in 1..=60u32 {
        c.execute("INSERT INTO t VALUES (?1, ?2)", params![i, jpeg(i, 300 + 37 * i as usize)]).unwrap();
    }
    drop(c);
    let good = fs::read(&db).unwrap();
    fs::remove_file(&db).unwrap();
    let pages = good.len() / 512;
    // Tronquée ; pages écrasées par d'autres (boucles dans l'arbre) ; pointeurs au hasard.
    fs::write(dir.join("tronquee.db"), &good[..good.len() / 2]).unwrap();
    let mut looped = good.clone();
    for (from, to) in [(2, 5), (3, pages - 1), (1, 4)] {
        let page = good[(from - 1) * 512..from * 512].to_vec();
        looped[(to - 1) * 512..to * 512].copy_from_slice(&page);
    }
    fs::write(dir.join("boucles.db"), &looped).unwrap();
    let mut scrambled = good.clone();
    for (k, i) in (600..good.len()).step_by(97).enumerate() {
        scrambled[i] = noise(k as u32, 1)[0];
    }
    fs::write(dir.join("brouillee.db"), &scrambled).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    // L'extraction va au bout ; les anomalies sont notées avec le chemin de la base.
    assert!(!out.report.interrupted);
    assert!(!out.report.problems.is_empty());
    assert!(out.report.problems.iter().all(|p| p.contains(".db")), "{:?}", out.report.problems);
    // Ce qui reste lisible est retrouvé, intact.
    let ev2 = out.ev.expect("des images retrouvées malgré les dégâts");
    let vol = &ev2.volumes[0];
    let mut intact = 0;
    for p in files_under(vol, "/tronquee.db/") {
        let id: u32 = p.rsplit('/').next().unwrap().split('_').next().unwrap().parse().unwrap();
        intact += usize::from(content(vol, &p) == jpeg(id, 300 + 37 * id as usize));
    }
    assert!(intact > 0, "rien retrouvé dans la base tronquée");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bases_detectees() {
    assert_eq!(container::detect(b"SQLite format 3\x00\x10\x00", "db"), Some(Format::Sqlite));
    assert_eq!(container::detect(b"CMMM\x15\x00\x00\x00", "db"), Some(Format::ThumbCache));
    let ident = oexplore_engine::sig::identify(b"SQLite format 3\x00\x10\x00", "db");
    assert!(container::is_database_container(&ident, "db"));
    // Ni l'une ni l'autre n'est signalée comme d'une extension trompeuse.
    assert!(!ident.mismatch);
    assert!(!oexplore_engine::sig::identify(b"CMMM\x15\x00\x00\x00", "db").mismatch);
    // Thumbs.db est un fichier OLE, mais une base : pas un document.
    let ole = oexplore_engine::sig::identify(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "db");
    assert!(container::is_database_container(&ole, "db"));
    assert!(!container::is_database_container(&ole, "doc"));
}

/// Lignes effacées d'une base fabriquée par SQLite : retrouvées dans les blocs
/// libres, la zone non allouée et les pages libres, avec leur origine.
#[test]
fn enregistrements_effaces_retrouves() {
    let dir = scratch("effaces");
    let db = dir.join("clients.db");
    {
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "PRAGMA secure_delete=OFF; PRAGMA page_size=1024; PRAGMA auto_vacuum=NONE;
             CREATE TABLE clients (id INTEGER PRIMARY KEY, nom TEXT NOT NULL, montant INTEGER, note TEXT);",
        )
        .unwrap();
        for i in 1..=300 {
            c.execute("INSERT INTO clients (nom, montant, note) VALUES (?1, ?2, ?3)", params![format!("Client numéro {i}"), i * 10, format!("note confidentielle {i}")]).unwrap();
        }
        // Lignes isolées : blocs libres. Plage entière : pages libres.
        c.execute("DELETE FROM clients WHERE id % 17 = 0 AND id < 150", []).unwrap();
        c.execute("DELETE FROM clients WHERE id BETWEEN 200 AND 260", []).unwrap();
    }
    let data = fs::read(&db).unwrap();
    let src = oexplore_engine::source::MemSource(std::sync::Arc::from(data));
    let listing = oexplore_engine::container::sqlite::scan(&src, None, &AtomicBool::new(false)).unwrap();
    let csv = listing
        .children
        .iter()
        .find(|c| c.path == ["$Enregistrements effacés", "clients.csv"])
        .unwrap_or_else(|| panic!("CSV absent ; notes : {:?}", listing.notes));
    let container::ChildData::Inline(bytes) = &csv.data else { panic!("CSV non en mémoire") };
    let text = String::from_utf8_lossy(bytes);
    // Plage effacée : des lignes entières, clé comprise, dont certaines dans une page libre.
    let range = (200..=260).filter(|i| text.contains(&format!("\"{i}\";\"oui\";\"{i}\";\"Client numéro {i}\";\"{}\";\"note confidentielle {i}\"", i * 10))).count();
    assert!(range >= 8, "{range} ligne(s) de la plage retrouvée(s) :\n{text}");
    assert!(text.contains("page libre"), "{text}");
    // Lignes isolées : retrouvées (bloc libre ou zone non allouée), avec leur contenu.
    let isolated = (1..150).filter(|i| i % 17 == 0).filter(|i| text.contains(&format!("\"Client numéro {i}\""))).count();
    assert!(isolated >= 6, "{isolated} ligne(s) isolée(s) retrouvée(s) sur 8 :\n{text}");
    // Aucune ligne encore présente n'est donnée pour effacée.
    for i in [1, 16, 18, 150, 199, 261, 300] {
        assert!(!text.contains(&format!("\"Client numéro {i}\"")), "ligne {i} présente donnée pour effacée");
    }
    assert!(listing.notes.is_empty(), "{:?}", listing.notes);
    let _ = fs::remove_dir_all(&dir);
}

/// Base en mode WAL : l'état d'avant le journal (lignes effacées ou modifiées
/// par les transactions du journal) est retrouvé dans le fichier principal.
#[test]
fn etat_avant_le_journal_wal() {
    let dir = scratch("avant-wal");
    let db = dir.join("notes.db");
    let c = Connection::open(&db).unwrap();
    let _: String = c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0)).unwrap();
    c.execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE notes (id INTEGER PRIMARY KEY, texte TEXT);").unwrap();
    for i in 1..=20 {
        c.execute("INSERT INTO notes (texte) VALUES (?1)", params![format!("version d'origine {i}")]).unwrap();
    }
    let _: (i64, i64, i64) = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    // Dans le journal seulement : une ligne effacée, une ligne modifiée deux fois.
    c.execute("DELETE FROM notes WHERE id = 5", []).unwrap();
    c.execute("UPDATE notes SET texte = 'modifiée une fois' WHERE id = 7", []).unwrap();
    c.execute("UPDATE notes SET texte = 'modifiée deux fois' WHERE id = 7", []).unwrap();
    snapshot(&db, &dir.join("saisie"));
    drop(c);
    let main = fs::read(dir.join("saisie/notes.db")).unwrap();
    let wal = fs::read(dir.join("saisie/notes.db-wal")).unwrap();
    let (m, w) = (oexplore_engine::source::MemSource(std::sync::Arc::from(main)), oexplore_engine::source::MemSource(std::sync::Arc::from(wal)));
    let listing = oexplore_engine::container::sqlite::scan(&m, Some(&w), &AtomicBool::new(false)).unwrap();
    let csv = listing.children.iter().find(|c| c.path == ["$Enregistrements effacés", "notes.csv"]).unwrap_or_else(|| panic!("CSV absent : {:?}", listing.notes));
    let container::ChildData::Inline(bytes) = &csv.data else { panic!() };
    let text = String::from_utf8_lossy(bytes);
    assert!(text.contains("\"5\";\"oui\";\"5\";\"version d'origine 5\""), "{text}");
    assert!(text.contains("\"version d'origine 7\""), "{text}");
    assert!(text.contains("avant le journal WAL"), "{text}");
    // Version intermédiaire, remplacée dans le journal lui-même.
    assert!(text.contains("\"modifiée une fois\""), "{text}");
    // L'état actuel n'est pas donné pour effacé.
    assert!(!text.contains("\"modifiée deux fois\""), "{text}");
    assert!(!text.contains("\"version d'origine 6\""), "{text}");
    let _ = fs::remove_dir_all(&dir);
}

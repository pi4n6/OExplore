//! Texte des fichiers pour l'indexation du contenu (`texte`), puis index
//! (`index`) : sur des fichiers fabriqués ici, lus à travers le moteur.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use oexplore_engine::catalog::Volume;
use oexplore_engine::index::{requete, Ecrivain, Index, Prepare};
use oexplore_engine::texte::{self, Etat, Issue, Options};
use oexplore_engine::{open_logical, sig};

/// Aucun extracteur externe.
struct Aucun;

impl texte::Externe for Aucun {
    fn prend(&self, _: &Arc<Volume>, _: u32, _: &sig::Ident) -> Option<Result<texte::Lecture, String>> {
        None
    }
    fn extraire(&self, _: &Arc<Volume>, _: u32, _: &sig::Ident, _: Option<&[u8]>, _: &AtomicBool, _: &mut dyn FnMut(String, String)) -> Result<(), String> {
        Ok(())
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-texte-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Archive ZIP sans compression.
fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let crc = |b: &[u8]| {
        let mut c = !0u32;
        for &x in b {
            c ^= x as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        !c
    };
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let off = out.len() as u32;
        let common = [&20u16.to_le_bytes()[..], &0u16.to_le_bytes(), &0u16.to_le_bytes(), &0u16.to_le_bytes(), &0x21u16.to_le_bytes(), &crc(data).to_le_bytes(), &(data.len() as u32).to_le_bytes(), &(data.len() as u32).to_le_bytes(), &(name.len() as u16).to_le_bytes(), &0u16.to_le_bytes()].concat();
        out.extend([&0x0403_4b50u32.to_le_bytes()[..], &common, name.as_bytes(), data].concat());
        central.extend([&0x0201_4b50u32.to_le_bytes()[..], &20u16.to_le_bytes(), &common, &[0u8; 10], &off.to_le_bytes(), name.as_bytes()].concat());
    }
    let (cd, n) = (out.len() as u32, entries.len() as u16);
    let len = central.len() as u32;
    out.extend(central);
    out.extend([&0x0605_4b50u32.to_le_bytes()[..], &[0u8; 4], &n.to_le_bytes(), &n.to_le_bytes(), &len.to_le_bytes(), &cd.to_le_bytes(), &0u16.to_le_bytes()].concat());
    out
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            // Rien de lisible : octets de contrôle et 0xFF.
            [0u8, 1, 2, 0xFF, 0x7F, 0x10][(x % 6) as usize]
        })
        .collect()
}

struct Lu {
    issue: Issue,
    parties: Vec<(String, String)>,
}

fn lire(vol: &Arc<Volume>, id: u32, opts: &Options, reserves: &Mutex<HashSet<[u8; 32]>>) -> Lu {
    lire_connu(vol, id, None, opts, reserves)
}

/// `connu` : SHA-256 du contenu, quand il a été calculé (empreintes des fichiers).
fn lire_connu(vol: &Arc<Volume>, id: u32, connu: Option<[u8; 32]>, opts: &Options, reserves: &Mutex<HashSet<[u8; 32]>>) -> Lu {
    let ident = sig::identify_in(vol, id).0;
    let mut parties = Vec::new();
    let reserver = |d: &[u8; 32]| reserves.lock().unwrap().insert(*d);
    let issue = texte::extraire(vol, id, &ident, None, connu, opts, &Aucun, &reserver, &AtomicBool::new(false), &mut |n, t| parties.push((n, t)));
    Lu { issue, parties }
}

/// Octets de hasard (contenu chiffré).
fn alea(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

fn id_de(vol: &Volume, nom: &str) -> u32 {
    (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == nom).unwrap_or_else(|| panic!("{nom} absent"))
}

#[test]
fn texte_de_chaque_sorte_de_fichier() {
    let dir = scratch("sortes");
    fs::write(dir.join("lettre.txt"), b"Le d\xe9p\xf4t de Dupont, \x80 300.").unwrap();
    fs::write(dir.join("copie.txt"), b"Le d\xe9p\xf4t de Dupont, \x80 300.").unwrap();
    fs::write(dir.join("page.html"), "<html><body><p>Caf&eacute; cr&egrave;me</p><script>secret()</script></body></html>").unwrap();
    fs::write(dir.join("page2.html"), "<html><body><p>Caf&eacute; cr&egrave;me</p><script>secret()</script></body></html>").unwrap();
    let doc = br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Contrat sign&#233; par Dupont</w:t></w:r></w:p></w:body></w:document>"#;
    let core = br#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Alice Martin</dc:creator></cp:coreProperties>"#;
    let types = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    fs::write(dir.join("contrat.docx"), zip_stored(&[("[Content_Types].xml", types), ("word/document.xml", doc), ("docProps/core.xml", core)])).unwrap();
    let mut bin = noise(1, 3000);
    bin.extend_from_slice(b"motdepasse=soleil42");
    bin.extend(noise(2, 3000));
    bin.extend("Utilisateur".encode_utf16().flat_map(|u| u.to_le_bytes()));
    bin.extend(noise(3, 3000));
    fs::write(dir.join("donnees.dat"), &bin).unwrap();
    fs::write(dir.join("alea.bin"), alea(7, 256 << 10)).unwrap();
    fs::write(dir.join("photo.png"), [&b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"[..], &noise(4, 200)].concat()).unwrap();
    fs::write(dir.join("vide.txt"), b"").unwrap();
    fs::write(dir.join("lot.zip"), zip_stored(&[("dedans.txt", b"texte dans l'archive")])).unwrap();
    {
        let c = rusqlite::Connection::open(dir.join("messages.sqlite")).unwrap();
        c.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY, auteur TEXT, texte TEXT, lu INTEGER);").unwrap();
        c.execute("INSERT INTO messages (auteur, texte, lu) VALUES ('Durand', 'Rendez-vous à la gare à 18 h', 0)", []).unwrap();
        c.execute("INSERT INTO messages (auteur, texte, lu) VALUES ('Dupont', 'Apporte les documents', 1)", []).unwrap();
    }
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let opts = Options::default();
    let reserves = Mutex::new(HashSet::new());
    let texte_de = |l: &Lu| l.parties.iter().map(|p| p.1.as_str()).collect::<Vec<_>>().join("\n");

    // Windows-1252 : accents et euro.
    let sha = sha256(&fs::read(dir.join("lettre.txt")).unwrap());
    let l = lire_connu(vol, id_de(vol, "lettre.txt"), Some(sha), &opts, &reserves);
    assert!(matches!(l.issue, Issue::Fait { erreur: None, .. }), "{:?}", l.issue);
    assert_eq!(texte_de(&l), "Le dépôt de Dupont, € 300.");
    // Même contenu, empreinte déjà calculée : un doublon, sans relecture.
    let c = lire_connu(vol, id_de(vol, "copie.txt"), Some(sha), &opts, &reserves);
    assert!(matches!(c.issue, Issue::Doublon(_)), "{:?}", c.issue);
    assert!(c.parties.is_empty());
    // Sans empreinte calculée, un texte lu au fil est relu.
    assert!(matches!(lire(vol, id_de(vol, "copie.txt"), &opts, &reserves).issue, Issue::Fait { .. }));

    let l = lire(vol, id_de(vol, "page.html"), &opts, &reserves);
    assert_eq!(texte_de(&l), "Café crème");
    // Un document lu en entier est haché avant d'être décodé : sa copie est un doublon.
    assert!(matches!(lire(vol, id_de(vol, "page2.html"), &opts, &reserves).issue, Issue::Doublon(_)));

    let l = lire(vol, id_de(vol, "contrat.docx"), &opts, &reserves);
    let t = texte_de(&l);
    assert!(t.contains("Contrat signé par Dupont") && t.contains("Alice Martin"), "{t}");

    let l = lire(vol, id_de(vol, "donnees.dat"), &opts, &reserves);
    let t = texte_de(&l);
    assert!(t.lines().any(|x| x == "motdepasse=soleil42") && t.lines().any(|x| x == "Utilisateur"), "{t:?}");

    let l = lire(vol, id_de(vol, "messages.sqlite"), &opts, &reserves);
    let t = texte_de(&l);
    assert!(l.parties.iter().any(|p| p.0 == "table « messages »"), "{:?}", l.parties.iter().map(|p| &p.0).collect::<Vec<_>>());
    assert!(t.contains("Durand\tRendez-vous à la gare à 18 h\t0") && t.contains("Apporte les documents"), "{t}");

    // Entropie pas encore calculée : un contenu d'apparence aléatoire est
    // reconnu ici et écarté comme chiffré, au lieu d'indexer ses chaînes de hasard.
    let l = lire(vol, id_de(vol, "alea.bin"), &opts, &reserves);
    assert!(matches!(&l.issue, Issue::Etat(Etat::Ecarte(r)) if r.starts_with("chiffré d'après l'entropie")), "{:?}", l.issue);
    let lu = |chiffre: Option<bool>| {
        let id = id_de(vol, "alea.bin");
        texte::extraire(vol, id, &sig::identify_in(vol, id).0, chiffre, None, &opts, &Aucun, &|_| true, &AtomicBool::new(false), &mut |_, _| {})
    };
    // Verdict déjà connu : il décide.
    assert!(matches!(lu(Some(true)), Issue::Etat(Etat::Ecarte(r)) if r.starts_with("chiffré")));
    assert!(matches!(lu(Some(false)), Issue::Fait { .. }));
    for (nom, attendu) in [("photo.png", "image"), ("lot.zip", "archive")] {
        let l = lire(vol, id_de(vol, nom), &opts, &reserves);
        assert!(matches!(&l.issue, Issue::Etat(Etat::Ecarte(r)) if r.starts_with(attendu)), "{nom} : {:?}", l.issue);
    }
    assert!(matches!(lire(vol, id_de(vol, "vide.txt"), &opts, &reserves).issue, Issue::Etat(Etat::SansTexte(_))));
    // Taille maximale d'un document : au-delà, écarté, et dit.
    let petit = Options { max_document: 10, ..Options::default() };
    let l = lire(vol, id_de(vol, "page.html"), &petit, &Mutex::new(HashSet::new()));
    assert!(matches!(&l.issue, Issue::Etat(Etat::Ecarte(r)) if r.contains("taille maximale")), "{:?}", l.issue);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gros_texte_par_tranches_sans_couper_de_mot() {
    let dir = scratch("tranches");
    // Un peu plus d'une tranche de 16 Mio, et un mot à cheval sur la limite.
    let mut t = String::with_capacity((texte::TRANCHE + 4096) as usize);
    while (t.len() as u64) < texte::TRANCHE - 3 {
        t.push_str("ligne ");
    }
    t.truncate((texte::TRANCHE - 3) as usize);
    t.push_str(" exceptionnel fin du journal");
    fs::write(dir.join("journal.log"), &t).unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let l = lire(vol, id_de(vol, "journal.log"), &Options::default(), &Mutex::new(HashSet::new()));
    assert!(matches!(l.issue, Issue::Fait { erreur: None, .. }));
    assert_eq!(l.parties.len(), 2, "{:?}", l.parties.iter().map(|p| (&p.0, p.1.len())).collect::<Vec<_>>());
    assert!(l.parties[0].0.starts_with("octets 0x0 à"), "{}", l.parties[0].0);
    let tout: String = l.parties.iter().map(|p| p.1.as_str()).collect();
    assert_eq!(tout, t, "rien de perdu ni de doublé");
    // Le mot à cheval est entier dans la seconde partie.
    assert!(l.parties[1].1.contains("exceptionnel"));
    assert!(!l.parties[0].1.contains("excep"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn index_de_fichiers_reels() {
    let dir = scratch("index");
    fs::create_dir_all(dir.join("sous")).unwrap();
    fs::write(dir.join("a.txt"), "Le virement de Jean-Pierre Dupont est parti hier.").unwrap();
    fs::write(dir.join("sous/b.txt"), "Rendez-vous à la gare avec Durand ; ÉTÉ 2024.").unwrap();
    fs::write(dir.join("sous/c.html"), "<p>Le virement est annulé.</p>").unwrap();
    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let reserves = Mutex::new(HashSet::new());
    let travail = dir.join("travail");
    let mut w = Ecrivain::new(0);
    let mut docs_de = Vec::new();
    for nom in ["a.txt", "b.txt", "c.html"] {
        let id = id_de(vol, nom);
        let l = lire(vol, id, &Options::default(), &reserves);
        for (partie, t) in l.parties {
            docs_de.push((nom, w.ajouter(Prepare::new(partie, [0; 32], t))));
        }
    }
    let (seg, _) = w.ecrire(&travail).unwrap();
    let idx = Index::default().avec(Arc::new(seg));
    let trouve = |q: &str| -> Vec<&str> {
        let r = idx.chercher(&requete::lire(q).unwrap(), &AtomicBool::new(false)).unwrap();
        let mut v: Vec<&str> = docs_de.iter().filter(|(_, d)| r.contains_key(d)).map(|(n, _)| *n).collect();
        v.sort_unstable();
        v
    };
    assert_eq!(trouve("virement"), ["a.txt", "c.html"]);
    assert_eq!(trouve("virement -annulé"), ["a.txt"]);
    assert_eq!(trouve("\"jean pierre\""), ["a.txt"]);
    assert_eq!(trouve("ete"), ["b.txt"]);
    assert_eq!(trouve("gare OU dupont"), ["a.txt", "b.txt"]);
    assert_eq!(trouve("ren*"), ["b.txt"]);
    let _ = fs::remove_dir_all(&dir);
}

//! Essais des lecteurs pair à pair, sur des fichiers fabriqués comme les
//! écrivent les logiciels (structures relues dans leurs sources : eMule
//! 0.50a — KnownFile.cpp, PartFile.cpp, ServerList.cpp, ClientCredits.cpp,
//! Friend.cpp, KnownFileList.cpp, SearchList.cpp, SHAHashSet.cpp,
//! Collection.cpp, kademlia/ —, libtorrent, uTorrent, Transmission), et leur
//! identification par la table des signatures.

use super::*;
use crate::sig::{self, Category, Ident, Sample};
use crate::source::ImageSource;

// ---------------------------------------------------------------- outils

struct Mem(Vec<u8>);
impl ImageSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let o = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
}

/// Identification comme le fait le traitement : en-tête, nom, contenu à portée.
fn ident(bytes: &[u8], name: &str) -> Ident {
    let src = Mem(bytes.to_vec());
    let head = &bytes[..bytes.len().min(sig::HEAD)];
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    sig::identify_sample(&Sample::new(head, &ext).with_name(name).with_source(&src))
}

/// Bencode, clés triées comme l'exige le format.
enum E {
    I(i64),
    S(Vec<u8>),
    L(Vec<E>),
    D(Vec<(&'static str, E)>),
}

fn s(t: &str) -> E {
    E::S(t.as_bytes().to_vec())
}

fn enc(e: &E, out: &mut Vec<u8>) {
    match e {
        E::I(i) => out.extend(format!("i{i}e").bytes()),
        E::S(b) => {
            out.extend(format!("{}:", b.len()).bytes());
            out.extend(b);
        }
        E::L(l) => {
            out.push(b'l');
            for x in l {
                enc(x, out);
            }
            out.push(b'e');
        }
        E::D(m) => {
            let mut m: Vec<&(&str, E)> = m.iter().collect();
            m.sort_by_key(|(k, _)| k.as_bytes());
            out.push(b'd');
            for (k, v) in m {
                enc(&s(k), out);
                enc(v, out);
            }
            out.push(b'e');
        }
    }
}

fn b(e: E) -> Vec<u8> {
    let mut v = Vec::new();
    enc(&e, &mut v);
    v
}

fn cellule(f: &Fiche, table: &str, ligne: usize, col: usize) -> String {
    f.table(table).unwrap_or_else(|| panic!("tableau « {table} » absent : {:?}", f.tableaux.iter().map(|t| &t.titre).collect::<Vec<_>>())).lignes[ligne].cellules[col].texte()
}

fn champ(f: &Fiche, nom: &str) -> String {
    f.valeur(nom).unwrap_or_else(|| panic!("champ « {nom} » absent : {:?}", f.resume.iter().map(|c| &c.nom).collect::<Vec<_>>())).texte()
}

fn details(f: &Fiche, table: &str, ligne: usize) -> Vec<(String, String)> {
    f.table(table).unwrap().lignes[ligne].details.iter().map(|c| (c.nom.clone(), c.valeur.texte())).collect()
}

// --------------------------------------------------- balises d'eMule

/// Balise à l'ancienne (`WriteTagToFile`) : type, longueur du nom (1), identifiant.
fn tag_ancien(ty: u8, id: u8, val: &[u8]) -> Vec<u8> {
    let mut v = vec![ty, 1, 0, id];
    v.extend(val);
    v
}

fn t_str(id: u8, t: &str) -> Vec<u8> {
    let mut val = (t.len() as u16).to_le_bytes().to_vec();
    val.extend(t.as_bytes());
    tag_ancien(0x02, id, &val)
}

fn t_u32(id: u8, n: u32) -> Vec<u8> {
    tag_ancien(0x03, id, &n.to_le_bytes())
}

fn t_u64(id: u8, n: u64) -> Vec<u8> {
    tag_ancien(0x0B, id, &n.to_le_bytes())
}

/// Balise nommée (zones manquantes d'un part.met : « \x09 » + numéro).
fn t_nomme_u32(nom: &[u8], n: u32) -> Vec<u8> {
    let mut v = vec![0x03];
    v.extend((nom.len() as u16).to_le_bytes());
    v.extend(nom);
    v.extend(n.to_le_bytes());
    v
}

/// Balise nouvelle écriture (`WriteNewEd2kTag`) : chaîne courte compacte.
fn t_nouveau_str(id: u8, t: &str) -> Vec<u8> {
    let mut v = vec![0x80 | (0x11 + t.len() as u8 - 1), id];
    v.extend(t.as_bytes());
    v
}

fn known_met() -> Vec<u8> {
    let mut d = vec![0x0E];
    d.extend(2u32.to_le_bytes());
    // Premier fichier : une seule partie, sans empreinte de partie.
    d.extend(1_600_000_000u32.to_le_bytes());
    d.extend([0x11; 16]);
    d.extend(0u16.to_le_bytes());
    let tags = [
        t_str(0x01, "vacances.avi"),
        t_u32(0x02, 12_345_678),
        t_str(0x27, "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH"),
        t_u32(0x34, 1_700_000_000),
        t_u32(0x50, 1000),
        t_u32(0x54, 1),
        t_u32(0x51, 7),
        t_u32(0x52, 3),
        t_u32(0x19, 5),
    ];
    d.extend((tags.len() as u32).to_le_bytes());
    for t in &tags {
        d.extend(t);
    }
    // Second : deux parties, nom en UTF-8 précédé de sa marque d'ordre.
    d.extend(1_650_000_000u32.to_le_bytes());
    d.extend([0x22; 16]);
    d.extend(2u16.to_le_bytes());
    d.extend([0xAA; 16]);
    d.extend([0xBB; 16]);
    let tags = [t_str(0x01, "\u{feff}été à Noël.mp3"), t_u64(0x02, 20_000_000)];
    d.extend((tags.len() as u32).to_le_bytes());
    for t in &tags {
        d.extend(t);
    }
    d
}

fn part_met() -> Vec<u8> {
    let mut d = vec![0xE0];
    d.extend(1_700_000_500u32.to_le_bytes());
    d.extend([0x33; 16]);
    d.extend(0u16.to_le_bytes());
    let tags = [
        t_str(0x01, "film.mkv"),
        t_u32(0x02, 30_000_000),
        t_u32(0x08, 13_000_000),
        t_u32(0x14, 1),
        t_u32(0x18, 5),
        t_u32(0x05, 1_699_999_000),
        t_nomme_u32(b"\x090", 10_000_000),
        t_nomme_u32(b"\x0A0", 25_000_000),
        t_nomme_u32(b"\x091", 28_000_000),
        t_nomme_u32(b"\x0A1", 30_000_000),
    ];
    d.extend((tags.len() as u32).to_le_bytes());
    for t in &tags {
        d.extend(t);
    }
    d
}

fn server_met() -> Vec<u8> {
    let mut d = vec![0x0E];
    d.extend(2u32.to_le_bytes());
    d.extend([192, 168, 1, 10]);
    d.extend(4661u16.to_le_bytes());
    let mut files = vec![0x03, 5, 0];
    files.extend(b"files");
    files.extend(1234u32.to_le_bytes());
    let mut users = vec![0x03, 5, 0];
    users.extend(b"users");
    users.extend(56u32.to_le_bytes());
    let tags = [t_str(0x01, "Serveur d'essai"), t_str(0x0B, "Pour les essais"), users, files, t_u32(0x91, 0x0011_0022), t_u32(0x0D, 2)];
    d.extend((tags.len() as u32).to_le_bytes());
    for t in &tags {
        d.extend(t);
    }
    // Second : adresse dynamique, balises en nouvelle écriture.
    d.extend([0, 0, 0, 0]);
    d.extend(4242u16.to_le_bytes());
    let tags = [t_nouveau_str(0x01, "Dyn"), t_str(0x85, "dyn.example.org")];
    d.extend((tags.len() as u32).to_le_bytes());
    for t in &tags {
        d.extend(t);
    }
    d
}

fn clients_met() -> Vec<u8> {
    let mut d = vec![0x12];
    d.extend(2u32.to_le_bytes());
    for (i, vu) in [(1u8, 1_700_000_000u32), (2, 1_710_000_000)] {
        let mut r = vec![i; 16];
        r.extend(100u32.to_le_bytes()); // envoyé (bas)
        r.extend(200u32.to_le_bytes()); // reçu (bas)
        r.extend(vu.to_le_bytes());
        r.extend(1u32.to_le_bytes()); // envoyé (haut)
        r.extend(0u32.to_le_bytes()); // reçu (haut)
        r.extend(0u16.to_le_bytes());
        r.push(76);
        r.extend([0x5A; 80]);
        assert_eq!(r.len(), 119);
        d.extend(r);
    }
    d
}

fn emfriends_met() -> Vec<u8> {
    let mut d = vec![0x0E];
    d.extend(1u32.to_le_bytes());
    d.extend([0x44; 16]);
    d.extend([10, 0, 0, 5]);
    d.extend(4662u16.to_le_bytes());
    d.extend(1_705_000_000u32.to_le_bytes());
    d.extend(1_706_000_000u32.to_le_bytes());
    d.extend(2u32.to_le_bytes());
    d.extend(t_str(0x01, "Alice"));
    d.extend(tag_ancien(0x01, 0x02, &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]));
    d
}

fn cancelled_met() -> Vec<u8> {
    let mut d = vec![0x0F, 0x01];
    d.extend(0xDEAD_BEEFu32.to_le_bytes());
    d.extend(2u32.to_le_bytes());
    for h in [0x55u8, 0x66] {
        d.extend([h; 16]);
        d.push(0);
    }
    d
}

fn stored_searches_met() -> Vec<u8> {
    let mut d = vec![0x0F, 0x01];
    d.extend(1u16.to_le_bytes());
    d.extend(7u32.to_le_bytes());
    d.push(3); // Kademlia
    d.push(0);
    for t in ["", "linux iso", ""] {
        d.extend((t.len() as u16).to_le_bytes());
        d.extend(t.as_bytes());
    }
    d.extend(1u32.to_le_bytes());
    d.extend([0x77; 16]);
    d.extend(0u32.to_le_bytes());
    d.extend(0u16.to_le_bytes());
    d.extend(3u32.to_le_bytes());
    d.extend(t_nouveau_str(0x01, "debian.iso"));
    d.extend([0x83, 0x02]);
    d.extend(650_000_000u32.to_le_bytes());
    d.extend([0x89, 0x15, 42]);
    d
}

fn known2_met() -> Vec<u8> {
    let mut d = vec![0x02];
    d.extend([0x01; 20]);
    d.extend(2u32.to_le_bytes());
    d.extend([0x02; 40]);
    d.extend([0x03; 20]);
    d.extend(1u32.to_le_bytes());
    d.extend([0x04; 20]);
    d
}

fn preferences_dat() -> Vec<u8> {
    let mut d = vec![0x14];
    let mut h = [0x9Cu8; 16];
    h[5] = 14;
    h[14] = 111;
    d.extend(h);
    d.extend([0u8; 44]);
    d
}

fn nodes_dat() -> Vec<u8> {
    let mut d = Vec::new();
    d.extend(0u32.to_le_bytes());
    d.extend(2u32.to_le_bytes());
    d.extend(2u32.to_le_bytes());
    for (i, ip) in [(1u8, 0x5DB8_D822u32), (2, 0x0A00_0001)] {
        d.extend([i; 16]);
        d.extend(ip.to_le_bytes());
        d.extend(4672u16.to_le_bytes());
        d.extend(4662u16.to_le_bytes());
        d.push(8);
        d.extend([0; 8]);
        d.push(1);
    }
    d
}

fn preferences_kad() -> Vec<u8> {
    let mut d = 0x5DB8_D822u32.to_le_bytes().to_vec();
    d.extend(0u16.to_le_bytes());
    d.extend([0x10, 0, 0, 0, 0x20, 0, 0, 0, 0x30, 0, 0, 0, 0x40, 0, 0, 0]);
    d.push(0);
    d
}

fn collection_binaire() -> Vec<u8> {
    let mut d = 1u32.to_le_bytes().to_vec();
    d.extend(1u32.to_le_bytes());
    d.extend(t_str(0x01, "Ma collection"));
    d.extend(1u32.to_le_bytes());
    d.extend(3u32.to_le_bytes());
    d.extend(tag_ancien(0x01, 0x28, &[0xCD; 16]));
    d.extend(t_u32(0x02, 4096));
    d.extend(t_str(0x01, "notes.txt"));
    d
}

// ------------------------------------------------------- BitTorrent

fn torrent_v1() -> (Vec<u8>, Vec<u8>) {
    let info = E::D(vec![("length", E::I(1_048_576)), ("name", s("linux.iso")), ("piece length", E::I(262_144)), ("pieces", E::S(vec![7; 80])), ("private", E::I(1))]);
    let info_b = b(info);
    let t = b(E::D(vec![
        ("announce", s("http://tracker.example/announce")),
        ("announce-list", E::L(vec![E::L(vec![s("http://tracker.example/announce"), s("udp://t2.example:80")]), E::L(vec![s("udp://t3.example:6969")])])),
        ("comment", s("Image d'essai")),
        ("created by", s("mktorrent 1.1")),
        ("creation date", E::I(1_690_000_000)),
        ("info", E::D(vec![("length", E::I(1_048_576)), ("name", s("linux.iso")), ("piece length", E::I(262_144)), ("pieces", E::S(vec![7; 80])), ("private", E::I(1))])),
        ("url-list", s("http://miroir.example/linux.iso")),
    ]));
    (t, info_b)
}

fn torrent_multi() -> Vec<u8> {
    b(E::D(vec![
        ("announce", s("udp://t.example:1337/announce")),
        (
            "info",
            E::D(vec![
                (
                    "files",
                    E::L(vec![
                        E::D(vec![("length", E::I(100)), ("path", E::L(vec![s("docs"), s("a.txt")]))]),
                        E::D(vec![("attr", s("p")), ("length", E::I(16_284)), ("path", E::L(vec![s(".pad"), s("16284")]))]),
                        E::D(vec![("length", E::I(2000)), ("path", E::L(vec![s("b.bin")])), ("path.utf-8", E::L(vec![s("bé.bin")]))]),
                    ]),
                ),
                ("name", s("Dossier")),
                ("piece length", E::I(16_384)),
                ("pieces", E::S(vec![1; 40])),
            ]),
        ),
    ]))
}

fn torrent_v2() -> Vec<u8> {
    b(E::D(vec![(
        "info",
        E::D(vec![
            ("file tree", E::D(vec![("a.txt", E::D(vec![("", E::D(vec![("length", E::I(5)), ("pieces root", E::S(vec![9; 32]))]))]))])),
            ("meta version", E::I(2)),
            ("name", s("v2")),
            ("piece length", E::I(16_384)),
        ]),
    )]))
}

fn fastresume() -> Vec<u8> {
    let mut peers = vec![192, 0, 2, 1];
    peers.extend(51413u16.to_be_bytes());
    peers.extend([198, 51, 100, 7]);
    peers.extend(6881u16.to_be_bytes());
    b(E::D(vec![
        ("added_time", E::I(1_700_000_000)),
        ("completed_time", E::I(1_700_003_600)),
        ("file-format", s("libtorrent resume file")),
        ("file-version", E::I(1)),
        ("info-hash", E::S(vec![0xAB; 20])),
        ("libtorrent-version", s("2.0.9.0")),
        ("paused", E::I(0)),
        ("peers", E::S(peers)),
        ("pieces", E::S(vec![1, 1, 0, 1])),
        ("qBt-category", s("Films")),
        ("qBt-name", s("Un film")),
        ("qBt-tags", E::L(vec![s("hd"), s("vf")])),
        ("save_path", s("/home/u/Téléchargements")),
        ("seeding_time", E::I(3600)),
        ("total_downloaded", E::I(123_456)),
        ("total_uploaded", E::I(654_321)),
        ("trackers", E::L(vec![E::L(vec![s("udp://t1.example:80/announce")]), E::L(vec![s("http://t2.example/announce")])])),
    ]))
}

fn resume_dat() -> Vec<u8> {
    b(E::D(vec![
        (".fileguard", s("0123456789ABCDEF0123456789ABCDEF01234567")),
        (
            "linux.iso.torrent",
            E::D(vec![
                ("added_on", E::I(1_600_000_000)),
                ("caption", s("linux.iso")),
                ("completed_on", E::I(1_600_003_600)),
                ("downloaded", E::I(1000)),
                ("info", E::S(vec![0xCD; 20])),
                ("label", s("Logiciels")),
                ("path", s("C:\\Users\\u\\Downloads\\linux.iso")),
                ("runtime", E::I(42)),
                ("trackers", E::L(vec![s("udp://t.example/announce")])),
                ("uploaded", E::I(500)),
            ]),
        ),
        ("rec", s("x")),
    ]))
}

fn transmission_resume() -> Vec<u8> {
    b(E::D(vec![
        ("activity-date", E::I(1_700_100_000)),
        ("added-date", E::I(1_700_000_000)),
        ("corrupt", E::I(0)),
        ("destination", s("/srv/torrents")),
        ("done-date", E::I(1_700_050_000)),
        ("downloaded", E::I(1_000_000)),
        ("name", s("Archive")),
        ("paused", E::I(1)),
        ("progress", E::D(vec![("have", s("all"))])),
        ("seeding-time-seconds", E::I(90_061)),
        ("uploaded", E::I(2_000_000)),
    ]))
}

// ------------------------------------------------------------- essais

#[test]
fn torrent_v1_empreinte_fichiers_trackers() {
    let (t, info) = torrent_v1();
    let f = lire(&t, "linux.iso.torrent", noms::TORRENT).unwrap();
    use sha1::Digest;
    let attendu = hex(&sha1::Sha1::digest(&info));
    assert_eq!(champ(&f, "Empreinte d'info (v1, SHA-1)"), attendu);
    assert_eq!(champ(&f, "Nom"), "linux.iso");
    assert_eq!(champ(&f, "Pièces"), "4");
    assert_eq!(champ(&f, "Privé (sans DHT ni échange de pairs)"), "oui");
    assert_eq!(champ(&f, "Créé par"), "mktorrent 1.1");
    assert_eq!(champ(&f, "Créé le"), "2023-07-22 04:26:40 UTC");
    assert!(champ(&f, "Lien magnet (recomposé)").starts_with(&format!("magnet:?xt=urn:btih:{attendu}&dn=linux.iso&tr=http%3A%2F%2Ftracker.example%2Fannounce")));
    assert_eq!(f.table("Fichiers").unwrap().lignes.len(), 1);
    // Trois trackers sur deux niveaux, « announce » déjà dans la liste : pas en double.
    let trk = f.table("Trackers").unwrap();
    assert_eq!(trk.lignes.len(), 3);
    assert_eq!((trk.lignes[2].cellules[0].texte(), trk.lignes[2].cellules[1].texte()), ("2".into(), "udp://t3.example:6969".into()));
    assert_eq!(cellule(&f, "Sources web", 0, 0), "http://miroir.example/linux.iso");
    assert!(f.arbre.is_some());
}

#[test]
fn torrent_plusieurs_fichiers_et_v2() {
    let f = lire(&torrent_multi(), "d.torrent", noms::TORRENT).unwrap();
    let t = f.table("Fichiers").unwrap();
    // Le fichier de remplissage est écarté, et dit ; « path.utf-8 » l'emporte.
    assert_eq!(t.lignes.len(), 2);
    assert_eq!(cellule(&f, "Fichiers", 0, 0), "Dossier/docs/a.txt");
    assert_eq!(cellule(&f, "Fichiers", 1, 0), "Dossier/bé.bin");
    assert!(details(&f, "Fichiers", 1).contains(&("Position dans le torrent".into(), crate::catalog::fmt_size(16_384))));
    assert_eq!(champ(&f, "Taille totale"), crate::catalog::fmt_size(2100));
    assert!(f.notes.iter().any(|n| n.contains("1 fichier(s) de remplissage")));
    let f = lire(&torrent_v2(), "v2.torrent", noms::TORRENT).unwrap();
    assert!(f.valeur("Empreinte d'info (v1, SHA-1)").is_none());
    assert_eq!(champ(&f, "Empreinte d'info (v2, SHA-256)").len(), 64);
    assert!(champ(&f, "Lien magnet (recomposé)").contains("xt=urn:btmh:1220"));
    assert_eq!(cellule(&f, "Fichiers", 0, 0), "v2/a.txt");
    assert!(details(&f, "Fichiers", 0).iter().any(|(k, v)| k.starts_with("Racine des pièces") && v == &"09".repeat(32)));
}

#[test]
fn reprises_des_clients_bittorrent() {
    let f = lire(&fastresume(), "ab.fastresume", noms::FASTRESUME).unwrap();
    assert_eq!(champ(&f, "Nom"), "Un film");
    assert_eq!(champ(&f, "Empreinte d'info (v1)"), "ab".repeat(20));
    assert_eq!(champ(&f, "Dossier d'enregistrement"), "/home/u/Téléchargements");
    assert_eq!(champ(&f, "Étiquettes"), "hd, vf");
    assert_eq!(champ(&f, "Ajouté le"), "2023-11-14 22:13:20 UTC");
    assert_eq!(champ(&f, "Pièces reçues"), "3 / 4");
    assert_eq!(champ(&f, "Temps de partage (seed)"), "01:00:00");
    assert_eq!(cellule(&f, "Pairs", 0, 0), "192.0.2.1:51413");
    assert_eq!(cellule(&f, "Pairs", 1, 0), "198.51.100.7:6881");
    assert_eq!(f.table("Trackers").unwrap().lignes.len(), 2);

    let f = lire(&resume_dat(), "resume.dat", noms::UTORRENT).unwrap();
    assert_eq!(champ(&f, "Torrents"), "1");
    assert_eq!(cellule(&f, "Torrents", 0, 0), "linux.iso");
    assert_eq!(cellule(&f, "Torrents", 0, 1), "linux.iso.torrent");
    assert_eq!(cellule(&f, "Torrents", 0, 2), "C:\\Users\\u\\Downloads\\linux.iso");
    assert_eq!(cellule(&f, "Torrents", 0, 3), "2020-09-13 12:26:40 UTC");
    assert_eq!(cellule(&f, "Torrents", 0, 7), "cd".repeat(20));
    let d = details(&f, "Torrents", 0);
    assert!(d.contains(&("Étiquette".into(), "Logiciels".into())) && d.contains(&("Tracker".into(), "udp://t.example/announce".into())));
    // Champ non prévu : gardé sous sa clé, durée reconnue à son nom.
    assert!(d.contains(&("runtime".into(), "00:00:42".into())), "{d:?}");

    let f = lire(&transmission_resume(), "Archive.0123456789abcdef.resume", noms::TRANSMISSION).unwrap();
    assert_eq!(champ(&f, "Dossier d'enregistrement"), "/srv/torrents");
    assert_eq!(champ(&f, "Avancement"), "100,0 %");
    assert_eq!(champ(&f, "Temps de partage (seed)"), "1 j 01:01:01");
    assert_eq!(champ(&f, "En pause"), "oui");

    // Deluge : chaque reprise libtorrent, bencodée dans une chaîne, sous son empreinte.
    let cle: &'static str = Box::leak("ab".repeat(20).into_boxed_str());
    let deluge = b(E::D(vec![(cle, E::S(fastresume()))]));
    let f = lire(&deluge, "torrents.fastresume", noms::DELUGE).unwrap();
    assert_eq!(cellule(&f, "Torrents", 0, 0), "Un film");
    assert_eq!(cellule(&f, "Torrents", 0, 2), "/home/u/Téléchargements");
    assert!(details(&f, "Torrents", 0).contains(&("Pair".into(), "192.0.2.1:51413".into())));
}

#[test]
fn fichiers_d_emule() {
    let f = lire(&known_met(), "known.met", noms::KNOWN).unwrap();
    assert_eq!(champ(&f, "Fichiers lus"), "2");
    assert_eq!(cellule(&f, "Fichiers connus", 0, 0), "vacances.avi");
    assert_eq!(cellule(&f, "Fichiers connus", 0, 2), "11".repeat(16));
    assert_eq!(cellule(&f, "Fichiers connus", 0, 3), "2020-09-13 12:26:40 UTC");
    assert_eq!(cellule(&f, "Fichiers connus", 0, 4), "2023-11-14 22:13:20 UTC");
    assert_eq!(cellule(&f, "Fichiers connus", 0, 5), "7");
    // Envoyé : 32 bits bas et 32 bits hauts.
    assert_eq!(f.table("Fichiers connus").unwrap().lignes[0].cellules[6], Valeur::Taille(1000 + (1 << 32)));
    let d = details(&f, "Fichiers connus", 0);
    assert!(d.contains(&("Lien eD2k".into(), format!("ed2k://|file|vacances.avi|12345678|{}|/", "11".repeat(16)))));
    assert!(d.contains(&("Empreinte AICH".into(), "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH".into())));
    assert!(d.contains(&("Priorité d'envoi".into(), "automatique".into())));
    // Marque d'ordre UTF-8 ôtée ; taille sur 64 bits.
    assert_eq!(cellule(&f, "Fichiers connus", 1, 0), "été à Noël.mp3");
    assert_eq!(f.table("Fichiers connus").unwrap().lignes[1].cellules[1], Valeur::Taille(20_000_000));

    let f = lire(&part_met(), "001.part.met", noms::PART_MET).unwrap();
    assert_eq!(champ(&f, "Nom"), "film.mkv");
    assert_eq!(champ(&f, "Fichier de données (à côté)"), "001.part");
    assert_eq!(champ(&f, "Manquant"), crate::catalog::fmt_size(17_000_000));
    assert_eq!(champ(&f, "Avancement"), "43,3 %");
    assert_eq!(champ(&f, "Parties complètes (9 728 000 octets chacune)"), "1 / 4");
    assert_eq!(champ(&f, "État"), "en pause ou arrêté");
    assert_eq!(champ(&f, "Vu complet pour la dernière fois"), "2023-11-14 21:56:40 UTC");
    let z = f.table("Zones manquantes").unwrap();
    assert_eq!((z.lignes[0].cellules[0].texte(), z.lignes[0].cellules[1].texte()), ("10000000".into(), "24999999".into()));

    let f = lire(&server_met(), "server.met", noms::SERVER).unwrap();
    assert_eq!(cellule(&f, "Serveurs", 0, 0), "Serveur d'essai");
    assert_eq!(cellule(&f, "Serveurs", 0, 1), "192.168.1.10:4661");
    assert_eq!(cellule(&f, "Serveurs", 0, 3), "56");
    assert_eq!(cellule(&f, "Serveurs", 0, 4), "1234");
    assert_eq!(cellule(&f, "Serveurs", 0, 6), "17.34");
    // Adresse dynamique : le nom DNS ; nom en nouvelle écriture.
    assert_eq!((cellule(&f, "Serveurs", 1, 0), cellule(&f, "Serveurs", 1, 1)), ("Dyn".into(), "dyn.example.org:4242".into()));

    let f = lire(&clients_met(), "clients.met", noms::CLIENTS).unwrap();
    assert_eq!(cellule(&f, "Clients", 0, 0), "01".repeat(16));
    assert_eq!(f.table("Clients").unwrap().lignes[0].cellules[1], Valeur::Taille(100 + (1 << 32)));
    assert_eq!(cellule(&f, "Clients", 1, 3), "2024-03-09 16:00:00 UTC");

    let f = lire(&emfriends_met(), "emfriends.met", noms::AMIS).unwrap();
    assert_eq!(cellule(&f, "Amis", 0, 0), "Alice");
    assert_eq!(cellule(&f, "Amis", 0, 2), "10.0.0.5:4662");
    assert_eq!(cellule(&f, "Amis", 0, 5), "00000001000000020000000300000004");

    let f = lire(&cancelled_met(), "cancelled.met", noms::ANNULES).unwrap();
    assert_eq!(champ(&f, "Graine"), "DEADBEEF");
    assert_eq!(f.table("Annulés").unwrap().lignes.len(), 2);

    let f = lire(&stored_searches_met(), "StoredSearches.met", noms::RECHERCHES).unwrap();
    assert_eq!((cellule(&f, "Recherches", 0, 0), cellule(&f, "Recherches", 0, 1)), ("linux iso".into(), "Kademlia".into()));
    assert_eq!((cellule(&f, "Résultats", 0, 1), cellule(&f, "Résultats", 0, 4)), ("debian.iso".into(), "42".into()));
    assert_eq!(f.table("Résultats").unwrap().lignes[0].cellules[2], Valeur::Taille(650_000_000));

    let f = lire(&known2_met(), "known2_64.met", noms::AICH).unwrap();
    assert_eq!(f.table("Ensembles d'empreintes").unwrap().lignes.len(), 2);
    assert_eq!(cellule(&f, "Ensembles d'empreintes", 0, 0), base32(&[0x01; 20]));

    let f = lire(&preferences_dat(), "preferences.dat", noms::PREFERENCES).unwrap();
    assert!(champ(&f, "Empreinte de l'utilisateur").starts_with("9C9C9C9C9C0E"));

    let f = lire(&collection_binaire(), "a.emulecollection", noms::COLLECTION).unwrap();
    assert_eq!(champ(&f, "Nom de la collection"), "Ma collection");
    assert_eq!((cellule(&f, "Fichiers", 0, 0), cellule(&f, "Fichiers", 0, 2)), ("notes.txt".into(), "CD".repeat(16)));
}

#[test]
fn kademlia() {
    let f = lire(&nodes_dat(), "nodes.dat", noms::KAD_NOEUDS).unwrap();
    assert_eq!(champ(&f, "Contacts"), "2");
    assert_eq!(cellule(&f, "Contacts", 0, 0), "01010101".repeat(4));
    assert_eq!(cellule(&f, "Contacts", 0, 1), "93.184.216.34");
    assert_eq!((cellule(&f, "Contacts", 0, 2), cellule(&f, "Contacts", 0, 3), cellule(&f, "Contacts", 0, 5)), ("4672".into(), "4662".into(), "oui".into()));
    let f = lire(&preferences_kad(), "preferencesKad.dat", noms::KAD_PREFS).unwrap();
    assert_eq!(champ(&f, "Dernière adresse IP publique connue"), "93.184.216.34");
    assert_eq!(champ(&f, "Identifiant du client Kad"), "00000010000000200000003000000040");
}

#[test]
fn liens_ed2k_et_magnet() {
    let texte = format!(
        "# collection\r\ned2k://|file|Mon%20film.avi|734003200|{}|h=AAAA|/\r\nmagnet:?xt=urn:btih:{}&dn=Linux+ISO&xl=42&tr=udp%3A%2F%2Ft.example%3A80\r\n",
        "AB".repeat(16),
        "cd".repeat(20)
    );
    let f = lire(texte.as_bytes(), "liens.txt", noms::LIENS).unwrap();
    assert_eq!(champ(&f, "Liens"), "2");
    assert_eq!((cellule(&f, "Liens", 0, 1), cellule(&f, "Liens", 0, 3)), ("Mon film.avi".into(), "AB".repeat(16)));
    assert_eq!((cellule(&f, "Liens", 1, 1), cellule(&f, "Liens", 1, 3)), ("Linux ISO".into(), "cd".repeat(20)));
    assert!(details(&f, "Liens", 1).contains(&("Tracker".into(), "udp://t.example:80".into())));
    // Empreinte magnet en base 32 : rendue en hexadécimal.
    let b32 = base32(&[0xEF; 20]);
    let f = lire(format!("magnet:?xt=urn:btih:{b32}").as_bytes(), "x.txt", noms::LIENS).unwrap();
    assert_eq!(cellule(&f, "Liens", 0, 3), "ef".repeat(20));
    // Collection en texte : la même lecture.
    let f = lire(texte.as_bytes(), "c.emulecollection", noms::COLLECTION).unwrap();
    assert_eq!(champ(&f, "Liens"), "2");
}

#[test]
fn chaines_des_formats_proprietaires() {
    let mut d = vec![0u8; 32];
    d.extend(b"C:\\Partage\\film.avi");
    // Longueur de la chaîne suivante, sur 16 bits : un caractère de contrôle en UTF-16.
    d.extend([0, 0, 12, 0]);
    d.extend("urn:sha1:ABC".encode_utf16().flat_map(u16::to_le_bytes));
    d.extend([0, 0]);
    let f = lire(&d, "downloads.dat", noms::LIMEWIRE).unwrap();
    let t = f.table("Chaînes lisibles").unwrap();
    let textes: Vec<String> = t.lignes.iter().map(|l| l.cellules[2].texte()).collect();
    assert!(textes.contains(&"C:\\Partage\\film.avi".to_string()) && textes.contains(&"urn:sha1:ABC".to_string()), "{textes:?}");
    assert!(f.notes[0].contains("Java"));
}

#[test]
fn identification_par_la_table() {
    let (t, _) = torrent_v1();
    for (octets, nom, attendu) in [
        (t.clone(), "linux.iso.torrent", noms::TORRENT),
        (t.clone(), "sans_extension", noms::TORRENT),
        (torrent_multi(), "d.torrent", noms::TORRENT),
        (torrent_v2(), "v2.torrent", noms::TORRENT),
        (fastresume(), "0123.fastresume", noms::FASTRESUME),
        (fastresume(), "copie.bin", noms::FASTRESUME),
        (resume_dat(), "resume.dat", noms::UTORRENT),
        (resume_dat(), "resume.dat.old", noms::UTORRENT),
        (b(E::D(vec![(".fileguard", s("00")), ("bind_port", E::I(1234))])), "settings.dat", noms::UTORRENT_REGLAGES),
        (transmission_resume(), "Archive.0123456789abcdef.resume", noms::TRANSMISSION),
        (b(E::D(vec![("a", E::I(1)), ("b", s("x"))])), "inconnu.bin", noms::BENCODE),
        (known_met(), "known.met", noms::KNOWN),
        (known_met(), "sauvegarde.met", noms::KNOWN),
        (part_met(), "001.part.met", noms::PART_MET),
        (part_met(), "001.part.met.bak", noms::PART_MET),
        (server_met(), "server.met", noms::SERVER),
        (server_met(), "server_met.download", noms::SERVER),
        (clients_met(), "clients.met", noms::CLIENTS),
        (emfriends_met(), "emfriends.met", noms::AMIS),
        (cancelled_met(), "cancelled.met", noms::ANNULES),
        (stored_searches_met(), "StoredSearches.met", noms::RECHERCHES),
        (known2_met(), "known2_64.met", noms::AICH),
        (preferences_dat(), "preferences.dat", noms::PREFERENCES),
        (nodes_dat(), "nodes.dat", noms::KAD_NOEUDS),
        (preferences_kad(), "preferencesKad.dat", noms::KAD_PREFS),
        (collection_binaire(), "Ma collection.emulecollection", noms::COLLECTION),
        (b"ed2k://|file|a.avi|1|00112233445566778899AABBCCDDEEFF|/\n".to_vec(), "liens.txt", noms::LIENS),
        (b"ed2k://|file|a.avi|1|00112233445566778899AABBCCDDEEFF|/\n".to_vec(), "x.emulecollection", noms::LIENS),
        (b"[eMule]\r\nNick=moi\r\nIncomingDir=C:\\incoming\r\n".to_vec(), "preferences.ini", noms::EMULE_INI),
        (b"<?xml version=\"1.0\"?>\n<Downloads Version=\"2\">\n<Download Target=\"C:\\a.avi\" Size=\"1\"/>\n</Downloads>\n".to_vec(), "Queue.xml", noms::DCPP_FILE),
        (b"<?xml version=\"1.0\"?>\n<FileListing Version=\"1\" Generator=\"DC++ 0.868\">\n</FileListing>\n".to_vec(), "files.xml", noms::DCPP_LISTE),
        (b"{\n \"download-dir\": \"/srv\",\n \"peer-port\": 51413\n}\n".to_vec(), "settings.json", noms::TRANSMISSION_JSON),
        (b"\xAC\xED\x00\x05sr\x00\x10".to_vec(), "downloads.dat", noms::LIMEWIRE),
        (b"\x80\x02}q\x00".to_vec(), "torrents.state", noms::DELUGE_ETAT),
        (b"SDL\x2A\x00\x00\x00".to_vec(), "film.sd", noms::SHAREAZA_SD),
        (vec![0u8; 100], "key_index.dat", noms::KAD_INDEX),
        (vec![1u8; 100], "ShareH.dat", noms::ARES),
        (b"\xFF\xFEC\x00:\x00\\\x00".to_vec(), "shareddir.dat", noms::EMULE_LISTES),
    ] {
        let i = ident(&octets, nom);
        assert_eq!(i.type_name(), attendu, "{nom}");
        assert_eq!(i.category, Category::PeerToPeer, "{nom}");
        assert!(!i.mismatch, "{nom} : extension dite incohérente");
    }
}

/// Les noms trop répandus (« settings.dat », « nodes.dat », « downloads.dat »,
/// « preferences.dat ») ne désignent un type P2P qu'avec le contenu qui va avec.
#[test]
fn noms_repandus_sans_le_contenu() {
    for nom in ["settings.dat", "resume.dat", "dht.dat", "nodes.dat", "downloads.dat", "preferences.dat", "settings.json", "queue.xml", "files.xml", "preferences.ini", "torrents.state"] {
        let ext = nom.rsplit_once('.').unwrap().1;
        // Pas encore lu ; du texte ; des octets binaires d'aucun format connu.
        for i in [sig::identify_by_name(nom, ext), ident(b"Contenu ordinaire, sans rapport.\n", nom), ident(&[0x00, 0x01, 0x02, 0x9F].repeat(75), nom)] {
            assert_ne!(i.category, Category::PeerToPeer, "{nom} : {}", i.type_name());
        }
    }
    // Les noms propres à un logiciel suffisent, fichier pas encore lu.
    for (nom, attendu) in [("known.met", noms::KNOWN), ("001.part.met", noms::PART_MET), ("cancelled.met", noms::ANNULES), ("key_index.dat", noms::KAD_INDEX), ("AC_SearchStrings.dat", noms::EMULE_RECHERCHES)] {
        let ext = nom.rsplit_once('.').unwrap().1;
        assert_eq!(sig::identify_by_name(nom, ext).type_name(), attendu, "{nom}");
    }
}

/// Un fichier en cours de téléchargement garde le type de son contenu quand
/// celui-ci est reconnu, sans que son extension soit dite incohérente.
#[test]
fn telechargements_incomplets() {
    let mut avi = b"RIFF\x00\x10\x00\x00AVI LIST".to_vec();
    avi.resize(4096, 0);
    for nom in ["film.avi.!ut", "film.avi.!qB", "film.avi.bc!", "film.avi.part", "___ARESTRA___film.avi"] {
        let i = ident(&avi, nom);
        assert_eq!(i.type_name(), "AVI", "{nom}");
        assert!(!i.mismatch, "{nom}");
        let z = ident(&[0u8; 4096], nom);
        assert_eq!(z.category, Category::PeerToPeer, "{nom}");
        assert!(!z.mismatch, "{nom}");
    }
    assert_eq!(ident(&[0u8; 4096], "001.part").type_name(), noms::PART);
    assert_eq!(ident(&[0u8; 4096], "x.!ut").type_name(), noms::INCOMPLET);
    assert_eq!(telechargement_incomplet("Film.AVI.!qB"), Some(("qBittorrent", "Film.AVI".to_string())));
    assert_eq!(telechargement_incomplet("___ARESTRA___chanson.mp3"), Some(("Ares Galaxy", "chanson.mp3".to_string())));
    assert_eq!(telechargement_incomplet("001.part").map(|x| x.1), Some("001".to_string()));
    assert_eq!(telechargement_incomplet("rapport.pdf"), None);
    assert_eq!(telechargement_incomplet(".!ut"), None);
}

/// Fichiers altérés ou tronqués : jamais de panique, une erreur ou une fiche
/// partielle, en un temps borné (une taille démesurée lue dans le fichier ne
/// fait parcourir ni ses parties ni ses enregistrements un à un).
#[test]
fn robustesse() {
    let (t, _) = torrent_v1();
    let graines: Vec<(Vec<u8>, &str)> = vec![
        (t, noms::TORRENT),
        (torrent_multi(), noms::TORRENT),
        (fastresume(), noms::FASTRESUME),
        (resume_dat(), noms::UTORRENT),
        (transmission_resume(), noms::TRANSMISSION),
        (known_met(), noms::KNOWN),
        (part_met(), noms::PART_MET),
        (server_met(), noms::SERVER),
        (clients_met(), noms::CLIENTS),
        (emfriends_met(), noms::AMIS),
        (cancelled_met(), noms::ANNULES),
        (stored_searches_met(), noms::RECHERCHES),
        (known2_met(), noms::AICH),
        (nodes_dat(), noms::KAD_NOEUDS),
        (preferences_kad(), noms::KAD_PREFS),
        (collection_binaire(), noms::COLLECTION),
        (known_met(), noms::MET),
    ];
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut alea = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    // OEXPLORE_ESSAI_LONG=n : n altérations par fichier au lieu de 300 (campagne plus longue).
    let tours: usize = std::env::var("OEXPLORE_ESSAI_LONG").ok().and_then(|n| n.parse().ok()).unwrap_or(300);
    for (g, ty) in &graines {
        for _ in 0..tours {
            let mut f = g.clone();
            for _ in 0..1 + alea() % 6 {
                let p = (alea() as usize) % f.len();
                f[p] = alea() as u8;
            }
            if alea() % 4 == 0 {
                f.truncate((alea() as usize) % f.len());
            }
            let _ = lire(&f, "x", ty);
            let _ = ident(&f, "x.met");
        }
    }
    // Comptes démesurés : refusés sans allouer.
    let mut d = vec![0x0E];
    d.extend(u32::MAX.to_le_bytes());
    d.extend(1_600_000_000u32.to_le_bytes());
    d.extend([0; 16]);
    d.extend(0u16.to_le_bytes());
    d.extend(u32::MAX.to_le_bytes());
    let f = lire(&d, "known.met", noms::KNOWN).unwrap();
    assert!(f.notes.iter().any(|n| n.contains("Lecture arrêtée")));
}

#[test]
fn valeurs_et_tri() {
    assert_eq!(Valeur::Taille(10).comparer(&Valeur::Taille(9)), std::cmp::Ordering::Greater);
    assert_eq!(Valeur::Texte("b".into()).comparer(&Valeur::Texte("A".into())), std::cmp::Ordering::Greater);
    assert_eq!(Valeur::Vide.comparer(&Valeur::Nombre(1)), std::cmp::Ordering::Greater);
    assert_eq!(duree(90_061), "1 j 01:01:01");
    assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    assert_eq!(de_base32("MZXW6YTBOI").unwrap(), b"foobar");
    assert_eq!(texte(b"caf\xE9"), "café");
    assert_eq!(pairs_compacts(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1A, 0xE1], true), vec!["[2001:db8::1]:6881"]);
    assert!(lisible(noms::TORRENT) && lisible(noms::KNOWN) && !lisible(noms::INCOMPLET) && !lisible("JPEG"));
}

#[test]
fn en_anglais() {
    crate::langue::regler_sur_ce_fil(Some(true));
    let f = lire(&known_met(), "known.met", noms::KNOWN).unwrap();
    assert!(f.table("Known files").is_some());
    assert_eq!(f.valeur("Files read").map(Valeur::texte).as_deref(), Some("2"));
    let f = lire(&part_met(), "001.part.met", noms::PART_MET).unwrap();
    assert_eq!(f.valeur("Progress").map(Valeur::texte).as_deref(), Some("43.3 %"));
    assert_eq!(Category::PeerToPeer.label(), "Peer-to-peer (P2P)");
    assert_eq!(client_incomplet("part"), Some("eMule, aMule, Transmission or a web browser"));
    crate::langue::regler_sur_ce_fil(None);
}

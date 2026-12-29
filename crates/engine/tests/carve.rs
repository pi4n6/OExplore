//! Carving : chaque format est retrouvé à l'octet près avec le bon niveau de
//! fiabilité, et rien n'est inventé quand un fichier est coupé ou abîmé.
//! Les fichiers d'essai sont fabriqués ici, sans image disque.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::carve::{self, CarveError, CarveOptions, Carved, Reliability};
use oexplore_engine::catalog::{Catalog, DataLoc, Node, Run, Status, Volume, ROOT};
use oexplore_engine::crypto::{EncKind, Encryption};
use oexplore_engine::source::ImageSource;
use oexplore_engine::volume::FsKind;

struct Mem(Vec<u8>);
impl ImageSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 32) as u8).collect()
    }
}

/// CRC-32 bit à bit : indépendant de la table du moteur.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ------------------------------------------------------- fichiers d'essai

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let body = cat(&[kind, data]);
    cat(&[&(data.len() as u32).to_be_bytes(), &body, &crc32(&body).to_be_bytes()])
}

/// PNG à deux blocs IDAT ; retourne aussi la position de la fin du premier.
fn png() -> (Vec<u8>, usize) {
    let mut rng = Rng(11);
    let head = cat(&[b"\x89PNG\r\n\x1a\n", &png_chunk(b"IHDR", &[0, 0, 0, 8, 0, 0, 0, 8, 8, 2, 0, 0, 0]), &png_chunk(b"IDAT", &rng.bytes(700))]);
    let all = cat(&[&head, &png_chunk(b"IDAT", &rng.bytes(900)), &png_chunk(b"IEND", &[])]);
    (all, head.len())
}

fn jpeg() -> Vec<u8> {
    let seg = |code: u8, data: &[u8]| cat(&[&[0xFF, code], &(data.len() as u16 + 2).to_be_bytes(), data]);
    // Une miniature complète dans un segment : sa fin ne doit pas être prise pour celle du fichier.
    let thumb = cat(&[b"Exif\0\0", &[0xFF, 0xD8, 0xFF, 0xDB, 0, 2, 0xFF, 0xD9]]);
    let scan: Vec<u8> = (0..3000u32).flat_map(|i| if i % 97 == 0 { vec![0xFF, 0x00] } else if i % 501 == 0 { vec![0xFF, 0xD3] } else { vec![(i * 31 % 251) as u8] }).collect();
    cat(&[
        &[0xFF, 0xD8],
        &seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"),
        &seg(0xE1, &thumb),
        &seg(0xDB, &[1; 65]),
        &seg(0xC0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]),
        &seg(0xC4, &[0; 18]),
        &seg(0xDA, &[1, 1, 0, 0, 63, 0]),
        &scan,
        &[0xFF, 0xD9],
    ])
}

/// Flux gzip produit par zlib (code de Huffman dynamique), avec nom de fichier.
const GZIP: &str = "1f8b08080000000002ff6e6f74652e7478740055936d6e83301404afe22360be390ea2264522293510a947ca397ab1a27af779f37f94997d265b0ce733142eccf338fdbebc5beee32d946e7c8cebcf1e2a37ade77e8458bbed9f6cdc34c6e7f2b8b5ee63d9bfcfd011edddbc4c9f4b8883dba7b0aed78f1584bd777b988e70465fba386edb573c0af2e60cf7cbb13c8ecb0a3a5bd1d72656a4e81b40be3953a1b735a24462495a94e86b089bd3fa7ac262e501b146a548f480c599026ba2a2445f475694e8f3794d765a626107372b0aab048b147d2d4871a6be81e89b928f6c734489c492b839adaf219cade8eb13ab521e905bd48937262d4a04d6644589be8eb039adcfe735624562817b67290a2ba0e24c7d2d5151a26fb00f56957c64db634e4b2c89672bfa9ac48a147d3d4875e2803646957c63e2a244604dd89cd6d711ce56fe493846a5482c78edec4c85155951a2af252b4af40df6c566677e64db93ad482c132d52f43520c599fa7aa2aae4016d8d2af9c6e4e9fc037ea592c894050000";
const GZIP_CRC: u32 = 0xC892_A57E;
const GZIP_PLAIN: u32 = 1428;

fn gzip() -> Vec<u8> {
    (0..GZIP.len() / 2).map(|i| u8::from_str_radix(&GZIP[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// Archive à deux entrées, l'une compressée, l'autre non ; `streamed` écrit
/// les tailles de la première après ses données. Retourne aussi la fin de la
/// première entrée.
fn zip(streamed: bool) -> (Vec<u8>, usize) {
    let gz = gzip();
    let deflated = &gz[19..gz.len() - 8];
    let stored = b"<w:document/>";
    let local = |name: &[u8], method: u16, flags: u16, crc: u32, packed: u32, plain: u32| {
        cat(&[b"PK\x03\x04\x14\0", &flags.to_le_bytes(), &method.to_le_bytes(), &[0; 4], &crc.to_le_bytes(), &packed.to_le_bytes(), &plain.to_le_bytes(), &(name.len() as u16).to_le_bytes(), &[0, 0], name])
    };
    let central = |name: &[u8], at: u32, crc: u32, packed: u32, plain: u32| {
        cat(&[b"PK\x01\x02", &[0; 12], &crc.to_le_bytes(), &packed.to_le_bytes(), &plain.to_le_bytes(), &(name.len() as u16).to_le_bytes(), &[0; 12], &at.to_le_bytes(), name])
    };
    let first = if streamed {
        let descriptor = cat(&[b"PK\x07\x08", &GZIP_CRC.to_le_bytes(), &(deflated.len() as u32).to_le_bytes(), &GZIP_PLAIN.to_le_bytes()]);
        cat(&[&local(b"note.txt", 8, 8, 0, 0, 0), deflated, &descriptor])
    } else {
        cat(&[&local(b"note.txt", 8, 0, GZIP_CRC, deflated.len() as u32, GZIP_PLAIN), deflated])
    };
    let second = cat(&[&local(b"word/document.xml", 0, 0, crc32(stored), stored.len() as u32, stored.len() as u32), stored]);
    let dir = cat(&[
        &central(b"note.txt", 0, GZIP_CRC, deflated.len() as u32, GZIP_PLAIN),
        &central(b"word/document.xml", first.len() as u32, crc32(stored), stored.len() as u32, stored.len() as u32),
    ]);
    let dir_at = (first.len() + second.len()) as u32;
    let end = cat(&[b"PK\x05\x06\0\0\0\0\x02\0\x02\0", &(dir.len() as u32).to_le_bytes(), &dir_at.to_le_bytes(), &[0, 0]]);
    (cat(&[&first, &second, &dir, &end]), first.len())
}

fn pdf() -> Vec<u8> {
    let body = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    let tail = format!("xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n", body.len());
    cat(&[&body, tail.as_bytes()])
}

fn sqlite() -> Vec<u8> {
    let mut db = Rng(5).bytes(3 * 1024);
    db[..100].fill(0);
    db[..16].copy_from_slice(b"SQLite format 3\0");
    db[16..24].copy_from_slice(&[4, 0, 1, 1, 0, 64, 32, 32]); // pages de 1024 octets
    db[24..28].copy_from_slice(&7u32.to_be_bytes());
    db[28..32].copy_from_slice(&3u32.to_be_bytes()); // trois pages
    db[92..96].copy_from_slice(&7u32.to_be_bytes());
    db[100] = 13;
    db
}

fn wav() -> Vec<u8> {
    let data = Rng(3).bytes(101); // longueur impaire : un octet de bourrage suit
    let body = cat(&[b"WAVEfmt \x10\0\0\0", &[1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x40, 0x1F, 0, 0, 1, 0, 8, 0], b"data", &101u32.to_le_bytes(), &data, &[0]]);
    cat(&[b"RIFF", &(body.len() as u32).to_le_bytes(), &body])
}

fn mp4() -> Vec<u8> {
    let boxed = |kind: &[u8; 4], data: &[u8]| cat(&[&(data.len() as u32 + 8).to_be_bytes(), kind, data]);
    cat(&[&boxed(b"ftyp", b"isom\0\0\x02\0isommp41"), &boxed(b"mdat", &Rng(9).bytes(1500)), &boxed(b"moov", &Rng(8).bytes(300))])
}

fn gif() -> Vec<u8> {
    cat(&[b"GIF89a\x02\0\x02\0\x80\0\0", &[0, 0, 0, 255, 255, 255], b"\x21\xF9\x04\0\0\0\0\0", b"\x2C\0\0\0\0\x02\0\x02\0\0\x02\x02\x4C\x01\0", b"\x3B"])
}

fn bmp() -> Vec<u8> {
    let mut b = vec![0u8; 54];
    b[..2].copy_from_slice(b"BM");
    b[2..6].copy_from_slice(&78u32.to_le_bytes());
    b[10] = 54;
    b[14] = 40;
    b[18] = 4; // largeur
    b[22] = 2; // hauteur
    b[26] = 1;
    b[28] = 24;
    cat(&[&b, &Rng(2).bytes(24)])
}

// ------------------------------------------------------------- le support

/// Pose les fichiers sur des secteurs, séparés par du bruit ; retourne leurs positions.
fn layout(files: &[Vec<u8>]) -> (Vec<u8>, Vec<u64>) {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut img, mut at) = (Vec::new(), Vec::new());
    for f in files {
        let gap = 512 * (1 + rng.next() as usize % 3);
        img.extend(rng.bytes(gap));
        at.push(img.len() as u64);
        img.extend_from_slice(f);
        let pad = (512 - img.len() % 512) % 512;
        img.extend(rng.bytes(pad));
    }
    img.extend(rng.bytes(1024));
    (img, at)
}

fn volume(img: Vec<u8>, free: Vec<Run>, known: Vec<Node>) -> Arc<Volume> {
    let mut catalog = Catalog::new();
    // Un système de fichiers parcouru : seul l'espace libre est balayé.
    let fs = if free.is_empty() { FsKind::Unknown } else { FsKind::Ntfs };
    catalog.add(Node::dir(ROOT, "Documents", Status::Allocated));
    for n in known {
        catalog.add(n);
    }
    catalog.finish();
    let len = img.len() as u64;
    Arc::new(Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len,
        part_type: String::new(),
        part_name: String::new(),
        fs,
        label: String::new(),
        cluster_size: 4096,
        source: Arc::new(Mem(img)),
        catalog,
        free_runs: free.into(),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    })
}

/// Un espace libre d'apparence aléatoire n'est pas pris pour un conteneur
/// VeraCrypt, qui est un fichier ; un fichier au même contenu, si.
#[test]
fn zone_brute_jamais_conteneur() {
    use oexplore_engine::catalog::F_RAW_AREA;
    let img = Rng(7).bytes(512 << 10);
    let noeud = |nom: &str, flags: u32| {
        let mut n = Node::dir(ROOT, nom, Status::Virtual);
        (n.is_dir, n.size, n.flags) = (false, 512 << 10, flags);
        n.data = DataLoc::Runs(vec![Run { offset: 0, len: 512 << 10, sparse: false }].into());
        n
    };
    let vol = volume(img, vec![], vec![noeud("$Non alloué", F_RAW_AREA), noeud("coffre", 0)]);
    let mesure = |nom: &str| {
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == nom).unwrap();
        oexplore_engine::entropy::analyze_node(&vol, id, &oexplore_engine::sig::identify_in(&vol, id).0).unwrap()
    };
    let (zone, fichier) = (mesure("$Non alloué"), mesure("coffre"));
    assert!(!zone.container && fichier.container);
    assert!(zone.verdict.is_encrypted(), "son apparence aléatoire est toujours dite");
}

fn carve(vol: &Volume) -> Carved {
    carve::run(vol, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}).unwrap()
}

/// (position, taille, fiabilité, nom) de chaque fichier retrouvé.
fn summary(out: &Carved) -> Vec<(u64, u64, Reliability, String)> {
    let pos = |n: &Node| match &n.data {
        DataLoc::Runs(r) => r[0].offset,
        _ => panic!("un fichier carvé est un extent de la source"),
    };
    out.nodes.iter().map(|n| (pos(n), n.size, carve::reliability(n).unwrap(), n.name.clone())).collect()
}

#[test]
fn fichiers_entiers() {
    use Reliability::{Consistent, Verified};
    let files = vec![png().0, jpeg(), gzip(), zip(false).0, zip(true).0, pdf(), sqlite(), wav(), mp4(), gif(), bmp()];
    let expected = [("png", Verified), ("jpg", Consistent), ("gz", Verified), ("docx", Verified), ("docx", Verified), ("pdf", Consistent), ("sqlite", Consistent), ("wav", Consistent), ("mp4", Consistent), ("gif", Consistent), ("bmp", Consistent)];
    let (img, at) = layout(&files);
    let vol = volume(img, Vec::new(), Vec::new());
    let out = carve(&vol);
    let got = summary(&out);
    assert_eq!(got.len(), files.len(), "{got:?}");
    for (i, (pos, size, level, name)) in got.iter().enumerate() {
        assert_eq!((*pos, *size, *level), (at[i], files[i].len() as u64, expected[i].1), "{name}");
        assert_eq!(*name, format!("f{:012X}.{}", at[i], expected[i].0));
    }
    assert_eq!((out.report.verified, out.report.consistent, out.report.partial, out.report.rejected), (4, 7, 0, 0));
    assert!(out.report.whole_volume && !out.report.blank);

    // Greffe : rangés par fiabilité, lus à l'octet près, sans toucher aux nœuds existants.
    let before = vol.catalog.nodes.len();
    let grafted = carve::graft(&vol, out.nodes);
    let dir = carve::carved_dir(&grafted).unwrap();
    let folders: Vec<&str> = grafted.catalog.children(dir).iter().map(|&c| grafted.node(c).name.as_str()).collect();
    assert_eq!(folders, ["Fiables", "Probables"]);
    assert_eq!(grafted.node(1).name, "Documents");
    let carved: Vec<u32> = (before as u32..grafted.catalog.nodes.len() as u32).filter(|&id| !grafted.node(id).is_dir).collect();
    for (i, &id) in carved.iter().enumerate() {
        assert_eq!(grafted.read_head(id, usize::MAX).unwrap(), files[i]);
        assert_eq!(grafted.node(id).status, Status::Carved);
        let folder = if expected[i].1 == Verified { "Fiables" } else { "Probables" };
        assert!(grafted.catalog.path(id).starts_with(&format!("/$Carving/{folder}/")));
    }
    // Une seconde passe ne retrouve pas ce qui est déjà rangé.
    let again = carve(&grafted);
    assert_eq!((again.nodes.len(), again.report.known), (0, files.len() as u64));
}

#[test]
fn rien_d_invente() {
    let (png, first_idat) = png();
    let (zip, first_entry) = zip(false);
    let mut bad_png = png.clone();
    bad_png[first_idat + 100] ^= 0x40; // un bit faux dans le second bloc
    let mut bad_zip = zip.clone();
    bad_zip[first_entry + 50] ^= 1; // contenu de la seconde entrée
    let mut bad_first = zip.clone();
    bad_first[60] ^= 1; // contenu de la première entrée : plus rien de sûr
    let jpg = jpeg();
    let gz = gzip();
    let files = vec![
        png[..png.len() - 200].to_vec(),
        bad_png,
        bad_zip,
        bad_first,
        gz[..gz.len() - 20].to_vec(),
        pdf()[..60].to_vec(),
        mp4()[..800].to_vec(),
        cat(&[b"\xFF\xD8\xFF\xE0", &Rng(4).bytes(900)]),
        cat(&[b"PK\x03\x04", &Rng(6).bytes(900)]),
        cat(&[b"\x89PNG\r\n\x1a\n", &Rng(7).bytes(900)]),
        jpg[..jpg.len() - 2].to_vec(),
        sqlite()[..2048].to_vec(),
    ];
    let (img, at) = layout(&files);
    let out = carve(&volume(img, Vec::new(), Vec::new()));
    let got = summary(&out);
    // Seuls restent les débuts validés : blocs PNG au CRC juste, entrée ZIP contrôlée.
    let partial = |i: usize, len: usize, ext: &str| (at[i], len as u64, Reliability::Partial, format!("f{:012X}_partiel.{ext}", at[i]));
    assert_eq!(got[..3], [partial(0, first_idat, "png"), partial(1, first_idat, "png"), partial(2, first_entry, "zip")]);
    // Le JPEG sans marqueur de fin : partiel, coupé sur un secteur. Sa fin exacte
    // n'est pas décidable (le bruit qui suit ressemble à des données d'image).
    assert_eq!(got.len(), 5, "{got:?}");
    let (pos, size, level, _) = &got[3];
    assert_eq!((*pos, *level), (at[10], Reliability::Partial));
    assert!(*size % 512 == 0 && *size + 512 > jpg.len() as u64 - 2);
    // Suivi de zéros (zone effacée), il s'arrête au premier secteur vide.
    let (wiped, start) = layout(&[cat(&[&jpg[..2048], &[0u8; 4096]])]);
    assert_eq!(summary(&carve(&volume(wiped, Vec::new(), Vec::new())))[0], (start[0], 2048, Reliability::Partial, format!("f{:012X}_partiel.jpg", start[0])));
    // Limite des formats à taille déclarée : une base SQLite dont la fin a été
    // remplacée ressort entière, octets étrangers compris. D'où « probable », jamais « fiable ».
    assert_eq!(got[4], (at[11], 3072, Reliability::Consistent, format!("f{:012X}.sqlite", at[11])));
    assert_eq!(out.report.rejected, 7);
}

#[test]
fn espace_libre_et_fichiers_connus() {
    let (png, first_idat) = png();
    let files = vec![png.clone(), jpeg(), png.clone(), gzip(), png.clone()];
    let (img, at) = layout(&files);
    let len = img.len() as u64;
    // Zone libre en deux extents contigus ; elle s'arrête au milieu du troisième
    // fichier et reprend juste après le quatrième, laissé dans l'espace alloué.
    let cut = at[2] + 1024;
    let free = vec![Run { offset: 0, len: at[1], sparse: false }, Run { offset: at[1], len: cut - at[1], sparse: false }, Run { offset: at[4], len: len - at[4], sparse: false }];
    // Le premier PNG est un fichier effacé que le catalogue connaît encore.
    let mut deleted = Node::dir(ROOT, "photo.png", Status::Deleted);
    deleted.is_dir = false;
    deleted.size = png.len() as u64;
    deleted.data = DataLoc::Runs(Arc::from(vec![Run { offset: at[0], len: 4096, sparse: false }]));
    let vol = volume(img, free, vec![deleted]);
    let out = carve(&vol);
    let got = summary(&out);
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!((got[0].0, got[0].2), (at[1], Reliability::Consistent));
    // Coupé par la fin de la zone libre : seul le premier bloc IDAT, entier, est gardé.
    assert_eq!((got[1].0, got[1].1, got[1].2), (at[2], first_idat as u64, Reliability::Partial));
    assert_eq!((got[2].0, got[2].2), (at[4], Reliability::Verified));
    assert_eq!((out.report.known, out.report.whole_volume), (1, false));
    assert_eq!(out.report.scanned, cut + len - at[4]);

    // Volume chiffré : refus. Arrêté avant d'avoir commencé : rien à rendre.
    let mut locked = carve::graft(&vol, Vec::new());
    locked.encryption = Some(Encryption::new(EncKind::BitLocker, true, ""));
    assert!(matches!(carve::run(&locked, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}), Err(CarveError::Encrypted)));
    assert!(matches!(carve::run(&vol, &CarveOptions::default(), &AtomicBool::new(true), &|_, _| {}), Err(CarveError::Cancelled)));
    // Support à zéro : signalé comme tel.
    let blank = carve(&volume(vec![0u8; 1 << 16], Vec::new(), Vec::new()));
    assert!(blank.nodes.is_empty() && blank.report.blank && blank.report.summary().contains("zéros"));
}

/// Données abîmées au hasard : jamais de panique, jamais un fichier qui déborde
/// de la zone, et un fichier coupé ou dont la fin a été remplacée n'est jamais
/// dit « fiable ». (Un octet isolé changé hors des données, dans un champ que
/// nulle somme de contrôle ne couvre, ne se voit pas : c'est la limite de ce
/// que les formats permettent.)
#[test]
fn robustesse() {
    let originals = vec![png().0, jpeg(), gzip(), zip(false).0, zip(true).0, pdf(), sqlite(), wav(), mp4(), gif(), bmp()];
    let mut rng = Rng(42);
    for round in 0..300 {
        let files: Vec<Vec<u8>> = originals
            .iter()
            .map(|f| {
                let mut f = f.clone();
                match round % 3 {
                    0 => f.truncate(8 + rng.next() as usize % (f.len() - 8)),
                    1 => {
                        let i = 4 + rng.next() as usize % (f.len() - 4);
                        f[i] = rng.next() as u8;
                    }
                    _ => {
                        let i = 4 + rng.next() as usize % (f.len() - 4);
                        let junk = rng.bytes(f.len() - i);
                        f[i..].copy_from_slice(&junk);
                    }
                }
                f
            })
            .collect();
        let (img, at) = layout(&files);
        let len = img.len() as u64;
        let out = carve(&volume(img, Vec::new(), Vec::new()));
        for (pos, size, level, name) in summary(&out) {
            assert!(pos + size <= len, "{name} déborde");
            if level == Reliability::Verified && round % 3 != 1 {
                let i = at.iter().position(|&a| a == pos).unwrap_or_else(|| panic!("{name} : fiable hors de tout original"));
                assert_eq!(files[i], originals[i], "{name} : fiable alors que le fichier a été coupé ou sa fin remplacée");
            }
        }
    }
}

// ------------------------------------------- formats ajoutés au carving

fn le16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// Fragment EVTX de 64 Kio : enregistrements quelconques, sommes de contrôle justes.
fn evtx_chunk(seed: u64) -> Vec<u8> {
    let mut c = vec![0u8; 65_536];
    put(&mut c, 0, b"ElfChnk\0");
    put(&mut c, 40, &le32(128));
    let records = Rng(seed).bytes(300);
    put(&mut c, 512, &records);
    put(&mut c, 48, &le32(812));
    put(&mut c, 52, &le32(crc32(&records)));
    let head = cat(&[&c[..120], &c[128..512]]);
    put(&mut c, 124, &le32(crc32(&head)));
    c
}

fn evtx() -> Vec<u8> {
    let mut h = vec![0u8; 4096];
    put(&mut h, 0, b"ElfFile\0");
    put(&mut h, 32, &le32(128));
    put(&mut h, 36, &le16(1));
    put(&mut h, 38, &le16(3));
    put(&mut h, 40, &le16(4096));
    put(&mut h, 42, &le16(2));
    let crc = crc32(&h[..120]);
    put(&mut h, 124, &le32(crc));
    cat(&[&h, &evtx_chunk(1), &evtx_chunk(2)])
}

fn hive() -> Vec<u8> {
    let mut h = vec![0u8; 4096 * 3];
    put(&mut h, 0, b"regf");
    put(&mut h, 20, &le32(1));
    put(&mut h, 24, &le32(5));
    put(&mut h, 32, &le32(1));
    put(&mut h, 40, &le32(8192));
    let x = (0..127).fold(0u32, |a, i| a ^ u32::from_le_bytes(h[4 * i..4 * i + 4].try_into().unwrap()));
    put(&mut h, 508, &le32(x));
    for (i, at) in [4096usize, 8192].into_iter().enumerate() {
        put(&mut h, at, b"hbin");
        put(&mut h, at + 4, &le32(4096 * i as u32));
        put(&mut h, at + 8, &le32(4096));
    }
    h
}

fn lnk() -> Vec<u8> {
    let mut h = vec![0u8; 0x4C];
    put(&mut h, 0, &le32(0x4C));
    put(&mut h, 4, &[0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
    put(&mut h, 0x14, &le32(0x01 | 0x04 | 0x80));
    put(&mut h, 0x3C, &le32(1));
    let idlist = cat(&[&le16(12), &le16(10), &[7u8; 8], &le16(0)]);
    let name = cat(&[&le16(4), &"test".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>()]);
    let extra = cat(&[&le32(16), &le32(0xA000_0005), &[0u8; 8], &le32(0)]);
    cat(&[&h, &idlist, &name, &extra])
}

fn prefetch() -> Vec<u8> {
    let mut p = Rng(21).bytes(0x200);
    p[..0x98].fill(0);
    put(&mut p, 0, &le32(23));
    put(&mut p, 4, b"SCCA");
    put(&mut p, 12, &le32(0x200));
    put(&mut p, 0x10, &"CMD.EXE".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>());
    put(&mut p, 0x64, &le32(0x98));
    put(&mut p, 0x68, &le32(0x100));
    p
}

/// Fichier OLE minimal (secteurs de 512) : FAT, répertoire (racine et flux « WordDocument »), données.
fn ole() -> Vec<u8> {
    let mut h = vec![0u8; 512];
    put(&mut h, 0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    put(&mut h, 0x18, &le16(0x3E));
    put(&mut h, 0x1A, &le16(3));
    put(&mut h, 0x1C, &le16(0xFFFE));
    put(&mut h, 0x1E, &le16(9));
    put(&mut h, 0x20, &le16(6));
    put(&mut h, 0x2C, &le32(1));
    put(&mut h, 0x30, &le32(1));
    put(&mut h, 0x38, &le32(4096));
    put(&mut h, 0x3C, &le32(0xFFFF_FFFE));
    put(&mut h, 0x44, &le32(0xFFFF_FFFE));
    for i in 0..109 {
        put(&mut h, 0x4C + 4 * i, &le32(if i == 0 { 0 } else { 0xFFFF_FFFF }));
    }
    let mut fat = vec![0xFFu8; 512];
    put(&mut fat, 0, &le32(0xFFFF_FFFD));
    put(&mut fat, 4, &le32(0xFFFF_FFFE));
    put(&mut fat, 8, &le32(0xFFFF_FFFE));
    let mut dir = vec![0u8; 512];
    let entry = |d: &mut [u8], i: usize, name: &str, kind: u8| {
        let n: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        put(d, 128 * i, &n);
        put(d, 128 * i + 0x40, &le16(n.len() as u16 + 2));
        d[128 * i + 0x42] = kind;
    };
    entry(&mut dir, 0, "Root Entry", 5);
    entry(&mut dir, 1, "WordDocument", 2);
    cat(&[&h, &fat, &dir, &Rng(22).bytes(512)])
}

/// Somme de contrôle PE, calculée par double mots (indépendante de celle du moteur).
fn pe_checksum(b: &[u8], at: usize) -> u32 {
    let mut sum = 0u64;
    for (i, c) in b.chunks(4).enumerate() {
        if i * 4 == at {
            continue;
        }
        let mut w = [0u8; 4];
        w[..c.len()].copy_from_slice(c);
        sum += u32::from_le_bytes(w) as u64;
        sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum += sum >> 16;
    (sum as u32 & 0xFFFF) + b.len() as u32
}

fn pe(dll: bool, checksum: bool) -> Vec<u8> {
    let mut b = Rng(23).bytes(0x400);
    b[..0x200].fill(0);
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3C, &le32(0x40));
    put(&mut b, 0x40, b"PE\0\0");
    put(&mut b, 0x44, &le16(0x14C));
    put(&mut b, 0x46, &le16(1));
    put(&mut b, 0x54, &le16(0xE0));
    put(&mut b, 0x56, &le16(if dll { 0x2102 } else { 0x0102 }));
    let opt = 0x58;
    put(&mut b, opt, &le16(0x10B));
    put(&mut b, opt + 36, &le32(0x200));
    put(&mut b, opt + 60, &le32(0x200));
    put(&mut b, opt + 68, &le16(3));
    put(&mut b, opt + 92, &le32(16));
    let sec = opt + 0xE0;
    put(&mut b, sec, b".text\0\0\0");
    put(&mut b, sec + 16, &le32(0x200));
    put(&mut b, sec + 20, &le32(0x200));
    if checksum {
        let c = pe_checksum(&b, opt + 64);
        put(&mut b, opt + 64, &le32(c));
    }
    b
}

fn elf() -> Vec<u8> {
    let mut b = Rng(24).bytes(0x280);
    b[..0x78].fill(0);
    put(&mut b, 0, b"\x7FELF\x02\x01\x01");
    put(&mut b, 16, &le16(2));
    put(&mut b, 32, &64u64.to_le_bytes());
    put(&mut b, 40, &0x200u64.to_le_bytes());
    put(&mut b, 54, &le16(56));
    put(&mut b, 56, &le16(1));
    put(&mut b, 58, &le16(64));
    put(&mut b, 60, &le16(2));
    put(&mut b, 64 + 8, &0u64.to_le_bytes());
    put(&mut b, 64 + 32, &0x200u64.to_le_bytes());
    b[0x200..0x280].fill(0);
    put(&mut b, 0x240 + 4, &le32(1));
    put(&mut b, 0x240 + 24, &0x100u64.to_le_bytes());
    put(&mut b, 0x240 + 32, &0x80u64.to_le_bytes());
    b
}

fn macho() -> Vec<u8> {
    let mut b = Rng(25).bytes(0x300);
    b[..32 + 72].fill(0);
    put(&mut b, 0, b"\xCF\xFA\xED\xFE");
    put(&mut b, 4, &le32(0x0100_0007));
    put(&mut b, 12, &le32(2));
    put(&mut b, 16, &le32(1));
    put(&mut b, 20, &le32(72));
    put(&mut b, 32, &le32(0x19));
    put(&mut b, 36, &le32(72));
    put(&mut b, 32 + 40, &0u64.to_le_bytes());
    put(&mut b, 32 + 48, &0x300u64.to_le_bytes());
    b
}

/// { "a": 1, "b": "xy" } en plist binaire.
fn bplist() -> Vec<u8> {
    let objects = cat(&[b"\xD2\x01\x02\x03\x04", b"\x51a", b"\x51b", b"\x10\x01", b"\x52xy"]);
    let table = [8u8, 13, 15, 17, 19];
    let trailer = cat(&[&[0, 0, 0, 0, 0, 0, 1, 1], &5u64.to_be_bytes(), &0u64.to_be_bytes(), &22u64.to_be_bytes()]);
    cat(&[b"bplist00", &objects, &table, &trailer])
}

/// CRC d'Ogg, bit à bit (indépendant de la table du moteur).
fn ogg_crc(page: &[u8]) -> u32 {
    let mut c = 0u32;
    for &b in page {
        c ^= (b as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
        }
    }
    c
}

fn ogg_page(flags: u8, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut p = cat(&[b"OggS\0", &[flags], &[0u8; 8], &le32(7), &le32(seq), &[0u8; 4], &[1u8], &[body.len() as u8], body]);
    let crc = ogg_crc(&p);
    put(&mut p, 22, &le32(crc));
    p
}

fn opus() -> Vec<u8> {
    cat(&[&ogg_page(2, 0, b"OpusHead\x01\x01\x38\x01\x80\xBB\0\0\0\0\0"), &ogg_page(0, 1, b"OpusTags\x07\0\0\0OExplore\0\0\0\0"), &ogg_page(4, 2, &Rng(26).bytes(120))])
}

fn mp3() -> Vec<u8> {
    let mut rng = Rng(27);
    let frames: Vec<u8> = (0..5).flat_map(|_| cat(&[b"\xFF\xFB\x90\x00", &rng.bytes(413)])).collect();
    cat(&[b"ID3\x03\0\0\0\0\0\0", &frames, b"TAG", &[b' '; 125]])
}

/// RAW Panasonic (RW2) : un TIFF dont le nombre magique est 0x55.
fn rw2() -> Vec<u8> {
    let mut b = tiff(false);
    b[2] = 0x55;
    b
}

/// Curseur animé : RIFF « ACON » et son bloc « anih ».
fn ani() -> Vec<u8> {
    let body = cat(&[b"ACONanih", &le32(36), &Rng(38).bytes(36), b"LIST", &le32(12), b"fram", b"icon", &le32(0)]);
    cat(&[b"RIFF", &le32(body.len() as u32), &body])
}

fn tiff(dng: bool) -> Vec<u8> {
    let entry = |tag: u16, kind: u16, count: u32, value: u32| cat(&[&le16(tag), &le16(kind), &le32(count), &le32(value)]);
    let mut entries = vec![entry(256, 3, 1, 16), entry(257, 3, 1, 16), entry(258, 3, 1, 8), entry(273, 4, 1, 80), entry(279, 4, 1, 256)];
    if dng {
        entries.push(entry(50706, 1, 4, 0x0004_0101));
    }
    let n = entries.len();
    let ifd = cat(&[&le16(n as u16), &entries.concat(), &le32(0)]);
    let mut b = cat(&[b"II*\0", &le32(8), &ifd]);
    b.resize(80, 0);
    b.extend(Rng(28).bytes(256));
    b
}

fn sevenz() -> Vec<u8> {
    let packed = Rng(29).bytes(100);
    let next = Rng(30).bytes(20);
    let start = cat(&[&100u64.to_le_bytes(), &20u64.to_le_bytes(), &le32(crc32(&next))]);
    cat(&[b"7z\xBC\xAF\x27\x1C\0\x04", &le32(crc32(&start)), &start, &packed, &next])
}

fn flv() -> Vec<u8> {
    let tag = |rng: &mut Rng| cat(&[&[9u8, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0], &rng.bytes(20), &31u32.to_be_bytes()]);
    let mut rng = Rng(31);
    cat(&[b"FLV\x01\x05\0\0\0\x09\0\0\0\0", &tag(&mut rng), &tag(&mut rng)])
}

fn webm() -> Vec<u8> {
    let header = cat(&[b"\x42\x82\x84webm"]);
    let ebml = cat(&[b"\x1A\x45\xDF\xA3", &[0x80 | header.len() as u8], &header]);
    let children = cat(&[b"\x15\x49\xA9\x66\x85", &[1u8; 5], b"\x1F\x43\xB6\x75\x90", &Rng(32).bytes(16)]);
    let size = cat(&[&[0x01u8], &(children.len() as u64).to_be_bytes()[1..]]);
    cat(&[&ebml, b"\x18\x53\x80\x67", &size, &children])
}

fn cr3() -> Vec<u8> {
    let boxed = |kind: &[u8; 4], data: &[u8]| cat(&[&(data.len() as u32 + 8).to_be_bytes(), kind, data]);
    cat(&[&boxed(b"ftyp", b"crx \0\0\0\x01crx isom"), &boxed(b"moov", &Rng(33).bytes(200)), &boxed(b"mdat", &Rng(34).bytes(900))])
}

fn minidump() -> Vec<u8> {
    let mut b = vec![0u8; 204];
    put(&mut b, 0, b"MDMP\x93\xA7\0\0");
    put(&mut b, 8, &le32(2));
    put(&mut b, 12, &le32(32));
    // SystemInfo (56 octets à 44), Memory64List (à 100 : une plage de 64 octets à 140).
    put(&mut b, 32, &cat(&[&le32(7), &le32(56), &le32(44), &le32(9), &le32(32), &le32(100)]));
    put(&mut b, 100, &cat(&[&1u64.to_le_bytes(), &140u64.to_le_bytes(), &0x7FF0_0000u64.to_le_bytes(), &64u64.to_le_bytes()]));
    put(&mut b, 140, &Rng(35).bytes(64));
    b
}

fn evt() -> Vec<u8> {
    let head = cat(&[&le32(0x30), b"LfLe", &le32(1), &le32(1), &le32(0x30), &le32(0x30), &le32(1), &le32(1), &le32(0x10000), &le32(0), &le32(0), &le32(0x30)]);
    let eof = cat(&[&le32(0x28), &le32(0x1111_1111), &le32(0x2222_2222), &le32(0x3333_3333), &le32(0x4444_4444), &le32(0x30), &le32(0x30), &le32(1), &le32(1), &le32(0x28)]);
    cat(&[&head, &eof])
}

fn qcp() -> Vec<u8> {
    let body = cat(&[b"QLCMfmt ", &le32(150), &Rng(36).bytes(150), b"data", &le32(40), &Rng(37).bytes(40)]);
    cat(&[b"RIFF", &le32(body.len() as u32), &body])
}

#[test]
fn formats_ajoutes() {
    use Reliability::{Consistent, Verified};
    let chunk = evtx_chunk(9);
    let cases: Vec<(Vec<u8>, &str, Reliability)> = vec![
        (evtx(), "evtx", Verified),
        (chunk, "elfchnk", Verified),
        (evt(), "evt", Consistent),
        (hive(), "hiv", Consistent),
        (lnk(), "lnk", Consistent),
        (prefetch(), "pf", Consistent),
        (ole(), "doc", Consistent),
        (pe(false, true), "exe", Verified),
        (pe(true, false), "dll", Consistent),
        (elf(), "elf", Consistent),
        (macho(), "macho", Consistent),
        (bplist(), "plist", Consistent),
        (opus(), "opus", Verified),
        (mp3(), "mp3", Consistent),
        (tiff(false), "tif", Consistent),
        (tiff(true), "dng", Consistent),
        (sevenz(), "7z", Consistent),
        (flv(), "flv", Consistent),
        (webm(), "webm", Consistent),
        (cr3(), "cr3", Consistent),
        (minidump(), "dmp", Consistent),
        (qcp(), "qcp", Consistent),
        (rw2(), "rw2", Consistent),
        (ani(), "ani", Consistent),
    ];
    let files: Vec<Vec<u8>> = cases.iter().map(|c| c.0.clone()).collect();
    let (img, at) = layout(&files);
    let out = carve(&volume(img, Vec::new(), Vec::new()));
    let got = summary(&out);
    for (i, (data, ext, level)) in cases.iter().enumerate() {
        let hit = got.iter().find(|g| g.0 == at[i]).unwrap_or_else(|| panic!("{ext} non retrouvé : {got:?}"));
        assert_eq!((hit.1, hit.2, hit.3.as_str()), (data.len() as u64, *level, format!("f{:012X}.{ext}", at[i]).as_str()), "{ext}");
    }
    assert_eq!(got.len(), cases.len(), "{got:?}");

    // Abîmés : jamais fiables, jamais au-delà de ce qui se vérifie.
    let mut bad_evtx = evtx();
    bad_evtx[4096 + 65_536 + 600] ^= 1; // un enregistrement du second fragment
    let mut bad_ogg = opus();
    let n = bad_ogg.len();
    bad_ogg[n - 10] ^= 1; // la dernière page
    let mut bad_pe = pe(false, true);
    bad_pe[0x300] ^= 1; // une section : la somme ne se recalcule plus
    let cut_evtx = evtx()[..4096 + 65_536 + 1000].to_vec();
    let (img, at) = layout(&[bad_evtx, bad_ogg, bad_pe, cut_evtx]);
    let got = summary(&carve(&volume(img, Vec::new(), Vec::new())));
    let at_ = |i: usize| got.iter().find(|g| g.0 == at[i]).cloned().unwrap_or_else(|| panic!("{i} : {got:?}"));
    assert_eq!((at_(0).1, at_(0).2), (4096 + 2 * 65_536, Consistent), "EVTX dont une somme ne correspond plus");
    let ogg_pages = (opus().len() - 120 - 28) as u64;
    assert_eq!((at_(1).1, at_(1).2), (ogg_pages, Reliability::Partial), "Ogg : les pages justes seulement");
    assert_eq!(at_(2).2, Consistent, "PE modifié");
    assert_eq!((at_(3).1, at_(3).2), (4096 + 65_536, Reliability::Partial), "EVTX coupé : le premier fragment");

    // Des en-têtes seuls, sans la structure qui suit : rien.
    let junk = |sig: &[u8]| cat(&[sig, &Rng(sig.len() as u64 + 40).bytes(4000)]);
    let fakes = vec![junk(b"ElfFile\0"), junk(b"regf"), junk(b"\x4C\0\0\0\x01\x14\x02\0"), junk(b"MZ"), junk(b"\x7FELF"), junk(b"bplist00"), junk(b"OggS\0\x02"), junk(b"ID3\x03"), junk(b"II*\0"), junk(b"7z\xBC\xAF\x27\x1C"), junk(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), junk(b"MDMP\x93\xA7")];
    let (img, _) = layout(&fakes);
    let out = carve(&volume(img, Vec::new(), Vec::new()));
    assert!(out.nodes.is_empty(), "{:?}", summary(&out));
}

/// Les formats ajoutés, abîmés au hasard : ni panique, ni débordement, ni « fiable » usurpé.
#[test]
fn formats_ajoutes_robustesse() {
    let originals = vec![evtx(), evtx_chunk(3), hive(), lnk(), prefetch(), ole(), pe(false, true), elf(), macho(), bplist(), opus(), mp3(), tiff(true), sevenz(), flv(), webm(), cr3(), minidump(), evt(), qcp()];
    let mut rng = Rng(77);
    for round in 0..120 {
        let files: Vec<Vec<u8>> = originals
            .iter()
            .map(|f| {
                let mut f = f.clone();
                match round % 3 {
                    0 => f.truncate(8 + rng.next() as usize % (f.len() - 8)),
                    1 => {
                        let i = 4 + rng.next() as usize % (f.len() - 4);
                        f[i] = rng.next() as u8;
                    }
                    _ => {
                        let i = 4 + rng.next() as usize % (f.len() - 4);
                        let junk = rng.bytes(f.len() - i);
                        f[i..].copy_from_slice(&junk);
                    }
                }
                f
            })
            .collect();
        let (img, at) = layout(&files);
        let len = img.len() as u64;
        let out = carve(&volume(img, Vec::new(), Vec::new()));
        for (pos, size, level, name) in summary(&out) {
            assert!(pos + size <= len, "{name} déborde");
            if level == Reliability::Verified && round % 3 != 1 {
                // L'original qui contient ce fichier (un fragment EVTX peut être retrouvé seul dans un journal à l'en-tête abîmé).
                let i = at.iter().rposition(|&a| a <= pos).unwrap_or_else(|| panic!("{name} : fiable hors de tout original"));
                let o = (pos - at[i]) as usize;
                assert!(o < files[i].len(), "{name} : fiable hors de tout original");
                // Premier octet qui diffère de l'original (sa longueur si le fichier a été coupé).
                let (f, g) = (&files[i][o..], &originals[i][o.min(originals[i].len())..]);
                let d = f.iter().zip(g).position(|(a, b)| a != b).unwrap_or(f.len().min(g.len()));
                // Ce que nulle somme ne couvre dans un journal EVTX : le reste du bloc
                // d'en-tête et, dans chaque fragment, la place après les enregistrements.
                let slack = |d: usize, base: usize| d >= base && ((d - base) % 65_536 >= 812);
                let unchecked = match name.rsplit('.').next() {
                    Some("evtx") => (128..4096).contains(&d) || slack(d, 4096),
                    Some("elfchnk") => slack(d, 0),
                    _ => false,
                };
                assert!(d as u64 >= size || unchecked, "{name} : fiable alors que le fichier a été coupé ou sa fin remplacée (écart à {d})");
            }
        }
    }
}

/// Volume LUKS (`luks-efface.img`) : verrouillé, son contenu chiffré n'a rien à
/// donner ; déverrouillé, son espace non alloué se fouille comme un autre. Le
/// carving y restait refusé, contre ce que dit le manuel.
#[test]
fn volume_luks_deverrouille() {
    use std::io::Read;
    let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/luks-efface.img.gz");
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
    let path = std::env::temp_dir().join(format!("oexplore-carve-luks-{}.img", std::process::id()));
    std::fs::write(&path, data).unwrap();
    let no = AtomicBool::new(false);
    let ev = oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
    assert!(matches!(carve::run(&ev.volumes[0], &CarveOptions::default(), &no, &|_, _| {}), Err(CarveError::Encrypted)));
    let ev = ev.unlock(0, "phrase secrète", &no, &|_, _| {}).unwrap();
    let vol = &ev.volumes[0];
    let out = carve(vol);
    let png: Vec<_> = out.nodes.iter().filter(|n| n.name.ends_with(".png")).collect();
    assert_eq!(png.len(), 1, "{:?}", summary(&out));
    assert_eq!((png[0].size, carve::reliability(png[0])), (2420, Some(Reliability::Verified)));
    let grafted = carve::graft(vol, out.nodes.clone());
    let id = grafted.catalog.nodes.iter().position(|n| n.status == Status::Carved && n.name.ends_with(".png")).unwrap() as u32;
    // sha256 du fichier d'origine, relevé avant le chiffrement du volume.
    let h = oexplore_engine::hash::hash_node(&grafted, id, &no, &|_, _| {}).unwrap().unwrap();
    assert_eq!(h.sha256, "906cb04fe62aceae0d633866a0e7f8bd52d32b4e35ca4f266ba7947d38cc80c9");
    let _ = std::fs::remove_file(&path);
}

/// Point 11 de la revue du 27 décembre : un carving arrêté en route, à la
/// demande ou par une erreur de lecture, rend ce qu'il avait déjà retrouvé, et
/// son bilan dit jusqu'où il est allé. Avant, tout était perdu.
#[test]
fn carving_arrete_en_route_garde_ce_qui_est_retrouve() {
    let (image, _) = png();
    let len = 40usize << 20;
    let mut img = vec![0u8; len];
    for at in [4096usize, 9 << 20, 39 << 20] {
        img[at..at + image.len()].copy_from_slice(&image);
    }
    let vol = volume(img.clone(), Vec::new(), Vec::new());
    assert_eq!(carve(&vol).nodes.len(), 3);
    /// Support qui cesse de répondre à l'octet donné ; ou fait paniquer le lecteur.
    struct Panne(Vec<u8>, u64, bool);
    impl ImageSource for Panne {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset + buf.len() as u64 > self.1 {
                assert!(!self.2, "structure falsifiée");
                return Err(std::io::Error::other("support débranché"));
            }
            buf.copy_from_slice(&self.0[offset as usize..offset as usize + buf.len()]);
            Ok(buf.len())
        }
    }
    // Sur un seul fil comme sur plusieurs, sans qu'aucun reste en attente.
    for fils in [1, 2, 6] {
        oexplore_engine::limits::set_threads(fils);
        // À la demande, une fois 12 Mio dépassés.
        let cancel = AtomicBool::new(false);
        let out = carve::run(&vol, &CarveOptions::default(), &cancel, &|done, _| {
            if done >= 12 << 20 {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        })
        .unwrap();
        assert_eq!((out.nodes.len(), out.report.verified), (2, 2));
        let arret = out.report.stopped.clone().expect("arrêt dit");
        assert!(arret.cause.is_none() && arret.total == len as u64);
        assert!(out.report.scanned >= 12 << 20 && out.report.scanned < 39 << 20, "{}", out.report.scanned);
        assert!(out.report.summary().contains("ARRÊTÉ à la demande") && out.report.summary().contains("INCOMPLET"), "{}", out.report.summary());

        // Par une erreur de lecture.
        let mut vol = carve::graft(&vol, Vec::new());
        vol.source = Arc::new(Panne(img.clone(), 24 << 20, false));
        let out = carve::run(&vol, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}).unwrap();
        assert_eq!(out.nodes.len(), 2);
        assert!(out.report.summary().contains("support débranché"), "{}", out.report.summary());

        // Une panique dans un autre fil n'arrête rien ; dans le parcours, elle remonte.
        vol.source = Arc::new(Panne(img.clone(), 24 << 20, true));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| carve::run(&vol, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}).is_ok()));
        assert!(r.is_err());
        oexplore_engine::limits::set_threads(0);
    }
}

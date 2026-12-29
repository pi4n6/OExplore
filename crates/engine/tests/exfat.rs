//! exFAT : arborescence, fichiers contigus et fragmentés, effacés, orphelins.
//! L'image est fabriquée ici, octet par octet, selon la spécification.

use std::sync::Arc;

use oexplore_engine::catalog::{Status, F_HIDDEN, F_OVERWRITTEN};
use oexplore_engine::fs;
use oexplore_engine::source::{ImageSource, Source};
use oexplore_engine::volume::{detect_fs, FsKind};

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

const CL: usize = 512;
const HEAP: usize = 64 * 512;
const COUNT: u32 = 200;
const FAT: usize = 24 * 512;

struct Img {
    b: Vec<u8>,
}

impl Img {
    fn new() -> Img {
        let mut b = vec![0u8; HEAP + COUNT as usize * CL];
        b[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        b[3..11].copy_from_slice(b"EXFAT   ");
        let sectors = b.len() as u64 / 512;
        b[72..80].copy_from_slice(&sectors.to_le_bytes());
        b[80..84].copy_from_slice(&24u32.to_le_bytes());
        b[84..88].copy_from_slice(&8u32.to_le_bytes());
        b[88..92].copy_from_slice(&64u32.to_le_bytes());
        b[92..96].copy_from_slice(&COUNT.to_le_bytes());
        b[96..100].copy_from_slice(&4u32.to_le_bytes()); // racine
        b[104..106].copy_from_slice(&0x100u16.to_le_bytes());
        b[108] = 9;
        b[109] = 0;
        b[110] = 1;
        b[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut img = Img { b };
        img.fat(0, 0xFFFF_FFF8);
        img.fat(1, 0xFFFF_FFFF);
        for c in [2, 3, 4, 5] {
            img.alloc(c, true);
            img.fat(c, 0xFFFF_FFFF);
        }
        img.fat(4, 5); // racine sur deux clusters
        img
    }
    fn at(c: u32) -> usize {
        HEAP + (c as usize - 2) * CL
    }
    fn fat(&mut self, c: u32, v: u32) {
        self.b[FAT + c as usize * 4..][..4].copy_from_slice(&v.to_le_bytes());
    }
    fn alloc(&mut self, c: u32, on: bool) {
        let (byte, bit) = (Img::at(2) + (c as usize - 2) / 8, (c - 2) % 8);
        if on {
            self.b[byte] |= 1 << bit;
        } else {
            self.b[byte] &= !(1 << bit);
        }
    }
    fn write(&mut self, clusters: &[u32], data: &[u8]) {
        for (k, chunk) in data.chunks(CL).enumerate() {
            let at = Img::at(clusters[k]);
            self.b[at..at + chunk.len()].copy_from_slice(chunk);
        }
    }
}

/// Jeu d'entrées Fichier + Flux + Noms, somme de contrôle comprise.
fn set(name: &str, attr: u16, first: u32, size: u64, valid: u64, no_chain: bool) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let names = units.len().div_ceil(15);
    let mut s = vec![0u8; 32 * (2 + names)];
    s[0] = 0x85;
    s[1] = (1 + names) as u8;
    s[4..6].copy_from_slice(&attr.to_le_bytes());
    // 2024-06-15 10:30:20, heure locale UTC+2 (décalage valide : 8 quarts d'heure)
    let ts: u32 = (44 << 25) | (6 << 21) | (15 << 16) | (10 << 11) | (30 << 5) | 10;
    for o in [8, 12, 16] {
        s[o..o + 4].copy_from_slice(&ts.to_le_bytes());
    }
    s[22] = 0x80 | 8;
    s[23] = 0x80 | 8;
    s[24] = 0x80 | 8;
    s[32] = 0xC0;
    s[33] = 0x01 | if no_chain { 0x02 } else { 0 };
    s[35] = units.len() as u8;
    s[40..48].copy_from_slice(&valid.to_le_bytes());
    s[52..56].copy_from_slice(&first.to_le_bytes());
    s[56..64].copy_from_slice(&size.to_le_bytes());
    for k in 0..names {
        let e = &mut s[64 + k * 32..96 + k * 32];
        e[0] = 0xC1;
        for (j, u) in units.iter().skip(k * 15).take(15).enumerate() {
            e[2 + j * 2..4 + j * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    let mut sum = 0u16;
    for (i, &b) in s.iter().enumerate() {
        if i != 2 && i != 3 {
            sum = (sum >> 1 | (sum & 1) << 15).wrapping_add(b as u16);
        }
    }
    s[2..4].copy_from_slice(&sum.to_le_bytes());
    s
}

/// Efface un jeu comme le fait un pilote : bit « en usage » remis à zéro.
fn erase(mut s: Vec<u8>) -> Vec<u8> {
    for e in s.chunks_mut(32) {
        e[0] &= 0x7F;
    }
    s
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

struct Built {
    img: Vec<u8>,
    contig: Vec<u8>,
    frag: Vec<u8>,
    nested: Vec<u8>,
    gone: Vec<u8>,
    orphan: Vec<u8>,
    headless: Vec<u8>,
}

fn build() -> Built {
    let mut img = Img::new();
    let contig = pattern(1300, 1); // clusters 10-12, contigu
    let frag = pattern(1200, 2); // clusters 20, 30, 25 : chaîne FAT
    let nested = pattern(700, 3); // dans /Dossier (cluster 40), clusters 41-42
    let gone = pattern(900, 4); // effacé, clusters 50-51, libres
    let reused = pattern(600, 5); // effacé, cluster 60 réattribué depuis
    let orphan = pattern(1000, 6); // jeu dans un cluster de dossier libéré (70), données 71-72
    let headless = pattern(500, 7); // entrée principale perdue, données 80

    img.write(&[10, 11, 12], &contig);
    img.write(&[20, 30, 25], &frag);
    img.write(&[41, 42], &nested);
    img.write(&[50, 51], &gone);
    img.write(&[71, 72], &orphan);
    img.write(&[80], &headless);
    for c in [10, 11, 12, 20, 30, 25, 40, 41, 42, 60] {
        img.alloc(c, true);
    }
    img.fat(20, 30);
    img.fat(30, 25);
    img.fat(25, 0xFFFF_FFFF);
    img.fat(40, 0xFFFF_FFFF);

    // Racine : table d'allocation, table de casse, nom de volume, puis les fichiers.
    let mut root = vec![0u8; 0];
    let mut bitmap = [0u8; 32];
    bitmap[0] = 0x81;
    bitmap[20..24].copy_from_slice(&2u32.to_le_bytes());
    bitmap[24..32].copy_from_slice(&(COUNT as u64).div_ceil(8).to_le_bytes());
    root.extend(bitmap);
    let mut upcase = [0u8; 32];
    upcase[0] = 0x82;
    upcase[20..24].copy_from_slice(&3u32.to_le_bytes());
    root.extend(upcase);
    let mut label = [0u8; 32];
    label[0] = 0x83;
    let l: Vec<u16> = "CARTE SD".encode_utf16().collect();
    label[1] = l.len() as u8;
    for (j, u) in l.iter().enumerate() {
        label[2 + j * 2..4 + j * 2].copy_from_slice(&u.to_le_bytes());
    }
    root.extend(label);
    root.extend(set("contigu.bin", 0x20, 10, contig.len() as u64, contig.len() as u64, true));
    root.extend(set("Fragmenté, avec un nom de plus de quinze caractères.dat", 0x22, 20, frag.len() as u64, frag.len() as u64, false));
    root.extend(set("Dossier", 0x10, 40, 512, 512, true));
    // Longueur valide 300 sur 1300 : la suite se lit comme des zéros.
    root.extend(set("partiel.bin", 0x20, 10, 1300, 300, true));
    root.extend(erase(set("efface.bin", 0x20, 50, gone.len() as u64, gone.len() as u64, true)));
    root.extend(erase(set("reutilise.bin", 0x20, 60, reused.len() as u64, reused.len() as u64, true)));
    let at = Img::at(4);
    img.b[at..at + root.len()].copy_from_slice(&root);
    let sub = set("dedans.txt", 0x20, 41, nested.len() as u64, nested.len() as u64, true);
    let at = Img::at(40);
    img.b[at..at + sub.len()].copy_from_slice(&sub);
    // Cluster de dossier libéré : un jeu effacé complet, puis un jeu sans son entrée principale.
    let lost = erase(set("orphelin.jpg", 0x20, 71, orphan.len() as u64, orphan.len() as u64, true));
    let at = Img::at(70);
    img.b[at..at + lost.len()].copy_from_slice(&lost);
    let partial = erase(set("sans_tete.txt", 0x20, 80, headless.len() as u64, headless.len() as u64, true));
    let at = Img::at(70) + 256;
    img.b[at..at + partial.len() - 32].copy_from_slice(&partial[32..]);
    Built { img: img.b, contig, frag, nested, gone, orphan, headless }
}

fn source(b: Vec<u8>) -> Source {
    Arc::new(Mem(b))
}

#[test]
fn arborescence_et_effaces() {
    let t = build();
    let src = source(t.img.clone());
    assert_eq!(detect_fs(src.as_ref()), FsKind::ExFat);
    let scan = fs::scan(FsKind::ExFat, &src, &|_, _| {}).unwrap();
    let mut cat = scan.catalog;
    cat.finish();
    let vol = oexplore_engine::catalog::Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len: t.img.len() as u64,
        part_type: String::new(),
        part_name: String::new(),
        fs: FsKind::ExFat,
        label: scan.label.clone(),
        cluster_size: scan.cluster_size,
        source: src,
        catalog: cat,
        free_runs: scan.free_runs.clone().into(),
        notes: scan.notes.clone(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    };
    assert_eq!(scan.label, "CARTE SD");
    assert_eq!(scan.cluster_size, 512);
    // Paramètres du secteur d'amorçage, pour le panneau Propriétés.
    let params = oexplore_engine::fsinfo::describe(FsKind::ExFat, vol.source.as_ref());
    let get = |k: &str| params.iter().find(|p| p.0 == k).map(|p| p.1.clone());
    assert_eq!(get("Taille de cluster").as_deref(), Some("512 octets"), "{params:?}");
    assert!(get("Numéro de série").is_some() && get("Révision").is_some(), "{params:?}");
    let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent : {:?}", (1..vol.catalog.nodes.len() as u32).map(|i| vol.catalog.path(i)).collect::<Vec<_>>()));
    let read = |p: &str| vol.read_head(find(p), usize::MAX).unwrap();

    assert_eq!(read("/contigu.bin"), t.contig);
    let frag = "/Fragmenté, avec un nom de plus de quinze caractères.dat";
    assert_eq!(read(frag), t.frag);
    assert!(vol.node(find(frag)).flags & F_HIDDEN != 0);
    assert_eq!(read("/Dossier/dedans.txt"), t.nested);
    let partiel = read("/partiel.bin");
    assert_eq!((&partiel[..300], partiel[300..].iter().all(|&b| b == 0), partiel.len()), (&t.contig[..300], true, 1300));
    // 10:30:20 à UTC+2 le 15 juin 2024 : 08:30:20 UTC.
    assert_eq!(vol.node(find("/contigu.bin")).modified, Some(1_718_440_220));

    let efface = find("/efface.bin");
    assert_eq!(vol.node(efface).status, Status::Deleted);
    assert_eq!(vol.node(efface).flags & F_OVERWRITTEN, 0);
    assert_eq!(read("/efface.bin"), t.gone);
    let reutilise = find("/reutilise.bin");
    assert_eq!(vol.node(reutilise).status, Status::Deleted);
    assert!(vol.node(reutilise).flags & F_OVERWRITTEN != 0, "cluster réattribué non signalé");

    let orphelin = find("/$Orphelins/orphelin.jpg");
    assert_eq!(vol.node(orphelin).status, Status::Orphan);
    assert_eq!(read("/$Orphelins/orphelin.jpg"), t.orphan);
    let sans_tete = find("/$Orphelins/sans_tete.txt");
    assert_eq!((vol.node(sans_tete).modified, read("/$Orphelins/sans_tete.txt")), (None, t.headless.clone()));
    assert!(scan.notes.iter().any(|n| n.contains("sans leur entrée principale")));

    // Espace libre : tout sauf les clusters marqués dans la table d'allocation.
    let used = [2, 3, 4, 5, 10, 11, 12, 20, 25, 30, 40, 41, 42, 60].len() as u64;
    assert_eq!(scan.free_runs.iter().map(|r| r.len).sum::<u64>(), (COUNT as u64 - used) * 512);
    let gone_at = Img::at(50) as u64;
    assert!(scan.free_runs.iter().any(|r| r.offset <= gone_at && gone_at < r.offset + r.len), "clusters du fichier effacé non libres");
}

/// Métadonnées abîmées au hasard : jamais de panique.
#[test]
fn robustesse() {
    let t = build();
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..400 {
        let mut img = t.img.clone();
        // Secteur d'amorçage, FAT, table d'allocation, racine, sous-dossier et cluster orphelin.
        let zones = [(0usize, 512usize), (FAT, 1024), (Img::at(2), 64), (Img::at(4), 1024), (Img::at(40), 512), (Img::at(70), 512)];
        for _ in 0..1 + round % 8 {
            let (start, len) = zones[next() as usize % zones.len()];
            let i = start + next() as usize % len;
            img[i] = next() as u8;
        }
        let _ = fs::scan(FsKind::ExFat, &source(img), &|_, _| {});
    }
}

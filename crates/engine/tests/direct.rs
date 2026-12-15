//! Lecture directe d'un support du poste : tout ce qui se vérifie sans disque
//! réel ni droits d'administrateur.

use std::io::Write;
use std::sync::Arc;

use oexplore_engine::catalog::{dos_attr_flags, Catalog, Node, Status, F_HIDDEN, F_OS_SYSTEM, ROOT};
use oexplore_engine::device::{self, DeviceSource, Mount};
use oexplore_engine::source::{read_vec, ImageSource, Source};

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

#[test]
fn points_de_montage() {
    let text = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 0:21 / /proc rw,nosuid - proc proc rw
30 22 8:3 / /home rw,relatime shared:5 - ext4 /dev/sda3 rw
31 30 8:17 / /home/alice/Cl\\303\\251\\040USB rw - vfat /dev/sdb1 rw
32 22 8:3 /alice/docs /mnt/docs rw - ext4 /dev/sda3 rw
33 22 0:40 / /mnt/reseau rw - nfs4 serveur:/export rw
34 22 8:33 / /mnt/x rw - ext4 /dev/sdc1 rw
35 22 8:49 / /mnt/x rw - ext4 /dev/sdd1 rw
";
    let mounts = device::parse_mountinfo(text);
    assert_eq!(mounts.len(), 8);
    assert_eq!(mounts[3].point, "/home/alice/Clé USB"); // espace et accent codés en octal
    assert_eq!(mounts[0], Mount { dev: "8:2".into(), root: "/".into(), point: "/".into(), fstype: "ext4".into(), source: "/dev/sda2".into() });

    let at = |path: &str| device::resolve_mount(&mounts, path).map(|(m, inner)| (m.source.clone(), inner)).unwrap();
    assert_eq!(at("/etc/fstab"), ("/dev/sda2".into(), "/etc/fstab".into()));
    assert_eq!(at("/"), ("/dev/sda2".into(), "/".into()));
    // Le montage le plus profond l'emporte, et le chemin interne repart de sa racine.
    assert_eq!(at("/home/alice/Photos"), ("/dev/sda3".into(), "/alice/Photos".into()));
    assert_eq!(at("/home"), ("/dev/sda3".into(), "/".into()));
    assert_eq!(at("/home/alice/Clé USB/DCIM"), ("/dev/sdb1".into(), "/DCIM".into()));
    // Un nom qui ne fait que commencer comme un point de montage n'y est pas.
    assert_eq!(at("/homework/a"), ("/dev/sda2".into(), "/homework/a".into()));
    // Montage partiel : la racine du montage s'ajoute au chemin.
    assert_eq!(at("/mnt/docs/2024"), ("/dev/sda3".into(), "/alice/docs/2024".into()));
    assert_eq!(at("/mnt/reseau/a").0, "serveur:/export");
    // Deux montages au même endroit : le dernier masque le premier.
    assert_eq!(at("/mnt/x/f").0, "/dev/sdd1");
}

#[test]
fn chemins_windows_et_macos() {
    let split = |p: &str| device::split_windows_path(p);
    assert_eq!(split(r"\\?\C:\Users\alice\Documents"), Some((r"\\.\C:".into(), "/Users/alice/Documents".into())));
    assert_eq!(split(r"e:\"), Some((r"\\.\E:".into(), "/".into())));
    assert_eq!(split(r"D:"), Some((r"\\.\D:".into(), "/".into())));
    assert_eq!(split(r"\\?\UNC\serveur\partage\dossier"), None);
    assert_eq!(split(r"\\serveur\partage"), None);
    assert!(device::is_windows_device(r"\\.\PhysicalDrive0"));
    assert!(device::is_windows_device(r"\\.\C:"));
    assert!(!device::is_windows_device(r"C:\image.dd"));

    let df = "Filesystem 512-blocks      Used Available Capacity  Mounted on\n/dev/disk4s1  62329856  1024000  61305856     2%    /Volumes/CLE USB\n";
    assert_eq!(device::parse_df(df), Some(("/dev/disk4s1".into(), "/Volumes/CLE USB".into())));
    let reseau = "Filesystem 512-blocks Used Available Capacity Mounted on\n//invite@nas/partage 100 10 90 10% /Volumes/partage\n";
    assert_eq!(device::parse_df(reseau), None);
    assert_eq!(device::parse_df(""), None);
}

#[test]
fn source_alignee() {
    // Un fichier ordinaire tient lieu de périphérique : 600 Kio + 100 octets,
    // soit trois blocs dont le dernier est partiel.
    let len = (600usize << 10) + 100;
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let path = std::env::temp_dir().join(format!("oexplore_test_direct_{}.bin", std::process::id()));
    std::fs::File::create(&path).unwrap().write_all(&data).unwrap();
    let src = DeviceSource::with_file(std::fs::File::open(&path).unwrap(), len as u64, 512);
    assert_eq!(src.len(), len as u64);

    // Un appel ne dépasse pas la fin du bloc de 256 Kio ; `read_vec` boucle.
    let mut buf = [0u8; 4096];
    let edge = (256usize << 10) - 10;
    assert_eq!(src.read_at(edge as u64, &mut buf).unwrap(), 10);
    assert_eq!(&buf[..10], &data[edge..edge + 10]);
    assert_eq!(read_vec(&src, edge as u64, 4096).unwrap(), &data[edge..edge + 4096]);
    // Lecture qui traverse les trois blocs, puis fin du support.
    assert_eq!(read_vec(&src, 100, len).unwrap(), &data[100..]);
    assert_eq!(read_vec(&src, len as u64 - 7, 64).unwrap(), &data[len - 7..]);
    assert_eq!(src.read_at(len as u64, &mut buf).unwrap(), 0);
    // Relecture servie par le cache, dans le désordre.
    for offset in [300_000usize, 5, 599_999, 262_144] {
        assert_eq!(read_vec(&src, offset as u64, 1000).unwrap(), &data[offset..offset + 1000]);
    }
    assert_eq!(src.read_errors(), 0);

    // Taille annoncée plus grande que le support : la zone manquante est comptée
    // comme illisible et lue comme des zéros, sans faire échouer la lecture.
    let longer = DeviceSource::with_file(std::fs::File::open(&path).unwrap(), (768 << 10) as u64, 512);
    let tail = read_vec(&longer, (512 << 10) as u64, 256 << 10).unwrap();
    assert_eq!(&tail[..1024], &data[512 << 10..(512 << 10) + 1024]);
    assert!(tail[(89 << 10)..].iter().all(|&b| b == 0));
    assert!(longer.read_errors() > 0);
    // Un fichier ordinaire n'est pas pris pour un périphérique.
    assert!(!device::is_device(&path));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn recherche_par_chemin() {
    let mut cat = Catalog::new();
    let users = cat.add(Node::dir(ROOT, "Users", Status::Allocated));
    let old = cat.add(Node::dir(users, "alice", Status::Deleted));
    let alice = cat.add(Node::dir(users, "alice", Status::Allocated));
    let docs = cat.add(Node::dir(alice, "Documents", Status::Allocated));
    let gone = cat.add(Node::dir(alice, "Ancien", Status::Deleted));
    cat.add(Node::dir(ROOT, "users", Status::Virtual));
    cat.finish();
    assert_eq!(cat.find_path("/"), Some(ROOT));
    assert_eq!(cat.find_path(""), Some(ROOT));
    assert_eq!(cat.find_path("/Users/alice/Documents"), Some(docs));
    // À nom égal, le dossier présent l'emporte sur l'effacé.
    assert_eq!(cat.find_path("/Users/alice"), Some(alice));
    assert_ne!(cat.find_path("/Users/alice"), Some(old));
    // Casse ignorée en second recours, barres en trop tolérées.
    assert_eq!(cat.find_path("//USERS/Alice/documents/"), Some(docs));
    // Un dossier effacé reste trouvable s'il est seul à porter ce nom.
    assert_eq!(cat.find_path("/Users/alice/Ancien"), Some(gone));
    assert_eq!(cat.find_path("/Users/bob"), None);
}

/// Écrit une entrée de dossier FAT au format court.
fn fat_entry(dir: &mut [u8], slot: usize, name: &[u8; 11], attr: u8, cluster: u16, size: u32) {
    let e = &mut dir[slot * 32..slot * 32 + 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[24..26].copy_from_slice(&0x5B6Du16.to_le_bytes()); // 2025-11-13
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn attributs_caches_et_systeme_fat() {
    assert_eq!(dos_attr_flags(0x20), 0);
    assert_eq!(dos_attr_flags(0x02), F_HIDDEN);
    assert_eq!(dos_attr_flags(0x26), F_HIDDEN | F_OS_SYSTEM);

    // Volume FAT12 minimal : 64 secteurs, un secteur réservé, une FAT, 16 entrées à la racine.
    let mut img = vec![0u8; 64 * 512];
    img[0] = 0xEB;
    img[3..11].copy_from_slice(b"MSDOS5.0");
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[13] = 1; // secteurs par cluster
    img[14..16].copy_from_slice(&1u16.to_le_bytes()); // secteurs réservés
    img[16] = 1; // nombre de FAT
    img[17..19].copy_from_slice(&16u16.to_le_bytes()); // entrées du dossier racine
    img[19..21].copy_from_slice(&64u16.to_le_bytes()); // secteurs au total
    img[22..24].copy_from_slice(&1u16.to_le_bytes()); // secteurs par FAT
    img[510] = 0x55;
    img[511] = 0xAA;
    // FAT12 : clusters 2, 3 et 4 terminent chacun un fichier ; le 5 est libre (fichier effacé).
    let fat = &mut img[512..1024];
    for (cluster, value) in [(0usize, 0xFF8u16), (1, 0xFFF), (2, 0xFFF), (3, 0xFFF), (4, 0xFFF)] {
        let at = cluster * 3 / 2;
        let cur = u16::from_le_bytes([fat[at], fat[at + 1]]);
        let new = if cluster % 2 == 0 { (cur & 0xF000) | value } else { (cur & 0x000F) | value << 4 };
        fat[at..at + 2].copy_from_slice(&new.to_le_bytes());
    }
    let root = &mut img[1024..1536];
    fat_entry(root, 0, b"VISIBLE TXT", 0x20, 2, 5);
    fat_entry(root, 1, b"SECRET  TXT", 0x22, 3, 6);
    fat_entry(root, 2, b"IO      SYS", 0x27, 4, 7);
    fat_entry(root, 3, b"\xE5FFACE  TXT", 0x22, 5, 8);
    // Données : premier cluster (2) au secteur 3.
    for (cluster, text) in [(2usize, &b"clair"[..]), (3, b"cache!"), (4, b"systeme"), (5, b"disparu!")] {
        let at = (3 + cluster - 2) * 512;
        img[at..at + text.len()].copy_from_slice(text);
    }

    let src: Source = Arc::new(Mem(img));
    assert_eq!(oexplore_engine::volume::detect_fs(src.as_ref()), oexplore_engine::volume::FsKind::Fat12);
    let scan = oexplore_engine::fs::fat::scan(&src, &|_, _| {}).unwrap();
    let cat = &scan.catalog;
    let node = |name: &str| cat.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| panic!("{name} absent"));
    assert_eq!(node("VISIBLE.TXT").flags & (F_HIDDEN | F_OS_SYSTEM), 0);
    assert_eq!(node("SECRET.TXT").flags & (F_HIDDEN | F_OS_SYSTEM), F_HIDDEN);
    assert_eq!(node("IO.SYS").flags & (F_HIDDEN | F_OS_SYSTEM), F_HIDDEN | F_OS_SYSTEM);
    // Un fichier effacé garde ses attributs : effacé et caché à la fois.
    let gone = node("_FFACE.TXT");
    assert_eq!(gone.status, Status::Deleted);
    assert_eq!(gone.flags & F_HIDDEN, F_HIDDEN);
    assert_eq!(cat.find_path("/secret.txt").map(|id| cat.nodes[id as usize].size), Some(6));
}

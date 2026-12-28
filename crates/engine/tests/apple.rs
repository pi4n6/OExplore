//! APFS (conteneurs, FileVault, instantanés), HFS+ (journal compris) et table de partitions Apple.
//!
//! Les tests synthétiques tournent toujours. Ceux qui lisent de vraies images
//! macOS ne tournent que si `OEXPLORE_FIXTURES` désigne un dossier qui les
//! contient (ils sont ignorés sinon, avec un avertissement ; avec
//! `OEXPLORE_FIXTURES_REQUISES=1`, une image absente fait échouer le test) :
//!
//!  - images APFS de dissect.apfs (Fox-IT), écrites par macOS, décompressées :
//!    `case_insensitive.bin`, `encrypted.bin` (mot de passe « password »),
//!    `jhfs_encrypted.bin` (CoreStorage converti, même mot de passe),
//!    `corrupt.bin`, `snapshot.bin` — dépôt github.com/fox-it/dissect.apfs,
//!    dossier tests/_data (fichiers Git LFS, à décompresser avec gunzip) ;
//!  - `hfsplus.iso` : ISO hybride avec arbre HFS+ et table Apple, faite par
//!    `xorriso -outdev hfsplus.iso -hfsplus on -map <dossier> / -commit` sur un
//!    dossier contenant `Dossier/a.txt` (« Bonjour HFS+\n »).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::catalog::{NodeSource, Status, Volume, F_ADS, F_JOURNAL, F_SNAPSHOT_ONLY, F_SYMLINK, ROOT};
use oexplore_engine::source::ImageSource;
use oexplore_engine::volume::{detect_fs, detect_partitions, FsKind, Scheme};
use oexplore_engine::{hash, open_evidence, open_evidence_with, Evidence};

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

/// Image réelle de `OEXPLORE_FIXTURES`, ou `None` (test ignoré, signalé sur la
/// sortie d'erreur). Avec `OEXPLORE_FIXTURES_REQUISES=1`, une image absente fait
/// échouer le test : un banc d'intégration ne passe pas « vert » sans avoir
/// rien lu.
fn fixture(name: &str) -> Option<PathBuf> {
    let required = std::env::var_os("OEXPLORE_FIXTURES_REQUISES").is_some_and(|v| v == "1");
    let Some(dir) = std::env::var_os("OEXPLORE_FIXTURES") else {
        assert!(!required, "OEXPLORE_FIXTURES non défini alors que OEXPLORE_FIXTURES_REQUISES=1");
        eprintln!("AVERTISSEMENT : OEXPLORE_FIXTURES non défini, test sur image réelle « {name} » ignoré");
        return None;
    };
    let p = PathBuf::from(dir).join(name);
    if p.is_file() {
        Some(p)
    } else {
        assert!(!required, "{} absent alors que OEXPLORE_FIXTURES_REQUISES=1", p.display());
        eprintln!("AVERTISSEMENT : {} absent, test ignoré", p.display());
        None
    }
}

fn open(p: &Path) -> Evidence {
    open_evidence(p, &|_, _, _| {}).unwrap()
}

/// Ouvre une image construite en mémoire, le temps d'un test.
fn open_bytes(name: &str, d: &[u8]) -> Evidence {
    let tmp = std::env::temp_dir().join(format!("oexplore_{name}_{}.bin", std::process::id()));
    std::fs::write(&tmp, d).unwrap();
    let ev = open(&tmp);
    let _ = std::fs::remove_file(&tmp);
    ev
}

fn read(v: &Volume, path: &str) -> Vec<u8> {
    let id = v.catalog.find_path(path).unwrap_or_else(|| panic!("{path} absent"));
    v.read_head(id, usize::MAX).unwrap()
}

fn sha256(v: &Arc<Volume>, path: &str) -> String {
    let id = v.catalog.find_path(path).unwrap_or_else(|| panic!("{path} absent"));
    hash::hash_source(&NodeSource { volume: v.clone(), id }, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap().sha256
}

/// Contenu commun aux images de dissect.apfs.
fn check_content(v: &Arc<Volume>) {
    // Le logo Apple (U+F8FF, zone privée) ouvre le texte.
    assert_eq!(read(v, "/dir/file"), "\u{f8ff} File System\n".as_bytes());
    assert_eq!(read(v, "/hardlink"), read(v, "/dir/file"));
    let link = v.catalog.find_path("/symlink-file").unwrap();
    assert!(v.node(link).flags & F_SYMLINK != 0);
    assert_eq!(read(v, "/symlink-file"), b"dir/file");
    let inline = b"Compressed data in xattr aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    assert_eq!(read(v, "/dir/compressed-zlib-xattr"), inline);
    assert_eq!(sha256(v, "/dir/compressed-zlib-fork"), "5f46d97f947137dcf974fc19914c547acd18fcdb25124c846c1100f8b3fbca5f");
    let rsrc = v.catalog.find_path("/dir/resourcefork:rsrc").expect("fourche de ressources");
    assert!(v.node(rsrc).flags & F_ADS != 0);
    assert_eq!(read(v, "/dir/resourcefork:rsrc"), b"Resource fork data\n");
}

// ------------------------------------------------------------ synthétiques

#[test]
fn table_apple_et_enveloppe_hfs() {
    // Disque à blocs de 512 octets : « ER », puis deux entrées « PM ».
    let mut d = vec![0u8; 2 << 20];
    d[0..2].copy_from_slice(b"ER");
    d[2..4].copy_from_slice(&512u16.to_be_bytes());
    let entry = |d: &mut Vec<u8>, i: usize, start: u32, count: u32, name: &[u8], kind: &[u8]| {
        let e = &mut d[i * 512..(i + 1) * 512];
        e[0..2].copy_from_slice(b"PM");
        e[4..8].copy_from_slice(&2u32.to_be_bytes());
        e[8..12].copy_from_slice(&start.to_be_bytes());
        e[12..16].copy_from_slice(&count.to_be_bytes());
        e[16..16 + name.len()].copy_from_slice(name);
        e[48..48 + kind.len()].copy_from_slice(kind);
    };
    entry(&mut d, 1, 1, 63, b"Apple", b"Apple_partition_map");
    entry(&mut d, 2, 64, 2048, b"Macintosh HD", b"Apple_HFS");
    // Volume HFS standard qui enveloppe un HFS+ : « BD », puis « H+ » à l'emplacement annoncé.
    let part = 64 * 512;
    let mdb = part + 1024;
    d[mdb..mdb + 2].copy_from_slice(b"BD");
    d[mdb + 20..mdb + 24].copy_from_slice(&4096u32.to_be_bytes());
    d[mdb + 28..mdb + 30].copy_from_slice(&8u16.to_be_bytes());
    d[mdb + 124..mdb + 126].copy_from_slice(b"H+");
    d[mdb + 126..mdb + 128].copy_from_slice(&2u16.to_be_bytes());
    d[mdb + 128..mdb + 130].copy_from_slice(&100u16.to_be_bytes());
    let inner = part + 8 * 512 + 2 * 4096 + 1024;
    d[inner..inner + 2].copy_from_slice(b"H+");
    let (scheme, parts) = detect_partitions(&Mem(d.clone()));
    assert_eq!(scheme, Scheme::Apm);
    let hd = parts.iter().find(|p| p.name == "Macintosh HD").expect("partition HFS");
    assert_eq!((hd.offset, hd.len), (part as u64, 2048 * 512));
    assert!(hd.type_desc.contains("Apple_HFS"));
    assert!(!parts.iter().any(|p| p.type_desc.contains("partition_map")));
    assert_eq!(detect_fs(&Mem(d[part..].to_vec())), FsKind::HfsPlus);
    assert_eq!(oexplore_engine::fs::hfs::locate(&Mem(d[part..].to_vec())).map(|l| l.0), Some(8 * 512 + 2 * 4096));
}

// ------------------------------------------------- HFS+ journalisé (synthétique)
//
// Un petit volume HFS+ de 64 blocs de 4 Kio, construit octet par octet :
//
//   bloc 0       en-tête du volume (à l'octet 1024)
//   bloc 1       carte d'allocation
//   bloc 2       arbre des extents débordants (en-tête seul)
//   blocs 3 à 6  catalogue : en-tête, une feuille, deux nœuds libres
//   bloc 7       bloc d'information du journal
//   blocs 8 à 23 journal (64 Kio, en-têtes de 512 octets)
//   blocs 30-33  contenu des fichiers
//
// La feuille du catalogue existe en trois versions :
//   - sur le disque : a.txt et ancien.txt ;
//   - dans une transaction ancienne, déjà recopiée : a.txt, ancien.txt et efface.txt ;
//   - dans la transaction en attente (le volume n'a pas été démonté) : a.txt et
//     nouveau.txt, qui remplace ancien.txt. Cette transaction fait le tour du
//     tampon circulaire, et réécrit aussi la carte d'allocation.

const BS: usize = 4096;
const JOURNAL: usize = 8 * BS;
const JSIZE: usize = 16 * BS;
/// Position, dans le journal, de la transaction ancienne ; la feuille du catalogue suit son en-tête.
const OLD_TXN: usize = 4 * BS;
/// Dates HFS (secondes depuis 1904).
const T0: u32 = 3_700_000_000;

fn put(d: &mut [u8], o: usize, b: &[u8]) {
    d[o..o + b.len()].copy_from_slice(b);
}

fn cat_key(parent: u32, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut k = Vec::new();
    k.extend_from_slice(&((6 + 2 * units.len()) as u16).to_be_bytes());
    k.extend_from_slice(&parent.to_be_bytes());
    k.extend_from_slice(&(units.len() as u16).to_be_bytes());
    for u in units {
        k.extend_from_slice(&u.to_be_bytes());
    }
    k
}

fn folder_rec(parent: u32, name: &str, id: u32) -> Vec<u8> {
    let mut d = vec![0u8; 88];
    put(&mut d, 0, &1u16.to_be_bytes());
    put(&mut d, 8, &id.to_be_bytes());
    for o in [12, 16, 20, 24] {
        put(&mut d, o, &T0.to_be_bytes());
    }
    [cat_key(parent, name), d].concat()
}

fn file_rec(name: &str, id: u32, block: u32, content: &str, t: u32) -> Vec<u8> {
    let mut d = vec![0u8; 248];
    put(&mut d, 0, &2u16.to_be_bytes());
    put(&mut d, 8, &id.to_be_bytes());
    for o in [12, 16, 20, 24] {
        put(&mut d, o, &t.to_be_bytes());
    }
    // Fourche de données : taille, puis un extent d'un bloc.
    put(&mut d, 88, &(content.len() as u64).to_be_bytes());
    put(&mut d, 100, &1u32.to_be_bytes());
    put(&mut d, 104, &block.to_be_bytes());
    put(&mut d, 108, &1u32.to_be_bytes());
    [cat_key(2, name), d].concat()
}

/// Nœud feuille d'un arbre B : descripteur, enregistrements, table des positions en fin de nœud.
fn leaf(records: &[Vec<u8>]) -> Vec<u8> {
    let mut n = vec![0u8; BS];
    n[8] = 0xFF;
    n[9] = 1;
    put(&mut n, 10, &(records.len() as u16).to_be_bytes());
    let mut off = 14;
    for (i, r) in records.iter().enumerate() {
        put(&mut n, off, r);
        put(&mut n, BS - 2 * (i + 1), &(off as u16).to_be_bytes());
        off += r.len();
    }
    put(&mut n, BS - 2 * (records.len() + 1), &(off as u16).to_be_bytes());
    n
}

/// Nœud d'en-tête : enregistrement d'en-tête, données utilisateur, carte des nœuds occupés.
fn header_node(total: u32, used: &[u32], root: u32) -> Vec<u8> {
    let mut n = vec![0u8; BS];
    n[8] = 1;
    put(&mut n, 10, &3u16.to_be_bytes());
    put(&mut n, 14, &u16::from(root != 0).to_be_bytes());
    put(&mut n, 16, &root.to_be_bytes());
    put(&mut n, 32, &(BS as u16).to_be_bytes());
    put(&mut n, 36, &total.to_be_bytes());
    n[51] = 0xCF;
    for (i, o) in [14u16, 120, 248, (BS - 8) as u16].into_iter().enumerate() {
        put(&mut n, BS - 2 * (i + 1), &o.to_be_bytes());
    }
    for &u in used {
        n[248 + u as usize / 8] |= 0x80 >> (u % 8);
    }
    n
}

/// Carte d'allocation, bit de poids fort d'abord.
fn bitmap(used: impl IntoIterator<Item = usize>) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    for i in used {
        b[i / 8] |= 0x80 >> (i % 8);
    }
    b
}

fn jnl_checksum(b: &[u8]) -> u32 {
    let mut c: u32 = 0;
    for &x in b {
        c = (c << 8) ^ c.wrapping_add(x as u32);
    }
    !c
}

/// Écrit dans le tampon circulaire du journal, en revenant au début (après l'en-tête de 512 octets) à sa fin.
fn jwrite(d: &mut [u8], mut pos: usize, data: &[u8]) {
    for &b in data {
        d[JOURNAL + pos] = b;
        pos += 1;
        if pos == JSIZE {
            pos = 512;
        }
    }
}

/// Liste de blocs du journal, comme l'écrit macOS : en-tête de 4 Kio (numéro de
/// transaction dans l'entrée 0, somme de contrôle de chaque bloc), puis les blocs.
/// `little` : Mac Intel.
fn block_list(blocks: &[(u64, &[u8])], little: bool, sequence: u32) -> Vec<u8> {
    let w16 = |v: u16| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let w32 = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let w64 = |v: u64| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let mut h = vec![0u8; BS];
    let used = BS + blocks.iter().map(|b| b.1.len()).sum::<usize>();
    put(&mut h, 0, &w16(255));
    put(&mut h, 2, &w16(blocks.len() as u16 + 1));
    put(&mut h, 4, &w32(used as u32));
    // Sommes de contrôle par bloc, et première liste de la transaction.
    put(&mut h, 12, &w32(0x3));
    put(&mut h, 28, &w32(sequence));
    for (i, (bnum, data)) in blocks.iter().enumerate() {
        put(&mut h, 16 + 16 * (i + 1), &w64(*bnum));
        put(&mut h, 24 + 16 * (i + 1), &w32(data.len() as u32));
        put(&mut h, 28 + 16 * (i + 1), &w32(jnl_checksum(data)));
    }
    let sum = jnl_checksum(&h[..32]);
    put(&mut h, 8, &w32(sum));
    let mut out = h;
    for (_, data) in blocks {
        out.extend_from_slice(data);
    }
    out
}

/// Numéro de bloc du journal (secteurs de 512 octets) d'un bloc du volume.
fn sector(block: usize) -> u64 {
    (block * BS / 512) as u64
}

fn journaled_hfs(little: bool) -> Vec<u8> {
    let mut d = vec![0u8; 64 * BS];
    // ---- en-tête du volume : journalisé, pas démonté proprement
    let vh = 1024;
    put(&mut d, vh, b"H+");
    put(&mut d, vh + 2, &4u16.to_be_bytes());
    put(&mut d, vh + 4, &0x2000u32.to_be_bytes());
    put(&mut d, vh + 8, b"HFSJ");
    put(&mut d, vh + 12, &7u32.to_be_bytes());
    put(&mut d, vh + 40, &(BS as u32).to_be_bytes());
    put(&mut d, vh + 44, &64u32.to_be_bytes());
    put(&mut d, vh + 64, &20u32.to_be_bytes());
    for (o, start, count) in [(112, 1u32, 1u32), (192, 2, 1), (272, 3, 4)] {
        put(&mut d, vh + o, &(count as u64 * BS as u64).to_be_bytes());
        put(&mut d, vh + o + 12, &count.to_be_bytes());
        put(&mut d, vh + o + 16, &start.to_be_bytes());
        put(&mut d, vh + o + 20, &count.to_be_bytes());
    }
    // ---- contenu des fichiers
    let files = [
        ("a.txt", 16u32, 30u32, "Bonjour HFS+\n"),
        ("efface.txt", 17, 31, "Contenu effacé\n"),
        ("nouveau.txt", 18, 32, "Écrit juste avant la coupure\n"),
        ("ancien.txt", 19, 33, "Ancienne version\n"),
    ];
    for (_, _, block, text) in files {
        put(&mut d, block as usize * BS, text.as_bytes());
    }
    let rec = |i: usize, t: u32| file_rec(files[i].0, files[i].1, files[i].2, files[i].3, t);
    let root = folder_rec(1, "Test HFS", 2);
    // ---- arbres B et carte d'allocation, tels que sur le disque
    put(&mut d, BS, &bitmap((0..24).chain([30, 33])));
    put(&mut d, 2 * BS, &header_node(1, &[0], 0));
    put(&mut d, 3 * BS, &header_node(4, &[0, 1], 1));
    put(&mut d, 4 * BS, &leaf(&[root.clone(), rec(0, T0), rec(3, T0)]));
    // ---- journal
    put(&mut d, 7 * BS, &1u32.to_be_bytes());
    put(&mut d, 7 * BS + 36, &(JOURNAL as u64).to_be_bytes());
    put(&mut d, 7 * BS + 44, &(JSIZE as u64).to_be_bytes());
    let (start, end) = (JSIZE - BS - 512, 2 * BS);
    let w32 = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let w64 = |v: u64| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let mut h = vec![0u8; 512];
    put(&mut h, 0, &w32(0x4a4e_4c78));
    put(&mut h, 4, &w32(0x1234_5678));
    put(&mut h, 8, &w64(start as u64));
    put(&mut h, 16, &w64(end as u64));
    put(&mut h, 24, &w64(JSIZE as u64));
    put(&mut h, 32, &w32(BS as u32));
    put(&mut h, 40, &w32(512));
    let sum = jnl_checksum(&h[..44]);
    put(&mut h, 36, &w32(sum));
    put(&mut d, JOURNAL, &h);
    // Transaction ancienne, au milieu du tampon libre : la feuille avec efface.txt.
    let old_leaf = leaf(&[root.clone(), rec(0, T0), rec(3, T0), rec(1, T0 + 10)]);
    jwrite(&mut d, OLD_TXN, &block_list(&[(sector(4), &old_leaf)], little, 41));
    // Transaction en attente, qui fait le tour du tampon : carte d'allocation, puis feuille.
    let new_map = bitmap((0..24).chain([30, 32]));
    let new_leaf = leaf(&[root, rec(0, T0), rec(2, T0 + 20)]);
    jwrite(&mut d, start, &block_list(&[(sector(1), &new_map), (sector(4), &new_leaf)], little, 42));
    d
}

fn check_journaled(ev: &Evidence) {
    let v = ev.volumes.iter().find(|v| v.fs == FsKind::HfsPlus).expect("volume HFS+");
    assert_eq!(v.label, "Test HFS");
    // Paramètres de l'en-tête du volume, pour le panneau Propriétés.
    let get = |k: &str| v.params.iter().find(|p| p.0 == k).map(|p| p.1.as_str());
    assert_eq!((get("Signature"), get("Taille de bloc")), (Some("HFS+, version 4"), Some("4\u{a0}096 octets (4,0 Kio)")));
    assert_eq!((get("Journal"), get("Dernier montage par")), (Some("oui"), Some("macOS, volume journalisé")));
    assert_eq!(read(v, "/a.txt"), b"Bonjour HFS+\n");
    // Rejeu : nouveau.txt n'existe que dans la transaction en attente.
    let new = v.catalog.find_path("/nouveau.txt").expect("nouveau.txt, rejoué depuis le journal");
    assert_eq!(v.node(new).status, Status::Allocated);
    assert_eq!(read(v, "/nouveau.txt"), "Écrit juste avant la coupure\n".as_bytes());
    // ancien.txt : supprimé par la transaction rejouée, retrouvé dans la version du disque.
    let old = v.catalog.find_path("/ancien.txt").expect("ancien.txt");
    assert_eq!(v.node(old).status, Status::Deleted);
    assert_eq!(v.node(old).flags & F_JOURNAL, 0);
    assert_eq!(read(v, "/ancien.txt"), b"Ancienne version\n");
    // efface.txt : connu seulement par la transaction ancienne.
    let gone = v.catalog.find_path("/efface.txt").expect("efface.txt, retrouvé dans le journal");
    assert_eq!(v.node(gone).status, Status::Deleted);
    assert!(v.node(gone).flags & F_JOURNAL != 0);
    assert_eq!(read(v, "/efface.txt"), "Contenu effacé\n".as_bytes());
    // La carte d'allocation est celle d'après le rejeu : le bloc 32 est occupé, le 33 libre.
    let free = |block: u64| v.free_runs.iter().any(|r| (r.offset..r.offset + r.len).contains(&(block * BS as u64)));
    assert!(!free(32) && free(33) && free(31));
    assert!(v.notes.iter().any(|n| n.contains("rejoués en mémoire")), "{:?}", v.notes);
    assert!(v.notes.iter().any(|n| n.contains("copie(s) ancienne(s)")), "{:?}", v.notes);
}

#[test]
fn hfs_journal_petit_boutiste() {
    let d = journaled_hfs(true);
    assert_eq!(detect_fs(&Mem(d.clone())), FsKind::HfsPlus);
    let ev = open_bytes("hfs_journal_le", &d);
    check_journaled(&ev);
    assert!(ev.volumes[0].notes.iter().any(|n| n.contains("petit-boutiste")));
}

#[test]
fn hfs_journal_gros_boutiste() {
    let ev = open_bytes("hfs_journal_be", &journaled_hfs(false));
    check_journaled(&ev);
    assert!(ev.volumes[0].notes.iter().any(|n| n.contains("gros-boutiste")));
}

#[test]
fn hfs_journal_endommage_non_rejoue() {
    // Somme de contrôle de l'en-tête du journal faussée : rien n'est rejoué ni relu.
    let mut d = journaled_hfs(true);
    d[JOURNAL + 36] ^= 0xFF;
    let ev = open_bytes("hfs_journal_ko", &d);
    let v = &ev.volumes[0];
    assert!(v.catalog.find_path("/nouveau.txt").is_none());
    assert_eq!(v.node(v.catalog.find_path("/ancien.txt").unwrap()).status, Status::Allocated);
    assert!(v.catalog.find_path("/efface.txt").is_none());
    assert!(v.notes.iter().any(|n| n.contains("Journal HFS+ inexploitable")), "{:?}", v.notes);
}

#[test]
fn hfs_journal_blocs_abimes() {
    // Feuille de la transaction ancienne en partie recouverte : sa somme ne correspond plus, elle est ignorée.
    let mut d = journaled_hfs(true);
    d[JOURNAL + OLD_TXN + BS + 300] ^= 0x55;
    let ev = open_bytes("hfs_journal_recouvert", &d);
    let v = &ev.volumes[0];
    assert!(v.catalog.find_path("/efface.txt").is_none());
    assert!(v.catalog.find_path("/nouveau.txt").is_some(), "la transaction en attente reste rejouée");
    // Bloc de la transaction en attente abîmé : elle n'est pas rejouée, le disque est lu tel quel.
    let mut d = journaled_hfs(true);
    d[JOURNAL + 5000] ^= 0x55;
    let ev = open_bytes("hfs_journal_txn_abimee", &d);
    let v = &ev.volumes[0];
    assert!(v.catalog.find_path("/nouveau.txt").is_none());
    assert_eq!(v.node(v.catalog.find_path("/ancien.txt").unwrap()).status, Status::Allocated);
    assert!(v.notes.iter().any(|n| n.contains("Liste de blocs endommagée")), "{:?}", v.notes);
}

#[test]
fn hfs_journal_vide_apres_demontage() {
    // Volume démonté proprement : début = fin, plus rien à rejouer, mais les anciennes transactions restent lisibles.
    let mut d = journaled_hfs(true);
    put(&mut d, 1024 + 4, &0x2100u32.to_be_bytes());
    let mut h = d[JOURNAL..JOURNAL + 512].to_vec();
    let end = h[16..24].to_vec();
    put(&mut h, 8, &end);
    h[36..40].fill(0);
    let sum = jnl_checksum(&h[..44]);
    put(&mut h, 36, &sum.to_le_bytes());
    put(&mut d, JOURNAL, &h);
    let ev = open_bytes("hfs_journal_propre", &d);
    let v = &ev.volumes[0];
    assert_eq!(v.node(v.catalog.find_path("/ancien.txt").unwrap()).status, Status::Allocated);
    // La transaction en attente d'avant est devenue ancienne : nouveau.txt est un fichier effacé.
    for name in ["/efface.txt", "/nouveau.txt"] {
        let id = v.catalog.find_path(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(v.node(id).status, Status::Deleted);
        assert!(v.node(id).flags & F_JOURNAL != 0);
    }
    assert!(v.notes.iter().any(|n| n.contains("démonté proprement")), "{:?}", v.notes);
}

/// Point 12 de la revue du 27 décembre : les attributs étendus d'un fichier ou
/// d'un dossier HFS+ sont listés à côté de lui (provenance d'un téléchargement,
/// quarantaine…), qu'ils soient dans l'arbre, dans un flux à part, ou fragmentés.
#[test]
fn hfs_attributs_etendus() {
    let mut d = journaled_hfs(true);
    let key = |cnid: u32, start: u32, name: &str| {
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        let mut k = ((12 + units.len()) as u16).to_be_bytes().to_vec();
        k.extend_from_slice(&[0, 0]);
        k.extend_from_slice(&cnid.to_be_bytes());
        k.extend_from_slice(&start.to_be_bytes());
        k.extend_from_slice(&((units.len() / 2) as u16).to_be_bytes());
        k.extend(units);
        k
    };
    let inline = |cnid: u32, name: &str, value: &[u8]| {
        let mut r = key(cnid, 0, name);
        for w in [0x10u32, 0, 0, value.len() as u32] {
            r.extend_from_slice(&w.to_be_bytes());
        }
        r.extend_from_slice(value);
        r.resize(r.len().next_multiple_of(2), 0);
        r
    };
    // Un grand attribut en neuf morceaux d'un bloc : huit dans son enregistrement, le dernier dans une suite.
    let blocks: Vec<u32> = (44..61).step_by(2).collect();
    assert_eq!(blocks.len(), 9);
    let size = 8 * BS + 100;
    let mut fork = key(16, 0, "org.exemple.grand");
    fork.extend_from_slice(&0x20u32.to_be_bytes());
    fork.extend_from_slice(&0u32.to_be_bytes());
    fork.extend_from_slice(&(size as u64).to_be_bytes());
    fork.extend_from_slice(&0u32.to_be_bytes());
    fork.extend_from_slice(&9u32.to_be_bytes());
    let mut rest = key(16, 8, "org.exemple.grand");
    rest.extend_from_slice(&0x30u32.to_be_bytes());
    rest.extend_from_slice(&0u32.to_be_bytes());
    for (i, b) in blocks.iter().enumerate() {
        let to = if i < 8 { &mut fork } else { &mut rest };
        to.extend_from_slice(&b.to_be_bytes());
        to.extend_from_slice(&1u32.to_be_bytes());
        d[*b as usize * BS..(*b as usize + 1) * BS].fill(b'A' + i as u8);
    }
    rest.resize(rest.len() + 7 * 8, 0);
    let quarantine = "0083;65f1c2a0;Safari;4C1E1A90-0000-4C5D-9C5B-1B2C3D4E5F60";
    put(&mut d, 41 * BS, &header_node(2, &[0, 1], 1));
    put(&mut d, 42 * BS, &leaf(&[inline(16, "com.apple.metadata:kMDItemWhereFroms", b"bplist00https://exemple.fr/a.txt"), inline(16, "com.apple.quarantine", quarantine.as_bytes()), fork, rest, inline(40, "com.apple.FinderInfo", &[7; 32])]));
    // Fourche du fichier des attributs, dans l'en-tête du volume.
    let vh = 1024 + 352;
    put(&mut d, vh, &(2 * BS as u64).to_be_bytes());
    put(&mut d, vh + 12, &2u32.to_be_bytes());
    put(&mut d, vh + 16, &41u32.to_be_bytes());
    put(&mut d, vh + 20, &2u32.to_be_bytes());
    let ev = open_bytes("hfs_attributs", &d);
    let v = &ev.volumes[0];
    assert_eq!(read(v, "/a.txt"), b"Bonjour HFS+\n");
    let cat = |name: &str| v.catalog.nodes.iter().position(|n| n.name == name).map(|i| i as u32).unwrap_or_else(|| panic!("{name} absent"));
    let (froms, quar, big) = (cat("a.txt:com.apple.metadata:kMDItemWhereFroms"), cat("a.txt:com.apple.quarantine"), cat("a.txt:org.exemple.grand"));
    assert!([froms, quar, big].iter().all(|&i| v.node(i).flags & F_ADS != 0 && v.node(i).parent == ROOT && v.node(i).status == Status::Allocated));
    assert_eq!(v.read_head(quar, 1000).unwrap(), quarantine.as_bytes());
    assert_eq!(v.read_head(froms, 1000).unwrap(), b"bplist00https://exemple.fr/a.txt");
    let grand = v.read_head(big, usize::MAX).unwrap();
    assert_eq!(grand.len(), size);
    assert!(grand.chunks(BS).enumerate().all(|(i, c)| c.iter().all(|&b| b == b'A' + i as u8)));
    assert!(v.notes.iter().any(|n| n.starts_with("3 attribut(s) étendu(s)")), "{:?}", v.notes);
}

// ------------------------------------------------------------------- APFS

/// Même point pour APFS, sur le conteneur de `formats_mac.py` : des attributs
/// ajoutés à la feuille de l'arbre du volume, dans l'arbre et dans un flux.
#[test]
fn apfs_attributs_etendus() {
    use std::io::Read;
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mac_dechiffre.img.gz");
    let mut d = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut d).unwrap();
    let le16 = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let le32 = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let le64 = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    // La racine-feuille de l'arbre du système de fichiers (sous-type 0x0E), celle qui porte le fichier témoin.
    let has = |b: &[u8], w: &[u8]| b.windows(w.len()).any(|x| x == w);
    let at = (0..d.len()).step_by(BS).find(|&b| le32(&d, b + 28) == 0x0E && has(&d[b..b + BS], b"temoin.txt")).unwrap();
    let node = d[at..at + BS].to_vec();
    let (n, toc_len) = (le32(&node, 36) as usize, le16(&node, 42));
    let (keys, end) = (56 + toc_len, BS - 40);
    let mut records: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
        .map(|i| {
            let (ko, kl, vo, vl) = (le16(&node, 56 + i * 8), le16(&node, 58 + i * 8), le16(&node, 60 + i * 8), le16(&node, 62 + i * 8));
            (node[keys + ko..keys + ko + kl].to_vec(), node[end - vo..end - vo + vl].to_vec())
        })
        .collect();
    let (_, drec) = records.iter().find(|(k, _)| le64(k, 0) >> 60 == 9 && has(k, b"temoin.txt")).unwrap();
    let fid = le64(drec, 0);
    let (_, extent) = records.iter().find(|(k, _)| le64(k, 0) == 8 << 60 | fid).unwrap().clone();
    let xkey = |name: &str| [&(4u64 << 60 | fid).to_le_bytes()[..], &(name.len() as u16 + 1).to_le_bytes(), name.as_bytes(), &[0]].concat();
    let inline = |v: &[u8]| [&2u16.to_le_bytes()[..], &(v.len() as u16).to_le_bytes(), v].concat();
    // Flux d'un attribut : l'objet 900, qui désigne ici le début du contenu du témoin.
    let stream = [&1u16.to_le_bytes()[..], &48u16.to_le_bytes(), &900u64.to_le_bytes(), &5000u64.to_le_bytes(), &8192u64.to_le_bytes(), &[0; 24]].concat();
    records.push((xkey("com.apple.quarantine"), inline(b"0083;65f1c2a0;Safari;")));
    records.push((xkey("com.apple.ResourceFork"), inline(b"fourche")));
    records.push((xkey("org.exemple.grand"), stream));
    records.push(([&(8u64 << 60 | 900).to_le_bytes()[..], &0u64.to_le_bytes()].concat(), extent));
    assert!(records.len() * 8 <= toc_len);
    let b = &mut d[at..at + BS];
    let (mut kp, mut vp) = (0usize, 0usize);
    for (i, (k, v)) in records.iter().enumerate() {
        put(b, keys + kp, k);
        vp += v.len();
        put(b, end - vp, v);
        for (j, x) in [kp, k.len(), vp, v.len()].into_iter().enumerate() {
            put(b, 56 + i * 8 + j * 2, &(x as u16).to_le_bytes());
        }
        kp += k.len();
    }
    assert!(keys + kp <= end - vp);
    put(b, 36, &(records.len() as u32).to_le_bytes());
    fletcher(b);
    let ev = open_bytes("apfs_attributs", &d);
    let v = ev.volumes.iter().find(|v| v.catalog.find_path("/temoin.txt").is_some()).expect("fichier témoin");
    let temoin = read(v, "/temoin.txt");
    let named = |name: &str| v.catalog.nodes.iter().position(|n| n.name == name).map(|i| i as u32).unwrap_or_else(|| panic!("{name} absent"));
    let (quar, rsrc, big) = (named("temoin.txt:com.apple.quarantine"), named("temoin.txt:rsrc"), named("temoin.txt:org.exemple.grand"));
    assert!([quar, rsrc, big].iter().all(|&i| v.node(i).flags & F_ADS != 0 && v.node(i).parent == ROOT));
    assert_eq!(v.read_head(quar, 1000).unwrap(), b"0083;65f1c2a0;Safari;");
    assert_eq!(v.read_head(rsrc, 1000).unwrap(), b"fourche");
    assert_eq!(v.read_head(big, usize::MAX).unwrap(), temoin[..5000]);
    assert!(v.notes.iter().any(|n| n.starts_with("2 attribut(s) étendu(s)")), "{:?}", v.notes);
}

#[test]
fn apfs_volume_et_contenu() {
    let Some(p) = fixture("case_insensitive.bin") else { return };
    let ev = open(&p);
    // Un volume, puis l'entrée du conteneur qui porte l'espace libre.
    assert_eq!(ev.volumes.len(), 2);
    let v = &ev.volumes[0];
    assert_eq!(v.label, "Case Insensitive");
    assert_eq!(v.container.as_ref().and_then(|c| c.member), Some(0));
    check_content(v);
    let c = &ev.volumes[1];
    assert!(c.container.as_ref().is_some_and(|c| c.member.is_none() && c.count == 1));
    assert!(!c.free_runs.is_empty() && v.free_runs.is_empty());
    assert!(c.title().contains("conteneur APFS"));
}

/// Fletcher-64 d'un objet APFS, écrite dans ses 8 premiers octets.
fn fletcher(block: &mut [u8]) {
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in block[8..].chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % 0xFFFF_FFFF;
        s2 = (s2 + s1) % 0xFFFF_FFFF;
    }
    let c1 = 0xFFFF_FFFF - (s1 + s2) % 0xFFFF_FFFF;
    let c2 = 0xFFFF_FFFF - (s1 + c1) % 0xFFFF_FFFF;
    block[..8].copy_from_slice(&(c2 << 32 | c1).to_le_bytes());
}

#[test]
fn apfs_plusieurs_volumes() {
    let Some(p) = fixture("case_insensitive.bin") else { return };
    // Conteneur à deux volumes : le même superbloc de volume déclaré deux fois,
    // dans chaque superbloc de conteneur (on ne sait pas lequel est le plus récent).
    let mut d = std::fs::read(&p).unwrap();
    for b in (0..d.len()).step_by(4096) {
        if &d[b + 32..b + 36] == b"NXSB" && u32::from_le_bytes(d[b + 24..b + 28].try_into().unwrap()) & 0xFFFF == 1 {
            let first: [u8; 8] = d[b + 0xB8..b + 0xC0].try_into().unwrap();
            d[b + 0xC0..b + 0xC8].copy_from_slice(&first);
            fletcher(&mut d[b..b + 4096]);
        }
    }
    let ev = open_bytes("apfs_deux", &d);
    assert_eq!(ev.volumes.len(), 3, "deux volumes et le conteneur");
    for (i, v) in ev.volumes[..2].iter().enumerate() {
        assert_eq!(v.container.as_ref().map(|c| (c.member, c.count)), Some((Some(i), 2)));
        check_content(v);
    }
    assert!(ev.volumes[1].title().contains("volume 2/2"));
}

#[test]
fn filevault() {
    let Some(p) = fixture("encrypted.bin") else { return };
    let ev = open(&p);
    let v = &ev.volumes[0];
    assert!(v.is_locked());
    assert_eq!(v.catalog.nodes.len(), 1, "rien de lisible sans le mot de passe");
    let enc = v.encryption.as_ref().unwrap();
    assert!(enc.certain && enc.unlocked.is_none());
    assert!(enc.details.iter().any(|(k, val)| k == "Indice du mot de passe" && val.contains("password")));
    assert!(v.unlock.as_ref().unwrap().prompt().contains("password"));
    assert!(ev.unlock(0, "mauvais", &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).is_err());
    let open = ev.unlock(0, "password", &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap();
    let v = &open.volumes[0];
    assert!(!v.is_locked());
    assert!(v.encryption.as_ref().is_some_and(|e| e.unlocked.is_some()));
    assert!(v.title().contains("déverrouillé"));
    check_content(v);
    // La preuve d'origine n'a pas changé ; l'autre entrée est partagée telle quelle.
    assert!(ev.volumes[0].is_locked());
    assert!(Arc::ptr_eq(&ev.volumes[1], &open.volumes[1]));
    // Mot de passe fourni à l'ouverture.
    let direct = open_evidence_with(&p, &["mauvais".into(), "password".into()], &|_, _, _| {}).unwrap();
    check_content(&direct.volumes[0]);
}

#[test]
fn filevault_corestorage_converti() {
    let Some(p) = fixture("jhfs_encrypted.bin") else { return };
    let ev = open_evidence_with(&p, &["password".into()], &|_, _, _| {}).unwrap();
    check_content(&ev.volumes[0]);
}

#[test]
fn apfs_point_de_controle_corrompu() {
    let Some(p) = fixture("corrupt.bin") else { return };
    let ev = open(&p);
    assert!(ev.volumes[1].notes.iter().any(|n| n.contains("point de contrôle 304 écarté")));
    assert!(ev.volumes[0].catalog.nodes.len() > 1);
}

#[test]
fn apfs_instantanes() {
    let Some(p) = fixture("snapshot.bin") else { return };
    let ev = open(&p);
    let v = &ev.volumes[0];
    assert!(v.notes.iter().any(|n| n.contains("512 instantané(s)") && n.contains("Snapshot 0") && n.contains("Tous parcouru(s)")), "{:?}", v.notes);
    // Le fichier n'existe plus dans le volume : seuls les instantanés le gardent, chacun dans sa version.
    assert!(v.catalog.find_path("/file").is_none());
    let dir = v.catalog.children(ROOT).iter().copied().find(|&c| v.node(c).name == "$Instantanés").expect("dossier des instantanés");
    assert_eq!(v.node(dir).status, Status::Virtual);
    assert_eq!(v.catalog.children(dir).len(), 512);
    for i in [0, 1, 255, 511] {
        let snap = v.catalog.find_from(dir, &format!("Snapshot {i}")).unwrap_or_else(|| panic!("Snapshot {i}"));
        assert!(v.node(snap).is_dir && v.node(snap).created.is_some());
        let f = v.catalog.find_from(snap, "file").unwrap_or_else(|| panic!("file dans Snapshot {i}"));
        assert_eq!(v.read_head(f, usize::MAX).unwrap(), format!("Snapshot {i}\n").as_bytes());
        assert_eq!(v.node(f).status, Status::Deleted, "effacé du volume depuis l'instantané");
        assert!(v.node(f).flags & F_SNAPSHOT_ONLY != 0);
    }
    assert!(v.notes.iter().any(|n| n.contains("n'existent plus dans le volume")));
}

// -------------------------------------------------------------------- HFS+

#[test]
fn hfs_plus_sous_table_apple() {
    let Some(p) = fixture("hfsplus.iso") else { return };
    let ev = open(&p);
    assert_eq!(ev.scheme, Scheme::Apm);
    let v = ev.volumes.iter().find(|v| v.fs == FsKind::HfsPlus).expect("volume HFS+");
    assert_eq!(read(v, "/Dossier/a.txt"), b"Bonjour HFS+\n");
    assert!(v.catalog.nodes.iter().all(|n| n.status != Status::Deleted));
}

//! Essais sur de vraies images, fabriquées par les outils de référence
//! (mkntfs et ntfs-3g, mkfs.ext4 et debugfs, mkfs.vfat et mtools, ewfacquire),
//! et dont les valeurs attendues ont été relevées avec The Sleuth Kit (fls,
//! istat, icat) et ntfscat : OExplore doit lire la même chose qu'eux.
//!
//! Les images sont dans `tests/fixtures`, compressées par gzip.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oexplore_engine::catalog::{TimeBasis, Volume, F_ADS, F_FS_COMPRESSED, F_HARDLINK, F_INDEX_SLACK};
use oexplore_engine::catalog::Status;
use oexplore_engine::hash;
use oexplore_engine::source::ImageFormat;
use oexplore_engine::volume::{FsKind, Scheme};
use oexplore_engine::{open_evidence, Evidence};

/// Décompresse une image d'essai dans un dossier temporaire propre à l'essai.
fn fixture(name: &str, test: &str) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let dir = std::env::temp_dir().join(format!("oexplore-ref-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn open(path: &Path) -> Evidence {
    open_evidence(path, &|_, _, _| {}).unwrap()
}

fn sha256(vol: &Volume, id: u32) -> String {
    let h = hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete(), "empreinte incomplète");
    h.sha256
}

fn find(vol: &Volume, path: &str) -> u32 {
    vol.catalog.find_path(path).unwrap_or_else(|| panic!("{path} introuvable"))
}

#[test]
fn ntfs_comme_tsk_et_ntfscat() {
    let p = fixture("ntfs.img", "ntfs");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ntfs);
    assert_eq!(vol.label, "ESSAI");
    // Fragments et enregistrements d'extension cohérents : rien d'écarté, rien de marqué.
    assert!(vol.catalog.nodes.iter().all(|n| n.flags & oexplore_engine::catalog::F_TORN == 0));
    assert!(!vol.notes.iter().any(|n| n.contains("ne se suivent pas") || n.contains("écarté")), "{:?}", vol.notes);
    // Fichier compressé par NTFS : décompressé comme le fait ntfscat.
    let j = find(vol, "/Compresse/journal.txt");
    assert!(vol.node(j).flags & F_FS_COMPRESSED != 0);
    assert_eq!(sha256(vol, j), "06cacb3affa5c49b644f1b40be77ded5221e30d2f323923a8044644ee24f4428");
    // Taille initialisée (10 000) inférieure à la taille (300 000) : la suite se lit en zéros.
    let e = find(vol, "/Docs/etendu.bin");
    assert_eq!(vol.node(e).size, 300_000);
    assert_eq!(sha256(vol, e), "51832e5b80d7168d7c573af55c1357abdb9504d61b0283c722710de4ebc04d68");
    assert!(vol.alloc_len(e) >= 10_000);
    assert_eq!(sha256(vol, find(vol, "/Docs/hasard.bin")), "b9f3de8705c2e84fc6f2490b6f97eb7a906fc5380083da255b89fd9e1e609162");
    // Deux noms pour le même enregistrement (66) : l'un est marqué « autre nom ».
    let (a, l) = (find(vol, "/Docs/a.txt"), find(vol, "/Docs/lien.txt"));
    assert_eq!(vol.node(a).fs_ref, 66);
    assert_eq!(vol.node(l).fs_ref, 66);
    assert!((vol.node(a).flags | vol.node(l).flags) & F_HARDLINK != 0);
    // Flux alternatif.
    let ads = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).flags & F_ADS != 0 && vol.node(i).name.ends_with(":secret")).unwrap();
    assert_eq!(vol.read_head(ads, 64).unwrap(), "flux caché".as_bytes());
    // Dates à 100 ns près, comme istat : création 23:04:59,4816993 (heure de Paris).
    let n = vol.node(a);
    assert_eq!(n.precision, 7);
    assert_eq!(n.nanos[0], 481_699_300);
    assert_eq!(n.basis, TimeBasis::Utc);
    let extra = n.extra.as_ref().unwrap();
    assert!(extra.changed.is_some() && extra.fn_times.is_some());
    // Effacé, enregistrement encore présent dans la MFT (fls : « -/r * 230 »).
    let gone = find(vol, "/Index/ancien_nom_119.doc");
    assert_eq!(vol.node(gone).status, Status::Deleted);
    assert_eq!(vol.node(gone).flags & F_INDEX_SLACK, 0);
    assert_eq!(vol.read_head(gone, 64).unwrap(), b"x");
    // Noms d'anciens fichiers retrouvés dans l'espace libre de l'index $I30.
    let slack = vol.catalog.nodes.iter().filter(|n| n.flags & F_INDEX_SLACK != 0).count();
    assert!(slack >= 5, "{slack} entrée(s) $I30");
    assert!(vol.catalog.nodes.iter().filter(|n| n.flags & F_INDEX_SLACK != 0).all(|n| n.name.starts_with("ancien_nom_")));
    // Propriétaires, relevés avec ntfssecaudit : $Secure (numéro de sécurité 0x101,
    // résolu par $Secure:$SDS) et a.txt (descripteur propre, écrit par ntfs-3g).
    let owner = |id: u32| vol.node(id).extra.as_ref().and_then(|e| e.owner.as_deref().map(str::to_string));
    let secure = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).fs_ref == 9 && vol.node(i).name == "$Secure").unwrap();
    assert_eq!(owner(secure).as_deref(), Some("S-1-5-32-544 (Administrateurs)"));
    assert_eq!(owner(a).as_deref(), Some("S-1-5-32-544 (Administrateurs)"));
    // Slack de la MFT : 236 enregistrements, 164 128 octets (relevé dans les en-têtes FILE).
    let slack = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == oexplore_engine::fs::ntfs::MFT_SLACK_NAME).unwrap();
    assert_eq!(vol.node(slack).size, 164_128);
    assert_eq!(vol.node(slack).status, Status::Virtual);
    assert!(vol.node(slack).is_raw_area());
}

/// L'espace non alloué n'est pas un fichier : quand il commence par une photo
/// effacée, il n'en prend pas le type.
#[test]
fn espace_non_alloue_sans_type() {
    use std::io::{Seek, SeekFrom, Write};
    let p = fixture("fat.img", "non-alloue");
    let premier = {
        let ev = open(&p);
        let r = ev.volumes[0].free_runs.iter().find(|r| r.len > 0).copied().unwrap();
        assert!(!r.sparse);
        ev.volumes[0].offset + r.offset
    };
    let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(premier)).unwrap();
    f.write_all(b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00").unwrap();
    drop(f);
    let ev = open(&p);
    let vol = &ev.volumes[0];
    let libre = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == oexplore_engine::UNALLOCATED_NAME).unwrap();
    assert!(vol.node(libre).is_raw_area() && oexplore_engine::texte::est_non_alloue(vol, libre));
    let debut = vol.read_head(libre, 4096).unwrap();
    assert_eq!(oexplore_engine::sig::identify(&debut, "").type_name(), "JPEG", "l'espace libre commence bien par un JPEG");
    let (ident, erreur) = oexplore_engine::sig::identify_in(vol, libre);
    assert!(erreur.is_none() && ident.ftype.is_none() && !ident.by_content && !ident.mismatch);
    assert_eq!(ident.category, oexplore_engine::sig::Category::Other);
    assert!(oexplore_engine::sig::identify_head_in(vol, libre, &debut).ftype.is_none());
    // Seules les zones brutes sont concernées : les fichiers gardent leur type.
    assert!((1..vol.catalog.nodes.len() as u32).any(|i| oexplore_engine::sig::identify_in(vol, i).0.by_content));
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

/// Clusters de 64 Kio sur des secteurs de 512 octets (« format /A:64K ») :
/// l'octet 0x0D du secteur d'amorçage vaut 0x80, soit 128 secteurs. Image de
/// mkntfs (`fabrication/ntfs64k.sh`), valeurs relevées avec The Sleuth Kit :
/// fsstat « Cluster Size: 65536 », fls 64-128-2 et 65-128-2, istat clusters
/// 288 à 292, icat pour l'empreinte. Avant, l'analyse lisait −128 et refusait
/// le volume, alors que les paramètres affichés disaient 64 Kio.
#[test]
fn ntfs_clusters_de_64_kio_comme_tsk() {
    let p = fixture("ntfs64k.img", "ntfs64k");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ntfs);
    assert!(!vol.notes.iter().any(|n| n.contains("impossible") || n.contains("invalide")), "{:?}", vol.notes);
    assert_eq!(vol.label, "GRAPPES");
    // L'analyse et les paramètres affichés disent le même cluster.
    assert_eq!(vol.cluster_size, 65_536);
    let param = |k: &str| vol.params.iter().find(|p| p.0 == k).map(|p| p.1.clone());
    assert_eq!(param("Secteurs par cluster").as_deref(), Some("128"));
    assert_eq!(param("Taille de cluster").as_deref(), Some("65\u{a0}536 octets (64,0 Kio)"));
    let (b, g) = (find(vol, "/bonjour.txt"), find(vol, "/grand.bin"));
    assert_eq!((vol.node(b).fs_ref, vol.node(g).fs_ref), (64, 65));
    assert_eq!(vol.read_head(b, 64).unwrap(), b"Bonjour depuis un cluster de 64 Kio.\n");
    // 300 000 octets sur cinq clusters, octet i = i % 251 + 1 : comme icat.
    assert_eq!(vol.node(g).size, 300_000);
    assert_eq!(sha256(vol, g), "5c0d7474238dd15c1d3bdf81be08d8c7db317156c27ed0ccda3043186253fc4d");
    match &vol.node(g).data {
        oexplore_engine::catalog::DataLoc::Runs(r) => assert_eq!(r[0].offset, 288 * 65_536, "premier cluster selon istat"),
        other => panic!("extents attendus : {other:?}"),
    }
}

#[test]
fn ext4_dates_fines_et_effacement() {
    let p = fixture("ext4.img", "ext4");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ext4);
    let a = find(vol, "/docs/a.txt");
    let n = vol.node(a);
    // mtime 0x60406abf, nanosecondes 123456789 (champ mtime_extra), crtime 0x5f000000 : relevés par debugfs.
    assert_eq!(n.modified, Some(0x6040_6abf));
    assert_eq!(n.nanos[1], 123_456_789);
    assert_eq!(n.created, Some(0x5f00_0000));
    assert_eq!(n.precision, 9);
    assert!(n.extra.as_ref().unwrap().changed.is_some());
    // Effacé par debugfs : dtime renseignée, montrée comme date d'effacement.
    let gone = find(vol, "/docs/efface.txt");
    assert!(vol.node(gone).is_deleted());
    assert!(vol.node(gone).extra.as_ref().and_then(|e| e.deleted).is_some());
    assert_eq!(sha256(vol, find(vol, "/docs/sous/hasard.bin")), "f8174541c080543f6d745014b64bfe3f7d94332acb0c0cb3a57687600f4bcde2");
    // Sommes de contrôle des inodes (metadata_csum) : toutes justes ici…
    assert!(vol.catalog.nodes.iter().all(|n| n.flags & oexplore_engine::catalog::F_TORN == 0));
    // … et un inode altéré sans recalcul de sa somme est signalé (inode 13 : bloc 101, d'après debugfs « imap »).
    let mut data = std::fs::read(&p).unwrap();
    data[101 * 1024 + 8] ^= 0xFF;
    let bad = p.with_file_name("altere.img");
    std::fs::write(&bad, &data).unwrap();
    let ev = open(&bad);
    let vol = &ev.volumes[0];
    assert!(vol.node(find(vol, "/docs/a.txt")).flags & oexplore_engine::catalog::F_TORN != 0);
}

#[test]
fn fat_heure_locale_et_effacement() {
    let p = fixture("fat.img", "fat");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert!(matches!(vol.fs, FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32));
    let f = find(vol, "/DOSSIER/lisez_moi.txt");
    // FAT : heure locale du poste, sans fuseau. Jamais présentée comme UTC.
    assert_eq!(vol.node(f).basis, TimeBasis::Local);
    assert_eq!(vol.read_head(f, 64).unwrap(), b"texte fat\n");
    assert!(vol.catalog.nodes.iter().any(|n| n.is_deleted() && n.name.ends_with("fface.txt")));
    assert_eq!(sha256(vol, find(vol, "/hasard.bin")), "386296c926ce2f296523cae223985e5aef0e231a7a58db9bd4667fdd91615b22");
}

#[test]
fn tables_mbr_et_gpt() {
    for (name, scheme) in [("mbr_disk.img", Scheme::Mbr), ("gpt_disk.img", Scheme::Gpt)] {
        let p = fixture(name, "tables");
        let ev = open(&p);
        assert_eq!(ev.scheme, scheme, "{name}");
        let kinds: Vec<FsKind> = ev.volumes.iter().map(|v| v.fs).collect();
        assert!(kinds.iter().any(|k| matches!(k, FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32)), "{name} : {kinds:?}");
        assert!(kinds.contains(&FsKind::Ext4), "{name} : {kinds:?}");
        assert_eq!(ev.volumes[0].offset, 2048 * 512);
        assert!(ev.warnings.is_empty(), "{name} : {:?}", ev.warnings);
        if scheme == Scheme::Gpt {
            assert!(ev.volumes.iter().any(|v| v.part_name == "Racine Linux"));
        }
    }
}

#[test]
fn e01_empreinte_stockee_verifiee() {
    let p = fixture("ntfs.E01", "e01");
    let ev = open(&p);
    assert_eq!(ev.format, ImageFormat::Ewf);
    assert!(ev.meta.iter().any(|(k, v)| k == "Numéro de dossier" && v == "DOSSIER-42"));
    let md5 = ev.stored_hashes.iter().find(|h| h.algorithm == "MD5").expect("MD5 stocké");
    // md5sum de l'image brute d'origine.
    assert_eq!(md5.hex, "e330a8734cfaf175abeffd5b975120fc");
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert_eq!(h.md5, md5.hex);
    assert!(h.complete());
    assert_eq!(ev.volumes[0].fs, FsKind::Ntfs);
    assert!(ev.acquisition_errors.is_empty());
}

#[test]
fn image_tronquee_signalee() {
    let p = fixture("ntfs.img", "tronque");
    let data = std::fs::read(&p).unwrap();
    let cut = p.with_file_name("coupee.img");
    std::fs::write(&cut, &data[..12 << 20]).unwrap();
    let ev = open(&cut);
    assert!(ev.warnings.iter().any(|w| w.contains("tronqué")), "{:?}", ev.warnings);
    // Un fichier qui chevauche la coupure : son empreinte se dit incomplète.
    let vol = &ev.volumes[0];
    let incomplete = (1..vol.catalog.nodes.len() as u32).filter(|&i| !vol.node(i).is_dir).any(|i| {
        hash::hash_node(vol, i, &AtomicBool::new(false), &|_, _| {}).ok().flatten().is_some_and(|h| !h.complete())
    });
    assert!(incomplete, "aucun fichier signalé incomplet");
}

#[test]
fn segments_dans_l_ordre_et_trou_signale() {
    let p = fixture("fat.img", "segments");
    let data = std::fs::read(&p).unwrap();
    let base = p.with_file_name("disque");
    for (i, part) in data.chunks(1 << 20).enumerate() {
        std::fs::write(base.with_extension(format!("{:03}", i + 1)), part).unwrap();
    }
    // Ouvert au deuxième segment : la série est relue depuis le premier.
    let ev = open(&base.with_extension("002"));
    assert_eq!(ev.source.len(), data.len() as u64);
    assert!(ev.warnings.iter().any(|w| w.contains("premier segment")), "{:?}", ev.warnings);
    // Un segment manquant au milieu : signalé.
    std::fs::remove_file(base.with_extension("003")).unwrap();
    let ev = open(&base.with_extension("001"));
    assert!(ev.warnings.iter().any(|w| w.contains(".003 manque")), "{:?}", ev.warnings);
}

/// Image NTFS forgée de 64 Kio dont `$MFT` annonce 2^50 octets : avant
/// correction, elle faisait réserver 17 Gio et arrêtait brutalement le processus.
#[test]
fn ntfs_forge_sans_allocation_demesuree() {
    let mut img = vec![0u8; 64 << 10];
    img[3..11].copy_from_slice(b"NTFS    ");
    img[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    img[0x0D] = 8;
    img[0x28..0x30].copy_from_slice(&128u64.to_le_bytes());
    img[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    img[0x40] = 0xF6;
    img[510] = 0x55;
    img[511] = 0xAA;
    let r = 16384;
    img[r..r + 4].copy_from_slice(b"FILE");
    img[r + 4..r + 6].copy_from_slice(&0x30u16.to_le_bytes());
    img[r + 6..r + 8].copy_from_slice(&3u16.to_le_bytes());
    img[r + 0x14..r + 0x16].copy_from_slice(&0x38u16.to_le_bytes());
    img[r + 0x16..r + 0x18].copy_from_slice(&1u16.to_le_bytes());
    let a = r + 0x38;
    img[a..a + 4].copy_from_slice(&0x80u32.to_le_bytes());
    img[a + 4..a + 8].copy_from_slice(&0x50u32.to_le_bytes());
    img[a + 8] = 1;
    img[a + 32..a + 34].copy_from_slice(&0x40u16.to_le_bytes());
    img[a + 48..a + 56].copy_from_slice(&(1u64 << 50).to_le_bytes());
    img[a + 0x40..a + 0x48].copy_from_slice(&[0x16, 0, 0, 0, 0, 0, 1, 4]);
    img[a + 0x50..a + 0x54].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let src: oexplore_engine::source::Source = Arc::new(oexplore_engine::source::MemSource(Arc::from(img)));
    let start = std::time::Instant::now();
    let _ = oexplore_engine::fs::scan(FsKind::Ntfs, &src, &|_, _| {});
    assert!(start.elapsed().as_secs() < 10);
}

/// Superbloc ext4 forgé (« blocs par groupe » = 0xFFFFFFF8) : avant correction,
/// l'ouverture durait environ 1 s par groupe décrit, sans pouvoir être annulée.
#[test]
fn ext_forge_refuse_vite() {
    let mut img = vec![0u8; 64 << 10];
    let sb = 1024;
    let put32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put32(&mut img, sb, 16);
    put32(&mut img, sb + 4, 0xFFFF_FFFF);
    put32(&mut img, sb + 24, 2);
    put32(&mut img, sb + 32, 0xFFFF_FFF8);
    put32(&mut img, sb + 40, 16);
    img[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    put32(&mut img, sb + 76, 1);
    img[sb + 88..sb + 90].copy_from_slice(&256u16.to_le_bytes());
    put32(&mut img, sb + 96, 0xC0);
    img[sb + 254..sb + 256].copy_from_slice(&64u16.to_le_bytes());
    put32(&mut img, sb + 336, 59);
    for g in 0..60 {
        img[4096 + g * 64 + 18..4096 + g * 64 + 20].copy_from_slice(&2u16.to_le_bytes());
    }
    let src: oexplore_engine::source::Source = Arc::new(oexplore_engine::source::MemSource(Arc::from(img)));
    let start = std::time::Instant::now();
    assert!(oexplore_engine::fs::scan(FsKind::Ext4, &src, &|_, _| {}).is_err());
    assert!(start.elapsed().as_secs() < 2);
}

/// Ouverture annulée : l'erreur arrive aussitôt, sans attendre la fin de l'analyse.
#[test]
fn ouverture_annulee() {
    let p = fixture("ntfs.img", "annule");
    let cancel = Arc::new(AtomicBool::new(true));
    let r = oexplore_engine::open_evidence_cancellable(&p, &[], &|_, _, _| {}, cancel);
    assert!(r.is_err_and(|e| e.to_string().contains("annulée")));
}

/// Disques virtuels fabriqués par qemu-img (`fixtures/fabrication/vdi.sh` pour les VDI) à partir du disque MBR d'essai :
/// chacun doit se lire octet pour octet comme l'image brute d'origine.
#[test]
fn disques_virtuels_identiques_a_l_image_brute() {
    use oexplore_engine::source::read_full;
    let raw = std::fs::read(fixture("mbr_disk.img", "virtuels")).unwrap();
    let expected = oexplore_engine::hash::sha256_hex(&raw);
    // Le descripteur VMDK désigne son extent plat par son nom, dans le même dossier.
    fixture("plat-flat.vmdk", "virtuels");
    for (name, format) in [
        ("fixe.vhd", ImageFormat::Vhd),
        ("dyn.vhd", ImageFormat::Vhd),
        ("disque.vhdx", ImageFormat::Vhdx),
        ("clair.vmdk", ImageFormat::Vmdk),
        ("flux.vmdk", ImageFormat::Vmdk),
        ("plat.vmdk", ImageFormat::Vmdk),
        ("comp.qcow2", ImageFormat::Qcow2),
        ("v2.qcow2", ImageFormat::Qcow2),
        ("dyn.vdi", ImageFormat::Vdi),
        ("fixe.vdi", ImageFormat::Vdi),
    ] {
        let ev = open(&fixture(name, "virtuels"));
        assert_eq!(ev.format, format, "{name}");
        assert!(ev.source.len() >= raw.len() as u64, "{name} : {} octets", ev.source.len());
        let mut buf = vec![0u8; raw.len()];
        assert_eq!(read_full(ev.source.as_ref(), 0, &mut buf).unwrap(), raw.len(), "{name}");
        assert_eq!(oexplore_engine::hash::sha256_hex(&buf), expected, "{name}");
        // Au-delà (arrondi de géométrie d'un VHD) : des zéros.
        let mut tail = vec![0u8; (ev.source.len() - raw.len() as u64) as usize];
        read_full(ev.source.as_ref(), raw.len() as u64, &mut tail).unwrap();
        assert!(tail.iter().all(|&b| b == 0), "{name}");
        assert_eq!(ev.scheme, Scheme::Mbr, "{name}");
        assert!(ev.volumes.iter().any(|v| v.fs == FsKind::Ext4), "{name}");
    }
}

/// Fichiers compressés par Windows (WOF / CompactOS) : image fabriquée par
/// `fixtures/fabrication/wof.py` (ntfs-3g, données compressées par wimlib).
/// Les empreintes attendues sont celles des fichiers d'origine.
#[test]
fn ntfs_wof_decompresse_comme_wimlib() {
    use oexplore_engine::catalog::{F_NO_DATA, F_WOF};
    let p = fixture("wof.img", "wof");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ntfs);
    assert!(vol.catalog.nodes.iter().all(|n| n.flags & oexplore_engine::catalog::F_TORN == 0));
    for (name, size, sha) in [
        ("xpress4k.bin", 34001, "4bbb4e208604845b7a5cfc88fc17e88da698d7da817e01bd2070524ce1b39091"),
        ("xpress8k.bin", 49123, "d515e1753023a6cb0f0cba9b137fd93e3203450c3c66a213aa6f55418fd930e3"),
        ("xpress16k.bin", 92555, "da90fb68c1ff8f57adb6bcca6c13c8e13ec59c050da5d719af9e59bcc4d561dc"),
        ("lzx.bin", 243777, "d1d01d94d8945d32b8bc990ff30e62757890b34db11f742faea63514f42ce2ac"),
        ("petit.bin", 3000, "0d6d58e57a0e92e6457c7e3aee3a13c659f74b715a6d3e63c91c584540f328eb"),
    ] {
        let id = find(vol, &format!("/Windows/{name}"));
        let n = vol.node(id);
        assert!(n.flags & F_WOF != 0, "{name} non marqué WOF");
        assert_eq!(n.size, size, "{name}");
        assert_eq!(sha256(vol, id), sha, "{name}");
        // Le flux compressé reste listé, brut.
        let stream = find(vol, &format!("/Windows/{name}:WofCompressedData"));
        assert!(vol.node(stream).flags & F_ADS != 0);
    }
    // WIMBoot : données dans un fichier WIM externe, absentes du volume.
    let wb = vol.node(find(vol, "/Windows/wimboot.dll"));
    assert!(wb.flags & F_WOF != 0 && wb.flags & F_NO_DATA != 0);
    assert!(vol.notes.iter().any(|n| n.contains("WOF") && n.contains("XPRESS")), "{:?}", vol.notes);
    // Lecture au milieu d'un bloc, à cheval sur deux blocs LZX.
    let id = find(vol, "/Windows/lzx.bin");
    let whole = vol.read_head(id, 1 << 20).unwrap();
    let mut part = vec![0u8; 1000];
    let n = vol.read_node(id, 32768 - 500, &mut part).unwrap();
    assert!(n > 0);
    assert_eq!(&part[..n], &whole[32768 - 500..32768 - 500 + n]);
}

/// Volumes LUKS chiffrés par cryptsetup lui-même (`fixtures/fabrication/luks.sh`) :
/// LUKS2 (Argon2id, AES-XTS, secteurs de 4096 octets) et LUKS1 (PBKDF2-SHA1,
/// AES-CBC-ESSIV). OExplore doit les ouvrir avec la phrase de passe, et
/// seulement avec elle, puis lire le volume FAT qu'ils portent.
#[test]
fn luks_deverrouille_comme_cryptsetup() {
    use oexplore_engine::crypto::EncKind;
    for (name, kind, label) in [("luks2.img", EncKind::Luks2, "CHIFFRE2"), ("luks1.img", EncKind::Luks1, "CHIFFRE1")] {
        let p = fixture(name, "luks");
        let ev = open(&p);
        let vol = &ev.volumes[0];
        assert_eq!(vol.fs, FsKind::Luks, "{name}");
        assert_eq!(vol.encryption.as_ref().map(|e| e.kind), Some(kind));
        let opener = vol.unlock.as_ref().expect("volume LUKS verrouillé");
        assert!(opener.prompt().contains("LUKS"), "{}", opener.prompt());
        let no = AtomicBool::new(false);
        let err = ev.unlock(0, "mauvaise phrase", &no, &|_, _| {}).err().expect("phrase fausse refusée");
        assert!(format!("{err:#}").contains("n'ouvre pas"), "{err:#}");
        let ev = ev.unlock(0, "phrase secrète", &no, &|_, _| {}).unwrap();
        let vol = &ev.volumes[0];
        assert!(matches!(vol.fs, FsKind::Fat12 | FsKind::Fat16), "{name} : {:?}", vol.fs);
        assert_eq!(vol.label.trim(), label);
        assert!(vol.encryption.as_ref().and_then(|e| e.unlocked.as_ref()).is_some_and(|u| u.contains("emplacement de clé 0")));
        assert_eq!(sha256(vol, find(vol, "/RAPPORT.TXT")), "842b140b5521e2b522fa834106ba213b2610eb4a878671afc5f7a12cdfa18a74", "{name}");
        assert_eq!(sha256(vol, find(vol, "/HASARD.BIN")), "0d32bad459316d125727f0100e1f22e2c2a6f8ee94cbfd2dc7900ad87d90b095", "{name}");
        assert!(!vol.is_locked());
    }
    // Phrase de passe fournie à l'ouverture (`oexplore-cli --mdp`).
    let p = fixture("luks1.img", "luks-mdp");
    let ev = oexplore_engine::open_evidence_with(&p, &["autre".into(), "phrase secrète".into()], &|_, _, _| {}).unwrap();
    assert!(matches!(ev.volumes[0].fs, FsKind::Fat12 | FsKind::Fat16));
}

/// ISO 9660 fabriqués par genisoimage (`fixtures/fabrication/iso.sh`), relevés
/// avec isoinfo et The Sleuth Kit : Rock Ridge (noms longs, liens, dates,
/// répertoires relocalisés), Joliet, fichier caché, amorçage El Torito.
#[test]
fn iso9660_rock_ridge_et_joliet() {
    use oexplore_engine::catalog::{F_HIDDEN, F_SYMLINK};
    let p = fixture("rr.iso", "iso");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Iso9660);
    assert_eq!(vol.label, "ESSAI_ISO");
    let f = find(vol, "/lisez-moi.txt");
    assert_eq!(vol.read_head(f, 64).unwrap(), b"Bonjour ISO\n");
    // touch -d '2021-03-04 05:06:07 UTC' (isoinfo : « Mar 4 2021 »).
    assert_eq!(vol.node(f).modified, Some(1_614_834_367));
    assert_eq!(vol.node(f).basis, TimeBasis::Utc);
    assert_eq!(sha256(vol, find(vol, "/Dossier/données très longues à nommer.bin")), "f8b0585eb91f58c007a5634362c9f90d8543822c113f702523bc7b73408a9392");
    // Au-delà de 8 niveaux : relocalisé par Rock Ridge, remis à sa place.
    let deep = find(vol, "/Dossier/a/b/c/d/e/f/g/h/i/profond.txt");
    assert_eq!(vol.read_head(deep, 64).unwrap(), b"tout au fond\n");
    let lien = vol.node(find(vol, "/lien"));
    assert!(lien.flags & F_SYMLINK != 0);
    assert_eq!(vol.read_head(find(vol, "/lien"), 64).unwrap(), b"lisez-moi.txt");
    assert!(vol.node(find(vol, "/secret.txt")).flags & F_HIDDEN != 0);
    // Élément virtuel (que `find_path` ne cherche pas) : retrouvé par son nom.
    let boot = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "image d'amorçage").unwrap();
    assert_eq!(vol.catalog.path(boot), "/$Amorçage (El Torito)/image d'amorçage");
    assert!(vol.read_head(boot, 3).unwrap() == [0xFA, 0xEB, 0xFE]);
    // Joliet seul : noms Unicode.
    let p = fixture("joliet.iso", "iso");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Iso9660);
    assert_eq!(vol.label, "JOLIET");
    assert_eq!(sha256(vol, find(vol, "/données très longues à nommer.bin")), "f8b0585eb91f58c007a5634362c9f90d8543822c113f702523bc7b73408a9392");
    assert!(vol.notes.iter().any(|n| n.contains("Joliet")));
}

/// DMG compressé (UDIF) fabriqué par `fixtures/fabrication/dmg.py` à partir
/// d'une image FAT, avec des blocs zlib, bzip2, ADC, LZMA, bruts, nuls et
/// ignorés : relu par dmg2img et 7-Zip (sauf LZMA, qu'ils ne lisent pas).
/// OExplore doit redonner l'image brute d'origine, à l'octet près.
#[test]
fn dmg_udif_comme_l_image_brute() {
    let p = fixture("essai.dmg", "dmg");
    let ev = open(&p);
    assert_eq!(ev.format, ImageFormat::Dmg);
    assert_eq!(ev.source.len(), 1 << 20);
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete());
    assert_eq!(h.sha256, "18de66ad1bd861b4eba143f2206f9a7b697d2533496c8b1e4fcd631c8a0fc02a");
    assert!(ev.meta.iter().any(|(k, v)| k == "Compression" && v.contains("LZMA") && v.contains("ADC")), "{:?}", ev.meta);
    let vol = &ev.volumes[0];
    assert!(matches!(vol.fs, FsKind::Fat12 | FsKind::Fat16));
    assert_eq!(vol.read_head(find(vol, "/TEXTE.TXT"), 34).unwrap(), b"Le DMG compresse, lu par Vestige.\n");
    assert_eq!(ev.source.read_errors(), 0);
    // Premier bloc (zlib) abîmé : ses secteurs se lisent comme des zéros, mais
    // ils sont comptés et listés, comme les secteurs illisibles d'un disque.
    let mut data = std::fs::read(&p).unwrap();
    for b in &mut data[20..60] {
        *b ^= 0x5A;
    }
    let bad = p.with_file_name("abime.dmg");
    std::fs::write(&bad, &data).unwrap();
    let ev = open(&bad);
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert_ne!(h.sha256, "18de66ad1bd861b4eba143f2206f9a7b697d2533496c8b1e4fcd631c8a0fc02a");
    assert!(ev.source.read_errors() > 0);
    assert_eq!(ev.source.bad_sectors().first(), Some(&0));
}

/// Petits fichiers et petits dossiers rangés dans leur inode (`inline_data`),
/// écrits par le noyau Linux ; valeurs attendues relevées par md5sum sur le
/// volume monté. Le contenu de ces dossiers n'apparaissait pas, sans un mot,
/// et un fichier de plus de 60 octets était coupé.
#[test]
fn ext4_contenu_range_dans_l_inode() {
    let ev = open(&fixture("ext4-inline.img", "ext4-inline"));
    let vol = &ev.volumes[0];
    assert_eq!((vol.fs, vol.label.as_str()), (FsKind::Ext4, "INLINE"));
    for (path, size, md5) in [
        ("/petit/a", 1, "0cc175b9c0f1b6a831c399e269772661"),
        ("/petit/fond/b", 60, "3cb5465a7e33b90e250e8e24a764e65a"),
        ("/moyen/fichier de 61 octets c", 61, "b43ddefb5454570e92a371a73c69fe15"),
        ("/moyen/fichier de 160 octets c", 160, "1d23113093e3ce30e0a0991a68f3b5b9"),
        ("/moyen/fichier de 300 octets c", 300, "baaab0671f3f4ccbe7a6827fcac2bf82"),
        ("/moyen/fichier de 5000 octets c", 5000, "db0c1d85686537aa5dc7ae6d44a00e7a"),
    ] {
        let id = find(vol, path);
        let h = hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
        assert_eq!((vol.node(id).size, h.md5.as_str(), h.missing), (size, md5, 0), "{path}");
    }
    let link = find(vol, "/moyen/lien");
    assert_eq!(vol.read_head(link, 200).unwrap(), format!("{}abc", "cible/".repeat(12)).as_bytes());
    // Rien d'autre dans ces dossiers. L'attribut de l'utilisateur est montré, pas
    // « system.data », qui est la suite du contenu.
    let mut names: Vec<&str> = vol.catalog.nodes.iter().filter(|n| n.status == Status::Allocated).map(|n| n.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names.iter().filter(|n| n.contains(':')).collect::<Vec<_>>(), [&"fichier de 300 octets c:user.origine"]);
    assert_eq!(names.iter().filter(|n| !n.is_empty()).count(), 11, "{names:?}");
    // Effacé, sans nom ; son contenu est resté dans l'inode.
    let deleted = vol.catalog.nodes.iter().position(|n| n.status == Status::Orphan).expect("inode effacé") as u32;
    assert_eq!(vol.read_head(deleted, 200).unwrap(), "e".repeat(40).as_bytes());
}

/// Attributs étendus et propriétaire ext4 (`fixtures/fabrication/xattr.sh`),
/// relevés avec debugfs (« ea_list », « stat ») : l'un dans l'inode, l'autre
/// dans le bloc 1123.
#[test]
fn ext4_attributs_etendus_et_proprietaire() {
    let p = fixture("xattr.img", "xattr");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ext4);
    let note = find(vol, "/note.txt");
    assert_eq!(vol.node(note).extra.as_ref().and_then(|e| e.owner.as_deref()), Some("uid 1000, gid 1001, droits 0640"));
    let court = find(vol, "/note.txt:user.commentaire");
    assert!(vol.node(court).flags & F_ADS != 0);
    assert_eq!(vol.read_head(court, 64).unwrap(), "provenance : clé USB saisie".as_bytes());
    let long = find(vol, "/note.txt:user.long");
    assert_eq!(vol.read_head(long, 1000).unwrap(), vec![b'x'; 600]);
    assert_eq!(vol.read_head(note, 64).unwrap(), b"contenu\n");
}

/// FAT : fichier effacé fragmenté autour d'un fichier présent
/// (`fixtures/fabrication/fat-fragmente.sh`). L'hypothèse contiguë lit l'autre
/// fichier et le dit ; la reconstruction qui saute les clusters alloués redonne
/// le fichier d'origine.
#[test]
fn fat_effaces_fragmentes_clusters_libres() {
    use oexplore_engine::catalog::F_OVERWRITTEN;
    use oexplore_engine::fs::fat::FREE_CLUSTERS_SUFFIX;
    let p = fixture("fat-fragmente.img", "fat-fragmente");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    let contiguous = find(vol, "/_rag.bin");
    assert!(vol.node(contiguous).flags & F_OVERWRITTEN != 0);
    let free = find(vol, &format!("/_rag.bin{FREE_CLUSTERS_SUFFIX}"));
    assert_eq!(vol.node(free).status, Status::Deleted);
    assert_eq!(sha256(vol, free), "4a1ab8cb41f603adfdb6d24e4ddf8f761bc522c6b134844c5b959cb832903780");
    // Un fichier effacé non fragmenté n'a pas de seconde reconstruction.
    assert!(vol.catalog.find_path(&format!("/_.bin{FREE_CLUSTERS_SUFFIX}")).is_none());
}

/// Fichier ext4 creux (mkfs.ext4 -d, deux extents de 4 Kio) dont la fin n'est pas allouée : il garde sa
/// taille, la suite se lit en zéros, et son empreinte est celle du fichier d'origine.
#[test]
fn ext4_trou_final_garde_la_taille_du_fichier() {
    let p = fixture("ext4-creux.img", "ext4-creux");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ext4);
    let f = find(vol, "/creux.bin");
    assert_eq!(vol.node(f).size, 300_000);
    assert_eq!(vol.data_len(f), 300_000, "le trou final doit être compté");
    assert_eq!(sha256(vol, f), "9e32d7c93af8a602a682500fc462c1b50783f1c755f5c1f97ff0aa1792ffe6fd");
    let mut tail = [1u8; 64];
    assert_eq!(vol.read_node(f, 299_900, &mut tail).unwrap(), 64);
    assert!(tail.iter().all(|&b| b == 0));
}

/// Un fichier vivant dont tous les blocs sont des trous (`mke2fs -d` range ainsi un fichier de zéros) a sa taille et
/// se lit en zéros : il n'est pas « sans contenu » comme un inode effacé dont les pointeurs ont été remis à zéro.
#[test]
fn ext4_fichier_entierement_creux_garde_sa_taille() {
    let p = fixture("ext4-creux-total.img", "ext4-creux-total");
    let ev = open(&p);
    let vol = &ev.volumes[0];
    assert_eq!(vol.fs, FsKind::Ext4);
    let z = find(vol, "/zeros.bin");
    assert_eq!(vol.node(z).size, 200_000);
    assert_eq!(vol.node(z).flags & oexplore_engine::catalog::F_NO_DATA, 0, "contenu déclaré introuvable à tort");
    assert_eq!(vol.data_len(z), 200_000, "un fichier creux garde sa taille");
    assert_eq!(sha256(vol, z), "4cbbd9be0cba685835755f827758705db5a413c5494c34262cd25946a73e7582");
    let mut buf = [1u8; 64];
    assert_eq!(vol.read_node(z, 199_950, &mut buf).unwrap(), 50);
    assert!(buf[..50].iter().all(|&b| b == 0));
    // Le fichier voisin n'est pas touché.
    let f = find(vol, "/plein.bin");
    assert_eq!(vol.data_len(f), 20_000);
    assert_eq!(sha256(vol, f), "013c7570bf020df59a73952ef135f4faab4f9e624894847ba66696374aeed855");
}

/// Point 9 de la revue du 27 décembre : le format QCOW2 demande de refuser une
/// image dont un bit « incompatible » est inconnu. Avec des tables L2 étendues
/// (bit 4, `qemu-img create -o extended_l2=on`), le disque se lisait de travers,
/// sans avertissement.
#[test]
fn qcow2_a_fonction_inconnue_refuse() {
    let p = fixture("comp.qcow2", "incompatible");
    let sain = std::fs::read(&p).unwrap();
    assert_eq!(sain[7], 3, "image en version 3");
    let ouvrir = |bits: u8| {
        let mut d = sain.clone();
        d[79] |= bits;
        std::fs::write(&p, d).unwrap();
        open_evidence(&p, &|_, _, _| {}).map(|_| ()).map_err(|e| format!("{e:#}"))
    };
    assert_eq!(ouvrir(0), Ok(()));
    assert_eq!(ouvrir(1), Ok(()), "« sale » : lue, avec un avertissement");
    assert!(ouvrir(0x10).unwrap_err().contains("tables L2 étendues"));
    assert!(ouvrir(0x40).unwrap_err().contains("bits 0x40"));
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

/// Point 15 de la revue du 27 décembre : une série `.001` dont un segment, autre
/// que le dernier, n'a pas la taille du premier est signalée ; tout ce qui le
/// suit serait décalé.
#[test]
fn segments_de_tailles_incoherentes_signales() {
    let p = fixture("fat.img", "tailles");
    let data = std::fs::read(&p).unwrap();
    let dir = p.parent().unwrap();
    let taille = data.len() / 4 + 512;
    let morceaux: Vec<&[u8]> = data.chunks(taille).collect();
    let ecrire = |i: usize, d: &[u8]| std::fs::write(dir.join(format!("disque.{:03}", i + 1)), d).unwrap();
    for (i, m) in morceaux.iter().enumerate() {
        ecrire(i, m);
    }
    let avis = || open(&dir.join("disque.001")).warnings;
    assert!(!avis().iter().any(|w| w.contains("tailles différentes")), "dernier segment plus court : normal");
    ecrire(1, &morceaux[1][..taille - 512]);
    assert!(avis().iter().any(|w| w.contains("tailles différentes") && w.contains(&format!("disque.002 ({} octets)", taille - 512))), "{:?}", avis());
    ecrire(1, morceaux[1]);
    ecrire(morceaux.len() - 1, &vec![0; taille + 512]);
    assert!(avis().iter().any(|w| w.contains("tailles différentes")), "dernier segment plus long que les autres");
    let _ = std::fs::remove_dir_all(dir);
}

/// Même point : un conteneur que rien ici ne sait lire n'est pas ouvert comme
/// une image brute vide de partitions ; le refus dit quoi en faire.
#[test]
fn conteneurs_non_lus_refuses() {
    let p = fixture("fat.img", "refus");
    let dir = p.parent().unwrap();
    for (nom, debut, attendu) in [
        ("a.L01", &b"LVF\x09\x0D\x0A\xFF\x00\x01"[..], "L01"),
        ("a.Lx01", b"LEF2\x0D\x0A\x81\x00", "L01"),
        ("a.ad1", b"ADSEGMENTEDFILE\x00", "AD1"),
        ("a.aff", b"AFF10\r\n\x00", "affconvert"),
        ("a.hdd", b"WithoutFreeSpace", "Parallels"),
        ("a.dmg", b"encrcdsa\x00\x00\x00\x02", "chiffrée"),
    ] {
        let mut d = debut.to_vec();
        d.resize(65536, 0);
        std::fs::write(dir.join(nom), d).unwrap();
        let e = open_evidence(&dir.join(nom), &|_, _, _| {}).map(|_| ()).expect_err(nom);
        assert!(format!("{e:#}").contains(attendu), "{nom} : {e:#}");
    }
    // Une image brute, quelle que soit son extension, s'ouvre toujours.
    std::fs::copy(&p, dir.join("b.ad1")).unwrap();
    assert!(open_evidence(&dir.join("b.ad1"), &|_, _, _| {}).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

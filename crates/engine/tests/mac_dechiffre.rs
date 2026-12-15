//! Disque d'un Mac acquis déchiffré, dans chacun des formats d'image lus par
//! OExplore (`fixtures/fabrication/formats_mac.py`) : brut, E01, AFF4, VHD fixe
//! et dynamique, VHDX, VMDK, QCOW2 et DMG.
//!
//! Le disque porte un conteneur APFS fait par mkapfs (apfsprogs), avec un
//! fichier ajouté puis contrôlé par apfsck, dont le volume est ensuite marqué
//! chiffré comme le laisse une collecte à travers la puce T2 ou Apple Silicon
//! (drapeaux du superbloc, entrées de la carte des objets) alors que ses blocs
//! sont en clair ; et une partition de données sans système de fichiers dont
//! les secteurs ont l'air aléatoires un par un sans l'être sur 64 Kio.
//!
//! Dans aucun format OExplore ne doit déclarer ces volumes chiffrés : les
//! fichiers se lisent, et le carving reste possible.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use oexplore_engine::catalog::Volume;
use oexplore_engine::hash;
use oexplore_engine::source::{read_full, ImageFormat};
use oexplore_engine::volume::{FsKind, Scheme};
use oexplore_engine::{open_evidence, Evidence};

/// Empreinte SHA-256 du fichier témoin (`TEMOIN` dans formats_mac.py, 9240 octets).
const TEMOIN: &str = "95ab69799ecd46c1de918eacf03d0b9fc3052faea6d0d4050be05d815b163b13";

fn fixture(name: &str) -> PathBuf {
    // Les essais tournent en parallèle et partagent ce dossier : un fichier déjà écrit n'est pas réécrit
    // (le réécrire le tronquerait un instant sous les yeux d'un autre essai qui le lit).
    static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("oexplore-mac-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    if !path.exists() {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
        std::fs::write(&path, data).unwrap();
    }
    path
}

fn open(path: &Path) -> Evidence {
    open_evidence(path, &|_, _, _| {}).unwrap()
}

fn sha256(vol: &Volume, path: &str) -> String {
    let id = vol.catalog.find_path(path).unwrap_or_else(|| panic!("{path} introuvable"));
    let h = hash::hash_node(vol, id, &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete(), "empreinte incomplète");
    h.sha256
}

#[test]
fn volume_marque_chiffre_lu_en_clair_dans_tous_les_formats() {
    let raw = std::fs::read(fixture("mac_dechiffre.img")).unwrap();
    let expected = hash::sha256_hex(&raw);
    for (name, format) in [
        ("mac_dechiffre.img", ImageFormat::Raw),
        ("mac_dechiffre.E01", ImageFormat::Ewf),
        ("mac_dechiffre.aff4", ImageFormat::Aff4),
        ("mac_dechiffre_fixe.vhd", ImageFormat::Vhd),
        ("mac_dechiffre_dyn.vhd", ImageFormat::Vhd),
        ("mac_dechiffre.vhdx", ImageFormat::Vhdx),
        ("mac_dechiffre.vmdk", ImageFormat::Vmdk),
        ("mac_dechiffre.qcow2", ImageFormat::Qcow2),
        ("mac_dechiffre.dmg", ImageFormat::Dmg),
    ] {
        let ev = open(&fixture(name));
        assert_eq!(ev.format, format, "{name}");

        // Le disque reconstitué est l'image brute, octet pour octet (pour
        // l'AFF4 : la carte, pas le flux tassé qu'elle remet en place).
        assert!(ev.source.len() >= raw.len() as u64, "{name} : {} octets", ev.source.len());
        let mut buf = vec![0u8; raw.len()];
        assert_eq!(read_full(ev.source.as_ref(), 0, &mut buf).unwrap(), raw.len(), "{name}");
        assert_eq!(hash::sha256_hex(&buf), expected, "{name} : disque différent de l'image brute");
        assert_eq!(ev.source.read_errors(), 0, "{name}");
        assert!(ev.warnings.is_empty(), "{name} : {:?}", ev.warnings);
        assert_eq!(ev.scheme, Scheme::Gpt, "{name}");

        // Volume APFS marqué chiffré, lu en clair.
        let apfs = ev
            .volumes
            .iter()
            .find(|v| v.fs == FsKind::Apfs && v.label == "Macintosh HD - Data")
            .unwrap_or_else(|| panic!("{name} : volume APFS absent"));
        assert!(apfs.notes.iter().any(|n| n.contains("déchiffrée à l'acquisition")), "{name} : {:?}", apfs.notes);
        assert_eq!(sha256(apfs, "/temoin.txt"), TEMOIN, "{name}");

        // Partition de données sans système de fichiers reconnu : non présumée chiffrée.
        let data = ev.volumes.iter().find(|v| v.offset == 9 << 20).unwrap_or_else(|| panic!("{name} : partition 2 absente"));
        assert_eq!(data.fs, FsKind::Unknown, "{name}");

        // Aucun volume du disque n'est déclaré ni présumé chiffré : le carving reste ouvert partout.
        for v in &ev.volumes {
            assert!(
                v.encryption.is_none(),
                "{name} : volume {} ({:?}) déclaré chiffré : {:?}",
                v.index,
                v.fs,
                v.encryption.as_ref().map(|e| &e.summary)
            );
        }
    }
}

/// Contre-épreuve : le même disque, la racine de l'arborescence du volume
/// remplacée par des octets d'apparence chiffrée, comme sur un vrai volume
/// FileVault. Le volume reste chiffré, son contenu fermé : seul un volume dont
/// l'arborescence se lit en clair est ouvert sans clé.
#[test]
fn volume_vraiment_chiffre_reste_chiffre() {
    let mut raw = std::fs::read(fixture("mac_dechiffre.img")).unwrap();
    let (start, end) = (1 << 20, 9 << 20);
    let mut found = 0;
    for b in (start..end).step_by(4096) {
        let typ = u32::from_le_bytes(raw[b + 24..b + 28].try_into().unwrap());
        let sub = u32::from_le_bytes(raw[b + 28..b + 32].try_into().unwrap());
        if typ == 2 && sub == 0x0e {
            let mut state = hash::sha256_hex(&raw[b..b + 4096]);
            for chunk in raw[b..b + 4096].chunks_mut(32) {
                state = hash::sha256_hex(state.as_bytes());
                for (i, c) in chunk.iter_mut().enumerate() {
                    *c = u8::from_str_radix(&state[i * 2..i * 2 + 2], 16).unwrap();
                }
            }
            found += 1;
        }
    }
    assert_eq!(found, 1, "racine de l'arborescence introuvable");
    let path = std::env::temp_dir().join(format!("oexplore-mac-{}", std::process::id())).join("chiffre.img");
    std::fs::write(&path, &raw).unwrap();
    let ev = open(&path);
    let apfs = ev.volumes.iter().find(|v| v.fs == FsKind::Apfs && v.label == "Macintosh HD - Data").expect("volume APFS");
    let e = apfs.encryption.as_ref().expect("volume chiffré non signalé");
    assert!(e.certain, "{}", e.summary);
    // Sans trousseau (clé liée au matériel) il n'y a rien à déverrouiller ici, et rien à lire.
    assert!(apfs.catalog.find_path("/temoin.txt").is_none());
    assert!(!apfs.notes.iter().any(|n| n.contains("déchiffrée à l'acquisition")), "{:?}", apfs.notes);
}

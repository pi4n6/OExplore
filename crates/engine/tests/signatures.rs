//! Identification par signature de fichiers réels : les images d'essai de
//! `tests/fixtures`, fabriquées par les outils d'origine (qemu-img,
//! VirtualBox, hdiutil, mkfs, genisoimage, cryptsetup, ewfacquire, outils
//! AFF4…), sont reconnues à leur contenu, sans extension trompeuse.

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use oexplore_engine::sig::{identify_sample, Sample, HEAD};
use oexplore_engine::source::MemSource;

fn fixture(name: &str) -> Vec<u8> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    data
}

fn identify(data: &[u8], name: &str) -> oexplore_engine::sig::Ident {
    let src = MemSource(Arc::from(data));
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    identify_sample(&Sample::new(&data[..data.len().min(HEAD)], &ext).with_name(name).with_source(&src))
}

#[test]
fn images_d_essai_reconnues_a_leur_contenu() {
    let cases = [
        ("clair.vmdk", "Disque virtuel VMDK"),
        ("flux.vmdk", "Disque virtuel VMDK"),
        ("plat.vmdk", "Disque virtuel VMDK"),
        ("plat-flat.vmdk", "Disque partitionné (MBR)"),
        ("comp.qcow2", "Disque virtuel QCOW"),
        ("v2.qcow2", "Disque virtuel QCOW"),
        ("disque.vhdx", "Disque virtuel VHDX"),
        ("dyn.vdi", "Disque virtuel VDI"),
        ("fixe.vdi", "Disque virtuel VDI"),
        ("dyn.vhd", "Disque virtuel VHD"),
        // VHD fixe : un disque brut, et le pied « conectix » dans les 512 derniers octets.
        ("fixe.vhd", "Disque virtuel VHD"),
        ("mac_dechiffre_fixe.vhd", "Disque virtuel VHD"),
        // DMG : le pied « koly ».
        ("essai.dmg", "Image disque Apple (DMG)"),
        ("mac_dechiffre.dmg", "Image disque Apple (DMG)"),
        ("ext4.img", "Volume ext2/3/4"),
        ("ext2-tronque.img", "Volume ext2/3/4"),
        ("xattr.img", "Volume ext2/3/4"),
        ("ext4-inline.img", "Volume ext2/3/4"),
        ("fat.img", "Volume FAT"),
        ("ntfs.img", "Volume NTFS"),
        ("wof.img", "Volume NTFS"),
        ("gpt_disk.img", "Disque partitionné (GPT)"),
        ("mbr_disk.img", "Disque partitionné (MBR)"),
        // ISO 9660 : le descripteur du secteur 16, hors des 4 Kio d'en-tête.
        ("joliet.iso", "Image ISO 9660"),
        ("rr.iso", "Image ISO 9660"),
        ("luks1.img", "Volume LUKS"),
        ("luks2.img", "Volume LUKS"),
        ("ntfs.E01", "Image disque EnCase (E01, Ex01)"),
        ("erreurs.Ex01", "Image disque EnCase (E01, Ex01)"),
        // AFF4 : une archive ZIP, précisée par son répertoire central.
        ("logique.aff4", "Image disque AFF4"),
        ("mbr_disk.aff4", "Image disque AFF4"),
    ];
    for (name, want) in cases {
        let data = fixture(name);
        let id = identify(&data, name);
        assert_eq!(id.type_name(), want, "{name}");
        assert!(id.by_content, "{name} : reconnu au contenu");
        assert!(!id.mismatch, "{name} : son extension lui convient");
        // Le même contenu sous un nom neutre garde son type : l'extension ne décide pas.
        assert_eq!(identify(&data, "preuve.bin").type_name(), want, "{name} renommé");
    }
}

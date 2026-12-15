//! Tables de partitions et systèmes de fichiers lus depuis des octets
//! quelconques. Le premier octet choisit le système de fichiers essayé (en plus
//! de celui que la détection reconnaît), le reste est l'image. Les paramètres
//! affichés (secteur d'amorçage, superbloc, géométrie de la table MBR) sont
//! relus aussi.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use oexplore_engine::source::{MemSource, Source};
use oexplore_engine::volume::{detect_fs, detect_partitions, FsKind};

const KINDS: [FsKind; 7] = [FsKind::Ntfs, FsKind::Fat32, FsKind::ExFat, FsKind::Ext4, FsKind::HfsPlus, FsKind::Apfs, FsKind::Iso9660];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, image)) = data.split_first() else { return };
    let src: Source = Arc::new(MemSource(Arc::from(image)));
    let _ = detect_partitions(src.as_ref());
    // Taille de secteur annoncée par le format : 512 ou 4 096, d'après le premier octet.
    let known = [None, Some(512), Some(4096)][pick as usize % 3];
    let table = oexplore_engine::volume::read_partitions(src.as_ref(), known);
    let mut disk = oexplore_engine::geometry::Disk::default();
    oexplore_engine::volume::table_geometry(src.as_ref(), table.scheme, table.unit, &mut disk);
    let _ = disk.rows(src.len());
    let detected = detect_fs(src.as_ref());
    let forced = KINDS[pick as usize % KINDS.len()];
    for kind in [detected, forced] {
        let _ = oexplore_engine::fsinfo::describe(kind, src.as_ref());
        if let Ok(scan) = oexplore_engine::fs::scan(kind, &src, &|_, _| {}) {
            for id in 1..scan.catalog.nodes.len() as u32 {
                let _ = scan.catalog.path(id);
            }
        }
    }
});

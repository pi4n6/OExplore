//! Formats d'images (E01, VHD, VHDX, VMDK, QCOW2, DMG…) ouverts depuis un fichier
//! aux octets quelconques, puis lus en entier. Le premier octet choisit
//! l'extension, qui oriente la détection. Ce que chaque format dit du disque
//! (géométrie, secteur) est mis en forme comme pour l'affichage : directement
//! depuis les octets (section « volume » d'un E01, descripteur VMDK), puis
//! depuis la preuve ouverte.
#![no_main]

use std::io::Write;

use libfuzzer_sys::fuzz_target;

const EXTS: [&str; 8] = ["E01", "vhd", "vhdx", "vmdk", "qcow2", "aff4", "dd", "dmg"];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, image)) = data.split_first() else { return };
    let dir = std::env::temp_dir().join(format!("oexplore-fuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!("image.{}", EXTS[pick as usize % EXTS.len()]));
    let Ok(mut f) = std::fs::File::create(&path) else { return };
    if f.write_all(image).is_err() {
        return;
    }
    drop(f);
    let len = image.len() as u64;
    if let Some(v) = oexplore_engine::geometry::EwfVolume::parse(image) {
        let _ = v.disk().rows(len);
    }
    let _ = oexplore_engine::geometry::vmdk_disk(&String::from_utf8_lossy(image)).rows(len);
    if let Ok(ev) = oexplore_engine::open_evidence(&path, &|_, _, _| {}) {
        let _ = ev.disk.rows(ev.source.len());
        let mut buf = vec![0u8; 1 << 16];
        let mut pos = 0u64;
        // Lecture bornée : une taille annoncée démesurée ne doit pas bloquer la cible.
        while pos < ev.source.len().min(64 << 20) {
            match ev.source.read_at(pos, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => pos += n as u64,
            }
        }
    }
});

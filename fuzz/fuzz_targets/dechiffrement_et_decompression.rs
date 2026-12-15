//! Décompresseurs WOF (XPRESS, LZX) et en-têtes LUKS, depuis des octets
//! quelconques. Le premier octet choisit le décodeur et, pour WOF, la taille
//! du bloc à produire.
#![no_main]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use oexplore_engine::fs::wof::WofAlgo;
use oexplore_engine::source::{MemSource, Source};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    match pick % 3 {
        0 => {
            let _ = WofAlgo::Xpress4k.decompress(rest, 1 + (pick as usize * 61) % 4096);
        }
        1 => {
            let _ = WofAlgo::Lzx.decompress(rest, 1 + (pick as usize * 251) % 32768);
        }
        _ => {
            // En-tête LUKS falsifié, puis déverrouillage (coûts bornés par l'en-tête lui-même).
            let src: Source = Arc::new(MemSource(Arc::from(rest)));
            if let Ok(h) = oexplore_engine::luks::read_header(src.as_ref()) {
                let cancel = AtomicBool::new(true);
                let _ = oexplore_engine::luks::open_master_key(src.as_ref(), &h, b"x", &cancel, &|_, _| {});
            }
        }
    }
});

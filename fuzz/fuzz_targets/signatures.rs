//! Identification par signature d'octets quelconques, avec les lectures
//! au-delà de l'en-tête (répertoire central ZIP, répertoire OLE, schéma
//! SQLite, signatures lointaines). Le premier octet choisit le nom du fichier,
//! donc les variantes et les artefacts essayés.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use oexplore_engine::sig::{identify_sample, Sample, HEAD};
use oexplore_engine::source::MemSource;

const NAMES: [&str; 10] = ["a.docx", "SAM", "m.msg", "sms.db", "a.iso", "fixe.vhd", "b.bin", ".bash_history", "$IABC123.txt", "app.dmg"];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, file)) = data.split_first() else { return };
    let name = NAMES[pick as usize % NAMES.len()];
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let src = MemSource(Arc::from(file));
    let head = &file[..file.len().min(HEAD)];
    let _ = identify_sample(&Sample::new(head, &ext).with_name(name).with_source(&src));
});

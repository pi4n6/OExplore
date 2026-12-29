//! Objets enfants des conteneurs (archives, OLE, SQLite, documents…) lus
//! depuis des octets quelconques. Le premier octet choisit le format.
#![no_main]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use oexplore_engine::catalog::{Catalog, DataLoc, Node, Status, Volume, ROOT};
use oexplore_engine::container::{list, CrcPolicy, Format};
use oexplore_engine::source::{MemSource, Source};
use oexplore_engine::volume::FsKind;

const FORMATS: [Format; 22] = [
    Format::Zip,
    Format::SevenZip,
    Format::Tar,
    Format::Ar,
    Format::Cpio,
    Format::Rpm,
    Format::Gzip,
    Format::Bzip2,
    Format::Xz,
    Format::Lzma,
    Format::Zstd,
    Format::Cfb,
    Format::Sqlite,
    Format::ThumbCache,
    Format::Rtf,
    Format::Pdf,
    Format::Lzip,
    Format::Lz4,
    Format::Snappy,
    Format::Lzfse,
    Format::MozLz4,
    Format::AndroidBackup,
];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, file)) = data.split_first() else { return };
    let src: Source = Arc::new(MemSource(Arc::from(Vec::new())));
    let mut catalog = Catalog::new();
    let mut node = Node::dir(ROOT, "objet", Status::Allocated);
    node.is_dir = false;
    node.size = file.len() as u64;
    node.data = DataLoc::Inline(Arc::from(file));
    let id = catalog.add(node);
    catalog.finish();
    let vol = Arc::new(Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len: 0,
        part_type: String::new(),
        part_name: String::new(),
        fs: FsKind::Unknown,
        label: String::new(),
        cluster_size: 512,
        source: src,
        catalog,
        free_runs: Arc::from(Vec::new()),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    });
    // Un mot de passe quelconque : le chemin des archives chiffrées est exercé aussi.
    let passwords = oexplore_engine::container::Passwords::default();
    passwords.add("fuzz");
    let _ = list(&vol, id, FORMATS[pick as usize % FORMATS.len()], CrcPolicy::Max(CrcPolicy::DEFAULT_MAX), &passwords, &AtomicBool::new(false));
});

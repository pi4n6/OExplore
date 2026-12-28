//! AFF4 : conteneurs fabriqués ici selon les conventions relevées dans le code
//! des outils qui les écrivent (Evimetry, pyaff4, c-aff4), puis, si leur
//! dossier est indiqué, les images de référence du standard
//! (https://github.com/aff4/ReferenceImages) :
//!
//!   OEXPLORE_AFF4_REFERENCES=/chemin/vers/ReferenceImages cargo test --test aff4
//!
//! Ce qui est vérifié : le disque reconstitué octet pour octet, toutes les
//! compressions, les segments nommés en décimal, les cartes et leurs zones
//! illisibles ou non acquises, les images réparties, les anciens formats, les
//! conteneurs logiques et chiffrés, et la détection des altérations.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use sha2::{Digest, Sha256};

use oexplore_engine::catalog::Volume;
use oexplore_engine::hash;
use oexplore_engine::source::{ImageFormat, Outcome};
use oexplore_engine::volume::{FsKind, Scheme};
use oexplore_engine::{open_evidence, open_evidence_with, Evidence};

// ------------------------------------------------------------ outils

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-aff4-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fixture(name: &str) -> Vec<u8> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{name}.gz"));
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    data
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn md5(b: &[u8]) -> String {
    hex(&md5::Md5::digest(b))
}

fn open(p: &Path) -> Evidence {
    open_evidence(p, &|_, _, _| {}).unwrap_or_else(|e| panic!("{} : {e:#}", p.display()))
}

fn image_sha256(ev: &Evidence) -> String {
    let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete());
    h.sha256
}

fn verify(ev: &Evidence) -> Vec<oexplore_engine::source::Check> {
    ev.verifier.as_ref().expect("vérification AFF4").verify(&AtomicBool::new(false), &|_, _| {}).unwrap().unwrap()
}

fn all_ok(checks: &[oexplore_engine::source::Check]) {
    for c in checks {
        assert_eq!(c.outcome, Outcome::Conforme, "{}", c.line());
    }
}

fn node_bytes(vol: &Volume, path: &str) -> Vec<u8> {
    let id = vol.catalog.find_path(path).unwrap_or_else(|| panic!("{path} introuvable"));
    let mut out = vec![0u8; vol.data_len(id) as usize];
    let mut done = 0;
    while done < out.len() {
        let n = vol.read_node(id, done as u64, &mut out[done..]).unwrap();
        assert!(n > 0, "{path} : lecture arrêtée");
        done += n;
    }
    out
}

/// Écrivain ZIP minimal : entrées stockées ou compressées (deflate), noms UTF-8.
struct Zip {
    out: Vec<u8>,
    cd: Vec<u8>,
    n: u16,
}

impl Zip {
    fn new() -> Zip {
        Zip { out: Vec::new(), cd: Vec::new(), n: 0 }
    }
    fn add(&mut self, name: &str, data: &[u8], deflate: bool) {
        let body = if deflate {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        } else {
            data.to_vec()
        };
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let method: u16 = if deflate { 8 } else { 0 };
        let off = self.out.len() as u32;
        let head = |sig: &[u8], central: bool| {
            let mut h = sig.to_vec();
            if central {
                h.extend_from_slice(&20u16.to_le_bytes());
            }
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&0x800u16.to_le_bytes());
            h.extend_from_slice(&method.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0x21u16.to_le_bytes());
            h.extend_from_slice(&crc.sum().to_le_bytes());
            h.extend_from_slice(&(body.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            if central {
                // Commentaire, disque, attributs internes (2 octets chacun), attributs externes, position.
                h.extend_from_slice(&[0u8; 6]);
                h.extend_from_slice(&0u32.to_le_bytes());
                h.extend_from_slice(&off.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        self.out.extend(head(b"PK\x03\x04", false));
        self.out.extend(&body);
        self.cd.extend(head(b"PK\x01\x02", true));
        self.n += 1;
    }
    fn finish(mut self, comment: &str) -> Vec<u8> {
        let cd_off = self.out.len() as u32;
        let cd_len = self.cd.len() as u32;
        self.out.extend(&self.cd);
        self.out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        self.out.extend_from_slice(&self.n.to_le_bytes());
        self.out.extend_from_slice(&self.n.to_le_bytes());
        self.out.extend_from_slice(&cd_len.to_le_bytes());
        self.out.extend_from_slice(&cd_off.to_le_bytes());
        self.out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        self.out.extend_from_slice(comment.as_bytes());
        self.out
    }
}

#[derive(Clone, Copy, Debug)]
enum Comp {
    Stored,
    Zlib,
    /// c-aff4 « deflate » : URN RFC 1951, données avec en-tête zlib.
    DeflateCaff4,
    DeflateRaw,
    Snappy,
    Lz4,
    Lz4Prefixed,
    Lz4Frame,
}

impl Comp {
    fn urn(self) -> &'static str {
        match self {
            Comp::Stored => "http://aff4.org/Schema#NullCompressor",
            Comp::Zlib => "https://www.ietf.org/rfc/rfc1950.txt",
            Comp::DeflateCaff4 | Comp::DeflateRaw => "https://tools.ietf.org/html/rfc1951",
            Comp::Snappy => "http://code.google.com/p/snappy/",
            Comp::Lz4 | Comp::Lz4Prefixed | Comp::Lz4Frame => "https://code.google.com/p/lz4/",
        }
    }
    fn pack(self, c: &[u8]) -> Vec<u8> {
        match self {
            Comp::Stored => c.to_vec(),
            Comp::Zlib | Comp::DeflateCaff4 => {
                let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(c).unwrap();
                e.finish().unwrap()
            }
            Comp::DeflateRaw => {
                let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(c).unwrap();
                e.finish().unwrap()
            }
            Comp::Snappy => snap::raw::Encoder::new().compress_vec(c).unwrap(),
            Comp::Lz4 => lz4_flex::block::compress(c),
            Comp::Lz4Prefixed => lz4_flex::block::compress_prepend_size(c),
            Comp::Lz4Frame => {
                let mut f = lz4_flex::frame::FrameEncoder::new(Vec::new());
                f.write_all(c).unwrap();
                f.finish().unwrap()
            }
        }
    }
}

fn member(urn: &str) -> String {
    urn.replace("aff4://", "aff4%3A%2F%2F")
}

/// Flux d'image : segments nommés en décimal, index standard (`.index`) ou
/// ancien (`/index`, fin de chaque bloc sur 4 octets, comme Evimetry 2.x).
/// Un bloc que la compression n'a pas réduit est stocké tel quel, complété à
/// la taille de bloc (pyaff4). Rend les empreintes MD5 de chaque bloc, par segment.
fn add_stream(z: &mut Zip, name_base: &str, data: &[u8], chunk: usize, per: usize, comp: Comp, legacy: bool) -> Vec<Vec<u8>> {
    add_stream_named(z, &format!("{name_base}/"), data, chunk, per, comp, legacy)
}

/// Comme `add_stream`, segments nommés « <préfixe><n° sur 8 chiffres> ».
fn add_stream_named(z: &mut Zip, prefix: &str, data: &[u8], chunk: usize, per: usize, comp: Comp, legacy: bool) -> Vec<Vec<u8>> {
    let mut block_md5 = Vec::new();
    for (b, part) in data.chunks(chunk * per).enumerate() {
        let (mut body, mut index, mut bh) = (Vec::new(), Vec::new(), Vec::new());
        for c in part.chunks(chunk) {
            bh.extend_from_slice(&md5::Md5::digest(c));
            let mut p = comp.pack(c);
            if p.len() >= c.len() && !matches!(comp, Comp::Stored) {
                p = c.to_vec();
                p.resize(chunk, 0);
            }
            if legacy {
                body.extend_from_slice(&p);
                index.extend_from_slice(&(body.len() as u32).to_le_bytes());
            } else {
                index.extend_from_slice(&(body.len() as u64).to_le_bytes());
                index.extend_from_slice(&(p.len() as u32).to_le_bytes());
                body.extend_from_slice(&p);
            }
        }
        let seg = format!("{prefix}{b:08}");
        z.add(&seg, &body, false);
        z.add(&if legacy { format!("{seg}/index") } else { format!("{seg}.index") }, &index, false);
        block_md5.push(bh);
    }
    block_md5
}

fn map_bytes(ranges: &[(u64, u64, u64, u32)]) -> Vec<u8> {
    let mut v = Vec::new();
    for &(a, b, c, d) in ranges {
        v.extend_from_slice(&a.to_le_bytes());
        v.extend_from_slice(&b.to_le_bytes());
        v.extend_from_slice(&c.to_le_bytes());
        v.extend_from_slice(&d.to_le_bytes());
    }
    v
}

const PREFIXES: &str = "@prefix aff4: <http://aff4.org/Schema#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n";

/// Disque derrière une carte (standard) : `ranges` (position, longueur,
/// position dans la cible, n° de cible) ; cibles : le flux, puis `extra`.
fn std_disk(data: &[u8], comp: Comp, chunk: usize, per: usize, ranges: &[(u64, u64, u64, u32)], extra: &[&str], stream_props: &str) -> Vec<u8> {
    let (vol, s, m, i) = ("aff4://vol-1", "aff4://flux-1", "aff4://carte-1", "aff4://image-1");
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
    z.add("container.description", vol.as_bytes(), false);
    add_stream(&mut z, &member(s), data, chunk, per, comp, false);
    let mut idx = format!("{s}\n");
    for e in extra {
        idx.push_str(e);
        idx.push('\n');
    }
    z.add(&format!("{}/map", member(m)), &map_bytes(ranges), false);
    z.add(&format!("{}/idx", member(m)), idx.as_bytes(), false);
    let turtle = format!(
        "{PREFIXES}@prefix : <{vol}> .\n\
         <{s}> a aff4:ImageStream ; aff4:chunkSize \"{chunk}\"^^xsd:int ; aff4:chunksInSegment \"{per}\"^^xsd:int ;\n  aff4:compressionMethod <{}> ; aff4:size \"{}\"^^xsd:long ; aff4:stored : {stream_props} .\n\
         <{m}> a aff4:Map ; aff4:dependentStream <{s}> ; aff4:mapGapDefaultStream aff4:Zero ; aff4:size \"{}\"^^xsd:long ; aff4:stored : .\n\
         <{i}> a aff4:Image, aff4:DiskImage ; aff4:dataStream <{m}> ; aff4:blockSize 512 ; aff4:diskSerial \"NS-42\" ; aff4:size {} ; aff4:stored : .\n\
         : a aff4:ZipVolume .\n",
        comp.urn(),
        data.len(),
        data.len(),
        data.len()
    );
    z.add("information.turtle", turtle.as_bytes(), true);
    z.finish(vol)
}

fn linear(len: usize) -> Vec<(u64, u64, u64, u32)> {
    vec![(0, len as u64, 0, 0)]
}

// ------------------------------------------------------------ disque

#[test]
fn toutes_les_compressions_et_segments_decimaux() {
    let data = fixture("mbr_disk.img");
    let want = sha256(&data);
    let d = dir("compressions");
    for comp in [Comp::Stored, Comp::Zlib, Comp::DeflateCaff4, Comp::DeflateRaw, Comp::Snappy, Comp::Lz4, Comp::Lz4Prefixed, Comp::Lz4Frame] {
        // 16 blocs par segment : 28 segments, nommés 00000000 à 00000027 (décimal).
        let p = d.join(format!("{comp:?}.aff4"));
        std::fs::write(&p, std_disk(&data, comp, 32768, 16, &linear(data.len()), &[], "")).unwrap();
        let ev = open(&p);
        assert_eq!(ev.format, ImageFormat::Aff4, "{comp:?}");
        assert_eq!(ev.source.len(), data.len() as u64);
        assert_eq!(image_sha256(&ev), want, "{comp:?} : disque reconstitué différent");
        assert_eq!(ev.scheme, Scheme::Mbr, "{comp:?}");
        let kinds: Vec<FsKind> = ev.volumes.iter().map(|v| v.fs).collect();
        assert!(kinds.contains(&FsKind::Ext4), "{comp:?} : {kinds:?}");
        assert!(ev.meta.iter().any(|(k, v)| k == "Numéro de série du disque" && v == "NS-42"));
        // Les empreintes stockées par AFF4 ne portent pas sur le disque : aucune comparaison à tort.
        assert!(ev.stored_hashes.is_empty());
        all_ok(&verify(&ev));
    }
}

/// Disque acquis sans sa zone vide entre la table de partitions et la
/// première partition : le flux compressé range les données bout à bout (la
/// partition y commence au secteur 1), la carte les remet à leur place.
struct Sparse {
    disk: Vec<u8>,
    /// Flux tassé.
    packed: Vec<u8>,
    /// Entrées de la carte : (position sur le disque, longueur, position dans le flux).
    ranges: Vec<(u64, u64, u64)>,
    /// Position de la partition sur le disque.
    start: u64,
}

fn sparse_disk() -> Sparse {
    let mut disk = fixture("mbr_disk.img");
    let start = u32::from_le_bytes(disk[0x1C6..0x1CA].try_into().unwrap()) as u64 * 512;
    assert!(start > 512);
    disk[512..start as usize].fill(0);
    let packed = [&disk[..512], &disk[start as usize..]].concat();
    let ranges = vec![(0, 512, 0), (start, disk.len() as u64 - start, 512)];
    Sparse { disk, packed, ranges, start }
}

/// Conteneur d'une image dont la carte s'appuie sur un flux tassé ; `image`
/// décrit l'image (ses données déclarées), `legacy_order` écrit les entrées de
/// la carte dans l'ordre de l'ancien c-aff4 (position, position dans la cible, longueur).
fn sparse_container(image: &str, map_props: &str, stream_props: &str, legacy_order: bool) -> (Vec<u8>, Vec<u8>, u64) {
    let Sparse { disk, packed, ranges, start } = sparse_disk();
    let (vol, st, map) = ("aff4://vol-t", "aff4://flux-t", "aff4://carte-t");
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
    add_stream(&mut z, &member(st), &packed, 32768, 64, Comp::Snappy, false);
    let entries: Vec<(u64, u64, u64, u32)> = ranges.iter().map(|&(m, l, t)| if legacy_order { (m, t, l, 0) } else { (m, l, t, 0) }).collect();
    z.add(&format!("{}/map", member(map)), &map_bytes(&entries), false);
    z.add(&format!("{}/idx", member(map)), format!("{st}\n").as_bytes(), false);
    let t = format!(
        "{PREFIXES}@prefix : <{vol}> .\n\
         <{st}> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 64 ; aff4:compressionMethod <http://code.google.com/p/snappy/> ; aff4:size {} ; aff4:stored : {stream_props} .\n\
         <{map}> a aff4:Map ; aff4:dependentStream <{st}> ; aff4:mapGapDefaultStream aff4:Zero ; aff4:size {} ; aff4:stored : {map_props} .\n\
         {image}\n\
         : a aff4:ZipVolume .\n",
        packed.len(),
        disk.len()
    );
    z.add("information.turtle", t.as_bytes(), false);
    (z.finish(vol), disk, start)
}

/// Le disque est la carte, pas le flux tassé sur lequel elle s'appuie, même
/// quand l'outil désigne ce flux comme données de l'image (en premier, ou
/// seul). Ouvert à la place de la carte, il montrait une table de partitions
/// juste et une partition sans système de fichiers à sa place, qui passait
/// pour chiffrée, alors que le carving y retrouvait les fichiers.
#[test]
fn carte_preferee_au_flux_tasse() {
    let d = dir("flux-tasse");
    let (_, disk, start) = sparse_container("", "", "", false);
    let size = disk.len();
    for (name, image, map_props, stream_props) in [
        ("flux-cite-en-premier", format!("<aff4://image-t> a aff4:Image, aff4:DiskImage ; aff4:dataStream <aff4://flux-t>, <aff4://carte-t> ; aff4:size {size} ."), "", ""),
        (
            "flux-seul-designe",
            format!("<aff4://image-t> a aff4:Image, aff4:DiskImage ; aff4:dataStream <aff4://flux-t> ; aff4:size {size} ."),
            "; aff4:target <aff4://image-t>",
            "; aff4:target <aff4://carte-t>",
        ),
    ] {
        let (bytes, _, _) = sparse_container(&image, map_props, stream_props, false);
        let p = d.join(format!("{name}.aff4"));
        std::fs::write(&p, bytes).unwrap();
        let ev = open(&p);
        assert_eq!(ev.source.len(), size as u64, "{name}");
        assert_eq!(image_sha256(&ev), sha256(&disk), "{name} : disque reconstitué différent");
        let part = ev.volumes.iter().find(|v| v.offset == start).unwrap_or_else(|| panic!("{name} : partition absente"));
        assert_ne!(part.fs, FsKind::Unknown, "{name} : système de fichiers non trouvé à sa place");
        assert!(part.encryption.is_none(), "{name} : présumée chiffrée");
        assert!(!ev.warnings.iter().any(|w| w.contains("déclare")), "{name} : {:?}", ev.warnings);
    }
    // Pas de carte du tout : le flux tassé est tout ce qu'il y a, et sa taille
    // n'est pas celle que l'image déclare : c'est dit dès l'ouverture.
    let packed = sparse_disk().packed;
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
    add_stream(&mut z, &member("aff4://flux-u"), &packed, 32768, 64, Comp::Snappy, false);
    let t = format!(
        "{PREFIXES}<aff4://flux-u> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 64 ; aff4:compressionMethod <http://code.google.com/p/snappy/> ; aff4:size {} .\n\
         <aff4://image-u> a aff4:Image, aff4:DiskImage ; aff4:dataStream <aff4://flux-u> ; aff4:size {size} .\n",
        packed.len()
    );
    z.add("information.turtle", t.as_bytes(), false);
    let p = d.join("sans-carte.aff4");
    std::fs::write(&p, z.finish("aff4://vol-u")).unwrap();
    let ev = open(&p);
    assert!(ev.warnings.iter().any(|w| w.contains("l'image en déclare")), "{:?}", ev.warnings);
}

/// Une carte typée comme celles du standard, mais dont les entrées suivent
/// l'ordre de l'ancien c-aff4 : lue dans le seul ordre où chaque zone tombe
/// dans son flux, et c'est dit.
#[test]
fn carte_aux_champs_dans_l_autre_ordre() {
    let (bytes, disk, start) = sparse_container(
        &format!("<aff4://image-t> a aff4:Image, aff4:DiskImage ; aff4:dataStream <aff4://carte-t> ; aff4:size {} .", sparse_disk().disk.len()),
        "",
        "",
        true,
    );
    let p = dir("ordre-carte").join("c.aff4");
    std::fs::write(&p, bytes).unwrap();
    let ev = open(&p);
    assert_eq!(image_sha256(&ev), sha256(&disk));
    assert!(ev.volumes.iter().any(|v| v.offset == start && v.fs != FsKind::Unknown));
    assert!(ev.warnings.iter().any(|w| w.contains("ancien c-aff4")), "{:?}", ev.warnings);
}

#[test]
fn dernier_bloc_partiel_range_tel_quel() {
    // c-aff4 : un dernier bloc partiel que la compression ne réduit pas est
    // rangé tel quel, sans être complété à la taille de bloc.
    let mut data = unique_bytes(2 * 32768 + 1000);
    data[..65536].fill(0);
    let s = "aff4://flux-f";
    let mut z = Zip::new();
    let mut body = Vec::new();
    let mut index = Vec::new();
    for c in data.chunks(32768) {
        let p = Comp::Zlib.pack(c);
        let stored = if p.len() < c.len().saturating_sub(16) { p } else { c.to_vec() };
        index.extend_from_slice(&(body.len() as u64).to_le_bytes());
        index.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        body.extend_from_slice(&stored);
    }
    z.add(&format!("{}/00000000", member(s)), &body, false);
    z.add(&format!("{}/00000000.index", member(s)), &index, false);
    let t = format!("{PREFIXES}<{s}> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 1024 ; aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> ; aff4:size {} .\n", data.len());
    z.add("information.turtle", t.as_bytes(), false);
    let p = dir("dernier-bloc").join("c.aff4");
    std::fs::write(&p, z.finish("aff4://vol-f")).unwrap();
    assert_eq!(image_sha256(&open(&p)), sha256(&data));
}

#[test]
fn methode_de_compression_inconnue_refusee() {
    let data = vec![7u8; 65536];
    let p = dir("inconnue").join("x.aff4");
    let mut zz = Zip::new();
    zz.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
    add_stream(&mut zz, &member("aff4://flux-1"), &data, 32768, 1024, Comp::Zlib, false);
    zz.add(
        "information.turtle",
        format!("{PREFIXES}<aff4://flux-1> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 1024 ; aff4:compressionMethod <https://www.example.org/lzma> ; aff4:size 65536 .\n").as_bytes(),
        false,
    );
    std::fs::write(&p, zz.finish("aff4://vol-x")).unwrap();
    let e = open_evidence(&p, &|_, _, _| {}).err().expect("refusé");
    assert!(format!("{e:#}").contains("méthode de compression inconnue"), "{e:#}");
}

#[test]
fn zones_illisibles_et_non_acquises() {
    let data = fixture("fat.img");
    const M: u64 = 1 << 20;
    let ranges = [(0, M, 0, 0), (M, 65536, M, 1), (M + 65536, M - 65536, M + 65536, 2), (2 * M, data.len() as u64 - 2 * M, 2 * M, 0)];
    let p = dir("zones").join("z.aff4");
    std::fs::write(&p, std_disk(&data, Comp::Snappy, 32768, 1024, &ranges, &["http://aff4.org/Schema#UnreadableData", "http://aff4.org/Schema#UnknownData"], "")).unwrap();
    let ev = open(&p);
    assert_eq!(ev.acquisition_errors, vec![(2048, 128)]);
    assert!(ev.warnings.iter().any(|w| w.contains("UNREADABLEDATA")), "{:?}", ev.warnings);
    assert!(ev.warnings.iter().any(|w| w.contains("Acquisition partielle")), "{:?}", ev.warnings);
    let mut b = [0u8; 16];
    ev.source.read_at(M, &mut b).unwrap();
    assert_eq!(&b[..14], b"UNREADABLEDATA");
    // Le motif repart à chaque bloc de 32 Kio (comme Evimetry).
    ev.source.read_at(M + 32768, &mut b[..4]).unwrap();
    assert_eq!(&b[..4], b"UNRE");
    ev.source.read_at(M + 65536, &mut b[..8]).unwrap();
    assert_eq!(&b[..8], b"UNKNOWNU");
    let mut tail = vec![0u8; 4096];
    ev.source.read_at(2 * M, &mut tail).unwrap();
    assert_eq!(tail, data[2 * M as usize..2 * M as usize + 4096]);
    // Les motifs tiennent lieu de données : chaque lecture le signale, pour
    // l'empreinte des fichiers qui s'y trouvent…
    let mut zone = vec![0u8; 2 * M as usize];
    let (_, filled) = oexplore_engine::source::count_filled(|| oexplore_engine::source::read_full(ev.source.as_ref(), 0, &mut zone));
    assert_eq!(filled, M);
    // … mais l'image elle-même est intacte : son empreinte n'en manque pas.
    let h = oexplore_engine::hash::hash_source(ev.source.as_ref(), &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    assert!(h.complete());
    // Zones connues d'avance, sans rien lire : 1 Mio, celles des motifs.
    assert_eq!(ev.source.missing(0, 3 * M), M);
    assert_eq!(ev.source.missing(M + 1000, 10), 10);
    assert_eq!(ev.source.missing(0, M), 0);
    // Pour chaque fichier du volume, ce que dit l'intégrité est ce que constate la lecture.
    let vol = &ev.volumes[0];
    for id in 1..vol.catalog.nodes.len() as u32 {
        if vol.node(id).is_dir {
            continue;
        }
        if let Ok(Some(h)) = oexplore_engine::hash::hash_node(vol, id, &std::sync::atomic::AtomicBool::new(false), &|_, _| {}) {
            assert_eq!(vol.completeness(id).missing, h.missing, "{}", vol.catalog.path(id));
        }
    }
}

#[test]
fn image_repartie_sur_deux_fichiers() {
    let data = fixture("mbr_disk.img");
    let half = (data.len() / 2) as u64;
    let (v1, v2, a, b, img) = ("aff4://vol-a", "aff4://vol-b", "aff4://flux-a", "aff4://flux-b", "aff4://image-r");
    let ranges = map_bytes(&[(0, half, 0, 0), (half, data.len() as u64 - half, 0, 1)]);
    let vol = |me: &str, other: &str, local: &str, remote: &str, map: &str, part: &[u8]| {
        let mut z = Zip::new();
        z.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
        add_stream(&mut z, &member(local), part, 32768, 64, Comp::Snappy, false);
        z.add(&format!("{}/map", member(map)), &ranges, false);
        z.add(&format!("{}/idx", member(map)), format!("{a}\n{b}\n").as_bytes(), false);
        let t = format!(
            "{PREFIXES}<{local}> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 64 ; aff4:compressionMethod <http://code.google.com/p/snappy/> ; aff4:size {} ; aff4:stored <{me}> .\n\
             <{remote}> a aff4:ImageStream ; aff4:stored <{other}> .\n\
             <{map}> a aff4:Map ; aff4:dependentStream <{a}>, <{b}> ; aff4:size {} ; aff4:stored <{me}> .\n\
             <{img}> a aff4:Image, aff4:DiskImage ; aff4:dataStream <{map}> ; aff4:size {} .\n\
             <{me}> a aff4:ZipVolume .\n",
            part.len(),
            data.len(),
            data.len()
        );
        z.add("information.turtle", t.as_bytes(), false);
        z.finish(me)
    };
    let d = dir("repartie");
    std::fs::write(d.join("disque_1.aff4"), vol(v1, v2, a, b, "aff4://carte-a", &data[..half as usize])).unwrap();
    std::fs::write(d.join("disque_2.aff4"), vol(v2, v1, b, a, "aff4://carte-b", &data[half as usize..])).unwrap();
    for f in ["disque_1.aff4", "disque_2.aff4"] {
        let ev = open(&d.join(f));
        assert_eq!(image_sha256(&ev), sha256(&data), "{f}");
        assert!(ev.meta.iter().any(|(k, _)| k == "Volumes du conteneur"));
        all_ok(&verify(&ev));
    }
    // Un volume seul : refusé, avec la raison.
    let seul = dir("repartie-seule");
    std::fs::copy(d.join("disque_1.aff4"), seul.join("disque_1.aff4")).unwrap();
    let e = open_evidence(&seul.join("disque_1.aff4"), &|_, _, _| {}).err().expect("volume manquant");
    let msg = format!("{e:#}");
    assert!(msg.contains("aff4://vol-b") && msg.contains("introuvable"), "{msg}");
}

/// Octets tous différents d'un bloc à l'autre (une altération se localise).
fn unique_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0u64;
    while out.len() < len {
        out.extend_from_slice(&Sha256::digest(i.to_le_bytes()));
        i += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn alteration_detectee_par_les_empreintes() {
    let data = unique_bytes(1 << 20);
    let s = "aff4://flux-1";
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=0\ntool=essai\n", false);
    let blocks = add_stream(&mut z, &member(s), &data, 32768, 1024, Comp::Stored, false);
    z.add(&format!("{}/00000000.blockHash.md5", member(s)), &blocks[0], false);
    let suite = hex(&sha2::Sha512::digest(&blocks[0]));
    let t = format!(
        "{PREFIXES}<{s}> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 1024 ; aff4:compressionMethod aff4:NullCompressor ; aff4:size {} ;\n  aff4:hash \"{}\"^^aff4:MD5 .\n<{s}/blockhash.md5> a aff4:BlockHashes ; aff4:hash \"{suite}\"^^aff4:SHA512 .\n",
        data.len(),
        md5(&data)
    );
    z.add("information.turtle", t.as_bytes(), false);
    let bytes = z.finish("aff4://vol-1");
    let d = dir("alteration");
    let p = d.join("sain.aff4");
    std::fs::write(&p, &bytes).unwrap();
    let ev = open(&p);
    assert_eq!(image_sha256(&ev), sha256(&data));
    all_ok(&verify(&ev));
    // Un octet du bloc n° 5 changé dans le fichier : la preuve est altérée.
    let mut bad = bytes.clone();
    let at = bad.windows(data.len().min(64)).position(|w| w == &data[5 * 32768 + 100..5 * 32768 + 164]).expect("données stockées telles quelles");
    bad[at] ^= 0xFF;
    let q = d.join("altere.aff4");
    std::fs::write(&q, &bad).unwrap();
    let checks = verify(&open(&q));
    let differs = |subject: &str, method: &str| checks.iter().any(|c| c.subject.contains(subject) && c.method == method && c.outcome == Outcome::Differente);
    assert!(differs("contenu", "MD5"), "{checks:#?}");
    assert!(checks.iter().any(|c| c.subject.contains("empreintes par bloc") && c.computed.contains("n° 5")), "bloc altéré non désigné : {checks:#?}");
    assert!(differs("Segments ZIP", "CRC-32"), "{checks:#?}");
}

// ------------------------------------------------------------ anciens formats

#[test]
fn image_anterieure_au_standard() {
    // Evimetry 2.x : espace de noms afflib 2009, `aff4:stream`, `chunk_size`,
    // index `/index` (fin de chaque bloc), carte `aff4:map` qui est l'image,
    // index de carte en fins de ligne Windows, cible 0xFF.
    let data = fixture("fat.img");
    let (s, m) = ("aff4://flux-l", "aff4://carte-l");
    let mut z = Zip::new();
    add_stream(&mut z, &member(s), &data, 32768, 2048, Comp::Snappy, true);
    let len = data.len() as u64;
    z.add(&format!("{}/map", member(m)), &map_bytes(&[(0, 65536, 0, 0), (65536, 32768, 0, 1), (98304, len - 98304, 98304, 0)]), false);
    z.add(&format!("{}/idx", member(m)), format!("{s}\r\nhttp://afflib.org/2009/aff4#FF\r\n").as_bytes(), false);
    let t = format!(
        "@prefix aff4: <http://afflib.org/2009/aff4#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         <{s}> a aff4:stream ; aff4:CompressionMethod <http://code.google.com/p/snappy/> ; aff4:chunk_size \"32768\"^^xsd:int ;\n  aff4:chunks_in_segment \"2048\"^^xsd:int ; aff4:size \"{len}\"^^xsd:long .\n\
         <{m}> a aff4:map, aff4:Image ; aff4:contains <{s}> ; aff4:size \"{len}\"^^xsd:long ; aff4:serial \"VIEUX-1\"^^xsd:string .\n"
    );
    z.add("information.turtle", t.as_bytes(), false);
    let p = dir("prestandard").join("ancien.af4");
    std::fs::write(&p, z.finish("aff4://vol-l")).unwrap();
    let ev = open(&p);
    assert_eq!(ev.format, ImageFormat::Aff4);
    assert!(ev.meta.iter().any(|(k, v)| k == "Conteneur AFF4" && v.contains("antérieur au standard")));
    assert!(ev.meta.iter().any(|(_, v)| v == "VIEUX-1"));
    let mut want = data.clone();
    want[65536..98304].fill(0xFF);
    assert_eq!(image_sha256(&ev), sha256(&want));
}

#[test]
fn carte_et_flux_de_l_ancien_c_aff4() {
    // Sans version.txt ; type `aff4:map` de l'espace standard : position et
    // longueur dans la cible inversées dans chaque entrée ; flux `aff4:image`.
    let data = fixture("fat.img");
    let (s, m) = ("aff4://flux-s", "aff4://carte-s");
    let mut z = Zip::new();
    add_stream(&mut z, &member(s), &data, 32768, 1024, Comp::Zlib, false);
    let len = data.len() as u64;
    // Disque virtuel : la seconde moitié du flux, puis la première.
    let h = len / 2;
    let mut raw = Vec::new();
    for (a, tgt_off, l) in [(0u64, h, len - h), (len - h, 0, h)] {
        raw.extend_from_slice(&a.to_le_bytes());
        raw.extend_from_slice(&tgt_off.to_le_bytes());
        raw.extend_from_slice(&l.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
    }
    z.add(&format!("{}/map", member(m)), &raw, false);
    z.add(&format!("{}/idx", member(m)), s.as_bytes(), false);
    let t = format!(
        "{PREFIXES}<{s}> a aff4:image ; aff4:chunk_size 32768 ; aff4:chunks_per_segment 1024 ; aff4:compression <https://www.ietf.org/rfc/rfc1950.txt> ; aff4:size {len} .\n\
         <{m}> a aff4:map ; aff4:size {len} .\n"
    );
    z.add("information.turtle", t.as_bytes(), false);
    let p = dir("caff4").join("ancien.aff4");
    std::fs::write(&p, z.finish("")).unwrap();
    let ev = open(&p);
    let mut want = data[h as usize..].to_vec();
    want.extend_from_slice(&data[..h as usize]);
    assert_eq!(image_sha256(&ev), sha256(&want));
}

#[test]
fn volume_en_dossier() {
    let data = fixture("fat.img");
    let d = dir("dossier").join("conteneur");
    std::fs::create_dir_all(&d).unwrap();
    // Les mêmes segments qu'une archive, en fichiers.
    let mut z = Zip::new();
    add_stream(&mut z, "aff4%3A%2F%2Fflux-d", &data, 32768, 1024, Comp::Snappy, false);
    let t = format!("{PREFIXES}<aff4://flux-d> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 1024 ; aff4:compressionMethod <http://code.google.com/p/snappy/> ; aff4:size {} .\n", data.len());
    std::fs::write(d.join("information.turtle"), t).unwrap();
    std::fs::write(d.join("container.description"), "aff4://vol-d").unwrap();
    std::fs::create_dir_all(d.join("aff4%3A%2F%2Fflux-d")).unwrap();
    let bytes = z.finish("");
    // Relit l'archive pour en extraire les segments.
    let tmp = dir("dossier-zip").join("z.zip");
    std::fs::write(&tmp, &bytes).unwrap();
    let mut seg = Vec::new();
    let mut f = std::fs::File::open(&tmp).unwrap();
    f.read_to_end(&mut seg).unwrap();
    let mut pos = 0;
    while seg[pos..].starts_with(b"PK\x03\x04") {
        let u16_at = |o: usize| u16::from_le_bytes([seg[o], seg[o + 1]]) as usize;
        let size = u32::from_le_bytes(seg[pos + 18..pos + 22].try_into().unwrap()) as usize;
        let (n, x) = (u16_at(pos + 26), u16_at(pos + 28));
        let name = String::from_utf8_lossy(&seg[pos + 30..pos + 30 + n]).into_owned();
        let start = pos + 30 + n + x;
        std::fs::write(d.join(&name), &seg[start..start + size]).unwrap();
        pos = start + size;
    }
    let ev = open(&d);
    assert_eq!(ev.format, ImageFormat::Aff4);
    assert_eq!(image_sha256(&ev), sha256(&data));
}

#[test]
fn archive_zip_ordinaire_et_faux_aff4() {
    let mut z = Zip::new();
    z.add("lisez-moi.txt", b"rien d'AFF4 ici", false);
    let bytes = z.finish("");
    let d = dir("zip");
    std::fs::write(d.join("a.zip"), &bytes).unwrap();
    assert_eq!(open(&d.join("a.zip")).format, ImageFormat::Raw);
    std::fs::write(d.join("a.aff4"), &bytes).unwrap();
    assert!(open_evidence(&d.join("a.aff4"), &|_, _, _| {}).is_err());
    std::fs::write(d.join("b.aff4"), b"pas une archive").unwrap();
    assert!(open_evidence(&d.join("b.aff4"), &|_, _, _| {}).is_err());
}

// ------------------------------------------------------------ logique et chiffré

/// Conteneur logique comme l'écrit pyaff4 (1.1) : petit fichier en segment
/// compressé, grand fichier en flux d'image, dossier, chemin Windows, dates.
fn logical_container(altered: bool, streamless: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let vol = "aff4://vol-log";
    let note = "Bonjour, ceci est une note.\n".repeat(50).into_bytes();
    let grand: Vec<u8> = (0..3 * 32768 + 1000u32).map(|i| (i * 31 + i / 7) as u8).collect();
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=1\ntool=pyaff4\n", false);
    z.add("container.description", vol.as_bytes(), false);
    let mut t = format!("{PREFIXES}<{vol}//Documents> a aff4:FolderImage, aff4:Image ; aff4:originalFileName \"./Documents/\" ; aff4:lastWritten \"2024-07-01T10:00:00+02:00\"^^xsd:dateTime .\n");
    // Petit fichier : segment nommé d'après l'URN (espaces non échappés en 1.1).
    let note_md5 = if altered { "0".repeat(32) } else { md5(&note) };
    if !streamless {
        z.add("/Documents/Été 2024/note.txt", &note, true);
    }
    t.push_str(&format!(
        "<{vol}//Documents/%C3%89t%C3%A9%202024/note.txt> a aff4:FileImage, aff4:Image, aff4:zip_segment ;\n  aff4:originalFileName \"./Documents/Été 2024/note.txt\"^^xsd:string ; aff4:size {} ;\n  aff4:hash \"{note_md5}\"^^aff4:MD5 ; aff4:birthTime \"2024-07-01T09:00:00.25+02:00\"^^xsd:dateTime ;\n  aff4:lastWritten \"2024-07-02T12:30:00Z\"^^xsd:dateTime ; aff4:lastAccessed \"2024-07-03T08:00:00-05:00\"^^xsd:dateTime ; aff4:recordChanged \"2024-07-02T12:30:01Z\"^^xsd:dateTime .\n",
        note.len()
    ));
    let g = format!("{vol}//C:/Users/%C3%88ve/grand.bin");
    add_stream(&mut z, "/C:/Users/Ève/grand.bin", &grand, 32768, 1024, Comp::Snappy, false);
    t.push_str(&format!(
        "<{g}> a aff4:FileImage, aff4:Image, aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment 1024 ;\n  aff4:compressionMethod <http://code.google.com/p/snappy/> ; aff4:originalFileName \"C:\\\\Users\\\\Ève\\\\grand.bin\" ; aff4:size {} ;\n  aff4:hash \"{}\"^^aff4:SHA1 , \"{}\"^^aff4:SHA256 .\n",
        grand.len(),
        hex(&sha1::Sha1::digest(&grand)),
        sha256(&grand)
    ));
    z.add("information.turtle", t.as_bytes(), true);
    (z.finish(vol), note, grand)
}

#[test]
fn conteneur_logique() {
    let d = dir("logique");
    let (bytes, note, grand) = logical_container(false, false);
    let p = d.join("l.aff4");
    std::fs::write(&p, &bytes).unwrap();
    let ev = open(&p);
    assert_eq!(ev.format, ImageFormat::Aff4Logical);
    assert!(!ev.has_raw_image());
    let v = &ev.volumes[0];
    assert_eq!(v.fs, FsKind::Aff4Logical);
    assert_eq!(node_bytes(v, "/Documents/Été 2024/note.txt"), note);
    assert_eq!(node_bytes(v, "/C:/Users/Ève/grand.bin"), grand);
    let n = v.node(v.catalog.find_path("/Documents/Été 2024/note.txt").unwrap());
    assert_eq!(n.modified, Some(1_719_923_400));
    assert_eq!((n.created, n.nanos[0]), (Some(1_719_817_200), 250_000_000));
    assert_eq!(n.accessed, Some(1_720_011_600));
    assert!(n.changed().is_some());
    let docs = v.node(v.catalog.find_path("/Documents").unwrap());
    assert!(docs.is_dir && docs.modified == Some(1_719_820_800));
    all_ok(&verify(&ev));

    // Empreinte stockée fausse : écart signalé.
    let (bytes, ..) = logical_container(true, false);
    std::fs::write(d.join("altere.aff4"), &bytes).unwrap();
    let checks = verify(&open(&d.join("altere.aff4")));
    assert!(checks.iter().any(|c| c.subject.contains("note.txt") && c.outcome == Outcome::Differente), "{checks:#?}");

    // Contenu absent : non vérifiable, pas « conforme ».
    let (bytes, ..) = logical_container(false, true);
    std::fs::write(d.join("vide.aff4"), &bytes).unwrap();
    let ev = open(&d.join("vide.aff4"));
    let checks = verify(&ev);
    assert!(checks.iter().any(|c| c.subject.contains("note.txt") && matches!(c.outcome, Outcome::NonVerifiable(_))), "{checks:#?}");
    assert!(ev.volumes[0].notes.iter().any(|n| n.contains("sans contenu")));
}

/// Fichier logique dont les segments portent les noms de Magnet AXIOM : le
/// chemin d'origine, une barre oblique inverse, puis le n° (règle de pyaff4,
/// tests/test_axiom.py ; AXIOM n'écrit pas de information.hdt).
fn axiom_container(tool: &str) -> (Vec<u8>, Vec<u8>) {
    let vol = "aff4://vol-axiom";
    let data = unique_bytes(5 * 4096 + 100);
    let mut z = Zip::new();
    z.add("version.txt", format!("major=1\nminor=1\ntool={tool}\n").as_bytes(), false);
    z.add("container.description", vol.as_bytes(), false);
    add_stream_named(&mut z, "C%3A\\Users\\a b\\file.bin\\", &data, 4096, 2, Comp::Zlib, false);
    let t = format!(
        "{PREFIXES}<{vol}//C:/Users/a%20b/file.bin> a aff4:FileImage, aff4:Image, aff4:ImageStream ; aff4:chunkSize 4096 ; aff4:chunksInSegment 2 ;\n  aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> ; aff4:originalPathName \"C:\\\\Users\\\\a b\\\\file.bin\" ; aff4:size {} ;\n  aff4:hash \"{}\"^^aff4:SHA256 .\n",
        data.len(),
        sha256(&data)
    );
    z.add("information.turtle", t.as_bytes(), true);
    (z.finish(vol), data)
}

#[test]
fn segments_nommes_par_magnet_axiom() {
    let d = dir("axiom");
    let (bytes, data) = axiom_container("AXIOMProcess");
    let p = d.join("axiom.aff4");
    std::fs::write(&p, &bytes).unwrap();
    let ev = open(&p);
    assert_eq!(ev.format, ImageFormat::Aff4Logical);
    let v = &ev.volumes[0];
    assert_eq!(node_bytes(v, "/C:/Users/a b/file.bin"), data);
    all_ok(&verify(&ev));

    // Même nommage sous un autre nom d'outil (conteneur réécrit, version.txt
    // modifié) : le contenu présent est lu quand même, il n'est pas déclaré absent.
    let (bytes, _) = axiom_container("autre-outil");
    std::fs::write(d.join("autre.aff4"), &bytes).unwrap();
    let ev = open(&d.join("autre.aff4"));
    assert_eq!(node_bytes(&ev.volumes[0], "/C:/Users/a b/file.bin"), data);
    all_ok(&verify(&ev));
}

/// Conteneur chiffré comme l'écrit pyaff4 : flux AES-XTS (blocs de 512 octets,
/// tweak = n° de bloc), clé enveloppée (RFC 3394) par PBKDF2-HMAC-SHA256.
fn encrypted_container(inner: &[u8], password: &str) -> Vec<u8> {
    let (vol, enc, kb) = ("aff4://vol-chiffre", "aff4://flux-chiffre", "aff4://sac-cles");
    let vek: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let salt = b"sel-de-seize-oct".to_vec();
    let kek = oexplore_engine::cipher::pbkdf2_sha256_cancellable(password.as_bytes(), &salt, 1000, 32, &AtomicBool::new(false)).unwrap();
    // RFC 3394, enveloppe.
    let kc = aes::Aes256::new(GenericArray::from_slice(&kek));
    let mut a = 0xA6A6_A6A6_A6A6_A6A6u64;
    let mut r: Vec<[u8; 8]> = vek.chunks(8).map(|c| c.try_into().unwrap()).collect();
    let n = r.len() as u64;
    for j in 0..6u64 {
        for i in 1..=n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a.to_be_bytes());
            b[8..].copy_from_slice(&r[i as usize - 1]);
            let mut ga = GenericArray::from(b);
            kc.encrypt_block(&mut ga);
            a = u64::from_be_bytes(ga[..8].try_into().unwrap()) ^ (n * j + i);
            r[i as usize - 1].copy_from_slice(&ga[8..]);
        }
    }
    let mut wrapped = a.to_be_bytes().to_vec();
    r.iter().for_each(|x| wrapped.extend_from_slice(x));
    // AES-XTS, chiffrement.
    let k1 = aes::Aes128::new(GenericArray::from_slice(&vek[..16]));
    let k2 = aes::Aes128::new(GenericArray::from_slice(&vek[16..]));
    let mut plain = inner.to_vec();
    plain.resize(inner.len().div_ceil(512) * 512, 0);
    for (u, unit) in plain.chunks_mut(512).enumerate() {
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&(u as u64).to_le_bytes());
        let mut tb = GenericArray::from(t);
        k2.encrypt_block(&mut tb);
        let mut t: [u8; 16] = tb.into();
        for block in unit.chunks_mut(16) {
            let mut b = [0u8; 16];
            for i in 0..16 {
                b[i] = block[i] ^ t[i];
            }
            let mut ga = GenericArray::from(b);
            k1.encrypt_block(&mut ga);
            for i in 0..16 {
                block[i] = ga[i] ^ t[i];
            }
            let carry = t[15] >> 7;
            for i in (1..16).rev() {
                t[i] = t[i] << 1 | t[i - 1] >> 7;
            }
            t[0] = t[0] << 1 ^ if carry != 0 { 0x87 } else { 0 };
        }
    }
    let mut z = Zip::new();
    z.add("version.txt", b"major=1\nminor=2\ntool=pyaff4\n", false);
    z.add("container.description", vol.as_bytes(), false);
    add_stream(&mut z, &member(enc), &plain, 512, 2048, Comp::Stored, false);
    let t = format!(
        "{PREFIXES}<{enc}> a aff4:EncryptedStream ; aff4:chunkSize 512 ; aff4:chunksInSegment 2048 ; aff4:size {} ; aff4:keyBag <{kb}> ; aff4:stored <{vol}> .\n\
         <{kb}> a aff4:PasswordWrappedKeyBag ; aff4:keySizeInBytes 32 ; aff4:iterations 1000 ; aff4:wrappedKey \"{}\"^^xsd:hexBinary ; aff4:salt \"{}\"^^xsd:hexBinary .\n",
        inner.len(),
        hex(&wrapped),
        hex(&salt)
    );
    z.add("information.turtle", t.as_bytes(), false);
    z.finish(vol)
}

#[test]
fn conteneur_chiffre_par_mot_de_passe() {
    let (inner, note, _) = logical_container(false, false);
    let d = dir("chiffre");
    let p = d.join("c.aff4");
    std::fs::write(&p, encrypted_container(&inner, "s3cret Ébène")).unwrap();
    // Sans mot de passe : un volume verrouillé, rien de lisible, rien d'inventé.
    let ev = open(&p);
    assert_eq!(ev.volumes.len(), 1);
    assert!(ev.volumes[0].is_locked());
    assert!(ev.volumes[0].encryption.as_ref().is_some_and(|e| e.certain));
    let checks = verify(&ev);
    assert!(checks.iter().any(|c| matches!(c.outcome, Outcome::NonVerifiable(_)) && c.subject.contains("chiffré")));
    // Mauvais mot de passe : refusé.
    assert!(ev.unlock(0, "faux", &AtomicBool::new(false), &|_, _| {}).is_err());
    // Bon mot de passe : les fichiers, et la vérification du contenu déchiffré.
    let ev2 = ev.unlock(0, "s3cret Ébène", &AtomicBool::new(false), &|_, _| {}).unwrap();
    assert_eq!(node_bytes(&ev2.volumes[0], "/Documents/Été 2024/note.txt"), note);
    let checks = verify(&ev2);
    all_ok(&checks);
    assert!(checks.iter().any(|c| c.subject.contains("Fichiers du conteneur logique")));
    // Mot de passe fourni à l'ouverture (oexplore-cli --mdp).
    let ev3 = open_evidence_with(&p, &["s3cret Ébène".to_string()], &|_, _, _| {}).unwrap();
    assert!(!ev3.volumes[0].is_locked());
    assert_eq!(node_bytes(&ev3.volumes[0], "/Documents/Été 2024/note.txt"), note);
}

// ------------------------------------------------------------ images de référence

/// Images de référence du standard, si leur dossier est indiqué.
fn references() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("OEXPLORE_AFF4_REFERENCES")?);
    p.join("AFF4Std").is_dir().then_some(p)
}

#[test]
fn images_de_reference_du_standard() {
    let Some(r) = references() else {
        eprintln!("OEXPLORE_AFF4_REFERENCES non défini : images de référence non essayées");
        return;
    };
    // MD5 du disque reconstitué. Les images linéaire et répartie viennent du
    // même disque : même empreinte.
    for (f, md5_disk, checks) in [
        ("AFF4Std/Base-Linear.aff4", "dd6dbda282e27fd0d196abd95f5c3e58", 15),
        ("AFF4Std/Base-Linear-AllHashes.aff4", "dd6dbda282e27fd0d196abd95f5c3e58", 24),
        ("AFF4Std/Base-Linear-ReadError.aff4", "ba3645629ace9cba69bd7c3e48f4076b", 15),
        ("AFF4Std/Base-Allocated.aff4", "496f96cc7442428ce28de8a8b9843a9a", 15),
        ("AFF4Std/Striped/Base-Linear_1.aff4", "dd6dbda282e27fd0d196abd95f5c3e58", 29),
        ("AFF4Std/Striped/Base-Linear_2.aff4", "dd6dbda282e27fd0d196abd95f5c3e58", 29),
        // Avant le standard : linearBlockHash porte sur le disque entier, et
        // ne se vérifie qu'avec les motifs d'Evimetry (repris à chaque bloc).
        ("AFF4PreStd/Base-Linear.af4", "d87230b5905109efdf7b0776a37fa6b4", 14),
        ("AFF4PreStd/Base-Linear-ReadError.af4", "9cce0ee068fad126500f1f31ef953742", 14),
        ("AFF4PreStd/Base-Allocated.af4", "bafbcd5ff652a88763f2e8965ccebec5", 14),
    ] {
        let ev = open(&r.join(f));
        assert_eq!(ev.format, ImageFormat::Aff4, "{f}");
        let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
        assert_eq!(h.md5, md5_disk, "{f}");
        assert_eq!(ev.scheme, Scheme::Mbr, "{f}");
        assert_eq!(ev.volumes[0].fs, FsKind::Ntfs, "{f}");
        let c = verify(&ev);
        all_ok(&c);
        assert_eq!(c.len(), checks, "{f} : {c:#?}");
    }
    let ev = open(&r.join("AFF4Std/Base-Linear.aff4"));
    assert!(ev.meta.iter().any(|(k, v)| k == "Numéro de série du disque" && v == "SGAT5060001234"));
    assert!(ev.meta.iter().any(|(k, v)| k == "État de l'acquisition" && v == "Completed Normally"));
    let ev = open(&r.join("AFF4Std/Base-Linear-ReadError.aff4"));
    assert_eq!(ev.acquisition_errors, vec![(30720, 2048), (174080, 2048)]);
    assert!(open(&r.join("AFF4Std/Base-Allocated.aff4")).warnings.iter().any(|w| w.contains("Acquisition partielle")));
    // Image de 9 Eo, creuse : ouverte, et vérifiée sans relire le disque.
    let ev = open(&r.join("Errata/Base-ExabyteSparse.aff4"));
    assert!(ev.source.len() > 1 << 62);
    all_ok(&verify(&ev));
    // Conteneur logique (AFF4-L) : les fichiers extraits sont les originaux.
    let ev = open(&r.join("AFF4-L/deprecated/unicode.aff4"));
    assert_eq!(ev.format, ImageFormat::Aff4Logical);
    let v = &ev.volumes[0];
    let original = std::fs::read(r.join("AFF4Std/Base-Linear.aff4")).unwrap();
    assert_eq!(node_bytes(v, "/test_images/AFF4Std/Base-Linear.aff4"), original);
    all_ok(&verify(&ev));
    // Un volume d'image répartie, seul dans son dossier : refusé.
    let seul = dir("reference-seule");
    std::fs::copy(r.join("AFF4Std/Striped/Base-Linear_1.aff4"), seul.join("Base-Linear_1.aff4")).unwrap();
    assert!(open_evidence(&seul.join("Base-Linear_1.aff4"), &|_, _, _| {}).is_err());
}

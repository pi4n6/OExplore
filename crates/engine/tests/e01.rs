//! Lecteur E01 du moteur (`src/e01.rs`) : ce que l'image dit de son
//! acquisition, le contrôle de chaque bloc, et les séries de segments, entières
//! ou à trous. Une image de référence vient d'ewfacquire ; les autres sont
//! écrites ici, avec de très petits blocs, pour avoir beaucoup de segments.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use oexplore_engine::hash;
use oexplore_engine::source::{open_image, read_full, Opened};

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-e01-{}-{test}", std::process::id()));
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

fn hashes(o: &Opened) -> hash::Hashes {
    hash::hash_source(o.source.as_ref(), &AtomicBool::new(false), &|_, _| {}).unwrap().unwrap()
}

fn all(o: &Opened) -> Vec<u8> {
    let mut v = vec![0xEE; o.source.len() as usize];
    assert_eq!(read_full(o.source.as_ref(), 0, &mut v).unwrap(), v.len());
    v
}

fn meta<'a>(o: &'a Opened, key: &str) -> Option<&'a str> {
    o.meta.iter().find(|m| m.0 == key).map(|m| m.1.as_str())
}

// ------------------------------------------------- image faite par ewfacquire

/// Secteurs vides de `erreurs.Ex01`, que sa table décrit par un motif.
fn blank(name: &str, n: usize) -> bool {
    name.ends_with("Ex01") && (1280..1408).contains(&n)
}

/// Ce que l'image dit de son acquisition, comparé à ewfinfo : champs
/// accentués, secteurs non lus, et dernier bloc, plus court et non compressé.
/// La bibliothèque employée avant perdait les accents, ne lisait pas la liste
/// des secteurs, et déclarait illisibles le dernier bloc d'un E01 et les blocs
/// vides d'un Ex01.
#[test]
fn acquisition_de_reference() {
    for (name, md5, sha1) in [
        ("erreurs.E01", "8132f9bf0d2539712f60bd84bb068b20", "eaff896da219379776dff0144999b8fd505111ca"),
        ("erreurs.Ex01", "8a91f2670acdae24324eb52b4b5086af", "4a7149c3b4fc634300b515da1ea54c25aad2d58b"),
    ] {
        let p = dir("reference").join(name);
        std::fs::write(&p, fixture(name)).unwrap();
        let o = open_image(&p).unwrap();
        for (k, v) in [
            ("Numéro de dossier", "Été 2026"),
            ("Numéro de scellé", "Scellé n° 3"),
            ("Description", "Clé USB trouvée"),
            ("Examinateur", "Gérard Lefèvre"),
            ("Notes", "reçu à 9 h"),
        ] {
            assert_eq!(meta(&o, k), Some(v), "{name}, {k}");
        }
        assert!(meta(&o, "Date d'acquisition").is_some_and(|d| d.starts_with("2026-12-27 ") && d.ends_with(" UTC")), "{:?}", o.meta);
        assert_eq!(o.disk.sector.as_ref().map(|s| s.0), Some(512));
        // ewfinfo : « at sector(s): 960 - 1006 number: 47 ».
        assert_eq!(o.acquisition_errors, [(960, 47)], "{name}");
        assert!(o.warnings.iter().any(|w| w.contains("47 secteur(s)")), "{:?}", o.warnings);
        assert_eq!(o.source.missing(0, o.source.len()), 47 * 512);
        // Tout le reste est là, jusqu'au dernier secteur.
        assert_eq!(o.source.len(), 2096 * 512);
        let data = all(&o);
        for n in (0..960).chain(1007..2096) {
            let want = if blank(name, n) { vec![0; 512] } else { format!("{n:08}").repeat(64).into_bytes() };
            assert!(data[n * 512..][..512] == want, "{name}, secteur {n}");
        }
        let h = hashes(&o);
        assert_eq!((h.md5.as_str(), h.sha1.as_str()), (md5, sha1));
        assert_eq!(o.stored_hashes.iter().map(|s| s.hex.as_str()).collect::<Vec<_>>(), [md5, sha1]);
        assert_eq!((h.missing, o.source.read_errors()), (0, 0));
    }
}

/// Un seul bit changé dans un bloc non compressé : la somme du bloc est la
/// seule à le dire. Il se lisait sans rien signaler.
#[test]
fn un_bit_change_dans_un_bloc_non_compresse() {
    for name in ["erreurs.E01", "erreurs.Ex01"] {
        let p = dir("bit").join(name);
        let mut data = fixture(name);
        let at = data.windows(512).position(|w| w == b"00000213".repeat(64)).unwrap();
        data[at + 300] ^= 1;
        std::fs::write(&p, data).unwrap();
        let o = open_image(&p).unwrap();
        let h = hashes(&o);
        // Le secteur 213 est dans le quatrième bloc de 64 secteurs : lui seul est perdu.
        assert_eq!(h.missing, 64 * 512, "{name}");
        assert_eq!(o.source.read_errors(), 64);
        assert_eq!(o.source.bad_sectors(), (192..256).collect::<Vec<u64>>());
        let read = all(&o);
        assert!(read[192 * 512..256 * 512].iter().all(|&b| b == 0));
        assert_eq!(&read[191 * 512..][..8], b"00000191");
        assert_eq!(&read[256 * 512..][..8], b"00000256");
    }
}

// ----------------------------------------------------------- images écrites ici

fn adler(b: &[u8]) -> u32 {
    let (mut x, mut y) = (1u32, 0u32);
    for &c in b {
        x = (x + c as u32) % 65521;
        y = (y + x) % 65521;
    }
    y << 16 | x
}

fn summed(mut d: Vec<u8>) -> Vec<u8> {
    let s = adler(&d);
    d.extend(s.to_le_bytes());
    d
}

fn section(out: &mut Vec<u8>, kind: &str, data: &[u8]) {
    let pos = out.len() as u64;
    let end = kind == "next" || kind == "done";
    let mut d = kind.as_bytes().to_vec();
    d.resize(16, 0);
    d.extend((if end { pos } else { pos + 76 + data.len() as u64 }).to_le_bytes());
    d.extend((76 + data.len() as u64).to_le_bytes());
    d.resize(72, 0);
    out.extend(summed(d));
    out.extend(data);
}

/// Contenu d'un secteur : son numéro, puis des octets qui en dépendent.
fn sector(n: usize) -> Vec<u8> {
    let mut v = format!("{n:08}").into_bytes();
    v.extend((8..512).map(|i| ((n * 31 + i * i) >> (i % 7)) as u8));
    v
}

/// Disque de `total` secteurs en segments de `per` blocs de deux secteurs, un
/// bloc compressé sur deux. Rend le contenu de chaque segment.
fn segments(total: usize, per: usize) -> Vec<Vec<u8>> {
    let chunks: Vec<Vec<u8>> = (0..total).collect::<Vec<_>>().chunks(2).map(|c| c.iter().flat_map(|&n| sector(n)).collect()).collect();
    let count = chunks.len().div_ceil(per);
    (0..count)
        .map(|s| {
            let mut out = b"EVF\x09\x0d\x0a\xff\x00\x01".to_vec();
            out.extend((s as u16 + 1).to_le_bytes());
            out.extend([0, 0]);
            if s == 0 {
                let mut v = vec![0u8; 1048];
                v[0] = 1;
                for (at, n) in [(4, chunks.len()), (8, 2), (12, 512), (16, total)] {
                    v[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
                }
                section(&mut out, "volume", &summed(v));
            }
            let base = out.len() as u64;
            let (mut data, mut entries) = (Vec::new(), Vec::new());
            for (i, c) in chunks.iter().enumerate().skip(s * per).take(per) {
                let at = 76 + data.len() as u32;
                if i % 2 == 0 {
                    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
                    std::io::Write::write_all(&mut z, c).unwrap();
                    data.extend(z.finish().unwrap());
                    entries.extend((at | 0x8000_0000).to_le_bytes());
                } else {
                    data.extend(summed(c.clone()));
                    entries.extend(at.to_le_bytes());
                }
            }
            section(&mut out, "sectors", &data);
            let mut head = ((entries.len() / 4) as u64).to_le_bytes().to_vec();
            head.extend(base.to_le_bytes());
            head.extend([0; 4]);
            let table = [summed(head), summed(entries)].concat();
            section(&mut out, "table", &table);
            section(&mut out, "table2", &table);
            section(&mut out, if s + 1 == count { "done" } else { "next" }, &[]);
            out
        })
        .collect()
}

/// Extension du segment de rang `n` (à partir de 1), comme l'écrit EnCase.
fn extension(n: usize) -> String {
    if n < 100 {
        return format!("E{n:02}");
    }
    let k = n - 100;
    [b'E' + (k / 676) as u8, b'A' + (k / 26 % 26) as u8, b'A' + (k % 26) as u8].iter().map(|&b| b as char).collect()
}

fn write(d: &Path, all: &[Vec<u8>]) {
    for (i, s) in all.iter().enumerate() {
        std::fs::write(d.join("disque").with_extension(extension(i + 1)), s).unwrap();
    }
}

fn expected(total: usize) -> Vec<u8> {
    (0..total).flat_map(sector).collect()
}

/// Plus de 775 segments : après `.EZZ` vient `.FAA`, qui était ignoré. Et tous
/// ne restent pas ouverts : macOS en refuse plus de 256 par défaut.
#[test]
fn serie_de_800_segments() {
    let d = dir("800");
    write(&d, &segments(1599, 1));
    assert!(d.join("disque.EZZ").is_file() && d.join("disque.FAY").is_file());
    let o = open_image(&d.join("disque.E01")).unwrap();
    assert!(o.warnings.is_empty(), "{:?}", o.warnings);
    assert_eq!(all(&o), expected(1599));
    assert_eq!(hashes(&o).missing, 0);
    #[cfg(target_os = "linux")]
    {
        let open = std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter(|f| std::fs::read_link(f.path()).is_ok_and(|p| p.starts_with(&d))).count();
        assert!((1..=32).contains(&open), "{open} segments ouverts");
    }
    // Choisi par un autre segment, et protégé tout entier.
    let o = open_image(&d.join("disque.FAC")).unwrap();
    assert_eq!(o.source.len(), 1599 * 512);
    assert!(o.warnings.iter().any(|w| w.contains("disque.E01")), "{:?}", o.warnings);
    let files = oexplore_engine::source::evidence_files(&d.join("disque.E01"), oexplore_engine::source::ImageFormat::Ewf);
    assert_eq!(files.len(), 800);
}

/// Un segment absent ou coupé au milieu de la série : ce qui suit reste à sa
/// place, et ce qui manque est dit et compté. Deux trous : rien ne dit plus où
/// est la suite, l'image est refusée.
#[test]
fn trous_dans_la_serie() {
    let (total, want) = (101, expected(101));
    let series = segments(total, 10);
    assert_eq!(series.len(), 6);
    let check = |d: &Path, from: usize, to: usize, why: &str| {
        let o = open_image(&d.join("disque.E01")).unwrap();
        let w = o.warnings.iter().find(|w| w.contains("Image E01 incomplète")).unwrap_or_else(|| panic!("{:?}", o.warnings));
        assert!(w.contains(why), "{w}");
        let data = all(&o);
        assert_eq!(data.len(), want.len());
        assert_eq!(data[..from], want[..from], "avant le trou");
        assert!(data[from..to].iter().all(|&b| b == 0));
        assert!(data[to..] == want[to..], "la suite n'est pas à sa place");
        assert_eq!(o.source.missing(0, o.source.len()), (to - from) as u64);
        let h = hashes(&o);
        assert_eq!((h.missing, o.source.read_errors()), ((to - from) as u64, 0));
    };
    let bytes = 20 * 512; // dix blocs de deux secteurs
    let d = dir("milieu");
    write(&d, &series);
    std::fs::remove_file(d.join("disque.E03")).unwrap();
    check(&d, 2 * bytes, 3 * bytes, "segment n° 3 absent");
    // Coupé au milieu de ses blocs : ses tables sont perdues, donc tous ses blocs.
    std::fs::write(d.join("disque.E03"), &series[2][..3000]).unwrap();
    check(&d, 2 * bytes, 3 * bytes, "disque.E03 finit à l'octet 3000");
    // Table et copie abîmées toutes les deux : leurs blocs sont perdus, eux seuls.
    let tables = |s: &[u8]| -> Vec<usize> { (0..s.len() - 6).filter(|&i| &s[i..i + 5] == b"table" && matches!(s[i + 5], 0 | b'2')).collect() };
    let mut broken = series[2].clone();
    for (i, at) in tables(&series[2]).into_iter().enumerate() {
        broken[at + 76 + i] ^= 0x10; // nombre de blocs, différent dans l'une et l'autre
    }
    std::fs::write(d.join("disque.E03"), &broken).unwrap();
    check(&d, 2 * bytes, 3 * bytes, "table et copie de la table abîmées dans disque.E03");
    // Un décalage abîmé dans la table seule : sa copie le donne, rien ne manque.
    let mut broken = series[2].clone();
    broken[tables(&series[2])[0] + 76 + 24 + 9] ^= 0x10;
    std::fs::write(d.join("disque.E03"), &broken).unwrap();
    let o = open_image(&d.join("disque.E01")).unwrap();
    assert!(all(&o) == want && o.source.missing(0, o.source.len()) == 0);
    // Sous Windows, un fichier effacé tant qu'il est ouvert peut garder son nom.
    drop(o);

    std::fs::remove_file(d.join("disque.E03")).unwrap();
    std::fs::remove_file(d.join("disque.E05")).unwrap();
    let e = open_image(&d.join("disque.E01")).err().expect("deux trous : refusée").to_string();
    assert!(e.contains("plusieurs trous") && e.contains("segment n° 5 absent"), "{e}");
    // La fin de la série, seule absente.
    write(&d, &series[..5]);
    std::fs::remove_file(d.join("disque.E06")).unwrap();
    check(&d, 5 * bytes, want.len(), "segments à partir du n° 6 absents");
}

/// Une altération, où qu'elle tombe dans le fichier, est signalée ou sans effet
/// sur ce qui est lu : jamais un contenu faux rendu pour juste. Chaque octet
/// d'un petit E01, puis des octets répartis dans l'Ex01 de référence.
#[test]
fn aucune_alteration_ne_passe_inapercue() {
    let small = segments(9, 5).remove(0);
    let every: Vec<usize> = (13..small.len()).collect();
    let ex01 = fixture("erreurs.Ex01");
    let end = ex01.len() - 3000; // tables, erreurs, empreintes
    let some: Vec<usize> = (32..end).step_by(9973).chain((end..ex01.len()).step_by(23)).collect();
    let d = dir("alteration");
    for (name, sound, places) in [("disque.E01", small, every), ("erreurs.Ex01", ex01, some)] {
        let p = d.join(name);
        std::fs::write(&p, &sound).unwrap();
        let o = open_image(&p).unwrap();
        let (want, stored, usual) = (all(&o), o.stored_hashes.clone(), o.warnings.len());
        let (mut same, mut told, mut refused) = (0, 0, 0);
        for at in places {
            let mut data = sound.clone();
            data[at] ^= 1 << (at % 8);
            std::fs::write(&p, &data).unwrap();
            let Ok(o) = open_image(&p) else {
                refused += 1;
                continue;
            };
            // Ce que l'image dit d'elle-même est touché : la section est dite abîmée.
            if o.source.len() != want.len() as u64 || o.stored_hashes != stored {
                assert!(o.warnings.len() > usual, "{name}, octet {at} : {:?}", o.warnings);
                told += 1;
                continue;
            }
            let read = all(&o);
            if read == want {
                same += 1;
                continue;
            }
            // Ce qui diffère est lu comme des zéros, et compté.
            let zeros = read.iter().zip(&want).filter(|(a, b)| a != b).all(|(a, _)| *a == 0);
            assert!(zeros && o.source.missing(0, o.source.len()) > 0, "{name}, octet {at} : contenu faux, rien ne le dit ({:?})", o.warnings);
            told += 1;
        }
        assert!(same > 0 && told > 0, "{name} : sans effet {same}, signalées {told}, refusées {refused}");
    }
}

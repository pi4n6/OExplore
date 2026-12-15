//! Tests du moteur qui ne demandent aucune image disque.
//! Les tests de bout en bout s'appuient sur `tests/make_images.sh` (voir le README).

use oexplore_engine::catalog::{bitmap_free_runs, fmt_size, fmt_time, read_runs, Run};
use oexplore_engine::entropy::{classify, Histogram, Verdict};
use oexplore_engine::sig::{identify, Category};
use oexplore_engine::source::ImageSource;

struct Mem(Vec<u8>);
impl ImageSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}

/// Générateur pseudo-aléatoire reproductible (xorshift) : pas de dépendance.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

#[test]
fn signatures() {
    let jpeg = identify(b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01", "jpg");
    assert_eq!(jpeg.type_name(), "JPEG");
    assert_eq!(jpeg.category, Category::Image);
    assert!(jpeg.by_content && !jpeg.mismatch);

    // Un PNG renommé en .txt : type reconnu par le contenu, extension signalée.
    let png = identify(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00", "txt");
    assert_eq!(png.type_name(), "PNG");
    assert!(png.mismatch);

    // Un .xlsx sans signature ZIP : c'est le profil d'un fichier chiffré par rançongiciel.
    let fake = identify(&noise(64), "xlsx");
    assert!(fake.mismatch && !fake.by_content);

    let docx = identify(b"PK\x03\x04\x14\x00\x00\x00\x08\x00[Content_Types].xml....word/document.xml", "docx");
    assert_eq!(docx.type_name(), "Word (DOCX)");
    assert!(!docx.mismatch);

    let zip_protege = identify(b"PK\x03\x04\x14\x00\x01\x00\x08\x00secret.txt........", "zip");
    assert!(zip_protege.encrypted_hint);

    assert_eq!(identify(b"{\"a\": 1}", "json").type_name(), "JSON");
    assert_eq!(identify(b"<!DOCTYPE html><html></html>", "html").type_name(), "HTML");
    // Du texte dans un .csv garde le type annoncé par l'extension, sans alerte.
    let csv = identify(b"nom;taille\na;1\n", "csv");
    assert_eq!(csv.category, Category::Text);
    assert!(!csv.mismatch);
    // Sans contenu lu, seule l'extension parle.
    assert_eq!(identify(&[], "mp4").category, Category::Video);
}

#[test]
fn entropie() {
    let mut random = Histogram::new();
    random.feed(&noise(1 << 20));
    assert!(random.entropy() > 7.99);
    assert!(random.random_like());
    assert_eq!(classify(&random, &identify(&[], ""), false), Verdict::EncryptedProbable);
    // Les mêmes octets derrière une signature de format compressé ne sont pas signalés.
    let zip = identify(b"PK\x03\x04\x14\x00\x00\x00\x08\x00", "zip");
    assert_eq!(classify(&random, &zip, false), Verdict::HighExpected);

    let mut text = Histogram::new();
    text.feed("Le rapport d'expertise est joint au dossier. ".repeat(2000).as_bytes());
    assert!(text.entropy() < 5.0);
    assert_eq!(classify(&text, &identify(b"Le rapport", "txt"), false), Verdict::Low);

    // Distribution parfaitement plate mais régulière : pas de l'aléa.
    let mut counter = Histogram::new();
    counter.feed(&(0..=255u8).cycle().take(1 << 16).collect::<Vec<_>>());
    assert!(!counter.random_like());

    let mut tiny = Histogram::new();
    tiny.feed(&noise(200));
    assert_eq!(classify(&tiny, &identify(&[], ""), false), Verdict::TooSmall);
}

#[test]
fn extents_et_bitmap() {
    let src = Mem((0..=255u8).cycle().take(4096).collect());
    let runs = [
        Run { offset: 512, len: 16, sparse: false },
        Run { offset: 0, len: 8, sparse: true },
        Run { offset: 1024, len: 16, sparse: false },
    ];
    let mut buf = [0xEEu8; 40];
    assert_eq!(read_runs(&src, &runs, 0, &mut buf).unwrap(), 40);
    assert_eq!(buf[0], 0); // 512 % 256
    assert_eq!(&buf[16..24], &[0; 8]); // zone creuse
    assert_eq!(buf[24], 0); // 1024 % 256
    assert_eq!(buf[39], 15);
    // Lecture à cheval sur deux extents
    let mut part = [0u8; 12];
    assert_eq!(read_runs(&src, &runs, 12, &mut part).unwrap(), 12);
    assert_eq!(&part[..4], &[12, 13, 14, 15]);

    // 0b0000_1111 : unités 0-3 occupées, 4-7 libres ; puis un octet libre, un occupé.
    let free = bitmap_free_runs(&[0x0F, 0x00, 0xFF], 24, 4096, 0);
    assert_eq!(free.len(), 1);
    assert_eq!((free[0].offset, free[0].len), (4 * 4096, 12 * 4096));
}

#[test]
fn formats() {
    assert_eq!(fmt_time(0), "1970-01-01 00:00:00");
    assert_eq!(fmt_time(1_794_576_780), "2026-11-13 13:33:00");
    assert_eq!(fmt_time(951_782_400), "2000-02-29 00:00:00"); // jour bissextile
    assert_eq!(fmt_size(512), "512 o");
    assert_eq!(fmt_size(1536), "1,5 Kio");
}

#[test]
fn recherche() {
    use std::sync::atomic::AtomicBool;
    use oexplore_engine::search::{compile, count, scan, Hit, Mode, Query};
    let q = |mode, text: &str, ignore_case, utf16| Query { mode, text: text.to_string(), ignore_case, utf16 };
    let all = |src: &Mem, query: &Query| -> Vec<Hit> {
        let re = compile(query).unwrap();
        let mut hits = Vec::new();
        scan(src, &re, (0, src.len()), &AtomicBool::new(false), &mut |_| {}, &mut |h| {
            hits.push(h);
            true
        })
        .unwrap();
        hits
    };

    // Octets avec joker, écrits avec ou sans espaces.
    let src = Mem(b"....\xFF\xD8\xFF\xE0....\xFF\xD8\xFF\xE1..".to_vec());
    assert_eq!(all(&src, &q(Mode::Bytes, "FF D8 FF ??", false, false)).len(), 2);
    assert_eq!(all(&src, &q(Mode::Bytes, "ffd8ffe1", false, false)), vec![Hit { offset: 12, len: 4 }]);
    assert!(compile(&q(Mode::Bytes, "FF D", false, false)).is_err());
    assert!(compile(&q(Mode::Bytes, "ZZ", false, false)).is_err());

    // Texte : UTF-8 et UTF-16, casse ignorée, accents compris.
    let mut data = b"debut Mot de Passe fin ".to_vec();
    let wide: Vec<u8> = "MOT DE PASSE".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    data.extend_from_slice(&wide);
    data.extend_from_slice("  été  ".as_bytes());
    data.extend("ÉTÉ".encode_utf16().flat_map(|u| u.to_le_bytes()));
    let src = Mem(data);
    assert_eq!(all(&src, &q(Mode::Text, "mot de passe", true, false)).len(), 1);
    assert_eq!(all(&src, &q(Mode::Text, "mot de passe", true, true)).len(), 2);
    assert_eq!(all(&src, &q(Mode::Text, "mot de passe", false, true)).len(), 0);
    assert_eq!(all(&src, &q(Mode::Text, "été", true, true)).len(), 2);

    // Regex sur octets ; un motif pouvant être vide est refusé.
    let src = Mem(b"a@b.fr x jean.dupont@exemple.org\xFF\x00\xFE".to_vec());
    assert_eq!(all(&src, &q(Mode::Regex, r"[\w.]+@[\w.]+\.[a-z]{2,}", false, false)).len(), 2);
    assert_eq!(all(&src, &q(Mode::Regex, r"\xFF.\xFE", false, false)).len(), 1);
    assert!(compile(&q(Mode::Regex, "a*", false, false)).is_err());
    assert!(compile(&q(Mode::Regex, "(", false, false)).is_err());

    // Occurrences à cheval sur une limite de bloc (4 Mio), et sans doublon.
    let mut big = vec![0u8; 9 << 20];
    for pos in [(4usize << 20) - 3, (8 << 20) - 1, 100, (9 << 20) - 6] {
        big[pos..pos + 6].copy_from_slice(b"SECRET");
    }
    let src = Mem(big);
    let hits = all(&src, &q(Mode::Text, "SECRET", false, false));
    assert_eq!(hits.iter().map(|h| h.offset).collect::<Vec<_>>(), vec![100, (4 << 20) - 3, (8 << 20) - 1, (9 << 20) - 6]);
    let re = compile(&q(Mode::Text, "SECRET", false, false)).unwrap();
    assert_eq!(count(&src, &re, 3, &AtomicBool::new(false)).unwrap(), (3, 100));
    // Recherche bornée à une zone
    let mut n = 0;
    scan(&src, &re, (200, 5 << 20), &AtomicBool::new(false), &mut |_| {}, &mut |_| {
        n += 1;
        true
    })
    .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn chiffrement() {
    use oexplore_engine::crypto::{self, EncKind};
    use oexplore_engine::volume::{detect_fs, FsKind};

    // BitLocker To Go se présente comme un volume FAT : l'identifiant à l'octet 424 doit primer.
    let mut togo = vec![0u8; 0x11000];
    togo[0] = 0xEB;
    togo[3..11].copy_from_slice(b"MSWIN4.1");
    togo[11..13].copy_from_slice(&512u16.to_le_bytes());
    togo[13] = 8;
    togo[14] = 32;
    togo[16] = 2;
    togo[32..36].copy_from_slice(&2_000_000u32.to_le_bytes());
    togo[36..40].copy_from_slice(&200u32.to_le_bytes());
    togo[510] = 0x55;
    togo[511] = 0xAA;
    assert_eq!(detect_fs(&Mem(togo.clone())), FsKind::Fat32);
    togo[424..440].copy_from_slice(&[0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01]);
    assert_eq!(detect_fs(&Mem(togo.clone())), FsKind::BitLocker);
    assert_eq!(crypto::inspect_volume(&Mem(togo)).unwrap().kind, EncKind::BitLockerToGo);

    // LUKS1 : chiffrement, taille de clé et emplacements actifs lus dans l'en-tête.
    let mut luks = vec![0u8; 4096];
    luks[..6].copy_from_slice(b"LUKS\xba\xbe");
    luks[7] = 1;
    luks[8..11].copy_from_slice(b"aes");
    luks[40..51].copy_from_slice(b"xts-plain64");
    luks[72..78].copy_from_slice(b"sha256");
    luks[108..112].copy_from_slice(&64u32.to_be_bytes());
    for slot in [0usize, 3] {
        luks[208 + slot * 48..212 + slot * 48].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
    }
    let e = crypto::inspect_volume(&Mem(luks)).unwrap();
    assert_eq!(e.kind, EncKind::Luks1);
    assert!(e.details.iter().any(|(_, v)| v == "aes-xts-plain64, clé de 512 bits"));
    assert!(e.details.iter().any(|(_, v)| v == "2 sur 8"));

    // CoreStorage : « CS » à l'octet 88.
    let mut cs = vec![0u8; 4096];
    cs[8..10].copy_from_slice(&1u16.to_le_bytes());
    cs[88..90].copy_from_slice(b"CS");
    cs[96..100].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(detect_fs(&Mem(cs.clone())), FsKind::CoreStorage);
    assert_eq!(crypto::inspect_volume(&Mem(cs)).unwrap().kind, EncKind::CoreStorage);

    // Chargeur d'amorçage d'un disque système chiffré.
    let mut disk = vec![0u8; 64 * 512];
    disk[0x1B6 - 21..0x1B6].copy_from_slice(b"VeraCrypt Boot Loader");
    assert_eq!(crypto::inspect_disk(&Mem(disk)).unwrap().kind, EncKind::VeraCryptBoot);
    assert!(crypto::inspect_disk(&Mem(vec![0u8; 64 * 512])).is_none());
    assert!(crypto::efi_veracrypt(["/EFI/Microsoft".to_string(), "/EFI/VeraCrypt".to_string()].into_iter()).is_some());

    // Sans signature : aléatoire de bout en bout, ou seulement aux deux emplacements d'en-tête.
    let full = Mem(noise(2 << 20));
    assert_eq!(crypto::inspect_unknown(&full).unwrap().kind, EncKind::RandomLike);
    // Formatage rapide : les zones d'en-tête (128 Kio au début, 128 Kio à la
    // fin : en-têtes et octets aléatoires de remplissage), rien d'autre.
    let mut quick = vec![0u8; 2 << 20];
    quick[..128 << 10].copy_from_slice(&noise(128 << 10));
    let backup = (2 << 20) - (128 << 10);
    quick[backup..].copy_from_slice(&noise(128 << 10));
    assert!(crypto::has_tc_header_layout(&Mem(quick.clone())));
    assert!(crypto::inspect_unknown(&Mem(quick.clone())).is_some());
    assert!(crypto::container_like(&Mem(quick), false, false));
    // Des fichiers compressés aux deux emplacements (partition mal placée,
    // espace non partitionné) : forte entropie, mais pas l'aléatoire d'un
    // chiffrement. Plus aucune présomption ; 512 octets y dépassent 7,2 bits par octet.
    let packed = {
        use std::io::Write;
        let words = ["preuve", "volume", "fichier", "partition", "journal", "registre", "image", "carving"];
        let mut x = 7u32;
        let text: String = (0..400_000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                format!("{} {} ", words[(x >> 16) as usize % words.len()], x % 100_003)
            })
            .collect();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(text.as_bytes()).unwrap();
        let mut v = z.finish().unwrap();
        v.resize(v.len() / 512 * 512, 0);
        v
    };
    assert!(packed.len() >= 1 << 20, "{}", packed.len());
    let mut h = oexplore_engine::entropy::Histogram::new();
    h.feed(&packed[..512]);
    assert!(h.entropy() >= 7.0, "512 octets compressés : {}", h.entropy());
    assert!(!crypto::has_tc_header_layout(&Mem(packed.clone())));
    assert!(crypto::inspect_unknown(&Mem(packed.clone())).is_none());
    assert!(!crypto::container_like(&Mem(packed), false, false));
    // Un volume vide, ou du texte, ne déclenche rien.
    assert!(crypto::inspect_unknown(&Mem(vec![0u8; 2 << 20])).is_none());
    assert!(crypto::inspect_unknown(&Mem("journal système ".repeat(140_000).into_bytes())).is_none());
    // Une taille qui n'est pas un multiple de 512 exclut un conteneur.
    assert!(!crypto::container_like(&Mem(noise(300_000)), true, false));
}

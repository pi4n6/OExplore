//! Essais du moteur de signatures : intégrité de la table, un échantillon par
//! famille de formats, sous-types lus au-delà de l'en-tête, faux positifs sur
//! des octets aléatoires, concordance avec `SIGNATURES.md`.

use super::*;

/// Contenu en mémoire, lisible comme un fichier de la preuve.
struct Mem(Vec<u8>);
impl ImageSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let o = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
}

/// Identification comme le fait le traitement : 4 Kio d'en-tête, le nom, et le contenu entier à portée.
fn ident_file(bytes: &[u8], name: &str) -> Ident {
    let src = Mem(bytes.to_vec());
    let head = &bytes[..bytes.len().min(HEAD)];
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    identify_sample(&Sample::new(head, &ext).with_name(name).with_source(&src))
}

fn name_of(i: &Ident) -> &'static str {
    i.type_name()
}

/// Générateur pseudo-aléatoire déterministe (xorshift).
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

// --------------------------------------------------------------- la table

#[test]
fn table_coherente() {
    let mut seen = std::collections::HashSet::new();
    for t in TYPES {
        assert!(seen.insert(t.name), "nom en double : {}", t.name);
        assert!(!t.name.is_empty());
        if !t.base.is_empty() {
            let p = by_name(t.base).unwrap_or_else(|| panic!("{} : format commun « {} » absent de la table", t.name, t.base));
            assert!(!std::ptr::eq(p, t), "{} : variante d'elle-même", t.name);
            // La chaîne remonte à un format racine en peu d'étapes.
            assert!(t.root().base.is_empty(), "{} : chaîne de variantes trop longue ou circulaire", t.name);
            // Une variante se reconnaît au contenu, au nom, ou se laisse annoncer par l'extension.
            assert!(!t.sigs.is_empty() || t.check.is_some() || !t.names.is_empty() || !t.exts.is_empty(), "{} : variante impossible à reconnaître", t.name);
        }
        for e in t.exts {
            assert!(!e.is_empty() && !e.starts_with('.') && *e == e.to_lowercase(), "{} : extension « {e} »", t.name);
        }
        for n in t.names {
            assert!(*n == n.to_lowercase() && n.matches('*').count() <= 1, "{} : motif de nom « {n} »", t.name);
        }
        for s in t.sigs {
            assert!(!s.is_empty() && s.iter().all(|(_, b)| !b.is_empty()), "{} : signature vide", t.name);
        }
        for d in t.deep {
            assert!(!d.bytes.is_empty() && (d.at < -8 || d.at >= 512), "{} : signature lointaine mal placée", t.name);
        }
    }
    // Les noms que le reste d'OExplore cite doivent exister.
    for n in [
        "JPEG",
        "PNG",
        "GIF",
        "WebP",
        "BMP",
        "TIFF",
        "Icône",
        "HEIF / AVIF",
        "SVG",
        "PDF",
        "RTF",
        "ZIP",
        "7-Zip",
        "gzip",
        "bzip2",
        "XZ",
        "Zstandard",
        "TAR",
        "TAR (ancien format)",
        "Archive ar (paquet Debian)",
        "Paquet RPM",
        "Archive cpio",
        "LZMA",
        "SQLite",
        "Cache de miniatures Windows",
        "Office 97-2003 (OLE)",
        "Word (DOCX)",
        "Excel (XLSX)",
        "PowerPoint (PPTX)",
        "OpenDocument",
        "EPUB",
        "Message Outlook (MSG)",
        "Outlook PST",
        "Outlook OST",
        "Outlook (PST/OST)",
        "Exécutable Windows (PE)",
        "MP3",
        "AAC",
        "MPEG-TS",
        "MP4",
        "QuickTime",
        "M4A",
        "3GP",
        "AVI",
        "WAV",
        "HTML",
        "JSON",
        "Script",
        "Clé ou certificat PEM",
        "Message PGP",
        "Texte",
        "Java (JAR)",
        "Android (APK)",
        "Miniatures Windows (Thumbs.db)",
        "Image ISO 9660",
        "Image disque Apple (DMG)",
        "Disque virtuel VHD",
        "Disque virtuel VHDX",
        "Disque virtuel VMDK",
        "Disque virtuel QCOW",
        "Disque virtuel VDI",
        "Image disque",
        "Disque partitionné (MBR)",
        "Disque partitionné (GPT)",
    ] {
        assert!(by_name(n).is_some(), "type « {n} » absent de la table");
    }
    // Les dossiers de cache et les fichiers retrouvés à leur seul nom ne sont pas des types de fichiers.
    for s in crate::browser::Store::ALL.into_iter().filter(|s| !matches!(s, crate::browser::Store::ChromiumCache | crate::browser::Store::FirefoxCache | crate::browser::Store::NamedFile)) {
        assert!(by_name(s.type_name()).is_some(), "élément de navigation « {} » absent de la table", s.type_name());
    }
}

// ------------------------------------------------------ échantillons simples

#[test]
fn un_echantillon_par_famille() {
    let pad = |mut v: Vec<u8>, n: usize| {
        v.resize(n, 0);
        v
    };
    let at = |n: usize, off: usize, b: &[u8]| {
        let mut v = vec![0u8; n];
        v[off..off + b.len()].copy_from_slice(b);
        v
    };
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("JPEG", b"\xFF\xD8\xFF\xE0\x00\x10JFIF".to_vec(), "jpg"),
        ("PNG Apple (CgBI)", pad(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04CgBI".to_vec(), 64), "png"),
        ("HEIF / AVIF", b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00".to_vec(), "heic"),
        ("Canon RAW 3 (CR3)", b"\x00\x00\x00\x18ftypcrx \x00\x00\x00\x01".to_vec(), "cr3"),
        ("Canon RAW 2 (CR2)", b"II*\x00\x10\x00\x00\x00CR\x02\x00".to_vec(), "cr2"),
        ("JPEG 2000", b"\x00\x00\x00\x0CjP  \r\n\x87\n\x00\x00".to_vec(), "jp2"),
        ("Photoshop", b"8BPS\x00\x01\x00\x00".to_vec(), "psd"),
        ("Matroska / WebM", b"\x1A\x45\xDF\xA3\x01\x00".to_vec(), "mkv"),
        ("Vidéosurveillance Dahua (DAV)", b"DHAV\xfd\x00\x00\x00".to_vec(), "dav"),
        ("Vidéosurveillance Dahua (DAV)", pad(b"DAHUA".to_vec(), 64), "dav"),
        ("MXF", b"\x06\x0E\x2B\x34\x02\x05\x01\x01\x0D\x01\x02\x01\x01\x02\x04\x00".to_vec(), "mxf"),
        ("Vidéo DV", { let mut v = vec![0u8; 96]; v[..4].copy_from_slice(b"\x1F\x07\x00\xBF"); v[80..83].copy_from_slice(&[0x3F, 0x07, 0x00]); v }, "dv"),
        ("Vidéosurveillance Hikvision", b"IMKH\x01\x01\x00\x00".to_vec(), "mp4"),
        ("Audio SILK", b"\x02#!SILK_V3\x0c\x00".to_vec(), "silk"),
        ("Core Audio (CAF)", b"caff\x00\x01\x00\x00".to_vec(), "caf"),
        ("PDF", pad(b"\x00\x00junk%PDF-1.7\n".to_vec(), 64), "pdf"),
        ("OneNote", b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3".to_vec(), "one"),
        ("Dessin AutoCAD (DWG)", b"AC1032\x00\x00".to_vec(), "dwg"),
        ("Outlook Express (DBX)", b"\xCF\xAD\x12\xFE\xC5\xFD\x74\x6F".to_vec(), "dbx"),
        ("Journal d'événements (EVTX)", b"ElfFile\x00".to_vec(), "evtx"),
        ("Journal d'événements ancien (EVT)", b"\x30\x00\x00\x00LfLe\x01\x00\x00\x00".to_vec(), "evt"),
        ("Prefetch", b"\x1E\x00\x00\x00SCCA".to_vec(), "pf"),
        ("Raccourci Windows", b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00".to_vec(), "lnk"),
        ("Cache bitmap RDP", b"RDP8bmp\x00\x06\x00".to_vec(), "bin"),
        ("Journal OneDrive (ODL)", b"EBFGONED\x03\x00".to_vec(), "odl"),
        ("Journal systemd (journald)", b"LPKSHHRH\x00\x00".to_vec(), "journal"),
        ("Liste de propriétés binaire (bplist)", b"bplist00\xd1\x01\x02".to_vec(), "plist"),
        ("Archive NSKeyedArchiver (plist)", b"bplist00\xd4\x01\x02\x03\x04X$versionY$archiverT$topX$objects".to_vec(), "plist"),
        ("Réglages de dossier Finder (.DS_Store)", b"\x00\x00\x00\x01Bud1\x00\x00".to_vec(), ""),
        ("Journal unifié Apple (tracev3)", b"\x00\x10\x00\x00\x11\x00\x00\x00\xD0\x00".to_vec(), "tracev3"),
        ("Flux Biome (SEGB)", at(64, 52, b"SEGB"), ""),
        ("Index Spotlight (store.db)", b"8tsd\x00\x00\x01\x00".to_vec(), "db"),
        ("XML binaire Android (ABX)", b"ABX\x00\x10\x00".to_vec(), "xml"),
        ("XML compilé Android (AXML)", b"\x03\x00\x08\x00\x40\x02\x00\x00\x01\x00\x1C\x00".to_vec(), "xml"),
        ("Sauvegarde Android (adb backup)", b"ANDROID BACKUP\n5\n1\nnone\n".to_vec(), "ab"),
        ("Image d'amorçage Android (boot.img)", b"ANDROID!\x00\x00".to_vec(), "img"),
        ("Image clairsemée Android (sparse)", b"\x3A\xFF\x26\xED\x01\x00".to_vec(), "img"),
        ("Dalvik (DEX)", b"dex\n035\x00\x00\x00".to_vec(), "dex"),
        ("Extension Chrome (CRX)", b"Cr24\x03\x00\x00\x00".to_vec(), "crx"),
        ("LZ4", b"\x04\x22\x4D\x18\x64\x40".to_vec(), "lz4"),
        ("LZFSE (Apple)", b"bvx2\x00\x10".to_vec(), "lzfse"),
        ("Image Windows (WIM, ESD)", b"MSWIM\x00\x00\x00\xD0\x00".to_vec(), "wim"),
        ("Archive XAR (paquet macOS)", b"xar!\x00\x1C\x00\x01".to_vec(), "pkg"),
        ("Exécutable ELF", b"\x7FELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00".to_vec(), "so"),
        ("Vidage mémoire ELF (core)", b"\x7FELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00".to_vec(), ""),
        ("Application AppImage", b"\x7FELF\x02\x01\x01\x00AI\x02\x00\x00\x00\x00\x00\x02\x00".to_vec(), "appimage"),
        ("Exécutable Mach-O universel", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x02\x01\x00\x00\x07".to_vec(), ""),
        ("Classe Java", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34\x00\x10".to_vec(), "class"),
        ("WebAssembly", b"\x00asm\x01\x00\x00\x00".to_vec(), "wasm"),
        ("Journal WAL SQLite (-wal)", b"\x37\x7F\x06\x82\x00\x2D\xE2\x18".to_vec(), ""),
        ("Base ESE", b"\x00\x00\x00\x00\xEF\xCD\xAB\x89\x20\x06".to_vec(), "edb"),
        ("Base Realm", at(64, 16, b"T-DB\x16\x16"), "realm"),
        ("Capture réseau (PCAPNG)", b"\x0A\x0D\x0D\x0A\x1C\x00\x00\x00\x4D\x3C\x2B\x1A".to_vec(), "pcapng"),
        ("Image disque EnCase (E01, Ex01)", b"EVF\x09\x0D\x0A\xFF\x00\x01".to_vec(), "e01"),
        ("Disque virtuel VHDX", b"vhdxfile\x00\x00".to_vec(), "vhdx"),
        ("Disque virtuel VDI", at(80, 64, b"\x7F\x10\xDA\xBE"), "vdi"),
        ("Volume LUKS", b"LUKS\xBA\xBE\x00\x02".to_vec(), ""),
        ("KeePass (KDBX)", b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5".to_vec(), "kdbx"),
        ("Trousseau Apple (keychain)", b"kych\x00\x01\x00\x00".to_vec(), "keychain"),
        ("Clé privée OpenSSH", b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl".to_vec(), ""),
        ("Certificat X.509 (PEM)", b"-----BEGIN CERTIFICATE-----\nMIIB".to_vec(), "crt"),
        ("Clé publique SSH", b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@host\n".to_vec(), "pub"),
        ("Vidage mémoire Windows (complet ou noyau)", b"PAGEDU64\x0F\x00".to_vec(), "dmp"),
        ("Minividage Windows (minidump)", b"MDMP\x93\xA7\x00\x00".to_vec(), "dmp"),
        ("Mémoire vive LiME", b"EMiL\x01\x00\x00\x00".to_vec(), "lime"),
        ("Fichier d'hibernation Windows", b"HIBR\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00".to_vec(), "sys"),
    ];
    for (want, bytes, ext) in cases {
        let id = identify(&bytes, ext);
        assert_eq!(name_of(&id), want, "échantillon {want} ({bytes:02X?})");
        assert!(id.by_content, "{want} : reconnu au contenu");
        assert!(!id.mismatch, "{want} : l'extension .{ext} lui convient");
    }
}

#[test]
fn structures_qui_confirment_les_signatures_courtes() {
    // PE : l'en-tête désigné par e_lfanew ; sans lui, un simple « MZ » reste MS-DOS.
    let mut pe = vec![0u8; 512];
    pe[..2].copy_from_slice(b"MZ");
    pe[2..10].copy_from_slice(b"\x90\x00\x03\x00\x00\x00\x04\x00");
    pe[0x0C..0x0E].copy_from_slice(&0xFFFFu16.to_le_bytes());
    pe[0x18] = 0x40;
    pe[0x3C] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x20Bu16.to_le_bytes());
    let set = |pe: &mut Vec<u8>, chars: u16, subsystem: u16| {
        pe[0x80 + 22..0x80 + 24].copy_from_slice(&chars.to_le_bytes());
        pe[0x80 + 24 + 68..0x80 + 24 + 70].copy_from_slice(&subsystem.to_le_bytes());
    };
    set(&mut pe, 0x0022, 2);
    assert_eq!(identify(&pe, "exe").type_name(), "Exécutable Windows (PE)");
    set(&mut pe, 0x2022, 2);
    assert_eq!(identify(&pe, "dll").type_name(), "Bibliothèque Windows (DLL)");
    assert!(!identify(&pe, "exe").mismatch, "une DLL nommée .exe reste un PE");
    set(&mut pe, 0x0022, 1);
    assert_eq!(identify(&pe, "sys").type_name(), "Pilote Windows (PE natif)");
    set(&mut pe, 0x0022, 10);
    assert_eq!(identify(&pe, "efi").type_name(), "Application UEFI (PE)");
    set(&mut pe, 0x0022, 2);
    pe[0x80 + 24 + 108..0x80 + 24 + 112].copy_from_slice(&16u32.to_le_bytes());
    pe[0x80 + 24 + 112 + 14 * 8] = 0x08;
    assert_eq!(identify(&pe, "exe").type_name(), "Assembly .NET (PE)");
    let mut dos = pe.clone();
    dos[0x80..0x84].copy_from_slice(b"XXXX");
    assert_eq!(identify(&dos, "exe").type_name(), "Exécutable MS-DOS ou Windows 16 bits (MZ)");
    assert!(!identify(&dos, "exe").mismatch);
    // « MZ » au début d'un texte n'est rien de tout cela.
    assert_eq!(identify(b"MZ est une abreviation\n", "txt").type_name(), "Texte");

    // BMP : la taille de l'en-tête d'information.
    let mut bmp = vec![0u8; 64];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&64u32.to_le_bytes());
    bmp[14] = 40;
    assert_eq!(identify(&bmp, "bmp").type_name(), "BMP");
    bmp[14] = 41;
    assert_ne!(identify(&bmp, "").type_name(), "BMP");

    // MP3 : deux trames qui se suivent ; une synchronisation isolée ne suffit pas.
    let frame = |v: &mut Vec<u8>| {
        v.extend_from_slice(b"\xFF\xFB\x90\x64");
        v.resize(v.len() + 413, 0x55);
    };
    let mut mp3 = Vec::new();
    for _ in 0..4 {
        frame(&mut mp3);
    }
    assert_eq!(identify(&mp3, "mp3").type_name(), "MP3");
    let mut faux = mp3.clone();
    faux[417] = 0x00;
    assert_ne!(identify(&faux, "").type_name(), "MP3");

    // TAR d'avant POSIX : la somme de contrôle de l'en-tête.
    let mut tar = vec![0u8; 1024];
    tar[..5].copy_from_slice(b"a.txt");
    tar[100..108].copy_from_slice(b"0000644\0");
    tar[124..136].copy_from_slice(b"00000000005\0");
    tar[156] = b'0';
    let sum: u32 = tar[..512].iter().enumerate().map(|(i, &c)| if (148..156).contains(&i) { 32 } else { c as u32 }).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    assert_eq!(identify(&tar, "tar").type_name(), "TAR (ancien format)");
    assert!(!identify(&tar, "tar").mismatch);

    // H.264 brut : jeu de paramètres d'un profil connu, puis un autre code de début.
    let h264 = b"\x00\x00\x00\x01\x67\x64\x00\x1F\xAC\xD9\x40\x50\x05\xBB\x01\x10\x00\x00\x00\x01\x68\xEB\xE3\xCB";
    assert_eq!(identify(h264, "h264").type_name(), "Flux vidéo H.264 brut");
    assert_ne!(identify(b"\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07", "").type_name(), "Flux vidéo H.264 brut");
    // MPEG-4 Part 2 brut : VOS puis objet visuel, ou objet vidéo puis VOL.
    let m4v = b"\x00\x00\x01\xB0\x01\x00\x00\x01\xB5\x89\x13\x00\x00\x01\x00\x00\x00\x01\x20";
    assert_eq!(identify(m4v, "m4v").type_name(), "Flux vidéo MPEG-4 Part 2 brut");
    assert_eq!(identify(&m4v[13..], "cmp").type_name(), "Flux vidéo MPEG-4 Part 2 brut");
    assert_ne!(identify(b"\x00\x00\x01\xB0\x01\x02\x03\x04\x05\x06", "").type_name(), "Flux vidéo MPEG-4 Part 2 brut");

    // DER : certificat, PKCS#12, PKCS#7 ; un « 0 » de texte n'en est pas un.
    let cert = b"\x30\x82\x03\x0A\x30\x82\x01\xF2\xA0\x03\x02\x01\x02\x02\x10";
    assert_eq!(identify(cert, "cer").type_name(), "Certificat X.509 (DER)");
    let p12 = b"\x30\x82\x0A\x01\x02\x01\x03\x30\x82\x09\xC7\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01\xA0";
    assert_eq!(identify(p12, "pfx").type_name(), "Magasin de clés PKCS#12 (PFX)");
    let p7 = b"\x30\x82\x05\x00\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x02\xA0\x82";
    assert_eq!(identify(p7, "cat").type_name(), "Signature PKCS#7 (catalogue, Authenticode)");
    assert_eq!(identify(b"0123;456\n789;0\n", "csv").type_name(), "Texte");

    // Ruche de registre : version, puis son nom interne.
    let mut hive = vec![0u8; 512];
    hive[..4].copy_from_slice(b"regf");
    hive[0x14] = 1;
    hive[0x18] = 5;
    let name = utf16("emRoot\\System32\\Config\\SAM");
    hive[0x30..0x30 + name.len()].copy_from_slice(&name);
    assert_eq!(identify(&hive, "").type_name(), "Ruche SAM");
    hive[0x1C] = 2;
    assert_eq!(identify(&hive, "log1").type_name(), "Journal de transactions de ruche");
    assert_eq!(identify(b"regf est un mot\n", "").type_name(), "Texte");

    // Corbeille : $I de Windows 10 (version 2), taille cohérente avec le chemin.
    let path = utf16("C:\\a.txt\0");
    let mut i2 = Vec::new();
    i2.extend_from_slice(&2u64.to_le_bytes());
    i2.extend_from_slice(&1234u64.to_le_bytes());
    i2.extend_from_slice(&0x01D9_0000_0000_0000u64.to_le_bytes());
    i2.extend_from_slice(&((path.len() / 2) as u32).to_le_bytes());
    i2.extend_from_slice(&path);
    assert_eq!(ident_file(&i2, "$IAB12CD.txt").type_name(), "Corbeille : fichier $I");
    let mut tronque = i2.clone();
    tronque.push(0);
    assert_ne!(ident_file(&tronque, "x.bin").type_name(), "Corbeille : fichier $I");
}

// ----------------------------------------------- au-delà de l'en-tête

/// Archive ZIP minimale, entrées stockées ; la première est assez grosse pour
/// repousser les suivantes au-delà des 4 Kio d'en-tête.
fn zip_with(entries: &[(&str, usize)]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, size) in entries {
        let off = out.len() as u32;
        let mut local = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
        local.extend_from_slice(&[0; 4]);
        local.extend_from_slice(&[0; 4]);
        local.extend_from_slice(&(*size as u32).to_le_bytes());
        local.extend_from_slice(&(*size as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&[0, 0]);
        local.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&local);
        out.resize(out.len() + size, b'x');
        let mut c = b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00".to_vec();
        c.extend_from_slice(&[0; 8]);
        c.extend_from_slice(&(*size as u32).to_le_bytes());
        c.extend_from_slice(&(*size as u32).to_le_bytes());
        c.extend_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(&[0; 12]);
        c.extend_from_slice(&off.to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        central.extend_from_slice(&c);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00");
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

#[test]
fn zip_precise_par_son_repertoire_central() {
    let docx = zip_with(&[("[Content_Types].xml", 6000), ("word/document.xml", 10)]);
    // L'en-tête seul ne voit que [Content_Types].xml : l'extension tranche, faute de mieux.
    assert_eq!(identify(&docx[..4096], "docx").type_name(), "Word (DOCX)");
    assert_eq!(identify(&docx[..4096], "zip").type_name(), "ZIP");
    // Avec le contenu, le répertoire central le dit, quelle que soit l'extension.
    let id = ident_file(&docx, "rapport.zip");
    assert_eq!(id.type_name(), "Word (DOCX)");
    assert!(!id.mismatch, "un DOCX nommé .zip n'est pas trompeur");
    let id = ident_file(&docx, "rapport.xlsx");
    assert_eq!(id.type_name(), "Word (DOCX)");
    assert!(id.mismatch, "un DOCX nommé .xlsx est signalé");
    // Un ZIP ordinaire nommé .docx : le répertoire complet ne montre pas de document Word.
    let plain = zip_with(&[("a.txt", 6000), ("b.txt", 10)]);
    assert_eq!(ident_file(&plain, "faux.docx").type_name(), "ZIP");
    assert_eq!(ident_file(&zip_with(&[("Payload/App.app/Info.plist", 10)]), "a.ipa").type_name(), "Application iOS (IPA)");
    assert_eq!(ident_file(&zip_with(&[("information.turtle", 10), ("container.description", 5)]), "x.aff4").type_name(), "Image disque AFF4");
    let apk = zip_with(&[("META-INF/MANIFEST.MF", 5000), ("AndroidManifest.xml", 10)]);
    assert_eq!(ident_file(&apk, "base.apk").type_name(), "Android (APK)");
}

/// Fichier OLE minimal : en-tête, table d'allocation (secteur 0), répertoire (secteur 1).
fn ole_with(streams: &[&str], root_clsid: [u8; 16]) -> Vec<u8> {
    let mut f = vec![0u8; 512 * 3];
    f[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    f[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes());
    f[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
    f[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
    f[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
    f[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
    f[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    f[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
    f[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
    f[0x3C..0x40].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    f[0x44..0x48].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 0..109 {
        let v: u32 = if i == 0 { 0 } else { 0xFFFF_FFFF };
        f[0x4C + i * 4..0x50 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    let fat = 512;
    for i in 0..128 {
        let v: u32 = match i {
            0 => 0xFFFF_FFFD,
            1 => 0xFFFF_FFFE,
            _ => 0xFFFF_FFFF,
        };
        f[fat + i * 4..fat + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let dir = 1024;
    let mut put = |k: usize, name: &str, kind: u8| {
        let e = dir + k * 128;
        let n = utf16(name);
        f[e..e + n.len()].copy_from_slice(&n);
        f[e + 0x40..e + 0x42].copy_from_slice(&((n.len() + 2) as u16).to_le_bytes());
        f[e + 0x42] = kind;
    };
    put(0, "Root Entry", 5);
    for (k, s) in streams.iter().enumerate().take(3) {
        put(k + 1, s, 2);
    }
    f[dir + 0x50..dir + 0x60].copy_from_slice(&root_clsid);
    f
}

#[test]
fn ole_precise_par_son_repertoire() {
    let doc = ole_with(&["1Table", "WordDocument"], [0; 16]);
    // En-tête seul (512 octets) : le répertoire est hors de portée, l'extension supplée.
    assert_eq!(identify(&doc[..512], "doc").type_name(), "Word 97-2003");
    assert_eq!(identify(&doc[..512], "xls").type_name(), "Excel 97-2003");
    // Contenu entier : le répertoire tranche.
    assert_eq!(ident_file(&doc, "lettre.doc").type_name(), "Word 97-2003");
    let id = ident_file(&doc, "lettre.xls");
    assert_eq!(id.type_name(), "Word 97-2003");
    assert!(id.mismatch, "un document Word nommé .xls est signalé");
    assert_eq!(ident_file(&ole_with(&["Workbook"], [0; 16]), "a.xls").type_name(), "Excel 97-2003");
    assert_eq!(ident_file(&ole_with(&["__substg1.0_0037001F", "__properties_version1.0"], [0; 16]), "m.msg").type_name(), "Message Outlook (MSG)");
    assert_eq!(ident_file(&ole_with(&["DestList", "1"], [0; 16]), "5f7b5f1e01b83767.automaticDestinations-ms").type_name(), "Liste de raccourcis (Jump List)");
    assert_eq!(ident_file(&ole_with(&["Catalog", "1"], [0; 16]), "Thumbs.db").type_name(), "Miniatures Windows (Thumbs.db)");
    let enc = ident_file(&ole_with(&["EncryptionInfo", "EncryptedPackage"], [0; 16]), "secret.docx");
    assert_eq!(enc.type_name(), "Document Office protégé par mot de passe");
    assert!(enc.encrypted_hint && !enc.mismatch, "un DOCX chiffré est un fichier OLE, sans incohérence");
    let msi = *b"\x84\x10\x0C\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46";
    assert_eq!(ident_file(&ole_with(&["\u{4840}\u{3f3f}"], msi), "setup.msi").type_name(), "Installateur Windows (MSI, MSP, MST)");
    // Rien de connu : l'OLE générique, sans incohérence pour une extension de la famille.
    let other = ident_file(&ole_with(&["Inconnu"], [0; 16]), "a.doc");
    assert_eq!(other.type_name(), "Office 97-2003 (OLE)");
    assert!(!other.mismatch);
}

#[test]
fn sqlite_precise_par_son_schema() {
    let mut db = vec![0u8; 8192];
    db[..16].copy_from_slice(b"SQLite format 3\x00");
    db[16..18].copy_from_slice(&4096u16.to_be_bytes());
    db[100] = 0x0D;
    let sql = b"CREATE TABLE chat_message_join (chat_id INTEGER) CREATE TABLE handle (ROWID INTEGER) CREATE TABLE \"message\" (ROWID INTEGER)";
    db[3000..3000 + sql.len()].copy_from_slice(sql);
    assert_eq!(identify(&db[..4096], "db").type_name(), "Messages Apple (sms.db, chat.db)");
    // Au nom, quand le schéma n'en dit rien.
    let mut empty = db.clone();
    empty[3000..3000 + sql.len()].fill(0);
    assert_eq!(ident_file(&empty, "mmssms.db").type_name(), "SMS et MMS Android (mmssms.db)");
    assert_eq!(ident_file(&empty, "autre.db").type_name(), "SQLite");
    assert!(!ident_file(&empty, "autre.db").mismatch);
}

#[test]
fn signatures_lointaines() {
    // ISO 9660 : le descripteur du secteur 16, même derrière une table de partitions (ISO hybride).
    let mut iso = vec![0u8; 0x9000];
    iso[0x8000..0x8006].copy_from_slice(b"\x01CD001");
    assert_eq!(ident_file(&iso, "disque.iso").type_name(), "Image ISO 9660");
    iso[446] = 0x80;
    iso[446 + 4] = 0x17;
    iso[446 + 8] = 1;
    iso[446 + 12] = 0x40;
    iso[510] = 0x55;
    iso[511] = 0xAA;
    assert_eq!(identify(&iso[..4096], "").type_name(), "Disque partitionné (MBR)");
    assert_eq!(ident_file(&iso, "hybride.iso").type_name(), "Image ISO 9660");
    // Sans lecture possible, un .iso n'est pas déclaré trompeur.
    assert!(!identify(&iso[..4096], "iso").mismatch);
    // VHD fixe : un disque brut et son pied « conectix ».
    let mut vhd = iso[..4096].to_vec();
    vhd.resize(64 * 1024, 0);
    let foot = vhd.len() - 512;
    vhd[foot..foot + 8].copy_from_slice(b"conectix");
    assert_eq!(ident_file(&vhd, "fixe.vhd").type_name(), "Disque virtuel VHD");
    // DMG : des données compressées, puis le pied « koly ».
    let mut dmg = b"BZh91AY&SY".to_vec();
    dmg.resize(32 * 1024, 7);
    let foot = dmg.len() - 512;
    dmg[foot..foot + 4].copy_from_slice(b"koly");
    assert_eq!(ident_file(&dmg, "app.dmg").type_name(), "Image disque Apple (DMG)");
    // Btrfs : le super-bloc à 64 Kio.
    let mut btrfs = vec![0u8; 0x11000];
    btrfs[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    assert_eq!(ident_file(&btrfs, "").type_name(), "Volume Btrfs");
}

#[test]
fn textes_et_noms() {
    let mut reg = b"\xFF\xFE".to_vec();
    reg.extend(utf16("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software]\r\n"));
    assert_eq!(identify(&reg, "reg").type_name(), "Export de registre (.reg)");
    let plist = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\">\n<plist version=\"1.0\"><dict/></plist>";
    assert_eq!(identify(plist, "plist").type_name(), "Liste de propriétés XML (plist)");
    assert_eq!(identify_named(b"[ZoneTransfer]\r\nZoneId=3\r\n", "setup.exe:Zone.Identifier", "identifier").type_name(), "Marque de provenance (Zone.Identifier)");
    assert_eq!(identify_named(b"root:x:0:0:root:/root:/bin/bash\n", "passwd", "").type_name(), "Comptes Unix (passwd, shadow, group)");
    assert_eq!(identify_named(b"ls -la\ncd /tmp\n", ".bash_history", "").type_name(), "Historique du shell");
    assert_eq!(identify(b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jean\r\nEND:VCARD\r\n", "vcf").type_name(), "Contact vCard");
    // Un texte reste du texte, même nommé comme un artefact binaire, et sans alerte :
    // « default » ou « system » se rencontrent aussi hors de Windows.
    assert_eq!(identify_named(b"ceci n'est pas un journal\n", "wtmp", "").type_name(), "Texte");
    let conf = identify_named(b"server {\n  listen 80 default_server;\n}\n", "default", "");
    assert_eq!(conf.type_name(), "Texte");
    assert!(!conf.mismatch);
    // Artefacts sans signature : le nom seul, sans fausse alerte.
    let page = identify_named(&noise(4096, 7), "pagefile.sys", "sys");
    assert_eq!(page.type_name(), "Fichier d'échange Windows (pagefile.sys)");
    assert!(!page.by_content && !page.mismatch);
    let user = identify_named(&noise(4096, 9), "NTUSER.DAT", "dat");
    assert_eq!(user.type_name(), "Ruche utilisateur (NTUSER.DAT)");
    assert!(user.mismatch, "une ruche NTUSER.DAT sans sa signature est signalée");
    // Un nom trop commun ne fait pas une ruche : le curseur « default » d'un thème X11.
    let cursor = identify_named(b"Xcur\x10\x00\x00\x00\x00\x00\x01\x00", "default", "");
    assert_eq!(cursor.type_name(), "Curseur X11 (Xcursor)");
    assert!(!cursor.mismatch);
    assert!(!identify_named(&noise(4096, 3), "default", "").mismatch);
    // Liste de certificats commentée, gabarit gettext : du texte, sans alerte.
    assert!(!identify(b"## Bundle of CA Root Certificates\n##\n-----BEGIN CERTIFICATE-----\n", "crt").mismatch);
    assert!(!identify(b"msgid \"\"\nmsgstr \"\"\n", "pot").mismatch);
}

#[test]
fn extensions_coherentes_ou_non() {
    // Document Word renommé en texte : signalé.
    let docx = b"PK\x03\x04\x14\x00\x00\x00\x08\x00[Content_Types].xml....word/document.xml";
    assert!(identify(docx, "txt").mismatch);
    // Texte nommé .docx : signalé aussi (signature attendue absente).
    let t = identify(b"Ceci est un simple texte, pas un document.\n", "docx");
    assert!(t.mismatch);
    // Une image Android .img, un .ts de code, une vidéo .ts : rien à signaler.
    assert!(!identify(b"ANDROID!\x00\x00\x00\x00", "img").mismatch);
    assert!(!identify(b"export const a: number = 1;\n", "ts").mismatch);
    let ts: Vec<u8> = (0..3)
        .flat_map(|_| {
            let mut p = vec![0u8; 188];
            p[0] = 0x47;
            p
        })
        .collect();
    assert!(!identify(&ts, "ts").mismatch);
    // Une illustration Adobe (.ai) est un PDF.
    assert!(!identify(b"%PDF-1.6\n%\xE2\xE3", "ai").mismatch);
}

#[test]
fn peu_de_faux_positifs_sur_du_bruit() {
    let mut hits: std::collections::BTreeMap<&str, usize> = Default::default();
    let n = 20_000;
    for i in 0..n {
        let b = noise(4096, 0x9E37_79B9_7F4A_7C15 ^ i as u64);
        let id = identify(&b, "");
        if id.by_content {
            *hits.entry(id.type_name()).or_default() += 1;
        }
    }
    let total: usize = hits.values().sum();
    eprintln!("faux positifs sur {n} blocs aléatoires : {total} {hits:?}");
    assert!(total * 2000 <= n, "trop de faux positifs sur des octets aléatoires : {hits:?}");
    // Et rien sur des zéros, ni sur un bloc d'octets 0xFF.
    assert!(!identify(&[0u8; 4096], "").by_content);
    assert!(!identify(&[0xFFu8; 4096], "").by_content);
}

/// Marques qui entourent le catalogue dans `SIGNATURES.md`.
const CATALOGUE_START: &str = "<!-- catalogue : début (tiré de la table des signatures ; ne pas modifier à la main) -->";
const CATALOGUE_END: &str = "<!-- catalogue : fin -->";

#[test]
fn concordance_avec_la_liste_signatures_md() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../SIGNATURES.md");
    let generated = catalogue_markdown();
    if std::env::var_os("OEXPLORE_REGEN_SIGNATURES").is_some() {
        let doc = std::fs::read_to_string(path).unwrap_or_default();
        let (head, rest) = doc.split_once(CATALOGUE_START).unwrap_or((&doc, ""));
        let tail = rest.split_once(CATALOGUE_END).map_or("", |(_, t)| t);
        std::fs::write(path, format!("{head}{CATALOGUE_START}\n{generated}{CATALOGUE_END}{tail}")).unwrap();
    }
    let doc = std::fs::read_to_string(path).expect("SIGNATURES.md à la racine du dépôt");
    let inside = doc.split_once(CATALOGUE_START).and_then(|(_, r)| r.split_once(CATALOGUE_END)).map(|(c, _)| c.trim_start_matches('\n')).expect("marques du catalogue");
    assert!(inside == generated, "SIGNATURES.md ne correspond plus à la table : régénérer avec `OEXPLORE_REGEN_SIGNATURES=1 cargo test -p oexplore-engine concordance`");
    for t in TYPES {
        assert!(doc.contains(&format!("`{}`", t.name)), "{} absent de SIGNATURES.md", t.name);
    }
}

/// Structures altérées (octets changés au hasard dans des ZIP, OLE, SQLite,
/// ruches, PE, images ISO) : l'identification ne panique jamais et ne lit
/// jamais hors du contenu.
#[test]
fn robustesse_sur_des_structures_alterees() {
    let mut pe = vec![0u8; 1024];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x80;
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let mut hive = vec![0u8; 4096];
    hive[..4].copy_from_slice(b"regf");
    let mut db = vec![0u8; 8192];
    db[..16].copy_from_slice(b"SQLite format 3\x00");
    db[16..18].copy_from_slice(&1024u16.to_be_bytes());
    db[100] = 0x05;
    let mut iso = vec![0u8; 0x9000];
    iso[0x8000..0x8006].copy_from_slice(b"\x01CD001");
    let seeds: Vec<(Vec<u8>, &str)> = vec![
        (zip_with(&[("[Content_Types].xml", 5000), ("word/document.xml", 10)]), "a.docx"),
        (ole_with(&["WordDocument", "1Table"], [0; 16]), "a.doc"),
        (db, "sms.db"),
        (hive, "SAM"),
        (pe, "a.exe"),
        (iso, "a.iso"),
    ];
    let mut rnd = noise(1 << 16, 42).into_iter().cycle();
    for (seed, name) in &seeds {
        for _ in 0..300 {
            let mut f = seed.clone();
            for _ in 0..8 {
                let a = rnd.next().unwrap() as usize;
                let b = rnd.next().unwrap() as usize;
                let at = (a << 8 | b) % f.len();
                f[at] = rnd.next().unwrap();
            }
            // Certains essais tronquent aussi le fichier.
            if rnd.next().unwrap() < 64 {
                let cut = (rnd.next().unwrap() as usize * 37) % f.len();
                f.truncate(cut.max(1));
            }
            let _ = ident_file(&f, name);
        }
    }
}

/// L'identification par le nom seul, gardée par extension, rend exactement ce
/// que rend la table parcourue en entier : pour chaque extension de la table,
/// avec des noms ordinaires, les noms qui désignent un type, et leurs variantes.
#[test]
fn identification_par_le_nom_seul_identique() {
    let same = |a: Ident, b: Ident| a.ftype.map(|t| t.name) == b.ftype.map(|t| t.name) && a.category == b.category && (a.by_content, a.mismatch, a.encrypted_hint) == (b.by_content, b.mismatch, b.encrypted_hint);
    let mut exts: Vec<&str> = TYPES.iter().flat_map(|t| t.exts.iter().copied()).collect();
    exts.extend(["", "inconnue", "TXT", "dat", "db", "plist", "hve"]);
    exts.sort();
    exts.dedup();
    let mut names: Vec<String> = vec!["rapport".into(), "Rapport Final".into(), "été".into(), "ÉTÉ.DOCX".into(), "passwd".into(), "shadow".into(), "group".into()];
    for p in TYPES.iter().flat_map(|t| t.names.iter()) {
        match p.split_once('*') {
            None => {
                names.push(p.to_string());
                names.push(p.to_uppercase());
            }
            Some((pre, post)) => {
                names.push(format!("{pre}x{post}"));
                names.push(format!("{pre}{post}").to_uppercase());
                names.push(format!("a{pre}x{post}"));
            }
        }
    }
    let mut checked = 0;
    for (i, name) in names.iter().enumerate() {
        let own = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
        // Les noms ordinaires avec toutes les extensions ; les autres avec la
        // leur et une extension sur treize (toutes, d'un nom à l'autre).
        let all = i < 7;
        for ext in exts.iter().enumerate().filter(|(j, _)| all || (i + j) % 13 == 0).map(|(_, e)| *e).chain([own.as_str()]) {
            // Deux fois : la seconde vient du cache.
            for _ in 0..2 {
                let (fast, full) = (identify_by_name(name, ext), identify_named(&[], name, ext));
                assert!(same(fast, full), "{name:?} .{ext} : {} au lieu de {}", fast.type_name(), full.type_name());
                checked += 1;
            }
        }
    }
    assert!(checked > 1000, "{checked}");
}

/// Type d'après le nom et l'extension seuls (fichier pas encore identifié) :
/// le format courant de l'extension, jamais une variante que seul le contenu
/// établit (cookies en texte, favoris exportés en HTML, document Office
/// chiffré). Avant, « notes.txt » passait pour des cookies, « index.html »
/// pour des favoris et tout DOCX pour un document protégé par mot de passe.
/// Le contenu, lu, les reconnaît toujours.
#[test]
fn type_d_apres_l_extension_sans_variante_de_contenu() {
    for (nom, attendu) in [
        ("notes.txt", "Texte"),
        ("cookies.txt", "Texte"),
        ("index.html", "HTML"),
        ("page.htm", "HTML"),
        ("rapport.docx", "Word (DOCX)"),
        ("modele.docm", "Word (DOCX)"),
        ("compte.xlsx", "Excel (XLSX)"),
        ("macros.xlsm", "Excel (XLSX)"),
        ("binaire.xlsb", "Excel (XLSX)"),
        ("diapos.pptx", "PowerPoint (PPTX)"),
        ("diapos.pptm", "PowerPoint (PPTX)"),
    ] {
        let ext = nom.rsplit_once('.').unwrap().1;
        for i in [identify_by_name(nom, ext), identify_named(&[], nom, ext)] {
            assert_eq!(i.type_name(), attendu, "{nom}");
            assert!(!i.by_content && !i.mismatch && !i.encrypted_hint, "{nom}");
        }
    }
    // Aucune extension n'est plus prise par une telle variante tant qu'un autre type la déclare.
    let marquees: Vec<&str> = TYPES.iter().filter(|t| t.content_only).map(|t| t.name).collect();
    assert_eq!(marquees, ["Document Office protégé par mot de passe", "Favoris exportés (HTML Netscape)", "Cookies au format Netscape (cookies.txt)"]);
    for t in TYPES.iter().filter(|t| t.content_only) {
        for e in t.exts {
            let i = identify_by_name("", e);
            assert!(i.ftype.is_some_and(|f| !f.content_only), ".{e} : {}", i.type_name());
        }
    }
    // Le contenu, lu, les reconnaît toujours.
    let cookies = ident_file(b"# Netscape HTTP Cookie File\n.exemple.fr\tTRUE\t/\tTRUE\t1800000000\tsid\tabc\n", "cookies.txt");
    assert_eq!((cookies.type_name(), cookies.by_content, cookies.mismatch), ("Cookies au format Netscape (cookies.txt)", true, false));
    let favoris = ident_file(b"<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n<DT><A HREF=\"https://exemple.fr/\">Exemple</A>\n</DL><p>\n", "favoris.html");
    assert_eq!((favoris.type_name(), favoris.by_content, favoris.mismatch), ("Favoris exportés (HTML Netscape)", true, false));
    let texte = ident_file(b"Liste des courses : pain, lait.\n", "notes.txt");
    assert_eq!((texte.type_name(), texte.by_content), ("Texte", true));
}

/// Point 16 de la revue du 27 décembre : une archive 7-Zip chiffrée se reconnaît
/// à la méthode écrite dans son en-tête final, que la liste de ses fichiers soit
/// chiffrée ou non ; les autres ne sont pas signalées.
#[test]
fn archive_7zip_chiffree() {
    let lire = |nom: &str| std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(nom)).unwrap();
    let ident = |d: &[u8]| ident_file(d, "archive.7z");
    // Écrites par py7zr (en-tête en LZMA2) puis par 7-Zip (en LZMA).
    for nom in ["chiffre-contenu.7z", "chiffre-liste.7z", "chiffre-7zip.7z"] {
        let i = ident(&lire(nom));
        assert!(i.type_name() == "7-Zip" && i.encrypted_hint && !i.mismatch, "{nom}");
    }
    let clair = lire("clair-7zip.7z");
    assert!(!ident(&clair).encrypted_hint);
    // Abîmée ou coupée n'importe où : jamais de panique, et rien d'inventé sur l'archive en clair.
    let chiffre = lire("chiffre-7zip.7z");
    for n in 0..clair.len() {
        ident(&chiffre[..n.min(chiffre.len())]);
        assert!(!ident(&clair[..n]).encrypted_hint);
        let mut d = clair.clone();
        d[n] ^= 0xFF;
        ident(&d);
        let mut d = chiffre.clone();
        d[n] ^= 0x55;
        ident(&d);
    }
}

/// Revue du 27 décembre : un lien symbolique ne contient que le chemin de sa
/// cible ; il était dit « gzip à l'extension incohérente » (toutes les pages de
/// manuel de /etc/alternatives sous Debian).
#[test]
fn lien_symbolique_sans_type() {
    use crate::catalog::{Catalog, DataLoc, Node, Status, F_SYMLINK, ROOT};
    use crate::volume::FsKind;
    use std::sync::Arc;
    let mut catalog = Catalog::new();
    let target: Arc<[u8]> = b"/usr/share/postgresql/16/man/man7/ALTER_COLLATION.7.gz".to_vec().into();
    for flags in [0, F_SYMLINK] {
        let mut n = Node::dir(ROOT, "ALTER_COLLATION.7.gz", Status::Allocated);
        (n.is_dir, n.size, n.flags, n.data) = (false, target.len() as u64, flags, DataLoc::Inline(target.clone()));
        catalog.add(n);
    }
    catalog.finish();
    let vol = crate::catalog::Volume {
        index: 0, naming: Default::default(), offset: 0, len: 0, part_type: String::new(), part_name: String::new(), fs: FsKind::Ext4, label: String::new(), cluster_size: 4096,
        source: Arc::new(Mem(Vec::new())), catalog, free_runs: Vec::new().into(), notes: Vec::new(), external: None, encryption: None, container: None, unlock: None, params: Vec::new(),
    };
    assert!(identify_in(&vol, 1).0.mismatch, "un vrai fichier .gz qui ne contient qu'un chemin l'est bien");
    let link = identify_in(&vol, 2).0;
    assert!(link.ftype.is_none() && !link.mismatch && !link.by_content);
}

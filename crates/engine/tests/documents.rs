//! Images et fichiers incorporés des documents RTF et PDF. Les documents sont
//! fabriqués ici, octet par octet : aucun fichier d'essai.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use oexplore_engine::catalog::{Volume, F_EMBEDDED};
use oexplore_engine::container::{self, Options};
use oexplore_engine::{open_logical, Evidence};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oexplore-documents-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn jpeg(seed: u32) -> Vec<u8> {
    let mut v = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00".to_vec();
    v.extend(noise(seed, 300));
    v.extend(b"\xFF\xD9");
    v
}

fn png(seed: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
    v.extend(noise(seed, 200));
    v
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().enumerate().map(|(i, x)| if i % 32 == 31 { format!("{x:02x}\r\n") } else { format!("{x:02x}") }).collect()
}

fn expand_all(ev: &Evidence) -> container::Expanded {
    let targets: Vec<(usize, u32)> = ev.volumes.iter().enumerate().flat_map(|(v, vol)| (1..vol.catalog.nodes.len() as u32).map(move |i| (v, i))).collect();
    container::expand(ev, &targets, &Options::default(), &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {})
}

fn find(vol: &Volume, p: &str) -> u32 {
    (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| {
        let all: Vec<String> = (1..vol.catalog.nodes.len() as u32).map(|i| vol.catalog.path(i)).collect();
        panic!("{p} absent ; présents : {all:#?}")
    })
}

fn content(vol: &Volume, p: &str) -> Vec<u8> {
    vol.read_head(find(vol, p), usize::MAX).unwrap()
}

fn files_under(vol: &Volume, prefix: &str) -> Vec<String> {
    let mut v: Vec<String> = (1..vol.catalog.nodes.len() as u32).filter(|&i| !vol.node(i).is_dir).map(|i| vol.catalog.path(i)).filter(|p| p.starts_with(prefix)).collect();
    v.sort();
    v
}

// ------------------------------------------------------------------- RTF

#[test]
fn images_et_objets_d_un_rtf() {
    let dir = scratch("rtf");
    let (p, j, j2) = (png(1), jpeg(2), jpeg(3));
    // DIB : en-tête de 40 octets, 2 × 2 pixels sur 24 bits (lignes de 8 octets).
    let mut dib = Vec::new();
    for v in [40u32, 2, 2] {
        dib.extend(v.to_le_bytes());
    }
    dib.extend(1u16.to_le_bytes());
    dib.extend(24u16.to_le_bytes());
    dib.extend([0u8; 24]);
    dib.extend(noise(4, 16));
    // Objet OLE1 « Package » : un fichier d'origine, son nom, ses octets.
    let secret = b"contenu du fichier incorpore".to_vec();
    let mut native = 2u16.to_le_bytes().to_vec();
    native.extend(b"secret.txt\0C:\\docs\\secret.txt\0");
    native.extend(0x0003_0000u32.to_le_bytes());
    let tmp = b"C:\\tmp\\secret.txt\0";
    native.extend((tmp.len() as u32).to_le_bytes());
    native.extend(tmp);
    native.extend((secret.len() as u32).to_le_bytes());
    native.extend(&secret);
    let mut ole1 = 0x0501u32.to_le_bytes().to_vec();
    ole1.extend(2u32.to_le_bytes());
    ole1.extend(8u32.to_le_bytes());
    ole1.extend(b"Package\0");
    ole1.extend(0u32.to_le_bytes());
    ole1.extend(0u32.to_le_bytes());
    ole1.extend((native.len() as u32).to_le_bytes());
    ole1.extend(&native);

    let mut rtf = format!(
        "{{\\rtf1\\ansi\\deff0 Texte\\par\r\n\
         {{\\pict\\picw10\\pich10{{\\*\\blipuid 00112233445566778899aabbccddeeff}}\\pngblip\r\n{}}}\r\n\
         {{\\*\\shppict{{\\pict\\jpegblip {}}}}}{{\\nonshppict{{\\pict\\wmetafile8 0100090000037a00}}}}\r\n\
         {{\\pict\\dibitmap0 {}}}\r\n\
         {{\\object\\objemb{{\\*\\objclass Package}}{{\\*\\objdata {}}}{{\\result rendu}}}}\r\n",
        hex(&p),
        hex(&j),
        hex(&dib),
        hex(&ole1)
    )
    .into_bytes();
    // Image en binaire après \binN.
    rtf.extend(format!("{{\\pict\\jpegblip\\bin{} ", j2.len()).as_bytes());
    rtf.extend(&j2);
    rtf.extend(b"}\\par Fin.}");
    fs::write(dir.join("lettre.rtf"), &rtf).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    // Le doublon pour anciens lecteurs (\nonshppict) est ignoré.
    assert_eq!(
        files_under(vol, "/lettre.rtf/"),
        ["/lettre.rtf/Images/image 1.png", "/lettre.rtf/Images/image 2.jpg", "/lettre.rtf/Images/image 3.bmp", "/lettre.rtf/Images/image 4.jpg", "/lettre.rtf/Objets incorporés/secret.txt"]
    );
    assert_eq!(content(vol, "/lettre.rtf/Images/image 1.png"), p);
    assert_eq!(content(vol, "/lettre.rtf/Images/image 2.jpg"), j);
    assert_eq!(content(vol, "/lettre.rtf/Images/image 4.jpg"), j2);
    let bmp = content(vol, "/lettre.rtf/Images/image 3.bmp");
    assert_eq!(&bmp[..2], b"BM");
    assert_eq!(u32::from_le_bytes(bmp[2..6].try_into().unwrap()) as usize, bmp.len());
    assert_eq!(u32::from_le_bytes(bmp[10..14].try_into().unwrap()), 14 + 40);
    assert_eq!(&bmp[14..], &dib[..]);
    assert_eq!(content(vol, "/lettre.rtf/Objets incorporés/secret.txt"), secret);
    // Lecture partielle au milieu d'une image hexadécimale.
    let n = find(vol, "/lettre.rtf/Images/image 2.jpg");
    assert!(vol.node(n).flags & F_EMBEDDED != 0);
    let mut part = [0u8; 20];
    assert_eq!(vol.read_node(n, 100, &mut part).unwrap(), 20);
    assert_eq!(&part[..], &j[100..120]);
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------- PDF

/// PDF minimal, écrit objet par objet.
struct PdfOut {
    b: Vec<u8>,
}

impl PdfOut {
    fn new() -> PdfOut {
        PdfOut { b: b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec() }
    }
    fn obj(&mut self, num: u32, body: &str) {
        self.b.extend(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    fn stream(&mut self, num: u32, dict: &str, data: &[u8]) {
        self.b.extend(format!("{num} 0 obj\n<< {dict} /Length {} >>\nstream\r\n", data.len()).as_bytes());
        self.b.extend(data);
        self.b.extend(b"\r\nendstream\nendobj\n");
    }
    fn finish(mut self) -> Vec<u8> {
        // Table des renvois volontairement fausse : le lecteur ne doit pas en dépendre.
        self.b.extend(b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 30 /Root 1 0 R >>\nstartxref\n999999\n%%EOF\n");
        self.b
    }
}

/// Blocs (type, données) d'un PNG.
fn png_chunks(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(&b[..8], b"\x89PNG\r\n\x1a\n");
    let (mut out, mut p) = (Vec::new(), 8);
    while p + 12 <= b.len() {
        let n = u32::from_be_bytes(b[p..p + 4].try_into().unwrap()) as usize;
        let kind = String::from_utf8_lossy(&b[p + 4..p + 8]).into_owned();
        let data = b[p + 8..p + 8 + n].to_vec();
        let mut crc = flate2::Crc::new();
        crc.update(&b[p + 4..p + 8 + n]);
        assert_eq!(crc.sum(), u32::from_be_bytes(b[p + 8 + n..p + 12 + n].try_into().unwrap()), "somme de contrôle du bloc {kind}");
        out.push((kind, data));
        p += 12 + n;
    }
    assert_eq!(p, b.len(), "PNG complet, sans octet de trop");
    out
}

/// Valeur d'une étiquette TIFF (gros-boutiste) de type SHORT ou LONG.
fn tiff_tag(b: &[u8], tag: u16) -> Option<u32> {
    assert_eq!(&b[..4], b"MM\x00\x2A");
    let ifd = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
    let n = u16::from_be_bytes(b[ifd..ifd + 2].try_into().unwrap()) as usize;
    (0..n).map(|i| ifd + 2 + 12 * i).find(|&e| u16::from_be_bytes(b[e..e + 2].try_into().unwrap()) == tag).map(|e| {
        match u16::from_be_bytes(b[e + 2..e + 4].try_into().unwrap()) {
            3 => u16::from_be_bytes(b[e + 8..e + 10].try_into().unwrap()) as u32,
            _ => u32::from_be_bytes(b[e + 8..e + 12].try_into().unwrap()),
        }
    })
}

#[test]
fn images_et_pieces_jointes_d_un_pdf() {
    let dir = scratch("pdf");
    let (j1, j2) = (jpeg(10), jpeg(11));
    let rgb = noise(12, 4 * 3 * 3); // 4 × 3 pixels RVB
    let rgb_z = zlib(&rgb);
    // Gris 3 × 2 avec prédicteur PNG : chaque ligne précédée de son filtre.
    let gray_rows = [0u8, 10, 20, 30, 2, 1, 1, 1];
    let gray_z = zlib(&gray_rows);
    let mask = noise(13, 4 * 3);
    let fax = noise(14, 50);
    let attached = "Compte rendu : rien à signaler.\n".repeat(20);
    let mut p = PdfOut::new();
    p.obj(1, "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(cr.txt) 9 0 R] >> >> >>");
    p.obj(2, "<< /Type /Pages /Kids [] /Count 0 >>");
    p.stream(4, "/Type /XObject /Subtype /Image /Width 4 /Height 3 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /DCTDecode", &j1);
    p.stream(5, "/Type /XObject /Subtype /Image /Width 4 /Height 3 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /FlateDecode /SMask 14 0 R", &rgb_z);
    p.stream(
        6,
        "/Type /XObject /Subtype /Image /Width 3 /Height 2 /BitsPerComponent 8 /ColorSpace /DeviceGray /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 1 /BitsPerComponent 8 /Columns 3 >>",
        &gray_z,
    );
    // Palette sur 4 bits, sans compression : 4 × 1 pixels, deux octets.
    p.stream(7, "/Type /XObject /Subtype /Image /Width 4 /Height 1 /BitsPerComponent 4 /ColorSpace [/Indexed /DeviceRGB 1 <FF000000FF00>]", &[0x01, 0x10]);
    p.stream(8, "/Type /XObject /Subtype /Image /Width 40 /Height 10 /BitsPerComponent 1 /ColorSpace /DeviceGray /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 40 /Rows 10 >>", &fax);
    p.obj(9, "<< /Type /Filespec /F (cr.txt) /UF (cr.txt) /EF << /F 10 0 R >> >>");
    p.stream(10, "/Type /EmbeddedFile /Filter /FlateDecode /Params << /ModDate (D:20240305120000Z) >>", &zlib(attached.as_bytes()));
    // Flux d'objets : la palette de l'image 13 y est rangée (objet 12).
    let objstm_body = b"12 0 [/Indexed /DeviceGray 1 <00FF>]";
    p.stream(11, "/Type /ObjStm /N 1 /First 5 /Filter /FlateDecode", &zlib(objstm_body));
    p.stream(13, "/Type /XObject /Subtype /Image /Width 8 /Height 1 /BitsPerComponent 1 /ColorSpace 12 0 R", &[0b1010_1010]);
    p.stream(14, "/Type /XObject /Subtype /Image /Width 4 /Height 3 /BitsPerComponent 8 /ColorSpace /DeviceGray", &mask);
    // Révision ajoutée plus tard : l'objet 4 remplacé par une autre image.
    p.stream(4, "/Type /XObject /Subtype /Image /Width 4 /Height 3 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /DCTDecode", &j2);
    let pdf = p.finish();
    fs::write(dir.join("dossier.pdf"), &pdf).unwrap();

    let ev = open_logical(&dir, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
    let ev2 = out.ev.unwrap();
    let vol = &ev2.volumes[0];
    assert_eq!(
        files_under(vol, "/dossier.pdf/"),
        [
            "/dossier.pdf/Images/objet 13.png",
            "/dossier.pdf/Images/objet 14 (masque).tif",
            "/dossier.pdf/Images/objet 4 (révision 1 sur 2).jpg",
            "/dossier.pdf/Images/objet 4 (révision 2 sur 2).jpg",
            "/dossier.pdf/Images/objet 5.tif",
            "/dossier.pdf/Images/objet 6.png",
            "/dossier.pdf/Images/objet 7.png",
            "/dossier.pdf/Images/objet 8.tif",
            "/dossier.pdf/Pièces jointes/cr.txt",
        ]
    );
    // JPEG : les octets du flux, l'ancienne révision comprise.
    assert_eq!(content(vol, "/dossier.pdf/Images/objet 4 (révision 1 sur 2).jpg"), j1);
    assert_eq!(content(vol, "/dossier.pdf/Images/objet 4 (révision 2 sur 2).jpg"), j2);
    // Flate sans prédicteur : un TIFF Deflate dont la bande est le flux, intact.
    let tif = content(vol, "/dossier.pdf/Images/objet 5.tif");
    assert_eq!((tiff_tag(&tif, 256), tiff_tag(&tif, 257), tiff_tag(&tif, 259), tiff_tag(&tif, 262), tiff_tag(&tif, 277)), (Some(4), Some(3), Some(8), Some(2), Some(3)));
    let strip = tiff_tag(&tif, 273).unwrap() as usize;
    assert_eq!(&tif[strip..], &rgb_z[..]);
    assert_eq!(tiff_tag(&tif, 279), Some(rgb_z.len() as u32));
    // Masque : gris non compressé.
    let m = content(vol, "/dossier.pdf/Images/objet 14 (masque).tif");
    assert_eq!((tiff_tag(&m, 259), tiff_tag(&m, 262)), (Some(1), Some(1)));
    assert_eq!(&m[tiff_tag(&m, 273).unwrap() as usize..], &mask[..]);
    // Prédicteur PNG : le flux devient le bloc IDAT, tel quel.
    let png6 = png_chunks(&content(vol, "/dossier.pdf/Images/objet 6.png"));
    assert_eq!(png6.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["IHDR", "IDAT", "IEND"]);
    assert_eq!(png6[0].1, [0, 0, 0, 3, 0, 0, 0, 2, 8, 0, 0, 0, 0]);
    assert_eq!(png6[1].1, gray_z);
    // Palette : PNG non compressé, palette RVB, lignes intactes derrière le filtre 0.
    let png7 = png_chunks(&content(vol, "/dossier.pdf/Images/objet 7.png"));
    assert_eq!(png7.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["IHDR", "PLTE", "IDAT", "IEND"]);
    assert_eq!(png7[0].1[8..10], [4, 3]);
    assert_eq!(png7[1].1, [255, 0, 0, 0, 255, 0]);
    let mut rows = Vec::new();
    flate2::read::ZlibDecoder::new(&png7[2].1[..]).read_to_end(&mut rows).unwrap();
    assert_eq!(rows, [0, 0x01, 0x10]);
    // Palette rangée dans un flux d'objets : gris étendu en RVB.
    let png13 = png_chunks(&content(vol, "/dossier.pdf/Images/objet 13.png"));
    assert_eq!(png13[1].1, [0, 0, 0, 255, 255, 255]);
    // Fax G4 : un TIFF « compression 4 », bande intacte.
    let f = content(vol, "/dossier.pdf/Images/objet 8.tif");
    assert_eq!((tiff_tag(&f, 256), tiff_tag(&f, 257), tiff_tag(&f, 259), tiff_tag(&f, 262)), (Some(40), Some(10), Some(4), Some(0)));
    assert_eq!(&f[tiff_tag(&f, 273).unwrap() as usize..], &fax[..]);
    // Pièce jointe : son nom, son contenu décompressé, sa date.
    assert_eq!(content(vol, "/dossier.pdf/Pièces jointes/cr.txt"), attached.as_bytes());
    let cr = find(vol, "/dossier.pdf/Pièces jointes/cr.txt");
    assert_eq!(vol.node(cr).modified, Some(oexplore_engine::catalog::days_from_civil(2024, 3, 5) * 86_400 + 12 * 3600));

    // Un PDF abîmé (coupé au milieu) rend ce qui précède la coupure, sans erreur.
    let cut = scratch("pdf-coupe");
    fs::write(cut.join("coupe.pdf"), &pdf[..pdf.len() / 2]).unwrap();
    let ev = open_logical(&cut, &|_, _, _| {}).unwrap();
    let out = expand_all(&ev);
    let ev2 = out.ev.expect("des images avant la coupure");
    assert_eq!(content(&ev2.volumes[0], "/coupe.pdf/Images/objet 4.jpg"), j1);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&cut);
}

#[test]
fn documents_detectes_et_fouilles_par_defaut() {
    assert!(Options::default().documents);
    assert_eq!(container::detect(b"%PDF-1.4\n", "pdf"), Some(container::Format::Pdf));
    assert_eq!(container::detect(b"\r\n%PDF-1.4\n", "bin"), Some(container::Format::Pdf));
    assert_eq!(container::detect(b"{\\rtf1\\ansi", "rtf"), Some(container::Format::Rtf));
    for (head, ext) in [(&b"%PDF-1.7"[..], "pdf"), (&b"{\\rtf1"[..], "rtf")] {
        assert!(container::is_document_container(&oexplore_engine::sig::identify(head, ext)));
    }
}

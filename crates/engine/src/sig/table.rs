//! La table des formats. L'ordre compte : les formats racines sont essayés
//! dans l'ordre de la table, les signatures les plus spécifiques d'abord ; les
//! variantes (`base`) ne le sont qu'une fois leur format commun reconnu.
//!
//! Les noms sont stables : ils sont enregistrés dans les affaires et cités
//! par `SIGNATURES.md`. Renommer un type, c'est perdre le type des fichiers
//! des affaires déjà enregistrées (seule leur catégorie resterait).

use super::check as c;
use super::Category::*;
use super::{Deep, FileType, Os};
use crate::p2p::noms as p2p;

const fn t(name: &'static str, category: super::Category, exts: &'static [&'static str], sigs: &'static [super::Sig]) -> FileType {
    FileType::new(name, category, exts, sigs)
}

const MIO: u64 = 1 << 20;
const GIO: u64 = 1 << 30;

const WIN: Os = Os::WINDOWS;
const LIN: Os = Os::LINUX;
const MAC: Os = Os::MACOS;
const AND: Os = Os::ANDROID;
const IOS: Os = Os::IOS;
const APPLE: Os = Os::MACOS.with(Os::IOS);
const UNIX: Os = Os::LINUX.with(Os::MACOS);
const LINAND: Os = Os::LINUX.with(Os::ANDROID);
const MOBILE: Os = Os::ANDROID.with(Os::IOS);

const RIFF: &[u8] = b"RIFF";

pub static TYPES: &[FileType] = &[
    // =================================================================== images
    t("JPEG", Image, &["jpg", "jpeg", "jpe", "jfif"], &[&[(0, b"\xFF\xD8\xFF")]]).z().carve(Some(b"\xFF\xD9"), 64 * MIO),
    t("PNG", Image, &["png"], &[&[(0, b"\x89PNG\r\n\x1a\n")]]).z().carve(Some(b"IEND\xAE\x42\x60\x82"), 64 * MIO),
    // PNG « optimisé » des iPhone : un bloc CgBI d'abord, illisible par les décodeurs ordinaires.
    t("PNG Apple (CgBI)", Image, &[], &[&[(12, b"CgBI")]]).z().base("PNG").os(IOS),
    t("GIF", Image, &["gif"], &[&[(0, b"GIF87a")], &[(0, b"GIF89a")]]).z().carve(Some(b"\x00\x3B"), 32 * MIO),
    t("WebP", Image, &["webp"], &[&[(0, RIFF), (8, b"WEBP")]]).z(),
    t(
        "HEIF / AVIF",
        Image,
        &["heic", "heif", "avif", "hif"],
        &[
            &[(4, b"ftypheic")],
            &[(4, b"ftypheix")],
            &[(4, b"ftyphevc")],
            &[(4, b"ftyphevx")],
            &[(4, b"ftypheim")],
            &[(4, b"ftypheis")],
            &[(4, b"ftypmif1")],
            &[(4, b"ftypmsf1")],
            &[(4, b"ftypavif")],
            &[(4, b"ftypavis")],
        ],
    )
    .z(),
    t("Canon RAW 3 (CR3)", Image, &["cr3"], &[&[(4, b"ftypcrx ")]]).z(),
    t("JPEG 2000", Image, &["jp2", "j2k", "jpf", "jpx", "jpm", "j2c"], &[&[(0, b"\x00\x00\x00\x0CjP  \r\n\x87\n")], &[(0, b"\xFF\x4F\xFF\x51")]]).z(),
    t("JPEG XL", Image, &["jxl"], &[&[(0, b"\x00\x00\x00\x0CJXL \r\n\x87\n")], &[(0, b"\xFF\x0A")]]).z().check(jxl),
    t("JPEG XR (HD Photo)", Image, &["jxr", "wdp", "hdp"], &[&[(0, b"II\xBC\x01")]]).z(),
    t("TIFF", Image, &["tif", "tiff", "dng", "nef", "nrw", "arw", "srw", "pef", "3fr", "erf", "kdc", "dcr", "mos", "iiq", "rwl"], &[&[(0, b"II*\x00")], &[(0, b"MM\x00*")]]),
    t("Canon RAW 2 (CR2)", Image, &["cr2"], &[&[(0, b"II*\x00"), (8, b"CR\x02\x00")]]).base("TIFF"),
    t("BigTIFF", Image, &["tif", "tiff", "btf"], &[&[(0, b"II+\x00")], &[(0, b"MM\x00+")]]),
    t("Olympus RAW (ORF)", Image, &["orf"], &[&[(0, b"IIRO")], &[(0, b"IIRS")], &[(0, b"MMOR")]]),
    t("Panasonic RAW (RW2)", Image, &["rw2"], &[&[(0, b"IIU\x00")]]),
    t("Fujifilm RAW (RAF)", Image, &["raf"], &[&[(0, b"FUJIFILMCCD-RAW ")]]),
    t("Canon RAW (CRW)", Image, &["crw"], &[&[(0, b"II\x1A\x00\x00\x00HEAPCCDR")]]),
    t("BMP", Image, &["bmp", "dib"], &[&[(0, b"BM"), (6, b"\x00\x00\x00\x00")]]).check(c::bmp).carve(None, 64 * MIO),
    t("Photoshop", Image, &["psd", "psb"], &[&[(0, b"8BPS\x00\x01")], &[(0, b"8BPS\x00\x02")]]),
    t("Icône", Image, &["ico"], &[&[(0, b"\x00\x00\x01\x00"), (10, b"\x01\x00")], &[(0, b"\x00\x00\x01\x00"), (10, b"\x00\x00")]]).check(c::ico),
    t("Curseur Windows", Image, &["cur"], &[&[(0, b"\x00\x00\x02\x00")]]).check(c::ico).os(WIN),
    t("Curseur animé Windows", Image, &["ani"], &[&[(0, RIFF), (8, b"ACON")]]).os(WIN),
    t("Icônes Apple (ICNS)", Image, &["icns"], &[&[(0, b"icns")]]).os(MAC),
    t("Curseur X11 (Xcursor)", Image, &[], &[&[(0, b"Xcur")]]).os(LIN),
    t("Image GIMP (XCF)", Image, &["xcf"], &[&[(0, b"gimp xcf ")]]),
    t("OpenEXR", Image, &["exr"], &[&[(0, b"\x76\x2F\x31\x01")]]),
    t("DirectDraw Surface (DDS)", Image, &["dds"], &[&[(0, b"DDS ")]]).check(c::dds),
    t("QOI", Image, &["qoi"], &[&[(0, b"qoif")]]),
    t("Métafichier Windows (WMF)", Image, &["wmf"], &[&[(0, b"\xD7\xCD\xC6\x9A")]]).os(WIN),
    t("Métafichier amélioré (EMF)", Image, &["emf"], &[&[(0, b"\x01\x00\x00\x00"), (40, b" EMF")]]).os(WIN),
    t("Netpbm (PBM, PGM, PPM)", Image, &["pbm", "pgm", "ppm", "pnm", "pam"], &[&[(0, b"P")]]).check(c::netpbm),
    // ========================================================= audio et vidéo
    // RIFF et ftyp avant les génériques.
    t("AVI", Video, &["avi"], &[&[(0, RIFF), (8, b"AVI ")]]).z().carve(None, 8 * GIO),
    t("WAV", Audio, &["wav"], &[&[(0, RIFF), (8, b"WAVE")], &[(0, b"RF64"), (8, b"WAVE")]]),
    t("Voix Qualcomm (QCP)", Audio, &["qcp"], &[&[(0, RIFF), (8, b"QLCM")]]).z(),
    t("MIDI (RIFF)", Audio, &["rmi"], &[&[(0, RIFF), (8, b"RMID")]]),
    t("Vidéo CD (RIFF CDXA)", Video, &[], &[&[(0, RIFF), (8, b"CDXA")]]).z(),
    t("M4A", Audio, &["m4a", "m4b", "m4p", "m4r"], &[&[(4, b"ftypM4A")], &[(4, b"ftypM4B")], &[(4, b"ftypM4P")]]).z(),
    t("3GP", Video, &["3gp", "3g2"], &[&[(4, b"ftyp3g")]]).z(),
    t("QuickTime", Video, &["mov", "qt"], &[&[(4, b"ftypqt")], &[(4, b"moov")], &[(4, b"mdat")], &[(4, b"wide")]]).z().carve(None, 16 * GIO),
    t("MP4", Video, &["mp4", "m4v", "f4v"], &[&[(4, b"ftyp")]]).z().carve(None, 16 * GIO),
    t("Matroska / WebM", Video, &["mkv", "webm", "mka", "mk3d"], &[&[(0, b"\x1A\x45\xDF\xA3")]]).z().carve(None, 16 * GIO),
    t("Flash Video", Video, &["flv"], &[&[(0, b"FLV\x01")]]).z(),
    t("Animation Flash (SWF)", Video, &["swf"], &[&[(0, b"FWS")], &[(0, b"CWS")], &[(0, b"ZWS")]]).z(),
    t("Windows Media", Video, &["wmv", "wma", "asf"], &[&[(0, b"\x30\x26\xB2\x75\x8E\x66\xCF\x11")]]).z(),
    t("RealMedia", Video, &["rm", "rmvb", "ra"], &[&[(0, b".RMF")]]).z(),
    t("MPEG", Video, &["mpg", "mpeg", "vob", "m2p", "m2v", "m1v", "mpv"], &[&[(0, b"\x00\x00\x01\xBA")], &[(0, b"\x00\x00\x01\xB3")]]).z(),
    // MXF : paquet de partition d'en-tête (caméras professionnelles, montage).
    t("MXF", Video, &["mxf"], &[&[(0, b"\x06\x0E\x2B\x34\x02\x05\x01\x01\x0D\x01\x02\x01\x01\x02")]]).z(),
    // DV brut : en-tête de la première séquence DIF (caméscopes MiniDV, DVCAM, DVCPRO).
    t("Vidéo DV", Video, &["dv", "dif"], &[&[(0, b"\x1F\x07\x00")]]).z().check(c::dv),
    // IVF : VP8, VP9 ou AV1 bruts des outils de libvpx et libaom (version 0, en-tête de 32 octets).
    t("Vidéo IVF", Video, &["ivf"], &[&[(0, b"DKIF\x00\x00\x20\x00")]]).z(),
    t("MPEG-TS", Video, &["ts", "mts", "m2ts", "tod", "trp"], &[&[(0, b"\x47"), (188, b"\x47"), (376, b"\x47")], &[(4, b"\x47"), (196, b"\x47"), (388, b"\x47")]]).z(),
    // Vidéosurveillance : les exports des enregistreurs gardent le format du fabricant.
    t("Vidéosurveillance Dahua (DAV)", Video, &["dav"], &[&[(0, b"DHAV")], &[(0, b"DAHUA")]]).z(),
    t("Vidéosurveillance Hikvision", Video, &["mp4", "hik"], &[&[(0, b"IMKH")]]).z(),
    t("Flux vidéo H.265 brut", Video, &["h265", "hevc", "265"], &[&[(0, b"\x00\x00\x00\x01\x40\x01")]]).z(),
    t("Flux vidéo H.264 brut", Video, &["h264", "264", "avc"], &[&[(0, b"\x00\x00\x00\x01")]]).z().check(c::h264),
    t("Flux vidéo MPEG-4 Part 2 brut", Video, &["m4v", "cmp", "m4e"], &[&[(0, b"\x00\x00\x01\xB0")], &[(0, b"\x00\x00\x01\x00\x00\x00\x01")]]).z().check(c::mpeg4_brut),
    t("MP3", Audio, &["mp3"], &[&[(0, b"ID3")], &[(0, b"\xFF\xFB")], &[(0, b"\xFF\xF3")], &[(0, b"\xFF\xF2")], &[(0, b"\xFF\xFA")]]).z().check(mp3),
    t("AAC", Audio, &["aac"], &[&[(0, b"\xFF\xF1")], &[(0, b"\xFF\xF9")]]).z().check(c::adts),
    t("FLAC", Audio, &["flac"], &[&[(0, b"fLaC")]]).z(),
    t("Ogg", Audio, &["ogg", "oga", "ogv", "opus", "spx"], &[&[(0, b"OggS")]]).z(),
    t("Vidéo Ogg (Theora)", Video, &["ogv"], &[]).z().base("Ogg").check(c::ogg_theora),
    t("Vidéo Ogg (VP8)", Video, &["ogv"], &[]).z().base("Ogg").check(c::ogg_vp8),
    t("MIDI", Audio, &["mid", "midi"], &[&[(0, b"MThd")]]),
    t("AMR", Audio, &["amr", "awb"], &[&[(0, b"#!AMR")]]).z(),
    // Messages vocaux de WeChat et de Skype : SILK, parfois précédé d'un octet.
    t("Audio SILK", Audio, &["silk", "slk"], &[&[(0, b"#!SILK_V3")], &[(1, b"#!SILK_V3")]]).z().os(MOBILE),
    t("AIFF", Audio, &["aif", "aiff", "aifc"], &[&[(0, b"FORM"), (8, b"AIFF")], &[(0, b"FORM"), (8, b"AIFC")]]),
    t("Core Audio (CAF)", Audio, &["caf"], &[&[(0, b"caff\x00\x01")]]).os(APPLE),
    t("Audio Sun (AU)", Audio, &["au", "snd"], &[&[(0, b".snd")]]),
    t("Monkey's Audio (APE)", Audio, &["ape"], &[&[(0, b"MAC ")]]).z(),
    t("WavPack", Audio, &["wv"], &[&[(0, b"wvpk")]]).z(),
    // ============================================================== documents
    // Un PDF peut être précédé de quelques octets (jusqu'à 1 Kio selon la norme).
    t("PDF", Document, &["pdf", "ai"], &[&[(0, b"%PDF-")]]).z().lead(1024).carve(Some(b"%%EOF"), GIO),
    t("PostScript", Document, &["ps", "eps", "ai"], &[&[(0, b"%!PS")]]).txt(),
    t("PostScript encapsulé (EPS binaire)", Document, &["eps"], &[&[(0, b"\xC5\xD0\xD3\xC6")]]),
    t("Office 97-2003 (OLE)", Document, &[], &[&[(0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")]]),
    // Variantes OLE, reconnues aux flux de leur répertoire (ou, à défaut, à l'extension).
    t("Document Office protégé par mot de passe", Document, &["docx", "docm", "xlsx", "xlsm", "xlsb", "pptx", "pptm"], &[])
        .base("Office 97-2003 (OLE)")
        .check(c::ole_encrypted)
        .enc()
        .content_only(),
    t("Word 97-2003", Document, &["doc"], &[]).base("Office 97-2003 (OLE)").check(c::ole_word),
    t("Excel 97-2003", Document, &["xls", "xlt", "xla"], &[]).base("Office 97-2003 (OLE)").check(c::ole_excel),
    t("PowerPoint 97-2003", Document, &["ppt", "pps"], &[]).base("Office 97-2003 (OLE)").check(c::ole_ppt),
    t("Visio (VSD)", Document, &["vsd", "vss", "vst"], &[]).base("Office 97-2003 (OLE)").check(c::ole_visio),
    t("Publisher", Document, &["pub"], &[]).base("Office 97-2003 (OLE)").check(c::ole_publisher),
    t("Installateur Windows (MSI, MSP, MST)", Executable, &["msi", "msp", "mst"], &[]).base("Office 97-2003 (OLE)").check(c::ole_msi).os(WIN),
    t("RTF", Document, &["rtf"], &[&[(0, b"{\\rtf")]]).txt(),
    t("Word (DOCX)", Document, &["docx", "docm", "dotx", "dotm"], &[]).z().base("ZIP").check(c::zip_docx),
    t("Excel (XLSX)", Document, &["xlsx", "xlsm", "xltx", "xltm", "xlsb", "xlam"], &[]).z().base("ZIP").check(c::zip_xlsx),
    t("PowerPoint (PPTX)", Document, &["pptx", "pptm", "ppsx", "ppsm", "potx"], &[]).z().base("ZIP").check(c::zip_pptx),
    t("Visio (VSDX)", Document, &["vsdx", "vsdm", "vssx", "vstx"], &[]).z().base("ZIP").check(c::zip_vsdx),
    t("XPS", Document, &["xps", "oxps"], &[]).z().base("ZIP").check(c::zip_xps).os(WIN),
    t("OpenDocument", Document, &["odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp"], &[]).z().base("ZIP").check(c::zip_odf),
    t("EPUB", Document, &["epub"], &[]).z().base("ZIP").check(c::zip_epub),
    t("Document iWork (Pages, Numbers, Keynote)", Document, &["pages", "numbers", "key"], &[]).z().base("ZIP").check(c::zip_iwork).os(APPLE),
    t("OneNote", Document, &["one", "onetoc2"], &[&[(0, b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3")]]),
    t("WordPerfect", Document, &["wpd", "wp", "wp5", "wp6"], &[&[(0, b"\xFFWPC")]]),
    t("Aide HTML compilée (CHM)", Document, &["chm"], &[&[(0, b"ITSF\x03\x00\x00\x00")]]).z().os(WIN),
    t("Aide Windows (HLP)", Document, &["hlp"], &[&[(0, b"\x3F\x5F\x03\x00")]]).os(WIN),
    t("Livre Mobipocket (MOBI, AZW)", Document, &["mobi", "azw", "azw3", "prc"], &[&[(60, b"BOOKMOBI")]]),
    t("DjVu", Document, &["djvu", "djv"], &[&[(0, b"AT&TFORM"), (12, b"DJVU")], &[(0, b"AT&TFORM"), (12, b"DJVM")]]).z(),
    t("Dessin AutoCAD (DWG)", Document, &["dwg"], &[&[(0, b"AC10")], &[(0, b"AC1.")]]).check(c::dwg),
    // =============================================================== courriels
    // En-tête NDB d'Outlook : « !BDN », puis le client à l'octet 8 (« SM » : PST, « SO » : OST).
    t("Outlook PST", Mail, &["pst"], &[&[(0, b"!BDN"), (8, b"SM")]]),
    t("Outlook OST", Mail, &["ost"], &[&[(0, b"!BDN"), (8, b"SO")]]),
    t("Outlook (PST/OST)", Mail, &["pst", "ost"], &[&[(0, b"!BDN")]]),
    // Reconnus à leur contenu (voir `text::sniff_mail`).
    t("Message EML", Mail, &["eml"], &[]),
    t("Message Apple Mail (EMLX)", Mail, &["emlx"], &[]).os(MAC),
    t("Boîte mbox", Mail, &["mbox", "mbx"], &[]),
    // Variante OLE : flux MAPI dans le répertoire, sinon l'extension.
    t("Message Outlook (MSG)", Mail, &["msg", "oft"], &[]).base("Office 97-2003 (OLE)").check(c::ole_msg),
    t("Outlook Express (DBX)", Mail, &["dbx"], &[&[(0, b"\xCF\xAD\x12\xFE\xC5\xFD\x74\x6F")], &[(0, b"\xCF\xAD\x12\xFE\xC6\xFD\x74\x6F")]]).os(WIN),
    t("Saisie semi-automatique Outlook (NK2)", Mail, &["nk2"], &[&[(0, b"\x0D\xF0\xAD\xBA")]]).os(WIN),
    t("Lotus Notes (NSF)", Mail, &["nsf", "ntf"], &[&[(0, b"\x1A\x00\x00\x04\x00\x00")]]),
    t("Archive Outlook pour Mac (OLM)", Mail, &["olm"], &[]).z().base("ZIP").os(MAC),
    // ===================================================== navigation web
    // Reconnus à leur emplacement (voir `browser::recognize`) ; les bases SQLite
    // aussi à leurs tables, les sessions de Firefox à leur contenu décompressé,
    // index.dat et les cookies WebKit à leur signature : un fichier de
    // navigateur renommé ou déplacé reste reconnu.
    t("Index IE (index.dat)", Browser, &[], &[&[(0, b"Client UrlCache MMF Ver ")]]).os(WIN),
    t("Cookies WebKit (binarycookies)", Browser, &["binarycookies"], &[&[(0, b"cook\x00\x00")]]).os(APPLE),
    t("Raccourci Internet (.url)", Browser, &["url"], &[]),
    t("Historique Chromium", Browser, &[], &[]).base("SQLite").check(c::db_chromium_history),
    t("Favoris Chromium", Browser, &[], &[]).base("JSON").check(c::chromium_bookmarks),
    t("Favicons Chromium", Browser, &[], &[]).base("SQLite").check(c::db_chromium_favicons),
    t("Cookies Chromium", Browser, &[], &[]).base("SQLite").check(c::db_chromium_cookies),
    t("Sites fréquents Chromium", Browser, &[], &[]).base("SQLite").check(c::db_chromium_top_sites),
    t("Raccourcis d'adresse Chromium", Browser, &[], &[]).base("SQLite").check(c::db_chromium_shortcuts),
    t("Historique et favoris Firefox", Browser, &[], &[]).base("SQLite").check(c::db_firefox_places),
    t("Favicons Firefox", Browser, &[], &[]).base("SQLite").check(c::db_firefox_favicons),
    t("Cookies Firefox", Browser, &[], &[]).base("SQLite").check(c::db_firefox_cookies),
    t("Téléchargements Firefox (ancien)", Browser, &[], &[]).base("SQLite").check(c::db_firefox_downloads),
    t("Session Firefox", Browser, &[], &[]).z().base("LZ4 Mozilla (jsonlz4)").check(c::mozlz4_session),
    t("Sauvegarde des favoris Firefox", Browser, &[], &[]).z().base("LZ4 Mozilla (jsonlz4)").check(c::mozlz4_bookmarks),
    t("Historique Safari", Browser, &[], &[]).base("SQLite").check(c::db_safari_history).os(APPLE),
    t("Historique Safari (plist)", Browser, &[], &[]).os(APPLE),
    t("Favoris Safari", Browser, &[], &[]).os(APPLE),
    t("Téléchargements Safari", Browser, &[], &[]).os(APPLE),
    t("Favicons Safari", Browser, &[], &[]).base("SQLite").check(c::db_safari_favicons).os(APPLE),
    t("Base DuckDuckGo (macOS)", Browser, &[], &[]).os(MAC),
    t("WebCache IE / Edge (ESE)", Browser, &[], &[]).os(WIN),
    t("Cookie Internet Explorer", Browser, &[], &[]).os(WIN),
    t("Favoris Edge ancien (spartan.edb)", Browser, &[], &[]).os(WIN),
    // Sessions et onglets : SNSS de Chromium à sa signature ; onglets de Safari à leurs tables.
    t("Session Chromium (onglets)", Browser, &[], &[&[(0, b"SNSS")]]).check(c::snss),
    t("Session Safari (plist)", Browser, &[], &[]).os(APPLE),
    t("Onglets Safari", Browser, &[], &[]).base("SQLite").check(c::db_safari_tabs).names(&["safaritabs.db"]).os(APPLE),
    t("Onglets Internet Explorer (Recovery)", Browser, &[], &[]).os(WIN),
    t("Cache WebKit (Cache.db)", Browser, &[], &[]).base("SQLite").check(c::db_webkit_cache).os(APPLE),
    // Formats communs à tous les navigateurs, reconnus à leur contenu.
    t("Favoris exportés (HTML Netscape)", Browser, &["html", "htm"], &[]).base("HTML").check(c::netscape_bookmarks).txt().content_only(),
    t("Cookies au format Netscape (cookies.txt)", Browser, &["txt"], &[]).base("Texte").check(c::netscape_cookies).txt().content_only(),
    // ======================================================= pair à pair
    // BitTorrent : tout est bencodé. Le format commun se reconnaît à sa
    // syntaxe ; ses variantes à leurs clés, à leur nom, puis à l'extension.
    // Le torrent vient en dernier : les reprises peuvent porter ses clés.
    t(p2p::BENCODE, PeerToPeer, &[], &[&[(0, b"d")]]).check(c::bencode),
    t(p2p::DELUGE, PeerToPeer, &[], &[]).base(p2p::BENCODE).check(c::deluge_fastresume).names(&["torrents.fastresume", "torrents.fastresume.bak"]).names_with_content(),
    t(p2p::FASTRESUME, PeerToPeer, &["fastresume"], &[]).base(p2p::BENCODE).check(c::fastresume),
    t(p2p::UTORRENT, PeerToPeer, &[], &[]).base(p2p::BENCODE).check(c::utorrent_resume).names(&["resume.dat*"]).names_with_content().os(WIN.with(MAC)),
    t(p2p::UTORRENT_REGLAGES, PeerToPeer, &[], &[]).base(p2p::BENCODE).names(&["settings.dat*", "dht.dat*", "rss.dat*", "dht_feed.dat*"]).names_with_content().os(WIN.with(MAC)),
    t(p2p::TRANSMISSION, PeerToPeer, &["resume"], &[]).base(p2p::BENCODE).check(c::transmission_resume),
    t(p2p::RTORRENT, PeerToPeer, &["rtorrent", "libtorrent_resume"], &[]).base(p2p::BENCODE).names(&["*.torrent.rtorrent", "*.torrent.libtorrent_resume"]).os(UNIX),
    t(p2p::VUZE, PeerToPeer, &[], &[]).base(p2p::BENCODE).names(&["downloads.config*", "azureus.config*"]).names_with_content(),
    t(p2p::TORRENT, PeerToPeer, &["torrent"], &[]).base(p2p::BENCODE).check(c::torrent),
    // Fichiers en cours de téléchargement : le contenu est celui du fichier
    // attendu (vidéo, archive…), que la signature reconnaît s'il a déjà reçu
    // son début ; l'extension n'annonce donc aucun format.
    t(p2p::INCOMPLET, PeerToPeer, crate::p2p::EXT_INCOMPLETS, &[]).names(crate::p2p::NOMS_INCOMPLETS).any_content(),
    t(p2p::PART, PeerToPeer, &["part"], &[]).any_content(),
    // eMule et aMule : un octet d'en-tête, puis des enregistrements que la
    // structure départage (voir `p2p::emule::verif`).
    t(p2p::MET, PeerToPeer, &["met"], &[&[(0, b"\x0E")], &[(0, b"\x0F")], &[(0, b"\xE0")], &[(0, b"\xE2")], &[(0, b"\x11")], &[(0, b"\x12")], &[(0, b"\x02")]]).check(c::emule_met),
    t(p2p::KNOWN, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_known).names(&["known.met*"]),
    t(p2p::PART_MET, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_part).names(&["*.part.met", "*.part.met.bak", "*.part.met.backup"]),
    t(p2p::SERVER, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_server).names(&["server.met*", "server_met.download", "server_met.old"]),
    t(p2p::CLIENTS, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_clients).names(&["clients.met*"]),
    t(p2p::AMIS, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_amis).names(&["emfriends.met*"]),
    t(p2p::ANNULES, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_annules).names(&["cancelled.met*"]),
    t(p2p::RECHERCHES, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_recherches).names(&["storedsearches.met*"]),
    t(p2p::AICH, PeerToPeer, &[], &[]).base(p2p::MET).check(c::emule_aich).names(&["known2_64.met*", "known2.met*"]),
    t(p2p::PREFERENCES, PeerToPeer, &[], &[]).check(c::emule_preferences).names(&["preferences.dat"]).names_with_content().os(WIN),
    t(p2p::COLLECTION, PeerToPeer, &["emulecollection"], &[&[(0, b"\x01\x00\x00\x00")], &[(0, b"\x02\x00\x00\x00")]]).check(c::emule_collection),
    // Kademlia (eMule, aMule) : sans signature, la structure et le nom.
    t(p2p::KAD_NOEUDS, PeerToPeer, &[], &[]).check(c::kad_noeuds).names(&["nodes.dat*"]).names_with_content(),
    t(p2p::KAD_PREFS, PeerToPeer, &[], &[]).check(c::kad_prefs).names(&["preferenceskad.dat"]).names_with_content(),
    t(p2p::KAD_INDEX, PeerToPeer, &[], &[]).names(&["key_index.dat", "src_index.dat", "load_index.dat"]),
    // Autres réseaux : la signature quand il y en a une, sinon le nom.
    t(p2p::SHAREAZA_SD, PeerToPeer, &["sd"], &[&[(0, b"SDL")]]).check(c::shareaza_sd).os(WIN),
    t(p2p::SHAREAZA_BIBLIO, PeerToPeer, &[], &[]).names(&["library1.dat", "library2.dat"]).os(WIN),
    t(p2p::ARES, PeerToPeer, &[], &[]).names(&["shareh.dat", "sharel.dat", "torrh.dat", "phashidx.dat", "phashidxtemp.dat"]).os(WIN),
    t(p2p::LIMEWIRE, PeerToPeer, &[], &[]).check(c::java_serialise).names(&["downloads.dat", "downloads.bak"]).names_with_content(),
    t(p2p::DELUGE_ETAT, PeerToPeer, &[], &[]).check(c::pickle).names(&["torrents.state", "torrents.state.bak"]).names_with_content(),
    // ================================================== artefacts Windows
    t("Ruche de registre", System, &["hiv", "hve"], &[&[(0, b"regf")]]).check(regf).os(WIN),
    t("Journal de transactions de ruche", System, &["log1", "log2"], &[]).base("Ruche de registre").check(c::hive_log).os(WIN),
    t("Ruche SAM", System, &[], &[]).base("Ruche de registre").check(c::hive_sam).os(WIN),
    t("Ruche SECURITY", System, &[], &[]).base("Ruche de registre").check(c::hive_security).os(WIN),
    t("Ruche SYSTEM", System, &[], &[]).base("Ruche de registre").check(c::hive_system).os(WIN),
    t("Ruche SOFTWARE", System, &[], &[]).base("Ruche de registre").check(c::hive_software).os(WIN),
    t("Ruche DEFAULT", System, &[], &[]).base("Ruche de registre").check(c::hive_default).os(WIN),
    t("Ruche utilisateur (NTUSER.DAT)", System, &[], &[]).base("Ruche de registre").check(c::hive_ntuser).names(&["ntuser.dat", "ntuser.man"]).os(WIN),
    t("Ruche utilisateur (UsrClass.dat)", System, &[], &[]).base("Ruche de registre").check(c::hive_usrclass).names(&["usrclass.dat"]).os(WIN),
    t("Ruche Amcache", System, &[], &[]).base("Ruche de registre").check(c::hive_amcache).names(&["amcache.hve"]).os(WIN),
    t("Ruche Syscache", System, &[], &[]).base("Ruche de registre").check(c::hive_syscache).names(&["syscache.hve"]).os(WIN),
    t("Magasin de démarrage (BCD)", System, &[], &[]).base("Ruche de registre").check(c::hive_bcd).os(WIN),
    t("Ruche COMPONENTS", System, &[], &[]).base("Ruche de registre").check(c::hive_components).os(WIN),
    t("Ruche DRIVERS", System, &[], &[]).base("Ruche de registre").check(c::hive_drivers).os(WIN),
    t("Journal d'événements (EVTX)", System, &["evtx"], &[&[(0, b"ElfFile\x00")]]).os(WIN),
    t("Fragment de journal EVTX", System, &[], &[&[(0, b"ElfChnk\x00")]]).os(WIN),
    t("Journal d'événements ancien (EVT)", System, &["evt"], &[&[(0, b"\x30\x00\x00\x00LfLe")]]).os(WIN),
    t("Prefetch", System, &["pf"], &[&[(4, b"SCCA")], &[(0, b"MAM\x04")]]).os(WIN),
    t("Raccourci Windows", System, &["lnk"], &[&[(0, b"\x4C\x00\x00\x00\x01\x14\x02\x00")]]).os(WIN),
    t("Liste de raccourcis (Jump List)", System, &["automaticdestinations-ms"], &[]).base("Office 97-2003 (OLE)").check(c::ole_jumplist).os(WIN),
    t("Liste de raccourcis personnalisée (Jump List)", System, &["customdestinations-ms"], &[&[(0, b"\x02\x00\x00\x00")]]).check(c::custom_destinations).os(WIN),
    t("Corbeille : fichier $I", System, &[], &[&[(0, b"\x01\x00\x00\x00\x00\x00\x00\x00")], &[(0, b"\x02\x00\x00\x00\x00\x00\x00\x00")]])
        .check(c::recycle_i)
        .names(&["$i*"])
        .os(WIN),
    t("Corbeille Windows XP (INFO2)", System, &[], &[]).names(&["info2"]).os(WIN),
    // thumbcache_*.db, iconcache_*.db : sans extension propre (« .db » est partagé avec SQLite et Thumbs.db).
    t("Cache de miniatures Windows", System, &[], &[&[(0, b"CMMM")]]).names(&["thumbcache_*.db", "iconcache_*.db"]).os(WIN),
    t("Miniatures Windows (Thumbs.db)", System, &[], &[]).base("Office 97-2003 (OLE)").check(c::ole_thumbs).names(&["thumbs.db", "ehthumbs.db", "ehthumbs_vista.db"]).os(WIN),
    t("Pense-bêtes Windows 7 (StickyNotes.snt)", System, &["snt"], &[]).base("Office 97-2003 (OLE)").names(&["stickynotes.snt"]).os(WIN),
    t("Table MFT (NTFS)", System, &[], &[&[(0, b"FILE")], &[(0, b"BAAD")]]).check(c::ntfs_mft).names(&["$mft", "$mftmirr"]).os(WIN),
    t("Journal $LogFile (NTFS)", System, &[], &[&[(0, b"RSTR")], &[(0, b"CHKD")]]).check(c::ntfs_logfile).names(&["$logfile"]).os(WIN),
    t("Index de dossier NTFS ($I30)", System, &[], &[&[(0, b"INDX")]]).check(c::ntfs_index).os(WIN),
    t("Journal des modifications ($UsnJrnl)", System, &[], &[]).names(&["$usnjrnl*", "$j"]).os(WIN),
    t("Cache bitmap RDP", System, &["bmc"], &[&[(0, b"RDP8bmp\x00")]]).names(&["cache*.bin", "bcache*.bmc"]).os(WIN),
    t("Journal OneDrive (ODL)", System, &["odl", "odlsent", "aodl"], &[&[(0, b"EBFGONED")]]).os(WIN),
    t("Dépôt WMI (CIM)", System, &[], &[]).names(&["objects.data", "index.btr", "mapping1.map", "mapping2.map", "mapping3.map"]).os(WIN),
    t("File d'attente BITS", System, &[], &[&[(0, b"\x13\xF7\x2B\xC8\x40\x99\x12\x4A\x9F\x1A\x3A\xAE\xBD\x89\x4E\xEA")]]).names(&["qmgr0.dat", "qmgr1.dat"]).os(WIN),
    t("Cache de compatibilité (RecentFileCache.bcf)", System, &["bcf"], &[&[(0, b"\xFE\xFF\xEE\xFF\x11\x22\x33\x44")]]).names(&["recentfilecache.bcf"]).os(WIN),
    // ==================================================== artefacts Unix
    t("Journal systemd (journald)", System, &["journal", "journal~"], &[&[(0, b"LPKSHHRH")]]).os(LIN),
    t("Journal de connexions (utmp, wtmp, btmp)", System, &[], &[]).check(c::utmp).names(&["utmp", "wtmp", "btmp", "utmpx", "wtmpx", "wtmp.*", "btmp.*"]).os(LIN),
    t("Dernières connexions (lastlog)", System, &[], &[]).names(&["lastlog"]).os(LIN),
    // =================================================== artefacts Apple
    t("Liste de propriétés binaire (bplist)", System, &["plist", "bplist"], &[&[(0, b"bplist")]]).os(APPLE),
    t("Archive NSKeyedArchiver (plist)", System, &["sfl", "sfl2", "sfl3"], &[]).base("Liste de propriétés binaire (bplist)").check(c::ns_keyed_archive).os(APPLE),
    t("Réglages de dossier Finder (.DS_Store)", System, &[], &[&[(0, b"\x00\x00\x00\x01Bud1")]]).names(&[".ds_store"]).os(MAC),
    t("Journal FSEvents", System, &[], &[&[(0, b"1SLD")], &[(0, b"2SLD")], &[(0, b"3SLD")]]).os(MAC),
    t("Journal unifié Apple (tracev3)", System, &["tracev3"], &[&[(0, b"\x00\x10\x00\x00\x11\x00\x00\x00")]]).os(APPLE),
    t("Chaînes du journal unifié (uuidtext)", System, &[], &[&[(0, b"\x99\x88\x77\x66")]]).os(APPLE),
    t("Cache de chaînes du journal unifié (dsc)", System, &[], &[&[(0, b"hcsd")]]).os(APPLE),
    t("Journal ASL (macOS ancien)", System, &["asl"], &[&[(0, b"ASL DB\x00")]]).os(MAC),
    t("Index Spotlight (store.db)", System, &[], &[&[(0, b"8tsd")]]).names(&["store.db", ".store.db"]).os(APPLE),
    t("Flux Biome (SEGB)", System, &["segb"], &[&[(0, b"SEGB")], &[(52, b"SEGB")]]).os(APPLE),
    t("Inventaire de sauvegarde iOS (Manifest.mbdb)", System, &["mbdb"], &[&[(0, b"mbdb\x05\x00")]]).names(&["manifest.mbdb"]).os(IOS),
    // ================================================= artefacts Android
    t("Ressources Android (resources.arsc)", Other, &["arsc"], &[&[(0, b"\x02\x00\x0C\x00")]]).check(c::android_arsc).os(AND),
    t("Sauvegarde Android (adb backup)", Archive, &["ab"], &[&[(0, b"ANDROID BACKUP\n")]]).z().os(AND),
    // ================================================================ archives
    t("ZIP", Archive, &["zip"], &[&[(0, b"PK\x03\x04")], &[(0, b"PK\x05\x06")], &[(0, b"PK\x07\x08PK\x03\x04")]]).z().carve(Some(b"PK\x05\x06"), 8 * GIO),
    // Variantes ZIP : entrées caractéristiques (en-têtes locaux, répertoire central), sinon l'extension.
    t("Android (APK)", Archive, &["apk", "apks", "xapk"], &[]).z().base("ZIP").check(c::zip_apk).os(AND),
    t("Android App Bundle (AAB)", Archive, &["aab"], &[]).z().base("ZIP").check(c::zip_aab).os(AND),
    t("Java (JAR)", Archive, &["jar", "war", "ear"], &[]).z().base("ZIP").check(c::zip_jar),
    t("Application iOS (IPA)", Archive, &["ipa"], &[]).z().base("ZIP").check(c::zip_ipa).os(IOS),
    t("Paquet d'application Windows (APPX, MSIX)", Archive, &["appx", "msix", "appxbundle", "msixbundle"], &[]).z().base("ZIP").check(c::zip_appx).os(WIN),
    t("Image disque AFF4", Disk, &["aff4"], &[]).z().base("ZIP").check(c::zip_aff4),
    t("Google Earth (KMZ)", Archive, &["kmz"], &[]).z().base("ZIP").check(c::zip_kmz),
    t("Carte Apple Wallet (pkpass)", Archive, &["pkpass"], &[]).z().base("ZIP").check(c::zip_pkpass).os(IOS),
    t("Extension Firefox (XPI)", Archive, &["xpi"], &[]).z().base("ZIP"),
    t("Extension Chrome (CRX)", Archive, &["crx"], &[&[(0, b"Cr24")]]).z(),
    t("RAR", Archive, &["rar"], &[&[(0, b"Rar!\x1A\x07")]]).z(),
    t("7-Zip", Archive, &["7z"], &[&[(0, b"7z\xBC\xAF\x27\x1C")]]).z(),
    t("gzip", Archive, &["gz", "tgz", "odlgz"], &[&[(0, b"\x1F\x8B\x08")]]).z().carve(None, 0),
    t("bzip2", Archive, &["bz2", "tbz2", "tbz"], &[&[(0, b"BZh")]]).z().check(c::bzip2),
    t("XZ", Archive, &["xz", "txz"], &[&[(0, b"\xFD7zXZ\x00")]]).z(),
    t("Zstandard", Archive, &["zst", "tzst"], &[&[(0, b"\x28\xB5\x2F\xFD")]]).z(),
    t("LZ4", Archive, &["lz4"], &[&[(0, b"\x04\x22\x4D\x18")]]).z(),
    t("LZ4 Mozilla (jsonlz4)", Archive, &["jsonlz4", "baklz4", "mozlz4"], &[&[(0, b"mozLz40\x00")]]).z(),
    t("lzip", Archive, &["lz"], &[&[(0, b"LZIP")]]).z(),
    t("compress (.Z)", Archive, &["z", "taz"], &[&[(0, b"\x1F\x9D")]]).z(),
    t("LZMA", Archive, &["lzma", "tlz"], &[]).z().check(c::lzma_alone),
    t("LZFSE (Apple)", Archive, &["lzfse"], &[&[(0, b"bvx2")], &[(0, b"bvx1")], &[(0, b"bvxn")], &[(0, b"bvx-")]]).z().os(APPLE),
    t("Snappy (flux encadré)", Archive, &["sz", "snappy"], &[&[(0, b"\xFF\x06\x00\x00sNaPpY")]]).z(),
    t("LHA (LZH)", Archive, &["lzh", "lha"], &[&[(2, b"-lh0-")], &[(2, b"-lh5-")], &[(2, b"-lh6-")], &[(2, b"-lh7-")], &[(2, b"-lhd-")], &[(2, b"-lzs-")]]).z(),
    t("ARJ", Archive, &["arj"], &[&[(0, b"\x60\xEA")]]).z().check(arj),
    t("ACE", Archive, &["ace"], &[&[(7, b"**ACE**")]]).z(),
    t("Cabinet", Archive, &["cab"], &[&[(0, b"MSCF\x00\x00\x00\x00")]]).z(),
    t("Cabinet InstallShield", Archive, &["cab"], &[&[(0, b"ISc(")]]).z().os(WIN),
    t("Compression MS-DOS (SZDD)", Archive, &[], &[&[(0, b"SZDD\x88\xF0\x27\x33")]]).z().os(WIN),
    t("Image Windows (WIM, ESD)", Archive, &["wim", "esd", "swm"], &[&[(0, b"MSWIM\x00\x00\x00")], &[(0, b"WLPWM\x00\x00\x00")]]).z().os(WIN),
    t("TAR", Archive, &["tar"], &[&[(257, b"ustar")]]),
    t("TAR (ancien format)", Archive, &["tar"], &[]).check(c::tar_v7),
    t("Archive ar (paquet Debian)", Archive, &["deb", "a", "ar", "udeb", "ipk"], &[&[(0, b"!<arch>\n")]]),
    t("Paquet RPM", Archive, &["rpm"], &[&[(0, b"\xED\xAB\xEE\xDB")]]).z(),
    t("Archive cpio", Archive, &["cpio"], &[&[(0, b"070701")], &[(0, b"070702")], &[(0, b"070707")]]),
    t("Archive XAR (paquet macOS)", Archive, &["xar", "pkg", "xip"], &[&[(0, b"xar!")]]).z().os(MAC),
    t("Apple Archive (AAR)", Archive, &["aar", "yaa"], &[&[(0, b"AA01")], &[(0, b"YAA1")]]).z().os(APPLE),
    // ============================================================ exécutables
    t("Exécutable Windows (PE)", Executable, &["exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "drv", "mui", "winmd", "ax"], &[&[(0, b"MZ")]]).check(c::pe).os(WIN),
    t("Application UEFI (PE)", Executable, &["efi"], &[]).base("Exécutable Windows (PE)").check(c::pe_efi),
    t("Assembly .NET (PE)", Executable, &[], &[]).base("Exécutable Windows (PE)").check(c::pe_dotnet).os(WIN),
    t("Bibliothèque Windows (DLL)", Executable, &[], &[]).base("Exécutable Windows (PE)").check(c::pe_dll).os(WIN),
    t("Pilote Windows (PE natif)", Executable, &[], &[]).base("Exécutable Windows (PE)").check(c::pe_driver).os(WIN),
    t("Exécutable MS-DOS ou Windows 16 bits (MZ)", Executable, &["exe", "dll", "drv", "sys"], &[&[(0, b"MZ")]]).check(c::mz_dos).os(WIN),
    t("Exécutable ELF", Executable, &["so", "elf", "ko", "o", "axf", "oat", "odex"], &[&[(0, b"\x7FELF")]]).os(LINAND),
    t("Vidage mémoire ELF (core)", Disk, &["core", "vmcore"], &[]).base("Exécutable ELF").check(c::elf_core).names(&["core", "core.*", "vmcore", "kcore"]),
    t("Objet ELF relogeable (.o, .ko)", Executable, &["o", "ko"], &[]).base("Exécutable ELF").check(c::elf_relocatable),
    t("Application AppImage", Executable, &["appimage"], &[]).base("Exécutable ELF").check(c::appimage).os(LIN),
    t("Code Android compilé (OAT, ODEX)", Executable, &["oat", "odex"], &[]).base("Exécutable ELF").os(AND),
    t(
        "Exécutable Mach-O",
        Executable,
        &["dylib", "bundle", "kext"],
        &[&[(0, b"\xCF\xFA\xED\xFE")], &[(0, b"\xCE\xFA\xED\xFE")], &[(0, b"\xFE\xED\xFA\xCF")], &[(0, b"\xFE\xED\xFA\xCE")]],
    )
    .os(APPLE),
    t("Vidage mémoire Mach-O (core)", Disk, &["core"], &[]).base("Exécutable Mach-O").check(c::macho_core).os(MAC),
    t("Bibliothèque Mach-O (dylib)", Executable, &["dylib"], &[]).base("Exécutable Mach-O").check(c::macho_dylib).os(APPLE),
    t("Exécutable Mach-O universel", Executable, &[], &[&[(0, b"\xCA\xFE\xBA\xBE")]]).check(c::macho_fat).os(APPLE),
    t("Classe Java", Executable, &["class"], &[&[(0, b"\xCA\xFE\xBA\xBE")]]).check(c::java_class),
    t("Classe Java / Mach-O universel", Executable, &["class"], &[&[(0, b"\xCA\xFE\xBA\xBE")]]),
    t("Dalvik (DEX)", Executable, &["dex"], &[&[(0, b"dex\n")]]).check(c::dex).os(AND),
    t("Dalvik optimisé (ODEX)", Executable, &["odex"], &[&[(0, b"dey\n")]]).os(AND),
    t("Dalvik vérifié (VDEX)", Executable, &["vdex"], &[&[(0, b"vdex")]]).os(AND),
    t("Image ART Android", Executable, &["art"], &[&[(0, b"art\n")]]).check(c::dex).os(AND),
    t("Cache partagé dyld (Apple)", Executable, &[], &[&[(0, b"dyld_v1")]]).names(&["dyld_shared_cache_*"]).os(APPLE),
    t("Micrologiciel Apple (IMG4, IM4P)", Executable, &["img4", "im4p", "im4m"], &[&[(0, b"\x30")]]).check(c::img4).os(APPLE),
    t("Noyau Linux (bzImage)", Executable, &[], &[&[(0x202, b"HdrS")]]).names(&["vmlinuz*", "bzimage", "kernel"]).os(LIN),
    t("WebAssembly", Executable, &["wasm"], &[&[(0, b"\x00asm")]]).check(c::wasm),
    t("Script", Executable, &["sh", "bash", "zsh", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "wsf", "applescript", "command"], &[]).txt(),
    // ======================================================= bases et journaux
    t("SQLite", Database, &["sqlite", "sqlite3", "db3", "sqlitedb", "storedata"], &[&[(0, b"SQLite format 3\x00")]]),
    // Variantes SQLite : les tables du schéma, sinon le nom du fichier.
    t("Messages Apple (sms.db, chat.db)", Database, &[], &[]).base("SQLite").check(c::db_apple_messages).names(&["sms.db", "chat.db"]).os(APPLE),
    t("Appels iOS (CallHistory)", Database, &[], &[]).base("SQLite").check(c::db_ios_calls).names(&["callhistory.storedata", "call_history.db"]).os(IOS),
    t("Contacts iOS (AddressBook)", Database, &[], &[]).base("SQLite").check(c::db_ios_contacts).names(&["addressbook.sqlitedb"]).os(IOS),
    t("Photothèque Apple (Photos.sqlite)", Database, &[], &[]).base("SQLite").check(c::db_apple_photos).names(&["photos.sqlite"]).os(APPLE),
    t("Activité Apple (KnowledgeC)", Database, &[], &[]).base("SQLite").check(c::db_apple_knowledge).names(&["knowledgec.db"]).os(APPLE),
    t("Interactions Apple (interactionC)", Database, &[], &[]).base("SQLite").check(c::db_apple_interactions).names(&["interactionc.db"]).os(APPLE),
    t("Notes Apple (NoteStore)", Database, &[], &[]).base("SQLite").check(c::db_apple_notes).names(&["notestore.sqlite"]).os(APPLE),
    t("WhatsApp iOS (ChatStorage)", Database, &[], &[]).base("SQLite").check(c::db_ios_whatsapp).names(&["chatstorage.sqlite"]).os(IOS),
    t("Inventaire de sauvegarde iOS (Manifest.db)", Database, &[], &[]).base("SQLite").check(c::db_ios_backup).names(&["manifest.db"]).os(IOS),
    t("Téléchargements macOS (QuarantineEvents)", Database, &[], &[]).base("SQLite").check(c::db_mac_quarantine).names(&["com.apple.launchservices.quarantineeventsv2"]).os(MAC),
    t("Autorisations macOS (TCC.db)", Database, &[], &[]).base("SQLite").check(c::db_mac_tcc).names(&["tcc.db"]).os(MAC),
    t("SMS et MMS Android (mmssms.db)", Database, &[], &[]).base("SQLite").check(c::db_android_sms).names(&["mmssms.db"]).os(AND),
    t("Contacts Android (contacts2.db)", Database, &[], &[]).base("SQLite").check(c::db_android_contacts).names(&["contacts2.db"]).os(AND),
    t("Journal d'appels Android (calllog.db)", Database, &[], &[]).base("SQLite").check(c::db_android_calls).names(&["calllog.db"]).os(AND),
    t("WhatsApp Android (msgstore.db)", Database, &[], &[]).base("SQLite").check(c::db_android_whatsapp).names(&["msgstore.db"]).os(AND),
    t("Contacts WhatsApp (wa.db)", Database, &[], &[]).base("SQLite").check(c::db_whatsapp_contacts).names(&["wa.db"]).os(AND),
    t("Telegram (cache4.db)", Database, &[], &[]).base("SQLite").check(c::db_telegram).names(&["cache4.db"]).os(AND),
    t("Chronologie Windows (ActivitiesCache.db)", Database, &[], &[]).base("SQLite").check(c::db_win_timeline).names(&["activitiescache.db"]).os(WIN),
    t("Notifications Windows (wpndatabase.db)", Database, &[], &[]).base("SQLite").check(c::db_win_notifications).names(&["wpndatabase.db"]).os(WIN),
    t("Pense-bêtes Windows (plum.sqlite)", Database, &[], &[]).base("SQLite").names(&["plum.sqlite"]).os(WIN),
    t("Journal WAL SQLite (-wal)", Database, &["wal"], &[&[(0, b"\x37\x7F\x06\x82")], &[(0, b"\x37\x7F\x06\x83")]]).names(&["*-wal"]),
    t("Journal d'annulation SQLite (-journal)", Database, &[], &[&[(0, b"\xD9\xD5\x05\xF9\x20\xA1\x63\xD7")]]).names(&["*-journal"]),
    t("Index WAL SQLite (-shm)", Database, &["shm"], &[&[(0, b"\x18\xE2\x2D\x00")]]).names(&["*-shm"]),
    t("Base ESE", Database, &["edb", "dit"], &[&[(4, b"\xEF\xCD\xAB\x89")]]).os(WIN),
    // Variantes ESE : sans marque propre, reconnues au nom du fichier.
    t("Usage des ressources (SRUM)", System, &[], &[]).base("Base ESE").names(&["srudb.dat"]).os(WIN),
    t("Index Windows Search (Windows.edb)", System, &[], &[]).base("Base ESE").names(&["windows.edb"]).os(WIN),
    t("Annuaire Active Directory (NTDS.dit)", System, &[], &[]).base("Base ESE").names(&["ntds.dit"]).os(WIN),
    t("Historique Windows Update (DataStore.edb)", System, &[], &[]).base("Base ESE").names(&["datastore.edb"]).os(WIN),
    t("Accès utilisateurs Windows Server (UAL)", System, &[], &[]).base("Base ESE").names(&["current.mdb", "systemidentity.mdb", "{*}.mdb"]).os(WIN),
    t("File d'attente BITS (qmgr.db)", System, &[], &[]).base("Base ESE").names(&["qmgr.db"]).os(WIN),
    t("Base Access (MDB, ACCDB)", Database, &["mdb", "accdb", "mde", "accde"], &[&[(0, b"\x00\x01\x00\x00Standard Jet DB\x00")], &[(0, b"\x00\x01\x00\x00Standard ACE DB\x00")]])
        .os(WIN),
    t(
        "Base Berkeley DB",
        Database,
        &["bdb"],
        &[
            &[(12, b"\x62\x31\x05\x00")],
            &[(12, b"\x00\x05\x31\x62")],
            &[(12, b"\x61\x15\x06\x00")],
            &[(12, b"\x00\x06\x15\x61")],
            &[(12, b"\x53\x22\x04\x00")],
            &[(12, b"\x00\x04\x22\x53")],
        ],
    )
    .check(c::berkeley_db),
    t("Portefeuille Bitcoin (wallet.dat)", Crypto, &[], &[]).base("Base Berkeley DB").names(&["wallet.dat"]).enc(),
    t("Base Realm", Database, &["realm"], &[&[(16, b"T-DB")]]).os(MOBILE),
    t("Capture réseau (PCAP)", Database, &["pcap", "cap"], &[&[(0, b"\xD4\xC3\xB2\xA1")], &[(0, b"\xA1\xB2\xC3\xD4")], &[(0, b"\x4D\x3C\xB2\xA1")], &[(0, b"\xA1\xB2\x3C\x4D")]]),
    t("Capture réseau (PCAPNG)", Database, &["pcapng", "ntar"], &[&[(0, b"\x0A\x0D\x0D\x0A"), (8, b"\x4D\x3C\x2B\x1A")], &[(0, b"\x0A\x0D\x0D\x0A"), (8, b"\x1A\x2B\x3C\x4D")]]),
    // ========================================= disques, volumes et mémoire
    t("Image disque EnCase (E01, Ex01)", Disk, &["e01", "ex01", "s01"], &[&[(0, b"EVF\x09\x0D\x0A\xFF\x00")], &[(0, b"EVF2\x0D\x0A\x81\x00")]]),
    t("Image logique EnCase (L01, Lx01)", Disk, &["l01", "lx01"], &[&[(0, b"LVF\x09\x0D\x0A\xFF\x00")], &[(0, b"LEF2\x0D\x0A\x81\x00")]]),
    t("Image FTK (AD1)", Disk, &["ad1"], &[&[(0, b"ADSEGMENTEDFILE\x00")]]),
    t("Image AFF (ancien format)", Disk, &["afd"], &[&[(0, b"AFF10\r\n\x00")]]),
    t("Disque virtuel VHD", Disk, &["vhd", "avhd"], &[&[(0, b"conectix")]]).deep(&[Deep { at: -512, bytes: b"conectix" }]),
    t("Disque virtuel VHDX", Disk, &["vhdx", "avhdx"], &[&[(0, b"vhdxfile")]]),
    t("Disque virtuel VMDK", Disk, &["vmdk"], &[&[(0, b"KDMV")], &[(0, b"COWD")], &[(0, b"# Disk DescriptorFile")]]),
    t("Disque virtuel QCOW", Disk, &["qcow2", "qcow", "qcow2c"], &[&[(0, b"QFI\xFB")]]),
    t("Disque virtuel VDI", Disk, &["vdi"], &[&[(64, b"\x7F\x10\xDA\xBE")]]),
    t("Disque virtuel Parallels (HDD)", Disk, &["hdd", "hds"], &[&[(0, b"WithoutFreeSpace")], &[(0, b"WithouFreSpacExt")]]).os(MAC),
    t("Image disque Apple (DMG)", Disk, &["dmg"], &[]).deep(&[Deep { at: -512, bytes: b"koly" }]).os(MAC),
    t("Image disque Apple clairsemée (sparseimage)", Disk, &["sparseimage"], &[&[(0, b"sprs")]]).os(MAC),
    t("Cliché instantané de volume (VSS)", Disk, &[], &[&[(0, b"\x6B\x87\x08\x38\x76\xC1\x48\x4E\xB7\xAE\x04\x04\x6E\x6C\xC7\x52")]]).check(c::vss_store).os(WIN),
    t("Disque partitionné (GPT)", Disk, &[], &[&[(512, b"EFI PART")]]),
    t("Carte de partitions Apple (APM)", Disk, &[], &[&[(0, b"ER"), (512, b"PM\x00\x00")]]).os(MAC),
    t("Volume physique LVM", Disk, &[], &[&[(512, b"LABELONE"), (536, b"LVM2 001")]]).os(LIN),
    t("Membre de grappe RAID Linux (md)", Disk, &[], &[&[(0, b"\xFC\x4E\x2B\xA9")]]).check(c::md_raid).deep(&[Deep { at: 4096, bytes: b"\xFC\x4E\x2B\xA9" }]).os(LIN),
    t("Volume NTFS", Disk, &[], &[&[(3, b"NTFS    ")]]).check(c::boot_sector).os(WIN),
    t("Volume exFAT", Disk, &[], &[&[(3, b"EXFAT   ")]]),
    t("Volume ReFS", Disk, &[], &[&[(3, b"ReFS\x00\x00\x00\x00")]]).os(WIN),
    t("Volume FAT", Disk, &["ima", "vfd", "flp"], &[&[(54, b"FAT12   ")], &[(54, b"FAT16   ")], &[(54, b"FAT     ")], &[(82, b"FAT32   ")]]).check(c::boot_sector),
    t("Volume HFS+", Disk, &[], &[&[(1024, b"H+\x00\x04")], &[(1024, b"HX\x00\x05")]]).os(MAC),
    t("Conteneur APFS", Disk, &[], &[&[(32, b"NXSB")]]).check(c::apfs).os(APPLE),
    t("Volume ext2/3/4", Disk, &[], &[&[(0x438, b"\x53\xEF")]]).check(c::ext_superblock).os(LINAND),
    t("Volume XFS", Disk, &[], &[&[(0, b"XFSB")]]).check(c::xfs).os(LIN),
    t("Volume Btrfs", Disk, &[], &[]).deep(&[Deep { at: 0x10040, bytes: b"_BHRfS_M" }]).os(LIN),
    t("Volume F2FS", Disk, &[], &[&[(1024, b"\x10\x20\xF5\xF2")]]).os(LINAND),
    t("Volume EROFS", Disk, &[], &[&[(1024, b"\xE2\xE1\xF5\xE0")]]).os(LINAND),
    t("Système de fichiers SquashFS", Disk, &["squashfs", "sfs", "snap"], &[&[(0, b"hsqs")], &[(0, b"sqsh")]]).check(squashfs).os(LINAND),
    t("Système de fichiers cramfs", Disk, &[], &[&[(0, b"\x45\x3D\xCD\x28")], &[(0, b"\x28\xCD\x3D\x45")]]).os(LINAND),
    t("Système de fichiers UBIFS", Disk, &["ubi", "ubifs"], &[&[(0, b"\x31\x18\x10\x06")], &[(0, b"UBI#")]]).os(LINAND),
    t("Espace d'échange Linux (swap)", Disk, &["swap"], &[&[(4086, b"SWAPSPACE2")], &[(4086, b"SWAP-SPACE")]])
        .deep(&[Deep { at: 16374, bytes: b"SWAPSPACE2" }, Deep { at: 65526, bytes: b"SWAPSPACE2" }])
        .os(LIN),
    t("Image ISO 9660", Disk, &["iso", "toast"], &[]).deep(&[Deep { at: 0x8001, bytes: b"CD001" }, Deep { at: 0x9311, bytes: b"CD001" }, Deep { at: 0x9319, bytes: b"CD001" }]),
    t("Image UDF", Disk, &["udf", "iso"], &[]).deep(&[Deep { at: 0x8001, bytes: b"BEA01" }]),
    t("Image clairsemée Android (sparse)", Disk, &["simg"], &[&[(0, b"\x3A\xFF\x26\xED")]]).os(AND),
    t("Image d'amorçage Android (boot.img)", Disk, &[], &[&[(0, b"ANDROID!")], &[(0, b"VNDRBOOT")]]).os(AND),
    t("Métadonnées de vérification Android (vbmeta)", Disk, &[], &[&[(0, b"AVB0")]]).os(AND),
    t("Arborescence de périphériques Android (dtbo)", Disk, &[], &[&[(0, b"\xD7\xB7\xAB\x1E")]]).os(AND),
    t("Arborescence de périphériques (DTB)", Disk, &["dtb", "dtbo"], &[&[(0, b"\xD0\x0D\xFE\xED")]]).os(LINAND),
    t("Mise à jour Android (payload.bin)", Disk, &[], &[&[(0, b"CrAU")]]).names(&["payload.bin"]).os(AND),
    t("Partition dynamique Android (super.img)", Disk, &[], &[]).deep(&[Deep { at: 4096, bytes: b"gDla" }]).os(AND),
    t("Mémoire vive LiME", Disk, &["lime"], &[&[(0, b"EMiL")]]).check(c::lime).os(LINAND),
    t("Vidage mémoire Windows (complet ou noyau)", Disk, &["dmp"], &[&[(0, b"PAGEDUMP")], &[(0, b"PAGEDU64")]]).names(&["memory.dmp"]).os(WIN),
    t("Minividage Windows (minidump)", Disk, &["dmp", "mdmp", "hdmp"], &[&[(0, b"MDMP\x93\xA7")]]).os(WIN),
    t("Fichier d'hibernation Windows", Disk, &["sys"], &[&[(0, b"hibr")], &[(0, b"HIBR")], &[(0, b"wake")], &[(0, b"WAKE")]]).check(c::hiberfil).names(&["hiberfil.sys"]).os(WIN),
    t("Fichier d'échange Windows (pagefile.sys)", Disk, &[], &[]).names(&["pagefile.sys", "swapfile.sys"]).os(WIN),
    t("Image de veille macOS (sleepimage)", Disk, &[], &[]).names(&["sleepimage"]).os(MAC),
    t(
        "État de machine virtuelle VMware",
        Disk,
        &["vmsn", "vmss"],
        &[&[(0, b"\xD0\xBE\xD2\xBE")], &[(0, b"\xD1\xBA\xD1\xBA")], &[(0, b"\xD2\xBE\xD2\xBE")], &[(0, b"\xD3\xBE\xD3\xBE")]],
    )
    .check(c::vmware_state),
    t("Mémoire de machine virtuelle VMware (vmem)", Disk, &["vmem"], &[]),
    // Table de partitions seule : en dernier, après les secteurs d'amorce des systèmes de fichiers.
    t("Disque partitionné (MBR)", Disk, &[], &[&[(510, b"\x55\xAA")]]).check(c::mbr),
    t("Image disque", Disk, &["img", "dd", "raw", "ima", "dsk", "vfd"], &[]),
    // ============================================================= chiffrement
    t("Volume LUKS", Crypto, &["luks"], &[&[(0, b"LUKS\xBA\xBE")]]).enc().os(LIN),
    t("Volume BitLocker", Crypto, &[], &[&[(3, b"-FVE-FS-")]]).enc().os(WIN),
    t("KeePass (KDBX)", Crypto, &["kdbx"], &[&[(0, b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5")]]).enc(),
    t("KeePass 1 (KDB)", Crypto, &["kdb"], &[&[(0, b"\x03\xD9\xA2\x9A\x65\xFB\x4B\xB5")]]).enc(),
    t("Password Safe (PSAFE3)", Crypto, &["psafe3"], &[&[(0, b"PWS3")]]).enc(),
    t("Message PGP", Crypto, &["pgp", "gpg", "asc"], &[&[(0, b"-----BEGIN PGP MESSAGE")]]).enc().txt(),
    t(
        "Clé ou signature PGP (armure ASCII)",
        Crypto,
        &["asc", "key"],
        &[&[(0, b"-----BEGIN PGP PUBLIC KEY BLOCK")], &[(0, b"-----BEGIN PGP PRIVATE KEY BLOCK")], &[(0, b"-----BEGIN PGP SIGNED MESSAGE")], &[(0, b"-----BEGIN PGP SIGNATURE")]],
    )
    .txt(),
    t("Message OpenPGP binaire", Crypto, &["gpg", "pgp"], &[]).check(c::openpgp).enc(),
    t("Clé OpenPGP binaire (trousseau)", Crypto, &["gpg", "pgp", "key"], &[]).check(c::openpgp_key),
    t("Fichier age", Crypto, &["age"], &[&[(0, b"age-encryption.org/v1")]]).enc(),
    // « Salted__ », ou son codage base64 (option -a d'openssl enc).
    t("OpenSSL (chiffré)", Crypto, &["enc"], &[&[(0, b"Salted__")], &[(0, b"U2FsdGVkX1")]]).enc(),
    t("Image disque Apple chiffrée", Crypto, &[], &[&[(0, b"encrcdsa")]]).deep(&[Deep { at: -512, bytes: b"cdsaencr" }]).enc().os(MAC),
    t("Trousseau Apple (keychain)", Crypto, &["keychain", "keychain-db"], &[&[(0, b"kych")]]).enc().os(MAC),
    t("Trousseau GnuPG (keybox)", Crypto, &["kbx"], &[&[(8, b"KBXf")]]).names(&["pubring.kbx"]),
    t("Magasin de clés Java (JKS, JCEKS)", Crypto, &["jks", "keystore", "jceks", "bks"], &[&[(0, b"\xFE\xED\xFE\xED")], &[(0, b"\xCE\xCE\xCE\xCE")]]).check(c::java_keystore).enc(),
    t("Magasin de clés PKCS#12 (PFX)", Crypto, &["pfx", "p12"], &[&[(0, b"\x30")]]).check(c::pkcs12).enc(),
    t("Signature PKCS#7 (catalogue, Authenticode)", Crypto, &["p7b", "p7s", "p7c", "spc"], &[&[(0, b"\x30")]]).check(c::pkcs7),
    t("Certificat X.509 (DER)", Crypto, &["cer", "crt", "der"], &[&[(0, b"\x30")]]).check(c::x509_der),
    t("Clé ou certificat PEM", Crypto, &["pem", "crt", "cer", "key", "csr", "p7b", "p7c"], &[&[(0, b"-----BEGIN ")]]).txt(),
    t("Clé privée OpenSSH", Crypto, &[], &[&[(0, b"-----BEGIN OPENSSH PRIVATE KEY-----")]])
        .base("Clé ou certificat PEM")
        .names(&["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"])
        .txt(),
    t(
        "Clé privée (PEM)",
        Crypto,
        &["key"],
        &[
            &[(0, b"-----BEGIN PRIVATE KEY-----")],
            &[(0, b"-----BEGIN RSA PRIVATE KEY-----")],
            &[(0, b"-----BEGIN EC PRIVATE KEY-----")],
            &[(0, b"-----BEGIN DSA PRIVATE KEY-----")],
            &[(0, b"-----BEGIN ENCRYPTED PRIVATE KEY-----")],
        ],
    )
    .base("Clé ou certificat PEM")
    .txt(),
    t("Certificat X.509 (PEM)", Crypto, &["crt", "cer"], &[&[(0, b"-----BEGIN CERTIFICATE-----")], &[(0, b"-----BEGIN TRUSTED CERTIFICATE-----")]])
        .base("Clé ou certificat PEM")
        .txt(),
    t(
        "Clé publique SSH",
        Crypto,
        &["pub"],
        &[&[(0, b"ssh-rsa AAAA")], &[(0, b"ssh-ed25519 AAAA")], &[(0, b"ssh-dss AAAA")], &[(0, b"ecdsa-sha2-nistp")], &[(0, b"sk-ssh-ed25519@openssh.com AAAA")]],
    )
    .txt(),
    t("Objet chiffré DPAPI (Windows)", Crypto, &[], &[]).check(c::dpapi_blob).enc().os(WIN),
    t("Clé maîtresse DPAPI (Windows)", Crypto, &[], &[]).check(c::dpapi_masterkey).enc().os(WIN),
    t("Conteneur VeraCrypt / TrueCrypt", Crypto, &["hc", "tc"], &[]),
    t("Base WhatsApp chiffrée (crypt12 à crypt15)", Crypto, &["crypt12", "crypt14", "crypt15"], &[]).enc().os(MOBILE),
    t("Schéma de verrouillage Android (ancien format)", Crypto, &[], &[]).names(&["gesture.key", "password.key"]).os(AND),
    // =================================================================== polices
    t("Police TrueType / OpenType", Other, &["ttf", "otf", "ttc"], &[&[(0, b"\x00\x01\x00\x00")], &[(0, b"OTTO")], &[(0, b"true")], &[(0, b"typ1")]]).check(c::ttf),
    t("Collection de polices (TTC)", Other, &["ttc"], &[&[(0, b"ttcf")]]),
    t("Police web (WOFF)", Other, &["woff", "woff2"], &[&[(0, b"wOFF")], &[(0, b"wOF2")]]).z(),
    t("Conteneur RIFF", Other, &[], &[&[(0, RIFF)]]),
    // ===================================================================== texte
    // Reconnus par le contenu (voir `text::sniff_text`), puis précisés.
    t("HTML", Text, &["html", "htm", "xhtml", "mht", "mhtml"], &[]),
    t("JSON", Text, &["json"], &[]),
    t("Rapport de plantage Apple (.ips)", System, &["ips"], &[]).base("JSON").txt().os(APPLE),
    t(p2p::TRANSMISSION_JSON, PeerToPeer, &[], &[]).base("JSON").check(c::transmission_json).txt(),
    t("XML", Text, &["xml", "xsl", "xaml", "config", "manifest"], &[]),
    t("Liste de propriétés XML (plist)", System, &["plist"], &[]).base("XML").check(c::plist_xml).txt().os(APPLE),
    t("Tâche planifiée Windows (XML)", System, &[], &[]).base("XML").check(c::task_xml).txt().os(WIN),
    t("Profil Wi-Fi Windows (XML)", System, &[], &[]).base("XML").check(c::wlan_profile).txt().os(WIN),
    t("Fichier de réponses Windows (unattend.xml)", System, &[], &[]).base("XML").check(c::unattend_xml).names(&["unattend.xml", "autounattend.xml", "sysprep.xml"]).txt().os(WIN),
    t("Préférences Android (shared_prefs)", System, &[], &[]).base("XML").check(c::android_prefs).txt().os(AND),
    t("Documents récents (xbel)", System, &["xbel"], &[]).base("XML").check(c::xbel).names(&["recently-used.xbel"]).txt().os(LIN),
    t("Carte KML", Document, &["kml"], &[]).base("XML").check(c::kml).txt(),
    t(p2p::DCPP_FILE, PeerToPeer, &[], &[]).base("XML").check(c::dcpp_queue).txt(),
    t(p2p::DCPP_LISTE, PeerToPeer, &[], &[]).base("XML").check(c::dcpp_filelist).txt(),
    t("SVG", Image, &["svg"], &[]).txt(),
    t(
        "Texte",
        Text,
        &[
            "txt", "log", "csv", "tsv", "ini", "inf", "cfg", "conf", "md", "yml", "yaml", "toml", "js", "css", "py", "c", "h", "cpp", "rs", "java", "sql", "php", "rb", "go",
            "tex", "srt", "vtt", "ts",
        ],
        &[],
    ),
    t(p2p::LIENS, PeerToPeer, &["emulecollection"], &[]).base("Texte").check(c::liens_p2p).txt(),
    t(p2p::EMULE_INI, PeerToPeer, &[], &[]).base("Texte").check(c::emule_ini).txt(),
    t(p2p::EMULE_RECHERCHES, PeerToPeer, &[], &[]).base("Texte").names(&["ac_searchstrings.dat"]).txt(),
    t(p2p::EMULE_LISTES, PeerToPeer, &[], &[]).base("Texte").names(&["shareddir.dat", "sharedsubdir.dat", "staticservers.dat", "ac_servermeturls.dat", "ac_ipfilterupdateurls.dat"]).txt(),
    t(p2p::QBITTORRENT_INI, PeerToPeer, &[], &[]).base("Texte").names(&["qbittorrent.ini", "qbittorrent.conf", "qbittorrent-data.ini", "qbittorrent-data.conf"]).txt(),
    t("Export de registre (.reg)", System, &["reg"], &[]).base("Texte").check(c::reg_export).txt().os(WIN),
    t("Marque de provenance (Zone.Identifier)", System, &[], &[]).base("Texte").check(c::zone_identifier).names(&["*:zone.identifier"]).txt().os(WIN),
    t("Connexion Bureau à distance (.rdp)", System, &["rdp"], &[]).base("Texte").check(c::rdp_file).txt().os(WIN),
    t("Journal d'installation de pilotes (setupapi)", System, &[], &[])
        .base("Texte")
        .check(c::setupapi_log)
        .names(&["setupapi.dev.log", "setupapi.app.log", "setupapi.log"])
        .txt()
        .os(WIN),
    t("Historique PowerShell (PSReadLine)", System, &[], &[]).base("Texte").names(&["consolehost_history.txt"]).txt().os(WIN),
    t("Rapport d'erreur Windows (.wer)", System, &["wer"], &[]).base("Texte").txt().os(WIN),
    t("Contact vCard", Document, &["vcf", "vcard"], &[]).base("Texte").check(c::vcard).txt(),
    t("Agenda iCalendar", Document, &["ics", "ical", "ifb"], &[]).base("Texte").check(c::icalendar).txt(),
    t("Comptes Unix (passwd, shadow, group)", System, &[], &[])
        .base("Texte")
        .check(c::unix_accounts)
        .names(&["passwd", "shadow", "group", "gshadow", "master.passwd", "passwd-", "shadow-"])
        .txt()
        .os(UNIX),
    t("Historique du shell", System, &[], &[])
        .base("Texte")
        .names(&[
            ".bash_history",
            ".zsh_history",
            ".sh_history",
            ".ash_history",
            "fish_history",
            ".python_history",
            ".mysql_history",
            ".psql_history",
            ".sqlite_history",
            ".lesshst",
            ".viminfo",
            ".node_repl_history",
        ])
        .txt()
        .os(UNIX),
    t("Clés SSH autorisées et hôtes connus", System, &[], &[]).base("Texte").names(&["authorized_keys", "authorized_keys2", "known_hosts", "known_hosts.old"]).txt().os(UNIX),
    t("Journal système Unix (texte)", System, &[], &[]).base("Texte").names(&["syslog", "auth.log", "kern.log", "daemon.log", "system.log"]).txt().os(UNIX),
    // XML binaires d'Android : après le XML textuel, pour qu'un « .xml » vide ou
    // illisible reste un XML ordinaire (leur signature, elle, ne se confond avec rien).
    t("XML binaire Android (ABX)", System, &["xml"], &[&[(0, b"ABX\x00")]]).os(AND),
    t("XML compilé Android (AXML)", Other, &["xml"], &[&[(0, b"\x03\x00\x08\x00")]]).check(c::android_xml).os(AND),
];

/// MP3 : balise ID3, ou trames audio MPEG cohérentes.
fn mp3(s: &super::Sample) -> bool {
    s.head.starts_with(b"ID3") || c::mp3_frames(s)
}

/// Ruche : version majeure 1 et mineure de 1 à 6 (NT 3.5 à Windows 11).
fn regf(s: &super::Sample) -> bool {
    crate::catalog::le32(s.head, 0x14) == 1 && (1..=6).contains(&crate::catalog::le32(s.head, 0x18))
}

/// ARJ : taille d'en-tête de base plausible.
fn arj(s: &super::Sample) -> bool {
    (1..=2600).contains(&crate::catalog::le16(s.head, 2))
}

/// SquashFS : version 4 (ou 2, 3 pour les très anciens), dans l'ordre des octets de la signature.
fn squashfs(s: &super::Sample) -> bool {
    let v = if s.head.starts_with(b"hsqs") { crate::catalog::le16(s.head, 28) } else { crate::catalog::be16(s.head, 28) };
    (2..=4).contains(&v)
}

/// JPEG XL : la boîte de tête, ou le flux nu (deux octets seulement : l'extension doit le confirmer).
fn jxl(s: &super::Sample) -> bool {
    s.head.starts_with(b"\x00\x00\x00\x0CJXL ") || s.ext == "jxl"
}

//! Un valideur par format. Chacun relit le candidat depuis son en-tête, comme
//! le ferait un décodeur, et rend :
//!  - `None` s'il n'y a rien de sûr à garder ;
//!  - sinon la longueur exacte du fichier et ce qu'elle vaut (`Reliability`).
//!
//! Trois façons de trouver la fin, de la plus sûre à la moins sûre :
//!  1. parcours de structure avec sommes de contrôle (PNG, ZIP, gzip) : « fiable » ;
//!  2. parcours de structure sans contrôle du contenu (JPEG, GIF, MP4, RIFF) : « probable » ;
//!  3. taille déclarée dans l'en-tête (BMP, SQLite) ou fin reliée au début par
//!     un pointeur (PDF) : « probable ».
//!
//! Un fichier coupé ne ressort « partiel » que si son début forme une suite
//! d'éléments entiers et validés ; les formats de la troisième famille, où
//! rien ne se vérifie en chemin, sont alors écartés plutôt que devinés.

use super::inflate::{inflate, Crc32};
use super::Reader;
use super::Reliability::{self, Consistent, Partial, Verified};
use crate::catalog::{le16, le32, le64};
use crate::sig::FileType;

#[derive(Clone, Copy)]
pub(super) struct Found {
    pub len: u64,
    pub level: Reliability,
    /// Extension plus précise que celle du type reconnu à l'en-tête (docx pour un ZIP…).
    pub ext: Option<&'static str>,
}

pub(super) type Carver = fn(&mut Reader) -> Option<Found>;

/// Valideur d'un type de la table des signatures, s'il y en a un. Plusieurs
/// types partagent un valideur (les RIFF, les boîtes ISO, les TIFF) : le type
/// retenu pour un en-tête est celui dont la signature est la plus longue
/// (`carve::run`), et le valideur affine l'extension d'après la structure.
pub(super) fn carver_for(t: &FileType) -> Option<Carver> {
    use super::{archives, artefacts, bases, cles, disques, estime, flux, images, medias, systeme};
    use crate::p2p::noms as p2p;
    Some(match t.name {
        // ---------------------------------------------------------- images
        "JPEG" => jpeg,
        "PNG" => png,
        "GIF" => gif,
        "BMP" => bmp,
        "WebP" | "AVI" | "WAV" | "Voix Qualcomm (QCP)" | "MIDI (RIFF)" | "Vidéo CD (RIFF CDXA)" | "Curseur animé Windows" | "Conteneur RIFF" => riff,
        "HEIF / AVIF" | "Canon RAW 3 (CR3)" | "M4A" | "3GP" | "QuickTime" | "MP4" => bmff,
        "TIFF" | "Canon RAW 2 (CR2)" | "Olympus RAW (ORF)" | "Panasonic RAW (RW2)" => medias::tiff,
        "BigTIFF" => images::bigtiff,
        "JPEG 2000" => images::jpeg2000,
        "JPEG XL" => images::jpegxl,
        "JPEG XR (HD Photo)" => images::jpegxr,
        "Fujifilm RAW (RAF)" => images::raf,
        "Canon RAW (CRW)" | "Image GIMP (XCF)" => estime::entier,
        "Photoshop" => images::psd,
        "Icône" | "Curseur Windows" => images::icone,
        "Icônes Apple (ICNS)" => images::icns,
        "Curseur X11 (Xcursor)" => images::xcursor,
        "OpenEXR" => images::openexr,
        "DirectDraw Surface (DDS)" => images::dds,
        "QOI" => images::qoi,
        "Métafichier Windows (WMF)" => images::wmf,
        "Métafichier amélioré (EMF)" => images::emf,
        "Netpbm (PBM, PGM, PPM)" => images::netpbm,
        // --------------------------------------------------- sons et vidéos
        "Ogg" => medias::ogg,
        "MP3" => medias::mp3,
        "Flash Video" => medias::flv,
        "Matroska / WebM" => medias::matroska,
        "Animation Flash (SWF)" => flux::swf,
        "Windows Media" => flux::asf,
        "RealMedia" => flux::realmedia,
        "MPEG" => flux::mpeg,
        "MXF" => flux::mxf,
        "Vidéo DV" => flux::dv,
        "Vidéo IVF" => flux::ivf,
        "MPEG-TS" => flux::mpegts,
        "Vidéosurveillance Dahua (DAV)" => flux::dahua,
        "Vidéosurveillance Hikvision" => flux::hikvision,
        "Flux vidéo H.265 brut" => flux::h265,
        "Flux vidéo H.264 brut" => flux::h264,
        "Flux vidéo MPEG-4 Part 2 brut" => flux::mpeg4,
        "AAC" => flux::adts,
        "FLAC" => flux::flac,
        "MIDI" => flux::midi,
        "AMR" => flux::amr,
        "Audio SILK" => flux::silk,
        "AIFF" => flux::aiff,
        "Core Audio (CAF)" => flux::caf,
        "Audio Sun (AU)" => flux::au,
        "Monkey's Audio (APE)" => flux::ape,
        "WavPack" => flux::wavpack,
        // ------------------------------------------------------- documents
        "PDF" => pdf,
        "PostScript" => artefacts::postscript,
        "PostScript encapsulé (EPS binaire)" => artefacts::eps,
        "Office 97-2003 (OLE)" => systeme::ole,
        "RTF" => artefacts::rtf,
        "OneNote" => artefacts::onenote,
        "WordPerfect" => artefacts::wordperfect,
        "Aide HTML compilée (CHM)" => artefacts::chm,
        "Aide Windows (HLP)" => artefacts::hlp,
        "Livre Mobipocket (MOBI, AZW)" => artefacts::mobi,
        "DjVu" => artefacts::djvu,
        "Dessin AutoCAD (DWG)" => artefacts::dwg,
        // --------------------------------------------- courriels, navigation
        "Outlook PST" | "Outlook OST" | "Outlook (PST/OST)" => artefacts::pst,
        "Outlook Express (DBX)" | "Lotus Notes (NSF)" => estime::entier,
        "Saisie semi-automatique Outlook (NK2)" => artefacts::nk2,
        "Index IE (index.dat)" => artefacts::index_dat,
        "Cookies WebKit (binarycookies)" => artefacts::binarycookies,
        "Session Chromium (onglets)" => artefacts::snss,
        // ----------------------------------------------------- pair à pair
        p2p::BENCODE => artefacts::bencode,
        p2p::MET | p2p::COLLECTION => artefacts::emule,
        p2p::PREFERENCES => |r| if r.limit() < 61 { None } else { found_ext(61, Consistent, "dat") },
        p2p::KAD_NOEUDS => cles::kad,
        p2p::SHAREAZA_SD => estime::entier,
        p2p::LIMEWIRE => cles::java_object,
        p2p::DELUGE_ETAT => cles::pickle,
        // --------------------------------------------------------- systèmes
        "Journal d'événements (EVTX)" => systeme::evtx,
        "Fragment de journal EVTX" => systeme::evtx_chunk,
        "Journal d'événements ancien (EVT)" => systeme::evt,
        "Ruche de registre" => systeme::hive,
        "Raccourci Windows" => systeme::lnk,
        "Prefetch" => systeme::prefetch,
        "Liste de raccourcis personnalisée (Jump List)" => artefacts::custom_destinations,
        "Corbeille : fichier $I" => artefacts::recycle_i,
        "Corbeille Windows XP (INFO2)" => artefacts::info2,
        "Cache de miniatures Windows" => artefacts::thumbcache,
        "File d'attente BITS" => estime::entier,
        "Cache de compatibilité (RecentFileCache.bcf)" => artefacts::recent_file_cache,
        "Table MFT (NTFS)" => artefacts::mft,
        "Journal $LogFile (NTFS)" => artefacts::logfile,
        "Index de dossier NTFS ($I30)" => artefacts::i30,
        "Journal des modifications ($UsnJrnl)" => artefacts::usnjrnl,
        "Cache bitmap RDP" => artefacts::rdp_cache,
        "Journal OneDrive (ODL)" => artefacts::odl,
        "Journal systemd (journald)" => artefacts::journald,
        "Journal de connexions (utmp, wtmp, btmp)" => artefacts::utmp,
        "Liste de propriétés binaire (bplist)" => systeme::bplist,
        "Réglages de dossier Finder (.DS_Store)" => artefacts::ds_store,
        "Journal FSEvents" => artefacts::fsevents,
        "Journal unifié Apple (tracev3)" => artefacts::tracev3,
        "Chaînes du journal unifié (uuidtext)" => artefacts::uuidtext,
        "Cache de chaînes du journal unifié (dsc)" => artefacts::dsc,
        "Journal ASL (macOS ancien)" => artefacts::asl,
        "Index Spotlight (store.db)" => artefacts::spotlight,
        "Flux Biome (SEGB)" => artefacts::segb,
        "Inventaire de sauvegarde iOS (Manifest.mbdb)" => artefacts::mbdb,
        "Ressources Android (resources.arsc)" | "XML compilé Android (AXML)" => artefacts::chunked,
        "XML binaire Android (ABX)" => artefacts::abx,
        // --------------------------------------------------------- archives
        "ZIP" => zip,
        "gzip" => gzip,
        "7-Zip" => medias::sevenz,
        "Sauvegarde Android (adb backup)" => archives::adb,
        "Extension Chrome (CRX)" => archives::crx,
        "RAR" => archives::rar,
        "bzip2" => archives::bzip2,
        "XZ" => archives::xz,
        "Zstandard" => archives::zstd,
        "LZ4" => archives::lz4,
        "LZ4 Mozilla (jsonlz4)" => archives::mozlz4,
        "lzip" => archives::lzip,
        "compress (.Z)" => archives::compress,
        "LZMA" => archives::lzma,
        "LZFSE (Apple)" => archives::lzfse,
        "Snappy (flux encadré)" => archives::snappy,
        "LHA (LZH)" => archives::lha,
        "ARJ" => archives::arj,
        "ACE" => archives::ace,
        "Cabinet" => archives::cab,
        "Cabinet InstallShield" => estime::entier,
        "Compression MS-DOS (SZDD)" => archives::szdd,
        "Image Windows (WIM, ESD)" => archives::wim,
        "TAR" | "TAR (ancien format)" => archives::tar,
        "Archive ar (paquet Debian)" => archives::ar,
        "Paquet RPM" => archives::rpm,
        "Archive cpio" => archives::cpio,
        "Archive XAR (paquet macOS)" => archives::xar,
        "Apple Archive (AAR)" => archives::aar,
        // ----------------------------------------------------- exécutables
        "Exécutable Windows (PE)" => systeme::pe,
        "Exécutable MS-DOS ou Windows 16 bits (MZ)" => bases::mz,
        "Exécutable ELF" => systeme::elf,
        "Exécutable Mach-O" => systeme::macho,
        "Exécutable Mach-O universel" => systeme::macho_fat,
        "Classe Java" => bases::java_class,
        "Dalvik (DEX)" => bases::dex,
        "Dalvik optimisé (ODEX)" => bases::odex,
        "Dalvik vérifié (VDEX)" => bases::vdex,
        "Image ART Android" => bases::art,
        "Cache partagé dyld (Apple)" => bases::dyld,
        "Micrologiciel Apple (IMG4, IM4P)" => cles::asn1,
        "Noyau Linux (bzImage)" => bases::bzimage,
        "WebAssembly" => bases::wasm,
        // -------------------------------------------------- bases, journaux
        "SQLite" => sqlite,
        "Journal WAL SQLite (-wal)" => bases::wal,
        "Journal d'annulation SQLite (-journal)" => bases::journal,
        "Index WAL SQLite (-shm)" => bases::shm,
        "Base ESE" => bases::ese,
        "Base Access (MDB, ACCDB)" => bases::access,
        "Base Berkeley DB" => bases::berkeley,
        "Base Realm" => bases::realm,
        "Capture réseau (PCAP)" => bases::pcap,
        "Capture réseau (PCAPNG)" => bases::pcapng,
        // --------------------------------------- disques, volumes, mémoire
        "Image disque EnCase (E01, Ex01)" | "Image logique EnCase (L01, Lx01)" => disques::ewf,
        "Image FTK (AD1)" => estime::entier,
        "Image AFF (ancien format)" => disques::aff,
        "Disque virtuel VHD" => disques::vhd,
        "Disque virtuel VHDX" => disques::vhdx,
        "Disque virtuel VMDK" => disques::vmdk,
        "Disque virtuel QCOW" => disques::qcow,
        "Disque virtuel VDI" => disques::vdi,
        "Disque virtuel Parallels (HDD)" => disques::parallels,
        // Reconnue à son pied : le début s'en déduit (voir `run`).
        "Image disque Apple (DMG)" => |_| None,
        "Image disque Apple clairsemée (sparseimage)" => disques::sparseimage,
        "Cliché instantané de volume (VSS)" => disques::vss,
        "Disque partitionné (GPT)" => disques::gpt,
        "Carte de partitions Apple (APM)" => disques::apm,
        "Disque partitionné (MBR)" => disques::mbr,
        "Volume physique LVM" => disques::lvm,
        "Membre de grappe RAID Linux (md)" => disques::md,
        "Volume NTFS" => disques::ntfs,
        "Volume exFAT" => disques::exfat,
        "Volume ReFS" => disques::refs,
        "Volume FAT" => disques::fat,
        "Volume HFS+" => disques::hfsplus,
        "Conteneur APFS" => disques::apfs,
        "Volume ext2/3/4" => disques::ext,
        "Volume XFS" => disques::xfs,
        "Volume Btrfs" => disques::btrfs,
        "Volume F2FS" => disques::f2fs,
        "Volume EROFS" => disques::erofs,
        "Système de fichiers SquashFS" => disques::squashfs,
        "Système de fichiers cramfs" => disques::cramfs,
        "Système de fichiers UBIFS" => disques::ubi,
        "Espace d'échange Linux (swap)" => disques::swap,
        "Image ISO 9660" => disques::iso,
        "Image UDF" => disques::udf,
        "Image clairsemée Android (sparse)" => disques::sparse,
        "Image d'amorçage Android (boot.img)" => disques::boot,
        "Métadonnées de vérification Android (vbmeta)" => disques::vbmeta,
        "Arborescence de périphériques Android (dtbo)" => disques::dtbo,
        "Arborescence de périphériques (DTB)" => disques::dtb,
        "Mise à jour Android (payload.bin)" => disques::payload,
        "Partition dynamique Android (super.img)" => disques::super_img,
        "Mémoire vive LiME" => disques::lime,
        "Vidage mémoire Windows (complet ou noyau)" => disques::pagedump,
        "Minividage Windows (minidump)" => systeme::minidump,
        "Fichier d'hibernation Windows" | "État de machine virtuelle VMware" => estime::memoire,
        // ------------------------------------------------ chiffrement, clés
        "Volume LUKS" => disques::luks,
        "Volume BitLocker" => disques::bitlocker,
        "KeePass (KDBX)" => cles::kdbx,
        "KeePass 1 (KDB)" => cles::kdb,
        "Password Safe (PSAFE3)" => cles::psafe3,
        "Message PGP" | "Clé ou signature PGP (armure ASCII)" | "Clé ou certificat PEM" => cles::armor,
        "Message OpenPGP binaire" => cles::openpgp_message,
        "Clé OpenPGP binaire (trousseau)" => cles::openpgp_key,
        "Fichier age" => cles::age,
        "OpenSSL (chiffré)" => cles::openssl,
        "Image disque Apple chiffrée" => disques::encrcdsa,
        "Trousseau Apple (keychain)" => cles::keychain,
        "Trousseau GnuPG (keybox)" => cles::keybox,
        "Magasin de clés Java (JKS, JCEKS)" => cles::java_keystore,
        "Magasin de clés PKCS#12 (PFX)" | "Signature PKCS#7 (catalogue, Authenticode)" | "Certificat X.509 (DER)" => cles::asn1,
        "Clé publique SSH" => cles::ssh_pub,
        "Objet chiffré DPAPI (Windows)" => cles::dpapi,
        "Clé maîtresse DPAPI (Windows)" => cles::masterkey,
        // ---------------------------------------------------------- polices
        "Police TrueType / OpenType" => bases::ttf,
        "Collection de polices (TTC)" => bases::ttc,
        "Police web (WOFF)" => bases::woff,
        _ => return None,
    })
}

pub(super) fn found(len: u64, level: Reliability) -> Option<Found> {
    (len > 0).then_some(Found { len, level, ext: None })
}

/// Comme `found`, avec l'extension que la structure désigne.
pub(super) fn found_ext(len: u64, level: Reliability, ext: &'static str) -> Option<Found> {
    (len > 0).then_some(Found { len, level, ext: Some(ext) })
}

/// Position ou taille lue sur 64 bits, ramenée à 256 Tio au plus : au-delà, elle
/// dépasse de toute façon la zone, et les calculs qui la suivent ne débordent pas.
pub(super) fn grand(v: u64) -> u64 {
    v.min(1 << 48)
}

pub(super) fn be16(b: &[u8], o: usize) -> u16 {
    le16(b, o).swap_bytes()
}
pub(super) fn be32(b: &[u8], o: usize) -> u32 {
    le32(b, o).swap_bytes()
}
pub(super) fn be64(b: &[u8], o: usize) -> u64 {
    le64(b, o).swap_bytes()
}

/// Ajoute `len` octets à partir de `off` à la somme de contrôle.
pub(super) fn crc_range(r: &mut Reader, crc: &mut Crc32, mut off: u64, mut len: u64) -> bool {
    while len > 0 {
        let c = r.chunk(off, 1);
        if c.is_empty() {
            return false;
        }
        let n = (c.len() as u64).min(len) as usize;
        crc.update(&c[..n]);
        off += n as u64;
        len -= n as u64;
    }
    true
}

// ---------------------------------------------------------------------- PNG

/// Suite de blocs « longueur, type, données, CRC-32 » jusqu'à IEND.
fn png(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut good, mut idat) = (8u64, 0u64, false);
    while let Some(h) = r.get(pos, 8) {
        let len = be32(h, 0) as u64;
        let kind = [h[4], h[5], h[6], h[7]];
        let first = pos == 8;
        if len > 0x7FFF_FFFF || !kind.iter().all(u8::is_ascii_alphabetic) || (first && (&kind != b"IHDR" || len != 13)) {
            break;
        }
        let mut crc = Crc32::new();
        crc.update(&kind);
        let end = pos + 8 + len;
        if !crc_range(r, &mut crc, pos + 8, len) || r.get(end, 4).map(|c| be32(c, 0)) != Some(crc.finish()) {
            break;
        }
        pos = end + 4;
        good = pos;
        match &kind {
            b"IDAT" => idat = true,
            b"IEND" => return found(pos, Verified),
            _ => {}
        }
    }
    // Rupture : on garde les blocs dont la somme de contrôle est juste, s'il y a déjà de l'image.
    if idat {
        found(good, Partial)
    } else {
        None
    }
}

// --------------------------------------------------------------------- JPEG

enum Jpeg {
    No,
    /// Les données d'image ont commencé, puis la structure se rompt à cette position.
    Broken(u64),
    Complete(u64),
}

const SOI: &[u8] = &[0xFF, 0xD8, 0xFF];

/// Segments d'en-tête, puis données compressées jusqu'au marqueur de fin.
/// La miniature EXIF, enfermée dans un segment, est sautée avec lui.
fn jpeg_image(r: &mut Reader, start: u64, mpf: &mut bool) -> Jpeg {
    if r.get(start, 3) != Some(SOI) {
        return Jpeg::No;
    }
    let mut pos = start + 2;
    let (mut sof, mut sos) = (false, false);
    loop {
        let broken = if sos { Jpeg::Broken(pos) } else { Jpeg::No };
        // Un marqueur : FF, d'éventuels FF de remplissage, puis son code.
        if r.byte(pos) != Some(0xFF) {
            return broken;
        }
        let mut p = pos + 1;
        let code = loop {
            match r.byte(p) {
                Some(0xFF) => p += 1,
                Some(c) => break c,
                None => return broken,
            }
        };
        p += 1;
        match code {
            0xD9 => return if sos { Jpeg::Complete(p) } else { Jpeg::No },
            0x01 | 0xD0..=0xD7 => {
                pos = p;
                continue;
            }
            0x00 | 0x02..=0xBF | 0xD8 => return broken,
            _ => {}
        }
        let Some(len) = r.get(p, 2).map(|b| be16(b, 0) as u64) else { return broken };
        if len < 2 || p + len > r.limit() {
            return broken;
        }
        match code {
            0xC0..=0xCF if !matches!(code, 0xC4 | 0xC8 | 0xCC) => {
                // Début d'image : largeur non nulle, une à quatre composantes.
                let ok = len >= 8 && r.get(p + 2, 6).is_some_and(|b| be16(b, 3) > 0 && (1..=4).contains(&b[5]));
                if !ok {
                    return broken;
                }
                sof = true;
            }
            0xE2 if r.get(p + 2, 4) == Some(&b"MPF\0"[..]) => *mpf = true,
            _ => {}
        }
        pos = p + len;
        if code != 0xDA {
            continue;
        }
        if !sof {
            return Jpeg::No;
        }
        sos = true;
        // Données compressées : un FF n'y est suivi que de 00 ou d'un marqueur
        // de reprise. Tout autre code est un vrai marqueur. Rien d'autre ne s'y
        // vérifie sans décoder l'image ; au moins un secteur entier de zéros
        // (zone effacée) n'en fait-il pas partie.
        loop {
            let c = r.chunk(pos, 1);
            if c.is_empty() {
                return Jpeg::Broken(pos);
            }
            let n = c.len() as u64;
            let ff = c.iter().position(|&b| b == 0xFF);
            let scanned = ff.map_or(n, |i| i as u64);
            let blank = (pos.next_multiple_of(512)..(pos + scanned).saturating_sub(511)).step_by(512).find(|&o| c[(o - pos) as usize..][..512].iter().all(|&b| b == 0));
            if let Some(o) = blank {
                return Jpeg::Broken(o);
            }
            match ff {
                None => pos += n,
                Some(i) => {
                    let at = pos + i as u64;
                    match r.byte(at + 1) {
                        Some(0x00 | 0xD0..=0xD7) => pos = at + 2,
                        Some(0xFF) => pos = at + 1,
                        Some(_) => {
                            pos = at;
                            break;
                        }
                        None => return Jpeg::Broken(at),
                    }
                }
            }
        }
    }
}

fn jpeg(r: &mut Reader) -> Option<Found> {
    let (mut mpf, mut done) = (false, 0u64);
    loop {
        match jpeg_image(r, done, &mut mpf) {
            Jpeg::Complete(end) => {
                done = end;
                // Photo multi-images (MPF) : les images secondaires suivent aussitôt.
                if !(mpf && r.get(end, 3) == Some(SOI)) {
                    return found(done, Consistent);
                }
            }
            // La rupture n'est détectée qu'après le premier octet étranger, parfois
            // loin : on revient au moins au dernier secteur entier, là où un fichier
            // peut changer de main. La fin d'un JPEG partiel reste donc incertaine.
            Jpeg::Broken(at) if done == 0 => return found(at & !511, Partial),
            _ => return found(done, Consistent),
        }
    }
}

// ---------------------------------------------------------------------- GIF

/// Suite de sous-blocs « taille, données » terminée par une taille nulle.
fn gif_blocks(r: &mut Reader, mut pos: u64) -> Option<u64> {
    loop {
        let n = r.byte(pos)? as u64;
        pos += 1;
        if n == 0 {
            return Some(pos);
        }
        pos += n;
    }
}

fn gif(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 13)?;
    let (width, height, flags) = (le16(h, 6), le16(h, 8), h[10]);
    if width == 0 || height == 0 {
        return None;
    }
    let palette = |flags: u8| if flags & 0x80 != 0 { 3u64 << ((flags & 7) + 1) } else { 0 };
    let mut pos = 13 + palette(flags);
    let (mut good, mut images) = (0u64, 0u32);
    loop {
        match r.byte(pos) {
            Some(0x3B) if images > 0 => return found(pos + 1, Consistent),
            Some(0x21) => {
                let Some(next) = gif_blocks(r, pos + 2) else { break };
                pos = next;
            }
            Some(0x2C) => {
                let Some(d) = r.get(pos, 10) else { break };
                if le16(d, 5) == 0 || le16(d, 7) == 0 {
                    break;
                }
                let data = pos + 10 + palette(d[9]);
                if !r.byte(data).is_some_and(|c| (1..=11).contains(&c)) {
                    break;
                }
                let Some(next) = gif_blocks(r, data + 1) else { break };
                pos = next;
                images += 1;
                good = pos;
            }
            _ => break,
        }
    }
    // Rupture : les images entières déjà lues restent affichables.
    if images > 0 {
        found(good, Partial)
    } else {
        None
    }
}

// ---------------------------------------------------------------------- BMP

/// Taille déclarée, retenue si elle s'accorde avec les dimensions de l'image.
fn bmp(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 54)?;
    let (size, off, dib) = (le32(h, 2) as u64, le32(h, 10) as u64, le32(h, 14) as u64);
    let (w, hgt) = (le32(h, 18) as i32 as i64, le32(h, 22) as i32 as i64);
    let (planes, bpp, comp) = (le16(h, 26), le16(h, 28) as u64, le32(h, 30));
    let sane = le32(h, 6) == 0
        && matches!(dib, 40 | 52 | 56 | 108 | 124)
        && planes == 1
        && matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)
        && matches!(comp, 0..=3 | 6)
        && (1..=65_535).contains(&w)
        && hgt != 0
        && hgt.abs() <= 65_535
        && (14 + dib..=14 + dib + 1040).contains(&off);
    if !sane {
        return None;
    }
    if matches!(comp, 1 | 2) {
        // Compressé (RLE) : la taille des pixels est écrite, et ils finissent par « 00 01 ».
        let end = off + le32(h, 34) as u64;
        return if size == end && end <= r.limit() && r.is(end - 2, &[0, 1]) { found(size, Consistent) } else { None };
    }
    let expected = off + (w as u64 * bpp).div_ceil(32) * 4 * hgt.unsigned_abs();
    if size < expected || size > expected + 1024 || size > r.limit() {
        return None;
    }
    found(size, Consistent)
}

// ---------------------------------------------------------------------- PDF

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\r' | b'\n' | b'\t' | 0x0C | 0)
}

/// Nombre décimal en tête de `b`, espaces ignorés : (valeur, octets lus).
fn number(b: &[u8]) -> Option<(u64, usize)> {
    let start = b.iter().position(|&c| !is_space(c))?;
    let digits = b[start..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 15 {
        return None;
    }
    let value = b[start..start + digits].iter().fold(0u64, |v, &c| v * 10 + (c - b'0') as u64);
    Some((value, start + digits))
}

/// « 12 0 obj » : le début d'un objet PDF.
fn is_obj(b: &[u8]) -> bool {
    let Some((_, a)) = number(b) else { return false };
    let Some((_, g)) = number(&b[a..]) else { return false };
    b[a + g..].iter().skip_while(|&&c| is_space(c)).take(3).eq(b"obj")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Longueur annoncée par un PDF linéarisé (« /Linearized 1 /L 12345 »).
fn linearized_len(head: &[u8]) -> Option<u64> {
    let dict = &head[find(head, b"/Linearized")? + 11..];
    let dict = &dict[..find(dict, b">>").unwrap_or(dict.len())];
    let at = find(dict, b"/L ")?;
    number(&dict[at + 3..]).map(|(v, _)| v)
}

/// Le « %%EOF » en `e` est-il précédé d'un « startxref » qui désigne bien,
/// depuis notre en-tête, une table de références ? C'est ce qui relie cette fin
/// à ce début.
fn pdf_end_ok(r: &mut Reader, e: u64) -> bool {
    let from = e.saturating_sub(48);
    let target = {
        let Some(tail) = r.get(from, (e - from) as usize) else { return false };
        let Some(at) = tail.windows(9).rposition(|w| w == b"startxref") else { return false };
        match number(&tail[at + 9..]) {
            Some((v, used)) if tail[at + 9 + used..].iter().all(|&c| is_space(c)) => v,
            _ => return false,
        }
    };
    if target == 0 || target >= e {
        return false;
    }
    let n = (e - target).min(32) as usize;
    r.get(target, n).is_some_and(|t| t.starts_with(b"xref") || is_obj(t))
}

fn pdf(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 8)?;
    if !(h[5].is_ascii_digit() && h[6] == b'.' && h[7].is_ascii_digit()) {
        return None;
    }
    // PDF linéarisé : sa longueur est écrite dans le premier objet.
    let n = r.limit().min(1024) as usize;
    if let Some(len) = r.get(0, n).and_then(linearized_len) {
        let mark = if len >= 32 { r.get(len - 16, 16).and_then(|t| find(t, b"%%EOF")) } else { None };
        if mark.is_some_and(|i| pdf_end_ok(r, len - 16 + i as u64)) {
            return found(len, Consistent);
        }
    }
    // Sinon : chaque « %%EOF » relié à notre en-tête repousse la fin, tant
    // qu'une mise à jour incrémentale le suit.
    let (mut best, mut pos) = (0u64, 8u64);
    'scan: loop {
        let c = r.chunk(pos, 5);
        if c.len() < 5 {
            break;
        }
        let n = c.len();
        let mut marks: Vec<u64> = c.windows(5).enumerate().filter(|(_, w)| w[0] == b'%' && *w == b"%%EOF").map(|(i, _)| pos + i as u64).collect();
        // Un autre PDF qui commence sur un secteur : le nôtre ne va pas plus loin.
        let first = pos.next_multiple_of(512);
        let other = (first..pos + n as u64).step_by(512).find(|&o| c[(o - pos) as usize..].starts_with(b"%PDF-"));
        if let Some(o) = other {
            marks.retain(|&m| m < o);
        }
        for e in marks {
            if !pdf_end_ok(r, e) {
                continue;
            }
            let mut end = e + 5;
            for eol in *b"\r\n" {
                if r.byte(end) == Some(eol) {
                    end += 1;
                }
            }
            best = end;
            let more = (r.limit() - end).min(40) as usize;
            let update = more > 0 && r.get(end, more).is_some_and(|t| is_obj(t) || t.iter().skip_while(|&&c| is_space(c)).take(4).eq(b"xref"));
            if !update {
                break 'scan;
            }
        }
        if other.is_some() {
            break;
        }
        pos += (n - 4) as u64;
    }
    found(best, Consistent)
}

// ---------------------------------------------------------------------- ZIP

/// Sous-type d'une archive, d'après le nom de ses entrées.
#[derive(Default)]
struct ZipKind {
    strong: Option<&'static str>,
    weak: Option<&'static str>,
}

impl ZipKind {
    fn see(&mut self, name: &[u8], content: Option<&[u8]>) {
        if self.strong.is_some() {
            return;
        }
        let has = |needle: &[u8]| content.is_some_and(|c| find(c, needle).is_some());
        self.strong = if name.starts_with(b"word/") {
            Some("docx")
        } else if name.starts_with(b"xl/") {
            Some("xlsx")
        } else if name.starts_with(b"ppt/") {
            Some("pptx")
        } else if name == b"mimetype" && has(b"opendocument.text") {
            Some("odt")
        } else if name == b"mimetype" && has(b"opendocument.spreadsheet") {
            Some("ods")
        } else if name == b"mimetype" && has(b"opendocument.presentation") {
            Some("odp")
        } else if name == b"mimetype" && has(b"epub+zip") {
            Some("epub")
        } else {
            None
        };
        if name == b"AndroidManifest.xml" {
            self.weak = Some("apk");
        } else if name == b"META-INF/MANIFEST.MF" && self.weak.is_none() {
            self.weak = Some("jar");
        }
    }
    fn ext(&self) -> Option<&'static str> {
        self.strong.or(self.weak)
    }
}

/// Une entrée validée, telle que le répertoire central devra la décrire.
/// Bloc de signature d'une application Android : sa taille au début et à la
/// fin, puis sa marque. Rend la position qui le suit, celle du répertoire.
fn apk_block(r: &mut Reader, pos: u64) -> Option<u64> {
    let zeros = r.get(pos, 4096)?.iter().take_while(|&&b| b == 0).count() as u64;
    // La taille, sur 64 bits, ne commence pas par un octet nul sauf si le bloc
    // est aligné : la fin des zéros se cherche des deux façons.
    for start in [pos, (pos + zeros).next_multiple_of(4096), pos + zeros] {
        let Some(size) = r.le64(start).filter(|&n| (24..1 << 26).contains(&n)) else { continue };
        let end = start + 8 + size;
        if r.le64(end - 24) == Some(size) && r.is(end - 16, b"APK Sig Block 42") && r.is(end, b"PK\x01\x02") {
            return Some(end);
        }
    }
    None
}

struct ZipEntry {
    end: u64,
    name: Vec<u8>,
    /// Contenu des très petites entrées non compressées (« mimetype »).
    content: Option<Vec<u8>>,
    stamp: u32,
    crc: u32,
    packed: u64,
    plain: u64,
}

/// Valide une entrée. `unverified` compte celles dont le contenu ne peut pas
/// être contrôlé (chiffrées, méthode de compression rare).
fn zip_entry(r: &mut Reader, pos: u64, unverified: &mut u64) -> Option<ZipEntry> {
    let h = r.get(pos, 30)?;
    let (flags, method, stamp, crc) = (le16(h, 6), le16(h, 8), le32(h, 10), le32(h, 14));
    let (mut packed, mut plain) = (le32(h, 18) as u64, le32(h, 22) as u64);
    let (nlen, xlen) = (le16(h, 26) as usize, le16(h, 28) as usize);
    // Un nom de fichier, et une méthode de compression qui existe.
    if nlen == 0 || !matches!(method, 0 | 1 | 6 | 8 | 9 | 12 | 14 | 93 | 95 | 98 | 99) {
        return None;
    }
    let name = r.get(pos + 30, nlen)?.to_vec();
    if name.iter().any(|&b| b < 0x20) {
        return None;
    }
    let data = pos + 30 + (nlen + xlen) as u64;
    if xlen > 0 {
        // ZIP64 : les tailles sur 8 octets sont dans le champ supplémentaire 0x0001.
        let x = r.get(pos + 30 + nlen as u64, xlen)?;
        let mut i = 0;
        while i + 4 <= x.len() {
            if le16(x, i) == 1 {
                let mut f = i + 4;
                if plain == 0xFFFF_FFFF {
                    plain = le64(x, f);
                    f += 8;
                }
                if packed == 0xFFFF_FFFF {
                    packed = le64(x, f);
                }
            }
            i += 4 + le16(x, i + 2) as usize;
        }
    }
    let (clear, streamed) = (flags & 1 == 0, flags & 8 != 0);
    let small = method == 0 && clear && !streamed && (1..=128).contains(&packed);
    let content = if small { r.get(data, packed as usize).map(<[u8]>::to_vec) } else { None };
    let entry = |end, crc, packed, plain| Some(ZipEntry { end, name, content, stamp, crc, packed, plain });

    if !streamed {
        let end = data.checked_add(packed).filter(|&e| e <= r.limit())?;
        match method {
            0 if clear => {
                let mut c = Crc32::new();
                if packed != plain || !crc_range(r, &mut c, data, packed) || c.finish() != crc {
                    return None;
                }
            }
            8 if clear => {
                let inf = inflate(r, data, packed, plain)?;
                if inf.consumed != packed || inf.out_len != plain || inf.crc != crc {
                    return None;
                }
            }
            _ => *unverified += 1,
        }
        return entry(end, crc, packed, plain);
    }
    if method == 8 && clear {
        // Tailles écrites après les données : la décompression trouve la fin
        // du flux, le descripteur qui suit doit la confirmer.
        let inf = inflate(r, data, u64::MAX, 1 << 40)?;
        let mut p = data + inf.consumed;
        if r.get(p, 4).map(|b| le32(b, 0)) == Some(0x0807_4B50) {
            p += 4;
        }
        let n = r.limit().saturating_sub(p).min(20) as usize;
        let d = r.get(p, n)?;
        if d.len() < 12 || le32(d, 0) != inf.crc {
            return None;
        }
        return if le32(d, 4) as u64 == inf.consumed && le32(d, 8) as u64 == inf.out_len {
            entry(p + 12, inf.crc, inf.consumed, inf.out_len)
        } else if d.len() == 20 && le64(d, 4) == inf.consumed && le64(d, 12) == inf.out_len {
            entry(p + 20, inf.crc, inf.consumed, inf.out_len)
        } else {
            None
        };
    }
    // Taille inconnue et flux qu'on ne sait pas suivre : on cherche le
    // descripteur, reconnu à sa signature et à la taille qu'il annonce.
    let mut p = data;
    loop {
        let c = r.chunk(p, 16);
        let n = c.len();
        if n < 16 {
            return None;
        }
        let Some(i) = c.windows(4).position(|w| w == b"PK\x07\x08").filter(|&i| i + 16 <= n) else {
            p += (n - 15) as u64;
            continue;
        };
        let at = p + i as u64;
        let (dd_crc, dd_packed, dd_plain) = (le32(c, i + 4), le32(c, i + 8) as u64, le32(c, i + 12) as u64);
        if dd_packed != at - data {
            p = at + 1;
            continue;
        }
        if method == 0 && clear {
            let mut c = Crc32::new();
            if !crc_range(r, &mut c, data, dd_packed) || c.finish() != dd_crc {
                return None;
            }
        } else {
            *unverified += 1;
        }
        return entry(at + 16, dd_crc, dd_packed, dd_plain);
    }
}

/// Entrées l'une après l'autre, chacune contrôlée par sa somme de contrôle,
/// puis répertoire central et fin d'archive.
pub(super) fn zip(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    let (mut unverified, mut good) = (0u64, 0u64);
    // (position, date, CRC, tailles, nom) de chaque entrée validée
    let mut entries: Vec<(u64, u32, u32, u64, u64, Vec<u8>)> = Vec::new();
    let (mut dir_start, mut dir_count) = (None::<u64>, 0usize);
    let mut seen: Vec<bool> = Vec::new();
    let mut signed = false;
    let mut kind = ZipKind::default();
    while let Some(sig) = r.get(pos, 4).map(|b| le32(b, 0)) {
        match sig {
            0x0403_4B50 if dir_start.is_none() => {
                let before = unverified;
                let Some(e) = zip_entry(r, pos, &mut unverified) else { break };
                kind.see(&e.name, e.content.as_deref());
                entries.push((pos, e.stamp, e.crc, e.packed, e.plain, e.name));
                pos = e.end;
                // Une entrée au contenu invérifiable ne prouve rien seule : sa
                // taille n'est confirmée que par l'entrée contrôlée qui la suit.
                if unverified == before {
                    good = e.end;
                }
            }
            0x0201_4B50 if dir_count < entries.len() => {
                seen.resize(entries.len(), false);
                // Le répertoire central répète ce que chaque entrée a montré :
                // dans le même ordre, ou dans celui que choisit l'outil.
                let Some(place) = r.le32(pos + 42) else { break };
                let i = if place == u32::MAX { Some(dir_count) } else { entries.binary_search_by_key(&(place as u64), |e| e.0).ok() };
                let Some(i) = i.filter(|&i| !seen[i]) else { break };
                let (at, stamp, crc, packed, plain, name) = &entries[i];
                let Some(h) = r.get(pos, 46) else { break };
                let (nlen, rest) = (le16(h, 28) as usize, le16(h, 30) as u64 + le16(h, 32) as u64);
                let same = |field: u32, value: u64| field == 0xFFFF_FFFF || field as u64 == value;
                let agrees = le32(h, 12) == *stamp && le32(h, 16) == *crc && same(le32(h, 20), *packed) && same(le32(h, 24), *plain) && same(le32(h, 42), *at);
                if !agrees || nlen != name.len() || r.get(pos + 46, nlen) != Some(&name[..]) {
                    break;
                }
                dir_start.get_or_insert(pos);
                dir_count += 1;
                seen[i] = true;
                pos += 46 + nlen as u64 + rest;
            }
            0x0606_4B50 if dir_start.is_some() => {
                let Some(next) = r.get(pos, 12).and_then(|h| (pos + 12).checked_add(le64(h, 4))) else { break };
                pos = next;
            }
            0x0706_4B50 if dir_start.is_some() => pos += 20,
            0x0605_4B50 if dir_start.is_some() => {
                let Some(h) = r.get(pos, 22) else { break };
                let (dir_off, comment) = (le32(h, 16) as u64, le16(h, 20) as u64);
                let end = pos + 22 + comment;
                // Le répertoire doit décrire exactement les entrées parcourues,
                // et se trouver là où la fin d'archive l'annonce : l'archive
                // commence donc bien à notre en-tête.
                // Seules les entrées sans nom (remplissage des outils d'Android) en sont absentes.
                let missing = entries.iter().zip(&seen).any(|(e, &s)| !s && !e.5.is_empty());
                if end > r.limit() || missing || (dir_off != 0xFFFF_FFFF && Some(dir_off) != dir_start) {
                    break;
                }
                // Un commentaire final est du texte : autre chose, ce sont des octets étrangers.
                let text = |c: &[u8]| c.iter().all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\r' | b'\n'));
                if comment > 0 && !r.get(pos + 22, comment as usize).is_some_and(text) {
                    break;
                }
                let level = if unverified == 0 && !signed { Verified } else { Consistent };
                return Some(Found { len: end, level, ext: kind.ext() });
            }
            // Application Android : le bloc de signature (v2 et suivantes) est
            // rangé entre les entrées et le répertoire, parfois après des zéros.
            _ if dir_start.is_none() && !signed && !entries.is_empty() => match apk_block(r, pos) {
                Some(next) => (pos, signed) = (next, true),
                None => break,
            },
            _ => break,
        }
    }
    // Rupture : les entrées entières, jusqu'à la dernière contrôlée, restent extractibles.
    (good > 0).then_some(Found { len: good, level: Partial, ext: kind.ext() })
}

// --------------------------------------------------------------------- gzip

pub(super) fn gzip(r: &mut Reader) -> Option<Found> {
    let flags = r.get(0, 10)?[3];
    if flags & 0xE0 != 0 {
        return None;
    }
    let mut pos = 10u64;
    if flags & 4 != 0 {
        pos += 2 + le16(r.get(pos, 2)?, 0) as u64;
    }
    for text in [8u8, 16] {
        // Nom d'origine, puis commentaire : chaînes terminées par un zéro.
        if flags & text != 0 {
            let start = pos;
            while r.byte(pos)? != 0 {
                pos += 1;
                if pos - start > 4096 {
                    return None;
                }
            }
            pos += 1;
        }
    }
    if flags & 2 != 0 {
        pos += 2;
    }
    let inf = inflate(r, pos, u64::MAX, 1 << 40)?;
    let end = pos + inf.consumed;
    let t = r.get(end, 8)?;
    if inf.out_len == 0 || le32(t, 0) != inf.crc || le32(t, 4) != inf.out_len as u32 {
        return None;
    }
    found(end + 8, Verified)
}

// ------------------------------------------------------------------- SQLite

/// Taille de page × nombre de pages, lus dans l'en-tête.
fn sqlite(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 101)?;
    let page = match be16(h, 16) {
        1 => 65_536,
        p => p as u64,
    };
    let pages = be32(h, 28) as u64;
    let sane = page.is_power_of_two()
        && page >= 512
        && matches!(h[18], 1 | 2)
        && matches!(h[19], 1 | 2)
        && h[21..24] == [64, 32, 32]
        && h[72..92].iter().all(|&b| b == 0)
        && matches!(h[100], 2 | 5 | 10 | 13)
;
    let dated = pages > 0 && be32(h, 24) == be32(h, 92);
    let len = pages * page;
    if !sane {
        return None;
    }
    // Le nombre de pages n'est fiable que s'il date de la dernière écriture ;
    // les SQLite d'avant 2010 ne l'écrivent pas.
    if !dated {
        // Des pages entières : les zéros qui finissent la dernière en sont.
        return super::estime::depuis(r, page).map(|f| Found { len: f.len.next_multiple_of(page).min(r.limit()), ..f });
    }
    if len > r.limit() {
        return None;
    }
    found(len, Consistent)
}

// --------------------------------------------------------------------- RIFF

/// AVI, WAV, WebP : taille déclarée, confirmée par le parcours des blocs
/// qu'elle englobe.
fn riff(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 12)?;
    let size = le32(h, 4) as u64;
    let form = [h[8], h[9], h[10], h[11]];
    let end = 8 + size;
    if size < 12 || size == 0xFFFF_FFFF || end > r.limit() {
        return None;
    }
    let (mut pos, mut seen) = (12u64, 0u8);
    while pos + 8 <= end {
        let c = r.get(pos, 8)?;
        let id = [c[0], c[1], c[2], c[3]];
        let len = le32(c, 4) as u64;
        if !id.iter().all(|b| (0x20..0x7F).contains(b)) {
            return None;
        }
        seen |= match (&form, &id) {
            (b"WAVE" | b"QLCM" | b"CDXA", b"fmt ") => 1,
            (b"WAVE" | b"QLCM" | b"CDXA", b"data") => 2,
            (b"AVI ", b"LIST") | (b"WEBP", b"VP8 " | b"VP8L" | b"VP8X") | (b"RMID", b"data") | (b"ACON", b"anih") => 3,
            (b"WAVE" | b"QLCM" | b"CDXA" | b"AVI " | b"WEBP" | b"RMID" | b"ACON", _) => 0,
            // Forme inconnue : seule la suite des blocs est vérifiée.
            _ => 3,
        };
        pos += 8 + len + (len & 1);
    }
    // Le dernier bloc doit finir exactement à la taille déclarée (à l'octet de bourrage près).
    if pos < end || pos > end + 1 || seen != 3 {
        return None;
    }
    let mut total = end;
    // AVI de plus de 1 Gio : des segments « RIFF … AVIX » suivent le premier.
    while let Some(seg) = r.get(total, 12).filter(|x| &form == b"AVI " && x.starts_with(b"RIFF") && &x[8..] == b"AVIX").map(|x| 8 + le32(x, 4) as u64) {
        if total + seg > r.limit() {
            break;
        }
        total += seg;
    }
    found(total, Consistent)
}

// --------------------------------------------------- MP4, MOV, HEIF (ISO BMFF)

/// Suite de boîtes « taille, type ». Le fichier s'arrête à la première
/// position qui n'est plus une boîte connue.
fn bmff(r: &mut Reader) -> Option<Found> {
    const KNOWN: [&[u8; 4]; 18] = [
        b"ftyp", b"styp", b"moov", b"mdat", b"free", b"skip", b"wide", b"moof", b"mfra", b"meta", b"uuid", b"sidx", b"ssix", b"prft", b"pnot",
        b"pdin", b"udta", b"emsg",
    ];
    let mut pos = 0u64;
    let (mut moov, mut mdat, mut moof, mut meta, mut cut) = (false, false, false, false, false);
    let mut ext = None;
    while let Some(h) = r.get(pos, 8) {
        let kind = [h[4], h[5], h[6], h[7]];
        let (mut size, mut head) = (be32(h, 0) as u64, 8u64);
        if !KNOWN.contains(&&kind) {
            break;
        }
        if size == 1 {
            // Taille sur 64 bits, à la suite du type.
            size = r.get(pos + 8, 8).map_or(0, |b| be64(b, 0));
            head = 16;
        }
        // Taille nulle : « jusqu'à la fin du fichier », donc fin indéterminable.
        let Some(end) = pos.checked_add(size).filter(|&e| size >= head && e <= r.limit()) else {
            cut = true;
            break;
        };
        if pos == 0 {
            match &kind {
                b"ftyp" => {
                    let brand = r.get(8, 4).filter(|b| b.iter().all(|c| c.is_ascii_graphic() || *c == b' '))?;
                    if !(16..=1024).contains(&size) {
                        return None;
                    }
                    ext = match brand {
                        b"avif" | b"avis" => Some("avif"),
                        b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"mif1" | b"msf1" => Some("heic"),
                        b"crx " => Some("cr3"),
                        b"M4A " | b"M4B " | b"M4P " => Some("m4a"),
                        b"qt  " => Some("mov"),
                        b if b.starts_with(b"3g") => Some("3gp"),
                        _ => None,
                    };
                }
                b"moov" | b"mdat" | b"wide" => {}
                _ => return None,
            }
        }
        match &kind {
            b"moov" => moov = true,
            b"mdat" => mdat = true,
            b"moof" => moof = true,
            b"meta" => meta = true,
            _ => {}
        }
        pos = end;
    }
    let playable = moov && (mdat || moof);
    if !cut && (playable || (meta && !moov)) {
        Some(Found { len: pos, level: Consistent, ext })
    } else if playable {
        // Une boîte dépasse de la zone : celles qui précèdent sont entières.
        Some(Found { len: pos, level: Partial, ext })
    } else {
        None
    }
}

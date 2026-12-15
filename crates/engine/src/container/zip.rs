//! ZIP et ses dérivés : JAR, APK, IPA, OOXML (DOCX, XLSX, PPTX), OpenDocument,
//! EPUB, XPI…
//!
//! Le répertoire central, à la fin du fichier, fait foi : noms, tailles,
//! méthodes et position de chaque entrée. ZIP64 et données préfixées
//! (archive auto-extractible) sont pris en charge, comme les entrées chiffrées
//! (ZipCrypto, AES de WinZip : voir `zipcrypt`). Sans répertoire central
//! (archive tronquée, fichier carvé partiel), les en-têtes locaux sont lus à la
//! suite depuis le début, tant qu'ils donnent la taille de leurs données.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use std::collections::BTreeMap;
use std::sync::Arc;

use super::zipcrypt::{self, Crypted};
use super::{split_path, Child, ChildData, Codec, CrcPending, CrcPolicy, CrcSkip, Listing, Passwords, SrcRead, MAX_CHILDREN};
use crate::catalog::{days_from_civil, filetime_to_unix, le16, le32, le64, F_ARCHIVE_ENCRYPTED, F_CRC_BAD, F_EMBED_RAW};
use crate::source::{read_vec, ImageSource};

/// Une entrée de l'archive.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub method: u16,
    pub flags: u16,
    pub csize: u64,
    pub size: u64,
    pub crc: u32,
    /// Position de l'en-tête local, décalage des données préfixées compris.
    pub local: u64,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub created: Option<i64>,
    pub encrypted: bool,
    /// Entrée chiffrée en AES par le procédé de WinZip (champ 0x9901) :
    /// (version 1 ou 2, soit AE-1 ou AE-2 ; force 1, 2 ou 3, soit 128, 192 ou 256 bits).
    pub aes: Option<(u16, u8)>,
    /// Heure MS-DOS brute de l'en-tête local, quand il a été lu : son octet de
    /// poids fort sert de contrôle au chiffrement ZipCrypto.
    pub dos_time: u16,
    /// Dates reprises d'un champ complémentaire (Unix 0x5455, NTFS 0x000A),
    /// donc en UTC ; sinon, date MS-DOS à l'heure locale, sans fuseau.
    pub utc: bool,
    /// En-tête local présent dans le fichier mais absent du répertoire
    /// central : entrée cachée, ou retirée de l'archive sans être effacée.
    pub hidden: bool,
}

pub struct Archive {
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
}

const CP437_HIGH: &str =
    "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

/// Nom en page de code 437, celle des anciens outils DOS et de Windows par défaut.
fn cp437(b: &[u8]) -> String {
    let high: Vec<char> = CP437_HIGH.chars().collect();
    b.iter().map(|&c| if c < 0x80 { c as char } else { high.get((c - 0x80) as usize).copied().unwrap_or('?') }).collect()
}

/// Date et heure MS-DOS (heure locale du poste qui a écrit l'archive, sans
/// fuseau) vers secondes, lues comme si c'était de l'UTC.
fn dos_time(time: u16, date: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let (y, m, d) = (1980 + (date >> 9) as i64, ((date >> 5) & 0xF) as i64, (date & 0x1F) as i64);
    let (h, mi, s) = ((time >> 11) as i64, ((time >> 5) & 0x3F) as i64, ((time & 0x1F) * 2) as i64);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// Champs complémentaires : ZIP64, horodatages Unix (0x5455) et NTFS (0x000A),
/// nom Unicode (0x7075), méthode réelle d'une entrée AES (0x9901).
fn apply_extra(e: &mut Entry, extra: &[u8], raw: (u32, u32, u32)) {
    let mut p = 0;
    while p + 4 <= extra.len() {
        let (tag, len) = (le16(extra, p), le16(extra, p + 2) as usize);
        let body = extra.get(p + 4..p + 4 + len).unwrap_or(&[]);
        match tag {
            0x0001 => {
                // Seuls les champs saturés à 0xFFFFFFFF sont repris, dans cet ordre.
                let mut q = 0;
                if raw.0 == u32::MAX && q + 8 <= body.len() {
                    e.size = le64(body, q);
                    q += 8;
                }
                if raw.1 == u32::MAX && q + 8 <= body.len() {
                    e.csize = le64(body, q);
                    q += 8;
                }
                if raw.2 == u32::MAX && q + 8 <= body.len() {
                    e.local = le64(body, q);
                }
            }
            0x5455 if !body.is_empty() => {
                let flags = body[0];
                let mut q = 1;
                let mut next = |set: bool| -> Option<i64> {
                    if !set || q + 4 > body.len() {
                        return None;
                    }
                    let t = le32(body, q) as i32 as i64;
                    q += 4;
                    Some(t)
                };
                let m = next(flags & 1 != 0);
                let a = next(flags & 2 != 0);
                let c = next(flags & 4 != 0);
                e.utc |= m.is_some();
                e.modified = m.or(e.modified);
                e.accessed = a.or(e.accessed);
                e.created = c.or(e.created);
            }
            0x000A if body.len() >= 32 => {
                let mut q = 4;
                while q + 4 <= body.len() {
                    let (t, l) = (le16(body, q), le16(body, q + 2) as usize);
                    if t == 1 && l >= 24 && q + 4 + 24 <= body.len() {
                        e.utc |= le64(body, q + 4) != 0;
                        e.modified = filetime_to_unix(le64(body, q + 4)).or(e.modified);
                        e.accessed = filetime_to_unix(le64(body, q + 12)).or(e.accessed);
                        e.created = filetime_to_unix(le64(body, q + 20)).or(e.created);
                    }
                    q += 4 + l;
                }
            }
            0x7075 if body.len() > 5 && body[0] == 1 => {
                if let Ok(s) = std::str::from_utf8(&body[5..]) {
                    e.name = s.to_string();
                }
            }
            0x9901 if body.len() >= 7 => {
                e.aes = Some((le16(body, 0), body[4]));
                e.method = le16(body, 5);
            }
            _ => {}
        }
        p += 4 + len;
    }
}

fn find_eocd(src: &dyn ImageSource) -> io::Result<Option<(u64, Vec<u8>)>> {
    let len = src.len();
    let window = len.min(65_557 + 22);
    let start = len - window;
    let tail = read_vec(src, start, window as usize)?;
    if tail.len() < 22 {
        return Ok(None);
    }
    for i in (0..=tail.len() - 22).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            return Ok(Some((start + i as u64, tail[i..].to_vec())));
        }
    }
    Ok(None)
}

/// Répertoire central d'une archive, seul : ce sur quoi reposent les formats
/// bâtis sur le ZIP (AFF4), qui n'ont que faire des entrées hors répertoire.
pub struct Central {
    pub entries: Vec<Entry>,
    /// Commentaire de l'archive (AFF4 : URN du volume).
    pub comment: Vec<u8>,
    /// Nombre d'entrées annoncé par la fin du répertoire central.
    pub announced: u64,
    /// Octets de données qui précèdent l'archive (auto-extractible).
    pub shift: u64,
    /// Vrai si la lecture s'est arrêtée à `max` entrées alors qu'il en restait.
    pub truncated: bool,
}

/// Lit le répertoire central, au plus `max` entrées. `Ok(None)` : pas de fin
/// de répertoire central, ce n'est pas une archive ZIP complète.
pub fn read_central(src: &dyn ImageSource, max: usize) -> Result<Option<Central>, String> {
    let err = |e: io::Error| trf!("lecture impossible : {e}", "cannot read: {e}");
    let Some((eocd_pos, eocd)) = find_eocd(src).map_err(err)? else {
        return Ok(None);
    };
    let comment_len = le16(&eocd, 20) as usize;
    let comment = eocd.get(22..22 + comment_len).unwrap_or(&eocd[eocd.len().min(22)..]).to_vec();
    let mut count = le16(&eocd, 10) as u64;
    let mut cd_size = le32(&eocd, 12) as u64;
    let mut cd_off = le32(&eocd, 16) as u64;
    let mut cd_end = eocd_pos;
    // ZIP64 : localisateur juste avant la fin du répertoire central.
    if eocd_pos >= 20 {
        let loc = read_vec(src, eocd_pos - 20, 20).map_err(err)?;
        if loc.starts_with(b"PK\x06\x07") {
            let z = le64(&loc, 8);
            let rec = read_vec(src, z, 56).map_err(err)?;
            if rec.starts_with(b"PK\x06\x06") {
                count = le64(&rec, 32);
                cd_size = le64(&rec, 40);
                cd_off = le64(&rec, 48);
                cd_end = z;
            }
        }
    }
    // Données préfixées (auto-extractible) : tout est décalé d'autant.
    let shift = cd_end.saturating_sub(cd_size).saturating_sub(cd_off);
    let start = cd_off + shift;
    if cd_size > 1 << 31 {
        return Err(tr!("répertoire central démesuré", "oversized central directory").into());
    }
    let cd = read_vec(src, start, cd_size as usize).map_err(err)?;
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut p = 0usize;
    while p + 46 <= cd.len() && &cd[p..p + 4] == b"PK\x01\x02" {
        if entries.len() >= max {
            truncated = true;
            break;
        }
        let made_by = le16(&cd, p + 4) >> 8;
        let flags = le16(&cd, p + 8);
        let (nlen, xlen, clen) = (le16(&cd, p + 28) as usize, le16(&cd, p + 30) as usize, le16(&cd, p + 32) as usize);
        let raw_name = cd.get(p + 46..p + 46 + nlen).unwrap_or(&[]);
        let name = if flags & 0x800 != 0 || raw_name.is_ascii() { String::from_utf8_lossy(raw_name).into_owned() } else { cp437(raw_name) };
        let raw = (le32(&cd, p + 24), le32(&cd, p + 20), le32(&cd, p + 42));
        let ext_attr = le32(&cd, p + 38);
        let mut e = Entry {
            is_dir: name.ends_with('/') || name.ends_with('\\') || (made_by == 0 && ext_attr & 0x10 != 0),
            name,
            method: le16(&cd, p + 10),
            flags,
            csize: raw.1 as u64,
            size: raw.0 as u64,
            crc: le32(&cd, p + 16),
            local: raw.2 as u64,
            modified: dos_time(le16(&cd, p + 12), le16(&cd, p + 14)),
            accessed: None,
            created: None,
            encrypted: flags & 1 != 0,
            aes: None,
            dos_time: le16(&cd, p + 12),
            utc: false,
            hidden: false,
        };
        apply_extra(&mut e, cd.get(p + 46 + nlen..p + 46 + nlen + xlen).unwrap_or(&[]), raw);
        e.local += shift;
        entries.push(e);
        p += 46 + nlen + xlen + clen;
    }
    Ok(Some(Central { entries, comment, announced: count, shift, truncated }))
}

/// Lit le répertoire central ; à défaut, les en-têtes locaux à la suite.
pub fn open(src: &dyn ImageSource) -> Result<Archive, String> {
    let err = |e: io::Error| trf!("lecture impossible : {e}", "cannot read: {e}");
    let mut notes = Vec::new();
    let Some(central) = read_central(src, MAX_CHILDREN)? else {
        notes.push(tr!("répertoire central introuvable (archive tronquée ?) : en-têtes locaux lus à la suite", "central directory not found (truncated archive?): local headers read in sequence").into());
        let entries = scan_local(src, 0, &mut notes).map_err(err)?;
        return Ok(Archive { entries, notes });
    };
    let Central { mut entries, announced: count, shift, truncated, .. } = central;
    if truncated {
        notes.push(trf!("plus de {MAX_CHILDREN} entrées : la suite est ignorée", "more than {MAX_CHILDREN} entries: the rest is ignored"));
    }
    if (entries.len() as u64) < count.min(MAX_CHILDREN as u64) {
        notes.push(trf!("{} entrée(s) annoncée(s), {} lue(s) : répertoire central incomplet", "{} entry(ies) announced, {} read: incomplete central directory", count, entries.len()));
    }
    // Une extension Chrome commence par son en-tête (« Cr24 », clé et signature) :
    // c'est sa forme normale. Ailleurs, des octets en tête sont à signaler.
    let crx = crate::source::read_vec(src, 0, 4).is_ok_and(|h| h == b"Cr24");
    if shift > 0 && !crx {
        notes.push(trf!("{shift} octets de données précèdent l'archive (auto-extractible ?)", "{shift} bytes of data precede the archive (self-extracting?)"));
    }
    // En-têtes locaux que le répertoire central ne mentionne pas : une entrée
    // peut y être cachée, ou y subsister après avoir été retirée de l'archive.
    hidden_entries(src, shift, &mut entries, &mut notes);
    Ok(Archive { entries, notes })
}

fn hidden_entries(src: &dyn ImageSource, shift: u64, entries: &mut Vec<Entry>, notes: &mut Vec<String>) {
    let known: std::collections::HashSet<u64> = entries.iter().map(|e| e.local).collect();
    let mut quiet = Vec::new();
    if let Ok(locals) = scan_local(src, shift, &mut quiet) {
        let hidden: Vec<Entry> = locals.into_iter().filter(|e| !known.contains(&e.local)).map(|mut e| {
            e.hidden = true;
            e
        }).collect();
        if !hidden.is_empty() {
            notes.push(trf!(
                "{} entrée(s) présente(s) dans le fichier mais absente(s) du répertoire central (cachée(s), ou retirée(s) de l'archive sans être effacée(s)) : rangée(s) sous « $Hors répertoire central »", "{} entry(ies) present in the file but absent from the central directory (hidden, or removed from the archive without being erased): placed under “$Hors répertoire central”",
                hidden.len()
            ));
            entries.extend(hidden);
        }
    }
}

/// Lecture sans répertoire central : en-tête local après en-tête local, à partir de `start`.
fn scan_local(src: &dyn ImageSource, start: u64, notes: &mut Vec<String>) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pos = start;
    let len = src.len();
    while pos + 30 <= len && entries.len() < MAX_CHILDREN {
        let h = read_vec(src, pos, 30)?;
        if !h.starts_with(b"PK\x03\x04") {
            break;
        }
        let flags = le16(&h, 6);
        let (nlen, xlen) = (le16(&h, 26) as usize, le16(&h, 28) as usize);
        let rest = read_vec(src, pos + 30, nlen + xlen)?;
        let raw_name = rest.get(..nlen).unwrap_or(&[]);
        let name = if flags & 0x800 != 0 || raw_name.is_ascii() { String::from_utf8_lossy(raw_name).into_owned() } else { cp437(raw_name) };
        let raw = (le32(&h, 22), le32(&h, 18), 0);
        let mut e = Entry {
            is_dir: name.ends_with('/'),
            name,
            method: le16(&h, 8),
            flags,
            csize: raw.1 as u64,
            size: raw.0 as u64,
            crc: le32(&h, 14),
            local: pos,
            modified: dos_time(le16(&h, 10), le16(&h, 12)),
            accessed: None,
            created: None,
            encrypted: flags & 1 != 0,
            aes: None,
            dos_time: le16(&h, 10),
            utc: false,
            hidden: false,
        };
        apply_extra(&mut e, rest.get(nlen..).unwrap_or(&[]), (raw.0, raw.1, u32::MAX - 1));
        e.local = pos;
        if flags & 8 != 0 && e.csize == 0 && !e.is_dir {
            notes.push(trf!("« {} » : taille inconnue (descripteur de données en fin d'entrée), lecture arrêtée", "“{}”: unknown size (data descriptor at the end of the entry), reading stopped", e.name));
            break;
        }
        pos += 30 + (nlen + xlen) as u64 + e.csize;
        if flags & 8 != 0 {
            // Descripteur : signature facultative, CRC, tailles.
            let d = read_vec(src, pos, 4)?;
            pos += if d.starts_with(b"PK\x07\x08") { 16 } else { 12 };
        }
        entries.push(e);
    }
    Ok(entries)
}

/// Position des données d'une entrée, d'après son en-tête local.
pub fn data_offset(src: &dyn ImageSource, e: &Entry) -> io::Result<Option<u64>> {
    Ok(local_header(src, e)?.map(|h| h.0))
}

/// En-tête local d'une entrée : position de ses données, et heure MS-DOS brute.
fn local_header(src: &dyn ImageSource, e: &Entry) -> io::Result<Option<(u64, u16)>> {
    let h = read_vec(src, e.local, 30)?;
    if !h.starts_with(b"PK\x03\x04") {
        return Ok(None);
    }
    Ok(Some((e.local + 30 + le16(&h, 26) as u64 + le16(&h, 28) as u64, le16(&h, 10))))
}

/// Codec d'une méthode ZIP ; `None` : stockée telle quelle ; `Err` : non prise en charge.
pub fn codec(e: &Entry) -> Result<Option<Codec>, String> {
    match e.method {
        0 => Ok(None),
        8 => Ok(Some(Codec::Deflate)),
        12 => Ok(Some(Codec::Bzip2)),
        14 => Ok(Some(Codec::ZipLzma { size: e.size })),
        93 => Ok(Some(Codec::Zstd)),
        95 => Ok(Some(Codec::Xz)),
        9 => Err("Deflate64".into()),
        98 => Err("PPMd".into()),
        m => Err(trf!("méthode {m}", "method {m}")),
    }
}

impl Archive {
    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name).or_else(|| self.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name)))
    }

    /// Contenu décodé d'une entrée, au plus `limit` octets.
    pub fn read(&self, src: &dyn ImageSource, e: &Entry, limit: u64) -> io::Result<Vec<u8>> {
        if e.encrypted {
            return Err(io::Error::other(tr!("entrée chiffrée", "encrypted entry")));
        }
        let start = data_offset(src, e)?.ok_or_else(|| io::Error::other(tr!("en-tête local introuvable", "local header not found")))?;
        let input = SrcRead { src, pos: start, end: start + e.csize };
        let limit = if e.size > 0 { e.size.min(limit) } else { limit };
        match codec(e).map_err(io::Error::other)? {
            None => {
                let mut v = Vec::new();
                io::Read::read_to_end(&mut io::Read::take(input, limit), &mut v)?;
                Ok(v)
            }
            Some(c) => super::decode_all(c, input, limit),
        }
    }
}

/// Volume décodé au plus pour vérifier les CRC d'une archive, quand les entrées
/// ne sont vérifiées que jusqu'à un seuil de taille.
const CRC_BUDGET: u64 = 512 << 20;

/// CRC-32 du contenu décodé d'une entrée dont les données commencent à `start` ;
/// `None` si la lecture échoue ou si l'arrêt est demandé.
fn crc_of(src: &dyn ImageSource, e: &Entry, start: u64, cancel: &AtomicBool) -> Option<u32> {
    let input = SrcRead { src, pos: start, end: start + e.csize };
    let mut reader: Box<dyn io::Read + Send + '_> = match codec(e).ok()? {
        None => Box::new(io::Read::take(input, e.size)),
        Some(c) => Box::new(io::Read::take(super::decoder(c, input).ok()?, e.size)),
    };
    let mut crc = flate2::Crc::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                crc.update(&buf[..n]);
                total += n as u64;
            }
            Err(_) => return None,
        }
    }
    (total == e.size).then(|| crc.sum())
}

/// Inventaire d'une archive ZIP ; `crc` dit quelles entrées voient leur CRC-32
/// recalculé, `passwords` ce qui est essayé sur les entrées chiffrées.
pub fn listing(src: &dyn ImageSource, crc: CrcPolicy, passwords: &Passwords, cancel: &AtomicBool) -> Result<Listing, String> {
    let archive = open(src)?;
    let mut notes = archive.notes;
    let mut unsupported = Vec::<String>::new();
    // Entrées chiffrées : déchiffrées à la lecture, avec les mots de passe de la session.
    let shared = zipcrypt::Shared::new(passwords);
    let mut crypted: Vec<(&str, Arc<Crypted>)> = Vec::new();
    let mut schemes: BTreeMap<String, usize> = BTreeMap::new();
    let (mut foreign, mut foreign_kinds) = (0usize, Vec::<String>::new());
    let mut children = Vec::with_capacity(archive.entries.len());
    let (mut crc_bad, mut crc_budget, mut crc_skipped) = (Vec::<String>::new(), CRC_BUDGET, [0usize; 4]);
    for e in &archive.entries {
        let mut path = split_path(&e.name);
        if path.is_empty() {
            continue;
        }
        if e.hidden {
            path.insert(0, "$Hors répertoire central".into());
        }
        if e.is_dir {
            let mut c = Child::dir(path);
            (c.modified, c.accessed, c.created) = (e.modified, e.accessed, e.created);
            c.local_time = !e.utc;
            children.push(c);
            continue;
        }
        let (start, local_time) = match local_header(src, e) {
            Ok(Some(s)) => s,
            _ => {
                notes.push(trf!("« {} » : en-tête local introuvable, contenu ignoré", "“{}”: local header not found, content ignored", e.name));
                let mut c = Child::file(path, e.size, ChildData::None);
                c.modified = e.modified;
                c.local_time = !e.utc;
                children.push(c);
                continue;
            }
        };
        let raw = || ChildData::Slice(vec![(start, e.csize)]);
        let (size, data, flags) = if e.encrypted {
            let raw_crypted = (e.csize, raw(), F_EMBED_RAW | F_ARCHIVE_ENCRYPTED);
            match (zipcrypt::scheme(e.flags, e.method, e.aes), codec(e)) {
                (Ok(scheme), Ok(c)) => {
                    // ZipCrypto : l'octet de contrôle est le poids fort du CRC-32, ou celui de l'heure.
                    let mut checks = vec![(e.crc >> 24) as u8, (e.dos_time >> 8) as u8, (local_time >> 8) as u8];
                    checks.dedup();
                    match Crypted::new(shared.clone(), scheme, c, start, e.csize, e.size, e.crc, checks) {
                        Some(entry) => {
                            let entry = Arc::new(entry);
                            crypted.push((&e.name, entry.clone()));
                            *schemes.entry(scheme.label()).or_default() += 1;
                            (e.size, ChildData::Custom(entry), F_ARCHIVE_ENCRYPTED)
                        }
                        None => {
                            foreign += 1;
                            if !foreign_kinds.iter().any(|k| k == "données trop courtes") {
                                foreign_kinds.push("données trop courtes".into());
                            }
                            raw_crypted
                        }
                    }
                }
                (Err(m), _) => {
                    foreign += 1;
                    if !foreign_kinds.contains(&m) {
                        foreign_kinds.push(m);
                    }
                    raw_crypted
                }
                (Ok(_), Err(m)) => {
                    if !unsupported.contains(&m) {
                        unsupported.push(m);
                    }
                    raw_crypted
                }
            }
        } else {
            match codec(e) {
                Ok(None) => (e.size, ChildData::Slice(vec![(start, e.size)]), 0),
                Ok(Some(c)) => (e.size, ChildData::Decode { codec: c, offset: start, len: e.csize }, 0),
                Err(m) => {
                    if !unsupported.contains(&m) {
                        unsupported.push(m);
                    }
                    (e.csize, raw(), F_EMBED_RAW)
                }
            }
        };
        let mut flags = flags;
        // CRC-32 recalculé sur le contenu décodé : un écart dit un contenu altéré.
        // Celui d'une entrée chiffrée est vérifié avec son mot de passe (voir `zipcrypt`).
        let mut pending = None;
        if flags & (F_EMBED_RAW | F_ARCHIVE_ENCRYPTED) == 0 && e.size > 0 {
            let why = match crc {
                CrcPolicy::Off => Some(CrcSkip::Off),
                CrcPolicy::Max(max) if e.size > max => Some(CrcSkip::Size),
                CrcPolicy::Max(_) if e.size > crc_budget => Some(CrcSkip::Budget),
                CrcPolicy::Max(_) => {
                    crc_budget -= e.size;
                    None
                }
                CrcPolicy::All => None,
            };
            match why {
                Some(why) => pending = Some(CrcPending { crc: e.crc, why }),
                None => match crc_of(src, e, start, cancel) {
                    Some(c) if c != e.crc => {
                        flags |= F_CRC_BAD;
                        crc_bad.push(e.name.clone());
                    }
                    Some(_) => {}
                    None => pending = Some(CrcPending { crc: e.crc, why: CrcSkip::Unreadable }),
                },
            }
            if let Some(p) = &pending {
                crc_skipped[p.why as usize] += 1;
            }
        }
        let mut c = Child::file(path, size, data);
        (c.modified, c.accessed, c.created, c.flags) = (e.modified, e.accessed, e.created, flags);
        c.local_time = !e.utc;
        c.crc_pending = pending;
        children.push(c);
    }
    if !crc_bad.is_empty() {
        notes.push(trf!(
            "{} entrée(s) dont le CRC-32 ne correspond pas au contenu (altérée(s) ou mal reconstituée(s)) : {}", "{} entry(ies) whose CRC-32 does not match the content (altered or badly rebuilt): {}",
            crc_bad.len(),
            crc_bad.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    // Les entrées laissées de côté par le réglage (désactivé, seuil, volume) ne sont pas une anomalie :
    // elles sont rendues dans `Report::unverified`. Une lecture qui échoue, si.
    let unreadable = crc_skipped[CrcSkip::Unreadable as usize];
    if unreadable > 0 {
        notes.push(trf!("{unreadable} entrée(s) dont le CRC-32 n'a pas pu être vérifié (lecture impossible) : à vérifier depuis le menu Analyse", "{unreadable} entry(ies) whose CRC-32 could not be verified (cannot read): to verify from the Analysis menu"));
    }
    if !crypted.is_empty() {
        let desc = schemes.iter().map(|(l, n)| trf!("{l} : {n} entrée(s)", "{l}: {n} entry(ies)")).collect::<Vec<_>>().join(", ");
        // Le mot de passe est cherché dès l'inventaire, sur la plus petite entrée,
        // pour le dire. Une entrée altérée (un mot de passe passe le premier
        // contrôle, pas la vérification du contenu) n'en décide pas : la suivante
        // est essayée, trois au plus.
        let mut order: Vec<&(&str, Arc<Crypted>)> = crypted.iter().filter(|c| c.1.size() > 0).collect();
        order.sort_by_key(|c| c.1.csize());
        if order.is_empty() {
            order.extend(crypted.first());
        }
        let (mut outcome, mut doubts) = (None, Vec::new());
        if !passwords.is_empty() {
            for (name, c) in order.into_iter().take(3) {
                match c.key(src) {
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied && c.doubt().is_some() => {
                        doubts.push(trf!("contenu chiffré, « {name} » : {}", "encrypted content, “{name}”: {}", c.doubt().unwrap_or_default()));
                    }
                    r => {
                        outcome = Some(r);
                        break;
                    }
                }
            }
        }
        match outcome {
            Some(Ok(found)) => notes.push(trf!(
                "contenu chiffré ({desc}) : lu avec le mot de passe n°{} de la session{}", "encrypted content ({desc}): read with the session's password no. {}{}",
                found.number,
                if found.encoding == "UTF-8" { String::new() } else { trf!(" (ses octets en {})", " (its bytes in {})", found.encoding) }
            )),
            Some(Err(e)) if e.kind() != io::ErrorKind::PermissionDenied => notes.push(trf!("contenu chiffré ({desc}) : mot de passe non vérifié, lecture impossible ({e})", "encrypted content ({desc}): password not verified, cannot read ({e})")),
            _ => notes.push(trf!(
                "{SEALED} ({desc}) ; noms, tailles et dates seulement : le contenu se lira dès qu'un mot de passe qui convient sera ajouté (Traitements > Mots de passe des archives…)", "{SEALED} ({desc}); names, sizes and dates only: the content will be readable as soon as a suitable password is added (Processing > Archive passwords…)", SEALED = super::sealed()
            )),
        }
        notes.extend(doubts);
    }
    if foreign > 0 {
        notes.push(trf!("{foreign} entrée(s) chiffrée(s) par un procédé non pris en charge ({}) : octets bruts, non déchiffrés", "{foreign} entry(ies) encrypted by an unsupported scheme ({}): raw bytes, not decrypted", foreign_kinds.join(", ")));
    }
    if !unsupported.is_empty() {
        notes.push(trf!("méthode(s) de compression non prise(s) en charge ({}) : octets bruts", "unsupported compression method(s) ({}): raw bytes", unsupported.join(", ")));
    }
    Ok(Listing { format: "ZIP", children, notes })
}

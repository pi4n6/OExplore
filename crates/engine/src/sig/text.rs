//! Formats textuels : courriels, HTML, XML, JSON, scripts, texte brut.
//! Leurs variantes (plist XML, export de registre, vCard…) sont des sous-types
//! de la table, précisés ensuite par `check`.

use super::{by_name, FileType};

/// Texte UTF-16 petit-boutiste sans marque d'ordre, tel que l'écrivent bien des
/// programmes Windows : un octet sur deux est nul, l'autre est imprimable.
pub fn looks_utf16le(b: &[u8]) -> bool {
    let n = b.len().min(2048) / 2;
    if n < 4 {
        return false;
    }
    let pairs = || b.chunks_exact(2).take(n);
    let ascii = pairs().filter(|p| p[1] == 0 && (p[0] >= 0x20 || matches!(p[0], b'\n' | b'\r' | b'\t'))).count();
    let valid = pairs().all(|p| !(p[0] == 0 && p[1] == 0));
    valid && ascii * 10 >= n * 8
}

/// Bloc d'en-têtes de courriel : chaque ligne est « Nom: valeur » ou la suite
/// de la précédente, jusqu'à la première ligne vide. Il faut au moins trois
/// champs connus, ou deux dont un qu'aucun autre format n'emploie (Received,
/// Message-ID…) : un fichier de réglages « from: … / to: … » ne passe pas.
fn mail_headers<'a>(lines: impl Iterator<Item = &'a [u8]>) -> bool {
    const KNOWN: &[&[u8]] = &[
        b"from",
        b"to",
        b"cc",
        b"subject",
        b"date",
        b"reply-to",
        b"sender",
        b"content-type",
        b"in-reply-to",
        b"references",
        b"user-agent",
        b"thread-topic",
        b"thread-index",
        b"importance",
        b"x-priority",
        b"x-original-to",
        b"content-transfer-encoding",
    ];
    const STRONG: &[&[u8]] = &[
        b"received",
        b"message-id",
        b"return-path",
        b"mime-version",
        b"delivered-to",
        b"dkim-signature",
        b"x-mailer",
        b"authentication-results",
        b"arc-seal",
        b"x-mozilla-status",
        b"x-ms-exchange-organization-authas",
        b"x-apple-mail-remote-attachments",
        b"x-gm-thrid",
    ];
    let (mut known, mut strong, mut fields) = (0, 0, 0);
    for line in lines.take(60) {
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if fields == 0 {
                return false;
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&c| c == b':') else { return false };
        let name = line[..colon].to_ascii_lowercase();
        if name.is_empty() || !name.iter().all(|c| c.is_ascii_graphic()) {
            return false;
        }
        fields += 1;
        known += usize::from(KNOWN.contains(&name.as_slice()));
        strong += usize::from(STRONG.contains(&name.as_slice()));
    }
    known + strong >= 3 || (strong >= 1 && known + strong >= 2)
}

/// Courriel reconnu à son contenu : boîte mbox (une ligne « From », puis des
/// en-têtes), message Apple Mail (sa longueur sur la première ligne, puis des
/// en-têtes) ou message Internet (des en-têtes d'emblée).
pub(super) fn sniff_mail(head: &[u8]) -> Option<&'static FileType> {
    let head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    if head.iter().take(2048).any(|&c| c == 0) {
        return None;
    }
    let lines = || head.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines().next()?;
    let digits = first.trim_ascii();
    by_name(if first.starts_with(b"From ") && first.len() > 6 && mail_headers(lines().skip(1)) {
        "Boîte mbox"
    } else if (1..=12).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit) && mail_headers(lines().skip(1)) {
        "Message Apple Mail (EMLX)"
    } else if mail_headers(lines()) {
        "Message EML"
    } else {
        return None;
    })
}

pub(super) fn sniff_text(head: &[u8]) -> Option<&'static FileType> {
    if head.is_empty() {
        return None;
    }
    let body = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let utf16 = head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF") || looks_utf16le(head);
    if !utf16 {
        // Un tampon tronqué peut couper un caractère UTF-8 : on tolère la fin.
        let valid = match std::str::from_utf8(body) {
            Ok(_) => true,
            Err(e) => e.valid_up_to() + 4 >= body.len() && e.valid_up_to() > 0,
        };
        let ctrl = body.iter().filter(|&&c| c < 0x20 && !matches!(c, b'\n' | b'\r' | b'\t' | 0x0C)).count();
        if !valid || ctrl * 100 > body.len() {
            return None;
        }
    }
    let start = lowered(head, 1024);
    let trimmed = start.trim_start();
    by_name(if trimmed.starts_with("#!") {
        "Script"
    } else if start.contains("<!doctype html") || start.contains("<html") || start.contains("<!doctype netscape-bookmark-file") {
        "HTML"
    } else if start.contains("<svg") {
        "SVG"
    } else if trimmed.starts_with("<?xml") || trimmed.starts_with("<plist") {
        "XML"
    } else if trimmed.starts_with('{') || trimmed.starts_with("[{") || trimmed.starts_with("[\"") {
        "JSON"
    } else {
        "Texte"
    })
}

/// Début du texte, décodé (UTF-8, UTF-16 avec ou sans marque d'ordre) et en
/// minuscules : ce sur quoi portent les vérifications des formats textuels.
pub(super) fn lowered(head: &[u8], max: usize) -> String {
    let bytes = &head[..head.len().min(max * 2)];
    let s = if let Some(b) = bytes.strip_prefix(b"\xFF\xFE") {
        utf16(b, false)
    } else if let Some(b) = bytes.strip_prefix(b"\xFE\xFF") {
        utf16(b, true)
    } else if looks_utf16le(bytes) {
        utf16(bytes, false)
    } else {
        String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).into_owned()
    };
    s.chars().take(max).collect::<String>().to_lowercase()
}

fn utf16(b: &[u8], big: bool) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }).collect();
    String::from_utf16_lossy(&units)
}

/// Le texte (décodé, en minuscules) contient l'un des motifs.
pub(super) fn contains_any(head: &[u8], needles: &[&str]) -> bool {
    let t = lowered(head, 4096);
    needles.iter().any(|n| t.contains(n))
}

/// Le texte (décodé, en minuscules, blancs de tête ôtés) commence par l'un des motifs.
pub(super) fn starts_any(head: &[u8], needles: &[&str]) -> bool {
    let t = lowered(head, 256);
    let t = t.trim_start();
    needles.iter().any(|n| t.starts_with(n))
}

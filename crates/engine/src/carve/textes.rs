//! Formats de texte : ni signature, ni longueur. Leur début se reconnaît à un
//! secteur qui commence par du texte ; leur fin, au premier octet qui n'en est
//! plus (le reste du dernier secteur d'un fichier est rempli de zéros), et
//! mieux, quand le format en a une, à sa structure : `</html>`, l'élément
//! racine refermé, les accolades équilibrées, `END:VCARD`…
//!
//! Avec une structure refermée, le fichier est « probable » ; sans elle, sa fin
//! n'est qu'estimée : du texte étranger placé juste derrière ne se distingue
//! pas du sien, et son début peut manquer.

use super::formats::{found, Found};
use super::Reader;
use super::Reliability::{Consistent, Estimated};
use crate::sig::FileType;

/// Fin de la ligne qui commence à `pos` (saut de ligne compris), ou fin du
/// texte ; `None` à la limite.
pub(super) fn line_end(r: &mut Reader, pos: u64) -> Option<u64> {
    let mut p = pos;
    loop {
        let c = r.chunk(p, 1);
        if c.is_empty() {
            return (p > pos).then_some(p);
        }
        if let Some(i) = c.iter().position(|&b| b == b'\n' || b == 0) {
            return Some(p + i as u64 + u64::from(c[i] == b'\n'));
        }
        p += c.len() as u64;
    }
}

fn printable(b: u8) -> bool {
    b >= 0x20 && b != 0x7F || matches!(b, b'\n' | b'\r' | b'\t' | 0x0C)
}

/// Le secteur `head` commence-t-il par du texte ? Trente-deux octets
/// imprimables, ou un texte plus court que suivent des zéros.
pub(super) fn debute(head: &[u8]) -> bool {
    if head.len() < 16 {
        return false;
    }
    if head.starts_with(b"\xFF\xFE") || head[1] == 0 {
        // UTF-16 : seize unités imprimables.
        let b = head.strip_prefix(b"\xFF\xFE").unwrap_or(head);
        return b.len() >= 32 && b.chunks_exact(2).take(16).all(|p| p[1] == 0 && printable(p[0]) || (0x20..0xD8).contains(&p[1]) && head[0] == 0xFF) && b[1] == 0;
    }
    let n = head.iter().take(512).position(|&b| !printable(b)).unwrap_or(head.len().min(512));
    let sector = &head[..head.len().min(512)];
    let short = (8..32).contains(&n) && sector.len() == 512 && sector[n..].iter().all(|&b| b == 0);
    if n < 32 && !short {
        return false;
    }
    let text = &head[..n];
    // Un même octet répété est un remplissage, pas un texte.
    if text.iter().all(|&b| b == text[0]) {
        return false;
    }
    // De l'ASCII ou de l'UTF-8 (à un caractère coupé près) ne se rencontre pas par hasard.
    if std::str::from_utf8(text).map_or_else(|e| e.valid_up_to() + 4 >= n, |_| true) {
        return true;
    }
    // Page de codes occidentale : quelques lettres accentuées parmi les autres.
    let count = |f: fn(u8) -> bool| text.iter().filter(|&&b| f(b)).count();
    count(|b| b >= 0x80) * 4 <= n && count(|b| (0x80..0xA0).contains(&b)) * 20 <= n && count(|b| b.is_ascii_alphanumeric() || b == b' ') * 2 >= n
}

/// Un autre fichier commence-t-il à cette limite de secteur ? Une signature de
/// texte (certificat, clé, script PostScript) ne suffit pas : un texte en cite.
/// Un document entier, si : `cluster` dit si un cluster peut commencer là.
fn autre(c: &[u8], cluster: bool) -> bool {
    let start: Vec<u8> = c.iter().take(16).map(u8::to_ascii_lowercase).collect();
    cluster && (start.starts_with(b"<!doctype html") || start.starts_with(b"<?xml version")) || start.iter().any(|b| !printable(*b)) && super::reperes::reperes().debut(c, true)
}

/// Étendue du texte depuis le début.
fn etendue(r: &mut Reader) -> u64 {
    let head = r.chunk(0, 64).to_vec();
    let limit = r.limit();
    if head.starts_with(b"\xFF\xFE") || head.len() >= 2 && head[1] == 0 {
        let mut pos = if head[0] == 0xFF { 2 } else { 0 };
        while let Some(u) = r.le16(pos) {
            if u == 0 || u < 0x20 && !matches!(u, 9 | 10 | 12 | 13) || u >= 0xFFFE || (0xE000..0xF900).contains(&u) {
                break;
            }
            pos += 2;
        }
        return pos;
    }
    // Un texte entièrement en UTF-8 le reste ; sinon, tout octet haut est admis
    // tant qu'il ne s'en présente pas trop de suite.
    let (mut pos, mut utf8, mut high) = (0u64, true, 0u32);
    while pos < limit {
        let c = r.chunk(pos, 64.min((limit - pos) as usize));
        if c.is_empty() {
            break;
        }
        // Une fenêtre entière, sauf les derniers octets (caractère coupé).
        let stop = if pos + c.len() as u64 >= limit || c.len() < 8 { c.len() } else { c.len() - 4 };
        let mut i = 0usize;
        while i < stop {
            let b = c[i];
            if (pos + i as u64).is_multiple_of(512) && pos + i as u64 > 0 && c.len() - i >= 16 && autre(&c[i..], (pos + i as u64).is_multiple_of(4096)) {
                return pos + i as u64;
            }
            if b < 0x80 {
                // Un caractère de commande isolé dans du texte (couleurs d'un
                // journal, motif d'un script) n'en est pas la fin.
                if !printable(b) && (b == 0 || c.len() - i < 33 || !c[i + 1..i + 33].iter().all(|&x| printable(x) && x < 0x80)) {
                    return pos + i as u64;
                }
                high = 0;
                i += 1;
                continue;
            }
            let n = match b { 0xC2..=0xDF => 2, 0xE0..=0xEF => 3, 0xF0..=0xF4 => 4, _ => 0 };
            if n > 0 && c.get(i..i + n).is_some_and(|s| std::str::from_utf8(s).is_ok()) {
                i += n;
                high = 0;
                continue;
            }
            // Pas de l'UTF-8 : page de codes occidentale, ou la fin.
            if pos + i as u64 > 4096 && utf8 && high == 0 && !latin(&c[i..]) {
                return pos + i as u64;
            }
            utf8 = false;
            high += 1;
            if high > 8 || !latin(&c[i..]) {
                return pos + i as u64;
            }
            i += 1;
        }
        pos += i as u64;
    }
    pos.min(limit)
}

/// La suite ressemble-t-elle à du texte d'une page de codes ? Trente-deux
/// octets sans caractère de contrôle.
fn latin(c: &[u8]) -> bool {
    c.iter().take(32).take_while(|&&b| b != 0).all(|&b| printable(b)) && c.iter().take(32).filter(|&&b| b >= 0x80).count() <= 12
}

/// Tout le texte, sans autre contrôle.
pub(super) fn tout(r: &mut Reader) -> Option<Found> {
    let len = etendue(r);
    if len < 8 { None } else { Some(Found { len, level: Estimated, ext: None }) }
}

/// Position de `what` (en minuscules) à partir de `from`, sans regarder la casse.
fn cherche(r: &mut Reader, from: u64, end: u64, what: &[u8]) -> Option<u64> {
    let mut pos = from;
    let first = [what[0], what[0].to_ascii_uppercase()];
    while pos + what.len() as u64 <= end {
        let c = r.chunk(pos, what.len());
        if c.len() < what.len() {
            return None;
        }
        let last = c.len() - what.len();
        if let Some(i) = (0..=last).find(|&i| (c[i] == first[0] || c[i] == first[1]) && c[i..i + what.len()].eq_ignore_ascii_case(what)) {
            let at = pos + i as u64;
            return (at + what.len() as u64 <= end).then_some(at);
        }
        pos += last as u64 + 1;
    }
    None
}

/// Espaces et fins de ligne qui suivent `pos`.
fn blancs(r: &mut Reader, mut pos: u64, end: u64) -> u64 {
    while pos < end && r.byte(pos).is_some_and(|b| b.is_ascii_whitespace()) {
        pos += 1;
    }
    pos
}

/// Le reste du secteur est-il vide, ou le secteur plein ? C'est ainsi que
/// finit un fichier : les systèmes y mettent des zéros.
pub(super) fn net(r: &mut Reader, end: u64) -> bool {
    let sector = end.next_multiple_of(512).min(r.limit());
    r.get(end, (sector - end) as usize).is_some_and(|b| b.iter().all(|&x| x == 0))
}

/// Dernière occurrence de `what` avant `end`.
fn derniere(r: &mut Reader, end: u64, what: &[u8]) -> Option<u64> {
    let (mut from, mut last) = (0u64, None);
    while let Some(p) = cherche(r, from, end, what) {
        last = Some(p);
        from = p + what.len() as u64;
    }
    last
}

/// Élément racine XML refermé : position après sa balise de fin.
fn xml(r: &mut Reader, end: u64) -> Option<u64> {
    // Racine : premier élément, passés les commentaires, les instructions et
    // la définition de type (qui peut contenir des déclarations).
    let mut p = 0u64;
    let start = loop {
        p = cherche(r, p, end, b"<")?;
        p = match r.byte(p + 1)? {
            b if b.is_ascii_alphabetic() || b == b'_' => break p,
            b'?' => cherche(r, p, end, b"?>")? + 2,
            b'!' if r.is(p, b"<!--") => cherche(r, p, end, b"-->")? + 3,
            b'!' => {
                let gt = cherche(r, p, end, b">")?;
                match cherche(r, p, gt, b"[") {
                    Some(_) => cherche(r, p, end, b"]>").or_else(|| cherche(r, p, end, b"] >"))? + 2,
                    None => gt + 1,
                }
            }
            _ => p + 1,
        };
    };
    let raw = r.get(start + 1, 200.min((end - start - 1) as usize))?.to_vec();
    let name: Vec<u8> = raw.iter().copied().take_while(|b| b.is_ascii_alphanumeric() || b":_-.".contains(b)).collect();
    let (open, close) = ([b"<", &name[..]].concat().to_ascii_lowercase(), [b"</", &name[..]].concat().to_ascii_lowercase());
    let bound = |r: &mut Reader, at: u64| r.byte(at).is_some_and(|b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'));
    // Balises de même nom, imbriquées : comptées ; une balise « <nom …/> » se ferme seule.
    let mut depth = 0i64;
    let mut next_open = Some(start);
    let mut next_close = cherche(r, start, end, &close);
    while let Some(c) = next_close {
        while let Some(o) = next_open.filter(|&o| o < c) {
            if bound(r, o + open.len() as u64) {
                let gt = cherche(r, o, end, b">")?;
                depth += i64::from(r.byte(gt - 1)? != b'/');
                if depth == 0 {
                    return Some(gt + 1);
                }
            }
            next_open = cherche(r, o + 1, end, &open);
        }
        if bound(r, c + close.len() as u64) {
            depth -= 1;
            if depth <= 0 {
                return Some(cherche(r, c, end, b">")? + 1);
            }
        }
        next_close = cherche(r, c + 1, end, &close);
    }
    // Racine vide : « <nom …/> ».
    let gt = cherche(r, start, end, b">")?;
    (r.byte(gt - 1)? == b'/').then_some(gt + 1)
}

/// JSON : une valeur refermée, ou plusieurs à raison d'une par ligne (journaux).
fn json(r: &mut Reader, end: u64) -> Option<u64> {
    let mut last = json_value(r, 0, end)?;
    loop {
        let next = blancs(r, last, end);
        if next == last || !matches!(r.byte(next), Some(b'{' | b'[')) {
            return Some(last);
        }
        match json_value(r, next, end) {
            Some(p) => last = p,
            None => return Some(last),
        }
    }
}

/// Fin de l'objet ou du tableau qui commence à `pos` : accolades et crochets
/// équilibrés, hors des chaînes.
fn json_value(r: &mut Reader, mut pos: u64, end: u64) -> Option<u64> {
    let (mut depth, mut string, mut esc) = (0u32, false, false);
    while pos < end {
        let c = r.chunk(pos, 1).to_vec();
        if c.is_empty() {
            return None;
        }
        for &b in &c {
            pos += 1;
            if pos > end {
                return None;
            }
            if string {
                match b {
                    _ if esc => esc = false,
                    b'\\' => esc = true,
                    b'"' => string = false,
                    _ => {}
                }
                continue;
            }
            match b {
                b'"' => string = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(pos);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Fin d'un courriel en plusieurs parties : sa dernière limite « --…-- ».
fn courriel(r: &mut Reader, end: u64) -> Option<u64> {
    let at = cherche(r, 0, end.min(64 << 10), b"boundary=")? + 9;
    let raw = r.get(at, 200.min((end - at) as usize))?.to_vec();
    let mark: Vec<u8> = match raw.first()? {
        b'"' => raw[1..].iter().copied().take_while(|&b| b != b'"').collect(),
        _ => raw.iter().copied().take_while(|b| !b.is_ascii_whitespace() && *b != b';').collect(),
    };
    if mark.is_empty() || mark.len() > 70 {
        return None;
    }
    let close = [b"--", &mark.to_ascii_lowercase()[..], b"--"].concat();
    cherche(r, at, end, &close).map(|p| p + close.len() as u64)
}

/// Message d'Apple Mail : longueur du message sur la première ligne, puis une
/// liste de propriétés.
fn emlx(r: &mut Reader, end: u64) -> Option<u64> {
    let first = line_end(r, 0)?;
    let n: u64 = std::str::from_utf8(r.get(0, first.min(16) as usize)?).ok()?.trim().parse().ok()?;
    let plist = first.checked_add(n)?;
    if !r.is(plist, b"<?xml") {
        return None;
    }
    cherche(r, plist, end, b"</plist>").map(|p| p + 8)
}

/// Étendue d'un fichier de texte de la famille `family` (HTML, XML, JSON…).
/// `lu` reçoit celle du texte, même s'il est écarté.
pub(super) fn carve(r: &mut Reader, family: &'static FileType, lu: &mut u64) -> Option<Found> {
    let end = etendue(r);
    *lu = end;
    if end < 8 {
        return None;
    }
    let close = match family.name {
        "HTML" => {
            // Une page contient parfois une autre page (cadre écrit en dur) : la
            // dernière balise de fin, `etendue` s'arrêtant aux documents suivants.
            derniere(r, end, b"</html>").map(|p| p + 7)
        }
        "XML" | "SVG" => xml(r, end),
        "JSON" => json(r, end),
        "Message EML" => courriel(r, end),
        "Message Apple Mail (EMLX)" => emlx(r, end),
        "Texte" if r.is(0, b"BEGIN:VCARD") => derniere(r, end, b"end:vcard").map(|p| p + 9),
        "Texte" if r.is(0, b"BEGIN:VCALENDAR") => derniere(r, end, b"end:vcalendar").map(|p| p + 13),
        _ => None,
    };
    let net = net(r, end);
    if let Some(p) = close {
        let mut p = blancs(r, p, end);
        // Commentaires après la racine.
        while r.is(p, b"<!--") {
            let Some(q) = cherche(r, p, end, b"-->") else { break };
            p = blancs(r, q + 3, end);
        }
        // La structure se ferme là où le texte s'arrête.
        if p == end && net {
            return found(p, Consistent);
        }
        // Des octets étrangers suivent : encore faut-il que le début soit bien
        // celui d'un document, et non un extrait cité par un autre fichier.
        if !net || r.is(p, b"\0") {
            return if ouvre(r, family) { found(p, Consistent) } else { None };
        }
    }
    // Sans structure refermée, il faut au moins que la fin ait l'air d'une fin
    // de fichier. Moins de seize caractères sans format : un nom, une
    // étiquette, pas un fichier.
    (net && (end >= 16 || family.name != "Texte")).then_some(Found { len: end, level: Estimated, ext: None })
}

/// Le document commence-t-il d'emblée par la marque de son format ?
fn ouvre(r: &mut Reader, family: &FileType) -> bool {
    let head: Vec<u8> = r.chunk(0, 64).iter().take(64).map(u8::to_ascii_lowercase).collect();
    let marks: &[&[u8]] = match family.name {
        "HTML" => &[b"<!doctype html", b"<html"],
        "XML" => &[b"<?xml", b"<plist"],
        "SVG" => &[b"<?xml", b"<svg", b"<!doctype svg"],
        "JSON" => &[],
        _ => &[b""],
    };
    marks.iter().any(|m| head.starts_with(m))
}

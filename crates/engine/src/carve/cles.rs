//! Valideurs des clés, certificats, coffres de mots de passe et messages
//! chiffrés. Un contenu chiffré n'a pas de fin visible : quand le format ne
//! dit pas sa longueur, la fin est estimée.

use super::formats::{be32, found, found_ext, Found};
use super::textes::line_end;
use super::Reader;
use super::Reliability::{Consistent, Partial};
use crate::catalog::{le16, le32, le64};

/// Longueur d'un élément DER ou BER à `at` ; forme sans longueur comprise
/// (signatures de courriels), suivie jusqu'à ses deux octets nuls.
fn der(r: &mut Reader, at: u64, depth: u32) -> Option<u64> {
    let tag = r.byte(at)?;
    let mut p = at + 1;
    if tag & 0x1F == 0x1F {
        while r.byte(p)? & 0x80 != 0 {
            p += 1;
        }
        p += 1;
    }
    let n = r.byte(p)?;
    p += 1;
    if n == 0x80 {
        if tag & 0x20 == 0 || depth > 16 {
            return None;
        }
        while !r.is(p, &[0, 0]) {
            p += der(r, p, depth + 1)?;
        }
        return Some(p + 2 - at);
    }
    let len = if n < 0x80 {
        n as u64
    } else {
        let k = (n & 0x7F) as usize;
        if !(1..=4).contains(&k) {
            return None;
        }
        let v = r.get(p, k)?.iter().fold(0u64, |a, &b| a << 8 | b as u64);
        p += k as u64;
        v
    };
    Some(p + len - at)
}

/// Certificats, magasins PKCS et micrologiciels Apple : un seul élément DER,
/// dont les éléments intérieurs se suivent exactement.
pub(super) fn asn1(r: &mut Reader) -> Option<Found> {
    let end = der(r, 0, 0)?;
    if end > r.limit() || end < 16 {
        return None;
    }
    if r.byte(1)? != 0x80 {
        let n = r.byte(1)?;
        let mut p = 2 + if n < 0x80 { 0 } else { (n & 0x7F) as u64 };
        while p < end {
            p += der(r, p, 0)?;
        }
        if p != end {
            return None;
        }
    }
    // Micrologiciel Apple : son genre est écrit d'emblée.
    let head = r.get(0, 16)?;
    let ext = [("IM4P", "im4p"), ("IM4M", "im4m"), ("IMG4", "img4")].into_iter().find(|(m, _)| head.windows(4).any(|w| w == m.as_bytes())).map(|(_, e)| e);
    Some(Found { len: end, level: Consistent, ext })
}

/// Armure de texte (PEM, PGP) : jusqu'à la ligne « -----END … ----- » de même
/// libellé ; des blocs qui se suivent (chaîne de certificats) vont ensemble.
pub(super) fn armor(r: &mut Reader) -> Option<Found> {
    let mut end = 0u64;
    loop {
        let start = end;
        let stop = line_end(r, start)?;
        let first = r.get(start, (stop - start).min(200) as usize)?.to_vec();
        let Some(label) = first.strip_prefix(b"-----BEGIN ").and_then(|l| l.windows(5).position(|w| w == b"-----").map(|i| l[..i].to_vec())) else { break };
        // Un message signé en clair finit par sa signature.
        let close = [b"-----END ".as_slice(), if label == b"PGP SIGNED MESSAGE" { b"PGP SIGNATURE" } else { &label }, b"-----"].concat();
        let mut p = stop;
        let done = loop {
            let Some(q) = line_end(r, p).filter(|&q| q > p && q - start < 64 << 20) else { break None };
            if r.is(p, &close) {
                break Some(q);
            }
            let line = r.get(p, (q - p).min(4096) as usize)?;
            if line.contains(&0) {
                break None;
            }
            p = q;
        };
        match done {
            Some(q) => end = q,
            None => break,
        }
    }
    if end == 0 { None } else { found(end, Consistent) }
}

/// Clé publique SSH : une ligne « type base64 commentaire », et les suivantes
/// si elles en sont aussi.
pub(super) fn ssh_pub(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    while let Some(q) = line_end(r, pos).filter(|&q| q > pos && q - pos < 1 << 15) {
        let l = r.get(pos, (q - pos) as usize)?;
        let mut w = l.trim_ascii_end().split(|&b| b == b' ');
        let (kind, key) = (w.next()?, w.next().unwrap_or(&[]));
        let known = [&b"ssh-"[..], b"ecdsa-", b"sk-"].iter().any(|p| kind.starts_with(p));
        if !known || key.len() < 60 || !key.iter().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(c)) || l.contains(&0) {
            break;
        }
        pos = q;
    }
    if pos == 0 { None } else { found_ext(pos, Consistent, "pub") }
}

/// KeePass 2 : version 4, blocs authentifiés de taille écrite ; version 3,
/// tout est chiffré après l'en-tête.
pub(super) fn kdbx(r: &mut Reader) -> Option<Found> {
    let major = r.le16(10)?;
    let mut pos = 12u64;
    for _ in 0..64 {
        let id = r.byte(pos)?;
        let (len, head) = if major >= 4 { (r.le32(pos + 1)? as u64, 5) } else { (r.le16(pos + 1)? as u64, 3) };
        if id > 13 || len > 1 << 20 {
            return None;
        }
        pos += head + len;
        if id == 0 {
            if !(3..=4).contains(&major) {
                return super::estime::depuis(r, pos);
            }
            if major == 3 {
                return super::estime::depuis(r, pos);
            }
            // Empreinte et HMAC de l'en-tête, puis les blocs ; le dernier est vide.
            pos += 64;
            loop {
                let n = r.le32(pos + 32)? as u64;
                pos += 36 + n;
                if n == 0 {
                    return if pos > r.limit() { None } else { found(pos, Consistent) };
                }
                if n > 1 << 26 {
                    return None;
                }
            }
        }
    }
    None
}

/// KeePass 1 : l'en-tête compte groupes et entrées, tout le reste est chiffré.
pub(super) fn kdb(r: &mut Reader) -> Option<Found> {
    let (groups, entries) = (r.le32(48)?, r.le32(52)?);
    if groups > 1 << 20 || entries > 1 << 24 { None } else { super::estime::depuis(r, 124) }
}

/// Password Safe 3 : « PWS3-EOFPWS3-EOF », puis un HMAC de 32 octets.
pub(super) fn psafe3(r: &mut Reader) -> Option<Found> {
    let mut pos = 152u64;
    loop {
        let b = r.get(pos, 16)?;
        if b == b"PWS3-EOFPWS3-EOF" {
            return if pos + 48 > r.limit() { None } else { found(pos + 48, Consistent) };
        }
        pos += 16;
    }
}

/// Paquet OpenPGP à `pos` : son type, le début de son contenu, sa fin.
/// `None` au premier octet qui n'en ouvre pas un ; fin nulle : sans longueur.
fn packet(r: &mut Reader, pos: u64) -> Option<(u8, u64, u64)> {
    let tag = r.byte(pos).filter(|t| t & 0x80 != 0)?;
    let mut p = pos + 1;
    if tag & 0x40 == 0 {
        let kind = tag >> 2 & 15;
        let (n, head) = match tag & 3 {
            0 => (r.byte(p)? as u64, 1),
            1 => (r.be16(p)? as u64, 2),
            2 => (r.be32(p)? as u64, 4),
            _ => return Some((kind, p, 0)),
        };
        return Some((kind, p + head, p + head + n)).filter(|x| x.2 <= r.limit());
    }
    let mut body = 0;
    loop {
        let b = r.byte(p)? as u64;
        let (n, head) = match b {
            0..192 => (b, 1),
            192..224 => (((b - 192) << 8) + r.byte(p + 1)? as u64 + 192, 2),
            255 => (r.be32(p + 1)? as u64, 5),
            // Longueur partielle : une autre suit.
            _ => (1 << (b & 31), 1),
        };
        if body == 0 {
            body = p + head;
        }
        p += head + n;
        if p > r.limit() {
            return None;
        }
        if !(224..255).contains(&b) {
            return Some((tag & 0x3F, body, p));
        }
    }
}

/// Message chiffré OpenPGP : une ou plusieurs clés de session, dont le contenu
/// doit se tenir, puis les données chiffrées.
pub(super) fn openpgp_message(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut keys) = (0u64, 0u32);
    loop {
        let (kind, body, end) = packet(r, pos)?;
        let size = end.saturating_sub(body);
        let ver = r.byte(body)?;
        match kind {
            // Clé publique : version, identifiant, algorithme, puis des entiers
            // longs dont la taille en bits est écrite.
            1 if ver == 3 && end > 0 => {
                let mpi = |r: &mut Reader, at: u64| r.be16(at).map(|n| 2 + (n as u64).div_ceil(8));
                let first = body + 10;
                let want = match r.byte(body + 9)? {
                    // RSA ; Elgamal ; ECDH ; X25519 ; X448.
                    1 | 2 => mpi(r, first)?,
                    16 => {
                        let n = mpi(r, first)?;
                        n + mpi(r, first + n)?
                    }
                    18 => {
                        let n = mpi(r, first)?;
                        n + 1 + r.byte(first + n)? as u64
                    }
                    25 => 33 + r.byte(first + 32)? as u64,
                    26 => 57 + r.byte(first + 56)? as u64,
                    _ => return None,
                };
                if size != 10 + want {
                    return None;
                }
            }
            // Mot de passe : algorithme, dérivation de clé et son empreinte.
            3 if matches!(ver, 4..=6) && end > 0 => {
                let (cipher, s2k, hash) = (r.byte(body + 1)?, r.byte(body + 2)?, r.byte(body + 3)?);
                if ver == 4 && (!(1..=13).contains(&cipher) || !matches!(s2k, 0 | 1 | 3) || !(1..=14).contains(&hash) || !(4..=80).contains(&size)) {
                    return None;
                }
            }
            9 | 18 | 20 if keys > 0 => {
                if kind != 9 && !matches!(ver, 1 | 2) {
                    return None;
                }
                // Sans longueur : jusqu'à la fin du fichier.
                return if end == 0 { super::estime::depuis(r, body) } else { found_ext(end, Consistent, "gpg") };
            }
            _ => return None,
        }
        keys += 1;
        pos = end;
    }
}

/// Clé ou trousseau OpenPGP : une clé, puis au moins une identité et une
/// signature ; d'autres clés peuvent suivre.
pub(super) fn openpgp_key(r: &mut Reader) -> Option<Found> {
    let (mut pos, mut ids, mut sigs) = (0u64, 0u32, 0u32);
    while let Some((kind, body, end)) = packet(r, pos).filter(|p| p.2 > p.1) {
        let ver = r.byte(body)?;
        let ok = match kind {
            5 | 6 | 7 | 14 => matches!(ver, 3..=6) && (pos > 0 || kind <= 6),
            2 => matches!(ver, 3..=6),
            13 => end - body < 2048 && r.get(body, (end - body) as usize).is_some_and(|b| std::str::from_utf8(b).is_ok() && !b.iter().any(|&c| c < 0x20)),
            12 | 17 => pos > 0,
            _ => false,
        };
        if !ok {
            break;
        }
        ids += u32::from(kind == 13);
        sigs += u32::from(kind == 2);
        pos = end;
    }
    if ids == 0 || sigs == 0 { None } else { found_ext(pos, Consistent, "gpg") }
}

/// Fichier age : en-tête en texte jusqu'à la ligne « --- », puis du chiffré.
pub(super) fn age(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    for _ in 0..200 {
        let q = line_end(r, pos).filter(|&q| q > pos && q - pos < 1024)?;
        if r.is(pos, b"--- ") {
            return super::estime::depuis(r, q + 16);
        }
        pos = q;
    }
    None
}

/// Chiffré d'OpenSSL : binaire, ou son codage base64 (alors, jusqu'au dernier
/// caractère de ce codage).
pub(super) fn openssl(r: &mut Reader) -> Option<Found> {
    if r.is(0, b"Salted__") {
        return super::estime::depuis(r, 32);
    }
    let mut pos = 0u64;
    while let Some(b) = r.byte(pos) {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\n' | b'\r')) {
            break;
        }
        pos += 1;
    }
    if pos < 44 { None } else { found(pos, Consistent) }
}

/// Trousseau d'Apple : table des tables, chacune de taille écrite, puis le
/// numéro de la dernière écriture.
pub(super) fn keychain(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 20)?.to_vec();
    let schema = be32(&h, 12) as u64;
    if be32(&h, 4) != 0x0001_0000 || be32(&h, 8) < 16 {
        return None;
    }
    let (size, n) = (r.be32(schema)? as u64, r.be32(schema + 4)? as u64);
    if !(1..=256).contains(&n) {
        return None;
    }
    let mut end = schema + size;
    for i in 0..n {
        let t = schema + r.be32(schema + 8 + 4 * i)? as u64;
        end = end.max(t + r.be32(t)? as u64);
    }
    if end + 4 > r.limit() { None } else { found(end + 4, Consistent) }
}

/// Trousseau de GnuPG : blocs de longueur écrite, de type connu.
pub(super) fn keybox(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    while let Some(h) = r.get(pos, 6) {
        let len = be32(h, 0) as u64;
        if !(1..=3).contains(&h[4]) || (pos == 0) != (h[4] == 1) || !(20..=1 << 24).contains(&len) || pos + len > r.limit() {
            break;
        }
        pos += len;
    }
    if pos == 0 { None } else { found(pos, Consistent) }
}

/// Magasin de clés Java : entrées à la suite, puis une empreinte de 20 octets.
pub(super) fn java_keystore(r: &mut Reader) -> Option<Found> {
    let (v2, n) = (r.be32(4)? == 2, r.be32(8)?);
    let mut pos = 12u64;
    if n == 0 || n > 100_000 {
        return None;
    }
    let certificate = |r: &mut Reader, pos: &mut u64| -> Option<()> {
        if v2 {
            *pos += 2 + r.be16(*pos)? as u64;
        }
        *pos += 4 + r.be32(*pos)? as u64;
        Some(())
    };
    for _ in 0..n {
        let tag = r.be32(pos)?;
        pos += 4;
        pos += 2 + r.be16(pos)? as u64 + 8;
        match tag {
            1 => {
                pos += 4 + r.be32(pos)? as u64;
                let chain = r.be32(pos)?;
                pos += 4;
                for _ in 0..chain.min(100) {
                    certificate(r, &mut pos)?;
                }
            }
            2 => certificate(r, &mut pos)?,
            // Clé secrète (JCEKS) : objet Java sérialisé, sans longueur.
            3 => return super::estime::depuis(r, pos),
            _ => return None,
        }
    }
    if pos + 20 > r.limit() { None } else { found_ext(pos + 20, Consistent, if r.is(0, b"\xCE") { "jceks" } else { "jks" }) }
}

/// Objet DPAPI : suite de champs de longueur écrite.
pub(super) fn dpapi(r: &mut Reader) -> Option<Found> {
    let mut p = 44u64;
    // Description ; algorithme et longueur de clé ; sel, clé HMAC ; algorithme
    // d'empreinte et sa longueur ; seconde clé HMAC, données, signature.
    for skip in [0u64, 8, 0, 8, 0, 0] {
        p += skip;
        let n = r.le32(p)? as u64;
        if n > 1 << 26 {
            return None;
        }
        p += 4 + n;
    }
    if p > r.limit() || p < 100 { None } else { found_ext(p, Consistent, "dpapi") }
}

/// Clé maîtresse DPAPI : tailles des quatre parties dans l'en-tête.
pub(super) fn masterkey(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 128)?;
    let sizes: Vec<u64> = (0..4).map(|i| le64(h, 96 + 8 * i)).collect();
    if sizes[0] == 0 || sizes.iter().any(|&s| s > 4096) {
        return None;
    }
    let end = 128 + sizes.iter().sum::<u64>();
    if end > r.limit() { None } else { found_ext(end, Consistent, "masterkey") }
}

/// Objets Java ou Python sérialisés : un pickle finit par « . » après une
/// suite d'instructions connues ; Java ne dit pas où il s'arrête.
pub(super) fn pickle(r: &mut Reader) -> Option<Found> {
    let mut pos = 0u64;
    let mut n = 0u32;
    loop {
        let op = r.byte(pos)?;
        pos += 1;
        n += 1;
        let line = |r: &mut Reader, pos: u64| line_end(r, pos).filter(|&q| q > pos && r.byte(q - 1) == Some(b'\n'));
        pos += match op {
            b'.' => return if n > 3 && pos <= r.limit() { found_ext(pos, Consistent, "state") } else { None },
            b'(' | b'0' | b'1' | b'2' | b'N' | b'R' | b'a' | b'b' | b'd' | b'}' | b'e' | b'l' | b']' | b's' | b't' | b')' | b'u' | b'o' | 0x81 | 0x85..=0x89 | 0x8F..=0x94 => 0,
            b'F' | b'I' | b'L' | b'P' | b'S' | b'V' | b'g' | b'p' => line(r, pos)? - pos,
            b'c' | b'i' => {
                let q = line(r, pos)?;
                line(r, q)? - pos
            }
            b'K' | b'q' | b'h' | 0x80 | 0x82 => 1,
            b'M' | 0x83 => 2,
            b'J' | b'j' | b'r' | 0x84 => 4,
            b'G' | 0x95 => 8,
            b'U' | b'C' | 0x8C | 0x8A => 1 + r.byte(pos)? as u64,
            b'T' | b'X' | b'B' | 0x8B => 4 + r.le32(pos)? as u64,
            0x8D | 0x8E => 8 + r.le64(pos)?.min(1 << 32),
            _ => return None,
        };
    }
}

pub(super) fn java_object(r: &mut Reader) -> Option<Found> {
    // Premier objet : classe, tableau, ou table de données.
    if !matches!(r.byte(4)?, 0x73..=0x77) { None } else { super::estime::depuis(r, 16).map(|f| Found { ext: Some("ser"), ..f }) }
}

/// Contacts Kademlia (nodes.dat) : nombre de contacts et leur taille.
pub(super) fn kad(r: &mut Reader) -> Option<Found> {
    let h = r.get(0, 16)?.to_vec();
    if le32(&h, 0) != 0 {
        return None;
    }
    let ver = le32(&h, 4);
    let boot = ver == 3 && le32(&h, 8) == 1;
    let (head, n) = if ver == 3 { (16u64, le32(&h, 12)) } else { (12, le32(&h, 8)) };
    let size = if boot || ver == 1 { 25u64 } else { 34 };
    // Quelques contacts seulement : la structure ne prouverait rien.
    if !(1..=3).contains(&ver) || !(5..=5000).contains(&n) {
        return None;
    }
    let mut good = 0u32;
    for i in 0..n as u64 {
        let c = r.get(head + i * size, 25)?;
        // Ports et version plausibles, adresse non nulle.
        if le16(c, 20) == 0 || le32(c, 16) == 0 || c[24] > 20 {
            return None;
        }
        good += 1;
    }
    found_ext(head + n as u64 * size, if good == n { Consistent } else { Partial }, "dat")
}


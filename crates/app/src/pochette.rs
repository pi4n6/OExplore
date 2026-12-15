//! Fichiers audio, pour leur vignette : la pochette que le fichier porte, ses
//! étiquettes (titre, artiste, album, année) et sa durée.
//!
//! Lu en Rust, sans ffmpeg ni bibliothèque : étiquettes ID3v2 (MP3, et tout
//! fichier qui en commence par une), blocs PICTURE et VORBIS_COMMENT des FLAC,
//! atomes `covr` et `©nam`… des M4A et MP4, commentaires des Ogg Vorbis et
//! Opus (METADATA_BLOCK_PICTURE). Durée exacte pour WAV, FLAC, M4A et Ogg ;
//! pour un MP3, d'après son en-tête Xing ou VBRI, sinon estimée d'après le
//! débit de sa première trame (« environ »). Toute longueur lue dans le
//! fichier est bornée : un fichier piégé ne fait rien réserver de démesuré.

/// Image incorporée gardée au plus.
const MAX_IMAGE: usize = 16 << 20;
/// Étiquettes ID3v2, atome `moov`, en-têtes Ogg lus au plus.
const MAX_BLOC: usize = 32 << 20;

/// Ce que la vignette montre d'un fichier audio.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Audio {
    /// Octets de la pochette (JPEG, PNG…), tels que le fichier les porte.
    pub image: Option<Vec<u8>>,
    pub titre: Option<String>,
    pub artiste: Option<String>,
    pub album: Option<String>,
    pub annee: Option<String>,
    /// Durée en secondes ; `approchee` : estimée (MP3 sans en-tête de durée).
    pub duree: Option<f64>,
    pub approchee: bool,
    /// « 44,1 kHz · stéréo ».
    pub signal: Option<String>,
}

impl Audio {
    /// Ni étiquette ni durée (la pochette mise à part).
    pub fn sans_etiquettes(&self) -> bool {
        self.titre.is_none() && self.artiste.is_none() && self.album.is_none() && self.annee.is_none() && self.duree.is_none()
    }

    fn poser(champ: &mut Option<String>, v: String) {
        let v = v.trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
        if champ.is_none() && !v.is_empty() {
            *champ = Some(v);
        }
    }

    /// Une étiquette « CLÉ=valeur » (Vorbis, FLAC, Opus).
    fn commentaire(&mut self, k: &str, v: &str) {
        match k.to_ascii_uppercase().as_str() {
            "TITLE" => Audio::poser(&mut self.titre, v.into()),
            "ARTIST" => Audio::poser(&mut self.artiste, v.into()),
            "ALBUM" => Audio::poser(&mut self.album, v.into()),
            "DATE" | "YEAR" => Audio::poser(&mut self.annee, v.into()),
            "METADATA_BLOCK_PICTURE" if self.image.is_none() => {
                self.image = base64(v).and_then(|b| flac_picture(&b));
            }
            "COVERART" if self.image.is_none() => {
                self.image = base64(v).filter(|b| b.len() <= MAX_IMAGE);
            }
            _ => {}
        }
    }
}

/// « 3 min 12 s », « 1 h 02 min », « 8 s ».
pub fn duree(s: f64) -> String {
    let t = s.round().max(0.0) as u64;
    match (t / 3600, t / 60 % 60, t % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, s) => format!("{m} min {s:02} s"),
        (h, m, _) => format!("{h} h {m:02} min"),
    }
}

fn signal(rate: u32, channels: u32) -> Option<String> {
    if rate == 0 {
        return None;
    }
    let khz = format!("{:.1}", rate as f64 / 1000.0).replace(".0", "").replace('.', ",");
    let canaux = match channels {
        0 => String::new(),
        1 => " · mono".into(),
        2 => tr!(" · stéréo", " · stereo").into(),
        n => trf!(" · {n} canaux", " · {n} channels"),
    };
    Some(format!("{khz} kHz{canaux}"))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|x| u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]))
}

/// Décodage base64 (alphabet standard, remplissage facultatif, blancs ignorés).
fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        if out.len() > MAX_IMAGE {
            return None;
        }
    }
    Some(out)
}

/// Structure PICTURE de FLAC (aussi dans METADATA_BLOCK_PICTURE) : l'image.
fn flac_picture(b: &[u8]) -> Option<Vec<u8>> {
    let mime = be32(b, 4)? as usize;
    let desc_at = 8usize.checked_add(mime)?;
    let desc = be32(b, desc_at)? as usize;
    let len_at = desc_at.checked_add(4)?.checked_add(desc)?.checked_add(16)?;
    let len = be32(b, len_at)? as usize;
    let start = len_at + 4;
    (len <= MAX_IMAGE).then(|| b.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)).flatten().filter(|d| !d.is_empty())
}

// ------------------------------------------------------------------- ID3v2

fn synchsafe(b: &[u8]) -> usize {
    b.iter().take(4).fold(0usize, |a, &x| (a << 7) | usize::from(x & 0x7F))
}

/// Retire la désynchronisation ID3 (FF 00 → FF).
fn resync(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        out.push(b[i]);
        if b[i] == 0xFF && b.get(i + 1) == Some(&0) {
            i += 1;
        }
        i += 1;
    }
    out
}

/// Texte d'une trame ID3 : codage, puis la chaîne (valeurs multiples jointes).
fn id3_texte(enc: u8, b: &[u8]) -> String {
    let s = match enc {
        1 | 2 => {
            let (be, data) = match b {
                [0xFE, 0xFF, rest @ ..] => (true, rest),
                [0xFF, 0xFE, rest @ ..] => (false, rest),
                _ => (enc == 2, b),
            };
            let units: Vec<u16> = data.chunks_exact(2).map(|c| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }).collect();
            String::from_utf16_lossy(&units)
        }
        3 => String::from_utf8_lossy(b).into_owned(),
        _ => b.iter().map(|&c| c as char).collect(),
    };
    s.split('\0').map(str::trim).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(" / ")
}

/// Fin d'une chaîne terminée par un zéro (deux en UTF-16) : la position qui suit.
fn apres_zero(enc: u8, b: &[u8], from: usize) -> Option<usize> {
    if matches!(enc, 1 | 2) {
        let mut i = from;
        while i + 1 < b.len() {
            if b[i] == 0 && b[i + 1] == 0 {
                return Some(i + 2);
            }
            i += 2;
        }
        None
    } else {
        b.get(from..)?.iter().position(|&c| c == 0).map(|p| from + p + 1)
    }
}

/// Étiquettes ID3v2 `tag` (en-tête de 10 octets compris).
fn id3(tag: &[u8], a: &mut Audio) {
    if tag.len() < 10 {
        return;
    }
    let (version, flags) = (tag[3], tag[5]);
    let corps = &tag[10..];
    let corps = if version < 4 && flags & 0x80 != 0 { resync(corps) } else { corps.to_vec() };
    let mut i = 0usize;
    if flags & 0x40 != 0 && version >= 3 {
        let ext = if version == 3 { be32(&corps, 0).map_or(0, |n| n as usize + 4) } else { synchsafe(corps.get(..4).unwrap_or(&[])) };
        i = ext.min(corps.len());
    }
    let (id_len, head) = if version == 2 { (3, 6) } else { (4, 10) };
    let mut avant = 0u8; // priorité de la pochette retenue : 2 couverture, 1 autre
    while i + head <= corps.len() {
        let id = &corps[i..i + id_len];
        if id[0] == 0 {
            break; // remplissage
        }
        let size = match version {
            2 => (usize::from(corps[i + 3]) << 16) | (usize::from(corps[i + 4]) << 8) | usize::from(corps[i + 5]),
            3 => be32(&corps, i + 4).unwrap_or(0) as usize,
            _ => synchsafe(&corps[i + 4..i + 8]),
        };
        let fflags = if version == 2 { 0 } else { u16::from_be_bytes([corps[i + 8], corps[i + 9]]) };
        let start = i + head;
        let Some(end) = start.checked_add(size).filter(|&e| e <= corps.len()) else { break };
        i = end;
        // Trames compressées ou chiffrées : laissées de côté.
        let (compresse, chiffre) = if version == 3 { (fflags & 0x0080 != 0, fflags & 0x0040 != 0) } else { (fflags & 0x0008 != 0, fflags & 0x0004 != 0) };
        if version >= 3 && (compresse || chiffre) {
            continue;
        }
        let mut data = corps[start..end].to_vec();
        if version == 4 {
            if fflags & 0x0001 != 0 {
                data = data.get(4..).unwrap_or(&[]).to_vec();
            }
            if fflags & 0x0002 != 0 {
                data = resync(&data);
            }
        }
        let Some((&enc, rest)) = data.split_first() else { continue };
        match id {
            b"TIT2" | b"TT2" => Audio::poser(&mut a.titre, id3_texte(enc, rest)),
            b"TPE1" | b"TP1" => Audio::poser(&mut a.artiste, id3_texte(enc, rest)),
            b"TALB" | b"TAL" => Audio::poser(&mut a.album, id3_texte(enc, rest)),
            b"TYER" | b"TYE" | b"TDRC" => Audio::poser(&mut a.annee, id3_texte(enc, rest)),
            b"APIC" | b"PIC" => {
                // APIC : codage, type MIME terminé par un zéro, sorte d'image, description, image.
                // PIC (ID3v2.2) : codage, format sur 3 octets, sorte, description, image.
                let sorte_at = if id == b"PIC" { Some(4) } else { apres_zero(0, &data, 1) };
                let Some(sorte_at) = sorte_at else { continue };
                let Some(&sorte) = data.get(sorte_at) else { continue };
                let Some(img_at) = apres_zero(enc, &data, sorte_at + 1) else { continue };
                let rang = if sorte == 3 { 2 } else { 1 };
                if rang > avant && data.len() > img_at && data.len() - img_at <= MAX_IMAGE {
                    a.image = Some(data[img_at..].to_vec());
                    avant = rang;
                }
            }
            _ => {}
        }
    }
}

// -------------------------------------------------------------------- FLAC

fn flac(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, debut: u64, a: &mut Audio) {
    let mut pos = debut + 4;
    for _ in 0..128 {
        let Some(h) = read(pos, 4).filter(|h| h.len() == 4) else { return };
        let (dernier, sorte) = (h[0] & 0x80 != 0, h[0] & 0x7F);
        let len = (usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3]);
        pos += 4;
        match sorte {
            0 => {
                // STREAMINFO : fréquence, canaux, nombre d'échantillons.
                if let Some(b) = read(pos, len.min(34)).filter(|b| b.len() >= 18) {
                    let rate = (u32::from(b[10]) << 12) | (u32::from(b[11]) << 4) | (u32::from(b[12]) >> 4);
                    let channels = u32::from((b[12] >> 1) & 7) + 1;
                    let total = (u64::from(b[13] & 0x0F) << 32) | u64::from(be32(&b, 14).unwrap_or(0));
                    if rate > 0 && total > 0 {
                        a.duree = Some(total as f64 / rate as f64);
                    }
                    a.signal = signal(rate, channels);
                }
            }
            4 if len <= MAX_BLOC => {
                if let Some(b) = read(pos, len) {
                    vorbis_comments(&b, a);
                }
            }
            6 if a.image.is_none() && len <= MAX_IMAGE + 4096 => {
                a.image = read(pos, len).and_then(|b| flac_picture(&b));
            }
            _ => {}
        }
        pos += len as u64;
        if dernier {
            return;
        }
    }
}

/// Commentaires Vorbis (petit-boutistes) : fournisseur, puis « CLÉ=valeur ».
fn vorbis_comments(b: &[u8], a: &mut Audio) {
    let Some(vendor) = le32(b, 0) else { return };
    let mut i = 4usize.saturating_add(vendor as usize);
    let Some(n) = le32(b, i) else { return };
    i += 4;
    for _ in 0..n.min(10_000) {
        let Some(len) = le32(b, i) else { return };
        i += 4;
        let Some(c) = i.checked_add(len as usize).and_then(|e| b.get(i..e)) else { return };
        i += len as usize;
        let c = String::from_utf8_lossy(c);
        if let Some((k, v)) = c.split_once('=') {
            a.commentaire(k, v);
        }
    }
}

// ---------------------------------------------------------------- MP4, M4A

/// Boîtes d'un bloc : (sorte, contenu).
fn boites(b: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= b.len() {
        let mut size = be32(b, i).unwrap_or(0) as usize;
        let sorte = &b[i + 4..i + 8];
        let mut head = 8;
        if size == 1 {
            size = be64(b, i + 8).map_or(0, |s| usize::try_from(s).unwrap_or(usize::MAX));
            head = 16;
        } else if size == 0 {
            size = b.len() - i;
        }
        if size < head || i.checked_add(size).is_none_or(|e| e > b.len()) {
            break;
        }
        out.push((sorte, &b[i + head..i + size]));
        i += size;
    }
    out
}

fn mp4(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, len: u64, a: &mut Audio) {
    // Boîtes du premier niveau, jusqu'à `moov` (avant ou après les données).
    let mut pos = 0u64;
    let mut moov = None;
    for _ in 0..64 {
        let Some(h) = read(pos, 16).filter(|h| h.len() >= 8) else { break };
        let mut size = u64::from(be32(&h, 0).unwrap_or(0));
        let mut head = 8u64;
        if size == 1 {
            size = be64(&h, 8).unwrap_or(0);
            head = 16;
        } else if size == 0 {
            size = len - pos;
        }
        if size < head {
            break;
        }
        if &h[4..8] == b"moov" {
            if size - head <= MAX_BLOC as u64 {
                moov = read(pos + head, (size - head) as usize);
            }
            break;
        }
        pos = match pos.checked_add(size) {
            Some(p) if p < len => p,
            _ => break,
        };
    }
    let Some(moov) = moov else { return };
    for (sorte, contenu) in boites(&moov) {
        match sorte {
            b"mvhd" => {
                // Version 0 : échelle et durée sur 32 bits ; version 1 : durée sur 64 bits.
                let (echelle, d) = if contenu.first() == Some(&1) { (be32(contenu, 20), be64(contenu, 24)) } else { (be32(contenu, 12), be32(contenu, 16).map(u64::from)) };
                if let (Some(e), Some(d)) = (echelle.filter(|&e| e > 0), d) {
                    a.duree = Some(d as f64 / f64::from(e));
                }
            }
            b"udta" => {
                for (s, meta) in boites(contenu) {
                    if s != b"meta" || meta.len() < 4 {
                        continue;
                    }
                    for (s, ilst) in boites(&meta[4..]) {
                        if s != b"ilst" {
                            continue;
                        }
                        for (cle, item) in boites(ilst) {
                            for (s, data) in boites(item) {
                                if s != b"data" || data.len() < 8 {
                                    continue;
                                }
                                let valeur = &data[8..];
                                let texte = || String::from_utf8_lossy(valeur).into_owned();
                                match cle {
                                    b"\xA9nam" => Audio::poser(&mut a.titre, texte()),
                                    b"\xA9ART" | b"aART" => Audio::poser(&mut a.artiste, texte()),
                                    b"\xA9alb" => Audio::poser(&mut a.album, texte()),
                                    b"\xA9day" => Audio::poser(&mut a.annee, texte()),
                                    b"covr" if a.image.is_none() && !valeur.is_empty() && valeur.len() <= MAX_IMAGE => a.image = Some(valeur.to_vec()),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

// --------------------------------------------------------------------- Ogg

fn ogg(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, len: u64, a: &mut Audio) {
    // Les deux premiers paquets du premier flux : identification, commentaires.
    let mut paquets: Vec<Vec<u8>> = vec![Vec::new()];
    let mut pos = 0u64;
    let mut serie = None;
    let mut lu = 0usize;
    'pages: while paquets.len() <= 2 && lu <= MAX_BLOC {
        let Some(h) = read(pos, 27).filter(|h| h.len() == 27 && h.starts_with(b"OggS")) else { break };
        let n = usize::from(h[26]);
        let Some(table) = read(pos + 27, n).filter(|t| t.len() == n) else { break };
        let corps: usize = table.iter().map(|&s| usize::from(s)).sum();
        let s = le32(&h, 14);
        let a_nous = serie.get_or_insert(s) == &s;
        if a_nous {
            let Some(data) = read(pos + 27 + n as u64, corps) else { break };
            let mut i = 0;
            for &seg in &table {
                let fin = (i + usize::from(seg)).min(data.len());
                if let Some(p) = paquets.last_mut() {
                    p.extend_from_slice(&data[i..fin]);
                }
                i = fin;
                if seg < 255 {
                    paquets.push(Vec::new());
                    if paquets.len() > 2 {
                        break 'pages;
                    }
                }
            }
            lu += corps;
        }
        pos += 27 + n as u64 + corps as u64;
    }
    let ident = paquets.first().map(Vec::as_slice).unwrap_or(&[]);
    let rate = if ident.starts_with(b"\x01vorbis") {
        a.signal = signal(le32(ident, 12).unwrap_or(0), u32::from(ident.get(11).copied().unwrap_or(0)));
        le32(ident, 12).unwrap_or(0)
    } else if ident.starts_with(b"OpusHead") {
        a.signal = signal(48_000, u32::from(ident.get(9).copied().unwrap_or(0)));
        48_000 // le granule d'Opus compte toujours à 48 kHz
    } else {
        0
    };
    if let Some(c) = paquets.get(1) {
        if let Some(rest) = c.strip_prefix(b"\x03vorbis").or_else(|| c.strip_prefix(b"OpusTags")) {
            vorbis_comments(rest, a);
        }
    }
    // Durée : granule de la dernière page, cherchée dans la fin du fichier.
    if rate > 0 {
        let tail = 64 * 1024usize;
        let from = len.saturating_sub(tail as u64);
        if let Some(t) = read(from, tail) {
            if let Some(p) = t.windows(4).rposition(|w| w == b"OggS") {
                let granule = be64(&t[p..], 6).map(u64::swap_bytes).unwrap_or(0);
                // Préambule d'Opus (pre-skip) retiré.
                let skip = if ident.starts_with(b"OpusHead") { u64::from(u16::from_le_bytes([ident.get(10).copied().unwrap_or(0), ident.get(11).copied().unwrap_or(0)])) } else { 0 };
                if granule > skip && granule != u64::MAX {
                    a.duree = Some((granule - skip) as f64 / f64::from(rate));
                }
            }
        }
    }
}

// --------------------------------------------------------------------- WAV

fn wav(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, len: u64, a: &mut Audio) {
    let mut pos = 12u64;
    let mut debit = 0u32;
    for _ in 0..64 {
        let Some(h) = read(pos, 8).filter(|h| h.len() == 8) else { break };
        let size = u64::from(le32(&h, 4).unwrap_or(0));
        match &h[..4] {
            b"fmt " => {
                if let Some(f) = read(pos + 8, 16).filter(|f| f.len() == 16) {
                    let channels = u32::from(u16::from_le_bytes([f[2], f[3]]));
                    a.signal = signal(le32(&f, 4).unwrap_or(0), channels);
                    debit = le32(&f, 8).unwrap_or(0);
                }
            }
            b"data" => {
                // Taille inconnue (enregistrement interrompu : 0 ou FFFFFFFF) : jusqu'à la fin du fichier.
                let size = if size == 0 || size == 0xFFFF_FFFF { len.saturating_sub(pos + 8) } else { size };
                if debit > 0 {
                    a.duree = Some(size as f64 / f64::from(debit));
                }
                return;
            }
            b"id3 " | b"ID3 " if size as usize <= MAX_BLOC => {
                if let Some(t) = read(pos + 8, size as usize) {
                    id3(&t, a);
                }
            }
            _ => {}
        }
        pos = pos.saturating_add(8 + size + (size & 1));
        if pos >= len {
            break;
        }
    }
}

// --------------------------------------------------------------------- MP3

/// Durée d'un MP3 : en-tête Xing / Info ou VBRI de la première trame, sinon
/// estimée d'après son débit (débit constant supposé).
fn mp3(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, debut: u64, len: u64, a: &mut Audio) {
    let Some(b) = read(debut, 64 * 1024) else { return };
    let Some(i) = (0..b.len().saturating_sub(4)).find(|&i| b[i] == 0xFF && b[i + 1] & 0xE0 == 0xE0 && (b[i + 1] >> 1) & 3 != 0 && (b[i + 2] >> 4) != 0x0F && (b[i + 2] >> 4) != 0 && (b[i + 2] >> 2) & 3 != 3) else { return };
    let (v, couche, debit_i, freq_i, mode) = ((b[i + 1] >> 3) & 3, (b[i + 1] >> 1) & 3, usize::from(b[i + 2] >> 4), usize::from((b[i + 2] >> 2) & 3), b[i + 3] >> 6);
    let mpeg1 = v == 3;
    let freq = [[44_100, 48_000, 32_000], [22_050, 24_000, 16_000], [11_025, 12_000, 8_000]][match v {
        3 => 0,
        2 => 1,
        _ => 2,
    }][freq_i];
    const L3_V1: [u32; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
    const L3_V2: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    const L2_V1: [u32; 15] = [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384];
    const L1_V1: [u32; 15] = [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448];
    let kbps = match (mpeg1, couche) {
        (true, 1) => L3_V1[debit_i],
        (true, 2) => L2_V1[debit_i],
        (true, _) => L1_V1[debit_i],
        (false, 3) => [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256][debit_i],
        (false, _) => L3_V2[debit_i],
    };
    let echantillons = match (couche, mpeg1) {
        (3, _) => 384u32,
        (1, false) => 576,
        _ => 1152,
    };
    a.signal = signal(freq, if mode == 3 { 1 } else { 2 });
    // Xing / Info : après l'information latérale de la trame.
    let lateral = match (mpeg1, mode == 3) {
        (true, false) => 32,
        (true, true) => 17,
        (false, false) => 17,
        (false, true) => 9,
    };
    let x = i + 4 + lateral;
    if b.get(x..x + 4).is_some_and(|t| t == b"Xing" || t == b"Info") && be32(&b, x + 4).is_some_and(|f| f & 1 != 0) {
        if let Some(trames) = be32(&b, x + 8).filter(|&n| n > 0) {
            a.duree = Some(f64::from(trames) * f64::from(echantillons) / f64::from(freq));
            return;
        }
    }
    if b.get(i + 36..i + 40).is_some_and(|t| t == b"VBRI") {
        if let Some(trames) = be32(&b, i + 36 + 14).filter(|&n| n > 0) {
            a.duree = Some(f64::from(trames) * f64::from(echantillons) / f64::from(freq));
            return;
        }
    }
    if kbps > 0 {
        let donnees = len.saturating_sub(debut + i as u64);
        a.duree = Some(donnees as f64 * 8.0 / (f64::from(kbps) * 1000.0));
        a.approchee = true;
    }
}

/// Lit un fichier audio de `len` octets : `read(position, longueur)` rend ce
/// qui a pu être lu (peut-être moins, à la fin du fichier).
pub fn lire(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, len: u64) -> Audio {
    let mut a = Audio::default();
    let Some(head) = read(0, 12).filter(|h| h.len() >= 4) else { return a };
    let mut debut = 0u64;
    // Étiquette ID3v2 en tête (MP3, mais aussi des FLAC et des AAC).
    if head.starts_with(b"ID3") && head.len() >= 10 {
        if let Some(h) = read(0, 10).filter(|h| h.len() == 10) {
            let size = synchsafe(&h[6..10]) + if h[5] & 0x10 != 0 { 10 } else { 0 };
            if size <= MAX_BLOC {
                if let Some(tag) = read(0, size + 10) {
                    id3(&tag, &mut a);
                }
            }
            debut = (size + 10) as u64;
        }
    }
    let suite = read(debut, 12).unwrap_or_default();
    if suite.starts_with(b"fLaC") {
        flac(read, debut, &mut a);
    } else if head.starts_with(b"OggS") {
        ogg(read, len, &mut a);
    } else if head.starts_with(b"RIFF") && head.get(8..12).is_some_and(|t| t == b"WAVE") {
        wav(read, len, &mut a);
    } else if head.get(4..8).is_some_and(|t| t == b"ftyp") {
        mp4(read, len, &mut a);
    } else {
        mp3(read, debut, len, &mut a);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lecteur(b: &[u8]) -> impl Fn(u64, usize) -> Option<Vec<u8>> + '_ {
        move |pos, n| {
            let p = usize::try_from(pos).ok()?;
            (p <= b.len()).then(|| b[p..(p.saturating_add(n)).min(b.len())].to_vec())
        }
    }

    fn png() -> Vec<u8> {
        let mut out = Vec::new();
        let img = image::RgbaImage::from_pixel(4, 3, image::Rgba([200, 30, 30, 255]));
        image::DynamicImage::ImageRgba8(img).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    fn trame(id: &[u8; 4], data: &[u8], version: u8) -> Vec<u8> {
        let mut f = id.to_vec();
        let n = data.len() as u32;
        if version == 4 {
            f.extend_from_slice(&[(n >> 21) as u8 & 0x7F, (n >> 14) as u8 & 0x7F, (n >> 7) as u8 & 0x7F, n as u8 & 0x7F]);
        } else {
            f.extend_from_slice(&n.to_be_bytes());
        }
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(data);
        f
    }

    fn etiquette(version: u8, trames: &[Vec<u8>]) -> Vec<u8> {
        let corps: Vec<u8> = trames.concat();
        let n = corps.len() as u32;
        let mut t = vec![b'I', b'D', b'3', version, 0, 0];
        t.extend_from_slice(&[(n >> 21) as u8 & 0x7F, (n >> 14) as u8 & 0x7F, (n >> 7) as u8 & 0x7F, n as u8 & 0x7F]);
        t.extend(corps);
        t
    }

    /// MP3 : étiquettes ID3v2.3 (ISO-8859-1, UTF-16) et v2.4 (UTF-8), pochette
    /// APIC (la couverture préférée), durée d'après l'en-tête Xing ou le débit.
    #[test]
    fn mp3_id3_et_duree() {
        let img = png();
        let mut apic = vec![0u8];
        apic.extend_from_slice(b"image/png\0");
        apic.push(4); // dos de pochette
        apic.extend_from_slice(b"dos\0");
        apic.extend_from_slice(b"pas celle-ci");
        let mut couv = vec![1u8];
        couv.extend_from_slice(b"image/png\0");
        couv.push(3); // couverture
        couv.extend_from_slice(&[0xFF, 0xFE, b'c', 0, 0, 0]);
        couv.extend_from_slice(&img);
        let mut titre = vec![1u8, 0xFF, 0xFE];
        for u in "Été indien".encode_utf16() {
            titre.extend_from_slice(&u.to_le_bytes());
        }
        let tag = etiquette(3, &[trame(b"TIT2", &titre, 3), trame(b"TPE1", b"\0Joe Dassin", 3), trame(b"APIC", &apic, 3), trame(b"APIC", &couv, 3), trame(b"TYER", b"\x001975", 3)]);
        // Trame MPEG-1 couche III, 128 kbit/s, 44,1 kHz, stéréo, avec en-tête Xing de 1 000 trames.
        let mut mp3 = tag.clone();
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.extend_from_slice(&[0; 32]);
        f.extend_from_slice(b"Xing");
        f.extend_from_slice(&1u32.to_be_bytes());
        f.extend_from_slice(&1000u32.to_be_bytes());
        f.resize(417, 0);
        mp3.extend_from_slice(&f);
        let a = lire(&lecteur(&mp3), mp3.len() as u64);
        assert_eq!(a.titre.as_deref(), Some("Été indien"));
        assert_eq!(a.artiste.as_deref(), Some("Joe Dassin"));
        assert_eq!(a.annee.as_deref(), Some("1975"));
        assert_eq!(a.image.as_deref(), Some(img.as_slice()), "la couverture, pas le dos");
        assert!((a.duree.unwrap() - 1000.0 * 1152.0 / 44100.0).abs() < 0.01 && !a.approchee);
        assert_eq!(a.signal.as_deref(), Some("44,1 kHz · stéréo"));
        // Sans en-tête Xing : estimée d'après le débit (1 s à 128 kbit/s = 16 000 octets).
        let mut cbr = tag;
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(16_000, 0);
        cbr.extend_from_slice(&f);
        let a = lire(&lecteur(&cbr), cbr.len() as u64);
        assert!((a.duree.unwrap() - 1.0).abs() < 0.01 && a.approchee, "{:?}", a.duree);
        // ID3v2.4, UTF-8, tailles « synchsafe ».
        let t = etiquette(4, &[trame(b"TALB", "\x03Album à 200 octets".as_bytes(), 4), trame(b"TDRC", b"\x032024-03-15", 4)]);
        let a = lire(&lecteur(&t), t.len() as u64);
        assert_eq!((a.album.as_deref(), a.annee.as_deref()), (Some("Album à 200 octets"), Some("2024-03-15")));
    }

    /// FLAC : STREAMINFO (durée, fréquence), commentaires Vorbis, PICTURE.
    #[test]
    fn flac_complet() {
        let img = png();
        let mut f = b"fLaC".to_vec();
        let mut si = vec![0u8; 34];
        // 44 100 Hz, 2 canaux, 16 bits, 441 000 échantillons (10 s).
        let (rate, ch, bps, total) = (44_100u64, 2u64, 16u64, 441_000u64);
        let packed: u64 = (rate << 44) | ((ch - 1) << 41) | ((bps - 1) << 36) | total;
        si[10..18].copy_from_slice(&packed.to_be_bytes());
        f.extend_from_slice(&[0x00, 0, 0, 34]);
        f.extend_from_slice(&si);
        let mut vc = Vec::new();
        vc.extend_from_slice(&3u32.to_le_bytes());
        vc.extend_from_slice(b"ref");
        vc.extend_from_slice(&2u32.to_le_bytes());
        for c in ["TITLE=Suite n°1", "ARTIST=Bach"] {
            vc.extend_from_slice(&(c.len() as u32).to_le_bytes());
            vc.extend_from_slice(c.as_bytes());
        }
        f.extend_from_slice(&[0x04, 0, 0, vc.len() as u8]);
        f.extend_from_slice(&vc);
        let mut pic = Vec::new();
        pic.extend_from_slice(&3u32.to_be_bytes());
        pic.extend_from_slice(&9u32.to_be_bytes());
        pic.extend_from_slice(b"image/png");
        pic.extend_from_slice(&0u32.to_be_bytes());
        pic.extend_from_slice(&[0; 16]);
        pic.extend_from_slice(&(img.len() as u32).to_be_bytes());
        pic.extend_from_slice(&img);
        let n = pic.len();
        f.extend_from_slice(&[0x86, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
        f.extend_from_slice(&pic);
        let a = lire(&lecteur(&f), f.len() as u64);
        assert_eq!((a.titre.as_deref(), a.artiste.as_deref()), (Some("Suite n°1"), Some("Bach")));
        assert_eq!(a.duree, Some(10.0));
        assert_eq!(a.signal.as_deref(), Some("44,1 kHz · stéréo"));
        assert_eq!(a.image.as_deref(), Some(img.as_slice()));
        // Le même tableau PICTURE, en base64 dans un commentaire Ogg ou Opus.
        let mut b = Audio::default();
        let b64: String = {
            const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            pic.chunks(3)
                .flat_map(|c| {
                    let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
                    (0..4).map(move |i| if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' })
                })
                .collect()
        };
        b.commentaire("metadata_block_picture", &b64);
        assert_eq!(b.image.as_deref(), Some(img.as_slice()));
    }

    /// M4A : durée (mvhd), titre et pochette (ilst).
    #[test]
    fn m4a() {
        let img = png();
        let boite = |sorte: &[u8], contenu: &[u8]| {
            let mut b = ((contenu.len() + 8) as u32).to_be_bytes().to_vec();
            b.extend_from_slice(sorte);
            b.extend_from_slice(contenu);
            b
        };
        let data = |t: u32, v: &[u8]| {
            let mut c = t.to_be_bytes().to_vec();
            c.extend_from_slice(&[0; 4]);
            c.extend_from_slice(v);
            boite(b"data", &c)
        };
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&192_500u32.to_be_bytes());
        let ilst = boite(b"ilst", &[boite(b"\xA9nam", &data(1, "Nouvel enregistrement 3".as_bytes())), boite(b"covr", &data(14, &img))].concat());
        let mut meta = vec![0u8; 4];
        meta.extend(ilst);
        let moov = boite(b"moov", &[boite(b"mvhd", &mvhd), boite(b"udta", &boite(b"meta", &meta))].concat());
        let mut f = boite(b"ftyp", b"M4A \0\0\0\0isom");
        f.extend(boite(b"mdat", &[0u8; 300]));
        f.extend(moov);
        let a = lire(&lecteur(&f), f.len() as u64);
        assert_eq!(a.titre.as_deref(), Some("Nouvel enregistrement 3"));
        assert_eq!(a.duree, Some(192.5));
        assert_eq!(a.image.as_deref(), Some(img.as_slice()));
        assert_eq!(duree(192.5), "3 min 13 s");
        assert_eq!(duree(3725.0), "1 h 02 min");
        assert_eq!(duree(8.2), "8 s");
    }

    /// WAV : durée d'après le débit de « fmt » et la taille de « data ».
    #[test]
    fn wav_duree() {
        let mut f = b"RIFF\0\0\0\0WAVE".to_vec();
        f.extend_from_slice(b"fmt ");
        f.extend_from_slice(&16u32.to_le_bytes());
        f.extend_from_slice(&[1, 0, 1, 0]); // PCM, mono
        f.extend_from_slice(&8000u32.to_le_bytes());
        f.extend_from_slice(&16_000u32.to_le_bytes());
        f.extend_from_slice(&[2, 0, 16, 0]);
        f.extend_from_slice(b"data");
        f.extend_from_slice(&48_000u32.to_le_bytes());
        f.extend_from_slice(&[0; 100]);
        let a = lire(&lecteur(&f), f.len() as u64);
        assert_eq!(a.duree, Some(3.0));
        assert_eq!(a.signal.as_deref(), Some("8 kHz · mono"));
        assert!(a.image.is_none() && a.titre.is_none() && !a.sans_etiquettes());
    }

    /// Fichiers tronqués, longueurs démesurées, octets quelconques : rien ne
    /// panique ni ne réserve de mémoire au-delà des bornes.
    #[test]
    fn fichiers_pieges() {
        let mut graine = 0x2545_F491_4F6C_DD1Du64;
        let mut hasard = || {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            graine
        };
        for debut in [&b"ID3\x03\x00\x00"[..], b"fLaC", b"OggS", b"RIFF\0\0\0\0WAVE", b"\0\0\0\x18ftypM4A ", b"\xFF\xFB\x90\x00", b"ID3\x04\x00\x40\x7F\x7F\x7F\x7F"] {
            for n in [0usize, 4, 37, 300, 5000] {
                let mut f = debut.to_vec();
                f.extend((0..n).map(|_| hasard() as u8));
                let _ = lire(&lecteur(&f), f.len() as u64);
                // Tailles maximales partout.
                let mut g = debut.to_vec();
                g.extend(std::iter::repeat_n(0xFF, n));
                let _ = lire(&lecteur(&g), g.len() as u64);
            }
        }
        assert!(base64("@@").is_none());
        assert!(flac_picture(&[0xFF; 64]).is_none());
    }
}

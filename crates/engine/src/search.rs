//! Recherche de motifs dans un flux d'octets : un fichier, une partition,
//! l'espace non alloué ou l'image entière.
//!
//! Les trois formes de requête (octets avec jokers, texte, expression
//! régulière) sont ramenées à une seule expression régulière sur octets. Le
//! moteur `regex` garantit un temps de recherche linéaire : aucun motif ne
//! peut bloquer le traitement.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::bytes::{Regex, RegexBuilder};

use crate::source::{read_full, ImageSource};

/// Longueur maximale d'une occurrence. La lecture se fait par blocs avec ce
/// recouvrement : une correspondance plus longue ne serait pas trouvée.
pub const MAX_MATCH: usize = 64 << 10;
const CHUNK: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Texte littéral, cherché en UTF-8 et, sur demande, en UTF-16.
    Text,
    /// Suite d'octets en hexadécimal ; `??` remplace un octet quelconque.
    Bytes,
    /// Expression régulière sur octets : `\xFF` désigne l'octet FF.
    Regex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub mode: Mode,
    pub text: String,
    pub ignore_case: bool,
    /// Mode texte seulement : chercher aussi l'encodage UTF-16 (LE), courant sous Windows.
    pub utf16: bool,
}

impl Query {
    pub fn describe(&self) -> String {
        match self.mode {
            Mode::Text if self.text.trim().lines().count() > 1 => {
                let terms: Vec<&str> = self.text.lines().map(str::trim).filter(|t| !t.is_empty()).collect();
                trf!("{} mots-clés ({})", "{} keywords ({})", terms.len(), terms.iter().take(5).map(|t| trf!("« {t} »", "“{t}”")).collect::<Vec<_>>().join(", "))
            }
            Mode::Text => trf!("« {} »", "“{}”", self.text.trim()),
            Mode::Bytes => trf!("octets {}", "bytes {}", self.text.trim()),
            Mode::Regex => format!("regex {}", self.text),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub offset: u64,
    pub len: u32,
}

fn utf16_unit(u: u16) -> String {
    format!("\\x{:02X}\\x{:02X}", u & 0xFF, u >> 8)
}

/// Un caractère en UTF-16 LE, avec ses variantes de casse si demandé.
fn utf16_char(c: char, ignore_case: bool) -> String {
    let encode = |c: char| -> String {
        let mut units = [0u16; 2];
        c.encode_utf16(&mut units).iter().map(|&u| utf16_unit(u)).collect()
    };
    let mut variants = vec![encode(c)];
    if ignore_case {
        for v in [c.to_lowercase().collect::<Vec<_>>(), c.to_uppercase().collect::<Vec<_>>()] {
            if let [single] = v[..] {
                let e = encode(single);
                if !variants.contains(&e) {
                    variants.push(e);
                }
            }
        }
    }
    if variants.len() == 1 {
        variants.remove(0)
    } else {
        format!("(?:{})", variants.join("|"))
    }
}

/// Traduit une requête en expression régulière sur octets.
pub fn compile(q: &Query) -> Result<Regex, String> {
    if q.text.trim().is_empty() {
        return Err(tr!("Saisissez un motif à rechercher.", "Enter a pattern to search for.").into());
    }
    let pattern = match q.mode {
        Mode::Bytes => {
            let cleaned: String = q.text.replace("0x", "").replace("0X", "").chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
            if !cleaned.len().is_multiple_of(2) {
                return Err(tr!("Nombre impair de chiffres : chaque octet s'écrit sur deux caractères (FF, 0A, ??).", "Odd number of digits: each byte is written with two characters (FF, 0A, ??).").into());
            }
            let mut p = String::from("(?s-u)");
            for pair in cleaned.as_bytes().chunks(2) {
                let pair = std::str::from_utf8(pair).map_err(|_| tr!("Caractère non hexadécimal.", "Non-hexadecimal character.").to_string())?;
                if pair == "??" {
                    p.push('.');
                } else {
                    let b = u8::from_str_radix(pair, 16).map_err(|_| trf!("« {pair} » n'est pas un octet hexadécimal.", "“{pair}” is not a hexadecimal byte."))?;
                    p.push_str(&format!("\\x{b:02X}"));
                }
            }
            p
        }
        Mode::Text => {
            // Un mot-clé par ligne : chacun est cherché tel quel ; les lignes vides sont ignorées.
            let terms: Vec<&str> = q.text.lines().map(str::trim).filter(|t| !t.is_empty()).collect();
            let one = |term: &str| {
                let escaped = regex::escape(term);
                let utf8 = if q.ignore_case { format!("(?i:{escaped})") } else { escaped };
                if q.utf16 {
                    let utf16: String = term.chars().map(|c| utf16_char(c, q.ignore_case)).collect();
                    format!("(?:{utf8})|(?-u:{utf16})")
                } else {
                    utf8
                }
            };
            terms.iter().map(|t| format!("(?:{})", one(t))).collect::<Vec<_>>().join("|")
        }
        Mode::Regex => q.text.clone(),
    };
    let re = RegexBuilder::new(&pattern)
        .unicode(q.mode == Mode::Text)
        .case_insensitive(q.mode == Mode::Regex && q.ignore_case)
        .size_limit(8 << 20)
        .build()
        .map_err(|e| match e {
            regex::Error::Syntax(s) => trf!("Expression invalide : {}", "Invalid expression: {}", s.lines().last().unwrap_or("").trim_start_matches("error: ")),
            regex::Error::CompiledTooBig(_) => tr!("Expression trop complexe.", "Expression too complex.").to_string(),
            other => trf!("Expression invalide : {other}", "Invalid expression: {other}"),
        })?;
    if re.is_match(b"") {
        return Err(tr!("Ce motif accepte une occurrence vide : précisez-le (par exemple a+ au lieu de a*).", "This pattern accepts an empty match: make it more specific (for example a+ instead of a*).").into());
    }
    Ok(re)
}

/// Balaye `src` entre deux offsets et signale chaque occurrence, dans l'ordre.
///
/// `on_hit` retourne `false` pour arrêter. Retourne `Ok(true)` si la zone a été
/// parcourue en entier, `Ok(false)` en cas d'arrêt ou d'annulation.
pub fn scan(
    src: &dyn ImageSource,
    re: &Regex,
    range: (u64, u64),
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64),
    on_hit: &mut dyn FnMut(Hit) -> bool,
) -> io::Result<bool> {
    let (start, end) = (range.0, range.1.min(src.len()));
    if start >= end {
        return Ok(true);
    }
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + MAX_MATCH + 1);
    let mut buf_pos = start; // offset absolu de buf[0]
    let mut read_pos = start;
    let mut lo = start; // plus petit début d'occurrence encore à signaler
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let want = CHUNK.min((end - read_pos) as usize);
        let old = buf.len();
        buf.resize(old + want, 0);
        let n = read_full(src, read_pos, &mut buf[old..])?;
        buf.truncate(old + n);
        read_pos += n as u64;
        let last = read_pos >= end || n < want;
        let buf_end = buf_pos + buf.len() as u64;
        // Hors dernier bloc, une occurrence qui commence dans la zone de
        // recouvrement est laissée au tour suivant, où elle sera lue en entier.
        let hi = if last { buf_end } else { buf_end.saturating_sub(MAX_MATCH as u64).max(lo) };
        let mut at = (lo - buf_pos) as usize;
        let mut reported_end = lo;
        while at <= buf.len() {
            let Some(m) = re.find_at(&buf, at) else { break };
            let abs = buf_pos + m.start() as u64;
            if abs >= hi {
                break;
            }
            if !on_hit(Hit { offset: abs, len: m.len() as u32 }) {
                return Ok(false);
            }
            at = m.end().max(m.start() + 1);
            reported_end = buf_pos + at as u64;
        }
        progress(read_pos - start);
        if last {
            return Ok(true);
        }
        lo = hi.max(reported_end);
        // On garde un octet avant `lo` : les assertions (\b, ^) regardent en arrière.
        let keep_from = ((lo - buf_pos) as usize).saturating_sub(1).min(buf.len());
        buf.drain(..keep_from);
        buf_pos += keep_from as u64;
    }
}

/// Compte les occurrences dans une source ; retourne (nombre, première position).
/// S'arrête à `cap` occurrences.
pub fn count(src: &dyn ImageSource, re: &Regex, cap: u32, cancel: &AtomicBool) -> io::Result<(u32, u64)> {
    let mut n = 0u32;
    let mut first = 0u64;
    scan(src, re, (0, src.len()), cancel, &mut |_| {}, &mut |h| {
        if n == 0 {
            first = h.offset;
        }
        n += 1;
        n < cap
    })?;
    Ok((n, first))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liste_de_mots_cles() {
        let q = Query { mode: Mode::Text, text: "alpha\n\n  bêta  \nc.d".into(), ignore_case: true, utf16: true };
        let re = compile(&q).unwrap();
        assert!(re.is_match(b"xx ALPHA yy"));
        assert!(re.is_match("BÊTA".as_bytes()));
        assert!(re.is_match(&[b'b', 0, 0xEA, 0, b't', 0, b'a', 0]));
        assert!(re.is_match(b"c.d") && !re.is_match(b"cxd"));
        assert!(q.describe().starts_with("3 mots-clés"));
    }
}

//! Listes de propriétés d'Apple (plist), binaires (« bplist00 ») ou XML.

use crate::catalog::days_from_civil;

#[derive(Clone, Debug, PartialEq)]
pub enum Plist {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    /// Secondes depuis le 1er janvier 2001.
    Date(f64),
    Data(Vec<u8>),
    String(String),
    Uid(u64),
    Array(Vec<Plist>),
    Dict(Vec<(String, Plist)>),
}

impl Plist {
    pub fn get(&self, key: &str) -> Option<&Plist> {
        match self {
            Plist::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Plist::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            Plist::Int(i) => Some(*i),
            Plist::Real(r) => Some(*r as i64),
            Plist::String(s) => s.trim().parse::<f64>().ok().map(|f| f as i64),
            _ => None,
        }
    }

    /// Date Cocoa : un champ date, ou un nombre (certaines versions écrivent
    /// la date en texte : « 623456789.5 »).
    pub fn date(&self) -> Option<f64> {
        match self {
            Plist::Date(d) | Plist::Real(d) => Some(*d),
            Plist::Int(i) => Some(*i as f64),
            Plist::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn array(&self) -> &[Plist] {
        match self {
            Plist::Array(a) => a,
            _ => &[],
        }
    }
}

/// Lit une liste de propriétés, binaire ou XML.
pub fn parse(data: &[u8]) -> Result<Plist, String> {
    if data.starts_with(b"bplist00") {
        Binary::new(data)?.root()
    } else {
        let text = String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data));
        Xml { s: &text, at: 0, depth: 0 }.document()
    }
}

// ------------------------------------------------------------- binaire

struct Binary<'a> {
    b: &'a [u8],
    offsets: Vec<u64>,
    ref_size: usize,
    top: u64,
}

const MAX_DEPTH: usize = 128;

impl<'a> Binary<'a> {
    fn new(b: &'a [u8]) -> Result<Binary<'a>, String> {
        if b.len() < 40 {
            return Err(tr!("plist binaire tronquée", "truncated binary plist").into());
        }
        let t = &b[b.len() - 32..];
        let (off_size, ref_size) = (t[6] as usize, t[7] as usize);
        let be = |s: &[u8]| s.iter().fold(0u64, |a, &c| (a << 8) | c as u64);
        let (count, top, table) = (be(&t[8..16]), be(&t[16..24]), be(&t[24..32]));
        if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) || count > b.len() as u64 || table >= b.len() as u64 {
            return Err(tr!("pied de plist binaire incohérent", "inconsistent binary plist trailer").into());
        }
        let mut offsets = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let at = table as usize + i * off_size;
            let s = b.get(at..at + off_size).ok_or(tr!("table des objets tronquée", "truncated object table"))?;
            offsets.push(be(s));
        }
        Ok(Binary { b, offsets, ref_size, top })
    }

    fn root(&self) -> Result<Plist, String> {
        self.object(self.top, 0)
    }

    fn uint(&self, at: usize, n: usize) -> Result<u64, String> {
        let s = self.b.get(at..at + n).ok_or(tr!("objet hors du fichier", "object outside the file"))?;
        Ok(s.iter().fold(0u64, |a, &c| (a << 8) | c as u64))
    }

    /// Longueur codée dans le marqueur (ou dans l'entier qui le suit), et position des données.
    fn count(&self, at: usize, low: u8) -> Result<(usize, usize), String> {
        if low != 0x0F {
            return Ok((low as usize, at + 1));
        }
        let m = *self.b.get(at + 1).ok_or(tr!("objet tronqué", "truncated object"))?;
        if m >> 4 != 1 {
            return Err(tr!("longueur d'objet mal codée", "badly encoded object length").into());
        }
        let n = 1usize << (m & 0x0F);
        let v = self.uint(at + 2, n)?;
        Ok((usize::try_from(v).map_err(|_| tr!("longueur démesurée", "oversized length"))?, at + 2 + n))
    }

    fn object(&self, idx: u64, depth: usize) -> Result<Plist, String> {
        if depth > MAX_DEPTH {
            return Err(tr!("plist trop profonde", "plist too deep").into());
        }
        let at = *self.offsets.get(idx as usize).ok_or(tr!("référence d'objet invalide", "invalid object reference"))? as usize;
        let m = *self.b.get(at).ok_or(tr!("objet hors du fichier", "object outside the file"))?;
        let (hi, lo) = (m >> 4, m & 0x0F);
        Ok(match hi {
            0 => match lo {
                8 => Plist::Bool(false),
                9 => Plist::Bool(true),
                _ => Plist::Null,
            },
            1 => {
                // 1, 2 et 4 octets : non signés ; 8 : signés ; 16 : les 8 derniers.
                let n = 1usize << lo;
                let skip = n.saturating_sub(8);
                Plist::Int(self.uint(at + 1 + skip, n.min(8))? as i64)
            }
            2 => {
                let n = 1usize << lo;
                let v = self.uint(at + 1, n)?;
                Plist::Real(if n == 4 { f32::from_bits(v as u32) as f64 } else { f64::from_bits(v) })
            }
            3 => Plist::Date(f64::from_bits(self.uint(at + 1, 8)?)),
            4 => {
                let (n, d) = self.count(at, lo)?;
                Plist::Data(self.b.get(d..d + n).ok_or(tr!("donnée tronquée", "truncated data"))?.to_vec())
            }
            5 => {
                let (n, d) = self.count(at, lo)?;
                Plist::String(String::from_utf8_lossy(self.b.get(d..d + n).ok_or(tr!("texte tronqué", "truncated text"))?).into_owned())
            }
            6 => {
                let (n, d) = self.count(at, lo)?;
                let s = self.b.get(d..d + 2 * n).ok_or(tr!("texte tronqué", "truncated text"))?;
                Plist::String(String::from_utf16_lossy(&s.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()))
            }
            8 => Plist::Uid(self.uint(at + 1, lo as usize + 1)?),
            0xA | 0xC => {
                let (n, d) = self.count(at, lo)?;
                let mut v = Vec::with_capacity(n.min(1 << 16));
                for i in 0..n {
                    v.push(self.object(self.uint(d + i * self.ref_size, self.ref_size)?, depth + 1)?);
                }
                Plist::Array(v)
            }
            0xD => {
                let (n, d) = self.count(at, lo)?;
                let mut v = Vec::with_capacity(n.min(1 << 16));
                for i in 0..n {
                    let k = self.object(self.uint(d + i * self.ref_size, self.ref_size)?, depth + 1)?;
                    let val = self.object(self.uint(d + (n + i) * self.ref_size, self.ref_size)?, depth + 1)?;
                    v.push((k.str().unwrap_or_default().to_string(), val));
                }
                Plist::Dict(v)
            }
            _ => Plist::Null,
        })
    }
}

// ----------------------------------------------------------------- XML

struct Xml<'a> {
    s: &'a str,
    at: usize,
    depth: usize,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// « 2024-03-15T10:20:30Z » → secondes depuis 2001.
fn iso_date(s: &str) -> Option<f64> {
    let s = s.trim();
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let days = days_from_civil(num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let secs = num(11, 13).unwrap_or(0) * 3600 + num(14, 16).unwrap_or(0) * 60 + num(17, 19).unwrap_or(0);
    Some((days * 86_400 + secs - 978_307_200) as f64)
}

impl Xml<'_> {
    /// Prochaine balise : (nom, auto-fermante, fermante).
    fn tag(&mut self) -> Option<(String, bool, bool)> {
        loop {
            let open = self.s[self.at..].find('<')? + self.at;
            let close = self.s[open..].find('>')? + open;
            self.at = close + 1;
            let inner = &self.s[open + 1..close];
            if inner.starts_with('?') || inner.starts_with('!') {
                continue;
            }
            let closing = inner.starts_with('/');
            let selfclose = inner.ends_with('/');
            let name = inner.trim_start_matches('/').trim_end_matches('/').split_whitespace().next().unwrap_or("").to_string();
            return Some((name, selfclose, closing));
        }
    }

    /// Texte jusqu'à la balise fermante.
    fn text(&mut self) -> String {
        let end = self.s[self.at..].find('<').map_or(self.s.len(), |e| e + self.at);
        let t = unescape(&self.s[self.at..end]);
        self.at = end;
        let _ = self.tag();
        t
    }

    fn document(&mut self) -> Result<Plist, String> {
        loop {
            let (name, selfclose, closing) = self.tag().ok_or(tr!("plist XML vide", "empty XML plist"))?;
            if name == "plist" && !closing && !selfclose {
                return self.value().ok_or_else(|| tr!("plist XML sans valeur", "XML plist without a value").into());
            }
        }
    }

    fn value(&mut self) -> Option<Plist> {
        let (name, selfclose, closing) = self.tag()?;
        if closing {
            return None;
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let v = match name.as_str() {
            "dict" if !selfclose => {
                let mut d = Vec::new();
                loop {
                    let (n, sc, cl) = self.tag()?;
                    if cl {
                        break;
                    }
                    if n == "key" {
                        let k = if sc { String::new() } else { self.text() };
                        let v = self.value()?;
                        d.push((k, v));
                    } else if !sc {
                        let _ = self.text();
                    }
                }
                Plist::Dict(d)
            }
            "dict" => Plist::Dict(Vec::new()),
            "array" if !selfclose => {
                let mut a = Vec::new();
                while let Some(v) = self.value() {
                    a.push(v);
                }
                Plist::Array(a)
            }
            "array" => Plist::Array(Vec::new()),
            "true" => Plist::Bool(true),
            "false" => Plist::Bool(false),
            _ if selfclose => Plist::String(String::new()),
            "string" => Plist::String(self.text()),
            "integer" => Plist::Int(self.text().trim().parse().unwrap_or(0)),
            "real" => Plist::Real(self.text().trim().parse().unwrap_or(0.0)),
            "date" => Plist::Date(iso_date(&self.text()).unwrap_or(0.0)),
            "data" => {
                let t: Vec<u8> = self.text().bytes().filter(|c| !c.is_ascii_whitespace()).collect();
                Plist::Data(crate::container::base64(&t))
            }
            _ => Plist::String(self.text()),
        };
        self.depth -= 1;
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml() {
        let p = parse(br#"<?xml version="1.0"?><!DOCTYPE plist><plist version="1.0"><dict><key>DownloadHistory</key><array><dict><key>DownloadEntryURL</key><string>https://a.fr/x?a=1&amp;b=2</string><key>DownloadEntryDateAddedKey</key><date>2024-03-15T10:20:30Z</date><key>N</key><integer>42</integer><key>B</key><true/></dict></array></dict></plist>"#).unwrap();
        let e = &p.get("DownloadHistory").unwrap().array()[0];
        assert_eq!(e.get("DownloadEntryURL").unwrap().str(), Some("https://a.fr/x?a=1&b=2"));
        assert_eq!(e.get("N").unwrap().int(), Some(42));
        assert_eq!(e.get("B"), Some(&Plist::Bool(true)));
        assert_eq!(
            super::super::cocoa_time(e.get("DownloadEntryDateAddedKey").unwrap().date().unwrap()).map(crate::catalog::fmt_time).unwrap(),
            "2024-03-15 10:20:30"
        );
    }

    #[test]
    fn binaire() {
        // { "a": "xy", "n": 5 } fabriqué à la main : objets, table, pied.
        let mut b = b"bplist00".to_vec();
        let mut offs = Vec::new();
        offs.push(b.len());
        b.extend_from_slice(&[0xD2, 1, 2, 3, 4]); // dict de 2 : clés 1, 2 ; valeurs 3, 4
        offs.push(b.len());
        b.extend_from_slice(&[0x51, b'a']);
        offs.push(b.len());
        b.extend_from_slice(&[0x51, b'n']);
        offs.push(b.len());
        b.extend_from_slice(&[0x52, b'x', b'y']);
        offs.push(b.len());
        b.extend_from_slice(&[0x10, 5]);
        let table = b.len();
        for o in &offs {
            b.push(*o as u8);
        }
        let mut t = vec![0u8; 6];
        t.extend_from_slice(&[1, 1]);
        t.extend_from_slice(&(offs.len() as u64).to_be_bytes());
        t.extend_from_slice(&0u64.to_be_bytes());
        t.extend_from_slice(&(table as u64).to_be_bytes());
        b.extend_from_slice(&t);
        let p = parse(&b).unwrap();
        assert_eq!(p.get("a").unwrap().str(), Some("xy"));
        assert_eq!(p.get("n").unwrap().int(), Some(5));
    }
}

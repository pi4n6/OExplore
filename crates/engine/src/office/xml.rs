//! Lecteur XML minimal et tolérant, suffisant pour les documents bureautiques :
//! balises, attributs, texte, entités, sections CDATA. Ni DTD, ni entité
//! externe, ni espace de noms résolu : seul le nom local des balises compte.
//! Un document mal formé ne fait jamais paniquer ; la lecture s'arrête ou
//! saute ce qu'elle ne comprend pas.

use std::borrow::Cow;

#[derive(Debug, PartialEq)]
pub enum Tok<'a> {
    /// Balise ouvrante ; `empty` : auto-fermante (`<x/>`).
    Start {
        name: &'a str,
        attrs: &'a str,
        empty: bool,
    },
    End {
        name: &'a str,
    },
    Text(Cow<'a, str>),
}

pub struct Reader<'a> {
    s: &'a str,
    p: usize,
}

impl<'a> Reader<'a> {
    pub fn new(s: &'a str) -> Reader<'a> {
        Reader { s, p: 0 }
    }
}

/// Nom sans préfixe d'espace de noms : « w:p » → « p ».
pub fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Remplace les entités prédéfinies et numériques.
pub fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest[..rest.len().min(12)].find(';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Valeur d'un attribut : le nom exact d'abord, sinon le nom local (« w:val »
/// pour « val »).
pub fn attr(attrs: &str, key: &str) -> Option<String> {
    find_attr(attrs, |n| n == key).or_else(|| find_attr(attrs, |n| local(n) == key))
}

/// Valeur d'un attribut préfixé (« r:id ») par son nom local, quel que soit le
/// préfixe : jamais l'attribut sans préfixe du même nom (« id »).
pub fn attr_ns(attrs: &str, key: &str) -> Option<String> {
    find_attr(attrs, |n| n.contains(':') && local(n) == key)
}

fn find_attr(attrs: &str, matches: impl Fn(&str) -> bool) -> Option<String> {
    let b = attrs.as_bytes();
    let mut p = 0;
    while p < b.len() {
        while p < b.len() && b[p].is_ascii_whitespace() {
            p += 1;
        }
        let start = p;
        while p < b.len() && b[p] != b'=' && !b[p].is_ascii_whitespace() {
            p += 1;
        }
        let name = &attrs[start..p];
        while p < b.len() && (b[p].is_ascii_whitespace() || b[p] == b'=') {
            p += 1;
        }
        let Some(&q) = b.get(p) else { break };
        if q != b'"' && q != b'\'' {
            p += 1;
            continue;
        }
        let vstart = p + 1;
        let vend = attrs[vstart..].find(q as char).map_or(attrs.len(), |e| vstart + e);
        if !name.is_empty() && matches(name) {
            return Some(unescape(&attrs[vstart..vend]).into_owned());
        }
        p = vend + 1;
    }
    None
}

impl<'a> Iterator for Reader<'a> {
    type Item = Tok<'a>;

    fn next(&mut self) -> Option<Tok<'a>> {
        loop {
            let rest = self.s.get(self.p..)?;
            if rest.is_empty() {
                return None;
            }
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                self.p += end;
                return Some(Tok::Text(unescape(&rest[..end])));
            }
            if let Some(body) = rest.strip_prefix("<![CDATA[") {
                let end = body.find("]]>").unwrap_or(body.len());
                self.p += 9 + end + 3;
                return Some(Tok::Text(Cow::Borrowed(&body[..end])));
            }
            if rest.starts_with("<!--") {
                self.p += rest.find("-->").map_or(rest.len(), |e| e + 3);
                continue;
            }
            if rest.starts_with("<?") || rest.starts_with("<!") {
                self.p += rest.find('>').map_or(rest.len(), |e| e + 1);
                continue;
            }
            // Fin de balise : le premier « > » hors guillemets.
            let b = rest.as_bytes();
            let mut q = 1;
            let mut quote = 0u8;
            while q < b.len() {
                match b[q] {
                    c if quote != 0 && c == quote => quote = 0,
                    b'"' | b'\'' if quote == 0 => quote = b[q],
                    b'>' if quote == 0 => break,
                    _ => {}
                }
                q += 1;
            }
            let inner = &rest[1..q.min(rest.len())];
            self.p += (q + 1).min(rest.len());
            if let Some(name) = inner.strip_prefix('/') {
                return Some(Tok::End { name: name.trim() });
            }
            let empty = inner.ends_with('/');
            let inner = inner.strip_suffix('/').unwrap_or(inner);
            let split = inner.find(|c: char| c.is_ascii_whitespace()).unwrap_or(inner.len());
            let name = &inner[..split];
            if name.is_empty() {
                continue;
            }
            return Some(Tok::Start { name, attrs: &inner[split..], empty });
        }
    }
}

/// Texte d'un document XML : UTF-8, ou UTF-16 avec marque d'ordre.
pub fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        return crate::catalog::utf16le(rest);
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        return crate::catalog::utf16be(rest);
    }
    String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lecture() {
        let toks: Vec<Tok> = Reader::new("<?xml version='1.0'?><w:p a=\"x&amp;y\"><w:t>a &lt; b</w:t><w:br/><![CDATA[<c>]]></w:p>").collect();
        assert_eq!(toks[0], Tok::Start { name: "w:p", attrs: " a=\"x&amp;y\"", empty: false });
        assert_eq!(attr(" a=\"x&amp;y\"", "a").as_deref(), Some("x&y"));
        assert_eq!(toks[2], Tok::Text(Cow::Owned("a < b".into())));
        assert_eq!(toks[4], Tok::Start { name: "w:br", attrs: "", empty: true });
        assert_eq!(toks[5], Tok::Text(Cow::Borrowed("<c>")));
        assert_eq!(unescape("&#233;t&#xE9; &bogus; &"), "été &bogus; &");
        assert_eq!(attr(" w:val='Titre1' r:id=\"rId3\"", "id").as_deref(), Some("rId3"));
    }
}

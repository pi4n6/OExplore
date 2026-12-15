//! Lecteur Turtle (RDF 1.1) : les métadonnées d'un conteneur AFF4
//! (`information.turtle`) sont un graphe RDF, et chaque outil d'acquisition
//! l'écrit à sa manière (Evimetry, pyaff4 par rdflib, c-aff4 par raptor).
//! Un découpage du texte « à la main » se laisse tromper par la mise en page ;
//! ce lecteur suit la grammaire : directives `@prefix`/`@base` et leurs
//! formes SPARQL, noms préfixés (y compris le préfixe vide `:`), nœuds
//! anonymes `[ … ]` et `_:x`, collections `( … )`, littéraux courts et longs
//! avec leurs échappements, nombres, booléens, types et langues.
//!
//! Une erreur de syntaxe est une erreur : des métadonnées mal lues
//! désigneraient d'autres données que celles de la preuve.

use std::collections::HashMap;

pub const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
pub const XSD: &str = "http://www.w3.org/2001/XMLSchema#";
pub const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    Iri(String),
    /// Nœud anonyme, identifié de façon unique dans le graphe (« _:d1b3 »).
    Blank(String),
    Literal { value: String, datatype: Option<String>, lang: Option<String> },
}

impl Term {
    pub fn iri(&self) -> Option<&str> {
        match self {
            Term::Iri(s) => Some(s),
            _ => None,
        }
    }
    /// Valeur d'un littéral.
    pub fn literal(&self) -> Option<&str> {
        match self {
            Term::Literal { value, .. } => Some(value),
            _ => None,
        }
    }
    pub fn datatype(&self) -> Option<&str> {
        match self {
            Term::Literal { datatype, .. } => datatype.as_deref(),
            _ => None,
        }
    }
    /// Clé du nœud dans le graphe : IRI ou identifiant de nœud anonyme.
    pub fn key(&self) -> Option<&str> {
        match self {
            Term::Iri(s) | Term::Blank(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Triple {
    pub s: Term,
    pub p: String,
    pub o: Term,
}

/// Lit un document Turtle. `doc` distingue les nœuds anonymes de documents
/// différents réunis dans un même graphe (un par volume AFF4).
pub fn parse(text: &str, doc: usize) -> Result<Vec<Triple>, String> {
    let mut p = Parser { s: text.as_bytes(), text, pos: 0, prefixes: HashMap::new(), base: String::new(), out: Vec::new(), blank: 0, doc, depth: 0 };
    p.document()?;
    Ok(p.out)
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    pos: usize,
    prefixes: HashMap<String, String>,
    base: String,
    out: Vec<Triple>,
    blank: usize,
    doc: usize,
    depth: usize,
}

/// Profondeur d'imbrication des nœuds anonymes et collections : au-delà, le
/// document est refusé plutôt que d'épuiser la pile.
const MAX_DEPTH: usize = 64;

impl<'a> Parser<'a> {
    fn err<T>(&self, what: &str) -> Result<T, String> {
        let line = self.text[..self.pos.min(self.text.len())].matches('\n').count() + 1;
        Err(trf!("métadonnées Turtle illisibles, ligne {line} : {what}", "unreadable Turtle metadata, line {line}: {what}"))
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn peek_at(&self, k: usize) -> Option<u8> {
        self.s.get(self.pos + k).copied()
    }

    fn starts(&self, lit: &str) -> bool {
        self.s[self.pos..].starts_with(lit.as_bytes())
    }

    fn starts_ci(&self, lit: &str) -> bool {
        self.s.len() >= self.pos + lit.len() && self.s[self.pos..self.pos + lit.len()].eq_ignore_ascii_case(lit.as_bytes())
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                b'#' => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        self.ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            self.err(&trf!("« {} » attendu", "“{}” expected", c as char))
        }
    }

    fn document(&mut self) -> Result<(), String> {
        // Marque d'ordre des octets UTF-8, que certains outils écrivent.
        if self.starts("\u{feff}") {
            self.pos += 3;
        }
        loop {
            self.ws();
            if self.pos >= self.s.len() {
                return Ok(());
            }
            self.statement()?;
        }
    }

    fn statement(&mut self) -> Result<(), String> {
        if self.starts("@prefix") {
            self.pos += 7;
            self.prefix_decl()?;
            return self.expect(b'.');
        }
        if self.starts("@base") {
            self.pos += 5;
            self.ws();
            let iri = self.iriref()?;
            self.base = iri;
            return self.expect(b'.');
        }
        // Formes SPARQL : sans point final, mot-clé insensible à la casse.
        if self.starts_ci("prefix") && self.peek_at(6).is_some_and(|c| c.is_ascii_whitespace()) {
            self.pos += 6;
            return self.prefix_decl();
        }
        if self.starts_ci("base") && self.peek_at(4).is_some_and(|c| c.is_ascii_whitespace() || c == b'<') {
            self.pos += 4;
            self.ws();
            let iri = self.iriref()?;
            self.base = iri;
            return Ok(());
        }
        self.triples()?;
        self.expect(b'.')
    }

    fn prefix_decl(&mut self) -> Result<(), String> {
        self.ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            if c.is_ascii_whitespace() {
                return self.err(tr!("nom de préfixe sans « : »", "prefix name without “:”"));
            }
            self.pos += 1;
        }
        let name = self.text[start..self.pos].to_string();
        self.expect(b':')?;
        self.ws();
        let iri = self.iriref()?;
        self.prefixes.insert(name, iri);
        Ok(())
    }

    fn triples(&mut self) -> Result<(), String> {
        self.ws();
        if self.peek() == Some(b'[') {
            // Nœud anonyme sujet : ses propriétés, puis éventuellement d'autres.
            let subject = self.blank_property_list()?;
            self.ws();
            if self.peek() != Some(b'.') {
                self.predicate_object_list(&subject)?;
            }
            return Ok(());
        }
        let subject = self.subject()?;
        self.predicate_object_list(&subject)
    }

    fn subject(&mut self) -> Result<Term, String> {
        self.ws();
        match self.peek() {
            Some(b'<') => Ok(Term::Iri(self.iriref()?)),
            Some(b'(') => self.collection(),
            Some(b'_') if self.peek_at(1) == Some(b':') => Ok(self.blank_label()),
            Some(_) => Ok(Term::Iri(self.prefixed_name()?)),
            None => self.err(tr!("sujet attendu", "subject expected")),
        }
    }

    fn predicate_object_list(&mut self, subject: &Term) -> Result<(), String> {
        loop {
            self.ws();
            let pred = self.verb()?;
            self.object_list(subject, &pred)?;
            self.ws();
            if self.peek() != Some(b';') {
                return Ok(());
            }
            // Un ou plusieurs « ; », éventuellement en fin de liste.
            while self.peek() == Some(b';') {
                self.pos += 1;
                self.ws();
            }
            match self.peek() {
                Some(b'.') | Some(b']') | None => return Ok(()),
                _ => {}
            }
        }
    }

    fn verb(&mut self) -> Result<String, String> {
        self.ws();
        if self.peek() == Some(b'a') && self.peek_at(1).is_none_or(|c| c.is_ascii_whitespace() || c == b'<' || c == b'[' || c == b'"' || c == b'(') {
            self.pos += 1;
            return Ok(RDF_TYPE.to_string());
        }
        match self.peek() {
            Some(b'<') => self.iriref(),
            Some(_) => self.prefixed_name(),
            None => self.err(tr!("prédicat attendu", "predicate expected")),
        }
    }

    fn object_list(&mut self, subject: &Term, pred: &str) -> Result<(), String> {
        loop {
            let o = self.object()?;
            self.out.push(Triple { s: subject.clone(), p: pred.to_string(), o });
            self.ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            return Ok(());
        }
    }

    fn object(&mut self) -> Result<Term, String> {
        self.ws();
        match self.peek() {
            Some(b'<') => Ok(Term::Iri(self.iriref()?)),
            Some(b'[') => self.blank_property_list(),
            Some(b'(') => self.collection(),
            Some(b'_') if self.peek_at(1) == Some(b':') => Ok(self.blank_label()),
            Some(b'"') | Some(b'\'') => self.literal(),
            Some(c) if c.is_ascii_digit() || c == b'+' || c == b'-' || (c == b'.' && self.peek_at(1).is_some_and(|d| d.is_ascii_digit())) => self.number(),
            Some(_) if self.keyword("true") => Ok(Term::Literal { value: "true".into(), datatype: Some(format!("{XSD}boolean")), lang: None }),
            Some(_) if self.keyword("false") => Ok(Term::Literal { value: "false".into(), datatype: Some(format!("{XSD}boolean")), lang: None }),
            Some(_) => Ok(Term::Iri(self.prefixed_name()?)),
            None => self.err(tr!("objet attendu", "object expected")),
        }
    }

    /// Mot-clé suivi d'un délimiteur : consommé s'il est là.
    fn keyword(&mut self, k: &str) -> bool {
        if self.starts(k) && self.peek_at(k.len()).is_none_or(|c| c.is_ascii_whitespace() || matches!(c, b'.' | b';' | b',' | b']' | b')')) {
            self.pos += k.len();
            true
        } else {
            false
        }
    }

    fn new_blank(&mut self) -> Term {
        self.blank += 1;
        Term::Blank(format!("_:d{}b{}", self.doc, self.blank))
    }

    fn blank_label(&mut self) -> Term {
        self.pos += 2;
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-') || c >= 0x80 || (c == b'.' && self.peek_at(1).is_some_and(|d| d.is_ascii_alphanumeric())) {
                self.pos += 1;
            } else {
                break;
            }
        }
        Term::Blank(format!("_:d{}l{}", self.doc, &self.text[start..self.pos]))
    }

    fn blank_property_list(&mut self) -> Result<Term, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err(tr!("imbrication trop profonde", "nesting too deep"));
        }
        self.pos += 1; // [
        let node = self.new_blank();
        self.ws();
        if self.peek() != Some(b']') {
            self.predicate_object_list(&node)?;
        }
        self.expect(b']')?;
        self.depth -= 1;
        Ok(node)
    }

    fn collection(&mut self) -> Result<Term, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err(tr!("imbrication trop profonde", "nesting too deep"));
        }
        self.pos += 1; // (
        let nil = Term::Iri(format!("{RDF}nil"));
        let mut items = Vec::new();
        loop {
            self.ws();
            match self.peek() {
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                None => return self.err(tr!("collection non refermée", "unclosed collection")),
                _ => items.push(self.object()?),
            }
        }
        self.depth -= 1;
        let mut head = nil.clone();
        for item in items.into_iter().rev() {
            let cell = self.new_blank();
            self.out.push(Triple { s: cell.clone(), p: format!("{RDF}first"), o: item });
            self.out.push(Triple { s: cell.clone(), p: format!("{RDF}rest"), o: head });
            head = cell;
        }
        Ok(head)
    }

    fn iriref(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'<') {
            return self.err(tr!("IRI attendue", "IRI expected"));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return self.err(tr!("IRI non refermée", "unclosed IRI")),
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    out.push(self.uchar()?);
                }
                Some(b'\n') => return self.err(tr!("IRI coupée par un saut de ligne", "IRI cut by a line break")),
                Some(_) => {
                    let ch = self.text[self.pos..].chars().next().unwrap_or('\u{fffd}');
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Ok(self.resolve(out))
    }

    /// IRI relative résolue contre la base (RFC 3986, cas courants).
    fn resolve(&self, iri: String) -> String {
        let has_scheme = iri.split_once(':').is_some_and(|(s, _)| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')) && s.as_bytes()[0].is_ascii_alphabetic());
        if has_scheme || self.base.is_empty() {
            return iri;
        }
        if iri.is_empty() {
            return self.base.clone();
        }
        if iri.starts_with('#') {
            let b = self.base.split('#').next().unwrap_or(&self.base);
            return format!("{b}{iri}");
        }
        if let Some(rest) = iri.strip_prefix("//") {
            let scheme = self.base.split(':').next().unwrap_or("");
            return format!("{scheme}://{rest}");
        }
        if iri.starts_with('/') {
            // Schéma et autorité de la base.
            if let Some(i) = self.base.find("://") {
                let after = &self.base[i + 3..];
                let auth_end = after.find('/').map_or(self.base.len(), |j| i + 3 + j);
                return format!("{}{iri}", &self.base[..auth_end]);
            }
            return iri;
        }
        let dir = match self.base.rfind('/') {
            Some(i) => &self.base[..=i],
            None => &self.base,
        };
        format!("{dir}{iri}")
    }

    fn uchar(&mut self) -> Result<char, String> {
        let n = match self.peek() {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => return self.err(tr!("échappement \\u ou \\U attendu", "\\u or \\U escape expected")),
        };
        self.pos += 1;
        let hex = self.text.get(self.pos..self.pos + n).ok_or_else(|| tr!("échappement tronqué", "truncated escape").to_string())?;
        let v = u32::from_str_radix(hex, 16).map_err(|_| trf!("échappement invalide « {hex} »", "invalid escape “{hex}”"))?;
        self.pos += n;
        char::from_u32(v).ok_or_else(|| trf!("point de code invalide {v:#x}", "invalid code point {v:#x}"))
    }

    fn prefixed_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        // Préfixe : jusqu'au premier « : ».
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            if c.is_ascii_whitespace() || matches!(c, b';' | b',' | b'(' | b')' | b'[' | b']' | b'<' | b'"' | b'\'') {
                return self.err(&trf!("terme inattendu « {} »", "unexpected term “{}”", &self.text[start..self.pos.max(start + 1).min(self.text.len())]));
            }
            self.pos += if c >= 0x80 { self.text[self.pos..].chars().next().map_or(1, char::len_utf8) } else { 1 };
        }
        if self.peek() != Some(b':') {
            return self.err(tr!("nom préfixé attendu", "prefixed name expected"));
        }
        let prefix = self.text[start..self.pos].to_string();
        self.pos += 1;
        // Partie locale : peut contenir « : », « . » (pas en dernier), %HH et \x.
        let mut local = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() || matches!(c, b';' | b',' | b'(' | b')' | b'[' | b']' | b'<' | b'"' | b'\'' | b'#') {
                break;
            }
            if c == b'.' {
                // Un point n'appartient au nom que s'il est suivi d'un caractère du nom.
                match self.peek_at(1) {
                    Some(d) if !(d.is_ascii_whitespace() || matches!(d, b';' | b',' | b'(' | b')' | b'[' | b']' | b'<' | b'"' | b'\'' | b'#' | b'.')) => {}
                    _ => break,
                }
            }
            if c == b'\\' {
                self.pos += 1;
                match self.peek() {
                    Some(e) if e < 0x80 => {
                        local.push(e as char);
                        self.pos += 1;
                    }
                    _ => return self.err(tr!("échappement de nom invalide", "invalid name escape")),
                }
                continue;
            }
            let ch = self.text[self.pos..].chars().next().unwrap_or('\u{fffd}');
            local.push(ch);
            self.pos += ch.len_utf8();
        }
        match self.prefixes.get(&prefix) {
            Some(ns) => Ok(format!("{ns}{local}")),
            None => {
                self.pos = start;
                self.err(&trf!("préfixe « {prefix}: » non déclaré", "prefix “{prefix}:” not declared"))
            }
        }
    }

    fn literal(&mut self) -> Result<Term, String> {
        let q = self.peek().unwrap_or(b'"');
        let long = self.peek_at(1) == Some(q) && self.peek_at(2) == Some(q);
        self.pos += if long { 3 } else { 1 };
        let mut value = String::new();
        loop {
            let Some(c) = self.peek() else { return self.err(tr!("littéral non refermé", "unclosed literal")) };
            if c == q {
                if !long {
                    self.pos += 1;
                    break;
                }
                if self.peek_at(1) == Some(q) && self.peek_at(2) == Some(q) {
                    // Les guillemets en trop avant la fermeture font partie du texte.
                    let mut n = 3;
                    while self.peek_at(n) == Some(q) && n < 5 {
                        n += 1;
                    }
                    for _ in 3..n {
                        value.push(q as char);
                    }
                    self.pos += n;
                    break;
                }
                value.push(q as char);
                self.pos += 1;
                continue;
            }
            if !long && (c == b'\n' || c == b'\r') {
                return self.err(tr!("saut de ligne dans un littéral court", "line break in a short literal"));
            }
            if c == b'\\' {
                self.pos += 1;
                let e = self.peek().ok_or_else(|| tr!("échappement tronqué", "truncated escape").to_string())?;
                match e {
                    b't' => value.push('\t'),
                    b'b' => value.push('\u{8}'),
                    b'n' => value.push('\n'),
                    b'r' => value.push('\r'),
                    b'f' => value.push('\u{c}'),
                    b'"' => value.push('"'),
                    b'\'' => value.push('\''),
                    b'\\' => value.push('\\'),
                    b'u' | b'U' => {
                        value.push(self.uchar()?);
                        continue;
                    }
                    other => return self.err(&trf!("échappement inconnu « \\{} »", "unknown escape “\\{}”", other as char)),
                }
                self.pos += 1;
                continue;
            }
            let ch = self.text[self.pos..].chars().next().unwrap_or('\u{fffd}');
            value.push(ch);
            self.pos += ch.len_utf8();
        }
        let (mut datatype, mut lang) = (None, None);
        if self.peek() == Some(b'@') {
            self.pos += 1;
            let start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'-') {
                self.pos += 1;
            }
            lang = Some(self.text[start..self.pos].to_string());
        } else if self.starts("^^") {
            self.pos += 2;
            datatype = Some(if self.peek() == Some(b'<') { self.iriref()? } else { self.prefixed_name()? });
        }
        Ok(Term::Literal { value, datatype, lang })
    }

    fn number(&mut self) -> Result<Term, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.pos += 1;
        }
        let digits = |p: &mut Self| {
            let s = p.pos;
            while p.peek().is_some_and(|c| c.is_ascii_digit()) {
                p.pos += 1;
            }
            p.pos > s
        };
        let int = digits(self);
        let mut kind = "integer";
        if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
            digits(self);
            kind = "decimal";
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !digits(self) {
                return self.err(tr!("exposant sans chiffres", "exponent without digits"));
            }
            kind = "double";
        }
        if !int && kind == "integer" {
            return self.err(tr!("nombre attendu", "number expected"));
        }
        Ok(Term::Literal { value: self.text[start..self.pos].to_string(), datatype: Some(format!("{XSD}{kind}")), lang: None })
    }
}

/// Graphe RDF indexé par sujet.
#[derive(Default)]
pub struct Graph {
    pub triples: Vec<Triple>,
    by_subject: HashMap<String, Vec<usize>>,
    by_object: HashMap<String, Vec<usize>>,
}

fn term_key(t: &Term) -> String {
    match t {
        Term::Iri(s) => format!("<{s}>"),
        Term::Blank(s) => s.clone(),
        Term::Literal { value, datatype, lang } => format!("\"{value}\"^^{}@{}", datatype.as_deref().unwrap_or(""), lang.as_deref().unwrap_or("")),
    }
}

impl Graph {
    /// Ajoute les énoncés d'un document. Un même énoncé écrit par deux
    /// volumes (image répartie) n'est gardé qu'une fois.
    pub fn extend(&mut self, triples: Vec<Triple>) {
        let merging = !self.triples.is_empty();
        let mut seen = std::collections::HashSet::new();
        if merging {
            for t in &self.triples {
                seen.insert((term_key(&t.s), t.p.clone(), term_key(&t.o)));
            }
        }
        for t in triples {
            if merging && !seen.insert((term_key(&t.s), t.p.clone(), term_key(&t.o))) {
                continue;
            }
            let i = self.triples.len();
            if let Some(k) = t.s.key() {
                self.by_subject.entry(k.to_string()).or_default().push(i);
            }
            if let Some(k) = t.o.key() {
                self.by_object.entry(k.to_string()).or_default().push(i);
            }
            self.triples.push(t);
        }
    }

    /// Valeurs de `pred` pour `subject`, dans l'ordre du document.
    pub fn objects<'g>(&'g self, subject: &str, pred: &str) -> impl Iterator<Item = &'g Term> + 'g {
        let pred = pred.to_string();
        self.by_subject.get(subject).into_iter().flatten().map(|&i| &self.triples[i]).filter(move |t| t.p == pred).map(|t| &t.o)
    }

    /// Toutes les propriétés de `subject`.
    pub fn properties<'g>(&'g self, subject: &str) -> impl Iterator<Item = (&'g str, &'g Term)> + 'g {
        self.by_subject.get(subject).into_iter().flatten().map(|&i| (self.triples[i].p.as_str(), &self.triples[i].o))
    }

    /// Sujets qui ont `object` (IRI ou nœud) pour valeur de `pred`.
    pub fn subjects<'g>(&'g self, pred: &str, object: &str) -> impl Iterator<Item = &'g str> + 'g {
        let pred = pred.to_string();
        self.by_object.get(object).into_iter().flatten().map(|&i| &self.triples[i]).filter(move |t| t.p == pred).filter_map(|t| t.s.key())
    }

    /// Tous les sujets, dans l'ordre de première apparition.
    pub fn all_subjects(&self) -> Vec<&str> {
        let mut seen = std::collections::HashSet::new();
        self.triples.iter().filter_map(|t| t.s.key()).filter(|k| seen.insert(*k)).collect()
    }

    pub fn has_subject(&self, s: &str) -> bool {
        self.by_subject.contains_key(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Vec<Triple> {
        parse(text, 0).unwrap()
    }

    #[test]
    fn evimetry_prefixe_vide_et_types() {
        let t = one(
            "@prefix :      <aff4://685e> .\n@prefix aff4:  <http://aff4.org/Schema#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
             <aff4://s>\n        a                    aff4:ImageStream ;\n        aff4:size  \"3964928\"^^xsd:long ;\n        aff4:stored  : ;\n\
             aff4:hash \"ab\"^^aff4:SHA1 , \"cd\"^^aff4:MD5 .\n:       a  aff4:ZipVolume ;\n        aff4:stored \"x.aff4\" .\n",
        );
        assert_eq!(t[0].p, RDF_TYPE);
        assert_eq!(t[0].o, Term::Iri("http://aff4.org/Schema#ImageStream".into()));
        assert_eq!(t[1].o.literal(), Some("3964928"));
        assert_eq!(t[1].o.datatype(), Some("http://www.w3.org/2001/XMLSchema#long"));
        assert_eq!(t[2].o, Term::Iri("aff4://685e".into()));
        assert_eq!(t[3].o.datatype(), Some("http://aff4.org/Schema#SHA1"));
        assert_eq!(t[4].o.literal(), Some("cd"));
        assert_eq!(t[5].s, Term::Iri("aff4://685e".into()));
        assert_eq!(t.len(), 7);
    }

    #[test]
    fn rdflib_virgules_collees_et_entiers_nus() {
        let t = one(
            "@prefix aff4: <http://aff4.org/Schema#> .\n<aff4://v//a b> a aff4:FileImage,\n        aff4:Image ;\n    aff4:hash \"75d8\"^^aff4:MD5,\n        \"9ae1\"^^aff4:SHA1 ;\n    aff4:size 8688 ;\n    aff4:originalFileName \"./x/ネコ \\\"q\\\".txt\"^^<http://www.w3.org/2001/XMLSchema#string> .",
        );
        assert_eq!(t.len(), 6);
        assert_eq!(t[4].o.literal(), Some("8688"));
        assert_eq!(t[5].o.literal(), Some("./x/ネコ \"q\".txt"));
    }

    #[test]
    fn noeuds_anonymes_collections_et_longs() {
        let t = one(
            "PREFIX ex: <http://e/>\n# commentaire\n[ ex:p 1 ; ex:q [ ex:r \"\"\"ligne\n\"suite\"\"\"\"\" ] ] ex:s ( 1 2.5 -3e2 true ) .\n_:x ex:t 'c\\u00e9' .",
        );
        let long = t.iter().find(|x| x.p == "http://e/r").unwrap();
        assert_eq!(long.o.literal(), Some("ligne\n\"suite\"\""));
        assert!(t.iter().any(|x| x.p == format!("{RDF}first") && x.o.literal() == Some("-3e2")));
        assert!(t.iter().any(|x| x.o.literal() == Some("cé")));
    }

    #[test]
    fn nom_local_avec_point_et_deux_points() {
        let t = one("@prefix a: <http://a#> . a:x.y a:p a:b:c. a:z a:p a:q .");
        assert_eq!(t[0].s, Term::Iri("http://a#x.y".into()));
        assert_eq!(t[0].o, Term::Iri("http://a#b:c".into()));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn erreurs_signalees() {
        assert!(parse("<a> <b> \"x .", 0).is_err());
        assert!(parse("inconnu:a <b> <c> .", 0).is_err());
        assert!(parse("<a> <b> <c>", 0).is_err());
        let deep = format!("<a> <b> {} .", "[ <p> ".repeat(200));
        assert!(parse(&deep, 0).is_err());
    }

    #[test]
    fn base_relative() {
        let t = one("@base <aff4://v/> . <x> <y> <#z> .");
        assert_eq!(t[0].s, Term::Iri("aff4://v/x".into()));
        assert_eq!(t[0].o, Term::Iri("aff4://v/#z".into()));
    }
}

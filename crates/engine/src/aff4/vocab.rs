//! Vocabulaire AFF4 : le standard (`http://aff4.org/Schema#`) et celui des
//! images antérieures au standard (Evimetry 1.x-2.1, `http://afflib.org/2009/aff4#`).
//! Selon l'outil, une même notion porte plusieurs noms (`chunkSize`,
//! `chunk_size`…) : les fonctions d'accès essaient chacun, dans les deux
//! espaces de noms.

use super::turtle::{Graph, Term, RDF_TYPE};

pub const AFF4: &str = "http://aff4.org/Schema#";
pub const LEGACY: &str = "http://afflib.org/2009/aff4#";

/// Nom local d'une IRI du vocabulaire AFF4 (l'un ou l'autre espace de noms).
pub fn local(iri: &str) -> Option<&str> {
    iri.strip_prefix(AFF4).or_else(|| iri.strip_prefix(LEGACY))
}

/// Premières valeurs trouvées pour l'un des `names`, dans l'ordre donné.
pub fn get<'g>(g: &'g Graph, s: &str, names: &[&str]) -> Option<&'g Term> {
    for n in names {
        for ns in [AFF4, LEGACY] {
            let p = format!("{ns}{n}");
            if let Some(t) = g.objects(s, &p).next() {
                return Some(t);
            }
        }
    }
    None
}

/// Toutes les valeurs de l'un des `names` (les deux espaces de noms).
pub fn get_all<'g>(g: &'g Graph, s: &str, names: &[&str]) -> Vec<&'g Term> {
    let mut out = Vec::new();
    for n in names {
        for ns in [AFF4, LEGACY] {
            let p = format!("{ns}{n}");
            out.extend(g.objects(s, &p));
        }
    }
    out
}

/// Valeur entière (littéral `"123"^^xsd:long`, ou entier nu).
pub fn get_u64(g: &Graph, s: &str, names: &[&str]) -> Option<u64> {
    get(g, s, names).and_then(|t| t.literal()).and_then(|v| v.trim().parse().ok())
}

pub fn get_iri<'g>(g: &'g Graph, s: &str, names: &[&str]) -> Option<&'g str> {
    get(g, s, names).and_then(Term::iri)
}

pub fn get_text<'g>(g: &'g Graph, s: &str, names: &[&str]) -> Option<&'g str> {
    get(g, s, names).and_then(Term::literal)
}

/// Types AFF4 du nœud, par leur nom local (`ImageStream`, `map`, `Image`…).
pub fn types<'g>(g: &'g Graph, s: &str) -> Vec<&'g str> {
    g.objects(s, RDF_TYPE).filter_map(Term::iri).filter_map(local).collect()
}

pub fn has_type(g: &Graph, s: &str, names: &[&str]) -> bool {
    types(g, s).iter().any(|t| names.contains(t))
}

/// Sujets d'un des types donnés, dans l'ordre du document.
pub fn of_type<'g>(g: &'g Graph, names: &[&str]) -> Vec<&'g str> {
    let mut out: Vec<&str> = Vec::new();
    for n in names {
        for ns in [AFF4, LEGACY] {
            for s in g.subjects(RDF_TYPE, &format!("{ns}{n}")) {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// Algorithmes d'empreinte du standard, dans l'ordre où l'arbre d'empreintes
/// les concatène (`hashOrderingMap` de pyaff4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake2b,
}

impl Algo {
    /// D'après le type d'un littéral (`aff4:SHA512`, `aff4:blockMapHashSHA512`).
    pub fn from_datatype(dt: &str) -> Option<Algo> {
        let name = local(dt).unwrap_or(dt);
        let name = name.strip_prefix("blockMapHash").unwrap_or(name);
        Algo::from_name(name)
    }
    /// D'après un nom court (`md5`, `SHA-1`, `blake2b`…).
    pub fn from_name(name: &str) -> Option<Algo> {
        match name.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "md5" => Some(Algo::Md5),
            "sha1" => Some(Algo::Sha1),
            "sha256" => Some(Algo::Sha256),
            "sha512" => Some(Algo::Sha512),
            "blake2b" | "blake2b512" => Some(Algo::Blake2b),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Algo::Md5 => "MD5",
            Algo::Sha1 => "SHA1",
            Algo::Sha256 => "SHA256",
            Algo::Sha512 => "SHA512",
            Algo::Blake2b => "BLAKE2B",
        }
    }
    /// Nom court des segments d'empreintes par bloc (`00000000.blockHash.md5`).
    pub fn short(self) -> &'static str {
        match self {
            Algo::Md5 => "md5",
            Algo::Sha1 => "sha1",
            Algo::Sha256 => "sha256",
            Algo::Sha512 => "sha512",
            Algo::Blake2b => "blake2b",
        }
    }
    /// Longueur de l'empreinte, en octets.
    pub fn digest_len(self) -> usize {
        match self {
            Algo::Md5 => 16,
            Algo::Sha1 => 20,
            Algo::Sha256 => 32,
            Algo::Sha512 | Algo::Blake2b => 64,
        }
    }
    pub fn hasher(self) -> Hasher {
        use sha2::Digest;
        match self {
            Algo::Md5 => Hasher::Md5(md5::Md5::new()),
            Algo::Sha1 => Hasher::Sha1(sha1::Sha1::new()),
            Algo::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Algo::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
            Algo::Blake2b => Hasher::Blake2b(blake2::Blake2b512::new()),
        }
    }
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(data);
        h.finish()
    }
}

#[derive(Clone)]
pub enum Hasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Blake2b(blake2::Blake2b512),
}

impl Hasher {
    pub fn update(&mut self, b: &[u8]) {
        use sha2::Digest;
        match self {
            Hasher::Md5(h) => h.update(b),
            Hasher::Sha1(h) => h.update(b),
            Hasher::Sha256(h) => h.update(b),
            Hasher::Sha512(h) => h.update(b),
            Hasher::Blake2b(h) => h.update(b),
        }
    }
    pub fn finish(self) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Hasher::Md5(h) => h.finalize().to_vec(),
            Hasher::Sha1(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
            Hasher::Blake2b(h) => h.finalize().to_vec(),
        }
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Empreinte stockée : (algorithme, valeur en hexadécimal minuscule).
pub fn hashes(g: &Graph, s: &str, names: &[&str]) -> Vec<(Algo, String)> {
    get_all(g, s, names)
        .into_iter()
        .filter_map(|t| {
            let algo = Algo::from_datatype(t.datatype()?)?;
            let v = t.literal()?.trim().to_ascii_lowercase();
            (v.len() == 2 * algo.digest_len() && v.bytes().all(|c| c.is_ascii_hexdigit())).then_some((algo, v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_vecteur_rfc7693() {
        // RFC 7693, annexe A : BLAKE2b-512("abc").
        assert_eq!(
            hex(&Algo::Blake2b.digest(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn algorithmes_par_type() {
        assert_eq!(Algo::from_datatype("http://aff4.org/Schema#blockMapHashSHA512"), Some(Algo::Sha512));
        assert_eq!(Algo::from_datatype("http://afflib.org/2009/aff4#MD5"), Some(Algo::Md5));
        assert_eq!(Algo::from_datatype("http://aff4.org/Schema#Blake2b"), Some(Algo::Blake2b));
        assert_eq!(Algo::from_name("sha1"), Some(Algo::Sha1));
        assert!(Algo::Md5 < Algo::Sha1 && Algo::Sha512 < Algo::Blake2b);
    }
}

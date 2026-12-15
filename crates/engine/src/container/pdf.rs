//! Documents PDF : leurs images et leurs pièces jointes.
//!
//! Le fichier est parcouru objet par objet (« N G obj »), sans se fier à la
//! table des renvois : un PDF abîmé se lit encore, et les anciennes
//! révisions d'un document enregistré par ajouts successifs sont retrouvées
//! (une image remplacée ou retirée y reste souvent). Les objets rangés dans
//! des flux d'objets sont lus aussi.
//!
//! Chaque image (XObject `/Subtype /Image`) devient un objet enfant sous
//! « Images », nommé d'après son numéro d'objet :
//!  - JPEG (DCTDecode) et JPEG 2000 (JPXDecode) : tels quels, extraits du
//!    fichier, sans copie ;
//!  - fax (CCITT), pixels compressés (Flate, LZW, RunLength) ou bruts : un
//!    en-tête TIFF (ou PNG pour Flate avec prédicteur PNG) est posé devant
//!    les octets d'origine, qui ne sont ni décodés ni recompressés. Les
//!    couleurs (gris, RVB, CMJN, palette) sont décrites telles quelles ;
//!  - en dernier recours (filtres enchaînés), les pixels sont décodés dans
//!    un PNG (ou, pour le CMJN, un TIFF) non compressé.
//!
//! Les masques de transparence (`/SMask`, `/Mask`) sont des images à part,
//! marquées « masque ». JBIG2 et les espaces de couleur Lab ou DeviceN ne
//! sont pas pris en charge : c'est noté.
//!
//! Les pièces jointes (`/EmbeddedFile`) deviennent des enfants sous « Pièces
//! jointes », sous leur nom et avec leurs dates quand le PDF les donne.
//!
//! Un PDF chiffré avec le gestionnaire standard sans mot de passe
//! d'ouverture (cas courant : restrictions d'impression ou de copie) est
//! déchiffré à la lecture (RC4, AES-128, AES-256). Avec un mot de passe,
//! rien n'est extrait, et c'est noté.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use sha2::Digest;

use super::sniff::{embedded_type, ext_of, read_parent, Assembled, PEEK};
use super::{decoded_len, Child, ChildData, ChildSource, Codec, Listing, SrcRead, ENTRY_MAX, MAX_CHILDREN};
use crate::catalog::Volume;
use crate::source::{read_vec, ImageSource};

// ------------------------------------------------------------------ objets

#[derive(Clone, Debug, PartialEq)]
enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(String),
    Str(Vec<u8>),
    Arr(Vec<Obj>),
    Dict(Vec<(String, Obj)>),
    Ref(u32, u16),
}

impl Obj {
    fn get(&self, k: &str) -> Option<&Obj> {
        match self {
            Obj::Dict(d) => d.iter().rev().find(|e| e.0 == k).map(|e| &e.1),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Obj::Int(i) => Some(*i),
            Obj::Real(r) if r.is_finite() => Some(*r as i64),
            _ => None,
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Obj::Int(i) => Some(*i as f64),
            Obj::Real(r) => Some(*r),
            _ => None,
        }
    }
    fn name(&self) -> Option<&str> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
}

fn is_ws(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delim(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

/// Lecture des objets PDF dans un tampon. `short` passe à vrai si la lecture
/// a buté sur la fin du tampon : il faut alors relire plus large.
struct Lexer<'a> {
    b: &'a [u8],
    p: usize,
    short: bool,
}

impl Lexer<'_> {
    fn at(&mut self, i: usize) -> Option<u8> {
        let c = self.b.get(i).copied();
        if c.is_none() {
            self.short = true;
        }
        c
    }

    fn ws(&mut self) {
        while let Some(&c) = self.b.get(self.p) {
            if is_ws(c) {
                self.p += 1;
            } else if c == b'%' {
                while self.b.get(self.p).is_some_and(|&c| c != b'\n' && c != b'\r') {
                    self.p += 1;
                }
            } else {
                break;
            }
        }
    }

    fn value(&mut self, depth: u32) -> Option<Obj> {
        if depth > 64 {
            return None;
        }
        self.ws();
        match self.at(self.p)? {
            b'/' => Some(Obj::Name(self.name())),
            b'(' => self.literal().map(Obj::Str),
            b'<' if self.at(self.p + 1)? == b'<' => self.dict(depth),
            b'<' => self.hex().map(Obj::Str),
            b'[' => {
                self.p += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.at(self.p)? == b']' {
                        self.p += 1;
                        return Some(Obj::Arr(v));
                    }
                    v.push(self.value(depth + 1)?);
                    if v.len() > 1 << 20 {
                        return None;
                    }
                }
            }
            b'0'..=b'9' | b'+' | b'-' | b'.' => self.number(),
            _ => {
                let start = self.p;
                while self.b.get(self.p).is_some_and(u8::is_ascii_alphabetic) {
                    self.p += 1;
                }
                match &self.b[start..self.p] {
                    b"true" => Some(Obj::Bool(true)),
                    b"false" => Some(Obj::Bool(false)),
                    b"null" => Some(Obj::Null),
                    _ => None,
                }
            }
        }
    }

    fn dict(&mut self, depth: u32) -> Option<Obj> {
        self.p += 2;
        let mut d = Vec::new();
        loop {
            self.ws();
            match self.at(self.p)? {
                b'>' => {
                    if self.at(self.p + 1)? != b'>' {
                        return None;
                    }
                    self.p += 2;
                    return Some(Obj::Dict(d));
                }
                b'/' => {
                    let k = self.name();
                    let v = self.value(depth + 1)?;
                    d.push((k, v));
                    if d.len() > 1 << 16 {
                        return None;
                    }
                }
                _ => return None,
            }
        }
    }

    fn name(&mut self) -> String {
        self.p += 1;
        let mut out = Vec::new();
        while let Some(&c) = self.b.get(self.p) {
            if is_ws(c) || is_delim(c) {
                break;
            }
            if c == b'#' {
                let h = self.b.get(self.p + 1..self.p + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    self.p += 3;
                    continue;
                }
            }
            out.push(c);
            self.p += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn literal(&mut self) -> Option<Vec<u8>> {
        self.p += 1;
        let (mut out, mut depth) = (Vec::new(), 1);
        loop {
            let c = self.at(self.p)?;
            self.p += 1;
            match c {
                b'\\' => {
                    let e = self.at(self.p)?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.b.get(self.p) {
                                    Some(&d @ b'0'..=b'7') => {
                                        v = v * 8 + (d - b'0') as u32;
                                        self.p += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push(v as u8);
                        }
                        b'\r' => {
                            if self.b.get(self.p) == Some(&b'\n') {
                                self.p += 1;
                            }
                        }
                        b'\n' => {}
                        other => out.push(other),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(c);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(out);
                    }
                    out.push(c);
                }
                _ => out.push(c),
            }
            if out.len() > 64 << 20 {
                return None;
            }
        }
    }

    fn hex(&mut self) -> Option<Vec<u8>> {
        self.p += 1;
        let (mut out, mut high) = (Vec::new(), None::<u8>);
        loop {
            let c = self.at(self.p)?;
            self.p += 1;
            if c == b'>' {
                if let Some(h) = high {
                    out.push(h << 4);
                }
                return Some(out);
            }
            if let Some(v) = (c as char).to_digit(16) {
                match high.take() {
                    Some(h) => out.push(h << 4 | v as u8),
                    None => high = Some(v as u8),
                }
            }
        }
    }

    fn number(&mut self) -> Option<Obj> {
        let start = self.p;
        if matches!(self.b.get(self.p), Some(b'+' | b'-')) {
            self.p += 1;
        }
        while self.b.get(self.p).is_some_and(|c| c.is_ascii_digit() || *c == b'.') {
            self.p += 1;
        }
        if self.p == self.b.len() {
            self.short = true;
        }
        let text = std::str::from_utf8(&self.b[start..self.p]).ok()?;
        if text.contains('.') {
            return text.parse::<f64>().ok().map(Obj::Real).or(Some(Obj::Real(0.0)));
        }
        let n: i64 = text.parse().ok()?;
        // « N G R » : une référence.
        if n >= 0 && n <= u32::MAX as i64 {
            let save = self.p;
            self.ws();
            let g0 = self.p;
            while self.b.get(self.p).is_some_and(u8::is_ascii_digit) {
                self.p += 1;
            }
            if self.p > g0 && self.p - g0 <= 5 {
                let gen: u32 = std::str::from_utf8(&self.b[g0..self.p]).ok()?.parse().ok()?;
                self.ws();
                if self.b.get(self.p) == Some(&b'R') && self.b.get(self.p + 1).is_none_or(|&c| is_ws(c) || is_delim(c)) {
                    self.p += 1;
                    return Some(Obj::Ref(n as u32, gen.min(65535) as u16));
                }
            }
            if self.p >= self.b.len() {
                self.short = true;
            }
            self.p = save;
        }
        Some(Obj::Int(n))
    }
}

// --------------------------------------------------------------- filtres

#[derive(Clone, Debug, PartialEq)]
enum Filter {
    Flate,
    Lzw,
    AsciiHex,
    Ascii85,
    RunLength,
    Dct,
    Jpx,
    Jbig2,
    Ccitt,
    Other(String),
}

fn filter_of(name: &str) -> Filter {
    match name {
        "FlateDecode" | "Fl" => Filter::Flate,
        "LZWDecode" | "LZW" => Filter::Lzw,
        "ASCIIHexDecode" | "AHx" => Filter::AsciiHex,
        "ASCII85Decode" | "A85" => Filter::Ascii85,
        "RunLengthDecode" | "RL" => Filter::RunLength,
        "DCTDecode" | "DCT" => Filter::Dct,
        "JPXDecode" => Filter::Jpx,
        "JBIG2Decode" => Filter::Jbig2,
        "CCITTFaxDecode" | "CCF" => Filter::Ccitt,
        other => Filter::Other(other.to_string()),
    }
}

fn parm(p: &Obj, k: &str, default: i64) -> i64 {
    p.get(k).and_then(Obj::int).unwrap_or(default)
}

/// Annule un prédicteur (TIFF 2 ou PNG 10 à 15) sur des données décodées.
fn unpredict(data: Vec<u8>, p: &Obj) -> Vec<u8> {
    let predictor = parm(p, "Predictor", 1);
    if predictor < 2 {
        return data;
    }
    let colors = parm(p, "Colors", 1).clamp(1, 32) as usize;
    let bpc = parm(p, "BitsPerComponent", 8).clamp(1, 16) as usize;
    let columns = parm(p, "Columns", 1).clamp(1, 1 << 20) as usize;
    let row = (colors * bpc * columns).div_ceil(8);
    let bpp = (colors * bpc).div_ceil(8).max(1);
    if predictor == 2 {
        let mut d = data;
        if bpc == 8 {
            for r in d.chunks_mut(row) {
                for i in colors..r.len() {
                    r[i] = r[i].wrapping_add(r[i - colors]);
                }
            }
        } else if bpc == 16 {
            for r in d.chunks_mut(row) {
                for i in (colors * 2..r.len().saturating_sub(1)).step_by(2) {
                    let v = u16::from_be_bytes([r[i], r[i + 1]]).wrapping_add(u16::from_be_bytes([r[i - colors * 2], r[i - colors * 2 + 1]]));
                    r[i..i + 2].copy_from_slice(&v.to_be_bytes());
                }
            }
        }
        return d;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; row];
    for chunk in data.chunks(row + 1) {
        if chunk.len() < 2 {
            break;
        }
        let (kind, src) = (chunk[0], &chunk[1..]);
        let mut cur = vec![0u8; row];
        cur[..src.len()].copy_from_slice(src);
        for i in 0..row {
            let a = if i >= bpp { cur[i - bpp] as i32 } else { 0 };
            let b = prev[i] as i32;
            let c = if i >= bpp { prev[i - bpp] as i32 } else { 0 };
            let add = match kind {
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => {
                    let p = a + b - c;
                    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => 0,
            };
            cur[i] = cur[i].wrapping_add(add as u8);
        }
        out.extend_from_slice(&cur);
        prev = cur;
    }
    out
}

fn lzw(data: &[u8], early: bool, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut dict: Vec<Vec<u8>> = (0..258u16).map(|i| if i < 256 { vec![i as u8] } else { Vec::new() }).collect();
    let (mut width, mut prev, mut acc, mut bits, mut pos) = (9u32, None::<usize>, 0u32, 0u32, 0usize);
    loop {
        while bits < width {
            let Some(&c) = data.get(pos) else { return out };
            acc = (acc << 8) | c as u32;
            bits += 8;
            pos += 1;
        }
        let code = ((acc >> (bits - width)) & ((1 << width) - 1)) as usize;
        bits -= width;
        if code == 256 {
            dict.truncate(258);
            width = 9;
            prev = None;
            continue;
        }
        if code == 257 {
            return out;
        }
        let entry = match (code < dict.len(), prev) {
            (true, _) => dict[code].clone(),
            (false, Some(p)) if code == dict.len() => {
                let mut e = dict[p].clone();
                e.push(dict[p][0]);
                e
            }
            _ => return out,
        };
        out.extend_from_slice(&entry);
        if out.len() > limit {
            return out;
        }
        if let Some(p) = prev {
            if dict.len() < 4096 {
                let mut e = dict[p].clone();
                e.push(entry[0]);
                dict.push(e);
            }
        }
        prev = Some(code);
        let next = dict.len() + usize::from(early);
        width = if next >= 2048 {
            12
        } else if next >= 1024 {
            11
        } else if next >= 512 {
            10
        } else {
            9
        };
    }
}

fn ascii85(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut group, mut n) = (0u64, 0usize);
    let start = if data.starts_with(b"<~") { 2 } else { 0 };
    for &c in &data[start..] {
        match c {
            b'~' => break,
            b'z' if n == 0 => out.extend([0u8; 4]),
            b'!'..=b'u' => {
                group = group * 85 + (c - b'!') as u64;
                n += 1;
                if n == 5 {
                    out.extend((group as u32).to_be_bytes());
                    group = 0;
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        for _ in n..5 {
            group = group * 85 + 84;
        }
        out.extend(&(group as u32).to_be_bytes()[..n - 1]);
    }
    out
}

fn run_length(data: &[u8], limit: usize) -> Vec<u8> {
    let (mut out, mut i) = (Vec::new(), 0usize);
    while i < data.len() && out.len() < limit {
        let n = data[i] as usize;
        i += 1;
        match n {
            0..=127 => {
                out.extend_from_slice(&data[i.min(data.len())..(i + n + 1).min(data.len())]);
                i += n + 1;
            }
            128 => break,
            _ => {
                if let Some(&b) = data.get(i) {
                    out.extend(std::iter::repeat_n(b, 257 - n));
                }
                i += 1;
            }
        }
    }
    out
}

/// Applique un filtre de décodage ; `None` pour ceux qui ne se décodent pas ici (images).
fn decode(f: &Filter, p: &Obj, data: Vec<u8>, limit: u64) -> Option<Vec<u8>> {
    let limit = limit.min(4 * ENTRY_MAX) as usize;
    let out = match f {
        Filter::Flate => {
            let mut out = Vec::new();
            let _ = flate2::read::ZlibDecoder::new(&data[..]).take(limit as u64 + 1).read_to_end(&mut out);
            if out.is_empty() {
                let _ = flate2::read::DeflateDecoder::new(&data[..]).take(limit as u64 + 1).read_to_end(&mut out);
            }
            unpredict(out, p)
        }
        Filter::Lzw => unpredict(lzw(&data, parm(p, "EarlyChange", 1) != 0, limit), p),
        Filter::AsciiHex => {
            let end = data.iter().position(|&c| c == b'>').unwrap_or(data.len());
            let mut lx = Lexer { b: b"", p: 0, short: false };
            let mut wrapped = vec![b'<'];
            wrapped.extend_from_slice(&data[..end]);
            wrapped.push(b'>');
            lx.b = &wrapped;
            lx.hex().unwrap_or_default()
        }
        Filter::Ascii85 => ascii85(&data),
        Filter::RunLength => run_length(&data, limit),
        _ => return None,
    };
    Some(out)
}

// -------------------------------------------------------------- chiffrement

#[derive(Clone, Copy, PartialEq, Debug)]
enum Method {
    Identity,
    Rc4,
    Aes128,
    Aes256,
}

struct Crypt {
    key: Vec<u8>,
    stm: Method,
    strf: Method,
    /// AES-256 : la clé du fichier sert telle quelle, sans dérivation par objet.
    v5: bool,
}

const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F,
    0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|&b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

fn cbc_decrypt<C: BlockDecrypt>(c: &C, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv[..16]);
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut b = GenericArray::clone_from_slice(block);
        c.decrypt_block(&mut b);
        out.extend(b.iter().zip(prev).map(|(x, y)| x ^ y));
        prev.copy_from_slice(block);
    }
    out
}

fn cbc_encrypt128(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let c = Aes128::new(GenericArray::from_slice(&key[..16]));
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv[..16]);
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut b = GenericArray::clone_from_slice(block);
        for (x, y) in b.iter_mut().zip(prev) {
            *x ^= y;
        }
        c.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    out
}

/// Empreinte de mot de passe des PDF chiffrés en AES-256 (révision 6, algorithme 2.B).
fn hash_r6(pw: &[u8], salt: &[u8], udata: &[u8]) -> Vec<u8> {
    let mut k = sha2::Sha256::new().chain_update(pw).chain_update(salt).chain_update(udata).finalize().to_vec();
    let mut round = 0u32;
    loop {
        let mut k1 = Vec::with_capacity(64 * (pw.len() + k.len() + udata.len()));
        for _ in 0..64 {
            k1.extend_from_slice(pw);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(udata);
        }
        let e = cbc_encrypt128(&k[..16], &k[16..32], &k1);
        let m = e[..16].iter().map(|&b| b as u32).sum::<u32>() % 3;
        k = match m {
            0 => sha2::Sha256::digest(&e).to_vec(),
            1 => sha2::Sha384::digest(&e).to_vec(),
            _ => sha2::Sha512::digest(&e).to_vec(),
        };
        round += 1;
        if round >= 64 && (*e.last().unwrap_or(&0) as u32) <= round - 32 {
            break;
        }
        if round > 2048 {
            break;
        }
    }
    k.truncate(32);
    k
}

impl Crypt {
    /// Clé du fichier pour le mot de passe d'ouverture vide ; `Err` si un mot de passe est exigé.
    fn open(enc: &Obj, id0: &[u8]) -> Result<Crypt, String> {
        if enc.get("Filter").and_then(Obj::name) != Some("Standard") {
            return Err(tr!("chiffrement non standard (certificat ou module tiers) : images non extraites", "non-standard encryption (certificate or third-party module): images not extracted").into());
        }
        let v = enc.get("V").and_then(Obj::int).unwrap_or(0);
        let r = enc.get("R").and_then(Obj::int).unwrap_or(2);
        let bytes = |k: &str| match enc.get(k) {
            Some(Obj::Str(s)) => s.clone(),
            _ => Vec::new(),
        };
        let (o, u) = (bytes("O"), bytes("U"));
        let method = |filter: &str| -> Method {
            if v < 4 {
                return Method::Rc4;
            }
            let name = enc.get(filter).and_then(Obj::name).unwrap_or("Identity");
            if name == "Identity" {
                return Method::Identity;
            }
            match enc.get("CF").and_then(|cf| cf.get(name)).and_then(|f| f.get("CFM")).and_then(Obj::name) {
                Some("AESV2") => Method::Aes128,
                Some("AESV3") => Method::Aes256,
                Some("None") => Method::Identity,
                _ => Method::Rc4,
            }
        };
        let (stm, strf) = (method("StmF"), method("StrF"));
        if v >= 5 {
            if u.len() < 48 {
                return Err(tr!("dictionnaire de chiffrement incohérent", "inconsistent encryption dictionary").into());
            }
            let hash = |salt: &[u8]| if r >= 6 { hash_r6(b"", salt, &[]) } else { sha2::Sha256::digest(salt).to_vec() };
            if hash(&u[32..40]) != u[..32] {
                return Err(tr!("PDF protégé par un mot de passe d'ouverture : images non extraites", "PDF protected by an opening password: images not extracted").into());
            }
            let ue = bytes("UE");
            if ue.len() < 32 {
                return Err(tr!("dictionnaire de chiffrement incohérent", "inconsistent encryption dictionary").into());
            }
            let ik = hash(&u[40..48]);
            let key = cbc_decrypt(&Aes256::new(GenericArray::from_slice(&ik)), &[0u8; 16], &ue[..32]);
            return Ok(Crypt { key, stm, strf, v5: true });
        }
        if o.len() < 32 || u.len() < 32 {
            return Err(tr!("dictionnaire de chiffrement incohérent", "inconsistent encryption dictionary").into());
        }
        let n = if r == 2 { 5 } else { (enc.get("Length").and_then(Obj::int).unwrap_or(40) / 8).clamp(5, 16) as usize };
        let p = enc.get("P").and_then(Obj::int).unwrap_or(0) as i32;
        let mut h = md5::Md5::new();
        h.update(PAD);
        h.update(&o[..32]);
        h.update(p.to_le_bytes());
        h.update(id0);
        if r >= 4 && enc.get("EncryptMetadata") == Some(&Obj::Bool(false)) {
            h.update([0xFF; 4]);
        }
        let mut key = h.finalize().to_vec();
        if r >= 3 {
            for _ in 0..50 {
                key = md5::Md5::digest(&key[..n]).to_vec();
            }
        }
        key.truncate(n);
        let ok = if r == 2 {
            rc4(&key, &PAD) == u[..32]
        } else {
            let mut x = rc4(&key, &md5::Md5::new().chain_update(PAD).chain_update(id0).finalize());
            for i in 1..=19u8 {
                let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
                x = rc4(&k, &x);
            }
            x[..16] == u[..16]
        };
        if !ok {
            return Err(tr!("PDF protégé par un mot de passe d'ouverture : images non extraites", "PDF protected by an opening password: images not extracted").into());
        }
        Ok(Crypt { key, stm, strf, v5: false })
    }

    fn object_key(&self, num: u32, gen: u16, aes: bool) -> Vec<u8> {
        if self.v5 {
            return self.key.clone();
        }
        let mut h = md5::Md5::new();
        h.update(&self.key);
        h.update(&num.to_le_bytes()[..3]);
        h.update(gen.to_le_bytes());
        if aes {
            h.update(b"sAlT");
        }
        let mut k = h.finalize().to_vec();
        k.truncate((self.key.len() + 5).min(16));
        k
    }

    fn decrypt(&self, method: Method, num: u32, gen: u16, data: &[u8]) -> Vec<u8> {
        match method {
            Method::Identity => data.to_vec(),
            Method::Rc4 => rc4(&self.object_key(num, gen, false), data),
            Method::Aes128 | Method::Aes256 => {
                if data.len() < 32 {
                    return Vec::new();
                }
                let key = self.object_key(num, gen, true);
                let body = &data[16..data.len() / 16 * 16];
                let mut out = if method == Method::Aes256 {
                    cbc_decrypt(&Aes256::new(GenericArray::from_slice(&key[..32.min(key.len())])), &data[..16], body)
                } else {
                    cbc_decrypt(&Aes128::new(GenericArray::from_slice(&key[..16])), &data[..16], body)
                };
                let pad = *out.last().unwrap_or(&0) as usize;
                if (1..=16).contains(&pad) && pad <= out.len() {
                    out.truncate(out.len() - pad);
                }
                out
            }
        }
    }

    /// Longueur en clair d'un flux chiffré de `len` octets, sans tout déchiffrer.
    fn plain_len(&self, method: Method, num: u32, gen: u16, src: &dyn ImageSource, start: u64, len: u64) -> u64 {
        match method {
            Method::Identity | Method::Rc4 => len,
            _ => {
                if len < 32 {
                    return 0;
                }
                let end = start + len / 16 * 16;
                let tail = read_vec(src, end - 32, 32).unwrap_or_default();
                if tail.len() < 32 {
                    return 0;
                }
                let key = self.object_key(num, gen, true);
                let last = if method == Method::Aes256 {
                    cbc_decrypt(&Aes256::new(GenericArray::from_slice(&key[..32.min(key.len())])), &tail[..16], &tail[16..])
                } else {
                    cbc_decrypt(&Aes128::new(GenericArray::from_slice(&key[..16])), &tail[..16], &tail[16..])
                };
                let pad = last[15] as u64;
                (len / 16 * 16 - 16).saturating_sub(if (1..=16).contains(&pad) { pad } else { 0 })
            }
        }
    }

    /// Déchiffre les chaînes d'un objet de premier niveau.
    fn strings(&self, o: &mut Obj, num: u32, gen: u16) {
        match o {
            Obj::Str(s) => *s = self.decrypt(self.strf, num, gen, s),
            Obj::Arr(v) => v.iter_mut().for_each(|x| self.strings(x, num, gen)),
            Obj::Dict(d) => d.iter_mut().for_each(|(_, x)| self.strings(x, num, gen)),
            _ => {}
        }
    }
}

// -------------------------------------------------------- lecteur d'enfants

/// Ce qui est posé autour des octets d'un flux pour en faire un fichier.
enum Wrap {
    Plain,
    Prefix(Vec<u8>),
    /// En-tête PNG (signature, IHDR, PLTE) : le flux devient le bloc IDAT.
    Png(Vec<u8>),
    /// Pixels décodés (`rows` lignes de `row` octets) rangés dans un PNG non
    /// compressé, de taille connue d'avance ; `invert` retourne les niveaux de gris.
    PngRaw { header: Vec<u8>, row: usize, rows: usize, invert: bool },
}

/// Taille du flux zlib non compressé (blocs « stockés ») de `len` octets.
fn stored_zlib_len(len: u64) -> u64 {
    2 + 5 * len.div_ceil(65535).max(1) + len + 4
}

/// PNG non compressé : chaque ligne précédée du filtre 0, en blocs zlib stockés.
fn png_raw(header: &[u8], data: &[u8], row: usize, rows: usize, invert: bool) -> Vec<u8> {
    let mut scan = Vec::with_capacity(rows * (row + 1));
    for y in 0..rows {
        scan.push(0);
        let line = data.get(y * row..).map(|d| &d[..d.len().min(row)]).unwrap_or(&[]);
        scan.extend(line.iter().map(|&b| if invert { !b } else { b }));
        scan.resize((y + 1) * (row + 1), if invert { 0xFF } else { 0 });
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = if scan.is_empty() { vec![&[][..]] } else { scan.chunks(65535).collect() };
    for (i, b) in blocks.iter().enumerate() {
        z.push(u8::from(i + 1 == blocks.len()));
        z.extend((b.len() as u16).to_le_bytes());
        z.extend((!(b.len() as u16)).to_le_bytes());
        z.extend_from_slice(b);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in scan.chunks(5552) {
        for &c in chunk {
            a += c as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    z.extend(((b << 16) | a).to_be_bytes());
    png_assemble(header, &z)
}

/// Enfant lu dans un flux du PDF : déchiffré si besoin, décodé par
/// `filters` (repli seulement), puis emballé. La taille est tenue exactement.
struct PdfData {
    start: u64,
    len: u64,
    crypt: Option<(Arc<Crypt>, Method, u32, u16)>,
    filters: Vec<(Filter, Obj)>,
    wrap: Wrap,
    size: u64,
}

impl PdfData {
    fn bytes(&self, raw: Vec<u8>) -> Vec<u8> {
        let mut data = match &self.crypt {
            Some((c, m, num, gen)) => c.decrypt(*m, *num, *gen, &raw),
            None => raw,
        };
        for (f, p) in &self.filters {
            data = decode(f, p, data, self.size).unwrap_or_default();
        }
        let mut out = match &self.wrap {
            Wrap::Plain => data,
            Wrap::Prefix(p) => {
                let mut out = p.clone();
                out.extend(data);
                out
            }
            Wrap::Png(h) => png_assemble(h, &data),
            Wrap::PngRaw { header, row, rows, invert } => png_raw(header, &data, *row, *rows, *invert),
        };
        out.resize(self.size as usize, 0);
        out
    }
}

impl ChildSource for PdfData {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        Ok(self.bytes(read_parent(parent, node, &[(self.start, self.len)], u64::MAX)?))
    }

    fn read_head(&self, parent: &Volume, node: u32, max: usize) -> Option<io::Result<Vec<u8>>> {
        // Fichier entier demandé (petit enfant), chiffré ou à décoder : tout est lu.
        if self.size <= max as u64 || self.crypt.is_some() || !self.filters.is_empty() {
            return Some(self.read_all(parent, node).map(|mut d| {
                d.truncate(max);
                d
            }));
        }
        let (pre, data) = match &self.wrap {
            Wrap::Plain => (Vec::new(), self.len),
            Wrap::Prefix(p) => (p.clone(), self.len),
            Wrap::Png(h) => {
                let mut pre = h.clone();
                pre.extend((self.len as u32).to_be_bytes());
                pre.extend(b"IDAT");
                (pre, self.len)
            }
            Wrap::PngRaw { .. } => return Some(self.read_all(parent, node).map(|mut d| {
                d.truncate(max);
                d
            })),
        };
        // Au-delà des données (somme de contrôle et fin du PNG) : tout est lu.
        if max as u64 >= pre.len() as u64 + data {
            return Some(self.read_all(parent, node).map(|mut d| {
                d.truncate(max);
                d
            }));
        }
        let want = (max.saturating_sub(pre.len()) as u64).min(data);
        Some(read_parent(parent, node, &[(self.start, want)], want).map(|d| {
            let mut out = pre;
            out.extend(d);
            out.truncate(max.min(self.size as usize));
            out
        }))
    }
}

fn png_chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut c = flate2::Crc::new();
    c.update(kind);
    c.update(data);
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend(c.sum().to_be_bytes());
    out
}

fn png_header(w: u32, h: u32, depth: u8, color: u8, palette: Option<&[[u8; 3]]>) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend(h.to_be_bytes());
    ihdr.extend([depth, color, 0, 0, 0]);
    out.extend(png_chunk(b"IHDR", &ihdr));
    if let Some(p) = palette {
        out.extend(png_chunk(b"PLTE", &p.iter().flatten().copied().collect::<Vec<u8>>()));
    }
    out
}

fn png_assemble(header: &[u8], idat: &[u8]) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend(png_chunk(b"IDAT", idat));
    out.extend(png_chunk(b"IEND", &[]));
    out
}

/// Description d'une image TIFF d'une seule bande, en ordre gros-boutiste
/// (celui des échantillons de 16 bits d'un PDF).
struct Tiff {
    w: u32,
    h: u32,
    bps: u16,
    spp: u16,
    photometric: u16,
    compression: u16,
    predictor: bool,
    t4: Option<u32>,
    t6: bool,
    colormap: Option<Vec<u16>>,
}

/// Entrée de répertoire TIFF : étiquette, type, nombre, valeur (4 octets) ou données rangées à part.
type TiffEntry = (u16, u16, u32, Result<[u8; 4], Vec<u8>>);

/// En-tête et répertoire TIFF ; la bande de `strip` octets suit immédiatement.
fn tiff_prefix(t: &Tiff, strip: u64) -> Vec<u8> {
    let short = |v: u16| -> [u8; 4] {
        let b = v.to_be_bytes();
        [b[0], b[1], 0, 0]
    };
    let long = |v: u32| v.to_be_bytes();
    // (étiquette, type, nombre, valeur ou données hors répertoire)
    let mut entries: Vec<TiffEntry> = vec![(256, 4, 1, Ok(long(t.w))), (257, 4, 1, Ok(long(t.h)))];
    let bps: Vec<u8> = (0..t.spp).flat_map(|_| t.bps.to_be_bytes()).collect();
    entries.push((
        258,
        3,
        t.spp as u32,
        if bps.len() <= 4 {
            let mut v = [0u8; 4];
            v[..bps.len()].copy_from_slice(&bps);
            Ok(v)
        } else {
            Err(bps)
        },
    ));
    entries.push((259, 3, 1, Ok(short(t.compression))));
    entries.push((262, 3, 1, Ok(short(t.photometric))));
    entries.push((273, 4, 1, Ok([0; 4]))); // position de la bande, fixée plus bas
    entries.push((277, 3, 1, Ok(short(t.spp))));
    entries.push((278, 4, 1, Ok(long(t.h))));
    entries.push((279, 4, 1, Ok(long(strip.min(u32::MAX as u64) as u32))));
    entries.push((284, 3, 1, Ok(short(1))));
    if let Some(o) = t.t4 {
        entries.push((292, 4, 1, Ok(long(o))));
    }
    if t.t6 {
        entries.push((293, 4, 1, Ok(long(0))));
    }
    if t.predictor {
        entries.push((317, 3, 1, Ok(short(2))));
    }
    if let Some(map) = &t.colormap {
        entries.push((320, 3, map.len() as u32, Err(map.iter().flat_map(|v| v.to_be_bytes()).collect())));
    }
    if t.photometric == 5 {
        entries.push((332, 3, 1, Ok(short(1))));
    }
    let ifd_len = 2 + 12 * entries.len() + 4;
    let extra: usize = entries.iter().map(|e| e.3.as_ref().err().map_or(0, |d| d.len().div_ceil(2) * 2)).sum();
    let total = 8 + ifd_len + extra;
    let mut out = b"MM\x00\x2A".to_vec();
    out.extend(8u32.to_be_bytes());
    out.extend((entries.len() as u16).to_be_bytes());
    let mut at = 8 + ifd_len;
    let mut tail = Vec::new();
    for (tag, kind, count, val) in &entries {
        out.extend(tag.to_be_bytes());
        out.extend(kind.to_be_bytes());
        out.extend(count.to_be_bytes());
        match val {
            Ok(_) if *tag == 273 => out.extend(long(total as u32)),
            Ok(v) => out.extend(v),
            Err(d) => {
                out.extend((at as u32).to_be_bytes());
                tail.extend_from_slice(d);
                if d.len() % 2 == 1 {
                    tail.push(0);
                }
                at += d.len().div_ceil(2) * 2;
            }
        }
    }
    out.extend(0u32.to_be_bytes());
    out.extend(tail);
    out
}

/// Date PDF (« D:AAAAMMJJHHmmSS+hh'mm' ») en secondes Unix (UTC).
fn pdf_date(s: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(s).ok()?.trim();
    let s = s.strip_prefix("D:").unwrap_or(s);
    let num = |a: usize, b: usize, d: i64| s.get(a..b).and_then(|x| x.parse::<i64>().ok()).unwrap_or(d);
    let y = s.get(0..4)?.parse::<i64>().ok()?;
    let (mo, d, h, mi, se) = (num(4, 6, 1), num(6, 8, 1), num(8, 10, 0), num(10, 12, 0), num(12, 14, 0));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut t = crate::catalog::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    if let Some(sign) = s.get(14..15) {
        let off = num(15, 17, 0) * 3600 + num(18, 20, 0) * 60;
        match sign {
            "+" => t -= off,
            "-" => t += off,
            _ => {}
        }
    }
    Some(t)
}

/// Texte PDF : UTF-16 (avec marque d'ordre) ou PDFDocEncoding (à peu près Latin-1).
fn pdf_text(b: &[u8]) -> String {
    if let Some(rest) = b.strip_prefix(b"\xFE\xFF") {
        return String::from_utf16_lossy(&rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<u16>>());
    }
    if let Some(rest) = b.strip_prefix(b"\xEF\xBB\xBF") {
        return String::from_utf8_lossy(rest).into_owned();
    }
    b.iter().map(|&c| c as char).collect()
}

fn clean(n: &str) -> String {
    let n = n.rsplit(['\\', '/']).next().unwrap_or(n);
    let n: String = n.chars().map(|c| if c.is_control() { '_' } else { c }).collect();
    let n = n.trim();
    if n.is_empty() || n == "." || n == ".." {
        "(sans nom)".into()
    } else {
        n.to_string()
    }
}

// ------------------------------------------------------------------ lecture

struct StreamObj {
    num: u32,
    gen: u16,
    dict: Obj,
    start: u64,
    len: u64,
}

struct Pdf<'a> {
    src: &'a dyn ImageSource,
    len: u64,
    /// Numéro → définitions de premier niveau (génération, position après « obj »), dans l'ordre du fichier.
    offsets: HashMap<u32, Vec<(u16, u64)>>,
    /// Objets rangés dans des flux d'objets.
    compressed: HashMap<u32, Obj>,
    cache: RefCell<HashMap<u32, Obj>>,
    crypt: Option<Arc<Crypt>>,
}

impl Pdf<'_> {
    /// Lit l'objet qui commence en `off` ; rend sa valeur et la position qui la suit.
    fn parse_at(&self, off: u64) -> Option<(Obj, u64)> {
        let mut win = 4096usize;
        loop {
            let want = (win as u64).min(self.len.saturating_sub(off)) as usize;
            let buf = read_vec(self.src, off, want).ok()?;
            let complete = off + buf.len() as u64 >= self.len;
            let mut lx = Lexer { b: &buf, p: 0, short: false };
            let v = lx.value(0);
            if lx.short && !complete && win < 64 << 20 {
                win *= 16;
                continue;
            }
            return v.map(|v| (v, off + lx.p as u64));
        }
    }

    fn object(&self, num: u32) -> Obj {
        if let Some(o) = self.cache.borrow().get(&num) {
            return o.clone();
        }
        let found = match self.offsets.get(&num).and_then(|v| v.last()) {
            Some(&(gen, off)) => self.parse_at(off).map(|(mut v, _)| {
                if let Some(c) = &self.crypt {
                    c.strings(&mut v, num, gen);
                }
                v
            }),
            None => self.compressed.get(&num).cloned(),
        };
        let o = found.unwrap_or(Obj::Null);
        self.cache.borrow_mut().insert(num, o.clone());
        o
    }

    fn resolve(&self, o: &Obj) -> Obj {
        let mut cur = o.clone();
        for _ in 0..8 {
            match cur {
                Obj::Ref(n, _) => cur = self.object(n),
                other => return other,
            }
        }
        Obj::Null
    }

    fn rget(&self, d: &Obj, k: &str) -> Obj {
        d.get(k).map(|v| self.resolve(v)).unwrap_or(Obj::Null)
    }

    fn stream_method(&self, dict: &Obj) -> Option<(Arc<Crypt>, Method)> {
        let c = self.crypt.as_ref()?;
        // Flux d'objets et des renvois : jamais chiffrés par l'objet lui-même ? Si : seuls les renvois ne le sont pas.
        if dict.get("Type").and_then(Obj::name) == Some("XRef") || c.stm == Method::Identity {
            return None;
        }
        Some((c.clone(), c.stm))
    }

    /// Octets d'un flux, déchiffrés et décodés.
    fn stream_data(&self, s: &StreamObj, limit: u64) -> Option<Vec<u8>> {
        self.stream_data_with(s, &self.filters(&s.dict), limit)
    }

    /// Octets d'un flux, déchiffrés puis décodés par `filters` seulement.
    fn stream_data_with(&self, s: &StreamObj, filters: &[(Filter, Obj)], limit: u64) -> Option<Vec<u8>> {
        if s.len > 4 * ENTRY_MAX {
            return None;
        }
        let raw = read_vec(self.src, s.start, s.len as usize).ok()?;
        let mut data = match self.stream_method(&s.dict) {
            Some((c, m)) => c.decrypt(m, s.num, s.gen, &raw),
            None => raw,
        };
        for (f, p) in filters {
            data = decode(f, p, data, limit)?;
        }
        Some(data)
    }

    fn filters(&self, d: &Obj) -> Vec<(Filter, Obj)> {
        let names: Vec<Obj> = match self.rget(d, "Filter") {
            Obj::Arr(v) => v.iter().map(|x| self.resolve(x)).collect(),
            Obj::Null => Vec::new(),
            other => vec![other],
        };
        let parms: Vec<Obj> = match self.rget(d, "DecodeParms") {
            Obj::Arr(v) => v.iter().map(|x| self.resolve(x)).collect(),
            Obj::Null => Vec::new(),
            other => vec![other],
        };
        names.iter().enumerate().filter_map(|(i, n)| Some((filter_of(n.name()?), parms.get(i).cloned().unwrap_or(Obj::Null)))).collect()
    }
}

/// En-têtes d'objets (numéro, génération, position après « obj ») et positions des « trailer ».
type Found = (Vec<(u32, u16, u64)>, Vec<u64>);

/// Repère les en-têtes « N G obj » et les mots « trailer » de tout le fichier.
fn scan(src: &dyn ImageSource, len: u64, cancel: &AtomicBool) -> Result<Found, String> {
    const CHUNK: u64 = 8 << 20;
    const OVER: u64 = 40;
    let (mut objs, mut trailers) = (Vec::new(), Vec::new());
    let mut at = 0u64;
    while at < len {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let start = at.saturating_sub(OVER);
        let buf = read_vec(src, start, (CHUNK + OVER + 8) as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        let first = (at - start) as usize;
        let last = ((at + CHUNK - start) as usize).min(buf.len());
        let mut k = first;
        while k < last {
            let c = buf[k];
            if c == b'o' && buf.get(k..k + 3) == Some(b"obj") && buf.get(k + 3).is_none_or(|&n| is_ws(n) || is_delim(n)) {
                // En arrière : blancs, génération, blancs, numéro.
                let mut j = k;
                let back_ws = |j: &mut usize| {
                    let s = *j;
                    while *j > 0 && is_ws(buf[*j - 1]) {
                        *j -= 1;
                    }
                    s - *j
                };
                let back_digits = |j: &mut usize| {
                    let s = *j;
                    while *j > 0 && buf[*j - 1].is_ascii_digit() && s - *j < 10 {
                        *j -= 1;
                    }
                    (*j, s)
                };
                if back_ws(&mut j) > 0 {
                    let (g0, g1) = back_digits(&mut j);
                    if g1 > g0 && back_ws(&mut j) > 0 {
                        let (n0, n1) = back_digits(&mut j);
                        if n1 > n0 && (n0 == 0 || !buf[n0 - 1].is_ascii_alphanumeric() && buf[n0 - 1] != b'.') {
                            let num = std::str::from_utf8(&buf[n0..n1]).ok().and_then(|s| s.parse::<u32>().ok());
                            let gen = std::str::from_utf8(&buf[g0..g1]).ok().and_then(|s| s.parse::<u32>().ok());
                            if let (Some(num), Some(gen)) = (num, gen) {
                                objs.push((num, gen.min(65535) as u16, start + k as u64 + 3));
                            }
                        }
                    }
                }
                k += 3;
                continue;
            }
            if c == b't' && buf.get(k..k + 7) == Some(b"trailer") {
                trailers.push(start + k as u64 + 7);
                k += 7;
                continue;
            }
            k += 1;
        }
        at += CHUNK;
    }
    Ok((objs, trailers))
}

/// Saute les blancs ; rend la position qui suit.
fn skip_ws(b: &[u8], mut p: usize) -> usize {
    while p < b.len() && is_ws(b[p]) {
        p += 1;
    }
    p
}

/// Cherche « endstream » à partir de `from` ; rend sa position.
fn find_endstream(src: &dyn ImageSource, from: u64, len: u64) -> Option<u64> {
    const CHUNK: usize = 4 << 20;
    let mut at = from;
    while at < len {
        let buf = read_vec(src, at, CHUNK + 9).ok()?;
        if buf.len() < 9 {
            return None;
        }
        if let Some(i) = buf.windows(9).position(|w| w == b"endstream") {
            return Some(at + i as u64);
        }
        at += CHUNK as u64;
    }
    None
}

/// Inventorie les images et les pièces jointes d'un PDF.
pub fn listing(src: &dyn ImageSource, cancel: &AtomicBool) -> Result<Listing, String> {
    let len = src.len();
    let (mut cands, trailers) = scan(src, len, cancel)?;
    cands.sort_by_key(|c| c.2);
    let mut pdf = Pdf { src, len, offsets: HashMap::new(), compressed: HashMap::new(), cache: RefCell::new(HashMap::new()), crypt: None };
    for &(num, gen, off) in &cands {
        pdf.offsets.entry(num).or_default().push((gen, off));
    }
    let mut notes: Vec<String> = Vec::new();

    // Objets, dans l'ordre du fichier ; ce qui tombe dans un flux déjà reconnu n'est pas un objet.
    let mut streams: Vec<StreamObj> = Vec::new();
    let mut plain: Vec<(u32, u16, Obj)> = Vec::new();
    let mut accepted: HashMap<u32, Vec<(u16, u64)>> = HashMap::new();
    let mut covered = 0u64;
    for (i, &(num, gen, off)) in cands.iter().enumerate() {
        if off < covered {
            continue;
        }
        if i % 4096 == 0 && cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let Some((value, after)) = pdf.parse_at(off) else { continue };
        accepted.entry(num).or_default().push((gen, off));
        let tail = read_vec(src, after, 64).unwrap_or_default();
        let p = skip_ws(&tail, 0);
        if !(matches!(value, Obj::Dict(_)) && tail[p..].starts_with(b"stream")) {
            if matches!(value, Obj::Dict(_) | Obj::Arr(_)) {
                plain.push((num, gen, value));
            }
            continue;
        }
        // Début des données : après « stream » et sa fin de ligne.
        let mut q = p + 6;
        if tail.get(q) == Some(&b'\r') {
            q += 1;
        }
        if tail.get(q) == Some(&b'\n') {
            q += 1;
        }
        let start = after + q as u64;
        let declared = match value.get("Length") {
            Some(Obj::Ref(n, _)) => pdf.offsets.get(n).and_then(|v| v.last()).and_then(|&(_, o)| pdf.parse_at(o)).and_then(|(v, _)| v.int()),
            Some(v) => v.int(),
            None => None,
        };
        let ends_well = |l: u64| {
            let t = read_vec(src, start + l, 32).unwrap_or_default();
            t[skip_ws(&t, 0)..].starts_with(b"endstream")
        };
        let slen = match declared.filter(|&l| l >= 0 && start + l as u64 <= len && ends_well(l as u64)) {
            Some(l) => l as u64,
            None => match find_endstream(src, start, len) {
                Some(e) => {
                    let mut l = e - start;
                    let t = read_vec(src, e.saturating_sub(2), 2).unwrap_or_default();
                    if t.ends_with(b"\r\n") {
                        l = l.saturating_sub(2);
                    } else if t.ends_with(b"\n") || t.ends_with(b"\r") {
                        l = l.saturating_sub(1);
                    }
                    l
                }
                None => len - start,
            },
        };
        covered = start + slen;
        streams.push(StreamObj { num, gen, dict: value, start, len: slen });
    }
    pdf.offsets = accepted;

    // Chiffrement : dans le dernier « trailer » ou flux de renvois qui le déclare.
    let mut tdicts: Vec<(u64, Obj)> = trailers.iter().filter_map(|&t| pdf.parse_at(t).map(|(v, _)| (t, v))).collect();
    tdicts.extend(streams.iter().filter(|s| s.dict.get("Type").and_then(Obj::name) == Some("XRef")).map(|s| (s.start, s.dict.clone())));
    tdicts.sort_by_key(|t| t.0);
    let enc = tdicts.iter().rev().find_map(|(_, d)| d.get("Encrypt").cloned());
    let mut format = "PDF";
    if let Some(enc) = enc {
        let id0 = match tdicts.iter().rev().find_map(|(_, d)| d.get("ID").cloned()) {
            Some(Obj::Arr(v)) => match v.first() {
                Some(Obj::Str(s)) => s.clone(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        // Le dictionnaire de chiffrement lui-même n'est pas chiffré.
        let enc = match enc {
            Obj::Ref(n, _) => pdf.offsets.get(&n).and_then(|v| v.last()).and_then(|&(_, o)| pdf.parse_at(o)).map(|(v, _)| v).unwrap_or(Obj::Null),
            other => other,
        };
        match Crypt::open(&enc, &id0) {
            Ok(c) => {
                pdf.crypt = Some(Arc::new(c));
                format = tr!("PDF (chiffré, sans mot de passe d'ouverture)", "PDF (encrypted, without an opening password)");
            }
            Err(e) => return Ok(Listing { format: tr!("PDF (chiffré)", "PDF (encrypted)"), children: Vec::new(), notes: vec![e] }),
        }
    }
    if let Some(c) = &pdf.crypt {
        for s in &mut streams {
            c.strings(&mut s.dict, s.num, s.gen);
        }
        for (num, gen, v) in &mut plain {
            c.strings(v, *num, *gen);
        }
    }

    // Flux d'objets : les objets qu'ils rangent, pour résoudre les références.
    for s in streams.iter().filter(|s| s.dict.get("Type").and_then(Obj::name) == Some("ObjStm")) {
        let Some(data) = pdf.stream_data(s, 64 << 20) else { continue };
        let n = s.dict.get("N").and_then(Obj::int).unwrap_or(0).clamp(0, 1 << 20) as usize;
        let first = s.dict.get("First").and_then(Obj::int).unwrap_or(0).max(0) as usize;
        let mut lx = Lexer { b: &data, p: 0, short: false };
        let mut index = Vec::new();
        for _ in 0..n {
            match (lx.value(0).and_then(|v| v.int()), lx.value(0).and_then(|v| v.int())) {
                (Some(num), Some(rel)) if num >= 0 && rel >= 0 => index.push((num as u32, rel as usize)),
                _ => break,
            }
        }
        for (num, rel) in index {
            let mut lx = Lexer { b: &data, p: first + rel, short: false };
            if lx.p >= data.len() {
                continue;
            }
            if let Some(v) = lx.value(0) {
                if matches!(v, Obj::Dict(_) | Obj::Arr(_)) {
                    plain.push((num, 0, v.clone()));
                }
                pdf.compressed.entry(num).or_insert(v);
            }
        }
    }
    pdf.cache.borrow_mut().clear();

    // Pièces jointes : nom et dates, d'après les descriptions de fichier (/EF).
    let mut attached: HashMap<u32, (String, Obj)> = HashMap::new();
    fn filespecs(o: &Obj, out: &mut Vec<Obj>, depth: u32) {
        if depth > 32 {
            return;
        }
        match o {
            Obj::Dict(d) => {
                if o.get("EF").is_some() {
                    out.push(o.clone());
                }
                d.iter().for_each(|(_, v)| filespecs(v, out, depth + 1));
            }
            Obj::Arr(v) => v.iter().for_each(|x| filespecs(x, out, depth + 1)),
            _ => {}
        }
    }
    let mut specs = Vec::new();
    for (_, _, v) in &plain {
        filespecs(v, &mut specs, 0);
    }
    for spec in specs {
        let ef = pdf.rget(&spec, "EF");
        let target = ef.get("UF").or_else(|| ef.get("F")).cloned();
        let Some(Obj::Ref(n, _)) = target else { continue };
        let name = ["UF", "F", "DOS", "Unix", "Mac"].iter().find_map(|k| match pdf.rget(&spec, k) {
            Obj::Str(s) if !s.is_empty() => Some(pdf_text(&s)),
            _ => None,
        });
        attached.entry(n).or_insert((clean(&name.unwrap_or_default()), spec));
    }

    // Masques de transparence : images désignées par /SMask ou /Mask.
    let mut masks: HashSet<u32> = HashSet::new();
    for s in &streams {
        for k in ["SMask", "Mask"] {
            if let Some(Obj::Ref(n, _)) = s.dict.get(k) {
                masks.insert(*n);
            }
        }
    }
    let images: Vec<&StreamObj> = streams.iter().filter(|s| pdf.rget(&s.dict, "Subtype").name() == Some("Image")).collect();
    let mut revisions: HashMap<u32, usize> = HashMap::new();
    for s in &images {
        *revisions.entry(s.num).or_default() += 1;
    }

    let mut children = Vec::new();
    let (mut unsupported, mut jbig2) = (0usize, 0usize);
    let mut seen_rev: HashMap<u32, usize> = HashMap::new();
    for s in images {
        if children.len() >= MAX_CHILDREN {
            notes.push(trf!("plus de {MAX_CHILDREN} images : inventaire arrêté", "more than {MAX_CHILDREN} images: inventory stopped"));
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let rev = seen_rev.entry(s.num).or_default();
        *rev += 1;
        let mut stem = format!("objet {}", s.num);
        if masks.contains(&s.num) {
            stem.push_str(" (masque)");
        }
        let total = revisions[&s.num];
        if total > 1 {
            stem.push_str(&format!(" (révision {rev} sur {total})"));
        }
        match image_child(&pdf, s, &stem) {
            Ok(Some(c)) => children.push(c),
            Ok(None) => {}
            Err(Unsupported::Jbig2) => jbig2 += 1,
            Err(Unsupported::Other) => unsupported += 1,
        }
    }
    if jbig2 > 0 {
        notes.push(trf!("{jbig2} image(s) JBIG2 non extraite(s) : format non pris en charge", "{jbig2} JBIG2 image(s) not extracted: unsupported format"));
    }
    if unsupported > 0 {
        notes.push(trf!("{unsupported} image(s) non extraite(s) : espace de couleur (Lab, DeviceN…) ou codage non pris en charge", "{unsupported} image(s) not extracted: unsupported color space (Lab, DeviceN…) or encoding"));
    }

    // Pièces jointes.
    for s in streams.iter().filter(|s| s.dict.get("Type").and_then(Obj::name) == Some("EmbeddedFile")) {
        if children.len() >= MAX_CHILDREN {
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let (name, spec) = attached.get(&s.num).cloned().unwrap_or_else(|| (String::new(), Obj::Null));
        if let Some(mut c) = attachment_child(&pdf, s, &name, cancel) {
            let params = pdf.rget(&s.dict, "Params");
            let date = |k: &str| match pdf.rget(&params, k) {
                Obj::Str(d) => pdf_date(&d),
                _ => None,
            };
            c.created = date("CreationDate");
            c.modified = date("ModDate");
            let _ = spec;
            children.push(c);
        }
    }
    Ok(Listing { format, children, notes })
}

enum Unsupported {
    Jbig2,
    Other,
}

/// Couleurs d'une image, telles qu'un TIFF ou un PNG les décrit.
struct Model {
    comps: u16,
    /// Interprétation TIFF : 0 blanc = 0, 1 noir = 0, 2 RVB, 3 palette, 5 CMJN.
    photometric: u16,
    palette: Option<Vec<[u8; 3]>>,
}

fn cmyk_to_rgb(c: u8, m: u8, y: u8, k: u8) -> [u8; 3] {
    let f = |x: u8| ((255 - x as u32) * (255 - k as u32) / 255) as u8;
    [f(c), f(m), f(y)]
}

fn color_model(pdf: &Pdf, cs: &Obj, inverted: bool) -> Option<Model> {
    color_model_in(pdf, cs, inverted, true)
}

/// `indexed` : un espace `/Indexed` est-il admis ici ? Pas comme base d'un
/// autre (norme PDF, 8.6.6.3) : un `/Indexed` qui se désigne lui-même comme
/// base faisait déborder la pile et arrêtait OExplore (audit de la
/// quarante-cinquième passe, M2). Les autres familles ne s'appellent pas.
fn color_model_in(pdf: &Pdf, cs: &Obj, inverted: bool, indexed: bool) -> Option<Model> {
    let gray = |inv: bool| Model { comps: 1, photometric: if inv { 0 } else { 1 }, palette: None };
    match cs {
        Obj::Name(n) => match n.as_str() {
            "DeviceGray" | "G" | "CalGray" => Some(gray(inverted)),
            "DeviceRGB" | "RGB" | "CalRGB" => Some(Model { comps: 3, photometric: 2, palette: None }),
            "DeviceCMYK" | "CMYK" => Some(Model { comps: 4, photometric: 5, palette: None }),
            _ => None,
        },
        Obj::Arr(v) => {
            let family = v.first().and_then(Obj::name)?;
            match family {
                "CalGray" => Some(gray(inverted)),
                "CalRGB" => Some(Model { comps: 3, photometric: 2, palette: None }),
                "ICCBased" => {
                    let stream = pdf.resolve(v.get(1)?);
                    match stream.get("N").and_then(Obj::int) {
                        Some(1) => Some(gray(inverted)),
                        Some(3) => Some(Model { comps: 3, photometric: 2, palette: None }),
                        Some(4) => Some(Model { comps: 4, photometric: 5, palette: None }),
                        _ => None,
                    }
                }
                // Une seule encre : sa densité, du blanc (0) au plein (1).
                "Separation" => Some(gray(!inverted)),
                "DeviceN" if matches!(pdf.resolve(v.get(1)?), Obj::Arr(ref n) if n.len() == 1) => Some(gray(!inverted)),
                "Indexed" | "I" if indexed => {
                    let base = color_model_in(pdf, &pdf.resolve(v.get(1)?), false, false)?;
                    let hival = pdf.resolve(v.get(2)?).int()?.clamp(0, 255) as usize;
                    let lookup = match v.get(3)? {
                        Obj::Ref(n, _) => {
                            // Table dans un flux : on le relit à part.
                            let off = pdf.offsets.get(n).and_then(|o| o.last()).map(|o| o.1)?;
                            let (dict, after) = pdf.parse_at(off)?;
                            match dict {
                                Obj::Str(s) => s,
                                Obj::Dict(_) => {
                                    let tail = read_vec(pdf.src, after, 64).ok()?;
                                    let mut q = skip_ws(&tail, 0) + 6;
                                    if tail.get(q) == Some(&b'\r') {
                                        q += 1;
                                    }
                                    if tail.get(q) == Some(&b'\n') {
                                        q += 1;
                                    }
                                    let l = pdf.rget(&dict, "Length").int()?.max(0) as u64;
                                    let s = StreamObj { num: *n, gen: 0, dict, start: after + q as u64, len: l };
                                    pdf.stream_data(&s, 4096)?
                                }
                                _ => return None,
                            }
                        }
                        Obj::Str(s) => s.clone(),
                        _ => return None,
                    };
                    let k = base.comps as usize;
                    let pal: Vec<[u8; 3]> = (0..=hival)
                        .map(|i| {
                            let e = lookup.get(i * k..i * k + k).unwrap_or(&[0, 0, 0, 0][..k.min(4)]);
                            match k {
                                1 => [e[0]; 3],
                                3 => [e[0], e[1], e[2]],
                                _ => cmyk_to_rgb(e[0], e[1], e[2], e[3]),
                            }
                        })
                        .collect();
                    Some(Model { comps: 1, photometric: 3, palette: Some(pal) })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Une image du PDF en objet enfant. `Ok(None)` : rien à extraire (vide).
fn image_child(pdf: &Pdf, s: &StreamObj, stem: &str) -> Result<Option<Child>, Unsupported> {
    if s.len == 0 {
        return Ok(None);
    }
    let d = &s.dict;
    let filters = pdf.filters(d);
    let crypt = pdf.stream_method(d).map(|(c, m)| (c, m, s.num, s.gen));
    let body = match &crypt {
        Some((c, m, ..)) => c.plain_len(*m, s.num, s.gen, pdf.src, s.start, s.len),
        None => s.len,
    };
    let path = |ext: &str| vec!["Images".to_string(), format!("{stem}.{ext}")];
    let custom = |filters: Vec<(Filter, Obj)>, wrap: Wrap, size: u64| {
        ChildData::Custom(Arc::new(PdfData { start: s.start, len: s.len, crypt: crypt.clone(), filters, wrap, size }))
    };
    let pre_ok = |f: &[(Filter, Obj)]| f.iter().all(|(x, _)| matches!(x, Filter::Flate | Filter::Lzw | Filter::AsciiHex | Filter::Ascii85 | Filter::RunLength));
    let last = filters.last().map(|f| f.0.clone());

    // JPEG et JPEG 2000 : les octets du flux sont le fichier.
    if matches!(last, Some(Filter::Dct) | Some(Filter::Jpx)) {
        let pre = &filters[..filters.len() - 1];
        let head = |data: &[u8]| -> &'static str {
            if last == Some(Filter::Dct) {
                "jpg"
            } else if data.starts_with(b"\xFF\x4F\xFF\x51") {
                "j2k"
            } else {
                "jp2"
            }
        };
        if pre.is_empty() {
            let first = match &crypt {
                Some(_) => Vec::new(),
                None => read_vec(pdf.src, s.start, 8).unwrap_or_default(),
            };
            let ext = head(&first);
            let data = if crypt.is_some() { custom(Vec::new(), Wrap::Plain, body) } else { ChildData::Slice(vec![(s.start, s.len)]) };
            return Ok(Some(Child::file(path(ext), body, data)));
        }
        if !pre_ok(pre) {
            return Err(Unsupported::Other);
        }
        // Filtres devant le JPEG (ASCII85, Flate…) : décodés une fois ici pour
        // connaître la taille, puis à chaque lecture ; rien n'est gardé en mémoire.
        let data = pdf.stream_data_with(s, pre, ENTRY_MAX).ok_or(Unsupported::Other)?;
        let (ext, size) = (head(&data), data.len() as u64);
        drop(data);
        return Ok(Some(Child::file(path(ext), size, custom(pre.to_vec(), Wrap::Plain, size))));
    }
    if last == Some(Filter::Jbig2) {
        return Err(Unsupported::Jbig2);
    }

    let w = pdf.rget(d, "Width").int().unwrap_or(0);
    let h = pdf.rget(d, "Height").int().unwrap_or(0);
    if w <= 0 || h <= 0 || w > 1 << 20 || h > 1 << 20 {
        return Ok(None);
    }
    let (w, h) = (w as u32, h as u32);
    let mask = pdf.rget(d, "ImageMask") == Obj::Bool(true);
    let decode_arr = pdf.rget(d, "Decode");
    let inverted = matches!(&decode_arr, Obj::Arr(v) if v.len() >= 2 && v[0].num() == Some(1.0) && v[1].num() == Some(0.0));
    let bpc = if mask { 1 } else { pdf.rget(d, "BitsPerComponent").int().unwrap_or(8) as u16 };
    if !matches!(bpc, 1 | 2 | 4 | 8 | 16) {
        return Err(Unsupported::Other);
    }
    // Masque : 0 = peint (noir) par défaut.
    let model = if mask { Model { comps: 1, photometric: if inverted { 0 } else { 1 }, palette: None } } else { color_model(pdf, &pdf.rget(d, "ColorSpace"), inverted).ok_or(Unsupported::Other)? };
    let colormap = model.palette.as_ref().map(|p| {
        let n = 1usize << bpc.min(8);
        let mut map = vec![0u16; 3 * n];
        for (i, c) in p.iter().take(n).enumerate() {
            for (ch, v) in c.iter().enumerate() {
                map[ch * n + i] = *v as u16 * 257;
            }
        }
        map
    });
    if model.palette.is_some() && bpc > 8 {
        return Err(Unsupported::Other);
    }
    let tiff = |compression: u16, predictor: bool, t4: Option<u32>, t6: bool, w: u32, h: u32, bps: u16, photometric: u16| Tiff {
        w,
        h,
        bps,
        spp: model.comps,
        photometric,
        compression,
        predictor,
        t4,
        t6,
        colormap: colormap.clone(),
    };
    // Bande TIFF faite des octets du flux, tels quels.
    let wrapped = |t: Tiff| {
        let prefix = tiff_prefix(&t, body);
        let size = prefix.len() as u64 + body;
        let data = if crypt.is_some() { custom(Vec::new(), Wrap::Prefix(prefix), size) } else { ChildData::Custom(Arc::new(Assembled { prefix, segs: vec![(s.start, s.len)], inflate: false, size })) };
        Ok(Some(Child::file(path("tif"), size, data)))
    };

    if last == Some(Filter::Ccitt) {
        if filters.len() > 1 {
            return Err(Unsupported::Other);
        }
        let p = &filters[0].1;
        let k = parm(p, "K", 0);
        let cols = parm(p, "Columns", 1728).clamp(1, 1 << 20) as u32;
        let rows = match parm(p, "Rows", 0) {
            r if r > 0 => r as u32,
            _ => h,
        };
        let black1 = p.get("BlackIs1") == Some(&Obj::Bool(true));
        let aligned = p.get("EncodedByteAlign") == Some(&Obj::Bool(true));
        // En TIFF, une plage blanche du fax vaut 0. Sans BlackIs1, le PDF l'affiche en blanc
        // (« blanc = 0 ») ; avec BlackIs1, ou un tableau Decode inversé, en noir (« noir = 0 »).
        let photometric = if black1 != inverted { 1 } else { 0 };
        let t = if k < 0 {
            tiff(4, false, None, true, cols, rows, 1, photometric)
        } else {
            tiff(3, false, Some(u32::from(k > 0) | if aligned { 4 } else { 0 }), false, cols, rows, 1, photometric)
        };
        return wrapped(Tiff { spp: 1, colormap: None, ..t });
    }

    let row = (w as u64 * model.comps as u64 * bpc as u64).div_ceil(8);
    let raw_size = row * h as u64;
    // Repli : pixels décodés à la lecture, dans un PNG non compressé (gris, RVB, palette)
    // ou, pour le CMJN que PNG ne connaît pas, dans un TIFF non compressé.
    let fallback = || -> Result<Option<Child>, Unsupported> {
        if !pre_ok(&filters) || raw_size > 4 * ENTRY_MAX {
            return Err(Unsupported::Other);
        }
        let png = match (model.photometric, bpc) {
            (3, 1 | 2 | 4 | 8) => Some((3u8, false)),
            (0 | 1, _) => Some((0, model.photometric == 0)),
            (2, 8 | 16) => Some((2, false)),
            _ => None,
        };
        if let Some((color, invert)) = png {
            let header = png_header(w, h, bpc as u8, color, model.palette.as_deref());
            let size = header.len() as u64 + 12 + stored_zlib_len(raw_size + h as u64) + 12;
            let wrap = Wrap::PngRaw { header, row: row as usize, rows: h as usize, invert };
            return Ok(Some(Child::file(path("png"), size, custom(filters.clone(), wrap, size))));
        }
        let prefix = tiff_prefix(&tiff(1, false, None, false, w, h, bpc, model.photometric), raw_size);
        let size = prefix.len() as u64 + raw_size;
        Ok(Some(Child::file(path("tif"), size, custom(filters.clone(), Wrap::Prefix(prefix), size))))
    };
    // Palette : les lecteurs de TIFF la gèrent mal, PNG la décrit partout.
    if model.palette.is_some() && !(filters.len() == 1 && filters[0].0 == Filter::Flate && parm(&filters[0].1, "Predictor", 1) >= 10) {
        return fallback();
    }
    let (f, p) = match filters.as_slice() {
        [] => return wrapped(tiff(1, false, None, false, w, h, bpc, model.photometric)),
        [one] => one.clone(),
        _ => return fallback(),
    };
    let predictor = parm(&p, "Predictor", 1);
    let matches = parm(&p, "Colors", 1) == model.comps as i64 && parm(&p, "BitsPerComponent", 8) == bpc as i64 && parm(&p, "Columns", 1) == w as i64;
    let tiff_pred = predictor == 2 && matches && matches!(bpc, 8 | 16);
    match f {
        Filter::Flate if predictor < 2 => wrapped(tiff(8, false, None, false, w, h, bpc, model.photometric)),
        Filter::Flate if tiff_pred => wrapped(tiff(8, true, None, false, w, h, bpc, model.photometric)),
        Filter::Flate if predictor >= 10 && matches => {
            // Prédicteur PNG : le flux est déjà un bloc IDAT valable, si PNG sait décrire ces couleurs.
            let png = match (model.photometric, model.comps, bpc) {
                (3, 1, 1 | 2 | 4 | 8) => Some(3u8),
                (1, 1, _) => Some(0),
                (2, 3, 8 | 16) => Some(2),
                _ => None,
            };
            match png {
                Some(color) => {
                    let header = png_header(w, h, bpc as u8, color, model.palette.as_deref());
                    let size = header.len() as u64 + 12 + body + 12;
                    Ok(Some(Child::file(path("png"), size, custom(Vec::new(), Wrap::Png(header), size))))
                }
                None => fallback(),
            }
        }
        Filter::Lzw if parm(&p, "EarlyChange", 1) != 0 && predictor < 2 => wrapped(tiff(5, false, None, false, w, h, bpc, model.photometric)),
        Filter::Lzw if parm(&p, "EarlyChange", 1) != 0 && tiff_pred => wrapped(tiff(5, true, None, false, w, h, bpc, model.photometric)),
        Filter::RunLength => wrapped(tiff(32773, false, None, false, w, h, bpc, model.photometric)),
        Filter::Other(_) => Err(Unsupported::Other),
        _ => fallback(),
    }
}

/// Une pièce jointe du PDF en objet enfant.
fn attachment_child(pdf: &Pdf, s: &StreamObj, name: &str, cancel: &AtomicBool) -> Option<Child> {
    let filters = pdf.filters(&s.dict);
    let crypt = pdf.stream_method(&s.dict);
    let named = |ext: &str| {
        let n = if name.is_empty() { format!("pièce jointe {}.{ext}", s.num) } else { name.to_string() };
        vec!["Pièces jointes".to_string(), n]
    };
    if crypt.is_none() {
        match filters.as_slice() {
            [] => {
                let head = read_vec(pdf.src, s.start, PEEK.min(s.len as usize)).unwrap_or_default();
                return Some(Child::file(named(ext_of(embedded_type(&head, s.len))), s.len, ChildData::Slice(vec![(s.start, s.len)])));
            }
            [(Filter::Flate, p)] if parm(p, "Predictor", 1) < 2 && s.len > 2 => {
                // Flux zlib : son en-tête de 2 octets, puis Deflate, décodé à la lecture.
                let h = read_vec(pdf.src, s.start, 2).ok()?;
                let skip = if h.len() == 2 && (u16::from(h[0]) << 8 | u16::from(h[1])) % 31 == 0 && h[0] & 0x0F == 8 { if h[1] & 0x20 != 0 { 6 } else { 2 } } else { 0 };
                let (offset, len) = (s.start + skip, s.len - skip);
                let size = decoded_len(Codec::Deflate, SrcRead { src: pdf.src, pos: offset, end: offset + len }, cancel).ok()?;
                let mut head = Vec::new();
                let _ = super::decoder(Codec::Deflate, SrcRead { src: pdf.src, pos: offset, end: offset + len }).ok()?.take(PEEK as u64).read_to_end(&mut head);
                return Some(Child::file(named(ext_of(embedded_type(&head, size))), size, ChildData::Decode { codec: Codec::Deflate, offset, len }));
            }
            _ => {}
        }
    }
    // Chiffrée ou filtres enchaînés : décodée une fois ici pour connaître sa
    // taille, puis à chaque lecture ; rien n'est gardé en mémoire.
    let data = pdf.stream_data(s, 4 * ENTRY_MAX)?;
    let size = data.len() as u64;
    let ext = ext_of(embedded_type(&data[..data.len().min(PEEK)], size));
    drop(data);
    let child = ChildData::Custom(Arc::new(PdfData { start: s.start, len: s.len, crypt: crypt.map(|(c, m)| (c, m, s.num, s.gen)), filters, wrap: Wrap::Plain, size }));
    Some(Child::file(named(ext), size, child))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &[u8]) -> Obj {
        Lexer { b: s, p: 0, short: false }.value(0).unwrap()
    }

    #[test]
    fn objets() {
        let d = parse(b"<< /Type /XObject /Subtype/Image /W 12 /F [/FlateDecode /DCT] /S (a\\(b\\)\\101) /H <4142 4> /R 12 0 R /N#20x -1.5 >>");
        assert_eq!(d.get("Subtype").and_then(Obj::name), Some("Image"));
        assert_eq!(d.get("W"), Some(&Obj::Int(12)));
        assert_eq!(d.get("S"), Some(&Obj::Str(b"a(b)A".to_vec())));
        assert_eq!(d.get("H"), Some(&Obj::Str(b"AB@".to_vec())));
        assert_eq!(d.get("R"), Some(&Obj::Ref(12, 0)));
        assert_eq!(d.get("N x"), Some(&Obj::Real(-1.5)));
        assert_eq!(parse(b"[1 2 R 3]"), Obj::Arr(vec![Obj::Ref(1, 2), Obj::Int(3)]));
    }

    #[test]
    fn filtres() {
        assert_eq!(ascii85(b"<~87cURD]i,\"Ebo80~>"), b"Hello World!");
        assert_eq!(run_length(&[2, b'a', b'b', b'c', 254, b'z', 128], 100), b"abczzz");
        // Prédicteur PNG « Up » sur deux lignes de 3 octets.
        let p = parse(b"<< /Predictor 12 /Columns 3 >>");
        assert_eq!(unpredict(vec![0, 1, 2, 3, 2, 1, 1, 1], &p), vec![1, 2, 3, 2, 3, 4]);
        assert_eq!(pdf_date(b"D:20240305120000+01'00'"), Some(crate::catalog::days_from_civil(2024, 3, 5) * 86_400 + 11 * 3600));
        assert_eq!(rc4(b"Key", b"Plaintext"), [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }

    /// Un espace `/Indexed` dont la base est lui-même : l'image n'est pas
    /// extraite, et la pile ne déborde plus (audit de la quarante-cinquième
    /// passe, M2). Le même PDF en `/DeviceGray` donne son image.
    #[test]
    fn indexed_auto_reference() {
        fn pdf_avec(espace: &[u8]) -> Vec<u8> {
            let objets: [Vec<u8>; 5] = [
                b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] /Resources << /XObject << /Im1 4 0 R >> >> >>".to_vec(),
                [&b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace "[..], espace, b" /Length 1 >>\nstream\nX\nendstream"].concat(),
                b"[/Indexed 5 0 R 0 <00>]".to_vec(),
            ];
            let mut out = b"%PDF-1.4\n".to_vec();
            let mut positions = Vec::new();
            for (i, o) in objets.iter().enumerate() {
                positions.push(out.len());
                out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
                out.extend_from_slice(o);
                out.extend_from_slice(b"\nendobj\n");
            }
            let xref = out.len();
            out.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
            for p in positions {
                out.extend_from_slice(format!("{p:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
            out
        }
        let cancel = AtomicBool::new(false);
        let piege = crate::source::MemSource(Arc::from(pdf_avec(b"5 0 R")));
        let l = listing(&piege, &cancel).expect("PDF lu");
        assert!(l.children.is_empty(), "image à l'espace de couleurs invalide : non extraite");
        let temoin = crate::source::MemSource(Arc::from(pdf_avec(b"/DeviceGray")));
        assert_eq!(listing(&temoin, &cancel).expect("PDF lu").children.len(), 1);
    }

    #[test]
    fn lzw_exemple_de_la_norme() {
        // Exemple de la norme PDF (7.4.4.2) : « -----A---B ».
        assert_eq!(lzw(&[0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01], true, 100), b"-----A---B");
    }
}

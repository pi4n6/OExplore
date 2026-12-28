//! Fichiers compressés par Windows (WOF, « CompactOS », `compact /exe`) :
//! décodage du flux `WofCompressedData`.
//!
//! Un fichier compressé ainsi porte un point d'analyse `IO_REPARSE_TAG_WOF`
//! (fournisseur « fichier », algorithme XPRESS 4K, 8K, 16K ou LZX). Son flux
//! principal est vide (creux) mais garde la taille d'origine ; les données
//! sont dans le flux nommé `WofCompressedData`, au format des ressources WIM :
//!  - une table de positions, une par bloc sauf le premier (4 octets, ou 8 si
//!    le fichier dépasse 4 Gio), relatives à la fin de la table ;
//!  - puis les blocs, compressés chacun indépendamment ; un bloc dont la
//!    taille stockée égale sa taille d'origine est stocké tel quel.
//!
//! Les deux décompresseurs suivent les descriptions publiques : [MS-XCA]
//! (« LZ77 + Huffman ») pour XPRESS, et le format LZX des fichiers WIM
//! (fenêtre de 32 Kio, traduction E8 toujours active, taille de référence
//! 12 000 000). Ils ont été vérifiés sur des données compressées par wimlib,
//! dont le code sert à ntfs-3g pour lire ces mêmes fichiers.
//!
//! Rien ici ne fait confiance aux données : tailles bornées, références
//! vérifiées ; un bloc incohérent rend `None`, jamais une panique.

use crate::catalog::le16;

/// Algorithme déclaré dans le point d'analyse (`FILE_PROVIDER_EXTERNAL_INFO_V1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WofAlgo {
    Xpress4k,
    Lzx,
    Xpress8k,
    Xpress16k,
}

impl WofAlgo {
    pub fn from_code(code: u32) -> Option<WofAlgo> {
        match code {
            0 => Some(WofAlgo::Xpress4k),
            1 => Some(WofAlgo::Lzx),
            2 => Some(WofAlgo::Xpress8k),
            3 => Some(WofAlgo::Xpress16k),
            _ => None,
        }
    }

    pub fn chunk_size(self) -> usize {
        match self {
            WofAlgo::Xpress4k => 4096,
            WofAlgo::Xpress8k => 8192,
            WofAlgo::Xpress16k => 16384,
            WofAlgo::Lzx => 32768,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            WofAlgo::Xpress4k => "XPRESS 4K",
            WofAlgo::Xpress8k => "XPRESS 8K",
            WofAlgo::Xpress16k => "XPRESS 16K",
            WofAlgo::Lzx => "LZX",
        }
    }

    /// Décompresse un bloc de `out_len` octets.
    pub fn decompress(self, input: &[u8], out_len: usize) -> Option<Vec<u8>> {
        match self {
            WofAlgo::Lzx => lzx(input, out_len),
            _ => xpress_huffman(input, out_len),
        }
    }
}

/// Position du bloc `i` et de sa fin dans le flux compressé, d'après la table
/// des positions. `entry(k)` lit la k-ième entrée de la table (k ≥ 0).
/// Rend (début, fin, taille d'origine du bloc).
pub fn chunk_bounds(size: u64, stream_len: u64, algo: WofAlgo, i: u64, entry: &mut dyn FnMut(u64, usize) -> Option<u64>) -> Option<(u64, u64, usize)> {
    let cs = algo.chunk_size() as u64;
    let n = size.div_ceil(cs);
    if i >= n {
        return None;
    }
    let width = if size > 0xFFFF_FFFF { 8 } else { 4 };
    let table = (n - 1).checked_mul(width as u64)?;
    let data_len = stream_len.checked_sub(table)?;
    let start = if i == 0 { 0 } else { entry(i - 1, width)? };
    let end = if i + 1 == n { data_len } else { entry(i, width)? };
    if start > end || end > data_len {
        return None;
    }
    let usize_ = (size - i * cs).min(cs) as usize;
    Some((table + start, table + end, usize_))
}

// ------------------------------------------------------------- Huffman

/// Code de Huffman canonique, décodé par une table directe pour les mots
/// courts et par longueurs croissantes pour les autres.
struct Huffman {
    /// Entrée : (symbole << 5) | longueur ; 0 si aucun mot ne commence ainsi.
    fast: Vec<u32>,
    fast_bits: u32,
    max_len: u32,
    counts: [u16; 17],
    /// Symboles rangés par longueur puis par valeur.
    sorted: Vec<u16>,
}

impl Huffman {
    /// `None` si les longueurs décrivent un code impossible (sur-souscrit).
    /// Un code incomplet est admis : ses mots absents seront refusés au décodage.
    fn new(lens: &[u8], max_len: u32) -> Option<Huffman> {
        let mut counts = [0u16; 17];
        for &l in lens {
            if l as u32 > max_len {
                return None;
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i64 = 1;
        for &c in counts.iter().take(max_len as usize + 1).skip(1) {
            left = left * 2 - c as i64;
            if left < 0 {
                return None;
            }
        }
        let mut offs = [0usize; 18];
        for l in 1..=16 {
            offs[l + 1] = offs[l] + counts[l] as usize;
        }
        let mut sorted = vec![0u16; offs[17]];
        for (sym, &l) in lens.iter().enumerate() {
            if l != 0 {
                sorted[offs[l as usize]] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        let fast_bits = max_len.min(10);
        let mut fast = vec![0u32; 1 << fast_bits];
        // Attribution canonique des mots, et remplissage de la table directe.
        let mut code = 0u32;
        let mut idx = 0usize;
        for len in 1..=max_len {
            for _ in 0..counts[len as usize] {
                if len <= fast_bits {
                    let sym = sorted[idx] as u32;
                    let shift = fast_bits - len;
                    let first = (code << shift) as usize;
                    for e in &mut fast[first..first + (1 << shift)] {
                        *e = sym << 5 | len;
                    }
                }
                code += 1;
                idx += 1;
            }
            code <<= 1;
        }
        Some(Huffman { fast, fast_bits, max_len, counts, sorted })
    }

    /// Décode d'après `bits`, les `max_len` prochains bits (le premier en tête).
    /// Rend (symbole, longueur du mot).
    fn decode(&self, bits: u32) -> Option<(u32, u32)> {
        let e = self.fast[(bits >> (self.max_len - self.fast_bits)) as usize];
        if e != 0 {
            return Some((e >> 5, e & 31));
        }
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for len in 1..=self.max_len {
            code |= bits >> (self.max_len - len) & 1;
            let count = self.counts[len as usize] as u32;
            if code < first + count {
                return Some((self.sorted[(index + code - first) as usize] as u32, len));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

// --------------------------------------------------------------- XPRESS

/// Flux de bits de [MS-XCA] : mots de 16 bits petit-boutistes lus par la
/// tête, intercalés avec les octets de longueur lus directement.
struct XpressBits<'a> {
    b: &'a [u8],
    pos: usize,
    next: u32,
    extra: i32,
    overrun: u32,
}

impl XpressBits<'_> {
    fn word(&mut self) -> u32 {
        match self.b.get(self.pos..self.pos + 2) {
            Some(w) => {
                self.pos += 2;
                u16::from_le_bytes([w[0], w[1]]) as u32
            }
            None => {
                self.overrun += 1;
                0
            }
        }
    }
    fn consume(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.next <<= n;
        self.extra -= n as i32;
        if self.extra < 0 {
            let w = self.word();
            self.next |= w << (-self.extra);
            self.extra += 16;
        }
    }
    fn byte(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([v[0], v[1]]))
    }
}

/// Décompresse un bloc « LZ77 + Huffman » ([MS-XCA] 2.1) de `out_len`
/// octets (au plus 64 Kio : une seule table de Huffman).
pub fn xpress_huffman(input: &[u8], out_len: usize) -> Option<Vec<u8>> {
    if out_len > 65536 || input.len() < 256 {
        return None;
    }
    let mut lens = [0u8; 512];
    for (i, &b) in input[..256].iter().enumerate() {
        lens[2 * i] = b & 0x0F;
        lens[2 * i + 1] = b >> 4;
    }
    let code = Huffman::new(&lens, 15)?;
    let mut bits = XpressBits { b: input, pos: 256, next: 0, extra: 16, overrun: 0 };
    bits.next = bits.word() << 16 | bits.word();
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    while out.len() < out_len {
        let (sym, len) = code.decode(bits.next >> 17)?;
        bits.consume(len);
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let sym = sym - 256;
        let mut length = (sym & 0x0F) as usize;
        let offset_bits = sym >> 4;
        if length == 15 {
            length = bits.byte()? as usize;
            if length == 255 {
                length = bits.u16()? as usize;
                if length < 15 {
                    return None;
                }
                length -= 15;
            }
            length += 15;
        }
        length += 3;
        let offset = if offset_bits == 0 { 1 } else { (bits.next >> (32 - offset_bits)) as usize + (1 << offset_bits) };
        bits.consume(offset_bits);
        if offset > out.len() || length > out_len - out.len() {
            return None;
        }
        let from = out.len() - offset;
        for k in 0..length {
            let c = out[from + k];
            out.push(c);
        }
        // Un flux qui s'achève bien avant sa fin déclarée est tronqué.
        if bits.overrun > 2 {
            return None;
        }
    }
    Some(out)
}

/// Décompresse un flux « LZ77 + Huffman » de plusieurs blocs ([MS-XCA] 2.2) :
/// une table de Huffman par tranche de 64 Kio produite, le bloc suivant
/// commençant là où la lecture du précédent s'est arrêtée. C'est le format
/// des fichiers Prefetch compressés (« MAM ») de Windows 8 et suivants.
pub fn xpress_huffman_stream(input: &[u8], out_len: usize) -> Option<Vec<u8>> {
    xpress_huffman_longueur(input, out_len).map(|(out, _)| out)
}

/// Comme `xpress_huffman_stream`, avec le nombre d'octets compressés lus : rien
/// d'autre ne dit où un tel flux s'arrête (carving).
pub(crate) fn xpress_huffman_longueur(input: &[u8], out_len: usize) -> Option<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len.min(64 << 20));
    let mut pos = 0usize;
    while out.len() < out_len {
        let table = input.get(pos..pos + 256)?;
        let mut lens = [0u8; 512];
        for (i, &b) in table.iter().enumerate() {
            lens[2 * i] = b & 0x0F;
            lens[2 * i + 1] = b >> 4;
        }
        let code = Huffman::new(&lens, 15)?;
        let mut bits = XpressBits { b: input, pos: pos + 256, next: 0, extra: 16, overrun: 0 };
        bits.next = bits.word() << 16 | bits.word();
        let block_end = out.len().saturating_add(65536).min(out_len);
        while out.len() < block_end {
            let (sym, len) = code.decode(bits.next >> 17)?;
            bits.consume(len);
            if sym < 256 {
                out.push(sym as u8);
                continue;
            }
            let sym = sym - 256;
            let mut length = (sym & 0x0F) as usize;
            let offset_bits = sym >> 4;
            if length == 15 {
                length = bits.byte()? as usize;
                if length == 255 {
                    length = bits.u16()? as usize;
                    if length < 15 {
                        return None;
                    }
                    length -= 15;
                }
                length += 15;
            }
            length += 3;
            let offset = if offset_bits == 0 { 1 } else { (bits.next >> (32 - offset_bits)) as usize + (1 << offset_bits) };
            bits.consume(offset_bits);
            if offset > out.len() || length > out_len - out.len() {
                return None;
            }
            let from = out.len() - offset;
            for k in 0..length {
                let c = out[from + k];
                out.push(c);
            }
            if bits.overrun > 2 {
                return None;
            }
        }
        pos = bits.pos;
    }
    Some((out, pos))
}

// ------------------------------------------------------------------ LZX

/// Fenêtre de 32 Kio des fichiers WIM et WOF : 30 emplacements de déplacement.
const LZX_OFFSET_SLOTS: usize = 30;
const LZX_MAIN_SYMS: usize = 256 + LZX_OFFSET_SLOTS * 8;
const LZX_LEN_SYMS: usize = 249;
/// Marge pour les répétitions qui débordent de la liste de longueurs.
const LZX_LENS_SLACK: usize = 64;
const LZX_E8_FILE_SIZE: i64 = 12_000_000;

/// Bits supplémentaires et base (déplacement « formaté », avant retrait de 2)
/// de chaque emplacement de déplacement.
const LZX_EXTRA: [u32; LZX_OFFSET_SLOTS] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const LZX_BASE: [u32; LZX_OFFSET_SLOTS] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
];

/// Flux de bits LZX : mots de 16 bits petit-boutistes, bits pris par la tête.
struct LzxBits<'a> {
    b: &'a [u8],
    next: usize,
    buf: u32,
    left: u32,
    overrun: u32,
}

impl LzxBits<'_> {
    fn ensure(&mut self, n: u32) {
        while self.left < n {
            let w = match self.b.get(self.next..self.next + 2) {
                Some(w) => {
                    self.next += 2;
                    u16::from_le_bytes([w[0], w[1]]) as u32
                }
                None => {
                    self.overrun += 1;
                    0
                }
            };
            self.buf |= w << (16 - self.left);
            self.left += 16;
        }
    }
    fn peek(&self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            self.buf >> (32 - n)
        }
    }
    fn remove(&mut self, n: u32) {
        self.buf = if n >= 32 { 0 } else { self.buf << n };
        self.left -= n;
    }
    fn read(&mut self, n: u32) -> u32 {
        self.ensure(n);
        let v = self.peek(n);
        self.remove(n);
        v
    }
    fn sym(&mut self, h: &Huffman) -> Option<u32> {
        self.ensure(h.max_len);
        let (s, l) = h.decode(self.peek(h.max_len))?;
        self.remove(l);
        Some(s)
    }
    /// Aligne sur le mot de 16 bits suivant, comme le veut l'en-tête d'un bloc
    /// non compressé : le reste du mot entamé est sauté, ou le mot entier s'il
    /// n'était pas entamé (particularité du format).
    fn align(&mut self) -> Option<()> {
        self.ensure(16);
        if self.overrun > 0 {
            return None;
        }
        if self.left > 16 {
            // Un mot entier a été chargé d'avance : il appartient à la suite.
            self.next -= 2;
        }
        self.buf = 0;
        self.left = 0;
        Some(())
    }
    fn u32_raw(&mut self) -> Option<u32> {
        let v = self.b.get(self.next..self.next + 4)?;
        self.next += 4;
        Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    }
}

/// Lit des longueurs de mots codées par le « précode », en différence avec les
/// longueurs du bloc précédent (`lens[start..start + count]`). Une répétition
/// peut déborder dans la marge, comme chez les autres décodeurs.
fn lzx_read_lens(bits: &mut LzxBits, lens: &mut [u8], start: usize, count: usize) -> Option<()> {
    let mut pre_lens = [0u8; 20];
    for l in &mut pre_lens {
        *l = bits.read(4) as u8;
    }
    let pre = Huffman::new(&pre_lens, 15)?;
    let end = start + count;
    let mut i = start;
    let delta = |old: u8, p: u32| ((old as u32 + 17 - p) % 17) as u8;
    while i < end {
        let p = bits.sym(&pre)?;
        let (run, value) = match p {
            0..=16 => (1, delta(*lens.get(i)?, p)),
            17 => (4 + bits.read(4) as usize, 0),
            18 => (20 + bits.read(5) as usize, 0),
            _ => {
                let run = 4 + bits.read(1) as usize;
                let q = bits.sym(&pre)?;
                if q > 17 {
                    return None;
                }
                (run, delta(*lens.get(i)?, q))
            }
        };
        for _ in 0..run {
            *lens.get_mut(i)? = value;
            i += 1;
        }
    }
    Some(())
}

/// Décompresse un bloc LZX de fichier WIM ou WOF (`out_len` ≤ 32 Kio).
pub fn lzx(input: &[u8], out_len: usize) -> Option<Vec<u8>> {
    if out_len > 32768 {
        return None;
    }
    let mut main_lens = [0u8; LZX_MAIN_SYMS + LZX_LENS_SLACK];
    let mut len_lens = [0u8; LZX_LEN_SYMS + LZX_LENS_SLACK];
    let mut recent = [1u32; 3];
    let mut bits = LzxBits { b: input, next: 0, buf: 0, left: 0, overrun: 0 };
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    // Fin cumulée des blocs : une correspondance qui déborde d'un bloc compte dans le suivant.
    let mut block_end = 0usize;
    while out.len() < out_len {
        bits.ensure(4);
        let block_type = bits.read(3);
        let size = if bits.read(1) == 1 { 32768 } else { bits.read(16) as usize };
        if size == 0 {
            return None;
        }
        block_end = (block_end + size).min(out_len);
        match block_type {
            1 | 2 => {
                let mut aligned = None;
                if block_type == 2 {
                    let mut al = [0u8; 8];
                    for l in &mut al {
                        *l = bits.read(3) as u8;
                    }
                    aligned = Some(Huffman::new(&al, 7)?);
                }
                lzx_read_lens(&mut bits, &mut main_lens, 0, 256)?;
                lzx_read_lens(&mut bits, &mut main_lens, 256, LZX_MAIN_SYMS - 256)?;
                lzx_read_lens(&mut bits, &mut len_lens, 0, LZX_LEN_SYMS)?;
                let main = Huffman::new(&main_lens[..LZX_MAIN_SYMS], 16)?;
                let lens = Huffman::new(&len_lens[..LZX_LEN_SYMS], 16)?;
                while out.len() < block_end {
                    let sym = bits.sym(&main)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                        continue;
                    }
                    let s = sym - 256;
                    let slot = s / 8;
                    let mut length = s % 8;
                    if length == 7 {
                        length += bits.sym(&lens)? as usize;
                    }
                    length += 2;
                    let offset = if slot < 3 {
                        let o = recent[slot];
                        recent[slot] = recent[0];
                        o
                    } else {
                        let extra = LZX_EXTRA[slot];
                        let v = match &aligned {
                            Some(a) if extra >= 3 => bits.read(extra - 3) << 3 | bits.sym(a)?,
                            _ => bits.read(extra),
                        };
                        recent[2] = recent[1];
                        recent[1] = recent[0];
                        LZX_BASE[slot] + v - 2
                    };
                    recent[0] = offset;
                    let offset = offset as usize;
                    if offset == 0 || offset > out.len() || length > out_len - out.len() {
                        return None;
                    }
                    let from = out.len() - offset;
                    for k in 0..length {
                        let c = out[from + k];
                        out.push(c);
                    }
                }
            }
            3 => {
                bits.align()?;
                for r in &mut recent {
                    *r = bits.u32_raw()?;
                    if *r == 0 {
                        return None;
                    }
                }
                let n = block_end.saturating_sub(out.len());
                out.extend_from_slice(bits.b.get(bits.next..bits.next + n)?);
                bits.next += n;
                if size % 2 == 1 {
                    bits.next += 1;
                }
            }
            _ => return None,
        }
        if bits.overrun > 2 {
            return None;
        }
    }
    e8_undo(&mut out);
    Some(out)
}

/// Annule la traduction des appels x86 (`E8 rel32` → adresse absolue) faite
/// par le compresseur, sur tout le bloc sauf ses 10 derniers octets.
fn e8_undo(data: &mut [u8]) {
    if data.len() <= 10 {
        return;
    }
    let mut i = 0usize;
    while i < data.len() - 10 {
        if data[i] != 0xE8 {
            i += 1;
            continue;
        }
        let abs = i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]) as i64;
        let pos = i as i64;
        let rel = if abs >= 0 {
            (abs < LZX_E8_FILE_SIZE).then(|| abs - pos)
        } else {
            (abs >= -pos).then(|| abs + LZX_E8_FILE_SIZE)
        };
        if let Some(rel) = rel {
            data[i + 1..i + 5].copy_from_slice(&(rel as i32).to_le_bytes());
        }
        i += 5;
    }
}

/// Lit le point d'analyse WOF : (fournisseur, algorithme). Fournisseur 1 :
/// WIMBoot (données dans un fichier WIM externe) ; 2 : fichier (CompactOS).
pub fn reparse_info(content: &[u8]) -> Option<(u32, u32)> {
    if content.len() < 24 || le16(content, 4) < 16 {
        return None;
    }
    let le = |o: usize| u32::from_le_bytes([content[o], content[o + 1], content[o + 2], content[o + 3]]);
    Some((le(12), le(20)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_canonique() {
        // Longueurs 1, 2, 3, 3 : mots 0, 10, 110, 111.
        let h = Huffman::new(&[1, 2, 3, 3], 15).unwrap();
        assert_eq!(h.decode(0b0 << 14).unwrap(), (0, 1));
        assert_eq!(h.decode(0b10 << 13).unwrap(), (1, 2));
        assert_eq!(h.decode(0b110 << 12).unwrap(), (2, 3));
        assert_eq!(h.decode(0b111 << 12).unwrap(), (3, 3));
        // Sur-souscrit : refusé.
        assert!(Huffman::new(&[1, 1, 1], 15).is_none());
        // Mots longs (au-delà de la table directe) : longueurs 1, 2, …, 15, 15.
        let lens: Vec<u8> = (1..=15).chain([15]).collect();
        let h = Huffman::new(&lens, 15).unwrap();
        assert_eq!(h.decode(0x7FFE).unwrap(), (14, 15));
        assert_eq!(h.decode(0x7FFF).unwrap(), (15, 15));
        assert_eq!(h.decode(0x7FF0).unwrap(), (11, 12));
    }

    #[test]
    fn e8_traduction_annulee() {
        // Appel à la position 0 vers +0x10 : traduit en 0x10 + 0 ; annulé : 0x10.
        let mut d = vec![0u8; 32];
        d[0] = 0xE8;
        d[1..5].copy_from_slice(&0x14i32.to_le_bytes());
        d[8] = 0xE8;
        d[9..13].copy_from_slice(&(-3i32).to_le_bytes()); // -3 ≥ -8 : compensation
        e8_undo(&mut d);
        assert_eq!(i32::from_le_bytes(d[1..5].try_into().unwrap()), 0x14);
        assert_eq!(i32::from_le_bytes(d[9..13].try_into().unwrap()), -3 + 12_000_000);
    }

    #[test]
    fn donnees_tronquees_refusees() {
        assert!(xpress_huffman(&[0u8; 10], 100).is_none());
        assert!(lzx(&[], 100).is_none());
        assert!(lzx(&[0xFF; 3], 100).is_none());
        // Table de Huffman vide : aucun symbole décodable.
        assert!(xpress_huffman(&[0u8; 300], 10).is_none());
    }
}

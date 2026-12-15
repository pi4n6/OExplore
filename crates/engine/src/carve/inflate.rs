//! CRC-32 et décompression DEFLATE (RFC 1951) : le strict nécessaire pour
//! recalculer les sommes de contrôle des PNG, ZIP et gzip retrouvés par
//! carving. Rien n'est gardé de ce qui est décompressé : seuls comptent la
//! longueur, la somme de contrôle et le nombre d'octets compressés consommés.
//!
//! Les données viennent de l'espace non alloué, où tout peut se trouver : une
//! incohérence rend `None`, jamais de panique ni de boucle sans fin.

use super::Reader;

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC: [u32; 256] = crc_table();

/// CRC-32 (celui de ZIP, gzip et PNG), calculé au fil de l'eau.
#[derive(Clone, Copy)]
pub struct Crc32(u32);

impl Crc32 {
    pub fn new() -> Crc32 {
        Crc32(!0)
    }
    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for &b in data {
            c = CRC[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }
    pub fn finish(self) -> u32 {
        !self.0
    }
}

/// Les codes d'au plus `FAST` bits sont résolus par une table directe.
const FAST: u32 = 9;

struct Huffman {
    /// Nombre de codes de chaque longueur.
    count: [u16; 16],
    /// Symboles rangés par longueur de code, puis par valeur.
    symbol: [u16; 288],
    /// Par suite de `FAST` bits : `longueur << 9 | symbole`, ou 0.
    fast: [u16; 1 << FAST],
}

impl Huffman {
    /// Construit la table d'un code canonique. Le second élément est le nombre
    /// de codes restés libres (0 : code complet). `None` : longueurs impossibles.
    fn new(lengths: &[u8]) -> Option<(Huffman, i32)> {
        let mut h = Huffman { count: [0; 16], symbol: [0; 288], fast: [0; 1 << FAST] };
        for &l in lengths {
            h.count[(l & 15) as usize] += 1;
        }
        let mut left = 1i32;
        for len in 1..16 {
            left = (left << 1) - h.count[len] as i32;
            if left < 0 {
                return None;
            }
        }
        let (mut offs, mut next) = ([0u16; 16], [0u32; 16]);
        let mut code = 0u32;
        for len in 1..16 {
            let before = if len == 1 { 0 } else { h.count[len - 1] };
            offs[len] = offs[len - 1] + before;
            code = (code + before as u32) << 1;
            next[len] = code;
        }
        for (sym, &l) in lengths.iter().enumerate() {
            let len = (l & 15) as usize;
            if len == 0 {
                continue;
            }
            h.symbol[offs[len] as usize] = sym as u16;
            offs[len] += 1;
            let c = next[len];
            next[len] += 1;
            if len as u32 <= FAST {
                // DEFLATE lit les codes bit de poids fort en premier.
                let mut k = (c.reverse_bits() >> (32 - len)) as usize;
                while k < 1 << FAST {
                    h.fast[k] = (len as u16) << 9 | sym as u16;
                    k += 1 << len;
                }
            }
        }
        Some((h, left))
    }
}

struct Bits<'r, 'a> {
    r: &'r mut Reader<'a>,
    pos: u64,
    end: u64,
    buf: u64,
    cnt: u32,
}

impl Bits<'_, '_> {
    fn fill(&mut self) {
        while self.cnt <= 56 && self.pos < self.end {
            let Some(b) = self.r.byte(self.pos) else { break };
            self.buf |= (b as u64) << self.cnt;
            self.cnt += 8;
            self.pos += 1;
        }
    }

    /// Les `n` bits suivants (16 au plus).
    fn bits(&mut self, n: u32) -> Option<u32> {
        if self.cnt < n {
            self.fill();
            if self.cnt < n {
                return None;
            }
        }
        let v = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.cnt -= n;
        Some(v)
    }

    fn decode(&mut self, h: &Huffman) -> Option<u16> {
        if self.cnt < 15 {
            self.fill();
        }
        let e = h.fast[(self.buf & ((1 << FAST) - 1)) as usize];
        let len = (e >> 9) as u32;
        if e != 0 && len <= self.cnt {
            self.buf >>= len;
            self.cnt -= len;
            return Some(e & 511);
        }
        // Code long, ou fin du flux : décodage bit à bit.
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= self.bits(1)? as i32;
            let count = h.count[len] as i32;
            if code - count < first {
                return h.symbol.get((index + code - first) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

/// Sortie de la décompression : seule la fenêtre de 32 Kio est conservée.
struct Out {
    win: Vec<u8>,
    len: u64,
    max: u64,
    crc: Crc32,
}

impl Out {
    fn push(&mut self, b: u8) -> Option<()> {
        if self.len >= self.max {
            return None;
        }
        self.win[(self.len & 32767) as usize] = b;
        self.len += 1;
        self.crc.update(&[b]);
        Some(())
    }
    fn copy(&mut self, dist: u64, len: usize) -> Option<()> {
        if dist > self.len || dist > 32768 {
            return None;
        }
        for _ in 0..len {
            let b = self.win[((self.len - dist) & 32767) as usize];
            self.push(b)?;
        }
        Some(())
    }
}

fn fixed() -> Option<(Huffman, Huffman)> {
    let mut l = [8u8; 288];
    l[144..256].fill(9);
    l[256..280].fill(7);
    Some((Huffman::new(&l)?.0, Huffman::new(&[5u8; 30])?.0))
}

fn dynamic(b: &mut Bits) -> Option<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let nlen = b.bits(5)? as usize + 257;
    let ndist = b.bits(5)? as usize + 1;
    let ncode = b.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return None;
    }
    let mut lengths = [0u8; 19];
    for &o in &ORDER[..ncode] {
        lengths[o] = b.bits(3)? as u8;
    }
    let (lencode, left) = Huffman::new(&lengths)?;
    if left != 0 {
        return None;
    }
    let mut lengths = [0u8; 320];
    let mut i = 0;
    while i < nlen + ndist {
        let sym = b.decode(&lencode)?;
        if sym < 16 {
            lengths[i] = sym as u8;
            i += 1;
            continue;
        }
        let (value, repeat) = match sym {
            16 if i == 0 => return None,
            16 => (lengths[i - 1], 3 + b.bits(2)?),
            17 => (0, 3 + b.bits(3)?),
            _ => (0, 11 + b.bits(7)?),
        };
        let repeat = repeat as usize;
        if i + repeat > nlen + ndist {
            return None;
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return None; // pas de symbole de fin de bloc
    }
    // Un code incomplet n'est admis que s'il ne compte qu'un seul symbole.
    let (lit, left) = Huffman::new(&lengths[..nlen])?;
    if left != 0 && nlen != (lit.count[0] + lit.count[1]) as usize {
        return None;
    }
    let (dist, left) = Huffman::new(&lengths[nlen..nlen + ndist])?;
    if left != 0 && ndist != (dist.count[0] + dist.count[1]) as usize {
        return None;
    }
    Some((lit, dist))
}

fn block(b: &mut Bits, out: &mut Out, lit: &Huffman, dist: &Huffman) -> Option<()> {
    const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    loop {
        let sym = b.decode(lit)? as usize;
        if sym < 256 {
            out.push(sym as u8)?;
        } else if sym == 256 {
            return Some(());
        } else {
            let i = sym - 257;
            let len = *LBASE.get(i)? as usize + b.bits(LEXT[i] as u32)? as usize;
            let d = b.decode(dist)? as usize;
            let distance = *DBASE.get(d)? as u64 + b.bits(DEXT[d] as u32)? as u64;
            out.copy(distance, len)?;
        }
    }
}

pub struct Inflated {
    /// Octets compressés lus, du début du flux à la fin de son dernier bloc.
    pub consumed: u64,
    /// Taille des données décompressées.
    pub out_len: u64,
    /// CRC-32 des données décompressées.
    pub crc: u32,
}

/// Décompresse le flux DEFLATE qui commence à `start` (position dans le
/// candidat), sans lire plus de `comp_max` octets ni produire plus de `out_max`.
pub fn inflate(r: &mut Reader, start: u64, comp_max: u64, out_max: u64) -> Option<Inflated> {
    let end = start.saturating_add(comp_max).min(r.limit());
    let mut b = Bits { r, pos: start, end, buf: 0, cnt: 0 };
    let mut out = Out { win: vec![0u8; 32768], len: 0, max: out_max, crc: Crc32::new() };
    let mut fixed_codes = None;
    loop {
        let last = b.bits(1)?;
        match b.bits(2)? {
            0 => {
                // Bloc non compressé : on se recale sur un octet.
                let drop = b.cnt % 8;
                b.buf >>= drop;
                b.cnt -= drop;
                let len = b.bits(16)?;
                if b.bits(16)? != !len & 0xFFFF {
                    return None;
                }
                for _ in 0..len {
                    let v = b.bits(8)? as u8;
                    out.push(v)?;
                }
            }
            1 => {
                if fixed_codes.is_none() {
                    fixed_codes = Some(fixed()?);
                }
                let (lit, dist) = fixed_codes.as_ref()?;
                block(&mut b, &mut out, lit, dist)?;
            }
            2 => {
                let (lit, dist) = dynamic(&mut b)?;
                block(&mut b, &mut out, &lit, &dist)?;
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
    }
    // Les octets entiers lus d'avance n'appartiennent pas au flux.
    let consumed = b.pos - start - (b.cnt / 8) as u64;
    Some(Inflated { consumed, out_len: out.len, crc: out.crc.finish() })
}

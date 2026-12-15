//! Lecture bit à bit, poids fort d'abord, d'un flux sans octets d'émulation
//! (MPEG-1, MPEG-2, MPEG-4 Part 2). Au-delà de la fin, `voir` rend des zéros
//! et `lire` échoue.

use crate::Erreur;

#[derive(Clone)]
pub struct Lecteur<'a> {
    d: &'a [u8],
    /// Position en bits.
    pos: usize,
}

pub const TRONQUE: Erreur = Erreur::Incoherent("flux vidéo tronqué");

impl<'a> Lecteur<'a> {
    pub fn new(d: &'a [u8]) -> Lecteur<'a> {
        Lecteur { d, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn total(&self) -> usize {
        self.d.len() * 8
    }

    /// Place le lecteur au bit `pos` (au plus à la fin).
    pub fn placer(&mut self, pos: usize) {
        self.pos = pos.min(self.total());
    }

    pub fn reste(&self) -> usize {
        self.total().saturating_sub(self.pos)
    }

    /// Les `n` prochains bits (n ≤ 32) sans avancer ; des zéros au-delà de la fin.
    pub fn voir(&self, n: u32) -> u32 {
        debug_assert!(n <= 32);
        if n == 0 {
            return 0;
        }
        let octet = self.pos / 8;
        let mut v = 0u64;
        for k in 0..5 {
            v = (v << 8) | *self.d.get(octet + k).unwrap_or(&0) as u64;
        }
        let decalage = self.pos % 8;
        ((v << decalage) >> (40 - n)) as u32 & (((1u64 << n) - 1) as u32)
    }

    pub fn sauter(&mut self, n: usize) -> Result<(), Erreur> {
        if self.pos + n > self.total() {
            return Err(TRONQUE);
        }
        self.pos += n;
        Ok(())
    }

    pub fn lire(&mut self, n: u32) -> Result<u32, Erreur> {
        let v = self.voir(n);
        self.sauter(n as usize)?;
        Ok(v)
    }

    pub fn bit(&mut self) -> Result<bool, Erreur> {
        Ok(self.lire(1)? == 1)
    }

    /// Bit de contrôle (marker_bit) : toléré à 0, comme les décodeurs usuels.
    pub fn marqueur(&mut self) -> Result<(), Erreur> {
        self.lire(1).map(|_| ())
    }

    /// Entier signé sur `n` bits, complément à deux.
    pub fn signe(&mut self, n: u32) -> Result<i32, Erreur> {
        let v = self.lire(n)? as i32;
        Ok(if n > 0 && v >= 1 << (n - 1) { v - (1 << n) } else { v })
    }
}

/// Lecteur qui peut avancer : celui qui échoue au-delà de la fin
/// (`Lecteur`), celui qui imite ffmpeg (`LecteurFf`).
pub trait Bits {
    /// Les `n` prochains bits (n ≤ 32) sans avancer ; des zéros au-delà de la fin.
    fn voir(&self, n: u32) -> u32;
    fn avancer(&mut self, n: usize) -> Result<(), Erreur>;
}

impl Bits for Lecteur<'_> {
    fn voir(&self, n: u32) -> u32 {
        Lecteur::voir(self, n)
    }
    fn avancer(&mut self, n: usize) -> Result<(), Erreur> {
        self.sauter(n)
    }
}

/// Lecture à la manière du `GetBitContext` (vérifié) de ffmpeg : au-delà de
/// la fin, des zéros, et la position s'arrête 8 bits après la fin ; `reste`
/// peut donc être négatif. Pour les décodeurs qui reproduisent ffmpeg jusque
/// dans ses arrêts sur `get_bits_left` (Theora, VC-1).
#[derive(Clone)]
pub struct LecteurFf<'a> {
    d: &'a [u8],
    pos: usize,
    /// Taille annoncée au lecteur, en bits (`size_in_bits`).
    fin: usize,
}

impl<'a> LecteurFf<'a> {
    pub fn new(d: &'a [u8]) -> LecteurFf<'a> {
        LecteurFf { d, pos: 0, fin: d.len() * 8 }
    }

    /// Lecteur annoncé pour les `octets` premiers octets de `d` ; au-delà, il
    /// lit encore la suite de `d` (puis des zéros), comme ffmpeg qui lit la
    /// mémoire qui suit une tranche.
    pub fn borne(d: &'a [u8], octets: usize) -> LecteurFf<'a> {
        LecteurFf { d, pos: 0, fin: octets.min(d.len()) * 8 }
    }

    /// Bits restants (`get_bits_left`), de -8 à la taille.
    pub fn reste(&self) -> isize {
        self.fin as isize - self.pos as isize
    }

    pub fn voir(&self, n: u32) -> u32 {
        Lecteur { d: self.d, pos: self.pos }.voir(n)
    }

    pub fn sauter(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.fin + 8);
    }

    pub fn lire(&mut self, n: u32) -> u32 {
        let v = self.voir(n);
        self.sauter(n as usize);
        v
    }

    pub fn bit(&mut self) -> bool {
        self.lire(1) == 1
    }

    /// Code unaire (`get_unary`) : jusqu'à `max` bits, arrêté par le premier
    /// bit qui vaut `arret`.
    pub fn unaire(&mut self, arret: bool, max: u32) -> u32 {
        let mut n = 0;
        while n < max && self.bit() != arret {
            n += 1;
        }
        n
    }
}

impl Bits for LecteurFf<'_> {
    fn voir(&self, n: u32) -> u32 {
        LecteurFf::voir(self, n)
    }
    fn avancer(&mut self, n: usize) -> Result<(), Erreur> {
        self.sauter(n);
        Ok(())
    }
}

/// Positions des codes de départ 00 00 01 xx : (position du premier 00, xx).
pub fn codes_de_depart(d: &[u8]) -> Vec<(usize, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < d.len() {
        if d[i + 2] > 1 {
            i += 3;
        } else if d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1 {
            out.push((i, d[i + 3]));
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn lecture_et_codes() {
        let d = [0b1011_0011, 0xFF, 0x00, 0x01];
        let mut l = Lecteur::new(&d);
        assert_eq!(l.voir(3), 0b101);
        assert_eq!(l.lire(4).unwrap(), 0b1011);
        assert_eq!(l.lire(12).unwrap(), 0b0011_1111_1111);
        assert_eq!(l.signe(4).unwrap(), 0);
        assert_eq!(l.lire(12).unwrap(), 1);
        assert!(l.lire(1).is_err());
        assert_eq!(l.voir(8), 0);
        let mut l = Lecteur::new(&[0xF0]);
        assert_eq!(l.signe(4).unwrap(), -1);
        assert_eq!(codes_de_depart(&[0, 0, 0, 1, 0xB3, 0, 0, 1, 0, 9]), vec![(1, 0xB3), (5, 0)]);
    }
}

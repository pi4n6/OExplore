//! Lecture bit à bit d'une RBSP (unité NAL sans ses octets d'émulation).

use crate::Erreur;

/// Charge utile d'une unité NAL, sans son octet d'en-tête ni les octets
/// 0x03 d'émulation (00 00 03 → 00 00).
pub fn rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal.iter().skip(1) {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

pub struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    /// Position du bit d'arrêt de la RBSP (dernier bit à 1).
    arret: usize,
    /// Bits lus au-delà de la fin (CABAC lit des zéros, sans erreur).
    pub depasse: usize,
}

const TRONQUE: Erreur = Erreur::Incoherent("flux H.264 tronqué");

impl<'a> Bits<'a> {
    pub fn new(d: &'a [u8]) -> Bits<'a> {
        let arret = d.iter().rposition(|&b| b != 0).map_or(0, |i| i * 8 + 7 - d[i].trailing_zeros() as usize);
        Bits { d, pos: 0, arret, depasse: 0 }
    }

    pub fn aligne(&self) -> bool {
        self.pos.is_multiple_of(8)
    }

    fn brut(&self, p: usize) -> u32 {
        self.d.get(p / 8).map_or(0, |b| ((b >> (7 - p % 8)) & 1) as u32)
    }

    pub fn bit(&mut self) -> Result<u32, Erreur> {
        if self.pos >= self.d.len() * 8 {
            return Err(TRONQUE);
        }
        let b = self.brut(self.pos);
        self.pos += 1;
        Ok(b)
    }

    /// Bit pour CABAC : au-delà de la fin, des zéros, comptés.
    pub fn bit_cabac(&mut self) -> u32 {
        if self.pos >= self.d.len() * 8 {
            self.depasse += 1;
            self.pos += 1;
            return 0;
        }
        let b = self.brut(self.pos);
        self.pos += 1;
        b
    }

    pub fn bits(&mut self, n: u32) -> Result<u32, Erreur> {
        debug_assert!(n <= 32);
        if self.pos + n as usize > self.d.len() * 8 {
            return Err(TRONQUE);
        }
        let mut v = 0u64;
        for i in 0..n as usize {
            v = (v << 1) | self.brut(self.pos + i) as u64;
        }
        self.pos += n as usize;
        Ok(v as u32)
    }

    /// Les `n` prochains bits sans avancer (des zéros au-delà de la fin).
    pub fn voir(&self, n: u32) -> u32 {
        let mut v = 0u32;
        for i in 0..n as usize {
            v = (v << 1) | self.brut(self.pos + i);
        }
        v
    }

    pub fn sauter(&mut self, n: usize) -> Result<(), Erreur> {
        if self.pos + n > self.d.len() * 8 {
            return Err(TRONQUE);
        }
        self.pos += n;
        Ok(())
    }

    pub fn drapeau(&mut self) -> Result<bool, Erreur> {
        Ok(self.bit()? == 1)
    }

    /// Exp-Golomb non signé, ue(v).
    pub fn ue(&mut self) -> Result<u32, Erreur> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return Err(Erreur::Incoherent("code Exp-Golomb démesuré"));
            }
        }
        if zeros == 0 {
            return Ok(0);
        }
        let suffixe = self.bits(zeros)? as u64;
        u32::try_from((1u64 << zeros) - 1 + suffixe).map_err(|_| Erreur::Incoherent("code Exp-Golomb démesuré"))
    }

    /// Exp-Golomb signé, se(v).
    pub fn se(&mut self) -> Result<i32, Erreur> {
        let k = self.ue()? as i64;
        Ok(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) } as i32)
    }

    /// more_rbsp_data() : reste-t-il des données avant le bit d'arrêt ?
    pub fn encore(&self) -> bool {
        self.pos < self.arret
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn exp_golomb_et_emulation() {
        assert_eq!(rbsp(&[0x65, 0, 0, 3, 1, 0, 0, 3]), vec![0, 0, 1, 0, 0]);
        // 1 | 010 | 011 | 00100 | 00101 → ue 0, 1, 2, 3, 4 ; puis se de 00110 = 3 → 2... 
        let d = [0b1010_0110, 0b0100_0010, 0b1001_1010, 0b0000_0000];
        let mut b = Bits::new(&d);
        assert_eq!((b.ue().unwrap(), b.ue().unwrap(), b.ue().unwrap(), b.ue().unwrap(), b.ue().unwrap()), (0, 1, 2, 3, 4));
        assert_eq!(b.se().unwrap(), 3); // 00110 = codeNum 5 → +3
        assert!(!b.encore());
        // Trop de zéros : erreur, pas de boucle.
        assert!(Bits::new(&[0; 8]).ue().is_err());
    }
}

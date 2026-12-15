//! Moteur de décodage arithmétique CABAC (norme H.264, 9.3.1.2 et 9.3.3.2).

use super::bits::Bits;
use super::tables::{CABAC_INIT_I, RANGE_LPS, TRANS_LPS};
use crate::Erreur;

/// Bits que CABAC peut lire au-delà de la fin des données avant qu'on
/// conclue à un flux tronqué ou faux.
const DEPASSEMENT_MAX: usize = 64;

pub struct Cabac<'a> {
    pub b: Bits<'a>,
    range: u32,
    offset: u32,
    /// (pStateIdx, valMPS) des contextes 0 à 1023.
    ctx: [(u8, u8); 1024],
}

impl<'a> Cabac<'a> {
    /// Initialise contextes (tranche I) et moteur ; `b` est aligné sur un
    /// octet ; `qp` : SliceQPY (QP'Y moins QpBdOffsetY, 9.3.1.1).
    pub fn new(mut b: Bits<'a>, qp: i32) -> Result<Cabac<'a>, Erreur> {
        let mut ctx = [(0u8, 0u8); 1024];
        let qp = qp.clamp(0, 51);
        for (c, &[m, n]) in ctx.iter_mut().zip(CABAC_INIT_I.iter()) {
            let pre = (((m as i32 * qp) >> 4) + n as i32).clamp(1, 126);
            *c = if pre <= 63 { ((63 - pre) as u8, 0) } else { ((pre - 64) as u8, 1) };
        }
        let offset = b.bits(9)?;
        if offset >= 510 {
            return Err(Erreur::Incoherent("CABAC : valeur initiale interdite"));
        }
        Ok(Cabac { b, range: 510, offset, ctx })
    }

    fn renorm(&mut self) {
        while self.range < 256 {
            self.range <<= 1;
            self.offset = (self.offset << 1) | self.b.bit_cabac();
        }
    }

    pub fn verifier(&self) -> Result<(), Erreur> {
        if self.b.depasse > DEPASSEMENT_MAX {
            return Err(Erreur::Incoherent("CABAC : données de tranche épuisées"));
        }
        Ok(())
    }

    pub fn decision(&mut self, i: usize) -> u32 {
        let (etat, mps) = self.ctx[i];
        let lps = RANGE_LPS[etat as usize][((self.range >> 6) & 3) as usize] as u32;
        self.range -= lps;
        let bin;
        if self.offset >= self.range {
            bin = 1 - mps as u32;
            self.offset -= self.range;
            self.range = lps;
            self.ctx[i] = (TRANS_LPS[etat as usize], if etat == 0 { 1 - mps } else { mps });
        } else {
            bin = mps as u32;
            self.ctx[i].0 = (etat + 1).min(62);
        }
        self.renorm();
        bin
    }

    pub fn contournement(&mut self) -> u32 {
        self.offset = (self.offset << 1) | self.b.bit_cabac();
        if self.offset >= self.range {
            self.offset -= self.range;
            1
        } else {
            0
        }
    }

    /// Échantillons d'un macrobloc I_PCM (`n` de `bd` bits), lus après la
    /// terminaison du moteur : ils commencent à l'octet suivant le dernier
    /// bit lu (9.3.1.2) ; le moteur repart ensuite, contextes conservés.
    pub fn pcm(&mut self, n: usize, bd: u32) -> Result<Vec<u16>, Erreur> {
        if self.b.depasse > 0 {
            return Err(Erreur::Incoherent("CABAC : I_PCM au-delà des données"));
        }
        while !self.b.aligne() {
            self.b.bit()?;
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.b.bits(bd)? as u16);
        }
        self.range = 510;
        self.offset = self.b.bits(9)?;
        if self.offset >= 510 {
            return Err(Erreur::Incoherent("CABAC : valeur initiale interdite"));
        }
        Ok(out)
    }

    pub fn terminaison(&mut self) -> u32 {
        self.range -= 2;
        if self.offset >= self.range {
            1
        } else {
            self.renorm();
            0
        }
    }
}

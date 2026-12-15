//! Décodage des codes à longueur variable (MPEG-1, MPEG-2, MPEG-4 Part 2) par
//! une table d'accès direct : les `bits` prochains bits donnent le code et sa
//! longueur. Les tables sont construites une fois, à la première image.

use crate::bits::Bits;
use crate::Erreur;

pub struct Vlc {
    bits: u32,
    /// Pour chaque valeur des `bits` prochains bits : (longueur, rang du code) ;
    /// longueur 0 : aucun code ne commence ainsi.
    table: Vec<(u8, u16)>,
}

impl Vlc {
    /// `codes` : (code, longueur) ; le rang dans la liste est la valeur rendue.
    /// Les codes ne doivent pas avoir de préfixe commun (contrôlé par les essais).
    pub fn new(codes: &[(u32, u8)]) -> Vlc {
        let bits = codes.iter().map(|c| c.1 as u32).max().unwrap_or(1);
        let mut table = vec![(0u8, 0u16); 1 << bits];
        for (rang, &(code, l)) in codes.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let debut = (code as usize) << (bits - l as u32);
            let n = 1usize << (bits - l as u32);
            for t in &mut table[debut..debut + n] {
                *t = (l, rang as u16);
            }
        }
        Vlc { bits, table }
    }

    pub fn lire<B: Bits>(&self, l: &mut B) -> Result<usize, Erreur> {
        let (n, rang) = self.table[l.voir(self.bits) as usize];
        if n == 0 {
            return Err(Erreur::Incoherent("code à longueur variable inconnu"));
        }
        l.avancer(n as usize)?;
        Ok(rang as usize)
    }
}

/// Codes longs (jusqu'à 32 bits : termes continus du MPEG-4 de Microsoft) :
/// tables à plusieurs niveaux, comme ffmpeg. Le premier niveau lit
/// `PREMIER` bits ; un préfixe commun à des codes plus longs mène à une
/// sous-table, qui lit au plus `PREMIER` bits de plus, et ainsi de suite.
pub struct VlcLong {
    /// Entrées de toutes les tables, bout à bout : (longueur, valeur) ;
    /// longueur 0 : pas de code ; longueur > 32 : sous-table (valeur : début,
    /// longueur - 32 : bits qu'elle lit).
    entrees: Vec<(u8, u32)>,
    premier: u32,
}

impl VlcLong {
    const PREMIER: u32 = 9;

    /// `codes` : (code, longueur) ; le rang dans la liste est la valeur rendue.
    pub fn new(codes: &[(u32, u8)]) -> VlcLong {
        let mut v = VlcLong { entrees: Vec::new(), premier: Self::PREMIER };
        let tous: Vec<(u32, u8, u32)> = codes.iter().enumerate().filter(|c| c.1 .1 > 0).map(|(r, &(c, l))| (c, l, r as u32)).collect();
        v.table(&tous, 0, Self::PREMIER);
        v
    }

    /// Construit la table des codes `codes` dont les `deja` premiers bits sont
    /// lus, qui lit `bits` bits de plus ; rend son début.
    fn table(&mut self, codes: &[(u32, u8, u32)], deja: u32, bits: u32) -> usize {
        let debut = self.entrees.len();
        self.entrees.resize(debut + (1 << bits), (0, 0));
        // Codes qui finissent dans cette table.
        for &(c, l, r) in codes.iter().filter(|c| c.1 as u32 <= deja + bits) {
            let reste = l as u32 - deja;
            let base = ((c & ((1u64 << reste) - 1) as u32) << (bits - reste)) as usize;
            for e in &mut self.entrees[debut + base..debut + base + (1 << (bits - reste))] {
                *e = (reste as u8, r);
            }
        }
        // Préfixes de codes plus longs : une sous-table chacun.
        let mut prefixes: Vec<u32> = codes.iter().filter(|c| c.1 as u32 > deja + bits).map(|&(c, l, _)| (c >> (l as u32 - deja - bits)) & ((1 << bits) - 1)).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        for p in prefixes {
            let sous: Vec<(u32, u8, u32)> = codes.iter().filter(|c| c.1 as u32 > deja + bits && (c.0 >> (c.1 as u32 - deja - bits)) & ((1 << bits) - 1) == p).copied().collect();
            let plus_long = sous.iter().map(|c| c.1 as u32).max().unwrap_or(0) - deja - bits;
            let b = plus_long.min(Self::PREMIER);
            let i = self.table(&sous, deja + bits, b);
            self.entrees[debut + p as usize] = (32 + b as u8, i as u32);
        }
        debut
    }

    pub fn lire<B: Bits>(&self, l: &mut B) -> Result<usize, Erreur> {
        let (mut debut, mut bits) = (0usize, self.premier);
        loop {
            let (n, v) = self.entrees[debut + l.voir(bits) as usize];
            if n == 0 {
                return Err(Erreur::Incoherent("code à longueur variable inconnu"));
            }
            if n <= 32 {
                l.avancer(n as usize)?;
                return Ok(v as usize);
            }
            l.avancer(bits as usize)?;
            (debut, bits) = (v as usize, n as u32 - 32);
        }
    }
}

/// Somme de Kraft d'un jeu de codes, en 2^-32 : 2^32 pour un code complet.
#[cfg(test)]
pub fn kraft(codes: &[(u32, u8)]) -> u64 {
    codes.iter().filter(|c| c.1 > 0).map(|c| 1u64 << (32 - c.1 as u32)).sum()
}

/// Vrai si aucun code n'est le préfixe d'un autre.
#[cfg(test)]
pub fn sans_prefixe(codes: &[(u32, u8)]) -> bool {
    for (i, &(a, la)) in codes.iter().enumerate() {
        for (j, &(b, lb)) in codes.iter().enumerate() {
            if i != j && la > 0 && lb > 0 && la <= lb && (b >> (lb - la)) == a {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod essais {
    use super::*;
    use crate::bits::Lecteur;
    use crate::tables_mpeg::*;

    /// Tables de MPEG-1/2 et MPEG-4 : sans préfixe commun, somme de Kraft au
    /// plus 1 ; un code lu rend son rang.
    /// Codes longs (jusqu'à 26 bits) : chaque code de chaque table rend son
    /// rang, par une table à plusieurs niveaux.
    #[test]
    fn codes_longs() {
        use crate::tables_msmpeg4::{DC_CHROM, DC_LUM, MB_INTRA};
        for (nom, t) in [("DC lum 0", &DC_LUM[0][..]), ("DC lum 1", &DC_LUM[1][..]), ("DC chrom 0", &DC_CHROM[0][..]), ("DC chrom 1", &DC_CHROM[1][..]), ("MB intra", &MB_INTRA[..])] {
            assert!(sans_prefixe(t), "{nom}");
            let v = VlcLong::new(t);
            for (rang, &(code, l)) in t.iter().enumerate() {
                let octets = ((code as u64) << (64 - l as u32)).to_be_bytes();
                let mut lecteur = Lecteur::new(&octets);
                assert_eq!(v.lire(&mut lecteur).unwrap(), rang, "{nom} n°{rang}");
                assert_eq!(lecteur.position(), l as usize, "{nom} n°{rang}");
            }
        }
    }

    #[test]
    fn tables_sans_prefixe() {
        let tables: [(&str, &[(u32, u8)]); 11] = [
            ("B-14", &B14),
            ("B-15", &B15),
            ("B-1", &B1),
            ("B-10", &B10),
            ("B-12", &B12),
            ("B-13", &B13),
            ("B-16", &B16),
            ("B-6", &B6),
            ("B-8", &B8),
            ("DC lum", &DC4_LUM),
            ("DC chrom", &DC4_CHROM),
        ];
        for (nom, t) in tables {
            assert!(sans_prefixe(t), "{nom}");
            assert!(kraft(t) <= 1 << 32, "{nom}");
            let v = Vlc::new(t);
            for (rang, &(code, l)) in t.iter().enumerate() {
                let octets = ((code as u64) << (64 - l as u32)).to_be_bytes();
                assert_eq!(v.lire(&mut Lecteur::new(&octets)).unwrap(), rang, "{nom} n°{rang}");
            }
        }
        // B-14 : fin de bloc « 10 », échappement « 000001 » ; B-16 : échappement « 0000011 ».
        assert_eq!((B14[112], B14[111], B16[102]), ((2, 2), (1, 6), (3, 7)));
    }
}

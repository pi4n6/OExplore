//! AV1 : décodeur de symboles (section 8.2) et probabilités adaptatives des
//! éléments d'une image intra (section 8.3).

use crate::tables_av1 as t;

pub(super) struct Symboles<'a> {
    d: &'a [u8],
    /// Position en bits des prochaines données.
    pos: usize,
    valeur: u32,
    plage: u32,
    max_bits: i64,
    adapter: bool,
}

impl<'a> Symboles<'a> {
    /// init_symbol( sz ) sur toute la tranche `d`.
    pub fn new(d: &'a [u8], adapter: bool) -> Symboles<'a> {
        let mut s = Symboles { d, pos: 0, valeur: 0, plage: 1 << 15, max_bits: 8 * d.len() as i64 - 15, adapter };
        let n = (d.len() * 8).min(15) as u32;
        let b = s.bits(n);
        s.valeur = ((1 << 15) - 1) ^ (b << (15 - n));
        s
    }

    /// f(n), n ≤ 16 ; des zéros au-delà de la fin.
    fn bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let o = self.pos >> 3;
        let mut v = 0u32;
        for k in 0..3 {
            v = (v << 8) | *self.d.get(o + k).unwrap_or(&0) as u32;
        }
        let v = (v << (self.pos & 7)) & 0xFF_FFFF;
        self.pos += n as usize;
        v >> (24 - n)
    }

    /// read_symbol( cdf ) : N = cdf.len() - 1 symboles, compteur en dernier.
    pub fn symbole(&mut self, cdf: &mut [u16]) -> usize {
        let n = cdf.len() - 1;
        let mut cur = self.plage;
        let mut prev;
        let mut s = 0;
        loop {
            prev = cur;
            let f = (1u32 << 15) - cdf[s] as u32;
            cur = (((self.plage >> 8) * (f >> 6)) >> 1) + 4 * (n - s - 1) as u32;
            if self.valeur >= cur || s + 1 == n {
                break;
            }
            s += 1;
        }
        self.renormaliser(prev.wrapping_sub(cur).max(1), cur);
        if self.adapter {
            let compte = cdf[n];
            let taux = 3 + (compte > 15) as u32 + (compte > 31) as u32 + (usize::BITS - 1 - n.leading_zeros()).min(2);
            for (i, c) in cdf[..n - 1].iter_mut().enumerate() {
                if i >= s {
                    *c += (((1u32 << 15) - *c as u32) >> taux) as u16;
                } else {
                    *c -= *c >> taux;
                }
            }
            cdf[n] += (compte < 32) as u16;
        }
        s
    }

    fn renormaliser(&mut self, plage: u32, cur: u32) {
        self.valeur = self.valeur.wrapping_sub(cur);
        let bits = 15 - (31 - plage.leading_zeros()).min(15);
        self.plage = plage << bits;
        let n = (bits as i64).min(self.max_bits.max(0)) as u32;
        let neuf = self.bits(n);
        let complete = neuf << (bits - n);
        self.valeur = complete ^ (((self.valeur.wrapping_add(1)) << bits).wrapping_sub(1));
        self.valeur &= 0xFFFF;
        self.max_bits -= bits as i64;
    }

    /// read_bool : probabilité 1/2, sans adaptation.
    pub fn bool(&mut self) -> bool {
        // cdf = { 1 << 14, 1 << 15, 0 } : N = 2.
        let f = 1u32 << 14;
        let cur = (((self.plage >> 8) * (f >> 6)) >> 1) + 4;
        if self.valeur >= cur {
            self.renormaliser(self.plage - cur, cur);
            false
        } else {
            self.renormaliser(cur, 0);
            true
        }
    }

    /// L(n).
    pub fn litteral(&mut self, n: u32) -> u32 {
        let mut x = 0;
        for _ in 0..n {
            x = 2 * x + self.bool() as u32;
        }
        x
    }

    /// NS(n).
    pub fn ns(&mut self, n: u32) -> u32 {
        let w = 32 - n.leading_zeros();
        let m = (1u32 << w) - n;
        let v = self.litteral(w - 1);
        if v < m {
            return v;
        }
        (v << 1) - m + self.litteral(1)
    }
}

/// Probabilités d'une tuile (les tableaux « Tile… » de la spécification).
#[derive(Clone)]
pub(super) struct Cdfs {
    pub y_mode: [[[u16; 14]; 5]; 5],
    pub uv_sans_cfl: [[u16; 14]; 13],
    pub uv_cfl: [[u16; 15]; 13],
    pub angle: [[u16; 8]; 8],
    pub intrabc: [u16; 3],
    pub part8: [[u16; 5]; 4],
    pub part16: [[u16; 11]; 4],
    pub part32: [[u16; 11]; 4],
    pub part64: [[u16; 11]; 4],
    pub part128: [[u16; 9]; 4],
    pub segment: [[u16; 9]; 3],
    pub tx8: [[u16; 3]; 3],
    pub tx16: [[u16; 4]; 3],
    pub tx32: [[u16; 4]; 3],
    pub tx64: [[u16; 4]; 3],
    pub filtre_mode: [u16; 6],
    pub filtre: [[u16; 3]; 22],
    pub saut: [[u16; 3]; 3],
    pub pal_y_mode: [[[u16; 3]; 3]; 7],
    pub pal_uv_mode: [[u16; 3]; 2],
    pub pal_y_taille: [[u16; 8]; 7],
    pub pal_uv_taille: [[u16; 8]; 7],
    pub pal2: [[[u16; 3]; 5]; 2],
    pub pal3: [[[u16; 4]; 5]; 2],
    pub pal4: [[[u16; 5]; 5]; 2],
    pub pal5: [[[u16; 6]; 5]; 2],
    pub pal6: [[[u16; 7]; 5]; 2],
    pub pal7: [[[u16; 8]; 5]; 2],
    pub pal8: [[[u16; 9]; 5]; 2],
    pub delta_q: [u16; 5],
    pub delta_lf: [u16; 5],
    pub delta_lf_multi: [[u16; 5]; 4],
    pub tx_type1: [[[u16; 8]; 13]; 2],
    pub tx_type2: [[[u16; 6]; 13]; 3],
    pub cfl_signe: [u16; 9],
    pub cfl_alpha: [[u16; 17]; 6],
    pub wiener: [u16; 3],
    pub sgr: [u16; 3],
    pub restauration: [u16; 4],
    pub txfm_split: [[u16; 3]; 21],
    pub mv_joint: [u16; 5],
    pub mv_signe: [[u16; 3]; 2],
    pub mv_classe: [[u16; 12]; 2],
    pub mv_classe0: [[u16; 3]; 2],
    pub mv_bit: [[[u16; 3]; 10]; 2],
    pub inter_tx1: [[u16; 17]; 2],
    pub inter_tx2: [u16; 13],
    pub inter_tx3: [[u16; 3]; 4],
    pub txb_saut: [[[u16; 3]; 13]; 5],
    pub eob16: [[[u16; 6]; 2]; 2],
    pub eob32: [[[u16; 7]; 2]; 2],
    pub eob64: [[[u16; 8]; 2]; 2],
    pub eob128: [[[u16; 9]; 2]; 2],
    pub eob256: [[[u16; 10]; 2]; 2],
    pub eob512: [[u16; 11]; 2],
    pub eob1024: [[u16; 12]; 2],
    pub eob_extra: [[[[u16; 3]; 9]; 2]; 5],
    pub dc_signe: [[[u16; 3]; 3]; 2],
    pub base_eob: [[[[u16; 4]; 4]; 2]; 5],
    pub base: [[[[u16; 5]; 42]; 2]; 5],
    pub br: [[[[u16; 5]; 21]; 2]; 5],
}

impl Cdfs {
    /// Probabilités initiales d'une image sans image de référence
    /// (init_non_coeff_cdfs, init_coeff_cdfs).
    pub fn initiales(q_base: i32) -> Box<Cdfs> {
        let q = match q_base {
            ..=20 => 0,
            21..=60 => 1,
            61..=120 => 2,
            _ => 3,
        };
        Box::new(Cdfs {
            y_mode: t::DEFAULT_INTRA_FRAME_Y_MODE_CDF,
            uv_sans_cfl: t::DEFAULT_UV_MODE_CFL_NOT_ALLOWED_CDF,
            uv_cfl: t::DEFAULT_UV_MODE_CFL_ALLOWED_CDF,
            angle: t::DEFAULT_ANGLE_DELTA_CDF,
            intrabc: t::DEFAULT_INTRABC_CDF,
            part8: t::DEFAULT_PARTITION_W8_CDF,
            part16: t::DEFAULT_PARTITION_W16_CDF,
            part32: t::DEFAULT_PARTITION_W32_CDF,
            part64: t::DEFAULT_PARTITION_W64_CDF,
            part128: t::DEFAULT_PARTITION_W128_CDF,
            segment: t::DEFAULT_SEGMENT_ID_CDF,
            tx8: t::DEFAULT_TX_8X8_CDF,
            tx16: t::DEFAULT_TX_16X16_CDF,
            tx32: t::DEFAULT_TX_32X32_CDF,
            tx64: t::DEFAULT_TX_64X64_CDF,
            filtre_mode: t::DEFAULT_FILTER_INTRA_MODE_CDF,
            filtre: t::DEFAULT_FILTER_INTRA_CDF,
            saut: t::DEFAULT_SKIP_CDF,
            pal_y_mode: t::DEFAULT_PALETTE_Y_MODE_CDF,
            pal_uv_mode: t::DEFAULT_PALETTE_UV_MODE_CDF,
            pal_y_taille: t::DEFAULT_PALETTE_Y_SIZE_CDF,
            pal_uv_taille: t::DEFAULT_PALETTE_UV_SIZE_CDF,
            pal2: [t::DEFAULT_PALETTE_SIZE_2_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_2_UV_COLOR_CDF],
            pal3: [t::DEFAULT_PALETTE_SIZE_3_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_3_UV_COLOR_CDF],
            pal4: [t::DEFAULT_PALETTE_SIZE_4_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_4_UV_COLOR_CDF],
            pal5: [t::DEFAULT_PALETTE_SIZE_5_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_5_UV_COLOR_CDF],
            pal6: [t::DEFAULT_PALETTE_SIZE_6_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_6_UV_COLOR_CDF],
            pal7: [t::DEFAULT_PALETTE_SIZE_7_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_7_UV_COLOR_CDF],
            pal8: [t::DEFAULT_PALETTE_SIZE_8_Y_COLOR_CDF, t::DEFAULT_PALETTE_SIZE_8_UV_COLOR_CDF],
            delta_q: t::DEFAULT_DELTA_Q_CDF,
            delta_lf: t::DEFAULT_DELTA_LF_CDF,
            delta_lf_multi: [t::DEFAULT_DELTA_LF_CDF; 4],
            tx_type1: t::DEFAULT_INTRA_TX_TYPE_SET1_CDF,
            tx_type2: t::DEFAULT_INTRA_TX_TYPE_SET2_CDF,
            cfl_signe: t::DEFAULT_CFL_SIGN_CDF,
            cfl_alpha: t::DEFAULT_CFL_ALPHA_CDF,
            wiener: t::DEFAULT_USE_WIENER_CDF,
            sgr: t::DEFAULT_USE_SGRPROJ_CDF,
            restauration: t::DEFAULT_RESTORATION_TYPE_CDF,
            txfm_split: t::DEFAULT_TXFM_SPLIT_CDF,
            mv_joint: t::DEFAULT_MV_JOINT_CDF,
            mv_signe: [t::DEFAULT_MV_SIGN_CDF; 2],
            mv_classe: t::DEFAULT_MV_CLASS_CDF,
            mv_classe0: [t::DEFAULT_MV_CLASS0_BIT_CDF; 2],
            mv_bit: [t::DEFAULT_MV_BIT_CDF; 2],
            inter_tx1: t::DEFAULT_INTER_TX_TYPE_SET1_CDF,
            inter_tx2: t::DEFAULT_INTER_TX_TYPE_SET2_CDF,
            inter_tx3: t::DEFAULT_INTER_TX_TYPE_SET3_CDF,
            txb_saut: t::DEFAULT_TXB_SKIP_CDF[q],
            eob16: t::DEFAULT_EOB_PT_16_CDF[q],
            eob32: t::DEFAULT_EOB_PT_32_CDF[q],
            eob64: t::DEFAULT_EOB_PT_64_CDF[q],
            eob128: t::DEFAULT_EOB_PT_128_CDF[q],
            eob256: t::DEFAULT_EOB_PT_256_CDF[q],
            eob512: t::DEFAULT_EOB_PT_512_CDF[q],
            eob1024: t::DEFAULT_EOB_PT_1024_CDF[q],
            eob_extra: t::DEFAULT_EOB_EXTRA_CDF[q],
            dc_signe: t::DEFAULT_DC_SIGN_CDF[q],
            base_eob: t::DEFAULT_COEFF_BASE_EOB_CDF[q],
            base: t::DEFAULT_COEFF_BASE_CDF[q],
            br: t::DEFAULT_COEFF_BR_CDF[q],
        })
    }
}

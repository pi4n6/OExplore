//! Décodeur d'images clés VP6 (On2 ; vidéos Flash en FLV, AVI, Matroska).
//!
//! Trois variantes, comme dans ffmpeg : VP6 (`VP60`, `VP61`, `VP62` en AVI),
//! image codée de bas en haut ; VP6F (Flash : FLV, `VP6F`, `FLV4`), à
//! l'endroit ; VP6A (Flash avec transparence), une seconde image VP6 complète
//! dont la luminance donne l'opacité. VP6 est défini au bit près : décodeur
//! arithmétique booléen (celui de VP8) ou codes de Huffman tirés des mêmes
//! probabilités, prédiction du terme continu par les voisins, transformée
//! entière de VP3. Une image clé ne dépend d'aucune autre ; le filtre de
//! boucle de VP6 ne s'applique qu'à la compensation de mouvement.
//!
//! Écrit d'après le décodeur de ffmpeg 6.1.1 (`vp6.c`, `vp56.c`,
//! `vp3dsp.c`, `huffman.c`), dont il reprend les tables (`tables_vp6.rs`)
//! et les particularités : transformée réduite `idct10` choisie d'après la
//! dernière position lue (elle ignore les coefficients hors du coin 4×4,
//! que les versions anciennes du format peuvent y laisser), coefficients
//! tronqués sur 16 bits, lectures au-delà d'une partition (dans la suite du
//! paquet, puis des zéros). Dimensions : celles du conteneur si elles
//! s'arrondissent aux macroblocs codés et sans configuration, sinon celles
//! des macroblocs, moins l'ajustement d'un octet (FLV) s'il y en a un.
//!
//! Écarts assumés : un macrobloc illisible fait refuser l'image (ffmpeg la
//! complète par masquage si une image précédente était intacte) ; codes de
//! Huffman sans partition séparée (ffmpeg lit alors avec un modèle resté de
//! l'image précédente), image entrelacée (refusée par ffmpeg aussi) et
//! opacité d'une autre taille, ou non clé quand l'image l'est : refusés.

use crate::tables_vp6 as t;
use crate::vp8::Rac;
use crate::{Erreur, Plans};

const INVALIDE: Erreur = Erreur::Incoherent("VP6 : en-tête ou image invalide");
const ABIME: Erreur = Erreur::Incoherent("VP6 : macrobloc illisible");

/// Variante (ffmpeg : `vp6`, `vp6f`, `vp6a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variante {
    /// Image codée de bas en haut (AVI : `VP60`, `VP61`, `VP62`).
    Vp6,
    /// Flash, à l'endroit.
    Vp6f,
    /// Flash avec opacité : décalage sur 3 octets, image, puis opacité.
    Vp6a,
}

/// Image clé ou non, d'après le premier octet de l'image (après le décalage
/// de l'opacité pour VP6A).
pub(crate) fn est_cle(d: &[u8], alpha: bool) -> Option<bool> {
    let b = *d.get(if alpha { 3 } else { 0 })?;
    Some(b & 0x80 == 0)
}

/// Position dans le bloc de chaque position du zigzag (transposée, comme
/// `idct_scantable` de ffmpeg : la transformée de VP3 lit le bloc transposé).
const PERMUTE: [u8; 64] = {
    let zz = crate::tables_theora::ZIGZAG;
    let mut p = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        let x = zz[i];
        p[i] = (x >> 3) | ((x & 7) << 3);
        i += 1;
    }
    p
};

/// Plan de chaque bloc du macrobloc.
const B2P: [usize; 6] = [0, 0, 0, 0, 1, 2];

/// Arbre de ffmpeg (`VP56Tree`) : saut vers la branche 1, indice de la
/// probabilité ; feuille : valeur négative (ou nulle) et indice 0.
fn arbre(rac: &mut Rac, a: &[(i8, i8)], probs: &[u8]) -> u8 {
    let mut i = 0usize;
    while a[i].0 > 0 {
        i += if rac.prob(probs[a[i].1 as usize]) { a[i].0 as usize } else { 1 };
    }
    (-a[i].0) as u8
}

/// `vp56_rac_gets_nn` : 7 bits, doublés, jamais nuls.
fn proba7(rac: &mut Rac) -> u8 {
    let v = rac.uint(7) << 1;
    (v + (v == 0) as u32) as u8
}

/// Lecteur de bits de ffmpeg (`GetBitContext`, lecteur protégé) : la
/// position s'arrête 8 bits après la fin ; ce qui est lu au-delà vient de
/// la suite du paquet, puis de zéros.
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    fin: usize,
}

impl Bits<'_> {
    fn bit_a(&self, p: usize) -> u32 {
        (*self.d.get(p >> 3).unwrap_or(&0) as u32 >> (7 - (p & 7))) & 1
    }

    fn avancer(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.fin + 8);
    }

    fn lire(&mut self, n: usize) -> u32 {
        let v = (0..n).fold(0, |v, k| (v << 1) | self.bit_a(self.pos + k));
        self.avancer(n);
        v
    }

    fn reste(&self) -> isize {
        self.fin as isize - self.pos as isize
    }

    /// `get_vlc2(…, 10, 3)` : le code se lit par tranches de 10 bits, la
    /// position avançant (et s'arrêtant) entre deux tranches.
    fn code(&mut self, h: &Huffman) -> u8 {
        let mut n = h.tete;
        loop {
            let base = self.pos;
            for k in 0..10 {
                if h.noeuds[n].0 >= 0 {
                    self.avancer(k);
                    return h.noeuds[n].0 as u8;
                }
                n = h.noeuds[n].1 as usize + self.bit_a(base + k) as usize;
            }
            self.avancer(10);
        }
    }

    /// Nombre de blocs suivants sans terme continu, ou sans coefficient
    /// alternatif (`vp6_get_nb_null`).
    fn nuls(&mut self) -> u32 {
        let v = self.lire(2);
        if v == 2 {
            v + self.lire(2)
        } else if v == 3 {
            let x = self.lire(1) << 2;
            6 + x + self.lire(2 + x as usize)
        } else {
            v
        }
    }
}

/// Arbre de Huffman (ffmpeg : `ff_huff_build_tree`) : nœuds (symbole ou -1,
/// premier fils), racine.
#[derive(Clone)]
struct Huffman {
    noeuds: [(i16, i16); 24],
    tete: usize,
}

impl Huffman {
    /// Arbre des `n` symboles d'après les probabilités du modèle
    /// (`vp6_build_huff_tree`) : comptes tirés des probabilités, nœuds
    /// triés par compte croissant puis symbole décroissant, nœud créé placé
    /// avant ceux de même compte.
    fn new(modele: &[u8], carte: &[u8], n: usize) -> Huffman {
        let mut compte = [0u32; 24];
        compte[n] = 256;
        for i in 0..n - 1 {
            let a = (compte[n + i] * modele[i] as u32) >> 8;
            let b = (compte[n + i] * (255 - modele[i] as u32)) >> 8;
            compte[carte[2 * i] as usize] = a + (a == 0) as u32;
            compte[carte[2 * i + 1] as usize] = b + (b == 0) as u32;
        }
        // (compte, symbole, premier fils)
        let mut nd: [(u32, i16, i16); 24] = [(0, 0, 0); 24];
        for (i, e) in nd.iter_mut().enumerate().take(n) {
            *e = (compte[i], i as i16, -2);
        }
        nd[..n].sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut courant = n;
        nd[n * 2 - 1].0 = 0;
        let mut i = 0;
        while i < n * 2 - 1 {
            let c = nd[i].0 + nd[i + 1].0;
            let mut j = courant;
            while j > i + 2 && c <= nd[j - 1].0 {
                nd[j] = nd[j - 1];
                j -= 1;
            }
            nd[j] = (c, -1, i as i16);
            courant += 1;
            i += 2;
        }
        let mut noeuds = [(0i16, 0i16); 24];
        for (k, e) in nd.iter().enumerate() {
            noeuds[k] = (e.1, e.2);
        }
        Huffman { noeuds, tete: n * 2 - 2 }
    }
}

/// Voisin pour la prédiction du terme continu (`VP56RefDc`).
#[derive(Clone, Copy, Default)]
struct Voisin {
    non_nul: bool,
    /// Bloc déjà décodé dans l'image (sinon : hors image ou ligne non encore
    /// commencée).
    present: bool,
    dc: i16,
}

/// Modèles de probabilités d'une image clé.
struct Modele {
    ordre: [u8; 64],
    position: [u8; 64],
    selecteur: [u8; 64],
    dccv: [[u8; 11]; 2],
    /// [plan][type de code][groupe]
    ract: [[[[u8; 11]; 6]; 3]; 2],
    /// [plan][contexte] (cinq nœuds, complétés à onze)
    dcct: [[[u8; 11]; 3]; 2],
    plages: [[u8; 14]; 2],
}

impl Modele {
    /// Positions de lecture d'après l'ordre des bandes, et transformée à
    /// employer selon la dernière (`vp6_coeff_order_table_init`).
    fn ordonner(&mut self, sous_version: u8) {
        self.position[0] = 0;
        let mut idx = 1;
        for i in 0..16 {
            for pos in 1..64 {
                if self.ordre[pos] == i {
                    self.position[idx] = pos as u8;
                    idx += 1;
                }
            }
        }
        let mut max = 0;
        for idx in 0..64 {
            max = max.max(self.position[idx]);
            self.selecteur[idx] = max + (sous_version > 6) as u8;
        }
    }
}

/// Codes de Huffman de l'image : termes continus, plages, jetons.
struct Codes {
    dccv: [Huffman; 2],
    plages: [Huffman; 2],
    /// [plan][type de code][groupe 0 à 3]
    ract: Vec<Huffman>,
}

/// Lecture des coefficients : codeur booléen (le principal ou une partition
/// à part) ou codes de Huffman.
enum Lecture<'a> {
    Principal,
    Booleen(Rac<'a>),
    Huffman(Bits<'a>, Box<Codes>),
}

/// Une image VP6 décodée, dans l'ordre du flux (de haut en bas pour VP6F).
struct Image {
    colonnes: usize,
    lignes: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

/// Décode une image clé à partir de `tout` (de son début à la fin du
/// paquet), dont `taille` octets sont à elle. `opacite` : seule la
/// luminance est rendue.
fn decoder_image(tout: &[u8], taille: usize, opacite: bool) -> Result<Image, Erreur> {
    let o = |i: usize| *tout.get(i).unwrap_or(&0);
    let b0 = o(0);
    if b0 & 0x80 != 0 {
        return Err(Erreur::Incoherent("VP6 : image non clé"));
    }
    let quant = ((b0 >> 1) & 0x3F) as usize;
    let separe = b0 & 1 == 1;
    let sous_version = o(1) >> 3;
    if sous_version > 8 {
        return Err(INVALIDE);
    }
    let filtre = o(1) & 6;
    if o(1) & 1 != 0 {
        return Err(Erreur::CodecNonCouvert("VP6 entrelacé".into()));
    }
    let mut base = 0usize;
    let mut taille = taille as isize;
    let mut decalage = 0isize;
    if separe || filtre == 0 {
        decalage = ((o(2) as isize) << 8 | o(3) as isize) - 2;
        base = 2;
        taille -= 2;
    }
    let (lignes, colonnes) = (o(base + 2) as usize, o(base + 3) as usize);
    if lignes == 0 || colonnes == 0 {
        return Err(INVALIDE);
    }
    if taille - 6 < 1 {
        return Err(INVALIDE);
    }
    let mut rac = Rac::new(tout.get(base + 6..).unwrap_or(&[]), (taille - 6) as usize);
    rac.uint(2); // mise à l'échelle
    if filtre != 0 {
        if rac.bit() {
            rac.uint(5);
            rac.uint(3);
        } else {
            rac.bit();
        }
        if sous_version > 7 {
            rac.uint(4);
        }
    }
    let huffman = rac.bit();

    // Partition des coefficients : à `decalage + 2` octets du début.
    let partition = if decalage != 0 {
        let reste = taille - decalage;
        if reste < 0 {
            return Err(INVALIDE);
        }
        Some(((base as isize + decalage) as usize, reste as usize))
    } else {
        None
    };

    // Modèles : ceux d'une image clé, puis mises à jour.
    let mut m = Modele {
        ordre: t::ORDRE,
        position: [0; 64],
        selecteur: [0; 64],
        dccv: [[0; 11]; 2],
        ract: [[[[0; 11]; 6]; 3]; 2],
        dcct: [[[0; 11]; 3]; 2],
        plages: t::PLAGES,
    };
    m.ordonner(sous_version);
    let mut defaut = [128u8; 11];
    for pt in 0..2 {
        for (n, d) in defaut.iter_mut().enumerate() {
            if rac.prob(t::DCCV_PCT[pt][n]) {
                *d = proba7(&mut rac);
            }
            m.dccv[pt][n] = *d;
        }
    }
    if rac.bit() {
        for pos in 1..64 {
            if rac.prob(t::ORDRE_PCT[pos]) {
                m.ordre[pos] = rac.uint(4) as u8;
            }
        }
        m.ordonner(sous_version);
    }
    for cg in 0..2 {
        for n in 0..14 {
            if rac.prob(t::PLAGES_PCT[cg][n]) {
                m.plages[cg][n] = proba7(&mut rac);
            }
        }
    }
    for ct in 0..3 {
        for pt in 0..2 {
            for cg in 0..6 {
                for (n, d) in defaut.iter_mut().enumerate() {
                    if rac.prob(t::RACT_PCT[ct][pt][cg][n]) {
                        *d = proba7(&mut rac);
                    }
                    m.ract[pt][ct][cg][n] = *d;
                }
            }
        }
    }
    let mut lecture = match partition {
        Some((debut, n)) => {
            let d = tout.get(debut..).unwrap_or(&[]);
            if huffman {
                let codes = Codes {
                    dccv: [0, 1].map(|pt| Huffman::new(&m.dccv[pt], &t::HUFF_COEFF, 12)),
                    plages: [0, 1].map(|pt| Huffman::new(&m.plages[pt], &t::HUFF_PLAGES, 9)),
                    ract: (0..2).flat_map(|pt| (0..3).flat_map(move |ct| (0..4).map(move |cg| (pt, ct, cg)))).map(|(pt, ct, cg)| Huffman::new(&m.ract[pt][ct][cg], &t::HUFF_COEFF, 12)).collect(),
                };
                Lecture::Huffman(Bits { d, pos: 0, fin: n * 8 }, Box::new(codes))
            } else {
                if n < 1 {
                    return Err(INVALIDE);
                }
                Lecture::Booleen(Rac::new(d, n))
            }
        }
        None if huffman => return Err(Erreur::CodecNonCouvert("VP6 : codes de Huffman sans partition séparée".into())),
        None => Lecture::Principal,
    };
    if !huffman {
        for pt in 0..2 {
            for ctx in 0..3 {
                for n in 0..5 {
                    let (a, b) = t::DCCV_LC[ctx][n];
                    m.dcct[pt][ctx][n] = (((m.dccv[pt][n] as i32 * a + 128) >> 8) + b).clamp(1, 255) as u8;
                }
            }
        }
    }

    let dq_dc = (t::DC[quant] as i32) << 2;
    let dq_ac = (t::AC[quant] as i32) << 2;
    let (lc, hc) = (colonnes * 16, lignes * 16);
    let mut im = Image { colonnes, lignes, y: vec![0; lc * hc], u: vec![0; lc / 2 * hc / 2], v: vec![0; lc / 2 * hc / 2] };
    let mut blocs = [[0i16; 64]; 6];
    let mut selecteur = [0u8; 6];
    let mut dessus = vec![Voisin::default(); 4 * colonnes + 6];
    let mut prec_dc = [0i16, 128, 128];
    let mut nuls = [[0u32; 2]; 2];
    for mby in 0..lignes {
        let mut gauche = [Voisin::default(); 4];
        let mut idx_dessus = [1, 2, 1, 2, 2 * colonnes + 3, 3 * colonnes + 5];
        for mbx in 0..colonnes {
            // Coefficients des six blocs.
            let mut pt = 0;
            match &mut lecture {
                Lecture::Huffman(g, codes) => {
                    for b in 0..6 {
                        let mut ct = 0;
                        if b > 3 {
                            pt = 1;
                        }
                        let mut h = &codes.dccv[pt];
                        let mut idx = 0usize;
                        loop {
                            let mut plage = 1;
                            if idx < 2 && nuls[idx][pt] != 0 {
                                nuls[idx][pt] -= 1;
                                if idx != 0 {
                                    break;
                                }
                            } else {
                                if g.reste() <= 0 {
                                    return Err(ABIME);
                                }
                                let c = g.code(h) as usize;
                                if c == 0 {
                                    if idx != 0 {
                                        plage += g.code(&codes.plages[(idx >= 6) as usize]) as usize;
                                        if plage >= 9 {
                                            plage += g.lire(6) as usize;
                                        }
                                    } else {
                                        nuls[0][pt] = g.nuls();
                                    }
                                    ct = 0;
                                } else if c == 11 {
                                    if idx == 1 {
                                        nuls[1][pt] = g.nuls();
                                    }
                                    break;
                                } else {
                                    let mut v = t::BIAIS[c] as i32;
                                    if c > 4 {
                                        v += g.lire(if c <= 9 { c - 4 } else { 11 }) as i32;
                                    }
                                    ct = 1 + (v > 1) as usize;
                                    if g.lire(1) == 1 {
                                        v = -v;
                                    }
                                    if idx != 0 {
                                        v *= dq_ac;
                                    }
                                    blocs[b][PERMUTE[m.position[idx] as usize] as usize] = v as i16;
                                }
                            }
                            idx += plage;
                            if idx >= 64 {
                                break;
                            }
                            let cg = (t::GROUPES[idx] as usize).min(3);
                            h = &codes.ract[(pt * 3 + ct) * 4 + cg];
                        }
                        selecteur[b] = m.selecteur[idx.min(63)];
                    }
                }
                lecture => {
                    let r = match lecture {
                        Lecture::Booleen(r) => r,
                        _ => &mut rac,
                    };
                    if r.epuise() {
                        return Err(ABIME);
                    }
                    for b in 0..6 {
                        let mut ct = 1;
                        let mut plage = 1;
                        if b > 3 {
                            pt = 1;
                        }
                        let ctx = gauche[t::B6TO4[b] as usize].non_nul as usize + dessus[idx_dessus[b]].non_nul as usize;
                        let mut m1 = m.dccv[pt];
                        let mut m2 = m.dcct[pt][ctx];
                        let mut idx = 0usize;
                        loop {
                            if (idx > 1 && ct == 0) || r.prob(m2[0]) {
                                let v = if r.prob(m2[2]) {
                                    ct = 2;
                                    if r.prob(m2[3]) {
                                        let k = arbre(r, &t::ARBRE_CATEGORIES, &m1) as usize;
                                        let mut v = t::BIAIS[k + 5] as i32;
                                        for i in (0..=t::LONGUEURS[k] as usize).rev() {
                                            v += (r.prob(t::PARSE[k][i]) as i32) << i;
                                        }
                                        v
                                    } else if r.prob(m2[4]) {
                                        3 + r.prob(m1[5]) as i32
                                    } else {
                                        2
                                    }
                                } else {
                                    ct = 1;
                                    1
                                };
                                let mut v = if r.bit() { -v } else { v };
                                if idx != 0 {
                                    v *= dq_ac;
                                }
                                blocs[b][PERMUTE[m.position[idx] as usize] as usize] = v as i16;
                                plage = 1;
                            } else {
                                ct = 0;
                                if idx > 0 {
                                    if !r.prob(m2[1]) {
                                        break;
                                    }
                                    let m3 = &m.plages[(idx >= 6) as usize];
                                    plage = arbre(r, &t::ARBRE_PLAGES, m3) as usize;
                                    if plage == 0 {
                                        plage = 9;
                                        for i in 0..6 {
                                            plage += (r.prob(m3[i + 8]) as usize) << i;
                                        }
                                    }
                                }
                            }
                            idx += plage;
                            if idx >= 64 {
                                break;
                            }
                            m1 = m.ract[pt][ct][t::GROUPES[idx] as usize];
                            m2 = m1;
                        }
                        let nn = blocs[b][0] != 0;
                        gauche[t::B6TO4[b] as usize].non_nul = nn;
                        dessus[idx_dessus[b]].non_nul = nn;
                        selecteur[b] = m.selecteur[idx.min(63)];
                    }
                }
            }

            // Termes continus prédits par les voisins (`vp56_add_predictors_dc`).
            for (b, bloc) in blocs.iter_mut().enumerate() {
                let (g, d) = (gauche[t::B6TO4[b] as usize], dessus[idx_dessus[b]]);
                let mut dc = 0i32;
                let mut n = 0;
                for v in [g, d] {
                    if v.present {
                        dc += v.dc as i32;
                        n += 1;
                    }
                }
                if n == 0 {
                    dc = prec_dc[B2P[b]] as i32;
                } else if n == 2 {
                    dc /= 2;
                }
                let x = (bloc[0] as i32 + dc) as i16;
                prec_dc[B2P[b]] = x;
                let v = Voisin { non_nul: g.non_nul, present: true, dc: x };
                gauche[t::B6TO4[b] as usize] = v;
                dessus[idx_dessus[b]] = Voisin { non_nul: d.non_nul, ..v };
                bloc[0] = (x as i32 * dq_dc) as i16;
            }

            // Transformées, posées à leur place.
            let (x, y) = (mbx * 16, mby * 16);
            for (b, bloc) in blocs.iter_mut().enumerate() {
                let (plan, o, s) = match b {
                    0..=3 => (&mut im.y, (y + (b >> 1) * 8) * lc + x + (b & 1) * 8, lc),
                    _ if opacite => {
                        bloc[0] = 0;
                        continue;
                    }
                    4 => (&mut im.u, y / 2 * (lc / 2) + x / 2, lc / 2),
                    _ => (&mut im.v, y / 2 * (lc / 2) + x / 2, lc / 2),
                };
                let sel = selecteur[b];
                if sel > 10 || sel == 1 {
                    crate::theora::idct_poser(bloc, plan, o, s);
                } else {
                    idct10_poser(bloc, plan, o, s);
                }
            }
            for i in &mut idx_dessus[..4] {
                *i += 2;
            }
            idx_dessus[4] += 1;
            idx_dessus[5] += 1;
        }
    }
    Ok(im)
}

#[inline]
fn mul(a: i32, b: i32) -> i32 {
    ((a as u32).wrapping_mul(b as u32) as i32) >> 16
}

/// Transformée réduite de VP3 (`idct10` de `vp3dsp.c`, type « put ») : ne
/// lit que le coin 4×4 du bloc (transposé).
fn idct10_poser(bloc: &mut [i16; 64], plan: &mut [u8], o: usize, s: usize) {
    const C1: i32 = 64277;
    const C2: i32 = 60547;
    const C3: i32 = 54491;
    const C4: i32 = 46341;
    const C5: i32 = 36410;
    const C6: i32 = 25080;
    const C7: i32 = 12785;
    // (a, c, b, d, e, g, h) → huit sorties, dans l'ordre 0 à 7.
    let papillon = |p0: i32, p1: i32, p2: i32, p3: i32, ajout: i32, arrondi: i32| -> [i32; 8] {
        let a = mul(C1, p1);
        let b = mul(C7, p1);
        let c = mul(C3, p3);
        let d = mul(C5, p3).wrapping_neg();
        let ad = mul(C4, a.wrapping_sub(c));
        let bd = mul(C4, b.wrapping_sub(d));
        let cd = a.wrapping_add(c);
        let dd = b.wrapping_add(d);
        let e = mul(C4, p0).wrapping_add(ajout);
        let f = e;
        let g = mul(C2, p2);
        let h = mul(C6, p2);
        let ed = e.wrapping_sub(g).wrapping_add(arrondi);
        let gd = e.wrapping_add(g).wrapping_add(arrondi);
        let add = f.wrapping_add(ad).wrapping_add(arrondi);
        let bdd = bd.wrapping_sub(h);
        let fd = f.wrapping_sub(ad).wrapping_add(arrondi);
        let hd = bd.wrapping_add(h);
        [gd.wrapping_add(cd), add.wrapping_add(hd), add.wrapping_sub(hd), ed.wrapping_add(dd), ed.wrapping_sub(dd), fd.wrapping_add(bdd), fd.wrapping_sub(bdd), gd.wrapping_sub(cd)]
    };
    for i in 0..4 {
        let ip = |k: usize| bloc[k * 8 + i] as i32;
        if ip(0) | ip(1) | ip(2) | ip(3) != 0 {
            let r = papillon(ip(0), ip(1), ip(2), ip(3), 0, 0);
            for (k, v) in r.into_iter().enumerate() {
                bloc[k * 8 + i] = v as i16;
            }
        }
    }
    for i in 0..8 {
        let ip = |k: usize| bloc[i * 8 + k] as i32;
        if ip(0) | ip(1) | ip(2) | ip(3) != 0 {
            let r = papillon(ip(0), ip(1), ip(2), ip(3), 16 * 128, 8);
            for (k, v) in r.into_iter().enumerate() {
                plan[o + k * s + i] = (v >> 4).clamp(0, 255) as u8;
            }
        } else {
            for k in 0..8 {
                plan[o + k * s + i] = 128;
            }
        }
    }
    *bloc = [0; 64];
}

/// Décode une image clé VP6. `config` : données propres du conteneur (FLV :
/// l'octet d'ajustement des dimensions) ; `largeur`, `hauteur` : celles du
/// conteneur.
pub(crate) fn decoder(config: &[u8], d: &[u8], largeur: usize, hauteur: usize, variante: Variante) -> Result<Plans, Erreur> {
    let (image, opacite) = if variante == Variante::Vp6a {
        if d.len() < 3 {
            return Err(INVALIDE);
        }
        let decalage = (d[0] as usize) << 16 | (d[1] as usize) << 8 | d[2] as usize;
        let reste = &d[3..];
        if reste.len() < decalage {
            return Err(INVALIDE);
        }
        let image = decoder_image(reste, decalage, false)?;
        let a = decoder_image(&reste[decalage..], reste.len() - decalage, true)?;
        if (a.colonnes, a.lignes) != (image.colonnes, image.lignes) {
            return Err(Erreur::CodecNonCouvert("VP6A : opacité d'une autre taille".into()));
        }
        (image, Some(a.y))
    } else {
        (decoder_image(d, d.len(), false)?, None)
    };
    let (lc, hc) = (image.colonnes * 16, image.lignes * 16);
    let (l, h) = if config.is_empty() && largeur.next_multiple_of(16) == lc && hauteur.next_multiple_of(16) == hc {
        (largeur, hauteur)
    } else if config.len() == 1 {
        (lc - (config[0] >> 4) as usize, hc - (config[0] & 15) as usize)
    } else {
        (lc, hc)
    };
    // VP6 : la première ligne du flux est en bas de l'image.
    let inverse = variante == Variante::Vp6;
    let couper = |p: &[u8], lp: usize, hp: usize, l: usize, h: usize| -> Vec<u8> {
        (0..h).flat_map(|r| {
            let r = if inverse { hp - 1 - r } else { r };
            p[r * lp..r * lp + l].iter().copied()
        }).collect()
    };
    let (lcc, hcc) = (l.div_ceil(2), h.div_ceil(2));
    Ok(Plans {
        largeur: l,
        hauteur: h,
        y: couper(&image.y, lc, hc, l, h),
        cb: couper(&image.u, lc / 2, hc / 2, lcc, hcc),
        cr: couper(&image.v, lc / 2, hc / 2, lcc, hcc),
        a: opacite.map_or(Vec::new(), |a| couper(&a, lc, hc, l, h)),
        sous_h: 2,
        sous_v: 2,
        profondeur: 8,
        couleurs: None,
        sar: None,
        trame_seule: false,
    })
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn images_cles() {
        assert_eq!(est_cle(&[0x3C], false), Some(true));
        assert_eq!(est_cle(&[0xBC], false), Some(false));
        assert_eq!(est_cle(&[0, 0, 5, 0x3C], true), Some(true));
        assert_eq!(est_cle(&[0x80, 0, 5, 0xBC], true), Some(false));
        assert_eq!(est_cle(&[0, 0, 5], true), None);
        assert_eq!(est_cle(&[], false), None);
    }

    #[test]
    fn lecteur_de_bits_comme_ffmpeg() {
        // Au-delà de la fin : la suite du paquet, puis des zéros ; la
        // position s'arrête 8 bits après la fin.
        let mut g = Bits { d: &[0xAB, 0xCD, 0xEF], pos: 0, fin: 8 };
        assert_eq!(g.lire(8), 0xAB);
        assert_eq!(g.reste(), 0);
        assert_eq!(g.lire(4), 0xC);
        assert_eq!(g.lire(8), 0xDE);
        assert_eq!((g.pos, g.reste()), (16, -8));
        assert_eq!(g.lire(8), 0xEF);
        let mut g = Bits { d: &[0xAB], pos: 0, fin: 8 };
        g.lire(8);
        assert_eq!((g.lire(8), g.lire(3), g.pos), (0, 0, 16));
        // Plages de blocs vides.
        for (octets, n, attendu) in [([0x00u8, 0], 2, 0), ([0x40, 0], 2, 1), ([0x80, 0], 4, 2), ([0xB0, 0], 4, 5), ([0xC0, 0], 5, 6), ([0xD8, 0], 5, 9), ([0xE0, 0], 9, 10), ([0xFF, 0x80], 9, 73)] {
            let mut g = Bits { d: &octets, pos: 0, fin: 16 };
            assert_eq!((g.nuls(), g.pos), (attendu, n), "{octets:?}");
        }
    }

    /// Longueur du code de chaque symbole.
    fn longueurs(h: &Huffman, n: usize) -> Vec<usize> {
        let mut l = vec![0; n];
        let mut pile = vec![(h.tete, 0)];
        while let Some((k, p)) = pile.pop() {
            match h.noeuds[k] {
                (s, _) if s >= 0 => l[s as usize] = p,
                (_, f) => pile.extend([(f as usize, p + 1), (f as usize + 1, p + 1)]),
            }
        }
        l
    }

    #[test]
    fn arbres_de_huffman() {
        // Probabilités égales : comptes 128, 64…, arbre de la carte.
        let h = Huffman::new(&[128; 11], &t::HUFF_COEFF, 12);
        let l = longueurs(&h, 12);
        assert_eq!(l.iter().map(|&x| 1.0 / (1u64 << x) as f64).sum::<f64>(), 1.0);
        // Codes de 11 bits (jetons 6 et 7 ; deux tranches de lecture) :
        // modèle trouvé par recherche, aussi dans vp6-huffman.flv.
        let h = Huffman::new(&[14, 252, 102, 212, 48, 96, 112, 220, 120, 14, 98], &t::HUFF_COEFF, 12);
        let l = longueurs(&h, 12);
        assert_eq!(l, [10, 1, 4, 3, 2, 6, 11, 11, 7, 9, 8, 5]);
        assert_eq!(longueurs(&Huffman::new(&[255; 11], &t::HUFF_COEFF, 12), 12).into_iter().max(), Some(5));
        assert_eq!(l.iter().map(|&x| 1.0 / (1u64 << x) as f64).sum::<f64>(), 1.0);
        let p = longueurs(&Huffman::new(&[1; 8], &t::HUFF_PLAGES, 9), 9);
        assert_eq!(p.iter().map(|&x| 1.0 / (1u64 << x) as f64).sum::<f64>(), 1.0);
        // Un code de 11 bits dont la fin dépasse la fin des données de plus
        // de 8 bits : ffmpeg avance de 10 (borné), puis relit le dernier bit.
        let mut code = None;
        let mut pile = vec![(h.tete, Vec::new())];
        while let Some((k, bits)) = pile.pop() {
            match h.noeuds[k] {
                (s, _) if s >= 0 => {
                    if bits.len() == 11 {
                        code = Some((s as u8, bits));
                    }
                }
                (_, f) => {
                    for b in [0u8, 1] {
                        let mut c = bits.clone();
                        c.push(b);
                        pile.push((f as usize + b as usize, c));
                    }
                }
            }
        }
        let (s, bits) = code.unwrap();
        let mut v: u32 = 0;
        for (i, &b) in bits.iter().enumerate().take(10) {
            v |= (b as u32) << (31 - i);
        }
        // Bit 10 : l'inverse du bit 9 ; le frère de `s` diffère du dernier.
        let b9 = bits[9] as u32;
        v |= (1 - b9) << 21;
        let d = v.to_be_bytes();
        let libre = |fin| {
            let mut g = Bits { d: &d, pos: 0, fin };
            (g.code(&h), g.pos)
        };
        let lu = libre(32);
        let borne = libre(1);
        assert_eq!(lu.1, 11);
        assert_eq!(borne.1, 9);
        // Lu sans borne : dernier bit = bit 10 (l'inverse du 9) ; borné : le 9.
        assert_ne!(lu.0, borne.0);
        assert!(lu.0 == s || borne.0 == s);
        assert_eq!(borne.0 == s, bits[10] as u32 == b9);
    }
}

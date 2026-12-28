//! Détection de contenu chiffré par mesure statistique.
//!
//! Deux mesures sur un échantillon du fichier :
//!  - l'entropie de Shannon (0 à 8 bits par octet) ;
//!  - le χ² d'uniformité de la distribution des octets.
//!
//! L'entropie seule ne distingue pas le chiffré du compressé : un ZIP ou un
//! JPEG approchent aussi 8 bits par octet. Le χ² aide, car un chiffrement
//! produit une distribution statistiquement uniforme alors que la plupart des
//! formats compressés gardent un léger biais. Cela reste un indice, pas une
//! preuve : un format compressé inconnu de la table de signatures peut être
//! signalé à tort, et un fichier chiffré de moins de 1 Kio ne peut pas l'être.

use std::io;

use crate::catalog::Volume;
use crate::sig::Ident;
use crate::source::ImageSource;

pub const MIN_SAMPLE: u64 = 1024;
const BLOCK: u64 = 64 << 10;
const BLOCKS: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Moins de 1 Kio : statistiquement non significatif.
    TooSmall,
    Low,
    /// Entropie élevée sans profil aléatoire.
    High,
    /// Entropie élevée attendue pour ce format (compressé, multimédia).
    HighExpected,
    /// Conteneur ou document chiffré reconnu à sa structure.
    EncryptedSignature,
    /// Contenu d'apparence aléatoire sans format compressé reconnu.
    EncryptedProbable,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::TooSmall => tr!("trop petit", "too small"),
            Verdict::Low => tr!("faible", "low"),
            Verdict::High => tr!("élevée", "high"),
            Verdict::HighExpected => tr!("élevée (format compressé)", "high (compressed format)"),
            Verdict::EncryptedSignature => tr!("chiffré (structure reconnue)", "encrypted (structure recognized)"),
            Verdict::EncryptedProbable => tr!("chiffrement probable", "probable encryption"),
        }
    }
    pub fn is_encrypted(self) -> bool {
        matches!(self, Verdict::EncryptedSignature | Verdict::EncryptedProbable)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EntropyResult {
    /// Bits par octet, de 0 à 8.
    pub entropy: f32,
    /// χ² à 255 degrés de liberté ; vaut environ 255 ± 23 pour des données aléatoires.
    pub chi2: f32,
    pub sampled: u64,
    pub verdict: Verdict,
    /// Profil d'un conteneur VeraCrypt ou TrueCrypt : aléatoire, sans signature,
    /// d'une taille multiple de 512 octets. Une présomption, jamais une preuve.
    pub container: bool,
}

pub struct Histogram {
    counts: [u64; 256],
    total: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Histogram { counts: [0; 256], total: 0 }
    }
}

impl Histogram {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn feed(&mut self, data: &[u8]) {
        for &b in data {
            self.counts[b as usize] += 1;
        }
        self.total += data.len() as u64;
    }
    pub fn entropy(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let n = self.total as f64;
        -self.counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n * (c as f64 / n).log2()).sum::<f64>()
    }
    pub fn chi2(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let expected = self.total as f64 / 256.0;
        self.counts.iter().map(|&c| (c as f64 - expected).powi(2) / expected).sum()
    }
    /// Profil de données aléatoires : entropie au niveau attendu pour cette
    /// taille d'échantillon, et χ² dans l'intervalle d'une loi uniforme.
    pub fn random_like(&self) -> bool {
        let n = self.total as f64;
        // Biais de l'estimateur : un échantillon aléatoire de n octets donne
        // en moyenne 8 − 255 / (2 n ln 2) bits par octet.
        let expected = 8.0 - 255.0 / (2.0 * n * std::f64::consts::LN_2);
        // 160 à 360 : environ ± 4,5 écarts-types autour de 255. La borne basse
        // écarte les distributions trop parfaites (compteurs, tables).
        self.total >= MIN_SAMPLE && self.entropy() >= expected - 0.03 && (160.0..=360.0).contains(&self.chi2())
    }
}

/// Échantillonne une source : en entier jusqu'à 1 Mio, sinon 16 blocs de
/// 64 Kio répartis régulièrement du début à la fin.
pub fn sample(src: &dyn ImageSource) -> io::Result<(Histogram, Vec<u8>)> {
    let len = src.len();
    let mut hist = Histogram::new();
    let mut edges = Vec::new(); // premier et dernier bloc, pour la recherche de marqueurs
    let mut buf = vec![0u8; BLOCK as usize];
    let offsets: Vec<u64> = if len <= BLOCK * BLOCKS {
        (0..len.div_ceil(BLOCK)).map(|i| i * BLOCK).collect()
    } else {
        // En 128 bits : une taille annoncée démesurée (structure falsifiée) ne déborde pas.
        (0..BLOCKS).map(|i| (i as u128 * (len - BLOCK) as u128 / (BLOCKS - 1) as u128) as u64).collect()
    };
    for (i, &off) in offsets.iter().enumerate() {
        let want = BLOCK.min(len - off) as usize;
        let n = crate::source::read_full(src, off, &mut buf[..want])?;
        hist.feed(&buf[..n]);
        if i == 0 || i + 1 == offsets.len() {
            edges.extend_from_slice(&buf[..n]);
        }
    }
    Ok((hist, edges))
}

pub fn classify(hist: &Histogram, ident: &Ident, structural_hint: bool) -> Verdict {
    let known = ident.ftype.filter(|_| ident.by_content);
    if ident.encrypted_hint || structural_hint {
        return Verdict::EncryptedSignature;
    }
    if hist.total < MIN_SAMPLE {
        return Verdict::TooSmall;
    }
    let compressed = known.is_some_and(|t| t.compressed);
    if hist.random_like() {
        return if compressed { Verdict::HighExpected } else { Verdict::EncryptedProbable };
    }
    if hist.entropy() >= 7.5 {
        return if compressed { Verdict::HighExpected } else { Verdict::High };
    }
    Verdict::Low
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Analyse un fichier d'un volume.
pub fn analyze_node(vol: &Volume, id: u32, ident: &Ident) -> io::Result<EntropyResult> {
    struct N<'a>(&'a Volume, u32);
    impl ImageSource for N<'_> {
        fn len(&self) -> u64 {
            self.0.data_len(self.1)
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_node(self.1, offset, buf)
        }
    }
    let (hist, edges) = sample(&N(vol, id))?;
    // Marqueurs de chiffrement placés hors de l'en-tête : dictionnaire final
    // d'un PDF, répertoire d'un document Office protégé.
    let hint = match ident.type_name() {
        "PDF" => find(&edges, b"/Encrypt"),
        _ if ident.is_a("Office 97-2003 (OLE)") => {
            let needle: Vec<u8> = "EncryptedPackage".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            find(&edges, &needle)
        }
        _ => false,
    };
    // Une zone brute n'est pas un fichier, encore moins un conteneur VeraCrypt.
    let container = !vol.node(id).is_raw_area() && crate::crypto::container_like(&N(vol, id), hist.random_like(), ident.by_content);
    let mut verdict = classify(&hist, ident, hint);
    // Conteneur en formatage rapide : peu d'entropie d'ensemble, mais la structure le désigne.
    if container && !verdict.is_encrypted() {
        verdict = Verdict::EncryptedProbable;
    }
    Ok(EntropyResult { entropy: hist.entropy() as f32, chi2: hist.chi2() as f32, sampled: hist.total, verdict, container })
}

/// Vrai si une zone brute (partition sans système de fichiers reconnu) a un
/// profil aléatoire de bout en bout : volume chiffré sans en-tête, type VeraCrypt.
pub fn source_looks_encrypted(src: &dyn ImageSource) -> bool {
    if src.len() < 1 << 20 {
        return false;
    }
    sample(src).map(|(h, _)| h.random_like()).unwrap_or(false)
}

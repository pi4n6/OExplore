//! LUKS1 et LUKS2 (chiffrement de disque de Linux) : lecture de l'en-tête,
//! déverrouillage par phrase de passe, et contenu déchiffré lu à la demande.
//!
//! Le déverrouillage suit la spécification LUKS (versions 1.2.3 et 2) et ce
//! que fait cryptsetup :
//!  1. la phrase de passe donne une clé par PBKDF2 (SHA-1, SHA-256, SHA-512)
//!     ou Argon2 (i, id), avec le sel et le coût lus dans l'emplacement de clé ;
//!  2. cette clé déchiffre le matériel de l'emplacement (dispersé par le
//!     découpage anti-forensique AF en 4000 bandes), qu'on rassemble ;
//!  3. le résultat est la clé maîtresse s'il redonne l'empreinte (« digest »)
//!     enregistrée dans l'en-tête.
//!
//! Chiffrements pris en charge : AES en XTS (`plain64`, `plain`), et en CBC
//! (`essiv:sha256`, `plain64`, `plain`), clés de 128 à 256 bits par moitié
//! pour XTS ; secteurs de 512 à 4096 octets. Le reste (Serpent, Twofish,
//! intégrité authentifiée…) est reconnu et refusé avec la raison.
//!
//! Rien n'est écrit : la clé maîtresse reste en mémoire, et chaque lecture du
//! volume déchiffre les secteurs voulus. Les coûts lus dans l'en-tête (nombre
//! d'itérations, mémoire d'Argon2) sont bornés ou interruptibles : un en-tête
//! falsifié ne doit pas bloquer ni épuiser la machine.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{anyhow, bail, Context, Result};
use sha2::Digest;

use crate::catalog::{FsScan, Unlock, Unlocked};
use crate::crypto::Encryption;
use crate::source::{read_vec, ImageSource, Source};
use crate::volume::FsKind;

/// Mémoire d'Argon2 au plus (celle que permet cryptsetup) : 4 Gio.
const ARGON2_MAX_KIB: u32 = 4 << 20;
/// Passes d'Argon2 au plus : cryptsetup en choisit d'ordinaire moins de 20.
const ARGON2_MAX_TIME: u32 = 1000;
/// Bandes AF au plus : 4000 en pratique.
const AF_MAX_STRIPES: u32 = 1 << 16;

// ---------------------------------------------------------------- hachages

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    fn parse(s: &str) -> Result<HashAlg> {
        match s.to_ascii_lowercase().as_str() {
            "sha1" => Ok(HashAlg::Sha1),
            "sha256" => Ok(HashAlg::Sha256),
            "sha512" => Ok(HashAlg::Sha512),
            other => trm!(bail!("hachage « {other} » non pris en charge (SHA-1, SHA-256 et SHA-512 le sont)", "hash “{other}” not supported (SHA-1, SHA-256 and SHA-512 are)")),
        }
    }

    fn len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha512 => 64,
        }
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            HashAlg::Sha1 => run::<sha1::Sha1>(parts),
            HashAlg::Sha256 => run::<sha2::Sha256>(parts),
            HashAlg::Sha512 => run::<sha2::Sha512>(parts),
        }
    }

    fn name(self) -> &'static str {
        match self {
            HashAlg::Sha1 => "SHA-1",
            HashAlg::Sha256 => "SHA-256",
            HashAlg::Sha512 => "SHA-512",
        }
    }

    /// PBKDF2-HMAC, interruptible, avec sa progression (itérations faites, total).
    /// `None` si `cancel` a été levé en route.
    fn pbkdf2(self, password: &[u8], salt: &[u8], rounds: u32, len: usize, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Option<Vec<u8>> {
        match self {
            HashAlg::Sha1 => pbkdf2_with::<sha1::Sha1>(64, password, salt, rounds, len, cancel, progress),
            HashAlg::Sha256 => pbkdf2_with::<sha2::Sha256>(64, password, salt, rounds, len, cancel, progress),
            HashAlg::Sha512 => pbkdf2_with::<sha2::Sha512>(128, password, salt, rounds, len, cancel, progress),
        }
    }
}

/// PBKDF2-HMAC avec le hachage `D` (blocs de `bs` octets) : états de départ
/// de HMAC calculés une fois, annulation vérifiée toutes les 4096 itérations.
fn pbkdf2_with<D: Digest + Clone>(bs: usize, password: &[u8], salt: &[u8], rounds: u32, len: usize, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Option<Vec<u8>> {
    let key: Vec<u8> = if password.len() > bs { D::digest(password).to_vec() } else { password.to_vec() };
    let mut ipad = vec![0x36u8; bs];
    let mut opad = vec![0x5Cu8; bs];
    for (i, b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let inner = D::new().chain_update(&ipad);
    let outer = D::new().chain_update(&opad);
    let rounds = rounds.max(1);
    let hlen = <D as Digest>::output_size();
    let blocks = len.div_ceil(hlen) as u64;
    let total = rounds as u64 * blocks;
    let mut out = Vec::with_capacity(len);
    let mut block = 1u32;
    while out.len() < len {
        let first = inner.clone().chain_update(salt).chain_update(block.to_be_bytes()).finalize();
        let mut u = outer.clone().chain_update(first).finalize();
        let mut t = u.clone();
        for r in 1..rounds {
            if r % 4096 == 0 {
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                progress((block as u64 - 1) * rounds as u64 + r as u64, total);
            }
            let ih = inner.clone().chain_update(&u).finalize();
            u = outer.clone().chain_update(ih).finalize();
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(len);
    Some(out)
}

// ---------------------------------------------------------------- base64

/// Décode du base64 standard (avec ou sans remplissage).
pub(crate) fn base64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=' && !c.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c)? << (18 - 6 * i);
        }
        let n = match chunk.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return None,
        };
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + n]);
    }
    Some(out)
}

// ------------------------------------------------------------ chiffrement

/// Clé AES de 128, 192 ou 256 bits.
#[derive(Clone)]
enum Aes {
    A128(Box<Aes128>),
    A192(Box<Aes192>),
    A256(Box<Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Aes> {
        Ok(match key.len() {
            16 => Aes::A128(Box::new(Aes128::new(GenericArray::from_slice(key)))),
            24 => Aes::A192(Box::new(Aes192::new(GenericArray::from_slice(key)))),
            32 => Aes::A256(Box::new(Aes256::new(GenericArray::from_slice(key)))),
            n => trm!(bail!("clé AES de {} bits invalide", "invalid AES key of {} bits", n * 8)),
        })
    }
    fn encrypt(&self, b: &mut [u8; 16]) {
        let ga = GenericArray::from_mut_slice(b);
        match self {
            Aes::A128(c) => c.encrypt_block(ga),
            Aes::A192(c) => c.encrypt_block(ga),
            Aes::A256(c) => c.encrypt_block(ga),
        }
    }
    fn decrypt(&self, b: &mut [u8]) {
        let ga = GenericArray::from_mut_slice(b);
        match self {
            Aes::A128(c) => c.decrypt_block(ga),
            Aes::A192(c) => c.decrypt_block(ga),
            Aes::A256(c) => c.decrypt_block(ga),
        }
    }
}

/// Générateur de vecteurs d'initialisation (dm-crypt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Iv {
    /// Numéro de secteur sur 32 bits.
    Plain,
    /// Numéro de secteur sur 64 bits.
    Plain64,
    /// Numéro de secteur chiffré par une clé dérivée (SHA-256 de la clé).
    EssivSha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Xts,
    Cbc,
}

/// Spécification de chiffrement dm-crypt, « aes-xts-plain64 ».
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSpec {
    mode: Mode,
    iv: Iv,
    pub text: String,
}

impl CipherSpec {
    /// `cipher` : « aes », `mode` : « xts-plain64 » (LUKS1) ; ou tout dans
    /// `cipher` : « aes-xts-plain64 » (LUKS2).
    fn parse(cipher: &str, mode: &str) -> Result<CipherSpec> {
        let full = if mode.is_empty() { cipher.to_string() } else { format!("{cipher}-{mode}") };
        let lower = full.to_ascii_lowercase();
        let mut parts = lower.splitn(3, '-');
        let (algo, chain, iv) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if algo.starts_with("capi:") || chain.contains(':') {
            trm!(bail!("chiffrement « {full} » (API du noyau) non pris en charge", "encryption “{full}” (kernel API) not supported"));
        }
        if algo != "aes" {
            trm!(bail!("chiffrement « {full} » non pris en charge : seul AES l'est (Serpent, Twofish… ne le sont pas)", "encryption “{full}” not supported: only AES is (Serpent, Twofish… are not)"));
        }
        let mode = match chain {
            "xts" => Mode::Xts,
            "cbc" => Mode::Cbc,
            _ => trm!(bail!("mode de chiffrement « {full} » non pris en charge (XTS et CBC le sont)", "encryption mode “{full}” not supported (XTS and CBC are)")),
        };
        let iv = match iv {
            "plain64" => Iv::Plain64,
            "plain" => Iv::Plain,
            "essiv:sha256" => Iv::EssivSha256,
            _ => trm!(bail!("vecteurs d'initialisation « {full} » non pris en charge (plain, plain64, essiv:sha256 le sont)", "initialization vectors “{full}” not supported (plain, plain64, essiv:sha256 are)")),
        };
        if mode == Mode::Xts && iv == Iv::EssivSha256 {
            trm!(bail!("« {full} » : combinaison non prise en charge", "“{full}”: unsupported combination"));
        }
        Ok(CipherSpec { mode, iv, text: full })
    }
}

/// Déchiffrement de secteurs avec une clé donnée.
#[derive(Clone)]
struct SectorCipher {
    spec: CipherSpec,
    /// XTS : (données, tweak) ; CBC : (données, clé ESSIV éventuelle).
    data: Aes,
    second: Option<Aes>,
}

impl SectorCipher {
    fn new(spec: &CipherSpec, key: &[u8]) -> Result<SectorCipher> {
        match spec.mode {
            Mode::Xts => {
                if !key.len().is_multiple_of(2) {
                    trm!(bail!("clé XTS de longueur impaire", "XTS key of odd length"));
                }
                let (k1, k2) = key.split_at(key.len() / 2);
                Ok(SectorCipher { spec: spec.clone(), data: Aes::new(k1)?, second: Some(Aes::new(k2)?) })
            }
            Mode::Cbc => {
                let essiv = match spec.iv {
                    Iv::EssivSha256 => Some(Aes::new(&HashAlg::Sha256.digest(&[key]))?),
                    _ => None,
                };
                Ok(SectorCipher { spec: spec.clone(), data: Aes::new(key)?, second: essiv })
            }
        }
    }

    fn iv(&self, sector: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        match self.spec.iv {
            Iv::Plain => iv[..4].copy_from_slice(&(sector as u32).to_le_bytes()),
            Iv::Plain64 | Iv::EssivSha256 => iv[..8].copy_from_slice(&sector.to_le_bytes()),
        }
        if self.spec.iv == Iv::EssivSha256 {
            if let Some(e) = &self.second {
                e.encrypt(&mut iv);
            }
        }
        iv
    }

    /// Déchiffre sur place des secteurs consécutifs de `sector_size` octets ; le
    /// premier a pour numéro d'IV `iv_sector`, les suivants `iv_sector + iv_step`, …
    fn decrypt(&self, buf: &mut [u8], sector_size: usize, mut iv_sector: u64, iv_step: u64) {
        for unit in buf.chunks_exact_mut(sector_size) {
            let iv = self.iv(iv_sector);
            match self.spec.mode {
                Mode::Xts => {
                    let mut t = iv;
                    if let Some(tw) = &self.second {
                        tw.encrypt(&mut t);
                    }
                    for block in unit.chunks_exact_mut(16) {
                        for i in 0..16 {
                            block[i] ^= t[i];
                        }
                        self.data.decrypt(block);
                        for i in 0..16 {
                            block[i] ^= t[i];
                        }
                        // Multiplication par α dans GF(2^128), petit-boutiste.
                        let carry = t[15] >> 7;
                        for i in (1..16).rev() {
                            t[i] = t[i] << 1 | t[i - 1] >> 7;
                        }
                        t[0] = t[0] << 1 ^ if carry != 0 { 0x87 } else { 0 };
                    }
                }
                Mode::Cbc => {
                    let mut prev = iv;
                    for block in unit.chunks_exact_mut(16) {
                        let mut cur = [0u8; 16];
                        cur.copy_from_slice(block);
                        self.data.decrypt(block);
                        for i in 0..16 {
                            block[i] ^= prev[i];
                        }
                        prev = cur;
                    }
                }
            }
            iv_sector = iv_sector.wrapping_add(iv_step);
        }
    }
}

// ------------------------------------------------------------------- AF

/// Diffusion du découpage anti-forensique : chaque tranche de la taille du
/// hachage est remplacée par H(numéro ‖ tranche).
fn af_diffuse(block: &mut [u8], h: HashAlg) {
    let ds = h.len();
    for (i, piece) in block.chunks_mut(ds).enumerate() {
        let d = h.digest(&[&(i as u32).to_be_bytes(), piece]);
        let n = piece.len();
        piece.copy_from_slice(&d[..n]);
    }
}

/// Rassemble `stripes` bandes de `key_len` octets en une clé.
fn af_merge(material: &[u8], key_len: usize, stripes: usize, h: HashAlg) -> Option<Vec<u8>> {
    if stripes == 0 || material.len() < key_len * stripes {
        return None;
    }
    let mut d = vec![0u8; key_len];
    for s in material.chunks_exact(key_len).take(stripes - 1) {
        for (a, b) in d.iter_mut().zip(s) {
            *a ^= b;
        }
        af_diffuse(&mut d, h);
    }
    let last = &material[(stripes - 1) * key_len..stripes * key_len];
    for (a, b) in d.iter_mut().zip(last) {
        *a ^= b;
    }
    Some(d)
}

// ---------------------------------------------------------------- en-tête

#[derive(Clone, Debug)]
enum Kdf {
    Pbkdf2 { hash: HashAlg, iterations: u32, salt: Vec<u8> },
    Argon2 { id: bool, time: u32, memory_kib: u32, lanes: u32, salt: Vec<u8> },
}

impl Kdf {
    fn label(&self) -> String {
        match self {
            Kdf::Pbkdf2 { hash, iterations, .. } => trf!("PBKDF2-{}, {iterations} itérations", "PBKDF2-{}, {iterations} iterations", hash.name()),
            Kdf::Argon2 { id, time, memory_kib, lanes, .. } => {
                trf!("Argon2{}, {time} passes, {} Mio, {lanes} voies", "Argon2{}, {time} passes, {} MiB, {lanes} lanes", if *id { "id" } else { "i" }, memory_kib / 1024)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Keyslot {
    name: String,
    kdf: Kdf,
    /// Matériel de clé : position et taille dans le volume, en octets.
    area_offset: u64,
    area_cipher: CipherSpec,
    area_key_len: usize,
    stripes: u32,
    af_hash: HashAlg,
    /// Empreinte qui valide la clé maîtresse obtenue par cet emplacement.
    digest: Option<usize>,
}

#[derive(Clone, Debug)]
struct MkDigest {
    hash: HashAlg,
    iterations: u32,
    salt: Vec<u8>,
    value: Vec<u8>,
}

/// En-tête LUKS lu et vérifié.
#[derive(Clone, Debug)]
pub struct Header {
    pub version: u16,
    pub uuid: String,
    cipher: CipherSpec,
    key_len: usize,
    /// Données chiffrées : position et taille (`None` : jusqu'à la fin du volume).
    payload_offset: u64,
    payload_len: Option<u64>,
    sector_size: usize,
    /// Les numéros d'IV comptent en secteurs de `sector_size` octets, et non de
    /// 512 (option « iv_large_sectors » de dm-crypt, jamais utilisée par LUKS).
    iv_large: bool,
    iv_tweak: u64,
    keyslots: Vec<Keyslot>,
    digests: Vec<MkDigest>,
    /// Ce qu'il faut savoir : copie de l'en-tête utilisée, somme de contrôle…
    pub notes: Vec<String>,
}

fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[])).into_owned()
}
fn be16(b: &[u8], o: usize) -> u16 {
    crate::catalog::be16(b, o)
}
fn be32(b: &[u8], o: usize) -> u32 {
    crate::catalog::be32(b, o)
}
fn be64(b: &[u8], o: usize) -> u64 {
    crate::catalog::be64(b, o)
}

fn parse_luks1(h: &[u8]) -> Result<Header> {
    let cipher = CipherSpec::parse(&cstr(&h[8..40]), &cstr(&h[40..72]))?;
    let hash = HashAlg::parse(&cstr(&h[72..104]))?;
    let key_len = be32(h, 108) as usize;
    if !(16..=64).contains(&key_len) {
        trm!(bail!("taille de clé LUKS1 invalide ({key_len} octets)", "invalid LUKS1 key size ({key_len} bytes)"));
    }
    let digest = MkDigest { hash, iterations: be32(h, 164), salt: h[132..164].to_vec(), value: h[112..132].to_vec() };
    let mut keyslots = Vec::new();
    for i in 0..8 {
        let k = &h[208 + i * 48..256 + i * 48];
        if be32(k, 0) != 0x00AC_71F3 {
            continue;
        }
        let stripes = be32(k, 44);
        if stripes == 0 || stripes > AF_MAX_STRIPES {
            continue;
        }
        keyslots.push(Keyslot {
            name: i.to_string(),
            kdf: Kdf::Pbkdf2 { hash, iterations: be32(k, 4), salt: k[8..40].to_vec() },
            area_offset: be32(k, 40) as u64 * 512,
            area_cipher: cipher.clone(),
            area_key_len: key_len,
            stripes,
            af_hash: hash,
            digest: Some(0),
        });
    }
    Ok(Header {
        version: 1,
        uuid: cstr(&h[168..208]),
        cipher,
        key_len,
        payload_offset: be32(h, 104) as u64 * 512,
        payload_len: None,
        sector_size: 512,
        iv_large: false,
        iv_tweak: 0,
        keyslots,
        digests: vec![digest],
        notes: Vec::new(),
    })
}

/// Nombre écrit en chaîne (« "16777216" ») ou en nombre dans le JSON de LUKS2.
fn json_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    let v = v?;
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

fn parse_luks2_json(doc: &serde_json::Value) -> Result<Header> {
    let obj = |name: &str| doc.get(name).and_then(|v| v.as_object()).cloned().unwrap_or_default();
    if let Some(req) = doc.get("config").and_then(|c| c.get("requirements")).and_then(|r| r.get("mandatory")).and_then(|m| m.as_array()) {
        if !req.is_empty() {
            let list: Vec<String> = req.iter().filter_map(|r| r.as_str().map(str::to_string)).collect();
            trm!(bail!("volume LUKS2 avec exigences particulières ({}) : rechiffrement interrompu ou fonction non prise en charge", "LUKS2 volume with special requirements ({}): interrupted re-encryption or unsupported feature", list.join(", ")));
        }
    }
    let segments = obj("segments");
    let mut crypt: Vec<(u64, &serde_json::Value)> = segments.iter().filter_map(|(k, v)| Some((k.parse().ok()?, v))).collect();
    crypt.sort_by_key(|c| c.0);
    if crypt.len() != 1 {
        trm!(bail!("volume LUKS2 à {} segments (rechiffrement en cours ?) : non pris en charge", "LUKS2 volume with {} segments (re-encryption in progress?): not supported", crypt.len()));
    }
    let seg = crypt[0].1;
    if seg.get("type").and_then(|t| t.as_str()) != Some("crypt") {
        trm!(bail!("segment LUKS2 d'un type non pris en charge", "LUKS2 segment of an unsupported type"));
    }
    if seg.get("integrity").is_some() {
        trm!(bail!("volume LUKS2 avec intégrité authentifiée (dm-integrity) : non pris en charge", "LUKS2 volume with authenticated integrity (dm-integrity): not supported"));
    }
    let cipher = CipherSpec::parse(seg.get("encryption").and_then(|e| e.as_str()).unwrap_or(""), "")?;
    let sector_size = json_u64(seg.get("sector_size")).unwrap_or(512) as usize;
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        trm!(bail!("taille de secteur LUKS2 invalide ({sector_size})", "invalid LUKS2 sector size ({sector_size})"));
    }
    let payload_offset = json_u64(seg.get("offset")).ok_or_else(|| trm!(anyhow!("position des données absente", "data position missing")))?;
    let payload_len = match seg.get("size").and_then(|s| s.as_str()) {
        Some("dynamic") => None,
        _ => json_u64(seg.get("size")),
    };
    let iv_tweak = json_u64(seg.get("iv_tweak")).unwrap_or(0);
    let seg_name = crypt[0].0.to_string();

    // Empreintes de la clé maîtresse, et emplacements qu'elles valident.
    let mut digests = Vec::new();
    let mut slot_digest: Vec<(String, usize)> = Vec::new();
    for d in obj("digests").values() {
        if d.get("type").and_then(|t| t.as_str()) != Some("pbkdf2") {
            continue;
        }
        let covers_segment = d.get("segments").and_then(|s| s.as_array()).is_some_and(|s| s.iter().any(|x| x.as_str() == Some(&seg_name)));
        if !covers_segment {
            continue;
        }
        let (Some(salt), Some(value)) = (d.get("salt").and_then(|s| s.as_str()).and_then(base64), d.get("digest").and_then(|s| s.as_str()).and_then(base64)) else { continue };
        let hash = HashAlg::parse(d.get("hash").and_then(|h| h.as_str()).unwrap_or(""))?;
        let iterations = json_u64(d.get("iterations")).unwrap_or(0).min(u32::MAX as u64) as u32;
        digests.push(MkDigest { hash, iterations, salt, value });
        for s in d.get("keyslots").and_then(|k| k.as_array()).into_iter().flatten() {
            if let Some(s) = s.as_str() {
                slot_digest.push((s.to_string(), digests.len() - 1));
            }
        }
    }
    let mut key_len = 0usize;
    let mut keyslots = Vec::new();
    let mut slots: Vec<(String, serde_json::Value)> = obj("keyslots").into_iter().collect();
    // Priorité : 2 (haute) d'abord ; 0 : emplacement à ne pas essayer.
    slots.sort_by_key(|(k, v)| (std::cmp::Reverse(json_u64(v.get("priority")).unwrap_or(1)), k.parse::<u64>().unwrap_or(u64::MAX)));
    for (name, s) in slots {
        if s.get("type").and_then(|t| t.as_str()) != Some("luks2") || json_u64(s.get("priority")) == Some(0) {
            continue;
        }
        let Some(digest) = slot_digest.iter().find(|(k, _)| *k == name).map(|d| d.1) else { continue };
        let area = s.get("area").cloned().unwrap_or_default();
        if area.get("type").and_then(|t| t.as_str()) != Some("raw") {
            continue;
        }
        let af = s.get("af").cloned().unwrap_or_default();
        if af.get("type").and_then(|t| t.as_str()) != Some("luks1") {
            continue;
        }
        let kdf = s.get("kdf").cloned().unwrap_or_default();
        let salt = kdf.get("salt").and_then(|v| v.as_str()).and_then(base64).unwrap_or_default();
        let kdf = match kdf.get("type").and_then(|t| t.as_str()) {
            Some("pbkdf2") => Kdf::Pbkdf2 {
                hash: HashAlg::parse(kdf.get("hash").and_then(|h| h.as_str()).unwrap_or(""))?,
                iterations: json_u64(kdf.get("iterations")).unwrap_or(0).min(u32::MAX as u64) as u32,
                salt,
            },
            Some(t @ ("argon2i" | "argon2id")) => Kdf::Argon2 {
                id: t == "argon2id",
                time: json_u64(kdf.get("time")).unwrap_or(0).min(u32::MAX as u64) as u32,
                memory_kib: json_u64(kdf.get("memory")).unwrap_or(0).min(u32::MAX as u64) as u32,
                lanes: json_u64(kdf.get("cpus")).unwrap_or(1).min(u32::MAX as u64) as u32,
                salt,
            },
            _ => continue,
        };
        let slot_key = json_u64(s.get("key_size")).unwrap_or(0) as usize;
        let area_key_len = json_u64(area.get("key_size")).unwrap_or(0) as usize;
        let stripes = json_u64(af.get("stripes")).unwrap_or(0);
        if !(16..=64).contains(&slot_key) || !(16..=64).contains(&area_key_len) || stripes == 0 || stripes > AF_MAX_STRIPES as u64 {
            continue;
        }
        key_len = slot_key;
        keyslots.push(Keyslot {
            name,
            kdf,
            area_offset: json_u64(area.get("offset")).unwrap_or(0),
            area_cipher: CipherSpec::parse(area.get("encryption").and_then(|e| e.as_str()).unwrap_or(""), "")?,
            area_key_len,
            stripes: stripes as u32,
            af_hash: HashAlg::parse(af.get("hash").and_then(|h| h.as_str()).unwrap_or(""))?,
            digest: Some(digest),
        });
    }
    Ok(Header {
        version: 2,
        uuid: String::new(),
        cipher,
        key_len,
        payload_offset,
        payload_len,
        sector_size,
        // Les IV comptent toujours en secteurs de 512 octets, même avec des
        // secteurs de 4096 (cryptsetup ne réserve « iv_large_sectors » qu'au mode
        // « plain ») : vérifié sur un volume chiffré par cryptsetup.
        iv_large: false,
        iv_tweak,
        keyslots,
        digests,
        notes: Vec::new(),
    })
}

/// Lit une copie de l'en-tête LUKS2 à `at` : binaire, somme de contrôle, JSON.
fn read_luks2_copy(src: &dyn ImageSource, at: u64) -> Result<(Header, Vec<u8>)> {
    let bin = read_vec(src, at, 4096)?;
    if bin.len() < 4096 || !(bin.starts_with(b"LUKS\xba\xbe") || bin.starts_with(b"SKUL\xba\xbe")) || be16(&bin, 6) != 2 {
        trm!(bail!("pas d'en-tête LUKS2 à l'octet {at}", "no LUKS2 header at byte {at}"));
    }
    let hdr_size = be64(&bin, 8);
    if !(16384..=4 << 20).contains(&hdr_size) || !hdr_size.is_power_of_two() {
        trm!(bail!("taille d'en-tête LUKS2 invalide ({hdr_size})", "invalid LUKS2 header size ({hdr_size})"));
    }
    let mut all = read_vec(src, at, hdr_size as usize)?;
    if all.len() as u64 != hdr_size {
        trm!(bail!("en-tête LUKS2 tronqué", "truncated LUKS2 header"));
    }
    // Somme de contrôle : SHA-256 de l'en-tête entier, champ de la somme mis à zéro.
    if cstr(&bin[72..104]).eq_ignore_ascii_case("sha256") {
        let stored = all[448..480].to_vec();
        all[448..512].fill(0);
        if HashAlg::Sha256.digest(&[&all]) != stored {
            trm!(bail!("somme de contrôle de l'en-tête LUKS2 fausse (octet {at})", "wrong LUKS2 header checksum (byte {at})"));
        }
    }
    let json = &all[4096..];
    let json = json.split(|&c| c == 0).next().unwrap_or(&[]);
    let doc: serde_json::Value = serde_json::from_slice(json).context(tr!("métadonnées JSON de LUKS2 illisibles", "unreadable LUKS2 JSON metadata"))?;
    let mut h = parse_luks2_json(&doc)?;
    h.uuid = cstr(&bin[168..208]);
    Ok((h, bin))
}

/// Lit et vérifie l'en-tête LUKS d'un volume.
pub fn read_header(src: &dyn ImageSource) -> Result<Header> {
    let head = read_vec(src, 0, 4096)?;
    if head.len() < 592 || !head.starts_with(b"LUKS\xba\xbe") {
        trm!(bail!("pas d'en-tête LUKS", "no LUKS header"));
    }
    match be16(&head, 6) {
        1 => parse_luks1(&head),
        2 => {
            // En-tête principal, sinon sa copie (placée juste après lui).
            match read_luks2_copy(src, 0) {
                Ok((h, _)) => Ok(h),
                Err(first) => {
                    let size = be64(&head, 8);
                    let (mut h, _) = read_luks2_copy(src, size).map_err(|_| first)?;
                    h.notes.push(tr!("En-tête LUKS2 principal abîmé : sa copie de secours a été utilisée.", "Damaged primary LUKS2 header: its backup copy was used.").into());
                    Ok(h)
                }
            }
        }
        v => trm!(bail!("version LUKS {v} inconnue", "unknown LUKS version {v}")),
    }
}

// ------------------------------------------------------------ déverrouillage

/// Essaie `secret` sur chaque emplacement actif. Rend la clé maîtresse et le
/// nom de l'emplacement qui l'a donnée.
pub fn open_master_key(src: &dyn ImageSource, h: &Header, secret: &[u8], cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<(Vec<u8>, String)> {
    if h.keyslots.is_empty() {
        trm!(bail!("aucun emplacement de clé utilisable", "no usable key slot"));
    }
    let mut refused = Vec::new();
    for ks in &h.keyslots {
        if cancel.load(Ordering::Relaxed) {
            trm!(bail!("déverrouillage annulé", "unlocking canceled"));
        }
        let derived = match &ks.kdf {
            Kdf::Pbkdf2 { hash, iterations, salt } => hash.pbkdf2(secret, salt, *iterations, ks.area_key_len, cancel, progress),
            Kdf::Argon2 { id, time, memory_kib, lanes, salt } => {
                if *memory_kib > ARGON2_MAX_KIB || *time > ARGON2_MAX_TIME || *lanes == 0 || *lanes > 16 {
                    refused.push(trf!("emplacement {} : paramètres Argon2 hors des bornes ({})", "slot {}: Argon2 parameters out of bounds ({})", ks.name, ks.kdf.label()));
                    continue;
                }
                progress(0, 0);
                let algo = if *id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2i };
                let params = argon2::Params::new(*memory_kib, *time, *lanes, Some(ks.area_key_len)).map_err(|e| trm!(anyhow!("paramètres Argon2 invalides : {e}", "invalid Argon2 parameters: {e}")))?;
                let mut out = vec![0u8; ks.area_key_len];
                argon2::Argon2::new(algo, argon2::Version::V0x13, params).hash_password_into(secret, salt, &mut out).map_err(|e| trm!(anyhow!("Argon2 : {e}", "Argon2: {e}")))?;
                Some(out)
            }
        };
        let Some(derived) = derived else { trm!(bail!("déverrouillage annulé", "unlocking canceled")) };
        let span = ks.area_key_len * ks.stripes as usize;
        let span_sectors = span.div_ceil(512) * 512;
        let mut material = read_vec(src, ks.area_offset, span_sectors)?;
        if material.len() < span {
            refused.push(trf!("emplacement {} : matériel de clé tronqué", "slot {}: truncated key material", ks.name));
            continue;
        }
        material.resize(span_sectors, 0);
        SectorCipher::new(&ks.area_cipher, &derived)?.decrypt(&mut material, 512, 0, 1);
        let Some(master) = af_merge(&material, ks.area_key_len, ks.stripes as usize, ks.af_hash) else { continue };
        let Some(d) = ks.digest.and_then(|i| h.digests.get(i)) else { continue };
        let check = d.hash.pbkdf2(&master, &d.salt, d.iterations, d.value.len(), cancel, &|_, _| {});
        if check.as_deref() == Some(&d.value[..]) {
            return Ok((master, ks.name.clone()));
        }
    }
    if !refused.is_empty() {
        trm!(bail!("cette phrase de passe n'ouvre pas le volume ({})", "this passphrase does not open the volume ({})", refused.join(tr!(" ; ", "; "))));
    }
    trm!(bail!("cette phrase de passe n'ouvre pas le volume", "this passphrase does not open the volume"))
}

/// Le contenu déchiffré d'un volume LUKS, lu à la demande.
pub struct LuksSource {
    inner: Source,
    cipher: SectorCipher,
    offset: u64,
    len: u64,
    sector: usize,
    iv_large: bool,
    iv_tweak: u64,
}

impl LuksSource {
    pub fn new(inner: Source, h: &Header, master: &[u8]) -> Result<LuksSource> {
        let cipher = SectorCipher::new(&h.cipher, master)?;
        let avail = inner.len().saturating_sub(h.payload_offset);
        let len = h.payload_len.map_or(avail, |l| l.min(avail));
        let len = len / h.sector_size as u64 * h.sector_size as u64;
        Ok(LuksSource { inner, cipher, offset: h.payload_offset, len, sector: h.sector_size, iv_large: h.iv_large, iv_tweak: h.iv_tweak })
    }
}

impl ImageSource for LuksSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let ss = self.sector as u64;
        let want = (buf.len() as u64).min(self.len - offset).min(8 << 20);
        let first = offset / ss;
        let last = (offset + want).div_ceil(ss);
        let mut tmp = vec![0u8; ((last - first) * ss) as usize];
        let n = crate::source::read_full(self.inner.as_ref(), self.offset + first * ss, &mut tmp)?;
        let whole = n / self.sector * self.sector;
        // dm-crypt : décalage d'IV compté en secteurs de 512 octets, ajouté avant
        // la conversion en grands secteurs.
        let per = ss / 512;
        let iv512 = (first * per).wrapping_add(self.iv_tweak);
        let (iv, step) = if self.iv_large { (iv512 / per, 1) } else { (iv512, per) };
        self.cipher.decrypt(&mut tmp[..whole], self.sector, iv, step);
        let skip = (offset - first * ss) as usize;
        let got = (whole.saturating_sub(skip) as u64).min(want) as usize;
        buf[..got].copy_from_slice(&tmp[skip..skip + got]);
        Ok(got)
    }

    /// Un secteur chiffré dont une partie manque ne se déchiffre pas : les
    /// lacunes du support chiffré, comptées sur les secteurs entiers concernés.
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = crate::source::inside(self.len, offset, len);
        let past = crate::source::past_end(self.len, offset, len);
        if n == 0 {
            return past;
        }
        let ss = self.sector as u64;
        let (lo, hi) = (offset, offset + n);
        // Secteurs [a, b) : sans lacune, rien ; sinon, moitié par moitié
        // jusqu'au secteur (quelques appels pour quelques lacunes).
        fn lost(src: &LuksSource, ss: u64, a: u64, b: u64, lo: u64, hi: u64) -> u64 {
            if src.inner.missing(src.offset + a * ss, (b - a) * ss) == 0 {
                return 0;
            }
            if b - a == 1 {
                return hi.min(b * ss) - lo.max(a * ss);
            }
            let m = a + (b - a) / 2;
            lost(src, ss, a, m, lo, hi) + lost(src, ss, m, b, lo, hi)
        }
        lost(self, ss, lo / ss, hi.div_ceil(ss), lo, hi) + past
    }

    fn read_errors(&self) -> u64 {
        self.inner.read_errors()
    }
}

/// Ouvre un volume LUKS avec la phrase de passe saisie par l'utilisateur.
pub struct LuksUnlock {
    src: Source,
    header: Header,
    encryption: Option<Encryption>,
}

impl LuksUnlock {
    /// `None` si l'en-tête n'est pas lisible ; l'erreur dit pourquoi.
    pub fn new(src: &Source, encryption: Option<Encryption>) -> Result<LuksUnlock> {
        Ok(LuksUnlock { src: src.clone(), header: read_header(src.as_ref())?, encryption })
    }
}

impl Unlock for LuksUnlock {
    fn prompt(&self) -> String {
        let slots: Vec<String> = self.header.keyslots.iter().map(|k| format!("{} ({})", k.name, k.kdf.label())).collect();
        trf!(
            "Phrase de passe du volume LUKS{} ({}, emplacements de clé : {}).", "Passphrase of the LUKS{} volume ({}, key slots: {}).",
            self.header.version,
            self.header.cipher.text,
            if slots.is_empty() { tr!("aucun utilisable", "none usable").to_string() } else { slots.join(", ") }
        )
    }

    fn unlock(&self, secret: &str, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> Result<Unlocked> {
        let (master, slot) = open_master_key(self.src.as_ref(), &self.header, secret.as_bytes(), cancel, progress)?;
        let plain: Source = Arc::new(LuksSource::new(self.src.clone(), &self.header, &master)?);
        let who = trf!("phrase de passe, emplacement de clé {slot}", "passphrase, key slot {slot}");
        let mut enc = self.encryption.clone().unwrap_or_else(|| Encryption::new(crate::crypto::EncKind::Luks2, true, ""));
        enc.unlocked = Some(who.clone());
        enc.clear_source = true;
        enc.summary = trf!(
            "Volume LUKS{} déverrouillé ({who}) : son contenu est déchiffré à la lecture, en mémoire ; la preuve n'est pas modifiée.", "LUKS{} volume unlocked ({who}): its content is decrypted when read, in memory; the evidence is not modified.",
            self.header.version
        );
        enc.add(tr!("Déverrouillé avec", "Unlocked with"), who);
        let mut notes = self.header.notes.clone();
        notes.push(trf!(
            "Contenu déchiffré (LUKS{}, {}, clé de {} bits) : {} octets à partir de l'octet {} du volume, secteurs de {} octets.", "Decrypted content (LUKS{}, {}, {}-bit key): {} bytes from byte {} of the volume, sectors of {} bytes.",
            self.header.version,
            self.header.cipher.text,
            self.header.key_len * 8,
            plain.len(),
            self.header.payload_offset,
            self.header.sector_size
        ));
        let fs = crate::volume::detect_fs(plain.as_ref());
        let mut scan = if fs.is_parsed() {
            crate::fs::scan(fs, &plain, progress).with_context(|| trf!("analyse {} du contenu déchiffré", "{} analysis of the decrypted content", fs.label()))?
        } else {
            let mut cat = crate::catalog::Catalog::new();
            cat.finish();
            notes.push(match fs {
                FsKind::Unknown => tr!("Aucun système de fichiers reconnu dans le contenu déchiffré : il reste consultable en hexadécimal.", "No file system recognized in the decrypted content: it remains viewable in hexadecimal.").into(),
                FsKind::Lvm => tr!("Le contenu déchiffré est un volume physique LVM, qu'OExplore ne parcourt pas encore : il reste consultable en hexadécimal.", "The decrypted content is an LVM physical volume, which OExplore does not browse yet: it remains viewable in hexadecimal.").into(),
                other => trf!("Le contenu déchiffré est en {}, qu'OExplore ne parcourt pas encore : il reste consultable en hexadécimal.", "The decrypted content is in {}, which OExplore does not browse yet: it remains viewable in hexadecimal.", other.label()),
            });
            FsScan { catalog: cat, label: String::new(), cluster_size: 0, free_runs: Vec::new(), notes: Vec::new(), external: None, encryption: None }
        };
        notes.append(&mut scan.notes);
        scan.notes = notes;
        scan.encryption = Some(enc);
        Ok(Unlocked { scan, source: Some(plain), fs: Some(fs) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn base64_standard() {
        assert_eq!(base64("TWFu").unwrap(), b"Man");
        assert_eq!(base64("TWE=").unwrap(), b"Ma");
        assert_eq!(base64("TQ==").unwrap(), b"M");
        assert!(base64("T").is_none());
        assert!(base64("T!==").is_none());
    }

    #[test]
    fn pbkdf2_rfc6070_et_sha512() {
        let no = AtomicBool::new(false);
        // RFC 6070 : PBKDF2-HMAC-SHA1, « password » / « salt », 2 itérations.
        assert_eq!(HashAlg::Sha1.pbkdf2(b"password", b"salt", 2, 20, &no, &|_, _| {}).unwrap(), hex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"));
        // PBKDF2-HMAC-SHA512, 1 itération (vecteur courant, cf. RFC 7914 pour SHA-256).
        let out = HashAlg::Sha512.pbkdf2(b"password", b"salt", 1, 64, &no, &|_, _| {}).unwrap();
        assert_eq!(&out[..8], &hex("867f70cf1ade02cf"));
        let yes = AtomicBool::new(true);
        assert!(HashAlg::Sha256.pbkdf2(b"p", b"s", 100_000, 32, &yes, &|_, _| {}).is_none());
    }

    #[test]
    fn chiffrements_reconnus() {
        assert!(CipherSpec::parse("aes", "xts-plain64").is_ok());
        assert!(CipherSpec::parse("aes-cbc-essiv:sha256", "").is_ok());
        assert!(CipherSpec::parse("serpent", "xts-plain64").unwrap_err().to_string().contains("Serpent"));
        assert!(CipherSpec::parse("aes-xts-essiv:sha256", "").is_err());
    }

    #[test]
    fn af_un_seul_brin() {
        // Une bande : la clé est la bande elle-même.
        let k = af_merge(&[1, 2, 3, 4], 4, 1, HashAlg::Sha1).unwrap();
        assert_eq!(k, vec![1, 2, 3, 4]);
        assert!(af_merge(&[1, 2, 3], 4, 1, HashAlg::Sha1).is_none());
    }
}

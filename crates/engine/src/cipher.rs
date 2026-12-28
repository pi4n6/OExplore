//! Primitives de déchiffrement, pour les volumes qu'on sait ouvrir avec un
//! secret fourni par l'utilisateur (FileVault sur APFS) : AES-XTS, enveloppe
//! de clé AES (RFC 3394), PBKDF2-HMAC-SHA256, et le strict nécessaire de DER
//! pour lire les blobs de clés d'Apple.
//!
//! Rien n'est jamais chiffré ni écrit : ces fonctions transforment en mémoire
//! des octets lus sur la preuve.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};

// ------------------------------------------------------------------ AES-XTS

/// AES-XTS à clés de 128 bits (clé de données + clé de tweak), unités de 512 octets.
#[derive(Clone)]
pub struct Xts128 {
    data: Aes128,
    tweak: Aes128,
}

impl Xts128 {
    /// `key` : 32 octets, clé de données puis clé de tweak.
    pub fn new(key: &[u8]) -> Option<Xts128> {
        if key.len() != 32 {
            return None;
        }
        Some(Xts128 { data: Aes128::new(GenericArray::from_slice(&key[..16])), tweak: Aes128::new(GenericArray::from_slice(&key[16..])) })
    }

    /// Déchiffre sur place des unités consécutives de 512 octets, la première
    /// portant le numéro `sector`. Un reste de moins de 512 octets est laissé tel quel.
    pub fn decrypt(&self, buf: &mut [u8], mut sector: u64) {
        for unit in buf.chunks_exact_mut(512) {
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&sector.to_le_bytes());
            let mut tb = GenericArray::clone_from_slice(&t);
            self.tweak.encrypt_block(&mut tb);
            let mut t: [u8; 16] = tb.into();
            for block in unit.chunks_exact_mut(16) {
                let mut b = [0u8; 16];
                for i in 0..16 {
                    b[i] = block[i] ^ t[i];
                }
                let mut ga = GenericArray::from(b);
                self.data.decrypt_block(&mut ga);
                for i in 0..16 {
                    block[i] = ga[i] ^ t[i];
                }
                // Multiplication par α dans GF(2^128), petit-boutiste.
                let carry = t[15] >> 7;
                for i in (1..16).rev() {
                    t[i] = t[i] << 1 | t[i - 1] >> 7;
                }
                t[0] = t[0] << 1 ^ if carry != 0 { 0x87 } else { 0 };
            }
            sector = sector.wrapping_add(1);
        }
    }
}

// ------------------------------------------------- enveloppe AES (RFC 3394)

/// Retire l'enveloppe d'une clé. `kek` : 16 ou 32 octets. `None` si la valeur
/// de contrôle ne correspond pas : mauvaise clé, donc mauvais mot de passe.
pub fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    // Les tables de clés sont volumineuses : sur le tas plutôt que sur la pile.
    enum K {
        A128(Box<Aes128>),
        A256(Box<Aes256>),
    }
    let k = match kek.len() {
        16 => K::A128(Box::new(Aes128::new(GenericArray::from_slice(kek)))),
        32 => K::A256(Box::new(Aes256::new(GenericArray::from_slice(kek)))),
        _ => return None,
    };
    let n = wrapped.len() / 8 - 1;
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().ok()?);
    let mut r: Vec<[u8; 8]> = wrapped[8..].chunks_exact(8).map(|c| c.try_into().unwrap_or([0; 8])).collect();
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = n as u64 * j + i as u64;
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(a ^ t).to_be_bytes());
            b[8..].copy_from_slice(&r[i - 1]);
            let mut ga = GenericArray::from(b);
            match &k {
                K::A128(c) => c.decrypt_block(&mut ga),
                K::A256(c) => c.decrypt_block(&mut ga),
            }
            a = u64::from_be_bytes(ga[..8].try_into().ok()?);
            r[i - 1].copy_from_slice(&ga[8..]);
        }
    }
    (a == 0xA6A6_A6A6_A6A6_A6A6).then(|| r.concat())
}

/// PBKDF2-HMAC-SHA256 de la bibliothèque : ce que la version interruptible doit rendre.
#[cfg(test)]
fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds.max(1), &mut out);
    out
}

/// PBKDF2-HMAC-SHA256 interruptible : le nombre d'itérations vient de la
/// preuve et peut être démesuré. `None` si `cancel` a été levé en route.
pub fn pbkdf2_sha256_cancellable(password: &[u8], salt: &[u8], rounds: u32, len: usize, cancel: &std::sync::atomic::AtomicBool) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::Ordering;
    // HMAC : états de départ des hachages interne et externe, calculés une fois.
    let key: Vec<u8> = if password.len() > 64 { Sha256::digest(password).to_vec() } else { password.to_vec() };
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for (i, b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let inner = Sha256::new().chain_update(ipad);
    let outer = Sha256::new().chain_update(opad);
    let hmac = |data: &[&[u8]]| -> [u8; 32] {
        let mut h = inner.clone();
        for d in data {
            h.update(d);
        }
        outer.clone().chain_update(h.finalize()).finalize().into()
    };
    let mut out = Vec::with_capacity(len);
    let mut block = 1u32;
    while out.len() < len {
        let mut u = hmac(&[salt, &block.to_be_bytes()]);
        let mut t = u;
        for r in 1..rounds.max(1) {
            if r % 4096 == 0 && cancel.load(Ordering::Relaxed) {
                return None;
            }
            u = hmac(&[&u]);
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

// ---------------------------------------------------------------------- DER

/// Un élément DER : étiquette et contenu. Seule la forme définie des longueurs existe en DER.
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Éléments successifs d'un contenu DER ; s'arrête au premier élément mal formé.
pub fn der_items(mut b: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    while b.len() >= 2 {
        let tag = b[0];
        let (len, head) = match b[1] {
            l if l < 0x80 => (l as usize, 2),
            l if (0x81..=0x84).contains(&l) => {
                let n = (l & 0x7F) as usize;
                if b.len() < 2 + n {
                    break;
                }
                (b[2..2 + n].iter().fold(0usize, |v, &c| v << 8 | c as usize), 2 + n)
            }
            _ => break,
        };
        let Some(value) = b.get(head..head.saturating_add(len)) else { break };
        out.push(Tlv { tag, value });
        b = &b[head + len..];
    }
    out
}

/// Contenu de l'élément d'étiquette `tag` parmi `items`.
pub fn der_get<'a>(items: &[Tlv<'a>], tag: u8) -> Option<&'a [u8]> {
    items.iter().find(|t| t.tag == tag).map(|t| t.value)
}

/// Entier DER positif (au plus 8 octets utiles).
pub fn der_uint(v: &[u8]) -> u64 {
    v.iter().rev().take(8).rev().fold(0u64, |acc, &c| acc << 8 | c as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn enveloppe_rfc3394() {
        // RFC 3394, § 4.1 et 4.6 : clés de 128 et 256 bits.
        let kek = hex("000102030405060708090A0B0C0D0E0F");
        let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(aes_unwrap(&kek, &wrapped).unwrap(), hex("00112233445566778899AABBCCDDEEFF"));
        let kek = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let wrapped = hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
        assert_eq!(aes_unwrap(&kek, &wrapped).unwrap(), hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F"));
        let mut bad = wrapped.clone();
        bad[10] ^= 1;
        assert!(aes_unwrap(&kek, &bad).is_none());
    }

    #[test]
    fn xts_ieee1619() {
        // IEEE 1619-2007, vecteur 4 : clés 2718… / 3141…, unité 0, 512 octets.
        let key = hex("2718281828459045235360287471352631415926535897932384626433832795");
        let plain: Vec<u8> = (0..512).map(|i| i as u8).collect();
        let cipher = hex(concat!(
            "27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c",
            "c78cf7f5e543445f8333d8fa7f56000005279fa5d8b5e4ad40e736ddb4d35412",
            "328063fd2aab53e5ea1e0a9f332500a5df9487d07a5c92cc512c8866c7e860ce",
            "93fdf166a24912b422976146ae20ce846bb7dc9ba94a767aaef20c0d61ad0265",
            "5ea92dc4c4e41a8952c651d33174be51a10c421110e6d81588ede82103a252d8",
            "a750e8768defffed9122810aaeb99f9172af82b604dc4b8e51bcb08235a6f434",
            "1332e4ca60482a4ba1a03b3e65008fc5da76b70bf1690db4eae29c5f1badd03c",
            "5ccf2a55d705ddcd86d449511ceb7ec30bf12b1fa35b913f9f747a8afd1b130e",
            "94bff94effd01a91735ca1726acd0b197c4e5b03393697e126826fb6bbde8ecc",
            "1e08298516e2c9ed03ff3c1b7860f6de76d4cecd94c8119855ef5297ca67e9f3",
            "e7ff72b1e99785ca0a7e7720c5b36dc6d72cac9574c8cbbc2f801e23e56fd344",
            "b07f22154beba0f08ce8891e643ed995c94d9a69c9f1b5f499027a78572aeebd",
            "74d20cc39881c213ee770b1010e4bea718846977ae119f7a023ab58cca0ad752",
            "afe656bb3c17256a9f6e9bf19fdd5a38fc82bbe872c5539edb609ef4f79c203e",
            "bb140f2e583cb2ad15b4aa5b655016a8449277dbd477ef2c8d6c017db738b18d",
            "eb4a427d1923ce3ff262735779a418f20a282df920147beabe421ee5319d0568"
        ));
        let x = Xts128::new(&key).unwrap();
        let mut buf = cipher.clone();
        x.decrypt(&mut buf, 0);
        assert_eq!(buf, plain);
    }

    #[test]
    fn pbkdf2_interruptible_identique() {
        let no = std::sync::atomic::AtomicBool::new(false);
        for rounds in [1u32, 2, 5000] {
            assert_eq!(pbkdf2_sha256_cancellable(b"passwd", b"salt", rounds, 64, &no).unwrap(), pbkdf2_sha256(b"passwd", b"salt", rounds, 64));
        }
        let long_key = [7u8; 100];
        assert_eq!(pbkdf2_sha256_cancellable(&long_key, b"s", 3, 32, &no).unwrap(), pbkdf2_sha256(&long_key, b"s", 3, 32));
        let yes = std::sync::atomic::AtomicBool::new(true);
        assert!(pbkdf2_sha256_cancellable(b"p", b"s", 100_000, 32, &yes).is_none());
    }

    #[test]
    fn pbkdf2() {
        // RFC 7914, § 11 : PBKDF2-HMAC-SHA256, « passwd » / « salt », 1 itération.
        let out = pbkdf2_sha256(b"passwd", b"salt", 1, 64);
        assert_eq!(&out[..8], &hex("55ac046e56e3089f"));
    }

    #[test]
    fn der() {
        let blob = [0x30, 0x06, 0x80, 0x01, 0x05, 0x81, 0x01, 0xAA];
        let outer = der_items(&blob);
        assert_eq!(outer.len(), 1);
        let inner = der_items(outer[0].value);
        assert_eq!(der_uint(der_get(&inner, 0x80).unwrap()), 5);
        assert_eq!(der_get(&inner, 0x81).unwrap(), &[0xAA]);
    }
}

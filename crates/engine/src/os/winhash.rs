//! Empreintes de mots de passe de la base SAM de Windows : clé de démarrage
//! (« syskey », tirée de la ruche SYSTEM), déchiffrement de la clé de la base,
//! puis de l'empreinte NT (et LM) de chaque compte.
//!
//! C'est la fonction des outils forensiques de référence (samdump2, creddump,
//! RegRipper) : l'examinateur documente les empreintes présentes sur une
//! preuve dont il a la garde. OExplore ne les casse pas et n'y touche pas sur
//! la preuve ; il les lit et les affiche. Les deux variantes du format sont
//! gérées : chiffrement RC4 (jusqu'à Windows 10 1511) et AES-CBC (1607 et
//! suivants).
//!
//! Déchiffrer n'altère rien : les octets lus restent ceux de la preuve.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};

use super::regf::{Hive, RegKey};

/// Empreinte NT du mot de passe vide : affichée pour un compte sans mot de passe.
pub const BLANK_NT: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";
/// Empreinte LM du mot de passe vide (ou LM non stocké) : masquée à l'affichage.
pub const BLANK_LM: &str = "aad3b435b51404eeaad3b435b51404ee";

/// Clé de démarrage (« syskey »), dispersée dans les noms de classe de quatre
/// clés de SYSTEM, puis remise dans l'ordre. `None` si l'une manque.
pub fn boot_key(system: &Hive, control_set: &str) -> Option<[u8; 16]> {
    let lsa = system.open(&format!("{control_set}\\Control\\Lsa"))?;
    let mut scrambled = String::new();
    for name in ["JD", "Skew1", "GBG", "Data"] {
        let k = lsa.subkey(name)?;
        let class = k.class_name();
        if class.len() < 8 {
            return None;
        }
        scrambled.push_str(&class[..8]);
    }
    let raw = hex_to_bytes(&scrambled)?;
    if raw.len() < 16 {
        return None;
    }
    const PERM: [usize; 16] = [0x8, 0x5, 0x4, 0x2, 0xb, 0x9, 0xd, 0x3, 0x0, 0x6, 0x1, 0xc, 0xe, 0xa, 0xf, 0x7];
    let mut key = [0u8; 16];
    for (i, &p) in PERM.iter().enumerate() {
        key[i] = raw[p];
    }
    Some(key)
}

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// Chiffrement des empreintes de la base, choisi par la révision de la valeur F.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    /// Jusqu'à Windows 10 1511.
    Rc4,
    /// Windows 10 1607 et suivants.
    Aes,
}

/// Clé de la base déchiffrée (« hashed bootkey ») et son chiffrement, d'après
/// la valeur F du domaine de comptes.
fn hashed_boot_key(f: &[u8], boot: &[u8; 16]) -> Option<([u8; 16], Method)> {
    let revision = le16(f, 0x68);
    match revision {
        1 => {
            const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
            const NUM: &[u8] = b"0123456789012345678901234567890123456789\0";
            let mut md5 = Md5::new();
            md5.update(f.get(0x70..0x80)?);
            md5.update(QWERTY);
            md5.update(boot);
            md5.update(NUM);
            let rc4_key = md5.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&rc4(&rc4_key, f.get(0x80..0x90)?));
            Some((out, Method::Rc4))
        }
        2 | 3 => {
            // F[0x78..0x88] : sel (IV) ; F[0x88..] : données chiffrées.
            let iv = f.get(0x78..0x88)?;
            let data = f.get(0x88..0x98)?;
            let mut out = [0u8; 16];
            out.copy_from_slice(&aes_cbc_decrypt(boot, iv, data)?[..16]);
            Some((out, Method::Aes))
        }
        _ => None,
    }
}

/// Empreintes LM et NT d'un compte, en hexadécimal. `None` : pas déchiffrables.
pub struct Hashes {
    pub lm: Option<String>,
    pub nt: Option<String>,
}

/// Empreinte à partir de sa structure stockée, selon le chiffrement de la
/// base : RC4 (en-tête de 4 octets, puis 16 octets chiffrés) ou AES-CBC
/// (en-tête de 8 octets, sel de 16, puis les données). `is_nt` choisit la
/// constante de dérivation. Les 16 octets obtenus sont enfin « désobscurcis »
/// par DES avec deux clés tirées du RID.
fn decrypt_hash(rid: u32, hbootkey: &[u8; 16], field: &[u8], method: Method, is_nt: bool) -> Option<String> {
    let label: &[u8] = if is_nt { b"NTPASSWORD\0" } else { b"LMPASSWORD\0" };
    let obf = match method {
        Method::Rc4 => {
            if field.len() < 20 {
                return None;
            }
            let mut md5 = Md5::new();
            md5.update(&hbootkey[..16]);
            md5.update(rid.to_le_bytes());
            md5.update(label);
            let rc4_key = md5.finalize();
            rc4(&rc4_key, &field[4..20])
        }
        Method::Aes => {
            if field.len() < 24 {
                return None;
            }
            let data_len = le32(field, 4) as usize;
            let iv = &field[8..24];
            let data = field.get(24..24 + data_len.max(16))?;
            aes_cbc_decrypt(&hbootkey[..16], iv, &data[..16])?
        }
    };
    let (k1, k2) = sid_to_des_keys(rid);
    let mut h = des_decrypt_block(&k1, &obf[..8]);
    h.extend_from_slice(&des_decrypt_block(&k2, &obf[8..16]));
    Some(hex(&h))
}

/// Empreintes de tous les comptes locaux : RID → (compte, empreintes).
pub fn sam_hashes(sam: &Hive, system: &Hive, control_set: &str) -> Option<Vec<(u32, Hashes)>> {
    let boot = boot_key(system, control_set)?;
    let account = sam.open("SAM\\Domains\\Account")?;
    let f = account.bin("F")?;
    let (hbootkey, method) = hashed_boot_key(&f, &boot)?;
    let users: RegKey = sam.open("SAM\\Domains\\Account\\Users")?;
    let mut out = Vec::new();
    for uk in users.subkeys() {
        let Ok(rid) = u32::from_str_radix(&uk.name(), 16) else { continue };
        let Some(v) = uk.bin("V") else { continue };
        out.push((rid, user_hashes(rid, &hbootkey, method, &v)));
    }
    Some(out)
}

fn user_hashes(rid: u32, hbootkey: &[u8; 16], method: Method, v: &[u8]) -> Hashes {
    let field = |base: usize| -> Option<Vec<u8>> {
        let off = (le32(v, base) as usize).checked_add(0xCC)?;
        let len = le32(v, base + 4) as usize;
        v.get(off..off.checked_add(len)?).map(<[u8]>::to_vec)
    };
    let lm_field = field(0x9C).unwrap_or_default();
    let nt_field = field(0xA8).unwrap_or_default();
    // Trop court pour contenir une empreinte chiffrée : aucune empreinte stockée → mot de passe vide.
    let threshold = if method == Method::Aes { 24 } else { 20 };
    let nt = if nt_field.len() >= threshold { decrypt_hash(rid, hbootkey, &nt_field, method, true) } else { Some(BLANK_NT.to_string()) };
    let lm = if lm_field.len() >= threshold { decrypt_hash(rid, hbootkey, &lm_field, method, false) } else { None };
    Hashes { lm, nt }
}

// ----------------------------------------------------------------- RC4

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|&b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[(s[i as usize].wrapping_add(s[j as usize])) as usize]
        })
        .collect()
}

// --------------------------------------------------------------- AES-CBC

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 || !data.len().is_multiple_of(16) || data.is_empty() {
        return None;
    }
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(data.len());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in data.chunks_exact(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            out.push(block[i] ^ prev[i]);
        }
        prev.copy_from_slice(chunk);
    }
    Some(out)
}

// ------------------------------------------------------------------ DES

/// Deux clés DES tirées du RID (dérivation de la base SAM).
fn sid_to_des_keys(rid: u32) -> ([u8; 8], [u8; 8]) {
    let s = rid.to_le_bytes();
    let b1 = [s[0], s[1], s[2], s[3], s[0], s[1], s[2]];
    let b2 = [s[3], s[0], s[1], s[2], s[3], s[0], s[1]];
    (str_to_key(&b1), str_to_key(&b2))
}

/// 7 octets → clé DES de 8 octets, bit de parité ajouté (non vérifié par DES).
fn str_to_key(s: &[u8; 7]) -> [u8; 8] {
    let k = [
        s[0] >> 1,
        ((s[0] & 0x01) << 6) | (s[1] >> 2),
        ((s[1] & 0x03) << 5) | (s[2] >> 3),
        ((s[2] & 0x07) << 4) | (s[3] >> 4),
        ((s[3] & 0x0F) << 3) | (s[4] >> 5),
        ((s[4] & 0x1F) << 2) | (s[5] >> 6),
        ((s[5] & 0x3F) << 1) | (s[6] >> 7),
        s[6] & 0x7F,
    ];
    std::array::from_fn(|i| k[i] << 1)
}

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const EXP: [u8; 48] = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
const PBOX: [u8; 32] = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
#[rustfmt::skip]
const SBOX: [[u8; 64]; 8] = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

fn bytes_to_bits(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() * 8);
    for &byte in b {
        for i in (0..8).rev() {
            out.push((byte >> i) & 1);
        }
    }
    out
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b)).collect()
}

fn permute(bits: &[u8], table: &[u8]) -> Vec<u8> {
    table.iter().map(|&i| bits[i as usize - 1]).collect()
}

fn round_keys(key: &[u8; 8]) -> Vec<Vec<u8>> {
    let permuted = permute(&bytes_to_bits(key), &PC1);
    let (mut c, mut d) = (permuted[..28].to_vec(), permuted[28..].to_vec());
    let mut keys = Vec::with_capacity(16);
    for &shift in &SHIFTS {
        c.rotate_left(shift as usize);
        d.rotate_left(shift as usize);
        let mut cd = c.clone();
        cd.extend_from_slice(&d);
        keys.push(permute(&cd, &PC2));
    }
    keys
}

/// Déchiffre un bloc de 8 octets avec DES (sous-clés en ordre inverse).
fn des_decrypt_block(key: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let mut keys = round_keys(key);
    keys.reverse();
    let bits = permute(&bytes_to_bits(&data[..8]), &IP);
    let (mut l, mut r) = (bits[..32].to_vec(), bits[32..].to_vec());
    for rk in &keys {
        let expanded = permute(&r, &EXP);
        let xored: Vec<u8> = expanded.iter().zip(rk).map(|(a, b)| a ^ b).collect();
        let mut sout = Vec::with_capacity(32);
        for (i, chunk) in xored.chunks(6).enumerate() {
            let row = ((chunk[0] << 1) | chunk[5]) as usize;
            let col = ((chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]) as usize;
            let v = SBOX[i][row * 16 + col];
            for j in (0..4).rev() {
                sout.push((v >> j) & 1);
            }
        }
        let f = permute(&sout, &PBOX);
        let new_r: Vec<u8> = l.iter().zip(&f).map(|(a, b)| a ^ b).collect();
        l = r;
        r = new_r;
    }
    let mut rl = r;
    rl.extend_from_slice(&l);
    bits_to_bytes(&permute(&rl, &FP))
}

fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_vecteur_fips() {
        // FIPS SP 800-17 : clé 133457799BBCDFF1, clair 0123456789ABCDEF → 85E813540F0AB405.
        let key = [0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1];
        // On vérifie le déchiffrement : DES_decrypt(chiffré) == clair.
        let cipher = [0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05];
        assert_eq!(des_decrypt_block(&key, &cipher), vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    }

    #[test]
    fn rc4_vecteur() {
        // RFC 6229 : clé « Key », « Plaintext » → BBF316E8D940AF0AD3.
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
    }
}

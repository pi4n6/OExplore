//! Entrées ZIP chiffrées : « chiffrement traditionnel » de PKWARE (ZipCrypto)
//! et AES de WinZip (AE-1, AE-2 ; clés de 128, 192 ou 256 bits).
//!
//! Les mots de passe que l'examinateur a donnés pour la session (`Passwords`)
//! sont essayés entrée par entrée, en commençant par celui qui a déjà ouvert
//! une entrée de la même archive. Un mot de passe n'est retenu qu'une fois
//! vérifié sur tout le contenu de l'entrée :
//! - ZipCrypto : l'octet de contrôle de l'en-tête de chiffrement (12 octets)
//!   écarte 255 mauvais mots de passe sur 256 ; le CRC-32 du contenu
//!   déchiffré et décompressé écarte les autres ;
//! - AES : la valeur de contrôle (2 octets) en écarte 65 535 sur 65 536 ; le
//!   code d'authentification (HMAC-SHA1) de tout le contenu chiffré écarte
//!   les autres, et décèle toute altération.
//!
//! Un mauvais mot de passe ne donne donc jamais de fausse lecture. Une entrée
//! dont le contenu a été altéré ne se lit pas non plus : pour ZipCrypto, rien
//! ne distingue un contenu altéré d'un mauvais mot de passe qui passe le
//! contrôle de l'en-tête, et le message le dit.
//!
//! Un mot de passe accentué n'a pas les mêmes octets selon l'outil et le
//! système qui ont chiffré l'archive : UTF-8, page de code OEM de Windows (850
//! en Europe de l'Ouest, 437 aux États-Unis), Windows-1252. Chaque codage est
//! essayé.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use super::{decoder, ChildSource, Codec, NodeRead, Passwords, SrcRead};
use crate::catalog::{NodeSource, Volume};
use crate::source::{read_vec, ImageSource};

/// Procédé de chiffrement d'une entrée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Chiffrement traditionnel de PKWARE, dit ZipCrypto.
    ZipCrypto,
    /// AES de WinZip : clé de `bits` (128, 192, 256) ; `ae2` : sans CRC-32.
    Aes { bits: u16, ae2: bool },
}

impl Scheme {
    pub fn label(self) -> String {
        match self {
            Scheme::ZipCrypto => "ZipCrypto".into(),
            Scheme::Aes { bits, .. } => format!("AES-{bits}"),
        }
    }

    /// Octets qui précèdent le contenu chiffré (en-tête de chiffrement, ou
    /// sel et valeur de contrôle), et ceux qui le suivent (code d'authentification).
    fn overhead(self) -> (u64, u64) {
        match self {
            Scheme::ZipCrypto => (12, 0),
            Scheme::Aes { bits, .. } => (bits as u64 / 16 + 2, 10),
        }
    }
}

/// Procédé d'une entrée chiffrée, d'après ses drapeaux et ses champs
/// complémentaires ; `Err` : procédé non pris en charge.
pub fn scheme(flags: u16, method: u16, aes: Option<(u16, u8)>) -> Result<Scheme, String> {
    if flags & 0x40 != 0 {
        return Err(tr!("chiffrement fort de PKWARE", "PKWARE strong encryption").into());
    }
    match aes {
        Some((version, strength)) => match strength {
            1..=3 => Ok(Scheme::Aes { bits: 64 + 64 * strength as u16, ae2: version == 2 }),
            s => Err(trf!("AES de force inconnue ({s})", "AES of unknown strength ({s})")),
        },
        None if method == 99 => Err(tr!("AES sans son champ 0x9901", "AES without its 0x9901 field").into()),
        None => Ok(Scheme::ZipCrypto),
    }
}

// ------------------------------------------------------------ ZipCrypto

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC: [u32; 256] = crc_table();

fn crc_byte(crc: u32, b: u8) -> u32 {
    CRC[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8)
}

/// État des trois clés de ZipCrypto.
#[derive(Clone, Copy)]
struct ZipKeys([u32; 3]);

impl ZipKeys {
    fn new(password: &[u8]) -> ZipKeys {
        let mut k = ZipKeys([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &b in password {
            k.update(b);
        }
        k
    }

    fn update(&mut self, b: u8) {
        self.0[0] = crc_byte(self.0[0], b);
        self.0[1] = self.0[1].wrapping_add(self.0[0] & 0xFF).wrapping_mul(134_775_813).wrapping_add(1);
        self.0[2] = crc_byte(self.0[2], (self.0[1] >> 24) as u8);
    }

    fn decrypt(&mut self, buf: &mut [u8]) {
        for b in buf {
            let t = (self.0[2] | 2) & 0xFFFF;
            let c = *b ^ ((t.wrapping_mul(t ^ 1) >> 8) as u8);
            self.update(c);
            *b = c;
        }
    }
}

// ------------------------------------------------------------------ AES

#[derive(Clone)]
enum AesKey {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AesKey {
    fn new(key: &[u8]) -> Option<AesKey> {
        Some(match key.len() {
            16 => AesKey::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => AesKey::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => AesKey::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    fn encrypt(&self, blocks: &mut [GenericArray<u8, aes::cipher::consts::U16>]) {
        match self {
            AesKey::A128(k) => k.encrypt_blocks(blocks),
            AesKey::A192(k) => k.encrypt_blocks(blocks),
            AesKey::A256(k) => k.encrypt_blocks(blocks),
        }
    }
}

/// AES en mode compteur, comme WinZip : compteur de 128 bits, petit-boutiste,
/// à partir de 1.
#[derive(Clone)]
struct AesCtr {
    key: AesKey,
    counter: u128,
    stream: Vec<u8>,
    used: usize,
}

impl AesCtr {
    fn new(key: AesKey) -> AesCtr {
        AesCtr { key, counter: 1, stream: Vec::new(), used: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        let mut done = 0;
        while done < data.len() {
            if self.used == self.stream.len() {
                // Suite de clé pour au plus 4 Kio à la fois.
                let blocks = (data.len() - done).div_ceil(16).clamp(1, 256);
                let mut b: Vec<GenericArray<u8, _>> = (0..blocks as u128).map(|i| GenericArray::from((self.counter + i).to_le_bytes())).collect();
                self.counter += blocks as u128;
                self.key.encrypt(&mut b);
                self.stream = b.iter().flat_map(|x| x.iter().copied()).collect();
                self.used = 0;
            }
            let n = (self.stream.len() - self.used).min(data.len() - done);
            for (d, s) in data[done..done + n].iter_mut().zip(&self.stream[self.used..self.used + n]) {
                *d ^= s;
            }
            self.used += n;
            done += n;
        }
    }
}

// ---------------------------------------------------------- déchiffrement

#[derive(Clone)]
enum Key {
    /// Clés de ZipCrypto, l'en-tête de chiffrement passé.
    Zip(ZipKeys),
    Aes(Box<AesKey>),
}

enum Cipher {
    Zip(ZipKeys),
    Aes(Box<AesCtr>),
}

impl Cipher {
    fn new(key: &Key) -> Cipher {
        match key {
            Key::Zip(k) => Cipher::Zip(*k),
            Key::Aes(k) => Cipher::Aes(Box::new(AesCtr::new((**k).clone()))),
        }
    }
}

/// Contenu déchiffré à mesure qu'il est lu.
struct Decrypt<R> {
    inner: R,
    cipher: Cipher,
}

impl<R: Read> Read for Decrypt<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        match &mut self.cipher {
            Cipher::Zip(k) => k.decrypt(&mut buf[..n]),
            Cipher::Aes(c) => c.apply(&mut buf[..n]),
        }
        Ok(n)
    }
}

/// Lecture des octets de l'archive qui retient si l'une a échoué : une erreur
/// de lecture n'est pas un mauvais mot de passe.
struct Watched<'a, R> {
    inner: R,
    failed: &'a AtomicBool,
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf).inspect_err(|_| self.failed.store(true, Ordering::Relaxed))
    }
}

/// Fichier du volume, par référence, comme source d'octets.
struct VolSrc<'a> {
    vol: &'a Volume,
    id: u32,
}

impl ImageSource for VolSrc<'_> {
    fn len(&self) -> u64 {
        self.vol.data_len(self.id)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.vol.read_node(self.id, offset, buf)
    }
}

// ------------------------------------------------------- mots de passe

const CP437_HIGH: &str =
    "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
const CP850_HIGH: &str =
    "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}";
/// Windows-1252 de 0x80 à 0xFF (positions inutilisées : U+FFFD, jamais prises).
const CP1252_HIGH: &str = "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}Ž\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}žŸ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ";

/// Le mot de passe dans une page de code à un octet ; `None` si un caractère n'y est pas.
fn single_byte(password: &str, high: &str) -> Option<Vec<u8>> {
    password
        .chars()
        .map(|c| if c.is_ascii() { Some(c as u8) } else { high.chars().position(|h| h == c && h != '\u{fffd}').map(|i| 0x80 + i as u8) })
        .collect()
}

/// Les octets possibles d'un mot de passe, du plus courant au moins courant :
/// (nom du codage, octets). Un seul pour un mot de passe sans accent.
fn encodings(password: &str) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = vec![("UTF-8", password.as_bytes().to_vec())];
    if !password.is_ascii() {
        for (name, high) in [(tr!("page de code 850", "code page 850"), CP850_HIGH), (tr!("page de code 437", "code page 437"), CP437_HIGH), ("Windows-1252", CP1252_HIGH)] {
            if let Some(b) = single_byte(password, high) {
                if !out.iter().any(|(_, o)| *o == b) {
                    out.push((name, b));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- entrée

/// Ce que partagent les entrées chiffrées d'une archive.
pub struct Shared {
    passwords: Passwords,
    archive: Mutex<ArchiveKeys>,
}

#[derive(Default)]
struct ArchiveKeys {
    /// Numéro du dernier mot de passe qui a ouvert une entrée de l'archive :
    /// essayé d'abord sur les autres.
    last: Option<u32>,
    /// Une entrée de l'archive a résisté à tous les mots de passe de numéro au
    /// plus celui-ci : ils ne sont pas réessayés sur les autres entrées (une
    /// archive n'a d'ordinaire qu'un mot de passe), sauf `last`. Sans quoi une
    /// archive de milliers d'entrées AES coûterait, pour chaque mauvais mot de
    /// passe de la session, une dérivation de clé par entrée.
    tried: u32,
}

impl Shared {
    pub fn new(passwords: &Passwords) -> Arc<Shared> {
        Arc::new(Shared { passwords: passwords.clone(), archive: Mutex::default() })
    }

    fn keys(&self) -> std::sync::MutexGuard<'_, ArchiveKeys> {
        self.archive.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Mot de passe reconnu pour une entrée.
#[derive(Clone)]
pub struct Found {
    /// Son numéro dans la session.
    pub number: u32,
    /// Codage de ses octets (« UTF-8 », « page de code 850 »…).
    pub encoding: &'static str,
    key: Key,
}

#[derive(Default)]
struct State {
    found: Option<Found>,
    /// Les mots de passe de numéro au plus celui-ci ont été essayés en vain
    /// (les numéros ne font que croître : un mot de passe ajouté est nouveau).
    tried: u32,
    /// Mot de passe qui a passé le premier contrôle sans être confirmé par la
    /// vérification du contenu : ce qu'il faut en dire.
    doubt: Option<String>,
}

enum Attempt {
    Wrong,
    Doubt(String),
    Key(Key),
}

/// Une entrée chiffrée, lue à travers l'archive qui la porte.
pub struct Crypted {
    shared: Arc<Shared>,
    scheme: Scheme,
    codec: Option<Codec>,
    /// Position des données de l'entrée dans l'archive (en-tête de chiffrement
    /// ou sel compris), et leur longueur.
    start: u64,
    csize: u64,
    /// Taille et CRC-32 du contenu en clair.
    size: u64,
    crc: u32,
    /// Octets de contrôle acceptés par ZipCrypto : poids fort du CRC-32, ou de
    /// l'heure MS-DOS (entrée à descripteur de données).
    checks: Vec<u8>,
    state: Mutex<State>,
}

impl Crypted {
    /// `None` si les données sont trop courtes pour ce procédé.
    #[allow(clippy::too_many_arguments)]
    pub fn new(shared: Arc<Shared>, scheme: Scheme, codec: Option<Codec>, start: u64, csize: u64, size: u64, crc: u32, checks: Vec<u8>) -> Option<Crypted> {
        let (before, after) = scheme.overhead();
        (csize >= before + after).then(|| Crypted { shared, scheme, codec, start, csize, size, crc, checks, state: Mutex::default() })
    }

    /// Taille du contenu en clair.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Taille des données chiffrées, en-tête de chiffrement compris.
    pub fn csize(&self) -> u64 {
        self.csize
    }

    /// Contenu chiffré proprement dit : (début, fin) dans l'archive.
    fn payload(&self) -> (u64, u64) {
        let (before, after) = self.scheme.overhead();
        (self.start + before, self.start + self.csize - after)
    }

    /// Ce que dit le dernier essai, quand un mot de passe a passé le premier
    /// contrôle sans être confirmé.
    pub fn doubt(&self) -> Option<String> {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).doubt.clone()
    }

    /// Le mot de passe de l'entrée : déjà reconnu, sinon cherché parmi ceux
    /// de la session qui n'y ont pas encore été essayés. Erreur
    /// `PermissionDenied` : aucun ne convient.
    pub fn key(&self, src: &dyn ImageSource) -> io::Result<Found> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(f) = &st.found {
            return Ok(f.clone());
        }
        // Les mots de passe pas encore essayés, sur cette entrée comme sur les autres ;
        // celui qui a ouvert une autre entrée de l'archive, d'abord.
        let (last, archive_tried) = {
            let k = self.shared.keys();
            (k.last, k.tried)
        };
        let mut list: Vec<_> = self.shared.passwords.list().into_iter().filter(|(n, _)| *n > st.tried && (*n > archive_tried || Some(*n) == last)).collect();
        if let Some(p) = list.iter().position(|(n, _)| Some(*n) == last) {
            let first = list.remove(p);
            list.insert(0, first);
        }
        let mut tried = st.tried;
        if !list.is_empty() {
            let header = read_vec(src, self.start, self.scheme.overhead().0 as usize)?;
            if (header.len() as u64) < self.scheme.overhead().0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("données de l'entrée tronquées", "truncated entry data")));
            }
            for (number, password) in list {
                for (encoding, bytes) in encodings(&password) {
                    match self.attempt(src, &header, &bytes)? {
                        Attempt::Wrong => {}
                        Attempt::Doubt(why) => st.doubt = Some(trf!("le mot de passe n°{number} {why}", "password no. {number} {why}")),
                        Attempt::Key(key) => {
                            let found = Found { number, encoding, key };
                            st.found = Some(found.clone());
                            self.shared.keys().last = Some(number);
                            return Ok(found);
                        }
                    }
                }
                tried = tried.max(number);
            }
        }
        st.tried = tried;
        // Un mot de passe qui a passé le premier contrôle sur cette entrée est
        // sans doute le bon (contenu altéré) : ses échecs ne disent rien des
        // autres entrées, où tout reste à essayer.
        if st.doubt.is_none() {
            let mut k = self.shared.keys();
            k.tried = k.tried.max(tried);
        }
        let known = self.shared.passwords.len();
        let mut msg = if known == 0 {
            trf!("contenu chiffré ({}) : mot de passe inconnu ; ajoutez-le (Traitements > Mots de passe des archives…)", "encrypted content ({}): password unknown; add it (Processing > Archive passwords…)", self.scheme.label())
        } else {
            trf!("contenu chiffré ({}) : aucun des {known} mot(s) de passe connus ne l'ouvre ; ajoutez le bon (Traitements > Mots de passe des archives…)", "encrypted content ({}): none of the {known} known password(s) opens it; add the right one (Processing > Archive passwords…)", self.scheme.label())
        };
        if let Some(d) = &st.doubt {
            msg.push_str(tr!(" ; ", "; "));
            msg.push_str(d);
        }
        Err(io::Error::new(io::ErrorKind::PermissionDenied, msg))
    }

    /// Un essai : contrôle rapide, puis vérification de tout le contenu.
    fn attempt(&self, src: &dyn ImageSource, header: &[u8], password: &[u8]) -> io::Result<Attempt> {
        let failed = AtomicBool::new(false);
        let outcome = match self.scheme {
            Scheme::ZipCrypto => {
                let mut keys = ZipKeys::new(password);
                let mut h = header.to_vec();
                keys.decrypt(&mut h);
                if !self.checks.contains(&h[11]) {
                    return Ok(Attempt::Wrong);
                }
                // Le contenu déchiffré, décompressé, doit avoir la taille et le CRC-32 annoncés.
                let key = Key::Zip(keys);
                let (a, b) = self.payload();
                let input = Watched { inner: SrcRead { src, pos: a, end: b }, failed: &failed };
                let ok = self.plain(input, &key, self.size + 1).is_ok_and(|mut r| {
                    let (mut crc, mut total, mut buf) = (flate2::Crc::new(), 0u64, vec![0u8; 1 << 16]);
                    loop {
                        match r.read(&mut buf) {
                            Ok(0) => break total == self.size && crc.sum() == self.crc,
                            Ok(n) => {
                                crc.update(&buf[..n]);
                                total += n as u64;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) => break false,
                        }
                    }
                });
                if ok {
                    Attempt::Key(key)
                } else {
                    Attempt::Doubt(
                        tr!("passe le contrôle de l'en-tête de chiffrement, mais le contenu déchiffré n'a pas le CRC-32 annoncé : mauvais mot de passe (une chance sur 256), ou contenu altéré", "passes the encryption header check, but the decrypted content does not have the announced CRC-32: wrong password (one chance in 256), or altered content").into(),
                    )
                }
            }
            Scheme::Aes { bits, .. } => {
                let (salt_len, klen) = (bits as usize / 16, bits as usize / 8);
                let mut derived = vec![0u8; 2 * klen + 2];
                pbkdf2::pbkdf2_hmac::<Sha1>(password, &header[..salt_len], 1000, &mut derived);
                if derived[2 * klen..] != header[salt_len..salt_len + 2] {
                    return Ok(Attempt::Wrong);
                }
                let aes = AesKey::new(&derived[..klen]).ok_or_else(|| io::Error::other(tr!("clé AES invalide", "invalid AES key")))?;
                // Code d'authentification de tout le contenu chiffré.
                let (a, b) = self.payload();
                let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&derived[klen..2 * klen]).map_err(io::Error::other)?;
                let mut input = Watched { inner: SrcRead { src, pos: a, end: b }, failed: &failed };
                let mut buf = vec![0u8; 1 << 16];
                let mut total = 0u64;
                let read_ok = loop {
                    match input.read(&mut buf) {
                        Ok(0) => break total == b - a,
                        Ok(n) => {
                            mac.update(&buf[..n]);
                            total += n as u64;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break false,
                    }
                };
                let code = read_vec(src, b, 10)?;
                if read_ok && code.len() == 10 && mac.verify_truncated_left(&code).is_ok() {
                    Attempt::Key(Key::Aes(Box::new(aes)))
                } else {
                    Attempt::Doubt(
                        tr!("est reconnu par la valeur de contrôle, mais le code d'authentification (HMAC-SHA1) ne correspond pas au contenu chiffré : contenu altéré ou incomplet", "is recognized by the check value, but the authentication code (HMAC-SHA1) does not match the encrypted content: altered or incomplete content").into(),
                    )
                }
            }
        };
        if failed.load(Ordering::Relaxed) {
            return Err(io::Error::other(tr!("lecture de l'archive impossible pendant la vérification du mot de passe", "cannot read the archive while verifying the password")));
        }
        Ok(outcome)
    }

    /// Contenu en clair, à partir du contenu chiffré `input`, au plus `limit` octets.
    fn plain<'a, R: Read + Send + 'a>(&self, input: R, key: &Key, limit: u64) -> io::Result<Box<dyn Read + Send + 'a>> {
        let clear = Decrypt { inner: input, cipher: Cipher::new(key) };
        Ok(match self.codec {
            None => Box::new(clear.take(limit)),
            Some(c) => Box::new(decoder(c, clear)?.take(limit)),
        })
    }
}

impl ChildSource for Crypted {
    fn read_all(&self, parent: &Volume, node: u32) -> io::Result<Vec<u8>> {
        let src = VolSrc { vol: parent, id: node };
        let found = self.key(&src)?;
        let (a, b) = self.payload();
        let mut out = Vec::with_capacity(self.size.min(64 << 20) as usize);
        self.plain(SrcRead { src: &src, pos: a, end: b }, &found.key, self.size)?.read_to_end(&mut out)?;
        Ok(out)
    }

    fn read_head(&self, parent: &Volume, node: u32, max: usize) -> Option<io::Result<Vec<u8>>> {
        let src = VolSrc { vol: parent, id: node };
        Some(self.key(&src).and_then(|found| {
            let (a, b) = self.payload();
            let mut out = Vec::with_capacity(max.min(self.size as usize));
            self.plain(SrcRead { src: &src, pos: a, end: b }, &found.key, self.size.min(max as u64))?.read_to_end(&mut out)?;
            Ok(out)
        }))
    }

    fn open(&self, parent: &Arc<Volume>, node: u32) -> Option<io::Result<Box<dyn Read + Send>>> {
        let src = NodeSource { volume: parent.clone(), id: node };
        Some(self.key(&src).and_then(|found| {
            let (a, b) = self.payload();
            self.plain(NodeRead { vol: parent.clone(), id: node, pos: a, end: b }, &found.key, self.size)
        }))
    }

    fn streams(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codages_d_un_mot_de_passe() {
        assert_eq!(encodings("secret").len(), 1);
        let e = encodings("Clé été");
        let names: Vec<&str> = e.iter().map(|x| x.0).collect();
        assert_eq!(names, ["UTF-8", "page de code 850", "Windows-1252"], "437 et 850 codent é de même");
        assert_eq!(e[1].1, b"Cl\x82 \x82t\x82");
        assert_eq!(e[2].1, b"Cl\xe9 \xe9t\xe9");
        // Caractère absent d'une page de code : elle n'est pas essayée.
        assert_eq!(encodings("€").iter().map(|x| x.0).collect::<Vec<_>>(), ["UTF-8", "Windows-1252"]);
    }

    #[test]
    fn compteur_aes_petit_boutiste_a_partir_de_un() {
        // Vecteur de référence : AES-128 (FIPS-197, annexe C.1), bloc 1 du compteur.
        let key: Vec<u8> = (0u8..16).collect();
        let mut ctr = AesCtr::new(AesKey::new(&key).unwrap());
        let mut data = [0u8; 20];
        ctr.apply(&mut data[..7]);
        ctr.apply(&mut data[7..]);
        let mut block = GenericArray::from(1u128.to_le_bytes());
        aes::Aes128::new_from_slice(&key).unwrap().encrypt_block(&mut block);
        assert_eq!(&data[..16], block.as_slice());
        let mut second = GenericArray::from(2u128.to_le_bytes());
        aes::Aes128::new_from_slice(&key).unwrap().encrypt_block(&mut second);
        assert_eq!(&data[16..], &second[..4]);
    }
}

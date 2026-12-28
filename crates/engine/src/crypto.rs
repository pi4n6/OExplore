//! Détection des volumes chiffrés. OExplore dit ce qui est chiffré, comment,
//! et ce qu'il faudrait pour l'ouvrir. Deux s'ouvrent ici : FileVault sur
//! APFS, avec le mot de passe d'un utilisateur ou la clé de secours (voir
//! `fs::apfs`), et LUKS, avec sa phrase de passe (voir `luks`) ; pour le
//! reste, la voie est le mode logique sur une machine déverrouillée.
//!
//! Deux familles très différentes :
//!  - BitLocker, LUKS, FileVault laissent un en-tête lisible. La détection est
//!    certaine, et l'en-tête renseigne sur l'algorithme et les protecteurs ;
//!  - VeraCrypt et TrueCrypt sont conçus pour ne laisser aucune signature :
//!    tout, en-tête compris, ressemble à de l'aléa. On ne peut que constater
//!    un contenu aléatoire de bout en bout, ce qui reste une présomption (un
//!    disque effacé par écriture aléatoire a le même aspect). Seul le chargeur
//!    d'amorçage d'un disque système chiffré se reconnaît à coup sûr.

use crate::catalog::{filetime_to_unix, fmt_time, le16, le32, le64, slice, utf16le};
use crate::entropy;
use crate::source::{read_vec, ImageSource};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncKind {
    BitLocker,
    BitLockerToGo,
    Luks1,
    Luks2,
    /// Volume APFS chiffré : FileVault, ou chiffrement matériel des Mac récents.
    FileVaultApfs,
    /// Volume logique CoreStorage : FileVault 2 d'avant APFS (ou Fusion Drive).
    CoreStorage,
    /// Chargeur d'amorçage TrueCrypt ou VeraCrypt : disque système chiffré.
    TrueCryptBoot,
    VeraCryptBoot,
    /// Aucune signature, contenu aléatoire de bout en bout.
    RandomLike,
    /// Conteneur AFF4 chiffré (AES-XTS, clé enveloppée par mot de passe).
    Aff4,
}

impl EncKind {
    pub fn label(self) -> &'static str {
        match self {
            EncKind::BitLocker => "BitLocker",
            EncKind::BitLockerToGo => "BitLocker To Go",
            EncKind::Luks1 => "LUKS1",
            EncKind::Luks2 => "LUKS2",
            EncKind::FileVaultApfs => tr!("APFS chiffré (FileVault)", "Encrypted APFS (FileVault)"),
            EncKind::CoreStorage => "CoreStorage (FileVault 2)",
            EncKind::TrueCryptBoot => tr!("TrueCrypt (disque système)", "TrueCrypt (system disk)"),
            EncKind::VeraCryptBoot => tr!("VeraCrypt (disque système)", "VeraCrypt (system disk)"),
            EncKind::RandomLike => tr!("chiffrement sans signature (VeraCrypt, TrueCrypt…)", "encryption without signature (VeraCrypt, TrueCrypt…)"),
            EncKind::Aff4 => tr!("conteneur AFF4 chiffré", "encrypted AFF4 container"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Encryption {
    pub kind: EncKind,
    /// Faux : présomption statistique, pas une identification.
    pub certain: bool,
    /// Une phrase pour l'utilisateur.
    pub summary: String,
    /// Ce que l'en-tête révèle : algorithme, protecteurs, dates…
    pub details: Vec<(String, String)>,
    /// Volume ouvert par OExplore avec un secret : lequel (sans le secret lui-même).
    pub unlocked: Option<String>,
    /// Une fois ouvert, la source du volume rend son contenu déchiffré (LUKS,
    /// disque d'un AFF4) : son espace non alloué se fouille comme un autre.
    /// Faux pour APFS, où seuls les fichiers se déchiffrent, un par un.
    pub clear_source: bool,
}

impl Encryption {
    pub fn new(kind: EncKind, certain: bool, summary: impl Into<String>) -> Encryption {
        Encryption { kind, certain, summary: summary.into(), details: Vec::new(), unlocked: None, clear_source: false }
    }
    pub fn add(&mut self, key: &str, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() {
            self.details.push((key.to_string(), value));
        }
    }
}

// ---------------------------------------------------------------- BitLocker

/// Identifiant BitLocker 4967d63b-2e29-4ad8-8399-f6a339e3d001, tel qu'il est stocké.
const BITLOCKER_GUID: [u8; 16] = [0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01];

/// Variante 92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8 : chiffrement à l'écriture
/// (« espace utilisé seulement ») ou conversion interrompue.
const BITLOCKER_EOW_GUID: [u8; 16] = [0x3b, 0x4d, 0xa8, 0x92, 0x80, 0xdd, 0x0e, 0x4d, 0x9e, 0x4e, 0xb1, 0xe3, 0x28, 0x4e, 0xae, 0xd8];

/// Vrai si le secteur d'amorçage est celui d'un volume BitLocker. BitLocker To
/// Go se présente comme un volume FAT (« MSWIN4.1 ») : seul l'identifiant à
/// l'octet 424 le distingue, et il faut le tester avant de conclure à du FAT.
pub fn bitlocker_header(boot: &[u8]) -> Option<(EncKind, usize)> {
    if slice(boot, 3, 8) == b"-FVE-FS-" {
        return Some((EncKind::BitLocker, 160));
    }
    if slice(boot, 3, 8) == b"MSWIN4.1" && (slice(boot, 424, 16) == BITLOCKER_GUID || slice(boot, 424, 16) == BITLOCKER_EOW_GUID) {
        return Some((EncKind::BitLockerToGo, 424));
    }
    None
}

fn guid_string(g: &[u8]) -> String {
    if g.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        le32(g, 0),
        le16(g, 4),
        le16(g, 6),
        g[8],
        g[9],
        g[10..16].iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn bitlocker(src: &dyn ImageSource, boot: &[u8]) -> Option<Encryption> {
    let (kind, guid_off) = bitlocker_header(boot)?;
    let mut enc = Encryption::new(kind, true, tr!("Volume BitLocker : contenu illisible sans l'un de ses protecteurs.", "BitLocker volume: content unreadable without one of its protectors."));
    // Trois copies des métadonnées FVE ; la première lisible suffit.
    let meta = (0..3).find_map(|i| {
        let off = le64(boot, guid_off + 16 + i * 8);
        let m = read_vec(src, off, 65536).ok()?;
        (off != 0 && slice(&m, 0, 8) == b"-FVE-FS-" && m.len() >= 112).then_some(m)
    });
    let Some(m) = meta else {
        enc.add(tr!("Métadonnées", "Metadata"), tr!("illisibles (volume tronqué ou endommagé)", "unreadable (truncated or damaged volume)"));
        return Some(enc);
    };
    let method = match le16(&m, 100) {
        0x8000 => tr!("AES-CBC 128 bits avec diffuseur Elephant", "AES-CBC 128 bits with Elephant diffuser"),
        0x8001 => tr!("AES-CBC 256 bits avec diffuseur Elephant", "AES-CBC 256 bits with Elephant diffuser"),
        0x8002 => tr!("AES-CBC 128 bits", "AES-CBC 128-bit"),
        0x8003 => tr!("AES-CBC 256 bits", "AES-CBC 256-bit"),
        0x8004 => tr!("AES-XTS 128 bits", "AES-XTS 128-bit"),
        0x8005 => tr!("AES-XTS 256 bits", "AES-XTS 256-bit"),
        _ => "",
    };
    enc.add(tr!("Méthode", "Method"), if method.is_empty() { trf!("inconnue (code {:#06x})", "unknown (code {:#06x})", le16(&m, 100)) } else { method.to_string() });
    // L'identifiant de l'en-tête dit si tout le volume est chiffré. Les champs
    // d'état des métadonnées valent 4 hors conversion en cours.
    let (state, next) = (le16(&m, 12), le16(&m, 14));
    let partial = slice(boot, guid_off, 16) == BITLOCKER_EOW_GUID || state != 4 || next != 4;
    enc.add(
        tr!("État", "Status"),
        if partial {
            tr!("chiffrement partiel : seul l'espace utilisé est chiffré, ou la conversion est en cours. Une partie du volume peut être en clair.", "partial encryption: only the used space is encrypted, or the conversion is in progress. Part of the volume may be in clear.")
        } else {
            tr!("entièrement chiffré", "fully encrypted")
        },
    );
    enc.add(tr!("Identifiant", "Identifier"), guid_string(slice(&m, 80, 16)));
    if let Some(t) = filetime_to_unix(le64(&m, 104)) {
        enc.add(tr!("Créé", "Created"), format!("{} UTC", fmt_time(t)));
    }
    // ---- entrées : protecteurs de la clé maîtresse (VMK) et description
    let end = (64 + le32(&m, 64) as usize).min(m.len());
    let mut off = 112;
    let mut protectors: Vec<String> = Vec::new();
    let mut clear_key = false;
    while off + 8 <= end {
        let size = le16(&m, off) as usize;
        if size < 8 || off + size > end {
            break;
        }
        let (etype, vtype) = (le16(&m, off + 2), le16(&m, off + 4));
        let data = &m[off + 8..off + size];
        if etype == 0x0002 && vtype == 0x0008 {
            let code = le16(data, 26);
            let p = match code {
                0x0000 => {
                    clear_key = true;
                    tr!("clé en clair", "clear key").to_string()
                }
                0x0100 => "TPM".into(),
                0x0200 => tr!("clé de démarrage (fichier .BEK)", "startup key (.BEK file)").into(),
                0x0500 => tr!("TPM et code PIN", "TPM and PIN").into(),
                0x0800 => tr!("mot de passe de récupération (48 chiffres)", "recovery password (48 digits)").into(),
                0x1000 => tr!("carte à puce", "smart card").into(),
                0x2000 => tr!("mot de passe", "password").into(),
                _ => trf!("type non répertorié ({code:#06x})", "unlisted type ({code:#06x})"),
            };
            protectors.push(p);
        } else if etype == 0x0007 && vtype == 0x0002 {
            enc.add("Description", utf16le(data).trim_end_matches('\0').to_string());
        }
        off += size;
    }
    enc.add(tr!("Protecteurs", "Protectors"), protectors.join(", "));
    if clear_key {
        enc.summary = tr!("Volume BitLocker suspendu : la clé est stockée en clair dans les métadonnées, il peut être déchiffré sans mot de passe par un outil adapté (dislocker, cryptsetup).", "Suspended BitLocker volume: the key is stored in clear in the metadata, it can be decrypted without a password by a suitable tool (dislocker, cryptsetup).").into();
    }
    Some(enc)
}

// --------------------------------------------------------------------- LUKS

fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[])).into_owned()
}
fn be32(b: &[u8], o: usize) -> u32 {
    slice(b, o, 4).try_into().map_or(0, u32::from_be_bytes)
}
fn be64(b: &[u8], o: usize) -> u64 {
    slice(b, o, 8).try_into().map_or(0, u64::from_be_bytes)
}

fn luks(src: &dyn ImageSource, head: &[u8]) -> Option<Encryption> {
    if !head.starts_with(b"LUKS\xba\xbe") {
        return None;
    }
    let version = u16::from_be_bytes([*head.get(6)?, *head.get(7)?]);
    let mut enc = Encryption::new(
        if version == 1 { EncKind::Luks1 } else { EncKind::Luks2 },
        true,
        tr!("Volume LUKS : il s'ouvre avec sa phrase de passe (Déverrouiller, ou --mdp pour oexplore-cli).", "LUKS volume: it opens with its passphrase (Unlock, or --mdp for oexplore-cli)."),
    );
    enc.add(tr!("Identifiant", "Identifier"), cstr(slice(head, 168, 40)));
    if version == 1 {
        enc.add(tr!("Chiffrement", "Encryption"), trf!("{}-{}, clé de {} bits", "{}-{}, {}-bit key", cstr(slice(head, 8, 32)), cstr(slice(head, 40, 32)), be32(head, 108) * 8));
        enc.add(tr!("Hachage", "Hash"), cstr(slice(head, 72, 32)));
        let active = (0..8).filter(|i| be32(head, 208 + i * 48) == 0x00AC_71F3).count();
        enc.add(tr!("Emplacements de clé actifs", "Active key slots"), trf!("{active} sur 8", "{active} of 8"));
        return Some(enc);
    }
    enc.add(tr!("Étiquette", "Tag"), cstr(slice(head, 24, 48)));
    // LUKS2 : les métadonnées sont un document JSON placé après l'en-tête binaire de 4 Kio.
    let hdr_size = be64(head, 8).clamp(4096, 4 << 20) as usize;
    let json = read_vec(src, 4096, hdr_size - 4096).unwrap_or_default();
    let json = json.split(|&c| c == 0).next().unwrap_or(&[]);
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(json) else {
        enc.add(tr!("Métadonnées", "Metadata"), tr!("illisibles", "unreadable"));
        return Some(enc);
    };
    let objects = |name: &str| doc.get(name).and_then(|v| v.as_object()).map(|o| o.values().collect::<Vec<_>>()).unwrap_or_default();
    let mut ciphers: Vec<String> = objects("segments").iter().filter_map(|s| s.get("encryption")?.as_str().map(str::to_string)).collect();
    ciphers.dedup();
    let slots = objects("keyslots");
    let key_bits = slots.first().and_then(|s| s.get("key_size")?.as_u64()).map_or(String::new(), |b| trf!(", clé de {} bits", ", {}-bit key", b * 8));
    enc.add(tr!("Chiffrement", "Encryption"), format!("{}{key_bits}", ciphers.join(", ")));
    let mut kdfs: Vec<String> = slots.iter().filter_map(|s| s.get("kdf")?.get("type")?.as_str().map(str::to_string)).collect();
    kdfs.sort();
    kdfs.dedup();
    enc.add(tr!("Emplacements de clé", "Key slots"), format!("{} ({})", slots.len(), kdfs.join(", ")));
    // Jetons : déverrouillage par TPM, clé FIDO2, serveur Tang… ils disent où chercher la clé.
    let mut tokens: Vec<String> = objects("tokens").iter().filter_map(|t| t.get("type")?.as_str().map(str::to_string)).collect();
    tokens.sort();
    tokens.dedup();
    enc.add(tr!("Jetons de déverrouillage", "Unlock tokens"), tokens.join(", "));
    Some(enc)
}

// -------------------------------------------------------------- CoreStorage

/// En-tête de volume physique CoreStorage : les lettres « CS » à l'octet 88.
pub fn is_core_storage(head: &[u8]) -> bool {
    slice(head, 88, 2) == b"CS" && le16(head, 8) == 1 && matches!(le32(head, 96), 512 | 4096)
}

fn core_storage(head: &[u8]) -> Option<Encryption> {
    is_core_storage(head).then(|| {
        let mut enc = Encryption::new(
            EncKind::CoreStorage,
            false,
            tr!("Volume physique Apple CoreStorage : c'est le support de FileVault 2 avant APFS (macOS 10.7 à 10.12), mais aussi des Fusion Drive non chiffrés. \
             OExplore ne lit pas encore ses métadonnées : ni le volume logique qu'il porte (souvent du HFS+), ni son éventuel chiffrement. \
             Sur une machine déverrouillée, ouvrez le volume en mode logique.", "Apple CoreStorage physical volume: it is the medium of FileVault 2 before APFS (macOS 10.7 to 10.12), but also of unencrypted Fusion Drives. OExplore does not read its metadata yet: neither the logical volume it carries (often HFS+), nor its possible encryption. On an unlocked machine, open the volume in logical mode."),
        );
        enc.add(tr!("Taille de bloc", "Block size"), trf!("{} octets", "{} bytes", le32(head, 96)));
        enc
    })
}

// ---------------------------------------------------------------- interface

/// Examine le début d'un volume : BitLocker, LUKS, CoreStorage.
pub fn inspect_volume(src: &dyn ImageSource) -> Option<Encryption> {
    let head = read_vec(src, 0, 4096).ok()?;
    bitlocker(src, &head).or_else(|| luks(src, &head)).or_else(|| core_storage(&head))
}

/// Disposition propre à TrueCrypt et VeraCrypt : la zone d'en-tête du début
/// (64 Kio : l'en-tête chiffré, puis des octets aléatoires que le logiciel y
/// écrit exprès) et sa copie de secours, 128 Kio avant la fin, sont aléatoires
/// d'un bout à l'autre. Un volume créé en « formatage rapide » ne contient
/// rien d'autre d'aléatoire, et échappe donc au test d'ensemble ; ces deux
/// zones le trahissent.
///
/// Les 64 Kio entiers passent le test du χ², et pas seulement 512 octets un
/// seuil d'entropie : 512 octets d'un JPEG ou d'une archive dépassent souvent
/// 7,2 bits par octet, et une partition mal placée, ou de l'espace non
/// partitionné rempli de fichiers compressés, passait pour un volume chiffré
/// alors que le carving y retrouvait des milliers de fichiers. Sur 64 Kio, des
/// données compressées donnent un χ² d'environ 550 à 650, l'aléatoire de 160 à 360.
pub fn has_tc_header_layout(src: &dyn ImageSource) -> bool {
    let len = src.len();
    if len < 256 << 10 || !len.is_multiple_of(512) {
        return false;
    }
    let random = |offset: u64| {
        read_vec(src, offset, 64 << 10).is_ok_and(|b| {
            let mut h = entropy::Histogram::new();
            h.feed(&b);
            b.len() == 64 << 10 && h.random_like()
        })
    };
    random(0) && random(len - (128 << 10))
}

/// Volume sans aucune structure reconnue : a-t-il le profil d'un volume TrueCrypt ou VeraCrypt ?
pub fn inspect_unknown(src: &dyn ImageSource) -> Option<Encryption> {
    let random = entropy::source_looks_encrypted(src);
    let layout = has_tc_header_layout(src);
    if !random && !layout {
        return None;
    }
    let mut enc = Encryption::new(
        EncKind::RandomLike,
        false,
        if random {
            tr!("Aucune signature, et un contenu d'apparence aléatoire du premier au dernier secteur : c'est le profil d'un volume VeraCrypt ou TrueCrypt, \
             qui ne laissent volontairement aucune trace reconnaissable. Un support effacé par écriture aléatoire a le même aspect.", "No signature, and random-looking content from the first to the last sector: this is the profile of a VeraCrypt or TrueCrypt volume, which deliberately leave no recognizable trace. A medium wiped by random writing looks the same.")
        } else {
            tr!("Aucune signature, mais deux zones de 64 Kio aléatoires aux emplacements exacts de l'en-tête et de l'en-tête de secours \
             de TrueCrypt et VeraCrypt (début du volume, et 128 Kio avant la fin), dans un volume par ailleurs non aléatoire : \
             profil d'un volume créé en formatage rapide.", "No signature, but two random 64 KiB areas at the exact locations of the TrueCrypt and VeraCrypt header and backup header (start of the volume, and 128 KiB before the end), in an otherwise non-random volume: profile of a volume created with quick formatting.")
        },
    );
    // Présomption seulement : bien des contenus en clair ont le même aspect.
    enc.summary.push_str(
        tr!(" Ce n'est qu'une présomption : des données compressées, une image disque emboîtée ou un système de fichiers \
         qu'OExplore ne connaît pas ont le même aspect, et un volume mal délimité aussi. Si le carving retrouve des \
         fichiers dans ce volume, il n'est pas chiffré.", " This is only a presumption: compressed data, a nested disk image or a file system OExplore does not know look the same, and so does a badly delimited volume. If carving finds files in this volume, it is not encrypted."),
    );
    enc.add(tr!("Contenu aléatoire de bout en bout", "Random content from end to end"), if random { tr!("oui", "yes") } else { tr!("non", "no") });
    enc.add(tr!("Zones d'en-tête TrueCrypt / VeraCrypt aléatoires", "Random TrueCrypt / VeraCrypt header areas"), if layout { tr!("oui", "yes") } else { tr!("non (taille incompatible, ou zones non aléatoires)", "no (incompatible size, or non-random areas)") });
    enc.add(tr!("Taille", "Size"), trf!("{} octets", "{} bytes", src.len()));
    Some(enc)
}

/// Examine les premiers secteurs du disque : chargeur d'amorçage TrueCrypt ou
/// VeraCrypt, installé quand le disque système est chiffré (amorçage BIOS).
pub fn inspect_disk(src: &dyn ImageSource) -> Option<Encryption> {
    let head = read_vec(src, 0, 64 * 512).ok()?;
    let find = |needle: &[u8]| head.windows(needle.len()).any(|w| w == needle);
    let (kind, name) = if find(b"VeraCrypt Boot Loader") {
        (EncKind::VeraCryptBoot, "VeraCrypt")
    } else if find(b"TrueCrypt Boot Loader") {
        (EncKind::TrueCryptBoot, "TrueCrypt")
    } else {
        return None;
    };
    Some(Encryption::new(
        kind,
        true,
        trf!("Chargeur d'amorçage {name} dans les premiers secteurs : le disque système est (ou a été) chiffré par {name}. La partition système apparaîtra sans système de fichiers reconnu.", "{name} boot loader in the first sectors: the system disk is (or was) encrypted by {name}. The system partition will appear without a recognized file system."),
    ))
}

/// Dossier laissé par VeraCrypt sur la partition EFI quand le disque système est chiffré (amorçage UEFI).
pub fn efi_veracrypt(mut paths: impl Iterator<Item = String>) -> Option<Encryption> {
    paths.find(|p| p.to_ascii_lowercase().starts_with("/efi/veracrypt")).map(|p| {
        let mut enc = Encryption::new(
            EncKind::VeraCryptBoot,
            true,
            tr!("Chargeur VeraCrypt présent sur la partition EFI : le disque système est (ou a été) chiffré par VeraCrypt.", "VeraCrypt loader present on the EFI partition: the system disk is (or was) encrypted by VeraCrypt."),
        );
        enc.add(tr!("Emplacement", "Location"), p);
        enc
    })
}

/// Un fichier a-t-il le profil d'un conteneur VeraCrypt ou TrueCrypt ? Ils font
/// au moins 256 Kio, un multiple de 512 octets, et n'ont aucune signature. Ils
/// sont aléatoires de bout en bout, ou seulement à l'emplacement des deux en-têtes.
pub fn container_like(src: &dyn ImageSource, random_like: bool, has_signature: bool) -> bool {
    let size = src.len();
    !has_signature && size >= 256 << 10 && size.is_multiple_of(512) && (random_like || has_tc_header_layout(src))
}

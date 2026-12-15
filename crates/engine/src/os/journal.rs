//! Journal binaire de systemd (`/var/log/journal/<id>/*.journal`,
//! `/run/log/journal/...`). Format documenté par systemd : en-tête
//! « LPKSHHRH », puis des objets (DATA, ENTRY, FIELD, tables de hachage,
//! tableaux d'entrées). Chaque entrée (ENTRY) renvoie à des objets DATA qui
//! portent les champs « CHAMP=valeur » (MESSAGE, _PID, _COMM, PRIORITY…),
//! éventuellement compressés (XZ, LZ4 ou Zstandard).
//!
//! Lecture seule. Les objets sont parcourus dans l'ordre du fichier ; un objet
//! incohérent est sauté.

use std::collections::HashMap;
use std::io::Read;

use super::{le32, le64, plausible};

const HEADER_MIN: usize = 240;
/// Drapeaux de compression d'un objet (champ `flags`).
const OBJ_XZ: u8 = 1;
const OBJ_LZ4: u8 = 2;
const OBJ_ZSTD: u8 = 4;

const T_DATA: u8 = 1;
const T_ENTRY: u8 = 3;

#[derive(Clone, Debug, Default)]
pub struct JournalEntry {
    /// Horodatage temps réel (secondes Unix, UTC).
    pub time: Option<i64>,
    pub fields: HashMap<String, String>,
}

impl JournalEntry {
    pub fn get(&self, k: &str) -> &str {
        self.fields.get(k).map(String::as_str).unwrap_or_default()
    }
    /// Message lisible : MESSAGE, ou la ligne reconstruite d'un enregistrement d'audit.
    pub fn message(&self) -> String {
        self.get("MESSAGE").to_string()
    }
    /// Identité du programme : SYSLOG_IDENTIFIER, _COMM ou _EXE.
    pub fn ident(&self) -> String {
        for k in ["SYSLOG_IDENTIFIER", "_COMM", "_EXE", "UNIT", "_SYSTEMD_UNIT"] {
            let v = self.get(k);
            if !v.is_empty() {
                return v.to_string();
            }
        }
        String::new()
    }
}

/// Priorité syslog (0 urgence … 7 débogage) en texte.
pub fn priority(p: &str) -> &'static str {
    match p {
        "0" => tr!("urgence", "emergency"),
        "1" => tr!("alerte", "alert"),
        "2" => tr!("critique", "critical"),
        "3" => tr!("erreur", "error"),
        "4" => tr!("avertissement", "warning"),
        "5" => "notable",
        "6" => "information",
        "7" => tr!("débogage", "debug"),
        _ => "",
    }
}

fn decompress(flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let cap = 64 << 20;
    if flags & OBJ_XZ != 0 {
        let mut out = Vec::new();
        lzma_rust2::XzReader::new(payload, true).take(cap).read_to_end(&mut out).ok()?;
        Some(out)
    } else if flags & OBJ_LZ4 != 0 {
        // systemd : taille non compressée (u64 LE) puis bloc LZ4.
        let size = le64(payload, 0) as usize;
        if size > cap as usize {
            return None;
        }
        lz4_flex::block::decompress(payload.get(8..)?, size).ok()
    } else if flags & OBJ_ZSTD != 0 {
        let mut out = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(payload).ok()?.take(cap).read_to_end(&mut out).ok()?;
        Some(out)
    } else {
        Some(payload.to_vec())
    }
}

/// Charge d'un objet DATA à l'offset donné : « CHAMP=valeur ».
fn data_payload(b: &[u8], off: usize) -> Option<(String, String)> {
    if off + 64 > b.len() || b[off] != T_DATA {
        return None;
    }
    let flags = b[off + 1];
    let size = le64(b, off + 8) as usize;
    if size < 64 || off + size > b.len() {
        return None;
    }
    let raw = &b[off + 64..off + size];
    let data = decompress(flags, raw)?;
    let eq = data.iter().position(|&c| c == b'=')?;
    let field = String::from_utf8_lossy(&data[..eq]).into_owned();
    let value = String::from_utf8_lossy(&data[eq + 1..]).trim_end_matches(['\n', '\0']).to_string();
    Some((field, value))
}

/// Champs qui valent la peine d'être gardés (les autres alourdissent sans servir l'examen).
fn wanted(field: &str) -> bool {
    matches!(
        field,
        "MESSAGE"
            | "PRIORITY"
            | "_PID"
            | "_UID"
            | "_COMM"
            | "_EXE"
            | "_CMDLINE"
            | "_HOSTNAME"
            | "_SYSTEMD_UNIT"
            | "UNIT"
            | "_SYSTEMD_USER_UNIT"
            | "SYSLOG_IDENTIFIER"
            | "_AUDIT_TYPE_NAME"
            | "_AUDIT_SESSION"
            | "_TRANSPORT"
            | "_KERNEL_SUBSYSTEM"
            | "CODE_FILE"
            | "_BOOT_ID"
    ) || field.starts_with("_AUDIT")
}

/// Lit les entrées d'un fichier .journal ; `each` reçoit chacune, `false` arrête.
pub fn read(b: &[u8], each: &mut dyn FnMut(JournalEntry) -> bool) -> Result<usize, String> {
    if b.len() < HEADER_MIN || &b[..8] != b"LPKSHHRH" {
        return Err(tr!("en-tête de journal (« LPKSHHRH ») absent", "journal header (“LPKSHHRH”) missing").into());
    }
    let incompatible = le32(b, 12);
    // Drapeau COMPACT (16) : les items d'une entrée sont des offsets sur 32 bits, sans hachage.
    let compact = incompatible & 0x10 != 0;
    let header_size = (le64(b, 88) as usize).max(HEADER_MIN);
    let mut off = header_size;
    let mut count = 0usize;
    while off + 16 <= b.len() {
        let kind = b[off];
        let size = le64(b, off + 8) as usize;
        if size < 16 || off + size > b.len() {
            break;
        }
        if kind == T_ENTRY && size >= 64 {
            let realtime = le64(b, off + 24); // microsecondes depuis 1970
            let mut entry = JournalEntry { time: plausible((realtime / 1_000_000) as i64), fields: HashMap::new() };
            // Après l'en-tête d'entrée (48 octets), les items : offset seul (compact, 4 octets)
            // ou offset + hachage (16 octets).
            let item_size = if compact { 4usize } else { 16usize };
            let items_start = off + 64;
            let mut p = items_start;
            while p + item_size <= off + size {
                let data_off = if compact { le32(b, p) as usize } else { le64(b, p) as usize };
                if data_off != 0 {
                    if let Some((f, v)) = data_payload(b, data_off) {
                        if wanted(&f) && entry.fields.len() < 64 {
                            entry.fields.insert(f, v);
                        }
                    }
                }
                p += item_size;
            }
            count += 1;
            if !each(entry) {
                return Ok(count);
            }
        }
        let next = off.checked_add((size + 7) & !7).unwrap_or(b.len());
        if next <= off {
            break;
        }
        off = next;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorites() {
        assert_eq!(priority("3"), "erreur");
        assert_eq!(priority("x"), "");
    }
}

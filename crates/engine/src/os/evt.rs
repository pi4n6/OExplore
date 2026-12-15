//! Journaux d'événements de Windows 2000, XP et 2003 (format « .evt »,
//! l'ancêtre d'EVTX) : en-tête « LfLe », puis des enregistrements de taille
//! variable, chacun encadré par sa longueur. Le fichier est circulaire ;
//! les enregistrements sont retrouvés par leur signature et validés.

use super::{le16, le32, plausible, sid, utf16z};

#[derive(Clone, Debug, Default)]
pub struct EvtRecord {
    pub number: u32,
    /// Date de génération de l'événement (secondes Unix, UTC).
    pub time: Option<i64>,
    pub event_id: u16,
    /// 1 erreur, 2 avertissement, 4 information, 8 audit réussi, 16 audit échoué.
    pub event_type: u16,
    pub source: String,
    pub computer: String,
    pub user_sid: String,
    /// Chaînes insérées dans le message (les paramètres de l'événement).
    pub strings: Vec<String>,
}

pub fn type_label(t: u16) -> &'static str {
    match t {
        1 => tr!("erreur", "error"),
        2 => tr!("avertissement", "warning"),
        4 | 0 => "information",
        8 => tr!("audit réussi", "audit success"),
        16 => tr!("audit échoué", "audit failure"),
        _ => "",
    }
}

/// Vrai pour un fichier .evt (en-tête « LfLe »).
pub fn is_evt(b: &[u8]) -> bool {
    b.len() >= 8 && &b[4..8] == b"LfLe"
}

/// Un enregistrement à la position `at`, s'il est valide. Rend (enregistrement, taille).
fn record(b: &[u8], at: usize) -> Option<(EvtRecord, usize)> {
    let len = le32(b, at) as usize;
    if len < 0x38 || at + len > b.len() || !len.is_multiple_of(4) {
        return None;
    }
    let r = &b[at..at + len];
    if &r[4..8] != b"LfLe" {
        return None;
    }
    // La longueur est répétée en fin d'enregistrement.
    if le32(r, len - 4) as usize != len {
        return None;
    }
    // EVENTLOGRECORD : TimeGenerated 0x0C, StringOffset 0x24, UserSidLength 0x28, UserSidOffset 0x2C.
    let time_gen = le32(r, 0x0C) as i64;
    let string_off = le32(r, 0x24) as usize;
    let num_strings = le16(r, 0x1A) as usize;
    let sid_len = le32(r, 0x28) as usize;
    let sid_off = le32(r, 0x2C) as usize;
    // SourceName et ComputerName : deux chaînes UTF-16 à la suite, après l'en-tête fixe (0x38).
    let (source, src_end) = utf16_field(r, 0x38);
    let (computer, _) = utf16_field(r, src_end);
    let mut strings = Vec::new();
    let mut p = string_off;
    for _ in 0..num_strings.min(256) {
        if p + 2 > r.len() {
            break;
        }
        let (sv, end) = utf16_field(r, p);
        strings.push(sv);
        p = end;
    }
    let user_sid = (sid_len > 0 && sid_off + sid_len <= r.len()).then(|| sid(&r[sid_off..sid_off + sid_len])).flatten().unwrap_or_default();
    Some((
        EvtRecord {
            number: le32(r, 8),
            time: plausible(time_gen),
            event_id: le16(r, 20),
            event_type: le16(r, 0x18),
            source,
            computer,
            user_sid,
            strings,
        },
        len,
    ))
}

/// Chaîne UTF-16 terminée par un nul à `at`, et la position juste après le nul.
fn utf16_field(b: &[u8], at: usize) -> (String, usize) {
    let mut end = at;
    while end + 1 < b.len() && !(b[end] == 0 && b[end + 1] == 0) {
        end += 2;
    }
    (utf16z(b.get(at..end).unwrap_or_default()), (end + 2).min(b.len()))
}

/// Lit tous les enregistrements d'un fichier .evt. Les enregistrements sont
/// cherchés par leur signature, ce qui retrouve aussi ceux d'après le point de
/// bouclage. Chacun n'est retenu qu'une fois (par numéro).
pub fn read(b: &[u8]) -> Vec<EvtRecord> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // Après l'en-tête de 48 octets ; on avance de signature en signature.
    let mut at = 0x30;
    while at + 8 <= b.len() {
        // L'en-tête de chaque enregistrement a « LfLe » à l'offset 4.
        if &b[at + 4..at + 8] == b"LfLe" && at >= 4 {
            if let Some((rec, len)) = record(b, at) {
                if seen.insert(rec.number) {
                    out.push(rec);
                }
                at += len;
                continue;
            }
        }
        at += 4;
        if out.len() >= 5_000_000 {
            break;
        }
    }
    out
}

/// Nom lisible d'un fichier .evt (SysEvent.Evt → « Système »).
pub fn log_label(name: &str) -> &'static str {
    match name.to_lowercase().trim_end_matches(".evt") {
        "sysevent" => tr!("Système", "System"),
        "secevent" => tr!("Sécurité", "Security"),
        "appevent" => "Application",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn champ_utf16() {
        let b = [b'A', 0, b'B', 0, 0, 0, b'C', 0];
        let (s, end) = utf16_field(&b, 0);
        assert_eq!(s, "AB");
        assert_eq!(end, 6);
    }
}

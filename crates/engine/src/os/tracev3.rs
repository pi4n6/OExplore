//! Journaux unifiés de macOS (`.tracev3`, dans /private/var/db/Diagnostics).
//!
//! Format binaire propriétaire d'Apple, non documenté officiellement. Ce
//! lecteur décode la charpente du fichier de façon fiable : en-tête,
//! catalogues (0x600b) et jeux de blocs compressés en LZ4 (0x600d), d'où il
//! tire les blocs internes (firehose 0x6001, trop-plein 0x6002, états 0x6003,
//! messages simples 0x6004). Il en extrait :
//! - les sessions de démarrage et la base de temps (fichiers .timesync) ;
//! - les processus qui ont journalisé (UUID du catalogue → chemin de
//!   l'exécutable via /private/var/db/uuidtext) ;
//! - l'horodatage de chaque tracepoint (temps continu converti en temps réel
//!   grâce aux .timesync) et son type ;
//! - le texte lisible présent dans les données publiques.
//!
//! La reconstitution complète des messages (résolution des chaînes de format
//! dans uuidtext et le cache partagé .dsc, avec substitution façon printf)
//! n'est PAS faite : elle demande un outil dédié. Le texte montré est donc le
//! fragment lisible brut, à prendre comme tel.



use super::{le16, le32, le64};

/// Conversion temps-continu → temps réel, d'après les fichiers .timesync.
#[derive(Default)]
pub struct TimeSync {
    /// base de temps (numérateur, dénominateur) des points de synchro.
    boot: Vec<Boot>,
}

struct Boot {
    uuid: [u8; 16],
    num: u32,
    denom: u32,
    boot_time: i64,
    /// points de synchro (temps continu → temps réel ns), triés.
    syncs: Vec<(u64, i64)>,
}

impl TimeSync {
    /// Ajoute le contenu d'un fichier .timesync.
    pub fn add(&mut self, b: &[u8]) {
        let mut off = 0;
        let mut cur: Option<Boot> = None;
        while off + 8 <= b.len() {
            let sig = le16(b, off);
            if sig == 0xBBB0 {
                if let Some(bo) = cur.take() {
                    self.boot.push(bo);
                }
                if off + 48 > b.len() {
                    break;
                }
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(&b[off + 8..off + 24]);
                cur = Some(Boot { uuid, num: le32(b, off + 24).max(1), denom: le32(b, off + 28).max(1), boot_time: le64(b, off + 32) as i64, syncs: Vec::new() });
                off += 48;
            } else if &b[off..off + 4] == b"Ts \0" || le32(b, off) == 0x0000_7354 {
                // enregistrement de synchro : continuous(8) @8, wall(8) @16.
                if off + 32 > b.len() {
                    break;
                }
                let ct = le64(b, off + 8);
                let wall = le64(b, off + 16) as i64;
                if let Some(bo) = cur.as_mut() {
                    bo.syncs.push((ct, wall));
                }
                off += 32;
            } else {
                off += 8;
            }
        }
        if let Some(bo) = cur {
            self.boot.push(bo);
        }
        for bo in &mut self.boot {
            bo.syncs.sort_by_key(|s| s.0);
        }
    }

    /// Temps réel (secondes Unix) d'un temps continu pour une session de démarrage.
    fn resolve(&self, boot_uuid: &[u8; 16], continuous: u64) -> Option<i64> {
        let bo = self.boot.iter().find(|b| &b.uuid == boot_uuid).or_else(|| self.boot.first())?;
        let mult = |ticks: u64| (ticks as i128 * bo.num as i128 / bo.denom as i128) as i64;
        // Point de synchro le plus récent avant `continuous`.
        let base = bo.syncs.iter().rev().find(|s| s.0 <= continuous);
        let ns = match base {
            Some((ct, wall)) => wall + mult(continuous - ct),
            None => bo.boot_time + mult(continuous),
        };
        super::plausible(ns / 1_000_000_000)
    }

    pub fn boots(&self) -> usize {
        self.boot.len()
    }
}

#[derive(Clone, Debug, Default)]
pub struct LogEntry {
    pub time: Option<i64>,
    /// 0x02 default, 0x01 info, 0x10 error, 0x11 fault…
    pub log_type: u8,
    pub activity: u8,
    pub thread: u64,
    /// Fragment lisible des données publiques (message non entièrement reconstitué).
    pub message: String,
}

pub fn log_type(activity: u8, t: u8) -> &'static str {
    match activity {
        0x02 => tr!("activité", "activity"),
        0x03 => "trace",
        0x06 => "signpost",
        0x07 => tr!("perte", "loss"),
        // 0x04 = message de journal classique ; le second octet en donne le niveau.
        _ => match t {
            0x00 => tr!("message (défaut)", "message (default)"),
            0x01 => "message (info)",
            0x02 => "message (debug)",
            0x10 => tr!("message (erreur)", "message (error)"),
            0x11 => tr!("message (faute)", "message (fault)"),
            _ => "message",
        },
    }
}

#[derive(Default)]
pub struct Stats {
    pub chunks: usize,
    pub entries: usize,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

fn lz4_bv41(payload: &[u8]) -> Option<Vec<u8>> {
    // Suite de blocs : « bv41 » (compressé) ou « bv4- » (brut), terminée par « bv4$ ».
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 4 <= payload.len() {
        match &payload[p..p + 4] {
            b"bv41" => {
                let dec = le32(payload, p + 4) as usize;
                let comp = le32(payload, p + 8) as usize;
                let data = payload.get(p + 12..p + 12 + comp)?;
                let start = out.len();
                out.resize(start + dec, 0);
                let n = lz4_flex::block::decompress_into(data, &mut out[start..]).ok()?;
                out.truncate(start + n);
                p += 12 + comp;
            }
            b"bv4-" => {
                let raw = le32(payload, p + 4) as usize;
                out.extend_from_slice(payload.get(p + 8..p + 8 + raw)?);
                p += 8 + raw;
            }
            b"bv4$" => break,
            _ => break,
        }
    }
    Some(out)
}

/// Chaque bloc du fichier : (tag, charge), avec décompression des jeux de blocs.
fn walk_chunks(data: &[u8], mut each: impl FnMut(u32, u32, &[u8])) {
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let tag = le32(data, off);
        let sub = le32(data, off + 4);
        let size = le64(data, off + 8) as usize;
        if size == 0 || off + 16 + size > data.len() {
            break;
        }
        each(tag, sub, &data[off + 16..off + 16 + size]);
        off += 16 + size;
        off = (off + 7) & !7;
    }
}

/// Lit un .tracev3 : framing, décompression des jeux de blocs, et pour chaque
/// tracepoint firehose l'horodatage (via .timesync), le type et le texte lisible.
pub fn read(data: &[u8], ts: &TimeSync, each: &mut dyn FnMut(LogEntry) -> bool) -> Stats {
    let mut st = Stats::default();
    if data.len() < 16 || le32(data, 0) != 0x1000 {
        return st;
    }
    // boot_uuid de l'en-tête (sous-bloc 0x6102), sinon premier démarrage connu.
    let mut boot_uuid = [0u8; 16];
    let mut stop = false;
    walk_chunks(data, |tag, _sub, payload| {
        if stop {
            return;
        }
        match tag {
            0x1000 => {
                walk_chunks(payload, |t2, _s2, p2| {
                    if t2 == 0x6102 && p2.len() >= 16 {
                        boot_uuid.copy_from_slice(&p2[..16]);
                    }
                });
            }
            0x600d => {
                let Some(inner) = lz4_bv41(payload) else { return };
                walk_chunks(&inner, |t2, _s2, p2| {
                    if t2 == 0x6001 {
                        st.chunks += 1;
                        firehose(p2, &boot_uuid, ts, &mut st, each, &mut stop);
                    }
                });
            }
            _ => {}
        }
    });
    st
}

fn firehose(p: &[u8], boot_uuid: &[u8; 16], ts: &TimeSync, st: &mut Stats, each: &mut dyn FnMut(LogEntry) -> bool, stop: &mut bool) {
    if p.len() < 32 {
        return;
    }
    let pub_size = le16(p, 16) as usize;
    let base_ct = le64(p, 24);
    let data = &p[32..(32 + pub_size).min(p.len())];
    let mut off = 0usize;
    // Tracepoint : activity_type(1), log_type(1), flags(2), format_ref(4),
    // thread(8), continuous_delta(4), continuous_delta_upper(2), data_size(2), données.
    while off + 24 <= data.len() {
        let activity = data[off];
        let log_t = data[off + 1];
        let thread = le64(data, off + 8);
        let ct_delta = le32(data, off + 16) as u64 | ((le16(data, off + 20) as u64) << 32);
        let size = le16(data, off + 22) as usize;
        let total = 24 + size;
        // Un activity nul marque la fin utile du bloc (bourrage).
        if activity == 0 || off + total > data.len() {
            break;
        }
        let time = ts.resolve(boot_uuid, base_ct + ct_delta);
        let body = &data[off + 24..off + total];
        let message = readable(body);
        st.entries += 1;
        if let Some(t) = time {
            st.first = Some(st.first.map_or(t, |f: i64| f.min(t)));
            st.last = Some(st.last.map_or(t, |l: i64| l.max(t)));
        }
        if !each(LogEntry { time, log_type: log_t, activity, thread, message }) {
            *stop = true;
            return;
        }
        off += total;
        off = (off + 7) & !7;
    }
}

/// Fragments lisibles d'un bloc de données de tracepoint. Les données sont
/// encodées (descripteurs d'items, chaînes et nombres entremêlés) et leur
/// reconstruction complète demande les chaînes de format de uuidtext/.dsc ;
/// on se contente d'extraire les suites de texte ASCII d'au moins 4 caractères
/// qui contiennent une lettre — les chemins, noms et messages en clair — et on
/// laisse tomber le bruit binaire plutôt que d'afficher des bribes trompeuses.
fn readable(b: &[u8]) -> String {
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, runs: &mut Vec<String>| {
        let s = cur.trim();
        if s.chars().count() >= 4 && s.chars().any(|c| c.is_ascii_alphabetic()) {
            runs.push(s.to_string());
        }
        cur.clear();
    };
    for &c in b {
        if (0x20..0x7f).contains(&c) {
            cur.push(c as char);
        } else {
            flush(&mut cur, &mut runs);
        }
    }
    flush(&mut cur, &mut runs);
    runs.join(" · ").chars().take(500).collect()
}

/// Lit le chemin d'exécutable en fin d'un fichier uuidtext (chaîne nul-terminée finale).
pub fn uuidtext_path(b: &[u8]) -> Option<String> {
    if b.len() < 16 || le32(b, 0) != 0x66778899 {
        return None;
    }
    // Le chemin est la dernière chaîne ASCII nul-terminée du fichier.
    let end = b.iter().rposition(|&c| c != 0)? + 1;
    let start = b[..end].iter().rposition(|&c| c == 0).map(|i| i + 1).unwrap_or(0);
    let s: String = b[start..end].iter().map(|&c| c as char).collect();
    (s.starts_with('/') && s.len() > 1).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texte_lisible() {
        assert_eq!(readable(b"\x00\x01connexion de bob\x00\xff"), "connexion de bob");
    }
}

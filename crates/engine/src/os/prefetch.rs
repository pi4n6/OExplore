//! Fichiers Prefetch de Windows (Windows\Prefetch\*.pf), versions 17 (XP,
//! 2003), 23 (Vista, 7), 26 (8, 8.1), 30 et 31 (10, 11), compressés ou non
//! (« MAM », LZ77 + Huffman). Ils prouvent l'exécution d'un programme : nom,
//! nombre d'exécutions, jusqu'à huit dernières dates, volumes et fichiers
//! ouverts pendant les dix premières secondes.

use super::{filetime, le32, le64};

/// Au-delà, un fichier Prefetch est jugé incohérent.
const MAX_SIZE: usize = 16 << 20;

#[derive(Clone, Debug, Default)]
pub struct Prefetch {
    pub version: u32,
    pub compressed: bool,
    pub exe: String,
    pub hash: u32,
    pub run_count: u32,
    /// Dernières exécutions, la plus récente d'abord.
    pub runs: Vec<i64>,
    pub volumes: Vec<Volume>,
    pub files: Vec<String>,
    pub dirs: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Volume {
    pub device: String,
    pub serial: u32,
    pub created: Option<i64>,
}

/// Contenu décompressé, s'il l'était.
pub fn decompress(b: &[u8]) -> Result<(Vec<u8>, bool), String> {
    if b.len() >= 8 && &b[..3] == b"MAM" {
        let algo = b[3] & 0x0F;
        let out_len = le32(b, 4) as usize;
        if out_len > MAX_SIZE {
            return Err(trf!("taille décompressée incohérente ({out_len} octets)", "inconsistent decompressed size ({out_len} bytes)"));
        }
        if algo != 4 {
            return Err(trf!("méthode de compression {algo} inconnue", "unknown compression method {algo}"));
        }
        let data = if b[3] & 0x80 != 0 { b.get(12..) } else { b.get(8..) }.unwrap_or_default();
        return crate::fs::wof::xpress_huffman_stream(data, out_len).map(|d| (d, true)).ok_or_else(|| tr!("décompression impossible (flux abîmé)", "cannot decompress (damaged stream)").into());
    }
    Ok((b.to_vec(), false))
}

pub fn parse(raw: &[u8]) -> Result<Prefetch, String> {
    let (b, compressed) = decompress(raw)?;
    if b.len() < 0x98 || &b[4..8] != b"SCCA" {
        return Err(tr!("signature « SCCA » absente", "“SCCA” signature missing").into());
    }
    let version = le32(&b, 0);
    let mut p = Prefetch { version, compressed, exe: super::utf16z(&b[0x10..0x4C]), hash: le32(&b, 0x4C), ..Default::default() };
    let (fn_off, fn_size) = (le32(&b, 0x64) as usize, le32(&b, 0x68) as usize);
    let (vol_off, vol_count, vol_size) = (le32(&b, 0x6C) as usize, le32(&b, 0x70) as usize, le32(&b, 0x74) as usize);
    let metrics = le32(&b, 0x54) as usize;
    let (runs_at, runs_n, count_at) = match version {
        17 => (0x78, 1, 0x90),
        23 => (0x80, 1, 0x98),
        26 => (0x80, 8, 0xD0),
        30 | 31 => (0x80, 8, if metrics.saturating_sub(0x54) == 0xD8 { 0xC8 } else { 0xD0 }),
        v => return Err(trf!("version {v} inconnue", "unknown version {v}")),
    };
    for i in 0..runs_n {
        if let Some(t) = filetime(le64(&b, runs_at + 8 * i)) {
            p.runs.push(t);
        }
    }
    p.run_count = le32(&b, count_at);
    // Noms des fichiers ouverts : chaînes UTF-16 séparées par des nuls.
    if let Some(s) = b.get(fn_off..fn_off.saturating_add(fn_size)) {
        let units: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        p.files = units.split(|&u| u == 0).filter(|r| !r.is_empty()).take(20_000).map(String::from_utf16_lossy).collect();
    }
    let entry = match version {
        17 => 40,
        30 | 31 => 96,
        _ => 104,
    };
    if let Some(vb) = b.get(vol_off..vol_off.saturating_add(vol_size)) {
        for i in 0..vol_count.min(64) {
            let Some(e) = vb.get(i * entry..(i + 1) * entry) else { break };
            let (dev_off, dev_len) = (le32(e, 0) as usize, le32(e, 4) as usize);
            let device = vb.get(dev_off..dev_off + 2 * dev_len.min(1024)).map(super::utf16z).unwrap_or_default();
            p.volumes.push(Volume { device, serial: le32(e, 16), created: filetime(le64(e, 8)) });
            p.dirs += le32(e, 32).min(100_000) as usize;
        }
    }
    Ok(p)
}

/// Nom du volume d'un chemin du Prefetch (« \VOLUME{…}\WINDOWS\… ») ôté.
pub fn strip_volume(path: &str) -> &str {
    let p = path.strip_prefix('\\').unwrap_or(path);
    match p.find('\\') {
        Some(i) if p[..i].to_ascii_uppercase().starts_with("VOLUME") || p[..i].eq_ignore_ascii_case("DEVICE") => {
            let rest = &p[i..];
            // \DEVICE\HARDDISKVOLUME2\… : un segment de plus.
            if p[..i].eq_ignore_ascii_case("DEVICE") {
                rest[1..].find('\\').map_or(rest, |j| &rest[1 + j..])
            } else {
                rest
            }
        }
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_retire() {
        assert_eq!(strip_volume("\\VOLUME{01d0e1f9a1b2c3d4-1234abcd}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"), "\\WINDOWS\\SYSTEM32\\NTDLL.DLL");
        assert_eq!(strip_volume("\\DEVICE\\HARDDISKVOLUME2\\WINDOWS\\NOTEPAD.EXE"), "\\WINDOWS\\NOTEPAD.EXE");
    }
}

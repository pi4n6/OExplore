//! Journal de transactions NTFS (`$LogFile`) : pages de redémarrage (« RSTR »)
//! et pages d'enregistrements (« RCRD »), avec leurs valeurs de correction.
//!
//! Le journal n'est pas rejoué. Chaque enregistrement retenu est validé :
//! son numéro (LSN) doit désigner l'endroit même du fichier où il se trouve,
//! ce qui écarte les restes d'anciens passages du journal circulaire. Les
//! opérations qui portent un nom de fichier sont décodées : ajout et retrait
//! d'une entrée d'index de dossier (création, renommage, effacement),
//! initialisation et libération d'un enregistrement MFT. Le journal ne date
//! pas ses enregistrements : les dates affichées sont celles de l'attribut
//! `$FILE_NAME` qu'ils contiennent.

use super::{filetime, le16, le32, le64};

#[derive(Clone, Debug, Default)]
pub struct Restart {
    pub current_lsn: u64,
    pub seq_bits: u32,
    pub file_size: u64,
    pub page_size: usize,
    pub data_offset: usize,
    /// Arrêt propre du volume (drapeau de la zone de redémarrage).
    pub clean: bool,
    pub version: String,
}

#[derive(Clone, Debug, Default)]
pub struct FileName {
    pub parent: u64,
    pub name: String,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub mft_modified: Option<i64>,
    pub accessed: Option<i64>,
    pub size: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Op {
    pub lsn: u64,
    pub transaction: u32,
    pub redo: u16,
    pub undo: u16,
    /// Enregistrement MFT visé (fichier, ou dossier de l'index), s'il se calcule.
    pub target_mft: Option<u64>,
    /// Fichier désigné par l'entrée d'index ou l'enregistrement MFT.
    pub file_mft: Option<u64>,
    pub name: Option<FileName>,
}

pub fn op_name(op: u16) -> &'static str {
    match op {
        0x00 => "Noop",
        0x01 => "CompensationLogRecord",
        0x02 => "InitializeFileRecordSegment",
        0x03 => "DeallocateFileRecordSegment",
        0x04 => "WriteEndOfFileRecordSegment",
        0x05 => "CreateAttribute",
        0x06 => "DeleteAttribute",
        0x07 => "UpdateResidentValue",
        0x08 => "UpdateNonResidentValue",
        0x09 => "UpdateMappingPairs",
        0x0A => "DeleteDirtyClusters",
        0x0B => "SetNewAttributeSizes",
        0x0C => "AddIndexEntryRoot",
        0x0D => "DeleteIndexEntryRoot",
        0x0E => "AddIndexEntryAllocation",
        0x0F => "DeleteIndexEntryAllocation",
        0x10 => "WriteEndOfIndexBuffer",
        0x11 => "SetIndexEntryVcnRoot",
        0x12 => "SetIndexEntryVcnAllocation",
        0x13 => "UpdateFileNameRoot",
        0x14 => "UpdateFileNameAllocation",
        0x15 => "SetBitsInNonResidentBitMap",
        0x16 => "ClearBitsInNonResidentBitMap",
        0x17 => "HotFix",
        0x18 => "EndTopLevelAction",
        0x19 => "PrepareTransaction",
        0x1A => "CommitTransaction",
        0x1B => "ForgetTransaction",
        0x1C => "OpenNonResidentAttribute",
        0x1D => "OpenAttributeTableDump",
        0x1E => "AttributeNamesDump",
        0x1F => "DirtyPageTableDump",
        0x20 => "TransactionTableDump",
        0x21 => "UpdateRecordDataRoot",
        0x22 => "UpdateRecordDataAllocation",
        0x25 => "UpdateRelativeDataInIndex",
        0x26 => "UpdateRelativeDataInIndex2",
        0x27 => "ZeroEndOfFileRecord",
        _ => tr!("inconnue", "unknown"),
    }
}

/// Ce que l'opération signifie pour un examinateur.
pub fn meaning(op: &Op) -> &'static str {
    match (op.redo, op.undo) {
        (0x02, _) => tr!("enregistrement MFT initialisé (création de fichier)", "MFT record initialized (file creation)"),
        (0x03, _) => tr!("enregistrement MFT libéré (effacement de fichier)", "MFT record freed (file deletion)"),
        (0x0C | 0x0E, _) => tr!("nom ajouté à un dossier (création ou renommage)", "name added to a folder (creation or rename)"),
        (0x0D | 0x0F, _) => tr!("nom retiré d'un dossier (effacement ou renommage)", "name removed from a folder (deletion or rename)"),
        (0x13 | 0x14, _) => tr!("dates ou taille mises à jour dans l'index du dossier", "dates or size updated in the folder index"),
        _ => "",
    }
}

/// Valeurs de correction (« update sequence ») d'une page de `sector` octets.
fn fixup(page: &mut [u8], sector: usize) -> bool {
    let (off, count) = (le16(page, 4) as usize, le16(page, 6) as usize);
    if count < 2 || off + 2 * count > page.len() || (count - 1) * sector > page.len() {
        return false;
    }
    let usn = [page[off], page[off + 1]];
    for i in 1..count {
        let end = i * sector - 2;
        if page[end..end + 2] != usn {
            return false;
        }
        page[end] = page[off + 2 * i];
        page[end + 1] = page[off + 2 * i + 1];
    }
    true
}

pub fn restart(b: &[u8]) -> Option<Restart> {
    for at in [0usize, 4096] {
        let Some(page) = b.get(at..at + 4096) else { continue };
        if &page[..4] != b"RSTR" {
            continue;
        }
        let mut p = page.to_vec();
        let page_size = le32(&p, 0x14) as usize;
        if !matches!(page_size, 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 65536) {
            continue;
        }
        fixup(&mut p, 512);
        let ra = le16(&p, 0x18) as usize;
        let (minor, major) = (le16(&p, 0x1A) as i16, le16(&p, 0x1C) as i16);
        let a = p.get(ra..)?;
        let r = Restart {
            current_lsn: le64(a, 0),
            clean: le16(a, 0x0E) & 0x2 != 0,
            seq_bits: le32(a, 0x10),
            file_size: le64(a, 0x18),
            page_size,
            data_offset: (le16(a, 0x26) as usize).max(0x40),
            version: format!("{major}.{minor}"),
        };
        if r.seq_bits < 3 || r.seq_bits > 63 {
            continue;
        }
        return Some(r);
    }
    None
}

fn file_name(b: &[u8]) -> Option<FileName> {
    if b.len() < 66 {
        return None;
    }
    let n = b[64] as usize;
    let name = super::utf16z(b.get(66..66 + 2 * n)?);
    let ok = !name.is_empty() && name.chars().all(|c| !c.is_control());
    ok.then(|| FileName {
        parent: le64(b, 0) & 0xFFFF_FFFF_FFFF,
        name,
        created: filetime(le64(b, 8)),
        modified: filetime(le64(b, 16)),
        mft_modified: filetime(le64(b, 24)),
        accessed: filetime(le64(b, 32)),
        size: le64(b, 48),
    })
}

/// Nom d'un enregistrement MFT complet (données d'InitializeFileRecordSegment).
fn mft_record(b: &[u8]) -> (Option<u64>, Option<FileName>) {
    if b.len() < 0x38 || &b[..4] != b"FILE" {
        return (None, None);
    }
    let num = (le16(b, 0x28) >= 0x30).then(|| le32(b, 0x2C) as u64);
    let mut at = le16(b, 0x14) as usize;
    let mut best: Option<FileName> = None;
    for _ in 0..32 {
        let (t, len) = (le32(b, at), le32(b, at + 4) as usize);
        if t == 0xFFFF_FFFF || len < 0x18 || at + len > b.len() {
            break;
        }
        if t == 0x30 && b[at + 8] == 0 {
            let off = le16(b, at + 0x14) as usize;
            if let Some(fname) = b.get(at + off..at + len).and_then(file_name) {
                // Nom long (Win32) plutôt que le nom court (DOS).
                let ns = b.get(at + off + 65).copied().unwrap_or(0);
                if best.is_none() || ns != 2 {
                    best = Some(fname);
                }
            }
        }
        at += len;
    }
    (num, best)
}

/// Lit les opérations du journal. `cluster` : taille de grappe du volume
/// (pour situer les enregistrements MFT visés) ; `keep` : opérations retenues.
pub fn ops(b: &[u8], cluster: u64, max: usize) -> (Option<Restart>, Vec<Op>, [u32; 0x28]) {
    let mut counts = [0u32; 0x28];
    let Some(r) = restart(b) else { return (None, Vec::new(), counts) };
    let ps = r.page_size;
    let mut out = Vec::new();
    let mut pending: Option<(u64, usize, Vec<u8>)> = None; // (lsn, longueur attendue, octets)
    let mut page_no = 2usize;
    while (page_no + 1) * ps <= b.len() && out.len() < max {
        let at = page_no * ps;
        page_no += 1;
        let mut page = b[at..at + ps].to_vec();
        if &page[..4] != b"RCRD" || !fixup(&mut page, 512) {
            pending = None;
            continue;
        }
        let mut pos = r.data_offset;
        // Suite d'un enregistrement commencé à la page précédente.
        if let Some((lsn, want, mut buf)) = pending.take() {
            let take = (want - buf.len()).min(ps - pos);
            buf.extend_from_slice(&page[pos..pos + take]);
            if buf.len() >= want {
                decode(&buf, lsn, cluster, &mut out, &mut counts);
                pos += take;
                pos = pos.next_multiple_of(8);
            } else {
                pending = Some((lsn, want, buf));
                continue;
            }
        }
        while pos + 0x30 <= ps {
            let lsn = le64(&page, pos);
            let len = le32(&page, pos + 0x18) as usize;
            let rtype = le32(&page, pos + 0x20);
            // Le LSN désigne une position dans le fichier : elle doit être celle-ci.
            let place = (lsn << r.seq_bits) >> (r.seq_bits - 3);
            if lsn == 0 || place != (at + pos) as u64 || !(1..=2).contains(&rtype) || len > 1 << 16 {
                break;
            }
            let total = 0x30 + len;
            if pos + total > ps {
                pending = Some((lsn, total, page[pos..].to_vec()));
                break;
            }
            decode(&page[pos..pos + total], lsn, cluster, &mut out, &mut counts);
            pos = (pos + total).next_multiple_of(8);
        }
    }
    (Some(r), out, counts)
}

fn decode(rec: &[u8], lsn: u64, cluster: u64, out: &mut Vec<Op>, counts: &mut [u32; 0x28]) {
    if le32(rec, 0x20) != 1 || rec.len() < 0x30 + 0x20 {
        return;
    }
    let tx = le32(rec, 0x24);
    let c = &rec[0x30..];
    let (redo, undo) = (le16(c, 0), le16(c, 2));
    if let Some(n) = counts.get_mut(redo as usize) {
        *n += 1;
    }
    let (redo_off, redo_len, undo_off, undo_len) = (le16(c, 4) as usize, le16(c, 6) as usize, le16(c, 8) as usize, le16(c, 10) as usize);
    let redo_data = c.get(redo_off..redo_off + redo_len).unwrap_or_default();
    let undo_data = c.get(undo_off..undo_off + undo_len).unwrap_or_default();
    let (cluster_block, vcn) = (le16(c, 0x14) as u64, le64(c, 0x18));
    // Enregistrement MFT visé (taille d'enregistrement de 1 Kio, la règle).
    let target = (cluster > 0).then(|| vcn.saturating_mul(cluster).saturating_add(cluster_block * 512) / 1024);
    let mut op = Op { lsn, transaction: tx, redo, undo, target_mft: None, file_mft: None, name: None };
    match redo {
        0x02 => {
            let (num, name) = mft_record(redo_data);
            op.file_mft = num.or(target);
            op.name = name;
        }
        0x03 => op.file_mft = target,
        0x0C | 0x0E => {
            op.file_mft = (redo_data.len() >= 16).then(|| le64(redo_data, 0) & 0xFFFF_FFFF_FFFF);
            op.name = redo_data.get(16..).and_then(file_name);
            op.target_mft = if redo == 0x0C { target } else { None };
        }
        0x0D | 0x0F => {
            op.file_mft = (undo_data.len() >= 16).then(|| le64(undo_data, 0) & 0xFFFF_FFFF_FFFF);
            op.name = undo_data.get(16..).and_then(file_name);
        }
        _ => return,
    }
    // Index d'autres attributs que les noms ($Secure, $ObjId, $Quota…) : sans intérêt ici.
    if matches!(redo, 0x0C..=0x0F) && op.name.is_none() {
        return;
    }
    out.push(op);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nom_de_fichier() {
        let mut b = vec![0u8; 66 + 10];
        b[0..8].copy_from_slice(&5u64.to_le_bytes());
        b[64] = 5;
        for (i, c) in "a.txt".encode_utf16().enumerate() {
            b[66 + 2 * i..68 + 2 * i].copy_from_slice(&c.to_le_bytes());
        }
        let f = file_name(&b).unwrap();
        assert_eq!(f.name, "a.txt");
        assert_eq!(f.parent, 5);
    }
}

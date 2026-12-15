//! Office 97-2003 : Word (DOC), Excel (XLS), PowerPoint (PPT), tous dans un
//! fichier composé OLE ; et les propriétés OLE communes (« SummaryInformation »).

use std::collections::HashMap;

use super::{cp1252, grid, number, serial_date, Block, Document, Part, PartKind, Style};
use crate::catalog::{filetime_to_unix, fmt_time, le16, le32, le64, utf16le};
use crate::container::Cfb;
use crate::source::ImageSource;

/// Au plus, ce qui est lu d'un flux.
const STREAM_LIMIT: usize = 256 << 20;

fn stream(cfb: &Cfb, src: &dyn ImageSource, name: &str) -> Option<Vec<u8>> {
    cfb.find(name).filter(|&i| cfb.entries[i].kind == 2).map(|i| cfb.read(src, i, STREAM_LIMIT))
}

pub fn open(cfb: &Cfb, src: &dyn ImageSource) -> Result<Document, String> {
    if cfb.find("EncryptedPackage").is_some() {
        let mut doc = Document { kind: tr!("Document Office chiffré", "Encrypted Office document").into(), ..Default::default() };
        doc.notes.push(tr!("Document Office (DOCX, XLSX ou PPTX) protégé par mot de passe : son contenu est chiffré et ne peut pas être affiché.", "Password-protected Office document (DOCX, XLSX or PPTX): its content is encrypted and cannot be displayed.").into());
        summary(&mut doc, cfb, src);
        return Ok(doc);
    }
    let mut doc = if let Some(word) = stream(cfb, src, "WordDocument") {
        doc_file(cfb, src, &word)?
    } else if let Some(book) = stream(cfb, src, "Workbook").or_else(|| stream(cfb, src, "Book")) {
        xls(&book)?
    } else if let Some(ppt) = stream(cfb, src, "PowerPoint Document") {
        ppt_file(cfb, src, &ppt)?
    } else {
        return Err(tr!("fichier OLE sans document Word, Excel ou PowerPoint", "OLE file without a Word, Excel or PowerPoint document").into());
    };
    summary(&mut doc, cfb, src);
    if cfb.find("Macros").is_some() || cfb.find("_VBA_PROJECT_CUR").is_some() || cfb.find("VBA").is_some() {
        doc.notes.push(tr!("Le document contient des macros VBA (non exécutées).", "The document contains VBA macros (not executed).").into());
    }
    if cfb.find("ObjectPool").is_some() || cfb.find("MBD00000000").is_some() {
        doc.notes.push(tr!("Le document contient des objets incorporés : extrayez ses objets enfants pour les examiner.", "The document contains embedded objects: extract its child objects to examine them.").into());
    }
    Ok(doc)
}

// -------------------------------------------------------- propriétés OLE

/// Jeu de propriétés OLE : identifiant → valeur en clair.
fn property_set(b: &[u8]) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if b.len() < 48 || le16(b, 0) != 0xFFFE {
        return out;
    }
    let set = le32(b, 44) as usize;
    let count = le32(b, set + 4) as usize;
    let mut codepage = 1252u32;
    let mut raw: Vec<(u32, usize)> = Vec::new();
    for i in 0..count.min(512) {
        let id = le32(b, set + 8 + i * 8);
        let off = set + le32(b, set + 12 + i * 8) as usize;
        if id == 1 && le32(b, off) == 2 {
            codepage = le16(b, off + 4) as u32;
        }
        raw.push((id, off));
    }
    for (id, off) in raw {
        let value = match le32(b, off) & 0xFFFF {
            // VT_LPSTR : chaîne dans la page de code du jeu.
            0x1E => {
                let n = (le32(b, off + 4) as usize).min(1 << 16);
                let bytes = b.get(off + 8..off + 8 + n).unwrap_or(&[]);
                let bytes = bytes.split(|&c| c == 0).next().unwrap_or(&[]);
                match codepage {
                    1200 => utf16le(bytes),
                    65001 => String::from_utf8_lossy(bytes).into_owned(),
                    _ => cp1252(bytes),
                }
            }
            0x1F => {
                let n = (le32(b, off + 4) as usize).min(1 << 15);
                utf16le(b.get(off + 8..off + 8 + n * 2).unwrap_or(&[])).trim_end_matches('\0').to_string()
            }
            0x40 => {
                let ft = le64(b, off + 4);
                if id == 10 {
                    // Durée d'édition : un intervalle, pas une date.
                    format!("{} min", ft / 600_000_000)
                } else {
                    match filetime_to_unix(ft) {
                        Some(t) if t > 0 => format!("{} UTC", fmt_time(t)),
                        _ => continue,
                    }
                }
            }
            0x03 => (le32(b, off + 4) as i32).to_string(),
            0x02 => (le16(b, off + 4) as i16).to_string(),
            _ => continue,
        };
        out.insert(id, value);
    }
    out
}

fn summary(doc: &mut Document, cfb: &Cfb, src: &dyn ImageSource) {
    if let Some(b) = stream(cfb, src, "\u{5}SummaryInformation") {
        let p = property_set(&b);
        for (id, label) in [
            (2, tr!("Titre", "Title")),
            (3, tr!("Sujet", "Subject")),
            (4, tr!("Auteur", "Author")),
            (5, tr!("Mots-clés", "Keywords")),
            (6, tr!("Commentaires", "Comments")),
            (7, tr!("Modèle", "Model")),
            (8, tr!("Dernier auteur", "Last author")),
            (9, tr!("Révision", "Revision")),
            (12, tr!("Créé", "Created")),
            (13, tr!("Modifié", "Modified")),
            (11, tr!("Dernière impression", "Last printed")),
            (10, tr!("Temps d'édition", "Editing time")),
            (14, "Pages"),
            (15, tr!("Mots", "Words")),
            (18, "Application"),
        ] {
            if let Some(v) = p.get(&id) {
                doc.prop(label, v.clone());
            }
        }
    }
    if let Some(b) = stream(cfb, src, "\u{5}DocumentSummaryInformation") {
        let p = property_set(&b);
        for (id, label) in [(15, tr!("Société", "Company")), (14, tr!("Responsable", "Manager")), (2, tr!("Catégorie", "Category"))] {
            if let Some(v) = p.get(&id) {
                doc.prop(label, v.clone());
            }
        }
    }
}

// --------------------------------------------------------------------- Word

/// Texte d'un document Word 97-2003 en blocs : paragraphes et tableaux, les
/// codes de champ retirés (seul leur résultat reste).
fn word_blocks(chars: &[char]) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut cur = String::new();
    let mut cells: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cell_end = false;
    // Champs imbriqués : vrai tant qu'on est dans le code (avant le séparateur).
    let mut fields: Vec<bool> = Vec::new();
    let flush_table = |rows: &mut Vec<Vec<String>>, blocks: &mut Vec<Block>| {
        if !rows.is_empty() {
            blocks.push(Block::Table(std::mem::take(rows)));
        }
    };
    for &c in chars {
        match c {
            '\u{13}' => {
                fields.push(true);
                continue;
            }
            '\u{14}' => {
                if let Some(f) = fields.last_mut() {
                    *f = false;
                }
                continue;
            }
            '\u{15}' => {
                fields.pop();
                continue;
            }
            _ if fields.last() == Some(&true) => continue,
            _ => {}
        }
        match c {
            '\r' => {
                if !cells.is_empty() {
                    cur.push('\n');
                } else {
                    flush_table(&mut rows, &mut blocks);
                    blocks.push(Block::Para { text: std::mem::take(&mut cur), style: Style::Normal });
                }
                cell_end = false;
            }
            '\u{7}' => {
                if cur.is_empty() && cell_end {
                    rows.push(std::mem::take(&mut cells));
                    cell_end = false;
                } else {
                    cells.push(std::mem::take(&mut cur));
                    cell_end = true;
                }
            }
            '\u{b}' | '\u{c}' | '\u{e}' => {
                cur.push('\n');
                cell_end = false;
            }
            '\u{1e}' => cur.push('‑'),
            '\u{1f}' | '\u{1}' | '\u{2}' | '\u{3}' | '\u{4}' | '\u{5}' | '\u{8}' => {}
            '\u{a0}' => cur.push(' '),
            c if (c as u32) < 0x20 && c != '\t' => {}
            c => {
                cur.push(c);
                cell_end = false;
            }
        }
    }
    if !cells.is_empty() {
        rows.push(cells);
    }
    flush_table(&mut rows, &mut blocks);
    if !cur.is_empty() {
        blocks.push(Block::Para { text: cur, style: Style::Normal });
    }
    blocks
}

fn doc_file(cfb: &Cfb, src: &dyn ImageSource, wd: &[u8]) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Document Word 97-2003 (DOC)", "Word 97-2003 document (DOC)").into(), ..Default::default() };
    if le16(wd, 0) != 0xA5EC {
        return Err(tr!("flux WordDocument sans en-tête Word", "WordDocument stream without a Word header").into());
    }
    let nfib = le16(wd, 2);
    let flags = le16(wd, 0x0A);
    if flags & 0x0100 != 0 {
        doc.notes.push(tr!("Document protégé par mot de passe : son texte est chiffré et ne peut pas être affiché.", "Password-protected document: its text is encrypted and cannot be displayed.").into());
        return Ok(doc);
    }
    let chars: Vec<char>;
    let ccp: Vec<usize>;
    if nfib < 101 {
        // Word 6 et 95 : texte 8 bits d'un seul tenant.
        doc.kind = "Document Word 6/95 (DOC)".into();
        let (fc_min, fc_mac) = (le32(wd, 0x18) as usize, le32(wd, 0x1C) as usize);
        let bytes = wd.get(fc_min..fc_mac.min(wd.len())).unwrap_or(&[]);
        chars = cp1252(bytes).chars().collect();
        ccp = vec![le32(wd, 0x34) as usize];
    } else {
        let table_name = if flags & 0x0200 != 0 { "1Table" } else { "0Table" };
        let table = stream(cfb, src, table_name).ok_or(tr!("flux de tables absent", "table stream missing"))?;
        // FIB : base (32 octets), puis tableaux de mots, d'entiers longs, de paires (fc, lcb).
        let csw = le16(wd, 32) as usize;
        let lw = 34 + csw * 2 + 2;
        let cslw = le16(wd, 34 + csw * 2) as usize;
        let fclcb = lw + cslw * 4 + 2;
        // ccpText, ccpFtn, ccpHdd, ccpMcr, ccpAtn, ccpEdn, ccpTxbx, ccpHdrTxbx.
        ccp = (3..11).map(|i| le32(wd, lw + i * 4) as usize).collect();
        let (fc_clx, lcb_clx) = (le32(wd, fclcb + 33 * 8) as usize, le32(wd, fclcb + 33 * 8 + 4) as usize);
        let clx = table.get(fc_clx..fc_clx.saturating_add(lcb_clx).min(table.len())).unwrap_or(&[]);
        // Clx : propriétés (0x01) à sauter, puis la table des pièces (0x02).
        let mut p = 0;
        while clx.get(p) == Some(&1) {
            p += 3 + le16(clx, p + 1) as usize;
        }
        if clx.get(p) != Some(&2) {
            return Err(tr!("table des pièces introuvable", "piece table not found").into());
        }
        let plc = clx.get(p + 5..p + 5 + le32(clx, p + 1) as usize).unwrap_or(&[]);
        let n = plc.len().saturating_sub(4) / 12;
        let mut text = String::new();
        for i in 0..n {
            let (cp0, cp1) = (le32(plc, i * 4) as usize, le32(plc, (i + 1) * 4) as usize);
            let pcd = (n + 1) * 4 + i * 8;
            let fc = le32(plc, pcd + 2);
            let count = cp1.saturating_sub(cp0).min(STREAM_LIMIT);
            if fc & 0x4000_0000 != 0 {
                let at = ((fc & !0x4000_0000) / 2) as usize;
                text.push_str(&cp1252(wd.get(at..(at + count).min(wd.len())).unwrap_or(&[])));
            } else {
                let at = fc as usize;
                text.push_str(&utf16le(wd.get(at..(at + count * 2).min(wd.len())).unwrap_or(&[])));
            }
        }
        chars = text.chars().collect();
    }
    // Les histoires se suivent : corps, notes de bas de page, en-têtes, (macros), commentaires, notes de fin, zones de texte.
    let titles =
        ["Document", tr!("Notes de bas de page", "Footnotes"), tr!("En-têtes et pieds de page", "Headers and footers"), "", tr!("Commentaires", "Comments"), tr!("Notes de fin", "Endnotes"), tr!("Zones de texte", "Text boxes"), tr!("Zones de texte des en-têtes", "Header text boxes")];
    let mut at = 0usize;
    for (i, &n) in ccp.iter().enumerate() {
        let end = (at + n).min(chars.len());
        if n > 0 && !titles[i].is_empty() && at < end {
            let mut part = Part::text(titles[i]);
            part.blocks = word_blocks(&chars[at..end]);
            if i > 0 {
                part.blocks.retain(|b| !matches!(b, Block::Para { text, .. } if text.trim().is_empty()));
                // En-têtes : un par type de page (paire, impaire, première), souvent identiques.
                let mut seen = std::collections::HashSet::new();
                part.blocks.retain(|b| !matches!(b, Block::Para { text, .. } if !seen.insert(text.clone())));
            }
            if i == 0 || !part.is_empty() {
                doc.parts.push(part);
            }
        }
        at = end;
    }
    if doc.parts.is_empty() {
        doc.parts.push(Part::text("Document"));
    }
    Ok(doc)
}

// -------------------------------------------------------------------- Excel

/// Enregistrements BIFF : (type, données), avec la position de chacun.
fn records(b: &[u8], from: usize) -> impl Iterator<Item = (usize, u16, &[u8])> {
    let mut p = from;
    std::iter::from_fn(move || {
        if p + 4 > b.len() {
            return None;
        }
        let (kind, len) = (le16(b, p), le16(b, p + 2) as usize);
        let at = p;
        let data = b.get(p + 4..(p + 4 + len).min(b.len()))?;
        p += 4 + len;
        Some((at, kind, data))
    })
}

/// Chaîne Unicode BIFF8 qui peut se poursuivre dans des enregistrements
/// CONTINUE : chacun recommence par un octet d'options pour les caractères.
struct Pieces<'a> {
    parts: Vec<&'a [u8]>,
    i: usize,
    p: usize,
}

impl Pieces<'_> {
    fn ensure(&mut self) -> bool {
        while self.i < self.parts.len() && self.p >= self.parts[self.i].len() {
            self.i += 1;
            self.p = 0;
        }
        self.i < self.parts.len()
    }
    fn byte(&mut self) -> Option<u8> {
        if !self.ensure() {
            return None;
        }
        let b = self.parts[self.i][self.p];
        self.p += 1;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes([self.byte()?, self.byte()?, self.byte()?, self.byte()?]))
    }
    fn skip(&mut self, mut n: usize) {
        while n > 0 && self.ensure() {
            let take = n.min(self.parts[self.i].len() - self.p);
            self.p += take;
            n -= take;
        }
    }
    /// Chaîne : longueur sur 16 bits, options, caractères (8 ou 16 bits), puis
    /// suffixes (mise en forme, phonétique). Quand les caractères passent dans
    /// la pièce suivante, celle-ci recommence par un octet d'options.
    fn string(&mut self) -> Option<String> {
        let cch = self.u16()? as usize;
        let mut flags = self.byte()?;
        let runs = if flags & 0x08 != 0 { self.u16()? as usize } else { 0 };
        let ext = if flags & 0x04 != 0 { self.u32()? as usize } else { 0 };
        let mut part = self.i;
        let mut out = String::with_capacity(cch);
        let mut left = cch;
        while left > 0 {
            if !self.ensure() {
                break;
            }
            if self.i != part {
                part = self.i;
                flags = self.byte()?;
                if !self.ensure() {
                    break;
                }
            }
            let avail = self.parts[self.i].len() - self.p;
            let n = if flags & 1 != 0 { left.min(avail / 2) } else { left.min(avail) };
            if n == 0 {
                // Octet isolé en fin de pièce : ignoré.
                self.p = self.parts[self.i].len();
                continue;
            }
            for _ in 0..n {
                if flags & 1 != 0 {
                    let u = self.u16()?;
                    out.push(char::from_u32(u as u32).unwrap_or('\u{FFFD}'));
                } else {
                    let c = self.byte()?;
                    out.push_str(&cp1252(&[c]));
                }
            }
            left -= n;
        }
        self.skip(runs * 4 + ext);
        Some(out)
    }
}

/// Chaîne isolée (LABEL, STRING, nom de feuille BIFF8).
fn xl_string(b: &[u8], len16: bool) -> String {
    let (cch, mut p) = if len16 { (le16(b, 0) as usize, 2) } else { (*b.first().unwrap_or(&0) as usize, 1) };
    let flags = *b.get(p).unwrap_or(&0);
    p += 1;
    if flags & 1 != 0 {
        utf16le(b.get(p..p + cch * 2).unwrap_or(&[]))
    } else {
        cp1252(b.get(p..p + cch).unwrap_or(&[]))
    }
}

/// Nombre « RK » : entier ou flottant tronqué, éventuellement divisé par 100.
fn rk(v: u32) -> f64 {
    let n = if v & 2 != 0 { ((v as i32) >> 2) as f64 } else { f64::from_bits(((v & 0xFFFF_FFFC) as u64) << 32) };
    if v & 1 != 0 {
        n / 100.0
    } else {
        n
    }
}

fn xls(book: &[u8]) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Classeur Excel 97-2003 (XLS)", "Excel 97-2003 workbook (XLS)").into(), ..Default::default() };
    let mut sheets: Vec<(usize, String, bool)> = Vec::new();
    let mut sst: Vec<String> = Vec::new();
    let mut formats: HashMap<u16, String> = HashMap::new();
    let mut xf_formats: Vec<u16> = Vec::new();
    let mut date1904 = false;
    let mut biff8 = true;
    let all: Vec<(usize, u16, &[u8])> = records(book, 0).collect();
    let mut i = 0;
    while i < all.len() {
        let (_, kind, data) = all[i];
        match kind {
            0x0809 => {
                biff8 = le16(data, 0) == 0x0600;
                if le16(data, 2) != 0x0005 && i > 0 {
                    break; // fin des données globales
                }
            }
            0x002F => {
                doc.notes.push(tr!("Classeur protégé par mot de passe : son contenu est chiffré et ne peut pas être affiché.", "Password-protected workbook: its content is encrypted and cannot be displayed.").into());
                return Ok(doc);
            }
            0x0022 => date1904 = le16(data, 0) == 1,
            0x0085 => {
                let pos = le32(data, 0) as usize;
                let hidden = data.get(4).is_some_and(|&s| s != 0);
                let name = if biff8 {
                    xl_string(&data[6.min(data.len())..], false)
                } else {
                    cp1252(data.get(7..7 + *data.get(6).unwrap_or(&0) as usize).unwrap_or(&[]))
                };
                sheets.push((pos, name, hidden));
            }
            0x041E => {
                let id = le16(data, 0);
                formats.insert(id, if biff8 { xl_string(&data[2.min(data.len())..], true) } else { cp1252(data.get(3..).unwrap_or(&[])) });
            }
            0x00E0 => xf_formats.push(le16(data, 2)),
            0x00FC => {
                let mut parts = vec![&data[8.min(data.len())..]];
                while i + 1 < all.len() && all[i + 1].1 == 0x003C {
                    i += 1;
                    parts.push(all[i].2);
                }
                let total = le32(data, 4) as usize;
                let mut r = Pieces { parts, i: 0, p: 0 };
                for _ in 0..total.min(4 << 20) {
                    match r.string() {
                        Some(s) => sst.push(s),
                        None => break,
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !biff8 {
        doc.kind = tr!("Classeur Excel 5/95 (XLS)", "Excel 5/95 workbook (XLS)").into();
    }
    let is_date = |xf: u16| -> bool {
        let id = xf_formats.get(xf as usize).copied().unwrap_or(0);
        super::is_date_format(id as u32, formats.get(&id).map(String::as_str))
    };
    let value = |v: f64, xf: u16| if is_date(xf) { serial_date(v, date1904) } else { number(v) };
    for (pos, title, hidden) in sheets {
        let mut cells: Vec<(u32, u32, String)> = Vec::new();
        let mut pending: Option<(u32, u32)> = None;
        let mut first = true;
        for (_, kind, d) in records(book, pos) {
            if first {
                first = false;
                if kind != 0x0809 {
                    break;
                }
                if le16(d, 2) != 0x0010 {
                    break; // graphique, macros : pas de cellules
                }
                continue;
            }
            let (row, col, xf) = (le16(d, 0) as u32, le16(d, 2) as u32, le16(d, 4));
            match kind {
                0x000A => break,
                0x00FD => cells.push((row, col, sst.get(le32(d, 6) as usize).cloned().unwrap_or_default())),
                0x0204 => {
                    cells.push((row, col, if biff8 { xl_string(&d[6.min(d.len())..], true) } else { cp1252(d.get(8..8 + le16(d, 6) as usize).unwrap_or(&[])) }))
                }
                0x0203 => cells.push((row, col, value(f64::from_le_bytes(d.get(6..14).and_then(|s| s.try_into().ok()).unwrap_or([0; 8])), xf))),
                0x027E => cells.push((row, col, value(rk(le32(d, 6)), xf))),
                0x00BD => {
                    let last = le16(d, d.len().saturating_sub(2)) as u32;
                    for (k, c) in (col..=last).enumerate() {
                        let at = 4 + k * 6;
                        if at + 6 > d.len().saturating_sub(2) {
                            break;
                        }
                        cells.push((row, c, value(rk(le32(d, at + 2)), le16(d, at))));
                    }
                }
                0x0006 => {
                    let res = d.get(6..14).unwrap_or(&[0; 8]);
                    if res.len() == 8 && res[6] == 0xFF && res[7] == 0xFF {
                        match res[0] {
                            0 => pending = Some((row, col)),
                            1 => cells.push((row, col, if res[2] != 0 { "VRAI" } else { "FAUX" }.into())),
                            2 => cells.push((row, col, "#ERREUR".into())),
                            _ => {}
                        }
                    } else if res.len() == 8 {
                        cells.push((row, col, value(f64::from_le_bytes(res.try_into().unwrap_or([0; 8])), xf)));
                    }
                }
                0x0207 => {
                    if let Some((r, c)) = pending.take() {
                        cells.push((r, c, if biff8 { xl_string(d, true) } else { cp1252(d.get(2..).unwrap_or(&[])) }));
                    }
                }
                0x0205 => {
                    let (v, err) = (*d.get(6).unwrap_or(&0), *d.get(7).unwrap_or(&0));
                    cells.push((
                        row,
                        col,
                        if err != 0 {
                            "#ERREUR".into()
                        } else if v != 0 {
                            "VRAI".into()
                        } else {
                            "FAUX".into()
                        },
                    ));
                }
                _ => {}
            }
        }
        let (rows, r0, c0) = grid(cells, &mut doc.notes, &title);
        doc.parts.push(Part { title, kind: PartKind::Sheet { first_row: r0, first_col: c0 }, blocks: vec![Block::Table(rows)], hidden });
    }
    let hidden = doc.parts.iter().filter(|p| p.hidden).count();
    if hidden > 0 {
        doc.notes.push(trf!("{hidden} feuille(s) masquée(s) dans le classeur : elles sont affichées ici, marquées comme telles.", "{hidden} hidden sheet(s) in the workbook: they are shown here, marked as such."));
    }
    Ok(doc)
}

// --------------------------------------------------------------- PowerPoint

/// En-tête d'enregistrement PowerPoint : (conteneur ?, instance, type, longueur).
fn rec(b: &[u8], p: usize) -> Option<(bool, u16, u16, usize)> {
    if p + 8 > b.len() {
        return None;
    }
    let vi = le16(b, p);
    Some((vi & 0xF == 0xF, vi >> 4, le16(b, p + 2), le32(b, p + 4) as usize))
}

/// Textes trouvés dans un enregistrement et tous ses descendants, dans l'ordre.
/// Chaque texte porte le type de zone annoncé avant lui (0 : titre, 6 : titre centré).
fn texts(b: &[u8], start: usize, end: usize, out: &mut Vec<(u32, String)>, depth: usize) {
    let mut p = start;
    let mut kind = 4u32;
    while let Some((container, _, t, len)) = rec(b, p) {
        if p + 8 + len > end || depth > 32 {
            break;
        }
        let body = &b[p + 8..p + 8 + len];
        match t {
            0x0F9F => kind = le32(body, 0),
            0x0FA0 => out.push((kind, utf16le(body))),
            0x0FA8 => out.push((kind, cp1252(body))),
            _ if container => texts(b, p + 8, p + 8 + len, out, depth + 1),
            _ => {}
        }
        p += 8 + len;
    }
}

/// Répertoire de persistance : identifiant → position dans le flux. Les
/// éditions sont suivies de la plus récente à la plus ancienne ; la plus
/// récente l'emporte. Rend aussi l'identifiant du conteneur Document.
fn persist_dir(ppt: &[u8], current: usize) -> (HashMap<u32, usize>, Option<u32>) {
    let mut dir = HashMap::new();
    let mut doc_ref = None;
    let mut edit = current;
    let mut seen = std::collections::HashSet::new();
    // UserEditAtom : dernière diapositive (0), version (4), édition précédente (8),
    // répertoire de persistance (12), document (16).
    while let Some((_, _, 0x0FF5, _)) = rec(ppt, edit) {
        if !seen.insert(edit) {
            break;
        }
        let ue = &ppt[edit + 8..];
        doc_ref = doc_ref.or(Some(le32(ue, 16)));
        let (last, pdir) = (le32(ue, 8) as usize, le32(ue, 12) as usize);
        if let Some((_, _, 0x1772, len)) = rec(ppt, pdir) {
            let body = &ppt[pdir + 8..(pdir + 8 + len).min(ppt.len())];
            let mut q = 0;
            while q + 4 <= body.len() {
                let head = le32(body, q);
                let (first, count) = (head & 0xFFFFF, (head >> 20) as usize);
                for k in 0..count {
                    let off = le32(body, q + 4 + k * 4) as usize;
                    dir.entry(first + k as u32).or_insert(off);
                }
                q += 4 + count * 4;
            }
        }
        if last == 0 {
            break;
        }
        edit = last;
    }
    (dir, doc_ref)
}

/// Une diapositive de la liste : persistance, identifiant, texte du plan.
struct SlideRef {
    persist: u32,
    id: u32,
    outline: Vec<(u32, String)>,
}

fn ppt_file(cfb: &Cfb, src: &dyn ImageSource, ppt: &[u8]) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Présentation PowerPoint 97-2003 (PPT)", "PowerPoint 97-2003 presentation (PPT)").into(), ..Default::default() };
    let current = stream(cfb, src, "Current User").unwrap_or_default();
    // CurrentUserAtom : taille (8), jeton (12), position de l'édition courante (16).
    if le32(&current, 12) == 0xF3D1_C4DF {
        doc.notes.push(tr!("Présentation protégée par mot de passe : son contenu est chiffré et ne peut pas être affiché.", "Password-protected presentation: its content is encrypted and cannot be displayed.").into());
        return Ok(doc);
    }
    let (dir, doc_ref) = persist_dir(ppt, le32(&current, 16) as usize);
    // Document → listes avec texte : diapositives (instance 0) et notes (instance 2).
    let mut slides: Vec<SlideRef> = Vec::new();
    let mut notes_refs: Vec<u32> = Vec::new();
    if let Some(&doc_at) = doc_ref.and_then(|r| dir.get(&r)) {
        if let Some((true, _, 0x03E8, len)) = rec(ppt, doc_at) {
            let mut p = doc_at + 8;
            let end = (doc_at + 8 + len).min(ppt.len());
            while let Some((_, inst, t, l)) = rec(ppt, p) {
                if p + 8 + l > end {
                    break;
                }
                if t == 0x0FF0 {
                    let mut q = p + 8;
                    let qend = p + 8 + l;
                    let mut kind = 4u32;
                    while let Some((_, _, tt, ll)) = rec(ppt, q) {
                        if q + 8 + ll > qend {
                            break;
                        }
                        let body = &ppt[q + 8..q + 8 + ll];
                        match (inst, tt) {
                            // SlidePersistAtom : persistance (0), …, identifiant de la diapositive (12).
                            (0, 0x03F3) => slides.push(SlideRef { persist: le32(body, 0), id: le32(body, 12), outline: Vec::new() }),
                            (2, 0x03F3) => notes_refs.push(le32(body, 0)),
                            (0, 0x0F9F) => kind = le32(body, 0),
                            (0, 0x0FA0 | 0x0FA8) => {
                                let text = if tt == 0x0FA0 { utf16le(body) } else { cp1252(body) };
                                if let Some(s) = slides.last_mut() {
                                    s.outline.push((kind, text));
                                }
                            }
                            _ => {}
                        }
                        q += 8 + ll;
                    }
                }
                p += 8 + l;
            }
        }
    }
    let to_blocks = |items: &[(u32, String)], note: bool| -> Vec<Block> {
        let mut out: Vec<Block> = Vec::new();
        for (kind, text) in items {
            // Dans des notes, seul le corps compte : ni numéro de page, ni en-tête.
            if note && !matches!(kind, 1 | 2 | 5 | 7 | 8) {
                continue;
            }
            for line in text.split(['\r', '\u{b}']) {
                if line.trim().is_empty() || out.iter().any(|b| matches!(b, Block::Para { text: t, .. } if t == line)) {
                    continue;
                }
                let style = if note {
                    Style::Note
                } else if matches!(kind, 0 | 6) {
                    Style::Heading(2)
                } else {
                    Style::Normal
                };
                out.push(Block::Para { text: line.to_string(), style });
            }
        }
        out
    };
    if slides.is_empty() {
        // Repli : tout le texte du flux, regroupé par diapositive rencontrée.
        doc.notes.push(tr!("Structure de la présentation illisible : textes regroupés dans l'ordre du fichier.", "Unreadable presentation structure: texts grouped in file order.").into());
        let mut p = 0;
        let mut n = 0;
        while let Some((container, _, t, len)) = rec(ppt, p) {
            if p + 8 + len > ppt.len() {
                break;
            }
            if container && t == 0x03EE {
                let mut items = Vec::new();
                texts(ppt, p + 8, p + 8 + len, &mut items, 0);
                n += 1;
                doc.parts.push(Part { title: trf!("Diapositive {n}", "Slide {n}"), kind: PartKind::Slide, blocks: to_blocks(&items, false), hidden: false });
            }
            p += 8 + len;
        }
        return Ok(doc);
    }
    // Notes : le NotesAtom désigne sa diapositive par l'identifiant de celle-ci.
    let mut notes_by_slide: HashMap<u32, Vec<(u32, String)>> = HashMap::new();
    for persist in notes_refs {
        let Some(&at) = dir.get(&persist) else { continue };
        if let Some((true, _, 0x03F0, len)) = rec(ppt, at) {
            let slide_id = match rec(ppt, at + 8) {
                Some((_, _, 0x03F1, _)) => le32(ppt, at + 16),
                _ => 0,
            };
            let mut items = Vec::new();
            texts(ppt, at + 8, (at + 8 + len).min(ppt.len()), &mut items, 0);
            notes_by_slide.entry(slide_id).or_default().extend(items);
        }
    }
    for (n, s) in slides.iter().enumerate() {
        let mut items = s.outline.clone();
        let mut hidden = false;
        if let Some(&at) = dir.get(&s.persist) {
            if let Some((true, _, 0x03EE, len)) = rec(ppt, at) {
                let end = (at + 8 + len).min(ppt.len());
                texts(ppt, at + 8, end, &mut items, 0);
                // SSSlideInfoAtom : drapeaux à l'octet 10, bit 2 « masquée ».
                let mut p = at + 8;
                while let Some((_, _, t, l)) = rec(ppt, p) {
                    if p + 8 + l > end {
                        break;
                    }
                    if t == 0x03F9 && l >= 12 {
                        hidden = le16(ppt, p + 8 + 10) & 0x0004 != 0;
                    }
                    p += 8 + l;
                }
            }
        }
        let mut blocks = to_blocks(&items, false);
        if let Some(note) = notes_by_slide.remove(&s.id) {
            let nb = to_blocks(&note, true);
            if !nb.is_empty() {
                blocks.push(Block::Para { text: tr!("Notes du présentateur", "Speaker notes").into(), style: Style::Heading(3) });
                blocks.extend(nb);
            }
        }
        doc.parts.push(Part { title: trf!("Diapositive {}", "Slide {}", n + 1), kind: PartKind::Slide, blocks, hidden });
    }
    let hidden = doc.parts.iter().filter(|p| p.hidden).count();
    if hidden > 0 {
        doc.notes.push(trf!("{hidden} diapositive(s) masquée(s) : affichée(s) ici, marquée(s) comme telle(s).", "{hidden} hidden slide(s): shown here, marked as such."));
    }
    Ok(doc)
}

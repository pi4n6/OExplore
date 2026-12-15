//! Documents bureautiques : texte, tableaux, feuilles de calcul, diapositives
//! et propriétés, pour l'affichage.
//!
//! Formats : Word, Excel et PowerPoint en OOXML (DOCX, XLSX, PPTX, avec leurs
//! variantes à macros et modèles) et en 97-2003 (DOC, XLS, PPT) ; OpenDocument
//! de LibreOffice et OpenOffice (ODT, ODS, ODP, ODG) ; RTF.
//!
//! Rien n'est exécuté : ni macro, ni champ, ni lien externe, ni objet OLE.
//! Le contenu est lu comme une structure de données, et seul le texte en est
//! tiré, avec ce qu'il faut de forme pour rester lisible (titres, listes,
//! tableaux). Ce qui intéresse l'enquête est montré à part : propriétés
//! (auteurs, dates, révisions), commentaires, feuilles et diapositives
//! masquées, texte supprimé gardé par le suivi des modifications.

mod binary;
mod odf;
mod ooxml;
mod rtf;
pub mod xml;

use crate::container::{zip, Cfb};
use crate::source::MemSource;

/// Au plus, ce qui est lu d'une partie XML d'un document (décompressée).
const PART_LIMIT: u64 = 64 << 20;
/// Lignes et colonnes gardées par feuille de calcul.
pub const MAX_ROWS: usize = 20_000;
pub const MAX_COLS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Normal,
    Title,
    /// Titre de niveau 1 à 6.
    Heading(u8),
    /// Élément de liste, de niveau 0 et plus.
    List(u8),
    /// Note, commentaire, notes du présentateur : en retrait.
    Note,
}

#[derive(Clone, Debug)]
pub enum Block {
    Para {
        text: String,
        style: Style,
    },
    /// Lignes, puis cellules ; une cellule peut contenir des retours à la ligne.
    Table(Vec<Vec<String>>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartKind {
    /// Texte suivi (corps, notes, commentaires).
    Text,
    /// Feuille de calcul : un seul tableau, dont la première ligne et la
    /// première colonne sont celles indiquées (à partir de 0).
    Sheet {
        first_row: u32,
        first_col: u32,
    },
    Slide,
}

#[derive(Clone, Debug)]
pub struct Part {
    pub title: String,
    pub kind: PartKind,
    pub blocks: Vec<Block>,
    /// Partie masquée dans le document (feuille, diapositive).
    pub hidden: bool,
}

impl Part {
    pub fn text(title: impl Into<String>) -> Part {
        Part { title: title.into(), kind: PartKind::Text, blocks: Vec::new(), hidden: false }
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.iter().all(|b| match b {
            Block::Para { text, .. } => text.trim().is_empty(),
            Block::Table(rows) => rows.iter().all(|r| r.iter().all(|c| c.trim().is_empty())),
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct Document {
    /// Format reconnu, en clair : « Word (DOCX) », « Classeur Excel 97-2003 (XLS) »…
    pub kind: String,
    /// Propriétés : titre, auteur, dernier auteur, dates, application…
    pub props: Vec<(String, String)>,
    pub parts: Vec<Part>,
    /// Ce qui n'a pas pu être lu, ce qui a été tronqué, ce qui mérite attention.
    pub notes: Vec<String>,
}

impl Document {
    fn prop(&mut self, k: &str, v: impl Into<String>) {
        let v = v.into();
        let v = v.trim();
        if !v.is_empty() && !self.props.iter().any(|(a, b)| a == k && b == v) {
            self.props.push((k.to_string(), v.to_string()));
        }
    }

    /// Tout le texte, une ligne par paragraphe, cellules séparées par des tabulations.
    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for p in &self.parts {
            out.push_str(&format!("== {} ==\n", p.title));
            for b in &p.blocks {
                match b {
                    Block::Para { text, .. } => {
                        out.push_str(text);
                        out.push('\n');
                    }
                    Block::Table(rows) => {
                        for r in rows {
                            out.push_str(&r.join("\t"));
                            out.push('\n');
                        }
                    }
                }
            }
            out.push('\n');
        }
        out
    }
}

/// Lit un document bureautique dont on a tous les octets. Le format est
/// reconnu au contenu ; l'extension ne sert qu'à départager.
pub fn open(bytes: &[u8], ext: &str) -> Result<Document, String> {
    let data: std::sync::Arc<[u8]> = std::sync::Arc::from(bytes);
    let src = MemSource(data.clone());
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
            let archive = zip::open(&src)?;
            let read = |name: &str| -> Option<Vec<u8>> {
                let e = archive.find(name)?;
                archive.read(&src, e, PART_LIMIT).ok()
            };
            if archive.find("word/document.xml").is_some() {
                ooxml::docx(&archive, &read)
            } else if archive.find("xl/workbook.xml").is_some() {
                ooxml::xlsx(&archive, &read)
            } else if archive.find("ppt/presentation.xml").is_some() {
                ooxml::pptx(&archive, &read)
            } else if archive.find("content.xml").is_some() {
                odf::open(&read)
            } else {
                let _ = ext;
                Err(tr!("archive ZIP sans document bureautique reconnu", "ZIP archive without a recognized office document").into())
            }
        } else if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            let cfb = Cfb::open(&src)?;
            binary::open(&cfb, &src)
        } else if bytes.starts_with(b"{\\rtf") {
            Ok(rtf::open(bytes))
        } else {
            Err(tr!("format de document non reconnu", "document format not recognized").into())
        }
    }))
    .unwrap_or_else(|_| Err(tr!("structure incohérente : la lecture a été interrompue", "inconsistent structure: reading was interrupted").into()))
}

// ------------------------------------------------------------ outils communs

/// Windows-1252 : la page de code des documents Office d'Europe occidentale.
pub(crate) fn cp1252(b: &[u8]) -> String {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™',
        'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
    ];
    b.iter().map(|&c| if (0x80..0xA0).contains(&c) { HIGH[(c - 0x80) as usize] } else { c as char }).collect()
}

/// Nombre affiché sans zéros inutiles : 3 → « 3 », 2.50 → « 2,5 ».
pub(crate) fn number(v: f64) -> String {
    if !v.is_finite() {
        return v.to_string();
    }
    if v.fract() == 0.0 && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    let s = format!("{:.10}", v);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    s.replace('.', ",")
}

/// Date de tableur (jours depuis le 30/12/1899, ou depuis 1904) en clair.
pub(crate) fn serial_date(v: f64, date1904: bool) -> String {
    let days = v.floor() as i64 + if date1904 { 1462 } else { 0 };
    let secs = ((v - v.floor()) * 86_400.0).round() as i64;
    // Le 30/12/1899 est le jour -25 569 depuis 1970.
    let t = (days - 25_569) * 86_400 + secs;
    // Découpé ci-dessous, et indexé : toujours en ISO 8601.
    let s = crate::catalog::fmt_time_iso(t);
    if secs == 0 {
        s[..10].to_string()
    } else if days == 0 {
        s[11..].to_string()
    } else {
        s
    }
}

/// Format de nombre qui affiche une date ou une heure.
pub(crate) fn is_date_format(id: u32, code: Option<&str>) -> bool {
    if (14..=22).contains(&id) || (45..=47).contains(&id) || (27..=36).contains(&id) || (50..=58).contains(&id) {
        return true;
    }
    let Some(code) = code else { return false };
    if code.eq_ignore_ascii_case("general") || code == "@" {
        return false;
    }
    // Hors texte entre guillemets et crochets ([Red], [$-40C]) : y a-t-il d, m, y, h, s ?
    // (Les codes sont toujours écrits avec les lettres anglaises, quelle que soit la langue.)
    let mut quoted = false;
    let mut bracket = false;
    for c in code.chars() {
        match c {
            '"' => quoted = !quoted,
            '[' if !quoted => bracket = true,
            ']' if !quoted => bracket = false,
            _ if quoted || bracket => {}
            'd' | 'D' | 'm' | 'M' | 'y' | 'Y' | 'h' | 'H' | 's' | 'S' => return !code.contains('0') || code.contains("yy"),
            _ => {}
        }
    }
    false
}

/// « AB12 » → (ligne 11, colonne 27), à partir de 0.
pub(crate) fn cell_ref(r: &str) -> Option<(u32, u32)> {
    let letters: String = r.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    let digits = &r[letters.len()..];
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    let col = letters.chars().fold(0u32, |v, c| v * 26 + (c.to_ascii_uppercase() as u32 - 'A' as u32 + 1)) - 1;
    let row: u32 = digits.parse().ok()?;
    Some((row.checked_sub(1)?, col))
}

/// Nom de colonne de tableur : 0 → « A », 27 → « AB ».
pub fn column_name(mut c: u32) -> String {
    let mut s = Vec::new();
    loop {
        s.push((b'A' + (c % 26) as u8) as char);
        if c < 26 {
            break;
        }
        c = c / 26 - 1;
    }
    s.iter().rev().collect()
}

/// Grille de cellules creuse → tableau dense, borné, sans lignes et colonnes
/// vides en bordure. Rend aussi la position de la première cellule.
pub(crate) fn grid(cells: Vec<(u32, u32, String)>, notes: &mut Vec<String>, sheet: &str) -> (Vec<Vec<String>>, u32, u32) {
    let cells: Vec<_> = cells.into_iter().filter(|c| !c.2.is_empty()).collect();
    if cells.is_empty() {
        return (Vec::new(), 0, 0);
    }
    let r0 = cells.iter().map(|c| c.0).min().unwrap_or(0);
    let c0 = cells.iter().map(|c| c.1).min().unwrap_or(0);
    let r1 = cells.iter().map(|c| c.0).max().unwrap_or(0);
    let c1 = cells.iter().map(|c| c.1).max().unwrap_or(0);
    let rows = ((r1 - r0) as usize + 1).min(MAX_ROWS);
    let cols = ((c1 - c0) as usize + 1).min(MAX_COLS);
    if (r1 - r0) as usize + 1 > MAX_ROWS || (c1 - c0) as usize + 1 > MAX_COLS {
        notes.push(trf!("Feuille « {sheet} » : seules les {rows} premières lignes et {cols} premières colonnes sont affichées.", "Sheet “{sheet}”: only the first {rows} rows and {cols} columns are shown."));
    }
    let mut out = vec![vec![String::new(); cols]; rows];
    for (r, c, v) in cells {
        if let Some(cell) = out.get_mut((r - r0) as usize).and_then(|row| row.get_mut((c - c0) as usize)) {
            *cell = v;
        }
    }
    (out, r0, c0)
}

/// Date ISO 8601 (« 2024-03-01T10:22:00Z ») en clair, telle quelle sinon.
pub(crate) fn iso_date(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 19 && s.as_bytes().get(10) == Some(&b'T') {
        let tz = &s[19..];
        let tz = tz.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
        let tz = if tz == "Z" || tz.is_empty() {
            if tz == "Z" {
                " UTC".to_string()
            } else {
                String::new()
            }
        } else {
            format!(" {tz}")
        };
        return format!("{} {}{tz}", &s[..10], &s[11..19]);
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outils() {
        assert_eq!(cell_ref("A1"), Some((0, 0)));
        assert_eq!(cell_ref("AB12"), Some((11, 27)));
        assert_eq!(column_name(0), "A");
        assert_eq!(column_name(27), "AB");
        assert_eq!(column_name(701), "ZZ");
        assert_eq!(number(3.0), "3");
        assert_eq!(number(2.5), "2,5");
        assert_eq!(serial_date(45000.0, false), "2023-03-15");
        assert_eq!(serial_date(45000.5, false), "2023-03-15 12:00:00");
        assert!(is_date_format(14, None));
        assert!(is_date_format(164, Some("dd/mm/yyyy")));
        assert!(!is_date_format(164, Some("0.00\" m\"")));
        assert!(!is_date_format(164, Some("#,##0.00 [$€-40C]")));
        assert_eq!(iso_date("2024-03-01T10:22:00Z"), "2024-03-01 10:22:00 UTC");
        assert_eq!(cp1252(b"caf\xE9 \x80"), "café €");
    }
}

//! OpenDocument (LibreOffice, OpenOffice) : texte (ODT), classeur (ODS),
//! présentation (ODP), dessin (ODG). Tout le contenu est dans content.xml,
//! les propriétés dans meta.xml.

use super::xml::{attr, decode, local, Reader, Tok};
use super::{grid, iso_date, number, Block, Document, Part, PartKind, Style, MAX_COLS, MAX_ROWS};

type Read<'a> = dyn Fn(&str) -> Option<Vec<u8>> + 'a;

/// Tableau de texte en cours : lignes, ligne en cours, cellule en cours.
type TextTable = (Vec<Vec<String>>, Vec<String>, String);

fn meta(doc: &mut Document, read: &Read) {
    let Some(x) = read("meta.xml").map(|b| decode(&b)) else { return };
    let mut cur = String::new();
    for t in Reader::new(&x) {
        match t {
            Tok::Start { name, attrs, .. } => {
                cur = name.to_string();
                if local(name) == "document-statistic" {
                    for (k, label) in [("page-count", "Pages"), ("word-count", tr!("Mots", "Words")), ("table-count", tr!("Tableaux", "Tables")), ("image-count", "Images")] {
                        if let Some(v) = attr(attrs, k) {
                            doc.prop(label, v);
                        }
                    }
                }
            }
            Tok::End { .. } => cur.clear(),
            Tok::Text(v) => {
                let label = match cur.as_str() {
                    "dc:title" => tr!("Titre", "Title"),
                    "dc:subject" => tr!("Sujet", "Subject"),
                    "dc:description" => tr!("Commentaires", "Comments"),
                    "meta:keyword" => tr!("Mots-clés", "Keywords"),
                    "meta:initial-creator" => tr!("Auteur", "Author"),
                    "dc:creator" => tr!("Dernier auteur", "Last author"),
                    "meta:creation-date" => tr!("Créé", "Created"),
                    "dc:date" => tr!("Modifié", "Modified"),
                    "meta:print-date" => tr!("Dernière impression", "Last printed"),
                    "meta:printed-by" => tr!("Imprimé par", "Printed by"),
                    "meta:generator" => "Application",
                    "meta:editing-cycles" => tr!("Révision", "Revision"),
                    "meta:editing-duration" => tr!("Temps d'édition", "Editing time"),
                    _ => continue,
                };
                let v = if matches!(cur.as_str(), "meta:creation-date" | "dc:date" | "meta:print-date") {
                    iso_date(&v)
                } else if cur == "meta:editing-duration" {
                    duration(&v)
                } else {
                    v.into_owned()
                };
                doc.prop(label, v);
            }
        }
    }
}

/// Durée ISO 8601 (« P1DT2H30M10S ») en minutes.
fn duration(v: &str) -> String {
    let (mut total, mut num, mut time) = (0f64, String::new(), false);
    for c in v.trim().chars() {
        match c {
            'P' => {}
            'T' => time = true,
            c if c.is_ascii_digit() || c == '.' => num.push(c),
            u => {
                let n: f64 = num.parse().unwrap_or(0.0);
                num.clear();
                total += match (u, time) {
                    ('D', _) => n * 1440.0,
                    ('H', true) => n * 60.0,
                    ('M', true) => n,
                    ('S', true) => n / 60.0,
                    _ => 0.0,
                };
            }
        }
    }
    format!("{} min", total.round() as i64)
}

/// Une feuille de calcul en cours de lecture.
struct Sheet {
    title: String,
    hidden: bool,
    cells: Vec<(u32, u32, String)>,
    row: u32,
    col: u32,
    row_repeat: u32,
    /// Cellule en cours : répétition, valeur typée, texte affiché.
    cell: Option<(u32, String, String)>,
}

pub fn open(read: &Read) -> Result<Document, String> {
    let mime = read("mimetype").map(|b| String::from_utf8_lossy(&b).trim().to_string()).unwrap_or_default();
    let kind = if mime.contains("spreadsheet") {
        tr!("Classeur OpenDocument (ODS)", "OpenDocument spreadsheet (ODS)")
    } else if mime.contains("presentation") {
        tr!("Présentation OpenDocument (ODP)", "OpenDocument presentation (ODP)")
    } else if mime.contains("graphics") {
        tr!("Dessin OpenDocument (ODG)", "OpenDocument drawing (ODG)")
    } else {
        tr!("Texte OpenDocument (ODT)", "OpenDocument text (ODT)")
    };
    let mut doc = Document { kind: kind.into(), ..Default::default() };
    meta(&mut doc, read);
    let x = read("content.xml").map(|b| decode(&b)).ok_or(tr!("content.xml illisible", "unreadable content.xml"))?;
    // Styles automatiques : quelles feuilles sont masquées (table:display="false").
    let mut hidden_styles: Vec<String> = Vec::new();
    let mut style_name = String::new();

    let mut text_part = Part::text("Document");
    let mut slide: Option<Part> = None;
    let mut sheet: Option<Sheet> = None;
    let mut para = String::new();
    let mut para_style = Style::Normal;
    let mut depth_p = 0usize;
    let mut list_level: i32 = -1;
    let mut in_notes = false;
    let mut frame_title = false;
    let mut skip_depth = 0usize;
    // Tableau de texte (hors classeur) : lignes et cellule en cours.
    let mut table: Option<TextTable> = None;
    let mut table_depth = 0usize;
    let push_para = |text: String, style: Style, slide: &mut Option<Part>, text_part: &mut Part, table: &mut Option<TextTable>| {
        if let Some(t) = table.as_mut() {
            if !t.2.is_empty() {
                t.2.push('\n');
            }
            t.2.push_str(&text);
            return;
        }
        let part = slide.as_mut().unwrap_or(text_part);
        if part.kind == PartKind::Slide && text.trim().is_empty() {
            return;
        }
        // Notes : un intertitre avant la première.
        if style == Style::Note && !part.blocks.iter().any(|b| matches!(b, Block::Para { style: Style::Note, .. })) {
            part.blocks.push(Block::Para { text: tr!("Notes du présentateur", "Speaker notes").into(), style: Style::Heading(3) });
        }
        part.blocks.push(Block::Para { text, style });
    };
    for t in Reader::new(&x) {
        if skip_depth > 0 {
            match t {
                Tok::Start { empty: false, .. } => skip_depth += 1,
                Tok::End { .. } => skip_depth -= 1,
                _ => {}
            }
            continue;
        }
        match t {
            Tok::Start { name, attrs, empty } => match name {
                "style:style" => style_name = attr(attrs, "name").unwrap_or_default(),
                "style:table-properties" | "style:drawing-page-properties" => {
                    if attr(attrs, "display").is_some_and(|d| d == "false") || attr(attrs, "visibility").is_some_and(|v| v == "hidden") {
                        hidden_styles.push(style_name.clone());
                    }
                }
                // Modifications suivies, annotations hors texte : lues à part (non montrées ici).
                "text:tracked-changes" | "office:annotation" | "text:sequence-decls" | "draw:image" | "svg:desc" | "svg:title" if !empty => skip_depth = 1,
                "draw:page" => {
                    let n = doc.parts.iter().filter(|p| p.kind == PartKind::Slide).count() + 1;
                    let title = attr(attrs, "name").filter(|t| !t.starts_with("page")).map_or(trf!("Diapositive {n}", "Slide {n}"), |t| trf!("Diapositive {n} — {t}", "Slide {n} — {t}"));
                    let hidden = attr(attrs, "style-name").is_some_and(|s| hidden_styles.contains(&s));
                    slide = Some(Part { title, kind: PartKind::Slide, blocks: Vec::new(), hidden });
                }
                "draw:frame" | "draw:custom-shape"
                    if !empty && attr(attrs, "class").is_some_and(|c| matches!(c.as_str(), "page-number" | "date-time" | "footer" | "header" | "page")) =>
                {
                    skip_depth = 1
                }
                "draw:frame" => frame_title = attr(attrs, "class").is_some_and(|c| c == "title"),
                "presentation:notes" if !empty => in_notes = true,
                "table:table" => {
                    let title = attr(attrs, "name").unwrap_or_default();
                    if doc.kind.contains("ODS") && table_depth == 0 {
                        let hidden = attr(attrs, "style-name").is_some_and(|s| hidden_styles.contains(&s));
                        sheet = Some(Sheet { title, hidden, cells: Vec::new(), row: 0, col: 0, row_repeat: 1, cell: None });
                    } else if table_depth == 0 {
                        table = Some((Vec::new(), Vec::new(), String::new()));
                    }
                    table_depth += 1;
                }
                "table:table-row" if !empty => {
                    if let Some(s) = sheet.as_mut() {
                        s.col = 0;
                        s.row_repeat = attr(attrs, "number-rows-repeated").and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
                    }
                    if let Some(t) = table.as_mut() {
                        t.1.clear();
                    }
                }
                "table:table-cell" | "table:covered-table-cell" => {
                    let repeat: u32 = attr(attrs, "number-columns-repeated").and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
                    if let Some(s) = sheet.as_mut() {
                        // Valeur typée d'abord ; à défaut, le texte affiché.
                        let typed = match attr(attrs, "value-type").as_deref() {
                            Some("float" | "percentage" | "currency") => None,
                            Some("date") => attr(attrs, "date-value").map(|d| iso_date(&d)),
                            Some("boolean") => attr(attrs, "boolean-value").map(|b| if b == "true" { "VRAI".into() } else { "FAUX".into() }),
                            _ => None,
                        };
                        let value = typed.or_else(|| {
                            attr(attrs, "value")
                                .and_then(|v| v.parse::<f64>().ok())
                                .filter(|_| attr(attrs, "value-type").as_deref() == Some("float"))
                                .map(number)
                        });
                        if empty {
                            if let Some(v) = value {
                                for k in 0..repeat.min(MAX_COLS as u32) {
                                    s.cells.push((s.row, s.col + k, v.clone()));
                                }
                            }
                            s.col = s.col.saturating_add(repeat);
                        } else {
                            s.cell = Some((repeat, value.unwrap_or_default(), String::new()));
                        }
                    } else if let Some(t) = table.as_mut() {
                        t.2.clear();
                        if empty {
                            t.1.push(String::new());
                        }
                    }
                }
                "text:h" if !empty => {
                    depth_p += 1;
                    para.clear();
                    para_style = Style::Heading(attr(attrs, "outline-level").and_then(|v| v.parse::<u8>().ok()).unwrap_or(1).clamp(1, 6));
                }
                "text:p" if !empty => {
                    depth_p += 1;
                    para.clear();
                    para_style = if in_notes {
                        Style::Note
                    } else if frame_title && slide.is_some() {
                        Style::Heading(2)
                    } else if list_level >= 0 {
                        Style::List(list_level as u8)
                    } else if attr(attrs, "style-name").is_some_and(|s| s == "Title") {
                        Style::Title
                    } else {
                        Style::Normal
                    };
                }
                "text:list" if !empty => list_level += 1,
                "text:s" => {
                    let n: usize = attr(attrs, "c").and_then(|v| v.parse().ok()).unwrap_or(1);
                    para.push_str(&" ".repeat(n.min(64)));
                }
                "text:tab" => para.push('\t'),
                "text:line-break" => para.push('\n'),
                _ => {}
            },
            Tok::End { name } => match name {
                "text:h" | "text:p" => {
                    depth_p = depth_p.saturating_sub(1);
                    let text = std::mem::take(&mut para);
                    if let Some(s) = sheet.as_mut() {
                        // Le texte affiché l'emporte sur la valeur typée (format, devise).
                        if let Some((_, _, shown)) = s.cell.as_mut() {
                            if !shown.is_empty() {
                                shown.push('\n');
                            }
                            shown.push_str(&text);
                        }
                    } else {
                        push_para(text, para_style, &mut slide, &mut text_part, &mut table);
                    }
                }
                "text:list" => list_level -= 1,
                "draw:frame" => frame_title = false,
                "presentation:notes" => in_notes = false,
                "draw:page" => {
                    if let Some(s) = slide.take() {
                        doc.parts.push(s);
                    }
                }
                "table:table-cell" | "table:covered-table-cell" => {
                    if let Some(s) = sheet.as_mut() {
                        if let Some((repeat, typed, shown)) = s.cell.take() {
                            let v = if shown.trim().is_empty() { typed } else { shown };
                            if !v.is_empty() {
                                for k in 0..repeat.min(MAX_COLS as u32) {
                                    s.cells.push((s.row, s.col + k, v.clone()));
                                }
                            }
                            s.col = s.col.saturating_add(repeat);
                        }
                    } else if let Some(t) = table.as_mut() {
                        let c = std::mem::take(&mut t.2);
                        t.1.push(c);
                    }
                }
                "table:table-row" => {
                    if let Some(s) = sheet.as_mut() {
                        // Ligne répétée : ses cellules non vides le sont aussi (dans la limite affichée).
                        let mine: Vec<(u32, u32, String)> = s.cells.iter().filter(|c| c.0 == s.row).cloned().collect();
                        for k in 1..s.row_repeat.min(MAX_ROWS as u32) {
                            for c in &mine {
                                s.cells.push((s.row + k, c.1, c.2.clone()));
                            }
                        }
                        s.row = s.row.saturating_add(s.row_repeat);
                    }
                    if let Some(t) = table.as_mut() {
                        let r = std::mem::take(&mut t.1);
                        t.0.push(r);
                    }
                }
                "table:table" => {
                    table_depth = table_depth.saturating_sub(1);
                    if table_depth == 0 {
                        if let Some(s) = sheet.take() {
                            let (rows, r0, c0) = grid(s.cells, &mut doc.notes, &s.title);
                            doc.parts.push(Part {
                                title: s.title,
                                kind: PartKind::Sheet { first_row: r0, first_col: c0 },
                                blocks: vec![Block::Table(rows)],
                                hidden: s.hidden,
                            });
                        }
                        if let Some((rows, _, _)) = table.take() {
                            let part = slide.as_mut().unwrap_or(&mut text_part);
                            part.blocks.push(Block::Table(rows));
                        }
                    }
                }
                _ => {}
            },
            Tok::Text(s) if depth_p > 0 => para.push_str(&s),
            _ => {}
        }
    }
    if !text_part.is_empty() {
        doc.parts.insert(0, text_part);
    }
    let hidden = doc.parts.iter().filter(|p| p.hidden).count();
    if hidden > 0 {
        let what = if doc.kind.contains("ODP") { tr!("diapositive", "slide") } else { tr!("feuille", "sheet") };
        doc.notes.push(trf!("{hidden} {what}(s) masquée(s) : affichée(s) ici, marquée(s) comme telle(s).", "{hidden} hidden {what}(s): shown here, marked as such."));
    }
    if x.contains("<text:tracked-changes") {
        doc.notes.push(tr!("Le document garde des modifications suivies (texte inséré ou supprimé) ; seul l'état actuel est montré.", "The document keeps tracked changes (inserted or deleted text); only the current state is shown.").into());
    }
    if read("Basic/script-lc.xml").is_some() || read("Scripts/").is_some() {
        doc.notes.push(tr!("Le document contient des macros (non exécutées).", "The document contains macros (not executed).").into());
    }
    Ok(doc)
}

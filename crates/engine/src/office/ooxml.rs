//! Office Open XML : DOCX, XLSX, PPTX (et leurs variantes à macros, modèles).

use std::collections::HashMap;

use super::xml::{attr, attr_ns, decode, local, Reader, Tok};
use super::{cell_ref, grid, is_date_format, iso_date, number, serial_date, Block, Document, Part, PartKind, Style};
use crate::container::zip::Archive;

type Read<'a> = dyn Fn(&str) -> Option<Vec<u8>> + 'a;

fn text_of(read: &Read, name: &str) -> Option<String> {
    read(name).map(|b| decode(&b))
}

/// Propriétés communes : docProps/core.xml et docProps/app.xml.
fn properties(doc: &mut Document, read: &Read) {
    if let Some(core) = text_of(read, "docProps/core.xml") {
        let mut cur = String::new();
        for t in Reader::new(&core) {
            match t {
                Tok::Start { name, .. } => cur = local(name).to_string(),
                Tok::End { .. } => cur.clear(),
                Tok::Text(v) => {
                    let label = match cur.as_str() {
                        "title" => tr!("Titre", "Title"),
                        "subject" => tr!("Sujet", "Subject"),
                        "creator" => tr!("Auteur", "Author"),
                        "keywords" => tr!("Mots-clés", "Keywords"),
                        "description" => tr!("Commentaires", "Comments"),
                        "lastModifiedBy" => tr!("Dernier auteur", "Last author"),
                        "revision" => tr!("Révision", "Revision"),
                        "created" => tr!("Créé", "Created"),
                        "modified" => tr!("Modifié", "Modified"),
                        "lastPrinted" => tr!("Dernière impression", "Last printed"),
                        "category" => tr!("Catégorie", "Category"),
                        "contentStatus" => tr!("État", "Status"),
                        _ => continue,
                    };
                    let v = if matches!(cur.as_str(), "created" | "modified" | "lastPrinted") { iso_date(&v) } else { v.into_owned() };
                    doc.prop(label, v);
                }
            }
        }
    }
    if let Some(app) = text_of(read, "docProps/app.xml") {
        let mut cur = String::new();
        for t in Reader::new(&app) {
            match t {
                Tok::Start { name, .. } => cur = local(name).to_string(),
                Tok::End { .. } => cur.clear(),
                Tok::Text(v) => {
                    let (label, v) = match cur.as_str() {
                        "Application" => ("Application", v.into_owned()),
                        "AppVersion" => (tr!("Version de l'application", "Application version"), v.into_owned()),
                        "Company" => (tr!("Société", "Company"), v.into_owned()),
                        "Manager" => (tr!("Responsable", "Manager"), v.into_owned()),
                        "Template" => (tr!("Modèle", "Model"), v.into_owned()),
                        "TotalTime" => (tr!("Temps d'édition", "Editing time"), format!("{v} min")),
                        "Pages" => ("Pages", v.into_owned()),
                        "Words" => (tr!("Mots", "Words"), v.into_owned()),
                        "Slides" => (tr!("Diapositives", "Slides"), v.into_owned()),
                        "HiddenSlides" if v.trim() != "0" => (tr!("Diapositives masquées", "Hidden slides"), v.into_owned()),
                        _ => continue,
                    };
                    doc.prop(label, v);
                }
            }
        }
    }
}

/// Relations d'une partie : identifiant → (cible résolue, type).
fn rels(read: &Read, part: &str) -> HashMap<String, (String, String)> {
    let (dir, file) = part.rsplit_once('/').unwrap_or(("", part));
    let path = if dir.is_empty() { format!("_rels/{file}.rels") } else { format!("{dir}/_rels/{file}.rels") };
    let mut out = HashMap::new();
    let Some(x) = text_of(read, &path) else { return out };
    for t in Reader::new(&x) {
        if let Tok::Start { name, attrs, .. } = t {
            if local(name) != "Relationship" || attr(attrs, "TargetMode").is_some_and(|m| m == "External") {
                continue;
            }
            let (Some(id), Some(target)) = (attr(attrs, "Id"), attr(attrs, "Target")) else { continue };
            let kind = attr(attrs, "Type").unwrap_or_default();
            out.insert(id, (resolve(dir, &target), kind.rsplit('/').next().unwrap_or("").to_string()));
        }
    }
    out
}

/// Chemin relatif d'une relation, résolu depuis le dossier de la partie.
fn resolve(dir: &str, target: &str) -> String {
    if let Some(abs) = target.strip_prefix('/') {
        return abs.to_string();
    }
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for p in target.split('/') {
        match p {
            ".." => {
                parts.pop();
            }
            "." | "" => {}
            p => parts.push(p),
        }
    }
    parts.join("/")
}

fn chunk_notes(doc: &mut Document, archive: &Archive) {
    if archive.find("word/vbaProject.bin").or(archive.find("xl/vbaProject.bin")).or(archive.find("ppt/vbaProject.bin")).is_some() {
        doc.notes.push(tr!("Le document contient des macros VBA (non exécutées). Extrayez ses objets enfants pour examiner vbaProject.bin.", "The document contains VBA macros (not executed). Extract its child objects to examine vbaProject.bin.").into());
    }
    let embedded = archive.entries.iter().filter(|e| e.name.contains("/embeddings/")).count();
    if embedded > 0 {
        doc.notes.push(trf!("{embedded} objet(s) incorporé(s) : extrayez les objets enfants du document pour les examiner.", "{embedded} embedded object(s): extract the document's child objects to examine them."));
    }
    let media = archive.entries.iter().filter(|e| e.name.contains("/media/")).count();
    if media > 0 {
        doc.notes.push(trf!("{media} image(s) ou média(s) dans le document : visibles parmi ses objets enfants une fois extraits.", "{media} image(s) or media in the document: visible among its child objects once extracted."));
    }
}

// --------------------------------------------------------------------- Word

/// Styles de paragraphe : identifiant → (nom anglais en minuscules, niveau de
/// plan). Un style de liste (numérotation dans sa définition) a le nom « list ».
fn word_styles(read: &Read) -> HashMap<String, (String, Option<u8>)> {
    let mut out = HashMap::new();
    let Some(x) = text_of(read, "word/styles.xml") else { return out };
    let mut cur: Option<(String, String, Option<u8>)> = None;
    let mut numbered = false;
    for t in Reader::new(&x) {
        match t {
            Tok::Start { name, attrs, .. } => match local(name) {
                "style" => {
                    cur = attr(attrs, "styleId").map(|id| (id, String::new(), None));
                    numbered = false;
                }
                "numPr" => numbered = true,
                "name" => {
                    if let (Some(c), Some(v)) = (cur.as_mut(), attr(attrs, "val")) {
                        c.1 = v.to_lowercase();
                    }
                }
                "outlineLvl" => {
                    if let (Some(c), Some(v)) = (cur.as_mut(), attr(attrs, "val").and_then(|v| v.parse().ok())) {
                        c.2 = Some(v);
                    }
                }
                _ => {}
            },
            Tok::End { name } if local(name) == "style" => {
                if let Some((id, n, l)) = cur.take() {
                    let n = if numbered && l.is_none() && !n.starts_with("heading") { "list".to_string() } else { n };
                    out.insert(id, (n, l));
                }
            }
            _ => {}
        }
    }
    out
}

fn style_of(styles: &HashMap<String, (String, Option<u8>)>, id: &str, outline: Option<u8>, list: Option<u8>) -> Style {
    let (name, lvl) = styles.get(id).map(|(n, l)| (n.as_str(), *l)).unwrap_or(("", None));
    let lower = id.to_lowercase();
    if name == "title" || lower == "title" || lower == "titre" {
        return Style::Title;
    }
    let level = outline.or(lvl).or_else(|| {
        name.strip_prefix("heading ")
            .or(lower.strip_prefix("heading"))
            .or(lower.strip_prefix("titre"))
            .and_then(|n| n.trim().parse::<u8>().ok())
            .map(|n| n.saturating_sub(1))
    });
    match (level, list) {
        (Some(l), _) if l < 9 => Style::Heading((l + 1).min(6)),
        (_, Some(l)) => Style::List(l),
        _ if name == "list" || name.starts_with("list bullet") || name.starts_with("list number") => Style::List(0),
        _ => Style::Normal,
    }
}

/// Paragraphes et tableaux d'une partie WordprocessingML (corps, en-tête,
/// notes, commentaires). Le texte supprimé (suivi des modifications) est
/// gardé entre ⟦ ⟧ ; `deleted` dit s'il y en avait.
fn wordml(x: &str, styles: &HashMap<String, (String, Option<u8>)>, deleted: &mut bool) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut para = String::new();
    let (mut pstyle, mut outline, mut list) = (String::new(), None::<u8>, None::<u8>);
    let mut in_text = false;
    let mut in_del = false;
    let mut del_open = false;
    // Taquets de tabulation des propriétés de paragraphe : pas du texte.
    let mut in_tabs = false;
    // Tableaux imbriqués : chaque niveau a ses lignes et sa cellule en cours.
    let mut tables: Vec<(Vec<Vec<String>>, Vec<String>, String)> = Vec::new();
    for t in Reader::new(x) {
        match t {
            Tok::Start { name, attrs, empty } => match local(name) {
                "p" if !empty => {
                    para.clear();
                    (pstyle, outline, list) = (String::new(), None, None);
                }
                "pStyle" => pstyle = attr(attrs, "val").unwrap_or_default(),
                "outlineLvl" => outline = attr(attrs, "val").and_then(|v| v.parse().ok()),
                "ilvl" => list = Some(attr(attrs, "val").and_then(|v| v.parse().ok()).unwrap_or(0)),
                "numPr" => list = list.or(Some(0)),
                "t" if !empty => in_text = true,
                "delText" if !empty => {
                    in_text = true;
                    in_del = true;
                }
                "tabs" => in_tabs = !empty,
                "tab" if empty && !in_tabs => para.push('\t'),
                "br" | "cr" if empty => para.push('\n'),
                "noBreakHyphen" => para.push('‑'),
                "tbl" => tables.push((Vec::new(), Vec::new(), String::new())),
                "tr" if !empty => {
                    if let Some(t) = tables.last_mut() {
                        t.1.clear();
                    }
                }
                "tc" if !empty => {
                    if let Some(t) = tables.last_mut() {
                        t.2.clear();
                    }
                }
                _ => {}
            },
            Tok::End { name } => match local(name) {
                "tabs" => in_tabs = false,
                "t" => in_text = false,
                "delText" => {
                    in_text = false;
                    in_del = false;
                }
                "del" if del_open => {
                    para.push('⟧');
                    del_open = false;
                }
                "p" => {
                    if del_open {
                        para.push('⟧');
                        del_open = false;
                    }
                    let text = std::mem::take(&mut para);
                    match tables.last_mut() {
                        Some(t) => {
                            if !t.2.is_empty() {
                                t.2.push('\n');
                            }
                            t.2.push_str(&text);
                        }
                        None => blocks.push(Block::Para { text, style: style_of(styles, &pstyle, outline, list) }),
                    }
                }
                "tc" => {
                    if let Some(t) = tables.last_mut() {
                        let cell = std::mem::take(&mut t.2);
                        t.1.push(cell);
                    }
                }
                "tr" => {
                    if let Some(t) = tables.last_mut() {
                        let row = std::mem::take(&mut t.1);
                        t.0.push(row);
                    }
                }
                "tbl" => {
                    if let Some((rows, _, _)) = tables.pop() {
                        match tables.last_mut() {
                            // Tableau dans une cellule : aplati en texte.
                            Some(outer) => {
                                let flat: Vec<String> = rows.iter().map(|r| r.join(" | ")).collect();
                                if !outer.2.is_empty() {
                                    outer.2.push('\n');
                                }
                                outer.2.push_str(&flat.join("\n"));
                            }
                            None => blocks.push(Block::Table(rows)),
                        }
                    }
                }
                _ => {}
            },
            Tok::Text(s) if in_text => {
                if in_del && !del_open {
                    para.push('⟦');
                    del_open = true;
                    *deleted = true;
                } else if !in_del && del_open {
                    para.push('⟧');
                    del_open = false;
                }
                para.push_str(&s);
            }
            _ => {}
        }
    }
    blocks
}

pub fn docx(archive: &Archive, read: &Read) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Document Word (DOCX)", "Word document (DOCX)").into(), ..Default::default() };
    properties(&mut doc, read);
    let styles = word_styles(read);
    let main = text_of(read, "word/document.xml").ok_or(tr!("word/document.xml illisible", "unreadable word/document.xml"))?;
    let mut deleted = false;
    let mut body = Part::text("Document");
    body.blocks = wordml(&main, &styles, &mut deleted);
    doc.parts.push(body);
    // En-têtes et pieds de page, dans l'ordre de leurs numéros.
    let mut hf: Vec<&str> = archive.entries.iter().map(|e| e.name.as_str()).filter(|n| n.starts_with("word/header") || n.starts_with("word/footer")).collect();
    hf.sort();
    let mut part = Part::text(tr!("En-têtes et pieds de page", "Headers and footers"));
    for name in hf {
        if let Some(x) = text_of(read, name) {
            part.blocks.extend(wordml(&x, &styles, &mut deleted));
        }
    }
    if !part.is_empty() {
        doc.parts.push(part);
    }
    for (file, title) in [("word/footnotes.xml", tr!("Notes de bas de page", "Footnotes")), ("word/endnotes.xml", tr!("Notes de fin", "Endnotes"))] {
        if let Some(x) = text_of(read, file) {
            let mut part = Part::text(title);
            part.blocks = wordml(&x, &styles, &mut deleted).into_iter().filter(|b| !matches!(b, Block::Para { text, .. } if text.trim().is_empty())).collect();
            if !part.is_empty() {
                doc.parts.push(part);
            }
        }
    }
    // Commentaires : auteur et date de chacun, puis son texte.
    if let Some(x) = text_of(read, "word/comments.xml") {
        let mut part = Part::text(tr!("Commentaires", "Comments"));
        let mut rest = x.as_str();
        while let Some(i) = rest.find("<w:comment ") {
            let end = rest[i..].find("</w:comment>").map_or(rest.len(), |e| i + e + 12);
            let chunk = &rest[i..end];
            let head_end = chunk.find('>').unwrap_or(chunk.len());
            let attrs = &chunk[10..head_end];
            let who = attr(attrs, "author").unwrap_or_else(|| "?".into());
            let when = attr(attrs, "date").map(|d| format!(", {}", iso_date(&d))).unwrap_or_default();
            part.blocks.push(Block::Para { text: format!("{who}{when}"), style: Style::Heading(3) });
            for b in wordml(chunk, &styles, &mut deleted) {
                if let Block::Para { text, .. } = b {
                    part.blocks.push(Block::Para { text, style: Style::Note });
                }
            }
            rest = &rest[end..];
        }
        if !part.is_empty() {
            doc.parts.push(part);
        }
    }
    if deleted {
        doc.notes.push(tr!("Suivi des modifications : du texte supprimé est encore présent dans le fichier ; il est montré entre ⟦ ⟧.", "Change tracking: deleted text is still present in the file; it is shown between ⟦ ⟧.").into());
    }
    chunk_notes(&mut doc, archive);
    Ok(doc)
}

// -------------------------------------------------------------------- Excel

fn shared_strings(read: &Read) -> Vec<String> {
    let mut out = Vec::new();
    let Some(x) = text_of(read, "xl/sharedStrings.xml") else { return out };
    let mut cur = String::new();
    let (mut in_t, mut in_phonetic) = (false, false);
    for t in Reader::new(&x) {
        match t {
            Tok::Start { name, empty, .. } => match local(name) {
                "si" if !empty => cur.clear(),
                "si" => out.push(String::new()),
                "t" if !empty => in_t = true,
                "rPh" => in_phonetic = !empty,
                _ => {}
            },
            Tok::End { name } => match local(name) {
                "t" => in_t = false,
                "rPh" => in_phonetic = false,
                "si" => out.push(std::mem::take(&mut cur)),
                _ => {}
            },
            Tok::Text(s) if in_t && !in_phonetic => cur.push_str(&s),
            _ => {}
        }
    }
    out
}

/// Styles de cellule qui affichent une date : indice de style → vrai.
fn date_styles(read: &Read) -> Vec<bool> {
    let Some(x) = text_of(read, "xl/styles.xml") else { return Vec::new() };
    let mut formats: HashMap<u32, String> = HashMap::new();
    let mut out = Vec::new();
    let mut in_xfs = false;
    for t in Reader::new(&x) {
        match t {
            Tok::Start { name, attrs, empty } => match local(name) {
                "numFmt" => {
                    if let (Some(id), Some(code)) = (attr(attrs, "numFmtId").and_then(|v| v.parse().ok()), attr(attrs, "formatCode")) {
                        formats.insert(id, code);
                    }
                }
                "cellXfs" => in_xfs = !empty,
                "xf" if in_xfs => {
                    let id: u32 = attr(attrs, "numFmtId").and_then(|v| v.parse().ok()).unwrap_or(0);
                    out.push(is_date_format(id, formats.get(&id).map(String::as_str)));
                }
                _ => {}
            },
            Tok::End { name } if local(name) == "cellXfs" => in_xfs = false,
            _ => {}
        }
    }
    out
}

pub fn xlsx(archive: &Archive, read: &Read) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Classeur Excel (XLSX)", "Excel workbook (XLSX)").into(), ..Default::default() };
    properties(&mut doc, read);
    let wb = text_of(read, "xl/workbook.xml").ok_or(tr!("xl/workbook.xml illisible", "unreadable xl/workbook.xml"))?;
    let wb_rels = rels(read, "xl/workbook.xml");
    let strings = shared_strings(read);
    let dates = date_styles(read);
    let date1904 = wb.contains("date1904=\"1\"") || wb.contains("date1904=\"true\"");
    let mut sheets = Vec::new();
    for t in Reader::new(&wb) {
        if let Tok::Start { name, attrs, .. } = t {
            if local(name) == "sheet" {
                let title = attr(attrs, "name").unwrap_or_else(|| trf!("Feuille {}", "Sheet {}", sheets.len() + 1));
                let hidden = attr(attrs, "state").is_some_and(|s| s != "visible");
                let target = attr_ns(attrs, "id").and_then(|id| wb_rels.get(&id).map(|r| r.0.clone()));
                sheets.push((title, hidden, target));
            }
        }
    }
    for (title, hidden, target) in sheets {
        let Some(x) = target.as_deref().and_then(|t| text_of(read, t)) else {
            doc.notes.push(trf!("Feuille « {title} » : partie introuvable (feuille de graphique ou de macros ?).", "Sheet “{title}”: part not found (chart or macro sheet?)."));
            continue;
        };
        let mut cells: Vec<(u32, u32, String)> = Vec::new();
        let (mut row_no, mut col_no) = (0u32, 0u32);
        let mut cur: Option<(u32, u32, String, usize)> = None;
        let mut value = String::new();
        let (mut in_v, mut in_is) = (false, false);
        for t in Reader::new(&x) {
            match t {
                Tok::Start { name, attrs, empty } => match local(name) {
                    "row" => {
                        row_no = attr(attrs, "r").and_then(|r| r.parse::<u32>().ok()).map_or(row_no + 1, |r| r);
                        col_no = 0;
                    }
                    "c" => {
                        let (r, c) = attr(attrs, "r").and_then(|r| cell_ref(&r)).unwrap_or((row_no.saturating_sub(1), col_no));
                        col_no = c + 1;
                        let kind = attr(attrs, "t").unwrap_or_default();
                        let style = attr(attrs, "s").and_then(|s| s.parse().ok()).unwrap_or(0);
                        value.clear();
                        if !empty {
                            cur = Some((r, c, kind, style));
                        }
                    }
                    "v" if !empty => in_v = true,
                    "is" if !empty => in_is = true,
                    _ => {}
                },
                Tok::End { name } => match local(name) {
                    "v" => in_v = false,
                    "is" => in_is = false,
                    "c" => {
                        if let Some((r, c, kind, style)) = cur.take() {
                            let shown = match kind.as_str() {
                                "s" => value.trim().parse::<usize>().ok().and_then(|i| strings.get(i).cloned()).unwrap_or_default(),
                                "b" => if value.trim() == "1" { "VRAI" } else { "FAUX" }.to_string(),
                                "str" | "inlineStr" | "e" => value.clone(),
                                _ => match value.trim().parse::<f64>() {
                                    Ok(v) if dates.get(style).copied().unwrap_or(false) => serial_date(v, date1904),
                                    Ok(v) => number(v),
                                    Err(_) => value.clone(),
                                },
                            };
                            cells.push((r, c, shown));
                        }
                    }
                    _ => {}
                },
                Tok::Text(s) if in_v || in_is => value.push_str(&s),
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
    chunk_notes(&mut doc, archive);
    Ok(doc)
}

// --------------------------------------------------------------- PowerPoint

/// Texte d'une diapositive (ou de ses notes) : titres, paragraphes, tableaux.
fn slide_blocks(x: &str, notes: bool) -> (Vec<Block>, bool) {
    let mut blocks = Vec::new();
    let mut para = String::new();
    let mut in_t = false;
    let mut title_shape = false;
    let mut placeholder_body = false;
    let mut level = 0u8;
    let mut table: Option<(Vec<Vec<String>>, Vec<String>, String)> = None;
    let mut hidden = false;
    for t in Reader::new(x) {
        match t {
            Tok::Start { name, attrs, empty } => match local(name) {
                "sld" => hidden = attr(attrs, "show").is_some_and(|v| v == "0" || v == "false"),
                "sp" if !empty => {
                    title_shape = false;
                    placeholder_body = false;
                }
                "ph" => {
                    let kind = attr(attrs, "type").unwrap_or_default();
                    title_shape = matches!(kind.as_str(), "title" | "ctrTitle");
                    // Dans des notes : seul le corps compte (pas la miniature, ni le numéro).
                    placeholder_body = kind == "body" || kind.is_empty();
                }
                "p" if !empty => {
                    para.clear();
                    level = 0;
                }
                "pPr" => level = attr(attrs, "lvl").and_then(|v| v.parse().ok()).unwrap_or(0),
                "t" if !empty => in_t = true,
                "br" => para.push('\n'),
                "tbl" => table = Some((Vec::new(), Vec::new(), String::new())),
                "tr" if !empty => {
                    if let Some(t) = table.as_mut() {
                        t.1.clear();
                    }
                }
                "tc" if !empty => {
                    if let Some(t) = table.as_mut() {
                        t.2.clear();
                    }
                }
                _ => {}
            },
            Tok::End { name } => match local(name) {
                "t" => in_t = false,
                "p" => {
                    let text = std::mem::take(&mut para);
                    if let Some(t) = table.as_mut() {
                        if !t.2.is_empty() {
                            t.2.push('\n');
                        }
                        t.2.push_str(&text);
                    } else if !text.trim().is_empty() && (!notes || placeholder_body) {
                        let style = if notes {
                            Style::Note
                        } else if title_shape {
                            Style::Heading(2)
                        } else if level > 0 {
                            Style::List(level)
                        } else {
                            Style::Normal
                        };
                        blocks.push(Block::Para { text, style });
                    }
                }
                "tc" => {
                    if let Some(t) = table.as_mut() {
                        let c = std::mem::take(&mut t.2);
                        t.1.push(c);
                    }
                }
                "tr" => {
                    if let Some(t) = table.as_mut() {
                        let r = std::mem::take(&mut t.1);
                        t.0.push(r);
                    }
                }
                "tbl" => {
                    if let Some((rows, _, _)) = table.take() {
                        blocks.push(Block::Table(rows));
                    }
                }
                _ => {}
            },
            Tok::Text(s) if in_t => para.push_str(&s),
            _ => {}
        }
    }
    (blocks, hidden)
}

pub fn pptx(archive: &Archive, read: &Read) -> Result<Document, String> {
    let mut doc = Document { kind: tr!("Présentation PowerPoint (PPTX)", "PowerPoint presentation (PPTX)").into(), ..Default::default() };
    properties(&mut doc, read);
    let pres = text_of(read, "ppt/presentation.xml").ok_or(tr!("ppt/presentation.xml illisible", "unreadable ppt/presentation.xml"))?;
    let pres_rels = rels(read, "ppt/presentation.xml");
    let mut order: Vec<String> = Vec::new();
    for t in Reader::new(&pres) {
        if let Tok::Start { name, attrs, .. } = t {
            if local(name) == "sldId" {
                if let Some((target, _)) = attr_ns(attrs, "id").and_then(|id| pres_rels.get(&id)) {
                    order.push(target.clone());
                }
            }
        }
    }
    // Diapositives présentes dans l'archive mais absentes de la liste : orphelines.
    let mut orphans: Vec<String> =
        archive.entries.iter().map(|e| e.name.clone()).filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml") && !order.contains(n)).collect();
    orphans.sort_by_key(|n| n.trim_start_matches("ppt/slides/slide").trim_end_matches(".xml").parse::<u32>().unwrap_or(0));
    let listed = order.len();
    order.extend(orphans);
    for (i, slide) in order.iter().enumerate() {
        let Some(x) = text_of(read, slide) else { continue };
        let (mut blocks, hidden) = slide_blocks(&x, false);
        // Notes du présentateur, par la relation de la diapositive.
        if let Some((notes, _)) = rels(read, slide).values().find(|r| r.1 == "notesSlide") {
            if let Some(nx) = text_of(read, notes) {
                let (nb, _) = slide_blocks(&nx, true);
                if !nb.is_empty() {
                    blocks.push(Block::Para { text: tr!("Notes du présentateur", "Speaker notes").into(), style: Style::Heading(3) });
                    blocks.extend(nb);
                }
            }
        }
        let title =
            if i < listed { trf!("Diapositive {}", "Slide {}", i + 1) } else { trf!("Diapositive hors liste ({})", "Slide outside the list ({})", slide.rsplit('/').next().unwrap_or(slide)) };
        doc.parts.push(Part { title, kind: PartKind::Slide, blocks, hidden });
    }
    if order.len() > listed {
        doc.notes.push(trf!("{} diapositive(s) présente(s) dans le fichier mais retirée(s) de la présentation.", "{} slide(s) present in the file but removed from the presentation.", order.len() - listed));
    }
    chunk_notes(&mut doc, archive);
    Ok(doc)
}

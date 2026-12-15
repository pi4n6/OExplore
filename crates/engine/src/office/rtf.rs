//! RTF : le texte, sans la mise en forme, et les propriétés du groupe \info.
//! Les images, objets incorporés, tables de polices et de couleurs, et les
//! codes de champ sont ignorés ; le résultat des champs est gardé.

use super::{cp1252, Block, Document, Part, Style};

/// Destinations dont le contenu n'est pas du texte.
const SKIP: &[&str] = &[
    "fonttbl",
    "colortbl",
    "stylesheet",
    "pict",
    "object",
    "objdata",
    "fldinst",
    "themedata",
    "colorschememapping",
    "latentstyles",
    "datastore",
    "xmlnstbl",
    "listtable",
    "listoverridetable",
    "rsidtbl",
    "generator",
    "filetbl",
    "revtbl",
    "mmathPr",
    "header",
    "footer",
    "headerl",
    "headerr",
    "footerl",
    "footerr",
    "bkmkstart",
    "bkmkend",
    "pgdsctbl",
    "wgrffmtfilter",
    "nonshppict",
    "blipuid",
];

#[derive(Clone)]
struct State {
    skip: bool,
    /// Caractères à sauter après \uN (\ucN).
    uc: usize,
    /// Groupe \info : nom de la propriété en cours.
    info: Option<String>,
}

pub fn open(bytes: &[u8]) -> Document {
    let mut doc = Document { kind: tr!("Document RTF", "RTF document").into(), ..Default::default() };
    let mut blocks: Vec<Block> = Vec::new();
    let mut para = String::new();
    let mut row: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut in_table = false;
    let mut stack: Vec<State> = Vec::new();
    let mut st = State { skip: false, uc: 1, info: None };
    let mut skip_chars = 0usize;
    let mut info_text = String::new();
    // Date en cours dans \creatim, \revtim, \printim : année, mois, jour, heure, minute.
    let mut date: [i64; 5] = [0, 0, 0, 0, 0];
    let mut i = 0usize;
    let b = bytes;
    // Les puces de liste laissent espaces et tabulations en tête : retirés.
    let flush_para = |para: &mut String, blocks: &mut Vec<Block>| {
        let text = std::mem::take(para);
        blocks.push(Block::Para { text: text.trim_start_matches([' ', '\t']).to_string(), style: Style::Normal });
    };
    while i < b.len() {
        let c = b[i];
        match c {
            b'{' => {
                stack.push(st.clone());
                i += 1;
                // Destination facultative inconnue : « {\* … } ».
                if b.get(i..i + 2) == Some(b"\\*") {
                    st.skip = true;
                }
            }
            b'}' => {
                if let Some(name) = st.info.take() {
                    let label = match name.as_str() {
                        "title" => Some(tr!("Titre", "Title")),
                        "subject" => Some(tr!("Sujet", "Subject")),
                        "author" => Some(tr!("Auteur", "Author")),
                        "operator" => Some(tr!("Dernier auteur", "Last author")),
                        "keywords" => Some(tr!("Mots-clés", "Keywords")),
                        "doccomm" => Some(tr!("Commentaires", "Comments")),
                        "company" => Some(tr!("Société", "Company")),
                        "creatim" => Some(tr!("Créé", "Created")),
                        "revtim" => Some(tr!("Modifié", "Modified")),
                        "printim" => Some(tr!("Dernière impression", "Last printed")),
                        _ => None,
                    };
                    if let Some(label) = label {
                        let v = if name.ends_with("tim") {
                            trf!("{:04}-{:02}-{:02} {:02}:{:02} (heure locale)", "{:04}-{:02}-{:02} {:02}:{:02} (local time)", date[0], date[1], date[2], date[3], date[4])
                        } else {
                            std::mem::take(&mut info_text)
                        };
                        if !name.ends_with("tim") || date[0] > 0 {
                            doc.prop(label, v);
                        }
                    }
                    info_text.clear();
                    date = [0; 5];
                }
                st = stack.pop().unwrap_or(State { skip: false, uc: 1, info: None });
                i += 1;
            }
            b'\\' => {
                i += 1;
                let Some(&n) = b.get(i) else { break };
                if n.is_ascii_alphabetic() {
                    let start = i;
                    while i < b.len() && b[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&b[start..i]).unwrap_or("");
                    let nstart = i;
                    if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    let param: Option<i64> = std::str::from_utf8(&b[nstart..i]).ok().and_then(|s| s.parse().ok());
                    if b.get(i) == Some(&b' ') {
                        i += 1;
                    }
                    if SKIP.contains(&word) {
                        st.skip = true;
                        continue;
                    }
                    match word {
                        "bin" => i += param.unwrap_or(0).max(0) as usize,
                        "info" => {}
                        "title" | "subject" | "author" | "operator" | "keywords" | "doccomm" | "company" | "creatim" | "revtim" | "printim" => {
                            st.info = Some(word.to_string());
                        }
                        "yr" | "mo" | "dy" | "hr" | "min" => {
                            let k = ["yr", "mo", "dy", "hr", "min"].iter().position(|w| *w == word).unwrap_or(0);
                            date[k] = param.unwrap_or(0);
                        }
                        "uc" => st.uc = param.unwrap_or(1).max(0) as usize,
                        "u" => {
                            if !st.skip {
                                let v = param.unwrap_or(0);
                                let v = if v < 0 { v + 65_536 } else { v } as u32;
                                let ch = char::from_u32(v).unwrap_or('\u{FFFD}');
                                if st.info.is_some() {
                                    info_text.push(ch);
                                } else {
                                    para.push(ch);
                                }
                            }
                            skip_chars = st.uc;
                        }
                        _ if st.skip => {}
                        "par" | "sect" | "page" => {
                            if in_table {
                                para.push('\n');
                            } else {
                                // Premier paragraphe hors tableau : le tableau qui précède est complet.
                                if !rows.is_empty() {
                                    blocks.push(Block::Table(std::mem::take(&mut rows)));
                                }
                                flush_para(&mut para, &mut blocks);
                            }
                        }
                        "line" => para.push('\n'),
                        "tab" => para.push('\t'),
                        "cell" | "nestcell" => {
                            in_table = true;
                            row.push(std::mem::take(&mut para).trim_end_matches('\n').to_string());
                        }
                        "row" | "nestrow" => {
                            rows.push(std::mem::take(&mut row));
                        }
                        "intbl" => in_table = true,
                        // Propriétés de paragraphe remises à zéro : hors tableau, sauf \intbl qui suit.
                        "pard" => in_table = false,
                        "emdash" => para.push('—'),
                        "endash" => para.push('–'),
                        "bullet" => para.push('•'),
                        "lquote" => para.push('‘'),
                        "rquote" => para.push('’'),
                        "ldblquote" => para.push('“'),
                        "rdblquote" => para.push('”'),
                        _ => {}
                    }
                } else {
                    i += 1;
                    match n {
                        b'\'' => {
                            let hex = std::str::from_utf8(b.get(i..i + 2).unwrap_or(b"")).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                            i += 2;
                            if skip_chars > 0 {
                                skip_chars -= 1;
                                continue;
                            }
                            if let (Some(h), false) = (hex, st.skip) {
                                let s = cp1252(&[h]);
                                if st.info.is_some() {
                                    info_text.push_str(&s);
                                } else {
                                    para.push_str(&s);
                                }
                            }
                        }
                        b'*' => st.skip = true,
                        b'~' if !st.skip => para.push('\u{a0}'),
                        b'-' => {}
                        b'_' if !st.skip => para.push('‑'),
                        b'\\' | b'{' | b'}' if !st.skip => {
                            if st.info.is_some() {
                                info_text.push(n as char);
                            } else {
                                para.push(n as char);
                            }
                        }
                        b'\n' | b'\r' if !st.skip => flush_para(&mut para, &mut blocks),
                        _ => {}
                    }
                }
            }
            b'\r' | b'\n' => i += 1,
            _ => {
                i += 1;
                if skip_chars > 0 {
                    skip_chars -= 1;
                    continue;
                }
                if st.skip {
                    continue;
                }
                let s = cp1252(&[c]);
                if st.info.is_some() {
                    info_text.push_str(&s);
                } else {
                    para.push_str(&s);
                }
            }
        }
    }
    if !row.is_empty() {
        rows.push(row);
    }
    if !rows.is_empty() {
        blocks.push(Block::Table(rows));
    }
    if !para.trim().is_empty() {
        flush_para(&mut para, &mut blocks);
    }
    let mut part = Part::text("Document");
    part.blocks = blocks;
    doc.parts.push(part);
    doc
}

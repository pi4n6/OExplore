//! La liste des formats reconnus, telle que `SIGNATURES.md` la publie et que
//! `oexplore-cli formats` l'imprime : tirée de la table, elle ne peut pas s'en
//! écarter (un essai le vérifie).

use super::{Category, FileType, Os, TYPES};

pub const CATALOGUE_START: &str = "<!-- catalogue : début (tiré de la table des signatures ; ne pas modifier à la main) -->";
pub const CATALOGUE_END: &str = "<!-- catalogue : fin -->";

/// Octets d'une signature : les suites d'au moins trois caractères imprimables
/// entre guillemets, le reste en hexadécimal (`89 "PNG" 0D 0A 1A 0A`).
fn bytes(b: &[u8]) -> String {
    let printable = |c: &u8| (0x20..0x7F).contains(c) && !matches!(c, b'`' | b'|' | b'"');
    let mut parts = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let run = b[i..].iter().take_while(|c| printable(c)).count();
        if run >= 3 || (run == 2 && b.len() == 2) {
            parts.push(format!("\"{}\"", String::from_utf8_lossy(&b[i..i + run])));
            i += run;
        } else {
            parts.push(format!("{:02X}", b[i]));
            i += 1;
        }
    }
    parts.join(" ")
}

fn offset(o: i64) -> String {
    match o {
        o if o < 0 => format!("fin − {}", o.unsigned_abs()),
        o if o >= 0x1000 => format!("0x{o:X}"),
        o => o.to_string(),
    }
}

/// Signatures d'un type, en une cellule : variantes séparées par « ou ».
fn signature(t: &FileType) -> String {
    let mut alts: Vec<String> = t.sigs.iter().map(|s| s.iter().map(|(o, b)| format!("`{} : {}`", offset(*o as i64), bytes(b))).collect::<Vec<_>>().join(" + ")).collect();
    alts.extend(t.deep.iter().map(|d| format!("`{} : {}`", offset(d.at), bytes(d.bytes))));
    if alts.is_empty() {
        return "—".into();
    }
    let mut s = alts.join(" ou ");
    if t.lead > 0 {
        s.push_str(&format!(" (précédée d'au plus {} octets)", t.lead));
    }
    s
}

/// Comment le type est reconnu.
fn method(t: &FileType) -> String {
    let mut how = Vec::new();
    if !t.sigs.is_empty() {
        how.push(if t.check.is_some() { "signature et structure" } else { "signature" });
    }
    if !t.deep.is_empty() {
        how.push("signature lointaine");
    }
    if t.sigs.is_empty() && t.check.is_some() {
        how.push("structure");
    }
    if !t.names.is_empty() {
        how.push("nom");
    }
    if t.category == Category::Browser && !how.is_empty() {
        how.push("emplacement");
    }
    if !t.base.is_empty() {
        let what = if how.is_empty() { "extension".to_string() } else { how.join(", ") };
        return format!("variante de `{}` : {what}", t.base);
    }
    if how.is_empty() {
        return match t.category {
            Category::Browser => "emplacement (profil du navigateur)".into(),
            Category::Text | Category::Mail if !t.exts.is_empty() => "contenu textuel".into(),
            _ if t.name == "SVG" => "contenu textuel".into(),
            _ => "extension seule".into(),
        };
    }
    how.join(", ")
}

fn files(t: &FileType) -> String {
    let mut v: Vec<String> = t.exts.iter().map(|e| format!(".{e}")).collect();
    v.extend(t.names.iter().map(|n| format!("`{n}`")));
    if v.is_empty() {
        "—".into()
    } else {
        v.join(", ")
    }
}

fn table(out: &mut String, types: &[&FileType], with_category: bool) {
    if with_category {
        out.push_str("| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |\n|---|---|---|---|---|\n");
    } else {
        out.push_str("| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |\n|---|---|---|---|\n");
    }
    for t in types {
        let cat = if with_category { format!(" {} |", t.category.label()) } else { String::new() };
        out.push_str(&format!("| `{}` |{cat} {} | {} | {} |\n", t.name, signature(t), method(t), files(t)));
    }
    out.push('\n');
}

/// Le catalogue en Markdown : par plateforme, puis les formats communs par catégorie.
pub fn catalogue_markdown() -> String {
    let mut out = String::new();
    let by_sig = TYPES.iter().filter(|t| !t.sigs.is_empty() || !t.deep.is_empty() || t.check.is_some()).count();
    out.push_str(&format!(
        "{} formats et variantes ; {} se reconnaissent au contenu (signature, signature lointaine ou structure), les autres à leur format commun, au texte, au nom, à l'emplacement ou à l'extension.\n\n",
        TYPES.len(),
        by_sig
    ));
    for (os, label) in Os::ALL {
        let mut list: Vec<&FileType> = TYPES.iter().filter(|t| t.os.contains(os)).collect();
        list.sort_by_key(|t| Category::ALL.iter().position(|c| *c == t.category));
        out.push_str(&format!("### {label} ({} formats)\n\n", list.len()));
        table(&mut out, &list, true);
    }
    let common: Vec<&FileType> = TYPES.iter().filter(|t| t.os == Os::ANY).collect();
    out.push_str(&format!("### Toutes plateformes ({} formats)\n\n", common.len()));
    for cat in Category::ALL {
        let list: Vec<&FileType> = common.iter().copied().filter(|t| t.category == cat).collect();
        if list.is_empty() {
            continue;
        }
        out.push_str(&format!("#### {}\n\n", cat.label()));
        table(&mut out, &list, false);
    }
    // Ce que le carving sait valider, donc retrouver dans l'espace libre (voir `carve::supported`).
    let carved = crate::carve::supported();
    out.push_str(&format!("### Retrouvés par carving ({} formats)\n\n", carved.len()));
    out.push_str("Chacun a un valideur qui relit sa structure jusqu'à sa fin ; voir `crates/engine/src/carve`.\n\n");
    for cat in Category::ALL {
        let names: Vec<String> = carved.iter().filter(|t| t.category == cat).map(|t| format!("`{}`", t.name)).collect();
        if !names.is_empty() {
            out.push_str(&format!("- {} : {}\n", cat.label(), names.join(", ")));
        }
    }
    out.push('\n');
    out
}

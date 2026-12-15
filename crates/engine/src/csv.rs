//! Écriture CSV commune à tous les exports (manifestes, listes, chronologie),
//! de l'application comme des outils en ligne de commande.
//!
//! Les champs viennent souvent de la preuve (noms de fichiers, adresses,
//! titres) : ils peuvent contenir des séparateurs, des guillemets ou des sauts
//! de ligne, et certains tableurs exécutent un champ qui commence par `=`,
//! `+`, `-`, `@`, une tabulation ou un retour chariot (injection de formule).
//! Chaque champ est donc mis entre guillemets, ses guillemets doublés, et un
//! champ « actif » est précédé d'une apostrophe, que les tableurs n'affichent pas.

/// Séparateur des fichiers CSV d'OExplore (tableurs réglés en français).
pub const SEP: char = ';';

/// Marque d'ordre des octets UTF-8 : sans elle, Excel lit le fichier en Windows-1252.
pub const BOM: &str = "\u{FEFF}";

/// Un champ prêt à écrire.
pub fn field(s: &str) -> String {
    let active = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let body = if active { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", body.replace('"', "\"\""))
}

/// Une ligne complète, terminée par CR LF.
pub fn line<S: AsRef<str>>(fields: &[S]) -> String {
    let mut out = fields.iter().map(|f| field(f.as_ref())).collect::<Vec<_>>().join(&SEP.to_string());
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn champs_pieges_neutralises() {
        assert_eq!(field("a;b"), "\"a;b\"");
        assert_eq!(field("dit \"oui\""), "\"dit \"\"oui\"\"\"");
        assert_eq!(field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(field("-2+3"), "\"'-2+3\"");
        assert_eq!(field("deux\nlignes"), "\"deux\nlignes\"");
        assert_eq!(line(&["a", "b"]), "\"a\";\"b\"\r\n");
    }
}

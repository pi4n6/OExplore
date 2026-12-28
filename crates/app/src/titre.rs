//! Titre de la fenêtre d'OExplore : « OExplore - n° de procédure n° d'affaire »
//! quand l'affaire enregistrée ou chargée porte ces numéros, sinon
//! « OExplore - chemin » de la preuve ouverte, sinon « OExplore ».
//!
//! Il apparaît aussi dans la barre des tâches : sa longueur est limitée. Un
//! chemin trop long est raccourci en son milieu, pour que le nom du fichier, qui
//! distingue une preuve d'une autre, reste lisible.

/// Longueur du titre au plus, en caractères, « OExplore - » compris.
pub const LONGUEUR_MAX: usize = 100;
const DEBUT: &str = "OExplore - ";

/// Numéros sous lesquels une affaire est enregistrée ; texte libre, peut-être vides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Numeros {
    /// N° de procédure (PV).
    pub procedure: String,
    pub affaire: String,
}

impl Numeros {
    pub fn new(procedure: &str, affaire: &str) -> Numeros {
        Numeros { procedure: procedure.trim().to_string(), affaire: affaire.trim().to_string() }
    }
}

/// Texte d'une seule ligne : un caractère de commande ou de mise en forme (sens
/// d'écriture inversé, par exemple) n'a rien à faire dans un titre de fenêtre.
fn ligne(s: &str) -> String {
    let propre: String = s.chars().map(|c| if c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}') { ' ' } else { c }).collect();
    propre.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Coupe la fin d'un texte trop long.
fn couper(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let debut: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", debut.trim_end())
}

/// Raccourcit un chemin en son milieu : sa racine, « … », puis autant de
/// dossiers de la fin qu'il en tient, et le nom du fichier. Un nom trop long à
/// lui seul garde son début et sa fin (l'extension).
pub fn chemin_court(chemin: &str, max: usize) -> String {
    let c: Vec<char> = chemin.chars().collect();
    if c.len() <= max {
        return chemin.to_string();
    }
    let sep = |x: char| x == '/' || x == '\\';
    // Racine : jusqu'au premier séparateur qui suit un nom (« /media/ », « C:\ », « \\serveur\ »).
    let nom = c.iter().position(|&x| !sep(x)).unwrap_or(0);
    let racine = c[nom..].iter().position(|&x| sep(x)).map(|i| nom + i + 1).filter(|&n| n <= max / 3).unwrap_or(0);
    let place = max.saturating_sub(racine + 1);
    let debut: String = c[..racine].iter().collect();
    if let Some(i) = (racine..c.len()).find(|&i| sep(c[i]) && c.len() - i <= place) {
        return format!("{debut}…{}", c[i..].iter().collect::<String>());
    }
    // Le dernier nom ne tient pas en entier.
    let dernier = c.iter().rposition(|&x| sep(x)).map_or(0, |i| i + 1);
    let nom = &c[dernier..];
    let place = place.saturating_sub(2);
    let fin = (place / 3).min(16);
    let tete = place.saturating_sub(fin);
    format!("{debut}…{}{}…{}", c[..dernier].last().copied().unwrap_or('/'), nom[..tete.min(nom.len())].iter().collect::<String>(), nom[nom.len().saturating_sub(fin)..].iter().collect::<String>())
}

/// Le titre de la fenêtre. `numeros` : ceux de l'affaire enregistrée ou
/// chargée ; `chemin` : la preuve ouverte (image, disque ou dossier).
pub fn fenetre(numeros: Option<&Numeros>, chemin: Option<&str>) -> String {
    let place = LONGUEUR_MAX - DEBUT.chars().count();
    let texte = numeros.map(|n| ligne(&format!("{} {}", n.procedure, n.affaire))).filter(|t| !t.is_empty()).map(|t| couper(&t, place));
    let texte = texte.or_else(|| chemin.map(ligne).filter(|t| !t.is_empty()).map(|t| chemin_court(&t, place)));
    texte.map_or_else(|| "OExplore".to_string(), |t| format!("{DEBUT}{t}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titre_d_une_affaire_ou_d_une_preuve() {
        assert_eq!(fenetre(None, None), "OExplore");
        assert_eq!(fenetre(None, Some("/dev/sdb")), "OExplore - /dev/sdb");
        assert_eq!(fenetre(None, Some(r"\\.\PhysicalDrive1")), r"OExplore - \\.\PhysicalDrive1");
        let n = Numeros::new(" 2026/00118 ", "AFF-42");
        assert_eq!(fenetre(Some(&n), Some("/dev/sdb")), "OExplore - 2026/00118 AFF-42");
        // Un seul des deux numéros, ou aucun : l'affaire garde alors le chemin de sa preuve.
        assert_eq!(fenetre(Some(&Numeros::new("", "AFF-42")), Some("/dev/sdb")), "OExplore - AFF-42");
        assert_eq!(fenetre(Some(&Numeros::default()), Some("/dev/sdb")), "OExplore - /dev/sdb");
        // Rien qui casse la ligne ou en renverse le sens.
        assert_eq!(fenetre(Some(&Numeros::new("PV\n12", "\u{202E}34")), None), "OExplore - PV 12 34");
    }

    #[test]
    fn longueur_limitee() {
        let long = format!("/media/examen/{}/scellé 3/disque.E01", "dossier très long/".repeat(12));
        let t = fenetre(None, Some(&long));
        assert!(t.chars().count() <= LONGUEUR_MAX, "{t}");
        assert!(t.starts_with("OExplore - /media/…/") && t.ends_with("/scellé 3/disque.E01"), "{t}");
        let win = format!(r"C:\Users\{}\scellé 3\disque.E01", "x".repeat(150));
        let t = fenetre(None, Some(&win));
        assert_eq!(t, r"OExplore - C:\…\scellé 3\disque.E01");
        // Un nom de fichier trop long garde son début et son extension.
        let t = fenetre(None, Some(&format!("/media/{}.E01", "é".repeat(300))));
        assert!(t.chars().count() <= LONGUEUR_MAX && t.starts_with("OExplore - /media/…/éé") && t.ends_with("éé.E01"), "{t}");
        // Sans séparateur du tout.
        assert!(chemin_court(&"a".repeat(500), 40).chars().count() <= 40);
        let t = fenetre(Some(&Numeros::new(&"1".repeat(90), &"2".repeat(90))), None);
        assert!(t.chars().count() <= LONGUEUR_MAX && t.ends_with('…'), "{t}");
    }
}

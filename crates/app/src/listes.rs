//! Listes de termes chargées d'un fichier texte, pour les filtres « Nom » et
//! « Recherche dans le contenu » : un terme, ou une expression régulière, par
//! ligne ; un élément répond s'il répond à l'un d'eux.
//!
//! Le fichier est lu une fois, au chargement : modifié ensuite, il faut le
//! recharger. Codage : UTF-8, ou UTF-16 avec sa marque d'ordre des octets
//! (Bloc-notes de Windows, « Unicode ») ; un fichier qui n'est pas de l'UTF-8
//! valide est lu en Windows-1252. Les lignes vides sont ignorées ; les autres
//! sont gardées telles qu'écrites (les espaces d'une expression régulière
//! comptent), fins de ligne retirées.

use std::path::Path;
use std::sync::Arc;

use oexplore_engine::index::requete::MAX_TERMES;

/// Taille au plus d'un fichier de liste.
pub const MAX_OCTETS: u64 = 16 << 20;

/// Une liste chargée : le nom de son fichier, ses lignes (toutes, pour que
/// les messages citent le bon numéro de ligne) et le nombre de termes (lignes
/// non vides).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Liste {
    pub nom: String,
    pub lignes: Arc<[String]>,
    pub termes: usize,
}

impl Liste {
    /// Lit le fichier `path` ; `Err` dit pourquoi il ne convient pas.
    pub fn charger(path: &Path) -> Result<Liste, String> {
        let nom = path.file_name().map_or_else(|| path.display().to_string(), |f| f.to_string_lossy().into_owned());
        let taille = std::fs::metadata(path).map_err(|e| trf!("« {nom} » illisible : {e}", "“{nom}” unreadable: {e}"))?.len();
        if taille > MAX_OCTETS {
            return Err(trf!("« {nom} » fait {} : une liste de termes en fait {} au plus.", "“{nom}” is {}: a term list is {} at most.", oexplore_engine::catalog::fmt_size(taille), oexplore_engine::catalog::fmt_size(MAX_OCTETS)));
        }
        let octets = std::fs::read(path).map_err(|e| trf!("« {nom} » illisible : {e}", "“{nom}” unreadable: {e}"))?;
        Liste::depuis_octets(nom, &octets)
    }

    /// La liste faite des lignes de `octets`.
    pub fn depuis_octets(nom: String, octets: &[u8]) -> Result<Liste, String> {
        let texte = decoder(octets);
        let lignes: Vec<String> = texte.lines().map(str::to_string).collect();
        let termes = lignes.iter().filter(|l| !l.trim().is_empty()).count();
        if termes == 0 {
            return Err(trf!("« {nom} » ne contient aucun terme : toutes ses lignes sont vides.", "“{nom}” contains no term: all its lines are empty."));
        }
        if termes > MAX_TERMES {
            return Err(trf!("« {nom} » compte {termes} lignes non vides : {MAX_TERMES} termes au plus. Scindez la liste.", "“{nom}” has {termes} non-empty lines: {MAX_TERMES} terms at most. Split the list."));
        }
        Ok(Liste { nom, lignes: lignes.into(), termes })
    }

    /// Les termes : lignes non vides, avec leur numéro (à partir de 1).
    pub fn termes(&self) -> impl Iterator<Item = (usize, &str)> {
        self.lignes.iter().enumerate().filter(|(_, l)| !l.trim().is_empty()).map(|(i, l)| (i + 1, l.as_str()))
    }

    /// « « mots.txt » (12 termes) », pour les résumés et le journal.
    pub fn decrire(&self) -> String {
        trf!("« {} » ({} terme{})", "“{}” ({} term{})", self.nom, self.termes, if self.termes > 1 { "s" } else { "" })
    }

    /// Les premiers termes, pour une infobulle.
    pub fn apercu(&self, n: usize) -> String {
        let mut s: Vec<&str> = self.termes().take(n).map(|t| t.1).collect();
        if self.termes > n {
            s.push("…");
        }
        s.join("\n")
    }
}

/// Texte d'un fichier de liste : UTF-8 (marque d'ordre des octets retirée),
/// UTF-16 petit ou gros boutiste d'après sa marque, sinon Windows-1252.
pub fn decoder(octets: &[u8]) -> String {
    if let Some(r) = octets.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(r).into_owned();
    }
    if let Some((enc, _)) = encoding_rs::Encoding::for_bom(octets) {
        return enc.decode_with_bom_removal(octets).0.into_owned();
    }
    match std::str::from_utf8(octets) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode_without_bom_handling(octets).0.into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lignes_et_codages() {
        let l = Liste::depuis_octets("mots.txt".into(), b"virement\r\n\r\n  \"mot de passe\"\n\t\n Dupont \ndernier").unwrap();
        assert_eq!(&*l.lignes, ["virement", "", "  \"mot de passe\"", "\t", " Dupont ", "dernier"]);
        assert_eq!(l.termes().collect::<Vec<_>>(), [(1, "virement"), (3, "  \"mot de passe\""), (5, " Dupont "), (6, "dernier")]);
        assert_eq!(l.decrire(), "« mots.txt » (4 termes)");
        assert_eq!(l.apercu(2), "virement\n  \"mot de passe\"\n…");
        // UTF-8 avec marque, UTF-16 des deux boutismes, Windows-1252.
        assert_eq!(decoder("\u{FEFF}été\nclé".as_bytes()), "été\nclé");
        let utf16le: Vec<u8> = [0xFF, 0xFE].into_iter().chain("été\r\nclé".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decoder(&utf16le), "été\r\nclé");
        let utf16be: Vec<u8> = [0xFE, 0xFF].into_iter().chain("clé".encode_utf16().flat_map(u16::to_be_bytes)).collect();
        assert_eq!(decoder(&utf16be), "clé");
        assert_eq!(decoder(b"\xe9t\xe9"), "été");
        assert_eq!(Liste::depuis_octets("u.txt".into(), &utf16le).unwrap().termes, 2);
        // Refusées : vide, trop de termes.
        assert!(Liste::depuis_octets("vide.txt".into(), b"\n \r\n").unwrap_err().contains("aucun terme"));
        let trop = "a\n".repeat(MAX_TERMES + 1);
        assert!(Liste::depuis_octets("trop.txt".into(), trop.as_bytes()).unwrap_err().contains("au plus"));
        assert_eq!(Liste::depuis_octets("un.txt".into(), b"seul").unwrap().decrire(), "« un.txt » (1 terme)");
    }

    #[test]
    fn fichier_lu_ou_refuse() {
        let dir = std::env::temp_dir().join(format!("oexplore-listes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("termes.txt");
        std::fs::write(&p, "un\ndeux\n").unwrap();
        assert_eq!(Liste::charger(&p).unwrap().termes, 2);
        assert!(Liste::charger(&dir.join("absent.txt")).unwrap_err().contains("illisible"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

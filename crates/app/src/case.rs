//! Balises de l'examinateur, jeux d'empreintes de référence (fichiers connus
//! à écarter, fichiers recherchés à signaler), et lecture des anciens
//! dossiers d'examen (format 1 : balises, commentaires et empreintes), que
//! « Charger l'affaire » reprend. Les affaires elles-mêmes : `affaire`.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use oexplore_engine::hash::Hashes;

/// Une balise posée par l'examinateur sur un élément : un libellé, sans
/// commentaire (retiré à la cinquante-huitième passe). Un élément peut en
/// porter plusieurs : l'affaire les garde une par ligne, un élément en ayant
/// autant de lignes que de balises (`Balises` pour celles d'un élément).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    /// Court : « à verser au dossier », « photo suspecte »…
    pub label: String,
}

/// Les balises que porte un élément : leurs libellés, sans espaces autour,
/// sans doublon, dans l'ordre du menu Balises. Jamais vide dans
/// `Shared::tags` : un élément qui n'en porte plus n'y figure plus.
pub type Balises = BTreeSet<String>;

impl Tag {
    pub fn is_empty(&self) -> bool {
        self.label.trim().is_empty()
    }
}

/// Balise d'un ancien dossier d'examen, telle qu'elle était écrite : avec son
/// commentaire, relu seulement pour être compté au chargement.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AncienneBalise {
    pub label: String,
    pub comment: String,
}

// ---------------------------------------------------------- jeux d'empreintes

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    /// Fichiers connus et sans intérêt (NSRL, logiciels courants) : à écarter.
    Known,
    /// Fichiers recherchés : à signaler.
    Flagged,
}

impl ListKind {
    pub fn label(self) -> &'static str {
        match self {
            ListKind::Known => tr!("connu", "known"),
            ListKind::Flagged => tr!("À SIGNALER", "NOTABLE"),
        }
    }
}

pub struct HashList {
    pub name: String,
    pub kind: ListKind,
    pub hashes: HashSet<String>,
}

#[derive(Default)]
pub struct HashSets {
    pub lists: Vec<HashList>,
}

/// Empreintes lues dans un texte : toute suite de 32, 40 ou 64 chiffres
/// hexadécimaux (MD5, SHA-1, SHA-256), quel que soit le format autour (liste
/// simple, CSV de la NSRL, sortie de md5sum).
pub fn parse_hashes(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for token in text.split(|c: char| !c.is_ascii_hexdigit()) {
        if matches!(token.len(), 32 | 40 | 64) {
            out.insert(token.to_ascii_lowercase());
        }
    }
    out
}

impl HashSets {
    /// Liste où figure l'une des empreintes du fichier ; une liste « à
    /// signaler » l'emporte sur une liste de fichiers connus. Une empreinte
    /// incomplète (octets non lus, remplacés par des zéros) n'est pas celle du
    /// fichier : elle ne se compare à aucune liste.
    pub fn lookup(&self, h: &Hashes) -> Option<(ListKind, &str)> {
        if !h.complete() {
            return None;
        }
        let hit = |l: &&HashList| l.hashes.contains(&h.md5) || l.hashes.contains(&h.sha1) || l.hashes.contains(&h.sha256);
        self.lists.iter().filter(|l| l.kind == ListKind::Flagged).find(hit).or_else(|| self.lists.iter().find(hit)).map(|l| (l.kind, l.name.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }
}

/// Ce qui dit que deux fichiers ont le même contenu : leur SHA-256 (un MD5 se
/// contrefait : deux contenus différents peuvent porter le même), ou le MD5
/// d'une ancienne affaire qui n'a que lui. `None` : empreinte incomplète, qui ne
/// prouve rien (deux fichiers illisibles de même taille auraient la même).
pub fn cle_de_contenu(h: &Hashes) -> Option<&str> {
    let cle = if h.sha256.is_empty() { &h.md5 } else { &h.sha256 };
    (h.complete() && !cle.is_empty()).then_some(cle.as_str())
}

// ------------------------------------------------- ancien dossier d'examen

/// Élément d'un ancien dossier d'examen.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaseItem {
    pub volume: usize,
    pub path: String,
    pub fs_ref: u64,
    #[serde(default)]
    pub tag: Option<AncienneBalise>,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub missing: u64,
}

/// Ancien dossier d'examen (version 0.2.0, sous le nom de Vestige, avant les
/// affaires) : relu seulement.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaseFile {
    /// Version du format de ce fichier.
    pub format: u32,
    /// Version qui l'a écrit (clé « vestige » : le nom d'alors).
    #[serde(rename = "vestige")]
    pub oexplore: String,
    pub saved: String,
    pub examiner: String,
    pub case_number: String,
    /// Preuve examinée : chemin, taille, mode logique.
    pub evidence: String,
    pub evidence_size: u64,
    pub logical: bool,
    pub stored_hashes: Vec<(String, String)>,
    /// Empreintes de l'image calculées pendant la session : MD5, SHA-1, SHA-256.
    pub image_hashes: Option<(String, String, String)>,
    pub items: Vec<CaseItem>,
}

pub const CASE_FORMAT: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empreintes_lues_dans_tout_format() {
        let nsrl = "\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\"\n\"0000002D9D62AEBE1E0E9DB6C4C4C7C16A163D2C\",\"1D6EBB5A789ABD108FF578263E1F40F3\",\"FFFFFFFF\",\"x.dll\"\n";
        let h = parse_hashes(nsrl);
        assert!(h.contains("0000002d9d62aebe1e0e9db6c4c4c7c16a163d2c"));
        assert!(h.contains("1d6ebb5a789abd108ff578263e1f40f3"));
        assert!(!h.contains("ffffffff"));
        let sets = HashSets {
            lists: vec![
                HashList { name: "NSRL".into(), kind: ListKind::Known, hashes: h.clone() },
                HashList { name: "Recherchés".into(), kind: ListKind::Flagged, hashes: h },
            ],
        };
        let f = Hashes { md5: "1d6ebb5a789abd108ff578263e1f40f3".into(), ..Default::default() };
        assert_eq!(sets.lookup(&f), Some((ListKind::Flagged, "Recherchés")));
        // Point 15 de la revue du 27 décembre : une empreinte incomplète ne se compare à rien.
        assert_eq!(sets.lookup(&Hashes { missing: 512, ..f }), None);
    }

    /// Même point : deux fichiers sont des doublons par leur SHA-256, pas par un
    /// MD5 qui se contrefait, et jamais sur des empreintes incomplètes.
    #[test]
    fn contenu_identique_au_sha256() {
        let h = |md5: &str, sha256: &str, missing| Hashes { md5: md5.into(), sha1: String::new(), sha256: sha256.into(), missing };
        assert_ne!(cle_de_contenu(&h("m", "a", 0)), cle_de_contenu(&h("m", "b", 0)));
        assert_eq!(cle_de_contenu(&h("m", "a", 0)), Some("a"));
        assert_eq!(cle_de_contenu(&h("m", "", 0)), Some("m"), "ancienne affaire, MD5 seul");
        assert_eq!(cle_de_contenu(&h("m", "a", 1)), None);
        assert_eq!(cle_de_contenu(&h("", "", 0)), None);
    }
}

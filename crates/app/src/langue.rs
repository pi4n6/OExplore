//! Langue de l'interface (menu Aide > Langue) : l'anglais par défaut, ou le
//! français. Gardée avec les réglages (app.ron) ; les textes eux-mêmes sont
//! écrits dans les deux langues là où ils servent (`tr!`, `trf!`, `trm!` du
//! moteur, qui lit la langue choisie).

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Langue de l'interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Langue {
    /// English : la langue par défaut.
    #[default]
    Anglais,
    /// Français.
    Francais,
}

impl Langue {
    /// Les langues, dans l'ordre du menu.
    pub const TOUTES: [Langue; 2] = [Langue::Francais, Langue::Anglais];

    /// Nom de la langue, écrit dans cette langue : c'est ainsi qu'on la
    /// reconnaît dans le menu, quelle que soit la langue du moment.
    pub fn nom(self) -> &'static str {
        match self {
            Langue::Francais => "Français",
            Langue::Anglais => "English",
        }
    }

    /// Code écrit dans les réglages : « en » ou « fr ».
    fn code(self) -> &'static str {
        match self {
            Langue::Francais => "fr",
            Langue::Anglais => "en",
        }
    }
}

impl Serialize for Langue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

/// Lecture tolérante : un code inconnu (fichier retouché, langue d'une
/// version plus récente) donne la langue par défaut, sans faire perdre les
/// autres réglages.
impl<'de> Deserialize<'de> for Langue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Langue, D::Error> {
        let code = String::deserialize(d)?;
        Ok(Langue::TOUTES.into_iter().find(|l| l.code() == code.trim()).unwrap_or_default())
    }
}

/// Applique la langue aux textes produits désormais, dans tout le programme.
/// Pendant les essais, au fil de l'essai seulement : les essais tournent en
/// parallèle, et les autres gardent leur langue (le français).
pub fn appliquer(langue: Langue) {
    let anglais = langue == Langue::Anglais;
    #[cfg(not(test))]
    oexplore_engine::langue::regler(anglais);
    #[cfg(test)]
    oexplore_engine::langue::regler_sur_ce_fil(Some(anglais));
}

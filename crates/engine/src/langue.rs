//! Langue des textes montrés à l'examinateur : français ou anglais.
//!
//! Chaque texte est écrit dans les deux langues, là où il sert : `tr!` pour
//! un texte fixe, `trf!` pour un texte composé (`format!`), `trm!` pour une
//! autre macro de mise en forme (`write!`, `writeln!`, `bail!`, `anyhow!`…).
//! Le choix de la langue se lit ici, au moment où le texte est produit.
//!
//! Le moteur parle français tant qu'on ne lui demande rien d'autre (outil en
//! ligne de commande, essais). L'application règle la langue au démarrage,
//! d'après ses réglages (Aide > Langue, l'anglais par défaut), et à chaque
//! changement : les textes produits ensuite suivent ; un résultat déjà
//! calculé garde la langue de son calcul.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

/// Langue de tout le programme : l'anglais si vrai.
static ANGLAIS: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Langue imposée à un seul fil, par-dessus celle du programme : pour les
    /// essais, qui tournent en parallèle et ne doivent pas se gêner.
    static SUR_CE_FIL: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Les textes sont-ils à écrire en anglais ?
#[inline]
pub fn anglais() -> bool {
    SUR_CE_FIL.with(Cell::get).unwrap_or_else(|| ANGLAIS.load(Ordering::Relaxed))
}

/// Règle la langue de tout le programme : l'anglais si vrai, sinon le français.
pub fn regler(anglais: bool) {
    ANGLAIS.store(anglais, Ordering::Relaxed);
}

/// Impose une langue au fil courant seulement (`None` : celle du programme).
/// Sert aux essais.
pub fn regler_sur_ce_fil(anglais: Option<bool>) {
    SUR_CE_FIL.with(|c| c.set(anglais));
}

/// Évalue `f` en français, quelle que soit la langue de l'interface : pour ce
/// qui est une donnée et non un texte de l'interface (noms des éléments
/// qu'OExplore ajoute à l'arborescence, enregistrés dans les affaires et les
/// exports), qui ne doit pas dépendre de la langue du moment.
pub fn en_francais<T>(f: impl FnOnce() -> T) -> T {
    let avant = SUR_CE_FIL.with(|c| c.replace(Some(false)));
    let r = f();
    SUR_CE_FIL.with(|c| c.set(avant));
    r
}

/// Texte fixe dans les deux langues : `tr!("Fichier", "File")`.
#[macro_export]
macro_rules! tr {
    ($fr:expr, $en:expr $(,)?) => {
        if $crate::langue::anglais() {
            $en
        } else {
            $fr
        }
    };
}

/// Texte composé dans les deux langues, comme `format!` :
/// `trf!("{n} fichier(s)", "{n} file(s)")`, `trf!("de {}", "of {}", x)`.
/// Les deux modèles prennent les mêmes arguments.
#[macro_export]
macro_rules! trf {
    ($fr:literal, $en:literal $($reste:tt)*) => {
        if $crate::langue::anglais() {
            ::std::format!($en $($reste)*)
        } else {
            ::std::format!($fr $($reste)*)
        }
    };
}

/// Toute autre macro de mise en forme, dans les deux langues :
/// `trm!(writeln!(f, "Taille : {}", "Size: {}", t))`, `trm!(anyhow::anyhow!("vide", "empty"))`.
#[macro_export]
macro_rules! trm {
    ($($m:ident)::+ !($fr:literal, $en:literal $($reste:tt)*)) => {
        if $crate::langue::anglais() {
            $($m)::+!($en $($reste)*)
        } else {
            $($m)::+!($fr $($reste)*)
        }
    };
    ($($m:ident)::+ !($d:expr, $fr:literal, $en:literal $($reste:tt)*)) => {
        if $crate::langue::anglais() {
            $($m)::+!($d, $en $($reste)*)
        } else {
            $($m)::+!($d, $fr $($reste)*)
        }
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn langue_du_fil_et_du_programme() {
        // Le programme parle français par défaut ; ce fil seulement, en anglais.
        assert_eq!(tr!("Fichier", "File"), "Fichier");
        super::regler_sur_ce_fil(Some(true));
        assert_eq!(tr!("Fichier", "File"), "File");
        let n = 2;
        assert_eq!(trf!("{n} fichier(s) de {}", "{n} file(s) of {}", "a"), "2 file(s) of a");
        let mut s = String::new();
        use std::fmt::Write as _;
        trm!(write!(s, "Taille : {}", "Size: {}", 3)).unwrap();
        assert_eq!(s, "Size: 3");
        // Un autre fil garde la langue du programme.
        assert_eq!(std::thread::spawn(|| tr!("Fichier", "File")).join().unwrap(), "Fichier");
        super::regler_sur_ce_fil(None);
        assert_eq!(trf!("{n} fichier(s)", "{n} file(s)"), "2 fichier(s)");
    }

    /// Ce qui est une donnée (noms de l'arborescence) s'écrit en français
    /// dans les deux langues ; l'affichage suit la langue choisie : tailles,
    /// milliers, noms des types de fichiers, mention de date locale.
    #[test]
    fn donnees_en_francais_affichage_dans_la_langue() {
        use crate::catalog::fmt_size;
        use crate::sig;
        super::regler_sur_ce_fil(Some(true));
        assert_eq!(super::en_francais(|| tr!("Fichier", "File")), "Fichier");
        assert_eq!(tr!("Fichier", "File"), "File", "la langue du fil revient après");
        assert_eq!((fmt_size(0), fmt_size(1536), fmt_size(5 << 30)), ("0 B".to_string(), "1.5 KiB".to_string(), "5.0 GiB".to_string()));
        assert_eq!(crate::geometry::group(1_234_567), "1,234,567");
        assert_eq!(sig::type_label("Disque virtuel VHD"), "VHD virtual disk");
        assert_eq!(sig::type_label("PNG"), "PNG", "un nom sans traduction reste tel quel");
        assert_eq!(crate::os::when_local(Some(0)), "1970-01-01 00:00:00 (local)");
        assert_eq!(crate::carve::Reliability::Partial.folder(), "Partiels (non fiables)", "dossier de $Carving : une donnée");
        super::regler_sur_ce_fil(Some(false));
        assert_eq!((fmt_size(0), fmt_size(1536)), ("0 o".to_string(), "1,5 Kio".to_string()));
        assert_eq!(crate::geometry::group(1_234_567), "1\u{a0}234\u{a0}567");
        assert_eq!(sig::type_label("Disque virtuel VHD"), "Disque virtuel VHD");
        assert_eq!(crate::os::when_local(Some(0)), "1970-01-01 00:00:00 (locale)");
        super::regler_sur_ce_fil(None);
    }

    /// Chaque nom de type de la table des signatures a sa traduction, et les
    /// traductions ne se confondent pas.
    #[test]
    fn noms_des_types_traduits() {
        super::regler_sur_ce_fil(Some(true));
        let mut vus: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        let mut sans = Vec::new();
        for t in crate::sig::TYPES {
            let en = crate::sig::type_label(t.name);
            // Un nom fait de sigles et de noms propres (« PNG », « Word (DOCX) ») se garde tel quel.
            if en == t.name && t.name.chars().any(|c| "éèêàùçôîÉ".contains(c)) {
                sans.push(t.name);
            }
            if let Some(autre) = vus.insert(en, t.name) {
                assert_eq!(autre, t.name, "« {en} » traduit deux noms");
            }
        }
        super::regler_sur_ce_fil(None);
        assert!(sans.is_empty(), "noms de types sans traduction : {sans:?}");
    }
}

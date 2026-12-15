//! Format d'affichage des dates : l'ordre du jour, du mois et de l'année, et
//! les séparateurs (« JJ/MM/AAAA HH:MM:SS »), choisi par l'examinateur
//! (Réglages > Paramètres > Horodatage).
//!
//! Un format montre toujours les six éléments, l'année sur quatre chiffres :
//! une date affichée ne perd ni précision ni sens (une année sur deux chiffres
//! confondrait 1924 et 2024 ; sans les secondes, deux instants distincts se
//! liraient pareil). Le format ne change que l'écriture : ni le fuseau, ni la
//! date elle-même.
//!
//! Le réglage vaut pour tout ce qui est montré (`catalog::fmt_time`,
//! `catalog::fmt_stamp`). Ce qui doit rester lisible par un programme (noms de
//! fichiers horodatés, instants notés dans l'affaire, cellules de l'analyse du
//! système triées comme du texte, texte indexé) s'écrit en ISO 8601 quel que
//! soit le réglage (`catalog::fmt_time_iso`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use crate::catalog::Stamp;

/// Format par défaut : ISO 8601, qui se trie comme du texte.
pub const ISO: &str = "AAAA-MM-JJ HH:MM:SS";

/// Longueur maximale d'un motif, en caractères.
pub const LONGUEUR_MAX: usize = 40;

/// Ce qu'un motif peut contenir, pour les messages.
pub fn aide() -> &'static str {
    tr!("AAAA (année), MM (mois), JJ (jour), HH (heure, de 00 à 23), MM (minutes), SS (secondes)", "YYYY (year), MM (month), DD (day), HH (hour, from 00 to 23), MM (minutes), SS (seconds)")
}

/// Élément d'une date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Champ {
    Annee,
    Mois,
    Jour,
    Heure,
    Minute,
    Seconde,
}

impl Champ {
    const TOUS: [Champ; 6] = [Champ::Annee, Champ::Mois, Champ::Jour, Champ::Heure, Champ::Minute, Champ::Seconde];

    fn lettres(self) -> &'static str {
        match self {
            Champ::Annee => "AAAA",
            Champ::Mois | Champ::Minute => "MM",
            Champ::Jour => "JJ",
            Champ::Heure => "HH",
            Champ::Seconde => "SS",
        }
    }

    fn nom(self) -> &'static str {
        match self {
            Champ::Annee => tr!("l'année (AAAA)", "the year (YYYY)"),
            Champ::Mois => tr!("le mois (MM)", "the month (MM)"),
            Champ::Jour => tr!("le jour (JJ)", "the day (DD)"),
            Champ::Heure => tr!("l'heure (HH)", "the hour (HH)"),
            Champ::Minute => tr!("les minutes (MM, après HH ou avant SS)", "the minutes (MM, after HH or before SS)"),
            Champ::Seconde => tr!("les secondes (SS)", "the seconds (SS)"),
        }
    }

    fn est_date(self) -> bool {
        matches!(self, Champ::Annee | Champ::Mois | Champ::Jour)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Morceau {
    Champ(Champ),
    Texte(String),
}

/// Ordre du jour, du mois et de l'année dans un format : sert à lire une date
/// saisie (filtres de dates) dans l'ordre où elle est montrée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrdreDate {
    AnneeMoisJour,
    JourMoisAnnee,
    MoisJourAnnee,
    /// Un autre ordre (« MM/AAAA/JJ ») : seules les dates saisies année en tête se lisent.
    Autre,
}

/// Format d'affichage des dates, vérifié : les six éléments, une fois chacun.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatDate {
    morceaux: Vec<Morceau>,
}

impl Default for FormatDate {
    fn default() -> FormatDate {
        FormatDate::iso()
    }
}

/// Date civile d'un instant en secondes (UTC, ou heure telle qu'écrite) :
/// (année, mois, jour, heure, minute, seconde). Algorithme de Howard Hinnant.
pub fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs / 60 % 60, secs % 60)
}

impl FormatDate {
    /// « AAAA-MM-JJ HH:MM:SS ».
    pub fn iso() -> FormatDate {
        let t = |s: &str| Morceau::Texte(s.into());
        let c = Morceau::Champ;
        FormatDate {
            morceaux: vec![c(Champ::Annee), t("-"), c(Champ::Mois), t("-"), c(Champ::Jour), t(" "), c(Champ::Heure), t(":"), c(Champ::Minute), t(":"), c(Champ::Seconde)],
        }
    }

    /// Lit un motif : « JJ/MM/AAAA HH:MM:SS », « dd:mm:yyyy hh:mm:ss »,
    /// « MM/DD/YYYY HH:mm:ss »… Lettres françaises ou anglaises, majuscules ou
    /// minuscules ; « MM » est le mois, ou les minutes juste après l'heure ou
    /// juste avant les secondes. Tout signe autre qu'une lettre ou un chiffre
    /// sépare les éléments. `Err` : pourquoi le motif ne convient pas.
    pub fn lire(motif: &str) -> Result<FormatDate, String> {
        let motif = motif.trim();
        if motif.is_empty() {
            return Err(trf!("format vide : {AIDE}", "empty format: {AIDE}", AIDE = aide()));
        }
        if motif.chars().count() > LONGUEUR_MAX {
            return Err(trf!("format trop long ({LONGUEUR_MAX} caractères au plus)", "format too long ({LONGUEUR_MAX} characters at most)"));
        }
        // Lettres groupées (« jj », « AAAA ») et séparateurs entre elles.
        enum Piece {
            Fixe(Champ),
            MoisOuMinute,
            Texte(String),
        }
        let mut pieces = Vec::new();
        let mut it = motif.chars().peekable();
        while let Some(c) = it.next() {
            if c.is_numeric() {
                return Err(trf!("« {c} » : un chiffre ne peut pas servir de séparateur", "“{c}”: a digit cannot serve as a separator"));
            }
            if !c.is_alphabetic() {
                let mut s = String::from(c);
                while let Some(&n) = it.peek().filter(|n| !n.is_alphanumeric()) {
                    s.push(n);
                    it.next();
                }
                pieces.push(Piece::Texte(s));
                continue;
            }
            let k = c.to_ascii_lowercase();
            let mut s = String::from(c);
            while let Some(&n) = it.peek().filter(|n| n.is_ascii_alphabetic() && n.to_ascii_lowercase() == k) {
                s.push(n);
                it.next();
            }
            pieces.push(match (k, s.chars().count()) {
                ('a' | 'y', 4) => Piece::Fixe(Champ::Annee),
                ('a' | 'y', 2) => return Err(trf!("« {s} » : une année sur deux chiffres ne dit pas le siècle (1924 ou 2024 ?) ; écrivez AAAA", "“{s}”: a two-digit year does not say the century (1924 or 2024?); write YYYY")),
                ('j' | 'd', 2) => Piece::Fixe(Champ::Jour),
                ('h', 2) => Piece::Fixe(Champ::Heure),
                ('m', 2) => Piece::MoisOuMinute,
                ('s', 2) => Piece::Fixe(Champ::Seconde),
                _ => return Err(trf!("« {s} » n'est pas reconnu : {AIDE}", "“{s}” is not recognized: {AIDE}", AIDE = aide())),
            });
        }
        // « MM » : les minutes juste après l'heure ou juste avant les secondes
        // (séparateurs mis à part), le mois ailleurs.
        let rangs: Vec<usize> = (0..pieces.len()).filter(|&i| !matches!(pieces[i], Piece::Texte(_))).collect();
        let mut morceaux = Vec::with_capacity(pieces.len());
        for (i, p) in pieces.iter().enumerate() {
            morceaux.push(match p {
                Piece::Texte(s) => Morceau::Texte(s.clone()),
                Piece::Fixe(c) => Morceau::Champ(*c),
                Piece::MoisOuMinute => {
                    let k = rangs.iter().position(|&r| r == i).unwrap_or(0);
                    let avant = k.checked_sub(1).and_then(|k| rangs.get(k)).map(|&r| &pieces[r]);
                    let apres = rangs.get(k + 1).map(|&r| &pieces[r]);
                    let minute = matches!(avant, Some(Piece::Fixe(Champ::Heure))) || matches!(apres, Some(Piece::Fixe(Champ::Seconde)));
                    Morceau::Champ(if minute { Champ::Minute } else { Champ::Mois })
                }
            });
        }
        for c in Champ::TOUS {
            match morceaux.iter().filter(|m| **m == Morceau::Champ(c)).count() {
                1 => {}
                0 => return Err(trf!("il manque {} : {AIDE}", "{} is missing: {AIDE}", c.nom(), AIDE = aide())),
                _ => return Err(trf!("{} apparaît plusieurs fois", "{} appears several times", capitale(c.nom()))),
            }
        }
        Ok(FormatDate { morceaux })
    }

    /// Le motif, en lettres françaises : « JJ/MM/AAAA HH:MM:SS ».
    pub fn motif(&self) -> String {
        self.morceaux
            .iter()
            .map(|m| match m {
                Morceau::Champ(c) => c.lettres(),
                Morceau::Texte(t) => t.as_str(),
            })
            .collect()
    }

    /// Le motif dans les lettres de la langue de l'interface : « DD/MM/YYYY
    /// HH:MM:SS » en anglais, les lettres françaises sinon. Le réglage, lui,
    /// garde les lettres françaises (`motif`) : `lire` accepte les deux.
    pub fn motif_affiche(&self) -> String {
        if !crate::langue::anglais() {
            return self.motif();
        }
        self.morceaux
            .iter()
            .map(|m| match m {
                Morceau::Champ(Champ::Annee) => "YYYY",
                Morceau::Champ(Champ::Jour) => "DD",
                Morceau::Champ(c) => c.lettres(),
                Morceau::Texte(t) => t.as_str(),
            })
            .collect()
    }

    pub fn est_iso(&self) -> bool {
        *self == FormatDate::iso()
    }

    /// Un instant en secondes, à la seconde.
    pub fn ecrire(&self, t: i64) -> String {
        self.ecrire_stamp(Stamp::secs(t), 0)
    }

    /// Un instant, avec `precision` chiffres après la virgule, accolés aux secondes.
    pub fn ecrire_stamp(&self, s: Stamp, precision: u8) -> String {
        let (y, mo, d, h, mi, se) = civil(s.secs);
        let p = precision.min(9) as usize;
        let mut out = String::with_capacity(24 + p);
        for m in &self.morceaux {
            let _ = match m {
                Morceau::Texte(t) => out.write_str(t),
                Morceau::Champ(Champ::Annee) => write!(out, "{y:04}"),
                Morceau::Champ(Champ::Mois) => write!(out, "{mo:02}"),
                Morceau::Champ(Champ::Jour) => write!(out, "{d:02}"),
                Morceau::Champ(Champ::Heure) => write!(out, "{h:02}"),
                Morceau::Champ(Champ::Minute) => write!(out, "{mi:02}"),
                Morceau::Champ(Champ::Seconde) if p > 0 => write!(out, "{se:02},{}", &format!("{:09}", s.nanos)[..p]),
                Morceau::Champ(Champ::Seconde) => write!(out, "{se:02}"),
            };
        }
        out
    }

    /// Ordre du jour, du mois et de l'année.
    pub fn ordre_date(&self) -> OrdreDate {
        let ordre: Vec<Champ> = self.champs().filter(|c| c.est_date()).collect();
        match ordre.as_slice() {
            [Champ::Annee, Champ::Mois, Champ::Jour] => OrdreDate::AnneeMoisJour,
            [Champ::Jour, Champ::Mois, Champ::Annee] => OrdreDate::JourMoisAnnee,
            [Champ::Mois, Champ::Jour, Champ::Annee] => OrdreDate::MoisJourAnnee,
            _ => OrdreDate::Autre,
        }
    }

    /// Séparateur entre les deux premiers éléments de la date, s'il tient en un
    /// signe autre qu'une espace : « / » pour « JJ/MM/AAAA ».
    pub fn separateur_date(&self) -> Option<char> {
        let premier = self.morceaux.iter().position(|m| matches!(m, Morceau::Champ(c) if c.est_date()))?;
        match (self.morceaux.get(premier + 1), self.morceaux.get(premier + 2)) {
            (Some(Morceau::Texte(t)), Some(Morceau::Champ(c))) if c.est_date() => {
                let mut sig = t.chars();
                match (sig.next(), sig.next()) {
                    (Some(s), None) if !s.is_whitespace() => Some(s),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn champs(&self) -> impl Iterator<Item = Champ> + '_ {
        self.morceaux.iter().filter_map(|m| match m {
            Morceau::Champ(c) => Some(*c),
            Morceau::Texte(_) => None,
        })
    }
}

fn capitale(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// Format réglé ; `None` : ISO 8601.
static REGLE: RwLock<Option<FormatDate>> = RwLock::new(None);

/// Change à chaque nouveau format réglé : de quoi refaire ce qui en dépend.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Règle le format de tout ce qui est montré ensuite.
pub fn regler(f: FormatDate) {
    let f = (!f.est_iso()).then_some(f);
    let mut g = REGLE.write().unwrap_or_else(|e| e.into_inner());
    if *g != f {
        *g = f;
        GENERATION.fetch_add(1, Ordering::Relaxed);
    }
}

/// Le format réglé.
pub fn actuel() -> FormatDate {
    avec(|f| f.cloned().unwrap_or_default())
}

/// Numéro du format réglé : il change avec lui.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// Vrai si le format réglé est l'ISO 8601.
pub fn est_iso() -> bool {
    avec(|f| f.is_none())
}

/// Le format réglé (`None` : ISO 8601), sans le copier.
pub(crate) fn avec<R>(f: impl FnOnce(Option<&FormatDate>) -> R) -> R {
    let g = REGLE.read().unwrap_or_else(|e| e.into_inner());
    f(g.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2024-03-15 14:30:07 UTC.
    const T: i64 = 1_710_513_007;

    #[test]
    fn motifs_lus_et_ecrits() {
        let f = FormatDate::lire("dd:mm:yyyy hh:mm:ss").unwrap();
        assert_eq!(f.motif(), "JJ:MM:AAAA HH:MM:SS");
        assert_eq!(f.ecrire(T), "15:03:2024 14:30:07");
        assert_eq!(FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap().ecrire(T), "15/03/2024 14:30:07");
        // Majuscules et minuscules à la Java : MM le mois, mm les minutes, d'après leur place.
        assert_eq!(FormatDate::lire("MM/dd/yyyy HH:mm:ss").unwrap().ecrire(T), "03/15/2024 14:30:07");
        // L'heure d'abord : le premier MM est celui des minutes, le second celui du mois.
        let f = FormatDate::lire("HH:MM:SS JJ.MM.AAAA").unwrap();
        assert_eq!(f.ecrire(T), "14:30:07 15.03.2024");
        // Sans séparateur, et séparateurs de plusieurs signes.
        assert_eq!(FormatDate::lire("AAAAMMJJ HHMMSS").unwrap().ecrire(T), "20240315 143007");
        assert_eq!(FormatDate::lire("  JJ / MM / AAAA — HH:MM:SS ").unwrap().ecrire(T), "15 / 03 / 2024 — 14:30:07");
        // L'ISO 8601, par défaut, écrit comme avant.
        assert!(FormatDate::lire(ISO).unwrap().est_iso());
        assert!(FormatDate::default().est_iso());
        assert_eq!(FormatDate::iso().ecrire(T), "2024-03-15 14:30:07");
        assert_eq!(FormatDate::iso().ecrire(0), "1970-01-01 00:00:00");
    }

    #[test]
    fn fraction_accolee_aux_secondes() {
        let s = Stamp { secs: T, nanos: 123_456_700 };
        assert_eq!(FormatDate::iso().ecrire_stamp(s, 7), "2024-03-15 14:30:07,1234567");
        assert_eq!(FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap().ecrire_stamp(s, 2), "15/03/2024 14:30:07,12");
        // Secondes au milieu du motif : la fraction les suit, pas la fin.
        assert_eq!(FormatDate::lire("HH:MM:SS JJ/MM/AAAA").unwrap().ecrire_stamp(s, 3), "14:30:07,123 15/03/2024");
        assert_eq!(FormatDate::iso().ecrire_stamp(s, 0), "2024-03-15 14:30:07");
    }

    #[test]
    fn motifs_refuses() {
        for (motif, dit) in [
            ("", "vide"),
            ("JJ/MM/AA HH:MM:SS", "deux chiffres"),
            ("JJ/MM/AAAA HH:MM", "secondes"),
            ("JJ/MM/AAAA", "heure"),
            ("JJ/AAAA HH:MM:SS", "mois"),
            ("JJ/MM/AAAA HH:MM:SS JJ", "plusieurs fois"),
            ("JJ/MM/AAAA HH:MM:SS.fff", "« fff »"),
            ("JJ/MM/AAAA à HH:MM:SS", "« à »"),
            ("JJ1MM/AAAA HH:MM:SS", "chiffre"),
            ("J/M/AAAA HH:MM:SS", "« J »"),
        ] {
            let e = FormatDate::lire(motif).expect_err(motif);
            assert!(e.contains(dit), "{motif} : {e}");
        }
        assert!(FormatDate::lire(&format!("{}{}", ISO, "-".repeat(LONGUEUR_MAX))).is_err());
    }

    #[test]
    fn ordre_et_separateur() {
        let lu = |m: &str| FormatDate::lire(m).unwrap();
        assert_eq!((FormatDate::iso().ordre_date(), FormatDate::iso().separateur_date()), (OrdreDate::AnneeMoisJour, Some('-')));
        assert_eq!((lu("JJ/MM/AAAA HH:MM:SS").ordre_date(), lu("JJ/MM/AAAA HH:MM:SS").separateur_date()), (OrdreDate::JourMoisAnnee, Some('/')));
        assert_eq!(lu("MM.JJ.AAAA HH:MM:SS").ordre_date(), OrdreDate::MoisJourAnnee);
        assert_eq!(lu("HH:MM:SS JJ:MM:AAAA").separateur_date(), Some(':'));
        assert_eq!(lu("MM/AAAA/JJ HH:MM:SS").ordre_date(), OrdreDate::Autre);
        assert_eq!(lu("JJ MM AAAA HH:MM:SS").separateur_date(), None);
        assert_eq!(lu("JJ // MM // AAAA HH:MM:SS").separateur_date(), None);
    }

    #[test]
    fn dates_extremes_sans_panique() {
        let f = FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap();
        for t in [i64::MIN / 2, -62_135_596_800, -1, 253_402_300_799, i64::MAX / 2] {
            let _ = (f.ecrire(t), f.ecrire_stamp(Stamp { secs: t, nanos: u32::MAX }, 9));
        }
        assert_eq!(f.ecrire(-1), "31/12/1969 23:59:59");
        assert_eq!(f.ecrire(253_402_300_799), "31/12/9999 23:59:59");
    }
}

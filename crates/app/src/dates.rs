//! Affichage des dates : précision d'origine, base (UTC ou heure locale),
//! fuseau horaire appliqué à la preuve, et format choisi par l'examinateur
//! (« JJ/MM/AAAA HH:MM:SS »…, voir `oexplore_engine::format_dates`).
//!
//! Quand l'examinateur applique un fuseau à la preuve (Réglages > Paramètres >
//! Horodatage), les dates que le système a enregistrées en UTC (NTFS, ext4,
//! APFS, HFS+, courriels, navigation web…) sont montrées à l'heure de ce
//! fuseau, avec leur décalage. Une date écrite à l'heure locale du poste
//! d'origine, sans fuseau (FAT, certaines dates exFAT, ZIP, journaux de
//! certains systèmes), n'est jamais présentée comme de l'UTC, ni convertie :
//! le fuseau ne s'y applique pas, elle est montrée telle qu'écrite.
//!
//! Les règles des fuseaux (heure d'été, changements d'autrefois) viennent de la
//! base IANA intégrée à OExplore (`jiff-tzdb`) : la même sur tous les postes
//! d'examen, quelle que soit celle du système.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use jiff::tz::{AmbiguousOffset, Offset, TimeZone, TimeZoneDatabase};
use jiff::Timestamp;
use oexplore_engine::catalog::{days_from_civil, Node, Stamp, TimeBasis, Volume};
use oexplore_engine::format_dates::{self, FormatDate};
use serde::{Deserialize, Serialize};

/// Base des fuseaux IANA intégrée à OExplore. Jamais celle du système : un même
/// fuseau donne les mêmes dates sur tous les postes d'examen.
fn base() -> &'static TimeZoneDatabase {
    static BASE: OnceLock<TimeZoneDatabase> = OnceLock::new();
    BASE.get_or_init(TimeZoneDatabase::bundled)
}

/// Version de la base des fuseaux intégrée (« 2026f »).
pub fn version_base() -> &'static str {
    jiff_tzdb::VERSION
}

/// Bornes du décalage fixe, en minutes : de UTC−12:00 à UTC+14:00.
pub const FIXE: std::ops::RangeInclusive<i32> = -12 * 60..=14 * 60;

/// Fuseau horaire choisi par l'examinateur.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fuseau {
    /// Fuseau de la base IANA (« Europe/Paris ») : il suit les changements
    /// d'heure, ceux d'aujourd'hui comme ceux d'autrefois.
    Iana(String),
    /// Décalage fixe par rapport à l'UTC, en minutes : sans changement d'heure.
    Fixe(i32),
}

impl Default for Fuseau {
    fn default() -> Fuseau {
        Fuseau::Iana("UTC".into())
    }
}

impl Fuseau {
    /// Nom à montrer : « Europe/Paris », « UTC+01:00 (décalage fixe) ».
    pub fn nom(&self) -> String {
        match self {
            Fuseau::Iana(n) => n.clone(),
            Fuseau::Fixe(m) => trf!("{} (décalage fixe)", "{} (fixed offset)", fmt_decalage(m * 60)),
        }
    }

    /// Le fuseau tel que la base le connaît ; `Err` : nom inconnu de la base intégrée.
    pub fn zone(&self) -> Result<TimeZone, String> {
        match self {
            Fuseau::Iana(n) => base().get(n).map_err(|_| trf!("fuseau « {n} » inconnu de la base IANA intégrée ({})", "time zone “{n}” unknown to the built-in IANA database ({})", version_base())),
            Fuseau::Fixe(m) => Offset::from_seconds((*m).clamp(*FIXE.start(), *FIXE.end()) * 60).map(TimeZone::fixed).map_err(|e| e.to_string()),
        }
    }

    /// Le fuseau vérifié, sous son nom exact dans la base (« europe/paris »
    /// devient « Europe/Paris ») ; un décalage fixe ramené dans ses bornes.
    /// `None` : nom inconnu de la base intégrée.
    pub fn verifie(&self) -> Option<Fuseau> {
        match self {
            Fuseau::Iana(_) => {
                let tz = self.zone().ok()?;
                Some(Fuseau::Iana(tz.iana_name()?.to_string()))
            }
            Fuseau::Fixe(m) => Some(Fuseau::Fixe((*m).clamp(*FIXE.start(), *FIXE.end()))),
        }
    }

    /// L'UTC lui-même : afficher « dans le fuseau » ne change rien.
    pub fn est_utc(&self) -> bool {
        match self {
            Fuseau::Iana(n) => matches!(n.to_ascii_uppercase().as_str(), "UTC" | "ETC/UTC" | "ETC/UCT" | "ETC/ZULU" | "ETC/UNIVERSAL" | "UCT" | "ZULU" | "UNIVERSAL"),
            Fuseau::Fixe(m) => *m == 0,
        }
    }
}

/// « UTC+01:00 », « UTC−05:30 » ; les secondes seulement quand il y en a
/// (temps moyen local d'avant 1911 à Paris : « UTC+00:09:21 »).
pub fn fmt_decalage(secs: i32) -> String {
    format!("UTC{}", fmt_decalage_court(secs))
}

/// « +01:00 », « −05:30 ».
fn fmt_decalage_court(secs: i32) -> String {
    let sign = if secs < 0 { '−' } else { '+' };
    let a = secs.unsigned_abs();
    if a.is_multiple_of(60) {
        format!("{sign}{:02}:{:02}", a / 3600, a / 60 % 60)
    } else {
        format!("{sign}{:02}:{:02}:{:02}", a / 3600, a / 60 % 60, a % 60)
    }
}

/// Décalage, en secondes, du fuseau à l'instant `utc` ; `None` hors de la plage
/// que la base sait traiter (années −9999 à 9999).
fn decalage_instant(tz: &TimeZone, utc: i64) -> Option<i32> {
    Timestamp::from_second(utc).ok().map(|t| tz.to_offset(t).seconds())
}

/// Décalage d'une heure civile `mur` (secondes comptées comme si c'était de
/// l'UTC) dans le fuseau : pour lire une borne de filtre saisie à l'heure du
/// fuseau. Heure inexistante (avance de l'heure) ou double (recul) : le
/// décalage d'avant le changement, comme le font la plupart des systèmes.
fn decalage_mur(tz: &TimeZone, mur: i64) -> Option<i32> {
    let civil = Offset::UTC.to_datetime(Timestamp::from_second(mur).ok()?);
    let off = match tz.to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Unambiguous { offset } => offset.seconds(),
        AmbiguousOffset::Gap { before, .. } | AmbiguousOffset::Fold { before, .. } => before.seconds(),
    };
    // L'instant obtenu doit rester dans la plage de la base.
    Timestamp::from_second(mur - i64::from(off)).ok()?;
    Some(off)
}

/// Comment montrer les dates de la preuve : le fuseau que l'examinateur lui a
/// appliqué, s'il y en a un, et le format des dates.
///
/// Le fuseau ne vaut que pour les dates enregistrées en UTC (NTFS, ext4, APFS,
/// HFS+, courriels, navigation web…) : elles sont montrées à son heure. Une
/// date écrite à l'heure locale du poste d'origine, sans fuseau (FAT, certaines
/// dates exFAT, ZIP), n'est jamais convertie ni affublée d'un décalage : elle
/// est montrée telle qu'écrite. Le format ne change que l'écriture des dates,
/// jamais leur valeur.
#[derive(Clone)]
pub struct Horloge {
    zone: Option<(Fuseau, TimeZone)>,
    /// Format des dates réglé quand l'horloge a été faite.
    format: Arc<FormatDate>,
}

impl Default for Horloge {
    /// Sans fuseau, au format des dates réglé.
    fn default() -> Horloge {
        Horloge::new(None)
    }
}

impl std::fmt::Debug for Horloge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Horloge").field("fuseau", &self.fuseau()).field("format", &self.format.motif()).finish()
    }
}

impl PartialEq for Horloge {
    fn eq(&self, other: &Horloge) -> bool {
        self.fuseau() == other.fuseau() && self.format == other.format
    }
}

impl Horloge {
    /// `fuseau` : celui appliqué à la preuve ; `None`, ou un nom inconnu de la
    /// base : aucun, les dates restent en UTC. Au format des dates réglé.
    pub fn new(fuseau: Option<&Fuseau>) -> Horloge {
        Horloge::avec_format(fuseau, format_dates::actuel())
    }

    /// Comme `new`, avec un format des dates donné.
    pub fn avec_format(fuseau: Option<&Fuseau>, format: FormatDate) -> Horloge {
        let zone = fuseau.and_then(|f| f.zone().ok().map(|tz| (f.clone(), tz)));
        Horloge { zone, format: Arc::new(format) }
    }

    /// Le format des dates.
    pub fn format(&self) -> &FormatDate {
        &self.format
    }

    /// Le fuseau appliqué à la preuve.
    pub fn fuseau(&self) -> Option<&Fuseau> {
        self.zone.as_ref().map(|z| &z.0)
    }

    /// Le fuseau à l'heure duquel les dates UTC sont montrées, s'il y en a un
    /// (l'UTC choisi comme fuseau ne change rien).
    fn affiche(&self) -> Option<&(Fuseau, TimeZone)> {
        self.zone.as_ref().filter(|z| !z.0.est_utc())
    }

    /// Instant en UTC : (secondes, situé dans le temps ?). Une heure locale
    /// n'est pas un instant connu : elle est rendue telle quelle, `false`.
    pub fn to_utc(&self, secs: i64, basis: TimeBasis) -> (i64, bool) {
        (secs, basis == TimeBasis::Utc)
    }

    /// Date complète, pour les propriétés et les exports : fraction de seconde à
    /// la précision d'origine, base et décalage explicites. À l'heure du fuseau,
    /// la date et son décalage seulement (« … UTC+02:00 ») : le décalage suffit
    /// à situer l'instant, son équivalent en UTC n'est pas répété.
    pub fn full(&self, s: Stamp, precision: u8, basis: TimeBasis) -> String {
        let at = |secs: i64| self.format.ecrire_stamp(Stamp { secs, nanos: s.nanos }, precision);
        match basis {
            TimeBasis::Utc => match self.affiche().and_then(|(_, tz)| decalage_instant(tz, s.secs)) {
                Some(off) => format!("{} {}", at(s.secs + i64::from(off)), fmt_decalage(off)),
                None => format!("{} UTC", at(s.secs)),
            },
            TimeBasis::Local if self.zone.is_some() => {
                trf!("{} (heure locale du poste d'origine, telle qu'écrite : ce format n'enregistre pas de fuseau, celui de la preuve ne s'y applique pas)", "{} (local time of the original computer, as written: this format does not record a time zone, the evidence's one does not apply to it)", at(s.secs))
            }
            TimeBasis::Local => trf!("{} (heure locale du poste d'origine, fuseau inconnu)", "{} (local time of the original computer, time zone unknown)", at(s.secs)),
        }
    }

    /// Date courte, pour une colonne : à la seconde ; à l'heure du fuseau, son
    /// décalage ; « (local) » pour une heure locale, toujours telle qu'écrite.
    pub fn short(&self, secs: i64, basis: TimeBasis) -> String {
        match basis {
            TimeBasis::Local => format!("{} (local)", self.format.ecrire(secs)),
            TimeBasis::Utc => match self.affiche().and_then(|(_, tz)| decalage_instant(tz, secs)) {
                Some(off) => format!("{} {}", self.format.ecrire(secs + i64::from(off)), fmt_decalage_court(off)),
                None => self.format.ecrire(secs),
            },
        }
    }

    /// Instant UTC (courriel, navigation web), pour une colonne.
    pub fn instant(&self, secs: i64) -> String {
        self.short(secs, TimeBasis::Utc)
    }

    /// Instant UTC, en toutes lettres : « … UTC », ou « … UTC+01:00 » à l'heure du fuseau.
    pub fn instant_full(&self, secs: i64) -> String {
        self.full(Stamp::secs(secs), 0, TimeBasis::Utc)
    }

    /// Ce que dit le titre d'une colonne de dates UTC : « UTC », « Europe/Paris », « UTC+01:00 ».
    pub fn entete(&self) -> String {
        match self.affiche() {
            Some((Fuseau::Iana(n), _)) => n.clone(),
            Some((Fuseau::Fixe(m), _)) => fmt_decalage(m * 60),
            None => "UTC".into(),
        }
    }

    /// Date saisie dans un filtre (secondes civiles, comptées comme si c'était
    /// de l'UTC) : lue à l'heure où les dates UTC sont montrées, rendue en UTC.
    /// Les heures locales se comparent, elles, aux secondes civiles telles quelles.
    pub fn civil_vers_utc(&self, civil: i64) -> i64 {
        match self.affiche().and_then(|(_, tz)| decalage_mur(tz, civil)) {
            Some(off) => civil - i64::from(off),
            None => civil,
        }
    }

    /// Ce que le fuseau appliqué fait des dates, pour le journal.
    pub fn effet(&self) -> &'static str {
        match self.affiche() {
            None if self.zone.is_some() => tr!("Dates en UTC ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites.", "Dates in UTC; local times (FAT, exFAT, ZIP…) as written."),
            None => tr!("Dates en UTC ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites, fuseau inconnu.", "Dates in UTC; local times (FAT, exFAT, ZIP…) as written, time zone unknown."),
            Some(_) => tr!("Dates enregistrées en UTC (NTFS, ext4, APFS…) montrées à l'heure de ce fuseau, décalage indiqué ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites, sans conversion.", "Dates recorded in UTC (NTFS, ext4, APFS…) shown in this time zone's time, offset indicated; local times (FAT, exFAT, ZIP…) as written, without conversion."),
        }
    }

    /// Une phrase : le fuseau appliqué et ce qu'il fait des dates.
    pub fn resume(&self) -> String {
        match (&self.zone, self.affiche().is_some()) {
            (None, _) => tr!("aucun fuseau appliqué : dates en UTC ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites, fuseau inconnu", "no time zone applied: dates in UTC; local times (FAT, exFAT, ZIP…) as written, time zone unknown").into(),
            (Some((f, _)), true) => trf!(
                "fuseau {} appliqué à la preuve : dates enregistrées en UTC (NTFS, ext4, APFS…) montrées à l'heure de ce fuseau, décalage indiqué ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites, sans conversion", "time zone {} applied to the evidence: dates recorded in UTC (NTFS, ext4, APFS…) shown in this time zone's time, offset indicated; local times (FAT, exFAT, ZIP…) as written, without conversion",
                f.nom()
            ),
            (Some((f, _)), false) => trf!("fuseau {} appliqué à la preuve : dates en UTC ; heures locales (FAT, exFAT, ZIP…) telles qu'écrites", "time zone {} applied to the evidence: dates in UTC; local times (FAT, exFAT, ZIP…) as written", f.nom()),
        }
    }

    /// Cellule d'un tableau de l'analyse du système : une date que le moteur y
    /// a écrite en ISO 8601 (« 2024-03-15 10:20:30 », suivie ou non d'une
    /// fraction de seconde, de « UTC », de « (locale) » ou de la mention d'une
    /// valeur hors plage) est récrite au format des dates ; tout autre texte,
    /// une date au milieu d'une ligne de journal comprise, reste tel quel. Ni
    /// fuseau ni conversion : la date est celle que l'analyse a relevée.
    pub fn cellule<'a>(&self, texte: &'a str) -> Cow<'a, str> {
        if self.format.est_iso() {
            return Cow::Borrowed(texte);
        }
        match date_iso(texte) {
            Some((stamp, precision, suite)) => Cow::Owned(format!("{}{suite}", self.format.ecrire_stamp(stamp, precision))),
            None => Cow::Borrowed(texte),
        }
    }
}

/// « 2024-03-15 10:20:30 » (ISO 8601, à la seconde, rien autour) en secondes.
pub fn instant_iso(s: &str) -> Option<i64> {
    date_iso(s).filter(|(_, p, suite)| *p == 0 && suite.is_empty()).map(|(st, _, _)| st.secs)
}

/// Une date telle que le moteur l'écrit dans une cellule, et rien d'autre :
/// (instant, chiffres après la virgule, mention qui la suit).
fn date_iso(t: &str) -> Option<(Stamp, u8, &str)> {
    let b = t.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { t.get(r).filter(|s| s.bytes().all(|c| c.is_ascii_digit()))?.parse().ok() };
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let jours = |y: i64, m: i64| if m == 12 { days_from_civil(y + 1, 1, 1) } else { days_from_civil(y, m + 1, 1) } - days_from_civil(y, m, 1);
    if !(1..=12).contains(&mo) || !(1..=jours(y, mo)).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let mut suite = &t[19..];
    let (mut nanos, mut precision) = (0u32, 0u8);
    if let Some(f) = suite.strip_prefix(',') {
        let k = f.bytes().take_while(u8::is_ascii_digit).count();
        if k == 0 || k > 9 {
            return None;
        }
        nanos = format!("{:0<9}", &f[..k]).parse().ok()?;
        precision = k as u8;
        suite = &f[k..];
    }
    // Mentions du moteur, dans l'une ou l'autre langue de l'interface (les cellules
    // gardent la langue du moment où elles ont été calculées).
    const HORS: [&str; 2] = ["valeur brute hors de 1970–2200", "raw value outside 1970–2200"];
    let hors = |m: &str| HORS.contains(&m);
    let mention = suite.is_empty()
        || suite == " UTC"
        || suite == " (locale)"
        || suite == " (local)"
        || suite.strip_prefix(" (").and_then(|m| m.strip_suffix(')')).is_some_and(|m| hors(m) || m.strip_prefix("locale, ").is_some_and(hors) || m.strip_prefix("local, ").is_some_and(hors));
    mention.then_some((Stamp { secs: days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se, nanos }, precision, suite))
}

/// Fichiers datés d'un volume : (dates enregistrées en UTC, dates à l'heure
/// locale). Un même volume peut avoir les deux : un NTFS dont des ZIP ont été
/// ouverts porte les dates locales de leurs entrées.
pub fn bases(vol: &Volume) -> (usize, usize) {
    let (mut utc, mut locale) = (0, 0);
    for n in &vol.catalog.nodes {
        if (0..4).any(|i| n.stamp(i).is_some()) {
            match n.basis {
                TimeBasis::Utc => utc += 1,
                TimeBasis::Local => locale += 1,
            }
        }
    }
    (utc, locale)
}

/// Ce que le fuseau fait des dates d'un volume, d'après `bases`.
pub fn portee(h: &Horloge, utc: usize, locale: usize) -> String {
    let montre = match h.affiche() {
        Some((f, _)) => trf!("montrées à l'heure du fuseau {}", "shown in time zone {}", f.nom()),
        None => tr!("montrées en UTC", "shown in UTC").into(),
    };
    let telles = if h.fuseau().is_some() { tr!("telles qu'écrites, le fuseau ne s'y applique pas", "as written, the time zone does not apply to them") } else { tr!("telles qu'écrites, fuseau inconnu", "as written, time zone unknown") };
    match (utc, locale) {
        (0, 0) => tr!("aucune date", "no date").into(),
        (_, 0) => trf!("dates enregistrées en UTC, {montre}", "dates recorded in UTC, {montre}"),
        (0, _) => trf!("heures locales sans fuseau (FAT, exFAT, ZIP…), {telles}", "local times without time zone (FAT, exFAT, ZIP…), {telles}"),
        (u, l) => trf!("{u} fichier(s) aux dates enregistrées en UTC, {montre} ; {l} à l'heure locale sans fuseau (FAT, exFAT, ZIP…), {telles}", "{u} file(s) with dates recorded in UTC, {montre}; {l} in local time without time zone (FAT, exFAT, ZIP…), {telles}"),
    }
}

/// Un fuseau de la liste de l'onglet Horodatage.
pub struct Choix {
    pub fuseau: Fuseau,
    /// « Europe/Paris · UTC+01:00, UTC+02:00 à l'heure d'été »
    pub libelle: String,
}

/// Décalages d'un fuseau cette année : « UTC+01:00, UTC+02:00 à l'heure d'été ».
pub fn decalages(tz: &TimeZone) -> String {
    let annee = Offset::UTC.to_datetime(Timestamp::now()).year();
    let (mut normal, mut ete) = (None, None);
    for mois in [1, 4, 7, 10] {
        let Ok(t) = TimeZone::UTC.to_timestamp(jiff::civil::date(annee, mois, 15).at(12, 0, 0, 0)) else { continue };
        let info = tz.to_offset_info(t);
        let slot = if info.dst().is_dst() { &mut ete } else { &mut normal };
        slot.get_or_insert(info.offset().seconds());
    }
    match (normal.or(ete), ete.filter(|_| normal.is_some())) {
        (Some(n), Some(e)) if n != e => trf!("{}, {} à l'heure d'été", "{}, {} in daylight saving time", fmt_decalage(n), fmt_decalage(e)),
        (Some(n), _) => fmt_decalage(n),
        (None, _) => String::new(),
    }
}

/// Libellé d'un fuseau dans la liste.
pub fn libelle(f: &Fuseau) -> String {
    match f {
        Fuseau::Iana(n) if f.est_utc() => trf!("{n} · temps universel, sans heure d'été", "{n} · universal time, without daylight saving time"),
        Fuseau::Iana(n) => match f.zone() {
            Ok(tz) => format!("{n} · {}", decalages(&tz)),
            Err(_) => trf!("{n} · inconnu de la base intégrée", "{n} · unknown to the built-in database"),
        },
        Fuseau::Fixe(_) => f.nom(),
    }
}

/// Les fuseaux géographiques de la base intégrée, par ordre alphabétique,
/// l'UTC en tête. Les anciens noms sans région (« US/Eastern », « GB ») et les
/// fuseaux « Etc/GMT+n » (au signe inversé) sont écartés : un décalage fixe se
/// règle à part.
pub fn liste() -> &'static [Choix] {
    // Une liste par langue de l'interface : les libellés en dépendent.
    static LISTE_FR: OnceLock<Vec<Choix>> = OnceLock::new();
    static LISTE_EN: OnceLock<Vec<Choix>> = OnceLock::new();
    let liste = if oexplore_engine::langue::anglais() { &LISTE_EN } else { &LISTE_FR };
    liste.get_or_init(|| {
        const REGIONS: [&str; 10] = ["Africa/", "America/", "Antarctica/", "Arctic/", "Asia/", "Atlantic/", "Australia/", "Europe/", "Indian/", "Pacific/"];
        let mut noms: Vec<String> = base().available().map(|n| n.as_str().to_string()).filter(|n| REGIONS.iter().any(|r| n.starts_with(r))).collect();
        noms.sort();
        noms.dedup();
        std::iter::once("UTC".to_string())
            .chain(noms)
            .map(|n| {
                let fuseau = Fuseau::Iana(n);
                Choix { libelle: libelle(&fuseau), fuseau }
            })
            .collect()
    })
}

/// Fuseau du poste d'examen, s'il se lit dans la base intégrée.
pub fn fuseau_du_poste() -> Option<Fuseau> {
    let tz = TimeZone::try_system().ok()?;
    Fuseau::Iana(tz.iana_name()?.to_string()).verifie().filter(|f| !matches!(f, Fuseau::Iana(n) if n == "Etc/Unknown"))
}

/// Indices de falsification de dates (NTFS) : création de `$STANDARD_INFORMATION`
/// antérieure à celle de `$FILE_NAME`, ou dates `$SI` sans fraction de seconde
/// alors que `$FILE_NAME` en a. Ce sont des indices, pas des preuves.
pub fn timestomp_hints(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let Some(fnt) = n.extra.as_ref().and_then(|e| e.fn_times) else { return out };
    if let (Some(si), Some(fc)) = (n.stamp(0), fnt[0]) {
        if si < fc {
            out.push(tr!("création ($STANDARD_INFORMATION) antérieure à celle de $FILE_NAME", "creation ($STANDARD_INFORMATION) earlier than that of $FILE_NAME").into());
        }
    }
    let si_round = (0..2).filter_map(|i| n.stamp(i)).all(|s| s.nanos == 0) && n.stamp(0).is_some();
    let fn_fine = fnt.iter().flatten().any(|s| s.nanos != 0);
    if si_round && fn_fine {
        out.push(tr!("dates $STANDARD_INFORMATION sans fraction de seconde, contrairement à $FILE_NAME", "$STANDARD_INFORMATION dates without fractions of a second, unlike $FILE_NAME").into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use oexplore_engine::catalog::{days_from_civil, Status};

    /// Secondes « civiles » (comme si c'était de l'UTC) d'une date et d'une heure.
    fn civil(y: i64, mo: i64, d: i64, h: i64, mi: i64) -> i64 {
        days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60
    }

    fn paris() -> Horloge {
        Horloge::new(Some(&Fuseau::Iana("Europe/Paris".into())))
    }

    /// Une heure locale (FAT, exFAT, ZIP) n'est jamais présentée comme de l'UTC,
    /// ni convertie, ni décalée, avec ou sans fuseau appliqué.
    #[test]
    fn heure_locale_jamais_convertie() {
        let s = Stamp { secs: 1_700_000_000, nanos: 120_000_000 };
        let aucun = Horloge::default();
        assert_eq!(aucun.full(s, 2, TimeBasis::Utc), "2023-11-14 22:13:20,12 UTC");
        assert_eq!(aucun.full(s, 0, TimeBasis::Local), "2023-11-14 22:13:20 (heure locale du poste d'origine, fuseau inconnu)");
        assert_eq!(aucun.short(1_700_000_000, TimeBasis::Local), "2023-11-14 22:13:20 (local)");
        assert_eq!(aucun.to_utc(1_700_000_000, TimeBasis::Local), (1_700_000_000, false));
        for h in [paris(), Horloge::new(Some(&Fuseau::Fixe(60))), Horloge::new(Some(&Fuseau::Iana("America/New_York".into())))] {
            assert_eq!(h.short(1_700_000_000, TimeBasis::Local), "2023-11-14 22:13:20 (local)", "{h:?}");
            assert_eq!(h.to_utc(1_700_000_000, TimeBasis::Local), (1_700_000_000, false), "{h:?}");
            let full = h.full(s, 0, TimeBasis::Local);
            assert!(full.starts_with("2023-11-14 22:13:20 (heure locale du poste d'origine, telle qu'écrite"), "{full}");
            assert!(!full.contains("UTC"), "{full}");
        }
    }

    #[test]
    fn heure_d_ete_suivie() {
        // Le même instant UTC de midi, montré à Paris : UTC+1 l'hiver, UTC+2 l'été.
        let h = paris();
        assert_eq!(h.short(civil(2024, 1, 15, 12, 0), TimeBasis::Utc), "2024-01-15 13:00:00 +01:00");
        assert_eq!(h.short(civil(2024, 7, 15, 12, 0), TimeBasis::Utc), "2024-07-15 14:00:00 +02:00");
        // Règles d'autrefois : pas d'heure d'été à Paris en 1970.
        assert_eq!(h.short(civil(1970, 7, 15, 12, 0), TimeBasis::Utc), "1970-07-15 13:00:00 +01:00");
        // New York : UTC−5 l'hiver, UTC−4 l'été.
        let ny = Horloge::new(Some(&Fuseau::Iana("America/New_York".into())));
        assert_eq!(ny.short(civil(2024, 7, 4, 16, 0), TimeBasis::Utc), "2024-07-04 12:00:00 −04:00");
        assert_eq!(ny.short(civil(2024, 1, 4, 17, 0), TimeBasis::Utc), "2024-01-04 12:00:00 −05:00");
        // Une date UTC reste un instant connu, quel que soit le fuseau.
        assert_eq!(ny.to_utc(42, TimeBasis::Utc), (42, true));
    }

    #[test]
    fn dates_utc_a_l_heure_du_fuseau() {
        let h = paris();
        let utc = Stamp { secs: civil(2024, 3, 15, 13, 30), nanos: 500_000_000 };
        // La date à l'heure du fuseau et son décalage, sans équivalent en UTC répété.
        assert_eq!(h.full(utc, 1, TimeBasis::Utc), "2024-03-15 14:30:00,5 UTC+01:00");
        assert_eq!(h.short(utc.secs, TimeBasis::Utc), "2024-03-15 14:30:00 +01:00");
        assert_eq!(h.instant(utc.secs), "2024-03-15 14:30:00 +01:00");
        assert_eq!(h.entete(), "Europe/Paris");
        // L'UTC choisi comme fuseau : les dates restent écrites « UTC ».
        let z = Horloge::new(Some(&Fuseau::Iana("UTC".into())));
        assert_eq!(z.full(utc, 0, TimeBasis::Utc), "2024-03-15 13:30:00 UTC");
        assert_eq!(z.entete(), "UTC");
        // Décalage fixe : sans nom de lieu.
        let f = Horloge::new(Some(&Fuseau::Fixe(-330)));
        assert_eq!(f.full(utc, 0, TimeBasis::Utc), "2024-03-15 08:00:00 UTC−05:30");
        assert_eq!(f.entete(), "UTC−05:30");
        // Sans fuseau : l'UTC, comme toujours.
        assert_eq!(Horloge::default().short(utc.secs, TimeBasis::Utc), "2024-03-15 13:30:00");
    }

    /// Le format des dates choisi : dans la liste, les propriétés, les heures
    /// locales ; la valeur et le fuseau ne changent pas.
    #[test]
    fn format_des_dates_applique() {
        let jj = FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap();
        let utc = Stamp { secs: civil(2024, 3, 15, 13, 30), nanos: 500_000_000 };
        let h = Horloge::avec_format(Some(&Fuseau::Iana("Europe/Paris".into())), jj.clone());
        assert_eq!(h.short(utc.secs, TimeBasis::Utc), "15/03/2024 14:30:00 +01:00");
        assert_eq!(h.full(utc, 1, TimeBasis::Utc), "15/03/2024 14:30:00,5 UTC+01:00");
        assert_eq!(h.short(utc.secs, TimeBasis::Local), "15/03/2024 13:30:00 (local)");
        assert!(h.full(utc, 0, TimeBasis::Local).starts_with("15/03/2024 13:30:00 (heure locale du poste d'origine"));
        let sans = Horloge::avec_format(None, jj.clone());
        assert_eq!(sans.full(utc, 0, TimeBasis::Utc), "15/03/2024 13:30:00 UTC");
        assert_eq!(sans.instant(utc.secs), "15/03/2024 13:30:00");
        // Un autre format : une autre horloge (les listes se refont).
        assert_ne!(sans, Horloge::avec_format(None, FormatDate::iso()));
        assert_eq!(sans, Horloge::avec_format(None, jj));
    }

    /// Les dates que l'analyse du système écrit dans ses tableaux, seules dans
    /// leur cellule, sont récrites au format choisi ; rien d'autre.
    #[test]
    fn cellules_de_l_analyse_du_systeme() {
        let h = Horloge::avec_format(None, FormatDate::lire("JJ.MM.AAAA HH:MM:SS").unwrap());
        let hors = oexplore_engine::os::out_of_range();
        for (avant, apres) in [
            ("2024-03-15 10:20:30".to_string(), "15.03.2024 10:20:30".to_string()),
            ("2024-03-15 10:20:30 (locale)".into(), "15.03.2024 10:20:30 (locale)".into()),
            ("2024-03-15 10:20:30 UTC".into(), "15.03.2024 10:20:30 UTC".into()),
            ("2024-03-15 10:20:30,1234567".into(), "15.03.2024 10:20:30,1234567".into()),
            (format!("1601-01-01 00:00:00 ({hors})"), format!("01.01.1601 00:00:00 ({hors})")),
            (format!("1601-01-01 00:00:00 (locale, {hors})"), format!("01.01.1601 00:00:00 (locale, {hors})")),
        ] {
            assert_eq!(h.cellule(&avant), apres);
        }
        // Une date dans un texte (ligne de journal), une date impossible, un autre texte : tels quels.
        for t in ["2024-03-15 10:20:30 sshd[812]: Accepted password", "Démarré le 2024-03-15 10:20:30", "2024-02-30 10:20:30", "2024-03-15 24:00:00", "2024-03-15", "C:\\Windows", "", "2024-03-15 10:20:30,"] {
            assert!(matches!(h.cellule(t), Cow::Borrowed(_)), "{t}");
        }
        // Au format ISO : rien n'est récrit.
        assert!(matches!(Horloge::avec_format(None, FormatDate::iso()).cellule("2024-03-15 10:20:30"), Cow::Borrowed(_)));
    }

    #[test]
    fn filtre_lu_a_l_heure_affichee() {
        let civil_paris = civil(2024, 7, 1, 0, 0);
        assert_eq!(paris().civil_vers_utc(civil_paris), civil(2024, 6, 30, 22, 0));
        assert_eq!(Horloge::new(Some(&Fuseau::Iana("UTC".into()))).civil_vers_utc(civil_paris), civil_paris);
        assert_eq!(Horloge::default().civil_vers_utc(civil_paris), civil_paris);
        // Borne tombant dans l'heure inexistante (31 mars 2024, 02:30) ou double
        // (27 octobre 2024, 02:30) : le décalage d'avant le changement.
        assert_eq!(paris().civil_vers_utc(civil(2024, 3, 31, 2, 30)), civil(2024, 3, 31, 1, 30));
        assert_eq!(paris().civil_vers_utc(civil(2024, 10, 27, 2, 30)), civil(2024, 10, 27, 0, 30));
    }

    #[test]
    fn dates_hors_plage_sans_panique() {
        let h = paris();
        for secs in [i64::MIN / 2, -400_000_000_000, 400_000_000_000, i64::MAX / 2] {
            let _ = h.full(Stamp::secs(secs), 0, TimeBasis::Utc);
            let _ = h.full(Stamp::secs(secs), 0, TimeBasis::Local);
            let _ = h.short(secs, TimeBasis::Utc);
            let _ = h.short(secs, TimeBasis::Local);
            let _ = h.civil_vers_utc(secs);
        }
    }

    #[test]
    fn fuseaux_verifies_et_listes() {
        assert_eq!(Fuseau::Iana("europe/paris".into()).verifie(), Some(Fuseau::Iana("Europe/Paris".into())));
        assert_eq!(Fuseau::Iana("Mars/Olympus_Mons".into()).verifie(), None);
        assert_eq!(Fuseau::Fixe(100_000).verifie(), Some(Fuseau::Fixe(14 * 60)));
        // Un nom inconnu : aucun fuseau.
        assert_eq!(Horloge::new(Some(&Fuseau::Iana("Mars/Olympus_Mons".into()))).fuseau(), None);
        let l = liste();
        assert_eq!(l[0].fuseau, Fuseau::Iana("UTC".into()));
        assert!(l.iter().any(|c| c.fuseau == Fuseau::Iana("Europe/Paris".into()) && c.libelle.contains("UTC+01:00, UTC+02:00 à l'heure d'été")));
        assert!(l.iter().any(|c| c.fuseau == Fuseau::Iana("Asia/Kolkata".into()) && c.libelle.ends_with("UTC+05:30")));
        assert!(!l.iter().any(|c| matches!(&c.fuseau, Fuseau::Iana(n) if n.starts_with("Etc/") || n.starts_with("US/"))));
        assert!(l.len() > 300);
        assert!(!version_base().is_empty());
        assert_eq!(fmt_decalage(9 * 60 + 21), "UTC+00:09:21");
        assert_eq!(fmt_decalage(-(5 * 3600 + 30 * 60)), "UTC−05:30");
    }

    #[test]
    fn reglage_relu() {
        for f in [Fuseau::Iana("Europe/Paris".into()), Fuseau::Fixe(-90)] {
            let s = serde_json::to_string(&f).unwrap();
            assert_eq!(serde_json::from_str::<Fuseau>(&s).unwrap(), f);
        }
        assert_eq!(serde_json::to_string(&Fuseau::Iana("Europe/Paris".into())).unwrap(), r#"{"iana":"Europe/Paris"}"#);
    }

    #[test]
    fn indices_de_falsification() {
        let mut n = Node::dir(0, "x", Status::Allocated);
        n.set_times(Some(Stamp::secs(1_000)), Some(Stamp::secs(2_000)), None);
        n.extra_mut().fn_times = Some([Some(Stamp { secs: 5_000, nanos: 1234 }), None, None, None]);
        assert_eq!(timestomp_hints(&n).len(), 2);
    }
}

//! Requêtes sur l'index : ce qu'elles disent, comment elles se lisent, et ce
//! qu'elles surlignent dans un texte.
//!
//! Syntaxe :
//!  - `mat` : le texte saisi, partout où il se trouve, même au milieu d'un
//!    mot (« matin », « format ») ;
//!  - `dupont virement` : les deux (ET implicite) ;
//!  - `dupont OU durand` : l'un ou l'autre (aussi `OR`, `|`) ;
//!  - `-brouillon` : sans lui ; `-"mot de passe"` : sans cette expression ;
//!  - `"mat"` : le mot entier, seulement lui ; `"rendez-vous à la gare"` : ces
//!    mots entiers, dans cet ordre, côte à côte ;
//!  - `virem*` : au début d'un mot ; `*ment` : à la fin d'un mot.
//!
//! Une liste de termes chargée d'un fichier (`lire_liste`) : un terme par
//! ligne, l'un ou l'autre ; chaque ligne se lit comme un seul texte de la
//! syntaxe ci-dessus, sans opérateur. Une liste d'expressions régulières
//! (`lire_regex_liste`) : une par ligne, l'une ou l'autre.
//!
//! Majuscules et accents ne comptent pas. Sans guillemets, un texte fait de
//! plusieurs mots (« jean-pierre », « l'enquête », « 06.12.34 ») se cherche
//! comme dans le texte affiché, les séparateurs (espaces, tirets, points…)
//! valant les uns pour les autres : le premier mot peut être la fin d'un mot,
//! le dernier le début d'un mot, ceux du milieu sont entiers (« an-pie »
//! trouve « Jean-Pierre »).

use std::ops::Range;

use super::mots::{forme, formes, mots, origine, seul, MAX_WORD};

/// Où le texte cherché doit se trouver dans un mot de l'index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    /// Le mot entier (entre guillemets).
    Exact,
    /// Au début du mot (`virem*`).
    Debut,
    /// À la fin du mot (`*ment`).
    Fin,
    /// N'importe où dans le mot : par défaut.
    Dedans,
}

/// Un texte cherché dans les mots de l'index : sa forme indexée (minuscules,
/// sans accents) et où il doit se trouver.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Motif {
    pub forme: String,
    pub place: Place,
}

impl Motif {
    pub fn new(forme: impl Into<String>, place: Place) -> Motif {
        Motif { forme: forme.into(), place }
    }

    /// Le mot de l'index (sa forme) répond-il ?
    pub fn accepte(&self, mot: &[u8]) -> bool {
        let m = self.forme.as_bytes();
        match self.place {
            Place::Exact => mot == m,
            Place::Debut => mot.starts_with(m),
            Place::Fin => mot.ends_with(m),
            Place::Dedans => !m.is_empty() && m.len() <= mot.len() && mot.windows(m.len()).any(|w| w == m),
        }
    }

    /// Plages de la forme d'un mot qui répondent (toutes, sans chevauchement,
    /// pour `Dedans`) ; vide s'il ne répond pas.
    pub fn dans(&self, mot: &str) -> Vec<Range<usize>> {
        if !self.accepte(mot.as_bytes()) {
            return Vec::new();
        }
        let n = self.forme.len();
        let seule = match self.place {
            Place::Exact => 0..mot.len(),
            Place::Debut => 0..n,
            Place::Fin => mot.len() - n..mot.len(),
            Place::Dedans => return mot.match_indices(self.forme.as_str()).map(|(i, _)| i..i + n).collect(),
        };
        std::iter::once(seule).collect()
    }

    /// En clair, dans la syntaxe des requêtes.
    pub fn decrire(&self) -> String {
        match self.place {
            Place::Exact => format!("\"{}\"", self.forme),
            Place::Debut => format!("{}*", self.forme),
            Place::Fin => format!("*{}", self.forme),
            Place::Dedans => self.forme.clone(),
        }
    }
}

/// Ce qu'une requête cherche : un texte dans un mot, ou une suite de mots
/// côte à côte et dans l'ordre.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Atome {
    Mot(Motif),
    Expression(Vec<Motif>),
}

impl Atome {
    /// Les textes cherchés.
    pub fn motifs(&self) -> &[Motif] {
        match self {
            Atome::Mot(m) => std::slice::from_ref(m),
            Atome::Expression(v) => v,
        }
    }
}

/// Une requête : tous ses groupes (ET), chacun satisfait par l'un de ses
/// atomes (OU) ; aucun des exclus.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Requete {
    pub groupes: Vec<Vec<Atome>>,
    pub exclus: Vec<Atome>,
}

/// Caractères au moins pour un texte cherché dans les mots (au début, à la
/// fin, ou n'importe où) : un seul caractère est dans presque tous les mots.
pub const MIN_CARACTERES: usize = 2;

fn atome(texte: &str, guillemets: bool) -> Result<Option<Atome>, String> {
    let (etoile_avant, etoile_apres) = if guillemets { (false, false) } else { (texte.starts_with('*'), texte.ends_with('*')) };
    let corps = if guillemets { texte } else { texte.trim_matches('*') };
    if !guillemets && corps.contains('*') {
        return Err(trf!("« {texte} » : l'astérisque se met au début ou à la fin d'un mot, pas au milieu.", "“{texte}”: the asterisk goes at the start or the end of a word, not in the middle."));
    }
    let f = formes(corps);
    if let Some(long) = f.iter().find(|m| m.len() > MAX_WORD) {
        return Err(trf!(
            "« {}… » : suite de plus de {MAX_WORD} caractères sans espace, jamais indexée ; cherchez-en une partie, ou cherchez dans les octets.", "“{}…”: sequence of more than {MAX_WORD} characters without a space, never indexed; search for part of it, or search in the bytes.",
            long.chars().take(20).collect::<String>()
        ));
    }
    let n = f.len();
    if n == 0 {
        return Ok(None);
    }
    if guillemets {
        let mut v: Vec<Motif> = f.into_iter().map(|m| Motif::new(m, Place::Exact)).collect();
        return Ok(Some(if n == 1 { Atome::Mot(v.remove(0)) } else { Atome::Expression(v) }));
    }
    if n == 1 {
        let forme = f.into_iter().next().unwrap_or_default();
        let mut place = match (etoile_avant, etoile_apres) {
            (false, true) => Place::Debut,
            (true, false) => Place::Fin,
            _ => Place::Dedans,
        };
        // Un idéogramme est un mot à lui seul : le chercher dans les mots,
        // c'est le chercher tel quel.
        let mut cs = forme.chars();
        if matches!((cs.next(), cs.next()), (Some(c), None) if seul(c)) {
            place = Place::Exact;
        }
        if place != Place::Exact && forme.chars().count() < MIN_CARACTERES {
            return Err(trf!(
                "« {texte} » : un seul caractère se trouve dans presque tous les mots. Saisissez-en au moins {MIN_CARACTERES}, \
                 ou mettez-le entre guillemets pour chercher ce mot seul (\"{corps}\").", "“{texte}”: a single character is found in almost every word. Enter at least {MIN_CARACTERES}, or put it between quotes to search for that word alone (\"{corps}\")."
            ));
        }
        return Ok(Some(Atome::Mot(Motif::new(forme, place))));
    }
    // Plusieurs mots sans guillemets : comme dans le texte affiché.
    Ok(Some(Atome::Expression(
        f.into_iter()
            .enumerate()
            .map(|(i, m)| {
                let place = if i == 0 {
                    Place::Fin
                } else if i == n - 1 {
                    Place::Debut
                } else {
                    Place::Exact
                };
                Motif::new(m, place)
            })
            .collect(),
    )))
}

/// Ce qui est cherché dans le contenu indexé : des mots (dans l'index), ou
/// une expression régulière (dans tout le texte extrait).
#[derive(Clone, Debug)]
pub enum Recherche {
    Mots(Requete),
    Regex(regex::Regex),
}

impl Recherche {
    /// Plages de `texte` (en octets) à surligner.
    pub fn surligner(&self, texte: &str) -> Vec<Range<usize>> {
        match self {
            Recherche::Mots(q) => surligner(texte, q),
            Recherche::Regex(re) => occurrences_regex(re, texte).map(|m| m.range()).collect(),
        }
    }
}

/// Occurrences d'une expression régulière dans un texte ; une occurrence
/// vide (`\b`, `(?m)^`) ne compte pas.
pub fn occurrences_regex<'t>(re: &'t regex::Regex, texte: &'t str) -> impl Iterator<Item = regex::Match<'t>> + 't {
    re.find_iter(texte).filter(|m| !m.is_empty())
}

/// Lit une expression régulière (syntaxe de la bibliothèque `regex`) pour
/// chercher dans le texte extrait, tel qu'il s'affiche : majuscules
/// confondues (`(?-i)` pour les distinguer), `^` et `$` en début et fin de
/// ligne. `Err` porte le message à afficher.
pub fn lire_regex(motif: &str) -> Result<regex::Regex, String> {
    if motif.trim().is_empty() {
        return Err(tr!("Saisissez une expression régulière.", "Enter a regular expression.").into());
    }
    let re = regex::RegexBuilder::new(motif)
        .case_insensitive(true)
        .multi_line(true)
        .size_limit(8 << 20)
        .dfa_size_limit(32 << 20)
        .build()
        .map_err(|e| match e {
            regex::Error::Syntax(s) => trf!("Expression régulière incorrecte : {}", "Incorrect regular expression: {}", s.lines().last().unwrap_or("").trim_start_matches("error: ")),
            regex::Error::CompiledTooBig(_) => tr!("Expression régulière trop complexe.", "Regular expression too complex.").to_string(),
            other => trf!("Expression régulière incorrecte : {other}", "Incorrect regular expression: {other}"),
        })?;
    if re.is_match("") {
        return Err(tr!("Cette expression accepte une occurrence vide : elle répondrait partout. Précisez-la (par exemple a+ au lieu de a*).", "This expression accepts an empty match: it would match everywhere. Make it more precise (for example a+ instead of a*).").into());
    }
    Ok(re)
}

/// Termes au plus dans une liste chargée d'un fichier.
pub const MAX_TERMES: usize = 10_000;

/// Lignes d'une liste qui comptent : ni vides, ni faites d'espaces seulement ;
/// avec leur numéro (à partir de 1), pour les messages.
fn lignes_utiles<S: AsRef<str>>(lignes: &[S]) -> Result<Vec<(usize, &str)>, String> {
    let v: Vec<(usize, &str)> = lignes.iter().enumerate().map(|(i, l)| (i + 1, l.as_ref())).filter(|(_, l)| !l.trim().is_empty()).collect();
    if v.is_empty() {
        return Err(tr!("La liste ne contient aucun terme : toutes ses lignes sont vides.", "The list contains no term: all its lines are empty.").into());
    }
    if v.len() > MAX_TERMES {
        return Err(trf!("La liste compte {} termes : {MAX_TERMES} au plus. Scindez-la.", "The list has {} terms: {MAX_TERMES} at most. Split it.", v.len()));
    }
    Ok(v)
}

/// Lit une liste de termes, un par ligne (fichier texte chargé dans un
/// filtre) : un document répond s'il contient l'un d'eux. Chaque ligne est
/// un seul texte cherché, sans opérateur : `mat` (partout, même au milieu
/// d'un mot), `"mot entier"` ou `"mots entiers côte à côte"`, `début*`,
/// `*fin`, ou plusieurs mots sans guillemets, cherchés comme dans le texte
/// affiché. `OU`, le signe moins et les espaces n'y sont pas des opérateurs.
/// Les lignes vides sont ignorées, comme celles sans aucun mot (ponctuation
/// seule) ; un terme répété ne compte qu'une fois. `Err` porte le message,
/// avec le numéro de la ligne fautive.
pub fn lire_liste<S: AsRef<str>>(lignes: &[S]) -> Result<Requete, String> {
    let mut atomes: Vec<Atome> = Vec::new();
    let mut vus: std::collections::HashSet<Atome> = std::collections::HashSet::new();
    for (n, ligne) in lignes_utiles(lignes)? {
        let l = ligne.trim();
        let (texte, guillemets) = match l.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(dedans) => (dedans, true),
            None => (l, false),
        };
        if let Some(a) = atome(texte, guillemets).map_err(|e| trf!("Ligne {n} : {e}", "Line {n}: {e}"))? {
            if vus.insert(a.clone()) {
                atomes.push(a);
            }
        }
    }
    if atomes.is_empty() {
        return Err(tr!("La liste ne contient aucun mot à chercher (ponctuation seule).", "The list contains no word to search for (punctuation only).").into());
    }
    Ok(Requete { groupes: vec![atomes], exclus: Vec::new() })
}

/// Lit une liste d'expressions régulières, une par ligne : un texte répond
/// dès que l'une d'elles y trouve une occurrence. Chaque ligne est vérifiée
/// seule, comme par `lire_regex` (le message dit la ligne fautive) ; toutes
/// sont ensuite réunies en une seule expression, `(?:…)|(?:…)`, où les
/// réglages d'une ligne (`(?-i)`) ne valent que pour elle. Les espaces d'une
/// ligne comptent ; les lignes vides sont ignorées.
pub fn lire_regex_liste<S: AsRef<str>>(lignes: &[S]) -> Result<regex::Regex, String> {
    let lignes = lignes_utiles(lignes)?;
    for &(n, l) in &lignes {
        lire_regex(l).map_err(|e| trf!("Ligne {n} : {e}", "Line {n}: {e}"))?;
    }
    let motif = lignes.iter().map(|(_, l)| format!("(?:{l})")).collect::<Vec<_>>().join("|");
    regex::RegexBuilder::new(&motif)
        .case_insensitive(true)
        .multi_line(true)
        .size_limit(64 << 20)
        .dfa_size_limit(64 << 20)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => trf!("Les {} expressions de la liste, réunies, sont trop complexes : scindez la liste.", "The {} expressions of the list, combined, are too complex: split the list.", lignes.len()),
            other => trf!("Liste d'expressions régulières incorrecte : {other}", "Incorrect list of regular expressions: {other}"),
        })
}

/// Une seule expression, sur les formes indexées des mots, qui répond dès
/// qu'un des motifs répond : de quoi écarter d'un coup les mots qu'aucun
/// motif n'accepte, quand ils sont nombreux (liste de termes). `None` pour
/// quelques motifs (sans objet), ou si l'expression serait trop grande.
pub fn prefiltre<'a>(motifs: impl IntoIterator<Item = &'a Motif>) -> Option<regex::bytes::Regex> {
    let parts: Vec<String> = motifs
        .into_iter()
        .map(|m| {
            let e = regex::escape(&m.forme);
            match m.place {
                Place::Exact => format!(r"\A{e}\z"),
                Place::Debut => format!(r"\A{e}"),
                Place::Fin => format!(r"{e}\z"),
                Place::Dedans => e,
            }
        })
        .collect();
    if parts.len() < 16 {
        return None;
    }
    regex::bytes::RegexBuilder::new(&parts.join("|")).size_limit(64 << 20).dfa_size_limit(64 << 20).build().ok()
}

/// Lit une requête. `Err` porte le message à afficher.
pub fn lire(texte: &str) -> Result<Requete, String> {
    // Éléments : (texte, entre guillemets, exclu), et les « OU ».
    enum Elt {
        Terme(String, bool, bool),
        Ou,
    }
    let mut elts = Vec::new();
    let mut chars = texte.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut exclu = false;
        if c == '-' {
            chars.next();
            exclu = true;
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut s = String::new();
            let mut ferme = false;
            for c in chars.by_ref() {
                if c == '"' {
                    ferme = true;
                    break;
                }
                s.push(c);
            }
            if !ferme {
                return Err(tr!("Guillemet ouvert sans guillemet fermant.", "Opening quote without a closing quote.").into());
            }
            elts.push(Elt::Terme(s, true, exclu));
            continue;
        }
        let mut s = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || c == '"' {
                break;
            }
            s.push(c);
            chars.next();
        }
        if !exclu && (s == "OU" || s == "OR" || s == "|") {
            elts.push(Elt::Ou);
        } else if !exclu && (s == "ET" || s == "AND") {
            // ET est implicite.
        } else if !s.is_empty() {
            elts.push(Elt::Terme(s, false, exclu));
        }
    }
    let mut q = Requete::default();
    let mut ou = false;
    for e in elts {
        match e {
            Elt::Ou => ou = !q.groupes.is_empty(),
            Elt::Terme(s, guillemets, exclu) => {
                let Some(a) = atome(&s, guillemets)? else {
                    ou = false;
                    continue;
                };
                if exclu {
                    q.exclus.push(a);
                } else if ou {
                    if let Some(g) = q.groupes.last_mut() {
                        g.push(a);
                    }
                } else {
                    q.groupes.push(vec![a]);
                }
                ou = false;
            }
        }
    }
    if q.groupes.is_empty() {
        return Err(if q.exclus.is_empty() {
            tr!("Saisissez au moins un mot à chercher.", "Enter at least one word to search for.").into()
        } else {
            tr!("Une exclusion seule ne suffit pas : saisissez au moins un mot à chercher.", "An exclusion alone is not enough: enter at least one word to search for.").into()
        });
    }
    Ok(q)
}

impl Requete {
    /// En clair, pour le journal et les en-têtes.
    pub fn decrire(&self) -> String {
        let a = |a: &Atome| match a {
            Atome::Mot(m) => m.decrire(),
            Atome::Expression(v) if v.iter().all(|m| m.place == Place::Exact) => {
                format!("\"{}\"", v.iter().map(|m| m.forme.as_str()).collect::<Vec<_>>().join(" "))
            }
            Atome::Expression(v) => v.iter().map(|m| m.forme.as_str()).collect::<Vec<_>>().join("-"),
        };
        let mut parts: Vec<String> = self.groupes.iter().map(|g| g.iter().map(a).collect::<Vec<_>>().join(" OU ")).collect();
        parts.extend(self.exclus.iter().map(|x| format!("-{}", a(x))));
        parts.join(" ")
    }
}

/// Plages de `texte` (en octets) qui répondent aux atomes cherchés de la
/// requête (pas aux exclus) : de quoi surligner. Seule la partie d'un mot
/// qui répond est surlignée (« mat » dans « matin »).
pub fn surligner(texte: &str, q: &Requete) -> Vec<Range<usize>> {
    let ms: Vec<_> = mots(texte).collect();
    let mut plages: Vec<Range<usize>> = Vec::new();
    // Beaucoup de mots cherchés (liste de termes) : les mots du texte
    // qu'aucun n'accepte sont écartés d'un coup.
    let seuls: Vec<&Motif> = q.groupes.iter().flatten().filter_map(|a| if let Atome::Mot(m) = a { Some(m) } else { None }).collect();
    let pre = prefiltre(seuls.iter().copied());
    let candidats: Vec<_> = ms.iter().filter(|x| !x.ecarte() && pre.as_ref().is_none_or(|p| p.is_match(x.forme.as_bytes()))).collect();
    for a in q.groupes.iter().flatten() {
        match a {
            // Un mot trop long n'est pas indexé : il ne répond jamais.
            Atome::Mot(m) => {
                for x in &candidats {
                    plages.extend(m.dans(&x.forme).into_iter().map(|r| origine(texte, x, r)));
                }
            }
            Atome::Expression(v) if !v.is_empty() => {
                for i in 0..ms.len().saturating_sub(v.len() - 1) {
                    let suite = &ms[i..i + v.len()];
                    let r: Vec<Vec<Range<usize>>> = v.iter().zip(suite).map(|(m, x)| if x.ecarte() { Vec::new() } else { m.dans(&x.forme) }).collect();
                    if r.iter().all(|p| !p.is_empty()) {
                        for (x, p) in suite.iter().zip(r) {
                            plages.extend(p.into_iter().map(|r| origine(texte, x, r)));
                        }
                    }
                }
            }
            Atome::Expression(_) => {}
        }
    }
    // Plages qui se touchent ou ne sont séparées que par un séparateur court
    // réunies (« Jean-Pierre » d'un seul trait).
    plages.sort_unstable_by_key(|r| (r.start, r.end));
    let mut out: Vec<Range<usize>> = Vec::new();
    for p in plages {
        match out.last_mut() {
            Some(r) if p.start <= r.end => r.end = r.end.max(p.end),
            Some(r) if p.start - r.end <= 3 && texte[r.end..p.start].chars().all(|c| !c.is_alphanumeric()) => r.end = p.end,
            _ => out.push(p),
        }
    }
    out
}

/// Un extrait autour d'occurrences : son texte et les plages à surligner (en
/// octets de l'extrait).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extrait {
    pub texte: String,
    pub marques: Vec<Range<usize>>,
    /// Le texte est coupé avant ou après l'extrait.
    pub avant: bool,
    pub apres: bool,
}

/// Au plus `max` extraits d'environ `contexte` caractères de part et d'autre
/// des occurrences ; des occurrences proches partagent un extrait.
pub fn extraits(texte: &str, marques: &[Range<usize>], max: usize, contexte: usize) -> Vec<Extrait> {
    let recule = |mut p: usize, n: usize| {
        for _ in 0..n {
            match texte[..p].chars().next_back() {
                Some(c) => p -= c.len_utf8(),
                None => break,
            }
        }
        p
    };
    let avance = |mut p: usize, n: usize| {
        for _ in 0..n {
            match texte[p..].chars().next() {
                Some(c) => p += c.len_utf8(),
                None => break,
            }
        }
        p
    };
    let mut out: Vec<(usize, usize, Vec<Range<usize>>)> = Vec::new();
    for m in marques {
        let (debut, fin) = (recule(m.start, contexte), avance(m.end, contexte));
        match out.last_mut() {
            Some(last) if debut <= last.1 => {
                last.1 = last.1.max(fin);
                last.2.push(m.clone());
            }
            _ => {
                if out.len() == max {
                    break;
                }
                out.push((debut, fin, vec![m.clone()]));
            }
        }
    }
    out.into_iter()
        .map(|(debut, fin, ms)| {
            // Le texte de l'extrait sur une ligne : retours, tabulations et autres
            // caractères de contrôle deviennent des espaces, octet pour octet, pour
            // que les plages surlignées restent justes.
            let mut texte_ext = String::with_capacity(fin - debut);
            for c in texte[debut..fin].chars() {
                if c.is_control() {
                    texte_ext.extend(std::iter::repeat_n(' ', c.len_utf8()));
                } else {
                    texte_ext.push(c);
                }
            }
            let marques = ms.into_iter().map(|r| r.start - debut..r.end - debut).collect();
            Extrait { texte: texte_ext, marques, avant: debut > 0, apres: fin < texte.len() }
        })
        .collect()
}

/// Forme indexée d'un mot isolé (pour comparer un mot saisi à l'index).
pub fn mot(texte: &str) -> String {
    forme(texte)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mot(forme: &str, place: Place) -> Atome {
        Atome::Mot(Motif::new(forme, place))
    }

    fn suite(v: &[(&str, Place)]) -> Atome {
        Atome::Expression(v.iter().map(|&(f, p)| Motif::new(f, p)).collect())
    }

    #[test]
    fn lecture_des_requetes() {
        use Place::*;
        let q = lire("Dupont  virement").unwrap();
        assert_eq!(q.groupes, vec![vec![mot("dupont", Dedans)], vec![mot("virement", Dedans)]]);
        let q = lire("dupont OU Durand virem* *ment -brouillon -\"mot de passe\"").unwrap();
        assert_eq!(q.groupes[0], vec![mot("dupont", Dedans), mot("durand", Dedans)]);
        assert_eq!(q.groupes[1], vec![mot("virem", Debut)]);
        assert_eq!(q.groupes[2], vec![mot("ment", Fin)]);
        assert_eq!(q.exclus, vec![mot("brouillon", Dedans), suite(&[("mot", Exact), ("de", Exact), ("passe", Exact)])]);
        // Entre guillemets : des mots entiers.
        assert_eq!(lire("\"Mat\"").unwrap().groupes[0], vec![mot("mat", Exact)]);
        assert_eq!(lire("\"Rendez-vous à la gare\"").unwrap().groupes[0], vec![suite(&[("rendez", Exact), ("vous", Exact), ("a", Exact), ("la", Exact), ("gare", Exact)])]);
        // Sans guillemets : comme dans le texte affiché.
        assert_eq!(lire("jean-pierre").unwrap().groupes[0], vec![suite(&[("jean", Fin), ("pierre", Debut)])]);
        assert_eq!(lire("06.12.34").unwrap().groupes[0], vec![suite(&[("06", Fin), ("12", Exact), ("34", Debut)])]);
        assert_eq!(lire("jean-pi*").unwrap().groupes[0], vec![suite(&[("jean", Fin), ("pi", Debut)])]);
        assert_eq!(lire("*mat*").unwrap().groupes[0], vec![mot("mat", Dedans)]);
        // Un idéogramme : le mot lui-même.
        assert_eq!(lire("東").unwrap().groupes[0], vec![mot("東", Exact)]);
        assert!(lire("").is_err());
        assert!(lire("-seul").is_err());
        assert!(lire("\"ouvert").is_err());
        // Un seul caractère : entre guillemets seulement.
        assert!(lire("a").unwrap_err().contains("guillemets"));
        assert!(lire("a*").is_err());
        assert!(lire("*a").is_err());
        assert_eq!(lire("\"a\"").unwrap().groupes[0], vec![mot("a", Exact)]);
        assert!(lire("ma*n").unwrap_err().contains("milieu"));
        assert_eq!(lire("a ET b").unwrap_err(), lire("a").unwrap_err());
        assert_eq!(lire("ab ET cd").unwrap().groupes.len(), 2);
        assert_eq!(lire("été").unwrap().decrire(), "ete");
        assert_eq!(lire("\"mat\" virem* *ment jean-pierre -\"a b\"").unwrap().decrire(), "\"mat\" virem* *ment jean-pierre -\"a b\"");
    }

    #[test]
    fn expressions_regulieres() {
        let re = lire_regex(r"\d{2}(\.\d{2}){4}").unwrap();
        let t = "Tél. 06.12.34.56.78, fax 01.02.03.04.05 ; 1.2.3";
        let r = Recherche::Regex(re);
        let vus: Vec<&str> = r.surligner(t).into_iter().map(|x| &t[x]).collect();
        assert_eq!(vus, ["06.12.34.56.78", "01.02.03.04.05"]);
        // Majuscules confondues par défaut ; (?-i) les distingue. ^ et $ par ligne.
        let t = "Mot de passe : X\nmot de PASSE : y";
        let vus = |p: &str| Recherche::Regex(lire_regex(p).unwrap()).surligner(t).into_iter().map(|x| &t[x]).collect::<Vec<_>>();
        assert_eq!(vus("mot de passe"), ["Mot de passe", "mot de PASSE"]);
        assert_eq!(vus("(?-i)mot de passe"), Vec::<&str>::new());
        assert_eq!(vus("^mot"), ["Mot", "mot"]);
        assert_eq!(vus(": .$"), [": X", ": y"]);
        assert_eq!(vus("été|passe"), ["passe", "PASSE"]);
        // Refusées, avec la raison.
        assert!(lire_regex("(").unwrap_err().starts_with("Expression régulière incorrecte"));
        assert!(lire_regex("a*").unwrap_err().contains("vide"));
        assert!(lire_regex("^").is_err());
        assert!(lire_regex("  ").is_err());
        // Une occurrence vide ne compte pas.
        assert_eq!(Recherche::Regex(lire_regex(r"\b").unwrap()).surligner("un mot"), Vec::<Range<usize>>::new());
        // Les mots : le surlignage de toujours.
        assert_eq!(Recherche::Mots(lire("mat").unwrap()).surligner("matin"), vec![0..3]);
    }

    #[test]
    fn listes_de_termes() {
        // Un terme par ligne, l'un ou l'autre ; chaque ligne se lit seule, sans opérateur.
        let q = lire_liste(&["virement", "", "  \"mot de passe\"  ", "dupont durand", "pierre*", "*ment", "OU", "-brouillon", "virement", "!!!"]).unwrap();
        assert!(q.exclus.is_empty());
        assert_eq!(q.groupes.len(), 1, "un seul groupe : il suffit d'un terme");
        assert_eq!(q.decrire(), "virement OU \"mot de passe\" OU dupont-durand OU pierre* OU *ment OU ou OU brouillon");
        // Ligne fautive : son numéro.
        assert_eq!(lire_liste(&["bon", "a*b"]).unwrap_err(), "Ligne 2 : « a*b » : l'astérisque se met au début ou à la fin d'un mot, pas au milieu.");
        assert!(lire_liste(&["mot", "x"]).unwrap_err().starts_with("Ligne 2 : « x » : un seul caractère"));
        assert!(lire_liste(&["", "  "]).unwrap_err().contains("aucun terme"));
        assert!(lire_liste(&["---"]).unwrap_err().contains("aucun mot"));
        let trop: Vec<String> = (0..=MAX_TERMES).map(|i| format!("mot{i}")).collect();
        assert!(lire_liste(&trop).unwrap_err().contains("au plus"));
        // Surlignage : chaque terme de la liste, et beaucoup de termes (préfiltre) donnent le même résultat.
        let t = "Virement à Jean-Pierre Dupont : mot de passe envoyé.";
        let vus = |q: &Requete| surligner(t, q).into_iter().map(|r| &t[r]).collect::<Vec<_>>();
        assert_eq!(vus(&lire_liste(&["virement", "\"mot de passe\"", "pierre*"]).unwrap()), ["Virement", "Pierre", "mot de passe"]);
        let mut beaucoup: Vec<String> = (0..40).map(|i| format!("absent{i}")).collect();
        beaucoup.extend(["virement".to_string(), "\"mot de passe\"".into(), "pierre*".into(), "*ont".into(), "\"envoyé\"".into()]);
        assert!(prefiltre(lire_liste(&beaucoup).unwrap().groupes[0].iter().flat_map(|a| a.motifs())).is_some());
        // (« ont » et « mot » ne sont séparés que par « : » : réunis, comme toujours.)
        assert_eq!(vus(&lire_liste(&beaucoup).unwrap()), ["Virement", "Pierre", "ont : mot de passe envoyé"]);
    }

    #[test]
    fn listes_d_expressions_regulieres() {
        let re = lire_regex_liste(&[r"\d{2}(\.\d{2}){4}", "", "(?-i)SECRET", r"[\w.]+@[\w.]+\.fr"]).unwrap();
        let t = "Tél. 06.12.34.56.78 ; secret, SECRET ; ecrire à jean.dupont@exemple.fr";
        let vus: Vec<&str> = Recherche::Regex(re).surligner(t).into_iter().map(|r| &t[r]).collect();
        // Les réglages d'une ligne ne valent que pour elle : « secret » en minuscules ne répond pas.
        assert_eq!(vus, ["06.12.34.56.78", "SECRET", "jean.dupont@exemple.fr"]);
        // Chaque ligne est vérifiée seule : une parenthèse qui fermerait le groupe d'une autre est refusée.
        assert!(lire_regex_liste(&["a)|(b"]).unwrap_err().starts_with("Ligne 1 : Expression régulière incorrecte"));
        assert!(lire_regex_liste(&["bon", "(", "x"]).unwrap_err().starts_with("Ligne 2 : "));
        assert!(lire_regex_liste(&["bon", "z*"]).unwrap_err().starts_with("Ligne 2 : Cette expression accepte une occurrence vide"));
        assert!(lire_regex_liste(&[" ", ""]).unwrap_err().contains("aucun terme"));
    }

    #[test]
    fn motifs_dans_les_mots() {
        use Place::*;
        assert!(Motif::new("mat", Dedans).accepte(b"matin"));
        assert!(Motif::new("mat", Dedans).accepte(b"format"));
        assert!(Motif::new("mat", Dedans).accepte(b"mat"));
        assert!(!Motif::new("mat", Exact).accepte(b"matin"));
        assert!(Motif::new("mat", Debut).accepte(b"matin") && !Motif::new("mat", Debut).accepte(b"format"));
        assert!(Motif::new("mat", Fin).accepte(b"format") && !Motif::new("mat", Fin).accepte(b"matin"));
        assert!(!Motif::new("matinee", Dedans).accepte(b"matin"));
        assert_eq!(Motif::new("an", Dedans).dans("banane"), vec![1..3, 3..5]);
    }

    #[test]
    fn surlignage_et_extraits() {
        let t = "Le virement de Jean-Pierre Dupont.\nUn autre virement, plus loin.";
        let q = lire("virement \"jean-pierre\"").unwrap();
        let s = surligner(t, &q);
        let vus: Vec<&str> = s.iter().map(|r| &t[r.clone()]).collect();
        assert_eq!(vus, ["virement", "Jean-Pierre", "virement"]);
        let e = extraits(t, &s, 5, 5);
        assert_eq!(e.len(), 2, "{e:?}");
        assert_eq!(&e[0].texte[e[0].marques[0].clone()], "virement");
        assert!(!e[0].texte.contains('\n'));
        assert!(e[1].avant);
        // Dans un mot : seule la partie qui répond, accents et ligatures compris.
        let t = "Le MATIN, un format ; l'Été au cœur. mat.";
        let vus = |q: &str| surligner(t, &lire(q).unwrap()).into_iter().map(|r| &t[r]).collect::<Vec<_>>();
        assert_eq!(vus("mat"), ["MAT", "mat", "mat"]);
        assert_eq!(vus("\"mat\""), ["mat"]);
        assert_eq!(vus("mat*"), ["MAT", "mat"]);
        assert_eq!(vus("te"), ["té"]);
        assert_eq!(vus("oe"), ["œ"]);
        assert_eq!(vus("in-un"), ["IN, un"]);
        assert_eq!(vus("l-et"), ["l'Ét"]);
    }
}

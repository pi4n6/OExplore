//! Découpage d'un texte en mots, et forme sous laquelle un mot est indexé.
//!
//! Un mot est une suite de lettres et de chiffres (au sens d'Unicode). Il est
//! indexé en minuscules et sans accents : « Été », « ÉTÉ » et « ete » sont le
//! même mot, et « l'enquête » donne « l » puis « enquete ». Les idéogrammes
//! chinois et les kanas japonais, écrits sans espaces, comptent chacun pour un
//! mot : une expression exacte les retrouve en suite.
//!
//! La même fonction sert à l'indexation et aux requêtes : ce qui a été indexé
//! se retrouve par la même écriture.

/// Au-delà (en octets, une fois normalisé), un « mot » n'est pas indexé :
/// base64, empreintes, suites sans espace. Il compte quand même pour une
/// position, pour qu'une expression exacte ne l'enjambe pas.
pub const MAX_WORD: usize = 64;

/// Un mot du texte : sa forme indexée et sa place dans le texte d'origine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mot {
    pub forme: String,
    /// Octets du texte d'origine : `debut..fin`.
    pub debut: usize,
    pub fin: usize,
}

impl Mot {
    /// Trop long pour être indexé (voir `MAX_WORD`).
    pub fn ecarte(&self) -> bool {
        self.forme.len() > MAX_WORD
    }
}

/// Idéogramme ou kana : un mot à lui seul.
pub(crate) fn seul(c: char) -> bool {
    matches!(c as u32,
        0x3040..=0x30FF      // hiragana, katakana
        | 0x3400..=0x4DBF    // idéogrammes, extension A
        | 0x4E00..=0x9FFF    // idéogrammes unifiés
        | 0xF900..=0xFAFF    // idéogrammes de compatibilité
        | 0x20000..=0x2FA1F) // extensions B et suivantes
}

/// Signe diacritique combinant : retiré (« e » + accent aigu → « e »).
fn diacritique(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// Lettre latine accentuée (déjà en minuscule) ramenée à sa lettre de base ;
/// ligatures et lettres particulières écrites en toutes lettres.
fn base_latine(c: char) -> Option<&'static str> {
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ȁ' | 'ȃ' | 'ạ' | 'ả' | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' => "a",
        'æ' | 'ǽ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ȅ' | 'ȇ' | 'ẹ' | 'ẻ' | 'ẽ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'ǧ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ỉ' | 'ị' => "i",
        'ĳ' => "ij",
        'ĵ' => "j",
        'ķ' | 'ĸ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŉ' | 'ŋ' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ơ' | 'ǒ' | 'ǿ' | 'ọ' | 'ỏ' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ß' => "ss",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ſ' => "s",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'þ' => "th",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ư' | 'ǔ' | 'ǖ' | 'ǘ' | 'ǚ' | 'ǜ' | 'ụ' | 'ủ' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        'ƒ' => "f",
        'ﬀ' => "ff",
        'ﬁ' => "fi",
        'ﬂ' => "fl",
        'ﬃ' => "ffi",
        'ﬄ' => "ffl",
        'ﬅ' | 'ﬆ' => "st",
        _ => return None,
    })
}

/// Ajoute à `out` la forme indexée de `c` : minuscule, sans accent.
pub fn plier(c: char, out: &mut String) {
    if c.is_ascii() {
        out.push(c.to_ascii_lowercase());
        return;
    }
    for l in c.to_lowercase() {
        if diacritique(l) {
            continue;
        }
        match base_latine(l) {
            Some(b) => out.push_str(b),
            None => out.push(l),
        }
    }
}

/// Forme indexée d'un texte entier (un mot, en principe).
pub fn forme(texte: &str) -> String {
    let mut out = String::with_capacity(texte.len());
    for c in texte.chars() {
        plier(c, &mut out);
    }
    out
}

/// Caractère qui fait partie d'un mot. Les signes diacritiques combinants
/// prolongent le mot de la lettre qui les précède.
fn de_mot(c: char) -> bool {
    c.is_alphanumeric() || diacritique(c)
}

/// Les mots de `texte`, dans l'ordre. Le rang d'un mot dans cette suite est sa
/// position, celle que retiennent l'index et les expressions exactes.
pub fn mots(texte: &str) -> Mots<'_> {
    Mots { texte, pos: 0 }
}

pub struct Mots<'a> {
    texte: &'a str,
    pos: usize,
}

impl Iterator for Mots<'_> {
    type Item = Mot;

    fn next(&mut self) -> Option<Mot> {
        // Début du mot suivant.
        let rest = &self.texte[self.pos..];
        let (off, first) = rest.char_indices().find(|&(_, c)| de_mot(c) && !diacritique(c))?;
        let debut = self.pos + off;
        let mut forme = String::new();
        plier(first, &mut forme);
        let suite = debut + first.len_utf8();
        let mut fin = suite;
        if !seul(first) {
            for (i, c) in self.texte[suite..].char_indices() {
                if !de_mot(c) || seul(c) {
                    break;
                }
                // Mot démesuré : on cesse de le plier, mais on va jusqu'à sa fin.
                if forme.len() <= MAX_WORD {
                    plier(c, &mut forme);
                }
                fin = suite + i + c.len_utf8();
            }
        }
        self.pos = fin;
        Some(Mot { forme, debut, fin })
    }
}

/// Octets du texte d'origine qui donnent les octets `r` de la forme du mot
/// `m` (tiré de `texte`) : de quoi surligner une partie de mot. Un caractère
/// plié en plusieurs (« œ » → « oe ») est pris en entier, avec les accents
/// combinants qui le suivent.
pub fn origine(texte: &str, m: &Mot, r: std::ops::Range<usize>) -> std::ops::Range<usize> {
    let mut plie = String::new();
    let (mut debut, mut fin) = (None, None);
    for (i, c) in texte[m.debut..m.fin].char_indices() {
        let avant = plie.len();
        plier(c, &mut plie);
        let (a, b) = (m.debut + i, m.debut + i + c.len_utf8());
        if plie.len() == avant {
            // Accent combinant : il va avec le caractère qui le précède.
            if let Some(f) = fin.as_mut().filter(|f| **f == a) {
                *f = b;
            }
            continue;
        }
        if fin.is_some() {
            break;
        }
        if debut.is_none() && plie.len() > r.start {
            debut = Some(a);
        }
        if plie.len() >= r.end {
            fin = Some(b);
        }
    }
    let debut = debut.unwrap_or(m.debut);
    debut..fin.unwrap_or(m.fin).max(debut)
}

/// Les formes indexées des mots de `texte` (pour une requête).
pub fn formes(texte: &str) -> Vec<String> {
    mots(texte).map(|m| m.forme).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoupage_et_pliage() {
        let v = formes("L'enquête de l'Été : ÉTÉ 2024, Straße, cœur, jean-pierre@exemple.fr");
        assert_eq!(v, ["l", "enquete", "de", "l", "ete", "ete", "2024", "strasse", "coeur", "jean", "pierre", "exemple", "fr"]);
        // Accent combinant (forme décomposée) : même mot que la forme précomposée.
        assert_eq!(formes("e\u{301}te\u{301}"), ["ete"]);
        assert_eq!(formes("Ελλάδα Москва"), ["ελλάδα", "москва"]);
        // Idéogrammes : un mot chacun.
        assert_eq!(formes("東京都に"), ["東", "京", "都", "に"]);
        assert_eq!(formes("  "), Vec::<String>::new());
        let m: Vec<Mot> = mots("a  bé").collect();
        assert_eq!((m[1].debut, m[1].fin), (3, 6));
    }

    #[test]
    fn partie_d_un_mot_dans_le_texte() {
        let t = "Un CŒUR d'e\u{301}te\u{301} ; Straße.";
        let ms: Vec<Mot> = mots(t).collect();
        let vu = |i: usize, r: std::ops::Range<usize>| &t[origine(t, &ms[i], r)];
        assert_eq!(ms[1].forme, "coeur");
        assert_eq!(vu(1, 1..3), "Œ");
        assert_eq!(vu(1, 2..5), "ŒUR");
        assert_eq!(vu(1, 0..1), "C");
        assert_eq!(ms[3].forme, "ete");
        assert_eq!(vu(3, 1..3), "te\u{301}");
        assert_eq!(vu(3, 0..1), "e\u{301}");
        assert_eq!(ms[4].forme, "strasse");
        assert_eq!(vu(4, 4..6), "ß");
        assert_eq!(vu(4, 0..7), "Straße");
    }

    #[test]
    fn mot_demesure() {
        let long = "x".repeat(500);
        let m: Vec<Mot> = mots(&format!("avant {long} après")).collect();
        assert_eq!(m.len(), 3);
        assert!(m[1].ecarte());
        assert_eq!(m[1].fin - m[1].debut, 500);
        assert_eq!(m[2].forme, "apres");
    }
}

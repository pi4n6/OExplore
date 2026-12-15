//! Bencode : le format des fichiers de BitTorrent (`.torrent`, reprises de
//! libtorrent, de uTorrent et de Transmission, réglages de uTorrent et de
//! Vuze). Quatre sortes de valeurs : entiers (`i42e`), chaînes d'octets
//! (`4:spam`), listes (`l…e`) et dictionnaires (`d…e`, clés en chaînes).
//!
//! La lecture est bornée (profondeur, nombre de valeurs) : un fichier piégé
//! ne fait ni déborder la pile ni exploser la mémoire. Chaque valeur garde
//! sa place dans le fichier : l'empreinte d'info d'un torrent se calcule sur
//! les octets du dictionnaire « info » tels qu'enregistrés, jamais sur une
//! réécriture.

use std::ops::Range;

/// Profondeur d'imbrication au-delà de laquelle un fichier est refusé.
pub const PROFONDEUR_MAX: usize = 64;
/// Nombre de valeurs au-delà duquel un fichier est refusé (environ 100 octets
/// de mémoire chacune).
pub const VALEURS_MAX: usize = 2_000_000;

/// Une valeur bencodée et sa place dans le fichier.
#[derive(Clone, Debug, PartialEq)]
pub struct B {
    pub v: V,
    pub span: Range<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<B>),
    Dict(Vec<(Vec<u8>, B)>),
}

impl B {
    pub fn int(&self) -> Option<i64> {
        match self.v {
            V::Int(i) => Some(i),
            _ => None,
        }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match &self.v {
            V::Bytes(b) => Some(b),
            _ => None,
        }
    }
    /// Chaîne en UTF-8 (remplacement des octets invalides).
    pub fn str(&self) -> Option<String> {
        self.bytes().map(|b| String::from_utf8_lossy(b).into_owned())
    }
    pub fn list(&self) -> Option<&[B]> {
        match &self.v {
            V::List(l) => Some(l),
            _ => None,
        }
    }
    pub fn dict(&self) -> Option<&[(Vec<u8>, B)]> {
        match &self.v {
            V::Dict(d) => Some(d),
            _ => None,
        }
    }
    /// Valeur de la clé `k` d'un dictionnaire.
    pub fn get(&self, k: &str) -> Option<&B> {
        self.dict()?.iter().find(|(c, _)| c == k.as_bytes()).map(|(_, v)| v)
    }
    pub fn get_int(&self, k: &str) -> Option<i64> {
        self.get(k)?.int()
    }
    pub fn get_str(&self, k: &str) -> Option<String> {
        self.get(k)?.str()
    }
    pub fn get_bytes(&self, k: &str) -> Option<&[u8]> {
        self.get(k)?.bytes()
    }
    /// Nombre de valeurs, celle-ci comprise.
    pub fn compte(&self) -> usize {
        1 + match &self.v {
            V::List(l) => l.iter().map(B::compte).sum(),
            V::Dict(d) => d.iter().map(|(_, v)| v.compte()).sum(),
            _ => 0,
        }
    }
}

struct Lecteur<'a> {
    d: &'a [u8],
    p: usize,
    valeurs: usize,
}

/// Erreur de lecture, en clair, avec la position.
fn erreur(quoi: &str, p: usize) -> String {
    trf!("{quoi} (octet {p})", "{quoi} (byte {p})")
}

impl Lecteur<'_> {
    fn valeur(&mut self, profondeur: usize) -> Result<B, String> {
        if profondeur > PROFONDEUR_MAX {
            return Err(erreur(tr!("imbrication trop profonde", "nesting too deep"), self.p));
        }
        self.valeurs += 1;
        if self.valeurs > VALEURS_MAX {
            return Err(erreur(tr!("trop de valeurs", "too many values"), self.p));
        }
        let debut = self.p;
        let c = *self.d.get(self.p).ok_or_else(|| erreur(tr!("fin du fichier au milieu d'une valeur", "end of file in the middle of a value"), self.p))?;
        let v = match c {
            b'i' => {
                self.p += 1;
                let fin = self.d[self.p..].iter().position(|&b| b == b'e').map(|i| self.p + i).ok_or_else(|| erreur(tr!("entier sans fin", "integer without end"), debut))?;
                let t = std::str::from_utf8(&self.d[self.p..fin]).map_err(|_| erreur(tr!("entier illisible", "unreadable integer"), debut))?;
                let n: i64 = t.parse().map_err(|_| erreur(tr!("entier illisible ou hors limites", "integer unreadable or out of range"), debut))?;
                self.p = fin + 1;
                V::Int(n)
            }
            b'l' => {
                self.p += 1;
                let mut l = Vec::new();
                while self.d.get(self.p) != Some(&b'e') {
                    l.push(self.valeur(profondeur + 1)?);
                }
                self.p += 1;
                V::List(l)
            }
            b'd' => {
                self.p += 1;
                let mut m = Vec::new();
                while self.d.get(self.p) != Some(&b'e') {
                    let k = self.chaine()?;
                    let v = self.valeur(profondeur + 1)?;
                    m.push((k, v));
                }
                self.p += 1;
                V::Dict(m)
            }
            b'0'..=b'9' => V::Bytes(self.chaine()?),
            _ => return Err(erreur(tr!("octet inattendu", "unexpected byte"), self.p)),
        };
        Ok(B { v, span: debut..self.p })
    }

    fn chaine(&mut self) -> Result<Vec<u8>, String> {
        let debut = self.p;
        let deux = self.d[self.p..].iter().take(21).position(|&b| b == b':').ok_or_else(|| erreur(tr!("longueur de chaîne illisible", "unreadable string length"), debut))?;
        let t = &self.d[self.p..self.p + deux];
        if t.is_empty() || !t.iter().all(u8::is_ascii_digit) {
            return Err(erreur(tr!("longueur de chaîne illisible", "unreadable string length"), debut));
        }
        let n: usize = std::str::from_utf8(t).ok().and_then(|t| t.parse().ok()).ok_or_else(|| erreur(tr!("longueur de chaîne illisible", "unreadable string length"), debut))?;
        let a = self.p + deux + 1;
        let b = a.checked_add(n).filter(|&b| b <= self.d.len()).ok_or_else(|| erreur(tr!("chaîne plus longue que le fichier", "string longer than the file"), debut))?;
        self.p = b;
        Ok(self.d[a..b].to_vec())
    }
}

/// Lit une valeur bencodée au début de `d` ; rend aussi ce qui reste après
/// elle (octets en trop : rien, ou une fin de ligne, d'ordinaire).
pub fn lire(d: &[u8]) -> Result<(B, usize), String> {
    let mut l = Lecteur { d, p: 0, valeurs: 0 };
    let v = l.valeur(0)?;
    Ok((v, d.len() - l.p))
}

// ------------------------------------------------------------------ examen

/// Ce que l'examen d'un début de fichier a vu.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Apercu {
    /// Clés du dictionnaire de tête, dans l'ordre, tant qu'elles tiennent dans
    /// ce qui a été lu.
    pub cles: Vec<Vec<u8>>,
    /// Valeurs de tête courtes (chaînes de moins de 64 octets) : (clé, valeur).
    pub courtes: Vec<(Vec<u8>, Vec<u8>)>,
    /// Le dictionnaire de tête se ferme dans ce qui a été lu.
    pub complet: bool,
    /// Octets qui suivent le dictionnaire de tête (s'il est complet).
    pub reste: usize,
}

impl Apercu {
    pub fn a(&self, k: &str) -> bool {
        self.cles.iter().any(|c| c == k.as_bytes())
    }
    pub fn courte(&self, k: &str) -> Option<&[u8]> {
        self.courtes.iter().find(|(c, _)| c == k.as_bytes()).map(|(_, v)| v.as_slice())
    }
}

/// Examine le début d'un fichier (l'en-tête lu pour l'identifier, 4 Kio) :
/// un dictionnaire bencodé dont la syntaxe se tient jusqu'à la fin de ce qui
/// a été lu, avec au moins deux clés lisibles (ou un dictionnaire complet).
/// `None` sinon. Sans allocation démesurée : les valeurs ne sont pas gardées.
pub fn examiner(d: &[u8]) -> Option<Apercu> {
    if d.len() < 4 || d[0] != b'd' || !d[1].is_ascii_digit() {
        return None;
    }
    let mut a = Apercu::default();
    let mut p = 1;
    // Pile des conteneurs ouverts : vrai pour un dictionnaire (une clé est attendue).
    let mut pile: Vec<bool> = vec![true];
    // Dans un dictionnaire, la prochaine chaîne est-elle une clé ?
    let mut cle_attendue = vec![true];
    let mut cle_tete: Option<Vec<u8>> = None;
    let mut coupe = false;
    while p < d.len() {
        let profondeur = pile.len();
        let est_dict = *pile.last()?;
        let attend_cle = est_dict && *cle_attendue.last()?;
        let c = d[p];
        if c == b'e' {
            if attend_cle || !est_dict {
                pile.pop();
                cle_attendue.pop();
                p += 1;
                if pile.is_empty() {
                    a.complet = true;
                    a.reste = d.len() - p;
                    break;
                }
                // Une valeur vient de se fermer : le dictionnaire parent attend une clé.
                if let Some(x) = cle_attendue.last_mut() {
                    *x = true;
                }
                continue;
            }
            return None;
        }
        if attend_cle && !c.is_ascii_digit() {
            return None;
        }
        match c {
            b'0'..=b'9' => {
                let deux = d[p..].iter().take(12).position(|&b| b == b':');
                let Some(deux) = deux else {
                    // Longueur coupée par la fin de l'en-tête ?
                    if d.len() - p < 12 && d[p..].iter().all(u8::is_ascii_digit) {
                        coupe = true;
                        break;
                    }
                    return None;
                };
                if deux == 0 || !d[p..p + deux].iter().all(u8::is_ascii_digit) || (deux > 1 && d[p] == b'0') {
                    return None;
                }
                let n: usize = std::str::from_utf8(&d[p..p + deux]).ok()?.parse().ok()?;
                let a0 = p + deux + 1;
                let fin = a0.saturating_add(n);
                if attend_cle {
                    // Une clé est un nom : bornée, non vide et lisible au premier
                    // niveau (plus bas, BitTorrent v2 range un fichier sous la clé vide).
                    if (n == 0 && profondeur == 1) || n > 1024 {
                        return None;
                    }
                    if fin > d.len() {
                        coupe = true;
                        break;
                    }
                    let k = &d[a0..fin];
                    if profondeur == 1 {
                        if !k.iter().all(|&b| (0x20..0x7F).contains(&b) || b >= 0x80) {
                            return None;
                        }
                        a.cles.push(k.to_vec());
                        cle_tete = Some(k.to_vec());
                    }
                    *cle_attendue.last_mut()? = false;
                } else {
                    if fin > d.len() {
                        coupe = true;
                        break;
                    }
                    if profondeur == 1 && n < 64 {
                        if let Some(k) = cle_tete.take() {
                            a.courtes.push((k, d[a0..fin].to_vec()));
                        }
                    }
                    if est_dict {
                        *cle_attendue.last_mut()? = true;
                    }
                }
                p = fin;
            }
            b'i' => {
                let q = p + 1;
                let fin = d[q..].iter().take(24).position(|&b| b == b'e');
                let Some(fin) = fin else {
                    if d.len() - q < 24 && d[q..].iter().all(|b| b.is_ascii_digit() || *b == b'-') {
                        coupe = true;
                        break;
                    }
                    return None;
                };
                let t = &d[q..q + fin];
                let chiffres = t.strip_prefix(b"-").unwrap_or(t);
                if chiffres.is_empty() || !chiffres.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                p = q + fin + 1;
                if est_dict {
                    *cle_attendue.last_mut()? = true;
                }
            }
            b'l' | b'd' => {
                if pile.len() >= PROFONDEUR_MAX {
                    return None;
                }
                pile.push(c == b'd');
                cle_attendue.push(true);
                p += 1;
            }
            _ => return None,
        }
    }
    if !a.complet && !coupe && p < d.len() {
        return None;
    }
    (a.complet || a.cles.len() >= 2).then_some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lecture_et_places() {
        let d = b"d8:announce14:http://t/annce4:infod6:lengthi12e4:name5:a.txtee\n";
        let (v, reste) = lire(d).unwrap();
        assert_eq!(reste, 1);
        assert_eq!(v.get_str("announce").as_deref(), Some("http://t/annce"));
        let info = v.get("info").unwrap();
        assert_eq!(&d[info.span.clone()], b"d6:lengthi12e4:name5:a.txte");
        assert_eq!(info.get_int("length"), Some(12));
        assert_eq!(v.compte(), 5);
    }

    #[test]
    fn erreurs_et_bornes() {
        for mauvais in [&b""[..], b"d", b"i12", b"5:abc", b"dxe", b"i1x2e", b"l", b"d3:abci1e", b"99999999999999999999:a"] {
            assert!(lire(mauvais).is_err(), "{:?}", String::from_utf8_lossy(mauvais));
        }
        // Imbrication démesurée : refusée sans déborder la pile.
        let profond: Vec<u8> = std::iter::repeat_n(b'l', 100_000).chain(std::iter::repeat_n(b'e', 100_000)).collect();
        assert!(lire(&profond).is_err());
        assert!(lire(b"i-42e").unwrap().0.int() == Some(-42));
    }

    #[test]
    fn examen_d_un_debut() {
        let d = b"d8:announce14:http://t/annce10:created by4:test4:infod6:lengthi12e4:name5:a.txtee";
        let a = examiner(d).unwrap();
        assert!(a.complet && a.a("announce") && a.a("info") && a.a("created by"));
        assert_eq!(a.courte("created by"), Some(&b"test"[..]));
        // Coupé au milieu d'une valeur : ce qui précède suffit.
        let a = examiner(&d[..44]).unwrap();
        assert!(!a.complet && a.a("announce") && a.a("created by"));
        // Pas du bencode.
        for x in [&b"dummy text file"[..], b"d1:a", b"d0:i1ee", b"d3:abcXe", b"d2:ab", b"data"] {
            assert!(examiner(x).is_none(), "{:?}", String::from_utf8_lossy(x));
        }
        // Une seule clé, coupée : trop peu pour conclure.
        assert!(examiner(&d[..40]).is_none());
        // Clé vide : admise sous le premier niveau seulement (arbre de fichiers de BitTorrent v2).
        assert!(examiner(b"d4:infod0:i1eee").is_some());
        assert!(examiner(b"d0:i1e1:ai2ee").is_none());
    }
}

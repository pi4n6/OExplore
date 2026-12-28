//! Fin estimée, pour les formats qui ne disent nulle part où ils s'arrêtent
//! (flux vidéo nus, données chiffrées, formats propriétaires).
//!
//! L'en-tête est reconnu et vérifié ; la suite est prise secteur par secteur
//! jusqu'à ce que quelque chose montre qu'on est sorti du fichier : l'en-tête
//! d'un autre fichier, une étendue vide, ou la fin de la zone. Ces fichiers
//! ont leur propre niveau (`Reliability::Estimated`) et leur propre dossier :
//! leur début est sûr, leur fin ne l'est pas, et des octets étrangers peuvent
//! s'y trouver.

use super::formats::{found_ext, Found};
use super::Reader;
use super::Reliability::{Consistent, Estimated};

const SECTOR: u64 = 512;
/// Secteurs vides à la suite qui marquent la fin (4 Kio : un cluster courant).
const VIDE: u32 = 8;
/// Un fichier dont on ne sait pas où il s'arrête n'est pas prolongé au-delà.
const LE_PLUS_LONG: u64 = 256 << 20;

/// Tout le contenu à partir de l'en-tête.
pub(super) fn entier(r: &mut Reader) -> Option<Found> {
    depuis(r, 16)
}

/// Comme `entier`, quand les `from` premiers octets sont déjà vérifiés.
pub(super) fn depuis(r: &mut Reader, from: u64) -> Option<Found> {
    let end = fin(r, from);
    (end > from.min(16)).then_some(Found { len: end, level: Estimated, ext: None })
}

/// Images de mémoire (veille, machine virtuelle suspendue) : elles contiennent
/// de grandes étendues vides et des débuts de fichiers en tout genre. Seuls
/// 16 Mio de zéros, ou la fin de la zone, les arrêtent.
pub(super) fn memoire(r: &mut Reader) -> Option<Found> {
    let limit = r.limit();
    let (mut pos, mut end) = (0u64, 0u64);
    while pos < limit && pos - end < 16 << 20 {
        let c = r.chunk(pos, 1);
        if c.is_empty() {
            break;
        }
        if let Some(i) = c.iter().rposition(|&b| b != 0) {
            end = pos + i as u64 + 1;
        }
        pos += c.len() as u64;
    }
    (end > 512).then_some(Found { len: end, level: Estimated, ext: None })
}

/// Fin estimée, zéros de la fin ôtés.
fn fin(r: &mut Reader, from: u64) -> u64 {
    let limit = r.limit().min(from.saturating_add(LE_PLUS_LONG));
    let (mut pos, mut end, mut empty, mut zeros) = (from & !(SECTOR - 1), from.min(limit), 0u32, 0usize);
    while pos < limit {
        let c = r.chunk(pos, 4096);
        if c.is_empty() {
            break;
        }
        // Un en-tête au début d'un secteur : un autre fichier commence.
        if pos >= from && super::reperes::reperes().debut(c, true) {
            break;
        }
        // Du texte derrière un secteur fini par des zéros : un autre fichier.
        if pos > from && zeros >= 32 && super::textes::debute(c) {
            break;
        }
        let n = (c.len() as u64).min(SECTOR);
        zeros = c[..n as usize].iter().rev().take_while(|&&b| b == 0).count();
        match c[..n as usize].iter().rposition(|&b| b != 0) {
            Some(i) => {
                end = end.max(pos + i as u64 + 1);
                empty = 0;
            }
            None => {
                empty += 1;
                if empty == VIDE && pos >= from {
                    break;
                }
            }
        }
        pos += n;
    }
    end
}

/// Flux vidéo en unités séparées par « 00 00 01 », sans longueur. `ok` dit si
/// le code qui suit existe dans ce format, `fin` est son code de fin (FF :
/// aucun). Le flux s'arrête au premier code impossible, aux zéros (jamais trois
/// de suite dans une unité), à un autre en-tête ou à la fin de la zone.
pub(super) fn annexe_b(r: &mut Reader, first: u64, ok: fn(u8) -> bool, fin: u8, ext: &'static str) -> Option<Found> {
    let limit = r.limit();
    let (mut pos, mut codes, mut good) = (first - 3, 0u32, 0u64);
    let end = 'flux: loop {
        let c = r.chunk(pos, 4096).to_vec();
        if c.len() < 5 {
            break limit;
        }
        let mut i = 0;
        while i + 4 < c.len() {
            let at = pos + i as u64;
            if at >= 512 && at.is_multiple_of(SECTOR) && c.len() - i >= 64 && super::reperes::reperes().debut(&c[i..], false) {
                break 'flux at;
            }
            if c[i] != 0 || c[i + 1] != 0 {
                i += 1;
                continue;
            }
            match c[i + 2] {
                1 => {
                    let code = c[i + 3];
                    if fin != 0xFF && code == fin {
                        // Fin de séquence : une autre peut suivre aussitôt.
                        if c[i + 4] != 0 || c.get(i + 5) != Some(&0) || c.get(i + 6) != Some(&1) {
                            return if codes >= 3 { found_ext(at + 4, Consistent, ext) } else { None };
                        }
                    } else if !ok(code) {
                        // Le changement de contenu a eu lieu sur un secteur, avant ce code.
                        break 'flux (at & !(SECTOR - 1)).max(good + 1);
                    }
                    codes += 1;
                    good = at + 3;
                    i += 4;
                }
                0 => {
                    // Zéros de bourrage avant un code de début, ou fin des données.
                    let z = c[i..].iter().take_while(|&&b| b == 0).count();
                    if i + z >= c.len() && z < 64 && (pos + c.len() as u64) < limit {
                        break;
                    }
                    if z <= 16 && c.get(i + z) == Some(&1) {
                        i += z - 2;
                    } else {
                        break 'flux at;
                    }
                }
                _ => i += 1,
            }
        }
        if i == 0 {
            break limit;
        }
        pos += i as u64;
    };
    // Deux codes se rencontrent par hasard ; quatre de suite, tous possibles, non.
    (codes >= 4).then_some(Found { len: end.min(limit), level: Estimated, ext: Some(ext) })
}

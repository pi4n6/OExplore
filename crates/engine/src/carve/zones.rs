//! Le balayage lui-même : quelle position examiner, qu'en garder, où reprendre.
//!
//! Les zones à balayer sont découpées en morceaux de quelques Mio, qu'un seul
//! fil parcourt dans l'ordre : ce qui commence à une position dépend de ce qui
//! a été retrouvé avant (on passe par-dessus un fichier retrouvé). Le coûteux,
//! lui, n'en dépend pas : lire, chercher les signatures, faire relire un
//! candidat par le valideur de son format. Les autres fils le font donc
//! d'avance, sur les morceaux suivants, et notent ce qu'ils ont trouvé (`Releve`).
//! Le fil qui parcourt s'en sert au lieu de refaire le travail, et fait lui-même
//! ce qui manque. Le résultat est ainsi celui d'un seul fil, par construction :
//! un relevé inutile ou incomplet coûte du temps, jamais un fichier.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use super::reperes::{self, Candidat, Reperes};
use super::{disques, formats, max_len, noeud, textes, volume, Arret, CarveError, CarveReport, Reader, Reliability, Tranche, Trouve, DEFAULT_MAX, F_CARVE_UNREADABLE, TEXTES};
use crate::catalog::{Node, Run};
use crate::sig::{self, by_name, Category, FileType};
use crate::source::{read_full, ImageSource};

/// Taille d'un morceau ; s'y ajoute à la lecture de quoi voir les signatures lointaines.
const MORCEAU: u64 = 4 << 20;
/// De tout petits morceaux (espace libre très fragmenté) sont confiés ensemble
/// à un fil : au plus tant à la fois.
const PAQUET: usize = 256;

/// Pied d'une image disque d'Apple : marque, version 4, taille de 512 octets.
const KOLY: &[u8] = b"koly\0\0\0\x04\0\0\x02\0";

/// Toutes les positions de `what` dans `buf`.
fn occurrences<'a>(buf: &'a [u8], what: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0usize;
    std::iter::from_fn(move || loop {
        from += buf.get(from..)?.iter().position(|&b| b == what[0])?;
        from += 1;
        if buf[from - 1..].starts_with(what) {
            return Some(from - 1);
        }
    })
}

fn vide(b: &[u8]) -> bool {
    b.chunks(4096).all(|c| c.iter().fold(0, |a, &x| a | x) == 0)
}

/// Un morceau : n° de la zone à balayer, et place dans cette zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    zone: usize,
    rang: u64,
}

/// Ce qu'a donné la lecture d'un candidat par son valideur. Ne dépend que de
/// sa position et de la fin de la zone.
struct Essai {
    trouve: Option<(formats::Found, &'static FileType)>,
    /// Étendue d'un texte écarté : l'examiner de nouveau à chaque secteur
    /// n'apprendrait rien.
    lu: u64,
    /// Des secteurs illisibles, remplacés, se trouvent dans le fichier.
    remplis: bool,
}

/// Une position où quelque chose semble commencer.
struct Position {
    pos: u64,
    candidats: Vec<Candidat>,
    /// Du texte y commence, de cette famille si elle est cherchée.
    texte: bool,
    famille: Option<&'static FileType>,
    /// Début du disque virtuel (VHD de taille fixe) dont c'est le pied.
    vhd: Option<u64>,
    /// Essais déjà faits : un par candidat, puis celui du texte.
    essais: Vec<Option<Essai>>,
}

/// Ce qui a été relevé d'avance dans un morceau.
#[derive(Default)]
struct Releve {
    vide: bool,
    /// Images disque d'Apple dont le pied est ici : position du pied, début.
    pieds: Vec<(u64, u64)>,
    /// Le support s'est arrêté avant la fin du morceau.
    court: bool,
    /// Intervalles examinés, dans l'ordre, et ce qui y commence.
    vus: VecDeque<(u64, u64)>,
    positions: VecDeque<Position>,
}

/// Un morceau en cours de parcours : son relevé, s'il y en a un, et ses octets
/// quand il a fallu les lire.
struct Lot<'b> {
    /// Début de la zone, fin du morceau, fin de la zone.
    zone: u64,
    fin: u64,
    limite: u64,
    releve: Releve,
    buf: &'b mut Vec<u8>,
    /// Position et longueur de ce que contient `buf` ; `None` : rien n'est lu.
    lu: Option<(u64, usize)>,
}

/// Ce qui se construit au fil du parcours.
#[derive(Default)]
pub(super) struct Suivi {
    pub report: CarveReport,
    pub nodes: Vec<Node>,
    /// Dernier support retrouvé dans la zone : début, longueur, type.
    pub dernier: Option<(u64, u64, &'static FileType)>,
}

/// Le balayage d'un volume : ce qu'il faut pour examiner une position.
pub(super) struct Balayage<'a> {
    src: &'a dyn ImageSource,
    cancel: &'a AtomicBool,
    /// Types retenus ; vide : tous.
    types: &'a [&'static FileType],
    align: u64,
    zones: &'a [Run],
    known: HashMap<u64, u64>,
    reperes: &'static Reperes,
    textes: bool,
    dmg: Option<&'static FileType>,
}

impl<'a> Balayage<'a> {
    pub fn new(src: &'a dyn ImageSource, cancel: &'a AtomicBool, types: &'a [&'static FileType], align: u64, zones: &'a [Run], known: HashMap<u64, u64>) -> Balayage<'a> {
        let mut b = Balayage { src, cancel, types, align, zones, known, reperes: reperes::reperes(), textes: false, dmg: None };
        b.textes = TEXTES.iter().filter_map(|n| by_name(n)).any(|t| b.famille_retenue(t));
        b.dmg = by_name("Image disque Apple (DMG)").filter(|t| b.retenu(t));
        b
    }

    fn retenu(&self, t: &'static FileType) -> bool {
        self.types.is_empty() || self.types.iter().any(|o| std::ptr::eq(*o, t))
    }

    /// Le type `root`, ou l'une de ses variantes, est-il retenu ?
    fn famille_retenue(&self, root: &'static FileType) -> bool {
        self.types.is_empty() || self.types.iter().any(|t| std::ptr::eq(t.root(), root))
    }

    /// Fait lire le candidat de `pos` par `carver`, sans dépasser `end`, et
    /// précise son type : la variante de `root` que montre le contenu.
    fn essayer(&self, pos: u64, end: u64, root: &'static FileType, max: u64, abandon: Option<&AtomicBool>, carver: impl FnOnce(&mut Reader) -> Option<formats::Found>) -> Result<Essai, CarveError> {
        let mut reader = Reader::new(self.src, pos, (end - pos).min(max), Arret { cancel: self.cancel, abandon });
        let found = carver(&mut reader);
        if reader.cancelled {
            return Err(CarveError::Cancelled);
        }
        if let Some(e) = reader.error.take() {
            return Err(CarveError::Io(e));
        }
        let Some(found) = found.filter(|f| f.len > 0 && f.len <= end - pos) else {
            return Ok(Essai { trouve: None, lu: 0, remplis: false });
        };
        // Les fenêtres lues débordent du fichier : seul compte ce qui est dedans.
        let remplis = reader.remplis.iter().any(|&(a, n)| a < found.len && self.src.missing(pos + a, n.min(found.len - a)) > 0);
        let ftype = sig::variante(root, &Tranche { src: self.src, base: pos, len: found.len });
        Ok(Essai { trouve: Some((found, ftype)), lu: 0, remplis })
    }

    // ---------------------------------------------------------- morceaux

    /// Début et fin d'un morceau.
    fn bornes(&self, p: Place) -> (u64, u64) {
        let z = &self.zones[p.zone];
        let debut = z.offset + p.rang * MORCEAU;
        (debut, debut.saturating_add(MORCEAU).min(z.offset + z.len))
    }

    /// Le morceau d'après.
    fn suivant(&self, p: Place) -> Option<Place> {
        let z = &self.zones[p.zone];
        if (p.rang + 1) * MORCEAU < z.len {
            return Some(Place { rang: p.rang + 1, ..p });
        }
        self.premier(p.zone + 1)
    }

    /// Premier morceau de la première zone non vide à partir de `zone`.
    fn premier(&self, zone: usize) -> Option<Place> {
        (zone..self.zones.len()).find(|&z| self.zones[z].len > 0).map(|zone| Place { zone, rang: 0 })
    }

    fn lot<'b>(&self, p: Place, releve: Releve, buf: &'b mut Vec<u8>) -> Lot<'b> {
        let z = &self.zones[p.zone];
        Lot { zone: z.offset, fin: self.bornes(p).1, limite: z.offset + z.len, releve, buf, lu: None }
    }

    /// Le pied d'une image disque d'Apple peut suivre d'aussi près le fichier
    /// d'avant, donc se trouver juste derrière la position où l'on reprend.
    fn recul(&self) -> u64 {
        self.align.min(4096)
    }

    /// Lit le morceau à partir de `pos`, ou d'un peu avant (voir `recul`).
    fn lire(&self, lot: &mut Lot, pos: u64) -> Result<(), CarveError> {
        let de = pos.saturating_sub(self.recul()).max(lot.zone);
        let want = (lot.fin.saturating_add(reperes::AHEAD as u64).min(lot.limite) - de) as usize;
        if lot.buf.len() < want {
            lot.buf.resize(want, 0);
        }
        let n = read_full(self.src, de, &mut lot.buf[..want]).map_err(CarveError::Io)?;
        lot.lu = Some((de, n));
        lot.releve.court = n < want;
        Ok(())
    }

    /// Lit le morceau, dit s'il est vide et relève les pieds qu'il porte.
    fn ouvrir(&self, lot: &mut Lot, pos: u64) -> Result<(), CarveError> {
        self.lire(lot, pos)?;
        let Some((de, n)) = lot.lu else { return Ok(()) };
        let buf = &lot.buf[..n];
        lot.releve.vide = vide(buf);
        // Une image disque d'Apple n'a que son pied, là où elle s'arrête :
        // rarement au début d'un secteur.
        if self.dmg.is_some() && !lot.releve.vide {
            for i in occurrences(buf, KOLY).take_while(|&i| de + (i as u64) < lot.fin).filter(|&i| i + 512 <= n) {
                let at = de + i as u64;
                if let Some(start) = disques::koly(&buf[i..i + 512], at).filter(|&s| s >= lot.zone && !self.known.contains_key(&s)) {
                    lot.releve.pieds.push((at, start));
                }
            }
        }
        Ok(())
    }

    /// Quelque chose semble-t-il commencer à `pos`, dont `head` est le début ?
    fn examiner(&self, head: &[u8], pos: u64, zone: u64) -> Option<Position> {
        let mut candidats = Vec::new();
        self.reperes.candidats(head, &mut candidats);
        let texte = candidats.is_empty() && self.textes && textes::debute(head);
        // VHD de taille fixe : reconnu à son pied, le dernier secteur du fichier.
        let pied = head.len() >= 512 && head.starts_with(b"conectix");
        if candidats.is_empty() && !texte && !pied {
            return None;
        }
        let famille = if texte { sig::texte(&head[..head.len().min(4096)]).filter(|t| self.famille_retenue(t)) } else { None };
        let vhd = if pied { disques::vhd_fixe(head, pos).filter(|&s| s >= zone) } else { None };
        let essais = (0..=candidats.len()).map(|_| None).collect();
        Some(Position { pos, candidats, texte, famille, vhd, essais })
    }

    /// Prochaine position à examiner à partir de `pos`, dans ce morceau : celle
    /// du relevé, ou, là où il ne dit rien, celle que montrent les octets.
    fn prochaine(&self, lot: &mut Lot, mut pos: u64) -> Result<Option<Position>, CarveError> {
        while pos < lot.fin {
            while lot.releve.vus.front().is_some_and(|v| v.1 <= pos) {
                lot.releve.vus.pop_front();
            }
            if let Some(&(_, jusque)) = lot.releve.vus.front().filter(|v| v.0 <= pos) {
                while lot.releve.positions.front().is_some_and(|p| p.pos < pos) {
                    lot.releve.positions.pop_front();
                }
                if lot.releve.positions.front().is_some_and(|p| p.pos < jusque) {
                    return Ok(lot.releve.positions.pop_front());
                }
                pos = jusque;
                continue;
            }
            if lot.lu.is_none() {
                self.lire(lot, pos)?;
            }
            let Some((de, n)) = lot.lu else { return Ok(None) };
            let i = (pos - de) as usize;
            if i >= n {
                return Ok(None);
            }
            if let Some(p) = self.examiner(&lot.buf[i..(i + reperes::AHEAD).min(n)], pos, lot.zone) {
                return Ok(Some(p));
            }
            pos += self.align;
        }
        Ok(None)
    }

    /// Examine ce qui commence en `p` ; rend la position où reprendre.
    fn traiter(&self, p: &mut Position, end: u64, abandon: Option<&AtomicBool>, suivi: &mut Suivi) -> Result<u64, CarveError> {
        let (pos, align) = (p.pos, self.align);
        let Suivi { report, nodes, dernier } = suivi;
        if let Some(&len) = self.known.get(&pos) {
            // Déjà dans le catalogue (fichier effacé dont l'entrée subsiste) :
            // on passe par-dessus plutôt que d'en faire un doublon.
            report.known += 1;
            return Ok((pos + len).next_multiple_of(align).max(pos + align));
        }
        let mut trouve: Option<(Trouve, bool)> = None;
        let mut lu = 0u64;
        if let (Some(start), Some(t)) = (p.vhd, by_name("Disque virtuel VHD")) {
            trouve = Some((Trouve { start, found: formats::Found { len: pos + 512 - start, level: Reliability::Consistent, ext: None }, ftype: t }, false));
        }
        let (essais, essai_texte) = p.essais.split_at_mut(p.candidats.len());
        for (c, fait) in p.candidats.iter().zip(essais) {
            if trouve.is_some() {
                break;
            }
            // Le système de fichiers du volume lui-même, ou la copie toute
            // proche du super-bloc d'un volume déjà retrouvé.
            if volume(c.ftype) && (pos == 0 || dernier.is_some_and(|(s, _, t)| std::ptr::eq(t, c.ftype) && pos - s <= 64 << 10)) {
                continue;
            }
            if !self.famille_retenue(c.ftype) {
                // Un format que l'on ne cherche pas : il ne doit pas ressortir sous un autre.
                if c.poids >= 4 { break } else { continue }
            }
            let essai = match fait {
                Some(e) => e,
                None => fait.insert(self.essayer(pos, end, c.ftype, max_len(c.ftype), abandon, c.carver)?),
            };
            match &essai.trouve {
                // La fin d'un support déjà retrouvé, dont chaque bloc porte la signature.
                Some((f, _)) if volume(c.ftype) && dernier.is_some_and(|(s, n, t)| std::ptr::eq(t, c.ftype) && (s + n == pos + f.len || t.name == "Système de fichiers UBIFS" && s + n > pos)) => break,
                Some((found, ftype)) => trouve = Some((Trouve { start: pos, ftype, found: *found }, essai.remplis)),
                // Les signatures d'un ou deux octets se rencontrent partout.
                None => report.rejected += u64::from(c.poids >= 3),
            }
        }
        if let (Some(famille), Some(fait)) = (p.famille, essai_texte.first_mut()) {
            let essai = match fait {
                Some(e) => e,
                None => {
                    let mut etendue = 0u64;
                    let mut e = self.essayer(pos, end, famille, DEFAULT_MAX, abandon, |r| textes::carve(r, famille, &mut etendue))?;
                    e.lu = etendue;
                    fait.insert(e)
                }
            };
            lu = essai.lu;
            if let Some((found, ftype)) = &essai.trouve {
                trouve = Some((Trouve { start: pos, ftype, found: *found }, essai.remplis));
            }
        }
        let Some((t, remplis)) = trouve.filter(|(t, _)| self.retenu(t.ftype)) else {
            return Ok(pos + align.max(lu / align * align));
        };
        let level = t.found.level;
        let flags = if remplis && level != Reliability::Verified { F_CARVE_UNREADABLE } else { 0 };
        match level {
            Reliability::Verified => report.verified += 1,
            Reliability::Consistent => report.consistent += 1,
            Reliability::Estimated => report.estimated += 1,
            Reliability::Partial => report.partial += 1,
        }
        nodes.push(noeud(&t, flags));
        // Les fichiers que contient un disque ou un volume sont cherchés aussi ;
        // de même ce que recouvre un fichier dont la fin n'est qu'estimée.
        if volume(t.ftype) {
            *dernier = Some((t.start, t.found.len, t.ftype.root()));
            return Ok(pos + align);
        }
        if level == Reliability::Estimated && !p.texte && !t.ftype.is_text() && t.ftype.category != Category::Video {
            return Ok(pos + align);
        }
        Ok((t.start + t.found.len).max(pos + 1).next_multiple_of(align))
    }

    // --------------------------------------------------------- parcours

    /// Balaye toutes les zones. `avance` reçoit, à chaque morceau, le nombre
    /// d'octets déjà balayés. En cas d'arrêt, `suivi` garde ce qui est retrouvé.
    pub fn balayer(&self, fils: usize, suivi: &mut Suivi, avance: &mut dyn FnMut(u64)) -> Result<(), CarveError> {
        // Autant de fils que de morceaux au plus.
        let morceaux: u64 = self.zones.iter().map(|z| z.len.div_ceil(MORCEAU)).fold(0, |a, n| a.saturating_add(n));
        let fils = fils.min(usize::try_from(morceaux).unwrap_or(usize::MAX));
        if fils <= 1 {
            return self.parcourir(None, suivi, avance);
        }
        let equipe = Equipe { b: self, places: fils * 2, file: Mutex::new(File { prochain: self.premier(0), paquets: VecDeque::new(), fini: false }), change: Condvar::new() };
        std::thread::scope(|s| {
            // Quoi qu'il arrive au parcours, les autres fils s'arrêtent.
            let _fin = Fin(&equipe);
            for k in 1..fils {
                let aide = || {
                    crate::limits::background_thread();
                    crate::limits::one_of_many(|| equipe.aider());
                };
                // Un fil que le système refuse manque, sans plus : le parcours fait tout.
                let _ = std::thread::Builder::new().name(format!("carving-{k}")).spawn_scoped(s, aide);
            }
            crate::limits::one_of_many(|| self.parcourir(Some(&equipe), suivi, avance))
        })
    }

    /// Le parcours, dans l'ordre : seul à décider de ce qui est gardé.
    fn parcourir(&self, equipe: Option<&Equipe>, suivi: &mut Suivi, avance: &mut dyn FnMut(u64)) -> Result<(), CarveError> {
        let mut buf = Vec::new();
        let mut done = 0u64;
        for (zone, z) in self.zones.iter().enumerate() {
            let end = z.offset + z.len;
            let mut pos = z.offset.next_multiple_of(self.align);
            suivi.dernier = None;
            // Pieds déjà pris : deux morceaux lus se recouvrent un peu.
            let mut pris = z.offset;
            while pos < end {
                if self.cancel.load(Ordering::Relaxed) {
                    avance(done + (pos - z.offset));
                    return Err(CarveError::Cancelled);
                }
                let place = Place { zone, rang: (pos - z.offset) / MORCEAU };
                let releve = equipe.and_then(|e| e.prendre(place, &mut buf));
                let connu = releve.is_some();
                let mut lot = self.lot(place, releve.unwrap_or_default(), &mut buf);
                avance(done + (pos - z.offset));
                if !connu {
                    self.ouvrir(&mut lot, pos)?;
                }
                suivi.report.blank &= lot.releve.vide;
                // Arrivé d'un bond, on ne prend que les pieds à partir d'ici.
                let des = pris.max(pos.saturating_sub(self.recul()));
                for (at, start) in std::mem::take(&mut lot.releve.pieds) {
                    let Some(t) = self.dmg.filter(|_| at >= des) else { continue };
                    pris = at + 1;
                    suivi.report.consistent += 1;
                    suivi.nodes.push(noeud(&Trouve { start, found: formats::Found { len: at + 512 - start, level: Reliability::Consistent, ext: None }, ftype: t }, 0));
                }
                loop {
                    let Some(mut p) = self.prochaine(&mut lot, pos)? else {
                        // Rien d'autre dans ce morceau : au début du suivant.
                        pos = pos.max(lot.fin.next_multiple_of(self.align));
                        break;
                    };
                    pos = self.traiter(&mut p, end, None, suivi)?;
                    if pos >= lot.fin {
                        break;
                    }
                }
                if lot.releve.court {
                    break; // le support s'arrête là
                }
            }
            done += z.len;
        }
        Ok(())
    }

    /// Relève un morceau d'avance : le parcourt comme s'il était le premier de
    /// sa zone, en notant tout ce qui ne dépend pas de ce qui précède.
    fn relever(&self, place: Place, buf: &mut Vec<u8>, abandon: &AtomicBool) -> Option<Releve> {
        if abandon.load(Ordering::Relaxed) || self.cancel.load(Ordering::Relaxed) {
            return None;
        }
        let (debut, fin) = self.bornes(place);
        let mut lot = self.lot(place, Releve::default(), buf);
        // Une erreur de lecture ici ne se dit pas : le parcours la rencontrera à son tour.
        self.ouvrir(&mut lot, debut).ok()?;
        let mut essai = Suivi::default();
        let mut pos = debut.next_multiple_of(self.align);
        let (mut vus, mut positions) = (VecDeque::new(), VecDeque::new());
        while pos < fin {
            let Some(mut p) = self.prochaine(&mut lot, pos).ok()? else {
                vus.push_back((pos, fin));
                break;
            };
            vus.push_back((pos, p.pos + 1));
            let suite = self.traiter(&mut p, lot.limite, Some(abandon), &mut essai);
            positions.push_back(p);
            match suite {
                Ok(n) => pos = n,
                Err(_) => break,
            }
        }
        lot.releve.vus = vus;
        lot.releve.positions = positions;
        Some(lot.releve)
    }
}

// ------------------------------------------------------------------ équipe

/// Morceaux confiés ensemble à un fil, et ce qu'il en a relevé.
struct Paquet {
    places: Vec<Place>,
    /// Levé quand ce qui précède recouvre tout le paquet : inutile de finir.
    abandon: Arc<AtomicBool>,
    /// `None` : en cours.
    releves: Option<Vec<Option<Releve>>>,
}

struct File {
    /// Premier morceau que personne n'a encore pris.
    prochain: Option<Place>,
    /// Dans l'ordre des morceaux.
    paquets: VecDeque<Paquet>,
    fini: bool,
}

/// Les fils qui relèvent d'avance les morceaux que le parcours va demander.
struct Equipe<'a, 'b> {
    b: &'b Balayage<'a>,
    /// Paquets relevés ou en cours, au plus.
    places: usize,
    file: Mutex<File>,
    change: Condvar,
}

/// Renvoie l'équipe quand le parcours s'arrête, même sur une panique.
struct Fin<'e, 'a, 'b>(&'e Equipe<'a, 'b>);

impl Drop for Fin<'_, '_, '_> {
    fn drop(&mut self) {
        let mut f = self.0.verrou();
        f.fini = true;
        f.paquets.iter().for_each(|p| p.abandon.store(true, Ordering::Relaxed));
        self.0.change.notify_all();
    }
}

impl Equipe<'_, '_> {
    fn verrou(&self) -> MutexGuard<'_, File> {
        self.file.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Prend le prochain paquet à relever, s'il y en a un et s'il reste de la place.
    fn reserver(&self, f: &mut File) -> Option<(Vec<Place>, Arc<AtomicBool>)> {
        if f.paquets.len() >= self.places {
            return None;
        }
        let mut places = Vec::new();
        let mut octets = 0u64;
        while let Some(p) = f.prochain.filter(|_| places.len() < PAQUET && octets < MORCEAU) {
            let (a, z) = self.b.bornes(p);
            octets += z - a;
            places.push(p);
            f.prochain = self.b.suivant(p);
        }
        if places.is_empty() {
            return None;
        }
        let abandon = Arc::new(AtomicBool::new(false));
        f.paquets.push_back(Paquet { places: places.clone(), abandon: abandon.clone(), releves: None });
        Some((places, abandon))
    }

    /// Relève un paquet réservé, et le range pour le parcours.
    fn relever(&self, places: &[Place], abandon: &Arc<AtomicBool>, buf: &mut Vec<u8>) {
        // Une panique (structure falsifiée) perd le relevé ; le parcours refera
        // l'examen, et c'est lui qui la signalera.
        let releves = places.iter().map(|&p| catch_unwind(AssertUnwindSafe(|| self.b.relever(p, buf, abandon))).ok().flatten()).collect();
        let mut f = self.verrou();
        if let Some(p) = f.paquets.iter_mut().find(|p| Arc::ptr_eq(&p.abandon, abandon)) {
            p.releves = Some(releves);
        }
        self.change.notify_all();
    }

    /// Travail d'un fil de l'équipe, jusqu'à la fin du parcours.
    fn aider(&self) {
        let mut buf = Vec::new();
        loop {
            let (places, abandon) = {
                let mut f = self.verrou();
                loop {
                    if f.fini {
                        return;
                    }
                    match self.reserver(&mut f) {
                        Some(p) => break p,
                        None => f = self.change.wait(f).unwrap_or_else(|e| e.into_inner()),
                    }
                }
            };
            self.relever(&places, &abandon, &mut buf);
        }
    }

    /// Relevé du morceau `place`, où en est le parcours. `None` : personne ne
    /// l'a relevé, au parcours de le faire. En attendant qu'un autre fil le
    /// finisse, le parcours en relève un plus loin.
    fn prendre(&self, place: Place, buf: &mut Vec<u8>) -> Option<Releve> {
        loop {
            let mut f = self.verrou();
            // Paquets que le parcours a dépassés.
            while f.paquets.front().is_some_and(|p| p.places.last().is_none_or(|&l| l < place)) {
                if let Some(p) = f.paquets.pop_front() {
                    p.abandon.store(true, Ordering::Relaxed);
                }
                self.change.notify_all();
            }
            let Some((i, p)) = f.paquets.front_mut().and_then(|p| p.places.iter().position(|&x| x == place).map(|i| (i, p))) else {
                if f.prochain.is_some_and(|n| n <= place) {
                    f.prochain = self.b.suivant(place);
                }
                return None;
            };
            if let Some(releves) = p.releves.as_mut() {
                return releves.get_mut(i).and_then(|r| r.take());
            }
            let plus_loin = self.reserver(&mut f);
            match plus_loin {
                Some((places, abandon)) => {
                    drop(f);
                    self.relever(&places, &abandon, buf);
                }
                None => drop(self.change.wait(f).unwrap_or_else(|e| e.into_inner())),
            }
        }
    }
}

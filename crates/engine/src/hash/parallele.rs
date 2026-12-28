//! Empreintes d'une image sur plusieurs fils.
//!
//! MD5, SHA-1 et SHA-256 se calculent chacun d'un bout à l'autre, dans l'ordre :
//! aucun ne se découpe. Mais les trois sont indépendants, et la lecture l'est
//! d'eux. L'image est donc lue par blocs, gardés en mémoire le temps que les
//! trois condensats y passent. Chaque fil, dont celui de l'appelant, prend le
//! travail qui presse : lire le bloc suivant, ou faire avancer le condensat le
//! plus en retard. Une source qui se décode en parallèle (E01, AFF4… : voir
//! `ImageSource::decode_unit`) est lue par plusieurs fils ; les autres, par un
//! seul à la fois et dans l'ordre.
//!
//! Le résultat est celui du calcul sur un seul fil, octet pour octet : mêmes
//! empreintes, mêmes octets manquants, même erreur (la première dans l'ordre de
//! l'image), même suite d'appels à `progress`.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use super::{Digests, Hashes};
use crate::source::{count_filled_split, note_filled, note_unacquired, read_full, ImageSource};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Taille des blocs lus : assez pour qu'un fil ait de quoi s'occuper, assez peu
/// pour que le bloc soit encore dans le cache du processeur au condensat suivant.
const BLOCK: u64 = 1 << 20;
/// Au-delà, un seul fil lit : deux blocs voisins feraient décoder deux fois le
/// même gros morceau.
const UNIT_MAX: u64 = 8 << 20;
/// Lecture prioritaire tant qu'il y a moins de blocs que cela devant les condensats.
const AHEAD: usize = 3;

/// L'un des trois condensats.
enum One {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
}

impl One {
    fn update(&mut self, b: &[u8]) {
        match self {
            One::Md5(d) => d.update(b),
            One::Sha1(d) => d.update(b),
            One::Sha256(d) => d.update(b),
        }
    }
}

/// Bloc lu : contenu et octets de remplacement (dont ceux que l'image porte).
struct Block {
    data: Arc<Vec<u8>>,
    filled: u64,
    unacquired: u64,
    /// Lu par le fil de l'appelant, dont le compte de remplissage est déjà à jour.
    own: bool,
}

struct State {
    /// Blocs `base..`, dans l'ordre ; `None` : en cours de lecture.
    blocks: VecDeque<Option<Block>>,
    base: u64,
    reading: usize,
    /// Nombre de blocs à parcourir ; diminué par une lecture courte ou une erreur.
    end: u64,
    /// Condensat (`None` : un fil s'en sert) et prochain bloc qu'il attend.
    digests: [(Option<One>, u64); 3],
    /// Octets passés par les trois condensats, et octets de remplacement parmi eux.
    done: u64,
    filled: u64,
    unacquired: u64,
    /// Ceux que l'appelant n'a pas lus lui-même : (remplissage, dont porté par l'image).
    others: (u64, u64),
    /// Première erreur de lecture, avec son bloc.
    error: Option<(u64, io::Error)>,
    spare: Vec<Vec<u8>>,
    /// Annulé, ou un fil a paniqué : tout le monde s'arrête.
    stop: bool,
}

enum Task {
    Read(u64, Vec<u8>),
    Update(usize, One, Arc<Vec<u8>>),
    Wait,
    Over,
}

struct Work<'a> {
    src: &'a dyn ImageSource,
    cancel: &'a AtomicBool,
    len: u64,
    block: u64,
    /// Lectures menées de front.
    readers: usize,
    /// Blocs gardés en mémoire.
    window: usize,
    state: Mutex<State>,
    changed: Condvar,
}

/// Libère les autres fils si celui-ci panique : ils attendraient sans fin.
struct Alarm<'a, 'b>(&'a Work<'b>);

impl Drop for Alarm<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lock().stop = true;
            self.0.changed.notify_all();
        }
    }
}

impl Work<'_> {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn next(&self, st: &mut State) -> Task {
        if st.stop || st.base >= st.end {
            return Task::Over;
        }
        let ahead = st.base + st.blocks.len() as u64;
        let may_read = ahead < st.end && st.blocks.len() < self.window && st.reading < self.readers;
        if !(may_read && st.blocks.len() < AHEAD) {
            // Le condensat le plus en retard parmi ceux qui ont de quoi avancer.
            let late = (0..3)
                .filter(|&k| st.digests[k].0.is_some() && st.digests[k].1 < st.end)
                .filter(|&k| matches!(st.blocks.get((st.digests[k].1 - st.base) as usize), Some(Some(_))))
                .min_by_key(|&k| st.digests[k].1);
            if let Some(k) = late {
                let at = (st.digests[k].1 - st.base) as usize;
                if let (Some(Some(b)), Some(d)) = (st.blocks.get(at), st.digests[k].0.take()) {
                    return Task::Update(k, d, b.data.clone());
                }
            }
        }
        if may_read {
            st.blocks.push_back(None);
            st.reading += 1;
            return Task::Read(ahead, st.spare.pop().unwrap_or_default());
        }
        Task::Wait
    }

    /// Lit le bloc `i`. Une lecture qui rend moins que demandé marque la fin.
    fn read(&self, i: u64, mut buf: Vec<u8>, own: bool) {
        let at = i * self.block;
        let want = self.block.min(self.len - at) as usize;
        buf.resize(want, 0);
        let (r, filled, unacquired) = count_filled_split(|| read_full(self.src, at, &mut buf));
        let mut st = self.lock();
        st.reading -= 1;
        match r {
            Ok(n) => {
                if n < want {
                    buf.truncate(n);
                    st.end = st.end.min(i + 1);
                }
                let slot = (i - st.base) as usize;
                if let Some(s) = st.blocks.get_mut(slot) {
                    *s = Some(Block { data: Arc::new(buf), filled, unacquired, own });
                }
            }
            Err(e) => {
                // Les blocs d'avant décident encore : une fin plus tôt l'emporte.
                st.end = st.end.min(i);
                if st.error.as_ref().is_none_or(|(j, _)| i < *j) {
                    st.error = Some((i, e));
                }
            }
        }
    }

    fn update(&self, k: usize, mut d: One, data: Arc<Vec<u8>>) {
        d.update(&data);
        drop(data);
        let mut st = self.lock();
        st.digests[k].0 = Some(d);
        st.digests[k].1 += 1;
        // Blocs par lesquels les trois condensats sont passés.
        while st.base < st.end && st.digests.iter().all(|d| d.1 > st.base) {
            let Some(Some(b)) = st.blocks.pop_front() else { break };
            st.base += 1;
            st.done += b.data.len() as u64;
            st.filled += b.filled;
            st.unacquired += b.unacquired;
            if !b.own {
                st.others.0 += b.filled;
                st.others.1 += b.unacquired;
            }
            if let Ok(v) = Arc::try_unwrap(b.data) {
                st.spare.push(v);
            }
        }
    }

    /// Travaille jusqu'à la fin. `between` est appelé entre deux tâches avec les
    /// octets déjà passés par les trois condensats.
    fn run(&self, own: bool, mut between: impl FnMut(u64)) {
        let _alarm = Alarm(self);
        loop {
            let task = {
                let mut st = self.lock();
                loop {
                    if self.cancel.load(Ordering::Relaxed) {
                        st.stop = true;
                    }
                    match self.next(&mut st) {
                        Task::Wait => st = self.changed.wait(st).unwrap_or_else(|e| e.into_inner()),
                        t => break t,
                    }
                    if own {
                        let done = st.done;
                        drop(st);
                        between(done);
                        st = self.lock();
                    }
                }
            };
            match task {
                Task::Read(i, buf) => self.read(i, buf, own),
                Task::Update(k, d, data) => self.update(k, d, data),
                Task::Wait | Task::Over => {
                    self.changed.notify_all();
                    return;
                }
            }
            self.changed.notify_all();
            if own {
                let done = self.lock().done;
                between(done);
            }
        }
    }
}

/// Voir `super::hash_source`, dont c'est la version sur `threads` fils.
pub(super) fn hash_source(src: &dyn ImageSource, threads: usize, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Hashes>> {
    let len = src.len();
    let unit = src.decode_unit().filter(|u| (1..=UNIT_MAX).contains(u));
    // Bloc fait de morceaux entiers : deux fils n'en décodent jamais le même.
    let block = unit.map_or(BLOCK, |u| BLOCK.div_ceil(u) * u);
    let readers = if unit.is_some() { threads } else { 1 };
    // Un fil qui lit et un par condensat : davantage ne sert qu'à décoder.
    let threads = if unit.is_some() { threads } else { threads.min(4) };
    let work = Work {
        src,
        cancel,
        len,
        block,
        readers,
        window: threads * 2 + AHEAD,
        state: Mutex::new(State {
            blocks: VecDeque::new(),
            base: 0,
            reading: 0,
            end: len.div_ceil(block),
            digests: [(Some(One::Md5(Md5::new())), 0), (Some(One::Sha1(Sha1::new())), 0), (Some(One::Sha256(Sha256::new())), 0)],
            done: 0,
            filled: 0,
            unacquired: 0,
            others: (0, 0),
            error: None,
            spare: Vec::new(),
            stop: false,
        }),
        changed: Condvar::new(),
    };
    let mut told = 0u64;
    let mut tell = |done: u64| {
        // Bloc par bloc, comme sur un seul fil : l'appelant peut s'attendre à
        // des multiples ronds.
        while told < done {
            told = (told + block).min(done);
            progress(told, len);
        }
    };
    std::thread::scope(|s| {
        let others: Vec<_> = (1..threads)
            .filter_map(|k| {
                std::thread::Builder::new()
                    .name(format!("empreintes-{k}"))
                    .spawn_scoped(s, || {
                        crate::limits::background_thread();
                        crate::limits::one_of_many(|| work.run(false, |_| {}));
                    })
                    .ok()
            })
            .collect();
        crate::limits::one_of_many(|| work.run(true, &mut tell));
        for h in others {
            if let Err(p) = h.join() {
                std::panic::resume_unwind(p);
            }
        }
    });
    let st = work.state.into_inner().unwrap_or_else(|e| e.into_inner());
    note_filled(st.others.0 - st.others.1);
    note_unacquired(st.others.1);
    if st.stop && st.base < st.end {
        return Ok(None);
    }
    tell(st.done);
    if let Some((_, e)) = st.error.filter(|(i, _)| *i == st.end) {
        return Err(e);
    }
    match st.digests {
        [(Some(One::Md5(a)), _), (Some(One::Sha1(b)), _), (Some(One::Sha256(c)), _)] => Ok(Some(Digests(a, b, c).finish(st.filled - st.unacquired + (len - st.done)))),
        _ => Err(io::Error::other(tr!("calcul des empreintes interrompu", "hash computation interrupted"))),
    }
}

#[cfg(test)]
mod tests {
    use super::super::hash_in_order;
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::AtomicUsize;

    /// Source d'essai : longueur annoncée, longueur réelle, erreur à partir
    /// d'un octet, octets de remplacement sur deux plages, panique.
    #[derive(Default)]
    struct Fake {
        len: u64,
        real: u64,
        fails: Option<u64>,
        panics: Option<u64>,
        filled: (u64, u64),
        unacquired: (u64, u64),
        unit: Option<u64>,
        /// Lectures en cours, et le plus grand nombre vu.
        now: AtomicUsize,
        most: AtomicUsize,
        cancel_at: Option<(u64, Arc<AtomicBool>)>,
    }

    fn common(a: (u64, u64), at: u64, n: u64) -> u64 {
        (a.0 + a.1).min(at + n).saturating_sub(a.0.max(at))
    }

    impl ImageSource for Fake {
        fn len(&self) -> u64 {
            self.len
        }
        fn decode_unit(&self) -> Option<u64> {
            self.unit
        }
        fn read_at(&self, at: u64, buf: &mut [u8]) -> io::Result<usize> {
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            // Jamais plus de 300 000 octets d'un coup, comme un lecteur qui
            // s'arrête à ses propres limites.
            let n = (buf.len() as u64).min(300_000).min(self.real.saturating_sub(at));
            let end = at + n;
            let out = if self.fails.is_some_and(|f| f < end) {
                Err(io::Error::other(format!("panne avant {}", end.div_ceil(BLOCK))))
            } else {
                if self.panics.is_some_and(|p| (at..end).contains(&p)) {
                    self.now.fetch_sub(1, Ordering::SeqCst);
                    panic!("structure falsifiée");
                }
                if let Some((c, flag)) = &self.cancel_at {
                    if (at..end).contains(c) {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
                for (k, b) in buf[..n as usize].iter_mut().enumerate() {
                    let p = at + k as u64;
                    *b = (p ^ (p >> 9) ^ (p >> 17)) as u8;
                }
                note_filled(common(self.filled, at, n));
                note_unacquired(common(self.unacquired, at, n));
                if at.is_multiple_of(7) {
                    std::thread::yield_now();
                }
                Ok(n as usize)
            };
            self.now.fetch_sub(1, Ordering::SeqCst);
            out
        }
    }

    type Outcome = (Result<Option<(String, String, String, u64)>, String>, Vec<u64>, u64, u64);

    fn outcome(src: &Fake, threads: usize) -> Outcome {
        let seen = RefCell::new(Vec::new());
        let never = AtomicBool::new(false);
        let progress = |d: u64, t: u64| {
            assert_eq!(t, src.len);
            seen.borrow_mut().push(d);
        };
        let (r, filled, unacquired) = count_filled_split(|| if threads == 0 { hash_in_order(src, &never, &progress) } else { hash_source(src, threads, &never, &progress) });
        (r.map(|h| h.map(|h| (h.md5, h.sha1, h.sha256, h.missing))).map_err(|e| e.to_string()), seen.into_inner(), filled, unacquired)
    }

    /// P3 de la revue du 27 décembre : les empreintes calculées sur plusieurs
    /// fils sont celles d'un seul, avec les mêmes octets manquants, la même
    /// erreur et le même avancement, quelle que soit la source.
    #[test]
    fn empreintes_sur_plusieurs_fils() {
        const M: u64 = 1 << 20;
        let base = |len: u64, real: u64| Fake { len, real, filled: (M + 5000, 70_000), unacquired: (3 * M - 100, 300), ..Fake::default() };
        type Case = (&'static str, fn(Fake) -> Fake, u64, u64);
        let cases: Vec<Case> = vec![
            ("entière", |f| f, 9 * M + 12_345, 9 * M + 12_345),
            ("nombre rond de blocs", |f| f, 8 * M, 8 * M),
            ("plus courte qu'annoncé", |f| f, 12 * M, 6 * M + 777),
            ("plus courte, à la limite d'un bloc", |f| f, 12 * M, 6 * M),
            ("rien de lisible", |f| f, 5 * M, 0),
            ("vide", |f| f, 0, 0),
            ("erreur en route", |f| Fake { fails: Some(5 * M + 9), ..f }, 12 * M, 12 * M),
            ("erreur au premier bloc", |f| Fake { fails: Some(0), ..f }, 12 * M, 12 * M),
        ];
        for (name, change, len, real) in cases {
            let want = outcome(&change(base(len, real)), 0);
            for unit in [None, Some(32_768), Some(700_000), Some(2 * M), Some(64 * M)] {
                for threads in if name == "entière" { vec![1, 2, 3, 5, 8] } else { vec![2, 5] } {
                    let src = Fake { unit, ..change(base(len, real)) };
                    let got = outcome(&src, threads);
                    let same_steps = matches!(unit, None | Some(32_768) | Some(67_108_864));
                    assert_eq!((&got.0, got.2, got.3), (&want.0, want.2, want.3), "{name}, {unit:?}, {threads} fils");
                    assert!(want.0.is_err() || got.1.last() == want.1.last(), "{name} : avancement final");
                    if same_steps {
                        assert_eq!(got.1, want.1, "{name}, {unit:?}, {threads} fils : avancement");
                        let most = src.most.load(Ordering::SeqCst);
                        assert!(unit == Some(32_768) || most <= 1, "une source sans décodage est lue par un seul fil à la fois ({most})");
                    }
                }
            }
        }
    }

    /// Une annulation rend `None`, une panique d'un fil remonte à l'appelant :
    /// ni l'une ni l'autre ne laisse un fil en attente.
    #[test]
    fn annulation_et_panique() {
        const M: u64 = 1 << 20;
        for unit in [None, Some(32_768)] {
            for threads in [2, 4, 8] {
                let flag = Arc::new(AtomicBool::new(false));
                let src = Fake { len: 40 * M, real: 40 * M, unit, cancel_at: Some((6 * M + 1, flag.clone())), ..Fake::default() };
                assert!(hash_source(&src, threads, &flag, &|_, _| {}).unwrap().is_none(), "annulé");

                for at in [1, 7 * M + 3, 40 * M - 1] {
                    let src = Fake { len: 40 * M, real: 40 * M, unit, panics: Some(at), ..Fake::default() };
                    let never = AtomicBool::new(false);
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hash_source(&src, threads, &never, &|_, _| {}).map(|_| ())));
                    let p = r.expect_err("la panique remonte");
                    assert_eq!(p.downcast_ref::<&str>().copied(), Some("structure falsifiée"));
                }
            }
        }
    }
}

//! Travail fait d'avance par plusieurs fils, et repris dans l'ordre par un seul.
//!
//! Certains traitements ne se partagent pas tels quels : ce que l'on fait d'un
//! élément dépend de ce qu'ont donné les précédents (numérotation, plafonds,
//! arrêt). Souvent, pourtant, le coûteux est l'examen de chaque élément, qui ne
//! dépend que de lui. Les autres fils examinent donc les éléments suivants
//! pendant que l'appelant intègre les résultats un par un, dans l'ordre : il
//! obtient exactement ce qu'un seul fil aurait donné.

use std::any::Any;
use std::collections::HashMap;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Condvar, Mutex, MutexGuard};

/// Résultat d'un élément, ou la panique qui l'a interrompu.
type Fait<R> = Result<R, Box<dyn Any + Send>>;

struct Etat<R> {
    /// Premier élément que personne n'a pris.
    prochain: usize,
    /// Élément où en est l'appelant.
    ici: usize,
    faits: HashMap<usize, Fait<R>>,
    en_cours: usize,
    pause: bool,
    fini: bool,
}

/// Les éléments d'un traitement, examinés d'avance (voir `avec`).
pub(crate) struct Avance<'a, R> {
    total: usize,
    examiner: &'a (dyn Fn(usize) -> R + Sync),
    /// Éléments examinés au plus loin devant l'appelant.
    devant: usize,
    etat: Mutex<Etat<R>>,
    change: Condvar,
}

/// Aucun examen n'est en cours tant que ce témoin existe.
pub(crate) struct Repos<'e, 'a, R>(&'e Avance<'a, R>);

impl<R> Drop for Repos<'_, '_, R> {
    fn drop(&mut self) {
        self.0.verrou().pause = false;
        self.0.change.notify_all();
    }
}

/// Renvoie les autres fils quand l'appelant a fini, même sur une panique.
struct Fin<'e, 'a, R>(&'e Avance<'a, R>);

impl<R> Drop for Fin<'_, '_, R> {
    fn drop(&mut self) {
        self.0.verrou().fini = true;
        self.0.change.notify_all();
    }
}

/// Exécute `parcours` avec de quoi prendre, dans l'ordre, le résultat de
/// `examiner` pour les éléments `0..total`. Sur un seul fil, chaque examen se
/// fait quand son résultat est demandé, et jamais avant.
pub(crate) fn avec<R: Send, O>(fils: usize, total: usize, examiner: &(dyn Fn(usize) -> R + Sync), parcours: impl FnOnce(&Avance<R>) -> O) -> O {
    let fils = fils.min(total).max(1);
    let a = Avance {
        total,
        examiner,
        devant: if fils > 1 { fils * 4 } else { 0 },
        etat: Mutex::new(Etat { prochain: 0, ici: 0, faits: HashMap::new(), en_cours: 0, pause: false, fini: false }),
        change: Condvar::new(),
    };
    if fils == 1 {
        return parcours(&a);
    }
    std::thread::scope(|s| {
        let _fin = Fin(&a);
        for k in 1..fils {
            let aide = || {
                crate::limits::background_thread();
                crate::limits::one_of_many(|| a.aider());
            };
            // Un fil que le système refuse manque, sans plus : l'appelant fait tout.
            let _ = std::thread::Builder::new().name(format!("examen-{k}")).spawn_scoped(s, aide);
        }
        crate::limits::one_of_many(|| parcours(&a))
    })
}

impl<'a, R> Avance<'a, R> {
    fn verrou(&self) -> MutexGuard<'_, Etat<R>> {
        self.etat.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn attendre<'g>(&self, e: MutexGuard<'g, Etat<R>>) -> MutexGuard<'g, Etat<R>> {
        self.change.wait(e).unwrap_or_else(|e| e.into_inner())
    }

    /// Prend l'élément suivant s'il n'est pas trop loin devant l'appelant, et l'examine.
    fn examiner_un(&self, mut e: MutexGuard<'_, Etat<R>>) -> bool {
        let i = e.prochain;
        if e.pause || i >= self.total || i > e.ici + self.devant {
            return false;
        }
        e.prochain += 1;
        e.en_cours += 1;
        drop(e);
        let fait = catch_unwind(AssertUnwindSafe(|| (self.examiner)(i)));
        let mut e = self.verrou();
        e.en_cours -= 1;
        // Dépassé entre-temps par l'appelant : personne ne le demandera.
        if i >= e.ici {
            e.faits.insert(i, fait);
        }
        drop(e);
        self.change.notify_all();
        true
    }

    fn aider(&self) {
        loop {
            let e = self.verrou();
            if e.fini {
                return;
            }
            if !self.examiner_un(e) {
                let e = self.verrou();
                // Rien n'a changé depuis l'essai, ou un avis suivra.
                if !e.fini && (e.pause || e.prochain >= self.total || e.prochain > e.ici + self.devant) {
                    drop(self.attendre(e));
                }
            }
        }
    }

    /// Résultat de l'élément `i`. Les demandes vont croissant ; un élément
    /// sauté n'est pas perdu de vue, simplement jamais rendu. En attendant un
    /// examen en cours, l'appelant en fait un autre.
    pub fn prendre(&self, i: usize) -> R {
        loop {
            let mut e = self.verrou();
            if e.ici < i {
                e.ici = i;
                e.faits.retain(|&k, _| k >= i);
                self.change.notify_all();
            }
            if let Some(fait) = e.faits.remove(&i) {
                drop(e);
                return fait.unwrap_or_else(|p| resume_unwind(p));
            }
            if e.prochain <= i {
                e.prochain = i + 1;
                drop(e);
                return (self.examiner)(i);
            }
            if !self.examiner_un(e) {
                let e = self.verrou();
                if !e.faits.contains_key(&i) {
                    drop(self.attendre(e));
                }
            }
        }
    }

    /// Attend la fin des examens en cours et n'en laisse plus commencer.
    pub fn repos(&self) -> Repos<'_, 'a, R> {
        let mut e = self.verrou();
        e.pause = true;
        while e.en_cours > 0 {
            e = self.attendre(e);
        }
        Repos(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Les résultats viennent dans l'ordre quel que soit le nombre de fils ;
    /// rien ne tourne pendant une pause ; un élément sauté ne bloque rien.
    #[test]
    fn resultats_dans_l_ordre() {
        for fils in [1, 2, 3, 8] {
            for total in [0usize, 1, 2, 7, 500] {
                let actifs = AtomicUsize::new(0);
                let faits = AtomicUsize::new(0);
                let examiner = |i: usize| {
                    actifs.fetch_add(1, Ordering::SeqCst);
                    if i.is_multiple_of(13) {
                        std::thread::sleep(std::time::Duration::from_micros(300));
                    }
                    faits.fetch_add(1, Ordering::SeqCst);
                    actifs.fetch_sub(1, Ordering::SeqCst);
                    i * i
                };
                let vus: Vec<usize> = avec(fils, total, &examiner, |a| {
                    let mut vus = Vec::new();
                    for i in (0..total).filter(|i| i % 11 != 5) {
                        vus.push(a.prendre(i));
                        if i.is_multiple_of(50) {
                            let _repos = a.repos();
                            assert_eq!(actifs.load(Ordering::SeqCst), 0);
                            std::thread::yield_now();
                            assert_eq!(actifs.load(Ordering::SeqCst), 0);
                        }
                    }
                    vus
                });
                assert_eq!(vus, (0..total).filter(|i| i % 11 != 5).map(|i| i * i).collect::<Vec<_>>());
                if fils == 1 {
                    assert_eq!(faits.load(Ordering::SeqCst), vus.len(), "sur un seul fil, rien n'est examiné sans être demandé");
                }
            }
        }
    }

    /// Arrêt avant la fin, et panique d'un examen : elle remonte à la demande de
    /// cet élément, et seulement là.
    #[test]
    fn arret_et_panique() {
        for fils in [1, 2, 8] {
            let n = avec(fils, 1000, &|i| i, |a| (0..10).map(|i| a.prendre(i)).sum::<usize>());
            assert_eq!(n, 45);
            let examiner = |i: usize| if i == 20 { panic!("piégé") } else { i };
            assert_eq!(avec(fils, 100, &examiner, |a| (0..20).map(|i| a.prendre(i)).sum::<usize>()), 190);
            let r = catch_unwind(AssertUnwindSafe(|| avec(fils, 100, &examiner, |a| (0..100).map(|i| a.prendre(i)).sum::<usize>())));
            assert_eq!(r.expect_err("la panique remonte").downcast_ref::<&str>().copied(), Some("piégé"));
        }
    }
}

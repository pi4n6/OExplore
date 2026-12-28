//! Ressources qu'OExplore s'accorde : nombre de fils par traitement, mémoire
//! maximale. Réglées par l'application (Réglages > Ressources), lues par les
//! traitements.
//!
//! **Fils.** `threads()` : le nombre de fils qu'un traitement peut employer en
//! même temps (1 : un seul, comme sur un disque mécanique qu'on lit en
//! direct). Automatique : un de moins que de cœurs, pour que l'interface
//! garde le sien, 8 au plus. Les fils des traitements passent après
//! l'interface (`background_thread`).
//!
//! **Mémoire.** L'application installe `Counting` comme allocateur : il compte
//! la mémoire qu'OExplore occupe (son tas), sans rien refuser lui-même — un
//! refus d'allocation arrêterait le programme net. La limite est tenue
//! autrement :
//!  - avant une grosse lecture d'un coup (un fichier entier lu pour être
//!    analysé), `reserve` vérifie qu'elle tient sous la limite ; sinon la
//!    lecture échoue proprement, avec une erreur qui le dit ;
//!  - l'application surveille l'occupation et arrête le traitement en cours
//!    quand elle dépasse la limite.
//!
//! Ne sont pas comptés : les textures de l'affichage, les fichiers projetés
//! en mémoire par le système, les programmes externes (mpv, ffmpeg).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

/// Fils par traitement ; 0 : automatique.
static THREADS: AtomicUsize = AtomicUsize::new(0);
/// Mémoire maximale, en octets ; 0 : sans limite.
static LIMIT: AtomicU64 = AtomicU64::new(0);
/// Octets alloués et pas encore rendus, comptés par `Counting`, sur plusieurs
/// compteurs : chaque fil compte surtout sur le sien (choisi d'après sa pile),
/// si bien que les fils qui allouent en même temps ne se disputent pas une même
/// ligne de cache, ce qui ralentirait tout le programme, interface comprise.
/// Un bloc rendu par un autre fil que celui qui l'a obtenu est décompté
/// ailleurs : seule la somme a un sens.
static IN_USE: [Shard; SHARDS] = [const { Shard(AtomicI64::new(0)) }; SHARDS];
const SHARDS: usize = 16;
/// Un compteur par ligne de cache.
#[repr(align(128))]
struct Shard(AtomicI64);
/// `Counting` est l'allocateur du programme : l'occupation est connue.
static COUNTED: AtomicBool = AtomicBool::new(false);

/// Compteur du fil courant. Les piles des fils sont loin les unes des autres :
/// l'adresse d'une variable locale, mélangée, les répartit sur les compteurs.
#[inline]
fn shard() -> &'static AtomicI64 {
    let here = 0u8;
    let addr = std::ptr::addr_of!(here) as usize;
    let mixed = (addr >> 16).wrapping_mul(0x9E37_79B9_7F4A_7C15_u64 as usize);
    &IN_USE[(mixed >> (usize::BITS - 4)) % SHARDS].0
}

fn count(delta: i64) {
    shard().fetch_add(delta, Ordering::Relaxed);
}

/// Au-dessous, une lecture n'est pas vérifiée contre la limite : la surveillance suffit.
pub const SMALL: u64 = 1 << 20;

/// Fils au plus, en automatique.
pub const AUTO_MAX_THREADS: usize = 8;

/// Cœurs du poste (logiques), 1 si le système ne le dit pas.
pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Règle le nombre de fils par traitement ; 0 : automatique.
pub fn set_threads(n: usize) {
    THREADS.store(n, Ordering::Relaxed);
}

/// Fils en automatique : un cœur reste à l'interface ; 8 au plus, 1 au moins.
pub fn auto_threads() -> usize {
    cores().saturating_sub(1).clamp(1, AUTO_MAX_THREADS)
}

thread_local! {
    /// Ce fil est l'un de ceux d'un traitement déjà réparti sur plusieurs.
    static SHARED_OUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Exécute `work` sur l'un des fils d'un traitement déjà réparti : ce qu'il
/// appelle voit `threads()` à 1, et ne lance pas à son tour d'autres fils (un
/// lecteur qui décompresse, par exemple). Sans cela, le réglage serait dépassé.
pub fn one_of_many<T>(work: impl FnOnce() -> T) -> T {
    /// Rétablit l'état d'avant, même si `work` panique.
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            SHARED_OUT.with(|s| s.set(self.0));
        }
    }
    let _back = Back(SHARED_OUT.with(|s| s.replace(true)));
    work()
}

/// Fils qu'un traitement peut employer, au moins 1.
pub fn threads() -> usize {
    if SHARED_OUT.with(|s| s.get()) {
        return 1;
    }
    match THREADS.load(Ordering::Relaxed) {
        0 => auto_threads(),
        n => n,
    }
    .max(1)
}

/// Règle la mémoire maximale ; `None` : sans limite.
pub fn set_memory_limit(bytes: Option<u64>) {
    LIMIT.store(bytes.unwrap_or(0), Ordering::Relaxed);
}

pub fn memory_limit() -> Option<u64> {
    Some(LIMIT.load(Ordering::Relaxed)).filter(|&l| l > 0)
}

/// Mémoire occupée par OExplore, si l'allocateur qui la compte est installé.
pub fn memory_in_use() -> Option<u64> {
    COUNTED.load(Ordering::Relaxed).then(|| IN_USE.iter().map(|s| s.0.load(Ordering::Relaxed)).sum::<i64>().max(0) as u64)
}

/// L'occupation dépasse-t-elle la limite ? Rend (occupée, limite).
pub fn over_limit() -> Option<(u64, u64)> {
    let limit = memory_limit()?;
    let used = memory_in_use()?;
    (used > limit).then_some((used, limit))
}

/// Part de la mémoire vive du poste qu'un traitement qui remplit la mémoire
/// peut occuper quand aucun maximum n'est réglé : au-delà, le système se met à
/// écrire la mémoire sur le disque, puis ferme OExplore.
const PHYSICAL_SHARE: u64 = 85;

/// Mémoire du poste presque pleine : OExplore en occupe plus de
/// `PHYSICAL_SHARE` %. Rend (occupée, mémoire vive du poste). `None` aussi quand
/// un maximum est réglé (c'est alors lui qui compte, voir `over_limit`), ou
/// quand l'une des deux n'est pas connue.
pub fn almost_full() -> Option<(u64, u64)> {
    static PHYSICAL: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    if memory_limit().is_some() {
        return None;
    }
    let physical = (*PHYSICAL.get_or_init(physical_memory))?;
    let used = memory_in_use()?;
    crowded(used, physical).then_some((used, physical))
}

fn crowded(used: u64, physical: u64) -> bool {
    used > physical / 100 * PHYSICAL_SHARE
}

/// Erreur d'une lecture refusée par la limite.
fn refusal(wanted: u64, used: u64, limit: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::OutOfMemory,
        trf!(
            "mémoire maximale atteinte : {} demandés, {} déjà occupés sur {} permis (Réglages > Paramètres > Ressources)", "maximum memory reached: {} requested, {} already used out of {} allowed (Settings > Preferences > Resources)",
            crate::catalog::fmt_size(wanted),
            crate::catalog::fmt_size(used),
            crate::catalog::fmt_size(limit)
        ),
    )
}

/// Vérifie qu'une allocation de `bytes` octets tient sous la limite. Sans
/// limite, ou pour une petite allocation, toujours oui. Sans allocateur qui
/// compte (essais, autres programmes), seule la taille demandée est comparée.
pub fn reserve(bytes: u64) -> std::io::Result<()> {
    check(bytes, memory_in_use().unwrap_or(0), memory_limit())
}

/// La décision de [`reserve`], sans état global : `used` octets déjà occupés.
fn check(bytes: u64, used: u64, limit: Option<u64>) -> std::io::Result<()> {
    match limit {
        Some(limit) if bytes >= SMALL && used.saturating_add(bytes) > limit => Err(refusal(bytes, used, limit)),
        _ => Ok(()),
    }
}

/// Une allocation réussie : comptée, et l'occupation se sait connue. Le
/// drapeau n'est écrit qu'une fois : une écriture à chaque allocation ferait
/// circuler sa ligne de cache entre tous les cœurs.
#[inline]
fn counted(size: usize) {
    count(size as i64);
    if !COUNTED.load(Ordering::Relaxed) {
        COUNTED.store(true, Ordering::Relaxed);
    }
}

/// Allocateur du système, qui compte ce qu'il donne et ce qu'on lui rend.
/// À installer par le programme : `#[global_allocator] static A: Counting = Counting;`.
pub struct Counting;

// SAFETY : chaque appel est transmis tel quel à l'allocateur du système ; seuls
// des compteurs atomiques sont mis à jour autour.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            counted(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            counted(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        count(-(layout.size() as i64));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            count(new_size as i64 - layout.size() as i64);
        }
        p
    }
}

/// Abaisse la priorité du fil courant, qui travaille pour un traitement :
/// quand les cœurs sont tous pris, le système sert d'abord l'interface, qui
/// reste fluide. Le traitement ne perd rien quand l'interface ne fait rien.
/// Sans effet là où le système ne le permet pas.
pub fn background_thread() {
    os::lower_priority();
}

/// Mémoire vive du poste, si le système la donne.
pub fn physical_memory() -> Option<u64> {
    os::physical_memory().filter(|&m| m > 0)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    /// « MemTotal: 16318392 kB » de /proc/meminfo.
    pub fn physical_memory() -> Option<u64> {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
        let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        kb.checked_mul(1024)
    }

    extern "C" {
        fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    }

    /// Sous Linux, la gentillesse (« nice ») est propre à chaque fil : `who = 0`
    /// désigne le fil appelant, pas tout le programme.
    pub fn lower_priority() {
        const PRIO_PROCESS: i32 = 0;
        // SAFETY : appel système sans pointeur ; un échec laisse la priorité telle quelle.
        unsafe {
            setpriority(PRIO_PROCESS, 0, 10);
        }
    }
}

#[cfg(windows)]
mod os {
    /// `MEMORYSTATUSEX`.
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
    }

    pub fn physical_memory() -> Option<u64> {
        let mut s = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        // SAFETY : structure locale, de la taille annoncée dans son premier champ.
        (unsafe { GlobalMemoryStatusEx(&mut s) } != 0).then_some(s.total_phys)
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn SetThreadPriority(thread: *mut std::ffi::c_void, priority: i32) -> i32;
    }

    pub fn lower_priority() {
        const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
        // SAFETY : pseudo-descripteur du fil appelant, toujours valide ; un échec ne change rien.
        unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::os::raw::{c_char, c_int, c_void};

    extern "C" {
        fn sysctlbyname(name: *const c_char, oldp: *mut c_void, oldlenp: *mut usize, newp: *mut c_void, newlen: usize) -> c_int;
    }

    /// `hw.memsize`, en octets.
    pub fn physical_memory() -> Option<u64> {
        let mut value: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY : nom terminé par un zéro, tampon local de la taille annoncée.
        let r = unsafe { sysctlbyname(c"hw.memsize".as_ptr(), (&mut value as *mut u64).cast(), &mut len, std::ptr::null_mut(), 0) };
        (r == 0 && len == std::mem::size_of::<u64>()).then_some(value)
    }

    extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: c_int) -> c_int;
    }

    /// Classe de service « utilitaire » : un travail long, dont on suit l'avancement.
    pub fn lower_priority() {
        const QOS_CLASS_UTILITY: u32 = 0x11;
        // SAFETY : s'applique au fil appelant ; un échec ne change rien.
        unsafe {
            pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows, target_os = "macos")))]
mod os {
    pub fn physical_memory() -> Option<u64> {
        None
    }

    pub fn lower_priority() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les réglages sont globaux : un seul essai les touche, pour ne pas se
    /// gêner entre essais qui tournent en même temps.
    #[test]
    fn memoire_du_poste_presque_pleine() {
        assert!(!crowded(8 << 30, 16 << 30));
        assert!(crowded(14 << 30, 16 << 30));
        assert!(!crowded(0, 0));
    }

    #[test]
    fn fils_et_memoire() {
        set_threads(0);
        assert!((1..=AUTO_MAX_THREADS).contains(&threads()));
        set_threads(3);
        assert_eq!((threads(), THREADS.load(Ordering::Relaxed)), (3, 3));
        set_threads(0);

        // La limite globale reste celle par défaut (aucune) : les autres essais,
        // qui tournent en même temps, lisent sans entrave.
        assert_eq!(memory_limit(), None);
        assert!(reserve(u64::MAX).is_ok(), "sans limite, tout passe");
        let limit = Some(64 << 20);
        assert!(check(u64::MAX, 0, None).is_ok());
        assert!(check(SMALL - 1, 64 << 20, limit).is_ok(), "une petite lecture n'est pas vérifiée");
        assert!(check(32 << 20, 0, limit).is_ok());
        assert!(check(32 << 20, 32 << 20, limit).is_ok(), "juste à la limite");
        assert!(check(32 << 20, (32 << 20) + 1, limit).is_err());
        assert!(check(u64::MAX, u64::MAX, limit).is_err(), "sans débordement");
        let e = check(128 << 20, 0, limit).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::OutOfMemory);
        assert!(e.to_string().contains("Réglages > Paramètres > Ressources"), "{e}");

        #[cfg(target_os = "linux")]
        assert!(physical_memory().is_some_and(|m| m > 64 << 20));
    }

    /// Un fil de traitement passe derrière l'interface ; les autres fils, non.
    #[cfg(target_os = "linux")]
    #[test]
    fn fil_de_traitement_en_retrait() {
        extern "C" {
            fn getpriority(which: i32, who: u32) -> i32;
        }
        // SAFETY : appel système sans pointeur, sur le fil appelant.
        let nice = || unsafe { getpriority(0, 0) };
        let before = nice();
        let inside = std::thread::spawn(move || {
            background_thread();
            nice()
        })
        .join()
        .unwrap();
        assert!(inside >= 10, "fil de traitement : nice {inside}");
        assert_eq!(nice(), before, "le fil appelant garde sa priorité");
    }

    /// Les compteurs répartis rendent la même somme, d'où que viennent les allocations.
    #[test]
    fn compteurs_repartis() {
        use std::alloc::{GlobalAlloc, Layout};
        let sum = || IN_USE.iter().map(|s| s.0.load(Ordering::Relaxed)).sum::<i64>();
        let before = sum();
        let layout = Layout::from_size_align(1 << 16, 8).unwrap();
        // Obtenus sur quatre fils, rendus sur un cinquième.
        let blocks: Vec<usize> = (0..4)
            .map(|_| std::thread::spawn(move || (0..8).map(|_| unsafe { Counting.alloc(layout) } as usize).collect::<Vec<_>>()))
            .flat_map(|t| t.join().unwrap())
            .collect();
        assert!(blocks.iter().all(|&p| p != 0));
        assert_eq!(sum() - before, 32 << 16);
        std::thread::spawn(move || {
            for p in blocks {
                unsafe { Counting.dealloc(p as *mut u8, layout) };
            }
        })
        .join()
        .unwrap();
        assert_eq!(sum(), before);
    }
}

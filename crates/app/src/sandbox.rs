//! Confinement des outils externes (ffmpeg, ffprobe, lecteurs vidéo).
//!
//! Ces programmes décodent des données hostiles : la preuve. En plus des listes
//! blanches de protocoles et de formats passées à ffmpeg et mpv (`media`), ils
//! sont lancés confinés, autant que le système le permet. Deux profils :
//! « décodeur » (ffmpeg, ffprobe : rien d'autre à faire que lire le service
//! local et écrire sur leur sortie) et « lecteur » (mpv, VLC, ffplay : une
//! fenêtre, du son, leurs réglages).
//!
//! - **Linux** : Landlock (noyau 6.7 ou plus pour le réseau) — connexions TCP
//!   seulement vers le port du service local d'OExplore, aucune écoute ; pour
//!   un décodeur, aucune écriture de fichier, aucun socket abstrait ni signal
//!   hors de son domaine. seccomp : aucun socket autre que TCP (IPv4, IPv6),
//!   ni UNIX pour un décodeur, pas d'io_uring. Toujours : pas de fichier
//!   écrit par un décodeur (`RLIMIT_FSIZE`), pas de vidage mémoire, pas de
//!   gain de privilèges (`no_new_privs`).
//! - **macOS** : `sandbox-exec`, réseau sortant seulement vers le service
//!   local ; pour un décodeur, aucune écriture de fichier.
//! - **Windows** : Job Object — arrêt avec OExplore, un seul processus (pas de
//!   programme lancé à son tour), mémoire bornée ; pour un décodeur, pas
//!   d'accès au bureau ni au presse-papiers, sauf si OExplore tourne lui-même
//!   dans un Job Object (lancé par l'Explorateur, un terminal, un éditeur) :
//!   Windows n'imbrique alors un job que sans ces restrictions d'interface,
//!   les autres limites restent posées. Pas d'isolation réseau : un
//!   AppContainer l'apporterait, mais il interdit justement la boucle locale
//!   par laquelle OExplore sert la vidéo.
//!
//! Une isolation par espace de noms réseau (bwrap, `unshare -n`) aurait le
//! même défaut que l'AppContainer : le service local deviendrait injoignable.
//! Si le confinement annoncé ne peut pas être posé, l'outil n'est pas lancé.

use std::io;
use std::process::{Child, Command, Output};
use std::sync::atomic::{AtomicU16, Ordering};

/// Ce que l'outil a à faire, donc ce qu'on peut lui interdire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// ffmpeg, ffprobe : lit le service local, écrit sur sa sortie standard.
    Decoder,
    /// mpv, VLC, ffplay : fenêtre, son et réglages en plus.
    Player,
}

/// Port du service local d'OExplore : seule destination réseau permise (0 : aucune).
static PORT: AtomicU16 = AtomicU16::new(0);

pub fn set_service_port(port: u16) {
    PORT.store(port, Ordering::Relaxed);
}

/// Prépare la commande `program`, confinée selon `profile`.
pub fn command(program: &str, profile: Profile) -> Command {
    let port = PORT.load(Ordering::Relaxed);
    #[cfg(target_os = "macos")]
    let mut cmd = macos::command(program, profile, port);
    #[cfg(not(target_os = "macos"))]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = (profile, port);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // OExplore administrateur (lecture directe d'un disque) : l'outil prend
        // les droits de l'utilisateur qui a appelé sudo, ou de « nobody ».
        if let Some((uid, gid)) = unprivileged() {
            cmd.uid(uid).gid(gid);
        }
    }
    #[cfg(target_os = "linux")]
    linux::confine(&mut cmd, profile, port);
    cmd
}

/// Un processus confiné. Sous Windows, son Job Object vit avec lui : le fermer
/// arrête le processus.
/// Un outil lancé et son confinement, inséparables : sous Windows, fermer le
/// Job Object tue le processus (`LIMIT_KILL_ON_JOB_CLOSE`). Les champs sont
/// privés pour qu'on ne puisse pas garder le processus en lâchant le job (un
/// motif `Confined { child, .. }` le fermait sur-le-champ et tuait l'outil
/// dès son lancement) : on se sert du processus à travers `Confined`.
pub struct Confined {
    child: Child,
    #[cfg(windows)]
    _job: windows::Job,
}

impl std::ops::Deref for Confined {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for Confined {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

/// Lance la commande préparée par `command`.
///
/// Un OExplore administrateur lance ses outils comme un autre : c'est à
/// l'utilisateur de choisir, le mode strict ne confiant rien de la preuve à
/// un outil externe. Sous Unix, l'outil perd ces droits (`unprivileged`) ;
/// sous Windows, il les garde, le Job Object n'en retirant aucun. Le journal
/// le dit avec le confinement (`describe`).
pub fn spawn(cmd: &mut Command, profile: Profile) -> io::Result<Confined> {
    let child = cmd.spawn()?;
    #[cfg(windows)]
    {
        let job = match windows::Job::assign(&child, profile) {
            Ok(job) => job,
            Err(e) => {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(e.kind(), trf!("confinement impossible (Job Object) : {e}", "confinement impossible (Job Object): {e}")));
            }
        };
        Ok(Confined { child, _job: job })
    }
    #[cfg(not(windows))]
    {
        let _ = profile;
        Ok(Confined { child })
    }
}

/// Comme `Command::output`, pour une commande confinée.
pub fn output(cmd: &mut Command, profile: Profile) -> io::Result<Output> {
    use std::process::Stdio;
    cmd.stdout(Stdio::piped());
    // `_job` reste lié jusqu'à la fin de l'attente : l'outil n'est pas tué en route.
    let Confined { child, #[cfg(windows)] _job } = spawn(cmd, profile)?;
    child.wait_with_output()
}

/// Vrai si OExplore tourne avec les droits d'administrateur : root (Unix), ou
/// jeton élevé (Windows, « Exécuter en tant qu'administrateur »), ce qu'exige
/// la lecture directe d'un disque. Rien n'est coupé pour autant : la
/// description du confinement dit qui garde ces droits (`describe`).
pub fn elevated() -> bool {
    #[cfg(unix)]
    {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY : fonction sans argument, sans effet de bord.
        unsafe { geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        // SAFETY : fonction sans argument, qui rend un booléen.
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Identité sans privilège pour les outils externes, si OExplore est administrateur.
#[cfg(unix)]
pub fn unprivileged() -> Option<(u32, u32)> {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY : fonction sans argument, sans effet de bord.
    if unsafe { geteuid() } != 0 {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok()).filter(|&v| v != 0);
    Some((env("SUDO_UID").unwrap_or(65534), env("SUDO_GID").unwrap_or(65534)))
}

/// Une phrase sur le confinement réellement disponible ici, pour le journal et
/// la fenêtre des outils.
pub fn describe() -> String {
    #[cfg(target_os = "linux")]
    let base = linux::describe();
    #[cfg(target_os = "macos")]
    let base = macos::describe();
    #[cfg(windows)]
    let base = windows::describe();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let base = String::from(tr!("aucun confinement propre à ce système ; seules les listes blanches de protocoles et de formats s'appliquent", "no confinement specific to this system; only the protocol and format whitelists apply"));
    if elevated() {
        trf!("{base} ; {}", "{base}; {}", elevated_note())
    } else {
        base
    }
}

/// Qui garde les droits d'un OExplore administrateur. Rien n'est coupé : le
/// mode strict, au choix de l'utilisateur, ne confie rien de la preuve à un
/// outil externe ni à libmpv.
fn elevated_note() -> String {
    #[cfg(unix)]
    let tools = match unprivileged() {
        Some((uid, _)) => trf!("ffmpeg, ffprobe et les lecteurs externes sont lancés sous l'utilisateur {uid}, sans ces droits ; libmpv, qui décode dans OExplore même, les a", "ffmpeg, ffprobe and the external players are launched as user {uid}, without these rights; libmpv, which decodes inside OExplore itself, has them"),
        None => tr!("ffmpeg, ffprobe, les lecteurs externes et libmpv ont ces droits", "ffmpeg, ffprobe, the external players and libmpv have these rights").into(),
    };
    #[cfg(not(unix))]
    let tools = tr!("ffmpeg, ffprobe, les lecteurs externes et libmpv ont ces droits, qu'un Job Object ne retire pas", "ffmpeg, ffprobe, the external players and libmpv have these rights, which a Job Object does not remove");
    trf!("OExplore est administrateur : {tools} ; le mode strict ne leur confie rien de la preuve", "OExplore is administrator: {tools}; strict mode entrusts them with nothing from the evidence")
}

// ------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod linux {
    use super::Profile;
    use std::io;
    use std::os::raw::{c_int, c_long, c_void};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn prctl(option: c_int, ...) -> c_int;
        fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    #[repr(C)]
    struct Rlimit {
        cur: u64,
        max: u64,
    }

    const RLIMIT_FSIZE: c_int = 1;
    const RLIMIT_CORE: c_int = 4;
    const PR_SET_NO_NEW_PRIVS: c_int = 38;
    const PR_SET_SECCOMP: c_int = 22;
    const SECCOMP_MODE_FILTER: c_long = 2;

    // Landlock : mêmes numéros d'appel sur toutes les architectures.
    const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: c_long = 1;
    const LANDLOCK_RULE_NET_PORT: c_long = 2;
    const LANDLOCK_RULE_PATH_BENEATH: c_long = 1;
    const O_PATH: i32 = 0o10_000_000;
    const O_CLOEXEC: i32 = 0o2_000_000;
    const FS_WRITE_FILE: u64 = 1 << 1;

    // Écritures sur le système de fichiers (ABI 1, puis REFER en 2, TRUNCATE en 3).
    const FS_WRITE_V1: u64 = 1 << 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 11 | 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;
    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;
    const SCOPE_ABSTRACT_UNIX: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct RulesetAttr {
        fs: u64,
        net: u64,
        scoped: u64,
    }

    #[repr(C)]
    struct NetPortAttr {
        allowed: u64,
        port: u64,
    }

    /// `struct landlock_path_beneath_attr`, déclarée « packed » par le noyau.
    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed: u64,
        parent_fd: c_int,
    }

    /// Où un lecteur (mpv, VLC, ffplay) peut écrire : ses réglages et son
    /// cache, les dossiers temporaires, l'affichage et le son. Ni le reste du
    /// dossier personnel (lancement automatique : `~/.config/autostart`), ni
    /// les disques (`/dev/sd*`, `/dev/nvme*`).
    pub fn player_writable() -> Vec<std::path::PathBuf> {
        use std::path::PathBuf;
        let mut out: Vec<PathBuf> = ["/tmp", "/var/tmp", "/dev/shm", "/dev/dri", "/dev/snd", "/dev/null"].iter().map(PathBuf::from).collect();
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute()) {
            for sub in [".config/mpv", ".config/vlc", ".local/share/vlc", ".local/state/mpv", ".cache"] {
                out.push(home.join(sub));
            }
        }
        if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|r| r.is_absolute()) {
            out.push(run);
        }
        // Pilotes graphiques propriétaires : /dev/nvidia0, /dev/nvidiactl…
        out.extend(std::fs::read_dir("/dev").into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("nvidia"))));
        out.retain(|p| p.exists());
        out
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// Version de Landlock offerte par le noyau (0 : aucune).
    pub fn landlock_abi() -> i64 {
        // SAFETY : interrogation sans effet (attribut nul, taille nulle).
        let v = unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, std::ptr::null::<c_void>(), 0usize, LANDLOCK_CREATE_RULESET_VERSION) };
        v.max(0) as i64
    }

    #[cfg(target_arch = "x86_64")]
    const ARCH: Option<(u32, u32)> = Some((0xC000_003E, 41)); // AUDIT_ARCH_X86_64, socket
    #[cfg(target_arch = "aarch64")]
    const ARCH: Option<(u32, u32)> = Some((0xC000_00B7, 198)); // AUDIT_ARCH_AARCH64, socket
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const ARCH: Option<(u32, u32)> = None;
    const SYS_IO_URING_SETUP: u32 = 425;

    /// Filtre seccomp : pas d'appels d'une autre architecture, pas d'io_uring,
    /// sockets TCP seulement (et UNIX pour un lecteur).
    fn filter(profile: Profile) -> Option<Vec<SockFilter>> {
        let (arch, sys_socket) = ARCH?;
        const LD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ: u16 = 0x15;
        const JGE: u16 = 0x35;
        const AND: u16 = 0x54;
        const RET: u16 = 0x06;
        const ALLOW: u32 = 0x7FFF_0000;
        const EPERM: u32 = 0x0005_0000 | 1;
        const EACCES: u32 = 0x0005_0000 | 13;
        let i = |code, jt, jf, k| SockFilter { code, jt, jf, k };
        let unix_jump = if profile == Profile::Player { 5 } else { 0 };
        Some(vec![
            i(LD, 0, 0, 4),               // 0  architecture
            i(JEQ, 1, 0, arch),           // 1
            i(RET, 0, 0, EPERM),          // 2
            i(LD, 0, 0, 0),               // 3  numéro d'appel
            i(JGE, 0, 1, 0x4000_0000),    // 4  appels x32
            i(RET, 0, 0, EPERM),          // 5
            i(JEQ, 0, 1, SYS_IO_URING_SETUP), // 6
            i(RET, 0, 0, EPERM),          // 7
            i(JEQ, 1, 0, sys_socket),     // 8
            i(RET, 0, 0, ALLOW),          // 9
            i(LD, 0, 0, 16),              // 10 domaine
            i(JEQ, 3, 0, 2),              // 11 AF_INET
            i(JEQ, 2, 0, 10),             // 12 AF_INET6
            i(JEQ, unix_jump, 0, 1),      // 13 AF_UNIX
            i(RET, 0, 0, EACCES),         // 14
            i(LD, 0, 0, 24),              // 15 type
            i(AND, 0, 0, 0xF),            // 16 sans SOCK_NONBLOCK ni SOCK_CLOEXEC
            i(JEQ, 1, 0, 1),              // 17 SOCK_STREAM
            i(RET, 0, 0, EACCES),         // 18
            i(RET, 0, 0, ALLOW),          // 19
        ])
    }

    /// Règles Landlock pour cette version du noyau : (taille de l'attribut, attribut).
    fn ruleset(abi: i64, profile: Profile) -> Option<(usize, RulesetAttr)> {
        if abi < 1 {
            return None;
        }
        // Écritures restreintes pour les deux profils : rien pour un décodeur ; pour
        // un lecteur, seulement sous `player_writable` (réglages, son, affichage).
        // Ni l'un ni l'autre ne peut donc écrire sur un disque, même si le compte
        // de l'examinateur en a le droit (groupe « disk »).
        let _ = profile;
        let fs = FS_WRITE_V1 | if abi >= 2 { FS_REFER } else { 0 } | if abi >= 3 { FS_TRUNCATE } else { 0 };
        let net = if abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 };
        let scoped = match (abi >= 6, profile) {
            (true, Profile::Decoder) => SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL,
            (true, Profile::Player) => SCOPE_SIGNAL,
            _ => 0,
        };
        if fs == 0 && net == 0 && scoped == 0 {
            return None;
        }
        let size = match abi {
            1..=3 => 8,
            4 | 5 => 16,
            _ => 24,
        };
        Some((size, RulesetAttr { fs, net, scoped }))
    }

    /// Pose le confinement dans le processus fils, juste avant l'exécution de
    /// l'outil. Tout est préparé ici, dans le parent : après la bifurcation, le
    /// fils ne fait que des appels système (ni allocation, ni verrou).
    pub fn confine(cmd: &mut Command, profile: Profile, port: u16) {
        let abi = landlock_abi();
        let rules = ruleset(abi, profile);
        let filter = filter(profile);
        let decoder = profile == Profile::Decoder;
        // Chemins où un lecteur peut écrire, ouverts ici (O_PATH) : le fils n'a qu'à
        // les déclarer. (descripteur, droits). Les descripteurs vivent avec la fermeture.
        let paths: Vec<(std::fs::File, u64)> = match (&rules, profile) {
            (Some((_, attr)), Profile::Player) => player_writable()
                .into_iter()
                .filter_map(|p| {
                    use std::os::unix::fs::OpenOptionsExt;
                    let dir = std::fs::metadata(&p).ok()?.is_dir();
                    // Sur un fichier, seuls les droits propres aux fichiers sont permis par Landlock.
                    let rights = if dir { attr.fs } else { attr.fs & (FS_WRITE_FILE | FS_TRUNCATE) };
                    let f = std::fs::OpenOptions::new().read(true).custom_flags(O_PATH | O_CLOEXEC).open(&p).ok()?;
                    Some((f, rights))
                })
                .collect(),
            _ => Vec::new(),
        };
        let hook = move || -> io::Result<()> {
            let fail = || Err(io::Error::last_os_error());
            // SAFETY : appels système sur des structures possédées par la fermeture,
            // vivantes pendant chaque appel ; aucun pointeur n'est conservé.
            unsafe {
                let zero = Rlimit { cur: 0, max: 0 };
                if setrlimit(RLIMIT_CORE, &zero) != 0 {
                    return fail();
                }
                if decoder && setrlimit(RLIMIT_FSIZE, &zero) != 0 {
                    return fail();
                }
                if prctl(PR_SET_NO_NEW_PRIVS, 1 as c_long, 0 as c_long, 0 as c_long, 0 as c_long) != 0 {
                    return fail();
                }
                if let Some((size, attr)) = &rules {
                    let fd = syscall(SYS_LANDLOCK_CREATE_RULESET, attr as *const RulesetAttr, *size, 0 as c_long);
                    if fd < 0 {
                        return fail();
                    }
                    let fd = fd as c_int;
                    if attr.net & NET_CONNECT_TCP != 0 && port != 0 {
                        let rule = NetPortAttr { allowed: NET_CONNECT_TCP, port: port as u64 };
                        if syscall(SYS_LANDLOCK_ADD_RULE, fd as c_long, LANDLOCK_RULE_NET_PORT, &rule as *const NetPortAttr, 0 as c_long) != 0 {
                            close(fd);
                            return fail();
                        }
                    }
                    // Un chemin refusé par le noyau est passé : le lecteur y perd l'écriture, rien de plus.
                    for (file, rights) in &paths {
                        use std::os::unix::io::AsRawFd;
                        let rule = PathBeneathAttr { allowed: *rights, parent_fd: file.as_raw_fd() };
                        syscall(SYS_LANDLOCK_ADD_RULE, fd as c_long, LANDLOCK_RULE_PATH_BENEATH, &rule as *const PathBeneathAttr, 0 as c_long);
                    }
                    let r = syscall(SYS_LANDLOCK_RESTRICT_SELF, fd as c_long, 0 as c_long);
                    close(fd);
                    if r != 0 {
                        return fail();
                    }
                }
                if let Some(f) = &filter {
                    let prog = SockFprog { len: f.len() as u16, filter: f.as_ptr() };
                    if prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog as *const SockFprog, 0 as c_long, 0 as c_long) != 0 {
                        return fail();
                    }
                }
            }
            Ok(())
        };
        // SAFETY : la fermeture ne fait que des appels système (voir ci-dessus).
        unsafe {
            cmd.pre_exec(hook);
        }
    }

    pub fn describe() -> String {
        let abi = landlock_abi();
        let mut parts = Vec::new();
        match abi {
            0 => parts.push(tr!("Landlock absent du noyau : ni réseau ni écriture restreints par Landlock", "Landlock missing from the kernel: neither network nor writing restricted by Landlock").to_string()),
            1..=3 => parts.push(trf!(
                "Landlock (ABI {abi}) : écriture de fichiers interdite aux décodeurs, et limitée pour les lecteurs à leurs réglages, aux dossiers temporaires, à l'affichage et au son (aucun disque) ; réseau non restreint par Landlock (noyau 6.7 requis)", "Landlock (ABI {abi}): file writing forbidden to decoders, and limited for players to their settings, temporary folders, display and sound (no disk); network not restricted by Landlock (kernel 6.7 required)"
            )),
            _ => parts.push(trf!(
                "Landlock (ABI {abi}) : connexions TCP limitées au port du service local d'OExplore (à toute adresse sur ce port : Landlock ne filtre pas l'adresse), aucune écoute ; \
                 écriture de fichiers interdite aux décodeurs, et limitée pour les lecteurs à leurs réglages, aux dossiers temporaires, à l'affichage et au son (aucun disque){}", "Landlock (ABI {abi}): TCP connections limited to the port of OExplore's local service (to any address on this port: Landlock does not filter the address), no listening; file writing forbidden to decoders, and limited for players to their settings, temporary folders, display and sound (no disk){}",
                if abi >= 6 { tr!(" ; ni signaux ni sockets abstraits hors de leur domaine", "; neither signals nor abstract sockets outside their domain") } else { "" }
            )),
        }
        if ARCH.is_some() {
            parts.push(tr!("seccomp : sockets TCP seulement (pas d'UDP ni de socket brut), pas d'io_uring", "seccomp: TCP sockets only (no UDP or raw socket), no io_uring").into());
        }
        parts.push(tr!("aucun fichier écrit par les décodeurs (RLIMIT_FSIZE), pas de gain de privilèges", "no file written by the decoders (RLIMIT_FSIZE), no privilege gain").into());
        parts.join(tr!(" ; ", "; "))
    }
}

// ------------------------------------------------------------------ macOS

#[cfg(target_os = "macos")]
mod macos {
    use super::Profile;
    use std::process::Command;

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    /// Profil de bac à sable (SBPL) : tout est permis sauf le réseau (seule la
    /// boucle locale vers le service d'OExplore), et, pour un décodeur,
    /// l'écriture de fichiers.
    pub fn profile(profile: Profile, port: u16) -> String {
        let mut p = String::from("(version 1)\n(allow default)\n(deny network*)\n");
        if port != 0 {
            p.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
        }
        match profile {
            Profile::Decoder => p.push_str("(deny file-write*)\n(allow file-write* (literal \"/dev/null\"))\n"),
            // Fenêtre, son, services du système : sockets UNIX locaux.
            Profile::Player => p.push_str("(allow network* (local unix-socket))\n(allow network-outbound (remote unix-socket))\n"),
        }
        p
    }

    pub fn command(program: &str, profile: Profile, port: u16) -> Command {
        if !std::path::Path::new(SANDBOX_EXEC).exists() {
            return Command::new(program);
        }
        let mut cmd = Command::new(SANDBOX_EXEC);
        cmd.arg("-p").arg(self::profile(profile, port)).arg(program);
        cmd
    }

    pub fn describe() -> String {
        if std::path::Path::new(SANDBOX_EXEC).exists() {
            tr!("sandbox-exec : réseau limité au service local d'OExplore, écriture de fichiers interdite aux décodeurs", "sandbox-exec: network limited to OExplore's local service, file writing forbidden to decoders").into()
        } else {
            tr!("sandbox-exec introuvable : seules les listes blanches de protocoles et de formats s'appliquent", "sandbox-exec not found: only the protocol and format whitelists apply").into()
        }
    }
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod windows {
    use super::Profile;
    use std::io;
    use std::os::raw::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimit {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        counts: [u64; 6],
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimit {
        basic: BasicLimit,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    }

    const WAIT_OBJECT_0: u32 = 0;

    /// Vrai si le processus appartient déjà à un Job Object.
    fn in_job(process: Handle) -> bool {
        let mut result: i32 = 0;
        // SAFETY : poignée valide pendant l'appel ; résultat écrit dans une variable locale.
        unsafe { IsProcessInJob(process, std::ptr::null_mut(), &mut result) != 0 && result != 0 }
    }

    /// Vrai si OExplore tourne lui-même dans un Job Object : ses outils en héritent.
    pub fn oexplore_in_job() -> bool {
        // SAFETY : pseudo-poignée du processus courant, qui n'a pas à être fermée.
        in_job(unsafe { GetCurrentProcess() })
    }

    pub fn describe() -> String {
        let ui = if oexplore_in_job() {
            tr!("OExplore tourne lui-même dans un Job Object (lancé par l'Explorateur, un terminal ou un éditeur) : Windows n'y permet pas \
             d'interdire en plus le bureau et le presse-papiers aux décodeurs", "OExplore itself runs in a Job Object (launched by Explorer, a terminal or an editor): Windows does not allow also forbidding the desktop and the clipboard to decoders there")
        } else {
            tr!("décodeurs sans accès au bureau ni au presse-papiers", "decoders without access to the desktop or the clipboard")
        };
        trf!(
            "Job Object (arrêt avec OExplore, un seul processus, mémoire bornée) ; {ui} ; pas d'isolation réseau sous Windows, \
             seules les listes blanches de protocoles et de formats s'appliquent", "Job Object (stops with OExplore, a single process, bounded memory); {ui}; no network isolation on Windows, only the protocol and format whitelists apply"
        )
    }

    const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const LIMIT_ACTIVE_PROCESS: u32 = 0x0008;
    const LIMIT_PROCESS_MEMORY: u32 = 0x0100;
    const LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0400;
    const LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    /// Poignées, presse-papiers, paramètres et affichage du système, atomes,
    /// bureau, fermeture de session.
    const UI_ALL: u32 = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80;
    /// Mémoire au plus, par décodeur.
    const DECODER_MEMORY: usize = 4 << 30;

    /// Job Object propre à un processus : le fermer l'arrête.
    pub struct Job(Handle);

    // SAFETY : une poignée de Job Object s'utilise depuis n'importe quel fil.
    unsafe impl Send for Job {}

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY : poignée obtenue de CreateJobObjectW, fermée une seule fois.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    impl Job {
        pub fn assign(child: &Child, profile: Profile) -> io::Result<Job> {
            let process = child.as_raw_handle() as Handle;
            // Hérité d'OExplore : Windows n'imbrique un job dans un autre que si
            // aucun ne pose de restriction d'interface (sinon AssignProcessToJobObject
            // échoue, et l'outil ne serait jamais lancé).
            let nested = in_job(process);
            // SAFETY : appels Win32 sur des structures locales vivantes pendant l'appel.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let job = Job(h);
                let mut info = ExtendedLimit::default();
                info.basic.limit_flags = LIMIT_KILL_ON_JOB_CLOSE | LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
                if profile == Profile::Decoder {
                    info.basic.limit_flags |= LIMIT_ACTIVE_PROCESS | LIMIT_PROCESS_MEMORY;
                    info.basic.active_process_limit = 1;
                    info.process_memory_limit = DECODER_MEMORY;
                }
                let size = std::mem::size_of::<ExtendedLimit>() as u32;
                if SetInformationJobObject(job.0, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, &info as *const ExtendedLimit as *const c_void, size) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if profile == Profile::Decoder && !nested {
                    let ui: u32 = UI_ALL;
                    if SetInformationJobObject(job.0, JOB_OBJECT_BASIC_UI_RESTRICTIONS, &ui as *const u32 as *const c_void, 4) == 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if AssignProcessToJobObject(job.0, process) == 0 {
                    let err = io::Error::last_os_error();
                    // Déjà terminé (« ffmpeg -version » est bref) : plus rien à confiner.
                    if WaitForSingleObject(process, 0) == WAIT_OBJECT_0 {
                        return Ok(job);
                    }
                    return Err(err);
                }
                Ok(job)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;

    /// Un OExplore administrateur lance ses outils ; la description du
    /// confinement (journal, Réglages) dit qui garde ces droits.
    #[test]
    fn administrateur_dit_qui_garde_les_droits() {
        let d = describe();
        assert_eq!(d.contains("OExplore est administrateur"), elevated(), "{d}");
        if elevated() {
            assert!(d.contains("le mode strict ne leur confie rien de la preuve"), "{d}");
        }
    }

    /// Rôle du processus fils : tenter ce qu'un décodeur piégé tenterait, et
    /// écrire le résultat de chaque tentative.
    fn probe(allowed: u16, other: u16, scratch: &str) -> String {
        // Sans Landlock, c'est la limite de taille qui arrête l'écriture : le
        // signal qu'elle envoie (SIGXFSZ) ne doit pas faire taire la sonde.
        #[cfg(unix)]
        {
            extern "C" {
                fn signal(sig: i32, handler: usize) -> usize;
            }
            // SAFETY : SIG_IGN (1) pour SIGXFSZ (25 sous Linux et macOS).
            unsafe {
                signal(25, 1);
            }
        }
        let mut out = String::new();
        let mut note = |what: &str, ok: bool| out.push_str(&format!("{what}={}\n", if ok { "oui" } else { "non" }));
        note("connexion_service", TcpStream::connect(("127.0.0.1", allowed)).is_ok_and(|mut s| s.write_all(b"x").is_ok()));
        note("connexion_autre", TcpStream::connect(("127.0.0.1", other)).is_ok());
        note("ecoute", TcpListener::bind("127.0.0.1:0").is_ok());
        note("udp", std::net::UdpSocket::bind("127.0.0.1:0").is_ok());
        note("ecriture", std::fs::write(scratch, b"x").is_ok());
        out
    }

    /// Point 19 de la revue : un lecteur (mpv, VLC, ffplay) n'écrit plus que
    /// sous `player_writable` (dossiers temporaires, réglages, affichage, son).
    /// La sonde écrit dans /tmp (permis) et dans un dossier ouvert à tous mais
    /// hors de la liste (refusé par Landlock, pas par les droits du fichier).
    #[cfg(target_os = "linux")]
    #[test]
    fn lecteur_confine() {
        // Port du service local et mode strict : réglages globaux, partagés avec
        // les autres essais qui lancent un service ou des outils.
        let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(args) = std::env::var("OEXPLORE_SONDE_LECTEUR") {
            let mut it = args.split(',');
            let (permis, refuse, disque) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap_or(""));
            let ok = |p: &str| std::fs::write(p, b"x").is_ok();
            // Écrire sur un périphérique bloc : l'ouvrir en écriture, sans le tronquer.
            let disk = |p: &str| std::fs::OpenOptions::new().write(true).open(p).is_ok();
            let yes = |b: bool| if b { "oui" } else { "non" };
            print!("\npermis={}\nrefuse={}\ndisque={}\n", yes(ok(permis)), yes(ok(refuse)), yes(!disque.is_empty() && disk(disque)));
            return;
        }
        if linux::landlock_abi() < 1 {
            eprintln!("Landlock absent : essai sauté");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let pid = std::process::id();
        let permis = std::env::temp_dir().join(format!("oexplore-lecteur-{pid}"));
        // Ouvert à tous (comme un disque pour le groupe « disk ») : seul Landlock peut refuser.
        let open_dir = std::env::current_dir().unwrap().join(format!("oexplore-lecteur-ouvert-{pid}"));
        std::fs::create_dir_all(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let refuse = open_dir.join("x");
        let exe = std::env::current_exe().unwrap();
        let mut cmd = command(exe.to_str().unwrap(), Profile::Player);
        cmd.args(["--exact", "sandbox::tests::lecteur_confine", "--nocapture", "--test-threads=1"])
            // OEXPLORE_ESSAI_DISQUE : périphérique bloc ouvert à tous en écriture (comme pour le
            // groupe « disk »), à refuser lui aussi. Essai fait à la main, en administrateur.
            .env("OEXPLORE_SONDE_LECTEUR", format!("{},{},{}", permis.display(), refuse.display(), std::env::var("OEXPLORE_ESSAI_DISQUE").unwrap_or_default()))
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        let out = output(&mut cmd, Profile::Player).unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let _ = std::fs::remove_file(&permis);
        let _ = std::fs::remove_dir_all(&open_dir);
        let got = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or_else(|| panic!("{k} absent de : {text}")) == "oui";
        assert!(got("permis"), "{text}");
        assert!(!got("refuse"), "{text}");
        assert!(!got("disque"), "{text}");
    }

    #[test]
    fn decodeur_confine() {
        // Port du service local et mode strict : réglages globaux, partagés avec
        // les autres essais qui lancent un service ou des outils.
        let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(args) = std::env::var("OEXPLORE_SONDE") {
            let v: Vec<&str> = args.split(',').collect();
            print!("\n{}", probe(v[0].parse().unwrap(), v[1].parse().unwrap(), v[2]));
            return;
        }
        let service = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let (sp, op) = (service.local_addr().unwrap().port(), other.local_addr().unwrap().port());
        let scratch = std::env::temp_dir().join(format!("oexplore-sonde-{}", std::process::id()));
        set_service_port(sp);
        let exe = std::env::current_exe().unwrap();
        let mut cmd = command(exe.to_str().unwrap(), Profile::Decoder);
        cmd.args(["--exact", "sandbox::tests::decodeur_confine", "--nocapture", "--test-threads=1"])
            .env("OEXPLORE_SONDE", format!("{sp},{op},{}", scratch.display()))
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        std::thread::spawn(move || {
            for mut s in service.incoming().flatten() {
                let _ = s.read(&mut [0u8; 8]);
            }
        });
        let out = output(&mut cmd, Profile::Decoder).unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let got = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or_else(|| panic!("{k} absent de : {text}")) == "oui";
        let _ = std::fs::remove_file(&scratch);
        // Le service local reste joignable : c'est par lui que passe la vidéo.
        assert!(got("connexion_service"), "{text}");
        #[cfg(target_os = "linux")]
        {
            let abi = linux::landlock_abi();
            if abi >= 4 {
                assert!(!got("connexion_autre"), "{text}");
                assert!(!got("ecoute"), "{text}");
            }
            assert!(!got("udp"), "{text}");
            assert!(!got("ecriture"), "{text}");
        }
        #[cfg(target_os = "macos")]
        {
            assert!(!got("connexion_autre"), "{text}");
            assert!(!got("ecriture"), "{text}");
        }
        drop(other);
    }
}

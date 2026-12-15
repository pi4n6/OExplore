//! Dossiers de travail privés, dans le dossier des fichiers temporaires
//! (Réglages > Paramètres > Fichiers temporaires).
//!
//! Où. Par défaut, un dossier « OExplore-temporaire » à côté d'OExplore : à
//! côté de l'exécutable ; à côté du paquet pour une application macOS
//! (`OExplore.app`) ; à côté du fichier pour une AppImage, montée ailleurs en
//! lecture seule. Une copie portable d'OExplore, lancée depuis un support
//! d'outils, n'écrit ainsi rien dans le dossier temporaire du poste. Si ce
//! dossier n'est pas utilisable (support protégé en écriture, programme
//! installé dans un dossier réservé, dossier d'un autre compte, refus de la
//! garde), le dossier temporaire du système le remplace, et l'application le
//! dit. L'examinateur peut aussi choisir le dossier temporaire du système, ou
//! un autre dossier : celui-là n'est jamais remplacé, et s'il manque (support
//! débranché), le traitement n'est pas lancé.
//!
//! Comment. Sous Linux, `/tmp` est partagé par tous les comptes du poste. Un
//! dossier de travail au nom prévisible (`oexplore-index-<pid>`), repris s'il
//! existe déjà, peut y être posé d'avance par un autre compte, avec des liens
//! symboliques aux noms des fichiers qu'OExplore va créer : OExplore, souvent
//! administrateur, écrirait alors à travers eux, jusque sur le périphérique
//! examiné. Les dossiers créés ici ont un nom imprévisible, ne sont jamais
//! repris (création exclusive : un nom déjà pris en fait tirer un autre), et
//! sont réservés au compte qui les crée : 0700 sous Unix ; sous Windows, une
//! liste d'accès propre (propriétaire et système seulement), car le dossier
//! d'OExplore, contrairement au dossier temporaire du compte, peut être ouvert
//! à tous. Sous Unix, le dossier qui les reçoit doit appartenir au compte
//! d'OExplore (ou à root), et nul autre ne doit pouvoir y écrire (sauf dossier
//! à effacement restreint, comme `/tmp`) : sinon, un autre compte pourrait y
//! renommer un dossier de travail et poser un lien à sa place.
//!
//! La garde du support examiné est consultée avant toute création.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::jobs::{Bus, Msg};

/// Nom du dossier des fichiers temporaires créé à côté d'OExplore.
pub const NOM_DEFAUT: &str = "OExplore-temporaire";

/// Où créer les dossiers de travail (réglage gardé d'un lancement à l'autre).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Emplacement {
    /// « OExplore-temporaire », à côté d'OExplore ; s'il n'y est pas
    /// utilisable, le dossier temporaire du système.
    #[default]
    Executable,
    /// Le dossier temporaire du système (`%TEMP%`, `$TMPDIR`, `/tmp`).
    Systeme,
    /// Un dossier choisi par l'examinateur, jamais remplacé.
    Dossier(PathBuf),
}

/// Emplacement réglé, appliqué par l'application à chaque image.
static REGLE: RwLock<Emplacement> = RwLock::new(Emplacement::Executable);

/// Dossier des fichiers temporaires retenu la dernière fois, pour l'onglet.
static DERNIER: Mutex<Option<Retenu>> = Mutex::new(None);

/// Dernier remplacement du dossier par défaut signalé : il ne l'est qu'une fois.
static SIGNALE: Mutex<Option<Retenu>> = Mutex::new(None);

/// Dossiers des fichiers temporaires créés par cette session : retirés à la
/// fermeture d'OExplore s'ils sont vides.
static CREES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Retient l'emplacement réglé. Appelé à chaque image : ne fait rien s'il n'a pas changé.
pub fn regler(e: &Emplacement) {
    if REGLE.read().is_ok_and(|r| *r == *e) {
        return;
    }
    *REGLE.write().unwrap_or_else(|p| p.into_inner()) = e.clone();
}

/// L'emplacement réglé.
pub fn regle() -> Emplacement {
    REGLE.read().map(|r| r.clone()).unwrap_or_else(|p| p.into_inner().clone())
}

/// Dossier où se trouve OExplore, pour l'examinateur (voir `dossier_de`).
pub fn dossier_d_oexplore() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let appimage = std::env::var_os("APPIMAGE").map(PathBuf::from);
    let montage = std::env::var_os("APPDIR").map(PathBuf::from);
    dossier_de(&exe, appimage.as_deref().zip(montage.as_deref()))
}

/// Dossier qui contient OExplore, d'après son exécutable `exe` : celui de
/// l'exécutable ; pour une application macOS
/// (`…/OExplore.app/Contents/MacOS/oexplore`), celui du paquet, dont rien ne
/// doit changer le contenu (sa signature en dépend) ; pour une AppImage
/// (`appimage` : le fichier et son point de montage, si l'exécutable y est),
/// celui du fichier AppImage.
fn dossier_de(exe: &Path, appimage: Option<(&Path, &Path)>) -> Option<PathBuf> {
    if let Some((image, montage)) = appimage {
        if image.is_absolute() && montage.is_absolute() && exe.starts_with(montage) {
            return image.parent().map(Path::to_path_buf);
        }
    }
    let dir = exe.parent()?;
    let nom = |p: &Path| p.file_name().and_then(|n| n.to_str()).map(str::to_owned);
    if nom(dir).as_deref() == Some("MacOS") {
        let paquet = dir.parent().filter(|c| nom(c).as_deref() == Some("Contents")).and_then(Path::parent);
        if let Some(paquet) = paquet.filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"))) {
            return paquet.parent().map(Path::to_path_buf);
        }
    }
    Some(dir.to_path_buf())
}

/// Dossier des fichiers temporaires par défaut : « OExplore-temporaire », à côté d'OExplore.
pub fn defaut() -> Option<PathBuf> {
    dossier_d_oexplore().map(|d| d.join(NOM_DEFAUT))
}

/// Dossier des fichiers temporaires retenu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retenu {
    pub chemin: PathBuf,
    /// Le dossier par défaut n'était pas utilisable, et pourquoi : le dossier
    /// temporaire du système le remplace.
    pub remplace: Option<String>,
}

/// Pourquoi aucun dossier de travail n'a été créé.
#[derive(Debug, PartialEq, Eq)]
pub enum Refus {
    /// La garde du support examiné refuse : sa raison.
    Garde(String),
    /// Le dossier n'est pas utilisable : une phrase qui le dit.
    Echec(String),
}

/// Crée un dossier de travail neuf et privé, `<prefixe>-<pid>-<hasard>`, dans
/// le dossier des fichiers temporaires réglé, après avis de la garde. Un refus
/// de la garde est dit à l'application (fenêtre et journal) : `Err(None)`. Un
/// autre échec rend la phrase qui le dit, à faire suivre par l'appelant. Un
/// remplacement du dossier par défaut est dit une fois.
pub fn dossier(bus: &Bus, prefixe: &str) -> Result<PathBuf, Option<String>> {
    match travail_dans(&regle(), defaut(), &std::env::temp_dir(), prefixe, &crate::garde::refus) {
        Ok((d, retenu)) => {
            // Même volume que le dossier examiné, ou destination invérifiable : noté.
            if !crate::garde::allow(bus, &retenu.chemin) {
                let _ = std::fs::remove_dir(oexplore_engine::hash::long_path(&d));
                return Err(None);
            }
            signaler(bus, &retenu);
            *DERNIER.lock().unwrap_or_else(|p| p.into_inner()) = Some(retenu);
            Ok(d)
        }
        Err(Refus::Garde(reason)) => {
            bus.send(Msg::Refused { reason });
            Err(None)
        }
        Err(Refus::Echec(e)) => Err(Some(e)),
    }
}

/// Un remplacement du dossier par défaut, dit une fois (chaque copie ouverte
/// avec le logiciel par défaut redemande le dossier).
fn signaler(bus: &Bus, retenu: &Retenu) {
    let Some(pourquoi) = &retenu.remplace else { return };
    let mut s = SIGNALE.lock().unwrap_or_else(|p| p.into_inner());
    if s.as_ref() == Some(retenu) {
        return;
    }
    *s = Some(retenu.clone());
    bus.send(Msg::Notice(trf!(
        "Fichiers temporaires : le dossier à côté d'OExplore n'est pas utilisable ({pourquoi}) ; le dossier temporaire du système le remplace : {}. \
         Un autre dossier se choisit dans Réglages > Paramètres > Fichiers temporaires.", "Temporary files: the folder next to OExplore is not usable ({pourquoi}); the system's temporary folder replaces it: {}. Another folder can be chosen in Settings > Preferences > Temporary files.",
        retenu.chemin.display()
    )));
}

/// Le dossier des fichiers temporaires retenu la dernière fois dans cette session.
pub fn en_service() -> Option<Retenu> {
    DERNIER.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Essaie l'emplacement `e` sans rien y laisser, pour l'onglet : le dossier
/// qui servirait, ou la phrase qui dit pourquoi aucun ne servirait. Le
/// dossier par défaut est créé s'il manque (et retiré à la fermeture s'il est
/// resté vide) ; un dossier de travail d'essai y est créé puis effacé.
pub fn verifier(e: &Emplacement) -> Result<Retenu, String> {
    match travail_dans(e, defaut(), &std::env::temp_dir(), "oexplore-essai", &crate::garde::refus) {
        Ok((d, retenu)) => {
            let _ = std::fs::remove_dir(oexplore_engine::hash::long_path(&d));
            Ok(retenu)
        }
        Err(Refus::Garde(r)) => Err(trf!("refusé par la garde du support examiné : {r}", "refused by the examined medium's guard: {r}")),
        Err(Refus::Echec(e)) => Err(e),
    }
}

/// Retire les dossiers des fichiers temporaires créés par cette session,
/// s'ils sont vides (fermeture d'OExplore, après l'effacement des dossiers de
/// travail). Un dossier qui contient encore quelque chose est laissé.
pub fn nettoyer() {
    let crees = CREES.lock().map(|mut c| std::mem::take(&mut *c)).unwrap_or_default();
    for d in crees.iter().rev() {
        let _ = std::fs::remove_dir(oexplore_engine::hash::long_path(d));
    }
}

/// Crée un dossier de travail pour l'emplacement `e` : `defaut` est le dossier
/// par défaut (à côté d'OExplore), `systeme` le dossier temporaire du
/// système, `garde` rend la raison d'un refus de la garde. Rend le dossier de
/// travail et le dossier des fichiers temporaires retenu.
fn travail_dans(e: &Emplacement, defaut: Option<PathBuf>, systeme: &Path, prefixe: &str, garde: &dyn Fn(&Path) -> Option<String>) -> Result<(PathBuf, Retenu), Refus> {
    let retenu = |chemin: &Path, remplace| Retenu { chemin: chemin.to_path_buf(), remplace };
    match e {
        Emplacement::Executable => {
            let pourquoi = match &defaut {
                None => tr!("dossier d'OExplore inconnu", "OExplore folder unknown").to_string(),
                Some(d) => match essayer(d, Base::Defaut, prefixe, garde) {
                    Ok(w) => return Ok((w, retenu(d, None))),
                    Err(Refus::Garde(r)) => trf!("refusé par la garde du support examiné : {r}", "refused by the examined medium's guard: {r}"),
                    Err(Refus::Echec(e)) => e,
                },
            };
            let w = essayer(systeme, Base::Systeme, prefixe, garde)?;
            Ok((w, retenu(systeme, Some(pourquoi))))
        }
        Emplacement::Systeme => essayer(systeme, Base::Systeme, prefixe, garde).map(|w| (w, retenu(systeme, None))),
        Emplacement::Dossier(d) => essayer(d, Base::Choisi, prefixe, garde).map(|w| (w, retenu(d, None))),
    }
}

/// D'où vient le dossier des fichiers temporaires essayé.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    /// « OExplore-temporaire » à côté d'OExplore : créé s'il manque ; un lien
    /// symbolique à sa place n'est pas suivi (un autre compte a pu le poser).
    Defaut,
    /// Le dossier temporaire du système.
    Systeme,
    /// Le dossier choisi : jamais créé (un support débranché ne fait pas
    /// écrire sur le disque du poste, au point de montage resté vide).
    Choisi,
}

/// Garde, puis dossier `base` utilisable, puis dossier de travail créé dedans.
fn essayer(base: &Path, origine: Base, prefixe: &str, garde: &dyn Fn(&Path) -> Option<String>) -> Result<PathBuf, Refus> {
    if let Some(r) = garde(base) {
        return Err(Refus::Garde(r));
    }
    utilisable(base, origine).map_err(Refus::Echec)?;
    dossier_dans(base, prefixe).map_err(|e| Refus::Echec(trf!("dossier de travail impossible à créer dans {} ({e})", "cannot create working folder in {} ({e})", base.display())))
}

/// `base` existe (ou vient d'être créé, s'il est le dossier par défaut), est
/// un dossier, et nul autre compte ne peut y défaire ce qu'OExplore y crée.
fn utilisable(base: &Path, origine: Base) -> Result<(), String> {
    let long = oexplore_engine::hash::long_path(base);
    let quoi = match origine {
        Base::Defaut => tr!("dossier à côté d'OExplore", "folder next to OExplore"),
        Base::Systeme => tr!("dossier temporaire du système", "system temporary folder"),
        Base::Choisi => tr!("dossier des fichiers temporaires choisi", "chosen temporary files folder"),
    };
    let lien = std::fs::symlink_metadata(&long).map(|m| m.file_type().is_symlink());
    match lien {
        Err(e) if e.kind() == io::ErrorKind::NotFound && origine == Base::Defaut => match creer(base) {
            Ok(()) => {
                CREES.lock().unwrap_or_else(|p| p.into_inner()).push(base.to_path_buf());
                return Ok(());
            }
            // Créé entre-temps : vérifié comme s'il existait.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(trf!("{quoi}, {}, impossible à créer ({e})", "{quoi}, {}, cannot be created ({e})", base.display())),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(match origine {
                Base::Choisi => trf!("{quoi}, {}, est introuvable (support débranché ?) : rebranchez-le, ou choisissez-en un autre dans Réglages > Paramètres > Fichiers temporaires", "{quoi}, {}, cannot be found (medium unplugged?): plug it back in, or choose another one in Settings > Preferences > Temporary files", base.display()),
                _ => trf!("{quoi}, {}, est introuvable", "{quoi}, {}, cannot be found", base.display()),
            })
        }
        Err(e) => return Err(trf!("{quoi}, {}, illisible ({e})", "{quoi}, {}, unreadable ({e})", base.display())),
        Ok(true) if origine == Base::Defaut => return Err(trf!("{}, à côté d'OExplore, est un lien symbolique, qui n'est pas suivi", "{}, next to OExplore, is a symbolic link, which is not followed", base.display())),
        Ok(_) => {}
    }
    let meta = std::fs::metadata(&long).map_err(|e| trf!("{quoi}, {}, illisible ({e})", "{quoi}, {}, unreadable ({e})", base.display()))?;
    if !meta.is_dir() {
        return Err(trf!("{quoi}, {}, n'est pas un dossier", "{quoi}, {}, is not a folder", base.display()));
    }
    reserve(&long).map_err(|pourquoi| trf!("{quoi}, {}, {pourquoi}", "{quoi}, {}, {pourquoi}", base.display()))
}

/// Sous Unix : ni le dossier, ni aucun des dossiers qui le contiennent ne
/// permettent à un autre compte d'y défaire ce qu'OExplore crée (renommer un
/// dossier de travail, poser un lien à sa place). Chacun appartient à un
/// compte sûr (voir `comptes_surs`) ; nul autre ne peut écrire dans le
/// dossier lui-même, ni dans ceux qui le contiennent (hors leur groupe, comme
/// les administrateurs pour `/Applications` sous macOS), sauf effacement
/// restreint (bit « sticky », comme `/tmp`).
#[cfg(unix)]
fn reserve(base: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let reel = std::fs::canonicalize(base).map_err(|e| trf!("illisible ({e})", "unreadable ({e})"))?;
    let surs = comptes_surs();
    for (i, d) in reel.ancestors().enumerate() {
        let m = std::fs::metadata(d).map_err(|e| trf!("est dans {}, illisible ({e})", "is in {}, unreadable ({e})", d.display()))?;
        let interdit = if i == 0 { 0o022 } else { 0o002 };
        if let Err(r) = reserve_a(m.uid(), m.mode(), &surs, interdit) {
            return Err(match i {
                0 => trf!("{r} : un autre compte pourrait y défaire ce qu'OExplore y crée", "{r}: another account could undo there what OExplore creates"),
                _ => trf!("est dans {}, qui {r} : un autre compte pourrait y défaire ce qu'OExplore y crée", "is in {}, which {r}: another account could undo there what OExplore creates", d.display()),
            });
        }
    }
    Ok(())
}

/// Comptes tenus pour sûrs : celui d'OExplore, root, et, pour un OExplore
/// lancé par sudo, le compte qui l'a appelé (il a déjà les droits de root).
#[cfg(unix)]
fn comptes_surs() -> Vec<u32> {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY : fonction sans argument, sans effet de bord.
    let moi = unsafe { geteuid() };
    let mut surs = vec![moi, 0];
    if moi == 0 {
        surs.extend(std::env::var("SUDO_UID").ok().and_then(|v| v.parse::<u32>().ok()));
    }
    surs
}

/// Un dossier de propriétaire `proprietaire` et de droits `mode` : rien à
/// redire, ou ce qui ne va pas. `interdit` : les droits d'écriture qu'il ne
/// doit pas donner (groupe et autres, ou autres seulement), sauf effacement
/// restreint.
#[cfg(unix)]
fn reserve_a(proprietaire: u32, mode: u32, surs: &[u32], interdit: u32) -> Result<(), String> {
    const STICKY: u32 = 0o1000;
    if !surs.contains(&proprietaire) {
        return Err(trf!("appartient à un autre compte (n° {proprietaire})", "belongs to another account (no. {proprietaire})"));
    }
    if mode & interdit != 0 && mode & STICKY == 0 {
        return Err(trf!("est ouvert en écriture à d'autres comptes (droits {:o})", "is open for writing to other accounts (permissions {:o})", mode & 0o7777));
    }
    Ok(())
}

/// Sous Windows, les dossiers de travail reçoivent leur propre liste d'accès
/// (voir `creer`) : les droits des dossiers qui les contiennent ne sont pas lus.
#[cfg(not(unix))]
fn reserve(_base: &Path) -> Result<(), String> {
    Ok(())
}

/// Comme `dossier`, dans `base`, sans garde ni réglage.
pub fn dossier_dans(base: &Path, prefixe: &str) -> io::Result<PathBuf> {
    for _ in 0..16 {
        let mut alea = [0u8; 12];
        getrandom::fill(&mut alea).map_err(|e| io::Error::other(trf!("tirage au hasard impossible ({e})", "cannot draw at random ({e})")))?;
        let nom: String = alea.iter().map(|b| format!("{b:02x}")).collect();
        let d = base.join(format!("{prefixe}-{}-{nom}", std::process::id()));
        match creer(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, tr!("aucun nom libre pour un dossier de travail", "no free name for a working folder")))
}

/// Crée `d`, et lui seul (son parent doit exister), réservé au compte courant.
/// Échoue s'il existe déjà, même sous forme de lien : rien n'est repris.
#[cfg(not(windows))]
pub fn creer(d: &Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(oexplore_engine::hash::long_path(d))
}

/// Sous Windows, le dossier reçoit une liste d'accès protégée (rien n'est
/// hérité du dossier parent) : son propriétaire et le compte système, et eux
/// seuls, y ont tous les droits, et ce qui y sera créé en hérite. Le dossier
/// d'OExplore, sur un disque partagé ou une clé, peut être ouvert à tous ; un
/// autre compte ne peut alors ni lire les copies, ni les remplacer.
#[cfg(windows)]
pub fn creer(d: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, revision: u32, descriptor: *mut *mut c_void, size: *mut u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    const SDDL_REVISION_1: u32 = 1;
    // Liste protégée (P) : le propriétaire (OW) et le système (SY), tous droits
    // (FA), transmis aux fichiers (OI) et aux dossiers (CI) créés dedans.
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)".encode_utf16().chain([0]).collect();
    let chemin: Vec<u16> = oexplore_engine::hash::long_path(d).as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY : chaîne UTF-16 terminée par un zéro, vivante pendant l'appel ;
    // `descriptor` reçoit un bloc alloué par le système, rendu par LocalFree.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor, inherit: 0 };
    // SAFETY : chemin UTF-16 terminé par un zéro et attributs valides pendant
    // l'appel ; le descripteur est rendu une fois le dossier créé (ou non).
    let cree = unsafe { CreateDirectoryW(chemin.as_ptr(), &attributes) } != 0;
    let resultat = if cree { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY : bloc alloué par ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(descriptor) };
    resultat
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dossier d'essai neuf, effacé d'abord s'il reste d'un essai précédent.
    fn essai(nom: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("oexplore-prive-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        base
    }

    /// Sous-dossier neuf de `racine`, réservé au compte (quel que soit le masque de création).
    fn sous(racine: &Path, nom: &str) -> PathBuf {
        let d = racine.join(nom);
        std::fs::create_dir(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        d
    }

    fn sans_garde(_: &Path) -> Option<String> {
        None
    }

    #[test]
    fn dossier_neuf_prive_et_imprevisible() {
        let base = essai("essai");
        let a = dossier_dans(&base, "oexplore-index").expect("dossier");
        let b = dossier_dans(&base, "oexplore-index").expect("deuxième dossier");
        assert_ne!(a, b, "deux tirages, deux noms");
        assert!(a.is_dir() && b.is_dir());
        let nom = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(nom.starts_with(&format!("oexplore-index-{}-", std::process::id())), "{nom}");
        assert_eq!(nom.rsplit('-').next().unwrap().len(), 24, "{nom}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Un nom déjà pris, dossier ou lien posé par un autre compte, n'est jamais repris.
    #[test]
    fn rien_n_est_repris() {
        let base = essai("repris");
        let pose = base.join("pose");
        std::fs::create_dir(&pose).unwrap();
        assert_eq!(creer(&pose).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        #[cfg(unix)]
        {
            let lien = base.join("lien");
            std::os::unix::fs::symlink(&pose, &lien).unwrap();
            assert_eq!(creer(&lien).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Le dossier d'OExplore : celui de l'exécutable, celui du paquet d'une
    /// application macOS, celui du fichier d'une AppImage.
    #[test]
    fn dossier_d_oexplore_selon_l_emballage() {
        let p = PathBuf::from;
        assert_eq!(dossier_de(Path::new("/opt/outils/oexplore"), None), Some(p("/opt/outils")));
        assert_eq!(dossier_de(Path::new("/Volumes/OUTILS/OExplore.app/Contents/MacOS/oexplore"), None), Some(p("/Volumes/OUTILS")));
        // Un dossier MacOS hors d'un paquet n'est qu'un dossier.
        assert_eq!(dossier_de(Path::new("/srv/MacOS/oexplore"), None), Some(p("/srv/MacOS")));
        assert_eq!(dossier_de(Path::new("/srv/Contents/MacOS/oexplore"), None), Some(p("/srv/Contents/MacOS")));
        // AppImage : Linux seulement. Sous Windows, un chemin sans lecteur
        // comme /media/cle n'est pas absolu, et n'est donc pas retenu.
        #[cfg(unix)]
        {
            let image = (Path::new("/media/cle/OExplore.AppImage"), Path::new("/tmp/.mount_OExplAbCd"));
            assert_eq!(dossier_de(Path::new("/tmp/.mount_OExplAbCd/usr/bin/oexplore"), Some(image)), Some(p("/media/cle")));
            // APPIMAGE hérité d'un autre programme : l'exécutable n'est pas dans le montage.
            assert_eq!(dossier_de(Path::new("/opt/outils/oexplore"), Some(image)), Some(p("/opt/outils")));
        }
    }

    /// Par défaut : « OExplore-temporaire » est créé à côté d'OExplore, privé,
    /// et les dossiers de travail y vont ; vide, il est retiré à la fermeture.
    #[test]
    fn par_defaut_a_cote_d_oexplore() {
        let racine = essai("defaut");
        let (outils, systeme) = (sous(&racine, "outils"), sous(&racine, "systeme"));
        let defaut = outils.join(NOM_DEFAUT);
        let (w, retenu) = travail_dans(&Emplacement::Executable, Some(defaut.clone()), &systeme, "oexplore-index-0", &sans_garde).expect("dossier de travail");
        assert_eq!(retenu, Retenu { chemin: defaut.clone(), remplace: None });
        assert_eq!(w.parent(), Some(defaut.as_path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&defaut).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // Repris tel quel ensuite : il est à OExplore.
        let (w2, _) = travail_dans(&Emplacement::Executable, Some(defaut.clone()), &systeme, "oexplore-ouverts", &sans_garde).unwrap();
        assert_eq!(w2.parent(), Some(defaut.as_path()));
        assert!(std::fs::read_dir(&systeme).unwrap().next().is_none(), "rien dans le dossier temporaire du système");
        // Fermeture : laissé tant qu'il contient quelque chose, retiré une fois vide.
        std::fs::remove_dir(&w).unwrap();
        assert!(CREES.lock().unwrap().contains(&defaut));
        CREES.lock().unwrap().retain(|d| d == &defaut);
        nettoyer();
        assert!(defaut.is_dir(), "{} contient encore un dossier de travail", defaut.display());
        std::fs::remove_dir(&w2).unwrap();
        CREES.lock().unwrap().push(defaut.clone());
        nettoyer();
        assert!(!defaut.exists());
        let _ = std::fs::remove_dir_all(&racine);
    }

    /// Dossier d'OExplore inutilisable (introuvable, fichier à la place,
    /// refus de la garde) : le dossier temporaire du système le remplace, et
    /// la raison est rendue. Un refus de la garde là aussi : rien n'est créé.
    #[test]
    fn remplace_par_le_dossier_du_systeme() {
        let racine = essai("remplace");
        let systeme = sous(&racine, "systeme");
        let absent = racine.join("absent").join(NOM_DEFAUT);
        let (w, retenu) = travail_dans(&Emplacement::Executable, Some(absent.clone()), &systeme, "oexplore-index-0", &sans_garde).unwrap();
        assert_eq!(w.parent(), Some(systeme.as_path()));
        assert!(retenu.remplace.as_deref().is_some_and(|r| r.contains("impossible à créer")), "{retenu:?}");
        assert!(!absent.exists());
        let fichier = racine.join(NOM_DEFAUT);
        std::fs::write(&fichier, b"").unwrap();
        let (_, retenu) = travail_dans(&Emplacement::Executable, Some(fichier.clone()), &systeme, "oexplore-index-0", &sans_garde).unwrap();
        assert!(retenu.remplace.as_deref().is_some_and(|r| r.contains("n'est pas un dossier")), "{retenu:?}");
        let (_, retenu) = travail_dans(&Emplacement::Executable, None, &systeme, "oexplore-index-0", &sans_garde).unwrap();
        assert_eq!(retenu.remplace.as_deref(), Some("dossier d'OExplore inconnu"));
        let outils = sous(&racine, "outils");
        let defaut = outils.join(NOM_DEFAUT);
        let garde = |p: &Path| p.starts_with(&outils).then(|| "dossier examiné".to_string());
        let (w, retenu) = travail_dans(&Emplacement::Executable, Some(defaut.clone()), &systeme, "oexplore-index-0", &garde).unwrap();
        assert_eq!(w.parent(), Some(systeme.as_path()));
        assert!(retenu.remplace.as_deref().is_some_and(|r| r.contains("garde") && r.contains("dossier examiné")), "{retenu:?}");
        assert!(!defaut.exists(), "la garde est consultée avant toute création");
        let partout = |_: &Path| Some("disque examiné".to_string());
        let avant = std::fs::read_dir(&systeme).unwrap().count();
        assert_eq!(travail_dans(&Emplacement::Executable, Some(defaut.clone()), &systeme, "x", &partout).unwrap_err(), Refus::Garde("disque examiné".into()));
        assert_eq!(std::fs::read_dir(&systeme).unwrap().count(), avant);
        assert!(!defaut.exists());
        let _ = std::fs::remove_dir_all(&racine);
    }

    /// Un dossier choisi n'est jamais remplacé ni créé : introuvable (support
    /// débranché), le traitement n'est pas lancé, et rien n'est écrit ailleurs.
    #[test]
    fn dossier_choisi_jamais_remplace() {
        let racine = essai("choisi");
        let systeme = sous(&racine, "systeme");
        let cle = sous(&racine, "cle");
        let (w, retenu) = travail_dans(&Emplacement::Dossier(cle.clone()), None, &systeme, "oexplore-ouverts", &sans_garde).unwrap();
        assert_eq!((w.parent(), retenu.remplace), (Some(cle.as_path()), None));
        let debranchee = racine.join("debranchee");
        match travail_dans(&Emplacement::Dossier(debranchee.clone()), None, &systeme, "oexplore-ouverts", &sans_garde) {
            Err(Refus::Echec(e)) => assert!(e.contains("introuvable"), "{e}"),
            autre => panic!("{autre:?}"),
        }
        assert!(!debranchee.exists());
        assert!(std::fs::read_dir(&systeme).unwrap().next().is_none());
        let garde = |p: &Path| (p == cle).then(|| "dossier examiné".to_string());
        assert_eq!(travail_dans(&Emplacement::Dossier(cle.clone()), None, &systeme, "x", &garde).unwrap_err(), Refus::Garde("dossier examiné".into()));
        let (w, _) = travail_dans(&Emplacement::Systeme, None, &systeme, "oexplore-index-0", &sans_garde).unwrap();
        assert_eq!(w.parent(), Some(systeme.as_path()));
        let _ = std::fs::remove_dir_all(&racine);
    }

    /// Sous Unix, un dossier qu'un autre compte peut défaire n'est pas
    /// employé ; un lien posé au nom du dossier par défaut n'est pas suivi.
    #[cfg(unix)]
    #[test]
    fn dossier_que_d_autres_peuvent_defaire() {
        use std::os::unix::fs::PermissionsExt;
        let surs = [1000, 0];
        assert!(reserve_a(1000, 0o40700, &surs, 0o022).is_ok());
        assert!(reserve_a(0, 0o41777, &surs, 0o022).is_ok(), "/tmp");
        assert!(reserve_a(0, 0o40755, &[0, 0], 0o022).is_ok());
        assert!(reserve_a(1001, 0o40700, &surs, 0o022).unwrap_err().contains("autre compte"));
        assert!(reserve_a(1001, 0o40700, &[0, 0], 0o022).is_err(), "root n'emploie pas le dossier d'un utilisateur quelconque");
        assert!(reserve_a(1001, 0o40700, &[0, 0, 1001], 0o022).is_ok(), "celui qui a appelé sudo");
        assert!(reserve_a(1000, 0o40775, &surs, 0o022).unwrap_err().contains("775"));
        assert!(reserve_a(1000, 0o40757, &surs, 0o022).is_err());
        // Dossier qui le contient : ouvert au groupe, toléré (/Applications sous macOS).
        assert!(reserve_a(0, 0o40775, &surs, 0o002).is_ok());
        assert!(reserve_a(0, 0o40777, &surs, 0o002).is_err());
        let racine = essai("ouvert");
        let systeme = sous(&racine, "systeme");
        let ouvert = sous(&racine, "ouvert");
        std::fs::set_permissions(&ouvert, std::fs::Permissions::from_mode(0o777)).unwrap();
        match travail_dans(&Emplacement::Dossier(ouvert.clone()), None, &systeme, "x", &sans_garde) {
            Err(Refus::Echec(e)) => assert!(e.contains("ouvert en écriture"), "{e}"),
            autre => panic!("{autre:?}"),
        }
        assert!(std::fs::read_dir(&ouvert).unwrap().next().is_none());
        // Privé, mais dans un dossier ouvert à tous : un autre compte pourrait le renommer.
        let cle = sous(&ouvert, "cle");
        match travail_dans(&Emplacement::Dossier(cle.clone()), None, &systeme, "x", &sans_garde) {
            Err(Refus::Echec(e)) => assert!(e.contains("est dans") && e.contains("777"), "{e}"),
            autre => panic!("{autre:?}"),
        }
        // À effacement restreint, comme /tmp : employé.
        std::fs::set_permissions(&ouvert, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let (w, _) = travail_dans(&Emplacement::Dossier(cle.clone()), None, &systeme, "x", &sans_garde).unwrap();
        assert_eq!(w.parent(), Some(cle.as_path()));
        std::fs::remove_dir(&w).unwrap();
        std::fs::remove_dir(&cle).unwrap();
        std::fs::set_permissions(&ouvert, std::fs::Permissions::from_mode(0o777)).unwrap();
        let outils = sous(&racine, "outils");
        let defaut = outils.join(NOM_DEFAUT);
        std::os::unix::fs::symlink(&ouvert, &defaut).unwrap();
        let (w, retenu) = travail_dans(&Emplacement::Executable, Some(defaut.clone()), &systeme, "x", &sans_garde).unwrap();
        assert_eq!(w.parent(), Some(systeme.as_path()));
        assert!(retenu.remplace.as_deref().is_some_and(|r| r.contains("lien symbolique")), "{retenu:?}");
        assert!(std::fs::read_dir(&ouvert).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&racine);
    }
}

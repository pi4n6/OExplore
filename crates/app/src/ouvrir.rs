//! « Ouvrir avec le logiciel par défaut » : le fichier est copié hors de la
//! preuve, dans un dossier de travail propre à la session (dans le dossier
//! des fichiers temporaires, à côté d'OExplore par défaut : voir `prive`), en
//! lecture seule,
//! puis confié au système, qui l'ouvre avec le logiciel associé à son
//! extension. La preuve n'est pas touchée ; le chemin de la copie et son
//! SHA-256 sont notés au journal de la session. Les copies sont effacées à la
//! fermeture d'OExplore.
//!
//! Le logiciel ouvert n'est pas confiné comme les décodeurs d'OExplore (voir
//! `sandbox`) : c'est celui de l'utilisateur, avec ses droits. Un programme,
//! un script ou un installateur serait lancé : OExplore demande d'abord
//! confirmation (`risky`). La copie n'est jamais exécutable (Unix), et sous
//! Windows elle porte la marque « venu d'Internet » (Mark of the Web) : Office
//! l'ouvre en mode protégé, macros bloquées, et SmartScreen prévient avant de
//! lancer un programme.

use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use oexplore_engine::hash::{self, Hashes};
use oexplore_engine::Evidence;

use crate::jobs::{Bus, Key, Msg};

/// Infobulle du menu contextuel et du bouton du panneau Propriétés.
pub fn tip() -> &'static str {
    tr!("Copie le fichier hors de la preuve, en lecture seule, dans un dossier temporaire effacé à la fermeture d'OExplore, \
                       et l'ouvre avec le logiciel que le système associe à son extension. Noté au journal de la session. \
                       Un document ouvert peut joindre Internet (image distante, pixel de suivi, modèle en ligne) et prévenir son auteur : \
                       sur un poste relié au réseau, l'examen peut être repéré.", "Copies the file out of the evidence, read-only, into a temporary folder erased when OExplore closes, and opens it with the application the system associates with its extension. Noted in the session log. An opened document can reach the Internet (remote image, tracking pixel, online template) and warn its author: on a networked computer, the examination may be detected.")
}

/// Extensions qu'un système lance, installe, monte ou exécute au lieu de les
/// afficher : programmes, scripts, raccourcis, installateurs, images disque,
/// fichiers de registre ou de configuration… et documents actifs, dont le
/// logiciel exécute le code ou suit les liens (pages web, images SVG, carnets
/// OneNote, requêtes Excel, certificats à installer). L'ouverture demande alors
/// confirmation.
const RISKY: &[&str] = &[
    // Windows : programmes, scripts, raccourcis, installateurs, compléments.
    "exe", "com", "scr", "pif", "cpl", "msi", "msp", "mst", "msc", "bat", "cmd", "ps1", "psm1", "vb", "vbs", "vbe", "js", "jse", "ws", "wsf", "wsh", "wsc", "sct",
    "hta", "lnk", "url", "website", "scf", "shb", "shs", "reg", "inf", "jar", "jnlp", "appref-ms", "application", "gadget", "msix", "msixbundle", "appx",
    "appxbundle", "appinstaller", "ppkg", "xll", "xla", "xlam", "library-ms", "search-ms", "searchconnector-ms", "settingcontent-ms", "diagcab", "chm", "hlp",
    "mde", "mda", "accde", "ade", "adp", "rdp", "theme", "themepack", "iso", "img", "vhd", "vhdx", "xbap", "ps1xml", "psd1", "psc1", "msh", "msh1", "msh2",
    "mshxml", "msh1xml", "msh2xml",
    // Windows : documents actifs (code, requêtes, liens suivis) et certificats à installer.
    "one", "onepkg", "iqy", "slk", "cer", "crt", "der", "p7b", "p7c",
    // Documents actifs partout : pages web et images vectorielles (script, ressources distantes).
    "html", "htm", "xhtml", "xht", "shtml", "mht", "mhtml", "svg", "svgz",
    // Langages de script associés à leur interpréteur.
    "py", "pyw", "pyc", "pyo", "pyz", "pl", "rb",
    // macOS.
    "app", "command", "tool", "pkg", "mpkg", "dmg", "sparseimage", "sparsebundle", "terminal", "workflow", "action", "scpt", "scptd", "applescript", "osax",
    "prefpane", "kext", "mobileconfig", "webloc", "inetloc", "fileloc",
    // Linux et autres Unix.
    "sh", "bash", "zsh", "csh", "ksh", "fish", "run", "bin", "appimage", "desktop", "deb", "rpm", "flatpak", "flatpakref", "snap",
    // Partage pair à pair : le client associé se mettrait à télécharger et à partager (voir `pair_a_pair`).
    "torrent", "emulecollection", "magnet", "ed2k",
];

/// Extensions qu'un logiciel de partage (BitTorrent, eMule) prend en charge :
/// ouvert, le fichier serait mis en téléchargement et en partage.
const PAIR_A_PAIR: &[&str] = &["torrent", "emulecollection", "magnet", "ed2k"];

/// Vrai si ouvrir ce fichier le confierait à un logiciel de partage pair à pair.
pub fn pair_a_pair(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']);
    name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && PAIR_A_PAIR.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Vrai si le système lancerait, installerait ou monterait ce fichier plutôt
/// que de l'afficher, d'après l'extension de `name` (le nom de la copie :
/// points et espaces finaux retirés, comme le fait Windows).
pub fn risky(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']);
    name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && RISKY.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Nom de la copie : celui du fichier, rendu sûr pour le système du poste.
pub fn copy_name(name: &str) -> String {
    crate::jobs::safe_name(name)
}

/// Dossiers des copies de la session, avec l'emplacement réglé quand chacun
/// a été créé ; le dernier sert tant que le réglage ne change pas.
static RACINES: Mutex<Vec<(crate::prive::Emplacement, PathBuf)>> = Mutex::new(Vec::new());

/// Dossier des copies, dans le dossier des fichiers temporaires réglé (à côté
/// d'OExplore par défaut) : privé, sous un nom imprévisible, jamais repris
/// s'il existe déjà (voir `prive`). Un autre compte du poste ne peut ni y
/// lire les copies, ni en substituer une avant que le logiciel ne l'ouvre.
/// Créé à la première ouverture, et de nouveau si le réglage change. La garde
/// est consultée à chaque fois : `Err(None)`, elle a refusé et l'a dit ;
/// `Err(Some(phrase))`, pourquoi le dossier manque.
pub fn root(bus: &Bus) -> Result<PathBuf, Option<String>> {
    let regle = crate::prive::regle();
    let mut r = RACINES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, p)) = r.last().filter(|(e, _)| *e == regle) {
        return if crate::garde::allow(bus, p) { Ok(p.clone()) } else { Err(None) };
    }
    let p = crate::prive::dossier(bus, "oexplore-ouverts")?;
    r.push((regle, p.clone()));
    Ok(p)
}

/// Numéro du prochain sous-dossier : chaque copie a le sien, et garde ainsi
/// le nom du fichier, que le logiciel ouvert affiche.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// Copie le fichier `key` dans un sous-dossier neuf de `root` (qui doit
/// exister), en lecture seule ; rend son chemin et ses empreintes. Rien n'est
/// écrasé ; une copie qui échoue en route ne laisse rien.
pub fn copy(ev: &Evidence, key: Key, root: &Path) -> Result<(PathBuf, Hashes), String> {
    let vol = ev.volumes.get(key.0 as usize).ok_or(tr!("partition introuvable", "partition not found"))?;
    let node = vol.catalog.nodes.get(key.1 as usize).ok_or(tr!("élément introuvable", "item not found"))?;
    if node.is_dir {
        return Err(tr!("c'est un dossier", "it is a folder").into());
    }
    let dir = loop {
        let dir = root.join(NEXT.fetch_add(1, Ordering::Relaxed).to_string());
        match std::fs::create_dir(hash::long_path(&dir)) {
            Ok(()) => break dir,
            // Laissé par une session précédente au même numéro de processus.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(trf!("dossier temporaire {} impossible à créer ({e})", "cannot create temporary folder {} ({e})", dir.display())),
        }
    };
    let path = dir.join(copy_name(&node.name));
    let hashes = catch_unwind(AssertUnwindSafe(|| hash::export_node(vol, key.1, &path)))
        .unwrap_or_else(|_| Err(io::Error::other(tr!("structure incohérente pendant la lecture", "inconsistent structure during reading"))))
        .map_err(|e| trf!("copie impossible ({e})", "cannot copy ({e})"))?;
    mark_of_the_web(&path);
    let long = hash::long_path(&path);
    if let Ok(meta) = std::fs::metadata(&long) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = std::fs::set_permissions(&long, perms);
    }
    Ok((path, hashes))
}

/// Copie le fichier et le confie au système, en tâche de fond : un gros
/// fichier ne fige pas l'interface. Le journal de la session note la copie
/// (chemin, SHA-256, complétude) ; un échec, ou le refus du système, y est
/// noté et le fait apparaître.
pub fn spawn(bus: Bus, ev: Arc<Evidence>, key: Key) {
    std::thread::spawn(move || {
        oexplore_engine::limits::background_thread();
        let what = ev.volumes.get(key.0 as usize).filter(|v| (key.1 as usize) < v.catalog.nodes.len()).map_or_else(String::new, |v| crate::jobs::place_of(v, key.1));
        // La copie va sur le disque du poste : jamais sur le support examiné.
        // La garde est consultée avant de créer quoi que ce soit.
        let root = match root(&bus) {
            Ok(r) => r,
            Err(None) => return,
            Err(Some(e)) => {
                bus.send(Msg::Notice(trf!("Ouverture de {what} avec le logiciel par défaut impossible : {e}.", "Cannot open {what} with the default application: {e}.")));
                return;
            }
        };
        match copy(&ev, key, &root) {
            Err(e) => bus.send(Msg::Notice(trf!("Ouverture de {what} avec le logiciel par défaut impossible : {e}.", "Cannot open {what} with the default application: {e}."))),
            Ok((path, h)) => {
                let incomplete = if h.complete() { String::new() } else { trf!(" ; copie INCOMPLÈTE, {} octet(s) illisibles remplacés par des zéros", "; INCOMPLETE copy, {} unreadable byte(s) replaced by zeros", h.missing) };
                // Au journal, sans le faire apparaître : seul un échec le montre.
                bus.send(Msg::Log(trf!(
                    "Ouverture avec le logiciel par défaut : {what}, copié en lecture seule vers {} (SHA-256 {}{incomplete}).", "Opening with the default application: {what}, copied read-only to {} (SHA-256 {}{incomplete}).",
                    path.display(),
                    h.sha256
                )));
                if let Err(e) = launch(&path) {
                    bus.send(Msg::Notice(trf!("Le système n'a pas ouvert {} : {e}.", "The system did not open {}: {e}.", path.display())));
                }
            }
        }
    });
}

/// Efface les copies de la session, à la fermeture d'OExplore. Sous Windows,
/// une copie encore ouverte par un logiciel reste, avec son dossier : elle
/// s'efface ensuite à la main, dans le dossier des fichiers temporaires.
pub fn cleanup() {
    let racines = std::mem::take(&mut *RACINES.lock().unwrap_or_else(|e| e.into_inner()));
    for (_, root) in racines {
        clear_read_only(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// Sous Windows, un fichier en lecture seule ne s'efface pas : l'attribut est
/// levé d'abord. Ailleurs, l'effacement ne dépend que du dossier.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_read_only(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            clear_read_only(&path);
        } else if let Ok(meta) = std::fs::metadata(&path) {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&path, perms);
        }
    }
}

#[cfg(not(windows))]
fn clear_read_only(_dir: &Path) {}

/// Marque « venu d'Internet » (zone 3) dans le flux Zone.Identifier : Office
/// ouvre alors le document en mode protégé, macros bloquées, et SmartScreen
/// prévient avant de lancer un programme. Sans effet hors de NTFS.
#[cfg(windows)]
fn mark_of_the_web(path: &Path) {
    let mut stream = hash::long_path(path).into_os_string();
    stream.push(":Zone.Identifier");
    let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(windows))]
fn mark_of_the_web(_path: &Path) {}

/// Confie le fichier au shell de Windows, comme un double-clic dans
/// l'Explorateur : verbe par défaut du type de fichier.
#[cfg(windows)]
fn launch(path: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(hwnd: *mut c_void, operation: *const u16, file: *const u16, parameters: *const u16, directory: *const u16, show: i32) -> isize;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const SW_SHOWNORMAL: i32 = 1;
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>();
    let file = wide(path);
    let dir = wide(path.parent().unwrap_or(path));
    // SAFETY : chaînes UTF-16 terminées par un zéro, vivantes pendant l'appel ;
    // les pointeurs nuls sont permis (pas de fenêtre parente, verbe par défaut,
    // aucun paramètre). COM est initialisé pour ce fil, comme le demande
    // ShellExecute ; le fil s'arrête ensuite.
    let code = unsafe {
        CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        ShellExecuteW(std::ptr::null_mut(), std::ptr::null(), file.as_ptr(), std::ptr::null(), dir.as_ptr(), SW_SHOWNORMAL)
    };
    match code {
        c if c > 32 => Ok(()),
        31 => Err(tr!("aucun logiciel n'est associé à ce type de fichier", "no application is associated with this file type").into()),
        2 | 3 => Err(tr!("copie introuvable", "copy not found").into()),
        5 => Err(tr!("accès refusé", "access denied").into()),
        8 => Err(tr!("mémoire insuffisante", "insufficient memory").into()),
        c => Err(trf!("refus du système (code {c})", "refused by the system (code {c})")),
    }
}

#[cfg(target_os = "macos")]
fn launch(path: &Path) -> Result<(), String> {
    run(std::process::Command::new("/usr/bin/open").arg(path), "open")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn launch(path: &Path) -> Result<(), String> {
    run(std::process::Command::new("xdg-open").arg(path), "xdg-open")
}

#[cfg(not(any(windows, unix)))]
fn launch(_path: &Path) -> Result<(), String> {
    Err(tr!("système non pris en charge", "unsupported system").into())
}

/// Lance l'outil du système qui ouvre les fichiers et attend sa réponse : il
/// rend la main une fois le logiciel lancé (ou, selon le bureau, une fois le
/// logiciel refermé ; le fil de fond attend sans gêner l'interface).
#[cfg(unix)]
fn run(cmd: &mut std::process::Command, tool: &str) -> Result<(), String> {
    use std::process::Stdio;
    let status = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| if e.kind() == io::ErrorKind::NotFound { trf!("{tool} introuvable, rien pour confier le fichier au système", "{tool} not found, nothing to hand the file to the system") } else { trf!("{tool} : {e}", "{tool}: {e}") })?;
    match status.code() {
        Some(0) => Ok(()),
        // Codes de xdg-open ; open (macOS) rend 1 quand aucun logiciel ne convient.
        Some(3) if tool == "xdg-open" => Err(tr!("aucun logiciel trouvé pour ce type de fichier (xdg-open)", "no application found for this file type (xdg-open)").into()),
        Some(4) if tool == "xdg-open" => Err(tr!("le logiciel associé n'a pas pu être lancé (xdg-open)", "the associated application could not be launched (xdg-open)").into()),
        Some(1) if tool == "open" => Err(tr!("aucun logiciel ne sait ouvrir ce type de fichier (open)", "no application can open this file type (open)").into()),
        Some(c) => Err(trf!("{tool} a échoué (code {c})", "{tool} failed (code {c})")),
        None => Err(trf!("{tool} interrompu", "{tool} interrupted")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tab::tests::evidence_of;
    use oexplore_engine::catalog::{Catalog, DataLoc, Node, Run, Status, ROOT};

    #[test]
    fn programmes_et_scripts_reperes() {
        for name in ["setup.EXE", "facture.pdf.exe", "lanceur.lnk", "a.ps1", "photo.jpg.exe. ", "x.desktop", "Installer.pkg", "clé.reg", "disque.iso", "s.sh"] {
            assert!(risky(name), "{name}");
        }
        // Documents actifs (audit de la quarante-cinquième passe, F11).
        for name in ["page.HTML", "archive.mht", "dessin.svg", "notes.one", "requete.iqy", "donnees.slk", "autorite.cer", "app.xbap", "profil.psd1"] {
            assert!(risky(name), "{name}");
        }
        // Partage pair à pair : un client se mettrait à télécharger et à partager.
        for name in ["linux.iso.torrent", "films.emulecollection", "lien.MAGNET"] {
            assert!(risky(name) && pair_a_pair(name), "{name}");
        }
        assert!(!pair_a_pair("setup.exe") && !pair_a_pair("known.met") && !pair_a_pair("film.avi.!ut"));
        // Documents et médias : ouverts sans question. Un nom sans extension, ou qui
        // n'est qu'une extension (« .exe »), n'annonce rien au système.
        for name in ["rapport.pdf", "photo.jpg", "notes.txt", "classeur.xlsm", "exe", ".exe", "archive.zip", "film.mp4", "README"] {
            assert!(!risky(name), "{name}");
        }
    }

    /// Ce que dit l'outil du système : absent, réussite, échec.
    #[cfg(unix)]
    #[test]
    fn reponses_de_l_outil_du_systeme() {
        use std::process::Command;
        let absent = run(&mut Command::new("oexplore-outil-qui-n-existe-pas"), "xdg-open").unwrap_err();
        assert!(absent.contains("introuvable"), "{absent}");
        assert_eq!(run(&mut Command::new("true"), "xdg-open"), Ok(()));
        assert_eq!(run(Command::new("sh").args(["-c", "exit 3"]), "xdg-open"), Err("aucun logiciel trouvé pour ce type de fichier (xdg-open)".into()));
        assert_eq!(run(&mut Command::new("false"), "open"), Err("aucun logiciel ne sait ouvrir ce type de fichier (open)".into()));
    }

    #[test]
    fn copie_en_lecture_seule_sans_ecraser() {
        // Un fichier de 5 octets, en tête de l'image d'essai (des zéros).
        let mut cat = Catalog::new();
        let mut n = Node::dir(ROOT, "rapport final.txt", Status::Allocated);
        n.is_dir = false;
        n.size = 5;
        n.data = DataLoc::Runs(Arc::from(vec![Run { offset: 0, len: 5, sparse: false }]));
        let id = cat.add(n);
        let dir = cat.add(Node::dir(ROOT, "Dossier", Status::Allocated));
        cat.finish();
        let ev = evidence_of(cat);
        let root = std::env::temp_dir().join(format!("oexplore-ouvrir-essai-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(copy(&ev, (0, id), &root).is_err(), "le dossier des copies n'est jamais créé ici : `root` le crée privé");
        crate::prive::creer(&root).expect("dossier des copies");
        let (a, h) = copy(&ev, (0, id), &root).expect("copie");
        let (b, _) = copy(&ev, (0, id), &root).expect("deuxième copie");
        // Chaque copie dans son dossier, sous le nom du fichier.
        assert_ne!(a, b);
        assert_eq!((a.file_name(), b.file_name()), (Some("rapport final.txt".as_ref()), Some("rapport final.txt".as_ref())));
        assert_eq!(std::fs::read(&a).expect("lecture"), vec![0u8; 5]);
        assert!(h.complete());
        assert!(std::fs::metadata(&a).expect("métadonnées").permissions().readonly());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a).expect("métadonnées").permissions().mode() & 0o333, 0, "ni écriture ni exécution");
        }
        assert!(copy(&ev, (0, dir), &root).is_err());
        assert!(copy(&ev, (0, 999), &root).is_err());
        #[cfg(windows)]
        clear_read_only(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}

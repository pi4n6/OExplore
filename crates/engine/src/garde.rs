//! Garde du support examiné : rien de ce qu'OExplore écrit (exports, affaire,
//! rapport, listes, pièces jointes, fichiers carvés) ne doit aller sur la
//! preuve. Commune à l'application et aux outils en ligne de commande
//! (`oexplore-cli export`, `oexplore-carve`).
//!
//! Une image n'est jamais ouverte en écriture : écrire à côté d'elle ne la
//! change pas. Mais un dossier lu en mode logique ou un périphérique lu en
//! direct sont la preuve elle-même : y créer un fichier l'altère (nouvelles
//! entrées de dossier, clusters écrasés dans l'espace non alloué, dates
//! modifiées). Toute destination est donc vérifiée avant l'écriture :
//!
//! - dans le dossier examiné (mode logique), ou sur un volume du périphérique
//!   lu en direct : refusée ;
//! - sur une autre partition, ou un autre volume, du disque physique qui porte
//!   le périphérique lu en direct : refusée aussi (le support saisi est le
//!   disque entier) ;
//! - périphérique lu en direct, sans pouvoir vérifier que la destination est
//!   ailleurs : refusée aussi (le doute profite à la preuve) ;
//! - sur le même volume que le dossier examiné, hors de lui : les fichiers
//!   examinés ne sont pas touchés, mais le volume l'est ; permise, à noter ;
//! - mode logique, invérifiable : permise, à noter ;
//! - pour une image : refusée sur chacun des fichiers de la preuve (segments
//!   `.002`, `.E02`, extents d'un VMDK…) et dans un dossier de preuve (AFF4
//!   en dossier).
//!
//! La destination est suivie jusqu'à ce qu'elle désigne vraiment : un lien
//! symbolique vers un fichier de la preuve est refusé comme le fichier lui-même.
//! Un lien physique aussi : c'est le même fichier sous un autre nom, reconnu à
//! son volume et à son numéro. En mode logique, un fichier du même volume qui
//! porte plusieurs noms est refusé : l'un d'eux peut être dans le dossier examiné.

use std::path::{Path, PathBuf};

use crate::source::ImageFormat;
use crate::Evidence;

/// Ce qui suffit de la preuve ouverte pour garder ses abords.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guarded {
    pub format: ImageFormat,
    /// Fichier image, dossier lu en mode logique, ou périphérique lu en direct.
    pub path: PathBuf,
    /// Tous les fichiers de la preuve : segments, extents… (`path` compris).
    pub files: Vec<PathBuf>,
}

impl Guarded {
    pub fn new(format: ImageFormat, path: &Path) -> Guarded {
        Guarded { format, path: path.to_path_buf(), files: crate::source::evidence_files(path, format) }
    }

    pub fn of(ev: &Evidence) -> Guarded {
        Guarded::new(ev.format, &ev.path)
    }
}

/// Ce que dit la garde d'une destination.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Hors du support examiné.
    Clear,
    /// Sur le même volume que le dossier examiné, hors de lui.
    SameVolume,
    /// Invérifiable : pourquoi.
    Unchecked(String),
    /// Sur la preuve, ou peut-être sur elle : pourquoi l'écriture est refusée.
    Refused(String),
}

/// Ce que désigne vraiment `dest` (fichier à créer, ou dossier où écrire) :
/// le dossier qui recevra l'écriture, et le fichier visé s'il existe déjà,
/// liens symboliques suivis.
enum Target {
    /// (dossier canonique, fichier canonique s'il existe).
    Found(PathBuf, Option<PathBuf>),
    Problem(Verdict),
}

fn resolve(dest: &Path) -> Target {
    // La destination existe (fichier, dossier, ou lien) : ce qu'elle désigne.
    if std::fs::symlink_metadata(dest).is_ok() {
        return match std::fs::canonicalize(dest) {
            Ok(real) if real.is_dir() => Target::Found(real, None),
            Ok(real) => match real.parent() {
                Some(parent) => Target::Found(parent.to_path_buf(), Some(real)),
                None => Target::Problem(Verdict::Unchecked(tr!("dossier de destination introuvable", "destination folder not found").into())),
            },
            // Lien sans cible : l'écriture créerait un fichier là où il pointe, qu'on ne peut pas vérifier.
            Err(_) => Target::Problem(Verdict::Refused(trf!(
                "{} est un lien symbolique dont la cible n'existe pas : y écrire créerait un fichier à un endroit invérifiable. Choisissez un autre nom.", "{} is a symbolic link whose target does not exist: writing there would create a file at an unverifiable location. Choose another name.",
                dest.display()
            ))),
        };
    }
    // À créer : son plus proche ancêtre existant (un dossier d'export à créer).
    let Some(dir) = dest.ancestors().skip(1).find(|p| p.is_dir()) else {
        return Target::Problem(Verdict::Unchecked(tr!("dossier de destination introuvable", "destination folder not found").into()));
    };
    match std::fs::canonicalize(dir) {
        Ok(dir) => Target::Found(dir, None),
        Err(_) => Target::Problem(Verdict::Unchecked(tr!("dossier de destination inaccessible", "destination folder inaccessible").into())),
    }
}

/// Le verdict de la garde pour `dest`, sans rien écrire.
pub fn check(guarded: &Guarded, dest: &Path) -> Verdict {
    let (dir, file) = match resolve(dest) {
        Target::Found(dir, file) => (dir, file),
        Target::Problem(v) => {
            // Lecture directe : le doute profite à la preuve.
            return match (v, guarded.format) {
                (Verdict::Unchecked(why), ImageFormat::Device) => refused_unchecked(guarded, dest, &why),
                (v, _) => v,
            };
        }
    };
    match guarded.format {
        ImageFormat::Logical => {
            let Ok(root) = std::fs::canonicalize(&guarded.path) else {
                return Verdict::Unchecked(tr!("dossier examiné inaccessible", "examined folder inaccessible").into());
            };
            let shared = file.as_ref().is_some_and(|f| identity(f).is_some_and(|i| i.names > 1));
            if dir.starts_with(&root) || file.as_ref().is_some_and(|f| f.starts_with(&root)) {
                Verdict::Refused(trf!(
                    "{} est dans le dossier examiné ({}). Y écrire modifierait la preuve : choisissez une destination sur un autre support.", "{} is in the examined folder ({}). Writing there would modify the evidence: choose a destination on another medium.",
                    dest.display(),
                    root.display()
                ))
            } else if shared && same_volume(&dir, &root) {
                Verdict::Refused(other_names(dest))
            } else if same_volume(&dir, &root) {
                Verdict::SameVolume
            } else {
                Verdict::Clear
            }
        }
        ImageFormat::Device => match crate::device::carries(&guarded.path, &dir) {
            Some(true) => Verdict::Refused(trf!(
                "{} est sur le périphérique examiné ({}). Y écrire modifierait la preuve : choisissez une destination sur un autre support.", "{} is on the examined device ({}). Writing there would modify the evidence: choose a destination on another medium.",
                dest.display(),
                guarded.path.display()
            )),
            // Pas sur le périphérique : encore faut-il qu'il ne soit pas sur le même disque physique.
            Some(false) => match crate::device::shares_disk(&guarded.path, &dir) {
                Some(false) => Verdict::Clear,
                Some(true) => Verdict::Refused(trf!(
                    "{} est sur le disque physique qui porte le périphérique examiné ({}), dans une autre partition ou un autre volume. \
                     Y écrire ne touche pas les données examinées, mais modifie le support saisi : choisissez une destination sur un autre disque.", "{} is on the physical disk holding the examined device ({}), in another partition or volume. Writing there does not touch the examined data, but modifies the seized medium: choose a destination on another disk.",
                    dest.display(),
                    guarded.path.display()
                )),
                None => refused_unchecked(guarded, dest, &trf!("impossible de savoir si {} est sur le disque qui porte {}", "cannot tell whether {} is on the disk holding {}", dir.display(), guarded.path.display())),
            },
            None => refused_unchecked(guarded, dest, &trf!("impossible de savoir si {} est sur {}", "cannot tell whether {} is on {}", dir.display(), guarded.path.display())),
        },
        // Image : jamais ouverte en écriture. Ses fichiers et un dossier de preuve
        // (AFF4 en dossier) sont à protéger.
        _ => {
            let same = file.as_ref().and_then(|f| identity(f));
            let target = file.unwrap_or_else(|| match dest.file_name() {
                Some(name) if !dest.is_dir() => dir.join(name),
                _ => dir.clone(),
            });
            for f in &guarded.files {
                let Ok(evidence) = std::fs::canonicalize(f) else { continue };
                if target == evidence || (evidence.is_dir() && (dir.starts_with(&evidence) || target.starts_with(&evidence))) {
                    return Verdict::Refused(trf!(
                        "{} est un fichier de la preuve ({}), ou se trouve dedans : choisissez une autre destination.", "{} is a file of the evidence ({}), or is inside it: choose another destination.",
                        dest.display(),
                        evidence.display()
                    ));
                }
                let Some(mine) = same.filter(|i| i.names > 1) else { continue };
                if evidence.is_dir() {
                    // Dossier de preuve : l'un des noms du fichier peut y être.
                    if same_volume(&dir, &evidence) {
                        return Verdict::Refused(other_names(dest));
                    }
                } else if identity(&evidence).is_some_and(|i| (i.volume, i.file) == (mine.volume, mine.file)) {
                    return Verdict::Refused(trf!(
                        "{} est un lien physique vers un fichier de la preuve ({}) : c'est le même fichier sous un autre nom. Choisissez une autre destination.", "{} is a hard link to a file of the evidence ({}): it is the same file under another name. Choose another destination.",
                        dest.display(),
                        evidence.display()
                    ));
                }
            }
            Verdict::Clear
        }
    }
}

fn refused_unchecked(guarded: &Guarded, dest: &Path, why: &str) -> Verdict {
    Verdict::Refused(trf!(
        "{} : {why}. Le périphérique {} est lu en direct : une écriture dessus modifierait la preuve, et le doute lui profite. \
         Choisissez une destination sur un autre support, dont l'emplacement se vérifie (disque local ou amovible à système de fichiers ordinaire).", "{}: {why}. Device {} is read directly: a write on it would modify the evidence, and it gets the benefit of the doubt. Choose a destination on another medium, whose location can be verified (local or removable disk with an ordinary file system).",
        dest.display(),
        guarded.path.display()
    ))
}

fn other_names(dest: &Path) -> String {
    trf!(
        "{} a plusieurs noms sur ce volume (liens physiques), et l'un d'eux peut être dans la preuve : choisissez une autre destination.", "{} has several names on this volume (hard links), and one of them may be in the evidence: choose another destination.",
        dest.display()
    )
}

/// Ce qui désigne un fichier, quel que soit son nom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    volume: u64,
    file: u64,
    /// Nombre de noms (liens physiques).
    names: u64,
}

/// Identité d'un fichier existant ; `None` si le système ne la donne pas.
fn identity(path: &Path) -> Option<Identity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).ok()?;
        Some(Identity { volume: m.dev(), file: m.ino(), names: m.nlink() })
    }
    #[cfg(windows)]
    {
        windows_identity(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
fn windows_identity(path: &Path) -> Option<Identity> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    // `info` : `BY_HANDLE_FILE_INFORMATION`, en mots de 32 bits : attributs, trois
    // dates (deux mots chacune), numéro de série du volume, taille (fort, faible),
    // nombre de liens, numéro du fichier (fort, faible).
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut u32) -> i32;
    }
    // Aucun droit demandé (0) : lire l'identité n'ouvre pas le contenu.
    let f = std::fs::OpenOptions::new().access_mode(0).open(path).ok()?;
    let mut info = [0u32; 13];
    // SAFETY : poignée ouverte pendant tout l'appel, tampon de la taille de la structure (52 octets).
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), info.as_mut_ptr()) };
    (ok != 0).then(|| Identity { volume: info[7] as u64, names: info[10] as u64, file: (info[11] as u64) << 32 | info[12] as u64 })
}

/// Vrai si deux dossiers existants sont sur le même volume.
fn same_volume(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((std::fs::metadata(a), std::fs::metadata(b)), (Ok(x), Ok(y)) if x.dev() == y.dev())
    }
    #[cfg(windows)]
    {
        // Chemins canoniques : `\\?\C:\…` ; le préfixe désigne le volume.
        a.components().next() == b.components().next()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oexplore-garde-moteur-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Sous Windows, la forme canonique (`\\?\C:\…`) ne reconnaît ni « / »
        // ni « .. » : les chemins des essais, écrits avec « / », y deviendraient
        // des noms de fichiers. La garde rend canoniques les chemins qu'elle compare.
        if cfg!(windows) {
            d
        } else {
            std::fs::canonicalize(d).unwrap()
        }
    }

    fn guarded(format: ImageFormat, path: &Path) -> Guarded {
        Guarded::new(format, path)
    }

    #[test]
    fn mode_logique() {
        let d = dir("logique");
        let examined = d.join("preuve");
        std::fs::create_dir_all(examined.join("DCIM")).unwrap();
        std::fs::create_dir_all(d.join("exports")).unwrap();
        let g = guarded(ImageFormat::Logical, &examined);
        assert!(matches!(check(&g, &examined.join("rapport.html")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &examined.join("DCIM/nouveau/sous")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &d.join("exports/../preuve/x.csv")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("exports/rapport.html")), Verdict::SameVolume);
        std::fs::create_dir_all(d.join("preuve-bis")).unwrap();
        assert_eq!(check(&g, &d.join("preuve-bis/x.csv")), Verdict::SameVolume);
    }

    /// Point 5 de la revue : un lien symbolique, hors du dossier examiné, vers
    /// un fichier de ce dossier. Avant, le dossier parent du lien était seul
    /// vérifié, et l'écriture suivait le lien jusque dans la preuve.
    #[cfg(unix)]
    #[test]
    fn lien_symbolique_vers_la_preuve() {
        let d = dir("lien");
        let examined = d.join("preuve");
        std::fs::create_dir_all(&examined).unwrap();
        std::fs::write(examined.join("photo.jpg"), b"preuve").unwrap();
        std::fs::create_dir_all(d.join("exports")).unwrap();
        std::os::unix::fs::symlink(examined.join("photo.jpg"), d.join("exports/rapport.html")).unwrap();
        std::os::unix::fs::symlink(&examined, d.join("exports/dossier")).unwrap();
        std::os::unix::fs::symlink(d.join("nulle-part"), d.join("exports/casse.html")).unwrap();
        let g = guarded(ImageFormat::Logical, &examined);
        assert!(matches!(check(&g, &d.join("exports/rapport.html")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &d.join("exports/dossier/x.csv")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &d.join("exports/casse.html")), Verdict::Refused(_)));
        // Image : le lien vers l'image elle-même est refusé comme elle.
        let img = d.join("disque.dd");
        std::fs::write(&img, b"x").unwrap();
        std::os::unix::fs::symlink(&img, d.join("exports/lien.dd")).unwrap();
        let g = guarded(ImageFormat::Raw, &img);
        assert!(matches!(check(&g, &d.join("exports/lien.dd")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("exports/autre.csv")), Verdict::Clear);
    }

    /// Point 10 de la revue du 27 décembre : un lien physique vers un fichier de
    /// la preuve, dans un autre dossier et sous un autre nom.
    #[test]
    fn lien_physique_vers_la_preuve() {
        let d = dir("lien-physique");
        std::fs::create_dir_all(d.join("exports")).unwrap();
        std::fs::write(d.join("disque.001"), b"un").unwrap();
        std::fs::write(d.join("disque.002"), b"deux").unwrap();
        std::fs::write(d.join("exports/libre.csv"), b"x").unwrap();
        std::fs::hard_link(d.join("disque.002"), d.join("exports/liste.csv")).unwrap();
        std::fs::hard_link(d.join("exports/libre.csv"), d.join("exports/libre2.csv")).unwrap();
        let g = guarded(ImageFormat::Raw, &d.join("disque.001"));
        assert!(matches!(check(&g, &d.join("exports/liste.csv")), Verdict::Refused(r) if r.contains("lien physique")));
        assert_eq!(check(&g, &d.join("exports/libre.csv")), Verdict::Clear, "plusieurs noms, mais aucun dans la preuve");
        // Mode logique : rien ne dit où est l'autre nom.
        std::fs::create_dir_all(d.join("preuve")).unwrap();
        std::fs::write(d.join("preuve/photo.jpg"), b"photo").unwrap();
        std::fs::hard_link(d.join("preuve/photo.jpg"), d.join("exports/photo.csv")).unwrap();
        std::fs::write(d.join("exports/seul.csv"), b"x").unwrap();
        let g = guarded(ImageFormat::Logical, &d.join("preuve"));
        assert!(matches!(check(&g, &d.join("exports/photo.csv")), Verdict::Refused(r) if r.contains("plusieurs noms")));
        assert_eq!(check(&g, &d.join("exports/seul.csv")), Verdict::SameVolume);
    }

    /// Point 6 de la revue : tous les fichiers d'une preuve en plusieurs
    /// fichiers sont protégés, pas seulement celui qu'on a ouvert.
    #[test]
    fn tous_les_fichiers_de_la_preuve() {
        let d = dir("segments");
        for n in ["disque.001", "disque.002", "disque.003", "cas.E01", "cas.E02", "cas.EAA", "autre.E02"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        let g = guarded(ImageFormat::Raw, &d.join("disque.001"));
        assert_eq!(g.files.len(), 3);
        assert!(matches!(check(&g, &d.join("disque.003")), Verdict::Refused(_)));
        let g = guarded(ImageFormat::Ewf, &d.join("cas.E01"));
        assert_eq!(g.files.len(), 3, "{:?}", g.files);
        assert!(matches!(check(&g, &d.join("cas.E02")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &d.join("cas.EAA")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("autre.E02")), Verdict::Clear);
        assert_eq!(check(&g, &d.join("rapport.html")), Verdict::Clear);
        // VMDK à descripteur : ses extents.
        std::fs::write(d.join("vm.vmdk"), "# Disk DescriptorFile\ncreateType=\"monolithicFlat\"\nRW 8 FLAT \"vm-flat.vmdk\" 0\nddb.adapterType = \"ide\"\n").unwrap();
        std::fs::write(d.join("vm-flat.vmdk"), [0u8; 4096]).unwrap();
        let g = guarded(ImageFormat::Vmdk, &d.join("vm.vmdk"));
        assert!(matches!(check(&g, &d.join("vm-flat.vmdk")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("ide")), Verdict::Clear, "une valeur du descripteur n'est pas un fichier");
        // AFF4 en dossier : rien ne s'écrit dedans.
        let aff4 = d.join("conteneur");
        std::fs::create_dir_all(&aff4).unwrap();
        let g = guarded(ImageFormat::Aff4, &aff4);
        assert!(matches!(check(&g, &aff4.join("liste.csv")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("liste.csv")), Verdict::Clear);
        // AFF4 réparti : les autres volumes du dossier sont gardés aussi (audit
        // de la quarante-cinquième passe, F6).
        std::fs::write(d.join("disque.aff4"), b"PK").unwrap();
        std::fs::write(d.join("disque-2.AF4"), b"PK").unwrap();
        let g = guarded(ImageFormat::Aff4, &d.join("disque.aff4"));
        assert!(matches!(check(&g, &d.join("disque-2.AF4")), Verdict::Refused(_)));
        assert!(matches!(check(&g, &d.join("disque.aff4")), Verdict::Refused(_)));
        assert_eq!(check(&g, &d.join("disque-3.csv")), Verdict::Clear);
    }

    /// Lecture directe : un dossier du périphérique lu est refusé ; un
    /// périphérique dont l'emplacement ne se vérifie pas aussi.
    #[cfg(target_os = "linux")]
    #[test]
    fn peripherique() {
        let here = std::env::current_dir().unwrap();
        let other = guarded(ImageFormat::Device, Path::new("/dev/null"));
        if let Some(l) = crate::device::locate(&here).ok().filter(|l| l.device.exists()) {
            let g = guarded(ImageFormat::Device, &l.device);
            assert!(matches!(check(&g, &here.join("export")), Verdict::Refused(_)));
            // Un autre disque (périphérique boucle) : permis.
            let mine = std::fs::canonicalize(&l.device).ok();
            let loop_dev = (0..8).map(|i| PathBuf::from(format!("/dev/loop{i}"))).find(|p| {
                p.exists() && std::fs::canonicalize(p).ok() != mine && p.file_name().is_some_and(|n| Path::new("/sys/class/block").join(n).exists())
            });
            if let Some(o) = loop_dev {
                assert_eq!(check(&guarded(ImageFormat::Device, &o), &here.join("export")), Verdict::Clear);
            }
            // Un périphérique que le noyau ne range pas parmi les disques
            // (/dev/null) : son disque ne se retrouve pas, le doute refuse.
            assert!(matches!(check(&other, &here.join("export")), Verdict::Refused(_)));
        }
        // Disque en mémoire : sur aucun périphérique.
        if Path::new("/dev/shm").is_dir() {
            assert_eq!(check(&other, Path::new("/dev/shm/x.csv")), Verdict::Clear);
        }
    }
}

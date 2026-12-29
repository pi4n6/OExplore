//! Comment nommer ce qui est analysé : une image, un disque ou un volume du
//! poste lus en direct, un dossier. Les menus, les fenêtres, le journal, le
//! rapport et la fiche d'export prennent leurs mots ici ; le nom d'un volume
//! (« Partition 2 », « Volume », « Dossier « Documents » ») est dans le moteur
//! (`Volume::place`, `Naming`).

use oexplore_engine::catalog::{fmt_size, Naming, Volume, F_EMBEDDED};
use oexplore_engine::source::ImageFormat;
use oexplore_engine::volume::{FsKind, Scheme};
use oexplore_engine::Evidence;

/// Ce qui est ouvert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// Fichier image, ou rien d'ouvert.
    Image,
    /// Disque du poste, avec sa table de partitions.
    Disque,
    /// Volume du poste (`\\.\D:`), ou support sans table de partitions.
    Volume,
    /// Dossier du poste, lu en bas niveau dans le volume qui le porte.
    DossierDuVolume,
    /// Dossier du poste, lu en mode logique.
    Dossier,
}

pub fn quoi(ev: Option<&Evidence>) -> Support {
    match ev {
        Some(ev) if ev.is_logical() => Support::Dossier,
        Some(ev) if ev.is_folder() => Support::DossierDuVolume,
        Some(ev) if ev.format == ImageFormat::Device && ev.scheme == Scheme::None => Support::Volume,
        Some(ev) if ev.format == ImageFormat::Device => Support::Disque,
        _ => Support::Image,
    }
}

impl Support {
    /// Toute la preuve, comme portée d'un traitement.
    pub fn toute(self) -> &'static str {
        match self {
            Support::Image => tr!("toute l'image", "the whole image"),
            Support::Disque => tr!("tout le disque", "the whole disk"),
            Support::Volume => tr!("tout le volume", "the whole volume"),
            Support::DossierDuVolume => tr!("tout le volume du dossier ouvert", "the whole volume of the open folder"),
            Support::Dossier => tr!("tout le dossier ouvert", "the whole open folder"),
        }
    }

    /// Le support brut entier : « image entière », « disque entier ».
    pub fn entiere(self) -> &'static str {
        match self {
            Support::Image => tr!("image entière", "whole image"),
            Support::Disque => tr!("disque entier", "whole disk"),
            Support::Volume | Support::DossierDuVolume => tr!("volume entier", "whole volume"),
            Support::Dossier => tr!("dossier entier", "whole folder"),
        }
    }

    /// Le traitement qui porte sur le support brut.
    pub fn empreintes(self) -> &'static str {
        match self {
            Support::Image | Support::Dossier => tr!("Empreintes de l'image", "Image hashes"),
            Support::Disque => tr!("Empreintes du disque", "Disk hashes"),
            Support::Volume | Support::DossierDuVolume => tr!("Empreintes du volume", "Volume hashes"),
        }
    }

    /// Le même, au menu Traitements.
    pub fn empreintes_au_menu(self) -> &'static str {
        match self {
            Support::Image | Support::Dossier => tr!("Empreintes de l'image entière", "Whole image hashes"),
            Support::Disque => tr!("Empreintes du disque entier", "Whole disk hashes"),
            Support::Volume | Support::DossierDuVolume => tr!("Empreintes du volume entier", "Whole volume hashes"),
        }
    }

    /// Ses empreintes, une fois calculées (fiche d'export).
    pub fn empreintes_calculees(self) -> &'static str {
        match self {
            Support::Image | Support::Dossier => tr!("Empreintes calculées de l'image", "Computed image hashes"),
            Support::Disque => tr!("Empreintes calculées du disque", "Computed disk hashes"),
            Support::Volume | Support::DossierDuVolume => tr!("Empreintes calculées du volume", "Computed volume hashes"),
        }
    }

    /// Où est un fichier sur le support brut (rapport).
    pub fn position(self) -> &'static str {
        match self {
            Support::Image | Support::Dossier => tr!("Position dans l'image", "Position in the image"),
            Support::Disque => tr!("Position sur le disque", "Position on the disk"),
            Support::Volume | Support::DossierDuVolume => tr!("Position dans le volume", "Position in the volume"),
        }
    }

    /// Ce qu'il faut choisir pour un traitement qui porte sur des volumes entiers.
    pub fn volumes_entiers(self) -> String {
        match self {
            Support::Image | Support::Disque => trf!("une partition, ou {}", "a partition, or {}", self.toute()),
            _ => self.toute().to_string(),
        }
    }
}

/// Où est un élément, dans un document : (libellé, valeur), « Partition :
/// Partition 2 », « Volume : OS (NTFS) », « Dossier examiné : Documents » (son
/// chemin complet est déjà dit avec la preuve).
pub fn situation(vol: &Volume) -> (&'static str, String) {
    if vol.fs == FsKind::Logical {
        return (tr!("Dossier examiné", "Examined folder"), vol.folder_name());
    }
    if vol.naming == Naming::Partition {
        return ("Partition", vol.place());
    }
    let nom = match (&vol.container, vol.label.is_empty()) {
        // « Volume · Data » : le nom du volume dans son conteneur.
        (Some(_), _) => vol.place().split_once(" · ").map(|(_, n)| n.to_string()).unwrap_or_default(),
        (None, false) => vol.label.clone(),
        (None, true) => String::new(),
    };
    let nom = if nom.is_empty() { vol.fs.label().to_string() } else { format!("{nom} ({})", vol.fs.label()) };
    ("Volume", if vol.naming == Naming::Numbered { format!("{} · {nom}", vol.index + 1) } else { nom })
}

/// Taille de la preuve, dans un document : (libellé, octets). Un dossier en
/// mode logique n'a pas de support brut, donc pas de taille à lui : c'est
/// celle de ses fichiers (objets enfants extraits à part, ils sont dedans).
pub fn taille(ev: &Evidence) -> (&'static str, u64) {
    if !ev.is_logical() {
        return (tr!("Taille", "Size"), ev.source.len());
    }
    let fichiers = ev.volumes.iter().flat_map(|v| &v.catalog.nodes).filter(|n| !n.is_dir && n.flags & F_EMBEDDED == 0);
    (tr!("Taille des fichiers", "Size of the files"), fichiers.map(|n| n.size).fold(0, u64::saturating_add))
}

/// La preuve en quelques mots : format, taille, table de partitions. Un dossier
/// n'a pas de table de partitions, ni de support brut en mode logique.
pub fn resume(ev: &Evidence, separateur: &str) -> String {
    let mut mots = vec![ev.format.label().to_string()];
    if !ev.is_logical() {
        mots.push(fmt_size(ev.source.len()));
    }
    if !ev.is_folder() {
        mots.push(ev.scheme.label().to_string());
    }
    mots.join(separateur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    fn octets(nom: &str) -> Vec<u8> {
        use std::io::Read;
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../engine/tests/fixtures/{nom}.gz"));
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
        data
    }

    fn lue(nom: &str, format: ImageFormat) -> Evidence {
        let source = Arc::new(oexplore_engine::source::MemSource(octets(nom).into()));
        oexplore_engine::evidence_from_source(Path::new(nom), source, format, Vec::new(), Vec::new(), &|_, _, _| {}, &Default::default()).unwrap()
    }

    /// Les mots du rapport, des menus et de la fiche d'export suivent ce qui est analysé.
    #[test]
    fn mots_selon_ce_qui_est_analyse() {
        assert_eq!(quoi(None), Support::Image);
        let image = lue("mbr_disk.img", ImageFormat::Raw);
        assert_eq!((quoi(Some(&image)), situation(&image.volumes[1])), (Support::Image, ("Partition", "Partition 2".into())));
        let disque = lue("mbr_disk.img", ImageFormat::Device);
        assert_eq!((quoi(Some(&disque)), situation(&disque.volumes[1])), (Support::Disque, ("Partition", "Partition 2".into())));
        assert_eq!(quoi(Some(&disque)).volumes_entiers(), "une partition, ou tout le disque");
        let mut cle = lue("fat.img", ImageFormat::Device);
        assert_eq!(quoi(Some(&cle)), Support::Volume);
        let v = &cle.volumes[0];
        assert_eq!(situation(v), ("Volume", format!("{} ({})", v.label, v.fs.label())));
        assert_eq!((quoi(Some(&cle)).toute(), quoi(Some(&cle)).position(), quoi(Some(&cle)).volumes_entiers().as_str()), ("tout le volume", "Position dans le volume", "tout le volume"));
        cle.focus = Some(oexplore_engine::Focus { path: "/media/cle/DOSSIER".into(), volume: 0, node: 1 });
        assert_eq!(quoi(Some(&cle)), Support::DossierDuVolume);
        // Une image d'une seule partition reste une image.
        let seule = lue("fat.img", ImageFormat::Raw);
        assert_eq!((quoi(Some(&seule)), situation(&seule.volumes[0])), (Support::Image, ("Partition", "Partition 1".into())));

        let d = std::env::temp_dir().join(format!("oexplore-support-{}", std::process::id()));
        std::fs::create_dir_all(d.join("Documents")).unwrap();
        std::fs::write(d.join("Documents/a.txt"), b"12345").unwrap();
        assert_eq!(taille(&seule), ("Taille", seule.source.len()));
        let dossier = oexplore_engine::open_logical(&d.join("Documents"), &|_, _, _| {}).unwrap();
        assert_eq!((quoi(Some(&dossier)), situation(&dossier.volumes[0])), (Support::Dossier, ("Dossier examiné", "Documents".into())));
        assert_eq!(taille(&dossier), ("Taille des fichiers", 5));
        assert_eq!(resume(&dossier, " · "), "dossier en mode logique");
        assert_eq!(resume(&seule, ", "), format!("{}, {}, {}", seule.format.label(), fmt_size(seule.source.len()), seule.scheme.label()));
        let _ = std::fs::remove_dir_all(&d);
    }
}

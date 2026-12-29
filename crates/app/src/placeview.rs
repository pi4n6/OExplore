//! Panneau Propriétés quand aucun fichier n'est sélectionné dans la liste :
//! il décrit ce que montre l'onglet actif, c'est-à-dire ce qui est
//! sélectionné dans l'arborescence de gauche. Le disque (l'image ou le
//! support lu en direct) : format, taille, taille de secteur, géométrie CHS
//! quand la preuve la donne, métadonnées d'acquisition. Un volume : système
//! de fichiers, position, taille de cluster et paramètres de son secteur
//! d'amorçage ou de son superbloc. Un dossier : son contenu, ses dates, et
//! les mêmes renseignements sur son volume et son disque.
//!
//! Les sections sont calculées une fois par sélection (`App::place_cache`) :
//! compter le contenu d'un gros volume ne doit pas se refaire à chaque image.

use eframe::egui::{self, RichText};
use oexplore_engine::catalog::{fmt_size, runs_len, Naming, Volume, ROOT};
use oexplore_engine::geometry::group;
use oexplore_engine::source::ImageFormat;
use oexplore_engine::volume::FsKind;
use oexplore_engine::Evidence;

use crate::theme::Palette;

/// Ce que décrit le panneau.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// Le disque : l'image, le support lu en direct, ou le dossier en mode logique.
    Image,
    /// Un volume (sa racine).
    Volume(usize),
    /// Un dossier d'un volume.
    Folder(usize, u32),
}

/// Une section du panneau : un titre, des lignes, des remarques.
#[derive(Clone, Debug, Default)]
pub struct Section {
    pub title: String,
    pub rows: Vec<(String, String)>,
    pub notes: Vec<String>,
}

/// Ce qui s'affiche en tête du panneau, puis les sections.
#[derive(Clone, Debug, Default)]
pub struct Sheet {
    pub name: String,
    pub place: String,
    pub sections: Vec<Section>,
}

fn size_text(n: u64) -> String {
    trf!("{} ({} octets)", "{} ({} bytes)", fmt_size(n), group(n))
}

/// Taille de secteur du disque, si la preuve la donne.
fn sector(ev: &Evidence) -> Option<u64> {
    ev.disk.sector.as_ref().map(|s| s.0 as u64)
}

/// Section « Disque » : la preuve elle-même.
pub fn disk_section(ev: &Evidence) -> Section {
    let mut s = Section { title: tr!("Disque", "Disk").into(), ..Default::default() };
    let len = ev.source.len();
    let logical = ev.format == ImageFormat::Logical;
    s.rows.push((tr!("Preuve", "Evidence").into(), ev.path.display().to_string()));
    s.rows.push(("Format".into(), ev.format.label().to_string()));
    if !logical {
        s.rows.push((tr!("Taille", "Size").into(), size_text(len)));
        s.rows.push((tr!("Table de partitions", "Partition table").into(), ev.scheme.label().to_string()));
    }
    s.rows.push(("Volumes".into(), ev.volumes.len().to_string()));
    s.rows.extend(ev.disk.rows(len));
    if let Some(e) = &ev.disk_encryption {
        s.rows.push((tr!("Chiffrement du disque", "Disk encryption").into(), format!("{} : {}", e.kind.label(), e.summary)));
    }
    s.rows.extend(ev.meta.iter().cloned());
    if logical {
        s.notes.push(tr!("Mode logique : aucun disque n'est lu, seulement des fichiers, à travers le système du poste. Ce que ce système dit du volume qui porte le dossier figure dans la section Volume.", "Logical mode: no disk is read, only files, through the computer's system. What this system says about the volume holding the folder appears in the Volume section.").into());
    } else if ev.disk.chs.is_none() && ev.has_raw_image() {
        s.notes.push(
            tr!("Géométrie CHS (cylindres, têtes, secteurs par piste) : la preuve n'en dit rien. Elle n'est donnée que lue dans la preuve \
             (E01, VHD, VMDK, VDI, adresses CHS d'une table MBR) ou dans le pilote d'un support lu en direct, jamais supposée.", "CHS geometry (cylinders, heads, sectors per track): the evidence says nothing about it. It is only given when read in the evidence (E01, VHD, VMDK, VDI, CHS addresses of an MBR table) or in the driver of a medium read directly, never assumed.")
                .into(),
        );
    }
    s
}

/// Section « Volume » : où il est, comment il est découpé, ce que dit son secteur d'amorçage.
pub fn volume_section(ev: &Evidence, v: usize) -> Section {
    let vol: &Volume = &ev.volumes[v];
    let mut s = Section { title: "Volume".into(), ..Default::default() };
    s.rows.push(("Volume".into(), vol.title()));
    s.rows.push((tr!("Système de fichiers", "File system").into(), vol.fs.label().to_string()));
    if !vol.label.is_empty() {
        s.rows.push((tr!("Nom", "Name").into(), vol.label.clone()));
    }
    if ev.format != ImageFormat::Logical {
        // Volume lu seul : « support entier », ce n'est pas un type de partition.
        let sorte = if vol.naming == Naming::Partition { tr!("Type de partition", "Partition type") } else { tr!("Étendue", "Extent") };
        s.rows.push((sorte.into(), vol.part_type.clone()));
        if !vol.part_name.is_empty() && vol.part_name != vol.label {
            s.rows.push((tr!("Nom de partition", "Partition name").into(), vol.part_name.clone()));
        }
        let at = match sector(ev).filter(|&n| vol.offset.is_multiple_of(n)) {
            Some(n) => trf!("octet {} (secteur {})", "byte {} (sector {})", group(vol.offset), group(vol.offset / n)),
            None => trf!("octet {}", "byte {}", group(vol.offset)),
        };
        s.rows.push((tr!("Début", "Start").into(), at));
        let mut size = size_text(vol.len);
        if let Some(n) = sector(ev) {
            size.push_str(&trf!(", {} secteurs", ", {} sectors", group(vol.len / n)));
        }
        s.rows.push((tr!("Taille", "Size").into(), size));
    }
    // Taille de cluster : celle du secteur d'amorçage si elle y figure, sinon celle de l'analyse.
    let described = vol.params.iter().any(|(k, _)| k == tr!("Taille de cluster", "Cluster size") || k == tr!("Taille de bloc", "Block size"));
    if vol.cluster_size > 0 && !described {
        s.rows.push((tr!("Taille de cluster", "Cluster size").into(), trf!("{} octets", "{} bytes", group(vol.cluster_size as u64))));
        s.rows.push(("Clusters".into(), group(vol.len / vol.cluster_size as u64)));
    }
    let free = runs_len(&vol.free_runs);
    if free > 0 {
        s.rows.push((tr!("Espace non alloué", "Unallocated space").into(), size_text(free)));
    }
    let nodes = &vol.catalog.nodes;
    let (mut files, mut dirs, mut deleted) = (0u64, 0u64, 0u64);
    for n in nodes.iter().skip(1) {
        if n.is_dir {
            dirs += 1;
        } else {
            files += 1;
        }
        if n.is_deleted() {
            deleted += 1;
        }
    }
    s.rows.push((tr!("Éléments", "Items").into(), trf!("{} fichier(s), {} dossier(s), dont {} effacé(s)", "{} file(s), {} folder(s), of which {} deleted", group(files), group(dirs), group(deleted))));
    if let Some(e) = &vol.encryption {
        s.rows.push((tr!("Chiffrement", "Encryption").into(), format!("{} : {}", e.kind.label(), e.summary)));
    }
    s.rows.extend(vol.params.iter().cloned());
    s.notes.extend(vol.notes.iter().cloned());
    if vol.params.is_empty() && vol.fs.is_parsed() && vol.fs != FsKind::Logical {
        s.notes.push(tr!("Secteur d'amorçage ou superbloc illisible : ses paramètres ne sont pas connus.", "Boot sector or superblock unreadable: its parameters are not known.").into());
    }
    s
}

/// Section « Dossier » : son contenu, direct et complet, et ses dates.
pub fn folder_section(ev: &Evidence, v: usize, id: u32, horloge: &crate::dates::Horloge) -> Section {
    let vol = &ev.volumes[v];
    let node = vol.node(id);
    let mut s = Section { title: tr!("Dossier", "Folder").into(), ..Default::default() };
    s.rows.push((tr!("État", "Status").into(), node.status.label().to_string()));
    let children = vol.catalog.children(id);
    let direct_dirs = children.iter().filter(|&&c| vol.node(c).is_dir).count();
    s.rows.push((tr!("Contenu direct", "Direct content").into(), trf!("{} fichier(s), {} sous-dossier(s)", "{} file(s), {} subfolder(s)", group((children.len() - direct_dirs) as u64), group(direct_dirs as u64))));
    let mut all = Vec::new();
    vol.catalog.descendants(id, &mut all);
    let (mut files, mut dirs, mut bytes, mut deleted) = (0u64, 0u64, 0u64, 0u64);
    for &c in &all {
        let n = vol.node(c);
        if n.is_dir {
            dirs += 1;
        } else {
            files += 1;
            bytes += n.size;
        }
        if n.is_deleted() {
            deleted += 1;
        }
    }
    s.rows.push((
        tr!("Contenu complet", "Complete content").into(),
        trf!("{} fichier(s) dans {} sous-dossier(s), {} au total, dont {} élément(s) effacé(s)", "{} file(s) in {} subfolder(s), {} in total, of which {} deleted item(s)", group(files), group(dirs), fmt_size(bytes), group(deleted)),
    ));
    if node.flags & oexplore_engine::catalog::F_EMBEDDED == 0 && node.status != oexplore_engine::catalog::Status::Virtual {
        let reference = match vol.fs {
            FsKind::Ntfs => tr!("Enregistrement MFT", "MFT record"),
            FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 | FsKind::ExFat => tr!("Premier cluster", "First cluster"),
            FsKind::HfsPlus => "CNID",
            FsKind::Iso9660 => tr!("Bloc de départ", "Starting block"),
            FsKind::Logical => tr!("Inode du poste", "Inode on this computer"),
            _ => "Inode",
        };
        s.rows.push((reference.into(), node.fs_ref.to_string()));
    }
    for (i, k) in [tr!("Créé", "Created"), tr!("Modifié", "Modified"), tr!("Accédé", "Accessed")].iter().enumerate() {
        if let Some(st) = node.stamp(i) {
            s.rows.push((k.to_string(), horloge.full(st, node.precision, node.basis)));
        }
    }
    if let Some(changed) = node.extra.as_ref().and_then(|e| e.changed) {
        let k = if vol.fs == FsKind::Ntfs { tr!("Enregistrement MFT modifié", "MFT record modified") } else { tr!("Métadonnées changées", "Metadata changed") };
        s.rows.push((k.into(), horloge.full(changed, node.precision, node.basis)));
    }
    s
}

/// Ce que montre le panneau pour `place`.
pub fn sheet(ev: &Evidence, place: &Place, horloge: &crate::dates::Horloge) -> Sheet {
    let mut sheet = match *place {
        Place::Image => Sheet { name: ev.title(), place: ev.path.display().to_string(), sections: vec![disk_section(ev)] },
        Place::Volume(v) => {
            let vol = &ev.volumes[v];
            Sheet { name: vol.title(), place: vol.place(), sections: vec![volume_section(ev, v), disk_section(ev)] }
        }
        Place::Folder(v, id) => {
            let vol = &ev.volumes[v];
            Sheet {
                name: vol.node(id).name.clone(),
                place: format!("{}{}", vol.place(), vol.catalog.path(id)),
                sections: vec![folder_section(ev, v, id, horloge), volume_section(ev, v), disk_section(ev)],
            }
        }
    };
    // Ce que le fuseau fait des dates du volume : il ne vaut que pour celles
    // enregistrées en UTC, pas pour les heures locales (FAT, exFAT, ZIP).
    if let Place::Volume(v) | Place::Folder(v, _) = *place {
        let (utc, locale) = crate::dates::bases(&ev.volumes[v]);
        let at = usize::from(matches!(place, Place::Folder(..)));
        if let Some(s) = sheet.sections.get_mut(at) {
            s.rows.push((tr!("Dates de ce volume", "Dates of this volume").into(), crate::dates::portee(horloge, utc, locale)));
        }
    }
    // Le fuseau appliqué à la preuve, avec ce qui la décrit.
    if let Some(last) = sheet.sections.last_mut() {
        let mut r = horloge.resume();
        if let Some(first) = r.get(..1) {
            r = format!("{}{}", first.to_uppercase(), &r[1..]);
        }
        last.rows.push((tr!("Fuseau horaire", "Time zone").into(), format!("{r}.")));
    }
    sheet
}

/// Feuille de repli, quand le calcul de `sheet` a été interrompu par une
/// structure incohérente de la preuve : le lieu est nommé, et l'examinateur
/// sait pourquoi rien d'autre n'est montré.
pub fn unavailable(ev: &Evidence, place: &Place) -> Sheet {
    let (name, place) = match *place {
        Place::Image => (ev.title(), ev.path.display().to_string()),
        Place::Volume(v) => ev.volumes.get(v).map_or_else(|| (ev.title(), String::new()), |vol| (vol.title(), vol.place())),
        Place::Folder(v, id) => ev
            .volumes
            .get(v)
            .and_then(|vol| Some((vol.catalog.nodes.get(id as usize)?.name.clone(), format!("{}{}", vol.place(), vol.catalog.path(id)))))
            .unwrap_or_else(|| (ev.title(), String::new())),
    };
    let section = Section {
        title: tr!("Propriétés", "Properties").into(),
        rows: Vec::new(),
        notes: vec![tr!("Propriétés indisponibles : une structure de la preuve est incohérente, et leur calcul a été interrompu. \
                     Le reste de la preuve reste consultable, en hexadécimal notamment.", "Properties unavailable: a structure of the evidence is inconsistent, and their computation was interrupted. The rest of the evidence remains viewable, in hexadecimal in particular.")
            .into()],
    };
    Sheet { name, place, sections: vec![section] }
}

/// Ce que décrit le panneau pour la cible d'un onglet, s'il décrit un lieu :
/// `None` pour un conteneur (c'est un fichier) et pour les autres onglets.
pub fn place_of(ev: &Evidence, target: &crate::tab::Target) -> Option<Place> {
    match *target {
        crate::tab::Target::Image => Some(Place::Image),
        crate::tab::Target::Dir(v, id) => {
            let vol = ev.volumes.get(v as usize)?;
            if id == ROOT {
                Some(Place::Volume(v as usize))
            } else {
                (vol.catalog.nodes.get(id as usize)?.is_dir).then_some(Place::Folder(v as usize, id))
            }
        }
        _ => None,
    }
}

/// Dessine le panneau.
pub fn show(ui: &mut egui::Ui, sheet: &Sheet, pal: &Palette) {
    // Défilement à part de celui des propriétés d'un fichier : passer de l'un à l'autre repart du haut.
    egui::ScrollArea::vertical().id_salt(("proprietes_lieu", &sheet.place)).auto_shrink(false).show(ui, |ui| {
        ui.label(RichText::new(&sheet.name).strong().size(crate::theme::pt(16.0)));
        ui.add(egui::Label::new(RichText::new(&sheet.place).monospace().color(pal.weak)).wrap());
        ui.add_space(6.0);
        for (i, section) in sheet.sections.iter().enumerate() {
            egui::CollapsingHeader::new(RichText::new(&section.title).strong()).id_salt(("lieu", i, &section.title)).default_open(true).show(ui, |ui| {
                for (k, v) in &section.rows {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(k);
                        if k == tr!("Attention", "Warning") {
                            ui.colored_label(pal.deleted, v);
                        } else {
                            ui.label(v);
                        }
                    });
                }
                for n in &section.notes {
                    ui.add(egui::Label::new(RichText::new(n).small().color(pal.weak)).wrap());
                }
            });
        }
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(tr!("Ce que sélectionne l'arborescence de gauche. Un clic sur un fichier de la liste en montre les propriétés.", "What the left tree selects. A click on a file in the list shows its properties.")).small().color(pal.weak),
            )
            .wrap(),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(s: &'a Section, k: &str) -> Option<&'a str> {
        s.rows.iter().find(|r| r.0 == k).map(|r| r.1.as_str())
    }

    #[test]
    fn disque_volume_dossier() {
        // Disque virtuel VHD : géométrie au pied, une partition FAT et une ext4.
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/dyn.vhd.gz");
        let mut data = Vec::new();
        use std::io::Read;
        flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
        let dir = std::env::temp_dir().join(format!("oexplore-lieu-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dyn.vhd");
        std::fs::write(&path, data).unwrap();
        let ev = oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();

        let disk = &sheet(&ev, &Place::Image, &crate::dates::Horloge::default()).sections[0];
        assert_eq!((get(disk, "Cylindres"), get(disk, "Têtes"), get(disk, "Secteurs par piste")), (Some("422"), Some("4"), Some("17")));
        assert_eq!(get(disk, "Taille de secteur"), Some("512 octets (format VHD, en secteurs de 512 octets)"));
        assert_eq!(get(disk, "Table de partitions"), Some("MBR"));
        assert!(disk.notes.is_empty(), "géométrie connue : pas de remarque");

        let vol = &sheet(&ev, &Place::Volume(0), &crate::dates::Horloge::default());
        assert_eq!(vol.sections.len(), 2, "volume, puis son disque");
        let v = &vol.sections[0];
        assert_eq!(get(v, "Début"), Some("octet 1\u{a0}048\u{a0}576 (secteur 2\u{a0}048)"));
        assert_eq!(get(v, "Taille de cluster"), Some("2\u{a0}048 octets (2,0 Kio)"), "celle du secteur d'amorçage, une seule fois");
        assert_eq!(v.rows.iter().filter(|r| r.0 == "Taille de cluster").count(), 1);
        assert_eq!(get(v, "Numéro de série"), Some("664B-F7B4"));

        // Un dossier : son contenu, puis son volume et son disque.
        let vol0 = &ev.volumes[0];
        let folder = (1..vol0.catalog.nodes.len() as u32).find(|&i| vol0.node(i).is_dir && vol0.node(i).status == oexplore_engine::catalog::Status::Allocated).expect("un dossier");
        let target = crate::tab::Target::Dir(0, folder);
        let place = place_of(&ev, &target).unwrap();
        assert_eq!(place, Place::Folder(0, folder));
        let s = sheet(&ev, &place, &crate::dates::Horloge::default());
        assert_eq!(s.sections.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(), ["Dossier", "Volume", "Disque"]);
        assert!(get(&s.sections[0], "Contenu complet").is_some());
        assert!(get(&s.sections[0], "Premier cluster").is_some());
        assert_eq!(place_of(&ev, &crate::tab::Target::Dir(0, ROOT)), Some(Place::Volume(0)));
        assert_eq!(place_of(&ev, &crate::tab::Target::Image), Some(Place::Image));
        // Un fichier (conteneur ouvert) n'est pas un lieu : ses propriétés de fichier s'affichent.
        let file = (1..vol0.catalog.nodes.len() as u32).find(|&i| !vol0.node(i).is_dir).unwrap();
        assert_eq!(place_of(&ev, &crate::tab::Target::Dir(0, file)), None);
    }

    #[test]
    fn mode_logique_sans_disque() {
        let dir = std::env::temp_dir().join(format!("oexplore-lieu-logique-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sous")).unwrap();
        std::fs::write(dir.join("sous/a.txt"), b"abc").unwrap();
        let ev = oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let s = sheet(&ev, &Place::Volume(0), &crate::dates::Horloge::default());
        let disk = &s.sections[1];
        assert!(get(disk, "Taille").is_none() && get(disk, "Cylindres").is_none());
        assert!(disk.notes[0].starts_with("Mode logique"));
        #[cfg(unix)]
        assert!(get(&s.sections[0], "Taille de bloc annoncée par le système").is_some());
    }
}

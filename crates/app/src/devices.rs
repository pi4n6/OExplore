//! Fenêtre « Ouvrir un disque ou un volume » : les périphériques du poste, à
//! lire en direct sous le système de fichiers.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use oexplore_engine::device::{self, DeviceInfo};

use crate::theme::Palette;

#[derive(Default)]
pub struct DeviceDialog {
    open: bool,
    /// `None` : la liste est en cours de lecture.
    list: Option<Vec<DeviceInfo>>,
    pending: Option<Receiver<Vec<DeviceInfo>>>,
    /// Chemin saisi à la main, pour un périphérique absent de la liste.
    manual: String,
}

impl DeviceDialog {
    /// Affiche la fenêtre et relit la liste des périphériques.
    pub fn show(&mut self, ctx: &egui::Context) {
        self.open = true;
        self.refresh(ctx);
    }

    /// Interroger les disques peut en réveiller un qui dort : la liste est
    /// lue dans un fil à part, jamais dans celui de l'interface.
    fn refresh(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            // D'abord ce que dit le système, aussitôt ; puis la table de partitions
            // de chaque disque, dont la lecture peut être lente (disque qui flanche).
            let list = device::list();
            let _ = tx.send(list.clone());
            ctx.request_repaint();
            let _ = tx.send(device::with_tables(list));
            drop(tx);
            ctx.request_repaint();
        });
        self.pending = Some(rx);
        self.list = None;
    }

    /// Dessine la fenêtre. Retourne le périphérique que l'utilisateur vient de choisir.
    pub fn ui(&mut self, ctx: &egui::Context, pal: &Palette) -> Option<PathBuf> {
        if !self.open {
            return None;
        }
        while let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(list) => self.list = Some(list),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.pending = None,
            }
        }
        let (mut open, mut refresh) = (true, false);
        let mut picked = None;
        egui::Window::new(tr!("Ouvrir un disque ou un volume", "Open a disk or volume")).open(&mut open).collapsible(false).default_width(660.0).show(ctx, |ui| {
            ui.label(
                tr!("Le support est lu secteur par secteur, sous le système de fichiers : les fichiers cachés, les fichiers système \
                 et les entrées effacées apparaissent, quels que soient les droits d'accès et les verrous.", "The medium is read sector by sector, below the file system: hidden files, system files and deleted entries appear, whatever the access rights and locks."),
            );
            ui.weak(trf!("Rien n'est écrit sur le support. Droits élevés nécessaires : {}.", "Nothing is written to the medium. Elevated rights required: {}.", device::admin_hint()));
            ui.separator();
            match &self.list {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr!("Recherche des disques…", "Searching for disks…"));
                    });
                }
                Some(list) if list.is_empty() => {
                    ui.label(tr!("Aucun disque visible. Saisissez le chemin du périphérique ci-dessous.", "No disk visible. Enter the device path below."));
                }
                Some(list) => {
                    egui::ScrollArea::vertical().max_height(340.0).auto_shrink([false, true]).show(ui, |ui| {
                        for dev in list {
                            ui.horizontal(|ui| {
                                // Les partitions sont en retrait sous leur disque.
                                if dev.disk.is_some() {
                                    ui.add_space(24.0);
                                }
                                // Partition que le système ne présente pas : elle se lit avec son disque.
                                let (label, aide) = match dev.table_only {
                                    Some(_) => (
                                        tr!("Ouvrir le disque", "Open the disk"),
                                        tr!("Ce système ne présente pas cette partition (sans lettre de lecteur, ou d'un type qu'il ne connaît pas). OExplore la lit en ouvrant le disque entier, avec toutes les autres.", "This system does not present this partition (no drive letter, or of a type it does not know). OExplore reads it by opening the whole disk, with all the others."),
                                    ),
                                    None if dev.whole => (tr!("Ouvrir", "Open"), tr!("Le disque entier : toutes ses partitions et l'espace non partitionné", "The whole disk: all its partitions and the unpartitioned space")),
                                    None => (tr!("Ouvrir", "Open"), tr!("Cette partition ou ce volume seulement", "This partition or volume only")),
                                };
                                if ui.add_enabled(!dev.denied, egui::Button::new(label)).on_hover_text(aide).clicked() {
                                    picked = Some(dev.path.clone());
                                }
                                let title = RichText::new(dev.title());
                                ui.label(if dev.whole { title.strong() } else { title });
                                if dev.denied {
                                    ui.colored_label(pal.deleted, tr!("accès refusé", "access denied"));
                                }
                            });
                        }
                    });
                    if self.pending.is_some() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.weak(tr!("Lecture des tables de partitions…", "Reading the partition tables…"));
                        });
                    }
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(tr!("Chemin", "Path"));
                let hint = if cfg!(windows) { tr!(r"\\.\PhysicalDrive1 ou \\.\E:", "\\\\.\\PhysicalDrive1 or \\\\.\\E:") } else { "/dev/sdb" };
                let edit = ui.add(egui::TextEdit::singleline(&mut self.manual).desired_width(280.0).hint_text(hint));
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let path = self.manual.trim();
                if (ui.add_enabled(!path.is_empty(), egui::Button::new(tr!("Ouvrir ce chemin", "Open this path"))).clicked() || enter) && !path.is_empty() {
                    picked = Some(PathBuf::from(path));
                }
                if ui.button(tr!("Actualiser la liste", "Refresh the list")).clicked() {
                    refresh = true;
                }
            });
            ui.weak(tr!("Un volume monté continue de changer pendant l'analyse : pour une preuve, travaillez sur une image du support.", "A mounted volume keeps changing during the analysis: for evidence, work on an image of the medium."));
        });
        if refresh {
            self.refresh(ctx);
        }
        if !open || picked.is_some() {
            self.open = false;
        }
        picked
    }
}

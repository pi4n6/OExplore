//! Barre de menus de la fenêtre principale.

use super::*;

impl App {
    pub(super) fn menus(&mut self, ui: &mut egui::Ui) {
        let has_image = self.sh.ev.is_some();
        let can_open = self.can_open();
        let why_not = tr!("Une seule preuve à la fois : fermez d'abord ce qui est ouvert (menu Fichier).", "One evidence at a time: first close what is open (File menu).");
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button(tr!("Fichier", "File"), |ui| {
                if ui.add_enabled(can_open, egui::Button::new(tr!("Ouvrir une image…", "Open image…"))).on_disabled_hover_text(why_not).clicked() {
                    ui.close();
                    self.pick_image();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un disque ou un volume du poste…", "Open a disk or volume of this computer…")))
                    .on_hover_text(tr!("Lit en direct un disque ou un volume, sous le système de fichiers et en lecture seule", "Reads a disk or volume directly, below the file system and read-only"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.devices.show(ui.ctx());
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un dossier en bas niveau…", "Open a folder at low level…")))
                    .on_hover_text(tr!("Lit le volume qui porte le dossier sous le système de fichiers : fichiers cachés, système et effacés compris", "Reads the volume holding the folder below the file system: hidden, system and deleted files included"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.pick_folder();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Ouvrir un dossier en mode logique…", "Open a folder in logical mode…")))
                    .on_hover_text(tr!("Lit les fichiers à travers le système : fonctionne sur un disque chiffré déverrouillé (FileVault, BitLocker), mais sans fichiers effacés ni espace non alloué", "Reads the files through the system: works on an unlocked encrypted disk (FileVault, BitLocker), but without deleted files or unallocated space"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.pick_logical();
                }
                if ui.add_enabled(has_image, egui::Button::new(self.close_label())).clicked() {
                    self.close_image();
                    ui.close();
                }
                ui.separator();
                // Les éléments sélectionnés dans la liste de l'onglet actif, fichiers
                // et dossiers (un dossier avec tout son contenu).
                let selection = has_image && self.active_tab_ref().is_some_and(|t| t.has_selection());
                let rien = tr!("Sélectionnez d'abord des fichiers ou des dossiers dans la liste de l'onglet actif", "First select files or folders in the active tab's list");
                if ui
                    .add_enabled(selection, egui::Button::new(tr!("Exporter les éléments sélectionnés…", "Export selected items…")))
                    .on_hover_text(if self.settings.export_empreinte {
                        tr!("Copie les fichiers et dossiers sélectionnés (un dossier avec tout son contenu) dans le dossier choisi, à plat ou avec l'arborescence, avec un CSV des colonnes affichées dans l'onglet et le SHA-256 de chaque copie (Réglages > Paramètres > Export)", "Copies the selected files and folders (a folder with all its content) into the chosen folder, flat or with the tree structure, with a CSV of the columns shown in the tab and the SHA-256 of each copy (Settings > Preferences > Export)")
                    } else {
                        tr!("Copie les fichiers et dossiers sélectionnés (un dossier avec tout son contenu) dans le dossier choisi, à plat ou avec l'arborescence, avec un CSV des colonnes affichées dans l'onglet (sans empreinte : Réglages > Paramètres > Export)", "Copies the selected files and folders (a folder with all its content) into the chosen folder, flat or with the tree structure, with a CSV of the columns shown in the tab (without hash: Settings > Preferences > Export)")
                    })
                    .on_disabled_hover_text(rien)
                    .clicked()
                {
                    ui.close();
                    let items = self.active_items();
                    self.ouvrir_export(items, false);
                }
                if ui
                    .add_enabled(selection, egui::Button::new(tr!("Exporter la liste des éléments sélectionnés…", "Export the list of selected items…")))
                    .on_hover_text(if self.settings.export_empreinte {
                        tr!("CSV des éléments sélectionnés dans l'onglet actif (un dossier avec tout son contenu) : les colonnes affichées dans l'onglet, et le SHA-256 de chaque fichier (Réglages > Paramètres > Export) ; ou bodyfile (TSK, mactime). Rien n'est copié", "CSV of the items selected in the active tab (a folder with all its content): the columns shown in the tab, and the SHA-256 of each file (Settings > Preferences > Export); or bodyfile (TSK, mactime). Nothing is copied")
                    } else {
                        tr!("CSV des éléments sélectionnés dans l'onglet actif (un dossier avec tout son contenu) : les colonnes affichées dans l'onglet (sans empreinte : Réglages > Paramètres > Export) ; ou bodyfile (TSK, mactime). Rien n'est copié", "CSV of the items selected in the active tab (a folder with all its content): the columns shown in the tab (without hash: Settings > Preferences > Export); or bodyfile (TSK, mactime). Nothing is copied")
                    })
                    .on_disabled_hover_text(rien)
                    .clicked()
                {
                    ui.close();
                    let items = self.active_items();
                    self.export_listing(items);
                }
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Rapport d'examen…", "Examination report…")))
                    .on_hover_text(tr!("Un dossier avec le rapport (PDF ou HTML) des seuls éléments balisés, rangés par balise, et la copie de leurs fichiers", "A folder with the report (PDF or HTML) of the tagged items only, grouped by tag, and a copy of their files"))
                    .clicked()
                {
                    ui.close();
                    self.rapport.ouvrir(&self.rapport_prefs);
                }
                ui.separator();
                let loading = self.affaire_job.is_some_and(|j| j.1);
                if ui
                    .add_enabled(has_image && !loading, egui::Button::new(tr!("Enregistrer l'affaire…", "Save case…")))
                    .on_hover_text(
                        tr!("Le dernier traitement de chaque catégorie et ses résultats : empreintes des fichiers et de l'image, \
                         vérification des signatures, entropie, balises, fichiers carvés, analyses du système. \
                         Pour tout retrouver à la prochaine session sans refaire les traitements", "The last task of each category and its results: file and image hashes, signature verification, entropy, tags, carved files, system analyses. To find everything again at the next session without redoing the tasks"),
                    )
                    .on_disabled_hover_text(if loading { tr!("Chargement de l'affaire en cours : attendez qu'il soit fini", "Case loading in progress: wait for it to finish") } else { tr!("Aucune preuve ouverte", "No evidence open") })
                    .clicked()
                {
                    ui.close();
                    self.save_affaire();
                }
                if ui
                    .add_enabled(can_open, egui::Button::new(tr!("Charger l'affaire…", "Load case…")))
                    .on_hover_text(tr!("Rouvre la preuve de l'affaire, contrôle que c'est bien elle, puis rétablit tous ses résultats. Relit aussi les anciens dossiers d'examen", "Reopens the case's evidence, checks that it is indeed the same, then restores all its results. Also reads old examination folders"))
                    .on_disabled_hover_text(why_not)
                    .clicked()
                {
                    ui.close();
                    self.load_affaire();
                }
                ui.separator();
                if ui.button(tr!("Quitter", "Quit")).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button(tr!("Traitements", "Processing"), |ui| {
                let tab_label = self.scope_label(Scope::Tab);
                let sel_label = self.scope_label(Scope::Selection);
                let image_label = self.scope_label(Scope::Image);
                // Un seul traitement à la fois : tant qu'un traitement tourne,
                // les autres ne se lancent pas (le menu le dit et les grise).
                let running = self.running_treatment().map(|j| j.label());
                let auto_status = self.auto.as_ref().map(|c| c.status());
                let free = running.is_none() && auto_status.is_none();
                if let Some(status) = &auto_status {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        trf!("Traitements automatiques en cours : {status}. Les autres traitements attendent qu'ils finissent.", "Automatic processing running: {status}. The other tasks wait for it to finish."),
                    );
                    if ui.button(tr!("Arrêter les traitements automatiques", "Stop automatic processing")).on_hover_text(tr!("Interrompt l'étape en cours ; les suivantes ne sont pas lancées", "Interrupts the current step; the following ones are not started")).clicked() {
                        self.stop_auto();
                        ui.close();
                    }
                    ui.separator();
                } else if let Some(label) = &running {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        trf!("« {label} » en cours : un seul traitement à la fois. Attendez qu'il finisse, ou arrêtez-le (« Arrêter », dans la barre d'état).", "“{label}” running: one task at a time. Wait for it to finish, or stop it (“Stop”, in the status bar)."),
                    );
                    ui.separator();
                }
                ui.add_enabled_ui(has_image, |ui| {
                    // Toute la chaîne d'un coup, dans l'ordre réglé, sur la portée choisie ; elle attend la fin d'un traitement en cours.
                    let steps = &self.settings.auto_steps;
                    let (can_auto, order) = (self.auto.is_none() && !steps.is_empty(), auto::order_text(steps));
                    let off = if steps.is_empty() {
                        tr!("Aucune étape n'est réglée : Réglages > Paramètres > Traitements automatiques.", "No step is set: Settings > Preferences > Automatic processing.")
                    } else {
                        tr!("Les traitements automatiques sont déjà en cours.", "Automatic processing is already running.")
                    };
                    let mut auto_scope: Option<Scope> = None;
                    ui.add_enabled_ui(can_auto, |ui| {
                        ui.menu_button(tr!("Lancer les traitements automatiques", "Run automatic processing"), |ui| {
                            for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &image_label)] {
                                if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                    auto_scope = Some(scope);
                                    ui.close();
                                }
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(trf!(
                                        "Chaque étape dès que la précédente est finie, dans l'ordre réglé (Réglages > Paramètres > Traitements automatiques) : {order}. \
                                         Chacune porte sur la portée choisie, revue à chaque étape pour y compter ce que les précédentes ont ajouté ; le carving et \
                                         l'analyse du système, qui portent sur des volumes entiers, ne s'appliquent qu'aux volumes qu'elle couvre en entier. \
                                         Si un traitement tourne, la première étape attend qu'il finisse.", "Each step as soon as the previous one is finished, in the set order (Settings > Preferences > Automatic processing): {order}. Each one covers the chosen scope, reviewed at each step to count what the previous ones added; carving and system analysis, which cover whole volumes, only apply to the volumes it covers in full. If a task is running, the first step waits for it to finish."
                                    ))
                                    .small()
                                    .weak(),
                                )
                                .wrap(),
                            );
                        })
                        .response
                        .on_disabled_hover_text(off);
                    });
                    if let Some(scope) = auto_scope {
                        self.start_auto(scope);
                    }
                    ui.separator();
                    ui.add_enabled_ui(free, |ui| {
                    let mut idents_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Identifier les types par signature", "Identify file types by signature"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &image_label)] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                idents_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.weak(tr!("Lit l'en-tête de chaque fichier. Rien ne se lance de soi-même : d'ici là, le type affiché est déduit de l'extension.", "Reads the header of each file. Nothing starts by itself: until then, the type shown is deduced from the extension."));
                    });
                    if let Some(scope) = idents_scope {
                        self.start_idents_scope(scope);
                    }
                    if ui
                        .button(tr!("Extraire les objets enfants des conteneurs…", "Extract child objects from containers…"))
                        .on_hover_text(tr!("Archives, images disque, disques virtuels et disques bruts (ISO, DMG, VHD, VHDX, VMDK, QCOW2, VDI, .dd, .raw), fichiers OLE, flux compressés, courriels, bases de données : leur contenu est rangé sous eux dans l'arborescence, sans rien écrire", "Archives, disk images, virtual disks and raw disks (ISO, DMG, VHD, VHDX, VMDK, QCOW2, VDI, .dd, .raw), OLE files, compressed streams, emails, databases: their content is placed under them in the tree, without writing anything"))
                        .clicked()
                    {
                        self.expand.open = true;
                        ui.close();
                    }
                    if ui
                        .button(tr!("Mots de passe des archives…", "Archive passwords…"))
                        .on_hover_text(tr!("Archives 7-Zip et ZIP chiffrées : les mots de passe essayés, gardés en mémoire le temps de la session", "Encrypted 7-Zip and ZIP archives: the passwords tried, kept in memory for the session"))
                        .clicked()
                    {
                        self.passwords_window.open = true;
                        ui.close();
                    }
                    if ui
                        .button(tr!("Indexer le contenu…", "Index the content…"))
                        .on_hover_text(
                            tr!("Extrait une fois le texte des fichiers (textes, documents, PDF, courriels, bases SQLite, chaînes des fichiers binaires) et le range dans un index : \
                             le filtre « Recherche dans le contenu » des onglets y cherche ensuite en un instant. Enregistré avec l'affaire.", "Extracts the text of the files once (texts, documents, PDF, emails, SQLite databases, strings of binary files) and stores it in an index: the tabs' “Content search” filter then searches it in an instant. Saved with the case."),
                        )
                        .clicked()
                    {
                        self.ouvrir_index();
                        ui.close();
                    }
                    // Éléments de navigation web : historique, favoris, favicons, téléchargements, cookies.
                    let mut nav_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Extraire les éléments de navigation web", "Extract web browsing artifacts"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &image_label)] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                nav_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.weak(tr!("Historique, cookies, téléchargements, cache, favicons, favoris, onglets ouverts et recherches : Chrome, Edge, Brave, Opera, Vivaldi, DuckDuckGo, Samsung Internet, Firefox, Tor, Safari, Internet Explorer. Cherchés aux emplacements habituels, dans tout dossier qui porte le nom d'un navigateur (copies, sauvegardes) et parmi les fichiers au nom évocateur. Le résultat s'ouvre dans un onglet, avec un bilan par navigateur.", "History, cookies, downloads, cache, favicons, bookmarks, open tabs and searches: Chrome, Edge, Brave, Opera, Vivaldi, DuckDuckGo, Samsung Internet, Firefox, Tor, Safari, Internet Explorer. Searched in the usual locations, in any folder bearing a browser's name (copies, backups) and among files with a telling name. The result opens in a tab, with a summary per browser."));
                    });
                    // Analyse du système d'exploitation : un onglet par installation reconnue, et un pour
                    // les volumes sans système (disque de données, clé USB…), analysés quand même.
                    let installs = self.os_installs();
                    let mut os_launch: Option<Vec<oexplore_engine::os::Install>> = None;
                    let os_menu = ui.menu_button(tr!("Analyser l'OS", "Analyze the OS"), |ui| {
                        if installs.is_empty() {
                            ui.weak(tr!("Rien à analyser : aucun volume dont les fichiers sont lisibles (système de fichiers inconnu, volume chiffré encore verrouillé).", "Nothing to analyze: no volume whose files are readable (unknown file system, encrypted volume still locked)."));
                        }
                        for inst in &installs {
                            let mut b = ui.button(&inst.title);
                            if inst.kind == oexplore_engine::os::OsKind::Aucun {
                                b = b.on_hover_text(
                                    tr!("Aucun système installé n'est reconnu sur ces volumes : les artefacts qu'un système laisse sur tout volume qu'il utilise y sont cherchés partout, à toute profondeur.", "No installed system is recognized on these volumes: the artifacts a system leaves on any volume it uses are searched for everywhere, at any depth."),
                                );
                            }
                            if b.clicked() {
                                os_launch = Some(vec![inst.clone()]);
                                ui.close();
                            }
                        }
                        if installs.len() > 1 {
                            ui.separator();
                            let label = if installs.iter().any(|i| i.kind == oexplore_engine::os::OsKind::Aucun) {
                                trf!("Tout : systèmes reconnus et volumes sans système ({})", "Everything: recognized systems and volumes without a system ({})", installs.len())
                            } else {
                                trf!("Tous les systèmes reconnus ({})", "All recognized systems ({})", installs.len())
                            };
                            if ui.button(label).clicked() {
                                os_launch = Some(installs.clone());
                                ui.close();
                            }
                        }
                        ui.separator();
                        ui.weak(tr!("Analyse forensique du système installé, dans un onglet : identification, comptes, exécution de programmes, fichiers et dossiers récents, réseau, périphériques, persistance, journaux. Windows : registre (SAM, SYSTEM, SOFTWARE, NTUSER, UsrClass, Amcache), Prefetch, LNK, Jump Lists, ShellBags, SRUM, $LogFile, $J, journaux d'événements, corbeille, tâches planifiées. Linux : comptes, wtmp/btmp, auth.log, historiques, cron, systemd, paquets, SSH. macOS : comptes, KnowledgeC, quarantaine, TCC, LaunchAgents, Wi-Fi, FSEvents.", "Forensic analysis of the installed system, in a tab: identification, accounts, program execution, recent files and folders, network, devices, persistence, logs. Windows: registry (SAM, SYSTEM, SOFTWARE, NTUSER, UsrClass, Amcache), Prefetch, LNK, Jump Lists, ShellBags, SRUM, $LogFile, $J, event logs, recycle bin, scheduled tasks. Linux: accounts, wtmp/btmp, auth.log, histories, cron, systemd, packages, SSH. macOS: accounts, KnowledgeC, quarantine, TCC, LaunchAgents, Wi-Fi, FSEvents."));
                        ui.weak(tr!("« Sans système reconnu » : les volumes qu'aucun système installé n'utilise (disque de données, clé USB, sauvegarde, partition de démarrage). Les traces des systèmes qui s'en sont servis y sont cherchées dans tout le volume : corbeilles, raccourcis et Jump Lists, Prefetch et journaux d'événements copiés, profils (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile et $J, marques de provenance, historiques, SSH, FSEvents ; puis l'inventaire des artefacts de tous les systèmes.", "“No recognized system”: the volumes that no installed system uses (data disk, USB stick, backup, boot partition). Traces of the systems that used them are searched for throughout the volume: recycle bins, shortcuts and Jump Lists, copied Prefetch and event logs, profiles (NTUSER.DAT, UsrClass.dat, PowerShell), $LogFile and $J, provenance marks, histories, SSH, FSEvents; then the inventory of the artifacts of all systems."));
                    });
                    if installs.is_empty() {
                        os_menu.response.on_hover_text(tr!("Aucun volume dont les fichiers sont lisibles : rien à analyser", "No volume whose files are readable: nothing to analyze"));
                    }
                    if let Some(list) = os_launch {
                        self.start_os(list);
                    }
                    if let Some(scope) = nav_scope {
                        let (items, label) = self.scope(scope);
                        if items.is_empty() {
                            self.log(trf!("Éléments de navigation web : rien à traiter ({label}).", "Web browsing artifacts: nothing to process ({label})."));
                            self.show_log = true;
                        } else {
                            self.start_browser(items, label);
                        }
                    }
                    // Chaque traitement se lance sur l'onglet actif, la sélection ou toute l'image.
                    let mut launch: Option<(bool, Scope)> = None;
                    for (entropy, title) in [(true, tr!("Détecter les fichiers chiffrés (entropie)", "Detect encrypted files (entropy)")), (false, tr!("Calculer les empreintes des fichiers", "Compute file hashes"))] {
                        ui.menu_button(title, |ui| {
                            for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &image_label)] {
                                if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                    launch = Some((entropy, scope));
                                    ui.close();
                                }
                            }
                        });
                    }
                    if let Some((entropy, scope)) = launch {
                        let (items, label) = self.scope(scope);
                        if items.is_empty() {
                            self.log(trf!("Rien à traiter ({label}).", "Nothing to process ({label})."));
                            self.show_log = true;
                        } else if entropy {
                            self.start_entropy(items, true, label);
                        } else if self.start_hashes(items, &label) == Started::Nothing {
                            self.log(trf!("Empreintes déjà calculées pour : {label}.", "Hashes already computed for: {label}."));
                            self.show_log = true;
                        }
                    }
                    // Tri des icônes et logos : l'examen des images, sur la portée choisie.
                    let mut icons_scope: Option<Scope> = None;
                    ui.menu_button(tr!("Détecter les icônes et logos", "Detect icons and logos"), |ui| {
                        for (scope, label) in [(Scope::Tab, &tab_label), (Scope::Selection, &sel_label), (Scope::Image, &image_label)] {
                            if ui.button(trf!("Sur : {label}", "On: {label}")).clicked() {
                                icons_scope = Some(scope);
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button(tr!("Réglages de la détection…", "Detection settings…")).on_hover_text(tr!("Réglages > Paramètres > Icônes et logos", "Settings > Preferences > Icons and logos")).clicked() {
                            self.settings_window.open_icones();
                            ui.close();
                        }
                        ui.weak(tr!("Ensuite, la case « Icônes et logos » du filtre Type, sous « Images » cochée (panneau de gauche), ne montre qu'elles, ou les écarte à « - ».", "Then the Type filter's “Icons and logos” box, under “Images” when checked (left panel), shows only them, or sets them aside at “-”."));
                    });
                    if let Some(scope) = icons_scope {
                        let (items, label) = self.scope(scope);
                        let images: Vec<Key> = items.into_iter().filter(|&k| self.sh.ident(k).category == Category::Image).collect();
                        if images.is_empty() {
                            self.log(trf!("Détection des icônes : aucune image dans {label}.", "Icon detection: no image in {label}."));
                            self.show_log = true;
                        } else if let Some(why) = self.start_refusal(tr!("Détection des icônes", "Icon detection")) {
                            self.log(why);
                            self.show_log = true;
                        } else {
                            self.log(trf!("Détection des icônes lancée sur {} image(s) de : {label}.", "Icon detection started on {} image(s) of: {label}.", images.len()));
                            self.request_icons(images, IconAsk::Report);
                        }
                    }
                    let raw = self.sh.ev.as_ref().is_some_and(|ev| ev.has_raw_image() || ev.verifier.is_some());
                    if ui.add_enabled(raw, egui::Button::new(crate::support::quoi(self.sh.ev.as_deref()).empreintes_au_menu())).on_disabled_hover_text(tr!("Mode logique : pas d'image brute à hacher. Les empreintes des fichiers restent disponibles.", "Logical mode: no raw image to hash. File hashes remain available.")).on_hover_text(tr!("MD5, SHA-1 et SHA-256 du flux brut de l'image, comparés aux empreintes stockées (MD5, SHA-1, SHA-256) s'il y en a. Pour un conteneur AFF4, vérification de l'arbre d'empreintes qu'il stocke (flux, blocs, carte, image), des empreintes de ses fichiers logiques et des CRC de ses segments", "MD5, SHA-1 and SHA-256 of the image's raw stream, compared with the stored hashes (MD5, SHA-1, SHA-256) if any. For an AFF4 container, verification of the hash tree it stores (stream, blocks, map, image), of the hashes of its logical files and of the CRCs of its segments")).clicked() {
                        self.start_image_hash();
                        ui.close();
                    }
                    });
                    if ui.button(tr!("Jeux d'empreintes (connus, à signaler)…", "Hash sets (known, notable)…")).on_hover_text(tr!("Importer des listes d'empreintes (NSRL, fichiers recherchés) et les comparer aux fichiers", "Import hash lists (NSRL, files sought) and compare them with the files")).clicked() {
                        self.hashsets_open = true;
                        ui.close();
                    }
                });
                // Volumes chiffrés qu'un mot de passe peut ouvrir (FileVault, LUKS).
                let locked: Vec<(usize, String)> = self.sh.ev.as_ref().map_or(Vec::new(), |ev| ev.volumes.iter().enumerate().filter(|(_, v)| v.is_locked()).map(|(i, v)| (i, v.title())).collect());
                ui.add_enabled_ui(!locked.is_empty() && free, |ui| {
                    let _ = ui.menu_button(tr!("Déverrouiller un volume chiffré", "Unlock an encrypted volume"), |ui| {
                        for (i, title) in &locked {
                            if ui.button(title).clicked() {
                                self.sh.actions.push(Action::Unlock(*i));
                                ui.close();
                            }
                        }
                    })
                    .response
                    .on_disabled_hover_text(tr!("Aucun volume verrouillé qu'un mot de passe puisse ouvrir (FileVault sur APFS, LUKS).", "No locked volume that a password can open (FileVault on APFS, LUKS)."));
                });
                ui.separator();
                let raw = self.sh.ev.as_ref().is_some_and(|ev| ev.has_raw_image());
                let mut carve: Option<Vec<usize>> = None;
                ui.add_enabled_ui(has_image && raw && free, |ui| {
                    ui.menu_button(tr!("Récupérer par carving", "Recover by carving"), |ui| {
                        let active = self.sh.active_tab.and_then(|id| self.dock.iter_all_tabs().map(|(_, t)| t).find(|t| t.id == id));
                        let current = active.and_then(|t| match &t.target {
                            Target::Dir(v, _) | Target::File(v, _) => Some(*v as usize),
                            _ => None,
                        });
                        let count = self.sh.ev.as_ref().map_or(0, |ev| ev.volumes.len());
                        // Lancé aussitôt, avec les options de l'onglet « Carving » des Paramètres.
                        let pret = self.settings.carving.lancable();
                        let aucun_type = tr!("Aucun type n'est coché dans les options du carving", "No type is checked in the carving options");
                        if ui
                            .add_enabled(pret && current.is_some(), egui::Button::new(tr!("Sur : le volume de l'onglet actif", "On: the active tab's volume")))
                            .on_disabled_hover_text(if pret { tr!("L'onglet actif ne montre aucun volume", "The active tab shows no volume") } else { aucun_type })
                            .clicked()
                        {
                            carve = Some(current.into_iter().collect());
                            ui.close();
                        }
                        // Les volumes où se trouve la sélection (à défaut, ce qui est choisi dans le panneau de gauche).
                        let (selection, sel_label) = self.emprise(Scope::Selection);
                        let sel_vols = self.sh.ev.as_ref().map_or_else(Vec::new, |ev| selection.volumes(ev));
                        let sel_title = match sel_vols.as_slice() {
                            [] => tr!("Sur : les volumes de la sélection", "On: the volumes of the selection").to_string(),
                            [v] if self.sh.ev.as_ref().is_some_and(|ev| ev.volumes[*v].naming == oexplore_engine::catalog::Naming::Volume) => tr!("Sur : le volume de la sélection", "On: the volume of the selection").to_string(),
                            [v] => trf!("Sur : le volume de la sélection ({})", "On: the volume of the selection ({})", self.sh.ev.as_ref().map_or_else(String::new, |ev| ev.volumes[*v].place())),
                            v => trf!("Sur : les {} volumes de la sélection", "On: the {} volumes of the selection", v.len()),
                        };
                        if ui
                            .add_enabled(pret && !sel_vols.is_empty(), egui::Button::new(sel_title))
                            .on_hover_text(trf!("Chaque volume où se trouve {sel_label}, en entier : le carving balaie l'espace libre d'un volume", "Each volume where {sel_label} is, in full: carving scans a volume's free space"))
                            .on_disabled_hover_text(if pret { tr!("Rien n'est sélectionné, ni dans la liste ni dans le panneau de gauche", "Nothing is selected, neither in the list nor in the left panel") } else { aucun_type })
                            .clicked()
                        {
                            carve = Some(sel_vols);
                            ui.close();
                        }
                        if ui.add_enabled(pret, egui::Button::new(tr!("Sur : tous les volumes", "On: all volumes"))).on_disabled_hover_text(aucun_type).clicked() {
                            carve = Some((0..count).collect());
                            ui.close();
                        }
                        ui.separator();
                        if ui.button(tr!("Options du carving…", "Carving options…")).on_hover_text(tr!("Réglages > Paramètres > Carving", "Settings > Preferences > Carving")).clicked() {
                            self.settings_window.open_carving();
                            ui.close();
                        }
                        ui.weak(trf!("Options : {}.", "Options: {}.", self.settings.carving.resume()));
                        ui.weak(tr!("Fichiers rangés dans « $Carving », par fiabilité. Pour APFS, l'espace libre du conteneur.", "Files placed in “$Carving”, by reliability. For APFS, the container's free space."));
                    });
                });
                if let Some(volumes) = carve {
                    self.start_carve(volumes);
                }
            });
            ui.menu_button(tr!("Analyse", "Analysis"), |ui| {
                ui.weak(tr!("Dernier traitement lancé de chaque sorte : un clic rouvre son résultat, déjà calculé. Un nouveau lancement remplace le précédent.", "Last task started of each kind: a click reopens its result, already computed. A new run replaces the previous one."));
                ui.separator();
                if self.analysis_item(ui, tr!("Analyse de l'OS", "OS analysis"), RunKind::Os, (!self.os_reports.is_empty()).then_some(self.os_debut.as_str())) {
                    self.open_last(RunKind::Os);
                    ui.close();
                }
                if self.analysis_item(ui, tr!("Éléments de navigation web", "Web browsing artifacts"), RunKind::Browser, (!self.browser_reports.is_empty()).then_some(self.nav_debut.as_str())) {
                    self.open_last(RunKind::Browser);
                    ui.close();
                }
                let title = match self.children_last.as_ref().map(|c| c.debut.as_str()).or(self.runs.get(RunKind::Expand).map(|r| r.debut.as_str())) {
                    Some(d) => trf!("Objets enfants · lancée le {}", "Child objects · started on {}", when(d)),
                    None => tr!("Objets enfants · aucune analyse lancée", "Child objects · no analysis started").to_string(),
                };
                ui.menu_button(title, |ui| {
                    if self.analysis_item(ui, tr!("Ouvrir le bilan de l'extraction", "Open the extraction summary"), RunKind::Expand, self.children_last.as_ref().map(|c| c.debut.as_str())) {
                        self.open_last(RunKind::Expand);
                        ui.close();
                    }
                    let waiting = self.sh.crc_waiting;
                    if ui
                        .add_enabled(has_image, egui::Button::new(trf!("Analyse des entrées non traitées ({waiting})…", "Analysis of unprocessed entries ({waiting})…")))
                        .on_hover_text(tr!("Entrées d'archive dont le CRC-32 n'a pas été vérifié à l'extraction : choisir celles à traiter", "Archive entries whose CRC-32 was not verified at extraction: choose those to process"))
                        .on_disabled_hover_text(tr!("Aucune preuve ouverte.", "No evidence open."))
                        .clicked()
                    {
                        self.crc_window.open = true;
                        ui.close();
                    }
                });
            });
            ui.menu_button(tr!("Balises", "Tags"), |ui| {
                let none = tr!("Aucune preuve ouverte.", "No evidence open.");
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Ajouter une balise…", "Add a tag…")))
                    .on_hover_text(tr!("Crée une balise et, si vous le voulez, la pose sur les éléments sélectionnés de l'onglet actif, fichiers ou dossiers", "Creates a tag and, if you wish, applies it to the selected items of the active tab, files or folders"))
                    .on_disabled_hover_text(none)
                    .clicked()
                {
                    let n = self.active_items().len();
                    self.balise_add.show(n);
                    ui.close();
                }
                if ui
                    .add_enabled(has_image, egui::Button::new(tr!("Gérer les balises…", "Manage tags…")))
                    .on_hover_text(tr!("Toutes les balises, avec leur nombre d'éléments : les afficher, les poser sur la sélection ou l'en retirer, les renommer, les supprimer", "All tags, with their item counts: show them, apply them to the selection or remove them from it, rename them, delete them"))
                    .on_disabled_hover_text(none)
                    .clicked()
                {
                    self.balise_manage.show();
                    ui.close();
                }
                if has_image {
                    let count = self.sh.balises().len();
                    let tagged = self.sh.tags.values().filter(|b| !b.is_empty()).count();
                    ui.separator();
                    ui.weak(trf!("{count} balise(s), {tagged} élément(s) balisé(s)", "{count} tag(s), {tagged} tagged item(s)"))
                        .on_hover_text(tr!("Ctrl+1 à Ctrl+9 posent les neuf premières balises (par ordre alphabétique) sur la sélection de l'onglet actif, fichiers et dossiers.", "Ctrl+1 to Ctrl+9 apply the first nine tags (in alphabetical order) to the active tab's selection, files and folders."));
                }
            });
            ui.menu_button(tr!("Affichage", "View"), |ui| {
                ui.checkbox(&mut self.show_left, tr!("Panneau de gauche (arborescence et filtres)", "Left panel (tree and filters)"));
                ui.checkbox(&mut self.show_props, tr!("Panneau Propriétés", "Properties panel"));
                ui.checkbox(&mut self.show_preview, tr!("Panneau Aperçu", "Preview panel"));
                ui.checkbox(&mut self.show_log, tr!("Journal", "Log"));
                if ui.checkbox(&mut self.dark, tr!("Thème sombre", "Dark theme")).changed() {
                    theme::apply(ui.ctx(), self.dark);
                    self.sh.pal = theme::palette(self.dark);
                }
            });
            ui.menu_button(tr!("Réglages", "Settings"), |ui| {
                if ui
                    .button(tr!("Paramètres…", "Preferences…"))
                    .on_hover_text(tr!("Outils externes (ffmpeg, libmpv), examen, fuseau horaire (Horodatage), vidéos, objets enfants, ressources, traitements automatiques", "External tools (ffmpeg, libmpv), examination, time zone (Timestamps), videos, child objects, resources, automatic processing"))
                    .clicked()
                {
                    self.settings_window.open = true;
                    ui.close();
                }
            });
            ui.menu_button(tr!("Aide", "Help"), |ui| {
                if ui.button(tr!("Manuel", "Manual")).clicked() {
                    self.show_manual = true;
                    ui.close();
                }
                if ui.button(tr!("À propos d'OExplore", "About OExplore")).clicked() {
                    self.show_about = true;
                    ui.close();
                }
                ui.separator();
                // Chaque langue est nommée dans sa propre langue : on la
                // reconnaît quelle que soit celle de l'interface.
                ui.menu_button(tr!("Langue", "Language"), |ui| {
                    for langue in Langue::TOUTES {
                        if ui.radio(self.settings.langue == langue, langue.nom()).clicked() {
                            self.changer_langue(langue);
                            ui.close();
                        }
                    }
                });
            });
        });
    }
}

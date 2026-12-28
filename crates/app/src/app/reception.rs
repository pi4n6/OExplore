//! Ce que les traitements envoient à la fenêtre principale : résultats, journal, fin.

use super::*;

impl App {
    pub(super) fn receive(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            // Résultat calculé pour une preuve fermée depuis : écarté.
            let msg = match msg {
                Msg::DeLaPreuve { preuve, msg } if preuve == self.sh.bus.preuve => *msg,
                Msg::DeLaPreuve { msg, .. } => {
                    if msg.est_un_traitement() && self.ecartes_dits != Some(self.sh.bus.preuve) {
                        self.ecartes_dits = Some(self.sh.bus.preuve);
                        self.log(tr!(
                            "Résultats d'un traitement de la preuve fermée, arrivés après sa fermeture : écartés, ils ne valent pas pour la preuve ouverte depuis.",
                            "Results of a task on the closed evidence, received after it was closed: discarded, they do not apply to the evidence opened since."
                        ));
                    }
                    continue;
                }
                msg => msg,
            };
            match msg {
                Msg::Opened(id, _) if self.opening != Some(id) => {
                    // Ouverture annulée entre-temps : son résultat est écarté.
                    self.log(tr!("Résultat d'une ouverture annulée : écarté.", "Result of a canceled opening: discarded."));
                }
                Msg::Opened(_, Ok(ev)) => {
                    self.opening = None;
                    let aff4_logical = ev.format == oexplore_engine::source::ImageFormat::Aff4Logical;
                    let files: usize = ev.volumes.iter().map(|v| v.catalog.nodes.len() - 1).sum();
                    self.log(trf!(
                        "{} : {}, {}, {} ; {} volume(s), {files} élément(s).", "{}: {}, {}, {}; {} volume(s), {files} item(s).",
                        if ev.is_logical() { tr!("Dossier ouvert", "Folder opened") } else if ev.is_live() { tr!("Support ouvert", "Medium opened") } else { tr!("Image ouverte", "Image opened") },
                        ev.format.label(),
                        fmt_size(ev.source.len()),
                        ev.scheme.label(),
                        ev.volumes.len()
                    ));
                    for w in &ev.warnings {
                        self.log(trf!("ATTENTION : {w}", "WARNING: {w}"));
                        self.show_log = true;
                    }
                    if let Some(e) = &ev.disk_encryption {
                        self.log(trf!("Chiffrement détecté sur le disque : {}. {}", "Encryption detected on the disk: {}. {}", e.kind.label(), e.summary));
                    }
                    for v in ev.volumes.iter().filter(|v| v.encryption.is_some()) {
                        let e = v.encryption.as_ref().unwrap();
                        let what = if e.certain { tr!("Chiffrement détecté", "Encryption detected") } else { tr!("Chiffrement présumé (sans signature)", "Presumed encryption (no signature)") };
                        self.log(trf!("{what}, {} : {}. {}", "{what}, {}: {}. {}", v.place(), e.kind.label(), e.summary));
                        if v.is_locked() {
                            self.log(trf!(
                                "{} : déverrouillable ici ({}) : clic droit sur le volume dans l'arbre, ou menu Traitements.", "{}: can be unlocked here ({}): right-click the volume in the tree, or Processing menu.",
                                v.place(),
                                v.unlock.as_ref().map(|u| u.prompt().to_lowercase()).unwrap_or_default()
                            ));
                        }
                        self.show_log = true;
                    }
                    self.sh.meta = ev.volumes.iter().map(|v| vec![Meta::default(); v.catalog.nodes.len()]).collect();
                    self.sh.meta_version += 1;
                    if ev.is_logical() {
                        self.log(
                            tr!("Mode logique : les fichiers sont lus par le système d'exploitation, en lecture seule, et déchiffrés s'il y a lieu. \
                             Ils peuvent changer pendant l'analyse. Les fichiers effacés, l'espace non alloué et le carving ne sont pas disponibles.", "Logical mode: files are read by the operating system, read-only, and decrypted where applicable. They may change during the analysis. Deleted files, unallocated space and carving are not available."),
                        );
                        for note in ev.volumes.iter().flat_map(|v| v.notes.iter().skip(1)) {
                            self.log(note.clone());
                            self.show_log = true;
                        }
                    } else if ev.is_live() {
                        self.log(
                            tr!("Lecture directe d'un support du poste, sous le système de fichiers et en lecture seule. \
                             S'il est monté, son contenu peut changer pendant l'analyse, et ses empreintes ne sont pas reproductibles.", "Direct reading of a medium of this computer, below the file system and read-only. If it is mounted, its content may change during the analysis, and its hashes are not reproducible."),
                        );
                    }
                    if aff4_logical {
                        self.log(
                            tr!("Conteneur AFF4 de fichiers logiques : les fichiers ont été copiés un par un par l'outil d'acquisition. \
                             Ni fichiers effacés, ni espace non alloué, ni carving ; leurs empreintes stockées se vérifient par Traitements > Empreintes de l'image entière.", "AFF4 logical file container: the files were copied one by one by the acquisition tool. No deleted files, no unallocated space, no carving; their stored hashes are verified with Processing > Whole image hashes."),
                        );
                    }
                    // Premier onglet : un volume lisible, sinon un volume à déverrouiller.
                    let not_container = |v: &&Arc<oexplore_engine::catalog::Volume>| !v.container.as_ref().is_some_and(|c| c.member.is_none());
                    let first = ev
                        .volumes
                        .iter()
                        .position(|v| v.catalog.nodes.len() > 1 && not_container(&v))
                        .or_else(|| ev.volumes.iter().position(|v| v.is_locked()))
                        .or_else(|| ev.volumes.iter().position(|v| v.catalog.nodes.len() > 1));
                    // Dossier ouvert en bas niveau : le premier onglet s'ouvre sur lui.
                    let start = match &ev.focus {
                        Some(f) => {
                            let place = ev.volumes[f.volume].catalog.path(f.node);
                            self.log(trf!("Dossier {} retrouvé sur {} : {}, {place}.", "Folder {} found on {}: {}, {place}.", f.path.display(), ev.path.display(), ev.volumes[f.volume].place()));
                            Target::Dir(f.volume as u16, f.node)
                        }
                        None => first.map_or(Target::Image, |v| Target::Dir(v as u16, ROOT)),
                    };
                    // Empreintes au démarrage : image brute qui ne change pas, ou conteneur à vérifier.
                    let raw = (!ev.is_live() && ev.has_raw_image()) || ev.verifier.is_some();
                    self.sh.ev = Some(Arc::new(ev));
                    // Fuseau de la preuve : celui des réglages, si la case « Appliquer automatiquement » est cochée.
                    if self.settings.fuseau_auto {
                        self.set_fuseau(Some(self.settings.fuseau.clone()), Origine::Ouverture);
                    }
                    self.push_tab(start);
                    // Seule l'empreinte de l'image peut démarrer d'elle-même (Réglages) : les autres traitements se lancent du menu.
                    if raw && self.settings.hash_on_open {
                        self.log(tr!("Empreintes de l'image lancées dès l'ouverture (Réglages > Paramètres) : en arrière-plan, interruptibles.", "Image hashes started on opening (Settings > Preferences): in the background, interruptible."));
                        self.start_image_hash();
                    }
                    self.log(
                        tr!("Les types affichés sont déduits des extensions (en estompé) tant que \
                         « Identifier les types par signature » n'a pas été lancé depuis le menu Traitements.", "The types shown are deduced from extensions (dimmed) until “Identify file types by signature” has been run from the Processing menu."),
                    );
                    self.start_restore();
                }
                Msg::Opened(_, Err(e)) => {
                    self.opening = None;
                    self.log(trf!("Ouverture impossible : {e}", "Cannot open: {e}"));
                    self.error = Some(e);
                    if self.pending_affaire.take().is_some() {
                        self.log(tr!("Chargement de l'affaire abandonné : sa preuve n'a pas pu être ouverte.", "Case loading abandoned: its evidence could not be opened."));
                        self.affaire_path = None;
                        self.show_log = true;
                    }
                }
                Msg::Idents(batch) => {
                    for (k, ident) in batch {
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.ident = Some(ident);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::Entropy(batch) => {
                    for (k, r) in batch {
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.entropy = Some(r);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::Icons(batch) => {
                    for (k, scan) in batch {
                        self.icon_work.pending.remove(&k);
                        if let Some(m) = self.sh.meta.get_mut(k.0 as usize).and_then(|v| v.get_mut(k.1 as usize)) {
                            m.icon = Some(scan);
                        }
                    }
                    self.sh.meta_version += 1;
                }
                Msg::ImageHash(h) => {
                    let Some(ev) = self.sh.ev.clone() else { continue };
                    let mut verdicts = Vec::new();
                    for (algo, ok) in crate::report::hash_verdicts(&ev, &h) {
                        verdicts.push(if ok { trf!("{algo} conforme à l'empreinte stockée", "{algo} matches the stored hash") } else { trf!("ATTENTION : {algo} DIFFÉRENT de l'empreinte stockée", "WARNING: {algo} DIFFERENT from the stored hash") });
                    }
                    if ev.stored_hashes.is_empty() && ev.verifier.is_some() {
                        verdicts.push(tr!("ce format ne stocke pas d'empreinte de l'image entière : son intégrité est établie par la vérification propre au format", "this format does not store a hash of the whole image: its integrity is established by the format's own verification").into());
                    } else if ev.stored_hashes.is_empty() {
                        verdicts.push(tr!("aucune empreinte stockée dans la preuve à comparer", "no hash stored in the evidence to compare").into());
                    }
                    if !ev.acquisition_errors.is_empty() {
                        let n: u64 = ev.acquisition_errors.iter().map(|e| e.1).sum();
                        verdicts.push(trf!("ATTENTION : {n} secteur(s) illisible(s) à l'acquisition, remplacés dans l'image par le motif prévu par son format", "WARNING: {n} sector(s) unreadable at acquisition, replaced in the image by the pattern its format provides"));
                    }
                    if !h.complete() {
                        verdicts.push(trf!("ATTENTION : empreintes INCOMPLÈTES, {} octet(s) n'ont pas pu être lus", "WARNING: INCOMPLETE hashes, {} byte(s) could not be read", h.missing));
                    }
                    let errors = ev.source.read_errors();
                    if errors > 0 {
                        let bad = ev.source.bad_sectors();
                        let list: Vec<String> = bad.iter().take(20).map(|s| s.to_string()).collect();
                        verdicts.push(trf!(
                            "ATTENTION : {errors} secteur(s) illisible(s) remplacés par des zéros dans le calcul (LBA : {}{})", "WARNING: {errors} unreadable sector(s) replaced by zeros in the computation (LBA: {}{})",
                            list.join(", "),
                            if bad.len() > 20 { trf!(" … ; {} au total", " …; {} in total", bad.len()) } else { String::new() }
                        ));
                    }
                    if ev.is_live() {
                        verdicts.push(tr!("support lu en direct : empreinte non reproductible s'il est monté", "medium read directly: hash not reproducible if it is mounted").into());
                    }
                    self.log(trf!("Empreintes de l'image : MD5 {} · SHA-1 {} · SHA-256 {} — {}.", "Image hashes: MD5 {} · SHA-1 {} · SHA-256 {} — {}.", h.md5, h.sha1, h.sha256, verdicts.join(tr!(" ; ", "; "))));
                    // Empreintes déjà connues (calculées plus tôt, ou rechargées avec l'affaire) : comparées.
                    if let Some(old) = self.image_hash.take() {
                        self.compare_image_hash(&old, &h);
                    }
                    self.image_hash = Some(h);
                    self.show_log = true;
                }
                Msg::Integrity(checks) => {
                    let summary = crate::report::integrity_summary(&checks);
                    let alert = checks.iter().any(|c| c.outcome == oexplore_engine::source::Outcome::Differente);
                    self.log(trf!("Vérification d'intégrité du format : {}{summary}.", "Format integrity verification: {}{summary}.", if alert { tr!("ATTENTION, ", "WARNING, ") } else { "" }));
                    for c in checks.iter().filter(|c| c.outcome != oexplore_engine::source::Outcome::Conforme) {
                        self.log(c.line());
                    }
                    self.integrity = Some(checks);
                    self.show_log = true;
                }
                Msg::FileHashes(batch) => {
                    self.sh.hashes.extend(batch);
                    self.sh.meta_version += 1;
                }
                Msg::Indexed { job, segment, cover } => {
                    // D'une indexation arrêtée, d'une preuve fermée ou d'un index remplacé depuis : écarté.
                    if self.sh.contenu.job != Some(job) || self.sh.ev.is_none() {
                        continue;
                    }
                    if let Some((seg, sha)) = segment {
                        if seg.premier != self.sh.contenu.documents() {
                            self.log(trf!(
                                "ATTENTION : segment d'index écarté (documents à partir de {}, l'index en a {}) ; relancez l'indexation.", "WARNING: index segment discarded (documents from {}, the index has {}); run the indexing again.",
                                seg.premier,
                                self.sh.contenu.documents()
                            ));
                            self.show_log = true;
                            continue;
                        }
                        self.sh.contenu.ajouter(seg, sha);
                        self.extraits = None;
                    }
                    self.sh.contenu.couverture.extend(cover);
                    self.sh.meta_version += 1;
                }
                Msg::ContentQuery { generation, demande, reponse } => {
                    if self.sh.contenu.recevoir(generation, demande, reponse) {
                        ctx.request_repaint();
                    }
                }
                Msg::Exif(k, data) => {
                    self.sh.exif.insert(k, data);
                }
                Msg::Thumb(k, img) => self.sh.thumbs.store(ctx, k, img),
                Msg::ThumbsDropped(keys) => self.sh.thumbs.forget(&keys),
                Msg::Viewer { tab, serial, loaded } => {
                    let media = self.sh.media.clone();
                    if tab == PREVIEW {
                        self.preview.receive(serial, loaded, ctx, &media);
                    } else if let Some((_, t)) = self.dock.iter_all_tabs_mut().find(|(_, t)| t.id == tab) {
                        t.viewer.receive(serial, loaded, ctx, &media);
                    }
                }
                Msg::JobDone(id) => {
                    self.finish_live(id);
                    self.run_ended(id);
                    if self.sh.contenu.job == Some(id) {
                        self.sh.contenu.job = None;
                    }
                    // Rattachement arrêté sans résultat (fil interrompu) : il n'est plus attendu.
                    if self.affaire_job.is_some_and(|j| j.0 == id) {
                        self.affaire_job = None;
                    }
                    if self.icon_work.job == Some(id) && std::mem::take(&mut self.icon_work.yielded) {
                        // Arrêté pour laisser la place à un traitement : les images pas encore
                        // examinées reviennent en file, et l'examen reprendra ensuite.
                        let limit = self.sh.icons.rule().max_side();
                        for k in std::mem::take(&mut self.icon_work.running) {
                            if self.sh.meta(k).icon.is_none_or(|s| s.needs(limit)) {
                                self.icon_work.queue.push(k);
                            } else {
                                self.icon_work.pending.remove(&k);
                            }
                        }
                        self.icon_work.job = None;
                    } else if self.icon_work.job == Some(id) {
                        // Arrêté par l'utilisateur : les onglets ne le relancent plus d'eux-mêmes.
                        let stopped = self.jobs.iter().any(|j| j.id == id && j.cancel.load(Ordering::Relaxed));
                        self.icon_work.paused |= stopped;
                        // Les images restées sans résultat pourront être redemandées ;
                        // un arrêt vide aussi la file d'attente.
                        let mut dropped = std::mem::take(&mut self.icon_work.running);
                        if stopped {
                            dropped.append(&mut self.icon_work.queue);
                        }
                        for k in dropped {
                            self.icon_work.pending.remove(&k);
                        }
                        self.icon_work.job = None;
                        if self.icon_work.queue.is_empty() || stopped {
                            self.icon_report();
                        }
                    }
                    // Une étape des traitements automatiques : la suivante partira dès que plus rien ne tourne.
                    self.auto_job_done(id);
                    self.jobs.retain(|j| j.id != id);
                    if self.unlock.job == Some(id) {
                        self.unlock.job = None;
                    }
                    if let Some(i) = self.reports.iter().position(|r| r.0 == id) {
                        let (_, report) = self.reports.remove(i);
                        self.finish(report);
                    }
                }
                Msg::Carved { base, ev, open } => {
                    // Résultat d'une image fermée entre-temps : ignoré.
                    if self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        for (v, vol) in ev.volumes.iter().enumerate() {
                            if let Some(m) = self.sh.meta.get_mut(v) {
                                m.resize(vol.catalog.nodes.len(), Meta::default());
                            }
                        }
                        self.sh.ev = Some(Arc::new(ev));
                        self.sh.meta_version += 1;
                        self.show_log = true;
                        if let Some((v, dir)) = open {
                            self.push_tab(Target::Dir(v, dir));
                        }
                        // Des conteneurs de l'affaire attendaient peut-être ces fichiers carvés.
                        self.retry_pending();
                    }
                }
                Msg::Expanded { base, ev, open } => {
                    // Preuve fermée ou remplacée entre-temps : le résultat est écarté.
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        self.log(tr!("Extraction terminée après un changement de la preuve affichée : relancez-la.", "Extraction finished after the displayed evidence changed: run it again."));
                        continue;
                    }
                    for (v, vol) in ev.volumes.iter().enumerate() {
                        if let Some(m) = self.sh.meta.get_mut(v) {
                            m.resize(vol.catalog.nodes.len(), Meta::default());
                        }
                    }
                    self.sh.ev = Some(ev);
                    self.sh.meta_version += 1;
                    if let Some(k) = open {
                        let has = self.sh.ev.as_ref().is_some_and(|e| !e.volumes[k.0 as usize].catalog.children(k.1).is_empty());
                        if has {
                            match self.active_tab() {
                                Some(tab) => tab.navigate(Target::Dir(k.0, k.1)),
                                None => self.push_tab(Target::Dir(k.0, k.1)),
                            }
                        } else if let Some(tab) = self.active_tab() {
                            // Rien à extraire : le double-clic ouvre le fichier lui-même, comme pour un fichier ordinaire.
                            tab.show_single();
                        }
                    }
                    // Des résultats de l'affaire attendaient peut-être ces objets enfants.
                    self.retry_pending();
                }
                Msg::ArchivesOuvertes { base, ouvertes } => {
                    // Une extraction a pu remplacer la preuve entre-temps (elle ne fait qu'ajouter
                    // des objets : les clés restent valables) ; une autre preuve ouverte, non.
                    if !self.sh.ev.as_ref().is_some_and(|cur| cur.path == base.path) {
                        continue;
                    }
                    let opened: BTreeSet<Key> = ouvertes.into_iter().filter(|k| self.archives_scellees.contains(k)).collect();
                    if opened.is_empty() {
                        continue;
                    }
                    self.archives_scellees.retain(|k| !opened.contains(k));
                    let files = self.descendants(&opened);
                    if self.running_treatment().is_none() {
                        self.log(trf!(
                            "Archives chiffrées : {} archive(s) au contenu chiffré désormais lisible(s) ; identification de leurs {} fichier(s).", "Encrypted archives: {} archive(s) with encrypted content now readable; identifying their {} file(s).",
                            opened.len(),
                            files.len()
                        ));
                        self.start_idents_on(Some(files), tr!("fichiers des archives au contenu chiffré désormais lisibles", "files of archives with encrypted content now readable").into());
                    } else {
                        self.log(trf!(
                            "Archives chiffrées : {} archive(s) au contenu chiffré désormais lisible(s) ; leurs fichiers se lisent, leur type se lira par « Identifier les types par signature ».", "Encrypted archives: {} archive(s) with encrypted content now readable; their files can be read, their type will be read by “Identify file types by signature”.",
                            opened.len()
                        ));
                    }
                }
                Msg::NotAContainer(place) => {
                    // Le double-clic n'était pas une extraction : le bilan précédent et son horodatage restent ceux du menu Analyse.
                    if let Some(previous) = self.expand_previous.take() {
                        *self.runs.slot(RunKind::Expand) = previous;
                    }
                    self.log(trf!("{place} : aucun objet enfant, ouvert comme un fichier ordinaire.", "{place}: no child object, opened as an ordinary file."));
                    if let Some(tab) = self.active_tab() {
                        tab.show_single();
                    }
                }
                Msg::ExpandReport { ev, report } => {
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &ev)) {
                        continue;
                    }
                    self.merge_unverified(&report.unverified);
                    let run = self.runs.get(RunKind::Expand).cloned().unwrap_or_default();
                    let (n, bytes) = (report.unverified.len(), report.unverified.iter().map(|u| u.size).sum::<u64>());
                    if n > 0 {
                        self.log(trf!(
                            "Objets enfants : {n} entrée(s) d'archive ({}) dont le CRC-32 n'a pas été vérifié ; menu Analyse > Objets enfants > Entrées non traitées.", "Child objects: {n} archive entry(ies) ({}) whose CRC-32 has not been verified; Analysis menu > Child objects > Unprocessed entries.",
                            fmt_size(bytes)
                        ));
                    }
                    // Archives chiffrées qu'aucun mot de passe connu n'a ouvertes.
                    for e in &report.extracted {
                        self.archives_verrouillees.remove(&(e.vol as u16, e.node));
                    }
                    self.archives_verrouillees.extend(report.locked.iter().map(|&(v, id)| (v as u16, id)));
                    self.archives_scellees.extend(report.sealed.iter().map(|&(v, id)| (v as u16, id)));
                    let double_click = !self.expand_tab;
                    if !report.locked.is_empty() || !report.sealed.is_empty() {
                        self.log(trf!(
                            "Archives chiffrées qu'aucun mot de passe connu n'ouvre : {} dont la liste des fichiers est chiffrée, {} au contenu chiffré ; Traitements > Mots de passe des archives…", "Encrypted archives that no known password opens: {} whose file list is encrypted, {} with encrypted content; Processing > Archive passwords…",
                            report.locked.len(),
                            report.sealed.len()
                        ));
                        // Une archive chiffrée ouverte d'un double-clic : on demande son mot de passe.
                        if double_click {
                            self.passwords_window.open = true;
                        }
                    }
                    let details = self.expand_details();
                    let open = std::mem::take(&mut self.expand_tab);
                    self.keep_last_children(Arc::new(ChildrenReport { scope: run.portee, debut: run.debut, details, report: (*report).clone() }), open);
                }
                Msg::CrcDone { base, ev, results } => self.crc_done(base, ev, results),
                Msg::Unlocked { base, volume, result } => {
                    // Preuve fermée, ou remplacée entre-temps (carving) : on ne mélange pas.
                    if !self.sh.ev.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &base)) {
                        if result.is_ok() {
                            self.log(tr!("Déverrouillage terminé après un changement de la preuve affichée : relancez-le.", "Unlocking finished after the displayed evidence changed: run it again."));
                        }
                        continue;
                    }
                    match result {
                        Ok(ev) => {
                            let vol = ev.volumes[volume].clone();
                            // Le volume verrouillé n'avait que sa racine : aucune clé distribuée ne change de sens.
                            if let Some(m) = self.sh.meta.get_mut(volume) {
                                *m = vec![Meta::default(); vol.catalog.nodes.len()];
                            }
                            let who = vol.encryption.as_ref().and_then(|e| e.unlocked.clone()).unwrap_or_default();
                            self.log(trf!("{} déverrouillé ({who}) : {} élément(s). La preuve n'est pas modifiée.", "{} unlocked ({who}): {} item(s). The evidence is not modified.", vol.place(), vol.catalog.nodes.len() - 1));
                            self.sh.ev = Some(Arc::new(ev));
                            self.sh.meta_version += 1;
                            self.unlock = UnlockDialog::default();
                            match self.active_tab() {
                                Some(tab) if tab.target == Target::Dir(volume as u16, ROOT) => tab.navigate(Target::Dir(volume as u16, ROOT)),
                                _ => self.push_tab(Target::Dir(volume as u16, ROOT)),
                            }
                            // Des résultats de l'affaire attendaient peut-être ce volume.
                            self.retry_pending();
                        }
                        Err(e) => {
                            self.log(trf!("Déverrouillage refusé : {e}.", "Unlocking refused: {e}."));
                            self.unlock.error = Some(format!("{}.", capitalize(&e)));
                        }
                    }
                }
                Msg::BrowserReport(report) => {
                    let label = report.title.clone();
                    if report.sources.is_empty() && report.failures.is_empty() {
                        self.log(trf!("Éléments de navigation web : aucun fichier de navigateur dans {label}.", "Web browsing artifacts: no browser file in {label}."));
                        self.show_log = true;
                        continue;
                    }
                    self.log(trf!(
                        "Éléments de navigation web dans {label} : {} fichier(s) de navigateurs, {} ({} élément(s)){}.", "Web browsing artifacts in {label}: {} browser file(s), {} ({} item(s)){}.",
                        report.sources.len(),
                        report.summary(),
                        report.entries(),
                        if report.failures.is_empty() { String::new() } else { trf!(" ; {} fichier(s) illisible(s)", "; {} unreadable file(s)", report.failures.len()) }
                    ));
                    // Bilan par navigateur : fichiers, éléments de chaque nature, et ce qui manque.
                    let mut by_browser: Vec<(browser::Browser, usize, usize, Vec<browser::Kind>)> = Vec::new();
                    for s in &report.sources {
                        let a = &s.extract.artifact;
                        let i = match by_browser.iter().position(|x| x.0 == a.browser) {
                            Some(i) => i,
                            None => {
                                by_browser.push((a.browser, 0, 0, Vec::new()));
                                by_browser.len() - 1
                            }
                        };
                        by_browser[i].1 += 1;
                        by_browser[i].2 += usize::from(a.origin != browser::Origin::Usual);
                        by_browser[i].3.extend(s.extract.entries.iter().map(|e| e.kind));
                    }
                    by_browser.sort_by_key(|x| x.0);
                    for (b, files, outside, kinds) in by_browser {
                        let counts: Vec<String> = [
                            browser::Kind::Visit,
                            browser::Kind::Cookie,
                            browser::Kind::Download,
                            browser::Kind::Cache,
                            browser::Kind::Favicon,
                            browser::Kind::Bookmark,
                            browser::Kind::Session,
                            browser::Kind::Search,
                        ]
                        .iter()
                        .map(|&k| {
                            let n = kinds.iter().filter(|&&x| x == k).count();
                            format!("{} {n}", k.label().to_lowercase())
                        })
                        .collect();
                        let outside = if outside > 0 { trf!(", dont {outside} hors de l'emplacement habituel", ", of which {outside} outside the usual location") } else { String::new() };
                        self.log(trf!("  · {} : {files} fichier(s){outside} ; {} élément(s) : {}.", "  · {}: {files} file(s){outside}; {} item(s): {}.", b.label(), kinds.len(), counts.join(", ")));
                    }
                    let away: Vec<&crate::browserview::Folder> = report.folders.iter().filter(|f| !f.usual).collect();
                    if !report.folders.is_empty() {
                        self.log(trf!(
                            "Dossiers portant le nom d'un navigateur : {}, dont {} hors de l'emplacement habituel{}", "Folders bearing a browser's name: {}, of which {} outside the usual location{}",
                            report.folders.len(),
                            away.len(),
                            if away.is_empty() { "." } else { " :" }
                        ));
                        for f in away.iter().take(20) {
                            self.log(trf!("  · {} ({}) : {} fichier(s) de navigateur lu(s) sur {}.", "  · {} ({}): {} browser file(s) read out of {}.", f.path, f.browser.label(), f.read, f.files));
                        }
                        if away.len() > 20 {
                            self.log(trf!("  · … et {} autre(s), listés dans l'onglet du résultat.", "  · … and {} other(s), listed in the result tab.", away.len() - 20));
                        }
                    }
                    self.keep_last_results(RunKind::Browser);
                    self.browser_reports.push(report.clone());
                    self.push_tab(Target::Browser(report));
                }
                Msg::OsReport(report) => {
                    let flagged = report.sections.iter().flat_map(|s| &s.tables).flat_map(|t| &t.rows).filter(|r| r.mark == oexplore_engine::os::Mark::Notable).count();
                    self.log(trf!(
                            "Analyse du système terminée : {} — {}. {} section(s), {} ligne(s), {flagged} signalée(s){}.", "System analysis finished: {} — {}. {} section(s), {} row(s), {flagged} flagged{}.",
                            report.install.title,
                            report.title,
                            report.sections.len(),
                            report.rows(),
                            if report.cancelled { tr!(" ; interrompue à la demande, donc incomplète", "; interrupted on request, hence incomplete") } else { "" }
                        ));
                    for n in &report.notes {
                        self.log(format!("  · {n}"));
                    }
                    self.keep_last_results(RunKind::Os);
                    self.os_reports.push(report.clone());
                    self.push_tab(Target::Os(report));
                }
                Msg::AffaireRead(id, path, result) => self.affaire_read(id, path, result),
                Msg::AffaireRestored { id, base, restored } => self.affaire_restored(id, base, *restored),
                Msg::AffaireSaved { path, sha256, summary, evidence, numeros } => {
                    self.log(trf!("Affaire enregistrée : {} ({summary}). SHA-256 du fichier : {sha256}.", "Case saved: {} ({summary}). SHA-256 of the file: {sha256}.", path.display()));
                    // Proposé au prochain enregistrement, si la même preuve est toujours ouverte.
                    if self.sh.ev.as_ref().is_some_and(|ev| ev.path == evidence) {
                        self.affaire_path = Some(path);
                        self.affaire_numeros = Some(numeros);
                    }
                    self.show_log = true;
                }
                Msg::Log(m) => self.log(m),
                Msg::Refused { reason } => {
                    self.log(trf!("Écriture refusée : {reason}", "Write refused: {reason}"));
                    self.refused = Some(reason);
                }
                Msg::Notice(message) => {
                    self.log(message);
                    self.show_log = true;
                }
                // Déjà ouverte avant ce `match` : `Bus::send` n'enveloppe qu'une fois.
                Msg::DeLaPreuve { .. } => {}
            }
        }
    }
}

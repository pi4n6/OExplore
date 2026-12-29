use super::*;
use crate::affaire::tests::{overwrite_file, plant_png, zip_stored};

/// Image FAT d'essai, propre à chaque essai : un ZIP (un raccourci Internet
/// et un ZIP imbriqué) à la place de /hasard.bin, et un PNG effacé dans
/// l'espace libre, que seul le carving retrouve.
fn image(tag: &str) -> PathBuf {
    use std::io::Read;
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
    let dir = std::env::temp_dir().join(format!("oexplore-auto-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fat.img");
    std::fs::write(&path, data).unwrap();
    let inner = zip_stored(&[("dedans.txt", b"objet imbrique")], None);
    let url = b"[InternetShortcut]\r\nURL=https://exemple.org/page\r\n";
    let lnk = lnk_bytes("D:\\rapport.docx");
    let outer = zip_stored(&[("lisez.txt", b"bonjour"), ("Favoris/exemple.url", url), ("interne.zip", &inner), ("Bureau/rapport.lnk", &lnk)], Some(30_000));
    overwrite_file(&path, "/hasard.bin", &outer);
    plant_png(&path);
    path
}

/// Raccourci Windows minimal : sa cible, sur un volume fixe.
fn lnk_bytes(target: &str) -> Vec<u8> {
    let mut b = vec![0u8; 0x4C];
    b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    b[4..20].copy_from_slice(&oexplore_engine::os::lnk::CLSID);
    b[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
    let vol: Vec<u8> = [17u32, 3, 0x1234_5678, 16].iter().flat_map(|x| x.to_le_bytes()).chain([0]).collect();
    let base: Vec<u8> = target.bytes().chain([0]).collect();
    let (base_off, suffix_off) = (0x1C + vol.len(), 0x1C + vol.len() + base.len());
    for x in [suffix_off + 1, 0x1C, 1, 0x1C, base_off, 0, suffix_off] {
        b.extend((x as u32).to_le_bytes());
    }
    b.extend(vol);
    b.extend(base);
    b.push(0);
    b
}

fn app() -> (App, egui::Context) {
    // App::new lance un service local dont le port, global, est la seule
    // destination permise aux outils confinés (Landlock) : pas pendant
    // qu'un autre essai s'en sert (`apercu_video_par_sa_vignette`, dont
    // ffprobe échouait quand un autre essai changeait le port).
    let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    app_sous_verrou()
}

/// `app()` pour un essai qui tient déjà le verrou des essais locaux.
fn app_sous_verrou() -> (App, egui::Context) {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = App::new(&cc, None);
    // Avertissement du premier lancement déjà lu : sa fenêtre modale
    // bloquerait les autres essais de l'interface. Il a son propre essai
    // (`avertissement_au_premier_lancement`).
    app.settings.avertissement = crate::settings::AVERTISSEMENT;
    (app, ctx)
}

/// Écran d'accueil : les boutons d'ouverture ont tous la même taille.
#[test]
fn accueil_boutons_de_meme_taille() {
    let (mut app, ctx) = app();
    let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))), ..Default::default() };
    let out = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.welcome(ui));
    });
    let mut tailles: Vec<(i32, i32)> = out
        .shapes
        .iter()
        .filter_map(|c| match &c.shape {
            egui::Shape::Rect(r) if r.rect.width() < 1000.0 && r.rect.height() < 60.0 => Some((r.rect.width().round() as i32, r.rect.height().round() as i32)),
            _ => None,
        })
        .collect();
    tailles.sort_unstable();
    tailles.dedup();
    assert_eq!(tailles.len(), 1, "cadres des boutons : {tailles:?}");
    let boutons = out.shapes.iter().filter(|c| matches!(&c.shape, egui::Shape::Rect(r) if r.rect.width().round() as i32 == tailles[0].0)).count();
    assert_eq!(boutons, 5, "les cinq boutons");
}

/// La boucle de l'application, sans dessin, jusqu'à `done` ; un seul traitement à la fois, à chaque tour.
fn run_until(app: &mut App, ctx: &egui::Context, what: &str, done: impl Fn(&App) -> bool) {
    let start = std::time::Instant::now();
    while !done(app) {
        assert!(start.elapsed().as_secs() < 180, "{what} : trop long ; journal : {:#?}", app.log);
        app.receive(ctx);
        app.pump_auto();
        let running: Vec<String> = app.jobs.iter().filter(|j| j.kind.exclusive()).map(|j| j.label()).collect();
        assert!(running.len() <= 1, "{what} : plusieurs traitements en même temps : {running:?}");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn opened(tag: &str) -> (App, egui::Context) {
    let (mut app, ctx) = app();
    app.open_now(image(tag), false);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    (app, ctx)
}

fn lines(app: &App, prefix: &str) -> Vec<String> {
    app.log.iter().map(|l| l.1.clone()).filter(|l| l.starts_with(prefix)).collect()
}

/// Archives 7z chiffrées (AES-256) et ZIP mêlant entrée en clair et entrée
/// chiffrée (ZipCrypto), mot de passe « secret », dans un dossier ouvert en
/// mode logique : extraites sans mot de passe, elles sont signalées ; le mot
/// de passe donné, celle à la liste chiffrée est rouverte et celles au
/// contenu chiffré reconnues lisibles (par une entrée chiffrée, pas par
/// l'entrée en clair), leurs fichiers identifiés de nouveau. Le mot de passe
/// n'apparaît jamais au journal.
#[test]
fn archives_chiffrees_et_mots_de_passe() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
    let dir = std::env::temp_dir().join(format!("oexplore-aes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(fixtures.join("chiffre-liste.7z"), dir.join("liste.7z")).unwrap();
    std::fs::copy(fixtures.join("chiffre-contenu.7z"), dir.join("contenu.7z")).unwrap();
    std::fs::copy(fixtures.join("zip-mixte.zip"), dir.join("mixte.zip")).unwrap();
    let (mut app, ctx) = app();
    app.open_now(dir.clone(), true);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    let key = |app: &App, p: &str| {
        let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
        (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).map(|i| (0u16, i))
    };
    let read = |app: &App, k: Key| {
        let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
        let mut buf = vec![0u8; vol.data_len(k.1) as usize];
        vol.read_node(k.1, 0, &mut buf).map(|n| buf[..n].to_vec())
    };
    let (liste, contenu, mixte) = (key(&app, "/liste.7z").unwrap(), key(&app, "/contenu.7z").unwrap(), key(&app, "/mixte.zip").unwrap());
    app.start_expand(vec![liste, contenu, mixte], true, false, None, "essai".into());
    run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty() && !a.archives_scellees.is_empty());
    assert_eq!(app.archives_verrouillees, BTreeSet::from([liste]));
    assert_eq!(app.archives_scellees, BTreeSet::from([contenu, mixte]));
    assert!(lines(&app, "Archives chiffrées qu'aucun mot de passe connu n'ouvre : 1 dont la liste des fichiers est chiffrée, 2 au contenu chiffré").len() == 1, "{:#?}", app.log);
    let notes = key(&app, "/contenu.7z/notes.txt").expect("inventoriée sans mot de passe");
    assert!(read(&app, notes).is_err());
    let (clair, secret) = (key(&app, "/mixte.zip/lisezmoi.txt").unwrap(), key(&app, "/mixte.zip/secret.txt").unwrap());
    assert_eq!(read(&app, clair).unwrap(), b"Archive remise par le temoin.\n");
    assert!(read(&app, secret).is_err());

    // Un mauvais mot de passe : rien ne s'ouvre.
    app.add_password("faux");
    run_until(&mut app, &ctx, "premier essai", |a| a.jobs.is_empty() && lines(a, "Objets enfants : ").len() >= 2);
    assert_eq!(app.archives_verrouillees, BTreeSet::from([liste]));
    assert!(read(&app, notes).is_err());
    // Le bon : la liste se rouvre, le contenu se lit, les fichiers sont identifiés de nouveau.
    app.add_password("secret");
    run_until(&mut app, &ctx, "second essai", |a| a.jobs.is_empty() && a.archives_verrouillees.is_empty() && a.archives_scellees.is_empty());
    run_until(&mut app, &ctx, "identification", |a| a.jobs.is_empty());
    let texte = b"Compte rendu d'audition, 3 mars.\n".repeat(4);
    assert_eq!(read(&app, notes).unwrap(), texte);
    assert_eq!(read(&app, key(&app, "/liste.7z/notes.txt").expect("liste rouverte")).unwrap(), texte);
    assert_eq!(read(&app, secret).unwrap(), b"Le code du coffre est 4512.\n");
    assert!(lines(&app, "Archives chiffrées : 2 archive(s) au contenu chiffré désormais lisible(s)").len() == 1, "{:#?}", app.log);
    // Déjà connu : rien de plus au journal.
    let before = app.log.len();
    app.add_password("secret");
    assert_eq!(app.log.len(), before);
    assert_eq!(app.passwords_window.message.as_deref(), Some("Déjà dans la liste."));
    // Le journal ne montre que des numéros.
    assert!(lines(&app, "Archives chiffrées : mot de passe n°2 ajouté").len() == 1);
    assert!(!app.log.iter().any(|l| l.1.contains("secret") || l.1.contains("faux")), "{:#?}", app.log);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Une date de modification d'un fichier de l'image FAT d'essai : écrite à
/// l'heure locale, sans fuseau.
fn date_fat(app: &App) -> (oexplore_engine::catalog::Stamp, oexplore_engine::catalog::TimeBasis, u8) {
    let ev = app.sh.ev.as_ref().unwrap();
    let n = ev.volumes[0].catalog.nodes.iter().find(|n| !n.is_dir && n.stamp(1).is_some()).expect("un fichier daté");
    (n.stamp(1).unwrap(), n.basis, n.precision)
}

/// Onglet Horodatage : le fuseau n'est appliqué à l'ouverture que si la case
/// est cochée ; la preuve ouverte suit alors le réglage ; il se pose et se
/// retire à la main ; un nom inconnu est refusé ; tout est noté au journal ;
/// et les heures locales de FAT, que ce système écrit sans fuseau, restent
/// telles qu'écrites : le fuseau ne s'y applique pas.
#[test]
fn journal_suit_le_fuseau_choisi() {
    let paris = Fuseau::Iana("Europe/Paris".into());
    let (mut app, _ctx) = app();
    app.sync_fuseau();
    // Par défaut : UTC, sans décalage ; aucune ligne pour le premier réglage vu.
    assert_eq!(app.journal_horloge.entete(), "UTC");
    assert!(lines(&app, "Journal : ").is_empty());
    // Le fuseau choisi, sans preuve ouverte ni case cochée : le journal le suit.
    app.settings.fuseau = paris.clone();
    app.sync_fuseau();
    assert_eq!(app.journal_horloge.fuseau(), Some(&paris));
    assert_eq!(app.journal_horloge.entete(), "Europe/Paris");
    assert!(app.fuseau_preuve.is_none());
    let note = lines(&app, "Journal : ");
    assert!(note.len() == 1 && note[0].contains("Europe/Paris") && note[0].contains("décalage"), "{note:?}");
    // 15 mars 2024 à 14:30:07 UTC : 15:30:07 à Paris.
    assert_eq!(app.journal_horloge.instant(1_710_513_007), format!("{} +01:00", app.journal_horloge.format().ecrire(1_710_513_007 + 3600)));
    // Le même fuseau revu : rien de plus ; la case seule : rien non plus.
    app.sync_fuseau();
    app.settings.fuseau_auto = true;
    app.sync_fuseau();
    assert_eq!(lines(&app, "Journal : ").len(), 1);
    // Retour à l'UTC.
    app.settings.fuseau = Fuseau::default();
    app.sync_fuseau();
    assert_eq!(app.journal_horloge.entete(), "UTC");
    assert!(lines(&app, "Journal : ").last().is_some_and(|l| l.contains("en UTC, sans décalage")));
}

#[test]
fn fuseau_applique_a_chaque_preuve() {
    let paris = Fuseau::Iana("Europe/Paris".into());
    let ny = Fuseau::Iana("America/New_York".into());
    // Case décochée (par défaut) : la preuve s'ouvre sans fuseau.
    let (mut app, ctx) = opened("fuseau");
    app.sync_fuseau();
    assert!(!app.settings.fuseau_auto);
    assert!(app.fuseau_preuve.is_none());
    let (st, basis, precision) = date_fat(&app);
    assert_eq!(basis, oexplore_engine::catalog::TimeBasis::Local);
    assert!(app.sh.horloge.full(st, precision, basis).contains("fuseau inconnu"));

    // À la main : Paris, dates à l'heure de Paris (réglage par défaut).
    app.settings.fuseau = paris.clone();
    app.sync_fuseau();
    assert!(app.fuseau_preuve.is_none(), "case décochée : le choix seul ne change rien à la preuve");
    app.set_fuseau(Some(paris.clone()), Origine::Manuel);
    assert_eq!(app.fuseau_preuve, Some((paris.clone(), Origine::Manuel)));
    assert_eq!(app.sh.horloge.fuseau(), Some(&paris));
    // FAT : l'heure locale telle qu'écrite, sans conversion ni décalage.
    let texte = app.sh.horloge.full(st, precision, basis);
    assert!(texte.contains("(heure locale du poste d'origine, telle qu'écrite : ce format n'enregistre pas de fuseau"), "{texte}");
    assert!(!texte.contains("UTC") && !texte.contains("+01:00") && !texte.contains("+02:00"), "{texte}");
    assert_eq!(app.sh.horloge.short(st.secs, basis), format!("{} (local)", oexplore_engine::catalog::fmt_time(st.secs)));
    assert!(dates_note(basis, precision, &app.sh.horloge).contains("le fuseau Europe/Paris de la preuve ne s'y applique pas"));
    // La feuille du volume le dit.
    let ev = app.sh.ev.clone().unwrap();
    let sheet = app.place_sheet(&ev, placeview::Place::Volume(0));
    let row = sheet.sections.iter().flat_map(|s| &s.rows).find(|r| r.0 == "Dates de ce volume").expect("ligne « Dates de ce volume »");
    assert!(row.1.contains("heures locales sans fuseau") && row.1.contains("le fuseau ne s'y applique pas"), "{}", row.1);
    assert!(lines(&app, "Fuseau horaire de ").iter().any(|l| l.contains(": Europe/Paris, appliqué depuis l'onglet Horodatage (base IANA")));

    // Case cochée : la preuve ouverte reçoit le fuseau choisi, et le suit.
    app.settings.fuseau = ny.clone();
    app.sync_fuseau();
    assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&paris), "case décochée : la preuve garde son fuseau");
    app.settings.fuseau_auto = true;
    app.sync_fuseau();
    assert_eq!(app.fuseau_preuve, Some((ny.clone(), Origine::Reglage)));
    assert!(app.log.last().unwrap().1.contains("America/New_York, appliqué automatiquement au changement du réglage, à la place de Europe/Paris"));

    // Un nom inconnu de la base : refusé, la preuve garde le sien.
    app.set_fuseau(Some(Fuseau::Iana("Mars/Olympus_Mons".into())), Origine::Manuel);
    assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&ny));
    assert!(app.log.last().unwrap().1.contains("inconnu de la base IANA intégrée"));

    // Retiré : dates en UTC, heures locales sans fuseau.
    app.set_fuseau(None, Origine::Manuel);
    assert!(app.sh.horloge.fuseau().is_none());
    assert!(app.log.last().unwrap().1.starts_with("Fuseau horaire America/New_York retiré de "));

    // Nouvelle preuve, case cochée : le fuseau choisi dès l'ouverture.
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
    app.open_now(image("fuseau-2"), false);
    assert!(app.fuseau_preuve.is_none(), "fermée : plus de fuseau");
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    assert_eq!(app.fuseau_preuve, Some((ny.clone(), Origine::Ouverture)));
    assert_eq!(app.sh.horloge.fuseau(), Some(&ny));
    assert!(lines(&app, "Fuseau horaire de ").last().unwrap().contains("America/New_York, appliqué automatiquement à l'ouverture"));
}

/// Le fuseau de la preuve est enregistré avec l'affaire, et rétabli au
/// chargement à la place de celui appliqué à l'ouverture.
#[test]
fn fuseau_enregistre_et_retabli_avec_l_affaire() {
    let paris = Fuseau::Iana("Europe/Paris".into());
    let (mut app, ctx) = opened("fuseau-affaire");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
    app.set_fuseau(Some(paris.clone()), Origine::Manuel);
    let path = app.sh.ev.as_ref().unwrap().path.clone();
    let snap = affaire::Snapshot {
        ev: app.sh.ev.clone().unwrap(),
        hashes: Vec::new(),
        tags: Vec::new(),
        tag_names: Vec::new(),
        idents: Vec::new(),
        entropy: Vec::new(),
        os: Vec::new(),
        browser: Vec::new(),
        image_hash: None,
        integrity: None,
        runs: affaire::Runs::default(),
        pending: affaire::Items::default(),
        contenu: Vec::new(),
        index: None,
        fuseau: app.fuseau_preuve.as_ref().map(|f| f.0.clone()),
        numeros: Default::default(),
    };
    let a = affaire::build(&snap, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    let json = serde_json::to_vec(&a).unwrap();
    assert!(String::from_utf8_lossy(&json).contains(r#""horodatage":{"fuseau":{"iana":"Europe/Paris"},"base":""#));
    let a = affaire::parse(&json).unwrap();
    assert!(a.summary().contains("fuseau horaire Europe/Paris"));

    // Rouverte avec un autre fuseau appliqué automatiquement : celui de l'affaire l'emporte.
    // (Sans empreinte de l'image à l'ouverture : l'essai n'admet qu'un traitement à la fois.)
    app.settings.hash_on_open = false;
    app.close_image();
    app.settings.fuseau = Fuseau::Iana("Asia/Tokyo".into());
    app.settings.fuseau_auto = true;
    app.sync_fuseau();
    app.pending_affaire = Some(a);
    app.open_now(path, false);
    run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.fuseau_preuve.as_ref().is_some_and(|f| f.1 == Origine::Affaire));
    assert_eq!(app.fuseau_preuve.as_ref().map(|f| &f.0), Some(&paris));
    assert!(lines(&app, "Affaire : son fuseau remplace Asia/Tokyo").len() == 1, "{:#?}", app.log);

    // Une affaire d'avant cette version (sans fuseau) : la preuve garde celui de l'ouverture.
    let mut vieille = affaire::parse(&json).unwrap();
    vieille.horodatage = None;
    app.close_image();
    app.pending_affaire = Some(vieille);
    app.open_now(image("fuseau-affaire"), false);
    run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none());
    assert_eq!(app.fuseau_preuve, Some((Fuseau::Iana("Asia/Tokyo".into()), Origine::Ouverture)));
}
/// Une affaire d'avant la cinquante-huitième passe : son examinateur, son
/// dossier et ses commentaires de balise sont dits au journal, pas repris ;
/// la balise, elle, revient. Réenregistrée, l'affaire n'en garde rien.
#[test]
fn affaire_d_avant_examinateur_et_commentaires_dits() {
    let (mut app, ctx) = opened("affaire-commentaires");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
    let ev = app.sh.ev.clone().unwrap();
    let fichier = jobs::all_files(&ev)[0];
    app.pose_balise(vec![fichier], "photo");
    // Une seconde balise sur le même fichier : une seconde ligne dans l'affaire.
    app.pose_balise(vec![fichier], "à verser");
    let snapshot = |app: &App| affaire::Snapshot {
        ev: app.sh.ev.clone().unwrap(),
        hashes: Vec::new(),
        tags: app.sh.tags_affaire(),
        tag_names: app.sh.tag_names.iter().cloned().collect(),
        idents: Vec::new(),
        entropy: Vec::new(),
        os: Vec::new(),
        browser: Vec::new(),
        image_hash: None,
        integrity: None,
        runs: affaire::Runs::default(),
        pending: affaire::Items::default(),
        contenu: Vec::new(),
        index: None,
        fuseau: None, numeros: Default::default(),
    };
    let a = affaire::build(&snapshot(&app), &std::sync::atomic::AtomicBool::new(false)).unwrap();
    // Telle qu'une version d'avant l'aurait écrite.
    let mut v = serde_json::to_value(&a).unwrap();
    v["examinateur"] = "A. Martin".into();
    v["dossier"] = "2026/42".into();
    v["balises"][0]["commentaire"] = "vue de près".into();
    let a = affaire::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!((a.examinateur.as_str(), a.balises[0].commentaire.as_str()), ("A. Martin", "vue de près"));
    app.settings.hash_on_open = false;
    app.close_image();
    assert!(app.sh.tags.is_empty());
    app.affaire_read(0, std::env::temp_dir().join("affaire_d_avant.json"), Ok((Box::new(a), "0".repeat(64))));
    run_until(&mut app, &ctx, "chargement de l'affaire", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && !a.sh.tags.is_empty());
    assert_eq!(lines(&app, "Affaire enregistrée par « A. Martin », dossier « 2026/42 ».").len(), 1, "{:#?}", app.log);
    assert_eq!(lines(&app, "1 commentaire(s) de balise de cette affaire ne sont pas repris").len(), 1, "{:#?}", app.log);
    app.titrer(&ctx);
    assert_eq!(app.titre, "OExplore - 2026/42", "l'ancien numéro de dossier tient lieu de numéro d'affaire");
    assert_eq!(app.sh.tags.get(&fichier), Some(&Balises::from(["photo".to_string(), "à verser".to_string()])), "les deux balises reviennent");
    let json = serde_json::to_string(&affaire::build(&snapshot(&app), &std::sync::atomic::AtomicBool::new(false)).unwrap()).unwrap();
    assert!(!json.contains("\"examinateur\"") && !json.contains("\"dossier\"") && !json.contains("\"commentaire\"") && !json.contains("Martin"), "{json}");
    assert!(json.contains("\"balise\":\"photo\"") && json.contains("\"balise\":\"à verser\""), "{json}");
}

/// Parcours complet dans l'application : extraction récursive, empreintes,
/// balises sur les objets enfants, enregistrement, fermeture, chargement.
/// Tout revient sur les mêmes objets enfants, sans avertissement. Pendant le
/// chargement, enregistrer est refusé : l'affaire écrite n'aurait pas encore
/// ses résultats, et remplacerait celle qui se charge.
#[test]
fn affaire_avec_objets_enfants_dans_l_application() {
    let (mut app, ctx) = opened("affaire-enfants");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
    let ev = app.sh.ev.clone().unwrap();
    let zip = (0u16, ev.volumes[0].catalog.find_path("/hasard.bin").unwrap());
    app.start_expand(vec![zip], true, true, None, "essai".into());
    run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty());
    let ev = app.sh.ev.clone().unwrap();
    let vol = ev.volumes[0].clone();
    let files = jobs::all_files(&ev);
    app.start_hashes(files.clone(), "toute l'image");
    run_until(&mut app, &ctx, "empreintes", |a| a.jobs.is_empty());
    let kids: Vec<Key> = (1..vol.catalog.nodes.len() as u32).filter(|&i| vol.node(i).flags & F_EMBEDDED != 0).map(|i| (0u16, i)).collect();
    assert!(kids.len() >= 5);
    for k in &kids {
        app.sh.tags.insert(*k, Balises::from([vol.catalog.path(k.1)]));
    }
    let hashes_before: HashMap<String, String> = app.sh.hashes.iter().map(|(k, h)| (vol.catalog.path(k.1), h.sha256.clone())).collect();
    let idents_before = app.sh.meta[0].iter().filter(|m| m.ident.is_some()).count();
    let dir = std::env::temp_dir().join(format!("oexplore-affaire-app-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("affaire.json");
    // Titre de la fenêtre : le chemin de la preuve, puis les numéros une fois l'affaire enregistrée.
    app.titrer(&ctx);
    assert_eq!(app.titre, crate::titre::fenetre(None, Some(&ev.path.display().to_string())));
    assert!(app.titre.starts_with("OExplore - ") && app.titre.ends_with(".img"), "{}", app.titre);
    (app.rapport.procedure, app.rapport.affaire) = (" 2026/00118".into(), "AFF-42".into());
    app.titrer(&ctx);
    assert!(app.titre.ends_with(".img"), "saisis, mais l'affaire n'est pas encore enregistrée");
    app.save_affaire_to(path.clone());
    run_until(&mut app, &ctx, "enregistrement", |a| a.jobs.is_empty());
    app.titrer(&ctx);
    assert_eq!(app.titre, "OExplore - 2026/00118 AFF-42");
    let saved = std::fs::read(&path).unwrap();
    let log_before = app.log.len();
    app.settings.hash_on_open = false;
    app.close_image();
    app.titrer(&ctx);
    assert_eq!(app.titre, "OExplore");
    // Une autre affaire entre-temps : ses numéros ne doivent pas rester.
    (app.rapport.procedure, app.rapport.affaire) = ("autre".into(), String::new());
    let job = app.new_job(JobKind::AffaireLoad, "Lecture de l'affaire");
    jobs::spawn_read_affaire(app.sh.bus.clone(), job, path.clone());
    // Preuve rouverte, rattachement en cours : enregistrer est refusé.
    run_until(&mut app, &ctx, "début du chargement", |a| a.affaire_job.is_some_and(|j| j.1));
    app.save_affaire_to(path.clone());
    assert!(lines(&app, "Enregistrement de l'affaire refusé : son chargement n'est pas fini").len() == 1, "{:#?}", app.log);
    assert!(!app.jobs.iter().any(|j| j.kind == JobKind::AffaireSave));
    run_until(&mut app, &ctx, "chargement", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && a.jobs.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), saved, "l'affaire chargée n'a pas été remplacée");
    app.titrer(&ctx);
    assert_eq!(app.titre, "OExplore - 2026/00118 AFF-42");
    assert_eq!((app.rapport.procedure.as_str(), app.rapport.affaire.as_str()), ("2026/00118", "AFF-42"), "repris par la fenêtre du rapport");
    let ev2 = app.sh.ev.clone().unwrap();
    let vol2 = &ev2.volumes[0];
    let hashes_after: HashMap<String, String> = app.sh.hashes.iter().map(|(k, h)| (vol2.catalog.path(k.1), h.sha256.clone())).collect();
    assert_eq!(hashes_after, hashes_before);
    let wrong = app.sh.tags.iter().filter(|(k, t)| *t != &Balises::from([vol2.catalog.path(k.1)])).count();
    assert_eq!((app.sh.tags.len(), wrong), (kids.len(), 0));
    assert_eq!(app.sh.meta[0].iter().filter(|m| m.ident.is_some()).count(), idents_before);
    assert!(app.affaire_pending.is_empty(), "{} en attente", app.affaire_pending.entries());
    assert!(!app.log[log_before..].iter().any(|l| l.1.contains("ATTENTION")), "{:#?}", &app.log[log_before..]);
    // Chargée, elle s'enregistre de nouveau.
    app.save_affaire_to(path.clone());
    run_until(&mut app, &ctx, "second enregistrement", |a| a.jobs.is_empty());
    assert!(lines(&app, "Affaire enregistrée : ").len() == 2, "{:#?}", app.log);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Archive 7-Zip à la liste des fichiers chiffrée, extraite avec son mot de
/// passe et enregistrée ; rechargée dans une session qui ne le connaît pas :
/// elle est signalée, son extraction et les balises de ses objets enfants
/// attendent ; le mot de passe donné, elle est rouverte et tout est rattaché.
/// Un rattachement arrêté ne perd rien de ce qui attend.
#[test]
fn affaire_avec_archive_chiffree_rechargee_sans_mot_de_passe() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
    let dir = std::env::temp_dir().join(format!("oexplore-affaire-7z-app-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let preuve = dir.join("preuve");
    std::fs::create_dir_all(&preuve).unwrap();
    std::fs::copy(fixtures.join("chiffre-liste.7z"), preuve.join("liste.7z")).unwrap();
    let (mut app, ctx) = app();
    app.open_now(preuve.clone(), true);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some() && a.jobs.is_empty());
    let archive = (0u16, app.sh.ev.as_ref().unwrap().volumes[0].catalog.find_path("/liste.7z").unwrap());
    app.add_password("secret");
    app.start_expand(vec![archive], true, false, None, "essai".into());
    run_until(&mut app, &ctx, "extraction", |a| a.jobs.is_empty());
    let ev = app.sh.ev.clone().unwrap();
    let vol = ev.volumes[0].clone();
    let kids: Vec<Key> = vol.catalog.children(archive.1).iter().map(|&i| (0u16, i)).filter(|k| !vol.node(k.1).is_dir).collect();
    assert!(!kids.is_empty(), "{:#?}", app.log);
    for k in &kids {
        app.sh.tags.insert(*k, Balises::from([vol.catalog.path(k.1)]));
    }
    let path = dir.join("affaire.json");
    app.save_affaire_to(path.clone());
    run_until(&mut app, &ctx, "enregistrement", |a| a.jobs.is_empty());

    // Nouvelle session : aucun mot de passe connu.
    app.close_image();
    for (n, _) in app.sh.passwords.list() {
        app.sh.passwords.remove(n);
    }
    let log_before = app.log.len();
    // (Sans la fenêtre de mise en garde du mode logique, qui attendrait l'examinateur.)
    app.settings.warn_logical = false;
    let job = app.new_job(JobKind::AffaireLoad, "Lecture de l'affaire");
    jobs::spawn_read_affaire(app.sh.bus.clone(), job, path.clone());
    run_until(&mut app, &ctx, "chargement", |a| a.sh.ev.is_some() && a.pending_affaire.is_none() && a.affaire_job.is_none() && a.jobs.is_empty());
    let journal: Vec<String> = app.log[log_before..].iter().map(|l| l.1.clone()).collect();
    assert!(journal.iter().any(|l| l.contains("ne se rouvre(nt) pas sans mot de passe")), "{journal:#?}");
    assert!(!journal.iter().any(|l| l.contains("même nombre d'objets enfants")), "{journal:#?}");
    assert_eq!(app.archives_verrouillees, BTreeSet::from([archive]));
    assert_eq!((app.affaire_pending.objets_enfants.len(), app.affaire_pending.balises.len()), (1, kids.len()));
    assert!(app.sh.tags.is_empty());

    // Un rattachement arrêté : ce qui attend reste.
    let waiting = app.affaire_pending.entries();
    let base = app.sh.ev.clone().unwrap();
    app.affaire_job = Some((9999, false));
    app.affaire_restored(9999, base, affaire::Restored { cancelled: true, ..Default::default() });
    assert_eq!(app.affaire_pending.entries(), waiting);
    assert!(lines(&app, "Rattachement des résultats de l'affaire en attente arrêté").len() == 1, "{:#?}", app.log);

    // Le mot de passe donné : l'archive est rouverte, les balises rattachées.
    // (Le rattachement part dès l'archive rouverte, pendant que ses objets enfants sont
    // identifiés : deux traitements à la fois, comme au chargement avec l'empreinte de l'image.)
    app.add_password("secret");
    let start = std::time::Instant::now();
    while !(app.jobs.is_empty() && app.affaire_job.is_none() && app.archives_verrouillees.is_empty() && app.affaire_pending.is_empty()) {
        assert!(start.elapsed().as_secs() < 180, "réouverture : trop long ; journal : {:#?}", app.log);
        app.receive(&ctx);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let ev2 = app.sh.ev.clone().unwrap();
    let wrong = app.sh.tags.iter().filter(|(k, t)| *t != &Balises::from([ev2.volumes[0].catalog.path(k.1)])).count();
    assert_eq!((app.sh.tags.len(), wrong), (kids.len(), 0));
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn traitements_automatiques_dans_l_ordre_par_defaut() {
    let (mut app, ctx) = opened("ordre");
    assert_eq!(app.settings.auto_steps, auto::default_steps());
    // Les empreintes de l'image partent à l'ouverture (réglage par défaut) : l'enchaînement attend leur fin.
    let hashing = app.running_treatment().is_some();
    app.start_auto(Scope::Image);
    // L'indexation est parmi les étapes : l'emplacement des fichiers temporaires est vérifié d'abord.
    assert!(app.auto.is_none() && app.avant_auto.is_some());
    app.confirmer_auto(false);
    assert!(app.auto.is_some());
    assert!(app.sh.contenu.travail_en_service().is_some(), "dossier de travail créé avant la première étape");
    if hashing {
        assert!(app.auto.as_ref().unwrap().current().is_none(), "la première étape attend la fin du traitement en cours");
    }
    // Pendant l'enchaînement, rien d'autre ne se lance, même d'un menu contextuel.
    let files = jobs::all_files(app.sh.ev.as_ref().unwrap());
    assert_eq!(app.start_hashes(files, "essai"), Started::Refused);
    assert!(app.log.last().unwrap().1.contains("les traitements automatiques sont en cours"));
    run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());

    // Chaque étape dans l'ordre : 4, 3, 5, 3, 1, 2, 6, 7, 9. Aucun système n'est installé sur cette
    // clé FAT : l'analyse du système a lieu quand même (« Sans système reconnu »).
    let steps = lines(&app, "Traitements automatiques, étape ");
    let expected = [
        "étape 1 sur 9 (Récupérer par carving).",
        "étape 2 sur 9 (Identifier les types par signature).",
        "étape 3 sur 9 (Extraire les objets enfants des conteneurs).",
        // Fichiers carvés et objets enfants sont identifiés dès leur ajout : rien à relire.
        "étape 4 sur 9 (Identifier les types par signature) : passée, tous les fichiers ont déjà leur type",
        "étape 5 sur 9 (Analyser l'OS).",
        "étape 6 sur 9 (Extraire les éléments de navigation web).",
        "étape 7 sur 9 (Détecter les fichiers chiffrés (entropie)).",
        "étape 8 sur 9 (Indexer le contenu).",
        "étape 9 sur 9 (Détecter les icônes et logos).",
    ];
    assert_eq!(steps.len(), expected.len(), "{steps:#?}");
    for (got, want) in steps.iter().zip(expected) {
        assert!(got.contains(want), "{got} ≠ {want}");
    }
    let done = lines(&app, "Traitements automatiques terminés");
    assert_eq!(done.len(), 1, "{:#?}", app.log);
    assert!(done[0].contains("8 étape(s) faite(s), 1 passée(s), rien à faire sur 9"), "{}", done[0]);

    // Chaque étape a laissé son résultat, comme lancée à la main.
    for kind in [RunKind::Browser, RunKind::Signatures, RunKind::Carving, RunKind::Expand, RunKind::Entropy, RunKind::Index] {
        let run = app.runs.get(kind).unwrap_or_else(|| panic!("{} : pas de traitement noté", kind.label()));
        assert_eq!((run.etat.as_str(), run.portee.as_str()), (affaire::done(), if kind == RunKind::Carving { run.portee.as_str() } else { "toute l'image" }), "{}", kind.label());
    }
    // L'analyse du système aussi : faite après l'extraction, elle voit ce qu'elle a ajouté (le raccourci tiré
    // de l'archive).
    let run = app.runs.get(RunKind::Os).expect("analyse du système notée");
    assert_eq!(run.etat, affaire::done());
    assert!(run.portee.starts_with("Sans système reconnu — Partition 1"), "{}", run.portee);
    assert_eq!(app.os_reports.len(), 1);
    let report = &app.os_reports[0];
    assert_eq!((report.install.kind, report.title.as_str()), (oexplore_engine::os::OsKind::Aucun, "Artefacts hors installation"));
    assert!(report.sections.iter().any(|s| s.title == "Volumes examinés"));
    let links = report.sections.iter().find(|s| s.title == "Raccourcis (LNK)").expect("raccourci de l'archive lu");
    assert!(links.tables[0].rows.iter().any(|r| r.cells[3] == "D:\\rapport.docx"), "{:?}", links.tables[0].rows);
    assert_eq!(lines(&app, "Analyse du système terminée : Sans système reconnu — Partition 1").len(), 1, "{:#?}", app.log);
    assert!(app.dock.iter_all_tabs().any(|(_, t)| matches!(&t.target, Target::Os(r) if Arc::ptr_eq(r, report))), "son onglet est ouvert");
    let ev = app.sh.ev.clone().unwrap();
    let vol = &ev.volumes[0];
    let path_of = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p);
    assert!(path_of("/$Carving").is_some(), "le PNG effacé est retrouvé par le carving");
    let deep = path_of("/hasard.bin/interne.zip/dedans.txt").expect("ZIP imbriqué extrait");
    assert!(app.sh.meta((0, deep)).ident.is_some(), "objet enfant identifié");
    assert!(app.children_last.as_ref().is_some_and(|c| c.report.containers >= 2));
    // L'extraction des éléments de navigation web aussi voit le raccourci tiré de l'archive.
    assert!(
        app.browser_reports.iter().flat_map(|r| &r.sources).flat_map(|s| &s.extract.entries).any(|e| e.url == "https://exemple.org/page"),
        "{:#?}",
        app.log
    );
    // Et tout est mesuré : l'entropie de chaque fichier.
    assert!(jobs::all_files(&ev).iter().filter(|&&k| vol.data_len(k.1) > 0).all(|&k| app.sh.meta(k).entropy.is_some()));
    // Les images (ici, celle que le carving a retrouvée) sont examinées : le filtre des icônes est utilisable.
    assert!(app.sh.icones_examinees());
    // Et indexé : chaque fichier a sa couverture ; le texte de l'objet enfant imbriqué se retrouve.
    assert!(jobs::all_files(&ev).iter().all(|k| app.sh.contenu.couverture.contains_key(k)), "{:#?}", app.log);
    // Par mots, puis par expression régulière (tout le texte relu) : même réponse.
    for d in [crate::contenu::Demande::mots("IMBRIQUÉ"), crate::contenu::Demande::new(r"imbriqu\w\b", true)] {
        app.sh.contenu.demander(&d, &app.sh.bus);
        run_until(&mut app, &ctx, "recherche dans le contenu", |a| a.sh.contenu.reponse(&d).is_some());
        let r = app.sh.contenu.reponse(&d).unwrap();
        let crate::contenu::Reponse::Trouve { docs, .. } = &*r else { panic!("recherche {} refusée", d.decrire()) };
        assert_eq!(app.sh.contenu.occurrences((0, deep), docs), Some(1), "{}", d.decrire());
        let hits: Vec<Key> = app.sh.contenu.couverture.keys().copied().filter(|&k| app.sh.contenu.occurrences(k, docs).is_some()).collect();
        assert_eq!(hits, vec![(0, deep)], "{}", d.decrire());
    }
    // Fini : les traitements se lancent de nouveau.
    assert_ne!(app.start_hashes(jobs::all_files(&ev), "essai"), Started::Refused);
    // Le dossier de travail de l'index est effacé, comme à la fermeture de la preuve.
    app.sh.contenu.vider();
}

/// L'espace libre commence par une photo effacée : « $Non alloué » n'est ni
/// un JPEG ni une image, pour l'identification, les icônes et les filtres ;
/// ni quand une affaire enregistrée avant le dit.
#[test]
fn espace_non_alloue_pas_une_image() {
    use std::io::{Seek, SeekFrom, Write};
    let path = image("non-alloue");
    let (offset, libre) = {
        let ev = oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
        let vol = &ev.volumes[0];
        let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).is_raw_area()).unwrap();
        (vol.offset + vol.free_runs[0].offset, id)
    };
    let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00";
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(jpeg).unwrap();
    drop(f);
    let (mut app, ctx) = app();
    app.open_now(path, false);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    let zone: Key = (0, libre);
    app.settings.auto_steps = vec![Step::Signatures, Step::Icons];
    app.start_auto(Scope::Image);
    run_until(&mut app, &ctx, "types et icônes", |a| a.auto.is_none());
    let sans_type = |app: &App| {
        let i = app.sh.ident(zone);
        i.ftype.is_none() && i.category == Category::Other && !i.by_content
    };
    assert!(app.sh.meta(zone).ident.is_some() && sans_type(&app), "identifié, et sans type");
    assert!(app.sh.meta(zone).icon.is_none(), "jamais examiné comme une image");
    // Affaire d'avant la correction : le type JPEG enregistré n'est pas repris.
    app.sh.meta[0][libre as usize].ident = None;
    let ancien = sig::identify(jpeg, "");
    assert_eq!(ancien.type_name(), "JPEG");
    let photo = jobs::all_files(app.sh.ev.as_ref().unwrap()).into_iter().find(|&k| k != zone).unwrap();
    app.sh.meta[0][photo.1 as usize].ident = None;
    let n = app.apply_found(affaire::Found { idents: vec![(zone, ancien), (photo, ancien)], ..Default::default() });
    assert_eq!(n[2], 2);
    assert!(app.sh.meta(zone).ident.is_some() && sans_type(&app));
    assert_eq!(app.sh.ident(photo).type_name(), "JPEG", "un vrai fichier garde le type de l'affaire");
}

/// « Sur : la sélection » : rien de sélectionné dans la liste, c'est le
/// dossier choisi dans le panneau de gauche ; un conteneur sélectionné
/// compte avec ses objets enfants. Les traitements automatiques gardent la
/// portée choisie au lancement et la revoient à chaque étape : les objets
/// enfants extraits en cours de route y sont traités, rien hors d'elle ;
/// le carving, qui balaie un volume entier, n'y est fait que si elle
/// couvre un volume en entier.
#[test]
fn portee_des_traitements_et_de_la_selection() {
    let (mut app, ctx) = opened("portee");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    let ev = app.sh.ev.clone().unwrap();
    let path_of = |app: &App, p: &str| {
        let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
        (0..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).map(|i| (0u16, i)).unwrap_or_else(|| panic!("{p} absent"))
    };
    let (dossier, lisez, zip) = (path_of(&app, "/DOSSIER"), path_of(&app, "/DOSSIER/lisez_moi.txt"), path_of(&app, "/hasard.bin"));

    // Dossier choisi dans l'arbre, rien de sélectionné dans la liste : la sélection, c'est lui.
    app.push_tab(Target::Dir(dossier.0, dossier.1));
    assert_eq!(app.scope_label(Scope::Selection), "la sélection : dossier « DOSSIER » du panneau de gauche");
    let (files, label) = app.scope(Scope::Selection);
    assert!(files.contains(&lisez) && !files.contains(&zip), "{files:?}");
    assert_eq!(label, "la sélection : dossier « DOSSIER » du panneau de gauche");
    assert_eq!(files, app.scope(Scope::Tab).0, "comme l'onglet");
    // Identification des types sur cette sélection : notée avec sa portée.
    app.start_idents_scope(Scope::Selection);
    run_until(&mut app, &ctx, "identification", |a| a.running_treatment().is_none());
    let run = app.runs.get(RunKind::Signatures).unwrap();
    assert_eq!((run.portee.as_str(), run.details.as_str()), (label.as_str(), format!("{} fichier(s)", files.len()).as_str()));
    assert!(app.sh.meta(lisez).ident.is_some() && app.sh.meta(zip).ident.is_none(), "rien hors de la portée");
    // Partition entière choisie dans l'arbre.
    app.push_tab(Target::Dir(0, ROOT));
    assert!(app.scope_label(Scope::Selection).ends_with(" entière, choisie dans le panneau de gauche"), "{}", app.scope_label(Scope::Selection));
    assert_eq!(app.emprise(Scope::Selection).0.volumes_entiers(&ev), [0]);
    // Onglet de résultat sans sélection : rien.
    app.push_tab(Target::Hits(Arc::new(HitSet { title: "essai".into(), items: vec![lisez], detail: HashMap::new(), hex_query: None })));
    assert!(app.scope(Scope::Selection).0.is_empty());
    assert_eq!(app.scope_label(Scope::Selection), "la sélection (aucun élément sélectionné)");

    // Le ZIP sélectionné dans la liste de la racine : traitements automatiques sur lui seul.
    app.push_tab(Target::Dir(0, ROOT));
    app.active_tab().unwrap().choisir(vec![zip]);
    assert_eq!(app.scope_label(Scope::Selection), "la sélection (1 élément(s))");
    app.settings.auto_steps = vec![Step::Signatures, Step::Expand, Step::Signatures, Step::Carving, Step::Os, Step::Index, Step::Entropy];
    app.start_auto(Scope::Selection);
    app.confirmer_auto(false);
    // Le choix est figé : changer la sélection ensuite n'y fait rien.
    app.active_tab().unwrap().choisir(vec![lisez]);
    run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
    assert_eq!(lines(&app, "Traitements automatiques lancés sur la sélection (1 élément(s)), 7 étape(s)").len(), 1, "{:#?}", app.log);
    let steps = lines(&app, "Traitements automatiques, étape ");
    let expected = [
        "étape 1 sur 7 (Identifier les types par signature).",
        "étape 2 sur 7 (Extraire les objets enfants des conteneurs).",
        "étape 3 sur 7 (Identifier les types par signature) : passée, tous les fichiers ont déjà leur type",
        "étape 4 sur 7 (Récupérer par carving) : passée, le carving balaie l'espace libre de volumes entiers, et la portée (la sélection (1 élément(s))) n'en couvre aucun en entier",
        "étape 5 sur 7 (Analyser l'OS) : passée, l'analyse du système lit des volumes entiers (registre, comptes, journaux, corbeilles), et la portée (la sélection (1 élément(s))) n'en couvre aucun en entier",
        "étape 6 sur 7 (Indexer le contenu).",
        "étape 7 sur 7 (Détecter les fichiers chiffrés (entropie)).",
    ];
    assert_eq!(steps.len(), expected.len(), "{steps:#?}");
    for (got, want) in steps.iter().zip(expected) {
        assert!(got.contains(want), "{got} ≠ {want}");
    }
    assert!(lines(&app, "Traitements automatiques terminés").iter().any(|l| l.contains("sur la sélection (1 élément(s))")));
    for kind in [RunKind::Expand, RunKind::Index, RunKind::Entropy] {
        assert_eq!(app.runs.get(kind).map(|r| r.portee.as_str()), Some("la sélection (1 élément(s))"), "{}", kind.label());
    }
    assert!(app.runs.get(RunKind::Carving).is_none(), "pas de carving pour un fichier");
    // Les objets enfants extraits en cours de route sont traités (le ZIP imbriqué compris) ; rien hors de la sélection.
    let deep = path_of(&app, "/hasard.bin/interne.zip/dedans.txt");
    let ev = app.sh.ev.clone().unwrap();
    for k in [zip, deep] {
        assert!(app.sh.contenu.couverture.contains_key(&k) && app.sh.meta(k).entropy.is_some(), "{}", ev.volumes[0].catalog.path(k.1));
    }
    assert!(!app.sh.contenu.couverture.contains_key(&lisez) && app.sh.meta(lisez).entropy.is_none(), "hors de la portée");

    // La partition entière, par l'onglet : le carving s'y fait, et l'analyse du système (sans système installé).
    app.settings.auto_steps = vec![Step::Carving, Step::Os];
    app.push_tab(Target::Dir(0, ROOT));
    app.start_auto(Scope::Tab);
    run_until(&mut app, &ctx, "carving", |a| a.auto.is_none());
    assert!(app.runs.get(RunKind::Carving).is_some_and(|r| r.etat == affaire::done()));
    assert!(app.runs.get(RunKind::Os).is_some_and(|r| r.etat == affaire::done()), "{:#?}", app.log);
    assert_eq!(app.os_reports.iter().map(|r| r.install.volumes.clone()).collect::<Vec<_>>(), [vec![0]]);
    let vol = &app.sh.ev.as_ref().unwrap().volumes[0];
    assert!((1..vol.catalog.nodes.len() as u32).any(|i| vol.catalog.path(i) == "/$Carving"));
    app.sh.contenu.vider();
}

/// Les empreintes des fichiers et la détection des icônes, ajoutées à la
/// liste des étapes : lancées sur la portée, puis passées quand elles
/// reviennent, tout étant déjà fait. Les icônes examinées, la case
/// « Icônes et logos » du filtre Type devient utilisable.
#[test]
fn traitements_automatiques_empreintes_et_icones() {
    let (mut app, ctx) = opened("empreintes-icones");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    // Les images de cette clé ne sont que dans l'espace libre : le carving les retrouve d'abord.
    app.settings.auto_steps = vec![Step::Carving, Step::Hashes, Step::Icons, Step::Hashes, Step::Icons];
    assert!(!app.sh.icones_examinees());
    app.start_auto(Scope::Image);
    run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
    let steps = lines(&app, "Traitements automatiques, étape ");
    let expected = [
        "étape 1 sur 5 (Récupérer par carving).",
        "étape 2 sur 5 (Calculer les empreintes des fichiers).",
        "étape 3 sur 5 (Détecter les icônes et logos).",
        "étape 4 sur 5 (Calculer les empreintes des fichiers) : passée, empreintes des ",
        "étape 5 sur 5 (Détecter les icônes et logos) : passée, les ",
    ];
    assert_eq!(steps.len(), expected.len(), "{steps:#?}");
    for (got, want) in steps.iter().zip(expected) {
        assert!(got.contains(want), "{got} ≠ {want}");
    }
    assert!(lines(&app, "Traitements automatiques terminés")[0].contains("3 étape(s) faite(s), 2 passée(s), rien à faire sur 5"), "{:#?}", app.log);
    // Toutes les empreintes des fichiers, et chaque image examinée, avec son bilan au journal.
    let ev = app.sh.ev.clone().unwrap();
    let files = jobs::all_files(&ev);
    assert!(files.iter().all(|k| app.sh.hashes.contains_key(k)));
    let images: Vec<Key> = files.iter().copied().filter(|&k| app.sh.ident(k).category == Category::Image).collect();
    assert!(!images.is_empty() && images.iter().all(|&k| app.sh.meta(k).icon.is_some()));
    assert!(app.sh.icones_examinees());
    assert_eq!(lines(&app, "Détection des icônes : ").len(), 1, "{:#?}", app.log);
}

#[test]
fn arreter_les_traitements_automatiques() {
    let (mut app, ctx) = opened("arret");
    app.settings.auto_steps = vec![Step::Signatures, Step::Carving, Step::Entropy];
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    app.start_auto(Scope::Image);
    assert_eq!(app.auto.as_ref().and_then(|c| c.current()).map(|c| c.0), Some(0), "rien ne tourne : la première étape part aussitôt");
    app.stop_auto();
    assert!(app.auto.is_none());
    let stop = lines(&app, "Traitements automatiques arrêtés à la demande");
    assert!(stop.len() == 1 && stop[0].contains("non lancées : 2. Récupérer par carving ; 3. Détecter"), "{stop:?}");
    run_until(&mut app, &ctx, "arrêt", |a| a.jobs.is_empty());
    assert!(app.runs.get(RunKind::Carving).is_none() && app.runs.get(RunKind::Entropy).is_none(), "les étapes suivantes ne sont pas lancées");
}

/// « Analyser l'OS » à la main, sur une clé sans système installé : le
/// menu propose « Sans système reconnu — … », et l'analyse a lieu, dans
/// son onglet. La liste suit la preuve : une preuve remplacée (objets
/// enfants extraits) la fait refaire.
#[test]
fn analyser_l_os_sans_systeme_a_la_main() {
    let (mut app, ctx) = opened("os-manuel");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    let installs = app.os_installs();
    assert_eq!(installs.len(), 1, "{installs:?}");
    assert_eq!((installs[0].kind, installs[0].volumes.as_slice()), (oexplore_engine::os::OsKind::Aucun, [0usize].as_slice()));
    assert!(matches!(app.start_os(installs), Started::Job(_)));
    run_until(&mut app, &ctx, "analyse du système", |a| a.running_treatment().is_none() && !a.os_reports.is_empty());
    let r = app.os_reports[0].clone();
    assert_eq!(r.title, "Artefacts hors installation");
    assert!(r.sections.iter().any(|s| s.title == "Volumes examinés"));
    assert!(!r.sections.iter().any(|s| s.title == "Raccourcis (LNK)"), "le raccourci est encore dans l'archive");
    assert!(app.dock.iter_all_tabs().any(|(_, t)| matches!(&t.target, Target::Os(x) if Arc::ptr_eq(x, &r))), "son onglet est ouvert");
    let ev = app.sh.ev.clone().unwrap();
    let zip = (1..ev.volumes[0].catalog.nodes.len() as u32).find(|&i| ev.volumes[0].catalog.path(i) == "/hasard.bin").map(|i| (0u16, i)).unwrap();
    app.start_expand(vec![zip], true, false, None, "essai".into());
    run_until(&mut app, &ctx, "extraction", |a| a.running_treatment().is_none() && a.replacing().is_none() && !a.sh.ev.as_ref().is_some_and(|e| Arc::ptr_eq(e, &ev)));
    drop(ev);
    let installs = app.os_installs();
    assert!(matches!(app.start_os(installs), Started::Job(_)));
    run_until(&mut app, &ctx, "seconde analyse du système", |a| a.running_treatment().is_none() && a.os_reports.first().is_some_and(|x| !Arc::ptr_eq(x, &r)));
    let links = app.os_reports[0].sections.iter().find(|s| s.title == "Raccourcis (LNK)").expect("le raccourci extrait de l'archive est lu");
    assert_eq!(links.tables[0].rows[0].cells[3], "D:\\rapport.docx");
}

#[test]
fn etape_arretee_ou_en_erreur() {
    let (mut app, _ctx) = app();
    // Arrêtée (bouton « Arrêter » de la barre d'état, ou mémoire) : l'enchaînement s'arrête.
    let job = app.new_job(JobKind::Idents, "Identification des types par signature");
    job.cancel.store(true, Ordering::Relaxed);
    let mut chain = Chain::new(vec![Step::Signatures, Step::Entropy], crate::journal::now_iso(), Emprise::Image, "toute l'image".into());
    chain.launched(job.id);
    app.auto = Some(chain);
    app.auto_job_done(job.id + 1000);
    assert!(app.auto.is_some(), "fin d'un autre traitement : ignorée");
    app.auto_job_done(job.id);
    assert!(app.auto.is_none());
    let last = &app.log.last().unwrap().1;
    assert!(last.starts_with("Traitements automatiques arrêtés : étape 1 sur 2") && last.contains("non lancées : 2. Détecter"), "{last}");
    // Interrompue par une erreur : la suivante partira quand même.
    let job = app.new_job(JobKind::Idents, "Identification des types par signature");
    job.failed.store(true, Ordering::Relaxed);
    let mut chain = Chain::new(vec![Step::Signatures, Step::Entropy], crate::journal::now_iso(), Emprise::Image, "toute l'image".into());
    chain.launched(job.id);
    app.auto = Some(chain);
    app.auto_job_done(job.id);
    assert_eq!(app.auto.as_ref().and_then(|c| c.due()), Some((1, Step::Entropy)));
    assert!(app.log.last().unwrap().1.contains("interrompue par une erreur ; les étapes suivantes sont lancées quand même"));
    // Aucune étape réglée : rien n'est lancé.
    app.auto = None;
    app.settings.auto_steps.clear();
    app.start_auto(Scope::Image);
    assert!(app.auto.is_none());
}

#[test]
fn balises_du_menu() {
    let (mut app, ctx) = opened("balises");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    let files = jobs::all_files(app.sh.ev.as_ref().unwrap());
    let (a, b) = (files[0], files[1]);
    // Créée sans élément : listée, avec 0.
    app.manage_balise(ManageAction::Create("à verser".into()), Vec::new());
    assert_eq!(app.sh.balises(), vec![("à verser".to_string(), 0)]);
    // Posée (Ajouter une balise), puis sur deux éléments (Gérer, Ctrl+1).
    app.pose_balise(vec![a], " photo ");
    app.manage_balise(ManageAction::Pose("photo".into()), vec![a, b]);
    assert_eq!(app.sh.tags[&a], Balises::from(["photo".to_string()]));
    assert_eq!(app.sh.balises(), vec![("photo".to_string(), 2), ("à verser".to_string(), 0)]);
    // Une seconde balise sur le même élément : elle s'ajoute à la première.
    app.pose_balise(vec![a], "à verser");
    assert_eq!(app.sh.tags[&a], Balises::from(["photo".to_string(), "à verser".to_string()]));
    assert_eq!(app.sh.balises(), vec![("photo".to_string(), 2), ("à verser".to_string(), 1)]);
    // Afficher : un onglet avec ses éléments (les balises n'ont plus de commentaire à y montrer).
    app.manage_balise(ManageAction::Show("photo".into()), Vec::new());
    let shown = app.dock.iter_all_tabs().map(|(_, t)| t).find_map(|t| match &t.target {
        Target::Hits(h) => Some(h.clone()),
        _ => None,
    });
    let shown = shown.expect("onglet des éléments de la balise");
    assert_eq!((shown.title.as_str(), shown.items.len(), shown.detail.len()), ("Balise « photo » (2)", 2, 0));
    // Retirée de la sélection : l'autre balise de « a » reste ; « b » n'est plus annoté.
    app.manage_balise(ManageAction::Unpose("photo".into()), vec![a, b]);
    assert_eq!((app.sh.tags.get(&a), app.sh.tags.get(&b)), (Some(&Balises::from(["à verser".to_string()])), None));
    // Le menu « Baliser » retire une balise que portent tous les éléments visés.
    app.pose_balise(vec![a], "photo");
    app.sh.actions.push(Action::RetireBalise(vec![a], "à verser".into()));
    app.run_actions();
    assert_eq!(app.sh.tags.get(&a), Some(&Balises::from(["photo".to_string()])));
    assert!(app.log.last().unwrap().1.starts_with("Balise « à verser » retirée de 1 élément(s)"));
    // Renommée vers un nom existant : réunies.
    app.retire_balise(&[a], "photo");
    app.pose_balise(vec![b], "photo");
    app.manage_balise(ManageAction::Rename { from: "photo".into(), to: "à verser".into() }, Vec::new());
    assert_eq!(app.sh.balises(), vec![("à verser".to_string(), 1)]);
    assert!(app.log.last().unwrap().1.contains("réunie à la balise de ce nom"));
    // Enregistrée avec l'affaire, même sans élément.
    app.manage_balise(ManageAction::Create("plus tard".into()), Vec::new());
    app.manage_balise(ManageAction::Delete("à verser".into()), Vec::new());
    assert_eq!(app.sh.balises(), vec![("plus tard".to_string(), 0)]);
    assert!(!app.sh.tags.contains_key(&b));
    assert_eq!(app.runs.get(RunKind::Tags).map(|r| r.details.as_str()), Some("balise « à verser » supprimée"));
    // Fermée : plus rien.
    app.close_image();
    assert!(app.sh.balises().is_empty());
}

/// Panneau Aperçu : une vidéo apparaît par sa vignette, faite à la
/// demande, jusqu'à la lecture ; sans vignette, par sa première image.
/// Sauté si ffmpeg est absent.
#[test]
fn apercu_video_par_sa_vignette() {
    use crate::media::{Cover, VideoPlayer};
    let _lock = crate::media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("oexplore-apercu-video-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let made = std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=3", "-pix_fmt", "yuv420p"])
        .arg(dir.join("clip.mp4"))
        .status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("ffmpeg absent : essai sauté");
        return;
    }
    crate::media::detect_ffmpeg();
    let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
    let vol = &ev.volumes[0];
    let id = (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "clip.mp4").unwrap();
    let key = (0, id);
    let (mut app, ctx) = app_sous_verrou();
    app.sh.ev = Some(ev.clone());
    // Demandée au premier affichage, puis prête.
    assert!(matches!(app.video_cover(&ev, key), Cover::Pending));
    let start = std::time::Instant::now();
    let tex = loop {
        app.receive(&ctx);
        match app.video_cover(&ev, key) {
            Cover::Ready(tex, _) => break tex,
            Cover::Pending => {}
            Cover::None => panic!("vignette impossible"),
        }
        assert!(start.elapsed().as_secs() < 60, "vignette trop longue");
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    // Pas de vignette pour ce qui n'est pas une vidéo : un dossier.
    assert!(matches!(app.video_cover(&ev, (0, oexplore_engine::catalog::ROOT)), Cover::None));
    // Le lecteur dessine la vignette tant que la lecture n'a pas commencé ; sans elle, la première image.
    let server = app.sh.media.clone().expect("service local");
    let url = server.publish(Arc::new(oexplore_engine::catalog::NodeSource { volume: vol.clone(), id }));
    let info = crate::media::probe(&url).expect("ffprobe ou ffmpeg");
    let poster = crate::media::frame_at(&url, 0.0, 960);
    assert!(poster.is_some());
    let mut player = VideoPlayer::new(server, url, info, poster, &ctx);
    let mut drawn = |cover: Cover| {
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| player.ui(ui, 1.0, cover));
        });
        let mut ids = Vec::new();
        let mut stack: Vec<egui::Shape> = out.shapes.into_iter().map(|c| c.shape).collect();
        while let Some(shape) = stack.pop() {
            match shape {
                egui::Shape::Vec(v) => stack.extend(v),
                s if s.texture_id() != egui::TextureId::default() => ids.push(s.texture_id()),
                _ => {}
            }
        }
        ids
    };
    let with_cover = drawn(Cover::Ready(tex, egui::vec2(160.0, 120.0)));
    assert_eq!(with_cover, vec![tex]);
    let first_frame = drawn(Cover::None);
    assert_eq!(first_frame.len(), 1);
    assert_ne!(first_frame[0], tex);
    drop(player);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Textes dessinés par une image de l'interface, avec leur place.
fn textes_dessines(out: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
    let mut textes = Vec::new();
    let mut pile: Vec<egui::Shape> = out.shapes.iter().map(|c| c.shape.clone()).collect();
    while let Some(forme) = pile.pop() {
        match forme {
            egui::Shape::Vec(v) => pile.extend(v),
            egui::Shape::Text(t) => textes.push((t.galley.text().to_string(), t.galley.rect.translate(t.pos.to_vec2()))),
            _ => {}
        }
    }
    textes
}

/// Une image de l'application entière (`update`), avec ces événements.
fn image_app(app: &mut App, ctx: &egui::Context, events: Vec<egui::Event>) -> Vec<(String, egui::Rect)> {
    let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1000.0))), events, ..Default::default() };
    let mut frame = eframe::Frame::_new_kittest();
    let out = ctx.run(input, |ctx| eframe::App::update(app, ctx, &mut frame));
    textes_dessines(&out)
}

/// Un clic (ou un survol seul) au centre du texte `quoi`, dessiné à l'image précédente.
fn viser(textes: &[(String, egui::Rect)], quoi: &str, clic: bool) -> Vec<egui::Event> {
    // Le plus haut s'il y en a plusieurs : celui de la barre des menus.
    let (_, r) = textes
        .iter()
        .filter(|(t, _)| t == quoi)
        .min_by(|a, b| a.1.top().total_cmp(&b.1.top()))
        .unwrap_or_else(|| panic!("« {quoi} » absent : {:?}", textes.iter().map(|t| &t.0).collect::<Vec<_>>()));
    let pos = r.center();
    let mut events = vec![egui::Event::PointerMoved(pos)];
    if clic {
        for pressed in [true, false] {
            events.push(egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() });
        }
    }
    events
}

/// Avertissement de responsabilité au premier lancement : fenêtre modale,
/// dans la langue choisie en tête. Dessous, les menus ne répondent pas ;
/// Échap ne la ferme pas ; « J'ai compris » la ferme et le garde dans les
/// réglages. Le texte reste dans la fenêtre « À propos ».
#[test]
fn avertissement_au_premier_lancement() {
    let (mut app, ctx) = app();
    app.settings.avertissement = 0;
    app.settings.langue = Langue::Francais;
    crate::langue::appliquer(Langue::Francais);
    image_app(&mut app, &ctx, Vec::new());
    let textes = image_app(&mut app, &ctx, Vec::new());
    let present = |textes: &[(String, egui::Rect)], quoi: &str| textes.iter().any(|(t, _)| t == quoi);
    assert!(present(&textes, "Avertissement"), "{textes:?}");
    assert!(textes.iter().any(|(t, _)| t.starts_with("Le logiciel OExplore et son créateur ne sont en aucun cas responsables")));
    // Le menu Fichier, sous la fenêtre, ne s'ouvre pas ; Échap ne la ferme pas.
    image_app(&mut app, &ctx, viser(&textes, "Fichier", true));
    image_app(&mut app, &ctx, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]);
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(!present(&textes, "Quitter"), "menu Fichier ouvert sous l'avertissement");
    assert!(present(&textes, "Avertissement"));
    // English : la fenêtre, et toute l'interface, en anglais.
    image_app(&mut app, &ctx, viser(&textes, "English", true));
    assert_eq!(app.settings.langue, Langue::Anglais);
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(present(&textes, "Disclaimer") && present(&textes, "File"), "{textes:?}");
    assert!(app.settings.avertissement < crate::settings::AVERTISSEMENT);
    // « I understand » : fermée, et gardée comme lue.
    image_app(&mut app, &ctx, viser(&textes, "I understand", true));
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(!present(&textes, "Disclaimer"), "{textes:?}");
    assert_eq!(app.settings.avertissement, crate::settings::AVERTISSEMENT);
    // Le texte reste dans « À propos ».
    // (une image pour que la fenêtre prenne sa taille, comme toute fenêtre d'egui).
    app.show_about = true;
    image_app(&mut app, &ctx, Vec::new());
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(textes.iter().any(|(t, _)| t.starts_with("The OExplore software and its creator shall in no event")), "{textes:?}");
    oexplore_engine::langue::regler_sur_ce_fil(None);
}

/// Menu Aide > Langue : un sous-menu « Français » et un sous-menu « English ».
/// Choisir l'un met toute l'interface dans cette langue (les menus d'abord),
/// le garde dans les réglages et le note au journal. L'anglais est la langue
/// par défaut des réglages.
#[test]
fn menu_aide_langue() {
    assert_eq!(crate::settings::Settings::default().langue, Langue::Anglais);
    let (mut app, ctx) = app();
    crate::langue::appliquer(app.settings.langue);
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(textes.iter().any(|(t, _)| t == "Help") && textes.iter().any(|(t, _)| t == "File"), "menus en anglais");
    assert!(!textes.iter().any(|(t, _)| t == "Aide" || t == "Fichier"));
    // Aide > Langue > Français.
    image_app(&mut app, &ctx, viser(&textes, "Help", true));
    let textes = image_app(&mut app, &ctx, Vec::new());
    image_app(&mut app, &ctx, viser(&textes, "Language", false));
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(textes.iter().any(|(t, _)| t == "English"), "sous-menu English");
    let textes = image_app(&mut app, &ctx, viser(&textes, "Français", true));
    assert_eq!(app.settings.langue, Langue::Francais);
    assert!(!oexplore_engine::langue::anglais());
    assert!(app.log.iter().any(|l| l.1 == "Langue de l'interface : Français."), "{:?}", app.log);
    let textes = [textes, image_app(&mut app, &ctx, Vec::new())].concat();
    image_app(&mut app, &ctx, viser(&textes, "Aide", true));
    let textes = image_app(&mut app, &ctx, Vec::new());
    image_app(&mut app, &ctx, viser(&textes, "Langue", false));
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(textes.iter().any(|(t, _)| t == "Fichier"), "menus en français");
    // Aide > Langue > English : retour à l'anglais.
    image_app(&mut app, &ctx, viser(&textes, "English", true));
    assert_eq!(app.settings.langue, Langue::Anglais);
    assert!(oexplore_engine::langue::anglais());
    assert!(app.log.iter().any(|l| l.1 == "Interface language: English."), "{:?}", app.log);
    let textes = image_app(&mut app, &ctx, Vec::new());
    assert!(textes.iter().any(|(t, _)| t == "Help") && !textes.iter().any(|(t, _)| t == "Aide"));
    // Le choix est gardé avec les réglages (app.ron).
    let texte = serde_json::to_string(&app.settings).unwrap();
    assert!(texte.contains(r#""langue":"en""#), "{texte}");
    oexplore_engine::langue::regler_sur_ce_fil(None);
}

/// Rectangles pleins dessinés par une image de l'application entière, dans
/// l'ordre où ils sont peints, chacun avec sa zone de découpe.
fn rectangles_dessines(app: &mut App, ctx: &egui::Context) -> Vec<(egui::Rect, egui::epaint::RectShape)> {
    let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1400.0, 1000.0))), ..Default::default() };
    let mut frame = eframe::Frame::_new_kittest();
    let out = ctx.run(input, |ctx| eframe::App::update(app, ctx, &mut frame));
    let mut rects = Vec::new();
    for c in &out.shapes {
        let mut pile = vec![c.shape.clone()];
        while let Some(forme) = pile.pop() {
            match forme {
                egui::Shape::Vec(v) => pile.extend(v.into_iter().rev()),
                egui::Shape::Rect(r) => rects.push((c.clip_rect, r)),
                _ => {}
            }
        }
    }
    rects
}

/// Couleur du fond en `p` : le dernier rectangle plein, opaque et grand
/// (pas une ligne de liste ni un bouton) peint sous ce point.
fn fond_en(rects: &[(egui::Rect, egui::epaint::RectShape)], p: egui::Pos2) -> Option<egui::Color32> {
    rects
        .iter()
        .rev()
        .find(|(clip, r)| clip.contains(p) && r.rect.contains(p) && r.fill.a() == 255 && r.rect.width() >= 200.0 && r.rect.height() >= 18.0)
        .map(|(_, r)| r.fill)
}

/// Les panneaux de gauche et de droite et le journal ont leur propre
/// couleur ; les barres des menus, d'état et des onglets la leur ; la zone
/// centrale (contenu de l'onglet, écran d'accueil) la sienne, la plus
/// claire. Les champs de saisie suivent leur zone. Dans les deux thèmes, et
/// après être passé de l'un à l'autre.
#[test]
fn panneaux_et_zone_centrale_distingues() {
    let (mut app, ctx) = opened("fonds");
    app.show_log = true;
    for dark in [true, false, true] {
        app.dark = dark;
        theme::apply(&ctx, dark);
        app.sh.pal = theme::palette(dark);
        let f = theme::fonds(dark);
        assert!(f.panneaux != f.centre && f.panneaux != f.barres && f.barres != f.centre);
        let mut rects = Vec::new();
        for _ in 0..3 {
            rects = rectangles_dessines(&mut app, &ctx);
        }
        let theme = if dark { "sombre" } else { "clair" };
        // Fenêtre de 1 400 × 1 000 : panneau de gauche jusqu'à 290 environ,
        // celui de droite depuis 1 100, journal au-dessus de la barre d'état.
        for (zone, p, fond) in [
            ("panneau de gauche", egui::pos2(40.0, 650.0), f.panneaux),
            ("panneau de droite", egui::pos2(1300.0, 750.0), f.panneaux),
            ("journal", egui::pos2(700.0, 900.0), f.panneaux),
            ("barre des menus", egui::pos2(1000.0, 8.0), f.barres),
            ("barre d'état", egui::pos2(1000.0, 993.0), f.barres),
            ("contenu de l'onglet", egui::pos2(700.0, 600.0), f.centre),
        ] {
            assert_eq!(fond_en(&rects, p), Some(fond), "{theme} : {zone}");
        }
        let barre = rects.iter().any(|(_, r)| r.fill == f.barres && r.rect.min.x > 250.0 && r.rect.max.x < 1150.0 && r.rect.min.y < 100.0);
        assert!(barre, "{theme} : barre des onglets au fond des barres");
        // Volet Filtres : le champ de la recherche dans le contenu (déroulé
        // comme par Ctrl+Maj+F) a la couleur des champs des panneaux. Il est
        // estompé tant que le contenu n'est pas indexé : sa couleur est
        // comparée sans l'opacité.
        app.left_pane = LeftPane::Filters;
        app.active_tab().unwrap().focus_content_filter();
        for _ in 0..2 {
            rects = rectangles_dessines(&mut app, &ctx);
        }
        let couleur_de = |c: egui::Color32, attendu: egui::Color32| {
            let [r, g, b, a] = c.to_srgba_unmultiplied();
            a > 0 && [(r, attendu.r()), (g, attendu.g()), (b, attendu.b())].iter().all(|(x, y)| x.abs_diff(*y) <= 2)
        };
        let champ = rects.iter().any(|(_, r)| couleur_de(r.fill, f.champ_panneaux) && r.rect.width() > 100.0 && r.rect.max.x < 290.0 && r.rect.min.y > 50.0);
        assert!(champ, "{theme} : champ de saisie du volet Filtres");
        app.left_pane = LeftPane::Tree;
        // Vue hexadécimale : ses champs (« Aller à l'offset », recherche) ont
        // la couleur des champs de la zone centrale, visible sur son fond.
        app.active_tab().unwrap().view = crate::tab::View::Hex;
        for _ in 0..2 {
            rects = rectangles_dessines(&mut app, &ctx);
        }
        let champ = rects.iter().any(|(_, r)| r.fill == f.champ_centre && r.rect.min.x > 290.0 && r.rect.max.x < 1100.0);
        assert!(champ, "{theme} : champs de saisie de la vue hexadécimale");
        app.active_tab().unwrap().view = crate::tab::View::List;
    }
    // Aucune preuve ouverte : l'écran d'accueil est au fond de la zone centrale.
    app.close_image();
    for dark in [false, true] {
        app.dark = dark;
        theme::apply(&ctx, dark);
        let f = theme::fonds(dark);
        let rects = rectangles_dessines(&mut app, &ctx);
        // Au bord, à l'écart des boutons de l'accueil ; le journal est toujours affiché en bas.
        assert_eq!(fond_en(&rects, egui::pos2(1380.0, 450.0)), Some(f.centre), "accueil");
        assert_eq!(fond_en(&rects, egui::pos2(700.0, 900.0)), Some(f.panneaux), "journal de l'accueil");
        assert_eq!(fond_en(&rects, egui::pos2(1000.0, 8.0)), Some(f.barres), "barre des menus de l'accueil");
    }
}

/// Mots qui ne s'écrivent qu'en français, pour repérer un texte resté en
/// français dans l'interface en anglais.
fn francais(texte: &str) -> bool {
    const MOTS: [&str; 56] = [
        "le", "la", "les", "des", "du", "de", "une", "est", "sont", "pas", "sur", "avec", "dans", "pour", "aux", "ou", "et", "qui", "que", "cette", "ces", "au", "à", "été",
        "fichier", "fichiers", "dossier", "dossiers", "preuve", "aucun", "aucune", "élément", "éléments", "ouvrir", "fermer", "taille", "nom", "chemin", "créé", "modifié",
        "effacé", "vérifier", "inconnu", "inconnue", "octets", "oui", "non", "seule", "seulement", "par", "sans", "tous", "toutes", "lu", "vide", "traitement",
    ];
    texte.split(|c: char| !c.is_alphanumeric() && c != 'é').any(|m| MOTS.contains(&m.to_lowercase().as_str()))
}

/// L'interface en anglais, preuve ouverte : menus, arborescence, liste,
/// propriétés, manuel, fenêtre « À propos », journal. Aucun texte dessiné
/// ne reste en français, hormis les données (noms de fichiers de la preuve,
/// noms que OExplore donne à ce qu'il ajoute, comme « $Non alloué »). Dans
/// un processus à part : la langue y vaut pour tout le programme, fils des
/// traitements compris, sans changer celle des autres essais (le français).
#[test]
fn interface_en_anglais() {
    const VAR: &str = "OEXPLORE_ESSAI_INTERFACE_ANGLAIS";
    if std::env::var_os(VAR).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "app::tests::interface_en_anglais", "--nocapture", "--test-threads=1"])
            .env(VAR, "1")
            .output()
            .unwrap();
        let sortie = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && sortie.contains("1 passed"), "{sortie}");
        return;
    }
    oexplore_engine::langue::regler(true);
    let (mut app, ctx) = opened("anglais");
    let mut vus: Vec<String> = Vec::new();
    let voir = |textes: Vec<(String, egui::Rect)>, vus: &mut Vec<String>| {
        vus.extend(textes.into_iter().map(|t| t.0));
    };
    for _ in 0..3 {
        voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
    }
    // Chaque menu, ouvert tour à tour. Les empreintes de l'image, lancées à l'ouverture, d'abord finies :
    // les textes de leur avancement, qui disparaissent en route, fausseraient le compte.
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.jobs.is_empty());
    let barre = image_app(&mut app, &ctx, Vec::new());
    for menu in ["File", "Processing", "Analysis", "Tags", "View", "Settings", "Help"] {
        if barre.iter().any(|(t, _)| t == menu) {
            image_app(&mut app, &ctx, viser(&barre, menu, true));
            let ouvert = image_app(&mut app, &ctx, Vec::new());
            assert!(ouvert.len() > barre.len(), "menu {menu} ouvert");
            voir(ouvert, &mut vus);
            image_app(&mut app, &ctx, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]);
        }
    }
    // Tous les traitements automatiques (analyse du système, navigation web,
    // signatures, carving, objets enfants, index, entropie) : leurs lignes du
    // journal et leurs fenêtres de résultats.
    app.start_auto(Scope::Image);
    for _ in 0..3 {
        voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
    }
    assert!(vus.iter().any(|t| t == "Temporary files folder") && vus.iter().any(|t| t == "Run the processing"), "fenêtre avant les traitements : {vus:?}");
    app.confirmer_auto(false);
    run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
    vus.extend(app.log.iter().map(|l| l.1.clone()));
    app.save_affaire();
    app.show_manual = true;
    app.show_about = true;
    app.show_log = true;
    app.settings_window.open = true;
    // Avertissement du premier lancement, par-dessus le reste.
    app.settings.avertissement = 0;
    for _ in 0..3 {
        voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
    }
    // L'onglet Carving des Paramètres, avec le nom des types.
    app.settings_window.open_carving();
    for _ in 0..3 {
        voir(image_app(&mut app, &ctx, Vec::new()), &mut vus);
    }
    assert!(vus.iter().any(|t| t == "Types searched") && vus.iter().any(|t| t == "Header alignment"), "onglet Carving : {vus:?}");
    assert!(vus.iter().any(|t| t == "Disclaimer"), "avertissement absent : {vus:?}");
    assert!(vus.iter().any(|t| t == "Procedure no.") && vus.iter().any(|t| t == "Choose where to save it…"), "fenêtre d'enregistrement de l'affaire");
    // Données de la preuve et noms donnés par OExplore : en français tels quels.
    const DONNEES: [&str; 12] = ["lisez", "dedans", "bonjour", "Favoris", "Bureau", "rapport", "interne", "objet imbrique", "$Non alloué", "$Orphelins", "Français", "DOSSIER"];
    vus.sort();
    vus.dedup();
    let restes: Vec<&String> = vus.iter().filter(|t| francais(t) && !DONNEES.iter().any(|d| t.contains(d))).collect();
    assert!(restes.is_empty(), "textes en français dans l'interface en anglais : {restes:#?}");
    assert!(vus.iter().any(|t| t == "OExplore manual") && vus.iter().any(|t| t == "Help"), "{vus:?}");
}
/// Revue de la passe 62, point 1 : un traitement arrêté par la fermeture
/// de la preuve rend encore ce qu'il avait calculé (il finit son fichier,
/// puis envoie son dernier lot). Ces résultats ne doivent jamais se poser
/// sur les éléments de même clé de la preuve ouverte ensuite. Avant la
/// correction, la course ci-dessous en déposait dès le premier essai.
#[test]
fn resultats_d_une_preuve_fermee_ecartes() {
    let mk = |tag: &str, n: usize| {
        let dir = std::env::temp_dir().join(format!("oexplore-preuve-fermee-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..n {
            std::fs::write(dir.join(format!("f{i:05}.txt")), format!("{tag} {i}")).unwrap();
        }
        dir
    };
    let (a, b) = (mk("a", 3000), mk("b", 3000));
    let (mut app, ctx) = app();
    let ouvrir = |app: &mut App, p: &PathBuf| {
        app.open_now(p.clone(), true);
        run_until(app, &ctx, "ouverture", |x| x.sh.ev.is_some());
    };
    // Course réelle : empreintes de A lancées, A fermée, B ouverte aussitôt.
    for essai in 0..3u64 {
        ouvrir(&mut app, &a);
        let items = jobs::all_files(app.sh.ev.as_ref().unwrap());
        let _ = app.start_hashes(items, "essai");
        std::thread::sleep(std::time::Duration::from_millis(2 + essai));
        app.close_image();
        ouvrir(&mut app, &b);
        for _ in 0..200 {
            app.receive(&ctx);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(app.sh.hashes.is_empty(), "essai {essai} : {} empreinte(s) de A posées sur B", app.sh.hashes.len());
        run_until(&mut app, &ctx, "fin des traitements", |x| x.jobs.is_empty());
        app.close_image();
    }
    // Sans course : un résultat envoyé par un traitement de A après sa fermeture.
    ouvrir(&mut app, &a);
    let ev_a = app.sh.ev.clone().unwrap();
    let key = (0u16, ev_a.volumes[0].catalog.find_path("/f00000.txt").unwrap());
    let h = oexplore_engine::hash::hash_node(&ev_a.volumes[0], key.1, &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap().unwrap();
    let bus_de_a = app.sh.bus.clone();
    app.close_image();
    ouvrir(&mut app, &b);
    assert_eq!(app.sh.ev.as_ref().unwrap().volumes[0].catalog.find_path("/f00000.txt"), Some(key.1), "même clé dans B");
    let lignes = app.log.len();
    bus_de_a.send(Msg::FileHashes(vec![(key, h.clone())]));
    bus_de_a.send(Msg::ImageHash(h.clone()));
    app.receive(&ctx);
    assert!(app.sh.hashes.is_empty() && app.image_hash.is_none(), "résultats de A écartés");
    let dites: Vec<&String> = app.log[lignes..].iter().map(|l| &l.1).filter(|l| l.contains("arrivés après sa fermeture")).collect();
    assert_eq!(dites.len(), 1, "une ligne au journal, pas une par message : {:?}", &app.log[lignes..]);
    // Ce que calcule un traitement de la preuve ouverte est gardé.
    app.sh.bus.clone().send(Msg::FileHashes(vec![(key, h)]));
    app.receive(&ctx);
    assert_eq!(app.sh.hashes.len(), 1);
    app.close_image();
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// Relance l'essai `nom` seul, dans un processus à part, et rend faux ; rend
/// vrai dans ce processus. Pour un essai qui dépend de ce que tout le programme
/// partage (preuve connue de la garde, emplacement réglé des fichiers
/// temporaires), que les essais menés en parallèle changeraient.
fn a_part(nom: &str) -> bool {
    const VAR: &str = "OEXPLORE_ESSAI_A_PART";
    if std::env::var_os(VAR).is_some_and(|v| v == nom) {
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("app::tests::{nom}"), "--nocapture", "--test-threads=1"])
        .env(VAR, nom)
        .output()
        .unwrap();
    let sortie = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && sortie.contains("1 passed"), "{sortie}");
    false
}

/// Dossier privé, neuf, pour un essai (0700 : la vérification refuse un
/// dossier ouvert en écriture à d'autres comptes).
fn dossier_prive(nom: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oexplore-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    crate::prive::creer(&d).unwrap();
    d
}

/// Emplacement des fichiers temporaires sur la preuve : les traitements
/// automatiques ne partent pas, la fenêtre dit pourquoi avant la première
/// étape (et non à l'indexation, des heures plus tard) ; un autre
/// emplacement, vérifié à son tour, les fait partir. Une fois par preuve.
#[test]
fn fichiers_temporaires_verifies_avant_les_traitements() {
    if !a_part("fichiers_temporaires_verifies_avant_les_traitements") {
        return;
    }
    let d = dossier_prive("avant-auto");
    std::fs::create_dir_all(d.join("preuve/sous")).unwrap();
    std::fs::write(d.join("preuve/note.txt"), b"bonjour le monde").unwrap();
    crate::prive::creer(&d.join("outils")).unwrap();
    let (mut app, ctx) = app();
    app.settings.langue = Langue::Francais;
    app.open_now(d.join("preuve"), true);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    app.settings.auto_steps = vec![Step::Signatures, Step::Index];
    app.settings.temporaires = crate::prive::Emplacement::Dossier(d.join("preuve/sous"));
    // Une image de l'interface : la garde connaît la preuve ouverte.
    image_app(&mut app, &ctx, Vec::new());
    app.start_auto(Scope::Image);
    let mut textes = Vec::new();
    for _ in 0..3 {
        textes = image_app(&mut app, &ctx, Vec::new());
    }
    let voit = |textes: &[(String, egui::Rect)], quoi: &str| textes.iter().any(|(t, _)| t.contains(quoi));
    assert!(voit(&textes, "Sur : tout le dossier ouvert"), "{textes:?}");
    assert!(voit(&textes, "✖ Inutilisable : refusé par la garde du support examiné"), "{textes:?}");
    assert!(voit(&textes, "Lancer sans l'indexation"));
    // « Lancer les traitements » est grisé : un clic n'y fait rien.
    image_app(&mut app, &ctx, viser(&textes, "Lancer les traitements", true));
    assert!(app.auto.is_none() && app.avant_auto.is_some() && app.runs.get(RunKind::Signatures).is_none());
    assert!(std::fs::read_dir(d.join("preuve/sous")).unwrap().next().is_none(), "rien n'est écrit sur la preuve");
    // Un autre emplacement : vérifié aussitôt, et le clic lance.
    app.settings.temporaires = crate::prive::Emplacement::Dossier(d.join("outils"));
    for _ in 0..2 {
        textes = image_app(&mut app, &ctx, Vec::new());
    }
    assert!(voit(&textes, "✔ Utilisable : "), "{textes:?}");
    assert!(voit(&textes, "⚠ Écriture sur le volume du dossier examiné, hors de ce dossier"), "même volume : dit avant, pas après");
    image_app(&mut app, &ctx, viser(&textes, "Lancer les traitements", true));
    assert!(app.avant_auto.is_none());
    run_until(&mut app, &ctx, "traitements automatiques", |a| a.auto.is_none());
    assert!(app.runs.get(RunKind::Index).is_some_and(|r| r.etat == affaire::done() && r.portee == "tout le dossier ouvert"), "{:#?}", app.log);
    assert!(app.sh.contenu.travail_en_service().is_some_and(|t| t.starts_with(d.join("outils"))));
    // Même preuve, dossier de travail en service : rien n'est redemandé, ni ici, ni dans « Indexer le contenu ».
    app.start_auto(Scope::Image);
    assert!(app.avant_auto.is_none() && app.auto.is_some());
    run_until(&mut app, &ctx, "seconds traitements automatiques", |a| a.auto.is_none());
    app.ouvrir_index();
    assert!(app.index_dialog.en_service.is_some());
    app.close_image();
    assert!(std::fs::read_dir(d.join("outils")).unwrap().next().is_none(), "dossier de travail effacé à la fermeture de la preuve");
    let _ = std::fs::remove_dir_all(&d);
    oexplore_engine::langue::regler_sur_ce_fil(None);
}

/// Sans l'indexation, rien à vérifier : aucun autre traitement n'écrit de
/// fichier temporaire. Et une indexation dont le dossier est perdu en cours de
/// route est passée, sans arrêter les étapes suivantes.
#[test]
fn indexation_impossible_sans_arreter_les_autres_etapes() {
    if !a_part("indexation_impossible_sans_arreter_les_autres_etapes") {
        return;
    }
    let d = dossier_prive("index-perdu");
    let (mut app, ctx) = opened("index-perdu");
    run_until(&mut app, &ctx, "empreintes de l'image", |a| a.running_treatment().is_none());
    app.settings.auto_steps = vec![Step::Index, Step::Entropy];
    app.settings.temporaires = crate::prive::Emplacement::Dossier(d.join("absent"));
    // « Lancer sans l'indexation ».
    app.start_auto(Scope::Image);
    app.confirmer_auto(false);
    assert!(app.auto.is_none() && app.avant_auto.is_some(), "emplacement introuvable : rien n'est lancé, la fenêtre reste");
    app.confirmer_auto(true);
    run_until(&mut app, &ctx, "traitements sans l'indexation", |a| a.auto.is_none());
    assert!(app.runs.get(RunKind::Index).is_none() && app.runs.get(RunKind::Entropy).is_some_and(|r| r.etat == affaire::done()));
    // Perdu entre le lancement et l'étape.
    app.lancer_auto(vec![Step::Index, Step::Signatures], Emprise::Image, "toute l'image".into());
    run_until(&mut app, &ctx, "indexation passée", |a| a.auto.is_none());
    let steps = lines(&app, "Traitements automatiques, étape 1 sur 2");
    assert!(steps.iter().any(|l| l.contains("passée, ATTENTION, dossier des fichiers temporaires inutilisable") && l.contains("introuvable")), "{:#?}", app.log);
    assert!(app.runs.get(RunKind::Signatures).is_some_and(|r| r.etat == affaire::done()), "{:#?}", app.log);
    let _ = std::fs::remove_dir_all(&d);
}

/// L'image d'essai, lue comme le serait un volume du poste (`\\.\D:`).
fn en_direct(nom: &str) -> oexplore_engine::Evidence {
    use oexplore_engine::source::{ImageFormat, MemSource};
    let octets = std::fs::read(image(nom)).unwrap();
    oexplore_engine::evidence_from_source(std::path::Path::new("/dev/cle1"), Arc::new(MemSource(octets.into())), ImageFormat::Device, Vec::new(), Vec::new(), &|_, _, _| {}, &Default::default()).unwrap()
}

/// Un dossier ouvert, en mode logique ou en bas niveau : ni le menu
/// Traitements ni le titre de l'onglet ne parlent de partition ou d'image.
#[test]
fn dossier_ouvert_ni_partition_ni_image() {
    let d = dossier_prive("libelles");
    std::fs::create_dir_all(d.join("Documents/Factures")).unwrap();
    std::fs::write(d.join("Documents/note.txt"), b"bonjour").unwrap();
    let (mut app, ctx) = app();
    app.settings.langue = Langue::Francais;
    app.open_now(d.join("Documents"), true);
    run_until(&mut app, &ctx, "ouverture", |a| a.sh.ev.is_some());
    assert_eq!(app.active_tab_ref().unwrap().title(&app.sh), "Dossier « Documents »");
    assert_eq!(app.scope_label(Scope::Tab), "tout le dossier « Documents »");
    assert_eq!(app.scope_label(Scope::Selection), "la sélection : tout le dossier « Documents », choisi dans le panneau de gauche");
    assert_eq!(app.scope_label(Scope::Image), "tout le dossier ouvert");
    // À l'écran : l'onglet, son chemin, et chaque sous-menu de Traitements.
    for _ in 0..2 {
        image_app(&mut app, &ctx, Vec::new());
    }
    let barre = image_app(&mut app, &ctx, Vec::new());
    assert!(barre.iter().any(|(t, _)| t.contains("Dossier « Documents »")), "{barre:?}");
    for menu in ["Lancer les traitements automatiques", "Identifier les types par signature", "Extraire les éléments de navigation web", "Analyser l'OS", "Calculer les empreintes des fichiers", "Détecter les icônes et logos"] {
        image_app(&mut app, &ctx, viser(&barre, "Traitements", true));
        let ouvert = image_app(&mut app, &ctx, Vec::new());
        // Le libellé d'un sous-menu porte une flèche, dessinée à part.
        image_app(&mut app, &ctx, viser(&ouvert, menu, true));
        image_app(&mut app, &ctx, Vec::new());
        let textes = image_app(&mut app, &ctx, Vec::new());
        let mut nouveaux: Vec<&String> = textes.iter().map(|t| &t.0).filter(|t| t.starts_with("Sur : ") || t.starts_with("Sans système reconnu")).collect();
        assert!(!nouveaux.is_empty(), "{menu} : {textes:?}");
        assert!(!textes.iter().any(|(t, _)| t.contains("Partition 1") || (t.starts_with("Sur : ") && (t.contains("artition") || t.contains("image")))), "{menu} : {nouveaux:?}");
        if menu != "Analyser l'OS" {
            nouveaux.sort();
            assert_eq!(nouveaux, ["Sur : la sélection : tout le dossier « Documents », choisi dans le panneau de gauche", "Sur : tout le dossier ouvert", "Sur : tout le dossier « Documents »"], "{menu}");
        }
        for _ in 0..2 {
            image_app(&mut app, &ctx, vec![egui::Event::Key { key: egui::Key::Escape, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }]);
        }
        image_app(&mut app, &ctx, Vec::new());
    }
    // Un sous-dossier garde son libellé.
    let sous = app.sh.ev.as_ref().unwrap().volumes[0].catalog.find_path("/Factures").unwrap();
    app.push_tab(Target::Dir(0, sous));
    assert_eq!((app.active_tab_ref().unwrap().title(&app.sh).as_str(), app.scope_label(Scope::Tab).as_str()), ("Factures", "dossier « Factures » et ses sous-dossiers"));
    app.close_image();

    // Bas niveau : un dossier retrouvé dans le volume du poste qui le porte.
    let mut ev = en_direct("libelles");
    let node = ev.volumes[0].catalog.find_path("/DOSSIER").unwrap();
    ev.focus = Some(oexplore_engine::Focus { path: "/media/cle/DOSSIER".into(), volume: 0, node });
    let label = ev.volumes[0].label.clone();
    app.sh.ev = Some(Arc::new(ev));
    app.push_tab(Target::Dir(0, node));
    assert_eq!((app.active_tab_ref().unwrap().title(&app.sh).as_str(), app.scope_label(Scope::Tab).as_str()), ("Dossier « DOSSIER »", "tout le dossier « DOSSIER »"));
    app.push_tab(Target::Dir(0, ROOT));
    let titre = app.active_tab_ref().unwrap().title(&app.sh);
    assert_eq!(titre, format!("Volume · {label}"));
    assert_eq!(app.scope_label(Scope::Tab), format!("{titre} entier"));
    assert_eq!(app.scope_label(Scope::Image), "tout le volume du dossier ouvert");
    assert!(app.os_installs().iter().all(|i| !i.title.contains("Partition")), "{:?}", app.os_installs());
    // Le même volume ouvert lui-même (clé USB lue en direct) : ni partition, ni image.
    app.sh.ev = Some(Arc::new(en_direct("libelles")));
    assert_eq!((app.scope_label(Scope::Tab), app.scope_label(Scope::Image).as_str()), (format!("{titre} entier"), "tout le volume"));
    // Une image, elle, garde ses partitions.
    let ev = oexplore_engine::open_evidence(&image("libelles"), &|_, _, _| {}).unwrap();
    app.sh.ev = Some(Arc::new(ev));
    app.os_installs = None;
    assert!(app.active_tab_ref().unwrap().title(&app.sh).starts_with("Partition 1 · "));
    assert_eq!(app.scope_label(Scope::Image), "toute l'image");
    let _ = std::fs::remove_dir_all(&d);
    oexplore_engine::langue::regler_sur_ce_fil(None);
}

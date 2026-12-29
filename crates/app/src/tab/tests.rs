use super::*;

/// Preuve en mémoire : `dirs` dossiers de `files` fichiers chacun, noms mêlés.
pub(crate) fn big_evidence(dirs: usize, files: usize) -> Arc<oexplore_engine::Evidence> {
    let mut cat = Catalog::new();
    let exts = ["jpg", "txt", "docx", "pdf", "dll", "exe", "png", "mp4"];
    for d in 0..dirs {
        let dir = cat.add(Node::dir(ROOT, format!("Dossier {d:04}"), Status::Allocated));
        for f in 0..files {
            let mut n = Node::dir(dir, format!("Fichier_{:06}.{}", (f * 7919 + d * 104_729) % 1_000_000, exts[f % exts.len()]), Status::Allocated);
            n.is_dir = false;
            n.size = (f as u64 * 37) % 100_000;
            cat.add(n);
        }
    }
    cat.finish();
    evidence_of(cat)
}

/// Preuve en mémoire autour d'un catalogue.
pub(crate) fn evidence_of(cat: Catalog) -> Arc<oexplore_engine::Evidence> {
    let source: Source = Arc::new(oexplore_engine::source::MemSource(Arc::from(vec![0u8; 4096])));
    let vol = Volume {
        index: 0, naming: Default::default(),
        offset: 0,
        len: 4096,
        part_type: String::new(),
        part_name: String::new(),
        fs: FsKind::Fat32,
        label: String::new(),
        cluster_size: 4096,
        source: source.clone(),
        catalog: cat,
        free_runs: Arc::from(vec![]),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    };
    Arc::new(oexplore_engine::Evidence {
        path: "/preuves/essai.dd".into(),
        format: oexplore_engine::source::ImageFormat::Raw,
        source,
        scheme: oexplore_engine::volume::Scheme::None,
        volumes: vec![Arc::new(vol)],
        meta: Vec::new(),
        disk_encryption: None,
        focus: None,
        stored_hashes: Vec::new(),
        acquisition_errors: Vec::new(),
        warnings: Vec::new(),
        verifier: None,
        disk: Default::default(),
    })
}

/// Le tri par clés calculées d'avance range comme le tri d'avant, qui
/// recalculait tout à chaque comparaison (casse, accents, égalités,
/// dossiers en tête, dans les deux sens).
#[test]
fn tri_par_cles_comme_avant() {
    let mut cat = Catalog::new();
    let mut add = |parent: u32, name: &str, dir: bool, size: u64, status: Status, fs_ref: u64| {
        let mut n = Node::dir(parent, name, status);
        n.is_dir = dir;
        n.size = size;
        n.fs_ref = fs_ref;
        n.created = (!size.is_multiple_of(3)).then_some((size % 5) as i64 * 1000);
        cat.add(n)
    };
    let d = add(ROOT, "Zeta", true, 0, Status::Allocated, 1);
    add(ROOT, "alpha", true, 0, Status::Deleted, 2);
    for (i, name) in ["b.TXT", "B.txt", "été.jpg", "Été.jpg", "eta.jpg", "a.docx", "A.docx", "z.pdf", "Z.pdf", "b.txt", "rapport", "Rapport", "ça.png", "image.PNG"].iter().enumerate() {
        add(ROOT, name, false, (i as u64 * 7) % 4, if i % 3 == 0 { Status::Deleted } else { Status::Allocated }, (i as u64 * 5) % 3);
        add(d, name, false, i as u64 % 2, Status::Allocated, 9);
    }
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let sh = Shared::for_tests(ev.clone(), &ctx);
    let mut all = Vec::new();
    ev.volumes[0].catalog.descendants(ROOT, &mut all);
    let base: Vec<Key> = all.into_iter().map(|id| (0, id)).collect();
    for sort in [Col::Name, Col::Size, Col::Type, Col::Status, Col::Created, Col::Reference, Col::Place, Col::Details, Col::Kinship] {
        for asc in [true, false] {
            let mut before = base.clone();
            let node = |k: &Key| ev.volumes[k.0 as usize].node(k.1);
            before.sort_by(|a, b| {
                let (na, nb) = (node(a), node(b));
                let by_name = || na.name.to_lowercase().cmp(&nb.name.to_lowercase());
                let ord = match sort {
                    Col::Name => by_name(),
                    Col::Size => na.size.cmp(&nb.size),
                    Col::Type => sh.ident(*a).type_label().cmp(sh.ident(*b).type_label()),
                    Col::Status => (na.status as u8).cmp(&(nb.status as u8)),
                    Col::Created => na.stamp(0).cmp(&nb.stamp(0)),
                    Col::Reference => na.fs_ref.cmp(&nb.fs_ref),
                    Col::Place => a.0.cmp(&b.0).then(na.parent.cmp(&nb.parent)),
                    Col::Details => hints(na, &sh.ident(*a)).join(", ").cmp(&hints(nb, &sh.ident(*b)).join(", ")),
                    Col::Kinship => Kin::of(&ev.volumes[a.0 as usize].catalog, a.1).cmp(&Kin::of(&ev.volumes[b.0 as usize].catalog, b.1)),
                    _ => unreachable!(),
                }
                .then_with(by_name);
                nb.is_dir.cmp(&na.is_dir).then(if asc { ord } else { ord.reverse() })
            });
            let mut after = base.clone();
            sort_items(&mut after, &ev, &sh, sort, asc);
            let names = |v: &[Key]| v.iter().map(|k| ev.volumes[0].catalog.path(k.1)).collect::<Vec<_>>();
            assert_eq!(names(&after), names(&before), "{sort:?}, croissant : {asc}");
        }
    }
}

/// CSV de l'export : les colonnes affichées, dans leur ordre et sous leurs
/// titres (« Résultat » dans un onglet de résultat) ; dates écrites en
/// entier, taille en octets, le reste comme dans la liste.
#[test]
fn tableau_export_des_colonnes_affichees() {
    let mut cat = Catalog::new();
    let mut n = Node::dir(ROOT, "photo.jpg", Status::Allocated);
    n.is_dir = false;
    n.size = 123_456;
    n.created = Some(1_700_000_000);
    n.nanos[0] = 120_000_000;
    n.precision = 7;
    let id = cat.add(n);
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    sh.tags.insert((0, id), ["Photos".into()].into());
    let t = tableau_export(&sh, None, &[(0, id)]);
    let attendus: Vec<String> = sh.columns.visible().iter().map(|&c| if c == Col::Size { "Taille (octets)".to_string() } else { c.label().to_string() }).collect();
    assert_eq!(t.titres, attendus);
    assert_eq!(&t.titres[..4], ["N°", "Nom", "Taille (octets)", "Type (signature)"]);
    let ligne = &t.lignes[&(0, id)];
    let cell = |titre: &str| ligne[t.titres.iter().position(|x| x == titre).unwrap()].clone();
    assert_eq!(cell("Nom"), "photo.jpg");
    assert_eq!(cell("N°"), "", "sans onglet, pas de liste : pas de numéro");
    assert_eq!(cell("Taille (octets)"), "123456");
    assert_eq!(cell("Balise"), "Photos");
    // La date complète, comme dans les Propriétés : fraction de seconde et base.
    let st = catalog::Stamp { secs: 1_700_000_000, nanos: 120_000_000 };
    assert_eq!(cell("Créé"), sh.horloge.full(st, 7, catalog::TimeBasis::Utc));
    assert!(cell("Créé").contains(",12") || cell("Créé").contains(".12"), "{}", cell("Créé"));
    // SHA-1 : masquée par défaut, proposée dans le menu entre MD5 et
    // SHA-256 ; affichée, elle donne le SHA-1, et rien avant le calcul.
    assert!(!t.titres.iter().any(|x| x == "SHA-1"));
    let rang = |c: Col| sh.columns.order.iter().position(|e| e.0 == c).unwrap();
    assert_eq!((rang(Col::Sha1), rang(Col::Sha256)), (rang(Col::Hash) + 1, rang(Col::Hash) + 2));
    let i = rang(Col::Sha1);
    sh.columns.order[i].1 = true;
    let sha1 = |sh: &Shared| {
        let t = tableau_export(sh, None, &[(0, id)]);
        let i = t.titres.iter().position(|x| x == "SHA-1").expect("colonne affichée");
        t.lignes[&(0, id)][i].clone()
    };
    assert_eq!(sha1(&sh), "");
    sh.resultat_pour_essai((0, id), None, Some(oexplore_engine::hash::Hashes { md5: "aa".into(), sha1: "bb".into(), sha256: "cc".into(), missing: 0 }));
    assert_eq!(sha1(&sh), "bb");
    // Le filtre commun aux trois empreintes a son propre nom.
    assert_eq!((Section::Col(Col::Hash).title(), Col::Hash.label()), ("Empreinte numérique", "MD5"));
    // Colonnes masquées ou déplacées : le CSV suit.
    sh.columns.place(Col::Tag, Col::Name, false);
    for e in sh.columns.order.iter_mut().filter(|e| matches!(e.0, Col::Size | Col::Rank)) {
        e.1 = false;
    }
    let t = tableau_export(&sh, None, &[(0, id)]);
    assert_eq!(t.titres[0], "Balise");
    assert!(!t.titres.iter().any(|x| x.starts_with("Taille")));
    // Dans un onglet de résultat, la dernière colonne dit « Résultat », avec son détail.
    let hits = HitSet { title: "r".into(), items: vec![(0, id)], detail: [((0, id), "3 occurrences".to_string())].into(), hex_query: None };
    let t = tableau_export(&sh, Some(&hits), &[(0, id)]);
    assert!(t.titres.contains(&"Résultat".to_string()) && !t.titres.contains(&"Particularités".to_string()));
    assert!(t.lignes[&(0, id)].contains(&"3 occurrences".to_string()));
}

/// Colonne « Emplacement », à l'écran comme au CSV : selon ce qui est
/// analysé, la partition, le volume lu seul, ou le nom du dossier.
#[test]
fn emplacement_selon_ce_qui_est_analyse() {
    use oexplore_engine::source::{ImageFormat, MemSource};
    use std::io::Read;
    let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
    let lue = |format| oexplore_engine::evidence_from_source(std::path::Path::new("cle"), Arc::new(MemSource(data.clone().into())), format, Vec::new(), Vec::new(), &|_, _, _| {}, &Default::default()).unwrap();
    let dir = std::env::temp_dir().join(format!("oexplore-emplacement-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("Documents/DOSSIER")).unwrap();
    std::fs::write(dir.join("Documents/DOSSIER/lisez_moi.txt"), b"x").unwrap();
    let dossier = oexplore_engine::open_logical(&dir.join("Documents"), &|_, _, _| {}).unwrap();
    let ctx = egui::Context::default();
    for (ev, attendu) in [(lue(ImageFormat::Raw), "P1/DOSSIER"), (lue(ImageFormat::Device), "Volume/DOSSIER"), (dossier, "Documents/DOSSIER")] {
        let key = (0, ev.volumes[0].catalog.find_path("/DOSSIER/lisez_moi.txt").unwrap());
        let mut sh = Shared::for_tests(Arc::new(ev), &ctx);
        for e in sh.columns.order.iter_mut() {
            e.1 = matches!(e.0, Col::Place);
        }
        assert_eq!(tableau_export(&sh, None, &[key]).lignes[&key], [attendu]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Liste des éléments sélectionnés en CSV : exactement les colonnes
/// affichées (ici cinq), dans leur ordre, écrites hors de l'interface comme
/// celles d'un export de fichiers ; une sixième, le SHA-256 de chaque
/// fichier lu dans la preuve, seulement quand les réglages le demandent
/// (vide pour un dossier).
#[test]
fn liste_csv_des_colonnes_affichees() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("oexplore-liste-colonnes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures/fat.img.gz");
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap()).read_to_end(&mut data).unwrap();
    let img = dir.join("fat.img");
    std::fs::write(&img, data).unwrap();
    let ev = Arc::new(oexplore_engine::open_evidence(&img, &|_, _, _| {}).unwrap());
    let cat = &ev.volumes[0].catalog;
    let keys: Vec<Key> = ["/hasard.bin", "/DOSSIER/lisez_moi.txt", "/DOSSIER"].iter().map(|p| (0u16, cat.find_path(p).unwrap())).collect();
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    sh.tags.insert(keys[1], ["Notes".into()].into());
    // Cinq colonnes affichées, l'emplacement d'abord.
    let cinq = [Col::Name, Col::Size, Col::Modified, Col::Tag, Col::Place];
    for e in sh.columns.order.iter_mut() {
        e.1 = cinq.contains(&e.0);
    }
    sh.columns.place(Col::Place, Col::Name, false);
    assert_eq!(sh.columns.visible().len(), 5);
    let tableau = tableau_export(&sh, None, &keys);
    for empreinte in [false, true] {
        let path = dir.join(format!("liste_{empreinte}.csv"));
        let (tx, rx) = std::sync::mpsc::channel();
        let bus = crate::jobs::Bus::new(tx, ctx.clone());
        let job = crate::jobs::Job::new(12, crate::jobs::JobKind::Export, "liste");
        let contexte = crate::jobs::ListingContext { colonnes: ColonnesExport::relever(&sh, None, &keys), empreinte, horloge: sh.horloge.clone(), ..Default::default() };
        crate::jobs::spawn_listing(bus, job, ev.clone(), keys.clone(), path.clone(), crate::jobs::ListingKind::Csv, contexte);
        let mut notices = Vec::new();
        loop {
            match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("fin de la liste") {
                crate::jobs::Msg::Notice(l) | crate::jobs::Msg::Log(l) => notices.push(l),
                crate::jobs::Msg::JobDone(12) => break,
                _ => {}
            }
        }
        let csv = std::fs::read_to_string(&path).unwrap();
        let lignes: Vec<&str> = csv.trim_start_matches('\u{feff}').split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lignes.len(), 4, "{csv}");
        let champs = |l: &str| -> Vec<String> { l[1..l.len() - 1].split("\";\"").map(str::to_string).collect() };
        let mut titres = vec!["Emplacement", "Nom", "Taille (octets)", "Modifié", "Balise"];
        if empreinte {
            titres.push(crate::jobs::colonne_empreinte_liste());
        }
        assert_eq!(champs(lignes[0]), titres);
        for (i, k) in keys.iter().enumerate() {
            let l = champs(lignes[i + 1]);
            assert_eq!(l.len(), titres.len(), "{}", lignes[i + 1]);
            // Les mêmes cellules qu'un export de fichiers.
            assert_eq!(l[..5], tableau.lignes[k][..], "{}", lignes[i + 1]);
            if empreinte {
                let attendu = if ev.volumes[0].node(k.1).is_dir {
                    String::new()
                } else {
                    oexplore_engine::hash::hash_node(&ev.volumes[0], k.1, &std::sync::atomic::AtomicBool::new(false), &|_, _| {}).unwrap().unwrap().sha256
                };
                assert_eq!(l[5], attendu);
            }
        }
        let l = champs(lignes[2]);
        assert_eq!(l[1..3], ["lisez_moi.txt", "10"]);
        assert_eq!(l[4], "Notes");
        assert!(l[0].ends_with("/DOSSIER"), "{}", l[0]);
        assert!(notices.iter().any(|n| n.starts_with("Liste des éléments sélectionnés écrite : 3 ligne(s)") && n.contains("SHA-256 calculé à l'export") == empreinte), "{notices:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Le filtre suit une balise renommée ou supprimée, sans toucher aux autres
/// balises cochées ; un renommage vers une balise cochée les réunit.
#[test]
fn filtre_suit_la_balise_renommee_ou_supprimee() {
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let set = |v: &[(&str, Coche)]| v.iter().map(|s| (s.0.to_string(), s.1)).collect::<BTreeMap<String, Coche>>();
    tab.filter.balises = set(&[("a", Coche::Oui), ("c", Coche::Oui), ("s", Coche::Sauf)]);
    tab.dirty = false;
    // Une balise vide : rien ne change.
    tab.balise_renamed("x", Some("y"));
    assert_eq!((&tab.filter.balises, tab.dirty), (&set(&[("a", Coche::Oui), ("c", Coche::Oui), ("s", Coche::Sauf)]), false));
    tab.balise_renamed("a", Some("b"));
    assert_eq!((&tab.filter.balises, tab.dirty), (&set(&[("b", Coche::Oui), ("c", Coche::Oui), ("s", Coche::Sauf)]), true));
    // Une balise « sauf » renommée le reste.
    tab.balise_renamed("s", Some("t"));
    assert_eq!(tab.filter.balises, set(&[("b", Coche::Oui), ("c", Coche::Oui), ("t", Coche::Sauf)]));
    // Vers une balise déjà marquée : les deux n'en font plus qu'une, qui garde son état.
    tab.balise_renamed("b", Some("c"));
    assert_eq!(tab.filter.balises, set(&[("c", Coche::Oui), ("t", Coche::Sauf)]));
    tab.balise_renamed("c", Some("t"));
    assert_eq!(tab.filter.balises, set(&[("t", Coche::Sauf)]));
    tab.balise_renamed("t", None);
    assert!(tab.filter.balises.is_empty());
}

/// Plusieurs balises cochées : un élément est gardé s'il porte l'une d'elles.
#[test]
fn filtre_plusieurs_balises() {
    let ev = big_evidence(1, 12);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut files = Vec::new();
    ev.volumes[0].catalog.descendants(ROOT, &mut files);
    files.retain(|&id| !ev.volumes[0].node(id).is_dir);
    // Quatre fichiers par balise : « a », « b », « c ».
    for (i, &id) in files.iter().enumerate() {
        sh.tags.insert((0, id), [["a", "b", "c"][i % 3].to_string()].into());
    }
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    let mut frame = |t: f64, tab: &mut Tab| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, &mut sh));
        });
        tab.items.len()
    };
    tab.filter.set_balise("a", Coche::Oui);
    assert_eq!(frame(1.0, &mut tab), 4);
    tab.filter.set_balise("c", Coche::Oui);
    assert_eq!(frame(2.0, &mut tab), 8);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("balises « a », « c »"));
    // Avec « Éléments balisés » cochée : le même résultat.
    tab.filter.balise = Coche::Oui;
    assert_eq!(frame(3.0, &mut tab), 8);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("balises « a », « c »"));
    tab.filter.balises.clear();
    assert_eq!(frame(4.0, &mut tab), 12);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("balisés seulement"));
    // Une balise à « - » : tout sauf ses éléments, dossier compris (il n'en porte aucune).
    tab.filter.balise = Coche::Vide;
    tab.filter.set_balise("b", Coche::Sauf);
    assert_eq!(frame(5.0, &mut tab), 9);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("sauf « b »"));
    // Cochée et « - » ensemble : « a » seulement, « b » de toute façon écartée.
    tab.filter.set_balise("a", Coche::Oui);
    assert_eq!(frame(6.0, &mut tab), 4);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("balise « a », sauf « b »"));
    // « Éléments balisés » à « - » : les éléments sans balise, ici le seul dossier.
    tab.filter.balises.clear();
    tab.filter.balise = Coche::Sauf;
    assert_eq!(frame(7.0, &mut tab), 1);
    assert!(ev.volumes[0].node(tab.items[0].1).is_dir);
    assert_eq!(tab.filter.summary(Section::Col(Col::Tag)).as_deref(), Some("sans balise"));
}

/// Filtre Type : la case « Icônes et logos », à trois états, n'apparaît
/// que sous « Images » cochée, et reste grisée, « traitement à lancer »,
/// tant que la détection n'a examiné aucune image. Cochée, seulement les
/// icônes parmi les images ; « - », les images sauf elles. Une image pas
/// encore examinée n'est pas une icône, et son examen est demandé ;
/// « Images » décochée vide la case.
#[test]
fn filtre_icones_sous_images() {
    use crate::icon_detect::{IconReport, IconScan};
    let ev = big_evidence(1, 16);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut files = Vec::new();
    ev.volumes[0].catalog.descendants(ROOT, &mut files);
    files.retain(|&id| !ev.volumes[0].node(id).is_dir);
    let ext = |id: u32| ev.volumes[0].node(id).ext();
    let images: Vec<u32> = files.iter().copied().filter(|&id| matches!(ext(id).as_str(), "jpg" | "png")).collect();
    let textes = files.iter().filter(|&&id| ext(id) == "txt").count();
    assert_eq!((files.len(), images.len(), textes), (16, 4, 2));
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    // Le filtre Type déroulé : les textes qu'il dessine.
    let textes_du_filtre = |tab: &mut Tab, sh: &mut Shared| -> Vec<String> {
        let mut out = Vec::new();
        for _ in 0..2 {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(400.0, 1400.0))), ..Default::default() };
            out = ctx
                .run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let mut ed = Edits::default();
                        tab.section_ui(ui, sh, Section::Col(Col::Type), true, false, &mut ed);
                    });
                })
                .shapes
                .iter()
                .filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None })
                .collect();
        }
        out
    };
    // « Images » vide : pas de case des icônes.
    let t = textes_du_filtre(&mut tab, &mut sh);
    assert!(t.iter().any(|x| x == "Images") && !t.iter().any(|x| x == "Icônes et logos"), "{t:?}");
    // « Images » cochée : la case, grisée tant que la détection n'a rien examiné.
    tab.filter.set_cat(Category::Image, Coche::Oui);
    assert!(!sh.icones_examinees());
    let t = textes_du_filtre(&mut tab, &mut sh);
    assert!(t.iter().any(|x| x == "Icônes et logos") && t.iter().any(|x| x == "traitement à lancer"), "{t:?}");
    // Deux icônes (toutes les mesures au plus haut : icônes dans les deux modes), une photo examinée, une pas encore.
    let fort = IconReport { score: 1.0, tiny: false, has_alpha: true, alpha: 1.0, transparency: 1.0, frame: 1.0, margin: 1.0, palette: 1.0, flatness: 1.0 };
    let icone = IconScan { side: 64, report: Some(fort), limit: 800 };
    let photo = IconScan { side: 600, report: Some(IconReport::default()), limit: 800 };
    sh.icone_pour_essai((0, images[0]), icone);
    sh.icone_pour_essai((0, images[1]), icone);
    sh.icone_pour_essai((0, images[2]), photo);
    assert!(sh.icones_examinees());
    let t = textes_du_filtre(&mut tab, &mut sh);
    assert!(t.iter().any(|x| x == "Icônes et logos") && !t.iter().any(|x| x == "traitement à lancer"), "{t:?}");
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
        let mut v = tab.items.clone();
        v.sort_unstable();
        v
    };
    assert_eq!(frame(1.0, &mut tab, &mut sh).len(), 4, "les quatre images");
    // Cochée : les deux icônes ; l'image pas encore examinée l'est.
    tab.filter.icones = Coche::Oui;
    let mut deux = vec![(0, images[0]), (0, images[1])];
    deux.sort_unstable();
    assert_eq!(frame(2.0, &mut tab, &mut sh), deux);
    assert!(sh.actions.iter().any(|a| matches!(a, Action::DetectIcons(k, IconAsk::Auto) if k == &vec![(0, images[3])])), "examen demandé pour l'image pas encore vue");
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("Images : icônes et logos"));
    // Avec « Texte » cochée en plus : il suffit d'une case, les textes s'ajoutent aux icônes.
    let texte = Category::ALL.into_iter().find(|&c| sh.ident((0, files.iter().copied().find(|&id| ext(id) == "txt").unwrap())).category == c).unwrap();
    tab.filter.set_cat(texte, Coche::Oui);
    assert_eq!(frame(3.0, &mut tab, &mut sh).len(), 2 + textes);
    tab.filter.set_cat(texte, Coche::Vide);
    // « - » : les images sauf les icônes ; le décompte des icônes écartées.
    tab.filter.icones = Coche::Sauf;
    let sauf = frame(4.0, &mut tab, &mut sh);
    assert_eq!(sauf, { let mut v = vec![(0, images[2]), (0, images[3])]; v.sort_unstable(); v });
    assert_eq!(tab.icons_hidden, 2);
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("Images sauf icônes et logos"));
    // « Images » décochée, ou à « - » : la case des icônes est vidée.
    for etat in [Coche::Vide, Coche::Sauf] {
        tab.filter.set_cat(Category::Image, Coche::Oui);
        tab.filter.icones = Coche::Oui;
        tab.filter.set_cat(Category::Image, etat);
        assert_eq!(tab.filter.icones, Coche::Vide);
    }
    assert_eq!(frame(5.0, &mut tab, &mut sh).len(), 17 - 4, "« Images » à « - » : tout sauf les images");
    // Effacer le filtre Type vide aussi la case des icônes.
    tab.filter.set_cat(Category::Image, Coche::Oui);
    tab.filter.icones = Coche::Sauf;
    tab.filter.clear(Section::Col(Col::Type));
    assert!(tab.filter.icones.est_vide() && !tab.filter.is_active(Section::Col(Col::Type)));
}

/// Filtre « Recherche dans le contenu » : les fichiers dont un document
/// répond, et rien d'autre ; liste vide le temps que la réponse arrive ;
/// requête refusée ; fichiers non indexés comptés, et listés sur demande.
#[test]
fn filtre_recherche_dans_le_contenu() {
    use oexplore_engine::index::{Ecrivain, Prepare};
    use oexplore_engine::texte::Etat;
    let ev = big_evidence(1, 6);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut files = Vec::new();
    ev.volumes[0].catalog.descendants(ROOT, &mut files);
    files.retain(|&id| !ev.volumes[0].node(id).is_dir);
    let dir = std::env::temp_dir().join(format!("oexplore-filtre-contenu-{}", std::process::id()));
    let mut w = Ecrivain::new(0);
    let textes = ["Le virement de Dupont.", "Rendez-vous à la gare avec Durand.", "Virement annulé."];
    for (i, t) in textes.iter().enumerate() {
        let d = w.ajouter(Prepare::new(String::new(), [i as u8 + 1; 32], t.to_string()));
        sh.contenu.couverture.insert((0, files[i]), crate::contenu::Couverture { etat: Etat::Indexe, docs: vec![d] });
    }
    let (seg, sha) = w.ecrire(&dir).unwrap();
    sh.contenu.ajouter(Arc::new(seg), sha);
    sh.contenu.couverture.insert((0, files[3]), crate::contenu::Couverture { etat: Etat::Ecarte("image".into()), docs: Vec::new() });
    sh.contenu.couverture.insert((0, files[5]), crate::contenu::Couverture { etat: Etat::SansTexte("fichier vide".into()), docs: Vec::new() });
    // files[4] : pas encore traité.
    let repondre_a = |sh: &mut Shared, q: &str, regex: bool| {
        let d = crate::contenu::Demande::new(q, regex);
        let recherche = d.lire().unwrap();
        let fait = std::sync::atomic::AtomicU64::new(0);
        let docs = sh.contenu.index.as_ref().unwrap().rechercher(&recherche, &std::sync::atomic::AtomicBool::new(false), &fait).unwrap();
        let g = sh.contenu.generation;
        assert!(sh.contenu.recevoir(g, d, Arc::new(crate::contenu::Reponse::Trouve { recherche, docs })));
    };
    let repondre = |sh: &mut Shared, q: &str| repondre_a(sh, q, false);
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
        tab.items.clone()
    };
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    repondre(&mut sh, "virement");
    tab.filter.contenu = "virement".into();
    let mut got = frame(1.0, &mut tab, &mut sh);
    got.sort_unstable();
    assert_eq!(got, vec![(0, files[0]), (0, files[2])]);
    assert_eq!((tab.content_hits, tab.content_unindexed), (2, 2), "fichiers non indexés comptés");
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some("« virement »"));
    assert_eq!(tab.content_query(), Some(crate::contenu::Demande::mots("virement")));
    repondre(&mut sh, "virement -annulé");
    tab.filter.contenu = "virement -annulé".into();
    assert_eq!(frame(2.0, &mut tab, &mut sh), vec![(0, files[0])]);
    repondre(&mut sh, "\"à la gare\"");
    tab.filter.contenu = "\"à la gare\"".into();
    assert_eq!(frame(3.0, &mut tab, &mut sh), vec![(0, files[1])]);
    // Réponse pas encore arrivée : liste vide, en attente.
    tab.filter.contenu = "dupont".into();
    assert!(frame(4.0, &mut tab, &mut sh).is_empty());
    assert!(tab.content_wait);
    // Requête refusée : rien, et pourquoi.
    tab.filter.contenu = "-seul".into();
    frame(5.0, &mut tab, &mut sh);
    assert!(frame(6.0, &mut tab, &mut sh).is_empty());
    assert!(tab.content_error.as_deref().is_some_and(|e| e.contains("exclusion")), "{:?}", tab.content_error);
    // Par expression régulière : la réponse à cette expression, pas aux mots du même texte.
    repondre_a(&mut sh, r"(?-i)V\w+ment", true);
    tab.filter.contenu = r"(?-i)V\w+ment".into();
    tab.filter.contenu_regex = true;
    assert_eq!(frame(7.0, &mut tab, &mut sh), vec![(0, files[2])]);
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some(r"regex « (?-i)V\w+ment »"));
    assert_eq!(tab.content_query(), Some(crate::contenu::Demande::new(r"(?-i)V\w+ment", true)));
    tab.filter.contenu_regex = false;
    assert!(frame(8.0, &mut tab, &mut sh).is_empty(), "même texte, par mots : autre recherche, pas encore faite");
    assert!(tab.content_wait || tab.content_error.is_some());
    tab.filter.contenu = "gare|durand".into();
    tab.filter.contenu_regex = true;
    repondre_a(&mut sh, "gare|durand", true);
    assert_eq!(frame(9.0, &mut tab, &mut sh), vec![(0, files[1])]);
    // Expression incorrecte : rien, et pourquoi.
    tab.filter.contenu = "(vire".into();
    frame(10.0, &mut tab, &mut sh);
    assert!(frame(11.0, &mut tab, &mut sh).is_empty());
    assert!(tab.content_error.as_deref().is_some_and(|e| e.starts_with("Expression régulière incorrecte")), "{:?}", tab.content_error);
    tab.filter.clear(Section::Contenu);
    assert!(!tab.filter.contenu_regex);
    // Fichiers non indexés seulement.
    tab.filter.contenu.clear();
    tab.filter.non_indexes = Coche::Oui;
    let mut got = frame(7.0, &mut tab, &mut sh);
    got.sort_unstable();
    assert_eq!(got, vec![(0, files[3]), (0, files[4])]);
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some("fichiers non indexés"));
    // À « - » : les fichiers indexés seulement ; le dossier, qui n'est pas un fichier non indexé, reste.
    tab.filter.non_indexes = Coche::Sauf;
    let mut got = frame(7.5, &mut tab, &mut sh);
    got.sort_unstable();
    let dossier = ev.volumes[0].catalog.children(ROOT)[0];
    let mut want: Vec<Key> = [dossier, files[0], files[1], files[2], files[5]].iter().map(|&f| (0, f)).collect();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some("sauf fichiers non indexés"));
    tab.filter.clear(Section::Contenu);
    assert!(!tab.filter.is_active(Section::Contenu));
    assert_eq!(frame(8.0, &mut tab, &mut sh).len(), 1, "sans filtre : le dossier");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Filtres Nom et Recherche dans le contenu : liste de termes chargée d'un
/// fichier texte, un terme (ou une expression) par ligne, l'un ou l'autre.
#[test]
fn filtres_par_liste_de_termes() {
    use oexplore_engine::index::{Ecrivain, Prepare};
    use oexplore_engine::texte::Etat;
    let mut cat = Catalog::new();
    let dossier = cat.add(Node::dir(ROOT, "Archives", Status::Allocated));
    for (parent, name) in [(ROOT, "rapport_2024.pdf"), (ROOT, "Photo_IMG_0001.jpg"), (ROOT, "notes.txt"), (dossier, "virement.docx"), (dossier, "autre.bin")] {
        let mut n = Node::dir(parent, name, Status::Allocated);
        n.is_dir = false;
        cat.add(n);
    }
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let dir = std::env::temp_dir().join(format!("oexplore-filtre-liste-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fichier = |nom: &str, texte: &str| {
        let p = dir.join(nom);
        std::fs::write(&p, texte).unwrap();
        p
    };
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
        let mut v: Vec<String> = tab.items.iter().map(|k| ev.volumes[0].node(k.1).name.clone()).collect();
        v.sort();
        v
    };
    let nom = Section::Col(Col::Name);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    // Texte : chaque ligne trouvée n'importe où dans le nom ; lignes vides ignorées ;
    // la liste descend dans les sous-dossiers, comme une recherche.
    assert!(tab.charger_liste(nom, &fichier("noms.txt", "rapport\r\n\r\nimg_\nVIREMENT\n")));
    assert_eq!(frame(1.0, &mut tab, &mut sh), ["Photo_IMG_0001.jpg", "rapport_2024.pdf", "virement.docx"]);
    assert_eq!(tab.filter.summary(nom).as_deref(), Some("liste « noms.txt » (3 termes)"));
    assert!(tab.filter.searching());
    // Le texte saisi est ignoré tant que la liste est chargée.
    tab.filter.text = "notes".into();
    assert_eq!(frame(2.0, &mut tab, &mut sh).len(), 3);
    // Jokers, puis expressions régulières : chaque ligne selon le mode.
    assert!(tab.charger_liste(nom, &fichier("jokers.txt", "*.txt\nautre.???\n")));
    tab.filter.mode = SearchMode::Glob;
    assert_eq!(frame(3.0, &mut tab, &mut sh), ["autre.bin", "notes.txt"]);
    assert_eq!(tab.filter.summary(nom).as_deref(), Some("liste « jokers.txt » (2 termes), jokers"));
    assert!(tab.charger_liste(nom, &fichier("regex.txt", "^notes\\.txt$\n\\d{4}\\.pdf$\n")));
    tab.filter.mode = SearchMode::Regex;
    assert_eq!(frame(4.0, &mut tab, &mut sh), ["notes.txt", "rapport_2024.pdf"]);
    // Une ligne fautive : son numéro (celui du fichier, lignes vides comprises).
    assert!(tab.charger_liste(nom, &fichier("faute.txt", "notes\n\n(")));
    assert!(frame(5.0, &mut tab, &mut sh).is_empty() || tab.search_error.is_some());
    assert!(tab.search_error.as_deref().is_some_and(|e| e.starts_with("Ligne 3 : Expression invalide")), "{:?}", tab.search_error);
    // Fichier refusé : la raison, et la liste d'avant reste.
    assert!(!tab.charger_liste(nom, &fichier("vide.txt", "\n  \n")));
    assert!(tab.liste_erreur.as_ref().is_some_and(|(s, e)| *s == nom && e.contains("aucun terme")));
    assert_eq!(tab.filter.nom_liste.as_ref().map(|l| l.nom.as_str()), Some("faute.txt"));
    // Remise à zéro : plus de liste.
    tab.filter.clear(nom);
    assert!(tab.filter.nom_liste.is_none() && !tab.filter.is_active(nom));

    // Recherche dans le contenu : un terme par ligne, comme dans le champ mais sans opérateur.
    let files: Vec<u32> = ["rapport_2024.pdf", "notes.txt", "virement.docx"]
        .iter()
        .map(|n| (0..ev.volumes[0].catalog.nodes.len() as u32).find(|&i| ev.volumes[0].node(i).name == *n).unwrap())
        .collect();
    let mut w = Ecrivain::new(0);
    for (i, t) in ["Le virement de Dupont.", "Rendez-vous à la gare avec Durand.", "Virement annulé."].iter().enumerate() {
        let d = w.ajouter(Prepare::new(String::new(), [i as u8 + 1; 32], t.to_string()));
        sh.contenu.couverture.insert((0, files[i]), crate::contenu::Couverture { etat: Etat::Indexe, docs: vec![d] });
    }
    let (seg, sha) = w.ecrire(&dir.join("index")).unwrap();
    sh.contenu.ajouter(Arc::new(seg), sha);
    let repondre = |sh: &mut Shared, d: crate::contenu::Demande| {
        let recherche = d.lire().unwrap();
        let docs = sh.contenu.index.as_ref().unwrap().rechercher(&recherche, &std::sync::atomic::AtomicBool::new(false), &std::sync::atomic::AtomicU64::new(0)).unwrap();
        let g = sh.contenu.generation;
        assert!(sh.contenu.recevoir(g, d, Arc::new(crate::contenu::Reponse::Trouve { recherche, docs })));
    };
    assert!(tab.charger_liste(Section::Contenu, &fichier("termes.txt", "dupont\n\"à la gare\"\n")));
    let d = tab.content_query().unwrap();
    assert!(d.liste.is_some() && !d.regex);
    repondre(&mut sh, d);
    assert_eq!(frame(6.0, &mut tab, &mut sh), ["notes.txt", "rapport_2024.pdf"]);
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some("liste « termes.txt » (2 termes)"));
    let hex = crate::contenu::requete_hex(&tab.content_query().unwrap()).unwrap();
    assert_eq!(hex.text, "dupont\nà la gare");
    // Case « Recherche par regex » : une expression par ligne.
    assert!(tab.charger_liste(Section::Contenu, &fichier("expressions.txt", "(?-i)V\\w+ment\ngare\n")));
    tab.filter.contenu_regex = true;
    repondre(&mut sh, tab.content_query().unwrap());
    assert_eq!(frame(7.0, &mut tab, &mut sh), ["notes.txt", "virement.docx"]);
    assert_eq!(tab.filter.summary(Section::Contenu).as_deref(), Some("liste d'expressions régulières « expressions.txt » (2 termes)"));
    tab.filter.clear(Section::Contenu);
    assert!(tab.filter.contenu_liste.is_none() && !tab.filter.is_active(Section::Contenu));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Un filtre dont le traitement n'a rien donné est grisé, et dit lequel
/// lancer ; il redevient utilisable dès que le résultat est là (arrivé, ou
/// rechargé avec une affaire : même chemin).
#[test]
fn filtres_grises_sans_leur_traitement() {
    use oexplore_engine::entropy::{EntropyResult, Verdict};
    let ev = big_evidence(1, 4);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let attend = [Section::Contenu, Section::Col(Col::Entropy), Section::Col(Col::Hash), Section::Col(Col::Known), Section::Col(Col::Kinship)];
    for s in attend {
        assert!(s.manque(&sh).is_some(), "{s:?}");
    }
    for s in [Section::Col(Col::Name), Section::Col(Col::Type), Section::Col(Col::Status), Section::Col(Col::Details), Section::Place] {
        assert!(s.manque(&sh).is_none(), "{s:?} n'attend aucun traitement");
    }
    let mut files = Vec::new();
    ev.volumes[0].catalog.descendants(ROOT, &mut files);
    let f = *files.iter().find(|&&id| !ev.volumes[0].node(id).is_dir).unwrap();
    let mesure = EntropyResult { entropy: 7.99, chi2: 250.0, sampled: 4096, verdict: Verdict::EncryptedProbable, container: false };
    sh.resultat_pour_essai((0, f), Some(mesure), None);
    assert!(Section::Col(Col::Entropy).manque(&sh).is_none());
    let h = oexplore_engine::hash::Hashes { md5: "d41d8cd98f00b204e9800998ecf8427e".into(), sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709".into(), sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(), missing: 0 };
    sh.resultat_pour_essai((0, f), None, Some(h));
    assert!(Section::Col(Col::Hash).manque(&sh).is_none());
    // Le jeu d'empreintes attend encore une liste importée.
    assert!(Section::Col(Col::Known).manque(&sh).unwrap().contains("jeu d'empreintes"));
    sh.contenu.couverture.insert((0, f), crate::contenu::Couverture { etat: oexplore_engine::texte::Etat::Indexe, docs: Vec::new() });
    assert!(Section::Contenu.manque(&sh).is_none());
    // Le panneau se dessine, filtres grisés compris, sans rien changer ni rien lancer.
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let mut sh2 = Shared::for_tests(ev.clone(), &ctx);
    let input = egui::RawInput { time: Some(1.0), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(300.0, 900.0))), ..Default::default() };
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| tab.filters_ui(ui, &mut sh2));
    });
    assert!(sh2.actions.is_empty() && tab.typed_at.is_none() && tab.active_filters() == 0);
    // Ctrl+Maj+F : le filtre du contenu se déroule.
    tab.focus_content_filter();
    let _ = ctx.run(egui::RawInput { time: Some(2.0), ..Default::default() }, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| tab.filters_ui(ui, &mut sh));
    });
    assert!(!tab.focus_contenu, "demande prise en compte");
}

/// Filtre Type : sous une catégorie cochée, ses extensions, toutes retenues
/// tant qu'aucune n'est remplie ; une extension cochée garde seules les
/// cochées, une extension « sauf » est écartée ; remplies, elles restent
/// proposées. Une catégorie « sauf » écarte ses fichiers, pas les dossiers.
/// Filtre « Pair à pair » : les fichiers P2P, et les fichiers en cours de
/// téléchargement dont le contenu est reconnu (une vidéo), qui répondent
/// aussi à leur propre catégorie.
#[test]
fn filtre_pair_a_pair() {
    let mut cat = Catalog::new();
    for nom in ["linux.iso.torrent", "film.avi.!ut", "known.met", "photo.jpg", "notes.txt"] {
        let mut n = Node::dir(ROOT, nom.to_string(), Status::Allocated);
        n.is_dir = false;
        n.size = 10;
        cat.add(n);
    }
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let film = (1..ev.volumes[0].catalog.nodes.len() as u32).find(|&i| ev.volumes[0].node(i).name == "film.avi.!ut").unwrap();
    let mut avi = b"RIFF\x00\x10\x00\x00AVI LIST".to_vec();
    avi.resize(512, 0);
    sh.ident_pour_essai((0, film), oexplore_engine::sig::identify_named(&avi, "film.avi.!ut", "!ut"));
    assert_eq!(sh.ident((0, film)).type_name(), "AVI");
    assert!(!sh.ident((0, film)).mismatch);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
        let mut noms: Vec<String> = tab.items.iter().map(|k| ev.volumes[0].node(k.1).name.clone()).collect();
        noms.sort();
        noms
    };
    tab.filter.set_cat(Category::PeerToPeer, Coche::Oui);
    assert_eq!(frame(1.0, &mut tab, &mut sh), ["film.avi.!ut", "known.met", "linux.iso.torrent"]);
    assert_eq!(tab.ext_opts.get(&Category::PeerToPeer).map(|v| { let mut v = v.clone(); v.sort(); v }), Some(vec![("!ut".to_string(), 1), ("met".to_string(), 1), ("torrent".to_string(), 1)]));
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("Pair à pair (P2P)"));
    // Une extension écartée sous « Pair à pair ».
    tab.filter.set_ext(Category::PeerToPeer, "!ut", Coche::Sauf);
    assert_eq!(frame(2.0, &mut tab, &mut sh), ["known.met", "linux.iso.torrent"]);
    // La vidéo en cours de téléchargement répond aussi aux vidéos…
    tab.filter.set_cat(Category::PeerToPeer, Coche::Vide);
    tab.filter.set_cat(Category::Video, Coche::Oui);
    assert_eq!(frame(3.0, &mut tab, &mut sh), ["film.avi.!ut"]);
    // … et « sauf Pair à pair » l'écarte, même vidéo.
    tab.filter.set_cat(Category::PeerToPeer, Coche::Sauf);
    assert!(frame(4.0, &mut tab, &mut sh).is_empty());
    tab.filter.set_cat(Category::Video, Coche::Vide);
    assert_eq!(frame(5.0, &mut tab, &mut sh), ["notes.txt", "photo.jpg"]);
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("sauf Pair à pair (P2P)"));
}

#[test]
fn filtre_type_par_extension() {
    // Deux fichiers par extension : jpg, txt, docx, pdf, dll, exe, png, mp4.
    let ev = big_evidence(1, 16);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        tab.dirty = true;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
        tab.items.len()
    };
    let exts = |tab: &Tab, c: Category| tab.ext_opts.get(&c).map(|v| v.iter().map(|e| (e.0.clone(), e.1)).collect::<Vec<_>>());
    let v = |e: &[(&str, usize)]| Some(e.iter().map(|e| (e.0.to_string(), e.1)).collect::<Vec<_>>());
    let resume = |tab: &Tab| tab.filter.summary(Section::Col(Col::Type));
    tab.filter.set_cat(Category::Image, Coche::Oui);
    assert_eq!(frame(1.0, &mut tab, &mut sh), 4);
    assert_eq!(exts(&tab, Category::Image), v(&[("jpg", 2), ("png", 2)]));
    assert_eq!(resume(&tab).as_deref(), Some("Images"));
    tab.filter.set_ext(Category::Image, "png", Coche::Sauf);
    assert_eq!(frame(2.0, &mut tab, &mut sh), 2);
    assert_eq!(exts(&tab, Category::Image), v(&[("jpg", 2), ("png", 2)]));
    assert_eq!(resume(&tab).as_deref(), Some("Images sauf .png"));
    // Une extension cochée : elle seule.
    tab.filter.set_ext(Category::Image, "png", Coche::Oui);
    assert_eq!(frame(2.5, &mut tab, &mut sh), 2);
    assert_eq!(resume(&tab).as_deref(), Some("Images (.png)"));
    tab.filter.set_ext(Category::Image, "png", Coche::Sauf);
    // Une deuxième catégorie : ses extensions toutes retenues, l'exclusion de la première gardée.
    tab.filter.set_cat(Category::Executable, Coche::Oui);
    assert_eq!(frame(3.0, &mut tab, &mut sh), 6);
    assert_eq!(exts(&tab, Category::Executable), v(&[("dll", 2), ("exe", 2)]));
    assert_eq!(exts(&tab, Category::Video), None);
    // Les réglages se dessinent, extension remplie absente d'ici comprise, sans rien changer.
    tab.filter.set_ext(Category::Image, "heic", Coche::Sauf);
    let mut ed = Edits::default();
    let input = egui::RawInput { time: Some(3.5), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(300.0, 900.0))), ..Default::default() };
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            for s in [Section::Col(Col::Type), Section::Place, Section::Col(Col::Details)] {
                tab.section_ui(ui, &mut sh, s, true, false, &mut ed);
            }
        });
    });
    assert!(!ed.changed && !ed.typed);
    assert_eq!(resume(&tab).as_deref(), Some("Images sauf .heic, .png, Exécutables"));
    // Changer l'état d'une catégorie la remet à toutes ses extensions.
    tab.filter.set_cat(Category::Image, Coche::Sauf);
    assert!(!tab.filter.extensions.contains_key(&Category::Image));
    assert_eq!(resume(&tab).as_deref(), Some("Exécutables ; sauf Images"));
    assert_eq!(frame(3.8, &mut tab, &mut sh), 4);
    tab.filter.clear(Section::Col(Col::Type));
    assert!(tab.filter.extensions.is_empty() && !tab.filter.is_active(Section::Col(Col::Type)));
    // Sans filtre de type, le dossier est listé avec ses seize fichiers.
    assert_eq!(frame(4.0, &mut tab, &mut sh), 17);
    // « Sauf » seul : tout sauf les images et les vidéos, le dossier compris.
    tab.filter.set_cat(Category::Image, Coche::Sauf);
    tab.filter.set_cat(Category::Video, Coche::Sauf);
    assert_eq!(frame(5.0, &mut tab, &mut sh), 11);
    assert_eq!(resume(&tab).as_deref(), Some("sauf Images, Vidéos"));
    assert!(tab.items.iter().any(|k| ev.volumes[0].node(k.1).is_dir));
    assert!(tab.filter.type_garde_les_dossiers());
    // Une catégorie cochée, elle, ne garde que des fichiers.
    tab.filter.set_cat(Category::Executable, Coche::Oui);
    assert_eq!(frame(6.0, &mut tab, &mut sh), 4);
    assert!(!tab.filter.type_garde_les_dossiers());
}

/// Pendant un traitement, une liste que ses résultats ne touchent pas n'est
/// pas refaite ; une liste qui en dépend l'est au plus une fois par seconde ;
/// une autre preuve (carving, extraction) la fait refaire aussitôt.
#[test]
fn liste_refaite_seulement_si_necessaire() {
    let ev = big_evidence(3, 50);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    let frame = |t: f64, tab: &mut Tab, sh: &mut Shared| {
        let input = egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        });
    };
    frame(10.0, &mut tab, &mut sh);
    // Trois dossiers et leurs 150 fichiers.
    assert_eq!((tab.items.len(), tab.last_build), (153, 10.0));
    // Des types identifiés : ni filtre ni tri qui en dépendent, rien n'est refait.
    sh.meta_version += 1;
    frame(20.0, &mut tab, &mut sh);
    assert_eq!((tab.last_build, tab.built_version), (10.0, sh.meta_version));
    // Filtre sur le type : refaite aussitôt (changement de filtre), puis au plus une fois par seconde.
    tab.filter.set_cat(Category::Image, Coche::Oui);
    tab.dirty = true;
    frame(30.0, &mut tab, &mut sh);
    assert_eq!((tab.items.len(), tab.last_build), (39, 30.0));
    sh.meta_version += 1;
    frame(30.5, &mut tab, &mut sh);
    assert_eq!(tab.last_build, 30.0);
    frame(31.6, &mut tab, &mut sh);
    assert_eq!((tab.last_build, tab.built_version), (31.6, sh.meta_version));
    // Une autre preuve, même sans changement des résultats : refaite aussitôt.
    tab.filter.clear(Section::Col(Col::Type));
    tab.dirty = true;
    frame(40.0, &mut tab, &mut sh);
    sh.ev = Some(big_evidence(2, 10));
    frame(40.1, &mut tab, &mut sh);
    assert_eq!((tab.items.len(), tab.last_build), (22, 40.1));
}

/// Dessine un onglet, image après image, dans une fenêtre de 900 × 600 ;
/// rend les textes dessinés dans la partie visible, avec leur place.
fn dessiner(ctx: &egui::Context, t: &mut f64, tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>) -> Vec<(String, egui::Pos2)> {
    dessiner_en(egui::vec2(900.0, 600.0), ctx, t, tab, sh, events)
}

/// Comme `dessiner`, dans une fenêtre d'une autre taille.
fn dessiner_en(taille: egui::Vec2, ctx: &egui::Context, t: &mut f64, tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>) -> Vec<(String, egui::Pos2)> {
    *t += 0.5;
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, taille);
    let out = ctx.run(egui::RawInput { time: Some(*t), screen_rect: Some(screen), events, ..Default::default() }, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
    });
    out.shapes
        .iter()
        .filter_map(|c| match &c.shape {
            egui::Shape::Text(x) => Some((x.galley.text().to_string(), x.visual_bounding_rect(), c.clip_rect)),
            _ => None,
        })
        .filter(|(_, r, clip)| clip.contains(r.center()) && screen.contains(r.center()))
        .map(|(s, r, _)| (s, r.center()))
        .collect()
}

/// Colonne « N° » : le numéro de la vignette, dans le même ordre ; il suit le
/// tri, ne se trie pas lui-même, et figure au CSV pour les éléments listés.
#[test]
fn numeros_de_la_liste() {
    let ev = big_evidence(1, 5);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ev.volumes[0].catalog.children(ROOT)[0]));
    let mut t = 1.0;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    // Le numéro dessiné à la hauteur du nom de l'élément, dans la liste.
    let numero = |vus: &[(String, egui::Pos2)], nom: &str| -> Option<String> {
        let y = vus.iter().find(|(s, p)| s == nom && p.y > 60.0)?.1.y;
        vus.iter().find(|(s, p)| (p.y - y).abs() < 4.0 && s.parse::<usize>().is_ok()).map(|x| x.0.clone())
    };
    let nom = |tab: &Tab, i: usize| ev.volumes[0].node(tab.items[i].1).name.clone();
    let vus = dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.items.len(), 5);
    for i in 0..5 {
        assert_eq!(numero(&vus, &nom(&tab, i)), Some((i + 1).to_string()), "{vus:?}");
    }
    // Un clic sur le titre « N° » ne change pas le tri ; un clic sur « Nom » l'inverse, et les numéros suivent.
    let clic = |vus: &[(String, egui::Pos2)], titre: &str| {
        let pos = vus.iter().find(|(s, _)| s.starts_with(titre)).unwrap_or_else(|| panic!("titre {titre} : {vus:?}")).1;
        [true, false].map(|pressed| egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE }).into_iter().fold(vec![egui::Event::PointerMoved(pos)], |mut v, e| {
            v.push(e);
            v
        })
    };
    let premier = nom(&tab, 0);
    dessiner(&ctx, &mut t, &mut tab, &mut sh, clic(&vus, "N°"));
    assert_eq!((tab.sort, tab.sort_asc), (Col::Name, true));
    dessiner(&ctx, &mut t, &mut tab, &mut sh, clic(&vus, "Nom"));
    let vus = dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!((tab.sort, tab.sort_asc), (Col::Name, false));
    assert_eq!(numero(&vus, &premier).as_deref(), Some("5"));
    // CSV : le numéro de la liste ; rien pour un élément qui n'y est pas.
    let (dedans, dehors) = (tab.items[3], (0u16, ROOT));
    let csv = tab.tableau_export(&sh, &[dedans, dehors]);
    assert_eq!(csv.titres[0], "N°");
    assert_eq!((csv.lignes[&dedans][0].as_str(), csv.lignes[&dehors][0].as_str()), ("4", ""));
}

/// Changer de vue amène à l'élément sélectionné, qui le reste : d'une vue
/// à n'importe quelle autre, où qu'il soit dans la liste.
#[test]
fn changer_de_vue_suit_la_selection() {
    let ev = big_evidence(1, 2000);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ev.volumes[0].catalog.children(ROOT)[0]));
    let mut t = 1.0;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.items.len(), 2000);
    let vues = [View::List, View::Grid, View::Paged];
    // Dès la première image de la nouvelle vue, et encore à la suivante.
    let visible = |tab: &mut Tab, sh: &mut Shared, t: &mut f64, i: usize, quoi: &str| {
        for image in 1..=2 {
            let vus = dessiner(&ctx, t, tab, sh, Vec::new());
            assert!(vus.iter().any(|(s, _)| *s == (i + 1).to_string()), "{quoi}, image {image} : n° {} absent, défilement {:?}", i + 1, tab.scroll_view);
        }
        assert_eq!(tab.cursor, Some(i), "{quoi}");
        assert!(tab.sel.contains(&tab.items[i]), "{quoi}");
    };
    for i in [0, 3, 777, 1200, 1999] {
        for de in vues {
            for vers in vues {
                if de == vers {
                    continue;
                }
                let quoi = format!("n° {} de {de:?} à {vers:?}", i + 1);
                // La vue de départ est laissée ailleurs, puis l'élément y est sélectionné.
                tab.view = de;
                tab.click(&mut sh, (i + 1000) % 2000, egui::Modifiers::NONE);
                dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
                tab.click(&mut sh, i, egui::Modifiers::NONE);
                tab.view = vers;
                visible(&mut tab, &mut sh, &mut t, i, &quoi);
                assert_eq!(tab.sel.len(), 1, "{quoi}");
            }
        }
    }
    // Vue Fichier : le même fichier ; en passant au suivant puis en revenant, c'est lui qui est montré.
    tab.click(&mut sh, 1500, egui::Modifiers::NONE);
    tab.view = View::Single;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.cursor, Some(1500));
    tab.set_cursor(&mut sh, 1501);
    for vers in vues {
        tab.view = vers;
        visible(&mut tab, &mut sh, &mut t, 1501, &format!("de la vue Fichier à {vers:?}"));
        tab.view = View::Single;
        dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    }
    // Sélection multiple : gardée entière ; l'élément actif désélectionné, le premier de la sélection est montré.
    tab.view = View::List;
    tab.click(&mut sh, 900, egui::Modifiers::NONE);
    for i in [950, 1900] {
        tab.click(&mut sh, i, egui::Modifiers::COMMAND);
    }
    tab.view = View::Grid;
    visible(&mut tab, &mut sh, &mut t, 1900, "sélection multiple");
    assert_eq!(tab.sel.len(), 3);
    tab.click(&mut sh, 1900, egui::Modifiers::COMMAND);
    tab.view = View::Paged;
    visible(&mut tab, &mut sh, &mut t, 900, "élément actif désélectionné");
    assert_eq!((tab.sel.len(), tab.page), (2, 900 / tab.per_page));
    // Sans changer de vue, faire défiler ou tourner la page ne ramène pas à la sélection.
    tab.page = 0;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.page, 0);
    // Rien de sélectionné : chaque vue reste où elle était.
    tab.sel.clear();
    tab.view = View::Grid;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.page, 0);
}

/// Vue Pages : une page contient exactement ce que la fenêtre montre au zoom
/// choisi, sans défilement ; en changer garde le même élément sous les yeux.
#[test]
fn pages_a_la_taille_de_la_fenetre() {
    let ev = big_evidence(1, 2000);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ev.volumes[0].catalog.children(ROOT)[0]));
    tab.view = View::Paged;
    let mut t = 1.0;
    let (petite, grande) = (egui::vec2(700.0, 500.0), egui::vec2(1900.0, 1000.0));
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    // Les numéros des vignettes dessinées : tous ceux de la page, et eux seuls.
    let numeros = |vus: &[(String, egui::Pos2)]| -> Vec<usize> {
        let barre = vus.iter().find(|(s, _)| s == "Page").unwrap_or_else(|| panic!("barre des pages : {vus:?}")).1.y;
        let mut v: Vec<usize> = vus.iter().filter(|(_, p)| p.y > barre + 10.0).filter_map(|(s, _)| s.parse().ok()).collect();
        v.sort_unstable();
        v
    };
    let mut vu = Vec::new();
    for taille in [petite, egui::vec2(900.0, 600.0), grande, egui::vec2(903.0, 607.0)] {
        for zoom in [0.5, 0.8, 1.0, 1.7, 2.5] {
            tab.zoom = zoom;
            tab.page = 3;
            dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
            let vus = dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
            let (n, quoi) = (tab.per_page, format!("{taille:?}, zoom {zoom}, {} par page", tab.per_page));
            let premier = tab.page * n;
            assert_eq!(numeros(&vus), (premier + 1..=premier + n).collect::<Vec<_>>(), "{quoi}");
            assert!(vus.iter().any(|(s, _)| *s == format!("n° {} à {} sur 2000", premier + 1, premier + n)), "{quoi}");
            // Les rangées tiennent en entier ; une de plus ne tiendrait pas, ni une colonne.
            let (rangees, vue) = ((n / tab.cols) as f32, tab.scroll_view.1);
            assert_eq!(n % tab.cols, 0, "{quoi}");
            assert!(rangees * tab.row_h - 8.0 <= vue && (rangees + 1.0) * tab.row_h - 8.0 > vue, "{quoi} : {rangees} rangées de {} dans {vue}", tab.row_h);
            let cote = tab.row_h - 20.0;
            let large = tab.cols as f32 * cote - 8.0;
            assert!(large <= taille.x && large + cote > taille.x - 24.0, "{quoi} : {} colonnes de {cote}", tab.cols);
            // La molette n'a rien à faire défiler.
            let molette = egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: egui::vec2(0.0, -300.0), modifiers: egui::Modifiers::NONE };
            dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, vec![egui::Event::PointerMoved(egui::pos2(300.0, 300.0)), molette]);
            dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
            assert_eq!(tab.scroll_view.0, 0.0, "{quoi}");
            assert!(!vus.iter().any(|(s, _)| s.contains("par page")), "{vus:?}");
            vu.push(n);
        }
    }
    assert!(vu.iter().max() > Some(&200) && vu.iter().min() < Some(&5), "{vu:?}");

    // Fenêtre trop basse pour une vignette : une rangée, qui défile.
    tab.zoom = 4.0;
    let vus = dessiner_en(petite, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!((tab.per_page, tab.cols), (1, 1));
    assert!(vus.iter().any(|(s, _)| *s == format!("n° {} sur 2000", tab.page + 1)), "{vus:?}");

    // Élément sélectionné : gardé sous les yeux de taille en taille, de zoom en zoom.
    (tab.zoom, tab.page) = (1.0, 0);
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    tab.page = 40;
    let choisi = 40 * tab.per_page + 5;
    tab.click(&mut sh, choisi, egui::Modifiers::NONE);
    for (taille, zoom) in [(petite, 1.0), (grande, 1.0), (grande, 0.5), (petite, 3.0), (petite, 0.7), (egui::vec2(900.0, 600.0), 1.0)] {
        tab.zoom = zoom;
        let vus = dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
        assert!(numeros(&vus).contains(&(choisi + 1)), "{taille:?}, zoom {zoom} : {:?}", numeros(&vus));
    }
    assert_eq!(tab.page, 40);

    // Sans sélection : le premier de la page, sans dérive au fil des tailles.
    tab.sel.clear();
    tab.page = 57;
    let premier = 57 * tab.per_page;
    for l in (300..1900).step_by(37).chain([900]) {
        let taille = egui::vec2(l as f32, 600.0);
        let vus = dessiner_en(taille, &ctx, &mut t, &mut tab, &mut sh, Vec::new());
        assert!(numeros(&vus).contains(&(premier + 1)), "{taille:?}");
    }
    assert_eq!(tab.page, 57);

    // Page suivante au clavier : la même place, une page plus loin.
    (sh.keys, sh.active_tab) = (KeyZone::Tabs, Some(1));
    tab.click(&mut sh, premier + 4, egui::Modifiers::NONE);
    let touche = |key| vec![egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE }];
    dessiner(&ctx, &mut t, &mut tab, &mut sh, touche(egui::Key::PageDown));
    assert_eq!((tab.page, tab.cursor), (58, Some(premier + 4 + tab.per_page)));
    dessiner(&ctx, &mut t, &mut tab, &mut sh, touche(egui::Key::End));
    assert_eq!((tab.page, tab.cursor), (1999 / tab.per_page, Some(1999)));
    // Dernière page, incomplète : ses vignettes seulement.
    let vus = dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(numeros(&vus), (tab.page * tab.per_page + 1..=2000).collect::<Vec<_>>());
    dessiner(&ctx, &mut t, &mut tab, &mut sh, touche(egui::Key::Home));
    assert_eq!((tab.page, tab.cursor), (0, Some(0)));
}

/// Un dossier sélectionné n'a pas de vue Fichier : elle montre le fichier
/// qui le suit dans la liste, ou le dernier.
#[test]
fn dossier_selectionne_en_vue_fichier() {
    let ev = big_evidence(3, 4);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    let mut t = 1.0;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.items.len(), 3 + 12);
    assert!(ev.volumes[0].node(tab.items[2].1).is_dir);
    tab.click(&mut sh, 1, egui::Modifiers::NONE);
    tab.view = View::Single;
    dessiner(&ctx, &mut t, &mut tab, &mut sh, Vec::new());
    assert_eq!(tab.cursor, Some(3), "premier fichier après les dossiers");
    assert!(tab.sel.contains(&tab.items[3]));
}

/// Clic droit sur une cellule de la liste : le menu contextuel propose,
/// en tête, d'en copier le texte entier (même tronqué à l'écran) ; une
/// cellule vide le propose grisé ; ailleurs (vignettes), rien de tel.
#[test]
fn copier_le_texte_d_une_cellule() {
    let mut cat = Catalog::new();
    let long = format!("rapport final {}.txt", "très long ".repeat(12));
    let mut n = Node::dir(ROOT, long.clone(), Status::Allocated);
    n.is_dir = false;
    n.size = 2048;
    let id = cat.add(n);
    let mut d = Node::dir(ROOT, "Pièces", Status::Allocated);
    d.size = 0;
    cat.add(d);
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 600.0));
    let mut t = 1.0;
    let mut frame = |tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>| {
        t += 0.5;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(screen), events, ..Default::default() };
        ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        })
    };
    let texts = |out: &egui::FullOutput| -> Vec<(String, egui::Pos2)> {
        out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some((t.galley.text().to_string(), t.visual_bounding_rect().center())) } else { None }).collect()
    };
    let click = |pos: egui::Pos2, button: egui::PointerButton| {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button, pressed: true, modifiers: egui::Modifiers::NONE },
            egui::Event::PointerButton { pos, button, pressed: false, modifiers: egui::Modifiers::NONE },
        ]
    };
    frame(&mut tab, &mut sh, Vec::new());
    let out = frame(&mut tab, &mut sh, Vec::new());
    let shown = texts(&out);
    let size = fmt_size(2048);
    let at = |what: &str| shown.iter().find(|(t, _)| t == what).map(|x| x.1).unwrap_or_else(|| panic!("« {what} » non dessiné : {shown:?}"));
    // Clic droit sur la taille du fichier : le menu propose de la copier.
    let pos = at(&size);
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(pos)]);
    frame(&mut tab, &mut sh, click(pos, egui::PointerButton::Secondary));
    let out = frame(&mut tab, &mut sh, Vec::new());
    assert_eq!(tab.menu_cell, Some(MenuCell { key: (0, id), column: Col::Size.label().to_string(), text: size.clone() }));
    let menu = texts(&out);
    let entry = format!("Copier « {size} »");
    let (_, item) = menu.iter().find(|(t, _)| *t == entry).unwrap_or_else(|| panic!("{entry} absent du menu : {menu:?}"));
    // L'entrée de copie vient en tête, avant « Ouvrir dans un nouvel onglet ».
    let open = menu.iter().find(|(t, _)| t == "Ouvrir dans un nouvel onglet").expect("menu de l'élément").1;
    assert!(item.y < open.y, "{item:?} / {open:?}");
    // Cliquer l'entrée copie le texte de la cellule.
    let item = *item;
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(item)]);
    let out = frame(&mut tab, &mut sh, click(item, egui::PointerButton::Primary));
    let copied: Vec<&String> = out.platform_output.commands.iter().filter_map(|c| if let egui::OutputCommand::CopyText(t) = c { Some(t) } else { None }).collect();
    assert_eq!(copied, vec![&size]);
    // Le nom, tronqué à l'écran : copié en entier.
    let out = frame(&mut tab, &mut sh, Vec::new());
    let name_pos = texts(&out).iter().find(|(t, _)| t.starts_with("rapport final")).map(|x| x.1).expect("nom dessiné");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(name_pos)]);
    frame(&mut tab, &mut sh, click(name_pos, egui::PointerButton::Secondary));
    frame(&mut tab, &mut sh, Vec::new());
    assert_eq!(tab.menu_cell.as_ref().map(|m| m.text.as_str()), Some(long.as_str()));
    let key = (0, id);
    assert_eq!(cell_text(&sh, &ev.volumes[0], key, ev.volumes[0].node(id), &sh.ident(key), &sh.meta(key), Col::Name, None), long);
    // Cellule vide (taille d'un dossier) : texte vide, l'entrée est grisée.
    let dir = (0, ev.volumes[0].catalog.children(ROOT).iter().copied().find(|&c| ev.volumes[0].node(c).is_dir).unwrap());
    assert_eq!(cell_text(&sh, &ev.volumes[0], dir, ev.volumes[0].node(dir.1), &sh.ident(dir), &sh.meta(dir), Col::Size, None), "");
    assert_eq!(cell_text(&sh, &ev.volumes[0], dir, ev.volumes[0].node(dir.1), &sh.ident(dir), &sh.meta(dir), Col::Type, None), "Dossier");
}

/// « Inclure les sous-dossiers » : les dossiers restent listés, à toute
/// profondeur, comme les fichiers ; une recherche par nom les trouve. Un
/// filtre propre aux fichiers (taille) les écarte toujours.
#[test]
fn sous_dossiers_inclus_gardent_les_dossiers() {
    let mut cat = Catalog::new();
    let projets = cat.add(Node::dir(ROOT, "Projets", Status::Allocated));
    let archives = cat.add(Node::dir(projets, "Archives 2023", Status::Allocated));
    let fichier = |cat: &mut Catalog, parent: u32, name: &str| {
        let mut n = Node::dir(parent, name, Status::Allocated);
        n.is_dir = false;
        n.size = 100;
        cat.add(n)
    };
    let rapport = fichier(&mut cat, archives, "rapport.txt");
    let note = fichier(&mut cat, ROOT, "note archives.txt");
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let sh = Shared::for_tests(ev, &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let sorted = |tab: &Tab| {
        let mut v: Vec<u32> = tab.items.iter().map(|k| k.1).collect();
        v.sort_unstable();
        v
    };
    let want = |ids: &[u32]| {
        let mut v = ids.to_vec();
        v.sort_unstable();
        v
    };
    // Sans la case : le dossier et son contenu direct.
    tab.rebuild(&sh);
    assert_eq!(sorted(&tab), want(&[projets, note]));
    // Avec la case : dossiers et fichiers, à toute profondeur.
    tab.recursive = true;
    tab.rebuild(&sh);
    assert_eq!(sorted(&tab), want(&[projets, archives, rapport, note]));
    // Une recherche par nom trouve le sous-dossier, comme un fichier.
    tab.filter.text = "archives".into();
    tab.rebuild(&sh);
    assert_eq!(sorted(&tab), want(&[archives, note]));
    // Le même résultat sans la case : la recherche descend d'elle-même.
    tab.recursive = false;
    tab.rebuild(&sh);
    assert_eq!(sorted(&tab), want(&[archives, note]));
    // Un filtre propre aux fichiers : les dossiers sont écartés.
    tab.recursive = true;
    tab.filter.text.clear();
    tab.filter.size_max.on = true;
    tab.rebuild(&sh);
    assert_eq!(sorted(&tab), want(&[rapport, note]));
}

/// Un dossier se balise : clic droit sur sa ligne, « Baliser », « Nouvelle
/// balise… » vise le dossier lui-même. Dans une sélection qui mêle dossiers
/// et fichiers, les balises visent tout, les exports les seuls fichiers.
#[test]
fn baliser_un_dossier() {
    let mut cat = Catalog::new();
    let mut f = Node::dir(ROOT, "lettre.txt", Status::Allocated);
    f.is_dir = false;
    f.size = 10;
    let file = cat.add(f);
    let dir = cat.add(Node::dir(ROOT, "Pièces", Status::Allocated));
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev, &ctx);
    sh.tag_names.insert("à verser".into());
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 600.0));
    let mut t = 1.0;
    let mut frame = |tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>| {
        t += 0.5;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(screen), events, ..Default::default() };
        ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        })
    };
    let texts = |out: &egui::FullOutput| -> Vec<(String, egui::Pos2)> {
        out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some((t.galley.text().to_string(), t.visual_bounding_rect().center())) } else { None }).collect()
    };
    let at = |out: &egui::FullOutput, what: &str| {
        let shown = texts(out);
        shown.iter().find(|(t, _)| t == what).map(|x| x.1).unwrap_or_else(|| panic!("« {what} » non dessiné : {shown:?}"))
    };
    let click = |pos: egui::Pos2, button: egui::PointerButton| {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button, pressed: true, modifiers: egui::Modifiers::NONE },
            egui::Event::PointerButton { pos, button, pressed: false, modifiers: egui::Modifiers::NONE },
        ]
    };
    frame(&mut tab, &mut sh, Vec::new());
    let out = frame(&mut tab, &mut sh, Vec::new());
    let pos = at(&out, "Pièces");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(pos)]);
    frame(&mut tab, &mut sh, click(pos, egui::PointerButton::Secondary));
    let out = frame(&mut tab, &mut sh, Vec::new());
    // Le menu d'un dossier propose de le baliser, pas de calculer ses empreintes.
    let menu: Vec<String> = texts(&out).into_iter().map(|x| x.0).collect();
    assert!(!menu.iter().any(|m| m == "Calculer les empreintes"), "{menu:?}");
    let baliser = at(&out, "Baliser");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(baliser)]);
    let mut out = frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(baliser)]);
    for _ in 0..4 {
        if texts(&out).iter().any(|x| x.0 == "Nouvelle balise…") {
            break;
        }
        out = frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(baliser)]);
    }
    // Les balises existantes sont proposées aussi.
    assert!(texts(&out).iter().any(|x| x.0.starts_with("à verser")), "{:?}", texts(&out));
    let nouvelle = at(&out, "Nouvelle balise…");
    // Le pointeur glisse vers le sous-menu, puis clique.
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(egui::pos2(nouvelle.x, baliser.y)), egui::Event::PointerMoved(nouvelle)]);
    frame(&mut tab, &mut sh, click(nouvelle, egui::PointerButton::Primary));
    let tagged: Vec<Vec<Key>> = sh.actions.iter().filter_map(|a| if let Action::Tag(k) = a { Some(k.clone()) } else { None }).collect();
    assert_eq!(tagged, vec![vec![(0, dir)]]);
    // Sélection mêlée : les balises et les exports visent le dossier et le
    // fichier, les traitements propres aux fichiers (empreintes, entropie) le fichier.
    tab.choisir(vec![(0, file), (0, dir)]);
    assert_eq!(tab.selected_items(), vec![(0, file), (0, dir)]);
    assert_eq!(tab.selected_files(&sh), vec![(0, file)]);
    // Balisé, le dossier est retenu par le filtre de sa balise, sous-dossiers inclus.
    sh.tags.insert((0, dir), ["à verser".into()].into());
    tab.recursive = true;
    tab.filter.set_balise("à verser", Coche::Oui);
    tab.rebuild(&sh);
    assert_eq!(tab.items, vec![(0, dir)]);
    assert_eq!(crate::balises::menu_title(1), "Baliser");
    assert_eq!(crate::balises::menu_title(3), "Baliser (3 éléments)");
}

/// Clic droit sur un dossier : « Exporter… » ouvre la fenêtre de l'export
/// sur ce dossier (avec son contenu), « Exporter la liste des éléments
/// sélectionnés… » aussi ; pas d'« Exporter avec les objets enfants… »,
/// réservé aux conteneurs. Sur une sélection mêlée, les deux éléments.
#[test]
fn exporter_un_dossier_du_clic_droit() {
    let mut cat = Catalog::new();
    let mut f = Node::dir(ROOT, "lettre.txt", Status::Allocated);
    f.is_dir = false;
    f.size = 10;
    let file = cat.add(f);
    let dir = cat.add(Node::dir(ROOT, "Pièces", Status::Allocated));
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev, &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 600.0));
    let mut t = 1.0;
    let mut frame = |tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>| {
        t += 0.5;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(screen), events, ..Default::default() };
        ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, sh));
        })
    };
    let texts = |out: &egui::FullOutput| -> Vec<(String, egui::Pos2)> {
        out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some((t.galley.text().to_string(), t.visual_bounding_rect().center())) } else { None }).collect()
    };
    let at = |out: &egui::FullOutput, what: &str| {
        let shown = texts(out);
        shown.iter().find(|(t, _)| t == what).map(|x| x.1).unwrap_or_else(|| panic!("« {what} » non dessiné : {shown:?}"))
    };
    let click = |pos: egui::Pos2, button: egui::PointerButton| {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button, pressed: true, modifiers: egui::Modifiers::NONE },
            egui::Event::PointerButton { pos, button, pressed: false, modifiers: egui::Modifiers::NONE },
        ]
    };
    let exports = |sh: &Shared| -> Vec<(Vec<Key>, bool)> {
        sh.actions.iter().filter_map(|a| if let Action::Export { items, enfants } = a { Some((items.clone(), *enfants)) } else { None }).collect()
    };
    frame(&mut tab, &mut sh, Vec::new());
    let out = frame(&mut tab, &mut sh, Vec::new());
    let pos = at(&out, "Pièces");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(pos)]);
    frame(&mut tab, &mut sh, click(pos, egui::PointerButton::Secondary));
    let out = frame(&mut tab, &mut sh, Vec::new());
    let menu: Vec<String> = texts(&out).into_iter().map(|x| x.0).collect();
    assert!(menu.iter().any(|m| m == "Exporter la liste des éléments sélectionnés…"), "{menu:?}");
    assert!(!menu.iter().any(|m| m == "Exporter avec les objets enfants…" || m.starts_with("Exporter le dossier")), "{menu:?}");
    let exporter = at(&out, "Exporter…");
    frame(&mut tab, &mut sh, click(exporter, egui::PointerButton::Primary));
    assert_eq!(exports(&sh), vec![(vec![(0, dir)], false)]);
    // Sélection mêlée, clic droit sur le fichier : « Exporter (2 éléments)… », les deux.
    sh.actions.clear();
    tab.choisir(vec![(0, file), (0, dir)]);
    let out = frame(&mut tab, &mut sh, Vec::new());
    let pos = at(&out, "lettre.txt");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(pos)]);
    frame(&mut tab, &mut sh, click(pos, egui::PointerButton::Secondary));
    let out = frame(&mut tab, &mut sh, Vec::new());
    let liste = at(&out, "Exporter la liste des éléments sélectionnés (2 éléments)…");
    let exporter = at(&out, "Exporter (2 éléments)…");
    frame(&mut tab, &mut sh, click(exporter, egui::PointerButton::Primary));
    let mut vus = exports(&sh);
    for v in &mut vus {
        v.0.sort_unstable();
    }
    let mut attendu = vec![(0u16, file), (0, dir)];
    attendu.sort_unstable();
    assert_eq!(vus, vec![(attendu, false)]);
    assert!(liste.y > exporter.y, "la liste vient après l'export");
}

/// Mesures, en compilation optimisée :
/// `cargo test --release -p oexplore mesures_grande_liste -- --ignored --nocapture`.
#[test]
#[ignore]
fn mesures_grande_liste() {
    let ev = big_evidence(400, 1000);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev.clone(), &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    for sort in [Col::Name, Col::Size, Col::Type] {
        tab.sort = sort;
        let t = std::time::Instant::now();
        tab.rebuild(&sh);
        eprintln!("rebuild ({sort:?}) de {} éléments : {:?}", tab.items.len(), t.elapsed());
    }
    tab.sort = Col::Name;
    tab.filter.set_cat(Category::Image, Coche::Oui);
    let t = std::time::Instant::now();
    tab.rebuild(&sh);
    eprintln!("rebuild filtré (images) : {} éléments, {:?}", tab.items.len(), t.elapsed());
    tab.filter.clear(Section::Col(Col::Type));
    tab.rebuild(&sh);
    let input = || egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0))), ..Default::default() };
    for i in 0..3 {
        let t = std::time::Instant::now();
        let _ = ctx.run(input(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, &mut sh));
        });
        eprintln!("image {i} de l'onglet : {:?}", t.elapsed());
    }
    // Pendant un traitement : de nouveaux résultats, que la liste ne regarde pas.
    sh.meta_version += 1;
    let at = |t: f64| egui::RawInput { time: Some(t), screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0))), ..Default::default() };
    let t = std::time::Instant::now();
    let _ = ctx.run(at(100.0), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| tab.ui(ui, &mut sh));
    });
    eprintln!("image pendant un traitement, liste qui n'en dépend pas : {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let images = (0..ev.volumes[0].catalog.nodes.len() as u32).filter(|&id| sh.ident((0, id)).category == Category::Image).count();
    eprintln!("type de chaque fichier d'après son nom ({images} images) : {:?}", t.elapsed());
    // Le journal tel qu'il est dessiné : 3 000 lignes.
    let lines: Vec<(i64, String)> = (0..3000).map(|i| (1_700_000_000 + i, format!("Ligne {i} du journal : identification des types par signature, {i} fichier(s) examiné(s)."))).collect();
    let mut journal = crate::journal::JournalView::default();
    for i in 0..6 {
        let t = std::time::Instant::now();
        let _ = ctx.run(at(200.0 + i as f64), |ctx| {
            egui::TopBottomPanel::bottom("journal").default_height(140.0).show(ctx, |ui| journal.show(ui, &lines, Color32::GRAY, &crate::dates::Horloge::default()));
        });
        eprintln!("image du journal de 3 000 lignes ({i}) : {:?}", t.elapsed());
    }
    let t = std::time::Instant::now();
    let files = tab.fichiers_onglet(&sh);
    eprintln!("fichiers_onglet : {} fichiers, {:?}", files.len(), t.elapsed());
    let t = std::time::Instant::now();
    let all = crate::jobs::all_files(&ev);
    eprintln!("all_files : {} fichiers, {:?}", all.len(), t.elapsed());
}

fn at(y: i64, m: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    catalog::days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s
}

#[test]
fn dates_saisies() {
    let parse_date = |t: &str, end: bool| parse_date(t, end, OrdreDate::AnneeMoisJour);
    assert_eq!(parse_date("", false), Ok(None));
    assert_eq!(parse_date("  ", true), Ok(None));
    assert_eq!(parse_date("2024", false), Ok(Some(at(2024, 1, 1, 0, 0, 0))));
    assert_eq!(parse_date("2024", true), Ok(Some(at(2024, 12, 31, 23, 59, 59))));
    assert_eq!(parse_date("2024-02", true), Ok(Some(at(2024, 2, 29, 23, 59, 59))));
    assert_eq!(parse_date("2023-02", true), Ok(Some(at(2023, 2, 28, 23, 59, 59))));
    assert_eq!(parse_date("2024-03-15", false), Ok(Some(at(2024, 3, 15, 0, 0, 0))));
    assert_eq!(parse_date("2024/03/15", true), Ok(Some(at(2024, 3, 15, 23, 59, 59))));
    assert_eq!(parse_date("2024-03-15 14:30", false), Ok(Some(at(2024, 3, 15, 14, 30, 0))));
    assert_eq!(parse_date("2024-03-15T14:30", true), Ok(Some(at(2024, 3, 15, 14, 30, 59))));
    assert_eq!(parse_date("2024-03-15 14", true), Ok(Some(at(2024, 3, 15, 14, 59, 59))));
    assert_eq!(parse_date("2024-03-15 14:30:07", true), Ok(Some(at(2024, 3, 15, 14, 30, 7))));
    for bad in ["24", "2024-13", "2024-02-30", "2024-03-15 24:00", "2024-03 10:00", "hier", "2024-03-15 1:2:3:4", "2024--01", "15/03/2024"] {
        assert_eq!(parse_date(bad, false), Err(()), "{bad}");
    }
}

/// Le format des dates met le jour en tête : le filtre se saisit de même,
/// l'année en tête se lit toujours.
#[test]
fn dates_saisies_dans_l_ordre_du_format() {
    use OrdreDate::{JourMoisAnnee as Jma, MoisJourAnnee as Mja};
    assert_eq!(parse_date("15/03/2024", false, Jma), Ok(Some(at(2024, 3, 15, 0, 0, 0))));
    assert_eq!(parse_date("15:03:2024 14:30", true, Jma), Ok(Some(at(2024, 3, 15, 14, 30, 59))));
    assert_eq!(parse_date("15.03.2024", true, Jma), Ok(Some(at(2024, 3, 15, 23, 59, 59))));
    assert_eq!(parse_date("02/2024", true, Jma), Ok(Some(at(2024, 2, 29, 23, 59, 59))));
    assert_eq!(parse_date("2024", true, Jma), Ok(Some(at(2024, 12, 31, 23, 59, 59))));
    assert_eq!(parse_date("2024-03-15", false, Jma), Ok(Some(at(2024, 3, 15, 0, 0, 0))));
    assert_eq!(parse_date("03/15/2024", false, Mja), Ok(Some(at(2024, 3, 15, 0, 0, 0))));
    for (bad, ordre) in [("03/15/2024", Jma), ("15/03/2024", Mja), ("31/02/2024", Jma), ("15/03/24", Jma), ("03/2024 10:00", Jma), ("15/03", Jma)] {
        assert_eq!(parse_date(bad, false, ordre), Err(()), "{bad}");
    }
    // Exemples montrés sous le filtre, lisibles par lui.
    for motif in ["JJ/MM/AAAA HH:MM:SS", "MM.JJ.AAAA HH:MM:SS", "JJ:MM:AAAA HH:MM:SS", "JJ MM AAAA HH:MM:SS", "AAAA/MM/JJ HH:MM:SS", "MM/AAAA/JJ HH:MM:SS", "AAAA-MM-JJ HH:MM:SS"] {
        let f = FormatDate::lire(motif).unwrap();
        let (du, au, exemples, mois) = exemples_dates(&f);
        for e in [du.as_str(), au.as_str(), mois.as_str()].into_iter().chain(exemples.split(", ")) {
            assert!(parse_date(e, false, f.ordre_date()).is_ok_and(|d| d.is_some()), "{motif} : {e}");
        }
    }
    assert_eq!(exemples_dates(&FormatDate::lire("JJ/MM/AAAA HH:MM:SS").unwrap()).0, "01/01/2024");
}

#[test]
fn bornes_de_dates() {
    use oexplore_engine::catalog::TimeBasis::{Local, Utc};
    let r = DateRange { from: "2024-03".into(), to: "2024-03".into() };
    let utc = crate::dates::Horloge::default();
    let b = r.bounds(&utc);
    assert!(DateRange::accepts_date(b, Some(at(2024, 3, 1, 0, 0, 0)), Utc));
    assert!(DateRange::accepts_date(b, Some(at(2024, 3, 31, 23, 59, 59)), Utc));
    assert!(!DateRange::accepts_date(b, Some(at(2024, 4, 1, 0, 0, 0)), Utc));
    assert!(!DateRange::accepts_date(b, None, Utc));
    assert!(DateRange::accepts_date(DateRange::default().bounds(&utc), None, Utc));
    // À l'heure de Paris (UTC+1 en mars) : pour une date UTC, le mois commence à 23:00 UTC la veille…
    let paris = crate::dates::Horloge::new(Some(&crate::dates::Fuseau::Iana("Europe/Paris".into())));
    let b = r.bounds(&paris);
    assert!(DateRange::accepts_date(b, Some(at(2024, 2, 29, 23, 0, 0)), Utc));
    assert!(!DateRange::accepts_date(b, Some(at(2024, 2, 29, 22, 59, 59)), Utc));
    // … et finit le 31 mars à 23:59:59 à Paris, déjà à l'heure d'été (UTC+2), soit 21:59:59 UTC.
    assert!(DateRange::accepts_date(b, Some(at(2024, 3, 31, 21, 59, 59)), Utc));
    assert!(!DateRange::accepts_date(b, Some(at(2024, 3, 31, 22, 0, 0)), Utc));
    // Une heure locale (FAT), montrée telle qu'écrite, se compare aux bornes telles que saisies.
    assert!(DateRange::accepts_date(b, Some(at(2024, 3, 1, 0, 0, 0)), Local));
    assert!(!DateRange::accepts_date(b, Some(at(2024, 2, 29, 23, 30, 0)), Local));
    assert!(DateRange::accepts_date(b, Some(at(2024, 3, 31, 23, 59, 59)), Local));
}

#[test]
fn tailles() {
    let b = SizeBound { on: true, value: 1.5, unit: SizeUnit::M };
    assert_eq!(b.bytes(), Some(1_572_864));
    assert_eq!(b.text(), "1,5 Mio");
    assert_eq!(SizeBound { on: true, value: 10.0, unit: SizeUnit::K }.text(), "10 Kio");
    assert_eq!(SizeBound { on: false, ..b }.bytes(), None);
}

#[test]
fn colonne_nouvelle_a_sa_place() {
    // Réglages enregistrés avant l'ajout de « Parenté », dans un ordre personnel.
    let old = Columns {
        order: vec![(Col::Name, true), (Col::Status, true), (Col::Size, false), (Col::Type, true), (Col::Created, true), (Col::Modified, true), (Col::Entropy, true), (Col::Hash, true), (Col::Details, true)],
        widths: vec![(Col::Size, 99.0)],
    };
    let fixed = old.repaired();
    let names: Vec<Col> = fixed.order.iter().map(|e| e.0).collect();
    // Le numéro, première colonne par défaut, en tête ; les autres, insérées juste après leur
    // voisine de gauche par défaut (« État », puis « Intégrité »). Toutes affichées.
    assert_eq!(&names[..5], &[Col::Rank, Col::Name, Col::Status, Col::Integrity, Col::Kinship]);
    assert!(fixed.order[0].1 && fixed.order[3].1 && fixed.order[4].1);
    assert_eq!(names.len(), Col::ALL.len());
    // « Emplacement », devenu une colonne à part : juste avant « Particularités », affichée.
    assert_eq!(&names[names.len() - 2..], &[Col::Place, Col::Details]);
    assert!(fixed.order[names.len() - 2].1);
    assert_eq!(fixed.width(Col::Size), Some(99.0));
}

#[test]
fn parente() {
    let mut cat = Catalog::new();
    let file = |parent: u32, name: &str, flags: u32| {
        let mut n = Node::dir(parent, name, Status::Allocated);
        n.is_dir = false;
        n.flags = flags;
        n
    };
    let dossier = cat.add(Node::dir(ROOT, "docs", Status::Allocated));
    let simple = cat.add(file(dossier, "note.txt", 0));
    let archive = cat.add(file(ROOT, "lot.zip", 0));
    let mut rep = Node::dir(archive, "a", Status::Virtual);
    rep.flags = catalog::F_EMBEDDED;
    let rep = cat.add(rep);
    let enfant = cat.add(file(rep, "b.txt", catalog::F_EMBEDDED));
    let imbrique = cat.add(file(archive, "in.zip", catalog::F_EMBEDDED));
    let profond = cat.add(file(imbrique, "c.txt", catalog::F_EMBEDDED));
    let pas_extraite = cat.add(file(ROOT, "autre.zip", 0));
    cat.finish();
    for (id, kin) in [
        (dossier, Kin::Unrelated),
        (simple, Kin::Unrelated),
        (archive, Kin::Parent),
        (rep, Kin::Child),
        (enfant, Kin::Child),
        (imbrique, Kin::Child),
        (profond, Kin::Child),
        (pas_extraite, Kin::Unrelated),
    ] {
        assert_eq!(Kin::of(&cat, id), kin, "{}", cat.path(id));
    }
    // Le conteneur imbriqué est noté enfant, et répond au filtre « Parent » comme au filtre « Enfant ».
    assert!(Kin::nested(&cat, imbrique) && !Kin::nested(&cat, archive) && !Kin::nested(&cat, enfant));
    assert_eq!(Kin::shown(&cat, imbrique), "Enfant · parent");
    assert!(Kin::Parent.holds(&cat, imbrique) && Kin::Child.holds(&cat, imbrique) && !Kin::Unrelated.holds(&cat, imbrique));
    assert!(Kin::Unrelated.holds(&cat, simple) && !Kin::Child.holds(&cat, simple));
}

/// Case « Dossiers » du filtre Type : cochée, seulement les dossiers (ceux
/// du dossier de l'onglet, ou tous avec « Inclure les sous-dossiers ») ;
/// « sauf », les seuls fichiers. Avec un type de fichier coché, il suffit
/// de l'un des deux ; elle se combine avec les autres filtres.
#[test]
fn filtre_dossier() {
    let mut cat = Catalog::new();
    let fichier = |parent: u32, name: &str| {
        let mut n = Node::dir(parent, name, Status::Allocated);
        n.is_dir = false;
        n.size = 10;
        n
    };
    let projets = cat.add(Node::dir(ROOT, "Projets", Status::Allocated));
    let archives = cat.add(Node::dir(projets, "Archives", Status::Allocated));
    let rapport = cat.add(fichier(archives, "rapport.pdf"));
    let note = cat.add(fichier(projets, "note.txt"));
    let lisez = cat.add(fichier(ROOT, "lisez_moi.txt"));
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev, &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let liste = |tab: &mut Tab, sh: &Shared| {
        tab.rebuild(sh);
        let mut v: Vec<u32> = tab.items.iter().map(|k| k.1).collect();
        v.sort_unstable();
        v
    };
    let tri = |mut v: Vec<u32>| {
        v.sort_unstable();
        v
    };
    assert_eq!(liste(&mut tab, &sh), tri(vec![projets, lisez]));
    tab.filter.dossiers = Coche::Oui;
    assert_eq!(liste(&mut tab, &sh), vec![projets]);
    assert_eq!(tab.active_filters(), 1);
    // Avec « Inclure les sous-dossiers » : tous les dossiers, à toute profondeur.
    tab.recursive = true;
    assert_eq!(liste(&mut tab, &sh), tri(vec![projets, archives]));
    tab.filter.dossiers = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![rapport, note, lisez]));
    // Avec une recherche par nom (« r ») : les dossiers trouvés, ou les seuls fichiers.
    tab.recursive = false;
    tab.filter.text = "r".into();
    assert_eq!(liste(&mut tab, &sh), vec![rapport]);
    assert_eq!(tab.active_filters(), 2);
    tab.filter.dossiers = Coche::Oui;
    assert_eq!(liste(&mut tab, &sh), tri(vec![projets, archives]));
    // Avec un filtre qui vaut pour les dossiers (balise) : le dossier balisé.
    tab.filter.text.clear();
    tab.recursive = true;
    sh.tags.insert((0, archives), ["à verser".into()].into());
    sh.tags.insert((0, note), ["à verser".into()].into());
    tab.filter.balise = Coche::Oui;
    assert_eq!(liste(&mut tab, &sh), vec![archives]);
    tab.filter.dossiers = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), vec![note]);
    // Dans le filtre Type, avec un type de fichier coché : il suffit de
    // l'un des deux, les dossiers et les documents.
    tab.filter.balise = Coche::Vide;
    tab.filter.dossiers = Coche::Oui;
    tab.filter.set_cat(Category::Document, Coche::Oui);
    assert_eq!(liste(&mut tab, &sh), tri(vec![projets, archives, rapport]));
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("Dossiers, Documents"));
    assert_eq!(tab.active_filters(), 1, "un seul filtre, Type");
    // « Dossiers » vide : le type de fichier coché écarte les dossiers.
    tab.filter.dossiers = Coche::Vide;
    assert_eq!(liste(&mut tab, &sh), vec![rapport]);
    // À « - » avec un type à « - » : tous les fichiers, sauf ceux-là.
    tab.filter.dossiers = Coche::Sauf;
    tab.filter.set_cat(Category::Document, Coche::Sauf);
    assert_eq!(liste(&mut tab, &sh), tri(vec![note, lisez]));
    assert_eq!(tab.filter.summary(Section::Col(Col::Type)).as_deref(), Some("sauf Dossiers, Documents"));
    tab.filter.set_cat(Category::Document, Coche::Vide);
    // Avec un filtre propre aux fichiers : cochée, rien ne peut convenir.
    tab.filter.dossiers = Coche::Oui;
    tab.filter.size_max.on = true;
    assert!(liste(&mut tab, &sh).is_empty());
    // « Effacer ce filtre » sur Type vide aussi « Dossiers ».
    tab.filter.clear(Section::Col(Col::Type));
    assert!(!tab.filter.is_active(Section::Col(Col::Type)) && tab.filter.dossiers.est_vide());
    assert_eq!(liste(&mut tab, &sh), tri(vec![rapport, note, lisez]));
}

/// Cases « sauf » dans la liste : tout sauf leurs éléments. Une case
/// cochée du même filtre s'ajoute (il suffit d'elle) ; une case « sauf »
/// d'un filtre propre aux fichiers laisse les dossiers dans la liste.
#[test]
fn cases_sauf_dans_la_liste() {
    use oexplore_engine::entropy::{EntropyResult, Verdict};
    let mut cat = Catalog::new();
    let fichier = |parent: u32, name: &str, status: Status, flags: u32, size: u64| {
        let mut n = Node::dir(parent, name, status);
        n.is_dir = false;
        n.flags = flags;
        n.size = size;
        n
    };
    let docs = cat.add(Node::dir(ROOT, "docs", Status::Allocated));
    let a = cat.add(fichier(docs, "a.txt", Status::Allocated, 0, 10));
    let b = cat.add(fichier(docs, "b.txt", Status::Deleted, 0, 10));
    let cache = cat.add(fichier(docs, "cache.txt", Status::Allocated, catalog::F_HIDDEN, 20));
    let vieux = cat.add(Node::dir(ROOT, "vieux", Status::Deleted));
    let lot = cat.add(fichier(ROOT, "lot.zip", Status::Allocated, 0, 30));
    let x = cat.add(fichier(lot, "x.txt", Status::Virtual, catalog::F_EMBEDDED, 5));
    cat.finish();
    let ev = evidence_of(cat);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev, &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    tab.recursive = true;
    let liste = |tab: &mut Tab, sh: &Shared| {
        tab.rebuild(sh);
        let mut v: Vec<u32> = tab.items.iter().map(|k| k.1).collect();
        v.sort_unstable();
        v
    };
    let tri = |mut v: Vec<u32>| {
        v.sort_unstable();
        v
    };
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, a, b, cache, vieux, lot, x]));
    // État : sauf « Effacé », le fichier et le dossier effacés écartés.
    tab.filter.status[1] = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, a, cache, lot, x]));
    // « Référencé » cochée en plus : il suffit d'elle, l'objet enfant (virtuel) sort aussi.
    tab.filter.status[0] = Coche::Oui;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, a, cache, lot]));
    tab.filter.clear(Section::Col(Col::Status));
    // Particularités : sauf « Caché ».
    tab.filter.flags[0] = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, a, b, vieux, lot, x]));
    tab.filter.clear(Section::Col(Col::Details));
    // Parenté : sauf « Enfant » ; sauf « Aucune », les parents et enfants seulement.
    tab.filter.kin[2] = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, a, b, cache, vieux, lot]));
    tab.filter.kin = [Coche::Sauf, Coche::Vide, Coche::Vide];
    tab.recursive = false;
    assert_eq!(liste(&mut tab, &sh), tri(vec![lot, x]), "la liste descend dans le conteneur");
    tab.recursive = true;
    tab.filter.clear(Section::Col(Col::Kinship));
    // Entropie : « Chiffrés » à « - », les dossiers restent.
    let mesure = |verdict| EntropyResult { entropy: 7.99, chi2: 250.0, sampled: 4096, verdict, container: false };
    sh.resultat_pour_essai((0, a), Some(mesure(Verdict::EncryptedProbable)), None);
    sh.resultat_pour_essai((0, b), Some(mesure(Verdict::Low)), None);
    tab.filter.encrypted = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, b, cache, vieux, lot, x]));
    // « Pas encore mesurée » à « - » aussi : les fichiers mesurés, moins les chiffrés.
    tab.filter.unmeasured = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, b, vieux]));
    // Une case cochée, elle, ne garde que des fichiers.
    tab.filter.encrypted = Coche::Oui;
    tab.filter.unmeasured = Coche::Vide;
    assert_eq!(liste(&mut tab, &sh), vec![a]);
    tab.filter.clear(Section::Col(Col::Entropy));
    // Doublons : a et cache ont le même SHA-256 ; b n'a que le même MD5 (collision).
    let h = |sha256: &str| oexplore_engine::hash::Hashes { md5: "aaaa1111".into(), sha1: String::new(), sha256: sha256.into(), missing: 0 };
    sh.resultat_pour_essai((0, a), None, Some(h("1111")));
    sh.resultat_pour_essai((0, cache), None, Some(h("1111")));
    sh.resultat_pour_essai((0, b), None, Some(h("2222")));
    tab.filter.duplicates = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![docs, b, vieux, lot, x]));
    tab.filter.duplicates = Coche::Oui;
    assert_eq!(liste(&mut tab, &sh), tri(vec![a, cache]));
    tab.filter.clear(Section::Col(Col::Hash));
    // Des cases « sauf » de plusieurs filtres se cumulent.
    tab.filter.status[1] = Coche::Sauf;
    tab.filter.flags[0] = Coche::Sauf;
    tab.filter.dossiers = Coche::Sauf;
    assert_eq!(liste(&mut tab, &sh), tri(vec![a, lot, x]));
    assert_eq!(tab.active_filters(), 3);
}

/// La case à trois états, dessinée dans le panneau des filtres (« Dossiers »,
/// première case du filtre Type) : un clic la coche, un deuxième met « - »
/// (un trait dans la case), un troisième la vide ; le clic droit met « - »,
/// puis la vide. Le filtre suit, et son en-tête dit ce qu'il retient.
#[test]
fn case_a_trois_etats_dans_le_panneau() {
    let ev = big_evidence(1, 4);
    let ctx = egui::Context::default();
    let mut sh = Shared::for_tests(ev, &ctx);
    let mut tab = Tab::new(1, Target::Dir(0, ROOT));
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(320.0, 900.0));
    let mut t = 1.0;
    let mut frame = |tab: &mut Tab, sh: &mut Shared, events: Vec<egui::Event>| {
        t += 0.5;
        let input = egui::RawInput { time: Some(t), screen_rect: Some(screen), events, ..Default::default() };
        ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| tab.filters_ui(ui, sh));
        })
    };
    let texts = |out: &egui::FullOutput| -> Vec<(String, egui::Pos2)> {
        out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some((t.galley.text().to_string(), t.visual_bounding_rect().center())) } else { None }).collect()
    };
    let at = |out: &egui::FullOutput, what: &str| {
        let shown = texts(out);
        shown.iter().find(|(t, _)| t == what).map(|x| x.1).unwrap_or_else(|| panic!("« {what} » non dessiné : {shown:?}"))
    };
    let click = |pos: egui::Pos2, button: egui::PointerButton| {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button, pressed: true, modifiers: egui::Modifiers::NONE },
            egui::Event::PointerButton { pos, button, pressed: false, modifiers: egui::Modifiers::NONE },
        ]
    };
    // Trait horizontal dessiné à gauche du libellé, à sa hauteur : la case à « - ».
    let trait_a_gauche = |out: &egui::FullOutput, libelle: egui::Pos2| {
        out.shapes.iter().any(|c| match &c.shape {
            egui::Shape::LineSegment { points, .. } => points[0].y == points[1].y && points[1].x < libelle.x && (points[0].y - libelle.y).abs() < 6.0,
            _ => false,
        })
    };
    frame(&mut tab, &mut sh, Vec::new());
    let out = frame(&mut tab, &mut sh, Vec::new());
    assert!(texts(&out).iter().any(|x| x.0 == cases_aide()), "le panneau dit ce que font les cases");
    // Pas de filtre « Dossier » à part : c'est la première case du filtre
    // Type, qui se déroule d'un clic sur son nom.
    assert!(!texts(&out).iter().any(|x| x.0 == "Dossier"), "plus de filtre « Dossier »");
    let titre = at(&out, "Type (signature)");
    frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(titre)]);
    frame(&mut tab, &mut sh, click(titre, egui::PointerButton::Primary));
    let out = frame(&mut tab, &mut sh, Vec::new());
    let case = at(&out, "Dossiers");
    assert!(!trait_a_gauche(&out, case));
    // Sous le nom du filtre, avant toutes les catégories.
    assert!(case.y > titre.y);
    for c in Category::ALL {
        assert!(at(&out, c.label()).y > case.y, "« Dossiers » avant « {} »", c.label());
    }
    let mut vus = Vec::new();
    for button in [egui::PointerButton::Primary, egui::PointerButton::Primary, egui::PointerButton::Primary, egui::PointerButton::Secondary, egui::PointerButton::Secondary] {
        tab.dirty = false;
        frame(&mut tab, &mut sh, vec![egui::Event::PointerMoved(case)]);
        frame(&mut tab, &mut sh, click(case, button));
        assert!(tab.dirty, "liste à refaire après {button:?}");
        let out = frame(&mut tab, &mut sh, Vec::new());
        // L'en-tête du filtre Type, à droite de son nom : ce qu'il retient.
        let dit = texts(&out).into_iter().find(|(t, p)| (t == "Dossiers" || t == "sauf Dossiers") && (p.y - titre.y).abs() < 6.0).map(|x| x.0);
        vus.push((tab.filter.dossiers, trait_a_gauche(&out, case), dit));
    }
    let dit = |s: &str| Some(s.to_string());
    assert_eq!(
        vus,
        vec![
            (Coche::Oui, false, dit("Dossiers")),
            (Coche::Sauf, true, dit("sauf Dossiers")),
            (Coche::Vide, false, None),
            (Coche::Sauf, true, dit("sauf Dossiers")),
            (Coche::Vide, false, None),
        ]
    );
    assert_eq!(tab.active_filters(), 0);
}

/// Au clavier : Tab donne le clavier à la case, Espace la fait passer à
/// l'état suivant, comme un clic.
#[test]
fn case_au_clavier() {
    let ctx = egui::Context::default();
    let mut etat = Coche::Vide;
    let mut changes = 0;
    let mut frame = |events: Vec<egui::Event>, etat: &mut Coche| {
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(300.0, 200.0))), events, ..Default::default() };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if ui.add(Case::new(etat, "Dossiers")).changed() {
                    changes += 1;
                }
            });
        });
    };
    let touche = |key: egui::Key| {
        vec![
            egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE },
            egui::Event::Key { key, physical_key: None, pressed: false, repeat: false, modifiers: egui::Modifiers::NONE },
        ]
    };
    frame(Vec::new(), &mut etat);
    frame(touche(egui::Key::Tab), &mut etat);
    frame(Vec::new(), &mut etat);
    let mut vus = Vec::new();
    for _ in 0..3 {
        frame(touche(egui::Key::Space), &mut etat);
        vus.push(etat);
    }
    assert_eq!(vus, vec![Coche::Oui, Coche::Sauf, Coche::Vide]);
    assert_eq!(changes, 3);
}

#[test]
fn filtres_actifs_et_remise_a_zero() {
    let mut f = Filter::default();
    let all: Vec<Section> = Section::all().collect();
    assert!(all.iter().all(|&s| !f.is_active(s) && f.summary(s).is_none()));
    // Dans le panneau : le contenu en tête, l'emplacement juste avant les
    // particularités ; pas de filtre « Dossier » à part, ni d'« Icônes et
    // logos » à part (une case du filtre Type, sous « Images »).
    let order = Section::ordered(&Columns::default());
    assert_eq!(order[0], Section::Contenu);
    let d = order.iter().position(|&s| s == Section::Col(Col::Details)).expect("particularités");
    assert!(order[d - 1] == Section::Place);
    assert!(all.iter().all(|s| order.contains(s)) && all.len() == order.len());
    assert!(!all.contains(&Section::Col(Col::Place)) && all.contains(&Section::Place));
    f.status[1] = Coche::Oui;
    f.flags[0] = Coche::Oui;
    f.size_min.on = true;
    f.kin[1] = Coche::Oui;
    f.kin[2] = Coche::Oui;
    assert!(f.by_kin());
    assert_eq!(f.summary(Section::Col(Col::Kinship)).as_deref(), Some("Parent, Enfant"));
    assert_eq!(f.summary(Section::Col(Col::Status)).as_deref(), Some("Effacé"));
    assert_eq!(f.summary(Section::Col(Col::Details)).as_deref(), Some("caché"));
    // Des cases « sauf » : dites après les cochées.
    f.status[4] = Coche::Sauf;
    assert_eq!(f.summary(Section::Col(Col::Status)).as_deref(), Some("Effacé ; sauf Virtuel"));
    f.status[1] = Coche::Vide;
    assert_eq!(f.summary(Section::Col(Col::Status)).as_deref(), Some("sauf Virtuel"));
    f.mismatch = Coche::Sauf;
    f.flags[1] = Coche::Sauf;
    assert_eq!(f.summary(Section::Col(Col::Details)).as_deref(), Some("caché ; sauf 2 particularités"));
    f.flags[1] = Coche::Vide;
    assert_eq!(f.summary(Section::Col(Col::Details)).as_deref(), Some("caché ; sauf extension incohérente"));
    f.mismatch = Coche::Vide;
    f.kin = [Coche::Sauf, Coche::Vide, Coche::Vide];
    assert!(f.by_kin(), "sauf « Aucune » : parents et enfants, la liste descend");
    f.kin = [Coche::Vide, Coche::Sauf, Coche::Sauf];
    assert!(!f.by_kin());
    assert_eq!(f.summary(Section::Col(Col::Kinship)).as_deref(), Some("sauf Parent, Enfant"));
    f.encrypted = Coche::Sauf;
    f.verdicts[0] = Coche::Oui;
    assert_eq!(f.summary(Section::Col(Col::Entropy)).as_deref(), Some("faible ; sauf chiffrés"));
    f.duplicates = Coche::Sauf;
    assert_eq!(f.summary(Section::Col(Col::Hash)).as_deref(), Some("sauf doublons"));
    f.flagged = Coche::Sauf;
    assert_eq!(f.summary(Section::Col(Col::Known)).as_deref(), Some("sauf à signaler"));
    f.dossiers = Coche::Oui;
    assert_eq!(f.summary(Section::Col(Col::Type)).as_deref(), Some("Dossiers"));
    f.dossiers = Coche::Sauf;
    assert_eq!(f.summary(Section::Col(Col::Type)).as_deref(), Some("sauf Dossiers"));
    assert_eq!(f.summary(Section::Col(Col::Size)).as_deref(), Some("≥ 1 Mio"));
    f.integrity = Integrity::Incomplete;
    assert_eq!(f.summary(Section::Col(Col::Integrity)).as_deref(), Some("incomplet"));
    // Emplacement et particularités : deux filtres distincts.
    f.place = " Dossier 0001 ".into();
    assert_eq!(f.summary(Section::Place).as_deref(), Some("« Dossier 0001 »"));
    assert_eq!(f.summary(Section::Col(Col::Details)).as_deref(), Some("caché"));
    f.clear(Section::Col(Col::Details));
    assert!(f.is_active(Section::Place) && !f.is_active(Section::Col(Col::Details)));
    f.flags[0] = Coche::Sauf;
    f.clear(Section::Place);
    assert!(!f.is_active(Section::Place) && f.is_active(Section::Col(Col::Details)));
    f.place = "x".into();
    for &s in &all {
        f.clear(s);
    }
    assert!(all.iter().all(|&s| !f.is_active(s)));
}

#[test]
fn filtre_integrite() {
    let c = |missing, truncated| Completeness { missing, truncated, estimated: false };
    let e = |missing| Completeness { missing, truncated: false, estimated: true };
    // Tout fichier est complet ou incomplet : aucun n'échappe aux deux choix.
    for (v, complete, text) in [
        (c(0, false), true, "Complet"),
        (c(988, false), false, "Incomplet · 988 octets manquants"),
        (c(1, false), false, "Incomplet · 1 octet manquant"),
        (c(3 << 20, true), false, "Incomplet · 3,0 Mio manquants, fin non retrouvée"),
        (c(0, true), false, "Incomplet · fin non retrouvée"),
        (e(0), false, "Non établie · fin estimée"),
        (e(512), false, "Incomplet · 512 octets manquants, fin estimée"),
    ] {
        assert!(Integrity::Ignored.accepts(v));
        assert_eq!(Integrity::Complete.accepts(v), complete, "{v:?}");
        assert_eq!(Integrity::Incomplete.accepts(v), !complete, "{v:?}");
        assert_eq!(integrity_text(v), text);
    }
}

/// Réglages de colonnes d'une version sans « Intégrité » : la colonne
/// apparaît après « État », affichée.
#[test]
fn colonne_integrite_ajoutee_aux_anciens_reglages() {
    let old = Columns { order: Col::ALL.iter().filter(|&&c| c != Col::Integrity).map(|&c| (c, true)).collect(), widths: Vec::new() }.repaired();
    let pos = |c| old.order.iter().position(|e| e.0 == c).unwrap();
    assert_eq!(pos(Col::Integrity), pos(Col::Status) + 1);
    assert!(old.order[pos(Col::Integrity)].1);
}

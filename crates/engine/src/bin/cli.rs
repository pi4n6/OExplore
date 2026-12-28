//! Outil en ligne de commande : sert surtout à valider le moteur sans interface.
//!
//!   oexplore-cli <image>                 résumé des volumes
//!   oexplore-cli <image> ls [N]          arborescence du volume N (1 par défaut)
//!   oexplore-cli <image> cat N <chemin>  contenu d'un fichier sur la sortie standard
//!   oexplore-cli <image> export N <chemin> <destination>   copie avec empreintes (jamais sur la preuve : code 2)
//!   oexplore-cli <image> grep N <texte>     recherche dans le contenu des fichiers
//!   oexplore-cli <image> entropy [N]     entropie et verdict de chaque fichier
//!   oexplore-cli <image> hash            empreintes de l'image entière, et vérification propre au format (AFF4)
//!   oexplore-cli <image> verifier        vérification propre au format seule (AFF4 : arbre d'empreintes)
//!   oexplore-cli <image> doc N <chemin>  texte et propriétés d'un document bureautique
//!   oexplore-cli <image> usn [N]         journal des modifications NTFS ($UsnJrnl:$J)
//!   oexplore-cli <image> os [N] [L]      analyse du système installé (Windows, Linux, macOS, Android, iOS),
//!                                       et des volumes sans système reconnu (leurs artefacts) :
//!                                       analyse N (toutes par défaut), L lignes par tableau (20)
//!   oexplore-cli devices                 disques et volumes du poste
//!   oexplore-cli --version               version du moteur et commit dont il est issu
//!
//! `<image>` peut aussi être un périphérique du poste (`/dev/sdb`,
//! `\\.\PhysicalDrive1`, `\\.\C:`), lu en direct, ou un dossier : le volume qui
//! le porte est alors lu sous le système de fichiers, et `ls` part de ce dossier.
//!
//! Les volumes sont numérotés dans l'ordre du résumé : un conteneur APFS en
//! compte un par volume, plus un pour le conteneur lui-même.
//!
//! `--logique` : le dossier est lu à travers le système (mode logique), ce qui
//! fonctionne sur un volume chiffré déverrouillé, sans fichiers effacés.
//!
//! `--enfants` : extrait d'abord les objets enfants de tous les conteneurs
//! (archives, documents, fichiers OLE, flux compressés, bases de données), à
//! toute profondeur ; ils apparaissent ensuite sous leur parent pour `ls`,
//! `cat`, `grep`… `--sans-documents` laisse les documents (bureautique, RTF,
//! PDF) fermés.
//!
//! `--mdp <secret>` (répétable) : mot de passe d'un utilisateur ou clé de
//! secours, essayé sur les volumes FileVault (APFS), ou phrase de passe d'un
//! volume LUKS. `--mdp -` le lit sur
//! l'entrée standard, pour qu'il n'apparaisse pas dans la liste des processus.

use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use oexplore_engine::catalog::{fmt_size, fmt_time, ROOT};
use oexplore_engine::{entropy, hash, open_evidence_with, search, sig};

/// Efface un secret avant de libérer sa mémoire : écritures volatiles, que le
/// compilateur ne peut pas supprimer comme inutiles.
fn wipe(s: String) {
    let mut bytes = s.into_bytes();
    for b in bytes.iter_mut() {
        // SAFETY : `b` est une référence valide et alignée sur un octet du tampon.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

const USAGE: &str = "\
usage : oexplore-cli [options] <image | périphérique | dossier> [commande]

commandes :
  (aucune)                          résumé des volumes
  ls [N]                            arborescence du volume N (1 par défaut)
  cat N <chemin>                    contenu d'un fichier sur la sortie standard
  export N <chemin> <destination>   copie avec empreintes (jamais sur la preuve)
  grep N <texte>                    recherche dans le contenu des fichiers
  entropy [N]                       entropie et verdict de chaque fichier
  hash                              empreintes de l'image, et vérification propre au format
  verifier                          vérification propre au format seule (AFF4)
  doc N <chemin>                    texte et propriétés d'un document bureautique
  usn [N]                           journal des modifications NTFS
  os [N] [L]                        analyse des systèmes installés

options :
  --logique            dossier lu à travers le système
  --enfants            extrait d'abord les objets enfants des conteneurs
  --sans-documents     avec --enfants : laisse les documents fermés
  --mdp <secret>       mot de passe d'un volume chiffré (« - » : lu sur l'entrée standard)

sans image :
  oexplore-cli devices              disques et volumes du poste
  oexplore-cli formats              formats reconnus par signature, en Markdown
  oexplore-cli --version | --help";

fn main() -> anyhow::Result<()> {
    let mut all: Vec<String> = std::env::args().collect();
    if all.iter().any(|a| a == "--version" || a == "-V") {
        println!("oexplore-cli {}", oexplore_engine::version());
        return Ok(());
    }
    if all.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let logical = all.iter().any(|a| a == "--logique");
    let children = all.iter().any(|a| a == "--enfants");
    let documents = !all.iter().any(|a| a == "--sans-documents");
    all.retain(|a| !matches!(a.as_str(), "--logique" | "--enfants" | "--sans-documents"));
    let mut secrets = Vec::new();
    while let Some(i) = all.iter().position(|a| a == "--mdp") {
        let Some(value) = all.get(i + 1).cloned() else {
            eprintln!("--mdp attend un mot de passe, une phrase de passe ou une clé de secours (« - » pour la lire sur l'entrée standard)");
            std::process::exit(2);
        };
        if value == "-" {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            secrets.push(line.trim_end_matches(['\r', '\n']).to_string());
            wipe(line);
        } else {
            secrets.push(value);
        }
        all.drain(i..i + 2);
    }
    let args = all;
    let Some(path) = args.get(1) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    // Liste des formats reconnus par signature (celle que publie SIGNATURES.md).
    if path == "formats" {
        print!("{}", sig::catalogue_markdown());
        return Ok(());
    }
    if path == "devices" {
        let all = oexplore_engine::device::with_tables(oexplore_engine::device::list());
        if all.is_empty() {
            println!("Aucun disque visible.");
        }
        for d in &all {
            let denied = if d.denied { format!("  [accès refusé : {}]", oexplore_engine::device::admin_hint()) } else { String::new() };
            let seule = if d.table_only.is_some() { "  [s'ouvre avec le disque entier]" } else { "" };
            println!("{}{}{seule}{denied}", if d.disk.is_some() { "    " } else { "" }, d.title());
        }
        return Ok(());
    }
    let opened = if logical { oexplore_engine::open_logical(Path::new(path), &|_, _, _| {}) } else { open_evidence_with(Path::new(path), &secrets, &|_, _, _| {}) };
    // Les secrets ne servent qu'au déverrouillage : effacés de la mémoire aussitôt.
    // (Passés en argument, ils restent dans la copie de la ligne de commande que
    // garde le système : préférer « --mdp - ».)
    secrets.into_iter().for_each(wipe);
    let mut ev = opened?;
    if children {
        let targets: Vec<(usize, u32)> = ev.volumes.iter().enumerate().flat_map(|(v, vol)| (1..vol.catalog.nodes.len() as u32).map(move |id| (v, id))).collect();
        let opts = oexplore_engine::container::Options { documents, ..Default::default() };
        let out = oexplore_engine::container::expand(&ev, &targets, &opts, &|_, _, _, _| None, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {});
        eprintln!("Objets enfants : {}.", out.report.summary());
        for p in &out.report.problems {
            eprintln!("  {p}");
        }
        if let Some(next) = out.ev {
            ev = next;
        }
    }
    let cmd = args.get(2).map(String::as_str).unwrap_or("info");
    let vol_arg = |i: usize| args.get(i).and_then(|s| s.parse::<usize>().ok()).unwrap_or(1).saturating_sub(1);

    match cmd {
        "info" => {
            println!("OExplore {}", oexplore_engine::version());
            println!("{} — {} — {} — {}", ev.path.display(), ev.format.label(), fmt_size(ev.source.len()), ev.scheme.label());
            for (k, v) in &ev.meta {
                println!("  {k} : {v}");
            }
            // Secteur, géométrie, type de support : ce que la preuve en dit.
            for (k, v) in ev.disk.rows(ev.source.len()) {
                println!("  {k} : {v}");
            }
            // Les anomalies de l'ouverture (`ev.warnings`) figurent déjà dans les
            // métadonnées, sous « Attention ».
            for h in &ev.stored_hashes {
                println!("  empreinte enregistrée {} : {}", h.algorithm, h.hex);
            }
            if let Some(e) = &ev.disk_encryption {
                println!("CHIFFREMENT DU DISQUE [{}] {}", e.kind.label(), e.summary);
            }
            for (n, v) in ev.volumes.iter().enumerate() {
                let deleted = v.catalog.nodes.iter().filter(|n| n.is_deleted()).count();
                println!(
                    "[{}] {} [{}] offset {} taille {} — {} éléments dont {} effacés — {} libres",
                    n + 1,
                    v.title(),
                    v.part_type,
                    v.offset,
                    fmt_size(v.len),
                    v.catalog.nodes.len() - 1,
                    deleted,
                    fmt_size(oexplore_engine::catalog::runs_len(&v.free_runs))
                );
                if let Some(e) = &v.encryption {
                    println!("  CHIFFREMENT [{}{}] {}", e.kind.label(), if e.certain { "" } else { ", présomption" }, e.summary);
                    for (k, val) in &e.details {
                        println!("    {k} : {val}");
                    }
                }
                if let Some(u) = &v.unlock {
                    println!("  VERROUILLÉ : {} Relancez avec --mdp <secret>.", u.prompt());
                }
                for (k, val) in &v.params {
                    println!("  {k} : {val}");
                }
                for n in &v.notes {
                    println!("  note : {n}");
                }
            }
            if let Some(f) = &ev.focus {
                let v = &ev.volumes[f.volume];
                println!("Dossier {} : volume {}, {}, {} élément(s) directs", f.path.display(), f.volume + 1, v.catalog.path(f.node), v.catalog.children(f.node).len());
            }
            if ev.source.read_errors() > 0 {
                println!("ATTENTION : {} secteur(s) illisible(s), remplacés par des zéros.", ev.source.read_errors());
            }
        }
        "ls" => {
            // Dossier ouvert en bas niveau : on part de lui, sauf volume demandé.
            let (vol, start) = match &ev.focus {
                Some(f) if args.get(3).is_none() => (f.volume, f.node),
                _ => (vol_arg(3), ROOT),
            };
            let v = ev.volumes.get(vol).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let mut all = Vec::new();
            v.catalog.descendants(start, &mut all);
            for id in all {
                let n = v.node(id);
                let ident = sig::identify_in(v, id).0;
                println!(
                    "{:8} {:>10} {:19} {:28} {}{}{}",
                    n.status.label(),
                    if n.is_dir { "<dossier>".into() } else { n.size.to_string() },
                    n.modified.map(fmt_time).unwrap_or_default(),
                    if n.is_dir { "" } else { ident.type_name() },
                    v.catalog.path(id),
                    if ident.mismatch { "  [extension incohérente]" } else { "" },
                    if n.flags != 0 { format!("  [drapeaux {:#x}]", n.flags) } else { String::new() },
                );
            }
        }
        "cat" => {
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let want = args.get(4).ok_or_else(|| anyhow::anyhow!("chemin manquant"))?;
            let id = (1..v.catalog.nodes.len() as u32).find(|&i| &v.catalog.path(i) == want).ok_or_else(|| anyhow::anyhow!("introuvable"))?;
            let data = v.read_head(id, usize::MAX)?;
            std::io::stdout().write_all(&data)?;
        }
        "export" => {
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let want = args.get(4).ok_or_else(|| anyhow::anyhow!("chemin manquant"))?;
            let dest = args.get(5).ok_or_else(|| anyhow::anyhow!("destination manquante"))?;
            let id = (1..v.catalog.nodes.len() as u32).find(|&i| &v.catalog.path(i) == want).ok_or_else(|| anyhow::anyhow!("introuvable"))?;
            // Jamais sur la preuve : ni sur l'un de ses fichiers, ni sur le support lu en direct.
            use oexplore_engine::garde::{check, Guarded, Verdict};
            match check(&Guarded::of(&ev), Path::new(dest)) {
                Verdict::Clear => {}
                Verdict::SameVolume => eprintln!("ATTENTION : {dest} est sur le volume du dossier examiné, hors de lui : le volume est touché."),
                Verdict::Unchecked(why) => eprintln!("ATTENTION : destination non vérifiée ({why})."),
                Verdict::Refused(why) => {
                    eprintln!("Destination refusée : {why}");
                    std::process::exit(2);
                }
            }
            let h = hash::export_node(v, id, Path::new(dest))?;
            println!("MD5 {}  SHA-256 {}", h.md5, h.sha256);
            if !h.complete() {
                eprintln!("ATTENTION : {} octet(s) illisible(s), remplacés par des zéros : copie et empreintes incomplètes.", h.missing);
                std::process::exit(3);
            }
        }
        "grep" => {
            // Recherche de texte (UTF-8 et UTF-16, casse ignorée) dans le contenu des fichiers.
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let text = args.get(4).ok_or_else(|| anyhow::anyhow!("motif manquant"))?;
            let q = search::Query { mode: search::Mode::Text, text: text.clone(), ignore_case: true, utf16: true };
            let re = search::compile(&q).map_err(|e| anyhow::anyhow!(e))?;
            for id in 1..v.catalog.nodes.len() as u32 {
                if v.node(id).is_dir || v.data_len(id) == 0 {
                    continue;
                }
                let src = oexplore_engine::catalog::NodeSource { volume: v.clone(), id };
                let (n, first) = search::count(&src, &re, 100_000, &AtomicBool::new(false))?;
                if n > 0 {
                    println!("{n:6} occurrence(s), première à {first:#x} : {}", v.catalog.path(id));
                }
            }
        }
        "entropy" => {
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            for id in 1..v.catalog.nodes.len() as u32 {
                let n = v.node(id);
                if n.is_dir || v.data_len(id) == 0 {
                    continue;
                }
                let (ident, err) = sig::identify_in(v, id);
                if let Some(e) = err {
                    return Err(e.into());
                }
                let r = entropy::analyze_node(v, id, &ident)?;
                let container = if r.container { "  [profil de conteneur VeraCrypt / TrueCrypt]" } else { "" };
                println!("{:5.3} χ²={:<10.0} {:28} {}{container}", r.entropy, r.chi2, r.verdict.label(), v.catalog.path(id));
            }
        }
        "doc" => {
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let want = args.get(4).ok_or_else(|| anyhow::anyhow!("chemin manquant"))?;
            let id = (1..v.catalog.nodes.len() as u32).find(|&i| &v.catalog.path(i) == want).ok_or_else(|| anyhow::anyhow!("introuvable"))?;
            let data = v.read_head(id, 256 << 20)?;
            let doc = oexplore_engine::office::open(&data, &v.node(id).ext()).map_err(|e| anyhow::anyhow!(e))?;
            println!("# {}", doc.kind);
            for (k, val) in &doc.props {
                println!("{k} : {val}");
            }
            for n in &doc.notes {
                println!("NOTE : {n}");
            }
            for p in &doc.parts {
                println!("\n== {}{} ==", p.title, if p.hidden { " (masquée)" } else { "" });
                for b in &p.blocks {
                    match b {
                        oexplore_engine::office::Block::Para { text, style } => println!("{style:?}\t{text}"),
                        oexplore_engine::office::Block::Table(rows) => {
                            for r in rows {
                                println!("| {} |", r.join(" | "));
                            }
                        }
                    }
                }
            }
        }
        "hash" | "verifier" => {
            let mut status = 0;
            // Vérification propre au format d'abord (AFF4 : arbre d'empreintes, fichiers,
            // segments) : elle ne relit que ce que le conteneur stocke.
            match &ev.verifier {
                Some(v) => {
                    println!("Vérification : {}", v.describe());
                    let checks = v.verify(&AtomicBool::new(false), &|_, _| {})?.unwrap_or_default();
                    let (mut ok, mut bad, mut skipped) = (0, 0, 0);
                    for c in &checks {
                        match c.outcome {
                            oexplore_engine::source::Outcome::Conforme => ok += 1,
                            oexplore_engine::source::Outcome::Differente => bad += 1,
                            oexplore_engine::source::Outcome::NonVerifiable(_) => skipped += 1,
                        }
                        println!("  {}", c.line());
                    }
                    println!("Bilan : {ok} contrôle(s) conforme(s), {bad} différent(s), {skipped} non vérifié(s).");
                    if bad > 0 {
                        status = 4;
                    }
                }
                None if cmd == "verifier" => println!("Aucune vérification propre à ce format : « hash » compare les empreintes de l'image entière à celles qu'il stocke."),
                None => {}
            }
            if cmd == "hash" && !ev.has_raw_image() {
                println!("Pas d'image de disque à hacher : conteneur de fichiers logiques.");
            } else if cmd == "hash" {
                let h = hash::hash_source(ev.source.as_ref(), &AtomicBool::new(false), &|_, _| {})?.unwrap_or_default();
                println!("MD5     {}\nSHA-1   {}\nSHA-256 {}", h.md5, h.sha1, h.sha256);
                if !h.complete() {
                    eprintln!("ATTENTION : {} octet(s) illisible(s) : empreinte incomplète, elle ne prouve pas l'intégrité du support.", h.missing);
                    status = 3;
                }
                if !ev.acquisition_errors.is_empty() {
                    let n: u64 = ev.acquisition_errors.iter().map(|e| e.1).sum();
                    eprintln!("ATTENTION : {n} secteur(s) illisible(s) à l'acquisition, remplacés dans l'image par le motif prévu par son format.");
                }
                // Comparaison avec les empreintes que le format d'image a enregistrées pour l'image entière.
                for s in &ev.stored_hashes {
                    let ours = match s.algorithm.as_str() {
                        "MD5" => &h.md5,
                        "SHA1" => &h.sha1,
                        "SHA256" => &h.sha256,
                        _ => {
                            println!("{:7} enregistrée {} : algorithme non calculé, non vérifiée", s.algorithm, s.hex);
                            continue;
                        }
                    };
                    if *ours == s.hex {
                        println!("{:7} conforme à l'empreinte enregistrée dans l'image", s.algorithm);
                    } else {
                        println!("{:7} DIFFÉRENTE de l'empreinte enregistrée ({})", s.algorithm, s.hex);
                        status = 4;
                    }
                }
                if ev.stored_hashes.is_empty() && ev.verifier.is_some() {
                    println!("Ce format ne stocke pas d'empreinte MD5, SHA-1 ou SHA-256 de l'image entière : son intégrité est établie par la vérification ci-dessus.");
                }
            }
            if status != 0 {
                std::process::exit(status);
            }
        }
        "usn" => {
            let v = ev.volumes.get(vol_arg(3)).ok_or_else(|| anyhow::anyhow!("volume inexistant"))?;
            let Some(recs) = oexplore_engine::fs::usn::records(v) else {
                anyhow::bail!("pas de journal $UsnJrnl:$J lisible sur ce volume");
            };
            let parents = oexplore_engine::fs::usn::parent_paths(v);
            for r in recs {
                let dir = parents.get(&r.parent).cloned().unwrap_or_else(|| format!("(dossier MFT {})", r.parent));
                println!(
                    "{} UTC  USN {:>12}  MFT {:>8}  {}/{}  [{}]",
                    oexplore_engine::catalog::fmt_stamp(r.time, 7),
                    r.usn,
                    r.file,
                    dir.trim_end_matches('/'),
                    r.name,
                    oexplore_engine::fs::usn::reasons_text(r.reasons)
                );
            }
        }
        "os" => {
            // Les systèmes reconnus, puis les volumes qu'aucun n'utilise (« Sans système reconnu »).
            let installs = oexplore_engine::os::plan(&ev);
            if installs.is_empty() {
                anyhow::bail!("aucun volume dont les fichiers sont lisibles : rien à analyser (système de fichiers inconnu, volume chiffré verrouillé ou image vide)");
            }
            let only = args.get(3).and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0);
            let max = args.get(4).and_then(|s| s.parse::<usize>().ok()).unwrap_or(20);
            for (i, inst) in installs.iter().enumerate() {
                if only.is_some_and(|n| n != i + 1) {
                    println!("{}. {}", i + 1, inst.title);
                    continue;
                }
                let r = oexplore_engine::os::analyze(&ev, inst, &AtomicBool::new(false), &|step, done, total| eprintln!("[{done}/{total}] {step}"));
                println!("{}. {} — {}", i + 1, inst.title, r.title);
                for n in &r.notes {
                    println!("  ⚠ {n}");
                }
                for s in &r.sections {
                    println!("\n== {} · {}", s.group.label(), s.title);
                    for f in &s.facts {
                        let (k, v) = (&f.key, &f.value);
                        println!("  {k} : {v}");
                    }
                    for n in &s.notes {
                        println!("  ⚠ {n}");
                    }
                    for t in &s.tables {
                        let extra = if t.dropped > 0 { format!(", {} au-delà de la limite", t.dropped) } else { String::new() };
                        println!("  -- {} ({} ligne(s){extra})", t.title, t.rows.len());
                        println!("     {}", t.columns.join(" | "));
                        for row in t.rows.iter().take(max) {
                            let mark = match row.mark {
                                oexplore_engine::os::Mark::Deleted => "✗ ",
                                oexplore_engine::os::Mark::Notable => "! ",
                                oexplore_engine::os::Mark::None => "  ",
                            };
                            println!("   {mark}{}", row.cells.join(" | "));
                        }
                    }
                }
            }
        }
        _ => anyhow::bail!("commande inconnue : {cmd}"),
    }
    Ok(())
}

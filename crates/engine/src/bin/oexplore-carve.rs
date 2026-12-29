//! Carving en ligne de commande.
//!
//!   oexplore-carve <image | périphérique> [N] [dossier]
//!
//! Sans N, toutes les partitions sont balayées. Sans dossier, les fichiers
//! retrouvés sont seulement listés, avec leur fiabilité. Avec un dossier, ils y
//! sont copiés, accompagnés d'un manifeste horodaté `oexplore_carving_<date>.csv`
//! (positions, taille, fiabilité, complétude, empreintes), comme le fait
//! l'application :
//!
//! - la preuve n'est ouverte qu'en lecture, et la destination est vérifiée par
//!   la garde du moteur : jamais sur un fichier de la preuve, jamais sur le
//!   périphérique lu en direct (`oexplore_engine::garde`) ;
//! - rien n'est écrasé : un homonyme reçoit un numéro en tête, un manifeste
//!   précédent reste en place ;
//! - une copie dont des octets n'ont pas pu être lus est marquée incomplète ;
//!   une copie qui échoue figure au manifeste avec la raison, et ne laisse
//!   aucun fichier partiel.
//!
//! Codes de sortie : 0 tout est complet ; 2 destination refusée ou usage ;
//! 3 au moins une copie incomplète ou en échec.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use oexplore_engine::carve::{self, CarveOptions};
use oexplore_engine::catalog::{fmt_size, DataLoc};
use oexplore_engine::garde::{self, Guarded, Verdict};
use oexplore_engine::{csv, export, open_evidence};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    const USAGE: &str = "usage : oexplore-carve <image | périphérique> [partition] [dossier d'export]";
    if args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let Some(path) = args.get(1) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let only = args.get(2).and_then(|s| s.parse::<usize>().ok());
    let dest = args.get(if only.is_some() { 3 } else { 2 }).map(Path::new);
    let mut ev = open_evidence(Path::new(path), &|_, _, _| {})?;
    if let Some(dir) = dest {
        match garde::check(&Guarded::of(&ev), dir) {
            Verdict::Clear => {}
            Verdict::SameVolume => eprintln!("ATTENTION : {} est sur le volume du dossier examiné, hors de lui : les fichiers examinés ne sont pas touchés, mais le volume l'est.", dir.display()),
            Verdict::Unchecked(why) => eprintln!("ATTENTION : destination non vérifiée ({why}) : {}.", dir.display()),
            Verdict::Refused(why) => {
                eprintln!("Destination refusée : {why}");
                std::process::exit(2);
            }
        }
        std::fs::create_dir_all(dir)?;
    }
    let header = [
        "partition", "position_dans_image", "position_dans_volume", "taille", "fichier", "fiabilite", "complet", "octets_non_lus", "md5", "sha1", "sha256", "erreur",
    ];
    let mut manifest = format!("{}{}", csv::BOM, csv::line(&header));
    let (mut written, mut incomplete, mut failed) = (0usize, 0usize, 0usize);
    // Balayage arrêté par une erreur de lecture : ses résultats sont incomplets.
    let mut stopped = false;
    for v in 0..ev.volumes.len() {
        if only.is_some_and(|n| n != v + 1) {
            continue;
        }
        let vol = ev.volumes[v].clone();
        let out = match carve::run(&vol, &CarveOptions::default(), &AtomicBool::new(false), &|_, _| {}) {
            Ok(out) => out,
            Err(e) => {
                println!("{} : {e}.", ev.volumes[v].place());
                continue;
            }
        };
        println!("{} : {}", ev.volumes[v].place(), out.report.summary());
        stopped |= out.report.stopped.is_some();
        let first = vol.catalog.nodes.len() as u32;
        ev = carve::with_carved(&ev, v, out.nodes);
        let vol = &ev.volumes[v];
        for id in first..vol.catalog.nodes.len() as u32 {
            let node = vol.node(id);
            let Some(level) = carve::reliability(node) else { continue };
            let position = match &node.data {
                DataLoc::Runs(r) => r.first().map_or(0, |x| x.offset),
                _ => 0,
            };
            let unreadable = if node.flags & carve::F_CARVE_UNREADABLE != 0 { "  [secteurs illisibles]" } else { "" };
            println!("  {:20} {:>10}  {}{unreadable}", level.label(), fmt_size(node.size), vol.catalog.path(id));
            let Some(dir) = dest else { continue };
            let name = format!("p{}_{}", v + 1, node.name);
            let place = [(v + 1).to_string(), (vol.offset + position).to_string(), position.to_string(), node.size.to_string()];
            match export::export_unique(vol, id, &dir.join(&name)) {
                Ok((target, h)) => {
                    written += 1;
                    if !h.complete() {
                        incomplete += 1;
                        eprintln!("ATTENTION : {} : {} octet(s) illisible(s), copie et empreintes incomplètes.", target.display(), h.missing);
                    }
                    let file = target.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
                    let complete = if h.complete() { "oui" } else { "NON" };
                    let row = [place[0].clone(), place[1].clone(), place[2].clone(), place[3].clone(), file, level.label().to_string(), complete.to_string(), h.missing.to_string(), h.md5, h.sha1, h.sha256, String::new()];
                    manifest.push_str(&csv::line(&row));
                }
                Err(e) => {
                    failed += 1;
                    eprintln!("Copie de {} impossible : {e}", vol.catalog.path(id));
                    let row = [place[0].clone(), place[1].clone(), place[2].clone(), place[3].clone(), String::new(), level.label().to_string(), "NON".to_string(), String::new(), String::new(), String::new(), String::new(), format!("ÉCHEC : {e}")];
                    manifest.push_str(&csv::line(&row));
                }
            }
        }
    }
    if let Some(dir) = dest {
        let (manifest_path, mut f) = export::create_stamped(dir, "oexplore_carving", "csv")?;
        f.write_all(manifest.as_bytes())?;
        f.sync_all()?;
        println!(
            "{written} fichier(s) copié(s) dans {}, dont {incomplete} incomplet(s) ; {failed} échec(s). Manifeste : {} (SHA-256 {}).",
            dir.display(),
            manifest_path.display(),
            oexplore_engine::hash::sha256_hex(manifest.as_bytes())
        );
    }
    for level in carve::Reliability::ALL {
        println!("{} — {}", level.label(), level.explain());
    }
    if incomplete > 0 || failed > 0 || stopped {
        std::process::exit(3);
    }
    Ok(())
}

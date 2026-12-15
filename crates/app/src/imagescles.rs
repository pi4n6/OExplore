//! Vignettes vidéo par les images clés (crate `oexplore-images-cles`), sans
//! ffmpeg ni libmpv.
//!
//! L'index de la vidéo (MP4, MOV, 3GP, MKV, WebM, AVI, MPEG-TS, MPEG-PS,
//! FLV, Dahua, ASF, RealMedia, Ogg, MXF, DV, IVF, flux brut) est lu ici, dans
//! OExplore : c'est un
//! analyseur en Rust sûr, borné, comme ceux des systèmes de fichiers. Chaque
//! image clé est décodée dans un processus à part : OExplore lui-même, relancé
//! avec `DRAPEAU`, confiné comme les décodeurs (`sandbox`), arrêté au bout de
//! `DELAI`. Il reçoit les octets de l'image clé sur son entrée standard et rend
//! l'image sur sa sortie : il n'ouvre aucun fichier et ne joint pas le réseau.
//! Le Rust empêche qu'une vidéo piégée y exécute du code ; le processus à part
//! protège en plus de ce que le Rust n'empêche pas, une boucle sans fin ou une
//! demande de mémoire démesurée.
//!
//! Couvert : H.264 (images clés intra, de 8 à 14 bits, du monochrome au
//! 4:4:4, sans perte compris ; progressives, MBAFF ou en trames séparées),
//! HEVC, MPEG-1 et MPEG-2, MPEG-4 Part 2, H.263 et Sorenson Spark, MPEG-4 de
//! Microsoft et WMV 7 et 8, DV, ProRes, VP8, VP9 (8 à 12 bits, du 4:2:0 au
//! 4:4:4 et au RVB), Theora, WMV 9 et VC-1 (images intra), RealVideo 1, G2,
//! 8, 9 et 10 (images intra), AV1 (8 à 12 bits, monochrome à 4:4:4, grain de
//! film compris), VP6 (Flash, opacité comprise), Cinepak (RVB, gris,
//! palette), MJPEG.
//! Codec non couvert, fichier fragmenté ou décodage refusé : l'appelant se
//! rabat sur ffmpeg confiné.

use std::io::{self, Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use image::RgbaImage;
use oexplore_engine::catalog::NodeSource;
use oexplore_engine::source::{read_full, ImageSource};
use oexplore_images_cles::{Decodee, Entree, Lecture, Video, MAX_ECHANTILLON, MAX_PIXELS};

use crate::sandbox::{self, Profile};

/// Argument qui fait d'OExplore le décodeur d'une image clé (voir `servir`).
pub const DRAPEAU: &str = "--decodeur-images-cles";

/// Délai de décodage d'une image clé.
const DELAI: Duration = Duration::from_secs(10);

/// Une image clé décodée. Sa provenance (position, longueur, instant,
/// empreintes) est calculée par la crate ; OExplore ne l'affiche pas encore.
pub struct Scene {
    pub image: RgbaImage,
    /// SHA-256 des pixels décodés : deux scènes identiques n'en font qu'une.
    pub empreinte: [u8; 32],
}

/// La vidéo vue par la crate : le fichier dans le volume, et ses octets
/// manquants refusés (une image clé lue en partie serait une image fausse).
struct Fichier<'a>(&'a NodeSource);

impl Lecture for Fichier<'_> {
    fn taille(&self) -> u64 {
        self.0.len()
    }
    fn lire(&self, position: u64, tampon: &mut [u8]) -> io::Result<()> {
        let n = read_full(self.0, position, tampon)?;
        if n < tampon.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, tr!("fin du fichier", "end of file")));
        }
        if self.0.missing(position, tampon.len() as u64) > 0 {
            return Err(io::Error::other(tr!("octets manquants ou illisibles dans le volume", "bytes missing or unreadable in the volume")));
        }
        Ok(())
    }
}

/// Jusqu'à `n` images clés réparties sur la durée, les identiques omises.
/// `Err` : pourquoi la crate ne les donne pas (l'appelant passe à ffmpeg).
pub fn scenes(src: &NodeSource, n: usize) -> Result<Vec<Scene>, String> {
    let fichier = Fichier(src);
    // L'analyse de l'index est bornée et ne panique pas sur une entrée
    // fausse ; la protection reste, comme pour les autres analyseurs.
    let video = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Video::ouvrir(&fichier)))
        .map_err(|_| tr!("index de la vidéo incohérent", "inconsistent video index").to_string())?
        .map_err(|e| e.to_string())?;
    let mut out: Vec<Scene> = Vec::new();
    let mut derniere_erreur = None;
    for i in video.choisir(n) {
        let e = match video.echantillon(&fichier, i) {
            Ok(e) => e,
            Err(err) => {
                derniere_erreur = Some(err.to_string());
                continue;
            }
        };
        match decoder_confine(&e.entree) {
            Ok(d) => {
                if out.iter().any(|s| s.empreinte == d.empreinte_pixels) {
                    continue; // image identique à une scène déjà retenue
                }
                let empreinte = d.empreinte_pixels;
                let Some(image) = RgbaImage::from_raw(d.largeur, d.hauteur, d.rgba) else { continue };
                out.push(Scene { image, empreinte });
            }
            Err(err) => derniere_erreur = Some(err),
        }
    }
    if out.is_empty() {
        return Err(derniere_erreur.unwrap_or_else(|| tr!("aucune image clé", "no keyframe").into()));
    }
    Ok(out)
}

/// Décode une image clé dans OExplore relancé avec `DRAPEAU`, confiné.
fn decoder_confine(e: &Entree) -> Result<Decodee, String> {
    decoder_par(&executable()?, e)
}

/// L'exécutable d'OExplore à relancer. En essai, l'exécutable courant est
/// celui des essais : OEXPLORE_EXE désigne alors le vrai OExplore compilé.
fn executable() -> Result<std::path::PathBuf, String> {
    if cfg!(test) {
        return std::env::var_os("OEXPLORE_EXE").map(std::path::PathBuf::from).ok_or_else(|| tr!("essais : OEXPLORE_EXE absent, pas de décodeur à relancer", "tests: OEXPLORE_EXE missing, no decoder to relaunch").to_string());
    }
    std::env::current_exe().map_err(|err| trf!("exécutable d'OExplore introuvable : {err}", "OExplore executable not found: {err}"))
}

fn decoder_par(exe: &std::path::Path, e: &Entree) -> Result<Decodee, String> {
    let mut cmd = sandbox::command(&exe.to_string_lossy(), Profile::Decoder);
    cmd.arg(DRAPEAU).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = sandbox::spawn(&mut cmd, Profile::Decoder).map_err(|err| trf!("décodeur d'images clés : {err}", "keyframe decoder: {err}"))?;
    let message = e.serialiser();
    let mut entree = child.stdin.take().ok_or(tr!("entrée du décodeur indisponible", "decoder input unavailable"))?;
    let ecrivain = std::thread::spawn(move || {
        let _ = entree.write_all(&message);
        // `entree` est fermée ici : le décodeur voit la fin du message.
    });
    let mut sortie = child.stdout.take().ok_or(tr!("sortie du décodeur indisponible", "decoder output unavailable"))?;
    let mut erreurs = child.stderr.take().ok_or(tr!("sortie d'erreur du décodeur indisponible", "decoder error output unavailable"))?;
    let max = MAX_PIXELS * 2 * 4 + (1 << 20);
    let lecteur = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut sortie).take(max).read_to_end(&mut out);
        out
    });
    let lecteur_erreurs = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut erreurs).take(4096).read_to_end(&mut out);
        out
    });
    let debut = Instant::now();
    let statut = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if debut.elapsed() < DELAI => std::thread::sleep(Duration::from_millis(5)),
            autre => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = (ecrivain.join(), lecteur.join(), lecteur_erreurs.join());
                return Err(match autre {
                    Err(err) => trf!("suivi du décodeur impossible : {err}", "cannot monitor the decoder: {err}"),
                    _ => trf!("décodeur d'images clés arrêté : aucune réponse en {} s", "keyframe decoder stopped: no response in {} s", DELAI.as_secs()),
                });
            }
        }
    };
    let _ = ecrivain.join();
    let out = lecteur.join().map_err(|_| tr!("lecture du décodeur interrompue", "reading from the decoder interrupted"))?;
    let err = lecteur_erreurs.join().unwrap_or_default();
    if !statut.success() {
        let texte = String::from_utf8_lossy(&err);
        return Err(if texte.trim().is_empty() { trf!("décodeur d'images clés : arrêt anormal ({statut})", "keyframe decoder: abnormal termination ({statut})") } else { texte.trim().to_string() });
    }
    Decodee::deserialiser(&out).map_err(|err| err.to_string())
}

/// Point d'entrée du décodeur (OExplore lancé avec `DRAPEAU`) : une image clé
/// sur l'entrée standard, l'image sur la sortie, l'erreur sur la sortie
/// d'erreur. Ne rend jamais la main.
pub fn servir() -> ! {
    let mut message = Vec::new();
    let max = MAX_ECHANTILLON as u64 + (4 << 20);
    let code = match io::stdin().lock().take(max).read_to_end(&mut message) {
        Err(err) => {
            trm!(eprintln!("décodeur d'images clés : entrée illisible : {err}", "keyframe decoder: unreadable input: {err}"));
            3
        }
        Ok(_) => match Entree::deserialiser(&message).and_then(|e| oexplore_images_cles::decoder_entree(&e)) {
            Ok(d) => {
                let mut out = io::stdout().lock();
                if out.write_all(&d.serialiser()).and_then(|_| out.flush()).is_ok() {
                    0
                } else {
                    4
                }
            }
            Err(err) => {
                eprintln!("{err}");
                2
            }
        },
    };
    std::process::exit(code)
}

#[cfg(test)]
mod essais {
    use super::*;

    fn fixture(nom: &str) -> Vec<u8> {
        std::fs::read(format!("{}/../images-cles/tests/fixtures/{nom}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// OExplore relancé en décodeur, confiné, donne exactement l'image du
    /// décodage direct ; un message faux est refusé proprement. Demande le
    /// chemin de l'exécutable compilé : OEXPLORE_EXE=…/oexplore cargo test.
    #[test]
    fn decodeur_confine() {
        let Some(exe) = std::env::var_os("OEXPLORE_EXE") else {
            eprintln!("OEXPLORE_EXE absent : essai du décodeur confiné sauté");
            return;
        };
        let exe = std::path::PathBuf::from(exe);
        for f in ["hevc8.mp4", "hevc10.mp4", "hevcrot.mov", "mjpeg.mov", "h264.mp4", "h264-cavlc.mp4", "h264-gris.mp4", "h264-mbaff-mixte.mp4", "jm-paff.mkv", "hevc.ts", "mpeg2-trames-ip.ts", "mpeg2-422.mkv", "mpeg4-entrelace.avi", "mpeg2.vob", "vcd.dat", "jm-paff-ip.vob", "h264.264", "h263.3gp", "h263p-aic.mov", "sorenson.flv", "msmpeg4v2-pred.avi", "divx3.avi", "wmv1-pred.wmv", "wmv2.wmv", "prores-4444-alpha16.mov", "prores-proxy-impair.mkv", "vp8-mire.webm", "vp8-essais.ivf", "vp9.webm", "vp9-10b.mp4", "vp9-422-12b.mkv", "vp9-rvb.webm", "vp9-sans-perte.webm", "vp9-tuiles.webm", "vp9-essais.ivf", "vp9.flv", "h264-10b.mp4", "h264-422-10b-cavlc.mp4", "h264-rvb.mkv", "h264-sans-perte-444-10b.mp4", "h264-x264-150-444.mp4", "jm-444-14-pcm.mkv", "jm-420-11.264", "theora.ogv", "theora-444.mkv", "theora-region-422.ogv", "vp8.ogv", "wmv3.avi", "wmv3-recouvrement.wmv", "vc1.wmv", "vc1-entrelace.wmv", "vc1-trames-ip.mkv", "vc1-tranches.mkv", "vc1-options.ts", "rv20.rm", "rv10-essais.rm", "rv40-essais.rm", "rv30-essais.rm", "rv30.mkv", "av1-intra.webm", "av1-10b.mp4", "av1-444-12b.ivf", "av1-grain.ivf", "av1-superres.ivf", "av1.flv", "vp6f.flv", "vp6-huffman.flv", "vp6a.flv", "vp6.avi", "vp6.mkv", "cinepak.avi", "cinepak-palette.avi", "cinepak.mov", "cinepak.mkv", "avif-suite.avif"] {
            let data = fixture(f);
            let video = Video::ouvrir(&data).unwrap();
            let e = video.echantillon(&data, 1.min(video.cles().len() - 1)).unwrap();
            let direct = oexplore_images_cles::decoder_entree(&e.entree).unwrap();
            assert_eq!(decoder_par(&exe, &e.entree).unwrap(), direct, "{f}");
        }
        let data = fixture("hevctranches.mp4");
        let video = Video::ouvrir(&data).unwrap();
        let err = decoder_par(&exe, &video.echantillon(&data, 0).unwrap().entree).unwrap_err();
        assert!(err.contains("slices"), "{err}");
    }
}

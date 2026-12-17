//! Vignettes : générées à la demande pour les seules cellules visibles, par
//! deux fils de travail, puis gardées en mémoire tant qu'elles servent.
//!
//! Une vidéo a pour vignette une image prise vers la première seconde, ou,
//! selon les réglages (Réglages > Paramètres), une planche de plusieurs scènes
//! prises à intervalles réguliers sur toute sa durée.
//!
//! Tout fichier dont le panneau Aperçu montre quelque chose a sa vignette :
//! images (toutes celles que l'Aperçu décode), PDF, vidéos ; fichiers audio
//! (leur pochette, sinon leurs étiquettes et leur durée, voir `pochette`) ;
//! texte, documents bureautiques, conteneurs, courriels, éléments de
//! navigation web (une page dessinée d'après ce que l'Aperçu en montre, voir
//! `apercus`). Le type est vérifié au contenu au moment de faire la vignette,
//! comme le fait l'Aperçu : l'extension n'a fait que désigner quoi essayer.

use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use eframe::egui;
use image::imageops::{self, FilterType};
use image::{Rgba, RgbaImage};
use oexplore_engine::catalog::NodeSource;
use oexplore_engine::container::Passwords;
use oexplore_engine::sig::{Category, Ident};
use oexplore_engine::Evidence;

use crate::jobs::{Bus, Key, Msg};
use crate::media::{self, MediaServer};

const THUMB: u32 = 320;
const MAX_INPUT: u64 = 96 << 20;

/// Nombre de scènes possible pour la planche d'une vidéo.
pub const SCENES: RangeInclusive<u32> = 2..=16;
/// Plus grand côté d'une planche : plus que `THUMB`, chaque scène n'en
/// occupant qu'une part, pour rester lisible quand on agrandit les vignettes.
const SHEET: u32 = 480;
/// Filet noir entre deux scènes, en pixels.
const GAP: u32 = 2;
/// Scènes extraites en même temps pour une planche, chacune par un ffmpeg.
const PARALLEL: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThumbKind {
    Image,
    Pdf,
    Video,
    /// Son : sa pochette, sinon une carte de ses étiquettes et de sa durée.
    Audio,
    /// Texte, document bureautique, conteneur, courriel, navigation web : une
    /// page dessinée d'après ce que montre l'Aperçu (`apercus`).
    Document,
}

impl ThumbKind {
    /// Vignette attendue à coup sûr dès que le type est le bon : « … » en
    /// attendant. Pour un son (pochette ou étiquettes absentes) ou un
    /// document (format sans aperçu), l'icône reste jusqu'à ce qu'elle arrive.
    pub fn attendue(self) -> bool {
        matches!(self, ThumbKind::Image | ThumbKind::Pdf | ThumbKind::Video)
    }
}

/// Ce dont on peut faire une vignette, d'après le type identifié (par la
/// signature, ou à défaut par l'extension) : ce que montre le panneau Aperçu.
/// Le type est vérifié au contenu au moment de faire la vignette (`make`) :
/// une vidéo n'est confiée à ffmpeg qu'après contrôle de sa signature,
/// l'extension seule ne suffisant pas à envoyer des octets inconnus à un outil
/// externe ; mais l'extension ne prive pas de vignette un fichier dont les
/// signatures n'ont pas encore été vérifiées.
pub fn kind_for(ident: &Ident) -> Option<ThumbKind> {
    let texte = ident.ftype.is_some_and(|t| t.is_text());
    match ident.category {
        _ if ident.type_name() == "PDF" => Some(ThumbKind::Pdf),
        // Un SVG n'est jamais interprété : l'Aperçu le montre comme du texte.
        Category::Image if ident.type_name() == "SVG" => Some(ThumbKind::Document),
        // Toute image que l'Aperçu décode (HEIC compris) ; les autres échouent, l'icône reste.
        Category::Image => Some(ThumbKind::Image),
        // Images clés des codecs que décode `imagescles` (H.264, HEVC, MPEG, H.263, DV, ProRes, VP8, VP9, Theora, VC-1, RealVideo, AV1, VP6, MJPEG…) sans ffmpeg, ffmpeg confiné sinon.
        Category::Video => Some(ThumbKind::Video),
        Category::Audio => Some(ThumbKind::Audio),
        // Programmes, images de disques et de mémoire : l'Aperçu n'en montre rien.
        Category::Executable | Category::Disk if !texte => None,
        // Contenu lu et reconnu de rien : pas d'aperçu.
        _ if ident.by_content && ident.ftype.is_none() => None,
        _ => Some(ThumbKind::Document),
    }
}

enum State {
    Pending,
    Ready(egui::TextureHandle),
    Failed,
}

struct Request {
    key: Key,
    kind: ThumbKind,
    ev: Arc<Evidence>,
    /// Mots de passe des archives de la session : l'inventaire d'une archive
    /// chiffrée se lit comme dans l'Aperçu.
    passwords: Passwords,
    /// Génération de la preuve de la demande (`Bus::preuve`) : la vignette
    /// d'une preuve fermée entre-temps est écartée à son arrivée.
    preuve: u64,
}

type Queue = Arc<(Mutex<Vec<Request>>, Condvar)>;

pub struct ThumbCache {
    /// Par fichier : état, dernière image où la vignette a servi, sorte de vignette.
    map: HashMap<Key, (State, u64, ThumbKind)>,
    queue: Queue,
    frame: u64,
    /// Scènes par planche vidéo, lu par les fils de travail ; 0 : une seule image.
    scenes: Arc<AtomicU32>,
    /// Mots de passe des archives de la session (les mêmes que `Shared::passwords`).
    passwords: Passwords,
    /// Génération de la preuve affichée, donnée à chaque demande.
    preuve: u64,
}

/// Image réduite à `max` pixels de côté : HEIC compris, orientation EXIF
/// appliquée (voir `images`).
pub fn decode_image(bytes: &[u8], max: u32) -> Option<egui::ColorImage> {
    crate::images::decode(bytes, max).ok().map(|d| d.image)
}

/// Rend une page de PDF. `width` : largeur visée en pixels.
pub fn render_pdf(bytes: Vec<u8>, page: usize, width: f32) -> Result<(egui::ColorImage, usize), String> {
    use hayro::hayro_interpret::InterpreterSettings;
    use hayro::hayro_syntax::Pdf;
    catch_unwind(AssertUnwindSafe(|| {
        let pdf = Pdf::new(Arc::new(bytes)).map_err(|_| tr!("PDF illisible ou protégé par mot de passe", "PDF unreadable or password-protected").to_string())?;
        let pages = pdf.pages();
        let count = pages.len();
        let p = pages.get(page).ok_or(tr!("page inexistante", "nonexistent page"))?;
        let (w, _) = p.render_dimensions();
        let scale = (width / w.max(1.0)).clamp(0.1, 6.0);
        let cache = hayro::RenderCache::new();
        let pix = hayro::render(
            p,
            &cache,
            &InterpreterSettings::default(),
            &hayro::RenderSettings::default(),
            &hayro::PixmapSettings { x_scale: scale, y_scale: scale, bg_color: hayro::vello_cpu::color::palette::css::WHITE },
        );
        let size = [pix.width() as usize, pix.height() as usize];
        Ok((egui::ColorImage::from_rgba_premultiplied(size, pix.data_as_u8_slice()), count))
    }))
    .unwrap_or_else(|_| Err(tr!("le moteur de rendu PDF a échoué sur ce fichier", "the PDF rendering engine failed on this file").into()))
}

/// Colonnes et rangées d'une planche de `n` scènes de proportions `aspect`
/// (largeur / hauteur). La planche est réduite pour tenir dans la case carrée
/// d'une vignette : on retient la grille dont les scènes couvrent la plus
/// grande part de cette case, donc qui perd le moins de place. À surface
/// égale, la grille qui laisse le moins de cases vides l'emporte : 3 + 3 et
/// non 4 + 2 pour six scènes d'une vidéo en hauteur ; puis la plus proche du carré.
fn grid(n: usize, aspect: f64) -> (usize, usize) {
    let aspect = if aspect.is_finite() && aspect > 0.0 { aspect } else { 16.0 / 9.0 };
    let n = n.max(1);
    // Part de la case carrée couverte par les scènes, la planche y étant ajustée.
    let coverage = |(cols, rows): (usize, usize)| {
        let (c, r) = (cols as f64, rows as f64);
        let scene = if c * aspect >= r {
            1.0 / (c * c * aspect) // planche plus large que haute : elle prend toute la largeur
        } else {
            aspect / (r * r) // plus haute que large : toute la hauteur
        };
        n as f64 * scene
    };
    let empty = |(cols, rows): (usize, usize)| cols * rows - n;
    let squareness = |(cols, rows): (usize, usize)| (cols as f64 * aspect / rows as f64).ln().abs();
    (1..=n)
        .map(|cols| (cols, n.div_ceil(cols)))
        .min_by(|&a, &b| {
            let (ca, cb) = (coverage(a), coverage(b));
            if (ca - cb).abs() > 1e-9 * ca.max(cb) {
                cb.total_cmp(&ca)
            } else {
                empty(a).cmp(&empty(b)).then(squareness(a).total_cmp(&squareness(b)))
            }
        })
        .unwrap_or((1, 1))
}

/// Réunit les scènes, dans l'ordre chronologique, en une grille sur fond noir.
/// Toutes les cases ont les proportions de la première scène ; une scène
/// d'autres proportions (définition changée en cours de vidéo) est centrée
/// dans la sienne. Une dernière rangée incomplète est centrée.
fn compose(frames: &[RgbaImage]) -> egui::ColorImage {
    let n = frames.len().max(1);
    let first = &frames[0];
    let aspect = first.width() as f64 / first.height().max(1) as f64;
    let (cols, rows) = grid(n, aspect);
    let (c, r) = (cols as u32, rows as u32);
    let fit_w = (SHEET - GAP * (c - 1)) as f64 / c as f64;
    let fit_h = (SHEET - GAP * (r - 1)) as f64 / r as f64;
    let fw = (fit_w.min(fit_h * aspect).floor() as u32).max(2);
    let fh = ((fw as f64 / aspect).round() as u32).clamp(2, SHEET);
    let (w, h) = (c * fw + GAP * (c - 1), r * fh + GAP * (r - 1));
    let mut sheet = RgbaImage::from_pixel(w, h, Rgba([0, 0, 0, 255]));
    for (i, frame) in frames.iter().enumerate() {
        let (col, row) = ((i % cols) as u32, (i / cols) as u32);
        let in_row = (frames.len() - row as usize * cols).min(cols) as u32;
        let shift = (c - in_row) * (fw + GAP) / 2;
        let scale = (fw as f64 / frame.width().max(1) as f64).min(fh as f64 / frame.height().max(1) as f64);
        let sw = ((frame.width() as f64 * scale).round() as u32).clamp(1, fw);
        let sh = ((frame.height() as f64 * scale).round() as u32).clamp(1, fh);
        let small = imageops::resize(frame, sw, sh, FilterType::Triangle);
        let x = shift + col * (fw + GAP) + (fw - sw) / 2;
        let y = row * (fh + GAP) + (fh - sh) / 2;
        imageops::replace(&mut sheet, &small, x as i64, y as i64);
    }
    egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], sheet.as_raw())
}

/// Images de la vidéo aux instants `times`, quelques-unes à la fois ; `None`
/// pour celles qui n'ont pas pu être décodées.
fn extract(url: &str, times: &[f64], width: u32) -> Vec<Option<RgbaImage>> {
    let next = AtomicUsize::new(0);
    let mut frames: Vec<Option<RgbaImage>> = vec![None; times.len()];
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..PARALLEL.min(times.len()))
            .map(|_| {
                s.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&t) = times.get(i) else { break };
                        done.push((i, media::frame_rgba(url, t, width)));
                    }
                    done
                })
            })
            .collect();
        for worker in workers {
            for (i, frame) in worker.join().unwrap_or_default() {
                frames[i] = frame;
            }
        }
    });
    frames
}

/// Planche de `count` scènes, chacune prise au milieu d'une tranche égale de
/// la durée : ni le noir du tout début ni la toute fin. `None` si la durée est
/// inconnue ou si moins de deux scènes ont pu être décodées ; la vignette se
/// rabat alors sur une seule image.
fn scene_sheet(url: &str, count: u32) -> Option<egui::ColorImage> {
    let n = count.clamp(*SCENES.start(), *SCENES.end()) as usize;
    let duration = media::duration(url)?;
    let times: Vec<f64> = (0..n).map(|i| duration * (i as f64 + 0.5) / n as f64).collect();
    // De quoi remplir une case sans agrandir, quelle que soit la grille retenue ensuite.
    let width = ((SHEET as f64 * 1.6 / (n as f64).sqrt()) as u32).clamp(96, SHEET);
    let frames: Vec<RgbaImage> = extract(url, &times, width).into_iter().flatten().collect();
    (frames.len() >= 2).then(|| compose(&frames))
}

/// `scenes` : nombre de scènes d'une planche vidéo ; 0 pour une seule image.
fn make(req: &Request, media: Option<&MediaServer>, scenes: u32) -> Option<egui::ColorImage> {
    image_apercu(&req.ev, req.key, req.kind, &req.passwords, media, scenes, THUMB)
}

/// L'image de ce que montre le panneau Aperçu d'un fichier, comme sa
/// vignette : l'image elle-même, la première page d'un PDF, une image ou une
/// planche de scènes d'une vidéo, la pochette d'un son, une page dessinée
/// d'après le texte, le document, le conteneur ou le courriel. Sert aux
/// vignettes et au rapport d'examen. `kind` : la sorte attendue d'après le
/// type connu (signature, ou à défaut extension) ; `cote` : plus grand côté
/// visé, en pixels, pour une image, un PDF ou une image de vidéo (une page
/// dessinée et une planche ont leur propre taille). `None` : rien à montrer.
pub fn image_apercu(ev: &Arc<Evidence>, key: Key, kind: ThumbKind, passwords: &Passwords, media: Option<&MediaServer>, scenes: u32, cote: u32) -> Option<egui::ColorImage> {
    let vol = ev.volumes.get(key.0 as usize)?;
    if (key.1 as usize) >= vol.catalog.nodes.len() || vol.data_len(key.1) == 0 {
        return None;
    }
    // Le type d'après le contenu, comme l'Aperçu : celui de la demande ne venait
    // peut-être que de l'extension (« photo.dat » qui est un JPEG, « notes.jpg »
    // qui est du texte).
    let ident = crate::jobs::identify(ev, key);
    let kind = if ident.by_content { kind_for(&ident)? } else { kind };
    match kind {
        ThumbKind::Image | ThumbKind::Pdf => {
            if vol.data_len(key.1) > MAX_INPUT {
                return None;
            }
            if kind == ThumbKind::Image {
                // Format que les décodeurs connaissent ? Sinon rien n'est lu au-delà de l'en-tête.
                let head = vol.read_head(key.1, 4096).ok()?;
                if !crate::images::decodable(&head) {
                    return None;
                }
            }
            let bytes = vol.read_head(key.1, MAX_INPUT as usize).ok()?;
            if kind == ThumbKind::Image {
                decode_image(&bytes, cote)
            } else {
                render_pdf(bytes, 0, cote as f32).ok().map(|r| r.0)
            }
        }
        // Lu en Rust, sans outil externe : seulement un son reconnu à son contenu, comme pour le lecteur de l'Aperçu.
        ThumbKind::Audio => {
            if !(ident.by_content && ident.category == Category::Audio) {
                return None;
            }
            let src = NodeSource { volume: vol.clone(), id: key.1 };
            let read = |pos: u64, n: usize| -> Option<Vec<u8>> {
                use oexplore_engine::source::ImageSource;
                let n = n.min(vol.data_len(key.1).saturating_sub(pos) as usize);
                let mut buf = vec![0u8; n];
                let mut done = 0;
                while done < n {
                    match src.read_at(pos + done as u64, &mut buf[done..]) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => done += k,
                    }
                }
                buf.truncate(done);
                Some(buf)
            };
            let audio = crate::pochette::lire(&read, vol.data_len(key.1));
            if let Some(img) = audio.image.as_deref().and_then(|b| decode_image(b, cote)) {
                return Some(img);
            }
            crate::apercus::page_audio(ident.type_label(), &audio).map(|p| crate::apercus::dessiner(&p))
        }
        ThumbKind::Document => crate::apercus::page(ev, key, &ident, passwords).map(|p| crate::apercus::dessiner(&p)),
        ThumbKind::Video => {
            if !(ident.by_content && ident.category == Category::Video) {
                return None;
            }
            // D'abord les images clés, décodées en Rust sûr (H.264, HEVC, MPEG-1/2, MPEG-4 Part 2, MJPEG ;
            // MP4, MOV, MKV, WebM, AVI, MPEG-TS, MPEG-PS, FLV, DAV, ASF, MXF, flux bruts) :
            // une seule image complète par scène, sans ffmpeg. Les images
            // identiques sont omises.
            let src = NodeSource { volume: vol.clone(), id: key.1 };
            let mut seule = None;
            if let Ok(found) = crate::imagescles::scenes(&src, if scenes >= 2 { scenes as usize } else { 1 }) {
                let frames: Vec<RgbaImage> = found.into_iter().map(|s| s.image).collect();
                if frames.len() >= 2 {
                    return Some(compose(&frames));
                }
                seule = frames.first().map(|one| {
                    let small = imageops::resize(one, cote.min(one.width()), (one.height() as u64 * cote.min(one.width()) as u64 / one.width().max(1) as u64).max(1) as u32, FilterType::Triangle);
                    egui::ColorImage::from_rgba_unmultiplied([small.width() as usize, small.height() as usize], small.as_raw())
                });
                // Une seule image demandée : c'est fait. Une planche avec une
                // seule image clé décodable (rafraîchissement progressif,
                // vidéo sans autre image clé) : ffmpeg peut faire mieux.
                if scenes < 2 && seule.is_some() {
                    return seule;
                }
            }
            if !media::ffmpeg_available() {
                return seule;
            }
            let Some(media) = media else { return seule };
            let url = media.publish(Arc::new(src));
            let sheet = if scenes >= 2 { scene_sheet(&url, scenes) } else { None };
            let img = sheet.or_else(|| media::frame_at(&url, 1.0, cote)).or_else(|| media::frame_at(&url, 0.0, cote));
            media.release(&url);
            img.or(seule)
        }
    }
}

impl ThumbCache {
    /// `passwords` : ceux des archives de la session, partagés avec l'Aperçu.
    pub fn new(bus: Bus, media: Option<Arc<MediaServer>>, passwords: Passwords) -> Self {
        let queue: Queue = Arc::default();
        let scenes = Arc::new(AtomicU32::new(0));
        for _ in 0..2 {
            let (queue, bus, media, scenes) = (queue.clone(), bus.clone(), media.clone(), scenes.clone());
            std::thread::spawn(move || loop {
                let req = {
                    let (lock, cvar) = &*queue;
                    let mut q = lock.lock().unwrap();
                    while q.is_empty() {
                        q = cvar.wait(q).unwrap();
                    }
                    q.pop().unwrap() // la demande la plus récente d'abord : ce qui est à l'écran
                };
                let wanted = scenes.load(Ordering::Relaxed);
                // Un décodeur qui panique sur un fichier piégé : pas de vignette, et le fil continue.
                let img = catch_unwind(AssertUnwindSafe(|| make(&req, media.as_deref(), wanted))).ok().flatten();
                // Réglage des vidéos changé pendant la fabrication : la vignette a
                // été oubliée, et sera redemandée si elle est encore à l'écran.
                if req.kind == ThumbKind::Video && scenes.load(Ordering::Relaxed) != wanted {
                    continue;
                }
                bus.pour_preuve(req.preuve).send(Msg::Thumb(req.key, img));
            });
        }
        ThumbCache { map: HashMap::new(), queue, frame: 0, scenes, passwords, preuve: 0 }
    }

    /// Oublie les vignettes des documents (pages dessinées) : un mot de passe
    /// d'archive ajouté ou retiré change l'inventaire d'une archive chiffrée.
    /// Elles sont refaites à mesure qu'elles s'affichent.
    pub fn forget_documents(&mut self) {
        self.map.retain(|_, entry| entry.2 != ThumbKind::Document);
        self.queue.0.lock().unwrap().retain(|r| r.kind != ThumbKind::Document);
    }

    /// Vignette des vidéos : planche de `Some(n)` scènes, ou image unique
    /// (`None`). Un changement fait oublier les vignettes vidéo déjà faites ou
    /// en attente ; elles sont refaites à mesure qu'elles s'affichent.
    pub fn set_video_scenes(&mut self, scenes: Option<u32>) {
        let n = scenes.map_or(0, |n| n.clamp(*SCENES.start(), *SCENES.end()));
        if self.scenes.swap(n, Ordering::Relaxed) == n {
            return;
        }
        self.map.retain(|_, entry| entry.2 != ThumbKind::Video);
        self.queue.0.lock().unwrap().retain(|r| r.kind != ThumbKind::Video);
    }

    /// Scènes d'une planche vidéo, telles que réglées ; 0 : une seule image.
    pub fn video_scenes(&self) -> u32 {
        self.scenes.load(Ordering::Relaxed)
    }

    /// À appeler une fois par image affichée.
    pub fn begin_frame(&mut self, bus: &Bus) {
        self.frame += 1;
        // Après un défilement rapide, les demandes anciennes ne sont plus utiles.
        let dropped: Vec<Key> = {
            let mut q = self.queue.0.lock().unwrap();
            if q.len() > 300 {
                let n = q.len() - 150;
                q.drain(..n).map(|r| r.key).collect()
            } else {
                Vec::new()
            }
        };
        if !dropped.is_empty() {
            bus.send(Msg::ThumbsDropped(dropped));
        }
        if self.map.len() > 2500 {
            let limit = self.frame.saturating_sub(300);
            self.map.retain(|_, (state, used, _)| matches!(state, State::Pending) || *used >= limit);
        }
    }

    /// Oublie tout, à la fermeture d'une preuve : les demandes suivantes sont
    /// de la génération `preuve`. Une vignette encore en fabrication pour la
    /// preuve fermée sera écartée à son arrivée, même si un fichier de même
    /// clé de la nouvelle preuve l'attend.
    pub fn clear(&mut self, preuve: u64) {
        self.map.clear();
        self.queue.0.lock().unwrap().clear();
        self.preuve = preuve;
    }

    pub fn forget(&mut self, keys: &[Key]) {
        for k in keys {
            if matches!(self.map.get(k), Some((State::Pending, _, _))) {
                self.map.remove(k);
            }
        }
    }

    pub fn store(&mut self, ctx: &egui::Context, key: Key, img: Option<egui::ColorImage>) {
        // Vignette oubliée entre-temps (image fermée, réglage des vidéos changé) : sans objet.
        let frame = self.frame;
        let Some(entry) = self.map.get_mut(&key) else { return };
        entry.0 = match img {
            Some(img) => State::Ready(ctx.load_texture(format!("thumb-{}-{}", key.0, key.1), img, egui::TextureOptions::LINEAR)),
            None => State::Failed,
        };
        entry.1 = frame;
    }

    /// Retourne la vignette si elle est prête ; sinon la met en fabrication.
    pub fn get(&mut self, ev: &Arc<Evidence>, key: Key, kind: ThumbKind) -> Option<(egui::TextureId, egui::Vec2)> {
        let frame = self.frame;
        match self.map.get_mut(&key) {
            Some((state, used, _)) => {
                *used = frame;
                match state {
                    State::Ready(t) => Some((t.id(), t.size_vec2())),
                    _ => None,
                }
            }
            None => {
                self.map.insert(key, (State::Pending, frame, kind));
                let (lock, cvar) = &*self.queue;
                lock.lock().unwrap().push(Request { key, kind, ev: ev.clone(), passwords: self.passwords.clone(), preuve: self.preuve });
                cvar.notify_one();
                None
            }
        }
    }

    pub fn is_pending(&self, key: Key) -> bool {
        matches!(self.map.get(&key), Some((State::Pending, _, _)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Revue de la passe 62, point 1 : une vignette rendue par les fils de
    /// travail porte la génération de la preuve de sa demande, pas celle du
    /// canal copié au lancement. Après `clear(7)`, la demande est de la preuve 7.
    #[test]
    fn vignette_marquee_de_la_preuve_de_sa_demande() {
        let dir = std::env::temp_dir().join(format!("oexplore-vignette-preuve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.png"), b"pas une image").unwrap();
        let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
        let key = (0u16, (1..ev.volumes[0].catalog.nodes.len() as u32).find(|&i| ev.volumes[0].node(i).name == "a.png").unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let mut cache = ThumbCache::new(Bus::new(tx, egui::Context::default()), None, Passwords::default());
        cache.clear(7);
        assert!(cache.get(&ev, key, ThumbKind::Image).is_none());
        match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("vignette rendue") {
            Msg::DeLaPreuve { preuve, msg } => {
                assert_eq!(preuve, 7);
                assert!(matches!(*msg, Msg::Thumb(k, _) if k == key));
            }
            _ => panic!("vignette sans sa preuve"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Une vidéo reconnue par sa seule extension (signatures pas encore
    /// vérifiées) a sa vignette ; un fichier qui porte l'extension d'une vidéo
    /// sans en être une n'est pas confié à ffmpeg. Sauté si ffmpeg est absent.
    #[test]
    fn vignette_video_sans_verification_des_signatures() {
        let _lock = media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("oexplore-vignette-{}", std::process::id()));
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
        std::fs::write(dir.join("faux.mp4"), b"pas une video, juste du texte".repeat(100)).unwrap();
        media::detect_ffmpeg();
        let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
        let vol = &ev.volumes[0];
        let find = |name: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == name).unwrap();
        // Type d'après l'extension seulement, comme avant toute vérification des signatures.
        let by_ext = oexplore_engine::sig::identify(&[], "mp4");
        assert!(!by_ext.by_content);
        assert!(kind_for(&by_ext) == Some(ThumbKind::Video));
        let server = MediaServer::start().unwrap();
        let thumb = |name: &str, scenes: u32| make(&Request { key: (0, find(name)), kind: ThumbKind::Video, ev: ev.clone(), passwords: Passwords::default(), preuve: 0 }, Some(&server), scenes);
        let img = thumb("clip.mp4", 0).expect("vignette de la vidéo");
        assert_eq!(img.size[0], 160);
        assert!(thumb("clip.mp4", 4).is_some(), "planche de scènes");
        // Du texte sous une extension de vidéo : jamais confié à ffmpeg ; sa
        // vignette est celle de l'Aperçu, une page de texte.
        let faux = thumb("faux.mp4", 0).expect("page de texte");
        assert_eq!(faux.size, [crate::apercus::PORTRAIT.0 as usize, crate::apercus::PORTRAIT.1 as usize]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// H.264 (progressif, MBAFF, trames séparées), HEVC, MPEG-1/2, MPEG-4
    /// Part 2 et MJPEG, en MP4 (fragmenté compris), MOV, MKV, AVI, MPEG-TS,
    /// M2TS, MPEG-PS (DVD, Vidéo CD, Hikvision), FLV, Dahua, ASF, MXF et en
    /// flux bruts : vignette et planche par les
    /// images clés, sans ffmpeg (mode strict), orientation appliquée. Demande
    /// l'exécutable compilé : OEXPLORE_EXE=…/oexplore cargo test.
    #[test]
    fn vignettes_par_les_images_cles_sans_ffmpeg() {
        let _lock = media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if std::env::var_os("OEXPLORE_EXE").is_none() {
            eprintln!("OEXPLORE_EXE absent : essai sauté");
            return;
        }
        let dir = std::env::temp_dir().join(format!("oexplore-vignette-cles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../images-cles/tests/fixtures");
        let videos = [
            ("hevc8.mp4", [160, 120]),
            ("hevcrot.mov", [120, 160]),
            ("mjpeg.mov", [160, 120]),
            ("h264.mp4", [160, 120]),
            ("h264-gris.mp4", [160, 120]),
            ("h264-mbaff.mp4", [160, 120]),
            ("jm-paff.mkv", [192, 128]),
            ("h264.mkv", [160, 120]),
            ("h264.avi", [160, 120]),
            ("h264.ts", [160, 120]),
            ("h264.m2ts", [160, 120]),
            ("hevc.ts", [160, 120]),
            ("mpeg2.ts", [160, 120]),
            ("mpeg2-422.mkv", [160, 120]),
            ("mpeg4.avi", [160, 120]),
            ("xvid.avi", [160, 120]),
            ("mpeg2.vob", [160, 120]),
            ("vcd.dat", [160, 120]),
            ("h264-hikvision.mp4", [160, 120]),
            ("h264.264", [160, 120]),
            ("hevc.265", [160, 120]),
            ("mpeg2.m2v", [160, 120]),
            ("mpeg4.m4v", [160, 120]),
            ("h264.flv", [160, 120]),
            ("hevc.flv", [160, 120]),
            ("h264-frag.mp4", [160, 120]),
            ("h264.dav", [160, 120]),
            ("h264.wmv", [160, 120]),
            ("mpeg2.mxf", [160, 120]),
            ("h263.3gp", [176, 144]),
            ("h263p-aic.mov", [160, 120]),
            ("sorenson.flv", [160, 120]),
            ("divx3.avi", [160, 120]),
            ("msmpeg4v2.avi", [160, 120]),
            ("wmv1.wmv", [160, 120]),
            ("wmv2-filtre.wmv", [160, 120]),
            ("prores.mov", [128, 96]),
            ("vp8-mire.webm", [176, 144]),
            ("vp8-essais.ivf", [112, 80]),
            ("vp9.webm", [96, 64]),
            ("vp9-10b.mp4", [96, 64]),
            ("vp9-rvb-12b.mkv", [96, 64]),
            ("vp9-arf.ivf", [64, 48]),
            ("theora.ogv", [160, 120]),
            ("theora-444.mkv", [176, 144]),
            ("vp8.ogv", [176, 144]),
            ("wmv3.avi", [176, 144]),
            ("wmv3-simple.wmv", [176, 144]),
            ("vc1.wmv", [176, 144]),
            ("vc1-dquant.mp4", [176, 144]),
            ("vc1-sans-codes.avi", [192, 144]),
            ("vc1-trames.mkv", [176, 144]),
            ("rv20.rm", [160, 120]),
            ("rv10-essais.rm", [176, 144]),
            ("rv40-essais.rm", [176, 144]),
            ("rv30-debordements.rm", [96, 64]),
            ("rv40.mkv", [96, 64]),
            ("av1-intra.webm", [96, 64]),
            ("av1-10b.mp4", [96, 64]),
            ("av1.flv", [96, 64]),
            ("vp6f.flv", [96, 64]),
            ("vp6a.flv", [96, 64]),
            ("vp6.avi", [92, 60]),
            ("cinepak.avi", [64, 48]),
            ("cinepak-palette.mov", [96, 64]),
        ];
        for f in videos.iter().map(|v| v.0).chain(["hevctranches.mp4", "ffv1.avi"]) {
            std::fs::copy(fixtures.join(f), dir.join(f)).unwrap();
        }
        media::set_strict(true); // ni ffmpeg ni libmpv
        let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
        let vol = &ev.volumes[0];
        let find = |name: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == name).unwrap();
        let thumb = |name: &str, scenes: u32| make(&Request { key: (0, find(name)), kind: ThumbKind::Video, ev: ev.clone(), passwords: Passwords::default(), preuve: 0 }, None, scenes);
        let resultats = videos.map(|(f, taille)| {
            let une = thumb(f, 0).map(|i| i.size);
            let planche = thumb(f, 4).map(|i| i.size);
            (f, taille, une, planche)
        });
        // Plusieurs tranches filtrées (refusé par le décodeur) ; FFV1 (non
        // couvert) : pas de ffmpeg pour prendre le relais.
        let tranches = thumb("hevctranches.mp4", 0);
        let ffv1 = thumb("ffv1.avi", 4);
        media::set_strict(false);
        let _ = std::fs::remove_dir_all(&dir);
        for (f, taille, une, planche) in resultats {
            assert_eq!(une, Some(taille), "{f} : vignette");
            let planche = planche.unwrap_or_else(|| panic!("{f} : planche"));
            assert!(planche[0] > taille[0] || planche[1] > taille[1], "{f} : planche {planche:?}");
        }
        assert!(tranches.is_none());
        assert!(ffv1.is_none(), "FFV1 : non couvert, et pas de ffmpeg");
    }

    /// ZIP sans compression, fait ici.
    fn zip_stocke(entrees: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data) in entrees {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let (crc, n, off) = (crc.sum(), data.len() as u32, out.len() as u32);
            out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x21\x00");
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x21\x00");
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&n.to_le_bytes());
            central.extend_from_slice(&n.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let (cd_off, cd_len) = (out.len() as u32, central.len() as u32);
        out.extend(central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&(entrees.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entrees.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(RgbaImage::from_pixel(w, h, Rgba([20, 120, 200, 255]))).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    /// Tout fichier dont l'Aperçu montre quelque chose a sa vignette : texte,
    /// HTML (texte extrait, jamais le script), JSON mis en forme, RTF, DOCX,
    /// ZIP, EML, mbox, MP3 (pochette), WAV (étiquettes et durée) ; le type est
    /// vérifié au contenu (un PNG sous « .bin », du texte sous « .jpg ») ; un
    /// programme ou un contenu inconnu n'en a pas.
    #[test]
    fn vignettes_de_tout_ce_que_l_apercu_montre() {
        let dir = std::env::temp_dir().join(format!("oexplore-vignettes-docs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = |name: &str, data: &[u8]| std::fs::write(dir.join(name), data).unwrap();
        w("notes.txt", "Procès-verbal de saisie\nLigne deux\n\tindentée\n".repeat(20).as_bytes());
        w("page.html", b"<html><head><title>Accueil du site</title><script>alert('jamais')</script></head><body><p>Bienvenue</p><p>Contact</p></body></html>");
        w("donnees.json", br#"{"nom":"Dupont","pieces":[1,2,3]}"#);
        w("rapport.rtf", br"{\rtf1\ansi Rapport d'expertise\par Le support a \'e9t\'e9 remis.\par}");
        let docx = zip_stocke(&[
            ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#),
            ("word/document.xml", br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Constat de remise</w:t></w:r></w:p><w:p><w:r><w:t>Deux disques durs.</w:t></w:r></w:p></w:body></w:document>"#),
        ]);
        w("constat.docx", &docx);
        w("archive.zip", &zip_stocke(&[("docs/lettre.txt", b"Bonjour"), ("photo.png", &png(2, 2))]));
        w("message.eml", b"From: Alice <alice@exemple.fr>\r\nTo: Bob <bob@exemple.fr>\r\nSubject: Rendez-vous lundi\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBonjour Bob,\r\nA lundi.\r\n");
        w("boite.mbox", b"From alice@exemple.fr Mon Jan  1 10:00:00 2024\nFrom: alice@exemple.fr\nSubject: Premier\n\nTexte\n\nFrom bob@exemple.fr Tue Jan  2 11:00:00 2024\nFrom: bob@exemple.fr\nSubject: Second\n\nTexte\n");
        // MP3 : étiquette ID3v2.3 avec une pochette PNG de 5 × 4, puis une trame.
        let cover = png(5, 4);
        let mut apic = b"\0image/png\0\x03\0".to_vec();
        apic.extend_from_slice(&cover);
        let mut frame = b"APIC".to_vec();
        frame.extend_from_slice(&(apic.len() as u32).to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend(apic);
        let n = frame.len() as u32;
        let mut mp3 = vec![b'I', b'D', b'3', 3, 0, 0, (n >> 21) as u8 & 0x7F, (n >> 14) as u8 & 0x7F, (n >> 7) as u8 & 0x7F, n as u8 & 0x7F];
        mp3.extend(frame);
        for _ in 0..20 {
            let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
            f.resize(417, 0x55);
            mp3.extend(f);
        }
        w("chanson.mp3", &mp3);
        // WAV sans étiquette : 2 s de silence à 8 kHz, mono.
        let mut wav = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        wav.extend_from_slice(&8000u32.to_le_bytes());
        wav.extend_from_slice(&16_000u32.to_le_bytes());
        wav.extend_from_slice(b"\x02\0\x10\0data");
        wav.extend_from_slice(&32_000u32.to_le_bytes());
        wav.resize(wav.len() + 32_000, 0);
        w("enregistrement.wav", &wav);
        w("photo.bin", &png(7, 3));
        w("notes.jpg", "Ce n'est pas une image.\nSeulement du texte.\n".repeat(30).as_bytes());
        let mut exe = b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xFF\xFF\0\0".to_vec();
        exe.resize(512, 0);
        w("programme.exe", &exe);
        let mut x = 0x1234_5678u32;
        let bruit: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 3) as u8
            })
            .collect();
        w("inconnu.xyz", &bruit);

        let ev = Arc::new(oexplore_engine::logical::open_logical(&dir, &|_, _, _| {}).unwrap());
        let vol = &ev.volumes[0];
        let find = |name: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == name).unwrap();
        let pw = Passwords::default();
        // Ce que la cellule demande, d'après le type tiré de l'extension (signatures pas encore vérifiées).
        let par_extension = |name: &str| oexplore_engine::sig::identify(&[], &vol.node(find(name)).ext());
        let vignette = |name: &str| {
            let kind = kind_for(&par_extension(name))?;
            make(&Request { key: (0, find(name)), kind, ev: ev.clone(), passwords: pw.clone(), preuve: 0 }, None, 0)
        };
        let page = |name: &str| crate::apercus::page(&ev, (0, find(name)), &crate::jobs::identify(&ev, (0, find(name))), &pw);
        let portrait = [crate::apercus::PORTRAIT.0 as usize, crate::apercus::PORTRAIT.1 as usize];
        use crate::apercus::{Famille, Ligne};
        let lignes = |name: &str| page(name).unwrap_or_else(|| panic!("{name} : pas de page")).lignes;
        let texte_de = |l: &[Ligne]| format!("{l:?}");

        for name in ["notes.txt", "page.html", "donnees.json", "rapport.rtf", "constat.docx", "archive.zip", "message.eml", "boite.mbox", "enregistrement.wav", "notes.jpg"] {
            let img = vignette(name).unwrap_or_else(|| panic!("{name} : pas de vignette"));
            assert_eq!(img.size, portrait, "{name}");
        }
        assert!(lignes("notes.txt").contains(&Ligne::Code("Procès-verbal de saisie".into())));
        let html = page("page.html").unwrap();
        assert!(html.bandeau.contains("texte extrait"), "{}", html.bandeau);
        assert_eq!(html.lignes[0], Ligne::Intertitre("Accueil du site".into()));
        assert!(!texte_de(&html.lignes).contains("alert"), "{:?}", html.lignes);
        let json = page("donnees.json").unwrap();
        assert!(json.bandeau.ends_with("mis en forme") && json.lignes.len() > 3, "{json:?}");
        let rtf = page("rapport.rtf").unwrap();
        assert_eq!(rtf.famille, Famille::Document);
        assert!(texte_de(&rtf.lignes).contains("Rapport d'expertise") && texte_de(&rtf.lignes).contains("été remis"), "{:?}", rtf.lignes);
        let d = page("constat.docx").unwrap();
        assert_eq!(d.famille, Famille::Document);
        assert!(texte_de(&d.lignes).contains("Constat de remise"), "{:?}", d.lignes);
        let z = page("archive.zip").unwrap();
        assert_eq!(z.famille, Famille::Conteneur);
        assert!(z.bandeau.starts_with("ZIP") && texte_de(&z.lignes).contains("docs/lettre.txt"), "{z:?}");
        let m = page("message.eml").unwrap();
        assert_eq!((m.famille, &m.lignes[0]), (Famille::Courriel, &Ligne::Intertitre("Rendez-vous lundi".into())));
        assert!(texte_de(&m.lignes).contains("alice@exemple.fr") && texte_de(&m.lignes).contains("Bonjour Bob"), "{:?}", m.lignes);
        let b = page("boite.mbox").unwrap();
        assert!(b.bandeau.contains("2 message(s)"), "{}", b.bandeau);
        assert!(matches!(&b.lignes[1], Ligne::Element { titre, .. } if titre == "Second"), "{:?}", b.lignes);
        // MP3 : sa pochette, à sa taille.
        assert_eq!(vignette("chanson.mp3").map(|i| i.size), Some([5, 4]));
        // WAV : la carte, avec la durée.
        let a = crate::pochette::lire(&|p, n| vol.read_head(find("enregistrement.wav"), (p as usize).saturating_add(n)).ok().map(|b| b.get(p as usize..).unwrap_or(&[]).to_vec()), vol.data_len(find("enregistrement.wav")));
        let carte = crate::apercus::page_audio("WAV", &a).unwrap();
        assert!(carte.lignes.contains(&Ligne::Champ("Durée".into(), "2 s".into())), "{:?}", carte.lignes);
        // Le contenu décide : un PNG sous « .bin » est une image, du texte sous « .jpg » une page.
        assert_eq!(vignette("photo.bin").map(|i| i.size), Some([7, 3]));
        assert!(page("notes.jpg").is_some());
        // Ni programme ni contenu inconnu : pas de vignette.
        assert_eq!(kind_for(&par_extension("programme.exe")), None);
        assert!(make(&Request { key: (0, find("programme.exe")), kind: ThumbKind::Document, ev: ev.clone(), passwords: pw.clone(), preuve: 0 }, None, 0).is_none());
        assert!(vignette("inconnu.xyz").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grilles_de_scenes() {
        let wide = 16.0 / 9.0;
        assert_eq!(grid(6, wide), (2, 3));
        assert_eq!(grid(6, 9.0 / 16.0), (3, 2));
        assert_eq!(grid(6, 4.0 / 3.0), (2, 3));
        assert_eq!(grid(4, wide), (2, 2));
        assert_eq!(grid(2, wide), (1, 2));
        assert_eq!(grid(16, wide), (3, 6));
        assert_eq!(grid(6, f64::NAN), (2, 3));
        // Vidéos en hauteur plus étroites que 9:16 (enregistrements d'écran de
        // téléphone) : 3 + 3, jamais 4 + 2.
        for aspect in [0.6, 9.0 / 16.0, 0.5, 9.0 / 19.5, 0.4] {
            assert_eq!(grid(6, aspect), (3, 2), "proportions {aspect}");
        }
        // Six scènes : quelles que soient les proportions, une grille pleine,
        // car il en existe toujours une qui couvre au moins autant de place.
        for i in 1..=60 {
            let aspect = i as f64 / 12.0;
            let (c, r) = grid(6, aspect);
            assert_eq!(c * r, 6, "proportions {aspect} : {c}×{r}");
        }
        for n in SCENES {
            for aspect in [9.0 / 19.5, 9.0 / 16.0, 1.0, 4.0 / 3.0, wide, 2.39] {
                let (c, r) = grid(n as usize, aspect);
                // Assez de cases, et pas de rangée entièrement vide.
                assert!(c * r >= n as usize && c * (r - 1) < n as usize, "{n} à {aspect} : {c}×{r}");
            }
        }
    }

    #[test]
    fn planche_composee() {
        let frame = |w, h, v| RgbaImage::from_pixel(w, h, Rgba([v, v, v, 255]));
        // Cinq scènes 16:9 : grille 2×3, dernière rangée centrée.
        let frames: Vec<RgbaImage> = (0..5).map(|i| frame(320, 180, 50 + i * 40)).collect();
        let sheet = compose(&frames);
        let [w, h] = sheet.size;
        assert!(w as u32 <= SHEET && h as u32 <= SHEET);
        assert!(w > h, "{w}×{h}");
        // Centre de la dernière rangée : la cinquième scène, pas du noir.
        let px = sheet.pixels[(h - 10) * w + w / 2];
        assert_eq!(px.r(), 50 + 4 * 40);
        // Une scène d'autres proportions reste dans sa case, centrée.
        let mixed = vec![frame(320, 180, 200), frame(180, 320, 100)];
        let sheet = compose(&mixed);
        assert!(sheet.size[0] as u32 <= SHEET && sheet.size[1] as u32 <= SHEET);
    }
}

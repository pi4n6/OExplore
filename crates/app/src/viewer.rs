//! Vue individuelle : un lecteur par famille de fichiers.
//!
//! Le contenu est toujours chargé par un fil de travail. Rien de ce qui vient
//! de la preuve n'est exécuté ni ne déclenche d'accès réseau : le HTML est
//! montré comme texte extrait ou comme source, jamais interprété ; un document
//! bureautique est lu comme une structure, sans macro, champ ni lien externe.
//! Un conteneur (archive, fichier OLE) montre la liste de ses objets enfants,
//! qu'un bouton extrait dans l'arborescence. Un fichier pair à pair (torrent,
//! reprise d'un client, `.met` d'eMule…) montre sa fiche (`p2pview`) ; un
//! téléchargement incomplet, ce que l'on sait du fichier attendu.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use oexplore_engine::catalog::{fmt_size, fmt_time, NodeSource, F_ARCHIVE_ENCRYPTED, F_EMBED_RAW, F_SYMLINK};
use oexplore_engine::container;
use oexplore_engine::catalog::Volume;
use oexplore_engine::office::{self, Block, PartKind, Style};
use oexplore_engine::p2p::{self, noms as p2p_noms};
use oexplore_engine::sig::{Category, Ident};
use oexplore_engine::Evidence;

use crate::dates::Horloge;

use crate::images;
use crate::jobs::{self, Bus, Key, Msg};
use crate::media::{self, MediaServer, VideoInfo, VideoPlayer};
use crate::mpv::{self, MpvPlayer};
use crate::thumbs::render_pdf;

const TEXT_LIMIT: usize = 512 << 10;
const MEDIA_LIMIT: u64 = 256 << 20;
/// Au-delà, l'aperçu ne parcourt pas une base SQLite en entier : le traitement
/// d'extraction, interruptible, s'en charge.
const DATABASE_PREVIEW_LIMIT: u64 = 1 << 30;

pub enum Loaded {
    Image { img: egui::ColorImage, dims: (u32, u32) },
    Text { text: String, truncated: bool, label: &'static str },
    Html { source: String, plain: String, truncated: bool },
    Pdf { img: egui::ColorImage, page: usize, pages: usize },
    /// Lecture par libmpv : audio ou vidéo, avec le son.
    Media { url: String, audio_only: bool },
    /// Repli sans libmpv : images décodées par ffmpeg, sans le son.
    Video { url: String, info: VideoInfo, poster: Option<egui::ColorImage> },
    /// Document bureautique : texte, tableaux, feuilles, diapositives.
    Office(Box<office::Document>),
    /// Conteneur : inventaire de ses objets enfants.
    Archive(Box<ArchiveView>),
    /// Fichier pair à pair : sa fiche (résumé, tableaux, arbre du bencode).
    PairAPair(Box<p2p::Fiche>),
    Message(String),
}

/// Inventaire d'un conteneur, pour l'affichage.
pub struct ArchiveView {
    pub format: &'static str,
    /// Base de données (SQLite, cache de miniatures) : ses enfants sont les
    /// fichiers trouvés dans ses cellules, pas des entrées d'archive.
    pub database: bool,
    /// (chemin, dossier ?, taille, modifié, drapeaux)
    pub entries: Vec<(String, bool, u64, Option<i64>, u32)>,
    pub notes: Vec<String>,
}

/// Ce que l'utilisateur demande depuis le lecteur.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ViewAction {
    None,
    Hex,
    /// Extraire les objets enfants du fichier affiché, puis les ouvrir.
    Expand,
    /// Ouvrir le contenu (déjà extrait) du fichier affiché, comme un dossier.
    OpenChildren,
}

enum Content {
    Empty,
    Loading,
    Image { tex: egui::TextureHandle, dims: (u32, u32) },
    Text { text: String, truncated: bool, label: &'static str },
    Html { source: String, plain: String, truncated: bool, show_source: bool },
    Pdf { tex: egui::TextureHandle, page: usize, pages: usize },
    Media(Box<MpvPlayer>),
    Video(Box<VideoPlayer>),
    Office { doc: Box<office::Document>, part: usize },
    Archive(Box<ArchiveView>),
    PairAPair(Box<crate::p2pview::Vue>),
    Message(String),
}

/// Ce dont le lecteur a besoin pour charger un fichier.
pub struct ViewCtx<'a> {
    pub bus: &'a Bus,
    pub ev: &'a Arc<Evidence>,
    pub media: &'a Option<Arc<MediaServer>>,
    pub ident: Option<Ident>,
    /// Vignette d'une vidéo, montrée avant sa lecture (panneau Aperçu).
    pub cover: media::Cover,
    /// Mots de passe des archives chiffrées (session).
    pub passwords: &'a container::Passwords,
    /// Fuseau et format des dates, pour les dates qu'un fichier contient.
    pub horloge: &'a Horloge,
}

pub struct ViewerState {
    key: Option<Key>,
    serial: u64,
    content: Content,
    pdf_page: usize,
}

impl Default for ViewerState {
    fn default() -> Self {
        ViewerState { key: None, serial: 0, content: Content::Empty, pdf_page: 0 }
    }
}

/// Texte d'un fichier : UTF-16 (avec ou sans indicateur d'ordre), sinon UTF-8
/// toléré ; retours chariot retirés, octets nuls rendus visibles.
pub(crate) fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        return oexplore_engine::catalog::utf16le(rest);
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    if oexplore_engine::sig::looks_utf16le(bytes) {
        return oexplore_engine::catalog::utf16le(bytes).replace('\r', "");
    }
    String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).replace('\r', "").replace('\0', "␀")
}

/// Extrait le texte lisible d'une page HTML, sans rien interpréter.
pub(crate) fn html_to_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    let bytes = html.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &lower[i..];
            // Le contenu des scripts et des styles n'est pas du texte.
            let skip_to = ["script", "style"].iter().find_map(|t| {
                rest.starts_with(&format!("<{t}")).then(|| rest.find(&format!("</{t}")).map_or(bytes.len(), |p| i + p))
            });
            if let Some(p) = skip_to {
                i = p;
            }
            let end = html[i..].find('>').map_or(bytes.len(), |p| i + p + 1);
            let tag = lower[i..end].trim_start_matches(['<', '/']).split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("").to_string();
            if matches!(tag.as_str(), "p" | "br" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "table" | "title" | "section" | "article") && !out.ends_with('\n') {
                out.push('\n');
            }
            i = end;
        } else {
            let end = html[i..].find('<').map_or(bytes.len(), |p| i + p);
            out.push_str(&html[i..end]);
            i = end;
        }
    }
    let mut text = out;
    for (from, to) in [("&nbsp;", " "), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&eacute;", "é"), ("&egrave;", "è"), ("&agrave;", "à"), ("&amp;", "&")] {
        text = text.replace(from, to);
    }
    // Lignes vides consécutives réduites à une seule.
    let mut lines: Vec<&str> = Vec::new();
    for l in text.lines().map(str::trim) {
        if !(l.is_empty() && lines.last().is_some_and(|p| p.is_empty())) {
            lines.push(l);
        }
    }
    lines.join("\n").trim().to_string()
}

/// Document bureautique, que l'Aperçu lit comme une structure (texte,
/// tableaux, feuilles, diapositives) : d'après son type, ou son extension tant
/// que son contenu n'a pas été identifié. Un message Outlook (fichier OLE lui
/// aussi) n'en est pas un.
pub(crate) fn is_office(ident: &Ident, ext: &str) -> bool {
    let name = ident.type_name();
    let office_type = matches!(name, "Word (DOCX)" | "Excel (XLSX)" | "PowerPoint (PPTX)" | "OpenDocument" | "RTF") || ident.is_a("Office 97-2003 (OLE)");
    let office_ext = !ident.by_content && matches!(ext, "docx" | "docm" | "dotx" | "xlsx" | "xlsm" | "pptx" | "pptm" | "ppsx" | "odt" | "ods" | "odp" | "odg" | "doc" | "xls" | "ppt" | "rtf");
    (office_type || office_ext) && name != "Message Outlook (MSG)"
}

fn load(ev: &Arc<Evidence>, key: Key, ident: Option<Ident>, pdf_page: usize, media: &Option<Arc<MediaServer>>, passwords: &container::Passwords) -> Loaded {
    let vol = &ev.volumes[key.0 as usize];
    let len = vol.data_len(key.1);
    if len == 0 {
        let node = vol.node(key.1);
        return Loaded::Message(if node.size == 0 {
            tr!("Fichier vide.", "Empty file.").into()
        } else {
            tr!("Les métadonnées de ce fichier existent encore, mais plus aucun pointeur ne mène à son contenu.", "The metadata of this file still exist, but no pointer leads to its content any more.").into()
        });
    }
    let ident = ident.unwrap_or_else(|| jobs::identify(ev, key));
    let name = ident.type_name();
    let read = |max: usize| vol.read_head(key.1, max).map_err(|e| Loaded::Message(trf!("Lecture impossible : {e}", "Cannot read: {e}")));

    // Pair à pair : la fiche du format, lue en entier.
    if p2p::lisible(name) {
        if len > MEDIA_LIMIT {
            return Loaded::Message(trf!("{} trop volumineux pour l'aperçu (plus de 256 Mio). La vue hexadécimale montre son contenu.", "{} too large for the preview (more than 256 MiB). The hexadecimal view shows its content.", ident.type_label()));
        }
        let bytes = match read(usize::MAX) {
            Ok(b) => b,
            Err(m) => return m,
        };
        return match p2p::lire(&bytes, &vol.node(key.1).name, name) {
            Ok(mut fiche) => {
                if name == p2p_noms::PART_MET {
                    donnees_a_cote(vol, key.1, &mut fiche);
                }
                Loaded::PairAPair(Box::new(fiche))
            }
            Err(e) => Loaded::Message(trf!("{} : lecture impossible ({e}). La vue hexadécimale montre son contenu brut.", "{}: cannot read ({e}). The hexadecimal view shows its raw content.", ident.type_label())),
        };
    }
    // Téléchargement incomplet dont le début n'a pas de format reconnu.
    if matches!(name, p2p_noms::INCOMPLET | p2p_noms::PART) {
        return Loaded::PairAPair(Box::new(incomplet(vol, key.1, len)));
    }

    if name == "PDF" {
        if len > MEDIA_LIMIT {
            return Loaded::Message(tr!("PDF trop volumineux pour l'aperçu (plus de 256 Mio). Exportez-le pour le consulter.", "PDF too large for the preview (more than 256 MiB). Export it to view it.").into());
        }
        return match read(usize::MAX) {
            Ok(bytes) => match render_pdf(bytes, pdf_page, 1400.0) {
                Ok((img, pages)) => Loaded::Pdf { img, page: pdf_page, pages },
                Err(e) => Loaded::Message(trf!("Aperçu PDF impossible : {e}.", "PDF preview impossible: {e}.")),
            },
            Err(m) => m,
        };
    }
    if matches!(ident.category, Category::Video | Category::Audio) && ident.by_content {
        let audio_only = ident.category == Category::Audio;
        let Some(server) = media.as_ref() else {
            return Loaded::Message(tr!("Lecteur indisponible : le service local de diffusion n'a pas pu démarrer.", "Player unavailable: the local streaming service could not start.").into());
        };
        let url = server.publish(Arc::new(NodeSource { volume: vol.clone(), id: key.1 }));
        if mpv::available() {
            return Loaded::Media { url, audio_only };
        }
        if audio_only || !media::ffmpeg_available() {
            server.release(&url);
            return Loaded::Message(
                tr!("La lecture audio et vidéo demande libmpv (lecteur intégré, avec le son) ou à défaut ffmpeg (vidéo muette). \
                 Aucun des deux n'a été trouvé sur ce poste. Vous pouvez aussi exporter le fichier.", "Audio and video playback requires libmpv (built-in player, with sound) or failing that ffmpeg (silent video). Neither was found on this computer. You can also export the file.")
                    .into(),
            );
        }
        return match media::probe(&url) {
            Some(info) => {
                let poster = media::frame_at(&url, 0.0, 960);
                Loaded::Video { url, info, poster }
            }
            None => {
                server.release(&url);
                Loaded::Message(tr!("ffmpeg ne reconnaît aucune piste vidéo dans ce fichier (incomplet ou endommagé ?).", "ffmpeg recognizes no video track in this file (incomplete or damaged?).").into())
            }
        };
    }
    if ident.category == Category::Image && name != "SVG" {
        if len > MEDIA_LIMIT {
            return Loaded::Message(tr!("Image trop volumineuse pour l'aperçu (plus de 256 Mio).", "Image too large for the preview (more than 256 MiB).").into());
        }
        // HEIC compris ; orientation EXIF appliquée ; dimensions d'origine, avant réduction.
        return match read(usize::MAX) {
            Ok(bytes) => match images::decode(&bytes, 4096) {
                Ok(d) => Loaded::Image { img: d.image, dims: d.dims },
                Err(e) if e.starts_with(images::avif_not_covered()) => {
                    Loaded::Message(trf!("Image AVIF : {e}. Exportez-la pour l'ouvrir dans un autre logiciel ; la vue hexadécimale montre son contenu.", "AVIF image: {e}. Export it to open it in another program; the hexadecimal view shows its content."))
                }
                Err(e) => Loaded::Message(trf!("Image {name} illisible : {e}. Le fichier est peut-être incomplet ; la vue hexadécimale montre son contenu.", "Image {name} unreadable: {e}. The file may be incomplete; the hexadecimal view shows its content.")),
            },
            Err(m) => m,
        };
    }
    // Documents bureautiques : lus en entier, puis analysés.
    let ext = vol.node(key.1).ext();
    if is_office(&ident, &ext) {
        if len > MEDIA_LIMIT {
            return Loaded::Message(tr!("Document trop volumineux pour l'aperçu (plus de 256 Mio). Exportez-le pour le consulter.", "Document too large for the preview (more than 256 MiB). Export it to view it.").into());
        }
        let bytes = match read(usize::MAX) {
            Ok(b) => b,
            Err(m) => return m,
        };
        match office::open(&bytes, &ext) {
            Ok(doc) => return Loaded::Office(Box::new(doc)),
            // Fichier OLE sans document Office (MSI, Thumbs.db…) : sa structure, plus bas.
            Err(_) if bytes.starts_with(b"\xD0\xCF\x11\xE0") => {}
            Err(e) => return Loaded::Message(trf!("{name} : lecture impossible ({e}). La vue hexadécimale montre son contenu brut.", "{name}: cannot read ({e}). The hexadecimal view shows its raw content.")),
        }
    }
    // Conteneur : la liste de ses objets enfants.
    let head = match read(4096) {
        Ok(b) => b,
        Err(m) => return m,
    };
    if let Some(format) = container::detect(&head, &ext) {
        if format == container::Format::Sqlite && len > DATABASE_PREVIEW_LIMIT {
            return Loaded::Message(trf!(
                "Base SQLite de {} : l'aperçu ne la parcourt pas. « Extraire les objets enfants » (menu contextuel ou panneau Propriétés) y cherche les fichiers rangés dans ses cellules, notamment les images.", "SQLite database of {}: the preview does not browse it. “Extract child objects” (context menu or Properties panel) searches it for the files stored in its cells, images in particular.",
                fmt_size(len)
            ));
        }
        return match container::list(vol, key.1, format, container::CrcPolicy::Off, passwords, &AtomicBool::new(false)) {
            Ok(l) => Loaded::Archive(Box::new(ArchiveView {
                format: l.format,
                database: matches!(format, container::Format::Sqlite | container::Format::ThumbCache) || l.format == "Thumbs.db",
                entries: l
                    .children
                    .into_iter()
                    .map(|c| {
                        let raw = c.flags & (F_EMBED_RAW | F_ARCHIVE_ENCRYPTED | F_SYMLINK);
                        (c.path.join("/"), c.is_dir, c.size, c.modified, raw)
                    })
                    .collect(),
                notes: l.notes,
            })),
            Err(e) => Loaded::Message(trf!("{} illisible : {e}. La vue hexadécimale montre son contenu brut.", "{} unreadable: {e}. The hexadecimal view shows its raw content.", format.label())),
        };
    }
    // Tout le reste : du texte si cela en a l'air.
    let bytes = match read(TEXT_LIMIT) {
        Ok(b) => b,
        Err(m) => return m,
    };
    let truncated = len as usize > bytes.len();
    let looks_text = ident.by_content && ident.ftype.is_some_and(|t| t.is_text());
    if !looks_text {
        let what = if name.is_empty() { tr!("Type non reconnu", "Type not recognized").to_string() } else { name.to_string() };
        return Loaded::Message(trf!("{what} : pas d'aperçu pour ce format. La vue hexadécimale montre son contenu brut.", "{what}: no preview for this format. The hexadecimal view shows its raw content."));
    }
    let text = decode_text(&bytes);
    if ident.is_a("HTML") {
        return Loaded::Html { plain: html_to_text(&text), source: text, truncated };
    }
    if ident.is_a("JSON") && !truncated {
        return match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => Loaded::Text { text: serde_json::to_string_pretty(&v).unwrap_or(text), truncated, label: tr!("JSON mis en forme", "Formatted JSON") },
            Err(_) => Loaded::Text { text, truncated, label: tr!("JSON (syntaxe invalide, affiché tel quel)", "JSON (invalid syntax, shown as is)") },
        };
    }
    Loaded::Text { text, truncated, label: tr!("Texte", "Text") }
}

/// Fichier du même dossier, d'après son nom (casse ignorée).
fn voisin(vol: &Volume, id: u32, nom: &str) -> Option<u32> {
    let parent = vol.node(id).parent;
    vol.catalog.children(parent).iter().copied().find(|&c| c != id && !vol.node(c).is_dir && vol.node(c).name.eq_ignore_ascii_case(nom))
}

/// `NNN.part.met` d'eMule : le fichier de données qu'il décrit, à côté, s'il y est.
fn donnees_a_cote(vol: &Volume, id: u32, fiche: &mut p2p::Fiche) {
    let nom = &vol.node(id).name;
    let Some(i) = nom.to_lowercase().find(".part.met") else { return };
    let donnees = &nom[..i + 5];
    let valeur = match voisin(vol, id, donnees) {
        Some(d) => trf!("présent : {donnees} ({})", "present: {donnees} ({})", fmt_size(vol.data_len(d))),
        None => trf!("absent : {donnees} n'est pas dans ce dossier", "absent: {donnees} is not in this folder"),
    };
    fiche.resume.insert(fiche.resume.len().min(5), p2p::Champ::new(tr!("Fichier de données", "Data file"), p2p::Valeur::Texte(valeur)));
}

/// Blocs de 64 Kio lus au plus pour compter ceux qui sont nuls : au-delà
/// (plus de 64 Mio), autant de blocs répartis sur tout le fichier.
const BLOCS_LUS_MAX: u64 = 1024;

/// Téléchargement incomplet sans format reconnu : le fichier attendu, le
/// logiciel, la part des blocs nuls, et, pour eMule, son `.part.met`.
fn incomplet(vol: &Volume, id: u32, len: u64) -> p2p::Fiche {
    let node = vol.node(id);
    let (client, attendu) = p2p::telechargement_incomplet(&node.name).unwrap_or((tr!("logiciel inconnu", "unknown software"), node.name.clone()));
    let mut f = p2p::Fiche { format: trf!("Téléchargement incomplet ({client})", "Incomplete download ({client})"), ..Default::default() };
    let champ = |f: &mut p2p::Fiche, nom: &str, v: p2p::Valeur| f.resume.push(p2p::Champ::new(nom, v));
    f.notes.push(
        tr!(
            "Fichier en cours de téléchargement : son contenu est celui du fichier attendu, en partie seulement. Son début n'a pas de format reconnu (pas encore reçu, ou format sans signature) ; la vue hexadécimale montre ce qu'il contient. Les blocs entièrement nuls sont le plus souvent des parties pas encore reçues, quand le logiciel réserve la place du fichier entier.",
            "File being downloaded: its content is that of the expected file, only in part. Its beginning has no recognized format (not received yet, or format without a signature); the hexadecimal view shows what it contains. Entirely zero blocks are most often parts not received yet, when the software reserves the space of the whole file."
        )
        .into(),
    );
    if attendu != node.name {
        champ(&mut f, tr!("Fichier attendu (d'après le nom)", "Expected file (from the name)"), p2p::Valeur::Texte(attendu.clone()));
    }
    champ(&mut f, tr!("Logiciel (d'après l'extension)", "Software (from the extension)"), p2p::Valeur::Texte(client.into()));
    champ(&mut f, tr!("Taille actuelle", "Current size"), p2p::Valeur::Taille(len));
    // Blocs entièrement nuls : tous jusqu'à 64 Mio, sinon un échantillon réparti.
    const BLOC: u64 = 64 << 10;
    let total = len.div_ceil(BLOC);
    let pas = total.div_ceil(BLOCS_LUS_MAX).max(1);
    let (mut nuls, mut lus) = (0u64, 0u64);
    let mut buf = vec![0u8; BLOC as usize];
    for k in (0..total).step_by(pas as usize) {
        let off = k * BLOC;
        let n = (len - off).min(BLOC) as usize;
        if vol.read_node(id, off, &mut buf[..n]).is_err() {
            break;
        }
        lus += 1;
        nuls += u64::from(buf[..n].iter().all(|&b| b == 0));
    }
    if lus > 0 {
        champ(&mut f, tr!("Blocs de 64 Kio entièrement nuls", "Entirely zero 64 KiB blocks"), p2p::Valeur::Part(nuls as f64 / lus as f64));
        if pas > 1 {
            f.notes.push(trf!(
                "Part des blocs nuls estimée sur {lus} blocs répartis dans le fichier (un sur {pas}).",
                "Share of zero blocks estimated on {lus} blocks spread over the file (one in {pas})."
            ));
        }
    }
    // eMule : le nom réel n'est que dans « NNN.part.met », à côté.
    if node.name.to_lowercase().ends_with(".part") {
        let met = format!("{}.met", node.name);
        if let Some(m) = voisin(vol, id, &met).filter(|&m| vol.data_len(m) <= 16 << 20) {
            match vol.read_head(m, vol.data_len(m) as usize).map_err(|e| e.to_string()).and_then(|b| p2p::lire(&b, &met, p2p_noms::PART_MET)) {
                Ok(suivi) => {
                    champ(&mut f, tr!("Suivi eMule (à côté)", "eMule tracking file (alongside)"), p2p::Valeur::Texte(met.clone()));
                    f.resume.extend(suivi.resume);
                    f.tableaux.extend(suivi.tableaux);
                }
                Err(e) => f.notes.push(trf!("{met}, à côté, est illisible : {e}.", "{met}, alongside, is unreadable: {e}.")),
            }
        }
    }
    f
}

impl ViewerState {
    fn request(&mut self, vc: &ViewCtx, tab: u64, key: Key) {
        self.serial += 1;
        self.content = Content::Loading;
        let (bus, ev, media, ident, serial, page, passwords) = (vc.bus.clone(), vc.ev.clone(), vc.media.clone(), vc.ident, self.serial, self.pdf_page, vc.passwords.clone());
        std::thread::spawn(move || {
            // Un décodeur qui panique sur un fichier piégé : un message, pas un aperçu figé.
            let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| load(&ev, key, ident, page, &media, &passwords)))
                .unwrap_or_else(|_| Loaded::Message(tr!("Aperçu impossible : le fichier a interrompu sa lecture (endommagé ou piégé). La vue hexadécimale montre son contenu.", "Preview impossible: the file interrupted its reading (damaged or booby-trapped). The hexadecimal view shows its content.").into()));
            bus.send(Msg::Viewer { tab, serial, loaded });
        });
    }

    pub fn receive(&mut self, serial: u64, loaded: Loaded, ctx: &egui::Context, media: &Option<Arc<MediaServer>>) {
        if serial != self.serial {
            // Réponse à une demande dépassée : on libère seulement ce qu'elle a réservé.
            if let (Loaded::Video { url, .. } | Loaded::Media { url, .. }, Some(m)) = (&loaded, media) {
                m.release(url);
            }
            return;
        }
        let opts = egui::TextureOptions::LINEAR;
        self.content = match loaded {
            Loaded::Image { img, dims } => Content::Image { tex: ctx.load_texture("vue-image", img, opts), dims },
            Loaded::Text { text, truncated, label } => Content::Text { text, truncated, label },
            Loaded::Html { source, plain, truncated } => Content::Html { source, plain, truncated, show_source: false },
            Loaded::Pdf { img, page, pages } => Content::Pdf { tex: ctx.load_texture("vue-pdf", img, opts), page, pages },
            Loaded::Media { url, audio_only } => match media {
                Some(m) => match MpvPlayer::new(m.clone(), url, audio_only, ctx) {
                    Ok(p) => Content::Media(Box::new(p)),
                    Err(e) => Content::Message(trf!("Lecteur intégré indisponible : {e}.", "Built-in player unavailable: {e}.")),
                },
                None => Content::Message(tr!("Lecteur indisponible.", "Player unavailable.").into()),
            },
            Loaded::Video { url, info, poster } => match media {
                Some(m) => Content::Video(Box::new(VideoPlayer::new(m.clone(), url, info, poster, ctx))),
                None => Content::Message(tr!("Lecteur vidéo indisponible.", "Video player unavailable.").into()),
            },
            Loaded::Office(doc) => Content::Office { doc, part: 0 },
            Loaded::Archive(a) => Content::Archive(a),
            Loaded::PairAPair(f) => Content::PairAPair(Box::new(crate::p2pview::Vue::new(*f))),
            Loaded::Message(m) => Content::Message(m),
        };
    }

    pub fn reset(&mut self) {
        self.key = None;
        self.content = Content::Empty;
    }

    /// Affiche le fichier `key` ; rend ce que l'utilisateur a demandé.
    pub fn show(&mut self, ui: &mut egui::Ui, vc: &ViewCtx, tab: u64, key: Key, zoom: f32) -> ViewAction {
        if self.key != Some(key) {
            self.key = Some(key);
            self.pdf_page = 0;
            self.request(vc, tab, key);
        }
        let mut action = ViewAction::None;
        // Objets enfants déjà extraits dans l'arborescence ?
        let extracted = vc.ev.volumes.get(key.0 as usize).is_some_and(|v| !v.catalog.children(key.1).is_empty());
        let mut new_page = None;
        let truncated_note = |ui: &mut egui::Ui| {
            ui.weak(tr!("Aperçu limité aux 512 premiers Kio. La vue hexadécimale donne accès à la suite.", "Preview limited to the first 512 KiB. The hexadecimal view gives access to the rest."));
        };
        // Fichier en cours de téléchargement dont le contenu est reconnu (une
        // vidéo dont le début est arrivé) : il est montré comme tel, en le disant.
        if !matches!(self.content, Content::PairAPair(_) | Content::Empty | Content::Loading) {
            if let Some((client, attendu)) = vc.ev.volumes.get(key.0 as usize).and_then(|v| p2p::telechargement_incomplet(&v.node(key.1).name)) {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    trf!(
                        "🖧 Téléchargement incomplet ({client}) : « {attendu} ». Le contenu peut s'arrêter avant la fin ou avoir des zones vides.",
                        "🖧 Incomplete download ({client}): “{attendu}”. The content may stop before the end or have empty ranges."
                    ),
                );
            }
        }
        let text_view = |ui: &mut egui::Ui, text: &str| {
            egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
                let mut shown = text;
                ui.add(
                    egui::TextEdit::multiline(&mut shown)
                        .font(egui::FontId::monospace(crate::theme::pt(13.5) * zoom))
                        .desired_width(f32::INFINITY)
                        .frame(false),
                );
            });
        };
        match &mut self.content {
            Content::Empty => {}
            Content::Loading => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr!("Lecture du fichier dans l'image…", "Reading the file in the image…"));
                });
            }
            Content::Image { tex, dims } => {
                ui.weak(trf!("{} × {} pixels", "{} × {} pixels", dims.0, dims.1));
                egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
                    let avail = ui.available_size();
                    let size = tex.size_vec2();
                    // Zoom 1 : l'image tient dans la vue, sans jamais être agrandie au-delà de sa taille.
                    // min/max plutôt que clamp : une dimension nulle (NaN) retombe sur la borne basse.
                    #[allow(clippy::manual_clamp)]
                    let fit = (avail.x / size.x).min(avail.y / size.y).min(1.0).max(0.01);
                    let (rect, _) = ui.allocate_exact_size(size * fit * zoom, egui::Sense::hover());
                    // Damier : la transparence se voit, une image noire ou blanche se détache.
                    images::checkerboard(ui.painter(), rect, 0.0);
                    ui.painter().image(tex.id(), rect, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), egui::Color32::WHITE);
                });
            }
            Content::Text { text, truncated, label } => {
                ui.horizontal(|ui| {
                    ui.weak(*label);
                    if *truncated {
                        truncated_note(ui);
                    }
                });
                text_view(ui, text);
            }
            Content::Html { source, plain, truncated, show_source } => {
                ui.horizontal(|ui| {
                    ui.selectable_value(show_source, false, tr!("Texte extrait", "Extracted text"));
                    ui.selectable_value(show_source, true, "Source");
                    ui.weak(tr!("Le HTML n'est jamais interprété : ni script, ni ressource externe.", "HTML is never interpreted: no script, no external resource."));
                    if *truncated {
                        truncated_note(ui);
                    }
                });
                text_view(ui, if *show_source { source } else { plain });
            }
            Content::Pdf { tex, page, pages } => {
                let what = tr!("du PDF (images, pièces jointes, y compris des révisions antérieures)", "of the PDF (images, attachments, including earlier revisions)");
                // Panneau étroit : le bouton des objets enfants passe sur sa propre ligne.
                let wide = ui.available_width() > 640.0;
                ui.horizontal(|ui| {
                    if ui.add_enabled(*page > 0, egui::Button::new(tr!("◀ Page précédente", "◀ Previous page"))).clicked() {
                        new_page = Some(*page - 1);
                    }
                    ui.label(trf!("Page {} sur {}", "Page {} of {}", *page + 1, pages));
                    if ui.add_enabled(*page + 1 < *pages, egui::Button::new(tr!("Page suivante ▶", "Next page ▶"))).clicked() {
                        new_page = Some(*page + 1);
                    }
                    if wide {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if children_button(ui, extracted, what) {
                                action = if extracted { ViewAction::OpenChildren } else { ViewAction::Expand };
                            }
                        });
                    }
                });
                if !wide && children_button(ui, extracted, what) {
                    action = if extracted { ViewAction::OpenChildren } else { ViewAction::Expand };
                }
                egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
                    let size = tex.size_vec2();
                    #[allow(clippy::manual_clamp)]
                    let fit = ((ui.available_width() - 16.0) / size.x).min(1.0).max(0.05);
                    ui.image((tex.id(), size * fit * zoom));
                });
            }
            Content::Media(player) => player.ui(ui, zoom, vc.cover),
            Content::Video(player) => player.ui(ui, zoom, vc.cover),
            Content::Office { doc, part } => {
                if office_view(ui, doc, part, zoom, tab, extracted) {
                    action = if extracted { ViewAction::OpenChildren } else { ViewAction::Expand };
                }
            }
            Content::Archive(a) => action = archive_view(ui, a, zoom, tab, extracted),
            Content::PairAPair(v) => {
                if v.ui(ui, vc.horloge, zoom, tab) == crate::p2pview::Action::Hex {
                    action = ViewAction::Hex;
                }
            }
            Content::Message(m) => {
                ui.add_space(12.0);
                ui.label(m.as_str());
                ui.add_space(6.0);
                if ui.button(tr!("Afficher en hexadécimal", "Show in hexadecimal")).clicked() {
                    action = ViewAction::Hex;
                }
                // Vidéo sans lecteur (ni libmpv ni ffmpeg) : sa vignette, faite sans eux à partir des images clés.
                if !matches!(vc.cover, media::Cover::None) {
                    ui.add_space(8.0);
                    vc.cover.ui(ui, zoom);
                }
            }
        }
        if let Some(p) = new_page {
            self.pdf_page = p;
            self.request(vc, tab, key);
        }
        action
    }
}

/// Bouton qui extrait les objets enfants, ou ouvre ceux déjà extraits.
fn children_button(ui: &mut egui::Ui, extracted: bool, what: &str) -> bool {
    if extracted {
        ui.button(tr!("📂 Ouvrir le contenu", "📂 Open the content")).on_hover_text(trf!("Parcourir les objets enfants {what}, déjà extraits, comme un dossier", "Browse the child objects {what}, already extracted, like a folder")).clicked()
    } else {
        ui.button(tr!("📦 Extraire les objets enfants", "📦 Extract child objects"))
            .on_hover_text(trf!("Ajoute les objets {what} sous ce fichier, dans l'arborescence, sans rien écrire : ils se traitent ensuite comme les autres fichiers", "Adds the objects {what} under this file, in the tree, without writing anything: they are then handled like the other files"))
            .clicked()
    }
}

/// Document bureautique : propriétés, choix de la partie, puis son contenu.
/// Rend vrai si l'utilisateur demande ses objets enfants.
fn office_view(ui: &mut egui::Ui, doc: &office::Document, part: &mut usize, zoom: f32, tab: u64, extracted: bool) -> bool {
    let mut children = false;
    let warn = ui.visuals().warn_fg_color;
    let wide = ui.available_width() > 560.0;
    ui.horizontal_wrapped(|ui| {
        ui.strong(&doc.kind);
        if !doc.props.is_empty() {
            let author = doc.props.iter().find(|(k, _)| k == tr!("Auteur", "Author")).map(|(_, v)| format!(" · {v}")).unwrap_or_default();
            ui.weak(author);
        }
        if wide {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                children = children_button(ui, extracted, tr!("du document (images, objets incorporés, parties internes)", "of the document (images, embedded objects, internal parts)"));
            });
        }
    });
    if !wide {
        children = children_button(ui, extracted, tr!("du document (images, objets incorporés, parties internes)", "of the document (images, embedded objects, internal parts)"));
    }
    if !doc.props.is_empty() {
        egui::CollapsingHeader::new(trf!("Propriétés ({})", "Properties ({})", doc.props.len())).id_salt(("props_doc", tab)).show(ui, |ui| {
            egui::Grid::new(("grille_props", tab)).num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
                for (k, v) in &doc.props {
                    ui.weak(k);
                    ui.label(v);
                    ui.end_row();
                }
            });
        });
    }
    for n in &doc.notes {
        ui.colored_label(warn, format!("• {n}"));
    }
    if doc.parts.is_empty() {
        ui.add_space(8.0);
        ui.label(tr!("Aucun contenu lisible.", "No readable content."));
        return children;
    }
    *part = (*part).min(doc.parts.len() - 1);
    if doc.parts.len() > 1 {
        let label = |p: &office::Part| if p.hidden { trf!("{} (masquée)", "{} (hidden)", p.title) } else { p.title.clone() };
        if doc.parts.len() <= 10 {
            ui.horizontal_wrapped(|ui| {
                for (i, p) in doc.parts.iter().enumerate() {
                    let mut text = egui::RichText::new(label(p));
                    if p.hidden {
                        text = text.color(warn);
                    }
                    if ui.selectable_label(*part == i, text).clicked() {
                        *part = i;
                    }
                }
            });
        } else {
            ui.horizontal(|ui| {
                if ui.add_enabled(*part > 0, egui::Button::new("◀")).clicked() {
                    *part -= 1;
                }
                egui::ComboBox::from_id_salt(("partie", tab)).selected_text(label(&doc.parts[*part])).width(260.0).show_ui(ui, |ui| {
                    for (i, p) in doc.parts.iter().enumerate() {
                        ui.selectable_value(part, i, label(p));
                    }
                });
                if ui.add_enabled(*part + 1 < doc.parts.len(), egui::Button::new("▶")).clicked() {
                    *part += 1;
                }
                ui.weak(trf!("{} sur {}", "{} of {}", *part + 1, doc.parts.len()));
            });
        }
    }
    ui.separator();
    let p = &doc.parts[*part];
    match p.kind {
        PartKind::Sheet { first_row, first_col } => {
            let rows: &[Vec<String>] = match p.blocks.first() {
                Some(Block::Table(r)) => r,
                _ => &[],
            };
            if rows.is_empty() {
                ui.weak(tr!("Feuille vide.", "Empty sheet."));
            } else {
                sheet_view(ui, rows, first_row, first_col, zoom, (tab, *part));
            }
        }
        _ => {
            egui::ScrollArea::both().auto_shrink(false).id_salt(("doc", tab, *part)).show(ui, |ui| {
                ui.set_max_width(ui.available_width().max(400.0));
                blocks_view(ui, &p.blocks, zoom, (tab, *part));
            });
        }
    }
    children
}

/// Paragraphes et tableaux d'un document, avec leur forme.
fn blocks_view(ui: &mut egui::Ui, blocks: &[Block], zoom: f32, salt: (u64, usize)) {
    let base = 14.0 * zoom;
    for (i, b) in blocks.iter().enumerate() {
        match b {
            Block::Para { text, style } => {
                let (rich, indent) = match style {
                    Style::Title => (egui::RichText::new(text).size(base * 1.6).strong(), 0.0),
                    Style::Heading(n) => (egui::RichText::new(text).size(base * (1.45 - 0.08 * *n as f32).max(1.05)).strong(), 0.0),
                    Style::List(l) => (egui::RichText::new(format!("•  {text}")).size(base), 18.0 * (*l as f32 + 1.0)),
                    Style::Note => (egui::RichText::new(text).size(base * 0.95).italics().color(ui.visuals().weak_text_color()), 18.0),
                    Style::Normal => (egui::RichText::new(text).size(base), 0.0),
                };
                if matches!(style, Style::Title | Style::Heading(_)) {
                    ui.add_space(base * 0.5);
                }
                if text.is_empty() {
                    ui.add_space(base * 0.4);
                    continue;
                }
                ui.horizontal(|ui| {
                    ui.add_space(indent);
                    ui.add(egui::Label::new(rich).wrap());
                });
            }
            Block::Table(rows) if !rows.is_empty() => {
                ui.add_space(4.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    egui::Grid::new(("tableau", salt.0, salt.1, i)).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                        for (r, row) in rows.iter().enumerate() {
                            for cell in row {
                                let t = egui::RichText::new(cell).size(base * 0.95);
                                let t = if r == 0 { t.strong() } else { t };
                                // Largeur naturelle du texte, plafonnée : au-delà, il passe à la ligne.
                                let longest = cell.lines().map(|l| l.chars().count()).max().unwrap_or(0) as f32;
                                let w = (longest * base * 0.55 + 4.0).clamp(24.0, 360.0 * zoom);
                                ui.allocate_ui(egui::vec2(w, 0.0), |ui| {
                                    ui.set_min_width(w.min(ui.available_width()));
                                    ui.add(egui::Label::new(t).wrap());
                                });
                            }
                            ui.end_row();
                        }
                    });
                });
                ui.add_space(4.0);
            }
            Block::Table(_) => {}
        }
    }
}

/// Feuille de calcul : numéros de ligne et lettres de colonne, comme dans un tableur.
fn sheet_view(ui: &mut egui::Ui, rows: &[Vec<String>], first_row: u32, first_col: u32, zoom: f32, salt: (u64, usize)) {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let h = (18.0 * zoom).max(16.0);
    let font = egui::FontId::proportional(crate::theme::pt(13.0) * zoom);
    egui::ScrollArea::horizontal().auto_shrink(false).id_salt(("feuille_h", salt)).show(ui, |ui| {
        ui.push_id(("feuille", salt), |ui| {
            let mut table = TableBuilder::new(ui).striped(true).resizable(true).cell_layout(egui::Layout::left_to_right(egui::Align::Center));
            table = table.column(Column::exact(48.0));
            for _ in 0..cols {
                table = table.column(Column::initial(110.0 * zoom).at_least(30.0).clip(true));
            }
            table
                .header(h + 4.0, |mut head| {
                    head.col(|_| {});
                    for c in 0..cols {
                        head.col(|ui| {
                            ui.strong(office::column_name(first_col + c as u32));
                        });
                    }
                })
                .body(|body| {
                    body.rows(h, rows.len(), |mut row| {
                        let i = row.index();
                        row.col(|ui| {
                            ui.weak((first_row as usize + i + 1).to_string());
                        });
                        for c in 0..cols {
                            row.col(|ui| {
                                let text = rows[i].get(c).map(String::as_str).unwrap_or("");
                                let shown = text.replace('\n', " ⏎ ");
                                let r = ui.add(egui::Label::new(egui::RichText::new(&shown).font(font.clone())).truncate());
                                if text.len() > 20 || text.contains('\n') {
                                    r.on_hover_text(text);
                                }
                            });
                        }
                    });
                });
        });
    });
}

/// Inventaire d'un conteneur, avec le bouton qui extrait ses objets enfants.
fn archive_view(ui: &mut egui::Ui, a: &ArchiveView, zoom: f32, tab: u64, extracted: bool) -> ViewAction {
    let mut action = ViewAction::None;
    let files = a.entries.iter().filter(|e| !e.1).count();
    let total: u64 = a.entries.iter().filter(|e| !e.1).map(|e| e.2).sum();
    let wide = ui.available_width() > 560.0;
    let mut buttons = |ui: &mut egui::Ui| {
        if ui.button(tr!("Hexadécimal", "Hexadecimal")).clicked() {
            action = ViewAction::Hex;
        }
        let what = if a.database { tr!("de la base (fichiers rangés dans ses cellules)", "of the database (files stored in its cells)") } else { tr!("du conteneur", "of the container") };
        if children_button(ui, extracted, what) {
            action = if extracted { ViewAction::OpenChildren } else { ViewAction::Expand };
        }
    };
    ui.horizontal_wrapped(|ui| {
        if a.database {
            ui.strong(match a.format {
                "Thumbs.db" => tr!("Miniatures Windows (Thumbs.db)", "Windows thumbnails (Thumbs.db)").to_string(),
                "Cache de miniatures Windows" => oexplore_engine::sig::type_label(a.format).to_string(),
                f => trf!("Base {f}", "Database {f}"),
            });
            if files == 0 {
                ui.weak(tr!("aucun fichier trouvé dans ses cellules (images, PDF, archives…)", "no file found in its cells (images, PDF, archives…)"));
            } else {
                ui.weak(trf!("{files} fichier(s) trouvé(s) dans ses cellules, {}", "{files} file(s) found in its cells, {}", fmt_size(total)));
            }
        } else {
            ui.strong(trf!("Conteneur {}", "Container {}", a.format));
            ui.weak(trf!("{files} fichier(s), {} décompressé(s)", "{files} file(s), {} decompressed", fmt_size(total)));
        }
        if wide {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), &mut buttons);
        }
    });
    if !wide {
        ui.horizontal(|ui| ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| buttons(ui)));
    }
    let warn = ui.visuals().warn_fg_color;
    for n in &a.notes {
        ui.colored_label(warn, format!("• {n}"));
    }
    ui.separator();
    let h = (18.0 * zoom).max(16.0);
    // Défilement horizontal : un tableau large n'élargit pas le panneau qui le montre.
    let path_w = (ui.available_width() - 250.0).clamp(160.0, 520.0);
    egui::ScrollArea::horizontal().auto_shrink(false).id_salt(("inventaire_h", tab)).show(ui, |ui| ui.push_id(("inventaire", tab), |ui| {
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(path_w).at_least(80.0).clip(true))
            .column(Column::initial(80.0).clip(true))
            .column(Column::initial(150.0).clip(true))
            .column(Column::initial(200.0).clip(true))
            .header(h + 4.0, |mut head| {
                let first = match a.format {
                    f if f.starts_with("SQLite") => tr!("Table / rowid_colonne", "Table / rowid_column"),
                    _ if a.database => tr!("Chemin dans la base", "Path in the database"),
                    _ => tr!("Chemin dans le conteneur", "Path in the container"),
                };
                for t in [first, tr!("Taille", "Size"), tr!("Modifié", "Modified"), tr!("Particularités", "Flags")] {
                    head.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(h, a.entries.len(), |mut row| {
                    let (path, dir, size, modified, flags) = &a.entries[row.index()];
                    row.col(|ui| {
                        let shown = if *dir { format!("📁 {path}/") } else { path.clone() };
                        ui.add(egui::Label::new(shown).truncate());
                    });
                    row.col(|ui| {
                        if !*dir {
                            ui.label(fmt_size(*size));
                        }
                    });
                    row.col(|ui| {
                        ui.label(modified.map(fmt_time).unwrap_or_default());
                    });
                    row.col(|ui| {
                        if flags & F_EMBED_RAW != 0 {
                            ui.colored_label(warn, tr!("brut (chiffré ou méthode inconnue)", "raw (encrypted or unknown method)"));
                        } else if flags & F_ARCHIVE_ENCRYPTED != 0 {
                            ui.colored_label(warn, tr!("chiffré (mot de passe)", "encrypted (password)"));
                        } else if flags & F_SYMLINK != 0 {
                            ui.weak(tr!("lien symbolique", "symbolic link"));
                        }
                    });
                });
            });
    }));
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use oexplore_engine::catalog::{Catalog, DataLoc, Node, Status, ROOT};

    fn fichier(cat: &mut Catalog, nom: &str, donnees: Vec<u8>) -> u32 {
        let mut n = Node::dir(ROOT, nom.to_string(), Status::Allocated);
        n.is_dir = false;
        n.size = donnees.len() as u64;
        n.data = DataLoc::Inline(Arc::from(donnees));
        cat.add(n)
    }

    /// Balise d'eMule à l'ancienne : type, nom d'un octet, valeur.
    fn balise(ty: u8, id: u8, val: &[u8]) -> Vec<u8> {
        let mut v = vec![ty, 1, 0, id];
        v.extend(val);
        v
    }

    /// `NNN.part.met` tel qu'eMule l'écrit : « film.mkv », 300 000 octets, il manque 100 000 à 300 000.
    fn part_met() -> Vec<u8> {
        let mut d = vec![0xE0];
        d.extend(1_700_000_000u32.to_le_bytes());
        d.extend([0x42; 16]);
        d.extend(0u16.to_le_bytes());
        let mut nom = 8u16.to_le_bytes().to_vec();
        nom.extend(b"film.mkv");
        let trou = |n: u8, v: u32| {
            let mut t = vec![0x03, 2, 0, n, b'0'];
            t.extend(v.to_le_bytes());
            t
        };
        let tags = [balise(0x02, 0x01, &nom), balise(0x03, 0x02, &300_000u32.to_le_bytes()), trou(0x09, 100_000), trou(0x0A, 300_000)];
        d.extend((tags.len() as u32).to_le_bytes());
        for t in tags {
            d.extend(t);
        }
        d
    }

    fn torrent() -> Vec<u8> {
        let annonce = "http://t.example/announce";
        format!("d8:announce{}:{annonce}4:infod6:lengthi5e4:name5:a.txt12:piece lengthi16384e6:pieces20:AAAAAAAAAAAAAAAAAAAAee", annonce.len()).into_bytes()
    }

    fn charge(ev: &Arc<Evidence>, id: u32) -> Loaded {
        load(ev, (0, id), None, 0, &None, &container::Passwords::default())
    }

    fn champ(f: &p2p::Fiche, nom: &str) -> String {
        f.valeur(nom).map(p2p::Valeur::texte).unwrap_or_else(|| panic!("{nom} absent : {:?}", f.resume.iter().map(|c| &c.nom).collect::<Vec<_>>()))
    }

    /// La vue Fichier d'un fichier pair à pair : sa fiche ; d'un téléchargement
    /// incomplet sans format reconnu, ce que l'on en sait, et pour eMule le
    /// `.part.met` d'à côté.
    #[test]
    fn fichiers_pair_a_pair_dans_la_vue_fichier() {
        let mut cat = Catalog::new();
        let t = fichier(&mut cat, "linux.iso.torrent", torrent());
        let met = fichier(&mut cat, "001.part.met", part_met());
        let part = fichier(&mut cat, "001.part", vec![0u8; 200 << 10]);
        let seul = fichier(&mut cat, "002.part.met", part_met());
        cat.finish();
        let ev = crate::tab::tests::evidence_of(cat);
        let Loaded::PairAPair(f) = charge(&ev, t) else { panic!("torrent") };
        assert!(f.format.starts_with("Torrent"));
        assert_eq!(champ(&f, "Nom"), "a.txt");
        assert_eq!(f.table("Trackers").unwrap().lignes.len(), 1);
        let Loaded::PairAPair(f) = charge(&ev, met) else { panic!("part.met") };
        assert_eq!(champ(&f, "Nom"), "film.mkv");
        assert!(champ(&f, "Fichier de données").starts_with("présent : 001.part ("), "{}", champ(&f, "Fichier de données"));
        let Loaded::PairAPair(f) = charge(&ev, seul) else { panic!("part.met seul") };
        assert_eq!(champ(&f, "Fichier de données"), "absent : 002.part n'est pas dans ce dossier");
        let Loaded::PairAPair(f) = charge(&ev, part) else { panic!(".part") };
        assert_eq!(f.format, "Téléchargement incomplet (eMule, aMule, Transmission ou un navigateur web)");
        assert_eq!(champ(&f, "Blocs de 64 Kio entièrement nuls"), "100,0 %");
        assert_eq!(champ(&f, "Suivi eMule (à côté)"), "001.part.met");
        assert_eq!(champ(&f, "Nom"), "film.mkv");
        assert_eq!(champ(&f, "Avancement"), "33,3 %");
        assert!(f.table("Zones manquantes").is_some());
    }

    /// Un fichier en cours de téléchargement dont le contenu est reconnu est
    /// montré par le lecteur de son type, avec une ligne qui le rappelle.
    #[test]
    fn telechargement_incomplet_reconnu_le_dit() {
        let mut cat = Catalog::new();
        let mut avi = b"RIFF\x00\x10\x00\x00AVI LIST".to_vec();
        avi.resize(4096, 0);
        let id = fichier(&mut cat, "film.avi.!ut", avi);
        cat.finish();
        let ev = crate::tab::tests::evidence_of(cat);
        let ctx = egui::Context::default();
        let sh = crate::app::Shared::for_tests(ev.clone(), &ctx);
        let vc = ViewCtx { bus: &sh.bus, ev: &ev, media: &None, ident: None, cover: media::Cover::None, passwords: &sh.passwords, horloge: &sh.horloge };
        let mut st = ViewerState::default();
        let dessin = |st: &mut ViewerState| {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 600.0))), ..Default::default() };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    st.show(ui, &vc, 1, (0, id), 1.0);
                });
            });
            out.shapes.iter().filter_map(|c| if let egui::Shape::Text(t) = &c.shape { Some(t.galley.text().to_string()) } else { None }).collect::<Vec<_>>()
        };
        dessin(&mut st);
        let serial = st.serial;
        st.receive(serial, Loaded::Message("lecteur".into()), &ctx, &None);
        let textes = dessin(&mut st);
        assert!(textes.iter().any(|t| t.starts_with("🖧 Téléchargement incomplet (uTorrent) : « film.avi »")), "{textes:?}");
    }
}

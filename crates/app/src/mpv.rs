//! Lecteur intégré, avec le son : libmpv.
//!
//! La bibliothèque est chargée à l'exécution. OExplore se compile donc sans
//! elle, et se replie sur le lecteur muet (ffmpeg) ou sur un lecteur externe
//! si elle n'est pas installée. mpv décode, joue le son sur la sortie audio du
//! poste et nous remet chaque image par son rendu logiciel ; elle est ensuite
//! affichée comme une texture ordinaire.
//!
//! Réglages de prudence, s'agissant de fichiers issus d'une preuve : aucune
//! configuration ni script utilisateur, pas de youtube-dl, et interdiction
//! pour un fichier d'en référencer un autre (`access-references=no`).

use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use eframe::egui;
use libloading::Library;

use crate::media::{self, MediaServer};

type H = *mut c_void;

#[repr(C)]
struct RenderParam {
    kind: c_int,
    data: *mut c_void,
}

// Constantes de mpv/client.h et mpv/render.h (API cliente 2.x).
const FORMAT_FLAG: c_int = 3;
const FORMAT_INT64: c_int = 4;
const FORMAT_DOUBLE: c_int = 5;
const PARAM_API_TYPE: c_int = 1;
const PARAM_SW_SIZE: c_int = 17;
const PARAM_SW_FORMAT: c_int = 18;
const PARAM_SW_STRIDE: c_int = 19;
const PARAM_SW_POINTER: c_int = 20;
const UPDATE_FRAME: u64 = 1;

struct Api {
    _lib: Library,
    /// Nom sous lequel la bibliothèque a été trouvée.
    name: &'static str,
    /// Fichier chargé, quand il a été trouvé à côté d'OExplore.
    path: Option<PathBuf>,
    /// `mpv_client_api_version` : seulement pour l'afficher, d'où l'option.
    client_api_version: Option<unsafe extern "C" fn() -> c_ulong>,
    create: unsafe extern "C" fn() -> H,
    initialize: unsafe extern "C" fn(H) -> c_int,
    terminate_destroy: unsafe extern "C" fn(H),
    set_option_string: unsafe extern "C" fn(H, *const c_char, *const c_char) -> c_int,
    set_property_string: unsafe extern "C" fn(H, *const c_char, *const c_char) -> c_int,
    get_property: unsafe extern "C" fn(H, *const c_char, c_int, *mut c_void) -> c_int,
    command: unsafe extern "C" fn(H, *mut *const c_char) -> c_int,
    render_create: unsafe extern "C" fn(*mut H, H, *mut RenderParam) -> c_int,
    render_set_update_callback: unsafe extern "C" fn(H, Option<unsafe extern "C" fn(*mut c_void)>, *mut c_void),
    render_update: unsafe extern "C" fn(H) -> u64,
    render_render: unsafe extern "C" fn(H, *mut RenderParam) -> c_int,
    render_free: unsafe extern "C" fn(H),
}

/// Noms de la bibliothèque sur ce système, de la plus récente à la plus ancienne.
#[cfg(windows)]
const NAMES: &[&str] = &["libmpv-2.dll", "mpv-2.dll", "mpv-1.dll"];
#[cfg(target_os = "macos")]
const NAMES: &[&str] = &["libmpv.2.dylib", "libmpv.dylib"];
#[cfg(not(any(windows, target_os = "macos")))]
const NAMES: &[&str] = &["libmpv.so.2", "libmpv.so.1", "libmpv.so"];

/// Charge la bibliothèque `path`. Sous Windows, les DLL dont elle dépend sont
/// cherchées dans son propre dossier, puis dans ceux d'OExplore et du
/// système, jamais dans le dossier courant ni dans le PATH : une DLL tirée de
/// la preuve, posée dans un dossier d'export, ne peut pas s'y substituer.
unsafe fn open(path: &Path) -> Result<Library, libloading::Error> {
    #[cfg(windows)]
    {
        use libloading::os::windows::{Library as WinLibrary, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR};
        WinLibrary::load_with_flags(path.as_os_str(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS).map(Library::from)
    }
    #[cfg(not(windows))]
    {
        Library::new(path.as_os_str())
    }
}

/// Message d'une erreur de chargement, causes comprises, avec une piste pour
/// les cas courants sous Windows.
/// DLL dont `dll` dépend et que Windows ne trouvera pas : ni dans son
/// dossier, ni dans celui d'OExplore, ni dans les dossiers du système, ni dans le PATH.
fn missing_dependencies(dll: &Path) -> Vec<String> {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let system = vec![root.join("System32"), root.clone()];
    let mut dirs: Vec<PathBuf> = media::exe_dir().into_iter().collect();
    dirs.extend(system.iter().cloned());
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    crate::pe::missing_dlls(dll, &dirs, &system)
}

fn load_error(e: &libloading::Error, path: &Path) -> String {
    use std::error::Error;
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(&trf!(" : {cause}", ": {cause}"));
        source = cause.source();
    }
    if text.contains("os error 193") {
        text.push_str(tr!(" — bibliothèque d'une autre architecture (32 bits ?) : OExplore est en 64 bits", " — library of another architecture (32-bit?): OExplore is 64-bit"));
    } else if text.contains("os error 126") {
        // Windows ne dit pas laquelle : on la cherche dans la table d'imports.
        let missing = missing_dependencies(path);
        if missing.is_empty() {
            text.push_str(tr!(" — une DLL dont elle dépend est absente de son dossier", " — a DLL it depends on is missing from its folder"));
        } else {
            let list = missing
                .iter()
                .map(|n| match crate::pe::hint(n) {
                    Some(h) => format!("{n} ({h})"),
                    None => trf!("{n} (copiez-la à côté de libmpv-2.dll)", "{n} (copy it next to libmpv-2.dll)"),
                })
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&trf!(" — DLL manquante : {list}", " — missing DLL: {list}"));
        }
    }
    text
}

/// Lit dans `lib` les fonctions dont OExplore se sert.
unsafe fn bind(lib: Library, name: &'static str, path: Option<PathBuf>) -> Result<Api, String> {
    macro_rules! sym {
        ($name:literal) => {
            *lib.get(concat!($name, "\0").as_bytes()).map_err(|_| trf!("fonction {} absente (libmpv trop ancienne ?)", "function {} missing (libmpv too old?)", $name))?
        };
    }
    let client_api_version = lib.get::<unsafe extern "C" fn() -> c_ulong>(b"mpv_client_api_version\0").ok().map(|s| *s);
    Ok(Api {
        name,
        path,
        client_api_version,
        create: sym!("mpv_create"),
        initialize: sym!("mpv_initialize"),
        terminate_destroy: sym!("mpv_terminate_destroy"),
        set_option_string: sym!("mpv_set_option_string"),
        set_property_string: sym!("mpv_set_property_string"),
        get_property: sym!("mpv_get_property"),
        command: sym!("mpv_command"),
        render_create: sym!("mpv_render_context_create"),
        render_set_update_callback: sym!("mpv_render_context_set_update_callback"),
        render_update: sym!("mpv_render_context_update"),
        render_render: sym!("mpv_render_context_render"),
        render_free: sym!("mpv_render_context_free"),
        _lib: lib,
    })
}

/// Cherche libmpv : à côté d'OExplore d'abord (son dossier, puis ses
/// sous-dossiers, voir `media::tool_dirs`), puis là où le système la trouve.
/// En cas d'échec, la raison pour chaque fichier trouvé mais inutilisable.
fn load() -> Result<Api, String> {
    let mut problems = Vec::new();
    // SAFETY : on charge libmpv et on y lit des symboles dont les signatures
    // sont celles des en-têtes publics de mpv.
    unsafe {
        if media::local_search() {
            for dir in media::tool_dirs() {
                for name in NAMES {
                    let path = dir.join(name);
                    if !path.is_file() {
                        continue;
                    }
                    match open(&path) {
                        Ok(lib) => match bind(lib, name, Some(path.clone())) {
                            Ok(api) => return Ok(api),
                            Err(why) => problems.push(trf!("{} : {why}", "{}: {why}", path.display())),
                        },
                        Err(e) => problems.push(trf!("{} : {}", "{}: {}", path.display(), load_error(&e, &path))),
                    }
                }
            }
        }
        // Sous Windows, un chargement par le seul nom chercherait aussi dans le
        // dossier courant : la DLL est cherchée dans les dossiers absolus du PATH,
        // puis chargée par son chemin complet.
        #[cfg(windows)]
        for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).filter(|d| d.is_absolute()) {
            for name in NAMES {
                let path = dir.join(name);
                if !path.is_file() {
                    continue;
                }
                match open(&path) {
                    Ok(lib) => match bind(lib, name, Some(path.clone())) {
                        Ok(api) => return Ok(api),
                        Err(why) => problems.push(trf!("{} : {why}", "{}: {why}", path.display())),
                    },
                    Err(e) => problems.push(trf!("{} : {}", "{}: {}", path.display(), load_error(&e, &path))),
                }
            }
        }
        #[cfg(not(windows))]
        for name in NAMES {
            // Introuvable sous ce nom : rien à rapporter. (dlopen ne cherche pas dans le dossier courant.)
            if let Ok(lib) = Library::new(*name) {
                match bind(lib, name, None) {
                    Ok(api) => return Ok(api),
                    Err(why) => problems.push(trf!("{name} : {why}", "{name}: {why}")),
                }
            }
        }
    }
    Err(problems.join(tr!(" ; ", "; ")))
}

/// libmpv une fois chargée : gardée jusqu'à la fin de la session.
static API: OnceLock<Api> = OnceLock::new();
/// La dernière recherche a échoué : elle n'est refaite que sur demande
/// (Réglages > Paramètres), pas à chaque fichier ouvert.
static MISSING: AtomicBool = AtomicBool::new(false);
static LOADING: Mutex<()> = Mutex::new(());
/// Pourquoi la dernière recherche a échoué, si une bibliothèque a été trouvée
/// mais n'a pas pu servir.
static PROBLEM: Mutex<Option<String>> = Mutex::new(None);

fn api() -> Option<&'static Api> {
    if let Some(api) = API.get() {
        return Some(api);
    }
    if MISSING.load(Ordering::Relaxed) {
        return None;
    }
    let _guard = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(api) = API.get() {
        return Some(api);
    }
    let result = load();
    *PROBLEM.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().filter(|p| !p.is_empty()).cloned();
    match result {
        Ok(api) => Some(API.get_or_init(|| api)),
        Err(_) => {
            MISSING.store(true, Ordering::Relaxed);
            None
        }
    }
}

/// Vrai si libmpv est installée sur ce poste et peut servir : pas en mode
/// strict (`media::in_process_allowed`). libmpv décode dans OExplore même,
/// sans confinement : une vidéo piégée obtiendrait les droits d'OExplore.
pub fn available() -> bool {
    media::in_process_allowed().is_ok() && api().is_some()
}

/// Ce que la détection a trouvé de libmpv.
#[derive(Clone, Debug)]
pub struct MpvInfo {
    /// Nom sous lequel la bibliothèque a été chargée (« libmpv.so.2 »).
    pub library: &'static str,
    /// Fichier chargé : trouvé à côté d'OExplore, ou indiqué par le système (Linux).
    pub path: Option<PathBuf>,
    /// Version de l'API cliente de mpv : (majeure, mineure).
    pub api: Option<(u32, u32)>,
}

/// Cherche libmpv à nouveau si elle manquait, et décrit celle qui est chargée.
/// Une fois chargée, elle le reste : la recherche n'est pas refaite.
pub fn detect() -> Option<MpvInfo> {
    MISSING.store(false, Ordering::Relaxed);
    info()
}

/// Raison pour laquelle libmpv, trouvée, n'a pas pu être chargée.
pub fn problem() -> Option<String> {
    if API.get().is_some() {
        return None;
    }
    PROBLEM.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// libmpv chargée, ou `None` si la dernière recherche ne l'a pas trouvée.
pub fn info() -> Option<MpvInfo> {
    let api = api()?;
    // SAFETY : fonction sans argument de l'API publique de mpv.
    let version = api.client_api_version.map(|f| unsafe { f() });
    // `c_ulong` : 64 bits sous Linux et macOS, 32 sous Windows, d'où une
    // conversion inutile sur ce dernier.
    #[allow(clippy::unnecessary_cast)]
    let api_version = version.map(|v| ((v >> 16) as u32, (v & 0xFFFF) as u32));
    Some(MpvInfo { library: api.name, path: api.path.clone().or_else(loaded_path), api: api_version })
}

#[cfg(target_os = "linux")]
fn loaded_path() -> Option<PathBuf> {
    // Les fichiers projetés en mémoire par le processus : bibliothèques comprises.
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .find(|p| p.rsplit('/').next().is_some_and(|f| f.starts_with("libmpv")))
        .map(PathBuf::from)
}

#[cfg(not(target_os = "linux"))]
fn loaded_path() -> Option<PathBuf> {
    None
}

extern "C" {
    fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char;
}
#[cfg(target_os = "linux")]
const LC_NUMERIC: c_int = 1;
#[cfg(not(target_os = "linux"))]
const LC_NUMERIC: c_int = 4;

unsafe extern "C" fn on_update(ctx: *mut c_void) {
    // Appelé par un fil de mpv : une nouvelle image est prête.
    (*(ctx as *const egui::Context)).request_repaint();
}

pub struct MpvPlayer {
    api: &'static Api,
    handle: H,
    render: H,
    repaint: *mut egui::Context,
    url: String,
    server: Arc<MediaServer>,
    texture: Option<egui::TextureHandle>,
    buf: Vec<u8>,
    audio_only: bool,
    volume: f64,
    /// Lecture lancée au moins une fois (ou position choisie) : la vignette
    /// (`media::Cover`) laisse alors place aux images de la vidéo.
    started: bool,
    external: Option<String>,
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

impl MpvPlayer {
    pub fn new(server: Arc<MediaServer>, url: String, audio_only: bool, ctx: &egui::Context) -> Result<MpvPlayer, String> {
        media::in_process_allowed()?;
        let api = api().ok_or(tr!("libmpv n'est pas installée", "libmpv is not installed"))?;
        let lavf = format!("protocol_whitelist=[{}],format_whitelist=[{}]", media::PROTOCOL_WHITELIST, media::FORMAT_WHITELIST);
        // SAFETY : séquence d'initialisation documentée de libmpv ; chaque
        // pointeur passé reste valide pendant l'appel.
        unsafe {
            setlocale(LC_NUMERIC, c"C".as_ptr()); // exigence de mpv
            let handle = (api.create)();
            if handle.is_null() {
                return Err(tr!("mpv n'a pas pu démarrer", "mpv could not start").into());
            }
            for (k, v) in [
                ("vo", "libmpv"),
                ("config", "no"),
                ("terminal", "no"),
                ("load-scripts", "no"),
                ("ytdl", "no"),
                ("osc", "no"),
                ("input-default-bindings", "no"),
                ("input-vo-keyboard", "no"),
                ("access-references", "no"),
                ("sub-auto", "no"),
                ("audio-file-auto", "no"),
                ("audio-display", "no"),
                ("hwdec", "no"),
                // Le fichier vient de la preuve : listes de lecture, protocoles et
                // démultiplexeurs sont limités comme pour ffmpeg (voir `media`).
                ("load-unsafe-playlists", "no"),
                ("demuxer", "lavf"),
                ("demuxer-lavf-o", lavf.as_str()),
                ("keep-open", "yes"),
                ("pause", "yes"),
            ] {
                (api.set_option_string)(handle, c(k).as_ptr(), c(v).as_ptr());
            }
            if (api.initialize)(handle) < 0 {
                (api.terminate_destroy)(handle);
                return Err(tr!("mpv n'a pas pu s'initialiser", "mpv could not initialize").into());
            }
            let mut render: H = std::ptr::null_mut();
            let mut params = [
                RenderParam { kind: PARAM_API_TYPE, data: c"sw".as_ptr() as *mut c_void },
                RenderParam { kind: 0, data: std::ptr::null_mut() },
            ];
            if (api.render_create)(&mut render, handle, params.as_mut_ptr()) < 0 {
                (api.terminate_destroy)(handle);
                return Err(tr!("le rendu logiciel de mpv est indisponible (version trop ancienne ?)", "mpv software rendering is unavailable (version too old?)").into());
            }
            let repaint = Box::into_raw(Box::new(ctx.clone()));
            (api.render_set_update_callback)(render, Some(on_update), repaint as *mut c_void);
            let mut player = MpvPlayer { api, handle, render, repaint, url, server, texture: None, buf: Vec::new(), audio_only, volume: 100.0, started: false, external: None };
            let url = player.url.clone();
            player.command(&["loadfile", &url]);
            Ok(player)
        }
    }

    fn command(&mut self, args: &[&str]) {
        let owned: Vec<CString> = args.iter().map(|a| c(a)).collect();
        let mut ptrs: Vec<*const c_char> = owned.iter().map(|a| a.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        // SAFETY : tableau de chaînes C terminé par NULL, vivant pendant l'appel.
        unsafe { (self.api.command)(self.handle, ptrs.as_mut_ptr()) };
    }

    fn set(&mut self, name: &str, value: &str) {
        // SAFETY : chaînes C valides pendant l'appel.
        unsafe { (self.api.set_property_string)(self.handle, c(name).as_ptr(), c(value).as_ptr()) };
    }

    fn get<T: Default>(&self, name: &str, format: c_int) -> Option<T> {
        let mut out = T::default();
        // SAFETY : `T` est le type C correspondant à `format` (double, int64, int).
        let r = unsafe { (self.api.get_property)(self.handle, c(name).as_ptr(), format, &mut out as *mut T as *mut c_void) };
        (r >= 0).then_some(out)
    }

    /// Récupère l'image courante auprès de mpv si elle a changé.
    fn pump(&mut self, ctx: &egui::Context) {
        // SAFETY : `render` est valide jusqu'au Drop.
        let flags = unsafe { (self.api.render_update)(self.render) };
        if flags & UPDATE_FRAME == 0 {
            return;
        }
        let (w, h) = (self.get::<i64>("dwidth", FORMAT_INT64).unwrap_or(0), self.get::<i64>("dheight", FORMAT_INT64).unwrap_or(0));
        if w <= 0 || h <= 0 {
            return;
        }
        // Au plus 1280 pixels de large : le rendu logiciel coûte en processeur.
        let scale = (1280.0 / w as f64).min(1.0);
        let (ow, oh) = (((w as f64 * scale) as usize).max(2), ((h as f64 * scale) as usize).max(2));
        self.buf.resize(ow * oh * 4, 0);
        let mut size = [ow as c_int, oh as c_int];
        let mut stride: usize = ow * 4;
        let mut params = [
            RenderParam { kind: PARAM_SW_SIZE, data: size.as_mut_ptr() as *mut c_void },
            RenderParam { kind: PARAM_SW_FORMAT, data: c"rgb0".as_ptr() as *mut c_void },
            RenderParam { kind: PARAM_SW_STRIDE, data: &mut stride as *mut usize as *mut c_void },
            RenderParam { kind: PARAM_SW_POINTER, data: self.buf.as_mut_ptr() as *mut c_void },
            RenderParam { kind: 0, data: std::ptr::null_mut() },
        ];
        // SAFETY : le tampon fait exactement hauteur × pas octets, comme annoncé.
        if unsafe { (self.api.render_render)(self.render, params.as_mut_ptr()) } < 0 {
            return;
        }
        // Format « rgb0 » : le quatrième octet est indéfini, on impose l'opacité.
        let pixels: Vec<egui::Color32> = self.buf.chunks_exact(4).map(|p| egui::Color32::from_rgb(p[0], p[1], p[2])).collect();
        let img = egui::ColorImage::new([ow, oh], pixels);
        match &mut self.texture {
            Some(t) => t.set(img, egui::TextureOptions::LINEAR),
            None => self.texture = Some(ctx.load_texture("mpv", img, egui::TextureOptions::LINEAR)),
        }
    }

    /// `cover` : montrée au lieu de la première image tant que la lecture n'a
    /// pas commencé.
    pub fn ui(&mut self, ui: &mut egui::Ui, zoom: f32, cover: media::Cover) {
        let ctx = ui.ctx().clone();
        self.pump(&ctx);
        let paused = self.get::<c_int>("pause", FORMAT_FLAG).unwrap_or(1) != 0;
        let ended = self.get::<c_int>("eof-reached", FORMAT_FLAG).unwrap_or(0) != 0;
        let pos = self.get::<f64>("time-pos", FORMAT_DOUBLE).unwrap_or(0.0);
        let duration = self.get::<f64>("duration", FORMAT_DOUBLE).unwrap_or(0.0);
        let playing = !paused && !ended;
        ui.horizontal(|ui| {
            if ui.button(if playing { "⏸ Pause" } else { tr!("▶ Lire", "▶ Play") }).clicked() {
                if ended {
                    self.command(&["seek", "0", "absolute"]);
                }
                self.set("pause", if playing { "yes" } else { "no" });
                self.started = true;
            }
            let fmt = |t: f64| format!("{:02}:{:02}", t as u64 / 60, t as u64 % 60);
            if duration > 0.0 {
                let mut p = pos.min(duration);
                ui.spacing_mut().slider_width = (ui.available_width() - 470.0).max(100.0);
                if ui.add(egui::Slider::new(&mut p, 0.0..=duration).show_value(false)).changed() {
                    self.command(&["seek", &format!("{p:.2}"), "absolute"]);
                    self.started = true;
                }
                ui.label(format!("{} / {}", fmt(pos), fmt(duration)));
            }
            ui.separator();
            ui.label("Volume");
            ui.spacing_mut().slider_width = 80.0;
            if ui.add(egui::Slider::new(&mut self.volume, 0.0..=100.0).show_value(false)).changed() {
                let v = format!("{:.0}", self.volume);
                self.set("volume", &v);
            }
            if ui.button(tr!("Lecteur externe", "External player")).on_hover_text(tr!("Ouvre ce fichier dans mpv, VLC ou ffplay, sans rien écrire sur le disque", "Opens this file in mpv, VLC or ffplay, without writing anything to disk")).clicked() {
                self.set("pause", "yes");
                self.external = Some(media::open_external(&self.server, &self.url));
            }
        });
        if let Some(msg) = &self.external {
            ui.weak(msg);
        }
        if self.audio_only {
            ui.add_space(8.0);
            ui.label(tr!("Fichier audio : utilisez les commandes ci-dessus pour l'écouter.", "Audio file: use the controls above to listen to it."));
        } else if !self.started && cover.ui(ui, zoom) {
            // La vignette, jusqu'à la première lecture.
        } else {
            egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| match &self.texture {
                Some(tex) => {
                    let size = tex.size_vec2();
                    let avail = ui.available_size();
                    let fit = (avail.x / size.x).min(avail.y / size.y).clamp(0.05, 2.0);
                    ui.image((tex.id(), size * fit * zoom));
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr!("Ouverture du flux…", "Opening the stream…"));
                    });
                }
            });
        }
        if playing {
            // Le compteur de temps avance même quand l'image ne change pas (audio seul).
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }
}

impl Drop for MpvPlayer {
    fn drop(&mut self) {
        // SAFETY : le contexte de rendu doit être libéré avant le cœur de mpv ;
        // le contexte egui n'est libéré qu'une fois le rappel devenu impossible.
        unsafe {
            (self.api.render_free)(self.render);
            (self.api.terminate_destroy)(self.handle);
            drop(Box::from_raw(self.repaint));
        }
        self.server.release(&self.url);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Une libmpv posée à côté de l'exécutable est essayée ; si elle ne se charge
    /// pas, la raison est rapportée au lieu d'un simple « introuvable ».
    #[test]
    fn libmpv_locale_inutilisable() {
        let _lock = media::LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if API.get().is_some() {
            return;
        }
        let path = media::exe_dir().unwrap().join(NAMES[0]);
        if path.exists() {
            return;
        }
        std::fs::write(&path, b"pas une bibliotheque").unwrap();
        media::set_local_dir(true);
        let info = detect();
        let problem = problem();
        let _ = std::fs::remove_file(&path);
        if info.is_some() {
            // libmpv installée sur le poste : chargée après l'échec de la copie locale.
            return;
        }
        let problem = problem.expect("raison rapportée");
        assert!(problem.contains(&path.display().to_string()), "{problem}");
    }
}

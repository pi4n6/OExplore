//! Vidéo : ffmpeg lit directement dans l'image disque.
//!
//! OExplore n'embarque aucun décodeur vidéo. Quand `ffmpeg` est installé, il
//! sert les octets du fichier sur un petit serveur HTTP lié à 127.0.0.1 (avec
//! prise en charge des plages d'octets, donc de la recherche) : aucun fichier
//! temporaire n'est écrit, et rien ne sort de la machine.
//!
//! ffmpeg, ffprobe et les lecteurs externes sont lancés confinés (`sandbox`) :
//! seul le service local leur est joignable, là où le système le permet.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use oexplore_engine::source::{read_full, Source};

use crate::sandbox::{self, Confined, Profile};

/// Mode strict (Réglages > Paramètres) : aucun outil externe n'est lancé, et
/// libmpv n'est pas utilisée. Rien de la preuve n'est confié à un programme tiers.
static STRICT: AtomicBool = AtomicBool::new(false);

pub fn set_strict(on: bool) {
    STRICT.store(on, Ordering::Relaxed);
}

pub fn strict() -> bool {
    STRICT.load(Ordering::Relaxed)
}

/// Un décodeur peut-il tourner dans OExplore même (libmpv) ? Non en mode
/// strict, au choix de l'utilisateur. Sinon oui, même dans un OExplore
/// administrateur ou qui lit un disque en direct : c'est à l'utilisateur de
/// choisir, pas au logiciel. libmpv n'est pas confinée et a alors les droits
/// d'OExplore, dont celui d'écrire sur le disque examiné ; le journal le dit
/// (`sandbox::describe`). `Err` : pourquoi.
pub fn in_process_allowed() -> Result<(), String> {
    if strict() {
        Err(tr!("mode strict : libmpv n'est pas utilisée", "strict mode: libmpv is not used").into())
    } else {
        Ok(())
    }
}

/// Outils livrés avec OExplore : ffmpeg, ffprobe et libmpv sont cherchés dans
/// le dossier de l'exécutable et ses sous-dossiers (`tool_dirs`) avant les
/// emplacements du système (Réglages > Paramètres > Outils).
static LOCAL_DIR: AtomicBool = AtomicBool::new(true);

pub fn set_local_dir(on: bool) {
    LOCAL_DIR.store(on, Ordering::Relaxed);
}

pub fn local_search() -> bool {
    LOCAL_DIR.load(Ordering::Relaxed)
}

/// Sous-dossiers du dossier d'OExplore parcourus après lui : `ffmpeg/bin` est
/// la disposition des archives de ffmpeg pour Windows.
pub const TOOL_SUBDIRS: [&str; 3] = ["ffmpeg", "ffmpeg/bin", "mpv"];

/// Dossier de l'exécutable d'OExplore.
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(PathBuf::from)
}

/// Où chercher un outil livré avec OExplore : son dossier, puis `TOOL_SUBDIRS`.
pub fn tool_dirs() -> Vec<PathBuf> {
    let Some(dir) = exe_dir() else { return Vec::new() };
    let mut dirs = vec![dir.clone()];
    dirs.extend(TOOL_SUBDIRS.iter().map(|sub| sub.split('/').fold(dir.clone(), |d, part| d.join(part))));
    dirs
}

fn exe_file(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }
}

/// Exécutables candidats, dans l'ordre d'essai : à côté d'OExplore (si la
/// recherche locale est activée), puis dans le PATH.
fn candidates(name: &str) -> Vec<PathBuf> {
    let file = exe_file(name);
    let mut out: Vec<PathBuf> = if local_search() { tool_dirs().into_iter().map(|d| d.join(&file)).filter(|p| p.is_file()).collect() } else { Vec::new() };
    if let Some(p) = find_in_path(name) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Démultiplexeurs que ffmpeg a le droit d'utiliser sur un fichier de la preuve,
/// et protocoles qu'il a le droit d'ouvrir : seulement le service local de
/// OExplore. Une liste de lecture (HLS, DASH), un fichier SDP ou « concat »
/// déguisés en vidéo ne peuvent donc pas faire sortir une connexion vers
/// l'extérieur, quelle que soit la version de ffmpeg installée.
/// `dhav` : enregistrements Dahua (`.dav`), un démultiplexeur de fichier
/// local comme les autres ; sans lui, ffmpeg refusait ces vidéos.
pub const FORMAT_WHITELIST: &str = "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,avi,asf,flv,mpegts,mpeg,mpegvideo,m4v,h264,hevc,mjpeg,ogg,dv,mxf,nut,rm,ivf,dhav,gif,wav,mp3,aac,flac,amr,au,aiff,caf,w64";
pub const PROTOCOL_WHITELIST: &str = "http,tcp";

/// Options d'entrée de ffmpeg et ffprobe, à placer avant le fichier.
const INPUT_GUARD: [&str; 4] = ["-protocol_whitelist", PROTOCOL_WHITELIST, "-format_whitelist", FORMAT_WHITELIST];

/// Prépare un appel à ffmpeg ou ffprobe : confiné (`sandbox`), sans fenêtre
/// de console sous Windows, sans droits d'administrateur sous Unix.
fn tool(name: &str) -> Command {
    // L'exécutable retenu par la détection, celui que montre Réglages > Paramètres.
    let info = ffmpeg_info();
    let chosen = if name == "ffprobe" { info.ffprobe.path } else { info.ffmpeg.path };
    match chosen {
        Some(path) => sandbox::command(&path.to_string_lossy(), Profile::Decoder),
        None => sandbox::command(name, Profile::Decoder),
    }
}

/// Durée au-delà de laquelle un appel à ffmpeg ou ffprobe est abandonné : un
/// fichier endommagé ne doit pas bloquer indéfiniment un fil de vignettes.
const TOOL_TIMEOUT: Duration = Duration::from_secs(20);

/// Lance la commande et rend ce qu'elle écrit sur sa sortie standard, ou sur
/// sa sortie d'erreur si `stderr`, quel que soit son code de retour. Arrêtée
/// au-delà de `limit` ; `None` alors, ou si elle n'a pas pu être lancée.
fn run(cmd: &mut Command, limit: Duration, stderr: bool) -> Option<Vec<u8>> {
    run_detail(cmd, limit, stderr).ok().map(|(out, _)| out)
}

/// Échec d'un appel à un outil : sa raison, en français ; `absent` si
/// l'exécutable n'existe tout simplement pas.
struct Failure {
    absent: bool,
    why: String,
}

impl From<String> for Failure {
    fn from(why: String) -> Failure {
        Failure { absent: false, why }
    }
}

/// Comme `run`, avec le code de sortie, ou la raison d'un échec.
fn run_detail(cmd: &mut Command, limit: Duration, stderr: bool) -> Result<(Vec<u8>, std::process::ExitStatus), Failure> {
    cmd.stdin(Stdio::null());
    if stderr {
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    }
    let program = PathBuf::from(cmd.get_program());
    // Le job (Windows) vit aussi longtemps que `child` : le lâcher tuerait l'outil.
    let mut child =
        sandbox::spawn(cmd, Profile::Decoder).map_err(|e| Failure { absent: e.kind() == std::io::ErrorKind::NotFound, why: spawn_error(&e, &program) })?;
    let pipe: Option<Box<dyn Read + Send>> = if stderr {
        child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>)
    } else {
        child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>)
    };
    let Some(mut pipe) = pipe else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Failure::from(tr!("sortie de l'outil indisponible", "tool output unavailable").to_string()));
    };
    // Lue à part : un tube plein bloquerait l'outil avant qu'il ne se termine.
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = pipe.read_to_end(&mut out);
        out
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(15)),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(Failure::from(match other {
                    Err(e) => trf!("suivi du processus impossible : {e}", "cannot monitor the process: {e}"),
                    _ => trf!("aucune réponse en {} s, arrêté", "no response in {} s, stopped", limit.as_secs()),
                }));
            }
        }
    };
    reader.join().map(|out| (out, status)).map_err(|_| Failure::from(tr!("lecture de la sortie interrompue", "reading of the output interrupted").to_string()))
}

/// Pourquoi l'outil `program` n'a pas pu être lancé, avec une piste quand elle est connue.
fn spawn_error(e: &std::io::Error, program: &std::path::Path) -> String {
    // Complété seulement sous Unix : ailleurs, rien ne le modifie.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut text = trf!("ne démarre pas : {e}", "does not start: {e}");
    #[cfg(unix)]
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        use std::os::unix::fs::PermissionsExt;
        let executable = std::fs::metadata(program).map_or(true, |m| m.permissions().mode() & 0o111 != 0);
        if !executable {
            // Fréquent après décompression d'une archive : les droits sont perdus.
            text.push_str(tr!(" — droit d'exécution manquant (chmod +x)", " — execute permission missing (chmod +x)"));
        } else if let Some((uid, _)) = sandbox::unprivileged() {
            text.push_str(&trf!(
                " — OExplore est administrateur : l'outil est lancé sous l'utilisateur {uid}, qui doit pouvoir exécuter ce fichier et traverser ses dossiers", " — OExplore is administrator: the tool is launched as user {uid}, who must be able to execute this file and traverse its folders"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = program;
    text
}

/// Code de sortie d'un outil arrêté dès son démarrage, avec sa cause sous Windows.
fn exit_problem(status: std::process::ExitStatus) -> String {
    match status.code() {
        // Codes NTSTATUS du chargeur de Windows, vus comme des entiers négatifs.
        Some(code) if cfg!(windows) && code < 0 => {
            let code = code as u32;
            let why = match code {
                0xC000_0135 => tr!(" : une DLL dont il dépend est absente (copiez tout le dossier bin de ffmpeg, pas seulement l'exécutable)", ": a DLL it depends on is missing (copy the whole ffmpeg bin folder, not just the executable)"),
                0xC000_007B => tr!(" : exécutable ou DLL d'une autre architecture (32 bits au lieu de 64 ?)", ": executable or DLL of another architecture (32-bit instead of 64?)"),
                0xC000_0142 => tr!(" : initialisation refusée par le système", ": initialization refused by the system"),
                _ => "",
            };
            trf!("arrêté dès son démarrage (code 0x{code:08X}){why}", "stopped right after starting (code 0x{code:08X}){why}")
        }
        Some(code) => trf!("arrêté dès son démarrage (code {code}) sans rien écrire", "stopped right after starting (code {code}) without writing anything"),
        None => trf!("arrêté dès son démarrage ({status})", "stopped right after starting ({status})"),
    }
}

// ---------------------------------------------------------------- détection

/// Ce que la détection a trouvé d'un outil en ligne de commande.
#[derive(Clone, Debug, Default)]
pub struct ToolInfo {
    /// Version annoncée par `-version` (« 6.1.1-3ubuntu5 ») ; `None` : outil introuvable.
    pub version: Option<String>,
    /// Exécutable retenu : à côté d'OExplore ou dans le PATH. Absent alors que
    /// l'outil répond : le système l'a trouvé ailleurs (dossiers de Windows).
    pub path: Option<PathBuf>,
    /// Exécutables trouvés mais qui n'ont pas répondu, et pourquoi : la cause
    /// d'un « introuvable », ou ceux écartés avant l'exécutable retenu.
    pub problem: Option<String>,
}

impl ToolInfo {
    pub fn found(&self) -> bool {
        self.version.is_some()
    }
}

/// ffmpeg décode les images ; ffprobe mesure les vidéos (dimensions, cadence, durée).
#[derive(Clone, Debug, Default)]
pub struct FfmpegInfo {
    pub ffmpeg: ToolInfo,
    pub ffprobe: ToolInfo,
}

/// Résultat de la dernière détection ; refaite à la demande (Réglages > Paramètres).
static FFMPEG: Mutex<Option<FfmpegInfo>> = Mutex::new(None);
/// Raccourci de `ffmpeg_available`, appelée à chaque image pour chaque vignette :
/// 0 pas encore cherché, 1 présent, 2 absent.
static FFMPEG_STATE: AtomicU8 = AtomicU8::new(0);

/// Exécutable `name` dans le PATH. Les entrées vides ou relatives (« . »,
/// « bin ») sont ignorées : elles désignent le dossier courant, qui peut être
/// un dossier d'export rempli de fichiers tirés de la preuve.
fn find_in_path(name: &str) -> Option<PathBuf> {
    let file = exe_file(name);
    std::env::split_paths(&std::env::var_os("PATH")?).filter(|dir| dir.is_absolute()).map(|dir| dir.join(&file)).find(|p| p.is_file())
}

/// Version annoncée par `program -version`, ou la raison de son silence.
fn version_of(name: &str, program: &str) -> Result<String, Failure> {
    let (out, status) = run_detail(sandbox::command(program, Profile::Decoder).arg("-version"), Duration::from_secs(10), false)?;
    let text = String::from_utf8_lossy(&out);
    let Some(first) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return Err(Failure::from(exit_problem(status)));
    };
    // « ffmpeg version 6.1.1-3ubuntu5 Copyright (c) 2000-2023 the FFmpeg developers »
    let version = first.strip_prefix(&format!("{name} version ")).and_then(|rest| rest.split_whitespace().next()).unwrap_or(first);
    Ok(version.to_string())
}

/// Essaie chaque exécutable candidat ; le premier qui répond est retenu.
fn detect_tool(name: &str) -> ToolInfo {
    let mut problems = Vec::new();
    let found = candidates(name);
    for path in &found {
        match version_of(name, &path.to_string_lossy()) {
            Ok(version) => {
                let problem = (!problems.is_empty()).then(|| problems.join(tr!(" ; ", "; ")));
                return ToolInfo { version: Some(version), path: Some(path.clone()), problem };
            }
            Err(f) => problems.push(trf!("{} : {}", "{}: {}", path.display(), f.why)),
        }
    }
    // Rien de trouvé : le système cherche à son tour (sous Windows, ses propres dossiers).
    if found.is_empty() {
        match version_of(name, name) {
            Ok(version) => return ToolInfo { version: Some(version), path: None, problem: None },
            Err(f) if f.absent => {}
            Err(f) => problems.push(trf!("{name} : {}", "{name}: {}", f.why)),
        }
    }
    ToolInfo { version: None, path: None, problem: (!problems.is_empty()).then(|| problems.join(tr!(" ; ", "; "))) }
}

/// Cherche ffmpeg et ffprobe, et retient le résultat pour la suite de la session.
pub fn detect_ffmpeg() -> FfmpegInfo {
    let info = FfmpegInfo { ffmpeg: detect_tool("ffmpeg"), ffprobe: detect_tool("ffprobe") };
    FFMPEG_STATE.store(if info.ffmpeg.found() { 1 } else { 2 }, Ordering::Relaxed);
    *FFMPEG.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
    info
}

/// Résultat de la dernière détection, faite maintenant si elle ne l'a jamais été.
pub fn ffmpeg_info() -> FfmpegInfo {
    let known = FFMPEG.lock().unwrap_or_else(|e| e.into_inner()).clone();
    known.unwrap_or_else(detect_ffmpeg)
}

pub fn ffmpeg_available() -> bool {
    if strict() {
        return false;
    }
    match FFMPEG_STATE.load(Ordering::Relaxed) {
        0 => ffmpeg_info().ffmpeg.found(),
        state => state == 1,
    }
}

// ------------------------------------------------------------- serveur HTTP

pub struct MediaServer {
    port: u16,
    sources: Arc<Mutex<HashMap<String, Source>>>,
}

impl MediaServer {
    pub fn start() -> Option<MediaServer> {
        let listener = TcpListener::bind("127.0.0.1:0").ok()?;
        let port = listener.local_addr().ok()?.port();
        // Seule destination réseau permise aux outils confinés.
        sandbox::set_service_port(port);
        let sources: Arc<Mutex<HashMap<String, Source>>> = Arc::default();
        let map = sources.clone();
        let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // Connexions simultanées bornées : un programme local ne peut pas épuiser OExplore.
                if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    open.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let (map, open) = (map.clone(), open.clone());
                std::thread::spawn(move || {
                    let _ = serve(stream, &map);
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Some(MediaServer { port, sources })
    }

    /// Publie une source sous une adresse imprévisible (128 bits tirés de l'aléa
    /// du système) et retourne son URL.
    pub fn publish(&self, src: Source) -> String {
        let mut bytes = [0u8; 16];
        if getrandom::fill(&mut bytes).is_err() {
            // Sans aléa du système : repli sur le hachage aléatoire de la bibliothèque standard.
            let h = std::collections::hash_map::RandomState::new();
            bytes[..8].copy_from_slice(&h.build_hasher().finish().to_le_bytes());
            bytes[8..].copy_from_slice(&std::collections::hash_map::RandomState::new().build_hasher().finish().to_le_bytes());
        }
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.sources.lock().unwrap_or_else(|e| e.into_inner()).insert(token.clone(), src);
        format!("http://127.0.0.1:{}/{token}", self.port)
    }

    /// Retire toutes les adresses publiées (fermeture de la preuve) : plus rien
    /// de la preuve n'est servi, même aux lecteurs externes encore ouverts.
    pub fn clear(&self) {
        self.sources.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Seconde adresse pour la même source, jamais libérée : elle sert à un
    /// lecteur externe, qui doit survivre au changement de fichier dans OExplore.
    pub fn duplicate(&self, url: &str) -> Option<String> {
        let token = url.rsplit('/').next()?;
        let src = self.sources.lock().unwrap_or_else(|e| e.into_inner()).get(token).cloned()?;
        Some(self.publish(src))
    }

    pub fn release(&self, url: &str) {
        if let Some(token) = url.rsplit('/').next() {
            self.sources.lock().unwrap_or_else(|e| e.into_inner()).remove(token);
        }
    }
}

/// Connexions servies en même temps, au plus.
const MAX_CONNECTIONS: usize = 32;
/// Longueur d'une ligne de requête ou d'en-tête, et nombre d'en-têtes, au plus.
const MAX_LINE: u64 = 8192;
const MAX_HEADERS: usize = 64;
/// Attente d'une requête ou d'un client qui ne lit plus, au plus.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Une ligne d'au plus `MAX_LINE` octets ; `None` si elle est plus longue.
fn read_line_limited(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.by_ref().take(MAX_LINE).read_line(&mut line)?;
    Ok((n < MAX_LINE as usize || line.ends_with('\n')).then_some(line))
}

/// Comptes autorisés à lire le service : celui d'OExplore, et celui sous
/// lequel il lance les outils externes quand il est administrateur.
#[cfg(target_os = "linux")]
fn allowed_uids() -> Vec<u32> {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY : fonction sans argument, sans effet de bord.
    let mut uids = vec![unsafe { geteuid() }];
    uids.extend(sandbox::unprivileged().map(|(uid, _)| uid));
    uids
}

/// Compte propriétaire du socket client de `stream`, lu dans `/proc/net/tcp`
/// (adresse et port locaux du client, adresse et port du service).
#[cfg(target_os = "linux")]
fn peer_uid(stream: &TcpStream) -> Option<u32> {
    use std::net::SocketAddr;
    let (SocketAddr::V4(client), SocketAddr::V4(service)) = (stream.peer_addr().ok()?, stream.local_addr().ok()?) else { return None };
    let key = |a: std::net::SocketAddrV4| format!("{:08X}:{:04X}", u32::from_ne_bytes(a.ip().octets()), a.port());
    let (local, remote) = (key(client), key(service));
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1) == Some(&local.as_str()) && f.get(2) == Some(&remote.as_str())).then(|| f.get(7).and_then(|u| u.parse().ok())).flatten()
    })
}

/// Le client est-il autorisé ? Sous Linux, l'adresse (avec son jeton) se lit
/// dans la ligne de commande des outils, visible des autres comptes du poste
/// (`/proc/<pid>/cmdline`) : seul le compte d'OExplore, ou celui de ses outils,
/// est servi. Ailleurs, le jeton de 128 bits est la seule protection.
fn peer_allowed(stream: &TcpStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        peer_uid(stream).is_none_or(|uid| allowed_uids().contains(&uid))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        true
    }
}

fn serve(mut stream: TcpStream, map: &Mutex<HashMap<String, Source>>) -> std::io::Result<()> {
    if !peer_allowed(&stream) {
        return stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(line) = read_line_limited(&mut reader)? else {
        return stream.write_all(b"HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    };
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut range: Option<(u64, Option<u64>)> = None;
    let mut headers = 0;
    loop {
        let Some(h) = read_line_limited(&mut reader)? else {
            return stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        };
        if h.is_empty() || h.trim().is_empty() {
            break;
        }
        headers += 1;
        if headers > MAX_HEADERS {
            return stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("range:") {
            if let Some((a, b)) = v.trim().trim_start_matches("bytes=").split_once('-') {
                range = a.trim().parse().ok().map(|a| (a, b.trim().parse().ok()));
            }
        }
    }
    let src = map.lock().unwrap_or_else(|e| e.into_inner()).get(path.trim_start_matches('/')).cloned();
    let Some(src) = src.filter(|_| method == "GET" || method == "HEAD") else {
        return stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    };
    let len = src.len();
    let (start, end) = match range {
        Some((a, b)) => (a.min(len), b.map_or(len, |b| (b + 1).min(len))),
        None => (0, len),
    };
    let status = if range.is_some() { "206 Partial Content" } else { "200 OK" };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{len}\r\nConnection: close\r\n\r\n",
        end.saturating_sub(start),
        end.saturating_sub(1)
    )?;
    if method == "HEAD" {
        return Ok(());
    }
    let mut buf = vec![0u8; 256 << 10];
    let mut pos = start;
    while pos < end {
        let want = buf.len().min((end - pos) as usize);
        let n = read_full(src.as_ref(), pos, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n])?; // le client coupe la connexion quand il change de position
        pos += n as u64;
    }
    Ok(())
}

/// Ouvre le flux dans le premier lecteur externe trouvé. Retourne un message pour l'utilisateur.
pub fn open_external(server: &MediaServer, url: &str) -> String {
    if strict() {
        return tr!("Mode strict : aucun lecteur externe n'est lancé.", "Strict mode: no external player is launched.").into();
    }
    let Some(url) = server.duplicate(url) else {
        return tr!("Flux indisponible.", "Stream unavailable.").into();
    };
    let lavf = format!("--demuxer-lavf-o=protocol_whitelist=[{PROTOCOL_WHITELIST}],format_whitelist=[{FORMAT_WHITELIST}]");
    let mpv_args = ["--no-ytdl", "--access-references=no", "--force-window=yes", "--load-unsafe-playlists=no", "--demuxer=lavf", lavf.as_str()];
    let ffplay_args = ["-loglevel", "error", INPUT_GUARD[0], INPUT_GUARD[1], INPUT_GUARD[2], INPUT_GUARD[3]];
    let players: [(&str, &[&str]); 3] = [("mpv", &mpv_args), ("vlc", &["--no-playlist-autostart", "--no-sub-autodetect-file"]), ("ffplay", &ffplay_args)];
    for (name, args) in players {
        let mut cmd = sandbox::command(name, Profile::Player);
        cmd.args(args).arg(&url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if let Ok(mut confined) = sandbox::spawn(&mut cmd, Profile::Player) {
            std::thread::spawn(move || {
                let _ = confined.wait();
            });
            return trf!("Ouvert dans {name}.", "Opened in {name}.");
        }
    }
    tr!("Aucun lecteur externe trouvé : installez mpv, VLC ou ffmpeg (ffplay).", "No external player found: install mpv, VLC or ffmpeg (ffplay).").into()
}

// ------------------------------------------------------------------ ffmpeg

#[derive(Clone, Copy, Debug)]
pub struct VideoInfo {
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub duration: f64,
}

pub fn probe(url: &str) -> Option<VideoInfo> {
    let mut cmd = tool("ffprobe");
    cmd.args(["-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height,avg_frame_rate:format=duration", "-of", "default=noprint_wrappers=1"])
        .args(INPUT_GUARD)
        .arg(url)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out = sandbox::output(&mut cmd, Profile::Decoder).ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::to_string);
    let fps = get("avg_frame_rate").and_then(|f| {
        let (a, b) = f.split_once('/')?;
        let (a, b): (f64, f64) = (a.parse().ok()?, b.parse().ok()?);
        (b > 0.0 && a > 0.0).then_some(a / b)
    });
    Some(VideoInfo {
        width: get("width")?.parse().ok()?,
        height: get("height")?.parse().ok()?,
        fps: fps.unwrap_or(25.0),
        duration: get("duration").and_then(|d| d.parse().ok()).unwrap_or(0.0),
    })
}

/// Durée de la vidéo en secondes : mesurée par ffprobe, ou à défaut lue dans
/// ce qu'annonce ffmpeg en ouvrant le fichier. `None` si elle est inconnue.
pub fn duration(url: &str) -> Option<f64> {
    let valid = |d: f64| (d.is_finite() && d > 0.0).then_some(d);
    if ffmpeg_info().ffprobe.found() {
        let out = run(tool("ffprobe").args(["-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1"]).args(INPUT_GUARD).arg(url), TOOL_TIMEOUT, false);
        if let Some(d) = out.and_then(|o| String::from_utf8_lossy(&o).trim().parse::<f64>().ok()).and_then(valid) {
            return Some(d);
        }
    }
    // « Duration: 00:01:02.34, start: … », sur la sortie d'erreur de « ffmpeg -i ».
    let err = run(tool("ffmpeg").args(["-hide_banner", "-nostdin"]).args(INPUT_GUARD).arg("-i").arg(url), TOOL_TIMEOUT, true)?;
    let text = String::from_utf8_lossy(&err);
    let stamp = text.split("Duration: ").nth(1)?.split(',').next()?.trim();
    let mut secs = 0.0;
    for part in stamp.split(':') {
        secs = secs * 60.0 + part.parse::<f64>().ok()?;
    }
    valid(secs)
}

/// Extrait une image de la vidéo, réduite à `max` pixels de large.
pub fn frame_at(url: &str, t: f64, max: u32) -> Option<egui::ColorImage> {
    let mut cmd = tool("ffmpeg");
    cmd.args(["-v", "error", "-ss", &format!("{t:.3}")])
        .args(INPUT_GUARD)
        .args(["-i", url, "-frames:v", "1"])
        .args(["-vf", &format!("scale='min({max},iw)':-2"), "-f", "image2pipe", "-vcodec", "png", "pipe:1"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out = sandbox::output(&mut cmd, Profile::Decoder).ok()?;
    let img = image::load_from_memory(&out.stdout).ok()?.to_rgba8();
    Some(egui::ColorImage::from_rgba_unmultiplied([img.width() as usize, img.height() as usize], img.as_raw()))
}

/// Image de la vidéo à l'instant `t`, au plus `max` pixels de large, en
/// pixels carrés : une vidéo anamorphosée (DV, DVD) n'apparaît pas écrasée, et
/// ffmpeg applique la rotation enregistrée par un téléphone. Abandonnée au-delà
/// d'un délai raisonnable.
pub fn frame_rgba(url: &str, t: f64, max: u32) -> Option<image::RgbaImage> {
    let filter = format!("scale='trunc(iw*sar/2)*2':ih,scale='min({max},iw)':-2");
    let mut cmd = tool("ffmpeg");
    cmd.args(["-v", "error", "-nostdin", "-ss", &format!("{t:.3}")])
        .args(INPUT_GUARD)
        .args(["-i", url, "-frames:v", "1", "-an", "-sn", "-dn"])
        .args(["-vf", &filter, "-f", "image2pipe", "-vcodec", "png", "pipe:1"]);
    let out = run(&mut cmd, TOOL_TIMEOUT, false)?;
    Some(image::load_from_memory(&out).ok()?.to_rgba8())
}

/// Dimensions de sortie : au plus 960 px de large, paires (exigence des décodeurs).
fn output_size(info: &VideoInfo) -> (usize, usize) {
    let scale = (960.0 / info.width as f64).min(1.0);
    let even = |v: f64| ((v.round() as usize).max(2)) & !1;
    (even(info.width as f64 * scale), even(info.height as f64 * scale))
}

/// Ce que le panneau Aperçu montre d'une vidéo tant qu'elle n'a pas été
/// lancée : sa vignette, celle de la vue Icônes (image ou planche de scènes,
/// selon Réglages > Paramètres), plutôt que sa première image.
#[derive(Clone, Copy)]
pub enum Cover {
    /// Pas de vignette (vue Fichier d'un onglet, vignette impossible) : la
    /// première image de la vidéo.
    None,
    /// Vignette en préparation.
    Pending,
    Ready(egui::TextureId, egui::Vec2),
}

impl Cover {
    /// Dessine la vignette à la place de l'image de la vidéo ; faux s'il n'y
    /// en a pas.
    pub fn ui(self, ui: &mut egui::Ui, zoom: f32) -> bool {
        match self {
            Cover::None => false,
            Cover::Pending => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.weak(tr!("Vignette en préparation…", "Thumbnail being prepared…"));
                });
                true
            }
            Cover::Ready(tex, size) => {
                egui::ScrollArea::both().id_salt("vignette-video").auto_shrink(false).show(ui, |ui| {
                    let avail = ui.available_size();
                    // min/max plutôt que clamp : une dimension nulle (NaN) retombe sur la borne basse.
                    #[allow(clippy::manual_clamp)]
                    let fit = (avail.x / size.x).min(avail.y / size.y).min(2.0).max(0.05);
                    ui.image((tex, size * fit * zoom));
                });
                true
            }
        }
    }
}

pub struct VideoPlayer {
    url: String,
    pub info: VideoInfo,
    server: Arc<MediaServer>,
    child: Option<Confined>,
    rx: Option<Receiver<Vec<u8>>>,
    texture: Option<egui::TextureHandle>,
    size: (usize, usize),
    /// Position de lecture en secondes.
    pub pos: f64,
    started_at: f64,
    frames: u64,
    pub playing: bool,
    /// Lecture lancée au moins une fois (ou position choisie) : la vignette
    /// (`Cover`) laisse alors place aux images de la vidéo.
    started: bool,
    external: Option<String>,
}

impl VideoPlayer {
    pub fn new(server: Arc<MediaServer>, url: String, info: VideoInfo, poster: Option<egui::ColorImage>, ctx: &egui::Context) -> Self {
        let texture = poster.map(|img| ctx.load_texture("video", img, egui::TextureOptions::LINEAR));
        VideoPlayer { url, info, server, child: None, rx: None, texture, size: output_size(&info), pos: 0.0, started_at: 0.0, frames: 0, playing: false, started: false, external: None }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.rx = None;
        self.playing = false;
    }

    /// Lance ffmpeg à la position `t`. L'option `-re` lui fait produire les
    /// images au rythme réel : la cadence de lecture vient de lui.
    pub fn play_from(&mut self, t: f64, ctx: &egui::Context) {
        self.stop();
        let (w, h) = self.size;
        let mut cmd = tool("ffmpeg");
        cmd.args(["-v", "error", "-re", "-ss", &format!("{t:.3}")])
            .args(INPUT_GUARD)
            .args(["-i", &self.url, "-an"])
            .args(["-vf", &format!("scale={w}:{h}"), "-f", "rawvideo", "-pix_fmt", "rgba", "pipe:1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let Ok(mut child) = sandbox::spawn(&mut cmd, Profile::Decoder) else { return };
        let Some(mut out) = child.stdout.take() else { return };
        let (tx, rx) = sync_channel::<Vec<u8>>(2);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            loop {
                let mut frame = vec![0u8; w * h * 4];
                if out.read_exact(&mut frame).is_err() || tx.send(frame).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
            ctx.request_repaint();
        });
        self.child = Some(child);
        self.rx = Some(rx);
        self.started_at = t;
        self.frames = 0;
        self.pos = t;
        self.playing = true;
        self.started = true;
    }

    fn pump(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.rx else { return };
        let mut last = None;
        let mut ended = false;
        loop {
            match rx.try_recv() {
                Ok(f) => {
                    self.frames += 1;
                    last = Some(f);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    ended = true;
                    break;
                }
            }
        }
        if let Some(f) = last {
            let img = egui::ColorImage::from_rgba_unmultiplied([self.size.0, self.size.1], &f);
            match &mut self.texture {
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => self.texture = Some(ctx.load_texture("video", img, egui::TextureOptions::LINEAR)),
            }
            self.pos = self.started_at + self.frames as f64 / self.info.fps;
        }
        if ended {
            self.stop();
        }
    }

    /// `cover` : montrée au lieu de la première image tant que la lecture n'a
    /// pas commencé.
    pub fn ui(&mut self, ui: &mut egui::Ui, zoom: f32, cover: Cover) {
        self.pump(ui.ctx());
        let ctx = ui.ctx().clone();
        ui.horizontal(|ui| {
            if ui.button(if self.playing { "⏸ Pause" } else { tr!("▶ Lire", "▶ Play") }).clicked() {
                if self.playing {
                    self.stop();
                } else {
                    let from = if self.info.duration > 0.0 && self.pos >= self.info.duration - 0.2 { 0.0 } else { self.pos };
                    self.play_from(from, &ctx);
                }
            }
            let fmt = |t: f64| format!("{:02}:{:02}", t as u64 / 60, t as u64 % 60);
            if self.info.duration > 0.0 {
                let mut pos = self.pos;
                ui.spacing_mut().slider_width = (ui.available_width() - 360.0).max(120.0);
                let r = ui.add(egui::Slider::new(&mut pos, 0.0..=self.info.duration).show_value(false));
                if r.drag_stopped() || (r.changed() && !r.dragged()) {
                    let was_playing = self.playing;
                    self.play_from(pos, &ctx);
                    if !was_playing {
                        // En pause : on avance d'une image pour afficher la nouvelle position.
                        self.playing = true;
                    }
                } else if r.dragged() {
                    self.pos = pos;
                }
                ui.label(format!("{} / {}", fmt(self.pos), fmt(self.info.duration)));
            }
            if ui.button(tr!("Lecteur externe", "External player")).on_hover_text(tr!("Avec le son : ouvre ce fichier dans mpv, VLC ou ffplay", "With sound: opens this file in mpv, VLC or ffplay")).clicked() {
                self.stop();
                self.external = Some(open_external(&self.server, &self.url));
            }
        });
        ui.weak(match &self.external {
            Some(msg) => msg.clone(),
            None => trf!("{}×{}, {:.0} i/s. Lecture muette : libmpv n'est pas installée sur ce poste.", "{}×{}, {:.0} fps. Silent playback: libmpv is not installed on this computer.", self.info.width, self.info.height, self.info.fps),
        });
        if !self.started && cover.ui(ui, zoom) {
            return;
        }
        egui::ScrollArea::both().show(ui, |ui| {
            if let Some(tex) = &self.texture {
                let avail = ui.available_size();
                let (w, h) = (self.info.width as f32, self.info.height as f32);
                // min/max plutôt que clamp : une dimension nulle (NaN) retombe sur la borne basse.
                #[allow(clippy::manual_clamp)]
                let fit = (avail.x / w).min(avail.y / h).min(2.0).max(0.05);
                ui.image((tex.id(), egui::vec2(w, h) * fit * zoom));
            } else {
                ui.weak(tr!("Aucune image n'a pu être décodée.", "No image could be decoded."));
            }
        });
    }
}

impl Drop for VideoPlayer {
    fn drop(&mut self) {
        self.stop();
        self.server.release(&self.url);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Point 20 de la revue : requêtes bornées, et compte du client vérifié.
    #[test]
    fn service_local_borne_et_reserve() {
        // Port du service local et mode strict : réglages globaux, partagés avec
        // les autres essais qui lancent un service ou des outils.
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let server = MediaServer::start().unwrap();
        let url = server.publish(Arc::new(oexplore_engine::source::MemSource(Arc::from(&b"donnees de la preuve"[..]))));
        let addr = url.trim_start_matches("http://").split('/').next().unwrap().to_string();
        let path = url.rsplit('/').next().unwrap().to_string();
        let ask = |request: &[u8]| -> String {
            let mut s = TcpStream::connect(&addr).unwrap();
            let _ = s.write_all(request);
            let mut out = String::new();
            let _ = std::io::Read::read_to_string(&mut s, &mut out);
            out
        };
        // Requête ordinaire : servie (le client est le compte d'OExplore).
        let ok = ask(format!("GET /{path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes());
        assert!(ok.starts_with("HTTP/1.1 200") && ok.ends_with("donnees de la preuve"), "{ok}");
        // Ligne démesurée, ou trop d'en-têtes : refusées sans tout lire.
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(20_000));
        assert!(ask(long.as_bytes()).starts_with("HTTP/1.1 414"));
        let many = format!("GET /{path} HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(100));
        assert!(ask(many.as_bytes()).starts_with("HTTP/1.1 431"));
        // Adresse inconnue : rien.
        assert!(ask(b"GET /0000 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        #[cfg(target_os = "linux")]
        {
            // Le propriétaire du socket client se retrouve dans /proc/net/tcp.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (accepted, _) = listener.accept().unwrap();
            assert_eq!(peer_uid(&accepted), Some(allowed_uids()[0]), "propriétaire du client relevé");
            assert!(peer_allowed(&accepted));
            // Un autre compte du poste, qui aurait lu l'adresse dans la ligne de commande d'un
            // outil, n'est pas servi. Faisable seulement en administrateur (setpriv).
            if allowed_uids()[0] == 0 && std::path::Path::new("/usr/bin/setpriv").exists() {
                let (host, port) = addr.split_once(':').unwrap();
                // Le refus vient dès la connexion, avant toute requête : le client n'a qu'à lire.
                let script = format!("exec 3<>/dev/tcp/{host}/{port}; cat <&3");
                let out = Command::new("/usr/bin/setpriv").args(["--reuid=4242", "--regid=4242", "--clear-groups", "bash", "-c", &script]).current_dir("/").output().unwrap();
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(text.starts_with("HTTP/1.1 403") && !text.contains("donnees"), "autre compte servi : {text} ({})", String::from_utf8_lossy(&out.stderr));
            }
        }
    }

    /// mpv, lancé comme lecteur externe (profil `Player`, écritures restreintes
    /// par Landlock depuis la vingt-troisième passe), lit toujours une vidéo du
    /// service local. Sauté si ffmpeg ou mpv ne sont pas installés.
    #[test]
    fn lecteur_confine_lit_le_service_local() {
        // Port du service local et mode strict : réglages globaux, partagés avec
        // les autres essais qui lancent un service ou des outils.
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("oexplore-lecteur-media-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let video = dir.join("mire.mp4");
        let made = Command::new("ffmpeg").args(["-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=2", "-pix_fmt", "yuv420p"]).arg(&video).status();
        let has_mpv = Command::new("mpv").arg("--version").stdout(Stdio::null()).status().is_ok_and(|s| s.success());
        if !made.is_ok_and(|s| s.success()) || !has_mpv {
            eprintln!("ffmpeg ou mpv absent : essai sauté");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let data = std::fs::read(&video).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let server = MediaServer::start().unwrap();
        let url = server.publish(Arc::new(oexplore_engine::source::MemSource(Arc::from(data))));
        let lavf = format!("--demuxer-lavf-o=protocol_whitelist=[{PROTOCOL_WHITELIST}],format_whitelist=[{FORMAT_WHITELIST}]");
        let mut cmd = sandbox::command("mpv", Profile::Player);
        cmd.args(["--no-config", "--vo=null", "--ao=null", "--frames=5", "--really-quiet", "--demuxer=lavf", lavf.as_str()]).arg(&url).stdin(Stdio::null()).stderr(Stdio::piped());
        let out = sandbox::output(&mut cmd, Profile::Player).unwrap();
        assert!(out.status.success(), "mpv confiné : {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    }

    /// ffprobe et ffmpeg, confinés, lisent une vidéo servie par le service local.
    /// Sauté si ffmpeg n'est pas installé.
    #[test]
    fn outils_confines_lisent_le_service_local() {
        // Port du service local et mode strict : réglages globaux, partagés avec
        // les autres essais qui lancent un service ou des outils.
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("oexplore-media-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let video = dir.join("mire.mp4");
        let made = Command::new("ffmpeg")
            .args(["-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=2", "-pix_fmt", "yuv420p"])
            .arg(&video)
            .status();
        if !made.is_ok_and(|s| s.success()) {
            eprintln!("ffmpeg absent : essai sauté");
            return;
        }
        let data = std::fs::read(&video).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let server = MediaServer::start().unwrap();
        let url = server.publish(Arc::new(oexplore_engine::source::MemSource(Arc::from(data))));
        let info = probe(&url).expect("ffprobe confiné");
        assert_eq!((info.width, info.height), (160, 120));
        assert!((duration(&url).unwrap() - 2.0).abs() < 0.2);
        let img = frame_rgba(&url, 1.0, 80).expect("ffmpeg confiné");
        assert_eq!(img.width(), 80);
    }
}

/// Les essais qui changent la recherche locale passent l'un après l'autre.
#[cfg(test)]
pub(crate) static LOCAL_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(all(test, unix))]
mod local_dir_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Petit script qui se présente comme un outil.
    fn fake_tool(dir: &std::path::Path, name: &str, mode: u32) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\necho \"{name} version 9.9-local\"\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// Un outil posé à côté de l'exécutable est trouvé, et l'emporte sur le PATH ;
    /// la case des réglages l'écarte.
    #[test]
    fn outil_a_cote_de_l_executable() {
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "oexplore-essai-voisin";
        let path = fake_tool(&exe_dir().unwrap(), name, 0o755);
        set_local_dir(true);
        let info = detect_tool(name);
        assert_eq!(info.version.as_deref(), Some("9.9-local"));
        assert_eq!(info.path.as_deref(), Some(path.as_path()));
        assert!(info.problem.is_none());
        set_local_dir(false);
        assert!(!detect_tool(name).found());
        set_local_dir(true);
        let _ = std::fs::remove_file(&path);
    }

    /// Disposition des archives de ffmpeg pour Windows : `ffmpeg/bin/`.
    #[test]
    fn outil_dans_ffmpeg_bin() {
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "oexplore-essai-bin";
        let dir = exe_dir().unwrap().join("ffmpeg").join("bin");
        let path = fake_tool(&dir, name, 0o755);
        set_local_dir(true);
        assert_eq!(detect_tool(name).path.as_deref(), Some(path.as_path()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
        let _ = std::fs::remove_dir(dir.parent().unwrap());
    }

    /// Un fichier présent mais qui ne peut pas être lancé n'est pas « introuvable » :
    /// la raison est rapportée.
    #[test]
    fn outil_present_mais_inutilisable() {
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "oexplore-essai-bloque";
        let path = fake_tool(&exe_dir().unwrap(), name, 0o644);
        set_local_dir(true);
        let info = detect_tool(name);
        let _ = std::fs::remove_file(&path);
        assert!(!info.found());
        let problem = info.problem.expect("raison rapportée");
        assert!(problem.contains(&path.display().to_string()), "{problem}");
        assert!(problem.contains("ne démarre pas"), "{problem}");
    }

    /// Un outil qui s'arrête sans rien écrire : son code de sortie est rapporté.
    #[test]
    fn outil_muet() {
        let _lock = LOCAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "oexplore-essai-muet";
        let dir = exe_dir().unwrap();
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        set_local_dir(true);
        let info = detect_tool(name);
        let _ = std::fs::remove_file(&path);
        assert!(!info.found());
        assert!(info.problem.unwrap().contains("code 3"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// Un outil confiné dans son Job Object va au bout et rend sa sortie : le
    /// job lâché trop tôt le tuait dès son lancement (ffmpeg « inutilisable »).
    #[test]
    fn outil_confine_va_au_bout() {
        let out = run(sandbox::command("cmd", Profile::Decoder).args(["/C", "echo", "oexplore"]), Duration::from_secs(10), false);
        assert!(String::from_utf8_lossy(&out.expect("sortie de l'outil")).contains("oexplore"));
    }
}

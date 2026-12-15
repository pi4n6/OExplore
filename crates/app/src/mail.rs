//! Courriels : messages EML, EMLX et MSG, boîtes mbox, PST et OST d'Outlook.
//!
//! Tout est lu depuis la preuve, en lecture seule, dans un fil à part : chaque
//! fichier ouvert a son propre fil, qui garde la boîte ouverte et répond aux
//! demandes de l'interface (contenu d'un dossier, un message). Les messages
//! d'une boîte ne sont décodés qu'à la demande.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};

use cfb::CompoundFile;
use mail_parser::{Address, MessageParser, MimeHeaders};
use outlook_pst::ltp::prop_context::PropertyValue;
use outlook_pst::ltp::table_context::{TableContext, TableRowData};
use outlook_pst::messaging::attachment::{AnsiAttachment, Attachment as PstAttachment, AttachmentData, UnicodeAttachment};
use outlook_pst::messaging::message::{AnsiMessage, Message as PstMessage, UnicodeMessage};
use outlook_pst::messaging::store::{AnsiStore, Store, UnicodeStore};
use outlook_pst::ndb::node_id::NodeId;
use outlook_pst::{AnsiPstFile, PstReader, UnicodePstFile};
use oexplore_engine::catalog::{filetime_to_unix, NodeSource};
use oexplore_engine::sig::Ident;
use oexplore_engine::source::Source;
use oexplore_engine::Evidence;

use crate::jobs::{Bus, Key};

/// Au-delà, un message (ou une pièce jointe) n'est lu qu'en partie.
const MAX_MESSAGE: u64 = 256 << 20;
/// En-têtes lus pour la liste d'une boîte mbox.
const SUMMARY_HEAD: u64 = 64 << 10;

/// Les formats affichés.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Eml,
    Emlx,
    Msg,
    Mbox,
    Pst,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Eml => tr!("Message EML", "EML message"),
            Kind::Emlx => tr!("Message Apple Mail (EMLX)", "Apple Mail message (EMLX)"),
            Kind::Msg => tr!("Message Outlook (MSG)", "Outlook message (MSG)"),
            Kind::Mbox => tr!("Boîte mbox", "mbox mailbox"),
            Kind::Pst => tr!("Boîte Outlook (PST / OST)", "Outlook mailbox (PST / OST)"),
        }
    }

    pub fn is_mailbox(self) -> bool {
        matches!(self, Kind::Mbox | Kind::Pst)
    }
}

/// Format de courriel d'un fichier : d'après son contenu, sinon d'après son
/// extension tant que le contenu n'a pas été identifié.
pub fn kind(ident: &Ident, ext: &str) -> Option<Kind> {
    match ident.type_name() {
        "Message EML" => Some(Kind::Eml),
        "Message Apple Mail (EMLX)" => Some(Kind::Emlx),
        "Message Outlook (MSG)" => Some(Kind::Msg),
        "Boîte mbox" => Some(Kind::Mbox),
        "Outlook PST" | "Outlook OST" | "Outlook (PST/OST)" => Some(Kind::Pst),
        _ if ident.by_content => None,
        _ => match ext {
            "eml" => Some(Kind::Eml),
            "emlx" => Some(Kind::Emlx),
            "msg" => Some(Kind::Msg),
            "mbox" | "mbx" => Some(Kind::Mbox),
            "pst" | "ost" => Some(Kind::Pst),
            _ => None,
        },
    }
}

// ------------------------------------------------------------------ modèle

/// Un message décodé, prêt à afficher.
#[derive(Clone, Default)]
pub struct Mail {
    pub subject: String,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    /// Date d'envoi (en-tête Date, ou soumission chez Outlook), secondes Unix.
    pub date: Option<i64>,
    /// Date de réception (Outlook), secondes Unix.
    pub received: Option<i64>,
    pub message_id: String,
    /// Classe Outlook : IPM.Note (courriel), IPM.Appointment (rendez-vous)…
    pub class: String,
    /// En-têtes Internet tels qu'écrits : Received, Return-Path, DKIM…
    pub headers: Vec<(String, String)>,
    pub text: String,
    /// Le texte vient du corps HTML, converti.
    pub text_from_html: bool,
    pub html: Option<String>,
    pub attachments: Vec<Attachment>,
    /// Où se trouve le message dans le fichier.
    pub location: String,
    /// Anomalies rencontrées au décodage.
    pub notes: Vec<String>,
}

#[derive(Clone)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// `None` : contenu non extrait (voir `note`).
    pub data: Option<Arc<Vec<u8>>>,
    pub inline: bool,
    pub note: Option<String>,
    /// Message joint, décodé pour être lu sur place.
    pub embedded: Option<Box<Mail>>,
}

#[derive(Clone)]
pub struct Folder {
    pub name: String,
    pub depth: usize,
    /// Nombre de messages annoncé par la boîte.
    pub count: usize,
}

/// Une ligne de la liste des messages.
#[derive(Clone)]
pub struct Summary {
    pub date: Option<i64>,
    pub from: String,
    pub subject: String,
    pub size: u64,
    pub attachments: bool,
    /// Classe Outlook (IPM.Note, IPM.Appointment…) ; vide hors PST.
    pub class: String,
    pub at: Loc,
}

/// Où relire un message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loc {
    /// Octets du message dans la boîte mbox, ligne « From » comprise.
    Mbox { offset: u64, len: u64 },
    /// Identifiant de nœud du message dans le PST.
    Pst(u32),
}

#[derive(Clone, Default)]
pub enum Phase {
    #[default]
    Starting,
    Loading {
        step: String,
        done: u64,
        total: u64,
    },
    Ready,
    Failed(String),
}

/// Ce que le fil de lecture a trouvé jusqu'ici.
#[derive(Default)]
pub struct State {
    pub phase: Phase,
    pub folders: Vec<Folder>,
    /// Dossier dont `items` donne le contenu.
    pub folder: Option<usize>,
    pub items: Vec<Summary>,
    /// Liste complète (une boîte mbox se remplit par paquets).
    pub complete: bool,
    pub list_error: Option<String>,
    /// Dernier message demandé, et son contenu.
    pub message: Option<(Loc, Result<Mail, String>)>,
    /// Message d'un fichier EML ou EMLX.
    pub mail: Option<Mail>,
    pub notes: Vec<String>,
}

pub enum Request {
    Folder(usize),
    Open(Loc),
}

/// Un fichier de courriels ouvert, et le fil qui le lit. Le fil s'arrête dès
/// que ce lecteur est abandonné.
pub struct Reader {
    pub key: Key,
    pub kind: Kind,
    pub state: Arc<Mutex<State>>,
    tx: Sender<Request>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl Reader {
    pub fn start(ev: &Arc<Evidence>, key: Key, kind: Kind, bus: &Bus) -> Reader {
        let vol = ev.volumes[key.0 as usize].clone();
        let len = vol.data_len(key.1);
        let src: Source = Arc::new(NodeSource { volume: vol, id: key.1 });
        Reader::from_source(src, len, key, kind, bus.ctx.clone())
    }

    /// Lecteur sur des octets quelconques : `len` octets de `src`.
    pub fn from_source(src: Source, len: u64, key: Key, kind: Kind, ctx: eframe::egui::Context) -> Reader {
        let state = Arc::new(Mutex::new(State::default()));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let w = Worker { src, len, state: state.clone(), cancel: cancel.clone(), ctx, rx };
        let _ = std::thread::Builder::new().name("courriels".into()).spawn(move || w.run(kind));
        Reader { key, kind, state, tx, cancel }
    }

    pub fn request(&self, r: Request) {
        let _ = self.tx.send(r);
    }
}

// ------------------------------------------------------------ fil de lecture

struct Worker {
    src: Source,
    len: u64,
    state: Arc<Mutex<State>>,
    cancel: Arc<AtomicBool>,
    ctx: eframe::egui::Context,
    rx: Receiver<Request>,
}

/// Une boîte PST ouverte, selon sa variante.
enum Pst {
    Unicode(Rc<UnicodeStore>),
    Ansi(Rc<AnsiStore>),
}

impl Worker {
    fn update(&self, f: impl FnOnce(&mut State)) {
        if let Ok(mut s) = self.state.lock() {
            f(&mut s);
        }
        self.ctx.request_repaint();
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn run(self, kind: Kind) {
        let outcome = catch_unwind(AssertUnwindSafe(|| match kind {
            Kind::Eml | Kind::Emlx => self.single(kind),
            Kind::Msg => self.msg(),
            Kind::Mbox => self.mbox(),
            Kind::Pst => self.pst(),
        }));
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(e)) => self.update(|s| s.phase = Phase::Failed(e)),
            Err(_) => self.update(|s| s.phase = Phase::Failed(tr!("structure incohérente : la lecture a été interrompue.", "inconsistent structure: reading was interrupted.").into())),
        }
    }

    fn read(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let len = len.min(self.len.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let n = self.src.read_at(offset + done as u64, &mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        buf.truncate(done);
        Ok(buf)
    }

    // -- EML, EMLX

    fn single(&self, kind: Kind) -> Result<(), String> {
        let raw = self.read(0, MAX_MESSAGE).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        let mut mail = single_mail(&raw, kind);
        if self.len > MAX_MESSAGE {
            mail.notes.push(trf!("Fichier de {} : seuls les 256 premiers Mio sont lus.", "{} file: only the first 256 MiB are read.", self.len));
        }
        mail.location = trf!("fichier entier ({} octets)", "whole file ({} bytes)", self.len);
        self.update(|s| {
            s.mail = Some(mail);
            s.phase = Phase::Ready;
        });
        Ok(())
    }

    // -- MSG

    fn msg(&self) -> Result<(), String> {
        let mail = msg_file(&self.src, self.len)?;
        self.update(|s| {
            s.mail = Some(mail);
            s.phase = Phase::Ready;
        });
        Ok(())
    }

    // -- mbox

    fn mbox(&self) -> Result<(), String> {
        let starts = self.scan_mbox().map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if self.cancelled() {
            return Ok(());
        }
        self.mbox_list(starts)
    }
}

/// Message d'un fichier EML ou EMLX (`raw` : ses octets, ou leur début).
fn single_mail(raw: &[u8], kind: Kind) -> Mail {
    let mut notes = Vec::new();
    let body: &[u8] = if kind == Kind::Emlx {
            // EMLX : la longueur du message sur la première ligne, puis le message,
            // puis une liste de propriétés Apple (drapeaux, dates) laissée de côté.
            let nl = raw.iter().position(|&c| c == b'\n').unwrap_or(0);
            let declared: Option<usize> = std::str::from_utf8(&raw[..nl]).ok().and_then(|s| s.trim().parse().ok());
            let start = (nl + 1).min(raw.len());
            match declared {
                Some(n) if start + n <= raw.len() => &raw[start..start + n],
                _ => {
                    notes.push(tr!("Longueur annoncée par l'en-tête EMLX absente ou incohérente : tout le fichier est lu comme message.", "Length announced by the EMLX header missing or inconsistent: the whole file is read as a message.").into());
                    &raw[start..]
                }
            }
        } else {
            raw
        };
    let mut mail = parse_rfc822(body);
    mail.notes.extend(notes);
    mail
}

/// Message d'un fichier MSG d'Outlook.
fn msg_file(src: &Source, len: u64) -> Result<Mail, String> {
    let reader = BufReader::with_capacity(1 << 16, NodeReader { src: src.clone(), pos: 0, len });
    let mut cf = CompoundFile::open(reader).map_err(|e| trf!("fichier OLE illisible : {e}", "unreadable OLE file: {e}"))?;
    let mut mail = msg_mail(&mut cf, "", true, 0);
    if !cf.is_stream("/__properties_version1.0") {
        mail.notes.push(tr!("Pas de flux de propriétés MAPI : ce fichier OLE n'est peut-être pas un message Outlook.", "No MAPI property stream: this OLE file may not be an Outlook message.").into());
    }
    mail.location = trf!("fichier entier ({len} octets)", "whole file ({len} bytes)");
    Ok(mail)
}

/// Début d'un message dans une boîte mbox : ligne « From » au début du
/// fichier, après une ligne vide, ou portant une heure (« From x Mon Jan 1 10:00:00 »).
fn mbox_start(line: &[u8], prev_blank: bool) -> bool {
    line.starts_with(b"From ") && (prev_blank || has_time(line))
}

impl Worker {
    fn mbox_list(&self, starts: Vec<u64>) -> Result<(), String> {
        let mut ranges = Vec::with_capacity(starts.len());
        for (i, &s) in starts.iter().enumerate() {
            let end = starts.get(i + 1).copied().unwrap_or(self.len);
            ranges.push(Loc::Mbox { offset: s, len: end - s });
        }
        let count = ranges.len();
        self.update(|s| {
            s.folders = vec![Folder { name: tr!("Boîte", "Mailbox").into(), depth: 0, count }];
            s.folder = Some(0);
            s.phase = Phase::Ready;
            if count == 0 {
                s.notes.push(tr!("Aucune ligne « From » de début de message : ce n'est peut-être pas une boîte mbox.", "No “From” line starting a message: this may not be an mbox mailbox.").into());
            }
        });
        // Les en-têtes sont lus par paquets ; une demande de message passe entre deux.
        let mut batch = Vec::new();
        for (i, loc) in ranges.iter().enumerate() {
            if self.cancelled() {
                return Ok(());
            }
            loop {
                match self.rx.try_recv() {
                    Ok(Request::Open(at)) => self.open_mbox(at),
                    Ok(Request::Folder(_)) => {}
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Ok(()),
                }
            }
            let Loc::Mbox { offset, len } = *loc else { continue };
            let head = self.read(offset, len.min(SUMMARY_HEAD)).unwrap_or_default();
            batch.push(mbox_summary(&head, *loc, len));
            if batch.len() == 500 || i + 1 == count {
                let done = i + 1 == count;
                let items = std::mem::take(&mut batch);
                self.update(|s| {
                    s.items.extend(items);
                    s.complete = done;
                });
            }
        }
        self.update(|s| s.complete = true);
        while let Ok(r) = self.rx.recv() {
            if let Request::Open(at) = r {
                self.open_mbox(at);
            }
        }
        Ok(())
    }

    /// Débuts de messages : lignes commençant par « From » au début du fichier,
    /// après une ligne vide, ou portant une heure (« From x Mon Jan 1 10:00:00 »).
    fn scan_mbox(&self) -> io::Result<Vec<u64>> {
        let mut buf = vec![0u8; 1 << 20];
        let (mut pos, mut line_start, mut line_len) = (0u64, 0u64, 0usize);
        let mut head: Vec<u8> = Vec::with_capacity(128);
        let mut prev_blank = true;
        let mut starts = Vec::new();
        let mut finish = |start: u64, head: &[u8], len: usize, prev_blank: &mut bool| {
            let line = head.strip_suffix(b"\r").unwrap_or(head);
            if mbox_start(line, *prev_blank) {
                starts.push(start);
            }
            *prev_blank = len == 0 || (len == 1 && head == b"\r");
        };
        loop {
            if self.cancelled() {
                return Ok(Vec::new());
            }
            let n = self.src.read_at(pos, &mut buf)?;
            if n == 0 {
                break;
            }
            for (i, &c) in buf[..n].iter().enumerate() {
                if c == b'\n' {
                    finish(line_start, &head, line_len, &mut prev_blank);
                    line_start = pos + i as u64 + 1;
                    head.clear();
                    line_len = 0;
                } else {
                    if head.len() < 100 {
                        head.push(c);
                    }
                    line_len += 1;
                }
            }
            pos += n as u64;
            let total = self.len;
            self.update(|s| s.phase = Phase::Loading { step: tr!("Recherche des messages de la boîte", "Searching for the mailbox's messages").into(), done: pos, total });
        }
        if line_len > 0 {
            finish(line_start, &head, line_len, &mut prev_blank);
        }
        Ok(starts)
    }

    fn open_mbox(&self, at: Loc) {
        let Loc::Mbox { offset, len } = at else { return };
        let result = self.read(offset, len.min(MAX_MESSAGE)).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}")).map(|raw| {
            // La ligne « From » de la boîte ne fait pas partie du message.
            let body = raw.iter().position(|&c| c == b'\n').map_or(&raw[..], |nl| &raw[nl + 1..]);
            let mut mail = parse_rfc822(body);
            mail.location = trf!("octets {offset:#X} à {:#X} de la boîte ({len} octets)", "bytes {offset:#X} to {:#X} of the mailbox ({len} bytes)", offset + len);
            if len > MAX_MESSAGE {
                mail.notes.push(tr!("Message de plus de 256 Mio : seul le début est lu.", "Message larger than 256 MiB: only the beginning is read.").into());
            }
            mail
        });
        self.update(|s| s.message = Some((at, result)));
    }

    // -- PST, OST

    fn pst(&self) -> Result<(), String> {
        self.update(|s| s.phase = Phase::Loading { step: tr!("Ouverture de la boîte Outlook", "Opening the Outlook mailbox").into(), done: 0, total: 0 });
        let store = self.open_pst()?;
        let dyn_store = store.dyn_store();
        let mut folders = Vec::new();
        let mut nids = Vec::new();
        let mut notes = Vec::new();
        // Racine de la boîte (NID 0x122) : on part d'elle plutôt que du seul sous-arbre
        // IPM, pour montrer aussi les dossiers de recherche et ceux qu'Outlook cache.
        let mut seen = HashSet::new();
        walk_folders(&dyn_store, 0x122, 0, &mut folders, &mut nids, &mut seen, &mut notes);
        if folders.is_empty() {
            if let Ok(nid) = dyn_store.properties().ipm_sub_tree_entry_id().map(|e| u32::from(e.node_id())) {
                walk_folders(&dyn_store, nid, 0, &mut folders, &mut nids, &mut seen, &mut notes);
            }
        }
        if folders.is_empty() {
            return Err(tr!("aucun dossier lisible dans la boîte.", "no readable folder in the mailbox.").into());
        }
        let name = dyn_store.properties().display_name().unwrap_or_default();
        self.update(|s| {
            s.folders = folders;
            s.notes = notes;
            if !name.is_empty() {
                s.notes.insert(0, trf!("Nom de la boîte : {name}", "Mailbox name: {name}"));
            }
            s.phase = Phase::Ready;
        });
        // Une demande de dossier arrivée pendant le remplissage d'une liste l'interrompt.
        let mut pending: Option<Request> = None;
        loop {
            let r = match pending.take() {
                Some(r) => r,
                None => match self.rx.recv() {
                    Ok(r) => r,
                    Err(_) => break,
                },
            };
            if self.cancelled() {
                break;
            }
            match r {
                Request::Folder(i) => {
                    if let Some(&nid) = nids.get(i) {
                        pending = self.list_pst(&store, &dyn_store, i, nid);
                    }
                }
                Request::Open(at) => self.open_pst_message(&store, at),
            }
        }
        Ok(())
    }

    fn open_pst_message(&self, store: &Pst, at: Loc) {
        let Loc::Pst(nid) = at else { return };
        let result = catch_unwind(AssertUnwindSafe(|| store.open_message(nid))).unwrap_or_else(|_| Err(tr!("structure incohérente", "inconsistent structure").into()));
        self.update(|s| s.message = Some((at, result)));
    }

    /// Remplit la liste d'un dossier par paquets ; un message demandé entre-temps
    /// est ouvert entre deux paquets. Renvoie la demande de dossier qui a
    /// interrompu celui-ci, s'il y en a une.
    fn list_pst(&self, store: &Pst, dyn_store: &Rc<dyn Store>, i: usize, nid: u32) -> Option<Request> {
        self.update(|s| {
            s.folder = Some(i);
            s.items.clear();
            s.complete = false;
            s.list_error = None;
        });
        let rows = match catch_unwind(AssertUnwindSafe(|| pst_rows(dyn_store, nid))).unwrap_or_else(|_| Err(tr!("structure incohérente", "inconsistent structure").into())) {
            Ok(rows) => rows,
            Err(e) => {
                self.update(|s| {
                    s.list_error = Some(trf!("Contenu du dossier illisible : {e}", "Unreadable folder content: {e}"));
                    s.complete = true;
                });
                return None;
            }
        };
        for chunk in rows.chunks(200) {
            loop {
                match self.rx.try_recv() {
                    Ok(Request::Open(at)) => self.open_pst_message(store, at),
                    Ok(r @ Request::Folder(_)) => return Some(r),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return None,
                }
            }
            if self.cancelled() {
                return None;
            }
            let items: Vec<Summary> = chunk.iter().map(|(n, p)| pst_summary(dyn_store, *n, p)).collect();
            self.update(|s| {
                if s.folder == Some(i) {
                    s.items.extend(items);
                }
            });
        }
        self.update(|s| {
            if s.folder == Some(i) {
                s.complete = true;
            }
        });
        None
    }

    fn open_pst(&self) -> Result<Pst, String> {
        open_pst(&self.src, self.len)
    }
}

/// Boîte PST ou OST, Unicode ou ANSI.
fn open_pst(src: &Source, len: u64) -> Result<Pst, String> {
    let reader = || -> Box<dyn PstReader> { Box::new(BufReader::with_capacity(1 << 16, NodeReader { src: src.clone(), pos: 0, len })) };
    let unicode = UnicodePstFile::read_from(reader()).and_then(|f| UnicodeStore::read(Rc::new(f)));
    match unicode {
        Ok(s) => Ok(Pst::Unicode(s)),
        Err(e_unicode) => match AnsiPstFile::read_from(reader()).and_then(|f| AnsiStore::read(Rc::new(f))) {
            Ok(s) => Ok(Pst::Ansi(s)),
            Err(e_ansi) => Err(trf!("boîte Outlook illisible (Unicode : {e_unicode} ; ANSI : {e_ansi})", "unreadable Outlook mailbox (Unicode: {e_unicode}; ANSI: {e_ansi})")),
        },
    }
}

// ------------------------------------------------------------- vignettes

/// Début d'un message EML lu pour sa vignette.
const APERCU_MESSAGE: u64 = 4 << 20;
/// Début d'une boîte mbox lu pour sa vignette.
const APERCU_MBOX: u64 = 1 << 20;
/// Messages d'une boîte mbox gardés pour sa vignette.
const APERCU_MESSAGES: usize = 16;

/// Ce que la vignette d'un fichier de courriels montre : ce que l'Aperçu en
/// montre d'abord, lu sans fil à part ni attente.
pub enum Apercu {
    /// EML, EMLX, MSG : le message.
    Message(Box<Mail>),
    /// mbox : les premiers messages (en-têtes) ; `plus` : la boîte en a d'autres, ou peut en avoir.
    Messages { items: Vec<Summary>, plus: bool },
    /// PST, OST : nom de la boîte et dossiers.
    Dossiers { nom: String, dossiers: Vec<Folder> },
}

/// Lit un fichier de courriels pour sa vignette : un message n'est lu qu'en
/// partie (`APERCU_MESSAGE`), une boîte mbox seulement à son début, une boîte
/// Outlook seulement pour la liste de ses dossiers. Rien n'est mis en cache.
pub fn apercu(src: Source, len: u64, kind: Kind) -> Result<Apercu, String> {
    let read = |offset: u64, n: u64| -> io::Result<Vec<u8>> {
        let n = n.min(len.saturating_sub(offset)) as usize;
        let mut buf = vec![0u8; n];
        let mut done = 0;
        while done < n {
            let k = src.read_at(offset + done as u64, &mut buf[done..])?;
            if k == 0 {
                break;
            }
            done += k;
        }
        buf.truncate(done);
        Ok(buf)
    };
    catch_unwind(AssertUnwindSafe(|| match kind {
        Kind::Eml | Kind::Emlx => {
            let raw = read(0, APERCU_MESSAGE).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            Ok(Apercu::Message(Box::new(single_mail(&raw, kind))))
        }
        Kind::Msg => msg_file(&src, len).map(|m| Apercu::Message(Box::new(m))),
        Kind::Mbox => {
            let head = read(0, APERCU_MBOX).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            let mut starts = Vec::new();
            let mut prev_blank = true;
            let mut pos = 0usize;
            for line in head.split_inclusive(|&c| c == b'\n') {
                let text = line.strip_suffix(b"\n").unwrap_or(line);
                let text = text.strip_suffix(b"\r").unwrap_or(text);
                if mbox_start(text, prev_blank) {
                    starts.push(pos);
                }
                prev_blank = text.is_empty();
                pos += line.len();
            }
            let plus = len > head.len() as u64 || starts.len() > APERCU_MESSAGES;
            let items = starts
                .iter()
                .enumerate()
                .take(APERCU_MESSAGES)
                .map(|(i, &s)| {
                    let end = starts.get(i + 1).copied().unwrap_or(head.len());
                    let at = Loc::Mbox { offset: s as u64, len: (end - s) as u64 };
                    mbox_summary(&head[s..end.min(s + SUMMARY_HEAD as usize)], at, (end - s) as u64)
                })
                .collect();
            Ok(Apercu::Messages { items, plus })
        }
        Kind::Pst => {
            let store = open_pst(&src, len)?.dyn_store();
            let (mut dossiers, mut nids, mut notes, mut seen) = (Vec::new(), Vec::new(), Vec::new(), HashSet::new());
            walk_folders(&store, NID_ROOT_FOLDER, 0, &mut dossiers, &mut nids, &mut seen, &mut notes);
            if dossiers.is_empty() {
                if let Ok(nid) = store.properties().ipm_sub_tree_entry_id().map(|e| u32::from(e.node_id())) {
                    walk_folders(&store, nid, 0, &mut dossiers, &mut nids, &mut seen, &mut notes);
                }
            }
            if dossiers.is_empty() {
                return Err(tr!("aucun dossier lisible dans la boîte.", "no readable folder in the mailbox.").into());
            }
            Ok(Apercu::Dossiers { nom: store.properties().display_name().unwrap_or_default(), dossiers })
        }
    }))
    .unwrap_or_else(|_| Err(tr!("structure incohérente : la lecture a été interrompue.", "inconsistent structure: reading was interrupted.").into()))
}

/// Lecture séquentielle d'un fichier de la preuve, pour les bibliothèques qui
/// attendent `Read + Seek`.
struct NodeReader {
    src: Source,
    pos: u64,
    len: u64,
}

impl Read for NodeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        let n = self.src.read_at(self.pos, &mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for NodeReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let next = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = next.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr!("position négative", "negative position")))?;
        Ok(self.pos)
    }
}

fn has_time(line: &[u8]) -> bool {
    line.windows(5).any(|w| w[0].is_ascii_digit() && w[1].is_ascii_digit() && w[2] == b':' && w[3].is_ascii_digit() && w[4].is_ascii_digit())
}

// ---------------------------------------------------------- RFC 5322 (EML)

/// « Nom <adresse> » pour chaque destinataire, séparés par des virgules.
fn addresses(a: Option<&Address>) -> String {
    let Some(a) = a else { return String::new() };
    a.iter()
        .map(|x| match (x.name.as_deref(), x.address.as_deref()) {
            (Some(n), Some(m)) if !n.is_empty() => format!("{n} <{m}>"),
            (_, Some(m)) => m.to_string(),
            (Some(n), None) => n.to_string(),
            (None, None) => String::new(),
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Texte d'un corps HTML, qui n'est jamais interprété : titres, paragraphes,
/// listes et lignes de tableau passent à la ligne avant la conversion.
pub fn html_text(html: &str) -> String {
    const BLOCK: &[&str] = &[
        "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "table", "ul", "ol", "blockquote", "pre", "hr", "dt", "dd", "section", "article", "header",
        "footer", "address",
    ];
    let mut prepared = String::with_capacity(html.len() + html.len() / 16);
    let mut rest = html;
    while let Some(lt) = rest.find('<') {
        prepared.push_str(&rest[..lt]);
        let name: String = rest[lt + 1..].trim_start_matches('/').chars().take_while(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
        if BLOCK.contains(&name.as_str()) {
            prepared.push_str("<br>");
        } else if name == "td" || name == "th" {
            prepared.push(' ');
        }
        prepared.push('<');
        rest = &rest[lt + 1..];
    }
    prepared.push_str(rest);
    let text = mail_parser::decoders::html::html_to_text(&prepared);
    // Lignes vides en rafale ramenées à une seule.
    let mut out = String::with_capacity(text.len());
    let mut blank = 0;
    for line in text.lines() {
        let line = line.trim_end();
        blank = if line.trim().is_empty() { blank + 1 } else { 0 };
        if blank <= 1 {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.trim().to_string()
}

/// Valeur d'en-tête sur une ligne : les replis (CRLF + espace) deviennent des espaces.
fn unfold(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (i, part) in v.split('\n').enumerate() {
        let part = part.strip_suffix('\r').unwrap_or(part);
        if i > 0 {
            out.push(' ');
        }
        out.push_str(part.trim_start_matches([' ', '\t']).trim_end());
    }
    out.trim().to_string()
}

pub fn parse_rfc822(raw: &[u8]) -> Mail {
    parse_rfc822_at(raw, 0)
}

fn parse_rfc822_at(raw: &[u8], depth: usize) -> Mail {
    let mut m = Mail::default();
    let Some(msg) = MessageParser::default().parse(raw) else {
        m.notes.push(tr!("Aucun en-tête de courriel reconnu : le contenu n'est pas décodé.", "No email header recognized: the content is not decoded.").into());
        m.text = String::from_utf8_lossy(&raw[..raw.len().min(1 << 20)]).into_owned();
        return m;
    };
    m.subject = msg.subject().unwrap_or_default().to_string();
    m.from = addresses(msg.from());
    m.to = addresses(msg.to());
    m.cc = addresses(msg.cc());
    m.bcc = addresses(msg.bcc());
    m.date = msg.date().map(|d| d.to_timestamp());
    m.message_id = msg.message_id().unwrap_or_default().to_string();
    let whole = msg.raw_message();
    for h in msg.headers() {
        let value = whole.get(h.offset_start as usize..h.offset_end as usize).map(String::from_utf8_lossy).unwrap_or_default();
        m.headers.push((h.name.as_str().to_string(), unfold(&value)));
    }
    // mail-parser fabrique un HTML à partir du texte, et l'inverse : on ne garde
    // que les corps réellement présents dans le message.
    m.html = msg.html_part(0).filter(|p| p.is_content_type("text", "html")).and_then(|p| p.text_contents()).map(str::to_string);
    match msg.text_part(0).filter(|p| !p.is_content_type("text", "html")).and_then(|p| p.text_contents()) {
        Some(t) if !t.trim().is_empty() => m.text = t.to_string(),
        _ => {
            if let Some(h) = &m.html {
                m.text = html_text(h);
                m.text_from_html = true;
            }
        }
    }
    for part in msg.attachments() {
        let mime = part.content_type().map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("?"))).unwrap_or_else(|| "application/octet-stream".into());
        let (name, data, embedded) = match part.message() {
            // Message joint : exporté tel quel, en .eml, et lisible sur place.
            Some(inner) => {
                let subject = inner.subject().unwrap_or(tr!("message joint", "attached message"));
                let raw = inner.raw_message().to_vec();
                let embedded = (depth < 8).then(|| Box::new(parse_rfc822_at(&raw, depth + 1)));
                (part.attachment_name().map(str::to_string).unwrap_or_else(|| format!("{subject}.eml")), raw, embedded)
            }
            None => (part.attachment_name().unwrap_or(tr!("(sans nom)", "(no name)")).to_string(), part.contents().to_vec(), None),
        };
        let inline = part.content_disposition().is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline"));
        m.attachments.push(Attachment { name, mime, size: data.len() as u64, data: Some(Arc::new(data)), inline, note: None, embedded });
    }
    m
}

/// En-têtes seuls, pour la liste d'une boîte mbox.
fn mbox_summary(head: &[u8], at: Loc, len: u64) -> Summary {
    let body = head.iter().position(|&c| c == b'\n').map_or(head, |nl| &head[nl + 1..]);
    let msg = MessageParser::default().parse_headers(body);
    let (date, from, subject, attachments) = match &msg {
        Some(msg) => (
            msg.date().map(|d| d.to_timestamp()),
            addresses(msg.from()),
            msg.subject().unwrap_or_default().to_string(),
            msg.content_type().is_some_and(|c| c.ctype().eq_ignore_ascii_case("multipart") && c.subtype().is_some_and(|s| s.eq_ignore_ascii_case("mixed"))),
        ),
        None => (None, String::new(), tr!("(en-têtes illisibles)", "(unreadable headers)").into(), false),
    };
    Summary { date, from, subject, size: len, attachments, class: String::new(), at }
}

// ------------------------------------------------------------- PST, OST

const NID_ROOT_FOLDER: u32 = 0x122;

impl Pst {
    fn dyn_store(&self) -> Rc<dyn Store> {
        match self {
            Pst::Unicode(s) => s.clone(),
            Pst::Ansi(s) => s.clone(),
        }
    }

    fn open_message(&self, nid: u32) -> Result<Mail, String> {
        let entry = self.dyn_store().properties().make_entry_id(NodeId::from(nid)).map_err(|e| e.to_string())?;
        let mut mail = match self {
            Pst::Unicode(s) => {
                let msg = UnicodeMessage::read(s.clone(), &entry, None).map_err(|e| e.to_string())?;
                let owner = msg.clone();
                mail_from_pst(msg, &move |n| UnicodeAttachment::read(owner.clone(), n, None).map(|a| a as Rc<dyn PstAttachment>))
            }
            Pst::Ansi(s) => {
                let msg = AnsiMessage::read(s.clone(), &entry, None).map_err(|e| e.to_string())?;
                let owner = msg.clone();
                mail_from_pst(msg, &move |n| AnsiAttachment::read(owner.clone(), n, None).map(|a| a as Rc<dyn PstAttachment>))
            }
        };
        mail.location = trf!("nœud {nid:#X} de la boîte", "node {nid:#X} of the mailbox");
        Ok(mail)
    }
}

fn walk_folders(store: &Rc<dyn Store>, nid: u32, depth: usize, out: &mut Vec<Folder>, nids: &mut Vec<u32>, seen: &mut HashSet<u32>, notes: &mut Vec<String>) {
    if depth > 40 || !seen.insert(nid) {
        return;
    }
    let opened = store.properties().make_entry_id(NodeId::from(nid)).and_then(|e| store.open_folder(&e));
    let folder = match opened {
        Ok(f) => f,
        Err(e) => {
            if nid != NID_ROOT_FOLDER {
                notes.push(trf!("Dossier {nid:#X} illisible : {e}", "Folder {nid:#X} unreadable: {e}"));
            }
            return;
        }
    };
    let props = folder.properties();
    let name = props.display_name().ok().filter(|n| !n.is_empty()).unwrap_or_else(|| if depth == 0 { tr!("Racine", "Root").into() } else { tr!("(sans nom)", "(no name)").into() });
    let count = props.content_count().unwrap_or(0).max(0) as usize;
    out.push(Folder { name, depth, count });
    nids.push(nid);
    let children: Vec<u32> = folder.hierarchy_table().map(|t| t.rows_matrix().map(|r| u32::from(r.id())).collect()).unwrap_or_default();
    for child in children {
        walk_folders(store, child, depth + 1, out, nids, seen, notes);
    }
}

/// Valeurs d'une ligne de table, par identifiant de propriété.
fn row_props(table: &dyn TableContext, row: &TableRowData) -> HashMap<u16, PropertyValue> {
    let ctx = table.context();
    let mut out = HashMap::new();
    if let Ok(cells) = row.columns(ctx) {
        for (col, cell) in ctx.columns().iter().zip(cells) {
            if let Some(cell) = cell {
                if let Ok(v) = table.read_column(&cell, col.prop_type()) {
                    out.insert(col.prop_id(), v);
                }
            }
        }
    }
    out
}

fn pv_str(v: Option<&PropertyValue>) -> Option<String> {
    match v? {
        PropertyValue::String8(s) => Some(s.to_string()),
        PropertyValue::Unicode(s) => Some(s.to_string()),
        _ => None,
    }
    .map(|s| s.trim_end_matches('\0').to_string())
    .filter(|s| !s.is_empty())
}

fn pv_int(v: Option<&PropertyValue>) -> Option<i64> {
    match v? {
        PropertyValue::Integer16(i) => Some(*i as i64),
        PropertyValue::Integer32(i) => Some(*i as i64),
        PropertyValue::Integer64(i) => Some(*i),
        _ => None,
    }
}

fn pv_time(v: Option<&PropertyValue>) -> Option<i64> {
    match v? {
        PropertyValue::Time(t) => filetime_to_unix(*t as u64),
        _ => None,
    }
}

fn pv_bin(v: Option<&PropertyValue>) -> Option<&[u8]> {
    match v? {
        PropertyValue::Binary(b) => Some(b.buffer()),
        _ => None,
    }
}

/// Objet Outlook : un préfixe (« RE: ») peut être annoncé par 0x01 et sa longueur.
fn subject(s: String) -> String {
    match s.strip_prefix('\u{1}') {
        Some(rest) => rest.chars().skip(1).collect(),
        None => s,
    }
}

fn person(name: Option<String>, address: Option<String>) -> String {
    match (name, address) {
        (Some(n), Some(a)) if n != a => format!("{n} <{a}>"),
        (Some(n), _) => n,
        (None, Some(a)) => a,
        (None, None) => String::new(),
    }
}

/// Texte dans la page de code Windows annoncée (PR_INTERNET_CPID).
fn decode_codepage(bytes: &[u8], cpid: Option<i64>) -> String {
    let label = match cpid {
        Some(65001) | None => "utf-8",
        Some(20127) => "us-ascii",
        Some(28591) => "iso-8859-1",
        Some(28592) => "iso-8859-2",
        Some(28605) => "iso-8859-15",
        Some(932) => "shift_jis",
        Some(936) => "gbk",
        Some(949) => "euc-kr",
        Some(950) => "big5",
        Some(20866) => "koi8-r",
        Some(50220) => "iso-2022-jp",
        Some(51932) => "euc-jp",
        Some(c @ 1250..=1258) => return decode_label(bytes, &format!("windows-{c}")),
        Some(_) => "windows-1252",
    };
    decode_label(bytes, label)
}

fn decode_label(bytes: &[u8], label: &str) -> String {
    let enc = encoding_rs::Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::UTF_8);
    enc.decode(bytes).0.trim_end_matches('\0').to_string()
}

/// Identifiant de nœud de chaque message, et ses propriétés lues dans la table.
type Rows = Vec<(u32, HashMap<u16, PropertyValue>)>;

/// Messages d'un dossier, d'après sa table des contenus.
fn pst_rows(store: &Rc<dyn Store>, nid: u32) -> Result<Rows, String> {
    let entry = store.properties().make_entry_id(NodeId::from(nid)).map_err(|e| e.to_string())?;
    let folder = store.open_folder(&entry).map_err(|e| e.to_string())?;
    let Some(table) = folder.contents_table() else { return Ok(Vec::new()) };
    Ok(table.rows_matrix().map(|row| (u32::from(row.id()), row_props(table.as_ref(), row))).collect())
}

/// Ligne de liste. L'expéditeur est relu dans les propriétés du message : la
/// table des contenus des OST d'Outlook 2013 le donne faux (voir les essais).
fn pst_summary(store: &Rc<dyn Store>, nid: u32, p: &HashMap<u16, PropertyValue>) -> Summary {
    let sender = catch_unwind(AssertUnwindSafe(|| {
        let entry = store.properties().make_entry_id(NodeId::from(nid)).ok()?;
        let msg = store.open_message(&entry, Some(&[0x0042, 0x0C1A])).ok()?;
        let mp = msg.properties();
        pv_str(mp.get(0x0042)).or_else(|| pv_str(mp.get(0x0C1A)))
    }))
    .ok()
    .flatten();
    Summary {
        date: pv_time(p.get(&0x0E06)).or_else(|| pv_time(p.get(&0x0039))),
        from: sender.unwrap_or_default(),
        subject: pv_str(p.get(&0x0037)).map(subject).unwrap_or_default(),
        size: pv_int(p.get(&0x0E08)).unwrap_or(0).max(0) as u64,
        attachments: pv_int(p.get(&0x0E07)).is_some_and(|f| f & 0x10 != 0),
        class: pv_str(p.get(&0x001A)).unwrap_or_default(),
        at: Loc::Pst(nid),
    }
}

/// Nom courant d'une classe Outlook ; `None` pour un courriel ordinaire.
pub fn class_label(class: &str) -> Option<&'static str> {
    let c = class.to_ascii_lowercase();
    Some(if c.is_empty() || c == "ipm.note" || c.starts_with("ipm.note.") && !c.contains("smime") {
        return None;
    } else if c.contains("smime") {
        tr!("Courriel signé ou chiffré", "Signed or encrypted email")
    } else if c.starts_with("ipm.schedule.meeting") {
        "Invitation"
    } else if c.starts_with("ipm.appointment") {
        tr!("Rendez-vous", "Appointment")
    } else if c.starts_with("ipm.contact") {
        "Contact"
    } else if c.starts_with("ipm.distlist") {
        tr!("Liste de diffusion", "Distribution list")
    } else if c.starts_with("ipm.task") {
        tr!("Tâche", "Task")
    } else if c.starts_with("ipm.stickynote") {
        "Note"
    } else if c.starts_with("ipm.activity") {
        tr!("Journal", "Log")
    } else if c.starts_with("report.") {
        tr!("Accusé ou rapport", "Receipt or report")
    } else if c.starts_with("ipm.post") {
        tr!("Publication", "Post")
    } else {
        tr!("Autre élément", "Other item")
    })
}

/// En-têtes Internet bruts (PR_TRANSPORT_MESSAGE_HEADERS), un par champ.
fn split_headers(raw: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in raw.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn mail_from_pst(msg: Rc<dyn PstMessage>, open_attachment: &dyn Fn(NodeId) -> io::Result<Rc<dyn PstAttachment>>) -> Mail {
    let p = msg.properties();
    let s = |id: u16| pv_str(p.get(id));
    let mut m = Mail {
        subject: s(0x0037).map(subject).unwrap_or_default(),
        from: person(s(0x0042).or_else(|| s(0x0C1A)), s(0x5D01).or_else(|| s(0x0065)).or_else(|| s(0x0C1F))),
        date: pv_time(p.get(0x0039)).or_else(|| pv_time(p.get(0x3007))),
        received: pv_time(p.get(0x0E06)),
        message_id: s(0x1035).unwrap_or_default(),
        class: s(0x001A).unwrap_or_default(),
        headers: s(0x007D).map(|h| split_headers(&h)).unwrap_or_default(),
        text: s(0x1000).unwrap_or_default(),
        ..Default::default()
    };
    // Destinataires : la table des destinataires, sinon les champs d'affichage.
    let (mut to, mut cc, mut bcc) = (Vec::new(), Vec::new(), Vec::new());
    if let Some(t) = msg.recipient_table() {
        for row in t.rows_matrix() {
            let r = row_props(t.as_ref(), row);
            let who = person(pv_str(r.get(&0x3001)), pv_str(r.get(&0x39FE)).or_else(|| pv_str(r.get(&0x3003))));
            match pv_int(r.get(&0x0C15)) {
                Some(2) => cc.push(who),
                Some(3) => bcc.push(who),
                _ => to.push(who),
            }
        }
    }
    m.to = if to.is_empty() { s(0x0E04).unwrap_or_default() } else { to.join(", ") };
    m.cc = if cc.is_empty() { s(0x0E03).unwrap_or_default() } else { cc.join(", ") };
    m.bcc = if bcc.is_empty() { s(0x0E02).unwrap_or_default() } else { bcc.join(", ") };
    // Corps HTML : binaire, dans la page de code du message ; parfois une chaîne.
    let cpid = pv_int(p.get(0x3FDE));
    m.html = pv_bin(p.get(0x1013)).map(|b| decode_codepage(b, cpid)).or_else(|| s(0x1013)).filter(|h| !h.trim().is_empty());
    if m.text.trim().is_empty() {
        if let Some(h) = &m.html {
            m.text = html_text(h);
            m.text_from_html = true;
        } else if p.get(0x1009).is_some() {
            m.notes.push(tr!("Corps enregistré seulement en RTF compressé : il n'est pas décodé ici.", "Body saved only as compressed RTF: it is not decoded here.").into());
        }
    }
    if let Some(t) = msg.attachment_table() {
        for row in t.rows_matrix() {
            let nid = NodeId::from(u32::from(row.id()));
            let r = row_props(t.as_ref(), row);
            let listed_name = pv_str(r.get(&0x3707)).or_else(|| pv_str(r.get(&0x3704))).or_else(|| pv_str(r.get(&0x3001)));
            match open_attachment(nid) {
                Ok(att) => {
                    let ap = att.properties();
                    let name = pv_str(ap.get(0x3707)).or_else(|| pv_str(ap.get(0x3704))).or_else(|| pv_str(ap.get(0x3001))).or(listed_name).unwrap_or_else(|| tr!("(sans nom)", "(no name)").into());
                    let mime = pv_str(ap.get(0x370E)).unwrap_or_else(|| "application/octet-stream".into());
                    let declared = pv_int(ap.get(0x0E20)).unwrap_or(0).max(0) as u64;
                    let inline = pv_str(ap.get(0x3712)).is_some() || matches!(ap.get(0x7FFE), Some(PropertyValue::Boolean(true)));
                    let (data, note, mime, embedded) = match att.data() {
                        Some(AttachmentData::Binary(b)) => (Some(Arc::new(b.buffer().to_vec())), None, mime, None),
                        Some(AttachmentData::Message(inner)) => {
                            // Lisible sur place ; ses propres pièces jointes ne sont pas ouvertes.
                            let none = |_| Err(io::Error::other(tr!("pièce jointe d'un message joint : non lue", "attachment of an attached message: not read")));
                            let inner = mail_from_pst(inner.clone(), &none);
                            (None, Some(tr!("message Outlook joint, à lire ci-dessous ; non exportable", "attached Outlook message, to read below; not exportable").to_string()), tr!("message Outlook", "Outlook message").to_string(), Some(Box::new(inner)))
                        }
                        None => (None, Some(tr!("contenu absent ou lié hors de la boîte", "content missing or linked outside the mailbox").to_string()), mime, None),
                    };
                    let size = data.as_ref().map_or(declared, |d| d.len() as u64);
                    m.attachments.push(Attachment { name, mime, size, data, inline, note, embedded });
                }
                Err(e) => m.attachments.push(Attachment {
                    name: listed_name.unwrap_or_else(|| tr!("(sans nom)", "(no name)").into()),
                    mime: String::new(),
                    size: 0,
                    data: None,
                    inline: false,
                    note: Some(trf!("pièce jointe illisible : {e}", "unreadable attachment: {e}")),
                    embedded: None,
                }),
            }
        }
    }
    m
}

// --------------------------------------------------------------------- MSG
//
// Un message Outlook isolé est un fichier OLE (Compound File) : propriétés de
// taille fixe dans « __properties_version1.0 », chaînes et binaires dans des
// flux « __substg1.0_IIIITTTT » (identifiant, type), destinataires et pièces
// jointes dans des sous-stockages numérotés, message joint dans le stockage
// « __substg1.0_3701000D » d'une pièce jointe ([MS-OXMSG]).

/// Propriété de taille fixe d'un message MSG.
#[derive(Clone, Copy)]
enum Fixed {
    Int(i64),
    Bool(bool),
    Time(u64),
}

fn fixed_int(p: &HashMap<u16, Fixed>, id: u16) -> Option<i64> {
    match p.get(&id)? {
        Fixed::Int(i) => Some(*i),
        _ => None,
    }
}

fn fixed_time(p: &HashMap<u16, Fixed>, id: u16) -> Option<i64> {
    match p.get(&id)? {
        Fixed::Time(t) => filetime_to_unix(*t),
        _ => None,
    }
}

fn msg_path(storage: &str, name: &str) -> String {
    format!("{storage}/{name}")
}

fn msg_stream<F: Read + Seek>(cf: &mut CompoundFile<F>, path: &str) -> Option<Vec<u8>> {
    if !cf.is_stream(path) {
        return None;
    }
    let stream = cf.open_stream(path).ok()?;
    let mut buf = Vec::new();
    stream.take(MAX_MESSAGE).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Propriétés de taille fixe : entrées de 16 octets (étiquette, drapeaux,
/// valeur) après un en-tête de 32 octets (message), 24 (message joint) ou 8
/// (destinataire, pièce jointe).
fn msg_fixed<F: Read + Seek>(cf: &mut CompoundFile<F>, storage: &str, header: usize) -> HashMap<u16, Fixed> {
    let mut out = HashMap::new();
    let Some(b) = msg_stream(cf, &msg_path(storage, "__properties_version1.0")) else { return out };
    for e in b.get(header..).unwrap_or_default().chunks_exact(16) {
        let tag = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let v = u64::from_le_bytes([e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]]);
        let value = match tag & 0xFFFF {
            0x0002 => Fixed::Int(v as u16 as i16 as i64),
            0x0003 => Fixed::Int(v as u32 as i32 as i64),
            0x0014 => Fixed::Int(v as i64),
            0x000B => Fixed::Bool(v & 0xFF != 0),
            0x0040 => Fixed::Time(v),
            _ => continue,
        };
        out.insert((tag >> 16) as u16, value);
    }
    out
}

/// Chaîne : Unicode (type 001F) d'abord, sinon 8 bits (001E) dans la page de code du message.
fn msg_str<F: Read + Seek>(cf: &mut CompoundFile<F>, storage: &str, id: u16, cpid: Option<i64>) -> Option<String> {
    let text = if let Some(b) = msg_stream(cf, &msg_path(storage, &format!("__substg1.0_{id:04X}001F"))) {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        decode_codepage(&msg_stream(cf, &msg_path(storage, &format!("__substg1.0_{id:04X}001E")))?, cpid.or(Some(1252)))
    };
    let text = text.trim_end_matches('\0').to_string();
    (!text.is_empty()).then_some(text)
}

fn msg_bin<F: Read + Seek>(cf: &mut CompoundFile<F>, storage: &str, id: u16) -> Option<Vec<u8>> {
    msg_stream(cf, &msg_path(storage, &format!("__substg1.0_{id:04X}0102")))
}

/// Sous-stockages dont le nom commence par `prefix`, dans l'ordre de leur numéro.
fn msg_children<F: Read + Seek>(cf: &CompoundFile<F>, storage: &str, prefix: &str) -> Vec<String> {
    let dir = if storage.is_empty() { "/" } else { storage };
    let mut names: Vec<String> = cf.read_storage(dir).map(|it| it.filter(|e| e.is_storage() && e.name().starts_with(prefix)).map(|e| e.name().to_string()).collect()).unwrap_or_default();
    names.sort();
    names.into_iter().map(|n| msg_path(storage, &n)).collect()
}

/// Enveloppe S/MIME d'un message Outlook (pièce jointe « smime.p7m ») : signée,
/// elle contient le message MIME d'origine, pièces jointes comprises, qu'on
/// déballe ; chiffrée, elle reste illisible sans la clé du destinataire.
fn smime(class: &str, mime: &str, data: &[u8], depth: usize) -> (Option<String>, Option<Box<Mail>>) {
    let class = class.to_ascii_lowercase();
    let mime = mime.to_ascii_lowercase();
    if mime == "multipart/signed" || class.contains("smime.multipartsigned") {
        let inner = (depth < 8).then(|| Box::new(parse_rfc822_at(data, depth + 1)));
        (Some(tr!("enveloppe S/MIME signée : le message d'origine est déballé ci-dessous", "signed S/MIME envelope: the original message is unwrapped below").into()), inner)
    } else if class.contains("smime") && mime.contains("pkcs7-mime") {
        (Some(tr!("message chiffré S/MIME : illisible sans la clé privée du destinataire", "S/MIME encrypted message: unreadable without the recipient's private key").into()), None)
    } else {
        (None, None)
    }
}

/// Message décodé depuis le stockage `storage` ("" : la racine du fichier).
fn msg_mail<F: Read + Seek>(cf: &mut CompoundFile<F>, storage: &str, top: bool, depth: usize) -> Mail {
    let fixed = msg_fixed(cf, storage, if top { 32 } else { 24 });
    // Page de code des chaînes 8 bits : celle du message, sinon celle d'Internet.
    let cpid = fixed_int(&fixed, 0x3FFD).or_else(|| fixed_int(&fixed, 0x3FDE));
    let mut s = |id: u16| msg_str(cf, storage, id, cpid);
    let mut m = Mail {
        subject: s(0x0037).map(subject).unwrap_or_default(),
        message_id: s(0x1035).unwrap_or_default(),
        class: s(0x001A).unwrap_or_default(),
        headers: s(0x007D).map(|h| split_headers(&h)).unwrap_or_default(),
        text: s(0x1000).unwrap_or_default(),
        date: fixed_time(&fixed, 0x0039).or_else(|| fixed_time(&fixed, 0x3007)),
        received: fixed_time(&fixed, 0x0E06),
        ..Default::default()
    };
    let name = s(0x0042).or_else(|| s(0x0C1A));
    let address = s(0x5D01).or_else(|| s(0x0065)).or_else(|| s(0x0C1F));
    m.from = person(name, address);
    let (display_to, display_cc, display_bcc) = (s(0x0E04), s(0x0E03), s(0x0E02));
    let html_str = s(0x1013);
    m.html = msg_bin(cf, storage, 0x1013).map(|b| decode_codepage(&b, cpid)).or(html_str).filter(|h| !h.trim().is_empty());
    if m.text.trim().is_empty() {
        if let Some(h) = &m.html {
            m.text = html_text(h);
            m.text_from_html = true;
        } else if cf.is_stream(msg_path(storage, "__substg1.0_10090102")) {
            m.notes.push(tr!("Corps enregistré seulement en RTF compressé : il n'est pas décodé ici.", "Body saved only as compressed RTF: it is not decoded here.").into());
        }
    }
    // Destinataires : type 1 (À), 2 (Cc), 3 (Cci).
    let (mut to, mut cc, mut bcc) = (Vec::new(), Vec::new(), Vec::new());
    for r in msg_children(cf, storage, "__recip_version1.0_") {
        let rp = msg_fixed(cf, &r, 8);
        let name = msg_str(cf, &r, 0x3001, cpid);
        let address = msg_str(cf, &r, 0x39FE, cpid).or_else(|| msg_str(cf, &r, 0x3003, cpid));
        let who = person(name, address);
        match fixed_int(&rp, 0x0C15) {
            Some(2) => cc.push(who),
            Some(3) => bcc.push(who),
            _ => to.push(who),
        }
    }
    m.to = if to.is_empty() { display_to.unwrap_or_default() } else { to.join(", ") };
    m.cc = if cc.is_empty() { display_cc.unwrap_or_default() } else { cc.join(", ") };
    m.bcc = if bcc.is_empty() { display_bcc.unwrap_or_default() } else { bcc.join(", ") };
    for a in msg_children(cf, storage, "__attach_version1.0_") {
        let ap = msg_fixed(cf, &a, 8);
        let name = msg_str(cf, &a, 0x3707, cpid).or_else(|| msg_str(cf, &a, 0x3704, cpid)).or_else(|| msg_str(cf, &a, 0x3001, cpid)).unwrap_or_else(|| tr!("(sans nom)", "(no name)").into());
        let mime = msg_str(cf, &a, 0x370E, cpid).unwrap_or_else(|| "application/octet-stream".into());
        let inline = msg_str(cf, &a, 0x3712, cpid).is_some() || matches!(ap.get(&0x7FFE), Some(Fixed::Bool(true)));
        let declared = fixed_int(&ap, 0x0E20).unwrap_or(0).max(0) as u64;
        let inner_path = msg_path(&a, "__substg1.0_3701000D");
        let att = if let Some(data) = msg_bin(cf, &a, 0x3701) {
            let (note, mut embedded) = smime(&m.class, &mime, &data, depth);
            if let Some(inner) = embedded.as_mut().filter(|e| e.subject.is_empty()) {
                inner.subject = m.subject.clone();
            }
            Attachment { name, mime, size: data.len() as u64, data: Some(Arc::new(data)), inline, note, embedded }
        } else if cf.is_storage(&inner_path) {
            let embedded = (depth < 8).then(|| Box::new(msg_mail(cf, &inner_path, false, depth + 1)));
            let note = Some(tr!("message Outlook joint, à lire ci-dessous ; non exportable", "attached Outlook message, to read below; not exportable").to_string());
            Attachment { name, mime: tr!("message Outlook", "Outlook message").into(), size: declared, data: None, inline, note, embedded }
        } else {
            let note = Some(match fixed_int(&ap, 0x3705) {
                Some(2..=4) => tr!("pièce jointe par lien vers un fichier extérieur : contenu absent du message", "attachment by link to an external file: content missing from the message").to_string(),
                _ => tr!("contenu absent", "content missing").to_string(),
            });
            Attachment { name, mime, size: declared, data: None, inline, note, embedded: None }
        };
        m.attachments.push(att);
    }
    m
}

// ------------------------------------------------------- objets enfants

/// Corps d'un message EMLX : la longueur sur la première ligne, puis le message.
fn emlx_body(raw: &[u8]) -> &[u8] {
    let nl = raw.iter().position(|&c| c == b'\n').unwrap_or(0);
    let declared: Option<usize> = std::str::from_utf8(&raw[..nl]).ok().and_then(|s| s.trim().parse().ok());
    let start = (nl + 1).min(raw.len());
    match declared {
        Some(n) if start + n <= raw.len() => &raw[start..start + n],
        _ => &raw[start..],
    }
}

/// Pièce jointe d'un message EML ou EMLX, relue dans son message à la demande :
/// aucune copie ne reste en mémoire quand on ne la regarde pas.
struct MailPart {
    index: usize,
    emlx: bool,
}

impl oexplore_engine::container::ChildSource for MailPart {
    fn read_all(&self, parent: &oexplore_engine::catalog::Volume, node: u32) -> io::Result<Vec<u8>> {
        let raw = parent.read_head(node, MAX_MESSAGE as usize)?;
        let body = if self.emlx { emlx_body(&raw) } else { &raw };
        let mail = parse_rfc822(body);
        mail.attachments.get(self.index).and_then(|a| a.data.as_ref()).map(|d| d.to_vec()).ok_or_else(|| io::Error::other(tr!("pièce jointe introuvable", "attachment not found")))
    }
}

/// Nom de fichier sûr, sans séparateur ni caractère de contrôle, et pas trop long.
fn file_name(s: &str, max: usize) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() || "/\\".contains(c) { '_' } else { c }).collect();
    let clean = clean.trim();
    let mut out: String = clean.chars().take(max).collect();
    if clean.chars().count() > max {
        out.push('…');
    }
    if out.is_empty() {
        tr!("(sans nom)", "(no name)").into()
    } else {
        out
    }
}

/// Débuts des messages d'une boîte mbox : lignes « From » au début du fichier,
/// après une ligne vide, ou portant une heure.
fn mbox_starts(vol: &oexplore_engine::catalog::Volume, id: u32, len: u64, cancel: &AtomicBool) -> io::Result<Vec<u64>> {
    let mut buf = vec![0u8; 1 << 20];
    let (mut pos, mut line_start, mut line_len) = (0u64, 0u64, 0usize);
    let mut head: Vec<u8> = Vec::with_capacity(128);
    let mut prev_blank = true;
    let mut starts = Vec::new();
    let mut finish = |start: u64, head: &[u8], len: usize, prev_blank: &mut bool| {
        let line = head.strip_suffix(b"\r").unwrap_or(head);
        if line.starts_with(b"From ") && (*prev_blank || has_time(line)) {
            starts.push(start);
        }
        *prev_blank = len == 0 || (len == 1 && head == b"\r");
    };
    while pos < len {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, tr!("arrêt demandé", "stop requested")));
        }
        let n = vol.read_node(id, pos, &mut buf)?;
        if n == 0 {
            break;
        }
        for (i, &c) in buf[..n].iter().enumerate() {
            if c == b'\n' {
                finish(line_start, &head, line_len, &mut prev_blank);
                line_start = pos + i as u64 + 1;
                head.clear();
                line_len = 0;
            } else {
                if head.len() < 100 {
                    head.push(c);
                }
                line_len += 1;
            }
        }
        pos += n as u64;
    }
    if line_len > 0 {
        finish(line_start, &head, line_len, &mut prev_blank);
    }
    Ok(starts)
}

// ------------------------------------------------------- indexation du contenu

/// Octets `offset..offset + len` d'un fichier de la preuve.
fn read_range(vol: &oexplore_engine::catalog::Volume, id: u32, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    oexplore_engine::limits::reserve(len as u64)?;
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = vol.read_node(id, offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    buf.truncate(done);
    Ok(buf)
}

/// Texte d'un message pour l'indexation du contenu : en-têtes principaux,
/// corps, noms des pièces jointes et texte de celles qui en ont (voir
/// `contenu::texte_de_piece`), messages joints.
pub fn mail_text(m: &Mail, depth: usize) -> String {
    let mut t = String::new();
    for (k, v) in [(tr!("De", "From"), &m.from), (tr!("À", "To"), &m.to), ("Cc", &m.cc), (tr!("Cci", "Bcc"), &m.bcc), (tr!("Objet", "Subject"), &m.subject)] {
        if !v.trim().is_empty() {
            t.push_str(&format!("{k} : {v}\n"));
        }
    }
    if let Some(d) = m.date {
        // Texte indexé : en ISO 8601, quel que soit le format des dates réglé.
        t.push_str(&format!("Date : {} UTC\n", oexplore_engine::catalog::fmt_time_iso(d)));
    }
    if !m.message_id.is_empty() {
        t.push_str(&format!("Message-ID : {}\n", m.message_id));
    }
    t.push('\n');
    t.push_str(&m.text);
    t.push('\n');
    for a in &m.attachments {
        t.push_str(&format!("\n== Pièce jointe : {} ==\n", a.name));
        if let Some(data) = &a.data {
            if let Some(x) = crate::contenu::texte_de_piece(&a.name, data) {
                t.push_str(&x);
                t.push('\n');
            }
        }
        if let (Some(inner), true) = (&a.embedded, depth < 8) {
            t.push_str(&mail_text(inner, depth + 1));
        }
    }
    t
}

/// Texte des messages d'un fichier de courriels, pour l'indexation du
/// contenu : `sortie(partie, texte)`, un message par partie. `data` : le
/// fichier entier (EML, EMLX, MSG) ; une boîte mbox, PST ou OST est lue au fil.
pub fn texts(vol: &Arc<oexplore_engine::catalog::Volume>, id: u32, kind: Kind, data: Option<&[u8]>, cancel: &AtomicBool, sortie: &mut dyn FnMut(String, String)) -> Result<(), String> {
    let len = vol.data_len(id);
    match kind {
        Kind::Eml | Kind::Emlx => {
            let raw = match data {
                Some(d) => std::borrow::Cow::Borrowed(d),
                None => std::borrow::Cow::Owned(vol.read_head(id, MAX_MESSAGE as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?),
            };
            let mail = parse_rfc822(if kind == Kind::Emlx { emlx_body(&raw) } else { &raw });
            sortie(String::new(), mail_text(&mail, 0));
            Ok(())
        }
        Kind::Msg => {
            let raw = match data {
                Some(d) => d.to_vec(),
                None => vol.read_head(id, MAX_MESSAGE as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?,
            };
            let mut cf = CompoundFile::open(io::Cursor::new(raw)).map_err(|e| trf!("fichier OLE illisible : {e}", "unreadable OLE file: {e}"))?;
            let mail = msg_mail(&mut cf, "", true, 0);
            sortie(String::new(), mail_text(&mail, 0));
            Ok(())
        }
        Kind::Mbox => {
            let starts = mbox_starts(vol, id, len, cancel).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            let width = starts.len().to_string().len();
            for (i, &s) in starts.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return Err(tr!("interrompu", "interrupted").into());
                }
                let end = starts.get(i + 1).copied().unwrap_or(len);
                let n = (end - s).min(MAX_MESSAGE);
                let raw = read_range(vol, id, s, n as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
                // La ligne « From » de la boîte ne fait pas partie du message.
                let body = raw.iter().position(|&c| c == b'\n').map_or(&raw[..], |nl| &raw[nl + 1..]);
                let mail = catch_unwind(AssertUnwindSafe(|| parse_rfc822(body))).unwrap_or_default();
                sortie(trf!("message {:0width$} : {}", "message {:0width$}: {}", i + 1, mail.subject.trim()), mail_text(&mail, 0));
            }
            Ok(())
        }
        Kind::Pst => {
            let src: Source = Arc::new(NodeSource { volume: vol.clone(), id });
            let reader = || -> Box<dyn PstReader> { Box::new(BufReader::with_capacity(1 << 16, NodeReader { src: src.clone(), pos: 0, len })) };
            let store = match UnicodePstFile::read_from(reader()).and_then(|f| UnicodeStore::read(Rc::new(f))) {
                Ok(s) => Pst::Unicode(s),
                Err(e_unicode) => match AnsiPstFile::read_from(reader()).and_then(|f| AnsiStore::read(Rc::new(f))) {
                    Ok(s) => Pst::Ansi(s),
                    Err(e_ansi) => return Err(trf!("boîte Outlook illisible (Unicode : {e_unicode} ; ANSI : {e_ansi})", "unreadable Outlook mailbox (Unicode: {e_unicode}; ANSI: {e_ansi})")),
                },
            };
            let dyn_store = store.dyn_store();
            let (mut folders, mut nids, mut notes, mut seen) = (Vec::new(), Vec::new(), Vec::new(), HashSet::new());
            walk_folders(&dyn_store, NID_ROOT_FOLDER, 0, &mut folders, &mut nids, &mut seen, &mut notes);
            // Chemin de chaque dossier, d'après sa profondeur dans le parcours.
            let mut chemin: Vec<String> = Vec::new();
            for (f, &nid) in folders.iter().zip(&nids) {
                chemin.truncate(f.depth);
                chemin.push(f.name.clone());
                let lieu = chemin.iter().skip(1).cloned().collect::<Vec<_>>().join(" › ");
                let rows = catch_unwind(AssertUnwindSafe(|| pst_rows(&dyn_store, nid))).unwrap_or_else(|_| Err(tr!("structure incohérente", "inconsistent structure").into())).unwrap_or_default();
                for (msg, _) in rows {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(tr!("interrompu", "interrupted").into());
                    }
                    let Ok(Ok(mail)) = catch_unwind(AssertUnwindSafe(|| store.open_message(msg))) else { continue };
                    sortie(format!("{lieu} › {}", if mail.subject.trim().is_empty() { tr!("(sans objet)", "(no subject)") } else { mail.subject.trim() }), mail_text(&mail, 0));
                }
            }
            Ok(())
        }
    }
}

/// Objets enfants d'un fichier de courriels, pour l'extraction : les pièces
/// jointes d'un message EML ou EMLX, les messages d'une boîte mbox. `None`
/// pour tout autre fichier. Les messages Outlook (.msg) sont des fichiers OLE :
/// le moteur s'en charge. Les boîtes PST et OST ne sont pas extraites : elles
/// se parcourent dans leur lecteur.
/// Une boîte mbox, lue d'un bout à l'autre, s'interrompt quand `cancel` passe à vrai.
pub fn children(vol: &Arc<oexplore_engine::catalog::Volume>, id: u32, head: &[u8], cancel: &AtomicBool) -> Option<Result<oexplore_engine::container::Listing, String>> {
    use oexplore_engine::container::{Child, ChildData, Listing};
    let node = vol.node(id);
    let ident = oexplore_engine::sig::identify(head, &node.ext());
    let kind = kind(&ident, &node.ext())?;
    let len = vol.data_len(id);
    Some(match kind {
        Kind::Eml | Kind::Emlx => (|| {
            let raw = vol.read_head(id, MAX_MESSAGE as usize).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            let emlx = kind == Kind::Emlx;
            let mail = parse_rfc822(if emlx { emlx_body(&raw) } else { &raw });
            let mut children = Vec::new();
            for (i, a) in mail.attachments.iter().enumerate() {
                if a.data.is_none() {
                    continue;
                }
                let mut c = Child::file(vec![file_name(&a.name, 120)], a.size, ChildData::Custom(Arc::new(MailPart { index: i, emlx })));
                c.modified = mail.date;
                children.push(c);
            }
            Ok(Listing { format: kind.label(), children, notes: Vec::new() })
        })(),
        Kind::Mbox => (|| {
            let starts = mbox_starts(vol, id, len, cancel).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
            let mut children = Vec::new();
            let width = starts.len().to_string().len().max(4);
            for (i, &s) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(len);
                let mut head = vec![0u8; (end - s).min(SUMMARY_HEAD) as usize];
                let n = vol.read_node(id, s, &mut head).unwrap_or(0);
                head.truncate(n);
                // La ligne « From » de la boîte ne fait pas partie du message.
                let skip = head.iter().position(|&c| c == b'\n').map_or(0, |p| p as u64 + 1);
                let summary = mbox_summary(&head, Loc::Mbox { offset: s, len: end - s }, end - s);
                let subject = if summary.subject.trim().is_empty() { tr!("(sans objet)", "(no subject)").to_string() } else { summary.subject.clone() };
                let name = format!("{:0width$} {}.eml", i + 1, file_name(&subject, 80));
                let mut c = Child::file(vec![name], end - s - skip, ChildData::Slice(vec![(s + skip, end - s - skip)]));
                c.modified = summary.date;
                children.push(c);
            }
            let notes = if starts.is_empty() { vec![tr!("aucune ligne « From » de début de message", "no “From” line starting a message").to_string()] } else { Vec::new() };
            Ok(Listing { format: kind.label(), children, notes })
        })(),
        Kind::Msg | Kind::Pst => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use oexplore_engine::container;

    const EML: &str = "From: Alice <alice@exemple.fr>\r\nTo: Bob <bob@exemple.fr>\r\nSubject: Rapport\r\nDate: Tue, 5 Mar 2024 10:00:00 +0000\r\nMessage-ID: <1@exemple.fr>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nVoir la piece jointe.\r\n--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"preuve.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nY29udGVudSBzZWNyZXQ=\r\n--XX--\r\n";

    #[test]
    fn pieces_jointes_et_boite_mbox() {
        let dir = std::env::temp_dir().join(format!("oexplore-courriels-enfants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("message.eml"), EML).unwrap();
        let mbox = format!("From alice@exemple.fr Tue Mar  5 10:00:00 2024\n{}\nFrom bob@exemple.fr Wed Mar  6 11:00:00 2024\nFrom: Bob <bob@exemple.fr>\nSubject: Second\nMessage-ID: <2@x>\nDate: Wed, 6 Mar 2024 11:00:00 +0000\n\nsalut\n", EML.replace("\r\n", "\n"));
        std::fs::write(dir.join("boite.mbox"), mbox).unwrap();
        let ev = oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let targets: Vec<(usize, u32)> = (1..ev.volumes[0].catalog.nodes.len() as u32).map(|i| (0, i)).collect();
        let extra = |vol: &Arc<oexplore_engine::catalog::Volume>, id: u32, head: &[u8], cancel: &AtomicBool| children(vol, id, head, cancel);
        let out = container::expand(&ev, &targets, &container::Options::default(), &extra, &AtomicBool::new(false), &|_, _, _| {}, &|_, _| {});
        assert!(out.report.problems.is_empty(), "{:?}", out.report.problems);
        let ev = out.ev.unwrap();
        let vol = &ev.volumes[0];
        let paths: Vec<String> = (1..vol.catalog.nodes.len() as u32).map(|i| vol.catalog.path(i)).collect();
        let find = |p: &str| (1..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent de {paths:?}"));
        // Pièce jointe d'un EML, décodée de sa base 64.
        assert_eq!(vol.read_head(find("/message.eml/preuve.txt"), 100).unwrap(), b"contenu secret");
        // Boîte mbox : un .eml par message, sans la ligne « From », nommé d'après l'objet.
        let first = find("/boite.mbox/0001 Rapport.eml");
        assert!(vol.read_head(first, 100).unwrap().starts_with(b"From: Alice"));
        assert!(vol.node(first).modified.is_some());
        let _ = find("/boite.mbox/0002 Second.eml");
        // Récursif : le message de la boîte livre à son tour sa pièce jointe.
        assert_eq!(vol.read_head(find("/boite.mbox/0001 Rapport.eml/preuve.txt"), 100).unwrap(), b"contenu secret");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Journaux d'événements Windows (.evtx) : en-tête de fichier, blocs de
//! 64 Kio (« ElfChnk »), enregistrements, et XML binaire (BinXML) avec ses
//! gabarits et leurs valeurs de substitution.
//!
//! D'après la description publiée du format (projet libevtx). Chaque
//! événement est réduit à l'essentiel pour l'examen : identifiant, source,
//! canal, ordinateur, date d'écriture et champs de données (EventData,
//! UserData). Un bloc abîmé est compté et sauté, sans arrêter la lecture.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{filetime, guid, le16, le32, le64};
use crate::source::{read_vec, ImageSource};

const CHUNK: usize = 65_536;
const MAX_DEPTH: u32 = 40;
const MAX_NODES: usize = 4096;

#[derive(Clone, Debug, Default)]
pub struct Event {
    pub record_id: u64,
    /// Date d'écriture de l'enregistrement (secondes Unix, UTC).
    pub time: Option<i64>,
    pub event_id: u32,
    pub provider: String,
    pub channel: String,
    pub computer: String,
    /// SID de l'utilisateur (System/Security@UserID), s'il y en a un.
    pub user_sid: String,
    /// Champs de données : (nom, valeur).
    pub data: Vec<(String, String)>,
}

impl Event {
    pub fn get(&self, name: &str) -> &str {
        self.data.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub chunks: usize,
    pub bad_chunks: usize,
    pub records: usize,
    pub bad_records: usize,
    pub first: Option<i64>,
    pub last: Option<i64>,
    /// Fichier marqué « sale » (non fermé proprement).
    pub dirty: bool,
    /// Journal plein.
    pub full: bool,
}

#[derive(Clone, Debug, Default)]
struct Elem {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<Elem>,
}

/// Valeur de substitution décodée.
#[derive(Clone, Debug)]
enum Val {
    Text(String),
    Xml(Vec<Elem>),
    Null,
}

impl Val {
    fn text(&self) -> String {
        match self {
            Val::Text(s) => s.clone(),
            Val::Xml(e) => e.iter().map(flatten).collect::<Vec<_>>().join(" "),
            Val::Null => String::new(),
        }
    }
}

fn flatten(e: &Elem) -> String {
    let mut s = e.text.clone();
    for c in &e.children {
        let t = flatten(c);
        if !t.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&t);
        }
    }
    s
}

struct Parser<'c> {
    c: &'c [u8],
    names: HashMap<usize, Option<String>>,
    nodes: usize,
}

fn u16s(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
}

impl<'c> Parser<'c> {
    fn byte(&self, at: usize) -> Option<u8> {
        self.c.get(at).copied()
    }

    /// Nom à cette position du bloc : suivant (4), empreinte (2), longueur (2), caractères, nul.
    fn name(&mut self, off: usize) -> Option<String> {
        if let Some(n) = self.names.get(&off) {
            return n.clone();
        }
        let len = le16(self.c, off + 6) as usize;
        let ok = off + 8 + 2 * len + 2 <= self.c.len() && len < 1024 && le16(self.c, off + 8 + 2 * len) == 0;
        let n = ok.then(|| u16s(&self.c[off + 8..off + 8 + 2 * len]));
        self.names.insert(off, n.clone());
        n
    }

    /// Référence à un nom, défini sur place ou ailleurs dans le bloc. Rend (nom, position après).
    fn name_ref(&mut self, at: usize) -> Option<(String, usize)> {
        let off = le32(self.c, at) as usize;
        let mut after = at + 4;
        // Un nom est défini sur place, ou plus haut dans le bloc (jamais plus loin).
        if off < 512 || off > after {
            return None;
        }
        let n = self.name(off)?;
        if off == after {
            after += 10 + 2 * le16(self.c, off + 6) as usize;
        }
        Some((n, after))
    }

    /// Suite de jetons jusqu'à la fin du fragment (ou de l'élément).
    fn fragment(&mut self, mut pos: usize, end: usize, subs: &[Val], depth: u32) -> Option<(Vec<Elem>, usize)> {
        let mut out = Vec::new();
        while pos < end {
            let tok = self.byte(pos)?;
            match tok & 0x0F {
                0x00 => return Some((out, pos + 1)),
                0x0F => pos += 4,
                0x0C => {
                    let (elems, next) = self.template(pos, depth)?;
                    out.extend(elems);
                    pos = next;
                }
                0x01 => {
                    let (e, next) = self.element(pos, end, subs, depth)?;
                    out.push(e);
                    pos = next;
                }
                // Valeurs hors de tout élément : ignorées.
                0x05 => pos += 4 + 2 * le16(self.c, pos + 2) as usize,
                0x0D | 0x0E => {
                    if let Some(Val::Xml(e)) = subs.get(le16(self.c, pos + 1) as usize) {
                        out.extend(e.iter().cloned());
                    }
                    pos += 4;
                }
                _ => return Some((out, pos)),
            }
        }
        Some((out, pos))
    }

    /// Instance de gabarit : définition (sur place ou déjà vue), puis valeurs.
    fn template(&mut self, pos: usize, depth: u32) -> Option<(Vec<Elem>, usize)> {
        if depth > 6 {
            return None;
        }
        let def = le32(self.c, pos + 6) as usize;
        let mut p = pos + 10;
        let size = le32(self.c, def + 20) as usize;
        let body = def + 24;
        if def == p {
            p = body + size;
        }
        if body + size > self.c.len() {
            return None;
        }
        // Valeurs de substitution : nombre, descripteurs (taille, type), puis les données.
        let n = le32(self.c, p) as usize;
        if n > 2048 {
            return None;
        }
        let descr = p + 4;
        let mut data = descr + 4 * n;
        let mut subs = Vec::with_capacity(n);
        for i in 0..n {
            let (sz, ty) = (le16(self.c, descr + 4 * i) as usize, self.byte(descr + 4 * i + 2)?);
            let v = self.c.get(data..data + sz)?;
            subs.push(self.value(ty, v, data, depth));
            data += sz;
        }
        let (elems, _) = self.fragment(body, body + size, &subs, depth + 1)?;
        Some((elems, data))
    }

    fn element(&mut self, pos: usize, end: usize, subs: &[Val], depth: u32) -> Option<(Elem, usize)> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return None;
        }
        let tok = self.byte(pos)?;
        // Identifiant de dépendance (2 octets) : absent dans certains fragments. On essaie avec, puis sans.
        let (name, mut p) = match self.name_ref(pos + 7) {
            Some(r) => r,
            None => self.name_ref(pos + 5)?,
        };
        if tok & 0x40 != 0 {
            p += 4;
        }
        let mut e = Elem { name, ..Default::default() };
        // Attributs.
        while p < end && matches!(self.byte(p)? & 0x0F, 0x06) {
            let (an, mut q) = self.name_ref(p + 1)?;
            let mut v = String::new();
            while q < end {
                let Some((t, next)) = self.content(q, subs, depth)? else { break };
                v.push_str(&t.text());
                q = next;
            }
            e.attrs.push((an, v));
            p = q;
        }
        match self.byte(p)? {
            0x03 => return Some((e, p + 1)),
            0x02 => p += 1,
            _ => return Some((e, p)),
        }
        // Contenu, jusqu'à la fin de l'élément.
        while p < end {
            let t = self.byte(p)?;
            match t & 0x0F {
                0x04 => return Some((e, p + 1)),
                0x01 => {
                    let (c, next) = self.element(p, end, subs, depth + 1)?;
                    e.children.push(c);
                    p = next;
                }
                0x0C => {
                    let (elems, next) = self.template(p, depth + 1)?;
                    e.children.extend(elems);
                    p = next;
                }
                0x0A => p += 5,
                0x0B => p += 3 + 2 * le16(self.c, p + 1) as usize,
                _ => match self.content(p, subs, depth)? {
                    Some((Val::Xml(x), next)) => {
                        e.children.extend(x);
                        p = next;
                    }
                    Some((v, next)) => {
                        e.text.push_str(&v.text());
                        p = next;
                    }
                    None => return Some((e, p)),
                },
            }
        }
        Some((e, p))
    }

    /// Un jeton de contenu (texte, substitution, référence de caractère…), ou `None` s'il n'en est pas un.
    fn content(&mut self, p: usize, subs: &[Val], _depth: u32) -> Option<Option<(Val, usize)>> {
        let t = self.byte(p)?;
        Some(match t & 0x0F {
            0x05 => {
                let n = le16(self.c, p + 2) as usize;
                Some((Val::Text(u16s(self.c.get(p + 4..p + 4 + 2 * n)?)), p + 4 + 2 * n))
            }
            0x07 => {
                let n = le16(self.c, p + 1) as usize;
                Some((Val::Text(u16s(self.c.get(p + 3..p + 3 + 2 * n)?)), p + 3 + 2 * n))
            }
            0x08 => Some((Val::Text(char::from_u32(le16(self.c, p + 1) as u32).map(String::from).unwrap_or_default()), p + 3)),
            0x09 => {
                let (n, next) = self.name_ref(p + 1)?;
                let s = match n.as_str() {
                    "lt" => "<",
                    "gt" => ">",
                    "amp" => "&",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => "",
                };
                Some((Val::Text(s.into()), next))
            }
            0x0D | 0x0E => {
                let i = le16(self.c, p + 1) as usize;
                Some((subs.get(i).cloned().unwrap_or(Val::Null), p + 4))
            }
            _ => None,
        })
    }

    /// Valeur de substitution d'après son type.
    fn value(&mut self, ty: u8, v: &[u8], at: usize, depth: u32) -> Val {
        let int = |n: usize| v.get(..n).map(|s| s.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64));
        let s = match ty {
            0x00 => return Val::Null,
            0x01 => u16s(v),
            0x02 => super::ansiz(v),
            0x03 => int(1).map(|x| (x as i8).to_string()).unwrap_or_default(),
            0x04 => int(1).map(|x| x.to_string()).unwrap_or_default(),
            0x05 => int(2).map(|x| (x as i16).to_string()).unwrap_or_default(),
            0x06 => int(2).map(|x| x.to_string()).unwrap_or_default(),
            0x07 => int(4).map(|x| (x as i32).to_string()).unwrap_or_default(),
            0x08 => int(4).map(|x| x.to_string()).unwrap_or_default(),
            0x09 => int(8).map(|x| (x as i64).to_string()).unwrap_or_default(),
            0x0A => int(8).map(|x| x.to_string()).unwrap_or_default(),
            0x0B => int(4).map(|x| f32::from_bits(x as u32).to_string()).unwrap_or_default(),
            0x0C => int(8).map(|x| f64::from_bits(x).to_string()).unwrap_or_default(),
            0x0D => int(4).map(|x| if x != 0 { "true" } else { "false" }.to_string()).unwrap_or_default(),
            0x0E => v.iter().take(256).map(|b| format!("{b:02X}")).collect(),
            0x0F => guid(v),
            0x10 => match v.len() {
                8 => format!("{:#x}", le64(v, 0)),
                _ => format!("{:#x}", le32(v, 0)),
            },
            0x11 => super::when(filetime(le64(v, 0))),
            0x12 => super::when(super::systemtime(v)),
            0x13 => super::sid(v).unwrap_or_default(),
            0x14 => format!("{:#x}", le32(v, 0)),
            0x15 => format!("{:#x}", le64(v, 0)),
            0x21 => {
                return match self.fragment(at, at + v.len(), &[], depth + 1) {
                    Some((e, _)) => Val::Xml(e),
                    None => Val::Null,
                }
            }
            0x81 => {
                let units: Vec<u16> = v.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                units.split(|&u| u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect::<Vec<_>>().join(", ")
            }
            t if t & 0x80 != 0 => {
                let w = match t & 0x7F {
                    0x03 | 0x04 => 1,
                    0x05 | 0x06 => 2,
                    0x07 | 0x08 | 0x14 => 4,
                    0x09 | 0x0A | 0x15 => 8,
                    _ => 0,
                };
                if w == 0 {
                    String::new()
                } else {
                    v.chunks_exact(w).map(|c| c.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64).to_string()).collect::<Vec<_>>().join(", ")
                }
            }
            _ => String::new(),
        };
        Val::Text(s)
    }
}

fn find<'e>(e: &'e Elem, name: &str) -> Option<&'e Elem> {
    e.children.iter().find(|c| c.name == name)
}

fn attr<'e>(e: &'e Elem, name: &str) -> &'e str {
    e.attrs.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v.as_str())
}

fn to_event(root: &Elem, record_id: u64, time: Option<i64>) -> Event {
    let mut ev = Event { record_id, time, ..Default::default() };
    if let Some(sys) = find(root, "System") {
        ev.event_id = find(sys, "EventID").and_then(|e| e.text.trim().parse().ok()).unwrap_or(0);
        if let Some(p) = find(sys, "Provider") {
            ev.provider = attr(p, "Name").to_string();
        }
        ev.channel = find(sys, "Channel").map(|e| e.text.clone()).unwrap_or_default();
        ev.computer = find(sys, "Computer").map(|e| e.text.clone()).unwrap_or_default();
        if let Some(s) = find(sys, "Security") {
            ev.user_sid = attr(s, "UserID").to_string();
        }
    }
    if let Some(d) = find(root, "EventData") {
        for (i, c) in d.children.iter().enumerate() {
            let name = attr(c, "Name");
            let key = if name.is_empty() { if c.name == "Data" { format!("Data{}", i + 1) } else { c.name.clone() } } else { name.to_string() };
            ev.data.push((key, flatten(c)));
        }
    }
    if let Some(u) = find(root, "UserData") {
        // Un élément enveloppe, puis les champs.
        let mut stack: Vec<&Elem> = u.children.iter().collect();
        while let Some(e) = stack.pop() {
            if e.children.is_empty() {
                ev.data.push((e.name.clone(), e.text.clone()));
            } else {
                stack.extend(e.children.iter().rev());
            }
            if ev.data.len() > 200 {
                break;
            }
        }
    }
    ev
}

/// Lit un journal ; `each` reçoit chaque événement et rend `false` pour arrêter.
pub fn read(src: &dyn ImageSource, cancel: &AtomicBool, each: &mut dyn FnMut(Event) -> bool) -> Result<Stats, String> {
    scan(src, cancel, true, each)
}

/// Compte les événements et date le premier et le dernier, sans décoder le XML binaire.
pub fn stats(src: &dyn ImageSource, cancel: &AtomicBool) -> Result<Stats, String> {
    scan(src, cancel, false, &mut |_| true)
}

fn scan(src: &dyn ImageSource, cancel: &AtomicBool, full: bool, each: &mut dyn FnMut(Event) -> bool) -> Result<Stats, String> {
    let head = read_vec(src, 0, 4096).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
    if head.len() < 128 || &head[..8] != b"ElfFile\0" {
        return Err(tr!("en-tête « ElfFile » absent", "“ElfFile” header missing").into());
    }
    let flags = le32(&head, 120);
    let mut st = Stats { dirty: flags & 1 != 0, full: flags & 2 != 0, ..Default::default() };
    let header_size = (le16(&head, 40) as u64).max(4096);
    let total = src.len().saturating_sub(header_size) / CHUNK as u64;
    for i in 0..total.min(1 << 20) {
        if cancel.load(Ordering::Relaxed) {
            return Err(tr!("interrompu", "interrupted").into());
        }
        let c = read_vec(src, header_size + i * CHUNK as u64, CHUNK).map_err(|e| trf!("lecture impossible : {e}", "cannot read: {e}"))?;
        if c.len() < CHUNK || &c[..8] != b"ElfChnk\0" {
            // Bloc jamais écrit (zéros) : la fin utile du journal.
            if c.iter().take(64).any(|&b| b != 0) {
                st.bad_chunks += 1;
            }
            continue;
        }
        st.chunks += 1;
        let free = (le32(&c, 48) as usize).clamp(512, CHUNK);
        let mut p = Parser { c: &c, names: HashMap::new(), nodes: 0 };
        let mut pos = 512usize;
        while pos + 28 <= free {
            if le32(&c, pos) != 0x2A2A {
                break;
            }
            let size = le32(&c, pos + 4) as usize;
            if size < 28 || pos + size > CHUNK {
                st.bad_records += 1;
                break;
            }
            let rid = le64(&c, pos + 8);
            let time = filetime(le64(&c, pos + 16));
            if !full {
                st.records += 1;
                if let Some(t) = time {
                    st.first = Some(st.first.map_or(t, |f: i64| f.min(t)));
                    st.last = Some(st.last.map_or(t, |l: i64| l.max(t)));
                }
                pos += size;
                continue;
            }
            p.nodes = 0;
            let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.fragment(pos + 24, pos + size - 4, &[], 0))).ok().flatten();
            match parsed.and_then(|(e, _)| e.into_iter().find(|x| x.name == "Event")) {
                Some(root) => {
                    st.records += 1;
                    if let Some(t) = time {
                        st.first = Some(st.first.map_or(t, |f: i64| f.min(t)));
                        st.last = Some(st.last.map_or(t, |l: i64| l.max(t)));
                    }
                    if !each(to_event(&root, rid, time)) {
                        return Ok(st);
                    }
                }
                None => st.bad_records += 1,
            }
            pos += size;
        }
    }
    Ok(st)
}

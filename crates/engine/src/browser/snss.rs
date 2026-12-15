//! Sessions de Chromium et de ses dérivés (format SNSS) : les onglets
//! ouverts, leur historique de navigation, et les onglets récemment fermés.
//!
//! Fichiers : « Sessions/Session_<date> » et « Sessions/Tabs_<date> »
//! (Chromium 86 et suivants ; la date est celle de l'ouverture du fichier, en
//! microsecondes depuis 1601), « Current Session », « Last Session »,
//! « Current Tabs », « Last Tabs » avant cela.
//!
//! Le fichier est un journal : « SNSS », une version, puis des commandes
//! (taille sur 16 bits, numéro, contenu), écrites au fil de la navigation. Une
//! même page y est réécrite à chaque changement (titre chargé, défilement) :
//! chaque page distincte d'un onglet est rendue une fois, avec ce qu'en dit
//! sa dernière écriture. Les pages qu'une navigation ultérieure a remplacées
//! dans l'onglet sont gardées et signalées : elles ont été visitées.
//!
//! Versions 2 et 4 : contenu chiffré, non lu.

use std::collections::{HashMap, HashSet};

use super::chromium::transition;
use super::{note, webkit_time, Entry, Extract, Kind, MAX_ENTRIES};
use crate::catalog::fmt_time;

/// Lecture d'un « pickle » de Chromium : entiers petit-boutistes, chaînes
/// précédées de leur longueur et complétées à un multiple de 4 octets.
struct Pickle<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Pickle<'a> {
    /// Contenu d'une commande : taille annoncée (32 bits), puis les champs.
    fn new(payload: &'a [u8]) -> Option<Pickle<'a>> {
        let size = u32::from_le_bytes(payload.get(..4)?.try_into().ok()?) as usize;
        let body = payload.get(4..)?;
        Some(Pickle { b: &body[..body.len().min(size)], p: 0 })
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let v = self.b.get(self.p..end)?;
        self.p = end.checked_add(3)? & !3;
        Some(v)
    }

    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<String> {
        let n = usize::try_from(self.i32()?).ok()?;
        Some(String::from_utf8_lossy(self.take(n)?).into_owned())
    }

    fn string16(&mut self) -> Option<String> {
        let n = usize::try_from(self.i32()?).ok()?;
        let b = self.take(n.checked_mul(2)?)?;
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }
}

/// Une page de l'historique d'un onglet (commande « UpdateTabNavigation »).
#[derive(Default, Clone)]
struct Nav {
    tab: i32,
    index: i32,
    url: String,
    title: String,
    transition: Option<i32>,
    referrer: String,
    original: String,
    time: Option<i64>,
    status: Option<i32>,
}

fn navigation(payload: &[u8]) -> Option<Nav> {
    let mut p = Pickle::new(payload)?;
    let mut n = Nav { tab: p.i32()?, index: p.i32()?, url: p.string()?, ..Default::default() };
    // La suite peut manquer (commande tronquée pour tenir dans 64 Kio) : ce qui est lu est gardé.
    let rest = (|| {
        n.title = p.string16()?;
        let state_len = usize::try_from(p.i32()?).ok()?;
        let _state = p.take(state_len)?;
        n.transition = Some(p.i32()?);
        let _post = p.i32()?;
        n.referrer = p.string()?;
        let _policy = p.i32()?;
        n.original = p.string()?;
        let _ua = p.i32()?;
        n.time = Some(p.i64()?);
        let _search = p.string16()?;
        n.status = Some(p.i32()?);
        Some(())
    })();
    let _ = rest;
    Some(n)
}

fn le_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn le_i64(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Session des onglets ouverts (« Session_… », « Current Session »), ou
/// liste des onglets récemment fermés (« Tabs_… », « Current Tabs »).
pub(super) fn session(data: &[u8], name: &str, out: &mut Extract) -> Result<(), String> {
    if !data.starts_with(b"SNSS") || data.len() < 8 {
        return Err(tr!("en-tête « SNSS » absent", "“SNSS” header missing").into());
    }
    let version = le_i32(data, 4).unwrap_or(0);
    match version {
        1 | 3 => {}
        2 | 4 => {
            note(out, trf!("Session chiffrée (version {version} du format) : son contenu n'est pas lu.", "Encrypted session (version {version} of the format): its content is not read."));
            return Ok(());
        }
        v => return Err(trf!("version {v} du format SNSS inconnue", "unknown version {v} of the SNSS format")),
    }
    let lower = name.to_ascii_lowercase();
    let closed_list = lower.starts_with("tabs_") || lower.contains("tabs");
    // Date d'ouverture du fichier, dans son nom (Chromium 86 et suivants).
    if let Some(t) = lower.split_once('_').and_then(|(_, n)| n.parse::<i64>().ok()).and_then(webkit_time).filter(|&t| super::plausible(t)) {
        note(out, trf!("Fichier ouvert par le navigateur le {} UTC (d'après son nom).", "File opened by the browser on {} UTC (from its name).", fmt_time(t)));
    }

    // Les commandes, dans l'ordre.
    let mut navs: Vec<Nav> = Vec::new();
    let mut seen: HashMap<(i32, i32, String), usize> = HashMap::new();
    let mut current: HashMap<(i32, i32), String> = HashMap::new();
    let mut selected: HashMap<i32, i32> = HashMap::new();
    let mut window_of: HashMap<i32, i32> = HashMap::new();
    let mut tab_closed: HashMap<i32, Option<i64>> = HashMap::new();
    let mut window_closed: HashMap<i32, Option<i64>> = HashMap::new();
    let mut pinned: HashSet<i32> = HashSet::new();
    let mut active: HashMap<i32, i64> = HashMap::new();
    let mut restored: HashSet<i32> = HashSet::new();
    let mut closed_at: HashMap<i32, i64> = HashMap::new();
    let (mut commands, mut truncated) = (0usize, false);
    let mut p = 8usize;
    while p + 2 <= data.len() {
        let size = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
        p += 2;
        if size == 0 {
            break;
        }
        let Some(cmd) = data.get(p..p + size) else {
            truncated = true;
            break;
        };
        p += size;
        commands += 1;
        let (id, body) = (cmd[0], &cmd[1..]);
        let update = if closed_list { id == 1 } else { id == 6 };
        if update {
            if let Some(n) = navigation(body) {
                if n.url.is_empty() {
                    continue;
                }
                current.insert((n.tab, n.index), n.url.clone());
                let key = (n.tab, n.index, n.url.clone());
                match seen.get(&key) {
                    Some(&i) => {
                        // Réécriture de la même page : la dernière a le titre et l'état les plus complets.
                        let keep_time = navs[i].time;
                        navs[i] = n;
                        if navs[i].time.is_none() {
                            navs[i].time = keep_time;
                        }
                    }
                    None if navs.len() < MAX_ENTRIES => {
                        seen.insert(key, navs.len());
                        navs.push(n);
                    }
                    None => {}
                }
            }
            continue;
        }
        if closed_list {
            match id {
                // RestoredEntry : rouvert par l'utilisateur.
                2 => {
                    if let Some(e) = le_i32(body, 0) {
                        restored.insert(e);
                    }
                }
                // SelectedNavigationInTab : page affichée et date de fermeture.
                4 => {
                    if let (Some(e), Some(i)) = (le_i32(body, 0), le_i32(body, 4)) {
                        selected.insert(e, i);
                        if let Some(t) = le_i64(body, 8) {
                            closed_at.insert(e, t);
                        }
                    }
                }
                5 => {
                    if let Some(e) = le_i32(body, 0) {
                        pinned.insert(e);
                    }
                }
                _ => {}
            }
            continue;
        }
        match id {
            // SetTabWindow : (fenêtre, onglet).
            0 => {
                if let (Some(w), Some(t)) = (le_i32(body, 0), le_i32(body, 4)) {
                    window_of.insert(t, w);
                }
            }
            // SetSelectedNavigationIndex : (onglet, page affichée).
            7 => {
                if let (Some(t), Some(i)) = (le_i32(body, 0), le_i32(body, 4)) {
                    selected.insert(t, i);
                }
            }
            // SetPinnedState : (onglet, épinglé).
            12 => {
                if let (Some(t), Some(&b)) = (le_i32(body, 0), body.get(4)) {
                    if b != 0 {
                        pinned.insert(t);
                    } else {
                        pinned.remove(&t);
                    }
                }
            }
            // TabClosed, WindowClosed : (identifiant, date de fermeture à l'octet 8).
            16 => {
                if let Some(t) = le_i32(body, 0) {
                    tab_closed.insert(t, le_i64(body, 8));
                }
            }
            17 => {
                if let Some(w) = le_i32(body, 0) {
                    window_closed.insert(w, le_i64(body, 8));
                }
            }
            // LastActiveTime : (onglet, date à l'octet 8).
            21 => {
                if let (Some(t), Some(at)) = (le_i32(body, 0), le_i64(body, 8)) {
                    active.insert(t, at);
                }
            }
            _ => {}
        }
    }
    if truncated {
        note(out, tr!("Dernière commande tronquée : le fichier s'arrête au milieu d'une écriture (session en cours, ou copie incomplète).", "Last command truncated: the file stops in the middle of a write (session in progress, or incomplete copy)."));
    }

    // Pages, onglet par onglet, dans l'ordre de leur historique.
    navs.sort_by_key(|n| (n.tab, n.index));
    let mut pages: HashMap<i32, usize> = HashMap::new();
    for n in &navs {
        *pages.entry(n.tab).or_default() += 1;
    }
    let windows: HashSet<i32> = window_of.values().copied().collect();
    for n in &navs {
        let shown = selected.get(&n.tab) == Some(&n.index) && current.get(&(n.tab, n.index)) == Some(&n.url);
        let replaced = current.get(&(n.tab, n.index)) != Some(&n.url);
        let mut e = Entry::new(Kind::Session, n.url.clone(), n.title.clone(), n.time.and_then(webkit_time));
        let window = window_of.get(&n.tab).copied();
        let state = if closed_list {
            if restored.contains(&n.tab) {
                tr!("onglet fermé, puis rouvert par l'utilisateur", "tab closed, then reopened by the user")
            } else {
                tr!("onglet fermé récemment (liste « Onglets récemment fermés »)", "recently closed tab (“Recently closed tabs” list)")
            }
        } else if tab_closed.contains_key(&n.tab) {
            tr!("onglet fermé pendant la session", "tab closed during the session")
        } else if window.is_some_and(|w| window_closed.contains_key(&w)) {
            tr!("fenêtre fermée pendant la session", "window closed during the session")
        } else {
            tr!("onglet ouvert à la dernière écriture de la session", "tab open at the session's last write")
        };
        e.field(tr!("État", "Status"), state);
        e.field(tr!("Onglet", "Tab"), n.tab.to_string());
        if let Some(w) = window {
            e.field(tr!("Fenêtre", "Window"), w.to_string());
        }
        let total = pages.get(&n.tab).copied().unwrap_or(1);
        let mut pos = trf!("page {} ({} page(s) connue(s) dans l'onglet)", "page {} ({} page(s) known in the tab)", n.index.saturating_add(1), total);
        if shown {
            pos.push_str(tr!(", affichée", ", displayed"));
        } else if replaced {
            pos.push_str(tr!(", remplacée ensuite par une autre navigation", ", replaced afterwards by another navigation"));
        }
        e.field(tr!("Position dans l'onglet", "Position in the tab"), pos);
        if let Some(t) = n.transition {
            e.field("Transition", transition(t as i64));
        }
        if n.referrer.starts_with("http") {
            e.field(tr!("Référent", "Referrer"), n.referrer.clone());
        }
        if !n.original.is_empty() && n.original != n.url {
            e.field(tr!("Adresse demandée", "Requested address"), n.original.clone());
        }
        if let Some(s) = n.status.filter(|&s| s > 0) {
            e.field(tr!("Code HTTP", "HTTP code"), s.to_string());
        }
        let closed = if closed_list {
            closed_at.get(&n.tab).copied()
        } else {
            tab_closed.get(&n.tab).copied().flatten().or_else(|| window.and_then(|w| window_closed.get(&w).copied().flatten()))
        };
        e.date(tr!("Fermé le", "Closed on"), closed.and_then(webkit_time));
        e.date(tr!("Dernière activité de l'onglet", "Last activity of the tab"), active.get(&n.tab).copied().and_then(webkit_time));
        if pinned.contains(&n.tab) {
            e.field(tr!("Épinglé", "Pinned"), tr!("oui", "yes"));
        }
        out.entries.push(e);
    }
    let tabs = pages.len();
    if closed_list {
        note(out, trf!("Onglets récemment fermés : {tabs} onglet(s), {} page(s), {commands} commande(s) lues.", "Recently closed tabs: {tabs} tab(s), {} page(s), {commands} command(s) read.", navs.len()));
    } else {
        let closed = tab_closed.len();
        note(
            out,
            trf!(
                "Session : {tabs} onglet(s) dans {} fenêtre(s), dont {closed} fermé(s) pendant la session ; {} page(s), {commands} commande(s) lues.", "Session: {tabs} tab(s) in {} window(s), of which {closed} closed during the session; {} page(s), {commands} command(s) read.",
                windows.len().max(usize::from(tabs > 0)),
                navs.len()
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::browser::{Artifact, Browser, Store};

    /// Pickle d'une commande UpdateTabNavigation.
    pub(crate) fn nav_payload(tab: i32, index: i32, url: &str, title: &str, time: i64) -> Vec<u8> {
        fn pad(v: &mut Vec<u8>) {
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
        }
        let mut b = Vec::new();
        b.extend(tab.to_le_bytes());
        b.extend(index.to_le_bytes());
        b.extend((url.len() as i32).to_le_bytes());
        b.extend(url.as_bytes());
        pad(&mut b);
        let t: Vec<u16> = title.encode_utf16().collect();
        b.extend((t.len() as i32).to_le_bytes());
        for u in t {
            b.extend(u.to_le_bytes());
        }
        pad(&mut b);
        b.extend(0i32.to_le_bytes()); // état de la page
        b.extend(1i32.to_le_bytes()); // transition : adresse saisie
        b.extend(0i32.to_le_bytes());
        b.extend(0i32.to_le_bytes()); // référent
        b.extend(0i32.to_le_bytes());
        b.extend(0i32.to_le_bytes()); // adresse demandée
        b.extend(0i32.to_le_bytes());
        b.extend(time.to_le_bytes());
        b.extend(0i32.to_le_bytes());
        b.extend(200i32.to_le_bytes());
        let mut out = (b.len() as u32).to_le_bytes().to_vec();
        out.extend(b);
        out
    }

    pub(crate) fn command(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut c = ((payload.len() + 1) as u16).to_le_bytes().to_vec();
        c.push(id);
        c.extend(payload);
        c
    }

    fn extract() -> Extract {
        Extract { artifact: Artifact { browser: Browser::Chrome, store: Store::ChromiumSession, profile: String::new(), origin: Default::default() }, entries: Vec::new(), notes: Vec::new() }
    }

    /// µs depuis 1601.
    fn wk(t: i64) -> i64 {
        (t + 11_644_473_600) * 1_000_000
    }

    #[test]
    fn session_ouverte() {
        let mut f = b"SNSS".to_vec();
        f.extend(1i32.to_le_bytes());
        f.extend(command(0, &[1, 0, 0, 0, 7, 0, 0, 0])); // onglet 7 dans la fenêtre 1
        f.extend(command(6, &nav_payload(7, 0, "https://a.example/", "A", wk(1_700_000_000))));
        f.extend(command(6, &nav_payload(7, 1, "https://b.example/", "", wk(1_700_000_060))));
        // La même page réécrite avec son titre.
        f.extend(command(6, &nav_payload(7, 1, "https://b.example/", "Page B", wk(1_700_000_060))));
        f.extend(command(7, &[7, 0, 0, 0, 1, 0, 0, 0]));
        // Onglet 9, fermé.
        f.extend(command(6, &nav_payload(9, 0, "https://c.example/", "C", wk(1_700_000_100))));
        let mut closed = 9i32.to_le_bytes().to_vec();
        closed.extend([0; 4]);
        closed.extend(wk(1_700_000_200).to_le_bytes());
        f.extend(command(16, &closed));
        let mut out = extract();
        session(&f, "Session_13340000000000000", &mut out).unwrap();
        assert_eq!(out.entries.len(), 3);
        let b = out.entries.iter().find(|e| e.url == "https://b.example/").unwrap();
        assert_eq!(b.title, "Page B");
        assert_eq!(b.time, Some(1_700_000_060));
        assert!(b.get("Position dans l'onglet").unwrap().contains("affichée"));
        assert_eq!(b.get("Fenêtre"), Some("1"));
        assert_eq!(b.get("Code HTTP"), Some("200"));
        let c = out.entries.iter().find(|e| e.url == "https://c.example/").unwrap();
        assert_eq!(c.get("État"), Some("onglet fermé pendant la session"));
        assert!(c.get("Fermé le").unwrap().starts_with("2023-11-14"));
        assert!(out.notes.iter().any(|n| n.contains("d'après son nom")));
    }

    #[test]
    fn onglets_fermes_et_robustesse() {
        let mut f = b"SNSS".to_vec();
        f.extend(3i32.to_le_bytes());
        f.extend(command(1, &nav_payload(4, 0, "https://ferme.example/", "Fermé", wk(1_700_000_000))));
        let mut sel = 4i32.to_le_bytes().to_vec();
        sel.extend(0i32.to_le_bytes());
        sel.extend(wk(1_700_000_500).to_le_bytes());
        f.extend(command(4, &sel));
        let mut out = extract();
        session(&f, "Tabs_13340000000000000", &mut out).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert!(out.entries[0].get("État").unwrap().contains("fermé récemment"));
        // Coupé n'importe où, ou altéré : ni panique ni erreur au-delà de l'en-tête.
        for cut in 0..f.len() {
            let _ = session(&f[..cut], "Tabs_1", &mut extract());
        }
        let mut x = 0x1234_5678u32;
        for _ in 0..300 {
            let mut g = f.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let i = 8 + (x as usize) % (g.len() - 8);
                g[i] = (x >> 8) as u8;
            }
            let _ = session(&g, "Session_1", &mut extract());
        }
        // Chiffrée : signalée, pas lue.
        let mut enc = b"SNSS".to_vec();
        enc.extend(2i32.to_le_bytes());
        let mut out = extract();
        session(&enc, "Session_1", &mut out).unwrap();
        assert!(out.entries.is_empty() && out.notes[0].contains("chiffrée"));
    }
}

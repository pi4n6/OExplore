//! Vérification de l'intégrité d'un conteneur AFF4.
//!
//! Les empreintes qu'un outil d'acquisition stocke dans un conteneur AFF4 ne
//! portent pas sur le disque reconstitué, mais sur ce que le conteneur range :
//! - `aff4:hash` d'un flux d'image : son contenu décompressé ;
//! - empreintes par bloc (`00000000.blockHash.md5`…) et empreinte de leur
//!   suite (`blockHashesHash`) ;
//! - `imageStreamIndexHash` (index des segments) et `imageStreamHash` ;
//! - `mapPointHash`, `mapIdxHash`, `mapPathHash`, `mapHash` (segments de la carte) ;
//! - `blockMapHash`, puis `aff4:hash` de l'image, qui coiffent l'arbre.
//!
//! L'ordre des concaténations suit le validateur de référence de pyaff4
//! (`block_hasher.py`), vérifié sur les images de référence du standard :
//! MD5, SHA-1, SHA-256, SHA-512, BLAKE2b ; pour une image répartie, les
//! `blockMapHash` des cartes de chaque volume, dans l'ordre de leurs URN.
//! S'y ajoutent les empreintes des fichiers d'un conteneur logique et le
//! CRC-32 de chaque segment ZIP.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::stream::ImageStream;
use super::vocab::{self, get_all, has_type, hashes, hex, unhex, Algo, Hasher};
use super::volume::META_MAX;
use super::{logical, Container, VerifySlot};
use crate::source::{Check, Outcome, Verify};

pub struct Aff4Verifier {
    c: Arc<Container>,
    /// Image de disque ouverte et flux de données retenu.
    disk: Option<(String, String)>,
    logical: Vec<String>,
    /// Conteneur chiffré : vérification du contenu, une fois déverrouillé.
    slot: Option<VerifySlot>,
}

/// Au-delà, les blocs ou fichiers en défaut ne sont plus énumérés un par un.
const LIST_MAX: usize = 20;
const FAILURES_MAX: usize = 500;

impl Aff4Verifier {
    pub fn new(c: Arc<Container>, disk: Option<(String, String)>, logical: Vec<String>) -> Aff4Verifier {
        Aff4Verifier { c, disk, logical, slot: None }
    }

    pub fn encrypted(c: Arc<Container>, slot: VerifySlot) -> Aff4Verifier {
        Aff4Verifier { c, disk: None, logical: Vec::new(), slot: Some(slot) }
    }
}

fn check(subject: impl Into<String>, method: impl Into<String>, expected: impl Into<String>, computed: impl Into<String>) -> Check {
    let (expected, computed) = (expected.into(), computed.into());
    let outcome = if expected.eq_ignore_ascii_case(&computed) { Outcome::Conforme } else { Outcome::Differente };
    Check { subject: subject.into(), method: method.into(), expected, computed, outcome }
}

fn unverifiable(subject: impl Into<String>, method: impl Into<String>, expected: impl Into<String>, why: impl Into<String>) -> Check {
    Check { subject: subject.into(), method: method.into(), expected: expected.into(), computed: String::new(), outcome: Outcome::NonVerifiable(why.into()) }
}

/// Empreintes par bloc déclarées pour un flux : algorithme des blocs, et
/// empreinte stockée de leur suite (algorithme, valeur).
struct BlockSpec {
    algo: Algo,
    stored: Vec<(Algo, String)>,
}

fn block_specs(c: &Container, s: &str) -> Vec<BlockSpec> {
    let g = &c.graph;
    let prefix = format!("{s}/blockhash.");
    let mut by_algo: BTreeMap<Algo, Vec<(Algo, String)>> = BTreeMap::new();
    for subj in g.all_subjects() {
        // Comparaison sur les octets : une URN falsifiée peut couper un caractère multi-octets.
        let (head, tail) = (subj.as_bytes().get(..prefix.len()), subj.get(prefix.len()..));
        if let (Some(head), Some(tail)) = (head, tail.filter(|t| !t.is_empty())) {
            if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
                continue;
            }
            if let Some(a) = Algo::from_name(tail) {
                by_algo.entry(a).or_default().extend(hashes(g, subj, &["hash"]));
            }
        }
    }
    if by_algo.is_empty() {
        // Antérieur au standard : `blockHashesHash` sur le flux, du même algorithme que les blocs.
        for (d, v) in hashes(g, s, &["blockHashesHash"]) {
            by_algo.entry(d).or_default().push((d, v));
        }
    }
    by_algo.into_iter().map(|(algo, stored)| BlockSpec { algo, stored }).collect()
}

/// Empreintes stockées des suites d'empreintes par bloc, triées par algorithme
/// de bloc (entrée de `blockMapHash`).
fn stored_block_hashes(c: &Container, s: &str) -> Vec<Vec<u8>> {
    block_specs(c, s).into_iter().flat_map(|b| b.stored.into_iter().filter_map(|(_, v)| unhex(&v))).collect()
}

struct Progress<'a> {
    done: u64,
    total: u64,
    cb: &'a dyn Fn(u64, u64),
    cancel: &'a AtomicBool,
}

impl Progress<'_> {
    fn add(&mut self, n: u64) {
        self.done = self.done.saturating_add(n);
        (self.cb)(self.done.min(self.total), self.total);
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

impl Aff4Verifier {
    /// Contrôles d'un flux d'image. `None` : interrompu.
    fn stream_checks(&self, s: &ImageStream, p: &mut Progress, out: &mut Vec<Check>) -> Option<()> {
        let g = &self.c.graph;
        let urn = s.urn.as_str();
        let subject = trf!("Flux de données {urn}", "Data stream {urn}");
        let content = hashes(g, urn, &["hash"]);
        let specs = block_specs(&self.c, urn);
        let index_stored = hashes(g, urn, &["imageStreamIndexHash"]);
        let stream_stored = hashes(g, urn, &["imageStreamHash"]);
        let mut index_types: Vec<Algo> = index_stored.iter().chain(stream_stored.iter()).map(|h| h.0).collect();
        index_types.sort();
        index_types.dedup();
        if content.is_empty() && specs.is_empty() && index_types.is_empty() {
            p.add(s.size);
            return Some(());
        }
        let mut content_algos: Vec<Algo> = content.iter().map(|h| h.0).collect();
        content_algos.sort();
        content_algos.dedup();
        let mut content_h: Vec<Hasher> = content_algos.iter().map(|a| a.hasher()).collect();
        let mut index_h: Vec<Hasher> = index_types.iter().map(|a| a.hasher()).collect();
        // Par algorithme de bloc : suites d'empreintes, blocs en défaut, blocs sans empreinte stockée.
        let mut suites: Vec<Vec<(Algo, Hasher)>> = specs.iter().map(|b| b.stored.iter().map(|(d, _)| (*d, d.hasher())).collect()).collect();
        let mut bad: Vec<Vec<u64>> = vec![Vec::new(); specs.len()];
        let mut absent = vec![0u64; specs.len()];
        let per = s.chunks_per_segment;
        let total_chunks = s.chunk_count();
        let mut failure: Option<String> = None;
        'bevies: for b in 0..s.bevy_count() {
            if !index_types.is_empty() {
                match s.index_segment(b) {
                    Ok((raw, _)) => index_h.iter_mut().for_each(|h| h.update(&raw)),
                    Err(e) => {
                        failure = Some(e.to_string());
                        break;
                    }
                }
            }
            let mut expected: Vec<Option<Vec<u8>>> = Vec::with_capacity(specs.len());
            for spec in &specs {
                expected.push(s.block_hash_segment(b, spec.algo.short()).ok().flatten());
            }
            let first = b * per;
            let last = ((b + 1) * per).min(total_chunks);
            let mut c = first;
            while c < last {
                if p.cancelled() {
                    return None;
                }
                let n = (last - c).min(64);
                let chunks = match s.chunks(c, n) {
                    Ok(x) => x,
                    Err(e) => {
                        failure = Some(e.to_string());
                        break 'bevies;
                    }
                };
                for (k, data) in chunks.iter().enumerate() {
                    let id = c + k as u64;
                    let local = (id - first) as usize;
                    content_h.iter_mut().for_each(|h| h.update(data));
                    for (j, spec) in specs.iter().enumerate() {
                        let d = spec.algo.digest(data);
                        let len = spec.algo.digest_len();
                        match expected[j].as_ref().and_then(|e| e.get(local * len..local * len + len)) {
                            Some(want) if want == d.as_slice() => {}
                            Some(_) => bad[j].push(id),
                            None => absent[j] += 1,
                        }
                        suites[j].iter_mut().for_each(|(_, h)| h.update(&d));
                    }
                    p.add(data.len() as u64);
                }
                c += n;
            }
        }
        if let Some(e) = failure {
            out.push(Check { subject: subject.clone(), method: tr!("lecture", "read").into(), expected: tr!("flux lisible de bout en bout", "stream readable from end to end").into(), computed: e, outcome: Outcome::Differente });
            for (a, v) in &content {
                out.push(unverifiable(trf!("{subject} : contenu", "{subject}: content"), a.label(), v.clone(), tr!("le flux n'a pas pu être lu en entier", "the stream could not be read in full")));
            }
            return Some(());
        }
        let content_done: HashMap<Algo, Vec<u8>> = content_algos.iter().copied().zip(content_h.into_iter().map(Hasher::finish)).collect();
        for (a, v) in &content {
            out.push(check(trf!("{subject} : contenu décompressé ({} octets)", "{subject}: decompressed content ({} bytes)", s.size), a.label(), v.clone(), hex(&content_done[a])));
        }
        let mut block_hashes: Vec<(Algo, Algo, Vec<u8>)> = Vec::new();
        for (j, spec) in specs.iter().enumerate() {
            let n = total_chunks;
            let mut c = Check {
                subject: trf!("{subject} : empreintes par bloc", "{subject}: per-chunk hashes"),
                method: spec.algo.label().into(),
                expected: trf!("{n} bloc(s)", "{n} block(s)"),
                computed: trf!("{} conforme(s)", "{} valid", n - bad[j].len() as u64 - absent[j]),
                outcome: Outcome::Conforme,
            };
            if !bad[j].is_empty() {
                let list: Vec<String> = bad[j].iter().take(LIST_MAX).map(|x| x.to_string()).collect();
                c.computed = trf!("{} bloc(s) DIFFÉRENT(S) : n° {}{}", "{} chunk(s) DIFFERENT: no. {}{}", bad[j].len(), list.join(", "), if bad[j].len() > LIST_MAX { " …" } else { "" });
                c.outcome = Outcome::Differente;
            } else if absent[j] > 0 {
                c.outcome = Outcome::NonVerifiable(trf!("{} bloc(s) sans empreinte stockée", "{} chunk(s) without a stored hash", absent[j]));
            }
            out.push(c);
            for ((d, h), (_, v)) in suites[j].drain(..).zip(spec.stored.iter()) {
                let digest = h.finish();
                out.push(check(trf!("{subject} : suite des empreintes par bloc ({})", "{subject}: sequence of per-chunk hashes ({})", spec.algo.label()), d.label(), v.clone(), hex(&digest)));
                block_hashes.push((spec.algo, d, digest));
            }
        }
        let index_done: Vec<(Algo, Vec<u8>)> = index_types.iter().copied().zip(index_h.into_iter().map(Hasher::finish)).collect();
        for (a, v) in &index_stored {
            let d = index_done.iter().find(|x| x.0 == *a).map(|x| hex(&x.1)).unwrap_or_default();
            out.push(check(trf!("{subject} : index des segments", "{subject}: segment index"), a.label(), v.clone(), d));
        }
        if !stream_stored.is_empty() {
            // imageStreamHash : empreintes stockées du contenu, suites calculées, index calculés.
            let mut stored_content: BTreeMap<Algo, Vec<u8>> = BTreeMap::new();
            for (a, v) in &content {
                if let Some(b) = unhex(v) {
                    stored_content.insert(*a, b);
                }
            }
            let mut suites_sorted = block_hashes.clone();
            suites_sorted.sort_by_key(|x| (x.0, x.1));
            for (a, v) in &stream_stored {
                let mut h = a.hasher();
                stored_content.values().for_each(|b| h.update(b));
                suites_sorted.iter().for_each(|x| h.update(&x.2));
                index_done.iter().for_each(|x| h.update(&x.1));
                out.push(check(trf!("{subject} : arbre d'empreintes du flux (imageStreamHash)", "{subject}: stream hash tree (imageStreamHash)"), a.label(), v.clone(), hex(&h.finish())));
            }
        }
        Some(())
    }

    /// `linearBlockHash` (avant le standard) : empreinte de la suite des
    /// empreintes de chaque bloc du disque reconstitué, blocs de la taille de
    /// ceux du flux de données. Elle porte donc sur le disque entier.
    fn linear_checks(&self, m: &str, block: u64, p: &mut Progress, out: &mut Vec<Check>) -> Option<()> {
        let stored = hashes(&self.c.graph, m, &["linearBlockHash"]);
        if stored.is_empty() {
            return Some(());
        }
        let subject = trf!("Disque reconstitué par la carte {m}", "Disk rebuilt by map {m}");
        let map = match self.c.map(m, 0) {
            Ok(x) => x,
            Err(e) => {
                for (a, v) in stored {
                    out.push(unverifiable(subject.clone(), a.label(), v, e.clone()));
                }
                return Some(());
            }
        };
        let mut outer: Vec<(Algo, Hasher)> = stored.iter().map(|(a, _)| (*a, a.hasher())).collect();
        let bs = block.clamp(512, 64 << 20) as usize;
        let per_read = ((8usize << 20) / bs).max(1) * bs;
        let mut buf = vec![0u8; per_read];
        let mut pos = 0u64;
        let len = map.size;
        while pos < len {
            if p.cancelled() {
                return None;
            }
            let want = buf.len().min((len - pos) as usize);
            if let Err(e) = super::stream::read_exact_at(map.as_ref(), pos, &mut buf[..want], tr!("disque reconstitué", "rebuilt disk")) {
                for (a, v) in &stored {
                    out.push(Check { subject: subject.clone(), method: trf!("{} des blocs (linearBlockHash)", "{} of the chunks (linearBlockHash)", a.label()), expected: v.clone(), computed: e.to_string(), outcome: Outcome::Differente });
                }
                return Some(());
            }
            for blk in buf[..want].chunks(bs) {
                for (a, h) in outer.iter_mut() {
                    h.update(&a.digest(blk));
                }
            }
            pos += want as u64;
            p.add(want as u64);
        }
        for ((a, h), (_, v)) in outer.into_iter().zip(stored.iter()) {
            out.push(check(subject.clone(), trf!("{} des blocs de {bs} octets (linearBlockHash)", "{} of the {bs}-byte chunks (linearBlockHash)", a.label()), v.clone(), hex(&h.finish())));
        }
        Some(())
    }

    /// Contrôles d'une carte ; rend les `blockMapHash` calculés (par algorithme).
    fn map_checks(&self, m: &str, local_streams: &[String], out: &mut Vec<Check>) -> Vec<(Algo, Vec<u8>)> {
        let c = &self.c;
        let g = &c.graph;
        let subject = trf!("Carte {m}", "Map {m}");
        let seg = |name: &str| -> Option<Vec<u8>> {
            let (v, i) = c.volume_with(&format!("{m}/{name}"))?;
            v.read_all(i, META_MAX).ok()
        };
        let (map, idx, path) = (seg("map"), seg("idx"), seg("mapPath"));
        let point_s = hashes(g, m, &["mapPointHash"]);
        let idx_s = hashes(g, m, &["mapIdxHash"]);
        let path_s = hashes(g, m, &["mapPathHash"]);
        for (list, data, what) in [(&point_s, &map, "segment map"), (&idx_s, &idx, "segment idx"), (&path_s, &path, "segment mapPath")] {
            for (a, v) in list {
                match data {
                    Some(d) => out.push(check(trf!("{subject} : {what}", "{subject}: {what}"), a.label(), v.clone(), hex(&a.digest(d)))),
                    None => out.push(unverifiable(trf!("{subject} : {what}", "{subject}: {what}"), a.label(), v.clone(), tr!("segment absent du conteneur", "segment missing from the container"))),
                }
            }
        }
        for (a, v) in hashes(g, m, &["mapHash"]) {
            match (&map, &idx) {
                (Some(mp), Some(ix)) => {
                    let mut h = a.hasher();
                    h.update(mp);
                    h.update(ix);
                    if let Some(pa) = &path {
                        h.update(pa);
                    }
                    out.push(check(trf!("{subject} : carte entière (mapHash)", "{subject}: whole map (mapHash)"), a.label(), v, hex(&h.finish())));
                }
                _ => out.push(unverifiable(trf!("{subject} : carte entière (mapHash)", "{subject}: whole map (mapHash)"), a.label(), v, tr!("segment absent du conteneur", "segment missing from the container"))),
            }
        }
        // blockMapHash (standard), ou `blockHashesHash` de la carte avant le standard.
        let mut stored_bmh = hashes(g, m, &["blockMapHash"]);
        if stored_bmh.is_empty() && has_type(g, m, &["map"]) {
            stored_bmh = hashes(g, m, &["blockHashesHash"]);
        }
        let inputs = |a: Algo| -> Vec<u8> {
            let mut h = a.hasher();
            for s in local_streams {
                for d in stored_block_hashes(c, s) {
                    h.update(&d);
                }
            }
            for list in [&point_s, &idx_s, &path_s] {
                for (_, v) in list.iter() {
                    if let Some(b) = unhex(v) {
                        h.update(&b);
                    }
                }
            }
            h.finish()
        };
        let mut computed = Vec::new();
        for (a, v) in stored_bmh {
            let d = inputs(a);
            out.push(check(trf!("{subject} : arbre d'empreintes de la carte (blockMapHash)", "{subject}: map hash tree (blockMapHash)"), a.label(), v, hex(&d)));
            computed.push((a, d));
        }
        computed
    }

    fn disk_checks(&self, image: &str, chosen: &str, p: &mut Progress, out: &mut Vec<Check>) -> Option<()> {
        let c = &self.c;
        let g = &c.graph;
        let mut data: Vec<String> = get_all(g, image, &["dataStream"]).into_iter().filter_map(|t| t.iri()).map(str::to_string).collect();
        if data.is_empty() {
            data.push(chosen.to_string());
        }
        let maps: Vec<String> = data.iter().filter(|d| has_type(g, d, &["Map", "map"])).cloned().collect();
        // Flux à vérifier : cibles des cartes qui sont des flux d'image, ou le flux seul.
        let mut streams: Vec<String> = Vec::new();
        let mut map_targets: HashMap<String, Vec<String>> = HashMap::new();
        for m in &maps {
            match c.map(m, 0) {
                Ok(ms) => {
                    let t: Vec<String> = ms.target_urns.iter().filter(|t| has_type(g, t, &["ImageStream", "image", "stream"])).cloned().collect();
                    for s in &t {
                        if !streams.contains(s) {
                            streams.push(s.clone());
                        }
                    }
                    map_targets.insert(m.clone(), t);
                }
                Err(e) => out.push(unverifiable(trf!("Carte {m}", "Map {m}"), tr!("lecture", "read"), tr!("carte lisible", "readable map"), e)),
            }
        }
        for d in &data {
            if !maps.contains(d) && has_type(g, d, &["ImageStream", "image", "stream"]) && !streams.contains(d) {
                streams.push(d.clone());
            }
        }
        for s in &streams {
            match c.image_stream(s) {
                Ok(st) => {
                    self.stream_checks(&st, p, out)?;
                }
                Err(e) => out.push(unverifiable(trf!("Flux de données {s}", "Data stream {s}"), tr!("lecture", "read"), tr!("flux lisible", "readable stream"), e)),
            }
        }
        let mut per_map: BTreeMap<String, Vec<(Algo, Vec<u8>)>> = BTreeMap::new();
        for m in &maps {
            let Some(targets) = map_targets.get(m) else { continue };
            // Flux « locaux » de la carte : rangés dans le même volume qu'elle
            // (une image répartie a une carte par volume), ou qu'elle contient.
            let mstored = vocab::get_iri(g, m, &["stored"]);
            let contained: Vec<String> = get_all(g, m, &["contains"]).into_iter().filter_map(|t| t.iri()).map(str::to_string).collect();
            let mut local: Vec<String> = targets.iter().filter(|s| contained.contains(s) || (mstored.is_some() && vocab::get_iri(g, s, &["stored"]) == mstored)).cloned().collect();
            if local.is_empty() {
                local = targets.clone();
            }
            per_map.insert(m.clone(), self.map_checks(m, &local, out));
            let block = local.iter().find_map(|s| c.image_stream(s).ok()).map_or(32 * 1024, |s| s.chunk_size);
            self.linear_checks(m, block, p, out)?;
        }
        // Empreinte de l'image : le blockMapHash de sa carte, ou, pour une
        // image répartie, l'empreinte des blockMapHash dans l'ordre des URN.
        if !maps.is_empty() {
            for (a, v) in hashes(g, image, &["hash"]) {
                let parts: Vec<&Vec<u8>> = per_map.values().filter_map(|l| l.iter().find(|x| x.0 == a).map(|x| &x.1)).collect();
                if parts.len() != maps.len() {
                    out.push(unverifiable(format!("Image {image}"), a.label(), v, tr!("arbre d'empreintes incomplet (carte sans blockMapHash ou illisible)", "incomplete hash tree (map without blockMapHash or unreadable)")));
                    continue;
                }
                let computed = if parts.len() == 1 {
                    parts[0].clone()
                } else {
                    let mut h = a.hasher();
                    parts.iter().for_each(|d| h.update(d));
                    h.finish()
                };
                out.push(check(trf!("Image {image} : sommet de l'arbre d'empreintes", "Image {image}: top of the hash tree"), a.label(), v, hex(&computed)));
            }
        }
        Some(())
    }

    fn logical_checks(&self, p: &mut Progress, out: &mut Vec<Check>) -> Option<()> {
        let entries = logical::entries(&self.c, &self.logical);
        let (mut ok, mut checked, mut failures, mut absent) = (0usize, 0usize, 0usize, 0usize);
        for e in entries.iter().filter(|e| !e.folder && !e.hashes.is_empty()) {
            checked += 1;
            let subject = trf!("Fichier {}", "File {}", e.path);
            let Some(s) = &e.stream else {
                absent += 1;
                if absent + failures <= FAILURES_MAX {
                    for (a, v) in &e.hashes {
                        out.push(unverifiable(subject.clone(), a.label(), v.clone(), e.missing.clone().unwrap_or_else(|| tr!("contenu absent du conteneur", "content missing from the container").into())));
                    }
                }
                continue;
            };
            let mut algos: Vec<Algo> = e.hashes.iter().map(|h| h.0).collect();
            algos.sort();
            algos.dedup();
            let mut hs: Vec<Hasher> = algos.iter().map(|a| a.hasher()).collect();
            let mut buf = vec![0u8; 1 << 20];
            let mut pos = 0u64;
            let len = s.len();
            let mut err = None;
            while pos < len {
                if p.cancelled() {
                    return None;
                }
                let want = buf.len().min((len - pos) as usize);
                match s.read_at(pos, &mut buf[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        hs.iter_mut().for_each(|h| h.update(&buf[..n]));
                        pos += n as u64;
                        p.add(n as u64);
                    }
                    Err(x) => {
                        err = Some(x.to_string());
                        break;
                    }
                }
            }
            if err.is_none() && pos != e.size {
                err = Some(trf!("{pos} octets lus, {} déclarés", "{pos} bytes read, {} declared", e.size));
            }
            let done: HashMap<Algo, String> = algos.iter().copied().zip(hs.into_iter().map(|h| hex(&h.finish()))).collect();
            let mut all_ok = true;
            for (a, v) in &e.hashes {
                let c = match &err {
                    Some(x) => Check { subject: subject.clone(), method: a.label().into(), expected: v.clone(), computed: x.clone(), outcome: Outcome::Differente },
                    None => check(subject.clone(), a.label(), v.clone(), done[a].clone()),
                };
                if c.outcome != Outcome::Conforme {
                    all_ok = false;
                    failures += 1;
                    if failures <= FAILURES_MAX {
                        out.push(c);
                    }
                }
            }
            if all_ok {
                ok += 1;
            }
        }
        if checked > 0 {
            let different = checked - ok - absent;
            let outcome = if different > 0 {
                Outcome::Differente
            } else if absent > 0 {
                Outcome::NonVerifiable(trf!("{absent} fichier(s) sans contenu dans le conteneur", "{absent} file(s) without content in the container"))
            } else {
                Outcome::Conforme
            };
            let mut computed = trf!("{ok} conforme(s)", "{ok} valid");
            if different > 0 {
                computed.push_str(&trf!(", {different} DIFFÉRENT(S)", ", {different} DIFFERENT"));
            }
            if absent > 0 {
                computed.push_str(&trf!(", {absent} sans contenu", ", {absent} without content"));
            }
            if failures + absent > FAILURES_MAX {
                computed.push_str(&trf!(" ({FAILURES_MAX} premiers écarts détaillés)", " (first {FAILURES_MAX} discrepancies detailed)"));
            }
            out.push(Check { subject: tr!("Fichiers du conteneur logique", "Files of the logical container").into(), method: tr!("empreintes stockées", "stored hashes").into(), expected: trf!("{checked} fichier(s)", "{checked} file(s)"), computed, outcome });
        }
        Some(())
    }

    fn crc_checks(&self, p: &mut Progress, out: &mut Vec<Check>) -> Option<()> {
        for v in &self.c.volumes {
            if v.file_len().is_none() {
                continue;
            }
            let (mut ok, mut bad, mut unreadable) = (0usize, Vec::new(), Vec::new());
            for i in 0..v.segments.len() {
                if p.cancelled() {
                    return None;
                }
                let cancel = p.cancel;
                let mut add = |n: u64| p.add(n);
                match v.check_crc(i, cancel, &mut add) {
                    Ok(Some(true)) => ok += 1,
                    Ok(Some(false)) => bad.push(v.segments[i].name.clone()),
                    Ok(None) => {}
                    Err(e) => {
                        if p.cancelled() {
                            return None;
                        }
                        unreadable.push(format!("{} ({e})", v.segments[i].name));
                    }
                }
            }
            let total = ok + bad.len() + unreadable.len();
            let mut c = Check {
                subject: trf!("Segments ZIP de {}", "ZIP segments of {}", v.path.display()),
                method: "CRC-32".into(),
                expected: format!("{total} segment(s)"),
                computed: trf!("{ok} conforme(s)", "{ok} valid"),
                outcome: Outcome::Conforme,
            };
            if !bad.is_empty() || !unreadable.is_empty() {
                let list: Vec<String> = bad.iter().chain(unreadable.iter()).take(LIST_MAX).cloned().collect();
                c.computed = trf!("{} en défaut : {}{}", "{} failing: {}{}", bad.len() + unreadable.len(), list.join(", "), if bad.len() + unreadable.len() > LIST_MAX { " …" } else { "" });
                c.outcome = Outcome::Differente;
            }
            out.push(c);
        }
        Some(())
    }

    fn total(&self) -> u64 {
        let c = &self.c;
        let g = &c.graph;
        // Tailles déclarées par le conteneur : additions saturées (une valeur falsifiée peut être démesurée).
        let mut t: u64 = c.volumes.iter().filter(|v| v.file_len().is_some()).flat_map(|v| v.segments.iter().map(|s| s.size)).fold(0, u64::saturating_add);
        if let Some((image, chosen)) = &self.disk {
            let mut data: Vec<String> = get_all(g, image, &["dataStream"]).into_iter().filter_map(|x| x.iri()).map(str::to_string).collect();
            if data.is_empty() {
                data.push(chosen.clone());
            }
            let mut seen: Vec<String> = Vec::new();
            for d in data {
                if !hashes(g, &d, &["linearBlockHash"]).is_empty() {
                    t = t.saturating_add(c.map(&d, 0).map_or(0, |m| m.size));
                }
                let targets = match c.map(&d, 0) {
                    Ok(m) => m.target_urns.clone(),
                    Err(_) => vec![d],
                };
                for s in targets {
                    if !seen.contains(&s) {
                        if let Ok(st) = c.image_stream(&s) {
                            t = t.saturating_add(st.size);
                        }
                        seen.push(s);
                    }
                }
            }
        }
        for e in logical::entries(c, &self.logical) {
            if !e.hashes.is_empty() {
                t = t.saturating_add(e.size);
            }
        }
        t
    }
}

impl Verify for Aff4Verifier {
    fn describe(&self) -> String {
        tr!("vérification AFF4 : empreintes stockées des flux, des blocs, de la carte et de l'image, empreintes des fichiers, CRC-32 des segments", "AFF4 verification: stored hashes of streams, chunks, map and image, file hashes, CRC-32 of segments").into()
    }

    fn verify(&self, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Vec<Check>>> {
        let mut p = Progress { done: 0, total: self.total().max(1), cb: progress, cancel };
        let mut out = Vec::new();
        if let Some((image, chosen)) = &self.disk {
            if self.disk_checks(image, chosen, &mut p, &mut out).is_none() {
                return Ok(None);
            }
        }
        if !self.logical.is_empty() && self.logical_checks(&mut p, &mut out).is_none() {
            return Ok(None);
        }
        if self.crc_checks(&mut p, &mut out).is_none() {
            return Ok(None);
        }
        if let Some(slot) = &self.slot {
            let inner = slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match inner {
                Some(v) => match v.verify(cancel, progress)? {
                    Some(mut more) => out.append(&mut more),
                    None => return Ok(None),
                },
                None => out.push(unverifiable(tr!("Contenu chiffré du conteneur", "Encrypted content of the container"), tr!("empreintes", "hashes"), "", tr!("conteneur verrouillé : déverrouillez-le pour vérifier son contenu", "locked container: unlock it to verify its content"))),
            }
        }
        if out.is_empty() {
            out.push(unverifiable(tr!("Conteneur AFF4", "AFF4 container"), tr!("empreintes", "hashes"), "", tr!("aucune empreinte stockée dans le conteneur", "no hash stored in the container")));
        }
        Ok(Some(out))
    }
}

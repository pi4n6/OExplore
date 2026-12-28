//! Flux AFF4 : tout objet qui se lit comme une suite d'octets.
//!
//! - `ImageStream` : blocs compressés rangés par segments (« bevies »), avec
//!   un index par segment. Les segments sont nommés en décimal (`%08d`),
//!   comme le font pyaff4 et c-aff4 ; l'index est soit au format standard
//!   (`00000000.index` : position sur 8 octets, longueur sur 4), soit à
//!   l'ancien format (`00000000/index` : positions sur 4 octets).
//! - `MapStream` : carte qui renvoie chaque zone du disque virtuel vers un
//!   flux (image, zéros, zone illisible…).
//! - flux symboliques (`aff4:Zero`, `aff4:UnreadableData`…), segments bruts,
//!   plages d'un autre flux.
//!
//! Toute lecture rend les octets demandés, ou une erreur qui dit pourquoi :
//! jamais de zéros inventés à la place d'un segment manquant.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex};

use super::codec::{self, Codec};
use super::volume::{Volume, META_MAX};
use super::vocab::{AFF4, LEGACY};
use crate::cipher::Xts128;

pub trait Stream: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Remplit `buf` depuis `offset` ; ne rend moins que demandé qu'en fin de flux.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    /// Octets de [`offset`, `offset + len`) que l'outil d'acquisition n'a pas
    /// eus (zones illisibles ou non acquises), ou au-delà de la fin du flux :
    /// voir `ImageSource::missing`.
    fn missing(&self, offset: u64, len: u64) -> u64 {
        crate::source::past_end(self.len(), offset, len)
    }
    /// Voir `ImageSource::decode_unit`.
    fn decode_unit(&self) -> Option<u64> {
        None
    }
}

pub type StreamRef = Arc<dyn Stream>;

/// Lit exactement `buf.len()` octets, ou échoue.
pub fn read_exact_at(s: &dyn Stream, offset: u64, buf: &mut [u8], what: &str) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = s.read_at(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, trf!("{what} : le flux cible s'arrête à l'octet {}", "{what}: the target stream stops at byte {}", offset + done as u64)));
        }
        done += n;
    }
    Ok(())
}

// ------------------------------------------------------------ symboliques

/// Nature d'un flux symbolique : ce qu'il dit de l'acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymKind {
    /// Octet constant (zéros d'une zone vide, 0xFF…).
    Fill,
    /// Zone que l'outil n'a pas acquise (`aff4:UnknownData`, `aff4:NoData`).
    Unknown,
    /// Zone que l'outil n'a pas pu lire (`aff4:UnreadableData`).
    Unreadable,
}

struct Fill(u8);

impl Stream for Fill {
    fn len(&self) -> u64 {
        u64::MAX
    }
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(self.0);
        Ok(buf.len())
    }
}

/// Motif répété (« UNKNOWN », « UNREADABLEDATA »), qui repart au début de
/// chaque bloc de `period` octets. C'est ce que fait Evimetry, l'implémentation
/// de référence : l'empreinte du disque entier qu'il stocke (`linearBlockHash`,
/// images antérieures au standard) ne se vérifie qu'ainsi sur ses images de
/// référence à zones illisibles ou non acquises. (pyaff4 repart tous les 1 Mio.)
struct Tile {
    seed: &'static [u8],
    period: u64,
}

impl Stream for Tile {
    fn len(&self) -> u64 {
        u64::MAX
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        for (i, b) in buf.iter_mut().enumerate() {
            let p = offset.wrapping_add(i as u64) % self.period;
            *b = self.seed[(p % self.seed.len() as u64) as usize];
        }
        Ok(buf.len())
    }
}

/// Période des motifs par défaut : la taille de bloc habituelle.
pub const TILE_PERIOD: u64 = 32 * 1024;

/// Flux symbolique désigné par `urn`, s'il en est un.
pub fn symbolic(urn: &str) -> Option<(StreamRef, SymKind)> {
    symbolic_with(urn, TILE_PERIOD)
}

/// Comme `symbolic`, les motifs repartant tous les `period` octets (la taille
/// de bloc du flux de données de la carte).
pub fn symbolic_with(urn: &str, period: u64) -> Option<(StreamRef, SymKind)> {
    let period = period.max(1);
    let u = urn.trim();
    let u = if let Some(l) = u.strip_prefix("aff4:").filter(|l| !l.starts_with("//") && !l.starts_with("sha")) { format!("{AFF4}{l}") } else { u.to_string() };
    let local = u.strip_prefix(AFF4).map(|l| (l, false)).or_else(|| u.strip_prefix(LEGACY).map(|l| (l, true)));
    let byte = |hex: &str| (hex.len() == 2).then(|| u8::from_str_radix(hex, 16).ok()).flatten();
    if let Some((l, legacy)) = local {
        return match l {
            "Zero" => Some((Arc::new(Fill(0)), SymKind::Fill)),
            "FF" if legacy => Some((Arc::new(Fill(0xFF)), SymKind::Fill)),
            "UnknownData" => Some((Arc::new(Tile { seed: b"UNKNOWN", period }), SymKind::Unknown)),
            "UnreadableData" => Some((Arc::new(Tile { seed: b"UNREADABLEDATA", period }), SymKind::Unreadable)),
            "NoData" => Some((Arc::new(Fill(0)), SymKind::Unknown)),
            _ => {
                if let Some(b) = l.strip_prefix("SymbolicStream").and_then(byte) {
                    Some((Arc::new(Fill(b)), SymKind::Fill))
                } else if legacy {
                    byte(l).map(|b| (Arc::new(Fill(b)) as StreamRef, SymKind::Fill))
                } else {
                    None
                }
            }
        };
    }
    if let Some(b) = u.strip_prefix("http://afflib.org/2012/SymbolicStream#").and_then(byte) {
        return Some((Arc::new(Fill(b)), SymKind::Fill));
    }
    None
}

// ------------------------------------------------------------ simples

pub struct Empty;

impl Stream for Empty {
    fn len(&self) -> u64 {
        0
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

/// Segment d'un volume lu tel quel (fichier d'un conteneur logique, flux non compressé).
pub struct SegmentStream {
    pub vol: Arc<Volume>,
    pub index: usize,
}

impl Stream for SegmentStream {
    fn len(&self) -> u64 {
        self.vol.segments[self.index].size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.vol.read_at(self.index, offset, buf)
    }
}

/// Plage d'un autre flux (`aff4://x[début:longueur]`, en hexadécimal).
pub struct ByteRange {
    pub inner: StreamRef,
    pub offset: u64,
    pub len: u64,
}

impl Stream for ByteRange {
    fn decode_unit(&self) -> Option<u64> {
        self.inner.decode_unit()
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        read_exact_at(self.inner.as_ref(), self.offset + offset, &mut buf[..want], tr!("plage d'octets", "byte range"))?;
        Ok(want)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = crate::source::inside(self.len, offset, len);
        let within = if n > 0 { self.inner.missing(self.offset + offset, n) } else { 0 };
        within + crate::source::past_end(self.len, offset, len)
    }
}

/// `aff4://x[1f00:200]` → (`aff4://x`, 0x1f00, 0x200).
pub fn byte_range(urn: &str) -> Option<(&str, u64, u64)> {
    let inner = urn.strip_suffix(']')?;
    let (target, pair) = inner.rsplit_once('[')?;
    let (o, l) = pair.split_once(':')?;
    Some((target, u64::from_str_radix(o, 16).ok()?, u64::from_str_radix(l, 16).ok()?))
}

// ------------------------------------------------------------ cache

struct Lru<V> {
    map: HashMap<u64, (V, u64)>,
    order: BTreeMap<u64, u64>,
    tick: u64,
    cap: usize,
}

impl<V: Clone> Lru<V> {
    fn new(cap: usize) -> Lru<V> {
        Lru { map: HashMap::new(), order: BTreeMap::new(), tick: 0, cap: cap.max(1) }
    }
    fn get(&mut self, k: u64) -> Option<V> {
        self.tick += 1;
        let tick = self.tick;
        let (v, t) = self.map.get_mut(&k)?;
        self.order.remove(t);
        *t = tick;
        self.order.insert(tick, k);
        Some(v.clone())
    }
    fn put(&mut self, k: u64, v: V) {
        self.tick += 1;
        if let Some((_, t)) = self.map.remove(&k) {
            self.order.remove(&t);
        }
        while self.map.len() >= self.cap {
            let Some((&t, &old)) = self.order.iter().next() else { break };
            self.order.remove(&t);
            self.map.remove(&old);
        }
        self.map.insert(k, (v, self.tick));
        self.order.insert(self.tick, k);
    }
}

// ------------------------------------------------------------ image

/// Index d'un segment de blocs : position et longueur stockée de chaque bloc.
struct Bevy {
    data: usize,
    entries: Vec<(u64, u64)>,
}

pub struct ImageStream {
    pub urn: String,
    /// Préfixes des noms de segments : « <urn>/ », puis, pour Magnet AXIOM,
    /// « <volume>/<chemin d'origine>\\ ».
    bases: Vec<String>,
    pub vol: Arc<Volume>,
    pub size: u64,
    pub chunk_size: u64,
    pub chunks_per_segment: u64,
    pub codec: Codec,
    /// Flux chiffré (AES-XTS, unités de 512 octets numérotées par bloc).
    xts: Option<Xts128>,
    bevies: Mutex<Lru<Arc<Bevy>>>,
    chunks: Mutex<Lru<Arc<Vec<u8>>>>,
}

/// Plafond des tailles de bloc acceptées : au-delà, la géométrie est jugée
/// incohérente (structure falsifiée) plutôt que d'allouer sans fin.
const CHUNK_MAX: u64 = 64 << 20;
/// Mémoire consacrée aux blocs décompressés en cache, par flux.
const CHUNK_CACHE_BYTES: u64 = 64 << 20;

impl ImageStream {
    pub fn new(urn: &str, vol: Arc<Volume>, size: u64, chunk_size: u64, chunks_per_segment: u64, codec: Codec, xts: Option<Xts128>) -> Result<ImageStream, String> {
        ImageStream::with_bases(urn, vec![format!("{urn}/")], vol, size, chunk_size, chunks_per_segment, codec, xts)
    }

    /// Comme `new`, avec d'autres préfixes de noms de segments à essayer.
    #[allow(clippy::too_many_arguments)]
    pub fn with_bases(urn: &str, bases: Vec<String>, vol: Arc<Volume>, size: u64, chunk_size: u64, chunks_per_segment: u64, codec: Codec, xts: Option<Xts128>) -> Result<ImageStream, String> {
        if chunk_size == 0 || chunk_size > CHUNK_MAX {
            return Err(trf!("flux {urn} : taille de bloc incohérente ({chunk_size})", "stream {urn}: inconsistent chunk size ({chunk_size})"));
        }
        if chunks_per_segment == 0 || chunks_per_segment > 1 << 24 {
            return Err(trf!("flux {urn} : nombre de blocs par segment incohérent ({chunks_per_segment})", "stream {urn}: inconsistent number of chunks per segment ({chunks_per_segment})"));
        }
        if xts.is_some() && chunk_size != 512 {
            return Err(trf!("flux chiffré {urn} : blocs de {chunk_size} octets, seuls ceux de 512 octets sont pris en charge", "encrypted stream {urn}: chunks of {chunk_size} bytes, only 512-byte ones are supported"));
        }
        let cap = (CHUNK_CACHE_BYTES / chunk_size).clamp(16, 4096) as usize;
        Ok(ImageStream {
            urn: urn.to_string(),
            bases,
            vol,
            size,
            chunk_size,
            chunks_per_segment,
            codec,
            xts,
            bevies: Mutex::new(Lru::new(256)),
            chunks: Mutex::new(Lru::new(cap)),
        })
    }

    pub fn chunk_count(&self) -> u64 {
        self.size.div_ceil(self.chunk_size)
    }

    pub fn bevy_count(&self) -> u64 {
        self.chunk_count().div_ceil(self.chunks_per_segment)
    }

    /// Nom du segment de données n° `b` : le premier préfixe qui le porte.
    pub fn bevy_name(&self, b: u64) -> String {
        let names: Vec<String> = self.bases.iter().map(|p| format!("{p}{b:08}")).collect();
        names.iter().find(|n| self.vol.find(n).is_some() || self.vol.find(&format!("{n}.index")).is_some()).cloned().unwrap_or_else(|| names[0].clone())
    }

    /// Segment d'index d'un segment de blocs, tel qu'il est stocké.
    pub fn index_segment(&self, b: u64) -> io::Result<(Vec<u8>, bool)> {
        let base = self.bevy_name(b);
        if let Some(i) = self.vol.find(&format!("{base}.index")) {
            return Ok((self.vol.read_all(i, META_MAX)?, false));
        }
        if let Some(i) = self.vol.find(&format!("{base}/index")) {
            return Ok((self.vol.read_all(i, META_MAX)?, true));
        }
        Err(io::Error::other(trf!("flux {} : index du segment {b} introuvable dans {}", "stream {}: index of segment {b} not found in {}", self.urn, self.vol.path.display())))
    }

    /// Segment d'empreintes par bloc (`00000000.blockHash.md5`), s'il existe.
    pub fn block_hash_segment(&self, b: u64, short: &str) -> io::Result<Option<Vec<u8>>> {
        let base = self.bevy_name(b);
        for name in [format!("{base}.blockHash.{short}"), format!("{base}/blockHash.{short}")] {
            if let Some(i) = self.vol.find(&name) {
                return Ok(Some(self.vol.read_all(i, META_MAX)?));
            }
        }
        Ok(None)
    }

    fn bevy(&self, b: u64) -> io::Result<Arc<Bevy>> {
        if let Some(x) = self.bevies.lock().unwrap_or_else(|e| e.into_inner()).get(b) {
            return Ok(x);
        }
        let name = self.bevy_name(b);
        let data = self.vol.find(&name).ok_or_else(|| io::Error::other(trf!("flux {} : segment de données {b} introuvable dans {}", "stream {}: data segment {b} not found in {}", self.urn, self.vol.path.display())))?;
        let data_len = self.vol.segments[data].size;
        let (raw, legacy) = self.index_segment(b)?;
        let entries: Vec<(u64, u64)> = if !legacy {
            raw.chunks_exact(12).map(|e| (u64::from_le_bytes(e[..8].try_into().unwrap_or([0; 8])), u32::from_le_bytes(e[8..12].try_into().unwrap_or([0; 4])) as u64)).collect()
        } else {
            // Ancien index : une position par bloc. Evimetry (premier nombre non
            // nul) y écrit la fin de chaque bloc ; l'ancien c-aff4, le début.
            let offs: Vec<u64> = raw.chunks_exact(4).map(|e| u32::from_le_bytes(e.try_into().unwrap_or([0; 4])) as u64).collect();
            let mut out = Vec::with_capacity(offs.len());
            if offs.first().is_some_and(|&o| o != 0) {
                let mut start = 0;
                for &end in &offs {
                    out.push((start, end.saturating_sub(start)));
                    start = end;
                }
            } else {
                for (k, &start) in offs.iter().enumerate() {
                    let end = offs.get(k + 1).copied().unwrap_or(data_len);
                    out.push((start, end.saturating_sub(start)));
                }
            }
            out
        };
        let bevy = Arc::new(Bevy { data, entries });
        self.bevies.lock().unwrap_or_else(|e| e.into_inner()).put(b, bevy.clone());
        Ok(bevy)
    }

    /// Octets que le bloc `c` doit fournir.
    fn needed(&self, c: u64) -> usize {
        (self.size - c * self.chunk_size).min(self.chunk_size) as usize
    }

    fn decode(&self, c: u64, mut raw: Vec<u8>) -> io::Result<Vec<u8>> {
        let needed = self.needed(c);
        if let Some(x) = &self.xts {
            if raw.len() != self.chunk_size as usize {
                return Err(io::Error::other(trf!("flux chiffré {} : bloc {c} de {} octets au lieu de {}", "encrypted stream {}: chunk {c} of {} bytes instead of {}", self.urn, raw.len(), self.chunk_size)));
            }
            x.decrypt(&mut raw, c);
        }
        let mut out = match codec::decode(self.codec, &raw, self.chunk_size as usize, needed) {
            Ok(o) => o,
            // c-aff4 range tel quel un dernier bloc partiel que la compression
            // ne réduit pas, sans le compléter : sa longueur est alors exactement
            // ce qui reste du flux.
            Err(_) if c + 1 == self.chunk_count() && raw.len() == needed && needed < self.chunk_size as usize => raw,
            Err(e) => return Err(io::Error::other(trf!("flux {} : bloc {c} : {e}", "stream {}: block {c}: {e}", self.urn))),
        };
        out.truncate(needed);
        Ok(out)
    }

    /// Blocs `first..first + count`, décompressés (au plus la taille du flux).
    pub fn chunks(&self, first: u64, count: u64) -> io::Result<Vec<Arc<Vec<u8>>>> {
        let last = (first + count).min(self.chunk_count());
        let mut out: Vec<Option<Arc<Vec<u8>>>> = Vec::with_capacity((last - first) as usize);
        let mut missing = Vec::new();
        {
            let mut cache = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
            for c in first..last {
                let hit = cache.get(c);
                if hit.is_none() {
                    missing.push(c);
                }
                out.push(hit);
            }
        }
        if !missing.is_empty() {
            let decoded = self.load(&missing)?;
            let mut cache = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
            for (c, d) in missing.into_iter().zip(decoded) {
                cache.put(c, d.clone());
                out[(c - first) as usize] = Some(d);
            }
        }
        Ok(out.into_iter().map(|x| x.expect("bloc chargé")).collect())
    }

    /// Lit et décompresse des blocs absents du cache : une seule lecture par
    /// suite de blocs contigus d'un même segment, décompression en parallèle.
    fn load(&self, ids: &[u64]) -> io::Result<Vec<Arc<Vec<u8>>>> {
        let mut raws: Vec<(u64, Vec<u8>)> = Vec::with_capacity(ids.len());
        let mut k = 0;
        while k < ids.len() {
            let b = ids[k] / self.chunks_per_segment;
            let mut j = k;
            while j < ids.len() && ids[j] / self.chunks_per_segment == b {
                j += 1;
            }
            let bevy = self.bevy(b)?;
            let data_len = self.vol.segments[bevy.data].size;
            let mut spans = Vec::with_capacity(j - k);
            for &c in &ids[k..j] {
                let local = (c % self.chunks_per_segment) as usize;
                let &(off, len) = bevy.entries.get(local).ok_or_else(|| io::Error::other(trf!("flux {} : l'index du segment {b} ne décrit pas le bloc {c}", "stream {}: the index of segment {b} does not describe chunk {c}", self.urn)))?;
                if len == 0 || len > self.chunk_size.max(1) * 2 + 64 || off.checked_add(len).is_none_or(|e| e > data_len) {
                    return Err(io::Error::other(trf!("flux {} : bloc {c} décrit hors de son segment (position {off}, longueur {len})", "stream {}: chunk {c} described outside its segment (position {off}, length {len})", self.urn)));
                }
                spans.push((c, off, len));
            }
            let lo = spans.iter().map(|s| s.1).min().unwrap_or(0);
            let hi = spans.iter().map(|s| s.1 + s.2).max().unwrap_or(0);
            let total: u64 = spans.iter().map(|s| s.2).sum();
            if spans.len() > 1 && hi - lo <= total * 2 + (1 << 16) {
                let mut big = vec![0u8; (hi - lo) as usize];
                self.read_segment(bevy.data, lo, &mut big)?;
                for (c, off, len) in spans {
                    raws.push((c, big[(off - lo) as usize..(off - lo + len) as usize].to_vec()));
                }
            } else {
                for (c, off, len) in spans {
                    let mut v = vec![0u8; len as usize];
                    self.read_segment(bevy.data, off, &mut v)?;
                    raws.push((c, v));
                }
            }
            k = j;
        }
        // Fils de décompression : le réglage « fils par traitement » (Réglages > Ressources).
        let threads = crate::limits::threads();
        let parallel = raws.len() >= 4 && threads > 1 && !(self.codec == Codec::Stored && self.xts.is_none());
        let decoded: Vec<io::Result<Vec<u8>>> = if parallel {
            let per = raws.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = raws.chunks(per).map(|part| s.spawn(move || part.iter().map(|(c, r)| self.decode(*c, r.clone())).collect::<Vec<_>>())).collect();
                handles.into_iter().flat_map(|h| h.join().unwrap_or_else(|_| vec![Err(io::Error::other(tr!("décompression interrompue : structure incohérente", "decompression interrupted: inconsistent structure")))])).collect()
            })
        } else {
            raws.into_iter().map(|(c, r)| self.decode(c, r)).collect()
        };
        decoded.into_iter().map(|r| r.map(Arc::new)).collect()
    }

    fn read_segment(&self, data: usize, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let n = self.vol.read_at(data, offset + done as u64, &mut buf[done..])?;
            if n == 0 {
                return Err(io::Error::other(trf!("flux {} : segment de données tronqué", "stream {}: truncated data segment", self.urn)));
            }
            done += n;
        }
        Ok(())
    }
}

impl Stream for ImageStream {
    fn decode_unit(&self) -> Option<u64> {
        (self.codec != Codec::Stored || self.xts.is_some()).then_some(self.chunk_size)
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let end = self.size.min(offset + buf.len() as u64);
        let first = offset / self.chunk_size;
        let last = (end - 1) / self.chunk_size;
        // Par paquets : un grand tampon ne remplit pas le cache d'un coup.
        let mut pos = offset;
        let mut c = first;
        while c <= last {
            let n = (last - c + 1).min(256);
            for chunk in self.chunks(c, n)? {
                let start = c * self.chunk_size;
                let within = (pos - start) as usize;
                let take = (chunk.len() - within).min((end - pos) as usize);
                let at = (pos - offset) as usize;
                buf[at..at + take].copy_from_slice(&chunk[within..within + take]);
                pos += take as u64;
                c += 1;
            }
        }
        Ok((end - offset) as usize)
    }
}

// ------------------------------------------------------------ carte

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub map_offset: u64,
    pub length: u64,
    pub target_offset: u64,
    pub target: u32,
}

impl Range {
    fn end(&self) -> u64 {
        self.map_offset + self.length
    }
}

/// Entrées de carte (28 octets : position, longueur, position dans la
/// cible, n° de cible ; l'ancien c-aff4 inverse les deux du milieu).
pub fn parse_ranges(data: &[u8], swapped: bool) -> Vec<Range> {
    data.chunks_exact(28)
        .map(|e| {
            let q = |o: usize| u64::from_le_bytes(e[o..o + 8].try_into().unwrap_or([0; 8]));
            let (a, b, c) = (q(0), q(8), q(16));
            let t = u32::from_le_bytes(e[24..28].try_into().unwrap_or([0; 4]));
            if swapped {
                Range { map_offset: a, length: c, target_offset: b, target: t }
            } else {
                Range { map_offset: a, length: b, target_offset: c, target: t }
            }
        })
        .filter(|r| r.length > 0 && r.map_offset.checked_add(r.length).is_some() && r.target_offset.checked_add(r.length).is_some())
        .collect()
}

/// Entrées triées, sans chevauchement (la dernière écrite l'emporte, comme
/// à l'écriture d'une carte), les voisines contiguës fusionnées.
pub fn normalize(ranges: Vec<Range>) -> Vec<Range> {
    let sorted = ranges.windows(2).all(|w| w[0].end() <= w[1].map_offset);
    let mut out = if sorted {
        ranges
    } else {
        let mut map: BTreeMap<u64, Range> = BTreeMap::new();
        for r in ranges {
            let over: Vec<u64> = map.range(..r.end()).rev().take_while(|(_, e)| e.end() > r.map_offset).map(|(&k, _)| k).collect();
            for k in over {
                let e = map.remove(&k).expect("clé lue juste avant");
                if e.map_offset < r.map_offset {
                    map.insert(e.map_offset, Range { length: r.map_offset - e.map_offset, ..e });
                }
                if e.end() > r.end() {
                    let cut = r.end() - e.map_offset;
                    map.insert(r.end(), Range { map_offset: r.end(), length: e.end() - r.end(), target_offset: e.target_offset + cut, target: e.target });
                }
            }
            map.insert(r.map_offset, r);
        }
        map.into_values().collect()
    };
    let mut merged: Vec<Range> = Vec::with_capacity(out.len());
    for r in out.drain(..) {
        if let Some(p) = merged.last_mut() {
            if p.end() == r.map_offset && p.target == r.target && p.target_offset + p.length == r.target_offset {
                p.length += r.length;
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Lignes de l'index d'une carte : une URN de cible par ligne, n° de ligne
/// conservé (une ligne vide au milieu compte).
pub fn parse_idx(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut lines: Vec<String> = text.split('\n').map(|l| l.trim().to_string()).collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines
}

/// Zone du disque virtuel : (début, longueur, nature).
pub type Region = (u64, u64, SymKind);

pub struct MapStream {
    pub urn: String,
    pub size: u64,
    pub ranges: Vec<Range>,
    pub targets: Vec<Option<StreamRef>>,
    pub target_urns: Vec<String>,
    /// Nature symbolique de chaque cible, s'il y a lieu.
    pub target_kinds: Vec<Option<SymKind>>,
    pub gap: StreamRef,
    pub gap_kind: Option<SymKind>,
    /// Ce que l'examinateur doit savoir de la lecture de cette carte (ordre des champs corrigé…).
    pub note: Option<String>,
}

impl MapStream {
    /// Zones du disque virtuel qui ne sont pas des données acquises :
    /// (début, longueur, nature), dans l'ordre.
    pub fn special_regions(&self) -> Vec<Region> {
        let mut out = Vec::new();
        let mut pos = 0u64;
        let push = |a: u64, l: u64, k: SymKind, out: &mut Vec<(u64, u64, SymKind)>| {
            if l == 0 || k == SymKind::Fill {
                return;
            }
            if let Some(last) = out.last_mut() {
                if last.0 + last.1 == a && last.2 == k {
                    last.1 += l;
                    return;
                }
            }
            out.push((a, l, k));
        };
        for r in &self.ranges {
            if r.map_offset >= self.size {
                break;
            }
            if r.map_offset > pos {
                if let Some(k) = self.gap_kind {
                    push(pos, r.map_offset - pos, k, &mut out);
                }
            }
            if let Some(Some(k)) = self.target_kinds.get(r.target as usize) {
                push(r.map_offset, r.length.min(self.size - r.map_offset), *k, &mut out);
            }
            pos = r.end();
        }
        if pos < self.size {
            if let Some(k) = self.gap_kind {
                push(pos, self.size - pos, k, &mut out);
            }
        }
        out
    }
}

impl Stream for MapStream {
    fn decode_unit(&self) -> Option<u64> {
        self.targets.iter().flatten().filter_map(|t| t.decode_unit()).max()
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let end = self.size.min(offset + buf.len() as u64);
        let mut pos = offset;
        while pos < end {
            let idx = self.ranges.partition_point(|r| r.map_offset <= pos);
            let at = (pos - offset) as usize;
            if idx > 0 && pos < self.ranges[idx - 1].end() {
                let r = self.ranges[idx - 1];
                let n = (end.min(r.end()) - pos) as usize;
                let target = self.targets.get(r.target as usize).and_then(Option::as_ref).ok_or_else(|| io::Error::other(trf!("carte {} : cible n° {} absente", "map {}: target no. {} missing", self.urn, r.target)))?;
                let what = trf!("carte {} → {}", "map {} → {}", self.urn, self.target_urns.get(r.target as usize).map_or("?", String::as_str));
                read_exact_at(target.as_ref(), r.target_offset + (pos - r.map_offset), &mut buf[at..at + n], &what)?;
                // Zone illisible ou non acquise : le motif du standard tient lieu de donnée.
                if matches!(self.target_kinds.get(r.target as usize), Some(Some(k)) if *k != SymKind::Fill) {
                    crate::source::note_unacquired(n as u64);
                }
                pos += n as u64;
            } else {
                let next = self.ranges.get(idx).map_or(self.size, |r| r.map_offset);
                let n = (end.min(next) - pos) as usize;
                read_exact_at(self.gap.as_ref(), pos, &mut buf[at..at + n], tr!("zone sans correspondance", "area without correspondence"))?;
                if self.gap_kind.is_some_and(|k| k != SymKind::Fill) {
                    crate::source::note_unacquired(n as u64);
                }
                pos += n as u64;
            }
        }
        Ok((end - offset) as usize)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let end = offset + crate::source::inside(self.size, offset, len);
        let mut total = crate::source::past_end(self.size, offset, len);
        let mut pos = offset;
        while pos < end {
            let idx = self.ranges.partition_point(|r| r.map_offset <= pos);
            if idx > 0 && pos < self.ranges[idx - 1].end() {
                let r = self.ranges[idx - 1];
                let n = end.min(r.end()) - pos;
                total += match (self.target_kinds.get(r.target as usize), self.targets.get(r.target as usize)) {
                    (Some(Some(k)), _) if *k != SymKind::Fill => n,
                    (Some(Some(_)), _) => 0,
                    (_, Some(Some(t))) => t.missing(r.target_offset + (pos - r.map_offset), n),
                    // Cible absente : la lecture échoue, rien ne se lit.
                    _ => n,
                };
                pos += n;
            } else {
                let next = self.ranges.get(idx).map_or(self.size, |r| r.map_offset);
                let n = end.min(next) - pos;
                if self.gap_kind.is_some_and(|k| k != SymKind::Fill) {
                    total += n;
                }
                pos += n;
            }
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(m: u64, l: u64, t: u64, id: u32) -> Range {
        Range { map_offset: m, length: l, target_offset: t, target: id }
    }

    #[test]
    fn carte_normalisee() {
        // Contiguës et dans le même ordre : fusionnées.
        assert_eq!(normalize(vec![r(0, 10, 0, 0), r(10, 5, 10, 0), r(20, 5, 0, 1)]), vec![r(0, 15, 0, 0), r(20, 5, 0, 1)]);
        // Chevauchement : la dernière l'emporte, la précédente est découpée.
        assert_eq!(normalize(vec![r(0, 100, 0, 0), r(40, 20, 7, 1)]), vec![r(0, 40, 0, 0), r(40, 20, 7, 1), r(60, 40, 60, 0)]);
    }

    #[test]
    fn index_de_carte_et_ordre_inverse() {
        assert_eq!(parse_idx(b"aff4://a\r\nhttp://aff4.org/Schema#Zero\r\n\r\n"), vec!["aff4://a", "http://aff4.org/Schema#Zero"]);
        let mut e = Vec::new();
        for v in [5u64, 7, 9] {
            e.extend_from_slice(&v.to_le_bytes());
        }
        e.extend_from_slice(&2u32.to_le_bytes());
        assert_eq!(parse_ranges(&e, false), vec![r(5, 7, 9, 2)]);
        assert_eq!(parse_ranges(&e, true), vec![r(5, 9, 7, 2)]);
    }

    #[test]
    fn flux_symboliques() {
        let (s, k) = symbolic("http://aff4.org/Schema#UnreadableData").unwrap();
        assert_eq!(k, SymKind::Unreadable);
        let mut b = [0u8; 16];
        s.read_at(0, &mut b).unwrap();
        assert_eq!(&b[..14], b"UNREADABLEDATA");
        // Le motif repart au début de chaque bloc de 32 Kio (32768 n'est pas un
        // multiple de 14 : 32766 = 14 × 2340 + 6, d'où « AB » puis « UN »).
        s.read_at(32768 - 2, &mut b[..4]).unwrap();
        assert_eq!(&b[..4], b"ABUN");
        let (t, _) = symbolic_with("http://aff4.org/Schema#UnknownData", 8).unwrap();
        // Période 8, motif de 7 : positions 5, 6, 7 puis 0, 1, 2 du bloc suivant.
        t.read_at(5, &mut b[..6]).unwrap();
        assert_eq!(&b[..6], b"WNUUNK");
        assert_eq!(symbolic("http://afflib.org/2009/aff4#FF").unwrap().1, SymKind::Fill);
        let (f, _) = symbolic("http://afflib.org/2012/SymbolicStream#61").unwrap();
        f.read_at(9, &mut b[..2]).unwrap();
        assert_eq!(&b[..2], b"aa");
        assert!(symbolic("http://aff4.org/Schema#Autre").is_none());
        assert!(symbolic("aff4://c215").is_none());
        assert_eq!(byte_range("aff4://x[1f:20]"), Some(("aff4://x", 0x1f, 0x20)));
    }
}

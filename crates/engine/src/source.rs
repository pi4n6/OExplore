//! Couche « image » : tout support de preuve est vu comme une suite d'octets
//! en lecture seule, adressable aléatoirement. Rien, dans ce module ni au-dessus,
//! n'ouvre un fichier en écriture. Les disques et volumes du poste, lus en
//! direct, sont une source comme une autre : voir `device`.

use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::catalog::{fmt_size, Volume};

pub trait ImageSource: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Lit au plus `buf.len()` octets à `offset`. Retourne 0 en fin de support.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    /// Secteurs illisibles rencontrés jusqu'ici et remplacés par des zéros.
    /// Ne concerne que la lecture directe d'un périphérique.
    fn read_errors(&self) -> u64 {
        0
    }
    /// Numéros (LBA) des secteurs illisibles rencontrés jusqu'ici, dans l'ordre
    /// où ils ont été rencontrés (au plus `BAD_SECTORS_MAX`).
    fn bad_sectors(&self) -> Vec<u64> {
        Vec::new()
    }
    /// Octets de [`offset`, `offset + len`) dont on sait, sans lire les
    /// données, qu'une lecture les rendrait en octets de remplacement (voir
    /// `note_filled`) : au-delà de la fin du support, hors de ce que contient
    /// un fichier hôte, zones que l'outil d'acquisition n'a pas eues, secteurs
    /// illisibles et blocs abîmés déjà rencontrés. Par défaut, ce qui dépasse
    /// la fin du support ; une couche qui en sait plus le dit.
    fn missing(&self, offset: u64, len: u64) -> u64 {
        past_end(self.len(), offset, len)
    }
    /// Taille des morceaux que cette source décode d'un coup (décompression,
    /// sommes de contrôle, déchiffrement), si plusieurs fils peuvent en décoder
    /// en même temps et y gagner. `None`, par défaut : les données sont lues
    /// telles quelles, ou un seul fil à la fois peut lire ; mieux vaut alors une
    /// lecture à la fois, dans l'ordre (un disque mécanique n'a qu'un bras).
    fn decode_unit(&self) -> Option<u64> {
        None
    }
}

/// Octets de [`offset`, `offset + len`) situés au-delà de `size`.
pub fn past_end(size: u64, offset: u64, len: u64) -> u64 {
    offset.saturating_add(len).saturating_sub(size.max(offset))
}

/// Part de [`offset`, `offset + len`) qui tient dans un support de `size`
/// octets : sa longueur (0 si `offset` est au-delà).
pub fn inside(size: u64, offset: u64, len: u64) -> u64 {
    len.min(size.saturating_sub(offset))
}

/// Au-delà, les secteurs illisibles sont comptés mais plus listés.
pub const BAD_SECTORS_MAX: usize = 100_000;

pub type Source = Arc<dyn ImageSource>;

/// Remplit `buf` autant que possible ; retourne le nombre d'octets réellement lus.
pub fn read_full(src: &dyn ImageSource, mut offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.read_at(offset, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
        offset += n as u64;
    }
    Ok(done)
}

// ----------------------------------------------------- octets de remplacement

thread_local! {
    /// Octets de remplacement rendus par les lectures faites sur ce fil (voir `note_filled`).
    static FILLED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Parmi eux, ceux que l'image porte elle-même (voir `note_unacquired`).
    static UNACQUIRED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Comme `note_filled`, pour un remplissage que l'image porte elle-même parce
/// que l'outil d'acquisition n'a pas eu la donnée (secteurs illisibles à
/// l'acquisition d'une E01, zones non acquises d'un AFF4). Le contenu d'un
/// fichier qui en contient n'est pas celui d'origine ; l'image, elle, est
/// intacte : son empreinte se compare à celle qu'elle stocke, calculée sur ce
/// même remplissage (voir `hash::hash_source`).
pub fn note_unacquired(n: u64) {
    if n > 0 {
        note_filled(n);
        UNACQUIRED.with(|c| c.set(c.get().saturating_add(n)));
    }
}

/// Comme `count_filled`, en rendant aussi, parmi ces octets, ceux que l'image
/// porte elle-même (`note_unacquired`).
pub fn count_filled_split<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let before = UNACQUIRED.with(|c| c.get());
    let (out, filled) = count_filled(f);
    (out, filled, UNACQUIRED.with(|c| c.get()).saturating_sub(before))
}

/// Signale que la lecture en cours rend `n` octets de remplacement : un contenu
/// mis à la place de données qui existent mais n'ont pas pu être lues
/// (secteur illisible, fichier hôte plus court qu'annoncé, bloc compressé
/// abîmé, zone non acquise, emplacement perdu avec les métadonnées). Une zone
/// creuse ou non allouée, que le format lui-même déclare nulle, n'en est pas.
///
/// Le compte est tenu par fil d'exécution : une lecture descend toutes les
/// couches (fichier, volume, disque virtuel, périphérique) sur le fil de
/// l'appelant, qui le relève par `count_filled` ; les couches intermédiaires
/// n'ont rien à transmettre. Une couche qui garde en cache des octets de
/// remplacement doit les signaler chaque fois qu'elle les rend.
pub fn note_filled(n: u64) {
    if n > 0 {
        FILLED.with(|c| c.set(c.get().saturating_add(n)));
    }
}

/// Exécute `f` et rend, avec son résultat, le nombre d'octets de remplacement
/// que ses lectures ont rendus.
pub fn count_filled<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = FILLED.with(|c| c.get());
    let out = f();
    (out, FILLED.with(|c| c.get()).saturating_sub(before))
}

/// Comme `count_filled`, mais les octets de remplacement rendus par `f` ne
/// sont pas transmis à l'appelant : c'est à lui de dire ce qu'ils deviennent
/// (un contenu décompressé d'un flux incomplet, par exemple).
pub(crate) fn take_filled<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = FILLED.with(|c| c.get());
    let out = f();
    let filled = FILLED.with(|c| c.replace(before)).saturating_sub(before);
    (out, filled)
}

/// Remplit tout `buf` depuis `offset` : ce que la source ne fournit pas (fin
/// du support atteinte avant) est remplacé par des zéros, signalés comme
/// octets de remplacement.
pub fn read_or_fill(src: &dyn ImageSource, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let got = read_full(src, offset, buf)?;
    if got < buf.len() {
        buf[got..].fill(0);
        note_filled((buf.len() - got) as u64);
    }
    Ok(())
}

/// Plages d'octets de remplacement connues d'avance (secteurs que l'outil
/// d'acquisition n'a pas pu lire, zones non acquises), triées et disjointes.
#[derive(Clone, Debug, Default)]
pub struct Replaced(Vec<(u64, u64)>);

impl Replaced {
    /// Plages (début, longueur) en octets, dans n'importe quel ordre.
    pub fn new(mut ranges: Vec<(u64, u64)>) -> Replaced {
        ranges.retain(|r| r.1 > 0);
        ranges.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (a, l) in ranges {
            match out.last_mut() {
                Some(last) if a <= last.0.saturating_add(last.1) => last.1 = last.1.max(a.saturating_add(l) - last.0),
                _ => out.push((a, l)),
            }
        }
        Replaced(out)
    }

    /// Octets de [`offset`, `offset + len`) qui tombent dans une plage.
    pub fn overlap(&self, offset: u64, len: u64) -> u64 {
        let end = offset.saturating_add(len);
        let first = self.0.partition_point(|r| r.0.saturating_add(r.1) <= offset);
        self.0[first..].iter().take_while(|r| r.0 < end).map(|r| end.min(r.0.saturating_add(r.1)) - offset.max(r.0)).sum()
    }
}

/// Octets déjà en mémoire, vus comme une source (document lu en entier pour
/// l'aperçu, tests).
pub struct MemSource(pub Arc<[u8]>);

impl ImageSource for MemSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Some(rest) = usize::try_from(offset).ok().and_then(|o| self.0.get(o..)) else { return Ok(0) };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
}

/// Lit un fichier à une position donnée, sans curseur partagé : plusieurs fils
/// lisent le même fichier en même temps sans s'attendre (et l'interface n'attend
/// pas derrière un traitement). `pread` sous Unix, `ReadFile` à une position
/// donnée sous Windows.
pub fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Ailleurs : position et lecture d'un seul tenant, un fil à la fois.
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = file;
        f.seek(SeekFrom::Start(offset))?;
        f.read(buf)
    }
}

/// Lit `len` octets ; le tampon est tronqué si la fin du support est atteinte.
/// La longueur demandée est d'abord ramenée à ce que le support contient : une
/// taille lue dans une structure piégée ne peut pas provoquer d'allocation
/// démesurée. Une grosse lecture doit aussi tenir sous la mémoire maximale
/// réglée (`limits::reserve`).
pub fn read_vec(src: &dyn ImageSource, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let avail = usize::try_from(src.len().saturating_sub(offset)).unwrap_or(usize::MAX);
    crate::limits::reserve(len.min(avail) as u64)?;
    let mut v = vec![0u8; len.min(avail)];
    let n = read_full(src, offset, &mut v)?;
    v.truncate(n);
    Ok(v)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Raw,
    Ewf,
    Aff4,
    /// Conteneur AFF4 de fichiers logiques (AFF4-L), éventuellement chiffré :
    /// pas d'image de disque, des fichiers acquis un par un.
    Aff4Logical,
    /// Pas une image : un disque ou un volume du poste, lu en direct.
    Device,
    /// Pas une image : un dossier lu fichier par fichier à travers le système (`logical`).
    Logical,
    /// Disque virtuel (VHD, VHDX, VMDK, QCOW2), lu comme le verrait la machine virtuelle.
    Vhd,
    Vhdx,
    Vmdk,
    Qcow2,
    /// Disque virtuel VirtualBox (dynamique ou fixe).
    Vdi,
    /// Image disque Apple compressée (UDIF).
    Dmg,
}

impl ImageFormat {
    pub fn label(self) -> &'static str {
        match self {
            ImageFormat::Raw => tr!("dd / brut", "dd / raw"),
            ImageFormat::Ewf => "E01 (Expert Witness)",
            ImageFormat::Aff4 => "AFF4",
            ImageFormat::Aff4Logical => tr!("AFF4-L (fichiers logiques)", "AFF4-L (logical files)"),
            ImageFormat::Device => tr!("périphérique en lecture directe", "device read directly"),
            ImageFormat::Logical => tr!("dossier en mode logique", "folder in logical mode"),
            ImageFormat::Vhd => tr!("disque virtuel VHD", "VHD virtual disk"),
            ImageFormat::Vhdx => tr!("disque virtuel VHDX", "VHDX virtual disk"),
            ImageFormat::Vmdk => tr!("disque virtuel VMDK", "VMDK virtual disk"),
            ImageFormat::Qcow2 => tr!("disque virtuel QCOW2", "QCOW2 virtual disk"),
            ImageFormat::Vdi => tr!("disque virtuel VDI (VirtualBox)", "VDI virtual disk (VirtualBox)"),
            ImageFormat::Dmg => tr!("image disque Apple (DMG)", "Apple disk image (DMG)"),
        }
    }
}

// ---------------------------------------------------------------- dd / brut

/// Image brute, éventuellement découpée en segments `.001`, `.002`, … (ou
/// `.aa`, `.ab`, … comme le fait `split`).
pub struct RawSource {
    segs: Vec<(u64, u64, File)>, // (début, longueur, fichier), lus à une position donnée
    len: u64,
}

/// Résultat de l'ouverture d'une image brute : la source, ses segments, et ce
/// qu'il faut signaler (série ouverte en cours de route, segment manquant).
pub struct RawOpened {
    pub source: RawSource,
    pub paths: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Suffixe de segment : numérique sur trois chiffres (`001`), ou deux lettres
/// minuscules (`aa`). Rend le rang du segment et sa forme.
pub(crate) fn segment_rank(ext: &str) -> Option<(u32, bool)> {
    if ext.len() == 3 && ext.bytes().all(|c| c.is_ascii_digit()) {
        return ext.parse().ok().map(|n| (n, true));
    }
    let b = ext.as_bytes();
    if b.len() == 2 && b.iter().all(|c| c.is_ascii_lowercase()) {
        return Some(((b[0] - b'a') as u32 * 26 + (b[1] - b'a') as u32, false));
    }
    None
}

pub(crate) fn segment_ext(rank: u32, numeric: bool) -> Option<String> {
    if numeric {
        (rank <= 999).then(|| format!("{rank:03}"))
    } else {
        (rank < 26 * 26).then(|| format!("{}{}", (b'a' + (rank / 26) as u8) as char, (b'a' + (rank % 26) as u8) as char))
    }
}

/// Conteneur d'image ou de fichiers qu'OExplore reconnaît sans savoir le lire :
/// son nom, et ce qu'il faut en faire. Seules des signatures longues comptent :
/// une vraie image brute ne doit jamais être refusée.
fn unreadable_container(path: &Path) -> Option<(&'static str, &'static str)> {
    let mut head = [0u8; 16];
    let n = read_full(&RawSource::single(path).ok()?, 0, &mut head).ok()?;
    let h = &head[..n];
    let ftk = tr!("L'ouvrir dans FTK Imager, en exporter les fichiers, puis lire le dossier obtenu en mode logique.", "Open it in FTK Imager, export its files, then read the resulting folder in logical mode.");
    if h.starts_with(b"LVF\x09\x0D\x0A\xFF\x00") || h.starts_with(b"LEF2\x0D\x0A\x81\x00") {
        Some((tr!("« image logique EnCase » (L01, Lx01)", "“EnCase logical image” (L01, Lx01)"), ftk))
    } else if h.starts_with(b"ADSEGMENTEDFILE\x00") {
        Some((tr!("« image FTK » (AD1)", "“FTK image” (AD1)"), ftk))
    } else if h.starts_with(b"AFF10\r\n\x00") {
        Some((tr!("AFF, l'ancien format (avant AFF4)", "AFF, the old format (before AFF4)"), tr!("La convertir en image brute avec affconvert (AFFLIB), ou en E01.", "Convert it to a raw image with affconvert (AFFLIB), or to E01.")))
    } else if h.starts_with(b"WithoutFreeSpace") || h.starts_with(b"WithouFreSpacExt") {
        Some((tr!("« disque virtuel Parallels » (HDD)", "“Parallels virtual disk” (HDD)"), tr!("Le convertir : qemu-img convert -f parallels -O raw.", "Convert it: qemu-img convert -f parallels -O raw.")))
    } else if h.starts_with(b"encrcdsa") {
        Some((tr!("« image disque Apple chiffrée »", "“encrypted Apple disk image”"), tr!("La déchiffrer sur un Mac avec son mot de passe : hdiutil convert -format UDTO.", "Decrypt it on a Mac with its password: hdiutil convert -format UDTO.")))
    } else {
        None
    }
}

/// Segments d'une image brute découpée : leurs noms, dans l'ordre, et ce qu'il faut signaler.
pub(crate) struct SegmentSeries {
    pub names: Vec<String>,
    pub warnings: Vec<String>,
}

/// Série de segments (`disque.001`, `disque.002`… ou `disque.aa`, `disque.ab`…) à laquelle appartient
/// le fichier `name`, d'après les noms que `exists` dit présents à côté de lui. La série commence au
/// premier segment présent, et s'arrête au premier trou ; un segment qui existe plus loin est signalé.
/// Le suffixe numérique suffit à dire « segment » ; deux lettres demandent un voisin dans la série
/// (`.dd` est une image brute ordinaire). `None` : le fichier n'est pas un segment.
pub(crate) fn segment_series(name: &str, exists: &dyn Fn(&str) -> bool) -> Option<SegmentSeries> {
    let (stem, ext) = name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty())?;
    let file = |rank: u32, numeric: bool| segment_ext(rank, numeric).map(|e| format!("{stem}.{e}"));
    let has = |rank: u32, numeric: bool| file(rank, numeric).is_some_and(|f| exists(&f));
    let (rank, numeric) = segment_rank(ext).filter(|&(r, numeric)| numeric || (r == 0 && has(1, false)) || (r > 0 && has(r - 1, false)))?;
    let mut warnings = Vec::new();
    // Choisi en cours de série : on repart du premier segment présent.
    let mut first = rank;
    while first > 0 && has(first - 1, numeric) {
        first -= 1;
    }
    if first != rank {
        warnings.push(trf!("Segment .{ext} choisi : la série est lue à partir de son premier segment, .{}.", "Segment .{ext} chosen: the series is read from its first segment, .{}.", segment_ext(first, numeric).unwrap_or_default()));
    }
    let mut names = Vec::new();
    let mut n = first;
    while let Some(f) = file(n, numeric) {
        if !exists(&f) {
            break;
        }
        names.push(f);
        n += 1;
    }
    // Trou dans la série : un segment plus loin existe alors que celui-ci manque.
    if let Some(missing) = segment_ext(n, numeric) {
        let next = (n + 1..n + 64).filter_map(|k| segment_ext(k, numeric)).find(|e| exists(&format!("{stem}.{e}")));
        if let Some(next) = next {
            warnings.push(trf!("Série de segments incomplète : .{missing} manque alors que .{next} existe. L'image est lue jusqu'au segment précédent seulement : elle est tronquée.", "Incomplete segment series: .{missing} is missing while .{next} exists. The image is read up to the previous segment only: it is truncated."));
        }
    }
    if names.is_empty() {
        names.push(name.to_string());
    }
    Some(SegmentSeries { names, warnings })
}

/// Fichiers qui forment la preuve `path` de format `format` : tous les
/// segments d'une image brute découpée ou d'un E01 présents à côté d'elle
/// (même au-delà d'un trou dans la série), extents d'un VMDK à descripteur ;
/// sinon `path` seul. Sert à la garde : aucun d'eux ne doit être écrasé.
pub fn evidence_files(path: &Path, format: ImageFormat) -> Vec<PathBuf> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let siblings = |keep: &dyn Fn(&str, &str) -> bool| -> Vec<PathBuf> {
        let Some((stem, _)) = name.rsplit_once('.') else { return Vec::new() };
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().into_string().ok()?;
                let (s, ext) = n.rsplit_once('.')?;
                (s == stem && keep(ext, n.as_str())).then(|| path.with_file_name(&n))
            })
            .collect();
        out.sort();
        out
    };
    let mut out = match format {
        // Segments `.001`… ou `.aa`… : tous ceux de la même forme, s'il s'agit bien d'une série.
        ImageFormat::Raw => match name.rsplit_once('.').and_then(|(_, ext)| segment_rank(ext)) {
            Some((_, numeric)) if segment_series(name, &|f| path.with_file_name(f).is_file()).is_some() => {
                siblings(&|ext, _| segment_rank(ext).is_some_and(|(_, n)| n == numeric))
            }
            _ => Vec::new(),
        },
        // `.E01`, `.E02`… `.EAA`… `.FAA`, ou `.Ex01`…
        ImageFormat::Ewf => crate::e01::series(path),
        ImageFormat::Vmdk => crate::vdisk::related_files(path),
        // Conteneur AFF4 réparti : ses autres volumes sont cherchés dans le même
        // dossier (`aff4::Container::discover`). Tous les `.aff4` et `.af4` du
        // dossier sont gardés : mieux vaut en garder un de trop qu'en oublier un.
        ImageFormat::Aff4 | ImageFormat::Aff4Logical if path.is_file() => {
            let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.rsplit_once('.').is_some_and(|(_, e)| e.eq_ignore_ascii_case("aff4") || e.eq_ignore_ascii_case("af4")))
                .map(|n| path.with_file_name(n))
                .collect();
            v.sort();
            v
        }
        _ => Vec::new(),
    };
    if !out.iter().any(|p| p == path) {
        out.insert(0, path.to_path_buf());
    }
    out
}

impl RawSource {
    /// Ce fichier seul, sans chercher d'autres segments.
    fn single(path: &Path) -> io::Result<RawSource> {
        let f = File::open(path)?;
        let len = f.metadata()?.len();
        Ok(RawSource { segs: vec![(0, len, f)], len })
    }

    pub fn open(path: &Path) -> Result<(Self, Vec<PathBuf>)> {
        let o = RawSource::open_series(path)?;
        Ok((o.source, o.paths))
    }

    /// Ouvre une image brute et, si elle est segmentée, toute sa série, à partir
    /// du premier segment présent. Un trou dans la série est signalé.
    pub fn open_series(path: &Path) -> Result<RawOpened> {
        let mut paths = vec![path.to_path_buf()];
        let mut warnings = Vec::new();
        let name = path.file_name().and_then(|n| n.to_str());
        if let Some(series) = name.and_then(|n| segment_series(n, &|f| path.with_file_name(f).is_file())) {
            paths = series.names.iter().map(|n| path.with_file_name(n)).collect();
            warnings = series.warnings;
        }
        let mut segs = Vec::new();
        let mut pos = 0u64;
        for p in &paths {
            let f = File::open(p).with_context(|| trf!("ouverture de {}", "opening {}", p.display()))?;
            let l = f.metadata()?.len();
            segs.push((pos, l, f));
            pos += l;
        }
        // Un outil de découpe donne la même taille à tous les segments, sauf au
        // dernier. Un autre écart décale tout ce qui suit : partitions et fichiers
        // se liraient de travers, sans un mot.
        if let Some((&(_, size, _), rest)) = segs.split_first() {
            let odd: Vec<String> = rest
                .iter()
                .enumerate()
                .filter(|&(i, s)| s.1 != size && (i + 1 < rest.len() || s.1 > size))
                .map(|(i, s)| trf!("{} ({} octets)", "{} ({} bytes)", paths[i + 1].file_name().unwrap_or_default().to_string_lossy(), s.1))
                .collect();
            if !odd.is_empty() {
                warnings.push(trf!(
                    "Segments de tailles différentes : le premier fait {size} octets, mais {}{}. Segment tronqué, manquant ou venu d'une autre image ? Ce qui suit serait décalé : à vérifier avant de se fier au contenu.", "Segments of different sizes: the first is {size} bytes, but {}{}. Truncated or missing segment, or one from another image? What follows would be shifted: to be checked before trusting the content.",
                    odd.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                    if odd.len() > 5 { trf!(" et {} autre(s)", " and {} other(s)", odd.len() - 5) } else { String::new() }
                ));
            }
        }
        Ok(RawOpened { source: RawSource { segs, len: pos }, paths, warnings })
    }
}

impl ImageSource for RawSource {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let i = self.segs.partition_point(|s| s.0 + s.1 <= offset);
        let (start, len, file) = &self.segs[i];
        let rel = offset - start;
        let want = buf.len().min((len - rel) as usize);
        read_file_at(file, rel, &mut buf[..want])
    }
}

// ---------------------------------------------------------------------- E01

pub struct EwfSource {
    inner: crate::e01::Reader,
    /// Secteurs que l'outil d'acquisition n'a pas pu lire : l'image porte à
    /// leur place un remplissage, signalé à chaque lecture qui le rend.
    replaced: Replaced,
    /// Taille d'un bloc de l'E01 (unité de compression), et d'un secteur.
    chunk: u64,
    sector: u64,
    /// Blocs (rangs) qui n'ont pas pu être rendus (somme de contrôle fausse,
    /// bloc compressé abîmé, segment illisible) : lus comme des zéros, comptés
    /// comme octets de remplacement, et listés comme secteurs illisibles.
    broken: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    /// Octets de l'image que les segments trouvés ne contiennent pas (segments
    /// manquants ou coupés), dans l'ordre ; vide pour une série entière. Rien
    /// n'existe à lire là : des zéros, comptés comme manquants, sus d'avance
    /// (`missing`) et sans erreur de lecture (ce ne sont pas des secteurs
    /// illisibles, l'avertissement de l'ouverture le dit).
    absent: Vec<Range<u64>>,
}

impl EwfSource {
    /// Relit `[offset, offset + buf.len())` bloc par bloc, après l'échec d'une
    /// lecture d'un seul tenant : un bloc abîmé est remplacé par des zéros,
    /// signalés, sans rendre illisible tout ce qui l'entoure. C'est la règle
    /// des autres formats (QCOW2, DMG, AFF4) et de la lecture directe.
    fn read_by_chunk(&self, offset: u64, buf: &mut [u8]) -> usize {
        let want = buf.len().min((self.len() - offset) as usize);
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let index = pos / self.chunk;
            let n = ((index + 1).saturating_mul(self.chunk).min(self.len()) - pos).min((want - done) as u64) as usize;
            let part = &mut buf[done..done + n];
            match self.inner.read_at(part, pos) {
                Ok(k) if k == n => note_unacquired(self.replaced.overlap(pos, n as u64)),
                result => {
                    let k = result.unwrap_or(0).min(n);
                    part[k..].fill(0);
                    note_filled((n - k) as u64);
                    self.broken.lock().unwrap_or_else(|e| e.into_inner()).insert(index);
                }
            }
            done += n;
        }
        want
    }

    /// Octets de [`offset`, `offset + len`) qui tombent dans un bloc abîmé déjà rencontré.
    fn broken_overlap(&self, offset: u64, len: u64) -> u64 {
        let end = offset.saturating_add(len);
        let broken = self.broken.lock().unwrap_or_else(|e| e.into_inner());
        broken
            .range(offset / self.chunk..end.div_ceil(self.chunk))
            .map(|&i| {
                let (a, b) = (i * self.chunk, ((i + 1) * self.chunk).min(self.len()));
                b.min(end).saturating_sub(a.max(offset))
            })
            .sum()
    }
}

impl ImageSource for EwfSource {
    fn decode_unit(&self) -> Option<u64> {
        Some(self.chunk)
    }
    fn len(&self) -> u64 {
        self.inner.total_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len() || buf.is_empty() {
            return Ok(0);
        }
        let hole = self.absent.iter().find(|h| h.end > offset);
        // Partie de l'image absente de la série (segments manquants) : des zéros, comptés.
        if let Some(h) = hole.filter(|h| h.start <= offset) {
            let n = (buf.len() as u64).min(h.end - offset) as usize;
            buf[..n].fill(0);
            note_filled(n as u64);
            return Ok(n);
        }
        // Une lecture qui y entre s'arrête à sa limite : l'appelant boucle (`read_full`).
        let limit = hole.map_or(self.len(), |h| h.start);
        let present = (limit - offset).min(buf.len() as u64) as usize;
        let buf = &mut buf[..present];
        match self.inner.read_at(buf, offset) {
            Ok(n) => {
                note_unacquired(self.replaced.overlap(offset, n as u64));
                Ok(n)
            }
            Err(_) => Ok(self.read_by_chunk(offset, buf)),
        }
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = inside(self.len(), offset, len);
        let absent: u64 = self.absent.iter().map(|h| offset.saturating_add(n).min(h.end).saturating_sub(offset.max(h.start))).sum();
        self.replaced.overlap(offset, n) + self.broken_overlap(offset, n) + absent + past_end(self.len(), offset, len)
    }
    /// Secteurs des blocs abîmés rencontrés jusqu'ici.
    fn read_errors(&self) -> u64 {
        let broken = self.broken.lock().unwrap_or_else(|e| e.into_inner());
        broken.iter().map(|&i| (((i + 1) * self.chunk).min(self.len()) - i * self.chunk).div_ceil(self.sector)).sum()
    }
    /// Premier secteur de chaque bloc abîmé, puis les suivants du bloc.
    fn bad_sectors(&self) -> Vec<u64> {
        let broken = self.broken.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for &i in broken.iter() {
            let (a, b) = (i * self.chunk / self.sector, ((i + 1) * self.chunk).min(self.len()).div_ceil(self.sector));
            out.extend((a..b).take(BAD_SECTORS_MAX.saturating_sub(out.len())));
        }
        out
    }
}

/// Octets de l'image que les segments trouvés ne contiennent pas, d'après les
/// blocs qui manquent (`chunks`). Une série dont un segment manque garde la
/// taille annoncée par la section « volume », et ce qu'il portait se lirait
/// comme des blocs illisibles, sans que rien ne l'ait dit à l'ouverture. Ici,
/// l'écart est constaté, dit (avertissement, et ligne des propriétés), et la
/// partie absente comptée comme manquante. `why` : ce qui manque, s'il est connu.
fn ewf_absent(r: &crate::e01::Reader, path: &Path, chunks: Vec<Range<u64>>, why: &str, meta: &mut Vec<(String, String)>, warnings: &mut Vec<String>) -> Vec<Range<u64>> {
    let (len, chunk) = (r.total_size(), r.chunk_size());
    let Some(first) = chunks.first() else { return Vec::new() };
    let from = first.start.saturating_mul(chunk);
    let expected = len.div_ceil(chunk);
    let found = expected - chunks.iter().map(|c| c.end - c.start).sum::<u64>();
    let absent: Vec<Range<u64>> = chunks.into_iter().map(|c| c.start.saturating_mul(chunk).min(len)..c.end.saturating_mul(chunk).min(len)).collect();
    let size: u64 = absent.iter().map(|a| a.end - a.start).sum();
    let segments = evidence_files(path, ImageFormat::Ewf);
    let last = segments.last().and_then(|p| p.file_name()).map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
    meta.push((
        tr!("Blocs présents", "Chunks present").into(),
        trf!(
            "{found} sur {expected} : {} absents à partir de l'octet {from}", "{found} of {expected}: {} missing from byte {from}",
            fmt_size(size)
        ),
    ));
    let why = if why.is_empty() { tr!("un ou plusieurs segments manquent sans doute à la fin de la série", "one or more segments are probably missing at the end of the series") } else { why };
    warnings.push(trf!(
        "Image E01 incomplète : sa taille ({} octets) demande {expected} bloc(s) de {}, les {} segment(s) trouvé(s) (jusqu'à {last}) n'en contiennent que {found}. Cause : {why}. {size} octets, à partir de l'octet {from} de l'image, sont absents : ils se lisent comme des zéros et sont comptés comme manquants dans les empreintes et la colonne Intégrité.",
        "Incomplete E01 image: its size ({} bytes) requires {expected} chunk(s) of {}, the {} segment(s) found (up to {last}) hold only {found}. Cause: {why}. {size} bytes, from byte {from} of the image, are absent: they read as zeros and are counted as missing in the hashes and the Integrity column.",
        len,
        fmt_size(chunk),
        segments.len().max(1)
    ));
    absent
}

/// Taille de secteur de l'E01 (section « volume »), si elle est plausible : les
/// erreurs d'acquisition sont comptées dans cette unité.
fn ewf_sector(v: &crate::geometry::EwfVolume) -> Option<u64> {
    let bps = v.bytes_per_sector as u64;
    (bps.is_power_of_two() && (512..=4096).contains(&bps)).then_some(bps)
}

// ------------------------------------------------------------- sous-source

/// Fenêtre sur une source : une partition dans une image.
pub struct SubSource {
    inner: Source,
    offset: u64,
    len: u64,
}

impl SubSource {
    pub fn new(inner: Source, offset: u64, len: u64) -> Self {
        let max = inner.len().saturating_sub(offset);
        SubSource { inner, offset, len: len.min(max) }
    }
}

impl ImageSource for SubSource {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        self.inner.read_at(self.offset + offset, &mut buf[..want])
    }
    fn read_errors(&self) -> u64 {
        self.inner.read_errors()
    }
    fn bad_sectors(&self) -> Vec<u64> {
        self.inner.bad_sectors()
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        let n = inside(self.len, offset, len);
        let within = if n > 0 { self.inner.missing(self.offset + offset, n) } else { 0 };
        within + past_end(self.len, offset, len)
    }
}

// ------------------------------------------------------------- annulation

/// Source dont la lecture peut être arrêtée de l'extérieur : sert pendant
/// l'ouverture d'une preuve, pour que l'utilisateur puisse l'interrompre. Une
/// fois `cancel` levé, toute lecture échoue, et les analyseurs s'arrêtent.
/// L'erreur n'est pas `Interrupted`, que `read_exact` réessaierait sans fin.
pub struct Cancellable {
    pub inner: Source,
    pub cancel: Arc<AtomicBool>,
}

impl ImageSource for Cancellable {
    fn decode_unit(&self) -> Option<u64> {
        self.inner.decode_unit()
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other(tr!("lecture annulée par l'utilisateur", "reading canceled by the user")));
        }
        self.inner.read_at(offset, buf)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        self.inner.missing(offset, len)
    }
    fn read_errors(&self) -> u64 {
        self.inner.read_errors()
    }
    fn bad_sectors(&self) -> Vec<u64> {
        self.inner.bad_sectors()
    }
}

// ------------------------------------------------------------- ouverture

pub struct Opened {
    pub source: Source,
    pub format: ImageFormat,
    /// Métadonnées d'acquisition (dossier, examinateur, empreintes stockées…).
    pub meta: Vec<(String, String)>,
    /// Empreintes de la preuve enregistrées par l'outil d'acquisition.
    pub stored_hashes: Vec<StoredHash>,
    /// Secteurs que l'outil d'acquisition n'a pas pu lire : (premier, nombre).
    pub acquisition_errors: Vec<(u64, u64)>,
    /// Ce que l'examinateur doit savoir dès l'ouverture (série incomplète…).
    pub warnings: Vec<String>,
    /// Vérification propre au format, au-delà de la comparaison d'empreintes
    /// de l'image entière (AFF4 : arbre d'empreintes du conteneur).
    pub verifier: Option<Arc<dyn Verify>>,
    /// Volumes déjà formés par le format (fichiers d'un conteneur AFF4-L,
    /// conteneur chiffré), joints après ceux du disque.
    pub extra_volumes: Vec<Volume>,
    /// Ce que le format ou le support dit du disque : secteur, géométrie…
    pub disk: crate::geometry::Disk,
}

/// Résultat d'un contrôle d'intégrité propre au format de la preuve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Conforme,
    Differente,
    /// Rien à comparer, ou comparaison impossible : pourquoi.
    NonVerifiable(String),
}

/// Un contrôle d'intégrité : ce qui est vérifié, comment, la valeur stockée
/// dans la preuve et celle qui a été calculée.
#[derive(Clone, Debug)]
pub struct Check {
    pub subject: String,
    pub method: String,
    pub expected: String,
    pub computed: String,
    pub outcome: Outcome,
}

impl Check {
    /// Une ligne pour un journal ou une console.
    pub fn line(&self) -> String {
        match &self.outcome {
            Outcome::Conforme => trf!("{} — {} conforme ({})", "{} — {} matches ({})", self.subject, self.method, self.computed),
            Outcome::Differente => trf!("{} — {} DIFFÉRENT : stocké {}, calculé {}", "{} — {} DIFFERENT: stored {}, computed {}", self.subject, self.method, self.expected, self.computed),
            Outcome::NonVerifiable(why) => trf!("{} — {} non vérifié : {why}", "{} — {} not verified: {why}", self.subject, self.method),
        }
    }
}

/// Vérification d'intégrité propre à un format de preuve.
pub trait Verify: Send + Sync {
    /// Ce que la vérification couvre, en une phrase.
    fn describe(&self) -> String;
    /// Relit ce qu'il faut et compare. `Ok(None)` : interrompue par `cancel`.
    fn verify(&self, cancel: &AtomicBool, progress: &dyn Fn(u64, u64)) -> io::Result<Option<Vec<Check>>>;
}

/// Empreinte enregistrée dans la preuve par l'outil d'acquisition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHash {
    /// Nom normalisé : « MD5 », « SHA1 », « SHA256 »… (majuscules, sans tiret).
    pub algorithm: String,
    /// Valeur en hexadécimal minuscule.
    pub hex: String,
}

impl StoredHash {
    pub fn new(algorithm: &str, hex: &str) -> StoredHash {
        let algorithm = algorithm.rsplit(':').next().unwrap_or(algorithm).replace(['-', '_', ' '], "").to_ascii_uppercase();
        StoredHash { algorithm, hex: hex.trim().to_ascii_lowercase() }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Ouvre une image en se fiant à sa signature plutôt qu'à son extension.
/// Un périphérique du poste (`/dev/sdb`, `\\.\PhysicalDrive1`) est lu en direct.
pub fn open_image(path: &Path) -> Result<Opened> {
    open_image_with(path, &[])
}

/// Comme `open_image`, en essayant `secrets` sur un conteneur chiffré (AFF4).
pub fn open_image_with(path: &Path, secrets: &[String]) -> Result<Opened> {
    // À tester d'abord : un périphérique brut n'a pas de taille de fichier, et
    // refuse sous Windows les lectures qui ne sont pas alignées sur un secteur.
    if crate::device::is_device(path) {
        let (dev, meta, disk) = crate::device::DeviceSource::open(path)?;
        return Ok(Opened { source: Arc::new(dev), format: ImageFormat::Device, meta, stored_hashes: Vec::new(), acquisition_errors: Vec::new(), warnings: Vec::new(), verifier: None, extra_volumes: Vec::new(), disk });
    }
    let mut head = [0u8; 8];
    let n = if path.is_dir() {
        0
    } else {
        File::open(path).with_context(|| trf!("ouverture de {}", "opening {}", path.display()))?.read(&mut head)?
    };
    let head = &head[..n];
    let mut meta = Vec::new();
    let mut stored_hashes = Vec::new();

    if head == crate::e01::SIGNATURE || head == crate::e01::SIGNATURE_EX01 {
        let image = crate::e01::open(path).map_err(|e| trm!(anyhow::anyhow!("image E01 illisible : {e:#}", "unreadable E01 image: {e:#}")))?;
        for (k, code) in [
            (tr!("Numéro de dossier", "Case number"), "c"),
            (tr!("Numéro de scellé", "Evidence number"), "n"),
            ("Description", "a"),
            (tr!("Examinateur", "Examiner"), "e"),
            ("Notes", "t"),
            (tr!("Logiciel d'acquisition", "Acquisition software"), "av"),
            (tr!("Système d'acquisition", "Acquisition system"), "ov"),
            (tr!("Modèle du support", "Medium model"), "md"),
            (tr!("Numéro de série du support", "Medium serial number"), "sn"),
            (tr!("Date d'acquisition", "Acquisition date"), "m"),
        ] {
            if let Some(v) = image.fields.get(code) {
                meta.push((k.to_string(), if code == "m" { crate::e01::header_date(v) } else { v.clone() }));
            }
        }
        if let Some(md5) = image.md5 {
            meta.push((tr!("MD5 stocké", "Stored MD5").into(), hex(&md5)));
            stored_hashes.push(StoredHash::new("MD5", &hex(&md5)));
        }
        if let Some(sha1) = image.sha1 {
            meta.push((tr!("SHA-1 stocké", "Stored SHA-1").into(), hex(&sha1)));
            stored_hashes.push(StoredHash::new("SHA1", &hex(&sha1)));
        }
        // Secteurs que l'outil d'acquisition n'a pas pu lire (section error2).
        // Une entrée de 0 secteur ne désigne rien : écartée, et comptée à part.
        let empty = image.errors.iter().filter(|e| e.1 == 0).count();
        let acquisition_errors: Vec<(u64, u64)> = image.errors.into_iter().filter(|e| e.1 > 0).collect();
        let mut warnings = image.warnings;
        if empty > 0 {
            warnings.push(trf!("Liste des erreurs d'acquisition de l'E01 : {empty} entrée(s) de 0 secteur, sans objet, écartée(s) (section error2 abîmée ?).", "E01 acquisition error list: {empty} entry(ies) of 0 sectors, meaningless, set aside (damaged error2 section?)."));
        }
        if !acquisition_errors.is_empty() {
            let total: u64 = acquisition_errors.iter().fold(0u64, |a, e| a.saturating_add(e.1));
            let list: Vec<String> = acquisition_errors.iter().take(20).map(|&(s, n)| if n == 1 { format!("{s}") } else { format!("{s}–{}", s.saturating_add(n - 1)) }).collect();
            let more = if acquisition_errors.len() > 20 { trf!(" et {} autre(s) plage(s)", " and {} other range(s)", acquisition_errors.len() - 20) } else { String::new() };
            meta.push((tr!("Erreurs d'acquisition", "Acquisition errors").into(), trf!("{total} secteur(s) illisible(s) à l'acquisition : {}{more}", "{total} sector(s) unreadable at acquisition: {}{more}", list.join(", "))));
            warnings.push(trf!(
                "L'outil d'acquisition n'a pas pu lire {total} secteur(s) ({} plage(s)) : leur contenu dans l'image est un remplissage, pas la donnée d'origine.", "The acquisition tool could not read {total} sector(s) ({} range(s)): their content in the image is padding, not the original data.",
                acquisition_errors.len()
            ));
        }
        // Remplissage de l'image aux secteurs non lus : compté dans l'empreinte de
        // chaque fichier qui en contient. Sans taille de secteur lisible, 512 octets
        // (cas de loin le plus courant), et l'examinateur en est averti.
        let bps = ewf_sector(&image.volume).unwrap_or_else(|| {
            if !acquisition_errors.is_empty() {
                warnings.push(tr!("Taille de secteur de l'image E01 illisible : les secteurs non lus à l'acquisition sont situés en supposant 512 octets.", "Unreadable sector size of the E01 image: sectors not read at acquisition are located assuming 512 bytes.").into());
            }
            512
        });
        let replaced = Replaced::new(acquisition_errors.iter().map(|&(s, n)| (s.saturating_mul(bps), n.saturating_mul(bps))).collect());
        let chunk = image.reader.chunk_size().max(bps);
        let broken = std::sync::Mutex::new(std::collections::BTreeSet::new());
        let absent = ewf_absent(&image.reader, path, image.missing, &image.why_missing, &mut meta, &mut warnings);
        return Ok(Opened {
            source: Arc::new(EwfSource { inner: image.reader, replaced, chunk, sector: bps, broken, absent }),
            format: ImageFormat::Ewf,
            meta,
            stored_hashes,
            acquisition_errors,
            warnings,
            verifier: None,
            extra_volumes: Vec::new(),
            disk: image.volume.disk(),
        });
    }

    // Disques virtuels : reconnus à leur signature (en tête, ou en fin pour un VHD fixe).
    if let Some(kind) = (!path.is_dir()).then(|| crate::vdisk::detect(path)).flatten() {
        let v = crate::vdisk::open(path, kind)?;
        let format = match v.format {
            "VHD" => ImageFormat::Vhd,
            "VHDX" => ImageFormat::Vhdx,
            "VMDK" => ImageFormat::Vmdk,
            "VDI" => ImageFormat::Vdi,
            "DMG" => ImageFormat::Dmg,
            _ => ImageFormat::Qcow2,
        };
        meta.extend(v.meta);
        let files = crate::vdisk::related_files(path);
        if files.len() > 1 {
            meta.push((tr!("Fichiers du disque virtuel", "Virtual disk files").into(), files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ")));
        }
        return Ok(Opened { source: v.source, format, meta, stored_hashes, acquisition_errors: Vec::new(), warnings: v.warnings, verifier: None, extra_volumes: Vec::new(), disk: v.disk });
    }

    // AFF4 : archive ZIP (ou dossier) qui porte des métadonnées `information.turtle`.
    let aff4_ext = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("aff4") || e.eq_ignore_ascii_case("af4"));
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") || path.is_dir() {
        match crate::aff4::open(path, secrets) {
            Ok(Some(opened)) => return Ok(opened),
            Ok(None) if aff4_ext => trm!(bail!("{} n'est pas un conteneur AFF4 lisible : pas de métadonnées information.turtle", "{} is not a readable AFF4 container: no information.turtle metadata", path.display())),
            // Une archive ZIP quelconque : on la traite comme une image brute.
            Ok(None) => {}
            Err(e) => trm!(bail!("conteneur AFF4 illisible : {e}", "unreadable AFF4 container: {e}")),
        }
    } else if aff4_ext {
        trm!(bail!("{} n'est pas un conteneur AFF4 : ni archive ZIP, ni dossier", "{} is not an AFF4 container: neither ZIP archive nor folder", path.display()));
    }

    if let Some((what, advice)) = unreadable_container(path) {
        trm!(bail!("{} est au format {what}, qu'OExplore ne lit pas. L'ouvrir comme une image brute ne montrerait que l'enveloppe du format, pas son contenu. {advice}", "{} is in the {what} format, which OExplore does not read. Opening it as a raw image would only show the envelope of the format, not its content. {advice}", path.display()));
    }
    let raw = RawSource::open_series(path)?;
    if raw.paths.len() > 1 {
        meta.push(("Segments".into(), trf!("{} ({} à {})", "{} ({} to {})", raw.paths.len(), raw.paths[0].display(), raw.paths[raw.paths.len() - 1].display())));
    }
    Ok(Opened { source: Arc::new(raw.source), format: ImageFormat::Raw, meta, stored_hashes, acquisition_errors: Vec::new(), warnings: raw.warnings, verifier: None, extra_volumes: Vec::new(), disk: Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plages_remplacees() {
        let r = Replaced::new(vec![(1000, 100), (0, 10), (1050, 100), (5000, 0)]);
        assert_eq!(r.0, vec![(0, 10), (1000, 150)]);
        assert_eq!(r.overlap(0, 4096), 160);
        assert_eq!(r.overlap(5, 10), 5);
        assert_eq!(r.overlap(1100, 1000), 50);
        assert_eq!(r.overlap(10, 990), 0);
        assert_eq!(r.overlap(u64::MAX - 1, 10), 0);
    }

    #[test]
    fn compte_par_fil() {
        let (_, n) = count_filled(|| {
            note_filled(3);
            let (_, inner) = take_filled(|| note_filled(5));
            assert_eq!(inner, 5);
            std::thread::spawn(|| note_filled(100)).join().unwrap();
        });
        // Ce que `take_filled` a gardé et ce qu'un autre fil a compté ne remontent pas.
        assert_eq!(n, 3);
        let (_, filled, unacquired) = count_filled_split(|| {
            note_filled(2);
            note_unacquired(7);
        });
        assert_eq!((filled, unacquired), (9, 7));
    }

    #[test]
    fn taille_de_secteur_e01() {
        let gz = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs.E01.gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(File::open(gz).unwrap()).read_to_end(&mut data).unwrap();
        let path = std::env::temp_dir().join(format!("oexplore-bps-{}.E01", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let mut v = crate::e01::open(&path).unwrap().volume;
        assert_eq!(ewf_sector(&v), Some(512));
        // Ce que la section dit du disque : secteur, type de support, compression ; pas de géométrie (zéros).
        let disk = v.disk();
        assert_eq!(disk.sector.as_ref().map(|s| s.0), Some(512));
        assert_eq!(disk.chs, None);
        assert!(disk.params.iter().any(|p| p == &("Type de support".to_string(), "disque fixe".to_string())));
        v.bytes_per_sector = 513;
        assert_eq!(ewf_sector(&v), None, "taille de secteur impossible : refusée");
        let _ = std::fs::remove_file(&path);
    }
}

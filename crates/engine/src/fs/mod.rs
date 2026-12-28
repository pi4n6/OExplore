//! Analyseurs de systèmes de fichiers. Chacun produit un `FsScan`, sauf APFS
//! dont le conteneur en produit un par volume (`apfs::scan_container`).

pub mod apfs;
pub mod exfat;
pub mod ext;
pub mod fat;
pub mod hfs;
pub mod iso9660;
pub mod ntfs;
pub mod usn;
pub mod wof;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};

use crate::catalog::FsScan;
use crate::source::Source;
use crate::volume::FsKind;

pub fn scan(kind: FsKind, src: &Source, progress: &dyn Fn(u64, u64)) -> Result<FsScan> {
    match kind {
        FsKind::Ntfs => ntfs::scan(src, progress),
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => fat::scan(src, progress),
        FsKind::ExFat => exfat::scan(src, progress),
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => ext::scan(src, progress),
        FsKind::HfsPlus => hfs::scan(src, progress),
        FsKind::Iso9660 => iso9660::scan(src, progress),
        // Un conteneur APFS porte plusieurs volumes : seul le premier est rendu ici.
        FsKind::Apfs => {
            let c = apfs::scan_container(src, &[], &|_, d, t| progress(d, t))?;
            c.members.into_iter().next().map(|m| m.scan).ok_or_else(|| trm!(anyhow!("conteneur APFS sans volume", "APFS container without a volume")))
        }
        other => trm!(bail!("{} : parcours non pris en charge", "{}: browsing not supported", other.label())),
    }
}

/// Fichiers décompressés récemment (decmpfs, APFS et HFS+). Un fichier compressé
/// ne se décompresse qu'en entier : sans ce cache, l'identification des types et
/// la visionneuse, qui lisent en même temps, le referaient à chaque lecture.
///
/// Si la lecture du flux compressé a rendu des octets de remplacement (voir
/// `source::note_filled`), rien du contenu décompressé n'est sûr : chaque
/// lecture le signale en entier, même servie par le cache.
pub(crate) struct Decompressed {
    recent: Mutex<VecDeque<Entry>>,
}

/// Un fichier décompressé : son rang, son contenu, et vrai si sa source était incomplète.
type Entry = (usize, Arc<Vec<u8>>, bool);

impl Decompressed {
    const ENTRIES: usize = 16;
    const BYTES: usize = 256 << 20;

    pub(crate) fn new() -> Decompressed {
        Decompressed { recent: Mutex::new(VecDeque::new()) }
    }

    /// Lit le contenu du fichier `index` à `offset`, décompressé par `make` s'il
    /// n'est pas déjà là.
    pub(crate) fn read(&self, index: usize, offset: u64, buf: &mut [u8], make: impl FnOnce() -> std::io::Result<Vec<u8>>) -> std::io::Result<usize> {
        let (data, tainted) = self.get(index, make)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let n = buf.len().min(data.len() - start);
        buf[..n].copy_from_slice(&data[start..start + n]);
        if tainted {
            crate::source::note_filled(n as u64);
        }
        Ok(n)
    }

    fn get(&self, index: usize, make: impl FnOnce() -> std::io::Result<Vec<u8>>) -> std::io::Result<(Arc<Vec<u8>>, bool)> {
        {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = recent.iter().position(|e| e.0 == index) {
                let hit = recent.remove(i).expect("position trouvée juste au-dessus");
                recent.push_back(hit.clone());
                return Ok((hit.1, hit.2));
            }
        }
        // Les octets de remplacement du flux compressé ne sont pas comptés tels
        // quels : c'est le contenu décompressé qui l'est, à chaque lecture.
        let (data, filled) = crate::source::take_filled(make);
        let data = Arc::new(data?);
        let tainted = filled > 0;
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        recent.push_back((index, data.clone(), tainted));
        while recent.len() > Self::ENTRIES || (recent.len() > 1 && recent.iter().map(|e| e.1.len()).sum::<usize>() > Self::BYTES) {
            recent.pop_front();
        }
        Ok((data, tainted))
    }
}

/// Nœud d'un attribut étendu de `base`, listé à côté de lui sous le nom
/// « fichier:attribut », comme un flux NTFS. Son contenu reste à donner.
pub(super) fn attribut(base: &crate::catalog::Node, nom: &str) -> crate::catalog::Node {
    use crate::catalog::{DataLoc, F_ADS, F_FS_COMPRESSED, F_NO_DATA, F_SYMLINK};
    let mut n = base.clone();
    n.name = format!("{}:{}", base.name, crate::catalog::printable_name(nom));
    n.is_dir = false;
    n.flags = (n.flags & !(F_SYMLINK | F_NO_DATA | F_FS_COMPRESSED)) | F_ADS;
    n.size = 0;
    n.data = DataLoc::None;
    n
}

/// Note d'un volume dont `n` attributs étendus d'Apple sont listés.
pub(super) fn note_attributs(n: usize) -> String {
    trf!(
        "{n} attribut(s) étendu(s) (adresse d'origine d'un téléchargement kMDItemWhereFroms, quarantaine, étiquettes du Finder…), listés comme « fichier:attribut ».", "{n} extended attribute(s) (origin address of a download kMDItemWhereFroms, quarantine, Finder tags…), listed as “file:attribute”."
    )
}

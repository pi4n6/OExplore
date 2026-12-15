//! Table d'imports d'une DLL Windows (format PE) : quand Windows refuse de
//! charger une bibliothèque parce qu'« un module est introuvable » (erreur
//! 126), il ne dit pas lequel. On lit donc les DLL qu'elle importe, et on
//! cherche chacune là où Windows la chercherait, pour nommer celle qui manque.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Noms des DLL importées (imports ordinaires : ceux sans lesquels le
/// chargement échoue ; les imports différés sont ignorés).
pub fn imported_dlls(b: &[u8]) -> Option<Vec<String>> {
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(b, 0x3C)? as usize;
    if b.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let sections = u16_at(b, coff + 2)? as usize;
    let opt_size = u16_at(b, coff + 16)? as usize;
    let opt = coff + 20;
    let (count_at, dirs_at) = match u16_at(b, opt)? {
        0x10B => (opt + 92, opt + 96),
        0x20B => (opt + 108, opt + 112),
        _ => return None,
    };
    if u32_at(b, count_at)? < 2 {
        return Some(Vec::new());
    }
    let import_rva = u32_at(b, dirs_at + 8)?;
    if import_rva == 0 {
        return Some(Vec::new());
    }
    // Sections : traduction d'une adresse virtuelle en position dans le fichier.
    let table = opt + opt_size;
    let to_offset = |rva: u32| -> Option<usize> {
        (0..sections.min(96)).find_map(|i| {
            let s = table + i * 40;
            let vsize = u32_at(b, s + 8)?;
            let va = u32_at(b, s + 12)?;
            let raw_size = u32_at(b, s + 16)?;
            let raw = u32_at(b, s + 20)?;
            let span = vsize.max(raw_size);
            (rva >= va && rva - va < span).then(|| (raw + (rva - va)) as usize)
        })
    };
    let mut names = Vec::new();
    let mut at = to_offset(import_rva)?;
    for _ in 0..4096 {
        let desc = b.get(at..at + 20)?;
        if desc.iter().all(|&x| x == 0) {
            break;
        }
        let name_rva = u32_at(b, at + 12)?;
        if name_rva == 0 {
            break;
        }
        let start = to_offset(name_rva)?;
        let raw = b.get(start..(start + 256).min(b.len()))?;
        let end = raw.iter().position(|&x| x == 0)?;
        names.push(String::from_utf8_lossy(&raw[..end]).into_owned());
        at += 20;
    }
    Some(names)
}

/// Bibliothèques virtuelles de Windows (« API sets ») : jamais des fichiers.
fn is_api_set(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("api-ms-") || n.starts_with("ext-ms-")
}

/// Cherche `name` dans `dirs`, sans tenir compte de la casse comme Windows.
fn find(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let direct = dir.join(name);
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().eq_ignore_ascii_case(name) && e.path().is_file() {
                    return Some(e.path());
                }
            }
        }
    }
    None
}

/// DLL importées par `dll`, directement ou par ses propres dépendances
/// trouvées hors des dossiers du système, absentes à la fois de son dossier
/// et de `dirs`. `system` : dossiers de Windows, dont les DLL ne sont pas
/// explorées à leur tour.
pub fn missing_dlls(dll: &Path, dirs: &[PathBuf], system: &[PathBuf]) -> Vec<String> {
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    let mut todo = vec![(dll.to_path_buf(), 0)];
    while let Some((path, depth)) = todo.pop() {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Some(imports) = imported_dlls(&bytes) else { continue };
        let mut search: Vec<PathBuf> = path.parent().map(Path::to_path_buf).into_iter().collect();
        search.extend(dirs.iter().cloned());
        for name in imports {
            if is_api_set(&name) || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            match find(&name, &search) {
                None => missing.push(name),
                Some(found) => {
                    let in_system = system.iter().any(|s| found.parent() == Some(s.as_path()));
                    if !in_system && depth < 4 {
                        todo.push((found, depth + 1));
                    }
                }
            }
        }
    }
    missing
}

/// Ce que Windows propose pour une DLL qui manque souvent.
pub fn hint(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    if n == "vulkan-1.dll" {
        Some(tr!("fournie par le pilote de la carte graphique ou par le « Vulkan Runtime » ; à défaut, copiez vulkan-1.dll à côté de libmpv-2.dll", "provided by the graphics card driver or by the “Vulkan Runtime”; failing that, copy vulkan-1.dll next to libmpv-2.dll"))
    } else if n.starts_with("vcruntime") || n.starts_with("msvcp") || n.starts_with("concrt") {
        Some(tr!("installez le « Microsoft Visual C++ Redistributable » (x64)", "install the “Microsoft Visual C++ Redistributable” (x64)"))
    } else if n.starts_with("d3dcompiler") {
        Some(tr!("fournie par Windows ou par DirectX ; copiez-la à côté de libmpv-2.dll", "provided by Windows or by DirectX; copy it next to libmpv-2.dll"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PE32+ minimal : une section `.idata` qui importe `names`.
    fn fake_dll(names: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // Répertoire 1 : imports, à l'adresse virtuelle 0x1000.
        b[opt + 120..opt + 124].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = opt + 240;
        b[sec..sec + 6].copy_from_slice(b".idata");
        b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // Descripteurs à 0x200 (fichier), noms à partir de 0x300.
        let mut name_at = 0x300usize;
        for (i, n) in names.iter().enumerate() {
            let d = 0x200 + i * 20;
            let rva = 0x1000 + (name_at - 0x200) as u32;
            b[d + 12..d + 16].copy_from_slice(&rva.to_le_bytes());
            b[name_at..name_at + n.len()].copy_from_slice(n.as_bytes());
            name_at += n.len() + 1;
        }
        b
    }

    #[test]
    fn lit_les_imports() {
        let b = fake_dll(&["KERNEL32.dll", "vulkan-1.dll", "api-ms-win-crt-runtime-l1-1-0.dll"]);
        assert_eq!(imported_dlls(&b).unwrap(), ["KERNEL32.dll", "vulkan-1.dll", "api-ms-win-crt-runtime-l1-1-0.dll"]);
        assert!(imported_dlls(b"pas un PE").is_none());
        // Tronqué n'importe où : jamais de panique.
        for n in 0..b.len() {
            let _ = imported_dlls(&b[..n]);
        }
    }

    #[test]
    fn nomme_la_dll_absente() {
        let root = std::env::temp_dir().join(format!("oexplore-pe-{}", std::process::id()));
        let (app, system) = (root.join("app"), root.join("System32"));
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(app.join("libmpv-2.dll"), fake_dll(&["KERNEL32.dll", "vulkan-1.dll", "dep.dll", "api-ms-win-crt-heap-l1-1-0.dll"])).unwrap();
        std::fs::write(app.join("dep.dll"), fake_dll(&["kernel32.dll", "manque-aussi.dll"])).unwrap();
        std::fs::write(system.join("kernel32.dll"), fake_dll(&[])).unwrap();
        let mut missing = missing_dlls(&app.join("libmpv-2.dll"), std::slice::from_ref(&system), std::slice::from_ref(&system));
        missing.sort();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(missing, ["manque-aussi.dll", "vulkan-1.dll"]);
        assert!(hint("Vulkan-1.dll").is_some());
    }
}

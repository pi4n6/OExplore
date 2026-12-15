//! AFF4 : un conteneur ZIP bien formé dont les segments viennent des octets
//! d'entrée (métadonnées Turtle, index et blocs d'un flux, carte et cibles).
//! La structure ZIP étant juste, c'est le lecteur AFF4 qui est éprouvé :
//! analyse Turtle, index des segments, décompression des blocs, cartes et
//! flux symboliques, vérification de l'arbre d'empreintes.
#![no_main]

use libfuzzer_sys::fuzz_target;

/// Archive ZIP minimale, entrées stockées.
fn zip(entries: &[(&str, &[u8])], comment: &str) -> Vec<u8> {
    let (mut out, mut cd) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let off = out.len() as u32;
        let fields = |central: bool| {
            let mut h = if central { b"PK\x01\x02\x14\x00".to_vec() } else { b"PK\x03\x04".to_vec() };
            h.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
            h.extend_from_slice(&crc.sum().to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&[0, 0]);
            if central {
                h.extend_from_slice(&[0; 10]);
                h.extend_from_slice(&off.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        out.extend(fields(false));
        out.extend_from_slice(data);
        cd.extend(fields(true));
    }
    let (cd_off, cd_len, n) = (out.len() as u32, cd.len() as u32, entries.len() as u16);
    out.extend(cd);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment.as_bytes());
    out
}

fuzz_target!(|data: &[u8]| {
    // Cinq parties, chacune précédée de sa longueur sur 2 octets.
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut rest = data;
    for _ in 0..5 {
        if rest.len() < 2 {
            parts.push(&[]);
            continue;
        }
        let n = (u16::from_le_bytes([rest[0], rest[1]]) as usize).min(rest.len() - 2);
        parts.push(&rest[2..2 + n]);
        rest = &rest[2 + n..];
    }
    let mut turtle = b"@prefix aff4: <http://aff4.org/Schema#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n".to_vec();
    turtle.extend_from_slice(parts[0]);
    let entries: [(&str, &[u8]); 7] = [
        ("version.txt", b"major=1\nminor=0\ntool=fuzz\n"),
        ("information.turtle", &turtle),
        ("aff4%3A%2F%2Fs/00000000", parts[1]),
        ("aff4%3A%2F%2Fs/00000000.index", parts[2]),
        ("aff4%3A%2F%2Fm/map", parts[3]),
        ("aff4%3A%2F%2Fm/idx", parts[4]),
        ("aff4%3A%2F%2Fs/00000000.blockHash.md5", parts[1]),
    ];
    let dir = std::env::temp_dir().join(format!("oexplore-fuzz-aff4-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("conteneur.aff4");
    if std::fs::write(&path, zip(&entries, "aff4://v")).is_err() {
        return;
    }
    if let Ok(ev) = oexplore_engine::open_evidence(&path, &|_, _, _| {}) {
        let mut buf = vec![0u8; 1 << 16];
        let mut pos = 0u64;
        // Lecture bornée : une taille annoncée démesurée ne doit pas bloquer la cible.
        while pos < ev.source.len().min(16 << 20) {
            match ev.source.read_at(pos, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => pos += n as u64,
            }
        }
        // Vérification bornée de même : un disque reconstitué démesuré se vérifierait sans fin.
        if let Some(v) = ev.verifier.as_ref().filter(|_| ev.source.len() <= 16 << 20) {
            let _ = v.verify(&std::sync::atomic::AtomicBool::new(false), &|_, _| {});
        }
    }
});

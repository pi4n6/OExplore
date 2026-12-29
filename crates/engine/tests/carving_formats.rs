//! Carving de tous les formats reconnus : chacun est retrouvé à l'octet près,
//! sous son extension et son type, avec le niveau de fiabilité qui lui revient.
//!
//! Le jeu d'essai (`fixtures/carving.tar.gz`) est fait de fichiers écrits par
//! les outils de chaque format, et, pour ceux qu'aucun outil libre n'écrit, de
//! fichiers réduits à leur structure ; voir `fixtures/fabrication/carving.sh`
//! et `carving.py`. Les formats éprouvés avec des fichiers fabriqués dans le
//! code le sont par `carve.rs`.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use oexplore_engine::carve::{self, CarveOptions, Reliability};
use oexplore_engine::catalog::{Catalog, DataLoc, Volume};
use oexplore_engine::sig::{self, by_name, FileType};
use oexplore_engine::source::ImageSource;
use oexplore_engine::volume::FsKind;

/// Un support : des morceaux à leur place, des zéros partout ailleurs.
struct Support {
    morceaux: Vec<(u64, Arc<[u8]>)>,
    len: u64,
}

impl ImageSource for Support {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
        let buf = &mut buf[..n];
        buf.fill(0);
        for (at, m) in &self.morceaux {
            let (a, b) = (offset.max(*at), (offset + n as u64).min(at + m.len() as u64));
            if a < b {
                buf[(a - offset) as usize..(b - offset) as usize].copy_from_slice(&m[(a - at) as usize..(b - at) as usize]);
            }
        }
        Ok(n)
    }
}

/// Bruit dont aucun secteur ne commence comme un fichier.
fn bruit(n: usize) -> Arc<[u8]> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut v: Vec<u8> = (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    v.chunks_mut(512).for_each(|s| s[..2].copy_from_slice(&[0x81, 0x99]));
    v.into()
}

fn volume(morceaux: Vec<(u64, Arc<[u8]>)>, len: u64) -> Volume {
    let mut catalog = Catalog::new();
    catalog.finish();
    Volume {
        index: 0,
        naming: Default::default(),
        offset: 0,
        len,
        part_type: String::new(),
        part_name: String::new(),
        fs: FsKind::Unknown,
        label: String::new(),
        cluster_size: 4096,
        source: Arc::new(Support { morceaux, len }),
        catalog,
        free_runs: Vec::new().into(),
        notes: Vec::new(),
        external: None,
        encryption: None,
        container: None,
        unlock: None,
        params: Vec::new(),
    }
}

/// Un fichier retrouvé.
#[derive(Clone, Debug)]
struct Trouve {
    pos: u64,
    len: u64,
    niveau: Reliability,
    nom: String,
    genre: &'static str,
}

fn carver(vol: Volume, options: &CarveOptions) -> Vec<Trouve> {
    let vol = Arc::new(vol);
    let out = carve::run(&vol, options, &AtomicBool::new(false), &|_, _| {}).unwrap();
    let total = out.report.found() as usize;
    assert_eq!(total, out.nodes.len(), "le bilan compte tout ce qui est rendu");
    let g = carve::graft(&vol, out.nodes);
    let mut l: Vec<Trouve> = (0..g.catalog.nodes.len() as u32)
        .filter_map(|i| {
            let n = g.node(i);
            let niveau = carve::reliability(n)?;
            let DataLoc::Runs(r) = &n.data else { panic!("un fichier carvé est un extent de la source") };
            assert!(r.len() == 1 && r[0].len == n.size && r[0].offset + n.size <= g.len, "{} déborde", n.name);
            assert_eq!(g.node(n.parent).name, niveau.folder());
            // Un fichier dont la fin n'est pas établie n'est jamais dit complet.
            assert_eq!(g.completeness(i).is_complete(), matches!(niveau, Reliability::Verified | Reliability::Consistent), "{}", n.name);
            Some(Trouve { pos: r[0].offset, len: n.size, niveau, nom: n.name.clone(), genre: sig::identify_in(&g, i).0.type_name() })
        })
        .collect();
    l.sort_by_key(|t| t.pos);
    assert_eq!(l.len(), total);
    l
}

type Jeu = HashMap<String, (Arc<[u8]>, u64)>;

/// Le jeu d'essai : contenu et taille de chaque fichier (les zéros de la fin
/// des grandes images n'y sont pas).
fn jeu() -> &'static Jeu {
    static JEU: OnceLock<Jeu> = OnceLock::new();
    JEU.get_or_init(|| {
        let gz = include_bytes!("fixtures/carving.tar.gz");
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut tar).unwrap();
        let mut jeu = Jeu::new();
        let texte = |b: &[u8]| String::from_utf8_lossy(b).trim_matches(['\0', ' ']).to_string();
        let mut p = 0;
        while p + 512 <= tar.len() && tar[p] != 0 {
            let h = &tar[p..p + 512];
            let len = usize::from_str_radix(&texte(&h[124..136]), 8).unwrap();
            if h[156] == b'0' {
                let nom = texte(&h[..100]).trim_start_matches("./").to_string();
                jeu.insert(nom, (tar[p + 512..p + 512 + len].into(), len as u64));
            }
            p += 512 + len.next_multiple_of(512);
        }
        let tailles = jeu.remove("tailles.txt").expect("tailles.txt").0;
        for l in String::from_utf8_lossy(&tailles).lines() {
            let (nom, taille) = l.split_once('\t').unwrap();
            jeu.get_mut(nom).unwrap().1 = taille.parse().unwrap();
        }
        jeu
    })
}

/// Ce que donne chaque fichier du jeu : fin du nom, niveau, écart de longueur, type.
struct Attendu {
    fichier: &'static str,
    fin: &'static str,
    niveau: Reliability,
    ecart: i64,
    genre: &'static str,
}

fn attendus() -> Vec<Attendu> {
    include_str!("fixtures/carving-attendu.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let c: Vec<&'static str> = l.split('\t').collect();
            let niveau = match c[2] {
                "fiable" => Reliability::Verified,
                "probable" => Reliability::Consistent,
                "estimée" => Reliability::Estimated,
                autre => panic!("niveau {autre}"),
            };
            Attendu { fichier: c[0], fin: c[1], niveau, ecart: c[3].parse().unwrap(), genre: c[4] }
        })
        .collect()
}

const DEBUT: u64 = 16 * 512;

/// Chaque fichier seul, entre deux étendues de bruit, puis suivi d'une zone
/// vide ; le reste de son dernier secteur est à zéro, comme l'écrivent les
/// systèmes. Une fin estimée n'est juste que dans le second cas.
#[test]
fn chaque_format_a_l_octet_pres() {
    let mut ecarts = Vec::new();
    let mut vus = HashSet::new();
    for a in attendus() {
        let (contenu, taille) = jeu().get(a.fichier).unwrap_or_else(|| panic!("{} absent du jeu d'essai", a.fichier));
        assert!(vus.insert(a.fichier));
        let apres = (DEBUT + taille).next_multiple_of(512);
        for vide in [false, true] {
            // Les plus grandes images, une fois suffit.
            if !vide && *taille > 20 << 20 {
                continue;
            }
            let mut morceaux = vec![(0, bruit(DEBUT as usize)), (DEBUT, contenu.clone())];
            if !vide {
                morceaux.push((apres, bruit(64 << 10)));
            }
            let l = carver(volume(morceaux, apres + (64 << 10)), &CarveOptions::default());
            let Some(t) = l.iter().find(|t| t.pos == DEBUT) else {
                ecarts.push(format!("{} (vide : {vide}) : non retrouvé ; {l:?}", a.fichier));
                continue;
            };
            let ecart = t.len as i64 - *taille as i64;
            let longueur = if a.niveau == Reliability::Estimated && !vide { ecart >= a.ecart } else { ecart == a.ecart };
            let suffixe = if a.niveau == Reliability::Estimated { "_estime" } else { "" };
            if !longueur || t.niveau != a.niveau || t.genre != a.genre || t.nom != format!("f{DEBUT:012X}{suffixe}{}", a.fin) {
                ecarts.push(format!("{} (vide : {vide}) : écart {ecart} au lieu de {} ; {t:?}", a.fichier, a.ecart));
            }
        }
    }
    assert!(ecarts.is_empty(), "{} écart(s) :\n{}", ecarts.len(), ecarts.join("\n"));
    let oublies: Vec<&String> = jeu().keys().filter(|k| !vus.contains(k.as_str())).collect();
    assert!(oublies.is_empty(), "fichiers sans attendu : {oublies:?}");
}

/// Aucun format n'est annoncé sans avoir été retrouvé au moins une fois par un
/// essai : ici, dans `carve.rs`, ou l'une des rares exceptions dites.
#[test]
fn tous_les_formats_sont_eprouves() {
    let mut vus: HashSet<&str> = HashSet::new();
    let mut voir = |t: &'static FileType| {
        vus.insert(t.root().name);
    };
    attendus().iter().filter_map(|a| by_name(a.genre)).for_each(&mut voir);
    // Fabriqués par `carve.rs`.
    for n in [
        "Journal d'événements (EVTX)",
        "Fragment de journal EVTX",
        "Journal d'événements ancien (EVT)",
        "Ruche de registre",
        "Raccourci Windows",
        "Prefetch",
        "Minividage Windows (minidump)",
        "Exécutable Windows (PE)",
        "Exécutable ELF",
        "Liste de propriétés binaire (bplist)",
        "Canon RAW 3 (CR3)",
        "Panasonic RAW (RW2)",
        // Formats fabriqués plus bas dans cet essai.
        "Image disque Apple (DMG)",
        "HTML",
        "JSON",
        "XML",
        "RTF",
        "Script",
        "Message EML",
        "Données bencodées (BitTorrent)",
        "Index IE (index.dat)",
        // Dans le jeu (`a.url`) ; l'application lui donne son type d'après son extension.
        "Raccourci Internet (.url)",
    ] {
        voir(by_name(n).unwrap_or_else(|| panic!("{n} n'est pas dans la table")));
    }
    // Validés par le même parcours qu'un format éprouvé, ou contrôlés sur de
    // vrais fichiers qui ne peuvent pas être mis dans le dépôt.
    const SANS_ESSAI: &[&str] = &[
        "Olympus RAW (ORF)",
        "Canon RAW (CRW)",
        "Vidéosurveillance Hikvision",
        "OneNote",
        "Outlook PST",
        "Outlook OST",
        "Outlook (PST/OST)",
        "Outlook Express (DBX)",
        "Saisie semi-automatique Outlook (NK2)",
        "Lotus Notes (NSF)",
        "Cookies WebKit (binarycookies)",
        "Table MFT (NTFS)",
        "Journal $LogFile (NTFS)",
        "Index de dossier NTFS ($I30)",
        "Journal OneDrive (ODL)",
        "Liste de raccourcis personnalisée (Jump List)",
        "Journal systemd (journald)",
        "Réglages de dossier Finder (.DS_Store)",
        "Journal FSEvents",
        "Journal ASL (macOS ancien)",
        "Index Spotlight (store.db)",
        "Paquet RPM",
        "Base ESE",
        "Base Access (MDB, ACCDB)",
        "Volume physique LVM",
        "Conteneur APFS",
        "Trousseau Apple (keychain)",
        "Police TrueType / OpenType",
        "Collection de polices (TTC)",
        "Police web (WOFF)",
        "XML compilé Android (AXML)",
    ];
    let manque: Vec<&str> = carve::supported().iter().filter(|t| t.base.is_empty() && !vus.contains(t.name) && !SANS_ESSAI.contains(&t.name)).map(|t| t.name).collect();
    assert!(manque.is_empty(), "formats annoncés mais jamais éprouvés : {manque:#?}");
    let trop: Vec<&&str> = SANS_ESSAI.iter().filter(|n| vus.contains(**n)).collect();
    assert!(trop.is_empty(), "éprouvés, à ôter des exceptions : {trop:?}");
}

/// Place des fichiers sur des secteurs, le reste du dernier à zéro, séparés par
/// du bruit ; rend le support et leurs positions.
fn poser(fichiers: &[&[u8]]) -> (Volume, Vec<u64>) {
    let mut morceaux = vec![(0u64, bruit(1024))];
    let (mut p, mut at) = (1024u64, Vec::new());
    for f in fichiers {
        at.push(p);
        morceaux.push((p, (*f).into()));
        p = (p + f.len() as u64).next_multiple_of(512);
        morceaux.push((p, bruit(1024)));
        p += 1024;
    }
    (volume(morceaux, p), at)
}

/// Les formats de texte n'ont ni signature ni longueur : leur structure ferme
/// les uns, les zéros du dernier secteur arrêtent les autres, et un bout de
/// texte au milieu de données n'est pas un fichier.
#[test]
fn textes() {
    let html = b"<!DOCTYPE html>\n<html><head><title>Essai</title></head><body>caf\xC3\xA9</body></html>\n".as_slice();
    let json = br#"{"a": [1, 2, {"b": "}"}], "c": "\"{"}"#.as_slice();
    let lignes = b"{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n".as_slice();
    let xml = b"<?xml version=\"1.0\"?>\n<!DOCTYPE a [<!ELEMENT a (a|b)*>]>\n<!-- <a> --><a><a x=\"1\"/><b>1</b><a>2</a></a>\n<!-- fin -->\n".as_slice();
    let latin = b"R\xE9sum\xE9 de la r\xE9union du 3 ao\xFBt : tout est pr\xEAt, m\xEAme la salle.\r\n".as_slice();
    let utf16: Vec<u8> = "\u{FEFF}Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Essai]\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let eml = b"From: a@example.org\r\nTo: b@example.org\r\nSubject: essai\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"xYz\"\r\n\r\n--xYz\r\n\r\nBonjour\r\n--xYz--\r\n".as_slice();
    let rtf = b"{\\rtf1\\ansi {\\b gras} \\{ \\'e9 {\\pict\\bin4 }}}\0} fin}reste".as_slice();
    let torrent = b"d8:announce20:http://example.org/a4:infod6:lengthi12e4:name5:a.txt12:piece lengthi16384e6:pieces20:01234567890123456789ee".as_slice();
    let script = b"#!/bin/sh\necho bonjour\n".as_slice();
    let vcard = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Essai\r\nEND:VCARD\r\n".as_slice();
    let page = |t: &str| [b"var page = '".as_slice(), t.as_bytes(), b"';\nfunction suite() { return page; }\n"].concat();
    let js = page("<html><body></body></html>");
    let (vol, at) = poser(&[html, json, lignes, xml, latin, &utf16, eml, rtf, torrent, script, vcard, &js]);
    let l = carver(vol, &CarveOptions::default());
    let vus: Vec<(u64, u64, &str, bool)> = l.iter().map(|t| (t.pos, t.len, t.genre, t.niveau == Reliability::Consistent)).collect();
    // Dans le RTF, quatre octets binaires dont des accolades ; « reste » n'est pas à lui.
    let fin_rtf = rtf.len() as u64 - 5;
    let long = |f: &[u8]| f.len() as u64;
    assert_eq!(
        vus,
        [
            (at[0], long(html), "HTML", true),
            (at[1], long(json), "JSON", true),
            (at[2], long(lignes), "JSON", true),
            (at[3], long(xml), "XML", true),
            (at[4], long(latin), "Texte", false),
            (at[5], long(&utf16), "Export de registre (.reg)", false),
            (at[6], long(eml), "Message EML", true),
            (at[7], fin_rtf, "RTF", true),
            (at[8], long(torrent), "Torrent (.torrent)", true),
            (at[9], long(script), "Script", false),
            (at[10], long(vcard), "Contact vCard", true),
            // Une page citée dans un script : le script entier, pas la page.
            (at[11], long(&js), "HTML", false),
        ],
        "{l:#?}"
    );
    assert_eq!((l[0].nom.as_str(), l[4].nom.as_str()), ("f000000000400.html", format!("f{:012X}_estime.txt", at[4]).as_str()));

    // Du texte suivi d'octets quelconques dans le même secteur : une étiquette dans des données.
    let mut melange = b"Copyright (c) essai, tous droits reserves, version 3".to_vec();
    melange.extend_from_slice(&bruit(900));
    let court = b"nom\0";
    // Les accolades d'un bout de programme ne font pas un document JSON.
    let mut bout = b"{\"a\":1};".to_vec();
    bout.extend_from_slice(&bruit(700));
    let (vol, _) = poser(&[&melange, court, &bout, &[b' '; 600]]);
    let l = carver(vol, &CarveOptions::default());
    assert!(l.is_empty(), "{l:?}");
}

/// Reconnus à leur pied (DMG, à toute position), ou à un en-tête dont la
/// longueur est ailleurs.
#[test]
fn pieds_et_tailles_ecrites() {
    // Image disque d'Apple : données, table XML, puis le pied, qui n'est pas aligné.
    let mut pied = vec![0u8; 512];
    pied[..12].copy_from_slice(b"koly\0\0\0\x04\0\0\x02\0");
    pied[32..40].copy_from_slice(&1000u64.to_be_bytes());
    pied[216..224].copy_from_slice(&1000u64.to_be_bytes());
    pied[224..232].copy_from_slice(&333u64.to_be_bytes());
    let mut dmg = bruit(1000).to_vec();
    dmg.extend(std::iter::repeat_n(b'x', 333));
    dmg.extend_from_slice(&pied);
    // index.dat : la longueur du fichier dans l'en-tête.
    let mut index = vec![0u8; 0x8000];
    index[..28].copy_from_slice(b"Client UrlCache MMF Ver 5.2\0");
    index[0x1C..0x20].copy_from_slice(&0x8000u32.to_le_bytes());
    index[0x7000] = 1;
    let (vol, at) = poser(&[&dmg, &index]);
    let l = carver(vol, &CarveOptions::default());
    let vus: Vec<(u64, u64, &str)> = l.iter().map(|t| (t.pos, t.len, t.genre)).collect();
    assert_eq!(vus, [(at[0], dmg.len() as u64, "Image disque Apple (DMG)"), (at[1], 0x8000, "Index IE (index.dat)")], "{l:?}");
}

/// Choisir des types : une variante se cherche seule, sans son format commun ;
/// un format décoché ne ressort pas sous un autre.
#[test]
fn types_choisis() {
    let contenu = |n: &str| jeu()[n].0.clone();
    let (zip, odt, xlsx, mp4) = (contenu("a.zip"), contenu("z.odt"), contenu("z.xlsx"), contenu("film.mp4"));
    let fichiers: [&[u8]; 4] = [&zip, &odt, &xlsx, &mp4];
    let chercher = |noms: &[&str]| {
        let (vol, _) = poser(&fichiers);
        let types: Vec<&'static FileType> = carve::supported().iter().copied().filter(|t| noms.contains(&t.name)).collect();
        assert_eq!(types.len(), noms.len(), "{noms:?}");
        carver(vol, &CarveOptions { types, ..Default::default() }).iter().map(|t| t.genre).collect::<Vec<_>>()
    };
    assert_eq!(chercher(&["Excel (XLSX)"]), ["Excel (XLSX)"]);
    assert_eq!(chercher(&["ZIP"]), ["ZIP"]);
    assert_eq!(chercher(&["ZIP", "OpenDocument"]), ["ZIP", "OpenDocument"]);
    // Le MP4 commence aussi comme les autres fichiers « ftyp » : décoché, il n'est pas pris pour l'un d'eux.
    assert!(chercher(&["QuickTime", "3GP", "M4A", "Texte"]).is_empty());
    // Une liste vide vaut « tous ».
    assert_eq!(chercher(&[]), ["ZIP", "OpenDocument", "Excel (XLSX)", "MP4"]);
}

/// Un disque ou un volume retrouvé n'emporte pas ses fichiers : ils sont
/// cherchés aussi. Le système de fichiers du volume examiné, lui, n'est pas une
/// découverte.
#[test]
fn dans_un_volume_retrouve() {
    let (iso, taille) = &jeu()["a.iso"];
    let mut iso = iso.to_vec();
    iso.resize(*taille as usize, 0);
    let png = jeu()["image.png"].0.clone();
    // Un PNG posé dans un secteur libre de l'image.
    let libre = iso.len() - 100 * 2048;
    iso[libre..libre + png.len()].copy_from_slice(&png);
    iso[libre + png.len()..libre + png.len().next_multiple_of(512)].fill(0);
    let (vol, at) = poser(&[&iso]);
    let l = carver(vol, &CarveOptions::default());
    assert!(l.iter().any(|t| t.pos == at[0] && t.len == *taille && t.genre == "Image ISO 9660"), "{l:?}");
    assert!(l.iter().any(|t| t.pos == at[0] + libre as u64 && t.genre == "PNG" && t.niveau == Reliability::Verified), "{l:?}");
    // La même image, comme volume : ni elle ni la copie d'un super-bloc.
    let len = iso.len() as u64;
    let l = carver(volume(vec![(0, iso.into())], len), &CarveOptions::default());
    assert!(l.iter().all(|t| t.genre != "Image ISO 9660") && l.iter().any(|t| t.genre == "PNG"), "{l:?}");
}

/// Rien dans des octets au hasard, ni dans une zone vide.
#[test]
fn rien_dans_le_bruit() {
    let mut x = 0x0123_4567_89AB_CDEFu64;
    let hasard: Vec<u8> = (0..(24 << 20) / 8)
        .flat_map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes()
        })
        .collect();
    let len = hasard.len() as u64;
    let l = carver(volume(vec![(0, hasard.into())], len + (4 << 20)), &CarveOptions::default());
    assert!(l.is_empty(), "{l:?}");
}

/// Les fichiers du jeu, abîmés au hasard : ni panique (les calculs débordants en
/// sont une ici), ni résultat hors du support.
#[test]
fn fichiers_abimes() {
    let mut petits: Vec<&(Arc<[u8]>, u64)> = jeu().values().filter(|(b, n)| b.len() as u64 == *n && *n < 64 << 10).collect();
    petits.sort_by_key(|(b, _)| (b.len(), b[0], b[b.len() / 2]));
    let mut x = 77u64;
    let mut tirer = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) as usize % n.max(1)
    };
    for tour in 0..12 {
        for (contenu, _) in &petits {
            let mut b = contenu.to_vec();
            for _ in 0..1 + tirer(4) {
                // Surtout l'en-tête : c'est là que sont les longueurs.
                let borne = [64, 512, b.len()][tirer(3)].min(b.len());
                let i = tirer(borne);
                let fin = (i + [1, 4, 8][tirer(3)]).min(b.len());
                let v = [0xFF, 0, 0x7F, tirer(256) as u8][tirer(4)];
                b[i..fin].fill(v);
            }
            if tour % 4 == 3 {
                b.truncate(1 + tirer(b.len()));
            }
            carver(poser(&[&b]).0, &CarveOptions::default());
        }
    }
}

/// Le même support, dont un secteur sur mille ne se lit pas (octets remplacés,
/// signalés comme le fait une E01 abîmée) et qui cesse de répondre après `panne`.
struct Capricieux {
    support: Support,
    panne: u64,
}

impl Capricieux {
    /// Secteurs illisibles de [`offset`, `offset + len`), réduits à cette plage.
    fn abimes(offset: u64, len: u64) -> impl Iterator<Item = (u64, u64)> {
        const PAS: u64 = 1009 * 512;
        (offset / PAS..=(offset + len) / PAS).map(|k| k * PAS + 5120).map(move |a| (a.max(offset), (a + 512).min(offset + len))).filter(|(a, b)| a < b)
    }
}

impl ImageSource for Capricieux {
    fn len(&self) -> u64 {
        self.support.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset + buf.len() as u64 > self.panne {
            return Err(std::io::Error::other("support débranché"));
        }
        let n = self.support.read_at(offset, buf)?;
        for (a, b) in Capricieux::abimes(offset, n as u64) {
            buf[(a - offset) as usize..(b - offset) as usize].fill(0);
            oexplore_engine::source::note_filled(b - a);
        }
        Ok(n)
    }
    fn missing(&self, offset: u64, len: u64) -> u64 {
        Capricieux::abimes(offset, len).map(|(a, b)| b - a).sum()
    }
}

/// P3 de la revue du 27 décembre : le balayage réparti sur plusieurs fils rend
/// exactement ce que rend un seul, dans le même ordre et avec le même bilan,
/// où que tombent les limites des morceaux que les fils se partagent.
#[test]
fn balayage_identique_sur_plusieurs_fils() {
    use oexplore_engine::catalog::{Node, Run, Status, ROOT};
    let mut fichiers: Vec<_> = jeu().iter().filter(|(_, (b, n))| b.len() as u64 == *n && *n < 6 << 20).collect();
    fichiers.sort_by_key(|f| f.0);
    let mut x = 0xC0FF_EE00_1234_5678u64;
    let mut tirer = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) % n
    };
    // Image disque d'Apple : seul son pied la montre, où qu'il tombe.
    let mut pied = [0u8; 512];
    pied[..12].copy_from_slice(b"koly\0\0\0\x04\0\0\x02\0");
    pied[32..40].copy_from_slice(&700_321u64.to_be_bytes());
    let dmg = [&bruit(700_321)[..], &pied].concat();
    let grand = bruit(5 << 20);
    let mut octets = bruit(3 * 512).to_vec();
    let mut debuts = Vec::new();
    while octets.len() < 48 << 20 {
        let b = &fichiers[tirer(fichiers.len() as u64) as usize].1.0;
        debuts.push((octets.len() as u64, b.len() as u64));
        octets.extend_from_slice(b);
        octets.resize(octets.len().next_multiple_of(512), 0);
        match tirer(12) {
            0 => octets.extend_from_slice(&grand[..512 * (1 + tirer(9000) as usize)]),
            1 => octets.resize(octets.len() + 512 * (1 + tirer(4000) as usize), 0),
            2 => octets.extend_from_slice(b"du texte ordinaire, sur plusieurs lignes\r\n".repeat(1 + tirer(3000) as usize).as_slice()),
            3 => octets.extend_from_slice(&dmg),
            _ => {}
        }
        octets.resize(octets.len().next_multiple_of(512), 0);
    }
    let len = octets.len() as u64;
    let octets: Arc<[u8]> = octets.into();

    // Le volume entier ; un espace libre très fragmenté, avec des fichiers déjà
    // connus ; un support qui s'arrête de répondre en route.
    let entier = CarveOptions::default();
    let large = CarveOptions { align: 4096, ..CarveOptions::default() };
    let mut libres = Vec::new();
    let mut p = 0u64;
    while p < len {
        let n = if tirer(20) == 0 { (9 << 20) + 512 * tirer(5000) } else { 512 * (1 + tirer(300)) }.min(len - p);
        libres.push(Run { offset: p, len: n, sparse: false });
        p += n + 512 * (1 + tirer(5));
    }
    let connus: Vec<(u64, u64)> = debuts.iter().step_by(5).copied().collect();
    let scenarios: Vec<(&str, u64, &CarveOptions, bool)> = vec![("entier", u64::MAX, &entier, false), ("pas de 4 Kio", u64::MAX, &large, false), ("fragmenté", u64::MAX, &entier, true), ("panne", 30 << 20, &entier, false)];
    let mut illisibles = 0;
    for (nom, panne, options, fragmente) in scenarios {
        let mut vol = volume(Vec::new(), len);
        vol.source = Arc::new(Capricieux { support: Support { morceaux: vec![(0, octets.clone())], len }, panne });
        if fragmente {
            vol.fs = FsKind::Ntfs;
            vol.free_runs = libres.clone().into();
            for (k, &(offset, n)) in connus.iter().enumerate() {
                let mut node = Node::dir(ROOT, format!("connu{k}"), Status::Deleted);
                node.is_dir = false;
                node.size = n;
                node.data = DataLoc::Runs(vec![Run { offset, len: n, sparse: false }].into());
                vol.catalog.nodes.push(node);
            }
            vol.catalog.finish();
        }
        let mut attendu = None;
        for fils in [1, 2, 3, 8] {
            oexplore_engine::limits::set_threads(fils);
            let out = carve::run(&vol, options, &AtomicBool::new(false), &|_, _| {}).unwrap();
            oexplore_engine::limits::set_threads(0);
            let mut texte = format!("{:?}\n", out.report);
            for n in &out.nodes {
                texte.push_str(&format!("{} {} {:x} {:?}\n", n.name, n.size, n.flags, n.data));
            }
            assert!(out.nodes.len() > 40, "{nom} : {}", out.nodes.len());
            assert_eq!(out.report.stopped.is_some(), panne != u64::MAX, "{nom}");
            illisibles += out.nodes.iter().filter(|n| n.flags & carve::F_CARVE_UNREADABLE != 0).count();
            let premier = attendu.get_or_insert_with(|| texte.clone());
            let ecart = premier.lines().zip(texte.lines()).find(|(a, b)| a != b);
            assert!(*premier == texte, "{nom}, {fils} fils : {ecart:?}");
        }
    }
    assert!(illisibles > 0, "un fichier retrouvé dans la plage abîmée le dit");
}

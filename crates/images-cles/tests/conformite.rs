//! Images clés décodées par la crate, comparées à ffmpeg.
//!
//! Les vidéos et les empreintes attendues viennent de
//! `fixtures/fabrication/videos.sh` (et `jm.sh`) : pour chaque paquet que
//! ffprobe dit image clé, sa position, sa longueur, et le SHA-256 des plans
//! YCbCr que ffmpeg en décode. HEVC et H.264 sont définis au bit près ;
//! MPEG-1/2, MPEG-4 Part 2, H.263, Sorenson Spark et les MPEG-4 de Microsoft
//! le sont à la transformée inverse près, que la crate reprend de ffmpeg : la
//! crate doit donner les mêmes empreintes, comme pour DV, ProRes (IDCT de
//! ffmpeg) et VP8 (défini au bit près). Ce que l'encodeur de ffmpeg n'écrit
//! pas (prédiction AC, tranches et tables RL par macrobloc des MPEG-4 de
//! Microsoft, mode trame de la dernière rangée DVCPRO HD…) vient d'un ffmpeg
//! modifié (`fabrication/ffmpeg-essais.sh`), ce que libvpx n'écrit pas
//! (netteté, segments… des images clés VP8) de `fabrication/vp8_essais.py` ;
//! le ffmpeg ordinaire en donne les empreintes. Les vidéos DV, volumineuses,
//! sont compressées (`.gz`) : `fixture` les décompresse.
//!
//! H.264 que ffmpeg ne décode pas (11 et 13 bits, monochrome dont la
//! chrominance déclarée n'a pas la profondeur de la luminance) : empreintes du
//! décodeur de référence JM (`attendu-jm.txt`, `fabrication/jm_attendu.py`).
//!
//! Theora (libtheora), WMV3 et VC-1 (images intra de
//! `fabrication/vc1_essais.py`, aucun encodeur libre n'en écrivant) sont
//! définis au bit près ; leurs images BI et les débordements de Theora sont
//! dans `attendu-theora-vc1.txt`. RealVideo 1 et G2 (encodeur de ffmpeg et
//! `fabrication/rv_essais.py`) le sont à la transformée inverse près ;
//! RealVideo 8, 9 et 10 (images intra de `fabrication/rv34_essais.py`) au
//! bit près, les débordements de leur déquantification dans
//! `attendu-rv.txt`.
//!
//! AV1 (libaom, rav1e, SVT-AV1, et `fabrication/av1_essais.py` pour les
//! en-têtes que libaom n'écrit pas) est défini au bit près, grain de film
//! compris (celui de libdav1d, qu'applique ffmpeg) ; ses images
//! intra-seules sont dans `attendu-av1.txt`.
//!
//! VP6 (images clés de `fabrication/vp6_essais.py`, aucun encodeur libre
//! n'en écrivant ; VP6, VP6F, VP6A) est défini au bit près ; les
//! débordements de sa déquantification sont dans `attendu-vp6.txt`.
//!
//! Cinepak (encodeur de ffmpeg, et `fabrication/cinepak_essais.py` pour ce
//! qu'il n'écrit pas : bandes, dictionnaires partiels ou hérités, palette en
//! AVI et en QuickTime, Sega FILM…) est défini au bit près ; vidéos à
//! palette : couleurs de la palette, en plans G, B, R.
//!
//! AVIF (images fixes, `attendu-avif.txt`) : plans identiques à ceux de
//! libavif 1.0.4 ; une suite d'images (`avis`) est aussi lue comme une vidéo.
//!
//! Pour les conteneurs dont le codec n'est pas décodé (Screen Video en FLV,
//! FFV1 en AVI), `octets.txt` donne le SHA-256 des octets de chaque image
//! clé tels que ffmpeg les extrait : la crate doit extraire les mêmes
//! (morceaux recollés, tranches réassemblées).

use sha2::{Digest, Sha256};
use oexplore_images_cles::{avif, decoder, decoder_entree, planche, plans_decodes, Codec, Conteneur, Erreur, Extraction, Lecture, Orientation, Temps, Video};

fn fixture(nom: &str) -> Vec<u8> {
    let d = std::fs::read(format!("{}/tests/fixtures/{nom}", env!("CARGO_MANIFEST_DIR"))).expect(nom);
    if !nom.ends_with(".gz") {
        return d;
    }
    let mut o = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&d[..]), &mut o).expect(nom);
    o
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// (fichier, format, position, longueur, empreinte) de `attendu.txt`.
fn attendu() -> Vec<(String, String, u64, u32, String)> {
    attendu_de("attendu.txt")
}

fn attendu_de(nom: &str) -> Vec<(String, String, u64, u32, String)> {
    let texte = String::from_utf8(fixture(nom)).unwrap();
    texte
        .lines()
        .map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            (c[0].to_string(), c[1].to_string(), c[2].parse().unwrap(), c[3].parse().unwrap(), c[4].to_string())
        })
        .collect()
}

fn codec_attendu(f: &str) -> Codec {
    if f.starts_with("hevc") {
        Codec::Hevc
    } else if f.starts_with("h264") || f.starts_with("jm-") {
        Codec::H264
    } else if f.starts_with("mpeg2") || f.starts_with("mpeg1") || f.starts_with("vcd") {
        Codec::Mpeg2
    } else if f.starts_with("h263") {
        Codec::H263
    } else if f.starts_with("sorenson") {
        Codec::Sorenson
    } else if f.starts_with("msmpeg4v2") {
        Codec::MsMpeg4(2)
    } else if f.starts_with("divx3") {
        Codec::MsMpeg4(3)
    } else if f.starts_with("wmv1") {
        Codec::MsMpeg4(4)
    } else if f.starts_with("wmv2") {
        Codec::MsMpeg4(5)
    } else if f.starts_with("dv") {
        Codec::Dv
    } else if f.starts_with("prores") {
        Codec::ProRes
    } else if f.starts_with("vp8") {
        Codec::Vp8
    } else if f.starts_with("vp9") {
        Codec::Vp9
    } else if f.starts_with("theora") {
        Codec::Theora
    } else if f.starts_with("wmv3") {
        Codec::Wmv3
    } else if f.starts_with("vc1") {
        Codec::Vc1
    } else if f.starts_with("rv10") {
        Codec::Rv10
    } else if f.starts_with("rv20") {
        Codec::Rv20
    } else if f.starts_with("rv30") {
        Codec::Rv30
    } else if f.starts_with("rv40") {
        Codec::Rv40
    } else if f.starts_with("av1") || f.starts_with("avif") {
        Codec::Av1
    } else if f.starts_with("cinepak") {
        Codec::Cinepak
    } else if f.starts_with("vp6a") {
        Codec::Vp6a
    } else if f == "vp6.avi" || f == "vp6.mkv" {
        Codec::Vp6
    } else if f.starts_with("vp6") {
        Codec::Vp6f
    } else {
        Codec::Mpeg4
    }
}

/// Lignes d'une trame (0 : haut, 1 : bas) de plans 4:2:0 de largeur `l`.
fn lignes_de_trame(plans: &[u8], l: usize, parite: usize) -> Vec<u8> {
    let h = plans.len() * 2 / 3 / l;
    let lc = l.div_ceil(2);
    let (y, c) = plans.split_at(l * h);
    let mut out: Vec<u8> = (parite..h).step_by(2).flat_map(|k| y[k * l..(k + 1) * l].to_vec()).collect();
    for plan in [&c[..c.len() / 2], &c[c.len() / 2..]] {
        out.extend((parite..plan.len() / lc).step_by(2).flat_map(|k| plan[k * lc..(k + 1) * lc].to_vec()));
    }
    out
}

#[test]
fn identiques_a_ffmpeg_au_pixel_pres() {
    verifier(&attendu(), 367);
}

/// Images que attendu.txt ne donne pas (`attendu-theora-vc1.txt`) : images
/// BI de VC-1 (intra, de type B pour ffmpeg, marquées clés par le
/// conteneur ou reconnues au contenu) ; images Theora dont les coefficients
/// débordent, où la crate suit le code C de ffmpeg (`-cpuflags 0`) et non
/// sa transformée en assembleur x86.
#[test]
fn theora_vc1_hors_de_attendu() {
    let a = attendu_de("attendu-theora-vc1.txt");
    assert_eq!(a.len(), 14);
    verifier(&a, 4);
}

/// RealVideo 8, 9 et 10 dont la déquantification déborde de 16 bits
/// (`attendu-rv.txt`) : la crate suit le code C de ffmpeg (`-cpuflags 0`),
/// dont la transformée en assembleur x86 diffère.
#[test]
fn realvideo_hors_de_attendu() {
    let a = attendu_de("attendu-rv.txt");
    assert_eq!(a.len(), 10);
    verifier(&a, 2);
}

/// AV1 dont les transformées débordent (`attendu-av1-c.txt`) : la crate suit
/// le code C de libdav1d (`fabrication/dav1d_c.c`), dont l'assembleur, celui
/// que ffmpeg emploie, diffère alors.
#[test]
fn av1_comme_le_code_c_de_libdav1d() {
    let a = attendu_de("attendu-av1-c.txt");
    assert_eq!(a.len(), 3);
    verifier(&a, 1);
}

/// AV1 : proportions des pixels tirées de la taille rendue (comme libdav1d :
/// celles qui ramènent l'image à la taille rendue).
#[test]
fn proportions_av1() {
    for (f, i, l, h) in [("av1-essais.ivf", 5, 200, 144), ("av1-superres.ivf", 4, 64, 64), ("av1-essais.ivf", 4, 176, 144)] {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap();
        let img = decoder(&video.echantillon(&data, i).unwrap()).unwrap();
        assert_eq!((img.decodee.largeur, img.decodee.hauteur), (l, h), "{f} n°{i}");
    }
}

/// AV1 sans en-tête de séquence dans l'image : celui de la configuration
/// (`av1C`, après ses 4 premiers octets) le remplace.
#[test]
fn av1_sequence_de_la_configuration() {
    let data = fixture("av1-intra.webm");
    let video = Video::ouvrir(&data).unwrap();
    let e = video.echantillon(&data, 0).unwrap().entree;
    assert_eq!(e.config.first(), Some(&0x81));
    let (fmt, plans) = plans_decodes(&e).unwrap();
    // Retire l'OBU d'en-tête de séquence (type 1) de l'image.
    let (mut o, mut sans) = (0, Vec::new());
    while o < e.donnees.len() {
        let h = e.donnees[o];
        let (mut n, mut k, mut taille) = (o + 1 + ((h >> 2) & 1) as usize, 0, 0usize);
        loop {
            let b = e.donnees[n];
            taille |= ((b & 0x7F) as usize) << (7 * k);
            n += 1;
            k += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if (h >> 3) & 15 != 1 {
            sans.extend_from_slice(&e.donnees[o..n + taille]);
        }
        o = n + taille;
    }
    assert!(sans.len() < e.donnees.len());
    let mut e2 = e.clone();
    e2.donnees = sans;
    assert_eq!(plans_decodes(&e2).unwrap(), (fmt, plans));
    e2.config.clear();
    assert!(plans_decodes(&e2).is_err());
}

/// VP6 aux coefficients énormes, dont la déquantification déborde de 16 bits
/// (`attendu-vp6.txt`) : la crate suit le code C de ffmpeg (`-cpuflags 0`),
/// dont la transformée en assembleur x86 diffère.
#[test]
fn vp6_hors_de_attendu() {
    let a = attendu_de("attendu-vp6.txt");
    assert_eq!(a.len(), 7);
    verifier(&a, 1);
}

/// VP6 : dimensions (macroblocs moins l'ajustement FLV, ou celles du
/// conteneur quand elles s'y arrondissent), image codée de bas en haut (VP6
/// d'AVI), refus des en-têtes invalides, d'une image non clé ou entrelacée,
/// des codes de Huffman sans partition, d'une opacité d'une autre taille ;
/// aucune panique sur un paquet tronqué.
#[test]
fn vp6_dimensions_inversion_et_refus() {
    let ouvrir = |f: &str, i: usize| {
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap();
        v.echantillon(&data, i).unwrap().entree
    };
    let e0 = ouvrir("vp6f.flv", 0);
    assert_eq!((e0.codec, e0.config.as_slice()), (25, &[0u8][..]));
    let dims = |e: &oexplore_images_cles::Entree| {
        let d = decoder_entree(e).unwrap();
        (d.largeur, d.hauteur)
    };
    let mut e = e0.clone();
    assert_eq!(dims(&e), (96, 64));
    e.config = vec![0x3B];
    assert_eq!(dims(&e), (93, 53));
    e.config = vec![0x3B, 0];
    assert_eq!(dims(&e), (96, 64));
    e.config = Vec::new();
    (e.largeur, e.hauteur) = (90, 50);
    assert_eq!(dims(&e), (90, 50));
    (e.largeur, e.hauteur) = (80, 50);
    assert_eq!(dims(&e), (96, 64));
    (e.largeur, e.hauteur) = (90, 66);
    assert_eq!(dims(&e), (96, 64));

    // VP6 d'AVI : mêmes données, lignes de chaque plan dans l'ordre inverse.
    (e.largeur, e.hauteur) = (96, 64);
    let (fmt, a) = plans_decodes(&e).unwrap();
    assert_eq!(fmt, "yuv420p");
    e.codec = 24;
    let (_, b) = plans_decodes(&e).unwrap();
    let inverser = |p: &[u8], l: usize| -> Vec<u8> { p.chunks(l).rev().flatten().copied().collect() };
    let (y, c) = a.split_at(96 * 64);
    let attendu = [inverser(y, 96), inverser(&c[..48 * 32], 48), inverser(&c[48 * 32..], 48)].concat();
    assert_eq!(b, attendu);

    let refus = |e: &oexplore_images_cles::Entree, d: Vec<u8>| {
        let mut e = e.clone();
        e.donnees = d;
        decoder_entree(&e).err().map(|x| x.to_string()).unwrap_or_default()
    };
    let d0 = e0.donnees.clone();
    let mut d = d0.clone();
    d[0] |= 0x80;
    assert!(refus(&e0, d).contains("non clé"));
    let mut d = d0.clone();
    d[1] = 9 << 3 | 6;
    assert!(refus(&e0, d).contains("invalide"));
    let mut d = d0.clone();
    d[1] |= 1;
    assert!(refus(&e0, d).contains("entrelacé"));
    for k in [2, 3] {
        let mut d = d0.clone();
        d[k] = 0;
        assert!(refus(&e0, d).contains("invalide"), "{k}");
    }
    // Codeur booléen épuisé depuis plus de dix macroblocs : refusé, comme
    // par ffmpeg (« End of AC stream reached ») ; un peu moins raccourci,
    // décodé comme par ffmpeg (image seule dans un FLV).
    assert_eq!(d0.len(), 474);
    for n in [118, 237] {
        assert!(refus(&e0, d0[..n].to_vec()).contains("illisible"), "{n}");
    }
    let mut c = e0.clone();
    c.donnees.truncate(355);
    assert_eq!(sha(&plans_decodes(&c).unwrap().1), "8f63c36c3dd5d5a60f3d8bf0e072ce2033bb0586772d7287f7b04a1f55264760");
    // En-tête seul (6 octets) : rien pour le décodeur arithmétique.
    assert!(refus(&e0, d0[..6].to_vec()).contains("invalide"));
    assert!(!refus(&e0, d0[..7].to_vec()).contains("invalide"));
    for n in 0..d0.len() {
        let mut e = e0.clone();
        e.donnees.truncate(n);
        let _ = decoder_entree(&e);
    }
    // Huffman : partition à part (décalage à 2 : aucune), au-delà du paquet.
    let h = ouvrir("vp6-huffman.flv", 0);
    let mut d = h.donnees.clone();
    d[2..4].copy_from_slice(&[0, 2]);
    assert!(refus(&h, d).contains("Huffman sans partition"));
    let mut d = h.donnees.clone();
    d[2..4].copy_from_slice(&[0xFF, 0xFF]);
    assert!(refus(&h, d).contains("invalide"));
    let mut d = h.donnees.clone();
    let n = d.len() as u16;
    d[2..4].copy_from_slice(&n.to_be_bytes());
    assert!(refus(&h, d.clone()).contains("illisible"));
    d[2..4].copy_from_slice(&(n + 1).to_be_bytes());
    assert!(refus(&h, d).contains("invalide"));
    // Codes de Huffman raccourcis d'un à trois octets, comme ffmpeg (image
    // seule dans un FLV) : refusés dès qu'un jeton reste à lire une fois les
    // données épuisées (ffmpeg n'y lit pas les zéros qui suivent) ; sinon,
    // les derniers bits manquants lus à zéro.
    let acceptees = [
        ((2, 1), "c099fd53806977d1ad1350fed9e944c7c791ae722e0ce7e26485b285ae451f2d"),
        ((4, 1), "449e25175b3da0762874050cefc29994f3cba4e2d2e6cb02f837802af7cd6bfd"),
        ((5, 1), "1a7aab617785627452eb19ababc1aab3d829327028deea348188a2a21e2e62e3"),
    ];
    for i in 0..9 {
        let e = ouvrir("vp6-huffman.flv", i);
        for k in 1..4 {
            let mut c = e.clone();
            c.donnees.truncate(e.donnees.len() - k);
            match acceptees.iter().find(|a| a.0 == (i, k)) {
                Some((_, empreinte)) => assert_eq!(sha(&plans_decodes(&c).unwrap().1), *empreinte, "vp6-huffman.flv n°{i}, {k} octets de moins"),
                None => assert!(refus(&e, c.donnees).contains("illisible"), "vp6-huffman.flv n°{i}, {k} octets de moins"),
            }
        }
    }
    // Codeur booléen à part (en-tête sans filtre : décalage toujours écrit),
    // partition vide.
    let b = ouvrir("vp6-essais.flv", 5);
    assert_eq!((b.donnees[0] & 1, b.donnees[1] & 6), (0, 0));
    let mut d = b.donnees.clone();
    let n = d.len() as u16;
    d[2..4].copy_from_slice(&n.to_be_bytes());
    assert!(refus(&b, d).contains("invalide"));

    // VP6A : opacité d'une autre taille, non clé, décalage au-delà du paquet.
    let a = ouvrir("vp6a.flv", 0);
    assert_eq!(a.codec, 26);
    let o = 3 + u32::from_be_bytes([0, a.donnees[0], a.donnees[1], a.donnees[2]]) as usize;
    let mut d = a.donnees.clone();
    d[o + 2] += 1;
    assert!(refus(&a, d).contains("autre taille"));
    let mut d = a.donnees.clone();
    d[o] |= 0x80;
    assert!(refus(&a, d).contains("non clé"));
    let mut d = a.donnees.clone();
    d[0] = 0x7F;
    assert!(refus(&a, d).contains("invalide"));
    let mut d = a.donnees.clone();
    let n = (d.len() - 2) as u32;
    d[..3].copy_from_slice(&n.to_be_bytes()[1..]);
    assert!(refus(&a, d).contains("invalide"));
    // Image principale à codes de Huffman, amputée d'un octet (décalage de
    // l'opacité corrigé) : ses données s'arrêtent au décalage, l'opacité qui
    // suit n'en fait pas partie (refusée comme par ffmpeg).
    let h = ouvrir("vp6a.flv", 2);
    let o = u32::from_be_bytes([0, h.donnees[0], h.donnees[1], h.donnees[2]]) as usize;
    let mut d = ((o - 1) as u32).to_be_bytes()[1..].to_vec();
    d.extend_from_slice(&h.donnees[3..2 + o]);
    d.extend_from_slice(&h.donnees[3 + o..]);
    assert!(refus(&h, d).contains("illisible"));
    assert!(refus(&a, vec![0, 0]).contains("invalide"));
}

/// RealVideo 9/10 : une tranche annoncée ailleurs qu'à la suite de la
/// précédente (ffmpeg y saute ou redécode des macroblocs, et masque) est
/// refusée ; intacte, l'image est décodée.
#[test]
fn realvideo_tranches_hors_de_leur_place() {
    let data = fixture("rv40-essais.rm");
    let video = Video::ouvrir(&data).unwrap();
    // Image n° 5 : trois tranches (33 macroblocs chacune), 176 × 144.
    let e = video.echantillon(&data, 5).unwrap().entree;
    assert!(decoder_entree(&e).is_ok());
    let d = &e.donnees;
    assert_eq!(d[0], 2);
    let base = 1 + 8 * 3;
    let debut = u32::from_le_bytes(d[1 + 16 + 4..1 + 16 + 8].try_into().unwrap()) as usize;
    // Numéro du premier macrobloc : 7 bits après 40 bits d'en-tête (taille
    // 176 en échappement, 144 normalisée) ; 66 avant altération.
    let mb = |d: &[u8]| ((u16::from_be_bytes([d[base + debut + 5], d[base + debut + 6]]) >> 9) & 0x7F) as usize;
    assert_eq!(mb(d), 66);
    for nouveau in [0u16, 33, 65, 67] {
        let mut a = e.clone();
        let o = base + debut + 5;
        let v = (u16::from_be_bytes([a.donnees[o], a.donnees[o + 1]]) & 0x01FF) | (nouveau << 9);
        a.donnees[o..o + 2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(mb(&a.donnees), nouveau as usize);
        assert!(matches!(decoder_entree(&a), Err(Erreur::Incoherent(_))), "début {nouveau}");
    }
}

/// Proportions des pixels du flux (aucune dans le conteneur) : la largeur
/// affichée est celle de ffprobe (`sample_aspect_ratio`).
#[test]
fn proportions_de_theora_et_vc1() {
    for (f, l, h) in [("theora-graine.ogv", 267, 150), ("vc1-options.ts", 256, 144), ("theora.ogv", 160, 120), ("vc1.wmv", 176, 144)] {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap();
        let img = decoder(&video.echantillon(&data, 0).unwrap()).unwrap();
        assert_eq!((img.decodee.largeur, img.decodee.hauteur), (l, h), "{f}");
    }
}

/// Chaque image clé de chaque ligne : place, octets, puis pixels identiques.
fn verifier(attendu: &[(String, String, u64, u32, String)], n_fichiers: usize) {
    let mut fichiers: Vec<&str> = attendu.iter().map(|a| a.0.as_str()).collect();
    fichiers.dedup();
    assert_eq!(fichiers.len(), n_fichiers);
    let mut images = 0;
    for f in fichiers {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        assert_eq!(video.codec().0, codec_attendu(f), "{f}");
        let lignes: Vec<_> = attendu.iter().filter(|a| a.0 == f).collect();
        let mp4 = video.piste.conteneur == Conteneur::Mp4;
        if mp4 {
            assert_eq!(video.cles().len(), lignes.len(), "{f} : nombre d'images clés");
        } else {
            // Ailleurs, la crate peut voir plus d'images clés que ffprobe (images I non IDR).
            assert!(video.cles().len() >= lignes.len(), "{f} : nombre d'images clés");
        }
        for (_, format, pos, longueur, empreinte) in lignes {
            // La position de ffprobe est celle du paquet (en-tête de bloc compris
            // en AVI, Matroska). Flux HEVC brut : ffmpeg laisse le zéro qui précède
            // un code de départ (zero_byte) à l'image précédente, la crate le
            // rattache à l'image qui commence (annexe B).
            // RealMedia : ffprobe donne la position des données de l'image,
            // après l'en-tête du paquet et celui de la tranche ; la crate, le
            // début du paquet.
            let fenetre = if video.piste.conteneur == Conteneur::Rm { pos.saturating_sub(40)..=*pos } else { pos.saturating_sub(1)..=pos + 64 };
            let i = video.cles().iter().position(|c| fenetre.contains(&c.position)).unwrap_or_else(|| panic!("{f} : pas d'image clé à {pos}"));
            let e = video.echantillon(&data, i).unwrap();
            if mp4 {
                assert_eq!((e.provenance.position, e.provenance.longueur), (*pos, *longueur), "{f} à {pos} : place");
            }
            // L'empreinte des octets est bien celle de la plage désignée.
            let p = &e.provenance;
            assert_eq!(hex(&p.empreinte_octets), sha(&data[p.position as usize..p.position as usize + p.longueur as usize]), "{f} à {pos} : octets");
            if let Some((sp, sl, se)) = p.seconde {
                assert_eq!(hex(&se), sha(&data[sp as usize..sp as usize + sl as usize]), "{f} à {pos} : octets de la seconde trame");
            }
            let img = decoder(&e).unwrap_or_else(|err| panic!("{f} à {pos} : {err}"));
            if let Some(base) = format.strip_suffix("-trame-haut").or_else(|| format.strip_suffix("-trame-bas")) {
                // Paire I/P : la première trame seule est comparable.
                let (fmt, plans) = plans_decodes(&e.entree).unwrap();
                assert_eq!(fmt, base, "{f}");
                let parite = format.ends_with("-bas") as usize;
                assert_eq!(&sha(&lignes_de_trame(&plans, img.decodee.largeur as usize, parite)), empreinte, "{f} à {pos} : trame");
            } else {
                let espace = if format.starts_with("gbr") { "RVB" } else { "YCbCr" };
                assert_eq!(img.decodee.pixels, format!("{espace} {format}"), "{f} à {pos}");
                assert_eq!(&hex(&img.decodee.empreinte_pixels), empreinte, "{f} à {pos} : pixels");
            }
            images += 1;
        }
    }
    assert_eq!(images, attendu.len());
}

/// (fichier, taille, empreinte) de `octets.txt`.
fn octets_attendus() -> Vec<(String, usize, String)> {
    let texte = String::from_utf8(fixture("octets.txt")).unwrap();
    texte
        .lines()
        .map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            (c[0].to_string(), c[1].parse().unwrap(), c[2].to_string())
        })
        .collect()
}

#[test]
fn octets_des_images_cles_comme_ffmpeg() {
    let attendu = octets_attendus();
    let mut fichiers: Vec<&str> = attendu.iter().map(|a| a.0.as_str()).collect();
    fichiers.dedup();
    assert_eq!(fichiers.len(), 2);
    let codecs = [("ecran.flv", Conteneur::Flv, "Screen Video"), ("ffv1.avi", Conteneur::Avi, "FFV1")];
    for f in fichiers {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        let (_, conteneur, nom) = codecs.iter().find(|c| c.0 == f).unwrap();
        assert_eq!(video.piste.conteneur, *conteneur, "{f}");
        // Codec nommé, refusé avec son nom.
        assert!(matches!(planche(&data, 1), Err(Erreur::CodecNonCouvert(c)) if c.contains(nom)), "{f}");
        let lignes: Vec<_> = attendu.iter().filter(|a| a.0 == f).collect();
        assert_eq!(video.cles().len(), lignes.len(), "{f} : nombre d'images clés");
        for (i, (_, taille, empreinte)) in lignes.iter().enumerate() {
            let o = video.octets(&data, i).unwrap_or_else(|e| panic!("{f} n°{i} : {e}"));
            assert_eq!(o.len(), *taille, "{f} n°{i} : taille");
            assert_eq!(&sha(&o), empreinte, "{f} n°{i} : octets");
        }
    }
}

#[test]
fn conteneurs_de_cette_passe() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    let pixels = |f: &str| -> Vec<[u8; 32]> {
        let (v, d) = ouvrir(f);
        (0..v.cles().len()).map(|i| decoder(&v.echantillon(&d, i).unwrap()).unwrap().decodee.empreinte_pixels).collect()
    };
    // La même vidéo H.264 en MP4, FLV, MP4 fragmenté (trois façons) et ASF :
    // mêmes images clés, aux mêmes instants (images 0, 10, 20 à 15 images/s).
    let reference = pixels("h264.mp4");
    for f in ["h264.flv", "h264-frag.mp4", "h264-frag-base.mp4", "h264-hybride.mp4"] {
        assert_eq!(pixels(f), reference, "{f}");
        let (v, _) = ouvrir(f);
        let instants: Vec<f64> = v.cles().iter().map(|c| c.instant as f64 / v.piste.echelle as f64).collect();
        let premier = instants[0];
        for (k, t) in instants.iter().enumerate() {
            assert!((t - premier - k as f64 * 10.0 / 15.0).abs() < 0.002, "{f} : {instants:?}");
        }
        assert!((v.duree().unwrap() - 2.0).abs() < 0.1, "{f} : {:?}", v.duree());
    }
    // FLV : conteneur, H.264 avec son ; HEVC « Enhanced RTMP » (hvcC).
    let (v, _) = ouvrir("h264.flv");
    assert_eq!((v.piste.conteneur, v.codec().0, v.piste.echantillons), (Conteneur::Flv, Codec::H264, 30));
    let (v, _) = ouvrir("hevc.flv");
    assert_eq!(v.codec(), (Codec::Hevc, "hvc1".to_string()));
    assert_eq!(pixels("hevc.flv"), pixels("hevc8.mp4"));
    // MP4 fragmenté : signalé ; le fichier hybride a des échantillons dans moov.
    for f in ["h264-frag.mp4", "h264-frag-base.mp4", "h264-hybride.mp4"] {
        let (v, _) = ouvrir(f);
        assert!(v.fragmente, "{f}");
        assert_eq!(v.piste.echantillons, 30, "{f}");
    }
    // Segment seul (DASH, CMAF) : fragments sans `moov`, signalé.
    let d = fixture("h264-frag.mp4");
    let moof = d.windows(4).position(|w| w == b"moof").unwrap() - 4;
    assert!(matches!(Video::ouvrir(&d[moof..].to_vec()), Err(Erreur::Fragmente)));
    // ASF : morceaux recollés ; plage de paquets entiers.
    let (v, d) = ouvrir("h264.wmv");
    assert!(matches!(v.piste.extraction, Extraction::Asf { taille_paquet, .. } if v.cles().iter().all(|c| c.longueur % taille_paquet == 0)));
    let e = v.echantillon(&d, 0).unwrap();
    assert!(!e.provenance.contigue && e.entree.donnees.len() < e.provenance.longueur as usize);
    // Dahua : instants d'après les dates et les millisecondes ; en-tête « DAHUA » ;
    // deux voies entremêlées : seule la première, mêmes images que la voie seule.
    let (v, _) = ouvrir("h264.dav");
    assert_eq!((v.piste.conteneur, v.codec().0, v.piste.echantillons, v.cles().len()), (Conteneur::Dav, Codec::H264, 15, 2));
    assert_eq!(v.cles()[1].instant, 666);
    let (v, _) = ouvrir("hevc-dahua.dav");
    assert_eq!((v.codec().0, v.cles()[0].position), (Codec::Hevc, 1024 + 24 + 12));
    let (v, _) = ouvrir("h264-voies.dav");
    assert_eq!((v.piste.id, v.cles().len(), v.piste.echantillons), (0, 2, 15));
    assert_eq!(pixels("h264-voies.dav"), pixels("h264.dav"));
    // MXF : cadence de la piste (25 images/s) ; D-10 en CP Picture, 608 lignes ;
    // DV d'un seul tenant : images d'après la taille fixe de l'index.
    let (v, _) = ouvrir("mpeg2.mxf");
    assert_eq!((v.piste.conteneur, v.piste.echelle, v.piste.echantillons, v.cles().len()), (Conteneur::Mxf, 25, 25, 5));
    let (v, d) = ouvrir("mpeg2-d10.mxf");
    assert_eq!(v.codec().0, Codec::Mpeg2);
    assert_eq!(decoder(&v.echantillon(&d, 0).unwrap()).unwrap().decodee.pixels, "YCbCr yuv422p");
    let (v, _) = ouvrir("dv-opatom.mxf.gz");
    assert!(v.piste.toutes_cles);
    assert_eq!((v.piste.echantillons, v.cles().len(), v.cles()[1].position - v.cles()[0].position), (2, 2, 144_000));
    // DV brut : profil, cadence de 29,97 images/s.
    let (v, _) = ouvrir("dv-ntsc.dv.gz");
    assert_eq!((v.codec().1.as_str(), v.piste.echelle, v.cles()[1].instant), ("DV 525/60", 30000, 1001));
    // Ogg : images désignées dans les corps de page (coupe), instants d'après les granules.
    let (v, _) = ouvrir("theora.ogv");
    assert!(v.cles().iter().all(|c| c.coupe.is_some()));
    let instants: Vec<f64> = v.cles().iter().map(|c| c.instant as f64 / v.piste.echelle as f64).collect();
    assert_eq!(instants.len(), 3);
    for (k, t) in instants.iter().enumerate() {
        assert!((t - k as f64 * 10.0 / 15.0).abs() < 1e-9, "{instants:?}");
    }
    // OggVP8 : la granule porte la fin de la dernière image de la page ;
    // instants de ffprobe (0 et 0,2 s), dimensions et cadence de l'en-tête.
    let (v, d) = ouvrir("vp8.ogv");
    let instants: Vec<f64> = v.cles().iter().map(|c| c.instant as f64 / v.piste.echelle as f64).collect();
    assert_eq!(instants, [0.0, 0.2]);
    assert_eq!((v.codec().0, v.piste.descriptions[0].largeur, v.piste.descriptions[0].hauteur, v.cles()[1].position), (Codec::Vp8, 176, 144, 7133));
    assert_eq!(decoder(&v.echantillon(&d, 1).unwrap()).unwrap().decodee.pixels, "YCbCr yuv420p");
    // RealMedia : l'image réassemblée commence par sa table de tranches.
    let (v, d) = ouvrir("rv20.rm");
    let o = v.octets(&d, 0).unwrap();
    assert_eq!(&o[1..5], &[1, 0, 0, 0]);
}

#[test]
fn h263_sorenson_et_mpeg4_de_microsoft() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    let images = |f: &str| -> Vec<oexplore_images_cles::Image> {
        let (v, d) = ouvrir(f);
        (0..v.cles().len()).map(|i| decoder(&v.echantillon(&d, i).unwrap()).unwrap_or_else(|e| panic!("{f} n°{i} : {e}"))).collect()
    };
    let pixels = |f: &str| -> Vec<[u8; 32]> { images(f).iter().map(|i| i.decodee.empreinte_pixels).collect() };
    // Conteneurs et codes : 3GP, MOV, AVI, Matroska (V_MS/VFW/FOURCC), FLV, ASF.
    for (f, conteneur, codec, code) in [
        ("h263.3gp", Conteneur::Mp4, Codec::H263, "s263"),
        ("h263p-aic.mov", Conteneur::Mp4, Codec::H263, "H263"),
        ("h263p-filtre.avi", Conteneur::Avi, Codec::H263, "H263"),
        ("h263p-tranches.mkv", Conteneur::Matroska, Codec::H263, "V_MS/VFW/FOURCC"),
        ("sorenson.flv", Conteneur::Flv, Codec::Sorenson, "FLV 2"),
        ("msmpeg4v2.avi", Conteneur::Avi, Codec::MsMpeg4(2), "MP42"),
        ("divx3.avi", Conteneur::Avi, Codec::MsMpeg4(3), "DIV3"),
        ("divx3-bruit.avi", Conteneur::Avi, Codec::MsMpeg4(3), "MP43"),
        ("wmv1.wmv", Conteneur::Asf, Codec::MsMpeg4(4), "WMV1"),
        ("wmv2.wmv", Conteneur::Asf, Codec::MsMpeg4(5), "WMV2"),
    ] {
        let (v, _) = ouvrir(f);
        assert_eq!((v.piste.conteneur, v.codec()), (conteneur, (codec, code.to_string())), "{f}");
    }
    // Décodeur nommé dans la provenance.
    assert!(images("sorenson.flv")[0].decodee.decodeur.contains("Sorenson Spark"));
    assert!(images("h263.3gp")[0].decodee.decodeur.contains("H.263"));
    assert!(images("wmv2.wmv")[0].decodee.decodeur.contains("WMV2"));
    // Proportions des pixels : H.263 de base, 12:11 (format CIF) ; celles du
    // conteneur priment, comme pour ffmpeg (pasp 1:1 écrit par ffmpeg ;
    // Matroska : taille d'affichage, celle de l'image si elle manque).
    let taille = |d: &Vec<u8>| {
        let v = Video::ouvrir(d).unwrap();
        let i = decoder(&v.echantillon(d, 0).unwrap()).unwrap().decodee;
        (i.largeur, i.hauteur)
    };
    let d = fixture("h263.3gp");
    assert_eq!(taille(&d), (176, 144));
    let p = d.windows(4).position(|w| w == b"pasp").unwrap();
    let mut sans = d.clone();
    sans[p..p + 4].copy_from_slice(b"free");
    assert_eq!(taille(&sans), (192, 144));
    assert_eq!(taille(&fixture("h263-bruit.mkv")), (128, 96));
    // Prédiction AC, tranches, tables RL par macrobloc : l'écriture des images
    // clés change, pas leurs pixels (mêmes réglages par ailleurs).
    for (essai, ordinaire) in [("msmpeg4v2-pred.avi", "msmpeg4v2.avi"), ("divx3-tranches.avi", "divx3.avi"), ("wmv1-pred.wmv", "wmv1.wmv"), ("wmv2-pred.wmv", "wmv2-filtre.wmv")] {
        let (a, da) = ouvrir(essai);
        let (b, db) = ouvrir(ordinaire);
        assert_ne!(a.octets(&da, 0).unwrap(), b.octets(&db, 0).unwrap(), "{essai}");
        assert_eq!(pixels(essai), pixels(ordinaire), "{essai}");
    }
    // AVI sans index : images clés reconnues à leur en-tête d'image.
    for f in ["msmpeg4v2.avi", "divx3.avi", "h263p-filtre.avi", "wmv1-bruit.avi", "wmv2-bruit.avi"] {
        let d = fixture(f);
        let p = d.windows(4).rposition(|w| w == b"idx1").unwrap();
        let mut sans = d.clone();
        sans[p..p + 4].copy_from_slice(b"JUNK");
        assert_eq!(Video::ouvrir(&sans).unwrap().cles(), Video::ouvrir(&d).unwrap().cles(), "{f}");
    }
    // Refusés, nommés : MPEG-4 de Microsoft v1 (code MP41), image « X8 » de
    // WMV2 (J-frame, bit posé dans l'en-tête d'image). Un WMV1 annoncé WMV3
    // n'a pas l'en-tête de séquence de WMV3 : incohérent.
    let remplacer = |f: &str, de: &[u8; 4], par: &[u8; 4]| {
        let mut d = fixture(f);
        let mut n = 0;
        for i in 0..2048.min(d.len() - 4) {
            if &d[i..i + 4] == de {
                d[i..i + 4].copy_from_slice(par);
                n += 1;
            }
        }
        assert!(n > 0, "{f}");
        d
    };
    match planche(&remplacer("divx3.avi", b"DIV3", b"MP41"), 1) {
        Err(Erreur::CodecNonCouvert(c)) => assert!(c.contains("v1"), "{c}"),
        r => panic!("v1 : {:?}", r.map(|v| v.len())),
    }
    match planche(&remplacer("wmv1.wmv", b"WMV1", b"WMV3"), 1) {
        Err(Erreur::Incoherent(c)) => assert!(c.contains("STRUCT_C"), "{c}"),
        r => panic!("WMV3 : {:?}", r.map(|v| v.len())),
    }
    // MPEG-4 Part 2 à en-tête court (short_video_header) : une image H.263 de
    // base, décodée comme telle ; mêmes pixels que le même flux annoncé en
    // H.263 (le décodeur MPEG-4 de ffmpeg, lui, ne lit pas l'en-tête court).
    let d = remplacer("h263-bruit.mkv", b"H263", b"FMP4");
    let v = Video::ouvrir(&d).unwrap();
    assert_eq!(v.codec().0, Codec::Mpeg4);
    let i = decoder(&v.echantillon(&d, 0).unwrap()).unwrap();
    assert!(i.decodee.decodeur.contains("H.263"), "{}", i.decodee.decodeur);
    assert_eq!(i.decodee.empreinte_pixels, pixels("h263-bruit.mkv")[0]);
    let (v, mut d) = ouvrir("wmv2-bruit.avi");
    let image = v.echantillon(&d, 0).unwrap().entree.donnees;
    let debut = d.windows(image.len()).position(|w| w == image.as_slice()).unwrap();
    // Type (1 bit), 7 bits, QP (5 bits), puis le bit J (en-tête du codec : J permis).
    d[debut + 1] |= 0x04;
    match decoder(&v.echantillon(&d, 0).unwrap()) {
        Err(Erreur::CodecNonCouvert(c)) => assert!(c.contains("X8"), "{c}"),
        r => panic!("{:?}", r.map(|i| i.provenance)),
    }
}

#[test]
fn conteneurs_echantillonnes_et_tronques() {
    // Bornes basses : des fenêtres réparties ; leurs images clés sont parmi
    // celles du parcours complet.
    type Lire<'a> = &'a dyn Fn(&dyn Lecture) -> Result<oexplore_images_cles::index::Index, Erreur>;
    let cas: [(&str, Lire); 5] = [
        ("h264.flv", &|s| oexplore_images_cles::flv::lire_borne(s, 40)),
        ("h264.dav", &|s| oexplore_images_cles::dav::lire_borne(s, 3)),
        ("h264.wmv", &|s| oexplore_images_cles::asf::lire_borne(s, 10_000)),
        ("rv20.rm", &|s| oexplore_images_cles::rm::lire_borne(s, 10_000)),
        ("theora.ogv", &|s| oexplore_images_cles::ogg::lire_borne(s, 10_000)),
    ];
    for (f, lire) in cas {
        let data = fixture(f);
        let complet = Video::ouvrir(&data).unwrap();
        let index = lire(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        assert!(index.piste.echantillonne, "{f}");
        assert!(!index.piste.cles.is_empty(), "{f}");
        for c in &index.piste.cles {
            assert!(complet.cles().iter().any(|k| k.position == c.position && k.longueur == c.longueur), "{f} : {c:?}");
        }
    }
    // Coupés au milieu : les premières images clés restent celles du fichier entier.
    for f in ["h264.flv", "h264.dav", "h264.wmv", "h264-frag.mp4", "mpeg2.mxf", "theora.ogv", "rv20.rm", "dv-pal.dv.gz", "vp8-essais.ivf"] {
        let entier = fixture(f);
        let coupe = entier[..entier.len() * 6 / 10].to_vec();
        let (v, ve) = (Video::ouvrir(&coupe).unwrap_or_else(|e| panic!("{f} : {e}")), Video::ouvrir(&entier).unwrap());
        assert!(!v.cles().is_empty() && v.cles().len() <= ve.cles().len(), "{f}");
        assert_eq!(v.octets(&coupe, 0).unwrap(), ve.octets(&entier, 0).unwrap(), "{f}");
    }
}

#[test]
fn dimensions_recadrage_et_orientation() {
    let cas = [("hevc8.mp4", Orientation::Normale, 160, 120), ("hevcimpair.mp4", Orientation::Normale, 158, 118), ("hevcrot.mov", Orientation::Gauche, 120, 160)];
    for (f, orientation, l, h) in cas {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap();
        assert_eq!(video.piste.orientation, orientation, "{f}");
        let img = decoder(&video.echantillon(&data, 0).unwrap()).unwrap();
        assert_eq!((img.decodee.largeur, img.decodee.hauteur), (l, h), "{f}");
        assert_eq!(img.decodee.rgba.len(), (l * h * 4) as usize);
    }
    // La même image, tournée d'un quart de tour vers la gauche : le coin haut
    // gauche de l'image tournée est le coin haut droit de l'image d'origine.
    let droite = decoder(&Video::ouvrir(&fixture("hevc8.mp4")).unwrap().echantillon(&fixture("hevc8.mp4"), 0).unwrap()).unwrap().decodee;
    let tournee = decoder(&Video::ouvrir(&fixture("hevcrot.mov")).unwrap().echantillon(&fixture("hevcrot.mov"), 0).unwrap()).unwrap().decodee;
    assert_eq!(&tournee.rgba[..4], &droite.rgba[(159 * 4)..(160 * 4)]);
    assert_eq!(droite.empreinte_pixels, tournee.empreinte_pixels, "empreinte prise avant l'orientation");
}

#[test]
fn mjpeg() {
    for f in ["mjpeg.mov", "mjpeg.avi"] {
        let data = fixture(f);
        let video = Video::ouvrir(&data).unwrap();
        assert_eq!(video.codec().0, Codec::Mjpeg);
        assert!(video.piste.toutes_cles);
        assert!(video.cles().len() >= 7, "{f}");
        let images = planche(&data, 4).unwrap();
        assert_eq!(images.len(), 4);
        for img in &images {
            assert_eq!((img.decodee.largeur, img.decodee.hauteur), (160, 120));
            assert_eq!(img.decodee.pixels, "RVBA");
        }
    }
}

#[test]
fn planche_repartie_sans_doublon() {
    let data = fixture("hevc8.mp4");
    let images = planche(&data, 3).unwrap();
    assert_eq!(images.len(), 3);
    assert!(images.windows(2).all(|w| w[0].provenance.instant < w[1].provenance.instant));
    // Plus de scènes demandées que d'images clés : chacune une seule fois.
    assert_eq!(planche(&data, 12).unwrap().len(), 3);
    assert!(planche(&data, 0).unwrap().is_empty());
}

#[test]
fn conteneurs() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    // Matroska : par l'index (numéros inconnus), ou sans index (grappes parcourues).
    let (v, _) = ouvrir("h264.mkv");
    assert_eq!(v.piste.conteneur, Conteneur::Matroska);
    assert!(v.cles().iter().all(|c| c.numero == 0));
    let (v, _) = ouvrir("h264-direct.mkv");
    assert!(v.cles().iter().all(|c| c.numero > 0), "grappes de taille inconnue parcourues");
    assert_eq!(v.cles().len(), 3);
    // AVI : avec et sans index, les mêmes images clés.
    let (avec, _) = ouvrir("h264.avi");
    let (sans, _) = ouvrir("h264-sans-index.avi");
    let (odml, _) = ouvrir("h264-opendml.avi");
    assert_eq!(avec.piste.conteneur, Conteneur::Avi);
    assert_eq!(avec.cles(), sans.cles());
    assert_eq!(avec.cles(), odml.cles());
    assert_eq!(avec.piste.echantillons, 30);
    // MPEG-TS et M2TS : images clés réparties dans les paquets.
    let (v, d) = ouvrir("h264.ts");
    assert_eq!(v.piste.extraction, Extraction::Ts { pid: 256, taille: 188, avant: 0 });
    let e = v.echantillon(&d, 0).unwrap();
    assert!(!e.provenance.contigue);
    assert!(e.entree.donnees.len() < e.provenance.longueur as usize);
    let (v, _) = ouvrir("h264.m2ts");
    assert!(matches!(v.piste.extraction, Extraction::Ts { taille: 192, avant: 4, .. }));
    assert!((v.duree().unwrap() - 1.93).abs() < 0.1, "{:?}", v.duree());
    // WebM : VP8 (décodé depuis la quarante-troisième passe).
    let (v, d) = ouvrir("vp8.webm");
    assert_eq!((v.piste.conteneur, v.codec().0), (Conteneur::WebM, Codec::Vp8));
    assert_eq!(planche(&d, 2).unwrap().len(), 1);
    // MPEG-2 et MPEG-4 Part 2 dans MP4 : esds décide du codec.
    let (v, _) = ouvrir("mpeg2.mp4");
    assert_eq!(v.codec(), (Codec::Mpeg2, "mp4v".to_string()));
    let (v, _) = ouvrir("mpeg4.mp4");
    assert_eq!(v.codec().0, Codec::Mpeg4);
    // Matroska à en-têtes retirés : les octets ôtés sont remis en tête de chaque image.
    let (v, d) = ouvrir("mpeg4-entetes-retires.mkv");
    assert_eq!(v.piste.descriptions[0].prefixe, [0, 0, 1]);
    let e = v.echantillon(&d, 0).unwrap();
    assert_eq!(e.entree.donnees.len(), e.provenance.longueur as usize + 3);
    assert!(e.entree.donnees.starts_with(&[0, 0, 1]));
}

#[test]
fn flux_de_programme() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    // DVD : packs de 2 Kio ; une image clé est une part des charges utiles
    // des paquets vidéo de sa plage, PTS pour instants.
    let (v, d) = ouvrir("mpeg2.vob");
    assert_eq!(v.piste.conteneur, Conteneur::MpegPs);
    assert_eq!(v.piste.extraction, Extraction::Ps { flux: 0xE0 });
    assert_eq!(v.piste.temps, Temps::Horodatages);
    assert_eq!(v.piste.echantillons, 15);
    let e = v.echantillon(&d, 1).unwrap();
    let p = &e.provenance;
    assert!(!p.contigue);
    let (debut, n) = p.coupe.unwrap();
    assert_eq!(e.entree.donnees.len(), n as usize);
    assert!(debut > 0 || n < p.longueur);
    assert!(e.entree.donnees.starts_with(&[0, 0, 1, 0xB3]), "l'image commence par son en-tête de séquence");
    assert!((p.instant - 1.0 / 3.0).abs() < 0.01, "{}", p.instant);
    // Vidéo CD : secteurs CD-ROM XA (RIFF CDXA) ; mêmes images que le flux MPEG-1 seul.
    let (v, _) = ouvrir("vcd.dat");
    assert_eq!((v.piste.conteneur, v.codec().0), (Conteneur::MpegPs, Codec::Mpeg2));
    // Hikvision : en-tête IMKH, table des flux (type 0x1B) ; mêmes images que le VOB d'origine.
    let (h, dh) = ouvrir("h264-hikvision.mp4");
    let (o, dob) = ouvrir("h264.vob");
    assert_eq!(h.codec(), (Codec::H264, "flux 0xE2, type 0x1B".to_string()));
    assert_eq!(o.codec(), (Codec::H264, "flux 0xE2".to_string()));
    assert_eq!(h.cles().len(), o.cles().len());
    for i in 0..h.cles().len() {
        let (a, b) = (decoder(&h.echantillon(&dh, i).unwrap()).unwrap(), decoder(&o.echantillon(&dob, i).unwrap()).unwrap());
        assert_eq!(a.decodee.empreinte_pixels, b.decodee.empreinte_pixels);
        assert_eq!(a.provenance.position, b.provenance.position + 40 + 24, "en-tête IMKH et table des flux en plus");
    }
    // Trames séparées : les deux trames forment une unité, sans seconde plage.
    let (v, d) = ouvrir("mpeg2-trames-ip.vob");
    assert_eq!(v.piste.echantillons, 8);
    let e = v.echantillon(&d, 1).unwrap();
    assert!(e.provenance.seconde.is_none());
    assert!(decoder(&e).unwrap().decodee.pixels.contains("une trame sur deux interpolée"));
    // Deux enregistrements bout à bout (PTS qui recommencent) : les instants
    // sont recousus et restent croissants ; de même en MPEG-TS.
    for f in ["mpeg2.vob", "h264.ts"] {
        let un = fixture(f);
        let deux = [un.clone(), un.clone()].concat();
        let (v1, v2) = (Video::ouvrir(&un).unwrap(), Video::ouvrir(&deux).unwrap());
        assert_eq!(v2.cles().len(), 2 * v1.cles().len(), "{f}");
        assert!(v2.cles().windows(2).all(|w| w[1].instant > w[0].instant), "{f} : {:?}", v2.cles().iter().map(|c| c.instant).collect::<Vec<_>>());
        let (d1, d2) = (v1.duree().unwrap(), v2.duree().unwrap());
        assert!(d2 > 1.9 * d1 && d2 < 2.2 * d1, "{f} : {d1} puis {d2}");
    }
    // Échantillonné : fenêtres réparties, images parmi celles du parcours complet.
    let (complet, data) = ouvrir("mpeg2.vob");
    let index = oexplore_images_cles::ps::lire_borne(&data, 30_000).unwrap();
    assert!(index.piste.echantillonne);
    assert!(!index.piste.cles.is_empty());
    for c in &index.piste.cles {
        assert_eq!(c.numero, 0);
        assert!(complet.cles().iter().any(|k| k.position == c.position && k.instant == c.instant && k.coupe == c.coupe), "{c:?}");
    }
}

#[test]
fn flux_bruts() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    // Instants : rang × période annoncée par le flux (VUI, VPS/SPS, en-tête
    // de séquence et son extension), ou temps des VOP pour MPEG-4.
    for (f, temps, duree) in [
        ("h264.264", Temps::Cadence, 1.0),
        ("hevc.265", Temps::Cadence, 1.0),
        ("mpeg2.m2v", Temps::Cadence, 1.0),
        ("mpeg1.m1v", Temps::Cadence, 1.0),
        ("mpeg4.m4v", Temps::Horodatages, 1.0),
        ("mpeg2-trames.m2v", Temps::Cadence, 0.32),
        ("jm-paff.264", Temps::Supposee, 0.48), // JM n'écrit pas de VUI : 25 images/s supposées
    ] {
        let (v, d) = ouvrir(f);
        assert_eq!(v.piste.conteneur, Conteneur::Brut, "{f}");
        assert_eq!(v.piste.temps, temps, "{f}");
        assert!((v.duree().unwrap() - duree).abs() < 0.01, "{f} : {:?}", v.duree());
        // Chaque image clé est une plage contiguë, qui commence par un code de départ.
        for (i, c) in v.cles().iter().enumerate() {
            let e = v.echantillon(&d, i).unwrap();
            assert!(e.provenance.contigue && e.provenance.coupe.is_none());
            assert_eq!(e.entree.donnees, &d[c.position as usize..c.position as usize + c.longueur as usize]);
            assert!(e.entree.donnees.starts_with(&[0, 0, 1]) || e.entree.donnees.starts_with(&[0, 0, 0, 1]), "{f}");
        }
    }
    let (v, _) = ouvrir("mpeg4.m4v");
    let instants: Vec<f64> = v.cles().iter().map(|c| c.instant as f64 / v.piste.echelle as f64).collect();
    assert_eq!(instants.len(), 3);
    for (k, t) in instants.iter().enumerate() {
        assert!((t - k as f64 / 3.0).abs() < 1e-9, "{instants:?}");
    }
    // Les mêmes images clés qu'en conteneur.
    for (brut, conteneur) in [("h264.264", "h264.vob"), ("mpeg2.m2v", "mpeg2.vob"), ("mpeg4.m4v", "mpeg4.mpg")] {
        let (a, da) = ouvrir(brut);
        let (b, db) = ouvrir(conteneur);
        let ea: Vec<_> = (0..a.cles().len()).map(|i| decoder(&a.echantillon(&da, i).unwrap()).unwrap().decodee.empreinte_pixels).collect();
        let eb: Vec<_> = (0..b.cles().len()).map(|i| decoder(&b.echantillon(&db, i).unwrap()).unwrap().decodee.empreinte_pixels).collect();
        assert_eq!(ea, eb, "{brut}");
    }
    // Échantillonné : instants estimés d'après la position.
    let data = fixture("mpeg2.m2v");
    let index = oexplore_images_cles::brut::lire_borne(&data, 10_000).unwrap();
    assert!(index.piste.echantillonne);
    assert_eq!(index.piste.temps, Temps::Position);
    let complet = Video::ouvrir(&data).unwrap();
    for c in &index.piste.cles {
        assert!(complet.cles().iter().any(|k| k.position == c.position && k.longueur == c.longueur), "{c:?}");
    }
}

#[test]
fn fichiers_tronques() {
    // Index en tête, données coupées : les images clés présentes restent
    // lisibles, les autres sont comptées hors du fichier.
    let data = fixture("hevctronque.mp4");
    let video = Video::ouvrir(&data).unwrap();
    assert!(video.piste.hors_fichier >= 1);
    assert!(!video.cles().is_empty());
    let attendu_hevc: Vec<String> = attendu().into_iter().filter(|a| a.0 == "hevc8.mp4").map(|a| a.4).collect();
    assert!(video.cles().len() <= attendu_hevc.len());
    for (i, empreinte) in attendu_hevc.iter().enumerate().take(video.cles().len()) {
        let img = decoder(&video.echantillon(&data, i).unwrap()).unwrap();
        assert_eq!(&hex(&img.decodee.empreinte_pixels), empreinte);
    }
    // Matroska et MPEG-TS coupés (sans index pour Matroska) : les premières
    // images clés sont celles du fichier entier.
    for (tronque, entier) in [("h264-tronque.mkv", "h264.mkv"), ("h264-tronque.ts", "h264.ts"), ("mpeg2-tronque.vob", "mpeg2.vob")] {
        let (d, de) = (fixture(tronque), fixture(entier));
        let (v, ve) = (Video::ouvrir(&d).unwrap(), Video::ouvrir(&de).unwrap());
        assert!(!v.cles().is_empty() && v.cles().len() < ve.cles().len(), "{tronque}");
        let a = decoder(&v.echantillon(&d, 0).unwrap()).unwrap();
        let b = decoder(&ve.echantillon(&de, 0).unwrap()).unwrap();
        assert_eq!(a.decodee.empreinte_pixels, b.decodee.empreinte_pixels, "{tronque}");
    }
}

#[test]
fn mpeg_ts_echantillonne() {
    // Au-delà de la borne, des fenêtres réparties : leurs images clés sont
    // parmi celles du parcours complet, et décodées de même.
    let data = fixture("h264.ts");
    let complet = Video::ouvrir(&data).unwrap();
    let index = oexplore_images_cles::ts::lire_borne(&data, 20_000).unwrap();
    assert!(index.piste.echantillonne);
    assert!(!index.piste.cles.is_empty());
    for c in &index.piste.cles {
        assert_eq!(c.numero, 0);
        assert!(complet.cles().iter().any(|k| k.position == c.position && k.instant == c.instant), "{c:?}");
    }
}

#[test]
fn trames_separees_et_mbaff() {
    // Trames dans deux échantillons (MP4, Matroska) : la seconde est lue et citée.
    for f in ["jm-paff-cavlc.mp4", "jm-paff.mkv", "jm-paff-8x8.ts"] {
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap();
        let e = v.echantillon(&data, 0).unwrap();
        assert!(e.provenance.seconde.is_some(), "{f} : seconde trame");
        assert_eq!(decoder(&e).unwrap().decodee.pixels, "YCbCr yuv420p", "{f}");
    }
    // Paire I/P : une trame décodée, l'autre interpolée, et l'image le dit.
    for f in ["jm-paff-ip.mkv", "mpeg2-trames-ip.ts"] {
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap();
        let img = decoder(&v.echantillon(&data, 1).unwrap()).unwrap();
        assert!(img.decodee.pixels.contains("une trame sur deux interpolée"), "{f} : {}", img.decodee.pixels);
    }
    // MBAFF : décodé (refusé avant cette passe).
    let data = fixture("h264-mbaff.mp4");
    assert_eq!(planche(&data, 3).unwrap().len(), 3);
}

#[test]
fn h264_hors_de_ffmpeg_comme_jm() {
    // 11 et 13 bits, monochrome à chrominance de 8 bits (ffmpeg refuse) : les
    // plans de JM, image par image (toutes IDR).
    let texte = String::from_utf8(fixture("attendu-jm.txt")).unwrap();
    let lignes: Vec<Vec<&str>> = texte.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lignes.len(), 8);
    for l in &lignes {
        let (f, format, rang, empreinte) = (l[0], l[1], l[2].parse::<usize>().unwrap(), l[3]);
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        assert_eq!(v.cles().len(), 2, "{f}");
        let img = decoder(&v.echantillon(&data, rang).unwrap()).unwrap_or_else(|e| panic!("{f} n°{rang} : {e}"));
        assert_eq!(img.decodee.pixels, format!("YCbCr {format}"), "{f}");
        assert_eq!(hex(&img.decodee.empreinte_pixels), empreinte, "{f} n°{rang}");
    }
}

#[test]
fn h264_sans_perte_hors_bornes_comme_ffmpeg_en_c() {
    // Sans perte en 4:4:4 avec décalage de QP de Cb : ffmpeg met à l'échelle
    // de QP'C = 3 les coefficients de Cb sans transformée (écart à la norme,
    // que la crate reproduit) ; les échantillons sortent des 10 bits, l'addition
    // sans perte de ffmpeg n'écrête pas, et ses prédictions intra en
    // assembleur x86 traitent ces échantillons autrement que son code C. Les
    // empreintes sont celles de ffmpeg 6.1.1 sans SIMD (`-cpuflags 0`, ou
    // construit avec `--disable-asm`) ; JM, qui suit la norme, en donne d'autres.
    let data = fixture("jm-444-10-sans-perte-decal.mkv");
    let v = Video::ouvrir(&data).unwrap();
    let attendu = ["d5366a07fa6d5c6ec1938fa1af14c161785978f9eb8cdd2c1ee40f84b582fc39", "ee959ff3f0a234bbe6bc293dfe47ce72f4cf4edf7aa0c3d5ca4442224e2fd5f8"];
    assert_eq!(v.cles().len(), attendu.len());
    for (i, e) in attendu.iter().enumerate() {
        let img = decoder(&v.echantillon(&data, i).unwrap()).unwrap();
        assert_eq!(&hex(&img.decodee.empreinte_pixels), e, "image {i}");
    }
}

#[test]
fn h264_version_de_x264() {
    // x264 0.150 : 4:4:4 CABAC à transformée 8×8 ; la version, que seule la
    // première image porte (SEI), est reprise pour les suivantes. Sans elle,
    // les tranches ne se lisent pas.
    for f in ["h264-x264-150-444.mp4", "h264-x264-150-444.264"] {
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap();
        assert_eq!(v.cles().len(), 3, "{f}");
        for i in 0..3 {
            let e = v.echantillon(&data, i).unwrap();
            assert!(decoder(&e).is_ok(), "{f} n°{i}");
            if i > 0 {
                let mut sans = e.entree.clone();
                sans.donnees = e.entree.donnees[e.entree.donnees.len() - e.provenance.longueur as usize..].to_vec();
                assert!(decoder_entree(&sans).is_err(), "{f} n°{i} : décodé sans la version de x264");
            }
        }
    }
}

#[test]
fn non_couverts_et_limites() {
    // Rafraîchissement progressif : seule l'image IDR est une vraie image
    // clé ; les points de reprise, faits de tranches P, sont refusés.
    let data = fixture("h264-rafraichi.mp4");
    let video = Video::ouvrir(&data).unwrap();
    assert!(video.cles().len() >= 2);
    assert!(decoder(&video.echantillon(&data, 0).unwrap()).is_ok());
    match decoder(&video.echantillon(&data, 1).unwrap()) {
        Err(Erreur::CodecNonCouvert(c)) => assert!(c.contains("tranches P"), "{c}"),
        r => panic!("{:?}", r.map(|i| i.provenance)),
    }
    // Plusieurs tranches avec filtres entre tranches : refusé par heic-decoder.
    let data = fixture("hevctranches.mp4");
    match planche(&data, 1) {
        Err(Erreur::Decodage(m)) => assert!(m.contains("slices"), "{m}"),
        r => panic!("{:?}", r.map(|v| v.len())),
    }
    // MPEG-4 Part 2 en partitions de données : refusé, nommé.
    let data = fixture("mpeg4-partitions.avi");
    match planche(&data, 1) {
        Err(Erreur::CodecNonCouvert(c)) => assert!(c.contains("partitions de données"), "{c}"),
        r => panic!("{:?}", r.map(|v| v.len())),
    }
    assert!(matches!(Video::ouvrir(&b"pas une video du tout".to_vec()), Err(Erreur::ConteneurInconnu)));
}

#[test]
fn mutations_sans_panique() {
    // Octets altérés, coupures : erreur ou image, jamais de panique.
    let mut graine = 0x2545_F491_4F6C_DD1Du64;
    let mut hasard = || {
        graine ^= graine << 13;
        graine ^= graine >> 7;
        graine ^= graine << 17;
        graine
    };
    let fichiers = [
        ("hevc8.mp4", 120),
        ("hevc10.mp4", 120),
        ("hevchev1.mp4", 120),
        ("mjpeg.mov", 120),
        ("hevcrot.mov", 120),
        ("h264.mp4", 120),
        ("h264-cavlc.mp4", 120),
        ("h264-gris.mp4", 120),
        ("h264-bruit-cavlc.mp4", 120),
        ("h264-tranches.mp4", 120),
        ("h264.mkv", 60),
        ("h264-direct.mkv", 60),
        ("h264.avi", 60),
        ("h264-sans-index.avi", 60),
        ("h264-opendml.avi", 60),
        ("h264.ts", 60),
        ("h264.m2ts", 60),
        ("hevc.ts", 60),
        ("h264-mbaff-mixte.mp4", 60),
        ("h264-pcm.mp4", 60),
        ("h264-10b.mp4", 60),
        ("h264-422-10b-cavlc.mp4", 60),
        ("h264-444.mp4", 60),
        ("h264-sans-perte-444-10b.mp4", 60),
        ("h264-mbaff-422-10b.mp4", 60),
        ("h264-x264-150-444.mp4", 60),
        ("jm-444-14-pcm.mkv", 60),
        ("jm-422-12-paff-pcm.mkv", 60),
        ("jm-420-11.264", 60),
        ("jm-paff.mkv", 60),
        ("jm-paff-8x8.ts", 60),
        ("mpeg2.ts", 60),
        ("mpeg2-entrelace.ts", 60),
        ("mpeg2-trames.ts", 60),
        ("mpeg1.ts", 60),
        ("mpeg4.avi", 60),
        ("mpeg4-entetes-retires.mkv", 60),
        ("mpeg4-paquets.avi", 60),
        ("mpeg4-entrelace.avi", 60),
        ("vp8.webm", 30),
        ("vp8-mire.webm", 60),
        ("vp8-impair.mkv", 60),
        ("vp8.avi", 30),
        ("vp8-essais.ivf", 120),
        ("vp9.webm", 60),
        ("vp9-10b.mp4", 60),
        ("vp9-12b.ivf", 60),
        ("vp9-422-12b.mkv", 30),
        ("vp9-440-10b-impair.mkv", 30),
        ("vp9-444.webm", 30),
        ("vp9-rvb.webm", 30),
        ("vp9-sans-perte.webm", 30),
        ("vp9-bruit-12b.webm", 30),
        ("vp9-tuiles.webm", 30),
        ("vp9-segments-aq.webm", 30),
        ("vp9-directions.webm", 60),
        ("vp9-arf.ivf", 30),
        ("vp9-essais.ivf", 120),
        ("vp9-segments.ivf", 60),
        ("vp9-bords.ivf", 60),
        ("vp9-bords-422.ivf", 60),
        ("vp9-carte.ivf", 30),
        ("vp9.flv", 30),
        ("vp9.avi", 30),
        ("mpeg2.vob", 60),
        ("mpeg1.mpg", 60),
        ("vcd.dat", 60),
        ("h264-hikvision.mp4", 60),
        ("hevc.vob", 60),
        ("mpeg4.mpg", 60),
        ("mpeg2-trames-ip.vob", 60),
        ("h264.264", 60),
        ("hevc.265", 60),
        ("mpeg2.m2v", 60),
        ("mpeg4.m4v", 60),
        ("jm-paff.264", 60),
        ("h264.flv", 60),
        ("hevc.flv", 30),
        ("sorenson.flv", 30),
        ("sorenson-bruit.flv", 30),
        ("sorenson0-bruit.flv", 30),
        ("h264-frag.mp4", 60),
        ("h264-frag-base.mp4", 30),
        ("h264-hybride.mp4", 30),
        ("h264.dav", 60),
        ("hevc-dahua.dav", 30),
        ("h264-voies.dav", 30),
        ("h264.wmv", 60),
        ("wmv2.wmv", 30),
        ("h263.3gp", 60),
        ("h263-gob.3gp", 60),
        ("h263-bruit.mkv", 30),
        ("h263p-filtre.avi", 60),
        ("h263p-tranches.mkv", 60),
        ("h263p-aic.mov", 60),
        ("h263p-aic-pred.avi", 60),
        ("h263p-aic-bruit.mov", 30),
        ("msmpeg4v2.avi", 60),
        ("msmpeg4v2-pred.avi", 60),
        ("divx3.avi", 60),
        ("divx3-tranches.avi", 60),
        ("divx3-bruit.avi", 30),
        ("wmv1.wmv", 60),
        ("wmv1-pred.wmv", 60),
        ("wmv1-bruit.avi", 30),
        ("wmv2-filtre.wmv", 60),
        ("wmv2-pred.wmv", 60),
        ("wmv2-bruit.avi", 30),
        ("rv20.rm", 60),
        ("rv10-essais.rm", 60),
        ("rv10-v1.rm", 30),
        ("rv20-essais.rm", 60),
        ("rv20-rpr.rm", 60),
        ("rv20-bruit.rm", 30),
        ("rv40-essais.rm", 120),
        ("rv40-tailles.rm", 60),
        ("rv40-grand.rm", 30),
        ("rv30-essais.rm", 120),
        ("rv40-debordements.rm", 30),
        ("rv30-debordements.rm", 30),
        ("rv40-gros-boutiste.mkv", 30),
        ("rv30.mkv", 30),
        ("rv10.mkv", 30),
        ("theora.ogv", 60),
        ("theora-422.ogv", 60),
        ("theora-444.mkv", 60),
        ("theora-bruit.ogv", 30),
        ("theora-essais.ogv", 120),
        ("theora-tables.ogv", 60),
        ("theora-profond.ogv", 30),
        ("theora-region-33.ogv", 30),
        ("theora-long.ogv", 30),
        ("theora-quatre.ogv", 60),
        ("theora-echelles.ogv", 30),
        ("vp8.ogv", 60),
        ("wmv3-simple.wmv", 60),
        ("wmv3.avi", 60),
        ("wmv3-transformee-simple.mkv", 30),
        ("wmv3-recouvrement.wmv", 60),
        ("wmv3-plage.avi", 30),
        ("wmv3-quant.wmv", 30),
        ("wmv3-echappements.mkv", 60),
        ("wmv3-bi.avi", 30),
        ("wmv3-seuils.avi", 30),
        ("vc1-sans-codes.avi", 60),
        ("vc1.wmv", 60),
        ("vc1-recouvrement.mkv", 60),
        ("vc1-plans.mkv", 120),
        ("vc1-dquant.mp4", 120),
        ("vc1-options.ts", 60),
        ("vc1-tranches.mkv", 60),
        ("vc1-entrelace.wmv", 60),
        ("vc1-trames.mkv", 120),
        ("vc1-trames-ip.mkv", 60),
        ("vc1-bruit.mkv", 30),
        ("mpeg2.mxf", 60),
        ("h264.mxf", 30),
        ("mpeg2-d10.mxf", 10),
        ("dv-opatom.mxf.gz", 10),
        ("dv-pal.dv.gz", 10),
        ("dv-ntsc.dv.gz", 10),
        ("dvhd-1080i60-champ.dv.gz", 6),
        ("dv50.mov.gz", 10),
        ("prores.mov", 60),
        ("prores-4444-alpha16.mov", 60),
        ("prores-entrelace.mov", 30),
        ("prores-proxy-impair.mkv", 30),
        ("prores.mxf", 30),
        ("av1-intra.webm", 60),
        ("av1-10b.mp4", 60),
        ("av1-444-ecran.webm", 60),
        ("av1-sans-perte.webm", 30),
        ("av1-filtres.mkv", 60),
        ("av1-sb128.webm", 30),
        ("av1-tuiles.mp4", 30),
        ("av1-grain.ivf", 60),
        ("av1-essais.ivf", 60),
        ("av1-superres.ivf", 30),
        ("av1-groupes.ivf", 30),
        ("av1-rav1e.mkv", 30),
        ("av1.flv", 30),
        ("av1-copie.ivf", 30),
        ("vp6f.flv", 60),
        ("vp6-essais.flv", 60),
        ("vp6-huffman.flv", 60),
        ("vp6a.flv", 60),
        ("vp6.avi", 30),
        ("vp6.mkv", 30),
        ("vp6-debordements.flv", 30),
    ];
    for (f, n) in fichiers {
        let origine = fixture(f);
        for _ in 0..n {
            let mut data = origine.clone();
            match hasard() % 4 {
                0 => data.truncate((hasard() % origine.len() as u64) as usize),
                _ => {
                    for _ in 0..1 + hasard() % 8 {
                        let i = (hasard() % data.len() as u64) as usize;
                        data[i] ^= 1 << (hasard() % 8);
                    }
                }
            }
            let _ = planche(&data, 3);
        }
    }
}

/// Plages des paquets d'un fichier IVF (en-tête de 12 octets chacun).
fn paquets_ivf(data: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut o = u16::from_le_bytes([data[6], data[7]]) as usize;
    let mut paquets = Vec::new();
    while o + 12 <= data.len() {
        let n = u32::from_le_bytes(data[o..o + 4].try_into().unwrap()) as usize;
        paquets.push(o + 12..o + 12 + n);
        o += 12 + n;
    }
    paquets
}

#[test]
fn vp9_hors_de_attendu() {
    // Images intra-seules (cachées, puis réaffichées : ffprobe ne les dit pas
    // clés, l'index non plus) ; débordements des transformées, où la crate
    // suit le code C de ffmpeg (`-cpuflags 0`) et non son assembleur x86.
    // attendu-vp9.txt : fichier, format, étiquette, rang du paquet IVF, empreinte.
    let texte = String::from_utf8(fixture("attendu-vp9.txt")).unwrap();
    let lignes: Vec<Vec<&str>> = texte.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lignes.len(), 7);
    for l in &lignes {
        let (f, format, etiquette, rang, empreinte) = (l[0], l[1], l[2], l[3].parse::<usize>().unwrap(), l[4]);
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        let paquets = paquets_ivf(&data);
        let paquet = &data[paquets[rang].clone()];
        let mut e = v.echantillon(&data, 0).unwrap().entree;
        if etiquette == "intra" {
            // Pas une image clé pour l'index : on décode le paquet lui-même.
            assert!(!v.cles().iter().any(|c| c.position == paquets[rang].start as u64), "{f} n°{rang}");
            e.donnees = paquet.to_vec();
        } else {
            let i = v.cles().iter().position(|c| c.position == paquets[rang].start as u64).unwrap();
            e = v.echantillon(&data, i).unwrap().entree;
        }
        let (fmt, plans) = plans_decodes(&e).unwrap_or_else(|err| panic!("{f} n°{rang} : {err}"));
        assert_eq!(fmt, format, "{f} n°{rang}");
        assert_eq!(sha(&plans), empreinte, "{f} n°{rang} ({etiquette})");
    }
}

#[test]
fn av1_hors_de_attendu() {
    // Images intra-seules (montrées, mais que ffprobe ne dit pas clés,
    // l'index non plus) : le paquet IVF lui-même, décodé.
    let texte = String::from_utf8(fixture("attendu-av1.txt")).unwrap();
    let lignes: Vec<Vec<&str>> = texte.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lignes.len(), 2);
    for l in &lignes {
        let (f, format, rang, empreinte) = (l[0], l[1], l[3].parse::<usize>().unwrap(), l[4]);
        let data = fixture(f);
        let v = Video::ouvrir(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        let paquets = paquets_ivf(&data);
        assert!(!v.cles().iter().any(|c| c.position == paquets[rang].start as u64), "{f} n°{rang}");
        let mut e = v.echantillon(&data, 0).unwrap().entree;
        e.donnees = data[paquets[rang].clone()].to_vec();
        let (fmt, plans) = plans_decodes(&e).unwrap_or_else(|err| panic!("{f} n°{rang} : {err}"));
        assert_eq!(fmt, format, "{f} n°{rang}");
        assert_eq!(sha(&plans), empreinte, "{f} n°{rang}");
    }
}

#[test]
fn vp9_super_images() {
    // Super-images que libvpx n'écrit pas : l'image clé n'y est pas la
    // première (réaffichage, ou image intra-seule avant elle) ; index aux
    // tailles sur 2 octets. Le décodeur prend l'image clé.
    let data = fixture("vp9-essais.ivf");
    let v = Video::ouvrir(&data).unwrap();
    let paquets = paquets_ivf(&data);
    let cle = data[paquets[0].clone()].to_vec();
    // Paquet 21 : image intra-seule puis son réaffichage (index sur 4 octets).
    let p21 = &data[paquets[21].clone()];
    let n_intra = u32::from_le_bytes(p21[p21.len() - 9..p21.len() - 5].try_into().unwrap()) as usize;
    assert_eq!(n_intra + 1 + 10, p21.len());
    let intra = p21[..n_intra].to_vec();
    let super_image = |images: &[&[u8]]| {
        let m = 0xC8 | (images.len() as u8 - 1); // tailles sur 2 octets
        let mut d: Vec<u8> = images.concat();
        d.push(m);
        for i in images {
            d.extend_from_slice(&(i.len() as u16).to_le_bytes());
        }
        d.push(m);
        d
    };
    let mut e = v.echantillon(&data, 0).unwrap().entree;
    let attendu = plans_decodes(&e).unwrap();
    for (nom, paquet) in [("réaffichage puis image clé", super_image(&[&[0x88], &cle])), ("intra-seule puis image clé", super_image(&[&intra, &cle]))] {
        e.donnees = paquet;
        assert_eq!(plans_decodes(&e).unwrap(), attendu, "{nom}");
    }
    // L'image intra-seule seule, elle, se décode (elle est dans attendu-vp9.txt).
    e.donnees = intra;
    assert!(plans_decodes(&e).is_ok());
}

#[test]
fn dv_prores_vp8_vp9() {
    let ouvrir = |f: &str| {
        let d = fixture(f);
        (Video::ouvrir(&d).unwrap_or_else(|e| panic!("{f} : {e}")), d)
    };
    let image = |v: &Video, d: &Vec<u8>, i: usize| decoder(&v.echantillon(d, i).unwrap()).unwrap_or_else(|e| panic!("n°{i} : {e}")).decodee;
    // Conteneur, code du codec (profil pour le DV brut), plans, dimensions
    // affichées. DV : proportions des pixels du flux (4:3 : 16:15 en 625
    // lignes, 8:9 en 525 ; DVCPRO HD : 3:2 en 1280 × 1080, 4:3 en 1440 ×
    // 1080), sauf celles du conteneur (pasp 1:1 écrit par ffmpeg en MOV,
    // taille d'affichage Matroska). ProRes 4444 : 12 bits (ap4h, ap4x),
    // opacité comprise. Matroska : ProRes sans son atome icpf.
    for (f, conteneur, code, plans, l, h) in [
        ("dv-pal.dv.gz", Conteneur::Dv, "DV 625/50", "yuv420p", 768, 576),
        ("dv-ntsc.dv.gz", Conteneur::Dv, "DV 525/60", "yuv411p", 640, 480),
        ("dvhd-1080i60-champ.dv.gz", Conteneur::Dv, "DVCPRO HD 1080i60", "yuv422p", 1920, 1080),
        ("dvcpro.mov.gz", Conteneur::Mp4, "dvpp", "yuv411p", 720, 576),
        ("dv50.mov.gz", Conteneur::Mp4, "dv5p", "yuv422p", 720, 576),
        ("dvhd-720p60.mov.gz", Conteneur::Mp4, "dvhp", "yuv422p", 960, 720),
        ("dv50-ntsc.avi.gz", Conteneur::Avi, "dvsd", "yuv422p", 640, 480),
        ("dv-bruit.mkv.gz", Conteneur::Matroska, "V_MS/VFW/FOURCC", "yuv420p", 720, 576),
        ("dvhd-1080i50.mxf.gz", Conteneur::Mxf, "", "yuv422p", 1920, 1080),
        ("prores.mov", Conteneur::Mp4, "apcn", "yuv422p10le", 128, 96),
        ("prores-proxy-impair.mkv", Conteneur::Matroska, "V_PRORES", "yuv422p10le", 99, 67),
        ("prores-4444-alpha16.mov", Conteneur::Mp4, "ap4h", "yuva444p12le", 96, 64),
        ("prores-xq-alpha8.mov", Conteneur::Mp4, "ap4x", "yuva444p12le", 96, 64),
        ("prores.mxf", Conteneur::Mxf, "", "yuv422p10le", 128, 96),
        ("vp8-mire.webm", Conteneur::WebM, "V_VP8", "yuv420p", 176, 144),
        ("vp8-impair.mkv", Conteneur::Matroska, "V_VP8", "yuv420p", 175, 97),
        ("vp8.avi", Conteneur::Avi, "VP80", "yuv420p", 64, 48),
        ("vp8-essais.ivf", Conteneur::Ivf, "VP80", "yuv420p", 112, 80),
        ("vp9.webm", Conteneur::WebM, "V_VP9", "yuv420p", 96, 64),
        ("vp9-10b.mp4", Conteneur::Mp4, "vp09", "yuv420p10le", 96, 64),
        ("vp9-12b.ivf", Conteneur::Ivf, "VP90", "yuv420p12le", 96, 64),
        ("vp9-422-12b.mkv", Conteneur::Matroska, "V_VP9", "yuv422p12le", 96, 64),
        ("vp9-440-10b-impair.mkv", Conteneur::Matroska, "V_VP9", "yuv440p10le", 70, 66),
        ("vp9.avi", Conteneur::Avi, "VP90", "yuv420p", 96, 64),
        ("vp9.flv", Conteneur::Flv, "vp09", "yuv420p", 96, 64),
    ] {
        let (v, d) = ouvrir(f);
        assert_eq!(v.piste.conteneur, conteneur, "{f}");
        if !code.is_empty() {
            assert_eq!(v.codec().1, code, "{f}");
        }
        let i = image(&v, &d, 0);
        assert_eq!((i.pixels.as_str(), i.largeur, i.hauteur), (format!("YCbCr {plans}").as_str(), l, h), "{f}");
        let nom = match v.codec().0 {
            Codec::Dv => "DVCPRO HD",
            Codec::ProRes => "Apple ProRes",
            Codec::Vp9 => "VP9",
            _ => "VP8",
        };
        assert!(i.decodeur.contains(nom), "{f} : {}", i.decodeur);
    }
    let (v, d) = ouvrir("prores-proxy-impair.mkv");
    assert_ne!(&v.octets(&d, 0).unwrap()[4..8], b"icpf");
    // ProRes : profondeur d'après le code du conteneur, comme ffmpeg (même
    // image 4444 annoncée apch : 10 bits).
    let mut d = fixture("prores-4444-alpha16.mov");
    let p = d.windows(4).position(|w| w == b"ap4h").unwrap();
    d[p..p + 4].copy_from_slice(b"apch");
    let v = Video::ouvrir(&d).unwrap();
    assert_eq!(image(&v, &d, 0).pixels, "YCbCr yuva444p10le");
    // IVF : base de temps de l'en-tête (1/10 s), une image clé par image,
    // instants d'après les horodatages.
    let (v, _) = ouvrir("vp8-essais.ivf");
    assert_eq!((v.piste.echelle, v.piste.echantillons, v.cles().len()), (10, 27, 27));
    assert!(v.cles().iter().enumerate().all(|(k, c)| c.instant == k as i64 && c.numero == k as u32 + 1));
    assert!((v.duree().unwrap() - 2.7).abs() < 1e-9);
    // VP8 : une image prédite n'est pas une image clé (premier bit), ni pour
    // l'index IVF ni pour le décodeur.
    let mut d = fixture("vp8-q0.ivf");
    let (v, _) = ouvrir("vp8-q0.ivf");
    for c in v.cles() {
        d[c.position as usize] |= 1;
    }
    assert!(matches!(Video::ouvrir(&d), Err(Erreur::SansIndex)));
    let (v, d) = ouvrir("vp8-mire.webm");
    let mut e = v.echantillon(&d, 1).unwrap();
    e.entree.donnees[0] |= 1;
    assert!(matches!(decoder_entree(&e.entree), Err(Erreur::Incoherent(m)) if m.contains("pas une image clé")));
    // VP9 en IVF : comme l'analyseur de ffmpeg, image clé d'après la première
    // image du paquet ; une super-image (image de référence cachée, puis image
    // prédite montrée), une image intra-seule ou un réaffichage ne le sont
    // pas, et le décodeur n'y trouve pas d'image clé.
    let (v, d) = ouvrir("vp9-arf.ivf");
    assert_eq!((v.piste.echantillons, v.cles().len()), (50, 2));
    let paquets = paquets_ivf(&d);
    let mut e = v.echantillon(&d, 0).unwrap();
    let superieure = paquets.iter().find(|p| d[p.end - 1] & 0xE0 == 0xC0).unwrap().clone();
    e.entree.donnees = d[superieure].to_vec();
    assert!(matches!(decoder_entree(&e.entree), Err(Erreur::Incoherent(m)) if m.contains("pas d'image clé")));
    let (v, _) = ouvrir("vp9-essais.ivf");
    assert_eq!((v.piste.echantillons, v.cles().len()), (24, 21));
}

/// AVIF : plans de l'image principale (opacité comprise) identiques à ceux
/// que décode libavif 1.0.4 (`attendu-avif.txt`, `fabrication/avif_attendu.py`).
#[test]
fn avif_comme_libavif() {
    let texte = String::from_utf8(fixture("attendu-avif.txt")).unwrap();
    let lignes: Vec<Vec<&str>> = texte.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lignes.len(), 30);
    for l in &lignes {
        let (f, format, empreinte) = (l[0], l[1], l[2]);
        let data = fixture(f);
        assert!(avif::est_avif(&data), "{f}");
        let (fmt, plans) = avif::plans(&data).unwrap_or_else(|e| panic!("{f} : {e}"));
        assert_eq!((fmt.as_str(), sha(&plans).as_str()), (format, empreinte), "{f}");
        // Même image décodée, mêmes dimensions que les propriétés annoncent.
        let d = avif::decoder(&data).unwrap();
        assert_eq!(hex(&d.empreinte_pixels), empreinte, "{f}");
        assert_eq!(avif::dimensions(&data).unwrap(), (d.largeur, d.hauteur), "{f}");
        assert_eq!(d.decodeur, avif::DECODEUR_AVIF);
        assert_eq!(d.rgba.len(), (d.largeur * d.hauteur * 4) as usize, "{f}");
    }
}

/// Remplace la première occurrence de `de` par `vers` (même longueur).
fn remplacer(d: &mut [u8], de: &[u8], vers: &[u8]) {
    let i = d.windows(de.len()).position(|w| w == de).unwrap();
    d[i..i + vers.len()].copy_from_slice(vers);
}

/// AVIF : refus de ce que libavif refuse (opacité d'une autre profondeur,
/// grille impaire en 4:2:0) et de ce que la crate ne décode pas (image en
/// couches, point de fonctionnement ou couche choisis, propriété essentielle
/// inconnue) ; morceau de longueur nulle lu jusqu'au bout (ISO/IEC
/// 14496-12, que libavif ne suit pas) ; aucune panique sur un fichier abîmé.
#[test]
fn avif_refus_et_limites() {
    let message = |d: &[u8]| avif::plans(d).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(message(&fixture("avif-couches.avif")).contains("image en couches (a1lx)"));
    assert!(matches!(avif::plans(&fixture("avif-couches.avif")), Err(Erreur::CodecNonCouvert(_))));
    assert!(message(&fixture("avif-opacite-autre.avif")).contains("autre taille ou profondeur"));
    assert_eq!(sha(&avif::plans(&fixture("avif-morceaux.avif")).unwrap().1), sha(&avif::plans(&fixture("avif-444.avif")).unwrap().1));
    // Index de morceau dans iloc (que libavif refuse) : lu et ignoré.
    assert_eq!(avif::plans(&fixture("avif-index.avif")).unwrap(), avif::plans(&fixture("avif-420.avif")).unwrap());
    // Grille de 65 × 127 en 4:2:0 (MIAF 7.3.11.4.2) ; 66 × 126 est admise.
    let mut d = fixture("avif-grille.avif");
    remplacer(&mut d, &[0, 0, 1, 1, 0, 0x80, 0, 0x80], &[0, 0, 1, 1, 0, 65, 0, 127]);
    assert!(message(&d).contains("dimensions impaires"));
    // Propriétés renommées : essentielle inconnue (av1C) ; a1op et lsel
    // (colr : premier octet « n », points et couches autres que 0 et tous).
    let mut d = fixture("avif-420.avif");
    remplacer(&mut d, b"av1C", b"zzzz");
    assert!(message(&d).contains("propriété essentielle « zzzz » inconnue"));
    for (nom, texte) in [(&b"a1op"[..], "point de fonctionnement"), (b"lsel", "couche choisie")] {
        let mut d = fixture("avif-420.avif");
        remplacer(&mut d, b"colr", nom);
        assert!(message(&d).contains(texte), "{texte}");
    }
    // Pas d'image : HEIF sans boîte meta, ni gestionnaire pict, ni élément principal.
    let mut d = fixture("avif-420.avif");
    remplacer(&mut d, b"meta", b"free");
    assert!(message(&d).contains("meta absente"));
    let mut d = fixture("avif-420.avif");
    remplacer(&mut d, b"pict", b"vide");
    assert!(message(&d).contains("hdlr"));
    let mut d = fixture("avif-420.avif");
    remplacer(&mut d, b"pitm", b"free");
    assert!(message(&d).contains("pitm"));
    assert!(!avif::est_avif(&fixture("hevc8.mp4")));
    // Fichiers tronqués ou altérés : erreurs, jamais de panique.
    for f in ["avif-grille.avif", "avif-opacite-prem-10b.avif", "avif-grand.avif", "avif-idat.avif", "avif-transformations.avif"] {
        let d = fixture(f);
        for n in (0..d.len()).step_by(7) {
            let _ = avif::decoder(&d[..n]);
            let _ = avif::dimensions(&d[..n]);
        }
        let mut graine = 0x9E37_79B9u32;
        for _ in 0..300 {
            let mut e = d.clone();
            for _ in 0..3 {
                graine ^= graine << 13;
                graine ^= graine >> 17;
                graine ^= graine << 5;
                let i = graine as usize % e.len();
                e[i] = (graine >> 24) as u8;
            }
            let _ = avif::decoder(&e);
            let _ = avif::dimensions(&e);
        }
    }
}

/// AVIF : transformations (découpe, rotation, miroir, dans l'ordre de MIAF),
/// proportions des pixels, opacité ; les images RVBA de la crate (sa
/// conversion) sont fixées par leur empreinte.
#[test]
fn avif_transformations_et_opacite() {
    use image::imageops::{crop_imm, flip_horizontal, flip_vertical, rotate270, rotate90};
    let rvba = |f: &str| {
        let d = avif::decoder(&fixture(f)).unwrap();
        image::RgbaImage::from_raw(d.largeur, d.hauteur, d.rgba).unwrap()
    };
    // Mêmes plans que avif-420 : découpe (8, 4, 80 × 48), quart de tour à
    // gauche, miroir gauche-droite.
    let attendu = flip_horizontal(&rotate270(&crop_imm(&rvba("avif-420.avif"), 8, 4, 80, 48).to_image()));
    assert_eq!(rvba("avif-transformations.avif"), attendu);
    // Mêmes plans que avif-444 : trois quarts de tour à gauche, miroir haut-bas ;
    // un demi-tour (irot retouché à 2).
    assert_eq!(rvba("avif-rotation.avif"), flip_vertical(&rotate90(&rvba("avif-444.avif"))));
    let mut d = fixture("avif-rotation.avif");
    retoucher(&mut d, b"irot", 4, &[2]);
    let r = avif::decoder(&d).unwrap();
    assert_eq!(image::RgbaImage::from_raw(r.largeur, r.hauteur, r.rgba).unwrap(), flip_vertical(&image::imageops::rotate180(&rvba("avif-444.avif"))));
    assert_eq!(avif::dimensions(&d).unwrap(), (96, 64));
    // Nature des pixels : RVB (matrice identité) ou YCbCr.
    assert_eq!(avif::decoder(&fixture("avif-sans-perte.avif")).unwrap().pixels, "RVB gbrp");
    assert_eq!(avif::decoder(&fixture("avif-opacite.avif")).unwrap().pixels, "YCbCr yuva420p");
    // Pixels 4:3 tournés d'un quart : la hauteur s'étire.
    let p = rvba("avif-pasp.avif");
    assert_eq!(p.dimensions(), (64, 128));
    // Opacité 8 bits : celle des plans ; prémultipliée en 10 bits : ramenée à
    // 8 bits, couleurs divisées par l'opacité.
    let data = fixture("avif-opacite.avif");
    let (_, plans) = avif::plans(&data).unwrap();
    let a = &plans[plans.len() - 96 * 64..];
    let img = rvba("avif-opacite.avif");
    assert!(img.pixels().zip(a).all(|(p, &a)| p[3] == a));
    let img = rvba("avif-opacite-prem-10b.avif");
    let (_, plans) = avif::plans(&fixture("avif-opacite-prem-10b.avif")).unwrap();
    let a = &plans[plans.len() - 2 * 96 * 64..];
    for (p, a) in img.pixels().zip(a.chunks_exact(2)) {
        let a = u16::from_le_bytes([a[0], a[1]]) as f32 / 1023.0;
        assert_eq!(p[3], (a * 255.0).round() as u8);
    }
    for (f, attendu) in [
        ("avif-opacite-prem-10b.avif", "7b9e8927b1aae173e1459df1425b40a49bc005b3f30a561b032b395786412f1d"),
        ("avif-gris-12b.avif", "d3c888606eb9950cc6d6613eb7b49b3855968d14fa418775bfcef8516cba5299"),
        ("avif-sans-perte.avif", "a4baf174e9eb652f5b90402d643228f02e5168f352596aedeffbb167c11b4823"),
        ("avif-cicp.avif", "36f0bd1644bfced43e9da0cf60657f3b85e3e6282332f82e2d695d35043eb346"),
        ("avif-pasp.avif", "9fa111d7a5651b86d136c7f567ecd2fabec2f5a8fc944bccfc758369460e61c9"),
        ("avif-grille-444-12b.avif", "728d7e226d4ba799e7fc6719436a09bbcf0172367272a926912bf7296e9ac3fe"),
    ] {
        let d = avif::decoder(&fixture(f)).unwrap();
        assert_eq!(sha(&d.rgba), attendu, "{f} : {}", d.pixels);
    }
}

/// Cinepak : refus (en-tête tronqué, image vide, taille nulle, bande hors de
/// l'image) ; données tronquées : pas de panique ; dimensions du conteneur ;
/// palette du Macintosh de QuickTime (celle de ffmpeg, `qtpalette.c`).
#[test]
fn cinepak_refus_et_limites() {
    let data = fixture("cinepak-essais.avi");
    let v = Video::ouvrir(&data).unwrap();
    let e = v.echantillon(&data, 0).unwrap().entree;
    assert_eq!(e.config, vec![24]);
    let essai = |d: &[u8]| {
        let mut e = e.clone();
        e.donnees = d.to_vec();
        decoder_entree(&e).err().map(|x| x.to_string()).unwrap_or_default()
    };
    let p = e.donnees.clone();
    assert!(essai(&p[..9]).contains("en-tête d'image tronqué"));
    let mut vide = p.clone();
    vide[8..10].copy_from_slice(&[0, 0]);
    assert!(essai(&vide).contains("sans bandes"));
    let mut nulle = p.clone();
    nulle[1..4].copy_from_slice(&[0, 0, 0]);
    assert!(essai(&nulle).contains("taille d'image nulle"));
    // Taille annoncée plus de 20 fois celle du paquet.
    let mut grosse = p.clone();
    grosse[1..4].copy_from_slice(&((p.len() * 21) as u32).to_be_bytes()[1..]);
    assert!(essai(&grosse).contains("tronquée"));
    // Bande plus large que l'image (arrondie à 4) : image laissée telle quelle (noire).
    let mut large = p.clone();
    large[20..22].copy_from_slice(&100u16.to_be_bytes());
    let (_, plans) = { let mut e = e.clone(); e.donnees = large; plans_decodes(&e).unwrap() };
    assert!(plans.iter().all(|&x| x == 0));
    // Bande 0 plus haute que l'image : refusée, rien n'est décodé.
    let mut haute = p.clone();
    haute[18..20].copy_from_slice(&68u16.to_be_bytes());
    let (_, plans) = { let mut e = e.clone(); e.donnees = haute; plans_decodes(&e).unwrap() };
    assert!(plans.iter().all(|&x| x == 0));
    // Paquet de deux images à la suite (taille multiple de la taille
    // annoncée) : pas de Sega FILM, la première est décodée.
    let double = [p.clone(), p.clone()].concat();
    let (_, plans) = { let mut e = e.clone(); e.donnees = double; plans_decodes(&e).unwrap() };
    assert_eq!(plans, plans_decodes(&e).unwrap().1);
    // En-têtes de bandes : 12 octets chacun ; première bande de 12 octets
    // (vide) admise, d'au plus la taille de l'image ; taille annoncée égale.
    let mut entetes = p[..10 + 11].to_vec();
    entetes[1..4].copy_from_slice(&[0, 0, 21]);
    assert!(essai(&entetes).contains("en-têtes de bandes tronqués"), "{}", essai(&entetes));
    let mut vide = p.clone();
    vide[11..14].copy_from_slice(&[0, 0, 12]);
    let (_, plans) = { let mut e = e.clone(); e.donnees = vide; plans_decodes(&e).unwrap() };
    assert!(plans.iter().all(|&x| x == 0));
    let mut egale = p.clone();
    egale[11..14].copy_from_slice(&p[1..4]);
    assert_eq!(plans_decodes(&{ let mut e = e.clone(); e.donnees = egale; e }).unwrap(), plans_decodes(&e).unwrap());
    // Bandes multiples (image n°2 : 3 bandes) : une bande vide (x1 = x2)
    // ou invalide arrête le décodage, les suivantes ne sont pas lues.
    let e3 = v.echantillon(&data, 1).unwrap().entree;
    let p3 = e3.donnees.clone();
    assert_eq!(u16::from_be_bytes([p3[8], p3[9]]), 3);
    for (decalage, octets) in [(16, &[0u8, 96][..]), (20, &[0, 100])] {
        let mut q = p3.clone();
        q[decalage..decalage + 2].copy_from_slice(octets);
        let (_, plans) = plans_decodes(&{ let mut e = e3.clone(); e.donnees = q; e }).unwrap();
        assert!(plans.iter().all(|&x| x == 0), "{decalage}");
    }
    // Dictionnaires hérités (image n°4, drapeau 1 à 0) : sans l'héritage,
    // l'image change.
    let e4 = v.echantillon(&data, 3).unwrap().entree;
    assert_eq!(e4.donnees[0] & 1, 0);
    let mut q = e4.donnees.clone();
    q[0] |= 1;
    assert_ne!(plans_decodes(&{ let mut e = e4.clone(); e.donnees = q; e }).unwrap(), plans_decodes(&e4).unwrap());
    // 8 bits sans palette (Matroska VFW) : index sur une palette nulle, image noire.
    let pal = fixture("cinepak-palette.avi");
    let vp = Video::ouvrir(&pal).unwrap();
    let mut ep = vp.echantillon(&pal, 0).unwrap().entree;
    assert_eq!((ep.config[0], ep.config.len()), (8, 1 + 1024));
    ep.config.truncate(1);
    assert!(plans_decodes(&ep).unwrap().1.iter().all(|&x| x == 0));
    // Paquets tronqués ou altérés : aucune panique.
    for n in 0..p.len() {
        let _ = essai(&p[..n]);
    }
    let mut graine = 0x2545_F491u32;
    for _ in 0..2000 {
        let mut q = p.clone();
        for _ in 0..4 {
            graine ^= graine << 13;
            graine ^= graine >> 17;
            graine ^= graine << 5;
            let i = graine as usize % q.len();
            q[i] = (graine >> 24) as u8;
        }
        let _ = essai(&q);
    }
    // Dimensions du conteneur : celles de l'image, sans le multiple de 4.
    let mut e2 = e.clone();
    (e2.largeur, e2.hauteur) = (90, 61);
    let d = decoder_entree(&e2).unwrap();
    assert_eq!((d.largeur, d.hauteur), (90, 61));
    (e2.largeur, e2.hauteur) = (0, 61);
    assert!(decoder_entree(&e2).is_err());
    // Palette du Macintosh : les couleurs d'une vidéo dont tous les index sont présents.
    let data = fixture("cinepak-mac.mov");
    let v = Video::ouvrir(&data).unwrap();
    let e = v.echantillon(&data, 0).unwrap().entree;
    assert_eq!((e.config[0], e.config.len()), (8, 1 + 4 * 256));
    let pal: Vec<[u8; 3]> = e.config[1..].chunks(4).map(|c| [c[2], c[1], c[0]]).collect();
    let qt = std::fs::read_to_string(format!("{}/tests/fixtures/fabrication/qtpalette-256.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let attendue: Vec<[u8; 3]> = qt.lines().map(|l| {
        let v: Vec<u8> = l.split_whitespace().map(|x| u8::from_str_radix(x, 16).unwrap()).collect();
        [v[0], v[1], v[2]]
    }).collect();
    assert_eq!(pal, attendue);
}

/// Remplace `n` octets à `decalage` après la première occurrence de `motif`.
fn retoucher(d: &mut [u8], motif: &[u8], decalage: usize, octets: &[u8]) {
    let i = d.windows(motif.len()).position(|w| w == motif).unwrap() + decalage;
    d[i..i + octets.len()].copy_from_slice(octets);
}

/// AVIF retouchés en mémoire : grilles invalides, références d'opacité et
/// de prémultiplication mal dirigées, taille ou couleurs déclarées autres,
/// champs réservés, versions de boîtes, associations vides.
#[test]
fn avif_retouches() {
    let message = |d: &[u8]| avif::plans(d).err().map(|e| e.to_string()).unwrap_or_default();
    // Grilles (descripteur dans idat : version, drapeaux, lignes - 1,
    // colonnes - 1, largeur, hauteur de 16 bits ; tuiles de 64 × 64).
    let grille = fixture("avif-grille.avif");
    let descripteur = [0u8, 0, 1, 1, 0, 0x80, 0, 0x80];
    for (nouveau, attendu) in [
        ([1u8, 0, 1, 1, 0, 0x80, 0, 0x80], "version de grille"),
        ([0, 0, 0, 1, 0, 0x80, 0, 0x80], "nombre de tuiles"),
        ([0, 0, 1, 1, 0, 0, 0, 0x80], "grille AVIF"),
        ([0, 0, 1, 1, 0, 0x80, 0, 0], "grille AVIF"),
        ([0, 0, 1, 1, 0, 0x82, 0, 0x80], "couvrent pas"),
        ([0, 0, 1, 1, 0, 0x40, 0, 0x80], "couvrent pas"),
        ([0, 0, 1, 1, 0, 0x80, 0, 0x82], "couvrent pas"),
        ([0, 0, 1, 1, 0, 0x80, 0, 0x40], "couvrent pas"),
        ([0, 0, 1, 1, 0, 65, 0, 126], "dimensions impaires"),
        ([0, 0, 1, 1, 0, 66, 0, 127], "dimensions impaires"),
    ] {
        let mut d = grille.clone();
        remplacer(&mut d, &descripteur, &nouveau);
        assert!(message(&d).contains(attendu), "{nouveau:?} : {}", message(&d));
    }
    // Tuile qui serait elle-même une grille.
    let mut d = grille.clone();
    remplacer(&mut d, b"av01", b"grid");
    assert!(message(&d).contains("type « grid »"), "{}", message(&d));
    // Opacité : référence auxl vers un autre élément que l'image ; prem
    // depuis ou vers un autre élément, ou d'un autre type : sans effet.
    let mut d = fixture("avif-opacite.avif");
    retoucher(&mut d, b"auxl", 8, &[0, 0x63]);
    assert_eq!(avif::plans(&d).unwrap().0, "yuv420p");
    let prem = fixture("avif-opacite-prem-10b.avif");
    let rvba = |d: &[u8]| avif::decoder(d).unwrap().rgba;
    let (avec, mut sans) = (rvba(&prem), Vec::new());
    for (decalage, octets) in [(4, &[0u8, 0x63][..]), (8, &[0, 0x63]), (0, b"xxxx")] {
        let mut d = prem.clone();
        retoucher(&mut d, b"prem", decalage, octets);
        let r = rvba(&d);
        assert_ne!(r, avec);
        if !sans.is_empty() {
            assert_eq!(r, sans);
        }
        sans = r;
    }
    // ispe d'une autre hauteur que l'image décodée.
    let mut d = fixture("avif-420.avif");
    retoucher(&mut d, b"ispe", 12, &[0, 0, 0, 63]);
    assert!(message(&d).contains("différente de ispe"));
    // nclx : la matrice déclarée l'emporte sur celle du flux AV1.
    let mut d = fixture("avif-444.avif");
    retoucher(&mut d, b"nclx", 8, &[0, 1]);
    assert_ne!(rvba(&d), rvba(&fixture("avif-444.avif")));
    // iloc v0 : bits réservés (taille d'index) ignorés ; iloc v1 : bits
    // réservés de la méthode ignorés, référence à un autre fichier refusée.
    let mut d = fixture("avif-420.avif");
    retoucher(&mut d, b"iloc", 9, &[0x0F]);
    assert_eq!(avif::plans(&d).unwrap(), avif::plans(&fixture("avif-420.avif")).unwrap());
    let idat = fixture("avif-idat.avif");
    let mut d = idat.clone();
    retoucher(&mut d, b"iloc", 14, &[0xF0, 0x11]);
    assert_eq!(avif::plans(&d).unwrap(), avif::plans(&idat).unwrap());
    let mut d = idat.clone();
    retoucher(&mut d, b"iloc", 16, &[0, 1]);
    assert!(matches!(avif::plans(&d), Err(Erreur::CodecNonCouvert(m)) if m.contains("autre fichier")));
    // infe de version 1 (sans type d'élément) : élément ignoré.
    let mut d = fixture("avif-420.avif");
    retoucher(&mut d, b"infe", 4, &[1]);
    assert!(message(&d).contains("introuvable"));
    // ftyp qui n'est pas la première boîte.
    let mut d = b"\0\0\0\x08free".to_vec();
    d.extend_from_slice(&fixture("avif-420.avif"));
    assert!(message(&d).contains("ftyp"));
    // a1op du point de fonctionnement 0 (pixi renommée) : accepté.
    let mut d = fixture("avif-420.avif");
    remplacer(&mut d, b"pixi", b"a1op");
    assert_eq!(avif::plans(&d).unwrap(), avif::plans(&fixture("avif-420.avif")).unwrap());
    // ipma à index de 15 bits : propriété essentielle inconnue refusée.
    let mut d = fixture("avif-grand.avif");
    remplacer(&mut d, b"av1C", b"zzzz");
    assert!(message(&d).contains("essentielle « zzzz »"), "{}", message(&d));
    // Association à l'index 0 (aucune propriété) : ignorée. ipma v0 :
    // nombre d'éléments (4), élément (2), nombre (1), index (1 chacun).
    let d0 = fixture("avif-420.avif");
    let ipco = d0.windows(4).position(|w| w == b"ipco").unwrap() + 4;
    let mut p = ipco;
    let mut rang_pixi = 0;
    for k in 1.. {
        let n = u32::from_be_bytes(d0[p..p + 4].try_into().unwrap()) as usize;
        if &d0[p + 4..p + 8] == b"pixi" {
            rang_pixi = k;
            break;
        }
        p += n;
    }
    let ipma = d0.windows(4).position(|w| w == b"ipma").unwrap() + 4;
    let (nombre, debut) = (d0[ipma + 4 + 4 + 2] as usize, ipma + 4 + 4 + 3);
    let k = (debut..debut + nombre).find(|&i| d0[i] & 0x7F == rang_pixi).unwrap();
    let mut d = d0.clone();
    d[k] &= 0x80;
    assert_eq!(avif::plans(&d).unwrap(), avif::plans(&d0).unwrap());
}

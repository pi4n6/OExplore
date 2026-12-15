//! Images clés d'une vidéo, décodées seules, pour les vignettes d'OExplore.
//!
//! Une vidéo compressée contient quelques images complètes, les images clés ;
//! les autres ne décrivent que des différences. Une image clé se décode seule.
//! Cette crate lit l'index du conteneur, choisit des images clés réparties sur
//! la durée et les décode : ni prédiction de mouvement, ni autres images, ni
//! son, ni filtres, ni réseau, ni écriture. Tout est en Rust sûr.
//!
//! Chaque image est rattachée à sa provenance : piste, numéro d'échantillon,
//! position et longueur dans le fichier, instant (et d'où il vient :
//! `Temps`), empreinte SHA-256 des octets lus. Pour le HEVC, l'empreinte des
//! pixels porte sur les plans YCbCr tels que décodés : HEVC est défini au bit
//! près, et le décodeur de référence (HM) ou `ffmpeg -noautorotate … -f
//! rawvideo` donnent la même empreinte.
//!
//! Conteneurs : MP4, MOV, 3GP (index `moov`, et fragments `moof` des
//! fichiers fragmentés) ; Matroska et WebM (index `Cues`, sinon parcours des
//! grappes) ; AVI (index `idx1` ou OpenDML, sinon parcours de `movi`) ;
//! MPEG-TS et M2TS (parcours des paquets, échantillonné au-delà de
//! `ts::MAX_PARCOURS`) ; MPEG-PS et flux système MPEG-1 (DVD, Vidéo CD,
//! caméscopes, Hikvision ; parcours des packs, échantillonné de même) ; FLV
//! (parcours des balises) ; enregistrements Dahua (`.dav`, trames « DHAV ») ;
//! ASF/WMV (paquets, index simple) ; RealMedia (paquets, index `INDX`) ; Ogg
//! (pages) ; MXF (triplets KLV, tables d'index) ; DV brut (images de taille
//! fixe) ; IVF (en-têtes d'images) ; flux vidéo bruts H.264, HEVC,
//! MPEG-1/2, MPEG-4 Part 2 (découpage en unités d'accès).
//!
//! Codecs : HEVC (IDR, CRA, BLA ; 8 à 12 bits) ; H.264 (images clés intra,
//! 8 à 14 bits, monochrome, 4:2:0, 4:2:2, 4:4:4 et RVB, sans perte compris ;
//! progressif, MBAFF ou en trames séparées ; module `h264`) ; MPEG-1 et MPEG-2 (images I, 4:2:0 et 4:2:2, progressif
//! ou entrelacé ; module `mpeg2`) ; MPEG-4 Part 2 (VOP I ; module `mpeg4`) ;
//! H.263 et H.263+, Sorenson Spark, en-tête court de MPEG-4 (images I ;
//! module `h263`) ; MPEG-4 de Microsoft v2 et v3 (DivX 3), WMV1 et WMV2
//! (images I ; module `msmpeg4`) ; DV, DVCPRO, DVCPRO50, DVCPRO HD (module
//! `dv`) ; Apple ProRes, 422 et 4444 avec opacité, 10 et 12 bits (module
//! `prores`) ; VP8 (images clés, aussi en Ogg ; module `vp8`) ; VP9 (images
//! clés et intra-seules, profils 0 à 3, 8 à 12 bits, 4:2:0 à 4:4:4 et RVB ;
//! module `vp9`) ; Theora (4:2:0, 4:2:2, 4:4:4 ; module `theora`) ; WMV 9
//! (WMV3, profils simple et principal) et VC-1 (profil avancé, progressif,
//! entrelacé en image ou en trames), images I et BI (module `vc1`) ;
//! RealVideo 1 et G2 (RV10, RV20, images intra ; module `rv10`), RealVideo
//! 8, 9 et 10 (RV30, RV40, images intra ; module `rv34`), en RealMedia ou
//! en Matroska ; AV1 (images clés et intra-seules, 8 à 12 bits, monochrome à
//! 4:4:4, outils d'écran, superres, filtres, grain de film ; module `av1`) ;
//! VP6 (VP6, VP6F et VP6A de Flash, en FLV, AVI ou Matroska ; module `vp6`) ;
//! Cinepak (RVB, gris, palette ; AVI, QuickTime, Matroska ; module
//! `cinepak`) ; MJPEG. Images AVIF (module `avif` : conteneur HEIF, grilles,
//! opacité, transformations ; décodées par le module `av1`), et suites
//! d'images AVIF lues comme des vidéos.
//! Les modules `h264`, `mpeg2`, `mpeg4`, `h263`, `msmpeg4`, `dv`, `prores`,
//! `vp8`, `vp9`, `theora`, `vc1`, `rv10`, `rv34`, `av1`, `vp6`, `cinepak` et
//! `avif` sont écrits pour cette crate. Les plans
//! décodés (`Plans`) vont du monochrome au 4:4:4 avec opacité (ou G, B, R),
//! de 8 à 14 bits. Le reste (autres conteneurs, autres codecs — nommés :
//! RealVideo 11, Indeo… —, variantes
//! refusées par les décodeurs, segment fragmenté sans son initialisation)
//! est signalé par `Erreur::ConteneurInconnu`, `Erreur::CodecNonCouvert` ou
//! `Erreur::Fragmente` : l'appelant se rabat sur un autre moyen.
//!
//! Tout parcours est borné : octets lus (`ts::MAX_PARCOURS`, fenêtres),
//! taille d'une image clé (`MAX_ECHANTILLON`), nombre d'images clés gardées
//! (`index::MAX_CLES`), travail par code de départ d'un flux élémentaire
//! (`unites`) ; un fichier fabriqué ne peut que ralentir l'index, de l'ordre
//! d'une seconde par 64 Mio au pire.
//!
//! MPEG-1, MPEG-2 et MPEG-4 Part 2 ne sont pas définis au bit près : la norme
//! tolère de petits écarts de transformée inverse (IEEE 1180). La crate
//! emploie la transformée entière « simple » de ffmpeg, réécrite ici : ses
//! images sont celles de ffmpeg, sauf pour les flux XviD, que ffmpeg décode
//! avec une autre transformée (écart d'un niveau sur quelques pixels). De
//! même pour DV (transformées 8×8 et 2-4-8 de ffmpeg) et ProRes (transformée
//! simple de ffmpeg, 10 et 12 bits) et RealVideo 1 et G2 (transformée
//! simple). VP8, VP9, Theora, VC-1, RealVideo 8, 9 et 10, AV1 et VP6 sont
//! définis au bit près (pour le WMV 9 à transformée « simple », celle de ffmpeg ;
//! pour l'AV1, grain de film compris, comme libdav1d qu'emploie ffmpeg).
//! Quand des coefficients font déborder la transformée (flux hors norme ou
//! extrêmes), la crate suit le code C du décodeur de référence (ffmpeg pour
//! Theora, RealVideo 8 à 10 et VP6, libdav1d pour l'AV1), dont
//! l'assembleur x86 peut alors différer.
//!
//! Usage prévu : l'index est lu par l'appelant (`Video::ouvrir`), le décodage
//! (`decoder_entree`) dans un processus à part, confiné, qui peut être arrêté
//! au bout d'un délai. `Entree` et `Decodee` se transmettent sous forme
//! d'octets (`serialiser`, `deserialiser`).

#![forbid(unsafe_code)]

pub mod asf;
pub mod avi;
pub mod avif;
pub(crate) mod av1;
mod bits;
mod cinepak;
pub mod brut;
mod couleurs;
pub mod dav;
pub mod dif;
mod dv;
mod flux;
pub mod flv;
mod h263;
mod h264;
mod hevc;
mod idct;
pub mod index;
pub mod ivf;
mod jpeg;
pub mod mkv;
pub mod mp4;
mod mpeg2;
mod mpeg4;
mod msmpeg4;
pub mod mxf;
pub mod ogg;
mod prores;
pub mod ps;
pub mod rm;
mod rv10;
mod rv34;
mod tables_av1;
mod tables_dv;
mod tables_mpeg;
mod tables_prores;
mod tables_rv;
mod tables_msmpeg4;
mod tables_theora;
mod tables_vc1;
mod tables_vp8;
mod tables_vp6;
mod tables_vp9;
mod theora;
pub mod ts;
mod unites;
mod vc1;
mod vlc;
mod vp8;
mod vp6;
mod vp9;

use std::fmt;
use std::io;

use sha2::{Digest, Sha256};

pub use index::{Cle, Conteneur, Description, Extraction, Piste, Temps};
pub use mp4::Orientation;

/// Nombre maximal de pixels d'une image clé (une vidéo 8K en a 33 millions).
pub const MAX_PIXELS: u64 = 40_000_000;
/// Taille maximale d'une image clé lue.
pub const MAX_ECHANTILLON: u32 = 64 << 20;

/// Nom et version des décodeurs, pour la provenance.
pub const DECODEUR_HEVC: &str = "heic-decoder 0.1.1";
pub const DECODEUR_JPEG: &str = "zune-jpeg (image 0.25)";
pub const DECODEUR_H264: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (H.264 intra)");
pub const DECODEUR_MPEG2: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (MPEG-1/2 intra, IDCT simple)");
pub const DECODEUR_MPEG4: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (MPEG-4 Part 2 intra, IDCT simple)");
pub const DECODEUR_H263: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (H.263 intra, IDCT simple)");
pub const DECODEUR_SORENSON: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (Sorenson Spark intra, IDCT simple)");
pub const DECODEUR_DV: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (DV, DVCPRO, DVCPRO50, DVCPRO HD)");
pub const DECODEUR_PRORES: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (Apple ProRes, IDCT simple 10 et 12 bits)");
pub const DECODEUR_VP8: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (VP8 intra)");
pub const DECODEUR_VP9: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (VP9 intra)");
pub const DECODEUR_VC1: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (VC-1, WMV 9 intra)");
pub const DECODEUR_THEORA: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (Theora intra)");
pub const DECODEUR_RV10: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (RealVideo 1 et G2 intra, IDCT simple)");
pub const DECODEUR_RV34: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (RealVideo 8, 9 et 10 intra)");
pub const DECODEUR_AV1: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (AV1 intra)");
pub const DECODEUR_VP6: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (VP6, VP6F, VP6A)");
pub const DECODEUR_CINEPAK: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (Cinepak)");
pub const DECODEUR_MSMPEG4: &str = concat!("oexplore-images-cles ", env!("CARGO_PKG_VERSION"), " (MPEG-4 de Microsoft v2, v3, WMV1, WMV2 intra)");

/// Accès en lecture à la vidéo, à n'importe quelle position.
pub trait Lecture {
    fn taille(&self) -> u64;
    /// Remplit `tampon` entièrement depuis `position`, ou échoue.
    fn lire(&self, position: u64, tampon: &mut [u8]) -> io::Result<()>;
}

fn lire_tranche(s: &[u8], position: u64, tampon: &mut [u8]) -> io::Result<()> {
    let debut = usize::try_from(position).map_err(|_| io::ErrorKind::UnexpectedEof)?;
    let fin = debut.checked_add(tampon.len()).ok_or(io::ErrorKind::UnexpectedEof)?;
    tampon.copy_from_slice(s.get(debut..fin).ok_or(io::ErrorKind::UnexpectedEof)?);
    Ok(())
}

impl Lecture for &[u8] {
    fn taille(&self) -> u64 {
        self.len() as u64
    }
    fn lire(&self, position: u64, tampon: &mut [u8]) -> io::Result<()> {
        lire_tranche(self, position, tampon)
    }
}

impl Lecture for Vec<u8> {
    fn taille(&self) -> u64 {
        self.len() as u64
    }
    fn lire(&self, position: u64, tampon: &mut [u8]) -> io::Result<()> {
        lire_tranche(self, position, tampon)
    }
}

/// Lit `n` octets à `position`, moins s'ils dépassent la fin du fichier.
pub(crate) fn lire_au_plus(src: &dyn Lecture, position: u64, n: usize) -> Result<Vec<u8>, Erreur> {
    let reste = src.taille().saturating_sub(position);
    let n = (n as u64).min(reste) as usize;
    let mut b = vec![0u8; n];
    src.lire(position, &mut b).map_err(Erreur::Lecture)?;
    Ok(b)
}

#[derive(Debug)]
pub enum Erreur {
    /// Le fichier ne commence pas comme un MP4, un MOV ou un 3GP.
    PasMp4,
    /// Aucun des conteneurs reconnus, ni flux brut.
    ConteneurInconnu,
    /// Pas d'index (boîte `moov` absente : fichier tronqué ?), ou aucune image
    /// clé trouvée.
    SansIndex,
    /// Segment de MP4 fragmenté sans son initialisation (`moov`), ou
    /// fichier fragmenté dont aucun fragment ne décrit la piste vidéo.
    Fragmente,
    SansPisteVideo,
    /// Codec que la crate ne décode pas (code du conteneur, nom).
    CodecNonCouvert(String),
    /// Structure contradictoire : la vidéo est abîmée ou falsifiée.
    Incoherent(&'static str),
    TropGrand(&'static str),
    Lecture(io::Error),
    Decodage(String),
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Erreur::PasMp4 => f.write_str("pas un fichier MP4, MOV ou 3GP"),
            Erreur::ConteneurInconnu => f.write_str("conteneur non reconnu (ni MP4/MOV/3GP, ni Matroska/WebM, ni AVI, ni MPEG-TS/PS, ni FLV, DAV, ASF, RealMedia, Ogg, MXF, DV, ni flux vidéo brut)"),
            Erreur::SansIndex => f.write_str("index de la vidéo absent ou sans image clé : fichier tronqué ?"),
            Erreur::Fragmente => f.write_str("segment de vidéo fragmentée sans son initialisation (moov) : images illisibles seules"),
            Erreur::SansPisteVideo => f.write_str("aucune piste vidéo"),
            Erreur::CodecNonCouvert(c) => write!(f, "codec non couvert par l'extraction d'images clés : {c}"),
            Erreur::Incoherent(q) => write!(f, "structure incohérente : {q}"),
            Erreur::TropGrand(q) => write!(f, "{q} trop volumineux"),
            Erreur::Lecture(e) => write!(f, "lecture : {e}"),
            Erreur::Decodage(e) => write!(f, "décodage : {e}"),
        }
    }
}

impl std::error::Error for Erreur {}

/// Codec d'une piste.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Hevc,
    H264,
    Mjpeg,
    /// MPEG-1 ou MPEG-2 vidéo (H.262).
    Mpeg2,
    /// MPEG-4 Part 2 (Visual) : DivX, XviD, appareils photo et téléphones.
    Mpeg4,
    /// H.263 et H.263+ : 3GP des anciens téléphones, visioconférence.
    H263,
    /// Sorenson Spark (FLV), dérivé de H.263.
    Sorenson,
    /// MPEG-4 de Microsoft : 2 (MP42), 3 (MP43, DivX 3), 4 (WMV1), 5 (WMV2).
    MsMpeg4(u8),
    /// DV, DVCAM, DVCPRO, DVCPRO50, DVCPRO HD.
    Dv,
    /// Apple ProRes ; configuration : code du conteneur (`ap4h`, `ap4x` : 12 bits).
    ProRes,
    /// VP8 (WebM, Matroska, AVI, IVF).
    Vp8,
    /// VP9 (WebM, Matroska, MP4, IVF, AVI, FLV étendu).
    Vp9,
    /// Theora (Ogg, Matroska) ; configuration : ses en-têtes.
    Theora,
    /// Windows Media Video 9, profils simple et principal (WMV3) ;
    /// configuration : l'en-tête de séquence `STRUCT_C`.
    Wmv3,
    /// VC-1 avancé (WVC1, WMVA) ; configuration : en-tête de séquence et
    /// point d'entrée, s'ils ne sont pas dans les images.
    Vc1,
    /// RealVideo 1 (RV10), G2 (RV20), 8 (RV30), 9 et 10 (RV40) ;
    /// configuration : les données propres du flux (après les 26 premiers
    /// octets de sa description RealMedia).
    Rv10,
    Rv20,
    Rv30,
    Rv40,
    /// AV1 (MP4, Matroska, WebM, IVF, FLV étendu) ; configuration : `av1C`
    /// (ses OBU de séquence).
    Av1,
    /// VP6 d'On2 : image codée de bas en haut (AVI : `VP60`, `VP61`, `VP62`) ;
    /// configuration : données propres du conteneur.
    Vp6,
    /// VP6 de Flash (FLV, AVI `VP6F`) ; configuration : l'octet
    /// d'ajustement des dimensions (FLV).
    Vp6f,
    /// VP6 de Flash avec opacité (FLV, AVI `VP6A`).
    Vp6a,
    /// Cinepak (AVI, QuickTime, Matroska) ; configuration : bits par pixel
    /// déclarés, puis la palette (B, V, R, 0) s'il y en a une.
    Cinepak,
    NonCouvert(&'static str),
}

impl Codec {
    pub fn nom(self) -> &'static str {
        match self {
            Codec::Hevc => "HEVC",
            Codec::H264 => "H.264",
            Codec::Mjpeg => "MJPEG",
            Codec::Mpeg2 => "MPEG-1/2",
            Codec::Mpeg4 => "MPEG-4 Part 2",
            Codec::H263 => "H.263",
            Codec::Sorenson => "Sorenson Spark",
            Codec::MsMpeg4(2) => "MPEG-4 de Microsoft v2",
            Codec::MsMpeg4(3) => "MPEG-4 de Microsoft v3 (DivX 3)",
            Codec::MsMpeg4(4) => "Windows Media Video 7 (WMV1)",
            Codec::MsMpeg4(_) => "Windows Media Video 8 (WMV2)",
            Codec::Dv => "DV",
            Codec::ProRes => "Apple ProRes",
            Codec::Vp8 => "VP8",
            Codec::Vp9 => "VP9",
            Codec::Theora => "Theora",
            Codec::Wmv3 => "Windows Media Video 9 (WMV3)",
            Codec::Vc1 => "VC-1 (WVC1)",
            Codec::Rv10 => "RealVideo 1 (RV10)",
            Codec::Rv20 => "RealVideo G2 (RV20)",
            Codec::Rv30 => "RealVideo 8 (RV30)",
            Codec::Rv40 => "RealVideo 9/10 (RV40)",
            Codec::Av1 => "AV1",
            Codec::Vp6 => "VP6",
            Codec::Vp6f => "VP6 (Flash)",
            Codec::Vp6a => "VP6 avec opacité (Flash)",
            Codec::Cinepak => "Cinepak",
            Codec::NonCouvert(n) => n,
        }
    }
}

/// Codec d'une description MP4 ou QuickTime, d'après son code à quatre lettres
/// (`mp4v` : MPEG-4 Part 2, sauf indication contraire de `esds`).
pub fn codec(format: &[u8; 4]) -> Codec {
    match format {
        b"hvc1" | b"hev1" => Codec::Hevc,
        b"jpeg" | b"mjpa" | b"MJPG" | b"AVDJ" | b"dmb1" => Codec::Mjpeg,
        b"avc1" | b"avc3" => Codec::H264,
        b"avc2" | b"avc4" => Codec::NonCouvert("H.264 avec agrégateurs (avc2, avc4)"),
        b"mp4v" | b"XVID" | b"xvid" | b"DIVX" | b"divx" | b"DX50" | b"FMP4" | b"fmp4" | b"3IV2" | b"MP4V" => Codec::Mpeg4,
        b"mp2v" | b"m2v1" | b"mpg2" | b"MPG2" | b"mpeg" | b"mp1v" | b"m1v " | b"m1v1" | b"mpg1" | b"AVmp" => Codec::Mpeg2,
        [b'x', b'd', b'v', _] | [b'x', b'd', b'5', _] | [b'h', b'd', b'v', _] | [b'm', b'x', _, b'n' | b'p'] | b"xdhd" | b"xdh2" => Codec::Mpeg2,
        b"s263" | b"h263" | b"H263" => Codec::H263,
        b"vp08" => Codec::Vp8,
        b"vp09" => Codec::Vp9,
        b"av01" => Codec::Av1,
        b"vc-1" => Codec::Vc1,
        b"cvid" => Codec::Cinepak,
        b"mjpb" => Codec::NonCouvert("Motion JPEG B"),
        b"apcn" | b"apch" | b"apcs" | b"apco" | b"ap4h" | b"ap4x" => Codec::ProRes,
        b"aprn" | b"aprh" => Codec::NonCouvert("ProRes RAW"),
        b"dvc " | b"dvcp" | b"dvl " | b"dvlp" | b"dvpp" | b"dv5n" | b"dv5p" | b"AVdv" | b"AVd1" | b"dvhq" | b"dvhp" | b"dvh1" | b"dvh2" | b"dvh3" | b"dvh4" | b"dvh5" | b"dvh6" => Codec::Dv,
        _ => Codec::NonCouvert("inconnu"),
    }
}

pub(crate) fn quatre(f: &[u8; 4]) -> String {
    f.iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' }).collect()
}

/// Provenance d'une image : de quels octets du fichier elle vient.
#[derive(Clone, Debug, PartialEq)]
pub struct Provenance {
    pub conteneur: Conteneur,
    pub piste: u32,
    /// Numéro d'échantillon dans la piste, à partir de 1 (0 : inconnu, quand
    /// l'index vient d'un échantillonnage du fichier).
    pub numero: u32,
    /// Plage du fichier qui contient l'image clé.
    pub position: u64,
    pub longueur: u32,
    /// L'image clé occupe toute la plage (sinon, en MPEG-TS et MPEG-PS, elle
    /// est répartie dans les paquets de sa piste, entremêlés à d'autres).
    pub contigue: bool,
    /// MPEG-PS : (début, longueur) de l'image clé dans les charges utiles du
    /// flux vidéo de la plage, mises bout à bout.
    pub coupe: Option<(u32, u32)>,
    /// Instant de présentation dans la piste, en secondes (liste d'édition
    /// non appliquée).
    pub instant: f64,
    /// D'où vient cet instant (horodatage, cadence, estimation).
    pub temps: Temps,
    /// Code du codec dans le conteneur.
    pub format: String,
    /// SHA-256 de la plage `position .. position + longueur` du fichier.
    pub empreinte_octets: [u8; 32],
    /// Image entrelacée codée en deux échantillons, une trame chacun : la
    /// plage de la seconde trame (position, longueur, SHA-256).
    pub seconde: Option<(u64, u32, [u8; 32])>,
}

/// Ce que le décodeur reçoit : l'image clé et de quoi la décoder et l'orienter.
#[derive(Clone, Debug, PartialEq)]
pub struct Entree {
    pub codec: u8,
    pub largeur: u16,
    pub hauteur: u16,
    pub orientation: Orientation,
    pub pasp: Option<(u32, u32)>,
    /// `hvcC` ou `avcC` (MP4, Matroska), ensembles de paramètres transmis
    /// dans le flux (00 00 01…), en-tête de séquence MPEG-2, en-tête VOL MPEG-4.
    pub config: Vec<u8>,
    pub colr: Option<Vec<u8>>,
    pub donnees: Vec<u8>,
}

const CODEC_HEVC: u8 = 1;
const CODEC_JPEG: u8 = 2;
const CODEC_H264: u8 = 3;
const CODEC_MPEG2: u8 = 4;
const CODEC_MPEG4: u8 = 5;
const CODEC_H263: u8 = 6;
const CODEC_SORENSON: u8 = 7;
/// MPEG-4 de Microsoft : 8 + version - 2 (8 à 11).
const CODEC_MSMPEG4: u8 = 8;
const CODEC_DV: u8 = 12;
const CODEC_PRORES: u8 = 13;
const CODEC_VP8: u8 = 14;
const CODEC_VP9: u8 = 15;
const CODEC_THEORA: u8 = 16;
const CODEC_WMV3: u8 = 17;
const CODEC_VC1: u8 = 18;
const CODEC_RV10: u8 = 19;
const CODEC_RV20: u8 = 20;
const CODEC_RV30: u8 = 21;
const CODEC_RV40: u8 = 22;
const CODEC_AV1: u8 = 23;
const CODEC_VP6: u8 = 24;
const CODEC_VP6F: u8 = 25;
const CODEC_VP6A: u8 = 26;
const CODEC_CINEPAK: u8 = 27;

/// Une image clé lue, prête à décoder.
#[derive(Clone, Debug)]
pub struct Echantillon {
    pub provenance: Provenance,
    pub entree: Entree,
}

/// Une image décodée et orientée pour l'affichage.
#[derive(Clone, Debug, PartialEq)]
pub struct Decodee {
    pub largeur: u32,
    pub hauteur: u32,
    /// RVBA 8 bits, ligne après ligne.
    pub rgba: Vec<u8>,
    /// SHA-256 de `pixels`, avant orientation et mise à l'échelle.
    pub empreinte_pixels: [u8; 32],
    /// Ce sur quoi porte l'empreinte : « YCbCr yuv420p » (comparable aux
    /// décodeurs de référence) ou « RVBA » (propre au décodeur). Une image
    /// entrelacée dont une seule trame est décodable le précise.
    pub pixels: String,
    pub decodeur: String,
}

/// Une image prête : pixels et provenance.
#[derive(Clone, Debug)]
pub struct Image {
    pub provenance: Provenance,
    pub decodee: Decodee,
}

/// La piste vidéo d'un fichier et ses images clés.
pub struct Video {
    pub piste: Piste,
    pub fragmente: bool,
}

/// Reconnaît le conteneur d'après ses premiers octets.
pub fn conteneur(src: &dyn Lecture) -> Option<Conteneur> {
    let mut tete = [0u8; 12];
    let n = src.taille().min(12) as usize;
    src.lire(0, &mut tete[..n]).ok()?;
    if n >= 4 && tete[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some(mkv::genre(src));
    }
    if n >= 12 && &tete[..4] == b"RIFF" && &tete[8..12] == b"AVI " {
        return Some(Conteneur::Avi);
    }
    if n >= 8 && matches!(&tete[4..8], b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"pnot" | b"styp" | b"sidx" | b"moof") {
        return Some(Conteneur::Mp4);
    }
    if flv::reconnaitre(src) {
        return Some(Conteneur::Flv);
    }
    if dav::debut(src).is_some() {
        return Some(Conteneur::Dav);
    }
    if asf::reconnaitre(src) {
        return Some(Conteneur::Asf);
    }
    if rm::reconnaitre(src) {
        return Some(Conteneur::Rm);
    }
    if ogg::reconnaitre(src) {
        return Some(Conteneur::Ogg);
    }
    if mxf::debut(src).is_some() {
        return Some(Conteneur::Mxf);
    }
    if ps::debut(src).is_some() {
        return Some(Conteneur::MpegPs);
    }
    if ts::synchronisation(src).is_some() {
        return Some(Conteneur::MpegTs);
    }
    if dif::reconnaitre(src) {
        return Some(Conteneur::Dv);
    }
    if ivf::reconnaitre(src) {
        return Some(Conteneur::Ivf);
    }
    if brut::reconnaitre(src).is_some() {
        return Some(Conteneur::Brut);
    }
    None
}

/// Octets de l'image clé dans la plage lue du fichier.
pub(crate) fn extraire(piste: &Piste, brut: Vec<u8>, coupe: Option<(u32, u32)>) -> Result<Vec<u8>, Erreur> {
    let donnees = match piste.extraction {
        Extraction::Contigue => brut,
        Extraction::Ts { pid, taille, avant } => ts::extraire(&brut, pid, taille, avant)?,
        Extraction::Ps { flux } => ps::extraire(&brut, flux)?,
        Extraction::Asf { flux, taille_paquet } => asf::extraire(&brut, flux, taille_paquet)?,
        Extraction::Rm { flux } => rm::extraire(&brut, flux)?,
        Extraction::Ogg { serie } => ogg::extraire(&brut, serie)?,
    };
    match coupe {
        None => Ok(donnees),
        Some((debut, n)) => {
            let fin = debut as usize + n as usize;
            donnees.get(debut as usize..fin).map(<[u8]>::to_vec).ok_or(Erreur::Incoherent("image clé hors de la plage lue"))
        }
    }
}

impl Video {
    pub fn ouvrir(src: &dyn Lecture) -> Result<Video, Erreur> {
        let index = match conteneur(src).ok_or(Erreur::ConteneurInconnu)? {
            Conteneur::Mp4 => mp4::lire(src)?,
            Conteneur::Matroska | Conteneur::WebM => mkv::lire(src)?,
            Conteneur::Avi => avi::lire(src)?,
            Conteneur::MpegTs => ts::lire(src)?,
            Conteneur::MpegPs => ps::lire(src)?,
            Conteneur::Brut => brut::lire(src)?,
            Conteneur::Flv => flv::lire(src)?,
            Conteneur::Dav => dav::lire(src)?,
            Conteneur::Asf => asf::lire(src)?,
            Conteneur::Rm => rm::lire(src)?,
            Conteneur::Ogg => ogg::lire(src)?,
            Conteneur::Mxf => mxf::lire(src)?,
            Conteneur::Dv => dif::lire(src)?,
            Conteneur::Ivf => ivf::lire(src)?,
        };
        let mut piste = index.piste;
        // Configuration absente (AVI sans données de codec, MP4 sans esds…) :
        // celle de la première image clé. Sans elle, l'image se décode seule.
        let _ = avi::completer_config(src, &mut piste);
        Ok(Video { piste, fragmente: index.fragmente })
    }

    fn description(&self, i: u32) -> Option<&Description> {
        self.piste.descriptions.get(i.checked_sub(1)? as usize)
    }

    /// Codec de la première description, et son code dans le conteneur.
    pub fn codec(&self) -> (Codec, String) {
        let d = &self.piste.descriptions[0];
        (d.codec, d.format.clone())
    }

    /// Durée en secondes : celle du conteneur, sinon l'instant de la dernière image clé.
    pub fn duree(&self) -> Option<f64> {
        let e = self.piste.echelle as f64;
        let d = self.piste.duree;
        if d > 0 && d != u32::MAX as u64 && d != u64::MAX {
            return Some(d as f64 / e);
        }
        self.piste.cles.iter().map(|c| c.instant).max().map(|t| t as f64 / e).filter(|&t| t > 0.0)
    }

    pub fn cles(&self) -> &[Cle] {
        &self.piste.cles
    }

    /// Indices (dans `cles`) de `n` images clés réparties sur la durée : pour
    /// chaque tranche égale, la dernière image clé présentée avant son milieu.
    /// Sans doublon ; moins de `n` si la vidéo en a moins.
    pub fn choisir(&self, n: usize) -> Vec<usize> {
        let cles = &self.piste.cles;
        if cles.is_empty() || n == 0 {
            return Vec::new();
        }
        let e = self.piste.echelle as f64;
        let duree = self.duree().unwrap_or(0.0);
        let mut ordre: Vec<usize> = (0..cles.len()).collect();
        ordre.sort_by_key(|&i| (cles[i].instant, cles[i].numero, cles[i].position));
        let mut out: Vec<usize> = Vec::new();
        for k in 0..n {
            let cible = duree * (k as f64 + 0.5) / n as f64;
            let rang = ordre.partition_point(|&i| cles[i].instant as f64 / e <= cible);
            let i = ordre[rang.saturating_sub(1)];
            if !out.contains(&i) {
                out.push(i);
            }
        }
        out
    }

    /// Octets de l'image clé `i` tels que le conteneur les donne (morceaux
    /// recollés, tranches réassemblées), quel que soit le codec : pour les
    /// essais des conteneurs dont le codec n'est pas décodé.
    #[doc(hidden)]
    pub fn octets(&self, src: &dyn Lecture, i: usize) -> Result<Vec<u8>, Erreur> {
        let cle = *self.piste.cles.get(i).ok_or(Erreur::Incoherent("image clé inexistante"))?;
        if cle.longueur > MAX_ECHANTILLON {
            return Err(Erreur::TropGrand("image clé"));
        }
        let mut brut = vec![0u8; cle.longueur as usize];
        src.lire(cle.position, &mut brut).map_err(Erreur::Lecture)?;
        extraire(&self.piste, brut, cle.coupe)
    }

    /// SEI de x264 de la première image clé du flux (si ce n'est pas celle
    /// en `position`).
    fn sei_x264(&self, src: &dyn Lecture, config: &[u8], position: u64) -> Option<Vec<u8>> {
        let premiere = *self.piste.cles.iter().min_by_key(|c| c.position)?;
        if premiere.position == position || premiere.longueur > MAX_ECHANTILLON {
            return None;
        }
        let mut brut = vec![0u8; premiere.longueur as usize];
        src.lire(premiere.position, &mut brut).ok()?;
        let mut donnees = extraire(&self.piste, brut, premiere.coupe).ok()?;
        let d = self.description(premiere.description)?;
        if !d.prefixe.is_empty() {
            let mut v = d.prefixe.clone();
            v.extend_from_slice(&donnees);
            donnees = v;
        }
        h264::sei_x264(config, &donnees).map(<[u8]>::to_vec)
    }

    /// Lit l'image clé `i` (indice dans `cles`).
    pub fn echantillon(&self, src: &dyn Lecture, i: usize) -> Result<Echantillon, Erreur> {
        let cle = *self.piste.cles.get(i).ok_or(Erreur::Incoherent("image clé inexistante"))?;
        let d = self.description(cle.description).ok_or(Erreur::Incoherent("échantillon sans description"))?;
        let code = match d.codec {
            Codec::Hevc => CODEC_HEVC,
            Codec::H264 => CODEC_H264,
            Codec::Mjpeg => CODEC_JPEG,
            Codec::Mpeg2 => CODEC_MPEG2,
            Codec::Mpeg4 => CODEC_MPEG4,
            Codec::H263 => CODEC_H263,
            Codec::Sorenson => CODEC_SORENSON,
            Codec::MsMpeg4(v @ 2..=5) => CODEC_MSMPEG4 + v - 2,
            Codec::MsMpeg4(_) => return Err(Erreur::CodecNonCouvert(format!("MPEG-4 de Microsoft v1 ({})", d.format))),
            Codec::Dv => CODEC_DV,
            Codec::ProRes => CODEC_PRORES,
            Codec::Vp8 => CODEC_VP8,
            Codec::Vp9 => CODEC_VP9,
            Codec::Theora => CODEC_THEORA,
            Codec::Wmv3 => CODEC_WMV3,
            Codec::Vc1 => CODEC_VC1,
            Codec::Rv10 => CODEC_RV10,
            Codec::Rv20 => CODEC_RV20,
            Codec::Rv30 => CODEC_RV30,
            Codec::Rv40 => CODEC_RV40,
            Codec::Av1 => CODEC_AV1,
            Codec::Vp6 => CODEC_VP6,
            Codec::Vp6f => CODEC_VP6F,
            Codec::Vp6a => CODEC_VP6A,
            Codec::Cinepak => CODEC_CINEPAK,
            Codec::NonCouvert(nom) => return Err(Erreur::CodecNonCouvert(format!("{nom} ({})", d.format))),
        };
        if cle.longueur > MAX_ECHANTILLON {
            return Err(Erreur::TropGrand("image clé"));
        }
        if code == CODEC_HEVC && d.config.first() == Some(&1) && d.config.len() < 23 {
            return Err(Erreur::Incoherent("hvcC tronquée"));
        }
        if code == CODEC_H264 && self.piste.conteneur == Conteneur::Mp4 && d.config.is_empty() {
            return Err(Erreur::Incoherent("piste H.264 sans configuration avcC"));
        }
        if code == CODEC_HEVC && self.piste.conteneur == Conteneur::Mp4 && d.config.is_empty() {
            return Err(Erreur::Incoherent("piste HEVC sans configuration hvcC"));
        }
        let lire = |position: u64, longueur: u32, coupe: Option<(u32, u32)>| -> Result<([u8; 32], Vec<u8>), Erreur> {
            let mut brut = vec![0u8; longueur as usize];
            src.lire(position, &mut brut).map_err(Erreur::Lecture)?;
            let empreinte: [u8; 32] = Sha256::digest(&brut).into();
            Ok((empreinte, extraire(&self.piste, brut, coupe)?))
        };
        let (empreinte_octets, mut donnees) = lire(cle.position, cle.longueur, cle.coupe)?;
        // Trame seule : la seconde est dans l'échantillon suivant.
        let mut seconde = None;
        if let Some((p, n)) = cle.suite {
            let isolee = match d.codec {
                Codec::H264 => h264::trame_isolee(&d.config, &donnees),
                Codec::Mpeg2 => mpeg2::trame_isolee(&donnees),
                _ => false,
            };
            if isolee && n <= MAX_ECHANTILLON && donnees.len() as u64 + n as u64 <= MAX_ECHANTILLON as u64 {
                if let Ok((e, suite)) = lire(p, n, None) {
                    donnees.extend_from_slice(&suite);
                    seconde = Some((p, n, e));
                }
            }
        }
        if !d.prefixe.is_empty() {
            let mut v = d.prefixe.clone();
            v.extend_from_slice(&donnees);
            donnees = v;
        }
        // H.264 de x264 en 4:4:4 ou sans perte : la version de x264, que
        // seule la première image porte, change le décodage (comme ffmpeg).
        if code == CODEC_H264 && h264::version_x264_manquante(&d.config, &donnees) {
            if let Some(sei) = self.sei_x264(src, &d.config, cle.position) {
                donnees = h264::prefixer_nal(&d.config, &donnees, &sei);
            }
        }
        Ok(Echantillon {
            provenance: Provenance {
                conteneur: self.piste.conteneur,
                piste: self.piste.id,
                numero: cle.numero,
                position: cle.position,
                longueur: cle.longueur,
                contigue: self.piste.extraction == Extraction::Contigue,
                coupe: cle.coupe,
                instant: cle.instant as f64 / self.piste.echelle as f64,
                temps: self.piste.temps,
                format: d.format.clone(),
                empreinte_octets,
                seconde,
            },
            entree: Entree {
                codec: code,
                largeur: d.largeur,
                hauteur: d.hauteur,
                orientation: self.piste.orientation,
                pasp: d.pasp,
                config: d.config.clone(),
                colr: d.colr.clone(),
                donnees,
            },
        })
    }
}

/// Plans YCbCr d'un décodeur de la crate. Un octet par échantillon à
/// 8 bits ; au-delà, deux octets petit-boutistes : les plans à la suite sont
/// ceux du format brut de ffmpeg de même nom (`Plans::format`).
pub(crate) struct Plans {
    pub largeur: usize,
    pub hauteur: usize,
    pub y: Vec<u8>,
    /// Vides en monochrome.
    pub cb: Vec<u8>,
    pub cr: Vec<u8>,
    /// Opacité, de la taille de la luminance (ProRes 4444) ; vide sinon.
    pub a: Vec<u8>,
    /// Sous-échantillonnage horizontal de la chrominance : 1 (4:4:4), 2 (4:2:x) ou 4 (4:1:1).
    pub sous_h: usize,
    /// Sous-échantillonnage vertical de la chrominance : 2 (4:2:0) ou 1.
    pub sous_v: usize,
    /// Bits par échantillon : de 8 à 14.
    pub profondeur: u8,
    pub couleurs: Option<couleurs::Couleurs>,
    pub sar: Option<(u32, u32)>,
    /// Image entrelacée dont une seule trame a pu être décodée : l'autre est
    /// interpolée.
    pub trame_seule: bool,
}

impl Plans {
    /// Plans G, B, R (dans `y`, `cb`, `cr`) : 4:4:4 dont la matrice déclarée
    /// est 0, l'identité (H.264 en RVB).
    fn rvb(&self) -> bool {
        !self.cb.is_empty() && self.sous_h == 1 && self.sous_v == 1 && self.couleurs.is_some_and(|c| c.matrice == 0)
    }

    /// Nom du format brut de ffmpeg : `yuv420p`, `yuv411p`, `yuv422p10le`,
    /// `yuva444p12le`, `gray`, `gbrp`…
    fn format(&self) -> String {
        let base = if self.cb.is_empty() {
            "gray".to_string()
        } else if self.rvb() {
            format!("gbr{}p", if self.a.is_empty() { "" } else { "a" })
        } else {
            let sous = match (self.sous_h, self.sous_v) {
                (1, 1) => "444",
                (1, 2) => "440",
                (2, 1) => "422",
                (4, 1) => "411",
                (4, 4) => "410",
                _ => "420",
            };
            format!("yuv{}{sous}p", if self.a.is_empty() { "" } else { "a" })
        };
        if self.profondeur > 8 {
            format!("{base}{}le", self.profondeur)
        } else {
            base
        }
    }

    /// Plans à la suite (Y, Cb, Cr, opacité) : ce sur quoi porte l'empreinte.
    fn octets(self) -> Vec<u8> {
        let mut v = self.y;
        v.extend_from_slice(&self.cb);
        v.extend_from_slice(&self.cr);
        v.extend_from_slice(&self.a);
        v
    }
}

/// Décode une image clé, applique les proportions des pixels puis l'orientation.
pub fn decoder_entree(e: &Entree) -> Result<Decodee, Erreur> {
    let mut pasp = e.pasp;
    let (l, h, rgba, plans, pixels, decodeur) = match e.codec {
        CODEC_HEVC => {
            let d = hevc::decoder(&e.config, e.colr.as_deref(), e.largeur, e.hauteur, &e.donnees)?;
            (d.largeur, d.hauteur, d.rgba, d.plans, format!("YCbCr {}", d.format_plans), DECODEUR_HEVC)
        }
        CODEC_JPEG => {
            let (l, h, rgba) = jpeg::decoder(&e.donnees)?;
            (l, h, rgba.clone(), rgba, "RVBA".to_string(), DECODEUR_JPEG)
        }
        CODEC_H264 | CODEC_MPEG2 | CODEC_MPEG4 | CODEC_H263 | CODEC_SORENSON | CODEC_MSMPEG4..=11 | CODEC_DV | CODEC_PRORES | CODEC_VP8 | CODEC_VP9 | CODEC_THEORA | CODEC_WMV3 | CODEC_VC1 | CODEC_RV10..=CODEC_CINEPAK => {
            let (d, nom) = plans_du_codec(e)?;
            let rgba = couleurs::rgba(&d);
            let mut pixels = format!("{} {}", if d.rvb() { "RVB" } else { "YCbCr" }, d.format());
            if d.trame_seule {
                pixels.push_str(", une trame sur deux interpolée");
            }
            // Proportions des pixels : celles du conteneur, sinon celles du flux.
            pasp = pasp.or(d.sar);
            let (l, h) = (u32::try_from(d.largeur).map_err(|_| Erreur::TropGrand("image"))?, u32::try_from(d.hauteur).map_err(|_| Erreur::TropGrand("image"))?);
            (l, h, rgba, d.octets(), pixels, nom)
        }
        _ => return Err(Erreur::CodecNonCouvert("code de codec inconnu".into())),
    };
    let empreinte_pixels: [u8; 32] = Sha256::digest(&plans).into();
    let mut img = image::RgbaImage::from_raw(l, h, rgba).ok_or(Erreur::Decodage("dimensions incohérentes".into()))?;
    // MJPEG entrelacé (mjpa) : le premier JPEG n'est que la première trame.
    if e.codec == CODEC_JPEG && e.hauteur as u32 >= 2 * h.max(1) - 1 && e.hauteur as u32 <= 2 * h + 1 && e.largeur as u32 == l {
        img = image::imageops::resize(&img, l, e.hauteur as u32, image::imageops::FilterType::Triangle);
    }
    if let Some((ph, pv)) = pasp {
        let r = ph as f64 / pv as f64;
        if (0.25..=4.0).contains(&r) && (r - 1.0).abs() > 1e-6 {
            let nl = ((img.width() as f64 * r).round() as u32).max(1);
            img = image::imageops::resize(&img, nl, img.height(), image::imageops::FilterType::Triangle);
        }
    }
    use image::imageops::{flip_horizontal, flip_vertical, rotate180, rotate270, rotate90};
    img = match e.orientation {
        Orientation::Normale => img,
        Orientation::Droite => rotate90(&img),
        Orientation::Demi => rotate180(&img),
        Orientation::Gauche => rotate270(&img),
        Orientation::MiroirHorizontal => flip_horizontal(&img),
        Orientation::MiroirVertical => flip_vertical(&img),
        Orientation::Transposee => flip_horizontal(&rotate90(&img)),
        Orientation::AntiTransposee => flip_vertical(&rotate90(&img)),
    };
    Ok(Decodee { largeur: img.width(), hauteur: img.height(), rgba: img.into_raw(), empreinte_pixels, pixels, decodeur: decodeur.to_string() })
}

/// Plans d'un codec décodé par la crate (H.264, MPEG-1/2, MPEG-4 Part 2,
/// H.263, MPEG-4 de Microsoft), et le nom du décodeur.
fn plans_du_codec(e: &Entree) -> Result<(Plans, &'static str), Erreur> {
    Ok(match e.codec {
        CODEC_H264 => (h264::decoder(&e.config, &e.donnees)?, DECODEUR_H264),
        CODEC_MPEG2 => (mpeg2::decoder(&e.config, &e.donnees)?, DECODEUR_MPEG2),
        CODEC_MPEG4 => match mpeg4::decoder(&e.config, &e.donnees) {
            // En-tête court : une image H.263 de base.
            Err(Erreur::CodecNonCouvert(m)) if m.contains("en-tête court") => (h263::decoder(&e.donnees, h263::Variante::H263)?, DECODEUR_H263),
            r => (r?, DECODEUR_MPEG4),
        },
        CODEC_H263 => (h263::decoder(&e.donnees, h263::Variante::H263)?, DECODEUR_H263),
        CODEC_SORENSON => (h263::decoder(&e.donnees, h263::Variante::Sorenson)?, DECODEUR_SORENSON),
        CODEC_DV => (dv::decoder(&e.donnees)?, DECODEUR_DV),
        CODEC_PRORES => (prores::decoder(&e.config, &e.donnees)?, DECODEUR_PRORES),
        CODEC_VP8 => (vp8::decoder(&e.donnees)?, DECODEUR_VP8),
        CODEC_VP9 => (vp9::decoder(&e.donnees)?, DECODEUR_VP9),
        CODEC_THEORA => (theora::decoder(&e.config, &e.donnees)?, DECODEUR_THEORA),
        CODEC_WMV3 | CODEC_VC1 => (vc1::decoder(&e.config, &e.donnees, e.codec == CODEC_WMV3, e.largeur as usize, e.hauteur as usize)?, DECODEUR_VC1),
        CODEC_RV10 | CODEC_RV20 => (rv10::decoder(&e.config, &e.donnees, e.largeur as usize, e.hauteur as usize, e.codec == CODEC_RV20)?, DECODEUR_RV10),
        CODEC_RV30 | CODEC_RV40 => (rv34::decoder(&e.config, &e.donnees, e.largeur as usize, e.hauteur as usize, e.codec == CODEC_RV30)?, DECODEUR_RV34),
        CODEC_AV1 => (av1::decoder(&e.config, &e.donnees)?, DECODEUR_AV1),
        CODEC_VP6..=CODEC_VP6A => {
            let v = [vp6::Variante::Vp6, vp6::Variante::Vp6f, vp6::Variante::Vp6a][(e.codec - CODEC_VP6) as usize];
            (vp6::decoder(&e.config, &e.donnees, e.largeur as usize, e.hauteur as usize, v)?, DECODEUR_VP6)
        }
        CODEC_CINEPAK => (cinepak::decoder(&e.config, &e.donnees, e.largeur as usize, e.hauteur as usize)?, DECODEUR_CINEPAK),
        CODEC_MSMPEG4..=11 => (msmpeg4::decoder(&e.config, &e.donnees, e.codec - CODEC_MSMPEG4 + 2, e.largeur as usize, e.hauteur as usize)?, DECODEUR_MSMPEG4),
        _ => return Err(Erreur::CodecNonCouvert("code de codec inconnu".into())),
    })
}

/// Plans YCbCr décodés (ce sur quoi porte l'empreinte des pixels), pour la
/// comparaison avec un décodeur de référence : (format, octets).
pub fn plans_decodes(e: &Entree) -> Result<(String, Vec<u8>), Erreur> {
    let d = match e.codec {
        CODEC_H264 | CODEC_MPEG2 | CODEC_MPEG4 | CODEC_H263 | CODEC_SORENSON | CODEC_MSMPEG4..=11 | CODEC_DV | CODEC_PRORES | CODEC_VP8 | CODEC_VP9 | CODEC_THEORA | CODEC_WMV3 | CODEC_VC1 | CODEC_RV10..=CODEC_CINEPAK => plans_du_codec(e)?.0,
        _ => {
            let d = decoder_entree(e)?;
            return Ok((d.pixels, d.rgba));
        }
    };
    Ok((d.format(), d.octets()))
}

/// Décode un échantillon dans ce processus.
pub fn decoder(e: &Echantillon) -> Result<Image, Erreur> {
    Ok(Image { provenance: e.provenance.clone(), decodee: decoder_entree(&e.entree)? })
}

/// Planche de `n` images clés réparties sur la durée, décodées dans ce
/// processus ; les images identiques ne sont gardées qu'une fois.
pub fn planche(src: &dyn Lecture, n: usize) -> Result<Vec<Image>, Erreur> {
    let video = Video::ouvrir(src)?;
    if let (Codec::NonCouvert(nom), f) = video.codec() {
        return Err(Erreur::CodecNonCouvert(format!("{nom} ({f})")));
    }
    let mut out: Vec<Image> = Vec::new();
    for i in video.choisir(n) {
        let img = decoder(&video.echantillon(src, i)?)?;
        if !out.iter().any(|o| o.decodee.empreinte_pixels == img.decodee.empreinte_pixels) {
            out.push(img);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ transmission

const MAGIE_ENTREE: &[u8; 4] = b"VIC1";
const MAGIE_DECODEE: &[u8; 4] = b"VID1";

struct Lecteur<'a>(&'a [u8]);

impl<'a> Lecteur<'a> {
    fn prendre(&mut self, n: usize) -> Result<&'a [u8], Erreur> {
        if n > self.0.len() {
            return Err(Erreur::Incoherent("message tronqué"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Erreur> {
        Ok(self.prendre(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Erreur> {
        let b = self.prendre(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Erreur> {
        let b = self.prendre(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bloc(&mut self, max: u32) -> Result<&'a [u8], Erreur> {
        let n = self.u32()?;
        if n > max {
            return Err(Erreur::TropGrand("message"));
        }
        self.prendre(n as usize)
    }
}

fn bloc(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

impl Entree {
    pub fn serialiser(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(self.donnees.len() + self.config.len() + 64);
        o.extend_from_slice(MAGIE_ENTREE);
        o.push(self.codec);
        o.extend_from_slice(&self.largeur.to_le_bytes());
        o.extend_from_slice(&self.hauteur.to_le_bytes());
        o.push(self.orientation.code());
        let (ph, pv) = self.pasp.unwrap_or((0, 0));
        o.extend_from_slice(&ph.to_le_bytes());
        o.extend_from_slice(&pv.to_le_bytes());
        bloc(&mut o, &self.config);
        o.push(self.colr.is_some() as u8);
        bloc(&mut o, self.colr.as_deref().unwrap_or(&[]));
        bloc(&mut o, &self.donnees);
        o
    }

    pub fn deserialiser(b: &[u8]) -> Result<Entree, Erreur> {
        let mut r = Lecteur(b);
        if r.prendre(4)? != MAGIE_ENTREE {
            return Err(Erreur::Incoherent("message d'entrée inconnu"));
        }
        let codec = r.u8()?;
        let largeur = r.u16()?;
        let hauteur = r.u16()?;
        let orientation = Orientation::depuis_code(r.u8()?);
        let (ph, pv) = (r.u32()?, r.u32()?);
        let config = r.bloc(1 << 20)?.to_vec();
        let a_colr = r.u8()? != 0;
        let colr = r.bloc(1 << 20)?.to_vec();
        let donnees = r.bloc(MAX_ECHANTILLON)?.to_vec();
        Ok(Entree { codec, largeur, hauteur, orientation, pasp: (ph > 0 && pv > 0).then_some((ph, pv)), config, colr: a_colr.then_some(colr), donnees })
    }
}

impl Decodee {
    pub fn serialiser(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(self.rgba.len() + 128);
        o.extend_from_slice(MAGIE_DECODEE);
        o.extend_from_slice(&self.largeur.to_le_bytes());
        o.extend_from_slice(&self.hauteur.to_le_bytes());
        o.extend_from_slice(&self.empreinte_pixels);
        for s in [&self.pixels, &self.decodeur] {
            let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
            o.extend_from_slice(&(b.len() as u16).to_le_bytes());
            o.extend_from_slice(b);
        }
        bloc(&mut o, &self.rgba);
        o
    }

    pub fn deserialiser(b: &[u8]) -> Result<Decodee, Erreur> {
        let mut r = Lecteur(b);
        if r.prendre(4)? != MAGIE_DECODEE {
            return Err(Erreur::Incoherent("message de résultat inconnu"));
        }
        let largeur = r.u32()?;
        let hauteur = r.u32()?;
        let mut empreinte_pixels = [0u8; 32];
        empreinte_pixels.copy_from_slice(r.prendre(32)?);
        let mut texte = || -> Result<String, Erreur> {
            let n = r.u16()? as usize;
            Ok(String::from_utf8_lossy(r.prendre(n)?).into_owned())
        };
        let pixels = texte()?;
        let decodeur = texte()?;
        // Bornes vérifiées avant tout calcul : `largeur × hauteur × 4`
        // déborderait pour des dimensions falsifiées (trouvé par le fuzzing).
        let n = (largeur as u64).checked_mul(hauteur as u64).filter(|&n| n <= MAX_PIXELS * 2).ok_or(Erreur::TropGrand("image"))?;
        let attendu = n * 4;
        let rgba = r.bloc(u32::try_from(attendu).map_err(|_| Erreur::TropGrand("image"))?)?.to_vec();
        if rgba.len() as u64 != attendu {
            return Err(Erreur::Incoherent("image de taille inattendue"));
        }
        Ok(Decodee { largeur, hauteur, rgba, empreinte_pixels, pixels, decodeur })
    }
}

#[cfg(test)]
mod essais {
    use super::*;

    #[test]
    fn transmission_aller_retour() {
        let e = Entree {
            codec: CODEC_HEVC,
            largeur: 320,
            hauteur: 240,
            orientation: Orientation::Gauche,
            pasp: Some((4, 3)),
            config: vec![1, 2, 3],
            colr: Some(b"nclx".to_vec()),
            donnees: vec![9; 100],
        };
        assert_eq!(Entree::deserialiser(&e.serialiser()).unwrap(), e);
        let d = Decodee { largeur: 2, hauteur: 1, rgba: vec![1; 8], empreinte_pixels: [7; 32], pixels: "RVBA".into(), decodeur: "x".into() };
        assert_eq!(Decodee::deserialiser(&d.serialiser()).unwrap(), d);
        // Tronqué ou faux : erreur, jamais de panique.
        let s = e.serialiser();
        for n in 0..s.len() {
            assert!(Entree::deserialiser(&s[..n]).is_err());
        }
        let mut faux = d.serialiser();
        faux[4] = 3; // largeur 3 : RVBA trop court
        assert!(Decodee::deserialiser(&faux).is_err());
        // Dimensions extrêmes : refusées sans débordement.
        let mut faux = d.serialiser();
        faux[4..12].copy_from_slice(&[0xFF; 8]);
        assert!(matches!(Decodee::deserialiser(&faux), Err(Erreur::TropGrand(_))));
    }
}

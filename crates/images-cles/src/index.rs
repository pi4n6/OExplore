//! Index d'une vidéo, commun à tous les conteneurs : piste vidéo retenue,
//! descriptions des échantillons, images clés avec leur place dans le fichier
//! et leur instant. Chaque conteneur (`mp4`, `mkv`, `avi`, `ts`, `ps`, `brut`,
//! `flv`, `dav`…) remplit ces
//! structures ; rien n'est décodé à ce stade.

use crate::{Codec, Orientation};

/// Conteneur reconnu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conteneur {
    /// MP4, MOV, 3GP (boîtes ISO/IEC 14496-12, QuickTime).
    Mp4,
    Matroska,
    WebM,
    /// AVI (RIFF), avec ou sans extensions OpenDML.
    Avi,
    /// Flux de transport MPEG-2 (paquets de 188 octets, ou 192 pour le M2TS
    /// des caméscopes AVCHD et des Blu-ray, ou 204).
    MpegTs,
    /// Flux de programme MPEG-2 ou flux système MPEG-1 (DVD, Vidéo CD,
    /// caméscopes, enregistreurs, Hikvision).
    MpegPs,
    /// Flux vidéo brut, sans conteneur.
    Brut,
    /// Flash Video (FLV), aussi « Enhanced RTMP ».
    Flv,
    /// Enregistrement Dahua (trames « DHAV »).
    Dav,
    /// Windows Media (ASF : `.wmv`, `.asf`).
    Asf,
    /// RealMedia (`.rm`, `.rmvb`).
    Rm,
    /// Ogg (`.ogv` : Theora).
    Ogg,
    /// MXF (SMPTE 377M).
    Mxf,
    /// Flux DV brut (`.dv`, `.dif`).
    Dv,
    /// IVF (`.ivf` : VP8, VP9, AV1 bruts des outils de libvpx et libaom).
    Ivf,
}

impl Conteneur {
    pub fn nom(self) -> &'static str {
        match self {
            Conteneur::Mp4 => "MP4/MOV",
            Conteneur::Matroska => "Matroska",
            Conteneur::WebM => "WebM",
            Conteneur::Avi => "AVI",
            Conteneur::MpegTs => "MPEG-TS",
            Conteneur::MpegPs => "MPEG-PS",
            Conteneur::Brut => "flux vidéo brut",
            Conteneur::Flv => "FLV",
            Conteneur::Dav => "Dahua DAV",
            Conteneur::Asf => "ASF (Windows Media)",
            Conteneur::Rm => "RealMedia",
            Conteneur::Ogg => "Ogg",
            Conteneur::Mxf => "MXF",
            Conteneur::Dv => "DV brut",
            Conteneur::Ivf => "IVF",
        }
    }
}

/// Comment se lisent, à leur place dans le fichier, les octets d'une image clé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extraction {
    /// Octets contigus : `position .. position + longueur`.
    Contigue,
    /// Paquets de transport : la charge utile des paquets du `pid` compris
    /// entre `position` et `position + longueur`, en-têtes PES retirés. Les
    /// paquets des autres flux (son, tables) y sont entremêlés.
    Ts {
        pid: u16,
        /// Taille d'un paquet : 188, 192 ou 204 octets.
        taille: u16,
        /// Octets qui précèdent l'octet de synchronisation (4 en M2TS).
        avant: u8,
    },
    /// Packs d'un flux de programme : la charge utile des paquets PES du flux
    /// `flux` compris entre `position` et `position + longueur`, en-têtes
    /// ôtés, dont l'image clé est la part `Cle::coupe`.
    Ps { flux: u8 },
    /// Paquets ASF de taille fixe : les morceaux de l'image clé (premier objet
    /// clé du flux `flux` qui commence dans la plage), recollés.
    Asf { flux: u8, taille_paquet: u32 },
    /// Paquets RealMedia : la première image du flux `flux` de la plage,
    /// réassemblée (table des tranches, puis les données).
    Rm { flux: u16 },
    /// Pages Ogg : les corps des pages du flux logique `serie` mis bout à
    /// bout, dont l'image clé est la part `Cle::coupe`.
    Ogg { serie: u32 },
}

/// D'où viennent les instants des images clés.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Temps {
    /// Horodatages du conteneur ou du flux : index MP4 et Matroska, cadence
    /// de l'en-tête AVI, PTS des MPEG-TS et MPEG-PS, temps des VOP MPEG-4.
    Horodatages,
    /// Rang de l'image et cadence annoncée par le flux (flux brut, images
    /// sans PTS d'un MPEG-PS) : l'ordre de décodage, à quelques images près
    /// de l'ordre d'affichage.
    Cadence,
    /// Rang de l'image à 25 images par seconde : le flux n'annonce pas sa cadence.
    Supposee,
    /// Flux brut échantillonné : instants estimés d'après la position dans le
    /// fichier et la durée moyenne d'un octet dans les fenêtres parcourues.
    Position,
}

/// Une description d'échantillons : codec, dimensions annoncées et ce qu'il
/// faut au décodeur.
#[derive(Clone, Debug)]
pub struct Description {
    pub codec: Codec,
    /// Code du codec dans le conteneur : code à quatre lettres (MP4, AVI),
    /// identifiant Matroska (`V_MPEG4/ISO/AVC`), type de flux MPEG-TS.
    pub format: String,
    pub largeur: u16,
    pub hauteur: u16,
    /// Configuration propre au codec : `hvcC`, `avcC`, en-tête de séquence
    /// MPEG-2, en-tête VOL MPEG-4, ou ensembles de paramètres H.264 et HEVC
    /// transmis dans le flux (préfixés par 00 00 01).
    pub config: Vec<u8>,
    /// Contenu de la boîte `colr` (MP4).
    pub colr: Option<Vec<u8>>,
    /// Espacement horizontal et vertical des pixels.
    pub pasp: Option<(u32, u32)>,
    /// Octets retirés de chaque image par le conteneur, à remettre en tête
    /// (compression « header stripping » de Matroska).
    pub prefixe: Vec<u8>,
}

impl Description {
    pub fn nouvelle(codec: Codec, format: String) -> Description {
        Description { codec, format, largeur: 0, hauteur: 0, config: Vec::new(), colr: None, pasp: None, prefixe: Vec::new() }
    }
}

/// Une image clé : numéro d'échantillon (à partir de 1 ; 0 s'il n'est pas
/// connu), position et longueur dans le fichier, instant de présentation
/// (unités de la piste), description (à partir de 1), et l'échantillon qui
/// la suit dans la piste : il porte la seconde trame quand l'image clé est
/// une trame seule (H.264 et MPEG-2 en trames séparées).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cle {
    pub numero: u32,
    pub position: u64,
    pub longueur: u32,
    pub instant: i64,
    pub description: u32,
    pub suite: Option<(u64, u32)>,
    /// MPEG-PS : (début, longueur) de l'image clé dans les données extraites
    /// de la plage ; la plage commence et finit par des paquets qu'elle
    /// partage avec l'image précédente et la suivante.
    pub coupe: Option<(u32, u32)>,
}

/// Piste vidéo retenue.
#[derive(Clone, Debug)]
pub struct Piste {
    pub conteneur: Conteneur,
    /// Identifiant de la piste : `track_ID` (MP4), `TrackNumber` (Matroska),
    /// numéro du flux (AVI), PID (MPEG-TS).
    pub id: u32,
    /// Unités de temps par seconde.
    pub echelle: u32,
    /// Durée en unités de la piste (0 : inconnue).
    pub duree: u64,
    pub orientation: Orientation,
    /// Rotation de la matrice qui n'est pas un multiple de 90° : ignorée.
    pub orientation_ignoree: bool,
    pub descriptions: Vec<Description>,
    /// Nombre d'échantillons (images) de la piste, s'il est connu.
    pub echantillons: u32,
    /// Toutes les images sont des images clés.
    pub toutes_cles: bool,
    /// Une image clé sur `pas` retenue (au-delà de `MAX_CLES`).
    pub pas: u32,
    pub cles: Vec<Cle>,
    /// Images clés que l'index place au-delà de la fin du fichier (fichier
    /// tronqué, ou index faux) : écartées et comptées.
    pub hors_fichier: u32,
    pub extraction: Extraction,
    /// Les images clés viennent d'un échantillonnage du fichier (MPEG-TS
    /// volumineux, Matroska sans index au-delà des bornes de lecture) : elles
    /// sont réparties sur la durée, mais ce ne sont pas toutes les images clés.
    pub echantillonne: bool,
    pub temps: Temps,
}

impl Piste {
    pub fn nouvelle(conteneur: Conteneur, id: u32, echelle: u32) -> Piste {
        Piste {
            conteneur,
            id,
            echelle,
            duree: 0,
            orientation: Orientation::Normale,
            orientation_ignoree: false,
            descriptions: Vec::new(),
            echantillons: 0,
            toutes_cles: false,
            pas: 1,
            cles: Vec::new(),
            hors_fichier: 0,
            extraction: Extraction::Contigue,
            echantillonne: false,
            temps: Temps::Horodatages,
        }
    }
}

/// Résultat de la lecture d'un index.
pub struct Index {
    pub piste: Piste,
    /// MP4 fragmenté (`mvex`, `moof`) : seuls les échantillons de `moov` sont lus.
    pub fragmente: bool,
}

/// Horodatages discontinus (enregistrements mis bout à bout, compteur remis
/// à zéro au milieu du fichier) : les instants des images clés, dans l'ordre
/// du fichier, sont recousus pour rester croissants (d'une image clé à la
/// suivante, l'instant ne recule pas dans un flux continu, même en GOP
/// ouvert). Après un recul, l'image suit la précédente de l'écart médian
/// entre images clés. Rend le décalage de la dernière, à reporter sur la durée.
pub fn recoudre(cles: &mut [Cle], echelle: u32) -> i64 {
    let seconde = echelle.max(1) as i64;
    let mut decalage = 0i64;
    let mut ecarts: Vec<i64> = Vec::new();
    let mut precedent: Option<(i64, i64)> = None; // (brut, recousu)
    for c in cles.iter_mut() {
        let brut = c.instant;
        if let Some((p, p_cousu)) = precedent {
            let d = brut - p;
            if d < 0 {
                let mut e = ecarts.clone();
                e.sort_unstable();
                let ecart = e.get(e.len() / 2).copied().unwrap_or(seconde / 2);
                decalage = p_cousu + ecart - brut;
            } else if d > 0 && ecarts.len() < 1024 {
                ecarts.push(d);
            }
        }
        c.instant = brut.saturating_add(decalage);
        precedent = Some((brut, c.instant));
    }
    decalage
}

/// Images clés recueillies au fil d'un parcours, en mémoire bornée : au-delà
/// de `2 × MAX_CLES`, une sur deux est gardée, puis une sur deux des suivantes
/// (le pas double).
pub struct Recueil<T> {
    pub retenues: Vec<T>,
    pub pas: u32,
    vues: u64,
}

impl<T> Default for Recueil<T> {
    fn default() -> Recueil<T> {
        Recueil { retenues: Vec::new(), pas: 1, vues: 0 }
    }
}

impl<T> Recueil<T> {
    pub fn ajouter(&mut self, t: T) {
        self.vues += 1;
        if !(self.vues - 1).is_multiple_of(self.pas as u64) {
            return;
        }
        self.retenues.push(t);
        if self.retenues.len() as u64 >= 2 * MAX_CLES {
            let mut k = 0;
            self.retenues.retain(|_| {
                k += 1;
                k % 2 == 1
            });
            self.pas = self.pas.saturating_mul(2);
        }
    }
}

/// Nombre maximal d'images clés retenues ; au-delà, une sur `k` régulièrement.
pub const MAX_CLES: u64 = 200_000;

/// Garde au plus `MAX_CLES` images clés, régulièrement réparties.
pub fn eclaircir(piste: &mut Piste) {
    let n = piste.cles.len() as u64;
    if n <= MAX_CLES {
        return;
    }
    let pas = n.div_ceil(MAX_CLES);
    piste.cles = piste.cles.iter().step_by(pas as usize).copied().collect();
    piste.pas = piste.pas.saturating_mul(pas as u32);
}

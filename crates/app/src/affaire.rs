//! Affaire : ce que l'examen a produit sur une preuve, enregistré pour être
//! rechargé à la session suivante sans refaire les traitements.
//!
//! Pour chaque catégorie de traitement, l'affaire garde l'état laissé par le
//! dernier traitement : un résultat recalculé remplace l'ancien, rien n'est
//! gardé en double. Catégories :
//!  - empreintes des fichiers (MD5, SHA-1, SHA-256) et de l'image entière,
//!    avec la vérification d'intégrité propre au format (AFF4) ;
//!  - vérification des signatures (type réel, discordance avec l'extension) ;
//!  - entropie (détection du chiffrement) ;
//!  - balises et commentaires, et les balises créées sans élément ;
//!  - carving : position, taille et fiabilité de chaque fichier retrouvé ;
//!  - extraction des objets enfants : les conteneurs extraits (archives,
//!    documents, courriels, bases), réextraits au rechargement ;
//!  - éléments de navigation web, les plus récents de chaque fichier source ;
//!  - analyses des systèmes d'exploitation, une par installation ;
//!  - indexation du contenu : ce qu'elle a fait de chaque fichier et ses
//!    documents dans l'index. L'index lui-même (le texte extrait, ses mots)
//!    est rangé dans un dossier à côté du fichier d'affaire, « <affaire>
//!    (texte indexé) », avec son manifeste ; l'affaire en garde le SHA-256,
//!    vérifié au rechargement avec celui de chaque segment.
//!
//! Le fichier est un JSON lisible, écrit à l'endroit choisi par l'examinateur :
//! rien n'est écrit à côté de la preuve. Les éléments n'y sont pas repérés par
//! leur rang dans le catalogue, qui dépend des traitements lancés, mais par
//! leur volume, leur chemin, leur référence dans le système de fichiers (MFT,
//! inode) et, entre homonymes de même référence, leur rang. Chaque élément
//! n'est décrit qu'une fois (table `elements`) ; les résultats y renvoient par
//! leur numéro.
//!
//! Au chargement, la preuve est rouverte, son identité contrôlée (taille,
//! empreintes stockées, volumes), les fichiers carvés sont remis à leur place
//! sans relire le support, les conteneurs sont réextraits (les objets enfants
//! ne sont pas des données à part : une vue sur les octets de la preuve), puis
//! chaque résultat est rattaché à son élément.
//! Ce qui n'est pas retrouvé (objet enfant d'un conteneur pas encore extrait,
//! volume chiffré pas encore déverrouillé) reste en attente : rattaché dès que
//! l'élément réapparaît, et enregistré avec l'affaire en attendant.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use oexplore_engine::carve::{self, Reliability, F_CARVE_ESTIMATED, F_CARVE_PARTIAL, F_CARVE_UNREADABLE, F_CARVE_VERIFIED};
use oexplore_engine::browser::{self, Browser};
use oexplore_engine::catalog::{fmt_size, Catalog, DataLoc, Node, Run as Extent, Status, F_EMBEDDED, ROOT};
use oexplore_engine::container;
use oexplore_engine::entropy::{EntropyResult, Verdict};
use oexplore_engine::hash::Hashes;
use oexplore_engine::os;
use oexplore_engine::sig::{self, Category, Ident};
use oexplore_engine::source::{Check, ImageFormat, Outcome};
use oexplore_engine::volume::FsKind;
use oexplore_engine::Evidence;

use crate::browserview::{Report as BrowserReport, Source as BrowserSource};
use crate::case::{CaseFile, Tag, CASE_FORMAT};
use crate::jobs::Key;

/// Version du format de ce fichier (1 : ancien « dossier d'examen »).
pub const FORMAT: u32 = 2;

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero32(n: &u32) -> bool {
    *n == 0
}
fn is_zero64(n: &u64) -> bool {
    *n == 0
}
fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

// ------------------------------------------------------------ traitements

/// Catégories de traitement dont l'affaire garde le dernier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Hashes,
    ImageHash,
    Signatures,
    Entropy,
    Carving,
    /// Extraction des objets enfants des conteneurs.
    Expand,
    /// Éléments de navigation web.
    Browser,
    Os,
    Tags,
    /// Indexation du contenu.
    Index,
}

impl Kind {
    pub const ALL: [Kind; 10] = [Kind::Hashes, Kind::ImageHash, Kind::Signatures, Kind::Entropy, Kind::Carving, Kind::Expand, Kind::Browser, Kind::Os, Kind::Tags, Kind::Index];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Hashes => tr!("empreintes des fichiers", "file hashes"),
            Kind::ImageHash => tr!("empreintes de l'image", "image hashes"),
            Kind::Signatures => tr!("vérification des signatures", "signature verification"),
            Kind::Entropy => tr!("entropie", "entropy"),
            Kind::Carving => "carving",
            Kind::Expand => tr!("extraction des objets enfants", "child object extraction"),
            Kind::Browser => tr!("éléments de navigation web", "web browsing artifacts"),
            Kind::Os => tr!("analyse du système", "system analysis"),
            Kind::Tags => tr!("balises", "tags"),
            Kind::Index => tr!("indexation du contenu", "content indexing"),
        }
    }
}

pub fn done() -> &'static str {

    tr!("terminé", "finished")

}
pub fn running() -> &'static str {
    tr!("en cours à l'enregistrement (résultats partiels)", "running at save time (partial results)")
}
pub fn cancelled() -> &'static str {
    tr!("arrêté à la demande (résultats partiels)", "stopped on request (partial results)")
}
pub fn failed() -> &'static str {
    tr!("interrompu par une erreur (résultats partiels)", "interrupted by an error (partial results)")
}

/// Un traitement : quand, sur quoi, avec quels réglages, et comment il a fini.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Run {
    pub debut: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fin: Option<String>,
    pub portee: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
    pub etat: String,
    /// Traitement de la session qui l'a lancé : sa fin ne met à jour que lui.
    #[serde(skip)]
    pub job: u64,
}

/// Le dernier traitement de chaque catégorie.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Runs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empreintes: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empreintes_image: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropie: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carving: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objets_enfants: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigation_web: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systeme: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balises: Option<Run>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexation: Option<Run>,
}

impl Runs {
    pub fn slot(&mut self, k: Kind) -> &mut Option<Run> {
        match k {
            Kind::Hashes => &mut self.empreintes,
            Kind::ImageHash => &mut self.empreintes_image,
            Kind::Signatures => &mut self.signatures,
            Kind::Entropy => &mut self.entropie,
            Kind::Carving => &mut self.carving,
            Kind::Expand => &mut self.objets_enfants,
            Kind::Browser => &mut self.navigation_web,
            Kind::Os => &mut self.systeme,
            Kind::Tags => &mut self.balises,
            Kind::Index => &mut self.indexation,
        }
    }

    pub fn get(&self, k: Kind) -> Option<&Run> {
        match k {
            Kind::Hashes => self.empreintes.as_ref(),
            Kind::ImageHash => self.empreintes_image.as_ref(),
            Kind::Signatures => self.signatures.as_ref(),
            Kind::Entropy => self.entropie.as_ref(),
            Kind::Carving => self.carving.as_ref(),
            Kind::Expand => self.objets_enfants.as_ref(),
            Kind::Browser => self.navigation_web.as_ref(),
            Kind::Os => self.systeme.as_ref(),
            Kind::Tags => self.balises.as_ref(),
            Kind::Index => self.indexation.as_ref(),
        }
    }
}

// ---------------------------------------------------------------- fichier

/// La preuve examinée, et de quoi vérifier que c'est bien elle au rechargement.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Preuve {
    pub chemin: String,
    /// « image », « disque », « dossier » (lu en bas niveau) ou « logique ».
    pub nature: String,
    #[serde(default)]
    pub format: String,
    pub taille: u64,
    /// Empreintes enregistrées par l'outil d'acquisition (E01, AFF4) : (algorithme, valeur).
    #[serde(default)]
    pub empreintes_stockees: Vec<(String, String)>,
    #[serde(default)]
    pub volumes: Vec<VolumeSig>,
    /// Empreintes d'identité : début du disque et de chaque volume, numéros
    /// de série et UUID. Deux images de même taille et de mêmes volumes (deux
    /// clés du même modèle, un disque avant et après) ne se confondent plus.
    /// Absentes des affaires d'avant la vingt-troisième passe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identite: Vec<Identite>,
}

/// Empreinte d'identité d'une partie de la preuve, relevée sur les octets du
/// support (jamais sur un contenu déchiffré, qui dépend du déverrouillage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identite {
    /// « disque », « matériel » (support lu en direct), ou « volume N » (rang
    /// dans la preuve, à partir de 1).
    pub objet: String,
    /// SHA-256 du premier Mio (ou de tout l'objet s'il est plus petit).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub debut: String,
    /// Numéro de série ou UUID du système de fichiers, relevé dans son secteur
    /// d'amorçage ou son superbloc ; pour le disque, l'identifiant de sa table de
    /// partitions ; pour le matériel, le numéro de série que donne le système.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub serie: String,
}

/// Octets lus pour l'empreinte d'identité de chaque partie.
const IDENTITY_BYTES: usize = 1 << 20;

/// Empreintes d'identité de la preuve. Rien pour un dossier en mode logique :
/// il n'a pas de support, et son contenu change.
pub fn identite(ev: &Evidence) -> Vec<Identite> {
    if ev.is_logical() {
        return Vec::new();
    }
    let start = |src: &dyn oexplore_engine::source::ImageSource| -> String {
        let mut buf = vec![0u8; IDENTITY_BYTES.min(src.len() as usize)];
        match oexplore_engine::source::read_full(src, 0, &mut buf) {
            Ok(n) if n > 0 => oexplore_engine::hash::sha256_hex(&buf[..n]),
            _ => String::new(),
        }
    };
    let mut out = Vec::new();
    if ev.has_raw_image() {
        out.push(Identite { objet: "disque".into(), debut: start(ev.source.as_ref()), serie: oexplore_engine::volume::disk_identifier(ev.source.as_ref()) });
    }
    // Support lu en direct : le numéro de série du matériel, dans l'une ou l'autre langue.
    if let Some((_, serie)) = ev.meta.iter().find(|(k, _)| matches!(k.as_str(), "Numéro de série du matériel" | "Hardware serial number")) {
        out.push(Identite { objet: "matériel".into(), debut: String::new(), serie: serie.clone() });
    }
    for (i, v) in ev.volumes.iter().enumerate() {
        // Les octets du support à la place du volume, chiffré ou non : pas sa source,
        // qui devient le contenu déchiffré une fois le volume déverrouillé.
        let raw = oexplore_engine::source::SubSource::new(ev.source.clone(), v.offset, v.len);
        let debut = if v.len > 0 && ev.has_raw_image() { start(&raw) } else { String::new() };
        let serie = v
            .params
            .iter()
            // Libellés dans l'une ou l'autre langue de l'interface.
            .find(|(k, _)| matches!(k.as_str(), "Numéro de série" | "UUID" | "UUID du conteneur" | "Identifiant du volume" | "Serial number" | "Container UUID" | "Volume identifier"))
            .map(|(_, val)| val.clone())
            .unwrap_or_default();
        out.push(Identite { objet: format!("volume {}", i + 1), debut, serie });
    }
    out
}

/// Place d'un volume dans l'image : le carving en dépend.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSig {
    pub position: u64,
    pub taille: u64,
    #[serde(default)]
    pub nom: String,
}

/// Un élément de la preuve auquel se rapporte un résultat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Element {
    /// Rang du volume dans la preuve.
    pub v: u16,
    pub chemin: String,
    /// Numéro d'enregistrement MFT, d'inode ou premier cluster.
    #[serde(rename = "ref", default)]
    pub fs_ref: u64,
    /// Rang parmi les éléments de même chemin et de même référence (entrées
    /// retrouvées dans le jeu de l'index, par exemple) ; 0 le plus souvent.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub n: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FileHash {
    pub e: u32,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// Octets qui n'ont pas pu être lus : empreinte incomplète.
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub manquants: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageHash {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub manquants: u64,
}

/// Un contrôle de la vérification d'intégrité propre au format (AFF4).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Controle {
    pub objet: String,
    pub methode: String,
    #[serde(default)]
    pub attendu: String,
    #[serde(default)]
    pub calcule: String,
    /// « conforme », « différent » ou « non vérifiable ».
    pub resultat: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pourquoi: String,
}

/// Type d'un fichier établi par sa signature.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Signature {
    pub e: u32,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub ftype: Option<String>,
    pub categorie: String,
    /// Le type vient du contenu, et non de la seule extension.
    #[serde(default, skip_serializing_if = "is_false")]
    pub contenu: bool,
    /// L'extension annonce un autre format que celui du contenu.
    #[serde(default, skip_serializing_if = "is_false")]
    pub discordance: bool,
    /// Indice de chiffrement lu dans l'en-tête.
    #[serde(default, skip_serializing_if = "is_false")]
    pub chiffre: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Entropie {
    pub e: u32,
    pub entropie: f32,
    pub chi2: f32,
    pub echantillon: u64,
    pub verdict: String,
    /// Profil d'un conteneur VeraCrypt ou TrueCrypt (présomption).
    #[serde(default, skip_serializing_if = "is_false")]
    pub conteneur: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Balise {
    pub e: u32,
    pub balise: String,
    /// Commentaire des affaires d'avant la cinquante-huitième passe : relu pour
    /// être compté au chargement (les balises n'ont plus de commentaire), plus
    /// jamais écrit.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commentaire: String,
}

/// Un fichier retrouvé par carving : un extent du volume, rien de plus.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Carve {
    pub v: u16,
    pub nom: String,
    /// Position du premier octet, depuis le début du volume.
    pub position: u64,
    pub taille: u64,
    /// « fiable », « probable », « fin_estimee » ou « partiel ».
    pub fiabilite: String,
    /// Des secteurs illisibles, lus comme des zéros, se trouvent dans le fichier.
    #[serde(default, skip_serializing_if = "is_false")]
    pub illisible: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Installation {
    /// « windows », « linux » ou « macos ».
    pub systeme: String,
    pub volumes: Vec<usize>,
    pub titre: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Fait {
    pub cle: String,
    pub valeur: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<u32>,
}

/// Ligne d'un tableau : noms courts, il peut y en avoir un million.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ligne {
    /// Cellules.
    pub c: Vec<String>,
    /// Date (secondes Unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<i64>,
    /// Fichier d'origine (numéro d'élément).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u32>,
    /// Particularité : « efface » ou « notable ».
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub m: String,
    /// Date en heure locale du poste examiné, et non en UTC.
    #[serde(default, skip_serializing_if = "is_false")]
    pub l: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Tableau {
    pub titre: String,
    pub colonnes: Vec<String>,
    pub lignes: Vec<Ligne>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub ecartees: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub volumineux: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FichierLu {
    pub e: u32,
    pub affiche: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SectionOs {
    pub groupe: String,
    pub titre: String,
    #[serde(default)]
    pub apropos: String,
    #[serde(default)]
    pub faits: Vec<Fait>,
    #[serde(default)]
    pub tableaux: Vec<Tableau>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub fichiers_lus: Vec<FichierLu>,
}

/// Rapport d'analyse d'un système d'exploitation, tel qu'affiché dans son onglet.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Systeme {
    pub installation: Installation,
    pub titre: String,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub interrompue: bool,
    #[serde(default)]
    pub sections: Vec<SectionOs>,
}

/// Le dossier de l'index du contenu, rangé à côté du fichier d'affaire.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexRange {
    /// Nom du dossier, dans le dossier du fichier d'affaire.
    pub dossier: String,
    /// SHA-256 du manifeste de l'index (`index.json`), qui donne celui de chaque segment.
    pub manifeste_sha256: String,
    pub documents: u32,
    pub segments: usize,
    pub octets: u64,
}

/// Ce que l'indexation du contenu a fait d'un fichier.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Couvert {
    pub e: u32,
    /// « indexe », « sans_texte », « ecarte » ou « echec ».
    pub etat: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raison: String,
    /// Documents de l'index tirés du fichier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub d: Vec<u32>,
}

/// Un conteneur dont les objets enfants ont été extraits.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Expansion {
    pub e: u32,
    /// Conteneurs extraits parmi ses ancêtres (0 : il n'est lui-même dans
    /// aucun) : au rechargement, les moins imbriqués sont extraits d'abord.
    #[serde(default)]
    pub niveau: u32,
    /// Objets enfants directs à l'enregistrement : vérifiés après réextraction.
    #[serde(default)]
    pub enfants: usize,
}

/// Un élément de navigation web : noms courts, il peut y en avoir des millions.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EntreeNav {
    /// Nature : « visite », « favori », « telechargement », « cookie »,
    /// « favicon », « recherche », « session » ou « cache ».
    pub k: String,
    /// Adresse.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub u: String,
    /// Titre, nom du favori ou du cookie, fichier téléchargé, terme cherché.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub t: String,
    /// Date principale (secondes Unix, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d: Option<i64>,
    /// Les autres champs : (libellé, valeur).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub f: Vec<(String, String)>,
    /// Image du favicon, en base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i: Option<String>,
}

/// Un fichier de navigateur lu, et ce qu'il a donné.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SourceNav {
    pub e: u32,
    pub affiche: String,
    pub navigateur: String,
    /// Nature du fichier (« Historique Chromium »…).
    pub base: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profil: String,
    /// Où le fichier a été trouvé : « dossier » (dossier nommé d'après le
    /// navigateur, hors de son emplacement habituel), « ailleurs », « nom » ;
    /// absent : à l'emplacement habituel.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default)]
    pub entrees: Vec<EntreeNav>,
}

/// Dossier dont le nom désigne un navigateur, trouvé dans la portée de l'extraction.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DossierNav {
    pub e: u32,
    pub affiche: String,
    pub navigateur: String,
    /// Fichiers de la portée qu'il contient, et fichiers de navigateur lus parmi eux.
    pub fichiers: usize,
    pub lus: usize,
    /// L'un d'eux au moins est à l'emplacement habituel du navigateur.
    #[serde(default)]
    pub habituel: bool,
}

/// Fichier de navigateur reconnu mais illisible.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Illisible {
    pub e: u32,
    pub affiche: String,
    pub raison: String,
}

/// Résultat d'une extraction des éléments de navigation web, tel qu'affiché dans son onglet.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Navigation {
    pub titre: String,
    #[serde(default)]
    pub sources: Vec<SourceNav>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub illisibles: Vec<Illisible>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dossiers: Vec<DossierNav>,
}

impl Systeme {
    /// Éléments auxquels le rapport renvoie.
    fn elements(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for s in &self.sections {
            out.extend(s.faits.iter().filter_map(|f| f.source));
            out.extend(s.tableaux.iter().flat_map(|t| t.lignes.iter().filter_map(|l| l.s)));
            out.extend(s.fichiers_lus.iter().map(|f| f.e));
        }
        out
    }

    fn remap(&mut self, f: &mut dyn FnMut(u32) -> Option<u32>) {
        for s in &mut self.sections {
            for x in &mut s.faits {
                x.source = x.source.and_then(&mut *f);
            }
            for l in s.tableaux.iter_mut().flat_map(|t| t.lignes.iter_mut()) {
                l.s = l.s.and_then(&mut *f);
            }
            s.fichiers_lus.retain_mut(|x| f(x.e).map(|e| x.e = e).is_some());
        }
    }
}

impl Navigation {
    fn elements(&self) -> Vec<u32> {
        self.sources.iter().map(|s| s.e).chain(self.illisibles.iter().map(|i| i.e)).chain(self.dossiers.iter().map(|d| d.e)).collect()
    }

    fn remap(&mut self, f: &mut dyn FnMut(u32) -> Option<u32>) {
        self.sources.retain_mut(|x| f(x.e).map(|e| x.e = e).is_some());
        self.illisibles.retain_mut(|x| f(x.e).map(|e| x.e = e).is_some());
        self.dossiers.retain_mut(|x| f(x.e).map(|e| x.e = e).is_some());
    }
}

/// Le fichier d'affaire.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Affaire {
    pub format: u32,
    /// Version d'OExplore qui l'a écrit. Les affaires d'avant le changement de
    /// nom (Vestige) l'ont sous la clé « vestige ».
    #[serde(alias = "vestige")]
    pub oexplore: String,
    pub enregistree: String,
    /// Examinateur et numéro de dossier des affaires d'avant la
    /// cinquante-huitième passe (onglet « Examen et traçabilité », retiré) :
    /// relus pour être notés au journal du chargement, plus jamais écrits.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub examinateur: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dossier: String,
    /// N° de procédure (PV) et n° de l'affaire, demandés à l'enregistrement :
    /// texte libre, montrés dans le titre de la fenêtre et repris par le
    /// rapport. Absents s'ils n'ont pas été donnés.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub procedure: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub numero_affaire: String,
    // Le champ « journal » des affaires d'avant la seizième passe (point du
    // journal d'audit enregistré) est ignoré à la lecture : le journal n'est
    // plus enregistré.
    pub preuve: Preuve,
    /// Le dernier traitement de chaque catégorie.
    #[serde(default)]
    pub traitements: Runs,
    #[serde(default)]
    pub elements: Vec<Element>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empreintes_image: Option<ImageHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controles_integrite: Vec<Controle>,
    #[serde(default)]
    pub empreintes: Vec<FileHash>,
    #[serde(default)]
    pub signatures: Vec<Signature>,
    #[serde(default)]
    pub entropie: Vec<Entropie>,
    /// Toutes les balises créées (menu Balises), même celles qu'aucun élément
    /// ne porte plus. Absent des affaires d'avant la vingtième passe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub noms_balises: Vec<String>,
    #[serde(default)]
    pub balises: Vec<Balise>,
    #[serde(default)]
    pub carving: Vec<Carve>,
    #[serde(default)]
    pub objets_enfants: Vec<Expansion>,
    #[serde(default)]
    pub navigation_web: Vec<Navigation>,
    #[serde(default)]
    pub systemes: Vec<Systeme>,
    /// Dossier de l'index du contenu. Absent des affaires d'avant la trente-deuxième passe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contenu_indexe: Option<IndexRange>,
    /// Ce que l'indexation du contenu a fait de chaque fichier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contenu: Vec<Couvert>,
    /// Fuseau horaire appliqué à la preuve. Absent des affaires d'avant la
    /// trente-sixième passe : la preuve garde alors celui appliqué à son ouverture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horodatage: Option<Horodatage>,
}

/// Fuseau horaire appliqué à la preuve (Réglages > Paramètres > Horodatage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Horodatage {
    /// Le fuseau ; absent : aucun (dates en UTC, heures locales sans fuseau connu).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuseau: Option<crate::dates::Fuseau>,
    /// Version de la base des fuseaux IANA intégrée à l'OExplore qui l'a enregistré.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base: String,
}

impl Affaire {
    /// Numéros de l'affaire. Le numéro de dossier d'une ancienne affaire tient
    /// lieu de numéro d'affaire.
    pub fn numeros(&self) -> crate::titre::Numeros {
        let numero = if self.numero_affaire.trim().is_empty() { &self.dossier } else { &self.numero_affaire };
        crate::titre::Numeros::new(&self.procedure, numero)
    }

    /// Résumé d'une ligne : ce que l'affaire contient.
    pub fn summary(&self) -> String {
        let mut parts = vec![
            trf!("{} empreinte(s) de fichiers", "{} file hash(es)", self.empreintes.len()),
            trf!("{} signature(s)", "{} signature(s)", self.signatures.len()),
            trf!("{} mesure(s) d'entropie", "{} entropy measurement(s)", self.entropie.len()),
            trf!("{} balise(s)", "{} tag(s)", self.balises.len()),
            trf!("{} fichier(s) carvé(s)", "{} carved file(s)", self.carving.len()),
            trf!("{} conteneur(s) extrait(s)", "{} container(s) extracted", self.objets_enfants.len()),
            trf!("{} élément(s) de navigation web", "{} web browsing artifact(s)", self.navigation_web.iter().flat_map(|n| &n.sources).map(|s| s.entrees.len()).sum::<usize>()),
            trf!("{} analyse(s) de système", "{} system analysis(es)", self.systemes.len()),
        ];
        if !self.contenu.is_empty() {
            let n = self.contenu.iter().filter(|c| c.etat == "indexe").count();
            parts.push(trf!("{n} fichier(s) au contenu indexé ({} documents)", "{n} file(s) with indexed content ({} documents)", self.contenu_indexe.as_ref().map_or(0, |r| r.documents)));
        }
        if self.empreintes_image.is_some() {
            parts.push(tr!("empreintes de l'image", "image hashes").into());
        }
        if let Some(h) = &self.horodatage {
            parts.push(h.fuseau.as_ref().map_or_else(|| tr!("aucun fuseau horaire", "no time zone").to_string(), |f| trf!("fuseau horaire {}", "time zone {}", f.nom())));
        }
        parts.join(", ")
    }
}

/// Résultats en attente de leur élément : la même forme que dans le fichier.
#[derive(Clone, Debug, Default)]
pub struct Items {
    pub elements: Vec<Element>,
    pub empreintes: Vec<FileHash>,
    pub signatures: Vec<Signature>,
    pub entropie: Vec<Entropie>,
    pub balises: Vec<Balise>,
    /// Fichiers carvés d'un volume encore verrouillé.
    pub carving: Vec<Carve>,
    /// Conteneurs pas encore retrouvés (volume verrouillé, fichier carvé absent…).
    pub objets_enfants: Vec<Expansion>,
    /// Rapports dont des fichiers sont sur un volume encore verrouillé.
    pub systemes: Vec<Systeme>,
    pub navigation_web: Vec<Navigation>,
    /// Couverture de l'indexation du contenu (documents de l'index de l'affaire).
    pub contenu: Vec<Couvert>,
}

impl Items {
    pub fn is_empty(&self) -> bool {
        self.entries() == 0
    }

    /// Nombre de résultats (un élément peut en avoir plusieurs).
    pub fn entries(&self) -> usize {
        self.empreintes.len()
            + self.signatures.len()
            + self.entropie.len()
            + self.balises.len()
            + self.carving.len()
            + self.objets_enfants.len()
            + self.systemes.len()
            + self.navigation_web.len()
            + self.contenu.len()
    }
}

// ------------------------------------------------------------ mise en forme

/// Mise en forme du fichier : chaque champ principal et chaque entrée d'une
/// liste (élément, empreinte, ligne de tableau…) sur sa ligne, sans
/// l'indentation complète, qui doublerait la taille d'une grosse affaire.
#[derive(Default)]
pub struct Lines {
    depth: usize,
    brk: bool,
}

impl Lines {
    fn open<W: ?Sized + io::Write>(&mut self, w: &mut W, c: &[u8]) -> io::Result<()> {
        if self.brk {
            w.write_all(b"\n")?;
            for _ in 0..self.depth {
                w.write_all(b" ")?;
            }
        }
        self.brk = false;
        self.depth += 1;
        w.write_all(c)
    }

    fn close<W: ?Sized + io::Write>(&mut self, w: &mut W, c: &[u8]) -> io::Result<()> {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 0 {
            w.write_all(b"\n")?;
        }
        w.write_all(c)
    }
}

impl serde_json::ser::Formatter for Lines {
    fn begin_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b"[")
    }
    fn end_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b"]")
    }
    fn begin_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b"{")
    }
    fn end_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b"}")
    }
    fn begin_array_value<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        if !first {
            w.write_all(b",")?;
        }
        // Un objet ou une liste dans une liste commence une ligne ; une valeur simple, non.
        self.brk = true;
        Ok(())
    }
    fn end_array_value<W: ?Sized + io::Write>(&mut self, _w: &mut W) -> io::Result<()> {
        self.brk = false;
        Ok(())
    }
    fn begin_object_key<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        if !first {
            w.write_all(b",")?;
        }
        if self.depth == 1 {
            w.write_all(b"\n ")?;
        }
        Ok(())
    }
}

/// Écrit l'affaire en JSON dans `w`.
pub fn write<W: io::Write>(a: &Affaire, w: W) -> serde_json::Result<()> {
    let mut ser = serde_json::Serializer::with_formatter(w, Lines::default());
    a.serialize(&mut ser)
}

/// Lit un fichier d'affaire, ou un ancien dossier d'examen (format 1).
pub fn parse(bytes: &[u8]) -> Result<Affaire, String> {
    #[derive(Deserialize)]
    struct Head {
        #[serde(default)]
        format: u32,
    }
    let head: Head = serde_json::from_slice(bytes).map_err(|e| trf!("ce n'est pas un fichier d'affaire lisible ({e})", "this is not a readable case file ({e})"))?;
    match head.format {
        FORMAT => serde_json::from_slice(bytes).map_err(|e| trf!("fichier d'affaire abîmé ({e})", "damaged case file ({e})")),
        CASE_FORMAT => serde_json::from_slice::<CaseFile>(bytes).map(from_case).map_err(|e| trf!("dossier d'examen abîmé ({e})", "damaged examination folder ({e})")),
        0 => Err(tr!("ce n'est pas un fichier d'affaire d'OExplore", "this is not an OExplore case file").into()),
        n => Err(trf!("format {n}, écrit par une version plus récente d'OExplore ; mettez OExplore à jour pour le lire", "format {n}, written by a more recent version of OExplore; update OExplore to read it")),
    }
}

/// Ancien dossier d'examen (balises, commentaires, empreintes) en affaire.
/// Examinateur, dossier et commentaires y sont gardés pour être dits au
/// chargement ; ils ne sont pas repris.
fn from_case(c: CaseFile) -> Affaire {
    let mut a = Affaire {
        format: FORMAT,
        oexplore: c.oexplore,
        enregistree: c.saved,
        examinateur: c.examiner,
        dossier: c.case_number,
        preuve: Preuve {
            chemin: c.evidence,
            nature: if c.logical { "logique" } else { "image" }.into(),
            format: String::new(),
            taille: c.evidence_size,
            empreintes_stockees: c.stored_hashes,
            volumes: Vec::new(),
            identite: Vec::new(),
        },
        empreintes_image: c.image_hashes.map(|(md5, sha1, sha256)| ImageHash { md5, sha1, sha256, manquants: 0 }),
        ..Default::default()
    };
    for it in c.items {
        let e = a.elements.len() as u32;
        a.elements.push(Element { v: it.volume.min(u16::MAX as usize) as u16, chemin: it.path, fs_ref: it.fs_ref, n: 0 });
        if !it.sha256.is_empty() {
            a.empreintes.push(FileHash { e, md5: it.md5, sha1: it.sha1, sha256: it.sha256, manquants: it.missing });
        }
        // Le commentaire est gardé ici pour être compté au chargement ; il n'est pas repris.
        if let Some(t) = it.tag.filter(|t| !t.label.trim().is_empty() || !t.comment.trim().is_empty()) {
            a.balises.push(Balise { e, balise: t.label, commentaire: t.comment });
        }
    }
    a
}

// -------------------------------------------------------- codes stables

fn category_code(c: Category) -> &'static str {
    match c {
        Category::Image => "image",
        Category::Video => "video",
        Category::Audio => "audio",
        Category::Document => "document",
        Category::Mail => "courriel",
        Category::Browser => "navigation",
        Category::PeerToPeer => "pair_a_pair",
        Category::System => "systeme",
        Category::Disk => "disque",
        Category::Archive => "archive",
        Category::Executable => "executable",
        Category::Database => "base",
        Category::Text => "texte",
        Category::Crypto => "chiffrement",
        Category::Other => "autre",
    }
}

fn category_from(s: &str) -> Category {
    Category::ALL.into_iter().find(|&c| category_code(c) == s).unwrap_or_default()
}

fn verdict_code(v: Verdict) -> &'static str {
    match v {
        Verdict::TooSmall => "trop_petit",
        Verdict::Low => "faible",
        Verdict::High => "elevee",
        Verdict::HighExpected => "elevee_format_compresse",
        Verdict::EncryptedSignature => "chiffre_structure_reconnue",
        Verdict::EncryptedProbable => "chiffrement_probable",
    }
}

const VERDICTS: [Verdict; 6] = [Verdict::TooSmall, Verdict::Low, Verdict::High, Verdict::HighExpected, Verdict::EncryptedSignature, Verdict::EncryptedProbable];

fn verdict_from(s: &str) -> Option<Verdict> {
    VERDICTS.into_iter().find(|&v| verdict_code(v) == s)
}

fn reliability_code(r: Reliability) -> &'static str {
    match r {
        Reliability::Verified => "fiable",
        Reliability::Consistent => "probable",
        Reliability::Estimated => "fin_estimee",
        Reliability::Partial => "partiel",
    }
}

fn reliability_from(s: &str) -> Option<Reliability> {
    Reliability::ALL.into_iter().find(|&r| reliability_code(r) == s)
}

fn browser_code(b: Browser) -> &'static str {
    match b {
        Browser::Chrome => "chrome",
        Browser::Edge => "edge",
        Browser::Brave => "brave",
        Browser::Opera => "opera",
        Browser::OperaGx => "opera_gx",
        Browser::Vivaldi => "vivaldi",
        Browser::DuckDuckGo => "duckduckgo",
        Browser::SamsungInternet => "samsung_internet",
        Browser::Chromium => "chromium",
        Browser::Firefox => "firefox",
        Browser::Tor => "tor",
        Browser::Safari => "safari",
        Browser::InternetExplorer => "internet_explorer",
        Browser::Other => "autre",
    }
}

const BROWSERS: [Browser; 14] = [
    Browser::Chrome,
    Browser::Edge,
    Browser::Brave,
    Browser::Opera,
    Browser::OperaGx,
    Browser::Vivaldi,
    Browser::DuckDuckGo,
    Browser::SamsungInternet,
    Browser::Chromium,
    Browser::Firefox,
    Browser::Tor,
    Browser::Safari,
    Browser::InternetExplorer,
    Browser::Other,
];

fn browser_from(s: &str) -> Browser {
    BROWSERS.into_iter().find(|&b| browser_code(b) == s).unwrap_or(Browser::Other)
}

fn nav_kind_code(k: browser::Kind) -> &'static str {
    match k {
        browser::Kind::Visit => "visite",
        browser::Kind::Bookmark => "favori",
        browser::Kind::Download => "telechargement",
        browser::Kind::Cookie => "cookie",
        browser::Kind::Favicon => "favicon",
        browser::Kind::Search => "recherche",
        browser::Kind::Session => "session",
        browser::Kind::Cache => "cache",
    }
}

fn nav_kind_from(s: &str) -> Option<browser::Kind> {
    browser::Kind::ALL.into_iter().find(|&k| nav_kind_code(k) == s)
}

/// Libellé d'un champ d'élément de navigation : le moteur les veut `'static`.
/// Chaque libellé distinct n'est alloué qu'une fois pour toute la session
/// (quelques dizaines en pratique). Au-delà de 4 096, un fichier aberrant
/// n'en fait plus allouer : `None`, le libellé rejoint alors la valeur.
fn field_label(s: &str) -> Option<&'static str> {
    static SEEN: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut seen = SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&l) = seen.get(s) {
        return Some(l);
    }
    if seen.len() >= 4096 {
        return None;
    }
    let l: &'static str = Box::leak(s.to_owned().into_boxed_str());
    seen.insert(l);
    Some(l)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { B64[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn nav_entry_to(e: &browser::Entry) -> EntreeNav {
    EntreeNav {
        k: nav_kind_code(e.kind).into(),
        u: e.url.clone(),
        t: e.title.clone(),
        d: e.time,
        f: e.fields.iter().map(|(l, v)| (l.to_string(), v.clone())).collect(),
        i: e.image.as_deref().map(base64),
    }
}

fn nav_entry_from(x: EntreeNav) -> Option<browser::Entry> {
    Some(browser::Entry {
        kind: nav_kind_from(&x.k)?,
        url: x.u,
        title: x.t,
        time: x.d,
        fields: x
            .f
            .into_iter()
            .map(|(l, v)| match field_label(&l) {
                Some(l) => (l, v),
                None => (tr!("Champ", "Field"), trf!("{l} : {v}", "{l}: {v}")),
            })
            .collect(),
        image: x.i.as_deref().and_then(unbase64).map(Arc::from),
    })
}

fn os_code(k: os::OsKind) -> &'static str {
    match k {
        os::OsKind::Windows => "windows",
        os::OsKind::Linux => "linux",
        os::OsKind::MacOs => "macos",
        os::OsKind::Android => "android",
        os::OsKind::Ios => "ios",
        os::OsKind::Aucun => tr!("aucun", "none"),
    }
}

fn os_from(s: &str) -> Option<os::OsKind> {
    [os::OsKind::Windows, os::OsKind::Linux, os::OsKind::MacOs, os::OsKind::Android, os::OsKind::Ios, os::OsKind::Aucun].into_iter().find(|&k| os_code(k) == s)
}

fn group_code(g: os::Group) -> &'static str {
    match g {
        os::Group::System => "systeme",
        os::Group::Users => "utilisateurs",
        os::Group::Execution => "execution",
        os::Group::Files => "fichiers",
        os::Group::Network => "reseau",
        os::Group::Communications => "communications",
        os::Group::Devices => "peripheriques",
        os::Group::Persistence => "persistance",
        os::Group::Logs => "journaux",
    }
}

fn group_from(s: &str) -> os::Group {
    os::Group::ALL.into_iter().find(|&g| group_code(g) == s).unwrap_or(os::Group::System)
}

fn mark_code(m: os::Mark) -> &'static str {
    match m {
        os::Mark::None => "",
        os::Mark::Deleted => "efface",
        os::Mark::Notable => "notable",
    }
}

fn mark_from(s: &str) -> os::Mark {
    match s {
        "efface" => os::Mark::Deleted,
        "notable" => os::Mark::Notable,
        _ => os::Mark::None,
    }
}

pub fn ident_to(e: u32, i: &Ident) -> Signature {
    Signature {
        e,
        ftype: i.ftype.map(|t| t.name.to_string()),
        categorie: category_code(i.category).into(),
        contenu: i.by_content,
        discordance: i.mismatch,
        chiffre: i.encrypted_hint,
    }
}

/// Type enregistré : un nom que cette version ne connaît plus ne garde que sa catégorie.
pub fn ident_from(s: &Signature) -> Ident {
    let ftype = s.ftype.as_deref().and_then(sig::by_name);
    Ident {
        ftype,
        category: ftype.map_or_else(|| category_from(&s.categorie), |t| t.category),
        by_content: s.contenu,
        mismatch: s.discordance,
        encrypted_hint: s.chiffre,
    }
}

fn finite(x: f32) -> f32 {
    if x.is_finite() {
        x
    } else {
        0.0
    }
}

pub fn entropy_to(e: u32, r: &EntropyResult) -> Entropie {
    Entropie { e, entropie: finite(r.entropy), chi2: finite(r.chi2), echantillon: r.sampled, verdict: verdict_code(r.verdict).into(), conteneur: r.container }
}

pub fn entropy_from(s: &Entropie) -> Option<EntropyResult> {
    Some(EntropyResult { entropy: s.entropie, chi2: s.chi2, sampled: s.echantillon, verdict: verdict_from(&s.verdict)?, container: s.conteneur })
}

fn check_to(c: &Check) -> Controle {
    let (resultat, pourquoi) = match &c.outcome {
        Outcome::Conforme => ("conforme", String::new()),
        Outcome::Differente => ("différent", String::new()),
        Outcome::NonVerifiable(why) => ("non vérifiable", why.clone()),
    };
    Controle { objet: c.subject.clone(), methode: c.method.clone(), attendu: c.expected.clone(), calcule: c.computed.clone(), resultat: resultat.into(), pourquoi }
}

fn check_from(c: Controle) -> Check {
    let outcome = match c.resultat.as_str() {
        "conforme" => Outcome::Conforme,
        "différent" => Outcome::Differente,
        _ => Outcome::NonVerifiable(if c.pourquoi.is_empty() { c.resultat } else { c.pourquoi }),
    };
    Check { subject: c.objet, method: c.methode, expected: c.attendu, computed: c.calcule, outcome }
}

fn hashes_to(h: &Hashes) -> ImageHash {
    ImageHash { md5: h.md5.clone(), sha1: h.sha1.clone(), sha256: h.sha256.clone(), manquants: h.missing }
}

pub fn hashes_from(h: &ImageHash) -> Hashes {
    Hashes { md5: h.md5.clone(), sha1: h.sha1.clone(), sha256: h.sha256.clone(), missing: h.manquants }
}

/// Mêmes empreintes, sans tenir compte des octets manquants.
pub fn same_hashes(a: &Hashes, b: &Hashes) -> bool {
    a.md5.eq_ignore_ascii_case(&b.md5) && a.sha1.eq_ignore_ascii_case(&b.sha1) && a.sha256.eq_ignore_ascii_case(&b.sha256)
}

// ------------------------------------------------- repérage des éléments

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Empreinte (FNV-1a) d'un chemin tel que `Catalog::path` l'écrit.
fn path_hash(path: &str) -> u64 {
    fnv(FNV_OFFSET, path.as_bytes())
}

/// Index des chemins d'un catalogue : (empreinte du chemin, nœud), trié.
/// Construit en un parcours, sans écrire un seul chemin : un nom qui
/// contient lui-même « / » est traité comme `Catalog::path` le ferait.
pub struct PathIndex {
    pairs: Vec<(u64, u32)>,
}

impl PathIndex {
    pub fn build(cat: &Catalog) -> PathIndex {
        let n = cat.nodes.len();
        let mut pairs = Vec::with_capacity(n);
        if n == 0 {
            return PathIndex { pairs };
        }
        pairs.push((path_hash("/"), ROOT));
        let mut seen = vec![false; n];
        seen[ROOT as usize] = true;
        if cat.children.len() == n {
            // Empreinte de chaque chemin à partir de celle de son parent.
            let mut state = vec![0u64; n];
            state[ROOT as usize] = FNV_OFFSET;
            let mut stack = vec![ROOT];
            while let Some(p) = stack.pop() {
                for &c in cat.children(p) {
                    let Some(node) = cat.nodes.get(c as usize) else { continue };
                    if std::mem::replace(&mut seen[c as usize], true) {
                        continue;
                    }
                    let h = fnv(fnv(state[p as usize], b"/"), node.name.as_bytes());
                    state[c as usize] = h;
                    pairs.push((h, c));
                    stack.push(c);
                }
            }
        }
        // Index des enfants absent ou incomplet : chemins écrits un par un.
        for (id, done) in seen.iter().enumerate().skip(1) {
            if !done {
                pairs.push((path_hash(&cat.path(id as u32)), id as u32));
            }
        }
        pairs.sort_unstable();
        PathIndex { pairs }
    }

    /// Nœuds de même chemin et de même référence, dans l'ordre du catalogue.
    fn same<'a>(&'a self, cat: &'a Catalog, path: &'a str, fs_ref: u64) -> impl Iterator<Item = u32> + 'a {
        let h = path_hash(path);
        let start = self.pairs.partition_point(|p| p.0 < h);
        self.pairs[start..]
            .iter()
            .take_while(move |p| p.0 == h)
            .map(|p| p.1)
            .filter(move |&id| cat.nodes.get(id as usize).is_some_and(|n| n.fs_ref == fs_ref) && cat.path(id) == path)
    }

    pub fn find(&self, cat: &Catalog, path: &str, fs_ref: u64, n: u32) -> Option<u32> {
        self.same(cat, path, fs_ref).nth(n as usize)
    }

    /// Rang du nœud parmi ses homonymes de même référence.
    pub fn ordinal(&self, cat: &Catalog, id: u32, path: &str) -> u32 {
        let fs_ref = cat.nodes.get(id as usize).map_or(0, |n| n.fs_ref);
        self.same(cat, path, fs_ref).position(|x| x == id).unwrap_or(0) as u32
    }
}

/// Table des éléments d'une affaire en cours d'écriture.
struct Elements<'a> {
    ev: &'a Evidence,
    list: Vec<Element>,
    map: HashMap<Key, u32>,
    index: HashMap<u16, PathIndex>,
}

impl<'a> Elements<'a> {
    fn new(ev: &'a Evidence) -> Elements<'a> {
        Elements { ev, list: Vec::new(), map: HashMap::new(), index: HashMap::new() }
    }

    /// Numéro de l'élément ; `None` pour une clé qui ne désigne rien.
    fn of(&mut self, k: Key) -> Option<u32> {
        if let Some(&e) = self.map.get(&k) {
            return Some(e);
        }
        let vol = self.ev.volumes.get(k.0 as usize)?;
        let node = vol.catalog.nodes.get(k.1 as usize)?;
        let path = vol.catalog.path(k.1);
        let index = self.index.entry(k.0).or_insert_with(|| PathIndex::build(&vol.catalog));
        let n = index.ordinal(&vol.catalog, k.1, &path);
        let e = self.list.len() as u32;
        self.list.push(Element { v: k.0, chemin: path, fs_ref: node.fs_ref, n });
        self.map.insert(k, e);
        Some(e)
    }

    /// Reprend un élément en attente (déjà décrit) ; dédoublonné.
    fn keep(&mut self, el: &Element, seen: &mut HashMap<Element, u32>) -> u32 {
        if let Some(&e) = seen.get(el) {
            return e;
        }
        let e = self.list.len() as u32;
        self.list.push(el.clone());
        seen.insert(el.clone(), e);
        e
    }
}

/// Trouve chaque élément dans la preuve ; `None` s'il n'y est pas (encore).
pub fn locate_all(ev: &Evidence, elements: &[Element]) -> Vec<Option<Key>> {
    let mut index: HashMap<u16, PathIndex> = HashMap::new();
    elements
        .iter()
        .map(|el| {
            let vol = ev.volumes.get(el.v as usize)?;
            if vol.catalog.nodes.is_empty() {
                return None;
            }
            let idx = index.entry(el.v).or_insert_with(|| PathIndex::build(&vol.catalog));
            idx.find(&vol.catalog, &el.chemin, el.fs_ref, el.n).map(|id| (el.v, id))
        })
        .collect()
}

// ------------------------------------------------------------ enregistrement

/// Ce que la session sait, au moment de l'enregistrement.
pub struct Snapshot {
    pub ev: Arc<Evidence>,
    pub hashes: Vec<(Key, Hashes)>,
    /// Une ligne par élément et par balise (`Shared::tags_affaire`).
    pub tags: Vec<(Key, Tag)>,
    /// Balises créées, posées ou non (menu Balises).
    pub tag_names: Vec<String>,
    pub idents: Vec<(Key, Ident)>,
    pub entropy: Vec<(Key, EntropyResult)>,
    pub os: Vec<Arc<os::Report>>,
    /// Extractions des éléments de navigation web de la session, dans l'ordre.
    pub browser: Vec<Arc<BrowserReport>>,
    pub image_hash: Option<Hashes>,
    pub integrity: Option<Vec<Check>>,
    pub runs: Runs,
    pub pending: Items,
    /// Couverture de l'indexation du contenu, par fichier.
    pub contenu: Vec<(Key, crate::contenu::Couverture)>,
    /// L'index du contenu et l'empreinte de chacun de ses segments : rangé à côté de l'affaire.
    pub index: Option<(Arc<oexplore_engine::index::Index>, HashMap<std::path::PathBuf, String>)>,
    /// Fuseau horaire appliqué à la preuve ; `None` : aucun.
    pub fuseau: Option<crate::dates::Fuseau>,
    pub numeros: crate::titre::Numeros,
}

/// Nature de la preuve, pour la retrouver et la rouvrir de la même façon.
fn nature(ev: &Evidence) -> &'static str {
    if ev.is_logical() {
        "logique"
    } else if ev.focus.is_some() {
        "dossier"
    } else if ev.format == ImageFormat::Device {
        "disque"
    } else {
        "image"
    }
}

/// Fichiers carvés des volumes, dans l'ordre où le carving les a ajoutés.
fn carved_files(ev: &Evidence) -> Vec<Carve> {
    let mut out = Vec::new();
    for (v, vol) in ev.volumes.iter().enumerate() {
        for node in &vol.catalog.nodes {
            let Some(rel) = carve::reliability(node) else { continue };
            let DataLoc::Runs(runs) = &node.data else { continue };
            let [run] = &runs[..] else { continue };
            out.push(Carve {
                v: v as u16,
                nom: node.name.clone(),
                position: run.offset,
                taille: node.size,
                fiabilite: reliability_code(rel).into(),
                illisible: node.flags & F_CARVE_UNREADABLE != 0,
            });
        }
    }
    out
}

/// Conteneurs dont les objets enfants ont été extraits : (volume, nœud,
/// niveau d'imbrication, objets enfants directs), du moins imbriqué au plus imbriqué.
fn expanded_containers(ev: &Evidence) -> Vec<(u16, u32, u32, usize)> {
    let mut out = Vec::new();
    for (v, vol) in ev.volumes.iter().enumerate() {
        let cat = &vol.catalog;
        let is_container = |id: u32| {
            cat.nodes.get(id as usize).is_some_and(|n| !n.is_dir) && cat.children(id).iter().any(|&c| cat.nodes.get(c as usize).is_some_and(|n| n.flags & F_EMBEDDED != 0))
        };
        for id in 1..cat.nodes.len() as u32 {
            if !is_container(id) {
                continue;
            }
            // Niveau : conteneurs extraits parmi les ancêtres.
            let (mut level, mut cur, mut steps) = (0u32, cat.nodes[id as usize].parent, 0);
            while cur != ROOT && (cur as usize) < cat.nodes.len() && steps < 1024 {
                level += is_container(cur) as u32;
                cur = cat.nodes[cur as usize].parent;
                steps += 1;
            }
            // Premier objet enfant : les numéros des nœuds suivent l'ordre des extractions.
            let first = cat.children(id).iter().copied().min().unwrap_or(u32::MAX);
            out.push((v as u16, id, level, cat.children(id).len(), first));
        }
    }
    // Dans l'ordre où les conteneurs ont été extraits, et non dans celui du
    // catalogue : au rechargement, réextraits dans cet ordre, leurs objets
    // enfants homonymes (deux conteneurs de même chemin et même référence)
    // retrouvent leur rang, et chaque résultat le sien.
    out.sort_by_key(|x| (x.2, x.0, x.4));
    out.into_iter().map(|(v, id, level, n, _)| (v, id, level, n)).collect()
}

/// Pour chaque fichier source, son extraction la plus récente : un fichier lu
/// deux fois ne l'est qu'une dans l'affaire. Les extractions vidées ainsi disparaissent.
/// Fichier de navigateur illisible : son élément, son emplacement affiché, la raison.
type Failure = (Key, String, String);

/// Une extraction, réduite aux fichiers dont elle est la plus récente.
type LatestNav<'a> = (&'a BrowserReport, Vec<&'a BrowserSource>, Vec<&'a Failure>);

fn latest_navigation(reports: &[Arc<BrowserReport>]) -> Vec<LatestNav<'_>> {
    let mut seen: HashSet<(Key, &str)> = HashSet::new();
    let mut out = Vec::new();
    for r in reports.iter().rev() {
        let sources: Vec<&BrowserSource> = r.sources.iter().filter(|x| seen.insert((x.key, x.path.as_str()))).collect();
        let failures: Vec<&Failure> = r.failures.iter().filter(|f| seen.insert((f.0, f.1.as_str()))).collect();
        if !sources.is_empty() || !failures.is_empty() {
            out.push((&**r, sources, failures));
        }
    }
    out.reverse();
    out
}

fn navigation_to(title: &str, sources: &[&BrowserSource], failures: &[&Failure], folders: &[crate::browserview::Folder], el: &mut Elements) -> Navigation {
    Navigation {
        titre: title.to_string(),
        sources: sources
            .iter()
            .filter_map(|x| {
                let a = &x.extract.artifact;
                Some(SourceNav {
                    e: el.of(x.key)?,
                    affiche: x.path.clone(),
                    navigateur: browser_code(a.browser).into(),
                    base: a.store.type_name().into(),
                    profil: a.profile.clone(),
                    provenance: if a.origin == browser::Origin::Usual { String::new() } else { a.origin.code().into() },
                    notes: x.extract.notes.clone(),
                    entrees: x.extract.entries.iter().map(nav_entry_to).collect(),
                })
            })
            .collect(),
        illisibles: failures.iter().filter_map(|f| Some(Illisible { e: el.of(f.0)?, affiche: f.1.clone(), raison: f.2.clone() })).collect(),
        dossiers: folders
            .iter()
            .filter_map(|f| {
                Some(DossierNav { e: el.of(f.key)?, affiche: f.path.clone(), navigateur: browser_code(f.browser).into(), fichiers: f.files, lus: f.read, habituel: f.usual })
            })
            .collect(),
    }
}

fn report_to(r: &os::Report, el: &mut Elements) -> Systeme {
    let mut of = |k: Option<Key>| k.and_then(|k| el.of(k));
    Systeme {
        installation: Installation { systeme: os_code(r.install.kind).into(), volumes: r.install.volumes.clone(), titre: r.install.title.clone() },
        titre: r.title.clone(),
        notes: r.notes.clone(),
        interrompue: r.cancelled,
        sections: r
            .sections
            .iter()
            .map(|s| SectionOs {
                groupe: group_code(s.group).into(),
                titre: s.title.clone(),
                apropos: s.about.clone(),
                faits: s.facts.iter().map(|f| Fait { cle: f.key.clone(), valeur: f.value.clone(), source: of(f.source) }).collect(),
                tableaux: s
                    .tables
                    .iter()
                    .map(|t| Tableau {
                        titre: t.title.clone(),
                        colonnes: t.columns.clone(),
                        lignes: t.rows.iter().map(|row| Ligne { c: row.cells.clone(), t: row.time, s: of(row.source), m: mark_code(row.mark).into(), l: row.local }).collect(),
                        ecartees: t.dropped,
                        volumineux: t.bulk,
                    })
                    .collect(),
                notes: s.notes.clone(),
                fichiers_lus: s.sources.iter().filter_map(|(k, shown)| Some(FichierLu { e: of(Some(*k))?, affiche: shown.clone() })).collect(),
            })
            .collect(),
    }
}

/// Une analyse par installation : la plus récente.
fn latest_reports(reports: &[Arc<os::Report>]) -> Vec<&Arc<os::Report>> {
    let mut out: Vec<&Arc<os::Report>> = Vec::new();
    for r in reports {
        match out.iter().position(|o| o.install.kind == r.install.kind && o.install.volumes == r.install.volumes) {
            Some(i) => out[i] = r,
            None => out.push(r),
        }
    }
    out
}

/// Construit le fichier d'affaire. `cancel` interrompt la construction.
pub fn build(s: &Snapshot, cancel: &AtomicBool) -> Option<Affaire> {
    let ev = &*s.ev;
    let mut el = Elements::new(ev);
    let mut a = Affaire {
        format: FORMAT,
        oexplore: crate::journal::version(),
        enregistree: crate::journal::now_iso(),
        procedure: s.numeros.procedure.clone(),
        numero_affaire: s.numeros.affaire.clone(),
        preuve: Preuve {
            chemin: ev.path.display().to_string(),
            nature: nature(ev).into(),
            format: ev.format.label().into(),
            taille: ev.source.len(),
            empreintes_stockees: ev.stored_hashes.iter().map(|h| (h.algorithm.clone(), h.hex.clone())).collect(),
            volumes: ev.volumes.iter().map(|v| VolumeSig { position: v.offset, taille: v.len, nom: v.place() }).collect(),
            identite: identite(ev),
        },
        traitements: s.runs.clone(),
        horodatage: Some(Horodatage { fuseau: s.fuseau.clone(), base: crate::dates::version_base().into() }),
        empreintes_image: s.image_hash.as_ref().map(hashes_to),
        controles_integrite: s.integrity.as_deref().unwrap_or_default().iter().map(check_to).collect(),
        carving: carved_files(ev),
        noms_balises: {
            let mut names: Vec<String> = s.tag_names.iter().filter_map(|n| crate::balises::clean(n)).collect();
            names.sort();
            names.dedup();
            names
        },
        ..Default::default()
    };
    // Ordre stable d'un enregistrement à l'autre : par volume, puis par nœud.
    let mut hashes: Vec<&(Key, Hashes)> = s.hashes.iter().collect();
    hashes.sort_by_key(|x| x.0);
    for (k, h) in hashes {
        if let Some(e) = el.of(*k) {
            a.empreintes.push(FileHash { e, md5: h.md5.clone(), sha1: h.sha1.clone(), sha256: h.sha256.clone(), manquants: h.missing });
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut idents: Vec<&(Key, Ident)> = s.idents.iter().collect();
    idents.sort_by_key(|x| x.0);
    for (k, i) in idents {
        if let Some(e) = el.of(*k) {
            a.signatures.push(ident_to(e, i));
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut entropy: Vec<&(Key, EntropyResult)> = s.entropy.iter().collect();
    entropy.sort_by_key(|x| x.0);
    for (k, r) in entropy {
        if let Some(e) = el.of(*k) {
            a.entropie.push(entropy_to(e, r));
        }
    }
    // Une ligne par élément et par balise ; un élément qui en porte plusieurs a
    // ses lignes à la suite, dans l'ordre du menu Balises.
    let mut tags: Vec<&(Key, Tag)> = s.tags.iter().filter(|t| !t.1.is_empty()).collect();
    tags.sort_by(|a, b| (a.0, &a.1.label).cmp(&(b.0, &b.1.label)));
    tags.dedup_by(|a, b| a.0 == b.0 && a.1.label == b.1.label);
    for (k, t) in tags {
        if let Some(e) = el.of(*k) {
            a.balises.push(Balise { e, balise: t.label.clone(), commentaire: String::new() });
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    for (v, id, niveau, enfants) in expanded_containers(ev) {
        if let Some(e) = el.of((v, id)) {
            a.objets_enfants.push(Expansion { e, niveau, enfants });
        }
    }
    for (r, sources, failures) in latest_navigation(&s.browser) {
        a.navigation_web.push(navigation_to(&r.title, &sources, &failures, &r.folders, &mut el));
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    for r in latest_reports(&s.os) {
        a.systemes.push(report_to(r, &mut el));
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut contenu: Vec<&(Key, crate::contenu::Couverture)> = s.contenu.iter().collect();
    contenu.sort_by_key(|x| x.0);
    for (k, c) in contenu {
        if let Some(e) = el.of(*k) {
            a.contenu.push(Couvert { e, etat: c.etat.code().into(), raison: c.etat.raison().to_string(), d: c.docs.clone() });
        }
    }
    // Résultats toujours en attente de leur élément : gardés tels quels.
    let p = &s.pending;
    let mut seen: HashMap<Element, u32> = HashMap::new();
    let mut keep = |e: u32, el: &mut Elements| p.elements.get(e as usize).map(|x| el.keep(x, &mut seen));
    for h in &p.empreintes {
        if let Some(e) = keep(h.e, &mut el) {
            a.empreintes.push(FileHash { e, ..h.clone() });
        }
    }
    for x in &p.signatures {
        if let Some(e) = keep(x.e, &mut el) {
            a.signatures.push(Signature { e, ..x.clone() });
        }
    }
    for x in &p.entropie {
        if let Some(e) = keep(x.e, &mut el) {
            a.entropie.push(Entropie { e, ..x.clone() });
        }
    }
    // Une balise en attente garde son libellé, pas un commentaire d'une affaire
    // d'avant (les balises n'en ont plus) ; un commentaire seul n'est pas gardé.
    for x in p.balises.iter().filter(|x| !x.balise.trim().is_empty()) {
        if let Some(e) = keep(x.e, &mut el) {
            a.balises.push(Balise { e, commentaire: String::new(), ..x.clone() });
        }
    }
    a.carving.extend(p.carving.iter().cloned());
    // Un conteneur en attente qui vient d'être extrait (enregistrement pendant un
    // rattachement) n'est cité qu'une fois : au rechargement, ses objets enfants
    // seraient greffés en double.
    let mut cited: HashSet<Element> = a.objets_enfants.iter().filter_map(|x| el.list.get(x.e as usize).cloned()).collect();
    for x in &p.objets_enfants {
        if p.elements.get(x.e as usize).is_some_and(|w| !cited.insert(w.clone())) {
            continue;
        }
        if let Some(e) = keep(x.e, &mut el) {
            a.objets_enfants.push(Expansion { e, ..x.clone() });
        }
    }
    for x in &p.systemes {
        let mut x = x.clone();
        x.remap(&mut |e| keep(e, &mut el));
        a.systemes.push(x);
    }
    for x in &p.navigation_web {
        let mut x = x.clone();
        x.remap(&mut |e| keep(e, &mut el));
        a.navigation_web.push(x);
    }
    for x in &p.contenu {
        if let Some(e) = keep(x.e, &mut el) {
            a.contenu.push(Couvert { e, ..x.clone() });
        }
    }
    a.elements = el.list;
    Some(a)
}

// ------------------------------------------------------------ rechargement

/// Résultats retrouvés dans la preuve, prêts à être appliqués.
#[derive(Default)]
pub struct Found {
    pub hashes: Vec<(Key, Hashes)>,
    /// Une ligne par élément et par balise : un élément peut y figurer plusieurs fois.
    pub tags: Vec<(Key, Tag)>,
    pub idents: Vec<(Key, Ident)>,
    pub entropy: Vec<(Key, EntropyResult)>,
    pub contenu: Vec<(Key, crate::contenu::Couverture)>,
}

impl Found {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.tags.is_empty() && self.idents.is_empty() && self.entropy.is_empty() && self.contenu.is_empty()
    }
}

/// Ce que donne une affaire une fois appliquée à la preuve rouverte.
#[derive(Default)]
pub struct Restored {
    /// La preuve n'est pas celle de l'affaire : rien n'a été appliqué.
    pub refused: Vec<String>,
    /// Différences qui n'empêchent pas le rechargement, mais à connaître.
    pub warnings: Vec<String>,
    /// Remarques sans gravité (archives au contenu chiffré rétablies sans leur contenu).
    pub notes: Vec<String>,
    /// La preuve avec les fichiers carvés et les objets enfants remis à leur place.
    pub ev: Option<Evidence>,
    pub carved: usize,
    /// Conteneurs réextraits, et objets enfants ajoutés.
    pub expanded: usize,
    pub children: usize,
    /// Entrées d'archive des conteneurs réextraits dont le CRC-32 reste à vérifier.
    pub unverified: Vec<container::Unverified>,
    /// Conteneurs réextraits, un par un.
    pub extracted: Vec<container::Extracted>,
    /// Anomalies de la réextraction, conteneur par conteneur (pour le bilan).
    pub problems: Vec<String>,
    /// Archives à la liste des fichiers chiffrée qu'aucun mot de passe connu
    /// n'ouvre, extraites à l'enregistrement : (volume, nœud). Leur extraction
    /// reste en attente, avec les résultats de leurs objets enfants.
    pub locked: Vec<(usize, u32)>,
    /// Archives réextraites au contenu chiffré qu'aucun mot de passe connu
    /// n'ouvre (noms, tailles et dates seulement) : (volume, nœud).
    pub sealed: Vec<(usize, u32)>,
    pub found: Found,
    pub os: Vec<os::Report>,
    pub navigation: Vec<BrowserReport>,
    /// Renvois des rapports (système, navigation web) vers un fichier non retrouvé.
    pub links_lost: usize,
    pub image_hash: Option<Hashes>,
    pub integrity: Option<Vec<Check>>,
    pub runs: Runs,
    /// Balises créées, posées ou non (au chargement seulement).
    pub tag_names: Vec<String>,
    /// Résultats dont l'élément n'est pas (encore) dans la preuve.
    pub pending: Items,
    /// Parmi eux, ceux d'un volume encore verrouillé.
    pub pending_locked: usize,
    /// Références incohérentes dans le fichier (numéro d'élément inexistant…).
    pub invalid: usize,
    /// Arrêté avant la fin : rien n'est à appliquer, et `pending` n'est pas
    /// rempli (l'appelant garde les résultats qu'il avait confiés).
    pub cancelled: bool,
    /// Dossier de l'index du contenu enregistré avec l'affaire (au chargement seulement).
    pub index_ref: Option<IndexRange>,
    /// L'index du contenu rouvert (segments vérifiés), ou pourquoi il ne l'a pas été.
    pub index: Option<Result<crate::contenu::Rouvert, String>>,
}

/// Extraction des objets enfants des conteneurs donnés, sans récursion : les
/// conteneurs imbriqués ont leur propre entrée, à leur niveau. Fournie par
/// l'application (elle sait ouvrir les courriels).
pub type Expander<'a> = &'a dyn Fn(&Evidence, &[(usize, u32)], &AtomicBool) -> container::Expanded;

/// Début d'une empreinte, pour un message.
fn short(hex: &str) -> &str {
    &hex[..hex.len().min(16)]
}

/// Contrôle que la preuve rouverte est celle de l'affaire. Retourne les
/// différences bloquantes, les avertissements, et pour chaque volume s'il est
/// à la place enregistrée (le carving en dépend).
fn identity(ev: &Evidence, p: &Preuve) -> (Vec<String>, Vec<String>, Vec<bool>) {
    let (mut refused, mut warnings) = (Vec::new(), Vec::new());
    let size = ev.source.len();
    if p.taille != size {
        let text = trf!("taille {} ({} octets) au lieu de {} ({} octets) à l'enregistrement de l'affaire", "size {} ({} bytes) instead of {} ({} bytes) when the case was saved", fmt_size(size), size, fmt_size(p.taille), p.taille);
        // Un dossier en mode logique change avec ses fichiers : différence signalée, pas bloquante.
        if ev.is_logical() {
            warnings.push(text);
        } else {
            refused.push(text);
        }
    }
    for (algo, hex) in &p.empreintes_stockees {
        if let Some(h) = ev.stored_hashes.iter().find(|h| h.algorithm.eq_ignore_ascii_case(algo)) {
            if !h.hex.eq_ignore_ascii_case(hex) {
                refused.push(trf!("empreinte {algo} stockée dans la preuve {} au lieu de {hex}", "{algo} hash stored in the evidence {} instead of {hex}", h.hex));
            }
        }
    }
    let mut placed = vec![p.volumes.is_empty(); ev.volumes.len()];
    if !p.volumes.is_empty() {
        for (i, vol) in ev.volumes.iter().enumerate() {
            placed[i] = p.volumes.get(i).is_some_and(|s| s.position == vol.offset && s.taille == vol.len);
        }
        if p.volumes.len() < ev.volumes.len() && placed[..p.volumes.len()].iter().all(|ok| *ok) {
            // Affaire d'une version qui montrait moins de zones : ce qu'elle connaît est à sa place.
            warnings.push(trf!(
                "{} volume(s) ou zone(s) de plus que dans l'affaire enregistrée (espace non partitionné ou après un système de fichiers, qu'une version antérieure ne montrait pas) : à examiner ; les résultats de l'affaire gardent leur place", "{} volume(s) or area(s) more than in the saved case (unpartitioned space or space after a file system, which an earlier version did not show): to be examined; the results of the case keep their place",
                ev.volumes.len() - p.volumes.len()
            ));
        } else if p.volumes.len() != ev.volumes.len() || placed.iter().any(|ok| !ok) {
            warnings.push(trf!(
                "volumes différents de ceux de l'affaire ({} lu(s) aujourd'hui, {} à l'enregistrement) : seuls les volumes à la même place reçoivent leurs fichiers carvés ; les autres résultats ne sont rattachés qu'à des éléments de même chemin et de même référence", "volumes different from those of the case ({} read today, {} at save time): only volumes in the same place receive their carved files; the other results are only attached to items with the same path and the same reference",
                ev.volumes.len(),
                p.volumes.len()
            ));
        }
    }
    // Empreintes d'identité : même début de disque et de volumes, mêmes numéros de série.
    if p.identite.is_empty() {
        if !ev.is_logical() {
            warnings.push(
                tr!("affaire enregistrée sans empreinte d'identité (version antérieure) : la preuve n'est reconnue qu'à sa taille, à ses empreintes stockées et à ses volumes", "case saved without an identity hash (earlier version): the evidence is only recognized by its size, its stored hashes and its volumes")
                    .into(),
            );
        }
    } else {
        let now = identite(ev);
        // Un contenu qui a changé, et un support qui n'est pas le même.
        let (mut contenu, mut series) = (Vec::new(), Vec::new());
        for saved in &p.identite {
            let Some(cur) = now.iter().find(|c| c.objet == saved.objet) else { continue };
            // Un volume qui n'est plus à sa place est déjà signalé ; ses empreintes ne se comparent pas.
            let rank = saved.objet.strip_prefix("volume ").and_then(|n| n.parse::<usize>().ok()).and_then(|n| n.checked_sub(1));
            if rank.is_some_and(|i| !placed.get(i).copied().unwrap_or(false)) {
                continue;
            }
            if !saved.debut.is_empty() && !cur.debut.is_empty() && saved.debut != cur.debut {
                contenu.push(trf!("début du {} différent (SHA-256 du premier Mio {} au lieu de {})", "start of {} different (SHA-256 of the first MiB {} instead of {})", saved.objet, short(&cur.debut), short(&saved.debut)));
            }
            // Le numéro lui-même, sans la glose entre parenthèses (écrite dans la
            // langue de l'interface du moment) : une affaire rouverte dans l'autre
            // langue n'y voit pas de différence.
            let noyau = |s: &str| s.split(" (").next().unwrap_or("").trim().to_string();
            if !saved.serie.is_empty() && !cur.serie.is_empty() && noyau(&saved.serie) != noyau(&cur.serie) {
                let objet = match saved.objet.as_str() {
                    "disque" => tr!("disque", "disk").to_string(),
                    "matériel" => tr!("matériel", "hardware").to_string(),
                    o => o.to_string(),
                };
                let text = trf!("numéro de série du {} : {} au lieu de {}", "serial number of {}: {} instead of {}", objet, cur.serie, saved.serie);
                if saved.objet == "matériel" {
                    // Celui d'un boîtier ou d'un adaptateur USB, parfois : le même disque
                    // branché autrement en change. Signalé ; les identifiants écrits sur le
                    // disque lui-même, eux, ne changent pas d'un branchement à l'autre.
                    warnings.push(trf!("{text} : autre support, ou même support branché par un autre boîtier ou adaptateur", "{text}: another medium, or the same medium connected through another enclosure or adapter"));
                } else {
                    series.push(text);
                }
            }
        }
        let live = ev.is_live();
        let sep = tr!(" ; ", "; ");
        // Un support lu en direct vit : son début (superbloc, compteurs) change ;
        // signalé, pas bloquant. Son numéro de série, lui, ne change pas : c'est un autre support.
        if live && !contenu.is_empty() {
            warnings.push(trf!("contenu différent de celui de l'affaire : {}", "content different from that of the case: {}", contenu.join(sep)));
            contenu.clear();
        }
        contenu.append(&mut series);
        if !contenu.is_empty() {
            refused.push(if live {
                trf!("autre support que celui de l'affaire : {}", "medium different from that of the case: {}", contenu.join(sep))
            } else {
                trf!("contenu différent de celui de l'affaire : {}", "content different from that of the case: {}", contenu.join(sep))
            });
        }
    }
    if ev.is_live() {
        warnings.push(tr!("support lu en direct : son contenu a pu changer depuis l'enregistrement de l'affaire ; les résultats rechargés sont ceux de ce moment-là", "medium read directly: its content may have changed since the case was saved; the reloaded results are those of that time").into());
    }
    (refused, warnings, placed)
}

/// Remet les fichiers carvés à leur place, volume par volume. Ceux d'un
/// volume encore verrouillé sont rendus pour attendre son déverrouillage.
fn graft_carved(ev: &Evidence, carved: Vec<Carve>, placed: &[bool], warnings: &mut Vec<String>) -> (Option<Evidence>, usize, Vec<Carve>) {
    let mut by_volume: Vec<(u16, Vec<Carve>)> = Vec::new();
    for c in carved {
        match by_volume.iter_mut().find(|x| x.0 == c.v) {
            Some(x) => x.1.push(c),
            None => by_volume.push((c.v, vec![c])),
        }
    }
    let mut current: Option<Evidence> = None;
    let (mut done, mut waiting) = (0usize, Vec::new());
    for (v, list) in by_volume {
        let base = current.as_ref().unwrap_or(ev);
        let Some(vol) = base.volumes.get(v as usize) else {
            warnings.push(trf!("{} fichier(s) carvé(s) d'un volume {} absent de la preuve : non rétablis", "{} carved file(s) from a volume {} absent from the evidence: not restored", list.len(), v as usize + 1));
            continue;
        };
        if !placed.get(v as usize).copied().unwrap_or(false) {
            warnings.push(trf!("{} : volume à une autre place qu'à l'enregistrement, ses {} fichier(s) carvé(s) ne sont pas rétablis (relancez le carving)", "{}: volume at a different place than at save time, its {} carved file(s) are not restored (run carving again)", vol.place(), list.len()));
            continue;
        }
        if vol.is_locked() {
            waiting.extend(list);
            continue;
        }
        if matches!(vol.fs, FsKind::Logical | FsKind::Aff4Logical) {
            warnings.push(trf!("{} : pas de support brut, {} fichier(s) carvé(s) ignoré(s)", "{}: no raw medium, {} carved file(s) ignored", vol.place(), list.len()));
            continue;
        }
        let end = vol.len.min(vol.source.len());
        let mut nodes = Vec::with_capacity(list.len());
        let mut bad = 0usize;
        for c in list {
            let rel = reliability_from(&c.fiabilite);
            let inside = c.position.checked_add(c.taille).is_some_and(|e| e <= end);
            let name_ok = !c.nom.is_empty() && c.nom.len() <= 255 && !c.nom.contains(['/', '\\', '\0']);
            let (Some(rel), true, true, true) = (rel, inside, name_ok, c.taille > 0) else {
                bad += 1;
                continue;
            };
            let mut node = Node::dir(ROOT, c.nom, Status::Carved);
            node.is_dir = false;
            node.size = c.taille;
            node.flags = match rel {
                Reliability::Verified => F_CARVE_VERIFIED,
                Reliability::Consistent => 0,
                Reliability::Estimated => F_CARVE_ESTIMATED,
                Reliability::Partial => F_CARVE_PARTIAL,
            } | if c.illisible { F_CARVE_UNREADABLE } else { 0 };
            node.data = DataLoc::Runs(Arc::from(vec![Extent { offset: c.position, len: c.taille, sparse: false }]));
            nodes.push(node);
        }
        if bad > 0 {
            warnings.push(trf!("{} : {bad} fichier(s) carvé(s) incohérent(s) dans l'affaire (hors du volume, nom ou fiabilité invalide), ignoré(s)", "{}: {bad} inconsistent carved file(s) in the case (outside the volume, invalid name or reliability), ignored", vol.place()));
        }
        if nodes.is_empty() {
            continue;
        }
        done += nodes.len();
        let next = carve::with_carved(base, v as usize, nodes);
        current = Some(next);
    }
    (current, done, waiting)
}

/// Résultats mis en attente : leurs éléments recopiés dans une table à part.
struct Pend<'a> {
    src: &'a [Element],
    map: HashMap<u32, u32>,
    items: Items,
}

impl<'a> Pend<'a> {
    fn new(src: &'a [Element]) -> Pend<'a> {
        Pend { src, map: HashMap::new(), items: Items::default() }
    }

    /// Numéro de l'élément dans la table des résultats en attente ; `None` s'il n'existe pas.
    fn keep(&mut self, e: u32) -> Option<u32> {
        let el = self.src.get(e as usize)?;
        let list = &mut self.items.elements;
        Some(*self.map.entry(e).or_insert_with(|| {
            list.push(el.clone());
            (list.len() - 1) as u32
        }))
    }
}

/// Répartit les résultats élément par élément : retrouvés d'un côté, en attente de l'autre.
fn split(items: &mut Items, keys: &[Option<Key>], found: &mut Found, pend: &mut Pend, invalid: &mut usize) {
    macro_rules! dispatch {
        ($list:ident, $found:expr, $conv:expr) => {
            for x in std::mem::take(&mut items.$list) {
                match keys.get(x.e as usize) {
                    Some(Some(k)) => match $conv(&x) {
                        Some(v) => $found.push((*k, v)),
                        None => *invalid += 1,
                    },
                    Some(None) => match pend.keep(x.e) {
                        Some(e) => pend.items.$list.push({
                            let mut x = x;
                            x.e = e;
                            x
                        }),
                        None => *invalid += 1,
                    },
                    None => *invalid += 1,
                }
            }
        };
    }
    dispatch!(empreintes, found.hashes, |h: &FileHash| Some(Hashes { md5: h.md5.clone(), sha1: h.sha1.clone(), sha256: h.sha256.clone(), missing: h.manquants }));
    dispatch!(signatures, found.idents, |s: &Signature| Some(ident_from(s)));
    dispatch!(entropie, found.entropy, entropy_from);
    dispatch!(balises, found.tags, |b: &Balise| Some(Tag { label: b.balise.clone() }).filter(|t| !t.is_empty()));
    dispatch!(contenu, found.contenu, |c: &Couvert| oexplore_engine::texte::Etat::depuis(&c.etat, &c.raison).map(|etat| crate::contenu::Couverture { etat, docs: c.d.clone() }));
}

fn report_from(s: Systeme, keys: &[Option<Key>], lost: &mut usize) -> Option<os::Report> {
    let kind = os_from(&s.installation.systeme)?;
    let key = |e: Option<u32>, lost: &mut usize| -> Option<Key> {
        let e = e?;
        let k = keys.get(e as usize).copied().flatten();
        if k.is_none() {
            *lost += 1;
        }
        k
    };
    let mut sections = Vec::with_capacity(s.sections.len());
    for x in s.sections {
        let mut sec = os::Section::new(group_from(&x.groupe), x.titre, x.apropos);
        sec.facts = x.faits.into_iter().map(|f| os::Fact { key: f.cle, value: f.valeur, source: key(f.source, lost) }).collect();
        sec.tables = x
            .tableaux
            .into_iter()
            .map(|t| os::Table {
                title: t.titre,
                columns: t.colonnes,
                rows: t.lignes.into_iter().map(|l| os::Row { cells: l.c, time: l.t, source: key(l.s, lost), mark: mark_from(&l.m), local: l.l }).collect(),
                dropped: t.ecartees,
                bulk: t.volumineux,
            })
            .collect();
        sec.notes = x.notes;
        sec.sources = x.fichiers_lus.into_iter().filter_map(|f| Some((key(Some(f.e), lost)?, f.affiche))).collect();
        sections.push(sec);
    }
    Some(os::Report {
        install: os::Install { kind, volumes: s.installation.volumes, title: s.installation.titre },
        title: s.titre,
        sections,
        notes: s.notes,
        cancelled: s.interrompue,
    })
}

/// Un fichier source non retrouvé garde son emplacement affiché ; son lien
/// mène à la racine de son volume, que la vue ne propose pas d'ouvrir.
fn navigation_from(n: Navigation, keys: &[Option<Key>], elements: &[Element], lost: &mut usize, invalid: &mut usize) -> BrowserReport {
    let mut key = |e: u32| -> Key {
        match keys.get(e as usize).copied().flatten() {
            Some(k) => k,
            None => {
                *lost += 1;
                (elements.get(e as usize).map_or(0, |x| x.v), ROOT)
            }
        }
    };
    let mut sources = Vec::with_capacity(n.sources.len());
    for x in n.sources {
        let Some(store) = browser::Store::ALL.into_iter().find(|s| s.type_name() == x.base) else {
            *invalid += 1;
            continue;
        };
        let k = key(x.e);
        let mut notes = x.notes;
        if k.1 == ROOT {
            notes.push(tr!("Fichier source non retrouvé dans la preuve rouverte : ses éléments sont ceux de l'affaire, sans lien vers lui.", "Source file not found in the reopened evidence: its items are those of the case, without a link to it.").into());
        }
        let total = x.entrees.len();
        let entries: Vec<browser::Entry> = x.entrees.into_iter().filter_map(nav_entry_from).collect();
        *invalid += total - entries.len();
        sources.push(BrowserSource {
            key: k,
            path: x.affiche,
            extract: browser::Extract {
                artifact: browser::Artifact { browser: browser_from(&x.navigateur), store, profile: x.profil, origin: browser::Origin::from_code(&x.provenance) },
                entries,
                notes,
            },
        });
    }
    let failures = n.illisibles.into_iter().map(|f| (key(f.e), f.affiche, f.raison)).collect();
    // Un dossier non retrouvé n'est plus utile : il ne servait qu'à l'ouvrir.
    let folders = n
        .dossiers
        .into_iter()
        .filter_map(|d| {
            let k = keys.get(d.e as usize).copied().flatten()?;
            Some(crate::browserview::Folder { key: k, path: d.affiche, browser: browser_from(&d.navigateur), files: d.fichiers, read: d.lus, usual: d.habituel })
        })
        .collect();
    BrowserReport { title: n.titre, sources, failures, folders }
}

/// Nombre de résultats en attente qui appartiennent à un volume verrouillé.
fn locked_entries(ev: &Evidence, p: &Items) -> usize {
    let locked = |v: u16| ev.volumes.get(v as usize).is_some_and(|vol| vol.is_locked());
    let el = |e: u32| p.elements.get(e as usize).is_some_and(|x| locked(x.v));
    p.empreintes.iter().filter(|x| el(x.e)).count()
        + p.signatures.iter().filter(|x| el(x.e)).count()
        + p.entropie.iter().filter(|x| el(x.e)).count()
        + p.balises.iter().filter(|x| el(x.e)).count()
        + p.carving.iter().filter(|c| locked(c.v)).count()
        + p.objets_enfants.iter().filter(|x| el(x.e)).count()
        + p.systemes.iter().filter(|x| x.elements().into_iter().any(el)).count()
        + p.navigation_web.iter().filter(|x| x.elements().into_iter().any(el)).count()
        + p.contenu.iter().filter(|x| el(x.e)).count()
}

/// Applique des résultats à la preuve : fichiers carvés, puis conteneurs
/// réextraits niveau par niveau, puis résultats rattachés à leurs éléments.
fn apply(ev: &Evidence, mut items: Items, placed: &[bool], expander: Expander, cancel: &AtomicBool, step: &dyn Fn(&str)) -> Restored {
    let mut r = Restored::default();
    step(tr!("Fichiers carvés", "Carved files"));
    let (mut current, carved, waiting) = graft_carved(ev, std::mem::take(&mut items.carving), placed, &mut r.warnings);
    r.carved = carved;
    let elements = std::mem::take(&mut items.elements);
    let mut pend = Pend::new(&elements);
    pend.items.carving = waiting;

    // Objets enfants : du moins imbriqué au plus imbriqué, chaque niveau
    // n'existant qu'une fois le précédent extrait.
    let expansions = std::mem::take(&mut items.objets_enfants);
    let mut levels: Vec<u32> = expansions.iter().map(|x| x.niveau).collect();
    levels.sort_unstable();
    levels.dedup();
    let (mut mismatch, mut problems, mut sealed_places, mut locked_places) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for level in levels {
        if cancel.load(Ordering::Relaxed) {
            r.cancelled = true;
            return r;
        }
        step(&trf!("Objets enfants, niveau {}", "Child objects, level {}", level + 1));
        let list: Vec<&Expansion> = expansions.iter().filter(|x| x.niveau == level).collect();
        let base = current.as_ref().unwrap_or(ev);
        let wanted: Vec<Element> = list.iter().map(|x| elements.get(x.e as usize).cloned().unwrap_or_default()).collect();
        let keys = locate_all(base, &wanted);
        let mut targets = Vec::new();
        // Un conteneur cité deux fois (affaire enregistrée pendant un rattachement)
        // n'est extrait qu'une fois : ses objets enfants seraient greffés en double.
        let mut seen: HashSet<Key> = HashSet::new();
        for (x, k) in list.iter().zip(&keys) {
            match k {
                Some(k) if !seen.insert(*k) => {}
                // Déjà extrait (par l'examinateur entre-temps) : rien à refaire.
                Some(k) if !base.volumes[k.0 as usize].catalog.children(k.1).is_empty() => {}
                Some(k) => targets.push((k.0 as usize, k.1)),
                None => match pend.keep(x.e) {
                    Some(e) => pend.items.objets_enfants.push(Expansion { e, ..(*x).clone() }),
                    None => r.invalid += 1,
                },
            }
        }
        let mut locked: HashSet<(usize, u32)> = HashSet::new();
        if !targets.is_empty() {
            let out = expander(base, &targets, cancel);
            r.expanded += out.report.containers;
            r.children += out.report.children;
            r.unverified.extend(out.report.unverified);
            r.extracted.extend(out.report.extracted);
            locked.extend(out.report.locked.iter().copied());
            r.locked.extend(out.report.locked);
            r.sealed.extend(out.report.sealed);
            for p in out.report.problems {
                // Archives chiffrées : dites à part, ce ne sont pas des anomalies du chargement.
                // « <emplacement> : <message> » : l'emplacement seul.
                let place = |marker: &str| p.find(&format!(" : {marker}")).or_else(|| p.find(&format!(": {marker}"))).map(|i| p[..i].to_string());
                if let Some(at) = place(container::locked()) {
                    locked_places.push(at);
                } else if let Some(at) = place(container::sealed()) {
                    sealed_places.push(at);
                } else {
                    problems.push(p.clone());
                }
                r.problems.push(p);
            }
            if out.report.interrupted && cancel.load(Ordering::Relaxed) {
                r.cancelled = true;
                return r;
            }
            if let Some(next) = out.ev {
                current = Some(next);
            }
        }
        // Les mêmes objets qu'à l'enregistrement ?
        let now = current.as_ref().unwrap_or(ev);
        let mut checked: HashSet<Key> = HashSet::new();
        for (x, k) in list.iter().zip(&keys) {
            let Some(k) = k else { continue };
            if !checked.insert(*k) {
                continue;
            }
            // Archive à la liste chiffrée, sans mot de passe connu : son extraction
            // attend qu'il soit donné, avec les résultats de ses objets enfants.
            if locked.contains(&(k.0 as usize, k.1)) {
                match pend.keep(x.e) {
                    Some(e) => pend.items.objets_enfants.push(Expansion { e, ..(*x).clone() }),
                    None => r.invalid += 1,
                }
                continue;
            }
            let vol = &now.volumes[k.0 as usize];
            let n = vol.catalog.children(k.1).len();
            if n != x.enfants {
                mismatch.push(trf!("{}{} : {n} au lieu de {}", "{}{}: {n} instead of {}", vol.short_place(), vol.catalog.path(k.1), x.enfants));
            }
        }
    }
    if !locked_places.is_empty() {
        r.warnings.push(trf!(
            "{} archive(s) à la liste des fichiers chiffrée, extraite(s) à l'enregistrement, ne se rouvre(nt) pas sans mot de passe ({}{}) : \
             leurs objets enfants, et les résultats de l'affaire qui s'y rapportent, restent en attente ; donnez le mot de passe \
             (Traitements > Mots de passe des archives…), ils seront rattachés aussitôt", "{} archive(s) with an encrypted file list, extracted at save time, do not reopen without a password ({}{}): their child objects, and the case results relating to them, remain pending; give the password (Processing > Archive passwords…), they will be attached at once",
            locked_places.len(),
            locked_places.iter().take(5).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; ")),
            if locked_places.len() > 5 { " …" } else { "" }
        ));
    }
    if !sealed_places.is_empty() {
        r.notes.push(trf!(
            "{} archive(s) au contenu chiffré qu'aucun mot de passe connu n'ouvre ({}{}) : objets enfants rétablis (noms, tailles, dates) avec leurs résultats ; \
             leur contenu se lira dès que le mot de passe sera donné (Traitements > Mots de passe des archives…)", "{} archive(s) with encrypted content that no known password opens ({}{}): child objects restored (names, sizes, dates) with their results; their content will be readable as soon as the password is given (Processing > Archive passwords…)",
            sealed_places.len(),
            sealed_places.iter().take(5).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; ")),
            if sealed_places.len() > 5 { " …" } else { "" }
        ));
    }
    if !mismatch.is_empty() {
        r.warnings.push(trf!(
            "{} conteneur(s) réextrait(s) sans le même nombre d'objets enfants qu'à l'enregistrement (preuve ou version d'OExplore différente ?) : {}{}", "{} container(s) re-extracted without the same number of child objects as at save time (different evidence or OExplore version?): {}{}",
            mismatch.len(),
            mismatch.iter().take(10).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; ")),
            if mismatch.len() > 10 { " …" } else { "" }
        ));
    }
    if !problems.is_empty() {
        r.warnings.push(trf!(
            "réextraction des objets enfants : {} anomalie(s) : {}{}", "re-extraction of child objects: {} anomaly(ies): {}{}",
            problems.len(),
            problems.iter().take(10).cloned().collect::<Vec<_>>().join(tr!(" ; ", "; ")),
            if problems.len() > 10 { " …" } else { "" }
        ));
    }
    if cancel.load(Ordering::Relaxed) {
        r.cancelled = true;
        return r;
    }

    step(tr!("Rattachement des résultats", "Attaching the results"));
    let now = current.as_ref().unwrap_or(ev);
    let keys = locate_all(now, &elements);
    let mut found = Found::default();
    split(&mut items, &keys, &mut found, &mut pend, &mut r.invalid);
    r.found = found;
    // Un rapport dont un fichier est sur un volume encore verrouillé attend son
    // déverrouillage ; sinon il revient, un renvoi non retrouvé perdant son lien.
    let waits = |e: u32| keys.get(e as usize).is_some_and(|k| k.is_none()) && elements.get(e as usize).is_some_and(|x| now.volumes.get(x.v as usize).is_some_and(|v| v.is_locked()));
    for mut s in std::mem::take(&mut items.systemes) {
        if s.elements().into_iter().any(waits) {
            s.remap(&mut |e| pend.keep(e));
            pend.items.systemes.push(s);
        } else {
            match report_from(s, &keys, &mut r.links_lost) {
                Some(rep) => r.os.push(rep),
                None => r.invalid += 1,
            }
        }
    }
    for mut n in std::mem::take(&mut items.navigation_web) {
        if n.elements().into_iter().any(waits) {
            n.remap(&mut |e| pend.keep(e));
            pend.items.navigation_web.push(n);
        } else {
            r.navigation.push(navigation_from(n, &keys, &elements, &mut r.links_lost, &mut r.invalid));
        }
    }
    r.pending_locked = locked_entries(now, &pend.items);
    r.pending = pend.items;
    r.ev = current;
    r
}

/// Applique une affaire à la preuve qui vient d'être rouverte.
pub fn restore(ev: &Evidence, a: Affaire, cancel: &AtomicBool, expander: Expander, step: &dyn Fn(&str)) -> Restored {
    let (refused, warnings, placed) = identity(ev, &a.preuve);
    if !refused.is_empty() {
        return Restored { refused, warnings, ..Default::default() };
    }
    let items = Items {
        elements: a.elements,
        empreintes: a.empreintes,
        signatures: a.signatures,
        entropie: a.entropie,
        balises: a.balises,
        carving: a.carving,
        objets_enfants: a.objets_enfants,
        systemes: a.systemes,
        navigation_web: a.navigation_web,
        contenu: a.contenu,
    };
    let mut r = apply(ev, items, &placed, expander, cancel, step);
    r.index_ref = a.contenu_indexe;
    r.warnings.splice(0..0, warnings);
    r.image_hash = a.empreintes_image.as_ref().map(hashes_from);
    r.integrity = (!a.controles_integrite.is_empty()).then(|| a.controles_integrite.into_iter().map(check_from).collect());
    r.runs = a.traitements;
    r.tag_names = a.noms_balises;
    r
}

/// Nouvel essai pour les résultats en attente, après un changement de la
/// preuve (objets enfants extraits, volume déverrouillé, carving).
pub fn retry(ev: &Evidence, items: Items, cancel: &AtomicBool, expander: Expander, step: &dyn Fn(&str)) -> Restored {
    let placed = vec![true; ev.volumes.len()];
    apply(ev, items, &placed, expander, cancel, step)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use oexplore_engine::catalog::Volume;

    #[test]
    fn ancienne_affaire_relue_sans_point_du_journal() {
        // Une affaire d'avant la seizième passe cite le journal d'audit enregistré : le champ est ignoré.
        let a = Affaire { format: FORMAT, oexplore: "0.2.0".into(), enregistree: "2026-11-26T10:00:00,000Z".into(), examinateur: "A. Martin".into(), ..Default::default() };
        let mut v = serde_json::to_value(&a).unwrap();
        assert!(v.get("journal").is_none(), "le journal n'est plus cité");
        v["journal"] = serde_json::json!({"fichier": "D:/journaux/oexplore_journal.jsonl", "ligne": 12, "sceau": "ab".repeat(32)});
        let back = parse(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!((back.examinateur.as_str(), back.oexplore.as_str()), ("A. Martin", "0.2.0"));
        assert!(!serde_json::to_string(&back).unwrap().contains("oexplore_journal"));
    }

    /// Une affaire enregistrée sous l'ancien nom du logiciel (clé « vestige ») se
    /// relit ; une affaire enregistrée maintenant porte la clé « oexplore ».
    #[test]
    fn affaire_d_avant_le_changement_de_nom() {
        let a = Affaire { format: FORMAT, oexplore: "0.2.0".into(), enregistree: "2026-11-26T10:00:00,000Z".into(), ..Default::default() };
        let mut v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["oexplore"], "0.2.0");
        let version = v.as_object_mut().unwrap().remove("oexplore").unwrap();
        v["vestige"] = version;
        let back = parse(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(back.oexplore, "0.2.0");
    }

    /// Réextraction comme l'application la fait, sans les courriels.
    fn expander(ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool) -> container::Expanded {
        let opts = container::Options { recursive: false, documents: true, ..Default::default() };
        container::expand(ev, targets, &opts, &|_, _, _, _| None, cancel, &|_, _, _| {}, &|_, _| {})
    }

    fn node(parent: u32, name: &str, fs_ref: u64, dir: bool) -> Node {
        let mut n = Node::dir(parent, name, Status::Allocated);
        n.is_dir = dir;
        n.fs_ref = fs_ref;
        n
    }

    fn catalog() -> Catalog {
        let mut c = Catalog::new();
        let docs = c.add(node(ROOT, "Documents", 5, true)); // 1
        c.add(node(docs, "a.txt", 10, false)); // 2
        c.add(node(docs, "a.txt", 10, false)); // 3 : homonyme de même référence (jeu d'index)
        c.add(node(docs, "a.txt", 11, false)); // 4 : même chemin, autre référence
        c.add(node(ROOT, "x/y", 12, false)); // 5 : nom qui contient « / »
        let x = c.add(node(ROOT, "x", 13, true)); // 6
        c.add(node(x, "y", 14, false)); // 7 : même chemin écrit que 5
        c.finish();
        c
    }

    #[test]
    fn index_des_chemins() {
        let c = catalog();
        let idx = PathIndex::build(&c);
        assert_eq!(idx.find(&c, "/Documents/a.txt", 10, 0), Some(2));
        assert_eq!(idx.find(&c, "/Documents/a.txt", 10, 1), Some(3));
        assert_eq!(idx.find(&c, "/Documents/a.txt", 10, 2), None);
        assert_eq!(idx.find(&c, "/Documents/a.txt", 11, 0), Some(4));
        assert_eq!(idx.ordinal(&c, 3, "/Documents/a.txt"), 1);
        assert_eq!(idx.find(&c, "/x/y", 12, 0), Some(5));
        assert_eq!(idx.find(&c, "/x/y", 14, 0), Some(7));
        assert_eq!(idx.find(&c, "/", 0, 0), Some(ROOT));
        assert_eq!(idx.find(&c, "/absent", 0, 0), None);
        // Sans index des enfants : même résultat, chemin par chemin.
        let mut raw = catalog();
        raw.children.clear();
        let idx = PathIndex::build(&raw);
        assert_eq!(idx.find(&raw, "/Documents/a.txt", 10, 1), Some(3));
    }

    #[test]
    fn signatures_et_codes_aller_retour() {
        for t in sig::TYPES {
            let i = Ident { ftype: Some(t), category: t.category, by_content: true, mismatch: true, encrypted_hint: false };
            let back = ident_from(&ident_to(0, &i));
            assert!(back.ftype.is_some_and(|b| std::ptr::eq(b, t)), "type {}", t.name);
            assert_eq!(back.category, t.category);
            assert!(back.by_content && back.mismatch && !back.encrypted_hint);
        }
        for c in Category::ALL {
            assert_eq!(category_from(category_code(c)), c);
        }
        for v in VERDICTS {
            assert_eq!(verdict_from(verdict_code(v)), Some(v));
        }
        for g in os::Group::ALL {
            assert_eq!(group_from(group_code(g)), g);
        }
        for m in [os::Mark::None, os::Mark::Deleted, os::Mark::Notable] {
            assert_eq!(mark_from(mark_code(m)), m);
        }
        for r in Reliability::ALL {
            assert_eq!(reliability_from(reliability_code(r)), Some(r));
        }
    }

    #[test]
    fn mise_en_forme_une_entree_par_ligne() {
        let a = Affaire {
            format: FORMAT,
            elements: vec![Element { v: 0, chemin: "/a\n\"b\"".into(), fs_ref: 3, n: 0 }, Element { v: 1, chemin: "/c".into(), fs_ref: 4, n: 2 }],
            systemes: vec![Systeme {
                sections: vec![SectionOs { tableaux: vec![Tableau { colonnes: vec!["x".into(), "y".into()], lignes: vec![Ligne { c: vec!["1".into(), "2".into()], ..Default::default() }], ..Default::default() }], ..Default::default() }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut out = Vec::new();
        write(&a, &mut out).unwrap();
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.contains("\n  {\"v\":0,"), "{text}");
        assert!(text.contains("\"colonnes\":[\"x\",\"y\"]"), "{text}");
        assert!(text.contains("\n        {\"c\":[\"1\",\"2\"]}"), "{text}");
        let back = parse(&out).unwrap();
        assert_eq!(back.elements, a.elements);
        assert_eq!(back.systemes[0].sections[0].tableaux[0].lignes[0].c, vec!["1", "2"]);
    }

    #[test]
    fn ancien_dossier_d_examen() {
        let old = r#"{"format":1,"vestige":"0.2.0","saved":"2026-11-22T10:00:00,000Z","examiner":"E","case_number":"42",
            "evidence":"/preuves/disque.E01","evidence_size":1024,"logical":false,"stored_hashes":[["MD5","00"]],
            "image_hashes":["m","s1","s2"],
            "items":[{"volume":0,"path":"/a.txt","fs_ref":7,"tag":{"label":"vu","comment":"c"},"md5":"1","sha1":"2","sha256":"3","missing":0},
                     {"volume":0,"path":"/b.txt","fs_ref":8,"tag":null,"md5":"","sha1":"","sha256":""}]}"#;
        let a = parse(old.as_bytes()).unwrap();
        assert_eq!(a.preuve.chemin, "/preuves/disque.E01");
        assert_eq!(a.elements.len(), 2);
        assert_eq!(a.empreintes.len(), 1);
        assert_eq!(a.balises.len(), 1);
        // Examinateur, dossier et commentaire relus, pour être dits au chargement (ils ne sont plus repris).
        assert_eq!((a.examinateur.as_str(), a.dossier.as_str(), a.balises[0].commentaire.as_str()), ("E", "42", "c"));
        assert_eq!(a.empreintes_image.as_ref().map(|h| h.sha256.as_str()), Some("s2"));
        assert!(parse(br#"{"format":99}"#).unwrap_err().contains("plus récente"));
    }

    /// Preuve en mémoire : un volume brut de 1 Mio, avec le catalogue d'essai.
    fn evidence() -> Evidence {
        let data: Vec<u8> = (0..1u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        evidence_with(data, catalog())
    }

    /// Preuve en mémoire : un volume brut fait de `data`, avec ce catalogue.
    /// Point 15 de la revue du 27 décembre : un autre support, lu en direct, n'est
    /// plus accepté sous un simple avertissement. Le contenu d'un même support peut
    /// changer ; ses numéros de série, non. Celui du matériel est seulement signalé.
    #[test]
    fn autre_support_lu_en_direct_refuse() {
        let support = |serie: &str, disque: u32, materiel: &str, octet: u8| {
            let mut data = vec![octet; 8192];
            data[440..444].copy_from_slice(&disque.to_le_bytes());
            data[510..512].copy_from_slice(&[0x55, 0xAA]);
            let mut ev = evidence_with(data, Catalog::new());
            ev.format = ImageFormat::Device;
            ev.meta.push(("Numéro de série du matériel".into(), materiel.into()));
            Arc::get_mut(&mut ev.volumes[0]).unwrap().params = vec![("Numéro de série".into(), serie.into())];
            ev
        };
        let ev = support("12AB-34CD", 7, "WD-1", 0);
        let preuve = Preuve { taille: 8192, volumes: vec![VolumeSig { position: 0, taille: 8192, nom: String::new() }], identite: identite(&ev), ..Default::default() };
        assert_eq!(preuve.identite.iter().map(|i| (i.objet.as_str(), i.serie.as_str())).collect::<Vec<_>>(), [("disque", "00000007"), ("matériel", "WD-1"), ("volume 1", "12AB-34CD")]);
        // Le même, dont le contenu a changé : accepté, et dit.
        let (refus, avis, _) = identity(&support("12AB-34CD (autre glose)", 7, "WD-1", 9), &preuve);
        assert!(refus.is_empty() && avis.iter().any(|a| a.contains("contenu différent")), "{refus:?} {avis:?}");
        // Le même, branché par un autre boîtier : accepté, et dit.
        let (refus, avis, _) = identity(&support("12AB-34CD", 7, "BOITIER", 0), &preuve);
        assert!(refus.is_empty() && avis.iter().any(|a| a.contains("numéro de série du matériel : BOITIER au lieu de WD-1")), "{refus:?} {avis:?}");
        // Un autre système de fichiers, ou un autre disque : refusé.
        let (refus, ..) = identity(&support("9999-0000", 7, "WD-1", 0), &preuve);
        assert!(refus.len() == 1 && refus[0].starts_with("autre support") && refus[0].contains("9999-0000"), "{refus:?}");
        let (refus, ..) = identity(&support("12AB-34CD", 8, "WD-1", 0), &preuve);
        assert!(refus.len() == 1 && refus[0].contains("numéro de série du disque"), "{refus:?}");
    }

    fn evidence_with(data: Vec<u8>, catalog: Catalog) -> Evidence {
        struct Mem(Vec<u8>);
        impl oexplore_engine::source::ImageSource for Mem {
            fn len(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                let start = (offset as usize).min(self.0.len());
                let n = buf.len().min(self.0.len() - start);
                buf[..n].copy_from_slice(&self.0[start..start + n]);
                Ok(n)
            }
        }
        let len = data.len() as u64;
        let source: oexplore_engine::source::Source = Arc::new(Mem(data));
        let vol = Volume {
            index: 0, naming: Default::default(),
            offset: 0,
            len,
            part_type: String::new(),
            part_name: String::new(),
            fs: FsKind::Fat32,
            label: String::new(),
            cluster_size: 4096,
            source: source.clone(),
            catalog,
            free_runs: Arc::from(vec![]),
            notes: Vec::new(),
            external: None,
            encryption: None,
            container: None,
            unlock: None,
            params: Vec::new(),
        };
        Evidence {
            path: "/preuves/essai.dd".into(),
            format: ImageFormat::Raw,
            source,
            scheme: oexplore_engine::volume::Scheme::None,
            volumes: vec![Arc::new(vol)],
            meta: Vec::new(),
            disk_encryption: None,
            focus: None,
            stored_hashes: Vec::new(),
            acquisition_errors: Vec::new(),
            warnings: Vec::new(),
            verifier: None,
            disk: Default::default(),
        }
    }

    /// Deux conteneurs homonymes (même chemin, même référence : une entrée du
    /// jeu de l'index et le fichier), au contenu différent, extraits dans
    /// l'ordre inverse du catalogue : au rechargement, chaque balise revient
    /// sur l'objet enfant du bon conteneur.
    #[test]
    fn conteneurs_homonymes_extraits_dans_le_desordre() {
        let cancel = AtomicBool::new(false);
        let (un, deux) = (zip_stored(&[("x.txt", b"contenu un")], None), zip_stored(&[("x.txt", b"contenu deux")], None));
        let mut data = vec![0u8; 1 << 16];
        data[0x1000..0x1000 + un.len()].copy_from_slice(&un);
        data[0x4000..0x4000 + deux.len()].copy_from_slice(&deux);
        let file = |at: u64, len: usize| {
            let mut n = node(1, "a.zip", 7, false);
            n.size = len as u64;
            n.data = DataLoc::Runs(Arc::from(vec![Extent { offset: at, len: len as u64, sparse: false }]));
            n
        };
        let cat = || {
            let mut c = Catalog::new();
            c.add(node(ROOT, "d", 5, true)); // 1
            c.add(file(0x1000, un.len())); // 2
            c.add(file(0x4000, deux.len())); // 3 : homonyme de même référence
            c.finish();
            c
        };
        let (first, second) = (2u32, 3u32);
        let base = evidence_with(data.clone(), cat());
        // L'examinateur ouvre d'abord le second, puis le premier.
        let opts = container::Options { recursive: false, documents: true, ..Default::default() };
        let ev = container::expand(&base, &[(0, second)], &opts, &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {}).ev.unwrap();
        let ev = Arc::new(container::expand(&ev, &[(0, first)], &opts, &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {}).ev.unwrap());
        let vol = &ev.volumes[0];
        let read = |vol: &Volume, id: u32| String::from_utf8(vol.read_head(id, 100).unwrap()).unwrap();
        let kids: Vec<u32> = [first, second].iter().map(|&p| vol.catalog.children(p)[0]).collect();
        let tags: Vec<(Key, Tag)> = kids.iter().map(|&k| ((0u16, k), Tag { label: read(vol, k) })).collect();
        let snap = Snapshot {
            ev: ev.clone(), hashes: Vec::new(), tags, tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: Items::default(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();
        let r = restore(&evidence_with(data, cat()), parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        assert!(r.warnings.is_empty() && r.pending.is_empty(), "{:?}", r.warnings);
        let ev2 = r.ev.as_ref().unwrap();
        assert_eq!(r.found.tags.len(), 2);
        for (k, t) in &r.found.tags {
            assert_eq!(read(&ev2.volumes[0], k.1), t.label, "balise sur l'objet enfant de l'autre conteneur");
        }
    }

    fn carved(name: &str, offset: u64, len: u64, flags: u32) -> Node {
        let mut n = Node::dir(ROOT, name, Status::Carved);
        n.is_dir = false;
        n.size = len;
        n.flags = flags;
        n.data = DataLoc::Runs(Arc::from(vec![Extent { offset, len, sparse: false }]));
        n
    }

    #[test]
    fn aller_retour_complet() {
        let base = evidence();
        // Carving, puis résultats sur des fichiers du catalogue et sur un fichier carvé.
        let ev = carve::with_carved(&base, 0, vec![carved("f000000001000.jpg", 0x1000, 5000, F_CARVE_VERIFIED), carved("f000000003000_partiel.png", 0x3000, 700, F_CARVE_PARTIAL | F_CARVE_UNREADABLE)]);
        let vol = &ev.volumes[0];
        let carved_id = (0..vol.catalog.nodes.len() as u32).find(|&i| vol.node(i).name == "f000000001000.jpg").unwrap();
        let h = |s: &str| Hashes { md5: format!("{s}m"), sha1: format!("{s}s1"), sha256: format!("{s}s2"), missing: 0 };
        let jpeg = sig::by_name("JPEG").unwrap();
        let ident = Ident { ftype: Some(jpeg), category: jpeg.category, by_content: true, mismatch: false, encrypted_hint: false };
        let ent = EntropyResult { entropy: 7.99, chi2: 250.5, sampled: 5000, verdict: Verdict::HighExpected, container: false };
        let mut sec = os::Section::new(os::Group::Users, "Comptes", "à propos");
        sec.facts.push(os::Fact { key: "Nom".into(), value: "PC".into(), source: Some((0, 3)) });
        let mut table = os::Table::new("Connexions", &["Date", "Compte"]);
        table.push(os::Row::new(vec!["hier".into(), "alice".into()]).at(Some(1_700_000_000)).from(Some((0, carved_id))).mark(os::Mark::Notable).local());
        sec.table(table);
        sec.sources.push(((0, 3), "P1/Documents/a.txt".into()));
        let report = os::Report { install: os::Install { kind: os::OsKind::Windows, volumes: vec![0], title: "Windows — P1".into() }, title: "Windows 10".into(), sections: vec![sec], notes: vec!["n".into()], cancelled: false };
        let pending = Items {
            elements: vec![Element { v: 0, chemin: "/archive.zip/dedans.txt".into(), fs_ref: 0, n: 0 }],
            balises: vec![Balise { e: 0, balise: "enfant".into(), commentaire: String::new() }],
            ..Default::default()
        };
        let runs = Runs { empreintes: Some(Run { debut: "d".into(), fin: Some("f".into()), portee: "toute l'image".into(), details: String::new(), etat: done().into(), job: 0 }), ..Default::default() };
        let snap = Snapshot {
            ev: Arc::new(ev),
            hashes: vec![((0, 2), h("a")), ((0, 3), h("b")), ((0, carved_id), h("c"))],
            tags: vec![((0, 3), Tag { label: "à verser".into() }), ((0, 5), Tag::default())],
            // Une balise créée sans élément, et une en double : le catalogue est gardé, trié, sans doublon.
            tag_names: vec!["à verser".into(), "  sans élément ".into(), "à verser".into()],
            idents: vec![((0, carved_id), ident)],
            entropy: vec![((0, carved_id), ent)],
            os: vec![Arc::new(report.clone()), Arc::new(report)],
            browser: Vec::new(),
            image_hash: Some(h("img")),
            integrity: None,
            runs,
            pending,
            contenu: Vec::new(),
            index: None,
            fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &AtomicBool::new(false)).unwrap();
        assert_eq!(a.carving.len(), 2);
        assert_eq!(a.systemes.len(), 1, "une analyse par installation");
        assert_eq!(a.balises.len(), 2, "balise vide écartée, balise en attente gardée");
        assert_eq!(a.noms_balises, vec!["sans élément".to_string(), "à verser".to_string()]);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();
        let back = parse(&bytes).unwrap();
        // Une affaire d'avant la vingtième passe n'a pas de catalogue : relue sans lui.
        let mut old = serde_json::to_value(&back).unwrap();
        old.as_object_mut().unwrap().remove("noms_balises");
        assert!(parse(&serde_json::to_vec(&old).unwrap()).unwrap().noms_balises.is_empty());

        // Rechargement sur la preuve rouverte (sans carving).
        let reopened = evidence();
        let r = restore(&reopened, back, &AtomicBool::new(false), &expander, &|_| {});
        assert!(r.refused.is_empty(), "{:?}", r.refused);
        assert_eq!(r.carved, 2);
        let ev2 = r.ev.as_ref().expect("fichiers carvés remis en place");
        let vol2 = &ev2.volumes[0];
        let c2 = (0..vol2.catalog.nodes.len() as u32).find(|&i| vol2.node(i).name == "f000000001000.jpg").unwrap();
        assert_eq!(vol2.catalog.path(c2), "/$Carving/Fiables/f000000001000.jpg");
        let partial = (0..vol2.catalog.nodes.len() as u32).find(|&i| vol2.node(i).name.ends_with("_partiel.png")).unwrap();
        assert_eq!(carve::reliability(vol2.node(partial)), Some(Reliability::Partial));
        assert!(vol2.node(partial).flags & F_CARVE_UNREADABLE != 0);
        let mut hashes = r.found.hashes.clone();
        hashes.sort_by_key(|x| x.0);
        assert_eq!(hashes.iter().map(|x| (x.0, x.1.md5.clone())).collect::<Vec<_>>(), vec![((0, 2), "am".to_string()), ((0, 3), "bm".into()), ((0, c2), "cm".into())]);
        assert_eq!(r.found.tags, vec![((0, 3), Tag { label: "à verser".into() })]);
        assert!(r.found.idents.iter().any(|(k, i)| *k == (0, c2) && i.ftype.is_some_and(|t| std::ptr::eq(t, jpeg))));
        assert!(r.found.entropy.iter().any(|(k, e)| *k == (0, c2) && e.verdict == Verdict::HighExpected && (e.entropy - 7.99).abs() < 1e-6));
        assert_eq!(r.os.len(), 1);
        let os = &r.os[0];
        assert_eq!(os.sections[0].facts[0].source, Some((0, 3)));
        assert_eq!(os.sections[0].tables[0].rows[0].source, Some((0, c2)));
        assert_eq!(os.sections[0].tables[0].rows[0].mark, os::Mark::Notable);
        assert!(os.sections[0].tables[0].rows[0].local);
        assert_eq!(r.links_lost, 0);
        assert_eq!(r.image_hash.as_ref().map(|h| h.sha256.as_str()), Some("imgs2"));
        assert_eq!(r.runs.empreintes.as_ref().map(|x| x.portee.as_str()), Some("toute l'image"));
        assert_eq!(r.tag_names, vec!["sans élément".to_string(), "à verser".to_string()], "balises créées rétablies");
        // L'objet enfant pas encore extrait reste en attente.
        assert_eq!(r.pending.balises.len(), 1);
        assert_eq!(r.pending.elements[r.pending.balises[0].e as usize].chemin, "/archive.zip/dedans.txt");

        // Preuve d'une autre taille : rien n'est appliqué.
        let a2 = parse(&bytes).unwrap();
        let mut other = a2.clone();
        other.preuve.taille += 1;
        let r = restore(&reopened, other, &AtomicBool::new(false), &expander, &|_| {});
        assert!(!r.refused.is_empty() && r.found.is_empty() && r.ev.is_none());
    }

    /// Décompresse une image d'essai du moteur dans un dossier temporaire propre à l'essai.
    fn fixture(name: &str) -> std::path::PathBuf {
        use std::io::Read;
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures").join(format!("{name}.gz"));
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&src).unwrap()).read_to_end(&mut data).unwrap();
        // Une copie par appel : les essais tournent en parallèle, et plusieurs
        // écrivent leur propre archive dans l'image (`overwrite_file`). Partagée,
        // elle pouvait être réécrite par un autre essai entre deux lectures.
        static COPIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COPIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("oexplore-affaire-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    /// CRC-32 (calculé bit à bit, indépendamment du moteur).
    fn crc32(bytes: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in bytes {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        !c
    }

    /// Bloc PNG : longueur, type, données, CRC-32.
    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let crc = crc32(&[&kind[..], data].concat());
        [&(data.len() as u32).to_be_bytes()[..], kind, data, &crc.to_be_bytes()].concat()
    }

    /// Archive ZIP sans compression ; `total` : taille exacte voulue, atteinte
    /// par le commentaire de fin d'archive.
    pub(crate) fn zip_stored(entries: &[(&str, &[u8])], total: Option<usize>) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data) in entries {
            let (crc, len, off) = (crc32(data), data.len() as u32, out.len() as u32);
            let common = [&20u16.to_le_bytes()[..], &0u16.to_le_bytes(), &0u16.to_le_bytes(), &0u16.to_le_bytes(), &0x21u16.to_le_bytes(), &crc.to_le_bytes(), &len.to_le_bytes(), &len.to_le_bytes(), &(name.len() as u16).to_le_bytes(), &0u16.to_le_bytes()].concat();
            out.extend([&0x0403_4b50u32.to_le_bytes()[..], &common, name.as_bytes(), data].concat());
            // Commentaire, disque, attributs internes (2 + 2 + 2) et externes (4) : à zéro.
            central.extend([&0x0201_4b50u32.to_le_bytes()[..], &20u16.to_le_bytes(), &common, &[0u8; 10], &off.to_le_bytes(), name.as_bytes()].concat());
        }
        let (cd_off, cd_len, n) = (out.len() as u32, central.len() as u32, entries.len() as u16);
        out.extend(central);
        let comment = total.map_or(0, |t| t - out.len() - 22);
        out.extend([&0x0605_4b50u32.to_le_bytes()[..], &[0u8; 4], &n.to_le_bytes(), &n.to_le_bytes(), &cd_len.to_le_bytes(), &cd_off.to_le_bytes(), &(comment as u16).to_le_bytes()].concat());
        out.extend(std::iter::repeat_n(b' ', comment));
        out
    }

    /// Remplace le contenu d'un fichier de l'image par `data`, de même taille, sur ses extents.
    pub(crate) fn overwrite_file(path: &std::path::Path, file: &str, data: &[u8]) {
        use std::io::{Seek, SeekFrom, Write};
        let ev = oexplore_engine::open_evidence(path, &|_, _, _| {}).unwrap();
        let vol = &ev.volumes[0];
        let id = vol.catalog.find_path(file).unwrap();
        assert_eq!(vol.node(id).size as usize, data.len());
        let DataLoc::Runs(runs) = &vol.node(id).data else { panic!("{file} : données non localisées") };
        let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        let mut done = 0usize;
        for run in runs.iter() {
            let n = (run.len as usize).min(data.len() - done);
            f.seek(SeekFrom::Start(vol.offset + run.offset)).unwrap();
            f.write_all(&data[done..done + n]).unwrap();
            done += n;
        }
        assert_eq!(done, data.len());
    }

    #[test]
    fn base64_et_elements_de_navigation_web() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"\x00\xff\x10\x80\x7f"] {
            assert_eq!(unbase64(&base64(data)).unwrap(), data);
        }
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert!(unbase64("pas*base64").is_none());
        let e = browser::Entry {
            kind: browser::Kind::Favicon,
            url: "https://exemple.org/favicon.ico".into(),
            title: String::new(),
            time: None,
            fields: vec![("Taille", "16×16".into()), ("Libellé jamais vu ailleurs", "x".into())],
            image: Some(Arc::from(&[0x89u8, b'P', b'N', b'G', 0, 1, 2][..])),
        };
        let back = nav_entry_from(nav_entry_to(&e)).unwrap();
        assert_eq!((back.kind, back.url.as_str(), back.fields.clone()), (e.kind, e.url.as_str(), e.fields.clone()));
        assert_eq!(back.image.as_deref(), e.image.as_deref());
        for k in browser::Kind::ALL {
            assert_eq!(nav_kind_from(nav_kind_code(k)), Some(k));
        }
        for b in BROWSERS {
            assert_eq!(browser_from(browser_code(b)), b);
        }
        // Un fichier lu deux fois : seule l'extraction la plus récente reste.
        let src = |n: usize| BrowserSource {
            key: (0, 7),
            path: "/a/History".into(),
            extract: browser::Extract { artifact: browser::Artifact { browser: Browser::Chrome, store: browser::Store::ChromiumHistory, profile: String::new(), origin: browser::Origin::Usual }, entries: vec![e.clone(); n], notes: Vec::new() },
        };
        let old = Arc::new(BrowserReport { title: "ancienne".into(), sources: vec![src(1)], failures: Vec::new(), folders: Vec::new() });
        let new = Arc::new(BrowserReport { title: "récente".into(), sources: vec![src(2)], failures: Vec::new(), folders: Vec::new() });
        let reports = [old, new];
        let latest = latest_navigation(&reports);
        assert_eq!(latest.len(), 1);
        assert_eq!((latest[0].0.title.as_str(), latest[0].1[0].extract.entries.len()), ("récente", 2));
    }

    /// Objets enfants et éléments de navigation web sur une vraie image : une
    /// archive ZIP (avec une archive imbriquée et un raccourci Internet) à la
    /// place du contenu d'un fichier. Extraction récursive, enregistrement,
    /// réouverture : les deux conteneurs sont réextraits, niveau par niveau,
    /// et chaque résultat (empreinte, balise, navigation web) retrouve son objet enfant.
    #[test]
    fn objets_enfants_et_navigation_web_sur_image_reelle() {
        let cancel = AtomicBool::new(false);
        let path = fixture("fat.img");
        let inner = zip_stored(&[("dedans.txt", b"objet imbrique")], None);
        let url = b"[InternetShortcut]\r\nURL=https://exemple.org/page\r\n";
        let outer = zip_stored(&[("lisez.txt", b"bonjour"), ("Favoris/exemple.url", url), ("interne.zip", &inner)], Some(30_000));
        overwrite_file(&path, "/hasard.bin", &outer);
        let open = || oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
        let base = open();
        let zip = (0usize, base.volumes[0].catalog.find_path("/hasard.bin").unwrap());
        // L'examinateur : extraction récursive, puis navigation web sur toute l'image.
        let opts = container::Options { recursive: true, documents: true, ..Default::default() };
        let out = container::expand(&base, &[zip], &opts, &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {});
        assert_eq!(out.report.containers, 2, "{:?}", out.report.problems);
        let ev = Arc::new(out.ev.unwrap());
        let vol = &ev.volumes[0];
        // `find_path` ne traverse pas les dossiers virtuels d'une archive : chemin par chemin.
        let find = |p: &str| (0u16, (0..vol.catalog.nodes.len() as u32).find(|&i| vol.catalog.path(i) == p).unwrap_or_else(|| panic!("{p} absent")));
        let deep = find("/hasard.bin/interne.zip/dedans.txt");
        let shortcut = find("/hasard.bin/Favoris/exemple.url");
        let files = crate::jobs::all_files(&ev);
        let hashes: Vec<(Key, Hashes)> = files.iter().filter_map(|&k| Some((k, oexplore_engine::hash::hash_node(vol, k.1, &cancel, &|_, _| {}).ok()??))).collect();
        assert!(hashes.iter().any(|h| h.0 == deep));
        let extract = browser::extract(vol, shortcut.1, &cancel).unwrap();
        assert!(extract.entries.iter().any(|e| e.url == "https://exemple.org/page"));
        let browser = vec![Arc::new(BrowserReport { title: "toute l'image".into(), sources: vec![BrowserSource { key: shortcut, path: vol.catalog.path(shortcut.1), extract }], failures: Vec::new(), folders: Vec::new() })];
        let snap = Snapshot {
            ev: ev.clone(),
            hashes: hashes.clone(),
            tags: vec![(deep, Tag { label: "imbriqué".into() })],
            tag_names: Vec::new(),
            idents: Vec::new(),
            entropy: Vec::new(),
            os: Vec::new(),
            browser,
            image_hash: None,
            integrity: None,
            runs: Runs::default(),
            pending: Items::default(),
            contenu: Vec::new(),
            index: None,
            fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        let levels: Vec<(String, u32, usize)> = a.objets_enfants.iter().map(|x| (a.elements[x.e as usize].chemin.clone(), x.niveau, x.enfants)).collect();
        assert_eq!(levels, vec![("/hasard.bin".to_string(), 0, 3), ("/hasard.bin/interne.zip".to_string(), 1, 1)]);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();

        // Réouverture : rien n'est extrait, l'affaire réextrait les deux conteneurs.
        let fresh = open();
        let r = restore(&fresh, parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        assert!(r.refused.is_empty() && r.warnings.is_empty(), "{:?} {:?}", r.refused, r.warnings);
        assert_eq!(r.expanded, 2);
        assert!(r.pending.is_empty(), "{} en attente", r.pending.entries());
        assert_eq!((r.invalid, r.links_lost), (0, 0));
        let ev2 = r.ev.as_ref().expect("objets enfants remis en place");
        let path2 = |k: Key| ev2.volumes[k.0 as usize].catalog.path(k.1);
        assert_eq!(r.found.hashes.len(), hashes.len());
        let want: HashMap<String, String> = hashes.iter().map(|(k, h)| (vol.catalog.path(k.1), h.sha256.clone())).collect();
        for (k, h) in &r.found.hashes {
            assert_eq!(want[&path2(*k)], h.sha256, "{}", path2(*k));
        }
        assert_eq!(r.found.tags.iter().map(|t| path2(t.0)).collect::<Vec<_>>(), vec!["/hasard.bin/interne.zip/dedans.txt"]);
        assert_eq!(r.navigation.len(), 1);
        let src = &r.navigation[0].sources[0];
        assert_eq!(path2(src.key), "/hasard.bin/Favoris/exemple.url");
        assert!(src.extract.entries.iter().any(|e| e.url == "https://exemple.org/page"));

        // Contenu changé (une archive de moins dans la même place) : la différence est signalée.
        let mut other = parse(&bytes).unwrap();
        other.objets_enfants[0].enfants = 4;
        let r = restore(&fresh, other, &cancel, &expander, &|_| {});
        assert!(r.warnings.iter().any(|w| w.contains("même nombre d'objets enfants")), "{:?}", r.warnings);
    }

    /// Arborescence riche d'objets enfants (archive dans un dossier d'archive,
    /// sur trois niveaux, courriel et boîte mbox ouverts par l'application,
    /// entrées en double, balise sur chaque dossier virtuel), extraite comme
    /// l'application le fait : deux cycles enregistrement–rechargement, chaque
    /// résultat sur le même objet enfant. Un conteneur cité deux fois dans
    /// l'affaire n'est extrait qu'une fois.
    #[test]
    fn objets_enfants_sur_plusieurs_niveaux_et_deux_cycles() {
        let cancel = AtomicBool::new(false);
        let path = fixture("fat.img");
        let eml = "From: Alice <alice@exemple.fr>\r\nTo: Bob <bob@exemple.fr>\r\nSubject: Rapport\r\nDate: Tue, 5 Mar 2024 10:00:00 +0000\r\nMessage-ID: <1@exemple.fr>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nVoir la piece jointe.\r\n--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"preuve.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nY29udGVudSBzZWNyZXQ=\r\n--XX--\r\n";
        let mbox = format!("From alice@exemple.fr Tue Mar  5 10:00:00 2024\n{}\nFrom bob@exemple.fr Wed Mar  6 11:00:00 2024\nFrom: Bob <bob@exemple.fr>\nSubject: Second\nMessage-ID: <2@x>\nDate: Wed, 6 Mar 2024 11:00:00 +0000\n\nsalut\n", eml.replace("\r\n", "\n"));
        let inner = zip_stored(&[("a.txt", b"aaa"), ("sub/b.txt", b"bbb"), ("sub/deep.zip", &zip_stored(&[("z.txt", b"zzz")], None))], None);
        let outer = zip_stored(
            &[("lisez.txt", b"bonjour"), ("docs/inner.zip", &inner), ("mail/message.eml", eml.as_bytes()), ("mail/boite.mbox", mbox.as_bytes()), ("dup.txt", b"un"), ("dup.txt", b"deux")],
            Some(30_000),
        );
        overwrite_file(&path, "/hasard.bin", &outer);
        let open = || oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
        let base = open();
        let zip = (0usize, base.volumes[0].catalog.find_path("/hasard.bin").unwrap());
        let extra = |vol: &Arc<oexplore_engine::catalog::Volume>, id: u32, head: &[u8], cancel: &AtomicBool| crate::mail::children(vol, id, head, cancel);
        let opts = container::Options { recursive: true, documents: true, ..Default::default() };
        let out = container::expand(&base, &[zip], &opts, &extra, &cancel, &|_, _, _| {}, &|_, _| {});
        let out_summary = out.report.summary();
        let ev = Arc::new(out.ev.unwrap());
        let vol = &ev.volumes[0];
        let all: Vec<(u32, String)> = (1..vol.catalog.nodes.len() as u32).map(|i| (i, vol.catalog.path(i))).filter(|(_, p)| p.starts_with("/hasard.bin")).collect();
        let files = crate::jobs::all_files(&ev);
        let hashes: Vec<(Key, Hashes)> = files.iter().filter_map(|&k| Some((k, oexplore_engine::hash::hash_node(vol, k.1, &cancel, &|_, _| {}).ok()??))).collect();
        let tags: Vec<(Key, Tag)> = all.iter().map(|(i, p)| ((0u16, *i), Tag { label: p.clone() })).collect();
        let snap = Snapshot {
            ev: ev.clone(), hashes: hashes.clone(), tags: tags.clone(), tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: Items::default(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        assert_eq!(a.objets_enfants.len(), 6, "{}", out_summary);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();
        let app_expander = |ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool| -> container::Expanded {
            let opts = container::Options { recursive: false, documents: true, ..Default::default() };
            container::expand(ev, targets, &opts, &extra, cancel, &|_, _, _| {}, &|_, _| {})
        };
        let fresh = open();
        let r = restore(&fresh, parse(&bytes).unwrap(), &cancel, &app_expander, &|_| {});
        let ev2 = r.ev.as_ref().unwrap();
        let path2 = |k: Key| ev2.volumes[k.0 as usize].catalog.path(k.1);
        let mut wrong = 0;
        for (k, t) in &r.found.tags {
            if path2(*k) != t.label {
                wrong += 1;
            }
        }
        assert!(r.refused.is_empty() && r.warnings.is_empty() && r.pending.is_empty() && r.invalid == 0, "{:?} {:?}", r.refused, r.warnings);
        assert_eq!((wrong, r.found.tags.len(), r.found.hashes.len()), (0, tags.len(), hashes.len()));
        // Second cycle : enregistrée de nouveau depuis l'état rechargé, puis rechargée.
        let ev2 = Arc::new(r.ev.unwrap());
        let snap2 = Snapshot {
            ev: ev2.clone(), hashes: r.found.hashes.clone(), tags: r.found.tags.clone(), tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: r.pending.clone(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a2 = build(&snap2, &cancel).unwrap();
        let mut bytes2 = Vec::new();
        write(&a2, &mut bytes2).unwrap();
        let r2 = restore(&open(), parse(&bytes2).unwrap(), &cancel, &app_expander, &|_| {});
        let ev3 = r2.ev.as_ref().unwrap();
        let path3 = |k: Key| ev3.volumes[k.0 as usize].catalog.path(k.1);
        let wrong2 = r2.found.tags.iter().filter(|(k, t)| path3(*k) != t.label).count();
        assert!(r2.warnings.is_empty() && r2.pending.is_empty() && wrong2 == 0 && r2.found.tags.len() == tags.len(), "{:?}", r2.warnings);

        // Un conteneur cité deux fois : extrait une fois, sans objets enfants en double.
        let mut twice = parse(&bytes).unwrap();
        let dup = twice.objets_enfants.iter().find(|x| x.niveau == 1).unwrap().clone();
        twice.objets_enfants.push(dup.clone());
        let r3 = restore(&open(), twice, &cancel, &app_expander, &|_| {});
        assert!(r3.warnings.is_empty() && r3.pending.is_empty(), "{:?}", r3.warnings);
        assert_eq!(r3.expanded, 6);
        let ev4 = r3.ev.as_ref().unwrap();
        let k = ev4.volumes[0].catalog.nodes.len() as u32;
        let inner = (1..k).find(|&i| ev4.volumes[0].catalog.path(i) == twice_path(&a, &dup)).unwrap();
        assert_eq!(ev4.volumes[0].catalog.children(inner).len(), dup.enfants);
        // À l'enregistrement, un conteneur en attente déjà extrait n'est pas cité une seconde fois.
        let pending = Items { elements: vec![a.elements[dup.e as usize].clone()], objets_enfants: vec![Expansion { e: 0, ..dup }], ..Default::default() };
        let snap3 = Snapshot { ev: ev2.clone(), pending, ..snap2 };
        assert_eq!(build(&snap3, &cancel).unwrap().objets_enfants.len(), 6);
    }

    fn twice_path(a: &Affaire, x: &Expansion) -> String {
        a.elements[x.e as usize].chemin.clone()
    }

    /// Archive ZIP (avec une archive imbriquée) retrouvée par le carving, puis
    /// extraite : au rechargement, le fichier carvé est remis en place d'abord,
    /// puis ses objets enfants réextraits, chaque balise sur le sien.
    #[test]
    fn archive_carvee_puis_extraite() {
        use std::io::{Seek, SeekFrom, Write};
        let cancel = AtomicBool::new(false);
        let path = fixture("fat.img");
        let inner = zip_stored(&[("dedans.txt", b"objet imbrique")], None);
        let z = zip_stored(&[("a.txt", b"premier fichier"), ("d/interne.zip", &inner)], None);
        {
            let ev = oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
            let vol = &ev.volumes[0];
            let run = vol.free_runs.iter().find(|r| !r.sparse && r.len > 64 << 10).unwrap();
            let at = vol.offset + run.offset.next_multiple_of(4096);
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.seek(SeekFrom::Start(at)).unwrap();
            f.write_all(&z).unwrap();
        }
        let open = || oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
        let mut ev = open();
        let out = carve::run(&ev.volumes[0], &oexplore_engine::carve::CarveOptions::default(), &cancel, &|_, _| {}).unwrap();
        ev = carve::with_carved(&ev, 0, out.nodes);
        let vol = &ev.volumes[0];
        let carved: Vec<(u32, String)> = (0..vol.catalog.nodes.len() as u32).filter(|&i| carve::reliability(vol.node(i)).is_some()).map(|i| (i, vol.catalog.path(i))).collect();
        let targets: Vec<(usize, u32)> = carved.iter().filter(|(_, p)| p.ends_with(".zip")).map(|(i, _)| (0usize, *i)).collect();
        let opts = container::Options { recursive: true, documents: true, ..Default::default() };
        let out = container::expand(&ev, &targets, &opts, &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {});
        let ev = Arc::new(out.ev.unwrap());
        let vol = &ev.volumes[0];
        let kids: Vec<(u32, String)> = (1..vol.catalog.nodes.len() as u32).filter(|&i| vol.node(i).flags & F_EMBEDDED != 0).map(|i| (i, vol.catalog.path(i))).collect();
        let tags: Vec<(Key, Tag)> = kids.iter().map(|(i, p)| ((0u16, *i), Tag { label: p.clone() })).collect();
        let snap = Snapshot {
            ev: ev.clone(), hashes: Vec::new(), tags: tags.clone(), tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: Items::default(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        assert_eq!(a.objets_enfants.iter().map(|x| x.niveau).collect::<Vec<_>>(), vec![0, 1]);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();
        let r = restore(&open(), parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        assert_eq!((r.carved, r.expanded), (1, 2));
        let ev2 = r.ev.as_ref().unwrap();
        let wrong = r.found.tags.iter().filter(|(k, t)| ev2.volumes[0].catalog.path(k.1) != t.label).count();
        assert!(r.warnings.is_empty() && r.pending.is_empty() && wrong == 0 && r.found.tags.len() == tags.len());
    }

    /// Tous les formats de conteneurs des images d'essai, dans un dossier ouvert
    /// en mode logique (disques virtuels, ISO, DMG, disques bruts, archives
    /// chiffrées), extraits récursivement, enregistrés puis rechargés : chaque
    /// balise revient sur son objet enfant (même chemin, même rang), rien ne
    /// reste en attente, et les archives au contenu chiffré ne sont pas
    /// présentées comme des anomalies du chargement.
    #[test]
    fn tous_les_conteneurs_recharges() {
        use std::io::Read;
        let cancel = AtomicBool::new(false);
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("oexplore-tous-conteneurs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for e in std::fs::read_dir(&fixtures).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("luks") || name.starts_with("mac_dechiffre") || name.ends_with(".E01.gz") || name.contains("aff4") || name.starts_with("carving") || name == "fabrication" {
                continue;
            }
            if let Some(plain) = name.strip_suffix(".gz") {
                let mut data = Vec::new();
                flate2::read::GzDecoder::new(std::fs::File::open(e.path()).unwrap()).read_to_end(&mut data).unwrap();
                std::fs::write(dir.join(plain), data).unwrap();
            } else {
                std::fs::copy(e.path(), dir.join(&name)).unwrap();
            }
        }
        let open = || oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let base = open();
        let targets: Vec<(usize, u32)> = (1..base.volumes[0].catalog.nodes.len() as u32).filter(|&i| !base.volumes[0].node(i).is_dir).map(|i| (0usize, i)).collect();
        let opts = container::Options { recursive: true, documents: true, ..Default::default() };
        let out = container::expand(&base, &targets, &opts, &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {});
        let ev = Arc::new(out.ev.unwrap());
        let vol = &ev.volumes[0];
        let kids: Vec<(u32, String)> = (1..vol.catalog.nodes.len() as u32).filter(|&i| vol.node(i).flags & F_EMBEDDED != 0).map(|i| (i, vol.catalog.path(i))).collect();
        let tags: Vec<(Key, Tag)> = kids.iter().map(|(i, p)| ((0u16, *i), Tag { label: format!("{p} #{}", vol.node(*i).fs_ref) })).collect();
        let snap = Snapshot {
            ev: ev.clone(), hashes: Vec::new(), tags: tags.clone(), tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: Items::default(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();
        let r = restore(&open(), parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        let ev2 = r.ev.as_ref().unwrap();
        let v2 = &ev2.volumes[0];
        let wrong: Vec<String> = r.found.tags.iter().filter(|(k, t)| format!("{} #{}", v2.catalog.path(k.1), v2.node(k.1).fs_ref) != t.label).map(|(k, t)| format!("{} ≠ {}", v2.catalog.path(k.1), t.label)).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(r.pending.is_empty() && wrong.is_empty() && r.found.tags.len() == tags.len() && r.invalid == 0);
        assert_eq!(r.expanded, a.objets_enfants.len());
        assert!(!r.warnings.iter().any(|w| w.contains("même nombre d'objets enfants")), "{:?}", r.warnings);
        // Archives au contenu chiffré : une remarque, pas une anomalie du chargement.
        assert!(!r.warnings.iter().any(|w| w.contains(container::sealed())), "{:?}", r.warnings);
        assert!(r.notes.iter().any(|n| n.starts_with("6 archive(s) au contenu chiffré")), "{:?}", r.notes);
        assert_eq!(r.sealed.len(), 6);
        // Le volume tronqué reste une anomalie, dans le journal et dans le bilan.
        assert!(r.warnings.iter().any(|w| w.contains("1 anomalie(s)") && w.contains("ext2-tronque.img")), "{:?}", r.warnings);
        assert_eq!(r.problems.len(), 7);
    }

    /// Archive 7-Zip à la liste des fichiers chiffrée, extraite avec son mot de
    /// passe : rechargée sans lui, elle est signalée verrouillée, son extraction
    /// et les résultats de ses objets enfants restent en attente (enregistrés
    /// avec l'affaire) ; le mot de passe donné, tout est rattaché.
    #[test]
    fn archive_a_liste_chiffree_rechargee_sans_mot_de_passe() {
        let cancel = AtomicBool::new(false);
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engine/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("oexplore-affaire-7z-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(fixtures.join("chiffre-liste.7z"), dir.join("liste.7z")).unwrap();
        let open = || oexplore_engine::open_logical(&dir, &|_, _, _| {}).unwrap();
        let base = open();
        let archive = (0usize, base.volumes[0].catalog.find_path("/liste.7z").unwrap());
        let with_password = || {
            let passwords = container::Passwords::default();
            passwords.add("secret");
            container::Options { recursive: false, documents: true, passwords, ..Default::default() }
        };
        let out = container::expand(&base, &[archive], &with_password(), &|_, _, _, _| None, &cancel, &|_, _, _| {}, &|_, _| {});
        assert_eq!(out.report.containers, 1, "{:?}", out.report.problems);
        let ev = Arc::new(out.ev.unwrap());
        let vol = &ev.volumes[0];
        let kids: Vec<Key> = (1..vol.catalog.nodes.len() as u32).filter(|&i| vol.node(i).flags & F_EMBEDDED != 0 && !vol.node(i).is_dir).map(|i| (0u16, i)).collect();
        assert!(!kids.is_empty());
        let tags: Vec<(Key, Tag)> = kids.iter().map(|&k| (k, Tag { label: vol.catalog.path(k.1) })).collect();
        let snap = Snapshot {
            ev: ev.clone(), hashes: Vec::new(), tags: tags.clone(), tag_names: Vec::new(),
            idents: Vec::new(), entropy: Vec::new(), os: Vec::new(), browser: Vec::new(), image_hash: None, integrity: None, runs: Runs::default(),
            pending: Items::default(), contenu: Vec::new(), index: None, fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap, &cancel).unwrap();
        assert_eq!(a.objets_enfants.len(), 1);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();

        // Rechargée sans mot de passe : l'archive est signalée, rien ne se perd.
        let reopened = open();
        let r = restore(&reopened, parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        assert!(r.refused.is_empty(), "{:?}", r.refused);
        assert_eq!(r.locked, vec![archive], "archive signalée verrouillée");
        assert_eq!(r.pending.objets_enfants.len(), 1, "son extraction attend le mot de passe");
        assert_eq!(r.pending.balises.len(), tags.len());
        assert!(!r.warnings.iter().any(|w| w.contains("même nombre d'objets enfants")), "pas une différence de contenu : {:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.contains("mot de passe")), "{:?}", r.warnings);
        // Enregistrée de nouveau en attendant : l'extraction et les balises y restent.
        assert!(r.ev.is_none(), "rien d'extrait");
        let again = build(&Snapshot { ev: Arc::new(open()), pending: r.pending.clone(), tags: Vec::new(), ..snap }, &cancel).unwrap();
        assert_eq!((again.objets_enfants.len(), again.balises.len()), (1, tags.len()));

        // Le mot de passe donné : l'archive se rouvre, les balises retrouvent leurs objets enfants.
        let with_pw = |ev: &Evidence, targets: &[(usize, u32)], cancel: &AtomicBool| container::expand(ev, targets, &with_password(), &|_, _, _, _| None, cancel, &|_, _, _| {}, &|_, _| {});
        let r2 = retry(&reopened, r.pending, &cancel, &with_pw, &|_| {});
        assert!(r2.pending.is_empty(), "{} en attente", r2.pending.entries());
        assert!(r2.locked.is_empty());
        let ev2 = r2.ev.as_ref().unwrap();
        let mut got: Vec<String> = r2.found.tags.iter().map(|(k, t)| { assert_eq!(ev2.volumes[0].catalog.path(k.1), t.label); t.label.clone() }).collect();
        got.sort();
        let mut want: Vec<String> = tags.iter().map(|t| t.1.label.clone()).collect();
        want.sort();
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// Dépose dans l'espace libre du premier volume un PNG complet et un PNG
    /// coupé après ses données : le carving doit les retrouver, fiable et partiel.
    pub(crate) fn plant_png(path: &std::path::Path) {
        use std::io::{Seek, SeekFrom, Write};
        let ev = oexplore_engine::open_evidence(path, &|_, _, _| {}).unwrap();
        let vol = &ev.volumes[0];
        // Une zone libre assez grande pour les deux fichiers, à partir d'un secteur.
        let start = |r: &&Extent| r.offset.next_multiple_of(512);
        let run = vol.free_runs.iter().find(|r| !r.sparse && start(r) + (24 << 10) <= r.offset + r.len).unwrap_or_else(|| panic!("espace libre : {:?}", &vol.free_runs[..vol.free_runs.len().min(8)]));
        let at = vol.offset + start(&run);
        let ihdr = [&4u32.to_be_bytes()[..], &4u32.to_be_bytes(), &[8, 2, 0, 0, 0]].concat();
        let idat: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8).collect();
        let head = [&b"\x89PNG\r\n\x1a\n"[..], &png_chunk(b"IHDR", &ihdr), &png_chunk(b"IDAT", &idat)].concat();
        let complete = [&head[..], &png_chunk(b"IEND", &[])].concat();
        let cut = [&head[..], &[0xAB; 64][..]].concat();
        let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&complete).unwrap();
        f.seek(SeekFrom::Start(at + 16384)).unwrap();
        f.write_all(&cut).unwrap();
    }

    /// Sur de vraies images : tous les traitements, enregistrement, réouverture,
    /// rechargement. Chaque résultat doit revenir sur le même élément (même
    /// chemin, même référence), avec la même valeur, et rien ne doit rester en attente.
    #[test]
    fn aller_retour_sur_images_reelles() {
        let cancel = AtomicBool::new(false);
        for name in ["ntfs.img", "fat.img", "ext4.img", "gpt_disk.img", "ntfs.E01", "luks2.img"] {
            let path = fixture(name);
            let planted = matches!(name, "ntfs.img" | "fat.img");
            if planted {
                plant_png(&path);
            }
            let open = || oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
            let mut ev = open();
            // Carving de chaque volume, espace alloué compris (tout le volume est balayé).
            for v in 0..ev.volumes.len() {
                let opts = oexplore_engine::carve::CarveOptions { include_allocated: true, ..Default::default() };
                if let Ok(out) = carve::run(&ev.volumes[v], &opts, &cancel, &|_, _| {}) {
                    if !out.nodes.is_empty() {
                        ev = carve::with_carved(&ev, v, out.nodes);
                    }
                }
            }
            let ev = Arc::new(ev);
            let files = crate::jobs::all_files(&ev);
            assert!(!files.is_empty() || name == "luks2.img", "{name} : aucun fichier");
            let mut hashes = Vec::new();
            let mut idents = Vec::new();
            let mut entropy = Vec::new();
            for &k in &files {
                let vol = &ev.volumes[k.0 as usize];
                if let Ok(Some(h)) = oexplore_engine::hash::hash_node(vol, k.1, &cancel, &|_, _| {}) {
                    hashes.push((k, h));
                }
                let ident = crate::jobs::identify(&ev, k);
                idents.push((k, ident));
                if vol.data_len(k.1) > 0 {
                    if let Ok(r) = oexplore_engine::entropy::analyze_node(vol, k.1, &ident) {
                        entropy.push((k, r));
                    }
                }
            }
            let tags: Vec<(Key, Tag)> = files.iter().step_by(3).map(|&k| (k, Tag { label: format!("{k:?}") })).collect();
            let sources: Vec<Key> = files.iter().take(3).copied().collect();
            let mut sec = os::Section::new(os::Group::Files, "Fichiers", "");
            for &k in &sources {
                sec.facts.push(os::Fact { key: "f".into(), value: "v".into(), source: Some(k) });
                sec.sources.push((k, "x".into()));
            }
            let report = os::Report { install: os::Install { kind: os::OsKind::Linux, volumes: vec![0], title: "t".into() }, title: "t".into(), sections: vec![sec], notes: Vec::new(), cancelled: false };
            let snap = Snapshot {
                ev: ev.clone(),
                hashes: hashes.clone(),
                tags: tags.clone(),
                tag_names: Vec::new(),
                idents: idents.clone(),
                entropy: entropy.clone(),
                os: vec![Arc::new(report)],
                browser: Vec::new(),
                image_hash: None,
                integrity: None,
                runs: Runs::default(),
                pending: Items::default(),
                contenu: Vec::new(),
                index: None,
                fuseau: None, numeros: Default::default(),
            };
            let a = build(&snap, &cancel).unwrap();
            let carved_before = a.carving.len();
            if planted {
                let combien = |niveau: &str| a.carving.iter().filter(|c| c.fiabilite == niveau).count();
                assert_eq!((combien("fiable"), combien("partiel")), (1, 1), "{name} : fichiers déposés non retrouvés par le carving");
                // Le volume NTFS a aussi, dans son espace libre, le texte de fichiers effacés.
                assert_eq!(combien("fin_estimee"), if name == "ntfs.img" { 2 } else { 0 }, "{name}");
                // Les fichiers carvés ont leurs résultats : empreintes, signature, balise.
                assert!(a.empreintes.iter().any(|h| a.elements[h.e as usize].chemin.starts_with("/$Carving/Fiables/")), "{name}");
            }
            let mut bytes = Vec::new();
            write(&a, &mut bytes).unwrap();

            // Réouverture : le catalogue est relu du support, sans le carving.
            let fresh = open();
            let r = restore(&fresh, parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
            assert!(r.refused.is_empty(), "{name} : {:?}", r.refused);
            assert_eq!(r.carved, carved_before, "{name} : fichiers carvés");
            assert!(r.pending.is_empty(), "{name} : {} résultat(s) en attente", r.pending.entries());
            assert_eq!(r.invalid, 0, "{name}");
            assert_eq!(r.links_lost, 0, "{name}");
            let ev2 = r.ev.as_ref().unwrap_or(&fresh);
            // Même élément : même chemin, même référence, même nœud tant que l'ordre des traitements est le même.
            let same = |a: Key, b: Key| {
                let (va, vb) = (&ev.volumes[a.0 as usize], &ev2.volumes[b.0 as usize]);
                a.0 == b.0 && va.catalog.path(a.1) == vb.catalog.path(b.1) && va.node(a.1).fs_ref == vb.node(b.1).fs_ref && va.node(a.1).size == vb.node(b.1).size
            };
            assert_eq!(r.found.hashes.len(), hashes.len(), "{name} : empreintes");
            let want: HashMap<Key, &Hashes> = hashes.iter().map(|(k, h)| (*k, h)).collect();
            for (k, h) in &r.found.hashes {
                assert!(same(*k, *k), "{name} : {k:?} n'est plus le même élément");
                assert_eq!(want[k].sha256, h.sha256, "{name} : {k:?}");
            }
            assert_eq!(r.found.idents.len(), idents.len(), "{name} : signatures");
            let want: HashMap<Key, &Ident> = idents.iter().map(|(k, i)| (*k, i)).collect();
            for (k, i) in &r.found.idents {
                assert_eq!(want[k].type_name(), i.type_name(), "{name} : {k:?}");
                assert_eq!((want[k].category, want[k].mismatch, want[k].by_content), (i.category, i.mismatch, i.by_content), "{name} : {k:?}");
            }
            assert_eq!(r.found.entropy.len(), entropy.len(), "{name} : entropie");
            let want: HashMap<Key, &EntropyResult> = entropy.iter().map(|(k, e)| (*k, e)).collect();
            for (k, e) in &r.found.entropy {
                assert_eq!((want[k].verdict, want[k].sampled), (e.verdict, e.sampled), "{name} : {k:?}");
                assert!((want[k].entropy - e.entropy).abs() < 1e-5, "{name} : {k:?}");
            }
            let mut got_tags = r.found.tags.clone();
            got_tags.sort_by_key(|x| x.0);
            assert_eq!(got_tags, tags, "{name} : balises");
            assert_eq!(r.os[0].sections[0].sources.iter().map(|s| s.0).collect::<Vec<_>>(), sources, "{name} : sources de l'analyse");

            // Mauvaise preuve : une empreinte stockée différente (E01) ou une autre taille.
            let mut wrong = parse(&bytes).unwrap();
            match wrong.preuve.empreintes_stockees.first_mut() {
                Some(h) => h.1 = "0".repeat(h.1.len()),
                None => wrong.preuve.taille += 512,
            }
            let r = restore(&fresh, wrong, &cancel, &expander, &|_| {});
            assert!(!r.refused.is_empty() && r.found.hashes.is_empty(), "{name} : preuve différente acceptée");

            // Même taille, mêmes empreintes stockées, mêmes volumes, autre contenu (point 13 de
            // la revue) : refusée par l'empreinte d'identité du début du disque.
            let mut other = parse(&bytes).unwrap();
            assert!(!other.preuve.identite.is_empty(), "{name} : empreintes d'identité enregistrées");
            if let Some(d) = other.preuve.identite.iter_mut().find(|x| !x.debut.is_empty()) {
                d.debut = "0".repeat(64);
                let r = restore(&fresh, other, &cancel, &expander, &|_| {});
                assert!(r.refused.iter().any(|x| x.contains("contenu différent")), "{name} : {:?}", r.refused);
                assert!(r.found.hashes.is_empty(), "{name} : rien n'est appliqué");
            }
        }
    }

    /// Volume LUKS : les résultats pris sur le volume déverrouillé attendent,
    /// au rechargement, que le volume le soit de nouveau ; ils sont gardés à
    /// l'enregistrement en attendant, puis rattachés après le déverrouillage.
    #[test]
    fn resultats_d_un_volume_chiffre_en_attente() {
        let cancel = AtomicBool::new(false);
        let path = fixture("luks1.img");
        let open = || oexplore_engine::open_evidence(&path, &|_, _, _| {}).unwrap();
        let unlocked = Arc::new(open().unlock(0, "phrase secrète", &cancel, &|_, _| {}).unwrap());
        let files = crate::jobs::all_files(&unlocked);
        assert!(!files.is_empty());
        let hashes: Vec<(Key, Hashes)> = files.iter().map(|&k| (k, oexplore_engine::hash::hash_node(&unlocked.volumes[0], k.1, &cancel, &|_, _| {}).unwrap().unwrap())).collect();
        let tags = vec![(files[0], Tag { label: "chiffré".into() })];
        // Une extraction de navigation web dont le fichier est sur le volume chiffré.
        let entry = browser::Entry { kind: browser::Kind::Bookmark, url: "https://exemple.org/".into(), title: "Exemple".into(), time: Some(1_700_000_000), fields: vec![("Dossier", "Barre".into())], image: None };
        let source = BrowserSource {
            key: files[0],
            path: unlocked.volumes[0].catalog.path(files[0].1),
            extract: browser::Extract { artifact: browser::Artifact { browser: Browser::Firefox, store: browser::Store::FirefoxPlaces, profile: "p".into(), origin: browser::Origin::Folder }, entries: vec![entry], notes: Vec::new() },
        };
        let browser = vec![Arc::new(BrowserReport { title: "toute l'image".into(), sources: vec![source], failures: Vec::new(), folders: Vec::new() })];
        let snap = |ev: Arc<Evidence>, hashes: Vec<(Key, Hashes)>, tags: Vec<(Key, Tag)>, browser: Vec<Arc<BrowserReport>>, pending: Items| Snapshot {
            ev,
            hashes,
            tags,
            tag_names: Vec::new(),
            idents: Vec::new(),
            entropy: Vec::new(),
            os: Vec::new(),
            browser,
            image_hash: None,
            integrity: None,
            runs: Runs::default(),
            pending,
            contenu: Vec::new(),
            index: None,
            fuseau: None, numeros: Default::default(),
        };
        let a = build(&snap(unlocked.clone(), hashes.clone(), tags, browser, Items::default()), &cancel).unwrap();
        assert_eq!(a.navigation_web.len(), 1);
        let mut bytes = Vec::new();
        write(&a, &mut bytes).unwrap();

        // Rechargement : le volume est de nouveau verrouillé, tout attend.
        let locked = Arc::new(open());
        let r = restore(&locked, parse(&bytes).unwrap(), &cancel, &expander, &|_| {});
        assert!(r.refused.is_empty(), "{:?}", r.refused);
        assert!(r.found.hashes.is_empty() && r.found.tags.is_empty());
        assert_eq!(r.pending.empreintes.len(), hashes.len());
        assert!(r.navigation.is_empty(), "l'extraction de navigation attend le déverrouillage");
        assert_eq!(r.pending.navigation_web.len(), 1);
        assert_eq!(r.pending_locked, hashes.len() + 2);

        // Enregistrée de nouveau avant le déverrouillage : rien ne se perd.
        let again = build(&snap(locked.clone(), Vec::new(), Vec::new(), Vec::new(), r.pending.clone()), &cancel).unwrap();
        assert_eq!((again.empreintes.len(), again.balises.len(), again.navigation_web.len()), (hashes.len(), 1, 1));

        // Déverrouillé : tout est rattaché, au même fichier.
        let reopened = locked.unlock(0, "phrase secrète", &cancel, &|_, _| {}).unwrap();
        let r = retry(&reopened, r.pending, &cancel, &expander, &|_| {});
        assert!(r.pending.is_empty(), "{} en attente", r.pending.entries());
        let mut got = r.found.hashes.clone();
        got.sort_by_key(|x| x.0);
        for ((k1, h1), (k2, h2)) in hashes.iter().zip(&got) {
            assert_eq!(unlocked.volumes[0].catalog.path(k1.1), reopened.volumes[0].catalog.path(k2.1));
            assert_eq!(h1.sha256, h2.sha256);
        }
        assert_eq!(r.found.tags.len(), 1);
        assert_eq!(r.navigation.len(), 1);
        let src = &r.navigation[0].sources[0];
        assert_eq!(reopened.volumes[0].catalog.path(src.key.1), unlocked.volumes[0].catalog.path(files[0].1));
        assert_eq!(src.extract.entries[0].fields, vec![("Dossier", "Barre".to_string())]);
        // La provenance est gardée : une copie hors de l'emplacement habituel le reste.
        assert_eq!(src.extract.artifact.origin, browser::Origin::Folder);
    }
}

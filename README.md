# OExplore

**Visionneuse forensique d'images disque, écrite en Rust.** OExplore ouvre une
image disque, un disque ou un dossier, et montre tout ce qu'ils contiennent :
volumes, fichiers effacés, espace non alloué, contenu des archives, des
courriels et des bases de données, traces laissées par le système et les
navigateurs. La preuve n'est jamais modifiée.

[![Licence : LGPL v3 ou ultérieure](https://img.shields.io/badge/licence-LGPL--3.0--or--later-blue.svg)](COPYING.LESSER)
![Rust](https://img.shields.io/badge/Rust-1.97-orange.svg)
[![Intégration continue](https://github.com/pi4n6/OExplore/actions/workflows/ci.yml/badge.svg)](https://github.com/pi4n6/OExplore/actions/workflows/ci.yml)
![Systèmes : Windows, Linux, macOS](https://img.shields.io/badge/syst%C3%A8mes-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)

*[English version](README.en.md)*

![OExplore : une image NTFS ouverte, avec la liste des fichiers, les propriétés de la MFT et le journal des empreintes](docs/capture.png)

> **État : version 0.3.0, en développement.** OExplore n'a pas encore été
> validé par un laboratoire. Avant de vous en servir dans une affaire,
> comparez ses résultats à ceux d'un outil de référence (voir
> [Limites](#limites)).

> [!WARNING]
> **Avertissement.** Le logiciel OExplore et son créateur ne sont en aucun cas
> responsables des dommages ou des erreurs pouvant résulter de l'utilisation
> du logiciel. Malgré le soin apporté à sa réalisation, il appartient à
> chacun de vérifier le code source avant de l'utiliser.
>
> Ce texte s'affiche au premier lancement d'OExplore, et reste dans
> *Aide > À propos d'OExplore*.

## Sommaire

- [Pourquoi OExplore](#pourquoi-oexplore)
- [Fonctions](#fonctions)
- [Garanties forensiques](#garanties-forensiques)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Qualité et validation](#qualité-et-validation)
- [Limites](#limites)
- [Organisation du dépôt](#organisation-du-dépôt)
- [Contribuer](#contribuer)
- [Licence](#licence)

## Pourquoi OExplore

- **Un seul programme, sans installation ni dépendance.** L'application lit
  elle-même les formats d'images, les systèmes de fichiers, les archives, les
  documents et la plupart des vidéos. ffmpeg et libmpv sont facultatifs.
- **Hors ligne.** Aucune requête réseau. Les bibliothèques réseau sont
  interdites dans l'arbre des dépendances.
- **Exact et transparent.** Ce qui n'a pas pu être lu est compté et signalé.
  Une date dit si elle est en UTC, à l'heure locale ou d'un fuseau inconnu. Un
  type déduit du nom plutôt que du contenu le dit.
- **Robuste face aux données piégées.** Les tailles et les comptes lus dans la
  preuve sont bornés, les débordements arithmétiques sont vérifiés même en
  version optimisée, et chaque analyseur est isolé.
- **Windows, Linux et macOS**, en français ou en anglais (anglais par défaut),
  thème clair ou sombre.

## Fonctions

### Supports lus

| Type | Formats |
|---|---|
| Images brutes | dd, raw, img, bin ; séries découpées (`.001`, `.aa`…) |
| Images forensiques | E01 et Ex01 (EnCase, FTK Imager, SMART), avec leurs métadonnées, leurs empreintes et la somme de contrôle de chaque bloc ; AFF4 (physique et logique) |
| Disques virtuels | VHD (fixe, dynamique), VHDX, VMDK (clairsemé, plat, streamOptimized), QCOW2 (v2, v3, zlib, zstd), VDI, DMG (UDIF compressé) |
| Supports optiques | ISO 9660 (Joliet, Rock Ridge, El Torito), images hybrides |
| Poste d'examen | disque ou volume lu en direct, en lecture seule ; dossier lu en bas niveau ; dossier lu en mode logique, à travers le système, sans télécharger les fichiers restés en ligne (OneDrive, iCloud) |

### Volumes et systèmes de fichiers

- Tables de partitions **MBR**, **GPT** et **APM**, disques dynamiques Windows
  (LDM) ; reste d'un ancien partitionnement signalé.
- **Espaces cachés** : zones hors des partitions, et place laissée après la fin
  d'un système de fichiers ou d'un ISO, montrées comme des volumes et fouillées
  par le carving.
- **NTFS** : `$FILE_NAME`, liens physiques, flux alternatifs, slack `$I30` et
  de la MFT, `$UsnJrnl`, compression LZNT1 et WOF (CompactOS), propriétaire
  (SID), repli sur `$MFTMirr`.
- **FAT12/16/32** et **exFAT**, avec la reconstruction des fichiers effacés
  fragmentés et la comparaison des copies de la FAT.
- **ext2/3/4** : extents, htree, attributs étendus, sommes de contrôle,
  propriétaire et droits.
- **HFS+** et **APFS** : conteneurs, volumes, compression decmpfs, attributs
  étendus (provenance d'un téléchargement, quarantaine…).
- Fichiers effacés, orphelins et espace non alloué, partout où le système de
  fichiers le permet.

### Chiffrement

- **FileVault** (APFS) : mot de passe d'un utilisateur ou clé de secours.
- **LUKS1** et **LUKS2** : phrase de passe (PBKDF2 ou Argon2).
- **Archives ZIP** (ZipCrypto, AES de WinZip) et **7-Zip** (AES-256) chiffrées.
- Un volume BitLocker se lit en **mode logique**, une fois déverrouillé par le
  système.

### Identification des fichiers

**490 formats** reconnus par leur contenu, et non par leur extension :
Windows, Linux, macOS, Android, iOS et formats communs. Une extension qui
contredit le contenu est signalée, comme une signature attendue absente
(profil d'un fichier chiffré par un rançongiciel). La liste complète, et la
façon dont chaque format est reconnu, est dans
[`SIGNATURES.md`](SIGNATURES.md).

### Objets enfants

Le contenu des conteneurs est rangé sous eux dans l'arborescence, sans rien
écrire, à toute profondeur :

- archives et flux compressés : ZIP, 7-Zip, TAR, gzip, bzip2, XZ, LZMA, lzip,
  Zstandard, LZ4, Snappy, LZFSE ;
- images disque et disques virtuels trouvés dans la preuve ;
- documents : fichiers OLE (Office 97-2003), OOXML, OpenDocument, PDF, RTF ;
- courriels : EML, mbox, EMLX, MSG, boîtes **PST** et **OST** d'Outlook, avec
  leurs pièces jointes ;
- bases SQLite, avec les **enregistrements effacés reconstitués** (pages
  libres, zones non allouées, versions antérieures au journal WAL).

### Analyses

- **Système installé** : Windows (registre, Prefetch, LNK, Jump Lists,
  ShellBags, SRUM, Amcache, journaux d'événements, `$LogFile`, `$J`,
  corbeille, tâches planifiées), Linux (comptes, wtmp/btmp, auth.log,
  historiques, cron, systemd, paquets, SSH), macOS (KnowledgeC, quarantaine,
  TCC, LaunchAgents, Wi-Fi, FSEvents), Android et iOS (SMS, appels, contacts,
  WhatsApp). Les volumes sans système (clé USB, disque de données) sont
  fouillés pour les traces des systèmes qui s'en sont servis.
- **Navigation web** : historique, cookies, téléchargements, cache, favicons,
  favoris, onglets ouverts et recherches de Chrome, Edge, Brave, Opera,
  Vivaldi, DuckDuckGo, Samsung Internet, Firefox, Tor, Safari et Internet
  Explorer.
- **Pair à pair** : torrents et reprises des clients BitTorrent, eMule et
  aMule, Kademlia, Shareaza, Ares, LimeWire, DC++.
- **Recherche dans le contenu** : index du texte des fichiers (documents
  bureautiques compris), recherche de mots, de listes de termes ou
  d'expressions régulières.
- **Empreintes** MD5, SHA-1, SHA-256 des fichiers et de l'image entière,
  comparées à celles que l'image stocke ; jeux d'empreintes importés (NSRL,
  fichiers recherchés).
- **Entropie** : détection des fichiers chiffrés.
- **Carving** : récupération par structure de tous les formats reconnus à leur
  contenu, avec un valideur par format.
  Rien n'est réparé ni deviné, et chaque fichier retrouvé porte sa fiabilité.
- **Icônes et logos** détectés, pour les écarter de la vue.
- **Traitements automatiques**, enchaînés à l'ouverture selon les réglages.

### Visionneuses

- Vue hexadécimale, texte, propriétés détaillées (position dans l'image,
  extents, dates MACB).
- Images (JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, HEIC, AVIF) et leurs données
  EXIF ; PDF ; courriels ; exécutables PE.
- **Vignettes vidéo sans ffmpeg** : la crate `images-cles` décode elle-même,
  en Rust sûr, les images clés de H.264, HEVC, MPEG-1/2, MPEG-4 Part 2, H.263,
  DivX 3, WMV 7/8/9, VC-1, VP6, VP8, VP9, AV1, Theora, RealVideo, ProRes, DV,
  Cinepak et MJPEG, dans MP4, MOV, Matroska, AVI, MPEG-TS, MPEG-PS, FLV, ASF,
  RealMedia, Ogg, MXF, Dahua… Chaque image garde sa provenance (piste,
  position, empreinte).
- Lecture des vidéos par libmpv, si elle est présente.

### Méthode d'examen

- **Balises** posées sur les fichiers et les dossiers (Ctrl+1 à Ctrl+9).
- **Affaire** enregistrée et rechargée, sous son n° de procédure et son n°
  d'affaire : la preuve est contrôlée, puis tous les résultats sont rétablis.
- **Rapport d'examen** en PDF ou HTML : la preuve, les traitements effectués et
  ceux qui ne l'ont pas été, les éléments balisés, avec la copie de leurs
  fichiers.
- **Export** des éléments choisis, à plat ou avec l'arborescence, avec un CSV
  des colonnes affichées et le SHA-256 de chaque copie ; liste en CSV ou en
  bodyfile (The Sleuth Kit, mactime).
- **Fuseau horaire** de chaque preuve et format des dates réglables.

## Garanties forensiques

- **Lecture seule.** La preuve et les disques lus en direct ne sont ouverts
  qu'en lecture. Toute destination d'écriture (export, carving, rapport) est
  contrôlée : jamais sur la preuve, jamais sur le support examiné, liens
  symboliques et physiques compris.
- **Rien n'est écrasé.** Un fichier exporté ou un manifeste qui existe déjà
  est gardé ; la copie reçoit un autre nom.
- **Aucun octet inventé.** Une lecture incomplète (image tronquée, secteur
  illisible, segment manquant) est signalée dans le journal, le manifeste et
  les empreintes.
- **Outils externes confinés.** ffmpeg, ffprobe et les lecteurs reçoivent
  des listes blanches de protocoles et de formats, perdent les droits
  d'administrateur sous Linux et macOS, et sont confinés : Landlock et seccomp sous Linux, `sandbox-exec` sous
  macOS, Job Object sous Windows. Le **mode strict** les écarte tous.
- **Secrets.** Les mots de passe ne sont ni journalisés ni écrits ; ils sont
  effacés de la mémoire après usage.
- **Version traçable.** La version et le commit figurent dans « À propos »,
  les manifestes, les rapports et `oexplore-cli --version`.

## Installation

### Télécharger

Chaque version publiée propose, dans les
[Releases](https://github.com/pi4n6/OExplore/releases), une archive par
système :

| Système | Fichier | Exécutables |
|---|---|---|
| Windows 10 ou 11, x86-64 | `OExplore-<version>-windows-x86_64.zip` | `oexplore.exe`, `oexplore-cli.exe`, `oexplore-carve.exe` |
| macOS 11 ou plus récent, Apple Silicon et Intel | `OExplore-<version>-macos.zip` | `OExplore.app`, `oexplore-cli`, `oexplore-carve` |
| Linux x86-64, glibc 2.35 ou plus récente (Ubuntu 22.04, Debian 12 et suivantes) | `OExplore-<version>-linux-x86_64.tar.gz` | `oexplore`, `oexplore-cli`, `oexplore-carve` |

Chaque archive contient aussi les licences, les mentions des composants tiers
(`THIRD-PARTY-LICENSES.txt`) et une fiche de compilation (`COMPILATION.txt` :
commit, version de Rust, empreintes des exécutables). Décompressez-la où vous
voulez, par exemple sur un support de l'examinateur : rien ne s'installe.

Les exécutables ne sont pas signés par un éditeur reconnu (cette signature est
payante). Au premier lancement :

- **Windows** : SmartScreen affiche « Windows a protégé votre ordinateur ».
  Cliquez sur *Informations complémentaires*, puis sur *Exécuter quand même*.
- **macOS** : le système refuse d'abord d'ouvrir l'application. Ouvrez
  *Réglages Système > Confidentialité et sécurité*, puis cliquez sur *Ouvrir
  quand même*. Jusqu'à macOS 14, un clic droit sur l'application, puis
  *Ouvrir*, suffit. En ligne de commande : `xattr -dr com.apple.quarantine
  OExplore.app`.
- **Linux** : `tar xzf OExplore-<version>-linux-x86_64.tar.gz`, puis
  `./oexplore`. L'interface demande les bibliothèques graphiques d'un poste de
  bureau (libxkbcommon, Wayland ou X11, OpenGL).

### Vérifier un téléchargement

Avant de vous fier à un outil d'examen, vérifiez qu'il provient de ce dépôt.
Chaque version publie `SHA256SUMS.txt`, les empreintes de ses archives, et une
attestation de provenance signée : quel workflow a produit l'archive, et à
partir de quel commit.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing      # Linux
shasum -a 256 OExplore-<version>-macos.zip        # macOS, à comparer
gh attestation verify OExplore-<version>-linux-x86_64.tar.gz -R pi4n6/OExplore
```

Sous Windows : `Get-FileHash OExplore-<version>-windows-x86_64.zip` dans
PowerShell, à comparer à `SHA256SUMS.txt`. La dernière commande demande
[GitHub CLI](https://cli.github.com).

Les exécutables Linux sont reproductibles : recompilés depuis le même commit,
dans le même environnement (conteneur `ubuntu:22.04`, Rust de
`rust-toolchain.toml`), ils donnent les empreintes inscrites dans
`COMPILATION.txt`. La marche à suivre figure à la fin de ce fichier.

### Compiler depuis les sources

Prérequis :

- [Rust](https://rustup.rs), installé avec rustup. La version utilisée,
  Rust 1.97, est fixée dans `rust-toolchain.toml` : rustup la télécharge
  d'elle-même à la première compilation.
- Linux : les bibliothèques de développement de l'interface.

  ```sh
  sudo apt install libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev \
      libxrandr-dev libxi-dev libgl1-mesa-dev
  ```

- Windows : les outils de compilation C++ de Visual Studio (MSVC).
- macOS : les outils en ligne de commande de Xcode.

Compilation :

```sh
git clone https://github.com/pi4n6/OExplore.git
cd OExplore
cargo build --release --locked
```

Les exécutables sont dans `target/release/` :

| Exécutable | Rôle |
|---|---|
| `oexplore` | l'application |
| `oexplore-cli` | moteur en ligne de commande (résumé, liste, extraction, recherche, empreintes, analyse du système) |
| `oexplore-carve` | carving en ligne de commande, avec manifeste |

### Outils facultatifs

Placez **ffmpeg** et **libmpv** sur le poste d'examen, ou indiquez leur
emplacement dans *Réglages > Paramètres… > Outils externes*. Sans eux,
OExplore fonctionne : seules la lecture des vidéos et les vignettes des
formats que `images-cles` ne décode pas manquent.

## Utilisation

### Application

```sh
oexplore                  # ouvre l'interface
oexplore image.E01        # ouvre directement une image
```

1. *Fichier > Ouvrir une image…* (ou un disque du poste, ou un dossier). La
   lecture directe d'un disque demande les droits d'administrateur.
2. Lancez les traitements du menu *Traitements* : identification des types,
   extraction des objets enfants, indexation, analyse du système, navigation
   web, empreintes, carving… Ou réglez les *traitements automatiques*.
3. Filtrez, parcourez, balisez, puis exportez ou produisez le rapport
   d'examen.

Le manuel est dans l'application (*Aide > Manuel*). La langue se change dans
*Aide > Langue*.

### Ligne de commande

```sh
oexplore-cli image.E01                    # volumes de l'image
oexplore-cli image.E01 ls 2               # arborescence du volume 2
oexplore-cli image.E01 cat 2 /chemin/fichier > fichier
oexplore-cli image.E01 grep 2 "mot"       # recherche dans le contenu
oexplore-cli image.E01 hash               # empreintes, comparées à celles stockées
oexplore-cli image.E01 os                 # analyse des systèmes installés
oexplore-cli image.dd usn 2               # journal USN du volume 2
oexplore-cli --enfants image.E01 ls 2     # avec le contenu des archives
printf 'phrase' | oexplore-cli --mdp - luks.img ls   # volume LUKS
oexplore-cli devices                      # disques du poste
oexplore-cli formats                      # formats reconnus (Markdown)
oexplore-carve image.dd 2 dossier/        # carving du volume 2, avec manifeste
```

Codes de sortie : 0 tout est complet ; 2 usage ou destination refusée ;
3 lecture incomplète ; 4 empreintes différentes de celles stockées.

## Qualité et validation

- **806 essais**, dont beaucoup portent sur des images disque et des vidéos
  fabriquées par les outils de référence (mkntfs, mke2fs, mtools, cryptsetup, qemu-img, genisoimage,
  xorriso, ffmpeg, x264, JM…), dont les valeurs attendues ont été relevées
  avec The Sleuth Kit, ntfs-3g, qemu-img ou ffmpeg. Les scripts de
  fabrication sont dans `crates/*/tests/fixtures/fabrication/`.
- **Robustesse** : images et conteneurs altérés au hasard à chaque
  intégration (graine rejouable) ; huit cibles de **fuzzing** (`fuzz/`).
- **Intégration continue** sous Linux, Windows et macOS : compilation, essais,
  clippy sans avertissement.
- **Chaîne d'approvisionnement** : `cargo deny` (vulnérabilités RustSec,
  licences, sources), `cargo vet`, inventaire des composants (SBOM
  CycloneDX), compilation reproductible vérifiée.
- Les décodeurs vidéo sont comparés image par image aux décodeurs de
  référence (ffmpeg, libdav1d, HM, JM).

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
outils/dependances.sh   # cargo deny, système par système
cargo +nightly fuzz run systemes_de_fichiers   # cargo install cargo-fuzz
```

## Limites

- **Non pris en charge** : images L01, Lx01, AD1 et AFF d'avant AFF4 (refusées,
  avec la marche à suivre), clichés instantanés (VSS), déverrouillage de
  BitLocker (mode logique seulement), parcours UDF (reconnu seulement), LVM,
  RAID, XFS, Btrfs, ReFS, F2FS, journal jbd2, rejeu des journaux ESE. Dans les
  archives, Deflate64 (ZIP et 7-Zip) et PPMd (ZIP) ne sont pas décompressés :
  les fichiers concernés sont listés, et l'archive est signalée.
- **Linux** : l'interface n'est pas lisible par les lecteurs d'écran (Orca). Le
  module qui le permettait ouvrait un accès aux textes affichés à tous les
  programmes de la session ; il reste présent sous Windows et macOS.
- **Windows et macOS** : le développement et les essais se font surtout sous
  Linux. Sous Windows et macOS, l'intégration continue compile OExplore et
  fait passer ses essais.
- **Validation** : OExplore n'a pas été évalué par un laboratoire accrédité.
  Comme pour tout outil, la validation dans votre cadre (ISO/IEC 17025,
  procédures internes) vous revient.
- Un fichier PST piégé peut encore arrêter l'application, par un défaut de la
  bibliothèque d'origine de Microsoft (`outlook-pst`) : pour trois types de
  valeurs, elle réserve la mémoire d'après un compteur lu dans le fichier.

## Organisation du dépôt

```
crates/
  engine/        moteur : sources, volumes, systèmes de fichiers, signatures,
                 conteneurs, analyses ; oexplore-cli, oexplore-carve
  app/           application (egui) : interface, visionneuses, rapports
  images-cles/   images clés des vidéos, décodées en Rust sûr
fuzz/            cibles de fuzzing (cargo-fuzz)
supply-chain/    relectures des dépendances (cargo vet)
outils/          compilation reproductible, emballage des versions
.github/         intégration continue, publication des versions
docs/            capture d'écran
SIGNATURES.md    formats reconnus par signature
rust-toolchain.toml  version de Rust utilisée
about.toml       mentions de licence des dépendances (cargo about)
```

## Contribuer

Les contributions sont les bienvenues : voir
[`CONTRIBUTING.md`](CONTRIBUTING.md). Le code, les commentaires et la
documentation sont en français ; les tickets peuvent être en anglais.

Une faille de sécurité se signale en privé : voir [`SECURITY.md`](SECURITY.md).
Ne joignez jamais une vraie preuve à un ticket.

## Licence

Copyright © 2026 pi4n6.

OExplore est un logiciel libre, sous **GNU LGPL version 3 ou ultérieure**
(`LGPL-3.0-or-later`) : voir [`COPYING.LESSER`](COPYING.LESSER) et
[`COPYING`](COPYING). Il est fourni sans aucune garantie.

Plusieurs décodeurs vidéo sont écrits d'après [FFmpeg](https://ffmpeg.org)
(LGPL 2.1 ou ultérieure). Les composants tiers et leurs licences sont listés
dans [`NOTICE.md`](NOTICE.md) et
[`crates/images-cles/NOTICE.md`](crates/images-cles/NOTICE.md).

## Auteur

OExplore est créé par pi4n6, avec l'aide de l'IA Claude (Anthropic).

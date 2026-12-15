# Licence et composants tiers

## Licence d'OExplore

Copyright © 2026 pi4n6.

OExplore est un logiciel libre : vous pouvez le redistribuer et le modifier
selon les termes de la **GNU Lesser General Public License**, telle que
publiée par la Free Software Foundation, **version 3** de la licence ou (à
votre choix) toute version ultérieure.

OExplore est distribué dans l'espoir qu'il sera utile, mais **SANS AUCUNE
GARANTIE**, sans même la garantie implicite de qualité marchande ou
d'adéquation à un usage particulier. Voir la GNU Lesser General Public License
pour plus de détails.

La LGPL 3 est rédigée comme un ensemble de permissions ajoutées à la GNU
General Public License, version 3. Les deux textes sont joints :

- [`COPYING.LESSER`](COPYING.LESSER) : GNU LGPL, version 3 ;
- [`COPYING`](COPYING) : GNU GPL, version 3.

Identifiant SPDX : `LGPL-3.0-or-later`. Il vaut pour tout le dépôt : les trois
crates (`oexplore`, `oexplore-engine`, `oexplore-images-cles`), les cibles de
fuzzing, les scripts et la documentation, sauf les composants tiers listés
plus bas, qui gardent leur licence.

## Diffuser OExplore

Ce résumé ne remplace pas la licence.

- **Sources.** Vous pouvez copier et diffuser les sources, modifiées ou non, à
  condition de garder cette notice, les fichiers de licence et les mentions des
  auteurs, et de dater et décrire vos modifications.
- **Exécutable.** Qui diffuse un exécutable d'OExplore doit donner accès aux
  sources qui le produisent, sous la même licence, par exemple par un lien vers
  le dépôt au commit compilé. La version et le commit figurent dans « À propos »
  et dans `oexplore-cli --version`.
- **Version modifiée.** Elle reste sous LGPL 3 ou ultérieure. Ses fenêtres
  doivent continuer d'afficher la mention de licence et l'absence de garantie
  (fenêtre « À propos »).
- **Bibliothèques.** Un programme qui se sert de `oexplore-engine` ou de
  `oexplore-images-cles` sans les modifier peut avoir sa propre licence. Il
  doit permettre de les remplacer par une version modifiée, ce qui suppose de
  fournir ses fichiers objets ou ses sources (section 4 de la LGPL 3). En Rust,
  dont la liaison est statique, le plus simple est de publier ses sources.

## Code repris d'autres projets

Plusieurs décodeurs vidéo de `crates/images-cles` sont écrits d'après FFmpeg
6.1.1 (LGPL 2.1 ou ultérieure) et en reprennent les tables : VC-1 et WMV 9,
VP6, VP8, VP9, Theora, RealVideo 1 à 10, H.263, MPEG-4 de Microsoft et WMV
7/8, Apple ProRes, DV, Cinepak, et la transformée « simple » (`idct.rs`).
La liste des fichiers, de leurs sources dans FFmpeg et des auteurs de
celles-ci est dans
[`crates/images-cles/NOTICE.md`](crates/images-cles/NOTICE.md).

## Composants tiers fournis

| Composant | Où | Licence |
|---|---|---|
| Polices Atkinson Hyperlegible Next et Mono (© 2020 Braille Institute of America) | `crates/app/assets/` | SIL Open Font License 1.1 (`crates/app/assets/OFL.txt`) |
| Polices par défaut d'egui, par la crate `epaint_default_fonts` : Ubuntu Light, Hack, Noto Emoji, Emoji Icon Font | intégrées à l'exécutable | Ubuntu Font Licence 1.0 ; MIT et Bitstream Vera (Hack) ; SIL OFL 1.1 (Noto Emoji) ; MIT (Emoji Icon Font) |
| Base des fuseaux horaires IANA, par la crate `jiff-tzdb` | intégrée à l'exécutable | domaine public (données) ; crate Unlicense ou MIT |
| `outlook-pst-ost` 1.3.0 : copie non officielle d'`outlook-pst` de Microsoft, avec le format OST | dépendance | MIT ; différences avec l'original relues, version figée (`=1.3.0`) |
| Autres dépendances Rust (crates.io) | dépendances | MIT, Apache-2.0, BSD, ISC, Zlib, Unicode, CC0… : liste autorisée dans `deny.toml`, vérifiée par `cargo deny` ; inventaire dans les SBOM de l'intégration continue |

Un exécutable d'OExplore contient ces dépendances. Qui le diffuse doit y
joindre leurs mentions de licence. Les archives publiées sur GitHub les
joignent dans `THIRD-PARTY-LICENSES.txt`, produit par `cargo about`
(configuration `about.toml`, modèle `outils/licences-tierces.hbs`) ; les SBOM
CycloneDX de l'intégration continue en donnent aussi la liste.

## Outils externes non fournis

OExplore peut se servir de **ffmpeg** (et ffprobe) et de **libmpv**, s'ils
sont présents sur le poste d'examen. Ils servent à lire les vidéos et à faire
les vignettes des formats que `images-cles` ne décode pas. Ils ne sont ni
fournis ni nécessaires. Ils sont lancés confinés, et le mode strict les
écarte.

Qui diffuse OExplore avec ces outils doit respecter leurs licences : FFmpeg est
sous LGPL 2.1 ou ultérieure, ou sous GPL selon ses options de compilation ;
mpv est sous GPL 2 ou ultérieure, ou sous LGPL 2.1 ou ultérieure s'il est
compilé avec `-Dgpl=false`.

## Brevets

Certains formats que lit OExplore peuvent être couverts par des brevets dans
certains pays, notamment les formats vidéo (H.264, HEVC, MPEG-2, MPEG-4 Part 2,
VC-1). La LGPL ne donne aucune licence sur les brevets de tiers. Chaque
contributeur accorde seulement une licence sur ses propres brevets (section 11
de la GPL 3).

## Marques

Les noms de produits et de formats cités (Windows, macOS, iOS, Android,
Outlook, EnCase, QuickTime, etc.) appartiennent à leurs propriétaires. Leur
mention ne dit rien d'un lien avec eux.

## Échantillons d'essai

Les images disque, archives et vidéos d'essai de `crates/*/tests/fixtures/`
sont fabriquées pour le projet par les scripts de `fabrication/`, à partir de
mires et de contenus synthétiques. Elles sont sous la licence du projet. Les
échantillons d'artefacts tirés de dépôts publics (regipy, plaso, outils d'Eric
Zimmerman, evtx) ne sont pas fournis : voir `crates/engine/tests/os_echantillons.rs`.

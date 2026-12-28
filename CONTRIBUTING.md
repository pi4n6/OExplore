# Contribuer à OExplore

*English: contributions are welcome. Code, comments and notes are written in
French; issues and pull requests may be in English. By contributing, you agree
that your work is published under the LGPL 3.0 or later.*

Merci de votre intérêt. OExplore sert à des examens dont les résultats peuvent
être produits en justice : l'exactitude passe avant les fonctions.

## Principes

- **La preuve n'est jamais modifiée.** Tout ce qui lit une image, un disque ou
  un dossier le fait en lecture seule. Une destination d'écriture passe par la
  garde du moteur (`oexplore_engine::garde`).
- **Rien n'est inventé ni caché.** Un octet illisible est compté et signalé,
  jamais remplacé en silence. Une date dit sa base (UTC, heure locale, fuseau
  inconnu). Une valeur déduite du nom plutôt que du contenu le dit.
- **Les données lues sont hostiles.** Toute taille, tout compte ou tout
  décalage lu dans un fichier est borné avant de servir. Pas de panique, pas
  d'allocation dimensionnée par la preuve, pas de boucle sans fin.
- **Hors ligne.** OExplore ne fait aucune requête réseau ; `deny.toml` interdit
  les bibliothèques réseau.

## Avant d'ouvrir une demande de fusion

```sh
cargo build --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
outils/dependances.sh   # cargo deny, système par système
```

L'intégration continue refait ces vérifications sous Linux, Windows et macOS,
ainsi que `cargo vet`, la compilation reproductible et l'essai de robustesse.

Ces commandes utilisent la version de Rust fixée dans `rust-toolchain.toml`,
la même que l'intégration continue : un avertissement de Clippy vu chez vous
est celui que verra l'intégration continue, et inversement.

- Chaque correction ou fonction a son essai. Pour un format, l'essai porte sur
  un échantillon fabriqué par un outil de référence, avec le script de
  fabrication dans `tests/fixtures/fabrication/`, et les valeurs attendues
  relevées avec un autre outil (The Sleuth Kit, qemu-img, ffmpeg…).
- Chaque demande de fusion décrit ce qui change, ce qui est vérifié et ce
  qui ne l'est pas.
- Une nouvelle dépendance doit être justifiée (commentaire dans `Cargo.toml`)
  et passer `cargo deny` et `cargo vet`. Une dépendance qui lit la preuve est
  relue.
- Une signature de format ajoutée à `crates/engine/src/sig/table.rs` l'est
  aussi à `SIGNATURES.md` (un essai vérifie la concordance).
- Les textes de l'interface passent par `tr!` (français, puis anglais).

## Licence et code repris

OExplore est sous **LGPL 3 ou ultérieure** (`COPYING.LESSER`, `COPYING`).
En proposant une contribution, vous acceptez qu'elle soit publiée sous cette
licence.

Code d'autres projets :

- **accepté** : licences permissives (MIT, Apache-2.0, BSD, ISC, Zlib…), LGPL 3,
  ou LGPL 2.1 « ou ultérieure » (FFmpeg, bibliothèques libyal…), avec la
  mention de l'origine ;
- **refusé** : GPL, sous toutes ses versions (elle ferait passer tout OExplore
  sous GPL), et LGPL 2.1 seule, sans « ou ultérieure ».

Tout code traduit ou repris d'un autre projet se déclare dans le `NOTICE.md`
de la crate concernée (pour FFmpeg : `crates/images-cles/NOTICE.md`), avec
les fichiers d'origine et leurs auteurs.

## Échantillons

Ne versez jamais une vraie preuve dans le dépôt, dans un ticket ou dans une
demande de fusion, même anonymisée. Les échantillons sont fabriqués pour le
projet, à partir de contenus synthétiques. Le `.gitignore` refuse par défaut
les images disque et les vidages mémoire hors de `tests/fixtures/`.

## Signaler une faille

Voir [`SECURITY.md`](SECURITY.md) : jamais dans un ticket public.

## Publier une version

Réservé au mainteneur.

1. Changer `version` dans `[workspace.package]` du `Cargo.toml` racine (par
   exemple `0.3.0`), puis `cargo build` pour mettre `Cargo.lock` à jour.
2. Envoyer ce changement et attendre que l'intégration continue soit verte.
3. Sur GitHub : *Releases > Draft a new release*, étiquette `v0.3.0` (le `v`
   suivi du numéro de `Cargo.toml`), cible `main`, puis *Publish release*.
4. Le workflow *Publication* compile les archives pour Linux, Windows et
   macOS et les joint à la version, avec `SHA256SUMS.txt` et une attestation
   de provenance. Il refuse une étiquette qui ne correspond pas à
   `Cargo.toml`. Si un système manque (par exemple faute de machine macOS
   disponible chez GitHub), les autres archives sont tout de même jointes :
   *Re-run failed jobs* sur l'exécution ajoute ensuite la manquante. Pour
   refaire tous les fichiers d'une version : *Actions > Publication > Run
   workflow*, avec son étiquette. La machine macOS est Intel par défaut ; ce
   formulaire permet de choisir Apple Silicon (`macos-15`). Les deux
   produisent la même application universelle.

Mettre à jour `CARGO_ABOUT_VERSION` dans
`.github/workflows/publication.yml` se fait comme une mise à jour de
dépendance : relire ce qui change dans `THIRD-PARTY-LICENSES.txt`.

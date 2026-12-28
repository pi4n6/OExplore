#!/bin/sh
# Politique des dépendances (deny.toml), vérifiée pour chaque système visé, l'un
# après l'autre. Lancé sans système, `cargo deny check` réunit les quatre en un
# seul graphe : il y voit des dépendances qu'aucun n'a. C'est le cas de `zbus`
# (D-Bus, Linux), que la bibliothèque d'accessibilité de Windows et de macOS
# demanderait sous Linux, où OExplore ne l'emploie pas.
#
# Usage : outils/dependances.sh [options de `cargo deny check` …]
set -eu
cd "$(dirname "$0")/.."
for systeme in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc x86_64-apple-darwin aarch64-apple-darwin; do
  echo "== $systeme"
  cargo deny --all-features --target "$systeme" check "$@"
done

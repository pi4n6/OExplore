#!/bin/sh
# Vérifie que la compilation est reproductible : le même code source, compilé
# deux fois dans deux dossiers différents, doit donner des exécutables
# identiques à l'octet près. C'est ce qui permet à un tiers de vérifier qu'un
# exécutable livré provient bien du code publié (validation de l'outil).
#
# Les chemins propres à la machine (dossier du dépôt, dossier de compilation,
# cache de cargo) sont effacés des exécutables par --remap-path-prefix. Le
# dossier de compilation compte : des dépendances de l'interface (liaisons
# EGL et GLX de glutin) incluent du code généré dans OUT_DIR, dont le chemin
# finit dans les messages de panique. La date de compilation n'y figure pas ;
# le commit est celui du dépôt (OEXPLORE_COMMIT).
#
# Usage : outils/compilation-reproductible.sh [paquet:exécutable …]
# Par défaut : oexplore-engine:oexplore-cli et oexplore:oexplore.
# OEXPLORE_GARDER=1 garde les deux compilations pour les comparer à la main.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
cibles=${*:-"oexplore-engine:oexplore-cli oexplore:oexplore"}
commit=${OEXPLORE_COMMIT:-$(git -C "$repo" describe --always --dirty --abbrev=12 2>/dev/null || echo "commit inconnu")}
work=$(mktemp -d)
if [ "${OEXPLORE_GARDER:-0}" = 1 ]; then
  echo "compilations gardées dans $work"
else
  trap 'rm -rf "$work"' EXIT
fi
for n in 1 2; do
  mkdir -p "$work/$n"
  # Copie du dépôt sans ses produits de compilation, dans un dossier au nom différent.
  tar -C "$repo" --exclude=./target --exclude=./fuzz/target -cf - . | tar -C "$work/$n" -xf -
done
for c in $cibles; do
  paquet=${c%%:*}
  exe=${c##*:}
  for n in 1 2; do
    (
      cd "$work/$n"
      OEXPLORE_COMMIT="$commit" \
      RUSTFLAGS="--remap-path-prefix=$work/$n=/oexplore --remap-path-prefix=$work/target-$n=/target --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
      CARGO_TARGET_DIR="$work/target-$n" \
        cargo build --release --locked -p "$paquet" --bin "$exe" > /dev/null 2>&1
    )
  done
  ext=""
  [ -f "$work/target-1/release/$exe.exe" ] && ext=".exe"
  a=$(sha256sum "$work/target-1/release/$exe$ext" | cut -d' ' -f1)
  b=$(sha256sum "$work/target-2/release/$exe$ext" | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then
    echo "$exe : reproductible ($a)"
  else
    echo "$exe : DIFFÉRENT ($a / $b)"
    exit 1
  fi
done

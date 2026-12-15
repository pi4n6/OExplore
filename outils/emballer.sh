#!/bin/sh
# Compile les exécutables d'une version d'OExplore et les range dans une
# archive prête à publier, avec les licences, les mentions des composants
# tiers et une fiche de compilation. Utilisé par la publication
# (.github/workflows/publication.yml).
#
# Mêmes réglages que outils/compilation-reproductible.sh : les chemins propres
# à la machine sont effacés des exécutables (--remap-path-prefix) et le commit
# y est inscrit. Un tiers qui relance ce script sur le même commit, avec la
# même version de Rust (rust-toolchain.toml) et dans le même environnement
# (conteneur ubuntu:22.04 pour Linux), retrouve les mêmes exécutables Linux,
# à l'octet près : leurs empreintes SHA-256 figurent dans COMPILATION.txt.
#
# Usage : sh outils/emballer.sh <système> <dossier de sortie>
#   linux-x86_64    archive .tar.gz
#   windows-x86_64  archive .zip (exécutables sans dépendance au runtime C)
#   macos           archive .zip : OExplore.app et outils en ligne de commande,
#                   universels (Apple Silicon et Intel), signés ad hoc
# THIRD-PARTY-LICENSES.txt doit exister à la racine du dépôt :
#   cargo about generate --locked --offline -o THIRD-PARTY-LICENSES.txt outils/licences-tierces.hbs
set -eu

[ $# -eq 2 ] || { echo "usage : $0 <linux-x86_64|windows-x86_64|macos> <dossier de sortie>" >&2; exit 2; }
systeme=$1
repo=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$2"
sortie=$(cd "$2" && pwd)
cd "$repo"

[ -f THIRD-PARTY-LICENSES.txt ] || { echo "THIRD-PARTY-LICENSES.txt manque (cargo about)" >&2; exit 1; }
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
commit=$(git rev-parse HEAD)
inscrit=${OEXPLORE_COMMIT:-$(git describe --always --dirty --abbrev=12)}
export OEXPLORE_COMMIT="$inscrit"
# Date des fichiers de l'archive : celle du commit, pas celle de la compilation.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

case $systeme in
  linux-x86_64) cibles="x86_64-unknown-linux-gnu"; ext="" ;;
  windows-x86_64) cibles="x86_64-pc-windows-msvc"; ext=".exe" ;;
  macos) cibles="aarch64-apple-darwin x86_64-apple-darwin"; ext=""
         export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
  *) echo "système inconnu : $systeme" >&2; exit 2 ;;
esac

# Chemins tels que rustc les voit (sous Windows : D:\a\…, pas /d/a/…).
natif() { if command -v cygpath > /dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
cible_dir="$repo/target/emballage"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# La dernière correspondance l'emporte : le dossier de compilation, inclus
# dans le dépôt, vient après lui. Options séparées par le caractère 0x1F
# (CARGO_ENCODED_RUSTFLAGS) : un chemin peut contenir des espaces, et un
# RUSTFLAGS réglé sur le poste n'a pas d'effet. Avec --target, elles ne
# s'appliquent qu'aux exécutables, pas aux scripts de compilation.
s=$(printf '\037')
flags="--remap-path-prefix=$(natif "$repo")=/oexplore$s--remap-path-prefix=$(natif "$cible_dir")=/target$s--remap-path-prefix=$(natif "$cargo_home")=/cargo"
# Même chose pour la fiche, sans les chemins de la machine (dossier personnel).
affiche="--remap-path-prefix=<dépôt>=/oexplore --remap-path-prefix=<dépôt>/target/emballage=/target --remap-path-prefix=<CARGO_HOME>=/cargo"
if [ "$systeme" = windows-x86_64 ]; then
  flags="$flags$s-C${s}target-feature=+crt-static"
  affiche="$affiche -C target-feature=+crt-static"
fi
unset RUSTFLAGS
CARGO_TARGET_DIR=$(natif "$cible_dir")
export CARGO_TARGET_DIR
for t in $cibles; do
  CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --release --locked --target "$t" -p oexplore -p oexplore-engine --bins
done

nom="OExplore-$version-$systeme"
stage="$sortie/$nom"
rm -rf "$stage"
mkdir -p "$stage"
programmes="oexplore oexplore-cli oexplore-carve"

if [ "$systeme" = macos ]; then
  app="$stage/OExplore.app"
  mkdir -p "$app/Contents/MacOS"
  for p in $programmes; do
    dest="$stage/$p"
    [ "$p" = oexplore ] && dest="$app/Contents/MacOS/oexplore"
    lipo -create -output "$dest" "$cible_dir/aarch64-apple-darwin/release/$p" "$cible_dir/x86_64-apple-darwin/release/$p"
  done
  cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>OExplore</string>
  <key>CFBundleDisplayName</key><string>OExplore</string>
  <key>CFBundleIdentifier</key><string>io.github.pi4n6.oexplore</string>
  <key>CFBundleExecutable</key><string>oexplore</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>LSMinimumSystemVersion</key><string>$MACOSX_DEPLOYMENT_TARGET</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>© 2026 pi4n6. LGPL 3 or later. No warranty.</string>
  <key>NSRemovableVolumesUsageDescription</key><string>OExplore reads evidence (disk images, folders) on removable volumes, read-only.</string>
  <key>NSNetworkVolumesUsageDescription</key><string>OExplore reads evidence (disk images, folders) on network volumes, read-only.</string>
  <key>NSDesktopFolderUsageDescription</key><string>OExplore reads evidence and writes exports and reports where you choose.</string>
  <key>NSDocumentsFolderUsageDescription</key><string>OExplore reads evidence and writes exports and reports where you choose.</string>
  <key>NSDownloadsFolderUsageDescription</key><string>OExplore reads evidence and writes exports and reports where you choose.</string>
</dict>
</plist>
EOF
  # Signature ad hoc : sans signature, macOS sur Apple Silicon refuse de lancer
  # un programme. Elle ne remplace pas une signature de développeur (voir README).
  codesign --force --sign - --timestamp=none "$stage/oexplore-cli" "$stage/oexplore-carve"
  codesign --force --sign - --timestamp=none "$app"
else
  for p in $programmes; do
    cp "$cible_dir/$cibles/release/$p$ext" "$stage/"
  done
fi

# Licences et documents, exigés pour diffuser un exécutable (NOTICE.md).
cp README.md README.en.md COPYING COPYING.LESSER NOTICE.md "$stage/"
# Certaines licences d'origine ont des fins de ligne Windows : toutes en LF.
tr -d '\r' < THIRD-PARTY-LICENSES.txt > "$stage/THIRD-PARTY-LICENSES.txt"
cp crates/images-cles/NOTICE.md "$stage/NOTICE-images-cles.md"
cp crates/app/assets/OFL.txt "$stage/OFL-Atkinson-Hyperlegible.txt"

# Fiche de compilation : ce qui a été compilé, avec quoi, et les empreintes.
empreinte() { if command -v sha256sum > /dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
{
  echo "OExplore $version ($systeme)"
  echo
  echo "Commit / commit        : $commit"
  echo "Inscrit / embedded     : $inscrit"
  echo "Sources                : https://github.com/pi4n6/OExplore/tree/$commit"
  echo "Date du commit / date  : $(git log -1 --format=%cI)"
  echo "Cibles / targets       : $cibles"
  echo "Options de rustc       : $affiche"
  echo
  rustc -vV
  cargo -V
  case $systeme in
    linux-x86_64)
      echo; grep PRETTY_NAME /etc/os-release || true
      ldd --version 2>&1 | head -n 1 || true
      cc --version 2>&1 | head -n 1 || true
      ld --version 2>&1 | head -n 1 || true ;;
    macos)
      echo; sw_vers 2>/dev/null || true
      xcrun --show-sdk-version 2>/dev/null | sed 's/^/SDK /' || true ;;
    windows-x86_64)
      echo; cmd //c ver 2>/dev/null | tr -d '\r' | grep -v '^$' || true ;;
  esac
  echo
  echo "SHA-256"
  if [ "$systeme" = macos ]; then
    echo "$(empreinte "$stage/OExplore.app/Contents/MacOS/oexplore")  OExplore.app/Contents/MacOS/oexplore"
    for p in oexplore-cli oexplore-carve; do echo "$(empreinte "$stage/$p")  $p"; done
  else
    for p in $programmes; do echo "$(empreinte "$stage/$p$ext")  $p$ext"; done
  fi
  if [ "$systeme" = linux-x86_64 ]; then
    echo
    echo "Pour retrouver ces exécutables / to rebuild these executables:"
    echo "  docker run --rm -it ubuntu:22.04, puis / then:"
    echo "  git clone https://github.com/pi4n6/OExplore && cd OExplore && git checkout $commit"
    echo "  installer Rust avec rustup (version de rust-toolchain.toml) et les paquets de"
    echo "  .github/workflows/publication.yml, puis / install Rust with rustup and the"
    echo "  packages listed in the workflow, then:"
    echo "  cargo about generate --locked --offline -o THIRD-PARTY-LICENSES.txt outils/licences-tierces.hbs"
    echo "  sh outils/emballer.sh linux-x86_64 dist"
  fi
} > "$stage/COMPILATION.txt"

cd "$sortie"
case $systeme in
  linux-x86_64)
    # Archive elle-même reproductible : ordre, propriétaires et dates fixés.
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf - "$nom" | gzip -n -9 > "$nom.tar.gz"
    archive="$nom.tar.gz" ;;
  windows-x86_64)
    if command -v 7z > /dev/null 2>&1; then
      7z a -tzip -bso0 "$nom.zip" "$nom" > /dev/null
    else
      powershell -NoProfile -Command "Compress-Archive -Path '$nom' -DestinationPath '$nom.zip'"
    fi
    archive="$nom.zip" ;;
  macos)
    ditto -c -k --sequesterRsrc --keepParent "$nom" "$nom.zip"
    archive="$nom.zip" ;;
esac
rm -rf "$stage"
echo "$sortie/$archive"

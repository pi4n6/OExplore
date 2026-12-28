#!/bin/sh
# Petites archives écrites par 7-Zip (p7zip 16.02 ou 7-Zip 23.01 : « 7z ») : le
# même texte et douze fichiers courts, chiffrés (contenu seulement, noms
# lisibles) puis non. Leur en-tête final est compressé en LZMA, là où py7zr
# (chiffre-contenu.7z) emploie LZMA2.
set -eu
d=$(mktemp -d)
sortie=$(cd "$(dirname "$0")/.." && pwd)
cd "$d"
for i in 01 02 03 04 05 06 07 08 09 10 11 12; do echo "fichier $i" > "note-$i.txt"; done
touch -d '2026-01-02 03:04:05 UTC' note-*.txt
rm -f "$sortie/chiffre-7zip.7z" "$sortie/clair-7zip.7z"
7z a -y -psecret "$sortie/chiffre-7zip.7z" note-*.txt > /dev/null
7z a -y "$sortie/clair-7zip.7z" note-*.txt > /dev/null
rm -r "$d"

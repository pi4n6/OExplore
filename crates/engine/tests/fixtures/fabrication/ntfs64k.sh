#!/bin/sh
# Fabrique ntfs64k.img : un volume NTFS à clusters de 64 Kio sur des secteurs
# de 512 octets, comme le donne « format /A:64K » sur un disque ordinaire.
# L'octet 0x0D du secteur d'amorçage vaut alors 0x80 : 128 secteurs par
# cluster (au-delà de 0x80, il code une puissance de deux négative). Deux
# fichiers : un petit, résident dans la MFT, et un de 300 000 octets réparti
# sur cinq clusters, octet i = i % 251 + 1 (aucun zéro : une lecture qui
# rendrait des zéros les aurait inventés).
# Outils : mkntfs et ntfscp (ntfs-3g). Usage : ntfs64k.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
printf 'Bonjour depuis un cluster de 64 Kio.\n' > bonjour.txt
python3 -c "open('grand.bin', 'wb').write(bytes(i % 251 + 1 for i in range(300000)))"
truncate -s 32M ntfs64k.img
mkntfs -F -q -s 512 -c 65536 -L GRAPPES ntfs64k.img
ntfscp -f ntfs64k.img bonjour.txt bonjour.txt
ntfscp -f ntfs64k.img grand.bin grand.bin
cp ntfs64k.img "$out/"
rm -r "$work"

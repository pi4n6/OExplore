#!/bin/sh
# Fabrique fat-fragmente.img : un volume FAT12 (clusters de 512 octets) où un
# fichier effacé était fragmenté autour d'un fichier encore présent.
#  1. a.bin, b.bin, c.bin : un cluster chacun, à la suite ;
#  2. a.bin et c.bin effacés : deux trous autour de b.bin ;
#  3. frag.bin (3 clusters) occupe le premier trou, saute b.bin, puis continue ;
#  4. frag.bin effacé. L'hypothèse contiguë lit b.bin en son milieu ; la
#     reconstruction qui saute les clusters alloués redonne frag.bin.
# Outils : mkfs.fat, mtools. Usage : fat-fragmente.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
python3 -c "
open('a.bin', 'wb').write(b'A' * 512)
open('b.bin', 'wb').write(b'B' * 512)
open('c.bin', 'wb').write(b'C' * 512)
open('frag.bin', 'wb').write(b''.join(bytes([0x30 + i]) * 512 for i in range(3)))
"
truncate -s 256K fat-fragmente.img
mkfs.fat -s 1 -n FRAGMENTS fat-fragmente.img > /dev/null
mcopy -i fat-fragmente.img a.bin b.bin c.bin ::/
mdel -i fat-fragmente.img ::/a.bin ::/c.bin
mcopy -i fat-fragmente.img frag.bin ::/
mdel -i fat-fragmente.img ::/frag.bin
cp fat-fragmente.img "$out/"
sha256sum frag.bin
rm -r "$work"

#!/bin/sh
# Fabrique ext4-creux-total.img : un petit volume ext4 où un fichier de 200 000
# octets, fait uniquement de zéros, n'a aucun bloc alloué (mke2fs -d range les
# blocs de zéros en trous) ; à côté, un fichier plein de données pour comparer.
# Outils : mke2fs (e2fsprogs). Usage : ext4-creux-total.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
mkdir src
python3 -c "open('src/zeros.bin', 'wb').write(bytes(200000))"
python3 -c "open('src/plein.bin', 'wb').write(bytes((i * 7 + 1) % 251 for i in range(20000)))"
truncate -s 2M ext4-creux-total.img
mke2fs -q -t ext4 -b 1024 -L CREUXTOTAL -d src ext4-creux-total.img
# Contrôle : zeros.bin ne doit avoir aucun extent.
debugfs -R "stat /zeros.bin" ext4-creux-total.img 2>/dev/null | grep -E "Size|EXTENTS|BLOCKCOUNT" || true
cp ext4-creux-total.img "$out/"
rm -r "$work"

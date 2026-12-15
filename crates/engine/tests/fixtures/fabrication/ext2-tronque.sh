#!/bin/sh
# Fabrique ext2-tronque.img : un volume ext2 (blocs de 1 Kio) dont l'image est
# coupée juste avant le bloc d'indirection simple d'un fichier de 204 800
# octets, comme une acquisition interrompue. Les 12 premiers blocs du fichier
# sont lisibles ; les 188 suivants ne sont plus désignés par rien de lisible.
# Le contenu, octet i = i % 251 + 1, ne contient aucun zéro : une lecture qui
# rendrait des zéros les aurait inventés.
# Outils : mke2fs et debugfs (e2fsprogs). Usage : ext2-tronque.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
python3 -c "open('f', 'wb').write(bytes(i % 251 + 1 for i in range(204800)))"
truncate -s 4M ext2.img
mke2fs -q -F -t ext2 -b 1024 -L TRONQUE ext2.img
debugfs -w -R "write f f" ext2.img >/dev/null
ind=$(debugfs -R "stat f" ext2.img 2>/dev/null | sed -n 's/.*(IND):\([0-9]*\).*/\1/p')
echo "bloc d'indirection simple : $ind"
head -c $((ind * 1024)) ext2.img > ext2-tronque.img
cp ext2-tronque.img "$out/"
rm -r "$work"

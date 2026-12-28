#!/bin/sh
# Fabrique ext4-inline.img : un volume ext4 à « inline_data », rempli par le
# noyau Linux lui-même (montage en boucle) : les petits fichiers et les petits
# dossiers y sont rangés dans leur inode, sans aucun bloc.
#
#  - /petit : dossier dont toutes les entrées tiennent dans les 60 octets de
#    l'inode ; un de ses fichiers est effacé ensuite ;
#  - /moyen : dossier dont les entrées débordent dans l'attribut « system.data » ;
#  - fichiers de 1, 60, 61, 160 et 300 octets (ce dernier a un attribut
#    étendu à lui en plus), et de 5 000 octets (dans des blocs, lui) ;
#  - lien symbolique de 75 caractères.
#
# Le fichier de n octets porte n fois la dernière lettre de son nom.
# Outils : mke2fs 1.47, noyau Linux (droits d'administration), attr.
# Usage : ext4-inline.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
mkfs.ext4 -q -F -b 1024 -I 1024 -N 64 -m 0 -O inline_data,^has_journal,^resize_inode -E lazy_itable_init=0 \
  -U 5d0c8a3e-6f1b-4a57-9d3c-2b8e7f40a1c6 -L INLINE ext4-inline.img 256
mkdir vol
mount -o loop,noatime ext4-inline.img vol
trap 'umount vol 2> /dev/null || true' EXIT
ecrire() { # nom, taille
  python3 -c "import sys; open(sys.argv[1], 'w').write(sys.argv[1][-1] * int(sys.argv[2]))" "$1" "$2"
}
rmdir vol/lost+found
mkdir vol/petit vol/petit/fond vol/moyen
ecrire vol/petit/a 1
ecrire vol/petit/efface 40
ecrire vol/petit/fond/b 60
for n in 61 160 300 5000; do ecrire "vol/moyen/fichier de $n octets c" "$n"; done
setfattr -n user.origine -v 'clé USB' "vol/moyen/fichier de 300 octets c"
ln -s "$(printf 'cible/%.0s' 1 2 3 4 5 6 7 8 9 10 11 12)abc" vol/moyen/lien
sync
rm vol/petit/efface
(cd vol && find . -type f -exec md5sum {} + | LC_ALL=C sort -k2)
umount vol
debugfs -R 'stat /petit' ext4-inline.img 2> /dev/null | grep -i "flags\|size of extra\|system.data\|user:" || true
debugfs -R 'stat /moyen' ext4-inline.img 2> /dev/null | grep -i "flags\|system.data" || true
e2fsck -fn ext4-inline.img > /dev/null
gzip -9n < ext4-inline.img > "$out/ext4-inline.img.gz"

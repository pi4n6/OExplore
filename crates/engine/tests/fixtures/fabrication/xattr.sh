#!/bin/sh
# Fabrique xattr.img : un petit volume ext4 dont un fichier porte des
# attributs étendus, un court (rangé dans l'inode) et un long (rangé dans un
# bloc à part), et dont le propriétaire est uid 1000, gid 1001, droits 0640.
# Outils : mke2fs, debugfs (e2fsprogs). Usage : xattr.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
printf 'contenu\n' > note.txt
python3 -c "open('long.txt', 'w').write('x' * 600)"
truncate -s 2M xattr.img
mke2fs -q -t ext4 -b 1024 -I 256 -L ATTRIBUTS xattr.img
debugfs -w xattr.img > /dev/null 2>&1 <<CMD
write note.txt note.txt
ea_set note.txt user.commentaire "provenance : clé USB saisie"
ea_set -f long.txt note.txt user.long
sif note.txt uid 1000
sif note.txt gid 1001
sif note.txt mode 0100640
CMD
debugfs -R "ea_list note.txt" xattr.img 2>/dev/null
debugfs -R "stat note.txt" xattr.img 2>/dev/null | grep -E "User|Mode|File ACL"
cp xattr.img "$out/"
rm -r "$work"

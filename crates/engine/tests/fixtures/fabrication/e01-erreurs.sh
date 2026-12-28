#!/bin/sh
# Fabrique erreurs.E01 et erreurs.Ex01 : une acquisition par ewfacquire
# (libewf), sans compression, d'un périphérique dont sept secteurs ne se lisent
# pas, dans les deux générations du format.
#
#  - 2 096 secteurs (1 Mio et 24 Kio) : le dernier bloc de 64 secteurs est
#    partiel, comme sur presque tous les disques ;
#  - erreur de lecture (EIO) aux secteurs 1000 à 1006 : ewfacquire perd avec
#    eux le début du bloc qu'il lisait, et la section error2 porte la plage 960
#    à 1006 (47 secteurs), que confirme ewfinfo ;
#  - champs de l'acquisition accentués : ewfacquire les écrit en Unicode
#    (header2), et sans leurs accents dans l'en-tête d'une page de code (header).
#
# L'Ex01 a en plus deux blocs vides (secteurs 1280 à 1407) : la table les décrit
# par leur motif, sans données.
#
# Le secteur n porte 64 fois son numéro (« 00001000 »), suivi, pour les octets
# non lus, de ce qu'ewfacquire met à leur place : des zéros.
# Le périphérique est une boucle ; les erreurs viennent d'une bibliothèque
# préchargée qui fait échouer read() sur ces secteurs.
# Outils : ewfacquire 20140814 (E01), ewfacquire 20260924 (Ex01, que la version
# d'avant n'écrit pas ; son chemin dans EWFACQUIRE2), gcc, losetup (droits
# d'administration).
# Usage : EWFACQUIRE2=… e01-erreurs.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
python3 -c "
s = [b'%08d' % n * 64 for n in range(2096)]
open('disque.dd', 'wb').write(b''.join(s))
s[1280:1408] = [bytes(512)] * 128
open('vide.dd', 'wb').write(b''.join(s))
"
cat > eio.c <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
ssize_t read(int fd, void *b, size_t n) {
  static ssize_t (*vrai)(int, void *, size_t);
  if (!vrai) vrai = dlsym(RTLD_NEXT, "read");
  char lien[64], nom[4096];
  snprintf(lien, sizeof lien, "/proc/self/fd/%d", fd);
  ssize_t k = readlink(lien, nom, sizeof nom - 1);
  if (k > 0 && (nom[k] = 0, !strcmp(nom, getenv("SUJET")))) {
    off_t o = lseek(fd, 0, SEEK_CUR), a = 1000 * 512, z = 1007 * 512;
    if (o >= a && o < z) { errno = EIO; return -1; }
    if (o < a && o + (off_t)n > a) n = a - o;
  }
  return vrai(fd, b, n);
}
C
gcc -shared -fPIC -O2 -o eio.so eio.c -ldl
acquerir() { # outil, disque, format, nom
  boucle=$(losetup -r -f --show "$2")
  SUJET=$boucle LD_PRELOAD=./eio.so "$1" -u -q -t erreurs -f "$3" -c none -g 1 -r 0 -d sha1 \
    -C 'Été 2026' -D 'Clé USB trouvée' -e 'Gérard Lefèvre' -E 'Scellé n° 3' -N 'reçu à 9 h' "$boucle"
  losetup -d "$boucle"
  gzip -9n < "$4" > "$out/$4.gz"
}
acquerir ewfacquire disque.dd encase6 erreurs.E01
ewfinfo erreurs.E01
acquerir "$EWFACQUIRE2" vide.dd encase7-v2 erreurs.Ex01

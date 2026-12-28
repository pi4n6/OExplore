#!/bin/sh
# Fabrique plein.tar.bz2 : une archive TAR d'un fichier de 101 000 octets qui ne
# se compressent pas (comme une photo ou une vidéo), comprimée par bzip2 en
# blocs de 100 000 octets (« -1 »). Un bloc plein et incompressible est le cas
# que le décodeur `bzip2-rs` 0.1, employé avant, disait endommagé.
# Outils : bzip2 1.0.8, Python 3. Usage : bzip2.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
python3 -c "
import hashlib, io, random, tarfile
d = random.Random(12).randbytes(101000)
print('photo.bin', hashlib.md5(d).hexdigest())
with tarfile.open('plein.tar', 'w', format=tarfile.USTAR_FORMAT) as t:
    i = tarfile.TarInfo('photo.bin'); i.size = len(d); i.mtime = 1798372800
    t.addfile(i, io.BytesIO(d))
"
bzip2 -1 < plein.tar > "$out/plein.tar.bz2"
md5sum plein.tar
wc -c plein.tar "$out/plein.tar.bz2"

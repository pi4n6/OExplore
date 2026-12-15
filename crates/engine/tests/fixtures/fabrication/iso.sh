#!/bin/sh
# Fabrique rr.iso (Rock Ridge et Joliet, répertoires sur 10 niveaux, donc
# relocalisés par Rock Ridge, fichier caché, lien symbolique, image
# d'amorçage El Torito) et joliet.iso (Joliet seul), avec genisoimage.
# Usage : iso.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
mkdir -p src/Dossier/a/b/c/d/e/f/g/h/i src/boot
printf 'Bonjour ISO\n' > src/lisez-moi.txt
python3 -c "open('src/Dossier/données très longues à nommer.bin', 'wb').write(bytes(range(256)) * 300)"
printf 'tout au fond\n' > src/Dossier/a/b/c/d/e/f/g/h/i/profond.txt
printf 'invisible\n' > src/secret.txt
ln -s lisez-moi.txt src/lien
python3 -c "open('src/boot/boot.img', 'wb').write(b'\xfa\xeb\xfe' + bytes(2045))"
touch -d '2021-03-04 05:06:07 UTC' src/lisez-moi.txt
SOURCE_DATE_EPOCH=1700000000 genisoimage -quiet -input-charset utf-8 -R -J -V ESSAI_ISO -hidden secret.txt \
  -b boot/boot.img -c boot/boot.cat -no-emul-boot -boot-load-size 4 -o rr.iso src
SOURCE_DATE_EPOCH=1700000000 genisoimage -quiet -input-charset utf-8 -J -V JOLIET -o joliet.iso src/Dossier
cp rr.iso joliet.iso "$out/"
cd "$out"
isoinfo -R -l -i rr.iso | grep -v '^$' | head -40
sha256sum "$work/src/Dossier/données très longues à nommer.bin" | cut -d' ' -f1
rm -r "$work"

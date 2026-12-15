#!/bin/sh
# Fabrique dyn.vdi (dynamique) et fixe.vdi (fixe, « static ») à partir du disque
# MBR d'essai (mbr_disk.img : un volume FAT12 et un volume ext4), avec qemu-img.
# Les VDI sont donc écrits par un autre programme que Vestige, d'après la
# spécification du format. Usage : vdi.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
gzip -dc "$out/mbr_disk.img.gz" > mbr_disk.img
qemu-img convert -f raw -O vdi mbr_disk.img dyn.vdi
qemu-img convert -f raw -O vdi -o static=on mbr_disk.img fixe.vdi
gzip -9 -c dyn.vdi > "$out/dyn.vdi.gz"
gzip -9 -c fixe.vdi > "$out/fixe.vdi.gz"
qemu-img info dyn.vdi | head -4
qemu-img info fixe.vdi | head -4
cd "$out"
rm -r "$work"

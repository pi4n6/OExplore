#!/bin/sh
# Fabrique luks-efface.img : un volume LUKS2 (PBKDF2, AES-XTS) qui porte un petit
# volume FAT dont une image PNG a été effacée. Une fois le volume déverrouillé,
# le carving doit la retrouver dans l'espace non alloué du contenu déchiffré.
#
# Outils : cryptsetup 2.x, mkfs.fat, mtools, Python 3. Phrase de passe :
# « phrase secrète ». Usage : luks-efface.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
python3 -c "
import hashlib, random, struct, zlib
def bloc(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
r = random.Random(6)
lignes = b''.join(b'\0' + r.randbytes(48) for _ in range(48))
png = b'\x89PNG\r\n\x1a\n' + bloc(b'IHDR', struct.pack('>IIBBBBB', 48, 48, 8, 0, 0, 0, 0)) + bloc(b'IDAT', zlib.compress(lignes)) + bloc(b'IEND', b'')
open('IMAGE.PNG', 'wb').write(png)
open('RESTE.TXT', 'wb').write(b'Fichier toujours present\n' * 20)
print('IMAGE.PNG', len(png), hashlib.sha256(png).hexdigest())
"
truncate -s 128K volume.img
mkfs.fat -n EFFACE volume.img > /dev/null
mcopy -i volume.img RESTE.TXT IMAGE.PNG ::/
mdel -i volume.img ::/IMAGE.PNG
# Un fichier vide prend la place de son entrée de dossier : plus rien ne dit où
# était l'image, seul le carving peut la retrouver.
: > VIDE.TXT
mcopy -i volume.img VIDE.TXT ::/
truncate -s +2M volume.img
printf '%s' 'phrase secrète' > pass
cryptsetup reencrypt --encrypt --type luks2 --reduce-device-size 2M \
  --luks2-metadata-size 16k --luks2-keyslots-size 512k \
  --cipher aes-xts-plain64 --key-size 256 \
  --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file pass --batch-mode volume.img 2> /dev/null
off=$(cryptsetup luksDump --dump-json-metadata volume.img | python3 -c "import json,sys; print(json.load(sys.stdin)['segments']['0']['offset'])")
truncate -s $((off + 131072)) volume.img
# Zones de clés inutilisées, pleines d'aléa : remises à zéro, comme dans luks.sh.
python3 - <<'PY'
import json, struct, subprocess
meta = json.loads(subprocess.run(["cryptsetup", "luksDump", "--dump-json-metadata", "volume.img"], capture_output=True, check=True).stdout)
area = meta["keyslots"]["0"]["area"]
d = bytearray(open("volume.img", "rb").read())
start = int(area["offset"]) + int(area["size"])
end = 2 * struct.unpack_from(">Q", d, 8)[0] + int(meta["config"]["keyslots_size"])
d[start:end] = bytes(end - start)
open("volume.img", "wb").write(d)
PY
cryptsetup open --test-passphrase --key-file pass volume.img
gzip -9n < volume.img > "$out/luks-efface.img.gz"
ls -l "$out/luks-efface.img.gz"

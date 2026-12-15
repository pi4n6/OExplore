#!/bin/sh
# Fabrique luks1.img et luks2.img : deux volumes LUKS chiffrés par cryptsetup
# lui-même, hors ligne (sans device-mapper), qui portent un petit volume FAT.
#
#  - luks2.img : LUKS2, Argon2id (4 passes, 64 Mio, 2 voies), AES-XTS
#    (clé de 256 bits), secteurs de 4096 octets ;
#  - luks1.img : LUKS1, PBKDF2-SHA1, AES-CBC-ESSIV:SHA256 (clé de 256 bits),
#    secteurs de 512 octets. cryptsetup ne chiffre hors ligne qu'en LUKS2 :
#    le volume est chiffré en LUKS2 puis converti (`cryptsetup convert`).
#
# Le contenu chiffré au-delà du volume FAT (espace ajouté pour l'en-tête) est
# retiré : l'image s'arrête à la fin du volume FAT.
# Outils : cryptsetup 2.x, mkfs.fat, mtools. Phrase de passe : « phrase secrète ».
# Usage : luks.sh <dossier de sortie>
set -eu
out=$(cd "$1" && pwd)
work=$(mktemp -d)
cd "$work"
mkdir src
python3 -c "
import random
r = random.Random(5)
open('src/RAPPORT.TXT', 'wb').write(b'Rapport chiffre par LUKS\n' * 40)
open('src/HASARD.BIN', 'wb').write(bytes(r.randrange(256) for _ in range(10000)))
"
printf '%s' 'phrase secrète' > pass

# LUKS2, secteurs de 4096 octets : volume FAT aux secteurs de 4096 octets.
truncate -s 128K fat4k.img
mkfs.fat -S 4096 -n CHIFFRE2 fat4k.img > /dev/null
mcopy -i fat4k.img src/RAPPORT.TXT src/HASARD.BIN ::/
cp fat4k.img luks2.img
truncate -s +2M luks2.img
cryptsetup reencrypt --encrypt --type luks2 --reduce-device-size 2M \
  --luks2-metadata-size 16k --luks2-keyslots-size 512k --sector-size 4096 \
  --cipher aes-xts-plain64 --key-size 256 \
  --pbkdf argon2id --pbkdf-memory 65536 --pbkdf-force-iterations 4 --pbkdf-parallel 2 \
  --key-file pass --batch-mode luks2.img 2> /dev/null
off=$(cryptsetup luksDump --dump-json-metadata luks2.img | python3 -c "import json,sys; print(json.load(sys.stdin)['segments']['0']['offset'])")
truncate -s $((off + 131072)) luks2.img

# LUKS1 : chiffré en LUKS2 (PBKDF2, secteurs de 512 octets), puis converti.
truncate -s 128K fat512.img
mkfs.fat -n CHIFFRE1 fat512.img > /dev/null
mcopy -i fat512.img src/RAPPORT.TXT src/HASARD.BIN ::/
cp fat512.img luks1.img
truncate -s +4M luks1.img
cryptsetup reencrypt --encrypt --type luks2 --reduce-device-size 4M \
  --luks2-metadata-size 16k --luks2-keyslots-size 1m \
  --cipher aes-cbc-essiv:sha256 --key-size 256 --hash sha1 \
  --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
  --key-file pass --batch-mode luks1.img 2> /dev/null
cryptsetup convert --type luks1 --batch-mode luks1.img
off=$(cryptsetup luksDump luks1.img | awk '/Payload offset/ {print $3}')
truncate -s $((off * 512 + 131072)) luks1.img

# Zones de clés inutilisées : cryptsetup les remplit d'aléa, incompressible.
# Remises à zéro pour alléger les images ; elles ne sont jamais lues (seul
# l'emplacement 0 est actif). L'en-tête, l'emplacement actif et les données
# restent tels que cryptsetup les a écrits.
python3 - <<'PY'
import json, struct, subprocess
# LUKS1 : de la fin des clés de l'emplacement 0 au début des données.
d = bytearray(open("luks1.img", "rb").read())
payload = struct.unpack_from(">I", d, 104)[0] * 512
key_bytes = struct.unpack_from(">I", d, 108)[0]
km, stripes = struct.unpack_from(">II", d, 208 + 40)
end = (km * 512 + key_bytes * stripes + 511) // 512 * 512
d[end:payload] = bytes(payload - end)
open("luks1.img", "wb").write(d)
# LUKS2 : le reste de la zone des emplacements, après l'emplacement 0.
meta = json.loads(subprocess.run(["cryptsetup", "luksDump", "--dump-json-metadata", "luks2.img"], capture_output=True, check=True).stdout)
area = meta["keyslots"]["0"]["area"]
start = int(area["offset"]) + int(area["size"])
end = 2 * struct.unpack_from(">Q", open("luks2.img", "rb").read(16), 8)[0] + int(meta["config"]["keyslots_size"])
d = bytearray(open("luks2.img", "rb").read())
d[start:end] = bytes(end - start)
open("luks2.img", "wb").write(d)
PY
cryptsetup open --test-passphrase --key-file pass luks1.img
cryptsetup open --test-passphrase --key-file pass luks2.img

cp luks1.img luks2.img "$out/"
cd "$out"
sha256sum "$work"/src/* | sed "s|$work/src/||"
cryptsetup luksDump luks1.img | head -8
cryptsetup luksDump luks2.img | grep -E 'offset|sector|PBKDF|Cipher'
rm -r "$work"

#!/usr/bin/env python3
# Empreintes d'images VP9 (et AV1) que attendu.py ne donne pas : images d'un
# fichier IVF que ffprobe ne dit pas clés (image intra-seule, suivie de son
# réaffichage en VP9) ou décodées par le code C de ffmpeg (`-cpuflags 0` : ses
# transformées en assembleur x86 calculent autrement quand les coefficients
# débordent). Chaque paquet du fichier donne une image affichée, de même rang.
#
#   vp9_attendu.py fichier.ivf format étiquette [options de ffmpeg…] -- rang…
#
# Une ligne par rang : fichier, format, étiquette, rang du paquet, SHA-256
# des plans de l'image que ffmpeg en sort.
import hashlib, struct, subprocess, sys

f, fmt, etiquette = sys.argv[1:4]
reste = sys.argv[4:]
k = reste.index("--")
options, rangs = reste[:k], [int(r) for r in reste[k + 1:]]
d = open(f, "rb").read()
o, paquets = struct.unpack("<H", d[6:8])[0], 0
while o + 12 <= len(d):
    o += 12 + struct.unpack("<I", d[o:o + 4])[0]
    paquets += 1
brut = subprocess.run(["ffmpeg", "-v", "error"] + options + ["-i", f, "-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt", fmt, "-"], capture_output=True, check=True).stdout
une = len(brut) // paquets
assert une * paquets == len(brut), "une image par paquet attendue"
for r in rangs:
    print(f, fmt, etiquette, r, hashlib.sha256(brut[r * une:(r + 1) * une]).hexdigest())

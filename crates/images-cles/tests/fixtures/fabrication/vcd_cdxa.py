#!/usr/bin/env python3
# Vidéo CD : un flux système MPEG-1 de packs de 2 324 octets (ffmpeg -f vcd)
# rangé en secteurs CD-ROM XA mode 2 forme 2 de 2 352 octets, dans un fichier
# RIFF CDXA, comme le `.dat` lu sur un Vidéo CD (synchronisation, en-tête,
# sous-en-tête, 2 324 octets, EDC). L'EDC est laissé nul (autorisé en forme 2).
#
#   vcd_cdxa.py entree.mpg sortie.dat
import struct, sys

PACK = 2324
src = open(sys.argv[1], "rb").read()
if len(src) % PACK:
    src += b"\0" * (PACK - len(src) % PACK)

def bcd(n):
    return (n // 10) << 4 | n % 10

secteurs = bytearray()
for k in range(len(src) // PACK):
    lba = k + 150  # 2 secondes de prégap
    m, s, f = lba // (75 * 60), lba // 75 % 60, lba % 75
    sync = b"\x00" + b"\xff" * 10 + b"\x00"
    entete = bytes([bcd(m), bcd(s), bcd(f), 2])
    sous = bytes([1, 1, 0x64, 0x0F]) * 2  # fichier 1, canal 1, forme 2 + vidéo + temps réel
    secteurs += sync + entete + sous + src[k * PACK:(k + 1) * PACK] + b"\0" * 4
fmt = struct.pack("<IIHH4sH", 0, 0, 0x0D55, 0x0058, b"\x41\x00\x00\x00", 0)[:16]
corps = b"CDXA" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(secteurs)) + secteurs
open(sys.argv[2], "wb").write(b"RIFF" + struct.pack("<I", len(corps)) + corps)

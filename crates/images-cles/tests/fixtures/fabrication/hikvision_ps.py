#!/usr/bin/env python3
# Enregistrement à la manière des enregistreurs Hikvision : un en-tête de 40
# octets qui commence par « IMKH », puis un flux de programme MPEG dont le
# premier pack porte une table des flux (PSM) ; elle déclare le type du flux
# vidéo (0x1B H.264, 0x24 HEVC), sans lequel un flux 0xE0 serait du MPEG-2.
# Les valeurs de l'en-tête après « IMKH » sont arbitraires.
#
#   hikvision_ps.py entree.vob sortie.mp4 type_de_flux
import struct, sys, zlib

src = open(sys.argv[1], "rb").read()
genre = int(sys.argv[3], 0)
assert src[:4] == b"\x00\x00\x01\xba" and src[4] >> 6 == 1
n = 14 + (src[13] & 7)
# Identifiant du flux vidéo : premier paquet E0..EF.
i = n
while not (src[i:i + 3] == b"\x00\x00\x01" and 0xE0 <= src[i + 3] <= 0xEF):
    i += 6 + struct.unpack(">H", src[i + 4:i + 6])[0] if src[i + 3] != 0xBA else 14 + (src[i + 13] & 7)
flux = src[i + 3]
entrees = bytes([genre, flux]) + struct.pack(">H", 0) + bytes([0x04, 0xC0]) + struct.pack(">H", 0)
corps = bytes([0xE0, 0xFF]) + struct.pack(">H", 0) + struct.pack(">H", len(entrees)) + entrees
corps += struct.pack(">I", zlib.crc32(corps) & 0xFFFFFFFF)  # CRC (non vérifié par les lecteurs)
psm = b"\x00\x00\x01\xbc" + struct.pack(">H", len(corps)) + corps
entete = b"IMKH" + bytes([1, 1, 0, 0, 2, 0, 0, 0x10]) + b"\0" * 28
open(sys.argv[2], "wb").write(entete + src[:n] + psm + src[n:])

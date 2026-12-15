#!/usr/bin/env python3
"""Recopie la piste RealVideo d'un fichier RealMedia dans un Matroska
(V_REAL/RVxx), comme mkvmerge : données propres au flux précédées de
l'en-tête « VIDO » de 26 octets (le muxer de ffmpeg n'écrit pas RV10, RV20
ni RV30, et omet cet en-tête), images réassemblées par ffmpeg. Option be=1 :
table des tranches gros-boutiste (1 et position sur 32 bits), comme dans les
images de RealProducer, que les décodeurs RV30 et RV40 de ffmpeg lisent
aussi.

  real_mkv.py entrée.rm sortie.mkv [be=1]
"""
import json
import struct
import subprocess
import sys

entree, sortie = sys.argv[1], sys.argv[2]
be = "be=1" in sys.argv[3:]

flux = json.loads(subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_streams", "-show_data", "-of", "json", entree],
                                 capture_output=True, text=True, check=True).stdout)["streams"][0]
paquets = json.loads(subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_packets", "-show_data", "-of", "json", entree],
                                    capture_output=True, text=True, check=True).stdout)["packets"]


def octets(hexa):
    o = bytearray()
    for ligne in hexa.splitlines():
        if ligne.strip():
            # « 00000000: 0003 0008 … » : 16 octets au plus, en colonnes fixes.
            o += bytes.fromhex(ligne[10:49].replace(" ", ""))
    return bytes(o)


def element(ident, corps):
    n = 1
    while len(corps) >= (1 << (7 * n)) - 1:
        n += 1
    return ident + ((1 << (7 * n)) | len(corps)).to_bytes(n, "big") + corps


def uint(ident, v):
    return element(ident, v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big"))


fourcc = flux["codec_tag_string"].encode()
L, H = flux["width"], flux["height"]
extra = octets(flux.get("extradata", "")) if flux.get("extradata") else b""
vido = struct.pack(">I", 26 + len(extra)) + b"VIDO" + fourcc + struct.pack(">HHHII", L, H, 12, 0, 10 << 16) + extra
piste = element(b"\xae", uint(b"\xd7", 1) + uint(b"\x73\xc5", 1) + uint(b"\x83", 1) + element(b"\x86", b"V_REAL/" + fourcc)
                + element(b"\x63\xa2", vido) + element(b"\xe0", uint(b"\xb0", L) + uint(b"\xba", H)))
blocs = b""
for p in paquets:
    d = octets(p["data"])
    if be:
        n = d[0] + 1
        t = bytearray(d)
        for k in range(n):
            un, pos = struct.unpack("<II", d[1 + 8 * k:9 + 8 * k])
            assert un == 1
            t[1 + 8 * k:9 + 8 * k] = struct.pack(">II", 1, pos)
        d = bytes(t)
    ms = int(round(float(p["pts_time"]) * 1000))
    cle = 0x80 if "K" in p["flags"] else 0
    blocs += element(b"\xa3", b"\x81" + struct.pack(">hB", ms, cle) + d)
segment = (element(b"\x15\x49\xa9\x66", uint(b"\x2a\xd7\xb1", 1000000) + element(b"\x4d\x80", b"real_mkv") + element(b"\x57\x41", b"real_mkv"))
           + element(b"\x16\x54\xae\x6b", piste) + element(b"\x1f\x43\xb6\x75", uint(b"\xe7", 0) + blocs))
ebml = element(b"\x1a\x45\xdf\xa3", uint(b"\x42\x86", 1) + uint(b"\x42\xf7", 1) + uint(b"\x42\xf2", 4) + uint(b"\x42\xf3", 8)
               + element(b"\x42\x82", b"matroska") + uint(b"\x42\x87", 4) + uint(b"\x42\x85", 2))
open(sortie, "wb").write(ebml + element(b"\x18\x53\x80\x67", segment))

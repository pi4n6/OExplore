#!/usr/bin/env python3
# Enregistrement Dahua (.dav) fabriqué à partir d'un flux H.264 ou HEVC à
# codes de départ : une trame « DHAV » par image (0xFD si elle contient une
# image IDR ou IRAP, 0xFC sinon), entremêlée de trames de son (0xF0, PCM) et
# de données (0xF1), comme les enregistreurs. Disposition et extensions
# d'après le démultiplexeur « dhav » de ffmpeg, qui doit relire le fichier.
#
#   dav.py flux.264 sortie.dav h264|hevc cadence [dahua] [voie2]
#
# « dahua » : en-tête de fichier « DAHUA » de 1 024 octets avant la première
# trame. « voie2 » : les images d'une seconde voie (les mêmes, voie 1) sont
# entremêlées ; la crate ne doit garder que la première.
import struct, sys

src, dst, codec, cadence = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
options = sys.argv[5:]
d = open(src, "rb").read()

def nals(d):
    i, debuts = 0, []
    while True:
        j = d.find(b"\x00\x00\x01", i)
        if j < 0:
            break
        debuts.append(j + 3)
        i = j + 3
    out = []
    for k, s in enumerate(debuts):
        e = debuts[k + 1] - 3 if k + 1 < len(debuts) else len(d)
        while e > s and d[e - 1] == 0:
            e -= 1
        out.append(d[s:e])
    return out

def genre(n):
    return n[0] & 0x1F if codec == "h264" else (n[0] >> 1) & 0x3F

# Unités d'accès : une nouvelle commence à chaque délimiteur (AUD).
aud = 9 if codec == "h264" else 35
images, cur = [], []
for n in nals(d):
    if genre(n) == aud and cur:
        images.append(cur)
        cur = []
    cur.append(n)
if cur:
    images.append(cur)

def cle(img):
    return any((genre(n) == 5) if codec == "h264" else (16 <= genre(n) <= 21) for n in img)

# 2024-03-15 10:20:30 (UTC), puis une seconde de plus toutes les `cadence` images.
def date(s):
    an, mo, jo, h, mi = 24, 3, 15, 10, 20
    s += 30
    mi += s // 60
    s %= 60
    return (an << 26) | (mo << 22) | (jo << 17) | (h << 12) | (mi << 6) | s

code = 8 if codec == "h264" else 0xC

def trame(type_, voie, numero, charge, i, ext=b""):
    ms = (i * 1000 // cadence) & 0xFFFF
    longueur = 24 + len(ext) + len(charge) + 8
    h = b"DHAV" + bytes([type_, 0, voie, 0]) + struct.pack("<III", numero, longueur, date(i // cadence))
    h += struct.pack("<HBB", ms, len(ext), 0)
    return h + ext + charge + b"dhav" + struct.pack("<I", longueur)

out = bytearray()
if "dahua" in options:
    out += b"DAHUA" + b"\x00" * (0x400 - 5)
voies = [0, 1] if "voie2" in options else [0]
for i, img in enumerate(images):
    charge = b"".join(b"\x00\x00\x00\x01" + n for n in img)
    for voie in voies:
        t = 0xFD if cle(img) else 0xFC
        # Extensions : codec et cadence (0x81), dimensions (0x82).
        ext = bytes([0x81, 0, code, cadence]) + bytes([0x82, 0, 0, 0]) + struct.pack("<HH", 160, 120)
        out += trame(t, voie, i, charge, i, ext)
    # Son : 20 ms de PCM 8 bits, extension 0x83.
    out += trame(0xF0, 0, i, bytes(160), i, bytes([0x83, 1, 0x07, 0]))
    if i % 7 == 3:
        out += trame(0xF1, 0, i, b"\x00" * 12, i)
open(dst, "wb").write(out)

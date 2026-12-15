#!/usr/bin/env python3
# Relève la palette par défaut du Macintosh à 256 couleurs de ffmpeg 6.1.1
# (`libavformat/qtpalette.c`, `qt_default_palette_256`), celle que le
# démultiplexeur QuickTime donne à une vidéo à palette sans table de
# couleurs. Contrôle qu'elle se trouve octet pour octet dans la libavformat
# installée, puis écrit tests/fixtures/fabrication/qtpalette-256.txt (une
# couleur par ligne, R V B en hexadécimal), à quoi l'essai
# `cinepak_refus_et_limites` compare la palette que la crate calcule.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVFORMAT=/usr/lib/x86_64-linux-gnu/libavformat.so.60 \
#       python3 -I generer.py
import os, re, sys

SRC = os.environ.get("FFMPEG_SRC")
LIB = os.environ.get("LIBAVFORMAT", "/usr/lib/x86_64-linux-gnu/libavformat.so.60")
if not SRC:
    sys.exit("FFMPEG_SRC : dossier des sources de ffmpeg 6.1.1")
ICI = os.path.dirname(os.path.abspath(__file__))
t = open(os.path.join(SRC, "libavformat", "qtpalette.c"), encoding="utf-8").read()
t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
m = re.search(r"qt_default_palette_256\[256 \* 3\] = \{(.*?)\};", t, re.S)
valeurs = [int(x, 0) for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
assert len(valeurs) == 768, len(valeurs)
if bytes(valeurs) not in open(LIB, "rb").read():
    sys.exit("qt_default_palette_256 absente de " + LIB)
print("qt_default_palette_256 : trouvée dans", LIB)
sortie = os.path.join(ICI, "../../tests/fixtures/fabrication/qtpalette-256.txt")
with open(sortie, "w") as f:
    for k in range(256):
        f.write("%02X %02X %02X\n" % tuple(valeurs[3 * k:3 * k + 3]))

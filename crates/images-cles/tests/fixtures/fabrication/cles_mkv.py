#!/usr/bin/env python3
# Marque toutes les images (SimpleBlock) d'un fichier Matroska comme images
# clés, sur place : pour les images BI de VC-1 (intra, mais de type B), que
# le démultiplexeur de ffmpeg ne dit pas clés. Le contenu est inchangé.
#
#   cles_mkv.py fichier.mkv
import sys


def vint(d, i):
    """Entier EBML à i : (valeur sans le marqueur, longueur)."""
    b = d[i]
    n = 1
    while n <= 8 and not b & (0x80 >> (n - 1)):
        n += 1
    v = b & (0xFF >> n)
    for k in range(1, n):
        v = (v << 8) | d[i + k]
    return v, n


def ident(d, i):
    b = d[i]
    n = 1
    while not b & (0x80 >> (n - 1)):
        n += 1
    return int.from_bytes(d[i:i + n], "big"), n


d = bytearray(open(sys.argv[1], "rb").read())
CONTENEURS = {0x18538067, 0x1F43B675, 0xA0}  # Segment, Cluster, BlockGroup
n = 0


def parcourir(debut, fin):
    global n
    i = debut
    while i < fin:
        e, li = ident(d, i)
        taille, ls = vint(d, i + li)
        corps = i + li + ls
        if taille == (1 << (7 * ls)) - 1:
            taille = fin - corps
        if e in CONTENEURS:
            parcourir(corps, min(fin, corps + taille))
        elif e == 0xA3:
            _, lt = vint(d, corps)
            d[corps + lt + 2] |= 0x80
            n += 1
        i = corps + taille


parcourir(0, len(d))
open(sys.argv[1], "wb").write(d)
print(f"{n} images marquées clés", file=sys.stderr)

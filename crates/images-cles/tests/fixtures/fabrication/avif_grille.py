#!/usr/bin/env python3
"""Change la taille de sortie des grilles d'un AVIF (avifenc n'écrit que des
grilles que les tuiles couvrent exactement) : descripteurs `grid` (dans
`idat` ou dans le fichier) et propriétés `ispe` de cette taille, réécrits en
place.

  avif_grille.py entree.avif sortie.avif LxH
"""
import struct
import sys

entree, sortie, taille = sys.argv[1:4]
nl, nh = map(int, taille.split("x"))
d = bytearray(open(entree, "rb").read())


def boites(debut, fin):
    p = debut
    while p + 8 <= fin:
        n, t = struct.unpack(">I4s", d[p:p + 8])
        e = 8
        if n == 1:
            n, e = struct.unpack(">Q", d[p + 8:p + 16])[0], 16
        elif n == 0:
            n = fin - p
        yield t, p + e, p + n
        p += n


meta = next((c, f) for t, c, f in boites(0, len(d)) if t == b"meta")
enfants = {t: (c, f) for t, c, f in boites(meta[0] + 4, meta[1])}
# Éléments de type grid.
c, f = enfants[b"iinf"]
v = d[c]
p = c + 4 + (2 if v == 0 else 4)
grilles = set()
for t, cc, ff in boites(p, f):
    vv = d[cc]
    if vv >= 2:
        q = cc + 4
        ident = struct.unpack(">H", d[q:q + 2])[0] if vv == 2 else struct.unpack(">I", d[q:q + 4])[0]
        q += 2 if vv == 2 else 4
        if d[q + 2:q + 6] == b"grid":
            grilles.add(ident)
# Emplacements (iloc) des grilles.
c, f = enfants[b"iloc"]
v = d[c]
q = c + 4
a, b = d[q], d[q + 1]
to, tl, tb, ti = a >> 4, a & 15, b >> 4, (b & 15 if v >= 1 else 0)
q += 2
n = struct.unpack(">H", d[q:q + 2])[0] if v < 2 else struct.unpack(">I", d[q:q + 4])[0]
q += 2 if v < 2 else 4


def lire(k):
    global q
    x = int.from_bytes(d[q:q + k], "big") if k else 0
    q += k
    return x


idat = enfants.get(b"idat", (0, 0))[0]
anciens = None
faits = set()
for _ in range(n):
    ident = lire(2 if v < 2 else 4)
    methode = lire(2) & 15 if v >= 1 else 0
    lire(2)
    base = lire(tb)
    for _ in range(lire(2)):
        lire(ti)
        off, ln = lire(to), lire(tl)
        o = (idat if methode == 1 else 0) + base + off
        if ident in grilles and o not in faits:
            faits.add(o)  # descripteur partagé par l'image et son opacité
            grand = d[o + 1] & 1
            fmt = ">II" if grand else ">HH"
            k = 8 if grand else 4
            anciens = struct.unpack(fmt, d[o + 4:o + 4 + k])
            d[o + 4:o + 4 + k] = struct.pack(fmt, nl, nh)
# Propriétés ispe de l'ancienne taille.
c, f = enfants[b"iprp"]
for t, cc, ff in boites(c, f):
    if t == b"ipco":
        for t2, c2, f2 in boites(cc, ff):
            if t2 == b"ispe" and struct.unpack(">II", d[c2 + 4:c2 + 12]) == anciens:
                d[c2 + 4:c2 + 12] = struct.pack(">II", nl, nh)
open(sortie, "wb").write(d)

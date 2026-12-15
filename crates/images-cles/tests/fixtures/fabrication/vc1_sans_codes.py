#!/usr/bin/env python3
"""AVI VC-1 (WVC1) dont les images n'ont plus leur code de départ d'image
(00 00 01 0D), comme dans les ASF des encodeurs de Microsoft : l'image
commence par son en-tête ; les deux trames d'une image entrelacée restent
séparées par le code de départ de trame (00 00 01 0C). Un paquet qui
commence par l'en-tête de séquence est laissé tel quel. Réécrit `movi` et
l'index `idx1` (positions et tailles).

  vc1_sans_codes.py entrée.avi sortie.avi
"""
import struct
import sys


def morceaux(d, debut, fin):
    """(fourcc, position de l'en-tête, données) des morceaux RIFF."""
    i = debut
    while i + 8 <= fin:
        cc, n = d[i:i + 4], struct.unpack("<I", d[i + 4:i + 8])[0]
        yield cc, i, d[i + 8:i + 8 + n]
        i += 8 + n + (n & 1)


def main():
    entree, sortie = sys.argv[1], sys.argv[2]
    d = open(entree, "rb").read()
    assert d[:4] == b"RIFF" and d[8:12] == b"AVI "
    corps = b""
    for cc, _, data in morceaux(d, 12, len(d)):
        if cc == b"LIST" and data[:4] == b"movi":
            movi = b"movi"
            index = []
            for cc2, _, c in morceaux(data, 4, len(data)):
                if cc2[2:] == b"dc" and c[:4] == b"\0\0\x01\x0d":
                    c = c[4:]
                index.append((cc2, len(movi), len(c)))
                movi += cc2 + struct.pack("<I", len(c)) + c + (b"\0" if len(c) & 1 else b"")
            corps += b"LIST" + struct.pack("<I", len(movi)) + movi
            positions = index
        elif cc == b"idx1":
            entrees = [struct.unpack("<4sIII", data[k:k + 16]) for k in range(0, len(data), 16)]
            assert len(entrees) == len(positions)
            idx = b""
            for (cc2, drapeaux, _, _), (cc3, pos, n) in zip(entrees, positions):
                assert cc2 == cc3
                idx += struct.pack("<4sIII", cc2, drapeaux, pos, n)
            corps += b"idx1" + struct.pack("<I", len(idx)) + idx
        else:
            corps += cc + struct.pack("<I", len(data)) + data + (b"\0" if len(data) & 1 else b"")
    open(sortie, "wb").write(b"RIFF" + struct.pack("<I", 4 + len(corps)) + b"AVI " + corps)


main()

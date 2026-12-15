#!/usr/bin/env python3
# AVI à index OpenDML seul : l'index « ix00 » est construit d'après « idx1 »
# (ajouté au RIFF), le super-index « indx » prend la place réservée par ffmpeg
# dans « strl » (bloc JUNK), et « idx1 » devient « JUNK ». ffmpeg n'écrit
# l'index OpenDML qu'au-delà de 1 Gio.
#   opendml_avi.py entree.avi sortie.avi
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
le32 = lambda o: struct.unpack_from("<I", d, o)[0]
movi = d.find(b"movi") # code du LIST movi
i1 = d.find(b"idx1")
n1 = le32(i1 + 4)
entrees = []
for k in range(n1 // 16):
    e = i1 + 8 + 16 * k
    if d[e:e + 4] == b"00dc":
        drapeaux, off, taille = struct.unpack_from("<III", d, e + 4)
        entrees.append((movi + off + 8, taille, drapeaux & 0x10 != 0))
base = movi
ix = bytearray(b"ix00")
corps = struct.pack("<HBBI4sQI", 2, 0, 1, len(entrees), b"00dc", base, 0)
for pos, taille, cle in entrees:
    corps += struct.pack("<II", pos - base, taille | (0 if cle else 0x80000000))
ix += struct.pack("<I", len(corps)) + corps
pos_ix = len(d)
d += ix
struct.pack_into("<I", d, 4, len(d) - 8)  # taille du RIFF
# Super-index à la place du JUNK réservé dans strl.
strf = d.find(b"strf")
junk = d.find(b"JUNK", strf)
place = le32(junk + 4)
sup = struct.pack("<HBBI4s12s", 4, 0, 0, 1, b"00dc", b"\0" * 12) + struct.pack("<QII", pos_ix, len(ix), len(entrees))
assert len(sup) <= place
d[junk:junk + 4] = b"indx"
d[junk + 8:junk + 8 + place] = sup + b"\0" * (place - len(sup))
d[i1:i1 + 4] = b"JUNK"
open(sys.argv[2], "wb").write(d)

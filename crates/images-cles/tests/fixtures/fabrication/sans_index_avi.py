#!/usr/bin/env python3
# AVI sans index : les blocs « idx1 » et « indx » deviennent « JUNK » (même
# taille), comme dans un enregistrement interrompu avant l'écriture de l'index.
#   sans_index_avi.py entree.avi sortie.avi
import sys
d = bytearray(open(sys.argv[1], "rb").read())
for code in (b"idx1", b"indx"):
    i = d.find(code)
    while i >= 0:
        d[i:i + 4] = b"JUNK"
        i = d.find(code, i + 4)
open(sys.argv[2], "wb").write(d)

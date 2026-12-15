#!/usr/bin/env python3
# Retouches de vidéos H.264 d'essai (MP4 de ffmpeg), pour les écarts que ffmpeg
# fait selon l'en-tête et non selon les données :
#
#   h264_retouches.py version entrée sortie N
#       la SEI de x264 (« x264 - core 164 ») annonce la version N (3 chiffres) ;
#   h264_retouches.py profil entrée sortie P
#       profile_idc P dans la boîte avcC et dans son SPS.
#
# Seul l'en-tête change : les tranches restent telles que x264 les a codées.
import sys

op, entree, sortie, valeur = sys.argv[1:5]
d = bytearray(open(entree, "rb").read())
if op == "version":
    ancien = b"x264 - core 164"
    assert d.count(ancien) == 1, "SEI de x264 164 attendue une fois"
    nouveau = b"x264 - core " + valeur.encode()
    assert len(nouveau) == len(ancien)
    d = d.replace(ancien, nouveau)
elif op == "profil":
    i = d.find(b"avcC")
    assert i > 0 and d.count(b"avcC") == 1, "boîte avcC attendue une fois"
    # avcC : version, profil, compatibilité, niveau, taille des longueurs,
    # nombre de SPS, longueur du premier SPS, SPS (en-tête NAL, profil…).
    assert d[i + 4] == 1 and d[i + 9] & 0x1F == 1
    sps = i + 12
    assert d[sps] & 0x1F == 7
    d[i + 5] = d[sps + 1] = int(valeur)
else:
    sys.exit("opération inconnue")
open(sortie, "wb").write(d)

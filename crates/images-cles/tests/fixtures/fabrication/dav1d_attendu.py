#!/usr/bin/env python3
"""Empreintes attendues d'un IVF AV1 d'après le code C de libdav1d
(fabrication/dav1d_c.c, compilé), pour les images dont les transformées
débordent : ffmpeg décode l'AV1 avec libdav1d, dont les fonctions en
assembleur donnent alors d'autres pixels, et n'a pas d'option pour les
écarter. Mêmes lignes que attendu.py (fichier, format, position et longueur
du paquet d'après ffprobe, SHA-256 des plans), une image par paquet IVF, de
mêmes dimensions.

  dav1d_attendu.py dav1d_c fichier.ivf format
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

outil, f, fmt = sys.argv[1:4]
paquets = json.loads(subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "packet=pos,size,flags",
                                     "-of", "json", f], capture_output=True, text=True, check=True).stdout)["packets"]
with tempfile.TemporaryDirectory() as d:
    sortie = os.path.join(d, "plans.yuv")
    subprocess.run([outil, f, sortie], check=True)
    brut = open(sortie, "rb").read()
une = len(brut) // len(paquets)
assert une * len(paquets) == len(brut), "une image par paquet, de mêmes dimensions"
for k, p in enumerate(paquets):
    if "K" in p["flags"]:
        print(f, fmt, p["pos"], p["size"], hashlib.sha256(brut[k * une:(k + 1) * une]).hexdigest())

#!/usr/bin/env python3
# Empreintes des octets des images clés d'une vidéo, d'après ffmpeg : pour
# chaque paquet vidéo que ffprobe dit image clé, le SHA-256 des octets que le
# démultiplexeur de ffmpeg en donne (`-c copy -f framehash`), morceaux
# recollés et tranches réassemblées. Sert aux conteneurs dont le codec n'est
# pas (encore) décodé par la crate : elle doit extraire les mêmes octets.
#
#   octets.py fichier
#
# Une ligne par image clé : fichier, taille, SHA-256.
import subprocess, sys

f = sys.argv[1]
drapeaux = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "packet=flags", "-of", "csv=p=0", f], capture_output=True, text=True, check=True).stdout.split()
lignes = [l for l in subprocess.run(["ffmpeg", "-v", "error", "-i", f, "-map", "0:v:0", "-c", "copy", "-f", "framehash", "-hash", "sha256", "-"], capture_output=True, text=True, check=True).stdout.splitlines() if l and not l.startswith("#")]
assert len(lignes) == len(drapeaux), f"{f} : {len(lignes)} paquets hachés, {len(drapeaux)} drapeaux"
for d, l in zip(drapeaux, lignes):
    if "K" in d:
        c = [x.strip() for x in l.split(",")]
        print(f, c[4], c[5])

#!/usr/bin/env python3
"""Empreintes attendues d'images AVIF d'après libavif (avifdec, qui décode
l'AV1 par libdav1d) : plans Y, Cb, Cr puis opacité de l'image principale,
avant conversion en RVB et transformations, au format de la crate
(`yuv420p`, `yuva444p10le`, `gray`…).

avifdec écrit les plans YCbCr en Y4M (16 bits petit-boutiste au-delà de 8
bits) ; l'opacité n'y passe qu'en 4:4:4 8 bits (C444alpha) : sinon, elle est
reprise du PNG d'avifdec (canal alpha, ramené de 16 bits à la profondeur de
l'image), qui la recopie sans la changer.

  avif_attendu.py [--no-strict] image.avif…   (ligne : fichier format empreinte)

`--no-strict` : avifdec sans ses vérifications strictes (une ouverture
propre `clap` non entière est alors ignorée, comme le fait la crate).
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile


def y4m(chemin):
    d = open(chemin, "rb").read()
    fin = d.index(b"\n")
    entete = d[:fin].decode().split()
    w = int(next(x for x in entete if x.startswith("W"))[1:])
    h = int(next(x for x in entete if x.startswith("H"))[1:])
    c = next((x[1:] for x in entete if x.startswith("C")), "420jpeg")
    m = re.match(r"(420|422|444|mono)(jpeg|paldv|mpeg2)?(?:p?(\d+))?(alpha)?$", c)
    sous, prof, alpha = m.group(1), int(m.group(3) or 8), bool(m.group(4))
    o = 2 if prof > 8 else 1
    sh, sv = {"420": (2, 2), "422": (2, 1), "444": (1, 1), "mono": (0, 0)}[sous]
    taille_c = 0 if sous == "mono" else ((w + sh - 1) // sh) * ((h + sv - 1) // sv)
    image = d[fin + 1:]
    assert image.startswith(b"FRAME"), "Y4M : une image"
    image = image[image.index(b"\n") + 1:]
    n = (w * h + 2 * taille_c + (w * h if alpha else 0)) * o
    plans = image[:n]
    return w, h, sous, prof, alpha, plans


def principal(f, options):
    with tempfile.TemporaryDirectory() as d:
        sortie = os.path.join(d, "i.y4m")
        info = subprocess.run(["avifdec", *options, f, sortie], capture_output=True, text=True, check=True).stdout
        w, h, sous, prof, alpha_y4m, plans = y4m(sortie)
        a_present = re.search(r"\* Alpha\s*:\s*(\S+)", info).group(1) != "Absent"
        if a_present and not alpha_y4m:
            png = os.path.join(d, "i.png")
            subprocess.run(["avifdec", *options, "-d", "16" if prof > 8 else "8", f, png], capture_output=True, check=True)
            brut = subprocess.run(["ffmpeg", "-v", "error", "-i", png, "-vf", "alphaextract", "-f", "rawvideo", "-pix_fmt",
                                   "gray16le" if prof > 8 else "gray", "-"], capture_output=True, check=True).stdout
            if prof > 8:
                m = (1 << prof) - 1
                vals = [int.from_bytes(brut[2 * i:2 * i + 2], "little") for i in range(w * h)]
                brut = b"".join(((v * m + 32767) // 65535).to_bytes(2, "little") for v in vals)
            plans += brut
    # Matrice identité en 4:4:4 : plans G, B, R. Monochrome : « gray »,
    # opacité comprise (nom de la crate).
    identite = re.search(r"\* Matrix Coeffs\.\s*:\s*0\b", info) is not None
    if sous == "mono":
        base = "gray"
    elif sous == "444" and identite:
        base = "gbr%sp" % ("a" if a_present else "")
    else:
        base = "yuv%s%sp" % ("a" if a_present else "", sous)
    return base + ("%dle" % prof if prof > 8 else ""), plans


options = [a for a in sys.argv[1:] if a.startswith("--")]
for f in sys.argv[1:]:
    if f.startswith("--"):
        continue
    fmt, plans = principal(f, options)
    print(os.path.basename(f), fmt, hashlib.sha256(plans).hexdigest())

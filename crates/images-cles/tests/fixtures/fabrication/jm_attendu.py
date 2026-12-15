#!/usr/bin/env python3
# Empreintes attendues des vidéos JM que ffmpeg ne décode pas (11 et 13 bits,
# monochrome dont la chrominance déclarée n'a pas la profondeur de la
# luminance), d'après le décodeur de référence JM 19.0 (ldecod) : toutes les
# images de ces vidéos sont des IDR ; une ligne par image (fichier, format,
# rang, SHA-256 des plans, comme `Plans::format` les nomme).
#
#   LDECOD=…/bin/ldecod.exe python3 -I fabrication/jm_attendu.py > attendu-jm.txt
import hashlib, os, subprocess, sys, tempfile

LDECOD = os.environ["LDECOD"]
VIDEOS = [  # fichier, format, chroma_format_idc, profondeur
    ("jm-420-11.264", "yuv420p11le", 1, 11),
    ("jm-422-11-paff.264", "yuv422p11le", 2, 11),
    ("jm-444-13.264", "yuv444p13le", 3, 13),
    ("jm-400-12.264", "gray12le", 0, 12),
]
L, H = 96, 64
for f, fmt, idc, bd in VIDEOS:
    with tempfile.TemporaryDirectory() as d:
        sortie = os.path.join(d, "jm.yuv")
        subprocess.run([LDECOD, "-i", os.path.abspath(f), "-o", sortie], cwd=d, check=True, capture_output=True)
        brut = open(sortie, "rb").read()
    o = 2 if bd > 8 else 1
    # JM écrit le monochrome en 4:2:0 (chrominance au milieu) : la luminance seule compte.
    cw, ch = {0: (L // 2, H // 2), 1: (L // 2, H // 2), 2: (L // 2, H), 3: (L, H)}[idc]
    image = (L * H + 2 * cw * ch) * o
    assert len(brut) % image == 0, f
    for n in range(len(brut) // image):
        plans = brut[n * image:(n + 1) * image]
        if idc == 0:
            plans = plans[:L * H * o]
        print(f, fmt, n, hashlib.sha256(plans).hexdigest())

#!/usr/bin/env python3
# Flux MPEG-2 en trames séparées (picture_structure 1 et 2), que ffmpeg ne
# sait pas coder : chaque trame d'une source entrelacée est codée à part,
# comme une image de demi-hauteur (images I seules), puis les en-têtes sont
# réécrits : hauteur doublée, progressive_sequence à 0, picture_structure
# « trame du haut » puis « du bas », frame_pred_frame_dct et
# progressive_frame à 0. Dans une trame, la syntaxe des macroblocs I ne
# dépend pas de ces champs : les tranches restent valides.
#
#   trames_mpeg2.py haut.m2v bas.m2v sortie.m2v [ip]
# Avec « ip », la seconde trame de chaque image est rendue P (type d'image
# réécrit) : seule la première est alors décodable.
import sys

def codes(d):
    out, i = [], 0
    while True:
        i = d.find(b"\x00\x00\x01", i)
        if i < 0 or i + 3 >= len(d):
            return out
        out.append(i)
        i += 3

def unites(d):
    c = codes(d)
    return [d[p:(c[k + 1] if k + 1 < len(c) else len(d))] for k, p in enumerate(c)]

def ecrire_bits(b, pos, n, v):
    for k in range(n):
        bit = (v >> (n - 1 - k)) & 1
        o, r = divmod(pos + k, 8)
        b[o] = (b[o] & ~(0x80 >> r)) | (bit << (7 - r))

def images(d):
    # Découpe en images : en-têtes qui précèdent (séquence, GOP), puis
    # l'image, ses extensions et ses tranches.
    out, cour, tranches = [], [], False
    for u in unites(d):
        est_tranche = 0x01 <= u[3] <= 0xAF
        if tranches and not est_tranche and u[3] != 0xB2:
            out.append(cour)
            cour, tranches = [], False
        tranches |= est_tranche
        cour.append(u)
    if cour:
        out.append(cour)
    return out

def reecrire(u, structure, ip=False):
    b = bytearray(u)
    t = b[3]
    if t == 0xB3:
        v = (b[5] & 0x0F) << 8 | b[6]
        ecrire_bits(b, 32 + 12, 12, v * 2)
    elif t == 0xB5 and b[4] >> 4 == 1:
        ecrire_bits(b, 32 + 12, 1, 0)  # progressive_sequence
    elif t == 0xB5 and b[4] >> 4 == 8:
        base = 32
        ecrire_bits(b, base + 22, 2, structure)
        ecrire_bits(b, base + 24, 1, 0)  # top_field_first
        ecrire_bits(b, base + 25, 1, 0)  # frame_pred_frame_dct
        ecrire_bits(b, base + 30, 1, 0)  # repeat_first_field
        ecrire_bits(b, base + 32, 1, 0)  # progressive_frame
    elif t == 0x00 and ip:
        ecrire_bits(b, 32 + 10, 3, 2)  # picture_coding_type P
    return bytes(b)

haut = open(sys.argv[1], "rb").read()
bas = open(sys.argv[2], "rb").read()
ip = len(sys.argv) > 4 and sys.argv[4] == "ip"
ih, ib = images(haut), images(bas)
sortie = bytearray()
for k, (h, b) in enumerate(zip(ih, ib)):
    for u in h:
        sortie += reecrire(u, 1)
    for u in b:
        # Seconde trame : ses en-têtes de séquence et de GOP sont omis.
        if u[3] in (0xB3, 0xB8) or (u[3] == 0xB5 and u[4] >> 4 in (1, 2)):
            continue
        sortie += reecrire(u, 2, ip and k % 2 == 1)
open(sys.argv[3], "wb").write(sortie)

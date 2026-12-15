#!/usr/bin/env python3
# Relève les tables du DV (IEC 61834, SMPTE 314M et 370M) dans les sources
# de ffmpeg 6.1.1, contrôle que chacune se trouve octet pour octet dans la
# libavcodec installée (ce sont bien celles du décodeur de référence auquel
# la crate est comparée), contrôle les codes, puis écrit src/tables_dv.rs.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
#       python3 -I generer.py
import os, re, struct, sys
from fractions import Fraction

SRC = os.environ.get("FFMPEG_SRC")
LIB = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60")
if not SRC:
    sys.exit("FFMPEG_SRC : dossier des sources de ffmpeg 6.1.1")
binaire = open(LIB, "rb").read()
ICI = os.path.dirname(os.path.abspath(__file__))

def source(f):
    t = open(os.path.join(SRC, "libavcodec", f), encoding="utf-8").read()
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    return re.sub(r"//[^\n]*", " ", t)

def tableau(f, nom, n, fmt):
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\s*(\[[^\]]*\])+\s*=\s*\{", t)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    i, prof = m.end(), 1
    while prof:
        prof += {"{": 1, "}": -1}.get(t[i], 0)
        i += 1
    v = [int(x, 0) for x in re.findall(r"-?(?:0x[0-9A-Fa-f]+|\d+)", t[m.end():i - 1])]
    if len(v) != n:
        sys.exit(f"{nom} : {len(v)} valeurs, {n} attendues")
    if b"".join(struct.pack("<" + fmt, x) for x in v) not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")
    return v

zz248 = tableau("dvdata.c", "ff_dv_zigzag248_direct", 64, "B")
qs = tableau("dvdata.c", "ff_dv_quant_shifts", 88, "B")
qo = tableau("dvdata.c", "ff_dv_quant_offset", 4, "B")
vlen = tableau("dvdata.c", "ff_dv_vlc_len", 409, "B")
vrun = tableau("dvdata.c", "ff_dv_vlc_run", 409, "B")
vniv = tableau("dvdata.c", "ff_dv_vlc_level", 409, "B")
poids = {n: tableau("dvdec.c", "dv_iweight_" + n, 64, "H") for n in ["88", "248", "1080_y", "1080_c", "720_y", "720_c"]}
pas100 = tableau("dvdec.c", "dv100_qstep", 16, "B")
aires = tableau("dvdec.c", "dv_quant_areas", 4, "B")
tailles25 = tableau("dv_profile.c", "block_sizes_dv2550", 8, "B")
tailles100 = tableau("dv_profile.c", "block_sizes_dv100", 8, "B")
zz = tableau("mathtables.c", "ff_zigzag_direct", 64, "B")

# Codes comme ff_vlc_init_from_lengths : dans l'ordre de la table, chaque
# niveau non nul suivi d'un bit de signe (0 : positif, 1 : négatif).
entrees = []
for l, r, n in zip(vlen, vrun, vniv):
    if n:
        entrees += [(l + 1, r, n), (l + 1, r, -n)]
    else:
        entrees.append((l, r, 0))
codes, acc = [], 0
for l, r, n in entrees:
    codes.append((acc >> (32 - l), l, r, n))
    acc += 1 << (32 - l)
if acc != 1 << 32:
    sys.exit(f"somme de Kraft : {Fraction(acc, 1 << 32)}, 1 attendu")
for a in codes:
    for b in codes:
        if a is not b and a[1] <= b[1] and b[0] >> (b[1] - a[1]) == a[0]:
            sys.exit("préfixe commun")
fins = [c for c in codes if c[2] == 127]
if len(fins) != 1 or fins[0][:2] != (0b0110, 4):
    sys.exit("fin de bloc : 0110 attendu")
if sorted(zz248) != list(range(64)) or sorted(zz) != list(range(64)):
    sys.exit("balayages")

def liste(v, l=16):
    return ",\n".join("    " + ", ".join(str(x) for x in v[i:i + l]) for i in range(0, len(v), l))

o = ["//! Tables du DV (IEC 61834, SMPTE 314M et 370M), relevées dans ffmpeg 6.1.1",
     "//! et contrôlées par `outils/tables-dv/generer.py`, qui écrit ce fichier :",
     "//! ne pas le modifier à la main.", "",
     "/// Balayage en zigzag (8×8).", f"pub const ZIGZAG: [u8; 64] = [\n{liste(zz)},\n];", "",
     "/// Balayage du mode 2-4-8 (trames entrelacées dans le bloc, comme ffmpeg).",
     f"pub const ZIGZAG_248: [u8; 64] = [\n{liste(zz248)},\n];", "",
     "/// Décalages de quantification par numéro (QNO + origine de la classe) et zone.",
     "pub const QUANT_DECALAGES: [[u8; 4]; 22] = [\n" + ",\n".join(f"    [{', '.join(map(str, qs[i:i + 4]))}]" for i in range(0, 88, 4)) + ",\n];",
     f"/// Origine du numéro de quantification par classe.\npub const QUANT_ORIGINE: [u8; 4] = [{', '.join(map(str, qo))}];",
     f"/// Fin (exclue) des zones de quantification, en rang du balayage.\npub const ZONES: [u8; 4] = [{', '.join(map(str, aires))}];", "",
     "/// Codes des coefficients : (code, longueur, parcours, niveau signé) ;",
     "/// fin de bloc : parcours 127.",
     f"pub const CODES: [(u32, u8, u8, i16); {len(codes)}] = [\n" + ",\n".join(f"    ({c}, {l}, {r}, {n})" for c, l, r, n in codes) + ",\n];", ""]
for n, v in poids.items():
    o.append(f"/// Pondération inverse `dv_iweight_{n}` (14 bits de fraction en SD).\npub const POIDS_{n.upper()}: [u16; 64] = [\n{liste(v, 8)},\n];")
o += [f"/// Pas de quantification du DV100 par QNO.\npub const PAS_DV100: [u8; 16] = [{', '.join(map(str, pas100))}];",
      f"/// Tailles des blocs (bits) d'un macrobloc : DV25 et DV50.\npub const TAILLES_25_50: [u8; 8] = [{', '.join(map(str, tailles25))}];",
      f"/// Tailles des blocs (bits) d'un macrobloc : DV100.\npub const TAILLES_100: [u8; 8] = [{', '.join(map(str, tailles100))}];", ""]
open(os.path.join(ICI, "..", "..", "src", "tables_dv.rs"), "w").write("\n".join(o))
print(f"{len(codes)} codes, tables écrites")

#!/usr/bin/env python3
# Relève les tables de VP8 (RFC 6386) dans les sources de ffmpeg 6.1.1 :
# probabilités des modes intra des images clés, probabilités des jetons de
# coefficients (par défaut et de mise à jour), bandes, catégories,
# quantificateurs ; contrôle que chacune se trouve octet pour octet dans la
# libavcodec installée, puis écrit src/tables_vp8.rs. Les arbres de codes,
# minuscules, sont écrits à la main dans src/vp8.rs.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
#       python3 -I generer.py
import os, re, struct, sys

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

def tableau(f, nom, n, fmt="B"):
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

ymode = tableau("vp8data.h", "vp8_pred16x16_prob_intra", 4)
uvmode = tableau("vp8data.h", "vp8_pred8x8c_prob_intra", 3)
bmode = tableau("vp8data.h", "vp8_pred4x4_prob_intra", 900)
bande = tableau("vp8data.h", "vp8_coeff_band", 16)
defaut = tableau("vp8data.h", "vp8_token_default_probs", 1056)
maj = tableau("vp8data.h", "vp8_token_update_probs", 1056)
dcq = tableau("vp8data.h", "vp8_dc_qlookup", 128)
acq = tableau("vp8data.h", "vp8_ac_qlookup", 128, "H")
cats = [tableau("vp8data.h", "vp8_dct_cat1_prob", 2), tableau("vp8data.h", "vp8_dct_cat2_prob", 3)]
cats += [tableau("vp8data.c", f"vp8_dct_cat{k}_prob", n) for k, n in [(3, 4), (4, 5), (5, 6), (6, 12)]]
def expressions(f, nom, n):
    """Tableau dont les éléments sont des expressions entières simples (a + b * c)."""
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\s*\[[^\]]*\]\s*=\s*\{(.*?)\}", t, re.S)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    v = []
    for e in m.group(1).split(","):
        e = e.strip()
        if not e:
            continue
        if not re.fullmatch(r"[0-9+* ]+", e):
            sys.exit(f"{nom} : expression inattendue {e!r}")
        v.append(sum(eval_produit(x) for x in e.split("+")))
    v += [0] * (n - len(v))
    if b"".join(struct.pack("<B", x) for x in v) not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")
    return v

def eval_produit(x):
    r = 1
    for f in x.split("*"):
        r *= int(f)
    return r

zz = expressions("mathtables.c", "ff_zigzag_scan", 17)[:16]
if sorted(zz) != list(range(16)):
    sys.exit("balayage")
if any(c[-1] != 0 for c in cats):
    sys.exit("catégories : 0 final attendu")

def liste(v, l=16):
    return ",\n".join("    " + ", ".join(str(x) for x in v[i:i + l]) for i in range(0, len(v), l))

def p4(v):
    # [4][8][3][11]
    o = []
    for i in range(4):
        b = []
        for j in range(8):
            c = []
            for k in range(3):
                d = v[((i * 8 + j) * 3 + k) * 11:((i * 8 + j) * 3 + k + 1) * 11]
                c.append("[" + ", ".join(map(str, d)) + "]")
            b.append("        [" + ", ".join(c) + "]")
        o.append("    [\n" + ",\n".join(b) + ",\n    ]")
    return "[\n" + ",\n".join(o) + ",\n]"

o = ["//! Tables de VP8 (RFC 6386), relevées dans ffmpeg 6.1.1 et contrôlées par",
     "//! `outils/tables-vp8/generer.py`, qui écrit ce fichier : ne pas le",
     "//! modifier à la main. Modes 4×4 dans l'ordre de ffmpeg : V, H, DC, DDL,",
     "//! DDR, VR, HD, VL, HU, TM.", "",
     f"/// Mode 16×16 des images clés.\npub const MODE_Y: [u8; 4] = [{', '.join(map(str, ymode))}];",
     f"/// Mode de chrominance des images clés.\npub const MODE_UV: [u8; 3] = [{', '.join(map(str, uvmode))}];",
     "/// Modes 4×4 des images clés, selon les modes du dessus et de gauche.",
     "pub const MODE_B: [[[u8; 9]; 10]; 10] = [\n" + ",\n".join("    [" + ", ".join("[" + ", ".join(map(str, bmode[(a * 10 + g) * 9:(a * 10 + g + 1) * 9])) + "]" for g in range(10)) + "]" for a in range(10)) + ",\n];",
     f"/// Bande de chaque rang de coefficient.\npub const BANDE: [u8; 16] = [{', '.join(map(str, bande))}];",
     f"/// Balayage en zigzag 4×4.\npub const ZIGZAG: [u8; 16] = [{', '.join(map(str, zz))}];",
     "/// Probabilités des jetons par défaut : [type][bande][contexte][nœud].",
     f"pub const JETONS: [[[[u8; 11]; 3]; 8]; 4] = {p4(defaut)};",
     "/// Probabilités de mise à jour des jetons.",
     f"pub const JETONS_MAJ: [[[[u8; 11]; 3]; 8]; 4] = {p4(maj)};",
     f"/// Quantificateur du terme continu par indice.\npub const QUANT_DC: [u8; 128] = [\n{liste(dcq)},\n];",
     f"/// Quantificateur des autres coefficients par indice.\npub const QUANT_AC: [u16; 128] = [\n{liste(acq)},\n];",
     "/// Probabilités des bits supplémentaires des catégories 1 à 6 (0 final).",
     "pub const CATEGORIES: [&[u8]; 6] = [" + ", ".join("&[" + ", ".join(map(str, c)) + "]" for c in cats) + "];", ""]
open(os.path.join(ICI, "..", "..", "src", "tables_vp8.rs"), "w").write("\n".join(o))
print("tables écrites")

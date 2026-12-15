#!/usr/bin/env python3
# Relève les tables d'Apple ProRes (balayages progressif et entrelacé,
# livres de codes adaptatifs du terme continu et des coefficients) dans les
# sources de ffmpeg 6.1.1, contrôle que chacune se trouve octet pour octet
# dans la libavcodec installée, puis écrit src/tables_prores.rs.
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

prog = tableau("proresdata.c", "ff_prores_progressive_scan", 64)
entr = tableau("proresdata.c", "ff_prores_interlaced_scan", 64)
dc = tableau("proresdec2.c", "dc_codebook", 7)
run = tableau("proresdec2.c", "run_to_cb", 16)
lev = tableau("proresdec2.c", "lev_to_cb", 10)
premier = re.search(r"#define\s+FIRST_DC_CB\s+(0x[0-9A-Fa-f]+)", source("proresdec2.c"))
if not premier:
    sys.exit("FIRST_DC_CB introuvable")
for b in [prog, entr]:
    if sorted(b) != list(range(64)):
        sys.exit("balayage : pas une permutation")

def liste(v, l=16):
    return ",\n".join("    " + ", ".join(str(x) for x in v[i:i + l]) for i in range(0, len(v), l))

o = ["//! Tables d'Apple ProRes, relevées dans ffmpeg 6.1.1 et contrôlées par",
     "//! `outils/tables-prores/generer.py`, qui écrit ce fichier : ne pas le",
     "//! modifier à la main.", "",
     f"/// Balayage des images progressives.\npub const BALAYAGE_PROGRESSIF: [u8; 64] = [\n{liste(prog)},\n];", "",
     f"/// Balayage des images entrelacées.\npub const BALAYAGE_ENTRELACE: [u8; 64] = [\n{liste(entr)},\n];", "",
     "/// Livres de codes : ordre de Rice (bits 7-5), ordre exp-Golomb (4-2),",
     "/// seuil de bascule (1-0).",
     f"pub const PREMIER_DC: u8 = {int(premier.group(1), 16)};",
     f"/// Terme continu suivant, selon le code précédent (borné à 6).\npub const DC: [u8; 7] = [{', '.join(map(str, dc))}];",
     f"/// Parcours, selon le parcours précédent (borné à 15).\npub const PARCOURS: [u8; 16] = [{', '.join(map(str, run))}];",
     f"/// Niveau, selon le niveau précédent (borné à 9).\npub const NIVEAU: [u8; 10] = [{', '.join(map(str, lev))}];", ""]
open(os.path.join(ICI, "..", "..", "src", "tables_prores.rs"), "w").write("\n".join(o))
print("tables écrites")

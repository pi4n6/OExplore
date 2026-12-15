#!/usr/bin/env python3
# Relève les petites tables du décodeur Theora de ffmpeg 6.1.1 (`vp3data.h`,
# `vp3.c`, `mathtables.c`) : longueurs des codes des plages de superblocs
# (qui servent aussi aux indices de quantification par bloc), plages de fin
# de bloc, plages de zéros et bits de complément de chaque jeton, valeurs
# des coefficients de chaque jeton, parcours de Hilbert dans un superbloc,
# balayage en zigzag. Contrôle que chacune se trouve octet pour octet dans la
# libavcodec installée, que les valeurs des jetons 17 à 22 suivent la règle
# « moitié positive, moitié négative » que la crate calcule, puis écrit
# src/tables_theora.rs.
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


def valeurs(f, nom):
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\b[^=;{]*=\s*\{", t)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    i, prof = m.end(), 1
    while prof:
        prof += {"{": 1, "}": -1}.get(t[i], 0)
        i += 1
    return [int(x, 0) for x in re.findall(r"-?(?:0x[0-9A-Fa-f]+|\d+)", t[m.end():i - 1])]


def present(nom, v, fmt):
    o = b"".join(struct.pack("<" + fmt, x) for x in v)
    if o not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")


def tableau(f, nom, n, fmt="B"):
    v = valeurs(f, nom)
    if len(v) != n:
        sys.exit(f"{nom} : {len(v)} valeurs au lieu de {n}")
    present(nom, v, fmt)
    return v


sb = tableau("vp3data.h", "superblock_run_length_vlc_lens", 34)
eob = tableau("vp3data.h", "eob_run_table", 14)
zb = tableau("vp3data.h", "zero_run_base", 32)
zbits = tableau("vp3data.h", "zero_run_get_bits", 32)
cbits = tableau("vp3data.h", "coeff_get_bits", 32)
hilbert = tableau("vp3.c", "hilbert_offset", 32)
zigzag = tableau("mathtables.c", "ff_zigzag_direct", 64)

# Valeurs des coefficients : tables constantes (jetons 7 à 16, 23 à 31) et
# tables à complément (17 à 22), première moitié positive à partir d'une
# base, seconde moitié négative ; contrôlées dans libavcodec (int16).
noms = {}
for x in re.findall(r"coeff_table_token_[0-9_]+", source("vp3data.h")):
    noms.setdefault(x, None)
valeur = {}
for nom in noms:
    v = valeurs("vp3data.h", nom)
    present(nom, v, "h")
    for jeton in map(int, nom[len("coeff_table_token_"):].split("_")):
        valeur[jeton] = v
constantes = {}
bases = {}
for jeton in range(7, 32):
    v = valeur[jeton]
    if len(v) != 1 << cbits[jeton]:
        sys.exit(f"jeton {jeton} : {len(v)} valeurs pour {cbits[jeton]} bits")
    if jeton in (17, 18, 19, 20, 21, 22):
        n = len(v) // 2
        base = v[0]
        if v != [base + k for k in range(n)] + [-(base + k) for k in range(n)]:
            sys.exit(f"jeton {jeton} : ni base ni signe")
        bases[jeton] = base
    else:
        constantes[jeton] = v
if any(eob[2 * k + 1] > 12 for k in range(7)):
    sys.exit("plage de fin de bloc trop longue")


def liste(v, l=16):
    return ",\n    ".join(", ".join(str(x) for x in v[k:k + l]) for k in range(0, len(v), l))


o = ["// Écrit par outils/tables-theora/generer.py d'après ffmpeg 6.1.1 (vp3data.h,",
     "// vp3.c, mathtables.c) ; chaque table est contrôlée dans libavcodec.",
     "// Ne pas modifier à la main.", "",
     "/// Longueurs des codes des plages de superblocs (et des indices de",
     "/// quantification par bloc), valeurs 1 à 34 dans l'ordre ; 34 : 12 bits de plus.",
     f"pub const PLAGE_SB: [u8; 34] = [\n    {liste(sb, 17)}\n];", "",
     "/// Jetons 0 à 6 : plage de fins de bloc (base, bits de complément).",
     "pub const FIN_DE_BLOC: [(u16, u8); 7] = [" + ", ".join(f"({eob[2 * k]}, {eob[2 * k + 1]})" for k in range(7)) + "];", "",
     "/// Plage de zéros de chaque jeton : base et bits de complément.",
     f"pub const ZEROS_BASE: [u8; 32] = [\n    {liste(zb)}\n];",
     f"pub const ZEROS_BITS: [u8; 32] = [\n    {liste(zbits)}\n];", "",
     "/// Bits de complément du coefficient de chaque jeton.",
     f"pub const COEFF_BITS: [u8; 32] = [\n    {liste(cbits)}\n];", "",
     "/// Coefficients des jetons sans base (7 à 16, 23 à 31), selon les bits lus.",
     "pub const COEFF_CONSTANTS: [&[i16]; 32] = ["]
for jeton in range(32):
    v = constantes.get(jeton)
    o.append(f"    &[{', '.join(str(x) for x in v)}]," if v else "    &[],")
o += ["];", "",
      "/// Jetons 17 à 22 : première valeur ; les bits de complément donnent",
      "/// `base + k` (première moitié) ou `-(base + k)` (seconde).",
      "pub const COEFF_BASE: [i16; 6] = [" + ", ".join(str(bases[j]) for j in range(17, 23)) + "];", "",
      "/// Position (x, y) des 16 blocs d'un superbloc, dans l'ordre de codage.",
      "pub const HILBERT: [(u8, u8); 16] = [" + ", ".join(f"({hilbert[2 * k]}, {hilbert[2 * k + 1]})" for k in range(16)) + "];", "",
      "/// Balayage en zigzag (`ff_zigzag_direct`).",
      f"pub const ZIGZAG: [u8; 64] = [\n    {liste(zigzag)}\n];", ""]
cible = os.path.join(ICI, "../../src/tables_theora.rs")
open(cible, "w", encoding="utf-8").write("\n".join(o))
print(f"{cible} écrit")

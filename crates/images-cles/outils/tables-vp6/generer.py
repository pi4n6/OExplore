#!/usr/bin/env python3
# Relève les tables du décodeur VP6 de ffmpeg 6.1.1 (`vp56data.c`,
# `vp6data.h`) qui servent aux images clés : quantification, arbres et
# probabilités des jetons, modèles par défaut, probabilités de mise à jour des
# modèles, ordre des coefficients, groupes de coefficients, combinaisons
# linéaires du terme continu, correspondances des arbres de Huffman.
# Contrôle que chacune se trouve octet pour octet dans la libavcodec
# installée (sauf `vp6_dccv_lc` et les correspondances des arbres de
# Huffman, que le compilateur a intégrées au code), puis écrit
# src/tables_vp6.rs.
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


def corps(f, nom):
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\b[^=;{]*=\s*\{", t)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    i, prof = m.end(), 1
    while prof:
        prof += {"{": 1, "}": -1}.get(t[i], 0)
        i += 1
    return t[m.end():i - 1]


def nombres(texte):
    return [int(x, 0) for x in re.findall(r"-?(?:0x[0-9A-Fa-f]+|\d+)", texte)]


def present(nom, v, fmt):
    o = b"".join(struct.pack("<" + fmt, x) for x in v)
    if o not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")


def tableau(f, nom, n, fmt="B", controle=True):
    v = nombres(corps(f, nom))
    if len(v) != n:
        sys.exit(f"{nom} : {len(v)} valeurs au lieu de {n}")
    if controle:
        present(nom, v, fmt)
    return v


def arbre(f, nom):
    # VP56Tree : { val, prob_idx }, l'indice omis (feuilles) valant 0.
    paires = []
    for e in re.findall(r"\{([^{}]*)\}", corps(f, nom)):
        v = nombres(e)
        paires.append((v[0], v[1] if len(v) > 1 else 0))
    present(nom, [x for p in paires for x in p], "b")
    return paires


b6to4 = tableau("vp56data.c", "ff_vp56_b6to4", 6)
parse = tableau("vp56data.c", "ff_vp56_coeff_parse_table", 66)
pc = arbre("vp56data.c", "ff_vp56_pc_tree")
biais = tableau("vp56data.c", "ff_vp56_coeff_bias", 11)
longueurs = tableau("vp56data.c", "ff_vp56_coeff_bit_length", 6)
ac = tableau("vp56data.c", "ff_vp56_ac_dequant", 64)
dc = tableau("vp56data.c", "ff_vp56_dc_dequant", 64)
ordre = tableau("vp6data.h", "vp6_def_coeff_reorder", 64)
runv = tableau("vp6data.h", "vp6_def_runv_coeff_model", 28)
dccv_pct = tableau("vp6data.h", "vp6_dccv_pct", 22)
ordre_pct = tableau("vp6data.h", "vp6_coeff_reorder_pct", 64)
runv_pct = tableau("vp6data.h", "vp6_runv_pct", 28)
ract_pct = tableau("vp6data.h", "vp6_ract_pct", 396)
# Boucles déroulées par le compilateur : ces valeurs sont dans les
# instructions, pas dans une table ; contrôlées par les essais (chaque terme
# continu du codeur booléen dépend des facteurs, chaque arbre de Huffman des
# correspondances).
lc = tableau("vp6data.h", "vp6_dccv_lc", 30, controle=False)
non_controlees = ["vp6_dccv_lc", "vp6_huff_coeff_map", "vp6_huff_run_map"]
groupes = tableau("vp6data.h", "vp6_coeff_groups", 64)
pcr = arbre("vp6data.h", "vp6_pcr_tree")
huff_coeff = tableau("vp6data.h", "vp6_huff_coeff_map", 22, controle=False)
huff_plage = tableau("vp6data.h", "vp6_huff_run_map", 16, controle=False)
if len(pc) != 11 or len(pcr) != 17:
    sys.exit("arbres : longueurs inattendues")


def liste(v, l=16):
    return ",\n    ".join(", ".join(str(x) for x in v[k:k + l]) for k in range(0, len(v), l))


def lignes(v, l):
    return "[\n    " + ",\n    ".join("[" + ", ".join(str(x) for x in v[k:k + l]) + "]" for k in range(0, len(v), l)) + ",\n]"


def paires(p):
    return "[" + ", ".join(f"({a}, {b})" for a, b in p) + "]"


ract = [ract_pct[k * 66:(k + 1) * 66] for k in range(6)]
o = ["// Écrit par outils/tables-vp6/generer.py d'après ffmpeg 6.1.1 (vp56data.c,",
     "// vp6data.h) ; chaque table est contrôlée dans libavcodec, sauf DCCV_LC,",
     "// HUFF_COEFF et HUFF_PLAGES, que le compilateur a intégrées au code.",
     "// Ne pas modifier à la main.", "",
     "/// Bloc (0 à 5 dans le macrobloc) → voisin de gauche (0, 1 : luminance ; 2 : Cb ; 3 : Cr).",
     "pub const B6TO4: [u8; 6] = [" + ", ".join(map(str, b6to4)) + "];", "",
     "/// Probabilités des bits de complément des catégories 5 à 10, du bit de poids fort au plus faible.",
     "pub const PARSE: [[u8; 11]; 6] = " + lignes(parse, 11) + ";", "",
     "/// Arbre des catégories (ffmpeg : `VP56Tree`, (saut, indice de probabilité) ; feuille : (-valeur, 0)).",
     "pub const ARBRE_CATEGORIES: [(i8, i8); 11] = " + paires(pc) + ";", "",
     "/// Valeur de base de chaque jeton (0 à 10).",
     "pub const BIAIS: [u8; 11] = [" + ", ".join(map(str, biais)) + "];",
     "/// Nombre de bits de complément, moins un, des catégories 5 à 10.",
     "pub const LONGUEURS: [u8; 6] = [" + ", ".join(map(str, longueurs)) + "];", "",
     "/// Pas de quantification des coefficients alternatifs et du terme continu, par quantificateur.",
     f"pub const AC: [u8; 64] = [\n    {liste(ac)}\n];",
     f"pub const DC: [u8; 64] = [\n    {liste(dc)}\n];", "",
     "/// Ordre des coefficients par défaut (bande de chaque position du zigzag).",
     f"pub const ORDRE: [u8; 64] = [\n    {liste(ordre)}\n];", "",
     "/// Modèle des plages de zéros par défaut (positions 1 à 5, puis 6 à 63).",
     "pub const PLAGES: [[u8; 14]; 2] = " + lignes(runv, 14) + ";", "",
     "/// Probabilités de mise à jour : terme continu, ordre, plages, jetons alternatifs.",
     "pub const DCCV_PCT: [[u8; 11]; 2] = " + lignes(dccv_pct, 11) + ";",
     f"pub const ORDRE_PCT: [u8; 64] = [\n    {liste(ordre_pct)}\n];",
     "pub const PLAGES_PCT: [[u8; 14]; 2] = " + lignes(runv_pct, 14) + ";",
     "/// [type de code][plan][groupe][nœud].",
     "pub const RACT_PCT: [[[[u8; 11]; 6]; 2]; 3] = ["]
for ct in range(3):
    o.append("    [")
    for pt in range(2):
        g = ract[ct * 2 + pt]
        o.append("        [" + ", ".join("[" + ", ".join(map(str, g[k * 11:(k + 1) * 11])) + "]" for k in range(6)) + "],")
    o.append("    ],")
o += ["];", "",
      "/// Modèle du terme continu selon le contexte (0 à 2) : (facteur, décalage) de chacun des cinq premiers nœuds.",
      "pub const DCCV_LC: [[(i32, i32); 5]; 3] = [",
      *[f"    {paires([(lc[c * 10 + 2 * k], lc[c * 10 + 2 * k + 1]) for k in range(5)])}," for c in range(3)],
      "];", "",
      "/// Groupe de chaque indice de coefficient.",
      f"pub const GROUPES: [u8; 64] = [\n    {liste(groupes)}\n];", "",
      "/// Arbre des plages de zéros (feuille 0 : plage longue, 6 bits de plus).",
      "pub const ARBRE_PLAGES: [(i8, i8); 17] = " + paires(pcr) + ";", "",
      "/// Huffman : nœud ou symbole fils de chaque nœud interne (12 symboles ; 9 pour les plages),",
      "/// les nœuds internes numérotés à la suite des symboles.",
      "pub const HUFF_COEFF: [u8; 22] = [" + ", ".join(map(str, huff_coeff)) + "];",
      "pub const HUFF_PLAGES: [u8; 16] = [" + ", ".join(map(str, huff_plage)) + "];", ""]
cible = os.path.join(ICI, "../../src/tables_vp6.rs")
open(cible, "w", encoding="utf-8").write("\n".join(o))
print(f"{cible} écrit ; non trouvées dans libavcodec (intégrées au code) : {', '.join(non_controlees)}")

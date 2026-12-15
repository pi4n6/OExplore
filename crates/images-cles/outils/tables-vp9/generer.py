#!/usr/bin/env python3
# Relève les tables de VP9 dans les sources de ffmpeg 6.1.1 : tailles des
# blocs, probabilités des partitions et des modes intra des images clés,
# quantificateurs (8, 10 et 12 bits), types de transformée selon le mode,
# balayages et leurs voisins, modèle de Pareto des probabilités de jetons,
# probabilités par défaut (taille de transformée, saut, jetons), table de
# mise à jour différentielle des probabilités ; contrôle que chacune se trouve
# octet pour octet dans la libavcodec installée (et, pour celles que libvpx
# range de la même façon, dans libvpx), puis écrit src/tables_vp9.rs.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
#       LIBVPX=/usr/lib/x86_64-linux-gnu/libvpx.so.9 python3 -I generer.py
import os, re, struct, sys

SRC = os.environ.get("FFMPEG_SRC")
LIB = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60")
VPX = os.environ.get("LIBVPX", "/usr/lib/x86_64-linux-gnu/libvpx.so.9")
if not SRC:
    sys.exit("FFMPEG_SRC : dossier des sources de ffmpeg 6.1.1")
binaire = open(LIB, "rb").read()
libvpx = open(VPX, "rb").read() if os.path.exists(VPX) else None
ICI = os.path.dirname(os.path.abspath(__file__))


def source(f):
    t = open(os.path.join(SRC, "libavcodec", f), encoding="utf-8").read()
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    return re.sub(r"//[^\n]*", " ", t)


def enum(f, nom):
    """Valeurs d'une énumération C sans initialiseurs explicites."""
    m = re.search(r"enum\s+" + nom + r"\s*\{(.*?)\}", source(f), re.S)
    if not m:
        sys.exit(f"enum {nom} introuvable dans {f}")
    noms = [x.strip() for x in m.group(1).split(",") if x.strip()]
    if any("=" in x for x in noms):
        sys.exit(f"enum {nom} : valeur explicite inattendue")
    return {n: i for i, n in enumerate(noms)}


NOMS = {}
for f, e in [("vp9.h", "TxfmType"), ("vp9.h", "IntraPredMode"), ("vp9shared.h", "BlockPartition")]:
    NOMS.update(enum(f, e))
m = re.search(r"enum\s+InterPredMode\s*\{(.*?)\}", source("vp9shared.h"), re.S)
for x in m.group(1).split(","):
    if "=" in x:
        n, v = x.split("=")
        NOMS[n.strip()] = int(v)


def accolades(f, nom):
    """Contenu entre accolades de l'initialiseur de `nom`, imbrication comprise."""
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\b[^=;{]*=\s*\{", t)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    i, prof = m.end(), 1
    while prof:
        prof += {"{": 1, "}": -1}.get(t[i], 0)
        i += 1
    return t[m.end() - 1:i]


def arbre(texte):
    """Listes imbriquées d'entiers (ou de noms) d'après les accolades."""
    jetons = re.findall(r"\{|\}|-?\w+", texte)
    pile = [[]]
    for j in jetons:
        if j == "{":
            pile.append([])
        elif j == "}":
            x = pile.pop()
            pile[-1].append(x)
        else:
            pile[-1].append(NOMS[j] if j in NOMS else int(j, 0))
    return pile[0][0]


def aplatir(v, forme):
    """Valeurs à plat d'un tableau de forme donnée ; les sous-tableaux
    incomplets sont complétés par des zéros, comme en C."""
    if not forme:
        if isinstance(v, list):
            sys.exit("profondeur inattendue")
        return [v]
    if not isinstance(v, list) or len(v) > forme[0]:
        sys.exit(f"forme inattendue {forme}")
    o = []
    for k in range(forme[0]):
        o += aplatir(v[k], forme[1:]) if k < len(v) else [0] * prod(forme[1:])
    return o


def prod(f):
    r = 1
    for x in f:
        r *= x
    return r


def octets(v, fmt):
    return b"".join(struct.pack("<" + fmt, x) for x in v)


def present(nom, v, fmt):
    if octets(v, fmt) not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")


def dans_libvpx(nom, morceaux, fmt="B"):
    """Chaque morceau (liste de valeurs) se trouve dans libvpx, qui range
    certaines tables autrement (une table par profondeur, ordre des niveaux
    de partition inversé, modèle de Pareto sans la ligne 0)."""
    if libvpx is None:
        return
    for k, m in enumerate(morceaux):
        if octets(m, fmt) not in libvpx:
            sys.exit(f"{nom} (morceau {k}) : absent de {VPX}")


def tableau(f, nom, forme, fmt="B"):
    v = aplatir(arbre(accolades(f, nom)), forme)
    present(nom, v, fmt)
    return v


bwh = tableau("vp9data.c", "ff_vp9_bwh_tab", [2, 13, 2])
kf_part = tableau("vp9data.c", "ff_vp9_default_kf_partition_probs", [4, 4, 3])
dans_libvpx("ff_vp9_default_kf_partition_probs", [sum((kf_part[k * 12:(k + 1) * 12] for k in (3, 2, 1, 0)), [])])
kf_y = tableau("vp9data.c", "ff_vp9_default_kf_ymode_probs", [10, 10, 9])
kf_uv = tableau("vp9data.c", "ff_vp9_default_kf_uvmode_probs", [10, 9])
# libvpx numérote les modes autrement (DC, V, H, D45, D135, D117, D153,
# D207, D63, TM) ; l'arbre, donc l'ordre des nœuds, est le même.
VERS_LIBVPX = [1, 2, 0, 3, 4, 5, 6, 8, 7, 9]
DE_LIBVPX = [VERS_LIBVPX.index(k) for k in range(10)]
dans_libvpx("ff_vp9_default_kf_ymode_probs", [sum((kf_y[(DE_LIBVPX[a] * 10 + DE_LIBVPX[g]) * 9:(DE_LIBVPX[a] * 10 + DE_LIBVPX[g] + 1) * 9] for a in range(10) for g in range(10)), [])])
dans_libvpx("ff_vp9_default_kf_uvmode_probs", [sum((kf_uv[DE_LIBVPX[y] * 9:(DE_LIBVPX[y] + 1) * 9] for y in range(10)), [])])
dcq = tableau("vp9data.c", "ff_vp9_dc_qlookup", [3, 256], "h")
acq = tableau("vp9data.c", "ff_vp9_ac_qlookup", [3, 256], "h")
dans_libvpx("ff_vp9_dc_qlookup", [dcq[k * 256:(k + 1) * 256] for k in range(3)], "h")
dans_libvpx("ff_vp9_ac_qlookup", [acq[k * 256:(k + 1) * 256] for k in range(3)], "h")
# Initialiseur désigné ([VERT_PRED] = ADST_DCT…) : remis dans l'ordre.
t = accolades("vp9data.c", "ff_vp9_intra_txfm_type")
paires = re.findall(r"\[\s*(\w+)\s*\]\s*=\s*(\w+)", t)
txtp = [None] * 14
for a, b in paires:
    txtp[NOMS[a]] = NOMS[b]
if None in txtp:
    sys.exit("ff_vp9_intra_txfm_type incomplet")
present("ff_vp9_intra_txfm_type", txtp, "i")
# Balayages et voisins.
scans, nbs = {}, {}
for n, taille in [("4x4", 16), ("8x8", 64), ("16x16", 256), ("32x32", 1024)]:
    for sorte in (["default", "col", "row"] if n != "32x32" else ["default"]):
        nom = f"ff_vp9_{sorte}_scan_{n}"
        s = tableau("vp9data.c", nom, [taille], "h")
        if sorted(s) != list(range(taille)):
            sys.exit(f"{nom} : pas une permutation")
        b = tableau("vp9data.c", nom + "_nb", [taille, 2], "h")
        # Les voisins du rang i donnent le contexte du rang i + 1 : ce sont des
        # positions déjà lues (rangs 0 à i), le contexte ne lit que du connu.
        vus = set()
        for i in range(taille):
            vus.add(s[i])
            for k in (0, 1):
                if b[2 * i + k] not in vus:
                    sys.exit(f"{nom}_nb : voisin {b[2 * i + k]} pas encore lu au rang {i}")
        # libvpx range les coefficients transposés (ligne ↔ colonne).
        c = {"4x4": 4, "8x8": 8, "16x16": 16, "32x32": 32}[n]
        dans_libvpx(nom, [[(p % c) * c + p // c for p in s]], "h")
        scans[(sorte, n)] = s
        nbs[(sorte, n)] = b
# Correspondance des balayages selon la transformée (ff_vp9_scans).
t = accolades("vp9data.c", "ff_vp9_scans")
ordre = re.findall(r"ff_vp9_(\w+)_scan_(\w+)", t)
attendu = [("default", "4x4"), ("col", "4x4"), ("row", "4x4"), ("default", "4x4"),
           ("default", "8x8"), ("col", "8x8"), ("row", "8x8"), ("default", "8x8"),
           ("default", "16x16"), ("col", "16x16"), ("row", "16x16"), ("default", "16x16")] + \
          [("default", "32x32")] * 4 + [("default", "4x4")] * 4
if ordre != attendu:
    sys.exit(f"ff_vp9_scans : correspondance inattendue {ordre}")
t = accolades("vp9data.c", "ff_vp9_scans_nb")
if re.findall(r"ff_vp9_(\w+)_scan_(\w+)_nb", t) != attendu:
    sys.exit("ff_vp9_scans_nb : correspondance inattendue")
pareto = tableau("vp9data.c", "ff_vp9_model_pareto8", [256, 8])
dans_libvpx("ff_vp9_model_pareto8", [pareto[8:]])
# Probabilités par défaut : la structure entière (311 octets, champs
# uint8_t sans remplissage), dont on garde les tailles de transformée et le saut.
champs = [("y_mode", 36), ("uv_mode", 90), ("filter", 8), ("mv_mode", 21), ("intra", 4), ("comp", 5),
          ("single_ref", 10), ("comp_ref", 5), ("tx32p", 6), ("tx16p", 4), ("tx8p", 2), ("skip", 3),
          ("mv_joint", 3), ("mv_comp", 66), ("partition", 48)]
d = re.findall(r"-?\d+", accolades("vp9data.c", "ff_vp9_default_probs"))
d = [int(x) for x in d]
if len(d) != sum(n for _, n in champs):
    sys.exit(f"ff_vp9_default_probs : {len(d)} valeurs")
present("ff_vp9_default_probs", d, "B")
pos, defaut = 0, {}
for nom, n in champs:
    defaut[nom] = d[pos:pos + n]
    pos += n
coef = tableau("vp9data.c", "ff_vp9_default_coef_probs", [4, 2, 2, 6, 6, 3])
dans_libvpx("ff_vp9_default_coef_probs", [coef[k * 432:(k + 1) * 432] for k in range(4)])
# Table de vp9.c (update_prob) : 255 octets.
inv = aplatir(arbre(accolades("vp9.c", "inv_map_table")), [255])
present("inv_map_table", inv, "B")
# Les 20 valeurs « grossières » 7 + 13k, puis toutes les autres de 1 à 253
# dans l'ordre, 253 étant répété en fin de table.
if inv[:20] != [7 + 13 * k for k in range(20)] or inv[20:-1] != sorted(set(range(1, 254)) - set(inv[:20])) or inv[-1] != 253:
    sys.exit("inv_map_table : contenu inattendu")
dans_libvpx("inv_map_table", [inv[:-1]])


def liste(v, l=16):
    return ",\n".join("    " + ", ".join(str(x) for x in v[i:i + l]) for i in range(0, len(v), l))


def rust(v, forme):
    """Littéral Rust imbriqué."""
    if len(forme) == 1:
        return "[" + ", ".join(map(str, v)) + "]"
    n = prod(forme[1:])
    return "[" + ", ".join(rust(v[k * n:(k + 1) * n], forme[1:]) for k in range(forme[0])) + "]"


def type_rust(t, forme):
    s = t
    for n in reversed(forme):
        s = f"[{s}; {n}]"
    return s


def lignes(v, forme, l=1):
    """Littéral sur plusieurs lignes au premier niveau."""
    n = prod(forme[1:])
    return "[\n" + "".join("    " + rust(v[k * n:(k + 1) * n], forme[1:]) + ",\n" for k in range(forme[0])) + "]"


o = ["//! Tables de VP9, relevées dans ffmpeg 6.1.1 et contrôlées par",
     "//! `outils/tables-vp9/generer.py`, qui écrit ce fichier : ne pas le",
     "//! modifier à la main. Modes intra dans l'ordre de ffmpeg : V, H, DC, D45,",
     "//! D135, D117, D153, D63, D207, TM ; transformées : DCT_DCT, DCT_ADST,",
     "//! ADST_DCT, ADST_ADST.", "",
     "/// Largeur et hauteur des 13 tailles de bloc (64×64 … 4×4), en unités de 4",
     "/// pixels ([0]) et de 8 pixels ([1], au moins 1).",
     f"pub const BWH: {type_rust('u8', [2, 13, 2])} = {rust(bwh, [2, 13, 2])};",
     "/// Probabilités des partitions des images intra : [niveau][contexte].",
     f"pub const KF_PARTITION: {type_rust('u8', [4, 4, 3])} = {rust(kf_part, [4, 4, 3])};",
     "/// Probabilités des modes de luminance des images intra : [dessus][gauche].",
     f"pub const KF_MODE_Y: {type_rust('u8', [10, 10, 9])} = {lignes(kf_y, [10, 10, 9])};",
     "/// Probabilités du mode de chrominance des images intra : [mode de luminance].",
     f"pub const KF_MODE_UV: {type_rust('u8', [10, 9])} = {lignes(kf_uv, [10, 9])};",
     "/// Quantificateur du terme continu : [8, 10, 12 bits][indice].",
     f"pub const QUANT_DC: {type_rust('i16', [3, 256])} = [\n" + ",\n".join("    [\n" + liste(dcq[k * 256:(k + 1) * 256]).replace("\n", "\n    ").replace("    ", "        ", 1) + ",\n    ]" for k in range(3)) + ",\n];",
     "/// Quantificateur des autres coefficients.",
     f"pub const QUANT_AC: {type_rust('i16', [3, 256])} = [\n" + ",\n".join("    [\n" + liste(acq[k * 256:(k + 1) * 256]).replace("\n", "\n    ").replace("    ", "        ", 1) + ",\n    ]" for k in range(3)) + ",\n];",
     "/// Transformée de la luminance selon le mode intra.",
     f"pub const TYPE_TX: [u8; 10] = {rust(txtp[:10], [10])};"]
for (sorte, n), s in scans.items():
    taille = len(s)
    nom = f"{sorte.upper()}_{n.upper().replace('X', 'X')}"
    o.append(f"/// Balayage {sorte} {n}.")
    o.append(f"pub const BAL_{nom}: [u16; {taille}] = [\n{liste(s)},\n];")
    o.append(f"/// Voisins déjà lus de chaque rang du balayage {sorte} {n}.")
    o.append(f"pub const VOIS_{nom}: [[u16; 2]; {taille}] = [\n" + liste(["[" + f"{nbs[(sorte, n)][2 * i]}, {nbs[(sorte, n)][2 * i + 1]}" + "]" for i in range(taille)], 8) + ",\n];")
o += ["/// Modèle de Pareto : nœuds 3 à 10 d'après la probabilité du nœud 2.",
      f"pub const PARETO8: {type_rust('u8', [256, 8])} = [\n" + liste([rust(pareto[k * 8:(k + 1) * 8], [8]) for k in range(256)], 4) + ",\n];",
      "/// Probabilités par défaut de la taille de transformée (8×8, 16×16, 32×32) et du saut.",
      f"pub const TX8P: [u8; 2] = {rust(defaut['tx8p'], [2])};",
      f"pub const TX16P: [[u8; 2]; 2] = {rust(defaut['tx16p'], [2, 2])};",
      f"pub const TX32P: [[u8; 3]; 2] = {rust(defaut['tx32p'], [2, 3])};",
      f"pub const SAUT: [u8; 3] = {rust(defaut['skip'], [3])};",
      "/// Probabilités par défaut des jetons d'une taille de transformée :",
      "/// [plan][inter][bande][contexte][nœud 0 à 2].",
      f"pub type JetonsTx = {type_rust('u8', [2, 2, 6, 6, 3])};",
      "/// Probabilités par défaut des jetons, par taille de transformée.",
      f"pub const JETONS: [JetonsTx; 4] = [\n" + ",\n".join("    " + rust(coef[k * 432:(k + 1) * 432], [2, 2, 6, 6, 3]) for k in range(4)) + ",\n];",
      "/// Mise à jour différentielle des probabilités (ffmpeg : `inv_map_table`).",
      f"pub const INV_MAP: [u8; 255] = [\n{liste(inv)},\n];", ""]
open(os.path.join(ICI, "..", "..", "src", "tables_vp9.rs"), "w").write("\n".join(o))
print("tables écrites")

#!/usr/bin/env python3
"""Relève les tables de la spécification AV1 (dépôt av1-spec, fichiers
Markdown) et écrit src/tables_av1.rs ; contrôle les tables que dav1d range
telles quelles dans libdav1d (sens inverse des fonctions de répartition
compris).

  AV1_SPEC=…/av1-spec LIBDAV1D=/usr/lib/x86_64-linux-gnu/libdav1d.so.7 python3 -I generer.py
"""
import os
import re
import sys

SPEC = os.environ.get("AV1_SPEC", "/home/claude/src/av1-spec")
SO = os.environ.get("LIBDAV1D", "/usr/lib/x86_64-linux-gnu/libdav1d.so.7")
ICI = os.path.dirname(os.path.abspath(__file__))
SORTIE = os.path.join(ICI, "..", "..", "src", "tables_av1.rs")

FICHIERS = ["03.symbols.md", "06.bitstream.syntax.md", "07.bitstream.semantics.md", "08.decoding.process.md",
            "09.parsing.process.md", "10.additional.tables.md"]
texte = {f: open(os.path.join(SPEC, f), encoding="utf-8").read() for f in FICHIERS}

# ------------------------------------------------------------ symboles
SYM = {}
for f, t in texte.items():
    for m in re.finditer(r"^\|\s*`([A-Z][A-Z0-9_]*)`\s*\|([^|\n]+)\|", t, re.M):
        v = m.group(2).replace("\\<", "<").replace("\\>", ">").strip()
        SYM[m.group(1)] = int(v) if re.fullmatch(r"-?\d+", v) else v
    for m in re.finditer(r"^\|[ \t]*-?\d+[ \t]*\|[ \t]*(-?\d+)[ \t]*\|[ \t]*([A-Z][A-Z0-9_]*)[ \t]*(?=\||$)", t, re.M):
        SYM.setdefault(m.group(2), int(m.group(1)))
    for m in re.finditer(r"^\|[ \t]*(-?\d+)[ \t]*\|[ \t]*([A-Z][A-Z0-9_]*)[ \t]*(?=\||$)", t, re.M):
        nom, v = m.group(2), int(m.group(1))
        if nom in SYM and SYM[nom] != v:
            continue  # même nom dans deux énumérations : la première l'emporte
        SYM.setdefault(nom, v)


def evaluer(expr):
    e = " ".join(expr.split())
    for nom in sorted(set(re.findall(r"[A-Z][A-Z0-9_]*", e)), key=len, reverse=True):
        if nom not in SYM:
            raise KeyError(nom)
        if not isinstance(SYM[nom], int):
            SYM[nom] = evaluer(SYM[nom])
        e = re.sub(r"\b" + nom + r"\b", str(SYM[nom]), e)
    return int(eval(e, {"__builtins__": {}}))


# ------------------------------------------------------------ tables
DEF = re.compile(r"^[ \t]*([A-Z][A-Za-z0-9_]*)\s*((?:\[[^\]\n]*\]\s*)+)=\s*\{", re.M)


def contenu(t, i):
    """Texte entre l'accolade ouvrante en i et sa fermante."""
    n, j = 0, i
    while True:
        c = t[j]
        if c == "{":
            n += 1
        elif c == "}":
            n -= 1
            if n == 0:
                return t[i:j + 1], j + 1
        j += 1


def lire(bloc):
    """Liste imbriquée des valeurs (expressions de constantes comprises)."""
    bloc = re.sub(r"//[^\n]*", "", bloc)
    bloc = re.sub(r"/\*.*?\*/", "", bloc, flags=re.S)
    pile, cour = [[]], ""

    def fin():
        nonlocal cour
        if cour.strip():
            try:
                pile[-1].append(evaluer(cour))
            except SyntaxError:
                # Virgule oubliée en fin de ligne (Split_Tx_Size de la spécification).
                for ligne in cour.split("\n"):
                    if ligne.strip():
                        pile[-1].append(evaluer(ligne))
        cour = ""
    for c in bloc:
        if c == "{":
            pile.append([])
        elif c == "}":
            fin()
            x = pile.pop()
            pile[-1].append(x)
        elif c == ",":
            fin()
        else:
            cour += c
    return pile[0][0]


def forme(v):
    if isinstance(v, list):
        sous = [forme(x) for x in v]
        if any(s != sous[0] for s in sous):
            raise ValueError("lignes inégales")
        return [len(v)] + sous[0]
    return []


def aplatir(v):
    if isinstance(v, list):
        return [y for x in v for y in aplatir(x)]
    return [v]


TABLES = {}
ECHECS = {}
for f, t in texte.items():
    for m in DEF.finditer(t):
        nom = m.group(1)
        if nom in ("T",):
            continue
        try:
            dims = [evaluer(d) for d in re.findall(r"\[([^\]]*)\]", m.group(2))]
            bloc, _ = contenu(t, m.end() - 1)
            v = lire(bloc)
        except KeyError as e:
            ECHECS[nom] = str(e)
            continue
        except SyntaxError as e:
            raise SystemExit(f"{nom} ({f}) : {e}")
        fo = forme(v)
        if fo != dims:
            # Tables dont seule la première dimension est donnée en entier.
            raise SystemExit(f"{nom} : forme {fo} ≠ déclarée {dims}")
        if nom in TABLES and TABLES[nom][1] != aplatir(v):
            raise SystemExit(f"{nom} : deux définitions différentes")
        TABLES[nom] = (dims, aplatir(v))

# Palette_Color_Context : « = » puis l'accolade à la ligne
for f, t in texte.items():
    for m in re.finditer(r"^([A-Z][A-Za-z0-9_]*)\s*((?:\[[^\]\n]*\]\s*)+)=\s*\n\s*\{", t, re.M):
        nom = m.group(1)
        dims = [evaluer(d) for d in re.findall(r"\[([^\]]*)\]", m.group(2))]
        i = t.index("{", m.end() - 1)
        bloc, _ = contenu(t, i)
        v = lire(bloc)
        assert forme(v) == dims, nom
        TABLES[nom] = (dims, aplatir(v))

print(f"{len(TABLES)} tables, {len(SYM)} symboles ; non lues : {ECHECS}", file=sys.stderr)

if "--liste" in sys.argv:
    for n, (d, v) in TABLES.items():
        print(n, d, min(v), max(v))
    sys.exit(0)

# ------------------------------------------------------------ choix
INTER = re.compile(r"^(Default_(Mv|New_Mv|Zero_Mv|Ref_Mv|Drl|Is_Inter|Comp|Skip_Mode|Single_Ref|Compound|Interp|Motion|Inter_|Wedge|Use_Obmc|Uni_Comp)|"
                   r"Ref_Frame_List|Div_Mult|Subpel_Filters|Warped_Filters|Div_Lut|Obmc_|Wedge_|Ii_Weights|Quant_Dist|Compound_Mode_Ctx_Map|"
                   r"Tx_Type_In_Set_Inter|Tx_Type_Inter_Inv|Default_Inter_Tx_Type)")
# Copie intra (intrabc) : vecteurs, filtre bilinéaire, transformées « inter ».
COPIE_INTRA = {"Subpel_Filters", "Tx_Type_In_Set_Inter", "Tx_Type_Inter_Inv_Set1", "Tx_Type_Inter_Inv_Set2", "Tx_Type_Inter_Inv_Set3",
               "Default_Inter_Tx_Type_Set1_Cdf", "Default_Inter_Tx_Type_Set2_Cdf", "Default_Inter_Tx_Type_Set3_Cdf",
               "Default_Mv_Joint_Cdf", "Default_Mv_Class_Cdf", "Default_Mv_Class0_Bit_Cdf", "Default_Mv_Class0_Fr_Cdf",
               "Default_Mv_Class0_Hp_Cdf", "Default_Mv_Sign_Cdf", "Default_Mv_Bit_Cdf", "Default_Mv_Fr_Cdf", "Default_Mv_Hp_Cdf"}
CHOIX = [n for n in TABLES if not INTER.match(n) or n in COPIE_INTRA]


def nom_rust(n):
    return n.upper()


def type_de(n, v):
    if n.endswith("_Cdf") or "Scan" in n:
        return "u16"
    lo, hi = min(v), max(v)
    for t, a, b in (("u8", 0, 255), ("i8", -128, 127), ("u16", 0, 65535), ("i16", -32768, 32767)):
        if a <= lo and hi <= b:
            return t
    return "i32"


def rust_type(t, dims):
    r = t
    for d in reversed(dims):
        r = f"[{r}; {d}]"
    return r


def rust_valeur(v, dims):
    if len(dims) == 1:
        return "[" + ", ".join(str(x) for x in v) + "]"
    n = len(v) // dims[0]
    return "[" + ", ".join(rust_valeur(v[k * n:(k + 1) * n], dims[1:]) for k in range(dims[0])) + "]"


# ------------------------------------------------------------ contrôle dans libdav1d
so = open(SO, "rb").read()


def trouve(valeurs, fmt):
    import struct
    try:
        return struct.pack("<" + fmt * len(valeurs), *valeurs) in so
    except struct.error:
        return False


DAV1D = os.environ.get("DAV1D_SRC", "/home/claude/src/dav1d-1.4.1")
cdfc = open(os.path.join(DAV1D, "src", "cdf.c")).read()
CDF_DAV1D = {tuple(int(x) for x in re.findall(r"\d+", m.group(2))) for m in re.finditer(r"CDF(\d+)\(([^)]*)\)", cdfc)}

controles = {}
for n in CHOIX:
    dims, v = TABLES[n]
    if n.endswith("_Cdf"):
        # Dans la libdav1d d'Ubuntu, le compilateur a changé la table par
        # défaut des fonctions de répartition (copiée en bloc) en écritures de
        # constantes de 16, 8 ou 4 octets : ses lignes n'y sont pas d'un
        # seul tenant. Chaque ligne est donc cherchée dans le source de dav1d
        # de la même version (macros CDFn de cdf.c, sens direct).
        k = dims[-1]
        lignes = [v[i:i + k] for i in range(0, len(v), k)]
        bons = tot = 0
        for l in lignes:
            assert l[-2] == 32768 and l[-1] == 0, n
            tot += 1
            bons += tuple(l[:-2]) in CDF_DAV1D
        controles[n] = (bons, tot)
    elif n.startswith("Mrow_Scan") or n.startswith("Mcol_Scan"):
        # Lignes ou colonnes dans l'ordre : dav1d ne les range pas.
        w, h = (int(x) for x in n.rsplit("_", 1)[1].split("x"))
        attendu = list(range(w * h)) if n.startswith("Mrow") else [r * w + c for c in range(w) for r in range(h)]
        controles[n] = (int(v == attendu), 1)
    elif "Scan" in n:
        # dav1d range ses coefficients par colonnes : balayage transposé.
        w, h = (int(x) for x in n.rsplit("_", 1)[1].split("x"))
        tr = [(p % w) * h + p // w for p in v]
        controles[n] = (int(trouve(tr, "H") or trouve(v, "H")), 1)
    elif n == "Gaussian_Sequence":
        controles[n] = (int(trouve(v, "h")), 1)
    elif n in ("Dc_Qlookup", "Ac_Qlookup"):
        controles[n] = None
    elif n == "Upscale_Filter":
        controles[n] = (int(trouve(v, "h") or trouve([-x for x in v], "b")), 1)
    elif n.startswith("Sm_Weights"):
        controles[n] = (int(trouve(v, "B")), 1)
    elif n == "Dr_Intra_Derivative":
        # dav1d : indice angle / 2 (les angles utiles sont tous d'une parité par paire).
        d = [0] * 44
        for a, x in enumerate(v):
            if x:
                d[a >> 1] = x
        controles[n] = (int(trouve(d, "H")), 1)
dc, ac = TABLES["Dc_Qlookup"][1], TABLES["Ac_Qlookup"][1]
inter = [x for i in range(768) for x in (dc[i], ac[i])]
controles["Dc_Qlookup"] = controles["Ac_Qlookup"] = (int(trouve(inter, "H")), 1)
manque = {n: c for n, c in controles.items() if c and c[0] != c[1]}
print("contrôlées dans libdav1d :", sum(1 for c in controles.values() if c), "tables ;", "écarts :", manque, file=sys.stderr)
if manque and "--sans-controle" not in sys.argv:
    sys.exit("tables absentes de libdav1d")

# ------------------------------------------------------------ écriture
o = ["// Écrit par outils/tables-av1/generer.py d'après la spécification AV1",
     "// (dépôt av1-spec, commit " + os.popen(f"git -C {SPEC} rev-parse HEAD").read().strip() + ") : ne pas modifier",
     "// à la main. Mêmes noms que la spécification, en capitales.", ""]
# Contrôlées comme les autres, mais pas écrites : une image clé ne s'en sert pas
# (vecteurs de mouvement fins, segments prédits d'une image à l'autre), ou le
# décodeur en a la valeur sur place.
INUTILES = {"WIENER_TAPS_MID", "SGRPROJ_XQD_MID", "SIZE_GROUP", "PALETTE_COLOR_HASH_MULTIPLIERS", "DEFAULT_Y_MODE_CDF",
            "DEFAULT_SEGMENT_ID_PREDICTED_CDF", "DEFAULT_MV_CLASS0_HP_CDF", "DEFAULT_MV_HP_CDF", "DEFAULT_MV_CLASS0_FR_CDF",
            "DEFAULT_MV_FR_CDF"}
for n in (n for n in CHOIX if nom_rust(n) not in INUTILES):
    dims, v = TABLES[n]
    t = type_de(n, v)
    # Grandes tables (plus de 16 Kio) : statiques, en un seul exemplaire.
    octets = len(v) * {"u8": 1, "i8": 1, "u16": 2, "i16": 2}.get(t, 4)
    genre = "static" if octets > 16384 else "const"
    o.append(f"pub {genre} {nom_rust(n)}: {rust_type(t, dims)} = {rust_valeur(v, dims)};")
open(SORTIE, "w").write("\n".join(o) + "\n")

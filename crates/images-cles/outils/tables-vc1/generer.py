#!/usr/bin/env python3
# Relève les tables de VC-1 (WMV3, WVC1) utiles aux images intra dans les
# sources de ffmpeg 6.1.1 (`vc1data.c`, `vc1_vlc_data.h`, `vc1acdata.h`) :
# quantificateurs des images (implicite, explicite), échelle du terme continu
# de WMV3, facteurs de remise à l'échelle des prédictions (DQScale), balayage
# des blocs entrelacés, codes des modes et des motifs des plans de bits
# (IMODE, NORM-2, NORM-6), les huit tables de coefficients (codes, parcours
# et niveaux, premier code « dernier », écarts des échappements 1 et 2),
# proportions des pixels. Contrôle que chacune se trouve octet pour octet
# dans la libavcodec installée, que les codes n'ont aucun préfixe commun et
# ne dépassent pas la somme de Kraft, puis écrit src/tables_vc1.rs. Les
# tables partagées avec le MPEG-4 de Microsoft (motif des blocs intra,
# termes continus, balayages de WMV1) sont déjà dans tables_msmpeg4.rs.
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


def accolades(f, nom):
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
    pile = [[]]
    for j in re.findall(r"\{|\}|-?(?:0x[0-9A-Fa-f]+|\d+)", texte):
        if j == "{":
            pile.append([])
        elif j == "}":
            x = pile.pop()
            pile[-1].append(x)
        else:
            pile[-1].append(int(j, 0))
    return pile[0][0]


def aplatir(v, forme):
    if not forme:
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


def present(nom, v, fmt):
    if b"".join(struct.pack("<" + fmt, x) for x in v) not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")


def tableau(f, nom, forme, fmt="B"):
    v = aplatir(arbre(accolades(f, nom)), forme)
    if fmt == "B":
        # uint8_t initialisés à -1 (écarts de parcours du niveau 0, inutilisés).
        v = [x & 0xFF for x in v]
    present(nom, v, fmt)
    return v


def sans_prefixe(codes):
    for i, (a, la) in enumerate(codes):
        for j, (b, lb) in enumerate(codes):
            if i != j and la <= lb and (b >> (lb - la)) == a:
                return False
    return True


def kraft(codes):
    return sum(2.0 ** -l for _, l in codes)


pquant = tableau("vc1data.c", "ff_vc1_pquant_table", [3, 32])
dc_scale = tableau("vc1data.c", "ff_wmv3_dc_scale_table", [32])
dqscale = tableau("vc1data.c", "ff_vc1_dqscale", [63], "i")
zzi = tableau("vc1data.c", "ff_vc1_adv_interlaced_8x8_zz", [64])
if sorted(zzi) != list(range(64)):
    sys.exit("balayage entrelacé : pas une permutation")
aspect = tableau("vc1data.c", "ff_vc1_pixel_aspect", [16, 2], "i")
imode_c = tableau("vc1_vlc_data.h", "vc1_imode_codes", [7])
imode_b = tableau("vc1_vlc_data.h", "vc1_imode_bits", [7])
norm2_c = tableau("vc1_vlc_data.h", "vc1_norm2_codes", [4])
norm2_b = tableau("vc1_vlc_data.h", "vc1_norm2_bits", [4])
norm6_c = tableau("vc1_vlc_data.h", "vc1_norm6_codes", [64], "H")
norm6_b = tableau("vc1_vlc_data.h", "vc1_norm6_bits", [64])
ac = tableau("vc1_vlc_data.h", "vc1_ac_tables", [8, 186, 2], "I")
tailles = tableau("vc1_vlc_data.h", "ff_vc1_ac_sizes", [8], "i")
dernier = tableau("vc1acdata.h", "vc1_last_decode_table", [8], "i")
index = tableau("vc1acdata.h", "vc1_index_decode_table", [8, 185, 2])
dl = tableau("vc1acdata.h", "vc1_delta_level_table", [8, 31])
ldl = tableau("vc1acdata.h", "vc1_last_delta_level_table", [8, 44])
dr = tableau("vc1acdata.h", "vc1_delta_run_table", [8, 57])
ldr = tableau("vc1acdata.h", "vc1_last_delta_run_table", [8, 10])

for nom, c, b in [("IMODE", imode_c, imode_b), ("NORM-2", norm2_c, norm2_b), ("NORM-6", norm6_c, norm6_b)]:
    codes = list(zip(c, b))
    if not sans_prefixe(codes) or kraft(codes) > 1:
        sys.exit(f"{nom} : codes incohérents")
tables_ac = []
for k in range(8):
    n = tailles[k]
    codes = [(ac[(k * 186 + i) * 2], ac[(k * 186 + i) * 2 + 1]) for i in range(n)]
    if not sans_prefixe(codes) or kraft(codes) > 1 + 1e-12:
        sys.exit(f"table AC {k} : codes incohérents")
    if any(ac[(k * 186 + i) * 2 + 1] for i in range(n, 186)):
        sys.exit(f"table AC {k} : codes au-delà de sa taille")
    rl = [(index[(k * 185 + i) * 2], index[(k * 185 + i) * 2 + 1]) for i in range(n - 1)]
    if any(l == 0 for _, l in rl) or not (0 < dernier[k] < n - 1):
        sys.exit(f"table AC {k} : parcours et niveaux incohérents")
    # Écarts des échappements : plus grand niveau (resp. parcours) de chaque
    # parcours (resp. niveau), parmi les codes « dernier » ou non.
    for der in (0, 1):
        sel = [x for i, x in enumerate(rl) if (i >= dernier[k]) == der]
        nl = 44 if der else 31
        nr = 10 if der else 57
        t_l = (ldl if der else dl)[k * nl:(k + 1) * nl]
        t_r = (ldr if der else dr)[k * nr:(k + 1) * nr]
        for run in range(nl):
            m = max([l for r, l in sel if r == run], default=0)
            if t_l[run] != m:
                sys.exit(f"table AC {k} : écart de niveau du parcours {run} ({der})")
        if t_r[0] != 255:
            sys.exit(f"table AC {k} : écart de parcours du niveau 0 ({der})")
        for lev in range(1, nr):
            m = max([r for r, l in sel if l == lev], default=0)
            if t_r[lev] != m:
                sys.exit(f"table AC {k} : écart de parcours du niveau {lev} ({der})")
    tables_ac.append((codes, rl))


def liste(v, l=16):
    return ",\n    ".join(", ".join(str(x) for x in v[k:k + l]) for k in range(0, len(v), l))


def paires(v):
    return ", ".join(f"({a}, {b})" for a, b in v)


o = ["// Écrit par outils/tables-vc1/generer.py d'après ffmpeg 6.1.1 (vc1data.c,",
     "// vc1_vlc_data.h, vc1acdata.h) ; chaque table est contrôlée dans libavcodec.",
     "// Ne pas modifier à la main.", "",
     "/// Quantificateur de l'image selon PQINDEX : implicite, explicite (uniforme), explicite non uniforme.",
     f"pub const PQUANT: [[u8; 32]; 3] = [\n    [{liste(pquant[:32], 32)}],\n    [{liste(pquant[32:64], 32)}],\n    [{liste(pquant[64:], 32)}],\n];", "",
     "/// Échelle du terme continu (WMV3, VC-1), luminance et chrominance.",
     f"pub const ECHELLE_DC: [u8; 32] = [{liste(dc_scale, 32)}];", "",
     "/// DQScale (8.1.3.9) : remise à l'échelle des prédictions.",
     f"pub const DQSCALE: [i32; 63] = [\n    {liste(dqscale)}\n];", "",
     "/// Balayage des blocs 8×8 des images entrelacées (table 235).",
     f"pub const ZZ_ENTRELACE: [u8; 64] = [\n    {liste(zzi)}\n];", "",
     "/// Proportions des pixels (numérateur, dénominateur), codes 0 à 15.",
     f"pub const PROPORTIONS: [(u32, u32); 16] = [{paires([(aspect[2 * k], aspect[2 * k + 1]) for k in range(16)])}];", "",
     "/// Mode de codage d'un plan de bits (IMODE) : (code, longueur), valeur = rang.",
     f"pub const IMODE: [(u32, u8); 7] = [{paires(zip(imode_c, imode_b))}];",
     "/// NORM-2 : deux bits (valeur = rang).",
     f"pub const NORM2: [(u32, u8); 4] = [{paires(zip(norm2_c, norm2_b))}];",
     "/// NORM-6 : six bits (valeur = rang).",
     f"pub const NORM6: [(u32, u8); 64] = [{paires(zip(norm6_c, norm6_b))}];", "",
     "/// Une table de coefficients : codes (le dernier est l'échappement),",
     "/// (parcours, niveau) de chaque code, rang du premier code « dernier »,",
     "/// écarts des échappements 1 (niveau selon le parcours) et 2 (parcours",
     "/// selon le niveau), pour les codes ordinaires puis « derniers ».",
     "pub struct TableAc {",
     "    pub codes: &'static [(u32, u8)],",
     "    pub rl: &'static [(u8, u8)],",
     "    pub dernier: usize,",
     "    pub delta_niveau: &'static [u8],",
     "    pub delta_niveau_dernier: &'static [u8],",
     "    pub delta_parcours: &'static [u8],",
     "    pub delta_parcours_dernier: &'static [u8],",
     "}", "",
     "/// Les huit tables, dans l'ordre de ffmpeg : intra et inter à fort",
     "/// mouvement, à faible mouvement, à débit moyen, à haut débit.",
     "pub const AC: [TableAc; 8] = ["]
for k in range(8):
    codes, rl = tables_ac[k]
    o.append("    TableAc {")
    o.append(f"        codes: &[{paires(codes)}],")
    o.append(f"        rl: &[{paires(rl)}],")
    o.append(f"        dernier: {dernier[k]},")
    o.append(f"        delta_niveau: &[{', '.join(map(str, dl[k * 31:(k + 1) * 31]))}],")
    o.append(f"        delta_niveau_dernier: &[{', '.join(map(str, ldl[k * 44:(k + 1) * 44]))}],")
    o.append(f"        delta_parcours: &[{', '.join(map(str, dr[k * 57:(k + 1) * 57]))}],")
    o.append(f"        delta_parcours_dernier: &[{', '.join(map(str, ldr[k * 10:(k + 1) * 10]))}],")
    o.append("    },")
o += ["];", ""]
cible = os.path.join(ICI, "../../src/tables_vc1.rs")
open(cible, "w", encoding="utf-8").write("\n".join(o))
print(f"{cible} écrit")

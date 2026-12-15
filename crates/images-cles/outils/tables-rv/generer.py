#!/usr/bin/env python3
# Relève les tables de RealVideo utiles aux images intra dans les sources de
# ffmpeg 6.1.1 :
#  - Exp-Golomb entrelacé (golomb.c), lu par RV30 ;
#  - RV10 (rv10.c) : codes du terme continu de la version 3 (longueurs par
#    rang et symboles en plages) ;
#  - RV30 et RV40 (rv34vlc.h, rv34data.h, rv40vlc2.h, rv40data.h,
#    rv30data.h) : longueurs des codes des cinq jeux intra (motifs des blocs
#    codés, blocs codés, premier, deuxième et troisième sous-blocs,
#    coefficients), valeurs des blocs codés, table « modulo trois »,
#    quantificateurs (chrominance, terme continu de la luminance, échelle de
#    déquantification), choix du jeu de codes, longueurs du numéro du
#    premier macrobloc d'une tranche ; RV40 : dimensions normalisées, codes
#    des modes de prédiction intra (première rangée, un mode, deux modes),
#    motifs de voisinage, paramètres du filtre de boucle ; RV30 : codes et
#    contexte des modes de prédiction, limites du filtre.
# Contrôle que chacune se trouve octet pour octet dans la libavcodec
# installée, que les codes reconstruits n'ont aucun préfixe commun et
# respectent la somme de Kraft, que leurs longueurs tiennent dans les
# lectures de ffmpeg (get_vlc2 : bits et profondeur), puis écrit
# src/tables_rv.rs.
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


def prod(f):
    r = 1
    for x in f:
        r *= x
    return r


def aplatir(v, forme):
    if not forme:
        return [v]
    if not isinstance(v, list) or len(v) > forme[0]:
        sys.exit(f"forme inattendue {forme}")
    o = []
    for k in range(forme[0]):
        o += aplatir(v[k], forme[1:]) if k < len(v) else [0] * prod(forme[1:])
    return o


def present(nom, v, fmt):
    if b"".join(struct.pack("<" + fmt, x) for x in v) not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")


def tableau(f, nom, forme, fmt="B"):
    v = aplatir(arbre(accolades(f, nom)), forme)
    if fmt == "B":
        v = [x & 0xFF for x in v]
    present(nom, v, fmt)
    return v


def sans_prefixe(codes):
    s = sorted((c, l) for c, l in codes if l)
    for i, (a, la) in enumerate(s):
        for b, lb in s[i + 1:]:
            if lb >= la and (b >> (lb - la)) == a:
                return False
            if lb < la and (a >> (la - lb)) == b:
                return False
    return True


def kraft(codes):
    return sum(2.0 ** -l for _, l in codes if l)


def canoniques(longueurs):
    """Codes de rv34_gen_vlc : par longueur croissante, dans l'ordre des rangs."""
    compte = [0] * 17
    for l in longueurs:
        compte[l] += 1
    compte[0] = 0
    debut = [0] * 18
    for i in range(16):
        debut[i + 1] = (debut[i] + compte[i]) << 1
    out = []
    for l in longueurs:
        out.append((debut[l], l))
        debut[l] += 1
    return out


def dans_l_ordre(longueurs):
    """Codes de ff_vlc_init_from_lengths : attribués dans l'ordre donné."""
    code, out = 0, []
    for l in longueurs:
        if l == 0:
            out.append((0, 0))
            continue
        if code & ((1 << (32 - l)) - 1):
            sys.exit("longueurs dans un ordre que ff_vlc_init_from_lengths refuse")
        out.append((code >> (32 - l), l))
        code += 1 << (32 - l)
    if code > 1 << 32:
        sys.exit("codes au-delà de 32 bits")
    return out


def controle(nom, codes, bits, profondeur):
    if not sans_prefixe(codes) or kraft(codes) > 1 + 1e-12:
        sys.exit(f"{nom} : codes incohérents")
    m = max((l for _, l in codes), default=0)
    if m > bits * profondeur:
        sys.exit(f"{nom} : code de {m} bits, plus que get_vlc2 ne lit ({bits} × {profondeur})")


# ---------------------------------------------------------------- RV10
plages = tableau("rv10.c", "rv_sym_run_len", [19, 2])
lum_n = tableau("rv10.c", "rv_lum_len_count", [15], "H")
chrom_n = tableau("rv10.c", "rv_chrom_len_count", [15], "H")


def rv_dc(nb_plages, compte):
    syms = []
    for k in range(nb_plages):
        cur, n = plages[2 * k], plages[2 * k + 1]
        for _ in range(n + 1):
            syms.append(cur & 0xFF)
            cur -= 1
    lens = []
    for i in range(15):
        lens += [i + 2] * compte[i]
    if len(lens) != len(syms):
        sys.exit("RV10 : symboles et longueurs en nombre différent")
    return list(zip(syms, lens))


dc_lum = rv_dc(19, lum_n)
dc_chrom = rv_dc(17, chrom_n)
for nom, t, prefixe, lp in [("terme continu de luminance", dc_lum, 0x7F, 7), ("terme continu de chrominance", dc_chrom, 0x1FE, 9)]:
    codes = dans_l_ordre([l for _, l in t])
    if not sans_prefixe(codes):
        sys.exit(f"RV10, {nom} : codes incohérents")
    # L'échappement (préfixe de lp bits) ne recouvre aucun code et tient dans
    # le reste de l'arbre (chrominance : 0x1FF reste libre).
    if kraft(codes) + 2.0 ** -lp > 1 + 1e-12 or any((c >> (l - lp)) == prefixe if l >= lp else (prefixe >> (lp - l)) == c for c, l in codes):
        sys.exit(f"RV10, {nom} : l'échappement recouvre un code")

# ---------------------------------------------------------------- RV30/RV40
NI = 5
cbppat = tableau("rv34vlc.h", "rv34_table_intra_cbppat", [NI, 2, 1296])
cbp = tableau("rv34vlc.h", "rv34_table_intra_cbp", [NI, 8, 16])
first = tableau("rv34vlc.h", "rv34_table_intra_firstpat", [NI, 4, 864])
second = tableau("rv34vlc.h", "rv34_table_intra_secondpat", [NI, 2, 108])
third = tableau("rv34vlc.h", "rv34_table_intra_thirdpat", [NI, 2, 108])
coeff = tableau("rv34vlc.h", "rv34_intra_coeff", [NI, 32])
count_ones = tableau("rv34data.h", "rv34_count_ones", [16])
cbp_code = tableau("rv34data.h", "rv34_cbp_code", [16])
mod3 = tableau("rv34data.h", "modulo_three_table", [108])
chroma_q = tableau("rv34data.h", "rv34_chroma_quant", [2, 32])
qscale = tableau("rv34data.h", "rv34_qscale_tab", [32], "H")
q2vlc = tableau("rv34data.h", "rv34_quant_to_vlc_set", [2, 32])
mb_max = tableau("rv34data.h", "rv34_mb_max_sizes", [6], "H")
mb_bits = tableau("rv34data.h", "rv34_mb_bits_sizes", [6])
for k in range(108):
    a, b, c, d = k // 27, k // 9 % 3, k // 3 % 3, k % 3
    if mod3[k] != (a << 6) | (b << 4) | (c << 2) | d:
        sys.exit("modulo_three_table incohérente")

def decouper(v, n):
    return [v[k * n:(k + 1) * n] for k in range(len(v) // n)]

jeux = []
for i in range(NI):
    j = {}
    j["cbppat"] = decouper(cbppat[i * 2592:(i + 1) * 2592], 1296)
    j["cbp"] = decouper(cbp[i * 128:(i + 1) * 128], 16)
    j["first"] = decouper(first[i * 3456:(i + 1) * 3456], 864)
    j["second"] = decouper(second[i * 216:(i + 1) * 216], 108)
    j["third"] = decouper(third[i * 216:(i + 1) * 216], 108)
    j["coeff"] = coeff[i * 32:(i + 1) * 32]
    for nom, liste_l, prof in [("cbppat", j["cbppat"], 2), ("first", j["first"], 2), ("second", j["second"], 2), ("third", j["third"], 2)]:
        for k, l in enumerate(liste_l):
            controle(f"jeu {i}, {nom} {k}", canoniques(l), 9, prof)
    controle(f"jeu {i}, coefficients", canoniques(j["coeff"]), 9, 2)
    for k, l in enumerate(j["cbp"]):
        # get_vlc2(…, vlc->bits, 1) : un seul niveau, de min(plus long, 9) bits.
        c = canoniques(l)
        controle(f"jeu {i}, cbp {k}", c, 9, 1)
    jeux.append(j)

widths = tableau("rv40data.h", "rv40_standard_widths", [8], "i")
heights = tableau("rv40data.h", "rv40_standard_heights", [12], "i")
aic_index = tableau("rv40data.h", "rv40_aic_table_index", [20], "H")
luma_dc40 = tableau("rv40data.h", "rv40_luma_dc_quant", [2, 32])
alpha = tableau("rv40data.h", "rv40_alpha_tab", [32])
beta = tableau("rv40data.h", "rv40_beta_tab", [32])
clip = tableau("rv40data.h", "rv40_filter_clip_tbl", [3, 32])
aic_top = tableau("rv40vlc2.h", "rv40_aic_top_vlc_tab", [16, 2])
mode1 = tableau("rv40vlc2.h", "aic_mode1_vlc_tabs", [90, 9, 2])
mode2_s = tableau("rv40vlc2.h", "aic_mode2_vlc_syms", [20, 81])
mode2_b = tableau("rv40vlc2.h", "aic_mode2_vlc_bits", [20, 81])
controle("RV40, première rangée", dans_l_ordre(aic_top[1::2]), 7, 1)
for k in range(90):
    t = mode1[k * 18:(k + 1) * 18]
    if k % 10 == 9:
        # Haut = 9 n'existe pas : ffmpeg ne construit pas ces tables.
        continue
    controle(f"RV40, un mode {k}", dans_l_ordre(t[1::2]), 7, 1)
    if sorted(t[0::2]) != list(range(9)):
        sys.exit(f"RV40, un mode {k} : symboles")
for k in range(20):
    controle(f"RV40, deux modes {k}", dans_l_ordre(mode2_b[k * 81:(k + 1) * 81]), 9, 2)
    if sorted(mode2_s[k * 81:(k + 1) * 81]) != sorted((a << 4) | b for a in range(9) for b in range(9)):
        sys.exit(f"RV40, deux modes {k} : symboles")

luma_dc30 = tableau("rv30data.h", "rv30_luma_dc_quant", [32])
itype_code = tableau("rv30data.h", "rv30_itype_code", [162])
itype_ctx = tableau("rv30data.h", "rv30_itype_from_context", [900])
lim30 = tableau("rv30data.h", "rv30_loop_filt_lim", [32])

# Exp-Golomb entrelacé (golomb.c), lu par octets : longueur (9 : pas de fin
# dans l'octet), valeur, bits de données seuls (« dirac »). Contrôlés aussi
# contre leur définition.
g_len = tableau("golomb.c", "ff_interleaved_golomb_vlc_len", [256])
g_ue = tableau("golomb.c", "ff_interleaved_ue_golomb_vlc_code", [256])
g_dirac = tableau("golomb.c", "ff_interleaved_dirac_golomb_vlc_code", [256])
for b in range(256):
    bits = [(b >> (7 - k)) & 1 for k in range(8)] + [1]
    v, k = 1, 0
    while not bits[k]:
        v = 2 * v + bits[k + 1]
        k += 2
    longueur = k + 1  # 9 : la fin (supposée) est hors de l'octet
    donnees = v - (1 << (k // 2))
    if (g_len[b], g_ue[b], g_dirac[b]) != (longueur, v - 1, donnees):
        sys.exit(f"Exp-Golomb entrelacé, octet {b} : {(g_len[b], g_ue[b], g_dirac[b])} ≠ {(longueur, v - 1, donnees)}")


# ---------------------------------------------------------------- écriture
def liste(v, l=24):
    return ",\n    ".join(", ".join(str(x) for x in v[k:k + l]) for k in range(0, len(v), l))


def paires(v):
    return ", ".join(f"({a}, {b})" for a, b in v)


def tab(v, l=24):
    return "[\n    " + liste(v, l) + ",\n]"


o = ["// Écrit par outils/tables-rv/generer.py d'après ffmpeg 6.1.1 (rv10.c,",
     "// rv34vlc.h, rv34data.h, rv40vlc2.h, rv40data.h, rv30data.h, golomb.c) ; chaque",
     "// table est contrôlée dans libavcodec. Ne pas modifier à la main.", "",
     "// ------------------------------------------------------------- RV10", "",
     "/// Terme continu de RV10 version 3, luminance : (symbole, longueur) dans",
     "/// l'ordre d'attribution des codes ; le reste de l'arbre (préfixe 0x7F,",
     "/// 7 bits) est l'échappement, de 18 bits, de symbole 255.",
     f"pub const RV10_DC_LUM: [(u8, u8); {len(dc_lum)}] = [{paires(dc_lum)}];", "",
     "/// Terme continu de RV10 version 3, chrominance ; échappement : préfixe",
     "/// 0x1FE (9 bits), 18 bits, symbole 255 ; 0x1FF ne mène à rien.",
     f"pub const RV10_DC_CHROM: [(u8, u8); {len(dc_chrom)}] = [{paires(dc_chrom)}];", "",
     "// ------------------------------------------------------------- RV30, RV40", "",
     "/// Un jeu de codes des images intra : longueurs des codes, rang par rang",
     "/// (codes canoniques de rv34_gen_vlc).",
     "pub struct JeuIntra {",
     "    pub cbppat: [&'static [u8; 1296]; 2],",
     "    pub cbp: [&'static [u8; 16]; 8],",
     "    pub first: [&'static [u8; 864]; 4],",
     "    pub second: [&'static [u8; 108]; 2],",
     "    pub third: [&'static [u8; 108]; 2],",
     "    pub coeff: &'static [u8; 32],",
     "}", ""]
for i, j in enumerate(jeux):
    for nom, n, t in [("CBPPAT", 1296, j["cbppat"]), ("CBP", 16, j["cbp"]), ("FIRST", 864, j["first"]), ("SECOND", 108, j["second"]), ("THIRD", 108, j["third"])]:
        for k, l in enumerate(t):
            o.append(f"const {nom}_{i}_{k}: [u8; {n}] = {tab(l, 36)};")
    o.append(f"const COEFF_{i}: [u8; 32] = {tab(j['coeff'], 32)};")
    o.append("")
o.append("/// Les cinq jeux intra, dans l'ordre de ffmpeg.")
o.append("pub const JEUX_INTRA: [JeuIntra; 5] = [")
for i in range(NI):
    o.append("    JeuIntra {")
    o.append(f"        cbppat: [&CBPPAT_{i}_0, &CBPPAT_{i}_1],")
    o.append("        cbp: [" + ", ".join(f"&CBP_{i}_{k}" for k in range(8)) + "],")
    o.append("        first: [" + ", ".join(f"&FIRST_{i}_{k}" for k in range(4)) + "],")
    o.append(f"        second: [&SECOND_{i}_0, &SECOND_{i}_1],")
    o.append(f"        third: [&THIRD_{i}_0, &THIRD_{i}_1],")
    o.append(f"        coeff: &COEFF_{i},")
    o.append("    },")
o.append("];")
o += ["",
      "/// Nombre de uns d'un quartet, moins un.",
      f"pub const COUNT_ONES: [u8; 16] = [{liste(count_ones, 16)}];",
      "/// Valeur des codes des blocs codés.",
      f"pub const CBP_CODE: [u8; 16] = [{liste(cbp_code, 16)}];",
      "/// Quatre chiffres en base trois, deux bits chacun.",
      f"pub const MODULO_TROIS: [u8; 108] = {tab(mod3, 27)};",
      "/// Quantificateur de la chrominance : coefficients alternatifs, terme continu.",
      f"pub const CHROMA_QUANT: [[u8; 32]; 2] = [[{liste(chroma_q[:32], 32)}], [{liste(chroma_q[32:], 32)}]];",
      "/// Échelle de déquantification.",
      f"pub const QSCALE: [u16; 32] = [{liste(qscale, 32)}];",
      "/// Jeu de codes des images intra selon le quantificateur.",
      f"pub const QUANT_VERS_JEU: [u8; 32] = [{liste(q2vlc[:32], 32)}];",
      "/// Nombre de macroblocs au plus, et longueur du numéro de premier macrobloc.",
      f"pub const MB_MAX: [u16; 6] = [{liste(mb_max)}];",
      f"pub const MB_BITS: [u8; 6] = [{liste(mb_bits)}];", "",
      "/// RV40 : largeurs et hauteurs normalisées (négatif : choix d'un bit de plus ; 0 : échappement).",
      f"pub const RV40_LARGEURS: [i32; 8] = [{liste(widths)}];",
      f"pub const RV40_HAUTEURS: [i32; 12] = [{liste(heights)}];",
      "/// RV40 : motifs de voisinage (droite-haut, haut, gauche) des codes à deux modes.",
      f"pub const RV40_MOTIFS: [u16; 20] = [{liste(aic_index)}];",
      "/// RV40 : quantificateur du terme continu de la luminance (intra).",
      f"pub const RV40_LUMA_DC: [u8; 32] = [{liste(luma_dc40[:32], 32)}];",
      "/// RV40 : paramètres du filtre de boucle.",
      f"pub const RV40_ALPHA: [u8; 32] = [{liste(alpha, 32)}];",
      f"pub const RV40_BETA: [u8; 32] = [{liste(beta, 32)}];",
      f"pub const RV40_CLIP: [[u8; 32]; 3] = [[{liste(clip[:32], 32)}], [{liste(clip[32:64], 32)}], [{liste(clip[64:], 32)}]];",
      "/// RV40 : codes des modes de la première rangée d'une tranche : (motif, longueur).",
      f"pub const RV40_AIC_HAUT: [(u8, u8); 16] = [{paires(zip(aic_top[0::2], aic_top[1::2]))}];",
      "/// RV40 : codes d'un mode (haut + 10 × gauche) : (mode, longueur) ; tables 9, 19… inutilisées.",
      "pub const RV40_AIC_UN: [[(u8, u8); 9]; 90] = ["]
for k in range(90):
    t = mode1[k * 18:(k + 1) * 18]
    o.append(f"    [{paires(zip(t[0::2], t[1::2]))}],")
o += ["];",
      "/// RV40 : codes de deux modes : symbole (premier << 4 | second), longueur.",
      "pub const RV40_AIC_DEUX: [[(u8, u8); 81]; 20] = ["]
for k in range(20):
    o.append(f"    [{paires(zip(mode2_s[k * 81:(k + 1) * 81], mode2_b[k * 81:(k + 1) * 81]))}],")
o += ["];", "",
      "/// RV30 : quantificateur du terme continu de la luminance.",
      f"pub const RV30_LUMA_DC: [u8; 32] = [{liste(luma_dc30, 32)}];",
      "/// RV30 : écarts entre mode prédit et mode réel, par paires.",
      f"pub const RV30_ITYPE_CODE: [u8; 162] = {tab(itype_code, 18)};",
      "/// RV30 : mode selon (haut + 1) × 90 + (gauche + 1) × 9 + écart.",
      f"pub const RV30_ITYPE_CONTEXTE: [u8; 900] = {tab(itype_ctx, 30)};",
      "/// RV30 : limites du filtre de boucle.",
      f"pub const RV30_LIMITES: [u8; 32] = [{liste(lim30, 32)}];", "",
      "/// Exp-Golomb entrelacé lu par octets (golomb.c) : longueur (9 : code",
      "/// non terminé dans l'octet), valeur, bits de données seuls.",
      f"pub const GOLOMB_LONGUEUR: [u8; 256] = {tab(g_len, 32)};",
      f"pub const GOLOMB_VALEUR: [u8; 256] = {tab(g_ue, 32)};",
      f"pub const GOLOMB_DONNEES: [u8; 256] = {tab(g_dirac, 32)};", ""]
open(os.path.join(ICI, "..", "..", "src", "tables_rv.rs"), "w").write("\n".join(o))
print("tables_rv.rs écrit")

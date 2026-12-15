#!/usr/bin/env python3
# Écrit src/tables_msmpeg4.rs d'après le relevé de relever.py, après contrôles :
# codes sans préfixe commun, sommes de Kraft au plus 1, nombre de codes et
# rang du premier code « last = 1 » de chaque table, échappements connus des
# normes (H.263 : 0000011 sur 7 bits), balayages qui sont des permutations.
#
#   python3 -I generer.py /tmp/tables-msmpeg4.json
import json, os, sys
from fractions import Fraction as F

t = json.load(open(sys.argv[1]))
ICI = os.path.dirname(os.path.abspath(__file__))
SORTIE = os.path.join(ICI, "..", "..", "src", "tables_msmpeg4.rs")

def paires(v):
    return [(v[2 * i], v[2 * i + 1]) for i in range(len(v) // 2)]

def kraft(codes):
    return sum(F(1, 2 ** l) for c, l in codes if l > 0)

def sans_prefixe(codes):
    s = [format(c, "0%db" % l) for c, l in codes if l > 0]
    return not any(i != j and b.startswith(a) for i, a in enumerate(s) for j, b in enumerate(s))

def controler(nom, codes):
    assert all(0 < l <= 32 and c < 2 ** l for c, l in codes), nom
    assert sans_prefixe(codes), nom
    assert kraft(codes) <= 1, nom

# Tables de parcours et niveaux : (clé des codes, parcours, niveaux, nombre, rang « last »).
RL = {
    "TCOEF_H263": ("inter_vlc", "inter_run", "inter_level", t["inter_rl"]),
    "TCOEF_AIC": ("aic_vlc", "aic_run", "aic_level", t["aic_rl"]),
    "RL0": ("t0_vlc", "t0_run", "t0_level", t["rl_table"][0][:2]),
    "RL1": ("t2_vlc", "t2_run", "t2_level", t["rl_table"][1][:2]),
    "RL2": ("mpeg4_intra_vlc", "mpeg4_intra_run", "mpeg4_intra_level", t["rl_table"][2][:2]),
    "RL3": ("t1_vlc", "t1_run", "t1_level", t["rl_table"][3][:2]),
    "RL4": ("t4_vlc", "t4_run", "t4_level", t["rl_table"][4][:2]),
    "RL5": ("inter_vlc", "inter_run", "inter_level", t["rl_table"][5][:2]),
}
assert [r[2] for r in t["rl_table"]] == ["table0_vlc", "table2_vlc", "ff_mpeg4_intra_vlc", "table1_vlc", "table4_vlc", "ff_inter_vlc"]
for nom, (cv, cr, cn, (n, dernier)) in RL.items():
    codes = paires(t[cv])
    assert len(codes) == n + 1 and len(t[cr]) == n and len(t[cn]) == n, nom
    controler(nom, codes)
    # Parcours croissants par niveau… : les « last = 0 » d'abord, puis les « last = 1 ».
    assert 0 < dernier < n, nom
    assert all(0 <= r < 64 for r in t[cr]) and all(0 < l < 128 for l in t[cn]), nom
# Échappement H.263 : 0000011 (7 bits) ; table de l'annexe I : même échappement.
assert paires(t["inter_vlc"])[102] == (3, 7) and paires(t["aic_vlc"])[102] == (3, 7)
assert paires(t["mpeg4_intra_vlc"])[102] == (3, 7)
controler("MB intra", paires(t["mb_i"]))
for k in ["dc0_lum", "dc0_chroma", "dc1_lum", "dc1_chroma"]:
    codes = paires(t[k])
    assert len(codes) == 120, k
    controler(k, codes)
controler("v2 intra cbpc", paires(t["v2_intra_cbpc"]))
for k in ["mpeg4_dc_lum", "mpeg4_dc_chrom"]:
    controler(k, paires(t[k]))
b = t["wmv1_balayages"]
for i in range(4):
    assert sorted(b[64 * i:64 * (i + 1)]) == list(range(64)), "balayage WMV1"
assert paires(t["formats"])[1:6] == [(128, 96), (176, 144), (352, 288), (704, 576), (1408, 1152)]
assert t["force_filtre"][31] == 12 and t["chroma_qp"][31] == 15
assert t["mba_longueur"] == [6, 7, 9, 11, 13, 14, 14]

def lp(v):
    return ", ".join(f"({c}, {l})" for c, l in v)

def li(v):
    return ", ".join(str(x) for x in v)

L = []
L.append("//! Tables de H.263 (UIT-T H.263 et ses annexes I, J, K, T) et du MPEG-4 de")
L.append("//! Microsoft (MS-MPEG4 v2 et v3, WMV1, WMV2), relevées dans les sources de")
L.append("//! ffmpeg 6.1.1 et retrouvées octet pour octet dans libavcodec 60 ; contrôlées :")
L.append("//! codes sans préfixe commun, sommes de Kraft, échappements, balayages.")
L.append("//! Générées par `outils/tables-msmpeg4/generer.py`.")
L.append("")
L.append("#![allow(clippy::unreadable_literal)]")
L.append("")
L.append("/// Une table de coefficients : (code, longueur) sans le bit de signe, puis")
L.append("/// l'échappement ; parcours et niveau de chaque code ; rang du premier code")
L.append("/// « last = 1 ».")
L.append("pub struct TableRl {")
L.append("    pub codes: &'static [(u32, u8)],")
L.append("    pub parcours: &'static [u8],")
L.append("    pub niveaux: &'static [u8],")
L.append("    pub dernier: usize,")
L.append("}")
L.append("")
noms = {
    "TCOEF_H263": "TCOEF de H.263 (table 16), aussi table 5 du MPEG-4 de Microsoft.",
    "TCOEF_AIC": "TCOEF intra de l'annexe I de H.263 (table I.2).",
    "RL0": "MS-MPEG4, table 0 (intra, luminance, faible mouvement).",
    "RL1": "MS-MPEG4, table 1 (intra, luminance, fort mouvement).",
    "RL2": "MS-MPEG4, table 2 : TCOEF intra de MPEG-4 (B-16).",
    "RL3": "MS-MPEG4, table 3 (chrominance intra, inter : faible mouvement).",
    "RL4": "MS-MPEG4, table 4 (chrominance intra, inter : fort mouvement).",
}
for nom, (cv, cr, cn, (n, dernier)) in RL.items():
    if nom == "RL5":
        continue
    L.append(f"/// {noms[nom]}")
    L.append(f"pub const {nom}: TableRl = TableRl {{ codes: &[{lp(paires(t[cv]))}], parcours: &[{li(t[cr])}], niveaux: &[{li(t[cn])}], dernier: {dernier} }};")
L.append("/// Les six tables du MPEG-4 de Microsoft, dans l'ordre de leurs indices.")
L.append("pub const RL_MSMPEG4: [&TableRl; 6] = [&RL0, &RL1, &RL2, &RL3, &RL4, &TCOEF_H263];")
L.append("")
L.append("/// MS-MPEG4 v3 et suivants : motif des blocs codés d'un macrobloc intra (64 codes).")
L.append(f"pub const MB_INTRA: [(u32, u8); 64] = [{lp(paires(t['mb_i']))}];")
L.append("/// Terme continu (tables 0 et 1) : 119 tailles, puis l'échappement (rang 119).")
L.append(f"pub const DC_LUM: [[(u32, u8); 120]; 2] = [[{lp(paires(t['dc0_lum']))}], [{lp(paires(t['dc1_lum']))}]];")
L.append(f"pub const DC_CHROM: [[(u32, u8); 120]; 2] = [[{lp(paires(t['dc0_chroma']))}], [{lp(paires(t['dc1_chroma']))}]];")
L.append("/// Tailles du terme continu de MPEG-4 (B-13), dont MS-MPEG4 v2 dérive ses codes.")
L.append(f"pub const DC_MPEG4_LUM: [(u32, u8); 13] = [{lp(paires(t['mpeg4_dc_lum']))}];")
L.append(f"pub const DC_MPEG4_CHROM: [(u32, u8); 13] = [{lp(paires(t['mpeg4_dc_chrom']))}];")
L.append("/// MS-MPEG4 v2 : motif des blocs de chrominance d'un macrobloc intra.")
L.append(f"pub const V2_INTRA_CBPC: [(u32, u8); 4] = [{lp(paires(t['v2_intra_cbpc']))}];")
L.append("/// Balayages de WMV1 et WMV2 : inter, intra, alterné horizontal, alterné vertical.")
L.append("pub const BALAYAGES_WMV1: [[usize; 64]; 4] = [" + ", ".join(f"[{li(b[64 * i:64 * (i + 1)])}]" for i in range(4)) + "];")
L.append("/// Échelles du terme continu, d'après QP.")
L.append(f"pub const ECHELLE_Y_WMV1: [u8; 32] = [{li(t['wmv1_y_dc'])}];")
L.append(f"pub const ECHELLE_C_WMV1: [u8; 32] = [{li(t['wmv1_c_dc'])}];")
L.append("/// Échelle de luminance d'anciennes versions de ffmpeg, que ffmpeg garde pour")
L.append("/// MS-MPEG4 v3 (« workaround_bugs », actif par défaut), avec la chrominance de WMV1.")
L.append(f"pub const ECHELLE_Y_ANCIENNE: [u8; 32] = [{li(t['ancien_y_dc'])}];")
L.append("")
L.append("/// H.263 : dimensions des formats normalisés (indice du format source).")
L.append(f"pub const FORMATS_H263: [(u16, u16); 8] = [{lp(paires(t['formats']))}];")
L.append("/// Proportions des pixels (code PAR des formats personnalisés).")
L.append(f"pub const PROPORTIONS_H263: [(u32, u32); 16] = [{lp(paires(t['proportions']))}];")
L.append("/// Annexe T : nouveau QP d'après l'ancien (DQUANT sur 2 bits), et QP de chrominance.")
L.append(f"pub const QUANT_MODIFIE: [[u8; 32]; 2] = [[{li(t['quant_modifie'][:32])}], [{li(t['quant_modifie'][32:])}]];")
L.append(f"pub const CHROMA_QP: [u8; 32] = [{li(t['chroma_qp'])}];")
L.append("/// Annexe K : longueur du numéro de macrobloc d'un en-tête de tranche.")
L.append(f"pub const MBA_MAX: [u16; 6] = [{li(t['mba_max'])}];")
L.append(f"pub const MBA_LONGUEUR: [u8; 7] = [{li(t['mba_longueur'])}];")
L.append("/// Annexe J : force du filtre d'après QP.")
L.append(f"pub const FORCE_FILTRE: [u8; 32] = [{li(t['force_filtre'])}];")
open(SORTIE, "w").write("\n".join(L) + "\n")
print("écrit", SORTIE)

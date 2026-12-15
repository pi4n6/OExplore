# Écrit src/tables_mpeg.rs d'après tables.json (chercher.py), après contrôles.
#   python3 -I chercher.py > /tmp/tables.json && python3 -I generer.py /tmp/tables.json
import json, os, sys
from fractions import Fraction as F
t = json.load(open(sys.argv[1]))
ICI = os.path.dirname(os.path.abspath(__file__))
SORTIE = os.path.join(ICI, "..", "..", "src", "tables_mpeg.rs")

def kraft(codes): return sum(F(1, 2 ** l) for c, l in codes if l > 0)
def sans_prefixe(codes):
    s = [format(c, "0%db" % l) for c, l in codes if l > 0]
    return not any(i != j and b.startswith(a) for i, a in enumerate(s) for j, b in enumerate(s))
# Contrôles : codes sans préfixe commun ; sommes de Kraft (codes signés : le
# bit de signe double chaque code, d'où 2^-l par entrée).
for nom, codes in [("B-14", t["b14"]), ("B-15", t["b15"]), ("B-16", t["b16"]), ("B-1", t["b1"][:35]), ("B-8", t["b8"]),
                   ("B-12", list(zip(t["b12_codes"], t["b12_longueurs"]))), ("B-13", list(zip(t["b13_codes"], t["b13_longueurs"]))),
                   ("B-6", list(zip(t["b6_codes"], t["b6_longueurs"]))), ("DC4 lum", t["dc4_lum"]), ("DC4 chrom", t["dc4_chrom"])]:
    assert sans_prefixe(codes), nom
    assert kraft(codes) <= 1, nom
assert sorted(t["zigzag"]) == sorted(t["alterne_vertical"]) == sorted(t["alterne_horizontal"]) == list(range(64))
assert t["matrice12"][0] == 8 and t["matrice4"][0] == 8 and t["non_lineaire"][31] == 112
assert t["b14"][111] == [1, 6] and t["b14"][112] == [2, 2] and t["b15"][112] == [6, 4] and t["b16"][102] == [3, 7]

def paires(v): return ", ".join(f"({c}, {l})" for c, l in v)
def liste(v): return ", ".join(str(x) for x in v)
L = []
L.append("//! Tables de MPEG-1/2 (ISO/IEC 13818-2, annexe B) et de MPEG-4 Part 2")
L.append("//! (ISO/IEC 14496-2, annexe B), relevées dans libavcodec 60 (ffmpeg 6.1) et")
L.append("//! contrôlées : codes sans préfixe commun, sommes de Kraft, premières valeurs")
L.append("//! conformes à la norme. Générées par `outils/tables-mpeg/generer.py`.")
L.append("")
L.append("#![allow(clippy::unreadable_literal)]")
L.append("")
L.append("/// B-14 (intra_vlc_format = 0) : (code, longueur) sans le bit de signe ; 111 codes, échappement, fin de bloc.")
L.append(f"pub const B14: [(u32, u8); 113] = [{paires(t['b14'])}];")
L.append("/// B-15 (intra_vlc_format = 1), même disposition.")
L.append(f"pub const B15: [(u32, u8); 113] = [{paires(t['b15'])}];")
L.append("/// Parcours et niveaux des 111 codes de B-14 et B-15.")
L.append(f"pub const PARCOURS12: [u8; 111] = [{liste(t['parcours12'])}];")
L.append(f"pub const NIVEAUX12: [u8; 111] = [{liste(t['niveaux12'])}];")
L.append("/// B-1 (macroblock_address_increment) : 1 à 33, échappement, bourrage (MPEG-1).")
L.append(f"pub const B1: [(u32, u8); 35] = [{paires(t['b1'][:35])}];")
L.append("/// B-10 (motion_code), |code| de 0 à 16, sans le bit de signe.")
L.append(f"pub const B10: [(u32, u8); 17] = [{paires(t['b10'])}];")
L.append("/// B-12 et B-13 (dct_dc_size, luminance et chrominance).")
L.append(f"pub const B12: [(u32, u8); 12] = [{paires(zip(t['b12_codes'], t['b12_longueurs']))}];")
L.append(f"pub const B13: [(u32, u8); 12] = [{paires(zip(t['b13_codes'], t['b13_longueurs']))}];")
L.append("/// Matrice intra par défaut de MPEG-1/2, ordre naturel.")
L.append(f"pub const MATRICE_INTRA12: [u8; 64] = [{liste(t['matrice12'])}];")
L.append("/// quantiser_scale de q_scale_type = 1.")
L.append(f"pub const NON_LINEAIRE: [u8; 32] = [{liste(t['non_lineaire'])}];")
L.append("/// Balayages : zigzag, alterné vertical (alternate_scan de MPEG-2), alterné horizontal (MPEG-4).")
L.append(f"pub const ZIGZAG: [usize; 64] = [{liste(t['zigzag'])}];")
L.append(f"pub const ALTERNE_V: [usize; 64] = [{liste(t['alterne_vertical'])}];")
L.append(f"pub const ALTERNE_H: [usize; 64] = [{liste(t['alterne_horizontal'])}];")
L.append("/// B-16 (TCOEF intra de MPEG-4) : 102 codes sans le bit de signe (67 « last = 0 », puis 35 « last = 1 »), et l'échappement.")
L.append(f"pub const B16: [(u32, u8); 103] = [{paires(t['b16'])}];")
L.append(f"pub const PARCOURS16: [u8; 102] = [{liste(t['parcours16'])}];")
L.append(f"pub const NIVEAUX16: [u8; 102] = [{liste(t['niveaux16'])}];")
L.append("/// Rang du premier code « last = 1 » de B-16.")
L.append("pub const DERNIER16: usize = 67;")
L.append("/// B-6 (mcbpc des VOP I) : intra (cbpc 0..3), intra avec dquant (0..3), bourrage.")
L.append(f"pub const B6: [(u32, u8); 9] = [{paires(zip(t['b6_codes'], t['b6_longueurs']))}];")
L.append("/// B-8 (cbpY), valeur 0..15 des blocs intra.")
L.append(f"pub const B8: [(u32, u8); 16] = [{paires(t['b8'])}];")
L.append("/// dct_dc_size de MPEG-4 (tableaux B-13 et B-14 de la Part 2), tailles 0..12.")
L.append(f"pub const DC4_LUM: [(u32, u8); 13] = [{paires(t['dc4_lum'])}];")
L.append(f"pub const DC4_CHROM: [(u32, u8); 13] = [{paires(t['dc4_chrom'])}];")
L.append("/// Matrice intra par défaut de MPEG-4, ordre naturel.")
L.append(f"pub const MATRICE_INTRA4: [u8; 64] = [{liste(t['matrice4'])}];")
open(SORTIE, "w").write("\n".join(L) + "\n")
print("écrit", os.path.normpath(SORTIE))

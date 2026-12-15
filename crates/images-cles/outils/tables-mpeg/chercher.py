# Repère les tables à longueur variable de MPEG-1/2 (ISO/IEC 13818-2,
# annexe B) et de MPEG-4 Part 2 (ISO/IEC 14496-2, annexe B) dans libavcodec,
# par leurs premières valeurs, connues de la norme, et les écrit en JSON.
#   python3 -I chercher.py > tables.json
import json, os, struct, sys
LIBAVCODEC = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102")
d = open(LIBAVCODEC, "rb").read()

def u16(v): return b"".join(struct.pack("<H", x) for x in v)
def u8(v): return bytes(v)

def trouver(motif, nom, pres=None):
    """Position du motif ; s'il y en a plusieurs, la plus proche de `pres`."""
    pos, i = [], d.find(motif)
    while i >= 0:
        pos.append(i)
        i = d.find(motif, i + 1)
    if not pos:
        sys.exit(f"{nom} : introuvable")
    if pres is not None:
        pos.sort(key=lambda p: abs(p - pres))
    return pos[0], len(pos)

out = {}
def paires16(i, n): return [list(struct.unpack_from("<HH", d, i + 4 * k)) for k in range(n)]
def paires8(i, n): return [[d[i + 2 * k], d[i + 2 * k + 1]] for k in range(n)]

# B-15 (intra_vlc_format = 1) : (code, longueur), 111 codes, puis
# échappement et fin de bloc ; niveaux et parcours à part.
i15, _ = trouver(u16([2, 2, 6, 3, 7, 4, 0x1C, 5, 0x1D, 5]), "B-15")
out["b15"] = paires16(i15, 113)
# B-14 (intra_vlc_format = 0) : le même début se trouve dans une autre table
# de libavcodec ; celle de MPEG-1/2 est voisine de B-15.
i, _ = trouver(u16([3, 2, 4, 4, 5, 5, 6, 7, 0x26, 8, 0x21, 8]), "B-14", pres=i15)
out["b14"] = paires16(i, 113)
# Niveaux et parcours communs (111 entrées) : course 0, niveaux 1..40 ; course 1, 1..18.
i, _ = trouver(u8(list(range(1, 41)) + list(range(1, 19))), "niveaux MPEG-1/2")
out["niveaux12"] = list(d[i:i + 111])
i, _ = trouver(u8([0] * 40 + [1] * 18), "parcours MPEG-1/2")
out["parcours12"] = list(d[i:i + 111])
# B-1 (macroblock_address_increment), 33 codes + échappement + bourrage + fin.
i, _ = trouver(u8([1, 1, 3, 3, 2, 3, 3, 4, 2, 4, 3, 5, 2, 5, 7, 7, 6, 7]), "B-1")
out["b1"] = paires8(i, 36)
# B-10 (motion_code), |code| 0..16.
i, _ = trouver(u8([1, 1, 1, 2, 1, 3, 1, 4, 3, 6, 5, 7, 4, 7, 3, 7]), "B-10")
out["b10"] = paires8(i, 17)
# B-12 et B-13 (dct_dc_size), codes puis longueurs.
i, _ = trouver(u16([4, 0, 1, 5, 6, 0xE, 0x1E, 0x3E, 0x7E, 0xFE, 0x1FE, 0x1FF]), "B-12 codes")
out["b12_codes"] = list(struct.unpack_from("<12H", d, i))
i, _ = trouver(u8([3, 2, 2, 3, 3, 4, 5, 6, 7, 8, 9, 9]), "B-12 longueurs")
out["b12_longueurs"] = list(d[i:i + 12])
i, _ = trouver(u16([0, 1, 2, 6, 0xE, 0x1E, 0x3E, 0x7E, 0xFE, 0x1FE, 0x3FE, 0x3FF]), "B-13 codes")
out["b13_codes"] = list(struct.unpack_from("<12H", d, i))
i, _ = trouver(u8([2, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 10]), "B-13 longueurs")
out["b13_longueurs"] = list(d[i:i + 12])
# Matrice intra par défaut de MPEG-1/2, ordre naturel (8, 16, 19, 22, 26, 27, 29, 34).
i, _ = trouver(u16([8, 16, 19, 22, 26, 27, 29, 34, 16, 16, 22, 24]), "matrice intra MPEG-1/2")
out["matrice12"] = list(struct.unpack_from("<64H", d, i))
# Échelle non linéaire (q_scale_type = 1).
i, _ = trouver(u8([0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 18, 20, 22, 24, 28, 32, 36]), "échelle non linéaire")
out["non_lineaire"] = list(d[i:i + 32])
# Balayages.
i, _ = trouver(u8([0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5]), "zigzag")
out["zigzag"] = list(d[i:i + 64])
i, _ = trouver(u8([0, 8, 16, 24, 1, 9, 2, 10, 17, 25, 32, 40, 48, 56, 57, 49]), "alterné vertical")
out["alterne_vertical"] = list(d[i:i + 64])
i, _ = trouver(u8([0, 1, 2, 3, 8, 9, 16, 17, 10, 11, 4, 5, 6, 7, 15, 14]), "alterné horizontal")
out["alterne_horizontal"] = list(d[i:i + 64])

# MPEG-4 Part 2.
# B-16 (TCOEF intra) : 102 codes et l'échappement ; niveaux, parcours.
i, _ = trouver(u16([2, 2, 6, 3, 0xF, 4, 0xD, 5, 0xC, 5, 0x15, 6, 0x13, 6, 0x12, 6]), "B-16")
out["b16"] = paires16(i, 103)
# Niveaux et parcours des 67 codes « last = 0 » (tableau B-16), puis les 35
# « last = 1 ». D'autres tables de libavcodec commencent comme elles : le
# motif couvre toute la partie « last = 0 ».
niv0 = list(range(1, 28)) + list(range(1, 11)) + list(range(1, 6)) + list(range(1, 5)) + [1, 2, 3] * 4 + [1, 2] * 2 + [1] * 5
par0 = [0] * 27 + [1] * 10 + [2] * 5 + [3] * 4 + [4] * 3 + [5] * 3 + [6] * 3 + [7] * 3 + [8] * 2 + [9] * 2 + [10, 11, 12, 13, 14]
assert len(niv0) == len(par0) == 67
i, _ = trouver(u8(niv0), "niveaux B-16")
out["niveaux16"] = list(d[i:i + 102])
i, _ = trouver(u8(par0), "parcours B-16")
out["parcours16"] = list(d[i:i + 102])
# B-6 (MCBPC des VOP I) : codes puis longueurs (9 entrées, bourrage compris).
i, _ = trouver(u8([1, 1, 2, 3, 1, 1, 2, 3, 1]), "B-6 codes")
out["b6_codes"] = list(d[i:i + 9])
i, _ = trouver(u8([1, 3, 3, 3, 4, 6, 6, 6, 9]), "B-6 longueurs")
out["b6_longueurs"] = list(d[i:i + 9])
# B-8 (CBPY), 16 × (code, longueur).
i, _ = trouver(u8([3, 4, 5, 5, 4, 5, 9, 4, 3, 5, 7, 4, 2, 6, 11, 4]), "B-8")
out["b8"] = paires8(i, 16)
# B-13 et B-14 de MPEG-4 (dct_dc_size_luminance, _chrominance), 13 × (code, longueur).
i, _ = trouver(u8([3, 3, 3, 2, 2, 2, 2, 3, 1, 3, 1, 4, 1, 5]), "DC luminance MPEG-4")
out["dc4_lum"] = paires8(i, 13)
i, _ = trouver(u8([3, 2, 2, 2, 1, 2, 1, 3, 1, 4, 1, 5, 1, 6]), "DC chrominance MPEG-4")
out["dc4_chrom"] = paires8(i, 13)
# Matrice intra par défaut de MPEG-4, ordre naturel.
i, _ = trouver(u16([8, 17, 18, 19, 21, 23, 25, 27, 17, 18, 19, 21]), "matrice intra MPEG-4")
out["matrice4"] = list(struct.unpack_from("<64H", d, i))
json.dump(out, sys.stdout)

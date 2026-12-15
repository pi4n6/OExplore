#!/usr/bin/env python3
"""Codeur d'images intra RealVideo 8 (RV30) et RealVideo 9/10 (RV40) pour
les vidéos d'essai : ffmpeg n'a pas d'encodeur pour ces formats. Les images,
toutes intra, sont écrites dans un fichier RealMedia dont chaque tranche
occupe son paquet, comme ceux de RealProducer : macroblocs 16 × 16 ou 4 × 4,
modes de prédiction choisis par écart minimal (ou au hasard) parmi ceux que
le contexte permet de coder et qui ne lisent pas hors de l'image,
coefficients quantifiés, tranches, jeux de codes (RV40), tailles de la
configuration (RV30), tailles hors normes (RV40), échappements longs,
débordements de la déquantification, terme continu laissé dans le bloc.
La reconstruction suit celle du décodeur (prédiction et transformée) pour
que les images restent proches de la source.

  rv34_essais.py entrée.yuv LxH sortie.rm options -- variante…

Options du fichier (séparées par des virgules) :
  codec=rv30|rv40      rpr=LxH/LxH… (RV30 : tailles de la configuration)
Variantes (une par image, toutes intra) :
  q=N (0 à 31)  jeu=0..3 (RV40 : modificateur du jeu de codes)
  tranches=N|a/b/c (macroblocs par tranche)  i16=p (% de macroblocs 16 × 16)
  modes=hasard (sinon écart minimal)  fort=p (% de blocs amplifiés)
  echap=p (% de coefficients en échappement long)  sature=p (% de blocs aux
  niveaux extrêmes : déquantification qui déborde de 16 bits)
  rassis=p (% de blocs 16 × 16 au seul terme continu, laissé dans le bloc)
  plat=1 (aucun coefficient)  taille=k (RV30 : taille n° k de la
  configuration) taille=LxH (RV40 : taille codée)  codee=1 (RV40 : taille
  normalisée écrite en échappement)  type=0|1  coupe=k (tranche k coupée en
  deux paquets)  bourrage=n (n octets au hasard après chaque tranche)
  ampute=k:n (tranche k privée de ses n derniers octets : son dernier
  macrobloc lit la tranche suivante)  image=k (image source k)
Valeurs au hasard (graine fixe) : le fichier est refait à l'identique.
"""
import os
import random
import re
import struct
import sys

import numpy as np

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ICI)
from rv_essais import Bits, constante, entiers, paires, rm_ecrire, rust  # noqa: E402

RV = rust("tables_rv.rs")


def privee(nom):
    m = re.search(r"const " + nom + r": \[u8; \d+\] = \[(.*?)\];", RV, re.S)
    if not m:
        sys.exit(f"{nom} introuvable")
    return entiers(m.group(1))


def canon(longueurs):
    """Codes de rv34_gen_vlc : (code, longueur) par rang ; longueur 0 : aucun."""
    compte = [0] * 17
    for l in longueurs:
        compte[l] += 1
    compte[0] = 0
    debut = [0] * 18
    for i in range(16):
        debut[i + 1] = (debut[i] + compte[i]) << 1
    codes = []
    for l in longueurs:
        codes.append((debut[l], l))
        debut[l] += 1
    return codes


def ordre(t):
    """Codes de ff_vlc_init_from_lengths : symbole → (code, longueur)."""
    code, m = 0, {}
    for s, l in t:
        m[s] = (code >> (32 - l), l)
        code += 1 << (32 - l)
    return m


JEUX = []
for i in range(5):
    JEUX.append({
        "cbppat": [canon(privee(f"CBPPAT_{i}_{k}")) for k in range(2)],
        "cbp": [[canon(privee(f"CBP_{i}_{a + 2 * k}")) for k in range(4)] for a in range(2)],
        "first": [canon(privee(f"FIRST_{i}_{k}")) for k in range(4)],
        "second": [canon(privee(f"SECOND_{i}_{k}")) for k in range(2)],
        "third": [canon(privee(f"THIRD_{i}_{k}")) for k in range(2)],
        "coeff": canon(privee(f"COEFF_{i}")),
    })
COUNT_ONES = entiers(constante(RV, "COUNT_ONES"))
CBP_CODE = entiers(constante(RV, "CBP_CODE"))
CBP_INDEX = {v: k for k, v in enumerate(CBP_CODE)}
MOD3 = entiers(constante(RV, "MODULO_TROIS"))
MOD3_INDEX = {v: k for k, v in enumerate(MOD3)}
assert len(MOD3_INDEX) == 108
_cq = entiers(constante(RV, "CHROMA_QUANT"))
CHROMA_QUANT = [_cq[:32], _cq[32:]]
QSCALE = entiers(constante(RV, "QSCALE"))
QUANT_VERS_JEU = entiers(constante(RV, "QUANT_VERS_JEU"))
MB_MAX = entiers(constante(RV, "MB_MAX"))
MB_BITS = entiers(constante(RV, "MB_BITS"))
LARGEURS = entiers(constante(RV, "RV40_LARGEURS"))
HAUTEURS = entiers(constante(RV, "RV40_HAUTEURS"))
MOTIFS = entiers(constante(RV, "RV40_MOTIFS"))
RV40_LUMA_DC = entiers(constante(RV, "RV40_LUMA_DC"))
RV30_LUMA_DC = entiers(constante(RV, "RV30_LUMA_DC"))
AIC_HAUT = ordre(paires(constante(RV, "RV40_AIC_HAUT")))
_un = re.findall(r"\[(\(.*?\))\]", constante(RV, "RV40_AIC_UN")[1:-1], re.S)
AIC_UN = [ordre(paires(t)) for t in _un]
_deux = re.findall(r"\[(\(.*?\))\]", constante(RV, "RV40_AIC_DEUX")[1:-1], re.S)
AIC_DEUX = [ordre(paires(t)) for t in _deux]
assert len(AIC_UN) == 90 and len(AIC_DEUX) == 20
ITYPE_CODE = entiers(constante(RV, "RV30_ITYPE_CODE"))
ITYPE_PAIRE = {(ITYPE_CODE[2 * c], ITYPE_CODE[2 * c + 1]): c for c in range(81)}
ITYPE_CTX = entiers(constante(RV, "RV30_ITYPE_CONTEXTE"))

T = np.array([[13, 13, 13, 13], [17, 7, -7, -17], [13, -13, -13, 13], [7, -17, 17, -7]], dtype=np.float64)


def i16(x):
    return ((x + 32768) & 0xFFFF) - 32768


def golomb_entrelace(b, v):
    """Exp-Golomb entrelacé : 0 et un bit de donnée par bit après le premier, puis 1."""
    v += 1
    n = v.bit_length() - 1
    for k in range(n - 1, -1, -1):
        b.n(0, 1)
        b.n((v >> k) & 1, 1)
    b.n(1, 1)


# ------------------------------------------------------------ transformées (décodeur)
def colonnes(b):
    t = [0] * 16
    for i in range(4):
        b0, b1, b2, b3 = b[i], b[i + 4], b[i + 8], b[i + 12]
        z0, z1 = 13 * (b0 + b2), 13 * (b0 - b2)
        z2, z3 = 7 * b1 - 17 * b3, 17 * b1 + 7 * b3
        t[4 * i:4 * i + 4] = [z0 + z3, z1 + z2, z1 - z2, z0 - z3]
    return t


def idct_ajouter(p, x, y, b):
    t = colonnes(b)
    for i in range(4):
        z0 = 13 * (t[i] + t[8 + i]) + 0x200
        z1 = 13 * (t[i] - t[8 + i]) + 0x200
        z2 = 7 * t[4 + i] - 17 * t[12 + i]
        z3 = 17 * t[4 + i] + 7 * t[12 + i]
        for k, v in enumerate([z0 + z3, z1 + z2, z1 - z2, z0 - z3]):
            p[y + i][x + k] = min(255, max(0, p[y + i][x + k] + (v >> 10)))
    b[:] = [0] * 16


def idct_dc_ajouter(p, x, y, dc):
    dc = (169 * dc + 0x200) >> 10
    for i in range(4):
        for k in range(4):
            p[y + i][x + k] = min(255, max(0, p[y + i][x + k] + dc))


def transformee_dc(b):
    t = colonnes(b)
    for i in range(4):
        z0, z1 = 39 * (t[i] + t[8 + i]), 39 * (t[i] - t[8 + i])
        z2, z3 = 21 * t[4 + i] - 51 * t[12 + i], 51 * t[4 + i] + 21 * t[12 + i]
        b[4 * i:4 * i + 4] = [i16((z0 + z3) >> 11), i16((z1 + z2) >> 11), i16((z1 - z2) >> 11), i16((z0 - z3) >> 11)]


# ------------------------------------------------------------ prédiction (décodeur)
VERT, HOR, DC, DDL, DDR, VR, HD, VL, HU, LEFT_DC, TOP_DC, DC_128, DDL_ND, HU_ND, VL_ND = range(15)
ITTRANS = [DC, VERT, HOR, DDR, DDL, VR, VL, HU, HD]


def pred4x4(p, x, y, mode, haut, gauche, bas, droite):
    """Prédiction 4 × 4 comme rv34_pred_4x4_block ; None si elle lit hors du plan."""
    H, L = len(p), len(p[0])
    m = mode
    if not haut and not gauche:
        m = DC_128
    elif not haut:
        m = {VERT: HOR, DC: LEFT_DC}.get(m, m)
    elif not gauche:
        m = {HOR: VERT, DC: TOP_DC, DDL: DDL_ND}.get(m, m)
    if not bas:
        m = {DDL: DDL_ND, HU: HU_ND, VL: VL_ND}.get(m, m)

    def px(a, b):
        if a < 0 or b < 0 or a >= L or b >= H:
            raise IndexError
        return p[b][a]
    try:
        t = [0] * 8
        l = [0] * 8
        lt = 0
        if m in (VERT, DC, TOP_DC, DDL, DDL_ND, DDR, VR, HD, VL, VL_ND, HU, HU_ND):
            t[:4] = [px(x + k, y - 1) for k in range(4)]
        if m in (DDL, DDL_ND, VL, VL_ND, HU, HU_ND):
            if not droite and haut:
                t[4:] = [px(x + 3, y - 1)] * 4
            else:
                t[4:] = [px(x + k, y - 1) for k in range(4, 8)]
        if m in (HOR, DC, LEFT_DC, DDL, DDL_ND, DDR, VR, HD, VL, VL_ND, HU, HU_ND):
            l[:4] = [px(x - 1, y + k) for k in range(4)]
        if m in (DDL, VL, HU):
            l[4:] = [px(x - 1, y + k) for k in range(4, 8)]
        if m in (DDR, VR, HD):
            lt = px(x - 1, y - 1)
    except IndexError:
        return None
    t0, t1, t2, t3, t4, t5, t6, t7 = t
    l0, l1, l2, l3, l4, l5, l6, l7 = l
    o = [[0] * 4 for _ in range(4)]

    def met(v, *cases):
        for r, c in cases:
            o[r][c] = v
    if m == VERT:
        o = [[t0, t1, t2, t3] for _ in range(4)]
    elif m == HOR:
        o = [[v] * 4 for v in (l0, l1, l2, l3)]
    elif m == DC:
        o = [[(t0 + t1 + t2 + t3 + l0 + l1 + l2 + l3 + 4) >> 3] * 4 for _ in range(4)]
    elif m == LEFT_DC:
        o = [[(l0 + l1 + l2 + l3 + 2) >> 2] * 4 for _ in range(4)]
    elif m == TOP_DC:
        o = [[(t0 + t1 + t2 + t3 + 2) >> 2] * 4 for _ in range(4)]
    elif m == DC_128:
        o = [[128] * 4 for _ in range(4)]
    elif m == DDR:
        met((l3 + 2 * l2 + l1 + 2) >> 2, (3, 0))
        met((l2 + 2 * l1 + l0 + 2) >> 2, (2, 0), (3, 1))
        met((l1 + 2 * l0 + lt + 2) >> 2, (1, 0), (2, 1), (3, 2))
        met((l0 + 2 * lt + t0 + 2) >> 2, (0, 0), (1, 1), (2, 2), (3, 3))
        met((lt + 2 * t0 + t1 + 2) >> 2, (0, 1), (1, 2), (2, 3))
        met((t0 + 2 * t1 + t2 + 2) >> 2, (0, 2), (1, 3))
        met((t1 + 2 * t2 + t3 + 2) >> 2, (0, 3))
    elif m == VR:
        met((lt + t0 + 1) >> 1, (0, 0), (2, 1))
        met((t0 + t1 + 1) >> 1, (0, 1), (2, 2))
        met((t1 + t2 + 1) >> 1, (0, 2), (2, 3))
        met((t2 + t3 + 1) >> 1, (0, 3))
        met((l0 + 2 * lt + t0 + 2) >> 2, (1, 0), (3, 1))
        met((lt + 2 * t0 + t1 + 2) >> 2, (1, 1), (3, 2))
        met((t0 + 2 * t1 + t2 + 2) >> 2, (1, 2), (3, 3))
        met((t1 + 2 * t2 + t3 + 2) >> 2, (1, 3))
        met((lt + 2 * l0 + l1 + 2) >> 2, (2, 0))
        met((l0 + 2 * l1 + l2 + 2) >> 2, (3, 0))
    elif m == HD:
        met((lt + l0 + 1) >> 1, (0, 0), (1, 2))
        met((l0 + 2 * lt + t0 + 2) >> 2, (0, 1), (1, 3))
        met((lt + 2 * t0 + t1 + 2) >> 2, (0, 2))
        met((t0 + 2 * t1 + t2 + 2) >> 2, (0, 3))
        met((l0 + l1 + 1) >> 1, (1, 0), (2, 2))
        met((lt + 2 * l0 + l1 + 2) >> 2, (1, 1), (2, 3))
        met((l1 + l2 + 1) >> 1, (2, 0), (3, 2))
        met((l0 + 2 * l1 + l2 + 2) >> 2, (2, 1), (3, 3))
        met((l2 + l3 + 1) >> 1, (3, 0))
        met((l1 + 2 * l2 + l3 + 2) >> 2, (3, 1))
    elif m in (DDL, DDL_ND):
        if m == DDL:
            a, b, c, d = l2 + l4 + 2 * l3, l3 + l5 + 2 * l4, l4 + l6 + 2 * l5, l5 + l7 + 2 * l6
        else:
            a, b, c, d = l2 + 3 * l3, 4 * l3, 4 * l3, 4 * l3
        met((t0 + t2 + 2 * t1 + 2 + l0 + l2 + 2 * l1 + 2) >> 3, (0, 0))
        met((t1 + t3 + 2 * t2 + 2 + l1 + l3 + 2 * l2 + 2) >> 3, (0, 1), (1, 0))
        met((t2 + t4 + 2 * t3 + 2 + a + 2) >> 3, (0, 2), (1, 1), (2, 0))
        met((t3 + t5 + 2 * t4 + 2 + b + 2) >> 3, (0, 3), (1, 2), (2, 1), (3, 0))
        met((t4 + t6 + 2 * t5 + 2 + c + 2) >> 3, (1, 3), (2, 2), (3, 1))
        met((t5 + t7 + 2 * t6 + 2 + d + 2) >> 3, (2, 3), (3, 2))
        met((t6 + t7 + 1 + l6 + l7 + 1) >> 2 if m == DDL else (t6 + t7 + 1 + 2 * l3 + 1) >> 2, (3, 3))
    elif m in (VL, VL_ND):
        q4 = l4 if m == VL else l3
        met((2 * t0 + 2 * t1 + l1 + 2 * l2 + l3 + 4) >> 3, (0, 0))
        met((t1 + t2 + 1) >> 1, (0, 1), (2, 0))
        met((t2 + t3 + 1) >> 1, (0, 2), (2, 1))
        met((t3 + t4 + 1) >> 1, (0, 3), (2, 2))
        met((t4 + t5 + 1) >> 1, (2, 3))
        met((t0 + 2 * t1 + t2 + l2 + 2 * l3 + q4 + 4) >> 3, (1, 0))
        met((t1 + 2 * t2 + t3 + 2) >> 2, (1, 1), (3, 0))
        met((t2 + 2 * t3 + t4 + 2) >> 2, (1, 2), (3, 1))
        met((t3 + 2 * t4 + t5 + 2) >> 2, (1, 3), (3, 2))
        met((t4 + 2 * t5 + t6 + 2) >> 2, (3, 3))
    elif m in (HU, HU_ND):
        met((t1 + 2 * t2 + t3 + 2 * l0 + 2 * l1 + 4) >> 3, (0, 0))
        met((t2 + 2 * t3 + t4 + l0 + 2 * l1 + l2 + 4) >> 3, (0, 1))
        met((t3 + 2 * t4 + t5 + 2 * l1 + 2 * l2 + 4) >> 3, (0, 2), (1, 0))
        met((t4 + 2 * t5 + t6 + l1 + 2 * l2 + l3 + 4) >> 3, (0, 3), (1, 1))
        met((t5 + 2 * t6 + t7 + 2 * l2 + 2 * l3 + 4) >> 3, (1, 2), (2, 0))
        met((t6 + 3 * t7 + l2 + 3 * l3 + 4) >> 3, (1, 3), (2, 1))
        if m == HU:
            met((l3 + 2 * l4 + l5 + 2) >> 2, (2, 3), (3, 1))
            met((t6 + t7 + l3 + l4 + 2) >> 2, (3, 0), (2, 2))
            met((l4 + l5 + 1) >> 1, (3, 2))
            met((l4 + 2 * l5 + l6 + 2) >> 2, (3, 3))
        else:
            met(l3, (2, 3), (3, 1), (3, 2), (3, 3))
            met((t6 + t7 + 2 * l3 + 2) >> 2, (3, 0), (2, 2))
    return o


DC8, HOR8, VERT8, PLANE8, LEFT_DC8, TOP_DC8, DC_128_8 = range(7)
ITTRANS16 = [DC8, VERT8, HOR8, PLANE8]


def ajuster16(m, haut, gauche):
    if not haut and not gauche:
        return DC_128_8
    if not haut:
        return {PLANE8: HOR8, VERT8: HOR8, DC8: LEFT_DC8}.get(m, m)
    if not gauche:
        return {PLANE8: VERT8, HOR8: VERT8, DC8: TOP_DC8}.get(m, m)
    return m


def pred_grand(p, x, y, n, m):
    o = [[0] * n for _ in range(n)]
    if m == VERT8:
        o = [[p[y - 1][x + k] for k in range(n)] for _ in range(n)]
    elif m == HOR8:
        o = [[p[y + r][x - 1]] * n for r in range(n)]
    elif m in (DC8, LEFT_DC8, TOP_DC8):
        s = 0
        if m != TOP_DC8:
            s += sum(p[y + k][x - 1] for k in range(n))
        if m != LEFT_DC8:
            s += sum(p[y - 1][x + k] for k in range(n))
        if m == DC8:
            v = (s + n) >> (5 if n == 16 else 4)
        else:
            v = (s + n // 2) >> (4 if n == 16 else 3)
        o = [[v] * n for _ in range(n)]
    elif m == DC_128_8:
        o = [[128] * n for _ in range(n)]
    elif m == PLANE8:
        def t(i):
            return p[y - 1][x - 1] if i < 0 else p[y - 1][x + i]

        def l(i):
            return p[y - 1][x - 1] if i < 0 else p[y + i][x - 1]
        hh = t(8) - t(6)
        vv = l(8) - l(6)
        for k in range(2, 9):
            hh += k * (t(7 + k) - t(7 - k))
            vv += k * (l(7 + k) - l(7 - k))
        hh = (hh + (hh >> 2)) >> 4
        vv = (vv + (vv >> 2)) >> 4
        a = 16 * (l(15) + t(15) + 1) - 7 * (vv + hh)
        for r in range(16):
            b = a
            a += vv
            for c in range(16):
                o[r][c] = min(255, max(0, b >> 5))
                b += hh
    return o


# ------------------------------------------------------------ codeur
class Codeur:
    def __init__(self, o, largeur, hauteur):
        self.rv30 = o.get("codec", "rv40") == "rv30"
        self.largeur, self.hauteur = largeur, hauteur
        self.rpr = [tuple(int(x) for x in t.split("x")) for t in o["rpr"].split("/")] if o.get("rpr") else []

    def config(self):
        if self.rv30:
            c = bytes([0, len(self.rpr) & 7, 0, 8]) + struct.pack(">I", 0x30200002)
            for w, h in self.rpr:
                c += bytes([w // 4, h // 4])
            return c
        return bytes([0, 0, 0, 8]) + struct.pack(">I", 0x40008000)

    # -------------------------------------------------------- en-tête
    def dimension(self, b, v, table, codee):
        if not codee:
            for c in range(7):
                if table[c] == v:
                    b.n(c, 3)
                    return
                if table[c] < 0 and v in (table[-table[c]], table[1 - table[c]]):
                    b.n(c, 3)
                    b.n(0 if table[-table[c]] == v else 1, 1)
                    return
            if table[7] < 0 and table[-table[7]] == v:
                b.n(7, 3)
                b.n(0, 1)
                return
        assert v % 4 == 0
        b.n(7, 3)
        if table[7] < 0:
            b.n(1, 1)
        n = v >> 2
        while n >= 255:
            b.n(255, 8)
            n -= 255
        b.n(n, 8)

    def entete(self, b, v, mb):
        q = int(v.get("q", 8))
        genre = int(v.get("type", 0))
        if self.rv30:
            b.n(0, 3)
            b.n(genre, 2)
            b.n(0, 1)
            b.n(q, 5)
            b.n(0, 1)
            b.n(self.pts & 0x1FFF, 13)
            max_rpr = len(self.rpr) & 7
            b.n(int(v.get("taille", 0)), max(1, max_rpr.bit_length()))
        else:
            b.n(0, 1)
            b.n(genre, 2)
            b.n(q, 5)
            b.n(0, 2)
            b.n(self.jeu, 2)
            b.n(0, 1)
            b.n(self.pts & 0x1FFF, 13)
            codee = v.get("codee") == "1"
            self.dimension(b, self.l, LARGEURS, codee)
            self.dimension(b, self.h, HAUTEURS, codee)
        n = self.mbl * self.mbh
        i = next((k for k in range(5) if MB_MAX[k] >= n - 1), 5)
        b.n(mb, MB_BITS[i])
        if self.rv30:
            b.n(0, 1)

    # -------------------------------------------------------- image
    def image(self, y, cb, cr, v, rnd, numero):
        self.pts = numero * 100
        self.jeu = int(v.get("jeu", 0))
        if self.rv30 and int(v.get("taille", 0)):
            self.l, self.h = self.rpr[int(v["taille"]) - 1]
        elif not self.rv30 and "taille" in v:
            self.l, self.h = (int(x) for x in v["taille"].split("x"))
        else:
            self.l, self.h = self.largeur, self.hauteur
        self.mbl, self.mbh = (self.l + 15) // 16, (self.h + 15) // 16
        L16, H16 = self.mbl * 16, self.mbh * 16

        def echantillon(p, l, h):
            ys = np.minimum(np.arange(h) * p.shape[0] // h, p.shape[0] - 1)
            xs = np.minimum(np.arange(l) * p.shape[1] // l, p.shape[1] - 1)
            return p[ys][:, xs]
        sy = echantillon(y, self.l, self.h)
        sc = [echantillon(c, (self.l + 1) // 2, (self.h + 1) // 2) for c in (cb, cr)]
        self.src = [np.pad(sy, ((0, H16 - sy.shape[0]), (0, L16 - sy.shape[1])), mode="edge").astype(np.int64).tolist()]
        for c in sc:
            self.src.append(np.pad(c, ((0, H16 // 2 - c.shape[0]), (0, L16 // 2 - c.shape[1])), mode="edge").astype(np.int64).tolist())
        self.rec = [[[0] * L16 for _ in range(H16)]] + [[[0] * (L16 // 2) for _ in range(H16 // 2)] for _ in range(2)]
        self.bloc = [0] * 16  # s->block[0] du décodeur
        self.v, self.rnd = v, rnd
        n = self.mbl * self.mbh
        t = v.get("tranches", "1")
        if "/" in t:
            tailles = [int(x) for x in t.split("/")]
        else:
            k = int(t)
            tailles = [n // k + (1 if i < n % k else 0) for i in range(k)]
        assert sum(tailles) == n, (tailles, n)
        tranches = []
        mb = 0
        for nb in tailles:
            b = Bits()
            self.entete(b, v, mb)
            self.modes = {}
            self.debut = mb
            self.rx, self.ry = mb % self.mbl, mb // self.mbl
            for k in range(nb):
                self.macrobloc(b, (mb + k) % self.mbl, (mb + k) // self.mbl)
            mb += nb
            tranches.append(b.octets() + bytes(rnd.randrange(256) for _ in range(int(v.get("bourrage", 0)))))
        if "ampute" in v:
            k, n = (int(x) for x in v["ampute"].split(":"))
            tranches[k] = tranches[k][:-n]
        if "coupe" in v:
            k = int(v["coupe"])
            t = tranches[k]
            tranches[k:k + 1] = [t[:len(t) // 2], t[len(t) // 2:]]
        return tranches

    # -------------------------------------------------------- modes
    def mode(self, x, y):
        """Mode 4 × 4 en (x, y), en blocs ; -1 s'il n'est pas de la tranche."""
        return self.modes.get((x, y), -1)

    def candidats_rv40(self, bx, by, j):
        """Modes codables pour le bloc (bx, by), j-ième de sa rangée dans le macrobloc."""
        a = self.mode(bx + 1, by - 1)
        bb = self.mode(bx, by - 1)
        c = self.mode(bx - 1, by)
        motif = a + bb * 16 + c * 256
        if j < 3 and motif in MOTIFS and min(a, bb, c) >= 0:
            return list(range(9)), ("paire", MOTIFS.index(motif))
        if bb != -1 and c != -1:
            return list(range(9)), ("un", bb + c * 10)
        if c == -1:
            return ([0, 1], ("bit1", None)) if bb < 2 else ([0], ("rien", None))
        if c in (0, 2):
            return [0, 2], ("bit2", None)
        return [0], ("rien", None)

    def contrainte_rv30(self, bx, by):
        """RV30 : modes du bloc (bx, by) qui laissent codables ses voisins de
        droite (sans haut : gauche 0 ou 2) et du bas (sans gauche : haut 0 ou 1)."""
        def dans_tranche(mx, my):
            return 0 <= mx < self.mbl and my >= 0 and my * self.mbl + mx >= self.debut
        ok = set(range(9))
        if bx + 1 < 4 * self.mbl:
            if not (by > 0 and (by % 4 or dans_tranche((bx + 1) // 4, by // 4 - 1))):
                ok &= {0, 2}
        if by + 1 < 4 * self.mbh:
            if not (bx > 0 and (bx % 4 or dans_tranche(bx // 4 - 1, (by + 1) // 4))):
                ok &= {0, 1}
        return ok

    def candidats_rv30(self, bx, by):
        a = self.mode(bx, by - 1) + 1
        bb = self.mode(bx - 1, by) + 1
        m = {}
        for k in range(9):
            r = ITYPE_CTX[a * 90 + bb * 9 + k]
            if r != 9 and r not in m:
                m[r] = k
        return m

    def macrobloc(self, b, mx, my):
        v, rnd = self.v, self.rnd
        q = int(v.get("q", 8))
        w = self.mbl
        dist = (mx - self.rx) + (my - self.ry) * w
        a_gauche = mx > 0 and dist != 0
        a_haut = dist >= w
        a_hd = mx + 1 < w and dist >= w - 1
        a_hg = mx > 0 and dist > w
        premiere = dist < w
        qq = q
        if self.jeu == 2 and qq < 19:
            qq += 10
        elif self.jeu and qq < 26:
            qq += 5
        jeu = JEUX[QUANT_VERS_JEU[qq]]
        is16 = rnd.random() * 100 < float(v.get("i16", 30))
        q_ac = QSCALE[q]
        cq_dc = QSCALE[CHROMA_QUANT[1][q]]
        cq_ac = QSCALE[CHROMA_QUANT[0][q]]
        hasard = v.get("modes") == "hasard"
        Y, Cb, Cr = self.rec
        x0, y0 = mx * 16, my * 16
        ecritures = []  # écritures différées : modes, puis motif, puis blocs
        niveaux_l = [None] * 16
        niveaux_c = [None] * 8
        if is16:
            # choix du mode 16 × 16
            permis = set(range(4))
            if self.rv30:
                for r in range(4):
                    for c in range(4):
                        permis &= self.contrainte_rv30(mx * 4 + c, my * 4 + r)
            meilleur = None
            for t in sorted(permis):
                m = ajuster16(ITTRANS16[t], a_haut, a_gauche)
                p = pred_grand(Y, x0, y0, 16, m)
                e = sum(abs(p[r][c] - self.src[0][y0 + r][x0 + c]) for r in range(16) for c in range(16))
                if hasard:
                    e = rnd.random()
                if meilleur is None or e < meilleur[0]:
                    meilleur = (e, t, p)
            _, t, p = meilleur
            for r in range(16):
                Y[y0 + r][x0:x0 + 16] = p[r]
            for r in range(4):
                for c in range(4):
                    self.modes[(mx * 4 + c, my * 4 + r)] = t
            # terme continu de chaque bloc 4 × 4
            dq = QSCALE[(RV30_LUMA_DC if self.rv30 else RV40_LUMA_DC)[q]]
            dcs = np.zeros((4, 4))
            for j in range(4):
                for i in range(4):
                    dcs[j][i] = sum(self.src[0][y0 + 4 * j + r][x0 + 4 * i + c] - p[4 * j + r][4 * i + c] for r in range(4) for c in range(4)) / 16 * 1024 / 169
            bdc = T @ dcs @ T.T / 2008.25
            n16 = [0] * 16
            for k in range(16):
                qk = dq if k in (0, 1, 4) else q_ac
                n16[k] = int(round(bdc.flat[k] * 16 / qk))
            n16 = self.varier(n16, True)
            if v.get("plat") == "1":
                n16 = [0] * 16
            # reconstruction du bloc des termes continus (comme le décodeur)
            b16 = [0] * 16
            for k in range(16):
                if n16[k]:
                    qk = dq if k in (0, 1, 4) else q_ac
                    b16[k] = i16((n16[k] * qk + 8) >> 4)
            has_ac16 = self.a_des_alternatifs(n16)
            if has_ac16:
                transformee_dc(b16)
            else:
                b16 = [i16((169 * 3 * b16[0]) >> 11)] * 16
            for j in range(4):
                for i in range(4):
                    xb, yb = x0 + 4 * i, y0 + 4 * j
                    dc = b16[i + 4 * j]
                    niv = self.niveaux(0, xb, yb, q_ac, q_ac, sans_dc=True)
                    if rnd.random() * 100 < float(v.get("rassis", 0)):
                        niv = [0] * 16
                        niv[0] = rnd.choice([-3, -2, -1, 1, 2, 3, 40])
                    niveaux_l[4 * j + i] = niv
                    if any(niv):
                        has_ac = self.decoder_bloc(niv, q_ac, q_ac)
                    else:
                        has_ac = False
                    if has_ac:
                        self.bloc[0] = dc
                        idct_ajouter(Y, xb, yb, self.bloc)
                    else:
                        idct_dc_ajouter(Y, xb, yb, dc)
            mc = ITTRANS16[t]
            if mc == PLANE8:
                mc = DC8
            mc = ajuster16(mc, a_haut, a_gauche)
            for k, P in enumerate((Cb, Cr)):
                p = pred_grand(P, mx * 8, my * 8, 8, mc)
                for r in range(8):
                    P[my * 8 + r][mx * 8:mx * 8 + 8] = p[r]
                for i in range(4):
                    xb, yb = mx * 8 + (i & 1) * 4, my * 8 + (i >> 1) * 4
                    niv = self.niveaux(1 + k, xb, yb, cq_dc, cq_ac)
                    niveaux_c[4 * k + i] = niv
                    if any(niv):
                        self.traiter(P, xb, yb, niv, cq_dc, cq_ac)
            ecritures.append(("bits", 1, 1))
            ecritures.append(("bits", t, 2))
        else:
            ecritures.append(("bits", 0, 1))
            if not self.rv30:
                ecritures.append(("bits", 1, 1))
            avail = [False] * 48
            avail[0] = a_hg
            for k in (1, 2, 3, 4):
                avail[k] = a_haut
            avail[5] = a_hd
            for k in (8, 16, 24, 32):
                avail[k] = a_gauche
            cache = {1: a_hg, 2: a_haut, 3: a_haut, 4: a_hd, 5: a_gauche, 9: a_gauche}

            def chroma_ok(i, j, mode):
                ac = 6 + j * 4 + i
                c = dict(cache)
                for k in (6, 7, 10, 11):
                    c[k] = k < ac and k != 8
                return pred4x4(Cb, mx * 8 + 4 * i, my * 8 + 4 * j, ITTRANS[mode], c.get(ac - 4, False), c.get(ac - 1, False), i == 0 and j == 0, c.get(ac - 3, False)) is not None
            for j in range(4):
                paire_suivante = None
                for i in range(4):
                    bx, by = mx * 4 + i, my * 4 + j
                    idx = 9 + j * 8 + i
                    if paire_suivante is not None:
                        cand, code = list(range(9)), None
                    elif j == 0 and premiere and not self.rv30:
                        cand, code = [0, 2], ("haut", None)
                    elif self.rv30:
                        ctx = self.candidats_rv30(bx, by)
                        cand, code = sorted(set(ctx) & self.contrainte_rv30(bx, by)), ("rv30", ctx)
                    else:
                        cand, code = self.candidats_rv40(bx, by, i)
                    meilleur = None
                    for m in cand:
                        p = pred4x4(Y, mx * 16 + 4 * i, my * 16 + 4 * j, ITTRANS[m], avail[idx - 8], avail[idx - 1], avail[idx + 7], avail[idx - 7])
                        if p is None:
                            continue
                        if i % 2 == 0 and j % 2 == 0 and not chroma_ok(i // 2, j // 2, m):
                            continue
                        e = sum(abs(p[r][c] - self.src[0][my * 16 + 4 * j + r][mx * 16 + 4 * i + c]) for r in range(4) for c in range(4))
                        if hasard:
                            e = rnd.random()
                        if meilleur is None or e < meilleur[0]:
                            meilleur = (e, m, p)
                    assert meilleur is not None, (mx, my, i, j, cand)
                    _, m, p = meilleur
                    self.modes[(bx, by)] = m
                    xb, yb = mx * 16 + 4 * i, my * 16 + 4 * j
                    for r in range(4):
                        Y[yb + r][xb:xb + 4] = p[r]
                    avail[idx] = True
                    niv = self.niveaux(0, xb, yb, q_ac, q_ac)
                    niveaux_l[4 * j + i] = niv
                    if any(niv):
                        self.traiter(Y, xb, yb, niv, q_ac, q_ac)
                    # codage du mode
                    if paire_suivante is not None:
                        k, m0 = paire_suivante
                        ecritures.append(("code", AIC_DEUX[k][(m0 << 4) | m]))
                        paire_suivante = None
                    elif code[0] == "haut":
                        if i == 3:
                            ms = [self.modes[(mx * 4 + c, by)] for c in range(4)]
                            p4 = (ms[0] == 2) << 3 | (ms[1] == 2) << 2 | (ms[2] == 2) << 1 | (ms[3] == 2)
                            ecritures.append(("code", AIC_HAUT[p4]))
                    elif code[0] == "rv30":
                        if i % 2 == 0:
                            premier = code[1][m]
                        else:
                            ecritures.append(("rv30", ITYPE_PAIRE[(premier, code[1][m])]))
                    elif code[0] == "paire":
                        paire_suivante = (code[1], m)
                    elif code[0] == "un":
                        ecritures.append(("code", AIC_UN[code[1]][m]))
                    elif code[0] == "bit1":
                        ecritures.append(("bits", m ^ 1, 1))
                    elif code[0] == "bit2":
                        ecritures.append(("bits", 1 if m == 0 else 0, 1))
            for k, P in enumerate((Cb, Cr)):
                c = dict(cache)
                for j in range(2):
                    for i in range(2):
                        ac = 6 + j * 4 + i
                        m = self.modes[(mx * 4 + 2 * i, my * 4 + 2 * j)]
                        xb, yb = mx * 8 + 4 * i, my * 8 + 4 * j
                        p = pred4x4(P, xb, yb, ITTRANS[m], c.get(ac - 4, False), c.get(ac - 1, False), i == 0 and j == 0, c.get(ac - 3, False))
                        for r in range(4):
                            P[yb + r][xb:xb + 4] = p[r]
                        c[ac] = True
                        niv = self.niveaux(1 + k, xb, yb, cq_dc, cq_ac)
                        niveaux_c[4 * k + 2 * j + i] = niv
                        if any(niv):
                            self.traiter(P, xb, yb, niv, cq_dc, cq_ac)
        # motif des blocs codés
        cbp = 0
        for k in range(16):
            if any(niveaux_l[k]):
                cbp |= 1 << k
        for k in range(8):
            if any(niveaux_c[k]):
                cbp |= 1 << (16 + k)
        for e in ecritures:
            if e[0] == "bits":
                b.n(e[1], e[2])
            elif e[0] == "code":
                b.code(e[1])
            else:
                golomb_entrelace(b, e[1])
        self.ecrire_motif(b, jeu, int(is16), cbp)
        if is16:
            self.ecrire_bloc(b, jeu, n16, 3, 0)
            for k in range(16):
                if cbp >> k & 1:
                    self.ecrire_bloc(b, jeu, niveaux_l[k], 2, 0)
        else:
            for k in range(16):
                if cbp >> k & 1:
                    self.ecrire_bloc(b, jeu, niveaux_l[k], 1, 0)
        for k in range(8):
            if cbp >> (16 + k) & 1:
                self.ecrire_bloc(b, jeu, niveaux_c[k], 0, 1)

    # -------------------------------------------------------- coefficients
    def niveaux(self, plan, x, y, q_dc, q_ac, sans_dc=False):
        """Niveaux quantifiés du résidu du bloc 4 × 4 en (x, y), position r × 4 + c."""
        v, rnd = self.v, self.rnd
        if v.get("plat") == "1":
            return [0] * 16
        s, p = self.src[plan], self.rec[plan]
        X = np.array([[s[y + r][x + c] - p[y + r][x + c] for c in range(4)] for r in range(4)], dtype=np.float64)
        B = T @ X @ T.T * 16 / 446.3
        n = [0] * 16
        for k in range(16):
            qk = q_dc if k == 0 else q_ac
            n[k] = int(round(B.flat[k] / qk))
        if sans_dc:
            n[0] = 0
        n = self.varier(n, False)
        if sans_dc:
            n[0] = 0
        return n

    def varier(self, n, dc16):
        v, rnd = self.v, self.rnd
        if rnd.random() * 100 < float(v.get("fort", 0)):
            n = [x * rnd.choice([3, 7, 20]) for x in n]
        if rnd.random() * 100 < float(v.get("sature", 0)):
            n = [rnd.choice([0, 0, 0, 1, -1, 300, -300, 536, -536]) for _ in n]
        e = float(v.get("echap", 0))
        if e:
            n = [x if rnd.random() * 100 >= e else rnd.choice([-1, 1]) * rnd.randint(25, 530) for x in n]
        return [max(-535, min(535, x)) if k else max(-536, min(536, x)) for k, x in enumerate(n)]

    @staticmethod
    def a_des_alternatifs(n):
        motif = any(n[k] for k in (2, 3, 6, 7)) or any(n[k] for k in (8, 9, 12, 13)) or any(n[k] for k in (10, 11, 14, 15))
        return bool(n[1] or n[4] or n[5] or motif)

    def decoder_bloc(self, n, q_dc, q_ac):
        """Écrit les coefficients dans le bloc comme rv34_decode_block ; rend has_ac."""
        for k in range(16):
            if n[k]:
                self.bloc[k] = i16((n[k] * (q_dc if k == 0 else q_ac) + 8) >> 4)
        return self.a_des_alternatifs(n)

    def traiter(self, P, x, y, n, q_dc, q_ac):
        """rv34_process_block."""
        if self.decoder_bloc(n, q_dc, q_ac):
            idct_ajouter(P, x, y, self.bloc)
        else:
            idct_dc_ajouter(P, x, y, self.bloc[0])
            self.bloc[0] = 0

    def ecrire_motif(self, b, jeu, table, cbp):
        pattern = 0
        sous = []
        for k, dec in enumerate((0, 2, 8, 10)):
            s = (cbp >> dec) & 0x33
            if s:
                pattern |= 8 >> k
                sous.append(s)
        chiffres = []
        bits = []
        for i in range(4):
            cb_, cr_ = cbp >> (16 + i) & 1, cbp >> (20 + i) & 1
            if cb_ and cr_:
                chiffres.append(2)
            elif cb_ or cr_:
                chiffres.append(1)
                bits.append(1 if cb_ else 0)
            else:
                chiffres.append(0)
        idx = MOD3_INDEX[(chiffres[0] << 6) | (chiffres[1] << 4) | (chiffres[2] << 2) | chiffres[3]]
        b.code(jeu["cbppat"][table][pattern | (idx << 4)])
        uns = COUNT_ONES[pattern]
        for s in sous:
            b.code(jeu["cbp"][table][uns][CBP_INDEX[s]])
        for x in bits:
            b.n(x, 1)

    def ecrire_coeff(self, b, jeu, n, esc):
        if not n:
            return
        m = abs(n)
        if m >= esc:
            v = m - esc
            if v <= 23:
                b.code(jeu["coeff"][v])
            else:
                k = (v - 22).bit_length() - 1
                b.code(jeu["coeff"][23 + k])
                b.n(v - 22 - (1 << k), k)
        b.n(1 if n < 0 else 0, 1)

    def ecrire_sous_bloc(self, b, jeu, n, pos):
        for k, p in enumerate(pos):
            self.ecrire_coeff(b, jeu, n[p], 3 if k == 0 else 2)

    def ecrire_bloc(self, b, jeu, n, fc, sc):
        d = [min(abs(n[0]), 3), min(abs(n[1]), 2), min(abs(n[4]), 2), min(abs(n[5]), 2)]
        pattern = (4 if any(n[k] for k in (2, 3, 6, 7)) else 0) | (2 if any(n[k] for k in (8, 9, 12, 13)) else 0) | (1 if any(n[k] for k in (10, 11, 14, 15)) else 0)
        b.code(jeu["first"][fc][pattern | (MOD3_INDEX[(d[0] << 6) | (d[1] << 4) | (d[2] << 2) | d[3]] << 3)])
        self.ecrire_sous_bloc(b, jeu, n, (0, 1, 4, 5))
        for bit, pos, table in ((4, (2, 3, 6, 7), "second"), (2, (8, 12, 9, 13), "second"), (1, (10, 11, 14, 15), "third")):
            if pattern & bit:
                d = [min(abs(n[pos[0]]), 3)] + [min(abs(n[p]), 2) for p in pos[1:]]
                b.code(jeu[table][sc][MOD3_INDEX[(d[0] << 6) | (d[1] << 4) | (d[2] << 2) | d[3]]])
                self.ecrire_sous_bloc(b, jeu, n, pos)


def main():
    a = sys.argv[1:]
    sep = a.index("--")
    entree, taille, sortie = a[0], a[1], a[2]
    o = dict(x.split("=", 1) for x in a[3].split(",") if x) if sep > 3 else {}
    variantes = [dict(x.split("=", 1) for x in s.split(",") if x and x != "-") for s in a[sep + 1:]]
    L, H = (int(x) for x in taille.split("x"))
    brut = np.fromfile(entree, dtype=np.uint8)
    t = L * H * 3 // 2
    n = len(brut) // t
    images = []
    codeur = Codeur(o, L, H)
    rnd = random.Random(1)
    for k, v in enumerate(variantes):
        s = int(v.get("image", k)) % n
        f = brut[s * t:(s + 1) * t].astype(np.int64)
        y = f[:L * H].reshape(H, L)
        cb = f[L * H:L * H + (L // 2) * (H // 2)].reshape(H // 2, L // 2)
        cr = f[L * H + (L // 2) * (H // 2):].reshape(H // 2, L // 2)
        images.append((codeur.image(y, cb, cr, v, rnd, k), True))
    rm_ecrire(sortie, b"RV30" if codeur.rv30 else b"RV40", L, H, codeur.config(), images)


if __name__ == "__main__":
    main()

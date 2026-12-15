#!/usr/bin/env python3
"""Vidéos VP6 d'essai pour la crate images-cles. Aucun encodeur libre n'écrit
de VP6 (ffmpeg n'a qu'un décodeur) : ce script code lui-même des images clés
VP6 (codeur booléen de libvpx, ou codes de Huffman tirés des mêmes
probabilités), suivies au besoin d'images non clés qui recopient l'image
précédente (macroblocs « sans vecteur », coefficients nuls). Les
coefficients viennent d'une image dessinée (transformée en cosinus,
quantification) ou sont tirés au hasard, pour passer par tous les jetons,
plages, catégories, débordements et voisinages du terme continu. Le
décodeur de ffmpeg relit le résultat (attendu.py), qui seul fait foi.

  vp6_essais.py sortie.flv|sortie.avi [options] image…

Options (avant les images) :
  --taille CxL      macroblocs en colonnes et en lignes (défaut 6x4)
  --code VP6F       FLV : VP6F (défaut) ou VP6A ; AVI : code à quatre
                    lettres (VP60, VP61, VP62 : image codée de bas en haut ;
                    VP6F, FLV4 ; VP6A)
  --ajustement XY   FLV : octet d'ajustement (hexadécimal, défaut 00)
  --dimensions LxH  AVI : dimensions de l'en-tête (défaut : celles des macroblocs)

Une image : `p` (non clé) ou des champs `nom=valeur` séparés par des
virgules, `-` pour les valeurs par défaut :

  q=0..63          quantificateur (défaut 30)
  version=0..8     sous-version (défaut 8) ; ≤ 6 : choix de la transformée
                   réduite sans la marge d'une position
  filtre=0|2|4|6   bits de filtre de l'en-tête (défaut 6) ; 0 : décalage de
                   la partition des coefficients toujours écrit
  separe=0|1       coefficients dans une partition à part (défaut 0 ; forcé
                   par huffman=1)
  huffman=0|1      codes de Huffman (défaut 0)
  modeles=0|1|long mises à jour tirées au hasard des modèles (défaut 0), ou
                   modèle des jetons à codes de Huffman de 11 bits
  ordre=0|1|coin   nouvel ordre des coefficients : tiré au hasard, ou
                   position 10 (zigzag) en tête (transformée réduite qui
                   l'ignore, en version ≤ 6)
  contenu=image|moyen|hasard|plat|vide|gros|coin   coefficients (défaut image) :
                   image dessinée ; tirés au hasard, bornés à ±1024 une fois
                   déquantifiés (moyen) ou non ; rares (longues plages, blocs
                   vides à la suite) ; tous nuls ; énormes (débordements sur
                   16 bits) ;
                   position 10 du zigzag seule
  graine=k         graine du tirage (défaut : rang de l'image)
  mise=0..3        bits de mise à l'échelle (ignorés)
  mode=0|1|2       mode de filtre de l'en-tête (avec filtre≠0)
  eobdc=1          Huffman : bloc vide codé par une fin de bloc dès le terme
                   continu (sans plage de blocs vides)
  aq=…, ahuffman=…, acontenu=…   VP6A : ceux de l'image d'opacité
"""
import math
import random
import re
import struct
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
TABLES = (ICI / "../../../src/tables_vp6.rs").read_text()
ZIGZAG = eval(re.search(r"pub const ZIGZAG: [^=]*= (\[.*?\]);", (ICI / "../../../src/tables_theora.rs").read_text(), re.S).group(1))


def table(nom):
    m = re.search(rf"pub const {nom}: [^=]*= (\[.*?\]);\n", TABLES, re.S)
    return eval(m.group(1).replace("\n", " "))


B6TO4 = table("B6TO4")
PARSE = table("PARSE")
ARBRE_CATEGORIES = table("ARBRE_CATEGORIES")
BIAIS = table("BIAIS")
LONGUEURS = table("LONGUEURS")
AC = table("AC")
DC = table("DC")
ORDRE = table("ORDRE")
PLAGES = table("PLAGES")
DCCV_PCT = table("DCCV_PCT")
ORDRE_PCT = table("ORDRE_PCT")
PLAGES_PCT = table("PLAGES_PCT")
RACT_PCT = table("RACT_PCT")
DCCV_LC = table("DCCV_LC")
GROUPES = table("GROUPES")
ARBRE_PLAGES = table("ARBRE_PLAGES")
HUFF_COEFF = table("HUFF_COEFF")
HUFF_PLAGES = table("HUFF_PLAGES")
# Images non clés (ffmpeg, vp6data.h, vp56data.c) : probabilités de mise à
# jour des modèles de vecteurs, écrites à 0 ; type de macrobloc : « comme le
# précédent » (sans vecteur), probabilité 255 - 255·229/(1+229+8) = 10 dans
# le contexte 1 (aucun voisin à vecteur), modèles par défaut.
SIG_DCT_PCT = [[237, 246], [231, 243]]
PDV_PCT = [[253, 253, 254, 254, 254, 254, 254], [245, 253, 254, 254, 254, 254, 254]]
FDV_PCT = [[254, 254, 254, 254, 254, 250, 250, 252], [254, 254, 254, 254, 254, 251, 251, 254]]
MEME_TYPE = 10
# Modèle des jetons dont l'arbre de Huffman a des codes de 11 bits (jetons 6
# et 7) : ffmpeg les lit en deux tranches (10 bits, puis 1).
LONG = [14, 252, 102, 212, 48, 96, 112, 220, 120, 14, 98]
B2P = [0, 0, 0, 0, 1, 2]
MAX_COEFF = 67 + 2047


class Ecrivain:
    """Codeur booléen de libvpx (`vp8_encode_bool`, `vp8_stop_encode`)."""

    def __init__(self):
        self.bas, self.portee, self.compte, self.o = 0, 255, -24, bytearray()

    def bit(self, b, p=128):
        s = 1 + (((self.portee - 1) * p) >> 8)
        portee = s
        if b:
            self.bas = (self.bas + s) & 0xFFFFFFFF
            portee = self.portee - s
        decalage = 8 - portee.bit_length()
        portee <<= decalage
        self.compte += decalage
        if self.compte >= 0:
            off = decalage - self.compte
            if (self.bas << (off - 1)) & 0x80000000:
                x = len(self.o) - 1
                while x >= 0 and self.o[x] == 0xFF:
                    self.o[x] = 0
                    x -= 1
                self.o[x] += 1
            self.o.append((self.bas >> (24 - off)) & 0xFF)
            self.bas = (self.bas << off) & 0xFFFFFF
            decalage = self.compte
            self.compte -= 8
        self.bas = (self.bas << decalage) & 0xFFFFFFFF
        self.portee = portee

    def entier(self, v, n):
        for k in reversed(range(n)):
            self.bit(v >> k & 1)

    def proba7(self, v):
        """`vp56_rac_gets_nn` : v pair de 2 à 254, ou 1."""
        self.entier(v >> 1, 7)

    def arbre(self, a, probs, v):
        def chemin(i):
            if a[i][0] <= 0:
                return [] if -a[i][0] == v else None
            for b, j in ((0, i + 1), (1, i + a[i][0])):
                c = chemin(j)
                if c is not None:
                    return [(i, b)] + c
            return None
        for i, b in chemin(0):
            self.bit(b, probs[a[i][1]])

    def fin(self):
        for _ in range(32):
            self.bit(0)
        return bytes(self.o)


class Bits:
    def __init__(self):
        self.v = []

    def ecrire(self, x, n):
        self.v += [(x >> k) & 1 for k in reversed(range(n))]

    def code(self, c):
        self.v += c

    def nuls(self, n):
        """`vp6_get_nb_null` à rebours (0 à 73)."""
        if n < 2:
            self.ecrire(n, 2)
        elif n < 6:
            self.ecrire(2, 2)
            self.ecrire(n - 2, 2)
        elif n < 10:
            self.ecrire(3, 2)
            self.ecrire(0, 1)
            self.ecrire(n - 6, 2)
        else:
            self.ecrire(3, 2)
            self.ecrire(1, 1)
            self.ecrire(n - 10, 6)

    def octets(self):
        v = self.v + [0] * (-len(self.v) % 8)
        return bytes(int("".join(map(str, v[k:k + 8])), 2) for k in range(0, len(v), 8))


def huffman(modele, carte, n):
    """Codes de chaque symbole, comme `vp6_build_huff_tree` et
    `ff_huff_build_tree` (HNODE_FIRST)."""
    compte = [0] * 24
    compte[n] = 256
    for i in range(n - 1):
        a = compte[n + i] * modele[i] >> 8
        b = compte[n + i] * (255 - modele[i]) >> 8
        compte[carte[2 * i]] = a + (a == 0)
        compte[carte[2 * i + 1]] = b + (b == 0)
    nd = [(compte[i], i, -2) for i in range(n)]
    nd.sort(key=lambda e: (e[0], -e[1]))
    nd += [(0, 0, 0)] * (24 - n)
    courant = n
    i = 0
    while i < 2 * n - 1:
        c = nd[i][0] + nd[i + 1][0]
        j = courant
        while j > i + 2 and c <= nd[j - 1][0]:
            nd[j] = nd[j - 1]
            j -= 1
        nd[j] = (c, -1, i)
        courant += 1
        i += 2
    codes = {}

    def parcourir(k, pfx):
        if nd[k][1] >= 0:
            codes[nd[k][1]] = pfx
        else:
            parcourir(nd[k][2], pfx + [0])
            parcourir(nd[k][2] + 1, pfx + [1])
    parcourir(2 * n - 2, [])
    return codes


def ordonner(ordre, version):
    pos = [0]
    for i in range(16):
        pos += [p for p in range(1, 64) if ordre[p] == i]
    sel, m = [], 0
    for idx in range(64):
        m = max(m, pos[idx])
        sel.append(m + (version > 6))
    return pos, sel


# --- Contenu ---------------------------------------------------------------

COS = [[math.cos((2 * x + 1) * u * math.pi / 16) * (math.sqrt(0.5) if u == 0 else 1) / 2 for x in range(8)] for u in range(8)]


def dct(b):
    """Transformée en cosinus orthonormée d'un bloc 8×8 (b[y][x]) : c[v][h]."""
    t = [[sum(COS[h][x] * b[y][x] for x in range(8)) for h in range(8)] for y in range(8)]
    return [[sum(COS[v][y] * t[y][h] for y in range(8)) for h in range(8)] for v in range(8)]


def dessin(l, h, k, plan):
    """Image dessinée (graine k), 8 bits."""
    r = random.Random(k * 7 + plan)
    cx, cy, rr = r.uniform(0, l), r.uniform(0, h), r.uniform(h / 5, h / 2)
    a, b = r.uniform(-2, 2), r.uniform(-2, 2)
    o = []
    for y in range(h):
        ligne = []
        for x in range(l):
            if plan == 0:
                v = 60 + (x * a + y * b) % 120
                if (x - cx) ** 2 + (y - cy) ** 2 < rr * rr:
                    v = 230 - ((x // 4 + y // 4) % 2) * 60
                if (x // 16 + y // 16 + k) % 7 == 0:
                    v = 128
            elif plan == 3:
                v = 255 if (x - cx) ** 2 + (y - cy) ** 2 < rr * rr else (x * 255) // max(1, l - 1)
            else:
                v = 128 + int(50 * math.sin((x + 3 * plan) / (5 + k % 4)) * math.cos(y / 7))
            ligne.append(max(0, min(255, int(v))))
        o.append(ligne)
    return o


def blocs_dessines(colonnes, lignes, q, k, opacite, inverse):
    """Coefficients quantifiés (par position du zigzag) de chaque bloc, dans
    l'ordre du flux (macroblocs, puis blocs 0 à 5)."""
    l, h = colonnes * 16, lignes * 16
    y = dessin(l, h, k, 3 if opacite else 0)
    u = dessin(l // 2, h // 2, k, 1)
    v = dessin(l // 2, h // 2, k, 2)
    if inverse:
        y, u, v = y[::-1], u[::-1], v[::-1]
    qdc, qac = DC[q] * 4, AC[q] * 4
    sortie = []
    for my in range(lignes):
        for mx in range(colonnes):
            for b in range(6):
                if b < 4:
                    p, x0, y0 = y, mx * 16 + (b & 1) * 8, my * 16 + (b >> 1) * 8
                else:
                    p, x0, y0 = (u, v)[b - 4], mx * 8, my * 8
                c = dct([[p[y0 + j][x0 + i] - 128 for i in range(8)] for j in range(8)])
                z = [0] * 64
                for zp in range(64):
                    vv, hh = divmod(ZIGZAG[zp], 8)
                    pas = qdc if zp == 0 else qac
                    z[zp] = int(round(4 * c[vv][hh] / pas))
                sortie.append(z)
    return sortie


def blocs_tires(colonnes, lignes, genre, r, q):
    sortie = []
    for _ in range(colonnes * lignes * 6):
        z = [0] * 64
        if genre == "moyen":
            # Au hasard, sans dépasser ±1024 une fois déquantifiés : la
            # transformée en assembleur x86 de ffmpeg donne alors la même
            # chose que son code C.
            dc, ac = 1024 // (DC[q] * 4), 1024 // (AC[q] * 4)
            z[0] = r.randint(-dc, dc)
            for _ in range(r.choice([0, 1, 3, 8, 20, 63])):
                p = r.randint(1, 63) if r.random() < 0.5 else r.randint(1, 12)
                m = min(ac, r.choice([1, 1, 1, 2, 3, 4, 5, 6, 8, 12, 20, 40, 70, 300]))
                z[p] = m if r.random() < 0.5 else -m
        elif genre == "vide":
            pass
        elif genre == "hasard":
            z[0] = r.choice([0, 0, r.randint(-40, 40), r.randint(-600, 600)])
            n = r.choice([0, 1, 2, 5, 12, 30, 63])
            for _ in range(n):
                p = r.randint(1, 63) if r.random() < 0.5 else r.randint(1, 12)
                m = r.choice([1, 1, 1, 2, 3, 4, 5, 6, 8, 12, 20, 40, 70, 300, MAX_COEFF])
                z[p] = m if r.random() < 0.5 else -m
        elif genre == "plat":
            if r.random() < 0.15:
                z[0] = r.randint(-30, 30)
            if r.random() < 0.1:
                z[r.choice([1, 9, 30, 63])] = r.choice([-2, 1, 7])
        elif genre == "gros":
            z[0] = r.choice([-1, 1]) * r.randint(5000, 32000)
            for _ in range(r.randint(0, 6)):
                z[r.randint(1, 63)] = r.choice([-1, 1]) * r.randint(1000, MAX_COEFF)
        elif genre == "coin":
            # Position 10 du zigzag seule : la transformée réduite l'ignore.
            z[0] = r.randint(-20, 20)
            z[10] = r.choice([-30, 25, 9])
        sortie.append(z)
    return sortie


# --- Codage d'une image clé --------------------------------------------------

def options(texte, prefixe=""):
    o = {}
    if texte != "-":
        for champ in texte.split(","):
            nom, _, val = champ.partition("=")
            o[nom] = val
    return {k[len(prefixe):]: v for k, v in o.items() if k.startswith(prefixe) and (prefixe or not k.startswith("a"))}


class Etat:
    """Ce que les images non clés reprennent de la dernière image clé."""

    def __init__(self, version, filtre, dccv, ract, quant):
        self.version, self.filtre, self.dccv, self.ract, self.quant = version, filtre, dccv, ract, quant


def cle(o, colonnes, lignes, rang, opacite, inverse):
    q = int(o.get("q", 30))
    version = int(o.get("version", 8))
    filtre = int(o.get("filtre", 6))
    huff = o.get("huffman", "0") == "1"
    separe = huff or o.get("separe", "0") == "1"
    r = random.Random(int(o.get("graine", rang)) * 1000 + opacite)
    long = o.get("modeles") == "long"
    modeles = o.get("modeles", "0") == "1"
    contenu = o.get("contenu", "image")
    if contenu == "image":
        blocs = blocs_dessines(colonnes, lignes, q, rang, opacite, inverse)
    else:
        blocs = blocs_tires(colonnes, lignes, contenu, r, q)

    w = Ecrivain()
    w.entier(int(o.get("mise", 0)), 2)
    if filtre:
        mode = int(o.get("mode", 1))
        if mode == 2:
            w.bit(1)
            w.entier(r.randint(0, 31), 5)
            w.entier(r.randint(0, 7), 3)
        else:
            w.bit(0)
            w.bit(mode)
        if version > 7:
            w.entier(r.randint(0, 15), 4)
    w.bit(huff)
    tirer = (lambda p: long or modeles and r.random() < p)
    valeur = (lambda: r.choice([1, 2, 254, r.randrange(2, 255, 2)]))
    defaut = [128] * 11
    dccv = [[0] * 11 for _ in range(2)]
    for pt in range(2):
        for n in range(11):
            maj = tirer(0.4)
            w.bit(maj, DCCV_PCT[pt][n])
            if maj:
                defaut[n] = LONG[n] if long else valeur()
                w.proba7(defaut[n])
            dccv[pt][n] = defaut[n]
    ordre = list(ORDRE)
    mode_ordre = o.get("ordre", "0")
    w.bit(mode_ordre != "0")
    if mode_ordre != "0":
        nouvel = list(ORDRE)
        if mode_ordre == "coin":
            nouvel[10] = 0
        else:
            for p in range(1, 64):
                if r.random() < 0.3:
                    nouvel[p] = r.randint(0, 15)
        for p in range(1, 64):
            maj = nouvel[p] != ORDRE[p] or r.random() < 0.05
            w.bit(maj, ORDRE_PCT[p])
            if maj:
                w.entier(nouvel[p], 4)
                ordre[p] = nouvel[p]
    pos, sel = ordonner(ordre, version)
    plages = [list(x) for x in PLAGES]
    for cg in range(2):
        for n in range(14):
            maj = modeles and r.random() < 0.4
            w.bit(maj, PLAGES_PCT[cg][n])
            if maj:
                plages[cg][n] = valeur()
                w.proba7(plages[cg][n])
    ract = [[[[0] * 11 for _ in range(6)] for _ in range(3)] for _ in range(2)]
    for ct in range(3):
        for pt in range(2):
            for cg in range(6):
                for n in range(11):
                    maj = tirer(0.1)
                    w.bit(maj, RACT_PCT[ct][pt][cg][n])
                    if maj:
                        defaut[n] = LONG[n] if long else valeur()
                        w.proba7(defaut[n])
                    ract[pt][ct][cg][n] = defaut[n]
    dcct = [[[max(1, min(255, ((dccv[pt][n] * DCCV_LC[c][n][0] + 128) >> 8) + DCCV_LC[c][n][1])) for n in range(5)] for c in range(3)] for pt in range(2)]

    # Termes continus prédits comme le décodeur ; valeurs dans l'ordre de lecture.
    def i16(x):
        return (x + 0x8000) % 0x10000 - 0x8000
    dessus = [[False, 0] for _ in range(4 * colonnes + 6)]
    prec = [0, 128, 128]
    lus = []
    k = 0
    for my in range(lignes):
        gauche = [[False, 0] for _ in range(4)]
        idx = [1, 2, 1, 2, 2 * colonnes + 3, 3 * colonnes + 5]
        for mx in range(colonnes):
            for b in range(6):
                z = blocs[k]
                k += 1
                g, d = gauche[B6TO4[b]], dessus[idx[b]]
                pr, n = 0, 0
                for e in (g, d):
                    if e[0]:
                        pr += e[1]
                        n += 1
                if n == 0:
                    pr = prec[B2P[b]]
                elif n == 2:
                    pr = int(pr / 2)
                res = max(-MAX_COEFF, min(MAX_COEFF, z[0] - pr))
                reel = i16(res + pr)
                prec[B2P[b]] = reel
                g[:] = [True, reel]
                d[:] = [True, reel]
                lus.append([res] + [max(-MAX_COEFF, min(MAX_COEFF, z[pos[i]])) for i in range(1, 64)])
            for b in range(4):
                idx[b] += 2
            idx[4] += 1
            idx[5] += 1

    if huff:
        bits = Bits()
        hdc = [huffman(dccv[pt], HUFF_COEFF, 12) for pt in range(2)]
        hpl = [huffman(plages[pt], HUFF_PLAGES, 9) for pt in range(2)]
        hac = [[[huffman(ract[pt][ct][cg], HUFF_COEFF, 12) for cg in range(4)] for ct in range(3)] for pt in range(2)]
        coder_huffman(bits, lus, hdc, hpl, hac, o.get("eobdc") == "1")
        partition = bits.octets()
    else:
        wc = Ecrivain() if separe or filtre == 0 and o.get("separe") != "0" else w
        if wc is w:
            separe = False
        coder_booleen(wc, lus, colonnes, dccv, dcct, ract, plages)
        partition = wc.fin() if wc is not w else b""
    principal = w.fin()
    tete = bytes([(q << 1) | separe, (version << 3) | filtre])
    if separe or filtre == 0:
        tete += struct.pack(">H", 8 + len(principal) if partition else 2)
    tete += bytes([lignes, colonnes, lignes, colonnes])
    return tete + principal + partition, Etat(version, filtre, dccv, ract, q)


def magnitude_booleen(w, v, m1, m2):
    a = abs(v)
    if a == 1:
        w.bit(0, m2[2])
        ct = 1
    else:
        w.bit(1, m2[2])
        ct = 2
        if a >= 5:
            w.bit(1, m2[3])
            k = max(c for c in range(6) if BIAIS[c + 5] <= a)
            w.arbre(ARBRE_CATEGORIES, m1, k)
            reste = a - BIAIS[k + 5]
            for i in reversed(range(LONGUEURS[k] + 1)):
                w.bit(reste >> i & 1, PARSE[k][i])
        else:
            w.bit(0, m2[3])
            if a == 2:
                w.bit(0, m2[4])
            else:
                w.bit(1, m2[4])
                w.bit(a - 3, m1[5])
    w.bit(v < 0)
    return ct


def coder_booleen(w, lus, colonnes, dccv, dcct, ract, plages):
    dessus = [False] * (4 * colonnes + 6)
    k = 0
    lignes = len(lus) // (6 * colonnes)
    for _ in range(lignes):
        gauche = [False] * 4
        idx_d = [1, 2, 1, 2, 2 * colonnes + 3, 3 * colonnes + 5]
        for _ in range(colonnes):
            for b in range(6):
                v = lus[k]
                k += 1
                pt = 1 if b > 3 else 0
                ctx = gauche[B6TO4[b]] + dessus[idx_d[b]]
                m1, m2 = dccv[pt], dcct[pt][ctx]
                ct, idx = 1, 0
                while True:
                    force = idx > 1 and ct == 0
                    if v[idx] != 0:
                        if not force:
                            w.bit(1, m2[0])
                        ct = magnitude_booleen(w, v[idx], m1, m2)
                        idx += 1
                    else:
                        assert not force
                        w.bit(0, m2[0])
                        ct = 0
                        if idx == 0:
                            idx = 1
                        else:
                            suivant = next((i for i in range(idx, 64) if v[i]), None)
                            if suivant is None:
                                w.bit(0, m2[1])
                                break
                            w.bit(1, m2[1])
                            plage = suivant - idx
                            m3 = plages[idx >= 6]
                            if plage <= 8:
                                w.arbre(ARBRE_PLAGES, m3, plage)
                            else:
                                w.arbre(ARBRE_PLAGES, m3, 0)
                                for i in range(6):
                                    w.bit((plage - 9) >> i & 1, m3[i + 8])
                            idx = suivant
                    if idx >= 64:
                        break
                    m1 = m2 = ract[pt][ct][GROUPES[idx]]
                nn = v[0] != 0
                gauche[B6TO4[b]] = nn
                dessus[idx_d[b]] = nn
            for b in range(4):
                idx_d[b] += 2
            idx_d[4] += 1
            idx_d[5] += 1


def jeton(a):
    """Symbole de Huffman (1 à 10) d'une magnitude, et ses bits de complément."""
    if a <= 4:
        return a, 0
    s = max(c for c in range(5, 11) if BIAIS[c] <= a)
    return s, (s - 4 if s <= 9 else 11)


def coder_huffman(bits, lus, hdc, hpl, hac, eobdc=False):
    pts = [1 if (k % 6) > 3 else 0 for k in range(len(lus))]

    def suivants(k, test):
        n = 0
        if eobdc:
            return 0  # pas de plages : les blocs vides finissent dès le terme continu
        for j in range(k + 1, len(lus)):
            if pts[j] != pts[k]:
                continue
            if not test(lus[j]) or n == 73:
                break
            n += 1
        return n
    nuls = [[0, 0], [0, 0]]
    for k, v in enumerate(lus):
        pt = pts[k]
        ct = 0
        if nuls[0][pt]:
            nuls[0][pt] -= 1
            assert v[0] == 0
        elif eobdc and not any(v):
            # Bloc vide : fin de bloc dès le terme continu, sans plage.
            bits.code(hdc[pt][11])
            continue
        elif v[0] == 0:
            bits.code(hdc[pt][0])
            n = suivants(k, lambda x: x[0] == 0)
            bits.nuls(n)
            nuls[0][pt] = n
        else:
            s, nb = jeton(abs(v[0]))
            bits.code(hdc[pt][s])
            if nb:
                bits.ecrire(abs(v[0]) - BIAIS[s], nb)
            bits.ecrire(v[0] < 0, 1)
            ct = 1 + (abs(v[0]) > 1)
        if nuls[1][pt]:
            nuls[1][pt] -= 1
            assert not any(v[1:])
            continue
        idx = 1
        while idx < 64:
            h = hac[pt][ct][min(GROUPES[idx], 3)]
            suivant = next((i for i in range(idx, 64) if v[i]), None)
            if suivant is None:
                bits.code(h[11])
                if idx == 1:
                    n = suivants(k, lambda x: not any(x[1:]))
                    bits.nuls(n)
                    nuls[1][pt] = n
                break
            if suivant > idx:
                plage = suivant - idx
                bits.code(h[0])
                bits.code(hpl[idx >= 6][min(plage - 1, 8)])
                if plage >= 9:
                    bits.ecrire(plage - 9, 6)
                idx = suivant
                ct = 0
                continue
            a = abs(v[idx])
            s, nb = jeton(a)
            bits.code(h[s])
            if nb:
                bits.ecrire(a - BIAIS[s], nb)
            bits.ecrire(v[idx] < 0, 1)
            ct = 1 + (a > 1)
            idx += 1


def non_cle(etat, colonnes, lignes):
    """Image non clé : macroblocs « sans vecteur » sans coefficient."""
    w = Ecrivain()
    w.bit(0)  # image de référence dorée
    if etat.filtre:
        w.bit(0)  # filtre de déblocage
        if etat.version > 7:
            w.bit(0)
    w.bit(0)  # pas de Huffman
    for _ in range(3):
        w.bit(0, 174)
        w.bit(0, 254)
    for c in range(2):
        w.bit(0, SIG_DCT_PCT[c][0])
        w.bit(0, SIG_DCT_PCT[c][1])
    for c in range(2):
        for n in range(7):
            w.bit(0, PDV_PCT[c][n])
    for c in range(2):
        for n in range(8):
            w.bit(0, FDV_PCT[c][n])
    for pt in range(2):
        for n in range(11):
            w.bit(0, DCCV_PCT[pt][n])
    w.bit(0)
    for cg in range(2):
        for n in range(14):
            w.bit(0, PLAGES_PCT[cg][n])
    for ct in range(3):
        for pt in range(2):
            for cg in range(6):
                for n in range(11):
                    w.bit(0, RACT_PCT[ct][pt][cg][n])
    dcct0 = [max(1, min(255, ((etat.dccv[pt][0] * DCCV_LC[0][0][0] + 128) >> 8) + DCCV_LC[0][0][1])) for pt in range(2)]
    for _ in range(colonnes * lignes):
        w.bit(1, MEME_TYPE)
        for b in range(6):
            pt = 1 if b > 3 else 0
            w.bit(0, dcct0[pt])
            w.bit(0, etat.ract[pt][0][0][0])
            w.bit(0, etat.ract[pt][0][0][1])
    tete = bytes([0x80 | (etat.quant << 1)])
    if etat.filtre == 0:
        tete += struct.pack(">H", 2)
    return tete + w.fin()


# --- Conteneurs ---------------------------------------------------------------

def flv(paquets, code, ajustement):
    o = bytearray(b"FLV\x01\x01" + struct.pack(">I", 9) + b"\0\0\0\0")
    for k, (p, est_cle) in enumerate(paquets):
        donnees = bytes([((1 if est_cle else 2) << 4) | code, ajustement]) + p
        t = 100 * k
        o += bytes([9]) + struct.pack(">I", len(donnees))[1:] + struct.pack(">I", t)[1:] + bytes([t >> 24]) + b"\0\0\0"
        o += donnees + struct.pack(">I", 11 + len(donnees))
    return bytes(o)


def bloc(code, contenu):
    return code + struct.pack("<I", len(contenu)) + contenu + b"\0" * (len(contenu) & 1)


def liste(genre, contenu):
    return bloc(b"LIST", genre + contenu)


def avi(paquets, fourcc, l, h):
    n = len(paquets)
    plus = max(len(p) for p, _ in paquets)
    avih = struct.pack("<10I4I", 100000, 0, 0, 0x10, n, 0, 1, plus, l, h, 0, 0, 0, 0)
    strh = b"vids" + fourcc + struct.pack("<IHHIIIIIIii4h", 0, 0, 0, 0, 1, 10, 0, n, plus, -1, 0, 0, 0, l, h)
    strf = struct.pack("<IiiHH4sIiiII", 40, l, h, 1, 24, fourcc, l * h * 3, 0, 0, 0, 0)
    hdrl = liste(b"hdrl", bloc(b"avih", avih) + liste(b"strl", bloc(b"strh", strh) + bloc(b"strf", strf)))
    movi, idx = b"", b""
    for p, est_cle in paquets:
        idx += b"00dc" + struct.pack("<III", 0x10 if est_cle else 0, 4 + len(movi), len(p))
        movi += bloc(b"00dc", p)
    corps = b"AVI " + hdrl + liste(b"movi", movi) + bloc(b"idx1", idx)
    return b"RIFF" + struct.pack("<I", len(corps)) + corps


def main():
    args = sys.argv[1:]
    sortie = args.pop(0)
    colonnes, lignes = 6, 4
    code, ajustement, dimensions = "VP6F", 0, None
    while args and args[0].startswith("--"):
        nom, val = args.pop(0), args.pop(0)
        if nom == "--taille":
            colonnes, lignes = map(int, val.split("x"))
        elif nom == "--code":
            code = val
        elif nom == "--ajustement":
            ajustement = int(val, 16)
        elif nom == "--dimensions":
            dimensions = tuple(map(int, val.split("x")))
    alpha = code == "VP6A"
    inverse = code in ("VP60", "VP61", "VP62")
    paquets, etats = [], None
    for rang, texte in enumerate(args):
        if texte == "p":
            p = non_cle(etats[0], colonnes, lignes)
            if alpha:
                pa = non_cle(etats[1], colonnes, lignes)
                p = struct.pack(">I", len(p))[1:] + p + pa
            paquets.append((p, False))
            continue
        p, e = cle(options(texte), colonnes, lignes, rang, 0, inverse)
        etats = [e]
        if alpha:
            pa, ea = cle(options(texte, "a"), colonnes, lignes, rang, 1, False)
            etats.append(ea)
            p = struct.pack(">I", len(p))[1:] + p + pa
        paquets.append((p, True))
    if sortie.endswith(".flv"):
        d = flv(paquets, 5 if alpha else 4, ajustement)
    else:
        l, h = dimensions or (colonnes * 16, lignes * 16)
        d = avi(paquets, code.encode(), l, h)
    open(sortie, "wb").write(d)


main()

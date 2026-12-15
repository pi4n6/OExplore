#!/usr/bin/env python3
"""Images intra VC-1 (WMV3 et VC-1 avancé), pour les vidéos d'essai de la
crate images-cles : aucun encodeur libre n'écrit de VC-1, et ffmpeg n'en lit
qu'avec son décodeur. Ce script code des images YUV 4:2:0 (fichier brut,
ffmpeg -f rawvideo) en images intra VC-1, en suivant la syntaxe telle que
ffmpeg la lit (vc1.c, vc1_block.c) : en-têtes de séquence, point d'entrée,
en-têtes d'image et de trames, plans de bits (sept modes), motif des blocs
prédit, prédiction du terme continu et des coefficients (avec la remise à
l'échelle des quantificateurs du profil avancé), quantification par
macrobloc, trois échappements, tranches, images entrelacées par image ou
par trames. Le codeur tient l'état de prédiction du décodeur pour que
l'image ressemble à la source ; mais c'est le ffmpeg ordinaire, qui relit
le résultat (attendu.py), qui seul fait foi.

  vc1_essais.py source.yuv LxH sortie.rcv|sortie.vc1 séquence -- image…

Profils simple et principal : fichier RCV (vc1test), que ffmpeg remet en
ASF, AVI ou Matroska ; profil avancé : flux élémentaire à codes de départ.

Séquence (`nom=valeur` séparés par des virgules) :
  profil=simple|principal|avance
  filtre=0|1 recouvrement=0|1 rapide=0|1 (WMV3 : transformée de VC-1, sinon
  « simple ») plage=0|1 (RANGERED) qmode=0..3 dquant=0..2 bimages=0..7
  interp=0|1 mvetendu=0|1 dmvetendu=0|1 entrelace=0|1 postproc=0|1
  diffusion=0|1 tfcntr=0|1 refdist=0|1 affichage=0|1 (taille, proportions,
  couleurs) hrd=n (seaux) taillecodee=0|1 plages=0|1 (RANGE_MAPY et UV,
  ignorés par ffmpeg) repetition=0|1 (séquence et point d'entrée devant
  chaque image clé)

Image (une par variante ; source : images du fichier, reprises en boucle) :
  q=1..31 (PQINDEX) demi=0|1 uniforme=0|1 (mode explicite) ac=0..2/0..2
  dc=0|1 pred=hasard:k|0|1 (prédiction AC par macrobloc) plan=raw|norm2|
  diff2|norm6|diff6|rangees|colonnes[,inv] (mode des plans de bits)
  cond=0|1|2 (recouvrement conditionnel ; 2 : par macrobloc, au hasard)
  mq=0|bord:k|deux:k|quatre|tous|biniveau (quantification par macrobloc ;
  altpq=n ; zero=1 : MQUANT d'échappement parfois nul, que le décodeur
  remplace par 1) plagefr=0|1 (RANGEREDFRM) type=I|BI
  structure=progressif|image|trames|trames-ip (entrelacé : transformée par
  trame au hasard, deux trames intra, ou une trame intra et une prédite)
  tranches=n en-tetes=0|1 (en-tête d'image répété dans les tranches)
  echap=k (part des coefficients codés en échappement 1, 2 ou 3, en %)
  source=k (image de la source)
"""
import random
import re
import sys
from pathlib import Path

import numpy as np

ICI = Path(__file__).resolve().parent
T_VC1 = (ICI / "../../../src/tables_vc1.rs").read_text()
T_MS = (ICI / "../../../src/tables_msmpeg4.rs").read_text()


def table(src, nom):
    m = re.search(rf"pub const {nom}: [^=]*= (\[.*?\]);\n", src, re.S)
    return eval(m.group(1).replace("\n", " "))


PQUANT = table(T_VC1, "PQUANT")
ECHELLE_DC = table(T_VC1, "ECHELLE_DC")
DQSCALE = table(T_VC1, "DQSCALE")
ZZI0 = table(T_VC1, "ZZ_ENTRELACE")
PROPORTIONS = table(T_VC1, "PROPORTIONS")
IMODE = table(T_VC1, "IMODE")
NORM2 = table(T_VC1, "NORM2")
NORM6 = table(T_VC1, "NORM6")
MB_INTRA = table(T_MS, "MB_INTRA")
DC_LUM = table(T_MS, "DC_LUM")
DC_CHROM = table(T_MS, "DC_CHROM")
WMV1 = table(T_MS, "BALAYAGES_WMV1")


def liste(texte):
    return eval("[" + texte + "]")


AC = []
for bloc in re.findall(r"TableAc \{(.*?)\n    \}", T_VC1, re.S):
    champ = lambda n: re.search(rf"{n}: &\[(.*?)\],", bloc, re.S).group(1)
    AC.append({
        "codes": liste(champ("codes")),
        "rl": liste(champ("rl")),
        "dernier": int(re.search(r"dernier: (\d+)", bloc).group(1)),
        "dl": liste(champ("delta_niveau")),
        "dld": liste(champ("delta_niveau_dernier")),
        "dr": liste(champ("delta_parcours")),
        "drd": liste(champ("delta_parcours_dernier")),
    })
assert len(AC) == 8
for a in AC:
    a["index"] = {}
    for i, (r, l) in enumerate(a["rl"]):
        a["index"][(r, l, i >= a["dernier"])] = i


def transpose(x):
    return (x >> 3) | ((x & 7) << 3)


DCPRED = [-1, 1024, 512, 341, 256, 205, 171, 146, 128, 114, 102, 93, 85, 79, 73, 68, 64, 60, 57, 54, 51, 49, 47, 45, 43, 41, 39, 38, 37, 35, 34, 33]

# Transformées : VC-1 (coefficients rangés transposés) et « simple » de
# ffmpeg (ordre naturel, transformée de MPEG).
D = np.zeros((8, 8))
for k in range(8):
    s = np.zeros(8)
    s[k] = 1
    t1, t2 = 12 * (s[0] + s[4]), 12 * (s[0] - s[4])
    t3, t4 = 16 * s[2] + 6 * s[6], 6 * s[2] - 16 * s[6]
    t5, t6, t7, t8 = t1 + t3, t2 + t4, t2 - t4, t1 - t3
    u1 = 16 * s[1] + 15 * s[3] + 9 * s[5] + 4 * s[7]
    u2 = 15 * s[1] - 4 * s[3] - 16 * s[5] - 9 * s[7]
    u3 = 9 * s[1] - 16 * s[3] + 4 * s[5] + 15 * s[7]
    u4 = 4 * s[1] - 9 * s[3] + 15 * s[5] - 16 * s[7]
    D[:, k] = [t5 + u1, t6 + u2, t7 + u3, t8 + u4, t8 - u4, t7 - u3, t6 - u2, t5 - u1]
DI = np.linalg.inv(D)
B = np.array([[(np.sqrt(0.5) if u == 0 else 1.0) / 2 * np.cos((2 * x + 1) * u * np.pi / 16) for x in range(8)] for u in range(8)])


def avant_vc1(x):
    """Coefficients (rangés transposés, à plat) dont la transformée de VC-1 redonne x."""
    c = (1024 * DI @ x @ DI.T).T
    return c.reshape(64)


def avant_simple(x):
    return (B @ x @ B.T).reshape(64)


class Ecrivain:
    def __init__(self):
        self.b = []

    def bits(self, v, n):
        for k in range(n - 1, -1, -1):
            self.b.append((v >> k) & 1)

    def code(self, c):
        self.bits(c[0], c[1])

    def octets(self):
        b = self.b + [0] * (-len(self.b) % 8)
        return bytes(int("".join(map(str, b[k:k + 8])), 2) for k in range(0, len(b), 8))


def echapper(d):
    """Octets d'émulation des unités du profil avancé (00 00 0x → 00 00 03 0x)."""
    o = bytearray()
    zeros = 0
    for b in d:
        if zeros >= 2 and b <= 3:
            o.append(3)
            zeros = 0
        o.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(o)


def unite(code, corps):
    return b"\0\0\1" + bytes([code]) + echapper(corps)


def unaire(w, n, arret, maxi):
    """get_unary(gb, arret, maxi) : n bits différents d'`arret`, puis `arret` s'il en reste."""
    for _ in range(n):
        w.bits(1 - arret, 1)
    if n < maxi:
        w.bits(arret, 1)


def code012(w, v):
    if v == 0:
        w.bits(0, 1)
    else:
        w.bits(1, 1)
        w.bits(v - 1, 1)


# ------------------------------------------------------------ plans de bits


def ecrire_plan(w, valeurs, largeur, hauteur, mode, inv):
    """Plan de bits (valeurs[y][x]) ; rend vrai si le mode est « raw »."""
    noms = ["raw", "norm2", "diff2", "norm6", "diff6", "rangees", "colonnes"]
    imode = noms.index(mode)
    w.bits(inv, 1)
    w.code(IMODE[imode])
    if imode == 0:
        return True
    v = [list(r) for r in valeurs]
    if imode in (2, 4):
        # Données telles que l'opérateur différentiel redonne les valeurs.
        d = [[0] * largeur for _ in range(hauteur)]
        for y in range(hauteur):
            for x in range(largeur):
                if y == 0 and x == 0:
                    d[0][0] = v[0][0] ^ inv
                elif y == 0:
                    d[0][x] = v[0][x] ^ v[0][x - 1]
                elif x == 0:
                    d[y][0] = v[y][0] ^ v[y - 1][0]
                elif v[y][x - 1] != v[y - 1][x]:
                    d[y][x] = v[y][x] ^ inv
                else:
                    d[y][x] = v[y][x] ^ v[y][x - 1]
        v = d
    elif inv:
        v = [[1 - x for x in r] for r in v]
    if imode in (1, 2):
        plat = [v[y][x] for y in range(hauteur) for x in range(largeur)]
        k = 0
        if len(plat) & 1:
            w.bits(plat[0], 1)
            k = 1
        while k < len(plat):
            w.code(NORM2[plat[k] | (plat[k + 1] << 1)])
            k += 2
    elif imode in (3, 4):
        if hauteur % 3 == 0 and largeur % 3 != 0:
            for y in range(0, hauteur, 3):
                for x in range(largeur & 1, largeur, 2):
                    c = sum(v[y + (k >> 1)][x + (k & 1)] << k for k in range(6))
                    w.code(NORM6[c])
            if largeur & 1:
                colonnes(w, v, 0, 1, 0, hauteur)
        else:
            for y in range(hauteur & 1, hauteur, 2):
                for x in range(largeur % 3, largeur, 3):
                    c = sum(v[y + k // 3][x + k % 3] << k for k in range(6))
                    w.code(NORM6[c])
            x0 = largeur % 3
            if x0:
                colonnes(w, v, 0, x0, 0, hauteur)
            if hauteur & 1:
                rangees(w, v, x0, largeur, 0, 1)
    elif imode == 5:
        rangees(w, v, 0, largeur, 0, hauteur)
    elif imode == 6:
        colonnes(w, v, 0, largeur, 0, hauteur)
    return False


def rangees(w, v, x0, x1, y0, y1):
    for y in range(y0, y1):
        r = v[y][x0:x1]
        if any(r):
            w.bits(1, 1)
            for b in r:
                w.bits(b, 1)
        else:
            w.bits(0, 1)


def colonnes(w, v, x0, x1, y0, y1):
    for x in range(x0, x1):
        c = [v[y][x] for y in range(y0, y1)]
        if any(c):
            w.bits(1, 1)
            for b in c:
                w.bits(b, 1)
        else:
            w.bits(0, 1)


# ------------------------------------------------------------ codeur


class Sequence:
    def __init__(self, o):
        self.profil = {"simple": 0, "principal": 1, "avance": 3}[o.get("profil", "principal")]
        g = lambda k, d=0: int(o.get(k, d))
        self.filtre = g("filtre", 1 if self.profil else 0)
        self.recouvrement = g("recouvrement")
        self.rapide = g("rapide", 1)
        self.plage = g("plage")
        self.qmode = g("qmode")
        self.dquant = g("dquant")
        self.bimages = g("bimages")
        self.interp = g("interp")
        self.mvetendu = g("mvetendu")
        self.dmvetendu = g("dmvetendu")
        self.entrelace = g("entrelace")
        self.postproc = g("postproc")
        self.diffusion = g("diffusion")
        self.tfcntr = g("tfcntr")
        self.refdist = g("refdist")
        self.affichage = g("affichage")
        self.hrd = g("hrd")
        self.taillecodee = g("taillecodee")
        self.plages = g("plages")
        self.repetition = g("repetition")
        if self.profil == 3:
            self.bimages = 7

    def struct_c(self):
        w = Ecrivain()
        w.bits(self.profil, 2)
        w.bits(0, 1)  # res_y411
        w.bits(0, 1)  # res_sprite
        w.bits(5, 3)
        w.bits(10, 5)
        w.bits(self.filtre, 1)
        w.bits(0, 1)  # res_x8
        w.bits(0, 1)  # multires
        w.bits(self.rapide, 1)
        w.bits(1, 1)  # fastuvmc
        w.bits(self.mvetendu, 1)
        w.bits(self.dquant, 2)
        w.bits(0, 1)  # vstransform
        w.bits(0, 1)  # res_transtab
        w.bits(self.recouvrement, 1)
        w.bits(0, 1)  # resync
        w.bits(self.plage, 1)
        w.bits(self.bimages, 3)
        w.bits(self.qmode, 2)
        w.bits(self.interp, 1)
        w.bits(1, 1)  # res_rtm_flag
        return w.octets()

    def entete_sequence(self, l, h):
        w = Ecrivain()
        w.bits(3, 2)
        w.bits(2, 3)  # level
        w.bits(1, 2)  # 4:2:0
        w.bits(5, 3)
        w.bits(10, 5)
        w.bits(self.postproc, 1)
        w.bits((l >> 1) - 1, 12)
        w.bits((h >> 1) - 1, 12)
        w.bits(self.diffusion, 1)
        w.bits(self.entrelace, 1)
        w.bits(self.tfcntr, 1)
        w.bits(self.interp, 1)
        w.bits(1, 1)  # réservé
        w.bits(0, 1)  # psf
        w.bits(self.affichage, 1)
        if self.affichage:
            w.bits(l - 1, 14)
            w.bits(h - 1, 14)
            w.bits(1, 1)
            w.bits(15, 4)
            w.bits(15, 8)  # 16:11
            w.bits(10, 8)
            w.bits(1, 1)  # cadence
            w.bits(0, 1)
            w.bits(2, 8)
            w.bits(1, 4)
            w.bits(1, 1)  # couleurs
            w.bits(1, 8)
            w.bits(1, 8)
            w.bits(1, 8)  # BT.709
        w.bits(self.hrd > 0, 1)
        if self.hrd:
            w.bits(self.hrd, 5)
            w.bits(3, 4)
            w.bits(4, 4)
            for k in range(self.hrd):
                w.bits(1000 + k, 16)
                w.bits(2000 + k, 16)
        w.bits(1, 1)  # bit d'arrêt
        return w.octets()

    def point_d_entree(self, l, h):
        w = Ecrivain()
        w.bits(0, 1)
        w.bits(1, 1)
        w.bits(0, 1)  # panscan
        w.bits(self.refdist, 1)
        w.bits(self.filtre, 1)
        w.bits(1, 1)  # fastuvmc
        w.bits(self.mvetendu, 1)
        w.bits(self.dquant, 2)
        w.bits(0, 1)  # vstransform
        w.bits(self.recouvrement, 1)
        w.bits(self.qmode, 2)
        for k in range(self.hrd):
            w.bits(200 + k, 8)
        w.bits(self.taillecodee, 1)
        if self.taillecodee:
            w.bits((l >> 1) - 1, 12)
            w.bits((h >> 1) - 1, 12)
        if self.mvetendu:
            w.bits(self.dmvetendu, 1)
        w.bits(self.plages, 1)
        if self.plages:
            w.bits(5, 3)
        w.bits(self.plages, 1)
        if self.plages:
            w.bits(2, 3)
        w.bits(1, 1)
        return w.octets()


class Etat:
    """État de prédiction du décodeur pour une image ou une trame."""

    def __init__(self):
        self.dc = {}
        self.ac = {}
        self.cb = {}
        self.q = {}


class Codeur:
    def __init__(self, seq, o, n, rnd):
        self.seq, self.o, self.n, self.rnd = seq, o, n, rnd
        g = lambda k, d=0: o.get(k, d)
        self.pqindex = int(g("q", 6))
        self.qmode = seq.qmode
        self.pq = PQUANT[0 if self.qmode == 0 else 1][self.pqindex]
        self.halfpq = int(g("demi", 0)) if self.pqindex < 9 else 0
        if self.qmode == 0:
            self.pquantizer = self.pqindex < 9
        elif self.qmode == 2:
            self.pquantizer = False
        elif self.qmode == 1:
            self.pquantizer = bool(int(g("uniforme", 1)))
        else:
            self.pquantizer = True
        ac = g("ac", "0/0").split("/")
        self.c_ac, self.y_ac = int(ac[1]), int(ac[0])
        self.dc_table = int(g("dc", 0))
        self.cs = (6 if self.pqindex <= 8 else 2) if self.y_ac == 0 else (0 if self.y_ac == 1 else 4)
        self.cs2 = (7 if self.pqindex <= 8 else 3) if self.c_ac == 0 else (1 if self.c_ac == 1 else 5)
        p = g("plan", "raw").split("+")
        self.plan_mode, self.plan_inv = p[0], int("inv" in p)
        self.cond = int(g("cond", 0))
        self.mq = g("mq", "0")
        self.altpq = int(g("altpq", min(31, self.pq + 3)))
        self.mq_zero = int(g("zero", 0))
        self.plagefr = int(g("plagefr", 0)) and seq.plage
        self.echap = int(g("echap", 0))
        pred = g("pred", "hasard:1")
        self.pred = pred

    # -- quantification par macrobloc

    def mquant(self, mb_x, mb_y, mbw, mbh, w):
        """Quantificateur du macrobloc (signé comme dans ffmpeg) ; écrit ses bits."""
        q = self.pq
        if not self.dquantfrm:
            return q
        edges = 0
        if self.dqprofile == 3:
            if self.dqbilevel:
                b = self.rnd.random() < 0.4
                w.bits(b, 1)
                q = -self.altpq if b else self.pq
            else:
                d = self.rnd.randrange(8)
                w.bits(d, 3)
                if d == 7:
                    a = self.rnd.randint(0, 31) if self.mq_zero else self.rnd.randint(1, 31)
                    w.bits(a, 5)
                    q = -a
                else:
                    q = -self.pq - d
        if self.dqprofile == 2:
            edges = 1 << self.dqsbedge
        elif self.dqprofile == 1:
            edges = (3 << self.dqsbedge) % 15
        elif self.dqprofile == 0:
            edges = 15
        if (edges & 1 and mb_x == 0) or (edges & 2 and mb_y == 0) or (edges & 4 and mb_x == mbw - 1) or (edges & 8 and mb_y == mbh - 1):
            q = -self.altpq
        if q == 0 or q > 31 or q < -31:
            q = 1
        return q

    # -- coefficients

    def coeffs(self, w, cs, coeffs_scan):
        """Parcours/niveaux d'un bloc (positions 1 à 63 dans l'ordre du balayage)."""
        a = AC[cs]
        nz = [(i, v) for i, v in enumerate(coeffs_scan) if v]
        prec = 0
        for k, (i, v) in enumerate(nz):
            run, level, last = i - prec, abs(v), k == len(nz) - 1
            prec = i + 1
            sign = int(v < 0)
            idx = a["index"].get((run, level, last))
            mode = None
            if self.echap and self.rnd.randrange(100) < self.echap:
                mode = self.rnd.randrange(3)
            if idx is not None and mode is None:
                w.code(a["codes"][idx])
                w.bits(sign, 1)
                continue
            esc = a["codes"][-1]
            # Échappement 1 : niveau diminué de l'écart du parcours.
            dl = (a["dld"] if last else a["dl"])
            if mode in (None, 0) and run < len(dl) and level - dl[run] >= 1 and (run, level - dl[run], last) in a["index"]:
                w.code(esc)
                w.bits(1, 1)
                w.code(a["codes"][a["index"][(run, level - dl[run], last)]])
                w.bits(sign, 1)
                continue
            dr = (a["drd"] if last else a["dr"])
            if mode in (None, 0, 1) and level < len(dr) and level >= 1 and run - dr[level] - 1 >= 0 and (run - dr[level] - 1, level, last) in a["index"]:
                w.code(esc)
                w.bits(0, 1)
                w.bits(1, 1)
                w.code(a["codes"][a["index"][(run - dr[level] - 1, level, last)]])
                w.bits(sign, 1)
                continue
            # Échappement 3 : longueurs fixées au premier de la tranche.
            w.code(esc)
            w.bits(0, 2)
            w.bits(int(last), 1)
            if self.esc3 is None:
                lvl = max(8, self.max_niveau.bit_length())
                if self.pq < 8 or self.dquantfrm:
                    if lvl <= 7:
                        w.bits(lvl, 3)
                    else:
                        w.bits(0, 3)
                        w.bits(lvl - 8, 2)
                else:
                    lvl = 8
                    unaire(w, lvl - 2, 1, 6)
                self.esc3 = (lvl, 6)
                w.bits(3, 2)
            lvl, rl = self.esc3
            w.bits(run, rl)
            w.bits(sign, 1)
            w.bits(min(level, (1 << lvl) - 1), lvl)


def coder(args):
    src, dims, sortie = args[0], args[1], args[2]
    k = args.index("--")
    seq_o = dict(x.split("=", 1) for x in ",".join(args[3:k]).split(",") if x)
    variantes = [dict(x.split("=", 1) for x in v.split(",") if "=" in x) if v != "-" else {} for v in args[k + 1:]]
    l, h = map(int, dims.split("x"))
    brut = Path(src).read_bytes()
    taille = l * h + 2 * ((l + 1) // 2) * ((h + 1) // 2)
    images = [brut[i:i + taille] for i in range(0, len(brut) - taille + 1, taille)]
    seq = Sequence(seq_o)
    paquets = []
    for n, o in enumerate(variantes):
        rnd = random.Random(1000 + n)
        y_c = images[int(o.get("source", n)) % len(images)]
        paquets.append(coder_image(seq, o, n, rnd, y_c, l, h))
    if seq.profil == 3:
        tete = unite(0x0F, seq.entete_sequence(l, h)) + unite(0x0E, seq.point_d_entree(l, h))
        out = b""
        for n, p in enumerate(paquets):
            if n == 0 or seq.repetition:
                out += tete
            out += p
        Path(sortie).write_bytes(out)
    else:
        sc = seq.struct_c()
        out = len(paquets).to_bytes(3, "little") + b"\xC5" + (4).to_bytes(4, "little") + sc
        out += h.to_bytes(4, "little") + l.to_bytes(4, "little") + (0xC).to_bytes(4, "little") + bytes(8) + (25).to_bytes(4, "little")
        for n, p in enumerate(paquets):
            out += len(p).to_bytes(3, "little") + bytes([0x80]) + (n * 40).to_bytes(4, "little") + p
        Path(sortie).write_bytes(out)


def plans_source(y_c, l, h):
    lc, hc = (l + 1) // 2, (h + 1) // 2
    y = np.frombuffer(y_c[:l * h], np.uint8).reshape(h, l).astype(float)
    u = np.frombuffer(y_c[l * h:l * h + lc * hc], np.uint8).reshape(hc, lc).astype(float)
    v = np.frombuffer(y_c[l * h + lc * hc:], np.uint8).reshape(hc, lc).astype(float)
    mbw, mbh = (l + 15) // 16, (h + 15) // 16
    mbh2 = mbh + (mbh & 1)

    def etendre(p, ww, hh):
        o = np.zeros((hh, ww))
        o[:p.shape[0], :p.shape[1]] = p
        o[p.shape[0]:, :p.shape[1]] = p[-1:, :]
        o[:, p.shape[1]:] = o[:, p.shape[1] - 1:p.shape[1]]
        return o
    return etendre(y, mbw * 16, mbh2 * 16), etendre(u, mbw * 8, mbh2 * 8), etendre(v, mbw * 8, mbh2 * 8)


def coder_image(seq, o, n, rnd, y_c, l, h):
    c = Codeur(seq, o, n, rnd)
    Y, U, V = plans_source(y_c, l, h)
    structure = o.get("structure", "progressif")
    avance = seq.profil == 3
    ty = o.get("type", "I")
    mbw = (l + 15) // 16
    w = Ecrivain()
    if not avance:
        if seq.interp:
            w.bits(0, 1)
        w.bits(n & 3, 2)
        if seq.plage:
            w.bits(c.plagefr, 1)
        w.bits(0, 1)  # pas P
        if seq.bimages:
            if ty == "BI":
                w.bits(0, 1)
                w.bits(7, 3)
                w.bits(15, 4)
            else:
                w.bits(1, 1)
        w.bits(rnd.randrange(128), 7)
        entete_quant(w, c, seq)
        if seq.mvetendu:
            unaire(w, rnd.randrange(4), 0, 3)
        c.dquantfrm = False
        code012(w, c.c_ac)
        code012(w, c.y_ac)
        w.bits(c.dc_table, 1)
        coder_trame(w, c, seq, Y, U, V, mbw, (h + 15) // 16, 0, False, [0], o)
        return w.octets()
    # Profil avancé.
    fcm = {"progressif": 0, "image": 1, "trames": 2, "trames-ip": 2}[structure]
    if fcm and not seq.entrelace:
        raise SystemExit("structure entrelacée sans séquence entrelacée")
    tranches = int(o.get("tranches", 1))
    if fcm == 2:
        mbh = ((h + 15) // 16 + 1) & ~1
        rangs = mbh // 2
        if seq.entrelace:
            code012(w, 2)
        w.bits(1 if structure == "trames-ip" else 0, 3)  # FPTYPE : I/I, I/P
        tff = 1
        entete_commun_debut(w, seq, rnd, c, trames=True)
        entete_avance_quant(w, c, seq, fcm, mbw, rangs, rnd)
        debuts = [k * rangs // tranches for k in range(tranches)]
        haut = Y[0::2], U[0::2], V[0::2]
        bas = Y[1::2], U[1::2], V[1::2]
        corps = coder_trame(w, c, seq, *haut, mbw, rangs, fcm, True, debuts, o, ecrivain_tranches=True)
        sortie = unite(0x0D, corps[0])
        for (adresse, d) in corps[1:]:
            sortie += unite(0x0B, d)
        # Seconde trame.
        w2 = Ecrivain()
        if structure == "trames":
            c2 = Codeur(seq, dict(o, pred=o.get("pred2", "hasard:9")), n, random.Random(rnd.random()))
            entete_avance_quant(w2, c2, seq, fcm, mbw, rangs, rnd)
            corps2 = coder_trame(w2, c2, seq, *bas, mbw, rangs, fcm, True, debuts, o, ecrivain_tranches=True, decalage_adresse=rangs)
            sortie += unite(0x0C, corps2[0])
            for (adresse, d) in corps2[1:]:
                sortie += unite(0x0B, d)
        else:
            # Trame prédite : en-tête valide, macroblocs quelconques (ffmpeg
            # n'en touche que les lignes de la seconde trame).
            w2.bits(c.pqindex, 5)
            if c.pqindex < 9:
                w2.bits(0, 1)
            if seq.qmode == 1:
                w2.bits(1, 1)
            if seq.postproc:
                w2.bits(0, 2)
            w2.bits(1, 1)  # numref
            if seq.mvetendu:
                unaire(w2, 0, 0, 3)
            if seq.dmvetendu and seq.mvetendu:
                unaire(w2, 0, 0, 3)
            w2.bits(1, 1)  # mvmode
            w2.bits(0, 3)
            w2.bits(0, 3)
            w2.bits(0, 3)
            if seq.dquant:
                if seq.dquant != 2:
                    w2.bits(0, 1)
                else:
                    w2.bits(0, 3)
            w2.bits(0, 2)
            w2.bits(0, 1)
            w2.bits(0, 64)
            sortie += unite(0x0C, w2.octets())
        return sortie
    mbh = (h + 15) // 16
    if seq.entrelace:
        code012(w, fcm)
    unaire(w, 3 if ty == "BI" else 2, 0, 4)
    entete_commun_debut(w, seq, rnd, c, trames=False)
    entete_avance_quant(w, c, seq, fcm, mbw, mbh, rnd)
    debuts = [k * mbh // tranches for k in range(tranches)]
    corps = coder_trame(w, c, seq, Y, U, V, mbw, mbh, fcm, False, debuts, o, ecrivain_tranches=True)
    sortie = unite(0x0D, corps[0])
    for (adresse, d) in corps[1:]:
        sortie += unite(0x0B, d)
    return sortie


def entete_quant(w, c, seq):
    w.bits(c.pqindex, 5)
    if c.pqindex < 9:
        w.bits(c.halfpq, 1)
    if seq.qmode == 1:
        w.bits(int(c.pquantizer), 1)


def entete_commun_debut(w, seq, rnd, c, trames):
    if seq.tfcntr:
        w.bits(rnd.randrange(256), 8)
    if seq.diffusion:
        if not seq.entrelace:
            w.bits(rnd.randrange(4), 2)
        else:
            w.bits(1, 1)  # tff
            w.bits(0, 1)
    w.bits(0, 1)  # rnd
    if seq.entrelace:
        w.bits(1, 1)  # uvsamp
    if trames:
        if seq.refdist:
            w.bits(1, 2)
    elif seq.interp:
        w.bits(0, 1)


def entete_avance_quant(w, c, seq, fcm, mbw, mbh, rnd):
    """PQINDEX… jusqu'à VOPDQUANT ; prépare les plans de bits."""
    entete_quant(w, c, seq)
    if seq.postproc:
        w.bits(rnd.randrange(4), 2)
    c.fieldtx = [[rnd.random() < 0.5 for _ in range(mbw)] for _ in range(mbh)] if fcm == 1 else None
    if fcm == 1:
        c.fieldtx_brut = ecrire_plan(w, c.fieldtx, mbw, mbh, c.plan_mode, c.plan_inv)
    p = c.pred
    if p.startswith("hasard"):
        r = random.Random(int(p.split(":")[1]))
        c.acpred = [[int(r.random() < 0.5) for _ in range(mbw)] for _ in range(mbh)]
    else:
        c.acpred = [[int(p)] * mbw for _ in range(mbh)]
    c.acpred_brut = ecrire_plan(w, c.acpred, mbw, mbh, c.plan_mode, c.plan_inv)
    c.condover = 0
    c.over = None
    if seq.recouvrement and c.pq <= 8:
        c.condover = c.cond
        code012(w, c.cond)
        if c.cond == 2:
            r = random.Random(77)
            c.over = [[int(r.random() < 0.6) for _ in range(mbw)] for _ in range(mbh)]
            c.over_brut = ecrire_plan(w, c.over, mbw, mbh, c.plan_mode, c.plan_inv)
    code012(w, c.c_ac)
    code012(w, c.y_ac)
    w.bits(c.dc_table, 1)
    c.dquantfrm = False
    c.dqprofile = c.dqsbedge = 0
    c.dqbilevel = False
    if seq.dquant:
        mq = c.mq
        if seq.dquant != 2:
            if mq == "0":
                w.bits(0, 1)
                return
            w.bits(1, 1)
            c.dquantfrm = True
            prof = {"quatre": 0, "deux": 1, "bord": 2, "tous": 3, "biniveau": 3}[mq.split(":")[0]]
            c.dqprofile = prof
            w.bits(prof, 2)
            if prof in (1, 2):
                c.dqsbedge = int(mq.split(":")[1])
                w.bits(c.dqsbedge, 2)
            if prof == 3:
                c.dqbilevel = mq == "biniveau"
                w.bits(int(c.dqbilevel), 1)
                if not c.dqbilevel:
                    c.halfpq = 0
                    return
        d = c.altpq - c.pq - 1
        if 0 <= d < 7:
            w.bits(d, 3)
        else:
            w.bits(7, 3)
            w.bits(c.altpq, 5)


def bloc_source(P, x0, y0, champ=False, decalage=0):
    if champ:
        return P[y0 + decalage:y0 + 16:2, x0:x0 + 8]
    return P[y0:y0 + 8, x0:x0 + 8]


def coder_trame(w, c, seq, Y, U, V, mbw, mbh, fcm, trames, debuts, o, ecrivain_tranches=False, decalage_adresse=0):
    """Macroblocs d'une image ou d'une trame ; rend les octets de chaque partie."""
    avance = seq.profil == 3
    rnd = c.rnd
    signe = avance or (seq.recouvrement and c.pq >= 9)
    transposee = avance or seq.rapide
    zz = [[transpose(x) for x in s] for s in WMV1] if transposee else WMV1
    zzi = [transpose(x) for x in ZZI0]
    lsh, tsh = (0, 3) if transposee else (3, 0)
    sorties = []
    ecr = w
    debuts = sorted(set(debuts))
    st = Etat()
    for t_i, debut in enumerate(debuts):
        fin = debuts[t_i + 1] if t_i + 1 < len(debuts) else mbh
        if t_i > 0:
            sorties.append(ecr.octets())
            ecr = Ecrivain()
            ecr.bits(debut + decalage_adresse, 9)
            ecr.bits(int(o.get("en-tetes", "0")), 1)
            if int(o.get("en-tetes", "0")):
                # En-tête d'image répété : le même que celui de l'image.
                raise SystemExit("en-têtes répétés : non pris en charge")
            # Rangée au-dessus : motifs des blocs codés remis à zéro.
            for x in range(-2, 2 * mbw + 1):
                st.cb[(x, 2 * debut - 1)] = 0
        c.esc3 = None
        c.max_niveau = 255
        for mb_y in range(debut, fin):
            first = mb_y == debut
            for mb_x in range(mbw):
                if avance and fcm == 1 and c.fieldtx_brut:
                    ecr.bits(int(c.fieldtx[mb_y][mb_x]), 1)
                ftx = fcm == 1 and c.fieldtx[mb_y][mb_x]
                # Blocs source (luminance 0 à 3, chrominances).
                x0, y0 = mb_x * 16, mb_y * 16
                srcs = []
                for k in range(4):
                    if ftx:
                        srcs.append(Y[y0 + (k >> 1):y0 + 16:2, x0 + 8 * (k & 1):x0 + 8 * (k & 1) + 8])
                    else:
                        srcs.append(Y[y0 + 8 * (k >> 1):y0 + 8 * (k >> 1) + 8, x0 + 8 * (k & 1):x0 + 8 * (k & 1) + 8])
                srcs.append(U[mb_y * 8:mb_y * 8 + 8, mb_x * 8:mb_x * 8 + 8])
                srcs.append(V[mb_y * 8:mb_y * 8 + 8, mb_x * 8:mb_x * 8 + 8])
                acpred = c.acpred[mb_y][mb_x] if avance else int(rnd.random() < 0.5) if c.pred.startswith("hasard") else int(c.pred)
                # Le macrobloc se code en deux temps : contenu des blocs, puis bits.
                mq_w = Ecrivain()
                mquant = c.mquant(mb_x, mb_y, mbw, mbh, mq_w) if avance else c.pq
                quant = abs(mquant)
                st.q[(mb_x, mb_y)] = mquant
                dcs = ECHELLE_DC[quant]
                scale = quant * 2 + (0 if mquant < 0 else c.halfpq)
                blocs = []
                cbp_bits = 0
                for k in range(6):
                    X = srcs[k] - (128 if signe else 0)
                    if c.plagefr:
                        X = X / 2 + (0 if signe else 64)
                    coef = avant_vc1(X) if transposee else avant_simple(X)
                    if k < 4:
                        bx, by = 2 * mb_x + (k & 1), 2 * mb_y + (k >> 1)
                        pl = 0
                    else:
                        bx, by, pl = mb_x, mb_y, k - 3
                    a_avail = not first or k in (2, 3)
                    c_avail = mb_x != 0 or k in (1, 3)
                    # Terme continu prédit.
                    A = st.dc.get((pl, bx, by - 1), 0)
                    Bv = st.dc.get((pl, bx - 1, by - 1), 0)
                    C = st.dc.get((pl, bx - 1, by), 0)
                    if not avance:
                        ext = DCPRED[dcs] if (c.pq < 9 or not seq.recouvrement) else 0
                        if first and k not in (2, 3):
                            A = Bv = ext
                        if mb_x == 0 and k not in (1, 3):
                            Bv = C = ext
                        gauche = abs(A - Bv) <= abs(Bv - C)
                        pred = C if gauche else A
                    else:
                        q1 = abs(mquant)
                        dqi = ECHELLE_DC[q1] - 1

                        def ech(val, q2):
                            r = ((val * ECHELLE_DC[q2] * DQSCALE[dqi] + 0x20000) & 0xFFFFFFFF)
                            r = r - (1 << 32) if r & 0x80000000 else r
                            return r >> 18
                        if c_avail and k not in (1, 3):
                            q2 = abs(st.q.get((mb_x - 1, mb_y), 0))
                            if q2 and q2 != q1:
                                C = ech(C, q2)
                        if a_avail and k not in (2, 3):
                            q2 = abs(st.q.get((mb_x, mb_y - 1), 0))
                            if q2 and q2 != q1:
                                A = ech(A, q2)
                        if a_avail and c_avail and k != 3:
                            ox, oy = mb_x - (k != 1), mb_y - (k != 2)
                            q2 = abs(st.q.get((ox, oy), 0))
                            if q2 and q2 != q1:
                                Bv = ech(Bv, q2)
                        if c_avail and (not a_avail or abs(A - Bv) <= abs(Bv - C)):
                            pred, gauche = C, True
                        elif a_avail:
                            pred, gauche = A, False
                        else:
                            pred, gauche = 0, True
                    dcq = int(round(coef[0] / dcs))
                    m = 3 - quant if quant in (1, 2) else 0
                    lim = (1 << (8 + m)) - 1
                    diff = max(-lim, min(lim, dcq - pred))
                    dc = pred + diff
                    st.dc[(pl, bx, by)] = dc
                    # Coefficients quantifiés visés (rangement du décodeur).
                    Q = [0] * 64
                    for i in range(1, 64):
                        v = coef[i]
                        if c.pquantizer:
                            qv = int(round(v / scale))
                        else:
                            qv = int(np.sign(v) * max(0, round((abs(v) - quant) / scale)))
                        Q[i] = max(-200, min(200, qv))
                    # Prédiction des coefficients.
                    use_pred = acpred and (not avance or a_avail or c_avail)
                    sh, off = (lsh, 0) if gauche else (tsh, 8)
                    if gauche:
                        voisin = st.ac.get((pl, bx - 1, by), [0] * 16)
                    else:
                        voisin = st.ac.get((pl, bx, by - 1), [0] * 16)
                    P = [0] * 8
                    if use_pred:
                        P = list(voisin[off:off + 8])
                        if avance:
                            q1 = st.q[(mb_x, mb_y)]
                            if k == 3:
                                q2 = q1
                            elif gauche:
                                q2 = q1 if k == 1 else (st.q.get((mb_x - 1, mb_y), 0) if c_avail and (mb_x or mb_y) else 0)
                            else:
                                q2 = q1 if k == 2 else (st.q.get((mb_x, mb_y - 1), 0) if a_avail and mb_y else 0)
                            q1e = abs(q1) * 2 + (0 if q1 < 0 else c.halfpq) - 1
                            q2e = (abs(q2) * 2 + (0 if q2 < 0 else c.halfpq) - 1) if q2 else 0
                            if q2e and q1e != q2e:
                                def ech2(val):
                                    r = (val * q2e * DQSCALE[q1e - 1] + 0x20000) & 0xFFFFFFFF
                                    r = r - (1 << 32) if r & 0x80000000 else r
                                    return r >> 18
                                P = [ech2(x) for x in P]
                    R = list(Q)
                    if use_pred:
                        for kk in range(1, 8):
                            R[kk << sh] = Q[kk << sh] - P[kk]
                    coded = any(R[1:])
                    if not coded:
                        # Seuls les coefficients prédits restent.
                        Qf = [0] * 64
                        nv = [0] * 16
                        if use_pred:
                            for kk in range(8):
                                nv[off + kk] = P[kk]
                            for kk in range(1, 8):
                                Qf[kk << sh] = P[kk]
                        st.ac[(pl, bx, by)] = nv
                    else:
                        nv = [0] * 16
                        for kk in range(1, 8):
                            nv[kk] = Q[kk << lsh]
                            nv[kk + 8] = Q[kk << tsh]
                        st.ac[(pl, bx, by)] = nv
                    # Balayage.
                    if acpred:
                        if avance and not use_pred and fcm == 1:
                            scan = zzi
                        else:
                            scan = zz[3] if gauche else zz[2]
                    else:
                        scan = zzi if (avance and fcm == 1) else zz[1]
                    blocs.append((k, diff, coded, [R[scan[i]] for i in range(1, 64)]))
                # Motif des blocs codés.
                vals = 0
                for (k, diff, coded, _) in blocs:
                    b = int(coded)
                    if k < 4:
                        bx, by = 2 * mb_x + (k & 1), 2 * mb_y + (k >> 1)
                        a_ = st.cb.get((bx - 1, by), 0)
                        b_ = st.cb.get((bx - 1, by - 1), 0)
                        c_ = st.cb.get((bx, by - 1), 0)
                        pr = a_ if b_ == c_ else c_
                        st.cb[(bx, by)] = b
                        b ^= pr
                    vals |= b << (5 - k)
                ecr.code(MB_INTRA[vals])
                if not avance or c.acpred_brut:
                    ecr.bits(acpred, 1)
                if avance and c.condover == 2 and c.over_brut:
                    ecr.bits(c.over[mb_y][mb_x], 1)
                ecr.b += mq_w.b
                for (k, diff, coded, scan_vals) in blocs:
                    tab = DC_LUM[c.dc_table] if k < 4 else DC_CHROM[c.dc_table]
                    m = 3 - quant if quant in (1, 2) else 0
                    a = abs(diff)
                    if a == 0:
                        ecr.code(tab[0])
                    else:
                        if m:
                            v = (a + (1 << m) - 1) >> m
                            reste = a + (1 << m) - 1 - (v << m)
                            if v < 119:
                                ecr.code(tab[v])
                                ecr.bits(reste, m)
                            else:
                                ecr.code(tab[119])
                                ecr.bits(a, 8 + m)
                        elif a < 119:
                            ecr.code(tab[a])
                        else:
                            ecr.code(tab[119])
                            ecr.bits(a, 8)
                        ecr.bits(int(diff < 0), 1)
                    if coded:
                        c.coeffs(ecr, c.cs if k < 4 else c.cs2, scan_vals)
    sorties.append(ecr.octets())
    if not ecrivain_tranches:
        return sorties[0]
    return [sorties[0]] + [(0, s) for s in sorties[1:]]


if __name__ == "__main__":
    coder(sys.argv[1:])

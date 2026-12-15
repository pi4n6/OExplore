#!/usr/bin/env python3
"""Codeur d'images intra RealVideo pour les vidéos d'essai : RV10 et RV20
(variantes de H.263), écrites dans un fichier RealMedia dont chaque tranche
occupe son paquet, comme ceux de RealProducer. Aucun encodeur libre n'écrit
ce que ffmpeg n'écrit pas : terme continu de la version 3 de RV10,
tranches, échappements longs, quantification par macrobloc, tailles de
la configuration (RPR) de RV20, en-têtes des versions récentes de RV20.

  rv_essais.py entrée.yuv LxH sortie.rm options -- variante…

Options du fichier (séparées par des virgules) :
  codec=rv10|rv20      version=N (sous-version : RV10 1 → 0x10000000,
                       3 → 0x10003000 ; RV20 1 → 0x20103001, 2 → 0x20200002)
  rpr=LxH/LxH…         tailles de la configuration de RV20 (multiples de 4)
Variantes (une par image, toutes intra) :
  q=N  tranches=N|a/b/c (macroblocs par tranche)  implicite=1 (RV10 :
  première tranche sans position)  dq=hasard:k (QP changé au hasard)
  pred=0|1|hasard:k (RV20 : prédiction des coefficients)  fort=k (blocs
  amplifiés, niveaux au-delà de 127)  echap=p (p % de coefficients en
  échappement)  dcechap=1 (RV10 v3 : écarts de 255 en échappement)
  taille=k (RV20 : taille n° k de la configuration)  type=0|1 (RV20)
  coupe=k (tranche k coupée en deux paquets)  image=k (image source k)
Source : images du fichier, reprises en boucle ; valeurs au hasard (graine
fixe) : le fichier est refait à l'identique.
"""
import os
import random
import re
import struct
import sys

import numpy as np

ICI = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ICI, "..", "..", "..", "src")


# ------------------------------------------------------------ tables (Rust)
def rust(fichier):
    return open(os.path.join(SRC, fichier), encoding="utf-8").read()


def constante(texte, nom):
    m = re.search(r"pub const " + nom + r"\b[^=]*=\s*(.*?);\n", texte, re.S)
    if not m:
        sys.exit(f"{nom} introuvable")
    return m.group(1)


def paires(t):
    return [(int(a), int(b)) for a, b in re.findall(r"\((\d+),\s*(\d+)\)", t)]


def entiers(t):
    return [int(x) for x in re.findall(r"-?\d+", t)]


def table_rl(texte, nom):
    t = constante(texte, nom)
    codes = paires(re.search(r"codes: &\[(.*?)\]", t).group(1))
    parcours = entiers(re.search(r"parcours: &\[(.*?)\]", t).group(1))
    niveaux = entiers(re.search(r"niveaux: &\[(.*?)\]", t).group(1))
    dernier = int(re.search(r"dernier: (\d+)", t).group(1))
    index = {}
    for k in range(len(parcours)):
        index[(k >= dernier, parcours[k], niveaux[k])] = k
    return {"codes": codes, "index": index}


MS = rust("tables_msmpeg4.rs")
MP = rust("tables_mpeg.rs")
RV = rust("tables_rv.rs")
TCOEF = table_rl(MS, "TCOEF_H263")
AIC = table_rl(MS, "TCOEF_AIC")
B6 = paires(constante(MP, "B6"))
B8 = paires(constante(MP, "B8"))
ZIGZAG = entiers(constante(MP, "ZIGZAG"))
ALT_H = entiers(constante(MP, "ALTERNE_H"))
ALT_V = entiers(constante(MP, "ALTERNE_V"))
QUANT_MODIFIE = entiers(constante(MS, "QUANT_MODIFIE"))
CHROMA_QP = entiers(constante(MS, "CHROMA_QP"))
MBA_MAX = entiers(constante(MS, "MBA_MAX"))
MBA_LONGUEUR = entiers(constante(MS, "MBA_LONGUEUR"))


def dc_rv10(nom, prefixe, lp):
    t = paires(constante(RV, nom))
    code, meilleur = 0, {}
    for s, l in t:
        c = (code >> (32 - l), l)
        if s not in meilleur or l < meilleur[s][1]:
            meilleur[s] = c
        code += 1 << (32 - l)
    return meilleur, (prefixe, lp)


DC_LUM = dc_rv10("RV10_DC_LUM", 0x7F, 7)
DC_CHROM = dc_rv10("RV10_DC_CHROM", 0x1FE, 9)


# ------------------------------------------------------------ bits
class Bits:
    def __init__(self):
        self.b = []

    def n(self, v, l):
        for k in range(l - 1, -1, -1):
            self.b.append((v >> k) & 1)

    def s(self, v, l):
        self.n(v & ((1 << l) - 1), l)

    def code(self, c):
        self.n(c[0], c[1])

    def octets(self):
        b = self.b + [0] * (-len(self.b) % 8)
        return bytes(int("".join(map(str, b[k:k + 8])), 2) for k in range(0, len(b), 8))


# ------------------------------------------------------------ RealMedia
def rm_ecrire(sortie, codec, largeur, hauteur, config, images, fps=10):
    """images : liste de (tranches (octets), clé) ; chaque tranche dans son paquet."""
    paquets = []
    for n, (tranches, cle) in enumerate(images):
        ms = n * 1000 // fps
        total = sum(len(t) for t in tranches)
        dec = 0
        for k, t in enumerate(tranches):
            dernier = k == len(tranches) - 1
            genre = 2 if dernier else 0
            h = bytes([(genre << 6) | (len(tranches) - 1)])
            seq = bytes([(0x80 if cle else 0) | (k + 1)])

            def num(v):
                return struct.pack(">H", 0x4000 | v) if v < 0x4000 else struct.pack(">I", v)
            corps = h + seq + num(total) + num(len(t) if dernier else dec) + bytes([n & 0xFF]) + t
            paquets.append(struct.pack(">HHHIBB", 0, 12 + len(corps), 0, ms, 0, 2 if cle else 0) + corps)
            dec += len(t)
    type_data = struct.pack(">I", 26 + len(config)) + b"VIDO" + codec + struct.pack(">HHHII", largeur, hauteur, 12, 0, fps << 16) + config
    desc, mime = b"The Video Stream", b"video/x-pn-realvideo"
    duree = len(images) * 1000 // fps
    mdpr = struct.pack(">HHIIIIIII", 0, 0, 100000, 100000, max(len(p) for p in paquets), sum(len(p) for p in paquets) // len(paquets), 0, 0, duree)
    mdpr += bytes([len(desc)]) + desc + bytes([len(mime)]) + mime + struct.pack(">I", len(type_data)) + type_data
    mdpr = b"MDPR" + struct.pack(">I", 8 + len(mdpr)) + mdpr
    cont = b"CONT" + struct.pack(">IH", 18, 0) + b"\0" * 8
    rmf = b".RMF" + struct.pack(">IHII", 18, 0, 0, 5)
    debut_donnees = len(rmf) + 50 + len(cont) + len(mdpr)
    prop = b"PROP" + struct.pack(">IHIIIIIIIIIHH", 50, 0, 100000, 100000, max(len(p) for p in paquets), sum(len(p) for p in paquets) // len(paquets), len(paquets), duree, 0, 0, debut_donnees, 1, 3)
    donnees = b"".join(paquets)
    data = b"DATA" + struct.pack(">IHII", 18 + len(donnees), 0, len(paquets), 0) + donnees
    open(sortie, "wb").write(rmf + prop + cont + mdpr + data)


# ------------------------------------------------------------ transformée
C8 = np.array([[np.sqrt((1 if u == 0 else 2) / 8) * np.cos((2 * x + 1) * u * np.pi / 16) for x in range(8)] for u in range(8)])


def dct(b):
    return C8 @ b @ C8.T


VIDE = (1024, [0] * 8, [0] * 8)


class Codeur:
    def __init__(self, o, largeur, hauteur):
        self.rv20 = o["codec"] == "rv20"
        self.version = int(o.get("version", 1))
        self.largeur, self.hauteur = largeur, hauteur
        self.rpr = [tuple(int(x) for x in t.split("x")) for t in o["rpr"].split("/")] if o.get("rpr") else []

    def config(self):
        if self.rv20:
            sub = {1: 0x20103001, 2: 0x20200002}[self.version]
        else:
            sub = {1: 0x10000000, 3: 0x10003000}[self.version]
        c = bytes([0, len(self.rpr) & 7, 0, 8]) + struct.pack(">I", sub)
        for w, h in self.rpr:
            c += bytes([w // 4, h // 4])
        return c

    def image(self, y, cb, cr, v, rnd):
        """Rend la liste des tranches (octets) d'une image intra."""
        taille = int(v.get("taille", 0))
        lp, hp = (self.largeur, self.hauteur) if taille == 0 else self.rpr[taille - 1]
        mbl, mbh = (lp + 15) // 16, (hp + 15) // 16
        nmb = mbl * mbh
        # Plans à la taille codée (bords répétés).
        def plan(p, L, H):
            p = p[:H, :L]
            return np.pad(p, ((0, H - p.shape[0]), (0, L - p.shape[1])), mode="edge").astype(np.float64)
        Y = plan(y, mbl * 16, mbh * 16)
        U = plan(cb, mbl * 8, mbh * 8)
        V = plan(cr, mbl * 8, mbh * 8)
        fort = int(v.get("fort", 0))
        if fort:
            # Blocs au contraste exagéré : coefficients bien au-delà de 127.
            for _ in range(fort):
                by, bx = rnd.randrange(mbh * 2), rnd.randrange(mbl * 2)
                blk = Y[by * 8:by * 8 + 8, bx * 8:bx * 8 + 8]
                blk[:] = np.where((np.indices((8, 8)).sum(0) + rnd.randrange(2)) % 2, 255, 0)
        q0 = int(v.get("q", 4))
        tr = v.get("tranches", "1")
        if "/" in tr:
            tailles = [int(x) for x in tr.split("/")]
        else:
            k = int(tr)
            tailles = [nmb // k + (1 if i < nmb % k else 0) for i in range(k)]
        if sum(tailles) != nmb:
            sys.exit(f"tranches : {sum(tailles)} macroblocs pour {nmb}")
        dq = v.get("dq")
        rdq = random.Random(int(dq.split(":")[1])) if dq else None
        pred = v.get("pred", "0")
        rpred = random.Random(int(pred.split(":")[1])) if pred.startswith("hasard") else None
        echap = int(v.get("echap", 0))
        self.pl = [VIDE] * (4 * nmb)
        self.pc = [[VIDE] * nmb, [VIDE] * nmb]
        tranches = []
        mb = 0
        qp = q0
        for t in tailles:
            w = Bits()
            dcs = None
            if self.rv20:
                w.n(int(v.get("type", 0)), 2)
                w.n(0, 1)
                w.n(qp, 5)
                if self.version >= 2:
                    w.n(1, 1)
                w.n(rnd.randrange(256), 8 if self.version <= 1 else 13)
                if self.rpr:
                    w.n(taille, len(self.rpr).bit_length())
                i = next((k for k, m in enumerate(MBA_MAX) if nmb - 1 <= m), 6)
                w.n(mb, MBA_LONGUEUR[i])
                w.n(0, 1)
            else:
                w.n(1, 1)
                w.n(0, 1)
                w.n(0, 1)
                w.n(qp, 5)
                if self.version == 3:
                    # Termes continus de départ : ceux du premier bloc de
                    # chaque composante (calculés plus bas, réécrits ensuite).
                    pos_dc = len(w.b)
                    w.n(0, 24)
                if not (mb == 0 and v.get("implicite") == "1"):
                    w.n(mb % mbl, 6)
                    w.n(mb // mbl, 6)
                    w.n(t, 12)
                w.n(0, 3)
            rx, ry = mb % mbl, mb // mbl
            premiere = True
            dc_prec = [None, None, None]
            for m in range(mb, mb + t):
                mx, my = m % mbl, m // mbl
                if rx == mx and ry + 1 == my:
                    premiere = False
                qp_mb = qp
                change = False
                if rdq and rdq.random() < 0.3:
                    change = True
                    if self.rv20:
                        mode = rdq.randrange(3)
                        if mode < 2:
                            qp_mb = QUANT_MODIFIE[mode * 32 + qp]
                        else:
                            qp_mb = rdq.randrange(1, 32)
                        dqmode = mode
                    else:
                        d = rdq.choice([-1, -2, 1, 2])
                        qp_mb = min(31, max(1, qp + d))
                        dqmode = [-1, -2, 1, 2].index(d)
                qpc = CHROMA_QP[qp_mb] if self.rv20 else qp_mb
                ac_pred = False
                gauche = False
                if self.rv20:
                    ac_pred = pred == "1" or (rpred is not None and rpred.random() < 0.5)
                    gauche = ac_pred and (rpred.random() < 0.5 if rpred else False)
                blocs = []
                for b in range(6):
                    if b < 4:
                        px = Y[my * 16 + (b // 2) * 8:my * 16 + (b // 2) * 8 + 8, mx * 16 + (b % 2) * 8:mx * 16 + (b % 2) * 8 + 8]
                    else:
                        P = U if b == 4 else V
                        px = P[my * 8:my * 8 + 8, mx * 8:mx * 8 + 8]
                    F = dct(px)
                    blocs.append(F)
                codes = []
                cbp = 0
                for b in range(6):
                    q = qpc if b >= 4 else qp_mb
                    F = blocs[b]
                    niv = [0] * 64
                    if self.rv20:
                        # Annexe I : niveaux de la reconstruction, puis écarts aux prédictions.
                        for k in range(1, 64):
                            niv[k] = int(F.flat[k] / (2 * q))
                        a_, c_, pa, pcc = self.voisins(b, mx, my, mbl, m, premiere, rx)
                        pred_dc = 1024
                        resid = niv[:]
                        if ac_pred:
                            if gauche:
                                if a_ != 1024:
                                    for k in range(1, 8):
                                        resid[8 * k] -= pa[1][k]
                                    pred_dc = a_
                            elif c_ != 1024:
                                for k in range(1, 8):
                                    resid[k] -= pcc[2][k]
                                pred_dc = c_
                        elif a_ != 1024 and c_ != 1024:
                            pred_dc = (a_ + c_) >> 1
                        elif a_ != 1024:
                            pred_dc = a_
                        else:
                            pred_dc = c_
                        dcl = int(round((F.flat[0] - pred_dc) / (2 * q)))
                        dcr = dcl * 2 * q + pred_dc
                        dcr = 0 if dcr < 0 else dcr | 1
                        resid[0] = dcl
                        g = (dcr, [0] + [resid[8 * k] + (pa[1][k] if ac_pred and gauche and a_ != 1024 else 0) for k in range(1, 8)],
                             [0] + [resid[k] + (pcc[2][k] if ac_pred and not gauche and c_ != 1024 else 0) for k in range(1, 8)])
                        if b >= 4:
                            self.pc[b - 4][m] = g
                        else:
                            self.pl[4 * m + b] = g
                        scan = (ALT_V if gauche else ALT_H) if ac_pred else ZIGZAG
                        suite = [resid[scan[i]] for i in range(64)]
                        dc_code = None
                    else:
                        for k in range(1, 64):
                            niv[k] = int(F.flat[k] / (2 * q))
                        dcl = int(round(F.flat[0] / 8))
                        if self.version == 3:
                            dcl = min(255, max(0, dcl))
                            c = 0 if b < 4 else b - 3
                            if dc_prec[c] is None:
                                dc_prec[c] = dcl
                                dc_code = ("depart", c, dcl)
                            else:
                                dc_code = ("ecart", b < 4, (dcl - dc_prec[c]) & 0xFF)
                                dc_prec[c] = dcl
                        else:
                            dcl = min(254, max(1, dcl))
                            dc_code = ("huit", 255 if dcl == 128 else dcl)
                        suite = [0] + [niv[ZIGZAG[i]] for i in range(1, 64)]
                    nz = any(suite)
                    if nz:
                        cbp |= 1 << (5 - b)
                    codes.append((suite, dc_code))
                # mcbpc, prédiction, cbpy, dquant
                mcbpc = (cbp & 3) + (4 if change else 0)
                w.code(B6[mcbpc])
                if self.rv20:
                    w.n(int(ac_pred), 1)
                    if ac_pred:
                        w.n(int(gauche), 1)
                w.code(B8[cbp >> 2])
                if change:
                    if self.rv20:
                        if dqmode < 2:
                            w.n(1, 1)
                            w.n(dqmode, 1)
                        else:
                            w.n(0, 1)
                            w.n(qp_mb, 5)
                    else:
                        w.n(dqmode, 2)
                    qp = qp_mb
                for b in range(6):
                    suite, dc_code = codes[b]
                    if dc_code is not None:
                        if dc_code[0] == "huit":
                            w.n(dc_code[1], 8)
                        elif dc_code[0] == "depart":
                            w.b[pos_dc + 8 * dc_code[1]:pos_dc + 8 * dc_code[1] + 8] = [(dc_code[2] >> (7 - j)) & 1 for j in range(8)]
                        else:
                            table, esc = DC_LUM if dc_code[1] else DC_CHROM
                            if dc_code[2] == 255 and v.get("dcechap") == "1":
                                w.code(esc)
                                w.n(rnd.randrange(1 << (18 - esc[1])), 18 - esc[1])
                            else:
                                w.code(table[dc_code[2]])
                    if not (cbp >> (5 - b)) & 1:
                        continue
                    debut = 0 if self.rv20 else 1
                    pos = [i for i in range(debut, 64) if suite[i]]
                    prec = debut - 1
                    tab = AIC if self.rv20 else TCOEF
                    for j, i in enumerate(pos):
                        last = j == len(pos) - 1
                        run = i - prec - 1
                        lv = suite[i]
                        prec = i
                        k = tab["index"].get((last, run, abs(lv)))
                        if k is not None and abs(lv) < 128 and not (echap and rnd.randrange(100) < echap):
                            w.code(tab["codes"][k])
                            w.n(int(lv < 0), 1)
                        else:
                            w.code(tab["codes"][-1])
                            w.n(int(last), 1)
                            w.n(run, 6)
                            if -128 < lv < 128:
                                w.s(lv, 8)
                            else:
                                w.s(-128, 8)
                                if self.rv20:
                                    lv = max(-1024, min(1023, lv))
                                    w.n(lv & 31, 5)
                                    w.s(lv >> 5, 6)
                                else:
                                    lv = max(-2048, min(2047, lv))
                                    w.s(lv, 12)
            tranches.append(w.octets())
            mb += t
        coupe = v.get("coupe")
        if coupe is not None:
            k = int(coupe)
            t = tranches[k]
            tranches[k:k + 1] = [t[:len(t) // 2], t[len(t) // 2:]]
        return tranches

    def voisins(self, b, mx, my, mbl, m, premiere, rx):
        """Prédiction de l'annexe I (comme h263_pred_acdc) : (a, c, gauche, haut)."""
        def lire(x, y):
            if b >= 4:
                if x < 0 or y < 0:
                    return VIDE
                return self.pc[b - 4][y * mbl + x]
            gx, gy = 2 * mx + b % 2 + x, 2 * my + b // 2 + y
            if gx < 0 or gy < 0:
                return VIDE
            return self.pl[4 * ((gy // 2) * mbl + gx // 2) + (gy % 2) * 2 + gx % 2]
        if b >= 4:
            pa, pcc = lire(mx - 1, my), lire(mx, my - 1)
        else:
            pa, pcc = lire(-1, 0), lire(0, -1)
        a, c = pa[0], pcc[0]
        if premiere and b != 3:
            if b != 2:
                c = 1024
            if b != 1 and mx == rx:
                a = 1024
        return a, c, pa, pcc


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
        f = brut[s * t:(s + 1) * t].astype(np.float64)
        y = f[:L * H].reshape(H, L)
        cb = f[L * H:L * H + (L // 2) * (H // 2)].reshape(H // 2, L // 2)
        cr = f[L * H + (L // 2) * (H // 2):].reshape(H // 2, L // 2)
        images.append((codeur.image(y, cb, cr, v, rnd), True))
    rm_ecrire(sortie, b"RV20" if codeur.rv20 else b"RV10", L, H, codeur.config(), images)


if __name__ == "__main__":
    main()

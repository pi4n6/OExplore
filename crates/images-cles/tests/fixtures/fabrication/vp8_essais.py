#!/usr/bin/env python3
"""Images clés VP8 aux en-têtes que libvpx n'écrit jamais, pour les vidéos
d'essai de la crate images-cles. libvpx met la netteté à 0 sur les images
clés, garde ses corrections de filtre par défaut et n'écrit de segments que
sous carte de régions ; ce script décode la première partition de chaque
image clé d'un fichier IVF (en-tête, puis segment, saut, modes de chaque
macrobloc), change des champs de l'en-tête, puis la recode avec le codeur
booléen de libvpx (`vp8_encode_bool`). Les partitions des coefficients sont
recopiées telles quelles : les jetons se lisent pareil, seuls changent
quantification, filtre de boucle ou segments. Le ffmpeg ordinaire relit le
résultat (attendu.py), qui seul fait foi.

  vp8_essais.py entrée.ivf[+entrée.ivf…] sortie.ivf variante…

Une image par variante, dans l'ordre : les images clés des entrées (de mêmes
dimensions), reprises en boucle, ou celle que désigne `image=k` (à partir de
0) ; seules les images clés sont écrites. Une variante : des champs
`nom=valeur` séparés par des virgules, ou `-` (inchangée) :

  netteté=0..7  niveau=0..63  simple=0|1  q=0..127  dq=a/b/c/d/e
  deltas=non | inchangées | r0/r1/r2/r3/m0/m1/m2/m3   (corrections du filtre ;
      « inchangées » : actives, sans mise à jour, donc nulles sur une image clé)
  segments=abs|rel  segq=a/b/c/d  segf=a/b/c/d  motif=k
      (segments : carte écrite, segment du macrobloc (x + k·y) mod 4)
  espace=0|1  pleine=0|1
  saut=0|1  (0 : drapeau de saut retiré ; les macroblocs sautés reçoivent
      des blocs explicitement vides, partitions des coefficients recodées ;
      1 : drapeau écrit, tous à 0, si l'entrée ne l'écrit pas)
  rotation=k  modes de prédiction décalés de k : 16×16 (k mod 4, sans
      toucher au mode 4×4, qui seul n'a pas de bloc Y2), 4×4 (k mod 10),
      chrominance (k mod 4) ; les jetons se lisent pareil
"""
import re
import struct
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
TABLES = (ICI / "../../../src/tables_vp8.rs").read_text()


def table(nom):
    m = re.search(rf"pub const {nom}: [^=]*= (\[.*?\]);\n", TABLES, re.S)
    return eval(m.group(1).replace("\n", " "))


JETONS_MAJ = table("JETONS_MAJ")
MODE_B = table("MODE_B")
MODE_Y = table("MODE_Y")
MODE_UV = table("MODE_UV")
JETONS = table("JETONS")
BANDE = table("BANDE")
CATEGORIES = [[int(x) for x in re.findall(r"\d+", c)][:-1] for c in re.findall(r"&\[([^\]]*)\]", re.search(r"pub const CATEGORIES[^=]*= \[(.*?)\];\n", TABLES, re.S).group(1))]
DC, H, V, TM, B_PRED = 0, 1, 2, 3, 4
B_VE, B_HE, B_DC, B_LD, B_RD, B_VR, B_HD, B_VL, B_HU, B_TM = range(10)
ARBRE_Y = [[-B_PRED, 1], [2, 3], [-DC, -V], [-H, -TM]]
ARBRE_B = [[-B_DC, 1], [-B_TM, 2], [-B_VE, 3], [4, 6], [-B_HE, 5], [-B_RD, -B_VR], [-B_LD, 7], [-B_VL, 8], [-B_HD, -B_HU]]
ARBRE_UV = [[-DC, 1], [-V, 2], [-H, -TM]]
ARBRE_SEG = [[1, 2], [-0, -1], [-2, -3]]
IMPLICITE = {V: B_VE, H: B_HE, TM: B_TM, DC: B_DC}


class Lecteur:
    """Décodeur booléen de la RFC 6386 (section 7)."""

    def __init__(self, d):
        self.d, self.pos, self.portee, self.compte = d, 2, 255, 0
        self.valeur = (d[0] << 8 | d[1]) if len(d) > 1 else 0

    journal = None

    def bit(self, p=128):
        b = self._bit(p)
        if self.journal is not None:
            self.journal.append((b, p))
        return b

    def _bit(self, p):
        s = 1 + (((self.portee - 1) * p) >> 8)
        if self.valeur >= s << 8:
            b, self.portee, self.valeur = 1, self.portee - s, self.valeur - (s << 8)
        else:
            b, self.portee = 0, s
        while self.portee < 128:
            self.valeur <<= 1
            self.portee <<= 1
            self.compte += 1
            if self.compte == 8:
                self.compte = 0
                self.valeur |= self.d[self.pos] if self.pos < len(self.d) else 0
                self.pos += 1
        return b

    def entier(self, n):
        v = 0
        for _ in range(n):
            v = v << 1 | self.bit()
        return v

    def signe(self, n):
        if not self.bit():
            return None
        v = self.entier(n)
        return -v if self.bit() else v

    def arbre(self, a, probs):
        i = 0
        while True:
            i = a[i][self.bit(probs[i])]
            if i <= 0:
                return -i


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

    def signe(self, v, n):
        self.bit(v is not None)
        if v is not None:
            self.entier(abs(v), n)
            self.bit(v < 0)

    def arbre(self, a, probs, v):
        def chemin(i):
            for b in (0, 1):
                f = a[i][b]
                if f <= 0 and -f == v:
                    return [(i, b)]
                if f > 0:
                    c = chemin(f)
                    if c:
                        return [(i, b)] + c
            return None
        for i, b in chemin(0):
            self.bit(b, probs[i])

    def fin(self):
        for _ in range(32):
            self.bit(0)
        return bytes(self.o)


def lire_entete(c):
    e = {"espace": c.bit(), "pleine": c.bit(), "segments": None}
    if c.bit():
        s = {"carte": c.bit(), "donnees": c.bit()}
        if s["donnees"]:
            s["abs"] = c.bit()
            s["q"] = [c.signe(7) for _ in range(4)]
            s["f"] = [c.signe(6) for _ in range(4)]
        if s["carte"]:
            s["p"] = [c.entier(8) if c.bit() else None for _ in range(3)]
        e["segments"] = s
    e["simple"], e["niveau"], e["nettete"] = c.bit(), c.entier(6), c.entier(3)
    e["deltas"] = None
    if c.bit():
        e["deltas"] = [c.signe(6) for _ in range(8)] if c.bit() else []
    e["parts"] = c.entier(2)
    e["q"] = c.entier(7)
    e["dq"] = [c.signe(4) for _ in range(5)]
    e["rafraichir"] = c.bit()
    e["jetons"] = []
    for i in range(4):
        for j in range(8):
            for k in range(3):
                for m in range(11):
                    e["jetons"].append(c.entier(8) if c.bit(JETONS_MAJ[i][j][k][m]) else None)
    e["saut"] = c.entier(8) if c.bit() else None
    return e


def ecrire_entete(w, e):
    w.bit(e["espace"])
    w.bit(e["pleine"])
    s = e["segments"]
    w.bit(s is not None)
    if s is not None:
        w.bit(s["carte"])
        w.bit(s["donnees"])
        if s["donnees"]:
            w.bit(s["abs"])
            for v in s["q"]:
                w.signe(v, 7)
            for v in s["f"]:
                w.signe(v, 6)
        if s["carte"]:
            for p in s["p"]:
                w.bit(p is not None)
                if p is not None:
                    w.entier(p, 8)
    w.bit(e["simple"])
    w.entier(e["niveau"], 6)
    w.entier(e["nettete"], 3)
    w.bit(e["deltas"] is not None)
    if e["deltas"] is not None:
        w.bit(bool(e["deltas"]))
        for v in e["deltas"]:
            if v is None:
                w.bit(0)
            else:
                w.bit(1)
                w.entier(abs(v), 6)
                w.bit(v < 0)
    w.entier(e["parts"], 2)
    w.entier(e["q"], 7)
    for v in e["dq"]:
        w.signe(v, 4)
    w.bit(e["rafraichir"])
    n = 0
    for i in range(4):
        for j in range(8):
            for k in range(3):
                for m in range(11):
                    v = e["jetons"][n]
                    n += 1
                    w.bit(v is not None, JETONS_MAJ[i][j][k][m])
                    if v is not None:
                        w.entier(v, 8)
    w.bit(e["saut"] is not None)
    if e["saut"] is not None:
        w.entier(e["saut"], 8)


def macroblocs(c, e, mbl, mbh, ecrire=None, segment=None):
    """Lit (ou écrit, avec `ecrire`) segment, saut et modes de chaque macrobloc."""
    s = e["segments"]
    carte = s is not None and s["carte"]
    probs_seg = [255 if p is None else p for p in s["p"]] if carte else None
    haut = [B_DC] * (4 * mbl)
    lus = []
    for y in range(mbh):
        gauche = [B_DC] * 4
        for x in range(mbl):
            if ecrire is None:
                mb = {"seg": c.arbre(ARBRE_SEG, probs_seg) if carte else 0}
                mb["saut"] = c.bit(e["saut"]) if e["saut"] is not None else 0
                mb["y"] = c.arbre(ARBRE_Y, MODE_Y)
                mb["b"] = []
                if mb["y"] == B_PRED:
                    for by in range(4):
                        for bx in range(4):
                            m = c.arbre(ARBRE_B, MODE_B[haut[4 * x + bx]][gauche[by]])
                            mb["b"].append(m)
                            haut[4 * x + bx] = gauche[by] = m
                else:
                    haut[4 * x:4 * x + 4] = [IMPLICITE[mb["y"]]] * 4
                    gauche = [IMPLICITE[mb["y"]]] * 4
                mb["uv"] = c.arbre(ARBRE_UV, MODE_UV)
                lus.append(mb)
            else:
                w, mb = ecrire, segment[y * mbl + x]
                if carte:
                    w.arbre(ARBRE_SEG, probs_seg, mb["seg"])
                if e["saut"] is not None:
                    w.bit(mb["saut"], e["saut"])
                w.arbre(ARBRE_Y, MODE_Y, mb["y"])
                if mb["y"] == B_PRED:
                    for k, m in enumerate(mb["b"]):
                        by, bx = divmod(k, 4)
                        w.arbre(ARBRE_B, MODE_B[haut[4 * x + bx]][gauche[by]], m)
                        haut[4 * x + bx] = gauche[by] = m
                else:
                    haut[4 * x:4 * x + 4] = [IMPLICITE[mb["y"]]] * 4
                    gauche = [IMPLICITE[mb["y"]]] * 4
                w.arbre(ARBRE_UV, MODE_UV, mb["uv"])
    return lus


def valeurs(v, n):
    t = [None if x == "" else int(x) for x in v.split("/")]
    assert len(t) == n, v
    return t


def appliquer(e, mbs, mbl, variante):
    if variante == "-":
        return
    for champ in variante.split(","):
        nom, v = champ.split("=")
        if nom == "netteté":
            e["nettete"] = int(v)
        elif nom in ("niveau", "simple", "q", "espace", "pleine"):
            e[nom] = int(v)
        elif nom == "dq":
            e["dq"] = valeurs(v, 5)
        elif nom == "deltas":
            e["deltas"] = None if v == "non" else [] if v == "inchangées" else valeurs(v, 8)
        elif nom == "segments":
            e["segments"] = {"carte": 1, "donnees": 1, "abs": int(v == "abs"), "q": [None] * 4, "f": [None] * 4, "p": [128, 128, 128]}
        elif nom == "segq":
            e["segments"]["q"] = valeurs(v, 4)
        elif nom == "segf":
            e["segments"]["f"] = valeurs(v, 4)
        elif nom == "motif":
            for i, mb in enumerate(mbs):
                y, x = divmod(i, mbl)
                mb["seg"] = (x + int(v) * y) % 4
        elif nom == "image":
            pass
        elif nom == "rotation":
            for mb in mbs:
                if mb["y"] != B_PRED:
                    mb["y"] = (mb["y"] + int(v)) % 4
                mb["b"] = [(b + int(v)) % 10 for b in mb["b"]]
                mb["uv"] = (mb["uv"] + int(v)) % 4
        elif nom == "saut" and v == "0":
            e["saut"] = None
            for mb in mbs:
                mb["explicite"] = mb["saut"] == 1
                mb["saut"] = 0
        elif nom == "saut":
            if e["saut"] is None:
                e["saut"] = 200
                for mb in mbs:
                    mb["saut"] = 0
        else:
            raise SystemExit(f"champ inconnu : {nom}")


def bloc(c, p, i, ctx):
    """Jetons d'un bloc (ffmpeg : `decode_block_coeffs`) : rang suivant le
    dernier lu, 0 sans aucun."""
    tp = p[BANDE[i]][ctx]
    if not c.bit(tp[0]):
        return 0
    while True:
        if not c.bit(tp[1]):
            i += 1
            if i == 16:
                return 16
            tp = p[BANDE[i]][0]
            continue
        if not c.bit(tp[2]):
            k = 1
        else:
            if not c.bit(tp[3]):
                if c.bit(tp[4]):
                    c.bit(tp[5])
            elif not c.bit(tp[6]):
                if not c.bit(tp[7]):
                    c.bit(CATEGORIES[0][0])
                else:
                    c.bit(CATEGORIES[1][0])
                    c.bit(CATEGORIES[1][1])
            else:
                a = c.bit(tp[8])
                b = c.bit(tp[9 + a])
                for pp in CATEGORIES[2 + 2 * a + b]:
                    c.bit(pp)
            k = 2
        c.bit(128)
        i += 1
        if i == 16:
            return 16
        tp = p[BANDE[i]][k]
        if not c.bit(tp[0]):
            return i


def blocs_du_mb(y_mode):
    """(type de jetons, premier rang, contexte gauche, contexte haut) des blocs."""
    if y_mode != B_PRED:
        yield 1, 0, 8, 8
    for by in range(4):
        for bx in range(4):
            yield (3, 0, by, bx) if y_mode == B_PRED else (0, 1, by, bx)
    for plan in range(2):
        for by in range(2):
            for bx in range(2):
                yield 2, 0, 4 + plan * 2 + by, 4 + plan * 2 + bx


def jetons(parts, e, mbs, mbl, mbh):
    """Décisions du codeur booléen de chaque macrobloc, dans sa partition ; et,
    pour un macrobloc sauté, celles de blocs explicitement vides (mêmes
    contextes après lui que le saut)."""
    p = [[[list(x) for x in b] for b in t] for t in JETONS]
    n = 0
    for i in range(4):
        for j in range(8):
            for k in range(3):
                for m in range(11):
                    if e["jetons"][n] is not None:
                        p[i][j][k][m] = e["jetons"][n]
                    n += 1
    haut = [[0] * 9 for _ in range(mbl)]
    for y in range(mbh):
        c = parts[y % len(parts)]
        gauche = [0] * 9
        for x in range(mbl):
            mb, hn = mbs[y * mbl + x], haut[x]
            c.journal = []
            if mb["saut"]:
                vide = []
                for t, i, g, h in blocs_du_mb(mb["y"]):
                    vide.append((0, p[t][BANDE[i]][gauche[g] + hn[h]][0]))
                    gauche[g] = hn[h] = 0
                mb["vide"] = vide
            else:
                for t, i, g, h in blocs_du_mb(mb["y"]):
                    gauche[g] = hn[h] = int(bloc(c, p[t], i, gauche[g] + hn[h]) > 0)
            mb["jetons"] = c.journal
            c.journal = None
            if mb["saut"]:
                for k in range(8):
                    gauche[k] = hn[k] = 0
                if mb["y"] != B_PRED:
                    gauche[8] = hn[8] = 0


def recoder(d, variante):
    taille = (d[0] | d[1] << 8 | d[2] << 16) >> 5
    l, h = (struct.unpack("<H", d[6:8])[0] & 0x3FFF), (struct.unpack("<H", d[8:10])[0] & 0x3FFF)
    mbl, mbh = (l + 15) // 16, (h + 15) // 16
    c = Lecteur(d[10:10 + taille])
    e = lire_entete(c)
    mbs = macroblocs(c, e, mbl, mbh)
    # Partitions des coefficients : recopiées, ou recodées si des macroblocs
    # sautés deviennent explicites.
    reste = d[10 + taille:]
    np = 1 << e["parts"]
    tailles = [int.from_bytes(reste[3 * k:3 * k + 3], "little") for k in range(np - 1)]
    o = 3 * (np - 1)
    donnees = []
    for t in tailles + [len(reste) - o - sum(tailles)]:
        donnees.append(reste[o:o + t])
        o += t
    jetons([Lecteur(x) for x in donnees], e, mbs, mbl, mbh)
    appliquer(e, mbs, mbl, variante)
    if any(mb.get("explicite") for mb in mbs):
        ecrivains = [Ecrivain() for _ in range(np)]
        for k, mb in enumerate(mbs):
            for b, pr in mb["vide"] if mb.get("explicite") else mb["jetons"]:
                ecrivains[(k // mbl) % np].bit(b, pr)
        donnees = [w.fin() for w in ecrivains]
        reste = b"".join(len(x).to_bytes(3, "little") for x in donnees[:-1]) + b"".join(donnees)
    w = Ecrivain()
    ecrire_entete(w, e)
    macroblocs(None, e, mbl, mbh, ecrire=w, segment=mbs)
    p = w.fin()
    etiquette = (d[0] & 0x1F) | len(p) << 5
    return struct.pack("<I", etiquette)[:3] + d[3:10] + p + reste


def main():
    entrees, sortie, variantes = sys.argv[1].split("+"), sys.argv[2], sys.argv[3:]
    cles, tete = [], None
    for entree in entrees:
        f = Path(entree).read_bytes()
        assert f[:4] == b"DKIF" and (tete is None or f[12:16] == tete[12:16])
        tete = tete or f[:32]
        pos = 32
        while pos + 12 <= len(f):
            n = struct.unpack("<I", f[pos:pos + 4])[0]
            d = f[pos + 12:pos + 12 + n]
            pos += 12 + n
            if d and d[0] & 1 == 0:
                cles.append(d)
    def choisie(i, v):
        k = [int(c[6:]) for c in v.split(",") if c.startswith("image=")]
        return cles[k[0] if k else i % len(cles)]
    images = [recoder(choisie(i, v), v) for i, v in enumerate(variantes)]
    o = bytearray(tete)
    o[24:28] = struct.pack("<I", len(images))
    for i, d in enumerate(images):
        o += struct.pack("<IQ", len(d), i) + d
    Path(sortie).write_bytes(bytes(o))


if __name__ == "__main__":
    main()

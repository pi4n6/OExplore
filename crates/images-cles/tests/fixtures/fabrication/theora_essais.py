#!/usr/bin/env python3
"""Images clés Theora aux en-têtes et aux champs que libtheora n'écrit
jamais, pour les vidéos d'essai de la crate images-cles. libtheora garde
toujours ses tables (limites du filtre, quantificateurs, arbres de Huffman),
une région d'image calée en bas à gauche, l'espace de couleurs non précisé ;
ce script relit les images clés d'un fichier Ogg Theora (en-tête de l'image,
indices de quantification par bloc, puis tous les jetons des coefficients
avec leurs bits de complément, rangés comme le fait le décodeur), change
des champs, puis réécrit en-têtes et images : les jetons restent les mêmes,
seuls changent leur codage (arbres de Huffman, tables choisies, longues fins
de bloc) et ce qui s'en déduit (quantification, filtre, recadrage). Le
ffmpeg ordinaire relit le résultat (attendu.py), qui seul fait foi.

  theora_essais.py entrée.ogv sortie.ogv [en-tête…] -- variante…

En-tête (pour tout le fichier), champs `nom=valeur` séparés par des
virgules, ou `-` :

  region=LxH+X+Y   région d'image (décalage vertical compté depuis le bas)
  espace=0|1|2     aspect=n/d
  filtre=0..7      bits des limites du filtre (0 : pas de filtre ; les
                   limites de libtheora, ramenées à ce nombre de bits)
  quant=autre      six matrices de base, plages de quantification en
                   plusieurs morceaux, recopiées d'un plan à l'autre
  quant=quatre     quatre matrices de base (indices de matrice sur 3 bits,
                   une puissance de deux), plages en morceaux
  echelles=n       échelles AC et DC de tous les quantificateurs portées à
                   n (quantificateurs bornés à 4096 par le décodeur)
  huffman=optimal|profond|graine:k
                   arbres refaits : d'après les jetons (complets), en
                   peigne jusqu'à 31 bits, ou au hasard (tous complets)

Une image par variante, dans l'ordre : les images clés de l'entrée, reprises
en boucle, ou celle que désigne `image=k`. Variante : `nom=valeur` séparés
par des virgules, ou `-` :

  qi=a/b/c        indices de quantification (1 à 3)
  blocs=hasard:k|rangees|long   quantificateur de chaque bloc (au hasard,
                  par rangées de blocs, ou par plages de 4129 et plus)
  tables=dy/dc/ay/ac   arbres choisis (0 à 15)
  fin=infinie     fins de bloc qui terminent l'image remplacées par une seule,
                  codée « jusqu'au bout » (plage 0)
  bourrage=k      k octets au hasard (graine k) après le dernier jeton, que
                  le décodeur ne doit pas lire après une fin « jusqu'au bout »
  type=1          bit de type de codage des images clés à 1 (ignoré)
"""
import random
import sys

# Tables du décodeur (src/tables_theora.rs, relevées dans ffmpeg).
FIN = [(1, 0), (2, 0), (3, 0), (4, 2), (8, 3), (16, 4), (0, 12)]
ZB = [0] * 23 + [1, 2, 3, 4, 5, 6, 10, 1, 2]
ZBITS = [0] * 7 + [3, 6] + [0] * 19 + [2, 3, 0, 1]
CBITS = [0] * 13 + [1, 1, 1, 1, 2, 3, 4, 5, 6, 10, 1, 1, 1, 1, 1, 1, 1, 2, 2]
PLAGE_SB = [1, 3, 3, 4, 4, 6, 6, 6, 6, 8, 8, 8, 8, 8, 8, 8, 8] + [10] * 16 + [6]
HILBERT = [(0, 0), (1, 0), (1, 1), (0, 1), (0, 2), (0, 3), (1, 3), (1, 2), (2, 2), (2, 3), (3, 3), (3, 2), (3, 1), (2, 1), (2, 0), (3, 0)]


class Lecteur:
    def __init__(self, d):
        self.d, self.pos = d, 0

    def bits(self, n):
        v = 0
        for _ in range(n):
            o = self.pos >> 3
            b = (self.d[o] >> (7 - (self.pos & 7))) & 1 if o < len(self.d) else 0
            v = (v << 1) | b
            self.pos += 1
        return v

    def reste(self):
        return len(self.d) * 8 - self.pos


class Ecrivain:
    def __init__(self):
        self.b = []

    def bits(self, v, n):
        for k in range(n - 1, -1, -1):
            self.b.append((v >> k) & 1)

    def octets(self):
        b = self.b + [0] * (-len(self.b) % 8)
        return bytes(int("".join(map(str, b[k:k + 8])), 2) for k in range(0, len(b), 8))


def codes_depuis_longueurs(longueurs):
    """Codes dans l'ordre (ff_vlc_init_from_lengths) : [(code, longueur)]."""
    code, out = 0, []
    for l in longueurs:
        out.append((code >> (32 - l), l))
        code += 1 << (32 - l)
    return out


TABLES = {}


def lire_code(g, codes):
    """Rang du code lu parmi `codes` [(code, longueur)]."""
    v, n = 0, 0
    table = TABLES.get(id(codes))
    if table is None:
        table = TABLES[id(codes)] = {c: i for i, c in enumerate(codes)}
    while n < 33:
        v = (v << 1) | g.bits(1)
        n += 1
        if (v, n) in table:
            return table[(v, n)]
    raise ValueError("code inconnu")


SB_CODES = codes_depuis_longueurs(PLAGE_SB)


def ilog(x):
    return x.bit_length() - 1 if x else 0


# ------------------------------------------------------------ en-têtes


def lire_ident(p):
    g = Lecteur(p)
    g.bits(56)
    e = {"version": g.bits(24), "fmbw": g.bits(16), "fmbh": g.bits(16), "picw": g.bits(24), "pich": g.bits(24),
         "picx": g.bits(8), "picy": g.bits(8), "frn": g.bits(32), "frd": g.bits(32), "parn": g.bits(24), "pard": g.bits(24),
         "cs": g.bits(8), "nombr": g.bits(24), "qual": g.bits(6), "kfgshift": g.bits(5), "pf": g.bits(2), "res": g.bits(3)}
    return e


def ecrire_ident(e):
    w = Ecrivain()
    for c in b"\x80theora":
        w.bits(c, 8)
    for k, n in [("version", 24), ("fmbw", 16), ("fmbh", 16), ("picw", 24), ("pich", 24), ("picx", 8), ("picy", 8), ("frn", 32), ("frd", 32),
                 ("parn", 24), ("pard", 24), ("cs", 8), ("nombr", 24), ("qual", 6), ("kfgshift", 5), ("pf", 2), ("res", 3)]:
        w.bits(e[k], n)
    return w.octets()


def lire_arbre(g, longueur, feuilles):
    if g.bits(1):
        feuilles.append((longueur, g.bits(5)))
    else:
        lire_arbre(g, longueur + 1, feuilles)
        lire_arbre(g, longueur + 1, feuilles)


def lire_setup(p):
    g = Lecteur(p)
    g.bits(56)
    s = {}
    n = g.bits(3)
    s["limites"] = [g.bits(n) for _ in range(64)] if n else [0] * 64
    n = g.bits(4) + 1
    s["ac"] = [g.bits(n) for _ in range(64)]
    n = g.bits(4) + 1
    s["dc"] = [g.bits(n) for _ in range(64)]
    nm = g.bits(9) + 1
    s["matrices"] = [[g.bits(8) for _ in range(64)] for _ in range(nm)]
    s["plages"] = {}  # (inter, plan) -> ("copie", bit) | ("nouvelle", bases, tailles)
    for inter in range(2):
        for plan in range(3):
            nouveau = g.bits(1) if (inter or plan) else 1
            if not nouveau:
                bit = g.bits(1) if inter else 0
                s["plages"][(inter, plan)] = ("copie", bit)
            else:
                bases, tailles, qi = [], [], 0
                while True:
                    bases.append(g.bits(ilog(nm - 1) + 1))
                    if qi >= 63:
                        break
                    t = g.bits(ilog(63 - qi) + 1) + 1
                    tailles.append(t)
                    qi += t
                s["plages"][(inter, plan)] = ("nouvelle", bases, tailles)
    s["huffman"] = []
    for _ in range(80):
        f = []
        lire_arbre(g, 0, f)
        s["huffman"].append(f)
    return s


def ecrire_arbre(w, feuilles):
    """Arbre d'après ses feuilles (longueur, jeton) dans l'ordre du parcours."""
    pile = list(feuilles)

    def noeud(longueur):
        if pile and pile[0][0] == longueur:
            w.bits(1, 1)
            w.bits(pile.pop(0)[1], 5)
        else:
            w.bits(0, 1)
            noeud(longueur + 1)
            noeud(longueur + 1)
    noeud(0)
    assert not pile


def ecrire_setup(s, bits_filtre=None):
    w = Ecrivain()
    for c in b"\x82theora":
        w.bits(c, 8)
    lim = s["limites"]
    n = bits_filtre if bits_filtre is not None else max(1, max(lim).bit_length()) if max(lim) else 0
    w.bits(n, 3)
    if n:
        for x in lim:
            w.bits(x, n)
    for cle in ("ac", "dc"):
        n = max(1, max(s[cle]).bit_length())
        w.bits(n - 1, 4)
        for x in s[cle]:
            w.bits(x, n)
    nm = len(s["matrices"])
    w.bits(nm - 1, 9)
    for m in s["matrices"]:
        for x in m:
            w.bits(x, 8)
    for inter in range(2):
        for plan in range(3):
            q = s["plages"][(inter, plan)]
            if inter or plan:
                w.bits(q[0] == "nouvelle", 1)
            if q[0] == "copie":
                if inter:
                    w.bits(q[1], 1)
            else:
                qi = 0
                for k, b in enumerate(q[1]):
                    w.bits(b, ilog(nm - 1) + 1)
                    if qi >= 63:
                        break
                    w.bits(q[2][k] - 1, ilog(63 - qi) + 1)
                    qi += q[2][k]
    for f in s["huffman"]:
        ecrire_arbre(w, f)
    return w.octets()


# ------------------------------------------------------------ images clés


class Geometrie:
    def __init__(self, e):
        l, h = e["fmbw"] * 16, e["fmbh"] * 16
        sx, sy = {0: (1, 1), 2: (1, 0), 3: (0, 0)}[e["pf"]]
        self.fl = [l // 8, (l // 8) >> sx]
        self.fh = [h // 8, (h // 8) >> sy]
        self.debut = [0, self.fl[0] * self.fh[0], self.fl[0] * self.fh[0] + self.fl[1] * self.fh[1]]
        self.total = self.debut[2] + self.fl[1] * self.fh[1]
        self.ordre, self.par_plan = [], []
        for plan in range(3):
            pl, ph = (l, h) if plan == 0 else (l >> sx, h >> sy)
            f_l, f_h = self.fl[plan > 0], self.fh[plan > 0]
            avant = len(self.ordre)
            for sby in range((ph + 31) // 32):
                for sbx in range((pl + 31) // 32):
                    for hx, hy in HILBERT:
                        x, y = 4 * sbx + hx, 4 * sby + hy
                        if x < f_l and y < f_h:
                            self.ordre.append(self.debut[plan] + y * f_l + x)
            self.par_plan.append(len(self.ordre) - avant)
        # Rangée de blocs de chaque bloc (pour le motif « rangées »).
        self.rangee = {}
        for plan in range(3):
            for f in range(self.debut[plan], self.debut[plan] + self.fl[plan > 0] * self.fh[plan > 0]):
                self.rangee[f] = (f - self.debut[plan]) // self.fl[plan > 0]


def lire_plages_qpi(g, geo, nqps):
    qpi = [0] * geo.total
    restants = geo.total
    for q in range(nqps - 1):
        if restants <= 0:
            break
        i = lus = a_q = 0
        bit = g.bits(1) ^ 1
        plage = 0
        while True:
            bit = g.bits(1) if plage == 4129 else bit ^ 1
            plage = lire_code(g, SB_CODES) + 1
            if plage == 34:
                plage += g.bits(12)
            lus += plage
            if not bit:
                a_q += plage
            j = 0
            while j < plage:
                f = geo.ordre[i]
                if qpi[f] == q:
                    qpi[f] += bit
                    j += 1
                i += 1
            if not (lus < restants and g.reste() > 0):
                break
        restants -= a_q
    return qpi


def ecrire_plages_qpi(w, geo, qpi, nqps):
    actuel = [0] * geo.total
    for q in range(nqps - 1):
        bits = [1 if qpi[f] > q else 0 for f in geo.ordre if actuel[f] == q]
        if not bits:
            break
        plages = []
        for b in bits:
            if plages and plages[-1][0] == b and plages[-1][1] < 4129:
                plages[-1][1] += 1
            else:
                plages.append([b, 1])
        w.bits(plages[0][0], 1)
        prec = None
        for b, n in plages:
            if prec == 4129:
                w.bits(b, 1)
            if n >= 34:
                w.bits(*SB_CODES[33])
                w.bits(n - 34, 12)
            else:
                w.bits(*SB_CODES[n - 1])
            prec = n
        for f in geo.ordre:
            if actuel[f] == q and qpi[f] > q:
                actuel[f] = q + 1


def table_de(rang, plan, idx):
    """Arbre (0 à 79) du jeton de rang `rang` du plan `plan`."""
    dy, dc, ay, ac = idx
    if rang == 0:
        return dy if plan == 0 else dc
    groupe = 16 if rang <= 5 else 32 if rang <= 14 else 48 if rang <= 27 else 64
    return groupe + (ay if plan == 0 else ac)


def lire_jetons(g, geo, huff):
    """Jetons de l'image, dans l'ordre : (rang, plan, jeton, bits du
    coefficient, bits de la plage de zéros), et les quatre tables."""
    out = []
    nombre = [[geo.par_plan[p]] * 64 for p in range(3)]
    fin = 0
    idx = [g.bits(4), g.bits(4), None, None]

    def rang(r, plan, fin):
        n = nombre[plan][r]
        if fin > n:
            ci = finis = n
            fin -= n
        else:
            ci = finis = fin
            fin = 0
        codes = huff[table_de(r, plan, idx)]
        while ci < n and g.reste() > 0:
            j = codes[1][lire_code(g, codes[0])]
            if j <= 6:
                base, b = FIN[j]
                vb = g.bits(b) if b else 0
                out.append((r, plan, j, vb, 0))
                fin = base + vb or 1 << 31
                if fin > n - ci:
                    finis += n - ci
                    fin -= n - ci
                    ci = n
                else:
                    finis += fin
                    ci += fin
                    fin = 0
            else:
                cb = g.bits(CBITS[j]) if CBITS[j] else 0
                zb = g.bits(ZBITS[j]) if ZBITS[j] else 0
                out.append((r, plan, j, cb, zb))
                zeros = min(ZB[j] + zb, 64 - r)
                for i in range(r + 1, min(r + zeros, 63) + 1):
                    nombre[plan][i] -= 1
                ci += 1
        if finis:
            for i in range(r + 1, 64):
                nombre[plan][i] -= finis
        return fin

    fin = rang(0, 0, fin)
    fin = rang(0, 1, fin)
    fin = rang(0, 2, fin)
    idx[2], idx[3] = g.bits(4), g.bits(4)
    for r in range(1, 64):
        for plan in range(3):
            fin = rang(r, plan, fin)
    return out, idx


def ecrire_jetons(w, jetons, idx, huff, fin_infinie):
    if fin_infinie:
        # Fins de bloc qui terminent l'image : une seule, « jusqu'au bout ».
        k = len(jetons)
        while k > 0 and jetons[k - 1][2] <= 6:
            k -= 1
        if k < len(jetons):
            jetons = jetons[:k] + [(jetons[k][0], jetons[k][1], 6, 0, 0)]
    w.bits(idx[0], 4)
    w.bits(idx[1], 4)
    ac_ecrit = False
    for k, (r, plan, j, cb, zb) in enumerate(jetons):
        if r > 0 and not ac_ecrit:
            w.bits(idx[2], 4)
            w.bits(idx[3], 4)
            ac_ecrit = True
        codes, symb = huff[table_de(r, plan, idx)]
        w.bits(*codes[symb.index(j)])
        if j <= 6:
            if FIN[j][1]:
                w.bits(cb, FIN[j][1])
        else:
            if CBITS[j]:
                w.bits(cb, CBITS[j])
            if ZBITS[j]:
                w.bits(zb, ZBITS[j])
    if not ac_ecrit:
        w.bits(idx[2], 4)
        w.bits(idx[3], 4)


def huffman_codes(feuilles):
    l = [x for x in feuilles if x[0] > 0]
    return codes_depuis_longueurs([x[0] for x in l]), [x[1] for x in l]


def lire_image(p, geo, huff):
    g = Lecteur(p)
    assert g.bits(1) == 0 and g.bits(1) == 0, "pas une image clé"
    qis = [g.bits(6)]
    while len(qis) < 3 and g.bits(1):
        qis.append(g.bits(6))
    g.bits(3)
    qpi = lire_plages_qpi(g, geo, len(qis))
    jetons, idx = lire_jetons(g, geo, huff)
    return {"qis": qis, "qpi": qpi, "jetons": jetons, "idx": idx}


def ecrire_image(im, geo, huff, typ=0, fin_infinie=False, bourrage=0):
    w = Ecrivain()
    w.bits(0, 2)
    for k, q in enumerate(im["qis"]):
        w.bits(q, 6)
        if k < 2:
            w.bits(k + 1 < len(im["qis"]), 1)
    w.bits(typ, 1)
    w.bits(0, 2)
    ecrire_plages_qpi(w, geo, im["qpi"], len(im["qis"]))
    ecrire_jetons(w, im["jetons"], im["idx"], huff, fin_infinie)
    rnd = random.Random(bourrage)
    return w.octets() + bytes(rnd.randrange(256) for _ in range(bourrage))


# ------------------------------------------------------------ arbres refaits


def arbre_de_longueurs(longueurs):
    """Feuilles (longueur, jeton) dans l'ordre canonique d'un arbre complet,
    d'après {jeton: longueur} (Kraft = 1)."""
    return sorted(((l, j) for j, l in longueurs.items()), key=lambda x: (x[0], x[1]))


def longueurs_huffman(comptes):
    import heapq
    tas = [(c, i, [j]) for i, (j, c) in enumerate(comptes.items())]
    heapq.heapify(tas)
    longueurs = {j: 0 for j in comptes}
    k = len(tas)
    while len(tas) > 1:
        a, b = heapq.heappop(tas), heapq.heappop(tas)
        for j in a[2] + b[2]:
            longueurs[j] += 1
        heapq.heappush(tas, (a[0] + b[0], k, a[2] + b[2]))
        k += 1
    return longueurs


def valide(feuilles):
    """L'ordre canonique doit être un parcours d'arbre : longueurs croissantes."""
    return all(feuilles[k][0] <= feuilles[k + 1][0] for k in range(len(feuilles) - 1))


def refaire_huffman(mode, images):
    if mode == "profond":
        # Peigne : 1, 2, …, 30, 31, 31 (32 jetons), ordre des jetons tourné.
        out = []
        for t in range(80):
            jetons = [(t + k) % 32 for k in range(32)]
            out.append([(k + 1, jetons[k]) for k in range(31)] + [(31, jetons[31])])
        return out
    if mode == "optimal":
        comptes = [dict.fromkeys(range(32), 1) for _ in range(80)]
        for im in images:
            for (r, plan, j, _, _) in im["jetons"]:
                comptes[table_de(r, plan, im["idx"])][j] += 50
        out = []
        for c in comptes:
            l = longueurs_huffman(c)
            while max(l.values()) > 31:
                c = {j: x + 1000 for j, x in c.items()}
                l = longueurs_huffman(c)
            out.append(arbre_de_longueurs(l))
        return out
    if mode.startswith("graine:"):
        rnd = random.Random(int(mode.split(":")[1]))
        out = []
        for _ in range(80):
            c = {j: rnd.randint(1, 1000) for j in range(32)}
            out.append(arbre_de_longueurs(longueurs_huffman(c)))
        return out
    raise SystemExit(f"huffman={mode} inconnu")


def quant_autre(s):
    """Six matrices de base et plages en morceaux, avec recopies."""
    m = s["matrices"]
    base = [m[0], m[1 % len(m)], m[2 % len(m)]]
    nouvelles = base + [[max(1, min(255, (x * 3) // 2)) for x in base[0]], [max(1, x // 2) for x in base[1]], [max(1, 255 - x) for x in base[2]]]
    s["matrices"] = nouvelles
    s["plages"] = {
        (0, 0): ("nouvelle", [0, 3, 0, 3], [10, 20, 33]),
        (0, 1): ("nouvelle", [1, 4, 1], [40, 23]),
        (0, 2): ("copie", 0),
        (1, 0): ("nouvelle", [2, 5, 2, 5, 2], [1, 1, 30, 31]),
        (1, 1): ("copie", 1),
        (1, 2): ("copie", 0),
    }


def quant_quatre(s):
    """Quatre matrices de base : ffmpeg lit les indices de matrice sur
    av_log2(nm - 1) + 1 bits, soit 2 pour 4 matrices (3 pour qui compterait
    av_log2(nm) + 1) ; plages en morceaux."""
    m = s["matrices"]
    base = [m[0], m[1 % len(m)], m[2 % len(m)]]
    s["matrices"] = base + [[max(1, min(255, x + 9)) for x in base[0]]]
    s["plages"] = {
        (0, 0): ("nouvelle", [0, 3, 1, 3], [7, 30, 26]),
        (0, 1): ("nouvelle", [1, 3, 2], [21, 42]),
        (0, 2): ("copie", 0),
        (1, 0): ("nouvelle", [2, 3], [63]),
        (1, 1): ("copie", 1),
        (1, 2): ("copie", 0),
    }


# ------------------------------------------------------------ Ogg


def crc_ogg(d):
    crc = 0
    for b in d:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def page(serie, sequence, granule, drapeaux, paquet):
    segments = [255] * (len(paquet) // 255) + [len(paquet) % 255]
    assert len(segments) <= 255
    h = b"OggS\0" + bytes([drapeaux]) + granule.to_bytes(8, "little") + serie.to_bytes(4, "little") + sequence.to_bytes(4, "little") + b"\0\0\0\0" + bytes([len(segments)]) + bytes(segments)
    p = bytearray(h + paquet)
    p[22:26] = crc_ogg(bytes(p)).to_bytes(4, "little")
    return bytes(p)


def ecrire_ogg(chemin, entetes, images, kfgshift):
    serie = 0x7E0A1E05
    out = b""
    seq = 0
    for k, e in enumerate(entetes):
        out += page(serie, seq, 0, 2 if k == 0 else 0, e)
        seq += 1
    for k, im in enumerate(images):
        # Les paquets plus longs que 255 segments sont découpés en pages.
        morceaux = [im[o:o + 255 * 254] for o in range(0, len(im), 255 * 254)] or [b""]
        for m, x in enumerate(morceaux):
            dernier = m == len(morceaux) - 1
            # Pages intermédiaires : paquet non terminé (dernier segment 255).
            if dernier:
                pg = page(serie, seq, k << kfgshift, (1 if m else 0) | (4 if k == len(images) - 1 else 0), x)
            else:
                segs = [255] * 254
                h = b"OggS\0" + bytes([1 if m else 0]) + (2**64 - 1).to_bytes(8, "little") + serie.to_bytes(4, "little") + seq.to_bytes(4, "little") + b"\0\0\0\0" + bytes([254]) + bytes(segs)
                pg = bytearray(h + x)
                pg[22:26] = crc_ogg(bytes(pg)).to_bytes(4, "little")
                pg = bytes(pg)
            out += pg
            seq += 1
    open(chemin, "wb").write(out)


def champs(texte):
    if texte == "-":
        return {}
    return dict(x.split("=", 1) for x in texte.split(","))


def main():
    a = sys.argv[1:]
    entree, sortie = a[0], a[1]
    k = a.index("--")
    entete_opts = {}
    for x in a[2:k]:
        entete_opts.update(champs(x))
    variantes = [champs(x) for x in a[k + 1:]]
    sys.path.insert(0, __import__("os").path.dirname(__file__))
    paquets = lire_paquets(entree)
    ident, comment, setup = paquets[0], paquets[1], paquets[2]
    e = lire_ident(ident)
    s = lire_setup(setup)
    geo = Geometrie(e)
    huff_in = [huffman_codes(f) for f in s["huffman"]]
    cles = [lire_image(p, geo, huff_in) for p in paquets[3:] if p and p[0] & 0xC0 == 0]
    # En-tête du fichier.
    if "region" in entete_opts:
        r = entete_opts["region"]
        lh, xy = r.split("+", 1)
        e["picw"], e["pich"] = map(int, lh.split("x"))
        e["picx"], e["picy"] = map(int, xy.split("+"))
    if "espace" in entete_opts:
        e["cs"] = int(entete_opts["espace"])
    if "aspect" in entete_opts:
        e["parn"], e["pard"] = map(int, entete_opts["aspect"].split("/"))
    bits_filtre = None
    if "filtre" in entete_opts:
        bits_filtre = int(entete_opts["filtre"])
        m = (1 << bits_filtre) - 1
        s["limites"] = [min(m, x * (2 if bits_filtre >= 6 else 1)) for x in s["limites"]] if bits_filtre else [0] * 64
    if entete_opts.get("quant") == "autre":
        quant_autre(s)
    elif entete_opts.get("quant") == "quatre":
        quant_quatre(s)
    elif "quant" in entete_opts:
        raise SystemExit("quant=" + entete_opts["quant"])
    if "echelles" in entete_opts:
        n = int(entete_opts["echelles"])
        s["ac"] = [n] * 64
        s["dc"] = [n] * 64
    if "huffman" in entete_opts:
        s["huffman"] = refaire_huffman(entete_opts["huffman"], cles)
        assert all(valide(f) for f in s["huffman"])
    huff_out = [huffman_codes(f) for f in s["huffman"]]
    images = []
    for n, v in enumerate(variantes):
        im = dict(cles[int(v["image"]) if "image" in v else n % len(cles)])
        im["jetons"] = list(im["jetons"])
        if "qi" in v:
            im["qis"] = [int(x) for x in v["qi"].split("/")]
        nq = len(im["qis"])
        if "blocs" in v:
            b = v["blocs"]
            if b.startswith("hasard"):
                rnd = random.Random(int(b.split(":")[1]))
                im["qpi"] = [rnd.randrange(nq) for _ in range(geo.total)]
            elif b == "rangees":
                im["qpi"] = [geo.rangee[f] % nq for f in range(geo.total)]
            elif b == "long":
                # Plages de 4129 blocs et plus dans l'ordre de codage.
                q = [0] * geo.total
                for rang_, f in enumerate(geo.ordre):
                    q[f] = (rang_ // 4129) % nq if rang_ < 2 * 4129 else (nq - 1)
                im["qpi"] = q
            else:
                raise SystemExit(f"blocs={b}")
        else:
            im["qpi"] = [min(x, nq - 1) for x in im["qpi"]]
        if "tables" in v:
            im["idx"] = [int(x) for x in v["tables"].split("/")]
        images.append(ecrire_image(im, geo, huff_out, int(v.get("type", 0)), v.get("fin") == "infinie", int(v.get("bourrage", 0))))
    ecrire_ogg(sortie, [ecrire_ident(e), comment, ecrire_setup(s, bits_filtre)], images, e["kfgshift"])


def lire_paquets(chemin):
    d = open(chemin, "rb").read()
    pos, serie, cur, out = 0, None, b"", []
    while pos + 27 <= len(d) and d[pos:pos + 4] == b"OggS":
        n = d[pos + 26]
        segs = d[pos + 27:pos + 27 + n]
        s = int.from_bytes(d[pos + 14:pos + 18], "little")
        corps = pos + 27 + n
        if serie is None:
            serie = s
        if s == serie:
            o = corps
            for l in segs:
                cur += d[o:o + l]
                o += l
                if l < 255:
                    out.append(cur)
                    cur = b""
        pos = corps + sum(segs)
    return out


if __name__ == "__main__":
    main()

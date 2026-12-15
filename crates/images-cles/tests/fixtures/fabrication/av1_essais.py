#!/usr/bin/env python3
"""Images AV1 aux en-têtes que libaom n'écrit pas (ou pas sur une image
clé), pour les vidéos d'essai de la crate images-cles. L'en-tête de
séquence et l'en-tête d'image (non compressés) sont relus pour chaque image
clé d'un fichier IVF de libaom, changés, puis réécrits ; les tuiles, codées
arithmétiquement, sont recopiées telles quelles. Les champs changés ne
touchent pas à la lecture des tuiles : filtre de boucle, CDEF, écarts de
quantification, matrices de quantification, taille rendue, suréchantillonnage
horizontal (superres : l'image d'entrée a la largeur réduite, sans
restauration ni copie intra), en-tête de séquence réduit (image fixe),
identifiants d'image, modèle de décodeur et points de fonctionnement,
couches de l'extension d'OBU, image intra-seule, découpage des tuiles en
plusieurs groupes, OBU sans champ de taille, OBU de bourrage, de métadonnées
et en-tête redondant. Le ffmpeg ordinaire relit le résultat (attendu.py),
qui seul fait foi.

  av1_essais.py entrée.ivf[+entrée.ivf…] sortie.ivf variante…

Une image (un paquet) par variante, dans l'ordre : l'image clé `image=k` des
entrées mises bout à bout (à partir de 0 ; 0 par défaut). Une variante : des champs
`nom=valeur` séparés par des virgules, ou `-` (inchangée) :

  niveaux=a/b/c/d (filtre de boucle, 0..63 ; c et d lus si a ou b non nul)
  netteté=0..7  deltas=non | r (correction des blocs intra, −63..63)
  cdef=amorti/yp/ys/up/us (3..6, 0..15, 0..3 codés : 3 vaut 4 ; toutes
      les entrées)
  dq=ydc/udc/uac/vdc/vac (−63..63 ; Cb et Cr différents : séparés dans la
      séquence)  qm=y/u/v (0..15 ; matrices de quantification)
  grain=chroma (grain de film des seules chrominances, 4:4:4 ou 4:2:2 ;
      l'entrée en a déjà)  grain=restreint (bornage à la plage restreinte)
  q=0..255 (base_q_idx, dans le même contexte des coefficients ; 0 avec dq
      non nul : image avec perte)
  rendu=LxH  superres=9..16 (dénominateur ; largeur rendue recalculée, ou
      `largeur=` : celle-ci, la largeur réduite étant d'au moins 16)
  réduit=1 (en-tête de séquence réduit, image fixe)
  ids=1 (identifiants d'image)  modèle=1 (horloge, modèle de décodeur,
      instants et temps de retrait)  ops=idc/idc… (points de
      fonctionnement ; le premier choisit les couches décodées)
  couches=t/s (extension des OBU d'image)  parasite=t/s/k (OBU d'image
      de l'image clé k placée avant, dans les couches t et s : hors du
      point de fonctionnement, elle doit être ignorée)
  intra=1 (image intra-seule montrée)  groupes=n (tuiles en n groupes)
  sanstaille=1 (dernière OBU sans champ de taille)  bourrage=1 (OBU de
      bourrage, de métadonnées et en-tête redondant)
"""
import struct
import sys


def lire_ivf(chemin):
    d = open(chemin, "rb").read()
    if d[:4] != b"DKIF":
        sys.exit("pas un fichier IVF")
    o, paquets = struct.unpack("<H", d[6:8])[0], []
    while o + 12 <= len(d):
        n = struct.unpack("<I", d[o:o + 4])[0]
        paquets.append(d[o + 12:o + 12 + n])
        o += 12 + n
    return d[:32], paquets


class Lecteur:
    def __init__(self, d):
        self.d, self.p = d, 0

    def f(self, n):
        v = 0
        for _ in range(n):
            v = (v << 1) | ((self.d[self.p >> 3] >> (7 - (self.p & 7))) & 1)
            self.p += 1
        return v

    def su(self, n):
        v = self.f(n)
        return v - (1 << n) if v >> (n - 1) else v

    def ns(self, n):
        w = n.bit_length()
        m = (1 << w) - n
        v = self.f(w - 1)
        return v if v < m else (v << 1) - m + self.f(1)

    def uvlc(self):
        z = 0
        while not self.f(1):
            z += 1
        return self.f(z) + (1 << z) - 1

    def brut(self, debut):
        """Bits lus depuis `debut`, en liste."""
        return [(self.d[k >> 3] >> (7 - (k & 7))) & 1 for k in range(debut, self.p)]


class Ecrivain:
    def __init__(self):
        self.b = []

    def f(self, n, v):
        assert 0 <= v < (1 << n) or n == 0 and v == 0, (n, v)
        self.b += [(v >> (n - 1 - k)) & 1 for k in range(n)]

    def su(self, n, v):
        self.f(n, v & ((1 << n) - 1))

    def uvlc(self, v):
        v += 1
        z = v.bit_length() - 1
        self.f(z, 0)
        self.f(1, 1)
        self.f(z, v - (1 << z))

    def octets(self, fin=True):
        b = self.b + ([1] if fin else [])
        b += [0] * (-len(b) % 8)
        return bytes(int("".join(map(str, b[k:k + 8])), 2) for k in range(0, len(b), 8))


def leb128(v):
    o = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        o.append(b | (0x80 if v else 0))
        if not v:
            return bytes(o)


def obus(d):
    o, v = 0, []
    while o < len(d):
        h = d[o]
        o += 1
        typ, ext = (h >> 3) & 15, None
        if h & 4:
            ext = (d[o] >> 5, (d[o] >> 3) & 3)
            o += 1
        n = 0
        if h & 2:
            k = 0
            while True:
                b = d[o]
                o += 1
                n |= (b & 0x7F) << (7 * k)
                k += 1
                if not b & 0x80:
                    break
        else:
            n = len(d) - o
        v.append((typ, ext, d[o:o + n]))
        o += n
    return v


def obu(typ, charge, ext=None, taille=True):
    h = bytes([(typ << 3) | (4 if ext else 0) | (2 if taille else 0)])
    if ext:
        h += bytes([(ext[0] << 5) | (ext[1] << 3)])
    return h + (leb128(len(charge)) if taille else b"") + charge


# ------------------------------------------------------------ séquence

def lire_sequence(d):
    r = Lecteur(d)
    s = {"profil": r.f(3), "fixe": r.f(1), "reduit": r.f(1)}
    s["horloge"] = s["modele"] = None
    s["ops"] = []
    s["delai_initial"] = 0
    if s["reduit"]:
        s["ops"] = [{"idc": 0, "niveau": r.f(5)}]
    else:
        if r.f(1):
            h = {"unites": r.f(32), "echelle": r.f(32), "egal": r.f(1)}
            if h["egal"]:
                h["ticks"] = r.uvlc()
            s["horloge"] = h
            if r.f(1):
                s["modele"] = {"delai": r.f(5), "tick": r.f(32), "retrait": r.f(5), "presentation": r.f(5)}
        s["delai_initial"] = r.f(1)
        for _ in range(r.f(5) + 1):
            op = {"idc": r.f(12), "niveau": r.f(5)}
            if op["niveau"] > 7:
                op["tier"] = r.f(1)
            if s["modele"]:
                op["modele"] = r.f(1)
                if op["modele"]:
                    n = s["modele"]["delai"] + 1
                    op["tampons"] = (r.f(n), r.f(n), r.f(1))
            if s["delai_initial"]:
                op["di"] = r.f(1)
                if op["di"]:
                    op["di_val"] = r.f(4)
            s["ops"].append(op)
    s["bl"], s["bh"] = r.f(4), r.f(4)
    s["lmax"], s["hmax"] = r.f(s["bl"] + 1), r.f(s["bh"] + 1)
    s["ids"] = None
    if not s["reduit"] and r.f(1):
        s["ids"] = (r.f(4), r.f(3))
    s["sb128"], s["filtre_intra"], s["bord"] = r.f(1), r.f(1), r.f(1)
    s["ordre"] = 0
    s["ecran"], s["mv_entier"] = 2, 2
    if not s["reduit"]:
        s["inter"] = r.f(4)
        s["ordre"] = r.f(1)
        if s["ordre"]:
            s["ordre_opts"] = r.f(2)
        s["choix_ecran"] = r.f(1)
        if not s["choix_ecran"]:
            s["ecran"] = r.f(1)
        if s["ecran"] > 0:
            s["choix_mv"] = r.f(1)
            if not s["choix_mv"]:
                s["mv_entier"] = r.f(1)
        if s["ordre"]:
            s["bits_ordre"] = r.f(3) + 1
    s["superres"], s["cdef"], s["lr"] = r.f(1), r.f(1), r.f(1)
    debut = r.p
    hbd = r.f(1)
    bd = 8
    if s["profil"] == 2 and hbd:
        bd = 12 if r.f(1) else 10
    elif hbd:
        bd = 10
    mono = 0 if s["profil"] == 1 else r.f(1)
    cp = tc = mc = 2
    if r.f(1):
        cp, tc, mc = r.f(8), r.f(8), r.f(8)
    ssx = ssy = 1
    if mono:
        r.f(1)
    elif cp == 1 and tc == 13 and mc == 0:
        ssx = ssy = 0
    else:
        r.f(1)
        if s["profil"] == 1:
            ssx = ssy = 0
        elif s["profil"] == 2:
            if bd == 12:
                ssx = r.f(1)
                ssy = r.f(1) if ssx else 0
            else:
                ssy = 0
        if ssx and ssy:
            r.f(2)
    s["uv_separe_pos"] = None
    if not mono:
        s["uv_separe_pos"] = r.p - debut
        r.f(1)
    s["couleurs"] = r.brut(debut)
    s["mono"], s["ssx"], s["ssy"], s["bd"] = mono, ssx, ssy, bd
    s["grain"] = r.f(1)
    return s


def ecrire_sequence(s):
    w = Ecrivain()
    w.f(3, s["profil"])
    w.f(1, s["fixe"])
    w.f(1, s["reduit"])
    if s["reduit"]:
        w.f(5, s["ops"][0]["niveau"])
    else:
        w.f(1, s["horloge"] is not None)
        if s["horloge"]:
            h = s["horloge"]
            w.f(32, h["unites"])
            w.f(32, h["echelle"])
            w.f(1, h["egal"])
            if h["egal"]:
                w.uvlc(h["ticks"])
            w.f(1, s["modele"] is not None)
            if s["modele"]:
                m = s["modele"]
                w.f(5, m["delai"])
                w.f(32, m["tick"])
                w.f(5, m["retrait"])
                w.f(5, m["presentation"])
        w.f(1, s["delai_initial"])
        w.f(5, len(s["ops"]) - 1)
        for op in s["ops"]:
            w.f(12, op["idc"])
            w.f(5, op["niveau"])
            if op["niveau"] > 7:
                w.f(1, op.get("tier", 0))
            if s["modele"]:
                w.f(1, op.get("modele", 0))
                if op.get("modele"):
                    n = s["modele"]["delai"] + 1
                    a, b, c = op["tampons"]
                    w.f(n, a)
                    w.f(n, b)
                    w.f(1, c)
            if s["delai_initial"]:
                w.f(1, op.get("di", 0))
                if op.get("di"):
                    w.f(4, op["di_val"])
    w.f(4, s["bl"])
    w.f(4, s["bh"])
    w.f(s["bl"] + 1, s["lmax"])
    w.f(s["bh"] + 1, s["hmax"])
    if not s["reduit"]:
        w.f(1, s["ids"] is not None)
        if s["ids"]:
            w.f(4, s["ids"][0])
            w.f(3, s["ids"][1])
    w.f(1, s["sb128"])
    w.f(1, s["filtre_intra"])
    w.f(1, s["bord"])
    if not s["reduit"]:
        w.f(4, s["inter"])
        w.f(1, s["ordre"])
        if s["ordre"]:
            w.f(2, s["ordre_opts"])
        w.f(1, s["choix_ecran"])
        if not s["choix_ecran"]:
            w.f(1, s["ecran"])
        if s["ecran"] > 0:
            w.f(1, s["choix_mv"])
            if not s["choix_mv"]:
                w.f(1, s["mv_entier"])
        if s["ordre"]:
            w.f(3, s["bits_ordre"] - 1)
    w.f(1, s["superres"])
    w.f(1, s["cdef"])
    w.f(1, s["lr"])
    w.b += s["couleurs"]
    w.f(1, s["grain"])
    return w.octets()


# ------------------------------------------------------------ image

def id_len(s):
    return s["ids"][0] + 2 + s["ids"][1] + 1 if s["ids"] else 0


def lire_image(s, d, ext):
    """En-tête d'une image intra : champs, position de fin (bits)."""
    r = Lecteur(d)
    f = {}
    if s["reduit"]:
        f["type"], f["montree"] = 0, 1
    else:
        assert r.f(1) == 0, "réaffichage"
        f["type"], f["montree"] = r.f(2), r.f(1)
        assert f["type"] in (0, 2), "image non intra"
        if f["montree"] and s["modele"] and not s["horloge"]["egal"]:
            f["instant"] = r.f(s["modele"]["presentation"] + 1)
        if not f["montree"]:
            f["montrable"] = r.f(1)
        if not (f["type"] == 0 and f["montree"]):
            f["resilient"] = r.f(1)
    f["sans_maj"] = r.f(1)
    f["ecran"] = r.f(1) if s["ecran"] == 2 else s["ecran"]
    if f["ecran"] and s["mv_entier"] == 2:
        f["mv_entier"] = r.f(1)
    if s["ids"]:
        f["id"] = r.f(id_len(s))
    f["taille"] = 0 if s["reduit"] else r.f(1)
    f["ordre"] = r.f(s.get("bits_ordre", 0)) if s["ordre"] else 0
    if s["modele"]:
        f["retraits"] = r.f(1)
        assert not f["retraits"], "temps de retrait"
    if not (f["type"] == 0 and f["montree"]):
        f["rafraichir"] = r.f(8)
        if f["rafraichir"] != 0xFF and f.get("resilient") and s["ordre"]:
            f["ordres"] = [r.f(s["bits_ordre"]) for _ in range(8)]
    if f["taille"]:
        f["l"], f["h"] = r.f(s["bl"] + 1), r.f(s["bh"] + 1)
    if s["superres"]:
        f["superres"] = r.f(1)
        assert not f["superres"], "superres en entrée"
    f["rendu"] = None
    if r.f(1):
        f["rendu"] = (r.f(16), r.f(16))
    f["intrabc"] = r.f(1) if f["ecran"] else 0
    if not (s["reduit"] or f["sans_maj"]):
        f["sans_maj_fin"] = r.f(1)
    # tile_info : recopié ; on garde le nombre de tuiles et la taille des tailles.
    debut = r.p
    l = (f["l"] if f["taille"] else s["lmax"]) + 1
    h = (f["h"] if f["taille"] else s["hmax"]) + 1
    mic, mir = 2 * ((l + 7) >> 3), 2 * ((h + 7) >> 3)
    dec = 5 if s["sb128"] else 4
    sbc, sbr = (mic + (1 << dec) - 1) >> dec, (mir + (1 << dec) - 1) >> dec
    t_sb = dec + 2
    lmax_sb = 4096 >> t_sb
    aire = (4096 * 2304) >> (2 * t_sb)

    def tl2(b, c):
        k = 0
        while (b << k) < c:
            k += 1
        return k
    minlc, maxlc, maxlr = tl2(lmax_sb, sbc), tl2(1, min(sbc, 64)), tl2(1, min(sbr, 64))
    minl = max(minlc, tl2(aire, sbr * sbc))
    if r.f(1):
        lc = minlc
        while lc < maxlc and r.f(1):
            lc += 1
        lr = max(minl - lc, 0)
        while lr < maxlr and r.f(1):
            lr += 1
        larg, haut = (sbc + (1 << lc) - 1) >> lc, (sbr + (1 << lr) - 1) >> lr
        ncol, nlig = -(-sbc // larg), -(-sbr // haut)
    else:
        large, deb, ncol = 0, 0, 0
        while deb < sbc:
            n = r.ns(min(sbc - deb, lmax_sb)) + 1
            large, deb, ncol = max(large, n), deb + n, ncol + 1
        lc = tl2(1, ncol)
        aire = (sbr * sbc) >> (minl + 1) if minl > 0 else sbr * sbc
        hmax = max(aire // large, 1)
        deb, nlig = 0, 0
        while deb < sbr:
            deb += r.ns(min(sbr - deb, hmax)) + 1
            nlig += 1
        lr = tl2(1, nlig)
    f["tuiles"], f["log2"], f["octets_taille"] = ncol * nlig, lc + lr, 4
    if lc + lr > 0:
        r.f(lc + lr)
        f["octets_taille"] = r.f(2) + 1
    f["info_tuiles"] = r.brut(debut)
    f["q"] = r.f(8)

    def dq():
        return r.su(7) if r.f(1) else 0
    f["dq"] = [dq(), 0, 0, 0, 0]
    if not s["mono"]:
        diff = r.f(1) if s["uv_separe_pos"] is not None and sequence_uv_separe(s) else 0
        f["dq"][1], f["dq"][2] = dq(), dq()
        f["dq"][3:5] = [dq(), dq()] if diff else f["dq"][1:3]
    f["qm"] = None
    if r.f(1):
        y, u = r.f(4), r.f(4)
        v = r.f(4) if sequence_uv_separe(s) else u
        f["qm"] = (y, u, v)
    debut = r.p
    seg = r.f(1)
    seg_actif = [[0] * 8 for _ in range(8)]
    seg_val = [[0] * 8 for _ in range(8)]
    if seg:
        bits, signe = (8, 6, 6, 6, 6, 3, 0, 0), (1, 1, 1, 1, 1, 0, 0, 0)
        for i in range(8):
            for j in range(8):
                if r.f(1):
                    seg_actif[i][j] = 1
                    seg_val[i][j] = r.su(1 + bits[j]) if signe[j] else r.f(bits[j])
    f["segments"] = r.brut(debut)
    debut = r.p
    dqp = r.f(1) if f["q"] > 0 else 0
    if dqp:
        r.f(2)
        if not f["intrabc"] and r.f(1):
            r.f(3)
    f["deltas_bloc"] = r.brut(debut)
    # CodedLossless (segments compris).
    f["sans_perte"] = all((min(255, max(0, f["q"] + seg_val[k][0])) if seg and seg_actif[k][0] else f["q"]) == 0 for k in range(8)) and not any(f["dq"])
    sl = f["sans_perte"]
    f["niveaux"] = None
    if not (sl or f["intrabc"]):
        n = [r.f(6), r.f(6), 0, 0]
        if not s["mono"] and (n[0] or n[1]):
            n[2], n[3] = r.f(6), r.f(6)
        f["niveaux"], f["nettete"] = n, r.f(3)
        f["deltas"] = None
        if r.f(1):
            maj = r.f(1)
            f["deltas"] = {"maj": maj}
            if maj:
                f["deltas"]["ref"] = [r.su(7) if r.f(1) else None for _ in range(8)]
                f["deltas"]["mode"] = [r.su(7) if r.f(1) else None for _ in range(2)]
    f["cdef"] = None
    if not (sl or f["intrabc"] or not s["cdef"]):
        amorti, bits = r.f(2) + 3, r.f(2)
        e = []
        for _ in range(1 << bits):
            e.append((r.f(4), r.f(2)) + ((r.f(4), r.f(2)) if not s["mono"] else ()))
        f["cdef"] = (amorti, bits, e)
    debut = r.p
    if not (sl or f["intrabc"] or not s["lr"]):
        types = [r.f(2) for _ in range(1 if s["mono"] else 3)]
        f["lr_types"] = types
        if any(types):
            if s["sb128"]:
                r.f(1)
            elif r.f(1):
                r.f(1)
            if s["ssx"] and s["ssy"] and any(types[1:]):
                r.f(1)
    f["lr"] = r.brut(debut)
    f["tx"] = r.brut(r.p) if sl else [r.f(1)]
    f["tx_reduit"] = r.f(1)
    debut = r.p
    if s["grain"] and (f["montree"] or f.get("montrable")) and r.f(1):
        sauter_grain(r, s, f)
    f["grain"] = r.brut(debut)
    return f, r.p


def sauter_grain(r, s, f):
    """film_grain_params après apply_grain, recopiés tels quels."""
    r.f(16)
    if f["type"] == 1:
        r.f(1)
    ny = r.f(4)
    r.f(16 * ny)
    cfl = 0 if s["mono"] else r.f(1)
    ncb = ncr = 0
    if not (s["mono"] or cfl or (s["ssx"] and s["ssy"] and ny == 0)):
        ncb = r.f(4)
        r.f(16 * ncb)
        ncr = r.f(4)
        r.f(16 * ncr)
    r.f(2)
    lag = r.f(2)
    npos = 2 * lag * (lag + 1)
    if ny:
        r.f(8 * npos)
    nc = npos + (1 if ny else 0)
    if cfl or ncb:
        r.f(8 * nc)
    if cfl or ncr:
        r.f(8 * nc)
    r.f(4)
    if ncb:
        r.f(25)
    if ncr:
        r.f(25)
    r.f(2)


def sequence_uv_separe(s):
    return s["couleurs"][s["uv_separe_pos"]] if s["uv_separe_pos"] is not None else 0


def ecrire_image(s, f, ext):
    w = Ecrivain()
    if not s["reduit"]:
        w.f(1, 0)
        w.f(2, f["type"])
        w.f(1, f["montree"])
        if f["montree"] and s["modele"] and not s["horloge"]["egal"]:
            w.f(s["modele"]["presentation"] + 1, f.get("instant", 0))
        if not f["montree"]:
            w.f(1, f.get("montrable", 0))
        if not (f["type"] == 0 and f["montree"]):
            w.f(1, f.get("resilient", 0))
    w.f(1, f["sans_maj"])
    if s["ecran"] == 2:
        w.f(1, f["ecran"])
    if f["ecran"] and s["mv_entier"] == 2:
        w.f(1, f.get("mv_entier", 1))
    if s["ids"]:
        w.f(id_len(s), f.get("id", 0))
    if not s["reduit"]:
        w.f(1, f["taille"])
    if s["ordre"]:
        w.f(s["bits_ordre"], f["ordre"])
    if s["modele"]:
        w.f(1, 1 if f.get("retraits_val") else 0)
        if f.get("retraits_val"):
            t, sp = ext or (0, 0)
            for op in s["ops"]:
                if op.get("modele"):
                    idc = op["idc"]
                    if idc == 0 or ((idc >> t) & 1 and (idc >> (sp + 8)) & 1):
                        w.f(s["modele"]["retrait"] + 1, f["retraits_val"] & ((1 << (s["modele"]["retrait"] + 1)) - 1))
    if not (f["type"] == 0 and f["montree"]):
        w.f(8, f.get("rafraichir", 0xFF))
        if f.get("rafraichir", 0xFF) != 0xFF and f.get("resilient") and s["ordre"]:
            for v in f.get("ordres", [0] * 8):
                w.f(s["bits_ordre"], v)
    if f["taille"]:
        w.f(s["bl"] + 1, f["l"])
        w.f(s["bh"] + 1, f["h"])
    if s["superres"]:
        w.f(1, 1 if f.get("denom") else 0)
        if f.get("denom"):
            w.f(3, f["denom"] - 9)
    w.f(1, f["rendu"] is not None)
    if f["rendu"]:
        w.f(16, f["rendu"][0])
        w.f(16, f["rendu"][1])
    if f["ecran"] and not f.get("denom"):
        w.f(1, f["intrabc"])
    if not (s["reduit"] or f["sans_maj"]):
        w.f(1, f["sans_maj_fin"])
    w.b += f["info_tuiles"]
    w.f(8, f["q"])

    def dq(v):
        w.f(1, v != 0)
        if v:
            w.su(7, v)
    dq(f["dq"][0])
    if not s["mono"]:
        diff = f["dq"][1:3] != f["dq"][3:5]
        if sequence_uv_separe(s):
            w.f(1, diff)
        else:
            assert not diff, "Cb et Cr séparés sans separate_uv_delta_q"
        dq(f["dq"][1])
        dq(f["dq"][2])
        if diff:
            dq(f["dq"][3])
            dq(f["dq"][4])
    w.f(1, f["qm"] is not None)
    if f["qm"]:
        w.f(4, f["qm"][0])
        w.f(4, f["qm"][1])
        if sequence_uv_separe(s):
            w.f(4, f["qm"][2])
        else:
            assert f["qm"][2] == f["qm"][1]
    w.b += f["segments"] + f["deltas_bloc"]
    if f["niveaux"] is not None:
        n = f["niveaux"]
        w.f(6, n[0])
        w.f(6, n[1])
        if not s["mono"] and (n[0] or n[1]):
            w.f(6, n[2])
            w.f(6, n[3])
        w.f(3, f["nettete"])
        w.f(1, f["deltas"] is not None)
        if f["deltas"] is not None:
            w.f(1, f["deltas"]["maj"])
            if f["deltas"]["maj"]:
                for v in f["deltas"]["ref"] + f["deltas"]["mode"]:
                    w.f(1, v is not None)
                    if v is not None:
                        w.su(7, v)
    if f["cdef"] is not None:
        amorti, bits, e = f["cdef"]
        w.f(2, amorti - 3)
        w.f(2, bits)
        for x in e:
            w.f(4, x[0])
            w.f(2, x[1])
            if not s["mono"]:
                w.f(4, x[2])
                w.f(2, x[3])
    w.b += f["lr"] + f["tx"]
    w.f(1, f["tx_reduit"])
    w.b += f["grain"]
    return w


def appliquer(s, f, v):
    """Champs d'une variante sur la séquence s et l'image f."""
    for cle, val in v.items():
        if cle == "niveaux":
            assert f["niveaux"] is not None
            f["niveaux"] = [int(x) for x in val.split("/")]
            if not (f["niveaux"][0] or f["niveaux"][1]):
                f["niveaux"][2:] = [0, 0]
        elif cle == "netteté":
            f["nettete"] = int(val)
        elif cle == "deltas":
            f["deltas"] = None if val == "non" else {"maj": 1, "ref": [int(val)] + [None] * 7, "mode": [None, None]}
        elif cle == "cdef":
            a, yp, ys, up, us = (int(x) for x in val.split("/"))
            amorti, bits, e = f["cdef"]
            f["cdef"] = (a, bits, [(yp, ys, up, us)[:len(x)] for x in e])
        elif cle == "dq":
            f["dq"] = [int(x) for x in val.split("/")]
            if f["dq"][1:3] != f["dq"][3:5]:
                assert s["uv_separe_pos"] is not None
                s["couleurs"][s["uv_separe_pos"]] = 1
        elif cle == "q":
            # Contexte des probabilités des coefficients inchangé (tuiles
            # recopiées) ; à 0, plus de bit delta_q_present (il doit être nul).
            q = int(val)
            ctx = (lambda x: 0 if x <= 20 else 1 if x <= 60 else 2 if x <= 120 else 3)
            assert ctx(q) == ctx(f["q"]) and not f["sans_perte"], "q : contexte changé"
            if q == 0 and f["q"] > 0:
                assert f["deltas_bloc"][0] == 0, "q=0 avec delta_q_present"
                f["deltas_bloc"] = f["deltas_bloc"][1:]
            f["q"] = q
        elif cle == "grain":
            # Grain de chrominance sans grain de luminance (4:4:4 ou 4:2:2 :
            # en 4:2:0, la chrominance suit alors la luminance, sans grain).
            if val == "restreint":
                # clip_to_restricted_range : dernier bit des paramètres.
                assert len(f["grain"]) > 1
                f["grain"][-1] = 1
                continue
            assert val == "chroma" and f["grain"] and not s["mono"] and not (s["ssx"] and s["ssy"])
            w = Ecrivain()
            w.f(1, 1)
            w.f(16, 0x1234)
            w.f(4, 0)
            w.f(1, 0)
            for points in ([(0, 40), (255, 60)], [(16, 30), (200, 80)]):
                w.f(4, len(points))
                for x, y in points:
                    w.f(8, x)
                    w.f(8, y)
            w.f(2, 1)
            w.f(2, 1)  # ar_coeff_lag : 4 coefficients de chrominance (sans celui de la luminance)
            for c in (10, -5, 3, 20, -12, 7, 0, -30):
                w.f(8, c + 128)
            w.f(2, 1)
            w.f(2, 0)
            for mult, lmult, decal in ((150, 192, 300), (100, 64, 200)):
                w.f(8, mult)
                w.f(8, lmult)
                w.f(9, decal)
            w.f(1, 1)
            w.f(1, 0)
            f["grain"] = w.b
        elif cle == "qm":
            q = tuple(int(x) for x in val.split("/"))
            if q[1] != q[2]:
                s["couleurs"][s["uv_separe_pos"]] = 1
            f["qm"] = q
        elif cle == "rendu":
            l, h = (int(x) for x in val.split("x"))
            f["rendu"] = (l - 1, h - 1)
        elif cle == "superres":
            d = int(val)
            assert not f["intrabc"] and not any(f.get("lr_types", [0])), "superres : ni copie intra ni restauration"
            lr = (f["l"] if f["taille"] else s["lmax"]) + 1
            # Largeur réduite d'après la largeur rendue (au moins 16, ou
            # celle-ci si elle est plus petite) ; `largeur=` la choisit.
            reduite = (lambda x: max((x * 8 + d // 2) // d, min(16, x)))
            lu = int(v["largeur"]) if "largeur" in v else next(x for x in range(lr, 2 * lr + 1) if reduite(x) == lr)
            assert reduite(lu) == lr, "superres : largeur rendue impossible"
            s["superres"], f["denom"], f["taille"] = 1, d, 0
            s["bl"] = max(s["bl"], (lu - 1).bit_length() - 1)
            s["lmax"] = lu - 1
            if f["taille"] == 0:
                s["hmax"] = (f["h"] if "h" in f else s["hmax"])
        elif cle == "réduit":
            assert f["type"] == 0 and f["montree"]
            s.update(reduit=1, fixe=1, horloge=None, modele=None, delai_initial=0, ids=None, ordre=0, ecran=2, mv_entier=2)
            s["ops"] = [{"idc": 0, "niveau": s["ops"][0]["niveau"]}]
            f["taille"], f["sans_maj_fin"] = 0, 1
        elif cle == "ids":
            s["ids"] = (3, 2)
            f["id"] = 5
        elif cle == "modèle":
            s["horloge"] = {"unites": 1, "echelle": 25, "egal": 0}
            s["modele"] = {"delai": 9, "tick": 1, "retrait": 13, "presentation": 6}
            for op in s["ops"]:
                op["modele"], op["tampons"] = 1, (100, 200, 0)
            f["instant"], f["retraits_val"] = 17, 1234
        elif cle == "ops":
            s["ops"] = [{"idc": int(x, 0), "niveau": 8 + k % 4, "tier": k % 2} for k, x in enumerate(val.split("/"))]
            if s["modele"]:
                for op in s["ops"]:
                    op["modele"], op["tampons"] = 1, (100, 200, 0)
        elif cle == "intra":
            f["type"], f["resilient"], f["rafraichir"] = 2, 0, 0x01
        elif cle in ("image", "couches", "parasite", "groupes", "sanstaille", "bourrage", "largeur"):
            pass
        else:
            sys.exit(f"champ inconnu : {cle}")


def groupes_de_tuiles(tg, f, n):
    """Groupe de tuiles unique (sans début ni fin) découpé en n groupes."""
    r = Lecteur(tg)
    if f["tuiles"] > 1:
        assert r.f(1) == 0
    o = (r.p + 7) >> 3
    tuiles = []
    for k in range(f["tuiles"]):
        if k == f["tuiles"] - 1:
            t = tg[o:]
        else:
            t_len = int.from_bytes(tg[o:o + f["octets_taille"]], "little") + 1
            o += f["octets_taille"]
            t = tg[o:o + t_len]
            o += t_len
        tuiles.append(t)
    bornes = [round(k * len(tuiles) / n) for k in range(n + 1)]
    sortie = []
    for a, b in zip(bornes, bornes[1:]):
        w = Ecrivain()
        w.f(1, 1)
        w.f(f["log2"], a)
        w.f(f["log2"], b - 1)
        c = w.octets(fin=False)
        for k in range(a, b):
            if k < b - 1:
                c += (len(tuiles[k]) - 1).to_bytes(f["octets_taille"], "little")
            c += tuiles[k]
        sortie.append(c)
    return sortie


def image_de(paquet):
    """Charge de l'OBU d'image d'un paquet."""
    return next(c for t, e, c in obus(paquet) if t == 6)


def variante(paquets, v):
    paquet = paquets[int(v.get("image", 0))]
    s = None
    sortie = b""
    ext = tuple(int(x) for x in v["couches"].split("/")) if "couches" in v else None
    fait = False
    for typ, e, charge in obus(paquet):
        if typ == 1:
            s = lire_sequence(charge)
            continue
        if typ != 6 or fait:
            if typ == 2:
                sortie += obu(2, b"")
            continue
        f, fin = lire_image(s, charge, e)
        tg = charge[(fin + 7) >> 3:]
        appliquer(s, f, v)
        seq = obu(1, ecrire_sequence(s))
        w = ecrire_image(s, f, ext)
        if "groupes" in v:
            n = int(v["groupes"])
            assert f["tuiles"] >= n > 1
            corps = obu(3, w.octets(), ext)
            for k, g in enumerate(groupes_de_tuiles(tg, f, n)):
                if k == 1 and "bourrage" in v:
                    corps += obu(7, w.octets(), ext)
                corps += obu(4, g, ext)
        else:
            corps = obu(6, w.octets(fin=False) + tg, ext)
        if "parasite" in v:
            t, sp, k = (int(x) for x in v["parasite"].split("/"))
            corps = obu(6, image_de(paquets[k]), (t, sp)) + corps
        if "bourrage" in v:
            # Bourrage, puis métadonnées (niveaux de lumière, type 1) ; en-tête
            # redondant entre deux groupes de tuiles seulement.
            corps = obu(15, b"\x00\x01\x02") + obu(5, bytes([1, 0, 100, 0, 50, 0x80])) + corps
        sortie += seq + corps
        fait = True
    if "sanstaille" in v:
        # Dernière OBU recopiée sans champ de taille.
        dernieres = obus(sortie)
        typ, e, charge = dernieres[-1]
        n = len(obu(typ, charge, e))
        sortie = sortie[:-n] + obu(typ, charge, e, taille=False)
    return sortie, s


def main():
    entrees, sortie = sys.argv[1].split("+"), sys.argv[2]
    entete, paquets = lire_ivf(entrees[0])
    for e in entrees[1:]:
        paquets += lire_ivf(e)[1]
    sorties = []
    largeur, hauteur = struct.unpack("<HH", entete[12:16])
    for spec in sys.argv[3:]:
        v = {} if spec == "-" else dict(c.split("=", 1) for c in spec.split(","))
        p, s = variante(paquets, v)
        largeur, hauteur = s["lmax"] + 1, s["hmax"] + 1
        sorties.append(p)
    e = bytearray(entete)
    e[12:16] = struct.pack("<HH", largeur, hauteur)
    e[24:28] = struct.pack("<I", len(sorties))
    with open(sortie, "wb") as o:
        o.write(e)
        for k, p in enumerate(sorties):
            o.write(struct.pack("<IQ", len(p), k) + p)


main()

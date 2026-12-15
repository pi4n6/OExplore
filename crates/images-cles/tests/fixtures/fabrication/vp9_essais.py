#!/usr/bin/env python3
"""Images VP9 aux en-têtes que libvpx n'écrit jamais, pour les vidéos d'essai
de la crate images-cles. L'en-tête non compressé d'une image VP9 est une
suite de bits simples : ce script le relit pour chaque image clé d'un
fichier IVF (libvpx), en change des champs, puis le réécrit ; l'en-tête
compressé et les tuiles, codés arithmétiquement, sont recopiés tels quels.
Les champs changés ne touchent pas à la lecture des tuiles (filtre de
boucle, quantification, données des segments, taille d'affichage, contexte,
résilience) ; ou bien l'image change de nature : image clé cachée suivie
d'un réaffichage dans une super-image, image intra-seule (profil 0). Le
ffmpeg ordinaire relit le résultat (attendu.py), qui seul fait foi.

  vp9_essais.py entrée.ivf sortie.ivf variante…

Une image (un paquet) par variante, dans l'ordre : l'image clé `image=k`
de l'entrée (à partir de 0 ; 0 par défaut). Une variante : des champs
`nom=valeur` séparés par des virgules, ou `-` (inchangée) :

  netteté=0..7  niveau=0..63
  deltas=non | inchangées | r0/r1/r2/r3/m0/m1   (corrections du filtre)
  q=0..255  dq=ydc/uvdc/uvac  (−15..15)
  segments=abs|rel  segq=a/…/h  segf=a/…/h  (8 segments ; « - » : sans)
      segref=a/…/h  (image de référence, 0..3 ; sans effet en intra)
      segsaut=a/…/h  (0|1 : blocs du segment sans résidu ; change la
      lecture des tuiles, que ffmpeg décode alors comme il peut)
      (carte : celle de l'entrée si elle en a une, sinon pas de carte et
      tous les blocs au segment 0) ; temporel=1 : probabilités de
      prédiction temporelle écrites (ignorées en intra) ; carte=p0/…/p6 :
      probabilités de l'arbre des segments (« - » : 255) — la carte lue
      change, donc la lecture des tuiles, que ffmpeg décode comme il peut
  affichage=LxH  contexte=r/p/i (rafraîchir, parallèle, indice 0..3)
  resilient=1  espace=0..6  pleine=0|1
  cachee=k  image clé cachée (rafraîchit les 8 références) puis
      réaffichage de la référence k, en super-image
  intra=k  image intra-seule cachée (profil 0) qui rafraîchit la référence
      k, puis son réaffichage, en super-image ; remise=2|3 (remise à zéro
      du contexte de probabilités, 3 par défaut)
"""
import struct
import sys


def lire_ivf(chemin):
    d = open(chemin, "rb").read()
    if d[:4] != b"DKIF":
        sys.exit("pas un fichier IVF")
    entete = d[:32]
    o, paquets = struct.unpack("<H", d[6:8])[0], []
    while o + 12 <= len(d):
        n = struct.unpack("<I", d[o:o + 4])[0]
        paquets.append(d[o + 12:o + 12 + n])
        o += 12 + n
    return entete, paquets


class Bits:
    def __init__(self, d):
        self.d, self.p = d, 0

    def n(self, k):
        v = 0
        for _ in range(k):
            v = (v << 1) | ((self.d[self.p >> 3] >> (7 - (self.p & 7))) & 1)
            self.p += 1
        return v

    def signe(self, k):
        v = self.n(k)
        return -v if self.n(1) else v


class Ecrit:
    def __init__(self):
        self.b = []

    def n(self, v, k):
        for i in range(k - 1, -1, -1):
            self.b.append((v >> i) & 1)

    def signe(self, v, k):
        self.n(abs(v), k)
        self.n(1 if v < 0 else 0, 1)

    def octets(self):
        b = self.b + [0] * (-len(self.b) % 8)
        return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


def lire_entete(d):
    """Champs de l'en-tête non compressé d'une image clé ; `reste` : les
    octets de l'en-tête compressé et des tuiles."""
    b = Bits(d)
    h = {}
    if b.n(2) != 2:
        sys.exit("marqueur")
    h["profil"] = b.n(1) | (b.n(1) << 1)
    if h["profil"] == 3:
        b.n(1)
    if b.n(1) or b.n(1):
        sys.exit("pas une image clé")
    h["montree"] = b.n(1)
    h["resilient"] = b.n(1)
    if b.n(24) != 0x498342:
        sys.exit("synchronisation")
    p = h["profil"]
    h["bits"] = b.n(1) if p >= 2 else None
    h["espace"] = b.n(3)
    if h["espace"] != 7:
        h["pleine"] = b.n(1)
        if p in (1, 3):
            h["ss"] = (b.n(1), b.n(1))
            b.n(1)
    elif p in (1, 3):
        b.n(1)
    h["l"], h["h"] = b.n(16), b.n(16)
    h["affichage"] = (b.n(16), b.n(16)) if b.n(1) else None
    h["contexte"] = (b.n(1), b.n(1)) if not h["resilient"] else None
    h["indice"] = b.n(2)
    h["niveau"], h["nettete"] = b.n(6), b.n(3)
    h["deltas"] = None
    if b.n(1):
        h["deltas"] = {"maj": None}
        if b.n(1):
            h["deltas"]["maj"] = [b.signe(6) if b.n(1) else None for _ in range(6)]
    h["q"] = b.n(8)
    h["dq"] = [b.signe(4) if b.n(1) else 0 for _ in range(3)]
    h["seg"] = None
    if b.n(1):
        s = h["seg"] = {"carte": None, "temporel": None, "donnees": None}
        if b.n(1):
            s["carte"] = [b.n(8) if b.n(1) else None for _ in range(7)]
            s["temporel"] = [b.n(8) if b.n(1) else None for _ in range(3)] if b.n(1) else None
        if b.n(1):
            s["abs"] = b.n(1)
            s["donnees"] = []
            for _ in range(8):
                q = b.signe(8) if b.n(1) else None
                f = b.signe(6) if b.n(1) else None
                r = b.n(2) if b.n(1) else None
                s["donnees"].append((q, f, r, b.n(1)))
    # Tuiles : bits recopiés tels quels (ils dépendent de la largeur seule).
    debut = b.p
    sb = (h["l"] + 64) // 64
    mini = 0
    while (sb >> mini) >= 4:
        mini += 1
    maxi, log2 = max(0, mini - 1), 0
    while sb > (64 << log2):
        log2 += 1
    while maxi > log2:
        if not b.n(1):
            break
        log2 += 1
    if b.n(1):
        b.n(1)
    tuiles = Bits(d)
    tuiles.p = debut
    h["tuiles"] = [tuiles.n(1) for _ in range(b.p - debut)]
    h["taille_c"] = b.n(16)
    return h, d[(b.p + 7) // 8:]


def ecrire_entete(h, intra=None, remise=3):
    e = Ecrit()
    p = h["profil"]
    e.n(2, 2)
    e.n(p & 1, 1)
    e.n(p >> 1, 1)
    if p == 3:
        e.n(0, 1)
    e.n(0, 1)  # pas un réaffichage
    e.n(0 if intra is None else 1, 1)
    e.n(h["montree"], 1)
    e.n(h["resilient"], 1)

    def couleurs():
        if p >= 2:
            e.n(h["bits"], 1)
        e.n(h["espace"], 3)
        if h["espace"] != 7:
            e.n(h["pleine"], 1)
            if p in (1, 3):
                e.n(h["ss"][0], 1)
                e.n(h["ss"][1], 1)
                e.n(0, 1)
        elif p in (1, 3):
            e.n(0, 1)

    if intra is None:
        e.n(0x498342, 24)
        couleurs()
    else:
        e.n(1, 1)  # intra-seule (image cachée)
        if not h["resilient"]:
            e.n(remise, 2)
        e.n(0x498342, 24)
        if p > 0:
            couleurs()
        e.n(1 << intra, 8)
    e.n(h["l"], 16)
    e.n(h["h"], 16)
    if h["affichage"]:
        e.n(1, 1)
        e.n(h["affichage"][0], 16)
        e.n(h["affichage"][1], 16)
    else:
        e.n(0, 1)
    if not h["resilient"]:
        c = h["contexte"] or (1, 0)
        e.n(c[0], 1)
        e.n(c[1], 1)
    e.n(h["indice"], 2)
    e.n(h["niveau"], 6)
    e.n(h["nettete"], 3)
    if h["deltas"] is None:
        e.n(0, 1)
    else:
        e.n(1, 1)
        m = h["deltas"]["maj"]
        if m is None:
            e.n(0, 1)
        else:
            e.n(1, 1)
            for v in m:
                if v is None:
                    e.n(0, 1)
                else:
                    e.n(1, 1)
                    e.signe(v, 6)
    e.n(h["q"], 8)
    for v in h["dq"]:
        if v:
            e.n(1, 1)
            e.signe(v, 4)
        else:
            e.n(0, 1)
    s = h["seg"]
    if s is None:
        e.n(0, 1)
    else:
        e.n(1, 1)
        if s["carte"] is None:
            e.n(0, 1)
        else:
            e.n(1, 1)
            for v in s["carte"]:
                if v is None:
                    e.n(0, 1)
                else:
                    e.n(1, 1)
                    e.n(v, 8)
            if s["temporel"] is None:
                e.n(0, 1)
            else:
                e.n(1, 1)
                for v in s["temporel"]:
                    if v is None:
                        e.n(0, 1)
                    else:
                        e.n(1, 1)
                        e.n(v, 8)
        if s["donnees"] is None:
            e.n(0, 1)
        else:
            e.n(1, 1)
            e.n(s["abs"], 1)
            for q, f, r, saut in s["donnees"]:
                for v, k in ((q, 8), (f, 6)):
                    if v is None:
                        e.n(0, 1)
                    else:
                        e.n(1, 1)
                        e.signe(v, k)
                if r is None:
                    e.n(0, 1)
                else:
                    e.n(1, 1)
                    e.n(r, 2)
                e.n(saut, 1)
    for v in h["tuiles"]:
        e.n(v, 1)
    e.n(h["taille_c"], 16)
    return e.octets()


def super_image(images):
    """Super-image : images à la suite, puis l'index (tailles sur 4 octets)."""
    marqueur = 0xC0 | (3 << 3) | (len(images) - 1)
    index = bytes([marqueur]) + b"".join(struct.pack("<I", len(i)) for i in images) + bytes([marqueur])
    return b"".join(images) + index


def liste(v, k=None):
    return [None if x == "-" else int(x) for x in v.split("/")]


def variante(cles, texte):
    champs = {} if texte == "-" else dict(c.split("=", 1) for c in texte.split(","))
    h, reste = lire_entete(cles[int(champs.pop("image", "0"))])
    intra, cachee, remise = None, None, 3
    for nom, v in champs.items():
        if nom == "netteté":
            h["nettete"] = int(v)
        elif nom == "niveau":
            h["niveau"] = int(v)
        elif nom == "deltas":
            if v == "non":
                h["deltas"] = None
            elif v == "inchangées":
                h["deltas"] = {"maj": None}
            else:
                h["deltas"] = {"maj": liste(v)}
        elif nom == "q":
            h["q"] = int(v)
        elif nom == "dq":
            h["dq"] = [int(x) for x in v.split("/")]
        elif nom == "segments":
            s = h["seg"] or {"carte": None, "temporel": None}
            s["abs"] = 1 if v == "abs" else 0
            s.setdefault("donnees", None)
            if s["donnees"] is None:
                s["donnees"] = [(None, None, None, 0)] * 8
            h["seg"] = s
        elif nom in ("segq", "segf", "segref", "segsaut"):
            k = {"segq": 0, "segf": 1, "segref": 2, "segsaut": 3}[nom]
            s = h["seg"]
            valeurs = liste(v)
            if k == 3:
                valeurs = [w or 0 for w in valeurs]
            s["donnees"] = [tuple(x if j != k else w for j, x in enumerate(d)) for d, w in zip(s["donnees"], valeurs)]
        elif nom == "carte":
            h["seg"]["carte"] = liste(v)
        elif nom == "temporel":
            h["seg"]["temporel"] = [100, None, 200] if v == "1" else None
        elif nom == "affichage":
            l, ha = v.split("x")
            h["affichage"] = (int(l) - 1, int(ha) - 1)
        elif nom == "contexte":
            r, p, i = (int(x) for x in v.split("/"))
            h["contexte"], h["indice"] = (r, p), i
        elif nom == "resilient":
            h["resilient"] = int(v)
        elif nom == "espace":
            h["espace"] = int(v)
        elif nom == "pleine":
            h["pleine"] = int(v)
        elif nom == "cachee":
            cachee = int(v)
        elif nom == "intra":
            intra = int(v)
        elif nom == "remise":
            remise = int(v)
        else:
            sys.exit(f"champ inconnu : {nom}")
    if intra is not None:
        if h["profil"] != 0:
            sys.exit("intra-seule : profil 0 seulement")
        h["montree"] = 0
        image = ecrire_entete(h, intra, remise) + reste
        return super_image([image, bytes([0x88 | intra])])
    if cachee is not None:
        h["montree"] = 0
        return super_image([ecrire_entete(h) + reste, bytes([0x88 | cachee])])
    return ecrire_entete(h) + reste


def main():
    entree, sortie = sys.argv[1], sys.argv[2]
    entete, paquets = lire_ivf(entree)
    cles = [p for p in paquets if p and lire_premier(p)]
    out = []
    for texte in sys.argv[3:]:
        out.append(variante(cles, texte))
    t = bytearray(entete)
    struct.pack_into("<I", t, 24, len(out))
    for k, p in enumerate(out):
        t += struct.pack("<IQ", len(p), k) + p
    open(sortie, "wb").write(t)


def lire_premier(p):
    """Image clé seule (pas de super-image) ?"""
    b = Bits(p)
    b.n(2)
    profil = b.n(1) | (b.n(1) << 1)
    if profil == 3:
        b.n(1)
    return not b.n(1) and not b.n(1) and (p[-1] & 0xE0) != 0xC0


if __name__ == "__main__":
    main()

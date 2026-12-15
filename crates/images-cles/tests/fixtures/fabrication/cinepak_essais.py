#!/usr/bin/env python3
"""Vidéos Cinepak d'essai pour la crate images-cles : ce que l'encodeur de
ffmpeg n'écrit pas (bandes multiples ou relatives, dictionnaires partiels
ou hérités, vecteurs de 4 valeurs, morceaux 0x31 et 0x32, morceaux
inconnus, octets de Sega FILM, données tronquées, palette en AVI et en
QuickTime…). Les dictionnaires viennent d'une image dessinée (ou de valeurs
tirées au hasard) ; le décodeur de ffmpeg relit le résultat (attendu.py),
qui seul fait foi.

  cinepak_essais.py sortie.avi|sortie.mov|sortie.mkv [options] image…

Options (avant les images) :
  --dimensions LxH  dimensions (défaut 96x64)
  --bits N          AVI : biBitCount (défaut 24 ; 8 : vidéo à palette)
  --palette N       AVI : N couleurs de palette après l'en-tête (défaut 0)
  --bas             AVI : « BottomUp » après la palette
  --qt P,T          MOV : profondeur P (24, 8, 40…) et table de couleurs T
                    (0 : dans la description ; 1 : palette du Macintosh)
  --mkv vfw|qt|qt-court
                    Matroska : V_MS/VFW/FOURCC (en-tête BITMAPINFOHEADER,
                    biBitCount de --bits ; ffmpeg n'y lit pas de palette) ;
                    V_QUICKTIME (description de --qt, précédée de sa taille,
                    ou sans elle : ffmpeg l'ajoute)

Une image : champs `nom=valeur` séparés par des virgules, `-` pour les
valeurs par défaut :

  bandes=N         nombre de bandes (défaut 1)
  relatif=0|1      y1 nul : bande à la suite de la précédente
  herite=0|1       dictionnaires repris de la bande précédente (drapeau 1
                   de l'image à 0) ; la bande n'envoie que ce qui lui manque
  couleur=0|1      vecteurs de 6 valeurs (défaut) ou de 4 (gris, palette)
  blocs=30|31|32   morceau des blocs (défaut 30 : V1 et V4 ; 31 : blocs
                   inchangés possibles ; 32 : V1 seuls)
  selectif=0|1     dictionnaires partiels (0x21, 0x23, 0x25, 0x27)
  inconnu=0|1      morceau d'un type inconnu avant les blocs
  sega=0|2|6       octets en plus après l'en-tête (Sega FILM)
  tronque=N        paquet coupé à N octets (taille annoncée inchangée : Sega
                   FILM pour ffmpeg si c'est la première image)
  coupe=N          morceau des blocs privé de ses N derniers octets, sa
                   taille annoncée inchangée (image décodée en partie)
  x1=N, x2=N       bornes horizontales des bandes (défaut 0 et la largeur
                   arrondie à 4)
  hasard=0|1       dictionnaires et indices tirés au hasard
  cle=0|1          bande de type 0x10 (défaut 1) ou 0x11 ; le conteneur dit
                   l'image clé dans les deux cas
"""
import random
import struct
import sys

L, H = 96, 64


def options(texte):
    o = dict(bandes=1, relatif=0, herite=0, couleur=1, blocs=30, selectif=0, inconnu=0, sega=0, tronque=0, coupe=0, x1=0, x2=-1, hasard=0, cle=1)
    if texte != "-":
        for champ in texte.split(","):
            k, v = champ.split("=")
            assert k in o, k
            o[k] = int(v)
    return o


def dessin(l, h, rang):
    """Image RVB : dégradés, disque, damier, selon le rang."""
    px = []
    for y in range(h):
        ligne = []
        for x in range(l):
            r = (x * 255) // max(1, l - 1)
            g = (y * 255) // max(1, h - 1)
            b = (128 + 40 * rang) % 256
            if (x - l // 2) ** 2 + (y - h // 2) ** 2 < (min(l, h) // 3) ** 2:
                r, g, b = 255 - g, 200, (x * 7 + rang * 31) % 256
            if (x // 8 + y // 8) % 2 and y > h * 3 // 4:
                r, g, b = 30, 30 + rang * 20, 220
            ligne.append((r, g, b))
        px.append(ligne)
    return px


def yuv(c):
    r, g, b = c
    y = (2 * r + 4 * g + b) // 7
    u = max(-128, min(127, (b - y) // 2))
    v = max(-128, min(127, (r - y) // 2))
    return y, u, v


def moyenne(cs):
    return tuple(sum(c[k] for c in cs) // len(cs) for k in range(3))


class Drapeaux:
    """Mots de 32 bits de drapeaux, posés dans les données au moment où le
    décodeur les lit (avant la suite des données)."""

    def __init__(self, d):
        self.d, self.pos, self.reste = d, None, 0

    def bit(self, b):
        if self.reste == 0:
            self.pos = len(self.d)
            self.d += bytes(4)
            self.reste = 32
        self.reste -= 1
        if b:
            mot = struct.unpack(">I", self.d[self.pos:self.pos + 4])[0] | (1 << self.reste)
            self.d[self.pos:self.pos + 4] = struct.pack(">I", mot)


def morceau(ident, contenu):
    return bytes([ident]) + struct.pack(">I", len(contenu) + 4)[1:] + bytes(contenu)


def dictionnaire(vecteurs, n6, palette):
    """256 entrées au plus, d'après les vecteurs (4 Y, U, V), valeurs
    arrondies d'autant plus qu'il y en a ; renvoie les entrées et l'index
    de chaque vecteur."""
    pas = 1 if palette else 8

    def cle(v):
        return tuple((x // pas * pas + (pas // 2 if pas > 1 else 0)) if i < 4 else (x // pas * pas if n6 else 0) for i, x in enumerate(v))

    while True:
        q = {}
        for v in vecteurs:
            q.setdefault(cle(v), len(q))
        if len(q) <= 256:
            break
        pas *= 2
    entrees = [tuple(min(255, e[i]) if i < 4 else max(-128, min(127, e[i])) for i in range(6)) for e in q]
    return entrees, [q[cle(v)] for v in vecteurs]


def coder_dictionnaire(ident, entrees, envoyer, selectif, n6):
    """Morceau de dictionnaire : entrées 0 à la plus grande envoyée (complet)
    ou seulement celles d'`envoyer` (partiel, un drapeau par entrée)."""
    d = bytearray()
    f = Drapeaux(d)
    n = 256 if selectif else (max(envoyer) + 1 if envoyer else 0)
    for i in range(n):
        if selectif:
            f.bit(i in envoyer)
            if i not in envoyer:
                continue
        e = entrees[i]
        d += bytes(e[:4])
        if n6:
            d += struct.pack("bb", e[4], e[5])
    return morceau(ident + (1 if selectif else 0) + (0 if n6 else 4), d)


def image(o, rang, l, h, palette, pal):
    rnd = random.Random(rang * 7 + 1)
    l4, h4 = (l + 3) & ~3, (h + 3) & ~3
    px = dessin(l4, h4, rang)
    if palette:
        # Index de la couleur de palette la plus proche, comme valeur « Y ».
        cache = {}

        def idx(c):
            if c not in cache:
                cache[c] = min(range(len(pal)), key=lambda i: sum((pal[i][k] - c[k]) ** 2 for k in range(3)))
            return cache[c]
        px = [[(idx(c),) * 3 for c in ligne] for ligne in px]
    n6 = o["couleur"] == 1
    x1, x2 = o["x1"], (o["x2"] if o["x2"] >= 0 else l4)
    nb = o["bandes"]
    bornes = [h4 * k // nb // 4 * 4 for k in range(nb)] + [h4]
    # Blocs de chaque bande : (genre, vecteur V1, 4 vecteurs V4).
    par_bande = []
    for k in range(nb):
        blocs = []
        for y in range(bornes[k], bornes[k + 1], 4):
            for x in range(x1, x2, 4):
                q = [[px[min(y + j, h4 - 1)][min(x + i, l4 - 1)] for i in range(4)] for j in range(4)]

                def quart(a, b):
                    return [q[b + j][a + i] for j in range(2) for i in range(2)]
                if palette:
                    v1 = tuple(quart(a, b)[0][0] for b in (0, 2) for a in (0, 2)) + (0, 0)
                    v4 = [tuple(c[0] for c in quart(a, b)) + (0, 0) for b in (0, 2) for a in (0, 2)]
                else:
                    ys = [yuv(moyenne(quart(a, b))) for b in (0, 2) for a in (0, 2)]
                    u, v = yuv(moyenne([c for r in q for c in r]))[1:]
                    v1 = tuple(t[0] for t in ys) + (u, v)
                    v4 = []
                    for b in (0, 2):
                        for a in (0, 2):
                            cs = quart(a, b)
                            u, v = yuv(moyenne(cs))[1:]
                            v4.append(tuple(yuv(c)[0] for c in cs) + (u, v))
                if o["hasard"]:
                    v1 = tuple(rnd.randrange(256) for _ in range(4)) + (rnd.randrange(-128, 128), rnd.randrange(-128, 128))
                    v4 = [tuple(rnd.randrange(256) for _ in range(4)) + (rnd.randrange(-128, 128), rnd.randrange(-128, 128)) for _ in range(4)]
                ecart = max(abs(a - b) for t in v4 for a, b in zip(t[:4], v1[:4]))
                genre = "v1" if o["blocs"] == 32 or ecart < 24 else "v4"
                if o["blocs"] == 31 and len(blocs) % 5 == 3:
                    genre = "saut"
                if o["hasard"] and o["blocs"] != 32:
                    genre = rnd.choice(["v1", "v4"] + (["saut"] if o["blocs"] == 31 else []))
                blocs.append((genre, v1, v4))
        par_bande.append(blocs)
    # Dictionnaires de l'image entière, communs aux bandes.
    tous = [b for bl in par_bande for b in bl]
    e1, i1 = dictionnaire([b[1] for b in tous if b[0] == "v1"] or [(0,) * 6], n6, palette)
    e4, i4 = dictionnaire([v for b in tous if b[0] == "v4" for v in b[2]] or [(0,) * 6], n6, palette)
    j1 = j4 = 0
    envoyes1, envoyes4 = set(), set()
    bandes = b""
    for k, blocs in enumerate(par_bande):
        y1, y2 = bornes[k], bornes[k + 1]
        n1 = sum(1 for b in blocs if b[0] == "v1")
        n4 = 4 * sum(1 for b in blocs if b[0] == "v4")
        u1, u4 = set(i1[j1:j1 + n1]), set(i4[j4:j4 + n4])
        if o["herite"] and k > 0:
            # Dictionnaires repris de la bande précédente : seules les
            # entrées jamais envoyées partent, en partiel.
            m = coder_dictionnaire(0x20, e4, u4 - envoyes4, True, n6) + coder_dictionnaire(0x22, e1, u1 - envoyes1, True, n6)
        else:
            sel = o["selectif"] == 1
            m = coder_dictionnaire(0x20, e4, u4, sel, n6) + coder_dictionnaire(0x22, e1, u1, sel, n6)
        envoyes1 |= u1
        envoyes4 |= u4
        if o["inconnu"]:
            m += morceau(0x42, b"\x01\x02\x03")
        d = bytearray()
        f = Drapeaux(d)
        for genre, _, _ in blocs:
            if o["blocs"] == 31:
                f.bit(genre != "saut")
                if genre == "saut":
                    continue
            if o["blocs"] != 32:
                f.bit(genre == "v4")
            if genre == "v1":
                d.append(i1[j1])
                j1 += 1
            else:
                d += bytes(i4[j4:j4 + 4])
                j4 += 4
        if o["coupe"] and k == nb - 1:
            m += bytes([0x30 + o["blocs"] - 30]) + struct.pack(">I", len(d) + 4)[1:] + bytes(d[:-o["coupe"]])
        else:
            m += morceau(0x30 + o["blocs"] - 30, d)
        ry1, ry2 = (0, y2 - y1) if o["relatif"] else (y1, y2)
        bandes += bytes([0x10 if o["cle"] else 0x11]) + struct.pack(">I", len(m) + 12)[1:] + struct.pack(">HHHH", ry1, x1, ry2, x2) + m
    sega = {0: b"", 2: b"\x00\x00", 6: b"\xFE\x00\x00\x06\x00\x00"}[o["sega"]]
    taille = 10 + len(bandes)
    drapeau = 0 if o["herite"] else 1
    p = bytes([drapeau]) + struct.pack(">I", taille)[1:] + struct.pack(">HHH", l, h, nb) + sega + bandes
    if o["tronque"]:
        p = p[:o["tronque"]]
    return p


def bloc(code, contenu):
    return code + struct.pack("<I", len(contenu)) + contenu + b"\0" * (len(contenu) & 1)


def liste(genre, contenu):
    return bloc(b"LIST", genre + contenu)


def avi(paquets, l, h, bits, extra):
    n = len(paquets)
    plus = max(len(p) for p in paquets)
    avih = struct.pack("<10I4I", 100000, 0, 0, 0x10, n, 0, 1, plus, l, h, 0, 0, 0, 0)
    strh = b"vids" + b"cvid" + struct.pack("<IHHIIIIIIii4h", 0, 0, 0, 0, 1, 10, 0, n, plus, -1, 0, 0, 0, l, h)
    strf = struct.pack("<IiiHH4sIiiII", 40 + len(extra), l, h, 1, bits, b"cvid", l * h * 3, 0, 0, len(extra) // 4 if bits <= 8 else 0, 0) + extra
    hdrl = liste(b"hdrl", bloc(b"avih", avih) + liste(b"strl", bloc(b"strh", strh) + bloc(b"strf", strf)))
    movi, idx = b"", b""
    for p in paquets:
        idx += b"00dc" + struct.pack("<III", 0x10, 4 + len(movi), len(p))
        movi += bloc(b"00dc", p)
    corps = b"AVI " + hdrl + liste(b"movi", movi) + bloc(b"idx1", idx)
    return b"RIFF" + struct.pack("<I", len(corps)) + corps


def boite(t, c):
    return struct.pack(">I", 8 + len(c)) + t + c


def description_qt(l, h, profondeur, table, pal):
    entree = bytes(6) + struct.pack(">H", 1) + bytes(16) + struct.pack(">HHIIIH", l, h, 0x480000, 0x480000, 0, 1)
    entree += bytes([7]) + b"Cinepak" + bytes(24) + struct.pack(">Hh", profondeur, -1 if table else 0)
    if not table:
        entree += struct.pack(">IHH", 0, 0x8000, len(pal) - 1)
        for i, (r, g, b) in enumerate(pal):
            entree += struct.pack(">HHHH", i, r * 257, g * 257, b * 257)
    return entree


def mov(paquets, l, h, profondeur, table, pal):
    n = len(paquets)
    entree = description_qt(l, h, profondeur, table, pal)
    stsd = boite(b"stsd", struct.pack(">II", 0, 1) + boite(b"cvid", entree))
    stts = boite(b"stts", struct.pack(">III", 0, 1, n) + struct.pack(">I", 1))
    stss = boite(b"stss", struct.pack(">II", 0, n) + b"".join(struct.pack(">I", k + 1) for k in range(n)))
    stsc = boite(b"stsc", struct.pack(">IIIII", 0, 1, 1, 1, 1))
    stsz = boite(b"stsz", struct.pack(">III", 0, 0, n) + b"".join(struct.pack(">I", len(p)) for p in paquets))

    def moov(base):
        offs, o = [], base
        for p in paquets:
            offs.append(o)
            o += len(p)
        stco = boite(b"stco", struct.pack(">II", 0, n) + b"".join(struct.pack(">I", x) for x in offs))
        stbl = boite(b"stbl", stsd + stts + stss + stsc + stsz + stco)
        dinf = boite(b"dinf", boite(b"dref", struct.pack(">II", 0, 1) + boite(b"url ", struct.pack(">I", 1))))
        minf = boite(b"minf", boite(b"vmhd", struct.pack(">IHHHH", 1, 0, 0, 0, 0)) + dinf + stbl)
        hdlr = boite(b"hdlr", struct.pack(">I", 0) + b"mhlrvide" + bytes(12) + b"\0")
        mdhd = boite(b"mdhd", struct.pack(">IIIIIHH", 0, 0, 0, 10, n, 0, 0))
        matrice = struct.pack(">9I", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)
        tkhd = boite(b"tkhd", struct.pack(">IIIIIIIIHHHH", 3, 0, 0, 1, 0, n * 100, 0, 0, 0, 0, 0, 0) + matrice + struct.pack(">II", l << 16, h << 16))
        trak = boite(b"trak", tkhd + boite(b"mdia", mdhd + hdlr + minf))
        mvhd = boite(b"mvhd", struct.pack(">IIIII", 0, 0, 0, 1000, n * 100) + struct.pack(">IH", 0x10000, 0x100) + bytes(10) + matrice + bytes(24) + struct.pack(">I", 2))
        return boite(b"moov", mvhd + trak)

    ftyp = boite(b"ftyp", b"qt  " + struct.pack(">I", 0x200) + b"qt  ")
    base = len(ftyp) + len(moov(0)) + 8
    return ftyp + moov(base) + boite(b"mdat", b"".join(paquets))


def element(ident, corps):
    n = 1
    while len(corps) >= (1 << (7 * n)) - 1:
        n += 1
    return ident + ((1 << (7 * n)) | len(corps)).to_bytes(n, "big") + corps


def uint(ident, v):
    return element(ident, v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big"))


def mkv(paquets, l, h, code, prive):
    piste = element(b"\xae", uint(b"\xd7", 1) + uint(b"\x73\xc5", 1) + uint(b"\x83", 1) + element(b"\x86", code)
                    + element(b"\x63\xa2", prive) + element(b"\xe0", uint(b"\xb0", l) + uint(b"\xba", h)))
    blocs = b"".join(element(b"\xa3", b"\x81" + struct.pack(">hB", 100 * k, 0x80) + p) for k, p in enumerate(paquets))
    segment = (element(b"\x15\x49\xa9\x66", uint(b"\x2a\xd7\xb1", 1000000) + element(b"\x4d\x80", b"cinepak_essais") + element(b"\x57\x41", b"cinepak_essais"))
               + element(b"\x16\x54\xae\x6b", piste) + element(b"\x1f\x43\xb6\x75", uint(b"\xe7", 0) + blocs))
    ebml = element(b"\x1a\x45\xdf\xa3", uint(b"\x42\x86", 1) + uint(b"\x42\xf7", 1) + uint(b"\x42\xf2", 4) + uint(b"\x42\xf3", 8)
                   + element(b"\x42\x82", b"matroska") + uint(b"\x42\x87", 4) + uint(b"\x42\x85", 2))
    return ebml + element(b"\x18\x53\x80\x67", segment)


def palette_essai(n):
    """Palette d'essai : cube de couleurs puis gris, n entrées."""
    pal = []
    for r in range(6):
        for g in range(6):
            for b in range(6):
                pal.append((r * 51, g * 51, b * 51))
    pal += [(k * 6, k * 6, k * 6) for k in range(40)]
    return pal[:n]


def main():
    global L, H
    args = sys.argv[1:]
    sortie = args.pop(0)
    bits, npal, bas, qt, mode_mkv = 24, 0, False, None, None
    while args and args[0].startswith("--"):
        nom = args.pop(0)
        if nom == "--bas":
            bas = True
            continue
        val = args.pop(0)
        if nom == "--dimensions":
            L, H = map(int, val.split("x"))
        elif nom == "--bits":
            bits = int(val)
        elif nom == "--palette":
            npal = int(val)
        elif nom == "--qt":
            qt = tuple(map(int, val.split(",")))
        elif nom == "--mkv":
            mode_mkv = val
    pal = palette_essai(npal or 256)
    if qt and qt[1]:
        # Palette du Macintosh (celle que ffmpeg prend quand la table manque).
        cube = [0xFF, 0xCC, 0x99, 0x66, 0x33, 0x00]
        rampe = [0xEE, 0xDD, 0xBB, 0xAA, 0x88, 0x77, 0x55, 0x44, 0x22, 0x11]
        pal = [(r, g, b) for r in cube for g in cube for b in cube][:-1]
        for k in range(3):
            pal += [tuple(x if i == k else 0 for i in range(3)) for x in rampe]
        pal += [(x, x, x) for x in rampe] + [(0, 0, 0)]
    a_palette = (qt is None and bits == 8 and mode_mkv != "vfw") or (qt is not None and qt[0] == 8)
    paquets = [image(options(t), k, L, H, a_palette, pal) for k, t in enumerate(args)]
    if sortie.endswith(".mkv"):
        if mode_mkv == "vfw":
            prive = struct.pack("<IiiHH4sIiiII", 40, L, H, 1, bits, b"cvid", L * H * 3, 0, 0, 0, 0)
            d = mkv(paquets, L, H, b"V_MS/VFW/FOURCC", prive)
        else:
            e = b"cvid" + description_qt(L, H, qt[0], qt[1], pal)
            d = mkv(paquets, L, H, b"V_QUICKTIME", e if mode_mkv == "qt-court" else struct.pack(">I", 4 + len(e)) + e)
    elif sortie.endswith(".mov"):
        d = mov(paquets, L, H, qt[0], qt[1], pal)
    else:
        extra = b"".join(struct.pack("BBBB", b, g, r, 0) for r, g, b in pal[:npal]) if npal else b""
        if bas:
            extra += b"BottomUp\0"
        d = avi(paquets, L, H, bits, extra)
    open(sortie, "wb").write(d)


main()

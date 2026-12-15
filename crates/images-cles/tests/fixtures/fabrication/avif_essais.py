#!/usr/bin/env python3
"""Images AVIF qu'avifenc n'écrit pas, recomposées d'après ses fichiers :
les éléments (données AV1, propriétés, références) sont relus puis écrits
dans un nouveau conteneur HEIF, selon une recette.

  avif_essais.py sortie.avif recette source.avif [autre.avif]

Recettes :
  idat          données de l'image dans `idat` (méthode 1 de `iloc` v1),
                en trois morceaux
  grand         champs larges : `pitm`, `iinf`, `infe` v3, `iref` v1,
                `ipma` v1 à index de 15 bits, `iloc` v2 à positions de
                8 octets, `mdat` de taille 64 bits, grilles aux
                dimensions sur 32 bits
  base          `iloc` v0 à position de base (début de `mdat`), données
                de l'image en deux morceaux
  index         `iloc` v1 à index de morceau (4 octets, que libavif refuse)
  opacite-autre opacité prise du second fichier (autre profondeur)
  aux-hevc      opacité typée `urn:mpeg:hevc:2015:auxid:1`
  clap-fraction ouverture propre non entière (ignorée)
  morceaux      données de l'image en deux morceaux dans `mdat`, le second
                de longueur 0 (jusqu'à la fin du fichier)
  neutres       propriétés inconnues non essentielles, `colr` ICC et `pixi`
                essentielles
  nombreuses    comme « grand », après 300 propriétés inconnues associées à
                aucun élément (index au-delà de 255)
"""
import struct
import sys


def boites(d, debut, fin):
    p = debut
    while p + 8 <= fin:
        n, t = struct.unpack(">I4s", d[p:p + 8])
        e = 8
        if n == 1:
            n, e = struct.unpack(">Q", d[p + 8:p + 16])[0], 16
        elif n == 0:
            n = fin - p
        yield t, p + e, p + n
        p += n


def lire(chemin):
    """(principal, éléments {id: [type, données, [(type, contenu, essentielle)]]}, références)."""
    d = open(chemin, "rb").read()
    meta = next((c, f) for t, c, f in boites(d, 0, len(d)) if t == b"meta")
    enf = {t: (c, f) for t, c, f in boites(d, meta[0] + 4, meta[1])}
    c, _ = enf[b"pitm"]
    principal = struct.unpack(">H", d[c + 4:c + 6])[0] if d[c] == 0 else struct.unpack(">I", d[c + 4:c + 8])[0]
    elements = {}
    c, f = enf[b"iinf"]
    for t, cc, ff in boites(d, c + 4 + (2 if d[c] == 0 else 4), f):
        v = d[cc]
        q = cc + 4
        ident = struct.unpack(">H", d[q:q + 2])[0] if v == 2 else struct.unpack(">I", d[q:q + 4])[0]
        q += (2 if v == 2 else 4) + 2
        elements[ident] = [d[q:q + 4], b"", []]
    idat = enf.get(b"idat", (0, 0))
    c, f = enf[b"iloc"]
    v = d[c]
    q = c + 4
    to, tl, tb, ti = d[q] >> 4, d[q] & 15, d[q + 1] >> 4, (d[q + 1] & 15 if v >= 1 else 0)
    q += 2

    def lu(k):
        nonlocal q
        x = int.from_bytes(d[q:q + k], "big") if k else 0
        q += k
        return x

    for _ in range(lu(2 if v < 2 else 4)):
        ident = lu(2 if v < 2 else 4)
        methode = lu(2) & 15 if v >= 1 else 0
        lu(2)
        base = lu(tb)
        donnees = b""
        for _ in range(lu(2)):
            lu(ti)
            o, n = lu(to), lu(tl)
            src = d[idat[0]:idat[1]] if methode == 1 else d
            donnees += src[base + o:base + o + n] if n else src[base + o:]
        elements[ident][1] = donnees
    c, f = enf[b"iprp"]
    ipco = []
    for t, cc, ff in boites(d, c, f):
        if t == b"ipco":
            ipco = [(t2, d[c2:f2]) for t2, c2, f2 in boites(d, cc, ff)]
        if t == b"ipma":
            v, drap = d[cc], int.from_bytes(d[cc + 1:cc + 4], "big")
            q = cc + 4
            for _ in range(lu(4)):
                ident = lu(2 if v < 1 else 4)
                for _ in range(lu(1)):
                    x = lu(2) if drap & 1 else lu(1)
                    grand = 0x8000 if drap & 1 else 0x80
                    i = x & (grand - 1)
                    if i:
                        elements[ident][2].append((ipco[i - 1][0], ipco[i - 1][1], bool(x & grand)))
    refs = []
    if b"iref" in enf:
        c, f = enf[b"iref"]
        v = d[c]
        for t, cc, ff in boites(d, c + 4, f):
            q = cc
            de = lu(2 if v == 0 else 4)
            refs.append((t, de, [lu(2 if v == 0 else 4) for _ in range(lu(2))]))
    return principal, elements, refs


def boite(t, c):
    return struct.pack(">I", 8 + len(c)) + t + c


def complete(t, v, drap, c):
    return boite(t, bytes([v]) + drap.to_bytes(3, "big") + c)


def ecrire(chemin, principal, elements, refs, grand=False, methodes=None, morceaux=None, longueur_nulle=False, base_mdat=False, en_tete=(), t_index=0):
    """methodes : {id: 0 ou 1} ; morceaux : {id: nombre de morceaux} ;
    base_mdat : positions relatives au début de `mdat` (iloc v0, libavif
    refusant la position de base des versions 1 et 2)."""
    methodes = methodes or {}
    morceaux = morceaux or {}
    ids = sorted(elements)
    l_id = 4 if grand else 2
    ftyp = boite(b"ftyp", b"avif" + bytes(4) + b"avifmif1miaf")
    hdlr = complete(b"hdlr", 0, 0, bytes(4) + b"pict" + bytes(12) + b"\0")
    pitm = complete(b"pitm", 1 if grand else 0, 0, principal.to_bytes(l_id, "big"))
    infes = b"".join(complete(b"infe", 3 if grand else 2, 0, i.to_bytes(l_id, "big") + bytes(2) + elements[i][0] + b"\0") for i in ids)
    iinf = complete(b"iinf", 1 if grand else 0, 0, len(ids).to_bytes(4 if grand else 2, "big") + infes)
    iref = complete(b"iref", 1 if grand else 0, 0, b"".join(
        boite(t, de.to_bytes(l_id, "big") + len(vers).to_bytes(2, "big") + b"".join(x.to_bytes(l_id, "big") for x in vers)) for t, de, vers in refs)) if refs else b""
    # Propriétés : une boîte par (type, contenu) distinct, après celles
    # d'`en_tete`, associées à aucun élément.
    ipco_l = list(en_tete)
    assoc = {}
    for i in ids:
        for t, c, e in elements[i][2]:
            if (t, c) not in ipco_l:
                ipco_l.append((t, c))
            assoc.setdefault(i, []).append((ipco_l.index((t, c)) + 1, e))
    ipco = boite(b"ipco", b"".join(boite(t, c) for t, c in ipco_l))
    corps = struct.pack(">I", len(assoc))
    for i in ids:
        if i in assoc:
            corps += i.to_bytes(l_id, "big") + bytes([len(assoc[i])])
            for k, e in assoc[i]:
                corps += struct.pack(">H", k | (0x8000 if e else 0)) if grand else bytes([k | (0x80 if e else 0)])
    ipma = complete(b"ipma", 1 if grand else 0, 1 if grand else 0, corps)
    iprp = boite(b"iprp", ipco + ipma)
    # Morceaux : (élément, méthode, [(position relative, longueur)]).
    idat_c = b""
    mdat_c = b""
    plan = []
    for i in ids:
        d = elements[i][1]
        if not d:
            continue
        m = methodes.get(i, 0)
        k = morceaux.get(i, 1)
        coupes = [len(d) * j // k for j in range(k + 1)]
        ext = []
        for j in range(k):
            a, b = coupes[j], coupes[j + 1]
            if m == 1:
                ext.append((len(idat_c), b - a))
                idat_c += d[a:b]
            else:
                ext.append((len(mdat_c), b - a))
                mdat_c += d[a:b]
        plan.append((i, m, ext))
    # Le morceau de longueur nulle (jusqu'au bout) doit finir le fichier.
    if longueur_nulle:
        i, m, ext = plan[-1]
        ext[-1] = (ext[-1][0], 0)
    t_pos = 8 if grand else 4
    t_base = 4 if base_mdat else 0
    v_iloc = 2 if grand else 0 if base_mdat else 1

    def iloc(base_mdat):
        corps = bytes([(t_pos << 4) | 4, (t_base << 4) | t_index])
        assert v_iloc >= 1 or all(m == 0 for _, m, _ in plan)
        corps += len(plan).to_bytes(4 if grand else 2, "big")
        for i, m, ext in plan:
            corps += i.to_bytes(4 if grand else 2, "big") + (struct.pack(">H", m) if v_iloc else b"") + bytes(2)
            base = base_mdat if m == 0 else 0
            if t_base:
                corps += base.to_bytes(t_base, "big")
                base = 0
            corps += struct.pack(">H", len(ext))
            for j, (o, n) in enumerate(ext):
                corps += (j.to_bytes(t_index, "big") if t_index else b"") + (o + base).to_bytes(t_pos, "big") + n.to_bytes(4, "big")
        return complete(b"iloc", v_iloc, 0, corps)

    idat = boite(b"idat", idat_c) if idat_c else b""

    def meta(base):
        return complete(b"meta", 0, 0, hdlr + pitm + iloc(base) + iinf + iref + iprp + idat)

    entete_mdat = 16 if grand else 8
    base = len(ftyp) + len(meta(0)) + entete_mdat
    if grand:
        mdat = struct.pack(">I4sQ", 1, b"mdat", 16 + len(mdat_c)) + mdat_c
    else:
        mdat = boite(b"mdat", mdat_c)
    open(chemin, "wb").write(ftyp + meta(base) + mdat)


def opacite(elements, refs, principal):
    for t, de, vers in refs:
        if t == b"auxl" and principal in vers:
            return de
    return None


sortie, recette, source = sys.argv[1:4]
principal, el, refs = lire(source)
if recette == "idat":
    ecrire(sortie, principal, el, refs, methodes={principal: 1}, morceaux={principal: 3})
elif recette == "grand":
    # Grilles : dimensions de sortie sur 32 bits (drapeau 1).
    for e in el.values():
        if e[0] == b"grid" and not e[1][1] & 1:
            v, dr, li, co, l, h = struct.unpack(">BBBBHH", e[1][:8])
            e[1] = struct.pack(">BBBBII", v, dr | 1, li, co, l, h)
    ecrire(sortie, principal, el, refs, grand=True, morceaux={principal: 2})
elif recette == "nombreuses":
    ecrire(sortie, principal, el, refs, grand=True, en_tete=[(b"zzzz", struct.pack(">H", k)) for k in range(300)])
elif recette == "index":
    ecrire(sortie, principal, el, refs, morceaux={principal: 2}, t_index=4)
elif recette == "base":
    ecrire(sortie, principal, el, refs, morceaux={principal: 2}, base_mdat=True)
elif recette == "opacite-autre":
    p2, el2, refs2 = lire(sys.argv[4])
    a, a2 = opacite(el, refs, principal), opacite(el2, refs2, p2)
    el[a] = el2[a2]
    ecrire(sortie, principal, el, refs)
elif recette == "aux-hevc":
    a = opacite(el, refs, principal)
    el[a][2] = [(t, bytes(4) + b"urn:mpeg:hevc:2015:auxid:1\0", e) if t == b"auxC" else (t, c, e) for t, c, e in el[a][2]]
    ecrire(sortie, principal, el, refs)
elif recette == "clap-fraction":
    # 81/2 × 63/1 : largeur non entière, découpe ignorée.
    el[principal][2].append((b"clap", struct.pack(">8I", 81, 2, 63, 1, 0, 1, 0, 1), True))
    ecrire(sortie, principal, el, refs)
elif recette == "morceaux":
    ecrire(sortie, principal, el, refs, morceaux={principal: 2}, longueur_nulle=True)
elif recette == "neutres":
    el[principal][2] = [(b"zzzz", b"\1\2\3", False), (b"colr", b"prof" + bytes(16), True)] + [p for p in el[principal][2] if p[0] != b"pixi"] + [(b"pixi", bytes(4) + b"\3\x0A\x0A\x0A", True)]
    ecrire(sortie, principal, el, refs)
else:
    sys.exit("recette inconnue : " + recette)

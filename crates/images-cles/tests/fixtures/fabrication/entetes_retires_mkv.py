#!/usr/bin/env python3
# Matroska à compression « header stripping » (ContentCompAlgo 3), comme
# l'écrivaient mkvmerge 4 et 5 pour le MPEG-4 Part 2 : les 3 octets communs à
# toutes les images de la piste vidéo (00 00 01, début des codes de départ) sont ôtés
# des blocs et déclarés dans ContentCompSettings. L'index (Cues) devient Void.
#   entetes_retires_mkv.py entree.mkv sortie.mkv
import sys
PREFIXE = b"\x00\x00\x01"
d = open(sys.argv[1], "rb").read()

def vint(o, garder):
    b0 = d[o]
    n = 8 - b0.bit_length() + 1
    v = b0 if garder else b0 & (0xFF >> n)
    for k in range(1, n):
        v = (v << 8) | d[o + k]
    return v, n

def taille(v, n):
    """Taille sur n octets (marqueur compris)."""
    return ((1 << (7 * n)) | v).to_bytes(n, "big") if v < (1 << (7 * n)) - 1 else None

def element(id_, corps):
    for n in range(1, 9):
        t = taille(len(corps), n)
        if t:
            return id_ + t + corps

def fils(o, fin):
    while o < fin:
        id_, ni = vint(o, True)
        t, nt = vint(o + ni, False)
        yield id_, o, ni, nt, o + ni + nt, t
        o += ni + nt + t

def refaire(o, fin, profondeur):
    out = b""
    for id_, debut, ni, nt, corps, t in fils(o, fin):
        brut_id = d[debut:debut + ni]
        if id_ == 0x1F43B675:  # Cluster
            out += element(brut_id, refaire(corps, corps + t, profondeur + 1))
        elif id_ == 0xA3:  # SimpleBlock
            piste, n = vint(corps, False)
            entete = d[corps:corps + n + 3]
            image = d[corps + n + 3:corps + t]
            if piste == 1:
                assert image.startswith(PREFIXE), image[:8]
                image = image[len(PREFIXE):]
            out += element(brut_id, entete + image)
        elif id_ == 0x1C53BB6B:  # Cues → Void
            out += element(b"\xEC", bytes(t))
        elif id_ in (0x1654AE6B, 0xAE):  # Tracks, TrackEntry
            corps2 = refaire(corps, corps + t, profondeur + 1)
            if id_ == 0xAE:
                comp = element(b"\x42\x54", b"\x03") + element(b"\x42\x55", PREFIXE)
                enc = element(b"\x50\x31", b"\x00") + element(b"\x50\x32", b"\x01") + element(b"\x50\x33", b"\x00") + element(b"\x50\x34", comp)
                corps2 += element(b"\x6D\x80", element(b"\x62\x40", enc))
            out += element(brut_id, corps2)
        else:
            out += d[debut:corps + t]
    return out

sortie = b""
for id_, debut, ni, nt, corps, t in fils(0, len(d)):
    if id_ == 0x18538067:  # Segment
        sortie += element(d[debut:debut + ni], refaire(corps, min(corps + t, len(d)), 1))
    else:
        sortie += d[debut:corps + t]
open(sys.argv[2], "wb").write(sortie)

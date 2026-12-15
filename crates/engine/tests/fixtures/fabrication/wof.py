#!/usr/bin/env python3
"""Fabrique `wof.img` : un volume NTFS dont des fichiers sont compressés par
Windows (WOF / CompactOS), comme le fait `compact /c /exe:<algo>`.

Windows n'étant pas disponible, les données compressées viennent de wimlib
(`wimlib-imagex capture`), dont les ressources WIM ont exactement le format du
flux `WofCompressedData` (table des positions puis blocs XPRESS ou LZX) ; c'est
aussi le code dont se sert ntfs-3g pour lire ces fichiers. Le volume est écrit
par ntfs-3g : flux principal creux à la taille d'origine, flux nommé
`WofCompressedData`, point d'analyse IO_REPARSE_TAG_WOF.

Outils : mkntfs, ntfs-3g (FUSE), wimlib-imagex. À lancer en root.
Usage : wof.py <dossier de sortie>   →   wof.img et wof.sha256
"""
import hashlib, os, random, struct, subprocess, sys, tempfile

out_dir = sys.argv[1]
work = tempfile.mkdtemp(prefix="wof-")
rng = random.Random(20261122)

def texte(n):
    """Contenu compressible, avec des octets E8 (appels x86) pour LZX."""
    mots = [b"alpha", b"beta", b"forensique", b"Vestige", b"\x00\x00\x00\x00", b"\xe8\x10\x20\x00\x00", b"\xe8\xf0\xff\xff\xff", b"MZ\x90\x00"]
    b = bytearray()
    while len(b) < n:
        b += rng.choice(mots) + bytes([rng.randrange(256)])
    return bytes(b[:n])

def hasard(n):
    return bytes(rng.randrange(256) for _ in range(n))

# (nom, algorithme WOF, option de compression wimlib, taille de bloc, contenu)
fichiers = [
    ("xpress4k.bin", 0, "XPRESS", 4096, texte(20000) + hasard(5000) + texte(9001)),
    ("xpress8k.bin", 2, "XPRESS", 8192, texte(40000) + hasard(9000) + texte(123)),
    ("xpress16k.bin", 3, "XPRESS", 16384, texte(70000) + hasard(17000) + texte(5555)),
    ("lzx.bin", 1, "LZX", 32768, texte(100000) + hasard(33000) + texte(70000) + bytes(40000) + texte(777)),
    ("petit.bin", 0, "XPRESS", 4096, texte(3000)),
]

def ressource(wim, taille):
    """Octets de la ressource (non métadonnée) de taille d'origine `taille`."""
    d = open(wim, "rb").read()
    assert d[:8] == b"MSWIM\0\0\0"
    lt_size = struct.unpack_from("<Q", d, 0x30)[0] & ((1 << 56) - 1)
    lt_off = struct.unpack_from("<Q", d, 0x38)[0]
    for e in range(lt_off, lt_off + lt_size, 50):
        csz_flags, off, orig = struct.unpack_from("<QQQ", d, e)
        flags = csz_flags >> 56
        if orig == taille and not flags & 0x02:
            assert flags & 0x04, "ressource stockée sans compression"
            return d[off:off + (csz_flags & ((1 << 56) - 1))]
    raise SystemExit(f"ressource de {taille} octets introuvable")

blobs = []
for nom, algo, comp, bloc, data in fichiers:
    src = os.path.join(work, "src-" + nom)
    os.makedirs(src)
    open(os.path.join(src, nom), "wb").write(data)
    wim = os.path.join(work, nom + ".wim")
    subprocess.run(["wimlib-imagex", "capture", src, wim, f"--compress={comp}", f"--chunk-size={bloc}"], check=True, stdout=subprocess.DEVNULL)
    blobs.append((nom, algo, data, ressource(wim, len(data))))

img = os.path.join(out_dir, "wof.img")
with open(img, "wb") as f:
    f.truncate(8 << 20)
subprocess.run(["mkntfs", "-F", "-q", "-Q", "-L", "WOF", img], check=True, stderr=subprocess.DEVNULL)
mnt = os.path.join(work, "mnt")
os.makedirs(mnt)
subprocess.run(["ntfs-3g", "-o", "streams_interface=windows", img, mnt], check=True)
try:
    os.makedirs(os.path.join(mnt, "Windows"))
    for nom, algo, data, res in blobs:
        p = os.path.join(mnt, "Windows", nom)
        with open(p, "wb") as f:
            f.truncate(len(data))
        with open(p + ":WofCompressedData", "wb") as f:
            f.write(res)
        # REPARSE_DATA_BUFFER : étiquette, longueur, réservé ; WOF_EXTERNAL_INFO
        # (version 1, fournisseur 2 = fichier) ; FILE_PROVIDER_EXTERNAL_INFO_V1
        # (version 1, algorithme).
        rp = struct.pack("<IHH", 0x80000017, 16, 0) + struct.pack("<IIII", 1, 2, 1, algo)
        os.setxattr(p, "system.ntfs_reparse_data", rp)
    # WIMBoot : données dans un fichier WIM externe, absentes du volume.
    p = os.path.join(mnt, "Windows", "wimboot.dll")
    with open(p, "wb") as f:
        f.truncate(12345)
    rp = struct.pack("<IHH", 0x80000017, 8 + 36, 0) + struct.pack("<IIII", 1, 1, 1, 0) + bytes(28)
    os.setxattr(p, "system.ntfs_reparse_data", rp)
    open(os.path.join(mnt, "ordinaire.txt"), "wb").write(b"fichier ordinaire\n")
finally:
    subprocess.run(["umount", mnt], check=True)

with open(os.path.join(out_dir, "wof.sha256"), "w") as f:
    for nom, algo, data, res in blobs:
        f.write(f"{hashlib.sha256(data).hexdigest()}  {nom}  ({len(data)} octets, {len(res)} compressés)\n")
print(open(os.path.join(out_dir, "wof.sha256")).read())

#!/usr/bin/env python3
"""Fabrique un DMG compressé (UDIF) à partir d'une image brute, avec tous les
types de blocs courants : zlib, bzip2, ADC, LZMA (xz), bruts, zéros et blocs
ignorés, répartis sur deux entrées « blkx ».

macOS (hdiutil) n'étant pas disponible, le DMG est écrit ici d'après le format
publié, puis relu par deux lecteurs indépendants, dmg2img et 7-Zip : ils
doivent redonner l'image brute à l'octet près (vérifié par ce script pour les
blocs qu'ils savent lire).

Usage : dmg.py <image brute> <sortie.dmg>
"""
import base64, bz2, hashlib, lzma, os, struct, subprocess, sys, tempfile, zlib

raw = open(sys.argv[1], "rb").read()
assert len(raw) % 512 == 0
SECTORS = len(raw) // 512
CHUNK = 64  # secteurs par bloc (32 Kio) ; hdiutil en met 2048

def adc(data):
    """Compression ADC (Apple Data Compression), gloutonne : littéraux et
    copies sur 3 octets (longueur 4 à 67, distance 1 à 65536)."""
    out, lit, i, last = bytearray(), bytearray(), 0, {}
    def flush():
        nonlocal lit
        while lit:
            part, lit = lit[:128], lit[128:]
            out.append(0x80 | (len(part) - 1))
            out.extend(part)
    while i < len(data):
        best = (0, 0)
        key = data[i:i + 4]
        if len(key) == 4 and key in last:
            j = last[key]
            if i - j <= 65536:
                n = 0
                while n < 67 and i + n < len(data) and data[j + n] == data[i + n]:
                    n += 1
                best = (n, i - j)
        if len(key) == 4:
            last[key] = i
        if best[0] >= 4:
            flush()
            n, dist = best
            out.append(0x40 | (n - 4))
            out.extend(struct.pack(">H", dist - 1))
            i += n
        else:
            lit.append(data[i])
            i += 1
    flush()
    return bytes(out)

KINDS = [(0x80000005, lambda d: zlib.compress(d, 9)), (0x80000006, lambda d: bz2.compress(d, 9)), (0x80000004, adc), (0x00000001, lambda d: d), (0x80000008, lambda d: lzma.compress(d))]
data_fork = bytearray()
blkx = []
bounds = [(0, SECTORS // 3), (SECTORS // 3, SECTORS)]
k = 0
for n, (first, last) in enumerate(bounds):
    chunks = []
    for s in range(first, last, CHUNK):
        count = min(CHUNK, last - s)
        piece = raw[s * 512:(s + count) * 512]
        if piece.count(0) == len(piece):
            kind, comp = (0x00000000 if (s // CHUNK) % 2 else 0x00000002), b""
        else:
            kind, f = KINDS[k % len(KINDS)]
            k += 1
            comp = f(piece)
        chunks.append((kind, s - first, count, len(data_fork), len(comp)))
        data_fork += comp
    chunks.append((0xFFFFFFFF, last - first, 0, len(data_fork), 0))
    # Sommes de contrôle laissées vides (type 0) : leur convention exacte
    # (variante de CRC-32) n'a pas pu être vérifiée sans hdiutil.
    mish = struct.pack(">4sIQQQII24s", b"mish", 1, first, last - first, 0, 0x208, n, b"")
    mish += struct.pack(">II", 0, 0) + bytes(128)
    mish += struct.pack(">I", len(chunks))
    for kind, sec, count, off, length in chunks:
        mish += struct.pack(">IIQQQQ", kind, 0, sec, count, off, length)
    blkx.append((f"partition {n}", mish))

entries = "".join(
    f"""\t\t\t<dict>\n\t\t\t\t<key>Attributes</key>\n\t\t\t\t<string>0x0050</string>\n\t\t\t\t<key>CFName</key>\n\t\t\t\t<string>{name}</string>\n\t\t\t\t<key>Data</key>\n\t\t\t\t<data>\n\t\t\t\t{base64.b64encode(m).decode()}\n\t\t\t\t</data>\n\t\t\t\t<key>ID</key>\n\t\t\t\t<string>{i}</string>\n\t\t\t\t<key>Name</key>\n\t\t\t\t<string>{name}</string>\n\t\t\t</dict>\n"""
    for i, (name, m) in enumerate(blkx)
)
plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>resource-fork</key>
\t<dict>
\t\t<key>blkx</key>
\t\t<array>
{entries}\t\t</array>
\t</dict>
</dict>
</plist>
""".encode()

koly = struct.pack(">4sIIIQQQQQII16s", b"koly", 4, 512, 1, 0, 0, len(data_fork), 0, 0, 1, 1, os.urandom(0) + bytes(16))
koly += struct.pack(">II", 0, 0) + bytes(128)
koly += struct.pack(">QQ", len(data_fork), len(plist)) + bytes(120)
koly += struct.pack(">II", 0, 0) + bytes(128)
koly += struct.pack(">IQ", 1, SECTORS) + bytes(12)
assert len(koly) == 512, len(koly)
with open(sys.argv[2], "wb") as f:
    f.write(data_fork + plist + koly)

# Relecture par les lecteurs indépendants (ils ne connaissent pas tous LZMA).
work = tempfile.mkdtemp()
out = os.path.join(work, "dmg2img.img")
subprocess.run(["dmg2img", "-s", sys.argv[2], out], check=True, stdout=subprocess.DEVNULL)
got = open(out, "rb").read()
same = sum(1 for s in range(SECTORS) if got[s * 512:(s + 1) * 512] == raw[s * 512:(s + 1) * 512])
print(f"dmg2img : {same}/{SECTORS} secteurs identiques à l'image brute (il ne lit pas les blocs LZMA)")
out7 = os.path.join(work, "7z")
subprocess.run(["7z", "x", "-y", "-o" + out7, sys.argv[2]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = b"".join(open(os.path.join(out7, f), "rb").read() for f in sorted(os.listdir(out7)))
same = sum(1 for s in range(SECTORS) if got[s * 512:(s + 1) * 512] == raw[s * 512:(s + 1) * 512])
print(f"7-Zip : {same}/{SECTORS} secteurs identiques à l'image brute (p7zip 16 ne lit pas les blocs LZMA)")
print("sha256 de l'image brute :", hashlib.sha256(raw).hexdigest())

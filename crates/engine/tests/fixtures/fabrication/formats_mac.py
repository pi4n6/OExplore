#!/usr/bin/env python3
"""Disque d'un Mac acquis déchiffré, dans chacun des formats d'image que lit Vestige.

Le disque (GPT, secteurs de 512 octets, 11 Mio) :
 1. un conteneur APFS fait par mkapfs (apfsprogs), dont le volume est marqué
    chiffré dans son superbloc (drapeau UNENCRYPTED retiré, ONEKEY posé, somme
    de Fletcher recalculée) alors que ses blocs sont en clair. C'est ce que
    donnent les outils de collecte des Mac à puce T2 ou Apple Silicon, qui
    lisent le disque à travers la puce : les métadonnées gardent la marque du
    chiffrement matériel, les données arrivent déchiffrées ;
 2. une partition de données sans système de fichiers reconnu, faite d'un même
    bloc de 512 octets aléatoires répété : plus de 7,2 bits par octet sur 512
    octets (ce qui suffisait à la présumer chiffrée), aucun hasard sur 64 Kio.

Formats écrits d'après leurs spécifications publiées (aucun outil de référence
n'était disponible) ; chacun doit redonner le disque brut à l'octet près, ce
que vérifie l'essai `tests/mac_dechiffre.rs` :
  brut ; E01 (EWF v1, blocs zlib) ; AFF4 (carte et flux tassé sans les zones
  vides, l'image désignant le flux avant la carte) ; VHD fixe et dynamique ;
  VHDX ; VMDK clairsemé monolithique ; QCOW2 v3 ; DMG (UDIF, par dmg.py).

Usage : formats_mac.py <mkapfs> <dossier de sortie> [apfsck]
"""
import gzip, hashlib, os, struct, subprocess, sys, tempfile, time, uuid, zipfile, zlib

MKAPFS, OUT = sys.argv[1], sys.argv[2]
APFSCK = sys.argv[3] if len(sys.argv) > 3 else None
os.makedirs(OUT, exist_ok=True)
SECTOR = 512
MIB = 1 << 20
TOTAL = 11 * MIB
P1 = (1 * MIB, 8 * MIB)   # conteneur APFS
P2 = (9 * MIB, 1 * MIB)   # données sans système de fichiers reconnu
FIXED_UUID = uuid.UUID("5d0c8a3e-6f1b-4a57-9d3c-2b8e7f40a1c6")


def fletcher64(block):
    s1 = s2 = 0
    for (w,) in struct.iter_unpack("<I", block[8:]):
        s1 = (s1 + w) % 0xFFFFFFFF
        s2 = (s2 + s1) % 0xFFFFFFFF
    c1 = 0xFFFFFFFF - (s1 + s2) % 0xFFFFFFFF
    c2 = 0xFFFFFFFF - (s1 + c1) % 0xFFFFFFFF
    return struct.pack("<Q", (c2 << 32) | c1)


BS = 4096
TEMOIN = "".join(f"Ligne {i:04d} du fichier témoin, lu sans clé dans un volume marqué chiffré.\n" for i in range(120)).encode()


def crc32c_brut(crc, data):
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc


class Apfs:
    """Conteneur APFS de mkapfs (un volume, arbres réduits à leur racine), retouché en place."""

    def __init__(self, d):
        self.d = d
        self.blocks = {}
        for i in range(len(d) // BS):
            typ = struct.unpack_from("<I", d, i * BS + 24)[0]
            self.blocks.setdefault(typ & 0xFFFF, []).append(i)
        (self.apsb,) = [i for i in self.blocks[0x0d] if d[i * BS + 32:i * BS + 36] == b"APSB"]
        (self.spaceman,) = self.blocks[0x05]
        (self.cib,) = self.blocks[0x07]
        self.bitmap = self.u64(self.cib, 64)
        omap = self.u64(self.apsb, 128)
        self.omap_tree = self.u64(omap, 48)
        root_oid = self.u64(self.apsb, 136)
        self.fstree = next(p for k, v, p in self.records_omap() if k == root_oid)
        self.extentref = self.u64(self.apsb, 144)

    def u64(self, blk, off):
        return struct.unpack_from("<Q", self.d, blk * BS + off)[0]

    def put(self, blk, off, fmt, *v):
        struct.pack_into(fmt, self.d, blk * BS + off, *v)

    def seal(self, blk):
        self.d[blk * BS:blk * BS + 8] = fletcher64(bytes(self.d[blk * BS:(blk + 1) * BS]))

    def records_omap(self):
        for k, v in self.node(self.omap_tree, fixed=True):
            yield struct.unpack_from("<Q", k)[0], v, struct.unpack_from("<Q", v, 8)[0]

    def node(self, blk, fixed=False):
        b = self.d[blk * BS:(blk + 1) * BS]
        flags, _, n = struct.unpack_from("<HHI", b, 32)
        toc = 56 + struct.unpack_from("<H", b, 40)[0]
        keys = toc + struct.unpack_from("<H", b, 42)[0]
        vend = BS - 40
        out = []
        for i in range(n):
            if fixed:
                ko, vo = struct.unpack_from("<HH", b, toc + i * 4)
                kl, vl = 16, 16
            else:
                ko, kl, vo, vl = struct.unpack_from("<HHHH", b, toc + i * 8)
            out.append((bytes(b[keys + ko:keys + ko + kl]), bytes(b[vend - vo:vend - vo + vl])))
        return out

    def rewrite(self, blk, records, sort_key):
        """Réécrit une racine-feuille à clés et valeurs de taille variable, entrées triées."""
        records = sorted(records, key=sort_key)
        b = self.d
        base = blk * BS
        toc_len = struct.unpack_from("<H", b, base + 42)[0]
        assert len(records) * 8 <= toc_len
        keys_at, vend = base + 56 + toc_len, base + BS - 40
        kpos = vpos = 0
        for i, (k, v) in enumerate(records):
            b[keys_at + kpos:keys_at + kpos + len(k)] = k
            vpos += len(v)
            b[vend - vpos:vend - vpos + len(v)] = v
            struct.pack_into("<HHHH", b, base + 56 + i * 8, kpos, len(k), vpos, len(v))
            kpos += len(k)
        free = (vend - vpos) - (keys_at + kpos)
        b[keys_at + kpos:vend - vpos] = bytes(free)
        struct.pack_into("<I", b, base + 36, len(records))
        struct.pack_into("<HHHHHH", b, base + 44, kpos, free, 0xFFFF, 0, 0xFFFF, 0)
        struct.pack_into("<IIQ", b, base + BS - 40 + 16, max(len(k) for k, _ in records), max(len(v) for _, v in records), len(records))
        self.seal(blk)

    def allocate(self, n):
        """n blocs libres contigus, marqués occupés dans la table d'allocation."""
        bm = self.bitmap * BS
        used = lambda i: self.d[bm + i // 8] >> (i % 8) & 1
        start = next(s for s in range(1024, 2048 - n) if not any(used(s + j) for j in range(n)))
        for j in range(start, start + n):
            self.d[bm + j // 8] |= 1 << (j % 8)
        self.put(self.cib, 60, "<I", struct.unpack_from("<I", self.d, self.cib * BS + 60)[0] - n)
        self.seal(self.cib)
        self.put(self.spaceman, 72, "<Q", self.u64(self.spaceman, 72) - n)
        self.seal(self.spaceman)
        return start

    def add_file(self, name, content):
        n = -(-len(content) // BS)
        start = self.allocate(n)
        self.d[start * BS:start * BS + len(content)] = content
        fid = self.u64(self.apsb, 176)
        fs = self.node(self.fstree)
        root = next(i for i, (k, _) in enumerate(fs) if struct.unpack_from("<Q", k)[0] == (3 << 60) | 2)
        k, v = fs[root]
        v = bytearray(v)
        struct.pack_into("<I", v, 56, struct.unpack_from("<I", v, 56)[0] + 1)  # nchildren
        fs[root] = (k, bytes(v))
        when = struct.unpack_from("<Q", v, 16)[0]
        raw = name.encode() + b"\0"
        h = 0xFFFFFFFF
        for c in name:
            h = crc32c_brut(h, struct.pack("<I", ord(c)))
        drec_key = struct.pack("<QI", (9 << 60) | 2, ((h & 0x3FFFFF) << 10) | len(raw)) + raw
        nm = raw.ljust(-(-len(raw) // 8) * 8, b"\0")
        dstream = struct.pack("<QQQQQ", len(content), n * BS, 0, len(content), 0)
        xf = struct.pack("<HH", 2, len(nm) + len(dstream)) + struct.pack("<BBH", 4, 2, len(raw)) + struct.pack("<BBH", 8, 0x20, len(dstream)) + nm + dstream
        inode = struct.pack("<QQQQQQQIIIIIIHHQ", 2, fid, when, when, when, when, 0x8000, 1, 0, 0, 0, 99, 99, 0o100644, 0, 0) + xf
        fs += [
            (drec_key, struct.pack("<QQH", fid, when, 8)),
            (struct.pack("<Q", (3 << 60) | fid), inode),
            (struct.pack("<Q", (6 << 60) | fid), struct.pack("<I", 1)),
            (struct.pack("<QQ", (8 << 60) | fid, 0), struct.pack("<QQQ", n * BS, start, 0)),
        ]

        def order(r):
            k = r[0]
            hdr = struct.unpack_from("<Q", k)[0]
            rest = (struct.unpack_from("<I", k, 8)[0] & ~0x3FF, k[12:]) if hdr >> 60 == 9 else (0, k[8:])
            return (hdr & ((1 << 60) - 1), hdr >> 60) + rest

        self.rewrite(self.fstree, fs, order)
        ext = self.node(self.extentref) + [(struct.pack("<Q", (2 << 60) | start), struct.pack("<QQi", n | (1 << 60), fid, 1))]
        self.rewrite(self.extentref, ext, lambda r: struct.unpack_from("<Q", r[0])[0] & ((1 << 60) - 1))
        for off, add in ((176, 1), (184, 1), (88, n), (224, n)):  # identifiant suivant, fichiers, blocs du volume
            self.put(self.apsb, off, "<Q", self.u64(self.apsb, off) + add)
        self.seal(self.apsb)

    def mark_encrypted(self):
        """Ce qu'une copie conforme des métadonnées d'un volume FileVault garde : drapeaux du
        superbloc (UNENCRYPTED retiré, ONEKEY posé) et entrées de la carte des objets marquées
        chiffrées. Les blocs, eux, restent en clair."""
        flags = self.u64(self.apsb, 264)
        self.put(self.apsb, 264, "<Q", (flags & ~0x1) | 0x8)
        self.seal(self.apsb)
        b, base = self.d, self.omap_tree * BS
        toc = base + 56 + struct.unpack_from("<H", b, base + 40)[0]
        vend = base + BS - 40
        for i in range(struct.unpack_from("<I", b, base + 36)[0]):
            vo = struct.unpack_from("<H", b, toc + i * 4 + 2)[0]
            struct.pack_into("<I", b, vend - vo, struct.unpack_from("<I", b, vend - vo)[0] | 0x4)
        self.seal(self.omap_tree)


def apfs_marque_chiffre(apfsck=None):
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "apfs.img")
        with open(p, "wb") as f:
            f.truncate(P1[1])
        subprocess.run([MKAPFS, "-L", "Macintosh HD - Data", "-U", str(FIXED_UUID), "-u", str(FIXED_UUID), p], check=True)
        a = Apfs(bytearray(open(p, "rb").read()))
        a.add_file("temoin.txt", TEMOIN)
        if apfsck:
            # Le fichier ajouté doit laisser un conteneur cohérent aux yeux d'apfsck.
            open(p, "wb").write(a.d)
            subprocess.run([apfsck, "-cuw", p], check=True)
        a.mark_encrypted()
    return bytes(a.d)


def guid_bytes(s):
    return uuid.UUID(s).bytes_le


def gpt_disk(parts):
    """parts : (début, taille, GUID de type, nom, données)."""
    disk = bytearray(TOTAL)
    for start, size, _, _, data in parts:
        disk[start:start + len(data)] = data
    n = TOTAL // SECTOR
    entries = bytearray(128 * 128)
    for i, (start, size, tguid, name, _) in enumerate(parts):
        e = guid_bytes(tguid) + uuid.UUID(int=0x1000 + i).bytes_le
        e += struct.pack("<QQQ", start // SECTOR, (start + size) // SECTOR - 1, 0)
        e += name.encode("utf-16-le").ljust(72, b"\0")
        entries[i * 128:(i + 1) * 128] = e
    ecrc = zlib.crc32(entries)

    def header(current, backup, table):
        h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x00010000, 92, 0, 0, current, backup, 34, n - 34,
                                  uuid.UUID(int=0xD15C).bytes_le, table, 128, 128, ecrc))
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)))
        return bytes(h).ljust(SECTOR, b"\0")

    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\x02\0", 0xEE, b"\xff\xff\xff", 1, min(n - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    disk[0:SECTOR] = mbr
    disk[SECTOR:2 * SECTOR] = header(1, n - 1, 2)
    disk[2 * SECTOR:34 * SECTOR] = entries
    disk[(n - 33) * SECTOR:(n - 1) * SECTOR] = entries
    disk[(n - 1) * SECTOR:] = header(n - 1, 1, n - 33)
    return bytes(disk)


def write(name, data):
    with gzip.open(os.path.join(OUT, name + ".gz"), "wb", compresslevel=9) as f:
        f.write(data)
    print(f"{name}: {len(data)} octets")


# ------------------------------------------------------------------ disque

bloc = hashlib.shake_256(b"vestige").digest(512)
disk = gpt_disk([
    (P1[0], P1[1], "7C3457EF-0000-11AA-AA11-00306543ECAC", "Conteneur", apfs_marque_chiffre(APFSCK)),
    (P2[0], P2[1], "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "Donnees", bloc * (P2[1] // 512)),
])
write("mac_dechiffre.img", disk)

# ------------------------------------------------------------------ E01


def section(kind, next_off, size):
    d = kind.encode().ljust(16, b"\0") + struct.pack("<QQ", next_off, size) + b"\0" * 40
    return d + struct.pack("<I", zlib.adler32(d))


def e01(raw):
    spc = 64
    chunk = spc * SECTOR
    chunks = [zlib.compress(raw[i:i + chunk], 9) for i in range(0, len(raw), chunk)]
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01\x01\x00\x00\x00")
    text = "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\nMAC-01\t1\tdisque Mac dechiffre\tVestige\tessai\t1\tLinux\t2026 11 23 12 00 00\t2026 11 23 12 00 00\t0\n\n"
    head = zlib.compress(text.encode("ascii"))
    pos = len(out)
    out += section("header", pos + 76 + len(head), 76 + len(head)) + head
    vol = bytearray(1052)
    vol[0] = 1
    struct.pack_into("<IIIQ", vol, 4, len(chunks), spc, SECTOR, len(raw) // SECTOR)
    vol[36] = 1
    struct.pack_into("<I", vol, 1048, zlib.adler32(bytes(vol[:1048])))
    pos = len(out)
    out += section("volume", pos + 76 + 1052, 76 + 1052) + vol
    pos = len(out)
    body = b"".join(chunks)
    offsets, at = [], pos + 76
    for c in chunks:
        offsets.append(at)
        at += len(c)
    out += section("sectors", pos + 76 + len(body), 76 + len(body)) + body
    for kind in ("table", "table2"):
        pos = len(out)
        th = struct.pack("<IIQ", len(chunks), 0, 0)
        th += struct.pack("<II", zlib.adler32(th), 0)
        ent = b"".join(struct.pack("<I", o | 0x80000000) for o in offsets)
        tb = th + ent + struct.pack("<I", zlib.adler32(ent))
        out += section(kind, pos + 76 + len(tb), 76 + len(tb)) + tb
    pos = len(out)
    out += section("done", pos, 76)
    return bytes(out)


write("mac_dechiffre.E01", e01(disk))

# ------------------------------------------------------------------ AFF4


def aff4(raw):
    chunk, per = 32768, 64
    # Flux tassé : les blocs non nuls, bout à bout ; la carte les remet en place.
    ranges, packed = [], bytearray()
    for i in range(0, len(raw), chunk):
        c = raw[i:i + chunk]
        if c.count(0) == len(c):
            continue
        if ranges and ranges[-1][0] + ranges[-1][1] == i:
            ranges[-1][1] += len(c)
        else:
            ranges.append([i, len(c), len(packed)])
        packed += c
    vol_urn, flux, carte, image = "aff4://vol-mac", "aff4://flux-mac", "aff4://carte-mac", "aff4://image-mac"
    enc = lambda u: u.replace("aff4://", "aff4%3A%2F%2F")
    buf = tempfile.SpooledTemporaryFile()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("version.txt", "major=1\nminor=0\ntool=formats_mac.py\n")
        z.writestr("container.description", vol_urn)
        for b in range(0, len(packed), chunk * per):
            seg = packed[b:b + chunk * per]
            body, index = bytearray(), bytearray()
            for c in range(0, len(seg), chunk):
                p = zlib.compress(bytes(seg[c:c + chunk]), 9)
                if len(p) >= chunk:
                    p = bytes(seg[c:c + chunk]).ljust(chunk, b"\0")
                index += struct.pack("<QI", len(body), len(p))
                body += p
            name = f"{enc(flux)}/{b // (chunk * per):08d}"
            z.writestr(name, bytes(body))
            z.writestr(name + ".index", bytes(index))
        z.writestr(f"{enc(carte)}/map", b"".join(struct.pack("<QQQI", m, l, t, 0) for m, l, t in ranges))
        z.writestr(f"{enc(carte)}/idx", flux + "\n")
        turtle = (
            "@prefix aff4: <http://aff4.org/Schema#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
            f"@prefix : <{vol_urn}> .\n"
            f"<{flux}> a aff4:ImageStream ; aff4:chunkSize 32768 ; aff4:chunksInSegment {per} ;\n"
            f"  aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> ; aff4:size {len(packed)} ; aff4:stored : ; aff4:target <{carte}> .\n"
            f"<{carte}> a aff4:Map ; aff4:dependentStream <{flux}> ; aff4:mapGapDefaultStream aff4:Zero ;\n"
            f"  aff4:size {len(raw)} ; aff4:stored : ; aff4:target <{image}> .\n"
            f"<{image}> a aff4:Image, aff4:DiskImage, aff4:DiscontiguousImage ; aff4:dataStream <{flux}>, <{carte}> ;\n"
            f"  aff4:size {len(raw)} ; aff4:blockSize 512 ; aff4:stored : .\n"
            ": a aff4:ZipVolume .\n"
        )
        z.writestr("information.turtle", turtle)
        z.comment = vol_urn.encode()
    buf.seek(0)
    return buf.read(), len(packed)


data, tasse = aff4(disk)
assert tasse < len(disk), "le flux tassé doit être plus court que le disque"
write("mac_dechiffre.aff4", data)

# ------------------------------------------------------------------ VHD


def vhd_footer(size, kind, data_offset):
    cyl = min(size // (16 * 63 * SECTOR), 65535)
    f = bytearray(struct.pack(">8sIIQI4sI4sQQHBBII16sB", b"conectix", 2, 0x00010000, data_offset, 0, b"vest", 0x00010000, b"Wi2k",
                              size, size, cyl, 16, 63, kind, 0, FIXED_UUID.bytes, 0)).ljust(SECTOR, b"\0")
    struct.pack_into(">I", f, 64, (~sum(f)) & 0xFFFFFFFF)
    return bytes(f)


write("mac_dechiffre_fixe.vhd", disk + vhd_footer(len(disk), 2, 0xFFFFFFFFFFFFFFFF))


def vhd_dynamic(raw):
    block = 2 * MIB
    nblocks = -(-len(raw) // block)
    footer = vhd_footer(len(raw), 3, 512)
    bat_off = 1536
    bat_len = -(-nblocks * 4 // SECTOR) * SECTOR
    hdr = bytearray(struct.pack(">8sQQIIII16sII", b"cxsparse", 0xFFFFFFFFFFFFFFFF, bat_off, 0x00010000, nblocks, block, 0, b"\0" * 16, 0, 0)).ljust(1024, b"\0")
    struct.pack_into(">I", hdr, 36, (~sum(hdr)) & 0xFFFFFFFF)
    bat = [0xFFFFFFFF] * nblocks
    body = bytearray()
    at = bat_off + bat_len
    for i in range(nblocks):
        b = raw[i * block:(i + 1) * block]
        if b.count(0) == len(b):
            continue
        bat[i] = (at + len(body)) // SECTOR
        body += b"\xff" * SECTOR + b.ljust(block, b"\0")
    bat_bytes = b"".join(struct.pack(">I", x) for x in bat).ljust(bat_len, b"\xff")
    return footer + bytes(hdr) + bat_bytes + bytes(body) + footer


write("mac_dechiffre_dyn.vhd", vhd_dynamic(disk))

# ------------------------------------------------------------------ VHDX


def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def vhdx(raw):
    block = MIB
    g = lambda s: uuid.UUID(s).bytes_le
    BAT, META = g("2DC27766-F623-4200-9D64-115E9BFD4A08"), g("8B7CA206-4790-4B9A-B8FE-575F050F886E")
    PARAMS, SIZE, DISKID = g("CAA16737-FA36-4D43-B3B6-33F0AA44E76B"), g("2FA54224-CD1B-4876-B211-5DBED83BF4B8"), g("BECA12AB-B2E6-4523-93EF-C309E000C746")
    LSS, PSS = g("8141BF1D-A96F-4709-BA47-F233A8FAAB5F"), g("CDA348C7-445D-4471-9CC9-E9885251C556")
    out = bytearray(4 * MIB)
    out[0:8] = b"vhdxfile"
    out[8:8 + 2 * len("formats_mac.py")] = "formats_mac.py".encode("utf-16-le")
    for i, at in enumerate((64 << 10, 128 << 10)):
        h = bytearray(4096)
        struct.pack_into("<4sIQ16s16s16sHHII", h, 0, b"head", 0, i + 1, uuid.UUID(int=1).bytes_le, uuid.UUID(int=2).bytes_le, b"\0" * 16, 0, 1, MIB, MIB)
        struct.pack_into("<I", h, 4, crc32c(bytes(h)))
        out[at:at + 4096] = h
    rt = bytearray(64 << 10)
    struct.pack_into("<4sIII", rt, 0, b"regi", 0, 2, 0)
    rt[16:48] = BAT + struct.pack("<QII", 3 * MIB, MIB, 1)
    rt[48:80] = META + struct.pack("<QII", 2 * MIB, MIB, 1)
    struct.pack_into("<I", rt, 4, crc32c(bytes(rt)))
    out[192 << 10:256 << 10] = rt
    out[256 << 10:320 << 10] = rt
    md = bytearray(MIB)
    items = [(PARAMS, struct.pack("<II", block, 0), 4), (SIZE, struct.pack("<Q", len(raw)), 6), (DISKID, FIXED_UUID.bytes_le, 6),
             (LSS, struct.pack("<I", 512), 6), (PSS, struct.pack("<I", 512), 6)]
    struct.pack_into("<8sHH", md, 0, b"metadata", 0, len(items))
    off = 64 << 10
    for i, (gid, val, flags) in enumerate(items):
        md[32 + i * 32:64 + i * 32] = gid + struct.pack("<IIII", off, len(val), flags, 0)
        md[off:off + len(val)] = val
        off += 4096
    out[2 * MIB:3 * MIB] = md
    ratio = (1 << 23) * 512 // block
    nblocks = -(-len(raw) // block)
    bat = [0] * (nblocks + nblocks // ratio + 1)
    for i in range(nblocks):
        b = raw[i * block:(i + 1) * block]
        if b.count(0) == len(b):
            continue
        at = len(out)
        out += b.ljust(block, b"\0")
        bat[i + i // ratio] = ((at // MIB) << 20) | 6
    out[3 * MIB:3 * MIB + 8 * len(bat)] = b"".join(struct.pack("<Q", e) for e in bat)
    return bytes(out)


write("mac_dechiffre.vhdx", vhdx(disk))

# ------------------------------------------------------------------ VMDK


def vmdk(raw, name):
    grain, gtes = 128, 512
    capacity = len(raw) // SECTOR
    ngrains = -(-capacity // grain)
    ngt = -(-ngrains // gtes)
    desc = (f"# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\n"
            f"# Extent description\nRW {capacity} SPARSE \"{name}\"\n\n# The Disk Data Base\n#DDB\n\n"
            f"ddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"{capacity // (16 * 63)}\"\nddb.geometry.heads = \"16\"\n"
            f"ddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\n").encode()
    desc_off, desc_sec = 1, 20
    gd_off = desc_off + desc_sec
    gt_off = gd_off + -(-ngt * 4 // SECTOR)
    gt_sec = ngt * (gtes * 4 // SECTOR)
    overhead = -(-(gt_off + gt_sec) // grain) * grain
    h = struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 1, 1, capacity, grain, desc_off, desc_sec, gtes, 0, gd_off, overhead, 0, b"\n \r\n", 0)
    out = bytearray(h.ljust(SECTOR, b"\0"))
    out += desc.ljust(desc_sec * SECTOR, b"\0")
    gd = b"".join(struct.pack("<I", gt_off + i * (gtes * 4 // SECTOR)) for i in range(ngt))
    out += gd.ljust((gt_off - gd_off) * SECTOR, b"\0")
    gt = [0] * (ngt * gtes)
    grains = bytearray()
    for i in range(ngrains):
        b = raw[i * grain * SECTOR:(i + 1) * grain * SECTOR]
        if b.count(0) == len(b):
            continue
        gt[i] = overhead + len(grains) // SECTOR
        grains += b.ljust(grain * SECTOR, b"\0")
    out += b"".join(struct.pack("<I", x) for x in gt)
    out = out.ljust(overhead * SECTOR, b"\0")
    return bytes(out + grains)


write("mac_dechiffre.vmdk", vmdk(disk, "mac_dechiffre.vmdk"))

# ------------------------------------------------------------------ QCOW2


def qcow2(raw):
    bits = 16
    cl = 1 << bits
    nclusters = -(-len(raw) // cl)
    l2_entries = cl // 8
    nl2 = -(-nclusters // l2_entries)
    # Grappes : en-tête, table des compteurs, bloc de compteurs, L1, tables L2, données.
    rt, rb, l1 = cl, 2 * cl, 3 * cl
    l2_first = 4 * cl
    data_first = l2_first + nl2 * cl
    l2 = [0] * (nl2 * l2_entries)
    body = bytearray()
    for i in range(nclusters):
        c = raw[i * cl:(i + 1) * cl]
        if c.count(0) == len(c):
            continue
        l2[i] = (data_first + len(body)) | (1 << 63)
        body += c.ljust(cl, b"\0")
    used = (data_first + len(body)) // cl
    assert used <= cl // 2, "un seul bloc de compteurs"
    h = struct.pack(">4sIQIIQIIQQIIQQQIII", b"QFI\xfb", 3, 0, 0, bits, len(raw), 0, nl2, l1, rt, 1, 0, 0, 0, 0, 0, 4, 104)
    out = bytearray(h + struct.pack(">II", 0, 0)).ljust(cl, b"\0")
    out += struct.pack(">Q", rb).ljust(cl, b"\0")
    out += b"".join(struct.pack(">H", 1) for _ in range(used)).ljust(cl, b"\0")
    out += b"".join(struct.pack(">Q", (l2_first + i * cl) | (1 << 63)) for i in range(nl2)).ljust(cl, b"\0")
    out += b"".join(struct.pack(">Q", x) for x in l2)
    return bytes(out + body)


write("mac_dechiffre.qcow2", qcow2(disk))

# ------------------------------------------------------------------ DMG

with tempfile.TemporaryDirectory() as t:
    src, dst = os.path.join(t, "disque.img"), os.path.join(t, "disque.dmg")
    open(src, "wb").write(disk)
    # dmg.py écrit l'image, puis la fait relire par dmg2img et 7-Zip s'ils sont installés.
    subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "dmg.py"), src, dst], stderr=subprocess.DEVNULL)
    write("mac_dechiffre.dmg", open(dst, "rb").read())

#!/usr/bin/env python3
"""Jeu d'essai du carving (`carving.tar.gz`), 2de partie : les formats qu'aucun
outil libre n'écrit (artefacts de Windows, d'Apple et d'Android, eMule, vidages
de mémoire, conteneurs propriétaires), réduits à leur structure et écrits ici
d'après leurs descriptions publiques. Leur contenu est un bruit sans valeur :
aucun n'est, ni ne contient, un fichier existant. Voir `carving.sh`.

Usage : carving.py <dossier de sortie, déjà rempli par carving.sh>
"""

import hashlib, os, pickle, random, struct, sys, zlib

O = os.path.abspath(sys.argv[1]) + '/'
P = struct.pack
now = 1700000000
random.seed(9)
# Un bruit de 1021 octets, sans zéro, répété : le jeu d'essai reste petit.
MOTIF = bytes(random.randrange(1, 256) for _ in range(1021))


def w(nom, b):
    open(O + nom, 'wb').write(b)


def lu(nom):
    return open(O + nom, 'rb').read()


def rb(n):
    d = random.randrange(1021)
    return (MOTIF * ((n + d) // 1021 + 1))[d : d + n]


def midi():
    piste = b''.join(bytes([0, 0x90, 60 + i % 12, 64, 0x40, 0x80, 60 + i % 12, 0]) for i in range(20)) + b'\0\xff\x2f\0'
    return b'MThd' + P('>IHHH', 6, 1, 2, 96) + 2 * (b'MTrk' + P('>I', len(piste)) + piste)


MIDI = midi()
w('son.mid', MIDI)
# --- Windows
ft = (now + 11644473600) * 10**7
w('$I1', P('<QQQ', 1, 1234, ft) + 'C:\\Users\\a\\x.doc'.encode('utf-16le').ljust(520, b'\0'))
p = 'C:\\Users\\a\\b.txt\0'.encode('utf-16le')
w('$I2', P('<QQQI', 2, 1234, ft, len(p) // 2) + p)


def usn(name):
    n = name.encode('utf-16le')
    l = (60 + len(n) + 7) // 8 * 8
    return (P('<IHHQQQQIIIIHH', l, 2, 0, 5, 5, 1234, ft, 0x100, 0, 0, 0x20, len(n), 60) + n).ljust(l, b'\0')


b = b''
for i in range(200):
    r = usn(f'fichier{i}.txt')
    if len(b) % 4096 + len(r) > 4096:
        b = b.ljust((len(b) // 4096 + 1) * 4096, b'\0')
    b += r
w('usnjrnl', b)
w('cache.bmc.bin', b'RDP8bmp\0' + P('<I', 6) + b''.join(rb(8) + P('<HH', 64, 64) + rb(64 * 64 * 4) for _ in range(3)))


# thumbcache win10 : entete 24, entrees 56
def cm(d):
    i = 'abcd1234'.encode('utf-16le')
    h = b'CMMM' + P('<I', 56 + len(i) + len(d)) + rb(8) + P('<IIII', len(i), 0, len(d), 0)[0:16]
    return h.ljust(56, b'\1') + i + d


hd = b'CMMM' + P('<IIIII', 32, 1, 24, 24, 3)
w('thumbcache_96.db', hd + b''.join(cm(rb(700 + i)) for i in range(4)))
# DPAPI blob
bl = P('<I', 1) + bytes.fromhex('D08C9DDF0115D1118C7A00C04FC297EB') + P('<I', 1) + rb(16) + P('<I', 0)


def fld(x):
    return P('<I', len(x)) + x


bl += fld('desc\0'.encode('utf-16le')) + P('<II', 0x6610, 256) + fld(rb(32)) + fld(b'') + P('<II', 0x800E, 512) + fld(rb(32)) + fld(rb(48)) + fld(rb(64))
w('blob.dpapi', bl)
g = '01234567-89ab-cdef-0123-456789abcdef'.encode('utf-16le')
mk = P('<III', 2, 0, 0) + g + P('<III', 0, 0, 5) + P('<QQQQ', 176, 144, 20, 0) + rb(340)
w('masterkey', mk)


# --- P2P
def tag(i, v):
    if isinstance(v, str):
        v = v.encode()
        return b'\x02' + P('<HB', 1, i) + P('<H', len(v)) + v
    return b'\x03' + P('<HB', 1, i) + P('<I', v)


known = b'\x0e' + P('<I', 3) + b''.join(P('<I', now) + rb(16) + P('<H', 2) + rb(32) + P('<I', 2) + tag(1, f'film{i}.avi') + tag(2, 700000000) for i in range(3))
w('known.met', known)
w('001.part.met', b'\xe0' + P('<I', now) + rb(16) + P('<H', 1) + rb(16) + P('<I', 3) + tag(1, 'a.iso') + tag(2, 123456) + tag(3, 5))
w('server.met', b'\x0e' + P('<I', 2) + b''.join(bytes([80, 1, 2, 3]) + P('<HI', 4661, 2) + tag(1, 'Serveur') + tag(11, 'desc') for _ in range(2)))
w('clients.met', b'\x12' + P('<I', 4) + b''.join(rb(16) + P('<IIIII', 1, 2, now, 0, 0) + b'\0\0' + bytes([76]) + rb(80) for _ in range(4)))
w('emfriends.met', b'\x0e' + P('<I', 1) + rb(16) + bytes([80, 1, 2, 3]) + P('<HIII', 4662, now, now, 1) + tag(1, 'Ami'))
w('cancelled.met', b'\x0f\x01' + P('<I', 12345) + P('<I', 3) + b''.join(rb(16) + b'\0' for _ in range(3)))
w(
    'StoredSearches.met',
    b'\x0f\x01'
    + P('<H', 1)
    + P('<IBB', 1, 1, 0)
    + P('<H', 3)
    + b'abc'
    + P('<H', 3)
    + b'abc'
    + P('<H', 0)
    + P('<I', 1)
    + rb(16)
    + P('<IHI', 1, 4662, 2)
    + tag(1, 'abc.mp3')
    + tag(2, 3000000),
)
w('known2_64.met', b'\x02' + b''.join(rb(20) + P('<I', n) + rb(20 * n) for n in (54, 12, 30)))
w(
    'x.emulecollection',
    P('<I', 2)
    + P('<I', 1)
    + tag(1, 'Collection')
    + P('<I', 2)
    + b''.join(P('<I', 3) + b'\x01' + P('<HB', 1, 0x28) + rb(16) + tag(1, f'f{i}.avi') + tag(2, 5000) for i in range(2)),
)
w('preferences.dat', bytes([0x14]) + (lambda h: h[:5] + b'\x0e' + h[6:14] + b'\x6f' + h[15:])(rb(16)) + P('<I', 44) + P('<10I', *([1] * 10)))
w('nodes.dat', P('<III', 0, 2, 8) + b''.join(rb(16) + bytes([1, 2, 3, 80]) + P('<HHB', 4672, 4662, 8) + rb(8) + b'\x01' for _ in range(8)))
w('a.sd', b'SDL' + P('<I', 42) + rb(3000) + b'\x01')
w('downloads.dat', b'\xac\xed\0\x05sr\0\x2dcom.limegroup.gnutella.downloader.X' + rb(900) + b'\x01')
w('torrents.state', pickle.dumps({'c': 'deluge.core.torrentmanager', 'l': [1, 2.5, 'é', (1, 2), {'a': None}] * 20}, 2))
w('torrents0.state', pickle.dumps({'c': 'deluge.core.torrentmanager', 'l': [1, 'x', (1, 2)] * 20}, 0))


# --- divers media
def riff(t, c):
    b = t + b''.join(k + P('<I', len(v)) + v + (b'\0' if len(v) & 1 else b'') for k, v in c)
    return b'RIFF' + P('<I', len(b)) + b


w('a.qcp', riff(b'QLCM', [(b'fmt ', rb(150)), (b'vrat', rb(8)), (b'data', rb(3500))]))
w('a.rmi', riff(b'RMID', [(b'data', MIDI)]))
w('cdxa.dat', riff(b'CDXA', [(b'fmt ', rb(16)), (b'data', rb(2352 * 20))]))
w('a.riff', riff(b'XYZ ', [(b'abcd', rb(500))]))
w('a.amr', b'#!AMR\n' + b''.join(bytes([0x3C]) + rb(31) for _ in range(100)))
w('b.amr', b'#!AMR-WB\n' + b''.join(bytes([0x44]) + rb(60) for _ in range(50)))
w('a.silk', b'\x02#!SILK_V3' + b''.join(P('<H', 40 + i % 9) + rb(40 + i % 9) for i in range(60)) + b'\xff\xff')
w('b.silk', b'#!SILK_V3' + b''.join(P('<H', 40 + i % 9) + rb(40 + i % 9) for i in range(60)) + b'\xff\xff')
dav = b''.join(
    (lambda d, k: b'DHAV' + bytes([k, 0, 0, 0]) + P('<III', i, 24 + len(d) + 8, 0) + P('<HBB', 0, 0, 0) + d + b'dhav' + P('<I', 24 + len(d) + 8))(
        rb(800 + i), 0xFD if i % 25 == 0 else 0xFC
    )
    for i in range(60)
)
w('a.dav', dav)
for n, m, vers in (('a.raf', b'', 0),):
    j = lu('image.jpg')
    cfa = rb(5000)
    hdr = b'FUJIFILMCCD-RAW 0201FF383501' + b'X-T1'.ljust(32, b'\0') + b'0100' + bytes(20)
    hdr = hdr.ljust(84, b'\0')
    jo = 148
    mo = jo + len(j)
    ml = 100
    co = mo + ml
    w(n, hdr + P('>6I', jo, len(j), mo, ml, co, len(cfa)) + bytes(148 - 84 - 24) + j + rb(ml) + cfa)
w(
    'a.ape',
    b'MAC ' + P('<HHIIIIII', 3990, 0, 52, 24, 8, 44, 9000, 0) + P('<I', 0) + rb(16) + P('<HHIIIHHI', 2000, 0, 73728, 1000, 1, 16, 2, 44100) + P('<II', 0, 0) + rb(44) + rb(9000),
)


# --- documents
def chm():
    body = rb(3000)
    s0 = 0x60
    dirl = 0x54 + 2 * 0x1000
    total = s0 + 0x18 + dirl + len(body)
    h = b'ITSF' + P('<IIIII', 3, 0x60, 1, 0, 0x409) + bytes(32) + P('<QQQQ', s0, 0x18, s0 + 0x18, dirl) + P('<Q', s0 + 0x18 + dirl)
    return h + P('<IIQQ', 0x1FE, 0, total, 0)[:24] + b'ITSP' + rb(dirl - 4) + body


w('a.chm', chm())
w('a.hlp', P('<IIII', 0x00035F3F, 0x200, 0xFFFFFFFF, 3000) + rb(0x200 - 16) + rb(9) + b'\x3b\x29' + rb(3000 - 0x200 - 11))


def mobi():
    recs = [rb(400), rb(4096), rb(4096), b'\xe9\x8e\r\n']
    n = len(recs)
    off = 78 + 8 * n + 2
    t = b'Livre'.ljust(32, b'\0') + P('>HHIIIIII', 0, 0, now, now, 0, 0, 0, 0) + b'BOOKMOBI' + P('>II', 0, 0) + P('>H', n)
    o = off
    e = b''
    for i, r in enumerate(recs):
        e += P('>IBBH', o, 0, 0, i)
        o += len(r)
    return t + e + b'\0\0' + b''.join(recs)


w('a.mobi', mobi())
w('a.wpd', b'\xffWPC' + P('<I', 0x200) + bytes([1, 10, 2, 0]) + P('<HH', 0, 0x210)[:4] + P('<I', 5000) + rb(5000 - 20))


def dwg(ver=b'AC1015'):
    secs = [(0, 0x61, 300), (1, 0x200, 900), (2, 0x700, 400), (3, 0xA00, 53), (4, 0xB00, 4)]
    h = ver + bytes(15) + P('<I', 5) + b''.join(P('<BII', *s) for s in secs)
    b = bytearray(rb(0xB04))
    b[: len(h)] = h
    return bytes(b)


w('a.dwg', dwg())


def dwg2004():
    b = bytearray(rb(0x4000))
    b[:6] = b'AC1018'
    b[6:0x80] = bytes(0x7A)
    h = bytearray(0x6C)
    h[:11] = b'AcFssFcAJMB'
    h[0x34:0x3C] = P('<Q', 0x4000)
    s = 1
    enc = bytearray()
    for x in h:
        s = (s * 0x343FD + 0x269EC3) & 0xFFFFFFFF
        enc.append(x ^ ((s >> 16) & 0xFF))
    b[0x80:0xEC] = enc
    return bytes(b) + bytes(enc)


w('b.dwg', dwg2004())
w('a.url', b'[InternetShortcut]\r\nURL=https://example.org/\r\n')
w(
    'a.emlx',
    (lambda m: str(len(m)).encode() + b'\n' + m + b'<?xml version="1.0"?>\n<plist version="1.0"><dict/></plist>\n')(
        b'From: a@b.c\nTo: d@e.f\nSubject: x\nMessage-ID: <1@b>\n\nBonjour\n'
    ),
)
w('a.mbox', b''.join(b'From a@b.c Mon Jan  2 03:04:05 2023\nFrom: a@b.c\nTo: d@e.f\nSubject: x%d\nMessage-ID: <1@b>\n\nBonjour\n\n' % i for i in range(20)))
w('snss', b'SNSS' + P('<I', 3) + b''.join(P('<H', 30 + i) + rb(30 + i) for i in range(20)))


# --- Apple
def chunk(t, d):
    b = P('<IIQ', t, 0x11, len(d)) + d
    return b.ljust((len(b) + 7) // 8 * 8, b'\0')


w('a.tracev3', chunk(0x1000, rb(208)) + chunk(0x600B, rb(501)) + chunk(0x600D, rb(3000)))
st = [b'abc\0def\0', b'format %d\0']
w('uuidtext', b'\x99\x88\x77\x66' + P('<III', 2, 1, 2) + b''.join(P('<II', i * 100, len(s)) for i, s in enumerate(st)) + b''.join(st) + b'/usr/lib/x.dylib\0')


def dsc(v):
    s = b'chaine\0autre\0'
    path = b'/usr/lib/a\0'
    rs = 24 if v == 2 else 16
    us = 32 if v == 2 else 28
    do = 16 + rs + us
    po = do + len(s)
    r = P('<QIIQ', 0, do, len(s), 0) if v == 2 else P('<IIII', 0, 0, do, len(s))
    u = (P('<QI', 0, 50) if v == 2 else P('<II', 0, 50)) + rb(16) + P('<I', po)
    return b'hcsd' + P('<HHII', v, 0, 1, 1) + r + u + s + path


w('dsc1', dsc(1))
w('dsc2', dsc(2))
w('biome', P('<I', 500) + bytes(48) + b'SEGB' + rb(444))
w(
    'Manifest.mbdb',
    b'mbdb\x05\0'
    + b''.join(
        (
            lambda s: P('>H', 8)
            + b'AppDomai'
            + P('>H', len(s))
            + s
            + b'\xff\xff'
            + b'\xff\xff'
            + b'\xff\xff'
            + P('>H', 0x81A4)
            + bytes(37)
            + bytes([1])
            + P('>H', 1)
            + b'a'
            + P('>H', 1)
            + b'b'
        )(b'Library/%d' % i)
        for i in range(30)
    ),
)


def xar():
    d = [rb(700), rb(900)]
    toc = (
        b'<?xml version="1.0"?><xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>'
        + b''.join(
            b'<file id="%d"><data><length>%d</length><offset>%d</offset><size>%d</size></data><name>x</name></file>' % (i, len(x), 20 + sum(map(len, d[:i])), len(x))
            for i, x in enumerate(d)
        )
        + b'</toc></xar>'
    )
    z = zlib.compress(toc)
    return b'xar!' + P('>HHQQI', 28, 1, len(z), len(toc), 1) + z + rb(20) + b''.join(d)


w('a.xar', xar())


def aa(name, d):
    h = b'TYP1F' + b'PATP' + P('<H', len(name)) + name + b'DATB' + P('<I', len(d))
    return b'AA01' + P('<H', 6 + len(h)) + h + d


w('a.aar', aa(b'a.txt', rb(300)) + aa(b'b.txt', rb(9000)))
w('a.sparseimage', b'sprs' + P('>IIIIIIII', 3, 64, 1, 8192, 0, 0, 0, 0).ljust(60, b'\0') + P('>II', 1, 3) + bytes(4096 - 72) + rb(64 * 512 * 2))
w('enc.dmg', b'encrcdsa' + P('>IIIIIII', 2, 16, 5, 0x80000001, 128, 91, 160) + rb(16) + P('>IQQ', 512, 100000, 122368) + rb(122368 - 72) + rb((100000 + 511) // 512 * 512))


def der(t, b):
    n = len(b)
    return bytes([t]) + (bytes([n]) if n < 128 else bytes([0x82]) + P('>H', n)) + b


w('a.im4p', der(0x30, der(0x16, b'IM4P') + der(0x16, b'krnl') + der(0x16, b'desc') + der(0x04, rb(5000))))


def macho(cpu=0x01000007, ft=2):
    seg = b'__TEXT'.ljust(16, b'\0') + P('<QQQQIIII', 0, 4096, 0, 4096, 7, 5, 0, 0)
    lc = P('<II', 0x19, 72) + seg
    return (P('<IIIIIIII', 0xFEEDFACF, cpu, 3, ft, 1, len(lc), 0, 0) + lc).ljust(4096, b'\x90')


w('macho', macho())
w('universel', (P('>II', 0xCAFEBABE, 2) + P('>IIIII', 0x01000007, 3, 4096, 4096, 12) + P('>IIIII', 0x0100000C, 0, 8192, 4096, 12)).ljust(4096, b'\0') + macho() + macho(0x0100000C))


# --- Android
def pool():
    return P('<HHI', 1, 28, 28 + 4 + 8) + P('<IIIII', 1, 0, 0, 32, 0) + P('<I', 0) + b'\x01\x01a\0\0\0\0\0'


w('resources.arsc', (lambda b: P('<HHII', 2, 12, 12 + len(b), 1) + b)(pool() + P('<HHI', 0x200, 8, 200) + rb(192)))
w('abx.xml', b'ABX\0' + b'\x10' + b'\x32' + b'\xff\xff' + P('>H', 3) + b'map' + b'\x2f' + b'\xff\xff' + P('>H', 4) + b'name' + P('>H', 3) + b'abc' + b'\x33' + P('>H', 0) + b'\x11')
x = P('<I', 112) + P('<I', 0x12345678) + bytes(112 - 44) + rb(900)
x = P('<I', 32 + 4 + len(x) - 4) and (P('<I', 12 + 20 + 4 + len(x)) + x)
dex = b'dex\n035\0' + P('<I', zlib.adler32(bytes(20) + x)) + bytes(20) + x
w('a.dex', dex)
dd = dex + bytes(-len(dex) % 8)
w('a.odex', b'dey\n036\0' + P('<IIIIIIII', 40, len(dex), 40 + len(dd), 60, 40 + len(dd) + 64, 100, 0, 0) + dd + rb(60) + bytes(4) + rb(100))
w('a.vdex', b'vdex027\0' + P('<I', 4) + P('<12I', 0, 60, 4, 1, 64, len(dex), 2, 64 + len(dex), 80, 3, 144 + len(dex), 16) + rb(4) + dex + rb(96))
w('a.art', b'art\n056\0' + rb(5000) + b'\x01')


def boot(ver):
    k, r, s = rb(9000), rb(5000), rb(100)
    pg = 2048
    pad = lambda b, n=pg: b.ljust((len(b) + n - 1) // n * n, b'\0')
    if ver < 3:
        h = b'ANDROID!' + P('<10I', len(k), 0, len(r), 0, len(s), 0, 0, pg, ver, 0)
        h = h.ljust(1632, b'\0')
        x = b''
        if ver >= 1:
            h += P('<IQI', 700, 0, 1648 + (12 if ver == 2 else 0))
            x += pad(rb(700))
        if ver == 2:
            h += P('<IQ', 900, 0)
            x += pad(rb(900))
        return pad(h) + pad(k) + pad(r) + pad(s) + x
    h = b'ANDROID!' + P('<IIII', len(k), len(r), 0, 1584) + bytes(16) + P('<I', ver)
    h = h.ljust(1580, b'\0') + P('<I', 4096 if ver == 4 else 0)
    return pad(h, 4096) + pad(k, 4096) + pad(r, 4096) + (rb(4096) if ver == 4 else b'')


for v in (0, 1, 2, 3, 4):
    w(f'boot{v}.img', boot(v))


def vboot(ver):
    pg = 2048
    pad = lambda b: b.ljust((len(b) + pg - 1) // pg * pg, b'\0')
    r, d, t, bc = rb(7000), rb(3000), rb(108), b'androidboot.x=1\n'
    h = b'VNDRBOOT' + P('<IIIII', ver, pg, 0, 0, len(r)) + bytes(2048) + P('<I', 0) + bytes(16) + P('<IIQ', 2128 if ver == 4 else 2112, len(d), 0)
    if ver == 4:
        h += P('<IIII', len(t), 1, 108, len(bc))
    return pad(h) + pad(r) + pad(d) + ((pad(t) + pad(bc)) if ver == 4 else b'')


w('vendor3.img', vboot(3))
w('vendor4.img', vboot(4))
w('vbmeta.img', b'AVB0' + P('>IIQQI', 1, 0, 576, 2048, 2) + bytes(256 - 32) + rb(576 + 2048))
ent = P('>8I', 100, 64, 0, 0, 0, 0, 0, 0)
w('dtbo.img', P('>8I', 0xD7B7AB1E, 164, 32, 32, 1, 32, 2048, 0) + ent + rb(100))
vi = lambda n: (bytes([n & 127 | 128]) + vi(n >> 7)) if n > 127 else bytes([n])
man = b'\x18' + vi(4096) + b'\x20' + vi(20000) + b'\x28' + vi(267) + b'\x6a' + vi(50) + rb(50)
w('payload.bin', b'CrAU' + P('>QQI', 2, len(man), 267) + man + rb(267) + rb(20000) + rb(267))
geo = (b'gDla' + P('<I', 52) + rb(32) + P('<III', 65536, 1, 4096)).ljust(4096, b'\0')
tb = P('<QIIQ', 2048, 1048576, 0, 256 << 10) + b'super'.ljust(36, b'\0') + P('<I', 0)
mh = b'0PLA' + P('<HHI', 10, 0, 128) + rb(32) + P('<I', len(tb)) + rb(32) + P('<12I', 0, 0, 52, 0, 0, 24, 0, 0, 48, 0, 1, 64)
s = bytearray(rb(256 << 10))
s[:4096] = bytes(4096)
s[4096:12288] = geo * 2
s[12288 : 12288 + len(mh) + len(tb)] = mh + tb
w('super.img', bytes(s))
# --- mémoire, disques
w('a.lime', b''.join(b'EMiL' + P('<IQQQ', 1, a, a + n - 1, 0) + rb(n) for a, n in ((4096, 8192), (0x100000, 20000))))
d = bytearray(rb(0x40000))
d[:8] = b'PAGEDU64'
d[0xF98:0xF9C] = P('<I', 2)
d[0xFA0:0xFA8] = P('<Q', len(d))
w('memory.dmp', bytes(d))
w('hiber', b'HIBR' + bytes(12) + rb(30000) + b'\x01')
w('a.vmss', b'\xd2\xbe\xd2\xbe' + P('<II', 8, 50) + rb(20000) + b'\x01')


def aff():
    seg = lambda n, d: b'AFF\0' + P('>III', len(n), len(d), 0) + n + d + b'ATT\0' + P('>I', 24 + len(n) + len(d))
    return b'AFF10\r\n\0' + seg(b'badflag', rb(512)) + seg(b'page0', rb(9000)) + seg(b'imagesize', b'')


w('a.afd', aff())


def ewf(sig):
    out = sig + b'\x01' + P('<HH', 1, 0)

    def sec(t, d, last=False):
        nonlocal out
        p = len(out)
        nx = p if last else p + 76 + len(d)
        h = t.ljust(16, b'\0') + P('<QQ', nx, 76 + len(d)) + bytes(40)
        out += h + P('<I', zlib.adler32(h)) + d

    sec(b'ltree' if sig[0] == 76 else b'header', rb(100))
    sec(b'sectors', rb(5000))
    sec(b'done', b'', True)
    return out


w('a.L01', ewf(b'LVF\x09\r\n\xff\0'))
w('b.E01', ewf(b'EVF\x09\r\n\xff\0'))
w('a.ad1', b'ADSEGMENTEDFILE\0' + rb(9000) + b'\1')
w('a.Ex01', b'EVF2\r\n\x81\0' + rb(9000) + b'\1')
a = bytearray(rb(64 * 512))
a[:512] = b'ER' + P('>HI', 512, 64) + bytes(504)
a[512:1024] = b'PM\0\0' + P('>III', 2, 1, 63) + bytes(496)
w('apm.img', bytes(a))
g = bytes.fromhex('6B870838C176484EB7AE04046E6CC752')
g = b'\x6b\x87\x08\x38\x76\xc1\x48\x4e\xb7\xae\x04\x04\x6e\x6c\xc7\x52'
w('vss', b''.join((g + P('<II', 1, 2 + i % 3) + bytes(100) + rb(16000)).ljust(16384, b'\0') for i in range(4)))
m = bytearray(rb(64 << 10))
m[4096:4352] = bytes(256)
m[4096:4104] = P('<II', 0xA92B4EFC, 1)
m[4096 + 0x80 : 4096 + 0x90] = P('<QQ', 64, 64)
m[4096 + 0x90 : 4096 + 0x98] = P('<Q', 8)
w('md.img', bytes(m))
v = bytearray(rb(128 << 10))
v[:512] = bytes(3) + b'ReFS\0\0\0\0' + bytes(5) + b'FSRS' + bytes(4) + P('<QII', (128 << 10) // 512, 512, 8) + bytes(512 - 40)
w('refs.img', bytes(v))
b = bytearray(rb(256 << 10))
b[:512] = b'\xeb\x58\x90-FVE-FS-' + P('<HB', 512, 8) + bytes(496) + b'\x55\xaa'
b[176:200] = P('<QQQ', 65536, 131072, 196608)
for o in (65536, 131072, 196608):
    b[o : o + 24] = b'-FVE-FS-' + P('<HH', 64, 2) + bytes(4) + P('<Q', 256 << 10)
b = bytes(b)
w('bitlocker.img', b)
# --- cles
w('a.kdb', b'\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5' + P('<II', 3, 0x30004) + rb(32) + P('<II', 2, 5) + rb(72) + rb(1600 - 1) + b'\1')
w('a.psafe3', b'PWS3' + rb(32) + P('<I', 2048) + rb(32 + 64 + 16) + rb(1600) + b'PWS3-EOFPWS3-EOF' + rb(32))
w('id.pub', b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJabcdefghijklmnopqrstuvwxyz0123456789ABCDEFG user@host\n')
w('msg.asc', b'-----BEGIN PGP MESSAGE-----\n\n' + b'hQEMA' * 200 + b'\n=abcd\n-----END PGP MESSAGE-----\n')


def realm():
    b = bytearray(rb(8192))
    top = 4096
    b[:24] = P('<QQ', top, 0) + b'T-DB' + bytes([9, 9, 0, 0])
    arr = [1, 1, (8192 << 1) | 1, 1, 1]
    b[top : top + 8] = b'AAAA' + bytes([0x46]) + P('>I', len(arr))[1:]
    b[top + 8 : top + 8 + 4 * len(arr)] = P('<5I', *arr)
    return bytes(b)


w('a.realm', realm())


def crx(v):
    z = lu('a.zip')
    return (b'Cr24' + P('<III', 2, 100, 60) + rb(160) if v == 2 else b'Cr24' + P('<II', 3, 300) + rb(300)) + z


w('a2.crx', crx(2))
w('a3.crx', crx(3))


def ace():
    def bl(t, f, d, data=b''):
        b = bytes([t]) + P('<H', f) + (P('<I', len(data)) if f & 1 else b'') + d
        return P('<HH', (~zlib.crc32(b)) & 0xFFFF, len(b)) + b + data

    return bl(0, 0, b'**ACE**' + rb(30)) + bl(1, 1, rb(30), rb(4000)) + bl(1, 1, rb(28), rb(900))


w('a.ace', ace())
w('is.cab', b'ISc(' + P('<I', 0x01005006) + rb(5000) + b'\1')


def dyld():
    h = b'dyld_v1  x86_64'.ljust(16, b'\0') + P('<IIIIQQQQ', 104, 1, 136, 0, 0x7FFF20000000, 8192, 500, 0)
    h = h.ljust(104, b'\0') + P('<QQQII', 0x7FFF20000000, 8192, 0, 5, 5)
    return h.ljust(8192, b'\1') + rb(500)


w('dyld', dyld())
ne = bytearray(rb(3000))
ne[:64] = b"MZ" + P("<HHHH", 144, 1, 0, 4) + bytes(14) + P("<H", 64) + bytes(34) + P("<I", 128)
ne[128:192] = b'NE' + bytes(62)
ne[128 + 0x1C : 128 + 0x1E] = P('<H', 1)
ne[128 + 0x22 : 128 + 0x28] = P('<HHH', 64, 72, 72)
ne[128 + 0x32 : 128 + 0x34] = P('<H', 4)
ne[128 + 0x2C : 128 + 0x30] = P('<I', 300)
ne[192:200] = P('<HHHH', 32, 3000 - 512, 0, 0)
w('ne.exe', bytes(ne))
bz = bytearray(rb(5 * 512 + 70000 // 16 * 16))
bz[0x1F1] = 4
bz[0x1F4:0x1F8] = P('<I', (len(bz) - 5 * 512) // 16)
bz[0x1FE:0x200] = b'\x55\xaa'
bz[0x202:0x206] = b'HdrS'
bz[:2] = b'MZ'
bz[2:0x40] = bytes(62)
w('vmlinuz-x', bytes(bz))


def jrn(n=3, pg=1024):
    out = b''
    for k in range(2):
        nonce = random.getrandbits(32)
        h = b'\xd9\xd5\x05\xf9\x20\xa1\x63\xd7' + P('>IIIII', n, nonce, 10, 512, pg)
        out = out.ljust((len(out) + 511) // 512 * 512, b'\0') + h.ljust(512, b'\0')
        for i in range(n):
            d = rb(pg)
            c = nonce
            j = pg - 200
            while j > 0:
                c = (c + d[j]) & 0xFFFFFFFF
                j -= 200
            out += P('>I', i + 1) + d + P('>I', c)
    return out


w('journal2', jrn())
w('note.txt', 'Mot de passe : été 2024\n'.encode('cp1252') * 3)

w(
    'RecentFileCache.bcf',
    bytes.fromhex('FEFFEEFF112233440300000001000000')
    + rb(4)
    + b''.join(P('<I', len(x)) + x.encode('utf-16le') + b'\0\0' for x in ('c:\\windows\\system32\\cmd.exe', 'c:\\essai\\a.exe')),
)
w('qmgr0.dat', bytes.fromhex('13F72BC84099124A9F1A3AAEBD894EEA') + rb(3000))
w(
    'INFO2',
    P('<IIII', 5, 0, 2, 800)
    + rb(4)
    + b''.join(b'C:\\essai\\a.txt'.ljust(260, b'\0') + P('<IIQI', i, 2, ft, 4096) + 'C:\\essai\\a.txt'.encode('utf-16le').ljust(520, b'\0') for i in range(2)),
)
w('luks.img', b'LUKS\xba\xbe\0\1' + b'aes'.ljust(32, b'\0') + rb(4000))


def curseurs():
    """Curseur Windows et curseur animé, à partir de l'icône."""
    ico = lu('multi.ico')
    n = P('<HHH', 0, 2, struct.unpack('<H', ico[4:6])[0])
    corps = bytearray(ico[6:])
    for i in range(struct.unpack('<H', ico[4:6])[0]):
        corps[16 * i + 4 : 16 * i + 8] = P('<HH', 3, 3)  # point chaud
    cur = n + bytes(corps)
    w('fleche.cur', cur)
    trame = b'icon' + P('<I', len(cur)) + cur + b'\0' * (len(cur) & 1)
    w('attente.ani', riff(b'ACON', [(b'anih', P('<9I', 36, 1, 1, 0, 0, 0, 0, 10, 1)), (b'LIST', b'fram' + trame)]))


curseurs()

# Les grandes images de disque finissent par des zéros : on ne garde que ce qui
# précède, et la taille à laquelle l'essai les ramène. (Celles d'un passage
# précédent, déjà rognées, gardent la leur.)
tailles = dict(l.split('\t') for l in lu('tailles.txt').decode().splitlines()) if os.path.exists(O + 'tailles.txt') else {}
for nom in sorted(os.listdir(O)):
    if os.path.getsize(O + nom) >= 1 << 20:
        tailles[nom] = str(max(os.path.getsize(O + nom), int(tailles.get(nom, 0))))
        w(nom, lu(nom).rstrip(b'\0') or b'\0')
w('tailles.txt', ''.join(f'{n}\t{t}\n' for n, t in sorted(tailles.items())).encode())

#!/bin/bash
# Vrais fichiers du jeu d'essai du carving (`carving.tar.gz`, 1re partie) :
# chacun est écrit par un outil de son format, à partir de contenus sans valeur
# fabriqués ici (une mire, un son pur, des suites de nombres, des clés d'essai).
# Rien n'y vient d'un logiciel ou d'un document existant. La 2de partie, les
# formats qu'aucun outil libre n'écrit, est faite par `carving.py`.
#
#   bash carving.sh <dossier de sortie> && python3 carving.py <dossier de sortie>
#   tar czf carving.tar.gz --owner=0 --group=0 --sort=name -C <dossier> .
#
# Outils : ImageMagick, ffmpeg, openjpeg, libjxl, libavif, GIMP, LibreOffice,
# wavpack, flac, 7-Zip, rar, arj, jlha, gcab, wimlib, lzip, zstd, lz4, OpenSSL,
# keytool, GnuPG, age, Berkeley DB, qemu-img, mkfs.*, mkudffs,
# mtd-utils, dtc, wabt, javac, djvulibre, et les modules Python snappy, lz4,
# pykeepass, Pillow, liblzfse. Un outil absent laisse seulement son fichier de côté.
set +e
OUT=$(realpath -m "$1"); mkdir -p "$OUT"; cd "$OUT" || exit 1
q() { "$@" >/dev/null 2>&1; }
T=$(mktemp -d)
q convert -size 64x48 gradient:red-blue -depth 8 "$T/s.png"; S=$T/s.png

# ------------------------------------------------------------------- images
for e in png jpg gif bmp tiff webp psd psb dds pbm pgm ppm eps ps; do q convert "$S" "image.$e"; done
q convert "$S" pam:image.pam; q convert "$S" -compress none ascii.ppm; q convert "$S" TIFF64:big.tif
q convert "$S" -compress rle rle.psd; q convert "$S" -define dds:compression=dxt5 dxt5.dds; q convert "$S" EPT:apercu.eps
q convert "$S" \( "$S" -resize 32x32! \) \( "$S" -resize 16x16! \) -delete 0 multi.ico
q opj_compress -i image.ppm -o image.jp2; q opj_compress -i image.ppm -o image.j2k; q cjxl "$S" image.jxl --container=1
q convert "$S" -type TrueColor "BMP3:$T/c.bmp"; q JxrEncApp -i "$T/c.bmp" -o image.jxr -c 0; q avifenc "$S" image.avif
python3 -c "from PIL import Image; Image.open('$S').convert('RGBA').resize((32,32)).save('image.icns')" 2>/dev/null
q convert "$S" -resize 24x24! "$T/x.png"; echo "24 4 4 $T/x.png" > "$T/x.cfg"; q xcursorgen "$T/x.cfg" curseur.xcur
V="-f lavfi -i testsrc=s=64x48:d=0.1 -frames:v 1"
q ffmpeg -y $V -c:v qoi -f image2pipe image.qoi; for c in none rle zip16; do q ffmpeg -y $V -c:v exr -compression $c -f image2pipe "$c.exr"; done
echo '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="100"><rect x="10" y="10" width="80" height="40" fill="red"/></svg>' > image.svg
q soffice --headless --convert-to emf --outdir "$T" image.svg; mv "$T/image.emf" . 2>/dev/null
q soffice --headless --convert-to wmf --outdir "$T" image.svg; mv "$T/image.wmf" plan.wmf 2>/dev/null
cp "$S" "$T/i.png"; (cd "$T"; q gimp -i -b '(let* ((i (car (gimp-file-load RUN-NONINTERACTIVE "i.png" "i.png"))) (d (car (gimp-image-get-active-drawable i)))) (gimp-xcf-save 0 i d "i.xcf" "i.xcf"))' -b '(gimp-quit 0)'); mv "$T/i.xcf" image.xcf 2>/dev/null
q c44 image.ppm image.djvu

# ---------------------------------------------------------- sons et vidéos
q ffmpeg -y -f lavfi -i "sine=frequency=440:duration=0.4" -ac 1 -ar 22050 son.wav
q ffmpeg -y -f lavfi -i "testsrc=size=64x48:rate=25:duration=0.4" -f lavfi -i "sine=frequency=440:duration=0.4" -pix_fmt yuv420p -c:v libx264 -c:a aac film.mp4
for e in mov mkv webm avi flv wmv mpg vob ts m2ts swf ogv; do q ffmpeg -y -i film.mp4 "film.$e"; done
q ffmpeg -y -i film.mp4 -c:v mpeg4 -c:a aac film.3gp; q ffmpeg -y -i film.mp4 -an -c:v mpeg2video film.mxf; q ffmpeg -y -i film.mp4 -c:v rv10 -c:a ac3 film.rm
q ffmpeg -y -i film.mp4 -c copy -bsf:v h264_mp4toannexb nu.h264; q ffmpeg -y -i film.mp4 -an -c:v libx265 nu.h265; q ffmpeg -y -i film.mp4 -an -c:v mpeg4 -f m4v nu.m4v
q ffmpeg -y -i film.mp4 -an -c:v mpeg2video nu.m2v; q ffmpeg -y -i film.mp4 -an -c:v libvpx -f ivf nu.ivf; q ffmpeg -y -i film.mp4 -c:v mpeg1video -c:a mp2 -f vcd vcd.mpg
q ffmpeg -y -i film.mp4 -c copy -movflags +frag_keyframe+empty_moov fragments.mp4; q ffmpeg -y -i film.mp4 -target pal-dv -t 0.08 film.dv
for e in mp3 aac flac ogg opus aiff au caf m4a wma spx; do q ffmpeg -y -i son.wav "son.$e"; done
q ffmpeg -y -i son.wav -f mp3 -write_id3v2 0 -id3v2_version 0 nu.mp3; q ffmpeg -y -i son.wav -c:a adpcm_ima_wav adpcm.wav; q wavpack -y son.wav -o son.wv

# ---------------------------------------------------------------- archives
mkdir "$T/t"; for i in 1 2 3; do seq $((i * 400)) > "$T/t/t$i.txt"; done; (cd "$T"
  tar cf "$OUT/a.tar" t; tar --format=v7 -cf "$OUT/v7.tar" t; tar --format=pax -cf "$OUT/pax.tar" t; tar czf "$OUT/a.tgz" t
  q 7z a "$OUT/a.7z" t; q 7z a "$OUT/a.zip" t; q rar a "$OUT/a.rar" t; q arj a -r "$OUT/a.arj" t; q jlha aq "$OUT/a.lzh" t
  q gcab -c "$OUT/a.cab" t/*; q gcab -c -z "$OUT/z.cab" t/*; ar rcs "$OUT/a.a" t/*
  (cd t; find . | sort | cpio -o -H newc > "$OUT/newc.cpio"; find . | sort | cpio -o -H odc > "$OUT/odc.cpio") 2>/dev/null
  q wimlib-imagex capture t "$OUT/a.wim"; q wimlib-imagex capture t "$OUT/nu.wim" --compress=none
  mkdir -p deb/DEBIAN deb/usr; cp t/* deb/usr; printf 'Package: essai\nVersion: 1\nArchitecture: all\nMaintainer: x\nDescription: y\n' > deb/DEBIAN/control; q dpkg-deb -b deb "$OUT/a.deb")
N="seq 20000"; $N | bzip2 > a.bz2; seq 200000 | bzip2 -1 > blocs.bz2; $N | xz > a.xz; seq 60000 | xz -T2 --block-size=100000 > blocs.xz; $N | xz --format=lzma > a.lzma
$N | lzip > a.lz; $N | compress > a.Z; $N | zstd -q > a.zst; $N | zstd -q --no-check > b.zst; $N | lz4 -q > a.lz4; $N | lz4 -q -B4 --content-size > b.lz4
python3 - "$T" <<'P'
import io, os, struct, sys, tarfile, zlib
data = b''.join(b'%d\n' % i for i in range(9000))
b = io.BytesIO(); t = tarfile.open(fileobj=b, mode='w'); t.add(sys.argv[1] + '/t', 't'); t.close()
open('sauvegarde.ab', 'wb').write(b'ANDROID BACKUP\n5\n1\nnone\n' + zlib.compress(b.getvalue()))
open('nue.ab', 'wb').write(b'ANDROID BACKUP\n5\n0\nnone\n' + b.getvalue())
try:
    import snappy; open('a.sz', 'wb').write(snappy.StreamCompressor().add_chunk(data))
    import lz4.block; j = b'{"a":"' + data.replace(b'\n', b' ') + b'"}'
    open('a.jsonlz4', 'wb').write(b'mozLz40\0' + struct.pack('<I', len(j)) + lz4.block.compress(j, store_size=False))
    import liblzfse; open('a.lzfse', 'wb').write(liblzfse.compress(data)); open('b.lzfse', 'wb').write(liblzfse.compress(b'abc' * 50))
except ImportError as e: print(e)
P
$N > "$T/n.txt"; q mscompress "$T/n.txt"; mv "$T/n.txt_" a.tx_ 2>/dev/null

# --------------------------------------------------------------- documents
printf 'a,b\n1,2\n3,4\n' > "$T/z.csv"; printf '<html><body><h1>Essai</h1><p>Texte</p></body></html>' > "$T/z.html"
for e in xls xlsx ods; do q soffice --headless --convert-to $e --outdir "$OUT" "$T/z.csv"; done
for e in odt pdf; do q soffice --headless --writer --convert-to $e --outdir "$OUT" "$T/z.html"; done

# ---------------------------------------------------------- clés et bases
q openssl req -x509 -newkey rsa:2048 -nodes -keyout cle.pem -out cert.pem -subj /CN=essai -days 30; q openssl x509 -in cert.pem -outform der -out cert.der
q openssl pkcs12 -export -inkey cle.pem -in cert.pem -out a.p12 -passout pass:x; echo bonjour > "$T/z"
q openssl smime -sign -signer cert.pem -inkey cle.pem -in "$T/z" -outform DER -out a.p7s -nodetach
q openssl enc -aes-256-cbc -pbkdf2 -k x -in "$T/t/t1.txt" -out a.enc; q openssl enc -aes-256-cbc -pbkdf2 -a -k x -in "$T/t/t1.txt" -out b64.enc
q keytool -genkeypair -alias a -keyalg RSA -dname CN=x -storetype JKS -keystore a.jks -storepass secret1 -keypass secret1
q keytool -genkeypair -alias a -keyalg RSA -dname CN=x -storetype JCEKS -keystore a.jceks -storepass secret1 -keypass secret1
export GNUPGHOME=$(mktemp -d); chmod 700 "$GNUPGHOME"; q gpg --batch --passphrase '' --quick-gen-key essai rsa2048 default 0
q gpg --batch --export -o cle.gpg; q gpg --batch --export -a -o cle.asc; q gpg --batch --passphrase x --pinentry-mode loopback -c -o sym.gpg "$T/t/t1.txt"
q gpg --batch --trust-model always -r essai -e -o msg.gpg "$T/t/t1.txt"; cp "$GNUPGHOME/pubring.kbx" . 2>/dev/null; rm -rf "$GNUPGHOME"
q age-keygen -o "$T/z.key"; q age -r "$(grep -o 'age1.*' "$T/z.key")" -o a.age "$T/t/t1.txt"
python3 - <<'P'
import os, shutil, sqlite3
try:
    from pykeepass import create_database
    k = create_database('a.kdbx', password='x'); k.add_entry(k.root_group, 'a', 'b', 'c'); k.save()
except ImportError as e: print(e)
c = sqlite3.connect('a.sqlite'); c.execute('create table t(a,b)'); c.executemany('insert into t values(?,?)', [(i, 'x' * 50) for i in range(200)]); c.commit(); c.close()
c = sqlite3.connect('z.db'); c.execute('pragma journal_mode=wal'); c.execute('create table t(a,b)'); c.executemany('insert into t values(?,?)', [(i, 'x' * 50) for i in range(200)]); c.commit()
shutil.copy('z.db-wal', 'a.wal'); shutil.copy('z.db-shm', 'a.shm'); c.close()
c = sqlite3.connect('places.sqlite')
for t in ('moz_places(id,url)', 'moz_bookmarks(id)', 'moz_historyvisits(id)'): c.execute('create table ' + t)
c.commit(); c.close()
for n in os.listdir('.'):
    if n.startswith('z.db'): os.remove(n)
P
echo -e "cle\nval\ncle2\nval2" | q db_load -T -t btree btree.bdb; echo -e "cle\nval\ncle2\nval2" | q db_load -T -t hash hash.bdb

# ------------------------------------------------------- disques et volumes
truncate -s 8M "$T/raw"; $N | dd of="$T/raw" bs=1M seek=3 conv=notrunc 2>/dev/null; R=$T/raw
q qemu-img convert -O qcow2 "$R" a.qcow2; q qemu-img convert -O qcow2 -c "$R" c.qcow2; q qemu-img convert -O vmdk "$R" a.vmdk; q qemu-img convert -O vdi "$R" a.vdi
q qemu-img convert -O vpc "$R" a.vhd; q qemu-img convert -O vpc -o subformat=fixed "$R" fixe.vhd; q qemu-img convert -O vhdx "$R" a.vhdx; q qemu-img convert -O parallels "$R" a.hdd
mk() { truncate -s "$2" "$1"; }
mk fat.img 2M; q mkfs.vfat fat.img; mk ntfs.img 2M; q mkfs.ntfs -F ntfs.img; mk exfat.img 4M; q mkfs.exfat exfat.img; mk ext4.img 2M; q mke2fs -t ext4 -F ext4.img
mk xfs.img 300M; q mkfs.xfs xfs.img; mk btrfs.img 130M; q mkfs.btrfs btrfs.img; mk f2fs.img 60M; q mkfs.f2fs f2fs.img; mk hfs.img 2M; q mkfs.hfsplus hfs.img
mk gpt.img 4M; printf 'label: gpt\n,,L\n' | q sfdisk gpt.img; mk mbr.img 4M; printf 'label: dos\n2048,,c\n' | q sfdisk mbr.img
mk swap.img 1M; q mkswap swap.img; q mksquashfs "$T/t" a.sfs -noappend; q mkfs.erofs a.erofs "$T/t"; q mkfs.cramfs "$T/t" a.cramfs
# LUKS : voir `luks.sh` (en-tête presque incompressible) ; ici, `carving.py` en écrit un minimal.
q genisoimage -o a.iso -J -r "$T/t"; mk a.udf 2M; q mkudffs --blocksize=2048 a.udf
q mkfs.ubifs -r "$T/t" -m 2048 -e 126976 -c 200 -o a.ubifs; printf '[u]\nmode=ubi\nimage=a.ubifs\nvol_id=0\nvol_size=1MiB\nvol_type=dynamic\nvol_name=r\n' > "$T/z.ini"; q ubinize -o a.ubi -m 2048 -p 128KiB "$T/z.ini"
mk "$T/z.ext4" 1M; q mke2fs -t ext4 -F -d "$T/t" "$T/z.ext4"; q img2simg "$T/z.ext4" a.simg
printf '/dts-v1/; / { model = "x"; a { b = <1 2 3>; }; };' | q dtc -O dtb -o a.dtb

# ------------------------------------------------- réseau, programmes, divers
for i in $(seq 0 9); do echo "000000 ff ff ff ff ff ff 00 01 02 03 04 05 08 00 45 00 00 1c"; done > "$T/p.txt"; q text2pcap "$T/p.txt" a.pcapng; q text2pcap -F pcap "$T/p.txt" a.pcap
echo '(module (func (export "f") (result i32) i32.const 42) (memory 1) (data (i32.const 0) "abc"))' > "$T/z.wat"; q wat2wasm "$T/z.wat" -o a.wasm
(cd "$T"; echo 'public class A { int x=3; static String s="abc"; public static void main(String[] a){ for(int i=0;i<3;i++) System.out.println(s+i+2.5+7L); } }' > A.java; q javac A.java; cp A.class "$OUT/A.class")
printf '[7] [01234] [ts/0] [essai   ] [pts/0       ] [192.0.2.1           ] [192.0.2.1      ] [2023-01-02T04:04:05,000000+00:00]\n[8] [01234] [    ] [        ] [pts/0       ] [                    ] [0.0.0.0        ] [2023-01-02T05:04:05,000000+00:00]\n' | utmpdump -r > wtmp 2>/dev/null
find . -empty -delete; rm -rf "$T"; ls | wc -l

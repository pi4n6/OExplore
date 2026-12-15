#!/bin/sh
# Vidéos d'essai de la crate images-cles et empreintes attendues.
#
# Fabriquées par ffmpeg 6.1 (libx265 3.5, libx264 164, libvpx 1.14, libtheora 1.1, mjpeg) sur une mire
# animée ou du bruit. Les empreintes attendues sont celles des plans YCbCr que
# ffmpeg décode pour chaque image clé : toutes les images sont décodées
# (`-noautorotate`, `-f rawvideo`), et l'image clé est celle de même rang dans
# l'ordre de présentation (ce qui vaut aussi pour un GOP ouvert). HEVC et
# H.264 sont définis au bit près : la crate doit donner exactement les mêmes.
#
# Les vidéos MPEG-1, MPEG-2, MPEG-4 Part 2, H.263, Sorenson Spark et MPEG-4
# de Microsoft ne sont pas définies au bit près (transformée inverse) : les
# empreintes sont celles de ffmpeg, dont la crate reprend la transformée
# (celle de WMV2 comprise) ; pour XviD, ffmpeg décode avec `-idct simple`
# (sinon il prend la transformée de XviD). Les vidéos `jm-*` viennent du
# logiciel de référence JM (fabrication/jm.sh ; leurs empreintes sans ffmpeg,
# 11 et 13 bits, dans attendu-jm.txt par fabrication/jm_attendu.py), la vidéo
# `h264-x264-150-*` de x264 0.150 (fabrication/x264-150.sh), celles que l'encodeur de
# ffmpeg ne sait pas écrire (prédiction AC…) d'un ffmpeg modifié
# (fabrication/ffmpeg-essais.sh) : elles ne sont pas refaites ici. Les
# vidéos WMV3 et VC-1 sont codées par fabrication/vc1_essais.py (aucun
# encodeur libre n'en écrit) et relues par le décodeur de ffmpeg.
# Les fichiers Matroska et WebM portent un identifiant de segment tiré au
# hasard par ffmpeg, les Ogg qu'il écrit un numéro de série : refaits, ils
# diffèrent de ces octets (et des sommes qui les couvrent), pas de leurs
# images.
#
#   cd crates/images-cles/tests/fixtures && sh fabrication/videos.sh
set -eu
mire="-f lavfi -i testsrc2=size=160x120:rate=15:duration=2"
bruit="-f lavfi -i nullsrc=s=96x64:r=15:d=2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
x="log-level=error:keyint=10:min-keyint=10"
k="keyint=10:min-keyint=10:scenecut=0"
ff="ffmpeg -y -v error"
# HEVC
$ff $mire -c:v libx265 -x265-params $x -tag:v hvc1 -pix_fmt yuv420p hevc8.mp4
$ff $mire -c:v libx265 -x265-params $x -tag:v hvc1 -pix_fmt yuv420p10le hevc10.mp4
$ff $mire -c:v libx265 -x265-params $x -tag:v hvc1 -pix_fmt yuv422p10le hevc422.mp4
$ff $mire -c:v libx265 -x265-params $x:repeat-headers=1 -tag:v hev1 -pix_fmt yuv420p hevchev1.mp4
$ff -f lavfi -i testsrc2=size=158x118:rate=15:duration=2 -c:v libx265 -x265-params $x -tag:v hvc1 -pix_fmt yuv420p hevcimpair.mp4
$ff $mire -c:v libx265 -x265-params $x:slices=2 -tag:v hvc1 -pix_fmt yuv420p hevctranches.mp4
$ff -display_rotation 90 -i hevc8.mp4 -c copy hevcrot.mov
# H.264 : profils, codages entropiques, matrices, tranches, monochrome, PAFF, GOP ouvert
$ff $mire -c:v libx264 -profile:v baseline -x264-params $k h264-baseline.mp4
$ff $mire -c:v libx264 -profile:v main -x264-params $k h264-main.mp4
$ff $mire -c:v libx264 -profile:v high -x264-params $k h264.mp4
$ff $mire -c:v libx264 -profile:v high -x264-params $k:cabac=0 h264-cavlc.mp4
$ff $mire -c:v libx264 -x264-params $k:cqm=jvt h264-cqm-jvt.mp4
$ff $mire -c:v libx264 -x264-params "$k:cabac=0:cqm4iy=6,12,19,26,12,19,26,31,19,26,31,35,26,31,35,40:cqm4ic=20,22,24,26,22,24,26,28,24,26,28,30,26,28,30,32:cqm8iy=$(seq -s, 8 71 | cut -d, -f1-64)" h264-cqm.mp4
$ff $mire -c:v libx264 -x264-params $k:slices=3:deblock=-3,2:chroma-qp-offset=-4 h264-tranches.mp4
$ff $bruit -frames:v 2 -c:v libx264 -x264-params keyint=1:qp=1:cabac=0 h264-bruit-cavlc.mp4
$ff $bruit -frames:v 2 -c:v libx264 -x264-params keyint=1:qp=1 h264-bruit.mp4
$ff $mire -c:v libx264 -pix_fmt gray -x264-params $k h264-gris.mp4
$ff -f lavfi -i testsrc2=size=158x116:rate=15:duration=2 -c:v libx264 -x264-params $k:fake-interlaced=1 h264-paff-impair.mp4
$ff $mire -c:v libx264 -x264-params $k:open-gop=1:bframes=3 h264-gop-ouvert.mp4
# H.264 refusés : entrelacé MBAFF, rafraîchissement progressif (tranches P)
$ff $mire -c:v libx264 -flags +ildct+ilme -x264-params $k:interlaced=1 h264-mbaff.mp4
$ff -f lavfi -i testsrc2=size=160x120:rate=15:duration=3 -c:v libx264 -x264-params keyint=15:intra-refresh=1 h264-rafraichi.mp4
# MJPEG
$ff $mire -t 1 -c:v mjpeg -q:v 5 mjpeg.mov
# Index en tête (faststart), puis fichier coupé au milieu des données.
$ff -i hevc8.mp4 -c copy -movflags +faststart hevc-tete.mp4
taille=$(stat -c %s hevc-tete.mp4)
head -c $((taille / 2)) hevc-tete.mp4 > hevctronque.mp4
rm hevc-tete.mp4

# --- Vingt-sixième passe : conteneurs, H.264 entrelacé, MPEG-1/2, MPEG-4 Part 2
il="-f lavfi -i testsrc2=size=192x128:rate=50:duration=0.48 -vf tinterlace=4"
ki="keyint=4:min-keyint=4:scenecut=0:interlaced=1"
bruit_m="-f lavfi -i nullsrc=s=96x64:r=25:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
# MPEG-1 n'accepte pas 15 images par seconde.
mire25="-f lavfi -i testsrc2=size=160x120:rate=25:duration=1"
# Vidéos MPEG plus courtes : leurs images P et B sont plus lourdes.
mire1="-f lavfi -i testsrc2=size=160x120:rate=15:duration=1"
# Conteneurs (H.264, HEVC, MJPEG ; VP8 refusé).
$ff $mire -c:v libx264 -x264-params $k h264.mkv
$ff $mire -c:v libx264 -x264-params $k:bframes=2 -f matroska -live 1 h264-direct.mkv
$ff $mire -c:v libx265 -x265-params $x hevc.mkv
$ff $mire -c:v libx264 -x264-params $k h264.avi
python3 -I fabrication/sans_index_avi.py h264.avi h264-sans-index.avi
python3 -I fabrication/opendml_avi.py h264.avi h264-opendml.avi
$ff $mire -t 0.5 -c:v mjpeg -q:v 8 mjpeg.avi
$ff $mire -c:v libx264 -x264-params $k h264.ts
$ff $mire -c:v libx264 -x264-params $k:bframes=2 -mpegts_m2ts_mode 1 h264.m2ts
$ff $mire -c:v libx265 -x265-params $x hevc.ts
$ff -f lavfi -i testsrc2=size=64x48:rate=15:duration=1 -c:v libvpx -b:v 100k vp8.webm
taille=$(stat -c %s h264.mkv); head -c $((taille * 6 / 10)) h264.mkv > h264-tronque.mkv
taille=$(stat -c %s h264.ts); head -c $((taille / 2)) h264.ts > h264-tronque.ts
# H.264 MBAFF (paires d'image et de trame mêlées), I_PCM.
$ff $il -c:v libx264 -flags +ildct+ilme -x264-params $ki h264-mbaff-mixte.mp4
$ff $il -c:v libx264 -flags +ildct+ilme -x264-params $ki:cabac=0:8x8dct=0 h264-mbaff-cavlc.mp4
$ff $il -c:v libx264 -flags +ildct+ilme -x264-params $ki:bff=1:slices=3:deblock=-3,2:chroma-qp-offset=4 h264-mbaff-tranches.ts
pcm="keyint=1:qp=3:psy-rd=0,0:subme=10:trellis=2:aq-mode=0"
pcm_src="-f lavfi -i testsrc2=size=96x64:rate=25:d=1 -f lavfi -i nullsrc=s=48x64:r=25:d=1,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
$ff $pcm_src -filter_complex "[0][1]overlay=x=24" -frames:v 2 -c:v libx264 -x264-params $pcm h264-pcm.mp4
$ff $pcm_src -filter_complex "[0][1]overlay=x=24" -frames:v 2 -c:v libx264 -x264-params $pcm:cabac=0 h264-pcm-cavlc.mp4
$ff $pcm_src -filter_complex "[0][1]overlay=x=24,tinterlace=4" -frames:v 2 -c:v libx264 -flags +ildct+ilme -x264-params $pcm:interlaced=1 h264-pcm-mbaff.mkv
# MPEG-1 et MPEG-2.
$ff $mire1 -c:v mpeg2video -g 5 -q:v 5 -f mpegts mpeg2.ts
$ff $mire1 -c:v mpeg2video -g 5 -q:v 5 mpeg2.mp4
$ff $mire1 -c:v mpeg2video -g 5 -q:v 5 mpeg2.avi
$ff $mire1 -c:v mpeg2video -g 5 -q:v 5 -pix_fmt yuv422p mpeg2-422.mkv
$ff $il -c:v mpeg2video -flags +ildct+ilme -alternate_scan 1 -g 4 -q:v 3 -f mpegts mpeg2-entrelace.ts
$ff $mire1 -c:v mpeg2video -intra_vlc 1 -non_linear_quant 1 -qmax 28 -dc 10 -intra_matrix "$(seq -s, 8 71)" -g 5 -q:v 6 -f mpegts mpeg2-options.ts
$ff $bruit_m -c:v mpeg2video -g 1 -q:v 1 -f mpegts mpeg2-bruit.ts
$ff $mire25 -c:v mpeg1video -g 8 -q:v 5 -f mpegts mpeg1.ts
$ff $bruit_m -c:v mpeg1video -g 1 -q:v 1 -f mpegts mpeg1-bruit.ts
# MPEG-2 en trames séparées : ffmpeg ne les code pas, elles sont assemblées
# (fabrication/trames_mpeg2.py) à partir des trames codées à part.
d=$(mktemp -d)
ilc="-f lavfi -i testsrc2=size=192x128:rate=50:duration=0.32 -vf tinterlace=4"
$ff $ilc,field=top -c:v mpeg2video -g 1 -q:v 3 -f mpeg2video $d/haut.m2v
$ff $ilc,field=bottom -c:v mpeg2video -g 1 -q:v 3 -f mpeg2video $d/bas.m2v
python3 -I fabrication/trames_mpeg2.py $d/haut.m2v $d/bas.m2v $d/trames.m2v
python3 -I fabrication/trames_mpeg2.py $d/haut.m2v $d/bas.m2v $d/trames-ip.m2v ip
$ff -fflags +genpts -r 25 -f mpegvideo -i $d/trames.m2v -c copy mpeg2-trames.ts
$ff -fflags +genpts -r 25 -f mpegvideo -i $d/trames-ip.m2v -c copy mpeg2-trames-ip.ts
# (vingt-septième passe) les mêmes, en flux brut et en flux de programme.
cp $d/trames.m2v mpeg2-trames.m2v
$ff -fflags +genpts -r 25 -f mpegvideo -i $d/trames-ip.m2v -c copy -f vob mpeg2-trames-ip.vob
rm -rf $d
# MPEG-4 Part 2 (ffmpeg, XviD ; partitions de données refusées).
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 mpeg4.avi
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 mpeg4.mp4
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 mpeg4.mkv
python3 -I fabrication/entetes_retires_mkv.py mpeg4.mkv mpeg4-entetes-retires.mkv
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 -f mpegts mpeg4.ts
$ff $mire1 -c:v mpeg4 -g 5 -q:v 4 -mpeg_quant 1 -intra_matrix "$(seq -s, 8 71)" mpeg4-matrice.avi
$ff $il -c:v mpeg4 -g 4 -q:v 3 -flags +ildct+ilme -alternate_scan 1 mpeg4-entrelace.avi
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 -ps 200 mpeg4-paquets.avi
$ff $bruit_m -c:v mpeg4 -g 1 -q:v 1 mpeg4-bruit.avi
$ff $mire1 -c:v libxvid -g 5 -q:v 5 xvid.avi
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 -data_partitioning 1 mpeg4-partitions.avi
# --- Vingt-septième passe : flux de programme MPEG (MPEG-PS) et flux bruts.
son="-f lavfi -i sine=frequency=440:duration=1"
# DVD (packs de navigation, son MPEG), MPEG-1 système, Vidéo CD (secteurs
# RIFF CDXA), H.264 et HEVC alignés comme sur un DVD, Hikvision (en-tête
# IMKH et table des flux), MPEG-4 Part 2.
$ff $mire1 $son -c:v mpeg2video -g 5 -q:v 5 -c:a mp2 -f dvd mpeg2.vob
$ff $mire25 $son -c:v mpeg1video -g 8 -q:v 5 -c:a mp2 -f mpeg mpeg1.mpg
d=$(mktemp -d)
# (GOP de 5 : chaque image clé commence un paquet PES, ce qui permet de la
# retrouver dans ffprobe par sa position.)
$ff $mire25 $son -t 0.5 -c:v mpeg1video -g 5 -q:v 5 -c:a mp2 -f vcd -packetsize 2324 $d/vcd.mpg
python3 -I fabrication/vcd_cdxa.py $d/vcd.mpg vcd.dat
rm -rf $d
$ff $mire1 $son -c:v libx264 -x264-params $k -c:a mp2 -f dvd h264.vob
$ff $mire1 -c:v libx265 -x265-params $x -f dvd hevc.vob
python3 -I fabrication/hikvision_ps.py h264.vob h264-hikvision.mp4 0x1B
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 -f mpeg mpeg4.mpg
taille=$(stat -c %s mpeg2.vob); head -c $((taille / 4)) mpeg2.vob > mpeg2-tronque.vob
# Flux bruts.
$ff $mire1 -c:v libx264 -x264-params $k -f h264 h264.264
$ff $mire1 -c:v libx265 -x265-params $x -f hevc hevc.265
$ff $mire1 -c:v mpeg2video -g 5 -q:v 5 -f mpeg2video mpeg2.m2v
$ff $mire25 -c:v mpeg1video -g 8 -q:v 5 -f mpeg1video mpeg1.m1v
$ff $mire1 -c:v mpeg4 -g 5 -q:v 5 -f m4v mpeg4.m4v

# --- Quarante et unième passe : FLV, Dahua DAV, MP4 fragmenté, ASF (WMV),
# RealMedia, Ogg, MXF, DV brut. Les codecs pas encore décodés (RealVideo,
# Theora ; DV, Sorenson Spark et WMV2 jusqu'aux passes suivantes) sont
# vérifiés par les octets de leurs images clés (octets.py → octets.txt).
son2="-f lavfi -i sine=frequency=440:duration=2"
dv1="-f lavfi -i testsrc2=size=720x576:rate=25:duration=0.08"
# FLV : H.264 avec son, HEVC (« Enhanced RTMP »), Sorenson Spark.
$ff $mire $son2 -c:v libx264 -x264-params $k -c:a aac -b:a 32k h264.flv
$ff $mire -c:v libx265 -x265-params $x hevc.flv
$ff $mire -c:v flv -g 10 -q:v 5 sorenson.flv
# MP4 fragmenté : fragments seuls (base = moof), base explicite, et fichier
# hybride (premier fragment dans moov).
$ff $mire -c:v libx264 -x264-params $k -movflags frag_keyframe+empty_moov+default_base_moof h264-frag.mp4
$ff $mire -c:v libx264 -x264-params $k -movflags frag_keyframe+empty_moov h264-frag-base.mp4
$ff $mire -c:v libx264 -x264-params $k -movflags frag_keyframe h264-hybride.mp4
# Dahua DAV (fabrication/dav.py, relu par ffmpeg) : H.264 avec son,
# HEVC derrière l'en-tête « DAHUA », deux voies entremêlées.
d=$(mktemp -d)
$ff $mire1 -c:v libx264 -x264-params $k:aud=1 -f h264 $d/a.264
$ff $mire1 -c:v libx265 -x265-params $x:aud=1 -f hevc $d/a.265
python3 -I fabrication/dav.py $d/a.264 h264.dav h264 15
python3 -I fabrication/dav.py $d/a.265 hevc-dahua.dav hevc 15 dahua
python3 -I fabrication/dav.py $d/a.264 h264-voies.dav h264 15 voie2
rm -rf $d
# ASF : H.264 avec son WMA, WMV2.
$ff $mire $son2 -c:v libx264 -x264-params $k -pix_fmt yuv420p -c:a wmav2 -b:a 32k -f asf h264.wmv
$ff $mire -c:v wmv2 -g 10 -q:v 5 wmv2.wmv
# RealMedia : RealVideo G2.
$ff $mire -c:v rv20 -g 10 -q:v 5 rv20.rm
# Ogg : Theora avec Vorbis.
$ff $mire $son2 -c:v libtheora -g 10 -q:v 6 -c:a libvorbis theora.ogv
# MXF : MPEG-2 à GOP long et H.264 enveloppés image par image (OP1a),
# D-10 (IMX, CP Picture), DV enveloppé d'un seul tenant (OP-Atom).
$ff $mire25 -c:v mpeg2video -g 5 -q:v 5 mpeg2.mxf
$ff $mire25 -c:v libx264 -x264-params $k -f mxf h264.mxf
$ff -f lavfi -i testsrc2=size=720x608:rate=25:duration=0.04 -c:v mpeg2video -g 1 -flags +ildct+ilme -top 1 -pix_fmt yuv422p -b:v 30M -minrate 30M -maxrate 30M -bufsize 1200000 -rc_init_occupancy 1200000 -intra_vlc 1 -non_linear_quant 1 -qmin 1 -qmax 12 -dc 10 -f mxf_d10 mpeg2-d10.mxf
# (DV : compressés par gzip, voir la quarante-troisième passe.)
$ff $dv1 -c:v dvvideo -pix_fmt yuv420p -f mxf_opatom dv-opatom.mxf
# DV brut : PAL (4:2:0) et NTSC (4:1:1).
$ff $dv1 -c:v dvvideo -pix_fmt yuv420p dv-pal.dv
$ff -f lavfi -i testsrc2=size=720x480:rate=30000/1001:duration=0.06 -c:v dvvideo -pix_fmt yuv411p dv-ntsc.dv
gzip -9nf dv-opatom.mxf dv-pal.dv dv-ntsc.dv
# --- Quarante-deuxième passe : H.263 (3GP), H.263+ (annexes I, J, K, T),
# Sorenson Spark, MPEG-4 de Microsoft (v2, v3 « DivX 3 »), WMV1, WMV2.
# Vidéos d'une seconde, une image clé sur cinq : les images P de ces codecs
# sont lourdes. Ce que l'encodeur de ffmpeg n'écrit jamais (prédiction AC,
# tranches et tables RL par macrobloc des MPEG-4 de Microsoft, Sorenson
# « format 0 ») vient de fabrication/ffmpeg-essais.sh.
mireq="-f lavfi -i testsrc2=size=176x144:rate=15:duration=1"
mires="-f lavfi -i testsrc2=size=128x96:rate=15:duration=1"
bruitq="-f lavfi -i nullsrc=s=128x96:r=15:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
# Un seul fil : à plusieurs, l'encodeur coupe l'image en tranches (une par
# fil). Quantification adaptative : le QP change d'un macrobloc à l'autre.
aq="-b:v 40k -qmin 2 -qmax 20 -lumi_mask 1 -dark_mask 1 -scplx_mask 0.6"
# H.263 de base : QCIF ; sub-QCIF avec en-têtes de GOB et quantification
# adaptative ; bruit (échappements).
$ff $mireq -threads 1 -c:v h263 -g 5 -q:v 7 h263.3gp
$ff $mires -threads 1 -c:v h263 -g 5 $aq -ps 150 h263-gob.3gp
$ff $bruitq -threads 1 -frames:v 2 -c:v h263 -g 1 -q:v 4 h263-bruit.mkv
# H.263+ (PLUSPTYPE, taille libre) : filtre de boucle et quantification
# adaptative ; tranches ; AIC (quantification modifiée) sur du bruit.
$ff $mire1 -threads 1 -c:v h263p -g 5 $aq -flags +loop h263p-filtre.avi
$ff $mire1 -threads 1 -c:v h263p -g 5 -q:v 5 -structured_slices 1 -ps 300 h263p-tranches.mkv
$ff $bruit -threads 1 -frames:v 2 -c:v h263p -g 1 -q:v 2 -flags +aic h263p-aic-bruit.mov
# Sorenson Spark (format 1 : échappements sur 7 ou 11 bits) sur du bruit.
$ff $bruit -threads 1 -frames:v 2 -c:v flv -g 1 -q:v 2 sorenson-bruit.flv
# MPEG-4 de Microsoft : v2, v3 sous le code DIV3, WMV1 en ASF, WMV2 avec
# filtre de boucle ; chacun sur du bruit.
$ff $mire1 -threads 1 -c:v msmpeg4v2 -g 5 -q:v 5 msmpeg4v2.avi
$ff $mire1 -threads 1 -c:v msmpeg4 -g 5 -q:v 9 -vtag DIV3 divx3.avi
$ff $mire1 -threads 1 -c:v wmv1 -g 5 -q:v 12 wmv1.wmv
$ff $mire1 -threads 1 -c:v wmv2 -g 5 -q:v 9 -flags +loop wmv2-filtre.wmv
for c in msmpeg4v2:msmpeg4v2 msmpeg4:divx3 wmv1:wmv1 wmv2:wmv2; do
  $ff $bruit -threads 1 -frames:v 2 -c:v ${c%:*} -g 1 -q:v 1 ${c#*:}-bruit.avi
done

# --- Quarante-troisième passe : DV, Apple ProRes, VP8 (et IVF). Les images
# DV (de 120 000 à 576 000 octets, taille fixe) sont compressées par gzip :
# attendu.py et les essais les décompressent. Une image par vidéo, sauf
# mention ; mires agrandies sans lissage (scale=…:flags=neighbor) là où le
# détail ne sert pas, pour des fichiers qui se compressent bien.
# DV : DVCPRO 4:1:1 PAL (dvpp), DV50 PAL (dv5p) et NTSC (AVI), DVCPRO HD
# 1080i50 (1440 × 1080, MXF), 720p60 (dvhp), DCT 2-4-8 sur une image
# entrelacée (+ildct), bruit (débordements de blocs entre passes).
$ff -f lavfi -i testsrc2=size=720x576:rate=25:duration=0.04 -c:v dvvideo -pix_fmt yuv411p -f mov dvcpro.mov
$ff -f lavfi -i "testsrc2=size=180x144:rate=25:duration=0.04,scale=720:576:flags=neighbor" -c:v dvvideo -pix_fmt yuv422p dv50.mov
$ff -f lavfi -i "testsrc2=size=180x120:rate=30000/1001:duration=0.03,scale=720:480:flags=neighbor" -c:v dvvideo -pix_fmt yuv422p dv50-ntsc.avi
$ff -f lavfi -i smptehdbars=size=1440x1080:rate=25:duration=0.04 -c:v dvvideo -pix_fmt yuv422p -f mxf dvhd-1080i50.mxf
$ff -f lavfi -i "testsrc2=size=240x180:rate=60000/1001:duration=0.016,scale=960:720:flags=neighbor" -c:v dvvideo -pix_fmt yuv422p dvhd-720p60.mov
$ff -f lavfi -i "testsrc2=size=720x576:rate=25:duration=0.04,geq=lum='p(X,Y)+if(mod(Y,2),60,-60)':cb='p(X,Y)':cr='p(X,Y)'" -c:v dvvideo -pix_fmt yuv420p -flags +ildct dv-248.avi
$ff -f lavfi -i "nullsrc=s=720x576:r=25:d=0.04,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" -c:v dvvideo -pix_fmt yuv420p dv-bruit.mkv
gzip -9nf dvcpro.mov dv50.mov dv50-ntsc.avi dvhd-1080i50.mxf dvhd-720p60.mov dv-248.avi dv-bruit.mkv
# ProRes (prores_ks, sauf mention) : 422 (apcn, deux images), Proxy de taille
# impaire en Matroska (V_PRORES : l'atome icpf retiré), 4444 avec opacité sur
# 16 bits (ap4h), 4444 XQ avec opacité sur 8 bits (ap4x), image entrelacée,
# encodeur prores_aw (422 HQ), bruit à débit maximal, MXF (LT).
mirep="-f lavfi -i testsrc2=size=128x96:rate=25:duration=0.08"
$ff $mirep -c:v prores_ks -profile:v 2 prores.mov
$ff -f lavfi -i testsrc2=size=100x68:rate=25:duration=0.04 -vf crop=99:67:0:0:exact=1 -c:v prores_ks -profile:v 0 prores-proxy-impair.mkv
$ff -f lavfi -i "testsrc2=size=96x64:rate=25:duration=0.04,format=yuva444p10le,geq=lum='p(X,Y)':cb='p(X,Y)':cr='p(X,Y)':a='X*10+Y'" -c:v prores_ks -profile:v 4 -alpha_bits 16 prores-4444-alpha16.mov
$ff -f lavfi -i "testsrc2=size=96x64:rate=25:duration=0.04,format=yuva444p10le,geq=lum='p(X,Y)':cb='p(X,Y)':cr='p(X,Y)':a='if(lt(X,40),1023,Y*16)'" -c:v prores_ks -profile:v 5 -alpha_bits 8 prores-xq-alpha8.mov
$ff -f lavfi -i "testsrc2=size=128x96:rate=25:duration=0.04,geq=lum='p(X,Y)+if(mod(Y,2),40,-40)':cb='p(X,Y)':cr='p(X,Y)'" -c:v prores_ks -profile:v 3 -flags +ildct prores-entrelace.mov
$ff $mirep -frames:v 1 -c:v prores_aw -profile:v 3 prores-aw.mov
$ff -f lavfi -i "nullsrc=s=64x48:r=25:d=0.04,geq=lum='random(1)*1023':cb='random(2)*1023':cr='random(3)*1023',format=yuv422p10le" -c:v prores_ks -profile:v 3 -bits_per_mb 8000 prores-bruit.mov
$ff $mirep -frames:v 1 -c:v prores_ks -profile:v 1 -f mxf prores.mxf
# VP8 (libvpx, un fil ; vp8.webm, plus haut, était le témoin du refus) : WebM
# (filtre normal), Matroska de taille impaire en
# temps réel (filtre simple, quatre partitions de coefficients, macroblocs
# sautés), AVI (VP80) sur du bruit à q = 0, WebM avec opacité (BlockAdditions,
# ignorée par le décodeur de ffmpeg comme par la crate).
vpx="-c:v libvpx -threads 1"
$ff -f lavfi -i testsrc2=size=176x144:rate=25:duration=2 $vpx -b:v 60k -g 10 -auto-alt-ref 0 vp8-mire.webm
$ff -f lavfi -i testsrc2=size=176x98:rate=25:duration=1.2 -vf crop=175:97:0:0:exact=1 $vpx -deadline realtime -cpu-used 16 -static-thresh 300 -b:v 80k -g 10 -slices 4 vp8-impair.mkv
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.6,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" $vpx -qmin 0 -qmax 0 -b:v 20M -g 3 -auto-alt-ref 0 vp8.avi
$ff -f lavfi -i testsrc2=size=96x64:rate=10:duration=1 -vf "format=yuva420p,geq=lum='p(X,Y)':cb='p(X,Y)':cr='p(X,Y)':a='if(lt(X,48),255,X*2)'" $vpx -b:v 100k -g 5 -auto-alt-ref 0 vp8-alpha.webm
# VP8 en IVF : en-têtes d'images clés que libvpx n'écrit jamais (netteté,
# segments, corrections du filtre, niveaux extrêmes, modes de prédiction à
# tous les bords, macroblocs sans drapeau de saut…), récrits par
# fabrication/vp8_essais.py dans des images de libvpx : barres (modes 16×16
# partout), bruit (modes 4×4 partout), mire à q = 127 ; puis la mire de
# vp8-mire.webm passée à q = 0 (blocs Y2 à quantification minimale, 8).
d=$(mktemp -d)
$ff -f lavfi -i smptebars=size=112x80:rate=10 -frames:v 1 $vpx -b:v 100k -g 1 -f ivf $d/barres.ivf
$ff -f lavfi -i "testsrc2=size=112x80:rate=10,noise=alls=30:allf=t" -frames:v 2 $vpx -qmin 20 -qmax 20 -b:v 5M -g 1 -f ivf $d/bruit.ivf
$ff -f lavfi -i testsrc2=size=112x80:rate=10 -frames:v 2 $vpx -b:v 2k -qmin 63 -qmax 63 -g 1 -f ivf $d/fort.ivf
tr '\n' '\0' < fabrication/vp8-essais.txt | xargs -0 python3 -I fabrication/vp8_essais.py $d/barres.ivf+$d/bruit.ivf+$d/fort.ivf vp8-essais.ivf
$ff -i vp8-mire.webm -c copy -f ivf $d/mire.ivf
python3 -I fabrication/vp8_essais.py $d/mire.ivf vp8-q0.ivf image=1,q=0 image=3,q=0
rm -rf $d

# --- Quarante-quatrième passe : H.264 de 9 à 14 bits, 4:2:2, 4:4:4, RVB, monochrome, sans perte.
# Trois images toutes intra, mire et bruit mêlés (blocs de tous genres, I_PCM chez JM).
m44="-f lavfi -i testsrc2=size=96x64:rate=15:duration=0.2 -f lavfi -i nullsrc=s=48x32:r=15:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
o44="[0]format=yuv444p[a];[1]format=yuv444p[b];[a][b]overlay=x=40:y=24"
il44="-f lavfi -i testsrc2=size=96x64:rate=50:duration=0.12 -f lavfi -i nullsrc=s=48x32:r=50:d=0.12,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
k44="keyint=1"
x44() { # x44 sortie format paramètres-x264 [options de ffmpeg…]
  s=$1; f=$2; p=$3; shift 3
  $ff $m44 -filter_complex "$o44,format=$f" "$@" -c:v libx264 -x264-params $k44$p $s
}
x44 h264-10b.mp4 yuv420p10le ""
x44 h264-10b-cavlc.mp4 yuv420p10le :cabac=0
x44 h264-422.mp4 yuv422p ""
x44 h264-422-10b-cavlc.mp4 yuv422p10le :cabac=0
x44 h264-444.mp4 yuv444p ""
x44 h264-444-10b-cavlc.mp4 yuv444p10le :cabac=0
x44 h264-gris10.mp4 gray10le ""
x44 h264-422-10b-qmax.mp4 yuv422p10le :qp=63:cqm=jvt:chroma-qp-offset=-7
x44 h264-444-10b-tranches.mp4 yuv444p10le ":slices=3:deblock=2,-3:chroma-qp-offset=5:cqm4ic=20,22,24,26,22,24,26,28,24,26,28,30,26,28,30,32"
x44 h264-10b-qp4.mp4 yuv420p10le :qp=4:chroma-qp-offset=-12
x44 h264-sans-perte.mp4 yuv420p :qp=0
x44 h264-sans-perte-422-10b-cavlc.mp4 yuv422p10le :qp=0:cabac=0
x44 h264-sans-perte-444-10b.mp4 yuv444p10le :qp=0
x44 h264-sans-perte-444-cavlc.mp4 yuv444p :qp=0:cabac=0
$ff $m44 -filter_complex "$o44,format=gbrp" -c:v libx264rgb -x264-params $k44 h264-rvb.mkv
$ff $m44 -filter_complex "$o44,format=gbrp" -c:v libx264rgb -x264-params $k44:qp=0 h264-rvb-sans-perte.mp4
for v in 422-10b:yuv422p10le: 444-cavlc:yuv444p::cabac=0 gris10-cavlc:gray10le::cabac=0; do
  n=${v%%:*}; r=${v#*:}; f=${r%%:*}; p=${r#*:}
  $ff $il44 -filter_complex "$o44,tinterlace=4,format=$f" -flags +ildct+ilme -c:v libx264 -x264-params keyint=1:interlaced=1$p h264-mbaff-$n.mp4
done
# MBAFF 4:4:4 CABAC (mire défilante : paires de trame, blocs 8×8 de trame) ;
# sans perte sur mire tournée (prédictions horizontales) ; recadrages 4:2:2
# et 4:4:4 ; dégradés saturés (prédiction plan écrêtée).
$ff -f lavfi -i testsrc2=size=96x64:rate=50:duration=0.12 -f lavfi -i "nullsrc=s=48x32:r=50:d=0.12,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" \
  -filter_complex "[0]format=yuv444p,scroll=h=0.05:v=0.03[a];[1]format=yuv444p[b];[a][b]overlay=x=40:y=24,tinterlace=4,format=yuv444p10le" \
  -flags +ildct+ilme -c:v libx264 -x264-params keyint=1:interlaced=1 h264-mbaff-444-10b.mp4
$ff $m44 -filter_complex "$o44,transpose=1,format=yuv420p" -c:v libx264 -x264-params $k44:qp=0 h264-sans-perte-transpose.mp4
$ff $m44 -filter_complex "$o44,crop=94:60:1:2,format=yuv422p10le" -c:v libx264 -x264-params $k44 h264-422-10b-recadre.mp4
$ff $m44 -filter_complex "$o44,crop=93:61:1:2,format=yuv444p" -c:v libx264 -x264-params $k44 h264-444-recadre.mp4
$ff -f lavfi -i "nullsrc=s=96x64:r=15:d=0.2,geq=lum='clip((X*7+Y*5)-150\,0\,255)':cb='clip(255-(X*6)\,0\,255)':cr='clip(Y*9-60\,0\,255)'" \
  -vf format=yuv420p10le -c:v libx264 -x264-params $k44:qp=30 h264-10b-degrades.mp4
# Retouches : version de x264 (x264 avant 151 : DPCM 8×8 sur références non
# filtrées pour ffmpeg) ; profil CAVLC 4:4:4 Intra (pas de DPCM pour ffmpeg).
python3 -I fabrication/h264_retouches.py version h264-sans-perte.mp4 h264-sans-perte-x264-150.mp4 150
python3 -I fabrication/h264_retouches.py profil h264-sans-perte-444-cavlc.mp4 h264-cavlc444-intra.mp4 44

# --- Quarante-cinquième passe : VP9 (libvpx-vp9 1.14, un fil, sans
# parallélisme de rangées : sorties reproductibles). Mire et bruit mêlés comme
# plus haut : profils 0 à 3, 8, 10 et 12 bits, 4:2:0, 4:2:2, 4:4:0, 4:4:4,
# RVB ; sans perte (Walsh-Hadamard) ; bruit à q = 1 (jetons de toutes
# catégories, 18 bits en 12 bits) ; tailles qui ne sont pas des multiples
# de 8 (66 × 66, 70 × 66 en 4:4:0, 134 × 90 en 4:2:2 : colonnes ou rangées de
# 8 pixels en nombre impair, où ffmpeg reproduit un bogue de libvpx au bord
# droit de la chrominance) ; tuiles (2 colonnes, 4 rangées) ;
# segments (aq-mode 1) ; netteté et filtre fort ; résilience ; temps réel
# (transformées jusqu'à 16 × 16 sur les images clés ; ailleurs, -cpu-used 1
# donne des tailles de transformée choisies bloc par bloc) ; images de référence
# cachées (super-images, aussi en IVF) ; MP4, IVF, AVI, FLV étendu, Matroska.
vp9="-c:v libvpx-vp9 -threads 1 -row-mt 0 -cpu-used 4"
v45() { # v45 sortie format [options de l'encodeur…]
  s=$1; f=$2; shift 2
  $ff $m44 -filter_complex "$o44,format=$f" $vp9 -g 2 "$@" $s
}
v45 vp9.webm yuv420p -b:v 400k -cpu-used 1
v45 vp9-10b.mp4 yuv420p10le -b:v 400k
v45 vp9-12b.ivf yuv420p12le -b:v 400k -cpu-used 1
v45 vp9-422.webm yuv422p -b:v 400k -cpu-used 1
v45 vp9-422-12b.mkv yuv422p12le -b:v 400k
v45 vp9-440.webm yuv440p -b:v 400k
v45 vp9-444.webm yuv444p -b:v 400k
v45 vp9-444-10b.mp4 yuv444p10le -b:v 400k -cpu-used 1
v45 vp9-rvb.webm gbrp -b:v 400k
v45 vp9-rvb-12b.mkv gbrp12le -b:v 400k
v45 vp9-sans-perte.webm yuv420p -lossless 1
v45 vp9-sans-perte-444-12b.webm yuv444p12le -lossless 1
v45 vp9.avi yuv420p -b:v 200k
$ff -i vp9.webm -c copy vp9.flv
b45="nullsrc=s=64x48:r=10:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
$ff -f lavfi -i "$b45" $vp9 -g 1 -qmin 1 -qmax 1 -b:v 50M vp9-bruit.webm
$ff -f lavfi -i "$b45" -vf format=yuv420p12le $vp9 -g 1 -qmin 1 -qmax 1 -b:v 50M vp9-bruit-12b.webm
$ff -f lavfi -i testsrc2=size=66x66:rate=10:duration=0.2 $vp9 -g 1 -b:v 200k vp9-impair.webm
$ff -f lavfi -i testsrc2=size=70x66:rate=10:duration=0.2 -vf format=yuv440p10le $vp9 -g 1 -b:v 200k vp9-440-10b-impair.mkv
$ff -f lavfi -i testsrc2=size=134x90:rate=10:duration=0.1 -vf format=yuv422p $vp9 -g 1 -b:v 200k vp9-422-impair.ivf
$ff -f lavfi -i testsrc2=size=520x130:rate=10:duration=0.2 $vp9 -g 1 -b:v 200k -tile-columns 1 -tile-rows 2 vp9-tuiles.webm
$ff -f lavfi -i mandelbrot=size=176x144:rate=10 -t 0.2 -vf format=yuv420p $vp9 -g 1 -b:v 100k -aq-mode 1 -cpu-used 1 vp9-segments-aq.webm
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.2 $vp9 -g 1 -b:v 30k -sharpness 5 -cpu-used 1 vp9-nettete.webm
# Ondes inclinées par carrés de 64 pixels, l'angle tournant d'une image à
# l'autre : les dix modes intra (et leurs replis aux bords) en blocs 32 × 32.
$ff -f lavfi -i "nullsrc=s=256x128:r=10:d=0.3,geq=lum='128+90*sin((X*cos(floor(X/64)*0.4+floor(Y/64)*1.7+T*9)+Y*sin(floor(X/64)*0.4+floor(Y/64)*1.7+T*9))/9)':cb='128+40*sin(X/30)':cr='128+40*cos(Y/25)'" \
  -c:v libvpx-vp9 -threads 1 -row-mt 0 -cpu-used 0 -g 1 -crf 35 -b:v 0 vp9-directions.webm
# Ondes plus serrées, 88 × 88 : blocs qui débordent à droite, dont la ligne du
# dessus est complétée par répétition en chrominance.
$ff -f lavfi -i "nullsrc=s=88x88:r=10:d=0.2,geq=lum='128+90*sin((X*cos(floor(X/32)*0.5+floor(Y/32)*1.3+T*9)+Y*sin(floor(X/32)*0.5+floor(Y/32)*1.3+T*9))/7)':cb='128+60*sin(X/9+Y/13)':cr='128+60*cos(Y/8-X/11)'" \
  -c:v libvpx-vp9 -threads 1 -row-mt 0 -cpu-used 0 -g 1 -crf 30 -b:v 0 vp9-vagues.webm
$ff -f lavfi -i testsrc2=size=112x80:rate=10:duration=0.2 $vp9 -g 1 -b:v 100k -error-resilient 1 vp9-resilient.ivf
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.2 -c:v libvpx-vp9 -threads 1 -row-mt 0 -deadline realtime -cpu-used 8 -g 1 -b:v 100k vp9-temps-reel.webm
# Images de référence cachées : en deux passes seulement (libvpx).
a45="-f lavfi -i testsrc2=size=64x48:rate=25:duration=2 $vp9 -g 30 -lag-in-frames 25 -b:v 50k -auto-alt-ref 1 -passlogfile vp9-arf"
$ff $a45 -pass 1 -f null -
$ff $a45 -pass 2 vp9-arf.webm
rm vp9-arf-0.log
$ff -i vp9-arf.webm -c copy vp9-arf.ivf
# En-têtes que libvpx n'écrit jamais (fabrication/vp9_essais.py) : sur des
# images clés de libvpx (mire ; aq-mode 1 en 4:4:4 pour les segments), filtre
# et quantification changés, segments sans carte ou à données réécrites,
# taille d'affichage, contexte, résilience, images clés cachées et images
# intra-seules suivies de leur réaffichage. Débordements : quantification
# poussée à l'extrême sur la mire (8 bits) et sur du bruit (12 bits), où les
# transformées en assembleur de ffmpeg s'écartent de son code C, que la crate
# suit (empreintes de `-cpuflags 0`, dans attendu-vp9.txt).
d=$(mktemp -d)
$ff -f lavfi -i testsrc2=size=112x80:rate=10:duration=0.5 $vp9 -g 1 -b:v 200k -f ivf $d/mire.ivf
$ff -f lavfi -i mandelbrot=size=112x80:rate=10 -t 0.3 -vf format=yuv444p $vp9 -g 1 -b:v 100k -aq-mode 1 -f ivf $d/aq.ivf
$ff -f lavfi -i "$b45" -vf format=yuv420p12le $vp9 -g 1 -qmin 1 -qmax 1 -b:v 50M -f ivf $d/bruit12.ivf
tr '\n' '\0' < fabrication/vp9-essais.txt | xargs -0 python3 -I fabrication/vp9_essais.py $d/mire.ivf vp9-essais.ivf
tr '\n' '\0' < fabrication/vp9-segments.txt | xargs -0 python3 -I fabrication/vp9_essais.py $d/aq.ivf vp9-segments.ivf
# Bords droit et bas sombres et bruités (petits blocs, chrominance presque
# nulle : le filtre y agit), en 4:2:0 10 bits sur 71 × 72 (colonnes et rangées
# de 8 pixels en nombre impair, largeur impaire) et en 4:2:2 sur 71 × 64, avec
# segments (aq-mode 1) ; filtre imposé (fort, faible avec netteté 1 et 5,
# niveaux par segment).
b45b="nullsrc=s=71x72:r=10:d=0.3,geq=lum='if(gt(X,47)+gt(Y,47),70*random(1),128+70*sin(X/3+Y/5+T*20)+40*random(1))':cb='if(gt(X,47)+gt(Y,47),3+2*random(2),128+50*sin(X/3+Y/5))':cr='if(gt(X,47)+gt(Y,47),3+2*random(3),128+50*cos(Y/4-X/3))'"
$ff -f lavfi -i "$b45b" -vf format=yuv420p10le $vp9 -g 1 -crf 10 -b:v 0 -aq-mode 1 -f ivf $d/bords.ivf
$ff -f lavfi -i "$(echo "$b45b" | sed 's/71x72/71x64/')" -vf format=yuv422p $vp9 -g 1 -crf 10 -b:v 0 -aq-mode 1 -f ivf $d/bords422.ivf
v45b="image=0,niveau=40 image=1,niveau=6,netteté=1 image=2,niveau=10,netteté=5 image=0,niveau=50,segments=abs,segf=10/20/30/40/50/60/63/5 image=1,niveau=30,segments=rel,segf=-30/-10/0/10/20/33/-5/7"
python3 -I fabrication/vp9_essais.py $d/bords.ivf vp9-bords.ivf $v45b
python3 -I fabrication/vp9_essais.py $d/bords422.ivf vp9-bords-422.ivf $v45b
# Carte des segments relue avec d'autres probabilités : segments variés d'un
# bloc à l'autre (niveaux de filtre voisins différents), tuiles lues « de
# travers » mais décodées de même par ffmpeg.
$ff -f lavfi -i "nullsrc=s=96x96:r=10:d=0.2,geq=lum='128+100*sin(X/2)*gt(sin(X/5+Y/7)\,0)+20*random(1)':cb='128+40*sin(Y/3)*gt(sin(X/4-Y/6)\,0)':cr='128+40*cos(X/3)*gt(cos(Y/5)\,0)'" \
  $vp9 -g 1 -crf 25 -b:v 0 -aq-mode 1 -f ivf $d/carte.ivf
python3 -I fabrication/vp9_essais.py $d/carte.ivf vp9-carte.ivf image=0,niveau=40,segments=abs,segf=8/24/40/56/63/16/32/48,carte=128/128/128/128/128/128/128 \
  image=1,niveau=30,segments=rel,segf=-30/-10/0/10/20/33/-5/7,carte=100/150/90/128/170/60/128
python3 -I fabrication/vp9_essais.py $d/mire.ivf vp9-debordements.ivf image=3,q=255,dq=15/-15/15,niveau=30 image=1,segments=abs,segq=200/-/-/-/-/-/-/-,niveau=5
python3 -I fabrication/vp9_essais.py $d/bruit12.ivf vp9-debordements-12b.ivf image=0,q=255,dq=15/15/15 image=1,q=200
rm -r $d
python3 -I fabrication/vp9_attendu.py vp9-essais.ivf yuv420p intra -- 21 22 23 > attendu-vp9.txt
python3 -I fabrication/vp9_attendu.py vp9-debordements.ivf yuv420p c -cpuflags 0 -- 0 1 >> attendu-vp9.txt
python3 -I fabrication/vp9_attendu.py vp9-debordements-12b.ivf yuv420p12le c -cpuflags 0 -- 0 1 >> attendu-vp9.txt

# --- Cinquante et unième passe (passe 46 du plan des images clés) : Theora
# (libtheora 1.1 par ffmpeg, 4:2:0, 4:2:2, 4:4:4), VP8 en Ogg, WMV3 et VC-1.
# Theora : mire et bruit, qualités extrêmes (indices de quantification
# multiples par image), image recadrée (158 × 118), Matroska (en-têtes en
# laçage de Xiph). En-têtes et champs que libtheora n'écrit jamais
# (fabrication/theora_essais.py, sur des images clés de libtheora) :
# indices et quantificateur de chaque bloc (au hasard, par rangées, plages
# de 4129 blocs et plus), arbres choisis, fin de bloc « jusqu'au bout », bit
# de type ; arbres de Huffman refaits (optimaux, en peigne jusqu'à 31 bits,
# au hasard), matrices et plages de quantification en morceaux et recopiées,
# limites du filtre sur 7 bits ou absentes ; région d'image décalée
# (recadrage à gauche ramené par ffmpeg à 32 octets par plan, décalage
# vertical tronqué à 8 bits), espace de couleurs, proportions ; quatre
# matrices de base (indices sur 2 bits), octets de bourrage après une fin
# « jusqu'au bout ». Les images aux coefficients qui débordent
# (quantificateur 0 sur des blocs choisis pour un autre, échelles portées à
# 4000 : quantificateurs bornés à 4096) sont dans attendu-theora-vc1.txt
# (code C de ffmpeg, `-cpuflags 0`).
d=$(mktemp -d)
s51="-f lavfi -i testsrc2=size=176x144:rate=10:duration=0.4"
b51="-f lavfi -i nullsrc=s=96x64:r=10:d=0.3,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
$ff $s51 -c:v libtheora -q:v 10 -g 2 -pix_fmt yuv422p theora-422.ogv
$ff $s51 -c:v libtheora -q:v 0 -g 2 -pix_fmt yuv444p theora-444.mkv
$ff $b51 -c:v libtheora -q:v 10 -g 1 theora-bruit.ogv
$ff -f lavfi -i testsrc2=size=158x118:rate=10:duration=0.4 -c:v libtheora -q:v 6 -g 2 theora-impair.ogv
$ff $s51 -c:v libvpx -g 2 -b:v 300k -f ogg vp8.ogv
$ff -f lavfi -i testsrc2=size=200x150:rate=10:duration=0.6 -c:v libtheora -q:v 7 -g 2 -f ogg $d/t7.ogv
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.2 -c:v libtheora -q:v 10 -g 1 -pix_fmt yuv422p -f ogg $d/t422.ogv
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.2 -c:v libtheora -q:v 0 -g 1 -pix_fmt yuv444p -f ogg $d/t444.ogv
$ff -f lavfi -i testsrc2=size=64x400:rate=10:duration=0.1 -c:v libtheora -q:v 8 -g 1 -f ogg $d/haut.ogv
$ff -f lavfi -i testsrc2=size=384x256:rate=10:duration=0.1 -c:v libtheora -q:v 2 -g 1 -pix_fmt yuv444p -f ogg $d/long.ogv
t51="python3 -I fabrication/theora_essais.py"
$t51 $d/t7.ogv theora-essais.ogv -- qi=10 qi=0/63/31 qi=20/40/60,blocs=hasard:1 qi=25/50,blocs=rangees tables=15/0/3/12 type=1 fin=infinie \
  qi=30/31/32,blocs=hasard:7,tables=1/2/3/4
$t51 $d/t7.ogv theora-tables.ogv huffman=optimal,quant=autre,filtre=7 -- - qi=9,tables=3/5/8/13 qi=1/2/3,blocs=rangees qi=63/62/61
$t51 $d/t7.ogv theora-profond.ogv huffman=profond -- tables=7/7/7/7 qi=40/20,blocs=hasard:4
$t51 $d/t7.ogv theora-graine.ogv huffman=graine:5,filtre=0,espace=2,aspect=4/3 -- - qi=40/20
$t51 $d/t422.ogv theora-region-422.ogv region=150x130+7+5,espace=1 -- -
$t51 $d/t444.ogv theora-region-444.ogv region=100x100+32+20 -- - qi=50/10/30,blocs=hasard:9
$t51 $d/t7.ogv theora-region-33.ogv region=100x100+33+40 -- -
$t51 $d/t7.ogv theora-region-64.ogv region=100x90+64+3 -- -
$t51 $d/haut.ogv theora-region-haut.ogv region=64x100+0+0 -- -
$t51 $d/long.ogv theora-long.ogv -- qi=10/20/30,blocs=long qi=50/40,blocs=long fin=infinie,qi=30/20
$t51 $d/t7.ogv theora-debordements.ogv -- qi=63/0 qi=12/50/2,blocs=hasard:3 qi=3/60,blocs=hasard:2,image=1 qi=5/50,blocs=rangees
$t51 $d/t7.ogv theora-quatre.ogv quant=quatre -- - qi=5/40/62,blocs=hasard:5 fin=infinie,bourrage=24 qi=30,fin=infinie,bourrage=3
$t51 $d/t7.ogv theora-echelles.ogv echelles=4000 -- - qi=0/63,blocs=hasard:6
# WMV3 et VC-1 : aucun encodeur libre ; images intra codées par
# fabrication/vc1_essais.py (mire, bruit, 170 × 126), en RCV (profils
# simple et principal) ou en flux à codes de départ (avancé), remises en
# ASF, AVI, Matroska, MP4 et MPEG-TS par ffmpeg. Profils simple et
# principal : filtre de boucle, transformée de VC-1 ou « simple »,
# recouvrements, réduction de la plage, les quatre modes de quantification,
# demi-pas, tables de coefficients et du terme continu, échappements,
# images B possibles (PTYPE à deux bits), interpolation, vecteurs étendus.
# Avancé : sept modes des plans de bits et leur inversion, recouvrement
# conditionnel, quantification par macrobloc (bords, tous, deux niveaux ;
# DQUANT = 2, que ffmpeg ignore), options de la séquence et du point
# d'entrée (post-traitement, diffusion, compteur de trames, affichage, HRD,
# taille codée, mises à l'échelle de la plage ignorées par ffmpeg),
# en-têtes répétés devant chaque image (MPEG-TS), tranches, images
# entrelacées (transformée par trame au hasard), paires de trames I/I et I/P.
# Seuils : quantificateur de 8 (recouvrement désactivé) et réduction de la
# plage avec recouvrement (WMV3) ; pavés de 3 × 2 des plans de bits (largeur
# et hauteur multiples de 3 macroblocs), MQUANT nul ou hors bornes, deux
# niveaux avec demi-pas, échappement 3 à quantificateur de 8 et plus,
# trames avec REFDIST, dans un AVI dont les images n'ont plus leur code de
# départ (fabrication/vc1_sans_codes.py, comme les ASF de Microsoft).
# Les images BI (intra, de type B : un Matroska sans Cues dont toutes les
# images sont marquées clés par fabrication/cles_mkv.py) sont dans
# attendu-theora-vc1.txt.
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.4 -pix_fmt yuv420p -f rawvideo $d/m.yuv
$ff -f lavfi -i testsrc2=size=170x126:rate=10:duration=0.3 -pix_fmt yuv420p -f rawvideo $d/i.yuv
$ff -f lavfi -i testsrc2=size=192x112:rate=10:duration=0.3 -pix_fmt yuv420p -f rawvideo $d/t.yuv
$ff -f lavfi -i testsrc2=size=192x144:rate=10:duration=0.6 -pix_fmt yuv420p -f rawvideo $d/x.yuv
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.3,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" -pix_fmt yuv420p -f rawvideo $d/b.yuv
c51="python3 -I fabrication/vc1_essais.py $d/m.yuv 176x144"
$c51 $d/a.rcv profil=simple,filtre=0 -- q=6 q=1 q=2,demi=1 q=31
$c51 $d/b.rcv profil=principal -- q=6 q=12,pred=0 q=3,demi=1
$c51 $d/c.rcv profil=principal,rapide=0 -- q=6 q=10,pred=1 q=4,demi=1
$c51 $d/d.rcv profil=principal,recouvrement=1 -- q=9 q=12,pred=1 q=20 q=5
$c51 $d/e.rcv profil=principal,plage=1,recouvrement=1 -- q=10,plagefr=1 q=4,plagefr=1 q=12
$c51 $d/f.rcv profil=principal,qmode=1,bimages=2,interp=1,mvetendu=1 -- q=6,uniforme=0 q=6,demi=1 q=15,uniforme=0,ac=1/2,dc=1
$c51 $d/g.rcv profil=principal,qmode=2 -- q=4 q=14
$c51 $d/h.rcv profil=principal,qmode=3 -- q=3,ac=1/1,echap=40 q=12,ac=2/2,dc=1,echap=60 q=25,ac=0/1,echap=100 q=1,echap=30
$c51 $d/bi.rcv profil=principal,bimages=1 -- q=7 q=8 q=7,type=BI q=9,type=BI
$c51 $d/s.rcv profil=principal,plage=1,recouvrement=1 -- q=11 q=8 q=12,plagefr=1 q=20,plagefr=1
python3 -I fabrication/vc1_essais.py $d/i.yuv 170x126 $d/i.rcv profil=principal,recouvrement=1 -- q=9 q=5,demi=1
python3 -I fabrication/vc1_essais.py $d/b.yuv 64x48 $d/j.rcv profil=principal -- q=1 q=2,echap=20
$ff -i $d/a.rcv -c copy wmv3-simple.wmv
$ff -i $d/b.rcv -c copy wmv3.avi
$ff -i $d/c.rcv -c copy wmv3-transformee-simple.mkv
$ff -i $d/d.rcv -c copy wmv3-recouvrement.wmv
$ff -i $d/e.rcv -c copy wmv3-plage.avi
$ff -i $d/f.rcv -c copy wmv3-quant.wmv
$ff -i $d/g.rcv -c copy wmv3-non-uniforme.avi
$ff -i $d/h.rcv -c copy wmv3-echappements.mkv
$ff -i $d/i.rcv -c copy wmv3-impair.wmv
$ff -i $d/j.rcv -c copy wmv3-bruit.avi
$ff -i $d/bi.rcv -c copy wmv3-bi.avi
$ff -i $d/s.rcv -c copy wmv3-seuils.avi
$c51 $d/k.vc1 profil=avance -- q=6 q=12,pred=1 q=3,demi=1 q=20,pred=0
$c51 $d/l.vc1 profil=avance,recouvrement=1 -- q=9 q=4,cond=0 q=4,cond=1 q=5,cond=2 q=8,cond=2,plan=norm6
$c51 $d/m.vc1 profil=avance -- plan=raw plan=norm2 plan=diff2 plan=norm6 plan=diff6 plan=rangees plan=colonnes plan=norm2+inv plan=diff6+inv plan=colonnes+inv
$c51 $d/n.vc1 profil=avance,dquant=1 -- mq=0 mq=quatre,altpq=12 mq=bord:0 mq=bord:3,demi=1 mq=deux:1 mq=deux:3 mq=tous mq=biniveau,altpq=20 q=4,mq=tous,echap=50
$c51 $d/o.vc1 profil=avance,dquant=2,repetition=1 -- q=6 q=10,altpq=20
$c51 $d/p.vc1 profil=avance,postproc=1,diffusion=1,tfcntr=1,affichage=1,hrd=2,taillecodee=1,plages=1,interp=1,mvetendu=1,dmvetendu=1,refdist=1,repetition=1 -- q=6 q=7,ac=2/1,dc=1
$c51 $d/q.vc1 profil=avance,qmode=1 -- q=5,uniforme=0 q=5,demi=1 q=9
python3 -I fabrication/vc1_essais.py $d/t.yuv 192x112 $d/w.vc1 profil=avance -- tranches=3,q=4,plan=norm6 tranches=7,q=8,pred=1,plan=diff6+inv tranches=2,plan=rangees
$c51 $d/r.vc1 profil=avance,entrelace=1,recouvrement=1 -- structure=image structure=image,q=4,pred=1 structure=image,q=10,plan=norm6 structure=image,q=9 structure=image,q=5,cond=2
$c51 $d/s.vc1 profil=avance,entrelace=1,recouvrement=1,dquant=1,diffusion=1 -- structure=trames,plan=norm6 structure=trames,q=4,pred=1,plan=diff2 structure=trames,q=12,tranches=2 \
  structure=trames,q=5,cond=2,mq=tous structure=trames,q=6,mq=bord:2,tranches=3
$c51 $d/t.vc1 profil=avance,entrelace=1 -- structure=trames-ip structure=trames-ip,q=4,pred=1
$c51 $d/bi.vc1 profil=avance -- q=7 q=8 q=7,type=BI q=10,type=BI,pred=1
python3 -I fabrication/vc1_essais.py $d/i.yuv 170x126 $d/u.vc1 profil=avance,entrelace=1,recouvrement=1 -- q=9,plan=norm6 structure=image,q=10,plan=diff6+inv structure=trames,q=9,plan=norm2 structure=trames,cond=2,q=6,plan=rangees
python3 -I fabrication/vc1_essais.py $d/b.yuv 64x48 $d/v.vc1 profil=avance,recouvrement=1,dquant=1 -- q=1 q=2,demi=1,echap=30 q=1,mq=tous q=9,mq=biniveau,altpq=1
python3 -I fabrication/vc1_essais.py $d/x.yuv 192x144 $d/x.vc1 profil=avance,entrelace=1,refdist=1,dquant=1,recouvrement=1 -- plan=norm6 plan=diff6+inv \
  q=5,cond=2,plan=norm6 q=4,demi=1,mq=tous,zero=1 q=12,mq=tous,echap=60 q=5,demi=1,mq=biniveau,altpq=9 q=30,mq=tous structure=trames,plan=norm6 \
  structure=trames-ip,q=6
$ff -i $d/x.vc1 -c copy $d/x.avi
python3 -I fabrication/vc1_sans_codes.py $d/x.avi vc1-sans-codes.avi
$ff -i $d/k.vc1 -c copy vc1.wmv
$ff -i $d/l.vc1 -c copy vc1-recouvrement.mkv
$ff -i $d/m.vc1 -c copy vc1-plans.mkv
$ff -i $d/n.vc1 -c copy vc1-dquant.mp4
$ff -i $d/o.vc1 -c copy vc1-dquant2.ts
$ff -i $d/p.vc1 -c copy vc1-options.ts
$ff -i $d/q.vc1 -c copy vc1-qmode.avi
$ff -i $d/w.vc1 -c copy vc1-tranches.mkv
$ff -i $d/r.vc1 -c copy vc1-entrelace.wmv
$ff -i $d/s.vc1 -c copy vc1-trames.mkv
$ff -i $d/t.vc1 -c copy vc1-trames-ip.mkv
$ff -i $d/u.vc1 -c copy vc1-impair.mp4
$ff -i $d/v.vc1 -c copy vc1-bruit.mkv
ffmpeg -v error -i $d/bi.vc1 -c copy -f matroska - > vc1-bi.mkv
python3 -I fabrication/cles_mkv.py vc1-bi.mkv
rm -r $d

# --- Cinquante-deuxième passe (passe 47 du plan des images clés) :
# RealVideo 1 (RV10), G2 (RV20), 8 (RV30), 9 et 10 (RV40), en RealMedia et
# en Matroska. RV10 et RV20 : encodeur de ffmpeg (largeur multiple de 4 et
# non de 16 pour RV20) et fabrication/rv_essais.py pour ce que cet encodeur
# n'écrit pas : terme continu de RV10 version 3 (et ses échappements),
# tranches (position explicite ou non, coupées en deux paquets),
# échappements longs, quantificateur par macrobloc, prédiction intra
# avancée de RV20 (au hasard), en-têtes des versions récentes de RV20,
# tailles de sa configuration (RPR), bruit. RV30 et RV40 : aucun encodeur
# libre ; images intra de fabrication/rv34_essais.py : macroblocs 16 × 16
# et 4 × 4, modes au hasard ou d'écart minimal, quantificateurs de 0 à 31,
# jeux de codes de RV40, tranches (dont au milieu d'une rangée), tailles de
# la configuration de RV30 (jusqu'à cinq), tailles normalisées et hors
# normes de RV40 (en échappement, au-delà de 1020), numéros de macrobloc
# de 6 à 13 bits, image de plus de 176 × 144 (seuil du filtre de RV40),
# terme continu laissé dans le bloc, dernière tranche coupée en deux
# paquets (en-tête suivant illisible), octets en trop après les tranches,
# tranche amputée de ses derniers octets (son dernier macrobloc lit le
# début de la suivante, comme chez ffmpeg). Chaque taille revient deux fois :
# ffmpeg perd l'image qui précède un changement de taille. Matroska :
# fabrication/real_mkv.py (en-tête « VIDO », table des tranches
# gros-boutiste), RV40 recopié par ffmpeg (sans cet en-tête). Les images
# dont la déquantification déborde de 16 bits sont dans attendu-rv.txt
# (code C de ffmpeg, `-cpuflags 0`).
d=$(mktemp -d)
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.4 -c:v rv10 -g 2 -q:v 4 rv10.rm
$ff -f lavfi -i testsrc2=size=164x124:rate=10:duration=0.4 -c:v rv20 -g 2 -q:v 3 rv20-impair.rm
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.8 -pix_fmt yuv420p -f rawvideo $d/m.yuv
$ff -f lavfi -i testsrc2=size=96x64:rate=10:duration=0.4 -pix_fmt yuv420p -f rawvideo $d/p.yuv
$ff -f lavfi -i testsrc2=size=352x288:rate=10:duration=0.2 -pix_fmt yuv420p -f rawvideo $d/g.yuv
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.3,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" -pix_fmt yuv420p -f rawvideo $d/b.yuv
r52="python3 -I fabrication/rv_essais.py $d/m.yuv 176x144"
$r52 rv10-essais.rm codec=rv10,version=3 -- q=4 q=2,tranches=3 q=8,tranches=4,dq=hasard:1 q=1,fort=6,dcechap=1 q=6,implicite=1,tranches=2 \
  q=5,echap=40,tranches=3,coupe=1
$r52 rv10-v1.rm codec=rv10,version=1 -- q=5 q=2,tranches=3 q=12,dq=hasard:2 q=3,echap=30,implicite=1,tranches=2
$r52 rv20-essais.rm codec=rv20,version=1 -- q=5 q=3,pred=hasard:1,tranches=3 q=9,dq=hasard:3 q=2,fort=5 q=6,echap=40,tranches=2,coupe=1 \
  type=1,q=4 q=14,pred=1
$r52 rv20-v2.rm codec=rv20,version=2 -- q=5 q=3,tranches=2 q=8,pred=hasard:2 q=4
$r52 rv20-rpr.rm codec=rv20,version=1,rpr=88x72/176x144/120x100 -- taille=1,q=4 taille=1,q=6 taille=2,q=5 taille=2,q=7 taille=3,q=3,tranches=2 taille=3,q=8
python3 -I fabrication/rv_essais.py $d/b.yuv 64x48 rv20-bruit.rm codec=rv20,version=1 -- q=1 q=2,pred=1 q=1,tranches=2
s52="python3 -I fabrication/rv34_essais.py $d/m.yuv 176x144"
$s52 rv40-essais.rm codec=rv40 -- q=1 q=31 q=15,jeu=1 q=10,jeu=2 q=22,jeu=3 q=5,tranches=3 q=12,tranches=7,modes=hasard \
  q=8,tranches=10/30/59,i16=60 q=18,i16=80 q=6,i16=0,modes=hasard type=1,q=9 q=27,jeu=1,tranches=2 q=14,rassis=30,i16=100 q=26,coupe=0 \
  q=19,jeu=2 q=25,jeu=3 q=13,tranches=4,bourrage=3 q=11,tranches=3,ampute=1:3
$s52 rv40-tailles.rm codec=rv40 -- taille=160x120,q=20 taille=160x120,q=24 taille=172x132,q=16 taille=172x132,q=21 taille=96x60,q=19 taille=96x60,q=12 \
  codee=1,q=25 codee=1,q=28,tranches=4 taille=1024x16,q=26 taille=1024x16,q=30,tranches=3 taille=160x180,q=29 taille=160x180,q=23 \
  taille=64x360,q=27 taille=64x360,q=22 taille=48x576,q=30 taille=48x576,q=26 taille=1024x112,plat=1,i16=100,tranches=5 taille=1024x112,plat=1,i16=100 \
  taille=2048x208,plat=1,i16=100,tranches=3 taille=2048x208,plat=1,i16=100
python3 -I fabrication/rv34_essais.py $d/g.yuv 352x288 rv40-grand.rm codec=rv40 -- q=24,tranches=4 q=20,jeu=2,tranches=4/100/200/92
$s52 rv30-essais.rm codec=rv30,rpr=88x72/176x144/120x100/64x48/200x40 -- q=1 q=31 q=12,tranches=5,modes=hasard q=20,i16=90 type=1,q=4 \
  q=9,tranches=10/30/59 q=14,rassis=30,i16=100 taille=1,q=8 taille=1,q=16 taille=3,q=11 taille=3,q=13,tranches=3 taille=5,q=17 taille=5,q=25 \
  taille=4,q=21,modes=hasard taille=4,q=30 q=26,coupe=0 q=15,tranches=3,bourrage=5 q=12,tranches=3,ampute=0:3
p52="python3 -I fabrication/rv34_essais.py $d/p.yuv 96x64"
$p52 rv40-debordements.rm codec=rv40 -- q=4,echap=10 q=12,fort=30 q=25,sature=20 q=0,echap=30,tranches=4 q=30,fort=50,jeu=2
$p52 rv30-debordements.rm codec=rv30 -- q=4,echap=10 q=12,fort=30 q=25,sature=20 q=0,echap=30,tranches=4 q=30,fort=50
$p52 $d/p40.rm codec=rv40 -- q=10 q=14,tranches=3 q=20,modes=hasard
$p52 $d/p30.rm codec=rv30,rpr=48x32 -- q=10 q=14,tranches=3 taille=1,q=12 taille=1,q=20
python3 -I fabrication/rv_essais.py $d/p.yuv 96x64 $d/p10.rm codec=rv10,version=3 -- q=4 q=6,tranches=2
python3 -I fabrication/rv_essais.py $d/p.yuv 96x64 $d/p20.rm codec=rv20,version=1 -- q=4 q=6,tranches=2,pred=1
$ff -i $d/p40.rm -c copy rv40.mkv
python3 -I fabrication/real_mkv.py $d/p40.rm rv40-gros-boutiste.mkv be=1
python3 -I fabrication/real_mkv.py $d/p30.rm rv30.mkv
python3 -I fabrication/real_mkv.py $d/p30.rm rv30-gros-boutiste.mkv be=1
python3 -I fabrication/real_mkv.py $d/p10.rm rv10.mkv
python3 -I fabrication/real_mkv.py $d/p20.rm rv20.mkv
# AV1 (libaom, rapide, images clés une sur deux) : décodé depuis la passe
# suivante, octets des images clés auparavant.
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.3 -c:v libaom-av1 -cpu-used 8 -g 2 -crf 50 av1.mkv
rm -r $d

# --- Cinquante-troisième passe (passe 48 du plan des images clés) : AV1,
# décodé par ffmpeg avec libdav1d 1.4.1 (grain de film appliqué). Encodeurs :
# libaom 3.8 (un fil, sans parallélisme de rangées : sorties
# reproductibles), rav1e 0.7 et SVT-AV1 1.7 (un fil). Mire et bruit mêlés,
# ondes inclinées (modes directionnels, filtre et suréchantillonnage des
# bords), texte de mire en 4:4:4 (outils d'écran : palettes, copie intra) ;
# 8, 10 et 12 bits, 4:2:0, 4:2:2, 4:4:4, monochrome ; sans perte (Walsh-
# Hadamard) ; bruit (jetons de toutes tailles) ; filtres CDEF et restauration
# (Wiener, auto-guidé, au choix par unité) ; superblocs 128 × 128 ; tuiles ;
# matrices de quantification ; écarts de quantification et de filtre par
# superbloc ; segments ; les seize jeux de grain de film d'essai de libaom
# et le grain dans les autres formats ; tailles impaires (2 × 2 à 130 × 66,
# l'une après l'autre dans un même IVF) ; image fixe (en-tête de séquence
# réduit) ; MP4, Matroska, WebM, IVF, FLV étendu.
a53="-c:v libaom-av1 -threads 1 -row-mt 0"
i53="$a53 -usage allintra -cpu-used 6"
o53="nullsrc=s=256x128:r=10:d=0.3,geq=lum='128+90*sin((X*cos(floor(X/64)*0.4+floor(Y/64)*1.7+T*9)+Y*sin(floor(X/64)*0.4+floor(Y/64)*1.7+T*9))/9)':cb='128+40*sin(X/30)':cr='128+40*cos(Y/25)'"
v53() { # v53 sortie format [options de l'encodeur…]
  s=$1; f=$2; shift 2
  $ff $m44 -filter_complex "$o44,format=$f" "$@" $s
}
v53 av1-intra.webm yuv420p $i53 -crf 30
$ff -f lavfi -i "$o53" $i53 -crf 35 av1-directions.mkv
v53 av1-10b.mp4 yuv420p10le $i53 -crf 30
v53 av1-12b.mkv yuv420p12le $i53 -crf 25
v53 av1-422-10b.mkv yuv422p10le $i53 -crf 30
v53 av1-444-12b.ivf yuv444p12le $i53 -crf 30
v53 av1-gris.mkv gray $i53 -crf 30
v53 av1-gris-12b.webm gray12le $i53 -crf 20
$ff -f lavfi -i testsrc2=size=128x96:rate=10:duration=0.3 -vf format=yuv444p $i53 -crf 30 -aom-params tune-content=screen av1-444-ecran.webm
v53 av1-sans-perte.webm yuv420p $i53 -crf 0
v53 av1-sans-perte-444-10b.mkv yuv444p10le $i53 -crf 0 -frames:v 1
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" $i53 -crf 4 av1-bruit.webm
$ff -f lavfi -i "nullsrc=s=48x32:r=10:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" -vf format=yuv422p12le $i53 -crf 0 -frames:v 1 av1-bruit-422-12b.mkv
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.3 $a53 -usage good -cpu-used 3 -g 1 -crf 40 -enable-restoration 1 av1-filtres.mkv
$ff -f lavfi -i "$o53" $a53 -usage good -cpu-used 4 -g 1 -crf 35 -enable-restoration 1 -aom-params sb-size=128 av1-sb128.webm
$ff -f lavfi -i testsrc2=size=320x144:rate=10:duration=0.2 $i53 -crf 35 -tiles 2x2 av1-tuiles.mp4
v53 av1-qm.ivf yuv420p $i53 -crf 30 -aom-params enable-qm=1:qm-min=2:qm-max=12
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=0.3 $a53 -usage good -cpu-used 4 -g 1 -crf 30 -aom-params deltaq-mode=1:delta-lf-mode=1:enable-chroma-deltaq=1 av1-deltas.mkv
$ff -f lavfi -i mandelbrot=size=176x144:rate=10 -t 0.3 -vf format=yuv420p $a53 -usage good -cpu-used 4 -g 1 -crf 30 -aq-mode 1 av1-segments.mkv
v53 av1-rav1e.mkv yuv420p -c:v librav1e -threads 1 -speed 6 -qp 90 -g 1
v53 av1-rav1e-10b.webm yuv420p10le -c:v librav1e -threads 1 -speed 4 -qp 120 -g 1
v53 av1-svt.mp4 yuv420p -c:v libsvtav1 -preset 8 -crf 35 -g 1 -svtav1-params lp=1:film-grain=8
# Copie intra (SVT-AV1, outils d'écran ; libaom ne s'en sert pas sur ces
# mires) : motifs répétés, nets ou bruités.
$ff -f lavfi -i "testsrc=size=40x24:rate=25:duration=1,tile=5x5,format=yuv420p" -frames:v 1 -c:v libsvtav1 -preset 4 -svtav1-params lp=1:scm=1 av1-copie.ivf 2>/dev/null
$ff -f lavfi -i "testsrc2=size=36x28:rate=16:duration=1,tile=4x4,noise=alls=8:allf=t,format=yuv420p" -frames:v 1 -c:v libsvtav1 -preset 4 -svtav1-params lp=1:scm=1 av1-copie-bruit.mkv 2>/dev/null
$ff -i av1-intra.webm -c copy av1.flv
$ff -f lavfi -i testsrc2=size=160x96:rate=10:duration=0.1 $i53 -crf 30 -still-picture 1 av1-fixe.ivf
d=$(mktemp -d)
# Grain de film : les seize jeux d'essai de libaom (8 bits, 4:2:0) mis bout
# à bout dans un IVF, puis quelques jeux dans les autres formats.
for k in $(seq 1 16); do
  $ff -f lavfi -i testsrc2=size=96x64:rate=10:duration=0.1 $a53 -usage good -cpu-used 6 -crf 30 -aom-params film-grain-test=$k -f ivf $d/g$k.ivf
done
python3 -I fabrication/av1_essais.py $(ls $d/g*.ivf | sort -V | paste -sd+) av1-grain.ivf $(seq 0 15 | sed 's/^/image=/')
g53() { # g53 sortie format jeu
  $ff -f lavfi -i testsrc2=size=96x64:rate=10:duration=0.2 -vf format=$2 $a53 -usage good -cpu-used 6 -g 1 -crf 30 -aom-params film-grain-test=$3 $1
}
g53 av1-grain-10b.ivf yuv420p10le 3
g53 av1-grain-444.webm yuv444p 10
g53 av1-grain-422-10b.mkv yuv422p10le 16
g53 av1-grain-444-12b.ivf yuv444p12le 5
g53 av1-grain-gris-10b.mkv gray10le 9
# Tailles impaires, l'une après l'autre.
for s in 65x33 8x8 2x2 130x66; do
  $ff -f lavfi -i testsrc2=size=$s:rate=10:duration=0.1 $a53 -usage good -cpu-used 5 -crf 28 -f ivf $d/t$s.ivf
done
python3 -I fabrication/av1_essais.py $d/t65x33.ivf+$d/t8x8.ivf+$d/t2x2.ivf+$d/t130x66.ivf av1-impair.ivf image=0 image=1 image=2 image=3
# En-têtes que libaom n'écrit pas (fabrication/av1_essais.py) : filtre de
# boucle, CDEF, écarts de quantification, matrices, taille rendue,
# identifiants d'image, modèle de décodeur, en-tête réduit, OBU sans taille,
# bourrage et métadonnées ; superres (dénominateurs 9 à 16, largeurs rendues
# paires et impaires) sur des images codées à la largeur réduite ; tuiles en
# plusieurs groupes, en-tête redondant, points de fonctionnement et image
# d'une autre couche à ignorer ; images intra-seules (que ffprobe ne dit pas
# clés : empreintes dans attendu-av1.txt).
$ff -f lavfi -i testsrc2=size=176x144:rate=10:duration=1.2 $i53 -crf 32 -enable-intrabc 0 -enable-cdef 1 -f ivf $d/base.ivf
$ff -f lavfi -i testsrc2=size=96x64:rate=10:duration=0.6 $i53 -crf 30 -enable-intrabc 0 -enable-restoration 0 -enable-cdef 1 -f ivf $d/bas.ivf
$ff -f lavfi -i testsrc2=size=320x144:rate=10:duration=0.4 $i53 -crf 35 -tiles 4x2 -f ivf $d/tuiles.ivf
python3 -I fabrication/av1_essais.py $d/base.ivf av1-essais.ivf - image=1,niveaux=10/20/5/7,netteté=3 image=2,deltas=-20,niveaux=30/30/10/10 \
  image=3,dq=10/-5/7/-3/9 image=4,qm=3/7/11 image=5,rendu=200x144 image=6,ids=1 image=7,modèle=1 image=8,réduit=1 image=9,sanstaille=1 \
  image=10,bourrage=1 image=11,cdef=6/15/3/7/2,niveaux=63/63/63/63,netteté=7
python3 -I fabrication/av1_essais.py $d/bas.ivf av1-superres.ivf image=0,superres=16 image=1,superres=9 image=2,superres=12,niveaux=20/10/4/4 \
  image=3,superres=13,cdef=5/7/2/3/1 image=4,superres=15,rendu=100x100 image=5,superres=11,dq=4/-4/4/-4/4
python3 -I fabrication/av1_essais.py $d/tuiles.ivf av1-groupes.ivf image=0,groupes=2 image=1,groupes=8,bourrage=1 image=2,groupes=3,sanstaille=1 \
  image=3,ops=0x103/0x101,couches=1/0,parasite=2/0/0
python3 -I fabrication/av1_essais.py $d/base.ivf av1-intra-seule.ivf - image=1,intra=1 image=2 image=3,intra=1,niveaux=40/40/40/40
# Ce que les mutations du décodeur ont montré non couvert (cinquante-
# troisième passe) : contextes des coefficients aux bornes de base_q_idx
# (20, 21, 60, 61, 120, 121 ; rav1e, dont -qp ne donne pas l'indice tel
# quel) ; base_q_idx nul avec écarts de quantification (image avec perte) ;
# copie intra dans la première rangée de superblocs (référence par défaut,
# image large) ; petits blocs (partitions de 8 au plus, 4:2:0, bords
# coupés) ; segments avec écarts de quantification et de filtre par bloc
# (résolutions 2 et 1) ; grain de film aux décalages de chrominance non
# neutres en 10 bits, de largeur impaire, et en RVB (bornage restreint) ;
# superres sur des largeurs réduites qui ne sont pas des multiples de 8 et
# à la largeur minimale de 16 ; matrices de Cr égales à celles de Cb sans
# écarts séparés, CDEF de chrominance plus fort que l'amortissement, modèle
# de décodeur avec un point de fonctionnement d'une autre couche spatiale,
# image d'une autre couche spatiale à ignorer ; déquantification extrême
# (écarts de ±63 sur du bruit).
for q in 25 26 72 73 129 130; do
  $ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.1 -c:v librav1e -threads 1 -speed 6 -qp $q -f ivf $d/q$q.ivf 2>/dev/null
done
python3 -I fabrication/av1_essais.py $d/q25.ivf+$d/q26.ivf+$d/q72.ivf+$d/q73.ivf+$d/q129.ivf+$d/q130.ivf av1-q.ivf \
  image=0 image=1 image=2 image=3 image=4 image=5
python3 -I fabrication/av1_essais.py $d/q25.ivf av1-q0.ivf image=0,q=0,dq=4/0/0/0/0 image=0,q=0,dq=0/-3/2/-3/2 image=0,q=13
$ff -f lavfi -i "testsrc=size=40x32:rate=25:duration=1,tile=16x2,format=yuv420p" -frames:v 1 -c:v libsvtav1 -preset 4 -svtav1-params lp=1:scm=1 av1-copie-large.ivf 2>/dev/null
$ff -f lavfi -i testsrc2=size=120x88:rate=10:duration=0.2 $i53 -crf 30 -aom-params max-partition-size=8 av1-petits.mkv
# Blocs coupés par le bas de l'image (hauteur 120 : 30 rangées de 4, un bloc
# 32 × 32 en déborde), palettes comprises (4:4:4, outils d'écran).
$ff -f lavfi -i testsrc2=size=160x120:rate=10:duration=0.2 $i53 -crf 28 av1-bords.mkv
$ff -f lavfi -i testsrc2=size=136x120:rate=10:duration=0.2 -vf format=yuv444p $i53 -crf 30 -aom-params tune-content=screen av1-444-ecran-bord.webm
$ff -f lavfi -i testsrc2=size=128x96:rate=10:duration=0.2 $a53 -usage good -cpu-used 4 -g 1 -crf 32 -aq-mode 1 \
  -aom-params deltaq-mode=3:delta-lf-mode=1 av1-segments-deltas.ivf
# Niveaux de filtre faibles : des blocs tombent à 0 par leur écart, le
# filtre prend alors le niveau du bloc voisin.
python3 -I fabrication/av1_essais.py av1-segments-deltas.ivf av1-segments-deltas-lf.ivf image=0,niveaux=1/2/1/1 image=1,niveaux=2/1/0/3
# Blocs 4 × 4 seulement (CDEF des unités 8 × 8 en partie sautées).
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.2 $i53 -crf 30 -enable-cdef 1 -aom-params max-partition-size=4 av1-4x4.mkv
$ff -f lavfi -i testsrc2=size=95x63:rate=10:duration=0.2 -vf format=yuv420p10le $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=1 av1-grain-impair-10b.ivf
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.2 -vf format=gbrp $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=1 av1-grain-rvb.mkv
# RVB borné à la plage restreinte (libaom ne le demande pas en RVB) ;
# chrominance tirée de la luminance, largeur impaire.
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.2 -vf format=gbrp $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=3 -f ivf $d/grvb.ivf
python3 -I fabrication/av1_essais.py $d/grvb.ivf av1-grain-rvb-restreint.ivf image=0,grain=restreint image=1,grain=restreint
$ff -f lavfi -i testsrc2=size=95x63:rate=10:duration=0.2 -vf format=yuv420p $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=15 -f ivf av1-grain-impair-cfl.ivf
# Grain des seules chrominances (4:4:4, 4:2:2 ; libaom n'en écrit pas).
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.1 -vf format=yuv444p $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=10 -f ivf $d/g444.ivf
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.1 -vf format=yuv422p10le $a53 -usage good -cpu-used 6 -g 1 -crf 30 \
  -aom-params film-grain-test=10 -f ivf $d/g422.ivf
python3 -I fabrication/av1_essais.py $d/g444.ivf av1-grain-chroma-444.ivf image=0,grain=chroma
python3 -I fabrication/av1_essais.py $d/g422.ivf av1-grain-chroma-422-10b.ivf image=0,grain=chroma
$ff -f lavfi -i testsrc2=size=16x32:rate=10:duration=0.1 $i53 -crf 30 -enable-intrabc 0 -enable-restoration 0 -enable-cdef 1 -f ivf $d/etroit.ivf
$ff -f lavfi -i testsrc2=size=92x64:rate=10:duration=0.3 $i53 -crf 30 -enable-intrabc 0 -enable-restoration 0 -enable-cdef 1 -f ivf $d/l92.ivf
python3 -I fabrication/av1_essais.py $d/etroit.ivf+$d/l92.ivf av1-superres-bords.ivf image=0,superres=16,largeur=24 \
  image=0,superres=12,largeur=20 image=0,superres=9 image=1,superres=16 image=2,superres=11 image=3,superres=13
python3 -I fabrication/av1_essais.py $d/base.ivf av1-essais-bis.ivf image=1,qm=3/7/7 image=2,cdef=3/15/3/15/3 \
  image=3,ops=0x101/0x201,modèle=1 image=4,ops=0x101/0x103,couches=0/0,parasite=0/1/0 image=5,qm=12/2/2,cdef=4/3/1/9/2
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" $i53 -crf 4 -f ivf $d/bruit.ivf
python3 -I fabrication/av1_essais.py $d/bruit.ivf av1-extremes.ivf image=0,dq=63/63/63/63/63 image=1,dq=-63/63/-63/63/-63,q=0 \
  image=0,q=20,dq=63/-63/63/-63/63
# 12 bits : les transformées débordent, et l'assembleur de libdav1d (celui
# de ffmpeg) diffère alors de son code C, que la crate suit : empreintes
# du code C (fabrication/dav1d_c.c, paquet libdav1d-dev), dans
# attendu-av1-c.txt.
$ff -f lavfi -i "nullsrc=s=64x48:r=10:d=0.1,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" -vf format=yuv444p12le \
  $i53 -crf 2 -f ivf $d/bruit12.ivf
python3 -I fabrication/av1_essais.py $d/bruit12.ivf av1-extremes-444-12b.ivf image=0,dq=63/63/63/63/63 image=0,dq=-63/-63/63/-63/63 \
  image=0,dq=0/0/63/0/0
cc -O2 -o $d/dav1d_c fabrication/dav1d_c.c -ldav1d
python3 -I fabrication/dav1d_attendu.py $d/dav1d_c av1-extremes-444-12b.ivf yuv444p12le > attendu-av1-c.txt
rm -r $d

# --- Cinquante-troisième passe, suite : VP6 (On2 ; vidéos Flash), décodé
# par ffmpeg. Aucun encodeur libre n'en écrit : fabrication/vp6_essais.py
# code des images clés (et des images non clés qui recopient la
# précédente) : images dessinées ou coefficients tirés au hasard ; codeur
# booléen ou codes de Huffman (plages de blocs vides, codes de 11 bits) ;
# sous-versions 0 à 8 (transformée réduite, qui ignore la position 10 du
# zigzag en version 6) ; en-têtes de filtre, coefficients dans une
# partition à part ou non ; mises à jour des modèles et de l'ordre des
# coefficients ; quantificateurs extrêmes ; VP6F et VP6A (opacité) en FLV,
# avec octet d'ajustement des dimensions ; VP6 codé de bas en haut (VP62,
# VP61) et VP6A en AVI aux dimensions de l'en-tête ; Matroska. Coefficients
# énormes (débordements sur 16 bits) : code C de ffmpeg, dans attendu-vp6.txt.
d=$(mktemp -d)
E="python3 -I fabrication/vp6_essais.py"
$E vp6f.flv - p p q=50 p p q=12,version=6 p
$E vp6-essais.flv q=0 q=63 version=0 version=6 version=7 filtre=0 filtre=0,separe=0 separe=1 filtre=2,mode=2,version=7 \
  filtre=4,mode=0,mise=3 filtre=6,mode=2 ordre=1,graine=3 modeles=1 modeles=1,ordre=1,q=45 contenu=plat contenu=moyen \
  contenu=moyen,q=63 contenu=moyen,q=0,version=6 contenu=moyen,modeles=1,separe=1 version=6,ordre=coin,contenu=coin \
  version=8,ordre=coin,contenu=coin version=6,contenu=coin
$E vp6-huffman.flv --taille 12x8 huffman=1 p huffman=1,q=63 huffman=1,contenu=plat huffman=1,contenu=vide huffman=1,contenu=moyen,q=60 \
  huffman=1,contenu=moyen,modeles=1,ordre=1 huffman=1,filtre=0 huffman=1,version=6,ordre=coin,contenu=coin \
  huffman=1,contenu=moyen,q=63,modeles=long huffman=1,contenu=plat,eobdc=1 huffman=1,version=6,contenu=coin huffman=1,contenu=vide,eobdc=1
$E vp6a.flv --code VP6A - p aq=60,ahuffman=1 q=20,huffman=1,acontenu=moyen,aq=40 acontenu=plat,ahuffman=1
$E vp6-ajuste.flv --taille 5x3 --ajustement 3B - p q=50
$E vp6.avi --code VP62 --dimensions 92x60 - p q=40 contenu=moyen,q=55 p
$E vp6a.avi --code VP6A --dimensions 94x62 - aq=10 p
$E $d/vp61.avi --code VP61 --taille 7x5 - q=45,huffman=1 p
$ff -i $d/vp61.avi -c copy vp6.mkv
$E vp6-debordements.flv contenu=hasard contenu=gros,q=0 contenu=gros,q=63 contenu=hasard,huffman=1 contenu=gros,huffman=1,q=63 \
  contenu=hasard,modeles=1,ordre=1 contenu=hasard,version=0
rm -r $d
# AVIF (cinquante-quatrième passe) : images fixes de libavif 1.0.4 (avifenc,
# libaom 3.8, rav1e, SVT-AV1) et de ffmpeg, d'une mire avec ou sans
# opacité. Formats 4:4:4, 4:2:2, 4:2:0 et monochrome de 8 à 12 bits, sans
# perte (matrice identité), opacité prémultipliée ou non, grilles (dont des
# sorties que les tuiles débordent, par fabrication/avif_grille.py),
# dimensions impaires, découpe, rotation, miroir, proportions des pixels,
# couleurs déclarées, grain de film, image en couches (refusée), suite
# d'images (avis, lue aussi comme une vidéo). fabrication/avif_essais.py
# recompose ce qu'avifenc n'écrit pas : données dans idat ou en morceaux,
# champs larges, position de base, type d'opacité de HEVC, ouverture propre
# non entière, propriétés sans effet, plus de 255 propriétés ; et deux fichiers que libavif refuse
# (morceau de longueur nulle, qu'il ne lit pas jusqu'au bout ; index de
# morceau ; opacité d'une autre profondeur, que la crate refuse aussi). Empreintes : plans que
# décode avifdec (fabrication/avif_attendu.py), dans attendu-avif.txt.
d=$(mktemp -d)
A="avifenc -s 8 -j 1 -q 60"
geq="format=rgba,geq=r='r(X,Y)':g='g(X,Y)':b='b(X,Y)'"
$ff -f lavfi -i testsrc2=size=96x64:duration=0.1 -frames:v 1 $d/mire.png
$ff -f lavfi -i "testsrc2=size=96x64:duration=0.1,$geq:a='if(lt(hypot(X-48,Y-32),24),255,X*2)'" -frames:v 1 $d/opacite.png
$ff -f lavfi -i "testsrc2=size=128x96:duration=0.1,scale=127:95,$geq:a='255-Y*2'" -frames:v 1 $d/impair.png
$ff -f lavfi -i "testsrc2=size=128x128:duration=0.1,$geq:a='if(gt(X,Y),255,128)'" -frames:v 1 $d/grand.png
$ff -f lavfi -i testsrc2=size=96x64:rate=4:duration=0.75 -pix_fmt yuv420p $d/suite.y4m
$A $d/mire.png avif-444.avif
$A -y 420 $d/mire.png avif-420.avif
$A -y 422 -d 10 $d/mire.png avif-422-10b.avif
$A -y 400 -d 12 $d/mire.png avif-gris-12b.avif
$A -y 420 $d/opacite.png avif-opacite.avif
$A $d/opacite.png avif-opacite-444.avif
$A -y 420 -d 10 --premultiply $d/opacite.png avif-opacite-prem-10b.avif
$A -q 50 -y 420 -g 2x2 $d/grand.png avif-grille.avif
$A -q 50 -y 444 -d 12 -g 2x1 $d/grand.png $d/grille-12b.avif
python3 -I fabrication/avif_grille.py avif-grille.avif avif-grille-coupee.avif 66x126
python3 -I fabrication/avif_grille.py $d/grille-12b.avif avif-grille-444-12b.avif 100x77
$A -y 420 $d/impair.png avif-impair.avif
$A -y 420 --irot 1 --imir 1 --crop 8,4,80,48 $d/mire.png avif-transformations.avif
$A --irot 3 --imir 0 $d/mire.png avif-rotation.avif
$A -y 420 --pasp 4,3 --irot 1 $d/mire.png avif-pasp.avif
avifenc -s 8 -j 1 -l $d/mire.png avif-sans-perte.avif
$A -c rav1e -y 420 $d/mire.png avif-rav1e.avif
$A -c svt -y 420 -d 10 $d/mire.png avif-svt-10b.avif
$A -y 420 --cicp 9/16/9 -r limited $d/mire.png avif-cicp.avif
$A -y 420 -a film-grain-test=1 $d/mire.png avif-grain.avif
$A --progressive $d/mire.png avif-couches.avif
$A $d/suite.y4m avif-suite.avif
$ff -f lavfi -i testsrc2=size=96x64:duration=0.1 -frames:v 1 -c:v libaom-av1 -cpu-used 6 -crf 30 -threads 1 avif-ffmpeg.avif
E="python3 -I fabrication/avif_essais.py"
$E avif-idat.avif idat avif-420.avif
$E avif-grand.avif grand avif-opacite.avif
$E avif-grille-grand.avif grand avif-grille.avif
$E avif-grille-idat.avif idat avif-grille.avif
$E avif-base.avif base avif-422-10b.avif
$E avif-aux-hevc.avif aux-hevc avif-opacite.avif
$E avif-clap-fraction.avif clap-fraction avif-420.avif
$E avif-neutres.avif neutres avif-422-10b.avif
$E avif-nombreuses.avif nombreuses avif-opacite.avif
$E avif-index.avif index avif-420.avif
$E avif-morceaux.avif morceaux avif-444.avif
$E avif-opacite-autre.avif opacite-autre avif-opacite.avif avif-opacite-prem-10b.avif
python3 -I fabrication/avif_attendu.py avif-444.avif avif-420.avif avif-422-10b.avif avif-gris-12b.avif avif-opacite.avif \
  avif-opacite-444.avif avif-opacite-prem-10b.avif avif-grille.avif avif-grille-coupee.avif avif-grille-444-12b.avif \
  avif-impair.avif avif-transformations.avif avif-rotation.avif avif-pasp.avif avif-sans-perte.avif avif-rav1e.avif \
  avif-svt-10b.avif avif-cicp.avif avif-grain.avif avif-suite.avif avif-ffmpeg.avif avif-idat.avif avif-grand.avif \
  avif-grille-grand.avif avif-grille-idat.avif avif-base.avif avif-aux-hevc.avif avif-neutres.avif \
  avif-nombreuses.avif > attendu-avif.txt
python3 -I fabrication/avif_attendu.py --no-strict avif-clap-fraction.avif >> attendu-avif.txt
rm -r $d
# Cinepak (cinquante-quatrième passe) : encodeur de ffmpeg (RVB, gris ; AVI,
# MOV, Matroska où ffmpeg l'écrit en V_QUICKTIME), et fabrication/cinepak_essais.py
# pour le reste : bandes multiples, relatives ou dont les dictionnaires
# viennent de la précédente, dictionnaires partiels, vecteurs de 4 valeurs,
# blocs V1 seuls, morceau inconnu, indices tirés au hasard, dimensions non
# multiples de 4, octets de Sega FILM (2 et 6), palette en AVI (« BottomUp »
# compris) et en QuickTime (table de la description, palette du Macintosh),
# profondeur 40 (gris sans palette), 33 bandes (ffmpeg n'en lit que 32),
# Matroska V_MS/VFW/FOURCC (8 bits : ffmpeg n'y prend pas de palette, image
# noire) et V_QUICKTIME (description avec ou sans sa taille). Le décodeur de ffmpeg garde image et
# dictionnaires d'une image à l'autre : ce qui en dépend (blocs inchangés du
# morceau 0x31, bandes qui ne couvrent pas l'image, données coupées) n'est
# qu'en première image, où tout part de zéro comme dans la crate. Vidéos à
# palette : images RVB de ffmpeg remises en plans (format rvb24 de
# attendu.py), sa conversion de pal8 en gbrp n'étant pas exacte.
d=$(mktemp -d)
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.3 -c:v cinepak -g 2 cinepak.avi
$ff -f lavfi -i testsrc2=size=80x48:rate=10:duration=0.3 -c:v cinepak -g 2 -pix_fmt gray cinepak-gris.avi
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.3 -c:v cinepak -g 2 cinepak.mov
$ff -i cinepak.avi -c copy cinepak.mkv
E="python3 -I fabrication/cinepak_essais.py"
$E cinepak-essais.avi - bandes=3 bandes=4,relatif=1 bandes=3,herite=1 couleur=0 blocs=32 selectif=1 \
  bandes=2,herite=1,selectif=1 inconnu=1 hasard=1 cle=0 couleur=0,bandes=2,herite=1
$E cinepak-saut.avi blocs=31,x1=6,x2=86,bandes=2 -
$E cinepak-coupe.avi coupe=40,bandes=3 -
$E cinepak-impair.avi --dimensions 94x62 - bandes=3,relatif=1
$E cinepak-sega2.avi sega=2 sega=2,bandes=2
$E cinepak-sega6.avi sega=6 sega=6
$E cinepak-palette.avi --bits 8 --palette 256 couleur=0 couleur=0,bandes=2,herite=1 - hasard=1
$E cinepak-palette-bas.avi --bits 8 --palette 256 --bas couleur=0
$E cinepak-palette.mov --qt 8,0 couleur=0 -
$E cinepak-mac.mov --qt 8,1 couleur=0 -
$E cinepak-gris.mov --qt 40,0 couleur=0
$E cinepak-bandes.avi --dimensions 16x132 bandes=33,blocs=32,couleur=0
$E cinepak-vfw.mkv --mkv vfw -
$E cinepak-vfw-8.mkv --mkv vfw --bits 8 couleur=0
$E cinepak-qt.mkv --mkv qt --qt 8,0 couleur=0
$E cinepak-qt-court.mkv --mkv qt-court --qt 8,1 couleur=0
rm -r $d

: > attendu.txt
for f in hevc8.mp4 hevc10.mp4 hevc422.mp4 hevchev1.mp4 hevcimpair.mp4 hevcrot.mov \
         h264-baseline.mp4 h264-main.mp4 h264.mp4 h264-cavlc.mp4 h264-cqm-jvt.mp4 h264-cqm.mp4 \
         h264-tranches.mp4 h264-bruit-cavlc.mp4 h264-bruit.mp4 h264-gris.mp4 h264-paff-impair.mp4 h264-gop-ouvert.mp4 \
         h264.mkv h264-direct.mkv hevc.mkv h264.avi h264-sans-index.avi h264-opendml.avi h264.ts h264.m2ts hevc.ts \
         h264-mbaff-mixte.mp4 h264-mbaff-cavlc.mp4 h264-mbaff-tranches.ts h264-pcm.mp4 h264-pcm-cavlc.mp4 h264-pcm-mbaff.mkv \
         jm-paff.mkv jm-paff-cavlc.mp4 jm-paff-8x8.ts jm-paff-ip.mkv jm-aff.ts jm-mbaff-cavlc.mp4 \
         mpeg2.ts mpeg2.mp4 mpeg2.avi mpeg2-422.mkv mpeg2-entrelace.ts mpeg2-options.ts mpeg2-bruit.ts mpeg1.ts mpeg1-bruit.ts \
         mpeg2-trames.ts mpeg2-trames-ip.ts \
         mpeg4.avi mpeg4.mp4 mpeg4.mkv mpeg4-entetes-retires.mkv mpeg4.ts mpeg4-matrice.avi mpeg4-entrelace.avi mpeg4-paquets.avi mpeg4-bruit.avi xvid.avi \
         mpeg2.vob mpeg1.mpg vcd.dat h264.vob hevc.vob h264-hikvision.mp4 mpeg4.mpg mpeg2-trames-ip.vob jm-paff-ip.vob \
         h264.264 hevc.265 mpeg2.m2v mpeg1.m1v mpeg4.m4v mpeg2-trames.m2v jm-paff.264 \
         h264.flv hevc.flv h264-frag.mp4 h264-frag-base.mp4 h264-hybride.mp4 h264.dav hevc-dahua.dav \
         h264.wmv mpeg2.mxf h264.mxf mpeg2-d10.mxf \
         sorenson.flv wmv2.wmv h263.3gp h263-gob.3gp h263-bruit.mkv h263p-filtre.avi h263p-tranches.mkv \
         h263p-aic-bruit.mov sorenson-bruit.flv msmpeg4v2.avi divx3.avi wmv1.wmv wmv2-filtre.wmv \
         msmpeg4v2-bruit.avi divx3-bruit.avi wmv1-bruit.avi wmv2-bruit.avi \
         h263p-aic.mov h263p-aic-pred.avi sorenson0-bruit.flv msmpeg4v2-pred.avi divx3-tranches.avi \
         wmv1-pred.wmv wmv2-pred.wmv \
         dv-pal.dv.gz dv-ntsc.dv.gz dv-opatom.mxf.gz dvcpro.mov.gz dv50.mov.gz dv50-ntsc.avi.gz dvhd-1080i50.mxf.gz \
         dvhd-720p60.mov.gz dv-248.avi.gz dv-bruit.mkv.gz dvhd-1080i60-champ.dv.gz \
         prores.mov prores-proxy-impair.mkv prores-4444-alpha16.mov prores-xq-alpha8.mov prores-entrelace.mov \
         prores-aw.mov prores-bruit.mov prores.mxf \
         vp8.webm vp8-mire.webm vp8-impair.mkv vp8.avi vp8-alpha.webm vp8-essais.ivf vp8-q0.ivf \
         h264-10b.mp4 h264-10b-cavlc.mp4 h264-422.mp4 h264-422-10b-cavlc.mp4 h264-444.mp4 h264-444-10b-cavlc.mp4 \
         h264-gris10.mp4 h264-422-10b-qmax.mp4 h264-444-10b-tranches.mp4 h264-10b-qp4.mp4 h264-sans-perte.mp4 \
         h264-sans-perte-422-10b-cavlc.mp4 h264-sans-perte-444-10b.mp4 h264-sans-perte-444-cavlc.mp4 h264-rvb.mkv \
         h264-rvb-sans-perte.mp4 h264-mbaff-422-10b.mp4 h264-mbaff-444-cavlc.mp4 h264-mbaff-gris10-cavlc.mp4 \
         h264-sans-perte-x264-150.mp4 h264-cavlc444-intra.mp4 h264-x264-150-444.mp4 h264-x264-150-444.264 \
         jm-420-9.mkv jm-420-12-cavlc.mkv jm-420-14-pcm.mkv jm-420-10-pcm-cavlc.mkv jm-422-9-cavlc.mkv \
         jm-422-14-pcm-cavlc.mkv jm-444-9.mkv jm-444-12-cavlc.mkv jm-444-14-pcm.mkv jm-422-12-cqm.mkv jm-444-10-cqm.mkv \
         jm-444-14-cqm-pps.mkv jm-422-10-paff.mkv jm-444-12-paff-cavlc.mkv jm-422-12-paff-pcm.mkv jm-422-12-mbaff.mkv \
         jm-422-10-mbaff-tranches.mkv jm-420-9-mbaff-pcm-cavlc.mkv jm-444-10-tranches-cavlc.mkv jm-444-10-sans-perte.mkv \
         jm-444-10-presque-sans-perte.mkv h264-mbaff-444-10b.mp4 h264-sans-perte-transpose.mp4 h264-422-10b-recadre.mp4 \
         h264-444-recadre.mp4 h264-10b-degrades.mp4 jm-444-10-8x8-pcm.mkv jm-444-10-cqm8-repli-cavlc.mkv \
         vp9.webm vp9-10b.mp4 vp9-12b.ivf vp9-422.webm vp9-422-12b.mkv vp9-440.webm vp9-444.webm vp9-444-10b.mp4 \
         vp9-rvb.webm vp9-rvb-12b.mkv vp9-sans-perte.webm vp9-sans-perte-444-12b.webm vp9.avi vp9.flv vp9-bruit.webm \
         vp9-bruit-12b.webm vp9-impair.webm vp9-440-10b-impair.mkv vp9-422-impair.ivf vp9-tuiles.webm vp9-segments-aq.webm \
         vp9-nettete.webm vp9-directions.webm vp9-vagues.webm vp9-resilient.ivf vp9-temps-reel.webm vp9-arf.webm vp9-arf.ivf vp9-essais.ivf vp9-segments.ivf \
         vp9-bords.ivf vp9-bords-422.ivf vp9-carte.ivf \
         theora.ogv theora-422.ogv theora-444.mkv theora-bruit.ogv theora-impair.ogv vp8.ogv theora-essais.ogv theora-tables.ogv \
         theora-profond.ogv theora-graine.ogv theora-region-422.ogv theora-region-444.ogv theora-region-33.ogv theora-region-64.ogv \
         theora-region-haut.ogv theora-long.ogv theora-quatre.ogv \
         wmv3-simple.wmv wmv3.avi wmv3-transformee-simple.mkv wmv3-recouvrement.wmv wmv3-plage.avi wmv3-quant.wmv \
         wmv3-non-uniforme.avi wmv3-echappements.mkv wmv3-impair.wmv wmv3-bruit.avi wmv3-seuils.avi \
         vc1.wmv vc1-recouvrement.mkv vc1-plans.mkv vc1-dquant.mp4 vc1-dquant2.ts vc1-options.ts vc1-qmode.avi vc1-tranches.mkv \
         vc1-entrelace.wmv vc1-trames.mkv vc1-trames-ip.mkv vc1-impair.mp4 vc1-bruit.mkv vc1-sans-codes.avi \
         rv20.rm rv10.rm rv20-impair.rm rv10-essais.rm rv10-v1.rm rv20-essais.rm rv20-v2.rm rv20-rpr.rm rv20-bruit.rm \
         rv40-essais.rm rv40-tailles.rm rv40-grand.rm rv30-essais.rm rv40.mkv rv40-gros-boutiste.mkv rv30.mkv \
         rv30-gros-boutiste.mkv rv10.mkv rv20.mkv \
         av1.mkv av1-intra.webm av1-directions.mkv av1-10b.mp4 av1-12b.mkv av1-422-10b.mkv av1-444-12b.ivf av1-gris.mkv \
         av1-gris-12b.webm av1-444-ecran.webm av1-sans-perte.webm av1-sans-perte-444-10b.mkv av1-bruit.webm \
         av1-bruit-422-12b.mkv av1-filtres.mkv av1-sb128.webm av1-tuiles.mp4 av1-qm.ivf av1-deltas.mkv av1-segments.mkv \
         av1-rav1e.mkv av1-rav1e-10b.webm av1-svt.mp4 av1.flv av1-fixe.ivf av1-grain.ivf av1-grain-10b.ivf av1-grain-444.webm \
         av1-grain-422-10b.mkv av1-grain-444-12b.ivf av1-grain-gris-10b.mkv av1-impair.ivf av1-essais.ivf av1-superres.ivf \
         av1-groupes.ivf av1-intra-seule.ivf av1-copie.ivf av1-copie-bruit.mkv \
         av1-q.ivf av1-q0.ivf av1-copie-large.ivf av1-petits.mkv av1-bords.mkv av1-444-ecran-bord.webm av1-segments-deltas.ivf av1-grain-impair-10b.ivf \
         av1-grain-rvb.mkv av1-grain-rvb-restreint.ivf av1-grain-impair-cfl.ivf av1-segments-deltas-lf.ivf av1-4x4.mkv av1-grain-chroma-444.ivf av1-grain-chroma-422-10b.ivf av1-superres-bords.ivf av1-essais-bis.ivf av1-extremes.ivf \
         vp6f.flv vp6-essais.flv vp6-huffman.flv vp6a.flv vp6-ajuste.flv vp6.avi vp6a.avi vp6.mkv avif-suite.avif \
         cinepak.avi cinepak-gris.avi cinepak.mov cinepak.mkv cinepak-essais.avi cinepak-saut.avi cinepak-coupe.avi \
         cinepak-impair.avi cinepak-sega2.avi cinepak-sega6.avi cinepak-palette.avi cinepak-palette-bas.avi \
         cinepak-palette.mov cinepak-mac.mov cinepak-gris.mov cinepak-bandes.avi cinepak-vfw.mkv cinepak-vfw-8.mkv \
         cinepak-qt.mkv cinepak-qt-court.mkv; do
  case $f in
    *.gz) fmt=auto ;;
    *) fmt=$(ffprobe -v error -select_streams v:0 -show_entries stream=pix_fmt -of default=nw=1:nk=1 $f | head -1) ;;
  esac
  # Monochrome : ffmpeg le présente en yuvj420p (chrominance à 128) ou
  # yuv420p10le ; seule la luminance compte (AV1 : gray, gray10le…, exacts).
  case $f in av1*|cinepak*) ;; *gris10*) fmt=gray10le ;; *gris*) fmt=gray ;; esac
  # Cinepak : RVB 24 bits, ou index de palette (pal8) mis en couleurs.
  case $f in cinepak-palette*|cinepak-mac*|cinepak-vfw-8*|cinepak-qt*) fmt=rvb24 ;; cinepak*) fmt=gbrp ;; esac
  case $f in
    *-ip.*) python3 -I fabrication/attendu.py $f $fmt trame >> attendu.txt ;;
    vc1-sans-codes.avi) python3 -I fabrication/attendu.py $f $fmt trame-p >> attendu.txt ;;
    xvid*) python3 -I fabrication/attendu.py $f $fmt -idct simple >> attendu.txt ;;
    *) python3 -I fabrication/attendu.py $f $fmt >> attendu.txt ;;
  esac
done
# Images que attendu.txt ne donne pas (cinquante et unième passe) : images
# BI de VC-1 (intra, de type B pour le décodeur), et images Theora dont les
# coefficients débordent, où la crate suit le code C de ffmpeg
# (`-cpuflags 0`) et non sa transformée en assembleur x86.
: > attendu-theora-vc1.txt
python3 -I fabrication/attendu.py wmv3-bi.avi yuv420p tout >> attendu-theora-vc1.txt
python3 -I fabrication/attendu.py vc1-bi.mkv yuv420p tout >> attendu-theora-vc1.txt
python3 -I fabrication/attendu.py theora-debordements.ogv yuv420p -cpuflags 0 >> attendu-theora-vc1.txt
python3 -I fabrication/attendu.py theora-echelles.ogv yuv420p -cpuflags 0 >> attendu-theora-vc1.txt
# RealVideo 8, 9 et 10 dont la déquantification déborde (cinquante-deuxième
# passe) : code C de ffmpeg, dont la transformée en assembleur x86 diffère.
: > attendu-rv.txt
for f in rv40-debordements.rm rv30-debordements.rm; do
  python3 -I fabrication/attendu.py $f yuv420p -cpuflags 0 >> attendu-rv.txt
done
# AV1 : images intra-seules (cinquante-troisième passe), que ffprobe ne dit
# pas clés ; un paquet IVF, une image.
python3 -I fabrication/vp9_attendu.py av1-intra-seule.ivf yuv420p intra -- 1 3 > attendu-av1.txt
# VP6 aux coefficients énormes : code C de ffmpeg (`-cpuflags 0`), dont la
# transformée en assembleur x86 diffère quand ils débordent.
python3 -I fabrication/attendu.py vp6-debordements.flv yuv420p -cpuflags 0 > attendu-vp6.txt
# Octets des images clés des codecs non décodés (Screen Video en FLV, FFV1
# en AVI ; AV1 jusqu'à la cinquante-deuxième passe, Cinepak jusqu'à la
# cinquante-troisième).
$ff -f lavfi -i testsrc2=size=64x48:rate=10:duration=0.3 -c:v flashsv -g 2 ecran.flv
$ff -f lavfi -i testsrc2=size=32x24:rate=10:duration=0.2 -c:v ffv1 -g 1 ffv1.avi
: > octets.txt
for f in ecran.flv ffv1.avi; do
  python3 -I fabrication/octets.py $f >> octets.txt
done

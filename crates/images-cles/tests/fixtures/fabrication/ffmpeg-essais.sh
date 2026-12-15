#!/bin/sh
# Vidéos H.263+, Sorenson Spark et MPEG-4 de Microsoft avec ce que
# l'encodeur de ffmpeg n'écrit jamais : prédiction AC des blocs intra (H.263+
# AIC, MPEG-4 de Microsoft v2, v3, WMV1, WMV2), plusieurs tranches (MPEG-4 de
# Microsoft), tables RL choisies par macrobloc (WMV1, WMV2), Sorenson Spark
# « format 0 », quantification adaptative sous l'annexe T, et DVCPRO HD en
# mode trame jusqu'à la dernière rangée de macroblocs. ffmpeg 6.1.1
# est reconstruit depuis ses sources (https://ffmpeg.org/releases/), ses
# encodeurs modifiés par fabrication/ffmpeg_essais.py ; ces vidéos sont
# relues par le ffmpeg ordinaire (attendu.py), qui seul fait foi.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 sh fabrication/ffmpeg-essais.sh   (depuis tests/fixtures)
set -eu
: "${FFMPEG_SRC:?sources de ffmpeg 6.1.1}"
b=$(mktemp -d)
cp -r "$FFMPEG_SRC"/. "$b"
python3 -I fabrication/ffmpeg_essais.py "$b"
(cd "$b" && ./configure --disable-everything --disable-doc --disable-network --disable-autodetect \
   --disable-ffplay --disable-ffprobe \
   --enable-encoder=msmpeg4v2,msmpeg4v3,wmv1,wmv2,h263,h263p,flv,dvvideo \
   --enable-decoder=msmpeg4v2,msmpeg4v3,wmv1,wmv2,h263,h263p,flv,dvvideo,wrapped_avframe \
   --enable-muxer=avi,flv,mov,dv --enable-demuxer=avi --enable-indev=lavfi \
   --enable-filter=testsrc2,scale,format,null,geq,nullsrc --enable-protocol=file,pipe \
   && make -j"$(nproc)" ffmpeg) > "$b/construction.log" 2>&1 || { tail -20 "$b/construction.log"; exit 1; }
# Un seul fil (option de sortie, après l'entrée) : les choix des essais sont
# des variables statiques des encodeurs.
e="$b/ffmpeg -y -v error"
ff="ffmpeg -y -v error"
mire="-f lavfi -i testsrc2=size=160x120:rate=15:duration=1"
bruit="-f lavfi -i nullsrc=s=96x64:r=15:d=2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'"
aq="-b:v 40k -qmin 2 -qmax 20 -lumi_mask 1 -dark_mask 1 -scplx_mask 0.6"
# H.263+ AIC : prédiction AC quand elle gagne, avec filtre de boucle,
# tranches et quantification adaptative (DQUANT de l'annexe T) ; prédiction
# AC partout, sens alterné d'un macrobloc à l'autre.
ESSAI_PRED_AC=1 $e $mire -threads 1 -c:v h263p -g 5 $aq -flags +aic+loop -structured_slices 1 -ps 250 -umv 1 -aiv 1 -obmc 1 h263p-aic.mov
ESSAI_PRED_AC=2 $e $mire -threads 1 -c:v h263p -g 5 -q:v 5 -flags +aic h263p-aic-pred.avi
# Sorenson Spark format 0, sur du bruit.
ESSAI_FLV0=1 $e $bruit -threads 1 -frames:v 2 -c:v flv -g 1 -q:v 2 sorenson0-bruit.flv
# Mêmes réglages que msmpeg4v2.avi, divx3.avi, wmv1.wmv et wmv2-filtre.wmv
# (videos.sh) : la prédiction AC, les tranches et les tables RL ne changent
# que l'écriture des images clés, pas leurs pixels.
# MPEG-4 de Microsoft : tranches (ESSAI_TRANCHES=3 : 8 rangées / 3 = 2 rangées
# par tranche, soit quatre tranches) et prédiction AC, partout (v2) ou quand
# elle gagne (v3).
ESSAI_TRANCHES=3 ESSAI_PRED_AC=2 $e $mire -threads 1 -c:v msmpeg4v2 -g 5 -q:v 5 msmpeg4v2-pred.avi
ESSAI_TRANCHES=3 ESSAI_PRED_AC=1 $e $mire -threads 1 -c:v msmpeg4 -g 5 -q:v 9 -vtag DIV3 divx3-tranches.avi
# WMV1, WMV2 : tables RL par macrobloc, prédiction AC, tranches (WMV2 : filtre
# de boucle) ; mis en ASF par le ffmpeg ordinaire.
ESSAI_TRANCHES=3 ESSAI_PRED_AC=1 ESSAI_RL_MB=1 $e $mire -threads 1 -c:v wmv1 -g 5 -q:v 12 "$b/wmv1.avi"
$ff -i "$b/wmv1.avi" -c copy wmv1-pred.wmv
ESSAI_TRANCHES=3 ESSAI_PRED_AC=2 ESSAI_RL_MB=1 $e $mire -threads 1 -c:v wmv2 -g 5 -q:v 9 -flags +loop "$b/wmv2.avi"
$ff -i "$b/wmv2.avi" -c copy wmv2-pred.wmv
# DVCPRO HD 1080i60 : macroblocs en mode trame un sur deux (dernière rangée
# comprise, qu'un macrobloc de 1080 lignes n'occupe qu'à moitié), sur une
# mire aux lignes paires et impaires écartées ; compressé par gzip.
ESSAI_DV_CHAMP=1 $e -f lavfi -i "testsrc2=size=1280x1080:rate=30000/1001:duration=0.03,geq=lum='p(X,Y)+if(mod(Y,2),50,-50)':cb='p(X,Y)':cr='p(X,Y)'" -threads 1 -c:v dvvideo -pix_fmt yuv422p -flags +ildct dvhd-1080i60-champ.dv
gzip -9nf dvhd-1080i60-champ.dv
rm -rf "$b"

#!/bin/sh
# H.264 4:4:4 CABAC à transformée 8×8 codé par x264 0.150 (avant sa
# correction « Fix CABAC+8x8dct in 4:4:4 », version 151) : ffmpeg reconnaît
# la version dans la SEI de la première image et choisit pour les blocs 8×8
# les contextes que x264 utilisait ; les images suivantes n'ont pas la SEI.
# x264 0.150 se construit depuis ses sources (miroir
# https://github.com/mirror/x264, parent du commit d46a5a46 :
# ./configure --disable-asm --chroma-format=all && make x264).
#
#   X264=…/x264 sh fabrication/x264-150.sh     (depuis tests/fixtures)
set -eu
: "${X264:?chemin de x264 0.150}"
"$X264" --version | grep -q "^x264 0.150" || { echo "x264 0.150 attendu"; exit 1; }
ffmpeg -v error -f lavfi -i testsrc2=size=96x64:rate=15:duration=0.2 \
  -f lavfi -i "nullsrc=s=48x32:r=15:d=0.2,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" \
  -filter_complex "[0]format=yuv444p[a];[1]format=yuv444p[b];[a][b]overlay=x=40:y=24,format=yuv444p" -f yuv4mpegpipe - |
  "$X264" --demuxer y4m --output-csp i444 --keyint 1 --bframes 0 --quiet -o h264-x264-150-444.264 -
ffmpeg -y -v error -r 15 -i h264-x264-150-444.264 -c copy h264-x264-150-444.mp4

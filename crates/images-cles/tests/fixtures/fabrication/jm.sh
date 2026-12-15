#!/bin/sh
# Vidéos H.264 en trames séparées (PAFF) et MBAFF codées par le logiciel de
# référence JM 19.0 : x264 ne code pas de trames séparées ; et celles que
# x264 ne code pas non plus (9, 12, 14 bits ; I_PCM ; matrices 4:4:4…). JM n'est pas
# fourni ; il se construit depuis ses sources (par exemple le miroir
# https://github.com/slavanap/jm, `make -C lencod` avec CFLAGS=-fcommon).
#
#   JM=…/bin/lencod.exe sh fabrication/jm.sh     (depuis tests/fixtures)
set -eu
: "${JM:?chemin de lencod.exe (JM 19.0)}"
JM=$(readlink -f "$JM")
dir=$(mktemp -d)
ffmpeg -y -v error -f lavfi -i testsrc2=size=192x128:rate=50:duration=0.48 -vf tinterlace=4 -pix_fmt yuv420p -f rawvideo "$dir/src.yuv"
cfg=$(dirname "$JM")/encoder_main.cfg
enc() {
  nom=$1; shift
  # JM écrit ses journaux (log.dat, stats.dat…) dans le dossier courant.
  (cd "$dir" && "$JM" -d "$cfg" -p InputFile="$dir/src.yuv" -p FramesToBeEncoded=12 -p SourceWidth=192 -p SourceHeight=128 \
    -p FrameRate=25 -p OutputFile="$dir/$nom.264" -p ReconFile=/dev/null -p NumberBFrames=0 -p IntraPeriod=4 \
    -p IDRPeriod=8 -p QPISlice=26 -p QPPSlice=28 -p NumberReferenceFrames=2 -p SearchRange=8 -p ReferenceReorder=0 \
    -p PocMemoryManagement=0 -p Verbose=0 "$@" > "$dir/$nom.log")
}
enc paff -p PicInterlace=1 -p IntraBottom=1 -p SymbolMode=1
enc paff-cavlc -p PicInterlace=1 -p IntraBottom=1 -p SymbolMode=0
enc paff-8x8 -p PicInterlace=1 -p IntraBottom=1 -p SymbolMode=1 -p ProfileIDC=100 -p Transform8x8Mode=1
enc paff-ip -p PicInterlace=1 -p IntraBottom=0 -p SymbolMode=1
enc aff -p PicInterlace=2 -p MbInterlace=2 -p IntraBottom=1 -p SymbolMode=1
enc mbaff-cavlc -p MbInterlace=2 -p SymbolMode=0
mux() { ffmpeg -y -v error -fflags +genpts -r 25 -i "$dir/$1.264" -c copy "$2"; }
mux paff jm-paff.mkv
mux paff-cavlc jm-paff-cavlc.mp4
mux paff-8x8 jm-paff-8x8.ts
mux paff-ip jm-paff-ip.mkv
mux aff jm-aff.ts
mux mbaff-cavlc jm-mbaff-cavlc.mp4
# Flux brut, et flux de programme (paire I/P).
cp "$dir/paff.264" jm-paff.264
ffmpeg -y -v error -fflags +genpts -r 25 -i "$dir/paff-ip.264" -c copy -f dvd jm-paff-ip.vob

# Quarante-quatrième passe : 9 à 14 bits, 4:2:2, 4:4:4, monochrome, I_PCM,
# sans perte, matrices de quantification 4:4:4, trames. Deux images intra
# (IDR) de 96×64, mire et bruit mêlés ; QP bas pour que JM choisisse I_PCM.
# JM 19.0 s'arrête (erreur de segmentation) en MBAFF 4:4:4 et sans perte
# hors 4:4:4 : x264 les couvre.
src() { # src nom format_ffmpeg
  ffmpeg -y -v error -f lavfi -i testsrc2=size=96x64:rate=25:duration=0.08 \
    -f lavfi -i "nullsrc=s=48x32:r=25:d=0.08,geq=lum='random(1)*255':cb='random(2)*255':cr='random(3)*255'" \
    -filter_complex "[0]format=yuv444p[a];[1]format=yuv444p[b];[a][b]overlay=x=40:y=24,format=$2" -f rawvideo "$dir/$1.yuv"
}
for s in 420p9 420p10 420p12 420p14 422p9 422p10 422p12 422p14 444p9 444p10 444p12 444p14; do src s$s yuv${s}le; done
src s444p yuv444p
src gris12 gray12le
# 11 et 13 bits (sans format de ffmpeg) : 12 et 14 bits décalés d'un bit.
python3 -I - "$dir" <<'PY'
import sys
d = sys.argv[1]
for a, b in (("s420p12", "s420p11"), ("s422p12", "s422p11"), ("s444p14", "s444p13")):
    x = open(f"{d}/{a}.yuv", "rb").read()
    v = [int.from_bytes(x[i:i + 2], "little") >> 1 for i in range(0, len(x), 2)]
    open(f"{d}/{b}.yuv", "wb").write(b"".join(n.to_bytes(2, "little") for n in v))
PY
cp fabrication/jm-matrices.cfg "$dir/"
cfg44=$(dirname "$JM")/encoder.cfg
enc44() { # enc44 nom source chroma_format_idc profondeur profil [paramètres JM…]
  nom=$1; s=$2; yf=$3; bd=$4; pr=$5; shift 5
  (cd "$dir" && "$JM" -d "$cfg44" -p InputFile="$dir/$s.yuv" -p FramesToBeEncoded=2 -p SourceWidth=96 -p SourceHeight=64 \
    -p FrameRate=25 -p OutputFile="$dir/$nom.264" -p ReconFile=/dev/null -p NumberBFrames=0 -p IntraPeriod=1 -p IDRPeriod=1 \
    -p YUVFormat=$yf -p SourceBitDepthLuma=$bd -p SourceBitDepthChroma=$bd -p OutputBitDepthLuma=$bd -p OutputBitDepthChroma=$bd \
    -p ProfileIDC=$pr -p LevelIDC=40 -p NumberReferenceFrames=1 -p SearchRange=4 -p ReferenceReorder=0 -p PocMemoryManagement=0 \
    -p Verbose=0 -p QPISlice=20 -p QPPSlice=24 "$@" > "$dir/$nom.log")
}
enc44 420-9 s420p9 1 9 244 -p SymbolMode=1 -p Transform8x8Mode=1
enc44 420-12-cavlc s420p12 1 12 244 -p SymbolMode=0 -p Transform8x8Mode=1
enc44 420-14-pcm s420p14 1 14 244 -p SymbolMode=1 -p Transform8x8Mode=2 -p QPISlice=0
enc44 420-10-pcm-cavlc s420p10 1 10 110 -p SymbolMode=0 -p QPISlice=-12
enc44 422-9-cavlc s422p9 2 9 244 -p SymbolMode=0
enc44 422-14-pcm-cavlc s422p14 2 14 244 -p SymbolMode=0 -p Transform8x8Mode=1 -p QPISlice=-10
enc44 444-9 s444p9 3 9 244 -p SymbolMode=1 -p Transform8x8Mode=1
enc44 444-12-cavlc s444p12 3 12 244 -p SymbolMode=0 -p Transform8x8Mode=1
enc44 444-14-pcm s444p14 3 14 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p QPISlice=-20
enc44 422-12-cqm s422p12 2 12 244 -p SymbolMode=0 -p Transform8x8Mode=1 -p ScalingMatrixPresentFlag=1 -p QmatrixFile=jm-matrices.cfg -p CbQPOffset=-5 -p CrQPOffset=7
enc44 444-10-cqm s444p10 3 10 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p ScalingMatrixPresentFlag=3 -p QmatrixFile=jm-matrices.cfg
enc44 444-14-cqm-pps s444p14 3 14 244 -p SymbolMode=0 -p Transform8x8Mode=1 -p ScalingMatrixPresentFlag=2 -p QmatrixFile=jm-matrices.cfg -p CbQPOffset=4 -p CrQPOffset=-3
enc44 422-10-paff s422p10 2 10 122 -p SymbolMode=1 -p PicInterlace=1 -p IntraBottom=1 -p Transform8x8Mode=1
enc44 444-12-paff-cavlc s444p12 3 12 244 -p SymbolMode=0 -p PicInterlace=1 -p IntraBottom=1 -p Transform8x8Mode=1
enc44 422-12-paff-pcm s422p12 2 12 244 -p SymbolMode=1 -p PicInterlace=1 -p IntraBottom=1 -p QPISlice=-24 -p DFParametersFlag=1 -p DFAlphaRefISlice=6 -p DFBetaRefISlice=6 -p Transform8x8Mode=1
enc44 422-12-mbaff s422p12 2 12 244 -p SymbolMode=1 -p MbInterlace=2 -p Transform8x8Mode=1
enc44 422-10-mbaff-tranches s422p10 2 10 122 -p SymbolMode=1 -p MbInterlace=2 -p SliceMode=1 -p SliceArgument=6 -p DFParametersFlag=1 -p DFDisableRefISlice=2 -p DFAlphaRefISlice=3 -p DFBetaRefISlice=-2 -p QPISlice=-10 -p Transform8x8Mode=1
enc44 420-9-mbaff-pcm-cavlc s420p9 1 9 244 -p SymbolMode=0 -p MbInterlace=2 -p QPISlice=-6 -p DFParametersFlag=1 -p DFAlphaRefISlice=6 -p DFBetaRefISlice=6
enc44 444-10-tranches-cavlc s444p10 3 10 244 -p SymbolMode=0 -p SliceMode=1 -p SliceArgument=5 -p DFParametersFlag=1 -p DFDisableRefISlice=2 -p DFAlphaRefISlice=6 -p DFBetaRefISlice=6 -p QPISlice=-12 -p Transform8x8Mode=1 -p CbQPOffset=6 -p CrQPOffset=-6
enc44 444-10-sans-perte s444p10 3 10 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p LosslessCoding=1 -p QPISlice=-12
enc44 444-10-presque-sans-perte s444p10 3 10 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p LosslessCoding=1 -p QPISlice=-11 -p CbQPOffset=-1 -p CrQPOffset=-1
# 4:4:4 en transformée 8×8 seule : blocs 8×8 voisins d'I_PCM, matrices 8×8
# de Cb et Cr (transmises, puis déduites des précédentes).
enc44 444-10-8x8-pcm s444p10 3 10 244 -p SymbolMode=1 -p Transform8x8Mode=2 -p QPISlice=-6
enc44 444-10-cqm8-repli-cavlc s444p10 3 10 244 -p SymbolMode=0 -p Transform8x8Mode=2 -p ScalingMatrixPresentFlag=1 -p QmatrixFile=jm-matrices.cfg \
  -p ScalingListPresentFlag8=0 -p ScalingListPresentFlag9=0 -p ScalingListPresentFlag10=0 -p ScalingListPresentFlag11=0
# Sans perte, décalages de chrominance : ffmpeg met Cb à l'échelle de
# QP'C = 3 sans transformée ; ses échantillons sortent des 10 bits, et ses
# prédictions en assembleur x86 les traitent autrement que son code C.
enc44 444-10-sans-perte-decal s444p10 3 10 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p LosslessCoding=1 -p QPISlice=-12 -p CbQPOffset=3 -p CrQPOffset=-2
# Hors de ffmpeg : 11 et 13 bits, monochrome à chrominance de 8 bits.
enc44 420-11 s420p11 1 11 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p QPISlice=-6
enc44 444-13 s444p13 3 13 244 -p SymbolMode=0 -p Transform8x8Mode=1 -p QPISlice=-20
enc44 422-11-paff s422p11 2 11 244 -p SymbolMode=1 -p Transform8x8Mode=2 -p PicInterlace=1 -p IntraBottom=1
enc44 400-12 gris12 0 12 244 -p SymbolMode=1 -p Transform8x8Mode=1 -p SourceBitDepthChroma=8 -p OutputBitDepthChroma=8
for n in 420-9 420-12-cavlc 420-14-pcm 420-10-pcm-cavlc 422-9-cavlc 422-14-pcm-cavlc 444-9 444-12-cavlc 444-14-pcm \
         422-12-cqm 444-10-cqm 444-14-cqm-pps 422-10-paff 444-12-paff-cavlc 422-12-paff-pcm 422-12-mbaff \
         422-10-mbaff-tranches 420-9-mbaff-pcm-cavlc 444-10-tranches-cavlc 444-10-sans-perte 444-10-presque-sans-perte \
         444-10-sans-perte-decal 444-10-8x8-pcm 444-10-cqm8-repli-cavlc; do
  mux $n jm-$n.mkv
done
for n in 420-11 444-13 422-11-paff 400-12; do cp "$dir/$n.264" jm-$n.264; done
rm -rf "$dir"

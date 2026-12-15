import os
ICI = os.path.dirname(os.path.abspath(__file__))
LIBX264 = os.environ.get("LIBX264", "/usr/lib/x86_64-linux-gnu/libx264.so.164")
LIBAVCODEC = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102")
import sys
libs = {"x264": LIBX264, "avcodec": LIBAVCODEC}
data = {k: open(v, "rb").read() for k, v in libs.items()}
def s8(v): return bytes((x & 0xFF) for x in v)
motifs = {
  "cabac_init_I (int8 m,n)": s8([20,-15,2,54,3,74,20,-15,2,54,3,74,-28,127,-23,104,-6,53,-1,54,7,51]),
  "rangeTabLPS [64][4]": bytes([128,176,208,240,128,167,197,227,128,158,187,216]),
  "coeff_token_len[0]": bytes([1,0,0,0,6,2,0,0,8,6,3,0,9,8,7,5]),
  "chroma_dc_coeff_token_len": bytes([2,0,0,0,6,1,0,0,6,6,3,0,6,7,7,6,6,8,8,7]),
  "total_zeros_len[0]": bytes([1,3,3,4,4,5,5,6,6,7,7,8,8,9,9,9]),
  "run_len[6]": bytes([3,3,3,3,3,3,3,4,5,6,7,8,9,10,11]),
  "alpha": bytes([4,4,5,6,7,8,9,10,12,13,15,17,20,22,25,28,32,36,40,45,50,56,63,71,80,90,101,113,127,144,162,182,203,226,255,255]),
  "beta": bytes([2,2,2,3,3,3,3,4,4,4,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15,16,16,17,17,18,18]),
  "default_4x4_intra": bytes([6,13,13,20,20,20,28,28,28,28,32,32,32,37,37,42]),
  "default_8x8_intra": bytes([6,10,10,13,11,13,16,16,16,16,18,18,18,18,18,23]),
  "dequant4 init": bytes([10,13,16,11,14,18,13,16,20,14,18,23,16,20,25,18,23,29]),
  "dequant8 init": bytes([20,18,32,19,25,24,22,19,35,21,28,26]),
  "sig 8x8 frame": bytes([0,1,2,3,4,5,5,4,4,3,3,4,4,4,5,5,4,4,4,4,3,3,6,7,7,7,8,9,10,9,8,7]),
  "last 8x8": bytes([0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3,3,3,3,3,3,3,4,4,4,4,4,4,4,4,5,5,5,5,6,6,6,6,7,7,7,7,8,8,8]),
  "transIdxLPS": bytes([0,0,1,2,2,4,4,5,6,7,8,9,9,11,11,12,13,13,15,15,16,16,18,18,19,19,21,21,22,22,23,24]),
  "chroma qp 30..51": bytes([29,30,31,32,32,33,34,34,35,35,36,36,37,37,37,38,38,38,39,39,39,39]),
}
for nom, m in motifs.items():
    res = []
    for lib, d in data.items():
        pos, n = [], d.find(m)
        while n >= 0 and len(pos) < 4:
            pos.append(hex(n)); n = d.find(m, n + 1)
        res.append(f"{lib}:{','.join(pos) or '-'}")
    print(f"{nom:28s} {'  '.join(res)}")

import os
ICI = os.path.dirname(os.path.abspath(__file__))
LIBX264 = os.environ.get("LIBX264", "/usr/lib/x86_64-linux-gnu/libx264.so.164")
LIBAVCODEC = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102")
import json
X = open(LIBX264,"rb").read()
A = open(LIBAVCODEC,"rb").read()
def s8(b): return [x-256 if x>127 else x for x in b]
def find_all(d, m):
    r=[]; n=d.find(m)
    while n>=0: r.append(n); n=d.find(m,n+1)
    return r
def b(v): return bytes(x & 0xFF for x in v)
out = {}
# CABAC init : table I = celle dont les contextes 11..59 sont nuls
debut = b([20,-15,2,54,3,74,20,-15,2,54,3,74,-28,127,-23,104,-6,53,-1,54,7,51])
for nom, d in (("x264", X), ("avcodec", A)):
    for p in find_all(d, debut):
        t = s8(d[p:p+2048])
        if all(v == 0 for v in t[22:120]):
            out["cabac_I_"+nom] = [[t[2*i], t[2*i+1]] for i in range(1024)]
            print(nom, "table I à", hex(p))
print("CABAC I identique x264/avcodec :", out.get("cabac_I_x264") == out.get("cabac_I_avcodec"))
# Entrées utiles, contrôle de quelques valeurs connues
I = out["cabac_I_avcodec"]
print("ctx 60..69", I[60:70]); print("ctx 73..76", I[73:77]); print("ctx 276", I[276]); print("ctx 399..401", I[399:402]); print("ctx 402..405", I[402:406])
# rangeTabLPS : dans ff_h264_cabac_tables, chaque valeur doublée (MPS 0/1), 4 quarts de 128
p = A.find(bytes([128,128,128,128,128,128,123,123,116,116,111,111]))
print("lps_range avcodec à", hex(p))
lps = [[A[p + q*128 + 2*s] for q in range(4)] for s in range(64)]
assert all(A[p + q*128 + 2*s] == A[p + q*128 + 2*s + 1] for q in range(4) for s in range(64))
out["range_lps"] = lps
print("rangeTabLPS[0..3]", lps[:4], "[62..63]", lps[62:])
# mlps_state : juste après lps_range (128 + 128 entrées)
m = list(A[p+512:p+512+256])
print("mlps_state début", m[:16], "…", m[128:144])
out["mlps"] = m
# CAVLC
def lire(p, n): return list(A[p:p+n])
ct = A.find(bytes([1,0,0,0,6,2,0,0,8,6,3,0,9,8,7,5]))
out["coeff_token_len"] = [lire(ct + 68*k, 68) for k in range(4)]
cb = A.find(bytes([1,0,0,0,5,1,0,0,7,4,1,0,7,6,5,3,7,6,5,3,7,6,5,4]))
out["coeff_token_bits"] = [lire(cb + 68*k, 68) for k in range(4)]
print("coeff_token len à", hex(ct), "bits à", hex(cb))
cd = A.find(bytes([2,0,0,0,6,1,0,0,6,6,3,0,6,7,7,6,6,8,8,7])); out["cdc_len"] = lire(cd, 20)
cdb = A.find(bytes([1,0,0,0,7,1,0,0,4,6,1,0,3,3,2,5,2,3,2,0])); out["cdc_bits"] = lire(cdb, 20)
print("chroma dc token len", hex(cd), "bits", hex(cdb))
tz = A.find(bytes([1,3,3,4,4,5,5,6,6,7,7,8,8,9,9,9])); out["tz_len"] = [lire(tz+16*k,16) for k in range(16)]
tzb = A.find(bytes([1,3,2,3,2,3,2,3,2,3,2,3,2,3,2,1])); out["tz_bits"] = [lire(tzb+16*k,16) for k in range(16)]
print("total_zeros len", hex(tz), "bits", hex(tzb))
rl = A.find(bytes([1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,2,2])); out["run_len"] = [lire(rl+16*k,16) for k in range(7)]
rb = A.find(bytes([1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,0])); out["run_bits"] = [lire(rb+16*k,16) for k in range(7)]
print("run len", hex(rl), "bits", hex(rb), out["run_len"][6], out["run_bits"][6])
czl = A.find(bytes([1,2,3,3,1,2,2,0,1,1,0,0])); out["cdc_tz_len"] = [lire(czl+4*k,4) for k in range(3)]
czb = A.find(bytes([1,1,1,0,1,1,0,0,1,0,0,0])); out["cdc_tz_bits"] = [lire(czb+4*k,4) for k in range(3)]
print("chroma dc total zeros", hex(czl), hex(czb), out["cdc_tz_len"], out["cdc_tz_bits"])
# DC de chrominance 4:2:2 (nC = −2 ; tableaux 9-5 et 9-9 b) : 9 × 4 codes, 7 lignes de 8.
c4l = A.find(bytes([1,0,0,0,7,2,0,0,7,7,3,0,9,7,7,5,9,9,7,6])); out["c422_len"] = lire(c4l, 36)
c4b = A.find(bytes([1,0,0,0,15,1,0,0,14,13,1,0,7,12,11,1,6,5,10,1])); out["c422_bits"] = lire(c4b, 36)
c4zl = A.find(bytes([1,3,3,4,4,4,5,5,3,2,3,3,3,3,3,0])); out["c422_tz_len"] = [lire(c4zl+8*k,8) for k in range(7)]
c4zb = A.find(bytes([1,2,3,2,3,1,1,0,0,1,1,4,5,6,7,0])); out["c422_tz_bits"] = [lire(c4zb+8*k,8) for k in range(7)]
print("chroma dc 4:2:2 token", hex(c4l), hex(c4b), "total zeros", hex(c4zl), hex(c4zb))
# Filtre
al = A.find(bytes([4,4,5,6,7,8,9,10,12,13,15,17,20,22,25,28])); out["alpha"] = [0]*16 + lire(al, 36)
be = A.find(bytes([2,2,2,3,3,3,3,4,4,4,6,6,7,7,8,8])); out["beta"] = [0]*16 + lire(be, 36)
ax = X.find(bytes([4,4,5,6,7,8,9,10,12,13,15,17,20,22,25,28])); bx = X.find(bytes([2,2,2,3,3,3,3,4,4,4,6,6,7,7,8,8]))
print("alpha identique", lire(al,36) == list(X[ax:ax+36]), "beta identique", lire(be,36) == list(X[bx:bx+36]))
# tc0 : chercher la suite des lignes 17..23 (0,0,1),(0,0,1),(0,0,1),(0,0,1),(0,1,1),(0,1,1),(1,1,1)
for nom, d in (("x264", X), ("avcodec", A)):
    for pas in (3, 4):
        lignes = [[0,0,1],[0,0,1],[0,0,1],[0,0,1],[0,1,1],[0,1,1],[1,1,1]]
        m = bytes(sum(([x for x in l] + ([0xFF] if pas == 4 else []) for l in lignes), []))
        print("tc0", nom, "pas", pas, [hex(x) for x in find_all(d, m)][:3])
json.dump(out, open(os.path.join(ICI, "tables.json"), "w"))

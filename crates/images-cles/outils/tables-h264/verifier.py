import os
ICI = os.path.dirname(os.path.abspath(__file__))
LIBX264 = os.environ.get("LIBX264", "/usr/lib/x86_64-linux-gnu/libx264.so.164")
LIBAVCODEC = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102")
import json
t = json.load(open(os.path.join(ICI, "tables.json")))
A = open(LIBAVCODEC,"rb").read()
X = open(LIBX264,"rb").read()
lps_idx = [0,0,1,2,2,4,4,5,6,7,8,9,9,11,11,12,13,13,15,15,16,16,18,18,19,19,21,21,22,22,23,24,24,25,26,26,27,27,28,29,29,30,30,30,31,32,32,33,33,33,34,34,35,35,35,36,36,36,37,37,37,38,38,63]
m = t["mlps"]
ok_lps = all(m[127-(2*s+v)] == 2*lps_idx[s] + ((1-v) if s == 0 else v) for s in range(63) for v in (0,1))
ok_mps = all(m[128+2*s+v] == 2*min(s+1, 62)+v for s in range(62) for v in (0,1))
print("transIdxLPS (mémoire) conforme à libavcodec :", ok_lps, " transIdxMPS :", ok_mps)
tc0_mem = [[0,0,0]]*17 + [[0,0,1],[0,0,1],[0,0,1],[0,0,1],[0,1,1],[0,1,1],[1,1,1],[1,1,1],[1,1,1],[1,1,1],[1,1,2],[1,1,2],[1,1,2],[1,1,2],[1,2,3],[1,2,3],[2,2,3],[2,2,4],[2,3,4],[2,3,4],[3,3,5],[3,4,6],[3,4,6],[4,5,7],[4,5,8],[4,6,9],[5,7,10],[6,8,11],[6,8,13],[7,10,14],[8,11,16],[9,12,18],[10,13,20],[11,15,23],[13,17,25]]
p = 0xc09ad5
tc0 = [list(A[p + (r-17)*4 : p + (r-17)*4 + 3]) for r in range(52)]
px = 0x1973c5
tc0x = [list(X[px + (r-17)*4 : px + (r-17)*4 + 3]) for r in range(52)]
print("tc0 avcodec = mémoire :", tc0 == tc0_mem, " = x264 :", tc0 == tc0x)
if tc0 != tc0_mem:
    for r in range(52):
        if tc0[r] != tc0_mem[r]: print("  ligne", r, tc0[r], tc0_mem[r])
t["tc0"] = tc0; t["transIdxLPS"] = lps_idx
# Contrôles de cohérence des VLC : codes préfixes, sans doublon, Kraft
def kraft(lens, bits, nom):
    codes = [(l, c) for l, c in zip(lens, bits) if l > 0]
    s = sum(2.0**-l for l, _ in codes)
    seen = set()
    for l, c in codes:
        assert c < 2**l, nom
        assert (l, c) not in seen, (nom, l, c); seen.add((l, c))
    for l1, c1 in codes:
        for l2, c2 in codes:
            if (l1, c1) != (l2, c2) and l1 <= l2 and (c2 >> (l2 - l1)) == c1:
                raise SystemExit(f"{nom}: code {c1}/{l1} préfixe de {c2}/{l2}")
    return s
for k in range(3):
    print("coeff_token", k, "Kraft", round(kraft(t["coeff_token_len"][k], t["coeff_token_bits"][k], f"ct{k}"), 6))
print("chroma DC token Kraft", round(kraft(t["cdc_len"], t["cdc_bits"], "cdc"), 6))
for k in range(15):
    n = 16 - k
    kraft(t["tz_len"][k][:n], t["tz_bits"][k][:n], f"tz{k}")
for k in range(7):
    n = [2,3,4,5,6,7,15][k]
    print("run", k, round(kraft(t["run_len"][k][:n], t["run_bits"][k][:n], f"run{k}"), 4), end="; ")
print()
for k in range(3):
    kraft(t["cdc_tz_len"][k][:4-k], t["cdc_tz_bits"][k][:4-k], f"cdtz{k}")
print("chroma DC 4:2:2 token Kraft", round(kraft(t["c422_len"], t["c422_bits"], "c422"), 6))
for k in range(7):
    print("tz 4:2:2", k, round(kraft(t["c422_tz_len"][k][:8-k], t["c422_tz_bits"][k][:8-k], f"c422tz{k}"), 6), end="; ")
print()
print("total_zeros et chroma DC : codes préfixes valides")
json.dump(t, open(os.path.join(ICI, "tables.json"), "w"))

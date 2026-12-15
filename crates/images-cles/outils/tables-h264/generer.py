import os
ICI = os.path.dirname(os.path.abspath(__file__))
LIBX264 = os.environ.get("LIBX264", "/usr/lib/x86_64-linux-gnu/libx264.so.164")
LIBAVCODEC = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60.31.102")
import json
t = json.load(open(os.path.join(ICI, "tables.json")))
A = open(LIBAVCODEC,"rb").read()
zz4 = [0,1,4,8,5,2,3,6,9,12,13,10,7,11,14,15]
zz8 = [0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63]
d4i = [6,13,13,20,20,20,28,28,28,28,32,32,32,37,37,42]
d4p = [10,14,14,20,20,20,24,24,24,24,27,27,27,30,30,34]
d8i = [6,10,10,13,11,13,16,16,16,16,18,18,18,18,18,23,23,23,23,23,23,25,25,25,25,25,25,25,27,27,27,27,27,27,27,27,29,29,29,29,29,29,29,31,31,31,31,31,31,33,33,33,33,33,36,36,36,36,38,38,38,40,40,42]
d8p = [9,13,13,15,13,15,17,17,17,17,19,19,19,19,19,21,21,21,21,21,21,22,22,22,22,22,22,22,24,24,24,24,24,24,24,24,25,25,25,25,25,25,25,27,27,27,27,27,27,28,28,28,28,28,30,30,30,30,32,32,32,33,33,35]
def raster(zz, v, n):
    r = [0]*n
    for i, p in enumerate(zz): r[p] = v[i]
    return r
for nom, zz, v, n in (("4x4 intra", zz4, d4i, 16), ("4x4 inter", zz4, d4p, 16), ("8x8 intra", zz8, d8i, 64), ("8x8 inter", zz8, d8p, 64)):
    print("matrice par défaut", nom, "trouvée dans libavcodec :", A.find(bytes(raster(zz, v, n))) >= 0)
cqp = list(range(30)) + [29,30,31,32,32,33,34,34,35,35,36,36,37,37,37,38,38,38,39,39,39,39]
I = t["cabac_I_avcodec"]
def arr(v): return ", ".join(str(x) for x in v)
def arr2(v): return ",\n    ".join("[" + arr(r) + "]" for r in v)
out = []
out.append("""//! Tables normatives de la norme H.264 (ITU-T H.264 | ISO/IEC 14496-10).
//!
//! Relevées dans les bibliothèques installées sur le poste de développement
//! (libavcodec 60 de ffmpeg 6.1, libx264 164), puis contrôlées : contextes
//! CABAC des tranches I identiques dans les deux bibliothèques ; tables de
//! transition CABAC, alpha, bêta, tc0, quantification et balayages conformes
//! aux valeurs de la norme ; codes à longueur variable sans préfixe commun.
//! Scripts et versions : `outils/tables-h264/LISEZMOI.md`.

#![allow(clippy::unreadable_literal)]
""")
out.append(f"/// (m, n) des contextes CABAC 0 à 1023, tranches I (tableaux 9-12 à 9-33) ; 460 à 1023 : 4:4:4 et blocs 8×8.\npub const CABAC_INIT_I: [[i8; 2]; 1024] = [\n    {arr2(I)},\n];\n")
out.append(f"/// rangeTabLPS[pStateIdx][qCodIRangeIdx] (tableau 9-44).\npub const RANGE_LPS: [[u8; 4]; 64] = [\n    {arr2(t['range_lps'])},\n];\n")
out.append(f"/// transIdxLPS (tableau 9-45) ; transIdxMPS = min(pStateIdx + 1, 62).\npub const TRANS_LPS: [u8; 64] = [{arr(t['transIdxLPS'])}];\n")
out.append(f"/// coeff_token (tableau 9-5) : longueur et code, indice 4 × TotalCoeff + TrailingOnes, pour 0 ≤ nC < 2, 2 ≤ nC < 4, 4 ≤ nC < 8.\npub const COEFF_TOKEN_LEN: [[u8; 68]; 3] = [\n    {arr2(t['coeff_token_len'][:3])},\n];\npub const COEFF_TOKEN_BITS: [[u8; 68]; 3] = [\n    {arr2(t['coeff_token_bits'][:3])},\n];\n")
out.append(f"/// coeff_token du DC de chrominance 4:2:0 (nC = −1).\npub const CHROMA_DC_TOKEN_LEN: [u8; 20] = [{arr(t['cdc_len'])}];\npub const CHROMA_DC_TOKEN_BITS: [u8; 20] = [{arr(t['cdc_bits'])}];\n")
out.append(f"/// coeff_token du DC de chrominance 4:2:2 (nC = −2).\npub const CHROMA422_DC_TOKEN_LEN: [u8; 36] = [{arr(t['c422_len'])}];\npub const CHROMA422_DC_TOKEN_BITS: [u8; 36] = [{arr(t['c422_bits'])}];\n")
out.append(f"/// total_zeros des blocs 4×4 (tableaux 9-7 et 9-8), ligne tzVlcIndex − 1.\npub const TOTAL_ZEROS_LEN: [[u8; 16]; 15] = [\n    {arr2(t['tz_len'][:15])},\n];\npub const TOTAL_ZEROS_BITS: [[u8; 16]; 15] = [\n    {arr2(t['tz_bits'][:15])},\n];\n")
out.append(f"/// total_zeros du DC de chrominance 4:2:0 (tableau 9-9 a).\npub const CHROMA_DC_TZ_LEN: [[u8; 4]; 3] = [\n    {arr2(t['cdc_tz_len'])},\n];\npub const CHROMA_DC_TZ_BITS: [[u8; 4]; 3] = [\n    {arr2(t['cdc_tz_bits'])},\n];\n")
out.append(f"/// total_zeros du DC de chrominance 4:2:2 (tableau 9-9 b), ligne TotalCoeff − 1.\npub const CHROMA422_DC_TZ_LEN: [[u8; 8]; 7] = [\n    {arr2(t['c422_tz_len'])},\n];\npub const CHROMA422_DC_TZ_BITS: [[u8; 8]; 7] = [\n    {arr2(t['c422_tz_bits'])},\n];\n")
out.append(f"/// run_before (tableau 9-10), ligne min(zerosLeft, 7) − 1.\npub const RUN_LEN: [[u8; 16]; 7] = [\n    {arr2(t['run_len'])},\n];\npub const RUN_BITS: [[u8; 16]; 7] = [\n    {arr2(t['run_bits'])},\n];\n")
out.append(f"/// α′, β′ et tc0 du filtre anti-blocs (tableaux 8-16 et 8-17), indice 0 à 51.\npub const ALPHA: [u8; 52] = [{arr(t['alpha'])}];\npub const BETA: [u8; 52] = [{arr(t['beta'])}];\npub const TC0: [[u8; 3]; 52] = [\n    {arr2(t['tc0'])},\n];\n")
X = open(LIBX264, "rb").read()
sig_champ = [0,1,1,2,2,3,3,4,5,6,7,7,7,8,4,5,6,9,10,10,8,11,12,11,9,9,10,10,8,11,12,11,9,9,10,10,8,11,12,11,9,9,10,10,8,13,13,9,9,10,10,8,13,13,9,9,10,10,14,14,14,14,14]
champ4 = [0,4,1,8,12,5,9,13,2,6,10,14,3,7,11,15]
champ8 = [0,8,16,1,9,24,32,17,2,25,40,48,56,33,10,3,18,41,49,57,26,11,4,19,34,42,50,58,27,12,5,20,35,43,51,59,28,13,6,21,36,44,52,60,29,14,22,37,45,53,61,30,7,15,38,46,54,62,23,31,39,47,55,63]
assert A.find(bytes(sig_champ)) >= 0 and X.find(bytes(sig_champ)) >= 0, "ctxIdxInc 8×8 de trame absents"
assert A.find(bytes(champ4)) >= 0 and X.find(bytes(champ4)) >= 0 and A.find(bytes(champ8)) >= 0, "balayages de trame absents"
assert sorted(champ4) == list(range(16)) and sorted(champ8) == list(range(64))
out.append(f"/// ctxIdxInc de significant_coeff_flag (trame) et de last_significant_coeff_flag des blocs 8×8 (tableau 9-43).\npub const SIG_8X8: [u8; 63] = [{arr(list(A[0xc06bc0:0xc06bc0+63]))}];\n/// ctxIdxInc de significant_coeff_flag des blocs 8×8 d'un macrobloc de trame\n/// (tableau 9-43, colonne « field coded ») ; relevée dans libavcodec et libx264.\npub const SIG_8X8_CHAMP: [u8; 63] = [{arr(sig_champ)}];\npub const LAST_8X8: [u8; 63] = [{arr(list(A[0xbc76e0:0xbc76e0+63]))}];\n")
out.append(f"/// Balayages en zigzag (trame) : position (y × largeur + x) du n-ième coefficient.\npub const ZIGZAG4: [usize; 16] = [{arr(zz4)}];\npub const ZIGZAG8: [usize; 64] = [{arr(zz8)}];\n")
out.append(f"/// Balayages des macroblocs de trame (tableaux 8-13 et 8-14, « field scan »).\npub const CHAMP4: [usize; 16] = [{arr(champ4)}];\npub const CHAMP8: [usize; 64] = [{arr(champ8)}];\n")
out.append("/// normAdjust4x4(m, ·) : v[m][0] (positions paires/paires), v[m][1] (impaires/impaires), v[m][2] (autres) — équation 8-315.\npub const NORM4: [[i32; 3]; 6] = [[10, 16, 13], [11, 18, 14], [13, 20, 16], [14, 23, 18], [16, 25, 20], [18, 29, 23]];\n")
out.append("/// normAdjust8x8(m, ·) : v[m][0..6] — équation 8-318.\npub const NORM8: [[i32; 6]; 6] = [[20, 18, 32, 19, 25, 24], [22, 19, 35, 21, 28, 26], [26, 23, 42, 24, 33, 31], [28, 25, 45, 26, 35, 33], [32, 28, 51, 30, 40, 38], [36, 32, 58, 34, 46, 43]];\n")
out.append(f"/// Matrices de quantification par défaut (tableau 7-3, 7-4), en ordre zigzag.\npub const DEFAUT_4X4_INTRA: [u8; 16] = [{arr(d4i)}];\npub const DEFAUT_4X4_INTER: [u8; 16] = [{arr(d4p)}];\npub const DEFAUT_8X8_INTRA: [u8; 64] = [{arr(d8i)}];\npub const DEFAUT_8X8_INTER: [u8; 64] = [{arr(d8p)}];\n")
out.append(f"/// QPC en fonction de qPI (tableau 8-15).\npub const CHROMA_QP: [u8; 52] = [{arr(cqp)}];\n")
cbp = [47,31,15,0,23,27,29,30,7,11,13,14,39,43,45,46,16,3,5,10,12,19,21,26,28,35,37,42,44,1,2,4,8,17,18,20,24,6,9,22,25,32,33,34,36,40,38,41]
cbp_gris = [15,0,7,11,13,14,3,5,10,12,1,2,4,8,6,9]
assert A.find(bytes(cbp)) >= 0 and A.find(bytes(cbp_gris)) >= 0, "tables coded_block_pattern absentes de libavcodec"
out.append(f"/// coded_block_pattern des macroblocs intra (CAVLC, me(v)) : codeNum → motif (tableau 9-4).\npub const CBP_INTRA: [u8; 48] = [{arr(cbp)}];\n/// Idem en monochrome (ChromaArrayType 0).\npub const CBP_INTRA_GRIS: [u8; 16] = [{arr(cbp_gris)}];\n")
open(os.path.join(ICI, "..", "..", "src", "h264", "tables.rs"), "w").write("\n".join(out))
print("8x8 sig avcodec == x264 :", list(A[0xc06bc0:0xc06bc0+63]) == list(open(LIBX264,'rb').read()[0x1ad760:0x1ad760+63]))
print("last 8x8 avcodec == x264 :", list(A[0xbc76e0:0xbc76e0+63]) == list(open(LIBX264,'rb').read()[0x1ad7e0:0x1ad7e0+63]))

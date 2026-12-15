#!/usr/bin/env python3
# Relève les tables de H.263 (UIT-T H.263, annexes I, J, K, T) et du MPEG-4
# de Microsoft (MS-MPEG4 v2 et v3, WMV1, WMV2) dans les sources de ffmpeg
# 6.1.1, puis contrôle que chacune se trouve octet pour octet dans la
# libavcodec installée : ce sont bien les tables du décodeur de référence
# auquel la crate est comparée.
#
#   FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
#       python3 -I relever.py > /tmp/tables-msmpeg4.json
import json, os, re, struct, sys

SRC = os.environ.get("FFMPEG_SRC")
LIB = os.environ.get("LIBAVCODEC", "/usr/lib/x86_64-linux-gnu/libavcodec.so.60")
if not SRC:
    sys.exit("FFMPEG_SRC : dossier des sources de ffmpeg 6.1.1")
binaire = open(LIB, "rb").read()

def source(f):
    t = open(os.path.join(SRC, "libavcodec", f), encoding="utf-8").read()
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    return re.sub(r"//[^\n]*", " ", t)

def tableau(f, nom):
    """Valeurs entières d'un tableau C (aplati), dans l'ordre."""
    t = source(f)
    m = re.search(r"\b" + re.escape(nom) + r"\s*(\[[^\]]*\])+\s*=\s*\{", t)
    if not m:
        sys.exit(f"{nom} introuvable dans {f}")
    i, prof = m.end(), 1
    while prof:
        prof += {"{": 1, "}": -1}.get(t[i], 0)
        i += 1
    corps = t[m.end():i - 1]
    return [int(x, 0) for x in re.findall(r"-?(?:0x[0-9A-Fa-f]+|\d+)", corps)]

def present(nom, valeurs, fmt):
    """Le tableau, codé selon `fmt` (struct), est-il dans la bibliothèque ?"""
    b = b"".join(struct.pack("<" + fmt, v) for v in valeurs)
    if b not in binaire:
        sys.exit(f"{nom} : absent de {LIB}")

out = {}
def relever(cle, f, nom, fmt, n=None):
    v = tableau(f, nom)
    # Éléments omis en fin de tableau : à zéro, comme en C (ff_h263_format).
    if n is not None and len(v) < n:
        v = v + [0] * (n - len(v))
    if n is not None and len(v) != n:
        sys.exit(f"{nom} : {len(v)} valeurs, {n} attendues")
    present(nom, v, fmt)
    out[cle] = v

# H.263 : TCOEF (inter, utilisée aussi en intra hors annexe I), TCOEF intra de
# l'annexe I, formats, quantification modifiée (annexe T), filtre (annexe J).
relever("inter_vlc", "h263data.c", "ff_inter_vlc", "H", 206)
relever("inter_run", "h263data.c", "ff_inter_run", "b", 102)
relever("inter_level", "h263data.c", "ff_inter_level", "b", 102)
relever("aic_vlc", "h263data.c", "intra_vlc_aic", "H", 206)
relever("aic_run", "h263data.c", "intra_run_aic", "b", 102)
relever("aic_level", "h263data.c", "intra_level_aic", "b", 102)
relever("formats", "h263data.c", "ff_h263_format", "H", 16)
relever("quant_modifie", "h263data.c", "ff_modified_quant_tab", "B", 64)
relever("chroma_qp", "h263data.c", "ff_h263_chroma_qscale_table", "B", 32)
relever("mba_max", "h263data.c", "ff_mba_max", "H", 6)
relever("mba_longueur", "h263data.c", "ff_mba_length", "B", 7)
relever("force_filtre", "h263dsp.c", "ff_h263_loop_filter_strength", "B", 32)
# Proportions des pixels (AVRational : deux int).
relever("proportions", "h263data.c", "ff_h263_pixel_aspect", "i", 32)
# MPEG-4 de Microsoft : tables (code, longueur) et (parcours, niveau).
relever("t0_vlc", "msmpeg4data.c", "table0_vlc", "H", 266)
relever("t0_run", "msmpeg4data.c", "table0_run", "b", 132)
relever("t0_level", "msmpeg4data.c", "table0_level", "b", 132)
relever("t1_vlc", "msmpeg4data.c", "table1_vlc", "H", 298)
relever("t1_run", "msmpeg4data.c", "table1_run", "b", 148)
relever("t1_level", "msmpeg4data.c", "table1_level", "b", 148)
relever("t2_vlc", "msmpeg4data.c", "table2_vlc", "H", 372)
relever("t2_run", "msmpeg4data.c", "table2_run", "b", 185)
relever("t2_level", "msmpeg4data.c", "table2_level", "b", 185)
relever("t4_vlc", "msmpeg4data.c", "table4_vlc", "H", 338)
relever("t4_run", "msmpeg4data.c", "table4_run", "b", 168)
relever("t4_level", "msmpeg4data.c", "table4_level", "b", 168)
relever("mpeg4_intra_vlc", "mpeg4data.h", "ff_mpeg4_intra_vlc", "H", 206)
relever("mpeg4_intra_run", "mpeg4data.h", "ff_mpeg4_intra_run", "b", 102)
relever("mpeg4_intra_level", "mpeg4data.h", "ff_mpeg4_intra_level", "b", 102)
relever("mb_i", "msmpeg4_vc1_data.c", "ff_msmp4_mb_i_table", "H", 128)
relever("dc0_lum", "msmpeg4_vc1_data.c", "ff_table0_dc_lum", "I", 240)
relever("dc0_chroma", "msmpeg4_vc1_data.c", "ff_table0_dc_chroma", "I", 240)
relever("dc1_lum", "msmpeg4_vc1_data.c", "ff_table1_dc_lum", "I", 240)
relever("dc1_chroma", "msmpeg4_vc1_data.c", "ff_table1_dc_chroma", "I", 240)
relever("wmv1_balayages", "msmpeg4_vc1_data.c", "ff_wmv1_scantable", "B", 256)
relever("wmv1_y_dc", "msmpeg4data.c", "ff_wmv1_y_dc_scale_table", "B", 32)
relever("wmv1_c_dc", "msmpeg4data.c", "ff_wmv1_c_dc_scale_table", "B", 32)
relever("ancien_y_dc", "msmpeg4data.c", "ff_old_ff_y_dc_scale_table", "B", 32)
relever("v2_intra_cbpc", "msmpeg4data.c", "ff_v2_intra_cbpc", "B", 8)
relever("mpeg4_dc_lum", "mpeg4data.h", "ff_mpeg4_DCtab_lum", "B", 26)
relever("mpeg4_dc_chrom", "mpeg4data.h", "ff_mpeg4_DCtab_chrom", "B", 26)
relever("mpeg4_y_dc", "mpeg4data.h", "ff_mpeg4_y_dc_scale_table", "B", 32)
relever("mpeg4_c_dc", "mpeg4data.h", "ff_mpeg4_c_dc_scale_table", "B", 32)
# Rang du premier code « last = 1 » de chaque table (RLTable.last).
t = source("msmpeg4data.c")
m = re.search(r"RLTable ff_rl_table\[NB_RL_TABLES\]\s*=\s*\{(.*?)\};", t, re.S)
out["rl_table"] = [(int(a), int(b), c) for a, b, c in re.findall(r"\{\s*(\d+),\s*(\d+),\s*(\w+),", m.group(1))]
t = source("h263data.c")
for nom, cle in [("ff_h263_rl_inter", "inter_rl"), ("ff_rl_intra_aic", "aic_rl")]:
    m = re.search(r"RLTable " + nom + r"\s*=\s*\{\s*(\d+),\s*(\d+),", t)
    out[cle] = [int(m.group(1)), int(m.group(2))]
json.dump(out, sys.stdout)

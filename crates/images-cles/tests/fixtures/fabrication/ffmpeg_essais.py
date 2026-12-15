"""Encodeurs H.263, Sorenson Spark et MPEG-4 de Microsoft de ffmpeg 6.1.1,
modifiés pour les vidéos d'essai de la crate images-cles : ils écrivent ce
que l'encodeur ordinaire n'écrit jamais, sur demande (variables
d'environnement ; sans elles, il code exactement comme ffmpeg) :

  ESSAI_PRED_AC=1|2  prédiction AC des blocs intra, quand elle gagne des bits
                     (1) ou partout où elle tient (2 ; sens alterné en H.263+) :
                     MPEG-4 de Microsoft v2, v3, WMV1, WMV2, H.263+ AIC
                     (annexe I) ; images I seulement
  ESSAI_TRANCHES=n   n tranches (MPEG-4 de Microsoft : en-tête d'image ;
                     WMV2 : en-tête du codec)
  ESSAI_RL_MB=1      table RL choisie par macrobloc (WMV1 au-delà de
                     50 kbit/s, WMV2) ; images I seulement
  ESSAI_FLV0=1       Sorenson Spark « format 0 » (échappements de H.263)
  ESSAI_DV_CHAMP=1   DVCPRO HD 1080 : macroblocs en mode trame un sur deux,
                     dernière rangée comprise (l'encodeur ordinaire n'y met
                     jamais ce mode)

Corrige aussi le DQUANT de H.263+ sous quantification modifiée (annexe T,
qu'AIC entraîne) : ffmpeg y écrit la forme de base sur 2 bits, que son
décodeur lit selon l'annexe T.

  python3 -I ffmpeg_essais.py <sources de ffmpeg 6.1.1>
"""
import sys

root = sys.argv[1]
if open(f"{root}/RELEASE").read().strip() != "6.1.1":
    raise SystemExit("ffmpeg 6.1.1 attendu")


def edit(path, old, new, count=1):
    p = f"{root}/{path}"
    t = open(p).read()
    if t.count(old) != count:
        raise SystemExit(f"{path} : {t.count(old)} fois {old!r}")
    open(p, "w").write(t.replace(old, new))


# --- msmpeg4enc.h
edit("libavcodec/msmpeg4enc.h", "void ff_msmpeg4_code012(PutBitContext *pb, int n);",
     """void ff_msmpeg4_code012(PutBitContext *pb, int n);

int ff_msmpeg4_essai(const char *nom);
int ff_msmpeg4_essai_pred_ac(MpegEncContext *s, int16_t block[6][64]);
void ff_msmpeg4_essai_restaurer(MpegEncContext *s, int16_t block[6][64]);
void ff_msmpeg4_essai_rl_mb(MpegEncContext *s, int cbp);""")

# --- msmpeg4enc.c
edit("libavcodec/msmpeg4enc.c", "static uint8_t rl_length[NB_RL_TABLES][MAX_LEVEL+1][MAX_RUN+1][2];",
     """static uint8_t rl_length[NB_RL_TABLES][MAX_LEVEL+1][MAX_RUN+1][2];

#include <stdlib.h>

/* Essais : balayage choisi par bloc (prédiction AC), prédictions retirées. */
static const uint8_t *essai_scan[6];
static int essai_pred[6][8], essai_dir[6], essai_actif;

int ff_msmpeg4_essai(const char *nom)
{
    const char *v = getenv(nom);
    return v ? atoi(v) : 0;
}

/* Comme ff_mpeg4_pred_ac au décodage (même échelle partout : pas de dquant). */
int ff_msmpeg4_essai_pred_ac(MpegEncContext *s, int16_t block[6][64])
{
    int mode = ff_msmpeg4_essai("ESSAI_PRED_AC");
    int score = 0, ok = 1, i, k;

    essai_actif = 0;
    for (i = 0; i < 6; i++)
        essai_scan[i] = NULL;
    if (!mode || s->pict_type != AV_PICTURE_TYPE_I)
        return 0;
    for (i = 0; i < 6; i++) {
        int16_t *dc_val, *ac_val, *ac_val1;
        ff_msmpeg4_pred_dc(s, i, &dc_val, &essai_dir[i]);
        *dc_val = block[i][0] * (i < 4 ? s->y_dc_scale : s->c_dc_scale);
        ac_val  = &s->ac_val[0][0][0] + s->block_index[i] * 16;
        ac_val1 = ac_val;
        if (essai_dir[i] == 0) {
            ac_val -= 16;
            for (k = 1; k < 8; k++)
                essai_pred[i][k] = ac_val[k];
        } else {
            ac_val -= 16 * s->block_wrap[i];
            for (k = 1; k < 8; k++)
                essai_pred[i][k] = ac_val[k + 8];
        }
        for (k = 1; k < 8; k++) {
            int pos = essai_dir[i] == 0 ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
            int lv = block[i][pos], r = lv - essai_pred[i][k];
            score += FFABS(lv) - FFABS(r);
            if (r < -127 || r > 127)
                ok = 0;
        }
        for (k = 1; k < 8; k++) {
            ac_val1[k]     = block[i][s->idsp.idct_permutation[k << 3]];
            ac_val1[8 + k] = block[i][s->idsp.idct_permutation[k]];
        }
    }
    if (!ok || (mode == 1 && score <= 0))
        return 0;
    for (i = 0; i < 6; i++) {
        const uint8_t *scan = essai_dir[i] == 0 ? s->permutated_intra_v_scantable
                                                : s->permutated_intra_h_scantable;
        int last;
        for (k = 1; k < 8; k++) {
            int pos = essai_dir[i] == 0 ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
            block[i][pos] -= essai_pred[i][k];
        }
        for (last = 63; last >= 0; last--)
            if (block[i][scan[last]])
                break;
        s->block_last_index[i] = last;
        essai_scan[i] = scan;
    }
    essai_actif = 1;
    return 1;
}

/* Blocs remis comme quantifiés, pour la reconstruction de l'encodeur. */
void ff_msmpeg4_essai_restaurer(MpegEncContext *s, int16_t block[6][64])
{
    int i, k;
    if (!essai_actif)
        return;
    for (i = 0; i < 6; i++) {
        for (k = 1; k < 8; k++) {
            int pos = essai_dir[i] == 0 ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
            block[i][pos] += essai_pred[i][k];
        }
        s->block_last_index[i] = 63;
        essai_scan[i] = NULL;
    }
    essai_actif = 0;
}

/* Table RL changée de macrobloc en macrobloc. */
void ff_msmpeg4_essai_rl_mb(MpegEncContext *s, int cbp)
{
    if (s->per_mb_rl_table && cbp) {
        int t = (s->mb_x + 2 * s->mb_y) % 3;
        s->rl_table_index        = t;
        s->rl_chroma_table_index = t;
        ff_msmpeg4_code012(&s->pb, t);
    }
}""")

edit("libavcodec/msmpeg4enc.c", "    s->per_mb_rl_table = 0;\n    if(s->msmpeg4_version==4)",
     "    s->per_mb_rl_table = s->pict_type == AV_PICTURE_TYPE_I && s->msmpeg4_version == 4 &&\n"
     "                         s->bit_rate > MBAC_BITRATE && ff_msmpeg4_essai(\"ESSAI_RL_MB\");\n"
     "    if(s->msmpeg4_version==4)")
edit("libavcodec/msmpeg4enc.c", "        s->slice_height= s->mb_height/1;",
     "        s->slice_height= s->mb_height/FFMAX(1, ff_msmpeg4_essai(\"ESSAI_TRANCHES\"));")
# Intra macroblock: AC prediction decided before the coded block pattern.
edit("libavcodec/msmpeg4enc.c", """    } else {
        /* compute cbp */
        cbp = 0;
        coded_cbp = 0;""", """    } else {
        int ac_pred = ff_msmpeg4_essai_pred_ac(s, block);
        /* compute cbp */
        cbp = 0;
        coded_cbp = 0;""")
edit("libavcodec/msmpeg4enc.c", "            put_bits(&s->pb, 1, 0);             /* no AC prediction yet */\n            put_bits(&s->pb,\n                     ff_h263_cbpy_tab",
     "            put_bits(&s->pb, 1, ac_pred);\n            put_bits(&s->pb,\n                     ff_h263_cbpy_tab")
edit("libavcodec/msmpeg4enc.c", """            put_bits(&s->pb, 1, 0);             /* no AC prediction yet */
            if(s->inter_intra_pred){
                s->h263_aic_dir=0;
                put_bits(&s->pb, ff_table_inter_intra[s->h263_aic_dir][1], ff_table_inter_intra[s->h263_aic_dir][0]);
            }
        }""", """            put_bits(&s->pb, 1, ac_pred);
            if(s->inter_intra_pred){
                s->h263_aic_dir=0;
                put_bits(&s->pb, ff_table_inter_intra[s->h263_aic_dir][1], ff_table_inter_intra[s->h263_aic_dir][0]);
            }
            ff_msmpeg4_essai_rl_mb(s, cbp);
        }""")
edit("libavcodec/msmpeg4enc.c", """        for (i = 0; i < 6; i++) {
            ff_msmpeg4_encode_block(s, block[i], i);
        }
        s->i_tex_bits += get_bits_diff(s);""", """        for (i = 0; i < 6; i++) {
            ff_msmpeg4_encode_block(s, block[i], i);
        }
        ff_msmpeg4_essai_restaurer(s, block);
        s->i_tex_bits += get_bits_diff(s);""")
edit("libavcodec/msmpeg4enc.c", "        scantable= s->intra_scantable.permutated;",
     "        scantable= essai_scan[n] ? essai_scan[n] : s->intra_scantable.permutated;")

# --- wmv2enc.c
edit("libavcodec/wmv2enc.c", "    put_bits(&pb, 3, code                = 1);",
     "    put_bits(&pb, 3, code                = FFMAX(1, ff_msmpeg4_essai(\"ESSAI_TRANCHES\")));")
edit("libavcodec/wmv2enc.c", "    s->per_mb_rl_table = 0;\n    s->mspel ",
     "    s->per_mb_rl_table = s->pict_type == AV_PICTURE_TYPE_I && ff_msmpeg4_essai(\"ESSAI_RL_MB\");\n    s->mspel ")
edit("libavcodec/wmv2enc.c", """    } else {
        /* compute cbp */
        cbp       = 0;
        coded_cbp = 0;""", """    } else {
        int ac_pred = ff_msmpeg4_essai_pred_ac(s, block);
        /* compute cbp */
        cbp       = 0;
        coded_cbp = 0;""")
edit("libavcodec/wmv2enc.c", """        put_bits(&s->pb, 1, 0);         /* no AC prediction yet */
        if (s->inter_intra_pred) {
            s->h263_aic_dir = 0;
            put_bits(&s->pb,
                     ff_table_inter_intra[s->h263_aic_dir][1],
                     ff_table_inter_intra[s->h263_aic_dir][0]);
        }""", """        put_bits(&s->pb, 1, ac_pred);
        if (s->inter_intra_pred) {
            s->h263_aic_dir = 0;
            put_bits(&s->pb,
                     ff_table_inter_intra[s->h263_aic_dir][1],
                     ff_table_inter_intra[s->h263_aic_dir][0]);
        }
        ff_msmpeg4_essai_rl_mb(s, cbp);""")
edit("libavcodec/wmv2enc.c", """    for (i = 0; i < 6; i++)
        ff_msmpeg4_encode_block(s, block[i], i);
    if (s->mb_intra)""", """    for (i = 0; i < 6; i++)
        ff_msmpeg4_encode_block(s, block[i], i);
    if (s->mb_intra)
        ff_msmpeg4_essai_restaurer(s, block);
    if (s->mb_intra)""")
# --- ituh263enc.c : prédiction AC de l'annexe I (AIC), images I seulement.
edit("libavcodec/ituh263enc.c", "static uint8_t  uni_h263_intra_aic_rl_len [64*64*2*2];",
     "static uint8_t  uni_h263_intra_aic_rl_len [64*64*2*2];\n\n/* Essais : balayage des blocs intra en prédiction AC. */\nstatic const uint8_t *essai_scan_h263;")
edit("libavcodec/ituh263enc.c", "/* Encode MV differences on H.263+ with Unrestricted MV mode */", r"""#include <stdlib.h>

/* Essais : prédiction AC de l'annexe I (ESSAI_PRED_AC=1 : quand elle gagne,
 * 2 : toujours, sens alterné). Comme ff_h263_pred_acdc au décodage. */
static int essai_pred263[6][8], essai_dispo263[6], essai_dir263, essai_ac263;

static int essai_env263(const char *nom)
{
    const char *v = getenv(nom);
    return v ? atoi(v) : 0;
}

static int16_t *essai_ac_val(MpegEncContext *s, int n, int *wrap)
{
    int x, y;
    int16_t *ac_val;
    if (n < 4) {
        x = 2 * s->mb_x + (n & 1);
        y = 2 * s->mb_y + (n >> 1);
        *wrap = s->b8_stride;
        ac_val = s->ac_val[0][0];
    } else {
        x = s->mb_x;
        y = s->mb_y;
        *wrap = s->mb_stride;
        ac_val = s->ac_val[n - 4 + 1][0];
    }
    return ac_val + (y * *wrap + x) * 16;
}

/* Voisins A (gauche) et C (haut), règle des GOB et tranches comprise. */
static void essai_voisins263(MpegEncContext *s, int n, int *a, int *c)
{
    int x, y, wrap;
    int16_t *dc_val;
    if (n < 4) {
        x = 2 * s->mb_x + (n & 1);
        y = 2 * s->mb_y + (n >> 1);
        wrap = s->b8_stride;
        dc_val = s->dc_val[0];
    } else {
        x = s->mb_x;
        y = s->mb_y;
        wrap = s->mb_stride;
        dc_val = s->dc_val[n - 4 + 1];
    }
    *a = dc_val[(x - 1) + y * wrap];
    *c = dc_val[x + (y - 1) * wrap];
    if (s->first_slice_line && n != 3) {
        if (n != 2) *c = 1024;
        if (n != 1 && s->mb_x == s->resync_mb_x) *a = 1024;
    }
}

static void essai_aic_pred(MpegEncContext *s, int16_t block[6][64])
{
    int mode = essai_env263("ESSAI_PRED_AC");
    int i, k, d, score[2] = { 0, 0 }, ok[2] = { 1, 1 };
    int pred[2][6][8], dispo[2][6];

    essai_ac263 = 0;
    essai_scan_h263 = NULL;
    if (!mode || s->pict_type != AV_PICTURE_TYPE_I)
        return;
    for (i = 0; i < 6; i++) {
        int a, c, wrap;
        int16_t *ac_val = essai_ac_val(s, i, &wrap);
        essai_voisins263(s, i, &a, &c);
        /* Blocs du macrobloc courant : toujours disponibles. */
        dispo[1][i] = a != 1024 || i == 1 || i == 3;
        dispo[0][i] = c != 1024 || i == 2 || i == 3;
        for (k = 1; k < 8; k++) {
            pred[1][i][k] = (ac_val - 16)[k];
            pred[0][i][k] = (ac_val - 16 * wrap)[k + 8];
        }
        for (d = 0; d < 2; d++) {
            if (!dispo[d][i])
                continue;
            for (k = 1; k < 8; k++) {
                int pos = d ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
                int lv = block[i][pos], r = lv - pred[d][i][k];
                score[d] += FFABS(lv) - FFABS(r);
                if (r < -127 || r > 127)
                    ok[d] = 0;
            }
        }
        for (k = 1; k < 8; k++) {
            ac_val[k]     = block[i][s->idsp.idct_permutation[k << 3]];
            ac_val[8 + k] = block[i][s->idsp.idct_permutation[k]];
        }
    }
    if (mode == 2) {
        d = (s->mb_x + s->mb_y) & 1;
        if (!ok[d])
            d = !d;
        if (!ok[d])
            return;
    } else {
        d = score[1] > score[0];
        if (!ok[d] || score[d] <= 0)
            return;
    }
    essai_ac263  = 1;
    essai_dir263 = d;
    essai_scan_h263 = d ? s->permutated_intra_v_scantable : s->permutated_intra_h_scantable;
    for (i = 0; i < 6; i++) {
        int last;
        essai_dispo263[i] = dispo[d][i];
        for (k = 1; k < 8; k++) {
            int pos = d ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
            essai_pred263[i][k] = dispo[d][i] ? pred[d][i][k] : 0;
            block[i][pos] -= essai_pred263[i][k];
        }
        for (last = 63; last > 0; last--)
            if (block[i][essai_scan_h263[last]])
                break;
        s->block_last_index[i] = last;
    }
}

/* Terme continu prédit en mode AC : voisin du sens choisi, ou 1024. */
static int essai_pred_dc263(MpegEncContext *s, int n, int16_t **dc_val_ptr)
{
    int a, c, x, y, wrap;
    int16_t *dc_val;
    essai_voisins263(s, n, &a, &c);
    if (n < 4) {
        x = 2 * s->mb_x + (n & 1);
        y = 2 * s->mb_y + (n >> 1);
        wrap = s->b8_stride;
        dc_val = s->dc_val[0];
    } else {
        x = s->mb_x;
        y = s->mb_y;
        wrap = s->mb_stride;
        dc_val = s->dc_val[n - 4 + 1];
    }
    *dc_val_ptr = &dc_val[x + y * wrap];
    if (essai_dir263)
        return a != 1024 ? a : 1024;
    return c != 1024 ? c : 1024;
}

/* Encode MV differences on H.263+ with Unrestricted MV mode */""")
edit("libavcodec/ituh263enc.c", """    /* AC coefs */
    last_index = s->block_last_index[n];
    last_non_zero = i - 1;
    for (; i <= last_index; i++) {
        j = s->intra_scantable.permutated[i];
        level = block[j];
        if (level) {
            run = i - last_non_zero - 1;
            last = (i == last_index);
            sign = 0;""", """    /* AC coefs */
    last_index = s->block_last_index[n];
    last_non_zero = i - 1;
    for (; i <= last_index; i++) {
        j = (s->mb_intra && essai_scan_h263 ? essai_scan_h263 : s->intra_scantable.permutated)[i];
        level = block[j];
        if (level) {
            run = i - last_non_zero - 1;
            last = (i == last_index);
            sign = 0;""")
edit("libavcodec/ituh263enc.c", """        cbp = 0;
        if (s->h263_aic) {
            /* Predict DC */
            for(i=0; i<6; i++) {
                int16_t level = block[i][0];
                int scale;

                if(i<4) scale= s->y_dc_scale;
                else    scale= s->c_dc_scale;

                pred_dc = h263_pred_dc(s, i, &dc_ptr[i]);""", """        cbp = 0;
        if (s->h263_aic)
            essai_aic_pred(s, block);
        if (s->h263_aic) {
            /* Predict DC */
            for(i=0; i<6; i++) {
                int16_t level = block[i][0];
                int scale;

                if(i<4) scale= s->y_dc_scale;
                else    scale= s->c_dc_scale;

                pred_dc = essai_ac263 ? essai_pred_dc263(s, i, &dc_ptr[i]) : h263_pred_dc(s, i, &dc_ptr[i]);""")
edit("libavcodec/ituh263enc.c", """            /* XXX: currently, we do not try to use ac prediction */
            put_bits(&s->pb, 1, 0);     /* no AC prediction */""", """            put_bits(&s->pb, 1, essai_ac263);
            if (essai_ac263)
                put_bits(&s->pb, 1, essai_dir263);""")
edit("libavcodec/ituh263enc.c", """        /* Update INTRADC for decoding */
        if (s->h263_aic && s->mb_intra) {
            block[i][0] = rec_intradc[i];

        }
    }""", """        /* Update INTRADC for decoding */
        if (s->h263_aic && s->mb_intra) {
            block[i][0] = rec_intradc[i];

        }
    }
    if (s->mb_intra && essai_ac263) {
        int k;
        for (i = 0; i < 6; i++) {
            for (k = 1; k < 8; k++) {
                int pos = essai_dir263 ? s->idsp.idct_permutation[k << 3] : s->idsp.idct_permutation[k];
                block[i][pos] += essai_pred263[i][k];
            }
            s->block_last_index[i] = 63;
        }
        essai_ac263 = 0;
        essai_scan_h263 = NULL;
    }""")
# --- ituh263enc.c : DQUANT de l'annexe T quand la quantification modifiée
# est active (ffmpeg écrit sinon la forme de base à 2 bits, que son décodeur
# lit autrement : AIC + quantification adaptative illisible).
edit("libavcodec/ituh263enc.c", "static const int dquant_code[5]= {1,0,9,2,3};", """static const int dquant_code[5]= {1,0,9,2,3};

static void essai_dquant(MpegEncContext *s)
{
    if (s->modified_quant) {
        int ancien = s->qscale - s->dquant;
        if (ff_modified_quant_tab[0][ancien] == s->qscale)
            put_bits(&s->pb, 2, 2);
        else if (ff_modified_quant_tab[1][ancien] == s->qscale)
            put_bits(&s->pb, 2, 3);
        else {
            put_bits(&s->pb, 1, 0);
            put_bits(&s->pb, 5, s->qscale);
        }
    } else
        put_bits(&s->pb, 2, dquant_code[2 + s->dquant]);
}""")
edit("libavcodec/ituh263enc.c", "put_bits(&s->pb, 2, dquant_code[s->dquant+2]);", "essai_dquant(s);", count=3)

# --- dvenc.c : mode trame du DVCPRO HD 1080, dernière rangée comprise.
edit("libavcodec/dvenc.c", """        if (s->sys->height == 1080 && mb_y < 134)
            enc_blk->dct_mode = dv_guess_dct_mode(s, y_ptr, linesize);""", """        if (s->sys->height == 1080 && getenv("ESSAI_DV_CHAMP"))
            enc_blk->dct_mode = ((mb_x >> 2) + (mb_x >> 1) + mb_y) & 1;
        else if (s->sys->height == 1080 && mb_y < 134)
            enc_blk->dct_mode = dv_guess_dct_mode(s, y_ptr, linesize);""")
edit("libavcodec/dvenc.c", """        if (s->sys->video_stype == 4) { /* SD 422 */
            vs_bit_size +=""", """        if (mb_y == 134 && enc_blk->dct_mode) {
            /* Dernière rangée en mode trame : l'inverse de
             * dv100_idct_put_last_row_field_luma (dvdec.c). */
            for (i = 0; i < 4; i++) {
                int dx = (i & 1) * 8, dy = i >> 1, r, c;
                for (r = 0; r < 4; r++)
                    for (c = 0; c < 8; c++) {
                        essai_blocs[i][r * 8 + c]       = y_ptr[(2 * r + dy) * linesize + dx + c];
                        essai_blocs[i][(r + 4) * 8 + c] = y_ptr[(2 * r + dy) * linesize + dx + 16 + c];
                    }
                vs_bit_size += dv_init_enc_block(enc_blk + i, essai_blocs[i], 4, s, 0);
            }
        } else if (s->sys->video_stype == 4) { /* SD 422 */
            vs_bit_size +=""")
edit("libavcodec/dvenc.c", """    LOCAL_ALIGNED_8(uint8_t, scratch, [128]);""", """    LOCAL_ALIGNED_8(uint8_t, scratch, [128]);
    uint8_t essai_blocs[4][64];""")
edit("libavcodec/dvenc.c", """            vs_bit_size += dv_init_enc_block(enc_blk++, c_ptr, linesize, s, 1);
            if (s->sys->bpm == 8)""", """            if (mb_y == 134 && enc_blk->dct_mode) {
                /* Inverse de dv100_idct_put_last_row_field_chroma. */
                int k, r, c;
                for (k = 0; k < 2; k++) {
                    for (r = 0; r < 4; r++)
                        for (c = 0; c < 8; c++) {
                            essai_blocs[k][r * 8 + c]       = c_ptr[(2 * r + k) * linesize + c];
                            essai_blocs[k][(r + 4) * 8 + c] = c_ptr[(2 * r + k) * linesize + 8 + c];
                        }
                    vs_bit_size += dv_init_enc_block(enc_blk++, essai_blocs[k], 4, s, 1);
                }
                continue;
            }
            vs_bit_size += dv_init_enc_block(enc_blk++, c_ptr, linesize, s, 1);
            if (s->sys->bpm == 8)""")

# --- Sorenson Spark : format 0 (échappements de H.263) sur demande.
edit("libavcodec/mpegvideo_enc.c", "        s->h263_flv        = 2; /* format = 1; 11-bit codes */",
     '        s->h263_flv        = getenv("ESSAI_FLV0") ? 1 : 2; /* format = 1; 11-bit codes */')
print("ok")

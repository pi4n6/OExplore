# Tables de VC-1 et WMV 9 de `src/tables_vc1.rs`

Les quantificateurs des images (implicite et explicite), l'échelle du terme
continu, les facteurs de remise à l'échelle des prédictions entre
macroblocs de quantificateurs différents (DQScale), le balayage des blocs
des images entrelacées, les codes des modes et des motifs des plans de bits
(IMODE, NORM-2, NORM-6), les huit tables de coefficients (codes, parcours et
niveaux, premier code « dernier », écarts des échappements 1 et 2) et les
proportions des pixels ont été relevés dans les sources de ffmpeg
(`vc1data.c`, `vc1_vlc_data.h`, `vc1acdata.h`) par `generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- contrôle que chaque table de codes est sans préfixe commun et respecte
  l'inégalité de Kraft, et que les tables d'écarts des échappements sont
  celles qu'on dérive des parcours et niveaux de chaque table (y compris la
  valeur 255, -1 sur un octet non signé, que ffmpeg range dans l'une
  d'elles) ;
- écrit `tables_vc1.rs`.

Les tables partagées avec le MPEG-4 de Microsoft (motif des blocs intra,
termes continus, balayages de WMV1) sont celles de `tables_msmpeg4.rs`
(`outils/tables-msmpeg4`). La table de prédiction du terme continu hors de
l'image des profils simple et principal (`dcpred`), les correspondances des
blocs et les constantes de la transformée de VC-1 (`vc1dsp.c`) sont écrites
à la main dans `src/vc1.rs`. Le décodeur est ensuite comparé à ffmpeg image
par image : toute erreur de table changerait des pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_vc1.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

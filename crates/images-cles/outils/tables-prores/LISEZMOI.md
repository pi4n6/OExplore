# Tables d'Apple ProRes de `src/tables_prores.rs`

Les balayages progressif et entrelacé et les livres de codes adaptatifs
(Rice et exp-Golomb mêlés) du terme continu, des longueurs de suites et des
niveaux ont été relevés dans les sources de ffmpeg (`proresdata.c`,
`proresdec2.c`) par `generer.py`, qui vérifie que chaque tableau se trouve
octet pour octet dans la libavcodec installée (`LIBAVCODEC`) et que les
balayages sont des permutations, puis écrit `tables_prores.rs`.

La transformée inverse (« simple » de ffmpeg, en 10 et 12 bits) est dans
`src/idct.rs` ; ses constantes sont celles de `simple_idct_template.c`. Le
décodeur est ensuite comparé à ffmpeg image par image (essais de la crate :
profils Proxy à 4444 XQ, opacité sur 8 et 16 bits, image entrelacée,
encodeurs prores_ks et prores_aw).

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_prores.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

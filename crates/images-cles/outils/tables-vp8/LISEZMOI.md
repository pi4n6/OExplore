# Tables de VP8 de `src/tables_vp8.rs`

Les probabilités des modes intra des images clés (16×16, 4×4 selon les modes
voisins, chrominance), les probabilités des jetons de coefficients (par
défaut et de mise à jour, par type de bloc, bande et contexte), les bandes,
le balayage, les probabilités des catégories et les tables de
quantification (RFC 6386) ont été relevées dans les sources de ffmpeg
(`vp8data.h`, `vp8data.c`, `mathtables.c`) par `generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- évalue les expressions du balayage (`ff_zigzag_scan`), vérifie que c'est
  une permutation et que chaque catégorie finit par 0 ;
- écrit `tables_vp8.rs`.

Les arbres de codes (modes, segments), minuscules, sont écrits à la main dans
`src/vp8.rs`, d'après `vp8data.h`. Le décodeur est ensuite comparé à ffmpeg
image par image, et VP8 étant défini au bit près, toute erreur de table
changerait des pixels : les essais de la crate couvrent tous les modes de
prédiction à tous les bords, les quatre types de jetons et les six
catégories, et des en-têtes d'images clés que libvpx n'écrit jamais
(`tests/fixtures/fabrication/vp8_essais.py`).

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_vp8.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

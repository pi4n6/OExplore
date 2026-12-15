# Tables de RealVideo de `src/tables_rv.rs`

Les tables des images intra de RealVideo ont été relevées dans les sources
de ffmpeg par `generer.py` :

- RV10 version 3 (`rv10.c`) : codes du terme continu de la luminance et de
  la chrominance (longueurs par rang, symboles en plages) ; leur
  échappement de 18 bits ;
- RV30 et RV40 (`rv34vlc.h`, `rv34data.h`) : longueurs des codes des cinq
  jeux intra (motifs des blocs codés, blocs codés, premier, deuxième et
  troisième sous-blocs, coefficients), valeurs des blocs codés, table
  « modulo trois », quantificateurs de la chrominance, échelle de
  déquantification, choix du jeu selon le quantificateur, longueurs du
  numéro du premier macrobloc d'une tranche ;
- RV40 (`rv40vlc2.h`, `rv40data.h`) : dimensions normalisées, codes des
  modes de prédiction intra (première rangée d'une tranche, un mode, deux
  modes), motifs de voisinage des codes à deux modes, quantificateur du
  terme continu, paramètres du filtre de boucle (alpha, bêta, bornes) ;
- RV30 (`rv30data.h`) : quantificateur du terme continu, codes et contexte
  des modes de prédiction, limites du filtre ;
- Exp-Golomb entrelacé lu par octets (`golomb.c`), dont RV30 code ses modes.

Le script :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- reconstruit les codes comme ffmpeg (`rv34_gen_vlc` : codes canoniques
  par longueur ; `ff_vlc_init_from_lengths` : codes dans l'ordre donné) et
  contrôle qu'ils n'ont aucun préfixe commun, que leur somme de Kraft vaut
  1 (sauf l'échappement de la chrominance de RV10, dont 0x1FF ne mène à
  rien), que leurs longueurs tiennent dans les lectures de ffmpeg
  (`get_vlc2` : bits et profondeur) et que les symboles des modes sont
  complets ; les tables d'un mode dont le voisin du haut vaudrait 9 (9, 19,
  … 89), que ffmpeg ne construit pas, sont ignorées ;
- contrôle les tables de l'Exp-Golomb entrelacé contre leur définition ;
- écrit `tables_rv.rs`.

Le reste vient du code : transformée de RV30/40 et prédictions intra
(variantes RV40 de `h264pred.c`), filtres de boucle (`rv40dsp.c`,
`rv30.c`), écrits à la main dans `src/rv34.rs` ; RV10 et RV20 reprennent
les macroblocs de H.263 (`src/h263.rs`) et les tables de
`tables_msmpeg4.rs`. Les décodeurs sont comparés à ffmpeg image par image
(RV30 et RV40 sont définis au bit près) : toute erreur de table changerait
des pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_rv.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

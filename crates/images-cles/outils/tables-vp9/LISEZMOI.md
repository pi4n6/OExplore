# Tables de VP9 de `src/tables_vp9.rs`

Les tailles des blocs, les probabilités des partitions et des modes intra
des images clés (luminance selon les modes du dessus et de gauche,
chrominance selon la luminance), les quantificateurs (8, 10 et 12 bits), le
type de transformée de chaque mode intra, les balayages des coefficients et
leurs voisins (contexte du coefficient suivant), le modèle de Pareto qui
complète les probabilités des jetons, les probabilités par défaut (taille de
transformée, saut, jetons) et la table de mise à jour différentielle des
probabilités ont été relevés dans les sources de ffmpeg (`vp9data.c`,
`vp9.c`, énumérations de `vp9.h` et `vp9shared.h`) par `generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- vérifie aussi, quand elle est là, qu'ils se trouvent dans libvpx
  (`LIBVPX`), le décodeur de référence, qui les range parfois autrement :
  modes intra numérotés dans un autre ordre (tables permutées en
  conséquence), niveaux de partition du plus petit au plus grand,
  coefficients transposés (balayages), une table de quantification par
  profondeur, modèle de Pareto sans sa ligne 0 ;
- contrôle que chaque balayage est une permutation, que les voisins d'un
  rang sont des positions déjà lues, que la table de mise à jour est faite
  des 20 valeurs « grossières » 7 + 13k puis de toutes les autres ;
- relève les champs voulus de la structure des probabilités par défaut
  (`ProbContext`, 311 octets sans remplissage, contrôlée entière) ;
- écrit `tables_vp9.rs`.

Les arbres de codes (modes, partitions, segments), minuscules, et les petites
tables du décodeur (contextes de partition, transformée maximale par taille,
bandes des coefficients, replis des modes aux bords) sont écrits à la main
dans `src/vp9.rs`, d'après `vp9data.c`, `vp9block.c` et `vp9recon.c`. Le
décodeur est ensuite comparé à ffmpeg image par image : VP9 étant défini au
bit près, toute erreur de table changerait des pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102) et libvpx 1.14
(libvpx.so.9), sources du dépôt officiel de ffmpeg (étiquette `n6.1.1`) et
paquets Ubuntu 24.04. Relancé, le script redonne `tables_vp9.rs` à
l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        LIBVPX=/usr/lib/x86_64-linux-gnu/libvpx.so.9 python3 -I generer.py

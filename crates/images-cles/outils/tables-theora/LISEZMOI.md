# Tables de Theora de `src/tables_theora.rs`

Les longueurs des codes des plages de superblocs (qui servent aussi aux
plages d'indices de quantification par bloc), les plages de fin de bloc
(base et bits de complément des jetons 0 à 6), les plages de zéros et les
bits de complément de chaque jeton, les valeurs des coefficients des jetons
à valeur fixe, les bases des jetons 17 à 22, le parcours de Hilbert à
l'intérieur d'un superbloc et le balayage en zigzag ont été relevés dans
les sources de ffmpeg (`vp3data.h`, `vp3.c`, `mathtables.c`) par
`generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- contrôle que les valeurs des jetons 17 à 22 suivent la règle que la crate
  calcule (moitié positive à partir de la base, moitié négative), d'où les
  seules bases [7, 9, 13, 21, 37, 69] dans le fichier écrit ;
- écrit `tables_theora.rs`.

Le reste vient du flux lui-même : arbres de Huffman, matrices et plages de
quantification, échelles et limites du filtre de boucle sont dans le
troisième en-tête de chaque vidéo. Les poids de la prédiction du terme
continu (`predictor_transform`) et les constantes de la transformée
(`vp3dsp.c`) sont écrits à la main dans `src/theora.rs`. Le décodeur est
ensuite comparé à ffmpeg image par image : Theora étant défini au bit près,
toute erreur de table changerait des pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_theora.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

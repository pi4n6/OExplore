# Tables d'AV1 de `src/tables_av1.rs`

Les tables du décodeur AV1 de la crate — fonctions de répartition par défaut
de tous les symboles des images intra (modes, partitions, palettes, filtre
intra, CFL, transformées, coefficients selon le contexte de quantification,
copie intra et ses vecteurs), balayages, tailles et sous-échantillonnage
des blocs et des transformées, ensembles de transformées, quantificateurs
(8, 10 et 12 bits), matrices de quantification, cosinus et sinus des
transformées, filtres de prédiction (intra, lissage, bords, CFL), filtres
de boucle, CDEF, restauration (Wiener, auto-guidée), superres, grain de film
(gaussiennes) — ont été relevées dans la spécification AV1 (dépôt
`av1-spec`, fichiers Markdown) par `generer.py`, qui :

- évalue les constantes symboliques de la spécification (énumérations,
  tailles) et les expressions qui dimensionnent les tables ;
- contrôle chaque table que libdav1d range telle quelle dans sa bibliothèque
  (`LIBDAV1D`), en tenant compte de ses conventions : fonctions de
  répartition stockées en sens inverse (32768 − valeur), tables sur 8 ou
  16 bits ; 115 tables sont ainsi retrouvées octet pour octet, sans écart ;
- écrit `tables_av1.rs` (les tables de plus de 16 Kio en `static`).

Les autres (rangées autrement dans libdav1d, ou calculées par lui) sont
contrôlées par les essais : AV1 étant défini au bit près, toute erreur de
table changerait des pixels des vidéos comparées à ffmpeg (qui décode l'AV1
avec libdav1d). Le livre de codes des coins (`Wedge_Codebook`) ne sert
qu'aux images inter et n'est pas lu.

Version utilisée : spécification AV1 (dépôt `av1-spec`, commit
`5e04f3f75e73a5898d7616c47c52f032144b8f80`) et libdav1d 1.4.1
(libdav1d.so.7, paquet Ubuntu 24.04). Relancé, le script redonne
`tables_av1.rs` à l'identique.

    AV1_SPEC=…/av1-spec LIBDAV1D=/usr/lib/x86_64-linux-gnu/libdav1d.so.7 \
        python3 -I generer.py

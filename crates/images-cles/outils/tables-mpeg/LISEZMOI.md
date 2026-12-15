# Tables MPEG-1/2 et MPEG-4 Part 2 de `src/tables_mpeg.rs`

Les codes à longueur variable de MPEG-1/2 (ISO/IEC 13818-2, annexe B :
B-1, B-10, B-12 à B-15) et de MPEG-4 Part 2 (ISO/IEC 14496-2, annexe B :
B-6, B-8, dct_dc_size, B-16), les matrices par défaut, l'échelle non
linéaire et les balayages ont été relevés dans libavcodec, installée sur le
poste de développement, puis contrôlés :

- `chercher.py` : repère chaque table par ses premières valeurs, connues de
  la norme ; quand plusieurs tables commencent de même, la bonne est celle
  qui touche la table voisine (B-14 près de B-15) ou celle dont tout le
  motif correspond (niveaux et parcours des 67 codes « last = 0 » de B-16) ;
- `generer.py` : vérifie que les codes n'ont aucun préfixe commun, que leur
  somme de Kraft ne dépasse pas 1, et quelques valeurs de la norme
  (échappements, fins de bloc), puis écrit `tables_mpeg.rs`.

Les décodeurs sont ensuite comparés à ffmpeg image par image (essais de la
crate) : une table fausse donnerait d'autres pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), paquets Ubuntu 24.04.
Bibliothèque : variable `LIBAVCODEC`.

    python3 -I chercher.py > /tmp/tables.json && python3 -I generer.py /tmp/tables.json

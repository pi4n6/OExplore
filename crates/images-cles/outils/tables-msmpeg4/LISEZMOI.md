# Tables H.263 et MPEG-4 de Microsoft de `src/tables_msmpeg4.rs`

Les codes à longueur variable et tables de H.263 (UIT-T H.263 : TCOEF,
annexes I — codage intra avancé, J — filtre de déblocage, K — tranches,
T — quantification modifiée) et des MPEG-4 de Microsoft (v2, v3 « DivX 3 »,
WMV1, WMV2 : tables RL 0 à 4, motifs des blocs codés, termes continus,
balayages et échelles de WMV1, ancienne échelle de luminance de la v3) ont été
relevés dans les sources de ffmpeg, puis contrôlés :

- `relever.py` : lit chaque tableau dans les sources (`FFMPEG_SRC`), puis
  vérifie qu'il se trouve octet pour octet dans la libavcodec installée
  (`LIBAVCODEC`) : ce sont bien les tables du décodeur auquel la crate est
  comparée ;
- `generer.py` : vérifie que les codes n'ont aucun préfixe commun, que leur
  somme de Kraft ne dépasse pas 1, le nombre de codes et le rang du premier
  code « last = 1 » de chaque table, les échappements connus des normes et
  que les balayages sont des permutations, puis écrit `tables_msmpeg4.rs`.

Les décodeurs sont ensuite comparés à ffmpeg image par image (essais de la
crate, dont les vidéos de `tests/fixtures/fabrication/ffmpeg-essais.sh` pour
ce que l'encodeur de ffmpeg n'écrit pas) : une table fausse donnerait
d'autres pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancés, les deux
scripts redonnent `tables_msmpeg4.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 python3 -I relever.py > /tmp/tables-msmpeg4.json
    python3 -I generer.py /tmp/tables-msmpeg4.json

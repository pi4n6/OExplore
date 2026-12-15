# Tables du DV de `src/tables_dv.rs`

Le code à longueur variable des coefficients AC du DV (IEC 61834, repris par
SMPTE 314M et 370M : 409 entrées « suite, niveau », soit 746 codes une fois
chaque niveau non nul suivi de son bit de signe, comme le construit
ffmpeg), les balayages 8×8 et 2-4-8, les pondérations inverses (DV25, DV50,
DVCPRO HD 1080 et 720), les décalages et zones de quantification et les
tailles de blocs ont été relevés dans les sources de ffmpeg (`dvdata.c`,
`dvdec.c`, `dv_profile.c`, `mathtables.c`) par `generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`) : ce sont bien les tables du décodeur
  auquel la crate est comparée ;
- vérifie que les codes n'ont aucun préfixe commun, que leur somme de Kraft
  vaut exactement 1, que la fin de bloc est `0110` et que les balayages sont
  des permutations ;
- écrit `tables_dv.rs`.

Les profils (taille d'image, séquences DIF, canaux, proportions des pixels,
sous-échantillonnage) et l'ordre des macroblocs dans les segments ne sont pas
des tables relevées : `src/dv.rs` les recalcule comme ffmpeg
(`dv_profiles`, `dv_calc_mb_coordinates`), et ses essais en contrôlent le
nombre et l'unicité. Le décodeur est ensuite comparé à ffmpeg image par image
(essais de la crate, dont le mode trame de la dernière rangée DVCPRO HD, que
seul le ffmpeg modifié de `tests/fixtures/fabrication/ffmpeg-essais.sh`
écrit).

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_dv.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

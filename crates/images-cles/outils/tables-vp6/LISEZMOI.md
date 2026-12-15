# Tables de VP6 de `src/tables_vp6.rs`

Les pas de quantification (terme continu et coefficients alternatifs), les
arbres et les probabilités des catégories de coefficients et de leurs bits
de complément, les valeurs de base des jetons, l'ordre des coefficients et
le modèle des plages de zéros par défaut, les probabilités de mise à jour
des modèles (terme continu, ordre, plages, jetons alternatifs), les groupes
de coefficients, l'arbre des plages, les combinaisons linéaires qui tirent
du modèle du terme continu ses probabilités selon le contexte, et les
correspondances qui construisent les arbres de Huffman à partir des
probabilités ont été relevés dans les sources de ffmpeg (`vp56data.c`,
`vp6data.h`) par `generer.py`, qui :

- vérifie que chaque tableau relevé se trouve octet pour octet dans la
  libavcodec installée (`LIBAVCODEC`), arbres compris (`VP56Tree` : paires
  d'octets signés) : ce sont bien les tables du décodeur auquel la crate est
  comparée ;
- ne trouve pas, et le dit, trois tables que le compilateur a fondues dans
  le code de libavcodec (boucles déroulées) : `vp6_dccv_lc` (combinaisons
  linéaires du terme continu) et les deux correspondances des arbres de
  Huffman ; elles sont contrôlées par les essais, chaque terme continu du
  codeur booléen et chaque code de Huffman en dépendant ;
- écrit `tables_vp6.rs`.

Le balayage en zigzag vient de `tables_theora.rs` (`ff_zigzag_direct`,
contrôlé avec Theora) ; les constantes de la transformée (celle de VP3) sont
celles de `src/theora.rs`. Le décodeur est ensuite comparé à ffmpeg image
par image : VP6 étant défini au bit près, toute erreur de table changerait
des pixels.

Version utilisée : ffmpeg 6.1.1 (libavcodec 60.31.102), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04. Relancé, le script
redonne `tables_vp6.rs` à l'identique.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVCODEC=/usr/lib/x86_64-linux-gnu/libavcodec.so.60 \
        python3 -I generer.py

# Palette de QuickTime pour Cinepak

Le décodeur Cinepak de la crate (`src/cinepak.rs`) n'a pas de tables : ses
vecteurs sont dans chaque image. Seule la palette par défaut du Macintosh à
256 couleurs, que le démultiplexeur QuickTime de ffmpeg donne à une vidéo à
palette dont la description n'a pas de table de couleurs, vient d'ailleurs.
La crate la calcule (cube de 6 × 6 × 6, dégradés de rouge, de vert, de bleu
et de gris, noir) ; `generer.py` relève celle de ffmpeg 6.1.1
(`libavformat/qtpalette.c`), vérifie qu'elle se trouve octet pour octet dans
la libavformat installée et l'écrit dans
`tests/fixtures/fabrication/qtpalette-256.txt`, à quoi l'essai
`cinepak_refus_et_limites` compare la palette calculée.

Version utilisée : ffmpeg 6.1.1 (libavformat 60.16.100), sources du dépôt
officiel (étiquette `n6.1.1`) et paquets Ubuntu 24.04.

    FFMPEG_SRC=…/ffmpeg-6.1.1 LIBAVFORMAT=/usr/lib/x86_64-linux-gnu/libavformat.so.60 \
        python3 -I generer.py

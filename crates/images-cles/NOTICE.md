# Code repris de FFmpeg

Plusieurs décodeurs de cette crate sont écrits d'après ceux de
[FFmpeg](https://ffmpeg.org) 6.1.1 (étiquette `n6.1.1` du dépôt officiel). Ils
en suivent le code pas à pas, pour donner les mêmes pixels, et en reprennent
les tables. Ce sont des œuvres dérivées de FFmpeg.

Tous les fichiers de FFmpeg cités ici sont sous **GNU LGPL, version 2.1 ou
ultérieure** (« either version 2.1 of the License, or (at your option) any
later version »). Cette clause permet de les reprendre sous la LGPL 3, licence
de tout OExplore (`../../COPYING.LESSER`, `../../COPYING`).

Les droits d'auteur des fichiers d'origine restent à leurs auteurs, nommés
ci-dessous d'après l'en-tête de chaque fichier de FFmpeg. Les modifications
(traduction en Rust sûr, restriction aux images clés, bornes de sécurité)
sont © 2026 pi4n6, sous LGPL 3 ou ultérieure.

## Fichiers écrits d'après FFmpeg

Chemins de FFmpeg relatifs à `libavcodec/`, sauf mention contraire.

| Fichier d'OExplore | Fichiers de FFmpeg 6.1.1 | Droits d'auteur des fichiers d'origine |
|---|---|---|
| `src/idct.rs` | `simple_idct.c`, `simple_idct_template.c` | © 2001 Michael Niedermayer |
| `src/bits.rs` (lecteur `LecteurFf`) | `get_bits.h` | © 2004 Michael Niedermayer |
| `src/h263.rs` | `ituh263dec.c`, `h263.c`, `h263dsp.c` | © 2000, 2001 Fabrice Bellard ; © 2001 Juan J. Sierralta P ; © 2002-2004 Michael Niedermayer |
| `src/msmpeg4.rs` | `msmpeg4dec.c`, `msmpeg4.c`, `wmv2dec.c`, `wmv2dsp.c` | © 2001 Fabrice Bellard ; © 2002-2013 Michael Niedermayer ; © 2002 The FFmpeg Project |
| `src/tables_msmpeg4.rs` | `msmpeg4data.c`, `msmpeg4_vc1_data.c`, `h263data.c`, `mpeg4data.h` | © 2001 Fabrice Bellard ; © 2002-2004 Michael Niedermayer |
| `src/rv10.rs` | `rv10.c` | © 2000, 2001 Fabrice Bellard ; © 2002-2004 Michael Niedermayer |
| `src/rv34.rs` | `rv34.c`, `rv30.c`, `rv40.c`, `rv34dsp.c`, `rv40dsp.c`, `h264pred.c`, `h264pred_template.c` | © 2007 Mike Melanson, Konstantin Shishkov ; © 2008 Konstantin Shishkov ; © 2011 Janne Grunau ; © 2003-2011 Michael Niedermayer |
| `src/tables_rv.rs` | `rv10.c`, `rv34vlc.h`, `rv34data.h`, `rv40vlc2.h`, `rv40data.h`, `rv30data.h`, `golomb.c` | © 2000, 2001 Fabrice Bellard ; © 2002-2004 Michael Niedermayer ; © 2007 Konstantin Shishkov |
| `src/dv.rs` | `dvdec.c`, `dv_profile.c`, `simple_idct.c` | © 2002 Fabrice Bellard ; © 2004 Roman Shaposhnik ; © 2006 Daniel Maas ; © 2001 Michael Niedermayer |
| `src/tables_dv.rs` | `dvdata.c`, `dv_profile.c` | © 2002 Fabrice Bellard |
| `src/prores.rs` | `proresdec2.c`, `simple_idct_template.c` | © 2010-2011 Maxim Poliakovski ; © 2010-2011 Elvis Presley ; © 2001 Michael Niedermayer |
| `src/tables_prores.rs` | `proresdata.c` | © 2010-2011 Maxim Poliakovski |
| `src/vp6.rs` | `vp6.c`, `vp56.c`, `vp3dsp.c`, `huffman.c` | © 2006 Aurelien Jacobs ; © 2004 The FFmpeg project ; © 2006 Konstantin Shishkov ; © 2007 Loren Merritt |
| `src/tables_vp6.rs` | `vp56data.c`, `vp6data.h` | © 2006 Aurelien Jacobs |
| `src/vp8.rs` | `vp8.c`, `vp8dsp.c`, `h264pred.c` | © 2010 David Conrad ; © 2010 Ronald S. Bultje ; © 2010 Fiona Glaser ; © 2012 Daniel Kang ; © 2014 Peter Ross ; © 2003 Michael Niedermayer |
| `src/tables_vp8.rs` | `vp8data.c`, `vp8data.h` | © 2010 David Conrad ; © 2010 Ronald S. Bultje |
| `src/vp9.rs` | `vp9.c`, `vp9block.c`, `vp9recon.c`, `vp9lpf.c`, `vp9dsp_template.c` | © 2013 Ronald S. Bultje ; © 2013 Clément Bœsch |
| `src/tables_vp9.rs` | `vp9data.c` | © 2013 Ronald S. Bultje ; © 2013 Clément Bœsch |
| `src/theora.rs` | `vp3.c`, `vp3dsp.c` | © 2003-2004 The FFmpeg project ; © 2019 Peter Ross |
| `src/tables_theora.rs` | `vp3data.h`, `vp3.c`, `mathtables.c` | © 2003 The FFmpeg project ; © 2002-2004 Michael Niedermayer |
| `src/vc1.rs` | `vc1.c`, `vc1dec.c`, `vc1_block.c`, `vc1_loopfilter.c`, `vc1dsp.c` | © 2006-2007 Konstantin Shishkov ; © 2011 Mashiat Sarker Shakkhar |
| `src/tables_vc1.rs` | `vc1data.c`, `vc1_vlc_data.h`, `vc1acdata.h` | FFmpeg (sans mention nominative) |
| `src/cinepak.rs` | `cinepak.c` | © 2003 The FFmpeg project |
| `tests/fixtures/fabrication/qtpalette-256.txt` | `libavformat/qtpalette.c` (palette par défaut du Macintosh) | © 2001 Fabrice Bellard ; © 2009 Baptiste Coudurier ; © 2015 Mats Peterson |

Les scripts de `outils/tables-*/` relèvent ces tables dans les sources et les
bibliothèques de FFmpeg installées, et les contrôlent. Leur `LISEZMOI.md` dit
comment les relancer.

## Tables normatives relevées dans FFmpeg

Ces tables sont celles des normes. Elles ont été relevées dans libavcodec 60
(et dans libx264 164 pour H.264), puis comparées aux valeurs de la norme. Aucun
code n'en vient.

- `src/tables_mpeg.rs` : ISO/IEC 13818-2 et 14496-2, annexes B.
- `src/h264/tables.rs` : UIT-T H.264 | ISO/IEC 14496-10.

## Écrit d'après les normes, avec le comportement de FFmpeg ou de libdav1d

Ces modules sont écrits d'après les normes. Ils reproduisent les choix de FFmpeg
(ou de libdav1d, sous licence BSD 2 clauses) là où la norme laisse une liberté
ou là où ces décodeurs s'en écartent, pour donner les mêmes images :

- MPEG-1 et MPEG-2 (`src/mpeg2.rs`), MPEG-4 Part 2 (`src/mpeg4.rs`) ;
- H.264 (`src/h264/`) ;
- AV1 (`src/av1/`, `src/tables_av1.rs`) : spécification AV1 1.0.0 avec errata.
  Les tables viennent de la spécification et sont contrôlées contre libdav1d ;
- conteneurs : codes FourCC (`riff.c`), labels MXF, horloge des fichiers Dahua,
  réassemblage RealMedia.

## Contribuer

Tout code traduit ou repris de FFmpeg (ou d'un autre projet) se déclare dans
ce fichier, avec les fichiers d'origine et leurs auteurs. Seul le code sous
une licence compatible avec la LGPL 3 est accepté : voir
[`CONTRIBUTING.md`](../../CONTRIBUTING.md).

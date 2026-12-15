# Tables normatives H.264 de `src/h264/tables.rs`

Les tables de la norme H.264 (codes CAVLC, contextes et transitions CABAC,
seuils du filtre, quantification, matrices par défaut) ont été relevées dans
deux bibliothèques indépendantes installées sur le poste de développement,
puis contrôlées :

- `chercher.py` : repère chaque table par ses premières valeurs, connues de
  la norme, dans libx264 et libavcodec ;
- `extraire.py` : extrait les tables complètes ; la table des contextes CABAC
  des tranches I (contextes 0 à 1023 : 4:4:4 et blocs 8×8 compris) doit être
  identique dans les deux bibliothèques ;
- `verifier.py` : contrôle les transitions CABAC et tc0 contre les valeurs de
  la norme, et vérifie que les codes CAVLC (dont coeff_token et total_zeros
  du DC de chrominance 4:2:2, nC = −2) sont sans préfixe commun ;
- `generer.py` : vérifie les matrices par défaut, retrouve dans les deux
  bibliothèques les contextes des blocs 8×8 de trame et les balayages de
  trame, et écrit `tables.rs`.

Versions utilisées : ffmpeg 6.1.1 (libavcodec 60.31.102) et libx264 164,
paquets Ubuntu 24.04. Quelques positions sont propres à ces binaires
(`generer.py`, `verifier.py`) ; avec d'autres versions, relancer
`chercher.py` et les ajuster. Bibliothèques : variables `LIBX264` et
`LIBAVCODEC`.

    python3 -I chercher.py && python3 -I extraire.py && python3 -I verifier.py && python3 -I generer.py

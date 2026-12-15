# Sécurité

*English: please report vulnerabilities privately through GitHub (Security →
Report a vulnerability), never in a public issue, and never attach real
evidence.*

OExplore lit des données hostiles : une image disque, une archive ou une vidéo
peut avoir été fabriquée pour faire planter l'outil, lui faire montrer de faux
résultats ou attaquer le poste d'examen. Ces défauts sont traités comme des
failles.

## Ce qui compte comme une faille

- arrêt brutal, blocage ou consommation de mémoire sans limite provoqués par un
  fichier ou une image ;
- écriture sur la preuve ou sur le support lu en direct, ou écriture hors du
  dossier choisi par l'examinateur (export, carving, rapport) ;
- résultat faux présenté comme exact : octets manquants remplacés sans le dire,
  dates fausses, empreinte qui ne porte pas sur ce qu'elle annonce, fichier
  absent d'une liste sans explication ;
- contournement du confinement de ffmpeg, ffprobe ou du lecteur vidéo, accès
  au réseau depuis une preuve ;
- mot de passe ou phrase de passe écrit dans un journal, un rapport ou un
  fichier temporaire.

## Signaler

Passez par le **signalement privé de GitHub** : onglet *Security* du dépôt,
puis *Report a vulnerability*. N'ouvrez pas de ticket public.

Indiquez la version et le commit (fenêtre « À propos » ou
`oexplore-cli --version`), le système, et comment reproduire le défaut.

**Ne joignez jamais une vraie preuve**, ni un extrait d'une affaire. Fabriquez
un fichier minimal qui montre le défaut : les scripts de
`crates/*/tests/fixtures/fabrication/` et les cibles de `fuzz/` sont de bons
points de départ.

## Suite donnée

Un accusé de réception sous sept jours. Le correctif est accompagné d'un essai
de non-régression et décrit dans les notes de version. Vous êtes cité si vous
le souhaitez.

## Versions suivies

OExplore n'a pas encore de version stable. Seule la dernière version de la
branche principale reçoit des correctifs.

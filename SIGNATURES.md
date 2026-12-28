# Formats de fichiers reconnus par signature

Un examen ne peut pas se fier au nom d'un fichier : l'extension se change d'un clic, les artefacts des systèmes (registre, journaux, bases des applications mobiles) n'en ont souvent pas, et un fichier chiffré par un rançongiciel garde la sienne. Le type d'un fichier se lit dans son contenu.

Ce document dresse la liste des formats qu'un logiciel d'examen doit savoir reconnaître sur les postes et les téléphones (Windows, Linux, macOS, Android, iOS), et dit, pour chacun, comment OExplore le reconnaît. La seconde partie, le catalogue, est tirée de la table du moteur (`crates/engine/src/sig/table.rs`). Un essai (`sig::tests::concordance_avec_la_liste_signatures_md`) vérifie que les deux concordent, et `oexplore-cli formats` imprime la même liste.

La même table sert aux traitements qui suivent l'identification : objets enfants, carving, éléments de navigation web, analyse du système (voir « Ce que les autres traitements en font »).

## Comment OExplore identifie un fichier

Le traitement « Identifier les types par signature » lit les 4 premiers Kio de chaque fichier, puis, seulement quand le format l'exige, quelques blocs ciblés plus loin. Rien n'est écrit, et une lecture qui échoue ne coûte que le type de ce fichier (il est alors déduit du nom et de l'extension, et le fichier est cité au journal).

1. **Signature d'en-tête.** Les formats sont essayés dans l'ordre de la table, les signatures les plus spécifiques d'abord (`ftypheic` avant `ftyp`, `RIFF…WAVE` avant `RIFF`). Une signature trop courte pour être sûre n'est retenue que si la structure qui la suit se tient :
   - `MZ` : l'en-tête PE désigné par `e_lfanew` (sinon : exécutable MS-DOS) ;
   - `BM` : la taille de l'en-tête d'information ; `00 00 01 00` : le répertoire de l'icône ;
   - synchronisation MP3 ou AAC : deux trames cohérentes qui se suivent ;
   - `30` (DER) : la suite de la structure (certificat, PKCS#12, PKCS#7, IMG4) ;
   - `regf` : la version de la ruche ; `FILE`, `RSTR`, `INDX` : le tableau de correction NTFS ;
   - table de partitions MBR : quatre entrées cohérentes ; secteurs d'amorce : taille de secteur et `55 AA`.
2. **Signatures lointaines.** Quand l'en-tête ne dit rien, ou seulement « secteur d'amorce » ou « flux compressé », OExplore lit plus loin : le descripteur ISO 9660 au secteur 16 (`0x8001`, y compris derrière une table de partitions d'ISO hybride), UDF au même endroit, Btrfs à 64 Kio, md à 4 Kio, les métadonnées d'une partition dynamique Android à 4 Kio, et les pieds de fichier : `koly` d'un DMG, `conectix` d'un VHD fixe. Ces lectures se font par blocs de 4 Kio gardés en cache.
3. **Variantes d'un format commun.** Un conteneur partagé par plusieurs usages est précisé par ce qu'il contient :
   - ZIP : les noms du répertoire central (lu en fin de fichier, au plus 1 Mio) : DOCX, XLSX, PPTX, OpenDocument, EPUB, APK, AAB, JAR, IPA, APPX/MSIX, XPS, Visio, iWork, AFF4, KMZ, pkpass ;
   - OLE : les flux de son répertoire (chaîne de secteurs suivie dans la table d'allocation, au plus 64 secteurs) et la classe de l'entrée racine : Word, Excel, PowerPoint 97-2003, document Office protégé par mot de passe, message Outlook, MSI, liste de raccourcis, Thumbs.db, Visio, Publisher ;
   - SQLite : les tables du schéma (page 1, ou schéma entier parcouru dans le fichier) : Messages, appels, contacts, photothèque, KnowledgeC d'Apple, SMS, contacts et appels d'Android, WhatsApp, Telegram, chronologie et notifications de Windows, historique, cookies et favicons des navigateurs (Chromium, Firefox, Safari)… ;
   - jsonlz4 de Firefox : le début du JSON décompressé (session, sauvegarde des favoris) ;
   - ruche de registre : le nom interne du fichier d'origine (octet `0x30`) et le type de fichier (`0x1C`, journal de transactions) ;
   - PE : DLL, pilote, application UEFI, assembly .NET ; ELF : vidage mémoire, objet relogeable, AppImage ; Mach-O : vidage mémoire, bibliothèque ;
   - PEM (clé OpenSSH, clé privée, certificat), plist binaire (NSKeyedArchiver), Ogg (Theora, VP8) ;
   - ESE : le nom du fichier seul (SRUDB.dat, Windows.edb, NTDS.dit…), faute de marque propre ;
   - bencode (BitTorrent) : les clés du dictionnaire de tête (torrent, reprises de libtorrent, de Deluge, de uTorrent et de Transmission), puis le nom (`settings.dat`, `dht.dat`, `downloads.config`…) ;
   - `.met` d'eMule et d'aMule : le premier enregistrement, relu en entier (fichiers connus, téléchargement en cours, serveurs, crédits, amis, annulations, recherches, empreintes AICH).
4. **Texte.** Courriels (EML, mbox, EMLX), HTML, XML, JSON, scripts, puis leurs variantes : export de registre, plist XML, tâche planifiée, profil Wi-Fi, fichier de réponses `unattend.xml`, préférences Android, vCard, iCalendar, `Zone.Identifier`… Le texte UTF-16 (fréquent sous Windows) est décodé.
5. **Nom et extension, en dernier.** Ils servent à trois choses :
   - préciser une variante que le contenu ne distingue pas (SRUDB.dat parmi les bases ESE) ;
   - reconnaître les artefacts sans aucune signature (`pagefile.sys`, `$UsnJrnl`, `lastlog`, historiques du shell). Ils sont alors affichés « d'après le nom » ou « d'après l'extension », jamais « signature » ;
   - signaler une extension qui contredit le contenu (« extension incohérente avec la signature »), ou un fichier dont la signature attendue manque (« signature attendue absente », profil typique d'un fichier chiffré par un rançongiciel). Une variante n'est pas une incohérence : un DOCX nommé `.zip`, une DLL nommée `.exe`, un document Office protégé (fichier OLE) nommé `.docx` ne sont pas signalés. Un document Word nommé `.xls` l'est.

## Ce que les autres traitements en font

- **Objets enfants** (`crates/engine/src/container`). Un conteneur se reconnaît à son contenu, comme ici : une image disque renommée (ISO, DMG, VHD, VHDX, VMDK, QCOW2, VDI), un TAR ancien sans extension, une extension Chrome (ZIP précédé de son en-tête), une sauvegarde Android, un flux lzip, LZ4, Snappy, LZFSE ou jsonlz4 s'ouvrent, quelle que soit leur extension. Le choix d'ouvrir un document suit la variante identifiée, répertoire lointain compris. Une valeur rangée dans une structure (cellule SQLite, flux OLE, objet PDF ou RTF, entrée d'un cache de miniatures) est reconnue d'après la table, variantes comprises (`container::sniff`), sur ses 512 premiers octets et sa taille exacte, mais seulement parmi ce qu'une application y range : images, sons, vidéos, documents, courriels, archives, exécutables, certificats et clés, bases, listes de propriétés, raccourcis. Une valeur qui imite l'en-tête d'un artefact du système (ruche, EVTX, MFT, Prefetch), d'un disque, d'un volume ou d'une mémoire n'est pas retenue.
- **Carving** (`crates/engine/src/carve`). Le type retenu pour un en-tête est celui de la table dont la signature est la plus longue (un CR3 n'est pas pris pour un MP4, ni un CR2 pour un TIFF). Tous les formats que leur contenu distingue sont cherchés, variantes comprises ; chacun a un valideur qui relit sa structure jusqu'à sa fin, et ceux qui n'écrivent nulle part leur longueur (texte, contenu chiffré, flux nus) sont rendus « fin estimée ». La liste, et celle des formats que seul leur nom fait reconnaître, sont à la fin du catalogue.
- **Éléments de navigation web** (`crates/engine/src/browser`). Les bases des navigateurs sont des variantes de SQLite reconnues à leurs tables, les sessions de Firefox des variantes de jsonlz4, les sessions de Chromium reconnues à leur signature `SNSS`, les favoris de Chromium des variantes de JSON, les favoris exportés et les cookies.txt des variantes de HTML et de texte : une copie renommée ou déplacée est lue comme à sa place, et le traitement l'examine dès que son type est identifié. Le chemin dit encore le navigateur et l'utilisateur quand il le peut ; à défaut, le dossier le plus proche qui porte le nom d'un navigateur (« Sauvegardes/Chrome 2023 », « firefox_ancien »), ou le nom du fichier lui-même. Le traitement examine aussi tout fichier rangé sous un tel dossier, où qu'il soit, et les fichiers au nom évocateur (« bookmarks », « historique »…) : ceux qui ne sont d'aucun format de cette table y sont lus pour les adresses qu'ils contiennent. Les caches de Chromium (par blocs, « simple ») et de Firefox (cache2) ne sont pas des types de fichiers : ils sont reconnus comme dossiers, à leurs fichiers d'index et d'entrées. Navigateurs mobiles : Chrome et Samsung Internet sous Android, Safari sous iOS, Firefox pour Android.
- **Pair à pair** (`crates/engine/src/p2p`). Les fichiers des logiciels de partage forment la catégorie « Pair à pair (P2P) » : torrents, reprises et réglages des clients BitTorrent, fichiers d'eMule, d'aMule et de Kademlia, collections et listes de liens eD2k ou magnet, fichiers de Shareaza, d'Ares Galaxy, de LimeWire, de DC++, de Deluge. Leur nom est souvent trop répandu pour les désigner seul (`settings.dat`, `nodes.dat`, `downloads.dat`, `preferences.dat`, `settings.json`) : il ne vaut qu'avec le contenu qui va avec (format bencodé, structure vérifiée), jamais pour un fichier pas encore lu ou d'un autre format. Les fichiers en cours de téléchargement (`.!ut`, `.!bt`, `.!qB`, `.bc!`, `.az!`, `.!sync`, `.partial`, `.dctmp`, `.part`, `___ARESTRA___…`) gardent le format de leur contenu quand il est reconnu (une vidéo dont le début est arrivé reste une vidéo), sans que leur extension soit dite incohérente ; le filtre « Pair à pair » de l'application les montre aussi. L'onglet Fichier lit chacun de ces formats (voir l'aide de l'application, « Pair à pair »).
- **Analyse du système** (`crates/engine/src/os`). Pour chaque système (Windows, Linux, macOS, Android, iOS), un inventaire tiré de la table : les artefacts présents, par type, et les copies d'artefacts sensibles hors de leur emplacement habituel (ruches SAM, SECURITY et SYSTEM, NTDS.dit, vidages de mémoire, clés DPAPI, trousseaux…), signalées. Un fichier y entre à son contenu si son type a été identifié, sinon à son nom ou à une extension propre à un seul format.

## Lire le catalogue

- **Position** : en octets depuis le début du fichier (décimal, ou hexadécimal au-delà de 4 Kio) ; « fin − 512 » : 512 octets avant la fin.
- **Octets** : les suites d'au moins trois caractères imprimables entre guillemets, le reste en hexadécimal (`89 "PNG" 0D 0A 1A 0A`). `a + b` : toutes les parties doivent correspondre ; `a ou b` : l'une des variantes suffit.
- **Reconnaissance** :
  - *signature* : les octets suffisent ;
  - *signature et structure* : les octets, puis une vérification de ce qui les suit ;
  - *structure* : pas de signature fixe, une vérification seule (TAR ancien, OpenPGP binaire, DPAPI…) ;
  - *signature lointaine* : hors de l'en-tête ;
  - *variante de X* : reconnue une fois X reconnu, par son contenu, son nom ou, si le contenu ne permet pas de trancher (répertoire hors de portée), son extension ;
  - *contenu textuel* : par l'analyse du texte ;
  - *nom* : nom de fichier typique ;
  - *emplacement* : éléments des navigateurs, reconnus à leur chemin dans le profil (voir `browser::recognize`) ; « structure, emplacement » : aussi à leur contenu, hors de leur profil ou renommés ;
  - *extension seule* : aucune marque dans le contenu.
- Un format propre à plusieurs systèmes (ceux d'Apple, par exemple) figure sous chacun d'eux. Les formats communs à tous sont regroupés à la fin, par catégorie.

## Limites

- **Une signature n'atteste pas l'intégrité.** Un fichier tronqué ou altéré garde sa signature : l'identification dit ce qu'il prétend être, le lecteur du format dit s'il se lit.
- **Formats sans aucune marque**, reconnus au mieux à leur nom ou à leur extension : `pagefile.sys` et `swapfile.sys`, un `hiberfil.sys` remis à zéro après la reprise, `$UsnJrnl:$J`, les conteneurs VeraCrypt et TrueCrypt (que l'entropie présume chiffrés), les bases WhatsApp `crypt12` à `crypt15`, les bases SQLCipher (Signal…), qui n'ont pas l'en-tête SQLite.
- **Pas encore reconnus** :
  - tables LevelDB et IndexedDB (marque en fin de fichier seulement) ;
  - traces ETW (`.etl`) ;
  - données protobuf nues (statistiques d'usage Android, contenu des flux Biome) ;
  - onglets du Bloc-notes de Windows 11 (`TabState`, marque de deux octets trop faible) ;
  - fichiers `timesync` du journal unifié ;
  - paquets d'images Apple (`.sparsebundle`, qui sont des dossiers).
- **Pair à pair, formats non décodés** : les fichiers d'Ares Galaxy (chiffrés), de LimeWire et de FrostWire (objets Java sérialisés), de Shareaza (objets MFC) et l'état de Deluge (pickle de Python) sont reconnus à leur nom (et à leur marque quand ils en ont une), mais seules leurs chaînes lisibles sont montrées. Les index de Kademlia (`key_index.dat`, `src_index.dat`) contiennent ce que d'autres clients ont publié, pas ce que l'utilisateur a partagé.
- **Encapsulés** : un fichier FSEvents est un gzip. Il est reconnu comme gzip, et son contenu décompressé (`1SLD`, `2SLD`, `3SLD`) l'est comme journal FSEvents, une fois les objets enfants extraits.
- **Faux positifs** : un essai (`sig::tests::peu_de_faux_positifs_sur_du_bruit`) soumet 20 000 blocs aléatoires de 4 Kio, des zéros et des `FF`. Aucun n'a été reconnu à tort lors de cette passe (l'essai en tolère au plus un sur 2 000), ni sur les zéros ni sur les `FF`.
- **Vérifié ici** :
  - sur des fichiers réels : les 31 images d'essai de `tests/fixtures`, fabriquées par les outils d'origine (VMDK, QCOW2, VHDX, VDI, VHD fixe et dynamique, DMG, ext2/4, FAT, NTFS, GPT, MBR, ISO 9660, LUKS 1 et 2, E01, Ex01, AFF4). Elles sont reconnues sous leur nom et sous un nom neutre (essai `tests/signatures.rs`) ;
  - sur des fichiers produits par les outils d'un poste Linux : DOCX, APK, IPA, bases SQLite (dont un schéma réparti sur plusieurs pages), PKCS#12, certificat DER et PEM, messages GnuPG binaire et en armure, `openssl enc` brut et base64, MP3 sans balise ID3, AAC ADTS, flux H.264 brut, MPEG-TS, volume ext4. Ils ont été vérifiés pendant cette passe ; seuls les DOCX, APK, IPA et SQLite sont repris, sous forme fabriquée, dans les essais ;
  - sur les 44 650 fichiers de `/usr/share` d'un système Ubuntu : polices, PDF, PostScript, SVG, trousseaux GnuPG, curseurs X11, JAR, SWF ;
  - chaque famille de formats a en outre son échantillon fabriqué dans `sig/tests.rs`, d'après la description publiée du format ; les formats pair à pair, dans `p2p/tests.rs`, d'après les sources des logiciels qui les écrivent (eMule, libtorrent) ;
  - n'ont pas été vérifiés sur de vrais fichiers : les artefacts propres à Windows, macOS, iOS et Android (ruches, EVTX, Prefetch, SEGB, tracev3, ABX, images Android…). Ils ne le sont que par ces échantillons fabriqués. Les essais sur images réelles de ces systèmes (`OEXPLORE_FIXTURES`) restent à étendre.

## Ajouter un format

1. Ajouter une ligne à `crates/engine/src/sig/table.rs`, à sa place dans l'ordre. Elle vient avant tout format plus général dont la signature serait un préfixe de la sienne.
2. Ajouter une vérification de structure (`check.rs`) si la signature fait moins de quatre octets ou se rencontre ailleurs. Pour une variante, indiquer le format commun (`base`).
3. Ajouter un échantillon à `crates/engine/src/sig/tests.rs`.
4. Régénérer le catalogue : `OEXPLORE_REGEN_SIGNATURES=1 cargo test -p oexplore-engine concordance`.

Ne jamais renommer un type : le nom est enregistré dans les affaires. Un type renommé y perdrait son type, et seule sa catégorie resterait.

## Références

Les signatures viennent des descriptions publiées des formats :
- table des signatures de Gary Kessler, base `magic` de `file(1)` ;
- documentation des formats du projet libyal (libregf, libevtx, libevt, libesedb, libvshadow, libewf, liblnk, libolecf, libfsntfs, libfsapfs, libmodi) et spécifications de plaso et dfVFS ;
- spécifications ouvertes de Microsoft : [MS-CFB], [MS-PST], [MS-SHLLINK], [MS-EVEN6], format PE/COFF ;
- sources d'Android (AOSP) : `bootimg.h`, `sparse_format.h`, `liblp`, `avb`, `BinaryXmlSerializer`, `ResourceTypes.h` ;
- sources publiées par Apple : dyld, xnu, libarchive, LZFSE ;
- travaux sur les artefacts : Biome et SEGB (Cellebrite, D20 Forensics), journal unifié (Mandiant), journaux OneDrive (Y. Khatri), caches RDP (ANSSI, bmc-tools), forensics.wiki ;
- Volatility, pour les formats de mémoire (LiME, vidages Windows, fichier d'hibernation, états VMware) ;
- pair à pair : sources d'eMule 0.50a et de ses suites (`opcodes.h`, `packets.cpp`, `KnownFile.cpp`, `PartFile.cpp`, `ServerList.cpp`, `ClientCredits.cpp`, `Friend.cpp`, `KnownFileList.cpp`, `SearchList.cpp`, `SHAHashSet.cpp`, `Collection.cpp`, `kademlia/`), propositions BitTorrent (BEP 3, 5, 9, 12, 17, 19, 23, 27, 47, 52), documentation des reprises de libtorrent.

## Catalogue

<!-- catalogue : début (tiré de la table des signatures ; ne pas modifier à la main) -->
438 formats et variantes ; 379 se reconnaissent au contenu (signature, signature lointaine ou structure), les autres à leur format commun, au texte, au nom, à l'emplacement ou à l'extension.

### Windows (95 formats)

| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|---|
| `Curseur Windows` | Images | `0 : 00 00 02 00` | signature et structure | .cur |
| `Curseur animé Windows` | Images | `0 : "RIFF"` + `8 : "ACON"` | signature | .ani |
| `Métafichier Windows (WMF)` | Images | `0 : D7 CD C6 9A` | signature | .wmf |
| `Métafichier amélioré (EMF)` | Images | `0 : 01 00 00 00` + `40 : " EMF"` | signature | .emf |
| `XPS` | Documents | — | variante de `ZIP` : structure | .xps, .oxps |
| `Aide HTML compilée (CHM)` | Documents | `0 : "ITSF" 03 00 00 00` | signature | .chm |
| `Aide Windows (HLP)` | Documents | `0 : 3F 5F 03 00` | signature | .hlp |
| `Outlook Express (DBX)` | Courriels | `0 : CF AD 12 FE C5 FD 74 6F` ou `0 : CF AD 12 FE C6 FD 74 6F` | signature | .dbx |
| `Saisie semi-automatique Outlook (NK2)` | Courriels | `0 : 0D F0 AD BA` | signature | .nk2 |
| `Index IE (index.dat)` | Éléments de navigation web | `0 : "Client UrlCache MMF Ver "` | signature, emplacement | — |
| `WebCache IE / Edge (ESE)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Cookie Internet Explorer` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Favoris Edge ancien (spartan.edb)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Onglets Internet Explorer (Recovery)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Reprise uTorrent / BitTorrent (resume.dat)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : structure, nom | `resume.dat*` |
| `Réglages et état uTorrent / BitTorrent (settings.dat, dht.dat, rss.dat)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : nom | `settings.dat*`, `dht.dat*`, `rss.dat*`, `dht_feed.dat*` |
| `eMule : identifiant de l'utilisateur (preferences.dat)` | Pair à pair (P2P) | — | structure, nom | `preferences.dat` |
| `Shareaza : téléchargement en cours (.sd)` | Pair à pair (P2P) | `0 : "SDL"` | signature et structure | .sd |
| `Shareaza : bibliothèque (Library1.dat, Library2.dat)` | Pair à pair (P2P) | — | nom | `library1.dat`, `library2.dat` |
| `Ares Galaxy : partages et téléchargements (ShareH.dat, ShareL.dat…)` | Pair à pair (P2P) | — | nom | `shareh.dat`, `sharel.dat`, `torrh.dat`, `phashidx.dat`, `phashidxtemp.dat` |
| `Ruche de registre` | Artefacts système | `0 : "regf"` | signature et structure | .hiv, .hve |
| `Journal de transactions de ruche` | Artefacts système | — | variante de `Ruche de registre` : structure | .log1, .log2 |
| `Ruche SAM` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche SECURITY` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche SYSTEM` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche SOFTWARE` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche DEFAULT` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche utilisateur (NTUSER.DAT)` | Artefacts système | — | variante de `Ruche de registre` : structure, nom | `ntuser.dat`, `ntuser.man` |
| `Ruche utilisateur (UsrClass.dat)` | Artefacts système | — | variante de `Ruche de registre` : structure, nom | `usrclass.dat` |
| `Ruche Amcache` | Artefacts système | — | variante de `Ruche de registre` : structure, nom | `amcache.hve` |
| `Ruche Syscache` | Artefacts système | — | variante de `Ruche de registre` : structure, nom | `syscache.hve` |
| `Magasin de démarrage (BCD)` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche COMPONENTS` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Ruche DRIVERS` | Artefacts système | — | variante de `Ruche de registre` : structure | — |
| `Journal d'événements (EVTX)` | Artefacts système | `0 : "ElfFile" 00` | signature | .evtx |
| `Fragment de journal EVTX` | Artefacts système | `0 : "ElfChnk" 00` | signature | — |
| `Journal d'événements ancien (EVT)` | Artefacts système | `0 : 30 00 00 00 "LfLe"` | signature | .evt |
| `Prefetch` | Artefacts système | `4 : "SCCA"` ou `0 : "MAM" 04` | signature | .pf |
| `Raccourci Windows` | Artefacts système | `0 : 4C 00 00 00 01 14 02 00` | signature | .lnk |
| `Liste de raccourcis (Jump List)` | Artefacts système | — | variante de `Office 97-2003 (OLE)` : structure | .automaticdestinations-ms |
| `Liste de raccourcis personnalisée (Jump List)` | Artefacts système | `0 : 02 00 00 00` | signature et structure | .customdestinations-ms |
| `Corbeille : fichier $I` | Artefacts système | `0 : 01 00 00 00 00 00 00 00` ou `0 : 02 00 00 00 00 00 00 00` | signature et structure, nom | `$i*` |
| `Corbeille Windows XP (INFO2)` | Artefacts système | — | nom | `info2` |
| `Cache de miniatures Windows` | Artefacts système | `0 : "CMMM"` | signature, nom | `thumbcache_*.db`, `iconcache_*.db` |
| `Miniatures Windows (Thumbs.db)` | Artefacts système | — | variante de `Office 97-2003 (OLE)` : structure, nom | `thumbs.db`, `ehthumbs.db`, `ehthumbs_vista.db` |
| `Pense-bêtes Windows 7 (StickyNotes.snt)` | Artefacts système | — | variante de `Office 97-2003 (OLE)` : nom | .snt, `stickynotes.snt` |
| `Table MFT (NTFS)` | Artefacts système | `0 : "FILE"` ou `0 : "BAAD"` | signature et structure, nom | `$mft`, `$mftmirr` |
| `Journal $LogFile (NTFS)` | Artefacts système | `0 : "RSTR"` ou `0 : "CHKD"` | signature et structure, nom | `$logfile` |
| `Index de dossier NTFS ($I30)` | Artefacts système | `0 : "INDX"` | signature et structure | — |
| `Journal des modifications ($UsnJrnl)` | Artefacts système | — | nom | `$usnjrnl*`, `$j` |
| `Cache bitmap RDP` | Artefacts système | `0 : "RDP8bmp" 00` | signature, nom | .bmc, `cache*.bin`, `bcache*.bmc` |
| `Journal OneDrive (ODL)` | Artefacts système | `0 : "EBFGONED"` | signature | .odl, .odlsent, .aodl |
| `Dépôt WMI (CIM)` | Artefacts système | — | nom | `objects.data`, `index.btr`, `mapping1.map`, `mapping2.map`, `mapping3.map` |
| `File d'attente BITS` | Artefacts système | `0 : 13 F7 2B C8 40 99 12 4A 9F 1A 3A AE BD 89 4E EA` | signature, nom | `qmgr0.dat`, `qmgr1.dat` |
| `Cache de compatibilité (RecentFileCache.bcf)` | Artefacts système | `0 : FE FF EE FF 11 22 33 44` | signature, nom | .bcf, `recentfilecache.bcf` |
| `Usage des ressources (SRUM)` | Artefacts système | — | variante de `Base ESE` : nom | `srudb.dat` |
| `Index Windows Search (Windows.edb)` | Artefacts système | — | variante de `Base ESE` : nom | `windows.edb` |
| `Annuaire Active Directory (NTDS.dit)` | Artefacts système | — | variante de `Base ESE` : nom | `ntds.dit` |
| `Historique Windows Update (DataStore.edb)` | Artefacts système | — | variante de `Base ESE` : nom | `datastore.edb` |
| `Accès utilisateurs Windows Server (UAL)` | Artefacts système | — | variante de `Base ESE` : nom | `current.mdb`, `systemidentity.mdb`, `{*}.mdb` |
| `File d'attente BITS (qmgr.db)` | Artefacts système | — | variante de `Base ESE` : nom | `qmgr.db` |
| `Tâche planifiée Windows (XML)` | Artefacts système | — | variante de `XML` : structure | — |
| `Profil Wi-Fi Windows (XML)` | Artefacts système | — | variante de `XML` : structure | — |
| `Fichier de réponses Windows (unattend.xml)` | Artefacts système | — | variante de `XML` : structure, nom | `unattend.xml`, `autounattend.xml`, `sysprep.xml` |
| `Export de registre (.reg)` | Artefacts système | — | variante de `Texte` : structure | .reg |
| `Marque de provenance (Zone.Identifier)` | Artefacts système | — | variante de `Texte` : structure, nom | `*:zone.identifier` |
| `Connexion Bureau à distance (.rdp)` | Artefacts système | — | variante de `Texte` : structure | .rdp |
| `Journal d'installation de pilotes (setupapi)` | Artefacts système | — | variante de `Texte` : structure, nom | `setupapi.dev.log`, `setupapi.app.log`, `setupapi.log` |
| `Historique PowerShell (PSReadLine)` | Artefacts système | — | variante de `Texte` : nom | `consolehost_history.txt` |
| `Rapport d'erreur Windows (.wer)` | Artefacts système | — | variante de `Texte` : extension | .wer |
| `Paquet d'application Windows (APPX, MSIX)` | Archives | — | variante de `ZIP` : structure | .appx, .msix, .appxbundle, .msixbundle |
| `Cabinet InstallShield` | Archives | `0 : "ISc("` | signature | .cab |
| `Compression MS-DOS (SZDD)` | Archives | `0 : "SZDD" 88 F0 27 33` | signature | — |
| `Image Windows (WIM, ESD)` | Archives | `0 : "MSWIM" 00 00 00` ou `0 : "WLPWM" 00 00 00` | signature | .wim, .esd, .swm |
| `Installateur Windows (MSI, MSP, MST)` | Exécutables | — | variante de `Office 97-2003 (OLE)` : structure | .msi, .msp, .mst |
| `Exécutable Windows (PE)` | Exécutables | `0 : "MZ"` | signature et structure | .exe, .dll, .sys, .scr, .ocx, .cpl, .efi, .drv, .mui, .winmd, .ax |
| `Assembly .NET (PE)` | Exécutables | — | variante de `Exécutable Windows (PE)` : structure | — |
| `Bibliothèque Windows (DLL)` | Exécutables | — | variante de `Exécutable Windows (PE)` : structure | — |
| `Pilote Windows (PE natif)` | Exécutables | — | variante de `Exécutable Windows (PE)` : structure | — |
| `Exécutable MS-DOS ou Windows 16 bits (MZ)` | Exécutables | `0 : "MZ"` | signature et structure | .exe, .dll, .drv, .sys |
| `Chronologie Windows (ActivitiesCache.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `activitiescache.db` |
| `Notifications Windows (wpndatabase.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `wpndatabase.db` |
| `Pense-bêtes Windows (plum.sqlite)` | Bases et journaux | — | variante de `SQLite` : nom | `plum.sqlite` |
| `Base ESE` | Bases et journaux | `4 : EF CD AB 89` | signature | .edb, .dit |
| `Base Access (MDB, ACCDB)` | Bases et journaux | `0 : 00 01 00 00 "Standard Jet DB" 00` ou `0 : 00 01 00 00 "Standard ACE DB" 00` | signature | .mdb, .accdb, .mde, .accde |
| `Cliché instantané de volume (VSS)` | Disques, volumes et mémoire | `0 : 6B 87 08 38 76 C1 48 4E B7 AE 04 04 6E 6C C7 52` | signature et structure | — |
| `Volume NTFS` | Disques, volumes et mémoire | `3 : "NTFS    "` | signature et structure | — |
| `Volume ReFS` | Disques, volumes et mémoire | `3 : "ReFS" 00 00 00 00` | signature | — |
| `Vidage mémoire Windows (complet ou noyau)` | Disques, volumes et mémoire | `0 : "PAGEDUMP"` ou `0 : "PAGEDU64"` | signature, nom | .dmp, `memory.dmp` |
| `Minividage Windows (minidump)` | Disques, volumes et mémoire | `0 : "MDMP" 93 A7` | signature | .dmp, .mdmp, .hdmp |
| `Fichier d'hibernation Windows` | Disques, volumes et mémoire | `0 : "hibr"` ou `0 : "HIBR"` ou `0 : "wake"` ou `0 : "WAKE"` | signature et structure, nom | .sys, `hiberfil.sys` |
| `Fichier d'échange Windows (pagefile.sys)` | Disques, volumes et mémoire | — | nom | `pagefile.sys`, `swapfile.sys` |
| `Volume BitLocker` | Chiffrement et clés | `3 : "-FVE-FS-"` | signature | — |
| `Objet chiffré DPAPI (Windows)` | Chiffrement et clés | — | structure | — |
| `Clé maîtresse DPAPI (Windows)` | Chiffrement et clés | — | structure | — |

### Linux (27 formats)

| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|---|
| `Curseur X11 (Xcursor)` | Images | `0 : "Xcur"` | signature | — |
| `Session rTorrent (.rtorrent, .libtorrent_resume)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : nom | .rtorrent, .libtorrent_resume, `*.torrent.rtorrent`, `*.torrent.libtorrent_resume` |
| `Journal systemd (journald)` | Artefacts système | `0 : "LPKSHHRH"` | signature | .journal, .journal~ |
| `Journal de connexions (utmp, wtmp, btmp)` | Artefacts système | — | structure, nom | `utmp`, `wtmp`, `btmp`, `utmpx`, `wtmpx`, `wtmp.*`, `btmp.*` |
| `Dernières connexions (lastlog)` | Artefacts système | — | nom | `lastlog` |
| `Documents récents (xbel)` | Artefacts système | — | variante de `XML` : structure, nom | .xbel, `recently-used.xbel` |
| `Comptes Unix (passwd, shadow, group)` | Artefacts système | — | variante de `Texte` : structure, nom | `passwd`, `shadow`, `group`, `gshadow`, `master.passwd`, `passwd-`, `shadow-` |
| `Historique du shell` | Artefacts système | — | variante de `Texte` : nom | `.bash_history`, `.zsh_history`, `.sh_history`, `.ash_history`, `fish_history`, `.python_history`, `.mysql_history`, `.psql_history`, `.sqlite_history`, `.lesshst`, `.viminfo`, `.node_repl_history` |
| `Clés SSH autorisées et hôtes connus` | Artefacts système | — | variante de `Texte` : nom | `authorized_keys`, `authorized_keys2`, `known_hosts`, `known_hosts.old` |
| `Journal système Unix (texte)` | Artefacts système | — | variante de `Texte` : nom | `syslog`, `auth.log`, `kern.log`, `daemon.log`, `system.log` |
| `Exécutable ELF` | Exécutables | `0 : 7F "ELF"` | signature | .so, .elf, .ko, .o, .axf, .oat, .odex |
| `Application AppImage` | Exécutables | — | variante de `Exécutable ELF` : structure | .appimage |
| `Noyau Linux (bzImage)` | Exécutables | `514 : "HdrS"` | signature, nom | `vmlinuz*`, `bzimage`, `kernel` |
| `Volume physique LVM` | Disques, volumes et mémoire | `512 : "LABELONE"` + `536 : "LVM2 001"` | signature | — |
| `Membre de grappe RAID Linux (md)` | Disques, volumes et mémoire | `0 : FC 4E 2B A9` ou `0x1000 : FC 4E 2B A9` | signature et structure, signature lointaine | — |
| `Volume ext2/3/4` | Disques, volumes et mémoire | `1080 : 53 EF` | signature et structure | — |
| `Volume XFS` | Disques, volumes et mémoire | `0 : "XFSB"` | signature et structure | — |
| `Volume Btrfs` | Disques, volumes et mémoire | `0x10040 : "_BHRfS_M"` | signature lointaine | — |
| `Volume F2FS` | Disques, volumes et mémoire | `1024 : 10 20 F5 F2` | signature | — |
| `Volume EROFS` | Disques, volumes et mémoire | `1024 : E2 E1 F5 E0` | signature | — |
| `Système de fichiers SquashFS` | Disques, volumes et mémoire | `0 : "hsqs"` ou `0 : "sqsh"` | signature et structure | .squashfs, .sfs, .snap |
| `Système de fichiers cramfs` | Disques, volumes et mémoire | `0 : 45 3D CD 28` ou `0 : 28 CD 3D 45` | signature | — |
| `Système de fichiers UBIFS` | Disques, volumes et mémoire | `0 : 31 18 10 06` ou `0 : "UBI#"` | signature | .ubi, .ubifs |
| `Espace d'échange Linux (swap)` | Disques, volumes et mémoire | `4086 : "SWAPSPACE2"` ou `4086 : "SWAP-SPACE"` ou `0x3FF6 : "SWAPSPACE2"` ou `0xFFF6 : "SWAPSPACE2"` | signature, signature lointaine | .swap |
| `Arborescence de périphériques (DTB)` | Disques, volumes et mémoire | `0 : D0 0D FE ED` | signature | .dtb, .dtbo |
| `Mémoire vive LiME` | Disques, volumes et mémoire | `0 : "EMiL"` | signature et structure | .lime |
| `Volume LUKS` | Chiffrement et clés | `0 : "LUKS" BA BE` | signature | .luks |

### macOS (59 formats)

| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|---|
| `Icônes Apple (ICNS)` | Images | `0 : "icns"` | signature | .icns |
| `Core Audio (CAF)` | Audio | `0 : "caff" 00 01` | signature | .caf |
| `Document iWork (Pages, Numbers, Keynote)` | Documents | — | variante de `ZIP` : structure | .pages, .numbers, .key |
| `Message Apple Mail (EMLX)` | Courriels | — | contenu textuel | .emlx |
| `Archive Outlook pour Mac (OLM)` | Courriels | — | variante de `ZIP` : extension | .olm |
| `Cookies WebKit (binarycookies)` | Éléments de navigation web | `0 : "cook" 00 00` | signature, emplacement | .binarycookies |
| `Historique Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Historique Safari (plist)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Favoris Safari` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Téléchargements Safari` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Favicons Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Base DuckDuckGo (macOS)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Session Safari (plist)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Onglets Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, nom, emplacement | `safaritabs.db` |
| `Cache WebKit (Cache.db)` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Reprise uTorrent / BitTorrent (resume.dat)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : structure, nom | `resume.dat*` |
| `Réglages et état uTorrent / BitTorrent (settings.dat, dht.dat, rss.dat)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : nom | `settings.dat*`, `dht.dat*`, `rss.dat*`, `dht_feed.dat*` |
| `Session rTorrent (.rtorrent, .libtorrent_resume)` | Pair à pair (P2P) | — | variante de `Données bencodées (BitTorrent)` : nom | .rtorrent, .libtorrent_resume, `*.torrent.rtorrent`, `*.torrent.libtorrent_resume` |
| `Liste de propriétés binaire (bplist)` | Artefacts système | `0 : "bplist"` | signature | .plist, .bplist |
| `Archive NSKeyedArchiver (plist)` | Artefacts système | — | variante de `Liste de propriétés binaire (bplist)` : structure | .sfl, .sfl2, .sfl3 |
| `Réglages de dossier Finder (.DS_Store)` | Artefacts système | `0 : 00 00 00 01 "Bud1"` | signature, nom | `.ds_store` |
| `Journal FSEvents` | Artefacts système | `0 : "1SLD"` ou `0 : "2SLD"` ou `0 : "3SLD"` | signature | — |
| `Journal unifié Apple (tracev3)` | Artefacts système | `0 : 00 10 00 00 11 00 00 00` | signature | .tracev3 |
| `Chaînes du journal unifié (uuidtext)` | Artefacts système | `0 : 99 88 77 66` | signature | — |
| `Cache de chaînes du journal unifié (dsc)` | Artefacts système | `0 : "hcsd"` | signature | — |
| `Journal ASL (macOS ancien)` | Artefacts système | `0 : "ASL DB" 00` | signature | .asl |
| `Index Spotlight (store.db)` | Artefacts système | `0 : "8tsd"` | signature, nom | `store.db`, `.store.db` |
| `Flux Biome (SEGB)` | Artefacts système | `0 : "SEGB"` ou `52 : "SEGB"` | signature | .segb |
| `Rapport de plantage Apple (.ips)` | Artefacts système | — | variante de `JSON` : extension | .ips |
| `Liste de propriétés XML (plist)` | Artefacts système | — | variante de `XML` : structure | .plist |
| `Comptes Unix (passwd, shadow, group)` | Artefacts système | — | variante de `Texte` : structure, nom | `passwd`, `shadow`, `group`, `gshadow`, `master.passwd`, `passwd-`, `shadow-` |
| `Historique du shell` | Artefacts système | — | variante de `Texte` : nom | `.bash_history`, `.zsh_history`, `.sh_history`, `.ash_history`, `fish_history`, `.python_history`, `.mysql_history`, `.psql_history`, `.sqlite_history`, `.lesshst`, `.viminfo`, `.node_repl_history` |
| `Clés SSH autorisées et hôtes connus` | Artefacts système | — | variante de `Texte` : nom | `authorized_keys`, `authorized_keys2`, `known_hosts`, `known_hosts.old` |
| `Journal système Unix (texte)` | Artefacts système | — | variante de `Texte` : nom | `syslog`, `auth.log`, `kern.log`, `daemon.log`, `system.log` |
| `LZFSE (Apple)` | Archives | `0 : "bvx2"` ou `0 : "bvx1"` ou `0 : "bvxn"` ou `0 : "bvx-"` | signature | .lzfse |
| `Archive XAR (paquet macOS)` | Archives | `0 : "xar!"` | signature | .xar, .pkg, .xip |
| `Apple Archive (AAR)` | Archives | `0 : "AA01"` ou `0 : "YAA1"` | signature | .aar, .yaa |
| `Exécutable Mach-O` | Exécutables | `0 : CF FA ED FE` ou `0 : CE FA ED FE` ou `0 : FE ED FA CF` ou `0 : FE ED FA CE` | signature | .dylib, .bundle, .kext |
| `Bibliothèque Mach-O (dylib)` | Exécutables | — | variante de `Exécutable Mach-O` : structure | .dylib |
| `Exécutable Mach-O universel` | Exécutables | `0 : CA FE BA BE` | signature et structure | — |
| `Cache partagé dyld (Apple)` | Exécutables | `0 : "dyld_v1"` | signature, nom | `dyld_shared_cache_*` |
| `Micrologiciel Apple (IMG4, IM4P)` | Exécutables | `0 : 30` | signature et structure | .img4, .im4p, .im4m |
| `Messages Apple (sms.db, chat.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `sms.db`, `chat.db` |
| `Photothèque Apple (Photos.sqlite)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `photos.sqlite` |
| `Activité Apple (KnowledgeC)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `knowledgec.db` |
| `Interactions Apple (interactionC)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `interactionc.db` |
| `Notes Apple (NoteStore)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `notestore.sqlite` |
| `Téléchargements macOS (QuarantineEvents)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `com.apple.launchservices.quarantineeventsv2` |
| `Autorisations macOS (TCC.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `tcc.db` |
| `Vidage mémoire Mach-O (core)` | Disques, volumes et mémoire | — | variante de `Exécutable Mach-O` : structure | .core |
| `Disque virtuel Parallels (HDD)` | Disques, volumes et mémoire | `0 : "WithoutFreeSpace"` ou `0 : "WithouFreSpacExt"` | signature | .hdd, .hds |
| `Image disque Apple (DMG)` | Disques, volumes et mémoire | `fin − 512 : "koly"` | signature lointaine | .dmg |
| `Image disque Apple clairsemée (sparseimage)` | Disques, volumes et mémoire | `0 : "sprs"` | signature | .sparseimage |
| `Carte de partitions Apple (APM)` | Disques, volumes et mémoire | `0 : "ER"` + `512 : 50 4D 00 00` | signature | — |
| `Volume HFS+` | Disques, volumes et mémoire | `1024 : 48 2B 00 04` ou `1024 : 48 58 00 05` | signature | — |
| `Conteneur APFS` | Disques, volumes et mémoire | `32 : "NXSB"` | signature et structure | — |
| `Image de veille macOS (sleepimage)` | Disques, volumes et mémoire | — | nom | `sleepimage` |
| `Image disque Apple chiffrée` | Chiffrement et clés | `0 : "encrcdsa"` ou `fin − 512 : "cdsaencr"` | signature, signature lointaine | — |
| `Trousseau Apple (keychain)` | Chiffrement et clés | `0 : "kych"` | signature | .keychain, .keychain-db |

### Android (37 formats)

| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|---|
| `Audio SILK` | Audio | `0 : "#!SILK_V3"` ou `1 : "#!SILK_V3"` | signature | .silk, .slk |
| `Préférences Android (shared_prefs)` | Artefacts système | — | variante de `XML` : structure | — |
| `XML binaire Android (ABX)` | Artefacts système | `0 : "ABX" 00` | signature | .xml |
| `Sauvegarde Android (adb backup)` | Archives | `0 : "ANDROID BACKUP" 0A` | signature | .ab |
| `Android (APK)` | Archives | — | variante de `ZIP` : structure | .apk, .apks, .xapk |
| `Android App Bundle (AAB)` | Archives | — | variante de `ZIP` : structure | .aab |
| `Exécutable ELF` | Exécutables | `0 : 7F "ELF"` | signature | .so, .elf, .ko, .o, .axf, .oat, .odex |
| `Code Android compilé (OAT, ODEX)` | Exécutables | — | variante de `Exécutable ELF` : extension | .oat, .odex |
| `Dalvik (DEX)` | Exécutables | `0 : "dex" 0A` | signature et structure | .dex |
| `Dalvik optimisé (ODEX)` | Exécutables | `0 : "dey" 0A` | signature | .odex |
| `Dalvik vérifié (VDEX)` | Exécutables | `0 : "vdex"` | signature | .vdex |
| `Image ART Android` | Exécutables | `0 : "art" 0A` | signature et structure | .art |
| `SMS et MMS Android (mmssms.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `mmssms.db` |
| `Contacts Android (contacts2.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `contacts2.db` |
| `Journal d'appels Android (calllog.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `calllog.db` |
| `WhatsApp Android (msgstore.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `msgstore.db` |
| `Contacts WhatsApp (wa.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `wa.db` |
| `Telegram (cache4.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `cache4.db` |
| `Base Realm` | Bases et journaux | `16 : "T-DB"` | signature | .realm |
| `Volume ext2/3/4` | Disques, volumes et mémoire | `1080 : 53 EF` | signature et structure | — |
| `Volume F2FS` | Disques, volumes et mémoire | `1024 : 10 20 F5 F2` | signature | — |
| `Volume EROFS` | Disques, volumes et mémoire | `1024 : E2 E1 F5 E0` | signature | — |
| `Système de fichiers SquashFS` | Disques, volumes et mémoire | `0 : "hsqs"` ou `0 : "sqsh"` | signature et structure | .squashfs, .sfs, .snap |
| `Système de fichiers cramfs` | Disques, volumes et mémoire | `0 : 45 3D CD 28` ou `0 : 28 CD 3D 45` | signature | — |
| `Système de fichiers UBIFS` | Disques, volumes et mémoire | `0 : 31 18 10 06` ou `0 : "UBI#"` | signature | .ubi, .ubifs |
| `Image clairsemée Android (sparse)` | Disques, volumes et mémoire | `0 : 3A FF 26 ED` | signature | .simg |
| `Image d'amorçage Android (boot.img)` | Disques, volumes et mémoire | `0 : "ANDROID!"` ou `0 : "VNDRBOOT"` | signature | — |
| `Métadonnées de vérification Android (vbmeta)` | Disques, volumes et mémoire | `0 : "AVB0"` | signature | — |
| `Arborescence de périphériques Android (dtbo)` | Disques, volumes et mémoire | `0 : D7 B7 AB 1E` | signature | — |
| `Arborescence de périphériques (DTB)` | Disques, volumes et mémoire | `0 : D0 0D FE ED` | signature | .dtb, .dtbo |
| `Mise à jour Android (payload.bin)` | Disques, volumes et mémoire | `0 : "CrAU"` | signature, nom | `payload.bin` |
| `Partition dynamique Android (super.img)` | Disques, volumes et mémoire | `0x1000 : "gDla"` | signature lointaine | — |
| `Mémoire vive LiME` | Disques, volumes et mémoire | `0 : "EMiL"` | signature et structure | .lime |
| `Base WhatsApp chiffrée (crypt12 à crypt15)` | Chiffrement et clés | — | extension seule | .crypt12, .crypt14, .crypt15 |
| `Schéma de verrouillage Android (ancien format)` | Chiffrement et clés | — | nom | `gesture.key`, `password.key` |
| `Ressources Android (resources.arsc)` | Autres | `0 : 02 00 0C 00` | signature et structure | .arsc |
| `XML compilé Android (AXML)` | Autres | `0 : 03 00 08 00` | signature et structure | .xml |

### iOS (44 formats)

| Format | Catégorie | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|---|
| `PNG Apple (CgBI)` | Images | `12 : "CgBI"` | variante de `PNG` : signature | — |
| `Audio SILK` | Audio | `0 : "#!SILK_V3"` ou `1 : "#!SILK_V3"` | signature | .silk, .slk |
| `Core Audio (CAF)` | Audio | `0 : "caff" 00 01` | signature | .caf |
| `Document iWork (Pages, Numbers, Keynote)` | Documents | — | variante de `ZIP` : structure | .pages, .numbers, .key |
| `Cookies WebKit (binarycookies)` | Éléments de navigation web | `0 : "cook" 00 00` | signature, emplacement | .binarycookies |
| `Historique Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Historique Safari (plist)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Favoris Safari` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Téléchargements Safari` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Favicons Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Session Safari (plist)` | Éléments de navigation web | — | emplacement (profil du navigateur) | — |
| `Onglets Safari` | Éléments de navigation web | — | variante de `SQLite` : structure, nom, emplacement | `safaritabs.db` |
| `Cache WebKit (Cache.db)` | Éléments de navigation web | — | variante de `SQLite` : structure, emplacement | — |
| `Liste de propriétés binaire (bplist)` | Artefacts système | `0 : "bplist"` | signature | .plist, .bplist |
| `Archive NSKeyedArchiver (plist)` | Artefacts système | — | variante de `Liste de propriétés binaire (bplist)` : structure | .sfl, .sfl2, .sfl3 |
| `Journal unifié Apple (tracev3)` | Artefacts système | `0 : 00 10 00 00 11 00 00 00` | signature | .tracev3 |
| `Chaînes du journal unifié (uuidtext)` | Artefacts système | `0 : 99 88 77 66` | signature | — |
| `Cache de chaînes du journal unifié (dsc)` | Artefacts système | `0 : "hcsd"` | signature | — |
| `Index Spotlight (store.db)` | Artefacts système | `0 : "8tsd"` | signature, nom | `store.db`, `.store.db` |
| `Flux Biome (SEGB)` | Artefacts système | `0 : "SEGB"` ou `52 : "SEGB"` | signature | .segb |
| `Inventaire de sauvegarde iOS (Manifest.mbdb)` | Artefacts système | `0 : "mbdb" 05 00` | signature, nom | .mbdb, `manifest.mbdb` |
| `Rapport de plantage Apple (.ips)` | Artefacts système | — | variante de `JSON` : extension | .ips |
| `Liste de propriétés XML (plist)` | Artefacts système | — | variante de `XML` : structure | .plist |
| `Application iOS (IPA)` | Archives | — | variante de `ZIP` : structure | .ipa |
| `Carte Apple Wallet (pkpass)` | Archives | — | variante de `ZIP` : structure | .pkpass |
| `LZFSE (Apple)` | Archives | `0 : "bvx2"` ou `0 : "bvx1"` ou `0 : "bvxn"` ou `0 : "bvx-"` | signature | .lzfse |
| `Apple Archive (AAR)` | Archives | `0 : "AA01"` ou `0 : "YAA1"` | signature | .aar, .yaa |
| `Exécutable Mach-O` | Exécutables | `0 : CF FA ED FE` ou `0 : CE FA ED FE` ou `0 : FE ED FA CF` ou `0 : FE ED FA CE` | signature | .dylib, .bundle, .kext |
| `Bibliothèque Mach-O (dylib)` | Exécutables | — | variante de `Exécutable Mach-O` : structure | .dylib |
| `Exécutable Mach-O universel` | Exécutables | `0 : CA FE BA BE` | signature et structure | — |
| `Cache partagé dyld (Apple)` | Exécutables | `0 : "dyld_v1"` | signature, nom | `dyld_shared_cache_*` |
| `Micrologiciel Apple (IMG4, IM4P)` | Exécutables | `0 : 30` | signature et structure | .img4, .im4p, .im4m |
| `Messages Apple (sms.db, chat.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `sms.db`, `chat.db` |
| `Appels iOS (CallHistory)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `callhistory.storedata`, `call_history.db` |
| `Contacts iOS (AddressBook)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `addressbook.sqlitedb` |
| `Photothèque Apple (Photos.sqlite)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `photos.sqlite` |
| `Activité Apple (KnowledgeC)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `knowledgec.db` |
| `Interactions Apple (interactionC)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `interactionc.db` |
| `Notes Apple (NoteStore)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `notestore.sqlite` |
| `WhatsApp iOS (ChatStorage)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `chatstorage.sqlite` |
| `Inventaire de sauvegarde iOS (Manifest.db)` | Bases et journaux | — | variante de `SQLite` : structure, nom | `manifest.db` |
| `Base Realm` | Bases et journaux | `16 : "T-DB"` | signature | .realm |
| `Conteneur APFS` | Disques, volumes et mémoire | `32 : "NXSB"` | signature et structure | — |
| `Base WhatsApp chiffrée (crypt12 à crypt15)` | Chiffrement et clés | — | extension seule | .crypt12, .crypt14, .crypt15 |

### Toutes plateformes (228 formats)

#### Images

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `JPEG` | `0 : FF D8 FF` | signature | .jpg, .jpeg, .jpe, .jfif |
| `PNG` | `0 : 89 "PNG" 0D 0A 1A 0A` | signature | .png |
| `GIF` | `0 : "GIF87a"` ou `0 : "GIF89a"` | signature | .gif |
| `WebP` | `0 : "RIFF"` + `8 : "WEBP"` | signature | .webp |
| `HEIF / AVIF` | `4 : "ftypheic"` ou `4 : "ftypheix"` ou `4 : "ftyphevc"` ou `4 : "ftyphevx"` ou `4 : "ftypheim"` ou `4 : "ftypheis"` ou `4 : "ftypmif1"` ou `4 : "ftypmsf1"` ou `4 : "ftypavif"` ou `4 : "ftypavis"` | signature | .heic, .heif, .avif, .hif |
| `Canon RAW 3 (CR3)` | `4 : "ftypcrx "` | signature | .cr3 |
| `JPEG 2000` | `0 : 00 00 00 0C "jP  " 0D 0A 87 0A` ou `0 : FF 4F FF 51` | signature | .jp2, .j2k, .jpf, .jpx, .jpm, .j2c |
| `JPEG XL` | `0 : 00 00 00 0C "JXL " 0D 0A 87 0A` ou `0 : FF 0A` | signature et structure | .jxl |
| `JPEG XR (HD Photo)` | `0 : 49 49 BC 01` | signature | .jxr, .wdp, .hdp |
| `TIFF` | `0 : "II*" 00` ou `0 : 4D 4D 00 2A` | signature | .tif, .tiff, .dng, .nef, .nrw, .arw, .srw, .pef, .3fr, .erf, .kdc, .dcr, .mos, .iiq, .rwl |
| `Canon RAW 2 (CR2)` | `0 : "II*" 00` + `8 : 43 52 02 00` | variante de `TIFF` : signature | .cr2 |
| `BigTIFF` | `0 : "II+" 00` ou `0 : 4D 4D 00 2B` | signature | .tif, .tiff, .btf |
| `Olympus RAW (ORF)` | `0 : "IIRO"` ou `0 : "IIRS"` ou `0 : "MMOR"` | signature | .orf |
| `Panasonic RAW (RW2)` | `0 : "IIU" 00` | signature | .rw2 |
| `Fujifilm RAW (RAF)` | `0 : "FUJIFILMCCD-RAW "` | signature | .raf |
| `Canon RAW (CRW)` | `0 : 49 49 1A 00 00 00 "HEAPCCDR"` | signature | .crw |
| `BMP` | `0 : "BM"` + `6 : 00 00 00 00` | signature et structure | .bmp, .dib |
| `Photoshop` | `0 : "8BPS" 00 01` ou `0 : "8BPS" 00 02` | signature | .psd, .psb |
| `Icône` | `0 : 00 00 01 00` + `10 : 01 00` ou `0 : 00 00 01 00` + `10 : 00 00` | signature et structure | .ico |
| `Image GIMP (XCF)` | `0 : "gimp xcf "` | signature | .xcf |
| `OpenEXR` | `0 : "v/1" 01` | signature | .exr |
| `DirectDraw Surface (DDS)` | `0 : "DDS "` | signature et structure | .dds |
| `QOI` | `0 : "qoif"` | signature | .qoi |
| `Netpbm (PBM, PGM, PPM)` | `0 : 50` | signature et structure | .pbm, .pgm, .ppm, .pnm, .pam |
| `SVG` | — | contenu textuel | .svg |

#### Vidéos

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `AVI` | `0 : "RIFF"` + `8 : "AVI "` | signature | .avi |
| `Vidéo CD (RIFF CDXA)` | `0 : "RIFF"` + `8 : "CDXA"` | signature | — |
| `3GP` | `4 : "ftyp3g"` | signature | .3gp, .3g2 |
| `QuickTime` | `4 : "ftypqt"` ou `4 : "moov"` ou `4 : "mdat"` ou `4 : "wide"` | signature | .mov, .qt |
| `MP4` | `4 : "ftyp"` | signature | .mp4, .m4v, .f4v |
| `Matroska / WebM` | `0 : 1A 45 DF A3` | signature | .mkv, .webm, .mka, .mk3d |
| `Flash Video` | `0 : "FLV" 01` | signature | .flv |
| `Animation Flash (SWF)` | `0 : "FWS"` ou `0 : "CWS"` ou `0 : "ZWS"` | signature | .swf |
| `Windows Media` | `0 : 30 26 B2 75 8E 66 CF 11` | signature | .wmv, .wma, .asf |
| `RealMedia` | `0 : ".RMF"` | signature | .rm, .rmvb, .ra |
| `MPEG` | `0 : 00 00 01 BA` ou `0 : 00 00 01 B3` | signature | .mpg, .mpeg, .vob, .m2p, .m2v, .m1v, .mpv |
| `MXF` | `0 : 06 0E 2B 34 02 05 01 01 0D 01 02 01 01 02` | signature | .mxf |
| `Vidéo DV` | `0 : 1F 07 00` | signature et structure | .dv, .dif |
| `Vidéo IVF` | `0 : "DKIF" 00 00 20 00` | signature | .ivf |
| `MPEG-TS` | `0 : 47` + `188 : 47` + `376 : 47` ou `4 : 47` + `196 : 47` + `388 : 47` | signature | .ts, .mts, .m2ts, .tod, .trp |
| `Vidéosurveillance Dahua (DAV)` | `0 : "DHAV"` ou `0 : "DAHUA"` | signature | .dav |
| `Vidéosurveillance Hikvision` | `0 : "IMKH"` | signature | .mp4, .hik |
| `Flux vidéo H.265 brut` | `0 : 00 00 00 01 40 01` | signature | .h265, .hevc, .265 |
| `Flux vidéo H.264 brut` | `0 : 00 00 00 01` | signature et structure | .h264, .264, .avc |
| `Flux vidéo MPEG-4 Part 2 brut` | `0 : 00 00 01 B0` ou `0 : 00 00 01 00 00 00 01` | signature et structure | .m4v, .cmp, .m4e |
| `Vidéo Ogg (Theora)` | — | variante de `Ogg` : structure | .ogv |
| `Vidéo Ogg (VP8)` | — | variante de `Ogg` : structure | .ogv |

#### Audio

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `WAV` | `0 : "RIFF"` + `8 : "WAVE"` ou `0 : "RF64"` + `8 : "WAVE"` | signature | .wav |
| `Voix Qualcomm (QCP)` | `0 : "RIFF"` + `8 : "QLCM"` | signature | .qcp |
| `MIDI (RIFF)` | `0 : "RIFF"` + `8 : "RMID"` | signature | .rmi |
| `M4A` | `4 : "ftypM4A"` ou `4 : "ftypM4B"` ou `4 : "ftypM4P"` | signature | .m4a, .m4b, .m4p, .m4r |
| `MP3` | `0 : "ID3"` ou `0 : FF FB` ou `0 : FF F3` ou `0 : FF F2` ou `0 : FF FA` | signature et structure | .mp3 |
| `AAC` | `0 : FF F1` ou `0 : FF F9` | signature et structure | .aac |
| `FLAC` | `0 : "fLaC"` | signature | .flac |
| `Ogg` | `0 : "OggS"` | signature | .ogg, .oga, .ogv, .opus, .spx |
| `MIDI` | `0 : "MThd"` | signature | .mid, .midi |
| `AMR` | `0 : "#!AMR"` | signature | .amr, .awb |
| `AIFF` | `0 : "FORM"` + `8 : "AIFF"` ou `0 : "FORM"` + `8 : "AIFC"` | signature | .aif, .aiff, .aifc |
| `Audio Sun (AU)` | `0 : ".snd"` | signature | .au, .snd |
| `Monkey's Audio (APE)` | `0 : "MAC "` | signature | .ape |
| `WavPack` | `0 : "wvpk"` | signature | .wv |

#### Documents

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `PDF` | `0 : "%PDF-"` (précédée d'au plus 1024 octets) | signature | .pdf, .ai |
| `PostScript` | `0 : "%!PS"` | signature | .ps, .eps, .ai |
| `PostScript encapsulé (EPS binaire)` | `0 : C5 D0 D3 C6` | signature | .eps |
| `Office 97-2003 (OLE)` | `0 : D0 CF 11 E0 A1 B1 1A E1` | signature | — |
| `Document Office protégé par mot de passe` | — | variante de `Office 97-2003 (OLE)` : structure | .docx, .docm, .xlsx, .xlsm, .xlsb, .pptx, .pptm |
| `Word 97-2003` | — | variante de `Office 97-2003 (OLE)` : structure | .doc |
| `Excel 97-2003` | — | variante de `Office 97-2003 (OLE)` : structure | .xls, .xlt, .xla |
| `PowerPoint 97-2003` | — | variante de `Office 97-2003 (OLE)` : structure | .ppt, .pps |
| `Visio (VSD)` | — | variante de `Office 97-2003 (OLE)` : structure | .vsd, .vss, .vst |
| `Publisher` | — | variante de `Office 97-2003 (OLE)` : structure | .pub |
| `RTF` | `0 : "{\rtf"` | signature | .rtf |
| `Word (DOCX)` | — | variante de `ZIP` : structure | .docx, .docm, .dotx, .dotm |
| `Excel (XLSX)` | — | variante de `ZIP` : structure | .xlsx, .xlsm, .xltx, .xltm, .xlsb, .xlam |
| `PowerPoint (PPTX)` | — | variante de `ZIP` : structure | .pptx, .pptm, .ppsx, .ppsm, .potx |
| `Visio (VSDX)` | — | variante de `ZIP` : structure | .vsdx, .vsdm, .vssx, .vstx |
| `OpenDocument` | — | variante de `ZIP` : structure | .odt, .ods, .odp, .odg, .odf, .ott, .ots, .otp |
| `EPUB` | — | variante de `ZIP` : structure | .epub |
| `OneNote` | `0 : E4 "R\{" 8C D8 A7 4D AE B1 53 78 D0 29 96 D3` | signature | .one, .onetoc2 |
| `WordPerfect` | `0 : FF "WPC"` | signature | .wpd, .wp, .wp5, .wp6 |
| `Livre Mobipocket (MOBI, AZW)` | `60 : "BOOKMOBI"` | signature | .mobi, .azw, .azw3, .prc |
| `DjVu` | `0 : "AT&TFORM"` + `12 : "DJVU"` ou `0 : "AT&TFORM"` + `12 : "DJVM"` | signature | .djvu, .djv |
| `Dessin AutoCAD (DWG)` | `0 : "AC10"` ou `0 : "AC1."` | signature et structure | .dwg |
| `Carte KML` | — | variante de `XML` : structure | .kml |
| `Contact vCard` | — | variante de `Texte` : structure | .vcf, .vcard |
| `Agenda iCalendar` | — | variante de `Texte` : structure | .ics, .ical, .ifb |

#### Courriels

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Outlook PST` | `0 : "!BDN"` + `8 : "SM"` | signature | .pst |
| `Outlook OST` | `0 : "!BDN"` + `8 : "SO"` | signature | .ost |
| `Outlook (PST/OST)` | `0 : "!BDN"` | signature | .pst, .ost |
| `Message EML` | — | contenu textuel | .eml |
| `Boîte mbox` | — | contenu textuel | .mbox, .mbx |
| `Message Outlook (MSG)` | — | variante de `Office 97-2003 (OLE)` : structure | .msg, .oft |
| `Lotus Notes (NSF)` | `0 : 1A 00 00 04 00 00` | signature | .nsf, .ntf |

#### Éléments de navigation web

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Raccourci Internet (.url)` | — | emplacement (profil du navigateur) | .url |
| `Historique Chromium` | — | variante de `SQLite` : structure, emplacement | — |
| `Favoris Chromium` | — | variante de `JSON` : structure, emplacement | — |
| `Favicons Chromium` | — | variante de `SQLite` : structure, emplacement | — |
| `Cookies Chromium` | — | variante de `SQLite` : structure, emplacement | — |
| `Sites fréquents Chromium` | — | variante de `SQLite` : structure, emplacement | — |
| `Raccourcis d'adresse Chromium` | — | variante de `SQLite` : structure, emplacement | — |
| `Historique et favoris Firefox` | — | variante de `SQLite` : structure, emplacement | — |
| `Favicons Firefox` | — | variante de `SQLite` : structure, emplacement | — |
| `Cookies Firefox` | — | variante de `SQLite` : structure, emplacement | — |
| `Téléchargements Firefox (ancien)` | — | variante de `SQLite` : structure, emplacement | — |
| `Session Firefox` | — | variante de `LZ4 Mozilla (jsonlz4)` : structure, emplacement | — |
| `Sauvegarde des favoris Firefox` | — | variante de `LZ4 Mozilla (jsonlz4)` : structure, emplacement | — |
| `Session Chromium (onglets)` | `0 : "SNSS"` | signature et structure, emplacement | — |
| `Favoris exportés (HTML Netscape)` | — | variante de `HTML` : structure, emplacement | .html, .htm |
| `Cookies au format Netscape (cookies.txt)` | — | variante de `Texte` : structure, emplacement | .txt |

#### Pair à pair (P2P)

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Données bencodées (BitTorrent)` | `0 : 64` | signature et structure | — |
| `Reprise Deluge (torrents.fastresume)` | — | variante de `Données bencodées (BitTorrent)` : structure, nom | `torrents.fastresume`, `torrents.fastresume.bak` |
| `Reprise de téléchargement libtorrent (.fastresume)` | — | variante de `Données bencodées (BitTorrent)` : structure | .fastresume |
| `Reprise Transmission (.resume)` | — | variante de `Données bencodées (BitTorrent)` : structure | .resume |
| `Réglages et téléchargements Vuze / Azureus (.config)` | — | variante de `Données bencodées (BitTorrent)` : nom | `downloads.config*`, `azureus.config*` |
| `Torrent (.torrent)` | — | variante de `Données bencodées (BitTorrent)` : structure | .torrent |
| `Téléchargement incomplet (client P2P)` | — | nom | .!ut, .!bt, .!qb, .bc!, .az!, .!sync, .partial, .dctmp, `___arestra___*` |
| `Téléchargement incomplet (.part)` | — | extension seule | .part |
| `Fichier eMule (.met)` | `0 : 0E` ou `0 : 0F` ou `0 : E0` ou `0 : E2` ou `0 : 11` ou `0 : 12` ou `0 : 02` | signature et structure | .met |
| `eMule : fichiers connus (known.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `known.met*` |
| `eMule : téléchargement en cours (.part.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `*.part.met`, `*.part.met.bak`, `*.part.met.backup` |
| `eMule : serveurs (server.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `server.met*`, `server_met.download`, `server_met.old` |
| `eMule : crédits des clients (clients.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `clients.met*` |
| `eMule : amis (emfriends.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `emfriends.met*` |
| `eMule : téléchargements annulés (cancelled.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `cancelled.met*` |
| `eMule : recherches enregistrées (StoredSearches.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `storedsearches.met*` |
| `eMule : empreintes AICH (known2_64.met)` | — | variante de `Fichier eMule (.met)` : structure, nom | `known2_64.met*`, `known2.met*` |
| `Collection eMule (.emulecollection)` | `0 : 01 00 00 00` ou `0 : 02 00 00 00` | signature et structure | .emulecollection |
| `Kademlia : contacts (nodes.dat)` | — | structure, nom | `nodes.dat*` |
| `Kademlia : identifiant du client (preferencesKad.dat)` | — | structure, nom | `preferenceskad.dat` |
| `Kademlia : index des mots-clés et des sources` | — | nom | `key_index.dat`, `src_index.dat`, `load_index.dat` |
| `LimeWire / FrostWire : téléchargements (downloads.dat)` | — | structure, nom | `downloads.dat`, `downloads.bak` |
| `État Deluge (torrents.state)` | — | structure, nom | `torrents.state`, `torrents.state.bak` |
| `Réglages Transmission (settings.json)` | — | variante de `JSON` : structure | — |
| `DC++ : file d'attente (Queue.xml)` | — | variante de `XML` : structure | — |
| `DC++ : liste de fichiers partagés (files.xml)` | — | variante de `XML` : structure | — |
| `Liens eD2k ou magnet (texte)` | — | variante de `Texte` : structure | .emulecollection |
| `Réglages eMule / aMule (preferences.ini, amule.conf)` | — | variante de `Texte` : structure | — |
| `eMule : historique des recherches saisies (AC_SearchStrings.dat)` | — | variante de `Texte` : nom | `ac_searchstrings.dat` |
| `eMule : dossiers partagés et listes (shareddir.dat, staticservers.dat…)` | — | variante de `Texte` : nom | `shareddir.dat`, `sharedsubdir.dat`, `staticservers.dat`, `ac_servermeturls.dat`, `ac_ipfilterupdateurls.dat` |
| `Réglages qBittorrent (qBittorrent.ini, .conf)` | — | variante de `Texte` : nom | `qbittorrent.ini`, `qbittorrent.conf`, `qbittorrent-data.ini`, `qbittorrent-data.conf` |

#### Archives

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `ZIP` | `0 : 50 4B 03 04` ou `0 : 50 4B 05 06` ou `0 : 50 4B 07 08 50 4B 03 04` | signature | .zip |
| `Java (JAR)` | — | variante de `ZIP` : structure | .jar, .war, .ear |
| `Google Earth (KMZ)` | — | variante de `ZIP` : structure | .kmz |
| `Extension Firefox (XPI)` | — | variante de `ZIP` : extension | .xpi |
| `Extension Chrome (CRX)` | `0 : "Cr24"` | signature | .crx |
| `RAR` | `0 : "Rar!" 1A 07` | signature | .rar |
| `7-Zip` | `0 : 37 7A BC AF 27 1C` | signature | .7z |
| `gzip` | `0 : 1F 8B 08` | signature | .gz, .tgz, .odlgz |
| `bzip2` | `0 : "BZh"` | signature et structure | .bz2, .tbz2, .tbz |
| `XZ` | `0 : FD "7zXZ" 00` | signature | .xz, .txz |
| `Zstandard` | `0 : 28 B5 2F FD` | signature | .zst, .tzst |
| `LZ4` | `0 : 04 22 4D 18` | signature | .lz4 |
| `LZ4 Mozilla (jsonlz4)` | `0 : "mozLz40" 00` | signature | .jsonlz4, .baklz4, .mozlz4 |
| `lzip` | `0 : "LZIP"` | signature | .lz |
| `compress (.Z)` | `0 : 1F 9D` | signature | .z, .taz |
| `LZMA` | — | structure | .lzma, .tlz |
| `Snappy (flux encadré)` | `0 : FF 06 00 00 "sNaPpY"` | signature | .sz, .snappy |
| `LHA (LZH)` | `2 : "-lh0-"` ou `2 : "-lh5-"` ou `2 : "-lh6-"` ou `2 : "-lh7-"` ou `2 : "-lhd-"` ou `2 : "-lzs-"` | signature | .lzh, .lha |
| `ARJ` | `0 : 60 EA` | signature et structure | .arj |
| `ACE` | `7 : "**ACE**"` | signature | .ace |
| `Cabinet` | `0 : "MSCF" 00 00 00 00` | signature | .cab |
| `TAR` | `257 : "ustar"` | signature | .tar |
| `TAR (ancien format)` | — | structure | .tar |
| `Archive ar (paquet Debian)` | `0 : "!<arch>" 0A` | signature | .deb, .a, .ar, .udeb, .ipk |
| `Paquet RPM` | `0 : ED AB EE DB` | signature | .rpm |
| `Archive cpio` | `0 : "070701"` ou `0 : "070702"` ou `0 : "070707"` | signature | .cpio |

#### Exécutables

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Application UEFI (PE)` | — | variante de `Exécutable Windows (PE)` : structure | .efi |
| `Objet ELF relogeable (.o, .ko)` | — | variante de `Exécutable ELF` : structure | .o, .ko |
| `Classe Java` | `0 : CA FE BA BE` | signature et structure | .class |
| `Classe Java / Mach-O universel` | `0 : CA FE BA BE` | signature | .class |
| `WebAssembly` | `0 : 00 "asm"` | signature et structure | .wasm |
| `Script` | — | extension seule | .sh, .bash, .zsh, .bat, .cmd, .ps1, .psm1, .vbs, .vbe, .wsf, .applescript, .command |

#### Bases et journaux

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `SQLite` | `0 : "SQLite format 3" 00` | signature | .sqlite, .sqlite3, .db3, .sqlitedb, .storedata |
| `Journal WAL SQLite (-wal)` | `0 : 37 7F 06 82` ou `0 : 37 7F 06 83` | signature, nom | .wal, `*-wal` |
| `Journal d'annulation SQLite (-journal)` | `0 : D9 D5 05 F9 20 A1 63 D7` | signature, nom | `*-journal` |
| `Index WAL SQLite (-shm)` | `0 : 18 E2 2D 00` | signature, nom | .shm, `*-shm` |
| `Base Berkeley DB` | `12 : 62 31 05 00` ou `12 : 00 05 31 62` ou `12 : 61 15 06 00` ou `12 : 00 06 15 61` ou `12 : 53 22 04 00` ou `12 : 00 04 22 53` | signature et structure | .bdb |
| `Capture réseau (PCAP)` | `0 : D4 C3 B2 A1` ou `0 : A1 B2 C3 D4` ou `0 : 4D 3C B2 A1` ou `0 : A1 B2 3C 4D` | signature | .pcap, .cap |
| `Capture réseau (PCAPNG)` | `0 : 0A 0D 0D 0A` + `8 : "M<+" 1A` ou `0 : 0A 0D 0D 0A` + `8 : 1A "+<M"` | signature | .pcapng, .ntar |

#### Disques, volumes et mémoire

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Image disque AFF4` | — | variante de `ZIP` : structure | .aff4 |
| `Vidage mémoire ELF (core)` | — | variante de `Exécutable ELF` : structure, nom | .core, .vmcore, `core`, `core.*`, `vmcore`, `kcore` |
| `Image disque EnCase (E01, Ex01)` | `0 : "EVF" 09 0D 0A FF 00` ou `0 : "EVF2" 0D 0A 81 00` | signature | .e01, .ex01, .s01 |
| `Image logique EnCase (L01, Lx01)` | `0 : "LVF" 09 0D 0A FF 00` ou `0 : "LEF2" 0D 0A 81 00` | signature | .l01, .lx01 |
| `Image FTK (AD1)` | `0 : "ADSEGMENTEDFILE" 00` | signature | .ad1 |
| `Image AFF (ancien format)` | `0 : "AFF10" 0D 0A 00` | signature | .afd |
| `Disque virtuel VHD` | `0 : "conectix"` ou `fin − 512 : "conectix"` | signature, signature lointaine | .vhd, .avhd |
| `Disque virtuel VHDX` | `0 : "vhdxfile"` | signature | .vhdx, .avhdx |
| `Disque virtuel VMDK` | `0 : "KDMV"` ou `0 : "COWD"` ou `0 : "# Disk DescriptorFile"` | signature | .vmdk |
| `Disque virtuel QCOW` | `0 : "QFI" FB` | signature | .qcow2, .qcow, .qcow2c |
| `Disque virtuel VDI` | `64 : 7F 10 DA BE` | signature | .vdi |
| `Disque partitionné (GPT)` | `512 : "EFI PART"` | signature | — |
| `Volume exFAT` | `3 : "EXFAT   "` | signature | — |
| `Volume FAT` | `54 : "FAT12   "` ou `54 : "FAT16   "` ou `54 : "FAT     "` ou `82 : "FAT32   "` | signature et structure | .ima, .vfd, .flp |
| `Image ISO 9660` | `0x8001 : "CD001"` ou `0x9311 : "CD001"` ou `0x9319 : "CD001"` | signature lointaine | .iso, .toast |
| `Image UDF` | `0x8001 : "BEA01"` | signature lointaine | .udf, .iso |
| `État de machine virtuelle VMware` | `0 : D0 BE D2 BE` ou `0 : D1 BA D1 BA` ou `0 : D2 BE D2 BE` ou `0 : D3 BE D3 BE` | signature et structure | .vmsn, .vmss |
| `Mémoire de machine virtuelle VMware (vmem)` | — | extension seule | .vmem |
| `Disque partitionné (MBR)` | `510 : 55 AA` | signature et structure | — |
| `Image disque` | — | extension seule | .img, .dd, .raw, .ima, .dsk, .vfd |

#### Texte et code

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `HTML` | — | contenu textuel | .html, .htm, .xhtml, .mht, .mhtml |
| `JSON` | — | contenu textuel | .json |
| `XML` | — | contenu textuel | .xml, .xsl, .xaml, .config, .manifest |
| `Texte` | — | contenu textuel | .txt, .log, .csv, .tsv, .ini, .inf, .cfg, .conf, .md, .yml, .yaml, .toml, .js, .css, .py, .c, .h, .cpp, .rs, .java, .sql, .php, .rb, .go, .tex, .srt, .vtt, .ts |

#### Chiffrement et clés

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Portefeuille Bitcoin (wallet.dat)` | — | variante de `Base Berkeley DB` : nom | `wallet.dat` |
| `KeePass (KDBX)` | `0 : 03 D9 A2 9A 67 FB 4B B5` | signature | .kdbx |
| `KeePass 1 (KDB)` | `0 : 03 D9 A2 9A 65 FB 4B B5` | signature | .kdb |
| `Password Safe (PSAFE3)` | `0 : "PWS3"` | signature | .psafe3 |
| `Message PGP` | `0 : "-----BEGIN PGP MESSAGE"` | signature | .pgp, .gpg, .asc |
| `Clé ou signature PGP (armure ASCII)` | `0 : "-----BEGIN PGP PUBLIC KEY BLOCK"` ou `0 : "-----BEGIN PGP PRIVATE KEY BLOCK"` ou `0 : "-----BEGIN PGP SIGNED MESSAGE"` ou `0 : "-----BEGIN PGP SIGNATURE"` | signature | .asc, .key |
| `Message OpenPGP binaire` | — | structure | .gpg, .pgp |
| `Clé OpenPGP binaire (trousseau)` | — | structure | .gpg, .pgp, .key |
| `Fichier age` | `0 : "age-encryption.org/v1"` | signature | .age |
| `OpenSSL (chiffré)` | `0 : "Salted__"` ou `0 : "U2FsdGVkX1"` | signature | .enc |
| `Trousseau GnuPG (keybox)` | `8 : "KBXf"` | signature, nom | .kbx, `pubring.kbx` |
| `Magasin de clés Java (JKS, JCEKS)` | `0 : FE ED FE ED` ou `0 : CE CE CE CE` | signature et structure | .jks, .keystore, .jceks, .bks |
| `Magasin de clés PKCS#12 (PFX)` | `0 : 30` | signature et structure | .pfx, .p12 |
| `Signature PKCS#7 (catalogue, Authenticode)` | `0 : 30` | signature et structure | .p7b, .p7s, .p7c, .spc |
| `Certificat X.509 (DER)` | `0 : 30` | signature et structure | .cer, .crt, .der |
| `Clé ou certificat PEM` | `0 : "-----BEGIN "` | signature | .pem, .crt, .cer, .key, .csr, .p7b, .p7c |
| `Clé privée OpenSSH` | `0 : "-----BEGIN OPENSSH PRIVATE KEY-----"` | variante de `Clé ou certificat PEM` : signature, nom | `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` |
| `Clé privée (PEM)` | `0 : "-----BEGIN PRIVATE KEY-----"` ou `0 : "-----BEGIN RSA PRIVATE KEY-----"` ou `0 : "-----BEGIN EC PRIVATE KEY-----"` ou `0 : "-----BEGIN DSA PRIVATE KEY-----"` ou `0 : "-----BEGIN ENCRYPTED PRIVATE KEY-----"` | variante de `Clé ou certificat PEM` : signature | .key |
| `Certificat X.509 (PEM)` | `0 : "-----BEGIN CERTIFICATE-----"` ou `0 : "-----BEGIN TRUSTED CERTIFICATE-----"` | variante de `Clé ou certificat PEM` : signature | .crt, .cer |
| `Clé publique SSH` | `0 : "ssh-rsa AAAA"` ou `0 : "ssh-ed25519 AAAA"` ou `0 : "ssh-dss AAAA"` ou `0 : "ecdsa-sha2-nistp"` ou `0 : "sk-ssh-ed25519@openssh.com AAAA"` | signature | .pub |
| `Conteneur VeraCrypt / TrueCrypt` | — | extension seule | .hc, .tc |

#### Autres

| Format | Signature (position : octets) | Reconnaissance | Extensions et noms |
|---|---|---|---|
| `Police TrueType / OpenType` | `0 : 00 01 00 00` ou `0 : "OTTO"` ou `0 : "true"` ou `0 : "typ1"` | signature et structure | .ttf, .otf, .ttc |
| `Collection de polices (TTC)` | `0 : "ttcf"` | signature | .ttc |
| `Police web (WOFF)` | `0 : "wOFF"` ou `0 : "wOF2"` | signature | .woff, .woff2 |
| `Conteneur RIFF` | `0 : "RIFF"` | signature | — |

### Retrouvés par carving (389 formats)

Tous les formats que leur contenu distingue, variantes comprises. Chaque format commun a un valideur qui relit sa structure jusqu'à sa fin ; ceux qui n'écrivent nulle part leur longueur sont rendus « fin estimée ». Voir `crates/engine/src/carve`.

- Images : `JPEG`, `PNG`, `PNG Apple (CgBI)`, `GIF`, `WebP`, `HEIF / AVIF`, `Canon RAW 3 (CR3)`, `JPEG 2000`, `JPEG XL`, `JPEG XR (HD Photo)`, `TIFF`, `Canon RAW 2 (CR2)`, `BigTIFF`, `Olympus RAW (ORF)`, `Panasonic RAW (RW2)`, `Fujifilm RAW (RAF)`, `Canon RAW (CRW)`, `BMP`, `Photoshop`, `Icône`, `Curseur Windows`, `Curseur animé Windows`, `Icônes Apple (ICNS)`, `Curseur X11 (Xcursor)`, `Image GIMP (XCF)`, `OpenEXR`, `DirectDraw Surface (DDS)`, `QOI`, `Métafichier Windows (WMF)`, `Métafichier amélioré (EMF)`, `Netpbm (PBM, PGM, PPM)`, `SVG`
- Vidéos : `AVI`, `Vidéo CD (RIFF CDXA)`, `3GP`, `QuickTime`, `MP4`, `Matroska / WebM`, `Flash Video`, `Animation Flash (SWF)`, `Windows Media`, `RealMedia`, `MPEG`, `MXF`, `Vidéo DV`, `Vidéo IVF`, `MPEG-TS`, `Vidéosurveillance Dahua (DAV)`, `Vidéosurveillance Hikvision`, `Flux vidéo H.265 brut`, `Flux vidéo H.264 brut`, `Flux vidéo MPEG-4 Part 2 brut`, `Vidéo Ogg (Theora)`, `Vidéo Ogg (VP8)`
- Audio : `WAV`, `Voix Qualcomm (QCP)`, `MIDI (RIFF)`, `M4A`, `MP3`, `AAC`, `FLAC`, `Ogg`, `MIDI`, `AMR`, `Audio SILK`, `AIFF`, `Core Audio (CAF)`, `Audio Sun (AU)`, `Monkey's Audio (APE)`, `WavPack`
- Documents : `PDF`, `PostScript`, `PostScript encapsulé (EPS binaire)`, `Office 97-2003 (OLE)`, `Document Office protégé par mot de passe`, `Word 97-2003`, `Excel 97-2003`, `PowerPoint 97-2003`, `Visio (VSD)`, `Publisher`, `RTF`, `Word (DOCX)`, `Excel (XLSX)`, `PowerPoint (PPTX)`, `Visio (VSDX)`, `XPS`, `OpenDocument`, `EPUB`, `Document iWork (Pages, Numbers, Keynote)`, `OneNote`, `WordPerfect`, `Aide HTML compilée (CHM)`, `Aide Windows (HLP)`, `Livre Mobipocket (MOBI, AZW)`, `DjVu`, `Dessin AutoCAD (DWG)`, `Carte KML`, `Contact vCard`, `Agenda iCalendar`
- Courriels : `Outlook PST`, `Outlook OST`, `Outlook (PST/OST)`, `Message EML`, `Message Apple Mail (EMLX)`, `Boîte mbox`, `Message Outlook (MSG)`, `Outlook Express (DBX)`, `Saisie semi-automatique Outlook (NK2)`, `Lotus Notes (NSF)`
- Éléments de navigation web : `Index IE (index.dat)`, `Cookies WebKit (binarycookies)`, `Raccourci Internet (.url)`, `Historique Chromium`, `Favoris Chromium`, `Favicons Chromium`, `Cookies Chromium`, `Sites fréquents Chromium`, `Raccourcis d'adresse Chromium`, `Historique et favoris Firefox`, `Favicons Firefox`, `Cookies Firefox`, `Téléchargements Firefox (ancien)`, `Session Firefox`, `Sauvegarde des favoris Firefox`, `Historique Safari`, `Favicons Safari`, `Session Chromium (onglets)`, `Onglets Safari`, `Cache WebKit (Cache.db)`, `Favoris exportés (HTML Netscape)`, `Cookies au format Netscape (cookies.txt)`
- Pair à pair (P2P) : `Données bencodées (BitTorrent)`, `Reprise Deluge (torrents.fastresume)`, `Reprise de téléchargement libtorrent (.fastresume)`, `Reprise uTorrent / BitTorrent (resume.dat)`, `Reprise Transmission (.resume)`, `Torrent (.torrent)`, `Fichier eMule (.met)`, `eMule : fichiers connus (known.met)`, `eMule : téléchargement en cours (.part.met)`, `eMule : serveurs (server.met)`, `eMule : crédits des clients (clients.met)`, `eMule : amis (emfriends.met)`, `eMule : téléchargements annulés (cancelled.met)`, `eMule : recherches enregistrées (StoredSearches.met)`, `eMule : empreintes AICH (known2_64.met)`, `eMule : identifiant de l'utilisateur (preferences.dat)`, `Collection eMule (.emulecollection)`, `Kademlia : contacts (nodes.dat)`, `Shareaza : téléchargement en cours (.sd)`, `LimeWire / FrostWire : téléchargements (downloads.dat)`, `État Deluge (torrents.state)`, `Réglages Transmission (settings.json)`, `DC++ : file d'attente (Queue.xml)`, `DC++ : liste de fichiers partagés (files.xml)`, `Liens eD2k ou magnet (texte)`, `Réglages eMule / aMule (preferences.ini, amule.conf)`
- Artefacts système : `Ruche de registre`, `Journal de transactions de ruche`, `Ruche SAM`, `Ruche SECURITY`, `Ruche SYSTEM`, `Ruche SOFTWARE`, `Ruche DEFAULT`, `Ruche utilisateur (NTUSER.DAT)`, `Ruche utilisateur (UsrClass.dat)`, `Ruche Amcache`, `Ruche Syscache`, `Magasin de démarrage (BCD)`, `Ruche COMPONENTS`, `Ruche DRIVERS`, `Journal d'événements (EVTX)`, `Fragment de journal EVTX`, `Journal d'événements ancien (EVT)`, `Prefetch`, `Raccourci Windows`, `Liste de raccourcis (Jump List)`, `Liste de raccourcis personnalisée (Jump List)`, `Corbeille : fichier $I`, `Corbeille Windows XP (INFO2)`, `Cache de miniatures Windows`, `Miniatures Windows (Thumbs.db)`, `Table MFT (NTFS)`, `Journal $LogFile (NTFS)`, `Index de dossier NTFS ($I30)`, `Journal des modifications ($UsnJrnl)`, `Cache bitmap RDP`, `Journal OneDrive (ODL)`, `File d'attente BITS`, `Cache de compatibilité (RecentFileCache.bcf)`, `Journal systemd (journald)`, `Journal de connexions (utmp, wtmp, btmp)`, `Liste de propriétés binaire (bplist)`, `Archive NSKeyedArchiver (plist)`, `Réglages de dossier Finder (.DS_Store)`, `Journal FSEvents`, `Journal unifié Apple (tracev3)`, `Chaînes du journal unifié (uuidtext)`, `Cache de chaînes du journal unifié (dsc)`, `Journal ASL (macOS ancien)`, `Index Spotlight (store.db)`, `Flux Biome (SEGB)`, `Inventaire de sauvegarde iOS (Manifest.mbdb)`, `Liste de propriétés XML (plist)`, `Tâche planifiée Windows (XML)`, `Profil Wi-Fi Windows (XML)`, `Fichier de réponses Windows (unattend.xml)`, `Préférences Android (shared_prefs)`, `Documents récents (xbel)`, `Export de registre (.reg)`, `Marque de provenance (Zone.Identifier)`, `Connexion Bureau à distance (.rdp)`, `Journal d'installation de pilotes (setupapi)`, `Comptes Unix (passwd, shadow, group)`, `XML binaire Android (ABX)`
- Archives : `Sauvegarde Android (adb backup)`, `ZIP`, `Android (APK)`, `Android App Bundle (AAB)`, `Java (JAR)`, `Application iOS (IPA)`, `Paquet d'application Windows (APPX, MSIX)`, `Google Earth (KMZ)`, `Carte Apple Wallet (pkpass)`, `Extension Chrome (CRX)`, `RAR`, `7-Zip`, `gzip`, `bzip2`, `XZ`, `Zstandard`, `LZ4`, `LZ4 Mozilla (jsonlz4)`, `lzip`, `compress (.Z)`, `LZMA`, `LZFSE (Apple)`, `Snappy (flux encadré)`, `LHA (LZH)`, `ARJ`, `ACE`, `Cabinet`, `Cabinet InstallShield`, `Compression MS-DOS (SZDD)`, `Image Windows (WIM, ESD)`, `TAR`, `TAR (ancien format)`, `Archive ar (paquet Debian)`, `Paquet RPM`, `Archive cpio`, `Archive XAR (paquet macOS)`, `Apple Archive (AAR)`
- Exécutables : `Installateur Windows (MSI, MSP, MST)`, `Exécutable Windows (PE)`, `Application UEFI (PE)`, `Assembly .NET (PE)`, `Bibliothèque Windows (DLL)`, `Pilote Windows (PE natif)`, `Exécutable MS-DOS ou Windows 16 bits (MZ)`, `Exécutable ELF`, `Objet ELF relogeable (.o, .ko)`, `Application AppImage`, `Exécutable Mach-O`, `Bibliothèque Mach-O (dylib)`, `Exécutable Mach-O universel`, `Classe Java`, `Dalvik (DEX)`, `Dalvik optimisé (ODEX)`, `Dalvik vérifié (VDEX)`, `Image ART Android`, `Cache partagé dyld (Apple)`, `Micrologiciel Apple (IMG4, IM4P)`, `Noyau Linux (bzImage)`, `WebAssembly`, `Script`
- Bases et journaux : `SQLite`, `Messages Apple (sms.db, chat.db)`, `Appels iOS (CallHistory)`, `Contacts iOS (AddressBook)`, `Photothèque Apple (Photos.sqlite)`, `Activité Apple (KnowledgeC)`, `Interactions Apple (interactionC)`, `Notes Apple (NoteStore)`, `WhatsApp iOS (ChatStorage)`, `Inventaire de sauvegarde iOS (Manifest.db)`, `Téléchargements macOS (QuarantineEvents)`, `Autorisations macOS (TCC.db)`, `SMS et MMS Android (mmssms.db)`, `Contacts Android (contacts2.db)`, `Journal d'appels Android (calllog.db)`, `WhatsApp Android (msgstore.db)`, `Contacts WhatsApp (wa.db)`, `Telegram (cache4.db)`, `Chronologie Windows (ActivitiesCache.db)`, `Notifications Windows (wpndatabase.db)`, `Journal WAL SQLite (-wal)`, `Journal d'annulation SQLite (-journal)`, `Index WAL SQLite (-shm)`, `Base ESE`, `Base Access (MDB, ACCDB)`, `Base Berkeley DB`, `Base Realm`, `Capture réseau (PCAP)`, `Capture réseau (PCAPNG)`
- Disques, volumes et mémoire : `Image disque AFF4`, `Vidage mémoire ELF (core)`, `Vidage mémoire Mach-O (core)`, `Image disque EnCase (E01, Ex01)`, `Image logique EnCase (L01, Lx01)`, `Image FTK (AD1)`, `Image AFF (ancien format)`, `Disque virtuel VHD`, `Disque virtuel VHDX`, `Disque virtuel VMDK`, `Disque virtuel QCOW`, `Disque virtuel VDI`, `Disque virtuel Parallels (HDD)`, `Image disque Apple (DMG)`, `Image disque Apple clairsemée (sparseimage)`, `Cliché instantané de volume (VSS)`, `Disque partitionné (GPT)`, `Carte de partitions Apple (APM)`, `Volume physique LVM`, `Membre de grappe RAID Linux (md)`, `Volume NTFS`, `Volume exFAT`, `Volume ReFS`, `Volume FAT`, `Volume HFS+`, `Conteneur APFS`, `Volume ext2/3/4`, `Volume XFS`, `Volume Btrfs`, `Volume F2FS`, `Volume EROFS`, `Système de fichiers SquashFS`, `Système de fichiers cramfs`, `Système de fichiers UBIFS`, `Espace d'échange Linux (swap)`, `Image ISO 9660`, `Image UDF`, `Image clairsemée Android (sparse)`, `Image d'amorçage Android (boot.img)`, `Métadonnées de vérification Android (vbmeta)`, `Arborescence de périphériques Android (dtbo)`, `Arborescence de périphériques (DTB)`, `Mise à jour Android (payload.bin)`, `Partition dynamique Android (super.img)`, `Mémoire vive LiME`, `Vidage mémoire Windows (complet ou noyau)`, `Minividage Windows (minidump)`, `Fichier d'hibernation Windows`, `État de machine virtuelle VMware`, `Disque partitionné (MBR)`
- Texte et code : `HTML`, `JSON`, `XML`, `Texte`
- Chiffrement et clés : `Volume LUKS`, `Volume BitLocker`, `KeePass (KDBX)`, `KeePass 1 (KDB)`, `Password Safe (PSAFE3)`, `Message PGP`, `Clé ou signature PGP (armure ASCII)`, `Message OpenPGP binaire`, `Clé OpenPGP binaire (trousseau)`, `Fichier age`, `OpenSSL (chiffré)`, `Image disque Apple chiffrée`, `Trousseau Apple (keychain)`, `Trousseau GnuPG (keybox)`, `Magasin de clés Java (JKS, JCEKS)`, `Magasin de clés PKCS#12 (PFX)`, `Signature PKCS#7 (catalogue, Authenticode)`, `Certificat X.509 (DER)`, `Clé ou certificat PEM`, `Clé privée OpenSSH`, `Clé privée (PEM)`, `Certificat X.509 (PEM)`, `Clé publique SSH`, `Objet chiffré DPAPI (Windows)`, `Clé maîtresse DPAPI (Windows)`
- Autres : `Ressources Android (resources.arsc)`, `Police TrueType / OpenType`, `Collection de polices (TTC)`, `Police web (WOFF)`, `Conteneur RIFF`, `XML compilé Android (AXML)`

### Reconnus, mais introuvables par carving (49 formats)

Leur nom ou leur emplacement seul les fait reconnaître : rien ne les distingue dans l'espace libre. Entre parenthèses, le format sous lequel leur contenu ressort.

- Courriels : `Archive Outlook pour Mac (OLM)` (ZIP)
- Éléments de navigation web : `Historique Safari (plist)` (Liste de propriétés binaire (bplist)), `Favoris Safari` (Liste de propriétés binaire (bplist)), `Téléchargements Safari` (Liste de propriétés binaire (bplist)), `Base DuckDuckGo (macOS)` (SQLite), `WebCache IE / Edge (ESE)` (Base ESE), `Cookie Internet Explorer` (Texte), `Favoris Edge ancien (spartan.edb)` (Base ESE), `Session Safari (plist)` (Liste de propriétés binaire (bplist)), `Onglets Internet Explorer (Recovery)` (Office 97-2003 (OLE))
- Pair à pair (P2P) : `Réglages et état uTorrent / BitTorrent (settings.dat, dht.dat, rss.dat)` (Données bencodées (BitTorrent)), `Session rTorrent (.rtorrent, .libtorrent_resume)` (Données bencodées (BitTorrent)), `Réglages et téléchargements Vuze / Azureus (.config)` (Données bencodées (BitTorrent)), `Téléchargement incomplet (client P2P)`, `Téléchargement incomplet (.part)`, `Kademlia : identifiant du client (preferencesKad.dat)`, `Kademlia : index des mots-clés et des sources`, `Shareaza : bibliothèque (Library1.dat, Library2.dat)`, `Ares Galaxy : partages et téléchargements (ShareH.dat, ShareL.dat…)`, `eMule : historique des recherches saisies (AC_SearchStrings.dat)` (Texte), `eMule : dossiers partagés et listes (shareddir.dat, staticservers.dat…)` (Texte), `Réglages qBittorrent (qBittorrent.ini, .conf)` (Texte)
- Artefacts système : `Pense-bêtes Windows 7 (StickyNotes.snt)` (Office 97-2003 (OLE)), `Dépôt WMI (CIM)`, `Dernières connexions (lastlog)`, `Usage des ressources (SRUM)` (Base ESE), `Index Windows Search (Windows.edb)` (Base ESE), `Annuaire Active Directory (NTDS.dit)` (Base ESE), `Historique Windows Update (DataStore.edb)` (Base ESE), `Accès utilisateurs Windows Server (UAL)` (Base ESE), `File d'attente BITS (qmgr.db)` (Base ESE), `Rapport de plantage Apple (.ips)` (JSON), `Historique PowerShell (PSReadLine)` (Texte), `Rapport d'erreur Windows (.wer)` (Texte), `Historique du shell` (Texte), `Clés SSH autorisées et hôtes connus` (Texte), `Journal système Unix (texte)` (Texte)
- Archives : `Extension Firefox (XPI)` (ZIP)
- Exécutables : `Code Android compilé (OAT, ODEX)` (Exécutable ELF), `Classe Java / Mach-O universel` (Classe Java)
- Bases et journaux : `Pense-bêtes Windows (plum.sqlite)` (SQLite)
- Disques, volumes et mémoire : `Fichier d'échange Windows (pagefile.sys)`, `Image de veille macOS (sleepimage)`, `Mémoire de machine virtuelle VMware (vmem)`, `Image disque`
- Chiffrement et clés : `Portefeuille Bitcoin (wallet.dat)` (Base Berkeley DB), `Conteneur VeraCrypt / TrueCrypt`, `Base WhatsApp chiffrée (crypt12 à crypt15)`, `Schéma de verrouillage Android (ancien format)`

<!-- catalogue : fin -->

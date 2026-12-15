#!/usr/bin/env python3
# Empreintes attendues d'une vidéo d'essai, d'après ffmpeg : pour chaque
# paquet que ffprobe dit image clé, l'image que ffmpeg décode de ce paquet
# (retrouvée par la position du paquet), toutes les images étant décodées
# (`-noautorotate`, `-f rawvideo`, ce qui vaut pour un GOP ouvert). Une ligne
# par image clé : fichier, format, position et longueur du paquet, SHA-256 des plans.
#
#   attendu.py fichier format [trame|trame-p] [tout] [options d'entrée de ffmpeg…]
#
# format : format des plans (yuv420p, gray…), ou `auto` : celui que ffprobe
# donne pour la piste vidéo, ou `rvb24` : images RVB 24 bits remises en plans
# G, B, R (`gbrp` ; la conversion de pal8 en gbrp de ffmpeg n'est pas exacte). « trame » : la seconde trame de
# chaque image n'est pas décodable seule (paire I/P) ; l'empreinte porte alors
# sur les lignes de la première trame (format suivi de « -trame-haut » ou
# « -trame-bas »). « trame-p » : de même pour les seules images que le
# décodeur dit P (VC-1 : paire I/P), les autres entières. « tout » : les
# images que le décodeur dit B sont gardées
# (images BI de VC-1, intra mais de type B, marquées clés par le conteneur). Un fichier `.gz` (DV, volumineux) est décompressé dans un
# fichier temporaire de même nom sans `.gz` : positions et empreintes sont
# celles de la vidéo décompressée, la ligne garde le nom du fichier `.gz`.
import atexit, gzip, hashlib, json, os, shutil, subprocess, sys, tempfile

nom_fichier, fmt = sys.argv[1], sys.argv[2]
f = nom_fichier
if f.endswith(".gz"):
    tmp = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, tmp)
    f = os.path.join(tmp, os.path.basename(f)[:-3])
    with gzip.open(nom_fichier) as g, open(f, "wb") as o:
        shutil.copyfileobj(g, o)
if fmt == "auto":
    fmt = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=pix_fmt", "-of", "default=nw=1:nk=1", f], capture_output=True, text=True, check=True).stdout.split()[0]
reste = sys.argv[3:]
trame_p = bool(reste) and reste[0] == "trame-p"
trame = bool(reste) and reste[0] in ("trame", "trame-p")
if trame:
    reste = reste[1:]
tout = bool(reste) and reste[0] == "tout"
options = reste[1:] if tout else reste

def sonde(quoi, champs):
    out = subprocess.run(["ffprobe", "-v", "error"] + options + ["-select_streams", "v:0", "-show_" + quoi, "-show_entries", f"{quoi[:-1]}={champs}", "-of", "json", f], capture_output=True, text=True, check=True).stdout
    return json.loads(out)[quoi]

images = sonde("frames", "pkt_pos,pts,key_frame,pict_type,top_field_first,interlaced_frame,width,height")
paquets = sonde("packets", "pos,size,flags,pts")
tailles = {(i["width"], i["height"]) for i in images}
# Taille qui change d'une image à l'autre (RealVideo : tailles de la
# configuration) : sans mise à l'échelle par ffmpeg, image par image (4:2:0).
autoscale = ["-autoscale", "0"] if len(tailles) > 1 else []
brut = subprocess.run(["ffmpeg", "-v", "error", "-noautorotate"] + options + ["-i", f, "-fps_mode", "passthrough"] + autoscale + ["-f", "rawvideo", "-pix_fmt", "rgb24" if fmt == "rvb24" else fmt, "-"], capture_output=True, check=True).stdout
if autoscale:
    assert fmt == "yuv420p", "tailles variables : 4:2:0 seulement"
    bornes = [0]
    for i in images:
        w, h = i["width"], i["height"]
        bornes.append(bornes[-1] + w * h + 2 * ((w + 1) // 2) * ((h + 1) // 2))
    assert bornes[-1] == len(brut), "tailles variables : longueur inattendue"
else:
    une = len(brut) // len(images)
    assert une * len(images) == len(brut), "images de tailles inégales"
    bornes = [k * une for k in range(len(images) + 1)]
positions = [i.get("pkt_pos") for i in images]
for p in paquets:
    if "K" not in p["flags"]:
        continue
    if "pos" not in p:
        # Image commencée au milieu d'un paquet PES (MPEG-PS) : ffprobe ne
        # donne ni position ni PTS ; choisir une vidéo dont les images clés
        # commencent un paquet.
        sys.exit(f"{f} : image clé sans position dans ffprobe")
    # Plusieurs images commencées dans le même paquet du conteneur (ASF) :
    # celle qui a l'instant du paquet, sinon l'image clé.
    rangs = [i for i, q in enumerate(positions) if q == p["pos"]]
    if not rangs:
        # Image que ffmpeg ne rend pas (RV20 récent : la dernière, retenue
        # par le délai du décodeur et jamais rendue).
        print(f"{f} : pas d'image décodée pour le paquet à {p['pos']}", file=sys.stderr)
        continue
    r = rangs[0]
    if len(rangs) > 1:
        if "pts" in p:
            r = next((i for i in rangs if images[i].get("pts") == p["pts"]), r)
        else:
            r = next((i for i in rangs if images[i].get("key_frame") == 1), r)
    # Paquet dit image clé par le conteneur, mais image prédite pour le
    # décodeur (index AVI ou Matroska qui marque toutes les images) : écarté.
    # En mode « trame », ffmpeg peut donner à l'image le type de sa seconde
    # trame (VC-1 : paire I/P dite « P ») : seule la première compte.
    if images[r].get("pict_type") in ("P", "B") and not trame and not (tout and images[r].get("pict_type") == "B"):
        continue
    d = brut[bornes[r]:bornes[r + 1]]
    nom = fmt
    if fmt == "rvb24":
        d, nom = d[1::3] + d[2::3] + d[0::3], "gbrp"
    if trame and (not trame_p or images[r].get("pict_type") == "P"):
        # Lignes de la première trame (celle du haut si elle vient en premier).
        haut = images[r].get("top_field_first", 1) == 1
        l = int(subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width", "-of", "default=nw=1:nk=1", f], capture_output=True, text=True).stdout.split()[0])
        h = len(d) * 2 // 3 // l  # 4:2:0
        y, c = d[:l * h], d[l * h:]
        lc = (l + 1) // 2
        par = 0 if haut else 1
        lignes = b"".join(y[k * l:(k + 1) * l] for k in range(par, h, 2))
        for plan in (c[:len(c) // 2], c[len(c) // 2:]):
            lignes += b"".join(plan[k * lc:(k + 1) * lc] for k in range(par, len(plan) // lc, 2))
        d = lignes
        nom = fmt + ("-trame-haut" if haut else "-trame-bas")
    print(nom_fichier, nom, p["pos"], p["size"], hashlib.sha256(d).hexdigest())

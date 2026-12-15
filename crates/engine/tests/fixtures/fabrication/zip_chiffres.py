#!/usr/bin/env python3
"""Fabrique les archives ZIP chiffrées des tests (`conteneurs.rs`, et
`archives_chiffrees_et_mots_de_passe` de l'application), par des outils tiers
pour qu'elles soient celles qu'un examinateur rencontre :

- `zip-zipcrypto.zip` : Info-ZIP (`zip -P`), chiffrement traditionnel de
  PKWARE ; texte compressé, petit fichier stocké, fichier vide, dossier ;
  entrées à descripteur de données (contrôle par l'heure MS-DOS) ;
- `zip-mixte.zip` : une entrée en clair, puis une chiffrée (ZipCrypto) ;
- `zip-cp850.zip` : mot de passe accentué « Clé d'été », ses octets en page de
  code 850 (Explorateur Windows, outils DOS d'Europe de l'Ouest) ;
- `zip-aes.zip` : pyzipper, AES de WinZip (AE-2) de 256, 128 et 192 bits.

Mot de passe : « secret » (sauf `zip-cp850.zip`).
Outils : zip (Info-ZIP 3.0), Python avec pyzipper (`pip install pyzipper`).
Usage : zip_chiffres.py <dossier de sortie> <dossier de travail>
"""
import os, random, subprocess, sys, time
import pyzipper

out = os.path.abspath(sys.argv[1])
work = sys.argv[2]
os.makedirs(work, exist_ok=True)
os.chdir(work)
T = time.mktime((2024, 3, 1, 14, 30, 0, 0, 0, -1))

def put(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.utime(path, (T, T))

notes = b"Compte rendu d'audition, 3 mars.\n" * 40
csv = b"date;lieu;montant\n2024-03-01;Lyon;17\n"
rng = random.Random(7)
hasard = bytes(rng.getrandbits(8) for _ in range(9000))

# ZipCrypto (Info-ZIP) : texte compressé, petit fichier, fichier vide, dossier.
for d in ("zc",):
    put(f"{d}/notes.txt", notes)
    put(f"{d}/dossier/rapport.csv", csv)
    put(f"{d}/vide.txt", b"")
def zipcmd(args, cwd):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL, env={**os.environ, "TZ": "UTC"})
for f in ("zip-zipcrypto.zip", "zip-mixte.zip", "zip-cp850.zip", "zip-aes.zip"):
    p = os.path.join(out, f)
    if os.path.exists(p):
        os.remove(p)
zipcmd([b"zip", b"-X", b"-q", b"-r", b"-P", b"secret", os.path.join(out, "zip-zipcrypto.zip").encode(), b"notes.txt", b"dossier", b"vide.txt"], "zc")

# Archive mixte : une entrée en clair, puis une chiffrée.
put("mx/lisezmoi.txt", b"Archive remise par le temoin.\n")
put("mx/secret.txt", b"Le code du coffre est 4512.\n")
zipcmd([b"zip", b"-X", b"-q", os.path.join(out, "zip-mixte.zip").encode(), b"lisezmoi.txt"], "mx")
zipcmd([b"zip", b"-X", b"-q", b"-P", b"secret", os.path.join(out, "zip-mixte.zip").encode(), b"secret.txt"], "mx")

# Mot de passe accentué, octets en page de code 850 (Explorateur Windows, outils DOS).
put("cp/aveu.txt", b"secret de l'enquete\n")
zipcmd([b"zip", b"-X", b"-q", b"-P", "Clé d'été".encode("cp850"), os.path.join(out, "zip-cp850.zip").encode(), b"aveu.txt"], "cp")

# AES de WinZip (pyzipper) : 256 bits compressé, 128 bits stocké, 192 bits.
with pyzipper.AESZipFile(os.path.join(out, "zip-aes.zip"), "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
    z.setpassword(b"secret")
    z.setencryption(pyzipper.WZ_AES, nbits=256)
    z.writestr(z.zipinfo_cls(filename="notes.txt", date_time=(2024, 3, 1, 14, 30, 0)), notes, compress_type=pyzipper.ZIP_DEFLATED)
    z.setencryption(pyzipper.WZ_AES, nbits=128)
    z.writestr(z.zipinfo_cls(filename="hasard.bin", date_time=(2024, 3, 1, 14, 30, 0)), hasard, compress_type=pyzipper.ZIP_STORED)
    z.setencryption(pyzipper.WZ_AES, nbits=192)
    z.writestr(z.zipinfo_cls(filename="dossier/rapport.csv", date_time=(2024, 3, 1, 14, 30, 0)), csv, compress_type=pyzipper.ZIP_DEFLATED)
print("ok")

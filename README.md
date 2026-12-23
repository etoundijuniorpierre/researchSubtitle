# SubVeil

Trouve, vérifie et télécharge des sous-titres de séries et d'animés, à travers Tor.

## Lancer

```powershell
pip install -r requirements.txt
.\build.ps1          # compile le noyau C++ (g++ / MinGW-w64)
python run.py
```

`.\build.ps1 -App` fabrique en plus `dist\SubVeil\SubVeil.exe`, utilisable sans Python.

## Utiliser

1. Au démarrage, l'app se connecte à Tor. Elle utilise un Tor déjà ouvert, sinon elle lance celui du Navigateur Tor.
2. Tape un titre, choisis la saison et l'épisode, puis « Chercher les sous-titres ».
3. Clique sur un résultat pour le voir à l'écran, puis « Enregistrer ».

Tu peux aussi glisser une vidéo dans la fenêtre (le sous-titre est enregistré à côté, avec le même nom), glisser
plusieurs vidéos ou un dossier, télécharger une saison entière, ou coller le lien d'une page trouvée ailleurs.

## Sources

| Source | Clé | Couvre |
|---|---|---|
| OpenSubtitles (relais Stremio) | non | séries, animés, toutes langues |
| Addic7ed (Gestdown) | non | séries |
| SubSource | gratuite | séries, animés, packs de saison |
| SubDL | gratuite | séries, animés |
| Jimaku | gratuite | animés, japonais |
| Recherche web (Brave) | oui | les autres sites, si leur `robots.txt` l'autorise |

Les clés se saisissent dans Réglages.

## Protection

**Anonymat** (`subveil/net.py`)
- Sortie par Tor vérifiée avant toute requête. Si Tor tombe, tout s'arrête : aucun repli vers une connexion directe.
- Noms de domaine résolus par Tor, jamais par Windows.
- Un circuit Tor différent par source. « Nouvelle identité » les change tous.
- Pas de cookies, pas d'historique, pas de journal. Le mode direct n'est jamais mémorisé.

**Fichiers piégés** (`native/guard.cpp`)
- Chaque fichier est lu par un programme C++ séparé, enfermé avant de recevoir le premier octet : pas d'écriture
  disque, pas de programme lancé, mémoire et calcul plafonnés.
- Le sous-titre est réécrit à partir d'une liste blanche : scripts, polices embarquées, commandes et liens disparaissent.
- Exécutables, archives piégées et pages web déguisées sont refusés.

**Application**
- Aucun port ouvert : rien à attaquer depuis le réseau.
- HTTPS obligatoire, adresses internes refusées, clé API jamais transmise à un autre site.
- Clés chiffrées par Windows (DPAPI), empreinte du noyau C++ contrôlée à chaque lancement.

## Limites

- Une clé API identifie ton compte auprès du site, même à travers Tor.
- Tor cache ton adresse au site, pas l'usage de Tor à ton fournisseur d'accès.
- Un logiciel malveillant déjà actif dans ta session Windows peut lire ce que tu peux lire, clés comprises.
- Les archives RAR et 7z sont refusées.

## Tests

```powershell
python -m unittest discover -s tests -t .
```

`tests/fuzz.cpp` soumet le noyau à des fichiers mutés au hasard.

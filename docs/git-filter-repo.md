# TP DevSecOps (Partie 3) : Purger l'historique Git avec git-filter-repo

## Objectif

Nettoyer définitivement un dépôt GitHub pollué par des secrets :

* Remplacer les secrets en clair présents dans le code source sur toute l'historique.
* Supprimer intégralement le fichier `.env` de tous les commits passés.
* Réécrire l'historique distant et vérifier que le pipeline CI repasse au vert.

**Rappel sécurité :** La réécriture d'historique ne remplace jamais la révocation de la clé (quelqu'un a pu cloner le dépôt entre-temps). Elle sert à assainir le dépôt et débloquer les outils de scan.

Tout secret exposé en clair dans le code doit etre considere compromis.

Faire la rotation de la clé et utiliser un coffre fort numérique pour stocker la nouvelle clé.

Utiliser git filter repos pour faire le nettoyage.

---

## Étape 1 : Installer git-filter-repo (Windows & macOS)

Ouvrez un terminal (PowerShell / Git Bash sur Windows, Terminal sur macOS) et exécutez la commande adaptée :

### macOS (via Homebrew)

```bash
brew install git-filter-repo
```

### Windows (via pip / Python)

```bash
pip install git-filter-repo
```

Alternative Windows sans Python : téléchargez le script git-filter-repo depuis le dépôt officiel GitHub et placez-le dans `C:\Program Files\Git\mingw64\bin\`.

Vérifiez l'installation :

```bash
git filter-repo --version
```

---

## Étape 2 : Travailler sur un clone miroir propre

git-filter-repo refuse de s'exécuter sur un dépôt de travail classique pour éviter les pertes de données accidentelles. Clonez votre dépôt en mode `--mirror` dans un dossier temporaire :

```bash
git clone --mirror https://github.com/VOTRE_PSEUDO/VOTRE_REPO.git repo-clean.git
cd repo-clean.git
```

---

## Étape 3 : Cas 1 — Caviarder (remplacer) les secrets en clair dans les fichiers

Si vous avez écrit une clé API directement dans un fichier de code (ex: `app.py`) que vous souhaitez conservertout en effaçant la valeur du secret dans tous les commits :

Créez un fichier de règles `replacements.txt` (en dehors du dossier `.git` ou dans un dossier parent) :

### macOS / Linux / Git Bash

```bash
cat <<EOF > ../replacements.txt
COLLEZ_VOTRE_CLE_EN_CLAIR_ICI==>***REDACTED_SECRET***
EOF
```

### Windows (PowerShell)

```powershell
"COLLEZ_VOTRE_CLE_EN_CLAIR_ICI==>***REDACTED_SECRET***" | Out-File -Encoding utf8 ../replacements.txt
```

Appliquez le remplacement sur toute l'historique :

```bash
git filter-repo --replace-text ../replacements.txt
```

---

## Étape 4 : Cas 2 — Supprimer totalement le fichier `.env` de l'historique

Si un fichier entier (`.env`) n'aurait jamais dû être versionné :

```bash
git filter-repo --invert-paths --path .env --force
```

Note : `--invert-paths` signifie « garder tout SAUF le chemin indiqué ».

---

## Étape 5 : Pousser l'historique réécrit sur GitHub

git-filter-repo supprime automatiquement le lien `origin` par sécurité. Il faut le réattacher puis forcer le push :

Réajoutez le dépôt distant :

```bash
git remote add origin https://github.com/VOTRE_PSEUDO/VOTRE_REPO.git
```

Écrasez l'historique distant (branches et tags) :

```bash
git push --force --all
git push --force --tags
```

Si GitHub bloque le push sur main, désactivez temporairement la protection de branche dans Settings > Branches.

---

## Étape 6 : Vérification finale

Retournez sur votre dépôt GitHub > Commits : ouvrez les anciens commits qui contenaient le `.env` ou la clé en clair. Le fichier `.env` a disparu et la clé dans le code est remplacée par `***REDACTED_SECRET***`.

Allez dans l'onglet Actions : le pipeline Gitleaks / TruffleHog s'est relancé et passe désormais au vert✅.

**Important :** Supprimez votre ancien dossier de travail local sur votre PC et re-clonez proprement le dépôt (`git clone ...`). Ne faites surtout pas de `git pull` depuis l'ancien dossier, sinon vous réinjecterez l'historique pollué.

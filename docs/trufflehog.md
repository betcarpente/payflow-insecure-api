# TP DevSecOps : Détection et Vérification active de secrets avec TruffleHog

## Objectifs pédagogiques

* Comprendre la différence entre une détection statique (regex/entropie) et une vérification dynamique(Verified Secrets).
* Scanner un dépôt Git et son historique avec TruffleHog.
* Constater qu'un simple `git rm` ne supprime pas un secret de l'historique Git.

---

## Étape 1 : Générer une clé d'API de test (à révoquer à la fin du TP)

Pour démontrer la capacité de TruffleHog à tester la validité d'un secret, vous allez créer un jeton d'accès personnel (PAT) temporaire sur votre compte GitHub :

* Connectez-vous à GitHub > Settings > Developer settings (tout en bas à gauche).
* Allez dans Personal access tokens > Tokens (classic) > Generate new token (classic).
* Nommez-le `tp-trufflehog-test`, mettez une expiration à 1 jour, et ne cochez aucune permission (aucun droit requis pour que TruffleHog confirme l'identité du jeton).
* Copiez la clé générée (`ghp_...`).

---

## Étape 2 : Installer TruffleHog en local

Exécutez la commande correspondant à votre système d'exploitation :

### macOS (Homebrew)

```bash
brew install trufflehog
```

### Linux / WSL

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
```

### Via Docker (tous systèmes, sans installation)

Remplacez simplement `trufflehog` par `docker run --rm -v "$PWD:/pwd" trufflesecurity/trufflehog:latest` dans les commandes suivantes.

Vérifiez l'installation :

```bash
trufflehog --version
```

---

## Étape 3 : Simuler une fuite puis un "faux" nettoyage Git

Créez un dépôt Git local vierge :

```bash
mkdir tp-secret-scan && cd tp-secret-scan
git init
```

Créez un fichier `.env` contenant votre vraie clé GitHub temporaire ainsi qu'une fausse clé AWS :

```bash
cat <<EOF > .env
GITHUB_TOKEN=COLLEZ_VOTRE_CLE_GHP_ICI
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
EOF
```

Commitez le fichier par erreur :

```bash
git add .env
git commit -m "feat: add initial configuration"
```

Le réflexe classique (mais insuffisant) : Vous réalisez votre erreur, vous supprimez le fichier et faites un second commit :

```bash
git rm .env
echo "README" > README.md
git add README.md
git commit -m "fix: remove sensitive env file"
```

Vérifiez avec `ls -la` : le fichier `.env` a bien disparu de votre dossier.

---

## Étape 4 : Scanner l'historique avec TruffleHog

Lancez l'analyse complète de votre dépôt Git local :

```bash
trufflehog git file://.
```

### Questions d'analyse

* Combien de secrets TruffleHog a-t-il trouvés malgré la suppression du fichier `.env` ?
* Quelle est la différence d'affichage entre votre token GitHub et la fausse clé AWS dans la sortie du terminal ?

Relancez le scan en filtrant uniquement les secrets exploitables :

```bash
trufflehog git file://. --only-verified
```

Pourquoi cette option est-elle cruciale en entreprise lorsqu'on audite des centaines de dépôts hérités ?

---

## Étape 5 : Remédiation obligatoire (Révocation)

Un secret exposé dans l'historique Git doit toujours être considéré comme compromis.

* Retournez sur GitHub > Settings > Developer settings > Personal access tokens.
* Cliquez sur Delete à côté de votre token `tp-trufflehog-test`.

Relancez la commande de vérification :

```bash
trufflehog git file://. --only-verified
```

**Constat :** Le secret est toujours présent dans l'historique Git (visible sans `--only-verified`), mais TruffleHog confirme désormais qu'il n'est plus actif (0 verified secrets).

---

## Livrable attendu

* Une capture d'écran du terminal montrant la détection du secret Verified à l'étape 4, puis le résultat à 0après révocation à l'étape 5.
* Une réponse en 3 lignes expliquant pourquoi la révocation de la clé prime toujours sur la réécriture de l'historique Git (git filter-repo / BFG).

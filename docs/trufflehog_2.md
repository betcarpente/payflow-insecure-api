# TP DevSecOps (Partie 2) : Automatiser TruffleHog dans GitHub Actions

## Objectifs pédagogiques

* Intégrer un contrôle de sécurité bloquant (Quality Gate) dans un pipeline CI/CD GitHub Actions.
* Comprendre la gestion de la plage de commits (base et head) lors d'un scan sur push ou pull_request.
* Observer le comportement de l'option `--fail` couplée à `--only-verified`.

---

## Étape 1 : Créer un dépôt GitHub dédié au TP

Sur GitHub, créez un nouveau dépôt nommé `tp-trufflehog-ci` (en Public ou Private).

Clonez-le sur votre machine :

```bash
git clone https://github.com/VOTRE_PSEUDO/tp-trufflehog-ci.git
cd tp-trufflehog-ci
```

---

## Étape 2 : Mettre en place le workflow GitHub Actions

Créez l'arborescence `.github/workflows/` et ajoutez le fichier `trufflehog.yml` :

```bash
mkdir -p .github/workflows
```

Contenu de `.github/workflows/trufflehog.yml` :

```yaml
name: DevSecOps - TruffleHog Secret Scan
on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

jobs:
  trufflehog:
    name: Scan Verified Secrets
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0 # Indispensable pour analyser tout l'historique des commits

      - name: TruffleHog OSS Scan
        uses: trufflesecurity/trufflehog@main
        with:
          # Analyse tout le dépôt (ou uniquement le différentiel sur une PR)
          extra_args: --only-verified --fail
```

### Points clés de cette configuration

* `fetch-depth: 0` : Sans cette option, GitHub Actions ne télécharge que le dernier commit (shallow clone) et rate les secrets cachés dans les commits précédents.
* `--only-verified` : Le pipeline ne déclenche pas de faux positifs sur des chaînes d'exemple ; il bloque uniquement si un secret est réellement actif.
* `--fail` : Force TruffleHog à renvoyer un code de sortie 1 dès qu'un secret vérifié est détecté, ce qui fait échouer le job.

Commitez et poussez ce workflow sur main :

```bash
git add .github/workflows/trufflehog.yml
git commit -m "ci: add trufflehog secret scanning workflow"
git push origin main
```

Vérifiez dans l'onglet Actions de votre dépôt que le premier run passe au vert.

---

## Étape 3 : Tester le blocage sur une Pull Request

> **Note :** GitHub intègre une protection native (Push Protection) qui rejette automatiquement les `ghp_...` avant même qu'ils n'atteignent le serveur. Pour tester notre pipeline CI sans être bloqué par GitHub avant l'exécution du workflow, nous allons utiliser une clé API de test d'un service tiers (ex: une clé API gratuite OpenWeatherMap, Stripe Test `sk_test_...`, ou un Webhook Slack/Discord temporaire).

Créez une nouvelle branche de travail :

```bash
git checkout -b feature/api-integration
```

Ajoutez un fichier `app.py` contenant votre clé de test active (ou un webhook Discord/Slack temporaire) :

```python
# app.py
WEBHOOK_URL = "COLLEZ_VOTRE_CLE_OU_WEBHOOK_ACTIF_ICI"

def notify():
    print("Sending alert...")
```

Commitez et poussez votre branche :

```bash
git add app.py
git commit -m "feat: add alert notification script"
git push origin feature/api-integration
```

Sur GitHub, ouvrez une Pull Request de `feature/api-integration` vers `main`.

Patientez quelques secondes et observez l'encart de vérification en bas de la Pull Request :

* Le check **DevSecOps - TruffleHog Secret Scan** passe au rouge (❌).
* Cliquez sur Details pour lire le rapport dans les logs GitHub Actions (Found verified result).

---

## Étape 4 : Corriger la Pull Request et valider le merge

Pour débloquer la Pull Request proprement :

* Révoquez / supprimez immédiatement la clé ou le webhook exposé sur la plateforme concernée.
* Remplacez la valeur en dur par une variable d'environnement dans `app.py` :

```python
import os

WEBHOOK_URL = os.getenv("WEBHOOK_URL")

def notify():
    print("Sending alert...")
```

Commitez et poussez le correctif sur la même branche :

```bash
git add app.py
git commit -m "fix: use environment variable instead of hardcoded secret"
git push origin feature/api-integration
```

Retournez sur la Pull Request : le pipeline se relance automatiquement et passe au vert (✅) car le secret n'est plus valide (verified = false).

---

## Questions de synthèse (à rendre avec le lien du dépôt)

1. Pourquoi le pipeline est-il repassé au vert à l'étape 4 alors que le commit contenant la clé est toujours dans l'historique de la branche `feature/api-integration` ? (Indice : lien entre révocation et `--only-verified`).
2. Quelle faille subsiste si un développeur pousse un secret qui n'est pas encore supporté par un vérificateur TruffleHog (ex: un mot de passe de base de données interne) ? Comment combiner Gitleaks et TruffleHog dans une stratégie DevSecOps complète ?

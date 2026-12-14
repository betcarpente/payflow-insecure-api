# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Noa Carpentier, Salomé PORTOS  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* Secrets purgés via `git-filter-repo` : le fichier `.env` (commit « feat: add staging environment config for payment gateway ») a été retiré de tous les commits avec `--invert-paths --path .env`. Il contenait une clé AWS, une clé Stripe de staging, une clé Anthropic forgée et une URL de base de données. Les deux secrets codés en dur dans `app/config.py` (`JWT_SIGNING_KEY`, `STRIPE_WEBHOOK_SECRET`) ont été remplacés par `***REDACTED_SECRET***` dans tout l'historique avec `--replace-text`, de même que la clé d'exemple AWS présente dans `docs/trufflehog.md`. Le code actif lit désormais ces valeurs avec `os.getenv`. Un simple `git rm` ne suffisait pas : le fichier restait lisible dans les anciens commits. Vérification avant push : `gitleaks git --log-opts="--all"` sur la copie miroir réécrite, « no leaks found » sur toutes les branches, puis push forcé.
* Preuve de vérification active TruffleHog : un token GitHub classic sans aucune permission, expirant le jour même, a été commité sur une branche locale jamais poussée (la Push Protection de GitHub bloque les tokens GitHub au push). `trufflehog git file://. --only-verified` l'a détecté comme « Found verified result » (Detector Type: Github). Le token a été révoqué immédiatement sur GitHub, et le même scan est retombé à 0 verified. Sans filtre, le token apparaît toujours, mais comme « unverified ». La révocation prime sur la réécriture d'historique : un secret poussé a pu être cloné dès la première seconde. La purge assainit le dépôt, seule la révocation rend le secret inutilisable.
* Allowlist `.gitleaks.toml` : l'exception ne vise que la clé Stripe factice (`sk_test_...`) utilisée par les tests de `tests/test_api.py`. Avec `condition = "AND"`, un résultat n'est ignoré que si le chemin et la valeur correspondent tous les deux. Tout autre secret dans ce fichier, ou cette clé ailleurs dans le dépôt, reste détecté. Une règle `discord-webhook-url` a aussi été ajoutée et testée en local sur un webhook réel jamais commité. Gitleaks l'a détecté par sa forme, sans pouvoir vérifier s'il est actif : il est complémentaire de TruffleHog, qui ne remonte que les secrets confirmés.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

Utilisation de #nosemgrep sur main.py (ligne 68-69) sur une vulnérabilité lié au type de hash (MD5), considéré comme vulnérable. Cependant, les tests veulent un hash au format MD5. Ce n'est pas un hash sensible, la donnée est le contenu de la variable raw_cache_key contenant l'invoice id, le nombre et la currency.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Exemple entre dépendance directe et transitive :** pytest est une dépendance directe déclarée dans requirements.txt. 
Elle contient plusieurs dépendances, dont colorama. C'est pas une dépence appelée par le fichier requirements.txt, mais ajouté comme dépendance : `pytest → colorama`
* **Reachability** : une vulnérabilité sur le paquet, ici "colorama", ne permet pas de dire qu'elle est exploitable. Il faut vérifier plusieurs éléments comme la présence du paquet ou son utilisation réelle dans le code, (import, commande etc...)

* **Conclusion de triage :** une vulnérabilité prouvée "unreachable" reçoit un coefficient d'exploitabilité égal à 0 et un priorité minimale : P4.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *~1.5 GB* | *~ 250MB* |
| **Runtime User (`UID`)** | `root (0)` | *appuser (5900)* |
| **Shell / `curl` / `nc` Present** | Yes | *No* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *12* | *0* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* Moteur de triage : `triage/prioritize.py` applique Score = Contexte actif (1-3) × Sévérité (1-3) × Exploitabilité réelle (0-3), puis classe de P0 (≥ 18, < 24h) à P4 (0-1, clôturé). Il lit le rapport Trivy initial (`triage/trivy_initial_report.sarif`, scan du `requirements.txt` vulnérable avant correction) et le jeu Mock enrichi, puis génère `triage/report_p0_p4.md`.
* Résultat : le Mock s'étale sur toute l'échelle (P0 : 2, P1 : 2, P2 : 2, P3 : 3, P4 : 3), alors que les 12 alertes Trivy (python-multipart, urllib3) tombent toutes en P2 (3 × 2 × 1 = 6). Un scanner brut ne fournit ni le contexte de l'actif, ni le statut CISA KEV, ni la reachability. Le script applique donc des valeurs par défaut (actif exposé, exploitabilité inconnue) et le classement devient plat.
* Limites du CVSS brut : `xz-utils` (CVSS 10.0) et `jackson-databind` (CVSS 9.8) passent en P4, car le code vulnérable n'est jamais exécuté (`UNREACHABLE` multiplie par 0). À l'inverse, `starlette` (CVSS 8.7, seulement HIGH) monte en P0 car elle est exploitée activement (CISA KEV) sur une API exposée à Internet. Dans le SARIF réel, `CVE-2023-43804` est étiquetée HIGH avec un CVSS v3 de 5.9 : la sévérité brute ne reflète pas le risque réel.
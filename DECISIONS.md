# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** *(list cleaned files/commits in `.env` and `app/config.py`)*
* **TruffleHog active verification proof (temporary live secret + revocation):** *(document the temporary zero-privilege secret tested, verified detection, immediate revocation, return to `0 verified`, and why revocation always takes priority over history rewriting)*
* **`.gitleaks.toml` allowlist rationale:** *(justify scoping the allowlist strictly to the test fixture in `tests/test_api.py`)*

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
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*

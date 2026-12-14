# Rapport de priorisation P0 à P4 - payflow-insecure-api

Formule : Score = Contexte actif (1-3) x Sévérité CVSS (1-3) x Exploitabilité réelle (0-3)

## 1. Synthèse comparative

| Priorité | SLA | Mock enrichi | Trivy réel |
| :---: | --- | ---: | ---: |
| P0 | < 24h | 2 | 0 |
| P1 | 7 jours | 2 | 0 |
| P2 | 30 jours | 2 | 12 |
| P3 | 90 jours | 3 | 0 |
| P4 | Clôturé | 3 | 0 |
| Total | | 12 | 12 |

## 2. Classement détaillé - jeu Mock enrichi (vuln_export.json)

| Rang | CVE | Paquet | Actif | Contexte | Sévérité | CVSS | Exploitabilité | Calcul | Score | Priorité | SLA |
| ---: | --- | --- | --- | --- | --- | ---: | --- | --- | ---: | :---: | --- |
| 1 | CVE-2024-24762 | python-multipart@0.0.6 | payflow-auth-gateway | INTERNET_FACING_CRITICAL | CRITICAL | 9.1 | CISA_KEV_EXPLOITED | 3 x 3 x 3 | 27 | P0 | < 24h |
| 2 | CVE-2024-47874 | starlette@0.35.1 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.7 | CISA_KEV_EXPLOITED | 3 x 2 x 3 | 18 | P0 | < 24h |
| 3 | CVE-2024-37891 | urllib3@1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL | 9.0 | PUBLIC_POC | 2 x 3 x 2 | 12 | P1 | 7 jours |
| 4 | CVE-2024-34064 | jinja2@3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | PUBLIC_POC | 3 x 2 x 2 | 12 | P1 | 7 jours |
| 5 | CVE-2023-45803 | urllib3@1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | HIGH | 7.1 | PUBLIC_POC | 2 x 2 x 2 | 8 | P2 | 30 jours |
| 6 | CVE-2024-35195 | requests@2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.4 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 7 | CVE-2024-22195 | jinja2@3.1.2 | payflow-billing-batch | INTERNAL_BATCH | HIGH | 7.2 | PUBLIC_POC | 1 x 2 x 2 | 4 | P3 | 90 jours |
| 8 | CVE-2024-53981 | python-multipart@0.0.6 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | MEDIUM | 5.3 | PUBLIC_POC | 2 x 1 x 2 | 4 | P3 | 90 jours |
| 9 | CVE-2023-43804 | urllib3@1.26.16 | payflow-billing-batch | INTERNAL_BATCH | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 1 x 2 x 1 | 2 | P3 | 90 jours |
| 10 | CVE-2024-47081 | requests@2.31.0 | payflow-billing-batch | INTERNAL_BATCH | LOW | 3.7 | NO_KNOWN_EXPLOIT | 1 x 1 x 1 | 1 | P4 | Clôturé |
| 11 | CVE-2024-3094 | xz-utils@5.6.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | CRITICAL | 10.0 | UNREACHABLE | 3 x 3 x 0 | 0 | P4 | Clôturé |
| 12 | CVE-2023-35116 | jackson-databind@2.14.0 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL | 9.8 | UNREACHABLE | 2 x 3 x 0 | 0 | P4 | Clôturé |

## 3. Classement détaillé - scan Trivy réel (payflow-insecure-api)

| Rang | CVE | Paquet | Actif | Contexte | Sévérité | CVSS | Exploitabilité | Calcul | Score | Priorité | SLA |
| ---: | --- | --- | --- | --- | --- | ---: | --- | --- | ---: | :---: | --- |
| 1 | CVE-2026-24486 | python-multipart@0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.6 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 2 | CVE-2025-66418 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.0 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 3 | CVE-2025-66471 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.0 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 4 | CVE-2026-97687 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.0 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 5 | CVE-2026-97689 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.0 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 6 | CVE-2024-24762 | python-multipart@0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 7 | CVE-2024-53981 | python-multipart@0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 8 | CVE-2026-42561 | python-multipart@0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 9 | CVE-2026-53539 | python-multipart@0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 10 | CVE-2026-21441 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 11 | CVE-2023-43804 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 5.9 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |
| 12 | CVE-2026-44431 | urllib3@1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 5.3 | NO_KNOWN_EXPLOIT | 3 x 2 x 1 | 6 | P2 | 30 jours |

## 4. Métadonnées absentes d'un scanner brut

| Métadonnée | Mock enrichi | Trivy brut | Conséquence |
| --- | --- | --- | --- |
| Contexte de l'actif | Renseigné par actif (exposition Internet, interne, batch) | Absent, valeur par défaut INTERNET_FACING_CRITICAL | Tout est traité comme exposé |
| CISA KEV | Indique si la CVE est exploitée activement | Absent | Impossible de faire monter une CVE en P0 |
| Reachability | UNREACHABLE possible (score 0) | Absent, valeur par défaut NO_KNOWN_EXPLOIT | Impossible de clôturer une CVE non atteignable en P4 |
| Sévérité | Sévérité ajustée au contexte | Sévérité brute NVD/éditeur | Le CVSS seul ne mesure pas le risque réel |

Lecture : avec Trivy brut, toutes les alertes HIGH tombent au même score (3 x 2 x 1 = 6, soit P2). Le classement est plat. Dans le Mock, les mêmes familles de CVE s'étalent de P0 (KEV sur API publique) à P4 (CVSS 10.0 non atteignable).

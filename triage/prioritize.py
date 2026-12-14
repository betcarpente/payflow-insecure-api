#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _severity_from_cvss(score: float) -> str:
    """Map a numeric CVSS score to a severity level (used when the scanner gives no label)."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _parse_trivy_json(path: Path) -> List[Dict[str, Any]]:
    """Native Trivy JSON format: Results[].Vulnerabilities[]."""
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for result in data.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            cvss_score = 0.0
            for source in (v.get("CVSS") or {}).values():
                cvss_score = max(cvss_score, source.get("V3Score") or 0.0)
            findings.append({
                "cve_id": v["VulnerabilityID"],
                "package": v["PkgName"],
                "installed_version": v.get("InstalledVersion", "?"),
                "severity": v.get("Severity", "LOW").upper(),
                "cvss_score": cvss_score,
            })
    return findings


def _parse_trivy_sarif(path: Path) -> List[Dict[str, Any]]:
    """SARIF format: runs[].results[] (findings) + runs[].tool.driver.rules[] (CVE metadata)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for run in data.get("runs", []):
        rules = run["tool"]["driver"].get("rules", [])
        for result in run.get("results", []):
            rule = rules[result["ruleIndex"]]
            props = rule.get("properties", {})
            # Trivy stores the severity label in the rule tags (e.g. ["vulnerability", "security", "HIGH"])
            tags = [t.upper() for t in props.get("tags", [])]
            severity = next((t for t in tags if t in SEVERITY_SCORES), None)
            cvss_score = float(props.get("cvssv3_baseScore") or props.get("security-severity") or 0.0)
            if severity is None:
                severity = _severity_from_cvss(cvss_score)
            # Package name and installed version are only available in the result message text
            msg = result["message"]["text"]
            pkg = re.search(r"Package: (\S+)", msg)
            ver = re.search(r"Installed Version: (\S+)", msg)
            findings.append({
                "cve_id": result["ruleId"],
                "package": pkg.group(1) if pkg else "?",
                "installed_version": ver.group(1) if ver else "?",
                "severity": severity,
                "cvss_score": cvss_score,
            })
    return findings


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """Load the real Trivy SCA report (JSON first, SARIF as fallback) and normalize it
    to the same schema as vuln_export.json."""
    if trivy_json_path.exists():
        raw = _parse_trivy_json(trivy_json_path)
    elif trivy_sarif_path.exists():
        raw = _parse_trivy_sarif(trivy_sarif_path)
    else:
        raise FileNotFoundError(f"No Trivy report found ({trivy_json_path.name} or {trivy_sarif_path.name})")

    for v in raw:
        v["asset_name"] = default_asset
        v["asset_context"] = default_context
        # A raw scanner knows nothing about CISA KEV or code reachability,
        # so the neutral default value is applied.
        v["exploitability"] = "NO_KNOWN_EXPLOIT"
        v["notes"] = "Raw Trivy output: no KEV or reachability data"
    return raw


PRIORITY_MATRIX = [
    # (minimum score, priority, SLA, expected action), checked from highest to lowest
    (18, "P0", "< 24h", "Astreinte, blocage CI/CD, patch d'urgence ou WAF virtuel"),
    (12, "P1", "7 jours", "Correction obligatoire dans le sprint en cours"),
    (6, "P2", "30 jours", "Correction planifiée à la prochaine release"),
    (2, "P3", "90 jours", "Sprint de dette technique"),
    (0, "P4", "Clôturé", "Faux positif ou non atteignable : archivé avec justification"),
]


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Score = Asset context x CVSS severity x Real exploitability, then map to P0..P4."""
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES[vuln["severity"].upper()]
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    total_score = ctx_score * sev_score * exp_score

    for threshold, priority, sla, action in PRIORITY_MATRIX:
        if total_score >= threshold:
            break

    result = dict(vuln)
    result.update({
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    })
    return result


def _count_by_priority(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {p: 0 for _, p, _, _ in PRIORITY_MATRIX}
    for r in results:
        counts[r["priority"]] += 1
    return counts


def _ranking_table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| Rang | CVE | Paquet | Actif | Contexte | Sévérité | CVSS | Exploitabilité | Calcul | Score | Priorité | SLA |",
        "| ---: | --- | --- | --- | --- | --- | ---: | --- | --- | ---: | :---: | --- |",
    ]
    for i, r in enumerate(results, 1):
        lines.append(
            f"| {i} | {r['cve_id']} | {r['package']}@{r['installed_version']} | {r['asset_name']} "
            f"| {r['asset_context']} | {r['severity']} | {r.get('cvss_score', 0)} | {r['exploitability']} "
            f"| {r['ctx_score']} x {r['sev_score']} x {r['exp_score']} | {r['score']} | {r['priority']} | {r['sla']} |"
        )
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """Write triage/report_p0_p4.md: comparative summary, both rankings and raw scanner limits."""
    mock_counts = _count_by_priority(mock_results)
    trivy_counts = _count_by_priority(trivy_results)

    lines = [
        "# Rapport de priorisation P0 à P4 - payflow-insecure-api",
        "",
        "Formule : Score = Contexte actif (1-3) x Sévérité CVSS (1-3) x Exploitabilité réelle (0-3)",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock enrichi | Trivy réel |",
        "| :---: | --- | ---: | ---: |",
    ]
    for _, p, sla, _ in PRIORITY_MATRIX:
        lines.append(f"| {p} | {sla} | {mock_counts[p]} | {trivy_counts[p]} |")
    lines.append(f"| Total | | {len(mock_results)} | {len(trivy_results)} |")

    lines += ["", "## 2. Classement détaillé - jeu Mock enrichi (vuln_export.json)", ""]
    lines += _ranking_table(mock_results)

    lines += ["", "## 3. Classement détaillé - scan Trivy réel (payflow-insecure-api)", ""]
    lines += _ranking_table(trivy_results)

    lines += [
        "",
        "## 4. Métadonnées absentes d'un scanner brut",
        "",
        "| Métadonnée | Mock enrichi | Trivy brut | Conséquence |",
        "| --- | --- | --- | --- |",
        "| Contexte de l'actif | Renseigné par actif (exposition Internet, interne, batch) | Absent, valeur par défaut INTERNET_FACING_CRITICAL | Tout est traité comme exposé |",
        "| CISA KEV | Indique si la CVE est exploitée activement | Absent | Impossible de faire monter une CVE en P0 |",
        "| Reachability | UNREACHABLE possible (score 0) | Absent, valeur par défaut NO_KNOWN_EXPLOIT | Impossible de clôturer une CVE non atteignable en P4 |",
        "| Sévérité | Sévérité ajustée au contexte | Sévérité brute NVD/éditeur | Le CVSS seul ne mesure pas le risque réel |",
        "",
        "Lecture : avec Trivy brut, toutes les alertes HIGH tombent au même score "
        "(3 x 2 x 1 = 6, soit P2). Le classement est plat. Dans le Mock, les mêmes familles "
        "de CVE s'étalent de P0 (KEV sur API publique) à P4 (CVSS 10.0 non atteignable).",
        "",
    ]
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()

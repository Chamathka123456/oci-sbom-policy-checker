from typing import Any
import httpx

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def check_packages_osv(packages: list[dict[str, str]], timeout: float = 10.0) -> list[dict[str, str]]:
    if not packages:
        return []

    queries = []
    for pkg in packages:
        queries.append({
            "version": pkg["version"],
            "package": {
                "name": pkg["name"],
                "ecosystem": pkg["ecosystem"],
            },
        })

    findings: list[dict[str, str]] = []
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.post(OSV_BATCH_URL, json={"queries": queries})
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPError as exc:
        return [{
            "check": "osv_lookup",
            "severity": "WARN",
            "target": "api.osv.dev",
            "detail": f"Could not query OSV API ({exc}).",
        }]

    results: list[dict[str, Any]] = payload.get("results") or []
    for pkg, res in zip(packages, results):
        vulns = res.get("vulns") or []
        for vuln in vulns:
            vuln_id = vuln.get("id", "UNKNOWN")
            findings.append({
                "check": "package_vuln",
                "severity": "HIGH",
                "target": f"{pkg['ecosystem']}:{pkg['name']}@{pkg['version']}",
                "detail": f"Matched advisory {vuln_id} on OSV.",
            })

    return findings
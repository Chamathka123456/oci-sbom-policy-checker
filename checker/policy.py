from typing import Any
import yaml


def load_policy(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return {
        "block_root_user": bool(data.get("block_root_user", True)),
        "block_env_secrets": bool(data.get("block_env_secrets", True)),
        "max_vulnerabilities": int(data.get("max_vulnerabilities", 0)),
        "secret_key_patterns": list(
            data.get("secret_key_patterns") or ["SECRET", "PASSWORD", "API_KEY", "TOKEN"]
        ),
    }


def evaluate_policy(
    findings: list[dict[str, str]], policy: dict[str, Any]
) -> tuple[bool, list[str]]:
    reasons: list[str] = []

    root_hits = [f for f in findings if f["check"] == "root_user"]
    if policy["block_root_user"] and root_hits:
        reasons.append(f"Disallowed root user ({len(root_hits)} finding(s)).")

    secret_hits = [f for f in findings if f["check"] == "env_secret"]
    if policy["block_env_secrets"] and secret_hits:
        reasons.append(f"Potential secret in image ENV ({len(secret_hits)} finding(s)).")

    vuln_hits = [f for f in findings if f["check"] == "package_vuln"]
    if len(vuln_hits) > policy["max_vulnerabilities"]:
        reasons.append(
            f"Found {len(vuln_hits)} package advisories (allowed max: {policy['max_vulnerabilities']})."
        )

    passed = len(reasons) == 0
    return passed, reasons
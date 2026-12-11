from typing import Any


def audit_image_config(image_record: dict[str, Any], secret_patterns: list[str]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    config = image_record.get("Config") or {}

    user = (config.get("User") or "").strip()
    if user in ("", "root", "0", "0:0"):
        findings.append({
            "check": "root_user",
            "severity": "HIGH",
            "target": f"User={user or '<empty>'}",
            "detail": "Container runs as root by default; set a non-root USER in Dockerfile.",
        })

    env_vars = config.get("Env") or []
    upper_patterns = [p.upper() for p in secret_patterns]
    for entry in env_vars:
        if "=" not in entry:
            continue
        key, _val = entry.split("=", 1)
        upper_key = key.upper()
        if any(pat in upper_key for pat in upper_patterns):
            findings.append({
                "check": "env_secret",
                "severity": "HIGH",
                "target": f"ENV:{key}",
                "detail": "Environment variable name suggests a credential or secret in image metadata.",
            })

    return findings
import argparse
import json
import sys
from typing import Any
from rich.console import Console
from rich.table import Table

from checker.image_audit import audit_image_config
from checker.osv_client import check_packages_osv
from checker.policy import evaluate_policy, load_policy

console = Console()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OCI Image & SBOM Policy Verifier")
    parser.add_argument("--manifest", required=True, help="Path to docker inspect JSON file")
    parser.add_argument("--policy", default="policy.yaml", help="Path to policy YAML file")
    parser.add_argument("--report", default="report.json", help="Output JSON report path")
    return parser.parse_args()


def load_manifest(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, list) and data:
        return data[0]
    if isinstance(data, dict):
        return data
    raise ValueError("Manifest JSON must be a non-empty list or object.")


def main() -> int:
    args = parse_args()
    policy = load_policy(args.policy)
    image_record = load_manifest(args.manifest)

    tags = image_record.get("RepoTags") or [image_record.get("Id", "unknown-image")]
    image_name = tags[0]

    findings: list[dict[str, str]] = []
    findings.extend(audit_image_config(image_record, policy["secret_key_patterns"]))

    packages = image_record.get("packages") or []
    findings.extend(check_packages_osv(packages))

    passed, reasons = evaluate_policy(findings, policy)

    table = Table(title=f"Policy Audit: {image_name}")
    table.add_column("Severity", style="bold")
    table.add_column("Check")
    table.add_column("Target")
    table.add_column("Detail")

    for item in findings:
        table.add_row(item["severity"], item["check"], item["target"], item["detail"])

    console.print(table)

    report_payload = {
        "image": image_name,
        "passed": passed,
        "failure_reasons": reasons,
        "findings": findings,
    }
    with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(report_payload, handle, indent=2)

    if passed:
        console.print("[bold green]POLICY PASSED[/bold green]")
        return 0

    console.print("[bold red]POLICY FAILED[/bold red]")
    for reason in reasons:
        console.print(f"- {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
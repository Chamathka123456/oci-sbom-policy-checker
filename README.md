oci-sbom-policy-checker
A lightweight CLI policy verifier that audits container image configuration metadata (User, environment variable names) and checks declared packages against the live OSV vulnerability database (api.osv.dev) before deployment.

Features
Image Config Auditing (checker/image_audit.py): Flags containers running as root (or empty User) and environment variable names matching secret patterns (SECRET, PASSWORD, API_KEY, TOKEN, PRIVATE_KEY).

Batch Advisory Lookup (checker/osv_client.py): Queries [https://api.osv.dev/v1/querybatch](https://api.osv.dev/v1/querybatch) for package names, versions, and ecosystems (PyPI, npm, Alpine, Debian, etc.).

Policy Gate & Exit Codes (checker/policy.py, main.py): Evaluates rules from policy.yaml, prints a rich terminal table, writes report.json, and exits with code 1 on failure or 0 on pass.

Project Structure
Plaintext
oci-sbom-policy-checker/
├── checker/
│   ├── __init__.py
│   ├── image_audit.py
│   ├── osv_client.py
│   └── policy.py
├── examples/
│   └── sample_image.json
├── main.py
├── policy.yaml
└── requirements.txt
Setup
Bash
git clone https://github.com/Chamathka123456/oci-sbom-policy-checker.git
cd oci-sbom-policy-checker

python -m venv .venv
# Windows (CMD):
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
Policy Configuration (policy.yaml)
YAML
block_root_user: true
block_env_secrets: true
max_vulnerabilities: 0
secret_key_patterns:
  - SECRET
  - PASSWORD
  - API_KEY
  - TOKEN
  - PRIVATE_KEY
Usage
1. Failing Run (Vulnerable / Misconfigured Sample)
Bash
python main.py --manifest examples/sample_image.json --policy policy.yaml
Example output:

Plaintext
                           Policy Audit: demo-app:latest
┏━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Check        ┃ Target               ┃ Detail                           ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ root_user    │ User=<empty>         │ Container runs as root by        │
│          │              │                      │ default; set a non-root USER in  │
│          │              │                      │ Dockerfile.                      │
│ HIGH     │ env_secret   │ ENV:STRIPE_API_KEY   │ Environment variable name        │
│          │              │                      │ suggests a credential or secret  │
│          │              │                      │ in image metadata.               │
│ HIGH     │ package_vuln │ PyPI:requests@2.19.0 │ Matched advisory GHSA-... on     │
│          │              │                      │ OSV.                             │
└──────────┴──────────────┴──────────────────────┴──────────────────────────────────┘
POLICY FAILED
- Disallowed root user (1 finding(s)).
- Potential secret in image ENV (1 finding(s)).
- Found 36 package advisories (allowed max: 0).
2. Passing Run (Remediated Config & Patched Packages)
Update User to a non-root user (such as "appuser"), remove secret-like keys from Env, and update packages to current versions in a clean manifest, then run:

Bash
python main.py --manifest examples/clean_image.json --policy policy.yaml --report clean_report.json
Expected output:

All checks pass within policy.yaml limits.

POLICY PASSED is printed to the terminal with exit code 0.

Limitations & Scope
Static Metadata & Declared Packages: Inspects image config and supplied package lists rather than running dynamic container exploits or scanning arbitrary filesystem layers.

Advisory Coverage: Relies on network reachability to api.osv.dev and exact version matching for listed packages.
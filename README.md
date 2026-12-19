# CloudGuard

**CloudGuard** is a local-first static security scanner for **AWS Terraform** configurations and **Kubernetes** manifests. It inspects infrastructure configs before deployment against 20 built-in rules (**CIS AWS**, **CIS Kubernetes**, **NSA/CISA**, **AWS Security Guide**, and **CWE-798**), resolves cross-file Terraform variables and `.tfvars`, tracks inline `# guard:ignore` suppressions, and reports deterministic run telemetry.

## Supported Inputs

- **AWS Terraform:** `.tf`, `.tf.json`, `.tfvars`, and `terraform show -json` plan outputs (with cross-file `var.*`, `local.*`, and `.tfvars` resolution)
- **Kubernetes:** Multi-document `.yaml`/`.yml` manifests and piped output from `helm template` or `kustomize build`

## Installation & Testing

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"   # or: pip install -r requirements.txt
```

Run tests or verify against the benchmark fixtures:

```bash
pytest
cloudguard benchmark
```

---

## Commands & Options

CloudGuard separates **rule configuration** from **scanning**: any rule changes are configured first via `cloudguard rules`, and subsequent `cloudguard scan` and `cloudguard benchmark` runs automatically use that active rule set until reset.

### `cloudguard rules` — View, Customize, or Reset Active Rules

```bash
# View currently active rules (defaults to all 20 built-in rules)
cloudguard rules
cloudguard rules --provider aws
cloudguard rules --provider kubernetes --format json

# Layer custom organization YAML rules on top of the active rules
cloudguard rules --extra-rules-dir path/to/org-rules

# Replace the built-in YAML rules directory with a custom directory
cloudguard rules --rules-dir path/to/custom-rules

# Restrict active rules to a minimum severity (CRITICAL, HIGH, MEDIUM, LOW)
cloudguard rules --severity HIGH

# Reset active rules back to the built-in 20 defaults
cloudguard rules --reset
```

### `cloudguard scan` — Scan Files, Directories, or Stdin

```bash
# Scan a directory, single file, or multiple files (respects .gitignore)
cloudguard scan path/to/iac
cloudguard scan path/to/main.tf
cloudguard scan main.tf variables.tf terraform.tfvars

# Scan piped output from Helm, Kustomize, or Terraform plans
helm template my-release ./chart | cloudguard scan -
kustomize build overlays/prod | cloudguard scan -
terraform show -json tfplan | cloudguard scan -

# Export reports in JSON, Markdown, or SARIF 2.1.0
cloudguard scan path/to/iac --format json -o report.json
cloudguard scan path/to/iac --format markdown -o report.md
cloudguard scan path/to/iac --format sarif -o results.sarif

# Compare against a prior JSON baseline (resolved / remaining / new)
cloudguard scan path/to/iac --diff-from baseline.json
```

### Output Formats (`--format`, `-o`)

| Format | Flag | Best For |
| :--- | :--- | :--- |
| **Table** *(default)* | `--format table` | Local developer triage in the terminal |
| **JSON** | `--format json` | Automation, SIEM ingestion, and `--diff-from` baselines |
| **Markdown** | `--format markdown` | Pull request comments and security reviews |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning, GitLab, and IDE inline alerts |

### `cloudguard benchmark` — Run Ground-Truth Verification

```bash
cloudguard benchmark
cloudguard benchmark --format json
```

---

## Common Processes

### 1. Quick Local Security Check
Scan a Terraform or Kubernetes directory (or a single file) using the 20 default rules:
```bash
cloudguard scan ./infra
```

### 2. Scanning with Custom Rules, Then Resetting to Defaults
Configure your rule set first with `cloudguard rules`, run your scan, and reset when finished:
```bash
# Add custom org rules and focus on HIGH/CRITICAL findings
cloudguard rules --extra-rules-dir ./org-rules --severity HIGH

# Run scan (automatically uses the configured rules)
cloudguard scan ./infra --format markdown -o security-review.md

# Reset back to the 20 built-in default rules
cloudguard rules --reset
```

### 3. Tracking Fixes Over Time (Baseline Remediation Diff)
Take a baseline snapshot before making changes, fix misconfigurations, then verify exactly what was resolved:
```bash
# Step 1: Capture baseline before fixes
cloudguard scan ./infra --format json -o baseline.json

# Step 2: Edit your Terraform / Kubernetes files to remediate issues

# Step 3: Re-scan against the baseline to see resolved, remaining, and new findings
cloudguard scan ./infra --diff-from baseline.json
```

### 4. Scanning Rendered Helm Charts or Kustomize Overlays
Pipe rendered Kubernetes YAML straight into CloudGuard without writing temporary files:
```bash
helm template prod-api ./charts/api | cloudguard scan -
kustomize build ./k8s/overlays/prod | cloudguard scan - --format sarif -o results.sarif
```

### 5. Documenting Intentional Exceptions (`# guard:ignore`)
Silence an approved exception directly above or inline on a resource/container. Suppressed findings are excluded from active findings while remaining transparently logged under `suppressed_findings`:
```hcl
# guard:ignore=TF-AWS-001 reason="Public static website assets"
resource "aws_s3_bucket" "public_assets" {
  bucket = "my-public-site-assets"
}
```

### 6. Exporting Results for Pull Requests & GitHub Code Scanning
```bash
# Paste-ready Markdown report for PR review
cloudguard scan ./infra --format markdown -o pr-report.md

# SARIF 2.1.0 file for GitHub Security -> Code scanning
cloudguard scan ./infra --format sarif -o cloudguard.sarif
```

---

## Built-in Security Rules (20 Rules)

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-009`):** Public S3 ACLs & public access blocks, wildcard IAM/trust policies, open sensitive Security Group ports (`22, 3389, 3306, 5432, 6379, 27017`), EBS/RDS encryption at rest, S3 server-side encryption & KMS key rotation, CloudTrail multi-region & log file validation, publicly accessible RDS/Redshift, EC2 IMDSv2 enforcement, and hardcoded secrets/credentials.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, `runAsNonRoot` / UID `0`, `allowPrivilegeEscalation: false`, host namespace sharing (`hostNetwork`/`hostPID`/`hostIPC`), sensitive `hostPath` mounts (`/`, `/etc`, `docker.sock`, `/proc`), dropping `ALL` Linux capabilities, `readOnlyRootFilesystem: true`, CPU/memory `requests` & `limits`, wildcard/secrets RBAC `Role`/`ClusterRole`, namespace `NetworkPolicy` isolation, and mutable `:latest`/untagged container images.

## Benchmark & Test Fixture Sources

- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): `benchmarks/vulnerable/terragoat_s3.tf`, `benchmarks/vulnerable/terragoat_ec2.tf`
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): `benchmarks/vulnerable/k8s_goat_docker_bench.yaml`, `benchmarks/vulnerable/k8s_goat_health_check.yaml`
- **CloudGuard Curated Fixtures:** Custom vulnerable and CIS/NSA-hardened reference fixtures under `benchmarks/vulnerable/` and `benchmarks/secure/`

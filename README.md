# CloudGuard

**CloudGuard** is a local-first static security scanner for **AWS Terraform** configurations and **Kubernetes** manifests. It checks infrastructure configs before deployment against 20 built-in rules (**CIS AWS**, **CIS Kubernetes**, **NSA/CISA**, **AWS Security Guide**, and **CWE-798**), resolves cross-file Terraform variables and `.tfvars`, tracks inline `# guard:ignore` suppressions, and reports deterministic run telemetry.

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

## Usage & Options

### Scan Files, Directories, or Stdin (`cloudguard scan`)

```bash
# Scan a directory or a single file (respects .gitignore)
cloudguard scan path/to/iac
cloudguard scan path/to/main.tf

# Scan multiple files together (for cross-file references & variables)
cloudguard scan main.tf variables.tf terraform.tfvars

# Scan piped output from Helm, Kustomize, or Terraform plans
helm template my-release ./chart | cloudguard scan -
kustomize build overlays/prod | cloudguard scan -
terraform show -json tfplan | cloudguard scan -
```

### Output Formats (`--format`, `-o`)

| Format | Flag | Best For |
| :--- | :--- | :--- |
| **Table** *(default)* | `--format table` | Local developer triage in the terminal |
| **JSON** | `--format json` | Automation, SIEM ingestion, and `--diff-from` baselines |
| **Markdown** | `--format markdown` | Pull request comments and security reviews |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning, GitLab, and IDE inline alerts |

```bash
cloudguard scan path/to/iac --format json -o report.json
cloudguard scan path/to/iac --format markdown -o report.md
cloudguard scan path/to/iac --format sarif -o results.sarif
```

### Flexible Rule & CI Controls

```bash
# Filter by minimum severity and fail CI (exit 1) at a chosen threshold
cloudguard scan path/to/iac --severity HIGH --fail-on HIGH

# Track fixes against a prior JSON baseline (resolved / remaining / new)
cloudguard scan path/to/iac --format json -o baseline.json
cloudguard scan path/to/iac --diff-from baseline.json

# Layer custom organization YAML rules on top of the 20 built-in rules
cloudguard scan path/to/iac --extra-rules-dir path/to/org-rules

# Or replace the YAML rule set completely
cloudguard scan path/to/iac --rules-dir path/to/custom-rules

# List loaded rules (optionally filtered by provider)
cloudguard rules
cloudguard rules --provider aws
cloudguard rules --provider kubernetes --format json
```

### Inline Suppressions (`# guard:ignore`)

Document intentional exceptions directly above or inline on a resource/container. Suppressed findings are excluded from active findings and `--fail-on` gates while remaining visible under `suppressed_findings`:

```hcl
# guard:ignore=TF-AWS-001 reason="Public static website assets"
resource "aws_s3_bucket" "public_assets" {
  bucket = "my-public-site-assets"
}
```

---

## Built-in Security Rules (20 Rules)

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-009`):** Public S3 ACLs & public access blocks, wildcard IAM/trust policies, open sensitive Security Group ports (`22, 3389, 3306, 5432, 6379, 27017`), EBS/RDS encryption at rest, S3 server-side encryption & KMS key rotation, CloudTrail multi-region & log file validation, publicly accessible RDS/Redshift, EC2 IMDSv2 enforcement, and hardcoded secrets/credentials.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, `runAsNonRoot` / UID `0`, `allowPrivilegeEscalation: false`, host namespace sharing (`hostNetwork`/`hostPID`/`hostIPC`), sensitive `hostPath` mounts (`/`, `/etc`, `docker.sock`, `/proc`), dropping `ALL` Linux capabilities, `readOnlyRootFilesystem: true`, CPU/memory `requests` & `limits`, wildcard/secrets RBAC `Role`/`ClusterRole`, namespace `NetworkPolicy` isolation, and mutable `:latest`/untagged container images.

## Benchmark & Test Fixture Sources

- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): `benchmarks/vulnerable/terragoat_s3.tf`, `benchmarks/vulnerable/terragoat_ec2.tf`
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): `benchmarks/vulnerable/k8s_goat_docker_bench.yaml`, `benchmarks/vulnerable/k8s_goat_health_check.yaml`
- **CloudGuard Curated Fixtures:** Custom vulnerable and CIS/NSA-hardened reference fixtures under `benchmarks/vulnerable/` and `benchmarks/secure/`

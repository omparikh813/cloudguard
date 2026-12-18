# CloudGuard

**CloudGuard** is a local-first static security posture scanner for **AWS Terraform** configurations and **Kubernetes** manifests, with 20 built-in rules and deterministic, verifiable metrics.

## What It Does

Modern teams define their cloud and container infrastructure as code stored in Git:

- **AWS Terraform (`.tf`, `.tf.json`, `.tfvars`, `terraform show -json`):** IAM roles and policies, S3 storage buckets, Security Group firewalls, EBS/RDS databases, EC2 instances, Redshift clusters, CloudTrail logging, and KMS keys.
- **Kubernetes (`.yaml`, `.yml`, and piped `helm template` / `kustomize build`):** Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, container security settings, RBAC Roles/ClusterRoles, and NetworkPolicies.

CloudGuard inspects these infrastructure configs **before deployment** against 20 standardized security rules (**CIS AWS**, **CIS Kubernetes**, **NSA/CISA**, **AWS Security Guide**, and **CWE-798**). It resolves cross-file Terraform `var.*`, `local.*`, and `.tfvars` values to minimize false positives, tracks inline `# guard:ignore` suppressions transparently, and emits exact, reproducible telemetry (`files_scanned`, `resources_evaluated`, `rules_executed`, active findings by severity, `suppressed_findings`, and `elapsed_ms`).

---

## Installation & Quick Test

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

*(Alternatively, install dependencies via `pip install -r requirements.txt`.)*

Run the full unit test suite in one command:

```bash
pytest
```

---

## Modes & CLI Usage

### 1. Scan Mode (`cloudguard scan`)
Recursively scans files or directories while respecting `.gitignore`, logging any parse errors safely without aborting the run.

```bash
# Colorized terminal table (default)
cloudguard scan path/to/iac

# Structured JSON, Markdown, or SARIF 2.1.0 output
cloudguard scan path/to/iac --format json
cloudguard scan path/to/iac --format markdown -o report.md
cloudguard scan path/to/iac --format sarif -o results.sarif

# Layer custom organization YAML rules on top of the 20 built-in rules
cloudguard scan path/to/iac --extra-rules-dir path/to/org-rules

# Or replace the YAML rule catalog entirely
cloudguard scan path/to/iac --rules-dir path/to/custom-rules
```

### 2. Piped / Rendered Manifest Mode (`cloudguard scan -`)
Reads rendered YAML or Terraform plan JSON directly from stdin for Helm, Kustomize, and Terraform pipelines:

```bash
helm template my-release ./chart | cloudguard scan -
kustomize build overlays/prod | cloudguard scan -
terraform show -json tfplan | cloudguard scan -
```

### 3. Baseline Diff / Remediation Mode (`--diff-from`)
Matches findings against a prior JSON scan snapshot using deterministic fingerprints (`rule_id::file_path::resource_id`) to report exact `resolved_count`, `remaining_count`, and `new_count` after fixes.

```bash
# Save an initial baseline snapshot
cloudguard scan path/to/iac --format json -o baseline.json

# Re-scan after applying fixes
cloudguard scan path/to/iac --diff-from baseline.json
```

### 4. CI Quality Gate & Severity Filtering (`--severity`, `--fail-on`)
Filter rules by minimum severity and exit with code `1` when active (non-suppressed) findings meet or exceed your threshold.

```bash
cloudguard scan path/to/iac --severity HIGH --fail-on HIGH
```

### 5. Inline Suppression Tracking (`# guard:ignore`)
Document intentional exceptions directly in Terraform or Kubernetes files. Suppressed findings are excluded from active findings and CI gate failures while remaining visible under `suppressed_findings`:

```hcl
# guard:ignore=TF-AWS-001 reason="Public static website assets"
resource "aws_s3_bucket" "public_assets" {
  bucket = "my-public-site-assets"
}
```

### 6. Rule Catalog Mode (`cloudguard rules`)
Lists all 20 built-in (plus any custom) security rules with Rule ID, engine (`yaml` or `python`), severity, compliance baseline, and description.

```bash
cloudguard rules
cloudguard rules --provider aws
cloudguard rules --provider kubernetes --format json
```

### 7. Ground-Truth Benchmark Mode (`cloudguard benchmark`)
Evaluates CloudGuard against labeled vulnerable and hardened fixtures in `benchmarks/` and computes commit-stamped **TP, FP, FN, Precision, Recall, and F1**.

```bash
cloudguard benchmark
cloudguard benchmark --format json
```

---

## Output Formats

| Format | Flag | Intended Use |
| :--- | :--- | :--- |
| **Table** | `--format table` | Colorized terminal summary and findings table for local developer triage |
| **JSON** | `--format json` | Structured report for automation, SIEM ingestion, and `--diff-from` baselines |
| **Markdown** | `--format markdown` | Clean GitHub-Flavored Markdown for pull request comments and security reviews |
| **SARIF 2.1.0** | `--format sarif` | Industry-standard static analysis output for GitHub Code Scanning, GitLab, and IDEs |

---

## Built-in Security Rules (20 Rules)

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-009`):** Public S3 ACLs & public access blocks, wildcard IAM/trust policies, open sensitive Security Group ports (`22, 3389, 3306, 5432, 6379, 27017`), EBS/RDS encryption at rest, S3 server-side encryption & KMS key rotation, CloudTrail multi-region & log file validation, publicly accessible RDS/Redshift, EC2 IMDSv2 enforcement, and hardcoded secrets/credentials.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, `runAsNonRoot` / UID `0`, `allowPrivilegeEscalation: false`, host namespace sharing (`hostNetwork`/`hostPID`/`hostIPC`), sensitive `hostPath` mounts (`/`, `/etc`, `docker.sock`, `/proc`), dropping `ALL` Linux capabilities, `readOnlyRootFilesystem: true`, CPU/memory `requests` & `limits`, wildcard/secrets RBAC `Role`/`ClusterRole`, namespace `NetworkPolicy` isolation, and mutable `:latest`/untagged container images.

---

## Verified Benchmark Results

CloudGuard verifies every commit against labeled fixtures in `benchmarks/vulnerable/` and `benchmarks/secure/` mapped in `benchmarks/expected_findings.json`. Run `cloudguard benchmark` to reproduce and stamp results with the current Git commit SHA:

| Metric | Verified Result |
| :--- | ---: |
| Files scanned (`vulnerable/` + `secure/`) | 11 |
| Resources evaluated | 39 |
| Rules covered | 20 / 20 |
| Parse errors | 0 |
| True Positives (TP) | 56 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| **Precision** | **1.0000** |
| **Recall** | **1.0000** |
| **F1 Score** | **1.0000** |

### Benchmark Fixture Attributions
- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): `benchmarks/vulnerable/terragoat_s3.tf`, `benchmarks/vulnerable/terragoat_ec2.tf`
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): `benchmarks/vulnerable/k8s_goat_docker_bench.yaml`, `benchmarks/vulnerable/k8s_goat_health_check.yaml`
- **CloudGuard Curated Fixtures:** Custom vulnerable AWS/K8s scenarios and CIS/NSA-hardened reference fixtures under `benchmarks/vulnerable/` and `benchmarks/secure/`


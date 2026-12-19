# CloudGuard

**CloudGuard** checks your **AWS Terraform** and **Kubernetes** configuration files for common security mistakes *before* anything is deployed to the cloud.

It runs locally with zero setup, comes with **20 built-in security rules** (based on CIS AWS, CIS Kubernetes, NSA/CISA, AWS Security Guide, and CWE-798), and shows exact counts of files checked, issues found, and exceptions ignored.

## What Files It Checks

- **AWS Terraform:** `.tf`, `.tf.json`, `.tfvars`, and `terraform show -json` plan files (automatically resolves variables across files)
- **Kubernetes:** `.yaml` / `.yml` files, plus live output piped from `helm template` or `kustomize build`

## Setup & Quick Test

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"   # or: pip install -r requirements.txt
```

Make sure everything works:

```bash
pytest
cloudguard benchmark
```

---

## Commands

CloudGuard separates rule configuration from scanning: update active rules with `cloudguard rules`, then run `cloudguard scan` or `cloudguard benchmark` against those active rules.

### `cloudguard rules`
Displays the security rules currently active and lets you customize which ones CloudGuard runs. Any changes you make—such as adding custom rules, swapping the rules folder, or setting a minimum risk level—are saved automatically and applied to future `cloudguard scan` and `cloudguard benchmark` runs. Use `--reset` at any time to return to the 20 built-in default rules.

```bash
cloudguard rules [--provider aws|kubernetes] [--format table|json] [--rules-dir DIR] [--extra-rules-dir DIR] [--severity LEVEL] [--reset]
```

| Modifier | What It Does |
| :--- | :--- |
| `--rules-dir DIR` | Replace the built-in YAML rules folder with a custom folder |
| `--extra-rules-dir DIR` | Add a custom YAML rules folder on top of active rules (repeatable) |
| `--severity {CRITICAL,HIGH,MEDIUM,LOW}` | Only run rules at or above this risk level |
| `--reset` | Reset active rules back to the 20 built-in defaults |
| `--provider {aws,kubernetes}` | Filter displayed rules by provider (display-only) |
| `--format {table,json}` | Output format (default: `table`) |

### `cloudguard scan`
Inspects your Terraform and Kubernetes files, folders, or piped command output against the currently active rules. It resolves Terraform variables across files, skips files listed in `.gitignore`, logs syntax errors safely without stopping the run, and reports exact counts of active and ignored issues. It never changes your rule configuration and can export reports in four formats or compare results against an earlier baseline to track fixes.

```bash
cloudguard scan <paths... | -> [--format table|json|markdown|sarif] [-o FILE] [--diff-from FILE]
```

| Modifier | What It Does |
| :--- | :--- |
| `paths...` or `-` | One or more files/folders (respects `.gitignore`), or `-` for piped stdin (`helm template`, `kustomize build`, `terraform show -json`) |
| `--format {table,json,markdown,sarif}` | Output format: `table` *(default)*, `json`, `markdown`, or `sarif` (GitHub Code Scanning) |
| `-o FILE`, `--output FILE` | Save the report to a file instead of printing to the terminal |
| `--diff-from FILE` | Compare against an earlier JSON report to show `resolved`, `remaining`, and `new` counts |

### `cloudguard benchmark`
Measures CloudGuard's accuracy against the labeled insecure and hardened sample files in `benchmarks/` using your active rules. It compares every finding against `expected_findings.json` to calculate exact True Positives, False Positives, False Negatives, Precision, Recall, and F1 stamped with the current Git commit. This gives you a quick, repeatable way to confirm that changes haven't introduced false alarms or missed real security issues.

```bash
cloudguard benchmark [--benchmarks-dir DIR] [--format table|json]
```

| Modifier | What It Does |
| :--- | :--- |
| `--benchmarks-dir DIR` | Use a custom benchmark folder instead of `benchmarks/` |
| `--format {table,json}` | Output format (default: `table`) |

---

## Common Workflows

**Run a quick check on a folder or file:**
```bash
cloudguard scan ./infra
```

**Use custom rules for a scan, then reset back to defaults:**
```bash
cloudguard rules --extra-rules-dir ./org-rules --severity HIGH
cloudguard scan ./infra --format markdown -o review.md
cloudguard rules --reset
```

**Track your security fixes over time:**
```bash
cloudguard scan ./infra --format json -o baseline.json
# ...fix the issues in your files...
cloudguard scan ./infra --diff-from baseline.json
```

**Ignore an approved exception (`# guard:ignore`):**
Place `# guard:ignore=<RULE_ID> reason="..."` directly above (or on) a resource or container (use commas for multiple rules, e.g., `TF-AWS-001,TF-AWS-005`). Ignored items are hidden from active issues and listed separately under **Suppressed Findings**:

```hcl
# guard:ignore=TF-AWS-001 reason="Public website bucket"
resource "aws_s3_bucket" "site" { bucket = "my-site" }
```

---

## What the 20 Built-in Rules Catch

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-009`):** Public S3 buckets, overly broad IAM permissions (`*`), open SSH/database firewall ports, unencrypted disks and databases, missing S3 encryption or KMS key rotation, incomplete CloudTrail logging, publicly exposed RDS/Redshift databases, EC2 instances missing IMDSv2, and hardcoded passwords/keys.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, containers running as root, missing privilege-escalation locks, host network/PID/IPC sharing, risky host folder mounts (`/`, `/etc`, `docker.sock`, `/proc`), Linux capabilities not dropped, writable root filesystems, missing CPU/memory limits, overly broad RBAC roles or secrets access, namespaces missing a `NetworkPolicy`, and images using `:latest` or no version tag.

## Test & Benchmark Sample Sources

- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): `benchmarks/vulnerable/terragoat_s3.tf`, `benchmarks/vulnerable/terragoat_ec2.tf`
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): `benchmarks/vulnerable/k8s_goat_docker_bench.yaml`, `benchmarks/vulnerable/k8s_goat_health_check.yaml`
- **CloudGuard Curated Samples:** Custom insecure and hardened reference configs in `benchmarks/vulnerable/` and `benchmarks/secure/`

# CloudGuard

**CloudGuard** checks your **AWS Terraform** and **Kubernetes** configuration files for common security mistakes *before* anything is deployed to the cloud.

It runs locally with zero setup, comes with **37 built-in security rules** (based on CIS AWS, CIS EKS, CIS Kubernetes, NSA/CISA, AWS Security Guide, and CWE-798), and shows exact counts of files checked, issues found, and exceptions ignored.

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

CloudGuard separates rule configuration from scanning: update active rules for `cloudguard scan` via `cloudguard rules`, while `cloudguard benchmark` always tests the 37 built-in default rules.

### `cloudguard rules`
Displays the security rules currently active and lets you customize which ones `cloudguard scan` runs. Any changes you make—such as adding custom rules, swapping the rules folder, or setting a minimum risk level—are saved automatically for future scans. Use `--reset` at any time to return to the 37 built-in default rules.

```bash
cloudguard rules [--provider aws|kubernetes] [--format table|json] [--rules-dir DIR] [--extra-rules-dir DIR] [--severity LEVEL] [--reset]
```

| Modifier | What It Does |
| :--- | :--- |
| `--rules-dir DIR` | Replace the built-in YAML rules folder with a custom folder |
| `--extra-rules-dir DIR` | Add a custom YAML rules folder on top of active rules (repeatable) |
| `--severity {CRITICAL,HIGH,MEDIUM,LOW}` | Only run rules at or above this risk level |
| `--reset` | Reset active rules back to the 37 built-in defaults |
| `--provider {aws,kubernetes}` | Filter displayed rules by provider (display-only) |
| `--format {table,json}` | Output format (default: `table`) |

### `cloudguard scan`
Inspects your Terraform and Kubernetes files, folders, or piped command output against the currently active rules. It resolves Terraform variables across files, skips files listed in `.gitignore`, logs syntax errors safely without stopping the run, and reports exact counts of active and ignored issues. It never changes your rule configuration and can export reports in four formats or compare results against an earlier baseline to track fixes.

```bash
cloudguard scan <paths... | -> [--format table|json|markdown|sarif] [--no-save] [--diff-from FILE]
```

| Modifier | What It Does |
| :--- | :--- |
| `paths...` or `-` | One or more files/folders (respects `.gitignore`), or `-` for piped stdin (`helm template`, `kustomize build`, `terraform show -json`) |
| `--format {table,json,markdown,sarif}` | Saves report to `reports/<name>_report.<ext>` (`.txt`, `.json`, `.md`, `.sarif`); omit to print a table to the terminal |
| `--no-save` | Print formatted output directly to the terminal instead of saving a file to `reports/` |
| `--diff-from FILE` | Compare against an earlier JSON report to show `resolved`, `remaining`, and `new` counts |

### `cloudguard benchmark`
Measures CloudGuard's accuracy against the labeled insecure, hardened, and edge-case sample files in `benchmarks/` using the **37 built-in default rules** (unaffected by custom `cloudguard rules` changes). It compares every finding against `expected_findings.json` to calculate exact True Positives, False Positives, False Negatives, Precision, Recall, and F1 stamped with the current Git commit. This gives you a quick, repeatable way to see both strengths and real edge-case gaps as the scanner improves.

```bash
cloudguard benchmark [--format table|json]
```

| Modifier | What It Does |
| :--- | :--- |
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
cloudguard scan ./infra --format markdown        # saves to reports/infra_report.md
cloudguard rules --reset
```

**Track your security fixes over time:**
```bash
cloudguard scan ./infra --format json            # saves to reports/infra_report.json
# ...fix the issues in your files...
cloudguard scan ./infra --diff-from reports/infra_report.json
```

**Verify scanner accuracy with the built-in benchmark (always uses the 37 default rules):**
```bash
cloudguard benchmark
```

**Ignore an approved exception (`# guard:ignore`):**
Place `# guard:ignore=<RULE_ID> reason="..."` directly above (or on) a resource or container (use commas for multiple rules, e.g., `TF-AWS-001,TF-AWS-005`). Ignored items are hidden from active issues and listed separately under **Suppressed Findings**:

```hcl
# guard:ignore=TF-AWS-001 reason="Public website bucket"
resource "aws_s3_bucket" "site" { bucket = "my-site" }
```

---

## What the 37 Built-in Rules Catch

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-026`):** Public S3 buckets, overly broad IAM permissions or unrestricted wildcard trust policies (`*`), open SSH/admin/database firewall ports, unencrypted storage (EBS, EC2 block devices, RDS/Aurora, DocumentDB, Neptune, EFS, Redshift, ElastiCache, OpenSearch), missing S3 encryption (including `for_each` linking) or KMS key rotation, incomplete CloudTrail logging, publicly exposed databases (RDS, Aurora, Redshift, DMS), EC2 instances/launch templates missing IMDSv2, hardcoded passwords/keys, unauthenticated API Gateway REST methods or HTTP/WebSocket routes, open EKS public endpoints, privileged ECS containers, plain HTTP load balancer listeners, disabled RDS automated backups, disabled DynamoDB point-in-time recovery, VPCs missing flow logs, S3 buckets missing versioning or access logging, unauthenticated Lambda function URLs, ElastiCache without transit encryption, CloudFront distributions allowing plain HTTP, outdated TLS 1.0/1.1 SSL policies, unencrypted SQS queues and SNS topics, ECR repositories missing image scanning or immutable tags, and RDS instances/clusters without deletion protection.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, containers running as root, missing privilege-escalation locks, host network/PID/IPC sharing, risky host folder mounts or container runtime sockets (`/`, `/etc`, `/proc`, `/sys`, `/root`, `docker.sock`, `containerd.sock`, `crio.sock`), Linux capabilities not dropped, writable root filesystems, missing CPU/memory limits, overly broad RBAC roles or secrets access, workloads missing a label-matching `NetworkPolicy`, and images using `:latest` or no version tag.

## Benchmark Results

Run `cloudguard benchmark` to verify CloudGuard's 37 built-in default rules against all **93** real-world configuration files in `benchmarks/vulnerable/` (59 files) and `benchmarks/secure/` (34 files) — covering AWS Terraform (`.tf`, `.tf.json`, `.tfvars`, `terraform show -json` plans), Kubernetes manifests, `for_each` linking, `dynamic` blocks, local modules, label-scoped NetworkPolicies, and real-world static-analysis edge cases (account-level EBS encryption, `count = 0` resources, and `source_policy_documents` merging):

| Metric | Result |
| :--- | ---: |
| Configuration files scanned | 93 |
| Resources evaluated | 351 |
| Rules covered | 37 / 37 |
| Parse errors | 0 |
| True Positives | 331 |
| False Positives | 2 |
| False Negatives | 1 |
| **Precision** | **0.9940** |
| **Recall** | **0.9970** |
| **F1 Score** | **0.9955** |

### Test & Benchmark Sample Sources

- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): 11 AWS Terraform files (`terragoat_s3.tf`, `terragoat_ec2.tf`, `terragoat_db_app.tf`, `terragoat_kms.tf`, `terragoat_ecr.tf`, `terragoat_eks.tf`, `terragoat_es.tf`, `terragoat_iam.tf`, `terragoat_lambda.tf`, `terragoat_neptune.tf`, `terragoat_rds.tf`)
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): 10 Kubernetes scenario manifests (`k8s_goat_*.yaml`)
- **Rhino Security Labs CloudGoat** (BSD-3-Clause, https://github.com/RhinoSecurityLabs/cloudgoat): 6 AWS attack scenario configs (`cloudgoat_*.tf`)
- **Google Cloud Microservices Demo / Online Boutique** (Apache-2.0, https://github.com/GoogleCloudPlatform/microservices-demo): 10 hardened production Kubernetes manifests (`secure/online_boutique_*.yaml`)
- **Kubernetes Official Examples & Pod Security Standards** (Apache-2.0, https://github.com/kubernetes/examples): 10 starter and restricted-profile Kubernetes manifests (`k8s_examples_*.yaml`, `k8s_pss_*.yaml`, `k8s_least_privilege_rbac.yaml`)
- **Terraform AWS Modules, Trivy/Checkov Patterns & CloudGuard Edge-Case Fixtures** (Apache-2.0 / Project, https://github.com/terraform-aws-modules): 46 real-world vulnerable, hardened, `.tf.json`, plan JSON, and static-analysis edge-case configs in `benchmarks/vulnerable/` and `benchmarks/secure/`

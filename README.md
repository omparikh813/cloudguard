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

CloudGuard has three commands:
1. **`cloudguard rules`** — View, customize, or reset which rules are active.
2. **`cloudguard scan`** — Scan files or folders using those active rules.
3. **`cloudguard benchmark`** — Check scanner accuracy against built-in test samples.

### 1. View or Change Rules (`cloudguard rules`)

Any rule changes you make here are saved automatically and used by `cloudguard scan` and `cloudguard benchmark` until you reset them.

```bash
# See all active rules (starts with 20 built-in rules)
cloudguard rules
cloudguard rules --provider aws
cloudguard rules --provider kubernetes --format json

# Add your own custom YAML rules on top of the built-in rules
cloudguard rules --extra-rules-dir path/to/org-rules

# Or replace the built-in YAML rules with your own folder
cloudguard rules --rules-dir path/to/custom-rules

# Only run rules at or above a chosen severity (CRITICAL, HIGH, MEDIUM, LOW)
cloudguard rules --severity HIGH

# Reset back to the 20 default rules
cloudguard rules --reset
```

### 2. Scan Your Files (`cloudguard scan`)

`cloudguard scan` only scans and formats output—it never changes your active rules.

```bash
# Scan a folder, a single file, or multiple files together
cloudguard scan ./infra
cloudguard scan ./infra/main.tf
cloudguard scan main.tf variables.tf terraform.tfvars

# Scan piped output directly from Helm, Kustomize, or Terraform
helm template my-app ./chart | cloudguard scan -
kustomize build ./overlays/prod | cloudguard scan -
terraform show -json tfplan | cloudguard scan -

# Save results to a file in different formats
cloudguard scan ./infra --format json -o report.json
cloudguard scan ./infra --format markdown -o report.md
cloudguard scan ./infra --format sarif -o results.sarif

# Compare against an earlier JSON report to see what you fixed
cloudguard scan ./infra --diff-from baseline.json
```

**Output Formats (`--format`):**
- `table` *(default)* — Easy-to-read terminal table
- `json` — Structured data for scripts, dashboards, and `--diff-from`
- `markdown` — Clean summary for pull requests and docs
- `sarif` — Standard security format for GitHub Code Scanning and IDEs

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

**Ignore an approved exception in code (`# guard:ignore`):**
Sometimes a finding is intentional and approved by your team (for example, a public S3 bucket hosting website files). Put a `# guard:ignore` comment directly **above** the resource or container—or on the same line—along with a short `reason`:

- Ignore one rule: `# guard:ignore=TF-AWS-001 reason="Public website assets"`
- Ignore multiple rules at once: `# guard:ignore=TF-AWS-001,TF-AWS-005 reason="Public CDN bucket"`

Terraform example:
```hcl
# guard:ignore=TF-AWS-001 reason="Public static website bucket"
resource "aws_s3_bucket" "public_assets" {
  bucket = "my-public-site-assets"
}
```

Kubernetes example:
```yaml
containers:
  # guard:ignore=K8S-001 reason="Node monitoring agent requires host access"
  - name: node-agent
    image: ghcr.io/acme/agent:1.2.0
    securityContext:
      privileged: true
```

When you run `cloudguard scan`, ignored items are removed from active issues and listed separately under **Suppressed Findings** with your reason so exceptions stay visible and auditable.

---

## What the 20 Built-in Rules Catch

- **AWS Terraform (`TF-AWS-001` – `TF-AWS-009`):** Public S3 buckets, overly broad IAM permissions (`*`), open SSH/database firewall ports, unencrypted disks and databases, missing S3 encryption or KMS key rotation, incomplete CloudTrail logging, publicly exposed RDS/Redshift databases, EC2 instances missing IMDSv2, and hardcoded passwords/keys.
- **Kubernetes (`K8S-001` – `K8S-011`):** Privileged containers, containers running as root, missing privilege-escalation locks, host network/PID/IPC sharing, risky host folder mounts (`/`, `/etc`, `docker.sock`, `/proc`), Linux capabilities not dropped, writable root filesystems, missing CPU/memory limits, overly broad RBAC roles or secrets access, namespaces missing a `NetworkPolicy`, and images using `:latest` or no version tag.

## Test & Benchmark Sample Sources

- **Bridgecrew TerraGoat** (Apache-2.0, https://github.com/bridgecrewio/terragoat): `benchmarks/vulnerable/terragoat_s3.tf`, `benchmarks/vulnerable/terragoat_ec2.tf`
- **Kubernetes Goat** (MIT, https://github.com/madhuakula/kubernetes-goat): `benchmarks/vulnerable/k8s_goat_docker_bench.yaml`, `benchmarks/vulnerable/k8s_goat_health_check.yaml`
- **CloudGuard Curated Samples:** Custom insecure and hardened reference configs in `benchmarks/vulnerable/` and `benchmarks/secure/`

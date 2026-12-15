# CloudGuard

Local-first static security posture scanner for AWS Terraform configurations (`.tf`, `.tf.json`, Terraform plan JSON) and Kubernetes manifests (`.yaml`, `.yml`) with deterministic, verifiable metrics.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## CLI Usage

```bash
# Scan a directory or file (terminal table output)
cloudguard scan path/to/iac

# Emit deterministic JSON report
cloudguard scan path/to/iac --format json

# List loaded security rules
cloudguard rules

# Run the ground-truth benchmark harness
cloudguard benchmark
```

## Status (Phase 1 — End-to-End Scaffold)

- HCL2 (`.tf`), `.tf.json`, Terraform plan JSON, and multi-document YAML (`.yaml`/`.yml`) discovery and safe parsing with `.gitignore` support and line tracking
- Unified `ResourceRecord` normalization and hybrid YAML + Python rule engine
- 5 starter rules implemented (`TF-AWS-001`, `TF-AWS-002`, `TF-AWS-003`, `K8S-001`, `K8S-002`)
- Deterministic run telemetry (`files_scanned`, `resources_evaluated`, `rules_executed`, `active_findings`, `suppressed_findings`, `elapsed_ms`)

> Ground-truth benchmark metrics will be published here once the labeled benchmark suite is executed in Phase 3.

# Terraform scanner benchmark

This artefact measures how many labelled AWS Terraform misconfigurations four checking stages miss:

- a scripted checklist based on the CIS AWS Foundations Benchmark v7.0.0;
- the Checkov scanner (3.3.19);
- the tfsec scanner (1.28.14);
- an Open Policy Agent (OPA 1.4.2) policy check, also run in enforcing mode, and run again with each module's variables-file values supplied.

It builds a labelled corpus of 700 Terraform modules (7 misconfiguration categories × 10 patterns × 10 variants: 420 insecure and 280 secure), runs every stage on every module, and scores the verdicts against the labels. The reported results come from three evaluation runs in an AWS pipeline (CodePipeline and CodeBuild); they are included in `results/runs/`.

> **The corpus is deliberately insecure.** Every module is for evaluation only (see `EVALUATION_ONLY.txt` in each module folder). Never run `terraform apply` on a corpus module. The hard-coded-secrets modules contain made-up keys, not real ones.

## Contents

| Path | Contents |
|---|---|
| `corpus/` | The 700 modules (one folder per module, grouped by category), `labels.csv` (one row per module: category, pattern, variant, label, tier, form, defect setting, AWS source, the resource that decides a compound outcome, secure sibling) and `catalog.json` (the 70 patterns). Regenerating it gives the same files byte for byte. |
| `src/` | The 70 pattern definitions (`patterns_*.py`, one file per category), the ten variants (`common.py`), the HCL parsing used by OPA (`io_util.py`) and the metrics and statistical tests (`metrics.py`). |
| `scripts/` | One script per step (`generate_corpus.py`, `validate_corpus.py`, `run_checklist.py`, `run_checkov.py`, `run_tfsec.py`, `run_opa.py`, `evaluate.py`), `run_all.py` (all steps in order), `run_aws.py` (starts and downloads the AWS runs), `compare_runs.py` (checks that runs agree) and `report_counts.py` (prints the derived counts stated in the report). |
| `mappings/` | `category_definitions.md` (the seven categories and tie-break rules), `checkov_ids.json` and `tfsec_ids.json` (316 Checkov and 128 tfsec rules mapped to categories) and `cis_checklist_selection.csv` (all 70 CIS recommendations: 32 kept, 25 scored, with the reason for each decision). |
| `policies/rego/` | One OPA policy package per category and a package of shared helper functions. |
| `tests/` | 84 automated tests: corpus counts and labels, checklist rules, Rego policies, metrics and statistics. |
| `analysis/` | `figures.ipynb` draws the six report figures from a run's results workbook; `requirements.txt` pins its packages. |
| `infra/` | Terraform definition of the AWS pipeline: two S3 buckets, two IAM roles, a CodeBuild project, a CodePipeline pipeline and a CloudWatch log group (17 resources). No state file is included. |
| `results/runs/` | The three evaluation runs (`e3f13f26…`, `f24faa3b…`, `70afb2d5…`), each with verdict files, raw tool output, the results workbook, tool versions, build records and build logs. |
| `results/figures/` | The six report figures (PNG), as drawn by the notebook. |
| `buildspec.yml` | What each CodeBuild build installs (pinned tools with checksum checks) and runs. |
| `Makefile`, `requirements.txt` | One target per step, and the Python packages (bc-python-hcl2 0.4.3, XlsxWriter 3.2.9, pytest 8.0 or later). |

## Requirements

### Hardware

| Component | Minimum | Recommended |
|---|---|---|
| CPU | 1 core, 64-bit | 2 cores |
| Memory | 1 GB | 4 GB |
| Storage | 1.2 GB free | 2 GB free |
| Network | Internet connection | Broadband connection |
| Build machine (AWS) | CodeBuild large compute type: 8 vCPUs, 16 GiB memory, 128 GB disk | The same; the pipeline creates it |

### Software

- Linux or another Unix-like system with a terminal.
- An AWS account. Creating the pipeline and running it is charged to the account (CodeBuild build time and S3 storage).
- Local tools: Python 3.14, Terraform 1.6 or later, AWS CLI version 2, Jupyter (for the figures notebook).
- Build tools are installed by the pipeline at fixed versions, so none of them is needed locally: CodeBuild standard image 8.0, Python 3.14.9, Terraform 1.15.8 with AWS provider 5.100.0, Checkov 3.3.19, tfsec 1.28.14, OPA 1.4.2.

## Getting the artefact

```
git clone https://github.com/vishvak55/research_thesis.git
cd research_thesis
python3.14 -m venv .venv
source .venv/bin/activate
pip install -r analysis/requirements.txt notebook
```

All commands below run from the top folder of the artefact.

## Running the evaluation on AWS

1. Choose the profile and region (the reported runs used eu-west-1):
   ```
   export AWS_PROFILE=<profile>
   export AWS_REGION=eu-west-1
   ```
2. Create the pipeline (type `yes` when asked; the state file is kept outside the artefact):
   ```
   cd infra
   terraform init -reconfigure -backend-config="path=$HOME/tf-scanner-bench.tfstate"
   terraform apply -var region=$AWS_REGION
   cd ..
   ```
   Expected: `Apply complete! Resources: 17 added, 0 changed, 0 destroyed.`
3. Start three runs and download them into `results/runs/<execution id>/` (about one hour):
   ```
   python3 scripts/run_aws.py --runs 3
   ```
   If the terminal closes, the runs carry on in AWS; download them later with `python3 scripts/run_aws.py --collect <run 1> <run 2> <run 3>`.

Each run passes through four builds: generate (stops the run if the regenerated corpus differs from the uploaded copy), validate (stops it if any module fails `terraform validate`), scan (84 tests, then the four stages and the OPA variables-file run) and evaluate.

## Checking the results

These steps also work on the three runs already in `results/runs/`, without AWS.

```
R=results/runs
python3 scripts/compare_runs.py $R/<run 1> $R/<run 2> $R/<run 3>   # about 7 minutes
python3 scripts/report_counts.py $R/<run 1>
jupyter notebook analysis/figures.ipynb                            # Run All
```

Expected results:

| Check | Value |
|---|---|
| Automated tests (scan build) | 84 passed |
| Terraform validation | 700/700 valid |
| Modules flagged (checklist, Checkov, tfsec, OPA) | 58, 317, 174, 199 of 700 |
| Tool errors | 0 for every stage |
| Recall (checklist, Checkov, tfsec, OPA) | 12.9%, 59.5%, 31.4%, 44.3% |
| OPA with the variables files | 52 of the 70 variables-file insecure modules flagged, against 0 without |
| Three runs compared | all verdicts identical |

Each downloaded run folder holds one verdict file per stage (`*_verdicts.json`, plus `opa_tfvars_verdicts.json`), `raw/` (Checkov and tfsec output), `results.xlsx` (every results table as a sheet), `rq_summary.json`, `tool_versions.json`, `terraform_validate.json`, the build logs and the build records.

## Removing the pipeline

1. Empty the results bucket (its name starts with `tf-scanner-bench-results`) in the S3 console, including object versions.
2. Remove the pipeline with the same region:
   ```
   cd infra
   terraform destroy -var region=$AWS_REGION
   ```
   Expected: `Destroy complete! Resources: 17 destroyed.`

## Running locally (development only)

The steps can also run on a local machine with Terraform, tfsec 1.28.14, OPA 1.4.2 and Checkov 3.3.19 installed. Local runs are for development; the reported results come only from the AWS runs.

```
pip install -r requirements.txt "checkov==3.3.19"
make test   # 84 passed
make all    # generate -> validate -> scan -> evaluate, written to results/
```

`make generate` and `make all` rewrite `corpus/`. Optional settings: `CHECKOV_BIN`, `TFSEC_BIN`, `OPA_BIN` (tool paths) and `CHECKOV_WORKERS` (parallel Checkov scans, default 4; each module is still scanned on its own).

The configuration manual gives every step with its expected output and a troubleshooting table.

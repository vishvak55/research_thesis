# Terraform scanner benchmark

This artefact measures how many labelled AWS Terraform misconfigurations four checking stages miss:

- a scripted checklist based on the CIS AWS Foundations Benchmark v7.0.0,
- the Checkov scanner (3.3.19),
- the tfsec scanner (1.28.14),
- an Open Policy Agent (OPA 1.4.2) policy check, also run in enforcing mode, and run again with each module's variables-file values supplied.

It builds a corpus of 700 Terraform modules (7 misconfiguration categories x 10 patterns x 10 variants; 420 insecure and 280 secure), runs every stage on every module, and scores the verdicts against the labels. The configuration manual gives the full set-up, every step with its expected output, and troubleshooting.

## Contents

| Path | Contents |
|---|---|
| `corpus/` | The 700 modules (one folder per module, grouped by category), `labels.csv` (one row per module: category, pattern and its title, variant, label, tier, form, defect setting, AWS source, the resource that decides a compound outcome, secure sibling and folder) and `catalog.json` (the 70 patterns). Regenerating it gives the same files byte for byte. |
| `src/` | The 70 pattern definitions (`patterns_*.py`, one file per category), the ten variants (`common.py`), the HCL parsing and flattening used by OPA (`io_util.py`) and the metrics and statistical tests (`metrics.py`, Python standard library only). |
| `scripts/` | One script per step: `generate_corpus.py`, `validate_corpus.py`, `run_checklist.py`, `run_checkov.py`, `run_tfsec.py`, `run_opa.py`, `evaluate.py`, `run_all.py`; and for the AWS runs `run_aws.py` (upload, start, wait, download) and `compare_runs.py` (checks that runs agree and that the bootstrap does not depend on the seed) and `report_counts.py` (prints the derived counts stated in the report text). |
| `mappings/` | `category_definitions.md` (the seven category definitions and tie-break rules), `checkov_ids.json` and `tfsec_ids.json` (316 Checkov and 128 tfsec rules mapped to categories; `tfsec_ids.json` lists each tfsec rule under its long ID, its AVD ID and any alias, so it holds 263 IDs), `cis_checklist_selection.csv` (all 70 CIS recommendations: 32 kept, 25 scored, with the reason for each decision). |
| `policies/rego/` | One OPA policy package per category and a package of shared helper functions. |
| `tests/` | 84 automated tests: corpus counts and labels, checklist rules, Rego policies, metrics and statistics. |
| `analysis/` | `figures.ipynb` draws the six results figures of the report from the results workbook; `requirements.txt` pins its plotting packages. |
| `infra/` | Terraform definition of the AWS pipeline: artefact and results buckets, IAM roles, a CodeBuild project, a CodePipeline pipeline and a log group. The state file is kept outside the artefact. |
| `results/runs/` | The three evaluation runs reported in the research report (`e3f13f26…`, `f24faa3b…`, `70afb2d5…`), each with verdict files, raw tool output, the results workbook, tool versions, build records and build logs. |
| `results/figures/` | The six report figures (PNG), as drawn by the notebook. |
| `Makefile` | One target per step (`test`, `generate`, `validate`, `scan`, `evaluate`, `all`). |
| `buildspec.yml` | CodeBuild build specification: installs the pinned tools with checksum checks, then runs one step per build. |
| `requirements.txt` | Python packages: bc-python-hcl2 0.4.3, pytest 8.0 or later, XlsxWriter 3.2.9. |

## Quick start (local run)

Requirements: Python 3.14, Terraform 1.15.8, tfsec 1.28.14, OPA 1.4.2 on the `PATH`.

```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r analysis/requirements.txt "checkov==3.3.19"
export TF_PLUGIN_CACHE_DIR="$HOME/.terraform.d/plugin-cache"; mkdir -p "$TF_PLUGIN_CACHE_DIR"
make test        # 84 passed
make all         # generate -> validate -> scan -> evaluate (about 20 minutes)
```

Each `make` target prints the command it runs, so every step can also be run without Make. Optional settings: `CHECKOV_BIN`, `TFSEC_BIN`, `OPA_BIN` (tool paths) and `CHECKOV_WORKERS` (parallel Checkov scans, default 4; each module is still scanned on its own).

## Outputs of a run

A local run writes to `results/`: one verdict file per stage (`*_verdicts.json`, plus `opa_tfvars_verdicts.json` for OPA with the variables files), `raw/` (unprocessed Checkov and tfsec output), `terraform_validate.json`, `results.xlsx` (every results table as a sheet), `rq_summary.json` (headline values) and `tool_versions.json`. Open `analysis/figures.ipynb` in Jupyter, VS Code or Google Colab and choose Run All to draw the figures into `results/figures/`.

## Expected results

| Check | Value |
|---|---|
| Automated tests | 84 passed |
| Terraform validation | 700/700 valid |
| Modules flagged (checklist, Checkov, tfsec, OPA) | 58, 317, 174, 199 of 700 |
| Tool errors | 0 |
| Recall (checklist, Checkov, tfsec, OPA) | 12.9%, 59.5%, 31.4%, 44.3% |
| OPA with variables files: variables-file insecure modules flagged | 52 of 70 (0 without) |
| Three evaluation runs compared | all verdicts identical |

## AWS evaluation runs

```
export AWS_PROFILE=<profile>
export AWS_REGION=eu-west-1
cd infra
terraform init -reconfigure -backend-config="path=<state file outside the artefact>"
terraform apply -var region=$AWS_REGION
cd ..
python3 scripts/run_aws.py --runs 3
python3 scripts/compare_runs.py results/runs/<run 1> results/runs/<run 2> results/runs/<run 3>
python3 scripts/report_counts.py results/runs/<run 1>
```

The configuration manual gives these steps one by one, with the expected result of each.

The pipeline runs four builds in order in the CodeBuild standard image 8.0 (generate, validate, scan, evaluate), each with a 45-minute limit, and stores each run in its own folder of the results bucket. `run_aws.py` downloads each finished run into `results/runs/<execution id>/`.

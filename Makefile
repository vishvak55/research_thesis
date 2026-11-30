.PHONY: help generate validate test scan evaluate all

help:
	@echo "generate     - write the 700 labelled Terraform modules"
	@echo "validate     - terraform validate every module (no plan, no apply)"
	@echo "test         - pytest (corpus, checklist rules, Rego policies, metrics)"
	@echo "scan         - scripted checklist + checkov + tfsec + opa (no apply)"
	@echo "evaluate     - results.xlsx (all tables), rq_summary.json, tool_versions.json"
	@echo "all          - generate, validate, scan, evaluate"

generate:
	python3 scripts/generate_corpus.py

validate:
	python3 scripts/validate_corpus.py

test:
	python3 -m pytest tests/ -q --tb=short

scan:
	python3 scripts/run_checklist.py
	python3 scripts/run_checkov.py
	python3 scripts/run_tfsec.py
	python3 scripts/run_opa.py
	python3 scripts/run_opa.py --with-tfvars

evaluate:
	python3 scripts/evaluate.py

all:
	python3 scripts/run_all.py

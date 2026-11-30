#!/usr/bin/env python3
"""Start evaluation runs on AWS and download their evidence: python3 scripts/run_aws.py [--runs 3]
Download runs that were already started: python3 scripts/run_aws.py --collect <execution-id> ...

1. zips the artefact (no results/, infra/, data/) and uploads it to the artifacts bucket;
2. starts N CodePipeline executions (QUEUED mode: each stage runs one execution at a time, so runs overlap only in different stages, each in its own CodeBuild container);
3. polls each execution until it ends;
4. downloads runs/<execution-id>/ from the results bucket into results/runs/<execution-id>/,
   and saves for every CodeBuild build its record (status, time limit, start, end) and its CloudWatch log;
The runs are compared separately with scripts/compare_runs.py.
Credentials come from the standard AWS CLI chain (AWS_PROFILE, environment variables or the
default profile); the region comes from AWS_REGION, AWS_DEFAULT_REGION or the AWS CLI configuration, and the pipeline and buckets are
looked up in AWS at run time by the Project tag set in infra/main.tf. Example: AWS_PROFILE=<profile> python3 scripts/run_aws.py.
"""
from __future__ import annotations

import argparse
import os
import re
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _cli(*args: str, region: str | None = None) -> dict:
    cmd = ["aws", *args, "--output", "json"] + (["--region", region] if region else [])
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return json.loads(out) if out.strip() else {}


def infra_settings() -> tuple[str, str, str, str]:
    """Find the pipeline and its buckets in AWS at run time (nothing stored or hard-coded).
    The region comes from AWS_REGION, AWS_DEFAULT_REGION or the AWS CLI configuration; the pipeline is the one tagged with the
    Project tag that infra/main.tf sets; the buckets come from that pipeline's own definition."""
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or subprocess.run(
        ["aws", "configure", "get", "region"], capture_output=True, text=True).stdout.strip()
    if not region:
        raise SystemExit("no AWS region configured (set AWS_REGION or the profile's region)")
    project = re.search(r'Project\s*=\s*"([^"]+)"', (ROOT / "infra" / "main.tf").read_text()).group(1)
    account = _cli("sts", "get-caller-identity", region=region)["Account"]
    names = [p["name"] for p in _cli("codepipeline", "list-pipelines", region=region)["pipelines"]
             if {"key": "Project", "value": project} in _cli(
                 "codepipeline", "list-tags-for-resource", "--resource-arn",
                 f"arn:aws:codepipeline:{region}:{account}:{p['name']}", region=region)["tags"]]
    if len(names) != 1:
        raise SystemExit(f"expected one pipeline tagged Project={project} in {region}, found {names}")
    pipe = _cli("codepipeline", "get-pipeline", "--name", names[0], region=region)["pipeline"]
    env = next(json.loads(a["configuration"]["EnvironmentVariables"]) for st in pipe["stages"] for a in st["actions"]
               if a["actionTypeId"]["provider"] == "CodeBuild")
    results = next(v["value"] for v in env if v["name"] == "RESULTS_BUCKET")
    return pipe["artifactStore"]["location"], results, names[0], region


ARTIFACTS, RESULTS_BUCKET, PIPELINE, REGION = infra_settings()
EXCLUDE = ("results/", "infra/", "data/", ".venv/", ".pytest_cache/", "__pycache__/", ".terraform")
RUNS = ROOT / "results" / "runs"


def aws(*args: str, tries: int = 5) -> dict:
    """AWS CLI call; a failed call (e.g. a network drop or throttling) is retried before giving up."""
    for attempt in range(tries):
        proc = subprocess.run(["aws", *args, "--region", REGION, "--output", "json"], capture_output=True, text=True)
        if proc.returncode == 0:
            return json.loads(proc.stdout) if proc.stdout.strip() else {}
        time.sleep(10 * (attempt + 1))
    raise SystemExit(f"aws {' '.join(args[:2])} failed {tries} times: {proc.stderr.strip()[:300]}")


def make_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(ROOT.rglob("*")):
            rel = f.relative_to(ROOT).as_posix()
            if f.is_file() and not any(rel.startswith(e) or f"/{e}" in f"/{rel}" for e in EXCLUDE):
                z.write(f, rel)


def wait(execution_id: str) -> str:
    while True:
        status = aws("codepipeline", "get-pipeline-execution", "--pipeline-name", PIPELINE,
                     "--pipeline-execution-id", execution_id)["pipelineExecution"]["status"]
        if status not in ("InProgress", "Stopping"):
            return status
        time.sleep(60)


def collect(execution_id: str) -> dict:
    dest = RUNS / execution_id
    subprocess.run(["aws", "s3", "sync", f"s3://{RESULTS_BUCKET}/runs/{execution_id}", str(dest),
                    "--only-show-errors", "--region", REGION], check=True)
    actions = aws("codepipeline", "list-action-executions", "--pipeline-name", PIPELINE,
                  "--filter", json.dumps({"pipelineExecutionId": execution_id}))["actionExecutionDetails"]
    builds = []
    for a in actions:
        build_id = a.get("output", {}).get("executionResult", {}).get("externalExecutionId")
        if a["actionName"] == "Source" or not build_id:
            continue
        b = aws("codebuild", "batch-get-builds", "--ids", build_id)["builds"][0]
        logs = b.get("logs", {})
        events = aws("logs", "get-log-events", "--log-group-name", logs["groupName"],
                     "--log-stream-name", logs["streamName"], "--start-from-head")["events"] if logs.get("streamName") else []
        (dest / "logs").mkdir(parents=True, exist_ok=True)
        (dest / "logs" / f"{a['actionName'].lower()}.log").write_text("".join(e["message"] for e in events))
        builds.append({"step": a["actionName"], "build_id": build_id, "status": b["buildStatus"],
                       "timeout_minutes": b.get("timeoutInMinutes"),
                       "start": str(b.get("startTime")), "end": str(b.get("endTime"))})
    record = {"execution_id": execution_id, "builds": builds}
    (dest / "run_record.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--collect", nargs="+", metavar="EXECUTION_ID", help="download these runs; start nothing")
    a = ap.parse_args()
    if a.collect:
        ids = a.collect
    else:
        zip_path = Path("/tmp/benchmark.zip")
        make_zip(zip_path)
        subprocess.run(["aws", "s3", "cp", str(zip_path), f"s3://{ARTIFACTS}/source/benchmark.zip", "--only-show-errors",
                        "--region", REGION], check=True)
        ids = [aws("codepipeline", "start-pipeline-execution", "--name", PIPELINE)["pipelineExecutionId"] for _ in range(a.runs)]
        print("started:", ids, flush=True)
    for i in ids:
        status = wait(i)
        print(i, status, flush=True)
        collect(i)
        print("downloaded to", RUNS / i, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

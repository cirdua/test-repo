#!/usr/bin/env python3
"""
Cloud policy deployment tests (GCP org policies or Azure Policy) with JUnit output.

Pick the cloud with --cloud gcp|azure (default: gcp). For every impacted service referenced
by the policy metadata in <cloud>/*/metadata.json:

  1. Deploy the Terraform stack in test/terraform/<cloud>/<service>/
     (e.g. gcp/compute.googleapis.com or azure/Microsoft.Storage).
  2. The test case (named after the service) passes if the deployment succeeds and fails otherwise.
  3. Every policy that is testable, lists that service in impactedServices and has a
     complianceState of Candidate or Released is attached to the test case. For each one
     the script checks whether the policy is enforced:
       gcp   - gcloud org-policies describe <policyId> --effective on the project
       azure - az policy assignment list on the subscription (inherited assignments included);
               policyId matches an assignment name or a policy definition name, also inside
               initiatives. Enforced when enforcementMode is Default.
     If the test case fails, those policies are reported as failed.

Usage (Python 3.9+):
    python3 test/run_policy_tests.py --project my-project-id
    python3 test/run_policy_tests.py --project my-project-id --service compute.googleapis.com
    python3 test/run_policy_tests.py --cloud azure --subscription <subscription-id>
    python3 test/run_policy_tests.py --cloud azure --subscription <id> --service Microsoft.Storage

Terraform stacks receive TF_VAR_region plus TF_VAR_project_id (gcp) or
TF_VAR_subscription_id / ARM_SUBSCRIPTION_ID (azure).

Requires: terraform on PATH, plus
  gcp   - gcloud, authenticated (gcloud auth application-default login)
  azure - az, authenticated (az login)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parent
DEFAULT_OUT_DIR = TEST_DIR / "results"
ELIGIBLE_STATES = {"candidate", "released"}
CLOUDS = {
    "gcp": {"cli": "gcloud", "region": "us-central1"},
    "azure": {"cli": "az", "region": "eastus"},
}


@dataclass
class Policy:
    policy_id: str
    compliance_state: str
    services: list[str]
    enforcement: str = "unchecked"  # enforced | not enforced | unknown
    enforcement_detail: str = ""


@dataclass
class ServiceResult:
    service: str
    policies: list[Policy]
    passed: bool = False
    message: str = ""
    duration: float = 0.0
    log_file: Path | None = None
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- policies

def load_policies(policy_dir: Path) -> dict[str, list[Policy]]:
    """Return {service: [eligible policies]} from every metadata.json under policy_dir."""
    by_service: dict[str, list[Policy]] = {}
    for meta_file in sorted(policy_dir.glob("*/metadata.json")):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"WARNING: skipping {meta_file}: {exc}", file=sys.stderr)
            continue

        info = data.get("testInformation") or {}
        state = str(data.get("complianceState", ""))
        if info.get("testable") is not True or state.lower() not in ELIGIBLE_STATES:
            continue

        policy_id = data.get("policyId") or meta_file.parent.name
        services = info.get("impactedServices") or []
        for service in services:
            by_service.setdefault(service, []).append(
                Policy(policy_id=policy_id, compliance_state=state, services=services)
            )
    return by_service


# --------------------------------------------------------------------------- commands

def run_cmd(cmd: list[str], cwd: Path | None, env: dict[str, str], log) -> tuple[int, str]:
    log.write(f"\n$ {' '.join(cmd)}\n")
    log.flush()
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        log.write(f"failed to start: {exc}\n")
        return 127, str(exc)
    log.write(proc.stdout)
    log.write(f"[exit code {proc.returncode}]\n")
    log.flush()
    return proc.returncode, proc.stdout


def tail(text: str, lines: int = 30) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


# --------------------------------------------------------------------------- terraform

def deploy_service(result: ServiceResult, terraform: str, tf_dir: Path, env: dict[str, str],
                   destroy: bool, log) -> None:
    if not tf_dir.is_dir():
        result.message = f"No Terraform stack found at {tf_dir}"
        log.write(result.message + "\n")
        return

    tf = [terraform, f"-chdir={tf_dir}"]
    rc, out = run_cmd(tf + ["init", "-input=false", "-no-color"], None, env, log)
    if rc != 0:
        result.message = f"terraform init failed (exit {rc}):\n{tail(out)}"
        return

    try:
        rc, out = run_cmd(tf + ["apply", "-auto-approve", "-input=false", "-no-color"], None, env, log)
        if rc == 0:
            result.passed = True
            result.message = "Terraform deployment succeeded"
        else:
            result.message = f"terraform apply failed (exit {rc}):\n{tail(out)}"
    finally:
        if destroy:
            rc, out = run_cmd(tf + ["destroy", "-auto-approve", "-input=false", "-no-color"], None, env, log)
            if rc != 0:
                result.warnings.append(f"terraform destroy failed (exit {rc}); resources may remain:\n{tail(out, 15)}")


# --------------------------------------------------------------------------- gcloud

def is_enforced(policy_json: dict) -> bool:
    """Interpret an effective org policy (v2 API format) as enforced or not."""
    spec = policy_json.get("spec") or {}
    for rule in spec.get("rules") or []:
        if rule.get("enforce") is True:          # boolean constraint
            return True
        if rule.get("denyAll") is True:          # list constraint: deny everything
            return True
        values = rule.get("values") or {}
        if values.get("allowedValues") or values.get("deniedValues"):  # list constraint: restricted
            return True
    return False


def check_gcp_enforcement(policy: Policy, project: str, gcloud: str | None, env: dict[str, str], log) -> None:
    if not gcloud:
        policy.enforcement, policy.enforcement_detail = "unknown", "gcloud not found on PATH"
        return
    cmd = [gcloud, "org-policies", "describe", policy.policy_id,
           f"--project={project}", "--effective", "--format=json", "--quiet"]
    rc, out = run_cmd(cmd, None, env, log)
    if rc != 0:
        policy.enforcement, policy.enforcement_detail = "unknown", f"gcloud exit {rc}: {tail(out, 5)}"
        return
    try:
        data = json.loads(out[out.index("{"):])  # skip any leading gcloud warnings
    except (ValueError, json.JSONDecodeError):
        policy.enforcement, policy.enforcement_detail = "unknown", f"unparseable gcloud output: {tail(out, 5)}"
        return
    policy.enforcement = "enforced" if is_enforced(data) else "not enforced"
    policy.enforcement_detail = json.dumps((data.get("spec") or {}).get("rules") or [])


# --------------------------------------------------------------------------- az

def parse_json(out: str):
    """Parse az/gcloud JSON output, skipping any leading warning lines."""
    starts = [i for i in (out.find("["), out.find("{")) if i >= 0]
    if not starts:
        raise ValueError("no JSON in output")
    return json.loads(out[min(starts):])


class AzurePolicyIndex:
    """Policy assignments on a subscription, fetched once and reused for every policy."""

    def __init__(self, subscription: str, az: str | None, env: dict[str, str]):
        self.subscription, self.az, self.env = subscription, az, env
        self.assignments: list[dict] | None = None
        self.error = ""
        self._set_members: dict[str, list[str]] = {}

    def _load(self, log) -> None:
        if self.assignments is not None or self.error:
            return
        if not self.az:
            self.error = "az not found on PATH"
            return
        cmd = [self.az, "policy", "assignment", "list",
               f"--scope=/subscriptions/{self.subscription}", "--disable-scope-strict-match",
               "--output=json", "--only-show-errors"]
        rc, out = run_cmd(cmd, None, self.env, log)
        if rc != 0:
            self.error = f"az exit {rc}: {tail(out, 5)}"
            return
        try:
            self.assignments = parse_json(out)
        except (ValueError, json.JSONDecodeError):
            self.error = f"unparseable az output: {tail(out, 5)}"

    def _members(self, set_id: str, log) -> list[str]:
        """Definition names inside a policy set (initiative)."""
        if set_id not in self._set_members:
            cmd = [self.az, "rest", "--method=get",
                   f"--url=https://management.azure.com{set_id}?api-version=2023-04-01",
                   "--output=json", "--only-show-errors"]
            rc, out = run_cmd(cmd, None, self.env, log)
            names: list[str] = []
            if rc == 0:
                try:
                    defs = (parse_json(out).get("properties") or {}).get("policyDefinitions") or []
                    names = [d.get("policyDefinitionId", "").rsplit("/", 1)[-1].lower() for d in defs]
                except (ValueError, json.JSONDecodeError, AttributeError):
                    pass
            self._set_members[set_id] = names
        return self._set_members[set_id]

    def check(self, policy: Policy, log) -> None:
        self._load(log)
        if self.error:
            policy.enforcement, policy.enforcement_detail = "unknown", self.error
            return
        pid = policy.policy_id.lower()
        matches = []
        for a in self.assignments or []:
            def_id = a.get("policyDefinitionId") or ""
            def_name = def_id.rsplit("/", 1)[-1].lower()
            if (a.get("name", "").lower() == pid or def_name == pid
                    or ("/policysetdefinitions/" in def_id.lower() and pid in self._members(def_id, log))):
                matches.append(a)
        if not matches:
            policy.enforcement, policy.enforcement_detail = "not enforced", "no matching policy assignment"
            return
        enforced = any((a.get("enforcementMode") or "Default") == "Default" for a in matches)
        policy.enforcement = "enforced" if enforced else "not enforced"
        policy.enforcement_detail = json.dumps(
            [{"assignment": a.get("name"), "scope": a.get("scope"),
              "enforcementMode": a.get("enforcementMode")} for a in matches])


# --------------------------------------------------------------------------- junit

def policy_lines(result: ServiceResult) -> list[str]:
    verdict = "PASSED" if result.passed else "FAILED"
    lines = []
    for p in result.policies:
        lines.append(f"  [{verdict}] {p.policy_id} (complianceState={p.compliance_state}, "
                     f"enforcement={p.enforcement})")
        if p.enforcement_detail:
            lines.append(f"      {p.enforcement_detail}")
    return lines


def write_junit(results: list[ServiceResult], cloud: str, target_name: str, target: str,
                path: Path) -> None:
    total_time = sum(r.duration for r in results)
    failures = sum(1 for r in results if not r.passed)

    suite_name = f"{cloud}-policy-tests"
    suites = ET.Element("testsuites", name=suite_name, tests=str(len(results)),
                        failures=str(failures), errors="0", time=f"{total_time:.2f}")
    suite = ET.SubElement(suites, "testsuite", name=suite_name, tests=str(len(results)),
                          failures=str(failures), errors="0", skipped="0", time=f"{total_time:.2f}",
                          timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"))
    sprops = ET.SubElement(suite, "properties")
    ET.SubElement(sprops, "property", name="cloud", value=cloud)
    ET.SubElement(sprops, "property", name=target_name, value=target)

    for r in results:
        case = ET.SubElement(suite, "testcase", classname=f"{cloud}.policy", name=r.service,
                             time=f"{r.duration:.2f}")
        props = ET.SubElement(case, "properties")
        for p in r.policies:
            ET.SubElement(props, "property", name=p.policy_id,
                          value=f"{'passed' if r.passed else 'failed'}; {p.enforcement}")

        if not r.passed:
            failed_ids = ", ".join(p.policy_id for p in r.policies)
            failure = ET.SubElement(case, "failure", type="DeploymentFailure",
                                    message=f"Deployment failed for {r.service}; failed policies: {failed_ids}")
            failure.text = "\n".join(["Failed policies:", *policy_lines(r), "", r.message])

        out = [f"Service: {r.service}", f"Result: {'PASS' if r.passed else 'FAIL'}",
               f"Policies ({len(r.policies)}):", *policy_lines(r), "", r.message]
        if r.log_file:
            out.append(f"Log: {r.log_file}")
        ET.SubElement(case, "system-out").text = "\n".join(out)
        if r.warnings:
            ET.SubElement(case, "system-err").text = "\n\n".join(r.warnings)

    ET.indent(suites)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suites).write(path, encoding="utf-8", xml_declaration=True)


# --------------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cloud", choices=sorted(CLOUDS), default=os.environ.get("POLICY_TEST_CLOUD", "gcp"),
                    help="cloud to test (default: $POLICY_TEST_CLOUD or gcp)")
    ap.add_argument("--project", default=os.environ.get("GOOGLE_CLOUD_PROJECT"),
                    help="gcp: project ID (default: $GOOGLE_CLOUD_PROJECT)")
    ap.add_argument("--subscription", default=os.environ.get("ARM_SUBSCRIPTION_ID"),
                    help="azure: subscription ID (default: $ARM_SUBSCRIPTION_ID)")
    ap.add_argument("--region", help="default: us-central1 (gcp) or eastus (azure)")
    ap.add_argument("--policy-dir", type=Path, help="default: <repo>/<cloud>")
    ap.add_argument("--terraform-root", type=Path,
                    help="folder holding one Terraform stack per service, named after the service "
                         "(default: test/terraform/<cloud>)")
    ap.add_argument("--output-dir", type=Path, help="default: test/results/<cloud>")
    ap.add_argument("--junit", type=Path, help="JUnit file (default: <output-dir>/junit.xml)")
    ap.add_argument("--service", action="append", help="only test this service (repeatable)")
    ap.add_argument("--keep-resources", action="store_true", help="skip terraform destroy")
    args = ap.parse_args()

    cloud = args.cloud
    cfg = CLOUDS[cloud]
    region = args.region or cfg["region"]
    policy_dir = args.policy_dir or REPO_ROOT / cloud
    tf_root = args.terraform_root or TEST_DIR / "terraform" / cloud
    output_dir = args.output_dir or DEFAULT_OUT_DIR / cloud

    if cloud == "gcp":
        if not args.project:
            ap.error("--project is required for gcp (or set GOOGLE_CLOUD_PROJECT)")
        target_name, target = "project", args.project
    else:
        if not args.subscription:
            ap.error("--subscription is required for azure (or set ARM_SUBSCRIPTION_ID)")
        target_name, target = "subscription", args.subscription

    terraform = shutil.which("terraform")
    if not terraform:
        print("ERROR: terraform not found on PATH", file=sys.stderr)
        return 2
    cli = shutil.which(cfg["cli"])
    if not cli:
        print(f"WARNING: {cfg['cli']} not found on PATH; enforcement will be reported as unknown",
              file=sys.stderr)

    by_service = load_policies(policy_dir)
    if args.service:
        by_service = {s: p for s, p in by_service.items() if s in args.service}
    if not by_service:
        print("No eligible policies found (testable=true, complianceState Candidate/Released).")
        return 0

    env = dict(os.environ, TF_VAR_region=region, TF_IN_AUTOMATION="1")
    if cloud == "gcp":
        env.update(TF_VAR_project_id=target, CLOUDSDK_CORE_DISABLE_PROMPTS="1")
        check = lambda policy, log: check_gcp_enforcement(policy, target, cli, env, log)  # noqa: E731
    else:
        env.update(TF_VAR_subscription_id=target, ARM_SUBSCRIPTION_ID=target)
        check = AzurePolicyIndex(target, cli, env).check

    log_dir = output_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    print(f"Cloud: {cloud}  {target_name}: {target}  policies: {policy_dir}  terraform: {tf_root}")

    results: list[ServiceResult] = []
    for service in sorted(by_service):
        result = ServiceResult(service=service, policies=by_service[service],
                               log_file=log_dir / f"{service}.log")
        print(f"==> {service}: {len(result.policies)} policies "
              f"({', '.join(p.policy_id for p in result.policies)})")
        start = time.monotonic()
        with open(result.log_file, "w", encoding="utf-8") as log:
            deploy_service(result, terraform, tf_root / service, env,
                           destroy=not args.keep_resources, log=log)
            for policy in result.policies:
                check(policy, log)
        result.duration = time.monotonic() - start
        results.append(result)

        print(f"    {'PASS' if result.passed else 'FAIL'} - {result.message.splitlines()[0] if result.message else ''}")
        for line in policy_lines(result):
            if not line.startswith("      "):
                print("  " + line)
        for w in result.warnings:
            print(f"    WARNING: {w.splitlines()[0]}")

    junit_path = args.junit or output_dir / "junit.xml"
    write_junit(results, cloud, target_name, target, junit_path)
    failed = [r.service for r in results if not r.passed]
    print(f"\n{len(results) - len(failed)}/{len(results)} services passed. JUnit report: {junit_path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

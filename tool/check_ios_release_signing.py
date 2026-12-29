#!/usr/bin/env python3
"""Hold the tagged iOS signer to the same gate as the other release platforms.

A pull request must not call the signer, must not name the iOS distribution
secrets, and must not bind a job to release-signing. A v* tag must call
ios-testflight.yml with upload off, require_signing on, and that environment.
The release job must wait for the signed IPA and refuse to publish without it.
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print(
        "PyYAML is not installed, so this cannot read the iOS signing jobs.\n"
        "Install it (python3 -m pip install PyYAML).",
        file=sys.stderr,
    )
    sys.exit(1)

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / ".github" / "workflows" / "build.yml"
IOS = ROOT / ".github" / "workflows" / "ios-testflight.yml"

IOS_SECRETS = (
    "IOS_DIST_CERT_P12_BASE64",
    "IOS_DIST_CERT_PASSWORD",
    "IOS_PROVISION_PROFILE_BASE64",
)


def load(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise SystemExit(f"{path.name} is not a workflow mapping")
    return doc


def job_text(job: dict) -> str:
    return yaml.safe_dump(job)


def main() -> int:
    problems: list[str] = []
    build = load(BUILD)
    ios = load(IOS)
    jobs = build.get("jobs") or {}

    sign = jobs.get("sign-ios")
    if not isinstance(sign, dict):
        problems.append("build.yml has no sign-ios job")
    else:
        cond = str(sign.get("if", ""))
        if "github.event_name != 'pull_request'" not in cond:
            problems.append("sign-ios is not skipped on pull requests")
        if "startsWith(github.ref, 'refs/tags/v')" not in cond:
            problems.append("sign-ios is not limited to v* tags")
        uses = str(sign.get("uses", ""))
        if uses != "./.github/workflows/ios-testflight.yml":
            problems.append(
                "sign-ios must call ./.github/workflows/ios-testflight.yml, "
                f"not {uses or 'nothing'}"
            )
        with_ = sign.get("with") or {}
        if with_.get("upload") is not False:
            problems.append("sign-ios must pass upload: false so a tag does not upload to App Store Connect")
        if with_.get("require_signing") is not True:
            problems.append("sign-ios must pass require_signing: true")
        if with_.get("signing_environment") != "release-signing":
            problems.append("sign-ios must pass signing_environment: release-signing")
        if sign.get("secrets") != "inherit":
            problems.append("sign-ios must pass secrets: inherit so the called signer can read repository secrets after approval")
        if "environment" in sign:
            problems.append(
                "sign-ios sets environment on the caller job; GitHub ignores "
                "that on a reusable-workflow call. The environment belongs on "
                "the signed job in ios-testflight.yml"
            )

    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        text = job_text(job)
        if name != "sign-ios" and any(secret in text for secret in IOS_SECRETS):
            problems.append(f"build.yml job `{name}` names an iOS distribution secret")
        if name != "sign-ios" and "release-signing" in text and name not in {
            "sign-android", "sign-windows", "sign-macos"
        }:
            # Comments in other jobs may mention the environment; only a
            # job-level environment key is a gate.
            if job.get("environment") == "release-signing":
                problems.append(
                    f"build.yml job `{name}` is bound to release-signing; "
                    "only the sign-* jobs should be"
                )

    release = jobs.get("release") or {}
    needs = release.get("needs") or []
    if "sign-ios" not in needs:
        problems.append("the release job does not wait for sign-ios")
    downloads = [
        (step.get("with") or {}).get("name")
        for step in (release.get("steps") or [])
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/download-artifact")
    ]
    if "z-ios-signed" not in downloads:
        problems.append("the release job does not download z-ios-signed")
    if "z-ios-unsigned" in downloads:
        problems.append("the release job downloads the unsigned IPA")
    release_text = job_text(release)
    if "z-ios.ipa" not in release_text:
        problems.append("the release job never names z-ios.ipa")
    if "not" not in release_text or "installable" not in release_text:
        problems.append("the release job does not say the App Store IPA is not directly installable")

    verify = jobs.get("release-verify") or {}
    verify_runs = "\n".join(
        step.get("run", "")
        for step in (verify.get("steps") or [])
        if isinstance(step, dict)
    )
    if 'listed" -ne 11' not in verify_runs and "listed -ne 11" not in verify_runs:
        problems.append("release-verify does not require 11 files besides SHA256SUMS.txt")

    ios_jobs = ios.get("jobs") or {}
    check = ios_jobs.get("check") or {}
    if "secrets." in job_text(check):
        problems.append("ios-testflight.yml pull-request check job references a secret")
    signed = ios_jobs.get("signed") or {}
    env = signed.get("environment")
    if env != "${{ inputs.signing_environment }}":
        problems.append(
            "ios-testflight.yml signed job must take its environment from "
            "inputs.signing_environment so a tag can bind release-signing"
        )
    signed_if = str(signed.get("if", ""))
    if "pull_request" not in signed_if:
        problems.append("ios-testflight.yml signed job is not excluded from pull requests")
    if "inputs.require_signing" not in signed_if:
        problems.append("ios-testflight.yml signed job does not honour require_signing for tag calls")

    on = ios.get("on") or ios.get(True) or {}
    # PyYAML may parse the key `on` as boolean True.
    if not isinstance(on, dict) or "workflow_call" not in on:
        problems.append("ios-testflight.yml is not callable as a reusable workflow")

    if problems:
        print(f"{len(problems)} problem(s):")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(
        "tagged iOS signing reuses ios-testflight.yml behind release-signing, "
        "does not upload to App Store Connect, and stays off pull requests."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

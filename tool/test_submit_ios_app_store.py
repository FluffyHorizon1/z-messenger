#!/usr/bin/env python3
import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import submit_ios_app_store as s


class FakeAPI:
    def __init__(self, versions=None):
        self.versions = versions if versions is not None else [self.version("v1", "5.2.1")]
        self.builds = {"v1": "old"}
        self.processing = "VALID"
        self.expired = False
        self.release = "5.2.1"
        self.submission = None
        self.items = []
        self.calls = []
        self.fail_submit = False
        # Existing tests model a version whose "What's New" is already filled in.
        self.localizations = [
            {"id": "l-gb", "type": "appStoreVersionLocalizations",
             "attributes": {"locale": "en-GB", "whatsNew": "Existing notes."}},
        ]
        self.ignore_whats_new = False

    @staticmethod
    def version(identifier, name, state="PREPARE_FOR_SUBMISSION"):
        return {"id": identifier, "type": "appStoreVersions",
                "attributes": {"versionString": name, "platform": "IOS", "appVersionState": state}}

    def listing(self, path, params=None):
        if path == "/v1/builds":
            return ([{"id": "b263", "attributes": {
                "version": "263", "processingState": self.processing,
                "expired": self.expired, "usesNonExemptEncryption": False},
                "relationships": {"preReleaseVersion": {"data": {"id": "p1"}}}}],
                [{"id": "p1", "type": "preReleaseVersions",
                  "attributes": {"version": self.release, "platform": "IOS"}}])
        if path == f"/v1/apps/{s.APP_ID}/appStoreVersions":
            return self.versions, []
        if path == f"/v1/apps/{s.APP_ID}/reviewSubmissions":
            return ([self.submission] if self.submission else []), []
        if path.startswith("/v1/appStoreVersions/") and path.endswith("/appStoreVersionLocalizations"):
            return [dict(l, attributes=dict(l["attributes"])) for l in self.localizations], []
        if path == "/v1/reviewSubmissions/r1/items":
            return [{"id": "i" + str(n), "attributes": {"state": "READY_FOR_REVIEW"},
                     "relationships": {"appStoreVersion": {"data": {"id": v} if v else None}}}
                    for n, v in enumerate(self.items)], []
        raise AssertionError(path)

    def request(self, method, path, params=None, body=None):
        if method != "GET":
            self.calls.append((method, path, body))
        if method == "GET" and path == f"/v1/apps/{s.APP_ID}":
            attributes = {"bundleId": s.BUNDLE_ID}
            if getattr(self, "primary_locale", None):
                attributes["primaryLocale"] = self.primary_locale
            return {"data": {"id": s.APP_ID, "attributes": attributes}}
        if path.startswith("/v1/appStoreVersions/"):
            parts = path.split("/")
            identifier = parts[3]
            version = next(v for v in self.versions if v["id"] == identifier)
            if path.endswith("/relationships/build"):
                if method == "PATCH":
                    self.builds[identifier] = body["data"]["id"]
                    return {}
                value = self.builds.get(identifier)
                return {"data": {"type": "builds", "id": value} if value else None}
            if method == "PATCH":
                version["attributes"].update(body["data"]["attributes"])
            return {"data": version}
        if path.startswith("/v1/appStoreVersionLocalizations/"):
            identifier = path.rsplit("/", 1)[1]
            localization = next(l for l in self.localizations if l["id"] == identifier)
            if method == "PATCH" and not self.ignore_whats_new:
                localization["attributes"].update(body["data"]["attributes"])
            return {"data": localization}
        if method == "POST" and path == "/v1/appStoreVersions":
            version = self.version("v1", body["data"]["attributes"]["versionString"])
            self.versions.append(version)
            self.builds["v1"] = body["data"]["relationships"]["build"]["data"]["id"]
            return {"data": version}
        if method == "POST" and path == "/v1/reviewSubmissions":
            self.submission = {"id": "r1", "attributes": {"state": "READY_FOR_REVIEW"}}
            return {"data": self.submission}
        if method == "POST" and path == "/v1/reviewSubmissionItems":
            self.items.append(body["data"]["relationships"]["appStoreVersion"]["data"]["id"])
            return {"data": {"id": "i0"}}
        if path == "/v1/reviewSubmissions/r1":
            if method == "PATCH":
                if self.fail_submit:
                    raise s.Failure("Apple metadata error")
                assert body["data"]["attributes"] == {"submitted": True}
                self.submission["attributes"]["state"] = "WAITING_FOR_REVIEW"
                for v in self.versions:
                    if v["id"] in self.items:
                        v["attributes"]["appVersionState"] = "WAITING_FOR_REVIEW"
            return {"data": self.submission}
        raise AssertionError((method, path))


class SubmitTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(mock.patch.dict(s.os.environ, {"GITHUB_STEP_SUMMARY": ""}))

    def run_submit(self, api, **kwargs):
        return s.submit(api, "5.2.1", "263", sleep=lambda _: None, **kwargs)

    def test_submits_exact_build_and_rerun_is_read_only(self):
        api = FakeAPI()
        self.assertEqual(self.run_submit(api), "WAITING_FOR_REVIEW")
        self.assertEqual(api.builds["v1"], "b263")
        self.assertEqual(api.items, ["v1"])
        api.calls.clear()
        self.assertEqual(self.run_submit(api), "WAITING_FOR_REVIEW")
        self.assertEqual(api.calls, [])

    def test_dry_run_changes_nothing(self):
        api = FakeAPI()
        self.run_submit(api, dry_run=True)
        self.assertEqual(api.calls, [])

    def test_wrong_or_unusable_build_changes_nothing(self):
        for field, value in [("release", "5.2.0"), ("processing", "PROCESSING"), ("expired", True)]:
            with self.subTest(field=field):
                api = FakeAPI()
                setattr(api, field, value)
                with self.assertRaises(s.Failure):
                    self.run_submit(api)
                self.assertEqual(api.calls, [])

    def test_creates_missing_version(self):
        api = FakeAPI(versions=[])
        # A version that does not exist yet needs release notes to be given.
        self.run_submit(api, whats_new="First notes.")
        self.assertEqual(api.versions[0]["attributes"]["versionString"], "5.2.1")
        self.assertEqual(api.builds["v1"], "b263")

    def test_renames_only_initial_version(self):
        api = FakeAPI(versions=[FakeAPI.version("v1", "1.0")])
        self.run_submit(api)
        self.assertEqual(api.versions[0]["attributes"]["versionString"], "5.2.1")

        api = FakeAPI(versions=[
            FakeAPI.version("v0", "5.2.0", "READY_FOR_DISTRIBUTION"),
            FakeAPI.version("v1", "5.2.2"),
        ])
        with self.assertRaises(s.Failure):
            self.run_submit(api)
        self.assertEqual(api.calls, [])

    def test_does_not_submit_unrelated_items(self):
        api = FakeAPI()
        api.submission = {"id": "r1", "attributes": {"state": "READY_FOR_REVIEW"}}
        api.items = [None]
        with self.assertRaises(s.Failure):
            self.run_submit(api)
        self.assertEqual(api.calls, [])

    def test_resumes_draft_after_apple_error(self):
        api = FakeAPI()
        api.fail_submit = True
        with self.assertRaisesRegex(s.Failure, "Apple metadata error"):
            self.run_submit(api)
        api.fail_submit = False
        api.calls.clear()
        self.assertEqual(self.run_submit(api), "WAITING_FOR_REVIEW")
        self.assertEqual([(m, p) for m, p, _ in api.calls], [
            ("PATCH", "/v1/appStoreVersions/v1"),
            ("PATCH", "/v1/reviewSubmissions/r1"),
        ])
        self.assertEqual(api.calls[0][2]["data"]["attributes"], {"releaseType": "MANUAL"})

    def test_another_build_under_review_is_not_replaced(self):
        api = FakeAPI(versions=[FakeAPI.version("v1", "5.2.1", "WAITING_FOR_REVIEW")])
        api.submission = {"id": "r1", "attributes": {"state": "WAITING_FOR_REVIEW"}}
        api.items = ["v1"]
        with self.assertRaises(s.Failure):
            self.run_submit(api)
        self.assertEqual(api.calls, [])

    def test_signature_encoding(self):
        der = bytes.fromhex("3006020101020102")
        self.assertEqual(s.der_to_jose(der), (1).to_bytes(32, "big") + (2).to_bytes(32, "big"))

    def test_missing_secrets_fail(self):
        with self.assertRaisesRegex(s.Failure, "APP_STORE_CONNECT_KEY_ID"):
            s.token({})


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.directory = tempfile.TemporaryDirectory()
        stack.callback(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.pubspec = self.root / "app" / "pubspec.yaml"
        self.pubspec.parent.mkdir()
        self.pubspec.write_text("name: zapp\nversion: 5.2.1+263\n", encoding="utf-8")
        (self.root / "tool").mkdir()
        self.source = Path(s.__file__).resolve().parents[1]
        shutil.copyfile(s.__file__, self.root / "tool" / "submit_ios_app_store.py")
        self.workflow = (self.source / ".github" / "workflows" / "ios-app-store-submit.yml").read_text(encoding="utf-8")
        self.check_job, self.submit_job = self.workflow.split("\n  submit:\n", 1)
        self.check_job = self.check_job.split("\n  check:\n", 1)[1]
        stack.enter_context(mock.patch.object(s, "PUBSPEC", self.pubspec))

    def run_cli(self, version="5.2.1", build="263", extra=()):
        with mock.patch.object(sys, "argv", ["submit", f"--version={version}", f"--build-number={build}", *extra]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return s.main()

    def run_step(self, marker, version, build, dry_run=None):
        step = next(part for part in self.submit_job.split("\n      - ") if marker in part)
        run = step.split("        run: |\n", 1)[1].splitlines()
        script = []
        for line in run:
            if line and not line.startswith("          "):
                break
            script.append(line[10:] if line else "")
        env = {
            "PATH": os.environ.get("PATH", ""),
            "APP_VERSION": version,
            "BUILD_NUMBER": build,
            "RELEASE_TYPE": getattr(self, "release_type", "MANUAL"),
        }
        if dry_run is not None:
            env["DRY_RUN"] = dry_run
        if "WHATS_NEW" in os.environ:
            env["WHATS_NEW"] = os.environ["WHATS_NEW"]
        if "WHATS_NEW_LOCALE" in os.environ:
            env["WHATS_NEW_LOCALE"] = os.environ["WHATS_NEW_LOCALE"]
        return subprocess.run(["bash", "-c", "\n".join(script)], cwd=self.root,
                              env=env, capture_output=True, text=True)

    def test_submit_job_uses_protected_environment(self):
        self.assertRegex(self.submit_job, r"(?m)^    environment: app-store-submit$")
        self.assertIn("github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'", self.submit_job)
        self.assertNotIn("environment:", self.check_job)
        self.assertNotIn("secrets.", self.check_job)

    def test_dry_run_defaults_to_true(self):
        dry_run = self.workflow.split("\n      dry_run:\n", 1)[1].split("\n  pull_request:\n", 1)[0]
        self.assertRegex(dry_run, r"(?m)^        type: boolean$")
        self.assertRegex(dry_run, r"(?m)^        default: true$")
        self.assertNotRegex(dry_run, r"(?m)^        default: false$")

    def test_matching_pubspec_version_and_build(self):
        for value in ("5.2.1+263", "'5.2.1+263'", '"5.2.1+263"',
                      "5.2.1+263 # release", '"5.2.1+263" # release'):
            with self.subTest(value=value):
                self.pubspec.write_text(f"name: zapp\nversion: {value}\ndependencies:\n  version: 1.0.0+1\n", encoding="utf-8")
                s.check_pubspec_version("5.2.1", "263")
                with mock.patch.object(s, "Client") as client:
                    self.assertEqual(self.run_cli(extra=("--check-only",)), 0)
                    client.assert_not_called()

    def test_reads_version_from_checked_out_pubspec(self):
        self.pubspec.write_text("version: 6.0.0+264\n", encoding="utf-8")
        s.check_pubspec_version("6.0.0", "264")
        with self.assertRaises(s.Failure):
            s.check_pubspec_version("5.2.1", "263")
        result = self.run_step("Verify version and build", "6.0.0", "264")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.run_step("Verify version and build", "5.2.1", "263").returncode, 0)

    def test_mismatched_inputs_fail_before_client_or_api(self):
        mismatches = [
            ("5.2.0", "263"), ("5.2.1", "262"), ("5.2.1", "264"),
            ("5.2", "263"), ("5.2.1.0", "263"), ("05.2.1", "263"),
            ("5.2.1", "0263"), ("5.2.1 ", "263"), ("5.2.1", "263 "),
            (" 5.2.1", "263"), ("5.2.1", "+263"), ("5.2.1+263", "263"),
            ("", "263"), ("5.2.1", ""), ("5.2.1", "263\n"),
        ]
        for version, build in mismatches:
            for extra in ((), ("--dry-run",), ("--check-only",)):
                with self.subTest(version=version, build=build, extra=extra):
                    with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
                        self.assertEqual(self.run_cli(version, build, extra), 1)
                        client.assert_not_called()
                        submit.assert_not_called()
            for marker in ("Verify version and build", "Attach the specified build"):
                with self.subTest(version=version, build=build, step=marker):
                    result = self.run_step(marker, version, build, "true")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertRegex(result.stderr, r"do not exactly match app/pubspec.yaml|version must have three|build_number must be a positive")

    def test_invalid_or_missing_pubspec_fails_closed(self):
        for content in (
            "name: zapp\n", "dependencies:\n  version: 5.2.1+263\n",
            "version: 5.2.1\n", "version: 5.2.1+\n", "version: +263\n",
            "version: 5.2.1+263+1\n", "version: '5.2.1+263\"\n",
            "version: 5.2.1+263\nversion: 5.2.1+263\n",
            "version: 5.2.1+263\n\"version\": 5.2.1+263\n",
            "version: [5.2.1+263]\n",
        ):
            with self.subTest(content=content):
                self.pubspec.write_text(content, encoding="utf-8")
                result = self.run_step("Verify version and build", "5.2.1", "263")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("app/pubspec.yaml must contain", result.stderr)
        self.pubspec.write_bytes(b"\xff")
        with self.assertRaises(s.Failure):
            s.check_pubspec_version("5.2.1", "263")
        self.pubspec.unlink()
        result = self.run_step("Verify version and build", "5.2.1", "263")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not read app/pubspec.yaml", result.stderr)

    def test_verification_is_first_step_after_checkout_without_secrets(self):
        steps = self.submit_job.split("\n      - ")[1:]
        self.assertEqual(len(steps), 3)
        self.assertTrue(steps[0].startswith("uses: actions/checkout@"))
        self.assertTrue(steps[1].startswith("name: Verify version and build"))
        self.assertNotIn("secrets.", steps[0] + steps[1])
        self.assertNotIn("continue-on-error", self.submit_job)
        self.assertNotRegex(steps[2], r"(?m)^        if:")
        self.assertTrue(steps[2].startswith("name: Attach the specified build"))
        # Without secrets, a matching check-only run succeeds, while the
        # submission step reaches the secret check and cannot contact Apple.
        result = self.run_step("Verify version and build", "5.2.1", "263")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_step("Attach the specified build", "5.2.1", "263", "true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing secrets:", result.stderr)

    def test_matching_cli_inputs_preserve_dry_run_choice(self):
        for extra, expected in ((("--dry-run",), True), ((), False)):
            with self.subTest(extra=extra):
                with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
                    self.assertEqual(self.run_cli(extra=extra), 0)
                    client.assert_called_once()
                    submit.assert_called_once_with(client.return_value, "5.2.1", "263", expected,
                                                   release_type="MANUAL", whats_new=None,
                                                   whats_new_locale=None)


class ReleaseSettingsTests(unittest.TestCase):
    def setUp(self):
        self.w = WorkflowTests("test_dry_run_defaults_to_true")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.output = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(mock.patch.dict(s.os.environ, {"GITHUB_STEP_SUMMARY": ""}))

    def test_invalid_version_and_build_formats_fail_early(self):
        cases = [(v, "263") for v in (
            "5", "5.2", "05.2.1", "0.5.2", "5.2.1.0", "5..1", "5.2.x",
            "-5.2.1", " 5.2.1", "5.2.1 ", "5.2.1\n", "５.２.１", ""
        )]
        cases += [("5.2.1", b) for b in (
            "0", "0263", "00", "-1", "+1", "1.0", "263\n", " 263", "２６３", ""
        )]
        for version, build in cases:
            self.w.pubspec.write_text(f"version: {version}+{build}\n", encoding="utf-8")
            for dry_run in (False, True):
                with self.subTest(version=version, build=build, dry_run=dry_run):
                    api = mock.Mock()
                    with self.assertRaises(s.Failure):
                        s.submit(api, version, build, dry_run=dry_run)
                    self.assertEqual(api.mock_calls, [])
            for extra in ((), ("--dry-run",), ("--check-only",)):
                with self.subTest(version=version, build=build, extra=extra):
                    with mock.patch.object(s, "Client") as client:
                        self.assertEqual(self.w.run_cli(version, build, extra), 1)
                        client.assert_not_called()

    def test_valid_version_and_build_formats(self):
        for version, build in (("5.2.1", "263"), ("1.0.0", "1"), ("10.20.30", "1000"), ("5.02.01", "2")):
            with self.subTest(version=version, build=build):
                self.w.pubspec.write_text(f"version: {version}+{build}\n", encoding="utf-8")
                result = self.w.run_step("Verify version and build", version, build)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_formats_are_rejected_by_both_workflow_steps(self):
        for version, build in (("5", "263"), ("5.2", "263"), ("05.2.1", "263"),
                               ("5.2.1", "0"), ("5.2.1", "0263")):
            self.w.pubspec.write_text(f"version: {version}+{build}\n", encoding="utf-8")
            for marker in ("Verify version and build", "Attach the specified build"):
                with self.subTest(version=version, build=build, marker=marker):
                    result = self.w.run_step(marker, version, build, "true")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertRegex(result.stderr, r"version must have three|build_number must be a positive")

    def test_release_type_workflow_input_and_forwarding(self):
        block = self.w.workflow.split("\n      release_type:\n", 1)[1].split("\n      dry_run:\n", 1)[0]
        self.assertIn("        type: choice\n", block)
        self.assertIn("        default: MANUAL\n", block)
        options = [line.strip()[2:] for line in block.splitlines() if line.strip().startswith("- ")]
        self.assertEqual(options, ["MANUAL", "AFTER_APPROVAL"])
        steps = self.w.submit_job.split("\n      - ")[1:]
        for step in steps[1:]:
            self.assertIn("RELEASE_TYPE: " + "$" + "{{ inputs.release_type }}", step)
            self.assertIn('--release-type "$RELEASE_TYPE"', step)

        # Capture the arguments forwarded by both actual workflow shell steps.
        (self.w.root / "tool" / "submit_ios_app_store.py").write_text(
            "import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        for release_type in ("MANUAL", "AFTER_APPROVAL"):
            self.w.release_type = release_type
            for marker in ("Verify version and build", "Attach the specified build"):
                with self.subTest(release_type=release_type, marker=marker):
                    result = self.w.run_step(marker, "5.2.1", "263", "true")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = json.loads(result.stdout)
                    self.assertEqual(args[args.index("--release-type") + 1], release_type)

    def test_cli_release_type_default_and_choices(self):
        cases = [((), "MANUAL"), (("--release-type", "MANUAL"), "MANUAL"),
                 (("--release-type", "AFTER_APPROVAL"), "AFTER_APPROVAL")]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
                    self.assertEqual(self.w.run_cli(extra=extra), 0)
                    submit.assert_called_once_with(client.return_value, "5.2.1", "263", False,
                                                   release_type=expected, whats_new=None,
                                                   whats_new_locale=None)
        for invalid in ("SCHEDULED", "manual", ""):
            with self.subTest(invalid=invalid):
                with mock.patch.object(s, "Client") as client:
                    with self.assertRaises(SystemExit) as caught:
                        self.w.run_cli(extra=("--release-type", invalid))
                    self.assertNotEqual(caught.exception.code, 0)
                    client.assert_not_called()
                api = mock.Mock()
                with self.assertRaisesRegex(s.Failure, "release_type must be"):
                    s.submit(api, "5.2.1", "263", release_type=invalid)
                self.assertEqual(api.mock_calls, [])

    def tracked(self, api, ignore_release_type=False, fail_patch=False):
        events = []
        original = api.request

        def request(method, path, params=None, body=None):
            events.append((method, path, body))
            attributes = ((body or {}).get("data") or {}).get("attributes") or {}
            if method == "PATCH" and "releaseType" in attributes:
                if fail_patch:
                    raise s.Failure("Apple release type error")
                if ignore_release_type:
                    return {"data": api.versions[0]}
            return original(method, path, params=params, body=body)

        api.request = request
        return events

    def test_sets_and_reads_back_release_type_before_submitting(self):
        scenarios = (
            lambda: FakeAPI(),
            lambda: FakeAPI(versions=[]),
            lambda: FakeAPI(versions=[FakeAPI.version("v1", "1.0")]),
        )
        for scenario, make_api in enumerate(scenarios):
            for release_type in (None, "MANUAL", "AFTER_APPROVAL"):
                with self.subTest(scenario=scenario, release_type=release_type):
                    api = make_api()
                    for version in api.versions:
                        version["attributes"]["releaseType"] = "SCHEDULED"
                        version["attributes"]["copyright"] = "Existing metadata"
                    events = self.tracked(api)
                    kwargs = {} if release_type is None else {"release_type": release_type}
                    self.assertEqual(s.submit(api, "5.2.1", "263", sleep=lambda _: None, **kwargs),
                                     "WAITING_FOR_REVIEW")
                    expected = release_type or "MANUAL"
                    updates = [i for i, (m, p, b) in enumerate(events)
                               if m == "PATCH" and p == "/v1/appStoreVersions/v1"
                               and (b or {}).get("data", {}).get("attributes") == {"releaseType": expected}]
                    self.assertEqual(len(updates), 1)
                    i = updates[0]
                    self.assertEqual(events[i][2]["data"]["id"], "v1")
                    self.assertEqual(events[i + 1][:2], ("GET", "/v1/appStoreVersions/v1"))
                    submitted = next(i for i, (m, p, b) in enumerate(events)
                                     if m == "PATCH" and p == "/v1/reviewSubmissions/r1")
                    self.assertLess(i + 1, submitted)
                    self.assertEqual(api.versions[0]["attributes"]["releaseType"], expected)
                    if scenario != 1:
                        self.assertEqual(api.versions[0]["attributes"]["copyright"], "Existing metadata")

    def test_explicitly_sets_release_type_even_when_already_matching(self):
        api = FakeAPI()
        api.versions[0]["attributes"]["releaseType"] = "MANUAL"
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, release_type="MANUAL")
        updates = [b for m, p, b in api.calls if m == "PATCH" and p == "/v1/appStoreVersions/v1"]
        self.assertEqual([b["data"]["attributes"] for b in updates], [{"releaseType": "MANUAL"}])

    def test_release_type_failure_prevents_submission(self):
        for options, message in (({"ignore_release_type": True}, "expected MANUAL"),
                                 ({"fail_patch": True}, "Apple release type error")):
            with self.subTest(options=options):
                api = FakeAPI()
                api.versions[0]["attributes"]["releaseType"] = "AFTER_APPROVAL"
                self.tracked(api, **options)
                with self.assertRaisesRegex(s.Failure, message):
                    s.submit(api, "5.2.1", "263", sleep=lambda _: None)
                self.assertIsNone(api.submission)
                self.assertEqual(api.items, [])

    def test_dry_run_reports_release_type_without_changing_it(self):
        for release_type in ("MANUAL", "AFTER_APPROVAL"):
            with self.subTest(release_type=release_type):
                api = FakeAPI()
                api.versions[0]["attributes"]["releaseType"] = "SCHEDULED"
                s.submit(api, "5.2.1", "263", dry_run=True, release_type=release_type)
                self.assertEqual(api.calls, [])
                self.assertEqual(api.versions[0]["attributes"]["releaseType"], "SCHEDULED")
                self.assertIn(f"releaseType {release_type}", self.output.getvalue())

    def test_already_submitted_version_verifies_release_type_read_only(self):
        api = FakeAPI()
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, release_type="AFTER_APPROVAL")
        api.calls.clear()
        self.assertEqual(s.submit(api, "5.2.1", "263", release_type="AFTER_APPROVAL"),
                         "WAITING_FOR_REVIEW")
        with self.assertRaisesRegex(s.Failure, "already submitted with releaseType AFTER_APPROVAL"):
            s.submit(api, "5.2.1", "263", release_type="MANUAL")
        self.assertEqual(api.calls, [])


NOTES = "Saved developer-mode addresses that do not use https are now refused."


class WhatsNewTests(unittest.TestCase):
    def setUp(self):
        self.w = WorkflowTests("test_dry_run_defaults_to_true")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)
        self.output = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(mock.patch.dict(s.os.environ, {"GITHUB_STEP_SUMMARY": ""}))

    @staticmethod
    def localization(identifier, locale, whats_new):
        return {"id": identifier, "type": "appStoreVersionLocalizations",
                "attributes": {"locale": locale, "whatsNew": whats_new}}

    def empty_api(self):
        api = FakeAPI()
        api.localizations = [self.localization("l-gb", "en-GB", None),
                             self.localization("l-es", "es-ES", "")]
        return api

    def writes(self, api):
        return [(m, p) for m, p, _ in api.calls]

    def written(self, api):
        return {p.rsplit("/", 1)[1]: body["data"]["attributes"]["whatsNew"]
                for m, p, body in api.calls if m == "PATCH" and p.startswith("/v1/appStoreVersionLocalizations/")}

    def spanish(self):
        return (s.WHATSNEW_DIR / "whatsnew-es-ES").read_text(encoding="utf-8").strip()

    def test_sets_chosen_locale_and_localized_notes_before_creating_submission(self):
        api = self.empty_api()
        self.assertEqual(s.submit(api, "5.2.1", "263", sleep=lambda _: None,
                                  release_type="AFTER_APPROVAL", whats_new=NOTES), "WAITING_FOR_REVIEW")
        writes = self.writes(api)
        patches = [i for i, (m, p) in enumerate(writes) if p.startswith("/v1/appStoreVersionLocalizations/")]
        self.assertEqual(len(patches), 2)
        self.assertLess(max(patches), writes.index(("POST", "/v1/reviewSubmissions")))
        self.assertEqual(self.written(api), {"l-gb": NOTES, "l-es": self.spanish()})
        out = self.output.getvalue()
        self.assertIn("localizations: en-GB, es-ES", out)
        self.assertIn("'What's New' for en-GB set from whats_new.", out)
        self.assertIn("'What's New' for es-ES set from app/distribution/whatsnew/whatsnew-es-ES.", out)

    def test_other_locale_without_file_gets_english_and_non_empty_is_kept(self):
        api = FakeAPI()
        api.localizations = [self.localization("l-gb", "en-GB", None),
                             self.localization("l-fr", "fr-FR", ""),
                             self.localization("l-de", "de-DE", "Vorhandene Hinweise.")]
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES)
        self.assertEqual(self.written(api), {"l-gb": NOTES, "l-fr": NOTES})
        self.assertEqual(api.localizations[2]["attributes"]["whatsNew"], "Vorhandene Hinweise.")
        out = self.output.getvalue()
        self.assertIn("'What's New' for fr-FR set from the English text (whats_new).", out)
        self.assertIn("de-DE: already set; not overwritten.", out)

    def test_locale_files_map_app_store_codes(self):
        for locale, name in (("es-ES", "whatsnew-es-ES"), ("he", "whatsnew-iw-IL"),
                             ("ja", "whatsnew-ja-JP"), ("ko", "whatsnew-ko-KR"),
                             ("zh-Hans", "whatsnew-zh-CN"), ("en-GB", "whatsnew-en-GB")):
            with self.subTest(locale=locale):
                self.assertEqual(s.locale_notes_file(locale).name, name)
        for locale in ("fr-FR", "de-DE", "en-US", "zh-Hant"):
            with self.subTest(locale=locale):
                self.assertIsNone(s.locale_notes_file(locale))

    def test_chosen_locale_option_and_primary_fallback(self):
        api = self.empty_api()
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new="Notas", whats_new_locale="es-ES")
        english_file = (s.WHATSNEW_DIR / "whatsnew-en-GB").read_text(encoding="utf-8").strip()
        self.assertEqual(self.written(api), {"l-gb": english_file, "l-es": "Notas"})

        api = self.empty_api()
        with self.assertRaisesRegex(s.Failure, "whats_new_locale fr-FR is not a localization"):
            s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES, whats_new_locale="fr-FR")
        self.assertEqual(api.calls, [])

        api = FakeAPI()
        api.localizations = [self.localization("l-us", "en-US", None),
                             self.localization("l-fr", "fr-FR", None)]
        api.primary_locale = "en-US"
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES)
        self.assertEqual(self.written(api), {"l-us": NOTES, "l-fr": NOTES})
        self.assertIn("en-US (the app's primary locale, because en-GB does not exist)", self.output.getvalue())

    def test_no_notes_uses_existing_chosen_text_for_other_empty_locales(self):
        api = FakeAPI()
        api.localizations = [self.localization("l-gb", "en-GB", "Existing English."),
                             self.localization("l-fr", "fr-FR", None)]
        s.submit(api, "5.2.1", "263", sleep=lambda _: None)
        self.assertEqual(self.written(api), {"l-fr": "Existing English."})

    def test_missing_whats_new_fails_early_and_names_locales(self):
        for dry_run in (False, True):
            with self.subTest(dry_run=dry_run):
                api = self.empty_api()
                with self.assertRaisesRegex(s.Failure, r"'What's New' is empty for locale en-GB"):
                    s.submit(api, "5.2.1", "263", dry_run=dry_run, sleep=lambda _: None)
                self.assertEqual(api.calls, [])
                self.assertIsNone(api.submission)

    def test_dry_run_reports_whats_new_and_changes_nothing(self):
        api = self.empty_api()
        s.submit(api, "5.2.1", "263", dry_run=True, whats_new=NOTES)
        self.assertEqual(api.calls, [])
        self.assertIsNone(api.localizations[0]["attributes"]["whatsNew"])
        out = self.output.getvalue()
        self.assertIn("Dry run: 'What's New' localizations: en-GB, es-ES. Chosen locale: en-GB.", out)
        self.assertIn("Dry run: 'What's New' for en-GB would be set from whats_new.", out)
        self.assertIn("Dry run: 'What's New' for es-ES would be set from app/distribution/whatsnew/whatsnew-es-ES.", out)

    def test_unchanged_whats_new_is_not_rewritten(self):
        api = FakeAPI()
        api.localizations = [self.localization("l-gb", "en-GB", NOTES)]
        s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES)
        self.assertFalse([p for _, p in self.writes(api) if "Localizations" in p])
        self.assertIn("No 'What's New' change is needed.", self.output.getvalue())

    def test_whats_new_not_saved_prevents_submission(self):
        api = self.empty_api()
        api.ignore_whats_new = True
        with self.assertRaisesRegex(s.Failure, "did not save 'What's New' for locale en-GB, es-ES"):
            s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES)
        self.assertIsNone(api.submission)
        self.assertEqual(api.items, [])

    def test_whats_new_length_and_control_characters(self):
        self.assertEqual(s.normalize_whats_new("  a\r\nb  "), "a\nb")
        self.assertIsNone(s.normalize_whats_new("   "))
        self.assertIsNone(s.normalize_whats_new(None))
        self.assertEqual(len(s.normalize_whats_new("x" * 4000)), 4000)
        with self.assertRaisesRegex(s.Failure, "4001 characters"):
            s.normalize_whats_new("x" * 4001)
        for bad in ("bad\x07notes", "bad\x7fnotes", "bad\x85notes", "tab\there"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(s.Failure, "control characters"):
                    s.normalize_whats_new(bad)
        for bad in ("fr", "en_GB", "en-GB; rm", "../en-GB"):
            if bad == "fr":
                continue
            with self.subTest(locale=bad):
                with self.assertRaisesRegex(s.Failure, "whats_new_locale"):
                    s.normalize_locale(bad)
        api = mock.Mock()
        with self.assertRaises(s.Failure):
            s.submit(api, "5.2.1", "263", whats_new="x" * 4001)
        self.assertEqual(api.mock_calls, [])

    def test_empty_draft_review_submission_is_reused(self):
        api = self.empty_api()
        api.submission = {"id": "r1", "attributes": {"state": "READY_FOR_REVIEW"}}
        api.items = []
        self.assertEqual(s.submit(api, "5.2.1", "263", sleep=lambda _: None, whats_new=NOTES),
                         "WAITING_FOR_REVIEW")
        self.assertNotIn(("POST", "/v1/reviewSubmissions"), self.writes(api))
        self.assertEqual(api.items, ["v1"])
        self.assertIn("empty draft", self.output.getvalue())

    def test_workflow_passes_whats_new_through_env(self):
        workflow = self.w.workflow
        block = workflow.split("\n      whats_new:\n", 1)[1].split("\n      dry_run:\n", 1)[0]
        self.assertIn("        type: string\n", block)
        self.assertIn("        required: false\n", block)
        step = next(part for part in self.w.submit_job.split("\n      - ")
                    if "Attach the specified build" in part)
        self.assertIn("WHATS_NEW: " + "$" + "{{ inputs.whats_new }}", step)
        run = step.split("        run: |\n", 1)[1]
        self.assertNotIn("inputs.whats_new", run)

        (self.w.root / "tool" / "submit_ios_app_store.py").write_text(
            "import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        tricky = "Line one\nLine $(touch pwned) $" + "{HOME} " + chr(96) + "id" + chr(96) + " \"quoted\" 'single'"
        dashes = "-Saved developer-mode addresses are refused.\n-New invites use version 3."
        for value, present in (("", False), (None, False), (tricky, True), (NOTES, True), (dashes, True)):
            with self.subTest(value=value):
                env_patch = {} if value is None else {"WHATS_NEW": value}
                with mock.patch.dict(os.environ, env_patch):
                    result = self.w.run_step("Attach the specified build", "5.2.1", "263", "true")
                self.assertEqual(result.returncode, 0, result.stderr)
                args = json.loads(result.stdout)
                forwarded = [a for a in args if a.startswith("--whats-new")]
                if present:
                    self.assertEqual(forwarded, ["--whats-new=" + value])
                else:
                    self.assertEqual(forwarded, [])
                self.assertFalse((self.w.root / "pwned").exists())

    def test_cli_accepts_notes_that_start_with_a_dash(self):
        dashes = "-Saved addresses are refused.\n-New invites use version 3."
        with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
            self.assertEqual(self.w.run_cli(extra=("--whats-new=" + dashes, "--dry-run")), 0)
            submit.assert_called_once_with(client.return_value, "5.2.1", "263", True,
                                           release_type="MANUAL", whats_new=dashes,
                                           whats_new_locale=None)

    def test_cli_forwards_whats_new(self):
        with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
            self.assertEqual(self.w.run_cli(extra=("--whats-new", NOTES, "--dry-run")), 0)
            submit.assert_called_once_with(client.return_value, "5.2.1", "263", True,
                                           release_type="MANUAL", whats_new=NOTES,
                                           whats_new_locale=None)
        with mock.patch.object(s, "Client") as client, mock.patch.object(s, "submit") as submit:
            self.assertEqual(self.w.run_cli(extra=("--whats-new", "x" * 4001)), 1)
            client.assert_not_called()
            submit.assert_not_called()

    def test_workflow_passes_whats_new_locale_through_env(self):
        block = self.w.workflow.split("\n      whats_new_locale:\n", 1)[1].split("\n      dry_run:\n", 1)[0]
        self.assertIn("        type: string\n", block)
        self.assertIn("        required: false\n", block)
        step = next(part for part in self.w.submit_job.split("\n      - ")
                    if "Attach the specified build" in part)
        self.assertIn("WHATS_NEW_LOCALE: " + "$" + "{{ inputs.whats_new_locale }}", step)
        run = step.split("        run: |\n", 1)[1]
        self.assertNotIn("inputs.whats_new_locale", run)
        self.assertIn('args+=("--whats-new=${WHATS_NEW:-}")', run)

        (self.w.root / "tool" / "submit_ios_app_store.py").write_text(
            "import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
        for value in (None, "", "es-ES", "$(touch pwned)"):
            with self.subTest(value=value):
                env_patch = {} if value is None else {"WHATS_NEW_LOCALE": value}
                with mock.patch.dict(os.environ, env_patch):
                    result = self.w.run_step("Attach the specified build", "5.2.1", "263", "true")
                self.assertEqual(result.returncode, 0, result.stderr)
                args = json.loads(result.stdout)
                forwarded = [a for a in args if a.startswith("--whats-new-locale")]
                self.assertEqual(forwarded, ["--whats-new-locale=" + value] if value else [])
                self.assertFalse((self.w.root / "pwned").exists())


if __name__ == "__main__":
    unittest.main()

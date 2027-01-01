#!/usr/bin/env python3
import base64
import contextlib
import io
import unittest
from unittest import mock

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
        if path == "/v1/reviewSubmissions/r1/items":
            return [{"id": "i" + str(n), "attributes": {"state": "READY_FOR_REVIEW"},
                     "relationships": {"appStoreVersion": {"data": {"id": v} if v else None}}}
                    for n, v in enumerate(self.items)], []
        raise AssertionError(path)

    def request(self, method, path, params=None, body=None):
        if method != "GET":
            self.calls.append((method, path, body))
        if method == "GET" and path == f"/v1/apps/{s.APP_ID}":
            return {"data": {"id": s.APP_ID, "attributes": {"bundleId": s.BUNDLE_ID}}}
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
        self.run_submit(api)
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
        self.assertEqual([(m, p) for m, p, _ in api.calls], [("PATCH", "/v1/reviewSubmissions/r1")])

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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Submit one existing, processed iOS build for App Store review.

Run only by .github/workflows/ios-app-store-submit.yml. This never builds or
uploads an app, and it leaves privacy answers and listing metadata other than
"What's New" as they are in App Store Connect. It sets and verifies the selected
release type. With --whats-new it sets "What's New in This Version" on every
localization of the version before the review submission is created or reused.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.appstoreconnect.apple.com"
APP_ID = "6852403633"
BUNDLE_ID = "com.zmessenger.www"
PUBSPEC = Path(__file__).resolve().parents[1] / "app" / "pubspec.yaml"
SECRETS = (
    "APP_STORE_CONNECT_API_KEY_P8_BASE64",
    "APP_STORE_CONNECT_KEY_ID",
    "APP_STORE_CONNECT_ISSUER_ID",
)
EDITABLE = {
    "PREPARE_FOR_SUBMISSION",
    "READY_FOR_REVIEW",
    "DEVELOPER_REJECTED",
    "REJECTED",
    "METADATA_REJECTED",
    "INVALID_BINARY",
}
ACTIVE = {"READY_FOR_REVIEW", "WAITING_FOR_REVIEW", "IN_REVIEW", "UNRESOLVED_ISSUES", "CANCELING", "COMPLETING"}
ACCEPTED = {"WAITING_FOR_REVIEW", "IN_REVIEW"}


class Failure(Exception):
    pass


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_jose(der: bytes) -> bytes:
    """Convert OpenSSL's DER ECDSA signature to the 64-byte JWS ES256 form."""
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise Failure("Unexpected ECDSA signature encoding")
    pos = 2
    parts = []
    for _ in range(2):
        if pos + 2 > len(der) or der[pos] != 0x02:
            raise Failure("Unexpected ECDSA signature encoding")
        size = der[pos + 1]
        value = der[pos + 2:pos + 2 + size]
        if len(value) != size:
            raise Failure("Truncated ECDSA signature")
        parts.append(int.from_bytes(value, "big").to_bytes(32, "big"))
        pos += 2 + size
    if pos != len(der):
        raise Failure("Unexpected ECDSA signature encoding")
    return b"".join(parts)


def token(env) -> str:
    missing = [name for name in SECRETS if not env.get(name)]
    if missing:
        raise Failure("Missing secrets: " + ", ".join(missing))
    try:
        key = base64.b64decode("".join(env[SECRETS[0]].split()), validate=True)
    except ValueError:
        raise Failure(f"{SECRETS[0]} is not valid base64") from None
    now = int(time.time())
    header = {"alg": "ES256", "kid": env[SECRETS[1]], "typ": "JWT"}
    claims = {"iss": env[SECRETS[2]], "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1"}
    signing_input = ".".join(
        b64url(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims)
    )
    with tempfile.TemporaryDirectory(prefix="asc-") as directory:
        path = os.path.join(directory, "key.p8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", path],
            input=signing_input.encode(),
            capture_output=True,
        )
    if result.returncode != 0:
        raise Failure("Could not sign the App Store Connect token with the configured API key")
    jwt = signing_input + "." + b64url(der_to_jose(result.stdout))
    if env.get("GITHUB_ACTIONS") == "true":
        print("::add-mask::" + jwt, flush=True)
    return jwt


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, env):
        self.jwt = token(env)
        self.opener = urllib.request.build_opener(NoRedirect)

    def request(self, method, path, params=None, body=None):
        url = path if path.startswith("https://") else API + path
        if urllib.parse.urlsplit(url).scheme != "https" or urllib.parse.urlsplit(url).netloc != "api.appstoreconnect.apple.com":
            raise Failure("Refusing a request outside the App Store Connect API")
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": "Bearer " + self.jwt,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(req, timeout=60) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            raw = error.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict) and parsed.get("errors"):
                lines = []
                for item in parsed["errors"]:
                    lines.append(json.dumps(item, ensure_ascii=False))
                detail = "\n".join(lines)
            else:
                detail = raw
            raise Failure(f"{method} {urllib.parse.urlsplit(url).path} failed: HTTP {error.code}\n{detail}") from None
        except urllib.error.URLError as error:
            raise Failure(f"{method} {urllib.parse.urlsplit(url).path} failed: {error.reason}") from None
        return json.loads(raw) if raw else {}

    def listing(self, path, params=None):
        response = self.request("GET", path, params=params)
        data = list(response.get("data") or [])
        included = list(response.get("included") or [])
        while (response.get("links") or {}).get("next"):
            response = self.request("GET", response["links"]["next"])
            data.extend(response.get("data") or [])
            included.extend(response.get("included") or [])
        return data, included


def rel(kind, identifier):
    return {"data": {"type": kind, "id": identifier}}


def state(version):
    attrs = version.get("attributes") or {}
    return attrs.get("appVersionState") or attrs.get("appStoreState")


def submission_state(submission):
    return (submission.get("attributes") or {}).get("state")


def attached_build(api, version_id):
    data = api.request("GET", f"/v1/appStoreVersions/{version_id}/relationships/build").get("data")
    return data.get("id") if data else None


def version_items(api, submission_id):
    items, _ = api.listing(
        f"/v1/reviewSubmissions/{submission_id}/items",
        {"include": "appStoreVersion", "limit": "200"},
    )
    result = []
    for item in items:
        if (item.get("attributes") or {}).get("state") == "REMOVED":
            continue
        relationship = (item.get("relationships") or {}).get("appStoreVersion") or {}
        data = relationship.get("data")
        result.append(data.get("id") if data else None)
    return result


def report(message):
    print(message, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")


VERSION_PATTERN = r"[1-9][0-9]*[.][0-9]+[.][0-9]+"
BUILD_PATTERN = r"[1-9][0-9]*"
RELEASE_TYPES = ("MANUAL", "AFTER_APPROVAL")


def validate_inputs(version, build_number, release_type="MANUAL"):
    if not re.fullmatch(VERSION_PATTERN, version):
        raise Failure("version must have three numeric parts and no leading zero in the first part, such as 5.2.1")
    if not re.fullmatch(BUILD_PATTERN, build_number):
        raise Failure("build_number must be a positive number without leading zeros, such as 263")
    if release_type not in RELEASE_TYPES:
        raise Failure("release_type must be MANUAL or AFTER_APPROVAL")


def check_pubspec_version(version, build_number, path=None):
    """Require the requested version and build to match the checked-out app."""
    path = PUBSPEC if path is None else Path(path)
    try:
        with path.open(encoding="utf-8-sig", newline=None) as handle:
            text = handle.read()
    except (OSError, UnicodeError):
        raise Failure("Could not read app/pubspec.yaml") from None

    entries = []
    whitespace = " " + chr(9)
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator and not line[:1].isspace() and key.strip() in ("version", "'version'", '"version"'):
            entries.append(value.strip())

    match = None
    if len(entries) == 1:
        value = entries[0]
        for i in range(1, len(value)):
            if value[i] == "#" and value[i - 1] in whitespace:
                value = value[:i].rstrip()
                break
        if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
            value = value[1:-1]
        match = re.fullmatch(r"([0-9]+(?:[.][0-9]+){0,2})[+]([0-9]+)", value)
    if not match:
        raise Failure("app/pubspec.yaml must contain exactly one top-level version in version+build form")

    expected_version, expected_build = match.group(1), match.group(2)
    if version != expected_version or build_number != expected_build:
        raise Failure(
            f"Requested version and build do not exactly match app/pubspec.yaml "
            f"({expected_version}+{expected_build})"
        )


WHATS_NEW_LIMIT = 4000
DEFAULT_WHATS_NEW_LOCALE = "en-GB"
WHATSNEW_DIR = Path(__file__).resolve().parents[1] / "app" / "distribution" / "whatsnew"
# App Store Connect locale codes whose Play notes file uses another code.
WHATSNEW_FILE_ALIASES = {
    "he": "iw-IL",
    "iw": "iw-IL",
    "ja": "ja-JP",
    "ko": "ko-KR",
    "zh-Hans": "zh-CN",
    "zh-CN": "zh-CN",
}


def normalize_whats_new(whats_new):
    """Return the release notes to set, or None when none were given."""
    if whats_new is None:
        return None
    text = whats_new.replace("\r\n", "\n").strip()
    if not text:
        return None
    if len(text) > WHATS_NEW_LIMIT:
        raise Failure(
            f"whats_new is {len(text)} characters; App Store Connect allows at most {WHATS_NEW_LIMIT}. "
            "Nothing was changed."
        )
    check_notes_characters(text, "whats_new")
    return text


def check_notes_characters(text, label):
    if any((ord(ch) < 32 and ch != "\n") or 0x7F <= ord(ch) <= 0x9F for ch in text):
        raise Failure(f"{label} contains control characters. Nothing was changed.")


def normalize_locale(locale):
    if locale is None:
        return None
    locale = locale.strip()
    if not locale:
        return None
    if not re.fullmatch(r"[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*", locale):
        raise Failure("whats_new_locale must be an App Store Connect locale such as en-GB. Nothing was changed.")
    return locale


def version_localizations(api, version_id):
    data, _ = api.listing(
        f"/v1/appStoreVersions/{version_id}/appStoreVersionLocalizations", {"limit": "200"}
    )
    return data


def localization_locale(localization):
    return (localization.get("attributes") or {}).get("locale") or localization["id"]


def localization_whats_new(localization):
    return ((localization.get("attributes") or {}).get("whatsNew") or "").strip()


def locale_notes_file(locale, directory=None):
    """Return the Play notes file for an App Store Connect locale, or None."""
    directory = WHATSNEW_DIR if directory is None else Path(directory)
    candidates = [locale]
    if locale in WHATSNEW_FILE_ALIASES:
        candidates.append(WHATSNEW_FILE_ALIASES[locale])
    if "-" not in locale and directory.is_dir():
        # A language-only code such as "es": use its file only when exactly one matches.
        matches = sorted(p.name[len("whatsnew-"):] for p in directory.glob("whatsnew-*")
                         if p.name[len("whatsnew-"):].split("-")[0].lower() == locale.lower())
        if len(matches) == 1:
            candidates.append(matches[0])
    for candidate in candidates:
        path = directory / f"whatsnew-{candidate}"
        if path.is_file():
            return path
    return None


def read_locale_notes(path):
    try:
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    except (OSError, UnicodeError):
        raise Failure(f"Could not read {path.name}. Nothing was submitted.") from None
    if not text:
        return None
    if len(text) > WHATS_NEW_LIMIT:
        raise Failure(f"{path.name} is longer than {WHATS_NEW_LIMIT} characters. Nothing was submitted.")
    check_notes_characters(text, path.name)
    return text


def choose_whats_new_locale(localizations, requested, primary_locale):
    locales = [localization_locale(l) for l in localizations]
    if requested:
        if requested not in locales:
            raise Failure(
                f"whats_new_locale {requested} is not a localization of this App Store version "
                f"(found: {', '.join(locales)}). Nothing was submitted."
            )
        return requested, "requested"
    if DEFAULT_WHATS_NEW_LOCALE in locales:
        return DEFAULT_WHATS_NEW_LOCALE, "default en-GB"
    if primary_locale and primary_locale in locales:
        return primary_locale, "the app's primary locale, because en-GB does not exist"
    raise Failure(
        "Neither en-GB nor the app's primary locale "
        f"({primary_locale or 'unknown'}) is a localization of this App Store version "
        f"(found: {', '.join(locales)}). Set whats_new_locale. Nothing was submitted."
    )


def plan_whats_new(api, target, whats_new, requested_locale=None, primary_locale=None, directory=None):
    """Decide what happens to "What's New" and fail early when it would be missing.

    Returns a plan dict. Nothing is written here.
    updates is a list of (localization, text, source).
    """
    localizations = version_localizations(api, target["id"])
    if not localizations:
        raise Failure(
            "The App Store version has no localizations, so 'What's New' cannot be set. Nothing was submitted."
        )
    chosen, reason = choose_whats_new_locale(localizations, requested_locale, primary_locale)
    by_locale = {localization_locale(l): l for l in localizations}
    chosen_loc = by_locale[chosen]
    updates = []
    notes = []
    if whats_new is not None:
        english = whats_new
        english_source = "whats_new"
        if localization_whats_new(chosen_loc) != whats_new:
            updates.append((chosen_loc, whats_new, "whats_new"))
        else:
            notes.append(f"{chosen} ({reason}): already has the whats_new text; left as it is.")
    else:
        english = localization_whats_new(chosen_loc)
        english_source = f"the existing {chosen} text"
        if not english:
            raise Failure(
                f"'What's New' is empty for locale {chosen} ({reason}) and no whats_new was given. "
                "Provide the release notes. Nothing was submitted."
            )
        notes.append(f"{chosen} ({reason}): already set; left as it is.")
    if whats_new is not None and not any(n.startswith(chosen + " ") for n in notes):
        notes.append(f"{chosen} ({reason}): whats_new.")

    missing = []
    for localization in localizations:
        locale = localization_locale(localization)
        if locale == chosen:
            continue
        if localization_whats_new(localization):
            notes.append(f"{locale}: already set; not overwritten.")
            continue
        path = locale_notes_file(locale, directory)
        text = read_locale_notes(path) if path else None
        if text:
            updates.append((localization, text, f"app/distribution/whatsnew/{path.name}"))
        elif english:
            updates.append((localization, english, f"the English text ({english_source})"))
        else:
            missing.append(locale)
    if missing:
        raise Failure(
            "'What's New' is empty for locale " + ", ".join(missing)
            + " and there is no text to fill it. Provide the release notes. Nothing was submitted."
        )
    return {"localizations": localizations, "chosen": chosen, "updates": updates, "notes": notes}


def describe_plan(plan, dry_run):
    prefix = "Dry run: " if dry_run else ""
    locales = ", ".join(localization_locale(l) for l in plan["localizations"])
    lines = [f"{prefix}'What's New' localizations: {locales}. Chosen locale: {plan['chosen']}."]
    for localization, text, source in plan["updates"]:
        verb = "would be set" if dry_run else "set"
        lines.append(f"{prefix}'What's New' for {localization_locale(localization)} {verb} from {source}.")
    for note in plan["notes"]:
        lines.append(prefix + note)
    if not plan["updates"]:
        lines.append(f"{prefix}No 'What's New' change is needed.")
    return lines


def apply_whats_new(api, version_id, plan):
    for localization, text, _ in plan["updates"]:
        identifier = localization["id"]
        api.request("PATCH", f"/v1/appStoreVersionLocalizations/{identifier}", body={
            "data": {"type": "appStoreVersionLocalizations", "id": identifier,
                     "attributes": {"whatsNew": text}}
        })
    # Read back: every localization must have text, and every written one its planned text.
    after = version_localizations(api, version_id)
    expected = {l["id"]: text for l, text, _ in plan["updates"]}
    wrong = []
    for localization in after:
        current = localization_whats_new(localization)
        if not current or (localization["id"] in expected and current != expected[localization["id"]].strip()):
            wrong.append(localization_locale(localization))
    if not after or wrong:
        raise Failure(
            "App Store Connect did not save 'What's New' for locale "
            + (", ".join(wrong) or "(no localizations)") + ". Nothing was submitted."
        )
    for line in describe_plan(plan, dry_run=False):
        report(line)

def submit(api, version, build_number, dry_run=False, sleep=time.sleep, release_type="MANUAL",
           whats_new=None, whats_new_locale=None):
    validate_inputs(version, build_number, release_type)
    whats_new = normalize_whats_new(whats_new)
    whats_new_locale = normalize_locale(whats_new_locale)

    app = api.request("GET", f"/v1/apps/{APP_ID}")["data"]
    if app["id"] != APP_ID or (app.get("attributes") or {}).get("bundleId") != BUNDLE_ID:
        raise Failure(f"App Store Connect app {APP_ID} does not match {BUNDLE_ID}")
    primary_locale = (app.get("attributes") or {}).get("primaryLocale")

    builds, included = api.listing("/v1/builds", {
        "filter[app]": APP_ID,
        "filter[version]": build_number,
        "filter[preReleaseVersion.version]": version,
        "filter[preReleaseVersion.platform]": "IOS",
        "include": "preReleaseVersion",
        "limit": "200",
    })
    releases = {p["id"]: p.get("attributes") or {} for p in included if p.get("type") == "preReleaseVersions"}
    matching = []
    for build in builds:
        release_id = (((build.get("relationships") or {}).get("preReleaseVersion") or {}).get("data") or {}).get("id")
        release = releases.get(release_id) or {}
        if ((build.get("attributes") or {}).get("version") == build_number
                and release.get("version") == version and release.get("platform") == "IOS"):
            matching.append(build)
    if len(matching) != 1:
        raise Failure(f"Expected one existing iOS build {version} ({build_number}), found {len(matching)}")
    build = matching[0]
    attrs = build.get("attributes") or {}
    if attrs.get("processingState") != "VALID" or attrs.get("expired") is not False:
        raise Failure(
            f"Build {version} ({build_number}) cannot be submitted: "
            f"processingState={attrs.get('processingState')}, expired={attrs.get('expired')}"
        )
    build_id = build["id"]
    report(f"Found iOS build {version} ({build_number}); processingState=VALID.")
    if attrs.get("usesNonExemptEncryption") is None:
        print("The build has no export compliance declaration; Apple will report an error if one is required.", flush=True)

    versions, _ = api.listing(f"/v1/apps/{APP_ID}/appStoreVersions", {
        "filter[platform]": "IOS",
        "limit": "200",
    })
    exact = [v for v in versions if (v.get("attributes") or {}).get("versionString") == version]
    if len(exact) > 1:
        raise Failure(f"More than one iOS App Store version is named {version}")
    target = exact[0] if exact else None

    submissions, _ = api.listing(f"/v1/apps/{APP_ID}/reviewSubmissions", {
        "filter[platform]": "IOS",
        "filter[state]": ",".join(sorted(ACTIVE)),
        "limit": "200",
    })
    active = [s for s in submissions if submission_state(s) in ACTIVE]
    if len(active) > 1:
        raise Failure("More than one active iOS review submission exists; resolve this in App Store Connect")
    submission = active[0] if active else None
    items = version_items(api, submission["id"]) if submission else []

    current_build = attached_build(api, target["id"]) if target else None
    if target:
        report(f"App Store version {version}: {state(target)}")
    if submission:
        report(f"Existing review submission {submission['id']}: {submission_state(submission)}")
        if not items and submission_state(submission) == "READY_FOR_REVIEW":
            report(
                f"Review submission {submission['id']} is an empty draft, for example one left by an "
                "earlier attempt that Apple refused. It will be reused; no new review submission is created."
            )

    label = f"{version} ({build_number})"
    if target and current_build == build_id and state(target) in ACCEPTED:
        existing = api.request("GET", f"/v1/appStoreVersions/{target['id']}")["data"]
        actual = (existing.get("attributes") or {}).get("releaseType")
        if actual != release_type:
            raise Failure(
                f"{label} is already submitted with releaseType {actual}, not {release_type}. Nothing was changed."
            )
        report(f"{label} is already submitted. App Store version state: {state(target)}; releaseType: {actual}")
        return state(target)

    if submission and submission_state(submission) != "READY_FOR_REVIEW":
        raise Failure(
            f"Review submission {submission['id']} is {submission_state(submission)} and is not the requested "
            f"{label} already under review. Nothing was changed."
        )
    if any(item is None or not target or item != target["id"] for item in items):
        raise Failure("The existing draft review submission contains other items. Nothing was changed.")

    rename = False
    if target:
        if state(target) not in EDITABLE:
            raise Failure(f"App Store version {version} is {state(target)} and cannot be submitted. Nothing was changed.")
    else:
        editable = [v for v in versions if state(v) in EDITABLE]
        if editable:
            # A new App Store Connect app starts with one editable version,
            # often 1.0. Reuse that initial record, keeping its metadata.
            if (len(versions) == 1 and len(editable) == 1
                    and state(editable[0]) == "PREPARE_FOR_SUBMISSION" and not items):
                target = editable[0]
                rename = True
                current_build = attached_build(api, target["id"])
                report(
                    f"The initial App Store version {(target.get('attributes') or {}).get('versionString')} "
                    f"will be renamed to {version}; its metadata is kept."
                )
            else:
                others = ", ".join(
                    f"{(v.get('attributes') or {}).get('versionString')} ({state(v)})" for v in editable
                )
                raise Failure(f"Another editable iOS version exists: {others}. Nothing was changed.")

    # Check "What's New" before anything is changed, and before any review submission.
    planned = None
    if target is not None:
        planned = plan_whats_new(api, target, whats_new, whats_new_locale, primary_locale)

    if dry_run:
        if planned is None:
            if whats_new is None:
                report(
                    f"Dry run: App Store version {version} does not exist yet; its 'What's New' is checked "
                    "before submitting, and the run stops if it is empty and no whats_new is given."
                )
            else:
                report(f"Dry run: 'What's New' would be set on the localizations of the new version {version}.")
        else:
            for line in describe_plan(planned, dry_run=True):
                report(line)
        report(f"Dry run: {label} is ready to be attached and submitted with releaseType {release_type}. Apple checks metadata only when submitting. Nothing was changed.")
        return None

    if target is None:
        target = api.request("POST", "/v1/appStoreVersions", body={
            "data": {
                "type": "appStoreVersions",
                "attributes": {"platform": "IOS", "versionString": version},
                "relationships": {"app": rel("apps", APP_ID), "build": rel("builds", build_id)},
            }
        })["data"]
        current_build = build_id
    elif rename:
        target = api.request("PATCH", f"/v1/appStoreVersions/{target['id']}", body={
            "data": {"type": "appStoreVersions", "id": target["id"], "attributes": {"versionString": version}}
        })["data"]

    version_id = target["id"]
    if current_build != build_id:
        api.request("PATCH", f"/v1/appStoreVersions/{version_id}/relationships/build", body=rel("builds", build_id))
    if attached_build(api, version_id) != build_id:
        raise Failure(f"App Store Connect did not attach build {label}. Nothing was submitted.")

    api.request("PATCH", f"/v1/appStoreVersions/{version_id}", body={
        "data": {"type": "appStoreVersions", "id": version_id,
                 "attributes": {"releaseType": release_type}}
    })
    verified = api.request("GET", f"/v1/appStoreVersions/{version_id}")["data"]
    actual_release_type = (verified.get("attributes") or {}).get("releaseType")
    if actual_release_type != release_type:
        raise Failure(
            f"App Store Connect releaseType is {actual_release_type}, expected {release_type}. Nothing was submitted."
        )
    report(f"App Store version {version} releaseType: {actual_release_type}")

    # Set "What's New" before the review submission is created or reused.
    plan = plan_whats_new(api, {"id": version_id}, whats_new, whats_new_locale, primary_locale)
    apply_whats_new(api, version_id, plan)

    if submission is None:
        submission = api.request("POST", "/v1/reviewSubmissions", body={
            "data": {
                "type": "reviewSubmissions",
                "attributes": {"platform": "IOS"},
                "relationships": {"app": rel("apps", APP_ID)},
            }
        })["data"]
    submission_id = submission["id"]
    if version_id not in items:
        api.request("POST", "/v1/reviewSubmissionItems", body={
            "data": {
                "type": "reviewSubmissionItems",
                "relationships": {
                    "reviewSubmission": rel("reviewSubmissions", submission_id),
                    "appStoreVersion": rel("appStoreVersions", version_id),
                },
            }
        })

    result = api.request("PATCH", f"/v1/reviewSubmissions/{submission_id}", body={
        "data": {"type": "reviewSubmissions", "id": submission_id, "attributes": {"submitted": True}}
    })["data"]
    final_submission = submission_state(result)
    for attempt in range(6):
        final_version = state(api.request("GET", f"/v1/appStoreVersions/{version_id}")["data"])
        if final_submission in ACCEPTED and final_version in ACCEPTED:
            break
        if attempt < 5:
            sleep(5)
        final_submission = submission_state(api.request("GET", f"/v1/reviewSubmissions/{submission_id}")["data"])
    report(
        f"{label}: review submission {submission_id} state: {final_submission}; "
        f"App Store version state: {final_version}"
    )
    if final_submission not in ACCEPTED or final_version not in ACCEPTED:
        raise Failure("Apple has not confirmed that the build is waiting for review. Check App Store Connect before retrying.")
    return final_submission


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--build-number", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--release-type", default="MANUAL", choices=RELEASE_TYPES)
    parser.add_argument("--check-only", action="store_true",
                        help="Only verify the inputs against app/pubspec.yaml")
    parser.add_argument("--whats-new", default=None,
                        help="What's New in This Version, at most 4000 characters")
    parser.add_argument("--whats-new-locale", default=None,
                        help="Locale that receives --whats-new (default en-GB, or the app's primary locale)")
    args = parser.parse_args()
    try:
        validate_inputs(args.version, args.build_number, args.release_type)
        check_pubspec_version(args.version, args.build_number)
        if args.check_only:
            print(f"Version and build match app/pubspec.yaml ({args.version}+{args.build_number}).")
            return 0
        whats_new = normalize_whats_new(args.whats_new)
        submit(Client(os.environ), args.version, args.build_number, args.dry_run,
               release_type=args.release_type, whats_new=whats_new,
               whats_new_locale=args.whats_new_locale)
    except Failure as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

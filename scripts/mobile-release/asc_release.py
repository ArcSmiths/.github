import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import plistlib
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath
from urllib.parse import urlencode, urlsplit

from release_common import (APIError, ReleaseError, clean_env, cli, json_request, request, run,
                            scan, screenshot_paths, sign_jwt, write_secret)

ORIGIN = "https://api.appstoreconnect.apple.com"
WWDR = "https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer"
BUMP_STATES = {"READY_FOR_SALE", "PROCESSING_FOR_APP_STORE",
               "PENDING_DEVELOPER_RELEASE", "DEVELOPER_RELEASED"}
PROTECTED_STATES = {"IN_REVIEW", "PROCESSING_FOR_APP_STORE"}
DISPLAY_TYPES = {"6.9": "APP_IPHONE_67", "6.5": "APP_IPHONE_65", "ipad13": "APP_IPAD_PRO_3GEN_129"}


def der_to_raw(signature):
    if (len(signature) < 8 or len(signature) > 72 or signature[0] != 0x30
            or signature[1] != len(signature) - 2):
        raise ReleaseError("Malformed ES256 DER signature")
    values = []
    offset = 2
    for _ in range(2):
        field = signature[offset:offset + 2]
        if len(field) != 2 or field[0] != 2 or not 1 <= field[1] <= 33:
            raise ReleaseError("Malformed ES256 DER integer")
        size = field[1]
        value = signature[offset + 2:offset + 2 + size]
        if len(value) != size or value[0] & 0x80:
            raise ReleaseError("Truncated or negative ES256 DER integer")
        if value[0] == 0:
            if size < 2 or not value[1] & 0x80:
                raise ReleaseError("Noncanonical or zero ES256 DER integer")
            value = value[1:]
        if len(value) > 32:
            raise ReleaseError("Oversized ES256 DER integer")
        values.append(value.rjust(32, b"\0"))
        offset += 2 + size
    if offset != len(signature):
        raise ReleaseError("Trailing data in ES256 DER signature")
    return b"".join(values)


def asc_jwt(key_id, issuer, key, now=None):
    now = int(time.time()) if now is None else now
    return sign_jwt({"alg": "ES256", "kid": key_id, "typ": "JWT"},
                    {"iss": issuer, "iat": now, "exp": now + 900, "aud": "appstoreconnect-v1"},
                    key, der_to_raw)


def credentials():
    key_id, issuer, pem = (os.getenv(name) for name in ("ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_KEY_P8"))
    encoded = os.getenv("ASC_KEY_P8_BASE64")
    if not (key_id and issuer and (pem or encoded)):
        return None
    if not re.fullmatch(r"[A-Za-z0-9]+", key_id):
        raise ReleaseError("Invalid ASC key ID")
    return key_id, issuer, pem.encode() if pem else base64.b64decode(encoded)


class ASC:
    def __init__(self, auth):
        self.auth = auth
        self.token = None
        self.refresh = 0

    def call(self, method, path, payload=None):
        url = ORIGIN + path if path.startswith("/") else path
        if urlsplit(url).netloc != urlsplit(ORIGIN).netloc or not url.startswith("https://"):
            raise ReleaseError("Unexpected ASC pagination origin")
        if time.time() >= self.refresh:
            self.token = asc_jwt(*self.auth)
            self.refresh = time.time() + 840
        return json_request(method, url, headers={"Authorization": "Bearer " + self.token}, payload=payload)

    def pages(self, path, **filters):
        if filters:
            path += "?" + urlencode(filters)
        while path:
            response = self.call("GET", path)
            yield response
            path = (response.get("links") or {}).get("next")

    def list(self, path, **filters):
        return [item for page in self.pages(path, **filters) for item in page["data"]]

    def save(self, resource, attributes, relationships=None, resource_id=None):
        data = {"type": resource, "attributes": attributes}
        if relationships:
            data["relationships"] = relationships
        path = "/v1/" + resource
        if resource_id:
            data["id"] = resource_id
            return self.call("PATCH", path + "/" + resource_id, {"data": data})
        return self.call("POST", path, {"data": data})


def relation(resource, resource_id):
    return {"data": {"type": resource, "id": resource_id}}


def cms(path):
    return plistlib.loads(run(["security", "cms", "-D", "-i", str(path)]))


def versions(api, app_id):
    return api.list(f"/v1/apps/{app_id}/appStoreVersions", **{"filter[platform]": "IOS", "limit": 200})


def version_tuple(value):
    if not re.fullmatch(r"\d+\.\d+(\.\d+)?", value):
        raise ReleaseError("Marketing version must be major.minor or major.minor.patch")
    return tuple(int(part) for part in value.split(".")) + (0,) * (2 - value.count("."))


def _parse_iso_timestamp(value):
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _later_iso_timestamp(first, second):
    first_dt = _parse_iso_timestamp(first)
    second_dt = _parse_iso_timestamp(second)
    if first_dt and second_dt:
        return second if second_dt > first_dt else first
    return first if first_dt else (second if second_dt else None)


def plan(api, app_id, local_version, local_build, android_build=0):
    latest = None
    last_published = None
    ios_build = 0
    if api:
        builds = api.list(f"/v1/apps/{app_id}/builds", limit=200)
        ios_build = max((int(build["attributes"]["version"]) for build in builds
                         if str(build["attributes"].get("version", "")).isdigit()), default=0)
        all_versions = versions(api, app_id)
        latest = max(all_versions, default=None,
                     key=lambda item: version_tuple(item["attributes"]["versionString"]))
        published = [item for item in all_versions
                     if (item.get("attributes") or {}).get("appStoreState") in BUMP_STATES]
        last_published = max(published, default=None,
                             key=lambda item: version_tuple(item["attributes"]["versionString"]))
    attributes = latest["attributes"] if latest else {}
    state = attributes.get("appStoreState")
    version = attributes.get("versionString", local_version)
    bumped = state in BUMP_STATES
    if bumped:
        major, minor, patch = version_tuple(version)
        version = f"{major}.{minor}.{patch + 1}"
    last_published_version = None
    last_published_at = None
    if last_published:
        published_attrs = last_published.get("attributes") or {}
        last_published_version = published_attrs.get("versionString")
        created_at = published_attrs.get("createdDate")
        build_uploaded_at = None
        if last_published.get("id") and hasattr(api, "call"):
            try:
                build_resp = api.call("GET", f"/v1/appStoreVersions/{last_published['id']}/build")
                build_uploaded_at = ((build_resp.get("data") or {}).get("attributes") or {}).get("uploadedDate")
            except (APIError, ReleaseError):
                build_uploaded_at = None
        last_published_at = _later_iso_timestamp(created_at, build_uploaded_at)
    return {
        "marketing_version": version,
        "build_number": max(ios_build, android_build, local_build) + 1,
        "asc_latest_state": state,
        "bumped": bumped,
        "last_published_version": last_published_version,
        "last_published_at": last_published_at,
    }


@contextmanager
def temporary_keychain(p12, p12_password):
    old_list = shlex.split(run(["security", "list-keychains", "-d", "user"]).decode())
    with tempfile.TemporaryDirectory() as directory:
        keychain = str(Path(directory) / "release.keychain-db")
        password = secrets.token_urlsafe(32)
        cert = Path(directory) / "distribution.p12"
        intermediate = Path(directory) / "wwdr.cer"
        write_secret(cert, base64.b64decode(p12))
        from urllib.error import URLError
        for attempt in range(3):
            try:
                intermediate.write_bytes(request("GET", WWDR, timeout=20))
                break
            except (APIError, URLError, TimeoutError):
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
        created = False
        try:
            run(["security", "create-keychain", "-p", password, keychain])
            created = True
            run(["security", "list-keychains", "-d", "user", "-s", keychain, *old_list])
            run(["security", "set-keychain-settings", "-lut", "21600", keychain])
            run(["security", "unlock-keychain", "-p", password, keychain])
            run(["security", "import", str(cert), "-k", keychain, "-P", p12_password,
                 "-T", "/usr/bin/codesign"])
            run(["security", "import", str(intermediate), "-k", keychain])
            run(["security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:",
                 "-s", "-k", password, keychain])
            identities = run(["security", "find-identity", "-v", "-p", "codesigning", keychain]).decode()
            match = re.search(r"\b([A-F0-9]{40})\b", identities, re.I)
            yield keychain, (match[1].upper() if match else "Apple Distribution")
        finally:
            try:
                run(["security", "list-keychains", "-d", "user", "-s", *old_list])
            finally:
                if created or Path(keychain).exists() or Path(keychain.removesuffix("-db")).exists():
                    run(["security", "delete-keychain", keychain])


@contextmanager
def provisioning_profile(api, bundle_id, profile_name, team, export_options, cert_sha1="Apple Distribution"):
    filters = {"filter[profileType]": "IOS_APP_STORE", "filter[profileState]": "ACTIVE",
               "include": "bundleId", "limit": 200}
    matches = []
    for page in api.pages("/v1/profiles", **filters):
        bundles = {item["id"]: item["attributes"]["identifier"] for item in page.get("included", [])
                   if item["type"] == "bundleIds"}
        for item in page["data"]:
            linked = item.get("relationships", {}).get("bundleId", {}).get("data") or {}
            attrs = item["attributes"]
            if bundles.get(linked.get("id")) == bundle_id and (not profile_name or attrs["name"] == profile_name):
                matches.append(attrs)
    if len(matches) != 1:
        raise ReleaseError("Expected one active App Store profile for the exact bundle ID; specify --profile-name")
    content = base64.b64decode(matches[0]["profileContent"])
    with tempfile.TemporaryDirectory() as directory:
        profile = Path(directory) / "profile.mobileprovision"
        profile.write_bytes(content)
        parsed = cms(profile)
    uuid = parsed["UUID"]
    resolved_name = parsed.get("Name") or matches[0].get("name") or uuid
    if not re.fullmatch(r"[a-fA-F0-9-]{36}", uuid) or team not in parsed["TeamIdentifier"]:
        raise ReleaseError("Invalid provisioning profile UUID or team")
    with ExitStack() as cleanup:
        for location in ("Library/MobileDevice/Provisioning Profiles",
                         "Library/Developer/Xcode/UserData/Provisioning Profiles"):
            profiles = Path.home() / location
            profiles.mkdir(parents=True, exist_ok=True)
            installed = profiles / f"{uuid}.mobileprovision"
            try:
                with installed.open("xb") as stream:
                    cleanup.callback(installed.unlink, missing_ok=True)
                    stream.write(content)
            except FileExistsError:
                if installed.read_bytes() != content:
                    raise ReleaseError("An existing profile with the same UUID has different content")
        Path(export_options).write_bytes(plistlib.dumps({
            "method": "app-store-connect", "teamID": team, "signingStyle": "manual",
            "signingCertificate": cert_sha1, "provisioningProfiles": {bundle_id: resolved_name},
            "manageAppVersionAndBuildNumber": False, "uploadSymbols": False,
        }))
        yield uuid, resolved_name


def parse_key_value_items(items):
    pairs = []
    for raw in items or ():
        key, sep, value = raw.partition("=")
        if not sep or not key.strip():
            raise ReleaseError(f"Expected KEY=VALUE requirement, got {raw!r}")
        pairs.append((key.strip(), value))
    return pairs


def export_archive(archive, options, output):
    env = clean_env()
    env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:" + env.get("PATH", "")
    result = subprocess.run(
        ["xcodebuild", "-exportArchive", "-archivePath", str(archive), "-exportOptionsPlist",
         str(options), "-exportPath", str(output)],
        env=env,
        check=False,
    )
    if result.returncode:
        raise ReleaseError(f"xcodebuild failed (exit {result.returncode})")


def verify_app(app, args):
    info = plistlib.loads((app / "Info.plist").read_bytes())
    for key, expected in (
        ("CFBundleIdentifier", args.bundle_id),
        ("CFBundleShortVersionString", args.marketing_version),
        ("CFBundleVersion", str(args.build_number)),
    ):
        if info.get(key) != expected:
            raise ReleaseError(f"iOS {key} does not match the release plan")
    if not args.skip_codesign:
        if sys.platform != "darwin":
            raise ReleaseError("iOS codesign verification requires macOS")
        run(["codesign", "--verify", "--deep", "--strict", str(app)])
    if args.require_production_apns:
        profile = app / "embedded.mobileprovision"
        if not profile.is_file() or cms(profile).get("Entitlements", {}).get("aps-environment") != "production":
            raise ReleaseError("Provisioning profile does not authorize production APNs")
        if args.bundle_id in {"app.arcbay.staff", "app.arcbay.staff.staging"} or "ArcbayAPNSEnvironment" in info:
            if info.get("ArcbayAPNSEnvironment") != "production":
                raise ReleaseError("ArcbayAPNSEnvironment in Info.plist must be production")
        if not args.skip_codesign:
            signed = plistlib.loads(run(["codesign", "-d", "--entitlements", ":-", str(app)]))
            if signed.get("aps-environment") != "production":
                raise ReleaseError("Signed app lacks production APNs entitlement")
    for key, expected_value in parse_key_value_items(getattr(args, "require_info_plist", None)):
        if info.get(key) != expected_value:
            raise ReleaseError(f"iOS Info.plist {key} must be {expected_value}")
    for path in app.rglob("*"):
        if path.is_file() and path.name != "embedded.mobileprovision":
            if not path.resolve().is_relative_to(app.resolve()):
                raise ReleaseError("iOS application contains an external symlink")
            with path.open("rb") as stream:
                scan(stream, path.relative_to(app), args.forbid_integration_test)


def verify(args):
    artifact = Path(args.artifact)
    if artifact.suffix == ".app":
        verify_app(artifact, args)
        return
    if artifact.suffix != ".ipa":
        raise ReleaseError("Expected an .ipa or .app")
    with tempfile.TemporaryDirectory() as directory:
        with zipfile.ZipFile(artifact) as archive:
            files = set()
            symlinks = set()
            for entry in archive.infolist():
                target = PurePosixPath(entry.filename)
                if target.is_absolute() or ".." in target.parts or target in files:
                    raise ReleaseError("Unsafe or duplicate IPA archive path")
                files.add(target)
                if stat.S_ISLNK(entry.external_attr >> 16):
                    destination = PurePosixPath(archive.read(entry).decode())
                    if destination.is_absolute() or ".." in destination.parts:
                        raise ReleaseError("Unsafe IPA symlink target")
                    symlinks.add(target)
            if any(symlinks.intersection(path.parents) for path in files):
                raise ReleaseError("IPA stores files underneath a symbolic link")
            if sys.platform == "darwin":
                run(["ditto", "-x", "-k", str(artifact), directory])
            else:
                archive.extractall(directory)
        apps = list((Path(directory) / "Payload").glob("*.app"))
        if len(apps) != 1:
            raise ReleaseError("Expected exactly one app inside IPA Payload")
        verify_app(apps[0], args)


def find_builds(api, args):
    return api.list("/v1/builds", **{
        "filter[app]": args.app_id, "filter[version]": str(args.build_number),
        "filter[preReleaseVersion.version]": args.marketing_version,
        "filter[preReleaseVersion.platform]": "IOS",
    })


def wait_build(api, args):
    deadline = time.monotonic() + args.timeout
    while True:
        rows = find_builds(api, args)
        if rows:
            build = rows[0]
            state = build["attributes"]["processingState"]
            if state == "VALID":
                return build
            if state in {"INVALID", "FAILED"}:
                raise ReleaseError(f"Uploaded build processing failed: {state}")
        if time.monotonic() >= deadline:
            raise ReleaseError("Timed out waiting for App Store Connect build processing")
        time.sleep(min(30, max(0, deadline - time.monotonic())))


def sync_screenshots(api, localization, manifest, timeout):
    requested = []
    for target, display in DISPLAY_TYPES.items():
        images = screenshot_paths(manifest, target)
        if not images:
            continue
        if len(images) > 10:
            raise ReleaseError(f"App Store screenshot set limit (10) exceeded for {display}")
        requested.append((display, images))
    for display, images in requested:
        sets = api.list(f"/v1/appStoreVersionLocalizations/{localization}/appScreenshotSets")
        existing = next((item for item in sets if item["attributes"]["screenshotDisplayType"] == display), None)
        if not existing:
            existing = api.save("appScreenshotSets", {"screenshotDisplayType": display},
                                {"appStoreVersionLocalization": relation("appStoreVersionLocalizations",
                                                                            localization)})["data"]
        set_id = existing["id"]
        path = f"/v1/appScreenshotSets/{set_id}"
        screenshots = api.list(path + "/appScreenshots")
        available = list(screenshots)
        active_count = len(screenshots)
        ordered = []
        remaining = []
        for image in images:
            data = image.read_bytes()
            digest = hashlib.md5(data, usedforsecurity=False).hexdigest()
            match = next((item for item in available
                          if item["attributes"].get("sourceFileChecksum") == digest
                          and (item["attributes"].get("assetDeliveryState") or {}).get("state") == "COMPLETE"), None)
            if match:
                available.remove(match)
                ordered.append(match["id"])
            else:
                ordered.append(None)
                remaining.append((len(ordered) - 1, image, data, digest))
        for index, image, data, digest in remaining:
            if active_count >= 10:
                if not available:
                    raise ReleaseError(f"App Store screenshot set limit (10) exceeded for {display}")
                stale = available.pop(0)
                api.call("DELETE", "/v1/appScreenshots/" + stale["id"])
                active_count -= 1
            item = api.save("appScreenshots", {"fileName": image.name, "fileSize": len(data)},
                            {"appScreenshotSet": relation("appScreenshotSets", set_id)})["data"]
            active_count += 1
            try:
                for part in item["attributes"]["uploadOperations"]:
                    offset = part["offset"]
                    chunk = data[offset:offset + part["length"]]
                    headers = {header["name"]: header["value"] for header in part["requestHeaders"]}
                    request(part["method"], part["url"], headers=headers, data=chunk)
                api.save("appScreenshots", {"uploaded": True, "sourceFileChecksum": digest},
                         resource_id=item["id"])
                deadline = time.monotonic() + timeout
                while True:
                    result = api.call("GET", "/v1/appScreenshots/" + item["id"])["data"]
                    state = result["attributes"]["assetDeliveryState"]["state"]
                    if state == "COMPLETE":
                        break
                    if state == "FAILED" or time.monotonic() >= deadline:
                        raise ReleaseError(f"App Store screenshot processing did not complete: {image.name}")
                    time.sleep(min(5, max(0, deadline - time.monotonic())))
            except Exception:
                api.call("DELETE", "/v1/appScreenshots/" + item["id"])
                active_count -= 1
                raise
            ordered[index] = item["id"]
        for item in available:
            api.call("DELETE", "/v1/appScreenshots/" + item["id"])
        if ordered != [item["id"] for item in screenshots]:
            api.call("PATCH", path + "/relationships/appScreenshots",
                     {"data": [{"type": "appScreenshots", "id": item} for item in ordered]})


def item_version_id(item):
    return (((item.get("relationships") or {}).get("appStoreVersion") or {}).get("data") or {}).get("id")


def find_review_submission(api, app_id, version_id, state):
    for submission in api.list(f"/v1/apps/{app_id}/reviewSubmissions",
                               **{"filter[platform]": "IOS", "filter[state]": state}):
        items = api.list(f"/v1/reviewSubmissions/{submission['id']}/items", include="appStoreVersion")
        if any(item_version_id(item) == version_id for item in items):
            return submission, items
    return None, []


def cancel_waiting(api, app_id, version_id):
    submission, items = find_review_submission(api, app_id, version_id, "WAITING_FOR_REVIEW")
    if submission:
        if len(items) != 1:
            raise ReleaseError("Waiting review includes other items; cancellation requires manual review")
        api.save("reviewSubmissions", {"canceled": True}, resource_id=submission["id"])
        return
    legacy = api.call("GET", f"/v1/appStoreVersions/{version_id}/appStoreVersionSubmission").get("data")
    if not legacy:
        raise ReleaseError("Could not identify the waiting App Store version submission")
    api.call("DELETE", "/v1/appStoreVersionSubmissions/" + legacy["id"])


def submit(args):
    verify(args)
    auth = None if args.dry_run else credentials()
    if not auth:
        return {"verified": True, "submitted": False,
                "reason": "dry_run" if args.dry_run else "missing_asc_credentials"}
    if Path(args.artifact).suffix != ".ipa":
        raise ReleaseError("App Store upload requires an IPA")
    api = ASC(auth)
    existing_builds = find_builds(api, args)
    if existing_builds:
        existing_state = existing_builds[0]["attributes"].get("processingState")
        if existing_state in {"INVALID", "FAILED"}:
            raise ReleaseError(f"Uploaded build processing failed: {existing_state}")
    else:
        with tempfile.TemporaryDirectory() as directory:
            key_id, issuer, key = auth
            write_secret(Path(directory) / f"AuthKey_{key_id}.p8", key)
            run(["xcrun", "altool", "--upload-package", args.artifact, "--type", "ios", "--apple-id",
                 args.app_id, "--bundle-id", args.bundle_id, "--bundle-short-version-string",
                 args.marketing_version, "--bundle-version", str(args.build_number),
                 "--apiKey", key_id, "--apiIssuer", issuer],
                env={**clean_env(), "API_PRIVATE_KEYS_DIR": directory})
    build = wait_build(api, args)
    if build["attributes"].get("usesNonExemptEncryption") is not False:
        api.save("builds", {"usesNonExemptEncryption": False}, resource_id=build["id"])
    current = versions(api, args.app_id)
    if any(item["attributes"]["appStoreState"] in PROTECTED_STATES for item in current):
        print("Apple review is in progress. The new build remains available in TestFlight.", file=sys.stderr)
        return {"verified": True, "submitted": False, "reason": "apple_review_in_progress"}
    if not args.submit_to_production:
        return {"verified": True, "submitted": False, "reason": "testflight_only"}
    version = next((item for item in current
                    if item["attributes"]["versionString"] == args.marketing_version), None)
    if version and version["attributes"]["appStoreState"] == "WAITING_FOR_REVIEW":
        cancel_waiting(api, args.app_id, version["id"])
        deadline = time.monotonic() + args.timeout
        while version["attributes"]["appStoreState"] == "WAITING_FOR_REVIEW":
            if time.monotonic() >= deadline:
                raise ReleaseError("Timed out waiting for Apple review cancellation")
            version = api.call("GET", "/v1/appStoreVersions/" + version["id"])["data"]
            if version["attributes"]["appStoreState"] == "WAITING_FOR_REVIEW":
                time.sleep(min(5, max(0, deadline - time.monotonic())))
    reusable_submission_id = None
    if version and version["attributes"]["appStoreState"] == "READY_FOR_REVIEW":
        submission, items = find_review_submission(api, args.app_id, version["id"], "READY_FOR_REVIEW")
        if not submission:
            raise ReleaseError("Could not identify the draft App Store review submission")
        if len(items) != 1:
            raise ReleaseError("Draft review submission includes other items; manual review required")
        api.call("DELETE", "/v1/reviewSubmissionItems/" + items[0]["id"])
        reusable_submission_id = submission["id"]
        deadline = time.monotonic() + args.timeout
        while version["attributes"]["appStoreState"] == "READY_FOR_REVIEW":
            if time.monotonic() >= deadline:
                raise ReleaseError("Timed out waiting for draft Apple review item removal")
            version = api.call("GET", "/v1/appStoreVersions/" + version["id"])["data"]
            if version["attributes"]["appStoreState"] == "READY_FOR_REVIEW":
                time.sleep(min(5, max(0, deadline - time.monotonic())))
    if version:
        if version["attributes"]["appStoreState"] not in {"PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED",
                                                         "REJECTED", "METADATA_REJECTED"}:
            raise ReleaseError("App Store version is not editable")
        version_id = version["id"]
        api.save("appStoreVersions", {"releaseType": "AFTER_APPROVAL"}, resource_id=version_id)
    else:
        version_id = api.save("appStoreVersions", {
            "platform": "IOS", "versionString": args.marketing_version, "releaseType": "AFTER_APPROVAL",
        }, {"app": relation("apps", args.app_id)})["data"]["id"]
    path = f"/v1/appStoreVersions/{version_id}"
    notes = Path(args.notes).read_text().strip()[:4000] if args.notes else ""
    for localization in api.list(path + "/appStoreVersionLocalizations"):
        if notes and any(item["id"] != version_id and item["attributes"]["appStoreState"] in BUMP_STATES
                         for item in current):
            api.save("appStoreVersionLocalizations", {"whatsNew": notes}, resource_id=localization["id"])
        sync_screenshots(api, localization["id"], args.screenshots, args.timeout)
    api.call("PATCH", path + "/relationships/build", relation("builds", build["id"]))
    if reusable_submission_id:
        submission = reusable_submission_id
    else:
        existing_draft = next(
            (item["id"] for item in api.list(f"/v1/apps/{args.app_id}/reviewSubmissions",
                                             **{"filter[platform]": "IOS", "filter[state]": "READY_FOR_REVIEW"})
             if not api.list(f"/v1/reviewSubmissions/{item['id']}/items")),
            None,
        )
        submission = existing_draft or api.save(
            "reviewSubmissions", {"platform": "IOS"}, {"app": relation("apps", args.app_id)})["data"]["id"]
    api.save("reviewSubmissionItems", {}, {"reviewSubmission": relation("reviewSubmissions", submission),
                                          "appStoreVersion": relation("appStoreVersions", version_id)})
    api.save("reviewSubmissions", {"submitted": True}, resource_id=submission)
    return {"verified": True, "submitted": True}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    planning = commands.add_parser("plan")
    planning.add_argument("--app-id", required=True)
    planning.add_argument("--local-version", required=True)
    planning.add_argument("--local-build", required=True, type=int)
    planning.add_argument("--android-package")
    planning.add_argument("--play-json", default=os.getenv("PLAY_SERVICE_ACCOUNT_JSON"))
    planning.add_argument("--dry-run", action="store_true")
    signing = commands.add_parser("archive")
    for flag in ("bundle-id", "archive", "output"):
        signing.add_argument("--" + flag, required=True)
    signing.add_argument("--profile-name")
    signing.add_argument("build_command", nargs=argparse.REMAINDER)
    publish = commands.add_parser("submit")
    for command in (commands.add_parser("verify"), publish):
        command.add_argument("artifact")
        command.add_argument("--bundle-id", required=True)
        command.add_argument("--marketing-version", required=True)
        command.add_argument("--build-number", required=True, type=int)
        command.add_argument("--require-info-plist", action="append", default=[])
        for flag in ("skip-codesign", "require-production-apns", "forbid-integration-test"):
            command.add_argument("--" + flag, action="store_true")
    publish.add_argument("--app-id", required=True)
    publish.add_argument("--timeout", type=int, default=1800)
    publish.add_argument("--dry-run", action="store_true")
    publish.add_argument("--submit-to-production", action=argparse.BooleanOptionalAction, default=True)
    publish.add_argument("--notes")
    publish.add_argument("--screenshots")
    args = parser.parse_args()
    if args.command == "plan":
        from play_release import max_version_code, service_account
        auth = credentials()
        android = max_version_code(service_account(args.play_json), args.android_package) if args.android_package else 0
        print(json.dumps(plan(ASC(auth) if auth else None, args.app_id, args.local_version,
                              args.local_build, android)))
    elif args.command == "archive":
        auth = credentials()
        if not auth:
            raise ReleaseError("ASC credentials are required to fetch a signed iOS provisioning profile")
        with tempfile.TemporaryDirectory() as directory, temporary_keychain(
                os.environ["IOS_DIST_P12_BASE64"], os.environ["IOS_DIST_P12_PASSWORD"]) as (_, cert_sha1):
            options = Path(directory) / "exportOptions.plist"
            with provisioning_profile(ASC(auth), args.bundle_id, args.profile_name,
                                      os.environ["APPLE_TEAM_ID"], options, cert_sha1) as (uuid, resolved_name):
                command = args.build_command
                if command[:1] == ["--"]:
                    command = command[1:]
                if command:
                    env = {**clean_env(), "RELEASE_PROFILE_UUID": uuid,
                           "RELEASE_PROFILE_NAME": resolved_name, "RELEASE_CERT_SHA1": cert_sha1}
                    result = subprocess.run(command, env=env, check=False)
                    if result.returncode:
                        raise ReleaseError(f"{command[0]} failed (exit {result.returncode})")
                export_archive(args.archive, options, args.output)
    elif args.command == "submit":
        print(json.dumps(submit(args)))
    else:
        verify(args)
        print(json.dumps({"verified": True}))


if __name__ == "__main__":
    cli(main)

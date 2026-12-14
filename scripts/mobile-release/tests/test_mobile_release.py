import base64
import hashlib
import http.server
import io
import json
import os
import platform
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import asc_release as asc
import ci_release as ci
import frame_screenshots as frames
import generate_release_notes as release_notes
import play_release as play
from release_common import ReleaseError, clean_env, run


@contextmanager
def mock_http(handler):
    errors = []

    class Server(http.server.BaseHTTPRequestHandler):
        def dispatch(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                status, body = handler(self.command, self.path, self.headers, data)
            except Exception as error:
                errors.append(error)
                status, body = 500, {}
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = dispatch

        def log_message(self, *args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
        if errors:
            raise errors[0]


def decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def elf(align):
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    return header + struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, align)


def _pb_varint_bytes(value):
    out = bytearray()
    n = value & 0xFFFFFFFFFFFFFFFF
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_field(num, wire_type, val):
    tag = _pb_varint_bytes((num << 3) | wire_type)
    if wire_type == 0:
        return tag + _pb_varint_bytes(val)
    if wire_type == 2:
        raw = val.encode("utf-8") if isinstance(val, str) else val
        return tag + _pb_varint_bytes(len(raw)) + raw
    raise ValueError(wire_type)


def encode_aab_manifest(package="com.example", version_name="1.0.0", version_code=42):
    ns = "http://schemas.android.com/apk/res/android"
    attrs = [
        _pb_field(2, 2, "package") + _pb_field(3, 2, package),
        (_pb_field(1, 2, ns) + _pb_field(2, 2, "versionCode") + _pb_field(3, 2, str(version_code))
         + _pb_field(5, 0, 0x0101021B)
         + _pb_field(6, 2, _pb_field(7, 2, _pb_field(6, 0, version_code)))),
        (_pb_field(1, 2, ns) + _pb_field(2, 2, "versionName") + _pb_field(3, 2, version_name)
         + _pb_field(5, 0, 0x0101021C)),
    ]
    elem = _pb_field(3, 2, "manifest") + b"".join(_pb_field(4, 2, attr) for attr in attrs)
    return _pb_field(1, 2, elem)


def artifact(path, files=None, *, package="com.example", version_name="1.0.0", version_code=42):
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("base/manifest/AndroidManifest.xml", encode_aab_manifest(package, version_name, version_code))
        for name, data in (files or {}).items():
            bundle.writestr(name, data)
    return path


def apple_version(state, version="2.4"):
    return {"id": "version", "attributes": {"versionString": version, "appStoreState": state}}


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)


class SigningTests(Base):
    def test_es256(self):
        key = self.root / "ec.pem"
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)])
        token = asc.asc_jwt("key", "issuer", key.read_bytes(), now=10)
        header, claims, signature = token.split(".")
        self.assertEqual(json.loads(decode(header))["alg"], "ES256")
        self.assertEqual(json.loads(decode(claims))["exp"], 910)
        raw = decode(signature)
        self.assertEqual(len(raw), 64)

        def integer(value):
            value = value.lstrip(b"\0")
            if value[0] & 0x80:
                value = b"\0" + value
            return b"\x02" + bytes([len(value)]) + value

        parts = integer(raw[:32]) + integer(raw[32:])
        der = b"\x30" + bytes([len(parts)]) + parts
        self.assertEqual(asc.der_to_raw(der), raw)
        self.verify_openssl(key, f"{header}.{claims}", der)
        for broken in [der[:-1], der + b"\0", bytes.fromhex("3006020180020101"),
                       bytes.fromhex("300702020001020101")]:
            with self.assertRaises(ReleaseError):
                asc.der_to_raw(broken)

    def verify_openssl(self, key, unsigned, signature):
        pub = self.root / "public.pem"
        sig = self.root / "signature"
        sig.write_bytes(signature)
        pub.write_bytes(run(["openssl", "pkey", "-in", str(key), "-pubout"]))
        run(["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig)],
            input=unsigned.encode())

    def test_rs256(self):
        key = self.root / "rsa.pem"
        run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", str(key)])
        token = play.play_jwt({"client_email": "test@example.com", "private_key": key.read_text()}, now=10)
        header, claims, signature = token.split(".")
        self.assertEqual(json.loads(decode(header))["alg"], "RS256")
        self.assertEqual(json.loads(decode(claims))["aud"], play.TOKEN_URL)
        self.verify_openssl(key, f"{header}.{claims}", decode(signature))


class AppleTests(Base):
    def arguments(self, path):
        return SimpleNamespace(artifact=str(path), bundle_id="com.example.test", marketing_version="2.4",
                               build_number=19, app_id="app", timeout=2, skip_codesign=True,
                               require_production_apns=False, forbid_integration_test=True, dry_run=False,
                               submit_to_production=True, notes=None, screenshots=None)

    def test_plan(self):
        for state, expected in [("READY_FOR_SALE", "2.4.1"), ("PREPARE_FOR_SUBMISSION", "2.4"),
                                ("IN_REVIEW", "2.4"), (None, "1.0.0")]:
            with self.subTest(state=state):
                api = SimpleNamespace(list=lambda path, **kw: (
                    [{"attributes": {"version": "12"}}] if path.endswith("builds") and state
                    else [apple_version(state)] if path.endswith("appStoreVersions") and state else []))
                result = asc.plan(api, "app", "1.0.0", 16, 18)
                self.assertEqual(result, {
                    "marketing_version": expected,
                    "build_number": 19,
                    "asc_latest_state": state,
                    "bumped": state == "READY_FOR_SALE",
                    "last_published_version": "2.4" if state == "READY_FOR_SALE" else None,
                    "last_published_at": None,
                })
        self.assertEqual(asc.plan(None, "app", "1.0", 20)["build_number"], 21)

    def test_plan_published_baseline_picks_later_timestamp(self):
        v1 = {
            "id": "v1",
            "attributes": {
                "versionString": "1.1.37",
                "appStoreState": "READY_FOR_SALE",
                "createdDate": "2026-12-12T21:46:14Z",
            },
        }
        v2 = {
            "id": "v2",
            "attributes": {
                "versionString": "1.1.38",
                "appStoreState": "WAITING_FOR_REVIEW",
                "createdDate": "2026-12-14T14:05:06Z",
            },
        }
        api = SimpleNamespace(
            list=lambda path, **kw: [{"attributes": {"version": "170"}}] if path.endswith("builds") else [v2, v1],
            call=lambda method, path: {"data": {"attributes": {"uploadedDate": "2026-12-13T08:47:41Z"}}},
        )
        result = asc.plan(api, "app", "1.1.38", 170, 160)
        self.assertEqual(result["last_published_version"], "1.1.37")
        self.assertEqual(result["last_published_at"], "2026-12-13T08:47:41Z")

        initial_api = SimpleNamespace(
            list=lambda path, **kw: [{"attributes": {"version": "7"}}] if path.endswith("builds") else [
                {"id": "v0", "attributes": {"versionString": "1.0.0", "appStoreState": "PREPARE_FOR_SUBMISSION",
                                            "createdDate": "2026-12-10T00:00:00Z"}}
            ],
            call=lambda method, path: self.fail("Should not fetch build for unsubmitted version"),
        )
        initial = asc.plan(initial_api, "app", "1.0.0", 1, 0)
        self.assertIsNone(initial["last_published_version"])
        self.assertIsNone(initial["last_published_at"])

    def test_verify_bundle_and_ipa(self):
        app = self.root / "Test.app"
        app.mkdir()
        args = self.arguments(app)
        info = {"CFBundleIdentifier": args.bundle_id, "CFBundleVersion": "19",
                "CFBundleShortVersionString": "2.4", "ArcbayAPNSEnvironment": "production"}
        (app / "Info.plist").write_bytes(plistlib.dumps(info))
        (app / "binary").write_bytes(b"https://api-staging.example.test https://app.pages.dev http://localhost:3000")
        asc.verify(args)
        for bad_name, content in (
            ("binary", b"placeholder.invalid"),
            ("binary", b"integration_test"),
            ("binary", b"flutter_driver"),
            ("binary", "flutter_driver".encode("utf-16-le")),
            ("Info.plist", plistlib.dumps({**info, "Endpoint": "https://api-staging.example.test"})),
            ("Info.plist", plistlib.dumps({**info, "Origin": "http://localhost:3000"})),
            ("Info.plist", plistlib.dumps({**info, "Origin": "https://app.pages.dev"}, fmt=plistlib.FMT_BINARY)),
        ):
            with self.subTest(bad_name=bad_name, content=content[:32]):
                target = app / bad_name
                prior = target.read_bytes()
                try:
                    target.write_bytes(content)
                    with self.assertRaisesRegex(ReleaseError, "Forbidden marker"):
                        asc.verify(args)
                finally:
                    target.write_bytes(prior)
        args.bundle_id = "com.other.test"
        with self.assertRaisesRegex(ReleaseError, "CFBundleIdentifier"):
            asc.verify(args)
        args.bundle_id = info["CFBundleIdentifier"]
        args.require_production_apns = True
        with self.assertRaisesRegex(ReleaseError, "production APNs"):
            asc.verify(args)
        (app / "embedded.mobileprovision").touch()
        with patch.object(asc, "cms", return_value={"Entitlements": {"aps-environment": "production"}}):
            asc.verify(args)
            args.require_info_plist = ["ArcbayAPNSEnvironment=production"]
            asc.verify(args)
            (app / "Info.plist").write_bytes(plistlib.dumps({**info, "ArcbayAPNSEnvironment": "sandbox"}))
            with self.assertRaisesRegex(ReleaseError, "ArcbayAPNSEnvironment"):
                asc.verify(args)
            args.require_info_plist = []
            (app / "Info.plist").write_bytes(plistlib.dumps(
                {k: v for k, v in info.items() if k != "ArcbayAPNSEnvironment"}))
            args.bundle_id = "app.arcbay.staff"
            (app / "Info.plist").write_bytes(plistlib.dumps(
                {"CFBundleIdentifier": "app.arcbay.staff", "CFBundleVersion": "19",
                 "CFBundleShortVersionString": "2.4"}))
            with self.assertRaisesRegex(ReleaseError, "ArcbayAPNSEnvironment"):
                asc.verify(args)
            args.bundle_id = info["CFBundleIdentifier"]
            (app / "Info.plist").write_bytes(plistlib.dumps(info))
        ipa = self.root / "release.ipa"
        with zipfile.ZipFile(ipa, "w") as package:
            package.write(app / "Info.plist", "Payload/Test.app/Info.plist")
        args.artifact = str(ipa)
        args.require_production_apns = False
        asc.verify(args)

    def test_keychain_cleanup_on_failure(self):
        cert_sha = "0123456789ABCDEF0123456789ABCDEF01234567"
        with patch.object(asc, "request", return_value=b"wwdr"), patch.object(
                asc, "run", side_effect=[b'"/existing/keychain"\n'] + [b""] * 7 + [
                    f'  1) {cert_sha} "Apple Distribution: ArcSmiths LLC"\n'.encode(), b"", b""]) as command:
            with self.assertRaisesRegex(RuntimeError, "archive failed"):
                with asc.temporary_keychain(base64.b64encode(b"certificate"), "placeholder") as (keychain, sha1):
                    self.assertEqual(sha1, cert_sha)
                    raise RuntimeError("archive failed")
        self.assertEqual(command.call_args_list[-2].args[0],
                         ["security", "list-keychains", "-d", "user", "-s", "/existing/keychain"])
        self.assertEqual(command.call_args_list[-1].args[0], ["security", "delete-keychain", keychain])
        self.assertFalse(Path(keychain).parent.exists())

    def test_profile_selection_and_cleanup(self):
        app_id = "com.example.test"
        uuid = "7d07a84a-4a96-4a7e-80f7-10f72d02808b"
        cert_sha = "072E17C30D5461F33DE82E19D2F7AC018620BD24"
        profile = {"name": "Tap Test", "profileContent": base64.b64encode(b"profile").decode()}
        response = {"included": [{"id": "bundle", "type": "bundleIds",
                                  "attributes": {"identifier": app_id}}],
                    "data": [{"attributes": profile,
                              "relationships": {"bundleId": asc.relation("bundleIds", "bundle")}}]}
        api = SimpleNamespace(pages=lambda path, **queries: [response])
        options = self.root / "exportOptions.plist"
        with patch.object(asc.Path, "home", return_value=self.root), patch.object(
                asc, "cms", return_value={"UUID": uuid, "Name": "Tap Test", "TeamIdentifier": ["team"]}):
            with self.assertRaises(ReleaseError):
                with asc.provisioning_profile(api, "com.example.tests", None, "team", options, cert_sha):
                    self.fail("Matched a different bundle ID")
            with asc.provisioning_profile(api, app_id, "Tap Test", "team", options, cert_sha) as (res_uuid, res_name):
                self.assertEqual((res_uuid, res_name), (uuid, "Tap Test"))
                self.assertEqual(len(list(self.root.rglob("*.mobileprovision"))), 2)
                parsed = plistlib.loads(options.read_bytes())
                self.assertEqual(parsed["provisioningProfiles"], {app_id: "Tap Test"})
                self.assertEqual(parsed["signingCertificate"], cert_sha)
                self.assertIs(parsed["uploadSymbols"], False)
        self.assertEqual(list(self.root.rglob("*.mobileprovision")), [])

    def test_plan_ignores_non_numeric_builds(self):
        api = SimpleNamespace(list=lambda path, **kw: (
            [{"attributes": {"version": "1.0-rc"}}, {"attributes": {"version": "14"}}]
            if path.endswith("builds") else [apple_version("READY_FOR_SALE", "2.4")]))
        result = asc.plan(api, "app", "1.0.0", 9, 12)
        self.assertEqual(result["build_number"], 15)
        self.assertEqual(result["marketing_version"], "2.4.1")

    def test_dry_run_only_verifies(self):
        args = self.arguments(self.root / "release.ipa")
        args.dry_run = True
        with patch.object(asc, "verify") as verify, patch.object(
                asc, "credentials", side_effect=AssertionError("credential lookup")):
            self.assertEqual(asc.submit(args)["reason"], "dry_run")
        verify.assert_called_once_with(args)

    def test_submit_paths(self):
        for state in ("PREPARE_FOR_SUBMISSION", "WAITING_FOR_REVIEW", "IN_REVIEW"):
            with self.subTest(state=state):
                self.exercise_submission(state)

    def exercise_submission(self, state):
        args = self.arguments(self.root / "release.ipa")
        image = self.root / "frame.png"
        image.write_bytes(b"image bytes")
        manifest = self.root / "framed.json"
        manifest.write_text(json.dumps({"screenshots": [{"target": "6.9", "path": image.name}]}))
        args.screenshots = manifest
        seen = []
        uploaded = [False]

        def route(method, raw_path, headers, data):
            path = raw_path.split("?")[0]
            body = json.loads(data) if data and path != "/part" else None
            seen.append((method, path, body))
            if method == "PUT":
                self.assertEqual(data, image.read_bytes())
                return 200, b""
            if method == "GET":
                resources = {
                    "/v1/builds": [{"id": "build", "attributes": {"processingState": "VALID"}}] if uploaded[0] else [],
                    "/v1/apps/app/appStoreVersions": [apple_version(state)],
                    "/v1/apps/app/reviewSubmissions": [{"id": "stale"}],
                    "/v1/reviewSubmissions/stale/items": [{
                        "relationships": {"appStoreVersion": asc.relation("appStoreVersions", "version")},
                    }],
                    "/v1/appStoreVersions/version": apple_version("DEVELOPER_REJECTED"),
                    "/v1/appStoreVersions/version/appStoreVersionLocalizations": [{"id": "en"}],
                    "/v1/appStoreVersionLocalizations/en/appScreenshotSets": [],
                    "/v1/appScreenshotSets/set/appScreenshots": [],
                    "/v1/appScreenshots/shot": {"attributes": {"assetDeliveryState": {"state": "COMPLETE"}}},
                }
                return 200, {"data": resources[path]}
            if method == "POST":
                resources = {
                    "/v1/appScreenshotSets": {"id": "set"},
                    "/v1/appScreenshots": {"id": "shot", "attributes": {"uploadOperations": [{
                        "offset": 0, "length": image.stat().st_size, "method": "PUT",
                        "url": origin + "/part", "requestHeaders": [],
                    }]}},
                    "/v1/reviewSubmissions": {"id": "review"},
                    "/v1/reviewSubmissionItems": {"id": "item"},
                }
                return 201, {"data": resources[path]}
            return 200, {}

        from release_common import json_request

        def local_asc(method, url, payload=None):
            return json_request(method, origin + url, payload=payload)

        with mock_http(route) as origin, patch.object(asc.ASC, "call", side_effect=local_asc), patch.object(
                asc, "credentials", return_value=("key", "issuer", b"secret fixture")), patch.object(
                asc, "verify"), patch.object(
                asc, "run", side_effect=lambda *a, **kw: uploaded.__setitem__(0, True) or b"") as command:
            result = asc.submit(args)
            key_dir = Path(command.call_args.kwargs["env"]["API_PRIVATE_KEYS_DIR"])
            self.assertNotIn("ENV_FILE_SECRETS", command.call_args.kwargs["env"])
        self.assertFalse(key_dir.exists())
        self.assertEqual(result["submitted"], state != "IN_REVIEW")
        paths = [(method, path) for method, path, _ in seen]
        if state == "IN_REVIEW":
            self.assertNotIn(("POST", "/v1/reviewSubmissions"), paths)
        else:
            self.assertIn(("PATCH", "/v1/appStoreVersions/version/relationships/build"), paths)
            self.assertIn(("PATCH", "/v1/reviewSubmissions/review",
                           {"data": {"type": "reviewSubmissions", "id": "review",
                                     "attributes": {"submitted": True}}}), seen)
            checksum = hashlib.md5(image.read_bytes(), usedforsecurity=False).hexdigest()
            self.assertIn(("PATCH", "/v1/appScreenshots/shot",
                           {"data": {"type": "appScreenshots", "id": "shot",
                                     "attributes": {"uploaded": True, "sourceFileChecksum": checksum}}}), seen)
        if state == "WAITING_FOR_REVIEW":
            self.assertIn(("PATCH", "/v1/reviewSubmissions/stale",
                           {"data": {"type": "reviewSubmissions", "id": "stale",
                                     "attributes": {"canceled": True}}}), seen)


class PlayTests(Base):
    def test_elf_and_markers(self):
        path = self.root / "release.aab"
        for value in (16384, 65536, 4096):
            artifact(path, {"base/lib/arm64-v8a/example.so": elf(value)})
            if value == 4096:
                with self.assertRaisesRegex(ReleaseError, "16 KB"):
                    play.verify(path)
            else:
                play.verify(path)
        artifact(path, {"base/dex/classes.dex": b"integration_test"})
        with self.assertRaisesRegex(ReleaseError, "integration_test"):
            play.verify(path, forbid_integration_test=True)

    def test_missing_credentials_cli(self):
        bundle = artifact(self.root / "release.aab")
        with patch.dict(os.environ, {"PLAY_SERVICE_ACCOUNT_JSON": ""}), patch.object(
                sys, "argv", ["play_release.py", "submit", str(bundle), "--package", "com.example"]), redirect_stdout(
                    io.StringIO()) as stdout:
            play.main()
        self.assertEqual(json.loads(stdout.getvalue()), {
            "verified": True, "submitted": False, "reason": "missing_play_service_account_json",
        })

    def test_remote_version_code_across_tracks(self):
        requests = []

        def route(method, path, headers, body):
            requests.append((method, path))
            suffix = path.rsplit("/", 1)[-1]
            responses = {
                "token": {"access_token": "token"},
                "edits": {"id": "planning"},
                "apks": {"apks": [{"versionCode": 34}]},
                "bundles": {"bundles": [{"versionCode": 21}]},
                "tracks": {"tracks": [{"releases": [{"versionCodes": ["42", "38"]}]}]},
                "planning": {},
            }
            return 200, responses[suffix]

        with mock_http(route) as origin, patch.object(play, "ORIGIN", origin), patch.object(
                play, "TOKEN_URL", origin + "/token"), patch.object(play, "play_jwt", return_value="jwt"):
            self.assertEqual(play.max_version_code({"client_email": "test"}, "com.example"), 42)
        self.assertEqual(requests[-1], ("DELETE", play.PUBLISHER + "/com.example/edits/planning"))
        self.assertEqual(play.max_version_code(None, "com.example"), 0)

    def test_play_screenshot_delta_skips_existing_bytes(self):
        image = self.root / "play.png"
        image.write_bytes(b"frame")
        manifest = self.root / "framed.json"
        manifest.write_text(json.dumps({"screenshots": [{"target": "play", "path": image.name}]}))
        digest = base64.b64encode(hashlib.sha256(image.read_bytes()).digest()).decode()
        requests = []

        def call(method, path):
            requests.append((method, path))
            return {"images": [{"sha256": digest}]}

        play.sync_images(SimpleNamespace(call=call), "/screenshots", manifest)
        self.assertEqual(requests, [("GET", "/screenshots")])

    def test_play_api_edit(self):
        seen = []
        bundle = artifact(self.root / "release.aab")
        mapping = self.root / "mapping.txt"
        mapping.touch()
        image = self.root / "play.png"
        image.write_bytes(b"image")
        manifest = self.root / "framed.json"
        manifest.write_text(json.dumps({"screenshots": [{"target": "play", "path": image.name}]}))
        notes = self.root / "notes.txt"
        notes.write_text("A" * 600)

        def route(method, path, headers, body):
            seen.append((method, path))
            if path == "/token":
                return 200, {"access_token": "token"}
            self.assertEqual(headers["Authorization"], "Bearer token")
            if path.endswith("/edits"):
                return 200, {"id": "edit"}
            if path.endswith("/bundles?uploadType=media"):
                return 200, {"versionCode": 42}
            if path.endswith("/tracks/production"):
                release = json.loads(body)["releases"][0]
                self.assertEqual(release["versionCodes"], ["42"])
                self.assertEqual(len(release["releaseNotes"][0]["text"]), 500)
            return 200, {}

        args = SimpleNamespace(aab=bundle, fingerprint=None, forbid_integration_test=False, dry_run=False,
                               service_account_json="{}", package="com.example", version_code=42,
                               mapping=mapping, screenshots=manifest, submit_to_production=True, notes=notes)
        args.service_account_json = '{"client_email":"test"}'
        with mock_http(route) as origin, patch.object(play, "ORIGIN", origin), patch.object(
                play, "TOKEN_URL", origin + "/token"), patch.object(play, "play_jwt", return_value="jwt"):
            self.assertEqual(play.submit(args)["version_code"], 42)
        self.assertEqual([method for method, _ in seen[:8]],
                         ["POST", "POST", "POST", "POST", "GET", "POST", "PUT", "POST"])
        self.assertTrue(seen[3][1].endswith("/deobfuscationFiles/proguard?uploadType=media"))
        self.assertTrue(seen[5][1].endswith("/listings/en-US/phoneScreenshots?uploadType=media"))
        self.assertTrue(seen[7][1].endswith(":commit?changesNotSentForReview=false"))


class MediaTests(Base):
    def test_notes(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            result = release_notes.notes(["chore: hidden", "feat: Feature " + chr(0x2014) + " details",
                                          "fix: Issue abcde123 at app/foo.dart"] +
                                         [f"feat: Test case {i} " + "word " * 60 for i in range(30)])
        self.assertLessEqual(len(result["apple"]), 4000)
        self.assertLessEqual(len(result["play"]), 500)
        self.assertIn("Feature - details", result["apple"])
        for value in ("hidden", chr(0x2014), "abcde123", "foo.dart"):
            self.assertNotIn(value, result["apple"])

    def test_notes_filters_internal_paths_and_preserves_slash_words(self):
        cleaned = release_notes.clean("Fix open/close hours and [skip-help-sync] beaded abc1234 in app/lib/foo.dart (#42)")
        self.assertIn("open/close", cleaned)
        self.assertIn("beaded", cleaned)
        self.assertNotIn("skip-help-sync", cleaned)
        self.assertNotIn("abc1234", cleaned)
        self.assertNotIn("foo.dart", cleaned)
        self.assertNotIn("#42", cleaned)

        commits = [
            {
                "subject": "fix(android): give R8 4G heap and cap/auto-shutdown Kotlin daemon",
                "body": "",
                "files": ["mobile/android/gradle.properties"],
            },
            {
                "subject": "chore(help): update help fixtures [skip-help-sync]",
                "body": "",
                "files": ["mobile/tool/run_help_fixtures.py", "mobile/README.md"],
            },
            {
                "subject": "feat(mobile): let staff change appointment duration without notifying clients (#110)",
                "body": "Keep duration edits inline\n\nCo-Authored-By: Example <a@example.com>",
                "files": ["mobile/lib/features/bookings/widgets/duration_sheet.dart", "mobile/test/duration_test.dart"],
            },
        ]
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            out = release_notes.generate_notes(commits, path_prefixes=("mobile",))
        self.assertIn("let staff change appointment duration", out["apple"])
        self.assertNotIn("R8", out["apple"])
        self.assertNotIn("Kotlin", out["apple"])
        self.assertNotIn("help fixtures", out["apple"])

        only_internal = release_notes.generate_notes(commits[:2], path_prefixes=("mobile",))
        self.assertEqual(only_internal["apple"], release_notes.MAINTENANCE_FALLBACK)
        self.assertEqual(only_internal["play"], release_notes.MAINTENANCE_FALLBACK)

    def test_notes_gemini_structured_json_and_model_fallback(self):
        seen_paths = []
        seen_thinking = {}

        def route(method, path, headers, body):
            seen_paths.append(path)
            payload_in = json.loads(body)
            seen_thinking[path] = payload_in.get("generationConfig", {}).get("thinkingConfig")
            self.assertEqual(headers.get("X-Goog-Api-Key"), "test-key")
            if "gemini-3-flash-preview" in path or "gemini-3.1-flash-lite" in path:
                return 404, {"error": {"code": 404}}
            payload = {
                "apple": "## What's New\n• **Edit** appointment duration cleanly.\n- Tune Gradle heap\n- Open single day off",
                "play": "- Edit appointment duration " + chr(0x2014) + " cleanly. - Open a specific day off.\n" + ("- Extra detail word. " * 25),
            }
            return 200, {"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]}

        commits = [{"subject": "feat: adjust appointment hours and duration", "body": "", "files": ["mobile/lib/features/hours/screen.dart"]}]
        with mock_http(route) as origin, patch.object(release_notes, "GEMINI_API_ORIGIN", origin), \
                patch.dict(os.environ, {"GEMINI_API_KEY": "test-key", "GEMINI_MODEL": ""}):
            out = release_notes.generate_notes(commits, path_prefixes=("mobile",), app_name="Example App", version="1.2.0")
        self.assertEqual(len(seen_paths), 3)
        self.assertEqual(
            seen_thinking["/v1beta/models/gemini-3-flash-preview:generateContent"],
            {"thinkingLevel": "MINIMAL"},
        )
        self.assertEqual(
            seen_thinking["/v1beta/models/gemini-3.1-flash-lite:generateContent"],
            {"thinkingLevel": "MINIMAL"},
        )
        self.assertEqual(
            seen_thinking["/v1beta/models/gemini-flash-latest:generateContent"],
            {"thinkingBudget": 0},
        )
        self.assertIn("- Edit appointment duration cleanly.", out["apple"])
        self.assertIn("- Open single day off", out["apple"])
        self.assertNotIn("What's New", out["apple"])
        self.assertNotIn("Gradle", out["apple"])
        self.assertNotIn("**", out["apple"])
        self.assertLessEqual(len(out["play"]), 500)
        self.assertIn("- Edit appointment duration - cleanly.\n- Open a specific day off.", out["play"])
        self.assertNotIn("...", out["play"])

    def test_notes_root_dot_path_and_build_prefixes(self):
        commits = [
            {
                "subject": "Build 88: overhaul world buildings and dungeons",
                "body": "",
                "files": ["assets/models/castle.glb"],
            },
            {
                "subject": "Release Build 67: fix top-left HUD alignment",
                "body": "",
                "files": ["scenes/hud.tscn"],
            },
            {
                "subject": "chore(ci): update workflow",
                "body": "",
                "files": [".github/workflows/mobile-release.yml"],
            },
        ]
        filtered = release_notes.filter_commits(commits, path_prefixes=(".",))
        self.assertEqual(
            [c["summary"] for c in filtered],
            ["overhaul world buildings and dungeons", "fix top-left HUD alignment"],
        )
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            out = release_notes.generate_notes(commits, path_prefixes=(".",))
        self.assertIn("- overhaul world buildings and dungeons", out["apple"])
        self.assertNotIn("Build 88:", out["apple"])
        self.assertNotIn("Release Build 67:", out["apple"])

    def test_detect_app_name(self):
        flutter_dir = self.root / "flutter_app"
        (flutter_dir / "ios/Runner").mkdir(parents=True)
        (flutter_dir / "ios/Runner/Info.plist").write_bytes(plistlib.dumps({"CFBundleDisplayName": "Example Staff"}))
        with patch.dict(os.environ, {"APP_NAME": "", "APP_SLUG": "example-staff"}):
            self.assertEqual(ci.detect_app_name("flutter", flutter_dir), "Example Staff")

        android_only = self.root / "android_only"
        (android_only / "android/app/src/main").mkdir(parents=True)
        (android_only / "android/app/src/main/AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:label="Example Android" /></manifest>'
        )
        with patch.dict(os.environ, {"APP_NAME": "", "APP_SLUG": "fallback"}):
            self.assertEqual(ci.detect_app_name("flutter", android_only), "Example Android")

        godot_dir = self.root / "godot_app"
        godot_dir.mkdir(parents=True)
        (godot_dir / "project.godot").write_text('config/name="Sample Quest"\n')
        with patch.dict(os.environ, {"APP_NAME": "", "APP_SLUG": "sample"}):
            self.assertEqual(ci.detect_app_name("godot", godot_dir), "Sample Quest")
            with patch.dict(os.environ, {"APP_NAME": "Override Name"}):
                self.assertEqual(ci.detect_app_name("godot", godot_dir), "Override Name")

    def test_dimensions_and_delta(self):
        from PIL import Image

        manifest = self.root / "shots.json"
        output = self.root / "output"
        self.assertFalse(frames.frame(manifest, output)["has_manifest"])
        Image.new("RGB", (96, 160), "red").save(self.root / "raw.png")
        entries = [{"target": target, "source": "raw.png", "headline": "Discover more"}
                   for target in frames.SIZES]
        manifest.write_text(json.dumps({"screenshots": entries}))
        result = frames.frame(manifest, output)
        for item in result["screenshots"]:
            with Image.open(output / item["path"]) as image:
                self.assertEqual(image.size, frames.SIZES[item["target"]])
            self.assertTrue(item["changed"])
        with patch.object(frames, "render", side_effect=AssertionError("unexpected rerender")):
            self.assertFalse(any(item["changed"] for item in frames.frame(manifest, output)["screenshots"]))
        entries[0]["headline"] = "Another caption"
        manifest.write_text(json.dumps({"screenshots": entries}))
        self.assertEqual([item["changed"] for item in frames.frame(manifest, output)["screenshots"]],
                         [True, False, False, False])

    def test_godot_preset_edit_is_scoped(self):
        path = self.root / "export_presets.cfg"
        path.write_text('[preset.0]\nname="iOS"\n\n[preset.0.options]\napplication/version="2"\n'
                        '\n[preset.1]\nname="Play"\n\n[preset.1.options]\nversion/code=3\n')
        ci.preset(path, "Play", {"version/code": 9, "gradle_build/use_gradle_build": True})
        self.assertEqual(ci.preset(path, "Play")["version/code"], "9")
        self.assertEqual(ci.preset(path, "iOS")["application/version"], '"2"')

    def test_godot_template_and_flutter_strip_helpers(self):
        repo = self.root / "repo"
        (repo / "app").mkdir(parents=True)
        (repo / "app/project.godot").write_text('config/name="Aeldrath"\nconfig/version="2.0.1"\n')
        (repo / "app/export_presets.ci.cfg").write_text(
            '[preset.0]\nname="iOS"\n[preset.0.options]\napplication/short_version="2.0.1"\napplication/version="28"\n'
            '[preset.1]\nname="Android Release (AAB)"\n[preset.1.options]\nversion/code=29\nversion/name="2.0.1"\n'
        )
        with patch.dict(os.environ, {"ANDROID_PRESET": "Android Release (AAB)", "IOS_PRESET": "iOS",
                                     "EXPORT_PRESETS_TEMPLATE": "export_presets.ci.cfg"}):
            self.assertEqual(ci.local_version("godot", repo / "app"), ("2.0.1", 29))
        pubspec = self.root / "pubspec.yaml"
        pubspec.write_text(
            "name: app\nversion: 1.0.0+1\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n"
            "  integration_test:\n    sdk: flutter\n"
        )
        stripped = ci.re.sub(r"(?m)^[ \t]{2}integration_test:[ \t]*(?:#.*)?\n(?:[ \t]{4}.*(?:\n|$))*", "",
                             pubspec.read_text())
        self.assertNotIn("integration_test", stripped)
        self.assertIn("flutter_test", stripped)
        lock = self.root / "pubspec.lock"
        lock.write_text('packages:\n  http:\n    version: "1.6.0"\n  integration_test:\n    version: "0.0.0"\n')
        self.assertEqual(ci.parse_lockfile_versions(lock), {"http": "1.6.0", "integration_test": "0.0.0"})

    def test_android_aab_blocks_staging_manifest_and_placeholder(self):
        with zipfile.ZipFile(self.root / "bad-manifest.aab", "w") as zf:
            zf.writestr("base/manifest/AndroidManifest.xml", b"https://api-staging.arcbay.app")
        with self.assertRaisesRegex(ReleaseError, "api-staging."):
            play.verify(self.root / "bad-manifest.aab")
        ok_aab = artifact(self.root / "ok.aab", {"base/assets/flutter_assets/app.bin": b"https://api-staging.arcbay.app"})
        play.verify(ok_aab)
        bad_asset = artifact(self.root / "bad-asset.aab", {"base/assets/flutter_assets/app.bin": b"https://placeholder.invalid"})
        with self.assertRaisesRegex(ReleaseError, "placeholder.invalid"):
            play.verify(bad_asset)

    def test_android_manifest_verification_rejects_mismatch_and_malformed(self):
        aab = artifact(self.root / "staff.aab", package="app.arcbay.consumer", version_name="1.0.0", version_code=3)
        play.verify(aab, package="app.arcbay.consumer", version_name="1.0.0", version_code=3)
        for kwargs, err in (
            ({"package": "app.arcbay.staff"}, "package"),
            ({"version_name": "1.1.37"}, "versionName"),
            ({"version_code": 165}, "versionCode"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ReleaseError, err):
                play.verify(aab, **kwargs)
        bad = self.root / "not-protobuf.aab"
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("base/manifest/AndroidManifest.xml", b"plain-text")
        with self.assertRaises(ReleaseError):
            play.verify(bad, package="app.arcbay.consumer")

    def test_screenshot_sync_keeps_existing_on_reservation_failure_and_deletes_after(self):
        new_img = self.root / "new.png"
        new_img.write_bytes(b"new screenshot")
        manifest = self.root / "framed.json"
        manifest.write_text(json.dumps({"screenshots": [{"target": "6.9", "path": new_img.name}]}))
        calls = []

        def route_fail(method, raw_path, headers, data):
            path = raw_path.split("?")[0]
            calls.append((method, path))
            if path.endswith("/appScreenshotSets"):
                return 200, {"data": [{"id": "set1", "attributes": {"screenshotDisplayType": "APP_IPHONE_67"}}]}
            if path == "/v1/appScreenshotSets/set1/appScreenshots":
                return 200, {"data": [{"id": "old1", "attributes": {
                    "sourceFileChecksum": "0000", "assetDeliveryState": {"state": "COMPLETE"}}}]}
            if method == "POST" and path == "/v1/appScreenshots":
                return 503, {}
            return 200, {}

        with mock_http(route_fail) as origin, patch.object(
                asc.ASC, "call", side_effect=lambda m, u, payload=None: asc.json_request(m, origin + u, payload=payload)):
            with self.assertRaises(asc.APIError):
                asc.sync_screenshots(asc.ASC(("k", "i", b"p")), "en", manifest, timeout=5)
        self.assertFalse(any(m == "DELETE" for m, _ in calls))

        calls.clear()

        def route_ok(method, raw_path, headers, data):
            path = raw_path.split("?")[0]
            calls.append((method, path))
            if method == "PUT":
                return 200, b""
            if path.endswith("/appScreenshotSets"):
                return 200, {"data": [{"id": "set1", "attributes": {"screenshotDisplayType": "APP_IPHONE_67"}}]}
            if path == "/v1/appScreenshotSets/set1/appScreenshots":
                return 200, {"data": [{"id": "old1", "attributes": {
                    "sourceFileChecksum": "0000", "assetDeliveryState": {"state": "COMPLETE"}}}]}
            if method == "POST" and path == "/v1/appScreenshots":
                return 201, {"data": {"id": "new1", "attributes": {"uploadOperations": [{
                    "offset": 0, "length": new_img.stat().st_size, "method": "PUT",
                    "url": origin + "/part", "requestHeaders": []}]}}}
            if path == "/v1/appScreenshots/new1" and method == "GET":
                return 200, {"data": {"id": "new1", "attributes": {"assetDeliveryState": {"state": "COMPLETE"}}}}
            return 200, {}

        with mock_http(route_ok) as origin, patch.object(
                asc.ASC, "call", side_effect=lambda m, u, payload=None: asc.json_request(m, origin + u, payload=payload)):
            asc.sync_screenshots(asc.ASC(("k", "i", b"p")), "en", manifest, timeout=5)
        post_idx = calls.index(("POST", "/v1/appScreenshots"))
        del_idx = calls.index(("DELETE", "/v1/appScreenshots/old1"))
        self.assertLess(post_idx, del_idx)

        # Oversized screenshot set (>10) must fail BEFORE any store mutation or fetch.
        calls.clear()
        oversized = []
        for idx in range(11):
            img = self.root / f"shot_{idx}.png"
            img.write_bytes(f"shot-{idx}".encode())
            oversized.append({"target": "6.9", "path": img.name})
        oversized_manifest = self.root / "oversized.json"
        oversized_manifest.write_text(json.dumps({"screenshots": oversized}))
        with self.assertRaisesRegex(ReleaseError, r"limit \(10\) exceeded"):
            asc.sync_screenshots(SimpleNamespace(list=lambda *a, **kw: calls.append(("LIST", a)),
                                                 call=lambda m, p, *a: calls.append((m, p))),
                                 "en", oversized_manifest, timeout=5)
        self.assertEqual(calls, [])

    def test_ready_for_review_resume_and_null_version_item(self):
        args = AppleTests.arguments(self, self.root / "release.ipa")
        seen = []
        version_state = ["READY_FOR_REVIEW"]

        def route(method, raw_path, headers, data):
            path = raw_path.split("?")[0]
            body = json.loads(data) if data else None
            seen.append((method, path, body))
            if method == "GET":
                if path == "/v1/builds":
                    return 200, {"data": [{"id": "b2", "attributes": {"processingState": "VALID"}}]}
                if path == "/v1/apps/app/appStoreVersions":
                    return 200, {"data": [apple_version(version_state[0])]}
                if path == "/v1/apps/app/reviewSubmissions":
                    return 200, {"data": [{"id": "draft1"}]}
                if path == "/v1/reviewSubmissions/draft1/items":
                    return 200, {"data": [{"id": "item1", "relationships": {
                        "appStoreVersion": asc.relation("appStoreVersions", "version")}}]}
                if path == "/v1/appStoreVersions/version":
                    return 200, {"data": apple_version(version_state[0])}
                if path == "/v1/appStoreVersions/version/appStoreVersionLocalizations":
                    return 200, {"data": []}
            if method == "DELETE" and path == "/v1/reviewSubmissionItems/item1":
                version_state[0] = "PREPARE_FOR_SUBMISSION"
                return 204, {}
            if method == "POST" and path == "/v1/reviewSubmissionItems":
                return 201, {"data": {"id": "item2"}}
            return 200, {}

        with mock_http(route) as origin, patch.object(
                asc.ASC, "call", side_effect=lambda m, u, payload=None: asc.json_request(m, origin + u, payload=payload)), patch.object(
                asc, "credentials", return_value=("key", "issuer", b"secret")), patch.object(
                asc, "verify"), patch.object(asc, "run", side_effect=AssertionError("altool should not re-upload")) as altool:
            res = asc.submit(args)
        altool.assert_not_called()
        self.assertTrue(res["submitted"])
        self.assertNotIn(("POST", "/v1/reviewSubmissions"), [(m, p) for m, p, _ in seen])
        self.assertIn(("DELETE", "/v1/reviewSubmissionItems/item1"), [(m, p) for m, p, _ in seen])
        self.assertIn(("PATCH", "/v1/reviewSubmissions/draft1",
                       {"data": {"type": "reviewSubmissions", "id": "draft1",
                                 "attributes": {"submitted": True}}}), seen)

        # Non-version item with {"appStoreVersion": {"data": null}} must never raise AttributeError.
        mock_api = SimpleNamespace(list=lambda path, **kw: (
            [{"id": "sub1"}] if "reviewSubmissions" in path and not path.endswith("items")
            else [{"id": "iap1", "relationships": {"appStoreVersion": {"data": None}}}]))
        sub, items = asc.find_review_submission(mock_api, "app", "version", "WAITING_FOR_REVIEW")
        self.assertIsNone(sub)
        self.assertEqual(items, [])

    def test_android_build_never_touches_home_keystore_and_cleans_secret_env(self):
        fake_home = self.root / "home"
        fake_home.mkdir()
        sentinel = fake_home / ".arcsmiths-dote-keystore.properties"
        sentinel.write_text("existing=preserve\n")
        repo = self.root / "repo"
        (repo / "app/android").mkdir(parents=True)
        (repo / "app/pubspec.yaml").write_text("name: app\nversion: 1.0.0+1\n")
        (repo / "app/android/gradle.properties").write_text("org.gradle.jvmargs=-Xmx4G\n")
        run(["git", "-C", str(repo), "init", "-q"])
        run(["git", "-C", str(repo), "config", "user.name", "Test"])
        run(["git", "-C", str(repo), "config", "user.email", "test@example.com"])
        run(["git", "-C", str(repo), "add", "."])
        run(["git", "-C", str(repo), "commit", "-q", "-m", "init"])
        captured_envs = []

        def fake_invoke(*args, cwd=None, env=None):
            captured_envs.append((list(args), Path(cwd) if cwd else None, dict(env or {})))
            if args[:3] == ("flutter", "build", "appbundle"):
                raise ReleaseError("simulated gradle failure")

        env_vars = {
            "GITHUB_ACTIONS": "true",
            "ANDROID_KEYSTORE_BASE64": base64.b64encode(b"keystore-bytes").decode(),
            "ANDROID_KEYSTORE_PROPERTIES": "storePassword=sp\nkeyPassword=kp\nkeyAlias=ka\n",
            "KEYSTORE_PROPERTIES_FILENAME": ".arcsmiths-dote-keystore.properties",
            "ENV_FILE_SECRETS": "SECRET=value",
            "GITHUB_TOKEN": "tok",
        }
        out_dir = self.root / "out"
        out_dir.mkdir()
        with ci.build_tree(repo / "app") as (root_copy, proj_copy, scratch):
            with patch.dict(os.environ, {**env_vars, "GRADLE_OPTS": "-Duser.home=/stale -Xmx1G"}), patch.object(
                    ci.Path, "home", return_value=fake_home), patch.object(
                    ci, "run", side_effect=lambda cmd, **kw: b"SHA256: " + b":".join([b"AA"] * 32)
                    if cmd[0] == "keytool" else subprocess.run(cmd, check=True, capture_output=True).stdout), patch.object(
                    ci, "invoke", side_effect=fake_invoke):
                with self.assertRaisesRegex(ReleaseError, "simulated gradle failure"):
                    ci.build_android("flutter", root_copy, proj_copy, scratch, out_dir, "1.0.0", 2)
                gradle_props = (proj_copy / "android/gradle.properties").read_text()
                self.assertIn("org.gradle.daemon=false", gradle_props)
                self.assertIn(f"-Duser.home={scratch / 'gradle-home'}", gradle_props)
                self.assertIn(f"systemProp.user.home={scratch / 'gradle-home'}", gradle_props)
                user_gradle_props = (scratch / "gradle-user-home/gradle.properties").read_text()
                self.assertIn(f"systemProp.user.home={scratch / 'gradle-home'}", user_gradle_props)
                expected_gradle_user_home = str(scratch / "gradle-user-home")
        # Re-patching an existing gradle.properties replaces any prior systemProp.user.home.
        existing = self.root / "existing.gradle.properties"
        existing.write_text("# comment\norg.gradle.jvmargs=-Xmx2G\nsystemProp.user.home=/old/home\n")
        ci.patch_gradle_properties(existing, self.root / "new-home")
        patched = existing.read_text().splitlines()
        self.assertNotIn("systemProp.user.home=/old/home", patched)
        self.assertIn(f"systemProp.user.home={self.root / 'new-home'}", patched)
        self.assertIn("org.gradle.daemon=false", patched)
        self.assertEqual(sentinel.read_text(), "existing=preserve\n")
        for _, _, sub_env in captured_envs:
            self.assertNotIn("ENV_FILE_SECRETS", sub_env)
            self.assertNotIn("GITHUB_TOKEN", sub_env)
            self.assertEqual(sub_env["GRADLE_USER_HOME"], expected_gradle_user_home)
            self.assertNotIn("/stale", sub_env["GRADLE_OPTS"])
            self.assertIn(f"-Duser.home=", sub_env["GRADLE_OPTS"])

    def test_verify_release_head_xcode_selection_and_clean_env(self):
        repo = self.root / "release-repo"
        repo.mkdir()
        (repo / "README").write_text("hi\n")
        run(["git", "-C", str(repo), "init", "-q"])
        run(["git", "-C", str(repo), "config", "user.name", "Test"])
        run(["git", "-C", str(repo), "config", "user.email", "test@example.com"])
        run(["git", "-C", str(repo), "add", "."])
        run(["git", "-C", str(repo), "commit", "-q", "-m", "init"])
        head_sha = run(["git", "-C", str(repo), "rev-parse", "HEAD"]).decode().strip()

        def route(method, path, headers, body):
            return 200, {"object": {"sha": remote_sha[0]}}

        remote_sha = ["0" * 40]
        base_env = {"GITHUB_ACTIONS": "true", "DEFAULT_BRANCH": "master", "GITHUB_REF": "refs/heads/master",
                    "GITHUB_SHA": head_sha, "GITHUB_REPOSITORY": "ArcSmiths/arcbay", "GITHUB_TOKEN": "tok"}
        with mock_http(route) as origin, patch.dict(os.environ, base_env, clear=False), patch.object(
                ci, "json_request", side_effect=lambda m, u, **kw: asc.json_request(m, origin + "/ref")):
            with self.assertRaisesRegex(ReleaseError, "stale commit"):
                ci.verify_release_head(repo)
            remote_sha[0] = head_sha
            self.assertEqual(ci.verify_release_head(repo), head_sha)
        with patch.dict(os.environ, {**base_env, "GITHUB_TOKEN": ""}), self.assertRaisesRegex(ReleaseError, "GITHUB_TOKEN"):
            ci.verify_release_head(repo)

        self.assertEqual(ci.parse_ios_build_settings("ARCBAY_APNS_ENVIRONMENT=production\nARCBAY_APNS_ENTITLEMENT=production"),
                         ["ARCBAY_APNS_ENVIRONMENT=production", "ARCBAY_APNS_ENTITLEMENT=production"])
        with self.assertRaisesRegex(ReleaseError, "managed by release signing"):
            ci.parse_ios_build_settings("CODE_SIGN_STYLE=Automatic")

        apps = self.root / "Applications"
        for name in ("Xcode_16.4.app", "Xcode_26.3.app"):
            (apps / name / "Contents/Developer").mkdir(parents=True)
        sdks = {None: (18, "18.5"),
                str(apps / "Xcode_16.4.app/Contents/Developer"): (18, "18.5"),
                str(apps / "Xcode_26.3.app/Contents/Developer"): (26, "26.2")}
        with patch.object(ci, "sdk_major_for_developer_dir", side_effect=lambda d=None: sdks[str(d) if d else None]):
            self.assertEqual(ci.select_ios_developer_dir(26, applications_dir=apps),
                             str(apps / "Xcode_26.3.app/Contents/Developer"))
            with self.assertRaisesRegex(ReleaseError, "below required minimum"):
                ci.select_ios_developer_dir(27, applications_dir=apps)

        cleaned = clean_env({"PATH": "/usr/bin", "DEVELOPER_DIR": "/Applications/Xcode.app/Contents/Developer",
                             "ENV_FILE_SECRETS": "x", "IOS_DIST_P12_PASSWORD": "y", "GITHUB_TOKEN": "z"})
        self.assertEqual(cleaned, {"PATH": "/usr/bin", "DEVELOPER_DIR": "/Applications/Xcode.app/Contents/Developer"})

        # ci.media() must scrub store/GitHub credentials from frame_screenshots.py while preserving GEMINI_API_KEY.
        proj = self.root / "media-proj"
        (proj / "store").mkdir(parents=True)
        (proj / "store/screenshots.json").write_text('{"screenshots": []}')
        recorded = []
        with patch.dict(os.environ, {
            "ASC_KEY_P8_BASE64": "secret-asc", "PLAY_SERVICE_ACCOUNT_JSON": "secret-play",
            "GITHUB_TOKEN": "ghs_secret", "GEMINI_API_KEY": "gem-key",
        }), patch.object(ci, "script", side_effect=lambda *a, **kw: recorded.append((a, kw))):
            ci.media(proj, self.root / "media-out/screenshots")
        self.assertEqual(len(recorded), 1)
        frame_env = recorded[0][1]["env"]
        self.assertEqual(frame_env.get("GEMINI_API_KEY"), "gem-key")
        for secret in ("ASC_KEY_P8_BASE64", "PLAY_SERVICE_ACCOUNT_JSON", "GITHUB_TOKEN"):
            self.assertNotIn(secret, frame_env)

    def test_isolated_gradle_user_home_symlinks_and_cleanup(self):
        cache_root = self.root / "shared-gradle"
        (cache_root / "caches").mkdir(parents=True)
        (cache_root / "wrapper").mkdir(parents=True)
        (cache_root / "caches/keep.txt").write_text("cached-jar\n")
        (cache_root / "wrapper/keep.txt").write_text("wrapper-dist\n")
        (cache_root / "gradle.properties").write_text("systemProp.user.home=/evil/override\n")

        scratch = self.root / "scratch"
        isolated_home = scratch / "gradle-home"
        gradle_user_home = ci.prepare_isolated_gradle_user_home(scratch, isolated_home, cache_root)
        self.assertEqual(stat.S_IMODE(gradle_user_home.stat().st_mode), 0o700)
        self.assertTrue((gradle_user_home / "caches").is_dir())
        self.assertFalse((gradle_user_home / "caches").is_symlink())
        self.assertTrue((gradle_user_home / "wrapper").is_symlink())
        self.assertEqual((gradle_user_home / "wrapper/keep.txt").read_text(), "wrapper-dist\n")
        props_file = gradle_user_home / "gradle.properties"
        self.assertEqual(stat.S_IMODE(props_file.stat().st_mode), 0o600)
        self.assertIn(f"systemProp.user.home={isolated_home}", props_file.read_text())

        shutil.rmtree(scratch)
        self.assertEqual((cache_root / "caches/keep.txt").read_text(), "cached-jar\n")
        self.assertEqual((cache_root / "wrapper/keep.txt").read_text(), "wrapper-dist\n")

    def test_dedicated_isolated_gradle_user_home(self):
        cache_root = self.root / "shared-gradle"
        dedicated = self.root / "dedicated-gradle"
        (dedicated / "wrapper").mkdir(parents=True)
        (dedicated / "caches").symlink_to(cache_root, target_is_directory=True)
        (dedicated / "wrapper/keep.txt").write_text("wrapper-dist\n")
        (dedicated / "gradle.properties").write_text("systemProp.user.home=/evil/override\n")
        (dedicated / "init.gradle").write_text("// stale\n")
        (dedicated / "init.gradle.kts").write_text("// stale kts\n")
        (dedicated / "init.d").mkdir()
        (dedicated / "init.d/bad.gradle").write_text("// bad\n")

        scratch = self.root / "scratch-ded"
        isolated_home = scratch / "gradle-home"
        gradle_user_home = ci.prepare_isolated_gradle_user_home(
            scratch, isolated_home, cache_root, dedicated_home=dedicated
        )
        self.assertEqual(gradle_user_home, dedicated.resolve())
        self.assertEqual(stat.S_IMODE(gradle_user_home.stat().st_mode), 0o700)
        self.assertTrue((gradle_user_home / "caches").is_dir())
        self.assertFalse((gradle_user_home / "caches").is_symlink())
        self.assertTrue((gradle_user_home / "wrapper").is_dir())
        self.assertFalse((gradle_user_home / "wrapper").is_symlink())
        self.assertEqual((gradle_user_home / "wrapper/keep.txt").read_text(), "wrapper-dist\n")
        for stale in ("init.gradle", "init.gradle.kts", "init.d"):
            self.assertFalse((gradle_user_home / stale).exists())
        props_file = gradle_user_home / "gradle.properties"
        self.assertEqual(stat.S_IMODE(props_file.stat().st_mode), 0o600)
        self.assertIn(f"systemProp.user.home={isolated_home}", props_file.read_text())

        with self.assertRaisesRegex(ReleaseError, "Dedicated Gradle home"):
            ci.prepare_isolated_gradle_user_home(
                scratch, isolated_home, cache_root, dedicated_home=Path.home() / ".gradle"
            )

    def test_reusable_workflow_defaults(self):
        workflows = Path(__file__).resolve().parents[3] / ".github/workflows"
        godot_wf = (workflows / "reusable-godot-release.yml").read_text()
        self.assertRegex(
            godot_wf,
            r"(?ms)^      strip-integration-test:\n        type: boolean\n        default: false$",
        )
        flutter_wf = (workflows / "reusable-flutter-release.yml").read_text()
        self.assertRegex(
            flutter_wf,
            r"(?ms)^      strip-integration-test:\n        type: boolean\n        default: true$",
        )
        self.assertIn("ARCSMITHS_ISOLATED_GRADLE_HOME: ~/.arcsmiths-gradle", flutter_wf)
        self.assertIn("~/.arcsmiths-gradle/caches", flutter_wf)
        self.assertIn("~/.arcsmiths-gradle/wrapper", flutter_wf)
        self.assertNotIn("~/.gradle/caches", flutter_wf)
        self.assertIn("android-actions/setup-android@be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd", godot_wf)
        self.assertIn("android-actions/setup-android@be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd", flutter_wf)
        self.assertIn("build-tools;36.0.0", flutter_wf)

    def test_patch_gradle_properties_clamps_constrained_memory(self):
        props = self.root / "constrained.gradle.properties"
        raw = (
            "org.gradle.jvmargs=-Xmx8G -XX:MaxMetaspaceSize=4G -XX:ReservedCodeCacheSize=512m -XX:+HeapDumpOnOutOfMemoryError\n"
            "org.gradle.parallel=true\n"
            "android.useAndroidX=true\n"
        )
        props.write_text(raw)
        ci.patch_gradle_properties(props, self.root / "iso", memory_limit_bytes=8 * 1024 ** 3)
        patched = props.read_text()
        self.assertIn("-Xmx4096m", patched)
        self.assertNotIn("-Xmx8G", patched)
        self.assertIn("-XX:MaxMetaspaceSize=640m", patched)
        self.assertNotIn("-XX:MaxMetaspaceSize=4G", patched)
        self.assertIn("-XX:ReservedCodeCacheSize=192m", patched)
        self.assertNotIn("-XX:ReservedCodeCacheSize=512m", patched)
        self.assertNotIn("HeapDumpOnOutOfMemoryError", patched)
        self.assertIn("-XX:+ExitOnOutOfMemoryError", patched)
        self.assertIn("-Dkotlin.daemon.jvm.options=-Xmx768m,-XX:MaxMetaspaceSize=256m,-XX:ReservedCodeCacheSize=128m", patched)
        self.assertIn("-Dkotlin.daemon.options=autoshutdownIdleSeconds=15", patched)
        self.assertIn("kotlin.daemon.jvmargs=-Xmx768m -XX:MaxMetaspaceSize=256m -XX:ReservedCodeCacheSize=128m", patched)
        self.assertIn("org.gradle.parallel=false", patched)
        self.assertNotIn("org.gradle.parallel=true", patched)
        self.assertIn("org.gradle.workers.max=2", patched)

        unconstrained = self.root / "unconstrained.gradle.properties"
        unconstrained.write_text(raw)
        ci.patch_gradle_properties(unconstrained, self.root / "iso", memory_limit_bytes=32 * 1024 ** 3)
        unpatched = unconstrained.read_text()
        self.assertIn("-Xmx8G", unpatched)
        self.assertIn("-XX:MaxMetaspaceSize=4G", unpatched)
        self.assertIn("org.gradle.parallel=true", unpatched)
        self.assertNotIn("org.gradle.workers.max=2", unpatched)

    def test_install_godot_checksum_and_cache_isolation(self):
        script_path = Path(__file__).resolve().parents[1] / "install_godot.sh"
        version = "4.7.2"
        host = platform.system()
        if host == "Darwin":
            binary = f"Godot_v{version}-stable_macos.universal"
        elif host == "Linux":
            binary = f"Godot_v{version}-stable_linux.x86_64"
        else:
            self.skipTest(f"Unsupported test OS {host}")

        engine_asset = f"{binary}.zip"
        template_asset = f"Godot_v{version}-stable_export_templates.tpz"
        upstream = self.root / "upstream"
        upstream.mkdir()

        with zipfile.ZipFile(upstream / engine_asset, "w") as zf:
            if host == "Darwin":
                zf.writestr("Godot.app/Contents/MacOS/Godot", "#!/bin/sh\necho ok\n")
            else:
                zf.writestr(binary, "#!/bin/sh\necho ok\n")

        android_src_buf = io.BytesIO()
        with zipfile.ZipFile(android_src_buf, "w") as azf:
            azf.writestr("config.gradle", "ext {\n    compileSdk : 35,\n    buildTools : '35.0.0'\n}\n")
        with zipfile.ZipFile(upstream / template_asset, "w") as zf:
            zf.writestr("templates/version.txt", "4.7.2.stable\n")
            zf.writestr("templates/android_source.zip", android_src_buf.getvalue())

        bad_engine = upstream / "bad_engine.zip"
        with zipfile.ZipFile(bad_engine, "w") as zf:
            zf.writestr("tampered", "bad")

        sums = []
        for asset_name in (engine_asset, template_asset):
            digest = hashlib.sha512((upstream / asset_name).read_bytes()).hexdigest()
            sums.append(f"{digest}  {asset_name}")
        (upstream / "SHA512-SUMS.txt").write_text("\n".join(sums) + "\n")

        fake_bin = self.root / "fake_bin"
        fake_bin.mkdir()
        curl_log = self.root / "curl.log"
        fake_curl = fake_bin / "curl"
        fake_curl.write_text(
            "#!/usr/bin/env python3\n"
            "import os, shutil, sys\n"
            "args = sys.argv[1:]\n"
            "url = [a for a in args if a.startswith('http')][-1]\n"
            "out = args[args.index('-o') + 1]\n"
            "name = url.rsplit('/', 1)[-1]\n"
            "with open(os.environ['CURL_LOG'], 'a') as fh:\n"
            "    fh.write(name + '\\n')\n"
            "shutil.copyfile(os.path.join(os.environ['UPSTREAM_DIR'], name), out)\n"
        )
        fake_curl.chmod(0o755)
        fake_sdkmanager = fake_bin / "sdkmanager"
        fake_sdkmanager.write_text("#!/bin/sh\nexit 0\n")
        fake_sdkmanager.chmod(0o755)

        cache_base = self.root / "godot-cache"
        cache_dir = cache_base / version
        cache_dir.mkdir(parents=True)
        # Seed corrupt engine + valid template + forged cached manifest matching corrupt engine.
        shutil.copyfile(bad_engine, cache_dir / engine_asset)
        shutil.copyfile(upstream / template_asset, cache_dir / template_asset)
        forged_digest = hashlib.sha512(bad_engine.read_bytes()).hexdigest()
        (cache_dir / "SHA512-SUMS.txt").write_text(f"{forged_digest}  {engine_asset}\n{sums[1]}\n")

        def run_install(run_dir, *, use_cache):
            run_dir.mkdir(parents=True, exist_ok=True)
            path_file = run_dir / "github_path.txt"
            path_file.write_text("")
            env = dict(os.environ)
            env.update({
                "PATH": f"{fake_bin}:{env.get('PATH', '')}",
                "GODOT_VERSION": version,
                "GODOT_CACHE_DIR": str(cache_base),
                "GODOT_USE_CACHE": "true" if use_cache else "false",
                "RELEASE_WORK": str(run_dir),
                "GITHUB_PATH": str(path_file),
                "ANDROID_SDK_ROOT": str(self.root / "android-sdk"),
                "JAVA_HOME": str(self.root / "jdk"),
                "CURL_LOG": str(curl_log),
                "UPSTREAM_DIR": str(upstream),
            })
            return subprocess.run(["bash", str(script_path)], capture_output=True, text=True, env=env)

        # Case A: corrupt cached engine (even with valid cached template & forged cached manifest)
        # must fail fresh verification and re-download upstream.
        res_a = run_install(self.root / "work-a", use_cache=True)
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        self.assertEqual(curl_log.read_text().splitlines(), ["SHA512-SUMS.txt", engine_asset, template_asset])
        self.assertTrue((self.root / "work-a/godot-bin/godot").exists())

        # Case B: GODOT_USE_CACHE=false ignores valid populated cache completely.
        curl_log.write_text("")
        res_b = run_install(self.root / "work-b", use_cache=False)
        self.assertEqual(res_b.returncode, 0, res_b.stderr)
        self.assertEqual(curl_log.read_text().splitlines(), ["SHA512-SUMS.txt", engine_asset, template_asset])

        # Case C: GODOT_USE_CACHE=true hits valid cache and downloads only fresh SHA512-SUMS.txt.
        curl_log.write_text("")
        res_c = run_install(self.root / "work-c", use_cache=True)
        self.assertEqual(res_c.returncode, 0, res_c.stderr)
        self.assertEqual(curl_log.read_text().splitlines(), ["SHA512-SUMS.txt"])
        self.assertTrue((self.root / "work-c/godot-bin/godot").exists())

        # Case D: corrupt upstream engine must fail install even if upstream template is valid.
        shutil.copyfile(bad_engine, upstream / engine_asset)
        res_d = run_install(self.root / "work-d", use_cache=False)
        self.assertNotEqual(res_d.returncode, 0)


if __name__ == "__main__":
    unittest.main()

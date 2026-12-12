import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import struct
import time
import zipfile
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote, urlencode

from release_common import (APIError, ReleaseError, cli, json_request, run, scan,
                            screenshot_paths, sign_jwt)

ORIGIN = "https://androidpublisher.googleapis.com"
PUBLISHER = "/androidpublisher/v3/applications"
TOKEN_URL = "https://oauth2.googleapis.com/token"


def service_account(value):
    if not value or not value.strip():
        return None
    return json.loads(value if value.lstrip().startswith("{") else Path(value).read_text())


def play_jwt(account, now=None):
    now = int(time.time()) if now is None else now
    return sign_jwt({"alg": "RS256", "typ": "JWT"}, {
        "iss": account["client_email"], "aud": TOKEN_URL,
        "scope": "https://www.googleapis.com/auth/androidpublisher",
        "iat": now, "exp": now + 3600,
    }, account["private_key"].encode())


@dataclass
class Edit:
    path: str
    committed: bool = False


class Play:
    def __init__(self, account, package):
        response = json_request("POST", TOKEN_URL,
                                headers={"Content-Type": "application/x-www-form-urlencoded"},
                                data=urlencode({
                                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                    "assertion": play_jwt(account),
                                }).encode())
        self.headers = {"Authorization": "Bearer " + response["access_token"]}
        self.path = PUBLISHER + "/" + quote(package, safe="")

    def call(self, method, path, payload=None, *, upload=None, mime="application/octet-stream"):
        if upload:
            with Path(upload).open("rb") as stream:
                return json_request(method, ORIGIN + "/upload" + path + "?uploadType=media",
                                    headers={**self.headers, "Content-Type": mime,
                                             "Content-Length": str(Path(upload).stat().st_size)},
                                    data=stream, timeout=600)
        return json_request(method, ORIGIN + path, headers=self.headers, payload=payload)

    @contextmanager
    def edit(self):
        edit = self.call("POST", self.path + "/edits", {})["id"]
        transaction = Edit(self.path + "/edits/" + quote(edit, safe=""))
        try:
            yield transaction
        finally:
            if not transaction.committed:
                try:
                    self.call("DELETE", transaction.path)
                except APIError as error:
                    if error.status != 404:
                        raise


def max_version_code(account, package):
    if not account:
        return 0
    play = Play(account, package)
    with play.edit() as transaction:
        edit = transaction.path
        codes = []
        for name in ("apks", "bundles", "tracks"):
            result = play.call("GET", f"{edit}/{name}").get(name, [])
            for item in result:
                if name == "tracks":
                    codes.extend(int(code) for release in item.get("releases", [])
                                 for code in release.get("versionCodes", []))
                else:
                    codes.append(int(item["versionCode"]))
        return max(codes, default=0)


def verify_elf(data, name):
    if len(data) < 64 or data[:5] != b"\x7fELF\x02" or data[5] not in (1, 2):
        raise ReleaseError(f"Invalid ELF64: {name}")
    endian = "<" if data[5] == 1 else ">"
    offset = struct.unpack_from(endian + "Q", data, 32)[0]
    size, count = struct.unpack_from(endian + "HH", data, 54)
    if offset < 64 or size < 56 or not count or offset + count * size > len(data):
        raise ReleaseError(f"Malformed ELF program headers: {name}")
    loads = 0
    for index in range(count):
        kind, _, file_offset, virtual, _, _, _, alignment = struct.unpack_from(
            endian + "IIQQQQQQ", data, offset + index * size)
        if kind == 1:
            loads += 1
            if alignment < 16384 or alignment & (alignment - 1) or (file_offset - virtual) % 16384:
                raise ReleaseError(f"ELF PT_LOAD violates 16 KB alignment: {name}")
    if not loads:
        raise ReleaseError(f"No ELF PT_LOAD segments: {name}")


def _pb_varint(buf, offset):
    shift = 0
    value = 0
    while offset < len(buf):
        byte = buf[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, offset
        shift += 7
        if shift >= 64:
            raise ReleaseError("Malformed AndroidManifest.xml protobuf varint")
    raise ReleaseError("Truncated AndroidManifest.xml protobuf")


def _pb_fields(buf):
    offset = 0
    fields = []
    while offset < len(buf):
        tag, offset = _pb_varint(buf, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            value, offset = _pb_varint(buf, offset)
        elif wire_type == 1:
            if offset + 8 > len(buf):
                raise ReleaseError("Truncated AndroidManifest.xml protobuf fixed64")
            value = buf[offset:offset + 8]
            offset += 8
        elif wire_type == 2:
            length, offset = _pb_varint(buf, offset)
            if offset + length > len(buf):
                raise ReleaseError("Truncated AndroidManifest.xml protobuf length-delimited field")
            value = buf[offset:offset + length]
            offset += length
        elif wire_type == 5:
            if offset + 4 > len(buf):
                raise ReleaseError("Truncated AndroidManifest.xml protobuf fixed32")
            value = buf[offset:offset + 4]
            offset += 4
        else:
            raise ReleaseError(f"Unsupported AndroidManifest.xml protobuf wire type {wire_type}")
        fields.append((field_num, wire_type, value))
    return fields


def parse_aab_manifest(data):
    ANDROID_NS = "http://schemas.android.com/apk/res/android"
    try:
        root_fields = _pb_fields(data)
        element_bytes = next((val for num, wtype, val in root_fields if num == 1 and wtype == 2), None)
        if element_bytes is None:
            raise ReleaseError("AndroidManifest.xml missing root XmlElement")
        element_fields = _pb_fields(element_bytes)
        element_name = next((val.decode("utf-8") for num, wtype, val in element_fields if num == 3 and wtype == 2), "")
        if element_name != "manifest":
            raise ReleaseError(f"AndroidManifest.xml root element must be manifest, got {element_name!r}")
        package = None
        version_name = None
        version_code = None
        for num, wtype, attr_bytes in element_fields:
            if num != 4 or wtype != 2:
                continue
            attr_fields = _pb_fields(attr_bytes)
            ns = next((val.decode("utf-8") for a_num, a_wt, val in attr_fields if a_num == 1 and a_wt == 2), "")
            name = next((val.decode("utf-8") for a_num, a_wt, val in attr_fields if a_num == 2 and a_wt == 2), "")
            str_val = next((val.decode("utf-8") for a_num, a_wt, val in attr_fields if a_num == 3 and a_wt == 2), None)
            resource_id = next((val for a_num, a_wt, val in attr_fields if a_num == 5 and a_wt == 0), None)
            compiled_bytes = next((val for a_num, a_wt, val in attr_fields if a_num == 6 and a_wt == 2), None)
            compiled_int = None
            if compiled_bytes is not None:
                item_fields = _pb_fields(compiled_bytes)
                prim_bytes = next((val for i_num, i_wt, val in item_fields if i_num == 7 and i_wt == 2), None)
                if prim_bytes is not None:
                    prim_fields = _pb_fields(prim_bytes)
                    raw_int = next((val for p_num, p_wt, val in prim_fields if p_num in (6, 7) and p_wt == 0), None)
                    if raw_int is not None:
                        low32 = raw_int & 0xFFFFFFFF
                        compiled_int = low32 - 0x100000000 if low32 & 0x80000000 else low32
            if ns == "" and name == "package":
                package = str_val
            elif (ns == ANDROID_NS and name == "versionName") or resource_id == 0x0101021C:
                version_name = str_val
            elif (ns == ANDROID_NS and name == "versionCode") or resource_id == 0x0101021B:
                if compiled_int is not None:
                    version_code = compiled_int
                elif str_val is not None:
                    if not re.fullmatch(r"-?\d+", str_val.strip()):
                        raise ReleaseError("Malformed AAB android:versionCode")
                    version_code = int(str_val.strip())
        return {"package": package, "version_name": version_name, "version_code": version_code}
    except UnicodeDecodeError as error:
        raise ReleaseError("Malformed UTF-8 in AndroidManifest.xml protobuf") from error


def verify(aab, fingerprint=None, forbid_integration_test=False, package=None, version_name=None, version_code=None):
    with zipfile.ZipFile(aab) as bundle:
        if "base/manifest/AndroidManifest.xml" not in bundle.namelist():
            raise ReleaseError("AAB is missing its base manifest")
        if package is not None or version_name is not None or version_code is not None:
            manifest = parse_aab_manifest(bundle.read("base/manifest/AndroidManifest.xml"))
            if package is not None and manifest.get("package") != package:
                raise ReleaseError(f"AAB package {manifest.get('package')!r} does not match expected {package!r}")
            if version_name is not None and manifest.get("version_name") != version_name:
                raise ReleaseError(
                    f"AAB versionName {manifest.get('version_name')!r} does not match expected {version_name!r}")
            if version_code is not None and manifest.get("version_code") != version_code:
                raise ReleaseError(
                    f"AAB versionCode {manifest.get('version_code')!r} does not match expected {version_code!r}")
        for entry in bundle.infolist():
            if entry.is_dir():
                continue
            name = entry.filename
            if re.fullmatch(r"base/lib/(arm64-v8a|x86_64)/[^/]+\.so", name):
                verify_elf(bundle.read(entry), name)
            with bundle.open(entry) as stream:
                scan(stream, name, forbid_integration_test)
    if fingerprint:
        result = run(["keytool", "-printcert", "-jarfile", str(aab),
                      "-J-Duser.language=en", "-J-Duser.country=US"]).decode()
        expected = fingerprint.replace(":", "").upper()
        if not re.fullmatch(r"[A-F0-9]{64}", expected):
            raise ReleaseError("Invalid SHA-256 fingerprint")
        observed = re.findall(r"SHA256:\s*([0-9A-F:]+)", result)
        if expected not in [value.replace(":", "") for value in observed]:
            raise ReleaseError("AAB signer SHA-256 fingerprint mismatch")


def play_checksum(value):
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return value.lower()
    try:
        digest = base64.b64decode(value, validate=True)
    except binascii.Error:
        return ""
    return digest.hex() if len(digest) == 32 else ""


def sync_images(play, path, manifest):
    images = screenshot_paths(manifest, "play")
    if not images:
        return
    current = play.call("GET", path).get("images", [])
    desired = [hashlib.sha256(image.read_bytes()).hexdigest() for image in images]
    observed = [play_checksum(image.get("sha256") or "") for image in current]
    if desired == observed:
        return
    keep = 0
    for digest in observed:
        if keep < len(desired) and digest == desired[keep]:
            keep += 1
    missing = images[keep:]
    retained = 0
    for image, digest in zip(current, observed):
        if retained < keep and digest == desired[retained]:
            retained += 1
        else:
            play.call("DELETE", path + "/" + quote(image["id"], safe=""))
    for image in missing:
        play.call("POST", path, upload=image, mime="image/png")


def submit(args):
    verify(args.aab, args.fingerprint, args.forbid_integration_test,
           package=args.package, version_name=getattr(args, "version_name", None),
           version_code=args.version_code)
    if args.dry_run or not (account := service_account(args.service_account_json)):
        return {"verified": True, "submitted": False,
                "reason": "dry_run" if args.dry_run else "missing_play_service_account_json"}
    play = Play(account, args.package)
    if not args.submit_to_production:
        return {"verified": True, "submitted": False, "reason": "production_submission_disabled"}
    with play.edit() as transaction:
        edit = transaction.path
        code = play.call("POST", edit + "/bundles", upload=args.aab)["versionCode"]
        if args.version_code is not None and int(code) != args.version_code:
            raise ReleaseError("Uploaded AAB version code differs from release plan")
        if args.mapping:
            play.call("POST", f"{edit}/apks/{code}/deobfuscationFiles/proguard", upload=args.mapping)
        sync_images(play, edit + "/listings/en-US/phoneScreenshots", args.screenshots)
        notes = Path(args.notes).read_text().strip()[:500] if args.notes else ""
        play.call("PUT", edit + "/tracks/production", {
            "track": "production", "releases": [{
                "status": "completed", "versionCodes": [str(code)],
                "releaseNotes": [{"language": "en-US", "text": notes}] if notes else [],
            }],
        })
        play.call("POST", edit + ":commit?changesNotSentForReview=false")
        transaction.committed = True
    return {"verified": True, "submitted": True, "version_code": code}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    maximum = commands.add_parser("get-max-version-code")
    checker = commands.add_parser("verify")
    publish = commands.add_parser("submit")
    for command in (maximum, publish):
        command.add_argument("--package", required=True)
        command.add_argument("--service-account-json", default=os.getenv("PLAY_SERVICE_ACCOUNT_JSON"))
    checker.add_argument("--package")
    for command in (checker, publish):
        command.add_argument("aab")
        command.add_argument("--fingerprint")
        command.add_argument("--version-name")
        command.add_argument("--version-code", type=int)
        command.add_argument("--forbid-integration-test", action="store_true")
    publish.add_argument("--dry-run", action="store_true")
    publish.add_argument("--submit-to-production", action=argparse.BooleanOptionalAction, default=True)
    for flag in ("mapping", "notes", "screenshots"):
        publish.add_argument("--" + flag)
    args = parser.parse_args()
    if args.command == "get-max-version-code":
        print(max_version_code(service_account(args.service_account_json), args.package))
    elif args.command == "submit":
        print(json.dumps(submit(args)))
    else:
        verify(args.aab, args.fingerprint, args.forbid_integration_test,
               package=args.package, version_name=args.version_name, version_code=args.version_code)
        print(json.dumps({"verified": True}))


if __name__ == "__main__":
    cli(main)

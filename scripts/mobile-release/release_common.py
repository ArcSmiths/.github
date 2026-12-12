import base64
import json
import os
import subprocess
import tempfile
from zipfile import BadZipFile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


SECRET_ENV_KEYS = (
    "ASC_KEY_P8",
    "ASC_KEY_P8_BASE64",
    "IOS_DIST_P12_BASE64",
    "IOS_DIST_P12_PASSWORD",
    "ANDROID_KEYSTORE_BASE64",
    "ANDROID_KEYSTORE_PROPERTIES",
    "ANDROID_GOOGLE_SERVICES_JSON",
    "PLAY_SERVICE_ACCOUNT_JSON",
    "GEMINI_API_KEY",
    "ENV_FILE_SECRETS",
    "GITHUB_TOKEN",
)


def clean_env(env=None):
    cleaned = dict(os.environ if env is None else env)
    for key in SECRET_ENV_KEYS:
        cleaned.pop(key, None)
    return cleaned


class ReleaseError(Exception):
    pass


class APIError(ReleaseError):
    def __init__(self, method, status):
        self.status = status
        super().__init__(f"Store API request {method} failed (HTTP {status})")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(method, url, *, headers=None, data=None, payload=None, timeout=60):
    headers = dict(headers or {})
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    open_url = build_opener(NoRedirect()).open if headers else urlopen
    try:
        with open_url(Request(url, data=data, headers=headers, method=method), timeout=timeout) as response:
            return response.read()
    except HTTPError as error:
        raise APIError(method, error.code) from None


def json_request(*args, **kwargs):
    return json.loads(request(*args, **kwargs) or b"{}")


def run(args, *, input=None, env=None):
    result = subprocess.run(args, input=input, env=env, capture_output=True, check=False)
    if result.returncode:
        raise ReleaseError(f"{args[0]} failed (exit {result.returncode})")
    return result.stdout


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def sign_jwt(header, claims, key, convert=lambda signature: signature):
    unsigned = b".".join(b64url(json.dumps(part, separators=(",", ":")).encode())
                         for part in (header, claims))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "key.pem"
        write_secret(path, key)
        signature = run(["openssl", "dgst", "-sha256", "-sign", str(path)], input=unsigned)
    return (unsigned + b"." + b64url(convert(signature))).decode()


def write_secret(path, data):
    import os
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def scan(stream, name, forbid_integration_test=False, forbid_markers=()):
    markers = [b"placeholder.invalid", *(
        marker.encode() if isinstance(marker, str) else marker for marker in forbid_markers)]
    if Path(str(name)).name in {"Info.plist", "AndroidManifest.xml"}:
        markers.extend([b"api-staging.", b".pages.dev", b"localhost:"])
    if forbid_integration_test:
        markers.extend([b"integration_test", b"flutter_driver"])
    patterns = [(marker, marker.decode()) for marker in markers]
    for marker in markers:
        patterns.extend((marker.decode().encode(encoding), marker.decode())
                        for encoding in ("utf-16-le", "utf-16-be"))
    overlap = max(len(pattern) for pattern, _ in patterns) - 1
    tail = b""
    while chunk := stream.read(1024 * 1024):
        block = (tail + chunk).lower()
        for pattern, label in patterns:
            if pattern in block:
                raise ReleaseError(f"Forbidden marker {label} in {name}")
        tail = block[-overlap:]


def screenshot_paths(manifest, target):
    if not manifest:
        return []
    path = Path(manifest)
    return [path.parent / entry["path"] for entry in json.loads(path.read_text())["screenshots"]
            if entry["target"] == target]


def cli(main):
    import sys
    from urllib.error import URLError
    try:
        main()
    except (ReleaseError, URLError, OSError, ValueError, KeyError, BadZipFile) as error:
        print(f"Release failed: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Select AX42-1 or Blacksmith runners dynamically without queue stampedes."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

API_BASE = "https://api.github.com"
ALLOWED_LABEL_RE = re.compile(r"^[A-Za-z0-9._;=-]+$")
VALID_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
ORG_RE = re.compile(r"^[A-Za-z0-9-]+$")
DIGITS_RE = re.compile(r"^\d+$")
REQUIRED_READ_PERMISSIONS = {"organization_self_hosted_runners": "read"}

DEFAULT_AX42_CI = '["self-hosted","linux","x64","arcsmiths-ci"]'
DEFAULT_AX42_E2E = '["self-hosted","linux","x64","arcsmiths-e2e"]'
DEFAULT_BLACKSMITH = {
    "2vcpu": '"blacksmith-2vcpu-ubuntu-2404"',
    "4vcpu": '"blacksmith-4vcpu-ubuntu-2404"',
    "8vcpu": '"blacksmith-8vcpu-ubuntu-2404"',
}


class RouterError(ValueError):
    """Raised when router configuration or runner labels fail validation."""


def validate_runner_json(raw: str, *, allow_flex: bool = False) -> str:
    """Validate and canonicalize a single-line GitHub Actions `runs-on` JSON value."""
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RouterError(f"Invalid runner JSON {raw!r}: {exc}") from exc

    if isinstance(parsed, str):
        if not parsed or not ALLOWED_LABEL_RE.fullmatch(parsed):
            raise RouterError(f"Disallowed runner label {parsed!r}")
        if ";scheduling=" in parsed and not allow_flex:
            raise RouterError(f"Unexpected scheduling suffix in {parsed!r}")
        return json.dumps(parsed)

    if isinstance(parsed, list) and parsed and all(isinstance(item, str) and item for item in parsed):
        for item in parsed:
            if not ALLOWED_LABEL_RE.fullmatch(item):
                raise RouterError(f"Disallowed runner label {item!r}")
        return json.dumps(parsed, separators=(",", ":"))

    raise RouterError(f"Runner value must be a non-empty string or string array: {raw!r}")


def apply_schedule_flex(runner_json: str, *, flex: bool) -> str:
    """Append `;scheduling=flex` to a Blacksmith string label when flex scheduling is active."""
    validated = validate_runner_json(runner_json, allow_flex=True)
    if not flex:
        return validated
    parsed = json.loads(validated)
    if isinstance(parsed, str) and parsed.startswith("blacksmith-") and ";scheduling=" not in parsed:
        candidate = json.dumps(f"{parsed};scheduling=flex")
        return validate_runner_json(candidate, allow_flex=True)
    return validated


def parse_jobs(spec: str) -> list[tuple[str, str, str]]:
    """Parse `name:tier:size` job specs in priority order."""
    jobs: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for raw_item in spec.split(","):
        item = raw_item.strip()
        if not item:
            continue
        parts = [part.strip() for part in item.split(":")]
        if len(parts) not in (2, 3):
            raise RouterError(f"Invalid job spec {item!r}; expected key:tier[:size]")
        key, tier = parts[0], parts[1]
        size = parts[2] if len(parts) == 3 else "4vcpu"
        if not VALID_KEY_RE.fullmatch(key):
            raise RouterError(f"Invalid job output key {key!r}")
        if key in seen:
            raise RouterError(f"Duplicate job output key {key!r}")
        if tier not in {"ci", "e2e"}:
            raise RouterError(f"Invalid tier {tier!r} for job {key!r}")
        if size not in {"2vcpu", "4vcpu", "8vcpu"}:
            raise RouterError(f"Invalid Blacksmith size {size!r} for job {key!r}")
        seen.add(key)
        jobs.append((key, tier, size))
    if not jobs:
        raise RouterError("At least one job spec is required")
    return jobs


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_app_jwt(app_id: str, pem_text: str) -> str:
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(
        json.dumps({"iat": now - 60, "exp": now + 300, "iss": str(app_id)}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    pem_normalized = pem_text.replace("\\n", "\n").strip() + "\n"
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / "app.pem"
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, pem_normalized.encode("utf-8"))
        finally:
            os.close(fd)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
            input=signing_input,
            capture_output=True,
            check=True,
        )
    return f"{header}.{payload}.{_b64url(proc.stdout)}"


def _api_request(
    method: str,
    path_or_url: str,
    bearer: str,
    *,
    body: dict | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict | None]:
    url = path_or_url if path_or_url.startswith("https://") else f"{API_BASE}{path_or_url}"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {bearer}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "arcsmiths-runner-router/1.0",
    }
    data: bytes | None = None
    if method == "POST" or body is not None:
        data = json.dumps(body if body is not None else {}).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{method} {url} -> HTTP {exc.code}") from exc


def resolve_read_token(env: dict[str, str], *, timeout: float = 5.0) -> tuple[str | None, bool]:
    """Return `(token, should_revoke)` strictly from least-privilege runner-read App credentials."""
    app_id = (env.get("ARCSMITHS_RUNNER_READ_APP_ID") or "").strip()
    inst_id = (env.get("ARCSMITHS_RUNNER_READ_APP_INSTALLATION_ID") or "").strip()
    pem = (env.get("ARCSMITHS_RUNNER_READ_APP_KEY") or "").strip()
    if not (app_id or inst_id or pem):
        return None, False
    if not (app_id and inst_id and pem):
        raise RuntimeError("Incomplete runner-read App configuration")
    if not DIGITS_RE.fullmatch(app_id) or not DIGITS_RE.fullmatch(inst_id):
        raise RuntimeError("Runner-read App ID and installation ID must be numeric")

    jwt = _build_app_jwt(app_id, pem)
    _, token_payload = _api_request(
        "POST", f"/app/installations/{inst_id}/access_tokens", jwt, timeout=timeout
    )
    payload = token_payload or {}
    token = str(payload.get("token") or "").strip()
    if not token:
        raise RuntimeError("Installation token response lacked token")
    perms = payload.get("permissions")
    if perms != REQUIRED_READ_PERMISSIONS:
        try:
            _api_request("DELETE", "/installation/token", token, timeout=timeout)
        except Exception:
            pass
        raise RuntimeError(f"Runner-read App token has unexpected permissions: {perms!r}")
    return token, True


def fetch_group_runners(org: str, group_name: str, env: dict[str, str], *, timeout: float = 5.0) -> list[dict] | None:
    """Query live runners in `group_name`. Returns `None` if no read credentials are configured."""
    if not ORG_RE.fullmatch(org):
        raise RouterError(f"Invalid GitHub org {org!r}")
    token, should_revoke = resolve_read_token(env, timeout=timeout)
    if not token:
        return None
    try:
        _, groups_payload = _api_request(
            "GET", f"/orgs/{org}/actions/runner-groups?per_page=100", token, timeout=timeout
        )
        groups = (groups_payload or {}).get("runner_groups", [])
        group = next((g for g in groups if g.get("name") == group_name), None)
        if not group:
            raise RuntimeError(f"Runner group {group_name!r} not found")
        runners: list[dict] = []
        page = 1
        while True:
            _, page_payload = _api_request(
                "GET",
                f"/orgs/{org}/actions/runner-groups/{group['id']}/runners?per_page=100&page={page}",
                token,
                timeout=timeout,
            )
            batch = (page_payload or {}).get("runners", [])
            runners.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return runners
    finally:
        if should_revoke:
            try:
                _api_request("DELETE", "/installation/token", token, timeout=timeout)
            except Exception:
                pass


def count_free_slots(runners: list[dict]) -> tuple[int, int]:
    """Count idle online `arcsmiths-ci` and `arcsmiths-e2e` runner slots."""
    free_ci = 0
    free_e2e = 0
    for runner in runners:
        if runner.get("status") != "online" or runner.get("busy"):
            continue
        labels = {str(lbl.get("name", "")) for lbl in runner.get("labels", []) if isinstance(lbl, dict)}
        if "arcsmiths-e2e" in labels:
            free_e2e += 1
        elif "arcsmiths-ci" in labels:
            free_ci += 1
    return free_ci, free_e2e


def select_runners(
    *,
    jobs: list[tuple[str, str, str]],
    overflow_enabled: bool,
    event_name: str,
    flex_on_schedule: bool,
    ax42_ci: str,
    ax42_e2e: str,
    default_ci: str,
    default_e2e: str,
    blacksmith_sizes: dict[str, str],
    org: str,
    group_name: str,
    env: dict[str, str],
    timeout: float = 5.0,
) -> tuple[dict[str, str], int, int, str, str | None]:
    """Compute per-job runner outputs and routing telemetry."""
    if not ORG_RE.fullmatch(org):
        raise RouterError(f"Invalid GitHub org {org!r}")
    ax42_ci = validate_runner_json(ax42_ci)
    ax42_e2e = validate_runner_json(ax42_e2e)
    default_ci = validate_runner_json(default_ci, allow_flex=True)
    default_e2e = validate_runner_json(default_e2e, allow_flex=True)
    validated_bs = {k: validate_runner_json(v, allow_flex=True) for k, v in blacksmith_sizes.items()}

    use_flex = flex_on_schedule and event_name == "schedule"

    if not overflow_enabled:
        selected = {key: (default_e2e if tier == "e2e" else default_ci) for key, tier, _ in jobs}
        return selected, 0, 0, "static", None

    try:
        runners = fetch_group_runners(org, group_name, env, timeout=timeout)
    except Exception as exc:
        selected = {key: apply_schedule_flex(validated_bs[size], flex=use_flex) for key, _, size in jobs}
        return selected, 0, 0, "fallback-blacksmith", f"Runner status check failed ({type(exc).__name__}); routing overflow jobs to Blacksmith."

    if runners is None:
        selected = {key: (default_e2e if tier == "e2e" else default_ci) for key, tier, _ in jobs}
        return selected, 0, 0, "static-no-token", "ARCSMITHS_BLACKSMITH_OVERFLOW is enabled without runner-read credentials; using static defaults."

    free_ci, free_e2e = count_free_slots(runners)
    rem_ci, rem_e2e = free_ci, free_e2e
    selected: dict[str, str] = {}
    for key, tier, size in jobs:
        if tier == "e2e":
            if rem_e2e > 0:
                selected[key] = ax42_e2e
                rem_e2e -= 1
            else:
                selected[key] = apply_schedule_flex(validated_bs[size], flex=use_flex)
        else:
            if rem_ci > 0:
                selected[key] = ax42_ci
                rem_ci -= 1
            else:
                selected[key] = apply_schedule_flex(validated_bs[size], flex=use_flex)

    return selected, free_ci, free_e2e, "dynamic", None


def write_outputs(path: Path, values: dict[str, str]) -> None:
    lines = []
    for key, value in values.items():
        if "\n" in key or "\r" in key or "\n" in value or "\r" in value:
            raise RouterError(f"Multiline output disallowed for {key!r}")
        lines.append(f"{key}={value}\n")
    with path.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", required=True, help="Comma-separated key:tier[:size] entries")
    parser.add_argument("--overflow-enabled", default="false")
    parser.add_argument("--event-name", default="")
    parser.add_argument("--flex-on-schedule", action="store_true")
    parser.add_argument("--ax42-ci", default=DEFAULT_AX42_CI)
    parser.add_argument("--ax42-e2e", default=DEFAULT_AX42_E2E)
    parser.add_argument("--default-ci", default=DEFAULT_AX42_CI)
    parser.add_argument("--default-e2e", default=DEFAULT_AX42_E2E)
    parser.add_argument("--blacksmith-2vcpu", default=DEFAULT_BLACKSMITH["2vcpu"])
    parser.add_argument("--blacksmith-4vcpu", default=DEFAULT_BLACKSMITH["4vcpu"])
    parser.add_argument("--blacksmith-8vcpu", default=DEFAULT_BLACKSMITH["8vcpu"])
    parser.add_argument("--org", default="ArcSmiths")
    parser.add_argument("--group", default="arcsmiths-ci")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--github-output", type=Path, default=None)
    parser.add_argument("--json-output", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    jobs = parse_jobs(args.jobs)
    overflow = args.overflow_enabled.strip().lower() == "true"
    selected, free_ci, free_e2e, mode, warning = select_runners(
        jobs=jobs,
        overflow_enabled=overflow,
        event_name=args.event_name.strip(),
        flex_on_schedule=args.flex_on_schedule,
        ax42_ci=args.ax42_ci,
        ax42_e2e=args.ax42_e2e,
        default_ci=args.default_ci,
        default_e2e=args.default_e2e,
        blacksmith_sizes={
            "2vcpu": args.blacksmith_2vcpu,
            "4vcpu": args.blacksmith_4vcpu,
            "8vcpu": args.blacksmith_8vcpu,
        },
        org=args.org,
        group_name=args.group,
        env=dict(os.environ),
        timeout=args.timeout,
    )

    if warning:
        print(f"::warning::{warning}")

    outputs = {f"runner_{key}": val for key, val in selected.items()}
    outputs["free_ci"] = str(free_ci)
    outputs["free_e2e"] = str(free_e2e)
    outputs["mode"] = mode

    out_path = args.github_output or (Path(os.environ["GITHUB_OUTPUT"]) if os.environ.get("GITHUB_OUTPUT") else None)
    if out_path is not None:
        write_outputs(out_path, outputs)
    if args.json_output is not None:
        payload = {
            "runners": {key: json.loads(val) for key, val in selected.items()},
            "free_ci": free_ci,
            "free_e2e": free_e2e,
            "mode": mode,
        }
        args.json_output.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    print(f"Runner routing mode={mode} free_ci={free_ci} free_e2e={free_e2e}")
    for key, _, size in jobs:
        print(f"  {key} ({size}): {selected[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

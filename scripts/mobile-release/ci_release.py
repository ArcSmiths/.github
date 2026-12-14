import argparse
import base64
import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from asc_release import parse_key_value_items, version_tuple
from release_common import ReleaseError, clean_env, cli, json_request, run, write_secret


TOOLS = Path(__file__).resolve().parent


def invoke(*args, cwd=None, env=None):
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, env=env, check=False)
    if result.returncode:
        raise ReleaseError(f"Build command failed (exit {result.returncode})")


def script(name, *arguments, **kwargs):
    invoke(sys.executable, TOOLS / name, *arguments, **kwargs)


def preset(path, name, changes=None):
    text = path.read_text()
    sections = re.split(r"(?m)^\[(preset\.\d+(?:\.options)?)\]\s*\n", text)
    for index in range(1, len(sections), 2):
        if re.search(r"(?m)^name=" + re.escape(json.dumps(name)) + r"$", sections[index + 1]):
            section = sections[index]
            break
    else:
        raise ReleaseError("Required Godot export preset was not found")
    index = next(i for i in range(1, len(sections), 2) if sections[i] == section + ".options")
    options = sections[index + 1]
    values = dict(re.findall(r"(?m)^([^=\n]+)=(.*)$", options))
    if changes:
        for key, value in changes.items():
            line = key + "=" + json.dumps(value, ensure_ascii=False)
            options, count = re.subn(r"(?m)^" + re.escape(key) + r"=.*$", lambda _: line, options)
            if not count:
                options = options.rstrip() + "\n" + line + "\n\n"
        sections[index + 1] = options
        path.write_text(sections[0] + "".join(
            f"[{sections[i]}]\n{sections[i + 1]}" for i in range(1, len(sections), 2)))
    return values


def local_version(engine, project):
    if engine == "flutter":
        line = re.search(r"""(?m)^version:\s*['"]?([\d.]+)(?:\+(\d+))?['"]?\s*(?:#.*)?$""",
                         (project / "pubspec.yaml").read_text())
        if not line:
            raise ReleaseError("pubspec.yaml needs a numeric marketing version and build number")
        return line[1], int(line[2] or 0)
    presets_path = project / "export_presets.cfg"
    if not presets_path.is_file() and (template := os.getenv("EXPORT_PRESETS_TEMPLATE", "").strip()):
        presets_path = inside(project, template)
    android = preset(presets_path, os.environ["ANDROID_PRESET"])
    ios = preset(presets_path, os.environ["IOS_PRESET"])
    project_version = re.search(r'(?m)^config/version="([\d.]+)"$', (project / "project.godot").read_text())
    marketing = json.loads(ios.get("application/short_version", '""'))
    marketing = marketing or json.loads(android.get("version/name", '""'))
    marketing = marketing or (project_version[1] if project_version else "1.0.0")
    build = json.loads(ios.get("application/version", '""'))
    return marketing, max(int(android.get("version/code", 1)), int(build) if str(build).isdigit() else 0)


def inside(root, name):
    root = Path(root).resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise ReleaseError("Release input path escapes its working directory")
    return path


FORBIDDEN_IOS_BUILD_SETTINGS = {
    "CODE_SIGN_STYLE",
    "CODE_SIGN_IDENTITY",
    "PROVISIONING_PROFILE",
    "PROVISIONING_PROFILE_SPECIFIER",
    "DEVELOPMENT_TEAM",
}


def verify_release_head(project):
    head_sha = run(["git", "-C", str(project), "rev-parse", "HEAD"]).decode().strip()
    default_branch = os.getenv("DEFAULT_BRANCH", "").strip()
    github_ref = os.getenv("GITHUB_REF", "").strip()
    expected_ref = f"refs/heads/{default_branch}" if default_branch else ""
    if expected_ref:
        if github_ref != expected_ref:
            raise ReleaseError(f"Release requires {expected_ref}, got {github_ref or 'unset'}")
        branch = default_branch
    elif github_ref in {"refs/heads/master", "refs/heads/main"}:
        branch = github_ref.removeprefix("refs/heads/")
    else:
        raise ReleaseError(f"Release requires default branch ref, got {github_ref or 'unset'}")
    github_sha = os.getenv("GITHUB_SHA", "").strip()
    if github_sha and github_sha != head_sha:
        raise ReleaseError("Checked-out commit does not match GITHUB_SHA")
    repo = os.getenv("GITHUB_REPOSITORY", "").strip()
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if repo and token:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ReleaseError("Invalid GITHUB_REPOSITORY")
        response = json_request(
            "GET",
            f"https://api.github.com/repos/{repo}/git/ref/heads/{quote(branch, safe='/')}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "arcsmiths-mobile-release",
            },
        )
        remote_sha = (response.get("object") or {}).get("sha")
        if not remote_sha or remote_sha != head_sha:
            raise ReleaseError(
                f"Refusing to release stale commit {head_sha[:12]}; {branch} is now at {(remote_sha or 'unknown')[:12]}")
    elif os.getenv("GITHUB_ACTIONS") == "true":
        raise ReleaseError("GITHUB_TOKEN and GITHUB_REPOSITORY are required to verify default branch HEAD")
    return head_sha


def gemini_env():
    env = clean_env()
    if key := os.getenv("GEMINI_API_KEY"):
        env["GEMINI_API_KEY"] = key
    if model := os.getenv("GEMINI_MODEL", "").strip():
        env["GEMINI_MODEL"] = model
    return env


def detect_app_name(engine, project):
    if explicit := os.getenv("APP_NAME", "").strip():
        return explicit
    if engine == "flutter":
        plist_path = project / "ios/Runner/Info.plist"
        if plist_path.is_file():
            try:
                info = plistlib.loads(plist_path.read_bytes())
                for key in ("CFBundleDisplayName", "CFBundleName"):
                    val = str(info.get(key) or "").strip()
                    if val and not val.startswith("$("):
                        return val
            except (plistlib.InvalidFileException, OSError, ValueError):
                pass
        manifest_path = project / "android/app/src/main/AndroidManifest.xml"
        if manifest_path.is_file():
            try:
                root = ET.parse(manifest_path).getroot()
                app = root.find("application")
                if app is not None:
                    label = app.attrib.get("{http://schemas.android.com/apk/res/android}label", "").strip()
                    if label and not label.startswith("@"):
                        return label
            except (ET.ParseError, OSError):
                pass
    else:
        godot_file = project / "project.godot"
        if godot_file.is_file():
            match = re.search(r'(?m)^config/name="([^"]+)"$', godot_file.read_text())
            if match and match[1].strip():
                return match[1].strip()
    slug = os.getenv("APP_SLUG", "").replace("-", " ").replace("_", " ").strip()
    return slug.title() if slug else project.name


def plan(engine, project, output):
    if os.getenv("DRY_RUN") != "true" and (
        os.getenv("GITHUB_ACTIONS") == "true"
        or (os.getenv("GITHUB_TOKEN") and os.getenv("GITHUB_REPOSITORY"))
    ):
        verify_release_head(project)
    version, build = local_version(engine, project)
    version_tuple(version)
    output.mkdir(parents=True, exist_ok=True)
    plan_env = dict(os.environ)
    for stripped in ("GITHUB_TOKEN", "ENV_FILE_SECRETS", "GEMINI_API_KEY"):
        plan_env.pop(stripped, None)
    result = run([sys.executable, str(TOOLS / "asc_release.py"), "plan",
                  "--app-id", os.environ["APPLE_APP_ID"], "--local-version", version,
                  "--local-build", str(build), "--android-package", os.environ["ANDROID_PACKAGE"],
                  "--dry-run"], env=plan_env)
    (output / "plan.json").write_bytes(result)
    plan_data = json.loads(result)
    repo_root = Path(run(["git", "-C", str(project), "rev-parse", "--show-toplevel"]).decode().strip()).resolve()
    scoped_paths = []
    rel_project = project.resolve().relative_to(repo_root).as_posix()
    if rel_project != ".":
        scoped_paths.append(rel_project)
    for name in os.getenv("SHARED_PACKAGES", "").splitlines():
        if stripped := name.strip():
            rel_pkg = inside(repo_root, stripped).relative_to(repo_root).as_posix()
            if rel_pkg != "." and rel_pkg not in scoped_paths:
                scoped_paths.append(rel_pkg)
    note_args = [
        "--output", str(output),
        "--repo-root", str(repo_root),
        "--version", plan_data.get("marketing_version", version),
        "--app-name", detect_app_name(engine, project),
    ]
    for scoped_path in scoped_paths:
        note_args.extend(["--path", scoped_path])
    if since := plan_data.get("last_published_at"):
        note_args.extend(["--since", since])
    if not plan_data.get("last_published_version"):
        note_args.append("--is-initial-release")
    if base := os.getenv("RELEASE_BASE"):
        note_args.extend(["--base", base])
    if context := os.getenv("RELEASE_NOTES_CONTEXT", "").strip():
        note_args.extend(["--context", context])
    script("generate_release_notes.py", *note_args, cwd=project, env=gemini_env())
    media(project, output / "screenshots")


def media_cache_key(project):
    paths = []
    for name in os.getenv("MEDIA_INPUT_PATHS", "").splitlines():
        if name.strip():
            path = inside(project, name.strip()).relative_to(project).as_posix()
            paths.append(":(literal)" + path)
    tree = run(["git", "-C", str(project), "ls-tree", "-r", "HEAD", "--", *paths])
    digest = hashlib.sha256(tree)
    for name in ("CAPTURE_COMMAND", "SCREENSHOTS_MANIFEST", "RELEASE_DIRECTORY"):
        digest.update(os.getenv(name, "").encode() + b"\0")
    return digest.hexdigest()


def media(project, output):
    capture = os.getenv("CAPTURE_COMMAND")
    capture_directory = output.parent / "capture"
    if capture and os.getenv("MEDIA_CACHE_HIT") != "true":
        if capture_directory.exists():
            shutil.rmtree(capture_directory)
        capture_directory.mkdir(parents=True)
        env = clean_env()
        env["RELEASE_MEDIA_DIR"] = str(capture_directory)
        invoke(*shlex.split(capture), cwd=project, env=env)
    manifest = inside(project, os.getenv("SCREENSHOTS_MANIFEST") or "store/screenshots.json")
    if not manifest.is_file() and output.is_dir():
        shutil.rmtree(output)
    script("frame_screenshots.py", "--manifest", manifest, "--output", output, "--vision-qa",
           "--capture-directory", capture_directory, env=gemini_env())


@contextmanager
def build_tree(project):
    project = Path(project).resolve()
    root = Path(run(["git", "-C", str(project), "rev-parse", "--show-toplevel"]).decode().strip()).resolve()
    with tempfile.TemporaryDirectory(dir=os.getenv("RUNNER_TEMP")) as directory:
        scratch = Path(directory)
        copy = scratch / "source"
        copy.mkdir()
        archive = scratch / "source.tar"
        invoke("git", "-C", root, "archive", "--output", archive, "HEAD")
        invoke("tar", "-xf", archive, "-C", copy)
        target_project = copy / project.relative_to(root)
        if os.getenv("STRIP_INTEGRATION_TEST") == "true":
            for path in list(copy.rglob("integration_test")):
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
            for pubspec in copy.rglob("pubspec.yaml"):
                if pubspec.is_file() and not pubspec.is_symlink():
                    original = pubspec.read_text()
                    stripped = re.sub(
                        r"(?m)^[ \t]{2}integration_test:[ \t]*(?:#.*)?\n(?:[ \t]{4}.*(?:\n|$))*",
                        "",
                        original,
                    )
                    if stripped != original:
                        pubspec.write_text(stripped)
        if template := os.getenv("EXPORT_PRESETS_TEMPLATE", "").strip():
            presets = target_project / "export_presets.cfg"
            if not presets.is_file():
                shutil.copyfile(inside(target_project, template), presets)
        env_lines = [line for line in (os.getenv("ENV_FILE_VARS", "") + "\n" + os.getenv("ENV_FILE_SECRETS", "")).splitlines()
                     if line.strip()]
        if env_lines:
            write_secret(copy / ".env", ("\n".join(env_lines) + "\n").encode())
        yield copy, target_project, scratch


def parse_lockfile_versions(path):
    if not path.is_file():
        return {}
    versions = {}
    in_packages = False
    current = None
    for line in path.read_text().splitlines():
        if re.match(r"^\S", line):
            in_packages = line.strip() == "packages:"
            current = None
            continue
        if not in_packages:
            continue
        if match := re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line):
            current = match[1]
        elif current and (match := re.match(r'^    version:\s*"([^"]+)"\s*$', line)):
            versions[current] = match[1]
    return versions


def clean_build_env(env=None):
    return clean_env(env)


def flutter_dependencies(root, project, env):
    safe_env = clean_build_env(env)
    before_versions = parse_lockfile_versions(project / "pubspec.lock") if os.getenv("STRIP_INTEGRATION_TEST") == "true" else {}
    if os.getenv("ENABLE_SWIFT_PACKAGE_MANAGER") == "true":
        invoke("flutter", "config", "--enable-swift-package-manager", cwd=project, env=safe_env)
    for name in os.getenv("SHARED_PACKAGES", "").splitlines():
        if name.strip():
            invoke("flutter", "pub", "get", cwd=inside(root, name.strip()), env=safe_env)
    invoke("flutter", "pub", "get", cwd=project, env=safe_env)
    if before_versions:
        after_versions = parse_lockfile_versions(project / "pubspec.lock")
        for package_name, after_ver in after_versions.items():
            if package_name in before_versions and before_versions[package_name] != after_ver:
                raise ReleaseError(f"Retained package version drifted after strip: {package_name}")
    if os.getenv("RUN_BUILD_RUNNER") == "true":
        invoke("dart", "run", "build_runner", "build", "--delete-conflicting-outputs", cwd=project, env=safe_env)
    if pre_cmd := os.getenv("PRE_BUILD_COMMAND", "").strip():
        invoke(*shlex.split(pre_cmd), cwd=project, env=safe_env)


def flutter_build(platform, version, build, *, config_only=False):
    target = "ios" if platform == "ios" and config_only else ("appbundle" if platform == "android" else "ipa")
    defines = [f"--dart-define={value}" for value in os.getenv("DART_DEFINES", "").splitlines() if value]
    args = ["flutter", "build", target]
    if config_only:
        args.append("--config-only")
    args.extend(["--release", "--no-pub", "--build-name", version, "--build-number", str(build), *defines])
    return args


def android_signing(scratch):
    key = scratch / "upload.keystore"
    write_secret(key, base64.b64decode(os.environ["ANDROID_KEYSTORE_BASE64"], validate=True))
    lines = os.environ["ANDROID_KEYSTORE_PROPERTIES"].splitlines()
    properties = {name.strip(): value.strip() for line in lines if not line.lstrip().startswith(("#", "!"))
                  for name, separator, value in [line.partition("=")] if separator}
    for name in ("storePassword", "keyPassword", "keyAlias"):
        if not properties.get(name):
            raise ReleaseError("Missing Android keystore property: " + name)
    env = clean_build_env(os.environ)
    return key, lines, properties, env


def _escape_properties_value(value):
    return str(value).replace("\\", "\\\\")


def prepare_isolated_gradle_user_home(scratch, isolated_home, cache_root, dedicated_home=None):
    if "\n" in str(isolated_home) or "\r" in str(isolated_home):
        raise ReleaseError("Isolated Gradle home path contains disallowed newline")
    if dedicated_home:
        gradle_user_home = Path(dedicated_home).expanduser().resolve()
        if gradle_user_home == (Path.home() / ".gradle").resolve():
            raise ReleaseError("Dedicated Gradle home must not be ~/.gradle")
        gradle_user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(gradle_user_home, 0o700)
        for subdir in ("caches", "wrapper"):
            real_dir = gradle_user_home / subdir
            if real_dir.is_symlink() or (real_dir.exists() and not real_dir.is_dir()):
                real_dir.unlink()
            real_dir.mkdir(parents=True, exist_ok=True)
        for stale in ("gradle.properties", "init.gradle", "init.gradle.kts", "init.d"):
            target = gradle_user_home / stale
            if target.is_symlink() or target.is_file():
                target.unlink()
            elif target.is_dir():
                shutil.rmtree(target)
    else:
        gradle_user_home = scratch / "gradle-user-home"
        gradle_user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(gradle_user_home, 0o700)
        resolved_cache = Path(cache_root).expanduser().resolve()
        # Keep caches as a real directory: Gradle 9.3.1 Kotlin DSL compilation
        # fails on a cold cache when GRADLE_USER_HOME/caches is symlinked.
        caches_dir = gradle_user_home / "caches"
        if caches_dir.is_symlink() or (caches_dir.exists() and not caches_dir.is_dir()):
            caches_dir.unlink()
        caches_dir.mkdir(parents=True, exist_ok=True)
        wrapper_target = resolved_cache / "wrapper"
        wrapper_target.mkdir(parents=True, exist_ok=True)
        wrapper_link = gradle_user_home / "wrapper"
        if wrapper_link.is_symlink() or wrapper_link.exists():
            if wrapper_link.is_symlink() or wrapper_link.is_file():
                wrapper_link.unlink()
            else:
                shutil.rmtree(wrapper_link)
        wrapper_link.symlink_to(wrapper_target, target_is_directory=True)
    # Isolate GRADLE_USER_HOME from ~/.gradle/gradle.properties and ~/.gradle/init.d.
    write_secret(
        gradle_user_home / "gradle.properties",
        (
            "org.gradle.daemon=false\n"
            f"systemProp.user.home={_escape_properties_value(isolated_home)}\n"
        ).encode("utf-8"),
    )
    return gradle_user_home


def _detect_memory_limit_bytes():
    limits = []
    for cg_path in (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")):
        if cg_path.is_file():
            try:
                raw = cg_path.read_text().strip()
                if raw and raw != "max":
                    val = int(raw)
                    if 0 < val < (1 << 60):
                        limits.append(val)
            except (OSError, ValueError):
                pass
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            if match := re.search(r"(?m)^MemTotal:\s*(\d+)\s*kB$", meminfo.read_text()):
                limits.append(int(match[1]) * 1024)
        except (OSError, ValueError):
            pass
    return min(limits) if limits else None


def _parse_jvm_size_mb(size_text):
    match = re.fullmatch(r"(\d+)([kmgKMG]?)", size_text.strip())
    if not match:
        return None
    amount = int(match[1])
    unit = match[2].lower()
    if unit == "":
        return amount // (1024 * 1024)
    if unit == "k":
        return amount // 1024
    if unit == "m":
        return amount
    if unit == "g":
        return amount * 1024
    return None


def _clamp_jvm_args(tokens):
    clamped = []
    has_xmx = False
    for tok in tokens:
        if tok in ("-XX:+HeapDumpOnOutOfMemoryError", "-XX:+ExitOnOutOfMemoryError"):
            continue
        if tok.startswith("-Dkotlin.daemon.jvm.options=") or tok.startswith("-Dkotlin.daemon.options="):
            continue
        if tok.startswith("-Xmx"):
            mb = _parse_jvm_size_mb(tok[4:])
            clamped.append("-Xmx4096m" if (mb is not None and mb > 4096) else tok)
            has_xmx = True
        elif tok.startswith("-XX:MaxMetaspaceSize="):
            mb = _parse_jvm_size_mb(tok.split("=", 1)[1])
            clamped.append("-XX:MaxMetaspaceSize=640m" if (mb is not None and mb > 640) else tok)
        elif tok.startswith("-XX:ReservedCodeCacheSize="):
            mb = _parse_jvm_size_mb(tok.split("=", 1)[1])
            clamped.append("-XX:ReservedCodeCacheSize=192m" if (mb is not None and mb > 192) else tok)
        else:
            clamped.append(tok)
    if not has_xmx:
        clamped.append("-Xmx4096m")
    clamped.extend([
        "-XX:+ExitOnOutOfMemoryError",
        "-Dkotlin.daemon.jvm.options=-Xmx768m,-XX:MaxMetaspaceSize=256m,-XX:ReservedCodeCacheSize=128m",
        "-Dkotlin.daemon.options=autoshutdownIdleSeconds=15",
    ])
    return clamped


def patch_gradle_properties(path, isolated_home, memory_limit_bytes=None):
    if "\n" in str(isolated_home) or "\r" in str(isolated_home):
        raise ReleaseError("Isolated Gradle home path contains disallowed newline")
    limit = _detect_memory_limit_bytes() if memory_limit_bytes is None else memory_limit_bytes
    constrained = limit is not None and limit <= 10 * 1024 * 1024 * 1024
    lines = path.read_text().splitlines() if path.is_file() else []
    updated = []
    found_jvmargs = False
    found_daemon = False
    user_home_prop = f"-Duser.home={isolated_home}"
    # Gradle ignores org.gradle.jvmargs -Duser.home when org.gradle.daemon=false;
    # systemProp.user.home sets System.getProperty("user.home") in the launcher JVM.
    system_prop_line = f"systemProp.user.home={_escape_properties_value(isolated_home)}"
    for line in lines:
        stripped = line.lstrip()
        is_comment = stripped.startswith(("#", "!"))
        if not is_comment and re.match(r"\s*org\.gradle\.daemon\s*=", line):
            updated.append("org.gradle.daemon=false")
            found_daemon = True
        elif not is_comment and re.match(r"\s*systemProp\.user\.home\s*=", line):
            continue
        elif constrained and not is_comment and re.match(
            r"\s*(?:kotlin\.daemon\.jvmargs|org\.gradle\.parallel|org\.gradle\.workers\.max)\s*=", line
        ):
            continue
        elif not is_comment and re.match(r"\s*org\.gradle\.jvmargs\s*=", line):
            _, _, value = line.partition("=")
            tokens = [t for t in shlex.split(value) if not t.startswith("-Duser.home=")]
            if constrained:
                tokens = _clamp_jvm_args(tokens)
            tokens.append(user_home_prop)
            updated.append("org.gradle.jvmargs=" + " ".join(tokens))
            found_jvmargs = True
        else:
            updated.append(line)
    if not found_daemon:
        updated.append("org.gradle.daemon=false")
    if not found_jvmargs:
        tokens = _clamp_jvm_args([]) if constrained else []
        tokens.append(user_home_prop)
        updated.append("org.gradle.jvmargs=" + " ".join(tokens))
    if constrained:
        updated.extend([
            "kotlin.daemon.jvmargs=-Xmx768m -XX:MaxMetaspaceSize=256m -XX:ReservedCodeCacheSize=128m",
            "org.gradle.parallel=false",
            "org.gradle.workers.max=2",
        ])
    updated.append(system_prop_line)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(updated) + "\n")


def sdk_major_for_developer_dir(developer_dir=None):
    env = clean_build_env()
    if developer_dir:
        env["DEVELOPER_DIR"] = str(developer_dir)
    try:
        raw = run(["xcrun", "--sdk", "iphoneos", "--show-sdk-version"], env=env).decode().strip()
    except FileNotFoundError as error:
        raise ReleaseError("xcrun is unavailable to inspect installed iOS SDK") from error
    match = re.match(r"^(\d+)", raw)
    if not match:
        raise ReleaseError(f"Unrecognized iOS SDK version: {raw!r}")
    return int(match[1]), raw


def _xcode_sort_key(sdk_version_str, path):
    parts = [int(p) for p in re.findall(r"\d+", sdk_version_str)]
    return (tuple(parts), str(path))


def select_ios_developer_dir(min_major, applications_dir=Path("/Applications")):
    if min_major <= 0:
        return None
    try:
        current_major, _ = sdk_major_for_developer_dir()
    except ReleaseError:
        current_major = -1
    if current_major >= min_major:
        return None
    candidates = []
    if applications_dir.is_dir():
        for app in applications_dir.glob("Xcode*.app"):
            dev = app / "Contents/Developer"
            if dev.is_dir():
                try:
                    major, raw = sdk_major_for_developer_dir(dev)
                except ReleaseError:
                    continue
                if major >= min_major:
                    candidates.append((_xcode_sort_key(raw, dev), dev))
    if not candidates:
        raise ReleaseError(f"Installed iOS SDK is below required minimum iOS {min_major} SDK")
    candidates.sort(key=lambda entry: entry[0], reverse=True)
    return str(candidates[0][1])


def select_xcode():
    min_major = int(os.getenv("MIN_IOS_SDK_MAJOR") or "26")
    selected = select_ios_developer_dir(min_major)
    if selected and (github_env := os.getenv("GITHUB_ENV", "").strip()):
        with Path(github_env).open("a") as stream:
            stream.write(f"DEVELOPER_DIR={selected}\n")
    env = clean_build_env()
    if selected:
        env["DEVELOPER_DIR"] = selected
    invoke("xcodebuild", "-version", env=env)
    invoke("xcrun", "--sdk", "iphoneos", "--show-sdk-version", env=env)


def parse_ios_build_settings(raw):
    settings = []
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        key, sep, value = stripped.partition("=")
        key = key.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ReleaseError(f"Invalid iOS build setting {line!r}")
        if key in FORBIDDEN_IOS_BUILD_SETTINGS:
            raise ReleaseError(f"iOS build setting {key} is managed by release signing")
        settings.append(f"{key}={value.strip()}")
    return settings


def build_android(engine, root, project, scratch, output, version, build):
    key, lines, signing, env = android_signing(scratch)
    certificate = run(["keytool", "-list", "-v", "-keystore", str(key), "-alias", signing["keyAlias"],
                       "-storepass:env", "RELEASE_KEYSTORE_PASSWORD", "-J-Duser.language=en",
                       "-J-Duser.country=US"],
                      env={**env, "RELEASE_KEYSTORE_PASSWORD": signing["storePassword"]}).decode()
    fingerprint = re.search(r"SHA256:\s*([0-9A-F:]+)", certificate)
    if not fingerprint:
        raise ReleaseError("Could not read the upload key certificate SHA-256 fingerprint")
    (output / "android-fingerprint.txt").write_text(fingerprint[1] + "\n")
    if engine == "flutter":
        filename = os.getenv("KEYSTORE_PROPERTIES_FILENAME") or "key.properties"
        payload = ("\n".join(line for line in lines if not re.match(r"\s*storeFile\s*=", line))
                   + "\nstoreFile=" + str(key) + "\n").encode()
        key_props = project / "android/key.properties"
        key_props.unlink(missing_ok=True)
        write_secret(key_props, payload)
        isolated_home = scratch / "gradle-home"
        isolated_home.mkdir(parents=True, exist_ok=True)
        isolated_props = inside(isolated_home, filename)
        isolated_props.parent.mkdir(parents=True, exist_ok=True)
        write_secret(isolated_props, payload)
        cache_root = Path(env.get("GRADLE_USER_HOME") or (Path.home() / ".gradle")).expanduser().resolve()
        dedicated_home = os.getenv("ARCSMITHS_ISOLATED_GRADLE_HOME", "").strip() or None
        gradle_user_home = prepare_isolated_gradle_user_home(
            scratch, isolated_home, cache_root, dedicated_home=dedicated_home
        )
        env["GRADLE_USER_HOME"] = str(gradle_user_home)
        existing_opts = [
            tok for tok in shlex.split(env.get("GRADLE_OPTS", ""))
            if not tok.startswith("-Duser.home=")
        ]
        existing_opts.extend(["-Dorg.gradle.daemon=false", f"-Duser.home={isolated_home}"])
        env["GRADLE_OPTS"] = " ".join(shlex.quote(tok) for tok in existing_opts)
        patch_gradle_properties(project / "android/gradle.properties", isolated_home)
        google = os.getenv("ANDROID_GOOGLE_SERVICES_JSON")
        if google:
            path = project / "android/app/google-services.json"
            path.unlink(missing_ok=True)
            write_secret(path, google.encode())
        flutter_dependencies(root, project, env)
        invoke(*flutter_build("android", version, build), cwd=project, env=env)
        bundle = project / "build/app/outputs/bundle/release/app-release.aab"
        mapping = project / "build/app/outputs/mapping/release/mapping.txt"
        shutil.copyfile(bundle, output / "release.aab")
        if mapping.is_file():
            shutil.copyfile(mapping, output / "mapping.txt")
    else:
        name = os.environ["ANDROID_PRESET"]
        if signing["storePassword"] != signing["keyPassword"]:
            raise ReleaseError("Godot requires the keystore and signing key passwords to match")
        env.update(GODOT_ANDROID_KEYSTORE_RELEASE_PATH=str(key),
                   GODOT_ANDROID_KEYSTORE_RELEASE_USER=signing["keyAlias"],
                   GODOT_ANDROID_KEYSTORE_RELEASE_PASSWORD=signing["storePassword"])
        invoke("godot", "--headless", "--path", project, "--editor", "--import", cwd=project, env=env)
        preset(project / "export_presets.cfg", name, {
            "version/name": version, "version/code": build,
            "package/unique_name": os.environ["ANDROID_PACKAGE"],
            "gradle_build/use_gradle_build": True, "gradle_build/export_format": 1,
            "keystore/release": "", "keystore/release_user": "", "keystore/release_password": "",
        })
        invoke("godot", "--headless", "--path", project, "--install-android-build-template",
               "--export-release", name, output / "release.aab", cwd=project, env=env)


def ios_archive(engine, project, scratch, version, build):
    safe_env = clean_build_env(os.environ)
    min_sdk_major = int(os.getenv("MIN_IOS_SDK_MAJOR") or "26")
    if selected_dev_dir := select_ios_developer_dir(min_sdk_major):
        safe_env["DEVELOPER_DIR"] = selected_dev_dir
    extra_settings = parse_ios_build_settings(os.getenv("IOS_BUILD_SETTINGS", ""))
    profile = os.environ["RELEASE_PROFILE_UUID"]
    profile_name = os.getenv("RELEASE_PROFILE_NAME") or profile
    cert = os.getenv("RELEASE_CERT_SHA1") or "Apple Distribution"
    archive = scratch / "release.xcarchive"
    signing = {"CODE_SIGN_STYLE": "Manual", "CODE_SIGN_IDENTITY": cert,
               "DEVELOPMENT_TEAM": os.environ["APPLE_TEAM_ID"], "PROVISIONING_PROFILE": profile,
               "PROVISIONING_PROFILE_SPECIFIER": profile_name}
    if engine == "flutter":
        invoke(*flutter_build("ios", version, build, config_only=True), "--no-codesign", cwd=project, env=safe_env)
        invoke("ruby", "-r", "xcodeproj", "-r", "json", "-e", """
          project = Xcodeproj::Project.open('ios/Runner.xcodeproj')
          target = project.targets.find { |entry| entry.name == 'Runner' }
          attrs = (project.root_object.attributes['TargetAttributes'] ||= {})
          target_attrs = (attrs[target.uuid] ||= {})
          target_attrs['ProvisioningStyle'] = 'Manual'
          target_attrs['DevelopmentTeam'] = JSON.parse(ARGV.fetch(0)).fetch('DEVELOPMENT_TEAM')
          config = target.build_configurations.find { |entry| entry.name == 'Release' }
          signing = JSON.parse(ARGV.fetch(0))
          config.build_settings.delete_if { |key, _| signing.key?(key.split('[').first) }
          config.build_settings.update(signing)
          project.save
        """, json.dumps(signing), cwd=project, env=safe_env)
        container = ["-workspace", "ios/Runner.xcworkspace"] if (project / "ios/Runner.xcworkspace").is_dir() else [
            "-project", "ios/Runner.xcodeproj"]
        command = [*container, "-scheme", "Runner",
                   f"FLUTTER_BUILD_NAME={version}", f"FLUTTER_BUILD_NUMBER={build}"]
    else:
        name = os.environ["IOS_PRESET"]
        project_godot = (project / "project.godot").read_text() if (project / "project.godot").is_file() else ""
        app_match = re.search(r'(?m)^config/name="([^"]+)"$', project_godot)
        app_name = re.sub(r"[^A-Za-z0-9._-]+", "", app_match[1]) if app_match else "Game"
        app_name = app_name or "Game"
        preset(project / "export_presets.cfg", name, {
            "application/bundle_identifier": os.environ["IOS_BUNDLE_ID"],
            "application/app_store_team_id": os.environ["APPLE_TEAM_ID"],
            "application/provisioning_profile_uuid_release": profile,
            "application/code_sign_identity_release": cert,
            "application/export_project_only": True,
            "application/short_version": version, "application/version": str(build),
        })
        invoke("godot", "--headless", "--path", project, "--editor", "--import", cwd=project, env=safe_env)
        if pre_ios := os.getenv("PRE_IOS_EXPORT_COMMAND", "").strip():
            invoke(*shlex.split(pre_ios), cwd=project, env=safe_env)
        export_out = scratch / f"{app_name}.xcodeproj"
        if ios_cmd := os.getenv("IOS_EXPORT_COMMAND", "").strip():
            tokens = [str(export_out) if token == "$EXPORT_OUTPUT" else token for token in shlex.split(ios_cmd)]
            invoke(*tokens, cwd=project, env={**safe_env, "EXPORT_OUTPUT": str(export_out)})
        else:
            invoke("godot", "--headless", "--path", project, "--export-release", name, export_out, cwd=project, env=safe_env)
        projects = sorted(scratch.glob("*.xcodeproj"))
        if len(projects) != 1:
            raise ReleaseError("Expected exactly one exported Xcode project")
        xcodeproj = projects[0]
        scheme = xcodeproj.stem
        if post_ios := os.getenv("POST_IOS_EXPORT_COMMAND", "").strip():
            info_plist = xcodeproj.parent / scheme / f"{scheme}-Info.plist"
            if not info_plist.is_file():
                matches = sorted(xcodeproj.parent.glob("*-Info.plist")) + sorted(xcodeproj.parent.glob("*/*-Info.plist"))
                if len(matches) != 1:
                    raise ReleaseError("Expected exported iOS Info.plist for post-export hook")
                info_plist = matches[0]
            tokens = [str(info_plist) if token == "$EXPORT_INFO_PLIST" else token for token in shlex.split(post_ios)]
            invoke(*tokens, cwd=project, env={**safe_env, "EXPORT_INFO_PLIST": str(info_plist)})
        command = ["-project", xcodeproj, "-scheme", scheme, "-sdk", "iphoneos",
                   *[f"{key}={value}" for key, value in signing.items()]]
    invoke("xcodebuild", *command, *extra_settings, "-configuration", "Release",
           "-destination", "generic/platform=iOS", "-archivePath", archive, "archive",
           cwd=project, env=safe_env)


def build_artifact(engine, platform, project, output, plan_dir):
    release = json.loads((plan_dir / "plan.json").read_text())
    version, build = release["marketing_version"], release["build_number"]
    output.mkdir(parents=True, exist_ok=True)
    with build_tree(project) as (root, project, scratch):
        if platform == "android":
            build_android(engine, root, project, scratch, output, version, build)
        else:
            if engine == "flutter":
                flutter_dependencies(root, project, os.environ)
            export = scratch / "export"
            script("asc_release.py", "archive", "--bundle-id", os.environ["IOS_BUNDLE_ID"],
                   "--archive", scratch / "release.xcarchive", "--output", export,
                   "--profile-name", os.getenv("IOS_PROFILE_NAME", ""), "--",
                   sys.executable, __file__, "ios-archive", engine, project, scratch, version, build)
            packages = list(export.glob("*.ipa"))
            if len(packages) != 1:
                raise ReleaseError("Expected exactly one exported IPA")
            shutil.copyfile(packages[0], output / "release.ipa")


def store(action, platform, output, plan_dir, project=None):
    release = json.loads((plan_dir / "plan.json").read_text())
    common = ["--forbid-integration-test"] if os.getenv("STRIP_INTEGRATION_TEST") == "true" else []
    default_branch = os.getenv("DEFAULT_BRANCH", "").strip()
    allowed_refs = {f"refs/heads/{default_branch}"} if default_branch else {"refs/heads/master", "refs/heads/main"}
    if action == "submit":
        dry_run = os.getenv("DRY_RUN") == "true" or os.getenv("GITHUB_REF") not in allowed_refs
        if dry_run:
            common.append("--dry-run")
        else:
            verify_release_head(project or Path.cwd())
        if os.getenv("SUBMIT_TO_PRODUCTION") != "true":
            common.append("--no-submit-to-production")
        screenshots = plan_dir / "screenshots/framed.json"
        if screenshots.is_file():
            common.extend(["--screenshots", screenshots])
    if platform == "android":
        common.extend(["--fingerprint", (output / "android-fingerprint.txt").read_text().strip(),
                       "--package", os.environ["ANDROID_PACKAGE"],
                       "--version-name", release["marketing_version"],
                       "--version-code", str(release["build_number"])])
        if action == "submit":
            common.extend(["--notes", plan_dir / "play-notes.txt"])
            if (output / "mapping.txt").is_file():
                common.extend(["--mapping", output / "mapping.txt"])
        script("play_release.py", action, output / "release.aab", *common)
    else:
        if action == "submit":
            common.extend(["--app-id", os.environ["APPLE_APP_ID"], "--notes", plan_dir / "apple-notes.txt"])
        if os.getenv("REQUIRE_PRODUCTION_APNS") == "true":
            common.append("--require-production-apns")
        for key, value in parse_key_value_items(os.getenv("IOS_REQUIRED_INFO_PLIST", "").splitlines()):
            common.extend(["--require-info-plist", f"{key}={value}"])
        script("asc_release.py", action, output / "release.ipa", "--bundle-id", os.environ["IOS_BUNDLE_ID"],
               "--marketing-version", release["marketing_version"], "--build-number",
               release["build_number"], *common)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=[
        "plan", "build", "verify", "submit", "media", "media-key", "ios-archive", "select-xcode",
    ])
    parser.add_argument("engine", choices=["flutter", "godot"])
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args()
    project, output = args.project.resolve(), args.output.resolve()
    if args.action in {"plan", "build", "media", "media-key"}:
        source = Path("source").resolve()
        if not project.is_relative_to(source):
            raise ReleaseError("Working directory must stay inside the checked-out source")
    if args.action == "select-xcode":
        select_xcode()
    elif args.action == "ios-archive":
        version, build = args.extra
        ios_archive(args.engine, project, output, version, build)
    elif args.action == "plan":
        plan(args.engine, project, output)
    elif args.action == "media":
        media(project, output)
    elif args.action == "media-key":
        print(media_cache_key(project))
    else:
        platform, plan_dir = args.extra
        plan_dir = Path(plan_dir).resolve()
        if args.action == "build":
            build_artifact(args.engine, platform, project, output, plan_dir)
        else:
            store(args.action, platform, output, plan_dir, project=project)


if __name__ == "__main__":
    cli(main)

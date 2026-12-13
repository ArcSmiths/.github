import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import select_runner as router  # noqa: E402


def runner(name: str, label: str, *, busy: bool = False, status: str = "online") -> dict:
    return {
        "name": name,
        "status": status,
        "busy": busy,
        "labels": [{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": label}],
    }


class SelectRunnerTests(unittest.TestCase):
    def setUp(self):
        self.jobs = router.parse_jobs(
            "deno:ci:4vcpu,accounts:ci:4vcpu,consumer:ci:2vcpu,syntax:ci:2vcpu,db:e2e:4vcpu"
        )
        self.bs = dict(router.DEFAULT_BLACKSMITH)

    def test_static_mode_ignores_network_and_uses_defaults(self):
        with patch.object(router, "fetch_group_runners", side_effect=AssertionError("should not call API")):
            selected, free_ci, free_e2e, mode, warn = router.select_runners(
                jobs=self.jobs,
                overflow_enabled=False,
                event_name="pull_request",
                flex_on_schedule=True,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci='"ubuntu-latest"',
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="ArcSmiths",
                group_name="arcsmiths-ci",
                env={"ARCSMITHS_RUNNER_READ_APP_ID": "123"},
            )
        self.assertEqual(mode, "static")
        self.assertIsNone(warn)
        self.assertEqual((free_ci, free_e2e), (0, 0))
        self.assertEqual(selected["deno"], '"ubuntu-latest"')
        self.assertEqual(selected["db"], router.DEFAULT_AX42_E2E)

    def test_dynamic_split_consumes_exact_free_slots_without_stampede(self):
        fleet = [
            runner("pve-1-s1", "arcsmiths-ci", busy=False),
            runner("pve-1-s2", "arcsmiths-ci", busy=True),
            runner("pve-1-s3", "arcsmiths-e2e", busy=False),
            runner("pve-2-s1", "arcsmiths-ci", busy=False),
            runner("pve-2-s2", "arcsmiths-ci", busy=True),
            runner("pve-2-s3", "arcsmiths-e2e", busy=True),
        ]
        with patch.object(router, "fetch_group_runners", return_value=fleet):
            selected, free_ci, free_e2e, mode, warn = router.select_runners(
                jobs=self.jobs,
                overflow_enabled=True,
                event_name="pull_request",
                flex_on_schedule=True,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci=router.DEFAULT_AX42_CI,
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="ArcSmiths",
                group_name="arcsmiths-ci",
                env={},
            )
        self.assertEqual(mode, "dynamic")
        self.assertIsNone(warn)
        self.assertEqual((free_ci, free_e2e), (2, 1))
        self.assertEqual(selected["deno"], router.DEFAULT_AX42_CI)
        self.assertEqual(selected["accounts"], router.DEFAULT_AX42_CI)
        self.assertEqual(selected["consumer"], '"blacksmith-2vcpu-ubuntu-2404"')
        self.assertEqual(selected["syntax"], '"blacksmith-2vcpu-ubuntu-2404"')
        self.assertEqual(selected["db"], router.DEFAULT_AX42_E2E)

    def test_full_saturation_or_offline_routes_everything_to_blacksmith(self):
        fleet = [
            runner("pve-1-s1", "arcsmiths-ci", busy=True),
            runner("pve-1-s3", "arcsmiths-e2e", status="offline", busy=False),
        ]
        with patch.object(router, "fetch_group_runners", return_value=fleet):
            selected, free_ci, free_e2e, mode, _ = router.select_runners(
                jobs=self.jobs,
                overflow_enabled=True,
                event_name="schedule",
                flex_on_schedule=True,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci=router.DEFAULT_AX42_CI,
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="ArcSmiths",
                group_name="arcsmiths-ci",
                env={},
            )
        self.assertEqual(mode, "dynamic")
        self.assertEqual((free_ci, free_e2e), (0, 0))
        self.assertEqual(selected["deno"], '"blacksmith-4vcpu-ubuntu-2404;scheduling=flex"')
        self.assertEqual(selected["consumer"], '"blacksmith-2vcpu-ubuntu-2404;scheduling=flex"')
        self.assertEqual(selected["db"], '"blacksmith-4vcpu-ubuntu-2404;scheduling=flex"')

    def test_no_credentials_falls_back_to_static_defaults(self):
        selected, _, _, mode, warn = router.select_runners(
            jobs=self.jobs,
            overflow_enabled=True,
            event_name="push",
            flex_on_schedule=False,
            ax42_ci=router.DEFAULT_AX42_CI,
            ax42_e2e=router.DEFAULT_AX42_E2E,
            default_ci=router.DEFAULT_AX42_CI,
            default_e2e=router.DEFAULT_AX42_E2E,
            blacksmith_sizes=self.bs,
            org="ArcSmiths",
            group_name="arcsmiths-ci",
            env={},
        )
        self.assertEqual(mode, "static-no-token")
        self.assertIn("credentials", warn)
        self.assertEqual(selected["deno"], router.DEFAULT_AX42_CI)

    def test_api_error_fails_open_to_blacksmith(self):
        with patch.object(router, "fetch_group_runners", side_effect=RuntimeError("timeout")):
            selected, _, _, mode, warn = router.select_runners(
                jobs=self.jobs,
                overflow_enabled=True,
                event_name="push",
                flex_on_schedule=True,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci=router.DEFAULT_AX42_CI,
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="ArcSmiths",
                group_name="arcsmiths-ci",
                env={},
            )
        self.assertEqual(mode, "fallback-blacksmith")
        self.assertIn("RuntimeError", warn)
        self.assertEqual(selected["deno"], '"blacksmith-4vcpu-ubuntu-2404"')
        self.assertEqual(selected["db"], '"blacksmith-4vcpu-ubuntu-2404"')

    def test_pat_env_is_ignored_without_app_credentials(self):
        selected, _, _, mode, warn = router.select_runners(
            jobs=self.jobs,
            overflow_enabled=True,
            event_name="push",
            flex_on_schedule=False,
            ax42_ci=router.DEFAULT_AX42_CI,
            ax42_e2e=router.DEFAULT_AX42_E2E,
            default_ci=router.DEFAULT_AX42_CI,
            default_e2e=router.DEFAULT_AX42_E2E,
            blacksmith_sizes=self.bs,
            org="ArcSmiths",
            group_name="arcsmiths-ci",
            env={"ARCSMITHS_RUNNER_READ_TOKEN": "ghp_should_be_ignored"},
        )
        self.assertEqual(mode, "static-no-token")
        self.assertIn("credentials", warn)
        self.assertEqual(selected["deno"], router.DEFAULT_AX42_CI)

    def test_invalid_org_or_app_ids_are_rejected(self):
        with self.assertRaises(router.RouterError):
            router.select_runners(
                jobs=self.jobs,
                overflow_enabled=True,
                event_name="push",
                flex_on_schedule=False,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci=router.DEFAULT_AX42_CI,
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="../bad/org",
                group_name="arcsmiths-ci",
                env={},
            )

        with patch.object(router, "_api_request", side_effect=AssertionError("should not call API")):
            selected, _, _, mode, warn = router.select_runners(
                jobs=self.jobs,
                overflow_enabled=True,
                event_name="push",
                flex_on_schedule=False,
                ax42_ci=router.DEFAULT_AX42_CI,
                ax42_e2e=router.DEFAULT_AX42_E2E,
                default_ci=router.DEFAULT_AX42_CI,
                default_e2e=router.DEFAULT_AX42_E2E,
                blacksmith_sizes=self.bs,
                org="ArcSmiths",
                group_name="arcsmiths-ci",
                env={
                    "ARCSMITHS_RUNNER_READ_APP_ID": "123",
                    "ARCSMITHS_RUNNER_READ_APP_INSTALLATION_ID": "../456",
                    "ARCSMITHS_RUNNER_READ_APP_KEY": "pem",
                },
            )
        self.assertEqual(mode, "fallback-blacksmith")
        self.assertIn("RuntimeError", warn)

    def test_post_sends_json_body_and_verifies_app_token_permissions(self):
        seen_requests = []

        class FakeResp(io.BytesIO):
            def __init__(self, status: int, body: dict):
                super().__init__(json.dumps(body).encode("utf-8"))
                self.status = status

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        def fake_urlopen(req, timeout=5.0):
            seen_requests.append(
                (req.get_method(), req.full_url, req.data, {k.lower(): v for k, v in req.header_items()})
            )
            if req.get_method() == "POST":
                return FakeResp(
                    201,
                    {"token": "ghs_bad_scope", "permissions": {"organization_self_hosted_runners": "write"}},
                )
            return FakeResp(204, {})

        with patch.object(router, "_build_app_jwt", return_value="jwt"), patch.object(
            router.urllib.request, "urlopen", side_effect=fake_urlopen
        ):
            with self.assertRaisesRegex(RuntimeError, "unexpected permissions"):
                router.resolve_read_token(
                    {
                        "ARCSMITHS_RUNNER_READ_APP_ID": "123",
                        "ARCSMITHS_RUNNER_READ_APP_INSTALLATION_ID": "456",
                        "ARCSMITHS_RUNNER_READ_APP_KEY": "pem",
                    }
                )
        post_req = seen_requests[0]
        self.assertEqual(post_req[0], "POST")
        self.assertEqual(post_req[2], b"{}")
        self.assertEqual(post_req[3]["content-type"], "application/json")
        self.assertEqual(post_req[3]["content-length"], "2")
        self.assertEqual(seen_requests[1][0], "DELETE")
        self.assertTrue(seen_requests[1][1].endswith("/installation/token"))

    def test_app_token_is_always_revoked_in_finally(self):
        calls = []

        def fake_api(method, path, bearer, *, body=None, timeout=5.0):
            calls.append((method, path))
            if method == "POST":
                return 201, {
                    "token": "ghs_temp",
                    "permissions": {"organization_self_hosted_runners": "read"},
                }
            if "runner-groups?" in path:
                return 200, {"runner_groups": [{"id": 3, "name": "arcsmiths-ci"}]}
            if "runners?" in path:
                raise RuntimeError("boom")
            return 204, None

        with patch.object(router, "_build_app_jwt", return_value="jwt"), patch.object(
            router, "_api_request", side_effect=fake_api
        ):
            with self.assertRaises(RuntimeError):
                router.fetch_group_runners(
                    "ArcSmiths",
                    "arcsmiths-ci",
                    {
                        "ARCSMITHS_RUNNER_READ_APP_ID": "123",
                        "ARCSMITHS_RUNNER_READ_APP_INSTALLATION_ID": "456",
                        "ARCSMITHS_RUNNER_READ_APP_KEY": "pem",
                    },
                )
        self.assertIn(("DELETE", "/installation/token"), calls)

    def test_label_allowlist_and_github_and_json_output_cli(self):
        with self.assertRaises(router.RouterError):
            router.validate_runner_json('"bad label with spaces"')
        with self.assertRaises(router.RouterError):
            router.validate_runner_json('["line1\\nline2"]')
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.txt"
            json_file = Path(td) / "out.json"
            rc = router.main([
                "--jobs", "build:ci:2vcpu,test:e2e:8vcpu",
                "--overflow-enabled", "false",
                "--default-ci", '["self-hosted","linux","x64","arcsmiths-ci"]',
                "--default-e2e", '"blacksmith-8vcpu-ubuntu-2404"',
                "--github-output", str(out_file),
                "--json-output", str(json_file),
            ])
            self.assertEqual(rc, 0)
            lines = dict(line.split("=", 1) for line in out_file.read_text().splitlines())
            self.assertEqual(json.loads(lines["runner_build"]), ["self-hosted", "linux", "x64", "arcsmiths-ci"])
            self.assertEqual(json.loads(lines["runner_test"]), "blacksmith-8vcpu-ubuntu-2404")
            self.assertEqual(lines["mode"], "static")
            decoded = json.loads(json_file.read_text())
            self.assertEqual(decoded["runners"]["build"], ["self-hosted", "linux", "x64", "arcsmiths-ci"])
            self.assertEqual(decoded["runners"]["test"], "blacksmith-8vcpu-ubuntu-2404")


if __name__ == "__main__":
    unittest.main()

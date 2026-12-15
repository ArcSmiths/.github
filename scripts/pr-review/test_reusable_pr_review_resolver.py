import http.server
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "reusable-pr-review.yml"


def load_cfg_script() -> str:
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = wf["jobs"]["pr-code-review"]["steps"]
    cfg_step = next(s for s in steps if s.get("id") == "cfg")
    return cfg_step["run"]


class _MockLLMServer:
    def __init__(self, openai_resp: object, gemini_resp: object):
        self.openai_resp = openai_resp
        self.gemini_resp = gemini_resp
        self.calls: list[dict] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length else "{}"
                payload = json.loads(raw)
                parent.calls.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization", ""),
                        "payload": payload,
                    }
                )
                if self.path == "/openai/responses":
                    spec = parent.openai_resp
                elif self.path == "/gemini/chat/completions":
                    spec = parent.gemini_resp
                else:
                    spec = (404, {"error": {"code": "unknown_route"}})
                status, body = spec(payload) if callable(spec) else spec
                encoded = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


def parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class ReusablePrReviewResolverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg_script = load_cfg_script()

    def run_cfg(
        self,
        *,
        openai_key: str = "sk-test-openai-secret-999",
        gemini_key: str = "AIza-test-gemini-secret-888",
        provider: str = "auto",
        model: str = "",
        reasoning: str = "medium",
        openai_resp: object = (200, {"id": "resp_1"}),
        gemini_resp: object = (200, {"id": "cmpl_1"}),
    ):
        with _MockLLMServer(openai_resp, gemini_resp) as srv, tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh_output = tmp_path / "github_output"
            gh_summary = tmp_path / "github_summary"
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "OPENAI_KEY": openai_key,
                "GEMINI_KEY": gemini_key,
                "PROVIDER_INPUT": provider,
                "MODEL_INPUT": model,
                "REASONING_INPUT": reasoning,
                "OPENAI_BASE_URL": f"{srv.base_url}/openai",
                "GEMINI_BASE_URL": f"{srv.base_url}/gemini",
                "GITHUB_OUTPUT": str(gh_output),
                "GITHUB_STEP_SUMMARY": str(gh_summary),
            }
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", self.cfg_script],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            outputs = parse_github_output(gh_output)
            summary = gh_summary.read_text(encoding="utf-8") if gh_summary.is_file() else ""
            combined = proc.stdout + "\n" + proc.stderr + "\n" + summary + "\n" + json.dumps(outputs)
            if openai_key:
                self.assertNotIn(openai_key, combined)
            if gemini_key:
                self.assertNotIn(gemini_key, combined)
            return proc, outputs, summary, srv.calls

    def test_auto_uses_openai_when_healthy(self):
        proc, out, _summary, calls = self.run_cfg(provider="auto")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["enabled"], "true")
        self.assertEqual(out["provider_selected"], "openai")
        self.assertEqual(out["llm_model"], "gpt-5.4")
        self.assertEqual(out["llm_protocol"], "openai-responses")
        self.assertEqual(out["llm_extra_body"], '{"reasoning":{"effort":"medium"}}')
        self.assertEqual([c["path"] for c in calls], ["/openai/responses"])

    def test_auto_falls_back_to_gemini_on_openai_429_credit_exhausted(self):
        proc, out, summary, calls = self.run_cfg(
            provider="auto",
            openai_resp=(
                429,
                {
                    "error": {
                        "code": "credit_balance_exhausted",
                        "type": "insufficient_quota",
                        "message": "secret-leak-check You have no credits remaining.",
                    }
                },
            ),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["enabled"], "true")
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual(out["llm_model"], "gemini-3.5-flash-lite")
        self.assertEqual(out["llm_protocol"], "openai")
        self.assertEqual(out["llm_extra_body"], "{}")
        self.assertIn("::warning::", proc.stdout)
        self.assertIn("credit_balance_exhausted", proc.stdout)
        self.assertNotIn("You have no credits remaining", proc.stdout)
        self.assertIn("Gemini fallback", summary)
        self.assertEqual([c["path"] for c in calls], ["/openai/responses", "/gemini/chat/completions"])

    def test_auto_falls_back_to_gemini_on_openai_401(self):
        proc, out, _summary, calls = self.run_cfg(
            provider="auto",
            openai_resp=(401, {"error": {"code": "invalid_api_key"}}),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual(out["llm_model"], "gemini-3.5-flash-lite")
        self.assertEqual([c["path"] for c in calls], ["/openai/responses", "/gemini/chat/completions"])

    def test_auto_fails_safely_when_both_openai_and_gemini_fail(self):
        proc, out, _summary, _calls = self.run_cfg(
            provider="auto",
            openai_resp=(429, {"error": {"code": "credit_balance_exhausted"}}),
            gemini_resp=(403, [{"error": {"status": "PERMISSION_DENIED", "message": "raw message"}}]),
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(out, {})
        self.assertIn("429", proc.stdout)
        self.assertIn("403", proc.stdout)
        self.assertNotIn("raw message", proc.stdout)

    def test_auto_selects_gemini_when_openai_key_missing(self):
        proc, out, _summary, calls = self.run_cfg(provider="auto", openai_key="")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["enabled"], "true")
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual([c["path"] for c in calls], ["/gemini/chat/completions"])

    def test_auto_skips_gracefully_when_neither_key_configured(self):
        proc, out, summary, calls = self.run_cfg(provider="auto", openai_key="", gemini_key="")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["enabled"], "false")
        self.assertEqual(out["provider_selected"], "")
        self.assertIn("Configure organization or repository secret", summary)
        self.assertEqual(calls, [])

    def test_explicit_openai_does_not_silently_fallback_to_gemini(self):
        proc, _out, _summary, calls = self.run_cfg(
            provider="openai",
            openai_resp=(429, {"error": {"code": "credit_balance_exhausted"}}),
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual([c["path"] for c in calls], ["/openai/responses"])

    def test_explicit_gemini_skips_openai_probe(self):
        proc, out, _summary, calls = self.run_cfg(provider="gemini")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual([c["path"] for c in calls], ["/gemini/chat/completions"])

    def test_auto_fallback_drops_openai_model_override_for_gemini_default(self):
        proc, out, _summary, calls = self.run_cfg(
            provider="auto",
            model="gpt-5.4",
            openai_resp=(429, {"error": {"code": "credit_balance_exhausted"}}),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual(out["llm_model"], "gemini-3.5-flash-lite")
        self.assertEqual(calls[1]["payload"]["model"], "gemini-3.5-flash-lite")

    def test_auto_gemini_model_fallback_chain_skips_429_model(self):
        def gemini_handler(payload):
            if payload.get("model") == "gemini-3.5-flash-lite":
                return (429, [{"error": {"status": "RESOURCE_EXHAUSTED", "message": "quota exceeded"}}])
            return (200, {"id": "cmpl_lite2"})

        proc, out, summary, calls = self.run_cfg(
            provider="auto",
            openai_resp=(429, {"error": {"code": "credit_balance_exhausted"}}),
            gemini_resp=gemini_handler,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(out["provider_selected"], "gemini")
        self.assertEqual(out["llm_model"], "gemini-3.1-flash-lite")
        self.assertEqual(
            [(c["path"], c["payload"]["model"]) for c in calls],
            [
                ("/openai/responses", "gpt-5.4"),
                ("/gemini/chat/completions", "gemini-3.5-flash-lite"),
                ("/gemini/chat/completions", "gemini-3.1-flash-lite"),
            ],
        )
        self.assertIn("trying next fallback model", proc.stdout)
        self.assertIn("gemini-3.1-flash-lite", summary)

    def test_invalid_provider_or_reasoning_fails_fast(self):
        proc_p, _out_p, _s1, calls_p = self.run_cfg(provider="bogus")
        self.assertNotEqual(proc_p.returncode, 0)
        self.assertEqual(calls_p, [])

        proc_r, _out_r, _s2, calls_r = self.run_cfg(provider="auto", reasoning="ultra")
        self.assertNotEqual(proc_r.returncode, 0)
        self.assertEqual(calls_r, [])


if __name__ == "__main__":
    unittest.main()

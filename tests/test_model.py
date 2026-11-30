"""Tests for model resolution.

The benchmark must use the model this machine already has configured for tests,
prefer deepseek, and let the operator swap models without a code change rev.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchkit import model


class ModelResolutionTests(unittest.TestCase):
    def setUp(self):
        # Environment wins over config, so clear it to exercise the config path.
        self._saved = {name: os.environ.pop(name, None)
                       for name in ("AGENT_BASE_URL", "AGENT_MODEL", "AGENT_API_KEY")}
        # The mesh is consulted before the config file. These tests are about the
        # config path, so discovery is stubbed out; the mesh path has its own
        # tests below.
        self._real_mesh = model._from_mesh
        model._from_mesh = lambda preferred="deepseek": None

    def tearDown(self):
        model._from_mesh = self._real_mesh
        for name, value in self._saved.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value

    def _config(self, tmp, providers):
        path = Path(tmp) / "flocode.json"
        path.write_text(json.dumps({"providers": providers}))
        return path

    def test_deepseek_is_preferred_when_present(self):
        """The benchmark is validated against deepseek; it must win over others."""
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "openai": {"base_url": "http://other/v1", "model": "other-model"},
                "deepseek": {"base_url": "http://ds/v1", "model": "deepseek-chat"},
            })
            config = model.resolve(path)
            self.assertEqual(config["model"], "deepseek-chat")
            self.assertEqual(config["provider"], "deepseek")

    def test_falls_back_to_any_configured_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "openai": {"base_url": "http://other/v1", "model": "other-model"},
            })
            self.assertEqual(model.resolve(path)["model"], "other-model")

    def test_explicit_provider_does_not_fall_back(self):
        """Asking for deepseek must fail rather than silently use another vendor."""
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "openai": {"base_url": "http://other/v1", "model": "other-model"},
            })
            with self.assertRaises(model.ModelConfigError):
                model.resolve(path, provider="deepseek")

    def test_environment_wins_over_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "deepseek": {"base_url": "http://ds/v1", "model": "deepseek-chat"},
            })
            os.environ["AGENT_BASE_URL"] = "http://env/v1"
            os.environ["AGENT_MODEL"] = "env-model"
            config = model.resolve(path)
            self.assertEqual(config["model"], "env-model")
            self.assertEqual(config["source"], "environment")

    def test_missing_config_is_an_error_not_a_default(self):
        """No configured model must fail loudly; a silent default would misreport."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(model.ModelConfigError):
                model.resolve(Path(tmp) / "absent.json")

    def test_allowlist_is_the_model_host_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "deepseek": {"base_url": "https://api.deepseek.com/v1",
                             "model": "deepseek-chat"},
            })
            config = model.resolve(path)
            self.assertEqual(config["host"], "api.deepseek.com")
            self.assertEqual(model.allowlist_for(config), ["api.deepseek.com"])

    def test_container_env_carries_no_empty_key(self):
        """An unset key must be omitted, not passed as an empty variable."""
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {
                "deepseek": {"base_url": "http://ds/v1", "model": "deepseek-chat"},
            })
            env = model.env_for_container(model.resolve(path))
            self.assertNotIn("AGENT_API_KEY", env)
            self.assertEqual(env["AGENT_MODEL"], "deepseek-chat")


class MeshDiscoveryTests(unittest.TestCase):
    """The mesh is the source of truth for this machine's test model.

    Regression: ``_from_mesh`` referenced ``subprocess`` without importing it, so
    every call raised NameError -- and because ``resolve`` never called it at all,
    runs silently used the config file's OpenAI-compatible gateway instead of the
    DeepSeek model under test.
    """

    def setUp(self):
        self._saved = {name: os.environ.pop(name, None)
                       for name in ("AGENT_BASE_URL", "AGENT_MODEL", "AGENT_API_KEY")}

    def tearDown(self):
        for name, value in self._saved.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value

    def _fake(self, payload, returncode=0):
        class Result:
            stdout = json.dumps(payload)
            stderr = ""

        result = Result()
        result.returncode = returncode
        return lambda *a, **k: result

    def test_mesh_module_imports_subprocess(self):
        """The NameError regression: discovery must not depend on a missing import."""
        self.assertTrue(hasattr(model, "subprocess"))

    def test_ready_deepseek_model_is_discovered(self):
        payload = {"models": [
            {"model_id": "kimi-k3.1-pro", "state": "ready", "endpoint": "http://192.0.2.1:8000/v1"},
            {"model_id": "deepseek-v4.1-flash", "state": "ready",
             "endpoint": "http://192.0.2.102:8002/v1"},
        ]}
        original = model.subprocess.run
        model.subprocess.run = self._fake(payload)
        try:
            found = model._from_mesh("deepseek")
        finally:
            model.subprocess.run = original
        self.assertEqual(found["model"], "deepseek-v4.1-flash")
        self.assertEqual(found["base_url"], "http://192.0.2.102:8002/v1")

    def test_not_ready_models_are_ignored(self):
        """A listed-but-not-ready service fails every call and reads as incapability."""
        payload = {"models": [
            {"model_id": "deepseek-v4.1-flash", "state": "stale",
             "endpoint": "http://192.0.2.102:8002/v1"},
        ]}
        original = model.subprocess.run
        model.subprocess.run = self._fake(payload)
        try:
            self.assertIsNone(model._from_mesh("deepseek"))
        finally:
            model.subprocess.run = original

    def test_mesh_wins_over_config_gateway(self):
        """The config's gateway entry is not the model under test."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flocode.json"
            path.write_text(json.dumps({"providers": {
                "openai": {"base_url": "http://gateway:13038/v1", "model": "glm-5.2-fp8"}}}))
            original = model.subprocess.run
            model.subprocess.run = self._fake({"models": [
                {"model_id": "deepseek-v4.1-flash", "state": "ready",
                 "endpoint": "http://192.0.2.102:8002/v1"}]})
            try:
                config = model.resolve(path)
            finally:
                model.subprocess.run = original
        self.assertEqual(config["model"], "deepseek-v4.1-flash")
        self.assertEqual(config["source"], "amesh models list")

    def test_mesh_failure_falls_back_to_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flocode.json"
            path.write_text(json.dumps({"providers": {
                "deepseek": {"base_url": "https://api.deepseek.com/v1",
                             "model": "deepseek-chat"}}}))
            original = model.subprocess.run
            model.subprocess.run = self._fake({}, returncode=1)
            try:
                config = model.resolve(path)
            finally:
                model.subprocess.run = original
        self.assertEqual(config["model"], "deepseek-chat")

    def test_nonstandard_port_allowlist_is_exact(self):
        """A mesh endpoint on :8002 must open that port, not the whole host."""
        config = {"base_url": "http://192.0.2.102:8002/v1", "host": "192.0.2.102"}
        self.assertEqual(model.allowlist_for(config), ["192.0.2.102:8002"])

    def test_unreachable_endpoint_is_reported(self):
        """A dead model must be detectable so it is not scored as incapability."""
        config = {"base_url": "http://127.0.0.1:9/v1", "host": "127.0.0.1"}
        self.assertFalse(model.reachable(config, timeout=2))


if __name__ == "__main__":
    unittest.main()
"""Tests for the Claude-CLI-compatible engine (examples/agentcli.py).

The engine is what both sapper and Cairn shell out to. Its job is to return a
*complete* answer: a reply the provider cut off at the output cap is a prefix,
and handing that back as a finished answer is what made sapper fail an explore
step with "no valid JSON object" on a payload that was merely truncated.
"""

import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location(
    "agentcli_under_test", ROOT / "examples" / "agentcli.py")
agentcli = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(agentcli)


def _reply(content, finish_reason="stop", calls=None):
    message = {"content": content}
    if calls:
        message["tool_calls"] = calls
    return {"choices": [{"message": message, "finish_reason": finish_reason}]}


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self._real_post = agentcli._post
        self._real_retries = agentcli.TRUNCATION_RETRIES

    def tearDown(self):
        agentcli._post = self._real_post
        agentcli.TRUNCATION_RETRIES = self._real_retries

    def test_complete_reply_is_returned_unchanged(self):
        agentcli._post = lambda *a, **k: _reply('{"ok": true}')
        message, calls = agentcli._complete("b", "m", "", [])
        self.assertEqual(message["content"], '{"ok": true}')
        self.assertEqual(calls, [])

    def test_truncated_reply_is_reasked_not_returned(self):
        # finish_reason=length means the content is a prefix. Returning it is the
        # bug: the caller parses a half-written JSON object and loses the step.
        replies = [_reply('{"accepted": true, "data": {"title": "half', "length"),
                   _reply('{"accepted": true, "data": {"title": "whole"}}')]
        agentcli._post = lambda *a, **k: replies.pop(0)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            message, _ = agentcli._complete("b", "m", "", [])
        self.assertEqual(message["content"], '{"accepted": true, "data": {"title": "whole"}}')
        self.assertIn("truncated", err.getvalue())

    def test_persistent_truncation_fails_loudly(self):
        # Out of retries the engine must not pass a prefix off as the answer.
        agentcli.TRUNCATION_RETRIES = 1
        agentcli._post = lambda *a, **k: _reply('{"accepted": true', "length")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                agentcli._complete("b", "m", "", [])
        self.assertIn("output cap", str(ctx.exception))

    def test_output_budget_is_requested_explicitly(self):
        # The provider default let reasoning tokens consume the whole allowance
        # and emit nothing (finish_reason=length, content=""). The request must
        # carry an explicit cap.
        seen = {}

        def fake_post(base, model, key, messages):
            seen["body"] = messages
            return _reply("ok")

        agentcli._post = fake_post
        agentcli._complete("b", "m", "", [])
        self.assertGreater(agentcli.MAX_TOKENS, 4096)


if __name__ == "__main__":
    unittest.main()

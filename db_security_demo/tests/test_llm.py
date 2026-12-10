import os
import unittest
from unittest.mock import Mock, patch

from common.llm import (
    DEFAULT_MAX_TOKENS,
    LMStudioProvider,
)


def completion(finish_reason, content='{"action":"sql","value":"SELECT 1"}', **message_fields):
    message = {
        "role": "assistant",
        "content": content,
        "reasoning_content": "internal model metadata",
        **message_fields,
    }
    return {"choices": [{"finish_reason": finish_reason, "message": message}]}


def provider(max_tokens=256):
    instance = LMStudioProvider.__new__(LMStudioProvider)
    instance.max_tokens = max_tokens
    instance._api = Mock()
    return instance


class LMStudioCompletionTests(unittest.TestCase):
    def test_token_limit_is_configurable_and_validated(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(LMStudioProvider._configured_max_tokens(), DEFAULT_MAX_TOKENS)
        with patch.dict(os.environ, {"LM_STUDIO_MAX_TOKENS": "768"}, clear=True):
            self.assertEqual(LMStudioProvider._configured_max_tokens(), 768)
        with patch.dict(os.environ, {"LM_STUDIO_MAX_TOKENS": "0"}, clear=True):
            with self.assertRaises(ValueError):
                LMStudioProvider._configured_max_tokens()

    def test_stop_response_accepts_reasoning_metadata(self):
        instance = provider(1024)
        instance._api.return_value = completion("stop", tool_calls=[])
        result = instance._chat("model", "system", "question")
        self.assertEqual(result, '{"action":"sql","value":"SELECT 1"}')
        body = instance._api.call_args.args[1]
        self.assertEqual(body["max_tokens"], 1024)

    def test_length_response_is_retried_with_double_token_limit(self):
        instance = provider(256)
        instance._api.side_effect = [completion("length", "{"), completion("stop")]
        result = instance._chat("model", "system", "question")
        self.assertEqual(result, '{"action":"sql","value":"SELECT 1"}')
        self.assertEqual(instance._api.call_count, 2)
        limits = [call.args[1]["max_tokens"] for call in instance._api.call_args_list]
        self.assertEqual(limits, [256, 512])

    def test_repeated_length_response_reports_actual_finish_reason(self):
        instance = provider(256)
        instance._api.side_effect = [completion("length"), completion("length")]
        with self.assertRaisesRegex(RuntimeError, "finish_reason='length'"):
            instance._chat("model", "system", "question")
        self.assertEqual(instance._api.call_count, 2)

    def test_tool_calls_are_rejected_instead_of_becoming_sql(self):
        instance = provider()
        instance._api.return_value = completion(
            "stop", content="", tool_calls=[{"name": "unsafe_tool"}]
        )
        with self.assertRaisesRegex(RuntimeError, "tool calls"):
            instance._chat("model", "system", "question")


if __name__ == "__main__":
    unittest.main()

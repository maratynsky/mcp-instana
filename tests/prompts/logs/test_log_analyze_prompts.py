"""Tests for the LogAnalyzePrompts class."""
import unittest

from src.prompts import PROMPT_REGISTRY
from src.prompts.logs.log_analyze import LogAnalyzePrompts


class TestLogAnalyzePrompts(unittest.TestCase):
    """Test cases for LogAnalyzePrompts."""

    def test_all_prompts_registered(self):
        prompts = LogAnalyzePrompts.get_prompts()
        self.assertEqual([name for name, _ in prompts], ["get_recent_error_logs", "get_log_volume_by_tag"])
        for name, func in prompts:
            self.assertTrue(
                any(getattr(item, "__func__", item) == func for item in PROMPT_REGISTRY),
                f"('{name}', {func}) not found in PROMPT_REGISTRY",
            )

    def test_get_recent_error_logs_defaults(self):
        res = LogAnalyzePrompts.get_recent_error_logs()
        self.assertIn("manage_logs", res)
        self.assertIn('operation="get_logs"', res)
        self.assertIn('"windowSize": 3600000', res)
        self.assertIn('"entity": "NOT_APPLICABLE"', res)
        self.assertIn('"retrieval_size": 20', res)
        self.assertIn("next_offset", res)

    def test_get_recent_error_logs_custom_values(self):
        res = LogAnalyzePrompts.get_recent_error_logs(window_minutes=15, retrieval_size=50, offset=100)
        self.assertIn('"windowSize": 900000', res)
        self.assertIn('"retrieval_size": 50', res)
        self.assertIn('"offset": 100', res)

    def test_get_log_volume_by_tag_default_groups_by_namespace(self):
        res = LogAnalyzePrompts.get_log_volume_by_tag()
        self.assertIn('operation="get_log_volume_usage"', res)
        self.assertIn('"from_time": "7 days ago"', res)
        self.assertIn('"grouping_tag": "kubernetes_namespace_name"', res)

    def test_get_log_volume_by_tag_without_grouping_omits_the_tag(self):
        res = LogAnalyzePrompts.get_log_volume_by_tag(grouping_tag=None, days=2)
        self.assertIn('"from_time": "2 days ago"', res)
        self.assertNotIn('"grouping_tag": "', res)
        self.assertIn("no grouping", res)


if __name__ == "__main__":
    unittest.main()

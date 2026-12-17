"""Tests for the LogAlertPrompts class."""
import unittest

from src.prompts import PROMPT_REGISTRY
from src.prompts.logs.log_alert import LogAlertPrompts


class TestLogAlertPrompts(unittest.TestCase):
    """Test cases for LogAlertPrompts."""

    def test_all_prompts_registered(self):
        prompts = LogAlertPrompts.get_prompts()
        self.assertEqual([name for name, _ in prompts], [
            "list_log_alert_configs", "get_log_alert_config", "create_log_count_alert",
        ])
        for name, func in prompts:
            self.assertTrue(
                any(getattr(item, "__func__", item) == func for item in PROMPT_REGISTRY),
                f"('{name}', {func}) not found in PROMPT_REGISTRY",
            )

    def test_list_log_alert_configs(self):
        default = LogAlertPrompts.list_log_alert_configs()
        self.assertIn("manage_logs", default)
        self.assertIn("find_active", default)
        self.assertIn("(first page)", default)
        self.assertIn("3", LogAlertPrompts.list_log_alert_configs(page=3))

    def test_get_log_alert_config(self):
        res = LogAlertPrompts.get_log_alert_config(id="alert-123")
        self.assertIn("alert-123", res)
        self.assertIn('operation="find"', res)

    def test_create_log_count_alert(self):
        res = LogAlertPrompts.create_log_count_alert(name="Error spike", log_level="WARN", threshold=7)
        self.assertIn("Error spike", res)
        self.assertIn("WARN", res)
        self.assertIn("7", res)
        self.assertIn("logCount", res)
        self.assertIn('{"tagName": "log.level", "key": null}', res)
        self.assertIn("confirmation", res)


if __name__ == "__main__":
    unittest.main()

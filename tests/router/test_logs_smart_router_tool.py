"""
Unit tests for the Logs Smart Router (manage_logs).

The alert client is replaced by AsyncMock methods. Nothing here talks to a live tenant.
"""

import asyncio
import logging
import unittest
from unittest.mock import AsyncMock, MagicMock

from src.core.utils import MCP_TOOLS
from src.router.logs_smart_router import (
    ALERT_VALID_OPERATIONS,
    ANALYZE_VALID_OPERATIONS,
    LogsSmartRouterMCPTool,
)
from tests.logs.sdk_import import import_with_real_sdk

logging.getLogger("src.router.logs_smart_router").addHandler(logging.NullHandler())

LOG_RULE = {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}


def _payload(**overrides):
    body = {
        "name": "Error logs",
        "description": "d",
        "granularity": 600000,
        "timeThreshold": {"type": "violationsInSequence", "timeWindow": 600000},
        "tagFilterExpression": None,
        "rules": [{"rule": LOG_RULE, "thresholdOperator": ">",
                   "thresholds": {"CRITICAL": {"type": "staticThreshold", "value": 100}}}],
    }
    body.update(overrides)
    return body


class TestLogsSmartRouter(unittest.TestCase):
    def setUp(self):
        self.router = LogsSmartRouterMCPTool.__new__(LogsSmartRouterMCPTool)
        self.router.read_token = "token"
        self.router.base_url = "https://test.instana.io"
        self.client = MagicMock()
        for name in (
            "find_active_log_alert_configs", "find_log_alert_config", "find_log_alert_config_versions",
            "create_log_alert_config", "update_log_alert_config", "delete_log_alert_config",
            "enable_log_alert_config", "disable_log_alert_config", "restore_log_alert_config",
        ):
            setattr(self.client, name, AsyncMock(return_value={"ok": name}))
        self.router.log_alert_client = self.client

    def call(self, operation, params=None, resource_type="alert"):
        return asyncio.run(self.router.manage_logs(resource_type=resource_type, operation=operation, params=params))

    # -- registration -------------------------------------------------------------------------
    def test_initialization_builds_alert_and_analyze_clients(self):
        import_with_real_sdk("src.logs.log_alert_config", "src.logs.log_analyze")
        router = LogsSmartRouterMCPTool(read_token="t", base_url="https://x.instana.io")
        self.assertEqual(type(router.log_alert_client).__name__, "LogAlertMCPTools")
        self.assertEqual(type(router.log_analyze_client).__name__, "LogAnalyzeMCPTools")

    def test_tool_is_registered_with_explicit_description(self):
        self.assertIn("manage_logs", MCP_TOOLS)
        description = LogsSmartRouterMCPTool.manage_logs._mcp_description
        for operation in ALERT_VALID_OPERATIONS:
            self.assertIn(operation, description)
        self.assertIn("CanConfigureGlobalLogSmartAlerts", description)
        self.assertIn('"tagName"', description)
        self.assertIn("logCount", description)
        for operation in ANALYZE_VALID_OPERATIONS:
            self.assertIn(operation, description)
        self.assertIn("NOT_APPLICABLE", description)
        self.assertIn("kubernetes_namespace_name", description)

    # -- resource type / operation validation -------------------------------------------------
    def test_invalid_resource_type(self):
        result = self.call("find_active", resource_type="bogus")
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["reason"], "invalid_resource_type")

    def test_invalid_operation(self):
        result = self.call("explode")
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["reason"], "invalid_operation")
        self.assertEqual(result["api_error"][0]["expected"], ALERT_VALID_OPERATIONS)

    # -- routing ------------------------------------------------------------------------------
    def test_find_active_routes_with_paging(self):
        result = self.call("find_active", {"alert_ids": ["a1"], "page": 2, "page_size": 5})
        self.client.find_active_log_alert_configs.assert_awaited_once()
        kwargs = self.client.find_active_log_alert_configs.call_args.kwargs
        self.assertEqual(kwargs["alert_ids"], ["a1"])
        self.assertEqual((kwargs["page"], kwargs["page_size"]), (2, 5))
        self.assertEqual(kwargs["tool_name"], "manage_logs")
        self.assertEqual(kwargs["resource_type"], "alert")
        self.assertEqual(result["results"], {"ok": "find_active_log_alert_configs"})
        self.assertEqual(result["operation"], "find_active")

    def test_navigation_reruns_find_active_on_that_page(self):
        self.call("page_3", {"page_size": 10})
        kwargs = self.client.find_active_log_alert_configs.call_args.kwargs
        self.assertEqual(kwargs["page"], 3)
        self.assertEqual(kwargs["page_size"], 10)

    def test_invalid_navigation(self):
        result = self.call("go_to_page", {})
        self.assertEqual(result["reason"], "invalid_pagination")
        self.client.find_active_log_alert_configs.assert_not_awaited()

    def test_find_routes_and_requires_id(self):
        self.call("find", {"id": "a1"})
        self.client.find_log_alert_config.assert_awaited_once()
        self.assertEqual(self.client.find_log_alert_config.call_args.kwargs["id"], "a1")

        result = self.call("find", {})
        self.assertTrue(result["elicitation_needed"])

    def test_find_coerces_numeric_id_and_valid_on(self):
        self.call("find", {"id": 123, "valid_on": "1700000000000"})
        kwargs = self.client.find_log_alert_config.call_args.kwargs
        self.assertEqual(kwargs["id"], "123")
        self.assertEqual(kwargs["valid_on"], 1700000000000)

    def test_find_invalid_valid_on(self):
        result = self.call("find", {"id": "a1", "valid_on": "not a time"})
        self.assertTrue(result["elicitation_needed"])
        self.client.find_log_alert_config.assert_not_awaited()

    def test_id_only_operations_route_to_matching_client_method(self):
        expected = {
            "delete": self.client.delete_log_alert_config,
            "enable": self.client.enable_log_alert_config,
            "disable": self.client.disable_log_alert_config,
            "find_versions": self.client.find_log_alert_config_versions,
        }
        for operation, method in expected.items():
            with self.subTest(operation=operation):
                result = self.call(operation, {"id": "a1"})
                method.assert_awaited_once()
                self.assertEqual(method.call_args.kwargs["id"], "a1")
                self.assertIn("results", result)

                missing = self.call(operation, {})
                self.assertTrue(missing["elicitation_needed"])

    def test_restore_routes_with_created(self):
        self.call("restore", {"id": "a1", "created": "1700000000000"})
        kwargs = self.client.restore_log_alert_config.call_args.kwargs
        self.assertEqual(kwargs["id"], "a1")
        self.assertEqual(kwargs["created"], 1700000000000)

    def test_restore_validation(self):
        self.assertTrue(self.call("restore", {})["elicitation_needed"])
        self.assertEqual(self.call("restore", {"id": "a1"})["api_error"][0]["field"], "created")
        for bad in ("abc", -5, 0, True, 1.5):
            with self.subTest(created=bad):
                result = self.call("restore", {"id": "a1", "created": bad})
                self.assertEqual(result["reason"], "invalid_param")
        self.client.restore_log_alert_config.assert_not_awaited()

    def test_restore_accepts_integral_float(self):
        self.call("restore", {"id": "a1", "created": 1700000000000.0})
        self.assertEqual(self.client.restore_log_alert_config.call_args.kwargs["created"], 1700000000000)

    # -- create / update ----------------------------------------------------------------------
    def test_create_routes_payload_with_object_group_by(self):
        payload = _payload(groupBy=[{"tagName": "log.level", "key": None}])
        self.call("create", {"payload": payload})
        kwargs = self.client.create_log_alert_config.call_args.kwargs
        self.assertEqual(kwargs["payload"]["groupBy"], [{"tagName": "log.level", "key": None}])

    def test_create_accepts_json_string_payload(self):
        self.call("create", {"payload": '{"name": "x", "rules": []}'})
        self.assertEqual(self.client.create_log_alert_config.call_args.kwargs["payload"]["name"], "x")

    def test_plain_string_group_by_is_rejected_with_object_shape(self):
        for operation, params in (("create", {}), ("update", {"id": "a1"})):
            with self.subTest(operation=operation):
                result = self.call(operation, {**params, "payload": _payload(groupBy=["log.level"])})
                self.assertTrue(result["elicitation_needed"])
                self.assertEqual(result["reason"], "invalid_payload")
                issue = result["api_error"][0]
                self.assertEqual(issue["field"], "groupBy[0]")
                self.assertIn('{"tagName": "log.level", "key": null}', issue["hint"])
        self.client.create_log_alert_config.assert_not_awaited()
        self.client.update_log_alert_config.assert_not_awaited()

    def test_group_by_must_be_list_and_entries_need_tag_name(self):
        result = self.call("create", {"payload": _payload(groupBy="log.level")})
        self.assertEqual(result["api_error"][0]["field"], "groupBy")
        result = self.call("create", {"payload": _payload(groupBy=[{"key": None}])})
        self.assertEqual(result["api_error"][0]["field"], "groupBy[0]")
        result = self.call("create", {"payload": _payload(groupBy=[5])})
        self.assertEqual(result["api_error"][0]["field"], "groupBy[0]")

    def test_group_by_null_is_allowed(self):
        self.call("create", {"payload": _payload(groupBy=None)})
        self.client.create_log_alert_config.assert_awaited_once()

    def test_create_with_both_channel_fields_is_rejected_but_update_is_not(self):
        both = _payload(alertChannelIds=["c1"], alertChannels={"CRITICAL": ["c1"]})
        result = self.call("create", {"payload": both})
        self.assertEqual(result["api_error"][0]["field"], "alertChannels")
        self.call("update", {"id": "a1", "payload": both})
        self.client.update_log_alert_config.assert_awaited_once()

    def test_update_routes_id_and_payload(self):
        self.call("update", {"id": "a1", "payload": _payload()})
        kwargs = self.client.update_log_alert_config.call_args.kwargs
        self.assertEqual(kwargs["id"], "a1")
        self.assertEqual(kwargs["payload"]["name"], "Error logs")

    def test_update_requires_id(self):
        result = self.call("update", {"payload": _payload()})
        self.assertTrue(result["elicitation_needed"])

    def test_payload_is_required_and_must_be_object(self):
        for params in ({}, {"payload": "not json"}, {"payload": [1, 2]}):
            with self.subTest(params=params):
                result = self.call("create", params)
                self.assertTrue(result["elicitation_needed"])
        self.client.create_log_alert_config.assert_not_awaited()

    # -- error surfacing ----------------------------------------------------------------------
    def test_client_error_is_returned_flat_and_verbatim(self):
        error = {"error": "API error (status 400): {\"errors\":[\"x\"]}", "status_code": 400}
        self.client.create_log_alert_config.return_value = error
        result = self.call("create", {"payload": _payload()})
        self.assertEqual(result["error"], error["error"])
        self.assertEqual(result["status_code"], 400)
        self.assertNotIn("results", result)

    def test_403_hint_reaches_caller(self):
        self.client.delete_log_alert_config.return_value = {
            "error": "API error (status 403): no", "status_code": 403,
            "hint": "needs CanConfigureGlobalLogSmartAlerts",
        }
        result = self.call("delete", {"id": "a1"})
        self.assertIn("CanConfigureGlobalLogSmartAlerts", result["hint"])

    def test_client_elicitation_is_returned_flat(self):
        self.client.create_log_alert_config.return_value = {"elicitation_needed": True, "reason": "x"}
        result = self.call("create", {"payload": _payload()})
        self.assertTrue(result["elicitation_needed"])
        self.assertNotIn("results", result)

    def test_unexpected_exception_is_reported(self):
        self.client.find_log_alert_config_versions.side_effect = RuntimeError("kaput")
        result = self.call("find_versions", {"id": "a1"})
        self.assertIn("kaput", result["error"])
        self.assertEqual(result["resource_type"], "alert")

    def test_none_params_defaults_to_empty(self):
        self.call("find_active", None)
        self.client.find_active_log_alert_configs.assert_awaited_once()


class TestLogsSmartRouterAnalyze(unittest.TestCase):
    def setUp(self):
        self.router = LogsSmartRouterMCPTool.__new__(LogsSmartRouterMCPTool)
        self.router.read_token = "token"
        self.router.base_url = "https://test.instana.io"
        self.client = MagicMock()
        self.client.get_logs = AsyncMock(return_value={"items": [], "count": 0})
        self.client.get_log_volume_usage = AsyncMock(return_value={"logVolumeUsageItems": []})
        self.router.log_analyze_client = self.client

    def call(self, operation, params=None):
        return asyncio.run(self.router.manage_logs(resource_type="analyze", operation=operation, params=params))

    def test_invalid_operation(self):
        result = self.call("find_active")
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["reason"], "invalid_operation")
        self.assertEqual(result["api_error"][0]["expected"], ANALYZE_VALID_OPERATIONS)

    def test_get_logs_defaults(self):
        result = self.call("get_logs")
        kwargs = self.client.get_logs.call_args.kwargs
        self.assertEqual(result["results"], {"items": [], "count": 0})
        self.assertEqual((result["resource_type"], result["operation"]), ("analyze", "get_logs"))
        self.assertEqual((kwargs["resource_type"], kwargs["tool_name"]), ("analyze", "manage_logs"))
        self.assertIsNone(kwargs["time_frame"])
        self.assertIsNone(kwargs["retrieval_size"])

    def test_get_logs_forwards_parameters(self):
        tag_filter = {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS", "entity": "NOT_APPLICABLE", "value": "ERROR"}
        self.call("get_logs", {
            "time_frame": {"windowSize": 900000}, "tag_filter_expression": tag_filter,
            "requested_tags": ["log.message"], "retrieval_size": 50, "offset": 10, "order_direction": "ASC",
        })
        kwargs = self.client.get_logs.call_args.kwargs
        self.assertEqual(kwargs["time_frame"], {"windowSize": 900000})
        self.assertEqual(kwargs["tag_filter_expression"], tag_filter)
        self.assertEqual(kwargs["requested_tags"], ["log.message"])
        self.assertEqual((kwargs["retrieval_size"], kwargs["offset"], kwargs["order_direction"]), (50, 10, "ASC"))

    def test_get_logs_converts_time_frame_to_string_to_milliseconds(self):
        self.call("get_logs", {"time_frame": {"windowSize": 60000, "to": "2026-01-15 10:00:00|UTC"}})
        time_frame = self.client.get_logs.call_args.kwargs["time_frame"]
        self.assertEqual(time_frame["to"], 1768471200000)
        self.assertEqual(time_frame["windowSize"], 60000)

    def test_get_logs_drops_a_zero_to(self):
        self.call("get_logs", {"time_frame": {"windowSize": 60000, "to": 0}})
        self.assertEqual(self.client.get_logs.call_args.kwargs["time_frame"], {"windowSize": 60000})

    def test_get_logs_rejects_bad_time_string(self):
        result = self.call("get_logs", {"time_frame": {"to": "not a time", "windowSize": 60000}})
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["reason"], "invalid_time_params")
        self.assertEqual(result["api_error"][0]["field"], "time_frame.to")
        self.client.get_logs.assert_not_awaited()

    def test_get_logs_collects_all_structural_errors(self):
        result = self.call("get_logs", {
            "time_frame": {"windowSize": 99_999_999_999},
            "tag_filter_expression": {"type": "TAG_FILTER"},
        })
        self.assertTrue(result["elicitation_needed"])
        self.assertGreaterEqual(len(result["api_error"]), 2)
        self.assertEqual(result["operation"], "get_logs")
        self.client.get_logs.assert_not_awaited()

    def test_get_logs_error_stays_at_top_level(self):
        self.client.get_logs.return_value = {"error": "API error (status 400): bad", "status_code": 400}
        result = self.call("get_logs")
        self.assertEqual(result["status_code"], 400)
        self.assertNotIn("results", result)

    def test_get_logs_client_elicitation_is_returned_flat(self):
        self.client.get_logs.return_value = {"elicitation_needed": True, "reason": "invalid_param"}
        result = self.call("get_logs", {"retrieval_size": 0})
        self.assertTrue(result["elicitation_needed"])
        self.assertNotIn("results", result)

    def test_volume_usage_defaults_to_the_last_24_hours_in_seconds(self):
        self.call("get_log_volume_usage")
        kwargs = self.client.get_log_volume_usage.call_args.kwargs
        self.assertEqual(kwargs["to_ts"] - kwargs["from_ts"], 86400)
        self.assertLess(kwargs["to_ts"], 10**11)  # seconds, not milliseconds
        self.assertIsNone(kwargs["grouping_tag"])
        self.assertEqual((kwargs["resource_type"], kwargs["tool_name"]), ("analyze", "manage_logs"))

    def test_volume_usage_converts_times_to_seconds(self):
        self.call("get_log_volume_usage", {
            "from_time": "2026-01-14 10:00:00|UTC", "to_time": 1768471200000, "grouping_tag": "host_name",
        })
        kwargs = self.client.get_log_volume_usage.call_args.kwargs
        self.assertEqual(kwargs["from_ts"], 1768384800)
        self.assertEqual(kwargs["to_ts"], 1768471200)
        self.assertEqual(kwargs["grouping_tag"], "host_name")

    def test_volume_usage_relative_from_time(self):
        self.call("get_log_volume_usage", {"from_time": "7 days ago"})
        kwargs = self.client.get_log_volume_usage.call_args.kwargs
        self.assertAlmostEqual(kwargs["to_ts"] - kwargs["from_ts"], 7 * 86400, delta=5)

    def test_volume_usage_rejects_a_bad_time_and_reversed_range(self):
        result = self.call("get_log_volume_usage", {"from_time": "soon"})
        self.assertEqual(result["reason"], "invalid_time_params")
        self.assertEqual(result["api_error"][0]["field"], "from_time")

        result = self.call("get_log_volume_usage", {
            "from_time": "2026-01-15 10:00:00|UTC", "to_time": "2026-01-14 10:00:00|UTC",
        })
        self.assertEqual(result["reason"], "invalid_time_params")
        self.client.get_log_volume_usage.assert_not_awaited()

    def test_volume_usage_rejects_a_future_to_time(self):
        result = self.call("get_log_volume_usage", {"to_time": "in 3 days"})
        self.assertEqual(result["reason"], "invalid_time_params")
        self.client.get_log_volume_usage.assert_not_awaited()

    def test_volume_usage_error_stays_at_top_level(self):
        self.client.get_log_volume_usage.return_value = {"error": "API error (status 403): no", "status_code": 403}
        result = self.call("get_log_volume_usage")
        self.assertEqual(result["status_code"], 403)
        self.assertEqual(result["resource_type"], "analyze")
        self.assertNotIn("results", result)

    def test_unexpected_exception_is_reported(self):
        self.client.get_logs.side_effect = RuntimeError("kaput")
        result = self.call("get_logs")
        self.assertIn("kaput", result["error"])
        self.assertEqual(result["resource_type"], "analyze")


if __name__ == "__main__":
    unittest.main()

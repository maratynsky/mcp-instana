"""
Unit tests for LogAnalyzeMCPTools (the log analytics client behind manage_logs).

The SDK is replaced by a MagicMock api client. Nothing here talks to a live tenant.
"""

import asyncio
import json
import logging
import unittest
from unittest.mock import MagicMock, patch

from tests.logs.sdk_import import import_with_real_sdk

(log_analyze_module,) = import_with_real_sdk("src.logs.log_analyze")
LogAnalyzeMCPTools = log_analyze_module.LogAnalyzeMCPTools

logging.getLogger("src.logs.log_analyze").addHandler(logging.NullHandler())


class FakeResponse:
    def __init__(self, body=b"", status=200):
        self.status = status
        self.headers = {}
        self.data = body


def _json(obj, status=200):
    return FakeResponse(json.dumps(obj).encode("utf-8"), status)


def _logs(count, can_load_more=False, total=None):
    return {
        "items": [{"log.timestamp": 1_700_000_000_000 + i, "log.level": "ERROR", "log.message": f"m{i}"} for i in range(count)],
        "totalHits": count if total is None else total,
        "canLoadMore": can_load_more,
        "adjustedTimeFrame": None,
    }


class FakeLogsQuery:
    """Stands in for the SDK model so unit tests do not depend on which SDK modules other tests mocked."""

    def __init__(self, body):
        self.body = body

    @classmethod
    def from_dict(cls, body):
        return cls(body)

    def to_dict(self):
        return self.body


class LogAnalyzeTestBase(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(log_analyze_module, "LogsQuery", FakeLogsQuery)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = LogAnalyzeMCPTools(read_token="token", base_url="https://test.instana.io")
        self.api = MagicMock()

    def run_async(self, coro):
        return asyncio.run(coro)

    def raw_response(self, response):
        self.api.get_logs_without_preload_content.return_value = response

    def get_logs(self, **kwargs):
        return self.run_async(self.client.get_logs(api_client=self.api, **kwargs))

    def sent_query(self):
        self.api.get_logs_without_preload_content.assert_called_once()
        return self.api.get_logs_without_preload_content.call_args.kwargs["logs_query"].to_dict()


class TestGetLogs(LogAnalyzeTestBase):
    def test_defaults_build_a_one_hour_newest_first_query(self):
        self.raw_response(_json(_logs(2)))

        result = self.get_logs()

        query = self.sent_query()
        self.assertEqual(query["timeConfig"]["windowSize"], 3_600_000)
        self.assertIsInstance(query["timeConfig"]["to"], int)
        self.assertEqual(query["retrievalSize"], 20)
        self.assertEqual(query["offset"], 0)
        self.assertEqual(query["orderDirection"], "DESC")
        self.assertEqual(query["requestedTags"], ["log.timestamp", "log.level", "log.message", "log.custom"])
        self.assertNotIn("tagFilterExpression", query)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["totalHits"], 2)
        self.assertFalse(result["canLoadMore"])
        self.assertNotIn("next_offset", result)

    def test_request_is_mapped_to_the_query_body(self):
        self.raw_response(_json(_logs(1)))
        tag_filter = {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS", "entity": "NOT_APPLICABLE", "value": "ERROR"}

        self.get_logs(
            time_frame={"to": 1_700_000_000_000, "windowSize": 900_000},
            tag_filter_expression=tag_filter,
            requested_tags=["log.message", "kubernetes.pod.name"],
            retrieval_size=50, offset=100, order_direction="ASC",
        )

        query = self.sent_query()
        self.assertEqual(query["timeConfig"], {"to": 1_700_000_000_000, "windowSize": 900_000})
        self.assertEqual(query["tagFilterExpression"], tag_filter)
        self.assertEqual(query["requestedTags"], ["log.message", "kubernetes.pod.name"])
        self.assertEqual((query["retrievalSize"], query["offset"], query["orderDirection"]), (50, 100, "ASC"))

    def test_time_frame_without_to_keeps_the_window_and_fills_now(self):
        self.raw_response(_json(_logs(0)))

        self.get_logs(time_frame={"windowSize": 60_000})

        config = self.sent_query()["timeConfig"]
        self.assertEqual(config["windowSize"], 60_000)
        self.assertIsInstance(config["to"], int)

    def test_can_load_more_returns_the_next_offset(self):
        self.raw_response(_json(_logs(20, can_load_more=True, total=75)))

        result = self.get_logs(offset=20)

        self.assertTrue(result["canLoadMore"])
        self.assertEqual(result["next_offset"], 40)
        self.assertEqual(result["totalHits"], 75)
        self.assertIn("offset=40", result["message"])

    def test_no_next_offset_past_the_offset_limit(self):
        self.raw_response(_json(_logs(200, can_load_more=True, total=5000)))

        result = self.get_logs(retrieval_size=200, offset=2000)

        self.assertNotIn("next_offset", result)
        self.assertIn("Narrow", result["message"])

    def test_empty_result_suggests_widening(self):
        self.raw_response(_json(_logs(0)))

        result = self.get_logs()

        self.assertEqual(result["count"], 0)
        self.assertIn("No logs matched", result["message"])

    def test_invalid_scalar_parameters_are_rejected_before_the_call(self):
        cases = [
            ({"retrieval_size": 0}, "retrieval_size"),
            ({"retrieval_size": 201}, "retrieval_size"),
            ({"retrieval_size": "10"}, "retrieval_size"),
            ({"retrieval_size": True}, "retrieval_size"),
            ({"offset": -1}, "offset"),
            ({"offset": 2001}, "offset"),
            ({"order_direction": "UP"}, "order_direction"),
            ({"requested_tags": []}, "requested_tags"),
            ({"requested_tags": "log.level"}, "requested_tags"),
            ({"requested_tags": [f"tag{i}" for i in range(11)]}, "requested_tags"),
        ]
        for kwargs, field in cases:
            with self.subTest(kwargs=kwargs):
                result = self.get_logs(**kwargs)
                self.assertTrue(result["elicitation_needed"])
                self.assertEqual(result["reason"], "invalid_param")
                self.assertEqual(result["api_error"][0]["field"], field)
        self.api.get_logs_without_preload_content.assert_not_called()

    def test_api_error_is_returned_unchanged(self):
        self.raw_response(FakeResponse(b'{"errors": ["unknown tag foo.bar"]}', status=400))

        result = self.get_logs(requested_tags=["foo.bar"])

        self.assertEqual(result["status_code"], 400)
        self.assertEqual(result["error"], "Failed to get logs: HTTP 400")
        self.assertIn("unknown tag foo.bar", str(result["details"]))

    def test_forbidden_is_reported_with_its_status(self):
        self.raw_response(FakeResponse(b"forbidden", status=403))

        result = self.get_logs()

        self.assertEqual(result["status_code"], 403)

    def test_timeout_is_returned_and_not_marked_as_unknown_write(self):
        async def fake(coro, **_kwargs):
            coro.close()
            return {"error": "timed out", "timeout_seconds": 1}

        with patch("src.logs.log_analyze.sdk_call_with_keepalive", fake):
            result = self.get_logs()

        self.assertEqual(result["timeout_seconds"], 1)
        self.assertNotIn("warning", result)

    def test_unexpected_response_shape(self):
        self.raw_response(_json(["not", "an", "object"]))
        self.assertIn("Unexpected response", self.get_logs()["error"])

    def test_unexpected_exception_becomes_an_error(self):
        self.api.get_logs_without_preload_content.side_effect = RuntimeError("kaput")
        self.assertIn("kaput", self.get_logs()["error"])


class TestGetLogVolumeUsage(LogAnalyzeTestBase):
    def usage(self, **kwargs):
        return self.run_async(self.client.get_log_volume_usage(api_client=self.api, **kwargs))

    def test_maps_to_the_rest_call_in_seconds(self):
        payload = {"logVolumeUsageItems": [{"logVolume": 1024, "numberOfMonth": 1}]}
        self.api.get_log_volume_usage_without_preload_content.return_value = _json(payload)

        result = self.usage(from_ts=1_700_000_000, to_ts=1_700_086_400, grouping_tag="host_name")

        self.api.get_log_volume_usage_without_preload_content.assert_called_once_with(
            from_ts=1_700_000_000, to_ts=1_700_086_400, grouping_tag="host_name")
        self.assertEqual(result, payload)

    def test_grouping_tag_is_optional(self):
        self.api.get_log_volume_usage_without_preload_content.return_value = _json({"logVolumeUsageItems": []})

        self.usage(from_ts=1, to_ts=2)

        self.assertIsNone(self.api.get_log_volume_usage_without_preload_content.call_args.kwargs["grouping_tag"])

    def test_every_documented_grouping_tag_is_accepted(self):
        self.api.get_log_volume_usage_without_preload_content.return_value = _json({})
        for tag in log_analyze_module.VALID_GROUPING_TAGS:
            with self.subTest(tag=tag):
                self.assertNotIn("error", self.usage(from_ts=1, to_ts=2, grouping_tag=tag))

    def test_invalid_input_is_rejected_before_the_call(self):
        cases = [
            ({"from_ts": None, "to_ts": 2}, "from_ts"),
            ({"from_ts": 1, "to_ts": None}, "from_ts"),
            ({"from_ts": 1.5, "to_ts": 2}, "from_ts"),
            ({"from_ts": 5, "to_ts": 2}, "from_ts"),
            ({"from_ts": 1, "to_ts": 2, "grouping_tag": "host.name"}, "grouping_tag"),
        ]
        for kwargs, field in cases:
            with self.subTest(kwargs=kwargs):
                result = self.usage(**kwargs)
                self.assertTrue(result["elicitation_needed"])
                self.assertEqual(result["api_error"][0]["field"], field)
        self.api.get_log_volume_usage_without_preload_content.assert_not_called()

    def test_api_error_is_returned_unchanged(self):
        self.api.get_log_volume_usage_without_preload_content.return_value = FakeResponse(b"bad range", status=400)

        result = self.usage(from_ts=1, to_ts=2)

        self.assertEqual(result["error"], "Failed to get log volume usage: HTTP 400")
        self.assertIn("bad range", str(result["details"]))
        self.assertEqual(result["status_code"], 400)

    def test_unexpected_response_shape(self):
        self.api.get_log_volume_usage_without_preload_content.return_value = _json([1])
        self.assertIn("Unexpected response", self.usage(from_ts=1, to_ts=2)["error"])

    def test_unexpected_exception_becomes_an_error(self):
        self.api.get_log_volume_usage_without_preload_content.side_effect = RuntimeError("kaput")
        self.assertIn("kaput", self.usage(from_ts=1, to_ts=2)["error"])


class TestRealSdkSerialization(unittest.TestCase):
    """Fail loudly if an SDK upgrade changes the models or serializers this module relies on."""

    def test_built_query_is_accepted_by_the_sdk_model(self):
        (logs_query_module,) = import_with_real_sdk("instana_client.models.logs_query")
        query = LogAnalyzeMCPTools._build_logs_query(
            {"to": 1, "windowSize": 2}, None, ["log.level"], 3, 0, "DESC")

        model = logs_query_module.LogsQuery.from_dict(query)

        self.assertEqual(model.retrieval_size, 3)
        self.assertEqual(model.to_dict()["timeConfig"]["windowSize"], 2)

    def test_volume_usage_uses_seconds_query_parameters(self):
        analyze_api, client_module, config_module = import_with_real_sdk(
            "instana_client.api.logging_analyze_api",
            "instana_client.api_client",
            "instana_client.configuration",
        )
        sdk = client_module.ApiClient(config_module.Configuration(
            host="https://x.instana.io", api_key={"ApiKeyAuth": "t"}, api_key_prefix={"ApiKeyAuth": "apiToken"}))
        common = {"_request_auth": None, "_content_type": None, "_headers": None, "_host_index": 0}

        method, url, _, _, _ = analyze_api.LoggingAnalyzeApi(sdk)._get_log_volume_usage_serialize(
            from_ts=10, to_ts=20, grouping_tag="zone", **common)

        self.assertEqual(method, "GET")
        self.assertIn("/api/logging/logs/getLogVolumeUsage", url)
        for fragment in ("fromTs=10", "toTs=20", "groupingTag=zone"):
            self.assertIn(fragment, url)


if __name__ == "__main__":
    unittest.main()

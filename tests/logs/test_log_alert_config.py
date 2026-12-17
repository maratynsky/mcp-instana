"""
Unit tests for LogAlertMCPTools (the Log Smart Alert client behind manage_logs).

The SDK is replaced by a MagicMock api client. Nothing here talks to a live tenant.
"""

import asyncio
import json
import logging
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import urllib3

from tests.logs.sdk_import import import_with_real_sdk

(log_alert_config_module,) = import_with_real_sdk("src.logs.log_alert_config")
REQUIRED_PERMISSION = log_alert_config_module.REQUIRED_PERMISSION
LogAlertMCPTools = log_alert_config_module.LogAlertMCPTools

logging.getLogger("src.logs.log_alert_config").addHandler(logging.NullHandler())

LOG_RULE = {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}


def _payload(**overrides):
    body = {
        "name": "Error logs",
        "description": "More than 100 ERROR lines",
        "granularity": 600000,
        "timeThreshold": {"type": "violationsInSequence", "timeWindow": 600000},
        "tagFilterExpression": None,
        "rules": [{
            "rule": LOG_RULE,
            "thresholdOperator": ">",
            "thresholds": {"CRITICAL": {"type": "staticThreshold", "value": 100}},
        }],
    }
    body.update(overrides)
    return body


class FakeResponse:
    """Minimal stand-in for an urllib3 response (supports .data and streaming .read)."""

    def __init__(self, body=b"", status=200):
        self.status = status
        self.headers = {}
        self.data = body
        self._buf = body
        self._pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            chunk, self._pos = self._buf[self._pos:], len(self._buf)
        else:
            chunk = self._buf[self._pos:self._pos + n]
            self._pos += len(chunk)
        return chunk


def _timeout_patch():
    """Patch the SDK keepalive wrapper so it reports a timeout (closing the unused coroutine)."""
    async def fake(coro, **_kwargs):
        coro.close()
        return {"error": "timed out", "timeout_seconds": 1}

    return patch("src.logs.log_alert_config.sdk_call_with_keepalive", fake)


def _json(obj, status=200):
    return FakeResponse(json.dumps(obj).encode("utf-8"), status)


class LogAlertTestBase(unittest.TestCase):
    def setUp(self):
        self.client = LogAlertMCPTools(read_token="token", base_url="https://test.instana.io")
        self.api = MagicMock()

    def run_async(self, coro):
        return asyncio.run(coro)

    def raw_response(self, response):
        """Make the raw create/update transport return ``response``."""
        self.api.api_client.call_api.return_value.response = response


class TestReadOperations(LogAlertTestBase):
    def test_find_active_maps_to_rest_call_and_pages(self):
        items = [{"id": f"a{i}", "name": f"alert {i}"} for i in range(25)]
        self.api.find_active_log_alert_configs_without_preload_content.return_value = _json(items)

        result = self.run_async(self.client.find_active_log_alert_configs(
            alert_ids=["a1"], page=2, page_size=10, api_client=self.api))

        self.api.find_active_log_alert_configs_without_preload_content.assert_called_once_with(alert_ids=["a1"])
        self.assertEqual([c["id"] for c in result["configs"]], [f"a{i}" for i in range(10, 20)])
        self.assertEqual(result["total"], 25)
        self.assertEqual(result["pagination"]["page"], 2)
        self.assertEqual(result["pagination"]["next_operation"], "page_3")

    def test_find_active_default_page_is_ten(self):
        items = [{"id": f"a{i}"} for i in range(12)]
        self.api.find_active_log_alert_configs_without_preload_content.return_value = _json(items)

        result = self.run_async(self.client.find_active_log_alert_configs(api_client=self.api))

        self.assertEqual(result["count"], 10)
        self.assertEqual(result["total"], 12)
        self.assertTrue(result["pagination"]["has_more"])

    def test_find_active_empty(self):
        self.api.find_active_log_alert_configs_without_preload_content.return_value = _json([])

        result = self.run_async(self.client.find_active_log_alert_configs(api_client=self.api))

        self.assertEqual(result["total"], 0)
        self.assertIn("No active log alert", result["message"])

    def test_find_maps_to_rest_call(self):
        self.api.find_log_alert_config_without_preload_content.return_value = _json({"id": "a1", "name": "x"})

        result = self.run_async(self.client.find_log_alert_config(id="a1", valid_on=1700000000000, api_client=self.api))

        self.api.find_log_alert_config_without_preload_content.assert_called_once_with(id="a1", valid_on=1700000000000)
        self.assertEqual(result["id"], "a1")

    def test_find_requires_id(self):
        result = self.run_async(self.client.find_log_alert_config(api_client=self.api))
        self.assertTrue(result["elicitation_needed"])

    def test_find_versions_maps_to_rest_call(self):
        self.api.find_log_alert_config_versions_without_preload_content.return_value = _json(
            [{"created": 1}, {"created": 2}])

        result = self.run_async(self.client.find_log_alert_config_versions(id="a1", api_client=self.api))

        self.api.find_log_alert_config_versions_without_preload_content.assert_called_once_with(id="a1")
        self.assertEqual(result, {"versions": [{"created": 1}, {"created": 2}], "count": 2})

    def test_find_versions_requires_id(self):
        result = self.run_async(self.client.find_log_alert_config_versions(api_client=self.api))
        self.assertTrue(result["elicitation_needed"])

    def test_find_versions_unexpected_shape(self):
        self.api.find_log_alert_config_versions_without_preload_content.return_value = _json({"a": 1})
        result = self.run_async(self.client.find_log_alert_config_versions(id="a1", api_client=self.api))
        self.assertIn("error", result)


class TestCreate(LogAlertTestBase):
    def test_create_sends_dict_body_to_create_endpoint(self):
        payload = _payload(groupBy=[{"tagName": "log.level", "key": None}])
        self.raw_response(_json({"id": "new1", **payload}))

        result = self.run_async(self.client.create_log_alert_config(payload=payload, api_client=self.api))

        self.api._create_log_alert_config_serialize.assert_called_once()
        kwargs = self.api._create_log_alert_config_serialize.call_args.kwargs
        self.assertEqual(kwargs["log_alert_config"], payload)
        self.assertEqual(kwargs["log_alert_config"]["groupBy"], [{"tagName": "log.level", "key": None}])
        self.api.api_client.call_api.assert_called_once()
        self.assertEqual(result["id"], "new1")

    def test_create_requires_payload(self):
        result = self.run_async(self.client.create_log_alert_config(payload=None, api_client=self.api))
        self.assertTrue(result["elicitation_needed"])
        self.api._create_log_alert_config_serialize.assert_not_called()

    def test_create_no_body_is_success_not_failure(self):
        self.raw_response(FakeResponse(b"", 204))
        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))
        self.assertTrue(result["success"])

    def test_create_unparseable_body_is_success_with_warning(self):
        self.raw_response(FakeResponse(b"not json", 200))
        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))
        self.assertTrue(result["success"])
        self.assertIn("do NOT retry", result["warning"])

    def test_create_4xx_is_returned_verbatim(self):
        body = '{"errors":["rules[0].rule.aggregation must be SUM"]}'
        self.raw_response(FakeResponse(body.encode(), 400))

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))

        self.assertEqual(result["error"], f"API error (status 400): {body}")
        self.assertEqual(result["status_code"], 400)
        self.assertNotIn("hint", result)

    def test_create_403_names_required_permission(self):
        body = '{"errors":["Forbidden"]}'
        self.raw_response(FakeResponse(body.encode(), 403))

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))

        self.assertEqual(result["status_code"], 403)
        self.assertIn(body, result["error"])
        self.assertIn("CanConfigureGlobalLogSmartAlerts", result["hint"])
        self.assertEqual(REQUIRED_PERMISSION, "CanConfigureGlobalLogSmartAlerts")

    def test_create_timeout_warns_outcome_unknown(self):
        with _timeout_patch():
            result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))
        self.assertIn("outcome of this write is unknown", result["warning"])
        self.assertIn("duplicate", result["warning"])

    def test_create_transport_error_warns_outcome_unknown(self):
        self.api.api_client.call_api.side_effect = urllib3.exceptions.ProtocolError("reset")
        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))
        self.assertIn("error", result)
        self.assertIn("unknown", result["warning"])

    def test_create_connection_failure_has_no_unknown_warning(self):
        self.api.api_client.call_api.side_effect = urllib3.exceptions.NewConnectionError(None, "refused")
        result = self.run_async(self.client.create_log_alert_config(payload=_payload(), api_client=self.api))
        self.assertIn("error", result)
        self.assertNotIn("warning", result)

    # -- enabled=false: the server creates the alert enabled, so it is disabled right after create -----
    def test_create_enabled_false_is_sent_in_the_body(self):
        self.raw_response(_json({"id": "new1", "enabled": False}))
        self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))
        self.assertIs(self.api._create_log_alert_config_serialize.call_args.kwargs["log_alert_config"]["enabled"], False)

    def test_create_enabled_false_disables_and_returns_the_stored_state(self):
        self.raw_response(_json({"id": "new1", "enabled": True}))
        self.api.disable_log_alert_config_without_preload_content.return_value = FakeResponse(b"", 204)
        self.api.find_log_alert_config_without_preload_content.return_value = _json({"id": "new1", "enabled": False})

        result = self.run_async(self.client.create_log_alert_config(
            payload=_payload(enabled=False, alertChannelIds=[]), api_client=self.api))

        self.api._create_log_alert_config_serialize.assert_called_once()
        self.api.disable_log_alert_config_without_preload_content.assert_called_once_with(id="new1")
        self.api.find_log_alert_config_without_preload_content.assert_called_once()
        self.assertIs(result["enabled"], False)
        self.assertEqual(result["id"], "new1")
        self.assertIn("note", result)
        self.assertNotIn("warning", result)

    def test_create_enabled_false_already_honoured_makes_no_extra_calls(self):
        self.raw_response(_json({"id": "new1", "enabled": False}))

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))

        self.assertIs(result["enabled"], False)
        self.api.disable_log_alert_config_without_preload_content.assert_not_called()
        self.api.find_log_alert_config_without_preload_content.assert_not_called()

    def test_create_enabled_true_or_missing_never_disables(self):
        for payload in (_payload(enabled=True), _payload()):
            with self.subTest(enabled=payload.get("enabled")):
                self.raw_response(_json({"id": "new1", "enabled": True}))
                result = self.run_async(self.client.create_log_alert_config(payload=payload, api_client=self.api))
                self.assertEqual(result, {"id": "new1", "enabled": True})
        self.api.disable_log_alert_config_without_preload_content.assert_not_called()

    def test_create_enabled_false_disable_failure_keeps_the_created_alert_with_a_warning(self):
        self.raw_response(_json({"id": "new1", "enabled": True}))
        self.api.disable_log_alert_config_without_preload_content.return_value = FakeResponse(b"nope", 403)

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))

        self.assertNotIn("error", result)
        self.assertEqual(result["id"], "new1")
        self.assertIn("ENABLED", result["warning"])
        self.assertIn("Do NOT retry create", result["warning"])
        self.assertIn("'new1'", result["warning"])

    def test_create_enabled_false_unexpected_exception_keeps_the_created_alert(self):
        self.raw_response(_json({"id": "new1", "enabled": True}))
        self.api.disable_log_alert_config_without_preload_content.side_effect = RuntimeError("kaput")

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))

        self.assertNotIn("error", result)
        self.assertEqual(result["id"], "new1")
        self.assertIn("Do NOT retry create", result["warning"])

    def test_create_enabled_false_reread_failure_warns(self):
        self.raw_response(_json({"id": "new1", "enabled": True}))
        self.api.disable_log_alert_config_without_preload_content.return_value = FakeResponse(b"", 204)
        self.api.find_log_alert_config_without_preload_content.return_value = FakeResponse(b"boom", 500)

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))

        self.assertEqual(result["id"], "new1")
        self.assertIn("could not be confirmed disabled", result["warning"])

    def test_create_enabled_false_still_enabled_after_disable_warns(self):
        self.raw_response(_json({"id": "new1", "enabled": True}))
        self.api.disable_log_alert_config_without_preload_content.return_value = FakeResponse(b"", 204)
        self.api.find_log_alert_config_without_preload_content.return_value = _json({"id": "new1", "enabled": True})

        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))

        self.assertIs(result["enabled"], True)
        self.assertIn("could not be confirmed disabled", result["warning"])

    def test_create_enabled_false_without_id_cannot_disable_and_warns(self):
        for response in (FakeResponse(b"", 204), _json({"enabled": True})):
            with self.subTest(status=response.status, data=bool(response.data)):
                self.raw_response(response)
                result = self.run_async(self.client.create_log_alert_config(
                    payload=_payload(enabled=False), api_client=self.api))
                self.assertIn("ENABLED", result["warning"])
                self.assertIn("Do NOT retry create", result["warning"])
        self.api.disable_log_alert_config_without_preload_content.assert_not_called()

    def test_create_enabled_false_unparseable_body_asks_to_check(self):
        self.raw_response(FakeResponse(b"not json", 200))
        result = self.run_async(self.client.create_log_alert_config(payload=_payload(enabled=False), api_client=self.api))
        self.assertTrue(result["success"])
        self.assertIn("enabled=false", result["warning"])
        self.assertIn("Do NOT retry create", result["warning"])


class TestChannelValidation(LogAlertTestBase):
    def test_unknown_channel_blocks_create(self):
        payload = _payload(alertChannelIds=["ch1", "missing"])
        with patch.object(LogAlertMCPTools, "_fetch_channel_ids", AsyncMock(return_value=({"ch1"}, None))):
            result = self.run_async(self.client.create_log_alert_config(payload=payload, api_client=self.api))
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["reason"], "invalid_alert_channels")
        self.assertIn("missing", result["message"])
        self.api._create_log_alert_config_serialize.assert_not_called()

    def test_known_channels_pass(self):
        payload = _payload(alertChannels={"CRITICAL": ["ch1"]}, alertChannelIds=["ch2"])
        self.raw_response(_json({"id": "new1"}))
        fetch = AsyncMock(return_value=({"ch1", "ch2"}, None))
        with patch.object(LogAlertMCPTools, "_fetch_channel_ids", fetch):
            result = self.run_async(self.client.create_log_alert_config(payload=payload, api_client=self.api))
        self.assertEqual(result["id"], "new1")
        self.assertEqual(sorted(fetch.call_args.args[0]), ["ch1", "ch2"])

    def test_channel_lookup_failure_blocks_create(self):
        payload = _payload(alertChannelIds=["ch1"])
        error = {"error": "API error (status 403): nope", "status_code": 403}
        with patch.object(LogAlertMCPTools, "_fetch_channel_ids", AsyncMock(return_value=(None, error))):
            result = self.run_async(self.client.create_log_alert_config(payload=payload, api_client=self.api))
        self.assertIn("Could not verify alert channels", result["error"])
        self.api._create_log_alert_config_serialize.assert_not_called()

    def test_channel_lookup_403_is_warning_on_update(self):
        payload = _payload(alertChannelIds=["ch1"])
        self.raw_response(_json({"id": "a1"}))
        error = {"error": "API error (status 403): nope", "status_code": 403}
        with patch.object(LogAlertMCPTools, "_fetch_channel_ids", AsyncMock(return_value=(None, error))):
            result = self.run_async(self.client.update_log_alert_config(id="a1", payload=payload, api_client=self.api))
        self.assertEqual(result["id"], "a1")
        self.assertIn("not verified", result["warning"])

    def test_malformed_channel_fields(self):
        for bad in ({"alertChannelIds": "ch1"}, {"alertChannels": ["ch1"]}, {"alertChannels": {"CRITICAL": "ch1"}}):
            with self.subTest(bad=bad):
                result = self.run_async(self.client.create_log_alert_config(
                    payload=_payload(**bad), api_client=self.api))
                self.assertTrue(result["elicitation_needed"])
                self.assertEqual(result["reason"], "invalid_payload")

    def test_fetch_channel_ids_parses_response(self):
        self.api.get_alerting_channels_without_preload_content.return_value = _json([{"id": "c1"}, {"id": "c2"}])
        ids, error = self.run_async(self.client._fetch_channel_ids(["c1"], api_client=self.api))
        self.assertIsNone(error)
        self.assertEqual(ids, {"c1", "c2"})
        self.api.get_alerting_channels_without_preload_content.assert_called_once_with(ids=["c1"])

    def test_fetch_channel_ids_error_and_unreadable(self):
        self.api.get_alerting_channels_without_preload_content.return_value = FakeResponse(b"x", 500)
        ids, error = self.run_async(self.client._fetch_channel_ids(["c1"], api_client=self.api))
        self.assertIsNone(ids)
        self.assertEqual(error["status_code"], 500)

        self.api.get_alerting_channels_without_preload_content.return_value = FakeResponse(b"not json", 200)
        ids, error = self.run_async(self.client._fetch_channel_ids(["c1"], api_client=self.api))
        self.assertIsNone(ids)
        self.assertEqual(error, {"error": "unreadable response"})


class TestUpdate(LogAlertTestBase):
    def test_update_strips_server_fields_and_baselines(self):
        payload = _payload(id="a1", created=1, initialCreated=1, readOnly=False, displayUrl="u", enabled=True,
                           severity=10, threshold={"type": "staticThreshold", "value": 100.0})
        payload["rules"][0]["thresholds"]["CRITICAL"]["baseline"] = [[1, 2]]
        self.raw_response(_json({"id": "a1"}))

        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=payload, api_client=self.api))

        kwargs = self.api._update_log_alert_config_serialize.call_args.kwargs
        self.assertEqual(kwargs["id"], "a1")
        body = kwargs["log_alert_config"]
        for field in ("id", "created", "initialCreated", "readOnly", "displayUrl", "severity", "threshold"):
            self.assertNotIn(field, body)
        self.assertNotIn("baseline", body["rules"][0]["thresholds"]["CRITICAL"])
        self.assertTrue(body["enabled"])
        # the caller's payload is not mutated
        self.assertIn("baseline", payload["rules"][0]["thresholds"]["CRITICAL"])
        self.assertEqual(result, {"id": "a1"})

    def test_update_requires_id_and_payload(self):
        self.assertTrue(self.run_async(self.client.update_log_alert_config(
            payload=_payload(), api_client=self.api))["elicitation_needed"])
        self.assertTrue(self.run_async(self.client.update_log_alert_config(
            id="a1", api_client=self.api))["elicitation_needed"])

    def test_update_without_body_rereads_config(self):
        self.raw_response(FakeResponse(b"", 204))
        self.api.find_log_alert_config_without_preload_content.return_value = _json({"id": "a1", "name": "new"})

        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))

        self.api.find_log_alert_config_without_preload_content.assert_called_once_with(id="a1")
        self.assertEqual(result["name"], "new")

    def test_update_without_body_and_reread_failure_is_still_success(self):
        self.raw_response(FakeResponse(b"", 204))
        self.api.find_log_alert_config_without_preload_content.return_value = FakeResponse(b"x", 500)

        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))

        self.assertTrue(result["success"])
        self.assertIn("could not be re-read", result["warning"])

    def test_update_unparseable_body_is_success_with_warning(self):
        self.raw_response(FakeResponse(b"garbage", 200))
        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))
        self.assertTrue(result["success"])
        self.assertIn("could not be parsed", result["warning"])

    def test_update_4xx_verbatim_and_403_hint(self):
        self.raw_response(FakeResponse(b'{"errors":["bad"]}', 422))
        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))
        self.assertEqual(result["error"], 'API error (status 422): {"errors":["bad"]}')

        self.raw_response(FakeResponse(b"denied", 403))
        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))
        self.assertIn("CanConfigureGlobalLogSmartAlerts", result["hint"])

    def test_update_exception_is_reported(self):
        self.api.api_client.call_api.side_effect = ValueError("boom")
        result = self.run_async(self.client.update_log_alert_config(id="a1", payload=_payload(), api_client=self.api))
        self.assertIn("boom", result["error"])
        self.assertNotIn("warning", result)


class TestLifecycle(LogAlertTestBase):
    def test_each_lifecycle_operation_maps_to_its_rest_call(self):
        cases = [
            ("delete_log_alert_config", {}, "deleted"),
            ("enable_log_alert_config", {}, "enabled"),
            ("disable_log_alert_config", {}, "disabled"),
            ("restore_log_alert_config", {"created": 1700000000000}, "restored to version 1700000000000"),
        ]
        for name, extra, past in cases:
            with self.subTest(operation=name):
                sdk = getattr(self.api, f"{name}_without_preload_content")
                sdk.return_value = FakeResponse(b"", 204)

                result = self.run_async(getattr(self.client, name)(id="a1", api_client=self.api, **extra))

                sdk.assert_called_once_with(id="a1", **extra)
                self.assertTrue(result["success"])
                self.assertIn(past, result["message"])

    def test_missing_id(self):
        for name in ("delete_log_alert_config", "enable_log_alert_config", "disable_log_alert_config",
                     "restore_log_alert_config"):
            with self.subTest(operation=name):
                result = self.run_async(getattr(self.client, name)(api_client=self.api))
                self.assertTrue(result["elicitation_needed"])

    def test_restore_requires_created(self):
        result = self.run_async(self.client.restore_log_alert_config(id="a1", api_client=self.api))
        self.assertTrue(result["elicitation_needed"])
        self.assertEqual(result["api_error"][0]["field"], "created")
        self.api.restore_log_alert_config_without_preload_content.assert_not_called()

    def test_lifecycle_4xx_verbatim(self):
        self.api.delete_log_alert_config_without_preload_content.return_value = FakeResponse(b"Not found", 404)
        result = self.run_async(self.client.delete_log_alert_config(id="a1", api_client=self.api))
        self.assertEqual(result["error"], "API error (status 404): Not found")

    def test_lifecycle_403_hint(self):
        self.api.enable_log_alert_config_without_preload_content.return_value = FakeResponse(b"no", 403)
        result = self.run_async(self.client.enable_log_alert_config(id="a1", api_client=self.api))
        self.assertIn("CanConfigureGlobalLogSmartAlerts", result["hint"])

    def test_lifecycle_timeout_warns_outcome_unknown(self):
        with _timeout_patch():
            result = self.run_async(self.client.delete_log_alert_config(id="a1", api_client=self.api))
        self.assertIn("outcome of this write is unknown", result["warning"])

    def test_lifecycle_exception(self):
        self.api.delete_log_alert_config_without_preload_content.side_effect = urllib3.exceptions.ProtocolError("x")
        result = self.run_async(self.client.delete_log_alert_config(id="a1", api_client=self.api))
        self.assertIn("error", result)
        self.assertIn("unknown", result["warning"])


class TestReadErrors(LogAlertTestBase):
    def test_read_4xx_verbatim_and_403_hint(self):
        self.api.find_active_log_alert_configs_without_preload_content.return_value = FakeResponse(b"nope", 403)
        result = self.run_async(self.client.find_active_log_alert_configs(api_client=self.api))
        self.assertEqual(result["error"], "Failed to get active log alert configs: HTTP 403")
        self.assertEqual(result["status_code"], 403)
        self.assertIn("CanConfigureGlobalLogSmartAlerts", result["hint"])

        self.api.find_log_alert_config_without_preload_content.return_value = FakeResponse(b"gone", 404)
        result = self.run_async(self.client.find_log_alert_config(id="a1", api_client=self.api))
        self.assertEqual(result["error"], "Failed to get log alert config: HTTP 404")
        self.assertNotIn("hint", result)

        self.api.find_log_alert_config_versions_without_preload_content.return_value = FakeResponse(b"x", 403)
        result = self.run_async(self.client.find_log_alert_config_versions(id="a1", api_client=self.api))
        self.assertIn("hint", result)

    def test_read_timeout_passthrough(self):
        with _timeout_patch():
            result = self.run_async(self.client.find_active_log_alert_configs(api_client=self.api))
        self.assertEqual(result["timeout_seconds"], 1)
        self.assertNotIn("warning", result)

    def test_unexpected_exception_is_wrapped(self):
        self.api.find_active_log_alert_configs_without_preload_content.side_effect = RuntimeError("kaput")
        result = self.run_async(self.client.find_active_log_alert_configs(api_client=self.api))
        self.assertIn("kaput", result["error"])


class TestRealSdkSerialization(unittest.TestCase):
    """The raw path relies on private SDK serializers; fail loudly if an SDK upgrade breaks them."""

    def test_serializers_accept_plain_dict_bodies(self):
        log_api, client_module, config_module = import_with_real_sdk(
            "instana_client.api.log_alert_configuration_api",
            "instana_client.api_client",
            "instana_client.configuration",
        )
        sdk = client_module.ApiClient(config_module.Configuration(
            host="https://x.instana.io", api_key={"ApiKeyAuth": "t"}, api_key_prefix={"ApiKeyAuth": "apiToken"}))
        common = {"_request_auth": None, "_content_type": None, "_headers": None, "_host_index": 0}
        logs = log_api.LogAlertConfigurationApi(sdk)
        body = {"name": "n", "groupBy": [{"tagName": "log.level", "key": None}]}

        method, url, _, sent, _ = logs._create_log_alert_config_serialize(log_alert_config=body, **common)
        self.assertEqual((method, url), ("POST", "https://x.instana.io/api/events/settings/global-alert-configs/logs"))
        self.assertEqual(sent["groupBy"], [{"tagName": "log.level", "key": None}])

        method, url, _, sent, _ = logs._update_log_alert_config_serialize(id="a1", log_alert_config=body, **common)
        self.assertEqual(url, "https://x.instana.io/api/events/settings/global-alert-configs/logs/a1")
        self.assertEqual(sent, body)

    def test_enabled_false_reaches_the_wire(self):
        """The SDK serializer keeps enabled=false, so the server is what ignores it on create (see _disable_after_create)."""
        log_api, client_module, config_module = import_with_real_sdk(
            "instana_client.api.log_alert_configuration_api",
            "instana_client.api_client",
            "instana_client.configuration",
        )
        sdk = client_module.ApiClient(config_module.Configuration(
            host="https://x.instana.io", api_key={"ApiKeyAuth": "t"}, api_key_prefix={"ApiKeyAuth": "apiToken"}))
        common = {"_request_auth": None, "_content_type": None, "_headers": None, "_host_index": 0}
        body = {"name": "n", "enabled": False, "alertChannelIds": []}

        param = log_api.LogAlertConfigurationApi(sdk)._create_log_alert_config_serialize(log_alert_config=body, **common)
        self.assertIs(param[3]["enabled"], False)


if __name__ == "__main__":
    unittest.main()

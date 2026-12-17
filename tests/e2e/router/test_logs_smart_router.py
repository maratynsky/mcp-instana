"""Mocked e2e tests for the logs smart router."""

from unittest.mock import AsyncMock

import pytest

from src.router.logs_smart_router import LogsSmartRouterMCPTool

LOG_RULE = {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}


def _payload():
    return {
        "name": "Error logs",
        "description": "d",
        "granularity": 600000,
        "timeThreshold": {"type": "violationsInSequence", "timeWindow": 600000},
        "tagFilterExpression": None,
        "rules": [{
            "rule": LOG_RULE,
            "thresholdOperator": ">",
            "thresholds": {"CRITICAL": {"type": "staticThreshold", "value": 100}},
        }],
    }


@pytest.fixture
def router(instana_credentials):
    tool = LogsSmartRouterMCPTool(instana_credentials["api_token"], instana_credentials["base_url"])
    tool.log_alert_client = AsyncMock()
    tool.log_analyze_client = AsyncMock()
    tool.log_analyze_client.get_logs.return_value = {"items": []}
    tool.log_analyze_client.get_log_volume_usage.return_value = {"items": []}
    tool.log_alert_client.find_active_log_alert_configs.return_value = {"configs": []}
    tool.log_alert_client.create_log_alert_config.return_value = {"id": "alert-1"}
    tool.log_alert_client.delete_log_alert_config.return_value = {"deleted": True}
    return tool


class TestLogsSmartRouterE2E:
    """Dispatch and validation tests for LogsSmartRouterMCPTool."""

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_invalid_resource_type_returns_elicitation(self, router):
        result = await router.manage_logs(resource_type="bogus", operation="get_logs")
        assert result["elicitation_needed"] is True
        assert result["reason"] == "invalid_resource_type"

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_invalid_analyze_operation_returns_elicitation(self, router):
        result = await router.manage_logs(resource_type="analyze", operation="bogus")
        assert result["elicitation_needed"] is True
        assert result["reason"] == "invalid_operation"
        router.log_analyze_client.get_logs.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_get_logs_forwards_to_analyze_client(self, router):
        await router.manage_logs(
            resource_type="analyze",
            operation="get_logs",
            params={"time_frame": {"windowSize": 900000}, "retrieval_size": 5},
        )
        kwargs = router.log_analyze_client.get_logs.call_args.kwargs
        assert kwargs["time_frame"] == {"windowSize": 900000}
        assert kwargs["retrieval_size"] == 5
        assert kwargs["tool_name"] == "manage_logs"

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_log_volume_usage_converts_milliseconds_to_seconds(self, router):
        await router.manage_logs(
            resource_type="analyze",
            operation="get_log_volume_usage",
            params={"from_time": 1742369820000, "to_time": 1742373420000},
        )
        kwargs = router.log_analyze_client.get_log_volume_usage.call_args.kwargs
        assert kwargs["from_ts"] == 1742369820
        assert kwargs["to_ts"] == 1742373420

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_invalid_alert_operation_returns_elicitation(self, router):
        result = await router.manage_logs(resource_type="alert", operation="bogus")
        assert result["elicitation_needed"] is True
        assert result["reason"] == "invalid_operation"

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_find_active_forwards_to_alert_client(self, router):
        await router.manage_logs(resource_type="alert", operation="find_active")
        router.log_alert_client.find_active_log_alert_configs.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_create_forwards_valid_payload(self, router):
        await router.manage_logs(resource_type="alert", operation="create", params={"payload": _payload()})
        kwargs = router.log_alert_client.create_log_alert_config.call_args.kwargs
        assert kwargs["payload"]["name"] == "Error logs"
        assert kwargs["tool_name"] == "manage_logs"

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_create_without_payload_returns_elicitation(self, router):
        result = await router.manage_logs(resource_type="alert", operation="create")
        assert result["elicitation_needed"] is True
        router.log_alert_client.create_log_alert_config.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_delete_requires_id(self, router):
        result = await router.manage_logs(resource_type="alert", operation="delete")
        assert result["elicitation_needed"] is True
        router.log_alert_client.delete_log_alert_config.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.mocked
    async def test_delete_forwards_id(self, router):
        await router.manage_logs(resource_type="alert", operation="delete", params={"id": "alert-1"})
        assert router.log_alert_client.delete_log_alert_config.call_args.kwargs["id"] == "alert-1"

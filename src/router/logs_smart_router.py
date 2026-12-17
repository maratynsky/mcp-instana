"""
Smart Router Tool for Logs

This module provides a unified MCP tool (``manage_logs``) that routes log related operations
to the specialized log tools. It manages Log Smart Alert configurations (``resource_type="alert"``)
and log analytics: searching log records and reading the log volume (``resource_type="analyze"``).
"""

import logging
from typing import Any, Dict, List, Optional

from fastmcp import Context
from mcp.types import ToolAnnotations

from src.core.elicitation import missing_param
from src.core.pagination import apply_navigation, page_kwargs
from src.core.timestamp_utils import (
    DEFAULT_TIMEZONE,
    check_time_order,
    convert_datetime_param,
    convert_nested_datetime_param,
    utc_now_ms,
)
from src.core.utils import BaseInstanaClient, parse_payload, register_as_tool
from src.core.validation import StructureValidator

logger = logging.getLogger(__name__)

VALID_RESOURCE_TYPES = ["alert", "analyze"]
ANALYZE_VALID_OPERATIONS = ["get_logs", "get_log_volume_usage"]
# Default range of get_log_volume_usage when from_time is omitted
DEFAULT_VOLUME_RANGE_SECONDS = 86400
ALERT_VALID_OPERATIONS = [
    "find_active",
    "find",
    "find_versions",
    "create",
    "update",
    "delete",
    "enable",
    "disable",
    "restore",
]
# Operations that only need an alert config `id`
ALERT_ID_ONLY_OPERATIONS = ["delete", "enable", "disable", "find_versions"]
ALERT_ID_HINT = "Use resource_type='alert', operation='find_active' to list alert config IDs"
GROUP_BY_EXAMPLE = '[{"tagName": "log.level", "key": null}]'

PARAM_ALERT_ID = "id"
PARAM_ALERT_IDS = "alert_ids"
PARAM_VALID_ON = "valid_on"
PARAM_PAYLOAD = "payload"
PARAM_CREATED = "created"
PARAM_TIME_FRAME = "time_frame"
PARAM_TAG_FILTER_EXPRESSION = "tag_filter_expression"
PARAM_REQUESTED_TAGS = "requested_tags"
PARAM_RETRIEVAL_SIZE = "retrieval_size"
PARAM_OFFSET = "offset"
PARAM_ORDER_DIRECTION = "order_direction"
PARAM_FROM_TIME = "from_time"
PARAM_TO_TIME = "to_time"
PARAM_GROUPING_TAG = "grouping_tag"


def _coerce_id(value: Any) -> Any:
    """The SDK requires a str id; MCP clients sometimes send a number. Leave falsy values for the missing-param check."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return value


def _coerce_created(value: Any) -> int:
    """Return ``value`` as a positive int (int, integral float or digit string); raise ``ValueError`` otherwise."""
    number: Optional[int] = None
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    elif isinstance(value, str):
        try:
            number = int(value.strip())
        except ValueError:
            number = None
    if number is None or number <= 0:
        raise ValueError(f"'created' must be a positive Unix timestamp in milliseconds, got {value!r}")
    return number


class LogsSmartRouterMCPTool(BaseInstanaClient):
    """Smart router for log operations. Routes Log Smart Alert and log analytics operations to their clients."""

    def __init__(self, read_token: str, base_url: str):
        """Initialize the Smart Router Logs MCP tool."""
        super().__init__(read_token=read_token, base_url=base_url)

        # Lazy import to avoid circular dependencies
        from src.logs.log_alert_config import LogAlertMCPTools
        from src.logs.log_analyze import LogAnalyzeMCPTools

        self.log_alert_client = LogAlertMCPTools(read_token, base_url)
        self.log_analyze_client = LogAnalyzeMCPTools(read_token, base_url)
        logger.info("Smart Router Logs initialized with Alert and Analyze tools")

    @register_as_tool(
        title="Manage Instana Log Resources",
        # destructiveHint stays False on purpose: `delete` is a soft delete that `restore` can undo.
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False),
        description="""Unified Instana log manager. Searches log records, reports the log volume, and manages Log Smart Alert configurations.

Resource Types:
    - "analyze": Read-only log analytics (search log records, get the log volume usage)
    - "alert": Read and manage Log Smart Alert configurations (create, update, delete, enable, disable, restore)

ANALYZE (resource_type="analyze"):
    operations: get_logs, get_log_volume_usage
    params: {time_frame, tag_filter_expression, requested_tags, retrieval_size, offset, order_direction,
             from_time, to_time, grouping_tag}

    get_logs - Search log records in a time window. No params are required: the default is the last hour, newest first.
        - time_frame: {"windowSize": <ms>, "to": <time>}. "to" defaults to now, windowSize to 1 hour (3600000), max ~31 days.
        - tag_filter_expression: optional filter. For log tags the entity is "NOT_APPLICABLE":
            {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS", "entity": "NOT_APPLICABLE", "value": "ERROR"}
            Combine filters with {"type": "EXPRESSION", "logicalOperator": "AND", "elements": [...]}.
        - requested_tags: tags to return for each log, at most 10 (default ["log.timestamp", "log.level", "log.message", "log.custom"]).
            Available: aws.ecs.containerId, aws.ecs.containerName, containerd.containerId, crio.containerId, docker.containerId,
            docker.containerName, expiration.ts.seconds, garden.containerId, host.name, kubernetes.cluster.name,
            kubernetes.container.name, kubernetes.deployment.name, kubernetes.namespace.name, kubernetes.node.name,
            kubernetes.pod.name, log.applications, log.custom, log.exception.message, log.exception.stackTrace,
            log.exception.type, log.file.path, log.hostId, log.level, log.message, log.streamName, log.timestamp,
            log.traceId, process.id
        - retrieval_size: logs per call, 1-200 (default 20)
        - offset: logs to skip, 0-2000 (default 0). The response has `canLoadMore` and, when more logs exist, `next_offset`:
            repeat the call with that offset to read the next page. Past offset 2000 narrow the time frame or the filter.
        - order_direction: "DESC" (default, newest first) or "ASC"
        The response has items, count, totalHits (all matches, not just this page) and canLoadMore.
        Log messages can be long: keep retrieval_size small and filter by tag instead of reading everything.
    get_log_volume_usage - Aggregated log volume (`logVolume`, in bytes) for a time range
        - from_time / to_time: Unix timestamp (ms) OR datetime/relative string (see Time parameters). to_time defaults to now,
          from_time to 24 hours before to_time.
        - grouping_tag: optional, one of kubernetes_cluster_name, kubernetes_daemonset_name, kubernetes_namespace_name,
          kubernetes_deployment_name, host_name, zone, perspective_id. This tag uses underscores, unlike the log tags above.
    An HTTP 403 means the API token is not allowed to read logs.

ALERT (resource_type="alert"):
    operations: find_active, find, find_versions, create, update, delete, enable, disable, restore
    params: {id, alert_ids, valid_on, payload, created, page, page_size}

    find_active - List the Log Smart Alert configurations, newest first. No params required.
        - alert_ids: Optional list of alert config IDs to restrict the result to
        - page / page_size: Optional paging (default page 1, 10 per page, max 100). The response has a
          `pagination` object; to continue pass its `next_operation` (for example "page_2") as the operation.
    find - Get one alert configuration by ID (this may return a deleted configuration)
        - id: alert configuration ID (required)
        - valid_on: Unix timestamp (ms) OR datetime string (e.g. "YYYY-MM-DD HH:mm:ss|UTC") to get the version active at
          that time (optional, default is the latest version)
    find_versions - List every version of an alert configuration (id required). Each version has `created` (ms).
    create - Create an alert configuration (payload required)
    update - Update an alert configuration (id and payload required). Send the COMPLETE configuration (a partial
        payload is rejected): call find first, apply your changes to the result and send it back. Server-managed
        fields (id, created, ...), the legacy top-level rule/threshold/severity and the threshold `baseline` arrays
        are dropped before sending.
    delete - Delete an alert configuration (id required). This is a soft delete; use find_versions + restore to undo it.
    enable / disable - Enable or disable an alert configuration (id required)
    restore - Restore an alert configuration to an earlier version (id and `created` required; take `created` from find_versions)

    Requires the CanConfigureGlobalLogSmartAlerts permission. An HTTP 403 means the API token lacks it.
    NOTE: create/update/delete/enable/disable/restore change live alerting. Confirm with the user before calling them.
    If a write call times out, the outcome is unknown: check before retrying. After a create timeout use find_active
    (narrow with alert_ids), otherwise a retried create can produce a duplicate alert. After
    update/delete/enable/disable/restore use find or find_versions with the alert id.
    Failures are returned at the top level of the response (`error`, or `elicitation_needed` for missing/invalid input).
    API validation errors (for example `rules[0]...`) are returned unchanged; fix the named field and retry.
    Send either alertChannelIds or alertChannels on create, not both.
    Alert channel IDs are checked against existing channels before create/update; use manage_alert_channels to list them.

    payload for create (required: name, description, granularity, timeThreshold, rules; tagFilterExpression may be null):
        - name, description
        - granularity: 60000, 300000, 600000, 900000, 1200000 or 1800000 (ms)
        - timeThreshold: {"type": "violationsInSequence", "timeWindow": 600000}. timeWindow must be a multiple of granularity.
        - tagFilterExpression: a TAG_FILTER {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS",
            "entity": "NOT_APPLICABLE", "value": "ERROR"}, or an EXPRESSION combining filters, or null (all logs).
            entity is "NOT_APPLICABLE" for log tags such as log.level and log.exception.type.
        - rules: ONE item: {"rule": {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"},
            "thresholdOperator": ">", "thresholds": {"WARNING": {...}, "CRITICAL": {...}}}
            The ONLY rule that exists for logs is alertType "logCount" with metricName "logCount" and aggregation "SUM".
            There is no latency or error-rate rule for logs.
            thresholdOperator: >, >=, <, <=, OUTSIDE, BETWEEN (OUTSIDE and BETWEEN use lowerBound and upperBound, and no value).
            Use WARNING, CRITICAL, or both. Both severities must use the same threshold `type`.
            staticThreshold:  {"type": "staticThreshold", "value": 100}
            adaptiveBaseline: {"type": "adaptiveBaseline", "sensitivityMode": "STANDARD_DEVIATIONS", "sensitivityValue": 1.75,
                "minimumAbsoluteDelta": 10}  (minimumAbsoluteDelta is an integer log count; deviationFactor can be omitted)
        - groupBy (optional, at most one entry): a list of OBJECTS, never plain strings:
            [{"tagName": "log.level", "key": null}]. A list of strings such as ["log.level"] is rejected.
        - alertChannelIds (list) or alertChannels ({"WARNING": [ids], "CRITICAL": [ids]}); send one of them, not both
        - gracePeriod (ms or null), enabled (bool). The server ignores enabled=false on create (it creates the alert enabled),
            so the tool disables the alert right after creating it and returns the stored state. The alert can be live for a
            moment in between, and a `warning` in the result means it may still be enabled: run operation='disable'.
        - customPayloadFields (max 20): {"type": "staticString", "key": "team", "value": "ops"} or
            {"type": "dynamic", "key": "level", "value": {"tagName": "log.level"}} (dynamic value is an object)
    payload for update: all the create fields. Unlike create, the result of find can be edited and sent back.

Time parameters:
    - Relative to now: "now", "yesterday", "<N> seconds|minutes|hours|days|weeks ago" or "in <N> seconds|minutes|hours|days|weeks".
    - Absolute time (only when the user gave one): <unix_timestamp_milliseconds>, "YYYY-MM-DDTHH:mm:ssZ" or "YYYY-MM-DD HH:mm:ss|UTC".
    - Never guess or invent the current date or time.

Args:
    resource_type: "analyze" or "alert"
    operation: Specific operation for the resource type
    params: Operation-specific parameters (optional)

Returns:
    Dictionary with results from the appropriate tool

Examples:
    resource_type="analyze", operation="get_logs"
    resource_type="analyze", operation="get_logs", params={"time_frame": {"windowSize": 900000}, "tag_filter_expression": {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS", "entity": "NOT_APPLICABLE", "value": "ERROR"}, "retrieval_size": 50}
    resource_type="analyze", operation="get_logs", params={"time_frame": {"windowSize": 3600000, "to": "2026-01-15 10:00:00|UTC"}, "requested_tags": ["log.timestamp", "log.level", "log.message", "kubernetes.pod.name"], "offset": 50}
    resource_type="analyze", operation="get_log_volume_usage", params={"from_time": "7 days ago", "grouping_tag": "kubernetes_namespace_name"}
    resource_type="alert", operation="find_active"
    resource_type="alert", operation="find_active", params={"page": 2, "page_size": 20}
    resource_type="alert", operation="find", params={"id": "alert-123"}
    resource_type="alert", operation="create", params={"payload": {"name": "Error logs spike", "description": "More than 100 ERROR log lines", "granularity": 600000, "timeThreshold": {"type": "violationsInSequence", "timeWindow": 600000}, "tagFilterExpression": {"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS", "entity": "NOT_APPLICABLE", "value": "ERROR"}, "rules": [{"rule": {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}, "thresholdOperator": ">", "thresholds": {"CRITICAL": {"type": "staticThreshold", "value": 100}}}], "alertChannelIds": ["channel-1"]}}
    resource_type="alert", operation="create", params={"payload": {"name": "Log volume by level", "description": "Log count grouped by level", "granularity": 600000, "timeThreshold": {"type": "violationsInSequence", "timeWindow": 600000}, "tagFilterExpression": null, "groupBy": [{"tagName": "log.level", "key": null}], "rules": [{"rule": {"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}, "thresholdOperator": ">", "thresholds": {"WARNING": {"type": "adaptiveBaseline", "sensitivityMode": "STANDARD_DEVIATIONS", "sensitivityValue": 1.75, "minimumAbsoluteDelta": 10}, "CRITICAL": {"type": "adaptiveBaseline", "sensitivityMode": "STANDARD_DEVIATIONS", "sensitivityValue": 3.0, "minimumAbsoluteDelta": 10}}}], "alertChannelIds": ["channel-1"]}}
    resource_type="alert", operation="disable", params={"id": "alert-123"}
    resource_type="alert", operation="find_versions", params={"id": "alert-123"}
    resource_type="alert", operation="restore", params={"id": "alert-123", "created": <unix_timestamp_milliseconds>}"""
    )
    async def manage_logs(
        self,
        resource_type: str,
        operation: str,
        params: Optional[Dict[str, Any]] = None,
        ctx: Optional[Context] = None,
    ) -> Dict[str, Any]:
        """Unified Instana log manager (log analytics and Log Smart Alert configurations)."""
        try:
            logger.debug(f"Logs Router: resource_type={resource_type}, operation={operation}")
            if params is None:
                params = {}

            if resource_type not in VALID_RESOURCE_TYPES:
                return {
                    "elicitation_needed": True,
                    "reason": "invalid_resource_type",
                    "api_error": [{
                        "field": "resource_type",
                        "issue": f"'{resource_type}' is not a valid resource type",
                        "expected": VALID_RESOURCE_TYPES,
                    }],
                    "message": f"Invalid resource_type '{resource_type}'. Must be one of: {VALID_RESOURCE_TYPES}",
                }
            if resource_type == "analyze":
                return await self._handle_analyze(operation, params, ctx)
            return await self._handle_alert(operation, params, ctx)

        except Exception as e:
            # Log only the parameter names and identifiers: alert payloads can hold sensitive text.
            safe_params = {
                "keys": sorted(params) if isinstance(params, dict) else None,
                "id": params.get(PARAM_ALERT_ID) if isinstance(params, dict) else None,
            }
            logger.error(
                f"Error in logs smart router: {e} | "
                f"resource_type={resource_type}, operation={operation}, params={safe_params}",
                exc_info=True,
            )
            return {
                "error": f"Smart router error: {e!s}",
                "resource_type": resource_type,
                "operation": operation,
            }

    @staticmethod
    def _invalid_analyze_operation(operation: str) -> Dict[str, Any]:
        return {
            "elicitation_needed": True,
            "reason": "invalid_operation",
            "api_error": [{
                "field": "operation",
                "issue": f"'{operation}' is not a valid analyze operation",
                "expected": ANALYZE_VALID_OPERATIONS,
            }],
            "message": f"Invalid operation '{operation}' for resource_type 'analyze'. Valid operations: {ANALYZE_VALID_OPERATIONS}",
        }

    @staticmethod
    def _invalid_time(field: str, error: str) -> Dict[str, Any]:
        return {
            "elicitation_needed": True,
            "reason": "invalid_time_params",
            "api_error": [{
                "field": field,
                "issue": error,
                "expected": "Unix timestamp (ms) or datetime string (e.g., 'YYYY-MM-DD HH:mm:ss|UTC'; the zone defaults to UTC if omitted)",
            }],
            "message": error,
        }

    @staticmethod
    def _structure_errors(time_frame: Any, tag_filter_expression: Any) -> Optional[Dict[str, Any]]:
        """Collect every structural problem of the time frame and tag filter in one pass."""
        errors: List[str] = []
        for validate, value in (
            (StructureValidator.validate_tag_filter_expression, tag_filter_expression),
            (StructureValidator.validate_time_frame, time_frame),
        ):
            found = validate(value)
            if found:
                errors.extend(found["api_error"])
        if not errors:
            return None
        return {
            "elicitation_needed": True,
            "reason": f"analyze 'get_logs' payload has {len(errors)} validation problem(s)",
            "api_error": errors,
            "message": (
                f"The analyze 'get_logs' payload has {len(errors)} problem(s). Correct all issues below and retry:\n"
                + "\n".join(f"  - {e}" for e in errors)
            ),
        }

    async def _analyze_get_logs(self, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        time_frame = params.get(PARAM_TIME_FRAME)
        conversion = convert_nested_datetime_param(params, PARAM_TIME_FRAME, "to", default_timezone=DEFAULT_TIMEZONE)
        if "error" in conversion:
            return self._invalid_time("time_frame.to", conversion["error"])
        if conversion["converted"]:
            time_frame = conversion["params"][PARAM_TIME_FRAME]

        tag_filter_expression = params.get(PARAM_TAG_FILTER_EXPRESSION)
        invalid = self._structure_errors(time_frame, tag_filter_expression)
        if invalid:
            return invalid

        return await self.log_analyze_client.get_logs(
            time_frame=time_frame,
            tag_filter_expression=tag_filter_expression,
            requested_tags=params.get(PARAM_REQUESTED_TAGS),
            retrieval_size=params.get(PARAM_RETRIEVAL_SIZE),
            offset=params.get(PARAM_OFFSET),
            order_direction=params.get(PARAM_ORDER_DIRECTION),
            ctx=ctx, resource_type="analyze", tool_name="manage_logs",
        )

    async def _analyze_log_volume_usage(self, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        """The API takes Unix timestamps in SECONDS. Callers pass milliseconds like everywhere else; convert here."""
        bounds: Dict[str, Optional[int]] = {PARAM_FROM_TIME: None, PARAM_TO_TIME: None}
        for name in bounds:
            value = params.get(name)
            if value is None:
                continue
            conversion = convert_datetime_param(value, name, default_timezone=DEFAULT_TIMEZONE)
            if "error" in conversion:
                return self._invalid_time(name, conversion["error"])
            bounds[name] = conversion["value"] // 1000

        order_error = check_time_order(bounds[PARAM_FROM_TIME], bounds[PARAM_TO_TIME], PARAM_FROM_TIME, PARAM_TO_TIME)
        if order_error:
            return self._invalid_time(PARAM_FROM_TIME, order_error)

        to_ts = bounds[PARAM_TO_TIME] if bounds[PARAM_TO_TIME] is not None else utc_now_ms() // 1000
        from_ts = bounds[PARAM_FROM_TIME] if bounds[PARAM_FROM_TIME] is not None else to_ts - DEFAULT_VOLUME_RANGE_SECONDS
        return await self.log_analyze_client.get_log_volume_usage(
            from_ts=from_ts,
            to_ts=to_ts,
            grouping_tag=params.get(PARAM_GROUPING_TAG),
            ctx=ctx, resource_type="analyze", tool_name="manage_logs",
        )

    async def _handle_analyze(self, operation: str, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        """Route a log analytics operation to the analyze client after pre-flight validation.

        Returns:
            ``{"resource_type", "operation", "results"}`` on success. For an error or an elicitation
            request the dict is returned flat alongside ``resource_type`` and ``operation``.
        """
        if operation not in ANALYZE_VALID_OPERATIONS:
            return self._invalid_analyze_operation(operation)

        if operation == "get_logs":
            result = await self._analyze_get_logs(params, ctx)
        else:
            result = await self._analyze_log_volume_usage(params, ctx)

        if isinstance(result, dict) and ("error" in result or result.get("elicitation_needed")):
            return {"resource_type": "analyze", "operation": operation, **result}
        return {"resource_type": "analyze", "operation": operation, "results": result}

    @staticmethod
    def _invalid_alert_operation(operation: str) -> Dict[str, Any]:
        return {
            "elicitation_needed": True,
            "reason": "invalid_operation",
            "api_error": [{
                "field": "operation",
                "issue": f"'{operation}' is not a valid alert operation",
                "expected": ALERT_VALID_OPERATIONS,
            }],
            "message": f"Invalid operation '{operation}' for resource_type 'alert'. Valid operations: {ALERT_VALID_OPERATIONS}",
        }

    @staticmethod
    def _check_group_by(payload: Dict[str, Any]) -> List[Dict[str, str]]:
        """``groupBy`` is a list of ``{"tagName": ..., "key": ...}`` objects; the API answers a plain string with an opaque 400."""
        group_by = payload.get("groupBy")
        if group_by is None:
            return []
        if not isinstance(group_by, list):
            return [{"field": "groupBy", "issue": f"groupBy must be a list of objects, for example {GROUP_BY_EXAMPLE}"}]
        issues = []
        for index, entry in enumerate(group_by):
            if isinstance(entry, dict) and isinstance(entry.get("tagName"), str) and entry["tagName"]:
                continue
            tag = f"'{entry}'" if isinstance(entry, str) else repr(entry)
            example = f'[{{"tagName": "{entry}", "key": null}}]' if isinstance(entry, str) and entry else GROUP_BY_EXAMPLE
            issues.append({
                "field": f"groupBy[{index}]",
                "issue": f"groupBy entries must be objects with a tagName, not plain values (got {tag})",
                "hint": f"Use {example}",
            })
        return issues

    @staticmethod
    def _check_channels(operation: str, payload: Dict[str, Any]) -> List[Dict[str, str]]:
        """On create, alertChannelIds and alertChannels are mutually exclusive (a config copied from find carries both)."""
        if operation == "create" and payload.get("alertChannelIds") and payload.get("alertChannels"):
            return [{"field": "alertChannels", "issue": "send either alertChannelIds or alertChannels, not both"}]
        return []

    @classmethod
    def _validate_alert_payload(cls, operation: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Cheap pre-flight checks for create/update payloads; everything else is left to the server."""
        issues = cls._check_group_by(payload) + cls._check_channels(operation, payload)
        if not issues:
            return None
        return {
            "elicitation_needed": True,
            "reason": "invalid_payload",
            "api_error": issues,
            "message": f"Invalid alert payload for {operation}. Fix the listed fields and retry.",
        }

    async def _alert_find_active(self, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        return await self.log_alert_client.find_active_log_alert_configs(
            alert_ids=params.get(PARAM_ALERT_IDS),
            ctx=ctx,
            resource_type="alert", tool_name="manage_logs",
            **page_kwargs(params),
        )

    async def _alert_find(self, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        alert_id = _coerce_id(params.get(PARAM_ALERT_ID))
        valid_on = params.get(PARAM_VALID_ON)
        if not alert_id:
            return missing_param("id", "id is required for find", ALERT_ID_HINT)
        if valid_on is not None:
            conversion = convert_datetime_param(valid_on, PARAM_VALID_ON)
            if "error" in conversion:
                return missing_param(
                    PARAM_VALID_ON,
                    conversion["error"],
                    "valid_on is a Unix timestamp in milliseconds or a datetime string with timezone",
                    reason="invalid_time_params",
                )
            valid_on = conversion["value"]
        return await self.log_alert_client.find_log_alert_config(
            id=alert_id,
            valid_on=valid_on,
            ctx=ctx,
            resource_type="alert", tool_name="manage_logs",
        )

    async def _alert_write(self, operation: str, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        """Handle create and update."""
        alert_id = _coerce_id(params.get(PARAM_ALERT_ID))
        if operation == "update" and not alert_id:
            return missing_param("id", "id is required for update", ALERT_ID_HINT)

        payload = parse_payload(params.get(PARAM_PAYLOAD))
        payload_hint = "Provide the alert configuration as a JSON object. See the payload fields in the tool description."
        if not isinstance(payload, dict):
            return missing_param("payload", f"payload for {operation} must be a JSON object", payload_hint)
        if "error" in payload and len(payload) == 1:
            return missing_param(
                "payload", f"payload is required for {operation}: {payload['error']}", payload_hint
            )

        invalid = self._validate_alert_payload(operation, payload)
        if invalid:
            return invalid

        if operation == "create":
            return await self.log_alert_client.create_log_alert_config(
                payload=payload, ctx=ctx, resource_type="alert", tool_name="manage_logs",
            )
        return await self.log_alert_client.update_log_alert_config(
            id=alert_id, payload=payload, ctx=ctx, resource_type="alert", tool_name="manage_logs",
        )

    async def _alert_id_only(self, operation: str, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        """Handle delete, enable, disable and find_versions."""
        alert_id = _coerce_id(params.get(PARAM_ALERT_ID))
        if not alert_id:
            return missing_param("id", f"id is required for {operation}", ALERT_ID_HINT)
        client_method = {
            "delete": self.log_alert_client.delete_log_alert_config,
            "enable": self.log_alert_client.enable_log_alert_config,
            "disable": self.log_alert_client.disable_log_alert_config,
            "find_versions": self.log_alert_client.find_log_alert_config_versions,
        }[operation]
        return await client_method(id=alert_id, ctx=ctx, resource_type="alert", tool_name="manage_logs")

    async def _alert_restore(self, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        alert_id = _coerce_id(params.get(PARAM_ALERT_ID))
        created = params.get(PARAM_CREATED)
        if not alert_id:
            return missing_param("id", "id is required for restore", ALERT_ID_HINT)
        created_hint = "Use operation='find_versions' to list versions and take a 'created' timestamp"
        if created is None:
            return missing_param("created", "created is required for restore", created_hint)
        try:
            created = _coerce_created(created)
        except ValueError as e:
            return missing_param("created", str(e), created_hint, reason="invalid_param")
        return await self.log_alert_client.restore_log_alert_config(
            id=alert_id, created=created, ctx=ctx, resource_type="alert", tool_name="manage_logs",
        )

    async def _handle_alert(self, operation: str, params: Dict[str, Any], ctx) -> Dict[str, Any]:
        """Route a log alert operation to the alert client after pre-flight validation.

        Returns:
            ``{"resource_type", "operation", "results"}`` on success. For an error or an elicitation
            request the client's dict is returned flat alongside ``resource_type`` and ``operation``
            so ``error`` / ``elicitation_needed`` are visible at the top level.
        """
        # Pagination navigation (shared, stateless - src/core/pagination.py):
        # page_N / next / previous / go_to_page re-run find_active on that page.
        operation, params, nav_error = apply_navigation(operation, params, "find_active")
        if nav_error:
            return nav_error

        if operation not in ALERT_VALID_OPERATIONS:
            return self._invalid_alert_operation(operation)

        if operation == "find_active":
            result = await self._alert_find_active(params, ctx)
        elif operation == "find":
            result = await self._alert_find(params, ctx)
        elif operation in ("create", "update"):
            result = await self._alert_write(operation, params, ctx)
        elif operation in ALERT_ID_ONLY_OPERATIONS:
            result = await self._alert_id_only(operation, params, ctx)
        else:
            result = await self._alert_restore(params, ctx)

        # Errors and elicitation requests stay at the top level so a caller that only checks the
        # top-level keys does not mistake a failed write for a success.
        if isinstance(result, dict) and ("error" in result or result.get("elicitation_needed")):
            return {"resource_type": "alert", "operation": operation, **result}

        return {"resource_type": "alert", "operation": operation, "results": result}

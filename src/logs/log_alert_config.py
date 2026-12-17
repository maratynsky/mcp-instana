"""
Log Alert MCP Tools Module

Inner client for Log Smart Alert configurations
(``/api/events/settings/global-alert-configs/logs``). It is called by
``src/router/logs_smart_router.py`` and is not registered as an MCP tool itself.
"""

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

import urllib3

from src.core.alert_config_utils import parse_single_alert_config_response
from src.core.elicitation import missing_param
from src.core.pagination import build_pagination, normalize_page_args
from src.core.utils import (
    BaseInstanaClient,
    _api_timeout,
    call_sdk_fn,
    decode_response,
    sdk_call_with_keepalive,
    stream_json_array_page,
    with_header_auth,
)

try:
    from instana_client.api.event_settings_api import EventSettingsApi
    from instana_client.api.log_alert_configuration_api import LogAlertConfigurationApi
except ImportError:
    logger = logging.getLogger(__name__)
    logger.error("Failed to import log alert configuration API", exc_info=True)
    raise

logger = logging.getLogger(__name__)

REQUIRED_PERMISSION = "CanConfigureGlobalLogSmartAlerts"

_ID_HINT = "Use resource_type='alert', operation='find_active' to list alert config IDs"
_CREATE_CHECK = "Check with find_active (narrow with alert_ids) before retrying, otherwise a retry can create a duplicate."
_ID_CHECK = "Check with find or find_versions (with the alert id) before retrying."

# Fields the server owns. They are echoed by GET but are not part of the writable config.
_SERVER_ONLY_FIELDS = ("id", "created", "initialCreated", "readOnly", "displayUrl")
# Legacy single-rule fields echoed by GET; the server rejects them (422) when ``rules`` is set.
_LEGACY_RULE_FIELDS = ("rule", "threshold", "severity")


# Longest API error body returned to the caller.
_MAX_ERROR_TEXT = 2000

# Failures where the request provably never left the client, so a retry is safe.
_NOT_SENT = (urllib3.exceptions.NewConnectionError, urllib3.exceptions.ConnectTimeoutError)


def _raw_call(api_client, serialize_name: str, **kwargs):
    """Send a raw dict body through the SDK transport and return the HTTP response.

    The SDK's typed ``LogAlertConfig`` model adds null fields (``severity``, ``threshold``, ...) and
    cannot carry every field the server accepts, so create/update bypass the model and reuse the SDK's
    own request serializer and transport, as the website and mobile app alert clients do.

    This relies on private SDK methods (``_*_serialize`` and the ``call_api`` tuple shape).
    ``instana-client`` is pinned to an exact version in pyproject.toml.
    """
    param = getattr(api_client, serialize_name)(
        _request_auth=None, _content_type=None, _headers=None, _host_index=0, **kwargs
    )
    # HTTP-level timeout slightly above the wall-clock limit so the worker thread cannot outlive it for long.
    return api_client.api_client.call_api(*param, _request_timeout=float(_api_timeout() + 10)).response


async def _call(
    fn,
    ctx,
    operation_name: str,
    resource_type: Optional[str],
    tool_name: Optional[str],
    unknown_outcome_hint: Optional[str] = None,
    **kwargs,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Call the SDK; return ``(response, None)`` on success or ``(None, error_dict)`` on failure.

    HTTP status >= 400 becomes ``{"error": "API error (status N): <body>", "status_code": N}`` with the
    body unchanged (truncated to ``_MAX_ERROR_TEXT``). Failures are logged at WARNING (status only; the
    body can echo the payload and is logged at DEBUG). When ``unknown_outcome_hint`` is given the call is
    a write: a timeout then carries a ``warning`` saying the outcome is unknown, with that hint.
    """
    response = await sdk_call_with_keepalive(
        call_sdk_fn(fn, **kwargs),
        ctx=ctx,
        operation_name=operation_name,
        resource_type=resource_type,
        tool_name=tool_name,
    )
    # sdk_call_with_keepalive returns an error dict (not a response) on timeout.
    if isinstance(response, dict):
        if unknown_outcome_hint and "timeout_seconds" in response:
            # The request runs in a worker thread and may still complete, so a retry could duplicate the write.
            logger.warning("%s timed out; the outcome of this write is unknown", operation_name)
            response = {**response, "warning": f"The outcome of this write is unknown. {unknown_outcome_hint}"}
        return None, response
    if response.status >= 400:
        text = decode_response(response) if response.data else "No error details available (empty response body)"
        text = text[:_MAX_ERROR_TEXT]
        logger.warning("%s failed with status %s", operation_name, response.status)
        logger.debug("%s error body: %s", operation_name, text)
        return None, {"error": f"API error (status {response.status}): {text}", "status_code": response.status}
    return response, None


def _write_failure(operation_name: str, e: Exception, unknown_outcome_hint: str) -> Dict[str, Any]:
    """Error dict for an unexpected exception raised by a write.

    A transport error raised mid-request (reset, protocol error, read timeout) may have reached the
    server, so such an error carries a ``warning`` that the caller must not blindly retry.
    """
    result: Dict[str, Any] = {"error": f"Failed to {operation_name.replace('_', ' ')}: {e!s}"}
    if isinstance(e, urllib3.exceptions.HTTPError) and not isinstance(e, _NOT_SENT):
        result["warning"] = f"The outcome of this write is unknown. {unknown_outcome_hint}"
    return result


def _with_permission_hint(error: Dict[str, Any]) -> Dict[str, Any]:
    """Add a readable permission hint to an HTTP 403 error; the API error text stays unchanged."""
    if error.get("status_code") == 403:
        return {
            **error,
            "hint": f"The API token lacks permission for this operation. "
                    f"Log Smart Alert configurations require the {REQUIRED_PERMISSION} permission.",
        }
    return error


def _strip_baselines(body: Dict[str, Any]) -> Dict[str, Any]:
    """Return ``body`` with the server-computed ``baseline`` removed from every ``rules[*].thresholds.*``."""
    rules = body.get("rules")
    if not isinstance(rules, list):
        return body
    cleaned = []
    for item in rules:
        thresholds = item.get("thresholds") if isinstance(item, dict) else None
        if isinstance(thresholds, dict):
            thresholds = {
                sev: ({k: v for k, v in t.items() if k != "baseline"} if isinstance(t, dict) else t)
                for sev, t in thresholds.items()
            }
            item = {**item, "thresholds": thresholds}
        cleaned.append(item)
    return {**body, "rules": cleaned}


class _InvalidChannelsError(ValueError):
    """Raised for a malformed channel field; ``field`` names the offending payload key."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


def _collect_channel_ids(payload: Dict[str, Any]) -> List[str]:
    """Return the unique channel IDs referenced by ``alertChannelIds`` and ``alertChannels``."""
    ids: List[str] = []
    channel_ids = payload.get("alertChannelIds") or []
    if not isinstance(channel_ids, list) or not all(isinstance(c, str) for c in channel_ids):
        raise _InvalidChannelsError("alertChannelIds", "alertChannelIds must be a list of channel ID strings")
    ids.extend(channel_ids)
    by_severity = payload.get("alertChannels") or {}
    if not isinstance(by_severity, dict):
        raise _InvalidChannelsError(
            "alertChannels", 'alertChannels must be an object like {"WARNING": [ids], "CRITICAL": [ids]}'
        )
    for severity_ids in by_severity.values():
        severity_ids = severity_ids or []
        if not isinstance(severity_ids, list) or not all(isinstance(c, str) for c in severity_ids):
            raise _InvalidChannelsError("alertChannels", "alertChannels values must be lists of channel ID strings")
        ids.extend(severity_ids)
    return list(dict.fromkeys(ids))


class LogAlertMCPTools(BaseInstanaClient):
    """Tools for log Smart Alert configurations in Instana MCP."""

    def __init__(self, read_token: str, base_url: str):
        """Initialize the Log Alert MCP tools client."""
        super().__init__(read_token=read_token, base_url=base_url)

    # ------------------------------------------------------------------
    # Read operations
    # ------------------------------------------------------------------

    @with_header_auth(LogAlertConfigurationApi)
    async def find_active_log_alert_configs(
        self,
        alert_ids: Optional[List[str]] = None,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List the Log Smart Alert configurations (newest first), one page at a time.

        Args:
            alert_ids: Optional list of alert config IDs to restrict the result to
            page: 1-based page number (optional, default 1)
            page_size: Items per page (optional, default 10, max 100)
            ctx: The MCP context (optional)

        Returns:
            ``{"configs", "count", "total", "showing", "pagination", "message"}`` or error information.
        """
        try:
            response = await sdk_call_with_keepalive(
                call_sdk_fn(api_client.find_active_log_alert_configs_without_preload_content, alert_ids=alert_ids),
                ctx=ctx,
                operation_name="find_active_log_alert_configs",
                resource_type=resource_type,
                tool_name=tool_name,
            )
            if (err := self.check_response_status(response, "get active log alert configs", logger)):
                return _with_permission_hint(err)
            safe_page, safe_size = normalize_page_args(page, page_size, default_size=10, max_size=100)
            start_idx = (safe_page - 1) * safe_size
            # Stream-parse only the requested page so the full array is never buffered.
            configs, total = stream_json_array_page(response, start_idx=start_idx, end_idx=start_idx + safe_size)
            pagination = build_pagination(safe_page, safe_size, total, list_id="log_alert_configs")
            result: Dict[str, Any] = {
                "configs": configs,
                "count": len(configs),
                "total": total,
                "showing": len(configs),
                "pagination": pagination,
            }
            if total == 0:
                result["message"] = "No active log alert configurations found."
                result["suggestion"] = "You can create a new alert configuration using the 'create' operation."
            else:
                result["message"] = f"Found {total} active log alert configuration(s). Showing {len(configs)}."
            return result
        except Exception as e:
            logger.error(f"Error in find_active_log_alert_configs: {e}", exc_info=True)
            return {"error": f"Failed to get active log alert configs: {e!s}"}

    @with_header_auth(LogAlertConfigurationApi)
    async def find_log_alert_config(
        self,
        id: Optional[str] = None,
        valid_on: Optional[int] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get one Log Smart Alert configuration by ID (this may return a deleted configuration).

        Args:
            id: ID of the alert configuration (required)
            valid_on: Unix timestamp (ms) of the version to retrieve (optional, default latest)
            ctx: The MCP context (optional)
        """
        try:
            if not id:
                return missing_param("id", "id is required for find", _ID_HINT)
            response = await sdk_call_with_keepalive(
                call_sdk_fn(api_client.find_log_alert_config_without_preload_content, id=id, valid_on=valid_on),
                ctx=ctx,
                operation_name="find_log_alert_config",
                resource_type=resource_type,
                tool_name=tool_name,
            )
            if (err := self.check_response_status(response, "get log alert config", logger)):
                return _with_permission_hint(err)
            return parse_single_alert_config_response(response)
        except Exception as e:
            logger.error(f"Error in find_log_alert_config: {e}", exc_info=True)
            return {"error": f"Failed to get log alert config: {e!s}"}

    @with_header_auth(LogAlertConfigurationApi)
    async def find_log_alert_config_versions(
        self,
        id: Optional[str] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List all versions of a Log Smart Alert configuration (the ``created`` values feed restore)."""
        try:
            if not id:
                return missing_param("id", "id is required for find_versions", _ID_HINT)
            response = await sdk_call_with_keepalive(
                call_sdk_fn(api_client.find_log_alert_config_versions_without_preload_content, id=id),
                ctx=ctx,
                operation_name="find_log_alert_config_versions",
                resource_type=resource_type,
                tool_name=tool_name,
            )
            if (err := self.check_response_status(response, "get log alert config versions", logger)):
                return _with_permission_hint(err)
            versions = json.loads(decode_response(response)) if response.data else []
            if not isinstance(versions, list):
                return {"error": "Unexpected response from the versions endpoint (expected a list)."}
            return {"versions": versions, "count": len(versions)}
        except Exception as e:
            logger.error(f"Error in find_log_alert_config_versions: {e}", exc_info=True)
            return {"error": f"Failed to get log alert config versions: {e!s}"}

    # ------------------------------------------------------------------
    # Write operations
    # ------------------------------------------------------------------

    @with_header_auth(EventSettingsApi)
    async def _fetch_channel_ids(
        self,
        wanted: List[str],
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Tuple[Optional[set], Optional[Dict[str, Any]]]:
        """Return ``(existing_ids, None)`` for the wanted channel IDs, or ``(None, error_dict)``."""
        response, error = await _call(
            api_client.get_alerting_channels_without_preload_content,
            ctx, "get_alerting_channels", resource_type, tool_name, ids=wanted,
        )
        if error:
            return None, error
        try:
            return {c.get("id") for c in json.loads(decode_response(response))}, None
        except (json.JSONDecodeError, AttributeError, TypeError):
            return None, {"error": "unreadable response"}

    async def _validate_channels(
        self, payload: Dict[str, Any], ctx, resource_type, tool_name, allow_unverified: bool = False,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Check that every referenced alert channel exists. Returns ``(error, warning)``.

        The server accepts unknown channel IDs silently, so alerts would never be delivered. This
        therefore fails closed: ``error`` is set when a channel is unknown or cannot be verified.
        With ``allow_unverified`` (used by update, where a config copied from ``find`` always
        carries channel IDs) a 403 on the channel lookup is downgraded to a ``warning``.
        """
        try:
            wanted = _collect_channel_ids(payload)
        except _InvalidChannelsError as e:
            return {
                "elicitation_needed": True,
                "reason": "invalid_payload",
                "api_error": [{"field": e.field, "issue": str(e)}],
                "message": f"Invalid alert payload. {e}.",
            }, None
        if not wanted:
            return None, None
        found, error = await self._fetch_channel_ids(wanted, ctx=ctx, resource_type=resource_type, tool_name=tool_name)
        if error:
            if allow_unverified and error.get("status_code") == 403:
                logger.warning("Channel lookup denied (403); proceeding unverified")
                return None, "Alert channel IDs were not verified (missing canConfigureIntegrations permission)."
            return {
                "error": f"Could not verify alert channels, so the request was not sent. {error['error']}",
                "hint": "Alert channel lookup needs the canConfigureIntegrations permission.",
            }, None
        unknown = [cid for cid in wanted if cid not in found]
        if not unknown:
            return None, None
        return {
            "elicitation_needed": True,
            "reason": "invalid_alert_channels",
            "api_error": [{
                "field": "alertChannelIds",
                "issue": f"Unknown alert channel ID(s): {unknown}",
                "hint": "Use manage_alert_channels with operation='get_overview' to list valid channel IDs",
            }],
            "message": f"Alert channel ID(s) not found: {unknown}. Use manage_alert_channels get_overview to list valid IDs.",
        }, None

    async def _disable_after_create(
        self, api_client, created: Dict[str, Any], ctx, resource_type, tool_name,
    ) -> Dict[str, Any]:
        """Honour ``enabled: false`` on create.

        The server ignores ``enabled: false`` on create and creates the alert enabled, so the alert is
        disabled right after it was created (it can be live for a moment) and its stored state is returned.
        Any failure returns the created alert with a ``warning`` instead of an error: a retried create would
        duplicate it.
        """
        if created.get("enabled") is False:
            return created
        alert_id = created.get("id")

        def warn(problem: str, advice: str) -> Dict[str, Any]:
            return {**created, "warning": f"enabled=false was requested, but the alert may be ENABLED: {problem}. "
                                          f"{advice} Do NOT retry create."}

        if not alert_id:
            return warn("the server response has no id", "Use find_active to get its id, then operation='disable'.")
        verify = f"Run operation='disable' with id '{alert_id}' and verify with find."
        try:
            disabled = await self._lifecycle(
                api_client, "disable_log_alert_config", "disabled", alert_id, ctx, resource_type, tool_name)
            if "error" in disabled:
                return warn(f"disabling it failed ({disabled['error']})", verify)
            response, error = await _call(
                api_client.find_log_alert_config_without_preload_content,
                ctx, "find_log_alert_config", resource_type, tool_name, id=alert_id,
            )
            stored = None if error else parse_single_alert_config_response(response)
            if not stored or set(stored) == {"error"} or stored.get("enabled") is not False:
                return warn("it could not be confirmed disabled after the disable call", verify)
            return {**stored, "note": "The server ignores enabled=false on create, so the alert was created and then disabled."}
        except Exception as e:
            logger.error(f"Error disabling log alert config after create: {e}", exc_info=True)
            return warn(f"it could not be disabled ({e!s})", verify)

    @with_header_auth(LogAlertConfigurationApi)
    async def create_log_alert_config(
        self,
        payload: Optional[Dict[str, Any]] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a Log Smart Alert configuration.

        The payload is sent as-is (no SDK model validation); the server's validation messages are
        returned verbatim.

        The server ignores ``enabled: false`` on create (it creates the alert enabled). When the payload
        asks for ``enabled: false`` the alert is therefore disabled right after it is created and the
        stored configuration is returned.

        Args:
            payload: Alert configuration (name, description, granularity, timeThreshold, rules, ...)
            ctx: The MCP context (optional)

        Returns:
            The created configuration, ``{"success": True, "message": ...}`` when the server returns no
            body, an error / elicitation dict, or a timeout error carrying a ``warning`` that the outcome
            is unknown.
        """
        try:
            if not isinstance(payload, dict) or not payload:
                return missing_param("payload", "payload is required for create",
                                     "Provide the alert configuration as a JSON object.")
            channel_error, _ = await self._validate_channels(payload, ctx, resource_type, tool_name)
            if channel_error:
                return channel_error

            logger.info("Creating log alert config")
            response, error = await _call(
                lambda: _raw_call(api_client, "_create_log_alert_config_serialize", log_alert_config=payload),
                ctx, "create_log_alert_config", resource_type, tool_name, unknown_outcome_hint=_CREATE_CHECK,
            )
            if error:
                return _with_permission_hint(error)
            if response.status == 204 or not response.data:
                # A 2xx with no body means the write may have happened; do not report a failure,
                # because the caller would retry and create a duplicate.
                created = {
                    "success": True,
                    "message": "Alert configuration created (the server returned no body). "
                               "Use find_active to get its id.",
                }
            else:
                created = parse_single_alert_config_response(response)
                if set(created) == {"error"}:
                    created = {
                        "success": True,
                        "message": "Alert configuration created, but the server response could not be parsed.",
                        "warning": "Use find_active to get its id; do NOT retry create.",
                    }
                else:
                    logger.info("Created log alert config (id=%s)", created.get("id"))
            if payload.get("enabled") is False:
                return await self._disable_after_create(api_client, created, ctx, resource_type, tool_name)
            return created
        except Exception as e:
            logger.error(f"Error in create_log_alert_config: {e}", exc_info=True)
            return _write_failure("create_log_alert_config", e, _CREATE_CHECK)

    @with_header_auth(LogAlertConfigurationApi)
    async def update_log_alert_config(
        self,
        id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update a Log Smart Alert configuration.

        The server needs the full configuration on update, so ``payload`` must be complete. It is
        sent as-is, except that server-managed fields (id, created, ...), the legacy top-level
        ``rule``/``threshold``/``severity`` and the server-computed threshold ``baseline`` are dropped so a config copied from ``find`` can be reused.

        Args:
            id: ID of the alert configuration to update (required)
            payload: Complete alert configuration (required)
            ctx: The MCP context (optional)

        Returns:
            The updated configuration (re-read with find when the server returns no body), or an
            error / elicitation dict.
        """
        try:
            if not id:
                return missing_param("id", "id is required for update", _ID_HINT)
            if not isinstance(payload, dict) or not payload:
                return missing_param("payload", "payload is required for update",
                                     "Provide the complete alert configuration as a JSON object.")
            channel_error, channel_warning = await self._validate_channels(
                payload, ctx, resource_type, tool_name, allow_unverified=True)
            if channel_error:
                return channel_error

            drop = _SERVER_ONLY_FIELDS + _LEGACY_RULE_FIELDS
            body = _strip_baselines({k: v for k, v in payload.items() if k not in drop})
            logger.info("Updating log alert config (id=%s)", id)
            response, error = await _call(
                lambda: _raw_call(api_client, "_update_log_alert_config_serialize",
                                       id=id, log_alert_config=body),
                ctx, "update_log_alert_config", resource_type, tool_name, unknown_outcome_hint=_ID_CHECK,
            )
            if error:
                return _with_permission_hint(error)
            warnings = [channel_warning] if channel_warning else []
            if response.status == 204 or not response.data:
                # The server may answer with no body; return the stored config instead.
                response, error = await _call(
                    api_client.find_log_alert_config_without_preload_content,
                    ctx, "find_log_alert_config", resource_type, tool_name, id=id,
                )
                if error:
                    warnings.append("The updated configuration could not be re-read. Use find to verify it.")
                    return {"success": True, "message": f"Alert configuration '{id}' updated",
                            "warning": " ".join(warnings)}
            result = parse_single_alert_config_response(response)
            if set(result) == {"error"}:
                warnings.append("The server response could not be parsed. Use find to verify the update.")
                return {"success": True, "message": f"Alert configuration '{id}' updated",
                        "warning": " ".join(warnings)}
            return {**result, "warning": " ".join(warnings)} if warnings else result
        except Exception as e:
            logger.error(f"Error in update_log_alert_config: {e}", exc_info=True)
            return _write_failure("update_log_alert_config", e, _ID_CHECK)

    async def _lifecycle(self, api_client, sdk_method: str, past: str, id, ctx, resource_type, tool_name,
                         **extra) -> Dict[str, Any]:
        """Shared body for delete/enable/disable/restore (all answer 204 with no body)."""
        try:
            if not id:
                return missing_param("id", f"id is required for {sdk_method.split('_log')[0]}", _ID_HINT)
            logger.info("%s: id=%s %s", sdk_method, id, extra or "")
            _, error = await _call(
                getattr(api_client, f"{sdk_method}_without_preload_content"),
                ctx, sdk_method, resource_type, tool_name, unknown_outcome_hint=_ID_CHECK, id=id, **extra,
            )
            if error:
                return _with_permission_hint(error)
            return {"success": True, "message": f"Alert configuration '{id}' {past}"}
        except Exception as e:
            logger.error(f"Error in {sdk_method}: {e}", exc_info=True)
            return _write_failure(sdk_method, e, _ID_CHECK)

    @with_header_auth(LogAlertConfigurationApi)
    async def delete_log_alert_config(self, id: Optional[str] = None, ctx=None, api_client=None,
                                      resource_type: Optional[str] = None,
                                      tool_name: Optional[str] = None) -> Dict[str, Any]:
        """Delete a Log Smart Alert configuration (soft delete; use find_versions + restore to undo)."""
        return await self._lifecycle(api_client, "delete_log_alert_config", "deleted",
                                     id, ctx, resource_type, tool_name)

    @with_header_auth(LogAlertConfigurationApi)
    async def enable_log_alert_config(self, id: Optional[str] = None, ctx=None, api_client=None,
                                      resource_type: Optional[str] = None,
                                      tool_name: Optional[str] = None) -> Dict[str, Any]:
        """Enable a Log Smart Alert configuration."""
        return await self._lifecycle(api_client, "enable_log_alert_config", "enabled",
                                     id, ctx, resource_type, tool_name)

    @with_header_auth(LogAlertConfigurationApi)
    async def disable_log_alert_config(self, id: Optional[str] = None, ctx=None, api_client=None,
                                       resource_type: Optional[str] = None,
                                       tool_name: Optional[str] = None) -> Dict[str, Any]:
        """Disable a Log Smart Alert configuration."""
        return await self._lifecycle(api_client, "disable_log_alert_config", "disabled",
                                     id, ctx, resource_type, tool_name)

    @with_header_auth(LogAlertConfigurationApi)
    async def restore_log_alert_config(self, id: Optional[str] = None, created: Optional[int] = None,
                                       ctx=None, api_client=None,
                                       resource_type: Optional[str] = None,
                                       tool_name: Optional[str] = None) -> Dict[str, Any]:
        """Restore a Log Smart Alert configuration to an earlier version.

        Args:
            id: ID of the alert configuration (required)
            created: Creation timestamp (Unix ms) of the version to restore, from ``find_versions`` (required)
        """
        if id and created is None:
            return missing_param("created", "created is required for restore",
                                 "Use operation='find_versions' to list versions and take a 'created' timestamp")
        return await self._lifecycle(api_client, "restore_log_alert_config", f"restored to version {created}",
                                     id, ctx, resource_type, tool_name, created=created)

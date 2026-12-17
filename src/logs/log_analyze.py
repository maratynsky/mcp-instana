"""
Log Analyze MCP Tools Module

Inner client for log analytics: searching log records
(``POST /api/logging/logs/getLogs/v1``) and reading the log volume usage
(``GET /api/logging/logs/getLogVolumeUsage``). It is called by
``src/router/logs_smart_router.py`` and is not registered as an MCP tool itself.
"""

import json
import logging
from typing import Any, Dict, List, Optional

from src.core.elicitation import missing_param
from src.core.timestamp_utils import utc_now_ms
from src.core.utils import (
    BaseInstanaClient,
    call_sdk_fn,
    decode_response,
    sdk_call_with_keepalive,
    with_header_auth,
)

try:
    from instana_client.api.logging_analyze_api import LoggingAnalyzeApi
    from instana_client.models.logs_query import LogsQuery
except ImportError:
    logger = logging.getLogger(__name__)
    logger.error("Failed to import logging analyze API", exc_info=True)
    raise

logger = logging.getLogger(__name__)

DEFAULT_WINDOW_SIZE_MS = 3_600_000
DEFAULT_RETRIEVAL_SIZE = 20
# The API documents 1-200 for retrievalSize and reduces a larger value to 200 itself.
MAX_RETRIEVAL_SIZE = 200
# The API documents 0-2000 for offset.
MAX_OFFSET = 2000
# The API documents "up to 10 tags" for requestedTags. These four are what the Instana UI requests by default.
MAX_REQUESTED_TAGS = 10
DEFAULT_REQUESTED_TAGS = ["log.timestamp", "log.level", "log.message", "log.custom"]
VALID_ORDER_DIRECTIONS = ["ASC", "DESC"]
VALID_GROUPING_TAGS = [
    "kubernetes_cluster_name",
    "kubernetes_daemonset_name",
    "kubernetes_namespace_name",
    "kubernetes_deployment_name",
    "host_name",
    "zone",
    "perspective_id",
]


def _invalid_param(field: str, issue: str, hint: str) -> Dict[str, Any]:
    return missing_param(field, issue, hint, reason="invalid_param")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class LogAnalyzeMCPTools(BaseInstanaClient):
    """Tools for log analytics in Instana MCP."""

    def __init__(self, read_token: str, base_url: str):
        """Initialize the Log Analyze MCP tools client."""
        super().__init__(read_token=read_token, base_url=base_url)

    @staticmethod
    def _check_get_logs_params(
        requested_tags: Any, retrieval_size: Any, offset: Any, order_direction: Any,
    ) -> Optional[Dict[str, Any]]:
        """Return an elicitation dict for the first invalid scalar parameter, else ``None``."""
        if requested_tags is not None and (
            not isinstance(requested_tags, list)
            or not requested_tags
            or not all(isinstance(t, str) and t for t in requested_tags)
        ):
            return _invalid_param(
                "requested_tags", "requested_tags must be a non-empty list of tag names",
                f"For example {DEFAULT_REQUESTED_TAGS}",
            )
        if requested_tags is not None and len(requested_tags) > MAX_REQUESTED_TAGS:
            return _invalid_param(
                "requested_tags", f"at most {MAX_REQUESTED_TAGS} tags can be requested, got {len(requested_tags)}",
                "Request fewer tags",
            )
        if retrieval_size is not None and (not _is_int(retrieval_size) or not 1 <= retrieval_size <= MAX_RETRIEVAL_SIZE):
            return _invalid_param(
                "retrieval_size", f"retrieval_size must be an integer from 1 to {MAX_RETRIEVAL_SIZE}, got {retrieval_size!r}",
                f"Default is {DEFAULT_RETRIEVAL_SIZE}. Use offset to read further pages",
            )
        if offset is not None and (not _is_int(offset) or not 0 <= offset <= MAX_OFFSET):
            return _invalid_param(
                "offset", f"offset must be an integer from 0 to {MAX_OFFSET}, got {offset!r}",
                "Narrow the time frame or the tag filter instead of paging past this limit",
            )
        if order_direction is not None and order_direction not in VALID_ORDER_DIRECTIONS:
            return _invalid_param(
                "order_direction", f"order_direction must be one of {VALID_ORDER_DIRECTIONS}, got {order_direction!r}",
                "DESC returns the newest logs first, ASC the oldest first",
            )
        return None

    @staticmethod
    def _build_logs_query(
        time_frame: Optional[Dict[str, Any]],
        tag_filter_expression: Optional[Dict[str, Any]],
        requested_tags: Optional[List[str]],
        retrieval_size: int,
        offset: int,
        order_direction: str,
    ) -> Dict[str, Any]:
        """Build the plain-dict query body; ``get_logs`` converts it to the SDK ``LogsQuery`` model."""
        time_config: Dict[str, Any] = {
            "to": utc_now_ms(),
            "windowSize": DEFAULT_WINDOW_SIZE_MS,
            **{k: v for k, v in (time_frame or {}).items() if k in ("to", "windowSize") and v is not None},
        }
        query: Dict[str, Any] = {
            "timeConfig": time_config,
            "retrievalSize": retrieval_size,
            "offset": offset,
            "orderDirection": order_direction,
            "requestedTags": requested_tags or list(DEFAULT_REQUESTED_TAGS),
        }
        if tag_filter_expression:
            query["tagFilterExpression"] = tag_filter_expression
        return query

    @staticmethod
    def _shape_logs_response(data: Any, retrieval_size: int, offset: int) -> Dict[str, Any]:
        """Return the log items plus what a caller needs to read the next page."""
        if not isinstance(data, dict):
            return {"error": "Unexpected response from the getLogs endpoint (expected an object)."}
        items = data.get("items") or []
        result: Dict[str, Any] = {
            "items": items,
            "count": len(items),
            "totalHits": data.get("totalHits"),
            "canLoadMore": bool(data.get("canLoadMore")),
            "offset": offset,
            "retrieval_size": retrieval_size,
        }
        if not items:
            result["message"] = "No logs matched. Widen the time frame or relax the tag filter."
        elif result["canLoadMore"]:
            next_offset = offset + retrieval_size
            if next_offset <= MAX_OFFSET:
                result["next_offset"] = next_offset
                result["message"] = f"More logs are available. Repeat the call with offset={next_offset} for the next page."
            else:
                result["message"] = (
                    f"More logs are available, but offset cannot exceed {MAX_OFFSET}. "
                    "Narrow the time frame or the tag filter to reach them."
                )
        return result

    @with_header_auth(LoggingAnalyzeApi)
    async def get_logs(
        self,
        time_frame: Optional[Dict[str, Any]] = None,
        tag_filter_expression: Optional[Dict[str, Any]] = None,
        requested_tags: Optional[List[str]] = None,
        retrieval_size: Optional[int] = None,
        offset: Optional[int] = None,
        order_direction: Optional[str] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Search log records in a time window, newest first by default.

        Args:
            time_frame: ``{"to": <ms>, "windowSize": <ms>}``; ``to`` defaults to now, ``windowSize`` to 1 hour
            tag_filter_expression: Optional tag filter (log tags use ``entity`` ``NOT_APPLICABLE``)
            requested_tags: Tags to return per log (max 10; default timestamp, level, message, custom)
            retrieval_size: Logs per call, 1-200 (default 20)
            offset: Logs to skip, 0-2000 (default 0)
            order_direction: ``DESC`` (default, newest first) or ``ASC``
            ctx: The MCP context (optional)

        Returns:
            ``{"items", "count", "totalHits", "canLoadMore", "offset", "retrieval_size", ...}`` or error information.
        """
        try:
            invalid = self._check_get_logs_params(requested_tags, retrieval_size, offset, order_direction)
            if invalid:
                return invalid
            retrieval_size = DEFAULT_RETRIEVAL_SIZE if retrieval_size is None else retrieval_size
            offset = 0 if offset is None else offset
            query = self._build_logs_query(
                time_frame, tag_filter_expression, requested_tags, retrieval_size, offset, order_direction or "DESC",
            )
            response = await sdk_call_with_keepalive(
                call_sdk_fn(api_client.get_logs_without_preload_content, logs_query=LogsQuery.from_dict(query)),
                ctx=ctx,
                operation_name="get_logs",
                resource_type=resource_type,
                tool_name=tool_name,
            )
            if (err := self.check_response_status(response, "get logs", logger)):
                return err
            data = json.loads(decode_response(response)) if response.data else {}
            return self._shape_logs_response(data, retrieval_size, offset)
        except Exception as e:
            logger.error(f"Error in get_logs: {e}", exc_info=True)
            return {"error": f"Failed to get logs: {e!s}"}

    @with_header_auth(LoggingAnalyzeApi)
    async def get_log_volume_usage(
        self,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        grouping_tag: Optional[str] = None,
        ctx=None, api_client=None,
        resource_type: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get the aggregated log volume (in bytes) for a time range, optionally grouped by a tag.

        Args:
            from_ts: Start of the range as a Unix timestamp in SECONDS (required)
            to_ts: End of the range as a Unix timestamp in SECONDS (required, not before ``from_ts``)
            grouping_tag: Optional, one of ``VALID_GROUPING_TAGS``
            ctx: The MCP context (optional)

        Returns:
            The ``logVolumeUsageItems`` response (each item has ``logVolume`` in bytes) or error information.
        """
        try:
            if not _is_int(from_ts) or not _is_int(to_ts):
                return missing_param(
                    "from_ts", "from_ts and to_ts are required Unix timestamps in seconds",
                    "The router derives them from from_time / to_time",
                )
            if from_ts > to_ts:
                return _invalid_param("from_ts", f"from_ts ({from_ts}) must not be after to_ts ({to_ts})", "Swap the values")
            if grouping_tag is not None and grouping_tag not in VALID_GROUPING_TAGS:
                return _invalid_param(
                    "grouping_tag", f"'{grouping_tag}' is not a valid grouping tag", f"Use one of {VALID_GROUPING_TAGS}",
                )
            response = await sdk_call_with_keepalive(
                call_sdk_fn(
                    api_client.get_log_volume_usage_without_preload_content,
                    from_ts=from_ts, to_ts=to_ts, grouping_tag=grouping_tag,
                ),
                ctx=ctx,
                operation_name="get_log_volume_usage",
                resource_type=resource_type,
                tool_name=tool_name,
            )
            if (err := self.check_response_status(response, "get log volume usage", logger)):
                return err
            data = json.loads(decode_response(response)) if response.data else {}
            if not isinstance(data, dict):
                return {"error": "Unexpected response from the getLogVolumeUsage endpoint (expected an object)."}
            return data
        except Exception as e:
            logger.error(f"Error in get_log_volume_usage: {e}", exc_info=True)
            return {"error": f"Failed to get log volume usage: {e!s}"}

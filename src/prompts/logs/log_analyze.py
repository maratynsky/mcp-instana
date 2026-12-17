from typing import Optional

from src.prompts import auto_register_prompt


class LogAnalyzePrompts:
    """Prompts for log analytics (searching logs and reading the log volume)"""

    @auto_register_prompt
    @staticmethod
    def get_recent_error_logs(window_minutes: int = 60, retrieval_size: int = 20, offset: int = 0) -> str:
        """
        Show the most recent ERROR log lines.

        Use this to see what is failing right now before looking at a specific service.
        """
        return f"""
        Show the most recent ERROR log lines from the last {window_minutes} minutes.

        Call:
          manage_logs, resource_type="analyze", operation="get_logs",
          params={{"time_frame": {{"windowSize": {window_minutes * 60000}}},
            "tag_filter_expression": {{"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS",
              "entity": "NOT_APPLICABLE", "value": "ERROR"}},
            "retrieval_size": {retrieval_size}, "offset": {offset}}}

        Presentation guidelines:
        - List the time, host or pod, and message of each log, newest first. Shorten very long messages.
        - Report totalHits so the user knows how many ERROR lines matched in total.
        - If canLoadMore is true, offer to continue with the returned next_offset.
        - If no logs matched, say so and offer a longer time window.
        """

    @auto_register_prompt
    @staticmethod
    def get_log_volume_by_tag(grouping_tag: Optional[str] = "kubernetes_namespace_name", days: int = 7) -> str:
        """
        Show how much log data was ingested, grouped by a tag such as namespace or host.

        Use this to find which workloads produce the most log volume.
        """
        group = f'grouped by {grouping_tag}' if grouping_tag else "in total (no grouping)"
        params = f'"from_time": "{days} days ago"' + (f', "grouping_tag": "{grouping_tag}"' if grouping_tag else "")
        return f"""
        Show the log volume of the last {days} days, {group}.

        Call:
          manage_logs, resource_type="analyze", operation="get_log_volume_usage",
          params={{{params}}}

        Rules:
        - grouping_tag must be one of kubernetes_cluster_name, kubernetes_daemonset_name,
          kubernetes_namespace_name, kubernetes_deployment_name, host_name, zone, perspective_id.
          Omit it for the total volume.

        Presentation guidelines:
        - logVolume is in bytes. Convert it to KB, MB or GB and sort the groups from largest to smallest.
        - Show each group's share of the total.
        """

    @classmethod
    def get_prompts(cls):
        """Return all (name, method) tuples for all prompts defined in this class."""
        return [
            ('get_recent_error_logs', cls.get_recent_error_logs),
            ('get_log_volume_by_tag', cls.get_log_volume_by_tag),
        ]

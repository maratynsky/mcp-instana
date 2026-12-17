from typing import Optional

from src.prompts import auto_register_prompt


class LogAlertPrompts:
    """Prompts for Log Smart Alert configuration tools"""

    @auto_register_prompt
    @staticmethod
    def list_log_alert_configs(page: Optional[int] = None) -> str:
        """
        List the Log Smart Alert configurations.

        Use this to see which log alerts exist and to find an alert config ID.
        """
        return f"""
        List the Log Smart Alert configurations.

        Call:
          manage_logs, resource_type="alert", operation="find_active"
          → page (optional): {page if page is not None else '(first page)'}

        Presentation guidelines:
        - Show name, id, enabled state and the threshold of each configuration.
        - If pagination.next_operation is set, offer to continue with that operation.
        """

    @auto_register_prompt
    @staticmethod
    def get_log_alert_config(id: str) -> str:
        """
        Show one Log Smart Alert configuration by ID.

        Use this to read a log alert before changing it.
        """
        return f"""
        Show the Log Smart Alert configuration with ID: {id}.

        Call:
          manage_logs, resource_type="alert", operation="find",
          params={{"id": "{id}"}}

        Presentation guidelines:
        - Summarise the filter, grouping, rule, thresholds, time window and alert channels.
        """

    @auto_register_prompt
    @staticmethod
    def create_log_count_alert(name: str, log_level: str = "ERROR", threshold: int = 100) -> str:
        """
        Create a Log Smart Alert that fires when the number of matching log lines is too high.

        Use this to draft a log count alert. It is created only after the user confirms.
        """
        return f"""
        Draft a Log Smart Alert named "{name}" that fires when more than {threshold} log lines
        with log.level {log_level} are seen in a 10 minute window.

        Rules:
        - The only rule for logs is alertType "logCount", metricName "logCount", aggregation "SUM".
        - groupBy, if used, is a list of objects such as [{{"tagName": "log.level", "key": null}}], never strings.
        - Use manage_alert_channels to find valid alertChannelIds. Never guess IDs.
        - Show the payload to the user and ask for confirmation before calling create.

        Call after confirmation:
          manage_logs, resource_type="alert", operation="create",
          params={{"payload": {{"name": "{name}", "description": "...", "granularity": 600000,
            "timeThreshold": {{"type": "violationsInSequence", "timeWindow": 600000}},
            "tagFilterExpression": {{"type": "TAG_FILTER", "name": "log.level", "operator": "EQUALS",
              "entity": "NOT_APPLICABLE", "value": "{log_level}"}},
            "rules": [{{"rule": {{"alertType": "logCount", "metricName": "logCount", "aggregation": "SUM"}},
              "thresholdOperator": ">", "thresholds": {{"CRITICAL": {{"type": "staticThreshold", "value": {threshold}}}}}}}],
            "alertChannelIds": ["<channel id>"]}}}}
        """

    @classmethod
    def get_prompts(cls):
        """Return all (name, method) tuples for all prompts defined in this class."""
        return [
            ('list_log_alert_configs', cls.list_log_alert_configs),
            ('get_log_alert_config', cls.get_log_alert_config),
            ('create_log_count_alert', cls.create_log_count_alert),
        ]

import base64
from pathlib import Path
from typing import Any

import httpx

class TicketPluginRouter:
    """Sends escalated support tickets to none, a local file, or a third party helpdesk with fallback."""

    SUPPORTED_PLUGINS = {"none", "local", "slack", "freshservice", "zendesk", "salesforce", "servicenow"}

    def __init__(self, plugin_name: str, fallback_plugin: str, handoff_dir: Path, config: dict[str, Any]):
        self.default_plugin = (plugin_name or "local").strip().lower()
        self.fallback_plugin = (fallback_plugin or "local").strip().lower()
        self.handoff_dir = handoff_dir
        self.config = config
        self.handoff_dir.mkdir(parents=True, exist_ok=True)

    def dispatch(self, ticket_payload: dict[str, Any], plugin_override: str | None = None) -> dict[str, Any]:
        # Use per call plugin selection if provided, otherwise fall back to .env default
        chosen = (plugin_override or self.default_plugin).strip().lower()

        if chosen == "none":
            return {
                "plugin": "none",
                "delivered": True,
                "fallback_used": False,
                "external_ref": "NO_PLUGIN_CONFIGURED",
                "note": "Ticket kept in SQLite only because no external plugin was selected.",
            }

        try:
            return self._run_target(chosen, ticket_payload)
        except Exception as primary_err:
            # Primary plugin failed or does not exist; try the configured fallback plugin
            fb = self.fallback_plugin if self.fallback_plugin != chosen else "local"
            if fb == "none":
                return {
                    "plugin": chosen,
                    "delivered": False,
                    "fallback_used": False,
                    "error": str(primary_err),
                }
            try:
                fb_result = self._run_target(fb, ticket_payload)
                fb_result["primary_plugin"] = chosen
                fb_result["primary_error"] = str(primary_err)
                fb_result["fallback_used"] = True
                return fb_result
            except Exception as fb_err:
                local_path = self._write_local_copy(ticket_payload)
                return {
                    "plugin": chosen,
                    "delivered": False,
                    "fallback_used": True,
                    "external_ref": str(local_path),
                    "primary_error": str(primary_err),
                    "fallback_error": str(fb_err),
                }

    def _run_target(self, target: str, payload: dict[str, Any]) -> dict[str, Any]:
        if target not in self.SUPPORTED_PLUGINS:
            raise ValueError(f"Unknown ticket plugin '{target}'.")
        if target == "local":
            local_path = self._write_local_copy(payload)
            return {"plugin": "local", "delivered": True, "fallback_used": False, "external_ref": str(local_path)}
        if target == "slack":
            return self._send_slack(payload)
        if target == "freshservice":
            return self._send_freshservice(payload)
        if target == "zendesk":
            return self._send_zendesk(payload)
        if target == "salesforce":
            return self._send_salesforce(payload)
        if target == "servicenow":
            return self._send_servicenow(payload)
        raise ValueError(f"Unsupported plugin '{target}'.")

    def _write_local_copy(self, payload: dict[str, Any]) -> Path:
        # Write a clean Tier 2 handoff file locally
        tid = payload["ticket_id"]
        ticket_file = self.handoff_dir / f"{tid}_human_handoff.txt"
        amt_str = f"{payload['amount_gbp']:.2f}" if payload.get("amount_gbp") is not None else "N/A"
        ticket_file.write_text(
            f"TIER 2 HUMAN SUPPORT TICKET\n"
            f"Ticket ID: {tid}\n"
            f"Priority: {payload['priority']}\n"
            f"Verified Customer ID: {payload['customer_id']}\n"
            f"Order ID: {payload.get('order_id') or 'N/A'}\n"
            f"Amount (GBP): {amt_str}\n"
            f"Summary and Notes:\n{payload['summary']}\n"
            f"SHA256 Audit Hash: {payload['audit_hash']}\n",
            encoding="utf-8",
        )
        return ticket_file

    def _send_slack(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Post an alert message into a Slack support channel via incoming webhook
        webhook_url = self.config.get("slack_webhook_url", "").strip()
        if not webhook_url:
            raise ValueError("SLACK_WEBHOOK_URL is missing in .env.")
        text = (
            f"*[{payload['priority']}] Escalated Support Ticket {payload['ticket_id']}*\n"
            f"Customer: {payload['customer_id']} | Order: {payload.get('order_id') or 'N/A'}\n"
            f"Notes: {payload['summary']}\n"
            f"Audit Hash: `{payload['audit_hash'][:16]}`"
        )
        resp = httpx.post(webhook_url, json={"text": text}, timeout=10.0)
        resp.raise_for_status()
        return {"plugin": "slack", "delivered": True, "fallback_used": False, "external_ref": f"SLACK_{payload['ticket_id']}"}

    def _send_freshservice(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Create a ticket inside Freshservice using Basic auth with the API key
        domain = self.config.get("freshservice_domain", "").strip()
        api_key = self.config.get("freshservice_api_key", "").strip()
        if not domain or not api_key:
            raise ValueError("FRESHSERVICE_DOMAIN and FRESHSERVICE_API_KEY are missing in .env.")
        priority_map = {"LOW": 1, "NORMAL": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        body = {
            "subject": f"[{payload['ticket_id']}] {payload['intent'].upper()} escalation for {payload['customer_id']}",
            "description": payload["summary"],
            "email": payload["registered_email"],
            "priority": priority_map.get(payload["priority"], 2),
            "status": 2,
        }
        token = base64.b64encode(f"{api_key}:X".encode("utf-8")).decode("utf-8")
        host = ".".join([domain, "freshservice", "com"])
        resp = httpx.post(
            f"https://{host}/api/v2/tickets",
            json=body,
            headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
            timeout=10.0,
        )
        resp.raise_for_status()
        ext_id = resp.json().get("ticket", {}).get("id", "created")
        return {"plugin": "freshservice", "delivered": True, "fallback_used": False, "external_ref": f"FS_{ext_id}"}

    def _send_zendesk(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Create a ticket inside Zendesk Support using email and API token auth
        subdomain = self.config.get("zendesk_subdomain", "").strip()
        email = self.config.get("zendesk_email", "").strip()
        token = self.config.get("zendesk_api_token", "").strip()
        if not subdomain or not email or not token:
            raise ValueError("ZENDESK_SUBDOMAIN, ZENDESK_EMAIL, and ZENDESK_API_TOKEN are missing in .env.")
        priority_map = {"LOW": "low", "NORMAL": "normal", "MEDIUM": "normal", "HIGH": "high", "CRITICAL": "urgent"}
        body = {
            "ticket": {
                "subject": f"[{payload['ticket_id']}] {payload['intent'].upper()} escalation ({payload['customer_id']})",
                "comment": {"body": payload["summary"]},
                "priority": priority_map.get(payload["priority"], "normal"),
                "requester": {"email": payload["registered_email"]},
            }
        }
        basic_token = base64.b64encode(f"{email}/token:{token}".encode("utf-8")).decode("utf-8")
        host = ".".join([subdomain, "zendesk", "com"])
        resp = httpx.post(
            f"https://{host}/api/v2/tickets.json",
            json=body,
            headers={"Authorization": f"Basic {basic_token}", "Content-Type": "application/json"},
            timeout=10.0,
        )
        resp.raise_for_status()
        ext_id = resp.json().get("ticket", {}).get("id", "created")
        return {"plugin": "zendesk", "delivered": True, "fallback_used": False, "external_ref": f"ZD_{ext_id}"}

    def _send_salesforce(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Create a Service Cloud Case record via the Salesforce REST API
        instance_url = self.config.get("salesforce_instance_url", "").strip().rstrip("/")
        access_token = self.config.get("salesforce_access_token", "").strip()
        api_version = self.config.get("salesforce_api_version", "v60.0").strip()
        if not instance_url or not access_token:
            raise ValueError("SALESFORCE_INSTANCE_URL and SALESFORCE_ACCESS_TOKEN are missing in .env.")
        priority_map = {"LOW": "Low", "NORMAL": "Medium", "MEDIUM": "Medium", "HIGH": "High", "CRITICAL": "High"}
        body = {
            "Subject": f"[{payload['ticket_id']}] {payload['intent'].upper()} escalation ({payload['customer_id']})",
            "Description": f"{payload['summary']}\nAudit Hash: {payload['audit_hash']}",
            "Priority": priority_map.get(payload["priority"], "Medium"),
            "Origin": "Phone",
            "Status": "New",
            "SuppliedEmail": payload["registered_email"],
        }
        resp = httpx.post(
            f"{instance_url}/services/data/{api_version}/sobjects/Case",
            json=body,
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            timeout=10.0,
        )
        resp.raise_for_status()
        case_id = resp.json().get("id", "created")
        return {"plugin": "salesforce", "delivered": True, "fallback_used": False, "external_ref": f"SF_{case_id}"}

    def _send_servicenow(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Create an Incident record inside ServiceNow using the Table API
        instance = self.config.get("servicenow_instance", "").strip()
        username = self.config.get("servicenow_username", "").strip()
        password = self.config.get("servicenow_password", "").strip()
        if not instance or not username or not password:
            raise ValueError("SERVICENOW_INSTANCE, SERVICENOW_USERNAME, and SERVICENOW_PASSWORD are missing in .env.")
        urgency_map = {"LOW": "3", "NORMAL": "3", "MEDIUM": "2", "HIGH": "1", "CRITICAL": "1"}
        body = {
            "short_description": f"[{payload['ticket_id']}] {payload['intent'].upper()} escalation ({payload['customer_id']})",
            "description": f"{payload['summary']}\nAudit Hash: {payload['audit_hash']}",
            "urgency": urgency_map.get(payload["priority"], "2"),
            "impact": urgency_map.get(payload["priority"], "2"),
            "caller_id": payload["registered_email"],
            "contact_type": "phone",
        }
        basic_token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
        host = ".".join([instance, "service-now", "com"])
        resp = httpx.post(
            f"https://{host}/api/now/table/incident",
            json=body,
            headers={
                "Authorization": f"Basic {basic_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        result = resp.json().get("result", {})
        inc_num = result.get("number") or result.get("sys_id") or "created"
        return {"plugin": "servicenow", "delivered": True, "fallback_used": False, "external_ref": f"SN_{inc_num}"}


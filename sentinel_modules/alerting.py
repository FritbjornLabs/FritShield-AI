"""
Multi-channel off-box alerting engine for Sentinel Stack.
Uses Python stdlib only (urllib, hmac, socket, ssl, html) for zero extra dependencies.

Supported channels:
- Telegram Bot API (TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID)
- Generic JSON Webhook (Discord/Slack/SIEM via ALERT_WEBHOOK_URL + optional HMAC-SHA256 secret)
- ntfy.sh / self-hosted ntfy (NTFY_URL + optional NTFY_TOKEN)
- Remote RFC 5424 Syslog over UDP, TCP, or TLS (syslog_host / syslog_port / syslog_protocol)
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .security_utils import redact_secrets, redact_secrets_in_obj
from .safe_http import safe_urlopen


SEVERITY_RANK: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SYSLOG_SEVERITY: Dict[str, int] = {
    "low": 6,       # Informational
    "medium": 4,    # Warning
    "high": 3,      # Error
    "critical": 2,  # Critical
}


def _validate_http_url(url: str) -> Tuple[bool, str]:
    """Restricts outbound HTTP alerting strictly to http:// or https:// schemes (prevents file:// SSRF)."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except Exception:
        return False, "Malformed URL"
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, f"Disallowed URL scheme '{parsed.scheme}' (only http/https permitted)"
    return True, "OK"


def _sanitize_header_value(val: str, max_len: int = 200) -> str:
    """Strips CR/LF and control characters to prevent HTTP header injection."""
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(val))
    return cleaned.strip()[:max_len]


class OffBoxAlertDispatcher:
    """Dispatches deduplicated, severity-gated security alerts to off-box destinations."""

    def __init__(self, logger: Any, config: Dict[str, Any]):
        self.logger = logger
        self.config = config
        self.alert_cfg = config.get("alerting", {})
        self.enabled = bool(self.alert_cfg.get("enabled", True))
        self.min_severity = str(self.alert_cfg.get("min_severity", "high")).lower()
        self.cooldown_seconds = int(self.alert_cfg.get("cooldown_seconds", 900))
        self.timeout_seconds = int(self.alert_cfg.get("timeout_seconds", 10))
        self.hostname = socket.gethostname()
        self._lock = threading.Lock()
        self._last_sent: Dict[str, float] = {}

        # Channel configs (env vars override/supplement config values so secrets stay in .env)
        tg_cfg = self.alert_cfg.get("telegram", {})
        self.telegram_enabled = bool(tg_cfg.get("enabled", True))
        self.telegram_bot_token = os.environ.get("TELEGRAM_BOT_TOKEN") or tg_cfg.get("bot_token", "")
        self.telegram_chat_id = os.environ.get("TELEGRAM_CHAT_ID") or tg_cfg.get("chat_id", "")

        wh_cfg = self.alert_cfg.get("webhook", {})
        self.webhook_enabled = bool(wh_cfg.get("enabled", True))
        self.webhook_url = os.environ.get("ALERT_WEBHOOK_URL") or wh_cfg.get("url", "")
        self.webhook_secret = os.environ.get("ALERT_WEBHOOK_SECRET") or wh_cfg.get("secret", "")
        self.webhook_format = str(wh_cfg.get("format", "generic")).lower()  # generic | discord | slack

        ntfy_cfg = self.alert_cfg.get("ntfy", {})
        self.ntfy_enabled = bool(ntfy_cfg.get("enabled", True))
        self.ntfy_url = os.environ.get("NTFY_URL") or ntfy_cfg.get("url", "")
        self.ntfy_token = os.environ.get("NTFY_TOKEN") or ntfy_cfg.get("token", "")

        sys_cfg = self.alert_cfg.get("remote_syslog", {})
        self.syslog_enabled = bool(sys_cfg.get("enabled", False))
        self.syslog_host = os.environ.get("SYSLOG_HOST") or sys_cfg.get("host", "")
        self.syslog_port = int(os.environ.get("SYSLOG_PORT") or sys_cfg.get("port", 514))
        self.syslog_protocol = str(sys_cfg.get("protocol", "udp")).lower()  # udp | tcp | tls
        self.syslog_verify_tls = bool(sys_cfg.get("verify_tls", True))

    def configured_channels(self) -> List[str]:
        channels: List[str] = []
        if self.telegram_enabled and self.telegram_bot_token and self.telegram_chat_id:
            channels.append("telegram")
        if self.webhook_enabled and self.webhook_url:
            channels.append("webhook")
        if self.ntfy_enabled and self.ntfy_url:
            channels.append("ntfy")
        if self.syslog_enabled and self.syslog_host:
            channels.append(f"syslog:{self.syslog_protocol}")
        return channels

    def _should_send(self, severity: str, dedup_key: str, force: bool = False) -> bool:
        if not self.enabled:
            return False
        if not self.configured_channels():
            return False
        sev = severity.lower()
        if not force and SEVERITY_RANK.get(sev, 1) < SEVERITY_RANK.get(self.min_severity, 3):
            return False

        now = time.time()
        with self._lock:
            last = self._last_sent.get(dedup_key, 0.0)
            # Critical events use a shorter cooldown (max 180s) so active attacks stay visible
            effective_cd = min(self.cooldown_seconds, 180) if sev == "critical" else self.cooldown_seconds
            if not force and (now - last) < effective_cd:
                return False
            if len(self._last_sent) > 1024:
                cutoff = now - max(self.cooldown_seconds * 2, 3600)
                self._last_sent = {k: ts for k, ts in self._last_sent.items() if ts >= cutoff}
            self._last_sent[dedup_key] = now
        return True

    def _redact_secrets(self, text: str) -> str:
        secrets = [s for s in (self.telegram_bot_token, self.ntfy_token, self.webhook_secret) if s]
        return redact_secrets(text, extra_secrets=secrets)

    def _redact_obj(self, value: Any) -> Any:
        secrets = [s for s in (self.telegram_bot_token, self.ntfy_token, self.webhook_secret) if s]
        return redact_secrets_in_obj(value, extra_secrets=secrets)

    def _post_json(self, url: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Tuple[bool, str]:
        ok_url, reason = _validate_http_url(url)
        if not ok_url:
            return False, reason
        data = json.dumps(body, default=str).encode("utf-8")
        req_headers = {"Content-Type": "application/json", "User-Agent": "SentinelStack/2.0"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with safe_urlopen(req, timeout=self.timeout_seconds) as resp:
                return (200 <= resp.status < 300), f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            return False, f"HTTP {exc.code}: {exc.reason}"
        except Exception as exc:
            return False, self._redact_secrets(str(exc))

    def _send_telegram(self, title: str, message: str) -> Tuple[bool, str]:
        url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
        # Use HTML mode with escaping so underscores/brackets in paths & alert codes never trigger HTTP 400
        safe_title = html.escape(title)
        safe_msg = html.escape(message)
        text = f"<b>{safe_title}</b>\n<pre>{safe_msg[:3800]}</pre>"
        return self._post_json(
            url,
            {
                "chat_id": self.telegram_chat_id,
                "text": text[:4096],
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
        )

    def _send_webhook(self, payload: Dict[str, Any], title: str, summary: str) -> Tuple[bool, str]:
        if self.webhook_format == "discord":
            body: Dict[str, Any] = {"content": f"**{title}**\n{summary}"[:1950]}
        elif self.webhook_format == "slack":
            body = {"text": f"*{title}*\n{summary}"[:3500]}
        else:
            body = payload

        headers: Dict[str, str] = {}
        if self.webhook_secret:
            raw = json.dumps(body, default=str).encode("utf-8")
            sig = hmac.new(self.webhook_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            headers["X-Sentinel-Signature"] = f"sha256={sig}"

        return self._post_json(self.webhook_url, body, headers=headers)

    def _send_ntfy(self, severity: str, title: str, message: str) -> Tuple[bool, str]:
        ok_url, reason = _validate_http_url(self.ntfy_url)
        if not ok_url:
            return False, reason
        prio_map = {"low": "2", "medium": "3", "high": "4", "critical": "5"}
        headers = {
            "Title": _sanitize_header_value(title, max_len=200),
            "Priority": prio_map.get(severity.lower(), "4"),
            "Tags": "shield,warning" if severity.lower() != "critical" else "rotating_light,shield",
            "User-Agent": "SentinelStack/2.0",
        }
        if self.ntfy_token:
            headers["Authorization"] = f"Bearer {_sanitize_header_value(self.ntfy_token, max_len=512)}"
        req = urllib.request.Request(
            self.ntfy_url,
            data=message.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with safe_urlopen(req, timeout=self.timeout_seconds) as resp:
                return (200 <= resp.status < 300), f"HTTP {resp.status}"
        except Exception as exc:
            return False, self._redact_secrets(str(exc))

    def _format_rfc5424(self, severity: str, code: str, message: str) -> bytes:
        # Facility 4 (auth/security) * 8 + severity
        pri = (4 * 8) + SYSLOG_SEVERITY.get(severity.lower(), 3)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        pid = os.getpid()
        safe_code = _sanitize_header_value(code, max_len=64).replace(" ", "_") or "-"
        safe_msg = message.replace("\r", " ").replace("\n", " | ")[:2048]
        line = f"<{pri}>1 {ts} {self.hostname} sentinel-healer {pid} {safe_code} - {safe_msg}"
        return line.encode("utf-8")

    def _send_remote_syslog(self, severity: str, code: str, message: str) -> Tuple[bool, str]:
        packet = self._format_rfc5424(severity, code, message)
        try:
            if self.syslog_protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout_seconds)
                    sock.sendto(packet, (self.syslog_host, self.syslog_port))
                return True, "UDP sent"
            elif self.syslog_protocol == "tcp":
                with socket.create_connection((self.syslog_host, self.syslog_port), timeout=self.timeout_seconds) as sock:
                    sock.sendall(packet + b"\n")
                return True, "TCP sent"
            elif self.syslog_protocol == "tls":
                ctx = ssl.create_default_context()
                if not self.syslog_verify_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((self.syslog_host, self.syslog_port), timeout=self.timeout_seconds) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=self.syslog_host) as tls_sock:
                        tls_sock.sendall(packet + b"\n")
                return True, "TLS sent"
            return False, f"Unsupported syslog protocol: {self.syslog_protocol}"
        except Exception as exc:
            return False, self._redact_secrets(str(exc))

    def dispatch(
        self,
        severity: str,
        code: str,
        component: str,
        description: str,
        metadata: Optional[Dict[str, Any]] = None,
        remediation_status: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Sends an alert to all configured channels. Returns delivery results per channel."""
        sev = str(severity).lower()
        safe_code = self._redact_secrets(str(code))
        safe_component = self._redact_secrets(str(component))
        safe_description = self._redact_secrets(str(description))
        safe_remediation = (
            self._redact_secrets(str(remediation_status)) if remediation_status is not None else None
        )
        safe_metadata = self._redact_obj(metadata or {})

        dedup_key = f"{safe_component}:{safe_code}"
        if not self._should_send(sev, dedup_key, force=force):
            return {"dispatched": False, "channels": {}}

        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        title = f"[SENTINEL {sev.upper()}] {self.hostname}: {safe_code}"
        lines = [
            f"Host: {self.hostname}",
            f"Time: {ts}",
            f"Component: {safe_component}",
            f"Details: {safe_description}",
        ]
        if safe_remediation:
            lines.append(f"Remediation: {safe_remediation}")
        lines.append("Inspect: sudo sentinel-healer status / sudo sentinel-healer advice")
        message = "\n".join(lines)

        structured_payload = {
            "event": "sentinel_alert",
            "host": self.hostname,
            "timestamp": ts,
            "severity": sev,
            "code": safe_code,
            "component": safe_component,
            "description": safe_description,
            "remediation_status": safe_remediation,
            "metadata": safe_metadata,
        }

        channel_results: Dict[str, Dict[str, Any]] = {}
        if self.telegram_enabled and self.telegram_bot_token and self.telegram_chat_id:
            ok, info = self._send_telegram(title, message)
            channel_results["telegram"] = {"ok": ok, "detail": self._redact_secrets(info)}
        if self.webhook_enabled and self.webhook_url:
            ok, info = self._send_webhook(structured_payload, title, message)
            channel_results["webhook"] = {"ok": ok, "detail": self._redact_secrets(info)}
        if self.ntfy_enabled and self.ntfy_url:
            ok, info = self._send_ntfy(sev, title, message)
            channel_results["ntfy"] = {"ok": ok, "detail": self._redact_secrets(info)}
        if self.syslog_enabled and self.syslog_host:
            ok, info = self._send_remote_syslog(sev, safe_code, f"{safe_component} | {safe_description}")
            channel_results["remote_syslog"] = {"ok": ok, "detail": self._redact_secrets(info)}

        failed = [k for k, v in channel_results.items() if not v["ok"]]
        if failed and self.logger:
            self.logger.warning(
                self._redact_secrets(f"Off-box alert delivery failed for channels {failed}: {channel_results}")
            )
        elif channel_results and self.logger:
            self.logger.info(
                self._redact_secrets(
                    f"Off-box alert dispatched for {dedup_key} via {list(channel_results.keys())}"
                )
            )

        return {"dispatched": bool(channel_results), "channels": channel_results}
